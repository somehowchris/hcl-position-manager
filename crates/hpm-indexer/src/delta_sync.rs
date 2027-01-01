//! Incremental adaptive `eth_getLogs` delta sync, `redb` reversible reorg journaling,
//! crash-atomic `rkyv` snapshot publication, and L1/L2 parent-hash divergence recovery
//! (`SPEC-06 §4`, `SPEC-08 §3`).
//!
//! Strictly obeys:
//! - 100% RPC-only via [`hpm_rpc::ErpcClient`] (`ADR-001`).
//! - Never holds locks across `.await` points (`scc::HashMap` published strictly after async I/O).
//! - Records reversible deltas via [`hpm_pool_state::RedbJournal`] and recovers reorgs via
//!   [`hpm_pool_state::RedbJournal::plan_rollback_to_block`] and
//!   [`hpm_pool_state::RedbJournal::rollback_snapshot_to_block`].

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256};
use alloy_rpc_types_eth::Log;
use alloy_sol_types::{SolCall, SolEvent};
use bytes::Bytes;
use hashbrown::{HashMap, HashSet};
use hpm_domain::Chain;
use hpm_pool_state::{
    AddressBytes, B256Bytes, BalancerFlavor, BlockHeaderRecord, ClmmDelta, ClmmSoA,
    JournalGeneration, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator,
    PoolSnapshot, RangeU32, ReversibleBlockDelta, TickWordCoverage, TokenId, TokenMeta, U256Bytes,
    UniV2Delta, VaultPauseState, apply_forward_delta,
};
use hpm_protocols::abi::{
    erc20 as erc20_abi, erc4626 as erc4626_abi, pendle as pendle_abi, solidly_cl as solidly_cl_abi,
    solidly_v2 as solidly_v2_abi, tier2 as tier2_abi, uniswap_v2 as uni_v2_abi,
    uniswap_v3 as uni_v3_abi, uniswap_v4 as uni_v4_abi,
};
use hpm_registry::ContractRegistry;
use hpm_rpc::{
    DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS, ErpcClient, LogScanRequest, MulticallFailurePolicy,
    MulticallRequest, MulticallResult, SnapshotHeader,
};

mod published_window;

use crate::abi_ext::{balancer_ext, curve_ng_ext, pendle_ext, univ3_ext};
use crate::error::IndexerError;
use crate::hydration::eligibility::{settle_all_eligibility, settle_eligibility};
use crate::hydration::{
    BalancerVaultBinding, BytecodeCheckPolicy, DEFAULT_ACTIVE_TICK_WINDOW_WORDS, ExtendedPoolDelta,
    HubTokenClass, HydrationConfig, HydrationRequest, HydrationStrictness, PoolSeed,
    TickHydrationMode, TokenSeed, compute_erc4626_max_redeem, compute_univ4_pool_id,
    hydrate_pool_snapshot_with_store, tick_to_word_pos,
};
use crate::pool_discovery::{
    NewPools, PoolDiscoveryReport, TokenCachePolicy, collect_seed_tokens,
    composed_venues_for_chain, is_canonical_hub_token, probe_factory_creations_to_seeds,
    reconstruct_seed_ref, resolve_chain_pendle_router, resolve_chain_univ4_state_view,
    resolve_discovered_tokens,
};
use crate::store::{
    AeroV2AuxDelta, BalancerAuxDelta, BalancerAuxParameters, ClmmTickNetAuxDelta, CurveNgAuxDelta,
    Erc4626AuxDelta, IndexerStore, PendleAuxDelta, PersistedDiscoveredPool,
    PersistedFactoryCreation, PoolRefreshMeta, ReversibleAuxiliaryDelta, StructuralSnapshotSwap,
};

/// Hydrates pair-discovered pools absent from the caller's pinned snapshot.
///
/// # Errors
///
/// Returns an error if the snapshots disagree on their block pin or hydration fails.
pub async fn hydrate_discovered_route_pools(
    client: &ErpcClient,
    header: &SnapshotHeader,
    registry: &ContractRegistry,
    store: Option<&IndexerStore>,
    snapshot: &mut PoolSnapshot,
    report: PoolDiscoveryReport,
) -> Result<(), IndexerError> {
    if snapshot.header.chain_id != header.chain.chain_id().0
        || snapshot.header.block_number != header.block_number
        || snapshot.header.block_hash.to_b256() != header.block_hash
        || report.chain != header.chain
        || report.scanned_to_block != header.block_number
    {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "pair discovery and snapshot must be pinned to the same block",
        )));
    }
    let mut seed_index = SnapshotSeedIndex::with_query_hint(report.pools.len());
    let mut pools = Vec::new();
    for seed in report.pools {
        if !seed_index.is_seed_indexed(snapshot, &seed)? {
            pools.push(seed);
        }
    }
    if pools.is_empty() {
        return Ok(());
    }
    let request = HydrationRequest {
        config: HydrationConfig::new(header.chain),
        strictness: HydrationStrictness::FailClosed,
        tokens: &report.tokens,
        pools: &pools,
        fee_caps: &report.fee_caps,
        registry: Some(registry),
    };
    let result =
        hydrate_pool_snapshot_with_store(client, header, &request, store, Some(&report.venue_meta))
            .await?;
    let addition = Arc::try_unwrap(result.snapshot).map_err(|_| {
        IndexerError::InvalidInput(Cow::Borrowed("new pair snapshot is unexpectedly shared"))
    })?;
    merge_hydrated_pools_into_snapshot(snapshot, addition)
}

/// Default maximum reorg rollback search depth (`SPEC-06 §3.5`: 128 unfinalized blocks).
pub const DEFAULT_MAX_REORG_DEPTH: u64 = 128;

/// Initial concurrent wave size when walking backwards for a reorg common ancestor so shallow
/// `1..=8`-block reorgs never over-fetch canonical headers.
const REORG_ANCESTOR_INITIAL_WAVE: usize = 8;

/// Subsequent concurrent wave size for deep reorg ancestor discovery once the initial shallow
/// wave misses.
const REORG_ANCESTOR_DEEP_WAVE: usize = 32;

/// Default block interval between crash-atomic `.rkyv` disk checkpoints during RPC delta sync.
///
/// Every block still commits atomically to `RedbJournal` immediately, and startup/reopen
/// reconciles any ahead-of-snapshot journal deltas seamlessly. Always clamped strictly below the
/// journal retention depth so journal pruning never overtakes the oldest required replay base.
pub const DEFAULT_SNAPSHOT_CHECKPOINT_CADENCE_BLOCKS: u64 = 32;

/// Maximum concurrent blocks prefetched ahead for read-only EIP-1898-pinned pool state refreshes
/// across all four refresh families during multi-block catch-up windows in [`DeltaSyncEngine`].
const BLOCK_REFRESH_PIPELINE_CONCURRENCY: usize = 16;

/// Controls which non-log-reconstructible pools (`CurveNg`, `Balancer`, `Pendle`, `ERC-4626`)
/// are re-queried via EIP-1898-pinned `Multicall3` during each synced block.
///
/// The `M10` rule: a snapshot that is published, or that can be recovered from disk, never carries
/// pinned state older than its own block. [`Self::EveryBlock`] and [`Self::PublishedBlockOnly`] both
/// keep it and differ only in what happens *between* two such snapshots. [`Self::TouchedByLogsOnly`]
/// does not keep it for a pool whose state changes without a log.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NonLogRefreshMode {
    /// Re-queries every non-log pool on every synced block (`M10` strict yield/donation parity,
    /// including blocks with zero emitted logs).
    #[default]
    EveryBlock,
    /// Only re-queries non-log pools whose contract address (or backing Balancer Vault address
    /// for Balancer pools, or SY token address for Pendle markets) emitted at least one canonical
    /// log (of any event topic) in the current block.
    TouchedByLogsOnly,
    /// Applies logs for every block but re-queries every pinned pool (non-log families, pool fees
    /// and extended AMMs) only at the blocks that become durable: the last block of the sync call
    /// and, in a longer catch-up, one block per snapshot checkpoint cadence. If one of the latter
    /// cannot be read, a slightly later block takes its place.
    ///
    /// Blocks in between are committed only together with the refreshed block that follows them, as
    /// log-only journal rows that a reorg rollback never stops at. A failed or cancelled refresh
    /// therefore drops those blocks and leaves the previous refreshed block published. Choose this
    /// mode for callers that only read the final snapshot; choose [`Self::EveryBlock`] when the
    /// journal must describe the pinned state of every single block.
    PublishedBlockOnly,
}

/// The contiguous canonical headers of a sync with the logs of each block.
type VerifiedBlocks = (Vec<SnapshotHeader>, BTreeMap<u64, Vec<Log>>);

/// What to do about a reorg that shows while headers and logs are fetched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OnFetchReorg {
    /// Roll back and let the caller start over from the common ancestor.
    Recover,
    Fail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiskCheckpointMode {
    WriteNow,
    Defer,
}

/// Configuration for [`DeltaSyncEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaSyncConfig {
    /// Initial `eth_getLogs` chunk width in blocks (halved automatically on `-32005`).
    pub initial_log_chunk_size: u64,
    /// Maximum ancestor search depth when unwinding a detected L1/L2 chain reorg.
    pub max_reorg_depth: u64,
}

impl Default for DeltaSyncConfig {
    fn default() -> Self {
        Self {
            initial_log_chunk_size: DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS,
            max_reorg_depth: DEFAULT_MAX_REORG_DEPTH,
        }
    }
}

/// Summary of an executed L1/L2 reorg rollback & recovery pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReorgRecoveryReport {
    /// Local tip block height prior to unwinding.
    pub rolled_back_from_block: u64,
    /// Verified canonical common ancestor height restored. After a
    /// [`NonLogRefreshMode::PublishedBlockOnly`] sync this is the newest common ancestor whose pinned
    /// state was refreshed, which can be below the fork point.
    pub common_ancestor_block: u64,
    /// Verified common ancestor canonical block hash.
    pub common_ancestor_hash: B256,
    /// Number of orphaned blocks unwound in reverse order.
    pub unwound_blocks: usize,
    /// Atomically committed post-rollback [`JournalGeneration`].
    pub generation: JournalGeneration,
}

/// Verified factory / singleton contract watched by [`DeltaSyncEngine`] for live pool-creation
/// events during incremental block sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WatchedFactory {
    /// Checksummed factory / singleton address.
    pub address: Address,
    /// Target `hpm-pool-state` family emitted by this factory.
    pub pool_kind: PoolKindTag,
}

/// Result of one incremental [`DeltaSyncEngine::sync_to_block`] or [`DeltaSyncEngine::sync_to_head`]
/// pass.
#[derive(Clone, Debug)]
pub struct DeltaSyncReport {
    /// Target EVM chain.
    pub chain: Chain,
    /// Starting block number before sync (after any reorg rollback).
    pub synced_from_block: u64,
    /// Final canonical block number published.
    pub synced_to_block: u64,
    /// Number of forward blocks applied.
    pub blocks_applied: usize,
    /// Total canonical non-removed event logs processed.
    pub logs_processed: usize,
    /// Number of `UniV2SoA` reversible updates recorded.
    pub uni_v2_updates: usize,
    /// Number of CLMM (`UniV3`/`AeroCL`/`UniV4`) reversible updates recorded.
    pub clmm_updates: usize,
    /// Number of reversible auxiliary pool updates applied (`AeroV2`, `CurveNg`, `Balancer`,
    /// `Pendle`, `Erc4626`, CLMM tick-net diffs, and pinned native pool refreshes).
    pub auxiliary_pool_updates: usize,
    /// Factory pool-creation events observed across synced blocks (also persisted in `IndexerStore`
    /// and automatically pruned on reorg rollback).
    pub factory_pool_creations: Vec<PersistedFactoryCreation>,
    /// Details of any L1/L2 reorg rollback performed during sync.
    pub reorg_recovery: Option<ReorgRecoveryReport>,
    /// Newly published crash-atomic `.rkyv` snapshot file path (if forward blocks advanced).
    pub published_snapshot_path: Option<PathBuf>,
    /// Active immutable `Arc<PoolSnapshot>` now published in [`IndexerStore`].
    pub snapshot: Arc<PoolSnapshot>,
}

impl DeltaSyncReport {
    fn without_forward_blocks(
        chain: Chain,
        snapshot: Arc<PoolSnapshot>,
        reorg_recovery: Option<ReorgRecoveryReport>,
    ) -> Self {
        let tip = snapshot.header.block_number;
        Self {
            chain,
            synced_from_block: tip,
            synced_to_block: tip,
            blocks_applied: 0,
            logs_processed: 0,
            uni_v2_updates: 0,
            clmm_updates: 0,
            auxiliary_pool_updates: 0,
            factory_pool_creations: Vec::new(),
            reorg_recovery,
            published_snapshot_path: None,
            snapshot,
        }
    }
}

/// Canonical factory pool-creation `topic0` event set spanning all factory-deployed AMM/market
/// families (`UniV2`, `AeroV2`, `UniV3`, `AeroCl`, `UniV4`, `CurveNg`, `Balancer`, `Pendle`).
#[must_use]
pub fn factory_creation_topic0s() -> Vec<B256> {
    vec![
        uni_v2_abi::PairCreated::SIGNATURE_HASH,
        solidly_v2_abi::PoolCreated::SIGNATURE_HASH,
        uni_v3_abi::PoolCreated::SIGNATURE_HASH,
        solidly_cl_abi::PoolCreated::SIGNATURE_HASH,
        uni_v4_abi::Initialize::SIGNATURE_HASH,
        crate::abi_ext::singleton_ext::infinity_cl::Initialize::SIGNATURE_HASH,
        crate::abi_ext::singleton_ext::infinity_bin::Initialize::SIGNATURE_HASH,
        crate::abi_ext::algebra_ext::Pool::SIGNATURE_HASH,
        tier2_abi::PlainPoolDeployed::SIGNATURE_HASH,
        curve_ng_ext::MetaPoolDeployed::SIGNATURE_HASH,
        balancer_ext::PoolRegistered::SIGNATURE_HASH,
        balancer_ext::PoolInitialized::SIGNATURE_HASH,
        balancer_ext::LOG_NEW_POOL::SIGNATURE_HASH,
        pendle_abi::CreateNewMarket::SIGNATURE_HASH,
    ]
}

/// Canonical delta-sync `topic0` event set covering all 9 `PoolKindTag` families.
///
/// Includes swap, sync, liquidity, deposit, withdraw, and factory pool-creation events across
/// `UniV2`, `AeroV2`, `UniV3`, `AeroCl`, `UniV4`, `CurveNg`, `Balancer`, `Pendle`, and `Erc4626`.
#[must_use]
pub fn delta_sync_topic0s() -> Vec<B256> {
    let mut topics = vec![
        // UniV2
        uni_v2_abi::Sync::SIGNATURE_HASH,
        uni_v2_abi::Swap::SIGNATURE_HASH,
        // AeroV2 / SolidlyV2
        solidly_v2_abi::Sync::SIGNATURE_HASH,
        solidly_v2_abi::Swap::SIGNATURE_HASH,
        // UniV3 / AeroCl
        uni_v3_abi::Swap::SIGNATURE_HASH,
        univ3_ext::Mint::SIGNATURE_HASH,
        univ3_ext::Burn::SIGNATURE_HASH,
        // UniV4
        uni_v4_abi::Swap::SIGNATURE_HASH,
        uni_v4_abi::ModifyLiquidity::SIGNATURE_HASH,
        // CurveNg
        tier2_abi::TokenExchange::SIGNATURE_HASH,
        curve_ng_ext::TokenExchangeUnderlying::SIGNATURE_HASH,
        curve_ng_ext::AddLiquidity::SIGNATURE_HASH,
        curve_ng_ext::RemoveLiquidity::SIGNATURE_HASH,
        curve_ng_ext::RemoveLiquidityOne::SIGNATURE_HASH,
        curve_ng_ext::RemoveLiquidityImbalance::SIGNATURE_HASH,
        curve_ng_ext::RampA::SIGNATURE_HASH,
        curve_ng_ext::ApplyNewFee::SIGNATURE_HASH,
        // Balancer V2 & V3
        balancer_ext::Swap::SIGNATURE_HASH,
        balancer_ext::PoolBalanceChanged::SIGNATURE_HASH,
        tier2_abi::Swap::SIGNATURE_HASH,
        balancer_ext::LiquidityAdded::SIGNATURE_HASH,
        balancer_ext::LiquidityRemoved::SIGNATURE_HASH,
        balancer_ext::AggregateSwapFeePercentageChanged::SIGNATURE_HASH,
        // Pendle
        pendle_abi::Swap::SIGNATURE_HASH,
        pendle_ext::Mint::SIGNATURE_HASH,
        pendle_ext::Burn::SIGNATURE_HASH,
        // ERC-4626
        erc4626_abi::Deposit::SIGNATURE_HASH,
        erc4626_abi::Withdraw::SIGNATURE_HASH,
    ];
    topics.extend(factory_creation_topic0s());
    topics.sort_unstable();
    topics.dedup();
    topics
}

/// Incremental log delta-sync & reorg-recovery coordinator over [`ErpcClient`] + [`IndexerStore`].
#[derive(Debug)]
pub struct DeltaSyncEngine<'a> {
    client: &'a ErpcClient,
    store: &'a IndexerStore,
    config: DeltaSyncConfig,
    non_log_refresh_mode: NonLogRefreshMode,
    watched_factories: Vec<WatchedFactory>,
    state_view_addr: Option<Address>,
    pendle_router_addr: Option<Address>,
    verified_venues: Vec<crate::pool_discovery::ComposedDiscoveryVenue>,
    allowlisted_v4_hooks: Vec<Address>,
    snapshot_checkpoint_cadence_blocks: u64,
}

impl<'a> DeltaSyncEngine<'a> {
    /// Creates a new [`DeltaSyncEngine`].
    #[must_use]
    pub const fn new(
        client: &'a ErpcClient,
        store: &'a IndexerStore,
        config: DeltaSyncConfig,
    ) -> Self {
        Self {
            client,
            store,
            config,
            non_log_refresh_mode: NonLogRefreshMode::EveryBlock,
            watched_factories: Vec::new(),
            state_view_addr: None,
            pendle_router_addr: None,
            verified_venues: Vec::new(),
            allowlisted_v4_hooks: Vec::new(),
            snapshot_checkpoint_cadence_blocks: DEFAULT_SNAPSHOT_CHECKPOINT_CADENCE_BLOCKS,
        }
    }

    /// Configures how frequently crash-atomic `.rkyv` snapshot files are written to disk during
    /// forward block sync (`1` = every block; default `32`). Structural factory admissions and
    /// reorg rollbacks always force an immediate disk checkpoint regardless of cadence.
    ///
    /// Under [`NonLogRefreshMode::PublishedBlockOnly`] this is also the planned run of blocks between
    /// two pinned refreshes, 56 at most. A run may get 8 blocks longer if its last block is unreadable.
    #[must_use]
    pub const fn with_snapshot_checkpoint_cadence_blocks(mut self, cadence: u64) -> Self {
        self.snapshot_checkpoint_cadence_blocks = cadence;
        self
    }

    /// Configures how non-log pools (`CurveNg`, `Balancer`, `Pendle`, `ERC-4626`) are refreshed
    /// per synced block. Defaults to [`NonLogRefreshMode::EveryBlock`].
    #[must_use]
    pub const fn with_non_log_refresh_mode(mut self, mode: NonLogRefreshMode) -> Self {
        self.non_log_refresh_mode = mode;
        self
    }

    /// Configures verified factory/singleton addresses whose pool-creation logs are decoded,
    /// probed & hydrated into the active [`PoolSnapshot`] + [`IndexerStore`], reported in
    /// [`DeltaSyncReport::factory_pool_creations`], and rolled back cleanly on L1/L2 reorgs.
    #[must_use]
    pub fn with_watched_factories(mut self, factories: Vec<WatchedFactory>) -> Self {
        self.watched_factories = factories;
        self
    }

    /// Sets the explicit allowlist used when admitting newly initialized Uniswap v4 pools.
    #[must_use]
    pub fn with_v4_hook_allowlist(mut self, hooks: Vec<Address>) -> Self {
        self.allowlisted_v4_hooks = hooks;
        self
    }

    /// Populates watched factories (and chain `StateView` / Pendle router addresses for live
    /// incremental hydration) from manifest and verified AMM deployments via
    /// [`composed_venues_for_chain`].
    #[must_use]
    pub fn with_registry_factories(mut self, registry: &ContractRegistry, chain: Chain) -> Self {
        self.verified_venues = composed_venues_for_chain(registry, chain);
        let mut factories = BTreeMap::new();
        for venue in &self.verified_venues {
            factories
                .entry(venue.factory_or_vault)
                .or_insert(venue.pool_kind);
        }
        self.watched_factories = factories
            .into_iter()
            .map(|(address, pool_kind)| WatchedFactory { address, pool_kind })
            .collect();
        self.state_view_addr = resolve_chain_univ4_state_view(registry, chain);
        self.pendle_router_addr = resolve_chain_pendle_router(registry, chain);
        self
    }

    /// Sets the Pendle router of `chain` from the manifest, as [`Self::with_registry_factories`]
    /// does, without watching any factory.
    #[must_use]
    pub fn with_registry_pendle_router(
        mut self,
        registry: &ContractRegistry,
        chain: Chain,
    ) -> Self {
        self.pendle_router_addr = resolve_chain_pendle_router(registry, chain);
        self
    }

    /// Synchronizes the active snapshot for `chain` up to the latest canonical block head,
    /// automatically unwinding any detected parent-hash divergence via `redb` rollback.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] if no baseline snapshot exists, RPC fails, or reorg depth exceeds
    /// the retained journal window.
    pub async fn sync_to_head(&self, chain: Chain) -> Result<DeltaSyncReport, IndexerError> {
        let head = self
            .client
            .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
            .await?;
        self.sync_to_block(chain, head.block_number).await
    }

    /// Synchronizes the active snapshot for `chain` up to `target_block` (inclusive), handling
    /// parent-hash reorgs atomically via `plan_rollback_to_block` + `rollback_snapshot_to_block`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on missing baseline snapshot, transport failure, deep reorg, or
    /// journal/snapshot integrity violation.
    #[expect(
        clippy::too_many_lines,
        reason = "keeps the canonical block and factory watch lifecycle together"
    )]
    pub async fn sync_to_block(
        &self,
        chain: Chain,
        target_block: u64,
    ) -> Result<DeltaSyncReport, IndexerError> {
        // Strictly serialize reconciliation, reorg rollback, and per-block commits per chain (`R2-M3`).
        let chain_lock = self.store.chain_sync_lock(chain);
        let _chain_guard = chain_lock.lock().await;
        self.store
            .retain_journal_for_reorg_depth(chain, self.config.max_reorg_depth);

        // Reconcile any ahead-of-snapshot committed journal deltas first (`M8` / `R2-M3`).
        let active = self
            .store
            .reconcile_snapshot_with_journal(chain)?
            .ok_or(IndexerError::MissingActiveSnapshot(chain))?;
        // Seed baseline header into RedbJournal if this is the very first sync after hydration.
        self.ensure_baseline_journaled(chain, &active)?;
        self.store.discard_unjournaled_records(chain)?;

        let diverged = self.tip_diverged(chain, &active).await?;
        if !diverged
            && target_block <= active.header.block_number
            && self.store.is_still_active(chain, &active)
        {
            return Ok(DeltaSyncReport::without_forward_blocks(chain, active, None));
        }

        // Header and log reads can stall or fail. Keep the reconciled snapshot
        // shared until a rollback or forward application needs a private copy.
        let mut working = Arc::clone(&active);
        let mut reorg_recovery = if diverged {
            Some(
                self.rollback_to_common_ancestor(chain, Arc::make_mut(&mut working))
                    .await?,
            )
        } else {
            None
        };
        if target_block <= working.header.block_number {
            // Publish the rollback or restore the reconciled baseline if a writer replaced it.
            let published = self
                .store
                .set_active_snapshot_in_memory(chain, Arc::unwrap_or_clone(working))?;
            return Ok(DeltaSyncReport::without_forward_blocks(
                chain,
                published,
                reorg_recovery,
            ));
        }

        // Pin canonical contiguous headers FIRST, fetch logs AFTER, and verify canonicality
        // + exact log blockHash parity before applying a single block (`M9`).
        //
        // A reorg found on the way is unwound, and then everything that says which logs to fetch is
        // rebuilt: the abandoned branch may have watched other factories than the new one.
        let mut on_reorg = OnFetchReorg::Recover;
        let (factory_watch, mut refresh_meta, mut lookup, headers, mut logs_by_block) = loop {
            let factory_watch = self.factory_watch(chain, &working).await?;
            let refresh_meta = self.store.load_all_refresh_meta(chain)?;
            let lookup = PoolAddressLookup::from_snapshot(
                &working,
                &refresh_meta,
                &factory_watch.factories,
            )?;
            let fetched = self
                .fetch_verified_headers_and_logs(
                    chain,
                    &mut working,
                    &lookup,
                    target_block,
                    on_reorg,
                    &mut reorg_recovery,
                )
                .await?;
            if let Some((headers, logs_by_block)) = fetched {
                break (factory_watch, refresh_meta, lookup, headers, logs_by_block);
            }
            on_reorg = OnFetchReorg::Fail;
        };

        let mut working = Arc::unwrap_or_clone(working);
        if self.non_log_refresh_mode == NonLogRefreshMode::PublishedBlockOnly {
            return Box::pin(self.sync_published_windows(
                chain,
                working,
                lookup,
                refresh_meta,
                &factory_watch,
                &headers,
                logs_by_block,
                reorg_recovery,
            ))
            .await;
        }

        let synced_from_block = working.header.block_number;
        let mut blocks_applied: usize = 0;
        let mut logs_processed: usize = 0;
        let mut uni_v2_updates: usize = 0;
        let mut clmm_updates: usize = 0;
        let mut auxiliary_pool_updates: usize = 0;
        let mut factory_pool_creations: Vec<PersistedFactoryCreation> = Vec::new();
        let mut last_snapshot_path: Option<PathBuf> = None;
        let max_safe_cadence = self.config.max_reorg_depth.clamp(1, 64);
        let cadence = self
            .snapshot_checkpoint_cadence_blocks
            .clamp(1, max_safe_cadence);
        let has_disk_base = self.store.latest_snapshot_path(chain).is_file();
        let mut last_disk_checkpoint_block = if has_disk_base {
            Some(working.header.block_number)
        } else {
            None
        };

        let mut pending_batch = PendingSyncBatch::default();
        // Log updates never change which pool families require pinned reads. Recheck
        // after a factory admission. A single-block sync already checks each family
        // during its inline refresh, so avoid a separate scan there.
        let mut needs_refresh = headers.len() == 1 || has_any_pinned_refresh_pools(&working);
        let mut win_start: usize = 0;
        while win_start < headers.len() {
            let win_end = win_start
                .saturating_add(BLOCK_REFRESH_PIPELINE_CONCURRENCY)
                .min(headers.len());
            let window_headers = headers.get(win_start..win_end).unwrap_or(&[]);

            // Only prefetch across a window when `window_headers.len() > 1` so single-block tip
            // sync incurs zero extra task overhead. Each slot holds its own `Result` so an RPC
            // failure on block `k > 0` never aborts earlier valid blocks `0..k`.
            let did_prefetch = window_headers.len() > 1 && needs_refresh;
            let mut prefetched_window: Vec<Option<Result<PrefetchedBlockRefresh, IndexerError>>> =
                if did_prefetch {
                    self.prefetch_block_window(
                        &working,
                        window_headers,
                        &logs_by_block,
                        &refresh_meta,
                    )
                    .await
                    .into_iter()
                    .map(Some)
                    .collect()
                } else {
                    (0..window_headers.len()).map(|_| None).collect()
                };

            // Fail-closed post-prefetch canonicality barrier: even if an archive node still serves
            // state for orphaned EIP-1898 `blockHash` pins during a mid-window reorg, verifying
            // `win_tip` live proves every ancestor in this cryptographically linked window is
            // still canonical BEFORE applying a single prefetched block!
            if did_prefetch
                && let Some(win_tip) = window_headers.last()
                && let Err(err) = self.client.verify_header_canonical(win_tip).await
            {
                let _ = self.flush_pending_sync_batch(
                    chain,
                    &working,
                    &factory_watch.factories,
                    &mut pending_batch,
                );
                return Err(IndexerError::Rpc(err));
            }

            let mut next_win_start = win_end;
            for (offset, hdr) in window_headers.iter().enumerate() {
                let idx = win_start.saturating_add(offset);
                let block_logs = logs_by_block
                    .get(&hdr.block_number)
                    .map_or(&[][..], Vec::as_slice);
                let blocks_since_disk = last_disk_checkpoint_block
                    .map_or(u64::MAX, |prev| hdr.block_number.saturating_sub(prev));
                let checkpoint_mode = if cadence <= 1
                    || hdr.block_number.rem_euclid(cadence) == 0
                    || blocks_since_disk >= cadence
                {
                    DiskCheckpointMode::WriteNow
                } else {
                    DiskCheckpointMode::Defer
                };
                let prefetched = match prefetched_window.get_mut(offset).and_then(Option::take) {
                    Some(Ok(ready)) => Some(ready),
                    Some(Err(err)) => {
                        let _ = self.flush_pending_sync_batch(
                            chain,
                            &working,
                            &factory_watch.factories,
                            &mut pending_batch,
                        );
                        return Err(err);
                    }
                    // None triggers inline refresh. When the snapshot has only log-driven
                    // pools, the four refreshes would all return empty results.
                    None if !needs_refresh => Some(PrefetchedBlockRefresh::default()),
                    None => None,
                };
                let (counts, block_creations, new_watch_addrs, snap_path) =
                    match Box::pin(self.apply_and_journal_single_block(
                        chain,
                        &mut working,
                        &lookup,
                        hdr,
                        block_logs,
                        &factory_watch,
                        &mut refresh_meta,
                        checkpoint_mode,
                        prefetched,
                        &mut pending_batch,
                    ))
                    .await
                    {
                        Ok(res) => res,
                        Err(err) => {
                            let _ = self.flush_pending_sync_batch(
                                chain,
                                &working,
                                &factory_watch.factories,
                                &mut pending_batch,
                            );
                            return Err(err);
                        }
                    };
                blocks_applied = blocks_applied.saturating_add(1);
                if let Some(logs) = logs_by_block.remove(&hdr.block_number) {
                    logs_processed = logs_processed.saturating_add(logs.len());
                }
                uni_v2_updates = uni_v2_updates.saturating_add(counts.uni_v2);
                clmm_updates = clmm_updates.saturating_add(counts.clmm);
                auxiliary_pool_updates = auxiliary_pool_updates.saturating_add(counts.auxiliary);
                factory_pool_creations.extend(block_creations);
                if let Some(path) = snap_path {
                    last_disk_checkpoint_block = Some(hdr.block_number);
                    last_snapshot_path = Some(path);
                }

                if !new_watch_addrs.is_empty() {
                    self.flush_pending_sync_batch(
                        chain,
                        &working,
                        &factory_watch.factories,
                        &mut pending_batch,
                    )?;
                    // Rebuild O(1) pool address lookup immediately so subsequent blocks in this
                    // sync pass dispatch swaps/syncs on newly created & hydrated pools, and
                    // discard any prefetched responses from the old pool topology.
                    lookup = PoolAddressLookup::from_snapshot(
                        &working,
                        &refresh_meta,
                        &factory_watch.factories,
                    )?;
                    if let Some(remaining_headers) = headers.get(idx.saturating_add(1)..)
                        && !remaining_headers.is_empty()
                    {
                        self.fetch_and_merge_new_pool_logs(
                            chain,
                            remaining_headers,
                            &lookup,
                            &new_watch_addrs,
                            &mut logs_by_block,
                        )
                        .await?;
                    }
                    needs_refresh = has_any_pinned_refresh_pools(&working);
                    next_win_start = idx.saturating_add(1);
                    break;
                }
            }
            win_start = next_win_start;
        }
        self.flush_pending_sync_batch(
            chain,
            &working,
            &factory_watch.factories,
            &mut pending_batch,
        )?;
        self.save_lost_pendle_routers(chain, &working, &refresh_meta)?;

        let published_arc = self.store.set_active_snapshot_in_memory(chain, working)?;
        Ok(DeltaSyncReport {
            chain,
            synced_from_block,
            synced_to_block: published_arc.header.block_number,
            blocks_applied,
            logs_processed,
            uni_v2_updates,
            clmm_updates,
            auxiliary_pool_updates,
            factory_pool_creations,
            reorg_recovery,
            published_snapshot_path: last_snapshot_path,
            snapshot: published_arc,
        })
    }

    async fn factory_watch(
        &self,
        chain: Chain,
        snapshot: &PoolSnapshot,
    ) -> Result<FactoryWatch, IndexerError> {
        let mut venues = Vec::from(self.verified_venues.as_slice());
        let mut factories: BTreeMap<_, _> = self
            .watched_factories
            .iter()
            .map(|watch| (watch.address, watch.pool_kind))
            .collect();
        if !venues.is_empty() {
            let header = SnapshotHeader {
                chain,
                block_number: snapshot.header.block_number,
                block_hash: snapshot.header.block_hash.to_b256(),
                parent_hash: snapshot.header.parent_hash.to_b256(),
                state_root: snapshot.header.state_root.to_b256(),
                timestamp: snapshot.header.timestamp,
                base_fee_per_gas: 0,
                excess_blob_gas: None,
                prevrandao: None,
            };
            let registered = venues.len();
            crate::pool_discovery::expand_dynamic_registries(self.client, &header, &mut venues)
                .await?;
            crate::pool_discovery::record_registry_parents(self.store, &header, &venues)?;
            for venue in venues.iter().skip(registered) {
                factories
                    .entry(venue.factory_or_vault)
                    .or_insert(venue.pool_kind);
            }
        }
        let factories = factories
            .into_iter()
            .map(|(address, pool_kind)| WatchedFactory { address, pool_kind })
            .collect();
        Ok(FactoryWatch { factories, venues })
    }

    /// Fetches the canonical headers after `working` and their logs. Returns `None` after rolling
    /// `working` back to a common ancestor: `lookup` then belongs to the abandoned branch.
    #[expect(
        clippy::too_many_lines,
        reason = "pins canonical headers, splits TouchedByLogsOnly non-log emitters from topic-filtered pools, and verifies log parity"
    )]
    async fn fetch_verified_headers_and_logs(
        &self,
        chain: Chain,
        working: &mut Arc<PoolSnapshot>,
        lookup: &PoolAddressLookup,
        target_block: u64,
        on_reorg: OnFetchReorg,
        reorg_recovery: &mut Option<ReorgRecoveryReport>,
    ) -> Result<Option<VerifiedBlocks>, IndexerError> {
        let from_block = working
            .header
            .block_number
            .checked_add(1)
            .ok_or(IndexerError::Overflow("block number overflow"))?;
        if from_block > target_block {
            return Ok(Some((Vec::new(), BTreeMap::new())));
        }

        // 1. Pin contiguous canonical SnapshotHeaders FIRST (`M9`) in bounded concurrent
        //    batches, preserving exact block order and verifying local parent-hash linkage.
        let (headers, parent_mismatch) = fetch_contiguous_headers(
            self.client,
            chain,
            from_block,
            target_block,
            working.header.block_hash.to_b256(),
        )
        .await?;

        if let Some((blk, exp_parent, obs_parent)) = parent_mismatch {
            if on_reorg == OnFetchReorg::Recover {
                let recovery = self
                    .rollback_to_common_ancestor(chain, Arc::make_mut(working))
                    .await?;
                *reorg_recovery = Some(recovery);
                return Ok(None);
            }
            return Err(IndexerError::PoolState(
                hpm_pool_state::PoolStateError::ParentHashMismatch {
                    block_number: blk,
                    expected_parent: B256Bytes::from(exp_parent),
                    observed_parent: B256Bytes::from(obs_parent),
                },
            ));
        }

        // 2. Fetch logs AFTER canonical headers are pinned.
        let raw_logs = match self.non_log_refresh_mode {
            NonLogRefreshMode::EveryBlock | NonLogRefreshMode::PublishedBlockOnly => {
                let watched = lookup.watched_addresses();
                if watched.is_empty() {
                    Vec::new()
                } else {
                    let mut scan_req = LogScanRequest::new(chain, from_block, target_block);
                    scan_req.initial_chunk_size = self.config.initial_log_chunk_size.max(1);
                    scan_req.addresses = watched;
                    scan_req.topics[0] = Some(delta_sync_topic0s());
                    self.client.get_logs_adaptive(&scan_req).await?
                }
            }
            NonLogRefreshMode::TouchedByLogsOnly => {
                // Non-log emitters (CurveNg, Balancer pools/vaults, Pendle markets/SY tokens,
                // ERC-4626 vaults) can mutate state via arbitrary events outside
                // `delta_sync_topic0s()` (e.g., ERC-4626 strategy-report events or Pendle SY
                // yield accrual). Scan those emitters without a `topic0` filter while keeping
                // the `delta_sync_topic0s()` filter for purely log-reconstructible addresses.
                let non_log_addrs = lookup.non_log_emitter_addresses();
                let log_only_addrs = lookup.log_only_watched_addresses();
                let log_only_fut = async {
                    if log_only_addrs.is_empty() {
                        Ok(Vec::new())
                    } else {
                        let mut scan_req = LogScanRequest::new(chain, from_block, target_block);
                        scan_req.initial_chunk_size = self.config.initial_log_chunk_size.max(1);
                        scan_req.addresses = log_only_addrs;
                        scan_req.topics[0] = Some(delta_sync_topic0s());
                        self.client.get_logs_adaptive(&scan_req).await
                    }
                };
                let non_log_fut = async {
                    if non_log_addrs.is_empty() {
                        Ok(Vec::new())
                    } else {
                        let mut scan_req = LogScanRequest::new(chain, from_block, target_block);
                        scan_req.initial_chunk_size = self.config.initial_log_chunk_size.max(1);
                        scan_req.addresses = non_log_addrs;
                        scan_req.topics[0] = None;
                        self.client.get_logs_adaptive(&scan_req).await
                    }
                };
                let (mut combined, mut non_log_logs) = tokio::try_join!(log_only_fut, non_log_fut)?;
                combined.append(&mut non_log_logs);
                combined
            }
        };
        let logs_by_block = group_canonical_logs_by_block(raw_logs);

        // 3. Re-verify the range tip is STILL canonical AFTER `get_logs_adaptive` (because
        //    `headers[i].parent_hash == headers[i-1].block_hash` was verified cryptographically
        //    in Step 1, canonicality of the tip guarantees every ancestor in the range is
        //    still canonical), then verify EVERY returned log carries exact `Some(hdr.block_hash)` (`M9`).
        let mut post_scan_reorg: Option<(B256, B256)> = None;
        if let Some(tip) = headers.last() {
            match self.client.verify_header_canonical(tip).await {
                Ok(()) => {}
                Err(hpm_rpc::RpcError::ReorgDetected {
                    expected, observed, ..
                }) => {
                    post_scan_reorg = Some((expected, observed));
                }
                Err(err) => return Err(IndexerError::Rpc(err)),
            }
        }
        if post_scan_reorg.is_none() {
            verify_logs_match_headers(chain, &headers, &logs_by_block)?;
        }

        if let Some((expected, observed)) = post_scan_reorg {
            if on_reorg == OnFetchReorg::Recover {
                if self.tip_diverged(chain, working).await? {
                    *reorg_recovery = Some(
                        self.rollback_to_common_ancestor(chain, Arc::make_mut(working))
                            .await?,
                    );
                }
                return Ok(None);
            }
            return Err(IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                chain,
                expected,
                observed,
            }));
        }

        Ok(Some((headers, logs_by_block)))
    }

    fn ensure_baseline_journaled(
        &self,
        chain: Chain,
        snapshot: &PoolSnapshot,
    ) -> Result<(), IndexerError> {
        if self.store.journal().latest_block(chain)?.is_some() {
            return Ok(());
        }
        let baseline_hdr = BlockHeaderRecord {
            block_number: snapshot.header.block_number,
            block_hash: snapshot.header.block_hash,
            parent_hash: snapshot.header.parent_hash,
            state_root: snapshot.header.state_root,
            timestamp: snapshot.header.timestamp,
            base_fee_per_gas: 0,
        };
        let baseline_delta = ReversibleBlockDelta {
            block_number: snapshot.header.block_number,
            block_hash: snapshot.header.block_hash,
            parent_hash: snapshot.header.parent_hash,
            uni_v2_deltas: Vec::new(),
            clmm_deltas: Vec::new(),
        };
        let baseline_aux = ReversibleAuxiliaryDelta {
            block_number: snapshot.header.block_number,
            block_hash: snapshot.header.block_hash,
            aero_v2_deltas: Vec::new(),
            erc4626_deltas: Vec::new(),
            clmm_tick_net_deltas: Vec::new(),
            curve_ng_deltas: Vec::new(),
            balancer_deltas: Vec::new(),
            pendle_deltas: Vec::new(),
            extended_pool_deltas: Vec::new(),
            structural_swap: None,
        };
        self.store.append_block_delta_atomic(
            chain,
            baseline_hdr,
            &baseline_delta,
            &baseline_aux,
        )?;
        Ok(())
    }

    async fn tip_diverged(
        &self,
        chain: Chain,
        snapshot: &PoolSnapshot,
    ) -> Result<bool, IndexerError> {
        let local_tip_num = snapshot.header.block_number;
        let local_tip_hash = snapshot.header.block_hash.to_b256();
        let canonical_at_tip = self
            .client
            .fetch_snapshot_header(chain, BlockNumberOrTag::Number(local_tip_num))
            .await;

        match canonical_at_tip {
            Ok(hdr) => Ok(hdr.block_hash != local_tip_hash),
            Err(hpm_rpc::RpcError::BlockNotFound { .. }) => Ok(true),
            Err(err) => Err(IndexerError::Rpc(err)),
        }
    }

    async fn find_common_ancestor_in_journal(
        &self,
        chain: Chain,
        local_tip: u64,
        min_search: u64,
    ) -> Result<Option<(u64, B256)>, IndexerError> {
        // Load every journaled header in `[min_search..=local_tip]` in ONE `redb` range scan and
        // inspect strictly in descending block order (skipping missing journal heights identically
        // to per-block `block_header` lookups).
        let mut local_headers = self
            .store
            .journal()
            .block_headers_range(chain, min_search, local_tip)?;
        local_headers.reverse();

        let mut offset = 0_usize;
        while offset < local_headers.len() {
            let wave_len = if offset == 0 {
                REORG_ANCESTOR_INITIAL_WAVE
            } else {
                REORG_ANCESTOR_DEEP_WAVE
            };
            let end = offset.saturating_add(wave_len).min(local_headers.len());
            let Some(wave) = local_headers.get(offset..end) else {
                break;
            };
            let heights: Vec<u64> = wave.iter().map(|hdr| hdr.block_number).collect();
            let remote_headers = self
                .client
                .fetch_snapshot_headers_by_number(chain, &heights)
                .await
                .map_err(IndexerError::Rpc)?;

            if remote_headers.len() != wave.len() {
                return Err(IndexerError::Rpc(hpm_rpc::RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getBlockByNumber",
                    detail: format!(
                        "header wave count mismatch: requested {}, received {}",
                        wave.len(),
                        remote_headers.len()
                    ),
                }));
            }

            // Enforce exact descending precedence: a match on a higher block returns immediately
            // before inspecting errors on lower blocks, while an error on a higher block fails
            // closed before considering lower blocks.
            for (local_hdr, remote_res) in wave.iter().zip(remote_headers) {
                match remote_res {
                    Ok(Some(canonical_hdr)) => {
                        if canonical_hdr.block_number != local_hdr.block_number {
                            return Err(IndexerError::Rpc(
                                hpm_rpc::RpcError::BlockContextMismatch {
                                    chain,
                                    block: local_hdr.block_number,
                                    detail: "reorg ancestor header height mismatch",
                                },
                            ));
                        }
                        if canonical_hdr.block_hash == local_hdr.block_hash.to_b256() {
                            return Ok(Some((local_hdr.block_number, canonical_hdr.block_hash)));
                        }
                    }
                    Ok(None) => {}
                    Err(err) => return Err(IndexerError::Rpc(err)),
                }
            }
            offset = end;
        }
        Ok(None)
    }

    async fn rollback_to_common_ancestor(
        &self,
        chain: Chain,
        working: &mut PoolSnapshot,
    ) -> Result<ReorgRecoveryReport, IndexerError> {
        let local_tip = working.header.block_number;
        let min_search = local_tip.saturating_sub(self.config.max_reorg_depth);
        let found_ancestor = self
            .find_common_ancestor_in_journal(chain, local_tip, min_search)
            .await?;

        let Some((ancestor_block, ancestor_hash)) = found_ancestor else {
            return Err(IndexerError::DeepReorgBeyondJournal {
                chain,
                local_tip,
                max_depth: self.config.max_reorg_depth,
            });
        };

        // Unwinding to a log-only journal row would restore pinned state older than that block. Stop
        // at the refreshed ancestor below it instead: its state is exact and needs no RPC, and the
        // blocks above it are simply synced again.
        let Some((ancestor_block, ancestor_hash)) =
            self.refreshed_ancestor(chain, ancestor_block, ancestor_hash)?
        else {
            return Err(IndexerError::DeepReorgBeyondJournal {
                chain,
                local_tip,
                max_depth: self.config.max_reorg_depth,
            });
        };

        let ancestor_bytes = B256Bytes::from(ancestor_hash);
        // Validate unwind plan (primary + mandatory atomic aux rows) non-destructively first (`R2-M3`).
        let unwound_blocks = self.store.journal().validate_rollback_to_block_with_aux(
            chain,
            ancestor_block,
            ancestor_bytes,
        )?;
        tracing::warn!(
            %chain,
            rolled_back_from = local_tip,
            common_ancestor = ancestor_block,
            unwound_blocks,
            "L1/L2 chain reorg detected — executing single-txn crash-atomic redb/rkyv rollback"
        );

        // Cutting the journal and purging the records of the cut blocks are two transactions. The
        // marker makes the next sync or the next open finish the purge if this one stops between.
        self.store.mark_unjournaled_records(chain)?;
        let (generation, unwound) = self
            .store
            .journal()
            .rollback_snapshot_to_block_per_block_with_aux(
                chain,
                working,
                ancestor_block,
                ancestor_bytes,
                self.store.snapshot_dir(),
                |staged, blk_num, raw| {
                    let aux = IndexerStore::decode_auxiliary_delta_bytes(raw).map_err(|e| {
                        hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                            "decode atomic aux delta for block {blk_num}: {e}"
                        ))
                    })?;
                    if aux.block_number != blk_num {
                        return Err(hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                            "atomic aux delta block_number {} != key {blk_num}",
                            aux.block_number
                        )));
                    }
                    apply_reverse_auxiliary_deltas(staged, std::slice::from_ref(&aux)).map_err(
                        |e| {
                            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                                "reverse atomic aux delta application failed: {e}"
                            ))
                        },
                    )
                },
            )?;
        #[cfg(test)]
        self.store.storage_step()?;
        settle_all_eligibility(working);

        // Update `latest-chain-{cid}.rkyv` immediately after rollback AND purge reorged
        // history/timestamp/checkpoint/watermark caches from `ancestor_block + 1`!
        let _ = self.store.write_snapshot_files(chain, working)?;
        self.store.discard_unjournaled_records(chain)?;

        Ok(ReorgRecoveryReport {
            rolled_back_from_block: local_tip,
            common_ancestor_block: ancestor_block,
            common_ancestor_hash: ancestor_hash,
            unwound_blocks: unwound.len(),
            generation,
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "applies primary/aux block deltas, refreshes non-log/extended pools, hydrates live factory creations, and commits/batches atomically"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "threads borrowed lookup, header, logs, factory watch, refresh metadata, prefetch, and batch state without extra redb transactions"
    )]
    async fn apply_and_journal_single_block(
        &self,
        chain: Chain,
        working: &mut PoolSnapshot,
        lookup: &PoolAddressLookup,
        header: &SnapshotHeader,
        logs: &[Log],
        factory_watch: &FactoryWatch,
        refresh_meta: &mut HashMap<Address, PoolRefreshMeta>,
        checkpoint_mode: DiskCheckpointMode,
        prefetched_block: Option<PrefetchedBlockRefresh>,
        pending_batch: &mut PendingSyncBatch,
    ) -> Result<
        (
            BlockApplyCounts,
            Vec<PersistedFactoryCreation>,
            Vec<Address>,
            Option<PathBuf>,
        ),
        IndexerError,
    > {
        // Guard against torn or unpinned eth_getLogs reads across an in-flight reorg (`M9`).
        for log in logs {
            if log.block_hash != Some(header.block_hash) {
                return Err(IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain,
                    expected: header.block_hash,
                    observed: log.block_hash.unwrap_or(B256::ZERO),
                }));
            }
        }

        let (delta, mut aux_delta, factory_creations) =
            build_block_delta(working, lookup, header, logs)?;
        let pre_block_snapshot_rkyv = if factory_creations.is_empty() {
            None
        } else {
            Some(working.to_rkyv_bytes()?.into_vec())
        };
        // Reuse the pipelined multi-block prefetch when present. A single-block tip sync reads the
        // four independent refresh families concurrently right here (`M10`).
        let refreshed = match prefetched_block {
            Some(prefetched) => prefetched,
            None => {
                self.prefetch_all_block_refreshes_pinned(working, header, logs, refresh_meta)
                    .await?
            }
        };
        let refreshed = decode_refresh(working, header, refreshed)?;
        let counts = apply_block(working, header, &delta, &mut aux_delta, Some(refreshed))?;

        let hdr_record = BlockHeaderRecord {
            block_number: header.block_number,
            block_hash: B256Bytes::from(header.block_hash),
            parent_hash: B256Bytes::from(header.parent_hash),
            state_root: B256Bytes::from(header.state_root),
            timestamp: header.timestamp,
            base_fee_per_gas: header.base_fee_per_gas,
        };

        // Fast path: non-factory-creation block without structural swap. Buffer journal + meta
        // writes so multi-block catch-up windows amortize `fdatasync` into one atomic journal
        // transaction + one atomic meta transaction per flush boundary, strictly flushing BEFORE
        // any disk checkpoint, factory creation block, error exit, or final snapshot publish.
        if factory_creations.is_empty() {
            pending_batch
                .journal_entries
                .push((hdr_record, delta, aux_delta));
            pending_batch.headers.push(*header);
            pending_batch.max_safe_watermark_block = Some(header.block_number);

            let snap_path = if matches!(checkpoint_mode, DiskCheckpointMode::WriteNow) {
                self.flush_pending_sync_batch(
                    chain,
                    working,
                    &factory_watch.factories,
                    pending_batch,
                )?;
                Some(self.store.write_snapshot_files(chain, working)?)
            } else {
                None
            };
            return Ok((counts, Vec::new(), Vec::new(), snap_path));
        }

        // Flush all prior buffered blocks before committing a factory-creation block so M8/R2-M3
        // crash-safety ordering stays strictly identical.
        self.flush_pending_sync_batch(chain, working, &factory_watch.factories, pending_batch)?;

        // Hydration already caches what it learns about the new tokens, so mark the records of this
        // block as unjournaled first.
        self.store.mark_unjournaled_records(chain)?;

        // Live fail-closed hydration of newly created factory pools: merge into `working`, persist
        // into `DISCOVERED_POOL_SEEDS_TABLE`, and record an exact reversible `StructuralSnapshotSwap`
        // so L1/L2 reorgs unwind newly added pools inductively without advancing factory watermarks
        // past any unhydrated creation.
        let live_hyd = Box::pin(self.hydrate_and_merge_factory_creations(
            chain,
            working,
            header,
            NewPools::of_block(&factory_creations),
            &factory_watch.venues,
            refresh_meta,
        ))
        .await?;

        // Crash-safe atomic commit order (`M8` / `R2-M3` / Wave-7b):
        // 1. Durably persist the creation events (watermark blockers), the discovered pools and their
        //    router and vault bindings BEFORE committing the journal block. A crash after the journal
        //    commit can then neither drop a watermark blocker nor restore a pool that no later
        //    refresh can read. A crash before it leaves records the next sync drops again.
        // 2. Commit `(hdr_record, delta, aux_delta)` atomically inside ONE `RedbJournal` write txn
        //    so primary and auxiliary rollback data can NEVER tear or be truncated concurrently.
        // 3. Durably write `.rkyv` snapshot files per block (if crash precedes step 3, startup
        //    and retry reconcile ahead-of-snapshot journal deltas seamlessly!).
        self.store.record_unjournaled_creations(
            chain,
            &factory_creations,
            &live_hyd.hydrated_seeds,
            &live_hyd.hydrated_pool_seeds,
        )?;
        if live_hyd.hydrated_seeds.is_empty() {
            self.store
                .append_block_delta_atomic(chain, hdr_record, &delta, &aux_delta)?;
        } else {
            let pre_bytes = pre_block_snapshot_rkyv.ok_or(IndexerError::InvalidInput(
                Cow::Borrowed("missing pre-block snapshot archive for structural factory swap"),
            ))?;
            let post_bytes = working.to_rkyv_bytes()?.into_vec();
            let swap_delta = ReversibleBlockDelta {
                block_number: header.block_number,
                block_hash: B256Bytes::from(header.block_hash),
                parent_hash: B256Bytes::from(header.parent_hash),
                uni_v2_deltas: Vec::new(),
                clmm_deltas: Vec::new(),
            };
            let swap_aux = ReversibleAuxiliaryDelta {
                block_number: header.block_number,
                block_hash: B256Bytes::from(header.block_hash),
                aero_v2_deltas: Vec::new(),
                erc4626_deltas: Vec::new(),
                clmm_tick_net_deltas: Vec::new(),
                curve_ng_deltas: Vec::new(),
                balancer_deltas: Vec::new(),
                pendle_deltas: Vec::new(),
                extended_pool_deltas: Vec::new(),
                structural_swap: Some(StructuralSnapshotSwap {
                    pre_block_snapshot_rkyv: pre_bytes,
                    post_block_snapshot_rkyv: post_bytes,
                }),
            };
            self.store
                .append_block_delta_atomic(chain, hdr_record, &swap_delta, &swap_aux)?;
            refresh_meta.extend(crate::store::refresh_meta_from_seeds(
                &live_hyd.hydrated_pool_seeds,
            ));
        }
        let watermark_updates = self.compute_safe_factory_watermark_updates(
            chain,
            working,
            header.block_number,
            &live_hyd.unhydrated_factories,
            &factory_watch.factories,
        )?;
        self.store
            .commit_sync_meta_batch(chain, &watermark_updates, &[*header])?;
        let snap_path = if matches!(checkpoint_mode, DiskCheckpointMode::WriteNow)
            || !live_hyd.hydrated_seeds.is_empty()
        {
            Some(self.store.write_snapshot_files(chain, working)?)
        } else {
            None
        };

        Ok((
            counts,
            factory_creations,
            live_hyd.new_watch_addresses,
            snap_path,
        ))
    }

    async fn prefetch_all_block_refreshes_pinned(
        &self,
        working: &PoolSnapshot,
        header: &SnapshotHeader,
        logs: &[Log],
        refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    ) -> Result<PrefetchedBlockRefresh, IndexerError> {
        let (non_log, extended, v4_fees, solidly_fees) = tokio::try_join!(
            self.prefetch_non_log_pools_pinned(working, header, logs, refresh_meta),
            crate::hydration::refresh::prefetch_extended_pools(
                self.client,
                header,
                working,
                refresh_meta,
            ),
            crate::hydration::refresh::prefetch_v4_fees(
                self.client,
                header,
                working,
                refresh_meta,
                self.state_view_addr,
            ),
            crate::hydration::refresh::prefetch_solidly_fees(self.client, header, working),
        )?;
        Ok(PrefetchedBlockRefresh {
            non_log,
            extended,
            v4_fees,
            solidly_fees,
        })
    }

    async fn prefetch_block_window(
        &self,
        working: &PoolSnapshot,
        window_headers: &[SnapshotHeader],
        logs_by_block: &BTreeMap<u64, Vec<Log>>,
        refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    ) -> Vec<Result<PrefetchedBlockRefresh, IndexerError>> {
        let mut running: Vec<_> = window_headers
            .iter()
            .enumerate()
            .map(|(offset, hdr)| {
                let block_logs = logs_by_block
                    .get(&hdr.block_number)
                    .map_or(&[][..], Vec::as_slice);
                Box::pin(async move {
                    (
                        offset,
                        self.prefetch_all_block_refreshes_pinned(
                            working,
                            hdr,
                            block_logs,
                            refresh_meta,
                        )
                        .await,
                    )
                })
            })
            .collect();
        let mut completed = Vec::with_capacity(running.len());
        while !running.is_empty() {
            let (pos, item) = std::future::poll_fn(|cx| {
                for (pos, fut) in running.iter_mut().enumerate() {
                    if let std::task::Poll::Ready(item) = fut.as_mut().poll(cx) {
                        return std::task::Poll::Ready((pos, item));
                    }
                }
                std::task::Poll::Pending
            })
            .await;
            drop(running.swap_remove(pos));
            completed.push(item);
        }
        completed.sort_unstable_by_key(|(offset, _)| *offset);
        completed.into_iter().map(|(_, res)| res).collect()
    }

    fn flush_pending_sync_batch(
        &self,
        chain: Chain,
        working: &PoolSnapshot,
        watched_factories: &[WatchedFactory],
        pending: &mut PendingSyncBatch,
    ) -> Result<(), IndexerError> {
        if pending.journal_entries.is_empty() && pending.headers.is_empty() {
            return Ok(());
        }
        self.store
            .append_block_deltas_batch_atomic(chain, &pending.journal_entries)?;
        pending.journal_entries.clear();

        let watermark_updates = if let Some(block_number) = pending.max_safe_watermark_block.take()
        {
            self.compute_safe_factory_watermark_updates(
                chain,
                working,
                block_number,
                &BTreeSet::new(),
                watched_factories,
            )?
        } else {
            Vec::new()
        };
        let meta_res =
            self.store
                .commit_sync_meta_batch(chain, &watermark_updates, &pending.headers);
        pending.headers.clear();
        if !watermark_updates.is_empty() {
            meta_res?;
        }
        Ok(())
    }

    async fn fetch_and_merge_new_pool_logs(
        &self,
        chain: Chain,
        remaining_headers: &[SnapshotHeader],
        lookup: &PoolAddressLookup,
        new_watch_addrs: &[Address],
        logs_by_block: &mut BTreeMap<u64, Vec<Log>>,
    ) -> Result<(), IndexerError> {
        let (Some(first_hdr), Some(last_hdr)) =
            (remaining_headers.first(), remaining_headers.last())
        else {
            return Ok(());
        };
        if new_watch_addrs.is_empty() {
            return Ok(());
        }
        let raw_logs = match self.non_log_refresh_mode {
            NonLogRefreshMode::EveryBlock | NonLogRefreshMode::PublishedBlockOnly => {
                let mut scan_req =
                    LogScanRequest::new(chain, first_hdr.block_number, last_hdr.block_number);
                scan_req.initial_chunk_size = self.config.initial_log_chunk_size.max(1);
                scan_req.addresses = new_watch_addrs.to_vec();
                scan_req.topics[0] = Some(delta_sync_topic0s());
                self.client.get_logs_adaptive(&scan_req).await?
            }
            NonLogRefreshMode::TouchedByLogsOnly => {
                let mut log_only_addrs = Vec::new();
                let mut non_log_addrs = Vec::new();
                for &addr in new_watch_addrs {
                    if lookup.is_non_log_emitter(addr) {
                        non_log_addrs.push(addr);
                    } else {
                        log_only_addrs.push(addr);
                    }
                }
                let log_only_fut = async {
                    if log_only_addrs.is_empty() {
                        Ok(Vec::new())
                    } else {
                        let mut scan_req = LogScanRequest::new(
                            chain,
                            first_hdr.block_number,
                            last_hdr.block_number,
                        );
                        scan_req.initial_chunk_size = self.config.initial_log_chunk_size.max(1);
                        scan_req.addresses = log_only_addrs;
                        scan_req.topics[0] = Some(delta_sync_topic0s());
                        self.client.get_logs_adaptive(&scan_req).await
                    }
                };
                let non_log_fut = async {
                    if non_log_addrs.is_empty() {
                        Ok(Vec::new())
                    } else {
                        let mut scan_req = LogScanRequest::new(
                            chain,
                            first_hdr.block_number,
                            last_hdr.block_number,
                        );
                        scan_req.initial_chunk_size = self.config.initial_log_chunk_size.max(1);
                        scan_req.addresses = non_log_addrs;
                        scan_req.topics[0] = None;
                        self.client.get_logs_adaptive(&scan_req).await
                    }
                };
                let (mut combined, mut non_log_logs) = tokio::try_join!(log_only_fut, non_log_fut)?;
                combined.append(&mut non_log_logs);
                combined
            }
        };

        self.client.verify_header_canonical(last_hdr).await?;
        merge_verified_new_pool_logs(chain, remaining_headers, raw_logs, logs_by_block)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "orchestrates pinned factory probing, token resolution, FailClosed hydration, snapshot merge, and unhydrated factory tracking"
    )]
    async fn hydrate_and_merge_factory_creations(
        &self,
        chain: Chain,
        working: &mut PoolSnapshot,
        header: &SnapshotHeader,
        new_pools: NewPools<'_>,
        venues: &[crate::pool_discovery::ComposedDiscoveryVenue],
        refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    ) -> Result<LiveFactoryHydrationResult, IndexerError> {
        let factory_creations = new_pools.creations;
        let mut out = LiveFactoryHydrationResult::default();
        let pendle_router = self
            .pendle_router_addr
            .or_else(|| first_known_pendle_router(working, refresh_meta))
            .unwrap_or(Address::ZERO);
        let probed = probe_factory_creations_to_seeds(
            self.client,
            header,
            new_pools,
            self.state_view_addr,
            pendle_router,
            DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
            venues,
            &self.allowlisted_v4_hooks,
        )
        .await?;

        let mut seen_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut candidate_records: Vec<PersistedDiscoveredPool> = Vec::new();
        let mut candidate_seeds: Vec<PoolSeed> = Vec::new();
        let mut working_seed_index = SnapshotSeedIndex::with_query_hint(probed.len());
        for rec in probed {
            let key = rec.seed.storage_key_hash();
            if !seen_keys.insert(key) {
                continue;
            }
            let seed = reconstruct_seed_ref(&rec.seed);
            if working_seed_index.is_seed_indexed(working, &seed)? {
                continue;
            }
            candidate_records.push(rec);
            candidate_seeds.push(seed);
        }

        let mut newly_hydrated_curve_pools_by_factory: BTreeMap<Address, BTreeSet<Address>> =
            BTreeMap::new();
        if !candidate_seeds.is_empty() {
            let mut token_addrs: BTreeSet<Address> = BTreeSet::new();
            for seed in &candidate_seeds {
                collect_seed_tokens(seed, &mut token_addrs);
            }
            let mut token_seeds: Vec<TokenSeed> = Vec::with_capacity(token_addrs.len());
            let mut missing_tokens: BTreeSet<Address> = BTreeSet::new();
            for &addr in &token_addrs {
                if let Some(tid) = working.token_id(addr)
                    && let Some(meta) = working.token_meta(tid)
                {
                    let is_hub = is_canonical_hub_token(chain, addr);
                    token_seeds.push(TokenSeed {
                        address: addr,
                        decimals: meta.decimals,
                        flags: meta.flags,
                        custody_kind: meta.custody_kind,
                        base_price_hint_e18: meta.base_price_hint_e18,
                        hub_class: if is_hub {
                            HubTokenClass::Hub
                        } else {
                            HubTokenClass::Standard
                        },
                    });
                } else {
                    missing_tokens.insert(addr);
                }
            }
            if !missing_tokens.is_empty() {
                let resolved = resolve_discovered_tokens(
                    self.client,
                    header,
                    chain,
                    &missing_tokens,
                    Some(self.store),
                    TokenCachePolicy::ReuseCached,
                )
                .await?;
                token_seeds.extend(resolved);
            }

            let mut fee_caps: BTreeMap<Address, u32> = BTreeMap::new();
            let mut venue_provenance = BTreeMap::new();
            for (rec, seed) in candidate_records.iter().zip(candidate_seeds.iter()) {
                if let Some(cap_addr) = seed.fee_cap_address() {
                    fee_caps.insert(cap_addr, rec.fee_cap_ppm);
                    let factory = rec.factory_address.to_address();
                    if let Some(meta) = venues
                        .iter()
                        .filter(|venue| venue.chain == chain && venue.factory_or_vault == factory)
                        .find_map(|venue| {
                            crate::pool_discovery::discovery_meta(venue, seed.kind_tag())
                        })
                        .or_else(|| {
                            hpm_protocols::amm_registry::venues_for_pool_kind(
                                chain,
                                seed.kind_tag(),
                            )
                            .find(|venue| venue.factory_or_vault == factory)
                            .map(
                                hpm_protocols::amm_registry::AmmVenueDescriptor::to_pool_venue_meta,
                            )
                        })
                    {
                        venue_provenance.insert(cap_addr, meta);
                    }
                }
            }

            let hyd_cfg = HydrationConfig {
                bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
                tick_mode: TickHydrationMode::HydrateActiveWindow,
                ..HydrationConfig::new(chain)
            };
            let req = HydrationRequest {
                config: hyd_cfg,
                strictness: HydrationStrictness::FailClosed,
                tokens: &token_seeds,
                pools: &candidate_seeds,
                fee_caps: &fee_caps,
                registry: None,
            };
            let overrides = (!working.venue_meta.is_empty()).then_some(&venue_provenance);
            let hyd_report = hydrate_pool_snapshot_with_store(
                self.client,
                header,
                &req,
                Some(self.store),
                overrides,
            )
            .await?;
            if hyd_report.hydrated_pools > 0 {
                let addition = Arc::try_unwrap(hyd_report.snapshot).map_err(|_| {
                    IndexerError::InvalidInput(Cow::Borrowed(
                        "freshly hydrated factory snapshot unexpectedly shared",
                    ))
                })?;
                let mut watch_set: BTreeSet<Address> = BTreeSet::new();
                let mut addition_seed_index =
                    SnapshotSeedIndex::with_query_hint(candidate_seeds.len());
                for (rec, seed) in candidate_records.into_iter().zip(candidate_seeds) {
                    if addition_seed_index.is_seed_indexed(&addition, &seed)? {
                        if let PoolSeed::CurveNg { address, .. } = &seed {
                            newly_hydrated_curve_pools_by_factory
                                .entry(rec.factory_address.to_address())
                                .or_default()
                                .insert(*address);
                        }
                        collect_watch_addresses_for_seed(&seed, &mut watch_set);
                        out.hydrated_seeds.push(rec);
                        out.hydrated_pool_seeds.push(seed);
                    }
                }
                if !out.hydrated_seeds.is_empty() {
                    merge_hydrated_pools_into_snapshot(working, addition)?;
                    out.new_watch_addresses = watch_set.into_iter().collect();
                }
            }
        }

        // Count Curve NG creation events per factory in this block so every individual creation
        // MUST hydrate cleanly before advancing that factory's watermark (NEVER treat 1 hydrated
        // pool as proof that all N creations in the same block hydrated!).
        let mut curve_events_by_factory: BTreeMap<Address, usize> = BTreeMap::new();
        for ev in factory_creations {
            if ev.pool_kind == PoolKindTag::CurveNg {
                *curve_events_by_factory
                    .entry(ev.factory.to_address())
                    .or_insert(0) += 1;
            }
        }

        // Mark EVERY factory with an unhydrated creation in this block so its discovery watermark
        // is NEVER advanced past a pool that failed probing or FailClosed hydration.
        let mut working_seed_index = SnapshotSeedIndex::with_query_hint(factory_creations.len());
        for ev in factory_creations {
            let factory = ev.factory.to_address();
            let hydrated_ok = if ev.pool_kind == PoolKindTag::CurveNg {
                let expected = curve_events_by_factory.get(&factory).copied().unwrap_or(0);
                let hydrated_distinct = newly_hydrated_curve_pools_by_factory
                    .get(&factory)
                    .map_or(0, BTreeSet::len);
                expected > 0 && hydrated_distinct >= expected
            } else {
                is_creation_already_indexed(working, ev, &mut working_seed_index)?
            };
            if !hydrated_ok {
                out.unhydrated_factories.insert(factory);
            }
        }

        Ok(out)
    }

    fn compute_safe_factory_watermark_updates(
        &self,
        chain: Chain,
        working: &PoolSnapshot,
        block_number: u64,
        unhydrated_in_block: &BTreeSet<Address>,
        watched_factories: &[WatchedFactory],
    ) -> Result<Vec<(Address, u64)>, IndexerError> {
        if watched_factories.is_empty() {
            return Ok(Vec::new());
        }
        let eligible: Vec<Address> = watched_factories
            .iter()
            .filter_map(|wf| (!unhydrated_in_block.contains(&wf.address)).then_some(wf.address))
            .collect();
        if eligible.is_empty() {
            return Ok(Vec::new());
        }
        let scan = self.store.load_factory_watermark_scan(chain, &eligible)?;
        let creations_by_factory = group_creations_by_factory(&scan.creations);
        let mut seed_index = SnapshotSeedIndex::with_query_hint(scan.scanned_rows);
        let mut updates: Vec<(Address, u64)> = Vec::with_capacity(eligible.len());
        for factory in eligible {
            let floor = scan.watermarks.get(&factory).copied().unwrap_or(0);
            let events = creations_by_factory
                .get(&factory)
                .map_or(&[][..], Vec::as_slice);
            if !has_pending_creation(working, &mut seed_index, events, floor, block_number)? {
                updates.push((factory, block_number));
            }
        }
        Ok(updates)
    }

    async fn resolve_balancer_refresh_bindings(
        &self,
        working: &PoolSnapshot,
        header: &SnapshotHeader,
        refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    ) -> Result<Vec<Option<BalancerVaultBinding>>, IndexerError> {
        let count = working.balancer.pool_ids.len();
        if count == 0 {
            return Ok(Vec::new());
        }

        let mut bindings: Vec<Option<BalancerVaultBinding>> = Vec::with_capacity(count);
        let mut discovery_rows = Vec::new();
        let mut discovery_reqs = Vec::new();
        for (row, addr_bytes) in working.balancer.addresses.iter().enumerate() {
            let pool_addr = addr_bytes.to_address();
            if working.balancer.flavor.get(row) == Some(&BalancerFlavor::CowBPool) {
                bindings.push(None);
            } else if let Some(binding) = refresh_meta
                .get(&pool_addr)
                .copied()
                .and_then(PoolRefreshMeta::balancer_vault_binding)
            {
                bindings.push(Some(binding));
            } else {
                bindings.push(None);
                discovery_rows.push(row);
                discovery_reqs.push(mc_allow(
                    pool_addr,
                    balancer_ext::getVaultCall {}.abi_encode(),
                ));
                discovery_reqs.push(mc_allow(
                    pool_addr,
                    balancer_ext::getPoolIdCall {}.abi_encode(),
                ));
            }
        }

        if !discovery_reqs.is_empty() {
            let results = self
                .client
                .multicall3_pinned(header, &discovery_reqs)
                .await?;
            for (idx, &row) in discovery_rows.iter().enumerate() {
                let base = idx.saturating_mul(2);
                let vault_res =
                    results
                        .get(base)
                        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                            "Balancer.getVault response missing during delta refresh",
                        )))?;
                if !vault_res.succeeded {
                    return Err(IndexerError::InvalidInput(Cow::Borrowed(
                        "Balancer vault binding missing and pool.getVault() reverted — refusing stale Balancer state",
                    )));
                }
                let vault =
                    balancer_ext::getVaultCall::abi_decode_returns(vault_res.return_data.as_ref())
                        .map_err(|e| {
                            IndexerError::InvalidInput(Cow::Owned(format!(
                                "Balancer.getVault decode: {e}"
                            )))
                        })?;
                let binding = match results.get(base.saturating_add(1)) {
                    Some(pid_res) if pid_res.succeeded => {
                        let pool_id = balancer_ext::getPoolIdCall::abi_decode_returns(
                            pid_res.return_data.as_ref(),
                        )
                        .map_err(|e| {
                            IndexerError::InvalidInput(Cow::Owned(format!(
                                "Balancer.getPoolId decode: {e}"
                            )))
                        })?;
                        BalancerVaultBinding::V2 { vault, pool_id }
                    }
                    _ => BalancerVaultBinding::V3 { vault },
                };
                if let Some(slot) = bindings.get_mut(row) {
                    *slot = Some(binding);
                }
            }
        }

        Ok(bindings)
    }

    /// Router to read a Pendle market through when its own binding is lost, as versions before the
    /// unjournaled-records marker could do in a crash.
    ///
    /// The router decides which fee the market reports, and the market accepts any address, so a
    /// wrong one gives a wrong fee without an error. Only the router of the manifest will do, which
    /// swaps go through too, or else one that all other markets of the chain are bound to.
    fn replacement_pendle_router(
        &self,
        market: Address,
        working: &PoolSnapshot,
        refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    ) -> Result<Address, IndexerError> {
        self.pendle_router_addr
            .or_else(|| shared_pendle_router(working, refresh_meta))
            .ok_or_else(|| {
                IndexerError::InvalidInput(Cow::Owned(format!(
                    "the router of Pendle market {market} is lost and cannot be told from the other markets; run `hpm index`"
                )))
            })
    }

    /// Saves the replacement for every lost Pendle router. Called once a sync has committed
    /// `working` with the state read through them.
    fn save_lost_pendle_routers(
        &self,
        chain: Chain,
        working: &PoolSnapshot,
        refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    ) -> Result<(), IndexerError> {
        let mut replaced = Vec::new();
        for market in &working.pendle.addresses {
            let market = market.to_address();
            if bound_pendle_router(refresh_meta, market).is_none() {
                let router = self.replacement_pendle_router(market, working, refresh_meta)?;
                tracing::warn!(%chain, %market, %router, "restored the lost router of a Pendle market");
                replaced.push((market, router));
            }
        }
        self.store.save_pendle_routers(chain, replaced.into_iter())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "prefetches EIP-1898-pinned Multicall3 state refreshes across CurveNg, Balancer V2/V3, Pendle, and ERC-4626 purely read-only"
    )]
    async fn prefetch_non_log_pools_pinned(
        &self,
        working: &PoolSnapshot,
        header: &SnapshotHeader,
        logs: &[Log],
        refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    ) -> Result<PrefetchedNonLogRefresh, IndexerError> {
        if !has_non_log_pools(working) {
            return Ok(PrefetchedNonLogRefresh::default());
        }

        let touched_addresses: Option<HashSet<Address>> = match self.non_log_refresh_mode {
            NonLogRefreshMode::EveryBlock | NonLogRefreshMode::PublishedBlockOnly => None,
            NonLogRefreshMode::TouchedByLogsOnly => {
                let lost_router = |market: &AddressBytes| {
                    bound_pendle_router(refresh_meta, market.to_address()).is_none()
                };
                if logs.is_empty() && !working.pendle.addresses.iter().any(lost_router) {
                    return Ok(PrefetchedNonLogRefresh::default());
                }
                let mut touched = HashSet::with_capacity(logs.len());
                for log in logs {
                    touched.insert(log.address());
                }
                Some(touched)
            }
        };

        let bal_bindings = self
            .resolve_balancer_refresh_bindings(working, header, refresh_meta)
            .await?;

        let mut reqs = Vec::new();
        let mut curve_spans = Vec::with_capacity(working.curve_ng.pool_ids.len());
        let mut bal_spans = Vec::with_capacity(working.balancer.pool_ids.len());
        let mut pendle_spans = Vec::with_capacity(working.pendle.pool_ids.len());
        let mut erc4626_spans = Vec::with_capacity(working.erc4626.pool_ids.len());

        // 1. CurveNg calls
        for (row, (&addr_bytes, &range)) in working
            .curve_ng
            .addresses
            .iter()
            .zip(working.curve_ng.coin_range.iter())
            .enumerate()
        {
            let addr = addr_bytes.to_address();
            if touched_addresses
                .as_ref()
                .is_some_and(|touched| !touched.contains(&addr))
            {
                continue;
            }
            let n = usize::try_from(range.len)
                .map_err(|_| IndexerError::Overflow("curve coin_range len"))?;
            let start = reqs.len();
            for coin_idx in 0..n {
                reqs.push(mc_allow(
                    addr,
                    curve_ng_ext::balancesCall {
                        i: U256::from(coin_idx),
                    }
                    .abi_encode(),
                ));
            }
            reqs.push(mc_allow(
                addr,
                curve_ng_ext::stored_ratesCall {}.abi_encode(),
            ));
            reqs.push(mc_allow(addr, curve_ng_ext::initial_ACall {}.abi_encode()));
            reqs.push(mc_allow(addr, curve_ng_ext::future_ACall {}.abi_encode()));
            reqs.push(mc_allow(
                addr,
                curve_ng_ext::initial_A_timeCall {}.abi_encode(),
            ));
            reqs.push(mc_allow(
                addr,
                curve_ng_ext::future_A_timeCall {}.abi_encode(),
            ));
            reqs.push(mc_allow(addr, curve_ng_ext::feeCall {}.abi_encode()));
            reqs.push(mc_allow(
                addr,
                curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
            ));
            reqs.push(mc_allow(addr, curve_ng_ext::admin_feeCall {}.abi_encode()));
            crate::hydration::append_curve_legacy_probes(addr, &mut reqs);
            crate::hydration::append_curve_signed_balances(addr, n, &mut reqs);
            curve_spans.push((row, n, start, reqs.len()));
        }

        // 2. Balancer V2 / V3 calls
        for (row, (&addr_bytes, &binding)) in working
            .balancer
            .addresses
            .iter()
            .zip(bal_bindings.iter())
            .enumerate()
        {
            let Some(binding) = binding else { continue };
            let addr = addr_bytes.to_address();
            if touched_addresses.as_ref().is_some_and(|touched| {
                !touched.contains(&addr) && !touched.contains(&binding.vault_address())
            }) {
                continue;
            }
            let start = reqs.len();
            match binding {
                BalancerVaultBinding::V2 { vault, pool_id } => {
                    reqs.push(mc_allow(
                        vault,
                        balancer_ext::getPoolTokensCall { poolId: pool_id }.abi_encode(),
                    ));
                    reqs.push(mc_allow(
                        addr,
                        balancer_ext::getScalingFactorsCall {}.abi_encode(),
                    ));
                    reqs.push(mc_allow(
                        addr,
                        balancer_ext::getSwapFeePercentageCall {}.abi_encode(),
                    ));
                }
                BalancerVaultBinding::V3 { vault } => {
                    reqs.push(mc_allow(
                        vault,
                        balancer_ext::getPoolTokenInfoCall { pool: addr }.abi_encode(),
                    ));
                    reqs.push(mc_allow(
                        vault,
                        balancer_ext::getPoolTokenRatesCall { pool: addr }.abi_encode(),
                    ));
                    reqs.push(mc_allow(
                        vault,
                        balancer_ext::getStaticSwapFeePercentageCall { pool: addr }.abi_encode(),
                    ));
                }
            }
            reqs.push(mc_allow(
                addr,
                balancer_ext::getAmplificationParameterCall {}.abi_encode(),
            ));
            if let BalancerVaultBinding::V3 { vault } = binding {
                reqs.push(mc_allow(
                    vault,
                    balancer_ext::getHooksConfigCall { pool: addr }.abi_encode(),
                ));
            }
            bal_spans.push((row, binding, start, reqs.len()));
        }

        // 3. Pendle calls (canonical CSR token order `[PT, SY]` -> index 1 is `SY`)
        for (row, (&pool_id, &addr_bytes)) in working
            .pendle
            .pool_ids
            .iter()
            .zip(working.pendle.addresses.iter())
            .enumerate()
        {
            let market = addr_bytes.to_address();
            let sy_tid = working
                .csr
                .tokens_for_pool(pool_id)
                .and_then(|toks| toks.get(1).copied())
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "Pendle CSR pool missing SY token at index 1",
                )))?;
            let sy_idx =
                usize::try_from(sy_tid.0).map_err(|_| IndexerError::Overflow("pendle sy tid"))?;
            let sy_addr = working
                .tokens
                .get(sy_idx)
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "Pendle SY TokenId out of bounds",
                )))?
                .address
                .to_address();
            let bound = bound_pendle_router(refresh_meta, market);
            // Without its router the market may have been read wrongly before.
            if bound.is_some()
                && touched_addresses.as_ref().is_some_and(|touched| {
                    !touched.contains(&market) && !touched.contains(&sy_addr)
                })
            {
                continue;
            }
            let router = match bound {
                Some(router) => router,
                None => self.replacement_pendle_router(market, working, refresh_meta)?,
            };
            let start = reqs.len();
            reqs.push(mc_allow(
                market,
                pendle_ext::readStateCall { router }.abi_encode(),
            ));
            reqs.push(mc_allow(
                sy_addr,
                pendle_abi::exchangeRateCall {}.abi_encode(),
            ));
            pendle_spans.push((row, start, reqs.len()));
        }

        // 4. ERC-4626 calls (totalAssets, totalSupply, maxDeposit(0), asset.balanceOf(vault))
        for (row, (&vault_bytes, &asset_tid)) in working
            .erc4626
            .vault_addresses
            .iter()
            .zip(working.erc4626.asset_token.iter())
            .enumerate()
        {
            if working.erc4626.mode_at(row) != Some(hpm_pool_state::WrapperMode::Standard4626) {
                continue;
            }
            let vault = vault_bytes.to_address();
            if touched_addresses
                .as_ref()
                .is_some_and(|touched| !touched.contains(&vault))
            {
                continue;
            }
            let asset_idx = usize::try_from(asset_tid.0)
                .map_err(|_| IndexerError::Overflow("erc4626 asset tid"))?;
            let asset_addr = working
                .tokens
                .get(asset_idx)
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "ERC4626 asset TokenId out of bounds",
                )))?
                .address
                .to_address();
            let start = reqs.len();
            reqs.push(mc_allow(
                vault,
                erc4626_abi::totalAssetsCall {}.abi_encode(),
            ));
            reqs.push(mc_allow(vault, erc20_abi::totalSupplyCall {}.abi_encode()));
            reqs.push(mc_allow(
                vault,
                erc4626_abi::maxDepositCall {
                    receiver: Address::ZERO,
                }
                .abi_encode(),
            ));
            reqs.push(mc_allow(
                asset_addr,
                erc20_abi::balanceOfCall { account: vault }.abi_encode(),
            ));
            let asset_decimals = working
                .token_meta(asset_tid)
                .map_or(18, |meta| meta.decimals);
            let share_decimals = working
                .erc4626
                .share_token
                .get(row)
                .and_then(|&id| working.token_meta(id))
                .map_or(18, |meta| meta.decimals);
            crate::hydration::native::append_vault_spread_calls(
                vault,
                asset_decimals,
                share_decimals,
                &mut reqs,
            );
            erc4626_spans.push((row, start, reqs.len()));
        }

        if reqs.is_empty() {
            return Ok(PrefetchedNonLogRefresh::default());
        }

        let mut results = self.client.multicall3_pinned(header, &reqs).await?;
        if results.len() != reqs.len() {
            return Err(IndexerError::InvalidInput(Cow::Borrowed(
                "Multicall3 pinned refresh response length mismatch",
            )));
        }
        let failed =
            failed_optional_reads(working, &results, &curve_spans, &bal_spans, &erc4626_spans);
        crate::hydration::refresh::retry_failed_reads(
            self.client,
            header,
            &reqs,
            &mut results,
            &failed,
        )
        .await?;

        let (curve_metadata, surge_configs) = tokio::try_join!(
            async {
                if curve_spans.is_empty() {
                    return Ok(BTreeMap::new());
                }
                refresh_curve_metadata(self.client, header, working, &curve_spans).await
            },
            async {
                if bal_spans.is_empty() {
                    return Ok(BTreeMap::new());
                }
                refresh_balancer_surge(self.client, header, working, &bal_spans, &results).await
            },
        )?;
        Ok(PrefetchedNonLogRefresh {
            results,
            curve_spans,
            bal_spans,
            pendle_spans,
            erc4626_spans,
            curve_metadata,
            surge_configs,
        })
    }
}

#[derive(Default)]
struct PendingSyncBatch {
    journal_entries: Vec<(
        BlockHeaderRecord,
        ReversibleBlockDelta,
        ReversibleAuxiliaryDelta,
    )>,
    headers: Vec<SnapshotHeader>,
    max_safe_watermark_block: Option<u64>,
}

#[derive(Default)]
struct PrefetchedBlockRefresh {
    non_log: PrefetchedNonLogRefresh,
    extended: crate::hydration::refresh::PrefetchedExtendedPools,
    v4_fees: crate::hydration::refresh::PrefetchedV4Fees,
    solidly_fees: crate::hydration::refresh::PrefetchedSolidlyFees,
}

/// A pinned refresh whose non-log pools are decoded. The deltas of the other pools, and whether a pool
/// can be routed through, are only known once these and the block's logs are applied.
#[derive(Default)]
struct DecodedRefresh {
    curve_ng_deltas: Vec<CurveNgAuxDelta>,
    balancer_deltas: Vec<BalancerAuxDelta>,
    pendle_deltas: Vec<PendleAuxDelta>,
    erc4626_deltas: Vec<Erc4626AuxDelta>,
    prefetched: PrefetchedBlockRefresh,
}

#[derive(Default)]
struct PrefetchedNonLogRefresh {
    results: Vec<MulticallResult>,
    curve_spans: Vec<(usize, usize, usize, usize)>,
    bal_spans: Vec<(usize, BalancerVaultBinding, usize, usize)>,
    pendle_spans: Vec<(usize, usize, usize)>,
    erc4626_spans: Vec<(usize, usize, usize)>,
    curve_metadata: BTreeMap<Address, crate::hydration::curve::CurveMetadata>,
    surge_configs: BTreeMap<usize, [u64; 2]>,
}

impl PrefetchedNonLogRefresh {
    fn curve_metadata_of(
        &self,
        working: &PoolSnapshot,
        row: usize,
    ) -> Result<Option<&crate::hydration::curve::CurveMetadata>, IndexerError> {
        let address = working
            .curve_ng
            .addresses
            .get(row)
            .ok_or(IndexerError::Overflow("Curve address row"))?;
        Ok(self.curve_metadata.get(&address.to_address()))
    }
}

/// Position of `getHooksConfig` among the reads of a Balancer V3 pool.
const BALANCER_V3_HOOKS_READ: usize = 4;

const fn has_non_log_pools(working: &PoolSnapshot) -> bool {
    !working.curve_ng.pool_ids.is_empty()
        || !working.balancer.pool_ids.is_empty()
        || !working.pendle.pool_ids.is_empty()
        || !working.erc4626.pool_ids.is_empty()
}

fn group_creations_by_factory(
    creations: &[PersistedFactoryCreation],
) -> HashMap<Address, Vec<&PersistedFactoryCreation>> {
    let mut grouped: HashMap<Address, Vec<&PersistedFactoryCreation>> = HashMap::new();
    for ev in creations {
        grouped.entry(ev.factory.to_address()).or_default().push(ev);
    }
    grouped
}

/// Whether one of a factory's creation `events` in `(floor, block_number]` is still unhydrated and
/// so blocks advancing its discovery watermark to `block_number`.
fn has_pending_creation(
    working: &PoolSnapshot,
    seed_index: &mut SnapshotSeedIndex,
    events: &[&PersistedFactoryCreation],
    floor: u64,
    block_number: u64,
) -> Result<bool, IndexerError> {
    for ev in events {
        if ev.block_number <= floor || ev.block_number > block_number {
            continue;
        }
        let pending = if ev.pool_kind == PoolKindTag::CurveNg {
            ev.block_number < block_number
        } else {
            !is_creation_already_indexed(working, ev, seed_index)?
        };
        if pending {
            return Ok(true);
        }
    }
    Ok(false)
}

fn has_any_pinned_refresh_pools(working: &PoolSnapshot) -> bool {
    has_non_log_pools(working)
        || crate::hydration::refresh::has_extended_pools(working)
        || crate::hydration::refresh::has_v4_fee_pools(working)
        || crate::hydration::refresh::has_solidly_fee_pools(working)
}

/// An applied update between positive gross amounts changes only tick liquidity.
/// The atomic tick writer checked the old values and bounds. Tick positions, page
/// ranges and column lengths are unchanged, and every updated gross stays nonzero.
/// Keep full validation for mixed, structural and large tick batches.
fn validate_block_mutations(
    working: &PoolSnapshot,
    delta: &ReversibleBlockDelta,
    aux: &ReversibleAuxiliaryDelta,
) -> Result<(), IndexerError> {
    let ticks = &aux.clmm_tick_net_deltas;
    if aux.structural_swap.is_some()
        || !aux.extended_pool_deltas.is_empty()
        || (!ticks.is_empty()
            && (ticks.len() > INLINE_ATOMIC_UPDATES_CAP
                || aux.total_updates() != ticks.len()
                || ticks
                    .iter()
                    .any(|d| d.prev_liquidity_gross == 0 || d.next_liquidity_gross == 0)))
    {
        working.validate_invariants()?;
        return Ok(());
    }

    let mut touched = collect_touched_pool_ids(working, delta, aux);
    // An out-of-range change need not have changed the pool's active liquidity.
    for d in ticks {
        let table = clmm_table_ref(working, d.protocol)?;
        let row = usize::try_from(d.pool_row_index)
            .map_err(|_| IndexerError::Overflow("clmm tick pool row"))?;
        let pool = table
            .pool_ids
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "CLMM tick pool row out of bounds",
            )))?;
        if touched.last() != Some(pool) {
            touched.push(*pool);
        }
    }
    working.validate_incremental_reserve_mutation(&touched)?;
    Ok(())
}

fn collect_touched_pool_ids(
    working: &PoolSnapshot,
    delta: &ReversibleBlockDelta,
    aux: &ReversibleAuxiliaryDelta,
) -> Vec<PoolId> {
    let mut touched = Vec::with_capacity(
        delta.uni_v2_deltas.len()
            + delta.clmm_deltas.len()
            + aux.aero_v2_deltas.len()
            + aux.erc4626_deltas.len()
            + aux.curve_ng_deltas.len()
            + aux.balancer_deltas.len()
            + aux.pendle_deltas.len(),
    );
    for d in &delta.uni_v2_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = working.uni_v2.pool_ids.get(row)
        {
            touched.push(pid);
        }
    }
    for d in &delta.clmm_deltas {
        let Ok(row) = usize::try_from(d.row_index) else {
            continue;
        };
        let pid = match d.protocol {
            PoolKindTag::UniV3 => working.uni_v3.pool_ids.get(row).copied(),
            PoolKindTag::AeroCl => working.aero_cl.pool_ids.get(row).copied(),
            PoolKindTag::UniV4 => working.uni_v4.clmm.pool_ids.get(row).copied(),
            _ => None,
        };
        if let Some(pid) = pid {
            touched.push(pid);
        }
    }
    for d in &aux.aero_v2_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = working.aero_v2.pool_ids.get(row)
        {
            touched.push(pid);
        }
    }
    for d in &aux.erc4626_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = working.erc4626.pool_ids.get(row)
        {
            touched.push(pid);
        }
    }
    for d in &aux.curve_ng_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = working.curve_ng.pool_ids.get(row)
        {
            touched.push(pid);
        }
    }
    for d in &aux.balancer_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = working.balancer.pool_ids.get(row)
        {
            touched.push(pid);
        }
    }
    for d in &aux.pendle_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = working.pendle.pool_ids.get(row)
        {
            touched.push(pid);
        }
    }
    touched
}

/// Turns a block's pinned answers into deltas of the non-log families against the state before the
/// block. Fails if an answer the whole block depends on is missing.
fn decode_refresh(
    working: &PoolSnapshot,
    header: &SnapshotHeader,
    prefetched_block: PrefetchedBlockRefresh,
) -> Result<DecodedRefresh, IndexerError> {
    let mut decoded = DecodedRefresh::default();
    let prefetched = &prefetched_block.non_log;
    let results = &prefetched.results;
    for &(row, n, start, end) in &prefetched.curve_spans {
        let slice = results
            .get(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "CurveNg refresh slice out of bounds",
            )))?;
        if curve_rates_unreadable(working, row, n, slice) {
            // The v1 reads must still answer, or the block fails as it does for every pool. If they
            // do, the known rates are too old to use: `build_extended_refresh_deltas` takes the pool
            // out of routing.
            decode_curve_ng_refresh_delta(working, row, n, slice, None)?;
            continue;
        }
        let base_price = prefetched
            .curve_metadata_of(working, row)?
            .map(|meta| meta.base_virtual_price)
            .filter(|price| !price.is_zero());
        if base_price.is_none()
            && read_ok(slice, n)
            && working.curve_ng.flavor_at(row) == Some(hpm_pool_state::CurveStableFlavor::MetaPool)
        {
            // Its LP rate cannot be derived; `build_extended_refresh_deltas` takes the pool out.
            continue;
        }
        if let Some(d) = decode_curve_ng_refresh_delta(working, row, n, slice, base_price)? {
            decoded.curve_ng_deltas.push(d);
        }
    }
    for &(row, binding, start, end) in &prefetched.bal_spans {
        let slice = results
            .get(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "Balancer refresh slice out of bounds",
            )))?;
        if let Some(d) = decode_balancer_refresh_delta(
            working,
            row,
            binding,
            slice,
            prefetched.surge_configs.get(&row).copied(),
        )? {
            decoded.balancer_deltas.push(d);
        }
    }
    for &(row, start, end) in &prefetched.pendle_spans {
        let slice = results
            .get(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "Pendle refresh slice out of bounds",
            )))?;
        if let Some(d) = decode_pendle_refresh_delta(working, row, header.timestamp, slice)? {
            decoded.pendle_deltas.push(d);
        }
    }
    for &(row, start, end) in &prefetched.erc4626_spans {
        let slice = results
            .get(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "ERC4626 refresh slice out of bounds",
            )))?;
        if let Some(d) = decode_erc4626_refresh_delta(working, row, slice)? {
            decoded.erc4626_deltas.push(d);
        }
    }
    decoded.prefetched = prefetched_block;
    Ok(decoded)
}

/// Turns the pinned answers that also decide whether a pool can be routed through into deltas, in
/// the deterministic order the journal replays them (`M10`).
///
/// `working` already holds the block's logs and its refreshed balances: a pool drained in this very
/// block must not stay eligible until the next one.
fn build_extended_refresh_deltas(
    working: &PoolSnapshot,
    prefetched: PrefetchedBlockRefresh,
) -> Result<Vec<ExtendedPoolDelta>, IndexerError> {
    use crate::hydration::refresh;
    let non_log = &prefetched.non_log;
    let slice_of = |start: usize, end: usize| {
        non_log
            .results
            .get(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "pinned refresh slice out of bounds",
            )))
    };
    let mut deltas = Vec::new();
    for &(row, n, start, end) in &non_log.curve_spans {
        let pool = *working
            .curve_ng
            .pool_ids
            .get(row)
            .ok_or(IndexerError::Overflow("Curve row"))?;
        let meta = if curve_rates_unreadable(working, row, n, slice_of(start, end)?) {
            None
        } else {
            non_log.curve_metadata_of(working, row)?
        };
        deltas.extend(refresh::curve_metadata_delta(working, pool, meta)?);
    }
    for &(row, start, end) in &non_log.erc4626_spans {
        let table = &working.erc4626;
        let pool = *table
            .pool_ids
            .get(row)
            .ok_or(IndexerError::Overflow("ERC4626 refresh row"))?;
        let liquid = [table.max_deposit.get(row), table.max_redeem.get(row)]
            .into_iter()
            .flatten()
            .any(|value| !value.to_u256().is_zero());
        deltas.extend(refresh::vault_spread_delta(
            working,
            pool,
            slice_of(start, end)?.get(4..).unwrap_or_default(),
            liquid,
        )?);
    }
    deltas.extend(refresh::build_extended_pool_deltas(
        working,
        prefetched.extended,
    )?);
    deltas.extend(refresh::build_v4_fee_deltas(working, prefetched.v4_fees)?);
    deltas.extend(refresh::build_solidly_fee_deltas(
        working,
        prefetched.solidly_fees,
    )?);
    Ok(deltas)
}

/// Applies one block to `working` in memory: its logs, then its pinned refresh if it has one, and
/// completes `aux` with the deltas of that refresh.
fn apply_block(
    working: &mut PoolSnapshot,
    header: &SnapshotHeader,
    delta: &ReversibleBlockDelta,
    aux: &mut ReversibleAuxiliaryDelta,
    mut refreshed: Option<DecodedRefresh>,
) -> Result<BlockApplyCounts, IndexerError> {
    if let Some(refreshed) = &mut refreshed {
        aux.curve_ng_deltas.append(&mut refreshed.curve_ng_deltas);
        aux.balancer_deltas.append(&mut refreshed.balancer_deltas);
        aux.pendle_deltas.append(&mut refreshed.pendle_deltas);
        aux.erc4626_deltas.append(&mut refreshed.erc4626_deltas);
    }
    apply_forward_delta(working, delta)?;
    apply_forward_auxiliary_delta(working, aux)?;
    if let Some(refreshed) = refreshed {
        // Extended deltas come last when a row is replayed and first when it is undone, so building
        // them on top of all others keeps both directions exact.
        aux.extended_pool_deltas = build_extended_refresh_deltas(working, refreshed.prefetched)?;
        ExtendedPoolDelta::apply_batch_forward(&aux.extended_pool_deltas, working)?;
    }

    working.header.block_number = header.block_number;
    working.header.block_hash = B256Bytes::from(header.block_hash);
    working.header.parent_hash = B256Bytes::from(header.parent_hash);
    working.header.state_root = B256Bytes::from(header.state_root);
    working.header.timestamp = header.timestamp;
    let touched = collect_touched_pool_ids(working, delta, aux);
    let refreshed = aux.extended_pool_deltas.iter().map(ExtendedPoolDelta::pool);
    settle_eligibility(working, touched.into_iter().chain(refreshed));
    validate_block_mutations(working, delta, aux)?;
    Ok(BlockApplyCounts {
        uni_v2: delta.uni_v2_deltas.len(),
        clmm: delta.clmm_deltas.len().saturating_add(
            aux.extended_pool_deltas
                .iter()
                .filter(|delta| delta.is_native_clmm())
                .count(),
        ),
        auxiliary: aux.total_updates(),
    })
}

fn read_ok(results: &[MulticallResult], index: usize) -> bool {
    results.get(index).is_some_and(|result| result.succeeded)
}

/// Whether a Curve pool that has live `stored_rates()` failed to return them. A v1 pool has neither
/// that getter nor `offpeg_fee_multiplier()`, and its rates are fixed.
fn curve_rates_unreadable(
    working: &PoolSnapshot,
    row: usize,
    n: usize,
    results: &[MulticallResult],
) -> bool {
    let table = &working.curve_ng;
    !read_ok(results, n)
        && (read_ok(results, n.saturating_add(6))
            || table.flavor.get(row) == Some(&hpm_pool_state::CurveStableFlavor::StableNg)
            || table
                .offpeg_fee_multiplier
                .get(row)
                .is_some_and(|&fee| fee != 0))
}

/// Indexes of failed reads that would take a routable pool, or one of its directions, out of routing.
/// Reads whose failure stops the whole block are not among them.
fn failed_optional_reads(
    working: &PoolSnapshot,
    results: &[MulticallResult],
    curve_spans: &[(usize, usize, usize, usize)],
    bal_spans: &[(usize, BalancerVaultBinding, usize, usize)],
    erc4626_spans: &[(usize, usize, usize)],
) -> Vec<usize> {
    let is_active = |pools: &[PoolId], row: usize| {
        pools
            .get(row)
            .is_some_and(|pool| working.bitmaps.active_pools.contains(pool.0))
    };
    let mut failed = Vec::new();
    for &(row, n, start, end) in curve_spans {
        if is_active(&working.curve_ng.pool_ids, row)
            && results
                .get(start..end)
                .is_some_and(|slice| curve_rates_unreadable(working, row, n, slice))
        {
            failed.push(start.saturating_add(n));
        }
    }
    for &(row, binding, start, _) in bal_spans {
        let hooks = start.saturating_add(BALANCER_V3_HOOKS_READ);
        if matches!(binding, BalancerVaultBinding::V3 { .. })
            && is_active(&working.balancer.pool_ids, row)
            && !read_ok(results, hooks)
        {
            failed.push(hooks);
        }
    }
    for &(row, start, end) in erc4626_spans {
        if !is_active(&working.erc4626.pool_ids, row) {
            continue;
        }
        let had = |column: &[U256Bytes]| {
            column
                .get(row)
                .is_some_and(|value| !value.to_u256().is_zero())
        };
        // A vault without a working `maxDeposit` has no deposit capacity and is not asked again.
        let capacity = [
            had(&working.erc4626.max_deposit),
            had(&working.erc4626.max_redeem),
        ];
        let capacity = (start.saturating_add(2)..).zip(capacity);
        let spreads = (start.saturating_add(4)..end).map(|index| (index, true));
        failed.extend(
            capacity
                .chain(spreads)
                .filter(|&(index, matters)| matters && !read_ok(results, index))
                .map(|(index, _)| index),
        );
    }
    failed
}

/// Reads the pinned metapool price and LP supply of the Curve pools in `spans`, and those of
/// routable pools that could not be read once more.
async fn refresh_curve_metadata(
    client: &ErpcClient,
    header: &SnapshotHeader,
    working: &PoolSnapshot,
    spans: &[(usize, usize, usize, usize)],
) -> Result<BTreeMap<Address, crate::hydration::curve::CurveMetadata>, IndexerError> {
    let pools: Vec<_> = spans
        .iter()
        .filter_map(|&(row, _, _, _)| {
            let pool = *working.curve_ng.pool_ids.get(row)?;
            let address = working.curve_ng.addresses.get(row)?.to_address();
            let registry = working
                .venue_meta(pool)
                .map(|meta| meta.venue_anchor.to_address());
            Some((pool, address, registry))
        })
        .collect();
    let read = |pools: Vec<(Address, Option<Address>)>| {
        crate::hydration::curve::read_curve_metadata(client, header, pools)
    };
    let mut metadata = read(
        pools
            .iter()
            .map(|&(_, address, registry)| (address, registry))
            .collect(),
    )
    .await?;
    let mut failed = Vec::new();
    for &(pool, address, registry) in &pools {
        if working.bitmaps.active_pools.contains(pool.0)
            && !crate::hydration::refresh::is_curve_metadata_readable(
                working,
                pool,
                metadata.get(&address),
            )?
        {
            failed.push((address, registry));
        }
    }
    if !failed.is_empty() {
        metadata.extend(read(failed).await?);
    }
    Ok(metadata)
}

fn mc_allow(target: Address, calldata: Vec<u8>) -> MulticallRequest {
    MulticallRequest {
        target,
        call_data: Bytes::from(calldata),
        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
    }
}

fn require_refresh_ok<'a>(
    results: &'a [MulticallResult],
    idx: usize,
    label: &'static str,
) -> Result<&'a [u8], IndexerError> {
    let res = results.get(idx).ok_or_else(|| {
        IndexerError::InvalidInput(Cow::Owned(format!(
            "missing pinned refresh result {idx} for {label}"
        )))
    })?;
    if !res.succeeded {
        return Err(IndexerError::InvalidInput(Cow::Owned(format!(
            "pinned refresh probe {label} reverted — refusing stale snapshot advancement"
        ))));
    }
    Ok(res.return_data.as_ref())
}

#[expect(
    clippy::too_many_lines,
    reason = "decodes all CurveNg balances, stored_rates, A-ramp, and fee parameters into a reversible diff"
)]
fn decode_curve_ng_refresh_delta(
    working: &PoolSnapshot,
    row: usize,
    n: usize,
    results: &[MulticallResult],
    base_price: Option<U256>,
) -> Result<Option<CurveNgAuxDelta>, IndexerError> {
    let row_u32 = u32::try_from(row).map_err(|_| IndexerError::Overflow("curve row u32"))?;
    let range = working
        .curve_ng
        .coin_range
        .get(row)
        .copied()
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "curve coin_range out of bounds",
        )))?;
    let start = usize::try_from(range.start).map_err(|_| IndexerError::Overflow("curve start"))?;
    let end = start
        .checked_add(n)
        .ok_or(IndexerError::Overflow("curve end"))?;
    let prev_balances = working
        .curve_ng
        .balances
        .get(start..end)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "curve balances range out of bounds",
        )))?
        .to_vec();
    let prev_stored_rates = working
        .curve_ng
        .stored_rates
        .get(start..end)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "curve stored_rates range out of bounds",
        )))?
        .to_vec();
    let prev_params = [
        *working
            .curve_ng
            .initial_a
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed("curve initial_a")))?,
        *working
            .curve_ng
            .future_a
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed("curve future_a")))?,
        *working
            .curve_ng
            .initial_a_time
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "curve initial_a_time",
            )))?,
        *working
            .curve_ng
            .future_a_time
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "curve future_a_time",
            )))?,
        *working
            .curve_ng
            .fee
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed("curve fee")))?,
        *working
            .curve_ng
            .offpeg_fee_multiplier
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed("curve offpeg")))?,
        *working
            .curve_ng
            .admin_fee
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed("curve admin_fee")))?,
    ];

    let mut next_balances = Vec::with_capacity(n);
    for idx in 0..n {
        let raw = require_refresh_ok(results, idx, "Curve.balances(uint256)")
            .or_else(|_| require_refresh_ok(results, n + 12 + idx, "Curve.balances(int128)"))?;
        let bal = curve_ng_ext::balancesCall::abi_decode_returns(raw).map_err(|e| {
            IndexerError::InvalidInput(Cow::Owned(format!("CurveNg.balances decode: {e}")))
        })?;
        next_balances.push(U256Bytes::from(bal));
    }
    let decode_u64_slot = |offset: usize, name: &'static str| -> Result<u64, IndexerError> {
        let raw = require_refresh_ok(results, n.saturating_add(offset), name)?;
        let val = curve_ng_ext::feeCall::abi_decode_returns(raw)
            .map_err(|e| IndexerError::InvalidInput(Cow::Owned(format!("{name} decode: {e}"))))?;
        u64::try_from(val).map_err(|_| IndexerError::Overflow(name))
    };
    let (next_stored_rates, next_params) = if results.get(n).is_none_or(|result| !result.succeeded)
    {
        let precision = working
            .curve_ng
            .a_precision_at(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "missing Curve v1 A precision",
            )))?;
        let a = decode_u64_slot(8, "CurveV1.A")?;
        let precise_a = if precision == 100 {
            let precise = decode_u64_slot(9, "CurveV1.A_precise")?;
            if precise / precision != a {
                return Err(IndexerError::InvalidInput(Cow::Borrowed(
                    "inconsistent Curve v1 amplification",
                )));
            }
            precise
        } else {
            a
        };
        let virtual_price = curve_ng_ext::get_virtual_priceCall::abi_decode_returns(
            require_refresh_ok(results, n + 10, "CurveV1.get_virtual_price")?,
        )
        .map_err(|e| {
            IndexerError::InvalidInput(Cow::Owned(format!("Curve v1 virtual price decode: {e}")))
        })?;
        if virtual_price.is_zero() {
            return Err(IndexerError::InvalidInput(Cow::Borrowed(
                "zero Curve v1 virtual price",
            )));
        }
        (
            Vec::from(prev_stored_rates.as_slice()),
            [
                precise_a,
                precise_a,
                0,
                0,
                decode_u64_slot(5, "CurveV1.fee")?,
                0,
                decode_u64_slot(7, "CurveV1.admin_fee")?,
            ],
        )
    } else {
        let rates_raw = require_refresh_ok(results, n, "CurveNg.stored_rates")?;
        let rates_u256 =
            curve_ng_ext::stored_ratesCall::abi_decode_returns(rates_raw).map_err(|e| {
                IndexerError::InvalidInput(Cow::Owned(format!("CurveNg.stored_rates decode: {e}")))
            })?;
        if rates_u256.len() != n {
            return Err(IndexerError::InvalidInput(Cow::Borrowed(
                "CurveNg.stored_rates length mismatch on refresh",
            )));
        }
        let mut next_stored_rates: Vec<U256Bytes> =
            rates_u256.into_iter().map(U256Bytes::from).collect();
        if working.curve_ng.flavor_at(row) == Some(hpm_pool_state::CurveStableFlavor::MetaPool)
            && let Some(rate) = next_stored_rates.get_mut(1)
        {
            let value = base_price.ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "missing pinned Curve base virtual price",
            )))?;
            *rate = rate
                .to_u256()
                .checked_mul(U256::from(hpm_pool_state::soa::WAD_FEE_DENOMINATOR))
                .and_then(|rate| rate.checked_div(value))
                .ok_or(IndexerError::Overflow("Curve metapool LP rate"))?
                .into();
        }

        (
            next_stored_rates,
            [
                decode_u64_slot(1, "CurveNg.initial_A")?,
                decode_u64_slot(2, "CurveNg.future_A")?,
                decode_u64_slot(3, "CurveNg.initial_A_time")?,
                decode_u64_slot(4, "CurveNg.future_A_time")?,
                decode_u64_slot(5, "CurveNg.fee")?,
                decode_u64_slot(6, "CurveNg.offpeg_fee_multiplier")?,
                decode_u64_slot(7, "CurveNg.admin_fee")?,
            ],
        )
    };

    if prev_balances == next_balances
        && prev_stored_rates == next_stored_rates
        && prev_params == next_params
    {
        return Ok(None);
    }

    Ok(Some(CurveNgAuxDelta {
        row_index: row_u32,
        prev_balances,
        prev_stored_rates,
        prev_params,
        next_balances,
        next_stored_rates,
        next_params,
    }))
}

async fn refresh_balancer_surge(
    client: &ErpcClient,
    header: &SnapshotHeader,
    snapshot: &PoolSnapshot,
    spans: &[(usize, BalancerVaultBinding, usize, usize)],
    results: &[MulticallResult],
) -> Result<BTreeMap<usize, [u64; 2]>, IndexerError> {
    let mut calls = Vec::new();
    let mut pending = Vec::new();
    let mut fees = BTreeMap::new();
    for &(row, binding, start, _) in spans {
        if !matches!(binding, BalancerVaultBinding::V3 { .. }) {
            continue;
        }
        let Some(config) = balancer_hook_config(results, start + BALANCER_V3_HOOKS_READ) else {
            continue;
        };
        if config.shouldCallBeforeSwap || config.shouldCallAfterSwap {
            continue;
        }
        if !config.shouldCallComputeDynamicSwapFee {
            fees.insert(row, [0, 0]);
            continue;
        }
        if snapshot.balancer.flavor_at(row) != Some(BalancerFlavor::StableSurge)
            || config.hooksContract.is_zero()
        {
            continue;
        }
        let Some(pool) = snapshot
            .balancer
            .addresses
            .get(row)
            .map(|address| address.to_address())
        else {
            continue;
        };
        calls.extend([
            mc_allow(
                config.hooksContract,
                balancer_ext::getMaxSurgeFeePercentageCall { pool }.abi_encode(),
            ),
            mc_allow(
                config.hooksContract,
                balancer_ext::getSurgeThresholdPercentageCall { pool }.abi_encode(),
            ),
        ]);
        pending.push((
            row,
            snapshot
                .balancer
                .pool_ids
                .get(row)
                .is_some_and(|pool| snapshot.bitmaps.active_pools.contains(pool.0)),
        ));
    }
    let mut results = client.multicall3_pinned(header, &calls).await?;
    let failed: Vec<_> = (0..calls.len())
        .filter(|&index| {
            !read_ok(&results, index) && pending.get(index / 2).is_some_and(|&(_, active)| active)
        })
        .collect();
    crate::hydration::refresh::retry_failed_reads(client, header, &calls, &mut results, &failed)
        .await?;
    for ((row, _), [fee, threshold]) in pending.into_iter().zip(results.as_chunks::<2>().0) {
        if fee.succeeded
            && threshold.succeeded
            && let Ok(fee) =
                balancer_ext::getMaxSurgeFeePercentageCall::abi_decode_returns(&fee.return_data)
            && let Ok(threshold) = balancer_ext::getSurgeThresholdPercentageCall::abi_decode_returns(
                &threshold.return_data,
            )
            && let (Ok(fee), Ok(threshold)) = (u64::try_from(fee), u64::try_from(threshold))
        {
            fees.insert(row, [fee, threshold]);
        }
    }
    Ok(fees)
}

fn balancer_hook_config(
    results: &[MulticallResult],
    index: usize,
) -> Option<balancer_ext::getHooksConfigReturn> {
    let result = results.get(index).filter(|result| result.succeeded)?;
    balancer_ext::getHooksConfigCall::abi_decode_returns(&result.return_data).ok()
}

#[expect(
    clippy::too_many_lines,
    reason = "validates Balancer V2/V3 Vault token order, scaling factors, swap fee, raw amplification, and hook parameters on pinned refresh"
)]
fn decode_balancer_refresh_delta(
    working: &PoolSnapshot,
    row: usize,
    binding: BalancerVaultBinding,
    results: &[MulticallResult],
    surge: Option<[u64; 2]>,
) -> Result<Option<BalancerAuxDelta>, IndexerError> {
    let row_u32 = u32::try_from(row).map_err(|_| IndexerError::Overflow("balancer row u32"))?;
    let pool_id = *working
        .balancer
        .pool_ids
        .get(row)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "balancer pool_id out of bounds",
        )))?;
    let range =
        working
            .balancer
            .token_range
            .get(row)
            .copied()
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "balancer token_range out of bounds",
            )))?;
    let start =
        usize::try_from(range.start).map_err(|_| IndexerError::Overflow("balancer start"))?;
    let n = usize::try_from(range.len).map_err(|_| IndexerError::Overflow("balancer len"))?;
    let end = start
        .checked_add(n)
        .ok_or(IndexerError::Overflow("balancer end"))?;

    let token_ids = working
        .csr
        .tokens_for_pool(pool_id)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "Balancer CSR pool missing token slice",
        )))?;
    let expected_tokens: Vec<Address> = token_ids
        .iter()
        .map(|tid| {
            let tidx = usize::try_from(tid.0).map_err(|_| IndexerError::Overflow("bal tid"))?;
            working
                .tokens
                .get(tidx)
                .map(|m| m.address.to_address())
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "Balancer token id out of bounds",
                )))
        })
        .collect::<Result<_, _>>()?;

    let prev_balances = working
        .balancer
        .balances
        .get(start..end)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "balancer balances range out of bounds",
        )))?
        .to_vec();
    let prev_scaling_factors = working
        .balancer
        .scaling_factors
        .get(start..end)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "balancer scaling_factors range out of bounds",
        )))?
        .to_vec();
    let prev_swap_fee_wad =
        *working
            .balancer
            .swap_fee_wad
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "balancer swap_fee_wad out of bounds",
            )))?;
    let prev_amplification =
        *working
            .balancer
            .amplification
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "balancer amplification out of bounds",
            )))?;

    let prev_precision = working.balancer.amp_precision.get(row).copied();
    let prev_surge = [
        working
            .balancer
            .max_surge_fee_wad
            .get(row)
            .copied()
            .unwrap_or_default(),
        working
            .balancer
            .surge_threshold_wad
            .get(row)
            .copied()
            .unwrap_or_default(),
    ];
    let prev_active = working.bitmaps.active_pools.contains(pool_id.0);

    let (mut returned_tokens, mut raw_balances) =
        match binding {
            BalancerVaultBinding::V2 { .. } => {
                let ret = balancer_ext::getPoolTokensCall::abi_decode_returns(require_refresh_ok(
                    results,
                    0,
                    "BalancerV2.Vault.getPoolTokens",
                )?)
                .map_err(|e| {
                    IndexerError::InvalidInput(Cow::Owned(format!(
                        "BalancerV2.Vault.getPoolTokens decode: {e}"
                    )))
                })?;
                (ret.tokens, ret.balances)
            }
            BalancerVaultBinding::V3 { .. } => {
                let ret = balancer_ext::getPoolTokenInfoCall::abi_decode_returns(
                    require_refresh_ok(results, 0, "BalancerV3.VaultExtension.getPoolTokenInfo")?,
                )
                .map_err(|e| {
                    IndexerError::InvalidInput(Cow::Owned(format!(
                        "BalancerV3.VaultExtension.getPoolTokenInfo decode: {e}"
                    )))
                })?;
                if ret.tokenInfo.len() != n {
                    return Err(IndexerError::InvalidInput(Cow::Borrowed(
                        "BalancerV3 tokenInfo length mismatch during pinned refresh",
                    )));
                }
                (ret.tokens, ret.balancesRaw)
            }
        };
    let phantom_index = if matches!(binding, BalancerVaultBinding::V2 { .. }) {
        let address = working
            .balancer
            .addresses
            .get(row)
            .ok_or(IndexerError::Overflow("Balancer address row"))?
            .to_address();
        crate::hydration::native::remove_phantom_bpt(
            address,
            &mut returned_tokens,
            &mut raw_balances,
        )
        .map_err(IndexerError::InvalidInput)?
    } else {
        None
    };
    if returned_tokens.len() != n || raw_balances.len() != n || returned_tokens != expected_tokens {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "Balancer vault token list/count mismatch during pinned refresh",
        )));
    }
    let next_balances: Vec<U256Bytes> = raw_balances.into_iter().map(U256Bytes::from).collect();

    // Fail closed on BOTH Balancer V3 `getPoolTokenRates` AND Balancer V2 `getScalingFactors` —
    // NEVER infer non-rate-bearing from a `1.0` scale or republish prior rates under a newer pin
    // (`R2-M5` / `R3-M5`).
    let next_scaling_factors = match binding {
        BalancerVaultBinding::V3 { .. } => {
            let raw_rates =
                require_refresh_ok(results, 1, "BalancerV3.VaultExtension.getPoolTokenRates")?;
            let rates = balancer_ext::getPoolTokenRatesCall::abi_decode_returns(raw_rates)
                .map_err(|e| {
                    IndexerError::InvalidInput(Cow::Owned(format!(
                        "BalancerV3.getPoolTokenRates decode: {e}"
                    )))
                })?;
            if rates.decimalScalingFactors.len() != n || rates.tokenRates.len() != n {
                return Err(IndexerError::InvalidInput(Cow::Borrowed(
                    "BalancerV3.getPoolTokenRates length mismatch on refresh",
                )));
            }
            let mut out = Vec::with_capacity(n);
            for (dec_scale, rate) in rates
                .decimalScalingFactors
                .iter()
                .zip(rates.tokenRates.iter())
            {
                if dec_scale.is_zero() || rate.is_zero() {
                    return Err(IndexerError::InvalidInput(Cow::Borrowed(
                        "BalancerV3.getPoolTokenRates returned zero scale or rate on refresh",
                    )));
                }
                let eff = dec_scale
                    .checked_mul(*rate)
                    .ok_or(IndexerError::Overflow("BalancerV3 scaling factor overflow"))?;
                out.push(U256Bytes::from(eff));
            }
            out
        }
        BalancerVaultBinding::V2 { .. } => {
            let raw_sf = require_refresh_ok(results, 1, "BalancerV2.getScalingFactors")?;
            let mut s =
                balancer_ext::getScalingFactorsCall::abi_decode_returns(raw_sf).map_err(|e| {
                    IndexerError::InvalidInput(Cow::Owned(format!(
                        "BalancerV2.getScalingFactors decode: {e}"
                    )))
                })?;
            crate::hydration::native::remove_phantom_scale(&mut s, phantom_index, n)
                .map_err(IndexerError::InvalidInput)?;
            if s.len() != n {
                return Err(IndexerError::InvalidInput(Cow::Borrowed(
                    "BalancerV2.getScalingFactors length mismatch on refresh",
                )));
            }
            if s.iter().any(U256::is_zero) {
                return Err(IndexerError::InvalidInput(Cow::Borrowed(
                    "BalancerV2.getScalingFactors returned zero scaling factor on refresh",
                )));
            }
            s.into_iter().map(U256Bytes::from).collect()
        }
    };

    let fee_raw = match binding {
        BalancerVaultBinding::V2 { .. } => {
            balancer_ext::getSwapFeePercentageCall::abi_decode_returns(require_refresh_ok(
                results,
                2,
                "BalancerV2.getSwapFeePercentage",
            )?)
            .map_err(|e| {
                IndexerError::InvalidInput(Cow::Owned(format!(
                    "BalancerV2.getSwapFeePercentage decode: {e}"
                )))
            })?
        }
        BalancerVaultBinding::V3 { .. } => {
            balancer_ext::getStaticSwapFeePercentageCall::abi_decode_returns(require_refresh_ok(
                results,
                2,
                "BalancerV3.VaultExtension.getStaticSwapFeePercentage",
            )?)
            .map_err(|e| {
                IndexerError::InvalidInput(Cow::Owned(format!(
                    "BalancerV3.getStaticSwapFeePercentage decode: {e}"
                )))
            })?
        }
    };
    let next_swap_fee_wad =
        u64::try_from(fee_raw).map_err(|_| IndexerError::Overflow("Balancer swapFee u64"))?;

    let (next_amplification, next_precision) = match results.get(3) {
        Some(r) if r.succeeded => {
            let amp = balancer_ext::getAmplificationParameterCall::abi_decode_returns(
                r.return_data.as_ref(),
            )
            .map_err(|e| {
                IndexerError::InvalidInput(Cow::Owned(format!(
                    "Balancer.getAmplificationParameter decode: {e}"
                )))
            })?;
            if amp.precision.is_zero() {
                return Err(IndexerError::InvalidInput(Cow::Borrowed(
                    "Balancer amplification precision is zero on refresh",
                )));
            }
            (
                u64::try_from(amp.value)
                    .map_err(|_| IndexerError::Overflow("Balancer amplification exceeds u64"))?,
                Some(u64::try_from(amp.precision).map_err(|_| {
                    IndexerError::Overflow("Balancer amplification precision exceeds u64")
                })?),
            )
        }
        _ if prev_amplification > 0 => {
            return Err(IndexerError::InvalidInput(Cow::Borrowed(
                "Balancer StablePool getAmplificationParameter failed on refresh; refusing silent WeightedPool downgrade",
            )));
        }
        _ => (0, prev_precision),
    };

    let next_surge = match binding {
        BalancerVaultBinding::V2 { .. } => Some(prev_surge),
        BalancerVaultBinding::V3 { .. } => surge.filter(|&[fee, threshold]| {
            let dynamic = balancer_hook_config(results, BALANCER_V3_HOOKS_READ)
                .is_some_and(|config| config.shouldCallComputeDynamicSwapFee);
            if dynamic {
                fee >= next_swap_fee_wad
                    && fee < hpm_pool_state::soa::WAD_FEE_DENOMINATOR
                    && threshold <= hpm_pool_state::soa::WAD_FEE_DENOMINATOR
            } else {
                working.balancer.flavor_at(row) != Some(BalancerFlavor::StableSurge)
            }
        }),
    };
    let flags = working
        .csr
        .locator(pool_id)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "Balancer pool locator missing",
        )))?
        .flags;
    let next_active = next_surge.is_some()
        && next_balances
            .iter()
            .all(|balance| !balance.to_u256().is_zero())
        && flags.contains(PoolFlags::VERIFIED_CODEHASH)
        && !flags.contains(PoolFlags::PAUSED);
    let next_surge = next_surge.unwrap_or(prev_surge);

    if prev_balances == next_balances
        && prev_scaling_factors == next_scaling_factors
        && prev_swap_fee_wad == next_swap_fee_wad
        && prev_amplification == next_amplification
        && prev_precision == next_precision
        && prev_surge == next_surge
        && prev_active == next_active
    {
        return Ok(None);
    }

    Ok(Some(BalancerAuxDelta {
        row_index: row_u32,
        prev_balances,
        prev_scaling_factors,
        prev_swap_fee_wad,
        prev_amplification,
        next_balances,
        next_scaling_factors,
        next_swap_fee_wad,
        next_amplification,
        parameters: Some(BalancerAuxParameters {
            prev_precision,
            next_precision,
            prev_surge,
            next_surge,
            prev_active,
            next_active,
        }),
    }))
}

#[expect(
    clippy::too_many_lines,
    reason = "decodes all Pendle readState fields and SY exchangeRate into a reversible diff"
)]
fn decode_pendle_refresh_delta(
    working: &PoolSnapshot,
    row: usize,
    block_timestamp: u64,
    results: &[MulticallResult],
) -> Result<Option<PendleAuxDelta>, IndexerError> {
    let row_u32 = u32::try_from(row).map_err(|_| IndexerError::Overflow("pendle row u32"))?;
    let st = pendle_ext::readStateCall::abi_decode_returns(require_refresh_ok(
        results,
        0,
        "Pendle.readState",
    )?)
    .map_err(|e| IndexerError::InvalidInput(Cow::Owned(format!("Pendle.readState decode: {e}"))))?;
    let py_index = pendle_abi::exchangeRateCall::abi_decode_returns(require_refresh_ok(
        results,
        1,
        "Pendle.SY.exchangeRate",
    )?)
    .map_err(|e| {
        IndexerError::InvalidInput(Cow::Owned(format!("Pendle.exchangeRate decode: {e}")))
    })?;

    let next_total_pt =
        i128::try_from(st.totalPt).map_err(|_| IndexerError::Overflow("Pendle totalPt"))?;
    let next_total_sy =
        i128::try_from(st.totalSy).map_err(|_| IndexerError::Overflow("Pendle totalSy"))?;
    let next_total_lp =
        i128::try_from(st.totalLp).map_err(|_| IndexerError::Overflow("Pendle totalLp"))?;
    let next_scalar_root =
        i128::try_from(st.scalarRoot).map_err(|_| IndexerError::Overflow("Pendle scalarRoot"))?;
    let next_expiry =
        u64::try_from(st.expiry).map_err(|_| IndexerError::Overflow("Pendle expiry"))?;
    let next_ln_fee_rate_root = u64::try_from(st.lnFeeRateRoot)
        .map_err(|_| IndexerError::Overflow("Pendle lnFeeRateRoot"))?;
    let next_reserve_fee_percent = u8::try_from(st.reserveFeePercent)
        .map_err(|_| IndexerError::Overflow("Pendle reserveFeePercent"))?;
    if next_reserve_fee_percent > 100 {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "Pendle reserveFeePercent exceeds 100 on refresh",
        )));
    }
    let next_last_ln_implied_rate = u64::try_from(st.lastLnImpliedRate)
        .map_err(|_| IndexerError::Overflow("Pendle lastLnImpliedRate"))?;
    let next_py_index_stored = U256Bytes::from(py_index);

    let prev_total_pt = *working
        .pendle
        .total_pt
        .get(row)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed("pendle total_pt")))?;
    let prev_total_sy = *working
        .pendle
        .total_sy
        .get(row)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed("pendle total_sy")))?;
    let prev_total_lp = *working
        .pendle
        .total_lp
        .get(row)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed("pendle total_lp")))?;
    let prev_scalar_root =
        *working
            .pendle
            .scalar_root
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "pendle scalar_root",
            )))?;
    let prev_expiry = *working
        .pendle
        .expiry
        .get(row)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed("pendle expiry")))?;
    let prev_ln_fee_rate_root =
        *working
            .pendle
            .ln_fee_rate_root
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "pendle ln_fee_rate_root",
            )))?;
    let prev_reserve_fee_percent =
        *working
            .pendle
            .reserve_fee_percent
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "pendle reserve_fee_percent",
            )))?;
    let prev_last_ln_implied_rate =
        *working
            .pendle
            .last_ln_implied_rate
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "pendle last_ln_implied_rate",
            )))?;
    let prev_py_index_stored =
        *working
            .pendle
            .py_index_stored
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "pendle py_index_stored",
            )))?;
    let prev_py_index_last_updated =
        *working
            .pendle
            .py_index_last_updated
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "pendle py_index_last_updated",
            )))?;

    if prev_total_pt == next_total_pt
        && prev_total_sy == next_total_sy
        && prev_total_lp == next_total_lp
        && prev_scalar_root == next_scalar_root
        && prev_expiry == next_expiry
        && prev_ln_fee_rate_root == next_ln_fee_rate_root
        && prev_reserve_fee_percent == next_reserve_fee_percent
        && prev_last_ln_implied_rate == next_last_ln_implied_rate
        && prev_py_index_stored == next_py_index_stored
        && prev_py_index_last_updated == block_timestamp
    {
        return Ok(None);
    }

    Ok(Some(PendleAuxDelta {
        row_index: row_u32,
        prev_total_pt,
        prev_total_sy,
        prev_total_lp,
        prev_scalar_root,
        prev_expiry,
        prev_ln_fee_rate_root,
        prev_reserve_fee_percent,
        prev_last_ln_implied_rate,
        prev_py_index_stored,
        prev_py_index_last_updated,
        next_total_pt,
        next_total_sy,
        next_total_lp,
        next_scalar_root,
        next_expiry,
        next_ln_fee_rate_root,
        next_reserve_fee_percent,
        next_last_ln_implied_rate,
        next_py_index_stored,
        next_py_index_last_updated: block_timestamp,
    }))
}

fn decode_erc4626_refresh_delta(
    working: &PoolSnapshot,
    row: usize,
    results: &[MulticallResult],
) -> Result<Option<Erc4626AuxDelta>, IndexerError> {
    let row_u32 = u32::try_from(row).map_err(|_| IndexerError::Overflow("erc4626 row u32"))?;
    let pause_state = *working
        .erc4626
        .pause_state
        .get(row)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "erc4626 pause_state out of bounds",
        )))?;
    let prev_total_assets =
        *working
            .erc4626
            .total_assets
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "erc4626 total_assets out of bounds",
            )))?;
    let prev_total_supply =
        *working
            .erc4626
            .total_supply
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "erc4626 total_supply out of bounds",
            )))?;
    let prev_max_deposit =
        *working
            .erc4626
            .max_deposit
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "erc4626 max_deposit out of bounds",
            )))?;
    let prev_max_redeem =
        *working
            .erc4626
            .max_redeem
            .get(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "erc4626 max_redeem out of bounds",
            )))?;

    let next_assets = erc4626_abi::totalAssetsCall::abi_decode_returns(require_refresh_ok(
        results,
        0,
        "ERC4626.totalAssets",
    )?)
    .map_err(|e| {
        IndexerError::InvalidInput(Cow::Owned(format!("ERC4626.totalAssets decode: {e}")))
    })?;
    let next_supply = erc20_abi::totalSupplyCall::abi_decode_returns(require_refresh_ok(
        results,
        1,
        "ERC4626.totalSupply",
    )?)
    .map_err(|e| {
        IndexerError::InvalidInput(Cow::Owned(format!("ERC4626.totalSupply decode: {e}")))
    })?;
    let next_max_dep_u256 = if matches!(
        pause_state,
        VaultPauseState::DepositsPaused | VaultPauseState::FullyPaused
    ) {
        U256::ZERO
    } else {
        // Fail closed to `U256::ZERO` on revert/decode error so a paused or broken vault is NEVER
        // advertised with stale open deposit capacity!
        results
            .get(2)
            .filter(|r| r.succeeded)
            .and_then(|r| {
                erc4626_abi::maxDepositCall::abi_decode_returns(r.return_data.as_ref()).ok()
            })
            .unwrap_or(U256::ZERO)
    };
    let vault_underlying_bal = results
        .get(3)
        .filter(|r| r.succeeded)
        .and_then(|r| erc20_abi::balanceOfCall::abi_decode_returns(r.return_data.as_ref()).ok());
    let next_max_red_u256 =
        compute_erc4626_max_redeem(next_assets, next_supply, vault_underlying_bal, pause_state);

    let next_total_assets = U256Bytes::from(next_assets);
    let next_total_supply = U256Bytes::from(next_supply);
    let next_max_deposit = U256Bytes::from(next_max_dep_u256);
    let next_max_redeem = U256Bytes::from(next_max_red_u256);

    if prev_total_assets == next_total_assets
        && prev_total_supply == next_total_supply
        && prev_max_deposit == next_max_deposit
        && prev_max_redeem == next_max_redeem
    {
        return Ok(None);
    }

    Ok(Some(Erc4626AuxDelta {
        row_index: row_u32,
        prev_total_assets,
        prev_total_supply,
        prev_max_deposit,
        prev_max_redeem,
        next_total_assets,
        next_total_supply,
        next_max_deposit,
        next_max_redeem,
    }))
}

#[derive(Clone, Copy, Debug, Default)]
struct BlockApplyCounts {
    uni_v2: usize,
    clmm: usize,
    auxiliary: usize,
}

struct FactoryWatch {
    factories: Vec<WatchedFactory>,
    venues: Vec<crate::pool_discovery::ComposedDiscoveryVenue>,
}

struct PoolAddressLookup {
    uni_v2: HashMap<Address, u32>,
    aero_v2: HashMap<Address, u32>,
    uni_v3: HashMap<Address, u32>,
    aero_cl: HashMap<Address, u32>,
    uni_v4_by_id: HashMap<B256, u32>,
    uni_v4_managers: HashSet<Address>,
    curve_ng: HashMap<Address, u32>,
    balancer: HashMap<Address, u32>,
    balancer_vaults: HashSet<Address>,
    pendle: HashMap<Address, u32>,
    pendle_sy_tokens: HashSet<Address>,
    erc4626: HashMap<Address, u32>,
    watched_factories: HashMap<Address, PoolKindTag>,
}

async fn fetch_contiguous_headers(
    client: &ErpcClient,
    chain: Chain,
    from_block: u64,
    target_block: u64,
    initial_parent: B256,
) -> Result<(Vec<SnapshotHeader>, Option<(u64, B256, B256)>), IndexerError> {
    use std::ops::ControlFlow;

    let mut headers = Vec::new();
    let mut expected_parent = initial_parent;
    let outcome = client
        .visit_snapshot_headers(chain, from_block..=target_block, |header| {
            if header.parent_hash != expected_parent {
                return ControlFlow::Break((
                    header.block_number,
                    expected_parent,
                    header.parent_hash,
                ));
            }
            expected_parent = header.block_hash;
            headers.push(header);
            ControlFlow::Continue(())
        })
        .await?;
    Ok((headers, outcome.break_value()))
}

fn verify_logs_match_headers(
    chain: Chain,
    headers: &[SnapshotHeader],
    logs_by_block: &BTreeMap<u64, Vec<Log>>,
) -> Result<(), IndexerError> {
    for hdr in headers {
        if let Some(blk_logs) = logs_by_block.get(&hdr.block_number) {
            for log in blk_logs {
                if log.block_hash != Some(hdr.block_hash) {
                    return Err(IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                        chain,
                        expected: hdr.block_hash,
                        observed: log.block_hash.unwrap_or(B256::ZERO),
                    }));
                }
            }
        }
    }
    Ok(())
}

impl PoolAddressLookup {
    #[expect(
        clippy::too_many_lines,
        reason = "indexes all 9 pool families plus Balancer vaults, Pendle SY tokens, and watched factories in one snapshot pass"
    )]
    fn from_snapshot(
        snap: &PoolSnapshot,
        refresh_meta: &HashMap<Address, PoolRefreshMeta>,
        factories: &[WatchedFactory],
    ) -> Result<Self, IndexerError> {
        let mut uni_v2 = HashMap::with_capacity(snap.uni_v2.addresses.len());
        for (idx, addr) in snap.uni_v2.addresses.iter().enumerate() {
            if snap.uni_v2.pool_ids.get(idx).is_none_or(|&pool| {
                crate::hydration::refresh::native_protocol(snap, pool).is_none()
            }) && let Ok(r) = u32::try_from(idx)
            {
                uni_v2.insert(addr.to_address(), r);
            }
        }
        let mut aero_v2 = HashMap::with_capacity(snap.aero_v2.addresses.len());
        for (idx, addr) in snap.aero_v2.addresses.iter().enumerate() {
            if let Ok(r) = u32::try_from(idx) {
                aero_v2.insert(addr.to_address(), r);
            }
        }
        let mut uni_v3 = HashMap::with_capacity(snap.uni_v3.addresses.len());
        for (idx, addr) in snap.uni_v3.addresses.iter().enumerate() {
            if !crate::hydration::is_native_clmm(&snap.uni_v3, idx)
                && snap.uni_v3.pool_ids.get(idx).is_none_or(|&pool| {
                    crate::hydration::refresh::native_protocol(snap, pool).is_none()
                })
                && let Ok(r) = u32::try_from(idx)
            {
                uni_v3.insert(addr.to_address(), r);
            }
        }
        let mut aero_cl = HashMap::with_capacity(snap.aero_cl.addresses.len());
        for (idx, addr) in snap.aero_cl.addresses.iter().enumerate() {
            if let Ok(r) = u32::try_from(idx) {
                aero_cl.insert(addr.to_address(), r);
            }
        }
        let mut uni_v4_by_id = HashMap::with_capacity(snap.uni_v4.pool_keys.len());
        let mut uni_v4_managers = HashSet::new();
        for (idx, key) in snap.uni_v4.pool_keys.iter().enumerate() {
            let pid = compute_univ4_pool_id(key)?;
            if let Ok(r) = u32::try_from(idx) {
                uni_v4_by_id.insert(pid, r);
            }
            if let Some(mgr) = snap.uni_v4.clmm.addresses.get(idx) {
                uni_v4_managers.insert(mgr.to_address());
            }
        }
        let mut curve_ng = HashMap::with_capacity(snap.curve_ng.addresses.len());
        for (idx, addr) in snap.curve_ng.addresses.iter().enumerate() {
            if let Ok(r) = u32::try_from(idx) {
                curve_ng.insert(addr.to_address(), r);
            }
        }
        let mut balancer = HashMap::with_capacity(snap.balancer.addresses.len());
        let mut balancer_vaults = HashSet::new();
        for (idx, addr) in snap.balancer.addresses.iter().enumerate() {
            let pool_addr = addr.to_address();
            if let Ok(r) = u32::try_from(idx) {
                balancer.insert(pool_addr, r);
            }
            if let Some(binding) = refresh_meta
                .get(&pool_addr)
                .copied()
                .and_then(PoolRefreshMeta::balancer_vault_binding)
            {
                balancer_vaults.insert(binding.vault_address());
            }
        }
        let mut pendle = HashMap::with_capacity(snap.pendle.addresses.len());
        let mut pendle_sy_tokens = HashSet::new();
        for (idx, (&pool_id, addr)) in snap
            .pendle
            .pool_ids
            .iter()
            .zip(snap.pendle.addresses.iter())
            .enumerate()
        {
            if let Ok(r) = u32::try_from(idx) {
                pendle.insert(addr.to_address(), r);
            }
            // Canonical Pendle CSR token order is `[PT, SY]` -> index 1 is `SY`.
            if let Some(sy_tid) = snap
                .csr
                .tokens_for_pool(pool_id)
                .and_then(|toks| toks.get(1).copied())
                && let Ok(sy_idx) = usize::try_from(sy_tid.0)
                && let Some(token) = snap.tokens.get(sy_idx)
            {
                pendle_sy_tokens.insert(token.address.to_address());
            }
        }
        let mut erc4626 = HashMap::with_capacity(snap.erc4626.vault_addresses.len());
        for (idx, addr) in snap.erc4626.vault_addresses.iter().enumerate() {
            if let Ok(r) = u32::try_from(idx) {
                erc4626.insert(addr.to_address(), r);
            }
        }
        let mut watched_factories = HashMap::with_capacity(factories.len());
        for wf in factories {
            watched_factories.insert(wf.address, wf.pool_kind);
        }
        Ok(Self {
            uni_v2,
            aero_v2,
            uni_v3,
            aero_cl,
            uni_v4_by_id,
            uni_v4_managers,
            curve_ng,
            balancer,
            balancer_vaults,
            pendle,
            pendle_sy_tokens,
            erc4626,
            watched_factories,
        })
    }

    fn watched_addresses(&self) -> Vec<Address> {
        let mut set: Vec<Address> = Vec::with_capacity(
            self.uni_v2
                .len()
                .saturating_add(self.aero_v2.len())
                .saturating_add(self.uni_v3.len())
                .saturating_add(self.aero_cl.len())
                .saturating_add(self.uni_v4_managers.len())
                .saturating_add(self.curve_ng.len())
                .saturating_add(self.balancer.len())
                .saturating_add(self.balancer_vaults.len())
                .saturating_add(self.pendle.len())
                .saturating_add(self.pendle_sy_tokens.len())
                .saturating_add(self.erc4626.len())
                .saturating_add(self.watched_factories.len()),
        );
        set.extend(self.uni_v2.keys().copied());
        set.extend(self.aero_v2.keys().copied());
        set.extend(self.uni_v3.keys().copied());
        set.extend(self.aero_cl.keys().copied());
        set.extend(self.uni_v4_managers.iter().copied());
        set.extend(self.curve_ng.keys().copied());
        set.extend(self.balancer.keys().copied());
        set.extend(self.balancer_vaults.iter().copied());
        set.extend(self.pendle.keys().copied());
        set.extend(self.pendle_sy_tokens.iter().copied());
        set.extend(self.erc4626.keys().copied());
        set.extend(self.watched_factories.keys().copied());
        set.sort_unstable();
        set.dedup();
        set
    }

    fn is_non_log_emitter(&self, addr: Address) -> bool {
        self.curve_ng.contains_key(&addr)
            || self.balancer.contains_key(&addr)
            || self.balancer_vaults.contains(&addr)
            || self.pendle.contains_key(&addr)
            || self.pendle_sy_tokens.contains(&addr)
            || self.erc4626.contains_key(&addr)
    }

    fn non_log_emitter_addresses(&self) -> Vec<Address> {
        let mut set: Vec<Address> = Vec::with_capacity(
            self.curve_ng
                .len()
                .saturating_add(self.balancer.len())
                .saturating_add(self.balancer_vaults.len())
                .saturating_add(self.pendle.len())
                .saturating_add(self.pendle_sy_tokens.len())
                .saturating_add(self.erc4626.len()),
        );
        set.extend(self.curve_ng.keys().copied());
        set.extend(self.balancer.keys().copied());
        set.extend(self.balancer_vaults.iter().copied());
        set.extend(self.pendle.keys().copied());
        set.extend(self.pendle_sy_tokens.iter().copied());
        set.extend(self.erc4626.keys().copied());
        set.sort_unstable();
        set.dedup();
        set
    }

    fn has_any_non_log_emitters(&self) -> bool {
        !self.curve_ng.is_empty()
            || !self.balancer.is_empty()
            || !self.balancer_vaults.is_empty()
            || !self.pendle.is_empty()
            || !self.pendle_sy_tokens.is_empty()
            || !self.erc4626.is_empty()
    }

    fn log_only_watched_addresses(&self) -> Vec<Address> {
        let mut set: Vec<Address> = Vec::with_capacity(
            self.uni_v2
                .len()
                .saturating_add(self.aero_v2.len())
                .saturating_add(self.uni_v3.len())
                .saturating_add(self.aero_cl.len())
                .saturating_add(self.uni_v4_managers.len())
                .saturating_add(self.watched_factories.len()),
        );
        set.extend(self.uni_v2.keys().copied());
        set.extend(self.aero_v2.keys().copied());
        set.extend(self.uni_v3.keys().copied());
        set.extend(self.aero_cl.keys().copied());
        set.extend(self.uni_v4_managers.iter().copied());
        set.extend(self.watched_factories.keys().copied());
        set.sort_unstable();
        set.dedup();
        if !set.is_empty() && self.has_any_non_log_emitters() {
            let non_log = self.non_log_emitter_addresses();
            subtract_sorted_in_place(&mut set, &non_log);
        }
        set
    }
}

/// Removes all addresses present in sorted `excluded` from sorted `sorted` in `O(N + M)` time
/// using a two-pointer slice cursor without unchecked indexing.
fn subtract_sorted_in_place(sorted: &mut Vec<Address>, mut excluded: &[Address]) {
    if excluded.is_empty() {
        return;
    }
    sorted.retain(|addr| {
        while let Some((&ex, rest)) = excluded.split_first() {
            match ex.cmp(addr) {
                std::cmp::Ordering::Less => excluded = rest,
                std::cmp::Ordering::Equal => return false,
                std::cmp::Ordering::Greater => return true,
            }
        }
        true
    });
}

fn group_canonical_logs_by_block(logs: Vec<Log>) -> BTreeMap<u64, Vec<Log>> {
    let mut grouped: BTreeMap<u64, Vec<Log>> = BTreeMap::new();
    for log in logs {
        if log.removed {
            continue;
        }
        if let Some(blk) = log.block_number {
            grouped.entry(blk).or_default().push(log);
        }
    }
    for block_logs in grouped.values_mut() {
        block_logs.sort_unstable_by_key(|l| (l.transaction_index, l.log_index));
    }
    grouped
}

#[derive(Clone, Copy)]
struct U256PairSpan {
    prev: (U256, U256),
    next: (U256, U256),
}

#[derive(Clone, Copy)]
struct V2ReserveSpan {
    prev: (u128, u128),
    next: (u128, u128),
}

#[derive(Clone, Copy)]
struct ClmmStatePoint {
    sqrt_price_x96: U256Bytes,
    tick: i32,
    liquidity: u128,
}

#[derive(Clone, Copy)]
struct StagedTickNet {
    prev_net: i128,
    prev_gross: u128,
    next_net: i128,
    next_gross: u128,
}

#[expect(
    clippy::too_many_lines,
    reason = "decodes all canonical AMM/CLMM log delta events and factory pool-creation events cleanly into reversible per-block diffs"
)]
fn build_block_delta(
    working: &PoolSnapshot,
    lookup: &PoolAddressLookup,
    header: &SnapshotHeader,
    logs: &[Log],
) -> Result<
    (
        ReversibleBlockDelta,
        ReversibleAuxiliaryDelta,
        Vec<PersistedFactoryCreation>,
    ),
    IndexerError,
> {
    // Coalesce multiple events touching the same pool within one block into (block_start, block_end).
    let mut v2_staged: BTreeMap<u32, V2ReserveSpan> = BTreeMap::new();
    let mut clmm_staged: BTreeMap<(PoolKindTag, u32), (ClmmStatePoint, ClmmStatePoint)> =
        BTreeMap::new();
    let mut clmm_tick_net_staged: BTreeMap<(PoolKindTag, u32, i32), StagedTickNet> =
        BTreeMap::new();
    let mut aero_v2_staged: BTreeMap<u32, U256PairSpan> = BTreeMap::new();
    let mut factory_creations: Vec<PersistedFactoryCreation> = Vec::new();

    for log in logs {
        let Some(&topic0) = log.topics().first() else {
            continue;
        };
        let emitter = log.address();

        if let Some(creation) = decode_factory_creation_log(lookup, header, log, topic0, emitter)? {
            factory_creations.push(creation);
            continue;
        }

        if topic0 == uni_v2_abi::Sync::SIGNATURE_HASH
            && let Some(&row_u32) = lookup.uni_v2.get(&emitter)
        {
            let decoded = uni_v2_abi::Sync::decode_log_data(log.data()).map_err(|e| {
                IndexerError::AbiDecode {
                    context: "UniV2.Sync",
                    detail: Cow::Owned(e.to_string()),
                }
            })?;
            let row =
                usize::try_from(row_u32).map_err(|_| IndexerError::Overflow("uni_v2 row index"))?;
            let prev_r0 = working.uni_v2.reserve0.get(row).copied().unwrap_or(0);
            let prev_r1 = working.uni_v2.reserve1.get(row).copied().unwrap_or(0);
            let next_r0 = decoded.reserve0.to::<u128>();
            let next_r1 = decoded.reserve1.to::<u128>();
            v2_staged
                .entry(row_u32)
                .and_modify(|e| e.next = (next_r0, next_r1))
                .or_insert(V2ReserveSpan {
                    prev: (prev_r0, prev_r1),
                    next: (next_r0, next_r1),
                });
            continue;
        }

        if topic0 == solidly_v2_abi::Sync::SIGNATURE_HASH
            && let Some(&row_u32) = lookup.aero_v2.get(&emitter)
        {
            let decoded = solidly_v2_abi::Sync::decode_log_data(log.data()).map_err(|e| {
                IndexerError::AbiDecode {
                    context: "SolidlyV2.Sync",
                    detail: Cow::Owned(e.to_string()),
                }
            })?;
            let row = usize::try_from(row_u32)
                .map_err(|_| IndexerError::Overflow("aero_v2 row index"))?;
            let prev_r0 = working
                .aero_v2
                .reserve0
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            let prev_r1 = working
                .aero_v2
                .reserve1
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            aero_v2_staged
                .entry(row_u32)
                .and_modify(|e| e.next = (decoded.reserve0, decoded.reserve1))
                .or_insert(U256PairSpan {
                    prev: (prev_r0, prev_r1),
                    next: (decoded.reserve0, decoded.reserve1),
                });
            continue;
        }

        if topic0 == uni_v3_abi::Swap::SIGNATURE_HASH
            && let Some((tag, row_u32)) = lookup_clmm_v3_or_aero(lookup, emitter)
        {
            let decoded = uni_v3_abi::Swap::decode_log_data(log.data()).map_err(|e| {
                IndexerError::AbiDecode {
                    context: "CLMM.Swap",
                    detail: Cow::Owned(e.to_string()),
                }
            })?;
            let prev = read_clmm_point(working, tag, row_u32)?;
            let next = ClmmStatePoint {
                sqrt_price_x96: U256Bytes::from(U256::from(decoded.sqrtPriceX96)),
                tick: decoded.tick.as_i32(),
                liquidity: decoded.liquidity,
            };
            clmm_staged
                .entry((tag, row_u32))
                .and_modify(|e| e.1 = next)
                .or_insert((prev, next));
            continue;
        }

        if topic0 == univ3_ext::Mint::SIGNATURE_HASH
            && let Some((tag, row_u32)) = lookup_clmm_v3_or_aero(lookup, emitter)
        {
            let decoded =
                univ3_ext::Mint::decode_raw_log(log.topics().iter().copied(), &log.data().data)
                    .map_err(|e| IndexerError::AbiDecode {
                        context: "CLMM.Mint",
                        detail: Cow::Owned(e.to_string()),
                    })?;
            let delta_i128 = i128::try_from(decoded.amount)
                .map_err(|_| IndexerError::Overflow("CLMM Mint amount exceeds i128::MAX"))?;
            apply_clmm_liquidity_delta(
                working,
                &mut clmm_staged,
                &mut clmm_tick_net_staged,
                ClmmLiquidityMutation {
                    tag,
                    row_u32,
                    tick_lower: decoded.tickLower.as_i32(),
                    tick_upper: decoded.tickUpper.as_i32(),
                    liq_delta: delta_i128,
                },
            )?;
            continue;
        }

        if topic0 == univ3_ext::Burn::SIGNATURE_HASH
            && let Some((tag, row_u32)) = lookup_clmm_v3_or_aero(lookup, emitter)
        {
            let decoded =
                univ3_ext::Burn::decode_raw_log(log.topics().iter().copied(), &log.data().data)
                    .map_err(|e| IndexerError::AbiDecode {
                        context: "CLMM.Burn",
                        detail: Cow::Owned(e.to_string()),
                    })?;
            let signed_amt = i128::try_from(decoded.amount)
                .map_err(|_| IndexerError::Overflow("CLMM Burn amount exceeds i128::MAX"))?;
            let neg_delta = signed_amt
                .checked_neg()
                .ok_or(IndexerError::Overflow("CLMM Burn negation overflow"))?;
            apply_clmm_liquidity_delta(
                working,
                &mut clmm_staged,
                &mut clmm_tick_net_staged,
                ClmmLiquidityMutation {
                    tag,
                    row_u32,
                    tick_lower: decoded.tickLower.as_i32(),
                    tick_upper: decoded.tickUpper.as_i32(),
                    liq_delta: neg_delta,
                },
            )?;
            continue;
        }

        if topic0 == uni_v4_abi::Swap::SIGNATURE_HASH
            && let Some(&pool_id) = log.topics().get(1)
            && let Some(&row_u32) = lookup.uni_v4_by_id.get(&pool_id)
        {
            let row =
                usize::try_from(row_u32).map_err(|_| IndexerError::Overflow("uni_v4 row index"))?;
            if working
                .uni_v4
                .clmm
                .addresses
                .get(row)
                .is_none_or(|a| a.to_address() != emitter)
            {
                continue;
            }
            let decoded = uni_v4_abi::Swap::decode_log_data(log.data()).map_err(|e| {
                IndexerError::AbiDecode {
                    context: "UniV4.Swap",
                    detail: Cow::Owned(e.to_string()),
                }
            })?;
            let prev = read_clmm_point(working, PoolKindTag::UniV4, row_u32)?;
            let next = ClmmStatePoint {
                sqrt_price_x96: U256Bytes::from(U256::from(decoded.sqrtPriceX96)),
                tick: decoded.tick.as_i32(),
                liquidity: decoded.liquidity,
            };
            clmm_staged
                .entry((PoolKindTag::UniV4, row_u32))
                .and_modify(|e| e.1 = next)
                .or_insert((prev, next));
            continue;
        }

        if topic0 == uni_v4_abi::ModifyLiquidity::SIGNATURE_HASH
            && let Some(&pool_id) = log.topics().get(1)
            && let Some(&row_u32) = lookup.uni_v4_by_id.get(&pool_id)
        {
            let row =
                usize::try_from(row_u32).map_err(|_| IndexerError::Overflow("uni_v4 row index"))?;
            if working
                .uni_v4
                .clmm
                .addresses
                .get(row)
                .is_none_or(|a| a.to_address() != emitter)
            {
                continue;
            }
            let decoded =
                uni_v4_abi::ModifyLiquidity::decode_log_data(log.data()).map_err(|e| {
                    IndexerError::AbiDecode {
                        context: "UniV4.ModifyLiquidity",
                        detail: Cow::Owned(e.to_string()),
                    }
                })?;
            let delta_i128 = i128::try_from(decoded.liquidityDelta).map_err(|_| {
                IndexerError::Overflow("UniV4 ModifyLiquidity liquidityDelta exceeds i128")
            })?;
            apply_clmm_liquidity_delta(
                working,
                &mut clmm_staged,
                &mut clmm_tick_net_staged,
                ClmmLiquidityMutation {
                    tag: PoolKindTag::UniV4,
                    row_u32,
                    tick_lower: decoded.tickLower.as_i32(),
                    tick_upper: decoded.tickUpper.as_i32(),
                    liq_delta: delta_i128,
                },
            )?;
        }
    }

    let mut uni_v2_deltas = Vec::with_capacity(v2_staged.len());
    for (row_index, span) in v2_staged {
        let (prev_r0, prev_r1) = span.prev;
        let (next_r0, next_r1) = span.next;
        if prev_r0 != next_r0 || prev_r1 != next_r1 {
            uni_v2_deltas.push(UniV2Delta {
                row_index,
                prev_reserve0: prev_r0,
                prev_reserve1: prev_r1,
                next_reserve0: next_r0,
                next_reserve1: next_r1,
            });
        }
    }

    let mut clmm_deltas = Vec::with_capacity(clmm_staged.len());
    for ((protocol, row_index), (prev, next)) in clmm_staged {
        if prev.sqrt_price_x96 != next.sqrt_price_x96
            || prev.tick != next.tick
            || prev.liquidity != next.liquidity
        {
            clmm_deltas.push(ClmmDelta {
                protocol,
                row_index,
                prev_sqrt_price_x96: prev.sqrt_price_x96,
                prev_tick: prev.tick,
                prev_liquidity: prev.liquidity,
                next_sqrt_price_x96: next.sqrt_price_x96,
                next_tick: next.tick,
                next_liquidity: next.liquidity,
            });
        }
    }

    let mut aero_v2_deltas = Vec::with_capacity(aero_v2_staged.len());
    for (row_index, span) in aero_v2_staged {
        if span.prev != span.next {
            aero_v2_deltas.push(AeroV2AuxDelta {
                row_index,
                prev_reserve0: U256Bytes::from(span.prev.0),
                prev_reserve1: U256Bytes::from(span.prev.1),
                next_reserve0: U256Bytes::from(span.next.0),
                next_reserve1: U256Bytes::from(span.next.1),
            });
        }
    }

    let mut clmm_tick_net_deltas = Vec::with_capacity(clmm_tick_net_staged.len());
    for ((protocol, pool_row_index, tick_idx), staged) in clmm_tick_net_staged {
        if staged.next_gross == 0 && staged.next_net != 0 {
            return Err(IndexerError::Overflow(
                "CLMM cleared tick (liquidity_gross == 0) has non-zero liquidity_net",
            ));
        }
        if staged.prev_gross != staged.next_gross || staged.prev_net != staged.next_net {
            clmm_tick_net_deltas.push(ClmmTickNetAuxDelta {
                protocol,
                pool_row_index,
                tick_idx,
                prev_liquidity_net: staged.prev_net,
                prev_liquidity_gross: staged.prev_gross,
                next_liquidity_net: staged.next_net,
                next_liquidity_gross: staged.next_gross,
            });
        }
    }

    let delta = ReversibleBlockDelta {
        block_number: header.block_number,
        block_hash: B256Bytes::from(header.block_hash),
        parent_hash: B256Bytes::from(header.parent_hash),
        uni_v2_deltas,
        clmm_deltas,
    };
    let aux_delta = ReversibleAuxiliaryDelta {
        block_number: header.block_number,
        block_hash: B256Bytes::from(header.block_hash),
        aero_v2_deltas,
        erc4626_deltas: Vec::new(),
        clmm_tick_net_deltas,
        curve_ng_deltas: Vec::new(),
        balancer_deltas: Vec::new(),
        pendle_deltas: Vec::new(),
        extended_pool_deltas: Vec::new(),
        structural_swap: None,
    };

    Ok((delta, aux_delta, factory_creations))
}

#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive factory pool-creation log decoder spanning all factory-deployed PoolKindTag families"
)]
fn decode_factory_creation_log(
    lookup: &PoolAddressLookup,
    header: &SnapshotHeader,
    log: &Log,
    topic0: B256,
    emitter: Address,
) -> Result<Option<PersistedFactoryCreation>, IndexerError> {
    let watched_kind = lookup.watched_factories.get(&emitter).copied().or_else(|| {
        if topic0 == uni_v4_abi::Initialize::SIGNATURE_HASH
            && lookup.uni_v4_managers.contains(&emitter)
        {
            Some(PoolKindTag::UniV4)
        } else {
            None
        }
    });
    let Some(expected_kind) = watched_kind else {
        return Ok(None);
    };
    let log_index = log.log_index.unwrap_or(0);
    let block_hash = B256Bytes::from(header.block_hash);
    let factory = AddressBytes::from(emitter);

    if let Some(event) = decode_infinity_creation(header, log, topic0, emitter, expected_kind)? {
        return Ok(Some(event));
    }

    if topic0 == crate::abi_ext::algebra_ext::Pool::SIGNATURE_HASH
        && expected_kind == PoolKindTag::UniV3
    {
        let event = crate::abi_ext::algebra_ext::Pool::decode_raw_log(
            log.topics().iter().copied(),
            &log.data().data,
        )
        .map_err(|error| IndexerError::AbiDecode {
            context: "Algebra.Factory.Pool",
            detail: Cow::Owned(error.to_string()),
        })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: expected_kind,
            pool_address: event.pool.into(),
            pool_id: None,
            tokens: vec![event.token0.into(), event.token1.into()],
            fee_param: None,
            tick_spacing: None,
            hooks: None,
        }));
    }

    if topic0 == uni_v2_abi::PairCreated::SIGNATURE_HASH && expected_kind == PoolKindTag::UniV2 {
        let ev =
            uni_v2_abi::PairCreated::decode_raw_log(log.topics().iter().copied(), &log.data().data)
                .map_err(|e| IndexerError::AbiDecode {
                    context: "UniV2.PairCreated",
                    detail: Cow::Owned(e.to_string()),
                })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: PoolKindTag::UniV2,
            pool_address: AddressBytes::from(ev.pair),
            pool_id: None,
            tokens: vec![AddressBytes::from(ev.token0), AddressBytes::from(ev.token1)],
            fee_param: hpm_protocols::amm_registry::venue_by_factory_indexed(header.chain, emitter)
                .map(|venue| venue.default_fee_ppm),
            tick_spacing: None,
            hooks: None,
        }));
    }

    if topic0 == solidly_v2_abi::PoolCreated::SIGNATURE_HASH && expected_kind == PoolKindTag::AeroV2
    {
        let ev = solidly_v2_abi::PoolCreated::decode_raw_log(
            log.topics().iter().copied(),
            &log.data().data,
        )
        .map_err(|e| IndexerError::AbiDecode {
            context: "SolidlyV2.PoolCreated",
            detail: Cow::Owned(e.to_string()),
        })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: PoolKindTag::AeroV2,
            pool_address: AddressBytes::from(ev.pool),
            pool_id: None,
            tokens: vec![AddressBytes::from(ev.token0), AddressBytes::from(ev.token1)],
            fee_param: Some(if ev.stable { 500 } else { 3_000 }),
            tick_spacing: None,
            hooks: None,
        }));
    }

    if topic0 == uni_v3_abi::PoolCreated::SIGNATURE_HASH && expected_kind == PoolKindTag::UniV3 {
        let ev =
            uni_v3_abi::PoolCreated::decode_raw_log(log.topics().iter().copied(), &log.data().data)
                .map_err(|e| IndexerError::AbiDecode {
                    context: "UniV3.PoolCreated",
                    detail: Cow::Owned(e.to_string()),
                })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: PoolKindTag::UniV3,
            pool_address: AddressBytes::from(ev.pool),
            pool_id: None,
            tokens: vec![AddressBytes::from(ev.token0), AddressBytes::from(ev.token1)],
            fee_param: Some(ev.fee.to::<u32>()),
            tick_spacing: Some(ev.tickSpacing.as_i32()),
            hooks: None,
        }));
    }

    if topic0 == solidly_cl_abi::PoolCreated::SIGNATURE_HASH && expected_kind == PoolKindTag::AeroCl
    {
        let ev = solidly_cl_abi::PoolCreated::decode_raw_log(
            log.topics().iter().copied(),
            &log.data().data,
        )
        .map_err(|e| IndexerError::AbiDecode {
            context: "Slipstream.PoolCreated",
            detail: Cow::Owned(e.to_string()),
        })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: PoolKindTag::AeroCl,
            pool_address: AddressBytes::from(ev.pool),
            pool_id: None,
            tokens: vec![AddressBytes::from(ev.token0), AddressBytes::from(ev.token1)],
            fee_param: None,
            tick_spacing: Some(ev.tickSpacing.as_i32()),
            hooks: None,
        }));
    }

    if topic0 == uni_v4_abi::Initialize::SIGNATURE_HASH && expected_kind == PoolKindTag::UniV4 {
        let ev =
            uni_v4_abi::Initialize::decode_raw_log(log.topics().iter().copied(), &log.data().data)
                .map_err(|e| IndexerError::AbiDecode {
                    context: "UniV4.Initialize",
                    detail: Cow::Owned(e.to_string()),
                })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: PoolKindTag::UniV4,
            pool_address: factory,
            pool_id: Some(B256Bytes::from(ev.id)),
            tokens: vec![
                AddressBytes::from(ev.currency0),
                AddressBytes::from(ev.currency1),
            ],
            fee_param: Some(ev.fee.to::<u32>()),
            tick_spacing: Some(ev.tickSpacing.as_i32()),
            hooks: Some(AddressBytes::from(ev.hooks)),
        }));
    }

    if topic0 == tier2_abi::PlainPoolDeployed::SIGNATURE_HASH
        && expected_kind == PoolKindTag::CurveNg
    {
        let ev = tier2_abi::PlainPoolDeployed::decode_raw_log(
            log.topics().iter().copied(),
            &log.data().data,
        )
        .map_err(|e| IndexerError::AbiDecode {
            context: "CurveNg.PlainPoolDeployed",
            detail: Cow::Owned(e.to_string()),
        })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: PoolKindTag::CurveNg,
            pool_address: factory,
            pool_id: None,
            tokens: ev.coins.into_iter().map(AddressBytes::from).collect(),
            fee_param: u32::try_from(ev.fee).ok(),
            tick_spacing: None,
            hooks: None,
        }));
    }

    if topic0 == curve_ng_ext::MetaPoolDeployed::SIGNATURE_HASH
        && expected_kind == PoolKindTag::CurveNg
    {
        let ev = curve_ng_ext::MetaPoolDeployed::decode_raw_log(
            log.topics().iter().copied(),
            &log.data().data,
        )
        .map_err(|e| IndexerError::AbiDecode {
            context: "CurveNg.MetaPoolDeployed",
            detail: Cow::Owned(e.to_string()),
        })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: PoolKindTag::CurveNg,
            pool_address: factory,
            pool_id: None,
            tokens: vec![
                AddressBytes::from(ev.coin),
                AddressBytes::from(ev.base_pool),
            ],
            fee_param: u32::try_from(ev.fee).ok(),
            tick_spacing: None,
            hooks: None,
        }));
    }

    if topic0 == balancer_ext::PoolRegistered::SIGNATURE_HASH
        && expected_kind == PoolKindTag::Balancer
    {
        let ev = balancer_ext::PoolRegistered::decode_raw_log(
            log.topics().iter().copied(),
            &log.data().data,
        )
        .map_err(|e| IndexerError::AbiDecode {
            context: "BalancerV2.PoolRegistered",
            detail: Cow::Owned(e.to_string()),
        })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: PoolKindTag::Balancer,
            pool_address: AddressBytes::from(ev.poolAddress),
            pool_id: Some(B256Bytes::from(ev.poolId)),
            tokens: Vec::new(),
            fee_param: None,
            tick_spacing: None,
            hooks: None,
        }));
    }

    if topic0 == balancer_ext::LOG_NEW_POOL::SIGNATURE_HASH
        && expected_kind == PoolKindTag::Balancer
    {
        let event = balancer_ext::LOG_NEW_POOL::decode_raw_log(
            log.topics().iter().copied(),
            &log.data().data,
        )
        .map_err(|e| IndexerError::AbiDecode {
            context: "CoW.LOG_NEW_POOL",
            detail: Cow::Owned(e.to_string()),
        })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: expected_kind,
            pool_address: event.pool.into(),
            pool_id: None,
            tokens: Vec::new(),
            fee_param: None,
            tick_spacing: None,
            hooks: None,
        }));
    }

    if topic0 == balancer_ext::PoolInitialized::SIGNATURE_HASH
        && expected_kind == PoolKindTag::Balancer
    {
        let ev = balancer_ext::PoolInitialized::decode_raw_log(
            log.topics().iter().copied(),
            &log.data().data,
        )
        .map_err(|e| IndexerError::AbiDecode {
            context: "BalancerV3.PoolInitialized",
            detail: Cow::Owned(e.to_string()),
        })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: PoolKindTag::Balancer,
            pool_address: AddressBytes::from(ev.pool),
            pool_id: None,
            tokens: Vec::new(),
            fee_param: None,
            tick_spacing: None,
            hooks: None,
        }));
    }

    if topic0 == pendle_abi::CreateNewMarket::SIGNATURE_HASH && expected_kind == PoolKindTag::Pendle
    {
        let ev = pendle_abi::CreateNewMarket::decode_raw_log(
            log.topics().iter().copied(),
            &log.data().data,
        )
        .map_err(|e| IndexerError::AbiDecode {
            context: "Pendle.CreateNewMarket",
            detail: Cow::Owned(e.to_string()),
        })?;
        return Ok(Some(PersistedFactoryCreation {
            block_number: header.block_number,
            block_hash,
            log_index,
            factory,
            pool_kind: PoolKindTag::Pendle,
            pool_address: AddressBytes::from(ev.market),
            pool_id: None,
            tokens: vec![AddressBytes::from(ev.pt)],
            fee_param: None,
            tick_spacing: None,
            hooks: None,
        }));
    }

    Ok(None)
}

fn decode_infinity_creation(
    header: &SnapshotHeader,
    log: &Log,
    topic: B256,
    manager: Address,
    kind: PoolKindTag,
) -> Result<Option<PersistedFactoryCreation>, IndexerError> {
    use crate::abi_ext::singleton_ext::{infinity_bin, infinity_cl};
    let topics = log.topics().iter().copied();
    let data = &log.data().data;
    let (id, token0, token1, hooks, fee, parameters) = match (kind, topic) {
        (PoolKindTag::UniV3, infinity_cl::Initialize::SIGNATURE_HASH) => {
            infinity_cl::Initialize::decode_raw_log(topics, data)
                .map(|e| (e.id, e.currency0, e.currency1, e.hooks, e.fee, e.parameters))
        }
        (PoolKindTag::DiscreteBin, infinity_bin::Initialize::SIGNATURE_HASH) => {
            infinity_bin::Initialize::decode_raw_log(topics, data)
                .map(|e| (e.id, e.currency0, e.currency1, e.hooks, e.fee, e.parameters))
        }
        _ => return Ok(None),
    }
    .map_err(|error| IndexerError::AbiDecode {
        context: "Pancake Infinity.Initialize",
        detail: Cow::Owned(error.to_string()),
    })?;
    let spacing =
        crate::hydration::singleton::infinity_tick_spacing(parameters, kind == PoolKindTag::UniV3);
    if !hooks.is_zero() || spacing.is_none() || fee.to::<u32>() >= 1_000_000 {
        return Ok(None);
    }
    Ok(Some(PersistedFactoryCreation {
        block_number: header.block_number,
        block_hash: header.block_hash.into(),
        log_index: log.log_index.unwrap_or_default(),
        factory: manager.into(),
        pool_kind: kind,
        pool_address: manager.into(),
        pool_id: Some(id.into()),
        tokens: vec![token0.into(), token1.into()],
        fee_param: Some(fee.to::<u32>()),
        tick_spacing: spacing,
        hooks: Some(hooks.into()),
    }))
}

fn lookup_clmm_v3_or_aero(
    lookup: &PoolAddressLookup,
    emitter: Address,
) -> Option<(PoolKindTag, u32)> {
    if let Some(&r) = lookup.uni_v3.get(&emitter) {
        return Some((PoolKindTag::UniV3, r));
    }
    lookup
        .aero_cl
        .get(&emitter)
        .map(|&r| (PoolKindTag::AeroCl, r))
}

const fn clmm_table_ref(
    working: &PoolSnapshot,
    tag: PoolKindTag,
) -> Result<&ClmmSoA, IndexerError> {
    match tag {
        PoolKindTag::UniV3 => Ok(&working.uni_v3),
        PoolKindTag::AeroCl => Ok(&working.aero_cl),
        PoolKindTag::UniV4 => Ok(&working.uni_v4.clmm),
        _ => Err(IndexerError::InvalidInput(Cow::Borrowed(
            "non-CLMM protocol tag",
        ))),
    }
}

const fn clmm_table_mut(
    working: &mut PoolSnapshot,
    tag: PoolKindTag,
) -> Result<&mut ClmmSoA, IndexerError> {
    match tag {
        PoolKindTag::UniV3 => Ok(&mut working.uni_v3),
        PoolKindTag::AeroCl => Ok(&mut working.aero_cl),
        PoolKindTag::UniV4 => Ok(&mut working.uni_v4.clmm),
        _ => Err(IndexerError::InvalidInput(Cow::Borrowed(
            "non-CLMM protocol tag",
        ))),
    }
}

fn read_clmm_point(
    working: &PoolSnapshot,
    tag: PoolKindTag,
    row_u32: u32,
) -> Result<ClmmStatePoint, IndexerError> {
    let row = usize::try_from(row_u32).map_err(|_| IndexerError::Overflow("clmm row"))?;
    let table = clmm_table_ref(working, tag)?;
    let sqrt_price_x96 =
        table
            .sqrt_price_x96
            .get(row)
            .copied()
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "CLMM sqrt_price_x96 row out of bounds",
            )))?;
    let tick = table
        .tick
        .get(row)
        .copied()
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "CLMM tick row out of bounds",
        )))?;
    let liquidity = table
        .liquidity
        .get(row)
        .copied()
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "CLMM liquidity row out of bounds",
        )))?;
    Ok(ClmmStatePoint {
        sqrt_price_x96,
        tick,
        liquidity,
    })
}

#[derive(Clone, Copy)]
struct ClmmLiquidityMutation {
    tag: PoolKindTag,
    row_u32: u32,
    tick_lower: i32,
    tick_upper: i32,
    liq_delta: i128,
}

const fn is_tick_within_hydrated_coverage(
    coverage: TickWordCoverage,
    tick_spacing: i32,
    candidate_tick: i32,
) -> bool {
    if tick_spacing <= 0 || candidate_tick.rem_euclid(tick_spacing) != 0 {
        return false;
    }
    coverage.contains_word(tick_to_word_pos(candidate_tick, tick_spacing))
}

fn apply_clmm_liquidity_delta(
    working: &PoolSnapshot,
    clmm_staged: &mut BTreeMap<(PoolKindTag, u32), (ClmmStatePoint, ClmmStatePoint)>,
    clmm_tick_net_staged: &mut BTreeMap<(PoolKindTag, u32, i32), StagedTickNet>,
    mutation: ClmmLiquidityMutation,
) -> Result<(), IndexerError> {
    let base = read_clmm_point(working, mutation.tag, mutation.row_u32)?;
    let entry = clmm_staged
        .entry((mutation.tag, mutation.row_u32))
        .or_insert((base, base));
    // Only in-range mints/burns alter active pool liquidity `L`, using strictly checked math.
    if mutation.tick_lower <= entry.1.tick && entry.1.tick < mutation.tick_upper {
        if mutation.liq_delta >= 0 {
            let add = u128::try_from(mutation.liq_delta)
                .map_err(|_| IndexerError::Overflow("CLMM liquidity add conversion"))?;
            entry.1.liquidity = entry
                .1
                .liquidity
                .checked_add(add)
                .ok_or(IndexerError::Overflow("CLMM active liquidity overflow"))?;
        } else {
            let sub = mutation.liq_delta.unsigned_abs();
            entry.1.liquidity = entry
                .1
                .liquidity
                .checked_sub(sub)
                .ok_or(IndexerError::Overflow("CLMM active liquidity underflow"))?;
        }
    }

    // Update existing OR newly initialized TickPageStore `(liquidity_net, liquidity_gross)` entries
    // across the pool's persisted authoritative `hydrated_word_bounds`, inserting on `0 -> >0` and
    // clearing/removing on `>0 -> 0` reversibly (`M11` / `R2-M4`).
    let table = clmm_table_ref(working, mutation.tag)?;
    let row = usize::try_from(mutation.row_u32).map_err(|_| IndexerError::Overflow("clmm row"))?;
    let tick_spacing = table.tick_spacing.get(row).copied().unwrap_or(0);
    let coverage = table
        .hydrated_word_bounds
        .get(row)
        .copied()
        .unwrap_or(TickWordCoverage::None);
    if let Some(&range) = table.tick_page_range.get(row)
        && let Some((tick_indices, liq_nets, liq_grosses)) = table.ticks.page_with_gross(range)
    {
        for (boundary_tick, is_lower) in [(mutation.tick_lower, true), (mutation.tick_upper, false)]
        {
            let existing = tick_indices
                .binary_search(&boundary_tick)
                .ok()
                .and_then(|local_idx| {
                    let net = liq_nets.get(local_idx).copied()?;
                    let gross = liq_grosses.get(local_idx).copied()?;
                    Some((net, gross))
                });

            let should_stage = existing.is_some()
                || is_tick_within_hydrated_coverage(coverage, tick_spacing, boundary_tick);
            if !should_stage {
                continue;
            }

            let staged = clmm_tick_net_staged
                .entry((mutation.tag, mutation.row_u32, boundary_tick))
                .or_insert_with(|| {
                    existing.map_or(
                        StagedTickNet {
                            prev_net: 0,
                            prev_gross: 0,
                            next_net: 0,
                            next_gross: 0,
                        },
                        |(orig_net, orig_gross)| StagedTickNet {
                            prev_net: orig_net,
                            prev_gross: orig_gross,
                            next_net: orig_net,
                            next_gross: orig_gross,
                        },
                    )
                });
            if mutation.liq_delta >= 0 {
                let add = u128::try_from(mutation.liq_delta)
                    .map_err(|_| IndexerError::Overflow("CLMM tick liquidity_gross add conv"))?;
                staged.next_gross = staged
                    .next_gross
                    .checked_add(add)
                    .ok_or(IndexerError::Overflow("CLMM tick liquidity_gross overflow"))?;
            } else {
                let sub = mutation.liq_delta.unsigned_abs();
                staged.next_gross =
                    staged
                        .next_gross
                        .checked_sub(sub)
                        .ok_or(IndexerError::Overflow(
                            "CLMM tick liquidity_gross underflow",
                        ))?;
            }
            staged.next_net =
                if is_lower {
                    staged.next_net.checked_add(mutation.liq_delta).ok_or(
                        IndexerError::Overflow("CLMM tick_lower liquidity_net overflow"),
                    )?
                } else {
                    staged.next_net.checked_sub(mutation.liq_delta).ok_or(
                        IndexerError::Overflow("CLMM tick_upper liquidity_net overflow"),
                    )?
                };
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct TickErrorContext {
    action: &'static str,
    block_number: u64,
}

impl std::fmt::Display for TickErrorContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} block {}", self.action, self.block_number)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TickDeltaDirection {
    Forward,
    Reverse,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClmmTableSlot {
    UniV3 = 0,
    AeroCl = 1,
    UniV4 = 2,
}

impl ClmmTableSlot {
    const ALL: [Self; 3] = [Self::UniV3, Self::AeroCl, Self::UniV4];

    const fn from_tag(tag: PoolKindTag) -> Result<Self, IndexerError> {
        match tag {
            PoolKindTag::UniV3 => Ok(Self::UniV3),
            PoolKindTag::AeroCl => Ok(Self::AeroCl),
            PoolKindTag::UniV4 => Ok(Self::UniV4),
            _ => Err(IndexerError::InvalidInput(Cow::Borrowed(
                "non-CLMM protocol tag",
            ))),
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::UniV3 => 0,
            Self::AeroCl => 1,
            Self::UniV4 => 2,
        }
    }

    const fn table_ref(self, snapshot: &PoolSnapshot) -> &ClmmSoA {
        match self {
            Self::UniV3 => &snapshot.uni_v3,
            Self::AeroCl => &snapshot.aero_cl,
            Self::UniV4 => &snapshot.uni_v4.clmm,
        }
    }

    const fn table_mut(self, snapshot: &mut PoolSnapshot) -> &mut ClmmSoA {
        match self {
            Self::UniV3 => &mut snapshot.uni_v3,
            Self::AeroCl => &mut snapshot.aero_cl,
            Self::UniV4 => &mut snapshot.uni_v4.clmm,
        }
    }
}

fn insert_clmm_tick_entry(
    table: &mut ClmmSoA,
    row: usize,
    range: RangeU32,
    tick_idx: i32,
    liq_net: i128,
    liq_gross: u128,
    context: TickErrorContext,
) -> Result<(), IndexerError> {
    let start =
        usize::try_from(range.start).map_err(|_| IndexerError::Overflow("clmm tick start"))?;
    let len = usize::try_from(range.len).map_err(|_| IndexerError::Overflow("clmm tick len"))?;
    let end = start
        .checked_add(len)
        .ok_or(IndexerError::Overflow("clmm tick end"))?;
    let page_ticks = table
        .ticks
        .tick_idx
        .get(start..end)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "CLMM tick page slice out of bounds",
        )))?;
    let Err(insert_local) = page_ticks.binary_search(&tick_idx) else {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "clmm row {row} tick {tick_idx} already exists ({context})"
            )),
        ));
    };
    let insert_flat = start
        .checked_add(insert_local)
        .ok_or(IndexerError::Overflow("clmm insert flat idx"))?;
    let old_end_u32 = range
        .start
        .checked_add(range.len)
        .ok_or(IndexerError::Overflow("clmm old_end u32"))?;

    table.ticks.tick_idx.insert(insert_flat, tick_idx);
    table.ticks.liquidity_net.insert(insert_flat, liq_net);
    table.ticks.liquidity_gross.insert(insert_flat, liq_gross);
    if let Some(r_slot) = table.tick_page_range.get_mut(row) {
        r_slot.len = r_slot
            .len
            .checked_add(1)
            .ok_or(IndexerError::Overflow("clmm tick_page_range len overflow"))?;
    }
    for (other_row, other_range) in table.tick_page_range.iter_mut().enumerate() {
        if other_row == row {
            continue;
        }
        if other_range.start > old_end_u32 || (other_range.start == old_end_u32 && other_row > row)
        {
            other_range.start = other_range
                .start
                .checked_add(1)
                .ok_or(IndexerError::Overflow("clmm tick_page_range start shift"))?;
        }
    }
    Ok(())
}

fn remove_clmm_tick_entry(
    table: &mut ClmmSoA,
    row: usize,
    range: RangeU32,
    flat_idx: usize,
) -> Result<(), IndexerError> {
    let old_end_u32 = range
        .start
        .checked_add(range.len)
        .ok_or(IndexerError::Overflow("clmm old_end u32"))?;
    let _ = table.ticks.tick_idx.remove(flat_idx);
    let _ = table.ticks.liquidity_net.remove(flat_idx);
    let _ = table.ticks.liquidity_gross.remove(flat_idx);
    if let Some(r_slot) = table.tick_page_range.get_mut(row) {
        r_slot.len = r_slot
            .len
            .checked_sub(1)
            .ok_or(IndexerError::Overflow("clmm tick_page_range len underflow"))?;
    }
    for (other_row, other_range) in table.tick_page_range.iter_mut().enumerate() {
        if other_row == row {
            continue;
        }
        if other_range.start > old_end_u32 || (other_range.start == old_end_u32 && other_row > row)
        {
            other_range.start = other_range
                .start
                .checked_sub(1)
                .ok_or(IndexerError::Overflow("clmm tick_page_range start unshift"))?;
        }
    }
    Ok(())
}

fn find_clmm_tick_flat_idx(
    table: &ClmmSoA,
    range: RangeU32,
    tick_idx: i32,
    row: usize,
    protocol: PoolKindTag,
    context: TickErrorContext,
) -> Result<usize, IndexerError> {
    let start =
        usize::try_from(range.start).map_err(|_| IndexerError::Overflow("clmm tick start"))?;
    let len = usize::try_from(range.len).map_err(|_| IndexerError::Overflow("clmm tick len"))?;
    let end = start
        .checked_add(len)
        .ok_or(IndexerError::Overflow("clmm tick end"))?;
    let page_ticks = table
        .ticks
        .tick_idx
        .get(start..end)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "CLMM tick page slice out of bounds",
        )))?;
    let Ok(local_idx) = page_ticks.binary_search(&tick_idx) else {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "clmm {protocol:?} row {row} missing tick {tick_idx} ({context})"
            )),
        ));
    };
    start
        .checked_add(local_idx)
        .ok_or(IndexerError::Overflow("clmm flat idx"))
}

fn apply_clmm_tick_delta_forward(
    table: &mut ClmmSoA,
    d: ClmmTickNetAuxDelta,
    block_number: u64,
) -> Result<(), IndexerError> {
    let row = usize::try_from(d.pool_row_index)
        .map_err(|_| IndexerError::Overflow("clmm tick pool row"))?;
    let range = table
        .tick_page_range
        .get(row)
        .copied()
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "CLMM tick_page_range row out of bounds",
        )))?;

    match (d.prev_liquidity_gross > 0, d.next_liquidity_gross > 0) {
        (false, false) => Ok(()),
        (false, true) => {
            let ctx = TickErrorContext {
                action: "inserting",
                block_number,
            };
            insert_clmm_tick_entry(
                table,
                row,
                range,
                d.tick_idx,
                d.next_liquidity_net,
                d.next_liquidity_gross,
                ctx,
            )
        }
        (true, true) => {
            let ctx = TickErrorContext {
                action: "applying",
                block_number,
            };
            let flat_idx = find_clmm_tick_flat_idx(table, range, d.tick_idx, row, d.protocol, ctx)?;
            let cur_net = table.ticks.liquidity_net.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed("CLMM liquidity_net index out of bounds")),
            )?;
            let cur_gross = table.ticks.liquidity_gross.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM liquidity_gross index out of bounds",
                )),
            )?;
            if cur_net != d.prev_liquidity_net || cur_gross != d.prev_liquidity_gross {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} row {row} tick {} pre-value mismatch applying block {block_number}",
                        d.protocol, d.tick_idx
                    )),
                ));
            }
            if let Some(s) = table.ticks.liquidity_net.get_mut(flat_idx) {
                *s = d.next_liquidity_net;
            }
            if let Some(s) = table.ticks.liquidity_gross.get_mut(flat_idx) {
                *s = d.next_liquidity_gross;
            }
            Ok(())
        }
        (true, false) => {
            let ctx = TickErrorContext {
                action: "clearing",
                block_number,
            };
            let flat_idx = find_clmm_tick_flat_idx(table, range, d.tick_idx, row, d.protocol, ctx)?;
            let cur_net = table.ticks.liquidity_net.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed("CLMM liquidity_net index out of bounds")),
            )?;
            let cur_gross = table.ticks.liquidity_gross.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM liquidity_gross index out of bounds",
                )),
            )?;
            if cur_net != d.prev_liquidity_net || cur_gross != d.prev_liquidity_gross {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} row {row} tick {} pre-value mismatch clearing block {block_number}",
                        d.protocol, d.tick_idx
                    )),
                ));
            }
            remove_clmm_tick_entry(table, row, range, flat_idx)
        }
    }
}

fn apply_clmm_tick_delta_reverse(
    table: &mut ClmmSoA,
    d: ClmmTickNetAuxDelta,
    block_number: u64,
) -> Result<(), IndexerError> {
    let row = usize::try_from(d.pool_row_index)
        .map_err(|_| IndexerError::Overflow("clmm tick pool row"))?;
    let range = table
        .tick_page_range
        .get(row)
        .copied()
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "CLMM tick_page_range row out of bounds",
        )))?;

    match (d.prev_liquidity_gross > 0, d.next_liquidity_gross > 0) {
        (false, false) => Ok(()),
        (true, false) => {
            // Undo forward tick clearing -> re-insert `(tick_idx, prev_net, prev_gross)`!
            let ctx = TickErrorContext {
                action: "re-inserting rolling back",
                block_number,
            };
            insert_clmm_tick_entry(
                table,
                row,
                range,
                d.tick_idx,
                d.prev_liquidity_net,
                d.prev_liquidity_gross,
                ctx,
            )
        }
        (true, true) => {
            let ctx = TickErrorContext {
                action: "rolling back",
                block_number,
            };
            let flat_idx = find_clmm_tick_flat_idx(table, range, d.tick_idx, row, d.protocol, ctx)?;
            let cur_net = table.ticks.liquidity_net.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed("CLMM liquidity_net index out of bounds")),
            )?;
            let cur_gross = table.ticks.liquidity_gross.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM liquidity_gross index out of bounds",
                )),
            )?;
            if cur_net != d.next_liquidity_net || cur_gross != d.next_liquidity_gross {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} row {row} tick {} post-value mismatch rolling back block {block_number}",
                        d.protocol, d.tick_idx
                    )),
                ));
            }
            if let Some(s) = table.ticks.liquidity_net.get_mut(flat_idx) {
                *s = d.prev_liquidity_net;
            }
            if let Some(s) = table.ticks.liquidity_gross.get_mut(flat_idx) {
                *s = d.prev_liquidity_gross;
            }
            Ok(())
        }
        (false, true) => {
            // Undo forward tick insertion -> verify post-values and remove!
            let ctx = TickErrorContext {
                action: "removing rolling back",
                block_number,
            };
            let flat_idx = find_clmm_tick_flat_idx(table, range, d.tick_idx, row, d.protocol, ctx)?;
            let cur_net = table.ticks.liquidity_net.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed("CLMM liquidity_net index out of bounds")),
            )?;
            let cur_gross = table.ticks.liquidity_gross.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM liquidity_gross index out of bounds",
                )),
            )?;
            if cur_net != d.next_liquidity_net || cur_gross != d.next_liquidity_gross {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} row {row} tick {} post-value mismatch rolling back block {block_number}",
                        d.protocol, d.tick_idx
                    )),
                ));
            }
            remove_clmm_tick_entry(table, row, range, flat_idx)
        }
    }
}

fn is_contiguous_row_ordered_ranges(ranges: &[RangeU32], total_entries: usize) -> bool {
    let mut cursor = 0usize;
    for range in ranges {
        let Ok(start) = usize::try_from(range.start) else {
            return false;
        };
        let Ok(len) = usize::try_from(range.len) else {
            return false;
        };
        if start != cursor {
            return false;
        }
        let Some(next) = cursor.checked_add(len) else {
            return false;
        };
        cursor = next;
    }
    cursor == total_entries
}

const INLINE_ATOMIC_UPDATES_CAP: usize = 32;

#[derive(Clone, Copy)]
struct FlatTickUpdate {
    flat_idx: usize,
    next_net: i128,
    next_gross: u128,
}

#[derive(Clone, Copy)]
struct UntouchedTickSpan {
    old_start: usize,
    old_end: usize,
    new_start: usize,
}

#[derive(Clone, Copy)]
struct StagedSliceWrite {
    dst_start: usize,
    dst_end: usize,
    src_start: usize,
    src_end: usize,
}

struct StagedTickColumns {
    tick_idx: Vec<i32>,
    liq_net: Vec<i128>,
    liq_gross: Vec<u128>,
}

struct ClmmBatchedTickPlan {
    old_total: usize,
    new_total: usize,
    spans: Vec<UntouchedTickSpan>,
    writes: Vec<StagedSliceWrite>,
    row_lens: Vec<(usize, u32)>,
    staged: StagedTickColumns,
}

enum ClmmTableCommitPlan {
    /// Atomic value updates for distinct existing ticks.
    Updates(Vec<FlatTickUpdate>),
    /// Single validated delta (insert, update, or remove) applied directly on commit.
    SingleValidated(ClmmTickNetAuxDelta),
    /// Validated in-place two-sweep `copy_within` compaction/expansion plan.
    Batched(ClmmBatchedTickPlan),
}

fn push_coalesced_span(
    spans: &mut Vec<UntouchedTickSpan>,
    old_start: usize,
    old_end: usize,
    new_start: usize,
) {
    if old_end <= old_start {
        return;
    }
    if let Some(last) = spans.last_mut()
        && last.old_end == old_start
        && last
            .new_start
            .saturating_add(last.old_end.saturating_sub(last.old_start))
            == new_start
    {
        last.old_end = old_end;
        return;
    }
    spans.push(UntouchedTickSpan {
        old_start,
        old_end,
        new_start,
    });
}

/// Validates and atomically applies a single-table updates-only batch of `<= 32` distinct ticks
/// with zero heap allocations. Returns `Ok(true)` if applied, `Ok(false)` if duplicate `(row, tick)`
/// requires chained staging.
#[expect(
    clippy::too_many_lines,
    reason = "validates all distinct tick updates into a fixed stack buffer before mutating any row"
)]
fn try_apply_single_table_inline_updates(
    table: &mut ClmmSoA,
    deltas: &[ClmmTickNetAuxDelta],
    block_number: u64,
    direction: TickDeltaDirection,
) -> Result<bool, IndexerError> {
    let mut buf = [FlatTickUpdate {
        flat_idx: 0,
        next_net: 0,
        next_gross: 0,
    }; INLINE_ATOMIC_UPDATES_CAP];
    let mut len = 0usize;

    let mut validate_one =
        |d: ClmmTickNetAuxDelta| -> Result<bool, IndexerError> {
            if d.prev_liquidity_gross == 0 && d.next_liquidity_gross == 0 {
                return Ok(true);
            }
            let row = usize::try_from(d.pool_row_index)
                .map_err(|_| IndexerError::Overflow("clmm tick pool row"))?;
            let range =
                table
                    .tick_page_range
                    .get(row)
                    .copied()
                    .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                        "CLMM tick_page_range row out of bounds",
                    )))?;
            let (action, mismatch_label, exp_net, exp_gross, next_net, next_gross) = match direction
            {
                TickDeltaDirection::Forward => (
                    "applying",
                    "pre-value mismatch applying",
                    d.prev_liquidity_net,
                    d.prev_liquidity_gross,
                    d.next_liquidity_net,
                    d.next_liquidity_gross,
                ),
                TickDeltaDirection::Reverse => (
                    "rolling back",
                    "post-value mismatch rolling back",
                    d.next_liquidity_net,
                    d.next_liquidity_gross,
                    d.prev_liquidity_net,
                    d.prev_liquidity_gross,
                ),
            };
            let ctx = TickErrorContext {
                action,
                block_number,
            };
            let flat_idx = find_clmm_tick_flat_idx(table, range, d.tick_idx, row, d.protocol, ctx)?;
            if buf
                .get(..len)
                .unwrap_or(&[])
                .iter()
                .any(|u| u.flat_idx == flat_idx)
            {
                return Ok(false);
            }
            let cur_net = table.ticks.liquidity_net.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed("CLMM liquidity_net index out of bounds")),
            )?;
            let cur_gross = table.ticks.liquidity_gross.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM liquidity_gross index out of bounds",
                )),
            )?;
            if cur_net != exp_net || cur_gross != exp_gross {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} row {row} tick {} {mismatch_label} block {block_number}",
                        d.protocol, d.tick_idx
                    )),
                ));
            }
            if let Some(slot_ref) = buf.get_mut(len) {
                *slot_ref = FlatTickUpdate {
                    flat_idx,
                    next_net,
                    next_gross,
                };
                len = len.saturating_add(1);
            }
            Ok(true)
        };

    match direction {
        TickDeltaDirection::Forward => {
            for &d in deltas {
                if !validate_one(d)? {
                    return Ok(false);
                }
            }
        }
        TickDeltaDirection::Reverse => {
            for &d in deltas.iter().rev() {
                if !validate_one(d)? {
                    return Ok(false);
                }
            }
        }
    }

    for upd in buf.get(..len).unwrap_or(&[]) {
        if let Some(s) = table.ticks.liquidity_net.get_mut(upd.flat_idx) {
            *s = upd.next_net;
        }
        if let Some(s) = table.ticks.liquidity_gross.get_mut(upd.flat_idx) {
            *s = upd.next_gross;
        }
    }
    Ok(true)
}

#[expect(
    clippy::too_many_lines,
    reason = "read-only pre-validation of single insert, update, or remove preserving exact error strings"
)]
fn validate_single_clmm_tick_delta_readonly(
    table: &ClmmSoA,
    d: ClmmTickNetAuxDelta,
    block_number: u64,
    direction: TickDeltaDirection,
) -> Result<(), IndexerError> {
    let row = usize::try_from(d.pool_row_index)
        .map_err(|_| IndexerError::Overflow("clmm tick pool row"))?;
    let range = table
        .tick_page_range
        .get(row)
        .copied()
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "CLMM tick_page_range row out of bounds",
        )))?;
    let start =
        usize::try_from(range.start).map_err(|_| IndexerError::Overflow("clmm tick start"))?;
    let len = usize::try_from(range.len).map_err(|_| IndexerError::Overflow("clmm tick len"))?;
    let end = start
        .checked_add(len)
        .ok_or(IndexerError::Overflow("clmm tick end"))?;
    let (prev_pos, next_pos) = (d.prev_liquidity_gross > 0, d.next_liquidity_gross > 0);
    let is_insert = match direction {
        TickDeltaDirection::Forward => !prev_pos && next_pos,
        TickDeltaDirection::Reverse => prev_pos && !next_pos,
    };
    let is_noop = !prev_pos && !next_pos;
    if is_noop {
        return Ok(());
    }
    if is_insert {
        let page_ticks = table
            .ticks
            .tick_idx
            .get(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "CLMM tick page slice out of bounds",
            )))?;
        let ctx = TickErrorContext {
            action: match direction {
                TickDeltaDirection::Forward => "inserting",
                TickDeltaDirection::Reverse => "re-inserting rolling back",
            },
            block_number,
        };
        let Err(insert_local) = page_ticks.binary_search(&d.tick_idx) else {
            return Err(IndexerError::PoolState(
                hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                    "clmm row {row} tick {} already exists ({ctx})",
                    d.tick_idx
                )),
            ));
        };
        let _ = start
            .checked_add(insert_local)
            .ok_or(IndexerError::Overflow("clmm insert flat idx"))?;
        let old_end_u32 = range
            .start
            .checked_add(range.len)
            .ok_or(IndexerError::Overflow("clmm old_end u32"))?;
        let _ = range
            .len
            .checked_add(1)
            .ok_or(IndexerError::Overflow("clmm tick_page_range len overflow"))?;
        for (other_row, other_range) in table.tick_page_range.iter().enumerate() {
            if other_row != row
                && (other_range.start > old_end_u32
                    || (other_range.start == old_end_u32 && other_row > row))
            {
                let _ = other_range
                    .start
                    .checked_add(1)
                    .ok_or(IndexerError::Overflow("clmm tick_page_range start shift"))?;
            }
        }
        return Ok(());
    }

    let is_remove = match direction {
        TickDeltaDirection::Forward => prev_pos && !next_pos,
        TickDeltaDirection::Reverse => !prev_pos && next_pos,
    };
    let (action, mismatch_label, exp_net, exp_gross) = match (direction, is_remove) {
        (TickDeltaDirection::Forward, false) => (
            "applying",
            "pre-value mismatch applying",
            d.prev_liquidity_net,
            d.prev_liquidity_gross,
        ),
        (TickDeltaDirection::Forward, true) => (
            "clearing",
            "pre-value mismatch clearing",
            d.prev_liquidity_net,
            d.prev_liquidity_gross,
        ),
        (TickDeltaDirection::Reverse, false) => (
            "rolling back",
            "post-value mismatch rolling back",
            d.next_liquidity_net,
            d.next_liquidity_gross,
        ),
        (TickDeltaDirection::Reverse, true) => (
            "removing rolling back",
            "post-value mismatch rolling back",
            d.next_liquidity_net,
            d.next_liquidity_gross,
        ),
    };
    let ctx = TickErrorContext {
        action,
        block_number,
    };
    let flat_idx = find_clmm_tick_flat_idx(table, range, d.tick_idx, row, d.protocol, ctx)?;
    let cur_net =
        table
            .ticks
            .liquidity_net
            .get(flat_idx)
            .copied()
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "CLMM liquidity_net index out of bounds",
            )))?;
    let cur_gross =
        table
            .ticks
            .liquidity_gross
            .get(flat_idx)
            .copied()
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "CLMM liquidity_gross index out of bounds",
            )))?;
    if cur_net != exp_net || cur_gross != exp_gross {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "clmm {:?} row {row} tick {} {mismatch_label} block {block_number}",
                d.protocol, d.tick_idx
            )),
        ));
    }
    if is_remove {
        let old_end_u32 = range
            .start
            .checked_add(range.len)
            .ok_or(IndexerError::Overflow("clmm old_end u32"))?;
        let _ = range
            .len
            .checked_sub(1)
            .ok_or(IndexerError::Overflow("clmm tick_page_range len underflow"))?;
        for (other_row, other_range) in table.tick_page_range.iter().enumerate() {
            if other_row != row
                && (other_range.start > old_end_u32
                    || (other_range.start == old_end_u32 && other_row > row))
            {
                let _ = other_range
                    .start
                    .checked_sub(1)
                    .ok_or(IndexerError::Overflow("clmm tick_page_range start unshift"))?;
            }
        }
    }
    Ok(())
}

/// Validates a non-structural (updates-only) table batch read-only when all touched `(row, tick)`
/// keys are distinct, returning `Ok(None)` if any `(row, tick)` repeats so the caller routes to
/// the staged batch path for chained updates.
fn try_prepare_distinct_updates_plan(
    table: &ClmmSoA,
    deltas: &[ClmmTickNetAuxDelta],
    slot: ClmmTableSlot,
    total_for_slot: usize,
    block_number: u64,
    direction: TickDeltaDirection,
) -> Result<Option<Vec<FlatTickUpdate>>, IndexerError> {
    let mut heap: Vec<FlatTickUpdate> = Vec::with_capacity(total_for_slot);
    let mut seen_flat_indices: Option<HashSet<usize>> = (total_for_slot
        > INLINE_ATOMIC_UPDATES_CAP)
        .then(|| HashSet::with_capacity(total_for_slot));

    let mut check_and_push =
        |d: ClmmTickNetAuxDelta| -> Result<bool, IndexerError> {
            if ClmmTableSlot::from_tag(d.protocol)? != slot {
                return Ok(true);
            }
            if d.prev_liquidity_gross == 0 && d.next_liquidity_gross == 0 {
                return Ok(true);
            }
            let row = usize::try_from(d.pool_row_index)
                .map_err(|_| IndexerError::Overflow("clmm tick pool row"))?;
            let range =
                table
                    .tick_page_range
                    .get(row)
                    .copied()
                    .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                        "CLMM tick_page_range row out of bounds",
                    )))?;
            let (action, mismatch_label, exp_net, exp_gross, next_net, next_gross) = match direction
            {
                TickDeltaDirection::Forward => (
                    "applying",
                    "pre-value mismatch applying",
                    d.prev_liquidity_net,
                    d.prev_liquidity_gross,
                    d.next_liquidity_net,
                    d.next_liquidity_gross,
                ),
                TickDeltaDirection::Reverse => (
                    "rolling back",
                    "post-value mismatch rolling back",
                    d.next_liquidity_net,
                    d.next_liquidity_gross,
                    d.prev_liquidity_net,
                    d.prev_liquidity_gross,
                ),
            };
            let ctx = TickErrorContext {
                action,
                block_number,
            };
            let flat_idx = find_clmm_tick_flat_idx(table, range, d.tick_idx, row, d.protocol, ctx)?;
            let is_duplicate = seen_flat_indices.as_mut().map_or_else(
                || heap.iter().any(|u| u.flat_idx == flat_idx),
                |seen| !seen.insert(flat_idx),
            );
            if is_duplicate {
                return Ok(false);
            }
            let cur_net = table.ticks.liquidity_net.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed("CLMM liquidity_net index out of bounds")),
            )?;
            let cur_gross = table.ticks.liquidity_gross.get(flat_idx).copied().ok_or(
                IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM liquidity_gross index out of bounds",
                )),
            )?;
            if cur_net != exp_net || cur_gross != exp_gross {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} row {row} tick {} {mismatch_label} block {block_number}",
                        d.protocol, d.tick_idx
                    )),
                ));
            }
            heap.push(FlatTickUpdate {
                flat_idx,
                next_net,
                next_gross,
            });
            Ok(true)
        };

    match direction {
        TickDeltaDirection::Forward => {
            for &d in deltas {
                if !check_and_push(d)? {
                    return Ok(None);
                }
            }
        }
        TickDeltaDirection::Reverse => {
            for &d in deltas.iter().rev() {
                if !check_and_push(d)? {
                    return Ok(None);
                }
            }
        }
    }

    Ok(Some(heap))
}

#[expect(
    clippy::too_many_lines,
    reason = "applies insert, update, or remove to a single staged CLMM row with exact error parity"
)]
fn apply_staged_row_delta(
    staged: &mut StagedTickColumns,
    src_start: usize,
    row: usize,
    d: ClmmTickNetAuxDelta,
    block_number: u64,
    direction: TickDeltaDirection,
) -> Result<(), IndexerError> {
    let (prev_pos, next_pos) = (d.prev_liquidity_gross > 0, d.next_liquidity_gross > 0);
    if !prev_pos && !next_pos {
        return Ok(());
    }
    let slice = staged
        .tick_idx
        .get(src_start..)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "CLMM tick page slice out of bounds",
        )))?;
    match (direction, prev_pos, next_pos) {
        (TickDeltaDirection::Forward, false, true) | (TickDeltaDirection::Reverse, true, false) => {
            let (action, ins_net, ins_gross) = match direction {
                TickDeltaDirection::Forward => {
                    ("inserting", d.next_liquidity_net, d.next_liquidity_gross)
                }
                TickDeltaDirection::Reverse => (
                    "re-inserting rolling back",
                    d.prev_liquidity_net,
                    d.prev_liquidity_gross,
                ),
            };
            let ctx = TickErrorContext {
                action,
                block_number,
            };
            let Err(local_idx) = slice.binary_search(&d.tick_idx) else {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm row {row} tick {} already exists ({ctx})",
                        d.tick_idx
                    )),
                ));
            };
            let idx = src_start
                .checked_add(local_idx)
                .ok_or(IndexerError::Overflow("clmm insert flat idx"))?;
            staged.tick_idx.insert(idx, d.tick_idx);
            staged.liq_net.insert(idx, ins_net);
            staged.liq_gross.insert(idx, ins_gross);
            Ok(())
        }
        (TickDeltaDirection::Forward | TickDeltaDirection::Reverse, true, true) => {
            let (action, mismatch_label, exp_net, exp_gross, new_net, new_gross) = match direction {
                TickDeltaDirection::Forward => (
                    "applying",
                    "pre-value mismatch applying",
                    d.prev_liquidity_net,
                    d.prev_liquidity_gross,
                    d.next_liquidity_net,
                    d.next_liquidity_gross,
                ),
                TickDeltaDirection::Reverse => (
                    "rolling back",
                    "post-value mismatch rolling back",
                    d.next_liquidity_net,
                    d.next_liquidity_gross,
                    d.prev_liquidity_net,
                    d.prev_liquidity_gross,
                ),
            };
            let ctx = TickErrorContext {
                action,
                block_number,
            };
            let Ok(local_idx) = slice.binary_search(&d.tick_idx) else {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} row {row} missing tick {} ({ctx})",
                        d.protocol, d.tick_idx
                    )),
                ));
            };
            let idx = src_start
                .checked_add(local_idx)
                .ok_or(IndexerError::Overflow("clmm flat idx"))?;
            let cur_net = staged
                .liq_net
                .get(idx)
                .copied()
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM liquidity_net index out of bounds",
                )))?;
            let cur_gross =
                staged
                    .liq_gross
                    .get(idx)
                    .copied()
                    .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                        "CLMM liquidity_gross index out of bounds",
                    )))?;
            if cur_net != exp_net || cur_gross != exp_gross {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} row {row} tick {} {mismatch_label} block {block_number}",
                        d.protocol, d.tick_idx
                    )),
                ));
            }
            if let Some(s) = staged.liq_net.get_mut(idx) {
                *s = new_net;
            }
            if let Some(s) = staged.liq_gross.get_mut(idx) {
                *s = new_gross;
            }
            Ok(())
        }
        (TickDeltaDirection::Forward, true, false) | (TickDeltaDirection::Reverse, false, true) => {
            let (action, mismatch_label, exp_net, exp_gross) = match direction {
                TickDeltaDirection::Forward => (
                    "clearing",
                    "pre-value mismatch clearing",
                    d.prev_liquidity_net,
                    d.prev_liquidity_gross,
                ),
                TickDeltaDirection::Reverse => (
                    "removing rolling back",
                    "post-value mismatch rolling back",
                    d.next_liquidity_net,
                    d.next_liquidity_gross,
                ),
            };
            let ctx = TickErrorContext {
                action,
                block_number,
            };
            let Ok(local_idx) = slice.binary_search(&d.tick_idx) else {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} row {row} missing tick {} ({ctx})",
                        d.protocol, d.tick_idx
                    )),
                ));
            };
            let idx = src_start
                .checked_add(local_idx)
                .ok_or(IndexerError::Overflow("clmm flat idx"))?;
            let cur_net = staged
                .liq_net
                .get(idx)
                .copied()
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM liquidity_net index out of bounds",
                )))?;
            let cur_gross =
                staged
                    .liq_gross
                    .get(idx)
                    .copied()
                    .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                        "CLMM liquidity_gross index out of bounds",
                    )))?;
            if cur_net != exp_net || cur_gross != exp_gross {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} row {row} tick {} {mismatch_label} block {block_number}",
                        d.protocol, d.tick_idx
                    )),
                ));
            }
            let _ = staged.tick_idx.remove(idx);
            let _ = staged.liq_net.remove(idx);
            let _ = staged.liq_gross.remove(idx);
            Ok(())
        }
        (_, false, false) => Ok(()),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "atomic read-only staging and split-span planning for O(T + P) in-place CLMM tick compaction"
)]
fn prepare_clmm_batched_tick_plan(
    table: &ClmmSoA,
    deltas: &[ClmmTickNetAuxDelta],
    slot: ClmmTableSlot,
    total_for_slot: usize,
    block_number: u64,
    direction: TickDeltaDirection,
) -> Result<ClmmBatchedTickPlan, IndexerError> {
    let old_total = table.ticks.tick_idx.len();
    let mut order: Vec<(usize, usize)> = Vec::with_capacity(total_for_slot);
    match direction {
        TickDeltaDirection::Forward => {
            for (idx, &d) in deltas.iter().enumerate() {
                if ClmmTableSlot::from_tag(d.protocol)? == slot {
                    let row = usize::try_from(d.pool_row_index)
                        .map_err(|_| IndexerError::Overflow("clmm tick pool row"))?;
                    order.push((row, idx));
                }
            }
        }
        TickDeltaDirection::Reverse => {
            for (idx, &d) in deltas.iter().enumerate().rev() {
                if ClmmTableSlot::from_tag(d.protocol)? == slot {
                    let row = usize::try_from(d.pool_row_index)
                        .map_err(|_| IndexerError::Overflow("clmm tick pool row"))?;
                    order.push((row, idx));
                }
            }
        }
    }
    // Stable sort groups deltas by row while preserving exact per-row replay order.
    order.sort_by_key(|&(row, _)| row);

    // Precompute exact touched row count and tight staging capacity in O(K): single-delta rows
    // split around the modified tick so only 0 or 1 element is staged (keeping staging L2-resident
    // even when every pool is touched).
    let mut touched_rows = 0usize;
    let mut staged_cap = 0usize;
    let mut write_cap = 0usize;
    let mut run_start = 0usize;
    while let Some(&(row, first_delta_idx)) = order.get(run_start) {
        let mut run_end = run_start.saturating_add(1);
        while order.get(run_end).is_some_and(|&(r, _)| r == row) {
            run_end = run_end.saturating_add(1);
        }
        let range = table
            .tick_page_range
            .get(row)
            .copied()
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "CLMM tick_page_range row out of bounds",
            )))?;
        let orig_len =
            usize::try_from(range.len).map_err(|_| IndexerError::Overflow("clmm tick len"))?;
        if run_end.saturating_sub(run_start) == 1 {
            if let Some(&d) = deltas.get(first_delta_idx) {
                let (prev_pos, next_pos) = (d.prev_liquidity_gross > 0, d.next_liquidity_gross > 0);
                let stages_one = match direction {
                    TickDeltaDirection::Forward => next_pos,
                    TickDeltaDirection::Reverse => prev_pos,
                };
                if stages_one {
                    staged_cap = staged_cap
                        .checked_add(1)
                        .ok_or(IndexerError::Overflow("clmm staged tick capacity"))?;
                    write_cap = write_cap.saturating_add(1);
                }
            }
        } else {
            let mut inserts = 0usize;
            for &(_, delta_idx) in order.get(run_start..run_end).unwrap_or(&[]) {
                if let Some(&d) = deltas.get(delta_idx) {
                    let is_ins = match direction {
                        TickDeltaDirection::Forward => {
                            d.prev_liquidity_gross == 0 && d.next_liquidity_gross > 0
                        }
                        TickDeltaDirection::Reverse => {
                            d.prev_liquidity_gross > 0 && d.next_liquidity_gross == 0
                        }
                    };
                    if is_ins {
                        inserts = inserts.saturating_add(1);
                    }
                }
            }
            staged_cap = staged_cap
                .checked_add(orig_len)
                .and_then(|v| v.checked_add(inserts))
                .ok_or(IndexerError::Overflow("clmm staged tick capacity"))?;
            write_cap = write_cap.saturating_add(1);
        }
        touched_rows = touched_rows.saturating_add(1);
        run_start = run_end;
    }

    let mut staged = StagedTickColumns {
        tick_idx: Vec::with_capacity(staged_cap),
        liq_net: Vec::with_capacity(staged_cap),
        liq_gross: Vec::with_capacity(staged_cap),
    };
    let mut spans = Vec::with_capacity(touched_rows.saturating_mul(2).saturating_add(1));
    let mut writes = Vec::with_capacity(write_cap);
    let mut row_lens = Vec::with_capacity(touched_rows);

    let mut prev_old_end = 0usize;
    let mut new_cursor = 0usize;
    let mut pos = 0usize;
    while let Some(&(row, first_delta_idx)) = order.get(pos) {
        let mut run_end = pos.saturating_add(1);
        while order.get(run_end).is_some_and(|&(r, _)| r == row) {
            run_end = run_end.saturating_add(1);
        }
        let range = table
            .tick_page_range
            .get(row)
            .copied()
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "CLMM tick_page_range row out of bounds",
            )))?;
        let old_start =
            usize::try_from(range.start).map_err(|_| IndexerError::Overflow("clmm tick start"))?;
        let old_len =
            usize::try_from(range.len).map_err(|_| IndexerError::Overflow("clmm tick len"))?;
        let old_end = old_start
            .checked_add(old_len)
            .ok_or(IndexerError::Overflow("clmm tick end"))?;

        if old_start > prev_old_end {
            let span_len = old_start.saturating_sub(prev_old_end);
            push_coalesced_span(&mut spans, prev_old_end, old_start, new_cursor);
            new_cursor = new_cursor
                .checked_add(span_len)
                .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
        }

        if run_end.saturating_sub(pos) == 1
            && let Some(&d) = deltas.get(first_delta_idx)
        {
            let page_ticks =
                table
                    .ticks
                    .tick_idx
                    .get(old_start..old_end)
                    .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                        "CLMM tick page slice out of bounds",
                    )))?;
            let (prev_pos, next_pos) = (d.prev_liquidity_gross > 0, d.next_liquidity_gross > 0);
            match (direction, prev_pos, next_pos) {
                (_, false, false) => {
                    push_coalesced_span(&mut spans, old_start, old_end, new_cursor);
                    new_cursor = new_cursor
                        .checked_add(old_len)
                        .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
                }
                (TickDeltaDirection::Forward, false, true)
                | (TickDeltaDirection::Reverse, true, false) => {
                    let (action, ins_net, ins_gross) = match direction {
                        TickDeltaDirection::Forward => {
                            ("inserting", d.next_liquidity_net, d.next_liquidity_gross)
                        }
                        TickDeltaDirection::Reverse => (
                            "re-inserting rolling back",
                            d.prev_liquidity_net,
                            d.prev_liquidity_gross,
                        ),
                    };
                    let ctx = TickErrorContext {
                        action,
                        block_number,
                    };
                    let Err(local_idx) = page_ticks.binary_search(&d.tick_idx) else {
                        return Err(IndexerError::PoolState(
                            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                                "clmm row {row} tick {} already exists ({ctx})",
                                d.tick_idx
                            )),
                        ));
                    };
                    let split = old_start
                        .checked_add(local_idx)
                        .ok_or(IndexerError::Overflow("clmm insert flat idx"))?;
                    if local_idx > 0 {
                        push_coalesced_span(&mut spans, old_start, split, new_cursor);
                        new_cursor = new_cursor
                            .checked_add(local_idx)
                            .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
                    }
                    let src_start = staged.tick_idx.len();
                    staged.tick_idx.push(d.tick_idx);
                    staged.liq_net.push(ins_net);
                    staged.liq_gross.push(ins_gross);
                    let dst_end = new_cursor
                        .checked_add(1)
                        .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
                    writes.push(StagedSliceWrite {
                        dst_start: new_cursor,
                        dst_end,
                        src_start,
                        src_end: src_start.saturating_add(1),
                    });
                    new_cursor = dst_end;
                    let tail_len = old_len.saturating_sub(local_idx);
                    if tail_len > 0 {
                        push_coalesced_span(&mut spans, split, old_end, new_cursor);
                        new_cursor = new_cursor
                            .checked_add(tail_len)
                            .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
                    }
                    let new_len_u32 = range
                        .len
                        .checked_add(1)
                        .ok_or(IndexerError::Overflow("clmm tick_page_range len overflow"))?;
                    row_lens.push((row, new_len_u32));
                }
                (TickDeltaDirection::Forward, true, false)
                | (TickDeltaDirection::Reverse, false, true) => {
                    let (action, mismatch_label, exp_net, exp_gross) = match direction {
                        TickDeltaDirection::Forward => (
                            "clearing",
                            "pre-value mismatch clearing",
                            d.prev_liquidity_net,
                            d.prev_liquidity_gross,
                        ),
                        TickDeltaDirection::Reverse => (
                            "removing rolling back",
                            "post-value mismatch rolling back",
                            d.next_liquidity_net,
                            d.next_liquidity_gross,
                        ),
                    };
                    let ctx = TickErrorContext {
                        action,
                        block_number,
                    };
                    let Ok(local_idx) = page_ticks.binary_search(&d.tick_idx) else {
                        return Err(IndexerError::PoolState(
                            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                                "clmm {:?} row {row} missing tick {} ({ctx})",
                                d.protocol, d.tick_idx
                            )),
                        ));
                    };
                    let flat_idx = old_start
                        .checked_add(local_idx)
                        .ok_or(IndexerError::Overflow("clmm flat idx"))?;
                    let cur_net = table.ticks.liquidity_net.get(flat_idx).copied().ok_or(
                        IndexerError::InvalidInput(Cow::Borrowed(
                            "CLMM liquidity_net index out of bounds",
                        )),
                    )?;
                    let cur_gross = table.ticks.liquidity_gross.get(flat_idx).copied().ok_or(
                        IndexerError::InvalidInput(Cow::Borrowed(
                            "CLMM liquidity_gross index out of bounds",
                        )),
                    )?;
                    if cur_net != exp_net || cur_gross != exp_gross {
                        return Err(IndexerError::PoolState(
                            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                                "clmm {:?} row {row} tick {} {mismatch_label} block {block_number}",
                                d.protocol, d.tick_idx
                            )),
                        ));
                    }
                    if local_idx > 0 {
                        push_coalesced_span(&mut spans, old_start, flat_idx, new_cursor);
                        new_cursor = new_cursor
                            .checked_add(local_idx)
                            .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
                    }
                    let after_removed = flat_idx
                        .checked_add(1)
                        .ok_or(IndexerError::Overflow("clmm flat idx"))?;
                    let tail_len = old_end.saturating_sub(after_removed);
                    if tail_len > 0 {
                        push_coalesced_span(&mut spans, after_removed, old_end, new_cursor);
                        new_cursor = new_cursor
                            .checked_add(tail_len)
                            .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
                    }
                    let new_len_u32 = range
                        .len
                        .checked_sub(1)
                        .ok_or(IndexerError::Overflow("clmm tick_page_range len underflow"))?;
                    row_lens.push((row, new_len_u32));
                }
                (_, true, true) => {
                    let (action, mismatch_label, exp_net, exp_gross, new_net, new_gross) =
                        match direction {
                            TickDeltaDirection::Forward => (
                                "applying",
                                "pre-value mismatch applying",
                                d.prev_liquidity_net,
                                d.prev_liquidity_gross,
                                d.next_liquidity_net,
                                d.next_liquidity_gross,
                            ),
                            TickDeltaDirection::Reverse => (
                                "rolling back",
                                "post-value mismatch rolling back",
                                d.next_liquidity_net,
                                d.next_liquidity_gross,
                                d.prev_liquidity_net,
                                d.prev_liquidity_gross,
                            ),
                        };
                    let ctx = TickErrorContext {
                        action,
                        block_number,
                    };
                    let Ok(local_idx) = page_ticks.binary_search(&d.tick_idx) else {
                        return Err(IndexerError::PoolState(
                            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                                "clmm {:?} row {row} missing tick {} ({ctx})",
                                d.protocol, d.tick_idx
                            )),
                        ));
                    };
                    let flat_idx = old_start
                        .checked_add(local_idx)
                        .ok_or(IndexerError::Overflow("clmm flat idx"))?;
                    let cur_net = table.ticks.liquidity_net.get(flat_idx).copied().ok_or(
                        IndexerError::InvalidInput(Cow::Borrowed(
                            "CLMM liquidity_net index out of bounds",
                        )),
                    )?;
                    let cur_gross = table.ticks.liquidity_gross.get(flat_idx).copied().ok_or(
                        IndexerError::InvalidInput(Cow::Borrowed(
                            "CLMM liquidity_gross index out of bounds",
                        )),
                    )?;
                    if cur_net != exp_net || cur_gross != exp_gross {
                        return Err(IndexerError::PoolState(
                            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                                "clmm {:?} row {row} tick {} {mismatch_label} block {block_number}",
                                d.protocol, d.tick_idx
                            )),
                        ));
                    }
                    if local_idx > 0 {
                        push_coalesced_span(&mut spans, old_start, flat_idx, new_cursor);
                        new_cursor = new_cursor
                            .checked_add(local_idx)
                            .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
                    }
                    let src_start = staged.tick_idx.len();
                    staged.tick_idx.push(d.tick_idx);
                    staged.liq_net.push(new_net);
                    staged.liq_gross.push(new_gross);
                    let dst_end = new_cursor
                        .checked_add(1)
                        .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
                    writes.push(StagedSliceWrite {
                        dst_start: new_cursor,
                        dst_end,
                        src_start,
                        src_end: src_start.saturating_add(1),
                    });
                    new_cursor = dst_end;
                    let after_upd = flat_idx
                        .checked_add(1)
                        .ok_or(IndexerError::Overflow("clmm flat idx"))?;
                    let tail_len = old_end.saturating_sub(after_upd);
                    if tail_len > 0 {
                        push_coalesced_span(&mut spans, after_upd, old_end, new_cursor);
                        new_cursor = new_cursor
                            .checked_add(tail_len)
                            .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
                    }
                }
            }
            prev_old_end = old_end;
            pos = run_end;
            continue;
        }

        let src_start = staged.tick_idx.len();
        let orig_ticks =
            table
                .ticks
                .tick_idx
                .get(old_start..old_end)
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM tick page slice out of bounds",
                )))?;
        let orig_net =
            table
                .ticks
                .liquidity_net
                .get(old_start..old_end)
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM liquidity_net index out of bounds",
                )))?;
        let orig_gross = table.ticks.liquidity_gross.get(old_start..old_end).ok_or(
            IndexerError::InvalidInput(Cow::Borrowed("CLMM liquidity_gross index out of bounds")),
        )?;
        staged.tick_idx.extend_from_slice(orig_ticks);
        staged.liq_net.extend_from_slice(orig_net);
        staged.liq_gross.extend_from_slice(orig_gross);

        for &(_, delta_idx) in order.get(pos..run_end).unwrap_or(&[]) {
            if let Some(&d) = deltas.get(delta_idx) {
                apply_staged_row_delta(&mut staged, src_start, row, d, block_number, direction)?;
            }
        }

        let src_end = staged.tick_idx.len();
        let new_len = src_end.saturating_sub(src_start);
        let new_len_u32 = u32::try_from(new_len)
            .map_err(|_| IndexerError::Overflow("clmm tick_page_range len overflow"))?;
        let dst_start = new_cursor;
        let dst_end = dst_start
            .checked_add(new_len)
            .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
        if new_len > 0 {
            writes.push(StagedSliceWrite {
                dst_start,
                dst_end,
                src_start,
                src_end,
            });
        }
        row_lens.push((row, new_len_u32));
        new_cursor = dst_end;
        prev_old_end = old_end;
        pos = run_end;
    }

    if old_total > prev_old_end {
        let span_len = old_total.saturating_sub(prev_old_end);
        push_coalesced_span(&mut spans, prev_old_end, old_total, new_cursor);
        new_cursor = new_cursor
            .checked_add(span_len)
            .ok_or(IndexerError::Overflow("clmm new tick cursor"))?;
    }

    let _ = u32::try_from(new_cursor)
        .map_err(|_| IndexerError::Overflow("clmm tick_page_range start shift"))?;

    Ok(ClmmBatchedTickPlan {
        old_total,
        new_total: new_cursor,
        spans,
        writes,
        row_lens,
        staged,
    })
}

fn compact_column_two_sweep<T: Copy + Default>(
    col: &mut Vec<T>,
    old_total: usize,
    new_total: usize,
    spans: &[UntouchedTickSpan],
    writes: &[StagedSliceWrite],
    staged: &[T],
) {
    if new_total > old_total {
        col.resize(new_total, T::default());
    }
    // Sweep 1: left-shifted untouched spans (`new_start < old_start`), left-to-right.
    for span in spans {
        if span.new_start < span.old_start {
            col.copy_within(span.old_start..span.old_end, span.new_start);
        }
    }
    // Sweep 2: right-shifted untouched spans (`new_start > old_start`), right-to-left.
    // Zero-shift spans (`new_start == old_start`) are already in place and skipped.
    for span in spans.iter().rev() {
        if span.new_start > span.old_start {
            col.copy_within(span.old_start..span.old_end, span.new_start);
        }
    }
    for write in writes {
        if write.dst_end > write.dst_start
            && let (Some(dst), Some(src)) = (
                col.get_mut(write.dst_start..write.dst_end),
                staged.get(write.src_start..write.src_end),
            )
        {
            dst.copy_from_slice(src);
        }
    }
    if new_total < old_total {
        col.truncate(new_total);
    }
}

fn commit_clmm_table_plan(
    table: &mut ClmmSoA,
    plan: ClmmTableCommitPlan,
    block_number: u64,
    direction: TickDeltaDirection,
) -> Result<(), IndexerError> {
    match plan {
        ClmmTableCommitPlan::Updates(updates) => {
            for upd in updates {
                if let Some(s) = table.ticks.liquidity_net.get_mut(upd.flat_idx) {
                    *s = upd.next_net;
                }
                if let Some(s) = table.ticks.liquidity_gross.get_mut(upd.flat_idx) {
                    *s = upd.next_gross;
                }
            }
            Ok(())
        }
        ClmmTableCommitPlan::SingleValidated(d) => match direction {
            TickDeltaDirection::Forward => apply_clmm_tick_delta_forward(table, d, block_number),
            TickDeltaDirection::Reverse => apply_clmm_tick_delta_reverse(table, d, block_number),
        },
        ClmmTableCommitPlan::Batched(plan) => {
            compact_column_two_sweep(
                &mut table.ticks.tick_idx,
                plan.old_total,
                plan.new_total,
                &plan.spans,
                &plan.writes,
                &plan.staged.tick_idx,
            );
            compact_column_two_sweep(
                &mut table.ticks.liquidity_net,
                plan.old_total,
                plan.new_total,
                &plan.spans,
                &plan.writes,
                &plan.staged.liq_net,
            );
            compact_column_two_sweep(
                &mut table.ticks.liquidity_gross,
                plan.old_total,
                plan.new_total,
                &plan.spans,
                &plan.writes,
                &plan.staged.liq_gross,
            );
            for (row, new_len_u32) in plan.row_lens {
                if let Some(slot) = table.tick_page_range.get_mut(row) {
                    slot.len = new_len_u32;
                }
            }
            let mut cursor = 0u32;
            for range in &mut table.tick_page_range {
                range.start = cursor;
                cursor = cursor.saturating_add(range.len);
            }
            Ok(())
        }
    }
}

fn apply_clmm_tick_deltas_sequential(
    working: &mut PoolSnapshot,
    deltas: &[ClmmTickNetAuxDelta],
    block_number: u64,
    direction: TickDeltaDirection,
) -> Result<(), IndexerError> {
    match direction {
        TickDeltaDirection::Forward => {
            for &d in deltas {
                let table = clmm_table_mut(working, d.protocol)?;
                apply_clmm_tick_delta_forward(table, d, block_number)?;
            }
        }
        TickDeltaDirection::Reverse => {
            for &d in deltas.iter().rev() {
                let table = clmm_table_mut(working, d.protocol)?;
                apply_clmm_tick_delta_reverse(table, d, block_number)?;
            }
        }
    }
    Ok(())
}

/// Applies a batch of CLMM tick deltas (`UniV3` / `AeroCl` / `UniV4`) atomically in `O(T + P)`
/// using read-only pre-validation and a safe two-sweep in-place `copy_within` pass, falling back
/// seamlessly to sequential replay on synthetic non-contiguous `tick_page_range` layouts.
fn apply_clmm_tick_deltas_batch(
    working: &mut PoolSnapshot,
    deltas: &[ClmmTickNetAuxDelta],
    block_number: u64,
    direction: TickDeltaDirection,
) -> Result<(), IndexerError> {
    if deltas.is_empty() {
        return Ok(());
    }

    let mut total_per_slot = [0usize; 3];
    let mut structural_per_slot = [0usize; 3];
    let mut single_delta = [None::<ClmmTickNetAuxDelta>; 3];

    for &d in deltas {
        let slot = ClmmTableSlot::from_tag(d.protocol)?;
        let idx = slot.index();
        if let Some(c) = total_per_slot.get_mut(idx) {
            *c = c.saturating_add(1);
        }
        if (d.prev_liquidity_gross > 0) != (d.next_liquidity_gross > 0)
            && let Some(c) = structural_per_slot.get_mut(idx)
        {
            *c = c.saturating_add(1);
        }
        if let Some(s) = single_delta.get_mut(idx) {
            *s = Some(d);
        }
    }

    let active_tables = total_per_slot.iter().filter(|&&c| c > 0).count();
    if active_tables == 1 {
        for slot in ClmmTableSlot::ALL {
            let idx = slot.index();
            let total = total_per_slot.get(idx).copied().unwrap_or(0);
            let structural = structural_per_slot.get(idx).copied().unwrap_or(0);
            if total > 0 && structural == 0 && total <= INLINE_ATOMIC_UPDATES_CAP {
                if try_apply_single_table_inline_updates(
                    slot.table_mut(working),
                    deltas,
                    block_number,
                    direction,
                )? {
                    return Ok(());
                }
                break;
            }
        }
    }

    // Phase 1: validate and prepare plans for every touched table strictly read-only before
    // mutating any column in `working`.
    let mut plans: [Option<ClmmTableCommitPlan>; 3] = [None, None, None];
    for slot in ClmmTableSlot::ALL {
        let idx = slot.index();
        let total = total_per_slot.get(idx).copied().unwrap_or(0);
        if total == 0 {
            continue;
        }
        let structural = structural_per_slot.get(idx).copied().unwrap_or(0);
        let table = slot.table_ref(working);

        if total == 1
            && let Some(d) = single_delta.get(idx).copied().flatten()
        {
            validate_single_clmm_tick_delta_readonly(table, d, block_number, direction)?;
            if let Some(p) = plans.get_mut(idx) {
                *p = Some(ClmmTableCommitPlan::SingleValidated(d));
            }
            continue;
        }

        if structural == 0
            && let Some(updates) = try_prepare_distinct_updates_plan(
                table,
                deltas,
                slot,
                total,
                block_number,
                direction,
            )?
        {
            if let Some(p) = plans.get_mut(idx) {
                *p = Some(ClmmTableCommitPlan::Updates(updates));
            }
            continue;
        }

        let tick_len = table.ticks.tick_idx.len();
        let parallel_ok = tick_len == table.ticks.liquidity_net.len()
            && tick_len == table.ticks.liquidity_gross.len();
        if !parallel_ok || !is_contiguous_row_ordered_ranges(&table.tick_page_range, tick_len) {
            return apply_clmm_tick_deltas_sequential(working, deltas, block_number, direction);
        }

        let batched =
            prepare_clmm_batched_tick_plan(table, deltas, slot, total, block_number, direction)?;
        if let Some(p) = plans.get_mut(idx) {
            *p = Some(ClmmTableCommitPlan::Batched(batched));
        }
    }

    // Phase 2: commit all validated table plans in-place.
    for (slot, plan_opt) in ClmmTableSlot::ALL.into_iter().zip(plans) {
        if let Some(plan) = plan_opt {
            commit_clmm_table_plan(slot.table_mut(working), plan, block_number, direction)?;
        }
    }
    Ok(())
}

#[cfg(test)]
fn make_clmm_tick_batch_test_snapshot(
    uni_v3_rows: &[&[(i32, i128, u128)]],
    aero_cl_rows: &[&[(i32, i128, u128)]],
    uni_v4_rows: &[&[(i32, i128, u128)]],
) -> PoolSnapshot {
    fn build_clmm_soa(rows: &[&[(i32, i128, u128)]], base_id: u32) -> ClmmSoA {
        let n = rows.len();
        let mut tick_page_range = Vec::with_capacity(n);
        let mut tick_idx = Vec::new();
        let mut liquidity_net = Vec::new();
        let mut liquidity_gross = Vec::new();
        let mut pool_ids = Vec::with_capacity(n);
        let mut addresses = Vec::with_capacity(n);
        let mut cursor = 0u32;
        for (i, row_ticks) in rows.iter().enumerate() {
            let len = u32::try_from(row_ticks.len()).unwrap_or(0);
            tick_page_range.push(RangeU32 { start: cursor, len });
            cursor = cursor.saturating_add(len);
            let id = base_id.saturating_add(u32::try_from(i).unwrap_or(0));
            pool_ids.push(PoolId(id));
            let mut ab = [0u8; 20];
            if let Some(tail) = ab.get_mut(16..20) {
                tail.copy_from_slice(&id.to_be_bytes());
            }
            addresses.push(AddressBytes::from(Address::from(ab)));
            for &(t, net, gross) in *row_ticks {
                tick_idx.push(t);
                liquidity_net.push(net);
                liquidity_gross.push(gross);
            }
        }
        ClmmSoA {
            pool_ids,
            addresses,
            sqrt_price_x96: vec![U256Bytes::from(U256::from(1u128 << 96)); n],
            tick: vec![0; n],
            liquidity: vec![1_000_000; n],
            fee_ppm: vec![500; n],
            tick_spacing: vec![60; n],
            hydrated_word_bounds: vec![TickWordCoverage::default(); n],
            tick_page_range,
            ticks: hpm_pool_state::TickPageStore {
                tick_idx,
                liquidity_net,
                liquidity_gross,
            },
            ..ClmmSoA::default()
        }
    }

    let mut snap = PoolSnapshot::new(
        hpm_pool_state::PoolSnapshotHeader {
            chain_id: 8453,
            block_number: 100,
            block_hash: B256Bytes::from(B256::ZERO),
            parent_hash: B256Bytes::from(B256::ZERO),
            state_root: B256Bytes::from(B256::ZERO),
            timestamp: 1_750_000_000,
        },
        Vec::new(),
        PoolGraphCsr::default(),
        PoolBitmaps::default(),
    );
    snap.uni_v3 = build_clmm_soa(uni_v3_rows, 0);
    snap.aero_cl = build_clmm_soa(aero_cl_rows, 1000);
    snap.uni_v4.clmm = build_clmm_soa(uni_v4_rows, 2000);
    snap
}

#[cfg(test)]
const fn mk_tick_delta(
    protocol: PoolKindTag,
    pool_row_index: u32,
    tick_idx: i32,
    prev: (i128, u128),
    next: (i128, u128),
) -> ClmmTickNetAuxDelta {
    ClmmTickNetAuxDelta {
        protocol,
        pool_row_index,
        tick_idx,
        prev_liquidity_net: prev.0,
        next_liquidity_net: next.0,
        prev_liquidity_gross: prev.1,
        next_liquidity_gross: next.1,
    }
}

#[test]
fn clmm_tick_batch_two_sweep_mixed_grow_shrink_zero_shift_all_three_totals() {
    // 7 rows so we have untouched spans shifting LEFT, ZERO, and RIGHT within the same batch
    // across all three total-length regimes: new_total > old_total, == old_total, < old_total.
    let rows: [&[(i32, i128, u128)]; 7] = [
        &[(0, 10, 10), (60, 20, 20), (120, 30, 30)],
        &[(10, 100, 100), (20, 200, 200)],
        &[(0, 1, 1), (60, 2, 2)],
        &[(5, 50, 50), (15, 60, 60), (25, 70, 70)],
        &[(0, 7, 7), (60, 8, 8)],
        &[(100, 90, 90)],
        &[(0, 3, 3), (60, 4, 4)],
    ];
    let base = make_clmm_tick_batch_test_snapshot(&rows, &[], &[]);
    let v3 = PoolKindTag::UniV3;

    let equal_deltas = vec![
        mk_tick_delta(v3, 0, 0, (10, 10), (0, 0)),
        mk_tick_delta(v3, 0, 60, (20, 20), (0, 0)),
        mk_tick_delta(v3, 2, 180, (0, 0), (11, 11)),
        mk_tick_delta(v3, 2, 240, (0, 0), (12, 12)),
        mk_tick_delta(v3, 4, 120, (0, 0), (99, 99)),
        mk_tick_delta(v3, 6, 60, (4, 4), (0, 0)),
    ];
    let grow_deltas = vec![
        mk_tick_delta(v3, 0, 120, (30, 30), (0, 0)),
        mk_tick_delta(v3, 2, -60, (0, 0), (5, 5)),
        mk_tick_delta(v3, 2, 120, (0, 0), (6, 6)),
        mk_tick_delta(v3, 2, 180, (0, 0), (7, 7)),
        mk_tick_delta(v3, 4, 180, (0, 0), (8, 8)),
    ];
    let shrink_deltas = vec![
        mk_tick_delta(v3, 0, 180, (0, 0), (40, 40)),
        mk_tick_delta(v3, 2, 0, (1, 1), (0, 0)),
        mk_tick_delta(v3, 2, 60, (2, 2), (0, 0)),
        mk_tick_delta(v3, 4, 0, (7, 7), (0, 0)),
        mk_tick_delta(v3, 4, 60, (8, 8), (0, 0)),
    ];

    for (label, deltas) in [
        ("equal_total", equal_deltas),
        ("grow_total", grow_deltas),
        ("shrink_total", shrink_deltas),
    ] {
        let mut batched = base.clone();
        let mut sequential = base.clone();
        assert!(
            apply_clmm_tick_deltas_batch(&mut batched, &deltas, 101, TickDeltaDirection::Forward)
                .is_ok(),
            "{label}: batched forward must succeed"
        );
        assert!(
            apply_clmm_tick_deltas_sequential(
                &mut sequential,
                &deltas,
                101,
                TickDeltaDirection::Forward
            )
            .is_ok(),
            "{label}: sequential forward must succeed"
        );
        assert_eq!(
            batched.to_rkyv_bytes().ok().as_deref(),
            sequential.to_rkyv_bytes().ok().as_deref(),
            "{label}: forward full rkyv parity"
        );
        assert!(
            apply_clmm_tick_deltas_batch(&mut batched, &deltas, 101, TickDeltaDirection::Reverse)
                .is_ok(),
            "{label}: batched reverse must succeed"
        );
        assert_eq!(
            batched.to_rkyv_bytes().ok().as_deref(),
            base.to_rkyv_bytes().ok().as_deref(),
            "{label}: reverse roundtrip full rkyv parity"
        );
    }
}

#[test]
fn clmm_tick_batch_mid_batch_error_is_strictly_atomic_with_exact_error_parity() {
    let base = make_clmm_tick_batch_test_snapshot(
        &[&[(0, 10, 10), (60, 20, 20)], &[(0, 30, 30)]],
        &[&[(0, 50, 50), (60, 60, 60)]],
        &[],
    );
    // Valid inserts in UniV3 followed by a pre-value mismatch in AeroCl.
    let deltas = vec![
        ClmmTickNetAuxDelta {
            protocol: PoolKindTag::UniV3,
            pool_row_index: 0,
            tick_idx: 120,
            prev_liquidity_net: 0,
            next_liquidity_net: 99,
            prev_liquidity_gross: 0,
            next_liquidity_gross: 99,
        },
        ClmmTickNetAuxDelta {
            protocol: PoolKindTag::UniV3,
            pool_row_index: 1,
            tick_idx: 120,
            prev_liquidity_net: 0,
            next_liquidity_net: 88,
            prev_liquidity_gross: 0,
            next_liquidity_gross: 88,
        },
        ClmmTickNetAuxDelta {
            protocol: PoolKindTag::AeroCl,
            pool_row_index: 0,
            tick_idx: 60,
            prev_liquidity_net: 999, // wrong pre-value (actual is 60)
            next_liquidity_net: 1000,
            prev_liquidity_gross: 60,
            next_liquidity_gross: 100,
        },
    ];

    let mut snap = base.clone();
    let err = apply_clmm_tick_deltas_batch(&mut snap, &deltas, 777, TickDeltaDirection::Forward);
    let mut seq = base.clone();
    let seq_err =
        apply_clmm_tick_deltas_sequential(&mut seq, &deltas, 777, TickDeltaDirection::Forward);
    assert!(err.is_err(), "mid-batch mismatch must fail");
    assert_eq!(
        err.err().map(|e| e.to_string()),
        seq_err.err().map(|e| e.to_string()),
        "error string including block number must match sequential apply"
    );
    assert_eq!(
        snap.uni_v3.ticks.tick_idx, base.uni_v3.ticks.tick_idx,
        "snapshot UniV3 ticks must remain completely untouched on AeroCl error"
    );
    assert_eq!(
        snap.uni_v3.tick_page_range, base.uni_v3.tick_page_range,
        "snapshot UniV3 ranges must remain completely untouched on AeroCl error"
    );
    assert_eq!(
        snap.aero_cl.ticks.liquidity_net, base.aero_cl.ticks.liquidity_net,
        "snapshot AeroCl ticks must remain untouched on error"
    );
}

#[test]
fn clmm_tick_batch_non_contiguous_page_range_falls_back_cleanly() {
    let mut base = make_clmm_tick_batch_test_snapshot(
        &[&[(0, 10, 10)], &[(0, 20, 20), (60, 30, 30)]],
        &[],
        &[],
    );
    // Swap row 0 and row 1 ranges so tick_page_range is non-contiguous in row order.
    base.uni_v3.tick_page_range =
        vec![RangeU32 { start: 1, len: 2 }, RangeU32 { start: 0, len: 1 }];
    let deltas = vec![
        ClmmTickNetAuxDelta {
            protocol: PoolKindTag::UniV3,
            pool_row_index: 0,
            tick_idx: 120,
            prev_liquidity_net: 0,
            next_liquidity_net: 77,
            prev_liquidity_gross: 0,
            next_liquidity_gross: 77,
        },
        ClmmTickNetAuxDelta {
            protocol: PoolKindTag::UniV3,
            pool_row_index: 1,
            tick_idx: 60,
            prev_liquidity_net: 0,
            next_liquidity_net: 88,
            prev_liquidity_gross: 0,
            next_liquidity_gross: 88,
        },
    ];
    let mut batched = base.clone();
    let mut sequential = base.clone();
    assert!(
        apply_clmm_tick_deltas_batch(&mut batched, &deltas, 55, TickDeltaDirection::Forward)
            .is_ok(),
        "non-contiguous fallback forward must succeed"
    );
    assert!(
        apply_clmm_tick_deltas_sequential(
            &mut sequential,
            &deltas,
            55,
            TickDeltaDirection::Forward
        )
        .is_ok(),
        "sequential forward must succeed"
    );
    assert_eq!(
        batched.uni_v3.tick_page_range, sequential.uni_v3.tick_page_range,
        "non-contiguous fallback ranges must match sequential"
    );
    assert_eq!(
        batched.uni_v3.ticks.tick_idx, sequential.uni_v3.ticks.tick_idx,
        "non-contiguous fallback ticks must match sequential"
    );
    assert!(
        apply_clmm_tick_deltas_batch(&mut batched, &deltas, 55, TickDeltaDirection::Reverse)
            .is_ok(),
        "non-contiguous fallback reverse must succeed"
    );
    assert_eq!(
        batched.uni_v3.tick_page_range, base.uni_v3.tick_page_range,
        "non-contiguous reverse roundtrip ranges"
    );
    assert_eq!(
        batched.uni_v3.ticks.tick_idx, base.uni_v3.ticks.tick_idx,
        "non-contiguous reverse roundtrip ticks"
    );
}

#[test]
fn clmm_tick_batch_same_pool_chained_lifecycle_and_multi_table_parity() {
    let base = make_clmm_tick_batch_test_snapshot(
        &[&[(0, 10, 10), (120, 20, 20)], &[(0, 5, 5)]],
        &[&[(-60, -10, 10), (60, 10, 10)], &[(0, 1, 1)]],
        &[&[(0, 100, 100)], &[(60, 200, 200), (120, 300, 300)]],
    );
    // Same-pool lifecycle on UniV3 row 0 tick 60: insert -> update -> remove -> re-insert,
    // interleaved with structural deltas across AeroCl and UniV4 simultaneously!
    let deltas = vec![
        mk_tick_delta(PoolKindTag::UniV3, 0, 60, (0, 0), (500, 500)),
        mk_tick_delta(PoolKindTag::AeroCl, 0, 120, (0, 0), (42, 42)),
        mk_tick_delta(PoolKindTag::UniV3, 0, 60, (500, 500), (750, 750)),
        mk_tick_delta(PoolKindTag::UniV4, 1, 60, (200, 200), (0, 0)),
        mk_tick_delta(PoolKindTag::UniV3, 0, 60, (750, 750), (0, 0)),
        mk_tick_delta(PoolKindTag::AeroCl, 1, 0, (1, 1), (0, 0)),
        mk_tick_delta(PoolKindTag::UniV3, 0, 60, (0, 0), (-333, 333)),
        mk_tick_delta(PoolKindTag::UniV4, 0, -60, (0, 0), (900, 900)),
    ];

    let mut batched = base.clone();
    let mut sequential = base.clone();
    assert!(
        apply_clmm_tick_deltas_batch(&mut batched, &deltas, 999, TickDeltaDirection::Forward)
            .is_ok(),
        "multi-table chained forward must succeed"
    );
    assert!(
        apply_clmm_tick_deltas_sequential(
            &mut sequential,
            &deltas,
            999,
            TickDeltaDirection::Forward
        )
        .is_ok(),
        "multi-table sequential forward must succeed"
    );
    assert_eq!(
        batched.to_rkyv_bytes().ok().as_deref(),
        sequential.to_rkyv_bytes().ok().as_deref(),
        "multi-table chained forward must match sequential bit-for-bit"
    );
    assert!(
        apply_clmm_tick_deltas_batch(&mut batched, &deltas, 999, TickDeltaDirection::Reverse)
            .is_ok(),
        "multi-table chained reverse must succeed"
    );
    assert_eq!(
        batched.to_rkyv_bytes().ok().as_deref(),
        base.to_rkyv_bytes().ok().as_deref(),
        "multi-table chained reverse roundtrip must restore exact base snapshot"
    );
}

#[cfg(test)]
fn make_100_tick_updates_fixture() -> (PoolSnapshot, Vec<ClmmTickNetAuxDelta>) {
    let row_storage: Vec<Vec<(i32, i128, u128)>> = (0..10u32)
        .map(|row| {
            (0..10i32)
                .map(|t| {
                    let base_liq =
                        1_000u128 + u128::from(row) * 100 + u128::try_from(t).unwrap_or(0);
                    let base_net = i128::try_from(base_liq).unwrap_or(0);
                    (t * 60, base_net, base_liq)
                })
                .collect()
        })
        .collect();
    let row_slices: Vec<&[(i32, i128, u128)]> = row_storage.iter().map(Vec::as_slice).collect();
    let base = make_clmm_tick_batch_test_snapshot(&row_slices, &[], &[]);
    let mut unique_deltas = Vec::with_capacity(100);
    for row in 0..10u32 {
        for t in 0..10i32 {
            let prev_gross = 1_000u128 + u128::from(row) * 100 + u128::try_from(t).unwrap_or(0);
            let prev_net = i128::try_from(prev_gross).unwrap_or(0);
            unique_deltas.push(mk_tick_delta(
                PoolKindTag::UniV3,
                row,
                t * 60,
                (prev_net, prev_gross),
                (prev_net - 125, prev_gross + 250),
            ));
        }
    }
    (base, unique_deltas)
}

#[test]
fn clmm_tick_batch_large_updates_only_unique_parity() {
    let (base, unique_deltas) = make_100_tick_updates_fixture();
    let planned = try_prepare_distinct_updates_plan(
        &base.uni_v3,
        &unique_deltas,
        ClmmTableSlot::UniV3,
        unique_deltas.len(),
        1_234,
        TickDeltaDirection::Forward,
    );
    assert!(
        matches!(planned, Ok(Some(ref updates)) if updates.len() == 100),
        "100 unique updates-only deltas must take the O(K) distinct-updates fast plan"
    );

    let mut batched = base.clone();
    let mut sequential = base.clone();
    assert!(
        apply_clmm_tick_deltas_batch(
            &mut batched,
            &unique_deltas,
            1_234,
            TickDeltaDirection::Forward
        )
        .is_ok()
    );
    assert!(
        apply_clmm_tick_deltas_sequential(
            &mut sequential,
            &unique_deltas,
            1_234,
            TickDeltaDirection::Forward
        )
        .is_ok()
    );
    assert_eq!(
        batched.to_rkyv_bytes().ok().as_deref(),
        sequential.to_rkyv_bytes().ok().as_deref(),
        "K=100 unique updates-only forward must match sequential bit-for-bit"
    );
    assert!(
        apply_clmm_tick_deltas_batch(
            &mut batched,
            &unique_deltas,
            1_234,
            TickDeltaDirection::Reverse
        )
        .is_ok()
    );
    assert_eq!(
        batched.to_rkyv_bytes().ok().as_deref(),
        base.to_rkyv_bytes().ok().as_deref(),
        "K=100 unique updates-only reverse roundtrip must restore exact base snapshot"
    );
}

#[test]
fn clmm_tick_batch_large_updates_only_duplicate_and_mismatch_parity() {
    let (base, unique_deltas) = make_100_tick_updates_fixture();

    let mut dup_deltas = unique_deltas.clone();
    dup_deltas.pop();
    if let Some(first) = unique_deltas.first().copied() {
        dup_deltas.push(mk_tick_delta(
            PoolKindTag::UniV3,
            first.pool_row_index,
            first.tick_idx,
            (first.next_liquidity_net, first.next_liquidity_gross),
            (
                first.next_liquidity_net + 77,
                first.next_liquidity_gross + 77,
            ),
        ));
    }
    assert_eq!(dup_deltas.len(), 100);
    let dup_plan = try_prepare_distinct_updates_plan(
        &base.uni_v3,
        &dup_deltas,
        ClmmTableSlot::UniV3,
        dup_deltas.len(),
        1_235,
        TickDeltaDirection::Forward,
    );
    assert!(
        matches!(dup_plan, Ok(None)),
        "K=100 batch containing a chained duplicate tick must return Ok(None) to route to staged path"
    );

    let mut dup_batched = base.clone();
    let mut dup_seq = base.clone();
    assert!(
        apply_clmm_tick_deltas_batch(
            &mut dup_batched,
            &dup_deltas,
            1_235,
            TickDeltaDirection::Forward
        )
        .is_ok()
    );
    assert!(
        apply_clmm_tick_deltas_sequential(
            &mut dup_seq,
            &dup_deltas,
            1_235,
            TickDeltaDirection::Forward
        )
        .is_ok()
    );
    assert_eq!(
        dup_batched.to_rkyv_bytes().ok().as_deref(),
        dup_seq.to_rkyv_bytes().ok().as_deref(),
        "K=100 duplicate updates-only forward must match sequential bit-for-bit"
    );
    assert!(
        apply_clmm_tick_deltas_batch(
            &mut dup_batched,
            &dup_deltas,
            1_235,
            TickDeltaDirection::Reverse
        )
        .is_ok()
    );
    assert_eq!(
        dup_batched.to_rkyv_bytes().ok().as_deref(),
        base.to_rkyv_bytes().ok().as_deref(),
        "K=100 duplicate updates-only reverse roundtrip must restore exact base snapshot"
    );

    let mut bad_deltas = unique_deltas;
    if let Some(slot) = bad_deltas.get_mut(80) {
        slot.prev_liquidity_gross = slot.prev_liquidity_gross.saturating_add(999);
    }
    let mut bad_batched = base.clone();
    let mut bad_seq = base.clone();
    let err_b = apply_clmm_tick_deltas_batch(
        &mut bad_batched,
        &bad_deltas,
        1_236,
        TickDeltaDirection::Forward,
    );
    let err_s = apply_clmm_tick_deltas_sequential(
        &mut bad_seq,
        &bad_deltas,
        1_236,
        TickDeltaDirection::Forward,
    );
    assert_eq!(
        err_b.err().map(|e| e.to_string()),
        err_s.err().map(|e| e.to_string()),
        "K=100 pre-value mismatch must match sequential error verbatim"
    );
    assert_eq!(
        bad_batched.to_rkyv_bytes().ok().as_deref(),
        base.to_rkyv_bytes().ok().as_deref(),
        "K=100 failed batch must leave snapshot completely unchanged"
    );
}

fn apply_curve_ng_delta_forward(
    working: &mut PoolSnapshot,
    d: &CurveNgAuxDelta,
) -> Result<(), IndexerError> {
    let row = usize::try_from(d.row_index).map_err(|_| IndexerError::Overflow("curve row"))?;
    let range = working
        .curve_ng
        .coin_range
        .get(row)
        .copied()
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "curve coin_range out of bounds",
        )))?;
    let start = usize::try_from(range.start).map_err(|_| IndexerError::Overflow("curve start"))?;
    let len = usize::try_from(range.len).map_err(|_| IndexerError::Overflow("curve len"))?;
    let end = start
        .checked_add(len)
        .ok_or(IndexerError::Overflow("curve end"))?;
    if d.next_balances.len() != len || d.next_stored_rates.len() != len {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "curve delta length mismatch",
        )));
    }
    let bal_slice =
        working
            .curve_ng
            .balances
            .get_mut(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "curve balances slice out of bounds",
            )))?;
    bal_slice.copy_from_slice(&d.next_balances);
    let rate_slice =
        working
            .curve_ng
            .stored_rates
            .get_mut(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "curve stored_rates slice out of bounds",
            )))?;
    rate_slice.copy_from_slice(&d.next_stored_rates);
    if let Some(s) = working.curve_ng.initial_a.get_mut(row) {
        *s = d.next_params[0];
    }
    if let Some(s) = working.curve_ng.future_a.get_mut(row) {
        *s = d.next_params[1];
    }
    if let Some(s) = working.curve_ng.initial_a_time.get_mut(row) {
        *s = d.next_params[2];
    }
    if let Some(s) = working.curve_ng.future_a_time.get_mut(row) {
        *s = d.next_params[3];
    }
    if let Some(s) = working.curve_ng.fee.get_mut(row) {
        *s = d.next_params[4];
    }
    if let Some(s) = working.curve_ng.offpeg_fee_multiplier.get_mut(row) {
        *s = d.next_params[5];
    }
    if let Some(s) = working.curve_ng.admin_fee.get_mut(row) {
        *s = d.next_params[6];
    }
    Ok(())
}

fn apply_curve_ng_delta_reverse(
    working: &mut PoolSnapshot,
    d: &CurveNgAuxDelta,
    block_number: u64,
) -> Result<(), IndexerError> {
    let row = usize::try_from(d.row_index).map_err(|_| IndexerError::Overflow("curve row"))?;
    let range = working
        .curve_ng
        .coin_range
        .get(row)
        .copied()
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "curve coin_range out of bounds",
        )))?;
    let start = usize::try_from(range.start).map_err(|_| IndexerError::Overflow("curve start"))?;
    let len = usize::try_from(range.len).map_err(|_| IndexerError::Overflow("curve len"))?;
    let end = start
        .checked_add(len)
        .ok_or(IndexerError::Overflow("curve end"))?;
    let bal_slice =
        working
            .curve_ng
            .balances
            .get_mut(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "curve balances slice out of bounds",
            )))?;
    if bal_slice != d.next_balances.as_slice() {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "curve_ng row {row} balances mismatch rolling back block {block_number}"
            )),
        ));
    }
    bal_slice.copy_from_slice(&d.prev_balances);
    let rate_slice =
        working
            .curve_ng
            .stored_rates
            .get_mut(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "curve stored_rates slice out of bounds",
            )))?;
    if rate_slice != d.next_stored_rates.as_slice() {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "curve_ng row {row} stored_rates mismatch rolling back block {block_number}"
            )),
        ));
    }
    rate_slice.copy_from_slice(&d.prev_stored_rates);
    if let Some(s) = working.curve_ng.initial_a.get_mut(row) {
        *s = d.prev_params[0];
    }
    if let Some(s) = working.curve_ng.future_a.get_mut(row) {
        *s = d.prev_params[1];
    }
    if let Some(s) = working.curve_ng.initial_a_time.get_mut(row) {
        *s = d.prev_params[2];
    }
    if let Some(s) = working.curve_ng.future_a_time.get_mut(row) {
        *s = d.prev_params[3];
    }
    if let Some(s) = working.curve_ng.fee.get_mut(row) {
        *s = d.prev_params[4];
    }
    if let Some(s) = working.curve_ng.offpeg_fee_multiplier.get_mut(row) {
        *s = d.prev_params[5];
    }
    if let Some(s) = working.curve_ng.admin_fee.get_mut(row) {
        *s = d.prev_params[6];
    }
    Ok(())
}

fn apply_balancer_delta_forward(
    working: &mut PoolSnapshot,
    d: &BalancerAuxDelta,
) -> Result<(), IndexerError> {
    let row = usize::try_from(d.row_index).map_err(|_| IndexerError::Overflow("balancer row"))?;
    let range =
        working
            .balancer
            .token_range
            .get(row)
            .copied()
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "balancer token_range out of bounds",
            )))?;
    let start =
        usize::try_from(range.start).map_err(|_| IndexerError::Overflow("balancer start"))?;
    let len = usize::try_from(range.len).map_err(|_| IndexerError::Overflow("balancer len"))?;
    let end = start
        .checked_add(len)
        .ok_or(IndexerError::Overflow("balancer end"))?;
    if d.next_balances.len() != len || d.next_scaling_factors.len() != len {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "balancer delta length mismatch",
        )));
    }
    working
        .balancer
        .balances
        .get_mut(start..end)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "balancer balances slice out of bounds",
        )))?
        .copy_from_slice(&d.next_balances);
    working
        .balancer
        .scaling_factors
        .get_mut(start..end)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "balancer scaling_factors slice out of bounds",
        )))?
        .copy_from_slice(&d.next_scaling_factors);
    if let Some(s) = working.balancer.swap_fee_wad.get_mut(row) {
        *s = d.next_swap_fee_wad;
    }
    if let Some(s) = working.balancer.amplification.get_mut(row) {
        *s = d.next_amplification;
    }
    if let Some(params) = &d.parameters {
        apply_balancer_parameters(working, row, params, false)?;
    }
    Ok(())
}

fn apply_balancer_delta_reverse(
    working: &mut PoolSnapshot,
    d: &BalancerAuxDelta,
    block_number: u64,
) -> Result<(), IndexerError> {
    let row = usize::try_from(d.row_index).map_err(|_| IndexerError::Overflow("balancer row"))?;
    let range =
        working
            .balancer
            .token_range
            .get(row)
            .copied()
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "balancer token_range out of bounds",
            )))?;
    let start =
        usize::try_from(range.start).map_err(|_| IndexerError::Overflow("balancer start"))?;
    let len = usize::try_from(range.len).map_err(|_| IndexerError::Overflow("balancer len"))?;
    let end = start
        .checked_add(len)
        .ok_or(IndexerError::Overflow("balancer end"))?;
    let bal_slice =
        working
            .balancer
            .balances
            .get_mut(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "balancer balances slice out of bounds",
            )))?;
    if bal_slice != d.next_balances.as_slice() {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "balancer row {row} balances mismatch rolling back block {block_number}"
            )),
        ));
    }
    bal_slice.copy_from_slice(&d.prev_balances);
    let sf_slice =
        working
            .balancer
            .scaling_factors
            .get_mut(start..end)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "balancer scaling_factors slice out of bounds",
            )))?;
    if sf_slice != d.next_scaling_factors.as_slice() {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "balancer row {row} scaling_factors mismatch rolling back block {block_number}"
            )),
        ));
    }
    sf_slice.copy_from_slice(&d.prev_scaling_factors);
    if working.balancer.swap_fee_wad.get(row) != Some(&d.next_swap_fee_wad)
        || working.balancer.amplification.get(row) != Some(&d.next_amplification)
    {
        return Err(hpm_pool_state::PoolStateError::JournalIntegrity(format!(
            "Balancer row {row} swap fee or amplification mismatch rolling back block {block_number}"
        )).into());
    }
    if let Some(s) = working.balancer.swap_fee_wad.get_mut(row) {
        *s = d.prev_swap_fee_wad;
    }
    if let Some(s) = working.balancer.amplification.get_mut(row) {
        *s = d.prev_amplification;
    }
    if let Some(params) = &d.parameters {
        apply_balancer_parameters(working, row, params, true)?;
    }
    Ok(())
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "matches auxiliary replay direction"
)]
fn apply_balancer_parameters(
    working: &mut PoolSnapshot,
    row: usize,
    params: &BalancerAuxParameters,
    reverse: bool,
) -> Result<(), IndexerError> {
    let table = &mut working.balancer;
    let pool = *table
        .pool_ids
        .get(row)
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "Balancer row missing from pool IDs",
        )))?;
    if reverse {
        let observed_precision = table.amp_precision.get(row).copied();
        let observed_surge = [
            table
                .max_surge_fee_wad
                .get(row)
                .copied()
                .unwrap_or_default(),
            table
                .surge_threshold_wad
                .get(row)
                .copied()
                .unwrap_or_default(),
        ];
        if params
            .next_precision
            .is_some_and(|precision| Some(precision) != observed_precision)
            || observed_surge != params.next_surge
            || working.bitmaps.active_pools.contains(pool.0) != params.next_active
        {
            return Err(hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "Balancer pool {pool:?} parameters or eligibility mismatch rolling back"
            ))
            .into());
        }
    }
    let (precision, surge, active) = if reverse {
        (params.prev_precision, params.prev_surge, params.prev_active)
    } else {
        (params.next_precision, params.next_surge, params.next_active)
    };
    if let Some(precision) = precision {
        if table.amp_precision.is_empty() {
            table.amp_precision.resize(table.pool_ids.len(), 1);
        }
        *table
            .amp_precision
            .get_mut(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "Balancer amplification precision row missing",
            )))? = precision;
    }
    if let Some(max_fee) = table.max_surge_fee_wad.get_mut(row) {
        *max_fee = surge[0];
    }
    if let Some(threshold) = table.surge_threshold_wad.get_mut(row) {
        *threshold = surge[1];
    }
    if active {
        working.bitmaps.active_pools.insert(pool.0);
    } else {
        working.bitmaps.active_pools.remove(pool.0);
    }
    Ok(())
}

fn apply_pendle_delta_forward(
    working: &mut PoolSnapshot,
    d: &PendleAuxDelta,
) -> Result<(), IndexerError> {
    let row = usize::try_from(d.row_index).map_err(|_| IndexerError::Overflow("pendle row"))?;
    if row >= working.pendle.pool_ids.len() {
        return Err(IndexerError::InvalidInput(Cow::Borrowed(
            "pendle row out of bounds",
        )));
    }
    if let Some(s) = working.pendle.total_pt.get_mut(row) {
        *s = d.next_total_pt;
    }
    if let Some(s) = working.pendle.total_sy.get_mut(row) {
        *s = d.next_total_sy;
    }
    if let Some(s) = working.pendle.total_lp.get_mut(row) {
        *s = d.next_total_lp;
    }
    if let Some(s) = working.pendle.scalar_root.get_mut(row) {
        *s = d.next_scalar_root;
    }
    if let Some(s) = working.pendle.expiry.get_mut(row) {
        *s = d.next_expiry;
    }
    if let Some(s) = working.pendle.ln_fee_rate_root.get_mut(row) {
        *s = d.next_ln_fee_rate_root;
    }
    if let Some(s) = working.pendle.reserve_fee_percent.get_mut(row) {
        *s = d.next_reserve_fee_percent;
    }
    if let Some(s) = working.pendle.last_ln_implied_rate.get_mut(row) {
        *s = d.next_last_ln_implied_rate;
    }
    if let Some(s) = working.pendle.py_index_stored.get_mut(row) {
        *s = d.next_py_index_stored;
    }
    if let Some(s) = working.pendle.py_index_last_updated.get_mut(row) {
        *s = d.next_py_index_last_updated;
    }
    Ok(())
}

fn apply_pendle_delta_reverse(
    working: &mut PoolSnapshot,
    d: &PendleAuxDelta,
    block_number: u64,
) -> Result<(), IndexerError> {
    let row = usize::try_from(d.row_index).map_err(|_| IndexerError::Overflow("pendle row"))?;
    let cur_pt = working
        .pendle
        .total_pt
        .get(row)
        .copied()
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "pendle row out of bounds",
        )))?;
    let cur_sy = working
        .pendle
        .total_sy
        .get(row)
        .copied()
        .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
            "pendle row out of bounds",
        )))?;
    if cur_pt != d.next_total_pt || cur_sy != d.next_total_sy {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "pendle row {row} post-value mismatch rolling back block {block_number}"
            )),
        ));
    }
    if let Some(s) = working.pendle.total_pt.get_mut(row) {
        *s = d.prev_total_pt;
    }
    if let Some(s) = working.pendle.total_sy.get_mut(row) {
        *s = d.prev_total_sy;
    }
    if let Some(s) = working.pendle.total_lp.get_mut(row) {
        *s = d.prev_total_lp;
    }
    if let Some(s) = working.pendle.scalar_root.get_mut(row) {
        *s = d.prev_scalar_root;
    }
    if let Some(s) = working.pendle.expiry.get_mut(row) {
        *s = d.prev_expiry;
    }
    if let Some(s) = working.pendle.ln_fee_rate_root.get_mut(row) {
        *s = d.prev_ln_fee_rate_root;
    }
    if let Some(s) = working.pendle.reserve_fee_percent.get_mut(row) {
        *s = d.prev_reserve_fee_percent;
    }
    if let Some(s) = working.pendle.last_ln_implied_rate.get_mut(row) {
        *s = d.prev_last_ln_implied_rate;
    }
    if let Some(s) = working.pendle.py_index_stored.get_mut(row) {
        *s = d.prev_py_index_stored;
    }
    if let Some(s) = working.pendle.py_index_last_updated.get_mut(row) {
        *s = d.prev_py_index_last_updated;
    }
    Ok(())
}

fn apply_structural_swap_forward(
    working: &mut PoolSnapshot,
    aux: &ReversibleAuxiliaryDelta,
    swap: &StructuralSnapshotSwap,
) -> Result<(), IndexerError> {
    let mut pre_snap = PoolSnapshot::from_rkyv_bytes(&swap.pre_block_snapshot_rkyv)?;
    let post_snap = PoolSnapshot::from_rkyv_bytes(&swap.post_block_snapshot_rkyv)?;
    if post_snap.header.block_number != aux.block_number
        || post_snap.header.block_hash != aux.block_hash
    {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "structural swap post-snapshot ({}, {}) != aux ({}, {})",
                post_snap.header.block_number,
                post_snap.header.block_hash,
                aux.block_number,
                aux.block_hash
            )),
        ));
    }
    // The swap that closes a `PublishedBlockOnly` window starts from the window's base block, and the
    // rows in between change nothing: there `working` must equal the base in every table.
    let continues_base = working.header.block_number > pre_snap.header.block_number
        && matches_archive(working, &mut pre_snap);
    if !continues_base
        && (working.header.block_number != pre_snap.header.block_number
            || working.header.block_hash != pre_snap.header.block_hash)
    {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "structural swap pre-snapshot ({}, {}) != working ({}, {}) applying block {}",
                pre_snap.header.block_number,
                pre_snap.header.block_hash,
                working.header.block_number,
                working.header.block_hash,
                aux.block_number
            )),
        ));
    }
    *working = post_snap;
    Ok(())
}

fn apply_structural_swap_reverse(
    working: &mut PoolSnapshot,
    aux: &ReversibleAuxiliaryDelta,
    swap: &StructuralSnapshotSwap,
) -> Result<(), IndexerError> {
    let pre_snap = PoolSnapshot::from_rkyv_bytes(&swap.pre_block_snapshot_rkyv)?;
    let mut post_snap = PoolSnapshot::from_rkyv_bytes(&swap.post_block_snapshot_rkyv)?;
    let spans_window =
        pre_snap.header.block_number.saturating_add(1) < post_snap.header.block_number;
    if post_snap.header.block_number != aux.block_number
        || post_snap.header.block_hash != aux.block_hash
        || (!spans_window && pre_snap.header.block_hash != post_snap.header.parent_hash)
    {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "structural swap header mismatch rolling back block {}",
                aux.block_number
            )),
        ));
    }
    if !matches_archive(working, &mut post_snap) {
        return Err(IndexerError::PoolState(
            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                "structural swap post-state mismatch rolling back block {}",
                aux.block_number
            )),
        ));
    }
    *working = pre_snap;
    Ok(())
}

pub(crate) fn apply_forward_auxiliary_delta(
    working: &mut PoolSnapshot,
    aux: &ReversibleAuxiliaryDelta,
) -> Result<(), IndexerError> {
    if let Some(swap) = &aux.structural_swap {
        return apply_structural_swap_forward(working, aux, swap);
    }
    for d in &aux.aero_v2_deltas {
        let row =
            usize::try_from(d.row_index).map_err(|_| IndexerError::Overflow("aero_v2 row"))?;
        let r0 = working
            .aero_v2
            .reserve0
            .get_mut(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "aero_v2 reserve0 row out of bounds",
            )))?;
        let r1 = working
            .aero_v2
            .reserve1
            .get_mut(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "aero_v2 reserve1 row out of bounds",
            )))?;
        *r0 = d.next_reserve0;
        *r1 = d.next_reserve1;
    }
    for d in &aux.erc4626_deltas {
        let row =
            usize::try_from(d.row_index).map_err(|_| IndexerError::Overflow("erc4626 row"))?;
        let ta = working
            .erc4626
            .total_assets
            .get_mut(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "erc4626 total_assets row out of bounds",
            )))?;
        let ts = working
            .erc4626
            .total_supply
            .get_mut(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "erc4626 total_supply row out of bounds",
            )))?;
        let md = working
            .erc4626
            .max_deposit
            .get_mut(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "erc4626 max_deposit row out of bounds",
            )))?;
        let mr = working
            .erc4626
            .max_redeem
            .get_mut(row)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "erc4626 max_redeem row out of bounds",
            )))?;
        *ta = d.next_total_assets;
        *ts = d.next_total_supply;
        *md = d.next_max_deposit;
        *mr = d.next_max_redeem;
    }
    apply_clmm_tick_deltas_batch(
        working,
        &aux.clmm_tick_net_deltas,
        aux.block_number,
        TickDeltaDirection::Forward,
    )?;
    for d in &aux.curve_ng_deltas {
        apply_curve_ng_delta_forward(working, d)?;
    }
    for d in &aux.balancer_deltas {
        apply_balancer_delta_forward(working, d)?;
    }
    for d in &aux.pendle_deltas {
        apply_pendle_delta_forward(working, d)?;
    }
    ExtendedPoolDelta::apply_batch_forward(&aux.extended_pool_deltas, working)?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "validates and restores each auxiliary partition in reverse order"
)]
fn apply_reverse_auxiliary_deltas(
    working: &mut PoolSnapshot,
    reverse_deltas: &[ReversibleAuxiliaryDelta],
) -> Result<(), IndexerError> {
    for aux in reverse_deltas {
        if let Some(swap) = &aux.structural_swap {
            apply_structural_swap_reverse(working, aux, swap)?;
            continue;
        }
        ExtendedPoolDelta::apply_batch_reverse(&aux.extended_pool_deltas, working)?;
        if let Some(first) = aux.extended_pool_deltas.first() {
            first.restore_optional_columns(working);
        }
        for d in aux.pendle_deltas.iter().rev() {
            apply_pendle_delta_reverse(working, d, aux.block_number)?;
        }
        for d in aux.balancer_deltas.iter().rev() {
            apply_balancer_delta_reverse(working, d, aux.block_number)?;
        }
        if aux.balancer_deltas.iter().any(|delta| {
            delta
                .parameters
                .as_ref()
                .is_some_and(|params| params.prev_precision.is_none())
        }) {
            working.balancer.amp_precision.clear();
        }
        for d in aux.curve_ng_deltas.iter().rev() {
            apply_curve_ng_delta_reverse(working, d, aux.block_number)?;
        }
        apply_clmm_tick_deltas_batch(
            working,
            &aux.clmm_tick_net_deltas,
            aux.block_number,
            TickDeltaDirection::Reverse,
        )?;
        for d in aux.erc4626_deltas.iter().rev() {
            let row =
                usize::try_from(d.row_index).map_err(|_| IndexerError::Overflow("erc4626 row"))?;
            let ta =
                working
                    .erc4626
                    .total_assets
                    .get_mut(row)
                    .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                        "erc4626 total_assets row out of bounds",
                    )))?;
            let ts =
                working
                    .erc4626
                    .total_supply
                    .get_mut(row)
                    .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                        "erc4626 total_supply row out of bounds",
                    )))?;
            let md = working
                .erc4626
                .max_deposit
                .get_mut(row)
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "erc4626 max_deposit row out of bounds",
                )))?;
            let mr = working
                .erc4626
                .max_redeem
                .get_mut(row)
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "erc4626 max_redeem row out of bounds",
                )))?;
            if *ta != d.next_total_assets
                || *ts != d.next_total_supply
                || *md != d.next_max_deposit
                || *mr != d.next_max_redeem
            {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "erc4626 row {row} post-value mismatch rolling back block {}",
                        aux.block_number
                    )),
                ));
            }
            *ta = d.prev_total_assets;
            *ts = d.prev_total_supply;
            *md = d.prev_max_deposit;
            *mr = d.prev_max_redeem;
        }
        for d in aux.aero_v2_deltas.iter().rev() {
            let row =
                usize::try_from(d.row_index).map_err(|_| IndexerError::Overflow("aero_v2 row"))?;
            let r0 = working
                .aero_v2
                .reserve0
                .get_mut(row)
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "aero_v2 reserve0 row out of bounds",
                )))?;
            let r1 = working
                .aero_v2
                .reserve1
                .get_mut(row)
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "aero_v2 reserve1 row out of bounds",
                )))?;
            if *r0 != d.next_reserve0 || *r1 != d.next_reserve1 {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "aero_v2 row {row} post-value mismatch rolling back block {}",
                        aux.block_number
                    )),
                ));
            }
            *r0 = d.prev_reserve0;
            *r1 = d.prev_reserve1;
        }
    }
    Ok(())
}

#[derive(Default)]
struct LiveFactoryHydrationResult {
    hydrated_seeds: Vec<PersistedDiscoveredPool>,
    hydrated_pool_seeds: Vec<PoolSeed>,
    new_watch_addresses: Vec<Address>,
    unhydrated_factories: BTreeSet<Address>,
}

/// Whether `working` has the tables of an archived snapshot and switches on the same pools.
///
/// Both first get the marks that follow from their own state. `working` may lag, because rollback and
/// replay derive the marks once, after their last row. The archive may hold the marks of a pool's
/// first read, which older versions never updated. What still differs is a real difference. The
/// liquid tier is not compared: with a minimum value it depends on the price at the first read.
fn matches_archive(working: &mut PoolSnapshot, archive: &mut PoolSnapshot) -> bool {
    settle_all_eligibility(working);
    settle_all_eligibility(archive);
    snapshot_tables_equal(working, archive)
        && working.bitmaps.active_pools == archive.bitmaps.active_pools
}

fn snapshot_tables_equal(lhs: &PoolSnapshot, rhs: &PoolSnapshot) -> bool {
    lhs.tokens == rhs.tokens
        && lhs.csr == rhs.csr
        && lhs.uni_v2 == rhs.uni_v2
        && lhs.aero_v2 == rhs.aero_v2
        && lhs.uni_v3 == rhs.uni_v3
        && lhs.aero_cl == rhs.aero_cl
        && lhs.uni_v4 == rhs.uni_v4
        && lhs.curve_ng == rhs.curve_ng
        && lhs.balancer == rhs.balancer
        && lhs.pendle == rhs.pendle
        && lhs.erc4626 == rhs.erc4626
        && lhs.curve_crypto == rhs.curve_crypto
        && lhs.gyro == rhs.gyro
        && lhs.discrete_bin == rhs.discrete_bin
        && lhs.proactive_pmm == rhs.proactive_pmm
        && lhs.shifted_cp == rhs.shifted_cp
        && lhs.venue_meta == rhs.venue_meta
}

fn bound_pendle_router(
    refresh_meta: &HashMap<Address, PoolRefreshMeta>,
    market: Address,
) -> Option<Address> {
    refresh_meta
        .get(&market)
        .copied()
        .and_then(PoolRefreshMeta::pendle_router)
}

/// The one router that all Pendle markets with a binding share, if there is one.
fn shared_pendle_router(
    working: &PoolSnapshot,
    refresh_meta: &HashMap<Address, PoolRefreshMeta>,
) -> Option<Address> {
    let mut bound = working
        .pendle
        .addresses
        .iter()
        .filter_map(|market| bound_pendle_router(refresh_meta, market.to_address()));
    let router = bound.next().filter(|router| !router.is_zero())?;
    bound.all(|other| other == router).then_some(router)
}

fn first_known_pendle_router(
    working: &PoolSnapshot,
    refresh_meta: &HashMap<Address, PoolRefreshMeta>,
) -> Option<Address> {
    for addr in &working.pendle.addresses {
        if let Some(router) = refresh_meta
            .get(&addr.to_address())
            .copied()
            .and_then(PoolRefreshMeta::pendle_router)
            && !router.is_zero()
        {
            return Some(router);
        }
    }
    None
}

fn is_creation_already_indexed(
    working: &PoolSnapshot,
    ev: &PersistedFactoryCreation,
    seed_index: &mut SnapshotSeedIndex,
) -> Result<bool, IndexerError> {
    let m = seed_index.mode;
    if let Some(id) = ev.pool_id
        && ev.pool_address == ev.factory
    {
        match ev.pool_kind {
            PoolKindTag::UniV3 => {
                return Ok(seed_index.uni_v3_pool_key_id.contains_slice(
                    m,
                    &working.uni_v3.pool_key_id,
                    id,
                ));
            }
            PoolKindTag::DiscreteBin => {
                return Ok(seed_index.discrete_bin_pool_key_id.contains_slice(
                    m,
                    &working.discrete_bin.pool_key_id,
                    id,
                ));
            }
            _ => {}
        }
    }
    let found = match ev.pool_kind {
        PoolKindTag::UniV2 => {
            seed_index
                .uni_v2
                .contains_slice(m, &working.uni_v2.addresses, ev.pool_address)
        }
        PoolKindTag::AeroV2 => {
            seed_index
                .aero_v2
                .contains_slice(m, &working.aero_v2.addresses, ev.pool_address)
        }
        PoolKindTag::UniV3 => {
            seed_index
                .uni_v3
                .contains_slice(m, &working.uni_v3.addresses, ev.pool_address)
        }
        PoolKindTag::AeroCl => {
            seed_index
                .aero_cl
                .contains_slice(m, &working.aero_cl.addresses, ev.pool_address)
        }
        PoolKindTag::UniV4 => match ev.pool_id {
            Some(target_id) => seed_index.contains_univ4(working, target_id.to_b256())?,
            None => false,
        },
        PoolKindTag::CurveNg => {
            seed_index
                .curve_ng
                .contains_slice(m, &working.curve_ng.addresses, ev.pool_address)
        }
        PoolKindTag::Balancer => {
            seed_index
                .balancer
                .contains_slice(m, &working.balancer.addresses, ev.pool_address)
        }
        PoolKindTag::Pendle => {
            seed_index
                .pendle
                .contains_slice(m, &working.pendle.addresses, ev.pool_address)
        }
        PoolKindTag::Erc4626 => {
            seed_index
                .erc4626
                .contains_slice(m, &working.erc4626.vault_addresses, ev.pool_address)
        }
        PoolKindTag::CurveCrypto => seed_index.curve_crypto.contains_slice(
            m,
            &working.curve_crypto.addresses,
            ev.pool_address,
        ),
        PoolKindTag::GyroElliptic => {
            seed_index
                .gyro
                .contains_slice(m, &working.gyro.addresses, ev.pool_address)
        }
        PoolKindTag::DiscreteBin => seed_index.discrete_bin.contains_slice(
            m,
            &working.discrete_bin.addresses,
            ev.pool_address,
        ),
        PoolKindTag::ProactivePmm => seed_index.proactive_pmm.contains_slice(
            m,
            &working.proactive_pmm.addresses,
            ev.pool_address,
        ),
        PoolKindTag::ShiftedCp => {
            seed_index
                .shifted_cp
                .contains_slice(m, &working.shifted_cp.addresses, ev.pool_address)
        }
    };
    Ok(found)
}

const SEED_INDEX_MIN_QUERIES: usize = 8;
const SEED_INDEX_MIN_COLUMN_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeedLookupMode {
    Linear,
    LazyHash,
}

#[derive(Default)]
enum LazyColumnSet<K> {
    #[default]
    Unprobed,
    Scanned,
    Indexed(HashSet<K>),
}

impl<K: Eq + std::hash::Hash + Copy> LazyColumnSet<K> {
    fn contains_slice(&mut self, mode: SeedLookupMode, col: &[K], needle: K) -> bool {
        if mode == SeedLookupMode::Linear || col.len() < SEED_INDEX_MIN_COLUMN_LEN {
            return col.contains(&needle);
        }
        // The hint covers all columns, and a pending creation can end a factory's
        // search on the first probe. Only index a column if it is queried again.
        match self {
            Self::Unprobed => {
                *self = Self::Scanned;
                col.contains(&needle)
            }
            Self::Scanned => {
                let set: HashSet<_> = col.iter().copied().collect();
                let found = set.contains(&needle);
                *self = Self::Indexed(set);
                found
            }
            Self::Indexed(set) => set.contains(&needle),
        }
    }
}

/// Lazy per-column membership index over a pinned [`PoolSnapshot`] avoiding repeated `O(R * M)`
/// scans and repeated `UniV4` `PoolKey` hashing during route/factory seed deduplication while
/// preserving zero-allocation linear scans on tiny snapshots or small query batches.
struct SnapshotSeedIndex {
    mode: SeedLookupMode,
    uni_v2: LazyColumnSet<AddressBytes>,
    aero_v2: LazyColumnSet<AddressBytes>,
    uni_v3: LazyColumnSet<AddressBytes>,
    uni_v3_pool_key_id: LazyColumnSet<B256Bytes>,
    aero_cl: LazyColumnSet<AddressBytes>,
    uni_v4_ids: Option<HashSet<B256>>,
    curve_ng: LazyColumnSet<AddressBytes>,
    balancer: LazyColumnSet<AddressBytes>,
    pendle: LazyColumnSet<AddressBytes>,
    erc4626: LazyColumnSet<AddressBytes>,
    convex_booster: Option<HashSet<(AddressBytes, u32)>>,
    curve_crypto: LazyColumnSet<AddressBytes>,
    gyro: LazyColumnSet<AddressBytes>,
    discrete_bin: LazyColumnSet<AddressBytes>,
    discrete_bin_pool_key_id: LazyColumnSet<B256Bytes>,
    proactive_pmm: LazyColumnSet<AddressBytes>,
    shifted_cp: LazyColumnSet<AddressBytes>,
}

impl SnapshotSeedIndex {
    fn with_query_hint(query_count: usize) -> Self {
        let mode = if query_count >= SEED_INDEX_MIN_QUERIES {
            SeedLookupMode::LazyHash
        } else {
            SeedLookupMode::Linear
        };
        Self::with_mode(mode)
    }

    fn with_mode(mode: SeedLookupMode) -> Self {
        Self {
            mode,
            uni_v2: LazyColumnSet::default(),
            aero_v2: LazyColumnSet::default(),
            uni_v3: LazyColumnSet::default(),
            uni_v3_pool_key_id: LazyColumnSet::default(),
            aero_cl: LazyColumnSet::default(),
            uni_v4_ids: None,
            curve_ng: LazyColumnSet::default(),
            balancer: LazyColumnSet::default(),
            pendle: LazyColumnSet::default(),
            erc4626: LazyColumnSet::default(),
            convex_booster: None,
            curve_crypto: LazyColumnSet::default(),
            gyro: LazyColumnSet::default(),
            discrete_bin: LazyColumnSet::default(),
            discrete_bin_pool_key_id: LazyColumnSet::default(),
            proactive_pmm: LazyColumnSet::default(),
            shifted_cp: LazyColumnSet::default(),
        }
    }

    #[cfg(test)]
    fn clear(&mut self) {
        *self = Self::with_mode(self.mode);
    }

    fn contains_convex_booster(
        &mut self,
        working: &PoolSnapshot,
        booster: Address,
        pid: u32,
    ) -> bool {
        let addrs = &working.erc4626.vault_addresses;
        let pids = &working.erc4626.booster_pid;
        let pair_len = addrs.len().min(pids.len());
        let needle = (AddressBytes::from(booster), pid);
        if self.mode == SeedLookupMode::Linear || pair_len < SEED_INDEX_MIN_COLUMN_LEN {
            return addrs
                .iter()
                .zip(pids)
                .any(|(&address, &id)| address == needle.0 && id == needle.1);
        }
        let set = self.convex_booster.get_or_insert_with(|| {
            let mut s = HashSet::with_capacity(pair_len);
            for (&address, &id) in addrs.iter().zip(pids) {
                s.insert((address, id));
            }
            s
        });
        set.contains(&needle)
    }

    fn contains_univ4(
        &mut self,
        working: &PoolSnapshot,
        target: B256,
    ) -> Result<bool, IndexerError> {
        let keys = &working.uni_v4.pool_keys;
        if self.mode == SeedLookupMode::Linear || keys.len() < SEED_INDEX_MIN_COLUMN_LEN {
            for key in keys {
                if compute_univ4_pool_id(key)? == target {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        if let Some(ids) = self.uni_v4_ids.as_ref() {
            return Ok(ids.contains(&target));
        }
        let mut ids = HashSet::with_capacity(keys.len());
        for key in keys {
            ids.insert(compute_univ4_pool_id(key)?);
        }
        let found = ids.contains(&target);
        self.uni_v4_ids = Some(ids);
        Ok(found)
    }

    fn is_seed_indexed(
        &mut self,
        working: &PoolSnapshot,
        seed: &PoolSeed,
    ) -> Result<bool, IndexerError> {
        let m = self.mode;
        let found = match seed {
            PoolSeed::ConvexBooster { booster, pid, .. } => {
                self.contains_convex_booster(working, *booster, *pid)
            }
            PoolSeed::WooFi { .. } => false,
            PoolSeed::Ambient { .. }
            | PoolSeed::Ekubo { .. }
            | PoolSeed::PancakeInfinityCl { .. }
            | PoolSeed::PancakeInfinityBin { .. } => {
                if let crate::hydration::PoolFeeCapKey::UniV4PoolId(id) = seed.fee_cap_key()? {
                    let k = B256Bytes::from(id);
                    if seed.kind_tag() == PoolKindTag::DiscreteBin {
                        self.discrete_bin_pool_key_id.contains_slice(
                            m,
                            &working.discrete_bin.pool_key_id,
                            k,
                        )
                    } else {
                        self.uni_v3_pool_key_id
                            .contains_slice(m, &working.uni_v3.pool_key_id, k)
                    }
                } else {
                    false
                }
            }
            PoolSeed::UniV2 { address, .. } => {
                self.uni_v2
                    .contains_slice(m, &working.uni_v2.addresses, (*address).into())
            }
            PoolSeed::AeroV2 { address, .. } => {
                self.aero_v2
                    .contains_slice(m, &working.aero_v2.addresses, (*address).into())
            }
            PoolSeed::UniV3 { address, .. } => {
                self.uni_v3
                    .contains_slice(m, &working.uni_v3.addresses, (*address).into())
            }
            PoolSeed::AeroCl { address, .. } => {
                self.aero_cl
                    .contains_slice(m, &working.aero_cl.addresses, (*address).into())
            }
            PoolSeed::UniV4 { pool_key, .. } => {
                let target = compute_univ4_pool_id(pool_key)?;
                self.contains_univ4(working, target)?
            }
            PoolSeed::CurveNg { address, .. } => {
                self.curve_ng
                    .contains_slice(m, &working.curve_ng.addresses, (*address).into())
            }
            PoolSeed::Balancer { address, .. } | PoolSeed::CowBPool { address, .. } => self
                .balancer
                .contains_slice(m, &working.balancer.addresses, (*address).into()),
            PoolSeed::Pendle { market, .. } => {
                self.pendle
                    .contains_slice(m, &working.pendle.addresses, (*market).into())
            }
            PoolSeed::Erc4626 { vault, .. } => {
                self.erc4626
                    .contains_slice(m, &working.erc4626.vault_addresses, (*vault).into())
            }
            PoolSeed::CurveCrypto { address, .. } => self.curve_crypto.contains_slice(
                m,
                &working.curve_crypto.addresses,
                (*address).into(),
            ),
            PoolSeed::GyroElliptic { address, .. } => {
                self.gyro
                    .contains_slice(m, &working.gyro.addresses, (*address).into())
            }
            PoolSeed::DiscreteBin { address, .. } => self.discrete_bin.contains_slice(
                m,
                &working.discrete_bin.addresses,
                (*address).into(),
            ),
            PoolSeed::ProactivePmm { address, .. } => self.proactive_pmm.contains_slice(
                m,
                &working.proactive_pmm.addresses,
                (*address).into(),
            ),
            PoolSeed::ShiftedCp { address, .. } => {
                self.shifted_cp
                    .contains_slice(m, &working.shifted_cp.addresses, (*address).into())
            }
        };
        Ok(found)
    }
}

#[cfg(test)]
fn is_seed_already_indexed(working: &PoolSnapshot, seed: &PoolSeed) -> Result<bool, IndexerError> {
    let found = match seed {
        PoolSeed::ConvexBooster { booster, pid, .. } => working
            .erc4626
            .vault_addresses
            .iter()
            .zip(&working.erc4626.booster_pid)
            .any(|(&address, &id)| address.to_address() == *booster && id == *pid),
        PoolSeed::WooFi { .. } => false,
        PoolSeed::Ambient { .. }
        | PoolSeed::Ekubo { .. }
        | PoolSeed::PancakeInfinityCl { .. }
        | PoolSeed::PancakeInfinityBin { .. } => {
            let key = seed.fee_cap_key()?;
            if let crate::hydration::PoolFeeCapKey::UniV4PoolId(id) = key {
                let keys = if seed.kind_tag() == PoolKindTag::DiscreteBin {
                    &working.discrete_bin.pool_key_id
                } else {
                    &working.uni_v3.pool_key_id
                };
                keys.contains(&B256Bytes::from(id))
            } else {
                false
            }
        }
        PoolSeed::UniV2 { address, .. } => working
            .uni_v2
            .addresses
            .contains(&AddressBytes::from(*address)),
        PoolSeed::AeroV2 { address, .. } => working
            .aero_v2
            .addresses
            .contains(&AddressBytes::from(*address)),
        PoolSeed::UniV3 { address, .. } => working
            .uni_v3
            .addresses
            .contains(&AddressBytes::from(*address)),
        PoolSeed::AeroCl { address, .. } => working
            .aero_cl
            .addresses
            .contains(&AddressBytes::from(*address)),
        PoolSeed::UniV4 { pool_key, .. } => {
            let target = compute_univ4_pool_id(pool_key)?;
            let mut matched = false;
            for key in &working.uni_v4.pool_keys {
                if compute_univ4_pool_id(key)? == target {
                    matched = true;
                    break;
                }
            }
            matched
        }
        PoolSeed::CurveNg { address, .. } => working
            .curve_ng
            .addresses
            .contains(&AddressBytes::from(*address)),
        PoolSeed::Balancer { address, .. } | PoolSeed::CowBPool { address, .. } => working
            .balancer
            .addresses
            .contains(&AddressBytes::from(*address)),
        PoolSeed::Pendle { market, .. } => working
            .pendle
            .addresses
            .contains(&AddressBytes::from(*market)),
        PoolSeed::Erc4626 { vault, .. } => working
            .erc4626
            .vault_addresses
            .contains(&AddressBytes::from(*vault)),
        PoolSeed::CurveCrypto { address, .. } => working
            .curve_crypto
            .addresses
            .contains(&AddressBytes::from(*address)),
        PoolSeed::GyroElliptic { address, .. } => working
            .gyro
            .addresses
            .contains(&AddressBytes::from(*address)),
        PoolSeed::DiscreteBin { address, .. } => working
            .discrete_bin
            .addresses
            .contains(&AddressBytes::from(*address)),
        PoolSeed::ProactivePmm { address, .. } => working
            .proactive_pmm
            .addresses
            .contains(&AddressBytes::from(*address)),
        PoolSeed::ShiftedCp { address, .. } => working
            .shifted_cp
            .addresses
            .contains(&AddressBytes::from(*address)),
    };
    Ok(found)
}

fn collect_watch_addresses_for_seed(seed: &PoolSeed, out: &mut BTreeSet<Address>) {
    match seed {
        PoolSeed::ConvexBooster { .. }
        | PoolSeed::WooFi { .. }
        | PoolSeed::Ambient { .. }
        | PoolSeed::Ekubo { .. }
        | PoolSeed::PancakeInfinityCl { .. }
        | PoolSeed::PancakeInfinityBin { .. } => {
            out.insert(seed.verification_address());
        }
        PoolSeed::UniV2 { address, .. }
        | PoolSeed::AeroV2 { address, .. }
        | PoolSeed::UniV3 { address, .. }
        | PoolSeed::AeroCl { address, .. }
        | PoolSeed::CurveNg { address, .. }
        | PoolSeed::CowBPool { address, .. }
        | PoolSeed::CurveCrypto { address, .. }
        | PoolSeed::DiscreteBin { address, .. }
        | PoolSeed::ProactivePmm { address, .. }
        | PoolSeed::ShiftedCp { address, .. } => {
            out.insert(*address);
        }
        PoolSeed::UniV4 { pool_manager, .. } => {
            out.insert(*pool_manager);
        }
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
            out.insert(*address);
            match *vault_binding {
                BalancerVaultBinding::V2 { vault, .. } | BalancerVaultBinding::V3 { vault } => {
                    out.insert(vault);
                }
            }
        }
        PoolSeed::Pendle { market, sy, .. } => {
            out.insert(*market);
            out.insert(*sy);
        }
        PoolSeed::Erc4626 { vault, .. } => {
            out.insert(*vault);
        }
    }
}

fn reconcile_fee_caps(
    dst_fees: &[u32],
    dst_caps: &mut Vec<u32>,
    src_fees: &[u32],
    src_caps: Vec<u32>,
) {
    match (dst_caps.is_empty(), src_caps.is_empty()) {
        (true, true) => {}
        (true, false) => {
            if !dst_fees.is_empty() {
                dst_caps.extend_from_slice(dst_fees);
            }
            dst_caps.extend(src_caps);
        }
        (false, true) => {
            dst_caps.extend_from_slice(src_fees);
        }
        (false, false) => {
            dst_caps.extend(src_caps);
        }
    }
}

fn rebase_pool_ids(
    dst: &mut Vec<PoolId>,
    src: Vec<PoolId>,
    base_pools: u32,
) -> Result<(), IndexerError> {
    dst.reserve(src.len());
    for pid in src {
        let shifted = base_pools
            .checked_add(pid.0)
            .ok_or(IndexerError::Overflow("merged PoolId overflow"))?;
        dst.push(PoolId(shifted));
    }
    Ok(())
}

fn merge_optional_column<T: Copy>(
    dst: &mut Vec<T>,
    src: Vec<T>,
    old_rows: usize,
    new_rows: usize,
    default: T,
) {
    if dst.is_empty() && src.is_empty() {
        return;
    }
    if dst.is_empty() {
        dst.resize(old_rows, default);
    }
    if src.is_empty() {
        dst.resize(old_rows + new_rows, default);
    } else {
        dst.extend(src);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "rebases each native CLMM partition column"
)]
fn merge_clmm_soa(dst: &mut ClmmSoA, src: ClmmSoA, base_pools: u32) -> Result<(), IndexerError> {
    let old_rows = dst.pool_ids.len();
    let new_rows = src.pool_ids.len();
    let base_ticks = u32::try_from(dst.ticks.tick_idx.len())
        .map_err(|_| IndexerError::Overflow("clmm ticks"))?;
    merge_optional_column(
        &mut dst.flavor,
        src.flavor,
        old_rows,
        new_rows,
        hpm_pool_state::ClmmFlavor::default(),
    );
    merge_optional_column(&mut dst.fee_otz_ppm, src.fee_otz_ppm, old_rows, new_rows, 0);
    merge_optional_column(&mut dst.ambient_liq, src.ambient_liq, old_rows, new_rows, 0);
    merge_optional_column(
        &mut dst.tick_spacing_ext,
        src.tick_spacing_ext,
        old_rows,
        new_rows,
        0,
    );
    merge_optional_column(
        &mut dst.pool_key_id,
        src.pool_key_id,
        old_rows,
        new_rows,
        B256Bytes::default(),
    );
    merge_optional_column(
        &mut dst.ambient_pool_idx,
        src.ambient_pool_idx,
        old_rows,
        new_rows,
        0,
    );
    merge_optional_column(
        &mut dst.ambient_query,
        src.ambient_query,
        old_rows,
        new_rows,
        AddressBytes::default(),
    );
    merge_optional_column(
        &mut dst.ekubo_fee_q64,
        src.ekubo_fee_q64,
        old_rows,
        new_rows,
        None,
    );
    merge_optional_column(
        &mut dst.ekubo_extension,
        src.ekubo_extension,
        old_rows,
        new_rows,
        AddressBytes::default(),
    );
    merge_optional_column(
        &mut dst.pancake_infinity_key,
        src.pancake_infinity_key,
        old_rows,
        new_rows,
        None,
    );
    merge_optional_column(
        &mut dst.protocol_fee_01_ppm,
        src.protocol_fee_01_ppm,
        old_rows,
        new_rows,
        Default::default(),
    );
    merge_optional_column(
        &mut dst.protocol_fee_10_ppm,
        src.protocol_fee_10_ppm,
        old_rows,
        new_rows,
        Default::default(),
    );
    merge_optional_column(
        &mut dst.protocol_take,
        src.protocol_take,
        old_rows,
        new_rows,
        Default::default(),
    );
    rebase_pool_ids(&mut dst.pool_ids, src.pool_ids, base_pools)?;
    dst.addresses.extend(src.addresses);
    dst.sqrt_price_x96.extend(src.sqrt_price_x96);
    dst.tick.extend(src.tick);
    dst.liquidity.extend(src.liquidity);
    reconcile_fee_caps(
        &dst.fee_ppm,
        &mut dst.fee_cap_ppm,
        &src.fee_ppm,
        src.fee_cap_ppm,
    );
    dst.fee_ppm.extend(src.fee_ppm);
    dst.tick_spacing.extend(src.tick_spacing);
    dst.tick_page_range.reserve(src.tick_page_range.len());
    for range in src.tick_page_range {
        let start = base_ticks
            .checked_add(range.start)
            .ok_or(IndexerError::Overflow("clmm tick_page_range start"))?;
        dst.tick_page_range.push(RangeU32 {
            start,
            len: range.len,
        });
    }
    dst.hydrated_word_bounds.extend(src.hydrated_word_bounds);
    dst.ticks.tick_idx.extend(src.ticks.tick_idx);
    dst.ticks.liquidity_net.extend(src.ticks.liquidity_net);
    dst.ticks.liquidity_gross.extend(src.ticks.liquidity_gross);
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "merges tokens, CSR hypergraph, bitmaps, and all 9 SoA tables with zero clones and strict invariant checks"
)]
fn merge_hydrated_pools_into_snapshot(
    working: &mut PoolSnapshot,
    addition: PoolSnapshot,
) -> Result<(), IndexerError> {
    if addition.csr.num_pools == 0 {
        return Ok(());
    }

    let base_num_pools = working.csr.num_pools;
    let header = working.header;

    // 1. Merge token metadata table, preserving every existing `TokenId(0..working.tokens.len())`.
    let mut merged_tokens: Vec<TokenMeta> = std::mem::take(&mut working.tokens);
    let mut addr_to_tid: HashMap<Address, TokenId> =
        HashMap::with_capacity(merged_tokens.len().saturating_add(addition.tokens.len()));
    for (idx, meta) in merged_tokens.iter().enumerate() {
        let tid = TokenId(u32::try_from(idx).map_err(|_| IndexerError::Overflow("token id u32"))?);
        addr_to_tid.insert(meta.address.to_address(), tid);
    }
    let mut token_remap: Vec<TokenId> = Vec::with_capacity(addition.tokens.len());
    for meta in addition.tokens {
        let addr = meta.address.to_address();
        if let Some(&existing_tid) = addr_to_tid.get(&addr) {
            token_remap.push(existing_tid);
        } else {
            let new_tid = TokenId(
                u32::try_from(merged_tokens.len())
                    .map_err(|_| IndexerError::Overflow("merged token count u32"))?,
            );
            addr_to_tid.insert(addr, new_tid);
            merged_tokens.push(meta);
            token_remap.push(new_tid);
        }
    }

    // 2. Capture per-family starting row offsets before appending `addition`'s SoA rows.
    let base_rows = [
        u32::try_from(working.uni_v2.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("uni_v2 base rows"))?,
        u32::try_from(working.aero_v2.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("aero_v2 base rows"))?,
        u32::try_from(working.uni_v3.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("uni_v3 base rows"))?,
        u32::try_from(working.aero_cl.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("aero_cl base rows"))?,
        u32::try_from(working.uni_v4.clmm.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("uni_v4 base rows"))?,
        u32::try_from(working.curve_ng.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("curve_ng base rows"))?,
        u32::try_from(working.balancer.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("balancer base rows"))?,
        u32::try_from(working.pendle.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("pendle base rows"))?,
        u32::try_from(working.erc4626.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("erc4626 base rows"))?,
        u32::try_from(working.curve_crypto.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("curve_crypto base rows"))?,
        u32::try_from(working.gyro.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("gyro base rows"))?,
        u32::try_from(working.discrete_bin.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("discrete_bin base rows"))?,
        u32::try_from(working.proactive_pmm.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("proactive_pmm base rows"))?,
        u32::try_from(working.shifted_cp.pool_ids.len())
            .map_err(|_| IndexerError::Overflow("shifted_cp base rows"))?,
    ];

    // 3. Rebuild combined CSR hypergraph (existing pools keep PoolId 0..base_num_pools) without
    //    cloning existing pool token slices (`Vec<&[TokenId]>` borrows directly from `working.csr`).
    let total_pools_u32 = base_num_pools
        .checked_add(addition.csr.num_pools)
        .ok_or(IndexerError::Overflow("merged pool count u32"))?;
    let total_pools_us =
        usize::try_from(total_pools_u32).map_err(|_| IndexerError::Overflow("merged pools us"))?;
    let add_pools_us = usize::try_from(addition.csr.num_pools)
        .map_err(|_| IndexerError::Overflow("addition pools us"))?;

    let mut addition_remapped: Vec<TokenId> =
        Vec::with_capacity(addition.csr.pool_token_indices.len());
    let mut addition_ranges: Vec<std::ops::Range<usize>> = Vec::with_capacity(add_pools_us);
    for add_raw in 0..addition.csr.num_pools {
        let toks =
            addition
                .csr
                .tokens_for_pool(PoolId(add_raw))
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "addition CSR pool tokens missing during merge",
                )))?;
        let start = addition_remapped.len();
        for &tid in toks {
            let idx =
                usize::try_from(tid.0).map_err(|_| IndexerError::Overflow("addition token idx"))?;
            let mapped = *token_remap
                .get(idx)
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "addition token remap out of bounds",
                )))?;
            addition_remapped.push(mapped);
        }
        addition_ranges.push(start..addition_remapped.len());
    }

    let mut locators: Vec<PoolLocator> = std::mem::take(&mut working.csr.pool_locator);
    locators.reserve(addition.csr.pool_locator.len());
    for mut loc in addition.csr.pool_locator {
        let row_offset =
            *base_rows
                .get(loc.protocol_tag.index())
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "protocol tag index out of bounds during merge",
                )))?;
        loc.row_index = row_offset
            .checked_add(loc.row_index)
            .ok_or(IndexerError::Overflow("merged PoolLocator row_index"))?;
        locators.push(loc);
    }

    let mut pool_token_slices: Vec<&[TokenId]> = Vec::with_capacity(total_pools_us);
    for pid_raw in 0..base_num_pools {
        let toks =
            working
                .csr
                .tokens_for_pool(PoolId(pid_raw))
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "working CSR pool tokens missing during merge",
                )))?;
        pool_token_slices.push(toks);
    }
    for range in addition_ranges {
        let slice = addition_remapped
            .get(range)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "remapped addition token range out of bounds",
            )))?;
        pool_token_slices.push(slice);
    }

    let num_tokens_u32 = u32::try_from(merged_tokens.len())
        .map_err(|_| IndexerError::Overflow("merged num_tokens u32"))?;
    let merged_csr = PoolGraphCsr::build(num_tokens_u32, &pool_token_slices, locators)?;

    // 4. Rebuild combined Roaring bitmaps preserving existing + newly hydrated liquid/hub flags.
    let mut bitmaps = PoolBitmaps::from_csr(&merged_csr);
    bitmaps.active_pools = std::mem::take(&mut working.bitmaps.active_pools);
    for pid in addition.bitmaps.active_pools {
        let rebased = base_num_pools
            .checked_add(pid)
            .ok_or(IndexerError::Overflow("merged active pool ID"))?;
        bitmaps.active_pools.insert(rebased);
    }
    let old_bitmaps = std::mem::take(&mut working.bitmaps);
    bitmaps.liquid_tier_pools = old_bitmaps.liquid_tier_pools;
    bitmaps.touching_hubs = old_bitmaps.touching_hubs;
    for pid in &addition.bitmaps.liquid_tier_pools {
        let shifted = base_num_pools
            .checked_add(pid)
            .ok_or(IndexerError::Overflow("merged liquid_tier pid"))?;
        bitmaps.liquid_tier_pools.insert(shifted);
    }
    for pid in &addition.bitmaps.touching_hubs {
        let shifted = base_num_pools
            .checked_add(pid)
            .ok_or(IndexerError::Overflow("merged touching_hubs pid"))?;
        bitmaps.touching_hubs.insert(shifted);
    }

    // 5. Move all 9 SoA tables out of `working` and append `addition`'s rows with zero clones.
    let mut uni_v2 = std::mem::take(&mut working.uni_v2);
    if !uni_v2.fee_ppm_01.is_empty() || !addition.uni_v2.fee_ppm_01.is_empty() {
        if uni_v2.fee_ppm_01.is_empty() {
            uni_v2.fee_ppm_01.extend(
                uni_v2
                    .fee_bps
                    .iter()
                    .copied()
                    .map(hpm_pool_state::soa::bps_to_ppm),
            );
        }
        if uni_v2.fee_ppm_10.is_empty() {
            uni_v2.fee_ppm_10.extend_from_slice(&uni_v2.fee_ppm_01);
        }
        for (row, &bps) in addition.uni_v2.fee_bps.iter().enumerate() {
            let first = addition
                .uni_v2
                .fee_ppm_01
                .get(row)
                .copied()
                .unwrap_or_else(|| hpm_pool_state::soa::bps_to_ppm(bps));
            uni_v2.fee_ppm_01.push(first);
            uni_v2.fee_ppm_10.push(
                addition
                    .uni_v2
                    .fee_ppm_10
                    .get(row)
                    .copied()
                    .unwrap_or(first),
            );
        }
    }
    merge_optional_column(
        &mut uni_v2.flavor,
        addition.uni_v2.flavor,
        uni_v2.pool_ids.len(),
        addition.uni_v2.pool_ids.len(),
        hpm_pool_state::UniV2Flavor::default(),
    );
    merge_optional_column(
        &mut uni_v2.twamm_virtual_offset0,
        addition.uni_v2.twamm_virtual_offset0,
        uni_v2.pool_ids.len(),
        addition.uni_v2.pool_ids.len(),
        0,
    );
    merge_optional_column(
        &mut uni_v2.twamm_virtual_offset1,
        addition.uni_v2.twamm_virtual_offset1,
        uni_v2.pool_ids.len(),
        addition.uni_v2.pool_ids.len(),
        0,
    );
    rebase_pool_ids(
        &mut uni_v2.pool_ids,
        addition.uni_v2.pool_ids,
        base_num_pools,
    )?;
    uni_v2.addresses.extend(addition.uni_v2.addresses);
    uni_v2.reserve0.extend(addition.uni_v2.reserve0);
    uni_v2.reserve1.extend(addition.uni_v2.reserve1);
    uni_v2.fee_bps.extend(addition.uni_v2.fee_bps);
    uni_v2.gas_overhead.extend(addition.uni_v2.gas_overhead);

    let mut aero_v2 = std::mem::take(&mut working.aero_v2);
    rebase_pool_ids(
        &mut aero_v2.pool_ids,
        addition.aero_v2.pool_ids,
        base_num_pools,
    )?;
    aero_v2.addresses.extend(addition.aero_v2.addresses);
    aero_v2.curve_kind.extend(addition.aero_v2.curve_kind);
    aero_v2.reserve0.extend(addition.aero_v2.reserve0);
    aero_v2.reserve1.extend(addition.aero_v2.reserve1);
    aero_v2.dec0_scale.extend(addition.aero_v2.dec0_scale);
    aero_v2.dec1_scale.extend(addition.aero_v2.dec1_scale);
    reconcile_fee_caps(
        &aero_v2.fee_ppm,
        &mut aero_v2.fee_cap_ppm,
        &addition.aero_v2.fee_ppm,
        addition.aero_v2.fee_cap_ppm,
    );
    aero_v2.fee_ppm.extend(addition.aero_v2.fee_ppm);

    let mut uni_v3 = std::mem::take(&mut working.uni_v3);
    merge_clmm_soa(&mut uni_v3, addition.uni_v3, base_num_pools)?;

    let mut aero_cl = std::mem::take(&mut working.aero_cl);
    merge_clmm_soa(&mut aero_cl, addition.aero_cl, base_num_pools)?;

    let mut uni_v4 = std::mem::take(&mut working.uni_v4);
    merge_optional_column(
        &mut uni_v4.protocol_fee_01_ppm,
        addition.uni_v4.protocol_fee_01_ppm,
        uni_v4.clmm.pool_ids.len(),
        addition.uni_v4.clmm.pool_ids.len(),
        Default::default(),
    );
    merge_optional_column(
        &mut uni_v4.protocol_fee_10_ppm,
        addition.uni_v4.protocol_fee_10_ppm,
        uni_v4.clmm.pool_ids.len(),
        addition.uni_v4.clmm.pool_ids.len(),
        Default::default(),
    );
    let prev_v4_len = uni_v4.clmm.pool_ids.len();
    let add_v4_len = addition.uni_v4.clmm.pool_ids.len();
    uni_v4.pool_keys.extend(addition.uni_v4.pool_keys);
    uni_v4.hook_policy.extend(addition.uni_v4.hook_policy);
    if !uni_v4.dynamic_lp_fee_ppm.is_empty() || !addition.uni_v4.dynamic_lp_fee_ppm.is_empty() {
        if uni_v4.dynamic_lp_fee_ppm.is_empty() {
            uni_v4
                .dynamic_lp_fee_ppm
                .extend(uni_v4.clmm.fee_ppm.iter().copied());
        }
        if addition.uni_v4.dynamic_lp_fee_ppm.is_empty() {
            uni_v4
                .dynamic_lp_fee_ppm
                .extend(addition.uni_v4.clmm.fee_ppm.iter().copied());
        } else {
            uni_v4
                .dynamic_lp_fee_ppm
                .extend(addition.uni_v4.dynamic_lp_fee_ppm);
        }
    }
    if !uni_v4.fee_cap_ppm.is_empty() || !addition.uni_v4.fee_cap_ppm.is_empty() {
        if uni_v4.fee_cap_ppm.is_empty() {
            for r in 0..prev_v4_len {
                uni_v4
                    .fee_cap_ppm
                    .push(uni_v4.clmm.replay_fee_ppm(r).unwrap_or(0));
            }
        }
        if addition.uni_v4.fee_cap_ppm.is_empty() {
            for r in 0..add_v4_len {
                uni_v4
                    .fee_cap_ppm
                    .push(addition.uni_v4.clmm.replay_fee_ppm(r).unwrap_or(0));
            }
        } else {
            uni_v4.fee_cap_ppm.extend(addition.uni_v4.fee_cap_ppm);
        }
    }
    merge_clmm_soa(&mut uni_v4.clmm, addition.uni_v4.clmm, base_num_pools)?;

    let mut curve_ng = std::mem::take(&mut working.curve_ng);
    merge_optional_column(
        &mut curve_ng.lp_total_supply,
        addition.curve_ng.lp_total_supply,
        curve_ng.pool_ids.len(),
        addition.curve_ng.pool_ids.len(),
        U256Bytes::default(),
    );
    merge_optional_column(
        &mut curve_ng.flavor,
        addition.curve_ng.flavor,
        curve_ng.pool_ids.len(),
        addition.curve_ng.pool_ids.len(),
        hpm_pool_state::CurveStableFlavor::default(),
    );
    merge_optional_column(
        &mut curve_ng.a_precision,
        addition.curve_ng.a_precision,
        curve_ng.pool_ids.len(),
        addition.curve_ng.pool_ids.len(),
        100,
    );
    merge_optional_column(
        &mut curve_ng.base_virtual_price,
        addition.curve_ng.base_virtual_price,
        curve_ng.pool_ids.len(),
        addition.curve_ng.pool_ids.len(),
        U256Bytes::default(),
    );
    let addition_base_ids = addition
        .curve_ng
        .base_pool_id
        .into_iter()
        .map(|id| {
            if id == hpm_pool_state::NO_LINKED_POOL {
                Ok(id)
            } else {
                id.checked_add(base_num_pools)
                    .ok_or(IndexerError::Overflow("Curve base pool Id"))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    merge_optional_column(
        &mut curve_ng.base_pool_id,
        addition_base_ids,
        curve_ng.pool_ids.len(),
        addition.curve_ng.pool_ids.len(),
        hpm_pool_state::NO_LINKED_POOL,
    );
    let curve_base_bal = u32::try_from(curve_ng.balances.len())
        .map_err(|_| IndexerError::Overflow("curve_ng base balances"))?;
    rebase_pool_ids(
        &mut curve_ng.pool_ids,
        addition.curve_ng.pool_ids,
        base_num_pools,
    )?;
    curve_ng.addresses.extend(addition.curve_ng.addresses);
    curve_ng
        .coin_range
        .reserve(addition.curve_ng.coin_range.len());
    for range in addition.curve_ng.coin_range {
        let start = curve_base_bal
            .checked_add(range.start)
            .ok_or(IndexerError::Overflow("curve_ng coin_range start"))?;
        curve_ng.coin_range.push(RangeU32 {
            start,
            len: range.len,
        });
    }
    curve_ng.balances.extend(addition.curve_ng.balances);
    curve_ng.stored_rates.extend(addition.curve_ng.stored_rates);
    curve_ng.initial_a.extend(addition.curve_ng.initial_a);
    curve_ng.future_a.extend(addition.curve_ng.future_a);
    curve_ng
        .initial_a_time
        .extend(addition.curve_ng.initial_a_time);
    curve_ng
        .future_a_time
        .extend(addition.curve_ng.future_a_time);
    curve_ng.fee.extend(addition.curve_ng.fee);
    curve_ng
        .offpeg_fee_multiplier
        .extend(addition.curve_ng.offpeg_fee_multiplier);
    curve_ng.admin_fee.extend(addition.curve_ng.admin_fee);

    let mut balancer = std::mem::take(&mut working.balancer);
    merge_optional_column(
        &mut balancer.max_surge_fee_wad,
        addition.balancer.max_surge_fee_wad,
        balancer.pool_ids.len(),
        addition.balancer.pool_ids.len(),
        0,
    );
    merge_optional_column(
        &mut balancer.surge_threshold_wad,
        addition.balancer.surge_threshold_wad,
        balancer.pool_ids.len(),
        addition.balancer.pool_ids.len(),
        0,
    );
    let prev_bal_len = balancer.pool_ids.len();
    let add_bal_len = addition.balancer.pool_ids.len();
    let bal_base_tok = u32::try_from(balancer.balances.len())
        .map_err(|_| IndexerError::Overflow("balancer base balances"))?;
    rebase_pool_ids(
        &mut balancer.pool_ids,
        addition.balancer.pool_ids,
        base_num_pools,
    )?;
    balancer.addresses.extend(addition.balancer.addresses);
    balancer
        .token_range
        .reserve(addition.balancer.token_range.len());
    for range in addition.balancer.token_range {
        let start = bal_base_tok
            .checked_add(range.start)
            .ok_or(IndexerError::Overflow("balancer token_range start"))?;
        balancer.token_range.push(RangeU32 {
            start,
            len: range.len,
        });
    }
    balancer.balances.extend(addition.balancer.balances);
    balancer.weights_wad.extend(addition.balancer.weights_wad);
    balancer
        .scaling_factors
        .extend(addition.balancer.scaling_factors);
    balancer.swap_fee_wad.extend(addition.balancer.swap_fee_wad);
    balancer
        .amplification
        .extend(addition.balancer.amplification);
    if !balancer.flavor.is_empty() || !addition.balancer.flavor.is_empty() {
        if balancer.flavor.is_empty() {
            balancer
                .flavor
                .resize(prev_bal_len, BalancerFlavor::Weighted);
        }
        if addition.balancer.flavor.is_empty() {
            balancer.flavor.resize(
                prev_bal_len.saturating_add(add_bal_len),
                BalancerFlavor::Weighted,
            );
        } else {
            balancer.flavor.extend(addition.balancer.flavor);
        }
    }
    if !balancer.vault_version.is_empty() || !addition.balancer.vault_version.is_empty() {
        if balancer.vault_version.is_empty() {
            balancer.vault_version.resize(prev_bal_len, 3u8);
        }
        if addition.balancer.vault_version.is_empty() {
            balancer
                .vault_version
                .resize(prev_bal_len.saturating_add(add_bal_len), 3u8);
        } else {
            balancer
                .vault_version
                .extend(addition.balancer.vault_version);
        }
    }
    if !balancer.v2_pool_id.is_empty() || !addition.balancer.v2_pool_id.is_empty() {
        if balancer.v2_pool_id.is_empty() {
            balancer
                .v2_pool_id
                .resize(prev_bal_len, B256Bytes::default());
        }
        if addition.balancer.v2_pool_id.is_empty() {
            balancer.v2_pool_id.resize(
                prev_bal_len.saturating_add(add_bal_len),
                B256Bytes::default(),
            );
        } else {
            balancer.v2_pool_id.extend(addition.balancer.v2_pool_id);
        }
    }
    if !balancer.amp_precision.is_empty() || !addition.balancer.amp_precision.is_empty() {
        if balancer.amp_precision.is_empty() {
            balancer.amp_precision.resize(prev_bal_len, 1u64);
        }
        if addition.balancer.amp_precision.is_empty() {
            balancer
                .amp_precision
                .resize(prev_bal_len.saturating_add(add_bal_len), 1u64);
        } else {
            balancer
                .amp_precision
                .extend(addition.balancer.amp_precision);
        }
    }
    if !balancer.virtual_balance_0.is_empty() || !addition.balancer.virtual_balance_0.is_empty() {
        if balancer.virtual_balance_0.is_empty() {
            balancer
                .virtual_balance_0
                .resize(prev_bal_len, U256Bytes::default());
        }
        if addition.balancer.virtual_balance_0.is_empty() {
            balancer.virtual_balance_0.resize(
                prev_bal_len.saturating_add(add_bal_len),
                U256Bytes::default(),
            );
        } else {
            balancer
                .virtual_balance_0
                .extend(addition.balancer.virtual_balance_0);
        }
    }
    if !balancer.virtual_balance_1.is_empty() || !addition.balancer.virtual_balance_1.is_empty() {
        if balancer.virtual_balance_1.is_empty() {
            balancer
                .virtual_balance_1
                .resize(prev_bal_len, U256Bytes::default());
        }
        if addition.balancer.virtual_balance_1.is_empty() {
            balancer.virtual_balance_1.resize(
                prev_bal_len.saturating_add(add_bal_len),
                U256Bytes::default(),
            );
        } else {
            balancer
                .virtual_balance_1
                .extend(addition.balancer.virtual_balance_1);
        }
    }

    let mut pendle = std::mem::take(&mut working.pendle);
    rebase_pool_ids(
        &mut pendle.pool_ids,
        addition.pendle.pool_ids,
        base_num_pools,
    )?;
    pendle.addresses.extend(addition.pendle.addresses);
    pendle.total_pt.extend(addition.pendle.total_pt);
    pendle.total_sy.extend(addition.pendle.total_sy);
    pendle.total_lp.extend(addition.pendle.total_lp);
    pendle.expiry.extend(addition.pendle.expiry);
    pendle.scalar_root.extend(addition.pendle.scalar_root);
    pendle.initial_anchor.extend(addition.pendle.initial_anchor);
    pendle
        .ln_fee_rate_root
        .extend(addition.pendle.ln_fee_rate_root);
    pendle
        .reserve_fee_percent
        .extend(addition.pendle.reserve_fee_percent);
    pendle
        .last_ln_implied_rate
        .extend(addition.pendle.last_ln_implied_rate);
    pendle
        .py_index_stored
        .extend(addition.pendle.py_index_stored);
    pendle
        .py_index_last_updated
        .extend(addition.pendle.py_index_last_updated);

    let mut erc4626 = std::mem::take(&mut working.erc4626);
    let added_linked_pools = addition
        .erc4626
        .linked_pool_id
        .into_iter()
        .map(|id| {
            if id == hpm_pool_state::NO_LINKED_POOL {
                Ok(id)
            } else {
                id.checked_add(base_num_pools)
                    .ok_or(IndexerError::Overflow("Convex linked pool ID"))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    merge_optional_column(
        &mut erc4626.mode,
        addition.erc4626.mode,
        erc4626.pool_ids.len(),
        addition.erc4626.pool_ids.len(),
        hpm_pool_state::WrapperMode::default(),
    );
    merge_optional_column(
        &mut erc4626.booster_pid,
        addition.erc4626.booster_pid,
        erc4626.pool_ids.len(),
        addition.erc4626.pool_ids.len(),
        u32::MAX,
    );
    merge_optional_column(
        &mut erc4626.linked_pool_id,
        added_linked_pools,
        erc4626.pool_ids.len(),
        addition.erc4626.pool_ids.len(),
        hpm_pool_state::NO_LINKED_POOL,
    );
    rebase_pool_ids(
        &mut erc4626.pool_ids,
        addition.erc4626.pool_ids,
        base_num_pools,
    )?;
    erc4626
        .vault_addresses
        .extend(addition.erc4626.vault_addresses);
    erc4626
        .asset_token
        .reserve(addition.erc4626.asset_token.len());
    for tid in addition.erc4626.asset_token {
        let idx =
            usize::try_from(tid.0).map_err(|_| IndexerError::Overflow("erc4626 asset tid"))?;
        let mapped = *token_remap
            .get(idx)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "erc4626 asset remap out of bounds",
            )))?;
        erc4626.asset_token.push(mapped);
    }
    erc4626
        .share_token
        .reserve(addition.erc4626.share_token.len());
    for tid in addition.erc4626.share_token {
        let idx =
            usize::try_from(tid.0).map_err(|_| IndexerError::Overflow("erc4626 share tid"))?;
        let mapped = *token_remap
            .get(idx)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "erc4626 share remap out of bounds",
            )))?;
        erc4626.share_token.push(mapped);
    }
    erc4626.total_assets.extend(addition.erc4626.total_assets);
    erc4626.total_supply.extend(addition.erc4626.total_supply);
    erc4626.max_deposit.extend(addition.erc4626.max_deposit);
    erc4626.max_redeem.extend(addition.erc4626.max_redeem);
    erc4626.entry_fee_bps.extend(addition.erc4626.entry_fee_bps);
    erc4626.exit_fee_bps.extend(addition.erc4626.exit_fee_bps);
    erc4626.pause_state.extend(addition.erc4626.pause_state);

    let mut curve_crypto = std::mem::take(&mut working.curve_crypto);
    let cc_base_bal = u32::try_from(curve_crypto.balances.len())
        .map_err(|_| IndexerError::Overflow("curve_crypto base balances"))?;
    merge_optional_column(
        &mut curve_crypto.future_a_gamma_time,
        addition.curve_crypto.future_a_gamma_time,
        curve_crypto.pool_ids.len(),
        addition.curve_crypto.pool_ids.len(),
        Default::default(),
    );
    rebase_pool_ids(
        &mut curve_crypto.pool_ids,
        addition.curve_crypto.pool_ids,
        base_num_pools,
    )?;
    curve_crypto
        .addresses
        .extend(addition.curve_crypto.addresses);
    curve_crypto
        .token_count
        .extend(addition.curve_crypto.token_count);
    for range in addition.curve_crypto.coin_range {
        let start = cc_base_bal
            .checked_add(range.start)
            .ok_or(IndexerError::Overflow("curve_crypto coin_range start"))?;
        curve_crypto.coin_range.push(RangeU32 {
            start,
            len: range.len,
        });
    }
    curve_crypto.balances.extend(addition.curve_crypto.balances);
    curve_crypto
        .price_scale
        .extend(addition.curve_crypto.price_scale);
    curve_crypto
        .precisions
        .extend(addition.curve_crypto.precisions);
    curve_crypto.a.extend(addition.curve_crypto.a);
    curve_crypto.gamma.extend(addition.curve_crypto.gamma);
    curve_crypto.d.extend(addition.curve_crypto.d);
    curve_crypto.mid_fee.extend(addition.curve_crypto.mid_fee);
    curve_crypto.out_fee.extend(addition.curve_crypto.out_fee);
    curve_crypto
        .fee_gamma
        .extend(addition.curve_crypto.fee_gamma);
    curve_crypto
        .admin_fee
        .extend(addition.curve_crypto.admin_fee);

    let mut gyro = std::mem::take(&mut working.gyro);
    let gyro_base_bal = u32::try_from(gyro.balances.len())
        .map_err(|_| IndexerError::Overflow("gyro base balances"))?;
    rebase_pool_ids(&mut gyro.pool_ids, addition.gyro.pool_ids, base_num_pools)?;
    gyro.addresses.extend(addition.gyro.addresses);
    gyro.flavor.extend(addition.gyro.flavor);
    for range in addition.gyro.token_range {
        let start = gyro_base_bal
            .checked_add(range.start)
            .ok_or(IndexerError::Overflow("gyro token_range start"))?;
        gyro.token_range.push(RangeU32 {
            start,
            len: range.len,
        });
    }
    gyro.balances.extend(addition.gyro.balances);
    gyro.scaling_factors.extend(addition.gyro.scaling_factors);
    gyro.swap_fee_wad.extend(addition.gyro.swap_fee_wad);
    gyro.vault_version.extend(addition.gyro.vault_version);
    gyro.v2_pool_id.extend(addition.gyro.v2_pool_id);
    gyro.c.extend(addition.gyro.c);
    gyro.s.extend(addition.gyro.s);
    gyro.alpha.extend(addition.gyro.alpha);
    gyro.beta.extend(addition.gyro.beta);
    gyro.lambda.extend(addition.gyro.lambda);
    gyro.tau_alpha_x.extend(addition.gyro.tau_alpha_x);
    gyro.tau_alpha_y.extend(addition.gyro.tau_alpha_y);
    gyro.tau_beta_x.extend(addition.gyro.tau_beta_x);
    gyro.tau_beta_y.extend(addition.gyro.tau_beta_y);
    gyro.u.extend(addition.gyro.u);
    gyro.v.extend(addition.gyro.v);
    gyro.w.extend(addition.gyro.w);
    gyro.z.extend(addition.gyro.z);
    gyro.d_sq.extend(addition.gyro.d_sq);

    let mut discrete_bin = std::mem::take(&mut working.discrete_bin);
    merge_optional_column(
        &mut discrete_bin.protocol_fee_01_ppm,
        addition.discrete_bin.protocol_fee_01_ppm,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        Default::default(),
    );
    merge_optional_column(
        &mut discrete_bin.protocol_fee_10_ppm,
        addition.discrete_bin.protocol_fee_10_ppm,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        Default::default(),
    );
    merge_optional_column(
        &mut discrete_bin.protocol_share_bps,
        addition.discrete_bin.protocol_share_bps,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        Default::default(),
    );
    merge_optional_column(
        &mut discrete_bin.id_reference,
        addition.discrete_bin.id_reference,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        0,
    );
    merge_optional_column(
        &mut discrete_bin.volatility_reference,
        addition.discrete_bin.volatility_reference,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        0,
    );
    merge_optional_column(
        &mut discrete_bin.max_volatility_accumulator,
        addition.discrete_bin.max_volatility_accumulator,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        0,
    );
    merge_optional_column(
        &mut discrete_bin.pancake_infinity_key,
        addition.discrete_bin.pancake_infinity_key,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        None,
    );
    let bin_base = u32::try_from(discrete_bin.bins.bin_id.len())
        .map_err(|_| IndexerError::Overflow("discrete_bin base bins"))?;
    merge_optional_column(
        &mut discrete_bin.filter_period,
        addition.discrete_bin.filter_period,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        Default::default(),
    );
    merge_optional_column(
        &mut discrete_bin.decay_period,
        addition.discrete_bin.decay_period,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        Default::default(),
    );
    merge_optional_column(
        &mut discrete_bin.reduction_factor,
        addition.discrete_bin.reduction_factor,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        Default::default(),
    );
    merge_optional_column(
        &mut discrete_bin.time_of_last_update,
        addition.discrete_bin.time_of_last_update,
        discrete_bin.pool_ids.len(),
        addition.discrete_bin.pool_ids.len(),
        Default::default(),
    );
    rebase_pool_ids(
        &mut discrete_bin.pool_ids,
        addition.discrete_bin.pool_ids,
        base_num_pools,
    )?;
    discrete_bin
        .addresses
        .extend(addition.discrete_bin.addresses);
    discrete_bin
        .pool_key_id
        .extend(addition.discrete_bin.pool_key_id);
    discrete_bin.flavor.extend(addition.discrete_bin.flavor);
    discrete_bin
        .active_id
        .extend(addition.discrete_bin.active_id);
    discrete_bin.bin_step.extend(addition.discrete_bin.bin_step);
    discrete_bin
        .base_factor
        .extend(addition.discrete_bin.base_factor);
    discrete_bin
        .var_fee_ctl
        .extend(addition.discrete_bin.var_fee_ctl);
    discrete_bin
        .vol_accum
        .extend(addition.discrete_bin.vol_accum);
    discrete_bin
        .fee_a_in_ppm
        .extend(addition.discrete_bin.fee_a_in_ppm);
    discrete_bin
        .fee_b_in_ppm
        .extend(addition.discrete_bin.fee_b_in_ppm);
    for range in addition.discrete_bin.bin_page_range {
        let start = bin_base
            .checked_add(range.start)
            .ok_or(IndexerError::Overflow("discrete_bin page start"))?;
        discrete_bin.bin_page_range.push(RangeU32 {
            start,
            len: range.len,
        });
    }
    discrete_bin
        .bins
        .bin_id
        .extend(addition.discrete_bin.bins.bin_id);
    discrete_bin
        .bins
        .reserve_x
        .extend(addition.discrete_bin.bins.reserve_x);
    discrete_bin
        .bins
        .reserve_y
        .extend(addition.discrete_bin.bins.reserve_y);

    let mut proactive_pmm = std::mem::take(&mut working.proactive_pmm);
    merge_optional_column(
        &mut proactive_pmm.oracle_decimals,
        addition.proactive_pmm.oracle_decimals,
        proactive_pmm.pool_ids.len(),
        addition.proactive_pmm.pool_ids.len(),
        0,
    );
    merge_optional_column(
        &mut proactive_pmm.fee_rate_e5,
        addition.proactive_pmm.fee_rate_e5,
        proactive_pmm.pool_ids.len(),
        addition.proactive_pmm.pool_ids.len(),
        0,
    );
    merge_optional_column(
        &mut proactive_pmm.max_notional_swap,
        addition.proactive_pmm.max_notional_swap,
        proactive_pmm.pool_ids.len(),
        addition.proactive_pmm.pool_ids.len(),
        U256Bytes::default(),
    );
    merge_optional_column(
        &mut proactive_pmm.woofi_second_base,
        addition.proactive_pmm.woofi_second_base,
        proactive_pmm.pool_ids.len(),
        addition.proactive_pmm.pool_ids.len(),
        None,
    );
    rebase_pool_ids(
        &mut proactive_pmm.pool_ids,
        addition.proactive_pmm.pool_ids,
        base_num_pools,
    )?;
    proactive_pmm
        .addresses
        .extend(addition.proactive_pmm.addresses);
    proactive_pmm.flavor.extend(addition.proactive_pmm.flavor);
    proactive_pmm
        .reserve0
        .extend(addition.proactive_pmm.reserve0);
    proactive_pmm
        .reserve1
        .extend(addition.proactive_pmm.reserve1);
    proactive_pmm
        .guide_price_e18
        .extend(addition.proactive_pmm.guide_price_e18);
    proactive_pmm.k_e18.extend(addition.proactive_pmm.k_e18);
    proactive_pmm.b0.extend(addition.proactive_pmm.b0);
    proactive_pmm.q0.extend(addition.proactive_pmm.q0);
    proactive_pmm.r_state.extend(addition.proactive_pmm.r_state);
    proactive_pmm
        .lp_fee_e18
        .extend(addition.proactive_pmm.lp_fee_e18);
    proactive_pmm
        .mt_fee_e18
        .extend(addition.proactive_pmm.mt_fee_e18);
    proactive_pmm
        .spread_e18
        .extend(addition.proactive_pmm.spread_e18);
    proactive_pmm
        .coeff_e18
        .extend(addition.proactive_pmm.coeff_e18);
    proactive_pmm
        .max_gamma_e18
        .extend(addition.proactive_pmm.max_gamma_e18);

    let mut shifted_cp = std::mem::take(&mut working.shifted_cp);
    merge_optional_column(
        &mut shifted_cp.smardex_fictitious,
        addition.shifted_cp.smardex_fictitious,
        shifted_cp.pool_ids.len(),
        addition.shifted_cp.pool_ids.len(),
        None,
    );
    merge_optional_column(
        &mut shifted_cp.strategy_id,
        addition.shifted_cp.strategy_id,
        shifted_cp.pool_ids.len(),
        addition.shifted_cp.pool_ids.len(),
        0,
    );
    merge_optional_column(
        &mut shifted_cp.carbon_strategy_id,
        addition.shifted_cp.carbon_strategy_id,
        shifted_cp.pool_ids.len(),
        addition.shifted_cp.pool_ids.len(),
        U256Bytes::default(),
    );
    merge_optional_column(
        &mut shifted_cp.max_out_0,
        addition.shifted_cp.max_out_0,
        shifted_cp.pool_ids.len(),
        addition.shifted_cp.pool_ids.len(),
        U256Bytes::default(),
    );
    merge_optional_column(
        &mut shifted_cp.max_out_1,
        addition.shifted_cp.max_out_1,
        shifted_cp.pool_ids.len(),
        addition.shifted_cp.pool_ids.len(),
        U256Bytes::default(),
    );
    merge_optional_column(
        &mut shifted_cp.carbon_orders,
        addition.shifted_cp.carbon_orders,
        shifted_cp.pool_ids.len(),
        addition.shifted_cp.pool_ids.len(),
        None,
    );
    merge_optional_column(
        &mut shifted_cp.fluid_curves,
        addition.shifted_cp.fluid_curves,
        shifted_cp.pool_ids.len(),
        addition.shifted_cp.pool_ids.len(),
        None,
    );
    rebase_pool_ids(
        &mut shifted_cp.pool_ids,
        addition.shifted_cp.pool_ids,
        base_num_pools,
    )?;
    shifted_cp.addresses.extend(addition.shifted_cp.addresses);
    shifted_cp.flavor.extend(addition.shifted_cp.flavor);
    shifted_cp.real_r0.extend(addition.shifted_cp.real_r0);
    shifted_cp.real_r1.extend(addition.shifted_cp.real_r1);
    shifted_cp.virtual_r0.extend(addition.shifted_cp.virtual_r0);
    shifted_cp.virtual_r1.extend(addition.shifted_cp.virtual_r1);
    shifted_cp.fee_ppm_01.extend(addition.shifted_cp.fee_ppm_01);
    shifted_cp.fee_ppm_10.extend(addition.shifted_cp.fee_ppm_10);

    let mut merged_venue_meta = std::mem::take(&mut working.venue_meta);
    if !merged_venue_meta.is_empty() && !addition.venue_meta.is_empty() {
        merged_venue_meta.extend(addition.venue_meta);
    } else {
        merged_venue_meta.clear();
    }

    let mut merged = PoolSnapshot::new(header, merged_tokens, merged_csr, bitmaps);
    merged.set_venue_meta(merged_venue_meta)?;
    merged.uni_v2 = uni_v2;
    merged.aero_v2 = aero_v2;
    merged.uni_v3 = uni_v3;
    merged.aero_cl = aero_cl;
    merged.uni_v4 = uni_v4;
    merged.curve_ng = curve_ng;
    merged.balancer = balancer;
    merged.pendle = pendle;
    merged.erc4626 = erc4626;
    merged.curve_crypto = curve_crypto;
    merged.gyro = gyro;
    merged.discrete_bin = discrete_bin;
    merged.proactive_pmm = proactive_pmm;
    merged.shifted_cp = shifted_cp;
    merged.validate_invariants()?;
    *working = merged;
    Ok(())
}

#[cfg(test)]
mod seed_index_tests {
    use super::*;
    use crate::hydration::PoolFeeCapKey;
    use hpm_pool_state::{
        BinFlavor, GyroFlavor, HookPolicy, PancakeInfinityPoolKey, PmmFlavor, PoolSnapshotHeader,
        ShiftedFlavor, SolidlyCurveKind, UniV4PoolKey,
    };

    fn synthetic_addr(family: u8, idx: u32) -> Address {
        let mut bytes = [0u8; 20];
        bytes[0] = family;
        let idx_bytes = idx.to_be_bytes();
        bytes[16..20].copy_from_slice(&idx_bytes);
        Address::new(bytes)
    }

    fn empty_snapshot() -> PoolSnapshot {
        PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: Chain::EthereumMainnet.chain_id().0,
                block_number: 1_000,
                block_hash: B256::repeat_byte(0xaa).into(),
                parent_hash: B256::ZERO.into(),
                state_root: B256::ZERO.into(),
                timestamp: 1_700_000_000,
            },
            Vec::new(),
            PoolGraphCsr::build(0, &[], Vec::new()).expect("empty csr"),
            PoolBitmaps::default(),
        )
    }

    fn make_all_family_seeds(idx: u32) -> Vec<PoolSeed> {
        let mut out = make_core_family_seeds(idx);
        out.extend(make_extended_family_seeds(idx));
        out
    }

    fn make_core_family_seeds(idx: u32) -> Vec<PoolSeed> {
        let t0 = synthetic_addr(0xe0, idx);
        let t1 = synthetic_addr(0xe1, idx);
        let v4_key = UniV4PoolKey {
            currency0: AddressBytes::from(t0),
            currency1: AddressBytes::from(t1),
            fee: 3_000,
            tick_spacing: if idx.is_multiple_of(2) { 60 } else { -60 },
            hooks: AddressBytes::from(synthetic_addr(0xe2, idx)),
        };
        vec![
            PoolSeed::UniV2 {
                address: synthetic_addr(0x01, idx),
                token0: t0,
                token1: t1,
                fee_bps: 30,
                gas_overhead: 110_000,
                expected_codehash: None,
            },
            PoolSeed::AeroV2 {
                address: synthetic_addr(0x02, idx),
                token0: t0,
                token1: t1,
                curve_kind: SolidlyCurveKind::Volatile,
                fee_ppm: 3_000,
                expected_codehash: None,
            },
            PoolSeed::UniV3 {
                address: synthetic_addr(0x03, idx),
                token0: t0,
                token1: t1,
                fee_ppm: 500,
                tick_spacing: 10,
                tick_window_words: 0,
                expected_codehash: None,
            },
            PoolSeed::AeroCl {
                address: synthetic_addr(0x04, idx),
                token0: t0,
                token1: t1,
                fee_ppm: 500,
                tick_spacing: 10,
                tick_window_words: 0,
                expected_codehash: None,
            },
            PoolSeed::UniV4 {
                state_view: synthetic_addr(0x05, 0),
                pool_manager: synthetic_addr(0x05, 1),
                pool_key: v4_key,
                hook_policy: HookPolicy::Hookless,
                tick_window_words: 0,
                expected_codehash: None,
            },
            PoolSeed::CurveNg {
                address: synthetic_addr(0x06, idx),
                coins: vec![t0, t1],
                expected_codehash: None,
            },
            PoolSeed::Balancer {
                address: synthetic_addr(0x07, idx),
                vault_binding: BalancerVaultBinding::V3 {
                    vault: synthetic_addr(0x07, 999),
                },
                tokens: vec![t0, t1],
                expected_codehash: None,
            },
            PoolSeed::CowBPool {
                address: synthetic_addr(0x07, idx.saturating_add(10_000)),
                tokens: vec![t0, t1],
            },
            PoolSeed::Pendle {
                market: synthetic_addr(0x08, idx),
                sy: t0,
                pt: t1,
                router: synthetic_addr(0x08, 999),
                initial_anchor: 1_000_000_000_000_000_000,
                expected_codehash: None,
            },
            PoolSeed::Erc4626 {
                vault: synthetic_addr(0x09, idx),
                asset: t0,
                share: synthetic_addr(0x09, idx),
                entry_fee_bps: 0,
                exit_fee_bps: 0,
                pause_state: VaultPauseState::Active,
                expected_codehash: None,
            },
        ]
    }

    fn make_extended_family_seeds(idx: u32) -> Vec<PoolSeed> {
        let t0 = synthetic_addr(0xe0, idx);
        let t1 = synthetic_addr(0xe1, idx);
        let infinity_cl_key = PancakeInfinityPoolKey {
            currency0: AddressBytes::from(t0),
            currency1: AddressBytes::from(t1),
            hooks: AddressBytes::from(Address::ZERO),
            pool_manager: AddressBytes::from(synthetic_addr(0xd1, idx)),
            fee: 2_500,
            parameters: B256Bytes::from(B256::with_last_byte(u8::try_from(idx % 251).unwrap_or(1))),
        };
        let infinity_bin_key = PancakeInfinityPoolKey {
            currency0: AddressBytes::from(t0),
            currency1: AddressBytes::from(t1),
            hooks: AddressBytes::from(Address::ZERO),
            pool_manager: AddressBytes::from(synthetic_addr(0xd2, idx)),
            fee: 1_500,
            parameters: B256Bytes::from(B256::with_last_byte(u8::try_from(idx % 241).unwrap_or(2))),
        };
        vec![
            PoolSeed::ConvexBooster {
                booster: synthetic_addr(0x0a, idx),
                pid: idx,
                lp_token: t0,
                deposit_token: t1,
                underlying_curve_pool: synthetic_addr(0x06, idx),
            },
            PoolSeed::CurveCrypto {
                address: synthetic_addr(0x0b, idx),
                coins: vec![t0, t1],
                expected_codehash: None,
            },
            PoolSeed::GyroElliptic {
                address: synthetic_addr(0x0c, idx),
                vault_binding: BalancerVaultBinding::V3 {
                    vault: synthetic_addr(0x0c, 999),
                },
                flavor: GyroFlavor::Gyro2,
                tokens: vec![t0, t1],
                expected_codehash: None,
            },
            PoolSeed::DiscreteBin {
                address: synthetic_addr(0x0d, idx),
                token0: t0,
                token1: t1,
                flavor: BinFlavor::LiquidityBook,
                bin_step: 10,
                pool_key_id: B256::ZERO,
                bin_window: 0,
                expected_codehash: None,
            },
            PoolSeed::ProactivePmm {
                address: synthetic_addr(0x0e, idx),
                token0: t0,
                token1: t1,
                flavor: PmmFlavor::Dodo,
                oracle: Address::ZERO,
                expected_codehash: None,
            },
            PoolSeed::ShiftedCp {
                address: synthetic_addr(0x0f, idx),
                token0: t0,
                token1: t1,
                flavor: ShiftedFlavor::FluidDex,
                fee_ppm_01: 100,
                fee_ppm_10: 100,
                expected_codehash: None,
            },
            PoolSeed::WooFi {
                address: synthetic_addr(0x10, idx),
                base: t0,
                quote: t1,
                second_base: None,
                oracle: Address::ZERO,
            },
            PoolSeed::Ambient {
                dex: synthetic_addr(0x11, 0),
                query: synthetic_addr(0x11, 1),
                base: t0,
                quote: t1,
                pool_idx: u128::from(idx),
            },
            PoolSeed::Ekubo {
                core: synthetic_addr(0x12, 0),
                token0: t0,
                token1: t1,
                fee: u64::from(idx),
                tick_spacing: 60,
                extension: Address::ZERO,
            },
            PoolSeed::PancakeInfinityCl {
                key: infinity_cl_key,
            },
            PoolSeed::PancakeInfinityBin {
                key: infinity_bin_key,
                bin_window: 0,
            },
        ]
    }

    fn insert_seed_into_snapshot(snapshot: &mut PoolSnapshot, seed: &PoolSeed) {
        match seed {
            PoolSeed::UniV2 { address, .. } => {
                snapshot.uni_v2.addresses.push(AddressBytes::from(*address));
            }
            PoolSeed::AeroV2 { address, .. } => {
                snapshot
                    .aero_v2
                    .addresses
                    .push(AddressBytes::from(*address));
            }
            PoolSeed::UniV3 { address, .. } => {
                snapshot.uni_v3.addresses.push(AddressBytes::from(*address));
            }
            PoolSeed::AeroCl { address, .. } => {
                snapshot
                    .aero_cl
                    .addresses
                    .push(AddressBytes::from(*address));
            }
            PoolSeed::UniV4 { pool_key, .. } => {
                snapshot.uni_v4.pool_keys.push(*pool_key);
            }
            PoolSeed::CurveNg { address, .. } => {
                snapshot
                    .curve_ng
                    .addresses
                    .push(AddressBytes::from(*address));
            }
            PoolSeed::Balancer { address, .. } | PoolSeed::CowBPool { address, .. } => {
                snapshot
                    .balancer
                    .addresses
                    .push(AddressBytes::from(*address));
            }
            PoolSeed::Pendle { market, .. } => {
                snapshot.pendle.addresses.push(AddressBytes::from(*market));
            }
            PoolSeed::Erc4626 { vault, .. } => {
                snapshot
                    .erc4626
                    .vault_addresses
                    .push(AddressBytes::from(*vault));
                snapshot.erc4626.booster_pid.push(u32::MAX);
            }
            PoolSeed::ConvexBooster { booster, pid, .. } => {
                snapshot
                    .erc4626
                    .vault_addresses
                    .push(AddressBytes::from(*booster));
                snapshot.erc4626.booster_pid.push(*pid);
            }
            PoolSeed::CurveCrypto { address, .. } => {
                snapshot
                    .curve_crypto
                    .addresses
                    .push(AddressBytes::from(*address));
            }
            PoolSeed::GyroElliptic { address, .. } => {
                snapshot.gyro.addresses.push(AddressBytes::from(*address));
            }
            PoolSeed::DiscreteBin { address, .. } => {
                snapshot
                    .discrete_bin
                    .addresses
                    .push(AddressBytes::from(*address));
            }
            PoolSeed::ProactivePmm { address, .. } => {
                snapshot
                    .proactive_pmm
                    .addresses
                    .push(AddressBytes::from(*address));
            }
            PoolSeed::ShiftedCp { address, .. } => {
                snapshot
                    .shifted_cp
                    .addresses
                    .push(AddressBytes::from(*address));
            }
            PoolSeed::Ambient { .. }
            | PoolSeed::Ekubo { .. }
            | PoolSeed::PancakeInfinityCl { .. } => {
                if let Ok(PoolFeeCapKey::UniV4PoolId(id)) = seed.fee_cap_key() {
                    snapshot.uni_v3.pool_key_id.push(B256Bytes::from(id));
                }
            }
            PoolSeed::PancakeInfinityBin { .. } => {
                if let Ok(PoolFeeCapKey::UniV4PoolId(id)) = seed.fee_cap_key() {
                    snapshot.discrete_bin.pool_key_id.push(B256Bytes::from(id));
                }
            }
            PoolSeed::WooFi { .. } => {}
        }
    }

    #[test]
    fn snapshot_seed_index_differential_parity_across_all_families_linear_and_lazy_hash() {
        for rows_per_family in [6_u32, 48_u32] {
            let mut snapshot = empty_snapshot();
            for i in 0..rows_per_family {
                for seed in &make_all_family_seeds(i) {
                    insert_seed_into_snapshot(&mut snapshot, seed);
                }
            }

            let mut queries = Vec::new();
            // Present seeds (even & odd indices) + absent seeds + mismatched Convex pid.
            for i in [
                0_u32,
                rows_per_family - 1,
                rows_per_family,
                rows_per_family + 5,
            ] {
                queries.extend(make_all_family_seeds(i));
            }
            queries.push(PoolSeed::ConvexBooster {
                booster: synthetic_addr(0x0a, 0),
                pid: 999_999,
                lp_token: Address::ZERO,
                deposit_token: Address::ZERO,
                underlying_curve_pool: Address::ZERO,
            });

            let mut linear_idx = SnapshotSeedIndex::with_mode(SeedLookupMode::Linear);
            let mut hash_idx = SnapshotSeedIndex::with_mode(SeedLookupMode::LazyHash);
            let mut hinted_idx = SnapshotSeedIndex::with_query_hint(queries.len());

            for seed in &queries {
                let reference = is_seed_already_indexed(&snapshot, seed).expect("ref ok");
                let linear = linear_idx
                    .is_seed_indexed(&snapshot, seed)
                    .expect("linear ok");
                let hashed = hash_idx.is_seed_indexed(&snapshot, seed).expect("hash ok");
                let hinted = hinted_idx
                    .is_seed_indexed(&snapshot, seed)
                    .expect("hint ok");
                assert_eq!(
                    linear, reference,
                    "Linear mode parity mismatch for {seed:?}"
                );
                assert_eq!(
                    hashed, reference,
                    "LazyHash mode parity mismatch for {seed:?}"
                );
                assert_eq!(
                    hinted, reference,
                    "Hinted mode parity mismatch for {seed:?}"
                );
            }

            if rows_per_family >= 32 {
                assert!(hash_idx.uni_v4_ids.is_some());
                assert!(hash_idx.convex_booster.is_some());
            } else {
                assert!(hash_idx.uni_v4_ids.is_none());
                assert!(hash_idx.convex_booster.is_none());
            }
        }
    }

    fn reference_linear_is_creation_already_indexed(
        working: &PoolSnapshot,
        ev: &PersistedFactoryCreation,
    ) -> Result<bool, IndexerError> {
        if let Some(id) = ev.pool_id
            && ev.pool_address == ev.factory
        {
            match ev.pool_kind {
                PoolKindTag::UniV3 => return Ok(working.uni_v3.pool_key_id.contains(&id)),
                PoolKindTag::DiscreteBin => {
                    return Ok(working.discrete_bin.pool_key_id.contains(&id));
                }
                _ => {}
            }
        }
        let found = match ev.pool_kind {
            PoolKindTag::UniV2 => working.uni_v2.addresses.contains(&ev.pool_address),
            PoolKindTag::AeroV2 => working.aero_v2.addresses.contains(&ev.pool_address),
            PoolKindTag::UniV3 => working.uni_v3.addresses.contains(&ev.pool_address),
            PoolKindTag::AeroCl => working.aero_cl.addresses.contains(&ev.pool_address),
            PoolKindTag::UniV4 => {
                if let Some(target_id) = ev.pool_id {
                    let target = target_id.to_b256();
                    let mut matched = false;
                    for key in &working.uni_v4.pool_keys {
                        if compute_univ4_pool_id(key)? == target {
                            matched = true;
                            break;
                        }
                    }
                    matched
                } else {
                    false
                }
            }
            PoolKindTag::CurveNg => working.curve_ng.addresses.contains(&ev.pool_address),
            PoolKindTag::Balancer => working.balancer.addresses.contains(&ev.pool_address),
            PoolKindTag::Pendle => working.pendle.addresses.contains(&ev.pool_address),
            PoolKindTag::Erc4626 => working.erc4626.vault_addresses.contains(&ev.pool_address),
            PoolKindTag::CurveCrypto => working.curve_crypto.addresses.contains(&ev.pool_address),
            PoolKindTag::GyroElliptic => working.gyro.addresses.contains(&ev.pool_address),
            PoolKindTag::DiscreteBin => working.discrete_bin.addresses.contains(&ev.pool_address),
            PoolKindTag::ProactivePmm => working.proactive_pmm.addresses.contains(&ev.pool_address),
            PoolKindTag::ShiftedCp => working.shifted_cp.addresses.contains(&ev.pool_address),
        };
        Ok(found)
    }

    fn make_creation_record(
        block_number: u64,
        log_index: u64,
        factory: Address,
        pool_kind: PoolKindTag,
        pool_address: Address,
        pool_id: Option<B256>,
    ) -> PersistedFactoryCreation {
        PersistedFactoryCreation {
            block_number,
            block_hash: B256::repeat_byte(0xbb).into(),
            log_index,
            factory: AddressBytes::from(factory),
            pool_kind,
            pool_address: AddressBytes::from(pool_address),
            pool_id: pool_id.map(B256Bytes::from),
            tokens: Vec::new(),
            fee_param: None,
            tick_spacing: None,
            hooks: None,
        }
    }

    fn creation_from_seed(
        factory: Address,
        log_idx: u64,
        seed: &PoolSeed,
    ) -> Option<PersistedFactoryCreation> {
        let (kind, pool_addr, pool_id) = match seed {
            PoolSeed::UniV2 { address, .. } => (PoolKindTag::UniV2, *address, None),
            PoolSeed::AeroV2 { address, .. } => (PoolKindTag::AeroV2, *address, None),
            PoolSeed::UniV3 { address, .. } => (PoolKindTag::UniV3, *address, None),
            PoolSeed::AeroCl { address, .. } => (PoolKindTag::AeroCl, *address, None),
            PoolSeed::UniV4 { pool_key, .. } => (
                PoolKindTag::UniV4,
                factory,
                Some(compute_univ4_pool_id(pool_key).expect("univ4 id")),
            ),
            PoolSeed::CurveNg { address, .. } => (PoolKindTag::CurveNg, *address, None),
            PoolSeed::Balancer { address, .. } | PoolSeed::CowBPool { address, .. } => {
                (PoolKindTag::Balancer, *address, None)
            }
            PoolSeed::Pendle { market, .. } => (PoolKindTag::Pendle, *market, None),
            PoolSeed::Erc4626 { vault, .. } => (PoolKindTag::Erc4626, *vault, None),
            PoolSeed::CurveCrypto { address, .. } => (PoolKindTag::CurveCrypto, *address, None),
            PoolSeed::GyroElliptic { address, .. } => (PoolKindTag::GyroElliptic, *address, None),
            PoolSeed::DiscreteBin { address, .. } => (PoolKindTag::DiscreteBin, *address, None),
            PoolSeed::ProactivePmm { address, .. } => (PoolKindTag::ProactivePmm, *address, None),
            PoolSeed::ShiftedCp { address, .. } => (PoolKindTag::ShiftedCp, *address, None),
            PoolSeed::Ambient { .. }
            | PoolSeed::Ekubo { .. }
            | PoolSeed::PancakeInfinityCl { .. } => {
                let Ok(PoolFeeCapKey::UniV4PoolId(id)) = seed.fee_cap_key() else {
                    return None;
                };
                (PoolKindTag::UniV3, factory, Some(id))
            }
            PoolSeed::PancakeInfinityBin { .. } => {
                let Ok(PoolFeeCapKey::UniV4PoolId(id)) = seed.fee_cap_key() else {
                    return None;
                };
                (PoolKindTag::DiscreteBin, factory, Some(id))
            }
            PoolSeed::ConvexBooster { .. } | PoolSeed::WooFi { .. } => return None,
        };
        Some(make_creation_record(
            1_001, log_idx, factory, kind, pool_addr, pool_id,
        ))
    }

    fn make_all_family_creations(idx: u32) -> Vec<PersistedFactoryCreation> {
        let factory = synthetic_addr(0xf0, idx);
        make_all_family_seeds(idx)
            .iter()
            .enumerate()
            .filter_map(|(offset, seed)| {
                creation_from_seed(factory, u64::try_from(offset).expect("small offset"), seed)
            })
            .collect()
    }

    #[test]
    fn creation_already_indexed_matches_linear_reference_across_all_pool_kinds_and_modes() {
        for rows_per_family in [6_u32, 48_u32] {
            let mut snapshot = empty_snapshot();
            for i in 0..rows_per_family {
                for seed in &make_all_family_seeds(i) {
                    insert_seed_into_snapshot(&mut snapshot, seed);
                }
            }

            let mut queries = Vec::new();
            for i in [
                0_u32,
                rows_per_family - 1,
                rows_per_family,
                rows_per_family + 3,
            ] {
                queries.extend(make_all_family_creations(i));
            }
            // UniV4 creation missing pool_id must always return false in both modes.
            queries.push(make_creation_record(
                1_001,
                9_999,
                synthetic_addr(0xf4, 0),
                PoolKindTag::UniV4,
                synthetic_addr(0xf4, 0),
                None,
            ));

            let mut linear_idx = SnapshotSeedIndex::with_mode(SeedLookupMode::Linear);
            let mut hash_idx = SnapshotSeedIndex::with_mode(SeedLookupMode::LazyHash);
            let mut hinted_idx = SnapshotSeedIndex::with_query_hint(queries.len());
            let mut tiny_idx = SnapshotSeedIndex::with_query_hint(SEED_INDEX_MIN_QUERIES - 1);

            for ev in &queries {
                let expected = reference_linear_is_creation_already_indexed(&snapshot, ev)
                    .expect("reference ok");
                assert_eq!(
                    is_creation_already_indexed(&snapshot, ev, &mut linear_idx).expect("linear ok"),
                    expected,
                    "Linear parity mismatch for {ev:?}"
                );
                assert_eq!(
                    is_creation_already_indexed(&snapshot, ev, &mut hash_idx).expect("hash ok"),
                    expected,
                    "LazyHash parity mismatch for {ev:?}"
                );
                assert_eq!(
                    is_creation_already_indexed(&snapshot, ev, &mut hinted_idx).expect("hint ok"),
                    expected,
                    "Hinted parity mismatch for {ev:?}"
                );
                assert_eq!(
                    is_creation_already_indexed(&snapshot, ev, &mut tiny_idx).expect("tiny ok"),
                    expected,
                    "Tiny hint parity mismatch for {ev:?}"
                );
            }

            assert!(tiny_idx.uni_v4_ids.is_none());
            assert!(matches!(tiny_idx.uni_v2, LazyColumnSet::Unprobed));
            if rows_per_family >= 32 {
                assert!(hash_idx.uni_v4_ids.is_some());
                assert!(hinted_idx.uni_v4_ids.is_some());
                assert!(matches!(hinted_idx.uni_v2, LazyColumnSet::Indexed(_)));
            } else {
                assert!(hash_idx.uni_v4_ids.is_none());
                assert!(hinted_idx.uni_v4_ids.is_none());
                assert!(matches!(hinted_idx.uni_v2, LazyColumnSet::Unprobed));
            }
        }
    }

    #[test]
    fn pending_creation_indexes_on_second_in_range_probe() {
        let mut snapshot = empty_snapshot();
        snapshot.uni_v2.addresses = (0..40).map(|i| synthetic_addr(0x01, i).into()).collect();
        let present = synthetic_addr(0x01, 39);
        let missing = synthetic_addr(0x01, 40);
        let creation = |block, pool| {
            make_creation_record(
                block,
                0,
                synthetic_addr(0xf2, 1),
                PoolKindTag::UniV2,
                pool,
                None,
            )
        };
        let events = [
            creation(1_001, missing),
            creation(1_002, present),
            creation(1_003, missing),
        ];
        let events = events.iter().collect::<Vec<_>>();
        let pending = |index: &mut SnapshotSeedIndex, floor, tip| {
            has_pending_creation(&snapshot, index, &events, floor, tip).expect("valid creations")
        };
        let mut index = SnapshotSeedIndex::with_query_hint(SEED_INDEX_MIN_QUERIES);

        assert!(pending(&mut index, 1_000, 1_003));
        assert!(matches!(index.uni_v2, LazyColumnSet::Scanned));

        index.clear();
        assert!(!pending(&mut index, 1_001, 1_002));
        assert!(matches!(index.uni_v2, LazyColumnSet::Scanned));
        assert!(pending(&mut index, 1_001, 1_003));
        assert!(matches!(index.uni_v2, LazyColumnSet::Indexed(_)));
    }

    fn assert_safe_watermark_regime(client: &ErpcClient, pool_count: u32, v4_creations: u32) {
        let mut snapshot = empty_snapshot();
        for i in 0..pool_count {
            for seed in &make_all_family_seeds(i) {
                insert_seed_into_snapshot(&mut snapshot, seed);
            }
        }
        let (fac_v4_ok, fac_v4_missing) = (synthetic_addr(0xf4, 1), synthetic_addr(0xf4, 2));
        let (fac_v3_ok, fac_bin_ok) = (synthetic_addr(0xf3, 1), synthetic_addr(0xf5, 1));
        let fac_v3_missing = synthetic_addr(0xf3, 2);
        let fac_v2_unhyd_block = synthetic_addr(0xf2, 9);

        let mut creations = Vec::new();
        let mut log_idx = 0_u64;
        for i in 0..v4_creations {
            let target_i = i % pool_count;
            let key = UniV4PoolKey {
                currency0: AddressBytes::from(synthetic_addr(0xe0, target_i)),
                currency1: AddressBytes::from(synthetic_addr(0xe1, target_i)),
                fee: 3_000,
                tick_spacing: if target_i.is_multiple_of(2) { 60 } else { -60 },
                hooks: AddressBytes::from(synthetic_addr(0xe2, target_i)),
            };
            let pid = compute_univ4_pool_id(&key).expect("v4 id");
            creations.push(make_creation_record(
                1_002,
                log_idx,
                fac_v4_ok,
                PoolKindTag::UniV4,
                fac_v4_ok,
                Some(pid),
            ));
            log_idx += 1;
        }
        creations.push(make_creation_record(
            1_002,
            log_idx,
            fac_v4_missing,
            PoolKindTag::UniV4,
            fac_v4_missing,
            Some(B256::repeat_byte(0xdd)),
        ));
        for (offset, factory, row) in [
            (1, fac_v3_missing, pool_count),
            (2, fac_v3_ok, pool_count - 1),
        ] {
            creations.push(make_creation_record(
                1_002,
                log_idx + offset,
                factory,
                PoolKindTag::UniV3,
                synthetic_addr(0x03, row),
                None,
            ));
        }
        let bin_id = snapshot
            .discrete_bin
            .pool_key_id
            .first()
            .copied()
            .expect("bin id");
        creations.push(make_creation_record(
            1_002,
            log_idx + 3,
            fac_bin_ok,
            PoolKindTag::DiscreteBin,
            fac_bin_ok,
            Some(bin_id.to_b256()),
        ));

        let dir = tempfile::TempDir::new().expect("tempdir");
        let store = IndexerStore::open(dir.path()).expect("open store");
        store
            .record_factory_creations(Chain::EthereumMainnet, &creations)
            .expect("record creations");

        let watched = [
            (fac_v4_ok, PoolKindTag::UniV4),
            (fac_v4_missing, PoolKindTag::UniV4),
            // The first V3 probe blocks only this factory. The second can advance.
            (fac_v3_missing, PoolKindTag::UniV3),
            (fac_v3_ok, PoolKindTag::UniV3),
            (fac_bin_ok, PoolKindTag::DiscreteBin),
            (fac_v2_unhyd_block, PoolKindTag::UniV2),
        ]
        .into_iter()
        .map(|(address, pool_kind)| WatchedFactory { address, pool_kind })
        .collect::<Vec<_>>();
        let unhydrated_in_block = BTreeSet::from([fac_v2_unhyd_block]);
        let engine = DeltaSyncEngine::new(client, &store, DeltaSyncConfig::default());
        let updates = engine
            .compute_safe_factory_watermark_updates(
                Chain::EthereumMainnet,
                &snapshot,
                1_005,
                &unhydrated_in_block,
                &watched,
            )
            .expect("watermark updates");

        assert_eq!(
            updates,
            vec![(fac_v4_ok, 1_005), (fac_v3_ok, 1_005), (fac_bin_ok, 1_005)],
            "unexpected safe watermark updates for pool_count={pool_count}, v4_creations={v4_creations}"
        );
    }

    fn watermark_client() -> ErpcClient {
        use hpm_rpc::{ErpcConfig, ErpcEndpointPolicy, PathValidationMode};

        let url = url::Url::parse("http://127.0.0.1:4000/main/evm/1").expect("valid url");
        let cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::EthereumMainnet, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .expect("valid erpc config");
        ErpcClient::new(cfg).expect("erpc client")
    }

    #[test]
    fn compute_safe_factory_watermark_updates_parity_across_tiny_and_indexed_regimes() {
        let client = watermark_client();
        for (pool_count, v4_creations) in [(6_u32, 2_u32), (48_u32, 12_u32)] {
            assert_safe_watermark_regime(&client, pool_count, v4_creations);
        }
    }

    #[test]
    fn filtered_creations_still_count_for_univ4_key_validation() {
        let chain = Chain::EthereumMainnet;
        let client = watermark_client();
        let store = IndexerStore::open_in_memory().unwrap();
        let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
        let mut snapshot = empty_snapshot();
        let key = UniV4PoolKey {
            currency0: synthetic_addr(0xe0, 0).into(),
            currency1: synthetic_addr(0xe1, 0).into(),
            fee: 3_000,
            tick_spacing: 60,
            hooks: Address::ZERO.into(),
        };
        snapshot.uni_v4.pool_keys = vec![key; SEED_INDEX_MIN_COLUMN_LEN - 1];
        snapshot.uni_v4.pool_keys.push(UniV4PoolKey {
            fee: u32::MAX,
            ..key
        });
        let id = compute_univ4_pool_id(&key).unwrap();
        let factory = synthetic_addr(0xf4, 1);
        let watched = [WatchedFactory {
            address: factory,
            pool_kind: PoolKindTag::UniV4,
        }];
        let check = || {
            engine.compute_safe_factory_watermark_updates(
                chain,
                &snapshot,
                1_000,
                &BTreeSet::new(),
                &watched,
            )
        };
        let event = |log, address| {
            make_creation_record(999, log, address, PoolKindTag::UniV4, address, Some(id))
        };
        store
            .record_factory_creations(chain, &[event(0, factory)])
            .unwrap();
        // A linear probe stops on the first match. Crossing the original scan threshold
        // must still surface the bad final key, even with just one watched event.
        assert_eq!(check().unwrap(), [(factory, 1_000)]);
        let unrelated: Vec<_> = (1..u64::try_from(SEED_INDEX_MIN_QUERIES).unwrap())
            .map(|log| event(log, synthetic_addr(0xf4, 2)))
            .collect();
        store.record_factory_creations(chain, &unrelated).unwrap();
        assert!(matches!(
            check(),
            Err(IndexerError::Overflow("UniV4 fee exceeds uint24"))
        ));
    }

    #[test]
    fn snapshot_seed_index_clear_exposes_post_mutation_pools_across_all_families() {
        let mut snapshot = empty_snapshot();
        for i in 0..40_u32 {
            for seed in &make_all_family_seeds(i) {
                insert_seed_into_snapshot(&mut snapshot, seed);
            }
        }

        let new_seeds = make_all_family_seeds(777);
        let mut seed_index = SnapshotSeedIndex::with_mode(SeedLookupMode::LazyHash);

        // Probe twice to warm every column cache while `777` is absent.
        for seed in new_seeds.iter().chain(&new_seeds) {
            assert!(
                !seed_index.is_seed_indexed(&snapshot, seed).expect("before"),
                "new seed must initially be absent"
            );
        }
        assert!(matches!(seed_index.uni_v2, LazyColumnSet::Indexed(_)));
        assert!(seed_index.uni_v4_ids.is_some());
        assert!(seed_index.convex_booster.is_some());

        // Mutate snapshot with new seeds and invalidate index via `clear()`.
        for seed in &new_seeds {
            insert_seed_into_snapshot(&mut snapshot, seed);
        }
        seed_index.clear();
        assert!(matches!(seed_index.uni_v2, LazyColumnSet::Unprobed));
        assert!(seed_index.uni_v4_ids.is_none());
        assert!(seed_index.convex_booster.is_none());

        for seed in &new_seeds {
            let expected = !matches!(seed, PoolSeed::WooFi { .. });
            assert_eq!(
                seed_index.is_seed_indexed(&snapshot, seed).expect("after"),
                expected,
                "after clear(), seed_index must reflect snapshot mutations for {seed:?}"
            );
        }
    }
}

#[cfg(test)]
mod pool_address_lookup_tests {
    use super::*;
    use hpm_pool_state::{CustodyKind, PoolSnapshotHeader, TokenFlags, UniV4PoolKey};

    fn lookup_addr(tag: u8, idx: u32) -> Address {
        let mut bytes = [0u8; 20];
        bytes[0] = tag;
        let idx_bytes = idx.to_be_bytes();
        bytes[16] = idx_bytes[0];
        bytes[17] = idx_bytes[1];
        bytes[18] = idx_bytes[2];
        bytes[19] = idx_bytes[3];
        Address::new(bytes)
    }

    fn build_synthetic_lookup_fixture(
        log_pools: u32,
        sy_tokens: u32,
        bal_vaults: u32,
        overlap_count: u32,
    ) -> (
        PoolSnapshot,
        HashMap<Address, PoolRefreshMeta>,
        Vec<WatchedFactory>,
    ) {
        let mut tokens =
            Vec::with_capacity(usize::try_from(sy_tokens.saturating_add(1)).unwrap_or(1));
        tokens.push(TokenMeta {
            address: AddressBytes::from(lookup_addr(0xA0, 0)),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        });
        for i in 0..sy_tokens {
            tokens.push(TokenMeta {
                address: AddressBytes::from(lookup_addr(0xB1, i)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 0,
            });
        }

        let pendle_count = sy_tokens.saturating_mul(2);
        let pendle_cap = usize::try_from(pendle_count).unwrap_or(0);
        let mut pool_token_lists: Vec<Vec<TokenId>> = Vec::with_capacity(pendle_cap);
        let mut pendle_pool_ids = Vec::with_capacity(pendle_cap);
        let mut pendle_addresses = Vec::with_capacity(pendle_cap);
        for i in 0..pendle_count {
            pendle_pool_ids.push(PoolId(i));
            pendle_addresses.push(AddressBytes::from(lookup_addr(0xB0, i)));
            pool_token_lists.push(vec![
                TokenId(0),
                TokenId(1u32.saturating_add(i % sy_tokens.max(1))),
            ]);
        }

        let csr_slices: Vec<&[TokenId]> = pool_token_lists.iter().map(Vec::as_slice).collect();
        let locators: Vec<PoolLocator> = (0..pendle_count)
            .map(|row_index| PoolLocator {
                protocol_tag: PoolKindTag::Pendle,
                flags: PoolFlags::new(0),
                row_index,
            })
            .collect();
        let csr = PoolGraphCsr::build(
            u32::try_from(tokens.len()).expect("token count"),
            &csr_slices,
            locators,
        )
        .expect("csr");

        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: Chain::EthereumMainnet.chain_id().0,
                block_number: 21_000_000,
                block_hash: B256::repeat_byte(0x11).into(),
                parent_hash: B256::repeat_byte(0x10).into(),
                state_root: B256::ZERO.into(),
                timestamp: 1_750_000_000,
            },
            tokens,
            csr,
            PoolBitmaps::default(),
        );
        populate_synthetic_lookup_pools(
            &mut snap,
            log_pools,
            sy_tokens,
            bal_vaults,
            overlap_count,
            pendle_pool_ids,
            pendle_addresses,
        )
    }

    fn populate_synthetic_lookup_pools(
        snap: &mut PoolSnapshot,
        log_pools: u32,
        sy_tokens: u32,
        bal_vaults: u32,
        overlap_count: u32,
        pendle_pool_ids: Vec<PoolId>,
        pendle_addresses: Vec<AddressBytes>,
    ) -> (
        PoolSnapshot,
        HashMap<Address, PoolRefreshMeta>,
        Vec<WatchedFactory>,
    ) {
        let per_quarter = log_pools / 4;
        for i in 0..per_quarter {
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(lookup_addr(0x01, i)));
            snap.aero_v2
                .addresses
                .push(AddressBytes::from(lookup_addr(0x02, i)));
            snap.uni_v3
                .addresses
                .push(AddressBytes::from(lookup_addr(0x03, i)));
            snap.aero_cl
                .addresses
                .push(AddressBytes::from(lookup_addr(0x04, i)));
        }
        for i in (per_quarter.saturating_mul(4))..log_pools {
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(lookup_addr(0x01, i)));
        }
        for i in 0..overlap_count {
            if sy_tokens > 0 {
                snap.uni_v2
                    .addresses
                    .push(AddressBytes::from(lookup_addr(0xB1, i % sy_tokens)));
            }
            if bal_vaults > 0 {
                snap.uni_v2
                    .addresses
                    .push(AddressBytes::from(lookup_addr(0xC1, i % bal_vaults)));
            }
        }
        for i in 0..64u32 {
            snap.uni_v4.pool_keys.push(UniV4PoolKey {
                currency0: AddressBytes::from(lookup_addr(0xD0, i)),
                currency1: AddressBytes::from(lookup_addr(0xD1, i)),
                fee: 3_000,
                tick_spacing: 60,
                hooks: AddressBytes::from(Address::ZERO),
            });
            snap.uni_v4
                .clmm
                .addresses
                .push(AddressBytes::from(lookup_addr(0xD2, i % 4)));
        }

        let mut refresh_meta = HashMap::new();
        for i in 0..bal_vaults.saturating_mul(2) {
            let pool_addr = lookup_addr(0xC0, i);
            let vault_addr = lookup_addr(0xC1, i % bal_vaults.max(1));
            snap.balancer.addresses.push(AddressBytes::from(pool_addr));
            refresh_meta.insert(
                pool_addr,
                PoolRefreshMeta::BalancerVault(BalancerVaultBinding::V3 { vault: vault_addr }),
            );
        }
        snap.pendle.pool_ids = pendle_pool_ids;
        snap.pendle.addresses = pendle_addresses;

        let mut factories = vec![
            WatchedFactory {
                address: lookup_addr(0xF0, 0),
                pool_kind: PoolKindTag::UniV2,
            },
            WatchedFactory {
                address: lookup_addr(0xF0, 1),
                pool_kind: PoolKindTag::UniV3,
            },
        ];
        if bal_vaults > 0 {
            factories.push(WatchedFactory {
                address: lookup_addr(0xC1, 0),
                pool_kind: PoolKindTag::UniV2,
            });
        }
        (
            std::mem::replace(snap, empty_lookup_snapshot()),
            refresh_meta,
            factories,
        )
    }

    fn digest_lookup(lookup: &PoolAddressLookup) -> blake3::Hash {
        let mut h = blake3::Hasher::new();
        for group in [
            lookup.log_only_watched_addresses(),
            lookup.watched_addresses(),
            lookup.non_log_emitter_addresses(),
        ] {
            let len = u64::try_from(group.len()).unwrap_or(0);
            h.update(&len.to_le_bytes());
            for addr in group {
                h.update(addr.as_slice());
            }
        }
        h.finalize()
    }

    fn naive_log_only_watched_addresses(lookup: &PoolAddressLookup) -> Vec<Address> {
        let mut set: Vec<Address> = Vec::new();
        set.extend(lookup.uni_v2.keys().copied());
        set.extend(lookup.aero_v2.keys().copied());
        set.extend(lookup.uni_v3.keys().copied());
        set.extend(lookup.aero_cl.keys().copied());
        set.extend(lookup.uni_v4_managers.iter().copied());
        set.extend(lookup.watched_factories.keys().copied());
        set.retain(|addr| !lookup.is_non_log_emitter(*addr));
        set.sort_unstable();
        set.dedup();
        set
    }

    fn empty_lookup_snapshot() -> PoolSnapshot {
        PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: Chain::EthereumMainnet.chain_id().0,
                block_number: 21_000_000,
                block_hash: B256::repeat_byte(0x11).into(),
                parent_hash: B256::repeat_byte(0x10).into(),
                state_root: B256::ZERO.into(),
                timestamp: 1_750_000_000,
            },
            Vec::new(),
            PoolGraphCsr::build(0, &[], Vec::new()).expect("empty csr"),
            PoolBitmaps::default(),
        )
    }

    #[test]
    fn subtract_sorted_in_place_handles_empty_singleton_duplicate_overlap_and_disjoint_cases() {
        let a1 = lookup_addr(0x01, 1);
        let a2 = lookup_addr(0x01, 2);
        let a3 = lookup_addr(0x01, 3);
        let a4 = lookup_addr(0x01, 4);
        let a5 = lookup_addr(0x01, 5);

        // Empty sorted / empty excluded
        let mut empty: Vec<Address> = Vec::new();
        subtract_sorted_in_place(&mut empty, &[a1, a2]);
        assert_eq!(empty, Vec::<Address>::new());

        let mut keep_all = vec![a1, a2, a3];
        subtract_sorted_in_place(&mut keep_all, &[]);
        assert_eq!(keep_all, vec![a1, a2, a3]);

        // Singleton match vs singleton miss
        let mut single_hit = vec![a2];
        subtract_sorted_in_place(&mut single_hit, &[a1, a2, a3]);
        assert_eq!(single_hit, Vec::<Address>::new());

        let mut single_miss = vec![a2];
        subtract_sorted_in_place(&mut single_miss, &[a1, a3]);
        assert_eq!(single_miss, vec![a2]);

        // Duplicate entries in sorted input are all removed cleanly
        let mut dupes = vec![a1, a2, a2, a3, a4, a4, a5];
        subtract_sorted_in_place(&mut dupes, &[a2, a4]);
        assert_eq!(dupes, vec![a1, a3, a5]);

        // Complete overlap
        let mut all_removed = vec![a1, a2, a3];
        subtract_sorted_in_place(&mut all_removed, &[a1, a2, a3]);
        assert_eq!(all_removed, Vec::<Address>::new());

        // Strictly disjoint (excluded below, interleaved, and above)
        let mut disjoint_hi = vec![a4, a5];
        subtract_sorted_in_place(&mut disjoint_hi, &[a1, a2, a3]);
        assert_eq!(disjoint_hi, vec![a4, a5]);

        let mut disjoint_lo = vec![a1, a2];
        subtract_sorted_in_place(&mut disjoint_lo, &[a3, a4, a5]);
        assert_eq!(disjoint_lo, vec![a1, a2]);

        let mut interleaved = vec![a1, a3, a5];
        subtract_sorted_in_place(&mut interleaved, &[a2, a4]);
        assert_eq!(interleaved, vec![a1, a3, a5]);
    }

    #[test]
    fn pool_address_lookup_handles_empty_singleton_disjoint_and_overlapping_snapshots() {
        // Empty snapshot
        let empty_snap = empty_lookup_snapshot();
        let empty_lookup = PoolAddressLookup::from_snapshot(&empty_snap, &HashMap::new(), &[])
            .expect("empty lookup");
        assert!(!empty_lookup.has_any_non_log_emitters());
        assert_eq!(empty_lookup.watched_addresses(), Vec::<Address>::new());
        assert_eq!(
            empty_lookup.non_log_emitter_addresses(),
            Vec::<Address>::new()
        );
        assert_eq!(
            empty_lookup.log_only_watched_addresses(),
            Vec::<Address>::new()
        );

        // Singleton log-only pool (no non-log emitters -> fast path skips non_log build)
        let mut single_log = empty_lookup_snapshot();
        let p0 = lookup_addr(0x11, 1);
        single_log.uni_v2.addresses.push(AddressBytes::from(p0));
        let single_lookup = PoolAddressLookup::from_snapshot(&single_log, &HashMap::new(), &[])
            .expect("single lookup");
        assert!(!single_lookup.has_any_non_log_emitters());
        assert!(!single_lookup.is_non_log_emitter(p0));
        assert_eq!(single_lookup.watched_addresses(), vec![p0]);
        assert_eq!(
            single_lookup.non_log_emitter_addresses(),
            Vec::<Address>::new()
        );
        assert_eq!(single_lookup.log_only_watched_addresses(), vec![p0]);

        // Singleton overlap: address appears in both log-watched (uni_v2 + factory) and non-log (erc4626)
        let mut overlap_snap = empty_lookup_snapshot();
        overlap_snap.uni_v2.addresses.push(AddressBytes::from(p0));
        overlap_snap
            .erc4626
            .vault_addresses
            .push(AddressBytes::from(p0));
        let overlap_factories = vec![WatchedFactory {
            address: p0,
            pool_kind: PoolKindTag::UniV2,
        }];
        let overlap_lookup =
            PoolAddressLookup::from_snapshot(&overlap_snap, &HashMap::new(), &overlap_factories)
                .expect("overlap lookup");
        assert!(overlap_lookup.has_any_non_log_emitters());
        assert!(overlap_lookup.is_non_log_emitter(p0));
        assert_eq!(overlap_lookup.watched_addresses(), vec![p0]);
        assert_eq!(overlap_lookup.non_log_emitter_addresses(), vec![p0]);
        assert_eq!(
            overlap_lookup.log_only_watched_addresses(),
            Vec::<Address>::new()
        );

        // Disjoint log-only vs non-log snapshot
        let (disjoint_snap, disjoint_meta, disjoint_factories) =
            build_synthetic_lookup_fixture(32, 8, 4, 0);
        let disjoint_lookup =
            PoolAddressLookup::from_snapshot(&disjoint_snap, &disjoint_meta, &disjoint_factories)
                .expect("disjoint lookup");
        assert_eq!(
            disjoint_lookup.log_only_watched_addresses(),
            naive_log_only_watched_addresses(&disjoint_lookup)
        );
    }

    #[test]
    fn pool_address_lookup_is_deterministic_and_matches_naive_filter_at_scale() {
        for (log_pools, sy_tokens, bal_vaults, overlap) in
            [(256u32, 32u32, 8u32, 8u32), (4_000u32, 64u32, 16u32, 16u32)]
        {
            let (snap, refresh_meta, factories) =
                build_synthetic_lookup_fixture(log_pools, sy_tokens, bal_vaults, overlap);

            let first =
                PoolAddressLookup::from_snapshot(&snap, &refresh_meta, &factories).expect("first");
            let expected_log_only = naive_log_only_watched_addresses(&first);
            let actual_log_only = first.log_only_watched_addresses();
            let watched = first.watched_addresses();
            let non_log = first.non_log_emitter_addresses();

            assert_eq!(actual_log_only, expected_log_only);
            assert!(watched.windows(2).all(|w| w.first() < w.get(1)));
            assert!(non_log.windows(2).all(|w| w.first() < w.get(1)));
            assert!(actual_log_only.windows(2).all(|w| w.first() < w.get(1)));
            assert!(
                actual_log_only
                    .iter()
                    .all(|addr| !first.is_non_log_emitter(*addr))
            );
            assert!(non_log.iter().all(|addr| first.is_non_log_emitter(*addr)));
            assert_eq!(first.uni_v4_managers.len(), 4);
            assert_eq!(
                first.balancer_vaults.len(),
                usize::try_from(bal_vaults).expect("bal_vaults")
            );
            assert_eq!(
                first.pendle_sy_tokens.len(),
                usize::try_from(sy_tokens).expect("sy_tokens")
            );

            // Repeated reconstructions must yield bit-identical digests despite HashSet randomization.
            let baseline_digest = digest_lookup(&first);
            for _ in 0..8 {
                let rebuilt = PoolAddressLookup::from_snapshot(&snap, &refresh_meta, &factories)
                    .expect("rebuilt");
                assert_eq!(digest_lookup(&rebuilt), baseline_digest);
                assert_eq!(rebuilt.log_only_watched_addresses(), actual_log_only);
                assert_eq!(rebuilt.watched_addresses(), watched);
                assert_eq!(rebuilt.non_log_emitter_addresses(), non_log);
            }
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "unit tests constructing deterministic mock-RPC delta-sync fixtures"
)]
mod pipeline_batch_tests {
    mod catchup;

    use super::*;
    use crate::abi_ext::{solidly_v2_ext, univ2_ext};
    use alloy_primitives::aliases::{I24, U24, U112, U160};
    use alloy_primitives::{Bytes as AlloyBytes, address, keccak256};
    use alloy_sol_types::{SolEvent, SolValue};
    use hpm_domain::{ProtocolId, ProtocolVersion, SwapWireAbi};
    use hpm_pool_state::{
        AeroV2SoA, ClmmSoA, CustodyKind, Erc4626EdgeSoA, HookPolicy, PoolBitmaps, PoolFlags,
        PoolGraphCsr, PoolLocator, PoolSnapshotHeader, PoolVenueMeta, RangeU32, ShiftedCpSoA,
        ShiftedFlavor, SolidlyCurveKind, TickWordCoverage, TokenFlags, TokenMeta, UniV2SoA,
        UniV4PoolKey, UniV4SoA, VaultPauseState, WrapperMode,
    };
    use hpm_protocols::abi::smardex as smardex_abi;
    use hpm_rpc::multicall::{Result3, aggregate3Call};
    use hpm_rpc::{ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
    use parking_lot::RwLock;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    mod storage_steps;

    fn store_holding(dir: &std::path::Path, base: &PoolSnapshot) -> IndexerStore {
        let store = IndexerStore::open(dir).unwrap();
        store.publish_snapshot(Chain::Base, base.clone()).unwrap();
        store
    }

    const T0: Address = address!("1111111111111111111111111111111111111111");
    const T1: Address = address!("2222222222222222222222222222222222222222");
    const T_SHARE: Address = address!("3333333333333333333333333333333333333333");
    const FACTORY_V2: Address = address!("02a84c1b3BBD7401a5f7fa98a384EBC70bB5749E");
    const FACTORY_AERO: Address = address!("420DD381b31aEf6683db6B902084cB0FFECe40Da");
    const FACTORY_CL: Address = address!("33128a8fC17869897dcE68Ed026d694621f6FDfD");
    const FACTORY_SMARDEX: Address = address!("B000000000000000000000000000000000000001");
    const P_V2: Address = address!("9100000000000000000000000000000000000001");
    const P_AERO_V2: Address = address!("9200000000000000000000000000000000000002");
    const P_AERO_CL: Address = address!("9400000000000000000000000000000000000004");
    const P_SMARDEX: Address = address!("9500000000000000000000000000000000000005");
    const P_VAULT: Address = address!("9600000000000000000000000000000000000006");
    const V4_MGR: Address = address!("498581fF718922c3f8e6A244956aF099B2652b2b");
    const V4_VIEW: Address = address!("A3c0c9b65baD0b08107Aa264b0f3dB444b867A71");

    #[derive(Clone)]
    struct TestBlock {
        number: u64,
        hash: B256,
        parent_hash: B256,
        timestamp: u64,
    }

    #[derive(Clone)]
    struct TestLog {
        block_number: u64,
        block_hash: B256,
        tx_index: u64,
        log_index: u64,
        address: Address,
        topics: Vec<B256>,
        data: Vec<u8>,
    }

    #[derive(Default)]
    struct TestRpc {
        blocks_by_num: BTreeMap<u64, TestBlock>,
        blocks_by_hash: BTreeMap<B256, TestBlock>,
        code: BTreeMap<Address, Vec<u8>>,
        calls: BTreeMap<(B256, Address, Vec<u8>), Vec<u8>>,
        logs: Vec<TestLog>,
        gateway: catchup::Gateway,
    }

    impl TestRpc {
        fn put_block(&mut self, b: TestBlock) {
            self.blocks_by_num.insert(b.number, b.clone());
            self.blocks_by_hash.insert(b.hash, b);
        }

        fn put_blocks(&mut self, blocks: &[TestBlock]) {
            for block in blocks {
                self.put_block(block.clone());
            }
        }

        fn set_code(&mut self, addr: Address) {
            self.code
                .insert(addr, vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00]);
        }

        fn answer(&mut self, bh: B256, target: Address, calldata: Vec<u8>, ret: Vec<u8>) {
            self.calls.insert((bh, target, calldata), ret);
        }

        fn block_json(b: &TestBlock) -> Value {
            json!({
                "number": format!("{:#x}", b.number),
                "hash": format!("{:#x}", b.hash),
                "parentHash": format!("{:#x}", b.parent_hash),
                "stateRoot": format!("{:#x}", B256::repeat_byte(0x22)),
                "timestamp": format!("{:#x}", b.timestamp),
                "baseFeePerGas": "0x3b9aca00",
                "nonce": "0x0000000000000000",
                "sha3Uncles": format!("{:#x}", B256::ZERO),
                "logsBloom": format!("0x{}", "00".repeat(256)),
                "transactionsRoot": format!("{:#x}", B256::ZERO),
                "receiptsRoot": format!("{:#x}", B256::ZERO),
                "miner": format!("{:#x}", Address::ZERO),
                "mixHash": format!("{:#x}", B256::ZERO),
                "difficulty": "0x0",
                "extraData": "0x",
                "gasLimit": "0x1c9c380",
                "gasUsed": "0x0",
                "transactions": []
            })
        }

        fn resolve_block_hash(&self, param: Option<&Value>) -> Option<B256> {
            let p = param?;
            if let Some(h) = p.get("blockHash").and_then(Value::as_str) {
                return h.parse().ok();
            }
            if let Some(s) = p.as_str() {
                if s == "latest" {
                    return self.blocks_by_num.values().next_back().map(|b| b.hash);
                }
                if let Ok(n) = u64::from_str_radix(s.trim_start_matches("0x"), 16) {
                    return self.blocks_by_num.get(&n).map(|b| b.hash);
                }
            }
            None
        }

        fn respond(&self, method: &str, params: &[Value]) -> Option<Value> {
            match method {
                "eth_getBlockByNumber" => {
                    let tag = params.first()?.as_str()?;
                    let blk = if tag == "latest" {
                        self.blocks_by_num.values().next_back()?
                    } else {
                        let n = u64::from_str_radix(tag.trim_start_matches("0x"), 16).ok()?;
                        self.blocks_by_num.get(&n)?
                    };
                    Some(Self::block_json(blk))
                }
                "eth_getBlockByHash" => {
                    let h: B256 = params.first()?.as_str()?.parse().ok()?;
                    Some(Self::block_json(self.blocks_by_hash.get(&h)?))
                }
                "eth_getCode" => {
                    let addr: Address = params.first()?.as_str()?.parse().ok()?;
                    let bytes = self.code.get(&addr).cloned().unwrap_or_default();
                    Some(json!(AlloyBytes::from(bytes)))
                }
                "eth_call" => {
                    let input_str = params
                        .first()?
                        .get("input")
                        .or_else(|| params.first()?.get("data"))?
                        .as_str()?;
                    let input: AlloyBytes = input_str.parse().ok()?;
                    let bh = self.resolve_block_hash(params.get(1))?;
                    let calls = aggregate3Call::abi_decode(&input).ok()?.calls;
                    let results: Vec<Result3> = calls
                        .into_iter()
                        .map(|c| {
                            let key = (bh, c.target, c.callData.to_vec());
                            self.calls.get(&key).map_or(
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
                    let mut out = Vec::new();
                    for l in &self.logs {
                        if l.block_number < from_b || l.block_number > to_b {
                            continue;
                        }
                        if self
                            .blocks_by_num
                            .get(&l.block_number)
                            .is_none_or(|c| c.hash != l.block_hash)
                        {
                            continue;
                        }
                        if !addrs.is_empty() && !addrs.contains(&l.address) {
                            continue;
                        }
                        if !topic0s.is_empty()
                            && l.topics.first().is_none_or(|t0| !topic0s.contains(t0))
                        {
                            continue;
                        }
                        out.push(json!({
                            "address": format!("{:#x}", l.address),
                            "topics": l.topics.iter().map(|t| format!("{t:#x}")).collect::<Vec<_>>(),
                            "data": format!("{}", AlloyBytes::from(l.data.clone())),
                            "blockNumber": format!("{:#x}", l.block_number),
                            "blockHash": format!("{:#x}", l.block_hash),
                            "transactionHash": format!("{:#x}", B256::repeat_byte(0xAA)),
                            "transactionIndex": format!("{:#x}", l.tx_index),
                            "logIndex": format!("{:#x}", l.log_index),
                            "removed": false
                        }));
                    }
                    Some(Value::Array(out))
                }
                _ => None,
            }
        }
    }

    async fn serve_test_rpc(rpc: Arc<RwLock<TestRpc>>) -> ErpcClient {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let rpc = Arc::clone(&rpc);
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
                        req.extend_from_slice(&buf[..read]);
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
                                break body[..len].to_owned();
                            }
                        }
                    };
                    let val: Value = serde_json::from_str(&body).unwrap();
                    let (delay, drop_reply, too_large) = rpc.write().gateway.accept(&val);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    if drop_reply {
                        return;
                    }
                    let overflow = rpc.read().gateway.overflow;
                    if let Some(overflow) = overflow {
                        overflow.send(&mut stream).await;
                        return;
                    }
                    let (status, reply) = if too_large {
                        ("413 Payload Too Large", String::from("payload too large"))
                    } else {
                        ("200 OK", rpc.read().reply(&val).to_string())
                    };
                    let resp = if let Some(tail) = rpc.read().gateway.streamed_tail
                        && reply.len() > 8 * 1024 * 1024
                        && let Some(prefix) = reply.strip_suffix(']')
                    {
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{prefix}{tail}"
                        )
                    } else {
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                            reply.len()
                        )
                    };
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

    fn build_five_family_snapshot(base_block: &TestBlock) -> (PoolSnapshot, UniV4PoolKey) {
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(T0),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(T1),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(T_SHARE),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::VaultShare,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let scale18 = U256Bytes::from(U256::from(1_000_000_000_000_000_000u128));

        let mut uni_v2 = UniV2SoA::default();
        uni_v2.pool_ids.push(PoolId(0));
        uni_v2.addresses.push(AddressBytes::from(P_V2));
        uni_v2.reserve0.push(10_000_000);
        uni_v2.reserve1.push(10_000_000);
        uni_v2.fee_bps.push(30);
        uni_v2.gas_overhead.push(95_000);

        let mut aero_v2 = AeroV2SoA::default();
        aero_v2.pool_ids.push(PoolId(1));
        aero_v2.addresses.push(AddressBytes::from(P_AERO_V2));
        aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
        aero_v2
            .reserve0
            .push(U256Bytes::from(U256::from(5_000_000u64)));
        aero_v2
            .reserve1
            .push(U256Bytes::from(U256::from(5_000_000u64)));
        aero_v2.dec0_scale.push(scale18);
        aero_v2.dec1_scale.push(scale18);
        aero_v2.fee_ppm.push(3_000);
        aero_v2.fee_cap_ppm.push(50_000);

        let mut aero_cl = ClmmSoA::default();
        aero_cl.pool_ids.push(PoolId(2));
        aero_cl.addresses.push(AddressBytes::from(P_AERO_CL));
        aero_cl
            .sqrt_price_x96
            .push(U256Bytes::from(U256::from(1u128 << 96)));
        aero_cl.liquidity.push(2_000_000);
        aero_cl.tick.push(0);
        aero_cl.tick_spacing.push(60);
        aero_cl.fee_ppm.push(500);
        aero_cl.fee_cap_ppm.push(50_000);
        aero_cl.tick_page_range.push(RangeU32 { start: 0, len: 0 });
        aero_cl.hydrated_word_bounds.push(TickWordCoverage::None);

        let v4_key = UniV4PoolKey {
            currency0: AddressBytes::from(T0),
            currency1: AddressBytes::from(T1),
            fee: crate::hydration::UNIV4_DYNAMIC_FEE_FLAG,
            tick_spacing: 60,
            hooks: AddressBytes::from(Address::ZERO),
        };
        let mut uni_v4 = UniV4SoA::default();
        uni_v4.clmm.pool_ids.push(PoolId(3));
        uni_v4.clmm.addresses.push(AddressBytes::from(V4_MGR));
        uni_v4
            .clmm
            .sqrt_price_x96
            .push(U256Bytes::from(U256::from(1u128 << 96)));
        uni_v4.clmm.liquidity.push(3_000_000);
        uni_v4.clmm.tick.push(0);
        uni_v4.clmm.tick_spacing.push(60);
        uni_v4.clmm.fee_ppm.push(3_000);
        uni_v4.clmm.fee_cap_ppm.push(50_000);
        uni_v4
            .clmm
            .tick_page_range
            .push(RangeU32 { start: 0, len: 0 });
        uni_v4
            .clmm
            .hydrated_word_bounds
            .push(TickWordCoverage::None);
        uni_v4.pool_keys.push(v4_key);
        uni_v4.hook_policy.push(HookPolicy::Hookless);
        uni_v4.dynamic_lp_fee_ppm.push(3_000);
        uni_v4.fee_cap_ppm.push(50_000);
        uni_v4.protocol_fee_01_ppm.push(0);
        uni_v4.protocol_fee_10_ppm.push(0);

        let mut shifted_cp = ShiftedCpSoA::default();
        shifted_cp.pool_ids.push(PoolId(4));
        shifted_cp.addresses.push(AddressBytes::from(P_SMARDEX));
        shifted_cp.flavor.push(ShiftedFlavor::SmardexFictitious);
        shifted_cp
            .real_r0
            .push(U256Bytes::from(U256::from(8_000_000u64)));
        shifted_cp
            .real_r1
            .push(U256Bytes::from(U256::from(8_000_000u64)));
        shifted_cp
            .virtual_r0
            .push(U256Bytes::from(U256::from(4_000_000u64)));
        shifted_cp
            .virtual_r1
            .push(U256Bytes::from(U256::from(4_000_000u64)));
        shifted_cp.fee_ppm_01.push(700);
        shifted_cp.fee_ppm_10.push(700);

        let mut erc4626 = Erc4626EdgeSoA::default();
        erc4626.pool_ids.push(PoolId(5));
        erc4626.vault_addresses.push(AddressBytes::from(P_VAULT));
        erc4626.asset_token.push(TokenId(0));
        erc4626.share_token.push(TokenId(2));
        erc4626
            .total_assets
            .push(U256Bytes::from(U256::from(5_000_000u64)));
        erc4626
            .total_supply
            .push(U256Bytes::from(U256::from(5_000_000u64)));
        erc4626
            .max_deposit
            .push(U256Bytes::from(U256::from(9_000_000u64)));
        erc4626
            .max_redeem
            .push(U256Bytes::from(U256::from(5_000_000u64)));
        erc4626.entry_fee_bps.push(0);
        erc4626.exit_fee_bps.push(0);
        erc4626.pause_state.push(VaultPauseState::Active);
        erc4626.mode.push(WrapperMode::Standard4626);

        let pairs: [&[TokenId]; 6] = [
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(1)],
            &[TokenId(0), TokenId(2)],
        ];
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::AeroV2,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::AeroCl,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV4,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::ShiftedCp,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Erc4626,
                flags,
                row_index: 0,
            },
        ];
        let venue_meta = vec![
            PoolVenueMeta {
                protocol_id: ProtocolId::UniswapV2,
                version: ProtocolVersion::V2,
                wire_abi: SwapWireAbi::UniV2,
                venue_anchor: AddressBytes::from(FACTORY_V2),
                base_gas_units: 95_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::AerodromeV2,
                version: ProtocolVersion::V2,
                wire_abi: SwapWireAbi::SolidlyV2,
                venue_anchor: AddressBytes::from(FACTORY_AERO),
                base_gas_units: 110_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::AerodromeSlipstream,
                version: ProtocolVersion::V3,
                wire_abi: SwapWireAbi::UniV3Router02,
                venue_anchor: AddressBytes::from(FACTORY_CL),
                base_gas_units: 120_000,
                per_step_gas_units: 25_000,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::UniswapV4,
                version: ProtocolVersion::V4,
                wire_abi: SwapWireAbi::UniV3Router02,
                venue_anchor: AddressBytes::from(V4_MGR),
                base_gas_units: 115_000,
                per_step_gas_units: 22_000,
                singleton_group: 1,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::SmarDex,
                version: ProtocolVersion::V1,
                wire_abi: SwapWireAbi::UniV2,
                venue_anchor: AddressBytes::from(FACTORY_SMARDEX),
                base_gas_units: 115_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::MetaMorpho,
                version: ProtocolVersion::V1,
                wire_abi: SwapWireAbi::UniV2,
                venue_anchor: AddressBytes::from(P_VAULT),
                base_gas_units: 120_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
        ];
        let csr = PoolGraphCsr::build(3, &pairs, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader {
            chain_id: Chain::Base.chain_id().0,
            block_number: base_block.number,
            block_hash: B256Bytes::from(base_block.hash),
            parent_hash: B256Bytes::from(base_block.parent_hash),
            state_root: B256Bytes::from(B256::repeat_byte(0x22)),
            timestamp: base_block.timestamp,
        };
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        snap.uni_v2 = uni_v2;
        snap.aero_v2 = aero_v2;
        snap.aero_cl = aero_cl;
        snap.uni_v4 = uni_v4;
        snap.shifted_cp = shifted_cp;
        snap.erc4626 = erc4626;
        snap.set_venue_meta(venue_meta).unwrap();
        snap.validate_invariants().unwrap();
        (snap, v4_key)
    }

    fn seed_five_family_block(rpc: &mut TestRpc, b: &TestBlock, step: u64, v4_id: B256) {
        let h = b.hash;
        rpc.answer(
            h,
            FACTORY_AERO,
            solidly_v2_ext::getFeeCall {
                pool: P_AERO_V2,
                stable: false,
            }
            .abi_encode(),
            U256::from(28u64 + step).abi_encode(),
        );
        rpc.answer(
            h,
            P_AERO_CL,
            univ3_ext::feeCall {}.abi_encode(),
            U24::from(500u32 + u32::try_from(step).unwrap_or(0) * 10).abi_encode(),
        );
        rpc.answer(
            h,
            V4_VIEW,
            uni_v4_abi::getSlot0Call { poolId: v4_id }.abi_encode(),
            uni_v4_abi::getSlot0Call::abi_encode_returns(&uni_v4_abi::getSlot0Return {
                sqrtPriceX96: U160::from(1u128 << 96),
                tick: I24::ZERO,
                protocolFee: U24::ZERO,
                lpFee: U24::from(3_000u32 + u32::try_from(step).unwrap_or(0) * 15),
            }),
        );
        rpc.answer(
            h,
            P_SMARDEX,
            smardex_abi::getReservesCall {}.abi_encode(),
            (
                U256::from(8_000_000u64 + step * 25_000),
                U256::from(8_000_000u64 - step * 10_000),
            )
                .abi_encode(),
        );
        rpc.answer(
            h,
            P_SMARDEX,
            smardex_abi::getFictiveReservesCall {}.abi_encode(),
            (
                U256::from(4_000_000u64 + step * 5_000),
                U256::from(4_000_000u64 + step * 5_000),
            )
                .abi_encode(),
        );
        rpc.answer(
            h,
            P_SMARDEX,
            smardex_abi::getPairFeesCall {}.abi_encode(),
            (500u128 + u128::from(step * 10), 200u128).abi_encode(),
        );
        // Non-log ERC-4626 vault responses
        rpc.answer(
            h,
            P_VAULT,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            U256::from(5_000_000u64 + step * 100_000).abi_encode(),
        );
        rpc.answer(
            h,
            P_VAULT,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            U256::from(5_000_000u64).abi_encode(),
        );
        rpc.answer(
            h,
            P_VAULT,
            erc4626_abi::maxDepositCall {
                receiver: Address::ZERO,
            }
            .abi_encode(),
            U256::from(9_000_000u64 + step * 10_000).abi_encode(),
        );
        rpc.answer(
            h,
            T0,
            erc20_abi::balanceOfCall { account: P_VAULT }.abi_encode(),
            U256::from(5_000_000u64 + step * 100_000).abi_encode(),
        );
        // UniV2 Sync log
        let r0 = U112::from(10_000_000u64 + step * 1_000);
        let r1 = U112::from(10_000_000u64 - step * 500);
        rpc.logs.push(TestLog {
            block_number: b.number,
            block_hash: h,
            tx_index: 0,
            log_index: 0,
            address: P_V2,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: (r0, r1).abi_encode(),
        });
    }

    #[tokio::test]
    async fn fetching_forward_headers_and_logs_keeps_the_snapshot_shared() {
        let tip = TestBlock {
            number: 1_000,
            hash: keccak256(b"tip"),
            parent_hash: keccak256(b"parent"),
            timestamp: 1_750_000_000,
        };
        let (snapshot, _) = build_five_family_snapshot(&tip);
        let lookup = PoolAddressLookup::from_snapshot(&snapshot, &HashMap::new(), &[]).unwrap();
        let mut rpc = TestRpc::default();
        rpc.put_block(TestBlock {
            number: 1_001,
            hash: keccak256(b"next"),
            parent_hash: tip.hash,
            timestamp: tip.timestamp + 2,
        });
        let client = serve_test_rpc(Arc::new(RwLock::new(rpc))).await;
        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
        let snapshot = Arc::new(snapshot);
        let mut working = Arc::clone(&snapshot);
        let mut recovery = None;

        // The first range is valid. The second requests an unavailable header.
        for target in [1_001, 1_002] {
            let fetched = engine
                .fetch_verified_headers_and_logs(
                    Chain::Base,
                    &mut working,
                    &lookup,
                    target,
                    OnFetchReorg::Recover,
                    &mut recovery,
                )
                .await;
            assert_eq!(fetched.is_ok(), target == 1_001);
            assert!(recovery.is_none());
            assert!(Arc::ptr_eq(&working, &snapshot));
        }
    }

    #[tokio::test]
    async fn multi_block_pipelined_matches_sequential_bit_exact_parity() {
        let blk0 = TestBlock {
            number: 1_000,
            hash: keccak256(b"parity_1000"),
            parent_hash: keccak256(b"parity_999"),
            timestamp: 1_750_000_000,
        };
        let (base_snap, v4_key) = build_five_family_snapshot(&blk0);
        let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
        let mut rpc = TestRpc::default();
        rpc.put_block(blk0.clone());
        let mut prev = blk0.clone();
        for step in 1..=6u64 {
            let num = 1_000 + step;
            let b = TestBlock {
                number: num,
                hash: keccak256(format!("parity_{num}").as_bytes()),
                parent_hash: prev.hash,
                timestamp: prev.timestamp + 2,
            };
            seed_five_family_block(&mut rpc, &b, step, v4_id);
            rpc.put_block(b.clone());
            prev = b;
        }
        let client = serve_test_rpc(Arc::new(RwLock::new(rpc))).await;
        let watched = vec![WatchedFactory {
            address: FACTORY_V2,
            pool_kind: PoolKindTag::UniV2,
        }];

        // Store A: sequential 1-block-at-a-time reference (hits single-block path every step).
        let dir_seq = tempfile::TempDir::new().unwrap();
        let store_seq = IndexerStore::open(dir_seq.path()).unwrap();
        store_seq
            .publish_snapshot(Chain::Base, base_snap.clone())
            .unwrap();
        let eng_seq = DeltaSyncEngine::new(&client, &store_seq, DeltaSyncConfig::default())
            .with_watched_factories(watched.clone());
        let mut last_seq = None;
        for target in 1_001..=1_006 {
            last_seq = Some(eng_seq.sync_to_block(Chain::Base, target).await.unwrap());
        }
        let rep_seq = last_seq.unwrap();

        // Store B: multi-block pipelined prefetch + batched redb commits in one call.
        let dir_pipe = tempfile::TempDir::new().unwrap();
        let store_pipe = IndexerStore::open(dir_pipe.path()).unwrap();
        store_pipe.publish_snapshot(Chain::Base, base_snap).unwrap();
        let eng_pipe = DeltaSyncEngine::new(&client, &store_pipe, DeltaSyncConfig::default())
            .with_watched_factories(watched);
        let rep_pipe = eng_pipe.sync_to_block(Chain::Base, 1_006).await.unwrap();

        let digest_seq = blake3::hash(rep_seq.snapshot.to_rkyv_bytes().unwrap().as_slice());
        let digest_pipe = blake3::hash(rep_pipe.snapshot.to_rkyv_bytes().unwrap().as_slice());
        assert_eq!(
            digest_seq, digest_pipe,
            "pipelined multi-block sync MUST be 100% BLAKE3 bit-exact with sequential 1-by-1 sync"
        );
        assert_eq!(rep_pipe.blocks_applied, 6);
        assert_eq!(
            rep_pipe.snapshot.erc4626.total_assets[0].to_u256(),
            U256::from(5_600_000u64)
        );
        assert_eq!(
            rep_pipe.snapshot.shifted_cp.real_r0[0].to_u256(),
            U256::from(8_150_000u64)
        );
        assert_eq!(rep_pipe.snapshot.uni_v4.dynamic_lp_fee_ppm[0], 3_090);
        assert_eq!(rep_pipe.snapshot.aero_v2.fee_ppm[0], 3_400);
        assert_eq!(rep_pipe.snapshot.aero_cl.fee_ppm[0], 560);

        for bn in 1_001..=1_006 {
            assert_eq!(
                store_seq.journal().block_header(Chain::Base, bn).unwrap(),
                store_pipe.journal().block_header(Chain::Base, bn).unwrap()
            );
            assert_eq!(
                store_seq
                    .journal()
                    .aux_delta_bytes(Chain::Base, bn)
                    .unwrap(),
                store_pipe
                    .journal()
                    .aux_delta_bytes(Chain::Base, bn)
                    .unwrap()
            );
            assert_eq!(
                store_seq.get_cached_block_header(Chain::Base, bn).unwrap(),
                store_pipe.get_cached_block_header(Chain::Base, bn).unwrap()
            );
        }
        assert_eq!(
            store_seq
                .get_factory_watermark(Chain::Base, FACTORY_V2)
                .unwrap(),
            Some(1_006)
        );
        assert_eq!(
            store_pipe
                .get_factory_watermark(Chain::Base, FACTORY_V2)
                .unwrap(),
            Some(1_006)
        );
    }

    #[tokio::test]
    async fn published_block_only_matches_sequential_snapshot_and_marks_the_rows_between() {
        let blk0 = TestBlock {
            number: 1_000,
            hash: keccak256(b"window_1000"),
            parent_hash: keccak256(b"window_999"),
            timestamp: 1_750_000_000,
        };
        let (base_snap, v4_key) = build_five_family_snapshot(&blk0);
        let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
        let mut rpc = TestRpc::default();
        rpc.put_block(blk0.clone());
        let mut prev = blk0;
        for step in 1..=6u64 {
            let number = 1_000 + step;
            let block = TestBlock {
                number,
                hash: keccak256(format!("window_{number}").as_bytes()),
                parent_hash: prev.hash,
                timestamp: prev.timestamp + 2,
            };
            seed_five_family_block(&mut rpc, &block, step, v4_id);
            rpc.put_block(block.clone());
            prev = block;
        }
        let client = serve_test_rpc(Arc::new(RwLock::new(rpc))).await;
        let run = async |mode, targets: &[u64]| {
            let dir = tempfile::TempDir::new().unwrap();
            let store = IndexerStore::open(dir.path()).unwrap();
            store
                .publish_snapshot(Chain::Base, base_snap.clone())
                .unwrap();
            for &target in targets {
                DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
                    .with_non_log_refresh_mode(mode)
                    .with_watched_factories(vec![WatchedFactory {
                        address: FACTORY_V2,
                        pool_kind: PoolKindTag::UniV2,
                    }])
                    .sync_to_block(Chain::Base, target)
                    .await
                    .unwrap();
            }
            (dir, store)
        };
        let (_dir, sequential) = run(
            NonLogRefreshMode::EveryBlock,
            &[1_001, 1_002, 1_003, 1_004, 1_005, 1_006],
        )
        .await;
        let (_dir, window) = run(NonLogRefreshMode::PublishedBlockOnly, &[1_006]).await;

        let bytes = |store: &IndexerStore| {
            let snapshot = store.active_snapshot(Chain::Base).unwrap();
            snapshot.to_rkyv_bytes().unwrap()
        };
        assert_eq!(bytes(&sequential).as_slice(), bytes(&window).as_slice());
        let aux = |store: &IndexerStore, block| {
            let row = store.journal().aux_delta_bytes(Chain::Base, block);
            IndexerStore::decode_auxiliary_delta_bytes(&row.unwrap().unwrap()).unwrap()
        };
        for block in 1_001..=1_006 {
            assert_eq!(
                sequential
                    .journal()
                    .block_header(Chain::Base, block)
                    .unwrap(),
                window.journal().block_header(Chain::Base, block).unwrap()
            );
            assert_eq!(
                sequential
                    .get_cached_block_header(Chain::Base, block)
                    .unwrap(),
                window.get_cached_block_header(Chain::Base, block).unwrap()
            );
            // Rows between two refreshes hold no pinned state and say so; the tip row holds the
            // change since the last refresh in one step.
            let between = block < 1_006;
            assert!(aux(&sequential, block).total_updates() > 0);
            assert_eq!(aux(&window, block).total_updates() == 0, between);
            assert_eq!(
                window.is_log_only_block(Chain::Base, block).unwrap(),
                between
            );
            assert!(!sequential.is_log_only_block(Chain::Base, block).unwrap());
        }
        assert_eq!(
            aux(&window, 1_006).erc4626_deltas[0]
                .prev_total_assets
                .to_u256(),
            U256::from(5_000_000u64)
        );
        for store in [&sequential, &window] {
            let watermark = store.get_factory_watermark(Chain::Base, FACTORY_V2);
            assert_eq!(watermark.unwrap(), Some(1_006));
        }
    }

    /// The counterpart of `mid_window_rpc_error_durably_persists_earlier_blocks`: no block before the
    /// failed refresh was refreshed, so none is kept. A block that fails without being the one to
    /// publish is never read.
    #[tokio::test]
    async fn published_block_only_keeps_nothing_of_a_window_whose_refresh_fails() {
        let blk0 = TestBlock {
            number: 1_000,
            hash: keccak256(b"drop_1000"),
            parent_hash: keccak256(b"drop_999"),
            timestamp: 1_750_000_000,
        };
        let (base_snap, v4_key) = build_five_family_snapshot(&blk0);
        let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
        let mut rpc = TestRpc::default();
        rpc.put_block(blk0.clone());
        let mut chain = vec![blk0];
        for (step, parent) in (1..=4u64).zip(0usize..) {
            let number = 1_000 + step;
            let block = TestBlock {
                number,
                hash: keccak256(format!("drop_{number}").as_bytes()),
                parent_hash: chain[parent].hash,
                timestamp: chain[parent].timestamp + 2,
            };
            // Blocks 1003 and 1004 have no ERC-4626 answers yet.
            if step <= 2 {
                seed_five_family_block(&mut rpc, &block, step, v4_id);
            }
            rpc.put_block(block.clone());
            chain.push(block);
        }
        let shared = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&shared)).await;
        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        store.publish_snapshot(Chain::Base, base_snap).unwrap();
        let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
            .with_non_log_refresh_mode(NonLogRefreshMode::PublishedBlockOnly)
            .with_watched_factories(vec![WatchedFactory {
                address: FACTORY_V2,
                pool_kind: PoolKindTag::UniV2,
            }]);

        let err = engine.sync_to_block(Chain::Base, 1_004).await.unwrap_err();
        assert!(matches!(err, IndexerError::InvalidInput(_)));
        let tip = store.journal().latest_block(Chain::Base).unwrap().unwrap();
        assert_eq!(tip.block_number, 1_000);
        let watermark = store.get_factory_watermark(Chain::Base, FACTORY_V2);
        assert_eq!(watermark.unwrap(), None);
        for block in 1_001..=1_004 {
            let cached = store.get_cached_block_header(Chain::Base, block);
            assert!(cached.unwrap().is_none());
        }

        // Block 1003 stays unreadable, but it is no longer the block to publish.
        seed_five_family_block(&mut shared.write(), &chain[4], 4, v4_id);
        let report = engine.sync_to_block(Chain::Base, 1_004).await.unwrap();
        assert_eq!(report.blocks_applied, 4);
        assert_eq!(
            report.snapshot.erc4626.total_assets[0].to_u256(),
            U256::from(5_400_000u64)
        );
    }

    #[tokio::test]
    async fn mid_window_rpc_error_durably_persists_earlier_blocks() {
        let blk0 = TestBlock {
            number: 1_000,
            hash: keccak256(b"err_1000"),
            parent_hash: keccak256(b"err_999"),
            timestamp: 1_750_000_000,
        };
        let (base_snap, v4_key) = build_five_family_snapshot(&blk0);
        let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
        let mut rpc = TestRpc::default();
        rpc.put_block(blk0.clone());
        let mut prev = blk0.clone();
        let mut chain_blocks = Vec::new();
        for step in 1..=4u64 {
            let num = 1_000 + step;
            let b = TestBlock {
                number: num,
                hash: keccak256(format!("err_{num}").as_bytes()),
                parent_hash: prev.hash,
                timestamp: prev.timestamp + 2,
            };
            if step <= 2 {
                seed_five_family_block(&mut rpc, &b, step, v4_id);
            }
            rpc.put_block(b.clone());
            prev = b.clone();
            chain_blocks.push(b);
        }
        let shared = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&shared)).await;
        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        store.publish_snapshot(Chain::Base, base_snap).unwrap();
        let watched = vec![WatchedFactory {
            address: FACTORY_V2,
            pool_kind: PoolKindTag::UniV2,
        }];
        let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
            .with_watched_factories(watched);

        // Multi-block window 1001..=1004 fails closed on block 1003 (missing ERC-4626 answers).
        let err = engine.sync_to_block(Chain::Base, 1_004).await.unwrap_err();
        assert!(matches!(err, IndexerError::InvalidInput(_)));

        // Blocks 1001 and 1002 MUST already be durably committed in journal + meta!
        assert_eq!(
            store
                .journal()
                .latest_block(Chain::Base)
                .unwrap()
                .unwrap()
                .block_number,
            1_002
        );
        assert_eq!(
            store
                .get_factory_watermark(Chain::Base, FACTORY_V2)
                .unwrap(),
            Some(1_002)
        );
        assert!(
            store
                .get_cached_block_header(Chain::Base, 1_002)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_cached_block_header(Chain::Base, 1_003)
                .unwrap()
                .is_none()
        );

        // Restore blocks 1003 & 1004 responses and retry in-process: reconciles cleanly to 1004.
        {
            let mut w = shared.write();
            seed_five_family_block(&mut w, &chain_blocks[2], 3, v4_id);
            seed_five_family_block(&mut w, &chain_blocks[3], 4, v4_id);
        }
        let rep = engine.sync_to_block(Chain::Base, 1_004).await.unwrap();
        assert_eq!(rep.synced_to_block, 1_004);
        assert_eq!(
            store
                .journal()
                .latest_block(Chain::Base)
                .unwrap()
                .unwrap()
                .block_number,
            1_004
        );
        assert_eq!(
            rep.snapshot.erc4626.total_assets[0].to_u256(),
            U256::from(5_400_000u64)
        );
    }

    #[tokio::test]
    async fn factory_creation_interleaved_in_multi_block_window_preserves_m8_order() {
        factory_creation_inside_a_sync(NonLogRefreshMode::EveryBlock, 1_003).await;
    }

    /// The pool is created at block 1003, but only block 1005 is refreshed: the swap that adds the
    /// pool spans 1000 to 1005 and no snapshot of the blocks in between is archived.
    #[tokio::test]
    async fn factory_creation_inside_a_sync_when_refreshing_only_published_blocks() {
        factory_creation_inside_a_sync(NonLogRefreshMode::PublishedBlockOnly, 1_005).await;
    }

    async fn factory_creation_inside_a_sync(mode: NonLogRefreshMode, swap_block: u64) {
        let blk0 = TestBlock {
            number: 1_000,
            hash: keccak256(b"fac_1000"),
            parent_hash: keccak256(b"fac_999"),
            timestamp: 1_750_000_000,
        };
        let (base_snap, v4_key) = build_five_family_snapshot(&blk0);
        let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
        let new_pair = address!("9F00000000000000000000000000000000000099");

        let mut rpc = TestRpc::default();
        rpc.put_block(blk0.clone());
        rpc.set_code(new_pair);
        let mut prev = blk0.clone();
        for step in 1..=5u64 {
            let num = 1_000 + step;
            let b = TestBlock {
                number: num,
                hash: keccak256(format!("fac_{num}").as_bytes()),
                parent_hash: prev.hash,
                timestamp: prev.timestamp + 2,
            };
            seed_five_family_block(&mut rpc, &b, step, v4_id);
            if step == 3 {
                // Interleaved PairCreated on block 1003 inside a 5-block window!
                rpc.answer(
                    b.hash,
                    new_pair,
                    univ2_ext::token0Call {}.abi_encode(),
                    T0.abi_encode(),
                );
                rpc.answer(
                    b.hash,
                    new_pair,
                    univ2_ext::token1Call {}.abi_encode(),
                    T1.abi_encode(),
                );
                rpc.answer(
                    b.hash,
                    new_pair,
                    uni_v2_abi::getReservesCall {}.abi_encode(),
                    (U112::from(20_000_000u64), U112::from(25_000_000u64), 0u32).abi_encode(),
                );
                rpc.logs.push(TestLog {
                    block_number: num,
                    block_hash: b.hash,
                    tx_index: 1,
                    log_index: 1,
                    address: FACTORY_V2,
                    topics: vec![
                        uni_v2_abi::PairCreated::SIGNATURE_HASH,
                        B256::left_padding_from(T0.as_slice()),
                        B256::left_padding_from(T1.as_slice()),
                    ],
                    data: (new_pair, U256::from(1u64)).abi_encode(),
                });
            }
            if step >= 4 {
                // Swap on the newly created pair in subsequent blocks of the same sync call!
                rpc.logs.push(TestLog {
                    block_number: num,
                    block_hash: b.hash,
                    tx_index: 1,
                    log_index: 1,
                    address: new_pair,
                    topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
                    data: (
                        U112::from(20_000_000u64 + step * 10_000),
                        U112::from(25_000_000u64 - step * 5_000),
                    )
                        .abi_encode(),
                });
            }
            rpc.put_block(b.clone());
            prev = b;
        }

        let shared = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&shared)).await;
        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        store.publish_snapshot(Chain::Base, base_snap).unwrap();
        let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
            .with_non_log_refresh_mode(mode)
            .with_watched_factories(vec![WatchedFactory {
                address: FACTORY_V2,
                pool_kind: PoolKindTag::UniV2,
            }]);

        let rep = engine.sync_to_block(Chain::Base, 1_005).await.unwrap();
        assert_eq!(rep.blocks_applied, 5);
        // Five original Sync logs, one creation and two later Sync logs from the new pair.
        assert_eq!(rep.logs_processed, 8);
        assert_eq!(rep.factory_pool_creations.len(), 1);
        assert_eq!(rep.snapshot.uni_v2.addresses.len(), 2);
        assert_eq!(rep.snapshot.uni_v2.addresses[1].to_address(), new_pair);
        // Post-creation Sync on block 1005 applied cleanly to the new pair!
        assert_eq!(rep.snapshot.uni_v2.reserve0[1], 20_050_000);
        assert_eq!(rep.snapshot.uni_v2.reserve1[1], 24_975_000);
        // Exactly one journal row holds the StructuralSnapshotSwap.
        for block in 1_001..=1_005 {
            let row = store
                .journal()
                .aux_delta_bytes(Chain::Base, block)
                .unwrap()
                .unwrap();
            let aux = IndexerStore::decode_auxiliary_delta_bytes(&row).unwrap();
            assert_eq!(aux.structural_swap.is_some(), block == swap_block);
        }
        assert_eq!(
            store
                .get_factory_watermark(Chain::Base, FACTORY_V2)
                .unwrap(),
            Some(1_005)
        );

        // Verify inductive reorg rollback across the structural swap restores exact block 1000!
        {
            let mut w = shared.write();
            w.blocks_by_num.retain(|&n, _| n <= 1_000);
            let mut prev_fork = blk0.clone();
            for step in 1..=5u64 {
                let num = 1_000 + step;
                let fb = TestBlock {
                    number: num,
                    hash: keccak256(format!("fac_fork_{num}").as_bytes()),
                    parent_hash: prev_fork.hash,
                    timestamp: prev_fork.timestamp + 2,
                };
                seed_five_family_block(&mut w, &fb, step, v4_id);
                w.put_block(fb.clone());
                prev_fork = fb;
            }
        }
        let reorg_rep = engine.sync_to_block(Chain::Base, 1_001).await.unwrap();
        let rec = reorg_rep
            .reorg_recovery
            .expect("must detect and unwind fork");
        assert_eq!(rec.common_ancestor_block, 1_000);
        assert_eq!(rec.unwound_blocks, 5);
        assert_eq!(reorg_rep.synced_to_block, 1_001);
        assert_eq!(reorg_rep.snapshot.uni_v2.addresses.len(), 1);
    }

    /// Older versions archived the marks of a pool's first read around a block that creates pools.
    /// Where the balances tell the right value, such a row can still be unwound and replayed. A wrong
    /// mark that the balances cannot put right is refused, like any other difference.
    #[test]
    fn archived_marks_are_compared_with_those_the_state_gives() {
        let blk0 = TestBlock {
            number: 1_000,
            hash: keccak256(b"flag_1000"),
            parent_hash: keccak256(b"flag_999"),
            timestamp: 1_750_000_000,
        };
        let (pre, _) = build_five_family_snapshot(&blk0);
        let mut post = pre.clone();
        post.header.block_number = 1_001;
        post.header.parent_hash = pre.header.block_hash;
        post.header.block_hash = B256Bytes::from(keccak256(b"flag_1001"));
        post.uni_v2.reserve0[0] += 1;
        let archived = |snapshot: &PoolSnapshot, pool: u32| {
            let mut snapshot = snapshot.clone();
            snapshot.bitmaps.active_pools.remove(pool);
            let index = usize::try_from(pool).unwrap();
            let flags = &mut snapshot.csr.pool_locator[index].flags;
            *flags = PoolFlags::new(flags.bits() & !PoolFlags::ACTIVE);
            snapshot.to_rkyv_bytes().unwrap().into_vec()
        };
        let swap_without = |pool| StructuralSnapshotSwap {
            pre_block_snapshot_rkyv: archived(&pre, pool),
            post_block_snapshot_rkyv: archived(&post, pool),
        };
        // The first pool is a UniV2 pair with reserves, the second an AeroV2 pair, whose mark also
        // depends on its fee read and is moved by its journal rows.
        let swap = swap_without(pre.uni_v2.pool_ids[0].0);
        let wrong = swap_without(pre.aero_v2.pool_ids[0].0);
        let aux = ReversibleAuxiliaryDelta {
            block_number: 1_001,
            block_hash: post.header.block_hash,
            aero_v2_deltas: Vec::new(),
            erc4626_deltas: Vec::new(),
            clmm_tick_net_deltas: Vec::new(),
            curve_ng_deltas: Vec::new(),
            balancer_deltas: Vec::new(),
            pendle_deltas: Vec::new(),
            extended_pool_deltas: Vec::new(),
            structural_swap: None,
        };

        apply_structural_swap_reverse(&mut post.clone(), &aux, &wrong).unwrap_err();
        let mut working = post.clone();
        apply_structural_swap_reverse(&mut working, &aux, &swap).unwrap();
        settle_all_eligibility(&mut working);
        assert_eq!(working.csr, pre.csr);
        assert_eq!(working.bitmaps.active_pools, pre.bitmaps.active_pools);
        // As after a window that recorded one row for all of its blocks.
        working.header.block_number = 1_002;
        apply_structural_swap_forward(&mut working.clone(), &aux, &wrong).unwrap_err();
        apply_structural_swap_forward(&mut working, &aux, &swap).unwrap();
        settle_all_eligibility(&mut working);
        assert_eq!(working.csr, post.csr);
        assert_eq!(working.bitmaps.active_pools, post.bitmaps.active_pools);

        working.uni_v2.reserve0[0] += 1;
        apply_structural_swap_reverse(&mut working, &aux, &swap).unwrap_err();
    }

    #[test]
    fn incremental_validation_matches_full_and_falls_back_for_tick_and_extended_deltas() {
        let blk0 = TestBlock {
            number: 1_000,
            hash: keccak256(b"val_1000"),
            parent_hash: keccak256(b"val_999"),
            timestamp: 1_750_000_000,
        };
        let (mut snap, _) = build_five_family_snapshot(&blk0);

        let delta = ReversibleBlockDelta {
            block_number: 1_001,
            block_hash: B256Bytes::from(keccak256(b"val_1001")),
            parent_hash: B256Bytes::from(blk0.hash),
            uni_v2_deltas: vec![UniV2Delta {
                row_index: 0,
                prev_reserve0: 10_000_000,
                prev_reserve1: 10_000_000,
                next_reserve0: 10_050_000,
                next_reserve1: 9_950_000,
            }],
            clmm_deltas: Vec::new(),
        };
        let aux_pure = ReversibleAuxiliaryDelta {
            block_number: 1_001,
            block_hash: delta.block_hash,
            aero_v2_deltas: Vec::new(),
            erc4626_deltas: Vec::new(),
            clmm_tick_net_deltas: Vec::new(),
            curve_ng_deltas: Vec::new(),
            balancer_deltas: Vec::new(),
            pendle_deltas: Vec::new(),
            extended_pool_deltas: Vec::new(),
            structural_swap: None,
        };

        apply_forward_delta(&mut snap, &delta).unwrap();
        let touched = collect_touched_pool_ids(&snap, &delta, &aux_pure);
        assert_eq!(touched, vec![PoolId(0)]);
        assert!(snap.validate_incremental_reserve_mutation(&touched).is_ok());
        assert!(snap.validate_invariants().is_ok());

        // Injecting a protocol-bitmap invariant corruption on touched PoolId(0) is rejected by BOTH
        // incremental and full validation.
        let mut corrupt = snap.clone();
        corrupt.bitmaps.by_protocol[PoolKindTag::UniV2.index()].remove(0);
        assert!(
            corrupt
                .validate_incremental_reserve_mutation(&touched)
                .is_err()
        );
        assert!(corrupt.validate_invariants().is_err());

        // Adding a tick changes the page shape, so this block needs full validation.
        let aux_with_tick = ReversibleAuxiliaryDelta {
            clmm_tick_net_deltas: vec![ClmmTickNetAuxDelta {
                protocol: PoolKindTag::AeroCl,
                pool_row_index: 0,
                tick_idx: 60,
                prev_liquidity_net: 0,
                next_liquidity_net: 1_000,
                prev_liquidity_gross: 0,
                next_liquidity_gross: 1_000,
            }],
            ..aux_pure
        };
        apply_forward_auxiliary_delta(&mut snap, &aux_with_tick).unwrap();
        assert!(snap.validate_invariants().is_ok());
        let mut corrupt = snap.clone();
        corrupt.aero_cl.tick_spacing.clear();
        assert!(validate_block_mutations(&corrupt, &delta, &aux_with_tick).is_err());

        // A tick-only update outside the active range still checks the pool's
        // locator. The reserve mutation above only touches the V2 pool.
        let mut existing = aux_with_tick;
        existing.clmm_tick_net_deltas[0].prev_liquidity_gross = 1_000;
        existing.clmm_tick_net_deltas[0].next_liquidity_gross = 2_000;
        existing.clmm_tick_net_deltas[0].prev_liquidity_net = 1_000;
        existing.clmm_tick_net_deltas[0].next_liquidity_net = 2_000;
        apply_forward_auxiliary_delta(&mut snap, &existing).unwrap();
        assert!(snap.validate_invariants().is_ok());
        assert!(validate_block_mutations(&snap, &delta, &existing).is_ok());
        let mut corrupt = snap;
        corrupt.csr.pool_locator[2].row_index = u32::MAX;
        assert!(
            corrupt
                .validate_incremental_reserve_mutation(&touched)
                .is_ok()
        );
        assert!(validate_block_mutations(&corrupt, &delta, &existing).is_err());
    }
}

/// Threshold above which [`merge_verified_new_pool_logs`] switches from zero-allocation linear
/// scan to an `O(1)` amortized `hashbrown::HashSet` index.
const POOL_LOG_HASH_DEDUP_THRESHOLD: usize = 16;

/// Verifies incoming newly discovered pool logs against pinned canonical block headers,
/// deduplicates `(block_number, transaction_hash, log_index)` preserving exact first-seen entries,
/// and re-sorts only blocks that received at least one new log by `(transaction_index, log_index)`.
fn merge_verified_new_pool_logs(
    chain: Chain,
    remaining_headers: &[SnapshotHeader],
    raw_logs: Vec<Log>,
    logs_by_block: &mut BTreeMap<u64, Vec<Log>>,
) -> Result<(), IndexerError> {
    if raw_logs.is_empty() {
        return Ok(());
    }

    let mut expected_hash_by_block: HashMap<u64, B256> =
        HashMap::with_capacity(remaining_headers.len());
    for h in remaining_headers {
        expected_hash_by_block.insert(h.block_number, h.block_hash);
    }

    let mut touched_blocks: BTreeSet<u64> = BTreeSet::new();
    let use_hash_dedup = raw_logs.len() > POOL_LOG_HASH_DEDUP_THRESHOLD;
    let mut seen_logs: HashSet<(u64, Option<B256>, Option<u64>)> = if use_hash_dedup {
        HashSet::with_capacity(raw_logs.len())
    } else {
        HashSet::new()
    };
    let mut seeded_blocks: HashSet<u64> = if use_hash_dedup {
        HashSet::with_capacity(remaining_headers.len())
    } else {
        HashSet::new()
    };

    for log in raw_logs {
        if log.removed {
            continue;
        }
        let Some(blk) = log.block_number else {
            continue;
        };
        let Some(&expected_hash) = expected_hash_by_block.get(&blk) else {
            continue;
        };
        if log.block_hash != Some(expected_hash) {
            return Err(IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                chain,
                expected: expected_hash,
                observed: log.block_hash.unwrap_or(B256::ZERO),
            }));
        }
        let entry = logs_by_block.entry(blk).or_default();
        let is_new = if use_hash_dedup || entry.len() >= POOL_LOG_HASH_DEDUP_THRESHOLD {
            if seeded_blocks.insert(blk) {
                for existing in entry.iter() {
                    seen_logs.insert((blk, existing.transaction_hash, existing.log_index));
                }
            }
            seen_logs.insert((blk, log.transaction_hash, log.log_index))
        } else {
            !entry.iter().any(|existing| {
                existing.transaction_hash == log.transaction_hash
                    && existing.log_index == log.log_index
            })
        };
        if is_new {
            entry.push(log);
            touched_blocks.insert(blk);
        }
    }
    for blk in touched_blocks {
        if let Some(block_logs) = logs_by_block.get_mut(&blk) {
            block_logs.sort_unstable_by_key(|l| (l.transaction_index, l.log_index));
        }
    }
    Ok(())
}

#[cfg(test)]
mod pool_log_merge_tests {
    use alloy_primitives::LogData;

    use super::*;

    fn test_header(block_number: u64, hash_byte: u8) -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::Base,
            block_number,
            block_hash: B256::repeat_byte(hash_byte),
            parent_hash: B256::repeat_byte(hash_byte.wrapping_sub(1)),
            state_root: B256::repeat_byte(0x55),
            timestamp: 1_795_000_000_u64.saturating_add(block_number.saturating_mul(2)),
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x22)),
        }
    }

    fn test_addr(seed: u32) -> Address {
        let mut bytes = [0u8; 20];
        bytes[0] = 0xAA;
        bytes[16..20].copy_from_slice(&seed.to_be_bytes());
        Address::new(bytes)
    }

    fn make_log(
        block_number: Option<u64>,
        block_hash: Option<B256>,
        tx_hash: Option<B256>,
        tx_index: Option<u64>,
        log_index: Option<u64>,
        tag: u8,
    ) -> Log {
        Log {
            inner: alloy_primitives::Log {
                address: test_addr(u32::from(tag)),
                data: LogData::new_unchecked(
                    vec![B256::repeat_byte(tag)],
                    alloy_primitives::Bytes::from(vec![tag, tag.wrapping_add(1)]),
                ),
            },
            block_hash,
            block_number,
            block_timestamp: Some(1_795_000_000),
            transaction_hash: tx_hash,
            transaction_index: tx_index,
            log_index,
            removed: false,
        }
    }

    fn make_removed_log(
        block_number: Option<u64>,
        block_hash: Option<B256>,
        tx_hash: Option<B256>,
        tx_index: Option<u64>,
        log_index: Option<u64>,
        tag: u8,
    ) -> Log {
        let mut log = make_log(block_number, block_hash, tx_hash, tx_index, log_index, tag);
        log.removed = true;
        log
    }

    /// Exact quadratic reference implementation from `d22c2c8f` for differential parity tests.
    fn merge_verified_new_pool_logs_reference(
        chain: Chain,
        remaining_headers: &[SnapshotHeader],
        raw_logs: Vec<Log>,
        logs_by_block: &mut BTreeMap<u64, Vec<Log>>,
    ) -> Result<(), IndexerError> {
        let mut expected_hash_by_block: HashMap<u64, B256> =
            HashMap::with_capacity(remaining_headers.len());
        for h in remaining_headers {
            expected_hash_by_block.insert(h.block_number, h.block_hash);
        }

        let mut touched_blocks: BTreeSet<u64> = BTreeSet::new();
        for log in raw_logs {
            if log.removed {
                continue;
            }
            let Some(blk) = log.block_number else {
                continue;
            };
            let Some(&expected_hash) = expected_hash_by_block.get(&blk) else {
                continue;
            };
            if log.block_hash != Some(expected_hash) {
                return Err(IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain,
                    expected: expected_hash,
                    observed: log.block_hash.unwrap_or(B256::ZERO),
                }));
            }
            let entry = logs_by_block.entry(blk).or_default();
            let dup = entry.iter().any(|existing| {
                existing.transaction_hash == log.transaction_hash
                    && existing.log_index == log.log_index
            });
            if !dup {
                entry.push(log);
                touched_blocks.insert(blk);
            }
        }
        for blk in touched_blocks {
            if let Some(block_logs) = logs_by_block.get_mut(&blk) {
                block_logs.sort_unstable_by_key(|l| (l.transaction_index, l.log_index));
            }
        }
        Ok(())
    }

    fn hash_logs_map(map: &BTreeMap<u64, Vec<Log>>) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&u64::try_from(map.len()).unwrap_or(0).to_le_bytes());
        for (&blk, logs) in map {
            hasher.update(&blk.to_le_bytes());
            hasher.update(&u64::try_from(logs.len()).unwrap_or(0).to_le_bytes());
            for log in logs {
                hasher.update(log.inner.address.as_slice());
                hasher.update(log.inner.data.data.as_ref());
                hasher.update(log.block_hash.unwrap_or(B256::ZERO).as_slice());
                hasher.update(log.transaction_hash.unwrap_or(B256::ZERO).as_slice());
                hasher.update(&log.transaction_index.unwrap_or(u64::MAX).to_le_bytes());
                hasher.update(&log.log_index.unwrap_or(u64::MAX).to_le_bytes());
            }
        }
        hasher.finalize()
    }

    fn make_stress_dataset(blocks: u64, per_block: u64) -> (Vec<SnapshotHeader>, Vec<Log>) {
        let mut headers = Vec::with_capacity(usize::try_from(blocks).unwrap_or(0));
        let mut raw_logs =
            Vec::with_capacity(usize::try_from(blocks.saturating_mul(per_block)).unwrap_or(0));
        for b in 0..blocks {
            let blk = 40_000_000_u64.saturating_add(b);
            let hash_byte = u8::try_from(b % 250).unwrap_or(0).wrapping_add(1);
            let hdr = test_header(blk, hash_byte);
            let bhash = hdr.block_hash;
            headers.push(hdr);
            for i in 0..per_block {
                // Deliberately interleave reverse order and ~10% duplicates.
                let rev_i = per_block.saturating_sub(1).saturating_sub(i);
                let log_idx = if rev_i % 10 == 9 {
                    rev_i.saturating_sub(1)
                } else {
                    rev_i
                };
                let tx_idx = log_idx / 4;
                let mut txh = [0u8; 32];
                txh[..8].copy_from_slice(&blk.to_be_bytes());
                txh[8..16].copy_from_slice(&tx_idx.to_be_bytes());
                let tag = u8::try_from(i % 251).unwrap_or(0);
                raw_logs.push(make_log(
                    Some(blk),
                    Some(bhash),
                    Some(B256::from(txh)),
                    Some(tx_idx),
                    Some(log_idx),
                    tag,
                ));
            }
        }
        (headers, raw_logs)
    }

    fn block_logs_slice(map: &BTreeMap<u64, Vec<Log>>, blk: u64) -> &[Log] {
        map.get(&blk).map_or(&[], Vec::as_slice)
    }

    #[test]
    fn empty_and_small_linear_fast_path_match_reference() {
        let hdr100 = test_header(100, 0x11);
        let hdr101 = test_header(101, 0x12);
        let h100 = hdr100.block_hash;
        let h101 = hdr101.block_hash;
        let headers = vec![hdr100, hdr101];

        let mut fast: BTreeMap<u64, Vec<Log>> = BTreeMap::new();
        let mut ref_map: BTreeMap<u64, Vec<Log>> = BTreeMap::new();
        merge_verified_new_pool_logs(Chain::Base, &headers, Vec::new(), &mut fast).expect("empty");
        merge_verified_new_pool_logs_reference(Chain::Base, &headers, Vec::new(), &mut ref_map)
            .expect("empty ref");
        assert_eq!(hash_logs_map(&fast), hash_logs_map(&ref_map));
        assert!(fast.is_empty());

        let batch = vec![
            make_log(
                Some(100),
                Some(h100),
                Some(B256::repeat_byte(1)),
                Some(2),
                Some(5),
                10,
            ),
            make_log(
                Some(100),
                Some(h100),
                Some(B256::repeat_byte(1)),
                Some(2),
                Some(5),
                99,
            ),
            make_log(
                Some(100),
                Some(h100),
                Some(B256::repeat_byte(2)),
                Some(1),
                Some(1),
                11,
            ),
            make_removed_log(
                Some(100),
                Some(B256::repeat_byte(0xff)),
                Some(B256::repeat_byte(3)),
                Some(0),
                Some(0),
                12,
            ),
            make_log(
                None,
                Some(h100),
                Some(B256::repeat_byte(4)),
                Some(0),
                Some(0),
                13,
            ),
            make_log(
                Some(999),
                Some(B256::repeat_byte(0xee)),
                Some(B256::repeat_byte(5)),
                Some(0),
                Some(0),
                14,
            ),
            make_log(
                Some(101),
                Some(h101),
                Some(B256::repeat_byte(6)),
                Some(0),
                Some(0),
                15,
            ),
        ];
        merge_verified_new_pool_logs(Chain::Base, &headers, batch.clone(), &mut fast)
            .expect("small merge");
        merge_verified_new_pool_logs_reference(Chain::Base, &headers, batch, &mut ref_map)
            .expect("small merge ref");
        assert_eq!(hash_logs_map(&fast), hash_logs_map(&ref_map));
        let blk100 = block_logs_slice(&fast, 100);
        assert_eq!(blk100.len(), 2);
        assert_eq!(blk100.first().map(|l| l.inner.address), Some(test_addr(11)));
        assert_eq!(blk100.get(1).map(|l| l.inner.address), Some(test_addr(10)));
    }

    #[test]
    fn reorg_block_hash_mismatch_fails_closed_on_both_paths() {
        let hdr200 = test_header(200, 0x21);
        let expected_hash = hdr200.block_hash;
        let headers = vec![hdr200];
        let bad_hash = B256::repeat_byte(0xfe);

        let small = vec![make_log(
            Some(200),
            Some(bad_hash),
            Some(B256::repeat_byte(1)),
            Some(0),
            Some(0),
            1,
        )];
        let mut map = BTreeMap::new();
        let err = merge_verified_new_pool_logs(Chain::Base, &headers, small, &mut map)
            .expect_err("reorg must fail closed");
        assert!(matches!(
            err,
            IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected { expected, observed, .. })
                if expected == expected_hash && observed == bad_hash
        ));

        let mut large: Vec<Log> = (0..20_u64)
            .map(|i| {
                make_log(
                    Some(200),
                    Some(expected_hash),
                    Some(B256::with_last_byte(u8::try_from(i).unwrap_or(0))),
                    Some(i),
                    Some(i),
                    1,
                )
            })
            .collect();
        large.push(make_log(
            Some(200),
            Some(bad_hash),
            Some(B256::repeat_byte(0xaa)),
            Some(20),
            Some(20),
            2,
        ));
        let mut map2 = BTreeMap::new();
        let err2 = merge_verified_new_pool_logs(Chain::Base, &headers, large, &mut map2)
            .expect_err("large batch reorg must fail closed");
        assert!(matches!(
            err2,
            IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected { expected, observed, .. })
                if expected == expected_hash && observed == bad_hash
        ));
    }

    fn make_indexed_log(blk: u64, block_hash: B256, idx: u64, tag: u8) -> Log {
        let idx_u8 = u8::try_from(idx).unwrap_or(0);
        make_log(
            Some(blk),
            Some(block_hash),
            Some(B256::with_last_byte(idx_u8)),
            Some(idx),
            Some(idx),
            tag,
        )
    }

    #[test]
    fn prepopulated_logs_across_threshold_and_repeated_merges_preserve_dedup() {
        let hdr300 = test_header(300, 0x31);
        let hdr301 = test_header(301, 0x32);
        let h300 = hdr300.block_hash;
        let h301 = hdr301.block_hash;
        let headers = vec![hdr300, hdr301];

        let mut fast: BTreeMap<u64, Vec<Log>> = BTreeMap::new();
        let seed_logs: Vec<Log> = (0..14_u64)
            .map(|i| make_indexed_log(300, h300, i, u8::try_from(i).unwrap_or(0)))
            .collect();
        fast.insert(300, seed_logs);
        let mut ref_map = fast.clone();

        // Wave 1: small batch (<= 16) that crosses entry.len() >= 16 mid-loop and repeats both
        // pre-existing (index 3) and newly added (index 14, 16) entries.
        let wave1 = vec![
            make_indexed_log(300, h300, 14, 14),
            make_indexed_log(300, h300, 15, 15),
            make_indexed_log(300, h300, 3, 200),
            make_indexed_log(300, h300, 14, 201),
            make_indexed_log(300, h300, 16, 16),
            make_indexed_log(300, h300, 16, 202),
        ];
        merge_verified_new_pool_logs(Chain::Base, &headers, wave1.clone(), &mut fast)
            .expect("wave1 fast");
        merge_verified_new_pool_logs_reference(Chain::Base, &headers, wave1, &mut ref_map)
            .expect("wave1 ref");
        assert_eq!(hash_logs_map(&fast), hash_logs_map(&ref_map));
        assert_eq!(block_logs_slice(&fast, 300).len(), 17);

        // Wave 2: large batch (> 16) merging into pre-populated block 300 + fresh block 301.
        let mut wave2 = Vec::with_capacity(50);
        for i in 10..35_u64 {
            let idx_u8 = u8::try_from(i).unwrap_or(0);
            wave2.push(make_indexed_log(300, h300, i, idx_u8.wrapping_add(100)));
            wave2.push(make_indexed_log(301, h301, i, idx_u8));
        }
        merge_verified_new_pool_logs(Chain::Base, &headers, wave2.clone(), &mut fast)
            .expect("wave2 fast");
        merge_verified_new_pool_logs_reference(Chain::Base, &headers, wave2, &mut ref_map)
            .expect("wave2 ref");
        assert_eq!(hash_logs_map(&fast), hash_logs_map(&ref_map));
        assert_eq!(block_logs_slice(&fast, 300).len(), 35);
        assert_eq!(block_logs_slice(&fast, 301).len(), 25);
    }

    #[test]
    fn none_tx_hash_and_log_index_preserve_first_seen_on_linear_and_hash_paths() {
        let hdr400 = test_header(400, 0x41);
        let h400 = hdr400.block_hash;
        let headers = vec![hdr400];

        let small = vec![
            make_log(Some(400), Some(h400), None, None, None, 1),
            make_log(Some(400), Some(h400), None, None, None, 2),
            make_log(
                Some(400),
                Some(h400),
                Some(B256::repeat_byte(7)),
                Some(1),
                None,
                3,
            ),
            make_log(
                Some(400),
                Some(h400),
                Some(B256::repeat_byte(7)),
                Some(1),
                None,
                4,
            ),
            make_log(Some(400), Some(h400), None, Some(2), Some(9), 5),
            make_log(Some(400), Some(h400), None, Some(2), Some(9), 6),
        ];
        let mut fast = BTreeMap::new();
        let mut ref_map = BTreeMap::new();
        merge_verified_new_pool_logs(Chain::Base, &headers, small.clone(), &mut fast)
            .expect("small none fast");
        merge_verified_new_pool_logs_reference(Chain::Base, &headers, small, &mut ref_map)
            .expect("small none ref");
        assert_eq!(hash_logs_map(&fast), hash_logs_map(&ref_map));
        assert_eq!(block_logs_slice(&fast, 400).len(), 3);

        let mut large = vec![
            make_log(Some(400), Some(h400), None, None, None, 10),
            make_log(Some(400), Some(h400), None, None, None, 11),
            make_log(
                Some(400),
                Some(h400),
                Some(B256::repeat_byte(8)),
                Some(1),
                None,
                12,
            ),
            make_log(
                Some(400),
                Some(h400),
                Some(B256::repeat_byte(8)),
                Some(1),
                None,
                13,
            ),
            make_log(Some(400), Some(h400), None, Some(2), Some(9), 14),
            make_log(Some(400), Some(h400), None, Some(2), Some(9), 15),
        ];
        for i in 0..20_u64 {
            let idx_u8 = u8::try_from(i.saturating_add(20)).unwrap_or(0);
            large.push(make_log(
                Some(400),
                Some(h400),
                Some(B256::with_last_byte(idx_u8)),
                Some(i.saturating_add(3)),
                Some(i.saturating_add(10)),
                idx_u8,
            ));
        }
        let mut fast_lg = BTreeMap::new();
        let mut ref_lg = BTreeMap::new();
        merge_verified_new_pool_logs(Chain::Base, &headers, large.clone(), &mut fast_lg)
            .expect("large none fast");
        merge_verified_new_pool_logs_reference(Chain::Base, &headers, large, &mut ref_lg)
            .expect("large none ref");
        assert_eq!(hash_logs_map(&fast_lg), hash_logs_map(&ref_lg));
        assert_eq!(block_logs_slice(&fast_lg, 400).len(), 23);
    }

    #[test]
    fn blake3_differential_parity_stress_4x4000_and_1x10000() {
        for (blocks, per_block) in [(4_u64, 4_000_u64), (1_u64, 10_000_u64)] {
            let (headers, raw_logs) = make_stress_dataset(blocks, per_block);
            let mut fast = BTreeMap::new();
            let mut ref_map = BTreeMap::new();
            merge_verified_new_pool_logs(Chain::Base, &headers, raw_logs.clone(), &mut fast)
                .expect("stress fast");
            merge_verified_new_pool_logs_reference(Chain::Base, &headers, raw_logs, &mut ref_map)
                .expect("stress ref");
            assert_eq!(
                hash_logs_map(&fast),
                hash_logs_map(&ref_map),
                "BLAKE3 parity mismatch on {blocks}x{per_block}"
            );
            let expected_per_block = usize::try_from(per_block - per_block / 10).unwrap_or(0);
            for hdr in &headers {
                assert_eq!(
                    block_logs_slice(&fast, hdr.block_number).len(),
                    expected_per_block
                );
            }
        }
    }
}

#[cfg(test)]
mod reorg_rollback_concurrent_tests {
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    use hpm_rpc::{ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
    use parking_lot::Mutex;
    use redb::TableDefinition;
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use url::Url;

    use super::*;
    use hpm_pool_state::{PoolBitmaps, PoolGraphCsr, PoolSnapshotHeader};

    fn fork_hash(fork: u8, height: u64) -> B256 {
        let mut raw = [0_u8; 32];
        raw[0] = fork;
        let bytes = height.to_be_bytes();
        let mut idx = 0_usize;
        while idx < bytes.len() {
            if let (Some(dst), Some(src)) = (raw.get_mut(24 + idx), bytes.get(idx)) {
                *dst = *src;
            }
            idx += 1;
        }
        B256::from(raw)
    }

    struct ReorgMockControls {
        ancestor: AtomicU64,
        no_common_ancestor: AtomicBool,
        not_found_above: AtomicU64,
        fail_block: AtomicU64,
        spoof_height_block: AtomicU64,
        delay_ms: AtomicU64,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        total_calls: AtomicUsize,
        probed_heights: Mutex<Vec<u64>>,
        record_probes: AtomicBool,
    }

    impl ReorgMockControls {
        fn new(ancestor: u64) -> Self {
            Self {
                ancestor: AtomicU64::new(ancestor),
                no_common_ancestor: AtomicBool::new(false),
                not_found_above: AtomicU64::new(u64::MAX),
                fail_block: AtomicU64::new(u64::MAX),
                spoof_height_block: AtomicU64::new(u64::MAX),
                delay_ms: AtomicU64::new(0),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                total_calls: AtomicUsize::new(0),
                probed_heights: Mutex::new(Vec::new()),
                record_probes: AtomicBool::new(true),
            }
        }

        fn reset_metrics(&self) {
            self.in_flight.store(0, Ordering::SeqCst);
            self.max_in_flight.store(0, Ordering::SeqCst);
            self.total_calls.store(0, Ordering::SeqCst);
            self.probed_heights.lock().clear();
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "in-process HTTP/1.1 mock JSON-RPC server supporting reorg, BlockNotFound, and error injection"
    )]
    async fn spawn_reorg_mock(chain: Chain, controls: Arc<ReorgMockControls>) -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let controls = Arc::clone(&controls);
                tokio::spawn(async move {
                    let mut read = BufReader::new(&mut stream);
                    let mut line = String::new();
                    let mut content_length = None;
                    while let Ok(size) = read.read_line(&mut line).await {
                        if size == 0 || line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':')
                            && name.eq_ignore_ascii_case("content-length")
                        {
                            content_length = value.trim().parse::<usize>().ok();
                        }
                        line.clear();
                    }
                    let Some(length) = content_length else {
                        return;
                    };
                    let mut body = vec![0_u8; length];
                    if read.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                        return;
                    };
                    let id = req.get("id").cloned().unwrap_or(Value::Null);
                    let hex_num = req
                        .get("params")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                        .unwrap_or("0x0");
                    let height =
                        u64::from_str_radix(hex_num.trim_start_matches("0x"), 16).unwrap_or(0);

                    controls.total_calls.fetch_add(1, Ordering::SeqCst);
                    if controls.record_probes.load(Ordering::SeqCst) {
                        controls.probed_heights.lock().push(height);
                    }
                    let delay = controls.delay_ms.load(Ordering::SeqCst);
                    if delay > 0 {
                        let active = controls.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        controls.max_in_flight.fetch_max(active, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        controls.in_flight.fetch_sub(1, Ordering::SeqCst);
                    }

                    let resp = if height == controls.fail_block.load(Ordering::SeqCst) {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "injected canonicality failure" }
                        })
                    } else if height > controls.not_found_above.load(Ordering::SeqCst) {
                        json!({"jsonrpc": "2.0", "id": id, "result": null})
                    } else {
                        let anc = controls.ancestor.load(Ordering::SeqCst);
                        let diverge_all = controls.no_common_ancestor.load(Ordering::SeqCst);
                        let (hash, parent) = if diverge_all {
                            (
                                fork_hash(0xcc, height),
                                fork_hash(0xcc, height.saturating_sub(1)),
                            )
                        } else if height <= anc {
                            (
                                fork_hash(0xaa, height),
                                fork_hash(0xaa, height.saturating_sub(1)),
                            )
                        } else if height == anc + 1 {
                            (fork_hash(0xbb, height), fork_hash(0xaa, anc))
                        } else {
                            (fork_hash(0xbb, height), fork_hash(0xbb, height - 1))
                        };
                        let reported_height =
                            if height == controls.spoof_height_block.load(Ordering::SeqCst) {
                                height.saturating_add(1)
                            } else {
                                height
                            };
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "number": format!("0x{reported_height:x}"),
                                "hash": hash,
                                "parentHash": parent,
                                "nonce": "0x0000000000000000",
                                "sha3Uncles": B256::ZERO,
                                "logsBloom": format!("0x{}", "00".repeat(256)),
                                "transactionsRoot": B256::ZERO,
                                "stateRoot": B256::repeat_byte(0x22),
                                "receiptsRoot": B256::ZERO,
                                "miner": Address::ZERO,
                                "difficulty": "0x0",
                                "extraData": "0x",
                                "gasLimit": "0x1c9c380",
                                "gasUsed": "0x0",
                                "timestamp": format!("0x{:x}", 1_700_000_000 + height * 12),
                                "baseFeePerGas": "0x3b9aca00",
                                "mixHash": B256::repeat_byte(0x33),
                                "transactions": [],
                                "uncles": []
                            }
                        })
                    };
                    let body_str = resp.to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                        body_str.len()
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                });
            }
        });

        Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            chain.chain_id().0
        ))
        .unwrap()
    }

    fn seed_fork_a_journal(
        dir: &std::path::Path,
        chain: Chain,
        base_blk: u64,
        tip_blk: u64,
    ) -> (IndexerStore, PoolSnapshot) {
        let store = IndexerStore::open(dir).unwrap();
        let make_snap = |blk: u64| {
            PoolSnapshot::new(
                PoolSnapshotHeader {
                    chain_id: chain.chain_id().0,
                    block_number: blk,
                    block_hash: B256Bytes::from(fork_hash(0xaa, blk)),
                    parent_hash: B256Bytes::from(fork_hash(0xaa, blk.saturating_sub(1))),
                    state_root: B256Bytes::from(B256::repeat_byte(0x22)),
                    timestamp: 1_700_000_000 + blk * 12,
                },
                Vec::new(),
                PoolGraphCsr::build(0, &[], Vec::new()).unwrap(),
                PoolBitmaps::default(),
            )
        };
        let _ = store.publish_snapshot(chain, make_snap(base_blk)).unwrap();

        for blk in base_blk..=tip_blk {
            let h = fork_hash(0xaa, blk);
            let p = fork_hash(0xaa, blk.saturating_sub(1));
            let hdr = BlockHeaderRecord {
                block_number: blk,
                block_hash: B256Bytes::from(h),
                parent_hash: B256Bytes::from(p),
                state_root: B256Bytes::from(B256::repeat_byte(0x22)),
                timestamp: 1_700_000_000 + blk * 12,
                base_fee_per_gas: 1_000_000_000,
            };
            let delta = ReversibleBlockDelta {
                block_number: blk,
                block_hash: B256Bytes::from(h),
                parent_hash: B256Bytes::from(p),
                uni_v2_deltas: Vec::new(),
                clmm_deltas: Vec::new(),
            };
            let aux = ReversibleAuxiliaryDelta {
                block_number: blk,
                block_hash: B256Bytes::from(h),
                aero_v2_deltas: Vec::new(),
                erc4626_deltas: Vec::new(),
                clmm_tick_net_deltas: Vec::new(),
                curve_ng_deltas: Vec::new(),
                balancer_deltas: Vec::new(),
                pendle_deltas: Vec::new(),
                extended_pool_deltas: Vec::new(),
                structural_swap: None,
            };
            store
                .append_block_delta_atomic(chain, hdr, &delta, &aux)
                .unwrap();
        }
        let tip_snap = make_snap(tip_blk);
        let _ = store.publish_snapshot(chain, tip_snap.clone()).unwrap();
        (store, tip_snap)
    }

    fn test_rpc_client(chain: Chain, url: Url) -> ErpcClient {
        let cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(chain, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        ErpcClient::new(cfg).unwrap()
    }

    #[tokio::test]
    async fn rollback_to_common_ancestor_shallow_caps_initial_wave_to_eight_rpcs() {
        let chain = Chain::EthereumMainnet;
        let controls = Arc::new(ReorgMockControls::new(1_059));
        let url = spawn_reorg_mock(chain, Arc::clone(&controls)).await;
        let client = test_rpc_client(chain, url);

        // 65 journaled blocks (1_000..=1_064), shallow reorg of depth 5 -> ancestor = 1_059.
        let tmp = tempfile::tempdir().unwrap();
        let (store, mut working) = seed_fork_a_journal(tmp.path(), chain, 1_000, 1_064);
        let engine = DeltaSyncEngine::new(
            &client,
            &store,
            DeltaSyncConfig {
                initial_log_chunk_size: 32,
                max_reorg_depth: 128,
            },
        );

        controls.reset_metrics();
        let report = engine
            .rollback_to_common_ancestor(chain, &mut working)
            .await
            .unwrap();
        assert_eq!(report.rolled_back_from_block, 1_064);
        assert_eq!(report.common_ancestor_block, 1_059);
        assert_eq!(report.common_ancestor_hash, fork_hash(0xaa, 1_059));
        assert_eq!(report.unwound_blocks, 5);
        assert_eq!(working.header.block_number, 1_059);
        assert!(
            controls.total_calls.load(Ordering::SeqCst) <= 8,
            "shallow rollback (D<=8) must issue <= 8 RPCs, observed {}",
            controls.total_calls.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn rollback_to_common_ancestor_deep_reorg_64_blocks_uses_concurrent_waves() {
        let chain = Chain::EthereumMainnet;
        let controls = Arc::new(ReorgMockControls::new(1_016));
        controls.delay_ms.store(6, Ordering::SeqCst);
        let url = spawn_reorg_mock(chain, Arc::clone(&controls)).await;
        let client = test_rpc_client(chain, url);

        // 81 journaled blocks (1_000..=1_080), deep reorg of depth 64 -> ancestor = 1_016.
        let tmp = tempfile::tempdir().unwrap();
        let (store, mut working) = seed_fork_a_journal(tmp.path(), chain, 1_000, 1_080);
        let engine = DeltaSyncEngine::new(
            &client,
            &store,
            DeltaSyncConfig {
                initial_log_chunk_size: 32,
                max_reorg_depth: 128,
            },
        );

        controls.reset_metrics();
        let report = engine
            .rollback_to_common_ancestor(chain, &mut working)
            .await
            .unwrap();
        assert_eq!(report.rolled_back_from_block, 1_080);
        assert_eq!(report.common_ancestor_block, 1_016);
        assert_eq!(report.common_ancestor_hash, fork_hash(0xaa, 1_016));
        assert_eq!(report.unwound_blocks, 64);
        assert_eq!(working.header.block_number, 1_016);
        assert!(
            controls.max_in_flight.load(Ordering::SeqCst) >= 4,
            "deep rollback must issue concurrent waves (>= 4 in flight), observed {}",
            controls.max_in_flight.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn rollback_to_common_ancestor_preserves_error_precedence_and_block_not_found() {
        let chain = Chain::EthereumMainnet;
        let controls = Arc::new(ReorgMockControls::new(1_018));
        let url = spawn_reorg_mock(chain, Arc::clone(&controls)).await;
        let client = test_rpc_client(chain, url);

        // Case 1: Higher block (1_018) matches while lower block (1_015) in the SAME 8-block wave
        //         returns an RPC error -> match MUST win (serial parity)!
        let tmp1 = tempfile::tempdir().unwrap();
        let (store1, mut working1) = seed_fork_a_journal(tmp1.path(), chain, 1_000, 1_020);
        let engine1 = DeltaSyncEngine::new(
            &client,
            &store1,
            DeltaSyncConfig {
                initial_log_chunk_size: 32,
                max_reorg_depth: 128,
            },
        );
        controls.fail_block.store(1_015, Ordering::SeqCst);
        let report = engine1
            .rollback_to_common_ancestor(chain, &mut working1)
            .await
            .unwrap();
        assert_eq!(report.common_ancestor_block, 1_018);
        assert_eq!(report.unwound_blocks, 2);

        // Case 2: Strictly higher block (1_019) returns an RPC error while lower block (1_018)
        //         matches -> MUST fail closed with IndexerError::Rpc (never skip higher error)!
        let tmp2 = tempfile::tempdir().unwrap();
        let (store2, mut working2) = seed_fork_a_journal(tmp2.path(), chain, 1_000, 1_020);
        let engine2 = DeltaSyncEngine::new(
            &client,
            &store2,
            DeltaSyncConfig {
                initial_log_chunk_size: 32,
                max_reorg_depth: 128,
            },
        );
        controls.fail_block.store(1_019, Ordering::SeqCst);
        let err = engine2
            .rollback_to_common_ancestor(chain, &mut working2)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                IndexerError::Rpc(hpm_rpc::RpcError::RpcCallFailed { .. })
            ),
            "error on higher block must fail closed, got {err:?}"
        );

        // Case 3: Shorter canonical fork (blocks 1_020 & 1_019 return BlockNotFound/null) skips
        //         missing canonical tips and still rolls back cleanly to 1_018.
        controls.fail_block.store(u64::MAX, Ordering::SeqCst);
        controls.not_found_above.store(1_018, Ordering::SeqCst);
        let report_short = engine2
            .rollback_to_common_ancestor(chain, &mut working2)
            .await
            .unwrap();
        assert_eq!(report_short.common_ancestor_block, 1_018);
        assert_eq!(report_short.unwound_blocks, 2);
    }

    #[tokio::test]
    async fn rollback_to_common_ancestor_skips_missing_journal_header_gaps_with_zero_rpcs() {
        let chain = Chain::EthereumMainnet;
        let controls = Arc::new(ReorgMockControls::new(1_004));
        let url = spawn_reorg_mock(chain, Arc::clone(&controls)).await;
        let client = test_rpc_client(chain, url);

        // Seed blocks 1_000..=1_006, close store, delete block 1_002 from `blocks` table to create
        // an interior journal gap inside `[min_search=878..=1_006]`, and reopen store!
        let tmp = tempfile::tempdir().unwrap();
        {
            let (_store, _snap) = seed_fork_a_journal(tmp.path(), chain, 1_000, 1_006);
        }
        {
            let db = redb::Database::open(tmp.path().join("index.redb")).unwrap();
            let blocks_table: TableDefinition<'static, (u64, u64), &'static [u8]> =
                TableDefinition::new("blocks");
            let wtxn = db.begin_write().unwrap();
            {
                let mut table = wtxn.open_table(blocks_table).unwrap();
                let _ = table.remove((chain.chain_id().0, 1_002)).unwrap();
            }
            wtxn.commit().unwrap();
        }

        let reopened = IndexerStore::open(tmp.path()).unwrap();
        let mut working = PoolSnapshot::clone(reopened.active_snapshot(chain).unwrap().as_ref());
        let engine = DeltaSyncEngine::new(
            &client,
            &reopened,
            DeltaSyncConfig {
                initial_log_chunk_size: 32,
                max_reorg_depth: 128,
            },
        );

        controls.reset_metrics();
        let report = engine
            .rollback_to_common_ancestor(chain, &mut working)
            .await
            .unwrap();
        assert_eq!(report.common_ancestor_block, 1_004);
        assert_eq!(report.unwound_blocks, 2);

        let probed = controls.probed_heights.lock().clone();
        assert!(
            !probed.contains(&1_002),
            "missing interior journal height 1_002 must never be probed via RPC: {probed:?}"
        );
        assert!(
            probed.iter().all(|&h| h >= 1_000),
            "missing heights below earliest journaled block must never be probed: {probed:?}"
        );
    }

    async fn serial_reference_find_common_ancestor(
        client: &ErpcClient,
        store: &IndexerStore,
        chain: Chain,
        local_tip: u64,
        min_search: u64,
    ) -> Result<Option<(u64, B256)>, IndexerError> {
        let mut cursor = local_tip;
        loop {
            if let Some(journal_hdr) = store.journal().block_header(chain, cursor)? {
                match client
                    .fetch_snapshot_header(chain, BlockNumberOrTag::Number(cursor))
                    .await
                {
                    Ok(canonical_hdr) => {
                        if canonical_hdr.block_number != journal_hdr.block_number {
                            return Err(IndexerError::Rpc(
                                hpm_rpc::RpcError::BlockContextMismatch {
                                    chain,
                                    block: journal_hdr.block_number,
                                    detail: "reorg ancestor header height mismatch",
                                },
                            ));
                        }
                        if canonical_hdr.block_hash == journal_hdr.block_hash.to_b256() {
                            return Ok(Some((cursor, canonical_hdr.block_hash)));
                        }
                    }
                    Err(hpm_rpc::RpcError::BlockNotFound { .. }) => {}
                    Err(err) => return Err(IndexerError::Rpc(err)),
                }
            }
            if cursor <= min_search || cursor == 0 {
                break;
            }
            cursor = cursor.saturating_sub(1);
        }
        Ok(None)
    }

    fn classify_ancestor_outcome(
        res: &Result<Option<(u64, B256)>, IndexerError>,
    ) -> Result<Option<(u64, B256)>, &'static str> {
        match res {
            Ok(v) => Ok(*v),
            Err(IndexerError::Rpc(hpm_rpc::RpcError::BlockContextMismatch { .. })) => {
                Err("block_context_mismatch")
            }
            Err(IndexerError::Rpc(hpm_rpc::RpcError::RpcCallFailed { .. })) => {
                Err("rpc_call_failed")
            }
            Err(_) => Err("other_error"),
        }
    }

    struct WideCase {
        label: &'static str,
        ancestor: u64,
        no_common: bool,
        not_found_above: u64,
        fail_block: u64,
        spoof_block: u64,
        expected: Result<Option<u64>, &'static str>,
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test across 1-block, wave-boundary, deep, genesis, missing, error, and spoofed-height scenarios"
    )]
    async fn find_common_ancestor_progressive_waves_match_serial_reference_across_deep_shallow_genesis_and_errors()
     {
        let chain = Chain::EthereumMainnet;
        let controls = Arc::new(ReorgMockControls::new(1_000));
        let url = spawn_reorg_mock(chain, Arc::clone(&controls)).await;
        let client = test_rpc_client(chain, url);

        // 1. Wide journal [1_000..=1_140]: 1-block reorg, wave boundaries (8, 9, 40, 41), deep
        //    reorgs (64, 128 at exact max_reorg_depth), beyond-depth (129 -> None), all-divergent,
        //    all-BlockNotFound, partial-BlockNotFound, RPC error above/below match, and spoofed
        //    header height mismatch.
        let tmp_wide = tempfile::tempdir().unwrap();
        let (store_wide, _snap_wide) = seed_fork_a_journal(tmp_wide.path(), chain, 1_000, 1_140);
        let engine_wide = DeltaSyncEngine::new(
            &client,
            &store_wide,
            DeltaSyncConfig {
                initial_log_chunk_size: 32,
                max_reorg_depth: 128,
            },
        );
        let tip = 1_140_u64;
        let min_search = tip.saturating_sub(128); // 1_012

        let wide_cases = [
            WideCase {
                label: "1_block_reorg",
                ancestor: 1_139,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: u64::MAX,
                spoof_block: u64::MAX,
                expected: Ok(Some(1_139)),
            },
            WideCase {
                label: "exact_wave1_tail_depth_7",
                ancestor: 1_133,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: u64::MAX,
                spoof_block: u64::MAX,
                expected: Ok(Some(1_133)),
            },
            WideCase {
                label: "wave2_first_slot_depth_8",
                ancestor: 1_132,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: u64::MAX,
                spoof_block: u64::MAX,
                expected: Ok(Some(1_132)),
            },
            WideCase {
                label: "wave2_tail_depth_39",
                ancestor: 1_101,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: u64::MAX,
                spoof_block: u64::MAX,
                expected: Ok(Some(1_101)),
            },
            WideCase {
                label: "wave3_first_slot_depth_40",
                ancestor: 1_100,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: u64::MAX,
                spoof_block: u64::MAX,
                expected: Ok(Some(1_100)),
            },
            WideCase {
                label: "deep_reorg_depth_64",
                ancestor: 1_076,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: u64::MAX,
                spoof_block: u64::MAX,
                expected: Ok(Some(1_076)),
            },
            WideCase {
                label: "exact_max_reorg_depth_128",
                ancestor: 1_012,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: u64::MAX,
                spoof_block: u64::MAX,
                expected: Ok(Some(1_012)),
            },
            WideCase {
                label: "beyond_max_reorg_depth_129",
                ancestor: 1_011,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: u64::MAX,
                spoof_block: u64::MAX,
                expected: Ok(None),
            },
            WideCase {
                label: "all_divergent_no_ancestor",
                ancestor: 0,
                no_common: true,
                not_found_above: u64::MAX,
                fail_block: u64::MAX,
                spoof_block: u64::MAX,
                expected: Ok(None),
            },
            WideCase {
                label: "all_missing_block_not_found",
                ancestor: 1_139,
                no_common: false,
                not_found_above: 1_000,
                fail_block: u64::MAX,
                spoof_block: u64::MAX,
                expected: Ok(None),
            },
            WideCase {
                label: "error_below_match_in_same_wave_match_wins",
                ancestor: 1_138,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: 1_135,
                spoof_block: u64::MAX,
                expected: Ok(Some(1_138)),
            },
            WideCase {
                label: "error_above_match_in_same_wave_fails_closed",
                ancestor: 1_136,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: 1_139,
                spoof_block: u64::MAX,
                expected: Err("rpc_call_failed"),
            },
            WideCase {
                label: "spoofed_header_height_fails_closed",
                ancestor: 1_138,
                no_common: false,
                not_found_above: u64::MAX,
                fail_block: u64::MAX,
                spoof_block: 1_138,
                expected: Err("block_context_mismatch"),
            },
        ];

        for case in wide_cases {
            controls.ancestor.store(case.ancestor, Ordering::SeqCst);
            controls
                .no_common_ancestor
                .store(case.no_common, Ordering::SeqCst);
            controls
                .not_found_above
                .store(case.not_found_above, Ordering::SeqCst);
            controls.fail_block.store(case.fail_block, Ordering::SeqCst);
            controls
                .spoof_height_block
                .store(case.spoof_block, Ordering::SeqCst);

            let concurrent = engine_wide
                .find_common_ancestor_in_journal(chain, tip, min_search)
                .await;
            let serial =
                serial_reference_find_common_ancestor(&client, &store_wide, chain, tip, min_search)
                    .await;

            assert_eq!(
                classify_ancestor_outcome(&concurrent),
                classify_ancestor_outcome(&serial),
                "{}: progressive concurrent search MUST match serial reference identically",
                case.label
            );
            assert_eq!(
                classify_ancestor_outcome(&concurrent).map(|opt| opt.map(|(h, _)| h)),
                case.expected,
                "{}: unexpected ancestor outcome",
                case.label
            );
        }

        // 2. Genesis boundary cases: journal rooted at block 0 (`[0..=0]` and `[0..=5]`).
        controls.not_found_above.store(u64::MAX, Ordering::SeqCst);
        controls.fail_block.store(u64::MAX, Ordering::SeqCst);
        controls
            .spoof_height_block
            .store(u64::MAX, Ordering::SeqCst);

        let tmp_g0 = tempfile::tempdir().unwrap();
        let (store_g0, _snap_g0) = seed_fork_a_journal(tmp_g0.path(), chain, 0, 0);
        let engine_g0 = DeltaSyncEngine::new(
            &client,
            &store_g0,
            DeltaSyncConfig {
                initial_log_chunk_size: 32,
                max_reorg_depth: 128,
            },
        );

        // 2a. local_tip = 0 matching genesis.
        controls.ancestor.store(0, Ordering::SeqCst);
        controls.no_common_ancestor.store(false, Ordering::SeqCst);
        let conc_g0_ok = engine_g0
            .find_common_ancestor_in_journal(chain, 0, 0)
            .await
            .unwrap();
        let ser_g0_ok = serial_reference_find_common_ancestor(&client, &store_g0, chain, 0, 0)
            .await
            .unwrap();
        assert_eq!(conc_g0_ok, Some((0, fork_hash(0xaa, 0))));
        assert_eq!(conc_g0_ok, ser_g0_ok);

        // 2b. local_tip = 0 divergent genesis -> Ok(None) (DeepReorgBeyondJournal).
        controls.no_common_ancestor.store(true, Ordering::SeqCst);
        let conc_g0_div = engine_g0
            .find_common_ancestor_in_journal(chain, 0, 0)
            .await
            .unwrap();
        let ser_g0_div = serial_reference_find_common_ancestor(&client, &store_g0, chain, 0, 0)
            .await
            .unwrap();
        assert_eq!(conc_g0_div, None);
        assert_eq!(conc_g0_div, ser_g0_div);

        // 2c. local_tip = 5 with min_search = 0 rolling all the way back to genesis block 0.
        let tmp_g5 = tempfile::tempdir().unwrap();
        let (store_g5, mut working_g5) = seed_fork_a_journal(tmp_g5.path(), chain, 0, 5);
        let engine_g5 = DeltaSyncEngine::new(
            &client,
            &store_g5,
            DeltaSyncConfig {
                initial_log_chunk_size: 32,
                max_reorg_depth: 128,
            },
        );
        controls.ancestor.store(0, Ordering::SeqCst);
        controls.no_common_ancestor.store(false, Ordering::SeqCst);
        let conc_g5 = engine_g5
            .find_common_ancestor_in_journal(chain, 5, 0)
            .await
            .unwrap();
        let ser_g5 = serial_reference_find_common_ancestor(&client, &store_g5, chain, 5, 0)
            .await
            .unwrap();
        assert_eq!(conc_g5, Some((0, fork_hash(0xaa, 0))));
        assert_eq!(conc_g5, ser_g5);

        let report_g5 = engine_g5
            .rollback_to_common_ancestor(chain, &mut working_g5)
            .await
            .unwrap();
        assert_eq!(report_g5.common_ancestor_block, 0);
        assert_eq!(report_g5.unwound_blocks, 5);
        assert_eq!(working_g5.header.block_number, 0);

        // 2d. local_tip = 0 divergent rollback fails closed with DeepReorgBeyondJournal.
        controls.no_common_ancestor.store(true, Ordering::SeqCst);
        let err_div_genesis = engine_g5
            .rollback_to_common_ancestor(chain, &mut working_g5)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err_div_genesis,
                IndexerError::DeepReorgBeyondJournal { local_tip: 0, .. }
            ),
            "divergent genesis rollback must fail closed with DeepReorgBeyondJournal, got {err_div_genesis:?}"
        );
    }
}
