//! Single-writer `ExEx` #2 indexing actor ([`ExExIndexerEngine`]) (`SPEC-15 §5.1–§5.4`, `ADR-030`).
//!
//! Orchestrates 3-channel extraction, 2-tier discovery, hybrid Tier-A/Tier-B `PoolSnapshot` v8
//! materialization, bridge and protocol indexing, single-transaction `redb` undo WAL commits
//! (`FinishedHeight` barrier), and crash-atomic snapshot + dual-lane `HPMX` publication.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes};
use hashbrown::{HashMap, HashSet};
use hpm_domain::{BlockRef, Chain};
use hpm_exex_core::{
    BlockStateDeltaHeader, BundleDiffView, CanonicalBlockFrame, CanonicalStateReader,
    ChainFeedEvent, CommittedBlockTransition, CommittedReceiptLog, DiscoveredEntityEvent,
    DiscoveredEntityKind, ExExCheckpoint, IndexerIpcEvent, ProtocolRiskSignal,
    PublishedSnapshotHeader, RiskSeverity, SentinelWatchlistSync, WatchlistAck,
};
use hpm_indexer::ReversibleAuxiliaryDelta;
use hpm_pool_state::{
    AddressBytes, B256Bytes, BlockHeaderRecord, PoolId, PoolKindTag, PoolSnapshot,
    PoolSnapshotHeader, ReversibleBlockDelta, VaultPauseState, apply_forward_delta,
    apply_reverse_deltas,
};
use hpm_sim::{
    BaseL1FeeConfig, ChainSimulator, CoWStateDelta, Evm2ReplaySession, LayeredOverlayDb,
    OfflineWitnessDb, OfflineWitnessSnapshot, SimStateRead, SimulationBlockMode, WitnessMissPolicy,
};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;

use crate::bridges::{BridgeStateIndexer, BridgeStateSnapshot};
use crate::discovery::{InitialLiquidity, UniversalDiscoveryEngine};
use crate::error::{ExExIndexerError, ExExIndexerWarning};
use crate::extract::{
    ExtractionWatchSets, MAX_CH3_TXS_PER_BLOCK, PriorOverlayProvider, ThreeChannelExtractor,
};
use crate::materialize::{
    CROSS_VERIFY_INTERVAL_BLOCKS, PoolSnapshotMutator, SlotDecoderRegistry, build_pool_addr_index,
};
use crate::protocols::{ProtocolRiskThresholds, ProtocolStateIndexer, ProtocolStateSnapshot};
use crate::publisher::{
    PoolValidationState, SnapshotDiskPolicy, SnapshotPublisher, SnapshotPublisherConfig,
};
use crate::wal::{
    DEFAULT_EXEX_UNDO_DEPTH, ExExSubsystemMetaSnapshot, ExExSubsystemStateSnapshot, ExExUndoWal,
    FinishedHeightBarrier, PoolBlockUndoRecord, WalBlockCommitInput, WalDurabilityPolicy,
    WalSubsystemDelta, WalSubsystemWrite, block_header_to_snapshot_header,
    snapshot_header_to_block_header,
};

/// Configuration for [`ExExIndexerEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExExIndexerConfig {
    /// Active EVM chain handled by this single-writer engine instance.
    pub chain: Chain,
    /// Filesystem path to the single-transaction `redb` undo WAL (`exex-indexer.redb`).
    pub wal_path: PathBuf,
    /// Crash-atomic `.rkyv` & dual-lane IPC publisher configuration.
    pub publisher: SnapshotPublisherConfig,
    /// Rolling reversible undo window in blocks (`DEFAULT_EXEX_UNDO_DEPTH = 256`).
    pub max_undo_depth: u64,
    /// Maximum Channel-3 selective `evm2` replayed transactions per block (`32`).
    pub max_ch3_txs_per_block: usize,
    /// Periodic Tier-A vs Tier-B cross-verification cadence in blocks (`1_000`).
    pub cross_verify_interval_blocks: u64,
    /// Thresholds governing oracle jump, staleness, and vault share-price risk alerts.
    pub protocol_risk_thresholds: ProtocolRiskThresholds,
    /// Whether to invoke Channel-3 selective `evm2` replay when a canonical state reader is
    /// attached (`true` in production).
    pub enable_channel3_replay: bool,
    /// `redb` WAL durability policy (defaults to [`WalDurabilityPolicy::Immediate`]; opt into
    /// [`WalDurabilityPolicy::GroupCommit`] via [`WalDurabilityPolicy::group_commit_catchup`] for
    /// historical catch-up/backfill).
    pub wal_durability_policy: WalDurabilityPolicy,
}

impl ExExIndexerConfig {
    /// Creates a canonical production configuration rooted inside `data_dir` for `chain`.
    #[must_use]
    pub fn new(chain: Chain, data_dir: impl AsRef<Path>) -> Self {
        let base = data_dir.as_ref();
        Self {
            chain,
            wal_path: base.join(format!("exex-indexer-{}.redb", chain.chain_id().0)),
            publisher: SnapshotPublisherConfig::new(base.join("snapshots")),
            max_undo_depth: DEFAULT_EXEX_UNDO_DEPTH,
            max_ch3_txs_per_block: MAX_CH3_TXS_PER_BLOCK,
            cross_verify_interval_blocks: CROSS_VERIFY_INTERVAL_BLOCKS,
            protocol_risk_thresholds: ProtocolRiskThresholds::default(),
            enable_channel3_replay: true,
            wal_durability_policy: WalDurabilityPolicy::default(),
        }
    }
}

/// Complete structured outcome returned by [`ExExIndexerEngine::process_event`] and
/// [`ExExIndexerEngine::process_committed_transitions`].
#[derive(Debug)]
pub struct IndexerStepOutcome {
    /// Safe canonical block height to emit via Reth `ExExEvent::FinishedHeight`.
    ///
    /// - `Some(height)` **ONLY** after a WAL commit succeeds with `Durability::Immediate` and
    ///   mints a [`crate::wal::FinishedHeightBarrier`] (preserving the highest durable barrier
    ///   reached mid-batch under `GroupCommit`, `D1-14`).
    /// - **ALWAYS `None`** on `CanonicalReverted`, `PreconfDelta`, and `PendingMempoolTx`!
    pub finished_height_to_emit: Option<u64>,
    /// Exact durable `(block_number, block_hash)` pair matching [`Self::finished_height_to_emit`]
    /// (`D1-14`), so Reth hosts never need to match the tip checkpoint to recover the durable hash.
    pub finished_block_to_emit: Option<(u64, B256)>,
    /// Latest durable [`ExExCheckpoint`] after processing this event.
    pub checkpoint: ExExCheckpoint,
    /// Latest published immutable snapshot header (present on canonical commit/revert/reorg).
    pub published_header: Option<PublishedSnapshotHeader>,
    /// Newly discovered entities emitted on `lane_id = 1`.
    pub discovered_entities: Vec<DiscoveredEntityEvent>,
    /// High-priority risk signals emitted on `lane_id = 0` (never dropped).
    pub risk_signals: Vec<ProtocolRiskSignal>,
    /// Non-blocking structured warnings (`W9250..=W9253`).
    pub warnings: Vec<ExExIndexerWarning>,
    /// Entity keys unwound during a `CanonicalReverted` or `CanonicalReorged` transition.
    pub reorged_entity_keys: Vec<B256Bytes>,
    /// Number of selective Channel-3 `evm2` traces executed during this event.
    pub ch3_traces_executed: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolIndexRollback {
    Preserve,
    Rebuild,
}

#[derive(Debug)]
struct SparePoolCatchupEntry {
    block_delta: ReversibleBlockDelta,
    aux_delta: ReversibleAuxiliaryDelta,
    next_header: PoolSnapshotHeader,
}

/// Single-writer `ExEx` #2 universal direct + deep-call discovery and state indexer engine
/// (`SPEC-15`, `ADR-030`).
///
/// Designed to be driven directly by isolated Reth `ExEx` host workspaces (`Wave P7-D2`:
/// `integrations/hpm-reth-{mainnet,base,op-reth}`) or `crates/hpm-nitro-adapter`, with zero Reth
/// types and zero `dyn` trait objects.
#[derive(Debug)]
pub struct ExExIndexerEngine {
    chain: Chain,
    enable_channel3_replay: bool,
    state_reader: Option<CanonicalStateReader>,
    wal: ExExUndoWal,
    publisher: Arc<SnapshotPublisher>,
    extractor: ThreeChannelExtractor,
    watch_sets: ExtractionWatchSets,
    discovery: UniversalDiscoveryEngine,
    decoders: SlotDecoderRegistry,
    bridges: BridgeStateIndexer,
    protocols: ProtocolStateIndexer,
    working_pools: Arc<PoolSnapshot>,
    spare_pools: Option<Arc<PoolSnapshot>>,
    pending_spare_deltas: Vec<SparePoolCatchupEntry>,
    working_bridges: Option<(u64, Arc<BridgeStateSnapshot>)>,
    spare_bridges: Option<(u64, Arc<BridgeStateSnapshot>)>,
    pending_spare_bridge_keys: PendingBridgeSpareKeys,
    working_protocols: Option<(u64, Arc<ProtocolStateSnapshot>)>,
    spare_protocols: Option<(u64, Arc<ProtocolStateSnapshot>)>,
    pending_spare_protocol_keys: PendingProtocolSpareKeys,
    pool_addr_index: HashMap<AddressBytes, (PoolKindTag, u32, PoolId)>,
    checkpoint: ExExCheckpoint,
    watchlist_revision: u64,
    last_persisted_subsystem_epochs: (u64, u64, u64),
    tracked_subsystem_epochs: (u64, u64, u64),
    last_persisted_disc_meta_epoch: u64,
    pending_full_subsystem_sync: bool,
    pending_subsystem_dirty: PendingSubsystemDirtyKeys,
}

impl Drop for ExExIndexerEngine {
    fn drop(&mut self) {
        let _ = self.flush_durable_block();
    }
}

impl ExExIndexerEngine {
    /// Opens (or cold-starts) the single-writer [`ExExIndexerEngine`] for `config.chain`.
    ///
    /// - Validates `initial_pools.validate_invariants()` (`E9205`) and chain parity (`E9003`).
    /// - On warm restart with an existing `redb` checkpoint, restores `working_pools` from the
    ///   checkpoint's crash-atomic `.rkyv` file AND restores persisted discovery, bridge, and
    ///   extended protocol state from `EXEX_SUBSYSTEM_STATE_TABLE` (`D1-05`) before staging and
    ///   activating the recovered snapshot.
    /// - On cold start, writes the baseline crash-atomic `.rkyv` snapshot, commits the genesis
    ///   checkpoint + initial subsystem state in `redb` (`Durability::Immediate`), pins the durable
    ///   snapshot path (`D1-06`), and activates readers.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError`] on invariant failure (`E9205`), bootstrap mismatch (`E9206`),
    /// chain mismatch (`E9003`), or WAL/I/O errors (`E9001`).
    pub fn open(
        config: ExExIndexerConfig,
        initial_pools: PoolSnapshot,
        state_reader: Option<CanonicalStateReader>,
    ) -> Result<Self, ExExIndexerError> {
        let chain = config.chain;
        let expected_cid = chain.chain_id().0;
        if initial_pools.header.chain_id != expected_cid {
            return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                chain,
                expected_block: initial_pools.header.block_number,
                observed_block: initial_pools.header.block_number,
                expected_parent: B256::ZERO,
                observed_parent: initial_pools.header.parent_hash.to_b256(),
            });
        }
        initial_pools
            .validate_invariants()
            .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;

        let wal = ExExUndoWal::open(&config.wal_path)?
            .with_max_undo_depth(config.max_undo_depth)
            .with_durability_policy(config.wal_durability_policy);
        let publisher = Arc::new(SnapshotPublisher::new(config.publisher)?);
        let extractor =
            ThreeChannelExtractor::new(chain).with_max_ch3_txs(config.max_ch3_txs_per_block);
        let mut watch_sets = ExtractionWatchSets::for_chain(chain);
        let mut discovery = UniversalDiscoveryEngine::for_chain(chain);
        let decoders = SlotDecoderRegistry::new()
            .with_cross_verify_interval(config.cross_verify_interval_blocks);
        let mut bridges = BridgeStateIndexer::for_chain(chain);
        let mut protocols = ProtocolStateIndexer::new(chain, config.protocol_risk_thresholds);

        let (working_pools, checkpoint) = recover_or_init_pools(
            chain,
            initial_pools,
            &wal,
            &publisher,
            &mut discovery,
            &mut bridges,
            &mut protocols,
            &mut watch_sets,
        )?;

        let pool_addr_index = build_pool_addr_index(&working_pools);
        seed_watch_sets_from_state(&mut watch_sets, &working_pools, &bridges, &protocols);
        watch_sets.rebuild_addr_flags();
        let watchlist_revision = checkpoint.watchlist_revision;
        let last_persisted_subsystem_epochs = (
            discovery.state_epoch(),
            bridges.state_epoch(),
            protocols.state_epoch(),
        );
        let last_persisted_disc_meta_epoch = discovery.meta_epoch();
        let pending_full_subsystem_sync = !wal.has_keyed_subsystem_state(chain)?;

        Ok(Self {
            chain,
            enable_channel3_replay: config.enable_channel3_replay,
            state_reader,
            wal,
            publisher,
            extractor,
            watch_sets,
            discovery,
            decoders,
            bridges,
            protocols,
            working_pools,
            spare_pools: None,
            pending_spare_deltas: Vec::new(),
            working_bridges: None,
            spare_bridges: None,
            pending_spare_bridge_keys: PendingBridgeSpareKeys::default(),
            working_protocols: None,
            spare_protocols: None,
            pending_spare_protocol_keys: PendingProtocolSpareKeys::default(),
            pool_addr_index,
            checkpoint,
            watchlist_revision,
            last_persisted_subsystem_epochs,
            tracked_subsystem_epochs: last_persisted_subsystem_epochs,
            last_persisted_disc_meta_epoch,
            pending_full_subsystem_sync,
            pending_subsystem_dirty: PendingSubsystemDirtyKeys::default(),
        })
    }

    #[inline]
    const fn current_subsystem_epochs(&self) -> (u64, u64, u64) {
        (
            self.discovery.state_epoch(),
            self.bridges.state_epoch(),
            self.protocols.state_epoch(),
        )
    }

    #[inline]
    const fn sync_tracked_subsystem_epochs(&mut self) {
        self.tracked_subsystem_epochs = self.current_subsystem_epochs();
    }

    fn detect_out_of_band_subsystem_mutations(&mut self) {
        let cur = self.current_subsystem_epochs();
        if cur != self.tracked_subsystem_epochs {
            self.pending_full_subsystem_sync = true;
            if cur.1 != self.tracked_subsystem_epochs.1 {
                self.spare_bridges = None;
                self.pending_spare_bridge_keys.clear();
            }
            if cur.2 != self.tracked_subsystem_epochs.2 {
                self.spare_protocols = None;
                self.pending_spare_protocol_keys.clear();
            }
            self.tracked_subsystem_epochs = cur;
        }
    }

    fn acquire_next_bridges_arc(
        &mut self,
        tip_block_number: u64,
        tip_block_hash: B256Bytes,
        batch_corridors: &[B256],
        batch_messages: &[B256],
    ) -> Arc<BridgeStateSnapshot> {
        let bridge_epoch = self.bridges.state_epoch();
        let taken = self.spare_bridges.take();
        if let Some((ep, mut spare)) = taken
            && let Some(spare_mut) = Arc::get_mut(&mut spare)
        {
            if ep == bridge_epoch && batch_corridors.is_empty() && batch_messages.is_empty() {
                spare_mut.block_number = tip_block_number;
                spare_mut.block_hash = tip_block_hash;
                self.pending_spare_bridge_keys.clear();
                return spare;
            }
            let total_keys = self
                .pending_spare_bridge_keys
                .total_len()
                .saturating_add(batch_corridors.len())
                .saturating_add(batch_messages.len());
            if total_keys <= MAX_SPARE_SUBSYSTEM_CATCHUP_KEYS {
                let mut corridors = core::mem::take(&mut self.pending_spare_bridge_keys.corridors);
                corridors.extend_from_slice(batch_corridors);
                let mut messages = core::mem::take(&mut self.pending_spare_bridge_keys.messages);
                messages.extend_from_slice(batch_messages);
                if self
                    .bridges
                    .catchup_snapshot_in_place(spare_mut, &corridors, &messages)
                {
                    spare_mut.block_number = tip_block_number;
                    spare_mut.block_hash = tip_block_hash;
                    return spare;
                }
            }
        }
        self.pending_spare_bridge_keys.clear();
        Arc::new(self.bridges.snapshot())
    }

    fn acquire_next_protocols_arc(
        &mut self,
        tip_block_number: u64,
        tip_block_hash: B256Bytes,
        batch_keys: &PendingProtocolSpareKeys,
    ) -> Arc<ProtocolStateSnapshot> {
        let protocol_epoch = self.protocols.state_epoch();
        let taken = self.spare_protocols.take();
        if let Some((ep, mut spare)) = taken
            && let Some(spare_mut) = Arc::get_mut(&mut spare)
        {
            if ep == protocol_epoch && batch_keys.is_empty() {
                spare_mut.block_number = tip_block_number;
                spare_mut.block_hash = tip_block_hash;
                self.pending_spare_protocol_keys.clear();
                return spare;
            }
            let total_keys = self
                .pending_spare_protocol_keys
                .total_len()
                .saturating_add(batch_keys.total_len());
            if total_keys <= MAX_SPARE_SUBSYSTEM_CATCHUP_KEYS {
                let mut lending = core::mem::take(&mut self.pending_spare_protocol_keys.lending);
                lending.extend_from_slice(&batch_keys.lending);
                let mut vaults = core::mem::take(&mut self.pending_spare_protocol_keys.vaults);
                vaults.extend_from_slice(&batch_keys.vaults);
                let mut gauges = core::mem::take(&mut self.pending_spare_protocol_keys.gauges);
                gauges.extend_from_slice(&batch_keys.gauges);
                let mut oracles = core::mem::take(&mut self.pending_spare_protocol_keys.oracles);
                oracles.extend_from_slice(&batch_keys.oracles);
                let mut timelocks =
                    core::mem::take(&mut self.pending_spare_protocol_keys.timelocks);
                timelocks.extend_from_slice(&batch_keys.timelocks);
                if self.protocols.catchup_snapshot_in_place(
                    spare_mut, &lending, &vaults, &gauges, &oracles, &timelocks,
                ) {
                    spare_mut.block_number = tip_block_number;
                    spare_mut.block_hash = tip_block_hash;
                    return spare;
                }
            }
        }
        self.pending_spare_protocol_keys.clear();
        Arc::new(self.protocols.snapshot())
    }

    fn flush_durable_block_internal(&mut self) -> Result<Option<(u64, B256)>, ExExIndexerError> {
        self.detect_out_of_band_subsystem_mutations();
        let cur_epochs = self.current_subsystem_epochs();
        let need_sub_write = self.pending_full_subsystem_sync
            || !self.pending_subsystem_dirty.is_empty()
            || cur_epochs != self.last_persisted_subsystem_epochs
            || self.discovery.meta_epoch() != self.last_persisted_disc_meta_epoch;
        let tip_num = self.checkpoint.block_number;
        let tip_hash = self.checkpoint.block_hash;

        let res = if need_sub_write {
            if self.pending_full_subsystem_sync {
                let full = build_subsystem_state_snapshot(
                    self.chain,
                    tip_num,
                    tip_hash,
                    &self.discovery,
                    &self.bridges,
                    &self.protocols,
                );
                let meta = build_subsystem_meta_snapshot(
                    self.chain,
                    tip_num,
                    tip_hash,
                    &self.discovery,
                    &self.bridges,
                    &self.protocols,
                );
                let write = WalSubsystemWrite::FullKeyed {
                    full: &full,
                    meta: &meta,
                };
                self.wal
                    .flush_durable_with_subsystem_write(self.chain, Some(&write))?
            } else {
                let delta = build_wal_subsystem_delta(
                    self.chain,
                    tip_num,
                    tip_hash,
                    &self.discovery,
                    &self.bridges,
                    &self.protocols,
                    &self.pending_subsystem_dirty,
                    None,
                );
                let write = WalSubsystemWrite::Incremental(&delta);
                self.wal
                    .flush_durable_with_subsystem_write(self.chain, Some(&write))?
            }
        } else {
            self.wal
                .flush_durable_with_subsystem_write(self.chain, None)?
        };

        if let Some((ckpt, barrier)) = res {
            self.checkpoint = ckpt;
            if need_sub_write {
                self.pending_subsystem_dirty.clear();
                self.pending_full_subsystem_sync = false;
                self.last_persisted_subsystem_epochs = cur_epochs;
                self.last_persisted_disc_meta_epoch = self.discovery.meta_epoch();
            }
            self.publisher
                .pin_durable_checkpoint_path(&self.checkpoint.rkyv_snapshot_file);
            self.publisher
                .pin_active_checkpoint_path(&self.checkpoint.rkyv_snapshot_file);
            return Ok(Some((barrier.block_number(), barrier.block_hash_b256())));
        }
        Ok(None)
    }

    /// Forces an explicit [`redb::Durability::Immediate`] `fdatasync` barrier on the underlying
    /// WAL (useful for flushing pending [`WalDurabilityPolicy::GroupCommit`] blocks before
    /// shutdown or checkpointing), returning the durable `FinishedHeight` if present.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on WAL storage failure.
    pub fn flush_durable(&mut self) -> Result<Option<u64>, ExExIndexerError> {
        Ok(self.flush_durable_block()?.map(|(num, _)| num))
    }

    /// Forces an explicit [`redb::Durability::Immediate`] `fdatasync` barrier on the underlying
    /// WAL, pinning the newly durable checkpoint snapshot path (`D1-06`) and returning the exact
    /// durable `(block_number, block_hash)` pair (`D1-14`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on WAL storage failure.
    pub fn flush_durable_block(&mut self) -> Result<Option<(u64, B256)>, ExExIndexerError> {
        self.flush_durable_block_internal()
    }

    /// Returns the active [`Chain`] owned by this engine.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// Returns the latest durably committed [`ExExCheckpoint`].
    #[must_use]
    pub const fn checkpoint(&self) -> &ExExCheckpoint {
        &self.checkpoint
    }

    /// Returns the shared [`SnapshotPublisher`] for wiring in-process consumers or
    /// [`crate::publisher::IndexerUdsServer`].
    #[must_use]
    pub const fn publisher(&self) -> &Arc<SnapshotPublisher> {
        &self.publisher
    }

    /// Returns a reference to the underlying [`ExExUndoWal`].
    #[must_use]
    pub const fn wal(&self) -> &ExExUndoWal {
        &self.wal
    }

    /// Returns a read-only view of the current canonical [`PoolSnapshot`] v8.
    #[must_use]
    pub fn working_pools(&self) -> &PoolSnapshot {
        &self.working_pools
    }

    /// Replaces or clears the active [`CanonicalStateReader`] (called by Reth `ExEx` hosts when
    /// pinning a new `MdbxSnapshotHandle` per block notification, `TMPO19-24`).
    pub fn set_state_reader(&mut self, reader: Option<CanonicalStateReader>) {
        if let Some(prev) = &self.state_reader {
            prev.clear_cache();
        }
        self.state_reader = reader;
    }

    /// Returns a reference to the active [`CanonicalStateReader`], if attached.
    #[must_use]
    pub const fn state_reader(&self) -> Option<&CanonicalStateReader> {
        self.state_reader.as_ref()
    }

    /// Returns a reference to the [`UniversalDiscoveryEngine`].
    #[must_use]
    pub const fn discovery(&self) -> &UniversalDiscoveryEngine {
        &self.discovery
    }

    /// Returns a mutable reference to the [`UniversalDiscoveryEngine`] (for pinning registries,
    /// allowlisted Uniswap v4 hooks, or custom factories at startup).
    pub const fn discovery_mut(&mut self) -> &mut UniversalDiscoveryEngine {
        &mut self.discovery
    }

    /// Returns a reference to the codehash-pinned [`SlotDecoderRegistry`].
    #[must_use]
    pub const fn decoders(&self) -> &SlotDecoderRegistry {
        &self.decoders
    }

    /// Returns a mutable reference to the [`SlotDecoderRegistry`].
    pub const fn decoders_mut(&mut self) -> &mut SlotDecoderRegistry {
        &mut self.decoders
    }

    /// Returns a reference to the [`BridgeStateIndexer`].
    #[must_use]
    pub const fn bridges(&self) -> &BridgeStateIndexer {
        &self.bridges
    }

    /// Returns a mutable reference to the [`BridgeStateIndexer`].
    pub const fn bridges_mut(&mut self) -> &mut BridgeStateIndexer {
        &mut self.bridges
    }

    /// Returns a reference to the [`ProtocolStateIndexer`].
    #[must_use]
    pub const fn protocols(&self) -> &ProtocolStateIndexer {
        &self.protocols
    }

    /// Returns a mutable reference to the [`ProtocolStateIndexer`].
    pub const fn protocols_mut(&mut self) -> &mut ProtocolStateIndexer {
        &mut self.protocols
    }

    /// Returns a reference to the active [`ExtractionWatchSets`].
    #[must_use]
    pub const fn watch_sets(&self) -> &ExtractionWatchSets {
        &self.watch_sets
    }

    /// Returns a mutable reference to the active [`ExtractionWatchSets`].
    pub const fn watch_sets_mut(&mut self) -> &mut ExtractionWatchSets {
        &mut self.watch_sets
    }

    /// Verifies that the engine's current canonical state root matches the local execution node's
    /// expected bootstrap root at `expected_block_number` (`E9206`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::BackfillBootstrapStateRootMismatch`] (`E9206`) on height or
    /// state-root divergence.
    pub fn verify_bootstrap_state_root(
        &self,
        expected_block_number: u64,
        expected_state_root: B256,
    ) -> Result<(), ExExIndexerError> {
        let observed_root = self.working_pools.header.state_root.to_b256();
        if self.working_pools.header.block_number != expected_block_number
            || observed_root != expected_state_root
        {
            return Err(ExExIndexerError::BackfillBootstrapStateRootMismatch {
                chain: self.chain,
                block_number: expected_block_number,
                expected: expected_state_root,
                observed: observed_root,
            });
        }
        Ok(())
    }

    /// Applies an incoming [`SentinelWatchlistSync`] (`lane_id = 2`) from `ExEx` #1, updates
    /// [`ExtractionWatchSets`], durably persists `watchlist_revision` in `redb`, and broadcasts
    /// [`IndexerIpcEvent::WatchlistAck`] on high-priority `lane_id = 0` (`SPEC-15 §5.4`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::OverlayPinContinuityMismatch`] (`E9003`) if `sync.chain_id`
    /// disagrees with this engine's chain, or [`ExExIndexerError::WalOrCheckpointCorrupt`]
    /// (`E9001`) if WAL persistence fails.
    pub fn apply_watchlist_sync(
        &mut self,
        sync: &SentinelWatchlistSync,
    ) -> Result<WatchlistAck, ExExIndexerError> {
        if sync.chain_id != self.chain.chain_id().0 {
            return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                chain: self.chain,
                expected_block: self.checkpoint.block_number,
                observed_block: self.checkpoint.block_number,
                expected_parent: self.checkpoint.block_hash.to_b256(),
                observed_parent: B256::ZERO,
            });
        }
        self.watch_sets.apply_watchlist_sync(sync);
        self.watchlist_revision = self.watchlist_revision.max(sync.watchlist_revision);
        self.detect_out_of_band_subsystem_mutations();
        let cur_epochs = self.current_subsystem_epochs();
        let need_sub_write = self.pending_full_subsystem_sync
            || !self.pending_subsystem_dirty.is_empty()
            || cur_epochs != self.last_persisted_subsystem_epochs
            || self.discovery.meta_epoch() != self.last_persisted_disc_meta_epoch;
        let tip_num = self.checkpoint.block_number;
        let tip_hash = self.checkpoint.block_hash;
        let updated_ckpt = if need_sub_write {
            if self.pending_full_subsystem_sync {
                let full = build_subsystem_state_snapshot(
                    self.chain,
                    tip_num,
                    tip_hash,
                    &self.discovery,
                    &self.bridges,
                    &self.protocols,
                );
                let meta = build_subsystem_meta_snapshot(
                    self.chain,
                    tip_num,
                    tip_hash,
                    &self.discovery,
                    &self.bridges,
                    &self.protocols,
                );
                let write = WalSubsystemWrite::FullKeyed {
                    full: &full,
                    meta: &meta,
                };
                self.wal.persist_watchlist_revision_with_subsystem_write(
                    self.chain,
                    self.watchlist_revision,
                    Some(&write),
                )?
            } else {
                let delta = build_wal_subsystem_delta(
                    self.chain,
                    tip_num,
                    tip_hash,
                    &self.discovery,
                    &self.bridges,
                    &self.protocols,
                    &self.pending_subsystem_dirty,
                    None,
                );
                let write = WalSubsystemWrite::Incremental(&delta);
                self.wal.persist_watchlist_revision_with_subsystem_write(
                    self.chain,
                    self.watchlist_revision,
                    Some(&write),
                )?
            }
        } else {
            self.wal.persist_watchlist_revision_with_subsystem_write(
                self.chain,
                self.watchlist_revision,
                None,
            )?
        };
        self.checkpoint = updated_ckpt;
        if need_sub_write {
            self.pending_subsystem_dirty.clear();
            self.pending_full_subsystem_sync = false;
            self.last_persisted_subsystem_epochs = cur_epochs;
            self.last_persisted_disc_meta_epoch = self.discovery.meta_epoch();
        }

        let ack = WatchlistAck {
            chain_id: sync.chain_id,
            revision: self.watchlist_revision,
        };
        let _ = self
            .publisher
            .broadcast_event(&Arc::new(IndexerIpcEvent::from(ack)));
        Ok(ack)
    }

    /// Processes a single normalized [`ChainFeedEvent`] sequentially through the single-writer
    /// `ExEx` #2 indexing pipeline (`SPEC-15 §5.1–§5.4`).
    ///
    /// # Errors
    ///
    /// Fails closed on chain/parent continuity errors (`E9003`), excessive reorg depth (`E9002`),
    /// missing undo records (`E9204`), `PoolSnapshot` v8 invariant violations (`E9205`), or WAL
    /// corruption (`E9001`).
    pub fn process_event(
        &mut self,
        event: ChainFeedEvent,
    ) -> Result<IndexerStepOutcome, ExExIndexerError> {
        if event.chain() != self.chain {
            return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                chain: self.chain,
                expected_block: self.checkpoint.block_number,
                observed_block: self.checkpoint.block_number,
                expected_parent: self.checkpoint.block_hash.to_b256(),
                observed_parent: B256::ZERO,
            });
        }

        match event {
            ChainFeedEvent::PreconfDelta { .. } | ChainFeedEvent::PendingMempoolTx { .. } => {
                // Preconf / mempool events never touch the canonical WAL or FinishedHeight!
                Ok(self.empty_step_outcome())
            }
            ChainFeedEvent::CanonicalCommitted { blocks, diff, .. } => {
                self.process_committed_batch(&blocks, &diff)
            }
            ChainFeedEvent::CanonicalReverted { reverted_to, .. } => {
                self.process_revert_only(reverted_to)
            }
            ChainFeedEvent::CanonicalReorged {
                reverted_blocks,
                committed_blocks,
                new_diff,
                ..
            } => self.process_reorg(&reverted_blocks, &committed_blocks, &new_diff),
        }
    }

    /// Commits a multi-block sequence where every block carries its OWN exact pre/post
    /// [`BundleDiffView`] (`D1-03`), carrying forward a cumulative [`CoWStateDelta`] overlay so
    /// each block has exact intermediate state, exact per-block undo records, and exact Channel-3
    /// pre-state!
    ///
    /// Under [`WalDurabilityPolicy::GroupCommit`], preserves the highest durable
    /// `(block_number, block_hash)` barrier achieved anywhere in the batch (`D1-14`).
    ///
    /// # Errors
    ///
    /// Fails closed on chain/parent continuity errors (`E9003`), materialization errors, invariant
    /// violations (`E9205`), or WAL failures (`E9001`).
    pub fn process_committed_transitions(
        &mut self,
        transitions: &[CommittedBlockTransition],
    ) -> Result<IndexerStepOutcome, ExExIndexerError> {
        let mut combined = self.empty_step_outcome();
        if transitions.is_empty() {
            return Ok(combined);
        }

        // Fast-path multi-block Immediate WAL batch commit: collapses K separate Durability::Immediate
        // redb write transactions (K fsyncs) + K spare-pool catchup cycles + double CoWStateDelta
        // conversions into ONE atomic ACID WAL commit & tip publication while preserving identical
        // per-block undo records (`D1-03`), custom watchlists on rollback, and fail-closed rollback (`D1-13`).
        if transitions.len() > 1
            && matches!(self.wal.durability_policy(), WalDurabilityPolicy::Immediate)
        {
            return self.process_committed_transitions_batched_immediate(transitions);
        }

        let mut prior_overlay = LazyPriorOverlay::new();
        let last_idx = transitions.len().saturating_sub(1);
        for (idx, transition) in transitions.iter().enumerate() {
            if transition.frame.header.chain != self.chain {
                return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                    chain: self.chain,
                    expected_block: self.checkpoint.block_number,
                    observed_block: transition.frame.header.number,
                    expected_parent: self.checkpoint.block_hash.to_b256(),
                    observed_parent: transition.frame.header.parent_hash,
                });
            }
            let (step, built_overlay) = self.apply_committed_block_with_lazy_overlay(
                &transition.frame,
                &transition.diff,
                &mut prior_overlay,
            )?;
            // Carry forward this block's committed state diff lazily ONLY when another block
            // follows in the same batch (avoids O(diffs) CoWStateDelta builds on Tier-A bursts!).
            if idx < last_idx {
                prior_overlay.push_diff(&transition.diff, built_overlay, &self.pool_addr_index);
            }
            accumulate_step_outcome(&mut combined, step);
        }
        Ok(combined)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "batched multi-block Immediate WAL pipeline preserving per-block undo records, cadence checkpoints, custom watchlist entries, and full fail-closed rollback"
    )]
    fn process_committed_transitions_batched_immediate(
        &mut self,
        transitions: &[CommittedBlockTransition],
    ) -> Result<IndexerStepOutcome, ExExIndexerError> {
        struct StagedBatchBlock {
            header_record: BlockHeaderRecord,
            pool_undo: PoolBlockUndoRecord,
            aux_delta: ReversibleAuxiliaryDelta,
            touched_pool_ids: Vec<u32>,
            next_snapshot_header: PoolSnapshotHeader,
            discovery_undo: crate::discovery::DiscoveryBlockUndo,
            bridge_undo: crate::bridges::BridgeBlockUndo,
            protocol_undo: crate::protocols::ProtocolBlockUndo,
        }

        let mut combined = self.empty_step_outcome();
        let cadence = self
            .publisher
            .config()
            .rkyv_checkpoint_cadence_blocks
            .max(1);
        let last_idx = transitions.len().saturating_sub(1);
        let mut prior_overlay = LazyPriorOverlay::new();

        let mut cursor = 0usize;
        while cursor < transitions.len() {
            // If a single block remains or the next block is at generation 0 (forced initial disk
            // write), execute directly via the single-block path.
            if cursor == last_idx || self.publisher.current_generation() == 0 {
                let Some(transition) = transitions.get(cursor) else {
                    break;
                };
                if transition.frame.header.chain != self.chain {
                    return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                        chain: self.chain,
                        expected_block: self.checkpoint.block_number,
                        observed_block: transition.frame.header.number,
                        expected_parent: self.checkpoint.block_hash.to_b256(),
                        observed_parent: transition.frame.header.parent_hash,
                    });
                }
                let (step, built_overlay) = self.apply_committed_block_with_lazy_overlay(
                    &transition.frame,
                    &transition.diff,
                    &mut prior_overlay,
                )?;
                if cursor < last_idx {
                    prior_overlay.push_diff(&transition.diff, built_overlay, &self.pool_addr_index);
                }
                accumulate_step_outcome(&mut combined, step);
                cursor = cursor.saturating_add(1);
                continue;
            }

            self.detect_out_of_band_subsystem_mutations();

            // Acquire working PoolSnapshot copy ONCE for this contiguous non-structural run.
            let mut next_pools_arc = if let Some(mut spare) = self.spare_pools.take() {
                if let Some(spare_mut) = Arc::get_mut(&mut spare) {
                    for entry in self.pending_spare_deltas.drain(..) {
                        apply_forward_delta(spare_mut, &entry.block_delta)?;
                        forward_aux_delta_onto_snapshot(spare_mut, &entry.aux_delta)?;
                        spare_mut.header = entry.next_header;
                    }
                    spare
                } else {
                    self.pending_spare_deltas.clear();
                    Arc::clone(&self.working_pools)
                }
            } else {
                self.pending_spare_deltas.clear();
                Arc::clone(&self.working_pools)
            };

            let mut staged_blocks: Vec<StagedBatchBlock> =
                Vec::with_capacity(transitions.len().saturating_sub(cursor));
            let mut watch_set_undo: Vec<(WatchSetBucket, Address)> = Vec::new();
            let mut batch_discovered_events = Vec::new();
            let mut batch_risk_signals = Vec::new();
            let mut batch_warnings = Vec::new();
            let mut batch_ch3_traces: usize = 0;
            let mut batch_digest_hasher = blake3::Hasher::new();
            let mut batch_dirty = PendingSubsystemDirtyKeys::default();
            let mut batch_bridge_spare = PendingBridgeSpareKeys::default();
            let mut batch_proto_spare = PendingProtocolSpareKeys::default();

            let mut expected_block =
                self.checkpoint.block_number.checked_add(1).ok_or_else(|| {
                    ExExIndexerError::WalOrCheckpointCorrupt(
                        "checkpoint block_number overflow".to_owned(),
                    )
                })?;
            let mut expected_parent = self.checkpoint.block_hash.to_b256();
            let mut structural_stop_idx: Option<usize> = None;

            let mut run_err: Option<ExExIndexerError> = None;
            let mut idx = cursor;
            while let Some(transition) = transitions.get(idx) {
                let frame = &transition.frame;
                let diff = &transition.diff;
                let block_number = frame.header.number;

                if frame.header.chain != self.chain
                    || block_number != expected_block
                    || frame.header.parent_hash != expected_parent
                {
                    run_err = Some(ExExIndexerError::OverlayPinContinuityMismatch {
                        chain: self.chain,
                        expected_block,
                        observed_block: block_number,
                        expected_parent,
                        observed_parent: frame.header.parent_hash,
                    });
                    break;
                }

                let ch3_reader = if self.enable_channel3_replay {
                    self.state_reader.as_ref()
                } else {
                    None
                };
                let mut extracted = match self.extractor.extract_block_with_lazy_overlay(
                    frame,
                    diff,
                    &self.watch_sets,
                    ch3_reader,
                    &mut prior_overlay,
                ) {
                    Ok(ext) => ext,
                    Err(err) => {
                        run_err = Some(err);
                        break;
                    }
                };
                let mut discovery_outcome = match self.discovery.process_block(
                    frame,
                    diff,
                    &extracted,
                    self.state_reader.as_ref(),
                ) {
                    Ok(out) => out,
                    Err(err) => {
                        run_err = Some(err);
                        break;
                    }
                };

                let mut block_overlay: Option<CoWStateDelta> = None;
                let has_amm_candidate = PoolSnapshotMutator::has_admissible_amm_candidate(
                    &discovery_outcome.records,
                    &self.pool_addr_index,
                );
                let has_structural_amm_admission = if has_amm_candidate {
                    let overlay = block_overlay.get_or_insert_with(|| diff.to_cow_state_delta());
                    let prior_ref = prior_overlay.ensure_materialized();
                    hydrate_discovered_amm_records_with_reader(
                        self.state_reader.as_ref(),
                        prior_ref,
                        overlay,
                        &next_pools_arc,
                        frame,
                        &mut discovery_outcome.records,
                    );
                    PoolSnapshotMutator::has_resolved_admissible_amm_pool(
                        &next_pools_arc,
                        &discovery_outcome.records,
                        &self.pool_addr_index,
                    )
                } else {
                    false
                };
                if has_structural_amm_admission {
                    // Revert this block's discovery mutation, flush preceding non-structural blocks
                    // atomically, then run this structural block through the full single-block path
                    // (without leaking its warnings, risk signals, or CH3 trace count into the
                    // preceding batch!).
                    let _ = self.discovery.apply_undo(&discovery_outcome.undo);
                    self.sync_tracked_subsystem_epochs();
                    structural_stop_idx = Some(idx);
                    break;
                }

                batch_ch3_traces = batch_ch3_traces.saturating_add(extracted.ch3_traces.len());
                batch_warnings.append(&mut extracted.warnings);
                for sig in core::mem::take(&mut extracted.risk_signals) {
                    push_unique_risk(&mut batch_risk_signals, sig);
                }

                for mutation in &extracted.ch2.proxy_slot_mutations {
                    self.decoders.invalidate_address(mutation.address);
                    for &child in self.discovery.beacon_children(mutation.address) {
                        self.decoders.invalidate_address(child);
                    }
                }

                batch_warnings.extend(discovery_outcome.warnings);
                for sig in discovery_outcome.risk_signals {
                    push_unique_risk(&mut batch_risk_signals, sig);
                }

                let next_pools = Arc::make_mut(&mut next_pools_arc);
                let prev_header = next_pools.header;
                let mut block_delta = ReversibleBlockDelta {
                    block_number,
                    block_hash: B256Bytes::from(frame.header.hash),
                    parent_hash: B256Bytes::from(frame.header.parent_hash),
                    uni_v2_deltas: Vec::new(),
                    clmm_deltas: Vec::new(),
                };
                let mut aux_delta = ReversibleAuxiliaryDelta {
                    block_number,
                    block_hash: B256Bytes::from(frame.header.hash),
                    aero_v2_deltas: Vec::new(),
                    erc4626_deltas: Vec::new(),
                    clmm_tick_net_deltas: Vec::new(),
                    curve_ng_deltas: Vec::new(),
                    balancer_deltas: Vec::new(),
                    pendle_deltas: Vec::new(),
                    extended_pool_deltas: Vec::new(),
                    structural_swap: None,
                };
                let mut touched_pool_ids = Vec::new();

                let pool_step_result: Result<PoolSnapshotHeader, ExExIndexerError> = (|| {
                    let (touched_pools, touched_storage) =
                        collect_touched_pools_with_tier_a_storage(
                            diff,
                            &extracted,
                            &self.pool_addr_index,
                        );
                    if !touched_pools.is_empty() {
                        if let Some(reader) = self.state_reader.as_ref() {
                            materialize_touched_pools_for_block(
                                reader,
                                &mut prior_overlay,
                                &mut block_overlay,
                                diff,
                                &touched_pools,
                                touched_storage,
                                &self.pool_addr_index,
                                &mut self.decoders,
                                &self.discovery,
                                &self.protocols,
                                next_pools,
                                frame,
                                &mut block_delta,
                                &mut aux_delta,
                                &mut touched_pool_ids,
                            )?;
                        } else {
                            let fallback_base = OfflineWitnessDb::new(
                                OfflineWitnessSnapshot::new(),
                                WitnessMissPolicy::AllowEmptyAccountLookup,
                            );
                            materialize_touched_pools_for_block(
                                &fallback_base,
                                &mut prior_overlay,
                                &mut block_overlay,
                                diff,
                                &touched_pools,
                                touched_storage,
                                &self.pool_addr_index,
                                &mut self.decoders,
                                &self.discovery,
                                &self.protocols,
                                next_pools,
                                frame,
                                &mut block_delta,
                                &mut aux_delta,
                                &mut touched_pool_ids,
                            )?;
                        }
                    }

                    let next_snapshot_header = PoolSnapshotHeader::from_block_ref(frame.header);
                    let touched_pids: Vec<PoolId> =
                        touched_pool_ids.iter().copied().map(PoolId).collect();
                    PoolSnapshotMutator::finalize_and_validate_incremental(
                        next_pools,
                        next_snapshot_header,
                        &touched_pids,
                    )?;
                    Ok(next_snapshot_header)
                })(
                );

                let next_snapshot_header = match pool_step_result {
                    Ok(hdr) => hdr,
                    Err(err) => {
                        let _ = self.discovery.apply_undo(&discovery_outcome.undo);
                        self.sync_tracked_subsystem_epochs();
                        run_err = Some(err);
                        break;
                    }
                };

                let watch_undo_mark = watch_set_undo.len();
                if !discovery_outcome.records.is_empty() {
                    for (_key, rec) in &discovery_outcome.records {
                        watch_discovered_entity_recorded(
                            &mut self.watch_sets,
                            &rec.entity,
                            &mut watch_set_undo,
                        );
                    }
                }
                batch_discovered_events.extend(discovery_outcome.events);

                let bridge_outcome = self.bridges.process_block(frame, diff, &extracted);
                for sig in bridge_outcome.risk_signals {
                    push_unique_risk(&mut batch_risk_signals, sig);
                }

                let protocol_outcome = self.protocols.process_block(frame, diff, &extracted);
                for sig in protocol_outcome.risk_signals {
                    push_unique_risk(&mut batch_risk_signals, sig);
                }

                let aux_delta_rkyv = match rkyv::to_bytes::<RkyvError>(&aux_delta) {
                    Ok(bytes) => bytes.into_vec(),
                    Err(err) => {
                        rollback_watch_set_insertions(
                            &mut self.watch_sets,
                            &watch_set_undo,
                            watch_undo_mark,
                        );
                        watch_set_undo.truncate(watch_undo_mark);
                        self.rollback_uncommitted_subsystems(
                            &discovery_outcome.undo,
                            &bridge_outcome.undo,
                            &protocol_outcome.undo,
                            PoolIndexRollback::Preserve,
                        );
                        run_err = Some(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                            "serialize aux_delta: {err}"
                        )));
                        break;
                    }
                };
                let block_digest = compute_fast_delta_digest(&block_delta, &aux_delta_rkyv);
                batch_digest_hasher.update(&block_digest);

                batch_dirty.record_undos(
                    &discovery_outcome.undo,
                    &bridge_outcome.undo,
                    &protocol_outcome.undo,
                );
                batch_bridge_spare.record_undo(&bridge_outcome.undo);
                batch_proto_spare.record_undo(&protocol_outcome.undo);

                if idx < last_idx {
                    prior_overlay.push_diff(diff, block_overlay, &self.pool_addr_index);
                }

                let header_record = BlockHeaderRecord {
                    block_number,
                    block_hash: B256Bytes::from(frame.header.hash),
                    parent_hash: B256Bytes::from(frame.header.parent_hash),
                    state_root: B256Bytes::from(frame.header.state_root),
                    timestamp: frame.header.timestamp,
                    base_fee_per_gas: frame.base_fee_per_gas,
                };
                let pool_undo = PoolBlockUndoRecord {
                    block_delta,
                    aux_delta_rkyv,
                    prev_header,
                    pre_block_snapshot_rkyv: None,
                };
                staged_blocks.push(StagedBatchBlock {
                    header_record,
                    pool_undo,
                    aux_delta,
                    touched_pool_ids,
                    next_snapshot_header,
                    discovery_undo: discovery_outcome.undo,
                    bridge_undo: bridge_outcome.undo,
                    protocol_undo: protocol_outcome.undo,
                });

                expected_block = block_number.saturating_add(1);
                expected_parent = frame.header.hash;
                idx = idx.saturating_add(1);

                // Stop the batch right at a cadence disk-checkpoint boundary so the cadence `.rkyv`
                // snapshot is written cleanly at its exact height.
                if block_number.rem_euclid(cadence) == 0 {
                    break;
                }
            }

            if let Some(err) = run_err {
                for blk in staged_blocks.iter().rev() {
                    self.rollback_uncommitted_subsystems(
                        &blk.discovery_undo,
                        &blk.bridge_undo,
                        &blk.protocol_undo,
                        PoolIndexRollback::Preserve,
                    );
                }
                // Surgically undo ONLY newly discovered watch entries from this uncommitted batch,
                // preserving all custom entries added via `apply_watchlist_sync` or `watch_sets_mut`.
                rollback_watch_set_insertions(&mut self.watch_sets, &watch_set_undo, 0);
                return Err(err);
            }

            if !staged_blocks.is_empty() {
                let Some(tip_blk) = staged_blocks.last() else {
                    return Err(ExExIndexerError::WalOrCheckpointCorrupt(
                        "empty staged batch".to_owned(),
                    ));
                };
                let tip_block_number = tip_blk.header_record.block_number;
                let tip_block_hash = tip_blk.header_record.block_hash;

                let bridge_epoch = self.bridges.state_epoch();
                let next_bridges_arc = self.acquire_next_bridges_arc(
                    tip_block_number,
                    tip_block_hash,
                    &batch_bridge_spare.corridors,
                    &batch_bridge_spare.messages,
                );
                let protocol_epoch = self.protocols.state_epoch();
                let next_protocols_arc = self.acquire_next_protocols_arc(
                    tip_block_number,
                    tip_block_hash,
                    &batch_proto_spare,
                );

                let batch_digest = batch_digest_hasher.finalize();
                let staged = match self.publisher.stage_publication_with_delta_digest(
                    self.chain,
                    Arc::clone(&next_pools_arc),
                    Arc::clone(&next_bridges_arc),
                    Arc::clone(&next_protocols_arc),
                    SnapshotDiskPolicy::OnCadence,
                    PoolValidationState::Validated,
                    Some(batch_digest.as_bytes()),
                ) {
                    Ok(s) => s,
                    Err(err) => {
                        for blk in staged_blocks.iter().rev() {
                            self.rollback_uncommitted_subsystems(
                                &blk.discovery_undo,
                                &blk.bridge_undo,
                                &blk.protocol_undo,
                                PoolIndexRollback::Preserve,
                            );
                        }
                        rollback_watch_set_insertions(&mut self.watch_sets, &watch_set_undo, 0);
                        return Err(err);
                    }
                };

                let current_subsystem_epochs = self.current_subsystem_epochs();
                let need_sub_write = self.pending_full_subsystem_sync
                    || !self.pending_subsystem_dirty.is_empty()
                    || !batch_dirty.is_empty()
                    || current_subsystem_epochs != self.last_persisted_subsystem_epochs
                    || self.discovery.meta_epoch() != self.last_persisted_disc_meta_epoch;

                let rkyv_path = staged.header().rkyv_snapshot_path.as_str();
                let wal_inputs: Vec<WalBlockCommitInput<'_>> = staged_blocks
                    .iter()
                    .map(|blk| WalBlockCommitInput {
                        chain: self.chain,
                        header: blk.header_record,
                        pool_undo: &blk.pool_undo,
                        discovery_undo: &blk.discovery_undo,
                        bridge_undo: &blk.bridge_undo,
                        protocol_undo: &blk.protocol_undo,
                        rkyv_snapshot_file: rkyv_path,
                        watchlist_revision: self.watchlist_revision,
                    })
                    .collect();

                let wal_res = if need_sub_write {
                    if self.pending_full_subsystem_sync {
                        let full = build_subsystem_state_snapshot(
                            self.chain,
                            tip_block_number,
                            tip_block_hash,
                            &self.discovery,
                            &self.bridges,
                            &self.protocols,
                        );
                        let meta = build_subsystem_meta_snapshot(
                            self.chain,
                            tip_block_number,
                            tip_block_hash,
                            &self.discovery,
                            &self.bridges,
                            &self.protocols,
                        );
                        let write = WalSubsystemWrite::FullKeyed {
                            full: &full,
                            meta: &meta,
                        };
                        self.wal.commit_blocks_batch_atomic_with_subsystem_write(
                            &wal_inputs,
                            Some(&write),
                        )
                    } else {
                        let delta = build_wal_subsystem_delta(
                            self.chain,
                            tip_block_number,
                            tip_block_hash,
                            &self.discovery,
                            &self.bridges,
                            &self.protocols,
                            &self.pending_subsystem_dirty,
                            Some(&batch_dirty),
                        );
                        let write = WalSubsystemWrite::Incremental(&delta);
                        self.wal.commit_blocks_batch_atomic_with_subsystem_write(
                            &wal_inputs,
                            Some(&write),
                        )
                    }
                } else {
                    self.wal
                        .commit_blocks_batch_atomic_with_subsystem_write(&wal_inputs, None)
                };

                let (committed_ckpt, barrier) = match wal_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        for blk in staged_blocks.iter().rev() {
                            self.rollback_uncommitted_subsystems(
                                &blk.discovery_undo,
                                &blk.bridge_undo,
                                &blk.protocol_undo,
                                PoolIndexRollback::Preserve,
                            );
                        }
                        rollback_watch_set_insertions(&mut self.watch_sets, &watch_set_undo, 0);
                        return Err(err);
                    }
                };

                self.checkpoint = committed_ckpt;
                self.sync_tracked_subsystem_epochs();
                if need_sub_write {
                    self.pending_subsystem_dirty.clear();
                    self.pending_full_subsystem_sync = false;
                    self.last_persisted_subsystem_epochs = current_subsystem_epochs;
                    self.last_persisted_disc_meta_epoch = self.discovery.meta_epoch();
                }
                self.publisher
                    .pin_active_checkpoint_path(&self.checkpoint.rkyv_snapshot_file);
                self.publisher
                    .pin_durable_checkpoint_path(&self.checkpoint.rkyv_snapshot_file);

                let pub_outcome = activate_staged_with_ipc_events(
                    &self.publisher,
                    self.chain,
                    staged,
                    &batch_risk_signals,
                    &batch_discovered_events,
                    staged_blocks.iter_mut().map(|blk| {
                        (
                            blk.header_record.block_number,
                            blk.header_record.block_hash,
                            blk.header_record.parent_hash,
                            core::mem::take(&mut blk.touched_pool_ids),
                            &blk.pool_undo.block_delta,
                            core::mem::take(&mut blk.pool_undo.aux_delta_rkyv),
                        )
                    }),
                )?;
                batch_warnings.extend(pub_outcome.warnings);

                let old_working = core::mem::replace(&mut self.working_pools, next_pools_arc);
                if Arc::strong_count(&old_working) == 1 {
                    self.spare_pools = Some(old_working);
                    for blk in staged_blocks {
                        self.pending_spare_deltas.push(SparePoolCatchupEntry {
                            block_delta: blk.pool_undo.block_delta,
                            aux_delta: blk.aux_delta,
                            next_header: blk.next_snapshot_header,
                        });
                    }
                } else {
                    self.spare_pools = None;
                    self.pending_spare_deltas.clear();
                }
                let old_bridges = self
                    .working_bridges
                    .replace((bridge_epoch, next_bridges_arc));
                self.spare_bridges = old_bridges.filter(|(_, arc)| Arc::strong_count(arc) == 1);
                if self.spare_bridges.is_some() {
                    self.pending_spare_bridge_keys = batch_bridge_spare;
                } else {
                    self.pending_spare_bridge_keys.clear();
                }
                let old_protocols = self
                    .working_protocols
                    .replace((protocol_epoch, next_protocols_arc));
                self.spare_protocols = old_protocols.filter(|(_, arc)| Arc::strong_count(arc) == 1);
                if self.spare_protocols.is_some() {
                    self.pending_spare_protocol_keys = batch_proto_spare;
                } else {
                    self.pending_spare_protocol_keys.clear();
                }

                let step = IndexerStepOutcome {
                    finished_height_to_emit: Some(barrier.block_number()),
                    finished_block_to_emit: Some((
                        barrier.block_number(),
                        barrier.block_hash_b256(),
                    )),
                    checkpoint: copy_checkpoint(&self.checkpoint),
                    published_header: Some(copy_published_header(&pub_outcome.snapshot.header)),
                    discovered_entities: batch_discovered_events,
                    risk_signals: batch_risk_signals,
                    warnings: batch_warnings,
                    reorged_entity_keys: Vec::new(),
                    ch3_traces_executed: batch_ch3_traces,
                };
                accumulate_step_outcome(&mut combined, step);
            }

            cursor = idx;
            if let Some(struct_idx) = structural_stop_idx
                && let Some(transition) = transitions.get(struct_idx)
            {
                let (step, built_overlay) = self.apply_committed_block_with_lazy_overlay(
                    &transition.frame,
                    &transition.diff,
                    &mut prior_overlay,
                )?;
                if struct_idx < last_idx {
                    prior_overlay.push_diff(&transition.diff, built_overlay, &self.pool_addr_index);
                }
                accumulate_step_outcome(&mut combined, step);
                cursor = struct_idx.saturating_add(1);
            }
        }
        Ok(combined)
    }

    /// Processes a canonical reorg unwinding `reverted_blocks` back to the common ancestor and then
    /// applying exact per-block [`CommittedBlockTransition`]s (`D1-03`).
    ///
    /// # Errors
    ///
    /// Fails closed on reorg depth overflow (`E9002`), anchor hash mismatch (`E9003`), missing undo
    /// records (`E9204`), or commit errors.
    pub fn process_reorg_transitions(
        &mut self,
        reverted_blocks: &[BlockRef],
        transitions: &[CommittedBlockTransition],
    ) -> Result<IndexerStepOutcome, ExExIndexerError> {
        let (ancestor_number, ancestor_hash) = if let Some(first_new) = transitions.first() {
            let ancestor_num = first_new
                .frame
                .header
                .number
                .checked_sub(1)
                .ok_or_else(|| ExExIndexerError::OverlayPinContinuityMismatch {
                    chain: self.chain,
                    expected_block: 1,
                    observed_block: first_new.frame.header.number,
                    expected_parent: self.checkpoint.block_hash.to_b256(),
                    observed_parent: first_new.frame.header.parent_hash,
                })?;
            (ancestor_num, first_new.frame.header.parent_hash)
        } else if let Some(first_old) = reverted_blocks.first() {
            let ancestor_num = first_old.number.checked_sub(1).ok_or_else(|| {
                ExExIndexerError::OverlayPinContinuityMismatch {
                    chain: self.chain,
                    expected_block: 1,
                    observed_block: first_old.number,
                    expected_parent: self.checkpoint.block_hash.to_b256(),
                    observed_parent: first_old.parent_hash,
                }
            })?;
            (ancestor_num, first_old.parent_hash)
        } else {
            return Ok(self.empty_step_outcome());
        };

        let (reorged_entity_keys, reverted_header, mut warnings) =
            self.unwind_to_ancestor(ancestor_number, ancestor_hash)?;

        if transitions.is_empty() {
            let mut out = self.empty_step_outcome();
            out.published_header = Some(reverted_header);
            out.warnings = warnings;
            out.reorged_entity_keys = reorged_entity_keys;
            return Ok(out);
        }

        let mut committed = self.process_committed_transitions(transitions)?;
        warnings.append(&mut committed.warnings);
        committed.warnings = warnings;
        committed.reorged_entity_keys = reorged_entity_keys;
        Ok(committed)
    }

    fn empty_step_outcome(&self) -> IndexerStepOutcome {
        IndexerStepOutcome {
            finished_height_to_emit: None,
            finished_block_to_emit: None,
            checkpoint: copy_checkpoint(&self.checkpoint),
            published_header: None,
            discovered_entities: Vec::new(),
            risk_signals: Vec::new(),
            warnings: Vec::new(),
            reorged_entity_keys: Vec::new(),
            ch3_traces_executed: 0,
        }
    }

    fn process_committed_batch(
        &mut self,
        blocks: &[CanonicalBlockFrame],
        diff: &BundleDiffView,
    ) -> Result<IndexerStepOutcome, ExExIndexerError> {
        let mut combined = self.empty_step_outcome();
        if blocks.is_empty() {
            return Ok(combined);
        }

        if blocks.len() == 1 {
            if let Some(frame) = blocks.first() {
                let mut empty_prior = LazyPriorOverlay::new();
                let (step, _) =
                    self.apply_committed_block_with_lazy_overlay(frame, diff, &mut empty_prior)?;
                accumulate_step_outcome(&mut combined, step);
            }
            return Ok(combined);
        }

        // D1-03: Refuse multi-block aggregate state diffs fail-closed! Feeding logs-only for
        // intermediate blocks and lumping all account/storage diffs onto the final block corrupts
        // intermediate snapshots and per-block undo records on partial tip revert. Callers with
        // multi-block state mutations MUST supply exact per-block transitions via
        // `process_committed_transitions` / `process_reorg_transitions`.
        let has_aggregate_state_diffs = !diff.account_diffs.is_empty()
            || !diff.storage_diffs.is_empty()
            || !diff.deployed_codes.is_empty();
        if has_aggregate_state_diffs {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "refusing multi-block commit ({} blocks) with aggregate account/storage/code diffs; supply per-block CommittedBlockTransition via process_committed_transitions",
                blocks.len()
            )));
        }

        let mut plan = BatchReceiptLogPlan::new(blocks, &diff.receipt_logs);
        let mut scoped = BundleDiffView {
            first_block: 0,
            account_diffs: Vec::new(),
            storage_diffs: Vec::new(),
            deployed_codes: Vec::new(),
            receipt_logs: Vec::new(),
        };
        for frame in blocks {
            plan.fill_for_block(frame.header.number, &mut scoped);
            let mut empty_prior = LazyPriorOverlay::new();
            let (step, _) =
                self.apply_committed_block_with_lazy_overlay(frame, &scoped, &mut empty_prior)?;
            accumulate_step_outcome(&mut combined, step);
        }
        Ok(combined)
    }

    fn process_revert_only(
        &mut self,
        reverted_to: BlockRef,
    ) -> Result<IndexerStepOutcome, ExExIndexerError> {
        let (reorged_entity_keys, published_header, warnings) =
            self.unwind_to_ancestor(reverted_to.number, reverted_to.hash)?;
        // CRITICAL SAFETY INVARIANT: CanonicalReverted NEVER emits or advances FinishedHeight!
        let mut out = self.empty_step_outcome();
        out.published_header = Some(published_header);
        out.warnings = warnings;
        out.reorged_entity_keys = reorged_entity_keys;
        Ok(out)
    }

    fn process_reorg(
        &mut self,
        reverted_blocks: &[BlockRef],
        committed_blocks: &[CanonicalBlockFrame],
        new_diff: &BundleDiffView,
    ) -> Result<IndexerStepOutcome, ExExIndexerError> {
        let (ancestor_number, ancestor_hash) = if let Some(first_new) = committed_blocks.first() {
            let ancestor_num = first_new.header.number.checked_sub(1).ok_or_else(|| {
                ExExIndexerError::OverlayPinContinuityMismatch {
                    chain: self.chain,
                    expected_block: 1,
                    observed_block: first_new.header.number,
                    expected_parent: self.checkpoint.block_hash.to_b256(),
                    observed_parent: first_new.header.parent_hash,
                }
            })?;
            (ancestor_num, first_new.header.parent_hash)
        } else if let Some(first_old) = reverted_blocks.first() {
            let ancestor_num = first_old.number.checked_sub(1).ok_or_else(|| {
                ExExIndexerError::OverlayPinContinuityMismatch {
                    chain: self.chain,
                    expected_block: 1,
                    observed_block: first_old.number,
                    expected_parent: self.checkpoint.block_hash.to_b256(),
                    observed_parent: first_old.parent_hash,
                }
            })?;
            (ancestor_num, first_old.parent_hash)
        } else {
            return Ok(self.empty_step_outcome());
        };

        let (reorged_entity_keys, reverted_header, mut warnings) =
            self.unwind_to_ancestor(ancestor_number, ancestor_hash)?;

        if committed_blocks.is_empty() {
            let mut out = self.empty_step_outcome();
            out.published_header = Some(reverted_header);
            out.warnings = warnings;
            out.reorged_entity_keys = reorged_entity_keys;
            return Ok(out);
        }

        let mut committed = self.process_committed_batch(committed_blocks, new_diff)?;
        warnings.append(&mut committed.warnings);
        committed.warnings = warnings;
        committed.reorged_entity_keys = reorged_entity_keys;
        Ok(committed)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single atomic block pipeline: continuity -> 3-ch extract -> discovery -> two-stage AMM pre-filter -> hydrate & materialize -> bridge/protocol -> stage rkyv -> ACID WAL -> activate & ordered IPC"
    )]
    fn apply_committed_block_with_lazy_overlay<'t>(
        &mut self,
        frame: &CanonicalBlockFrame,
        diff: &'t BundleDiffView,
        prior_overlay: &mut LazyPriorOverlay<'t>,
    ) -> Result<(IndexerStepOutcome, Option<CoWStateDelta>), ExExIndexerError> {
        let block_number = frame.header.number;
        let expected_block = self.checkpoint.block_number.checked_add(1).ok_or_else(|| {
            ExExIndexerError::WalOrCheckpointCorrupt("checkpoint block_number overflow".to_owned())
        })?;
        if block_number != expected_block
            || frame.header.parent_hash != self.checkpoint.block_hash.to_b256()
        {
            return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                chain: self.chain,
                expected_block,
                observed_block: block_number,
                expected_parent: self.checkpoint.block_hash.to_b256(),
                observed_parent: frame.header.parent_hash,
            });
        }

        self.detect_out_of_band_subsystem_mutations();

        // 1. 3-Channel Extraction (Channel 1 deep logs, Channel 2 BundleState diffs, Channel 3
        //    sequential bounded selective evm2 HpmInspector replay <= 32 txs/block).
        let ch3_reader = if self.enable_channel3_replay {
            self.state_reader.as_ref()
        } else {
            None
        };
        let mut extracted = self.extractor.extract_block_with_lazy_overlay(
            frame,
            diff,
            &self.watch_sets,
            ch3_reader,
            prior_overlay,
        )?;
        let ch3_traces_executed = extracted.ch3_traces.len();
        let mut warnings = core::mem::take(&mut extracted.warnings);

        let mut risk_signals = Vec::new();
        for sig in core::mem::take(&mut extracted.risk_signals) {
            push_unique_risk(&mut risk_signals, sig);
        }

        // Immediately invalidate Tier-A cached bindings on any Channel-2 E3032 proxy/beacon write.
        for mutation in &extracted.ch2.proxy_slot_mutations {
            self.decoders.invalidate_address(mutation.address);
            for &child in self.discovery.beacon_children(mutation.address) {
                self.decoders.invalidate_address(child);
            }
        }

        // 2. Universal 2-Tier Discovery + Anti-Honeypot Quarantine.
        let mut discovery_outcome =
            self.discovery
                .process_block(frame, diff, &extracted, self.state_reader.as_ref())?;
        warnings.extend(discovery_outcome.warnings);
        for sig in discovery_outcome.risk_signals {
            push_unique_risk(&mut risk_signals, sig);
        }

        // 3. Hybrid Tier-A / Tier-B PoolSnapshot v8 Materialization using lock-free double
        //    buffering (`working_pools` + `spare_pools`) to eliminate per-block 2.6 MiB clones!
        //    Pre-filter AMM discovery records BEFORE incurring the 3 MiB pre-block `.rkyv`
        //    snapshot, spare-pool invalidation, full-graph invariant validation, and ForceWrite
        //    disk fsync so unsupported kinds (`UniV4`, `Balancer`, `CurveNg`, `Pendle`),
        //    duplicates, and unhydrated Tier-2 heuristics stay on the O(delta) fast path.
        let prev_header = self.working_pools.header;
        let mut block_overlay: Option<CoWStateDelta> = None;
        let has_amm_candidate = PoolSnapshotMutator::has_admissible_amm_candidate(
            &discovery_outcome.records,
            &self.pool_addr_index,
        );
        let has_structural_amm_admission = if has_amm_candidate {
            let overlay = block_overlay.get_or_insert_with(|| diff.to_cow_state_delta());
            let prior_ref = prior_overlay.ensure_materialized();
            hydrate_discovered_amm_records_with_reader(
                self.state_reader.as_ref(),
                prior_ref,
                overlay,
                &self.working_pools,
                frame,
                &mut discovery_outcome.records,
            );
            PoolSnapshotMutator::has_resolved_admissible_amm_pool(
                &self.working_pools,
                &discovery_outcome.records,
                &self.pool_addr_index,
            )
        } else {
            false
        };
        let pre_block_snapshot_rkyv = if has_structural_amm_admission {
            Some(self.working_pools.to_rkyv_bytes()?.into_vec())
        } else {
            None
        };

        let mut next_pools_arc = if has_structural_amm_admission {
            self.spare_pools = None;
            self.pending_spare_deltas.clear();
            Arc::clone(&self.working_pools)
        } else if let Some(mut spare) = self.spare_pools.take() {
            if let Some(spare_mut) = Arc::get_mut(&mut spare) {
                for entry in self.pending_spare_deltas.drain(..) {
                    apply_forward_delta(spare_mut, &entry.block_delta)?;
                    forward_aux_delta_onto_snapshot(spare_mut, &entry.aux_delta)?;
                    spare_mut.header = entry.next_header;
                }
                spare
            } else {
                // External reader still pins the old spare generation: safe CoW fallback.
                self.pending_spare_deltas.clear();
                Arc::clone(&self.working_pools)
            }
        } else {
            self.pending_spare_deltas.clear();
            Arc::clone(&self.working_pools)
        };
        let next_pools = Arc::make_mut(&mut next_pools_arc);

        let mut block_delta = ReversibleBlockDelta {
            block_number,
            block_hash: B256Bytes::from(frame.header.hash),
            parent_hash: B256Bytes::from(frame.header.parent_hash),
            uni_v2_deltas: Vec::new(),
            clmm_deltas: Vec::new(),
        };
        let mut aux_delta = ReversibleAuxiliaryDelta {
            block_number,
            block_hash: B256Bytes::from(frame.header.hash),
            aero_v2_deltas: Vec::new(),
            erc4626_deltas: Vec::new(),
            clmm_tick_net_deltas: Vec::new(),
            curve_ng_deltas: Vec::new(),
            balancer_deltas: Vec::new(),
            pendle_deltas: Vec::new(),
            extended_pool_deltas: Vec::new(),
            structural_swap: None,
        };
        let mut touched_pool_ids = Vec::new();

        // Admit hydrated newly discovered AMM pools (`D1-12`) and roll back discovery/index
        // fail-closed if admission, materialization, or invariant validation fails (`D1-13`).
        let mut pool_addr_index_mutated = false;
        let pool_step_result: Result<PoolSnapshotHeader, ExExIndexerError> = (|| {
            if has_structural_amm_admission {
                let batch_records: Vec<(&crate::discovery::DiscoveredEntityRecord, Option<_>)> =
                    discovery_outcome
                        .records
                        .iter()
                        .filter(|(_, rec)| {
                            matches!(rec.entity, DiscoveredEntityKind::AmmPool { .. })
                        })
                        .map(|(_, rec)| (rec, None))
                        .collect();
                let admitted = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
                    next_pools,
                    &batch_records,
                    InitialLiquidity::NonZero,
                    &mut self.pool_addr_index,
                )?;
                if !admitted.is_empty() {
                    pool_addr_index_mutated = true;
                }
                for pid in admitted {
                    touched_pool_ids.push(pid.0);
                }
            }

            // Materialize all pools touched by Channel-2 storage diffs or Channel-1 swap/sync/mint/burn
            // using O(1) `pool_addr_index` filtering, propagating EVERY failure (`D1-13`)!
            let (touched_pools, touched_storage) =
                collect_touched_pools_with_tier_a_storage(diff, &extracted, &self.pool_addr_index);
            if !touched_pools.is_empty() {
                if let Some(reader) = self.state_reader.as_ref() {
                    materialize_touched_pools_for_block(
                        reader,
                        prior_overlay,
                        &mut block_overlay,
                        diff,
                        &touched_pools,
                        touched_storage,
                        &self.pool_addr_index,
                        &mut self.decoders,
                        &self.discovery,
                        &self.protocols,
                        next_pools,
                        frame,
                        &mut block_delta,
                        &mut aux_delta,
                        &mut touched_pool_ids,
                    )?;
                } else {
                    let fallback_base = OfflineWitnessDb::new(
                        OfflineWitnessSnapshot::new(),
                        WitnessMissPolicy::AllowEmptyAccountLookup,
                    );
                    materialize_touched_pools_for_block(
                        &fallback_base,
                        prior_overlay,
                        &mut block_overlay,
                        diff,
                        &touched_pools,
                        touched_storage,
                        &self.pool_addr_index,
                        &mut self.decoders,
                        &self.discovery,
                        &self.protocols,
                        next_pools,
                        frame,
                        &mut block_delta,
                        &mut aux_delta,
                        &mut touched_pool_ids,
                    )?;
                }
            }

            let next_snapshot_header = PoolSnapshotHeader::from_block_ref(frame.header);
            if has_structural_amm_admission {
                PoolSnapshotMutator::finalize_and_validate(next_pools, next_snapshot_header)?;
            } else {
                let touched_pids: Vec<PoolId> =
                    touched_pool_ids.iter().copied().map(PoolId).collect();
                PoolSnapshotMutator::finalize_and_validate_incremental(
                    next_pools,
                    next_snapshot_header,
                    &touched_pids,
                )?;
            }
            Ok(next_snapshot_header)
        })();

        let next_snapshot_header = match pool_step_result {
            Ok(hdr) => hdr,
            Err(err) => {
                // D1-13: Fail closed cleanly without leaving partial discovery/index mutations or
                // advancing the snapshot header / WAL checkpoint!
                let _ = self.discovery.apply_undo(&discovery_outcome.undo);
                self.sync_tracked_subsystem_epochs();
                if pool_addr_index_mutated {
                    self.pool_addr_index = build_pool_addr_index(&self.working_pools);
                }
                return Err(err);
            }
        };

        // Feed newly discovered pools/bridges/protocols/oracles into live watch sets in O(1) only
        // after admission & materialization succeeded.
        let mut watch_set_undo: Vec<(WatchSetBucket, Address)> = Vec::new();
        if !discovery_outcome.records.is_empty() {
            for (_key, rec) in &discovery_outcome.records {
                watch_discovered_entity_recorded(
                    &mut self.watch_sets,
                    &rec.entity,
                    &mut watch_set_undo,
                );
            }
        }

        // 4. Bridge & Extended Protocol Indexing.
        let bridge_outcome = self.bridges.process_block(frame, diff, &extracted);
        for sig in bridge_outcome.risk_signals {
            push_unique_risk(&mut risk_signals, sig);
        }

        let protocol_outcome = self.protocols.process_block(frame, diff, &extracted);
        for sig in protocol_outcome.risk_signals {
            push_unique_risk(&mut risk_signals, sig);
        }

        // 5. Serialize aux_delta (required for E9204), compute fast O(delta) rolling BLAKE3 digest,
        //    and stage crash-atomic .rkyv files BEFORE committing the WAL so exex_checkpoints never
        //    points to a non-existent snapshot file on crash!
        let pool_index_rollback = if pool_addr_index_mutated {
            PoolIndexRollback::Rebuild
        } else {
            PoolIndexRollback::Preserve
        };
        let aux_delta_rkyv = match rkyv::to_bytes::<RkyvError>(&aux_delta) {
            Ok(bytes) => bytes.into_vec(),
            Err(err) => {
                rollback_watch_set_insertions(&mut self.watch_sets, &watch_set_undo, 0);
                self.rollback_uncommitted_subsystems(
                    &discovery_outcome.undo,
                    &bridge_outcome.undo,
                    &protocol_outcome.undo,
                    pool_index_rollback,
                );
                return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "serialize aux_delta: {err}"
                )));
            }
        };
        let rolling_delta_digest = compute_fast_delta_digest(&block_delta, &aux_delta_rkyv);

        let disk_policy = if has_structural_amm_admission {
            SnapshotDiskPolicy::ForceWrite
        } else {
            SnapshotDiskPolicy::OnCadence
        };
        let block_hash_bytes = B256Bytes::from(frame.header.hash);
        let mut block_bridge_spare = PendingBridgeSpareKeys::default();
        block_bridge_spare.record_undo(&bridge_outcome.undo);
        let bridge_epoch = self.bridges.state_epoch();
        let next_bridges_arc = self.acquire_next_bridges_arc(
            block_number,
            block_hash_bytes,
            &block_bridge_spare.corridors,
            &block_bridge_spare.messages,
        );
        let mut block_proto_spare = PendingProtocolSpareKeys::default();
        block_proto_spare.record_undo(&protocol_outcome.undo);
        let protocol_epoch = self.protocols.state_epoch();
        let next_protocols_arc =
            self.acquire_next_protocols_arc(block_number, block_hash_bytes, &block_proto_spare);

        let staged = match self.publisher.stage_publication_with_delta_digest(
            self.chain,
            Arc::clone(&next_pools_arc),
            Arc::clone(&next_bridges_arc),
            Arc::clone(&next_protocols_arc),
            disk_policy,
            PoolValidationState::Validated,
            Some(rolling_delta_digest.as_slice()),
        ) {
            Ok(s) => s,
            Err(err) => {
                rollback_watch_set_insertions(&mut self.watch_sets, &watch_set_undo, 0);
                self.rollback_uncommitted_subsystems(
                    &discovery_outcome.undo,
                    &bridge_outcome.undo,
                    &protocol_outcome.undo,
                    pool_index_rollback,
                );
                return Err(err);
            }
        };

        // 6. Single-transaction redb WAL commit (+ atomic keyed O(delta) subsystem state ONLY on
        //    durable commits, skipping intermediate GroupCommit serialization waste, `D1-05`) ->
        //    FinishedHeightBarrier (honoring policy)!
        let header_record = BlockHeaderRecord {
            block_number,
            block_hash: block_hash_bytes,
            parent_hash: B256Bytes::from(frame.header.parent_hash),
            state_root: B256Bytes::from(frame.header.state_root),
            timestamp: frame.header.timestamp,
            base_fee_per_gas: frame.base_fee_per_gas,
        };
        let pool_undo = PoolBlockUndoRecord {
            block_delta,
            aux_delta_rkyv,
            prev_header,
            pre_block_snapshot_rkyv,
        };
        let wal_input = WalBlockCommitInput {
            chain: self.chain,
            header: header_record,
            pool_undo: &pool_undo,
            discovery_undo: &discovery_outcome.undo,
            bridge_undo: &bridge_outcome.undo,
            protocol_undo: &protocol_outcome.undo,
            rkyv_snapshot_file: &staged.header().rkyv_snapshot_path,
            watchlist_revision: self.watchlist_revision,
        };
        let force_durable = has_structural_amm_admission
            || risk_signals
                .iter()
                .any(|sig| sig.severity == RiskSeverity::Critical);
        let will_flush = force_durable || self.wal.will_flush_next_policy_commit(self.chain);
        let current_subsystem_epochs = self.current_subsystem_epochs();
        let block_has_sub_delta = !is_disc_undo_empty(&discovery_outcome.undo)
            || !bridge_outcome.undo.corridor_diffs.is_empty()
            || !bridge_outcome.undo.message_diffs.is_empty()
            || !is_proto_undo_empty(&protocol_outcome.undo);
        let need_sub_write = will_flush
            && (self.pending_full_subsystem_sync
                || !self.pending_subsystem_dirty.is_empty()
                || block_has_sub_delta
                || current_subsystem_epochs != self.last_persisted_subsystem_epochs
                || self.discovery.meta_epoch() != self.last_persisted_disc_meta_epoch);

        let commit_res = if need_sub_write {
            if self.pending_full_subsystem_sync {
                let full = build_subsystem_state_snapshot(
                    self.chain,
                    block_number,
                    block_hash_bytes,
                    &self.discovery,
                    &self.bridges,
                    &self.protocols,
                );
                let meta = build_subsystem_meta_snapshot(
                    self.chain,
                    block_number,
                    block_hash_bytes,
                    &self.discovery,
                    &self.bridges,
                    &self.protocols,
                );
                let write = WalSubsystemWrite::FullKeyed {
                    full: &full,
                    meta: &meta,
                };
                if force_durable {
                    self.wal
                        .commit_block_atomic_with_subsystem_write(&wal_input, Some(&write))
                        .map(|(ckpt, barrier)| (ckpt, Some(barrier)))
                } else {
                    self.wal
                        .commit_block_with_policy_and_subsystem_write(&wal_input, Some(&write))
                }
            } else {
                let mut block_dirty = PendingSubsystemDirtyKeys::default();
                block_dirty.record_undos(
                    &discovery_outcome.undo,
                    &bridge_outcome.undo,
                    &protocol_outcome.undo,
                );
                let delta = build_wal_subsystem_delta(
                    self.chain,
                    block_number,
                    block_hash_bytes,
                    &self.discovery,
                    &self.bridges,
                    &self.protocols,
                    &self.pending_subsystem_dirty,
                    Some(&block_dirty),
                );
                let write = WalSubsystemWrite::Incremental(&delta);
                if force_durable {
                    self.wal
                        .commit_block_atomic_with_subsystem_write(&wal_input, Some(&write))
                        .map(|(ckpt, barrier)| (ckpt, Some(barrier)))
                } else {
                    self.wal
                        .commit_block_with_policy_and_subsystem_write(&wal_input, Some(&write))
                }
            }
        } else if force_durable {
            self.wal
                .commit_block_atomic_with_subsystem_write(&wal_input, None)
                .map(|(ckpt, barrier)| (ckpt, Some(barrier)))
        } else {
            self.wal
                .commit_block_with_policy_and_subsystem_write(&wal_input, None)
        };
        let (committed_ckpt, barrier_opt) = match commit_res {
            Ok(pair) => pair,
            Err(err) => {
                rollback_watch_set_insertions(&mut self.watch_sets, &watch_set_undo, 0);
                self.rollback_uncommitted_subsystems(
                    &discovery_outcome.undo,
                    &bridge_outcome.undo,
                    &protocol_outcome.undo,
                    pool_index_rollback,
                );
                return Err(err);
            }
        };
        self.checkpoint = committed_ckpt;
        self.sync_tracked_subsystem_epochs();
        if barrier_opt.is_some() {
            if need_sub_write {
                self.pending_subsystem_dirty.clear();
                self.pending_full_subsystem_sync = false;
                self.last_persisted_subsystem_epochs = current_subsystem_epochs;
                self.last_persisted_disc_meta_epoch = self.discovery.meta_epoch();
            }
        } else if block_has_sub_delta {
            self.pending_subsystem_dirty.record_undos(
                &discovery_outcome.undo,
                &bridge_outcome.undo,
                &protocol_outcome.undo,
            );
        }

        // D1-06: Always pin active checkpoint snapshot; advance durable checkpoint pin ONLY when
        // a Durability::Immediate barrier was achieved!
        self.publisher
            .pin_active_checkpoint_path(&self.checkpoint.rkyv_snapshot_file);
        if barrier_opt.is_some() {
            self.publisher
                .pin_durable_checkpoint_path(&self.checkpoint.rkyv_snapshot_file);
        }

        // 7. Activate in-memory readers + broadcast dual-lane IPC events strictly post-WAL commit
        //    (Lane 0 `ProtocolRiskSignal` first, then Lane 1 `EntityDiscovered` + `BlockDelta`
        //    strictly before `SnapshotPublished`, `D1-15`).
        let pub_outcome = activate_staged_with_ipc_events(
            &self.publisher,
            self.chain,
            staged,
            &risk_signals,
            &discovery_outcome.events,
            core::iter::once((
                block_number,
                block_hash_bytes,
                B256Bytes::from(frame.header.parent_hash),
                touched_pool_ids,
                &pool_undo.block_delta,
                pool_undo.aux_delta_rkyv,
            )),
        )?;
        warnings.extend(pub_outcome.warnings);

        // Swap double-buffered `working_*` <-> `spare_*` now that `publisher.activate_staged`
        // dropped its reference to the previous generation.
        let old_working = core::mem::replace(&mut self.working_pools, next_pools_arc);
        if !has_structural_amm_admission && Arc::strong_count(&old_working) == 1 {
            self.spare_pools = Some(old_working);
            self.pending_spare_deltas.push(SparePoolCatchupEntry {
                block_delta: pool_undo.block_delta,
                aux_delta,
                next_header: next_snapshot_header,
            });
        } else {
            self.spare_pools = None;
            self.pending_spare_deltas.clear();
        }
        let old_bridges = self
            .working_bridges
            .replace((bridge_epoch, next_bridges_arc));
        self.spare_bridges = old_bridges.filter(|(_, arc)| Arc::strong_count(arc) == 1);
        if self.spare_bridges.is_some() {
            self.pending_spare_bridge_keys = block_bridge_spare;
        } else {
            self.pending_spare_bridge_keys.clear();
        }
        let old_protocols = self
            .working_protocols
            .replace((protocol_epoch, next_protocols_arc));
        self.spare_protocols = old_protocols.filter(|(_, arc)| Arc::strong_count(arc) == 1);
        if self.spare_protocols.is_some() {
            self.pending_spare_protocol_keys = block_proto_spare;
        } else {
            self.pending_spare_protocol_keys.clear();
        }

        Ok((
            IndexerStepOutcome {
                finished_height_to_emit: barrier_opt.map(FinishedHeightBarrier::block_number),
                finished_block_to_emit: barrier_opt
                    .map(|b| (b.block_number(), b.block_hash_b256())),
                checkpoint: copy_checkpoint(&self.checkpoint),
                published_header: Some(copy_published_header(&pub_outcome.snapshot.header)),
                discovered_entities: discovery_outcome.events,
                risk_signals,
                warnings,
                reorged_entity_keys: Vec::new(),
                ch3_traces_executed,
            },
            block_overlay,
        ))
    }

    fn rollback_uncommitted_subsystems(
        &mut self,
        discovery_undo: &crate::discovery::DiscoveryBlockUndo,
        bridge_undo: &crate::bridges::BridgeBlockUndo,
        protocol_undo: &crate::protocols::ProtocolBlockUndo,
        pool_index_rollback: PoolIndexRollback,
    ) {
        let _ = self.discovery.apply_undo(discovery_undo);
        self.bridges.apply_undo(bridge_undo);
        self.protocols.apply_undo(protocol_undo);
        self.sync_tracked_subsystem_epochs();
        if matches!(pool_index_rollback, PoolIndexRollback::Rebuild) {
            self.pool_addr_index = build_pool_addr_index(&self.working_pools);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "two-phase crash-atomic revert: read-only WAL plan -> O(delta) in-place subsystem unwind with redo guard -> stage & fsync ancestor .rkyv FIRST -> single ACID prepared WAL revert + keyed delta -> swap & activate"
    )]
    fn unwind_to_ancestor(
        &mut self,
        target_block_number: u64,
        expected_target_hash: B256,
    ) -> Result<
        (
            Vec<B256Bytes>,
            PublishedSnapshotHeader,
            Vec<ExExIndexerWarning>,
        ),
        ExExIndexerError,
    > {
        struct RevertCommitOutcome {
            next_pools_arc: Arc<PoolSnapshot>,
            next_bridges_arc: Arc<BridgeStateSnapshot>,
            next_protocols_arc: Arc<ProtocolStateSnapshot>,
            staged: crate::publisher::StagedPublication,
            committed_ckpt: ExExCheckpoint,
            wrote_sub: bool,
        }

        // Phase 1 (D1-04): Read-only WAL validation & descending undo extraction WITHOUT deleting
        // any undo rows or moving the WAL checkpoint yet!
        let plan = self.wal.prepare_revert_blocks(
            self.chain,
            target_block_number,
            expected_target_hash,
        )?;
        self.detect_out_of_band_subsystem_mutations();

        // Phase 2: Compute unwound ancestor state with ZERO full-subsystem clones!
        // Capture O(delta) redo records for any subsystem touched by `plan.entries_desc`, apply
        // undos in-place, and roll back bit-for-bit on any Phase 2/3/4 error.
        let disc_touched = plan
            .entries_desc
            .iter()
            .any(|e| !is_disc_undo_empty(&e.discovery_undo));
        let bridges_touched = plan.entries_desc.iter().any(|e| {
            !e.bridge_undo.corridor_diffs.is_empty() || !e.bridge_undo.message_diffs.is_empty()
        });
        let protocols_touched = plan
            .entries_desc
            .iter()
            .any(|e| !is_proto_undo_empty(&e.protocol_undo));

        let disc_redo = disc_touched.then(|| {
            self.discovery
                .capture_unwind_redo(plan.entries_desc.iter().map(|e| &e.discovery_undo))
        });
        let bridge_redo = self
            .bridges
            .capture_unwind_redo(plan.entries_desc.iter().map(|e| &e.bridge_undo));
        let proto_redo = self
            .protocols
            .capture_unwind_redo(plan.entries_desc.iter().map(|e| &e.protocol_undo));

        let mut reorged_entity_keys = Vec::new();
        let mut revert_dirty = PendingSubsystemDirtyKeys::default();
        let mut revert_bridge_spare = PendingBridgeSpareKeys::default();
        let mut revert_proto_spare = PendingProtocolSpareKeys::default();
        for entry in &plan.entries_desc {
            if disc_touched {
                let disc_keys = self.discovery.apply_undo(&entry.discovery_undo);
                reorged_entity_keys.extend(disc_keys);
            }
            if bridges_touched {
                self.bridges.apply_undo(&entry.bridge_undo);
            }
            if protocols_touched {
                self.protocols.apply_undo(&entry.protocol_undo);
            }
            revert_dirty.record_undos(
                &entry.discovery_undo,
                &entry.bridge_undo,
                &entry.protocol_undo,
            );
            revert_bridge_spare.record_undo(&entry.bridge_undo);
            revert_proto_spare.record_undo(&entry.protocol_undo);
        }
        self.bridges.set_head(
            plan.restored_header.block_number,
            plan.restored_header.block_hash,
        );
        self.protocols.set_head(
            plan.restored_header.block_number,
            plan.restored_header.block_hash,
        );

        let expected_snap_header =
            block_header_to_snapshot_header(self.chain, plan.restored_header);
        let last_structural_idx = plan
            .entries_desc
            .iter()
            .rposition(|e| e.pool_undo.pre_block_snapshot_rkyv.is_some());
        let structural_unwound = last_structural_idx.is_some();
        let mut touched_revert_pids: Vec<PoolId> = Vec::new();

        let revert_commit_res: Result<RevertCommitOutcome, ExExIndexerError> = (|| {
            let mut next_pools_arc: Arc<PoolSnapshot> = if let Some(struct_idx) =
                last_structural_idx
            {
                let pre_bytes = plan
                    .entries_desc
                    .get(struct_idx)
                    .and_then(|e| e.pool_undo.pre_block_snapshot_rkyv.as_deref())
                    .ok_or_else(|| {
                        ExExIndexerError::WalOrCheckpointCorrupt(
                            "missing structural pre-block snapshot bytes".to_owned(),
                        )
                    })?;
                let mut pools = PoolSnapshot::from_rkyv_bytes(pre_bytes)?;
                for entry in plan.entries_desc.iter().skip(struct_idx.saturating_add(1)) {
                    apply_reverse_deltas(
                        &mut pools,
                        core::slice::from_ref(&entry.pool_undo.block_delta),
                    )?;
                    let aux = decode_aux_delta(&entry.pool_undo.aux_delta_rkyv)?;
                    reverse_aux_delta_onto_snapshot(&mut pools, &aux)?;
                    pools.header = entry.pool_undo.prev_header;
                }
                Arc::new(pools)
            } else if plan.entries_desc.is_empty() {
                Arc::clone(&self.working_pools)
            } else {
                let mut reused_spare = false;
                let mut pools_arc = if let Some(mut spare) = self.spare_pools.take() {
                    if let Some(spare_mut) = Arc::get_mut(&mut spare) {
                        let pending_len = self.pending_spare_deltas.len();
                        let spare_block = spare_mut.header.block_number;
                        if pending_len > 0
                            && pending_len <= plan.entries_desc.len()
                            && spare_block >= target_block_number
                            && plan
                                .entries_desc
                                .get(pending_len.saturating_sub(1))
                                .is_some_and(|e| e.pool_undo.prev_header == spare_mut.header)
                        {
                            for entry in plan.entries_desc.iter().take(pending_len) {
                                let aux = decode_aux_delta(&entry.pool_undo.aux_delta_rkyv)?;
                                collect_delta_touched_pool_ids(
                                    spare_mut,
                                    &entry.pool_undo.block_delta,
                                    &aux,
                                    &mut touched_revert_pids,
                                );
                            }
                            for entry in plan.entries_desc.iter().skip(pending_len) {
                                apply_reverse_deltas(
                                    spare_mut,
                                    core::slice::from_ref(&entry.pool_undo.block_delta),
                                )?;
                                let aux = decode_aux_delta(&entry.pool_undo.aux_delta_rkyv)?;
                                reverse_aux_delta_onto_snapshot(spare_mut, &aux)?;
                                collect_delta_touched_pool_ids(
                                    spare_mut,
                                    &entry.pool_undo.block_delta,
                                    &aux,
                                    &mut touched_revert_pids,
                                );
                                spare_mut.header = entry.pool_undo.prev_header;
                            }
                            self.pending_spare_deltas.clear();
                            reused_spare = true;
                            spare
                        } else {
                            let mut caught_up = true;
                            for catchup in self.pending_spare_deltas.drain(..) {
                                if apply_forward_delta(spare_mut, &catchup.block_delta).is_err()
                                    || forward_aux_delta_onto_snapshot(
                                        spare_mut,
                                        &catchup.aux_delta,
                                    )
                                    .is_err()
                                {
                                    caught_up = false;
                                    break;
                                }
                                spare_mut.header = catchup.next_header;
                            }
                            if caught_up && spare_mut.header == self.working_pools.header {
                                for entry in &plan.entries_desc {
                                    apply_reverse_deltas(
                                        spare_mut,
                                        core::slice::from_ref(&entry.pool_undo.block_delta),
                                    )?;
                                    let aux = decode_aux_delta(&entry.pool_undo.aux_delta_rkyv)?;
                                    reverse_aux_delta_onto_snapshot(spare_mut, &aux)?;
                                    collect_delta_touched_pool_ids(
                                        spare_mut,
                                        &entry.pool_undo.block_delta,
                                        &aux,
                                        &mut touched_revert_pids,
                                    );
                                    spare_mut.header = entry.pool_undo.prev_header;
                                }
                                reused_spare = true;
                                spare
                            } else {
                                self.pending_spare_deltas.clear();
                                Arc::clone(&self.working_pools)
                            }
                        }
                    } else {
                        self.pending_spare_deltas.clear();
                        Arc::clone(&self.working_pools)
                    }
                } else {
                    self.pending_spare_deltas.clear();
                    Arc::clone(&self.working_pools)
                };

                if !reused_spare {
                    let pools_mut = Arc::make_mut(&mut pools_arc);
                    for entry in &plan.entries_desc {
                        apply_reverse_deltas(
                            pools_mut,
                            core::slice::from_ref(&entry.pool_undo.block_delta),
                        )?;
                        let aux = decode_aux_delta(&entry.pool_undo.aux_delta_rkyv)?;
                        reverse_aux_delta_onto_snapshot(pools_mut, &aux)?;
                        collect_delta_touched_pool_ids(
                            pools_mut,
                            &entry.pool_undo.block_delta,
                            &aux,
                            &mut touched_revert_pids,
                        );
                        pools_mut.header = entry.pool_undo.prev_header;
                    }
                }
                pools_arc
            };

            if structural_unwound {
                PoolSnapshotMutator::finalize_and_validate(
                    Arc::make_mut(&mut next_pools_arc),
                    expected_snap_header,
                )?;
            } else if !plan.entries_desc.is_empty() {
                PoolSnapshotMutator::finalize_and_validate_incremental(
                    Arc::make_mut(&mut next_pools_arc),
                    expected_snap_header,
                    &touched_revert_pids,
                )?;
            }

            let next_bridges_arc = self.acquire_next_bridges_arc(
                plan.restored_header.block_number,
                plan.restored_header.block_hash,
                &revert_bridge_spare.corridors,
                &revert_bridge_spare.messages,
            );
            let next_protocols_arc = self.acquire_next_protocols_arc(
                plan.restored_header.block_number,
                plan.restored_header.block_hash,
                &revert_proto_spare,
            );

            // Phase 3 (D1-04): Stage & fsync the NEW ancestor `.rkyv` files to disk FIRST!
            let staged = self.publisher.stage_publication_with_delta_digest(
                self.chain,
                Arc::clone(&next_pools_arc),
                Arc::clone(&next_bridges_arc),
                Arc::clone(&next_protocols_arc),
                SnapshotDiskPolicy::ForceWrite,
                PoolValidationState::Validated,
                None,
            )?;

            // Phase 4 (D1-04 + D1-05): Commit ONE Durability::Immediate WAL transaction reusing
            // the already-validated `plan` (zero double WAL decode!) and persisting only O(delta)
            // keyed subsystem rows!
            let need_sub_write = self.pending_full_subsystem_sync
                || !self.pending_subsystem_dirty.is_empty()
                || !revert_dirty.is_empty()
                || self.current_subsystem_epochs() != self.last_persisted_subsystem_epochs
                || self.discovery.meta_epoch() != self.last_persisted_disc_meta_epoch;
            let committed_ckpt = if need_sub_write {
                if self.pending_full_subsystem_sync {
                    let full = build_subsystem_state_snapshot(
                        self.chain,
                        plan.restored_header.block_number,
                        plan.restored_header.block_hash,
                        &self.discovery,
                        &self.bridges,
                        &self.protocols,
                    );
                    let meta = build_subsystem_meta_snapshot(
                        self.chain,
                        plan.restored_header.block_number,
                        plan.restored_header.block_hash,
                        &self.discovery,
                        &self.bridges,
                        &self.protocols,
                    );
                    let write = WalSubsystemWrite::FullKeyed {
                        full: &full,
                        meta: &meta,
                    };
                    self.wal.commit_prepared_revert_with_subsystem_write(
                        self.chain,
                        &plan,
                        expected_target_hash,
                        &staged.header().rkyv_snapshot_path,
                        Some(&write),
                    )?
                } else {
                    let delta = build_wal_subsystem_delta(
                        self.chain,
                        plan.restored_header.block_number,
                        plan.restored_header.block_hash,
                        &self.discovery,
                        &self.bridges,
                        &self.protocols,
                        &self.pending_subsystem_dirty,
                        Some(&revert_dirty),
                    );
                    let write = WalSubsystemWrite::Incremental(&delta);
                    self.wal.commit_prepared_revert_with_subsystem_write(
                        self.chain,
                        &plan,
                        expected_target_hash,
                        &staged.header().rkyv_snapshot_path,
                        Some(&write),
                    )?
                }
            } else {
                self.wal.commit_prepared_revert_with_subsystem_write(
                    self.chain,
                    &plan,
                    expected_target_hash,
                    &staged.header().rkyv_snapshot_path,
                    None,
                )?
            };

            Ok(RevertCommitOutcome {
                next_pools_arc,
                next_bridges_arc,
                next_protocols_arc,
                staged,
                committed_ckpt,
                wrote_sub: need_sub_write,
            })
        })();

        let RevertCommitOutcome {
            next_pools_arc,
            next_bridges_arc,
            next_protocols_arc,
            staged,
            committed_ckpt,
            wrote_sub,
        } = match revert_commit_res {
            Ok(tuple) => tuple,
            Err(err) => {
                if let Some(redo) = disc_redo {
                    self.discovery.apply_unwind_redo(redo);
                }
                self.bridges.apply_unwind_redo(bridge_redo);
                self.protocols.apply_unwind_redo(proto_redo);
                self.sync_tracked_subsystem_epochs();
                return Err(err);
            }
        };

        // Phase 5: Commit in-memory state, pin the durable ancestor snapshot path, activate live
        // readers, and broadcast non-droppable EntityReorged on lane_id = 0!
        self.spare_pools = None;
        self.pending_spare_deltas.clear();
        self.working_pools = next_pools_arc;
        let bridge_epoch = self.bridges.state_epoch();
        let old_bridges = self
            .working_bridges
            .replace((bridge_epoch, next_bridges_arc));
        self.spare_bridges = old_bridges.filter(|(_, arc)| Arc::strong_count(arc) == 1);
        if self.spare_bridges.is_some() {
            self.pending_spare_bridge_keys = revert_bridge_spare;
        } else {
            self.pending_spare_bridge_keys.clear();
        }
        let protocol_epoch = self.protocols.state_epoch();
        let old_protocols = self
            .working_protocols
            .replace((protocol_epoch, next_protocols_arc));
        self.spare_protocols = old_protocols.filter(|(_, arc)| Arc::strong_count(arc) == 1);
        if self.spare_protocols.is_some() {
            self.pending_spare_protocol_keys = revert_proto_spare;
        } else {
            self.pending_spare_protocol_keys.clear();
        }
        self.checkpoint = committed_ckpt;
        self.sync_tracked_subsystem_epochs();
        if wrote_sub {
            self.pending_subsystem_dirty.clear();
            self.pending_full_subsystem_sync = false;
            self.last_persisted_subsystem_epochs = self.tracked_subsystem_epochs;
            self.last_persisted_disc_meta_epoch = self.discovery.meta_epoch();
        }
        if structural_unwound {
            self.pool_addr_index = build_pool_addr_index(&self.working_pools);
        }
        self.publisher
            .pin_durable_checkpoint_path(&self.checkpoint.rkyv_snapshot_file);
        self.publisher
            .pin_active_checkpoint_path(&self.checkpoint.rkyv_snapshot_file);

        let pub_outcome = self.publisher.activate_staged(staged);

        let mut event_entity_keys = Vec::with_capacity(reorged_entity_keys.len());
        event_entity_keys.extend_from_slice(&reorged_entity_keys);
        let reorg_event = IndexerIpcEvent::EntityReorged {
            chain_id: self.chain.chain_id().0,
            reverted_to_block: plan.restored_header.block_number,
            reverted_to_hash: plan.restored_header.block_hash,
            entity_keys: event_entity_keys,
        };
        let _ = self.publisher.broadcast_event(&Arc::new(reorg_event));

        Ok((
            reorged_entity_keys,
            copy_published_header(&pub_outcome.snapshot.header),
            pub_outcome.warnings,
        ))
    }
}

fn activate_staged_with_ipc_events<'a>(
    publisher: &SnapshotPublisher,
    chain: Chain,
    staged: crate::publisher::StagedPublication,
    risk_signals: &[ProtocolRiskSignal],
    discovered_entities: &[DiscoveredEntityEvent],
    deltas: impl IntoIterator<
        Item = (
            u64,
            B256Bytes,
            B256Bytes,
            Vec<u32>,
            &'a ReversibleBlockDelta,
            Vec<u8>,
        ),
    >,
) -> Result<crate::publisher::SnapshotPublicationOutcome, ExExIndexerError> {
    if !publisher.has_subscribers() {
        return Ok(publisher.activate_staged(staged));
    }

    for sig in risk_signals {
        let _ =
            publisher.broadcast_event(&Arc::new(IndexerIpcEvent::ProtocolRiskSignal(sig.clone())));
    }

    let generation = staged.header().generation;
    let chain_id = chain.chain_id().0;
    let mut pre_events: Vec<Arc<IndexerIpcEvent>> = Vec::new();
    for disc_ev in discovered_entities {
        pre_events.push(Arc::new(IndexerIpcEvent::EntityDiscovered(disc_ev.clone())));
    }
    for (
        block_number,
        block_hash,
        parent_hash,
        mut touched_pool_ids,
        block_delta,
        aux_delta_rkyv,
    ) in deltas
    {
        let block_delta_rkyv = rkyv::to_bytes::<RkyvError>(block_delta)
            .map_err(|err| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!("serialize block_delta: {err}"))
            })?
            .into_vec();
        touched_pool_ids.sort_unstable();
        touched_pool_ids.dedup();
        let mut delta_header = BlockStateDeltaHeader {
            chain_id,
            block_number,
            block_hash,
            parent_hash,
            generation,
            touched_pool_ids,
            block_delta_rkyv,
            aux_delta_rkyv,
            payload_blake3: B256Bytes::default(),
        };
        delta_header.payload_blake3 = delta_header.compute_payload_blake3();
        pre_events.push(Arc::new(IndexerIpcEvent::BlockDelta(delta_header)));
    }

    Ok(publisher.activate_staged_with_pre_events(staged, &pre_events))
}

fn collect_delta_touched_pool_ids(
    snapshot: &PoolSnapshot,
    block_delta: &ReversibleBlockDelta,
    aux: &ReversibleAuxiliaryDelta,
    out: &mut Vec<PoolId>,
) {
    for d in &block_delta.uni_v2_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = snapshot.uni_v2.pool_ids.get(row)
        {
            out.push(pid);
        }
    }
    for d in &block_delta.clmm_deltas {
        if let Ok(row) = usize::try_from(d.row_index) {
            let pid_opt = match d.protocol {
                PoolKindTag::UniV3 => snapshot.uni_v3.pool_ids.get(row).copied(),
                PoolKindTag::AeroCl => snapshot.aero_cl.pool_ids.get(row).copied(),
                PoolKindTag::UniV4 => snapshot.uni_v4.clmm.pool_ids.get(row).copied(),
                _ => None,
            };
            if let Some(pid) = pid_opt {
                out.push(pid);
            }
        }
    }
    for d in &aux.aero_v2_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = snapshot.aero_v2.pool_ids.get(row)
        {
            out.push(pid);
        }
    }
    for d in &aux.erc4626_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = snapshot.erc4626.pool_ids.get(row)
        {
            out.push(pid);
        }
    }
}

fn ensure_tier_b_session<'s, 'b, B: SimStateRead>(
    slot: &'s mut Option<Evm2ReplaySession<'b, B>>,
    init_attempted: &mut bool,
    frame: &CanonicalBlockFrame,
    post_state: &'b B,
) -> Option<&'s mut Evm2ReplaySession<'b, B>> {
    if !*init_attempted {
        *init_attempted = true;
        *slot = ChainSimulator::for_header(
            frame.to_snapshot_header(),
            SimulationBlockMode::HistoricalReplay,
            Address::ZERO,
            BaseL1FeeConfig::zero(frame.header.number),
        )
        .ok()
        .map(|sim| Evm2ReplaySession::new(sim, post_state));
    }
    slot.as_mut()
}

fn accumulate_step_outcome(combined: &mut IndexerStepOutcome, step: IndexerStepOutcome) {
    // D1-14: Preserve the highest durable (height, hash) barrier reached anywhere in a multi-block
    // batch rather than overwriting it with `None` on subsequent unflushed GroupCommit blocks!
    if let Some((durable_num, durable_hash)) = step.finished_block_to_emit {
        combined.finished_height_to_emit = Some(durable_num);
        combined.finished_block_to_emit = Some((durable_num, durable_hash));
    }
    combined.checkpoint = step.checkpoint;
    combined.published_header = step.published_header;
    combined
        .discovered_entities
        .extend(step.discovered_entities);
    combined.risk_signals.extend(step.risk_signals);
    combined.warnings.extend(step.warnings);
    combined.ch3_traces_executed = combined
        .ch3_traces_executed
        .saturating_add(step.ch3_traces_executed);
}

const MAX_SPARE_SUBSYSTEM_CATCHUP_KEYS: usize = 64;

#[derive(Debug, Default)]
struct PendingBridgeSpareKeys {
    corridors: Vec<B256>,
    messages: Vec<B256>,
}

impl PendingBridgeSpareKeys {
    fn record_undo(&mut self, undo: &crate::bridges::BridgeBlockUndo) {
        for (k, _) in &undo.corridor_diffs {
            self.corridors.push(k.to_b256());
        }
        for (k, _) in &undo.message_diffs {
            self.messages.push(k.to_b256());
        }
    }

    const fn total_len(&self) -> usize {
        self.corridors.len().saturating_add(self.messages.len())
    }

    fn clear(&mut self) {
        self.corridors.clear();
        self.messages.clear();
    }
}

#[derive(Debug, Default)]
struct PendingProtocolSpareKeys {
    lending: Vec<B256>,
    vaults: Vec<Address>,
    gauges: Vec<Address>,
    oracles: Vec<B256>,
    timelocks: Vec<B256>,
}

impl PendingProtocolSpareKeys {
    fn record_undo(&mut self, undo: &crate::protocols::ProtocolBlockUndo) {
        for (k, _) in &undo.lending_diffs {
            self.lending.push(k.to_b256());
        }
        for (a, _) in &undo.vault_diffs {
            self.vaults.push(a.to_address());
        }
        for (a, _) in &undo.gauge_diffs {
            self.gauges.push(a.to_address());
        }
        for (k, _) in &undo.oracle_diffs {
            self.oracles.push(k.to_b256());
        }
        for (k, _) in &undo.timelock_diffs {
            self.timelocks.push(k.to_b256());
        }
    }

    const fn is_empty(&self) -> bool {
        self.lending.is_empty()
            && self.vaults.is_empty()
            && self.gauges.is_empty()
            && self.oracles.is_empty()
            && self.timelocks.is_empty()
    }

    const fn total_len(&self) -> usize {
        self.lending
            .len()
            .saturating_add(self.vaults.len())
            .saturating_add(self.gauges.len())
            .saturating_add(self.oracles.len())
            .saturating_add(self.timelocks.len())
    }

    fn clear(&mut self) {
        self.lending.clear();
        self.vaults.clear();
        self.gauges.clear();
        self.oracles.clear();
        self.timelocks.clear();
    }
}

#[derive(Debug, Default)]
struct PendingSubsystemDirtyKeys {
    disc_entities: HashSet<B256>,
    disc_rejected: HashSet<Address>,
    bridge_corridors: HashSet<B256>,
    bridge_messages: HashSet<B256>,
    proto_lending: HashSet<B256>,
    proto_vaults: HashSet<Address>,
    proto_gauges: HashSet<Address>,
    proto_oracles: HashSet<B256>,
    proto_timelocks: HashSet<B256>,
    meta_dirty: bool,
}

impl PendingSubsystemDirtyKeys {
    fn is_empty(&self) -> bool {
        !self.meta_dirty
            && self.disc_entities.is_empty()
            && self.disc_rejected.is_empty()
            && self.bridge_corridors.is_empty()
            && self.bridge_messages.is_empty()
            && self.proto_lending.is_empty()
            && self.proto_vaults.is_empty()
            && self.proto_gauges.is_empty()
            && self.proto_oracles.is_empty()
            && self.proto_timelocks.is_empty()
    }

    fn clear(&mut self) {
        self.disc_entities.clear();
        self.disc_rejected.clear();
        self.bridge_corridors.clear();
        self.bridge_messages.clear();
        self.proto_lending.clear();
        self.proto_vaults.clear();
        self.proto_gauges.clear();
        self.proto_oracles.clear();
        self.proto_timelocks.clear();
        self.meta_dirty = false;
    }

    fn record_undos(
        &mut self,
        disc: &crate::discovery::DiscoveryBlockUndo,
        bridge: &crate::bridges::BridgeBlockUndo,
        proto: &crate::protocols::ProtocolBlockUndo,
    ) {
        for k in &disc.inserted_entity_keys {
            self.disc_entities.insert(k.to_b256());
        }
        for (k, _) in &disc.overwritten_entities {
            self.disc_entities.insert(k.to_b256());
        }
        for a in &disc.inserted_rejections {
            self.disc_rejected.insert(a.to_address());
        }
        if !disc.inserted_factories.is_empty() || !disc.overwritten_proxy_bindings.is_empty() {
            self.meta_dirty = true;
        }
        for (k, _) in &bridge.corridor_diffs {
            self.bridge_corridors.insert(k.to_b256());
        }
        for (k, _) in &bridge.message_diffs {
            self.bridge_messages.insert(k.to_b256());
        }
        for (k, _) in &proto.lending_diffs {
            self.proto_lending.insert(k.to_b256());
        }
        for (a, _) in &proto.vault_diffs {
            self.proto_vaults.insert(a.to_address());
        }
        for (a, _) in &proto.gauge_diffs {
            self.proto_gauges.insert(a.to_address());
        }
        for (k, _) in &proto.oracle_diffs {
            self.proto_oracles.insert(k.to_b256());
        }
        for (k, _) in &proto.timelock_diffs {
            self.proto_timelocks.insert(k.to_b256());
        }
    }
}

#[inline]
const fn is_disc_undo_empty(u: &crate::discovery::DiscoveryBlockUndo) -> bool {
    u.inserted_entity_keys.is_empty()
        && u.overwritten_entities.is_empty()
        && u.inserted_factories.is_empty()
        && u.inserted_rejections.is_empty()
        && u.overwritten_proxy_bindings.is_empty()
}

#[inline]
const fn is_proto_undo_empty(u: &crate::protocols::ProtocolBlockUndo) -> bool {
    u.lending_diffs.is_empty()
        && u.vault_diffs.is_empty()
        && u.gauge_diffs.is_empty()
        && u.oracle_diffs.is_empty()
        && u.timelock_diffs.is_empty()
}

fn build_subsystem_meta_snapshot(
    chain: Chain,
    block_number: u64,
    block_hash: B256Bytes,
    discovery: &UniversalDiscoveryEngine,
    bridges: &BridgeStateIndexer,
    protocols: &ProtocolStateIndexer,
) -> ExExSubsystemMetaSnapshot {
    ExExSubsystemMetaSnapshot {
        chain_id: chain.chain_id().0,
        block_number,
        block_hash,
        discovery: discovery.meta_snapshot(),
        bridges: bridges.meta_snapshot(),
        protocols: protocols.meta_snapshot(),
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "materializes borrowed O(delta) keyed subsystem upserts/deletes from pending + current dirty key sets"
)]
fn build_wal_subsystem_delta<'a>(
    chain: Chain,
    block_number: u64,
    block_hash: B256Bytes,
    discovery: &'a UniversalDiscoveryEngine,
    bridges: &BridgeStateIndexer,
    protocols: &ProtocolStateIndexer,
    pending: &PendingSubsystemDirtyKeys,
    extra: Option<&PendingSubsystemDirtyKeys>,
) -> WalSubsystemDelta<'a> {
    let mut delta = WalSubsystemDelta {
        meta: Some(build_subsystem_meta_snapshot(
            chain,
            block_number,
            block_hash,
            discovery,
            bridges,
            protocols,
        )),
        ..WalSubsystemDelta::default()
    };

    let mut seen_b256: HashSet<B256> = HashSet::new();
    let mut seen_addr: HashSet<Address> = HashSet::new();

    for src in core::iter::once(pending).chain(extra) {
        for &k in &src.disc_entities {
            if seen_b256.insert(k) {
                match discovery.entity_record(k) {
                    Some(rec) => delta.disc_entities_upserts.push((k.0, rec)),
                    None => delta.disc_entities_deletes.push(k.0),
                }
            }
        }
    }
    seen_b256.clear();

    for src in core::iter::once(pending).chain(extra) {
        for &a in &src.disc_rejected {
            if seen_addr.insert(a) {
                match discovery.rejected_record(a) {
                    Some(rec) => delta.disc_rejected_upserts.push((a.0.0, rec)),
                    None => delta.disc_rejected_deletes.push(a.0.0),
                }
            }
        }
    }
    seen_addr.clear();

    for src in core::iter::once(pending).chain(extra) {
        for &k in &src.bridge_corridors {
            if seen_b256.insert(k) {
                match bridges.corridor_by_key(k) {
                    Some(val) => delta.bridge_corridors_upserts.push((k.0, val)),
                    None => delta.bridge_corridors_deletes.push(k.0),
                }
            }
        }
    }
    seen_b256.clear();

    for src in core::iter::once(pending).chain(extra) {
        for &k in &src.bridge_messages {
            if seen_b256.insert(k) {
                match bridges.message_by_key(k) {
                    Some(val) => delta.bridge_messages_upserts.push((k.0, val)),
                    None => delta.bridge_messages_deletes.push(k.0),
                }
            }
        }
    }
    seen_b256.clear();

    for src in core::iter::once(pending).chain(extra) {
        for &k in &src.proto_lending {
            if seen_b256.insert(k) {
                match protocols.lending_by_key(k) {
                    Some(val) => delta.proto_lending_upserts.push((k.0, val)),
                    None => delta.proto_lending_deletes.push(k.0),
                }
            }
        }
    }
    seen_b256.clear();

    for src in core::iter::once(pending).chain(extra) {
        for &a in &src.proto_vaults {
            if seen_addr.insert(a) {
                match protocols.vault_by_addr(a) {
                    Some(val) => delta.proto_vaults_upserts.push((a.0.0, val)),
                    None => delta.proto_vaults_deletes.push(a.0.0),
                }
            }
        }
    }
    seen_addr.clear();

    for src in core::iter::once(pending).chain(extra) {
        for &a in &src.proto_gauges {
            if seen_addr.insert(a) {
                match protocols.gauge_by_addr(a) {
                    Some(val) => delta.proto_gauges_upserts.push((a.0.0, val)),
                    None => delta.proto_gauges_deletes.push(a.0.0),
                }
            }
        }
    }
    seen_addr.clear();

    for src in core::iter::once(pending).chain(extra) {
        for &k in &src.proto_oracles {
            if seen_b256.insert(k) {
                match protocols.oracle_by_key(k) {
                    Some(val) => delta.proto_oracles_upserts.push((k.0, val)),
                    None => delta.proto_oracles_deletes.push(k.0),
                }
            }
        }
    }
    seen_b256.clear();

    for src in core::iter::once(pending).chain(extra) {
        for &k in &src.proto_timelocks {
            if seen_b256.insert(k) {
                match protocols.timelock_by_key(k) {
                    Some(val) => delta.proto_timelocks_upserts.push((k.0, val)),
                    None => delta.proto_timelocks_deletes.push(k.0),
                }
            }
        }
    }

    delta
}

fn hydrate_discovered_amm_records_with_reader(
    reader: Option<&CanonicalStateReader>,
    prior_overlay: Option<&CoWStateDelta>,
    block_overlay: &CoWStateDelta,
    snapshot: &PoolSnapshot,
    frame: &CanonicalBlockFrame,
    records: &mut [(B256, crate::discovery::DiscoveredEntityRecord)],
) {
    if let Some(state_reader) = reader {
        let post_state =
            LayeredOverlayDb::with_layers(state_reader, prior_overlay, None, Some(block_overlay));
        hydrate_discovered_amm_records(snapshot, frame, &post_state, records);
    } else {
        let fallback_base = OfflineWitnessDb::new(
            OfflineWitnessSnapshot::new(),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        );
        let post_state =
            LayeredOverlayDb::with_layers(&fallback_base, prior_overlay, None, Some(block_overlay));
        hydrate_discovered_amm_records(snapshot, frame, &post_state, records);
    }
}

fn build_subsystem_state_snapshot(
    chain: Chain,
    block_number: u64,
    block_hash: B256Bytes,
    discovery: &UniversalDiscoveryEngine,
    bridges: &BridgeStateIndexer,
    protocols: &ProtocolStateIndexer,
) -> ExExSubsystemStateSnapshot {
    ExExSubsystemStateSnapshot {
        chain_id: chain.chain_id().0,
        block_number,
        block_hash,
        discovery: discovery.state_snapshot(),
        bridges: bridges.full_state_snapshot(),
        protocols: protocols.full_state_snapshot(),
    }
}

fn hydrate_discovered_amm_records<B: SimStateRead>(
    snapshot: &PoolSnapshot,
    frame: &CanonicalBlockFrame,
    post_state: &B,
    records: &mut [(B256, crate::discovery::DiscoveredEntityRecord)],
) {
    let mut session_opt: Option<Evm2ReplaySession<'_, B>> = None;
    let mut init_attempted = false;
    for (_, rec) in records.iter_mut() {
        if !matches!(rec.entity, DiscoveredEntityKind::AmmPool { .. }) {
            continue;
        }
        if let Some(sess) =
            ensure_tier_b_session(&mut session_opt, &mut init_attempted, frame, post_state)
        {
            PoolSnapshotMutator::hydrate_discovered_pool_params(snapshot, rec, sess);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "disjoint field borrows prevent aliasing self.state_reader during fail-closed multi-family pool materialization"
)]
fn materialize_touched_pools<B: SimStateRead>(
    decoders: &mut SlotDecoderRegistry,
    discovery: &UniversalDiscoveryEngine,
    protocols: &ProtocolStateIndexer,
    working_pools: &mut PoolSnapshot,
    frame: &CanonicalBlockFrame,
    touched_pools: &[(Address, PoolKindTag, u32, PoolId)],
    post_state: &B,
    block_delta: &mut ReversibleBlockDelta,
    aux_delta: &mut ReversibleAuxiliaryDelta,
    touched_pool_ids: &mut Vec<u32>,
) -> Result<(), ExExIndexerError> {
    let block_number = frame.header.number;
    // Lazily instantiated ONLY if a touched pool requires Tier-B view execution or periodic
    // cross-verification (zero per-block Evm2ReplaySession + 32 KiB StackBacking churn on Tier-A!).
    let mut session_opt: Option<Evm2ReplaySession<'_, B>> = None;
    let mut session_init_attempted = false;

    for &(addr, kind, row_index, _pid) in touched_pools {
        let codehash = resolve_verified_codehash(post_state, discovery, addr);

        match kind {
            PoolKindTag::UniV2 => {
                let sess = if decoders.needs_univ2_session(addr, codehash, block_number) {
                    ensure_tier_b_session(
                        &mut session_opt,
                        &mut session_init_attempted,
                        frame,
                        post_state,
                    )
                } else {
                    None
                };
                // D1-13: Propagate materialization errors fail-closed (never publish stale reserves!).
                let mat = decoders.materialize_univ2_reserves(
                    addr,
                    codehash,
                    block_number,
                    post_state,
                    sess,
                )?;
                if let Some(drift) = &mat.drift_error {
                    tracing::error!(
                        diag = %drift.diag_code(),
                        error = %drift,
                        "UniV2 Tier-A slot decoder failed over permanently to Tier-B"
                    );
                }
                PoolSnapshotMutator::apply_univ2_reserves(
                    working_pools,
                    row_index,
                    mat.value.reserve0,
                    mat.value.reserve1,
                    block_delta,
                    touched_pool_ids,
                )?;
            }
            PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
                let sess = if decoders.needs_clmm_session(addr, codehash, block_number) {
                    ensure_tier_b_session(
                        &mut session_opt,
                        &mut session_init_attempted,
                        frame,
                        post_state,
                    )
                } else {
                    None
                };
                let mat = decoders.materialize_clmm_state(
                    addr,
                    codehash,
                    block_number,
                    post_state,
                    sess,
                )?;
                if let Some(drift) = &mat.drift_error {
                    tracing::error!(
                        diag = %drift.diag_code(),
                        error = %drift,
                        "CLMM Tier-A slot decoder failed over permanently to Tier-B"
                    );
                }
                PoolSnapshotMutator::apply_clmm_state(
                    working_pools,
                    kind,
                    row_index,
                    mat.value.0.sqrt_price_x96,
                    mat.value.0.tick,
                    mat.value.1,
                    block_delta,
                    touched_pool_ids,
                )?;
            }
            PoolKindTag::AeroV2 => {
                // D1-17: Gate Solidly v2 slot 8/9 reads behind codehash-pinned SolidlyV2Pinned
                // layout + Tier-B getReserves() cross-verification/fallback, and fail closed (`D1-13`).
                let sess = if decoders.needs_solidly_v2_session(addr, codehash, block_number) {
                    ensure_tier_b_session(
                        &mut session_opt,
                        &mut session_init_attempted,
                        frame,
                        post_state,
                    )
                } else {
                    None
                };
                let mat = decoders.materialize_solidly_v2_reserves(
                    addr,
                    codehash,
                    block_number,
                    post_state,
                    sess,
                )?;
                if let Some(drift) = &mat.drift_error {
                    tracing::error!(
                        diag = %drift.diag_code(),
                        error = %drift,
                        "SolidlyV2 Tier-A slot decoder failed over permanently to Tier-B"
                    );
                }
                PoolSnapshotMutator::apply_aero_v2_reserves(
                    working_pools,
                    row_index,
                    mat.value.reserve0,
                    mat.value.reserve1,
                    aux_delta,
                    touched_pool_ids,
                )?;
            }
            PoolKindTag::Erc4626 => {
                // D1-13 & D1-18: Require Tier-B session, pass underlying asset + pause state for
                // vault-wide redemption capacity, and fail closed on view errors!
                let sess = ensure_tier_b_session(
                    &mut session_opt,
                    &mut session_init_attempted,
                    frame,
                    post_state,
                )
                .ok_or_else(|| ExExIndexerError::SlotDecoderDrift {
                    address: addr,
                    codehash,
                    detail: "Tier-B Evm2ReplaySession required for ERC-4626 materialization"
                        .to_owned(),
                })?;
                let row = usize::try_from(row_index).ok();
                let asset_hint = row
                    .and_then(|r| working_pools.erc4626.asset_token.get(r).copied())
                    .and_then(|tid| usize::try_from(tid.0).ok())
                    .and_then(|idx| working_pools.tokens.get(idx))
                    .map(|meta| meta.address.to_address())
                    .filter(|a| !a.is_zero())
                    .or_else(|| {
                        protocols
                            .vault_state(addr)
                            .map(|v| v.underlying_asset.to_address())
                            .filter(|a| !a.is_zero())
                    });
                let pause_state = row
                    .and_then(|r| working_pools.erc4626.pause_state.get(r).copied())
                    .unwrap_or(VaultPauseState::Active);
                let decoded = SlotDecoderRegistry::materialize_erc4626_tier_b_with_context(
                    sess,
                    addr,
                    asset_hint,
                    pause_state,
                )?;
                PoolSnapshotMutator::apply_erc4626_state(
                    working_pools,
                    row_index,
                    decoded,
                    aux_delta,
                    touched_pool_ids,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn seed_watch_sets_from_state(
    watch_sets: &mut ExtractionWatchSets,
    pools: &PoolSnapshot,
    bridges: &BridgeStateIndexer,
    protocols: &ProtocolStateIndexer,
) {
    for addr in &pools.uni_v2.addresses {
        watch_sets.watched_pools.insert(addr.to_address());
    }
    for addr in &pools.aero_v2.addresses {
        watch_sets.watched_pools.insert(addr.to_address());
    }
    for addr in &pools.uni_v3.addresses {
        watch_sets.watched_pools.insert(addr.to_address());
    }
    for addr in &pools.aero_cl.addresses {
        watch_sets.watched_pools.insert(addr.to_address());
    }
    for addr in &pools.erc4626.vault_addresses {
        watch_sets.watched_pools.insert(addr.to_address());
    }
    for addr in bridges.watched_addresses() {
        watch_sets.watched_bridges.insert(addr);
    }
    for addr in protocols.watched_oracle_addresses() {
        watch_sets.watched_oracles.insert(addr);
    }
    for addr in protocols.watched_protocol_addresses() {
        watch_sets.watched_protocols_and_proxies.insert(addr);
    }
    for addr in protocols.watched_morpho_singletons() {
        watch_sets.watched_morpho_singletons.insert(addr);
    }
}

#[derive(Clone, Copy)]
enum WatchSetBucket {
    Pool,
    TransientSingleton,
    Bridge,
    ProtocolOrProxy,
    Oracle,
}

fn watch_discovered_entity_recorded(
    watch_sets: &mut ExtractionWatchSets,
    entity: &DiscoveredEntityKind,
    undo_log: &mut Vec<(WatchSetBucket, Address)>,
) {
    match entity {
        DiscoveredEntityKind::AmmPool {
            address,
            singleton_pool_id,
            ..
        } => {
            let addr = address.to_address();
            if watch_sets.insert_watched_pool(addr) {
                undo_log.push((WatchSetBucket::Pool, addr));
            }
            if singleton_pool_id.is_some() && watch_sets.insert_transient_singleton(addr) {
                undo_log.push((WatchSetBucket::TransientSingleton, addr));
            }
        }
        DiscoveredEntityKind::BridgeContract { address, .. } => {
            let addr = address.to_address();
            if watch_sets.insert_watched_bridge(addr) {
                undo_log.push((WatchSetBucket::Bridge, addr));
            }
        }
        DiscoveredEntityKind::LendingMarket { market_address, .. } => {
            let addr = market_address.to_address();
            if watch_sets.insert_watched_protocol_or_proxy(addr) {
                undo_log.push((WatchSetBucket::ProtocolOrProxy, addr));
            }
        }
        DiscoveredEntityKind::VaultContract { address, .. }
        | DiscoveredEntityKind::GovernanceOrTimelock { address, .. } => {
            let addr = address.to_address();
            if watch_sets.insert_watched_protocol_or_proxy(addr) {
                undo_log.push((WatchSetBucket::ProtocolOrProxy, addr));
            }
        }
        DiscoveredEntityKind::OracleFeed { address, .. } => {
            let addr = address.to_address();
            if watch_sets.insert_watched_oracle(addr) {
                undo_log.push((WatchSetBucket::Oracle, addr));
            }
        }
    }
}

fn rollback_watch_set_insertions(
    watch_sets: &mut ExtractionWatchSets,
    undo_log: &[(WatchSetBucket, Address)],
    from_mark: usize,
) {
    let Some(slice) = undo_log.get(from_mark..) else {
        return;
    };
    if slice.is_empty() {
        return;
    }
    for &(bucket, addr) in slice.iter().rev() {
        match bucket {
            WatchSetBucket::Pool => {
                watch_sets.remove_watched_pool(addr);
            }
            WatchSetBucket::TransientSingleton => {
                watch_sets.remove_transient_singleton(addr);
            }
            WatchSetBucket::Bridge => {
                watch_sets.remove_watched_bridge(addr);
            }
            WatchSetBucket::ProtocolOrProxy => {
                watch_sets.remove_watched_protocol_or_proxy(addr);
            }
            WatchSetBucket::Oracle => {
                watch_sets.remove_watched_oracle(addr);
            }
        }
    }
}

fn watch_discovered_entity(watch_sets: &mut ExtractionWatchSets, entity: &DiscoveredEntityKind) {
    match entity {
        DiscoveredEntityKind::AmmPool {
            address,
            singleton_pool_id,
            ..
        } => {
            let addr = address.to_address();
            let _ = watch_sets.insert_watched_pool(addr);
            if singleton_pool_id.is_some() {
                let _ = watch_sets.insert_transient_singleton(addr);
            }
        }
        DiscoveredEntityKind::BridgeContract { address, .. } => {
            let _ = watch_sets.insert_watched_bridge(address.to_address());
        }
        DiscoveredEntityKind::LendingMarket { market_address, .. } => {
            let _ = watch_sets.insert_watched_protocol_or_proxy(market_address.to_address());
        }
        DiscoveredEntityKind::VaultContract { address, .. }
        | DiscoveredEntityKind::GovernanceOrTimelock { address, .. } => {
            let _ = watch_sets.insert_watched_protocol_or_proxy(address.to_address());
        }
        DiscoveredEntityKind::OracleFeed { address, .. } => {
            let _ = watch_sets.insert_watched_oracle(address.to_address());
        }
    }
}

type PoolIndexEntry = (PoolKindTag, u32, PoolId);
type TouchedStorageMap = HashMap<(Address, alloy_primitives::U256), alloy_primitives::U256>;

/// Cumulative multi-block prior-state overlay that avoids building/merging full-block
/// [`CoWStateDelta`] maps across non-pool contracts on Tier-A bursts.
///
/// Maintains exact EIP-161 / `Destroyed*` / latest-write-wins state for addresses in
/// `pool_addr_index` plus deployed bytecode references, and materializes the full cumulative
/// [`CoWStateDelta`] lazily ONLY if a subsequent block triggers Channel-3 replay, Tier-B EVM
/// materialization, or structural AMM hydration.
struct LazyPriorOverlay<'t> {
    materialized: Option<CoWStateDelta>,
    pending_diffs: Vec<&'t BundleDiffView>,
    all_diffs: Vec<&'t BundleDiffView>,
    pool_accounts: HashMap<Address, Option<hpm_sim::SimAccountInfo>>,
    pool_wiped_storage: HashSet<Address>,
    pool_storage: HashMap<Address, HashMap<alloy_primitives::U256, alloy_primitives::U256>>,
    deployed_code_refs: Vec<(usize, usize)>,
}

impl<'t> LazyPriorOverlay<'t> {
    fn new() -> Self {
        Self {
            materialized: None,
            pending_diffs: Vec::new(),
            all_diffs: Vec::new(),
            pool_accounts: HashMap::new(),
            pool_wiped_storage: HashSet::new(),
            pool_storage: HashMap::new(),
            deployed_code_refs: Vec::new(),
        }
    }

    fn push_diff(
        &mut self,
        diff: &'t BundleDiffView,
        already_built: Option<CoWStateDelta>,
        pool_addr_index: &HashMap<AddressBytes, PoolIndexEntry>,
    ) {
        use hpm_exex_core::AccountTransitionKind;
        use hpm_sim::SimAccountInfo;

        if let Some(acc) = self.materialized.as_mut() {
            let owned = already_built.unwrap_or_else(|| diff.to_cow_state_delta());
            acc.merge_owned(owned);
            return;
        }
        if let Some(delta) = already_built {
            if self.pending_diffs.is_empty() {
                self.materialized = Some(delta);
            } else {
                let _ = self.ensure_materialized();
                if let Some(acc) = self.materialized.as_mut() {
                    acc.merge_owned(delta);
                } else {
                    self.materialized = Some(delta);
                }
            }
            return;
        }

        let diff_idx = self.all_diffs.len();
        self.all_diffs.push(diff);
        self.pending_diffs.push(diff);

        for code_idx in 0..diff.deployed_codes.len() {
            self.deployed_code_refs.push((diff_idx, code_idx));
        }

        for acct in &diff.account_diffs {
            if !pool_addr_index.contains_key(&AddressBytes::from(acct.address)) {
                continue;
            }
            match acct.status {
                AccountTransitionKind::Destroyed | AccountTransitionKind::DestroyedAgain => {
                    self.pool_accounts.insert(acct.address, None);
                    self.pool_wiped_storage.insert(acct.address);
                    self.pool_storage.remove(&acct.address);
                }
                AccountTransitionKind::DestroyedChanged => {
                    self.pool_wiped_storage.insert(acct.address);
                    self.pool_storage.remove(&acct.address);
                    if is_overlay_eip161_empty(
                        acct.next_balance,
                        acct.next_nonce,
                        acct.next_codehash,
                    ) {
                        self.pool_accounts.insert(acct.address, None);
                    } else {
                        self.pool_accounts.insert(
                            acct.address,
                            Some(SimAccountInfo::new(
                                acct.next_balance,
                                acct.next_nonce,
                                normalize_overlay_codehash(acct.next_codehash),
                                None,
                            )),
                        );
                    }
                }
                AccountTransitionKind::Changed | AccountTransitionKind::Created => {
                    if is_overlay_eip161_empty(
                        acct.next_balance,
                        acct.next_nonce,
                        acct.next_codehash,
                    ) {
                        self.pool_accounts.insert(acct.address, None);
                        self.pool_wiped_storage.insert(acct.address);
                        self.pool_storage.remove(&acct.address);
                    } else {
                        self.pool_accounts.insert(
                            acct.address,
                            Some(SimAccountInfo::new(
                                acct.next_balance,
                                acct.next_nonce,
                                normalize_overlay_codehash(acct.next_codehash),
                                None,
                            )),
                        );
                    }
                }
            }
        }

        for slot in &diff.storage_diffs {
            if !pool_addr_index.contains_key(&AddressBytes::from(slot.address)) {
                continue;
            }
            self.pool_storage
                .entry(slot.address)
                .or_default()
                .insert(slot.slot, slot.next_value);
        }
    }

    fn ensure_materialized(&mut self) -> Option<&CoWStateDelta> {
        if !self.pending_diffs.is_empty() {
            for diff in self.pending_diffs.drain(..) {
                let block_delta = diff.to_cow_state_delta();
                match self.materialized.as_mut() {
                    Some(acc) => acc.merge_owned(block_delta),
                    None => self.materialized = Some(block_delta),
                }
            }
            self.pool_accounts.clear();
            self.pool_wiped_storage.clear();
            self.pool_storage.clear();
            self.deployed_code_refs.clear();
            self.all_diffs.clear();
        }
        self.materialized.as_ref()
    }

    fn as_ref(&self) -> PriorOverlayRef<'_> {
        self.materialized.as_ref().map_or_else(
            || {
                if self.pending_diffs.is_empty() {
                    PriorOverlayRef::None
                } else {
                    PriorOverlayRef::PoolScoped {
                        accounts: &self.pool_accounts,
                        wiped_storage: &self.pool_wiped_storage,
                        storage: &self.pool_storage,
                        all_diffs: &self.all_diffs,
                        deployed_code_refs: &self.deployed_code_refs,
                    }
                }
            },
            PriorOverlayRef::Full,
        )
    }
}

impl PriorOverlayProvider for LazyPriorOverlay<'_> {
    fn materialize_prior_overlay(&mut self) -> Option<&CoWStateDelta> {
        self.ensure_materialized()
    }
}

enum PriorOverlayRef<'a> {
    None,
    Full(&'a CoWStateDelta),
    PoolScoped {
        accounts: &'a HashMap<Address, Option<hpm_sim::SimAccountInfo>>,
        wiped_storage: &'a HashSet<Address>,
        storage: &'a HashMap<Address, HashMap<alloy_primitives::U256, alloy_primitives::U256>>,
        all_diffs: &'a [&'a BundleDiffView],
        deployed_code_refs: &'a [(usize, usize)],
    },
}

/// Lightweight block-scoped post-state overlay covering strictly the tracked pools touched in the
/// current block (`Tier-A` fast path).
///
/// Mirrors [`LayeredOverlayDb`] + [`BundleDiffView::to_cow_state_delta`] read precedence
/// (`current block -> prior_overlay -> base`) including EIP-161 empty-account deletion,
/// `Destroyed`/`DestroyedAgain`/`DestroyedChanged` storage wipes, and multi-tx latest-write-wins
/// storage overrides without allocating a full-block nested `CoWStateDelta` for unrelated
/// contracts. Whenever any touched pool requires Tier-B EVM execution (or structural admission
/// already built `block_overlay`), callers fall back cleanly to the full `CoWStateDelta`.
struct TierATouchedOverlay<'a, B: SimStateRead> {
    base: &'a B,
    prior_overlay: PriorOverlayRef<'a>,
    deployed_codes: &'a [hpm_exex_core::DeployedCodeDiff],
    accounts: HashMap<Address, Option<hpm_sim::SimAccountInfo>>,
    wiped_storage: HashSet<Address>,
    storage: TouchedStorageMap,
}

#[inline]
fn normalize_overlay_codehash(hash: B256) -> B256 {
    if hash.is_zero() {
        alloy_primitives::KECCAK256_EMPTY
    } else {
        hash
    }
}

#[inline]
fn is_overlay_eip161_empty(balance: alloy_primitives::U256, nonce: u64, codehash: B256) -> bool {
    balance.is_zero()
        && nonce == 0
        && (codehash == alloy_primitives::KECCAK256_EMPTY || codehash.is_zero())
}

#[inline]
fn is_touched_pool_address(
    address: Address,
    touched_pools: &[(Address, PoolKindTag, u32, PoolId)],
    pool_addr_index: &HashMap<AddressBytes, PoolIndexEntry>,
) -> bool {
    if touched_pools.len() <= 16 {
        touched_pools.iter().any(|&(addr, _, _, _)| addr == address)
    } else {
        pool_addr_index.contains_key(&AddressBytes::from(address))
    }
}

impl<'a, B: SimStateRead> TierATouchedOverlay<'a, B> {
    fn new(
        base: &'a B,
        prior_overlay: PriorOverlayRef<'a>,
        diff: &'a BundleDiffView,
        touched_pools: &[(Address, PoolKindTag, u32, PoolId)],
        storage: TouchedStorageMap,
        pool_addr_index: &HashMap<AddressBytes, PoolIndexEntry>,
    ) -> Self {
        use hpm_exex_core::AccountTransitionKind;
        use hpm_sim::SimAccountInfo;

        let mut accounts: HashMap<Address, Option<SimAccountInfo>> = HashMap::new();
        let mut wiped_storage: HashSet<Address> = HashSet::new();

        for acct in &diff.account_diffs {
            if !is_touched_pool_address(acct.address, touched_pools, pool_addr_index) {
                continue;
            }
            match acct.status {
                AccountTransitionKind::Destroyed | AccountTransitionKind::DestroyedAgain => {
                    accounts.insert(acct.address, None);
                    wiped_storage.insert(acct.address);
                }
                AccountTransitionKind::DestroyedChanged => {
                    wiped_storage.insert(acct.address);
                    if is_overlay_eip161_empty(
                        acct.next_balance,
                        acct.next_nonce,
                        acct.next_codehash,
                    ) {
                        accounts.insert(acct.address, None);
                    } else {
                        accounts.insert(
                            acct.address,
                            Some(SimAccountInfo::new(
                                acct.next_balance,
                                acct.next_nonce,
                                normalize_overlay_codehash(acct.next_codehash),
                                None,
                            )),
                        );
                    }
                }
                AccountTransitionKind::Changed | AccountTransitionKind::Created => {
                    if is_overlay_eip161_empty(
                        acct.next_balance,
                        acct.next_nonce,
                        acct.next_codehash,
                    ) {
                        accounts.insert(acct.address, None);
                        wiped_storage.insert(acct.address);
                    } else {
                        accounts.insert(
                            acct.address,
                            Some(SimAccountInfo::new(
                                acct.next_balance,
                                acct.next_nonce,
                                normalize_overlay_codehash(acct.next_codehash),
                                None,
                            )),
                        );
                    }
                }
            }
        }

        Self {
            base,
            prior_overlay,
            deployed_codes: &diff.deployed_codes,
            accounts,
            wiped_storage,
            storage,
        }
    }
}

impl<B: SimStateRead> SimStateRead for TierATouchedOverlay<'_, B> {
    fn basic_account(
        &self,
        address: Address,
    ) -> Result<Option<hpm_sim::SimAccountInfo>, hpm_sim::SimError> {
        if let Some(entry) = self.accounts.get(&address) {
            return Ok(entry.as_ref().map(hpm_sim::SimAccountInfo::without_code));
        }
        match self.prior_overlay {
            PriorOverlayRef::None => {}
            PriorOverlayRef::Full(prior) => {
                if let Some(entry) = prior.accounts.get(&address) {
                    return Ok(entry.as_ref().map(hpm_sim::SimAccountInfo::without_code));
                }
            }
            PriorOverlayRef::PoolScoped { accounts, .. } => {
                if let Some(entry) = accounts.get(&address) {
                    return Ok(entry.as_ref().map(hpm_sim::SimAccountInfo::without_code));
                }
            }
        }
        self.base.basic_account(address)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<hpm_sim::SimBytecode, hpm_sim::SimError> {
        if code_hash == alloy_primitives::KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(hpm_sim::SimBytecode::empty());
        }
        for deployed in self.deployed_codes.iter().rev() {
            if deployed.codehash == code_hash
                && alloy_primitives::keccak256(deployed.bytecode.as_ref()) == code_hash
            {
                return Ok(hpm_sim::SimBytecode::from_stored(Bytes::copy_from_slice(
                    &deployed.bytecode,
                )));
            }
        }
        match self.prior_overlay {
            PriorOverlayRef::None => {}
            PriorOverlayRef::Full(prior) => {
                if let Some(code) = prior.contracts.get(&code_hash) {
                    return Ok(code.share());
                }
            }
            PriorOverlayRef::PoolScoped {
                all_diffs,
                deployed_code_refs,
                ..
            } => {
                for &(diff_idx, code_idx) in deployed_code_refs.iter().rev() {
                    if let Some(deployed) = all_diffs
                        .get(diff_idx)
                        .and_then(|d| d.deployed_codes.get(code_idx))
                        && deployed.codehash == code_hash
                        && alloy_primitives::keccak256(deployed.bytecode.as_ref()) == code_hash
                    {
                        return Ok(hpm_sim::SimBytecode::from_stored(Bytes::copy_from_slice(
                            &deployed.bytecode,
                        )));
                    }
                }
            }
        }
        self.base.code_by_hash(code_hash)
    }

    fn storage_at(
        &self,
        address: Address,
        slot: alloy_primitives::U256,
    ) -> Result<alloy_primitives::U256, hpm_sim::SimError> {
        if let Some(&value) = self.storage.get(&(address, slot)) {
            return Ok(value);
        }
        if self.wiped_storage.contains(&address) {
            return Ok(alloy_primitives::U256::ZERO);
        }
        if !self.accounts.is_empty() && matches!(self.accounts.get(&address), Some(None)) {
            return Ok(alloy_primitives::U256::ZERO);
        }
        match self.prior_overlay {
            PriorOverlayRef::None => {}
            PriorOverlayRef::Full(prior) => {
                if let Some(acct_storage) = prior.storage.get(&address) {
                    if let Some(&value) = acct_storage.slots.get(&slot) {
                        return Ok(value);
                    }
                    if acct_storage.wiped {
                        return Ok(alloy_primitives::U256::ZERO);
                    }
                }
                if !prior.accounts.is_empty() && matches!(prior.accounts.get(&address), Some(None))
                {
                    return Ok(alloy_primitives::U256::ZERO);
                }
            }
            PriorOverlayRef::PoolScoped {
                accounts,
                wiped_storage,
                storage,
                ..
            } => {
                if let Some(slots) = storage.get(&address)
                    && let Some(&value) = slots.get(&slot)
                {
                    return Ok(value);
                }
                if wiped_storage.contains(&address) {
                    return Ok(alloy_primitives::U256::ZERO);
                }
                if !accounts.is_empty() && matches!(accounts.get(&address), Some(None)) {
                    return Ok(alloy_primitives::U256::ZERO);
                }
            }
        }
        self.base.storage_at(address, slot)
    }

    fn block_hash(&self, number: u64) -> Result<B256, hpm_sim::SimError> {
        if let PriorOverlayRef::Full(prior) = self.prior_overlay
            && let Some(&hash) = prior.block_hashes.get(&number)
        {
            return Ok(hash);
        }
        self.base.block_hash(number)
    }
}

fn touched_pools_need_tier_b<B: SimStateRead>(
    decoders: &SlotDecoderRegistry,
    discovery: &UniversalDiscoveryEngine,
    state: &B,
    touched_pools: &[(Address, PoolKindTag, u32, PoolId)],
    block_number: u64,
) -> bool {
    for &(addr, kind, _, _) in touched_pools {
        let codehash = resolve_verified_codehash(state, discovery, addr);
        let needs = match kind {
            PoolKindTag::UniV2 => decoders.needs_univ2_session(addr, codehash, block_number),
            PoolKindTag::UniV3 | PoolKindTag::AeroCl => {
                decoders.needs_clmm_session(addr, codehash, block_number)
            }
            PoolKindTag::AeroV2 => decoders.needs_solidly_v2_session(addr, codehash, block_number),
            PoolKindTag::Erc4626 => true,
            _ => false,
        };
        if needs {
            return true;
        }
    }
    false
}

#[expect(
    clippy::too_many_arguments,
    reason = "dispatches Tier-A lazy touched-pool overlay vs full CoWStateDelta Tier-B fallback with disjoint borrows"
)]
fn materialize_touched_pools_for_block<B: SimStateRead>(
    base: &B,
    prior_overlay: &mut LazyPriorOverlay<'_>,
    block_overlay: &mut Option<CoWStateDelta>,
    diff: &BundleDiffView,
    touched_pools: &[(Address, PoolKindTag, u32, PoolId)],
    touched_storage: TouchedStorageMap,
    pool_addr_index: &HashMap<AddressBytes, PoolIndexEntry>,
    decoders: &mut SlotDecoderRegistry,
    discovery: &UniversalDiscoveryEngine,
    protocols: &ProtocolStateIndexer,
    next_pools: &mut PoolSnapshot,
    frame: &CanonicalBlockFrame,
    block_delta: &mut ReversibleBlockDelta,
    aux_delta: &mut ReversibleAuxiliaryDelta,
    touched_pool_ids: &mut Vec<u32>,
) -> Result<(), ExExIndexerError> {
    if let Some(overlay_ref) = block_overlay.as_ref() {
        let prior_ref = prior_overlay.ensure_materialized();
        let post_state = LayeredOverlayDb::with_layers(base, prior_ref, None, Some(overlay_ref));
        return materialize_touched_pools(
            decoders,
            discovery,
            protocols,
            next_pools,
            frame,
            touched_pools,
            &post_state,
            block_delta,
            aux_delta,
            touched_pool_ids,
        );
    }

    let tier_a_overlay = TierATouchedOverlay::new(
        base,
        prior_overlay.as_ref(),
        diff,
        touched_pools,
        touched_storage,
        pool_addr_index,
    );
    if touched_pools_need_tier_b(
        decoders,
        discovery,
        &tier_a_overlay,
        touched_pools,
        frame.header.number,
    ) {
        drop(tier_a_overlay);
        let prior_ref = prior_overlay.ensure_materialized();
        let overlay_ref = block_overlay.get_or_insert_with(|| diff.to_cow_state_delta());
        let post_state = LayeredOverlayDb::with_layers(base, prior_ref, None, Some(overlay_ref));
        return materialize_touched_pools(
            decoders,
            discovery,
            protocols,
            next_pools,
            frame,
            touched_pools,
            &post_state,
            block_delta,
            aux_delta,
            touched_pool_ids,
        );
    }

    materialize_touched_pools(
        decoders,
        discovery,
        protocols,
        next_pools,
        frame,
        touched_pools,
        &tier_a_overlay,
        block_delta,
        aux_delta,
        touched_pool_ids,
    )
}

fn collect_touched_pools_with_tier_a_storage(
    diff: &BundleDiffView,
    extracted: &crate::extract::BlockExtractionResult,
    pool_addr_index: &HashMap<AddressBytes, PoolIndexEntry>,
) -> (Vec<(Address, PoolKindTag, u32, PoolId)>, TouchedStorageMap) {
    let mut touched = Vec::with_capacity(
        diff.storage_diffs
            .len()
            .saturating_add(extracted.ch1_signals.len())
            .min(256),
    );
    let mut touched_storage: TouchedStorageMap = HashMap::new();
    let mut last_lookup: Option<(Address, Option<PoolIndexEntry>)> = None;

    for s in &diff.storage_diffs {
        let entry = match last_lookup {
            Some((cached_addr, cached_entry)) if cached_addr == s.address => cached_entry,
            _ => {
                let resolved = pool_addr_index.get(&AddressBytes::from(s.address)).copied();
                last_lookup = Some((s.address, resolved));
                resolved
            }
        };
        if let Some((kind, row, pid)) = entry {
            touched.push((s.address, kind, row, pid));
            touched_storage.insert((s.address, s.slot), s.next_value);
        }
    }
    for sig in &extracted.ch1_signals {
        if let Some(&(kind, row, pid)) = pool_addr_index.get(&AddressBytes::from(sig.address)) {
            touched.push((sig.address, kind, row, pid));
        }
    }
    if touched.len() > 1 {
        touched.sort_unstable_by_key(|&(_, _, _, pid)| pid.0);
        touched.dedup_by_key(|item| item.3.0);
    }
    (touched, touched_storage)
}

fn compute_fast_delta_digest(
    block_delta: &ReversibleBlockDelta,
    aux_delta_rkyv: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hpm.exex.fast_delta_digest.v1");
    hasher.update(&block_delta.block_number.to_le_bytes());
    for d in &block_delta.uni_v2_deltas {
        hasher.update(&d.row_index.to_le_bytes());
        hasher.update(&d.next_reserve0.to_le_bytes());
        hasher.update(&d.next_reserve1.to_le_bytes());
    }
    for d in &block_delta.clmm_deltas {
        hasher.update(&d.row_index.to_le_bytes());
        hasher.update(&d.next_sqrt_price_x96.0);
        hasher.update(&d.next_tick.to_le_bytes());
        hasher.update(&d.next_liquidity.to_le_bytes());
    }
    hasher.update(aux_delta_rkyv);
    *hasher.finalize().as_bytes()
}

fn resolve_verified_codehash<B: SimStateRead>(
    state: &B,
    discovery: &UniversalDiscoveryEngine,
    addr: Address,
) -> B256 {
    if let Some((_impl_addr, codehash)) = discovery.proxy_impl_binding(addr) {
        return codehash;
    }
    state
        .basic_account(addr)
        .ok()
        .flatten()
        .map_or(B256::ZERO, |info| info.normalized_code_hash())
}

fn copy_checkpoint(ckpt: &ExExCheckpoint) -> ExExCheckpoint {
    ExExCheckpoint {
        chain_id: ckpt.chain_id,
        block_number: ckpt.block_number,
        block_hash: ckpt.block_hash,
        parent_hash: ckpt.parent_hash,
        state_root: ckpt.state_root,
        reorg_epoch: ckpt.reorg_epoch,
        wal_generation: ckpt.wal_generation,
        finished_height: ckpt.finished_height,
        rkyv_snapshot_file: String::from(ckpt.rkyv_snapshot_file.as_str()),
        watchlist_revision: ckpt.watchlist_revision,
    }
}

fn copy_published_header(header: &PublishedSnapshotHeader) -> PublishedSnapshotHeader {
    PublishedSnapshotHeader {
        chain_id: header.chain_id,
        block_number: header.block_number,
        block_hash: header.block_hash,
        parent_hash: header.parent_hash,
        state_root: header.state_root,
        timestamp: header.timestamp,
        generation: header.generation,
        format_version: header.format_version,
        pool_snapshot_blake3: header.pool_snapshot_blake3,
        rkyv_snapshot_path: String::from(header.rkyv_snapshot_path.as_str()),
        bridge_snapshot_path: header.bridge_snapshot_path.as_deref().map(String::from),
        protocol_snapshot_path: header.protocol_snapshot_path.as_deref().map(String::from),
    }
}

fn push_unique_risk(out: &mut Vec<ProtocolRiskSignal>, signal: ProtocolRiskSignal) {
    if !out.contains(&signal) {
        out.push(signal);
    }
}

#[inline]
fn clone_receipt_log(log: &CommittedReceiptLog) -> CommittedReceiptLog {
    CommittedReceiptLog {
        block_number: log.block_number,
        tx_index: log.tx_index,
        tx_hash: log.tx_hash,
        log_index: log.log_index,
        address: log.address,
        topics: smallvec::SmallVec::from_slice(&log.topics),
        data: Bytes::clone(&log.data),
    }
}

enum BucketLookup {
    /// Strictly ascending contiguous block heights `[first_block, first_block + len)`.
    Contiguous { first_block: u64, len: usize },
    /// Arbitrary block heights (gapped, out-of-order, or containing duplicate heights).
    Mapped(HashMap<u64, usize>),
}

impl BucketLookup {
    #[inline]
    fn slot(&self, block_number: u64) -> Option<usize> {
        match self {
            Self::Contiguous { first_block, len } => {
                let offset = block_number.checked_sub(*first_block)?;
                let slot = usize::try_from(offset).ok()?;
                (slot < *len).then_some(slot)
            }
            Self::Mapped(map) => map.get(&block_number).copied(),
        }
    }
}

/// `O(L + B)` per-block receipt log partitioner with single-buffer reuse across a committed batch.
enum BatchReceiptLogPlan<'a> {
    /// No receipt logs match any block in the batch (`0` scans, `0` allocations).
    Empty,
    /// Strictly ascending `blocks` and non-decreasing `logs` by `block_number`: single forward
    /// cursor with zero partition allocations.
    SortedMonotonic {
        logs: &'a [CommittedReceiptLog],
        cursor: usize,
    },
    /// Compressed sparse row (CSR) bucket fallback for unsorted logs or non-monotonic / duplicate
    /// block heights. Preserves exact original log ordering and replays full buckets for duplicate
    /// block heights without consuming them.
    Bucketed {
        logs: &'a [CommittedReceiptLog],
        lookup: BucketLookup,
        offsets: Vec<usize>,
        indices: Vec<usize>,
    },
}

impl<'a> BatchReceiptLogPlan<'a> {
    fn new(blocks: &[CanonicalBlockFrame], logs: &'a [CommittedReceiptLog]) -> Self {
        if logs.is_empty() || blocks.is_empty() {
            return Self::Empty;
        }

        let mut blocks_strictly_ascending = true;
        let mut blocks_contiguous = true;
        let mut prev_blk: Option<u64> = None;
        for frame in blocks {
            let blk = frame.header.number;
            if let Some(prev) = prev_blk {
                if blk <= prev {
                    blocks_strictly_ascending = false;
                    blocks_contiguous = false;
                } else if prev.checked_add(1) != Some(blk) {
                    blocks_contiguous = false;
                }
            }
            prev_blk = Some(blk);
        }

        if blocks_strictly_ascending {
            let mut logs_sorted = true;
            let mut prev_log_blk = 0u64;
            for log in logs {
                if log.block_number < prev_log_blk {
                    logs_sorted = false;
                    break;
                }
                prev_log_blk = log.block_number;
            }
            if logs_sorted {
                return Self::SortedMonotonic { logs, cursor: 0 };
            }
        }

        let (lookup, num_buckets) = if blocks_contiguous {
            let first_block = blocks.first().map_or(0, |f| f.header.number);
            let len = blocks.len();
            (BucketLookup::Contiguous { first_block, len }, len)
        } else {
            let mut map: HashMap<u64, usize> = HashMap::with_capacity(blocks.len());
            let mut next_slot = 0usize;
            for frame in blocks {
                map.entry(frame.header.number).or_insert_with(|| {
                    let slot = next_slot;
                    next_slot = next_slot.saturating_add(1);
                    slot
                });
            }
            (BucketLookup::Mapped(map), next_slot)
        };

        let mut counts = vec![0usize; num_buckets];
        let mut total_matched = 0usize;
        for log in logs {
            if let Some(slot) = lookup.slot(log.block_number)
                && let Some(cnt) = counts.get_mut(slot)
            {
                *cnt = cnt.saturating_add(1);
                total_matched = total_matched.saturating_add(1);
            }
        }
        if total_matched == 0 {
            return Self::Empty;
        }

        let mut offsets = Vec::with_capacity(num_buckets.saturating_add(1));
        let mut acc = 0usize;
        offsets.push(0);
        for &cnt in &counts {
            acc = acc.saturating_add(cnt);
            offsets.push(acc);
        }
        if let Some(starts) = offsets.get(..num_buckets) {
            counts.copy_from_slice(starts);
        }
        let mut indices = vec![0usize; total_matched];
        for (log_idx, log) in logs.iter().enumerate() {
            if let Some(slot) = lookup.slot(log.block_number)
                && let Some(cursor) = counts.get_mut(slot)
                && let Some(dst) = indices.get_mut(*cursor)
            {
                *dst = log_idx;
                *cursor = cursor.saturating_add(1);
            }
        }

        Self::Bucketed {
            logs,
            lookup,
            offsets,
            indices,
        }
    }

    fn fill_for_block(&mut self, block_number: u64, out: &mut BundleDiffView) {
        out.first_block = block_number;
        out.receipt_logs.clear();
        match self {
            Self::Empty => {}
            Self::SortedMonotonic { logs, cursor } => {
                while let Some(log) = logs.get(*cursor) {
                    if log.block_number < block_number {
                        *cursor = cursor.saturating_add(1);
                    } else {
                        break;
                    }
                }
                let start = *cursor;
                while let Some(log) = logs.get(*cursor) {
                    if log.block_number == block_number {
                        *cursor = cursor.saturating_add(1);
                    } else {
                        break;
                    }
                }
                if let Some(slice) = logs.get(start..*cursor)
                    && !slice.is_empty()
                {
                    out.receipt_logs.reserve(slice.len());
                    out.receipt_logs.extend(slice.iter().map(clone_receipt_log));
                }
            }
            Self::Bucketed {
                logs,
                lookup,
                offsets,
                indices,
            } => {
                if let Some(slot) = lookup.slot(block_number)
                    && let (Some(&start), Some(&end)) =
                        (offsets.get(slot), offsets.get(slot.saturating_add(1)))
                    && let Some(bucket) = indices.get(start..end)
                    && !bucket.is_empty()
                {
                    out.receipt_logs.reserve(bucket.len());
                    for &log_idx in bucket {
                        if let Some(log) = logs.get(log_idx) {
                            out.receipt_logs.push(clone_receipt_log(log));
                        }
                    }
                }
            }
        }
    }
}

fn decode_aux_delta(bytes: &[u8]) -> Result<ReversibleAuxiliaryDelta, ExExIndexerError> {
    if bytes.as_ptr().align_offset(16) == 0 {
        return decode_aligned_aux_delta(bytes);
    }
    let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
    aligned.extend_from_slice(bytes);
    decode_aligned_aux_delta(aligned.as_slice())
}

fn decode_aligned_aux_delta(bytes: &[u8]) -> Result<ReversibleAuxiliaryDelta, ExExIndexerError> {
    let archived = rkyv::access::<rkyv::Archived<ReversibleAuxiliaryDelta>, RkyvError>(bytes)
        .map_err(|err| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("aux_delta bytecheck: {err}"))
        })?;
    rkyv::deserialize::<ReversibleAuxiliaryDelta, RkyvError>(archived).map_err(|err| {
        ExExIndexerError::WalOrCheckpointCorrupt(format!("aux_delta deserialize: {err}"))
    })
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "startup recovery/initialization restoring pools, discovery, bridges, protocols, watch sets, and durable pins together"
)]
fn recover_or_init_pools(
    chain: Chain,
    initial_pools: PoolSnapshot,
    wal: &ExExUndoWal,
    publisher: &SnapshotPublisher,
    discovery: &mut UniversalDiscoveryEngine,
    bridges: &mut BridgeStateIndexer,
    protocols: &mut ProtocolStateIndexer,
    watch_sets: &mut ExtractionWatchSets,
) -> Result<(Arc<PoolSnapshot>, ExExCheckpoint), ExExIndexerError> {
    if let Some(existing) = wal.load_checkpoint(chain)? {
        // D1-05: Restore persisted discovery, bridge, and protocol state alongside working_pools
        // BEFORE staging & publishing the recovered snapshot at `existing.block_number`!
        if let Some(sub_state) = wal.load_subsystem_state(chain)? {
            for (_, rec) in &sub_state.discovery.entities {
                watch_discovered_entity(watch_sets, &rec.entity);
            }
            for &(proxy, _, _) in &sub_state.discovery.proxy_impl_bindings {
                watch_sets
                    .watched_protocols_and_proxies
                    .insert(proxy.to_address());
            }
            for (beacon, children) in &sub_state.discovery.beacon_reverse_index {
                let child_count = u32::try_from(children.len()).unwrap_or(u32::MAX);
                watch_sets
                    .watched_beacons
                    .insert(beacon.to_address(), child_count);
            }
            discovery.restore_from_state_snapshot(sub_state.discovery);
            bridges.restore_from_full_state(sub_state.bridges);
            protocols.restore_from_full_state(&sub_state.protocols);
        }
        bridges.set_head(existing.block_number, existing.block_hash);
        protocols.set_head(existing.block_number, existing.block_hash);

        let recovered_pools = if !existing.rkyv_snapshot_file.is_empty()
            && Path::new(&existing.rkyv_snapshot_file).exists()
        {
            let aligned = PoolSnapshot::read_aligned_file(Path::new(&existing.rkyv_snapshot_file))?;
            let snap = PoolSnapshot::from_rkyv_bytes(aligned.as_slice())?;
            reconcile_recovered_snapshot(chain, wal, &existing, snap)?
        } else if initial_pools.header.block_number == existing.block_number
            && initial_pools.header.block_hash == existing.block_hash
        {
            initial_pools
        } else {
            return Err(ExExIndexerError::BackfillBootstrapStateRootMismatch {
                chain,
                block_number: existing.block_number,
                expected: existing.block_hash.to_b256(),
                observed: initial_pools.header.block_hash.to_b256(),
            });
        };

        let working_arc = Arc::new(recovered_pools);
        let staged = publisher.stage_publication_with_delta_digest(
            chain,
            Arc::clone(&working_arc),
            Arc::new(bridges.snapshot()),
            Arc::new(protocols.snapshot()),
            SnapshotDiskPolicy::ForceWrite,
            PoolValidationState::Validated,
            None,
        )?;
        let pub_outcome = publisher.activate_staged(staged);
        let updated_ckpt =
            wal.persist_snapshot_file(chain, &pub_outcome.snapshot.header.rkyv_snapshot_path)?;
        publisher.pin_durable_checkpoint_path(&updated_ckpt.rkyv_snapshot_file);
        publisher.pin_active_checkpoint_path(&updated_ckpt.rkyv_snapshot_file);
        Ok((working_arc, updated_ckpt))
    } else {
        let working_arc = Arc::new(initial_pools);
        bridges.set_head(
            working_arc.header.block_number,
            working_arc.header.block_hash,
        );
        protocols.set_head(
            working_arc.header.block_number,
            working_arc.header.block_hash,
        );
        let staged = publisher.stage_publication_with_delta_digest(
            chain,
            Arc::clone(&working_arc),
            Arc::new(bridges.snapshot()),
            Arc::new(protocols.snapshot()),
            SnapshotDiskPolicy::ForceWrite,
            PoolValidationState::Validated,
            None,
        )?;
        let anchor_header = snapshot_header_to_block_header(working_arc.header, 0);
        let initial_subsystems = build_subsystem_state_snapshot(
            chain,
            anchor_header.block_number,
            anchor_header.block_hash,
            discovery,
            bridges,
            protocols,
        );
        let initial_meta = build_subsystem_meta_snapshot(
            chain,
            anchor_header.block_number,
            anchor_header.block_hash,
            discovery,
            bridges,
            protocols,
        );
        let initial_write = WalSubsystemWrite::FullKeyed {
            full: &initial_subsystems,
            meta: &initial_meta,
        };
        let (ckpt, _barrier) = wal.commit_genesis_checkpoint_with_subsystem_write(
            chain,
            anchor_header,
            &staged.header().rkyv_snapshot_path,
            0,
            Some(&initial_write),
        )?;
        publisher.pin_durable_checkpoint_path(&ckpt.rkyv_snapshot_file);
        publisher.pin_active_checkpoint_path(&ckpt.rkyv_snapshot_file);
        let _ = publisher.activate_staged(staged);
        Ok((working_arc, ckpt))
    }
}

fn reconcile_recovered_snapshot(
    chain: Chain,
    wal: &ExExUndoWal,
    existing: &ExExCheckpoint,
    mut snap: PoolSnapshot,
) -> Result<PoolSnapshot, ExExIndexerError> {
    if snap.header.block_number == existing.block_number {
        if snap.header.block_hash != existing.block_hash {
            return Err(ExExIndexerError::BackfillBootstrapStateRootMismatch {
                chain,
                block_number: existing.block_number,
                expected: existing.block_hash.to_b256(),
                observed: snap.header.block_hash.to_b256(),
            });
        }
        return Ok(snap);
    }

    if snap.header.block_number > existing.block_number {
        return Err(ExExIndexerError::BackfillBootstrapStateRootMismatch {
            chain,
            block_number: existing.block_number,
            expected: existing.block_hash.to_b256(),
            observed: snap.header.block_hash.to_b256(),
        });
    }

    // Cadenced `.rkyv` disk checkpoints (e.g. Base Denim 5-block / 1 s cadence) trail
    // `exex_checkpoints` by `< cadence` blocks while every block is committed to `redb`.
    // Verify base header parity and replay committed WAL deltas forward (`SPEC-15 §4.3.3`).
    if let Some(base_header) = wal.load_block_header(chain, snap.header.block_number)?
        && base_header.block_hash != snap.header.block_hash
    {
        return Err(ExExIndexerError::BackfillBootstrapStateRootMismatch {
            chain,
            block_number: snap.header.block_number,
            expected: base_header.block_hash.to_b256(),
            observed: snap.header.block_hash.to_b256(),
        });
    }

    let entries =
        wal.load_forward_pool_deltas(chain, snap.header.block_number, existing.block_number)?;
    let mut touched: Vec<PoolId> = Vec::new();
    for (header, pool_undo) in entries {
        if header.parent_hash != snap.header.block_hash {
            return Err(ExExIndexerError::BackfillBootstrapStateRootMismatch {
                chain,
                block_number: header.block_number,
                expected: snap.header.block_hash.to_b256(),
                observed: header.parent_hash.to_b256(),
            });
        }
        if pool_undo.pre_block_snapshot_rkyv.is_some() {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "structural AMM admission at block {} missing forced .rkyv checkpoint",
                header.block_number
            )));
        }
        apply_forward_delta_in_place_recovery(&mut snap, &pool_undo.block_delta)?;
        let aux = decode_aux_delta(&pool_undo.aux_delta_rkyv)?;
        forward_aux_delta_onto_snapshot(&mut snap, &aux)?;
        collect_recovery_touched_pool_ids(&snap, &pool_undo.block_delta, &aux, &mut touched);
        let next_header = block_header_to_snapshot_header(chain, header);
        PoolSnapshotMutator::finalize_and_validate_incremental(&mut snap, next_header, &touched)?;
    }

    if snap.header.block_number != existing.block_number
        || snap.header.block_hash != existing.block_hash
    {
        return Err(ExExIndexerError::BackfillBootstrapStateRootMismatch {
            chain,
            block_number: existing.block_number,
            expected: existing.block_hash.to_b256(),
            observed: snap.header.block_hash.to_b256(),
        });
    }

    Ok(snap)
}

fn apply_forward_delta_in_place_recovery(
    snapshot: &mut PoolSnapshot,
    delta: &ReversibleBlockDelta,
) -> Result<(), ExExIndexerError> {
    for d in &delta.uni_v2_deltas {
        let row = usize::try_from(d.row_index).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(String::from("uni_v2 row_index"))
        })?;
        let r0 = snapshot.uni_v2.reserve0.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("uni_v2 row {row}"))
        })?;
        let r1 = snapshot.uni_v2.reserve1.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("uni_v2 row {row}"))
        })?;
        if *r0 != d.prev_reserve0 || *r1 != d.prev_reserve1 {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "uni_v2 row {row} pre-value mismatch before forward block {}: expected ({}, {}), found ({}, {})",
                delta.block_number, d.prev_reserve0, d.prev_reserve1, *r0, *r1
            )));
        }
        *r0 = d.next_reserve0;
        *r1 = d.next_reserve1;
    }

    for d in &delta.clmm_deltas {
        let row = usize::try_from(d.row_index).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(String::from("clmm row_index"))
        })?;
        let clmm = match d.protocol {
            PoolKindTag::UniV3 => &mut snapshot.uni_v3,
            PoolKindTag::AeroCl => &mut snapshot.aero_cl,
            PoolKindTag::UniV4 => &mut snapshot.uni_v4.clmm,
            other => {
                return Err(ExExIndexerError::PoolSnapshotV8InvariantViolation(format!(
                    "non-CLMM protocol {other:?} in ClmmDelta"
                )));
            }
        };
        let sp = clmm.sqrt_price_x96.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("clmm row {row}"))
        })?;
        let tick = clmm.tick.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("clmm row {row}"))
        })?;
        let liq = clmm.liquidity.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("clmm row {row}"))
        })?;
        if *sp != d.prev_sqrt_price_x96 || *tick != d.prev_tick || *liq != d.prev_liquidity {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "clmm {:?} row {row} pre-value mismatch before forward block {}",
                d.protocol, delta.block_number
            )));
        }
        *sp = d.next_sqrt_price_x96;
        *tick = d.next_tick;
        *liq = d.next_liquidity;
    }

    Ok(())
}

fn collect_recovery_touched_pool_ids(
    snapshot: &PoolSnapshot,
    delta: &ReversibleBlockDelta,
    aux: &ReversibleAuxiliaryDelta,
    touched: &mut Vec<PoolId>,
) {
    touched.clear();
    for d in &delta.uni_v2_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = snapshot.uni_v2.pool_ids.get(row)
        {
            touched.push(pid);
        }
    }
    for d in &delta.clmm_deltas {
        if let Ok(row) = usize::try_from(d.row_index) {
            let ids = match d.protocol {
                PoolKindTag::UniV3 => snapshot.uni_v3.pool_ids.as_slice(),
                PoolKindTag::AeroCl => snapshot.aero_cl.pool_ids.as_slice(),
                PoolKindTag::UniV4 => snapshot.uni_v4.clmm.pool_ids.as_slice(),
                _ => &[],
            };
            if let Some(&pid) = ids.get(row) {
                touched.push(pid);
            }
        }
    }
    for d in &aux.aero_v2_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Some(&pid) = snapshot.aero_v2.pool_ids.get(row)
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
}

fn forward_aux_delta_onto_snapshot(
    snapshot: &mut PoolSnapshot,
    aux: &ReversibleAuxiliaryDelta,
) -> Result<(), ExExIndexerError> {
    for d in &aux.aero_v2_deltas {
        let row = usize::try_from(d.row_index).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation("aero_v2 row_index".to_owned())
        })?;
        let r0 = snapshot.aero_v2.reserve0.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("aero_v2 row {row}"))
        })?;
        let r1 = snapshot.aero_v2.reserve1.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("aero_v2 row {row}"))
        })?;
        if *r0 != d.prev_reserve0 || *r1 != d.prev_reserve1 {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "aero_v2 row {row} forward mismatch at block {}",
                aux.block_number
            )));
        }
        *r0 = d.next_reserve0;
        *r1 = d.next_reserve1;
    }

    for d in &aux.erc4626_deltas {
        let row = usize::try_from(d.row_index).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation("erc4626 row_index".to_owned())
        })?;
        let assets = snapshot.erc4626.total_assets.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("erc4626 row {row}"))
        })?;
        let supply = snapshot.erc4626.total_supply.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("erc4626 row {row}"))
        })?;
        if *assets != d.prev_total_assets || *supply != d.prev_total_supply {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "erc4626 row {row} forward mismatch at block {}",
                aux.block_number
            )));
        }
        *assets = d.next_total_assets;
        *supply = d.next_total_supply;
        if let Some(md) = snapshot.erc4626.max_deposit.get_mut(row) {
            *md = d.next_max_deposit;
        }
        if let Some(mr) = snapshot.erc4626.max_redeem.get_mut(row) {
            *mr = d.next_max_redeem;
        }
    }

    Ok(())
}

fn reverse_aux_delta_onto_snapshot(
    snapshot: &mut PoolSnapshot,
    aux: &ReversibleAuxiliaryDelta,
) -> Result<(), ExExIndexerError> {
    for d in aux.aero_v2_deltas.iter().rev() {
        let row = usize::try_from(d.row_index).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation("aero_v2 row_index".to_owned())
        })?;
        let r0 = snapshot.aero_v2.reserve0.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("aero_v2 row {row}"))
        })?;
        let r1 = snapshot.aero_v2.reserve1.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("aero_v2 row {row}"))
        })?;
        if *r0 != d.next_reserve0 || *r1 != d.next_reserve1 {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "aero_v2 row {row} reverse mismatch at block {}",
                aux.block_number
            )));
        }
        *r0 = d.prev_reserve0;
        *r1 = d.prev_reserve1;
    }

    for d in aux.erc4626_deltas.iter().rev() {
        let row = usize::try_from(d.row_index).map_err(|_| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation("erc4626 row_index".to_owned())
        })?;
        let assets = snapshot.erc4626.total_assets.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("erc4626 row {row}"))
        })?;
        let supply = snapshot.erc4626.total_supply.get_mut(row).ok_or_else(|| {
            ExExIndexerError::PoolSnapshotV8InvariantViolation(format!("erc4626 row {row}"))
        })?;
        if *assets != d.next_total_assets || *supply != d.next_total_supply {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "erc4626 row {row} reverse mismatch at block {}",
                aux.block_number
            )));
        }
        *assets = d.prev_total_assets;
        *supply = d.prev_total_supply;
        if let Some(md) = snapshot.erc4626.max_deposit.get_mut(row) {
            *md = d.prev_max_deposit;
        }
        if let Some(mr) = snapshot.erc4626.max_redeem.get_mut(row) {
            *mr = d.prev_max_redeem;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes, U256, address, b256};
    use alloy_sol_types::{SolEvent, sol};
    use hpm_domain::DiagCode;
    use hpm_exex_core::{
        AccountDiff, AccountTransitionKind, CommittedReceiptLog, DeployedCodeDiff,
        DiscoveryTrustTier, DualLaneItem, ProtocolRiskKind, RiskSeverity, StorageSlotDiff,
    };
    use hpm_pool_state::{
        AddressBytes, CustodyKind, I256Bytes, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
        PoolLocator, TokenFlags, TokenId, TokenMeta, UniV2SoA,
    };
    use tempfile::tempdir;

    sol! {
        event PairCreated(address indexed token0, address indexed token1, address pair, uint256 allPairsLength);
        event AnswerUpdated(int256 indexed current, uint256 indexed roundId, uint256 updatedAt);
    }

    const UNIV2_POOL_ADDR: Address = address!("1111111111111111111111111111111111111111");
    const TOKEN0: Address = address!("2222222222222222222222222222222222222222");
    const TOKEN1: Address = address!("3333333333333333333333333333333333333333");
    const ORACLE_ADDR: Address = address!("4444444444444444444444444444444444444444");
    const PROXY_ADDR: Address = address!("5555555555555555555555555555555555555555");

    fn build_baseline_snapshot(chain: Chain, block_number: u64, block_hash: B256) -> PoolSnapshot {
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain,
            number: block_number,
            hash: block_hash,
            parent_hash: B256::ZERO,
            state_root: B256::repeat_byte(0xAA),
            timestamp: 1_750_000_000,
        });
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(TOKEN0),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 0,
            },
            TokenMeta {
                address: AddressBytes::from(TOKEN1),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 0,
            },
        ];
        let locators = vec![PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: PoolFlags::new(
                PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
            ),
            row_index: 0,
        }];
        let csr = PoolGraphCsr::build(2, &[&[TokenId(0), TokenId(1)]], locators).expect("csr");
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        snap.uni_v2 = UniV2SoA {
            pool_ids: vec![PoolId(0)],
            addresses: vec![AddressBytes::from(UNIV2_POOL_ADDR)],
            reserve0: vec![1_000_000],
            reserve1: vec![2_000_000],
            fee_bps: vec![30],
            gas_overhead: vec![105_000],
            ..UniV2SoA::default()
        };
        snap.validate_invariants().expect("valid baseline");
        snap
    }

    fn mk_frame(
        chain: Chain,
        number: u64,
        parent_hash: B256,
        hash: B256,
        timestamp: u64,
    ) -> CanonicalBlockFrame {
        CanonicalBlockFrame {
            header: BlockRef {
                chain,
                number,
                hash,
                parent_hash,
                state_root: B256::repeat_byte(u8::try_from(number % 251).unwrap_or(1)),
                timestamp,
            },
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: Some(0),
            prevrandao: B256::repeat_byte(0x42),
            timestamp_ms: Some(timestamp.saturating_mul(1_000)),
            transactions: Vec::new(),
        }
    }

    fn seed_univ2_witness() -> (OfflineWitnessDb, B256) {
        let mut witness = OfflineWitnessSnapshot::new();
        let actual_hash = witness.insert_contract(
            UNIV2_POOL_ADDR,
            &[0x60, 0x00, 0x60, 0x00, 0xF3],
            U256::ZERO,
            1,
        );
        witness.insert_storage(
            UNIV2_POOL_ADDR,
            U256::from(8u64),
            crate::materialize::encode_univ2_slot8(1_000_000, 2_000_000, 1_750_000_000),
        );
        (
            OfflineWitnessDb::new(witness, WitnessMissPolicy::AllowEmptyAccountLookup),
            actual_hash,
        )
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end silent proxy upgrade, heuristic quarantine, reserve update, and watchlist sync test"
    )]
    fn engine_handles_silent_proxy_upgrade_heuristic_quarantine_and_watchlist_sync() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let g_hash = B256::repeat_byte(0x01);
        let baseline = build_baseline_snapshot(chain, 100, g_hash);
        let (db, pool_codehash) = seed_univ2_witness();

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.cross_verify_interval_blocks = 0; // Tier-A direct test without requiring real getReserves EVM code
        let mut engine = ExExIndexerEngine::open(
            cfg,
            baseline,
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open engine");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        let (_sub_id, mut sub_rx) = engine.publisher().subscribe_events();

        // Sync watchlist so PROXY_ADDR is explicitly watched -> emits WatchlistAck on lane 0!
        let sync = SentinelWatchlistSync {
            chain_id: chain.chain_id().0,
            watchlist_revision: 9,
            watched_pools: vec![AddressBytes::from(UNIV2_POOL_ADDR)],
            watched_singleton_pool_ids: Vec::new(),
            watched_protocols_and_proxies: vec![AddressBytes::from(PROXY_ADDR)],
            watched_oracles: vec![AddressBytes::from(ORACLE_ADDR)],
            watched_bridges: Vec::new(),
            watched_custody_accounts: Vec::new(),
        };
        let ack = engine.apply_watchlist_sync(&sync).expect("watchlist sync");
        assert_eq!(ack.revision, 9);
        assert_eq!(engine.checkpoint().watchlist_revision, 9);

        // Build block 101 containing:
        // (a) Silent EIP-1967 proxy upgrade on PROXY_ADDR with ZERO emitted receipt logs!
        // (b) Unknown CREATE2 heuristic AMM contract (PUSH4 getReserves + swap + token0 + token1)
        //     -> must be quarantined as UnverifiedHeuristic (W9250) and NEVER enter active_pools!
        // (c) UniV2 slot 8 reserve update on UNIV2_POOL_ADDR!
        let heuristic_addr = address!("9999999999999999999999999999999999999999");
        let heuristic_code = Bytes::from(vec![
            0x63, 0x09, 0x02, 0xf1, 0xac, // PUSH4 getReserves()
            0x63, 0x02, 0x2c, 0x0d, 0x9f, // PUSH4 swap(uint,uint,address,bytes)
            0x63, 0x0d, 0xfe, 0x16, 0x81, // PUSH4 token0()
            0x63, 0xd2, 0x12, 0x20, 0xa7, // PUSH4 token1()
            0x00,
        ]);
        let heuristic_hash = crate::discovery::bytecode_keccak256(&heuristic_code);

        let eip1967_impl_slot = U256::from_be_bytes(
            b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc").0,
        );
        let diff_101 = BundleDiffView {
            first_block: 101,
            account_diffs: vec![AccountDiff {
                address: heuristic_addr,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_nonce: 0,
                next_nonce: 1,
                prev_codehash: alloy_primitives::KECCAK256_EMPTY,
                next_codehash: heuristic_hash,
                status: AccountTransitionKind::Created,
            }],
            storage_diffs: vec![
                StorageSlotDiff {
                    address: PROXY_ADDR,
                    slot: eip1967_impl_slot,
                    prev_value: U256::from(1u64),
                    next_value: U256::from(0xBEEFu64),
                },
                StorageSlotDiff {
                    address: UNIV2_POOL_ADDR,
                    slot: U256::from(8u64),
                    prev_value: crate::materialize::encode_univ2_slot8(
                        1_000_000,
                        2_000_000,
                        1_750_000_000,
                    ),
                    next_value: crate::materialize::encode_univ2_slot8(
                        1_500_000,
                        1_800_000,
                        1_750_000_002,
                    ),
                },
            ],
            deployed_codes: vec![DeployedCodeDiff {
                codehash: heuristic_hash,
                bytecode: heuristic_code,
            }],
            receipt_logs: Vec::new(), // ZERO logs!
        };

        let frame_101 = mk_frame(chain, 101, g_hash, B256::repeat_byte(0x02), 1_750_000_002);
        let step = engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![frame_101],
                diff: Arc::new(diff_101),
            })
            .expect("process block 101");

        // 1. FinishedHeight emitted strictly post-WAL commit.
        assert_eq!(step.finished_height_to_emit, Some(101));
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_500_000)
        );
        assert_eq!(
            engine.working_pools().uni_v2.reserve1.first().copied(),
            Some(1_800_000)
        );

        // 2. Silent proxy upgrade detected with 0 logs and emitted as Critical risk signal!
        assert!(step.risk_signals.iter().any(|s| {
            s.severity == RiskSeverity::Critical
                && matches!(
                    s.kind,
                    ProtocolRiskKind::ProxyImplementationChanged { contract, .. }
                        if contract == AddressBytes::from(PROXY_ADDR)
                )
        }));

        // 3. Unknown heuristic contract quarantined (W9250, UnverifiedHeuristic) & NEVER in active_pools!
        assert!(
            step.warnings
                .iter()
                .any(|w| w.diag_code() == DiagCode::W9250)
        );
        assert!(step.discovered_entities.iter().any(|e| {
            e.address == AddressBytes::from(heuristic_addr)
                && e.trust_tier == DiscoveryTrustTier::UnverifiedHeuristic
        }));
        assert_eq!(engine.working_pools().bitmaps.active_pools.len(), 1);
        assert!(engine.working_pools().bitmaps.active_pools.contains(0));

        // 4. Subscriber received WatchlistAck + ProtocolRiskSignal on lane_id = 0 priority!
        let mut saw_ack = false;
        let mut saw_proxy_risk = false;
        while let Some(item) = sub_rx.try_recv() {
            if let DualLaneItem::Priority(ev) = item {
                match ev.as_ref() {
                    IndexerIpcEvent::WatchlistAck { revision: 9, .. } => saw_ack = true,
                    IndexerIpcEvent::ProtocolRiskSignal(sig)
                        if matches!(
                            sig.kind,
                            ProtocolRiskKind::ProxyImplementationChanged { .. }
                        ) =>
                    {
                        saw_proxy_risk = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_ack);
        assert!(saw_proxy_risk);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "adversarial 16-block fork, reorg, revert, bit-for-bit restoration, and warm restart integration test"
    )]
    fn adversarial_16_block_reorg_and_revert_restore_state_bit_for_bit_without_advancing_finished_height()
     {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let g_hash = B256::repeat_byte(0x01);
        let baseline = build_baseline_snapshot(chain, 100, g_hash);
        let (db, pool_codehash) = seed_univ2_witness();

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.max_undo_depth = 16;
        cfg.cross_verify_interval_blocks = 0;

        let mut engine = ExExIndexerEngine::open(
            cfg.clone(),
            baseline,
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open engine");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );
        engine
            .protocols_mut()
            .register_oracle(crate::protocols::OracleFeedState {
                oracle_kind: crate::protocols::ORACLE_KIND_CHAINLINK,
                contract: AddressBytes::from(ORACLE_ADDR),
                feed_id: None,
                answer: I256Bytes::from(
                    alloy_primitives::I256::try_from(200_000_000_000_i64).expect("i256"),
                ),
                decimals: 8,
                confidence_bps: 0,
                updated_at_secs: 1_750_000_000,
                heartbeat_secs: 3_600,
                min_answer: I256Bytes::from(
                    alloy_primitives::I256::try_from(1_000_000_000_i64).expect("i256"),
                ),
                max_answer: I256Bytes::from(
                    alloy_primitives::I256::try_from(10_000_000_000_000_i64).expect("i256"),
                ),
            });

        // Commit anchor block 101 and capture exact bit-for-bit snapshots to verify later!
        let hash_101 = B256::repeat_byte(0x02);
        let diff_101 = BundleDiffView {
            first_block: 101,
            storage_diffs: vec![StorageSlotDiff {
                address: UNIV2_POOL_ADDR,
                slot: U256::from(8u64),
                prev_value: crate::materialize::encode_univ2_slot8(
                    1_000_000,
                    2_000_000,
                    1_750_000_000,
                ),
                next_value: crate::materialize::encode_univ2_slot8(
                    1_100_000,
                    1_900_000,
                    1_750_000_002,
                ),
            }],
            ..BundleDiffView::default()
        };
        let s101 = engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![mk_frame(chain, 101, g_hash, hash_101, 1_750_000_002)],
                diff: Arc::new(diff_101),
            })
            .expect("commit 101");
        assert_eq!(s101.finished_height_to_emit, Some(101));

        let anchor_pools_bytes = engine
            .working_pools()
            .to_rkyv_bytes()
            .expect("anchor pools");
        let anchor_bridges = engine.bridges().snapshot();
        let anchor_protocols = engine.protocols().snapshot();

        // Now mine a 16-block fork (102..=117) mutating reserves, admitting a new factory pool,
        // and updating the oracle every block!
        let known_factory = *engine
            .discovery()
            .factories()
            .keys()
            .next()
            .expect("at least one seeded Base factory");
        let mut prev_hash = hash_101;
        let mut prev_r0 = 1_100_000u128;
        let mut prev_r1 = 1_900_000u128;
        let mut fork_refs = Vec::new();
        for step in 1u64..=16u64 {
            let h = 101u64.saturating_add(step);
            let next_hash =
                B256::repeat_byte(u8::try_from(10u64.saturating_add(step)).unwrap_or(99));
            let next_r0 = prev_r0.saturating_add(10_000);
            let next_r1 = prev_r1.saturating_sub(5_000);
            let ts = 1_750_000_002u64.saturating_add(step.saturating_mul(2));
            let mut logs = Vec::new();

            // On block 105, emit a verified factory PairCreated creating a new AMM pool (structural CSR change!).
            if h == 105 {
                let new_pair = address!("7777777777777777777777777777777777777777");
                let ev = PairCreated {
                    token0: TOKEN0,
                    token1: TOKEN1,
                    pair: new_pair,
                    allPairsLength: U256::from(1u64),
                };
                let log_data = ev.encode_log_data();
                logs.push(CommittedReceiptLog {
                    block_number: h,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0x55),
                    log_index: 0,
                    address: known_factory,
                    topics: log_data.topics().iter().copied().collect(),
                    data: log_data.data,
                });
            }

            // On block 108, update oracle answer.
            if h == 108 {
                let ev = AnswerUpdated {
                    current: alloy_primitives::I256::try_from(205_000_000_000i64).expect("i256"),
                    roundId: U256::from(5u64),
                    updatedAt: U256::from(ts),
                };
                let log_data = ev.encode_log_data();
                logs.push(CommittedReceiptLog {
                    block_number: h,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0x66),
                    log_index: 1,
                    address: ORACLE_ADDR,
                    topics: log_data.topics().iter().copied().collect(),
                    data: log_data.data,
                });
            }

            let ts_u32 = u32::try_from(ts).unwrap_or(0);
            let diff = BundleDiffView {
                first_block: h,
                storage_diffs: vec![StorageSlotDiff {
                    address: UNIV2_POOL_ADDR,
                    slot: U256::from(8u64),
                    prev_value: crate::materialize::encode_univ2_slot8(
                        prev_r0,
                        prev_r1,
                        ts_u32.saturating_sub(2),
                    ),
                    next_value: crate::materialize::encode_univ2_slot8(next_r0, next_r1, ts_u32),
                }],
                receipt_logs: logs,
                ..BundleDiffView::default()
            };
            let frame = mk_frame(chain, h, prev_hash, next_hash, ts);
            fork_refs.push(frame.header);
            let out = engine
                .process_event(ChainFeedEvent::CanonicalCommitted {
                    chain,
                    blocks: vec![frame],
                    diff: Arc::new(diff),
                })
                .expect("commit fork block");
            assert_eq!(out.finished_height_to_emit, Some(h));
            prev_hash = next_hash;
            prev_r0 = next_r0;
            prev_r1 = next_r1;
        }
        assert_eq!(engine.checkpoint().block_number, 117);
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_260_000)
        );

        // Attempting a 17-block revert (117 -> 100) exceeds max_undo_depth = 16 -> E9002!
        let err = engine
            .process_event(ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks: fork_refs.clone(),
                reverted_to: BlockRef {
                    chain,
                    number: 100,
                    hash: g_hash,
                    parent_hash: B256::ZERO,
                    state_root: B256::repeat_byte(0xAA),
                    timestamp: 1_750_000_000,
                },
            })
            .unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9002);

        // Revert ALL 16 fork blocks (117 -> 101) via CanonicalReverted!
        let rev = engine
            .process_event(ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks: fork_refs,
                reverted_to: BlockRef {
                    chain,
                    number: 101,
                    hash: hash_101,
                    parent_hash: g_hash,
                    state_root: B256::repeat_byte(101),
                    timestamp: 1_750_000_002,
                },
            })
            .expect("revert 16 blocks");

        // FinishedHeight MUST NEVER advance or emit on CanonicalReverted!
        assert_eq!(rev.finished_height_to_emit, None);
        assert_eq!(engine.checkpoint().block_number, 101);
        assert_eq!(engine.checkpoint().finished_height, 101);
        assert_eq!(engine.checkpoint().reorg_epoch, 1);

        // Bit-for-bit restoration of PoolSnapshot, BridgeStateSnapshot, and ProtocolStateSnapshot!
        let restored_pools_bytes = engine.working_pools().to_rkyv_bytes().expect("restored");
        assert_eq!(
            restored_pools_bytes.as_slice(),
            anchor_pools_bytes.as_slice()
        );
        assert_eq!(engine.bridges().snapshot(), anchor_bridges);
        assert_eq!(engine.protocols().snapshot(), anchor_protocols);

        // Now test CanonicalReorged: commit block 102A, then reorg to 102B + 103B.
        let hash_102a = B256::repeat_byte(0xA2);
        let diff_102a = BundleDiffView {
            first_block: 102,
            storage_diffs: vec![StorageSlotDiff {
                address: UNIV2_POOL_ADDR,
                slot: U256::from(8u64),
                prev_value: crate::materialize::encode_univ2_slot8(
                    1_100_000,
                    1_900_000,
                    1_750_000_002,
                ),
                next_value: crate::materialize::encode_univ2_slot8(
                    9_999_999,
                    8_888_888,
                    1_750_000_004,
                ),
            }],
            ..BundleDiffView::default()
        };
        let frame_102a = mk_frame(chain, 102, hash_101, hash_102a, 1_750_000_004);
        let ref_102a = frame_102a.header;
        engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![frame_102a],
                diff: Arc::new(diff_102a),
            })
            .expect("commit 102a");

        let reorg_hash_102 = B256::repeat_byte(0xB2);
        let reorg_hash_103 = B256::repeat_byte(0xB3);
        let reorg_diff_102 = BundleDiffView {
            first_block: 102,
            ..BundleDiffView::default()
        };
        let reorg_diff_103 = BundleDiffView {
            first_block: 103,
            storage_diffs: vec![StorageSlotDiff {
                address: UNIV2_POOL_ADDR,
                slot: U256::from(8u64),
                prev_value: crate::materialize::encode_univ2_slot8(
                    1_100_000,
                    1_900_000,
                    1_750_000_002,
                ),
                next_value: crate::materialize::encode_univ2_slot8(
                    3_333_333,
                    4_444_444,
                    1_750_000_006,
                ),
            }],
            ..BundleDiffView::default()
        };
        let reorg = engine
            .process_reorg_transitions(
                &[ref_102a],
                &[
                    CommittedBlockTransition {
                        frame: mk_frame(chain, 102, hash_101, reorg_hash_102, 1_750_000_004),
                        diff: Arc::new(reorg_diff_102),
                    },
                    CommittedBlockTransition {
                        frame: mk_frame(chain, 103, reorg_hash_102, reorg_hash_103, 1_750_000_006),
                        diff: Arc::new(reorg_diff_103),
                    },
                ],
            )
            .expect("reorg 102a -> 102b..103b");
        assert_eq!(reorg.finished_height_to_emit, Some(103));
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(3_333_333)
        );
        assert_eq!(
            engine.working_pools().uni_v2.reserve1.first().copied(),
            Some(4_444_444)
        );
        assert_eq!(
            engine.checkpoint().block_hash,
            B256Bytes::from(reorg_hash_103)
        );
        assert_eq!(engine.checkpoint().reorg_epoch, 2);

        // PreconfDelta leaves canonical WAL & finished_height untouched.
        let preconf = engine
            .process_event(ChainFeedEvent::PreconfDelta {
                chain,
                parent_block_hash: reorg_hash_103,
                payload_id: B256::repeat_byte(0x01),
                preconf_index: 0,
                timestamp_ms: 1_750_000_006_200,
                txs_raw_rlp: Vec::new(),
            })
            .expect("preconf ignored");
        assert_eq!(preconf.finished_height_to_emit, None);

        // Warm restart recovers exact persisted state and checkpoint from redb + .rkyv!
        let saved_pools = engine.working_pools().clone();
        drop(engine);
        let restarted = ExExIndexerEngine::open(cfg, saved_pools, None).expect("warm restart");
        assert_eq!(restarted.checkpoint().block_number, 103);
        assert_eq!(
            restarted.checkpoint().block_hash,
            B256Bytes::from(reorg_hash_103)
        );
        assert_eq!(restarted.checkpoint().reorg_epoch, 2);
        assert_eq!(
            restarted.working_pools().uni_v2.reserve0.first().copied(),
            Some(3_333_333)
        );
        assert_eq!(
            restarted.working_pools().uni_v2.reserve1.first().copied(),
            Some(4_444_444)
        );
    }

    #[test]
    fn warm_restart_replays_wal_deltas_ahead_of_cadenced_rkyv_checkpoint() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.publisher.rkyv_checkpoint_cadence_blocks = 5;
        cfg.cross_verify_interval_blocks = 0;

        let hash_100 = B256::repeat_byte(0x10);
        let initial = build_baseline_snapshot(chain, 100, hash_100);
        let (db, pool_codehash) = seed_univ2_witness();
        let mut engine = ExExIndexerEngine::open(
            cfg.clone(),
            initial.clone(),
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open base engine");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        let slot8_diff =
            |block: u64, prev: (u128, u128, u32), next: (u128, u128, u32)| BundleDiffView {
                first_block: block,
                storage_diffs: vec![StorageSlotDiff {
                    address: UNIV2_POOL_ADDR,
                    slot: U256::from(8u64),
                    prev_value: crate::materialize::encode_univ2_slot8(prev.0, prev.1, prev.2),
                    next_value: crate::materialize::encode_univ2_slot8(next.0, next.1, next.2),
                }],
                ..BundleDiffView::default()
            };

        let (hash_101, hash_102, hash_103) = (
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x12),
            B256::repeat_byte(0x13),
        );
        let commits = [
            (
                mk_frame(chain, 101, hash_100, hash_101, 1_750_000_001),
                slot8_diff(
                    101,
                    (1_000_000, 2_000_000, 1_750_000_000),
                    (1_250_000, 1_750_000, 1_750_000_001),
                ),
            ),
            (
                mk_frame(chain, 102, hash_101, hash_102, 1_750_000_002),
                slot8_diff(
                    102,
                    (1_250_000, 1_750_000, 1_750_000_001),
                    (1_500_000, 1_500_000, 1_750_000_002),
                ),
            ),
            (
                mk_frame(chain, 103, hash_102, hash_103, 1_750_000_003),
                BundleDiffView {
                    first_block: 103,
                    ..BundleDiffView::default()
                },
            ),
        ];
        for (frame, diff) in commits {
            engine
                .process_event(ChainFeedEvent::CanonicalCommitted {
                    chain,
                    blocks: vec![frame],
                    diff: Arc::new(diff),
                })
                .expect("commit cadenced block");
        }

        // On-disk .rkyv stays at cadenced block 100 while redb checkpoint advances to block 103.
        let disk_aligned =
            PoolSnapshot::read_aligned_file(Path::new(&engine.checkpoint().rkyv_snapshot_file))
                .expect("read cadenced rkyv");
        let disk_snap =
            PoolSnapshot::from_rkyv_bytes(disk_aligned.as_slice()).expect("decode cadenced rkyv");
        assert_eq!(disk_snap.header.block_number, 100);
        assert_eq!(engine.checkpoint().block_number, 103);
        drop(engine);

        // Warm restart replays WAL blocks 101..=103 onto disk_snap (block 100) cleanly.
        let restarted =
            ExExIndexerEngine::open(cfg, initial, None).expect("warm restart with WAL replay");
        assert_eq!(restarted.checkpoint().block_number, 103);
        assert_eq!(restarted.checkpoint().block_hash, B256Bytes::from(hash_103));
        assert_eq!(
            restarted.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_500_000)
        );
        assert_eq!(
            restarted.working_pools().uni_v2.reserve1.first().copied(),
            Some(1_500_000)
        );
    }

    #[test]
    fn engine_group_commit_wal_enforces_finished_height_barrier_and_flush_durable() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let hash_100 = B256::repeat_byte(0x20);
        let initial = build_baseline_snapshot(chain, 100, hash_100);
        let (db, pool_codehash) = seed_univ2_witness();

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.cross_verify_interval_blocks = 0;
        cfg.publisher.rkyv_checkpoint_cadence_blocks = 100;
        cfg.wal_durability_policy = WalDurabilityPolicy::GroupCommit {
            fsync_every_blocks: 3,
        };

        let mut engine = ExExIndexerEngine::open(
            cfg.clone(),
            initial.clone(),
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open group-commit engine");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        let mut prev_hash = hash_100;
        let mut prev_r0 = 1_000_000u128;
        let mut prev_r1 = 2_000_000u128;
        for step in 1u64..=5u64 {
            let blk = 100u64.saturating_add(step);
            let next_hash = B256::repeat_byte(0x20u8.wrapping_add(u8::try_from(step).unwrap_or(0)));
            let next_r0 = prev_r0.saturating_add(10_000);
            let next_r1 = prev_r1.saturating_sub(5_000);
            let diff = BundleDiffView {
                first_block: blk,
                storage_diffs: vec![StorageSlotDiff {
                    address: UNIV2_POOL_ADDR,
                    slot: U256::from(8u64),
                    prev_value: crate::materialize::encode_univ2_slot8(
                        prev_r0,
                        prev_r1,
                        1_750_000_000,
                    ),
                    next_value: crate::materialize::encode_univ2_slot8(
                        next_r0,
                        next_r1,
                        1_750_000_000u32.wrapping_add(u32::try_from(step).unwrap_or(0)),
                    ),
                }],
                ..BundleDiffView::default()
            };
            let frame = mk_frame(
                chain,
                blk,
                prev_hash,
                next_hash,
                1_750_000_000u64.saturating_add(step),
            );
            let out = engine
                .process_event(ChainFeedEvent::CanonicalCommitted {
                    chain,
                    blocks: vec![frame],
                    diff: Arc::new(diff),
                })
                .expect("commit group-commit block");
            if step == 3 {
                assert_eq!(out.finished_height_to_emit, Some(103));
                assert_eq!(out.checkpoint.finished_height, 103);
            } else {
                assert_eq!(
                    out.finished_height_to_emit, None,
                    "GroupCommit step {step} must never emit FinishedHeight ahead of fsync"
                );
                let expected_durable = if step < 3 { 100 } else { 103 };
                assert_eq!(out.checkpoint.finished_height, expected_durable);
            }
            prev_hash = next_hash;
            prev_r0 = next_r0;
            prev_r1 = next_r1;
        }

        // Explicit flush_durable advances FinishedHeight to tip 105 durably.
        let flushed = engine.flush_durable().expect("flush durable");
        assert_eq!(flushed, Some(105));
        assert_eq!(engine.checkpoint().finished_height, 105);
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_050_000)
        );
        assert_eq!(
            engine.working_pools().uni_v2.reserve1.first().copied(),
            Some(1_975_000)
        );

        // Warm restart recovers exact double-buffered reserve state at block 105!
        drop(engine);
        let restarted = ExExIndexerEngine::open(cfg, initial, None).expect("reopen after flush");
        assert_eq!(restarted.checkpoint().block_number, 105);
        assert_eq!(restarted.checkpoint().finished_height, 105);
        assert_eq!(
            restarted.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_050_000)
        );
        assert_eq!(
            restarted.working_pools().uni_v2.reserve1.first().copied(),
            Some(1_975_000)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies aggregate multi-block refusal and exact intermediate state recovery on tip revert"
    )]
    fn d1_03_multi_block_transitions_preserve_intermediate_state_on_tip_revert_and_refuse_aggregate_diff()
     {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let hash_100 = B256::repeat_byte(0x30);
        let hash_101 = B256::repeat_byte(0x31);
        let hash_102 = B256::repeat_byte(0x32);
        let initial = build_baseline_snapshot(chain, 100, hash_100);
        let (db, pool_codehash) = seed_univ2_witness();

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.cross_verify_interval_blocks = 0;
        let mut engine = ExExIndexerEngine::open(
            cfg,
            initial,
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        // 1. Multi-block CanonicalCommitted with aggregate storage_diffs MUST fail closed!
        let agg_err = engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![
                    mk_frame(chain, 101, hash_100, hash_101, 1_750_000_002),
                    mk_frame(chain, 102, hash_101, hash_102, 1_750_000_004),
                ],
                diff: Arc::new(BundleDiffView {
                    first_block: 101,
                    storage_diffs: vec![StorageSlotDiff {
                        address: UNIV2_POOL_ADDR,
                        slot: U256::from(8u64),
                        prev_value: crate::materialize::encode_univ2_slot8(
                            1_000_000,
                            2_000_000,
                            1_750_000_000,
                        ),
                        next_value: crate::materialize::encode_univ2_slot8(
                            1_000_000,
                            2_000_000,
                            1_750_000_004,
                        ),
                    }],
                    ..BundleDiffView::default()
                }),
            })
            .unwrap_err();
        assert_eq!(agg_err.diag_code(), DiagCode::E9001);
        assert_eq!(engine.checkpoint().block_number, 100);

        // 2. Commit 2-block transition batch where block 101 mutates reserves A->B and block 102
        //    reverses them B->A!
        let f101 = mk_frame(chain, 101, hash_100, hash_101, 1_750_000_002);
        let f102 = mk_frame(chain, 102, hash_101, hash_102, 1_750_000_004);
        let ref101 = f101.header;
        let ref102 = f102.header;
        let d101 = BundleDiffView {
            first_block: 101,
            storage_diffs: vec![StorageSlotDiff {
                address: UNIV2_POOL_ADDR,
                slot: U256::from(8u64),
                prev_value: crate::materialize::encode_univ2_slot8(
                    1_000_000,
                    2_000_000,
                    1_750_000_000,
                ),
                next_value: crate::materialize::encode_univ2_slot8(
                    2_500_000,
                    1_500_000,
                    1_750_000_002,
                ),
            }],
            ..BundleDiffView::default()
        };
        let d102 = BundleDiffView {
            first_block: 102,
            storage_diffs: vec![StorageSlotDiff {
                address: UNIV2_POOL_ADDR,
                slot: U256::from(8u64),
                prev_value: crate::materialize::encode_univ2_slot8(
                    2_500_000,
                    1_500_000,
                    1_750_000_002,
                ),
                next_value: crate::materialize::encode_univ2_slot8(
                    1_000_000,
                    2_000_000,
                    1_750_000_004,
                ),
            }],
            ..BundleDiffView::default()
        };
        let out = engine
            .process_committed_transitions(&[
                CommittedBlockTransition {
                    frame: f101,
                    diff: Arc::new(d101),
                },
                CommittedBlockTransition {
                    frame: f102,
                    diff: Arc::new(d102),
                },
            ])
            .expect("commit 2-block transitions");
        assert_eq!(out.finished_height_to_emit, Some(102));
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_000_000)
        );

        // 3. Revert ONLY tip block 102 -> surviving block 101 MUST restore exact B (2_500_000 / 1_500_000)!
        engine
            .process_event(ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks: vec![ref102],
                reverted_to: ref101,
            })
            .expect("revert tip block 102");
        assert_eq!(engine.checkpoint().block_number, 101);
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(2_500_000),
            "reverting tip block 102 must restore exact intermediate block-101 reserve0"
        );
        assert_eq!(
            engine.working_pools().uni_v2.reserve1.first().copied(),
            Some(1_500_000),
            "reverting tip block 102 must restore exact intermediate block-101 reserve1"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "simulates both pre-WAL-commit and post-WAL-commit crash points during reorg unwind"
    )]
    fn d1_04_revert_crash_recovery_succeeds_before_and_after_wal_commit() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let hash_100 = B256::repeat_byte(0x40);
        let hash_101 = B256::repeat_byte(0x41);
        let initial = build_baseline_snapshot(chain, 100, hash_100);
        let (db, pool_codehash) = seed_univ2_witness();

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.cross_verify_interval_blocks = 0;
        let mut engine = ExExIndexerEngine::open(
            cfg.clone(),
            initial.clone(),
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        let f101 = mk_frame(chain, 101, hash_100, hash_101, 1_750_000_002);
        let ref101 = f101.header;
        engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![f101],
                diff: Arc::new(BundleDiffView {
                    first_block: 101,
                    storage_diffs: vec![StorageSlotDiff {
                        address: UNIV2_POOL_ADDR,
                        slot: U256::from(8u64),
                        prev_value: crate::materialize::encode_univ2_slot8(
                            1_000_000,
                            2_000_000,
                            1_750_000_000,
                        ),
                        next_value: crate::materialize::encode_univ2_slot8(
                            4_444_000,
                            5_555_000,
                            1_750_000_002,
                        ),
                    }],
                    ..BundleDiffView::default()
                }),
            })
            .expect("commit 101");

        // --- Crash Point 1: Crash AFTER staging ancestor snapshot to disk, BEFORE WAL revert commit ---
        let plan = engine
            .wal()
            .prepare_revert_blocks(chain, 100, hash_100)
            .expect("prepare read-only revert plan");
        assert_eq!(plan.entries_desc.len(), 1);
        let staged_ancestor = engine
            .publisher()
            .stage_publication_with_delta_digest(
                chain,
                Arc::new(initial.clone()),
                Arc::new(BridgeStateSnapshot::empty(
                    chain,
                    100,
                    B256Bytes::from(hash_100),
                )),
                Arc::new(ProtocolStateSnapshot::empty(
                    chain,
                    100,
                    B256Bytes::from(hash_100),
                )),
                SnapshotDiskPolicy::ForceWrite,
                PoolValidationState::Validated,
                None,
            )
            .expect("stage ancestor before crash");
        let staged_ancestor_path = staged_ancestor.header().rkyv_snapshot_path.clone();
        assert!(Path::new(&staged_ancestor_path).exists());
        // Simulate process crash here (drop engine without WAL revert commit!).
        drop(engine);

        // Warm restart recovers tip 101 with intact undo rows AND can still revert cleanly!
        let (db2, _) = seed_univ2_witness();
        let recovered1 = ExExIndexerEngine::open(
            cfg.clone(),
            initial.clone(),
            Some(CanonicalStateReader::InMemoryFixture(db2)),
        )
        .expect("recover after pre-WAL-commit crash");
        assert_eq!(recovered1.checkpoint().block_number, 101);
        assert_eq!(
            recovered1.working_pools().uni_v2.reserve0.first().copied(),
            Some(4_444_000)
        );

        // --- Crash Point 2: Crash AFTER atomic WAL revert commit pointing to staged ancestor, BEFORE activate ---
        let unwound_subsystems = build_subsystem_state_snapshot(
            chain,
            100,
            B256Bytes::from(hash_100),
            recovered1.discovery(),
            recovered1.bridges(),
            recovered1.protocols(),
        );
        recovered1
            .wal()
            .revert_blocks_atomic_with_subsystem_state(
                chain,
                100,
                hash_100,
                &staged_ancestor_path,
                Some(&unwound_subsystems),
            )
            .expect("atomic WAL revert pointing to pre-staged ancestor");
        // Simulate process crash right after WAL commit (before activate_staged!).
        drop(recovered1);

        // Warm restart recovers exact ancestor block 100 cleanly from staged_ancestor_path!
        let recovered2 = ExExIndexerEngine::open(cfg, initial, None)
            .expect("recover after post-WAL-commit crash");
        assert_eq!(recovered2.checkpoint().block_number, 100);
        assert_eq!(
            recovered2.checkpoint().block_hash,
            B256Bytes::from(hash_100)
        );
        assert_eq!(
            recovered2.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_000_000)
        );
        assert_eq!(
            recovered2.working_pools().uni_v2.reserve1.first().copied(),
            Some(2_000_000)
        );
        let _ = ref101;
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "full warm-restart recovery test across dynamic factories, proxy bindings, bridges, and oracle baselines"
    )]
    fn d1_05_warm_restart_restores_dynamic_factories_proxy_bindings_bridges_and_oracles() {
        use alloy_primitives::I256;

        sol! {
            event Approve(address indexed poolFactory, address indexed votingRewardsFactory, address indexed gaugeFactory);
            event V3FundsDeposited(
                address inputToken,
                address outputToken,
                uint256 inputAmount,
                uint256 outputAmount,
                uint256 indexed destinationChainId,
                uint32 indexed depositId,
                uint32 quoteTimestamp,
                uint32 fillDeadline,
                uint32 exclusivityDeadline,
                address indexed depositor,
                address recipient,
                address exclusiveRelayer,
                bytes message
            );
        }

        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let hash_100 = B256::repeat_byte(0x50);
        let hash_101 = B256::repeat_byte(0x51);
        let hash_102 = B256::repeat_byte(0x52);
        let initial = build_baseline_snapshot(chain, 100, hash_100);
        let (db, pool_codehash) = seed_univ2_witness();

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.cross_verify_interval_blocks = 0;
        let mut engine = ExExIndexerEngine::open(
            cfg.clone(),
            initial.clone(),
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        // Register oracle baseline ($2,000, 8 dec) and watch proxy + oracle.
        engine
            .protocols_mut()
            .register_oracle(crate::protocols::OracleFeedState {
                oracle_kind: crate::protocols::ORACLE_KIND_CHAINLINK,
                contract: AddressBytes::from(ORACLE_ADDR),
                feed_id: None,
                answer: I256Bytes::from(I256::try_from(200_000_000_000i64).expect("i256")),
                decimals: 8,
                confidence_bps: 0,
                updated_at_secs: 1_750_000_000,
                heartbeat_secs: 3_600,
                min_answer: I256Bytes::from(I256::try_from(1_000_000_000i64).expect("i256")),
                max_answer: I256Bytes::from(I256::try_from(1_000_000_000_000i64).expect("i256")),
            });
        let watched_proxy = address!("6666666666666666666666666666666666666666");
        let new_impl = address!("7777777777777777777777777777777777777777");
        let child_factory = address!("8888888888888888888888888888888888888888");
        let solidly_registry = engine
            .discovery()
            .state_snapshot()
            .authorized_solidly_registries
            .first()
            .map(|(addr, _)| addr.to_address())
            .expect("seeded Base Solidly factory registry");
        let across_spoke = engine
            .bridges()
            .watched_addresses()
            .find(|a| {
                engine
                    .bridges()
                    .full_state_snapshot()
                    .contract_protocols
                    .iter()
                    .any(|(ca, tag)| {
                        ca.to_address() == *a
                            && *tag == crate::bridges::BridgeProtocolTag::AcrossV3.as_u8()
                    })
            })
            .expect("configured Base Across SpokePool");

        engine
            .watch_sets_mut()
            .watched_protocols_and_proxies
            .insert(watched_proxy);
        engine.watch_sets_mut().watched_oracles.insert(ORACLE_ADDR);
        engine.watch_sets_mut().rebuild_addr_flags();

        // Block 101:
        //  - Authentic Aerodrome FactoryRegistry approves `child_factory`
        //  - Proxy EIP-1967 slot updates `watched_proxy -> new_impl`
        //  - Across SpokePool emits `V3FundsDeposited` (in-flight bridge transfer!)
        //  - Oracle baseline updates slightly to $2,020
        let approve_log = Approve {
            poolFactory: child_factory,
            votingRewardsFactory: Address::repeat_byte(0x11),
            gaugeFactory: Address::repeat_byte(0x12),
        }
        .encode_log_data();
        let deposit_log = V3FundsDeposited {
            inputToken: TOKEN0,
            outputToken: TOKEN0,
            inputAmount: U256::from(1_000_000u64),
            outputAmount: U256::from(999_000u64),
            destinationChainId: U256::from(1u64),
            depositId: 77,
            quoteTimestamp: 1_750_000_000,
            fillDeadline: 1_750_003_600,
            exclusivityDeadline: 0,
            depositor: Address::repeat_byte(0xAA),
            recipient: Address::repeat_byte(0xBB),
            exclusiveRelayer: Address::ZERO,
            message: Bytes::new(),
        }
        .encode_log_data();
        let oracle_log = AnswerUpdated {
            current: I256::try_from(202_000_000_000i64).expect("i256"),
            roundId: U256::from(2u64),
            updatedAt: U256::from(1_750_000_002u64),
        }
        .encode_log_data();

        let impl_code = Bytes::from_static(&[0x60, 0x00, 0x00]);
        let impl_codehash = alloy_primitives::keccak256(&impl_code);
        let diff_101 = BundleDiffView {
            first_block: 101,
            account_diffs: vec![AccountDiff {
                address: new_impl,
                status: AccountTransitionKind::Created,
                prev_nonce: 0,
                next_nonce: 1,
                prev_balance: U256::ZERO,
                next_balance: U256::ZERO,
                prev_codehash: alloy_primitives::KECCAK256_EMPTY,
                next_codehash: impl_codehash,
            }],
            storage_diffs: vec![StorageSlotDiff {
                address: watched_proxy,
                slot: U256::from_be_bytes(hpm_registry::EIP1967_IMPLEMENTATION_SLOT.0),
                prev_value: U256::ZERO,
                next_value: U256::from_be_slice(new_impl.as_slice()),
            }],
            deployed_codes: vec![DeployedCodeDiff {
                codehash: impl_codehash,
                bytecode: impl_code,
            }],
            receipt_logs: vec![
                CommittedReceiptLog {
                    block_number: 101,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0xA1),
                    log_index: 0,
                    address: solidly_registry,
                    topics: approve_log.topics().iter().copied().collect(),
                    data: approve_log.data,
                },
                CommittedReceiptLog {
                    block_number: 101,
                    tx_index: 1,
                    tx_hash: B256::repeat_byte(0xA2),
                    log_index: 1,
                    address: across_spoke,
                    topics: deposit_log.topics().iter().copied().collect(),
                    data: deposit_log.data,
                },
                CommittedReceiptLog {
                    block_number: 101,
                    tx_index: 2,
                    tx_hash: B256::repeat_byte(0xA3),
                    log_index: 2,
                    address: ORACLE_ADDR,
                    topics: oracle_log.topics().iter().copied().collect(),
                    data: oracle_log.data,
                },
            ],
        };

        engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![mk_frame(chain, 101, hash_100, hash_101, 1_750_000_002)],
                diff: Arc::new(diff_101),
            })
            .expect("commit block 101");
        assert!(engine.discovery().factories().contains_key(&child_factory));
        assert_eq!(
            engine.discovery().proxy_impl_binding(watched_proxy),
            Some((new_impl, impl_codehash))
        );
        assert_eq!(engine.bridges().snapshot().in_flight_messages.len(), 1);
        assert_eq!(engine.protocols().snapshot().oracles.len(), 1);

        // Drop engine and perform warm restart from disk!
        drop(engine);
        let mut restarted =
            ExExIndexerEngine::open(cfg, initial, None).expect("warm restart with subsystems");

        // 1. Dynamic factory survived restart!
        assert!(
            restarted
                .discovery()
                .factories()
                .contains_key(&child_factory),
            "dynamically approved child factory must survive warm restart"
        );
        // 2. Proxy implementation binding survived restart!
        assert_eq!(
            restarted.discovery().proxy_impl_binding(watched_proxy),
            Some((new_impl, impl_codehash)),
            "proxy implementation binding must survive warm restart"
        );
        // 3. In-flight bridge transfer survived restart AND was published at recovered height!
        let pub_snap = restarted
            .publisher()
            .latest_for_chain(chain)
            .expect("recovered published snapshot");
        assert_eq!(pub_snap.bridges.block_number, 101);
        assert_eq!(pub_snap.bridges.in_flight_messages.len(), 1);
        // 4. Oracle baseline survived restart AND seeded watch_sets so a 10% jump on block 102
        //    immediately triggers OracleAnomaly!
        assert_eq!(pub_snap.protocols.block_number, 101);
        assert_eq!(pub_snap.protocols.oracles.len(), 1);
        let jump_log = AnswerUpdated {
            current: I256::try_from(170_000_000_000i64).expect("i256"), // >15% drop from $2,020!
            roundId: U256::from(3u64),
            updatedAt: U256::from(1_750_000_004u64),
        }
        .encode_log_data();
        let step102 = restarted
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![mk_frame(chain, 102, hash_101, hash_102, 1_750_000_004)],
                diff: Arc::new(BundleDiffView {
                    first_block: 102,
                    receipt_logs: vec![CommittedReceiptLog {
                        block_number: 102,
                        tx_index: 0,
                        tx_hash: B256::repeat_byte(0xA4),
                        log_index: 0,
                        address: ORACLE_ADDR,
                        topics: jump_log.topics().iter().copied().collect(),
                        data: jump_log.data,
                    }],
                    ..BundleDiffView::default()
                }),
            })
            .expect("commit post-restart oracle jump");
        assert!(
            step102
                .risk_signals
                .iter()
                .any(|s| matches!(s.kind, ProtocolRiskKind::OracleAnomaly { .. })),
            "restored oracle baseline & watch_sets must detect OracleAnomaly after restart"
        );
    }

    fn mk_synthetic_receipt_log(block_number: u64, idx: u32) -> CommittedReceiptLog {
        let mut addr_bytes = [0u8; 20];
        addr_bytes[0] = 0x77;
        let idx_be = idx.to_be_bytes();
        addr_bytes[16] = idx_be[0];
        addr_bytes[17] = idx_be[1];
        addr_bytes[18] = idx_be[2];
        addr_bytes[19] = idx_be[3];
        let mut sig_word = [0u8; 32];
        sig_word[0..8].copy_from_slice(&block_number.to_le_bytes());
        sig_word[8..12].copy_from_slice(&idx.to_le_bytes());
        let mut arg_word = [0u8; 32];
        arg_word[0] = 0xAA;
        arg_word[28..32].copy_from_slice(&idx_be);
        let mut topics = smallvec::SmallVec::new();
        topics.push(B256::from(sig_word));
        topics.push(B256::from(arg_word));
        CommittedReceiptLog {
            block_number,
            tx_index: idx / 4,
            tx_hash: B256::from(sig_word),
            log_index: idx,
            address: Address::new(addr_bytes),
            topics,
            data: Bytes::from_static(b"exex_log_payload_0123456789abcdef"),
        }
    }

    fn mk_bench_frames(chain: Chain, start_block: u64, count: usize) -> Vec<CanonicalBlockFrame> {
        let mut frames = Vec::with_capacity(count);
        let mut prev_hash = B256::repeat_byte(0x01);
        for i in 0..count {
            let blk = start_block.saturating_add(u64::try_from(i).unwrap_or(0));
            let mut hash_bytes = [0u8; 32];
            hash_bytes[0..8].copy_from_slice(&blk.to_le_bytes());
            hash_bytes[31] = 0x55;
            let hash = B256::from(hash_bytes);
            frames.push(mk_frame(
                chain,
                blk,
                prev_hash,
                hash,
                1_750_000_000u64.saturating_add(u64::try_from(i).unwrap_or(0)),
            ));
            prev_hash = hash;
        }
        frames
    }

    fn hash_scoped_diff(h: &mut blake3::Hasher, scoped: &BundleDiffView) {
        h.update(&scoped.first_block.to_le_bytes());
        h.update(
            &u64::try_from(scoped.receipt_logs.len())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        for log in &scoped.receipt_logs {
            h.update(&log.block_number.to_le_bytes());
            h.update(&log.tx_index.to_le_bytes());
            h.update(&log.log_index.to_le_bytes());
            h.update(log.address.as_slice());
            for t in &log.topics {
                h.update(t.as_slice());
            }
            h.update(&log.data);
        }
    }

    fn naive_slice_receipt_logs_for_block(
        diff: &BundleDiffView,
        block_number: u64,
    ) -> BundleDiffView {
        let receipt_logs = diff
            .receipt_logs
            .iter()
            .filter(|log| log.block_number == block_number)
            .map(clone_receipt_log)
            .collect();
        BundleDiffView {
            first_block: block_number,
            account_diffs: Vec::new(),
            storage_diffs: Vec::new(),
            deployed_codes: Vec::new(),
            receipt_logs,
        }
    }

    fn assert_plan_matches_naive<'a>(
        frames: &[CanonicalBlockFrame],
        logs: &'a [CommittedReceiptLog],
    ) -> BatchReceiptLogPlan<'a> {
        let diff = BundleDiffView {
            first_block: frames.first().map_or(0, |f| f.header.number),
            receipt_logs: logs.iter().map(clone_receipt_log).collect(),
            ..BundleDiffView::default()
        };
        let mut plan = BatchReceiptLogPlan::new(frames, logs);
        let mut scoped = BundleDiffView::default();
        let mut actual_hasher = blake3::Hasher::new();
        let mut expected_hasher = blake3::Hasher::new();
        for frame in frames {
            let expected = naive_slice_receipt_logs_for_block(&diff, frame.header.number);
            plan.fill_for_block(frame.header.number, &mut scoped);
            assert_eq!(scoped.first_block, expected.first_block);
            assert_eq!(scoped.receipt_logs, expected.receipt_logs);
            hash_scoped_diff(&mut actual_hasher, &scoped);
            hash_scoped_diff(&mut expected_hasher, &expected);
        }
        assert_eq!(actual_hasher.finalize(), expected_hasher.finalize());
        plan
    }

    #[test]
    fn batch_receipt_log_plan_empty_and_sorted_monotonic_skip_unmatched_and_empty_blocks() {
        let chain = Chain::Base;
        let frames = mk_bench_frames(chain, 100, 5); // 100, 101, 102, 103, 104

        // Empty logs -> Empty variant
        let empty_plan = assert_plan_matches_naive(&frames, &[]);
        assert!(matches!(empty_plan, BatchReceiptLogPlan::Empty));

        // Non-empty logs, none matching `frames` (with unsorted logs -> Bucketed collapses to Empty)
        let unmatched_only = vec![
            mk_synthetic_receipt_log(200, 1),
            mk_synthetic_receipt_log(50, 2),
        ];
        let collapsed_plan = assert_plan_matches_naive(&frames, &unmatched_only);
        assert!(matches!(collapsed_plan, BatchReceiptLogPlan::Empty));

        // Sorted logs with unmatched logs before (98, 99), interleaved empty blocks (101, 103),
        // heavy blocks (100, 102, 104), and trailing unmatched logs (105, 110).
        let sorted_logs = vec![
            mk_synthetic_receipt_log(98, 0),
            mk_synthetic_receipt_log(99, 1),
            mk_synthetic_receipt_log(100, 2),
            mk_synthetic_receipt_log(100, 3),
            mk_synthetic_receipt_log(102, 4),
            mk_synthetic_receipt_log(102, 5),
            mk_synthetic_receipt_log(102, 6),
            mk_synthetic_receipt_log(104, 7),
            mk_synthetic_receipt_log(105, 8),
            mk_synthetic_receipt_log(110, 9),
        ];
        let sorted_plan = assert_plan_matches_naive(&frames, &sorted_logs);
        assert!(matches!(
            sorted_plan,
            BatchReceiptLogPlan::SortedMonotonic { .. }
        ));

        // Strictly ascending gapped blocks [100, 102, 105] with logs in gaps (101, 103, 104)
        let gapped_frames = vec![
            mk_frame(chain, 100, B256::ZERO, B256::repeat_byte(1), 100),
            mk_frame(chain, 102, B256::repeat_byte(1), B256::repeat_byte(2), 102),
            mk_frame(chain, 105, B256::repeat_byte(2), B256::repeat_byte(3), 105),
        ];
        let gapped_logs = vec![
            mk_synthetic_receipt_log(99, 0),
            mk_synthetic_receipt_log(100, 1),
            mk_synthetic_receipt_log(101, 2),
            mk_synthetic_receipt_log(103, 3),
            mk_synthetic_receipt_log(104, 4),
            mk_synthetic_receipt_log(105, 5),
            mk_synthetic_receipt_log(105, 6),
        ];
        let gapped_plan = assert_plan_matches_naive(&gapped_frames, &gapped_logs);
        assert!(matches!(
            gapped_plan,
            BatchReceiptLogPlan::SortedMonotonic { .. }
        ));
    }

    #[test]
    fn batch_receipt_log_plan_bucketed_handles_duplicates_unsorted_and_non_monotonic_blocks() {
        let chain = Chain::Base;

        // 1) Contiguous strictly ascending blocks + unsorted logs -> Contiguous CSR bucket lookup.
        let contiguous_frames = mk_bench_frames(chain, 200, 6);
        let unsorted_logs = vec![
            mk_synthetic_receipt_log(204, 1),
            mk_synthetic_receipt_log(199, 2), // unmatched below
            mk_synthetic_receipt_log(200, 3),
            mk_synthetic_receipt_log(204, 4),
            mk_synthetic_receipt_log(202, 5),
            mk_synthetic_receipt_log(200, 6),
            mk_synthetic_receipt_log(299, 7), // unmatched above
            mk_synthetic_receipt_log(204, 8),
        ];
        let contig_plan = assert_plan_matches_naive(&contiguous_frames, &unsorted_logs);
        assert!(matches!(
            contig_plan,
            BatchReceiptLogPlan::Bucketed {
                lookup: BucketLookup::Contiguous { .. },
                ..
            }
        ));

        // 2) Duplicate block numbers in `blocks` MUST route to Bucketed::Mapped (NEVER SortedMonotonic)
        //    and MUST deliver the full bucket in original order to EVERY duplicate frame!
        let dup_frames = vec![
            mk_frame(chain, 300, B256::ZERO, B256::repeat_byte(1), 300),
            mk_frame(chain, 300, B256::repeat_byte(1), B256::repeat_byte(2), 301),
            mk_frame(chain, 301, B256::repeat_byte(2), B256::repeat_byte(3), 302),
            mk_frame(chain, 300, B256::repeat_byte(3), B256::repeat_byte(4), 303),
            mk_frame(chain, 302, B256::repeat_byte(4), B256::repeat_byte(5), 304),
        ];
        // Even when logs themselves are sorted, duplicate block heights must still route to Bucketed!
        let dup_sorted_logs = vec![
            mk_synthetic_receipt_log(299, 10),
            mk_synthetic_receipt_log(300, 11),
            mk_synthetic_receipt_log(300, 12),
            mk_synthetic_receipt_log(300, 13),
            mk_synthetic_receipt_log(302, 14),
            mk_synthetic_receipt_log(303, 15),
        ];
        let dup_plan = assert_plan_matches_naive(&dup_frames, &dup_sorted_logs);
        assert!(matches!(
            dup_plan,
            BatchReceiptLogPlan::Bucketed {
                lookup: BucketLookup::Mapped(_),
                ..
            }
        ));

        // 3) Reversed / non-monotonic blocks + unsorted logs preserve exact original relative order.
        let reversed_frames = vec![
            mk_frame(chain, 505, B256::ZERO, B256::repeat_byte(1), 505),
            mk_frame(chain, 501, B256::repeat_byte(1), B256::repeat_byte(2), 501),
            mk_frame(chain, 503, B256::repeat_byte(2), B256::repeat_byte(3), 503),
            mk_frame(chain, 501, B256::repeat_byte(3), B256::repeat_byte(4), 501),
        ];
        let mixed_logs = vec![
            mk_synthetic_receipt_log(501, 20),
            mk_synthetic_receipt_log(505, 21),
            mk_synthetic_receipt_log(502, 22),
            mk_synthetic_receipt_log(501, 23),
            mk_synthetic_receipt_log(505, 24),
        ];
        let rev_plan = assert_plan_matches_naive(&reversed_frames, &mixed_logs);
        assert!(matches!(
            rev_plan,
            BatchReceiptLogPlan::Bucketed {
                lookup: BucketLookup::Mapped(_),
                ..
            }
        ));
    }

    #[test]
    fn process_committed_batch_matches_single_block_replay_with_unsorted_and_empty_blocks() {
        let chain = Chain::Base;
        let frames = mk_bench_frames(chain, 101, 8);
        let unsorted_logs = vec![
            mk_synthetic_receipt_log(108, 1),
            mk_synthetic_receipt_log(999, 2),
            mk_synthetic_receipt_log(101, 3),
            mk_synthetic_receipt_log(105, 4),
            mk_synthetic_receipt_log(101, 5),
            mk_synthetic_receipt_log(108, 6),
        ];

        // Engine A: single multi-block CanonicalCommitted batch
        let dir_a = tempdir().expect("tempdir a");
        let mut cfg_a = ExExIndexerConfig::new(chain, dir_a.path());
        cfg_a.cross_verify_interval_blocks = 0;
        let mut engine_a = ExExIndexerEngine::open(
            cfg_a,
            build_baseline_snapshot(chain, 100, B256::repeat_byte(0x01)),
            None,
        )
        .expect("open a");
        let batch_out = engine_a
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: frames.clone(),
                diff: Arc::new(BundleDiffView {
                    first_block: 101,
                    receipt_logs: unsorted_logs.clone(),
                    ..BundleDiffView::default()
                }),
            })
            .expect("batch commit");

        // Engine B: block-by-block replay using naive per-block filtering
        let dir_b = tempdir().expect("tempdir b");
        let mut cfg_b = ExExIndexerConfig::new(chain, dir_b.path());
        cfg_b.cross_verify_interval_blocks = 0;
        let mut engine_b = ExExIndexerEngine::open(
            cfg_b,
            build_baseline_snapshot(chain, 100, B256::repeat_byte(0x01)),
            None,
        )
        .expect("open b");
        let full_diff = BundleDiffView {
            first_block: 101,
            receipt_logs: unsorted_logs,
            ..BundleDiffView::default()
        };
        let mut last_b_checkpoint = None;
        for frame in frames {
            let scoped = naive_slice_receipt_logs_for_block(&full_diff, frame.header.number);
            let step = engine_b
                .process_event(ChainFeedEvent::CanonicalCommitted {
                    chain,
                    blocks: vec![frame],
                    diff: Arc::new(scoped),
                })
                .expect("single commit");
            last_b_checkpoint = Some(step.checkpoint);
        }
        let cp_b = last_b_checkpoint.expect("checkpoint b");
        assert_eq!(batch_out.checkpoint.block_number, cp_b.block_number);
        assert_eq!(batch_out.checkpoint.block_hash, cp_b.block_hash);
        assert_eq!(batch_out.checkpoint.block_number, 108);
    }

    #[test]
    fn d1_06_engine_group_commit_preserves_durable_checkpoint_snapshot_across_five_unflushed_blocks()
     {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let hash_100 = B256::repeat_byte(0x60);
        let initial = build_baseline_snapshot(chain, 100, hash_100);
        let (db, pool_codehash) = seed_univ2_witness();

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.cross_verify_interval_blocks = 0;
        cfg.publisher.retained_generations = 1;
        cfg.publisher.rkyv_checkpoint_cadence_blocks = 1; // write a new .rkyv EVERY block!
        cfg.wal_durability_policy = WalDurabilityPolicy::GroupCommit {
            fsync_every_blocks: 6,
        };

        let mut engine = ExExIndexerEngine::open(
            cfg,
            initial,
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );
        let durable_genesis_path = PathBuf::from(&engine.checkpoint().rkyv_snapshot_file);
        assert!(durable_genesis_path.exists());

        let mut prev_hash = hash_100;
        for step in 1u64..=5u64 {
            let blk = 100u64.saturating_add(step);
            let next_hash = B256::repeat_byte(0x60u8.wrapping_add(u8::try_from(step).unwrap_or(0)));
            let out = engine
                .process_event(ChainFeedEvent::CanonicalCommitted {
                    chain,
                    blocks: vec![mk_frame(
                        chain,
                        blk,
                        prev_hash,
                        next_hash,
                        1_750_000_000u64.saturating_add(step),
                    )],
                    diff: Arc::new(BundleDiffView {
                        first_block: blk,
                        ..BundleDiffView::default()
                    }),
                })
                .expect("commit unflushed group-commit block");
            assert_eq!(out.finished_height_to_emit, None);
            assert!(
                durable_genesis_path.exists(),
                "durable GroupCommit genesis snapshot must NOT be deleted on unflushed block {blk}"
            );
            prev_hash = next_hash;
        }

        // Block 6 hits durable fsync barrier -> durable checkpoint advances, genesis file unpinned & pruned!
        let hash_106 = B256::repeat_byte(0x66);
        let out6 = engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![mk_frame(chain, 106, prev_hash, hash_106, 1_750_000_006)],
                diff: Arc::new(BundleDiffView {
                    first_block: 106,
                    ..BundleDiffView::default()
                }),
            })
            .expect("commit durable block 106");
        assert_eq!(out6.finished_height_to_emit, Some(106));
        assert!(
            !durable_genesis_path.exists(),
            "old durable snapshot should be pruned once block 106 supersedes it"
        );
        assert!(Path::new(&engine.checkpoint().rkyv_snapshot_file).exists());
    }

    #[test]
    fn d1_13_materialization_failure_fails_closed_without_advancing_snapshot_or_checkpoint() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let hash_100 = B256::repeat_byte(0x70);
        let hash_101 = B256::repeat_byte(0x71);
        let initial = build_baseline_snapshot(chain, 100, hash_100);

        // Intentionally do NOT pin UNIV2_POOL_ADDR and do NOT provide a contract implementing
        // getReserves() -> Tier-B fallback reverts/fails!
        let cfg = ExExIndexerConfig::new(chain, dir.path());
        let mut engine = ExExIndexerEngine::open(cfg, initial, None).expect("open");
        let before_ckpt = copy_checkpoint(engine.checkpoint());

        let err = engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![mk_frame(chain, 101, hash_100, hash_101, 1_750_000_002)],
                diff: Arc::new(BundleDiffView {
                    first_block: 101,
                    storage_diffs: vec![StorageSlotDiff {
                        address: UNIV2_POOL_ADDR,
                        slot: U256::from(8u64),
                        prev_value: crate::materialize::encode_univ2_slot8(
                            1_000_000,
                            2_000_000,
                            1_750_000_000,
                        ),
                        next_value: crate::materialize::encode_univ2_slot8(
                            9_999_999,
                            8_888_888,
                            1_750_000_002,
                        ),
                    }],
                    ..BundleDiffView::default()
                }),
            })
            .unwrap_err();
        assert!(
            !err.to_string().is_empty(),
            "materialization failure must propagate error"
        );
        assert_eq!(
            engine.checkpoint().block_number,
            before_ckpt.block_number,
            "checkpoint must NOT advance when pool materialization fails"
        );
        assert_eq!(
            engine
                .publisher()
                .latest_for_chain(chain)
                .map(|s| s.header.block_number),
            Some(100),
            "published snapshot must NOT advance to block 101 with stale reserves"
        );
    }

    #[test]
    fn d1_14_group_commit_multi_block_batch_preserves_mid_batch_durable_height_and_hash() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let hash_100 = B256::repeat_byte(0x80);
        let hash_101 = B256::repeat_byte(0x81);
        let hash_102 = B256::repeat_byte(0x82);
        let hash_103 = B256::repeat_byte(0x83);
        let initial = build_baseline_snapshot(chain, 100, hash_100);

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.wal_durability_policy = WalDurabilityPolicy::GroupCommit {
            fsync_every_blocks: 2,
        };
        let mut engine = ExExIndexerEngine::open(cfg, initial, None).expect("open");

        // 3-block batch: block 101 (unflushed), block 102 (DURABLE!), block 103 (unflushed).
        let out = engine
            .process_committed_transitions(&[
                CommittedBlockTransition {
                    frame: mk_frame(chain, 101, hash_100, hash_101, 1_750_000_001),
                    diff: Arc::new(BundleDiffView {
                        first_block: 101,
                        ..BundleDiffView::default()
                    }),
                },
                CommittedBlockTransition {
                    frame: mk_frame(chain, 102, hash_101, hash_102, 1_750_000_002),
                    diff: Arc::new(BundleDiffView {
                        first_block: 102,
                        ..BundleDiffView::default()
                    }),
                },
                CommittedBlockTransition {
                    frame: mk_frame(chain, 103, hash_102, hash_103, 1_750_000_003),
                    diff: Arc::new(BundleDiffView {
                        first_block: 103,
                        ..BundleDiffView::default()
                    }),
                },
            ])
            .expect("commit 3-block GroupCommit batch");

        assert_eq!(
            out.finished_height_to_emit,
            Some(102),
            "mid-batch durable barrier at 102 must NOT be overwritten with None by block 103"
        );
        assert_eq!(
            out.finished_block_to_emit,
            Some((102, hash_102)),
            "must return exact (height, hash) of the mid-batch durable barrier"
        );
        assert_eq!(engine.checkpoint().block_number, 103);
        assert_eq!(engine.checkpoint().finished_height, 102);

        let flushed = engine.flush_durable_block().expect("flush_durable_block");
        assert_eq!(flushed, Some((103, hash_103)));
    }

    #[test]
    fn d1_15_block_delta_is_delivered_strictly_before_snapshot_published() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let hash_100 = B256::repeat_byte(0x90);
        let hash_101 = B256::repeat_byte(0x91);
        let initial = build_baseline_snapshot(chain, 100, hash_100);
        let (db, pool_codehash) = seed_univ2_witness();

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.cross_verify_interval_blocks = 0;
        let mut engine = ExExIndexerEngine::open(
            cfg,
            initial,
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        let (_sub_id, mut rx) = engine.publisher().subscribe_events();
        engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![mk_frame(chain, 101, hash_100, hash_101, 1_750_000_002)],
                diff: Arc::new(BundleDiffView {
                    first_block: 101,
                    storage_diffs: vec![StorageSlotDiff {
                        address: UNIV2_POOL_ADDR,
                        slot: U256::from(8u64),
                        prev_value: crate::materialize::encode_univ2_slot8(
                            1_000_000,
                            2_000_000,
                            1_750_000_000,
                        ),
                        next_value: crate::materialize::encode_univ2_slot8(
                            1_200_000,
                            1_800_000,
                            1_750_000_002,
                        ),
                    }],
                    ..BundleDiffView::default()
                }),
            })
            .expect("commit 101");

        let mut bulk_order = Vec::new();
        while let Some(item) = rx.try_recv() {
            if let DualLaneItem::Bulk(ev) = item {
                match ev.as_ref() {
                    IndexerIpcEvent::BlockDelta(d) => {
                        assert_eq!(d.block_number, 101);
                        bulk_order.push("BlockDelta");
                    }
                    IndexerIpcEvent::SnapshotPublished(h) => {
                        assert_eq!(h.block_number, 101);
                        bulk_order.push("SnapshotPublished");
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(
            bulk_order,
            vec!["BlockDelta", "SnapshotPublished"],
            "BlockDelta MUST be delivered strictly before SnapshotPublished on lane_id = 1"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end 8-block batched vs sequential parity and D1-03 partial tip revert test"
    )]
    fn batched_immediate_wal_matches_single_block_and_supports_d1_03_partial_reverts() {
        let dir_batch = tempdir().expect("tempdir batch");
        let dir_seq = tempdir().expect("tempdir seq");
        let chain = Chain::Base;
        let g_hash = B256::repeat_byte(0xa0);
        let baseline = build_baseline_snapshot(chain, 100, g_hash);
        let (db_batch, pool_codehash) = seed_univ2_witness();
        let (db_seq, _) = seed_univ2_witness();

        let mut cfg_batch = ExExIndexerConfig::new(chain, dir_batch.path());
        cfg_batch.cross_verify_interval_blocks = 0;
        cfg_batch.publisher.rkyv_checkpoint_cadence_blocks = 1_000;
        cfg_batch.wal_durability_policy = WalDurabilityPolicy::Immediate;

        let mut cfg_seq = ExExIndexerConfig::new(chain, dir_seq.path());
        cfg_seq.cross_verify_interval_blocks = 0;
        cfg_seq.publisher.rkyv_checkpoint_cadence_blocks = 1_000;
        cfg_seq.wal_durability_policy = WalDurabilityPolicy::Immediate;

        let mut eng_batch = ExExIndexerEngine::open(
            cfg_batch,
            baseline.clone(),
            Some(CanonicalStateReader::InMemoryFixture(db_batch)),
        )
        .expect("open batch engine");
        let mut eng_seq = ExExIndexerEngine::open(
            cfg_seq,
            baseline,
            Some(CanonicalStateReader::InMemoryFixture(db_seq)),
        )
        .expect("open seq engine");

        eng_batch.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );
        eng_seq.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        let mut transitions = Vec::new();
        let mut refs = Vec::new();
        let mut prev_h = g_hash;
        for step in 1u64..=8u64 {
            let bn = 100u64.saturating_add(step);
            let bh = B256::repeat_byte(u8::try_from(0xa0u64.saturating_add(step)).expect("u8"));
            let ts = 1_750_000_000u64.saturating_add(step.saturating_mul(2));
            let prev_ts = ts.saturating_sub(2);
            let prev_r0 = 1_000_000u128
                .saturating_add(u128::from(step.saturating_sub(1)).saturating_mul(10_000));
            let prev_r1 = 2_000_000u128
                .saturating_sub(u128::from(step.saturating_sub(1)).saturating_mul(5_000));
            let next_r0 = 1_000_000u128.saturating_add(u128::from(step).saturating_mul(10_000));
            let next_r1 = 2_000_000u128.saturating_sub(u128::from(step).saturating_mul(5_000));
            let frame = mk_frame(chain, bn, prev_h, bh, ts);
            refs.push(frame.header);
            let diff = BundleDiffView {
                first_block: bn,
                storage_diffs: vec![StorageSlotDiff {
                    address: UNIV2_POOL_ADDR,
                    slot: U256::from(8u64),
                    prev_value: crate::materialize::encode_univ2_slot8(
                        prev_r0,
                        prev_r1,
                        u32::try_from(prev_ts & 0xFFFF_FFFF).expect("u32"),
                    ),
                    next_value: crate::materialize::encode_univ2_slot8(
                        next_r0,
                        next_r1,
                        u32::try_from(ts & 0xFFFF_FFFF).expect("u32"),
                    ),
                }],
                ..BundleDiffView::default()
            };
            transitions.push(CommittedBlockTransition {
                frame,
                diff: Arc::new(diff),
            });
            prev_h = bh;
        }

        // Attach a live subscriber to verify D1-15 IPC ordering (all 8 BlockDeltas strictly
        // before SnapshotPublished) STILL runs cleanly on the batched Immediate WAL path!
        let (_sub_id, mut batch_rx) = eng_batch.publisher().subscribe_events();

        // Commit all 8 blocks in ONE batched Immediate WAL transaction vs 8 individual commits.
        let batch_out = eng_batch
            .process_committed_transitions(&transitions)
            .expect("batch commit");
        let mut batch_delta_heights = Vec::new();
        let mut saw_snapshot_published = false;
        while let Some(item) = batch_rx.try_recv() {
            if let DualLaneItem::Bulk(ev) = item {
                match ev.as_ref() {
                    IndexerIpcEvent::BlockDelta(d) => {
                        assert!(
                            !saw_snapshot_published,
                            "every BlockDelta MUST arrive strictly before SnapshotPublished"
                        );
                        assert_eq!(d.payload_blake3, d.compute_payload_blake3());
                        batch_delta_heights.push(d.block_number);
                    }
                    IndexerIpcEvent::SnapshotPublished(h) => {
                        assert_eq!(h.block_number, 108);
                        saw_snapshot_published = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_snapshot_published);
        assert_eq!(
            batch_delta_heights,
            vec![101, 102, 103, 104, 105, 106, 107, 108],
            "batched Immediate WAL commit must broadcast all per-block BlockDeltas before SnapshotPublished"
        );
        let mut last_seq_out = None;
        for t in &transitions {
            last_seq_out = Some(
                eng_seq
                    .process_committed_transitions(core::slice::from_ref(t))
                    .expect("seq commit"),
            );
        }
        let seq_out = last_seq_out.expect("last seq out");

        assert_eq!(batch_out.finished_height_to_emit, Some(108));
        assert_eq!(
            batch_out.finished_block_to_emit,
            seq_out.finished_block_to_emit
        );
        assert_eq!(
            eng_batch.checkpoint().block_number,
            eng_seq.checkpoint().block_number
        );
        assert_eq!(
            eng_batch.checkpoint().block_hash,
            eng_seq.checkpoint().block_hash
        );
        assert_eq!(
            eng_batch.checkpoint().finished_height,
            eng_seq.checkpoint().finished_height
        );
        assert_eq!(
            eng_batch.checkpoint().wal_generation,
            eng_seq.checkpoint().wal_generation
        );
        assert_eq!(
            eng_batch
                .working_pools()
                .to_rkyv_bytes()
                .expect("batch rkyv")
                .as_slice(),
            eng_seq
                .working_pools()
                .to_rkyv_bytes()
                .expect("seq rkyv")
                .as_slice(),
            "batched Immediate WAL PoolSnapshot must be bit-for-bit identical to single-block commits"
        );

        // Verify every intermediate timestamp mapping persisted identically in exex_ts_to_block.
        for step in 1u64..=8u64 {
            let ts = 1_750_000_000u64.saturating_add(step.saturating_mul(2));
            let expected_h = 100u64.saturating_add(step);
            assert_eq!(
                eng_batch
                    .wal()
                    .block_at_or_before_timestamp(chain, ts)
                    .expect("ts lookup"),
                Some(expected_h)
            );
        }

        // D1-03 partial tip revert: 108 -> 105 -> 102 restores exact intermediate reserves!
        let ref_105 = refs.get(4).copied().expect("ref 105");
        let reverted_106_108 = refs.get(5..8).expect("refs 106..108").to_vec();
        eng_batch
            .process_event(ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks: reverted_106_108,
                reverted_to: ref_105,
            })
            .expect("revert 108->105");
        assert_eq!(eng_batch.checkpoint().block_number, 105);
        assert_eq!(
            eng_batch.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_050_000)
        );
        assert_eq!(
            eng_batch.working_pools().uni_v2.reserve1.first().copied(),
            Some(1_975_000)
        );

        let ref_102 = refs.get(1).copied().expect("ref 102");
        let reverted_103_105 = refs.get(2..5).expect("refs 103..105").to_vec();
        eng_batch
            .process_event(ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks: reverted_103_105,
                reverted_to: ref_102,
            })
            .expect("revert 105->102");
        assert_eq!(eng_batch.checkpoint().block_number, 102);
        assert_eq!(
            eng_batch.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_020_000)
        );
        assert_eq!(
            eng_batch.working_pools().uni_v2.reserve1.first().copied(),
            Some(1_990_000)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "mid-batch failure rollback and surgical custom watchlist preservation test"
    )]
    fn batched_immediate_mid_batch_error_rolls_back_and_preserves_custom_watchlist() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let g_hash = B256::repeat_byte(0xb0);
        let baseline = build_baseline_snapshot(chain, 100, g_hash);
        let (db, pool_codehash) = seed_univ2_witness();

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.cross_verify_interval_blocks = 0;
        cfg.publisher.rkyv_checkpoint_cadence_blocks = 1_000;
        cfg.wal_durability_policy = WalDurabilityPolicy::Immediate;

        let mut engine = ExExIndexerEngine::open(
            cfg,
            baseline,
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open engine");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        // Register custom watchlist entries via BOTH apply_watchlist_sync and watch_sets_mut!
        let custom_pool = address!("0x6100000000000000000000000000000000000001");
        let custom_oracle = address!("0x6100000000000000000000000000000000000002");
        let custom_bridge = address!("0x6100000000000000000000000000000000000003");
        let custom_protocol = address!("0x6100000000000000000000000000000000000004");
        let _ = engine
            .apply_watchlist_sync(&SentinelWatchlistSync {
                chain_id: chain.chain_id().0,
                watchlist_revision: 7,
                watched_pools: vec![AddressBytes::from(custom_pool)],
                watched_singleton_pool_ids: Vec::new(),
                watched_protocols_and_proxies: vec![AddressBytes::from(custom_protocol)],
                watched_oracles: vec![AddressBytes::from(custom_oracle)],
                watched_bridges: vec![AddressBytes::from(custom_bridge)],
                watched_custody_accounts: Vec::new(),
            })
            .expect("apply watchlist sync");

        // Block 101 updates reserves AND discovers a new heuristic non-AMM/bridge/vault or oracle;
        // Block 102 breaks parent_hash continuity -> entire uncommitted batch must roll back cleanly!
        let h101 = B256::repeat_byte(0xb1);
        let h102 = B256::repeat_byte(0xb2);
        let bad_parent = B256::repeat_byte(0xff);
        let d101 = BundleDiffView {
            first_block: 101,
            storage_diffs: vec![StorageSlotDiff {
                address: UNIV2_POOL_ADDR,
                slot: U256::from(8u64),
                prev_value: crate::materialize::encode_univ2_slot8(
                    1_000_000,
                    2_000_000,
                    1_750_000_000,
                ),
                next_value: crate::materialize::encode_univ2_slot8(
                    1_333_000,
                    1_667_000,
                    1_750_000_002,
                ),
            }],
            ..BundleDiffView::default()
        };
        let err = engine
            .process_committed_transitions(&[
                CommittedBlockTransition {
                    frame: mk_frame(chain, 101, g_hash, h101, 1_750_000_002),
                    diff: Arc::new(d101),
                },
                CommittedBlockTransition {
                    frame: mk_frame(chain, 102, bad_parent, h102, 1_750_000_004),
                    diff: Arc::new(BundleDiffView {
                        first_block: 102,
                        ..BundleDiffView::default()
                    }),
                },
            ])
            .expect_err("broken parent_hash mid-batch must fail closed");
        assert!(matches!(
            err,
            ExExIndexerError::OverlayPinContinuityMismatch { .. }
        ));

        // Checkpoint & working pools must remain untouched at anchor 100!
        assert_eq!(engine.checkpoint().block_number, 100);
        assert_eq!(engine.checkpoint().block_hash, B256Bytes::from(g_hash));
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_000_000)
        );
        assert_eq!(
            engine.working_pools().uni_v2.reserve1.first().copied(),
            Some(2_000_000)
        );

        // Every custom watchlist entry MUST survive rollback intact!
        assert!(engine.watch_sets().watched_pools.contains(&custom_pool));
        assert!(engine.watch_sets().watched_oracles.contains(&custom_oracle));
        assert!(engine.watch_sets().watched_bridges.contains(&custom_bridge));
        assert!(
            engine
                .watch_sets()
                .watched_protocols_and_proxies
                .contains(&custom_protocol)
        );

        // Also verify surgical watch-set undo removes uncommitted mid-batch discoveries while
        // keeping already-watched custom addresses intact even if re-discovered.
        let transient_oracle = address!("0x6100000000000000000000000000000000000099");
        let mut undo_log = Vec::new();
        watch_discovered_entity_recorded(
            engine.watch_sets_mut(),
            &DiscoveredEntityKind::OracleFeed {
                address: AddressBytes::from(custom_oracle),
                feed_id: None,
                base_asset: AddressBytes::from(TOKEN0),
                quote_asset: AddressBytes::from(TOKEN1),
            },
            &mut undo_log,
        );
        watch_discovered_entity_recorded(
            engine.watch_sets_mut(),
            &DiscoveredEntityKind::OracleFeed {
                address: AddressBytes::from(transient_oracle),
                feed_id: None,
                base_asset: AddressBytes::from(TOKEN0),
                quote_asset: AddressBytes::from(TOKEN1),
            },
            &mut undo_log,
        );
        assert!(
            engine
                .watch_sets()
                .watched_oracles
                .contains(&transient_oracle)
        );
        rollback_watch_set_insertions(engine.watch_sets_mut(), &undo_log, 0);
        assert!(
            engine.watch_sets().watched_oracles.contains(&custom_oracle),
            "pre-existing custom oracle must survive rollback even when re-discovered"
        );
        assert!(
            !engine
                .watch_sets()
                .watched_oracles
                .contains(&transient_oracle),
            "uncommitted newly-discovered oracle must be removed on rollback"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end cadence checkpoint and mid-batch structural AMM admission split + revert test"
    )]
    fn batched_immediate_splits_cleanly_on_cadence_and_structural_amm_admission() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let g_hash = B256::repeat_byte(0xc0);
        let baseline = build_baseline_snapshot(chain, 100, g_hash);
        let (db, pool_codehash) = seed_univ2_witness();

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.cross_verify_interval_blocks = 0;
        // Cadence every 3 blocks -> blocks 102 and 105 trigger cadence disk writes!
        cfg.publisher.rkyv_checkpoint_cadence_blocks = 3;
        cfg.wal_durability_policy = WalDurabilityPolicy::Immediate;

        let mut engine = ExExIndexerEngine::open(
            cfg,
            baseline,
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open engine");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );
        // Watch PROXY_ADDR so a silent EIP-1967 proxy upgrade on the structural AMM split block
        // emits a ProtocolRiskSignal — verifying the split block does NOT duplicate signals!
        let _ = engine
            .apply_watchlist_sync(&SentinelWatchlistSync {
                chain_id: chain.chain_id().0,
                watchlist_revision: 3,
                watched_pools: vec![AddressBytes::from(UNIV2_POOL_ADDR)],
                watched_singleton_pool_ids: Vec::new(),
                watched_protocols_and_proxies: vec![AddressBytes::from(PROXY_ADDR)],
                watched_oracles: Vec::new(),
                watched_bridges: Vec::new(),
                watched_custody_accounts: Vec::new(),
            })
            .expect("watch proxy");
        let eip1967_impl_slot = U256::from_be_bytes(
            b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc").0,
        );
        let known_factory = *engine
            .discovery()
            .factories()
            .keys()
            .next()
            .expect("seeded Base factory");

        let mut transitions = Vec::new();
        let mut refs = Vec::new();
        let mut prev_h = g_hash;
        for step in 1u64..=6u64 {
            let bn = 100u64.saturating_add(step);
            let bh = B256::repeat_byte(u8::try_from(0xc0u64.saturating_add(step)).expect("u8"));
            let ts = 1_750_000_000u64.saturating_add(step.saturating_mul(2));
            let prev_ts = ts.saturating_sub(2);
            let prev_r0 = 1_000_000u128
                .saturating_add(u128::from(step.saturating_sub(1)).saturating_mul(10_000));
            let prev_r1 = 2_000_000u128
                .saturating_sub(u128::from(step.saturating_sub(1)).saturating_mul(5_000));
            let next_r0 = 1_000_000u128.saturating_add(u128::from(step).saturating_mul(10_000));
            let next_r1 = 2_000_000u128.saturating_sub(u128::from(step).saturating_mul(5_000));

            let mut logs = Vec::new();
            let mut account_diffs = Vec::new();
            let mut deployed_codes = Vec::new();
            let mut storage_diffs = vec![StorageSlotDiff {
                address: UNIV2_POOL_ADDR,
                slot: U256::from(8u64),
                prev_value: crate::materialize::encode_univ2_slot8(
                    prev_r0,
                    prev_r1,
                    u32::try_from(prev_ts & 0xFFFF_FFFF).expect("u32"),
                ),
                next_value: crate::materialize::encode_univ2_slot8(
                    next_r0,
                    next_r1,
                    u32::try_from(ts & 0xFFFF_FFFF).expect("u32"),
                ),
            }];
            // Structural AMM admission + silent proxy upgrade on block 104 (mid-batch between
            // cadence 102 and 105!). Supply clean deployed bytecode so anti-honeypot passes and
            // the new UniV2 pool is structurally admitted into `active_pools`!
            if bn == 104 {
                let new_pair = address!("7777777777777777777777777777777777777778");
                let clean_code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
                let clean_hash = crate::discovery::bytecode_keccak256(&clean_code);
                account_diffs.push(AccountDiff {
                    address: new_pair,
                    prev_balance: U256::ZERO,
                    next_balance: U256::ZERO,
                    prev_nonce: 0,
                    next_nonce: 1,
                    prev_codehash: alloy_primitives::KECCAK256_EMPTY,
                    next_codehash: clean_hash,
                    status: AccountTransitionKind::Created,
                });
                deployed_codes.push(DeployedCodeDiff {
                    codehash: clean_hash,
                    bytecode: clean_code,
                });
                let ev = PairCreated {
                    token0: TOKEN0,
                    token1: TOKEN1,
                    pair: new_pair,
                    allPairsLength: U256::from(1u64),
                };
                let log_data = ev.encode_log_data();
                logs.push(CommittedReceiptLog {
                    block_number: bn,
                    tx_index: 0,
                    tx_hash: B256::repeat_byte(0x77),
                    log_index: 0,
                    address: known_factory,
                    topics: log_data.topics().iter().copied().collect(),
                    data: log_data.data,
                });
                storage_diffs.push(StorageSlotDiff {
                    address: PROXY_ADDR,
                    slot: eip1967_impl_slot,
                    prev_value: U256::from(1u64),
                    next_value: U256::from(0xCAFEu64),
                });
            }

            let frame = mk_frame(chain, bn, prev_h, bh, ts);
            refs.push(frame.header);
            transitions.push(CommittedBlockTransition {
                frame,
                diff: Arc::new(BundleDiffView {
                    first_block: bn,
                    account_diffs,
                    storage_diffs,
                    deployed_codes,
                    receipt_logs: logs,
                }),
            });
            prev_h = bh;
        }

        let out = engine
            .process_committed_transitions(&transitions)
            .expect("mixed cadence + structural batch commit");
        assert_eq!(out.finished_height_to_emit, Some(106));
        assert_eq!(engine.checkpoint().block_number, 106);
        assert_eq!(engine.working_pools().bitmaps.active_pools.len(), 2);
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_060_000)
        );
        let proxy_signal_count = out
            .risk_signals
            .iter()
            .filter(|s| matches!(s.kind, ProtocolRiskKind::ProxyImplementationChanged { .. }))
            .count();
        assert_eq!(
            proxy_signal_count, 1,
            "structural split block must emit its ProxyImplementationChanged signal exactly once"
        );

        // Revert across the structural AMM admission block (106 -> 103) -> restores exact 1-pool state!
        let ref_103 = refs.get(2).copied().expect("ref 103");
        let reverted_104_106 = refs.get(3..6).expect("refs 104..106").to_vec();
        engine
            .process_event(ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks: reverted_104_106,
                reverted_to: ref_103,
            })
            .expect("revert across structural block 104");
        assert_eq!(engine.checkpoint().block_number, 103);
        assert_eq!(engine.working_pools().bitmaps.active_pools.len(), 1);
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_030_000)
        );
        assert_eq!(
            engine.working_pools().uni_v2.reserve1.first().copied(),
            Some(1_985_000)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies warm spare-buffer revert and cold back-to-back revert bit-for-bit parity under opt-in GroupCommit"
    )]
    fn group_commit_engine_warm_and_cold_reorg_unwind_matches_anchor_bit_for_bit() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let hash_100 = B256::repeat_byte(0x95);
        let initial = build_baseline_snapshot(chain, 100, hash_100);
        let (db, pool_codehash) = seed_univ2_witness();

        // Verify default config stays strict per-block Immediate, then opt into GroupCommit(64).
        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        assert_eq!(cfg.wal_durability_policy, WalDurabilityPolicy::Immediate);
        cfg.wal_durability_policy = WalDurabilityPolicy::group_commit_catchup();
        cfg.cross_verify_interval_blocks = 0;
        cfg.publisher.rkyv_checkpoint_cadence_blocks = 100;
        let mut engine = ExExIndexerEngine::open(
            cfg,
            initial,
            Some(CanonicalStateReader::InMemoryFixture(db)),
        )
        .expect("open opt-in GroupCommit engine");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        let hash_101 = B256::repeat_byte(0x96);
        let frame_101 = mk_frame(chain, 101, hash_100, hash_101, 1_750_000_002);
        let ref_101 = frame_101.header;
        let out_101 = engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![frame_101],
                diff: Arc::new(BundleDiffView {
                    first_block: 101,
                    storage_diffs: vec![StorageSlotDiff {
                        address: UNIV2_POOL_ADDR,
                        slot: U256::from(8u64),
                        prev_value: crate::materialize::encode_univ2_slot8(
                            1_000_000,
                            2_000_000,
                            1_750_000_000,
                        ),
                        next_value: crate::materialize::encode_univ2_slot8(
                            1_100_000,
                            1_900_000,
                            1_750_000_002,
                        ),
                    }],
                    ..BundleDiffView::default()
                }),
            })
            .expect("commit 101");
        assert_eq!(out_101.finished_height_to_emit, None);
        let anchor_101_bytes = engine.working_pools().to_rkyv_bytes().expect("anchor 101");

        // Commit blocks 102..=105 (4 more reserve updates under GroupCommit).
        let mut prev_hash = hash_101;
        let mut prev_r0 = 1_100_000u128;
        let mut prev_r1 = 1_900_000u128;
        let mut block_refs = Vec::new();
        for step in 2u64..=5u64 {
            let blk = 100u64.saturating_add(step);
            let next_hash = B256::repeat_byte(0x95u8.wrapping_add(u8::try_from(step).unwrap_or(0)));
            let next_r0 = prev_r0.saturating_add(100_000);
            let next_r1 = prev_r1.saturating_sub(50_000);
            let ts = 1_750_000_000u64.saturating_add(step.saturating_mul(2));
            let frame = mk_frame(chain, blk, prev_hash, next_hash, ts);
            block_refs.push(frame.header);
            let out = engine
                .process_event(ChainFeedEvent::CanonicalCommitted {
                    chain,
                    blocks: vec![frame],
                    diff: Arc::new(BundleDiffView {
                        first_block: blk,
                        storage_diffs: vec![StorageSlotDiff {
                            address: UNIV2_POOL_ADDR,
                            slot: U256::from(8u64),
                            prev_value: crate::materialize::encode_univ2_slot8(
                                prev_r0,
                                prev_r1,
                                u32::try_from(ts.saturating_sub(2)).unwrap_or(0),
                            ),
                            next_value: crate::materialize::encode_univ2_slot8(
                                next_r0,
                                next_r1,
                                u32::try_from(ts).unwrap_or(0),
                            ),
                        }],
                        ..BundleDiffView::default()
                    }),
                })
                .expect("commit step");
            assert_eq!(out.finished_height_to_emit, None);
            prev_hash = next_hash;
            prev_r0 = next_r0;
            prev_r1 = next_r1;
        }
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_500_000)
        );

        // 1. Warm 1-block revert (105 -> 104): reuses double-buffered `spare_pools` in-place!
        let ref_104 = *block_refs.get(2).expect("ref 104");
        let ref_105 = *block_refs.get(3).expect("ref 105");
        let rev_warm = engine
            .process_event(ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks: vec![ref_105],
                reverted_to: ref_104,
            })
            .expect("warm 1-block revert");
        assert_eq!(rev_warm.finished_height_to_emit, None);
        assert_eq!(engine.checkpoint().block_number, 104);
        assert_eq!(engine.checkpoint().finished_height, 100);
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first().copied(),
            Some(1_400_000)
        );
        assert_eq!(
            engine.working_pools().uni_v2.reserve1.first().copied(),
            Some(1_750_000)
        );

        // 2. Cold back-to-back 3-block revert (104 -> 101): `spare_pools` is None, uses direct CoW
        //    `Arc::make_mut` without `rkyv` round-trip clone -> MUST match anchor 101 bit-for-bit!
        let rev_cold = engine
            .process_event(ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks: block_refs.get(0..3).expect("102..=104").to_vec(),
                reverted_to: ref_101,
            })
            .expect("cold 3-block revert");
        assert_eq!(rev_cold.finished_height_to_emit, None);
        assert_eq!(engine.checkpoint().block_number, 101);
        assert_eq!(engine.checkpoint().finished_height, 100);
        let restored_101_bytes = engine
            .working_pools()
            .to_rkyv_bytes()
            .expect("restored 101");
        assert_eq!(
            restored_101_bytes.as_slice(),
            anchor_101_bytes.as_slice(),
            "warm + cold zero-rkyv reverts must restore anchor PoolSnapshot bit-for-bit"
        );

        // 3. Explicit flush_durable advances FinishedHeight monotonically from 100 -> 101!
        let flushed = engine.flush_durable().expect("flush durable");
        assert_eq!(flushed, Some(101));
        assert_eq!(engine.checkpoint().finished_height, 101);
    }

    #[test]
    fn univ4_discovery_skips_structural_snapshot_penalty_and_keeps_watch_sets_synced() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let genesis_hash = B256::repeat_byte(0x11);
        let initial = build_baseline_snapshot(chain, 100, genesis_hash);

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.wal_durability_policy = WalDurabilityPolicy::GroupCommit {
            fsync_every_blocks: 16,
        };
        cfg.enable_channel3_replay = false;
        cfg.publisher.rkyv_checkpoint_cadence_blocks = 64;

        let mut engine = ExExIndexerEngine::open(cfg.clone(), initial.clone(), None).expect("open");
        // Canonical Base Uniswap v4 PoolManager is pre-registered from AMM_VENUES.
        let v4_pm = address!("498581ff718922c3f8e6a244956af099b2652b2b");
        engine.watch_sets_mut().watch_pool(v4_pm);

        // Emit a genuine UniV4 Initialize log on block 101 under GroupCommit(16).
        let init_topic = alloy_primitives::keccak256(
            b"Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)",
        );
        let pool_id = B256::repeat_byte(0x77);
        let mut t0_topic = [0u8; 32];
        t0_topic[12..32].copy_from_slice(TOKEN0.as_slice());
        let mut t1_topic = [0u8; 32];
        t1_topic[12..32].copy_from_slice(TOKEN1.as_slice());
        let mut init_data = vec![0u8; 160];
        init_data
            .get_mut(28..32)
            .expect("fee word")
            .copy_from_slice(&3_000u32.to_be_bytes());
        init_data
            .get_mut(60..64)
            .expect("tick spacing word")
            .copy_from_slice(&60i32.to_be_bytes());
        *init_data.get_mut(116).expect("sqrtPrice byte") = 1;

        let h101 = B256::repeat_byte(0x21);
        let frame101 = mk_frame(chain, 101, genesis_hash, h101, 1_750_000_002);
        let diff101 = BundleDiffView {
            first_block: 101,
            receipt_logs: vec![CommittedReceiptLog {
                block_number: 101,
                tx_index: 0,
                tx_hash: B256::repeat_byte(0x91),
                log_index: 0,
                address: v4_pm,
                topics: vec![
                    init_topic,
                    pool_id,
                    B256::new(t0_topic),
                    B256::new(t1_topic),
                ]
                .into(),
                data: Bytes::from(init_data),
            }],
            ..BundleDiffView::default()
        };
        let out = engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![frame101],
                diff: Arc::new(diff101),
            })
            .expect("commit UniV4 discovery");

        // UniV4 is NOT structurally admitted into CSR -> MUST stay on fast non-structural path:
        // - Does NOT force an early GroupCommit barrier!
        // - Does NOT capture a 3 MiB pre_block_snapshot_rkyv!
        // - Still records the discovered entity & updates watch_sets incrementally in O(1)!
        assert_eq!(out.finished_height_to_emit, None);
        assert_eq!(out.discovered_entities.len(), 1);
        assert_eq!(engine.discovery().entities().len(), 1);
        assert!(engine.watch_sets().transient_singletons.contains(&v4_pm));
        assert!(engine.watch_sets().is_any_watched(v4_pm));

        let plan = engine
            .wal()
            .prepare_revert_blocks(chain, 100, genesis_hash)
            .expect("plan 100");
        assert_eq!(plan.entries_desc.len(), 1);
        assert!(
            plan.entries_desc
                .first()
                .expect("entry 101")
                .pool_undo
                .pre_block_snapshot_rkyv
                .is_none(),
            "non-admissible UniV4 discovery must not capture pre_block_snapshot_rkyv"
        );

        // Drop engine WITHOUT calling flush_durable -> Drop impl flushes keyed subsystem state!
        let expected_sub = build_subsystem_state_snapshot(
            chain,
            101,
            B256Bytes::from(h101),
            engine.discovery(),
            engine.bridges(),
            engine.protocols(),
        );
        drop(engine);

        let restarted = ExExIndexerEngine::open(cfg, initial, None).expect("warm restart");
        assert_eq!(restarted.checkpoint().block_number, 101);
        assert_eq!(restarted.checkpoint().finished_height, 101);
        assert_eq!(restarted.discovery().entities().len(), 1);
        let persisted = restarted
            .wal()
            .load_subsystem_state(chain)
            .expect("load keyed")
            .expect("some subsystem state");
        assert_eq!(persisted.discovery, expected_sub.discovery);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end multi-block LazyPriorOverlay Tier-A and Destroyed-wipe parity test"
    )]
    fn lazy_prior_overlay_matches_full_cow_across_multi_block_wipe_and_tier_a() {
        let dir_a = tempdir().expect("dir_a");
        let chain = Chain::Base;
        let genesis_hash = B256::repeat_byte(0x31);
        let initial = build_baseline_snapshot(chain, 200, genesis_hash);

        let mut cfg = ExExIndexerConfig::new(chain, dir_a.path());
        cfg.wal_durability_policy = WalDurabilityPolicy::Immediate;
        cfg.enable_channel3_replay = false;
        cfg.cross_verify_interval_blocks = 0;
        cfg.publisher.rkyv_checkpoint_cadence_blocks = 64;

        let mut witness = OfflineWitnessSnapshot::new();
        let pool_code: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];
        let pool_codehash = alloy_primitives::keccak256(pool_code);
        let _ = witness.insert_contract(UNIV2_POOL_ADDR, pool_code, U256::ZERO, 1);
        let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            witness,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));

        let mut engine = ExExIndexerEngine::open(cfg, initial, Some(reader)).expect("open");
        engine.decoders_mut().pin_binding(
            UNIV2_POOL_ADDR,
            pool_codehash,
            crate::materialize::SlotLayoutKind::UniV2PackedSlot8,
        );

        // Warm 1 block so generation > 0 (activates batched multi-block Immediate path).
        let h201 = B256::repeat_byte(0x32);
        let _ = engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![mk_frame(chain, 201, genesis_hash, h201, 1_750_000_001)],
                diff: Arc::new(BundleDiffView {
                    first_block: 201,
                    ..BundleDiffView::default()
                }),
            })
            .expect("warm 201");

        // Block 202 writes slot 8 on UNIV2_POOL_ADDR + 128 unrelated noise diffs.
        // Block 203 performs DestroyedChanged on UNIV2_POOL_ADDR (wiping prior slot 8!) and writes
        // a brand-new slot 8; Block 204 updates slot 8 again!
        let h202 = B256::repeat_byte(0x33);
        let h203 = B256::repeat_byte(0x34);
        let h204 = B256::repeat_byte(0x35);
        let w202 = crate::materialize::encode_univ2_slot8(5_000_000, 6_000_000, 100);
        let w203 = crate::materialize::encode_univ2_slot8(7_777_000, 8_888_000, 200);
        let w204 = crate::materialize::encode_univ2_slot8(9_111_000, 9_222_000, 300);

        let mut noise_slots = Vec::new();
        for i in 0..128u32 {
            noise_slots.push(StorageSlotDiff {
                address: Address::from_slice(&[0xEE; 20]),
                slot: U256::from(i),
                prev_value: U256::ZERO,
                next_value: U256::from(i.saturating_add(1)),
            });
        }

        let mut d202 = BundleDiffView {
            first_block: 202,
            storage_diffs: noise_slots,
            ..BundleDiffView::default()
        };
        d202.storage_diffs.push(StorageSlotDiff {
            address: UNIV2_POOL_ADDR,
            slot: U256::from(8u64),
            prev_value: U256::ZERO,
            next_value: w202,
        });

        let d203 = BundleDiffView {
            first_block: 203,
            account_diffs: vec![AccountDiff {
                address: UNIV2_POOL_ADDR,
                status: AccountTransitionKind::DestroyedChanged,
                prev_balance: U256::ZERO,
                next_balance: U256::from(1u64),
                prev_nonce: 1,
                next_nonce: 1,
                prev_codehash: pool_codehash,
                next_codehash: pool_codehash,
            }],
            storage_diffs: vec![StorageSlotDiff {
                address: UNIV2_POOL_ADDR,
                slot: U256::from(8u64),
                prev_value: w202,
                next_value: w203,
            }],
            ..BundleDiffView::default()
        };

        let d204 = BundleDiffView {
            first_block: 204,
            storage_diffs: vec![StorageSlotDiff {
                address: UNIV2_POOL_ADDR,
                slot: U256::from(8u64),
                prev_value: w203,
                next_value: w204,
            }],
            ..BundleDiffView::default()
        };

        let transitions = vec![
            CommittedBlockTransition {
                frame: mk_frame(chain, 202, h201, h202, 1_750_000_002),
                diff: Arc::new(d202),
            },
            CommittedBlockTransition {
                frame: mk_frame(chain, 203, h202, h203, 1_750_000_003),
                diff: Arc::new(d203),
            },
            CommittedBlockTransition {
                frame: mk_frame(chain, 204, h203, h204, 1_750_000_004),
                diff: Arc::new(d204),
            },
        ];

        let out = engine
            .process_committed_transitions(&transitions)
            .expect("3-block burst");
        assert_eq!(out.checkpoint.block_number, 204);
        assert_eq!(
            engine.working_pools().uni_v2.reserve0.first(),
            Some(&9_111_000)
        );
        assert_eq!(
            engine.working_pools().uni_v2.reserve1.first(),
            Some(&9_222_000)
        );

        // Direct unit check on LazyPriorOverlay Destroyed wipe + EIP-161 empty-account parity.
        let mut lazy = LazyPriorOverlay::new();
        let pool_index = build_pool_addr_index(engine.working_pools());
        let diff_a = BundleDiffView {
            first_block: 300,
            storage_diffs: vec![StorageSlotDiff {
                address: UNIV2_POOL_ADDR,
                slot: U256::from(99u64),
                prev_value: U256::ZERO,
                next_value: U256::from(42u64),
            }],
            ..BundleDiffView::default()
        };
        let diff_b = BundleDiffView {
            first_block: 301,
            account_diffs: vec![AccountDiff {
                address: UNIV2_POOL_ADDR,
                status: AccountTransitionKind::Destroyed,
                prev_balance: U256::from(1u64),
                next_balance: U256::ZERO,
                prev_nonce: 1,
                next_nonce: 0,
                prev_codehash: alloy_primitives::KECCAK256_EMPTY,
                next_codehash: alloy_primitives::KECCAK256_EMPTY,
            }],
            ..BundleDiffView::default()
        };
        lazy.push_diff(&diff_a, None, &pool_index);
        lazy.push_diff(&diff_b, None, &pool_index);

        let empty_base = OfflineWitnessDb::new(
            OfflineWitnessSnapshot::new(),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        );
        let empty_diff = BundleDiffView::default();
        let tier_a = TierATouchedOverlay::new(
            &empty_base,
            lazy.as_ref(),
            &empty_diff,
            &[(UNIV2_POOL_ADDR, PoolKindTag::UniV2, 0, PoolId(0))],
            HashMap::new(),
            &pool_index,
        );
        assert_eq!(
            tier_a
                .storage_at(UNIV2_POOL_ADDR, U256::from(99u64))
                .expect("storage"),
            U256::ZERO,
            "Destroyed in block 301 must wipe block 300 slot 99 in PoolScoped LazyPriorOverlay"
        );
        assert!(
            tier_a
                .basic_account(UNIV2_POOL_ADDR)
                .expect("acct")
                .is_none(),
            "Destroyed in block 301 must report None account"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end keyed subsystem persistence, OOB full sync, spare catchup, in-place unwind, and warm-restart parity test"
    )]
    fn keyed_subsystem_persistence_incremental_reorg_oob_and_legacy_migration() {
        let dir = tempdir().expect("tempdir");
        let chain = Chain::Base;
        let genesis_hash = B256::repeat_byte(0x51);
        let initial = build_baseline_snapshot(chain, 400, genesis_hash);

        let mut cfg = ExExIndexerConfig::new(chain, dir.path());
        cfg.wal_durability_policy = WalDurabilityPolicy::Immediate;
        cfg.enable_channel3_replay = false;
        cfg.publisher.rkyv_checkpoint_cadence_blocks = 64;

        let mut engine = ExExIndexerEngine::open(cfg.clone(), initial.clone(), None).expect("open");
        assert!(
            engine
                .wal()
                .has_keyed_subsystem_state(chain)
                .expect("keyed genesis"),
            "cold start must initialize keyed subsystem persistence"
        );

        // Out-of-band mutation via protocols_mut() must trigger automatic FullKeyed sync!
        engine
            .protocols_mut()
            .register_oracle(crate::protocols::OracleFeedState {
                oracle_kind: crate::protocols::ORACLE_KIND_CHAINLINK,
                contract: AddressBytes::from(ORACLE_ADDR),
                feed_id: None,
                decimals: 8,
                answer: I256Bytes::from(
                    alloy_primitives::I256::try_from(200_000_000_000_i64).expect("i256"),
                ),
                confidence_bps: 0,
                updated_at_secs: 1_750_000_000,
                heartbeat_secs: 3_600,
                min_answer: I256Bytes::from(
                    alloy_primitives::I256::try_from(1_000_000_000_i64).expect("i256"),
                ),
                max_answer: I256Bytes::from(
                    alloy_primitives::I256::try_from(10_000_000_000_000_i64).expect("i256"),
                ),
            });
        engine.watch_sets_mut().watched_oracles.insert(ORACLE_ADDR);
        engine.watch_sets_mut().rebuild_addr_flags();

        let make_oracle_log = |blk: u64, price: i64, round: u64, ts: u64| {
            let ev = AnswerUpdated {
                current: alloy_primitives::I256::try_from(price).expect("i256"),
                roundId: U256::from(round),
                updatedAt: U256::from(ts),
            };
            let log_data = ev.encode_log_data();
            CommittedReceiptLog {
                block_number: blk,
                tx_index: 0,
                tx_hash: B256::repeat_byte(u8::try_from(blk % 250).unwrap_or(1)),
                log_index: 0,
                address: ORACLE_ADDR,
                topics: log_data.topics().to_vec().into(),
                data: log_data.data,
            }
        };

        // Block 401: syncs OOB oracle + updates answer to 201_000_000_000.
        let h401 = B256::repeat_byte(0x52);
        let _ = engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![mk_frame(chain, 401, genesis_hash, h401, 1_750_000_010)],
                diff: Arc::new(BundleDiffView {
                    first_block: 401,
                    receipt_logs: vec![make_oracle_log(401, 201_000_000_000, 2, 1_750_000_010)],
                    ..BundleDiffView::default()
                }),
            })
            .expect("blk 401");

        // Block 402: pure incremental keyed write (answer -> 202_000_000_000) + O(delta) spare catchup.
        let h402 = B256::repeat_byte(0x53);
        let _ = engine
            .process_event(ChainFeedEvent::CanonicalCommitted {
                chain,
                blocks: vec![mk_frame(chain, 402, h401, h402, 1_750_000_020)],
                diff: Arc::new(BundleDiffView {
                    first_block: 402,
                    receipt_logs: vec![make_oracle_log(402, 202_000_000_000, 3, 1_750_000_020)],
                    ..BundleDiffView::default()
                }),
            })
            .expect("blk 402");

        // Verify published ProtocolStateSnapshot caught up in-place to 202_000_000_000!
        let latest_pub = engine.publisher().latest_for_chain(chain).expect("pub");
        assert_eq!(
            latest_pub
                .protocols
                .oracles
                .first()
                .map(|o| o.answer.to_i256()),
            Some(alloy_primitives::I256::try_from(202_000_000_000_i64).expect("i256"))
        );
        drop(latest_pub);

        // Revert block 402 -> 401 using O(delta) in-place unwind + prepared WAL revert!
        let ref401 = BlockRef {
            chain,
            number: 401,
            hash: h401,
            parent_hash: genesis_hash,
            state_root: B256::repeat_byte(u8::try_from(401 % 251).unwrap_or(1)),
            timestamp: 1_750_000_010,
        };
        let _ = engine
            .process_event(ChainFeedEvent::CanonicalReverted {
                chain,
                reverted_blocks: vec![mk_frame(chain, 402, h401, h402, 1_750_000_020).header],
                reverted_to: ref401,
            })
            .expect("revert 402 -> 401");

        let expected_after_revert = build_subsystem_state_snapshot(
            chain,
            401,
            B256Bytes::from(h401),
            engine.discovery(),
            engine.bridges(),
            engine.protocols(),
        );
        assert_eq!(
            expected_after_revert
                .protocols
                .oracles
                .first()
                .map(|o| o.answer.to_i256()),
            Some(alloy_primitives::I256::try_from(201_000_000_000_i64).expect("i256"))
        );
        drop(engine);

        // Warm restart must recover bit-exact reverted subsystem state from keyed redb tables!
        let restarted = ExExIndexerEngine::open(cfg, initial, None).expect("warm restart");
        let loaded = restarted
            .wal()
            .load_subsystem_state(chain)
            .expect("load")
            .expect("some");
        assert_eq!(loaded, expected_after_revert);
    }
}
