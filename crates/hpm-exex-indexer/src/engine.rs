//! Single-writer `ExEx` #2 indexing actor ([`ExExIndexerEngine`]) (`SPEC-15 §5.1–§5.4`, `ADR-030`).
//!
//! Orchestrates 3-channel extraction, 2-tier discovery, hybrid Tier-A/Tier-B `PoolSnapshot` v8
//! materialization, bridge and protocol indexing, single-transaction `redb` undo WAL commits
//! (`FinishedHeight` barrier), and crash-atomic snapshot + dual-lane `HPMX` publication.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, U256};
use hashbrown::HashMap;
use hpm_domain::{BlockRef, Chain};
use hpm_exex_core::{
    BlockStateDeltaHeader, BundleDiffView, CanonicalBlockFrame, CanonicalStateReader,
    ChainFeedEvent, CommittedReceiptLog, DeployedCodeDiff, DiscoveredEntityEvent,
    DiscoveredEntityKind, ExExCheckpoint, IndexerIpcEvent, ProtocolRiskSignal,
    PublishedSnapshotHeader, SentinelWatchlistSync, WatchlistAck,
};
use hpm_indexer::ReversibleAuxiliaryDelta;
use hpm_pool_state::{
    AddressBytes, B256Bytes, BlockHeaderRecord, PoolId, PoolKindTag, PoolSnapshot,
    PoolSnapshotHeader, ReversibleBlockDelta, apply_forward_delta, apply_reverse_deltas,
};
use hpm_sim::{
    BaseL1FeeConfig, ChainSimulator, Evm2ReplaySession, LayeredOverlayDb, OfflineWitnessDb,
    OfflineWitnessSnapshot, SimStateRead, SimulationBlockMode, WitnessMissPolicy,
};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;

use crate::bridges::BridgeStateIndexer;
use crate::discovery::{InitialLiquidity, UniversalDiscoveryEngine};
use crate::error::{ExExIndexerError, ExExIndexerWarning};
use crate::extract::{ExtractionWatchSets, MAX_CH3_TXS_PER_BLOCK, ThreeChannelExtractor};
use crate::materialize::{
    CROSS_VERIFY_INTERVAL_BLOCKS, PoolSnapshotMutator, SlotDecoderRegistry, build_pool_addr_index,
    decode_solidly_v2_reserves,
};
use crate::protocols::{ProtocolRiskThresholds, ProtocolStateIndexer};
use crate::publisher::{
    PoolValidationState, SnapshotDiskPolicy, SnapshotPublisher, SnapshotPublisherConfig,
};
use crate::wal::{
    DEFAULT_EXEX_UNDO_DEPTH, ExExUndoWal, FinishedHeightBarrier, PoolBlockUndoRecord,
    WalBlockCommitInput, WalDurabilityPolicy, block_header_to_snapshot_header,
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
    /// `redb` WAL durability policy (defaults to [`WalDurabilityPolicy::Immediate`]).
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
            wal_durability_policy: WalDurabilityPolicy::Immediate,
        }
    }
}

/// Complete structured outcome returned by [`ExExIndexerEngine::process_event`].
#[derive(Debug)]
pub struct IndexerStepOutcome {
    /// Safe canonical block height to emit via Reth `ExExEvent::FinishedHeight`.
    ///
    /// - `Some(height)` **ONLY** after [`ExExUndoWal::commit_block_atomic`] succeeds with
    ///   `Durability::Immediate` and mints a [`crate::wal::FinishedHeightBarrier`].
    /// - **ALWAYS `None`** on `CanonicalReverted`, `PreconfDelta`, and `PendingMempoolTx`!
    pub finished_height_to_emit: Option<u64>,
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
    pool_addr_index: HashMap<AddressBytes, (PoolKindTag, u32, PoolId)>,
    checkpoint: ExExCheckpoint,
    watchlist_revision: u64,
}

impl ExExIndexerEngine {
    /// Opens (or cold-starts) the single-writer [`ExExIndexerEngine`] for `config.chain`.
    ///
    /// - Validates `initial_pools.validate_invariants()` (`E9205`) and chain parity (`E9003`).
    /// - On warm restart with an existing `redb` checkpoint, restores the committed `PoolSnapshot`
    ///   from the checkpoint's crash-atomic `.rkyv` file (or verifies `initial_pools` matches the
    ///   checkpoint height/hash, else fails closed with `E9206`).
    /// - On cold start, writes the baseline crash-atomic `.rkyv` snapshot, commits the genesis
    ///   checkpoint in `redb` (`Durability::Immediate`), and activates readers.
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
        let discovery = UniversalDiscoveryEngine::for_chain(chain);
        let decoders = SlotDecoderRegistry::new()
            .with_cross_verify_interval(config.cross_verify_interval_blocks);
        let bridges = BridgeStateIndexer::for_chain(chain);
        let protocols = ProtocolStateIndexer::new(chain, config.protocol_risk_thresholds);

        let (working_pools, checkpoint) =
            recover_or_init_pools(chain, initial_pools, &wal, &publisher, &bridges, &protocols)?;

        let pool_addr_index = build_pool_addr_index(&working_pools);
        seed_watch_sets_from_state(&mut watch_sets, &working_pools, &bridges);
        watch_sets.rebuild_addr_flags();
        let watchlist_revision = checkpoint.watchlist_revision;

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
            pool_addr_index,
            checkpoint,
            watchlist_revision,
        })
    }

    /// Forces an explicit [`redb::Durability::Immediate`] `fdatasync` barrier on the underlying
    /// WAL (useful for flushing pending [`WalDurabilityPolicy::GroupCommit`] blocks before
    /// shutdown or checkpointing), returning the durable `FinishedHeight` if present.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on WAL storage failure.
    pub fn flush_durable(&mut self) -> Result<Option<u64>, ExExIndexerError> {
        if let Some((ckpt, barrier)) = self.wal.flush_durable(self.chain)? {
            self.checkpoint = ckpt;
            return Ok(Some(barrier.block_number()));
        }
        Ok(None)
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
        let updated_ckpt = self
            .wal
            .persist_watchlist_revision(self.chain, self.watchlist_revision)?;
        self.checkpoint = updated_ckpt;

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

    fn empty_step_outcome(&self) -> IndexerStepOutcome {
        IndexerStepOutcome {
            finished_height_to_emit: None,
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

        let last_idx = blocks.len().saturating_sub(1);
        for (idx, frame) in blocks.iter().enumerate() {
            let step = if blocks.len() == 1 {
                self.apply_committed_block(frame, diff)?
            } else {
                let scope = if idx == last_idx {
                    BlockDiffScope::IncludePostState
                } else {
                    BlockDiffScope::LogsOnly
                };
                let scoped = slice_bundle_diff_for_block(diff, frame.header.number, scope);
                self.apply_committed_block(frame, &scoped)?
            };
            combined.finished_height_to_emit = step.finished_height_to_emit;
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
        reason = "single atomic block pipeline: continuity -> 3-ch extract -> discovery -> hybrid materialize -> bridge/protocol -> stage rkyv -> ACID WAL -> activate & IPC"
    )]
    fn apply_committed_block(
        &mut self,
        frame: &CanonicalBlockFrame,
        diff: &BundleDiffView,
    ) -> Result<IndexerStepOutcome, ExExIndexerError> {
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

        // 1. 3-Channel Extraction (Channel 1 deep logs, Channel 2 BundleState diffs, Channel 3
        //    bounded selective evm2 HpmInspector replay <= 32 txs/block with W9251 shedding).
        let ch3_reader = if self.enable_channel3_replay {
            self.state_reader.as_ref()
        } else {
            None
        };
        let mut extracted =
            self.extractor
                .extract_block(frame, diff, &self.watch_sets, ch3_reader)?;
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
        let discovery_outcome =
            self.discovery
                .process_block(frame, diff, &extracted, self.state_reader.as_ref())?;
        warnings.extend(discovery_outcome.warnings);
        for sig in discovery_outcome.risk_signals {
            push_unique_risk(&mut risk_signals, sig);
        }

        // Feed newly discovered pools/bridges/protocols/oracles into live watch sets.
        if !discovery_outcome.records.is_empty() {
            for (_key, rec) in &discovery_outcome.records {
                watch_discovered_entity(&mut self.watch_sets, &rec.entity);
            }
            self.watch_sets.rebuild_addr_flags();
        }

        // 3. Hybrid Tier-A / Tier-B PoolSnapshot v8 Materialization using lock-free double
        //    buffering (`working_pools` + `spare_pools`) to eliminate per-block 2.6 MiB clones!
        let prev_header = self.working_pools.header;
        let has_structural_amm_admission = discovery_outcome
            .records
            .iter()
            .any(|(_, rec)| matches!(rec.entity, DiscoveredEntityKind::AmmPool { .. }));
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

        // Admit newly discovered AMM pools in ONE batched CSR + bitmap + invariant rebuild
        // (UnverifiedHeuristic strictly quarantined out of PoolBitmaps::active_pools!).
        if has_structural_amm_admission {
            let batch_records: Vec<(&crate::discovery::DiscoveredEntityRecord, Option<_>)> =
                discovery_outcome
                    .records
                    .iter()
                    .filter(|(_, rec)| matches!(rec.entity, DiscoveredEntityKind::AmmPool { .. }))
                    .map(|(_, rec)| (rec, None))
                    .collect();
            let admitted = PoolSnapshotMutator::admit_discovered_amm_pools_batch(
                next_pools,
                &batch_records,
                InitialLiquidity::NonZero,
                &mut self.pool_addr_index,
            )?;
            for pid in admitted {
                touched_pool_ids.push(pid.0);
            }
        }

        // Materialize all pools touched by Channel-2 storage diffs or Channel-1 swap/sync/mint/burn
        // using O(1) `pool_addr_index` filtering (zero BTreeSet, zero O(N_pools) scan!).
        let touched_pools = collect_touched_pools(diff, &extracted, &self.pool_addr_index);

        if !touched_pools.is_empty() {
            let block_overlay = diff.to_cow_state_delta();
            if let Some(reader) = self.state_reader.as_ref() {
                let post_state = LayeredOverlayDb::with_active(reader, &block_overlay);
                materialize_touched_pools(
                    &mut self.decoders,
                    &self.discovery,
                    next_pools,
                    frame,
                    &touched_pools,
                    &post_state,
                    &mut block_delta,
                    &mut aux_delta,
                    &mut touched_pool_ids,
                )?;
            } else {
                let fallback_base = OfflineWitnessDb::new(
                    OfflineWitnessSnapshot::new(),
                    WitnessMissPolicy::AllowEmptyAccountLookup,
                );
                let post_state = LayeredOverlayDb::with_active(&fallback_base, &block_overlay);
                materialize_touched_pools(
                    &mut self.decoders,
                    &self.discovery,
                    next_pools,
                    frame,
                    &touched_pools,
                    &post_state,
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
            let touched_pids: Vec<PoolId> = touched_pool_ids.iter().copied().map(PoolId).collect();
            PoolSnapshotMutator::finalize_and_validate_incremental(
                next_pools,
                next_snapshot_header,
                &touched_pids,
            )?;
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
        let aux_delta_rkyv = rkyv::to_bytes::<RkyvError>(&aux_delta)
            .map_err(|err| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!("serialize aux_delta: {err}"))
            })?
            .into_vec();
        let rolling_delta_digest = compute_fast_delta_digest(&block_delta, &aux_delta_rkyv);

        let disk_policy = if has_structural_amm_admission {
            SnapshotDiskPolicy::ForceWrite
        } else {
            SnapshotDiskPolicy::OnCadence
        };
        let staged = self.publisher.stage_publication_with_delta_digest(
            self.chain,
            Arc::clone(&next_pools_arc),
            Arc::new(self.bridges.snapshot()),
            Arc::new(self.protocols.snapshot()),
            disk_policy,
            PoolValidationState::Validated,
            Some(rolling_delta_digest.as_slice()),
        )?;

        // 6. Single-transaction redb WAL commit -> FinishedHeightBarrier (honoring policy)!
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
        let (committed_ckpt, barrier_opt) = self.wal.commit_block_with_policy(&wal_input)?;
        self.checkpoint = committed_ckpt;

        // 7. Activate in-memory readers + broadcast dual-lane IPC events strictly post-WAL commit.
        //    Lane 0 (non-droppable): ProtocolRiskSignal alerts first!
        let has_subs = self.publisher.has_subscribers();
        if has_subs {
            for sig in &risk_signals {
                let _ = self
                    .publisher
                    .broadcast_event(&Arc::new(IndexerIpcEvent::ProtocolRiskSignal(sig.clone())));
            }
        }

        //    Lane 1 (coalescing): SnapshotPublished, EntityDiscovered, BlockDelta.
        let pub_outcome = self.publisher.activate_staged(staged);
        warnings.extend(pub_outcome.warnings);

        if has_subs || self.publisher.has_subscribers() {
            for disc_ev in &discovery_outcome.events {
                let w =
                    self.publisher
                        .broadcast_event(&Arc::new(IndexerIpcEvent::EntityDiscovered(
                            disc_ev.clone(),
                        )));
                warnings.extend(w);
            }

            let block_delta_rkyv = rkyv::to_bytes::<RkyvError>(&pool_undo.block_delta)
                .map_err(|err| {
                    ExExIndexerError::WalOrCheckpointCorrupt(format!(
                        "serialize block_delta: {err}"
                    ))
                })?
                .into_vec();
            touched_pool_ids.sort_unstable();
            touched_pool_ids.dedup();
            let mut delta_header = BlockStateDeltaHeader {
                chain_id: self.chain.chain_id().0,
                block_number,
                block_hash: B256Bytes::from(frame.header.hash),
                parent_hash: B256Bytes::from(frame.header.parent_hash),
                generation: pub_outcome.snapshot.header.generation,
                touched_pool_ids,
                block_delta_rkyv,
                aux_delta_rkyv: pool_undo.aux_delta_rkyv,
                payload_blake3: B256Bytes::default(),
            };
            delta_header.payload_blake3 = delta_header.compute_payload_blake3();
            let w = self
                .publisher
                .broadcast_event(&Arc::new(IndexerIpcEvent::BlockDelta(delta_header)));
            warnings.extend(w);
        }

        // Swap double-buffered `working_pools` <-> `spare_pools` now that `publisher.activate_staged`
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

        Ok(IndexerStepOutcome {
            finished_height_to_emit: barrier_opt.map(FinishedHeightBarrier::block_number),
            checkpoint: copy_checkpoint(&self.checkpoint),
            published_header: Some(copy_published_header(&pub_outcome.snapshot.header)),
            discovered_entities: discovery_outcome.events,
            risk_signals,
            warnings,
            reorged_entity_keys: Vec::new(),
            ch3_traces_executed,
        })
    }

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
        self.spare_pools = None;
        self.pending_spare_deltas.clear();

        let bundle = self.wal.revert_blocks_atomic(
            self.chain,
            target_block_number,
            expected_target_hash,
            &self.checkpoint.rkyv_snapshot_file,
        )?;

        let mut reorged_entity_keys = Vec::new();
        let mut structural_unwound = false;
        {
            let working_mut = Arc::make_mut(&mut self.working_pools);
            for entry in &bundle.entries_desc {
                // Unwind PoolSnapshot bit-for-bit.
                if let Some(pre_bytes) = &entry.pool_undo.pre_block_snapshot_rkyv {
                    *working_mut = PoolSnapshot::from_rkyv_bytes(pre_bytes)?;
                    structural_unwound = true;
                } else {
                    apply_reverse_deltas(
                        working_mut,
                        core::slice::from_ref(&entry.pool_undo.block_delta),
                    )?;
                    let aux = decode_aux_delta(&entry.pool_undo.aux_delta_rkyv)?;
                    reverse_aux_delta_onto_snapshot(working_mut, &aux)?;
                    working_mut.header = entry.pool_undo.prev_header;
                }

                let disc_keys = self.discovery.apply_undo(&entry.discovery_undo);
                reorged_entity_keys.extend(disc_keys);
                self.bridges.apply_undo(&entry.bridge_undo);
                self.protocols.apply_undo(&entry.protocol_undo);
            }

            // Ensure working_pools header matches restored_header even on 0-depth no-op revert.
            let expected_snap_header =
                block_header_to_snapshot_header(self.chain, bundle.restored_header);
            PoolSnapshotMutator::finalize_and_validate(working_mut, expected_snap_header)?;
        }

        if structural_unwound {
            self.pool_addr_index = build_pool_addr_index(&self.working_pools);
        }

        let staged = self.publisher.stage_publication_with_delta_digest(
            self.chain,
            Arc::clone(&self.working_pools),
            Arc::new(self.bridges.snapshot()),
            Arc::new(self.protocols.snapshot()),
            SnapshotDiskPolicy::ForceWrite,
            PoolValidationState::Validated,
            None,
        )?;
        let pub_outcome = self.publisher.activate_staged(staged);

        // Record the freshly written reverted snapshot file in exex_checkpoints (never advancing
        // finished_height!).
        let updated_ckpt = self
            .wal
            .persist_snapshot_file(self.chain, &pub_outcome.snapshot.header.rkyv_snapshot_path)?;
        self.checkpoint = updated_ckpt;

        // Broadcast non-droppable EntityReorged on lane_id = 0!
        let entity_keys_copy = reorged_entity_keys.clone();
        let reorg_event = IndexerIpcEvent::EntityReorged {
            chain_id: self.chain.chain_id().0,
            reverted_to_block: bundle.restored_header.block_number,
            reverted_to_hash: bundle.restored_header.block_hash,
            entity_keys: entity_keys_copy,
        };
        let _ = self.publisher.broadcast_event(&Arc::new(reorg_event));

        Ok((
            reorged_entity_keys,
            copy_published_header(&pub_outcome.snapshot.header),
            pub_outcome.warnings,
        ))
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

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "disjoint field borrows prevent aliasing self.state_reader during multi-family pool materialization"
)]
fn materialize_touched_pools<B: SimStateRead>(
    decoders: &mut SlotDecoderRegistry,
    discovery: &UniversalDiscoveryEngine,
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
                let res = decoders.materialize_univ2_reserves(
                    addr,
                    codehash,
                    block_number,
                    post_state,
                    sess,
                );
                if let Ok(mat) = res {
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
                let res =
                    decoders.materialize_clmm_state(addr, codehash, block_number, post_state, sess);
                if let Ok(mat) = res {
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
            }
            PoolKindTag::AeroV2 => {
                if let (Ok(r0_word), Ok(r1_word)) = (
                    post_state.storage_at(addr, U256::from(8u64)),
                    post_state.storage_at(addr, U256::from(9u64)),
                ) {
                    let (r0, r1, _ts) = decode_solidly_v2_reserves(r0_word, r1_word, U256::ZERO);
                    PoolSnapshotMutator::apply_aero_v2_reserves(
                        working_pools,
                        row_index,
                        r0,
                        r1,
                        aux_delta,
                        touched_pool_ids,
                    )?;
                }
            }
            PoolKindTag::Erc4626 => {
                if let Some(sess) = ensure_tier_b_session(
                    &mut session_opt,
                    &mut session_init_attempted,
                    frame,
                    post_state,
                ) && let Ok(decoded) =
                    SlotDecoderRegistry::materialize_erc4626_tier_b(sess, addr)
                {
                    PoolSnapshotMutator::apply_erc4626_state(
                        working_pools,
                        row_index,
                        decoded,
                        aux_delta,
                        touched_pool_ids,
                    )?;
                }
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
}

fn watch_discovered_entity(watch_sets: &mut ExtractionWatchSets, entity: &DiscoveredEntityKind) {
    match entity {
        DiscoveredEntityKind::AmmPool {
            address,
            singleton_pool_id,
            ..
        } => {
            watch_sets.watched_pools.insert(address.to_address());
            if singleton_pool_id.is_some() {
                watch_sets.transient_singletons.insert(address.to_address());
            }
        }
        DiscoveredEntityKind::BridgeContract { address, .. } => {
            watch_sets.watched_bridges.insert(address.to_address());
        }
        DiscoveredEntityKind::LendingMarket { market_address, .. } => {
            watch_sets
                .watched_protocols_and_proxies
                .insert(market_address.to_address());
        }
        DiscoveredEntityKind::VaultContract { address, .. }
        | DiscoveredEntityKind::GovernanceOrTimelock { address, .. } => {
            watch_sets
                .watched_protocols_and_proxies
                .insert(address.to_address());
        }
        DiscoveredEntityKind::OracleFeed { address, .. } => {
            watch_sets.watched_oracles.insert(address.to_address());
        }
    }
}

fn collect_touched_pools(
    diff: &BundleDiffView,
    extracted: &crate::extract::BlockExtractionResult,
    pool_addr_index: &HashMap<AddressBytes, (PoolKindTag, u32, PoolId)>,
) -> Vec<(Address, PoolKindTag, u32, PoolId)> {
    let mut touched = Vec::with_capacity(
        diff.storage_diffs
            .len()
            .saturating_add(extracted.ch1_signals.len())
            .min(256),
    );
    for s in &diff.storage_diffs {
        if let Some(&(kind, row, pid)) = pool_addr_index.get(&AddressBytes::from(s.address)) {
            touched.push((s.address, kind, row, pid));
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
    touched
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockDiffScope {
    LogsOnly,
    IncludePostState,
}

fn slice_bundle_diff_for_block(
    diff: &BundleDiffView,
    block_number: u64,
    scope: BlockDiffScope,
) -> BundleDiffView {
    let receipt_logs = diff
        .receipt_logs
        .iter()
        .filter(|log| log.block_number == block_number)
        .map(|log| CommittedReceiptLog {
            block_number: log.block_number,
            tx_index: log.tx_index,
            tx_hash: log.tx_hash,
            log_index: log.log_index,
            address: log.address,
            topics: log.topics.iter().copied().collect(),
            data: Bytes::clone(&log.data),
        })
        .collect();
    match scope {
        BlockDiffScope::IncludePostState => BundleDiffView {
            first_block: block_number,
            account_diffs: diff.account_diffs.clone(),
            storage_diffs: diff.storage_diffs.clone(),
            deployed_codes: diff
                .deployed_codes
                .iter()
                .map(|c| DeployedCodeDiff {
                    codehash: c.codehash,
                    bytecode: Bytes::clone(&c.bytecode),
                })
                .collect(),
            receipt_logs,
        },
        BlockDiffScope::LogsOnly => BundleDiffView {
            first_block: block_number,
            account_diffs: Vec::new(),
            storage_diffs: Vec::new(),
            deployed_codes: Vec::new(),
            receipt_logs,
        },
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

fn recover_or_init_pools(
    chain: Chain,
    initial_pools: PoolSnapshot,
    wal: &ExExUndoWal,
    publisher: &SnapshotPublisher,
    bridges: &BridgeStateIndexer,
    protocols: &ProtocolStateIndexer,
) -> Result<(Arc<PoolSnapshot>, ExExCheckpoint), ExExIndexerError> {
    if let Some(existing) = wal.load_checkpoint(chain)? {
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
            SnapshotDiskPolicy::OnCadence,
            PoolValidationState::Validated,
            None,
        )?;
        let pub_outcome = publisher.activate_staged(staged);
        let updated_ckpt =
            wal.persist_snapshot_file(chain, &pub_outcome.snapshot.header.rkyv_snapshot_path)?;
        Ok((working_arc, updated_ckpt))
    } else {
        let working_arc = Arc::new(initial_pools);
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
        let (ckpt, _barrier) = wal.commit_genesis_checkpoint(
            chain,
            anchor_header,
            &staged.header().rkyv_snapshot_path,
            0,
        )?;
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
        apply_forward_delta(&mut snap, &pool_undo.block_delta)?;
        let aux = decode_aux_delta(&pool_undo.aux_delta_rkyv)?;
        forward_aux_delta_onto_snapshot(&mut snap, &aux)?;
        let next_header = block_header_to_snapshot_header(chain, header);
        PoolSnapshotMutator::finalize_and_validate(&mut snap, next_header)?;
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
    use alloy_primitives::{Bytes, address, b256};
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
        let diff_b = BundleDiffView {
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
                    3_333_333,
                    4_444_444,
                    1_750_000_006,
                ),
            }],
            ..BundleDiffView::default()
        };
        let reorg = engine
            .process_event(ChainFeedEvent::CanonicalReorged {
                chain,
                reverted_blocks: vec![ref_102a],
                committed_blocks: vec![
                    mk_frame(chain, 102, hash_101, reorg_hash_102, 1_750_000_004),
                    mk_frame(chain, 103, reorg_hash_102, reorg_hash_103, 1_750_000_006),
                ],
                new_diff: Arc::new(diff_b),
            })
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
}
