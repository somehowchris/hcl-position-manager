//! Crash-atomic `.rkyv` snapshot publication, lock-free in-process sharing (`scc::HashMap` +
//! `tokio::sync::watch`), and dual-lane `HPMX` Unix-domain-socket server (`SPEC-15 §5.3 & §5.4`).
//!
//! Strictly safe Rust (`#![forbid(unsafe_code)]`, ZERO `mmap`, ZERO `dyn`, ZERO locks held across
//! `.await`):
//! - Every `PoolSnapshot` v8 publication runs [`PoolSnapshot::validate_invariants`] (`E9205`),
//!   computes a BLAKE3 integrity digest, writes crash-atomically via
//!   [`PoolSnapshot::write_rkyv_file`] (`tmp + fsync + atomic rename + dir fsync`), retains the
//!   latest `N` generations (`DEFAULT_RETAINED_GENERATIONS = 4`), and swaps into `scc::HashMap`
//!   and `tokio::sync::watch`.
//! - IPC streaming uses [`DualLaneChannel`] (`lane_id = 0` non-droppable `ProtocolRiskSignal` /
//!   `EntityReorged` / `WatchlistAck` vs `lane_id = 1` coalesce-on-lag `SnapshotPublished` /
//!   `BlockDelta` / `EntityDiscovered` emitting `W9252`) over [`SecureUdsListener`] (`0600` +
//!   Linux `SO_PEERCRED`), with reverse `lane_id = 2` [`SentinelWatchlistSync`] ingestion.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, IoSlice};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use hashbrown::HashSet;
use hpm_domain::Chain;
use hpm_exex_core::{
    BulkSendOutcome, DEFAULT_BULK_LANE_CAPACITY, DEFAULT_MAX_HPMX_FRAME_BYTES,
    DEFAULT_PRIORITY_LANE_CAPACITY, DualLaneChannel, DualLaneItem, DualLaneReceiver,
    DualLaneSender, ExExCoreError, HPMX_FLAG_RESPONSE, HPMX_HEADER_LEN, HPMX_WIRE_VERSION,
    HpmxHeader, INDEXER_LANE_WATCHLIST_SYNC, IndexerIpcEvent, PeerIdentity, PeerUidAllowlist,
    PrioritySendOutcome, PublishedSnapshotHeader, SecureUdsListener, SentinelWatchlistSync,
    WatchlistAck, crc32c, deserialize_rkyv_payload, read_hpmx_frame_into, rkyv_to_aligned_bytes,
    write_preencoded_hpmx_frame_vectored,
};
use hpm_pool_state::{B256Bytes, PoolSnapshot};
use parking_lot::Mutex;
use rkyv::util::AlignedVec;
use smallvec::SmallVec;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

use crate::bridges::{
    BridgeStateSnapshot, sync_parent_dir, write_bytes_crash_atomic_deferred_dir_sync,
};
use crate::error::{ExExIndexerError, ExExIndexerWarning};
use crate::protocols::ProtocolStateSnapshot;

/// Default number of historical on-disk `.rkyv` snapshot generations retained for in-flight readers
/// (`SPEC-15 §5.3`).
pub const DEFAULT_RETAINED_GENERATIONS: usize = 4;

/// Default bounded capacity for incoming [`SentinelWatchlistSync`] control messages.
pub const DEFAULT_WATCHLIST_CHANNEL_CAPACITY: usize = 256;

/// Complete immutable snapshot published atomically by `ExEx` #2 (`SPEC-15 §5.3`).
#[derive(Debug)]
pub struct PublishedSnapshot {
    /// Versioned publication header (`format_version == PoolSnapshot::FORMAT_VERSION == 8`,
    /// BLAKE3 integrity digest, and crash-atomic `.rkyv` paths).
    pub header: PublishedSnapshotHeader,
    /// Immutable `PoolSnapshot` v8 (shared via `Arc` in-process and `.rkyv` on disk).
    pub pools: Arc<PoolSnapshot>,
    /// Immutable cross-chain bridge corridor & in-flight message snapshot.
    pub bridges: Arc<BridgeStateSnapshot>,
    /// Immutable extended `DeFi` protocol, oracle, vault, staking & timelock snapshot.
    pub protocols: Arc<ProtocolStateSnapshot>,
}

/// Controls whether a [`SnapshotPublisher`] publication writes fresh crash-atomic `.rkyv` files
/// immediately or follows `rkyv_checkpoint_cadence_blocks`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-mode disk persistence policy avoiding bool function parameters"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SnapshotDiskPolicy {
    /// Persist fresh crash-atomic `.rkyv` files only on generation 1 or cadence boundaries.
    OnCadence,
    /// Unconditionally write fresh crash-atomic `.rkyv` files (used for genesis, structural pool
    /// admissions, and canonical reorg/revert publications).
    ForceWrite,
}

/// Controls whether [`SnapshotPublisher::stage_publication_with_delta_digest`] runs full
/// `O(N_pools)` [`PoolSnapshot::validate_invariants`] or trusts prior caller validation.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state pool validation indicator avoiding bool function parameters"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PoolValidationState {
    /// Snapshot has not yet been validated; publisher runs full [`PoolSnapshot::validate_invariants`].
    Unvalidated,
    /// Caller already validated invariants (e.g. incremental reserve validation or full validation).
    Validated,
}

/// Domain separator for O(delta) rolling BLAKE3 state digests on non-disk-write cadence blocks.
const ROLLING_SNAPSHOT_DIGEST_DOMAIN: &[u8] = b"hpm.exex.pool_snapshot.rolling.v1";

/// Configuration for [`SnapshotPublisher`] and [`IndexerUdsServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotPublisherConfig {
    /// Directory where crash-atomic `.rkyv` snapshots are written (e.g., `/run/hpm/snapshots`).
    pub snapshot_dir: PathBuf,
    /// Number of rolling `.rkyv` snapshot generations retained on disk (`>= 1`, default `4`).
    pub retained_generations: usize,
    /// Write `.rkyv` checkpoint files every `N` blocks (`1` = every published generation;
    /// reorgs and genesis ALWAYS write fresh crash-atomic `.rkyv` files).
    pub rkyv_checkpoint_cadence_blocks: u64,
    /// Whether to write paired crash-atomic `bridges-*.rkyv` and `protocols-*.rkyv` files
    /// alongside `pools-*.rkyv`.
    pub write_bridge_and_protocol_files: bool,
    /// Maximum `HPMX` wire payload size in bytes.
    pub max_hpmx_frame_bytes: u32,
    /// Bounded non-droppable `lane_id = 0` capacity per subscriber (`4_096`).
    pub priority_lane_capacity: usize,
    /// Bounded coalesce-on-lag `lane_id = 1` capacity per subscriber (`1_024`).
    pub bulk_lane_capacity: usize,
}

impl SnapshotPublisherConfig {
    /// Creates a canonical production configuration rooted at `snapshot_dir`.
    #[must_use]
    pub fn new(snapshot_dir: impl Into<PathBuf>) -> Self {
        Self {
            snapshot_dir: snapshot_dir.into(),
            retained_generations: DEFAULT_RETAINED_GENERATIONS,
            rkyv_checkpoint_cadence_blocks: 1,
            write_bridge_and_protocol_files: true,
            max_hpmx_frame_bytes: DEFAULT_MAX_HPMX_FRAME_BYTES,
            priority_lane_capacity: DEFAULT_PRIORITY_LANE_CAPACITY,
            bulk_lane_capacity: DEFAULT_BULK_LANE_CAPACITY,
        }
    }
}

/// Staged crash-atomic snapshot publication whose `.rkyv` files are durably `fsync`ed on disk
/// (`E9205`-validated) but not yet swapped into live in-memory maps or broadcast to IPC peers.
///
/// Allows [`crate::engine::ExExIndexerEngine`] to commit `ExExUndoWal` (`Durability::Immediate`)
/// strictly **after** `.rkyv` files are durable and strictly **before** activating readers and
/// emitting `FinishedHeight` (`SPEC-15 §4.3.2`).
#[derive(Debug)]
pub struct StagedPublication {
    chain: Chain,
    published: Arc<PublishedSnapshot>,
}

impl StagedPublication {
    /// Returns the staged [`PublishedSnapshotHeader`] (carrying the durable `.rkyv` path and
    /// BLAKE3 digest to record inside `ExExCheckpoint`).
    #[must_use]
    pub fn header(&self) -> &PublishedSnapshotHeader {
        &self.published.header
    }
}

/// Output of a single [`SnapshotPublisher::publish`] or [`SnapshotPublisher::activate_staged`]
/// call.
#[derive(Debug)]
pub struct SnapshotPublicationOutcome {
    /// Newly published immutable snapshot bundle.
    pub snapshot: Arc<PublishedSnapshot>,
    /// Any `W9252` warnings emitted if a slow subscriber coalesced on `lane_id = 1`.
    pub warnings: Vec<ExExIndexerWarning>,
}

/// Pre-encoded `HPMX` header + 16-byte-aligned `rkyv` payload shared via `Arc` across all UDS
/// subscribers so serialization and Castagnoli CRC32C execute strictly once per broadcast event.
#[derive(Debug)]
struct PreencodedHpmxFrame {
    header_bytes: [u8; HPMX_HEADER_LEN],
    payload: AlignedVec<16>,
}

impl PreencodedHpmxFrame {
    #[inline]
    fn wire_len(&self) -> usize {
        HPMX_HEADER_LEN.saturating_add(self.payload.len())
    }
}

/// Type alias for a dual-lane subscriber receiver consuming zero-copy shared `Arc<IndexerIpcEvent>`
/// items (`lane_id = 0` priority strictly ahead of `lane_id = 1` bulk).
pub type IndexerSubscriberReceiver = DualLaneReceiver<Arc<IndexerIpcEvent>, Arc<IndexerIpcEvent>>;

type IndexerSubscriberSender = DualLaneSender<Arc<IndexerIpcEvent>, Arc<IndexerIpcEvent>>;
type UdsFrameReceiver = DualLaneReceiver<Arc<PreencodedHpmxFrame>, Arc<PreencodedHpmxFrame>>;
type UdsFrameSender = DualLaneSender<Arc<PreencodedHpmxFrame>, Arc<PreencodedHpmxFrame>>;

#[derive(Debug)]
struct SubscriberSlot {
    id: u64,
    sender: IndexerSubscriberSender,
}

#[derive(Debug)]
struct UdsSubscriberSlot {
    id: u64,
    sender: UdsFrameSender,
}

#[derive(Debug)]
struct RetainedGenerationFiles {
    pools: PathBuf,
    bridges: Option<PathBuf>,
    protocols: Option<PathBuf>,
}

#[derive(Debug, Default)]
struct LastDiskSnapshot {
    pools: String,
    bridges: Option<String>,
    protocols: Option<String>,
    /// Weak handles to the immutable `Arc` snapshots written to `bridges` / `protocols` on disk.
    /// Using `Weak` never increments `Arc::strong_count` and never retains snapshot memory once
    /// superseded; off-cadence publications clear these weak handles as soon as the live `Arc`
    /// advances so `Arc::weak_count` also drops to zero for `ExExIndexerEngine`'s `Arc::get_mut`
    /// double-buffer reuse.
    bridges_weak: Option<Weak<BridgeStateSnapshot>>,
    protocols_weak: Option<Weak<ProtocolStateSnapshot>>,
    /// Exact BLAKE3 digest of the `.rkyv` bytes on disk at `pools` (`D1-07`).
    file_blake3: B256Bytes,
    /// O(delta) rolling state digest updated across off-cadence blocks.
    rolling_state_digest: B256Bytes,
}

#[derive(Debug, Default)]
struct PinnedSnapshotPaths {
    /// Snapshot path referenced by the most recent durable (`Durability::Immediate`) WAL checkpoint.
    durable_checkpoint: Option<PathBuf>,
    /// Snapshot path referenced by the currently active (possibly GroupCommit-unflushed) checkpoint.
    active_checkpoint: Option<PathBuf>,
}

/// Lock-free in-process snapshot registry (`scc::HashMap` + `watch::Sender`), crash-atomic `.rkyv`
/// writer, and dual-lane `IndexerIpcEvent` fan-out hub (`SPEC-15 §5.3 & §5.4`).
#[derive(Debug)]
pub struct SnapshotPublisher {
    config: SnapshotPublisherConfig,
    generation: AtomicU64,
    next_subscriber_id: AtomicU64,
    latest_by_chain: Arc<scc::HashMap<Chain, Arc<PublishedSnapshot>>>,
    watch_tx: watch::Sender<Option<Arc<PublishedSnapshot>>>,
    subscribers: Mutex<Vec<SubscriberSlot>>,
    uds_subscribers: Mutex<Vec<UdsSubscriberSlot>>,
    retained_files: Mutex<VecDeque<RetainedGenerationFiles>>,
    last_disk: Mutex<Option<LastDiskSnapshot>>,
    pinned_paths: Mutex<PinnedSnapshotPaths>,
}

impl SnapshotPublisher {
    /// Initializes a [`SnapshotPublisher`] and ensures `config.snapshot_dir` exists on disk.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::Io`] if `snapshot_dir` cannot be created.
    pub fn new(config: SnapshotPublisherConfig) -> Result<Self, ExExIndexerError> {
        fs::create_dir_all(&config.snapshot_dir)?;
        let (watch_tx, _watch_rx) = watch::channel(None);
        Ok(Self {
            config,
            generation: AtomicU64::new(0),
            next_subscriber_id: AtomicU64::new(1),
            latest_by_chain: Arc::new(scc::HashMap::new()),
            watch_tx,
            subscribers: Mutex::new(Vec::new()),
            uds_subscribers: Mutex::new(Vec::new()),
            retained_files: Mutex::new(VecDeque::new()),
            last_disk: Mutex::new(None),
            pinned_paths: Mutex::new(PinnedSnapshotPaths::default()),
        })
    }

    /// Pins `path` as the snapshot file referenced by the last durable (`Durability::Immediate`)
    /// WAL checkpoint so retention pruning NEVER unlinks it until superseded by a newly-fsynced
    /// durable checkpoint (`D1-06`).
    pub fn pin_durable_checkpoint_path(&self, path: impl AsRef<Path>) {
        let p = path.as_ref();
        {
            let mut pinned = self.pinned_paths.lock();
            pinned.durable_checkpoint = if p.as_os_str().is_empty() {
                None
            } else {
                Some(PathBuf::from(p))
            };
        }
        self.prune_unpinned_generations();
    }

    /// Pins `path` as the snapshot file referenced by the currently active (possibly
    /// `GroupCommit`-unflushed) checkpoint so staging a subsequent snapshot with `retention = 1`
    /// never unlinks the active checkpoint's file before WAL commit & activation (`D1-06`).
    pub fn pin_active_checkpoint_path(&self, path: impl AsRef<Path>) {
        let p = path.as_ref();
        {
            let mut pinned = self.pinned_paths.lock();
            pinned.active_checkpoint = if p.as_os_str().is_empty() {
                None
            } else {
                Some(PathBuf::from(p))
            };
        }
        self.prune_unpinned_generations();
    }

    /// Returns the latest O(delta) rolling state digest maintained across off-cadence blocks.
    #[must_use]
    pub fn latest_rolling_state_digest(&self) -> Option<B256Bytes> {
        self.last_disk
            .lock()
            .as_ref()
            .map(|d| d.rolling_state_digest)
    }

    /// Returns the active publisher configuration.
    #[must_use]
    pub const fn config(&self) -> &SnapshotPublisherConfig {
        &self.config
    }

    /// Returns the shared lock-free `scc::HashMap` mapping each [`Chain`] to its latest
    /// immutable [`PublishedSnapshot`].
    #[must_use]
    pub fn snapshot_map(&self) -> Arc<scc::HashMap<Chain, Arc<PublishedSnapshot>>> {
        Arc::clone(&self.latest_by_chain)
    }

    /// Returns the latest published immutable [`PublishedSnapshot`] for `chain`, if any.
    #[must_use]
    pub fn latest_for_chain(&self, chain: Chain) -> Option<Arc<PublishedSnapshot>> {
        self.latest_by_chain.read_sync(&chain, |_, v| Arc::clone(v))
    }

    /// Subscribes an in-process `tokio::sync::watch` consumer to immutable [`PublishedSnapshot`]
    /// pointer swaps (e.g., co-located `ExEx` #1 Sentinel).
    #[must_use]
    pub fn subscribe_watch(&self) -> watch::Receiver<Option<Arc<PublishedSnapshot>>> {
        self.watch_tx.subscribe()
    }

    /// Registers a new dual-lane [`IndexerSubscriberReceiver`] (`lane_id = 0` non-droppable,
    /// `lane_id = 1` coalesce-on-lag). Returns `(subscriber_id, receiver)`.
    #[must_use]
    pub fn subscribe_events(&self) -> (u64, IndexerSubscriberReceiver) {
        let id = self.next_subscriber_id.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = DualLaneChannel::with_capacities(
            self.config.priority_lane_capacity,
            self.config.bulk_lane_capacity,
        );
        self.subscribers.lock().push(SubscriberSlot { id, sender });
        (id, receiver)
    }

    fn subscribe_uds_frames(&self) -> (u64, UdsFrameReceiver) {
        let id = self.next_subscriber_id.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = DualLaneChannel::with_capacities(
            self.config.priority_lane_capacity,
            self.config.bulk_lane_capacity,
        );
        self.uds_subscribers
            .lock()
            .push(UdsSubscriberSlot { id, sender });
        (id, receiver)
    }

    /// Unregisters a previously subscribed receiver by `subscriber_id`.
    pub fn unsubscribe_events(&self, subscriber_id: u64) {
        self.subscribers
            .lock()
            .retain(|slot| slot.id != subscriber_id);
        self.uds_subscribers
            .lock()
            .retain(|slot| slot.id != subscriber_id);
    }

    // Bulk events use a shared queue with no closed-send signal. Check the paired priority
    // channel before building IPC payloads and before enqueuing a direct bulk broadcast.
    fn live_subscribers(&self) -> parking_lot::MutexGuard<'_, Vec<SubscriberSlot>> {
        let mut subscribers = self.subscribers.lock();
        subscribers.retain(|slot| !slot.sender.is_closed());
        subscribers
    }

    /// Returns the number of currently attached event subscribers (in-process + UDS).
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.live_subscribers()
            .len()
            .saturating_add(self.uds_subscribers.lock().len())
    }

    /// Returns `true` iff at least one in-process or UDS subscriber is currently attached.
    #[must_use]
    pub fn has_subscribers(&self) -> bool {
        !self.live_subscribers().is_empty() || !self.uds_subscribers.lock().is_empty()
    }

    /// Returns the most recently assigned monotonic publication generation.
    #[must_use]
    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Validates `pools` (`E9205`), writes crash-atomic `.rkyv` files (when `disk_policy` is
    /// [`SnapshotDiskPolicy::ForceWrite`] or the cadence boundary is reached), and returns a
    /// [`StagedPublication`] WITHOUT yet swapping live in-memory readers or emitting IPC events.
    ///
    /// Call [`Self::activate_staged`] strictly after committing the `redb` undo WAL!
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) if
    /// [`PoolSnapshot::validate_invariants`] fails, or [`ExExIndexerError::WalOrCheckpointCorrupt`]
    /// / [`ExExIndexerError::Io`] on archive write failure.
    pub fn stage_publication(
        &self,
        chain: Chain,
        pools: Arc<PoolSnapshot>,
        bridges: Arc<BridgeStateSnapshot>,
        protocols: Arc<ProtocolStateSnapshot>,
        disk_policy: SnapshotDiskPolicy,
    ) -> Result<StagedPublication, ExExIndexerError> {
        self.stage_publication_with_delta_digest(
            chain,
            pools,
            bridges,
            protocols,
            disk_policy,
            PoolValidationState::Unvalidated,
            None,
        )
    }

    /// High-throughput publication staging entry point supporting caller-verified snapshots
    /// ([`PoolValidationState::Validated`]) and O(delta) rolling BLAKE3 state digests on
    /// `OnCadence` non-disk-write blocks (avoiding discarded multi-megabyte `rkyv` serialization).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) if validation
    /// fails, or [`ExExIndexerError::WalOrCheckpointCorrupt`] / [`ExExIndexerError::Io`] on
    /// archive write failure.
    #[expect(
        clippy::too_many_arguments,
        reason = "staged publication accepts explicit chain, snapshots, disk policy, validation state, and optional delta digest without bool flags"
    )]
    pub fn stage_publication_with_delta_digest(
        &self,
        chain: Chain,
        pools: Arc<PoolSnapshot>,
        bridges: Arc<BridgeStateSnapshot>,
        protocols: Arc<ProtocolStateSnapshot>,
        disk_policy: SnapshotDiskPolicy,
        validation: PoolValidationState,
        delta_digest: Option<&[u8]>,
    ) -> Result<StagedPublication, ExExIndexerError> {
        if matches!(validation, PoolValidationState::Unvalidated) {
            pools
                .validate_invariants()
                .map_err(|e| ExExIndexerError::PoolSnapshotV8InvariantViolation(e.to_string()))?;
        }

        let gen_id = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let cadence = self.config.rkyv_checkpoint_cadence_blocks.max(1);
        let needs_disk_write = matches!(disk_policy, SnapshotDiskPolicy::ForceWrite)
            || gen_id == 1
            || pools.header.block_number.rem_euclid(cadence) == 0
            || self.last_disk.lock().is_none();

        let (
            rkyv_snapshot_path,
            pool_snapshot_blake3,
            bridge_snapshot_path,
            protocol_snapshot_path,
        ) = if needs_disk_write {
            self.write_generation_files(chain, gen_id, &pools, &bridges, &protocols)?
        } else {
            let rolling =
                {
                    let mut last_guard = self.last_disk.lock();
                    last_guard.as_mut().map(|prev| {
                        // Release weak handles as soon as the live snapshot advances to a different
                        // `Arc` so `Arc::weak_count` returns to 0 and `ExExIndexerEngine` can reclaim
                        // the superseded checkpoint buffer in place via `Arc::get_mut`.
                        if prev
                            .bridges_weak
                            .as_ref()
                            .is_some_and(|weak| !std::ptr::eq(weak.as_ptr(), Arc::as_ptr(&bridges)))
                        {
                            prev.bridges_weak = None;
                        }
                        if prev.protocols_weak.as_ref().is_some_and(|weak| {
                            !std::ptr::eq(weak.as_ptr(), Arc::as_ptr(&protocols))
                        }) {
                            prev.protocols_weak = None;
                        }
                        let mut hasher = blake3::Hasher::new();
                        hasher.update(ROLLING_SNAPSHOT_DIGEST_DOMAIN);
                        hasher.update(&prev.rolling_state_digest.0);
                        hasher.update(&pools.header.block_number.to_le_bytes());
                        hasher.update(&pools.header.block_hash.0);
                        hasher.update(&pools.header.parent_hash.0);
                        if let Some(delta_bytes) = delta_digest {
                            hasher.update(delta_bytes);
                        }
                        prev.rolling_state_digest = B256Bytes(*hasher.finalize().as_bytes());
                        // D1-07: ALWAYS publish the exact BLAKE3 digest matching the `.rkyv` bytes on
                        // disk at `prev.pools` so `verify_and_read_pool_snapshot` succeeds on every
                        // advertised header, even between cadenced disk checkpoints.
                        (
                            String::from(prev.pools.as_str()),
                            prev.file_blake3,
                            prev.bridges.as_deref().map(String::from),
                            prev.protocols.as_deref().map(String::from),
                        )
                    })
                };
            match rolling {
                Some(tuple) => tuple,
                None => self.write_generation_files(chain, gen_id, &pools, &bridges, &protocols)?,
            }
        };

        let header = PublishedSnapshotHeader {
            chain_id: chain.chain_id().0,
            block_number: pools.header.block_number,
            block_hash: pools.header.block_hash,
            parent_hash: pools.header.parent_hash,
            state_root: pools.header.state_root,
            timestamp: pools.header.timestamp,
            generation: gen_id,
            format_version: PoolSnapshot::FORMAT_VERSION,
            pool_snapshot_blake3,
            rkyv_snapshot_path,
            bridge_snapshot_path,
            protocol_snapshot_path,
        };
        header.validate_format_version()?;

        let published = Arc::new(PublishedSnapshot {
            header,
            pools,
            bridges,
            protocols,
        });

        Ok(StagedPublication { chain, published })
    }

    /// Atomically activates a previously [`Self::stage_publication`] snapshot into `scc::HashMap`
    /// and `tokio::sync::watch`, and broadcasts [`IndexerIpcEvent::SnapshotPublished`] on
    /// `lane_id = 1`.
    #[must_use]
    pub fn activate_staged(&self, staged: StagedPublication) -> SnapshotPublicationOutcome {
        self.activate_staged_with_pre_events(staged, &[])
    }

    /// Atomically activates a staged publication into `scc::HashMap` and `tokio::sync::watch`,
    /// prunes unpinned superseded `.rkyv` generations (`D1-06`), broadcasts `pre_events` (such as
    /// `EntityDiscovered` and `BlockDelta`) strictly **before** broadcasting
    /// [`IndexerIpcEvent::SnapshotPublished`] (`D1-15`), and returns the publication outcome.
    #[must_use]
    pub fn activate_staged_with_pre_events(
        &self,
        staged: StagedPublication,
        pre_events: &[Arc<IndexerIpcEvent>],
    ) -> SnapshotPublicationOutcome {
        let _ = self
            .latest_by_chain
            .upsert_sync(staged.chain, Arc::clone(&staged.published));
        let _ = self
            .watch_tx
            .send_replace(Some(Arc::clone(&staged.published)));

        // Re-evaluate unpinned retention now that the newly activated snapshot replaced the prior one.
        self.prune_unpinned_generations();

        let mut warnings = Vec::new();
        if self.has_subscribers() {
            for ev in pre_events {
                warnings.extend(self.broadcast_event(ev));
            }
            let event_header = copy_published_header(&staged.published.header);
            warnings.extend(
                self.broadcast_event(&Arc::new(IndexerIpcEvent::SnapshotPublished(event_header))),
            );
        }

        SnapshotPublicationOutcome {
            snapshot: staged.published,
            warnings,
        }
    }

    /// Convenience wrapper staging and immediately activating a snapshot publication.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::PoolSnapshotV8InvariantViolation`] (`E9205`) or I/O error.
    pub fn publish(
        &self,
        chain: Chain,
        pools: Arc<PoolSnapshot>,
        bridges: Arc<BridgeStateSnapshot>,
        protocols: Arc<ProtocolStateSnapshot>,
        disk_policy: SnapshotDiskPolicy,
    ) -> Result<SnapshotPublicationOutcome, ExExIndexerError> {
        let staged = self.stage_publication(chain, pools, bridges, protocols, disk_policy)?;
        Ok(self.activate_staged(staged))
    }

    /// Fans out `event` across all attached dual-lane subscribers on its canonical `HPMX` lane:
    /// - `lane_id = 0` (`ProtocolRiskSignal`, `EntityReorged`, `WatchlistAck`): non-droppable
    ///   priority queue (closed receivers are pruned; full queues emit an error log without
    ///   silently coalescing).
    /// - `lane_id = 1` (`SnapshotPublished`, `BlockDelta`, `EntityDiscovered`): coalesce-on-lag
    ///   bulk queue returning [`ExExIndexerWarning::SlowIpcSubscriberCoalesced`] (`W9252`) when a
    ///   slow peer lags behind.
    ///
    /// When UDS subscribers are attached, `event` is serialized (`rkyv`) and checksummed
    /// (`CRC32C`) strictly **once** into a shared `Arc<PreencodedHpmxFrame>` fanned out across
    /// every UDS peer.
    #[expect(
        clippy::too_many_lines,
        reason = "fanned-out dual-lane broadcast handling in-process and single-encode UDS subscribers with explicit priority overflow handling"
    )]
    pub fn broadcast_event(&self, event: &Arc<IndexerIpcEvent>) -> Vec<ExExIndexerWarning> {
        let mut warnings = Vec::new();
        let is_priority = event.is_priority_lane();

        // 1. In-process subscribers (zero serialization).
        {
            let mut subs = self.live_subscribers();
            if !subs.is_empty() {
                let mut dead_ids = Vec::new();
                for slot in subs.iter() {
                    if is_priority {
                        match slot.sender.send_priority_or_buffer(Arc::clone(event)) {
                            PrioritySendOutcome::Enqueued => {}
                            PrioritySendOutcome::BufferedInOverflow { overflow_depth } => {
                                tracing::warn!(
                                    subscriber_id = slot.id,
                                    overflow_depth,
                                    "lane_id = 0 priority queue full; buffered priority event in FIFO overflow ring"
                                );
                            }
                            PrioritySendOutcome::OverflowRequiresResync {
                                missed_priority_events,
                            } => {
                                tracing::error!(
                                    subscriber_id = slot.id,
                                    missed_priority_events,
                                    "lane_id = 0 priority overflow saturated; evicted bulk deltas and flagged subscriber for resync"
                                );
                                warnings.push(ExExIndexerWarning::SlowIpcSubscriberCoalesced {
                                    total_coalesced: missed_priority_events,
                                });
                            }
                            PrioritySendOutcome::Closed => {
                                dead_ids.push(slot.id);
                            }
                        }
                    } else if let BulkSendOutcome::Coalesced {
                        total_coalesced, ..
                    } = slot.sender.send_bulk(Arc::clone(event))
                    {
                        warnings.push(ExExIndexerWarning::SlowIpcSubscriberCoalesced {
                            total_coalesced,
                        });
                    }
                }
                if !dead_ids.is_empty() {
                    subs.retain(|slot| !dead_ids.contains(&slot.id));
                }
            }
        }

        // 2. UDS subscribers: pre-encode HPMX frame ONCE and fan out shared Arc.
        let has_uds = !self.uds_subscribers.lock().is_empty();
        if has_uds {
            match encode_shared_hpmx_frame(event.as_ref(), self.config.max_hpmx_frame_bytes) {
                Ok(frame) => {
                    let mut uds_subs = self.uds_subscribers.lock();
                    let mut dead_ids = Vec::new();
                    for slot in uds_subs.iter() {
                        if is_priority {
                            match slot.sender.send_priority_or_buffer(Arc::clone(&frame)) {
                                PrioritySendOutcome::Enqueued => {}
                                PrioritySendOutcome::BufferedInOverflow { overflow_depth } => {
                                    tracing::warn!(
                                        subscriber_id = slot.id,
                                        overflow_depth,
                                        "lane_id = 0 UDS priority queue full; buffered priority frame in FIFO overflow ring"
                                    );
                                }
                                PrioritySendOutcome::OverflowRequiresResync {
                                    missed_priority_events,
                                } => {
                                    tracing::error!(
                                        subscriber_id = slot.id,
                                        missed_priority_events,
                                        "lane_id = 0 UDS priority overflow saturated; flagging wedged peer for resync disconnect"
                                    );
                                    warnings.push(ExExIndexerWarning::SlowIpcSubscriberCoalesced {
                                        total_coalesced: missed_priority_events,
                                    });
                                }
                                PrioritySendOutcome::Closed => {
                                    dead_ids.push(slot.id);
                                }
                            }
                        } else if let BulkSendOutcome::Coalesced {
                            total_coalesced, ..
                        } = slot.sender.send_bulk(Arc::clone(&frame))
                        {
                            warnings.push(ExExIndexerWarning::SlowIpcSubscriberCoalesced {
                                total_coalesced,
                            });
                        }
                    }
                    if !dead_ids.is_empty() {
                        uds_subs.retain(|slot| !dead_ids.contains(&slot.id));
                    }
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "[E9007] failed to pre-encode HPMX broadcast frame for UDS peers"
                    );
                }
            }
        }

        warnings
    }

    fn write_generation_files(
        &self,
        chain: Chain,
        generation: u64,
        pools: &PoolSnapshot,
        bridges: &Arc<BridgeStateSnapshot>,
        protocols: &Arc<ProtocolStateSnapshot>,
    ) -> Result<(String, B256Bytes, Option<String>, Option<String>), ExExIndexerError> {
        let cid = chain.chain_id().0;
        let pool_path = self
            .config
            .snapshot_dir
            .join(format!("pools-chain-{cid}-gen-{generation}.rkyv"));
        let pool_bytes = pools.to_rkyv_bytes()?;
        let pool_blake3 = B256Bytes(*blake3::hash(pool_bytes.as_slice()).as_bytes());

        // Check whether the previous on-disk bridge/protocol artifact matches the exact live
        // immutable `Arc` via `Weak::upgrade` + `Arc::ptr_eq` without retaining any strong ref
        // across I/O or across off-cadence blocks.
        let (prev_bridges_path, prev_protocols_path) =
            if self.config.write_bridge_and_protocol_files {
                let guard = self.last_disk.lock();
                guard.as_ref().map_or((None, None), |prev| {
                    let b_path = prev
                        .bridges_weak
                        .as_ref()
                        .and_then(Weak::upgrade)
                        .filter(|prev_arc| Arc::ptr_eq(prev_arc, bridges))
                        .and_then(|_| prev.bridges.as_deref().map(PathBuf::from));
                    let p_path = prev
                        .protocols_weak
                        .as_ref()
                        .and_then(Weak::upgrade)
                        .filter(|prev_arc| Arc::ptr_eq(prev_arc, protocols))
                        .and_then(|_| prev.protocols.as_deref().map(PathBuf::from));
                    (b_path, p_path)
                })
            } else {
                (None, None)
            };

        fs::create_dir_all(&self.config.snapshot_dir)?;
        write_bytes_crash_atomic_deferred_dir_sync(&pool_path, pool_bytes.as_slice())?;

        let (bridge_path_buf, bridge_path_str, protocol_path_buf, protocol_path_str) =
            if self.config.write_bridge_and_protocol_files {
                let b_path = self
                    .config
                    .snapshot_dir
                    .join(format!("bridges-chain-{cid}-gen-{generation}.rkyv"));
                let bridges_linked = prev_bridges_path
                    .as_deref()
                    .is_some_and(|prev_path| fs::hard_link(prev_path, &b_path).is_ok());
                if !bridges_linked {
                    let b_bytes = bridges.to_rkyv_bytes()?;
                    write_bytes_crash_atomic_deferred_dir_sync(&b_path, b_bytes.as_slice())?;
                }

                let p_path = self
                    .config
                    .snapshot_dir
                    .join(format!("protocols-chain-{cid}-gen-{generation}.rkyv"));
                let protocols_linked = prev_protocols_path
                    .as_deref()
                    .is_some_and(|prev_path| fs::hard_link(prev_path, &p_path).is_ok());
                if !protocols_linked {
                    let p_bytes = protocols.to_rkyv_bytes()?;
                    write_bytes_crash_atomic_deferred_dir_sync(&p_path, p_bytes.as_slice())?;
                }

                let b_str = b_path.to_string_lossy().into_owned();
                let p_str = p_path.to_string_lossy().into_owned();
                (Some(b_path), Some(b_str), Some(p_path), Some(p_str))
            } else {
                (None, None, None, None)
            };

        // Single directory `fsync` durably commits all renamed/hard-linked generation files
        // (`pools`, `bridges`, `protocols`) together instead of 3 separate directory barriers.
        sync_parent_dir(&self.config.snapshot_dir)?;

        let pool_path_str = pool_path.to_string_lossy().into_owned();
        {
            let mut last = self.last_disk.lock();
            *last = Some(LastDiskSnapshot {
                pools: String::from(pool_path_str.as_str()),
                bridges: bridge_path_str.as_deref().map(String::from),
                protocols: protocol_path_str.as_deref().map(String::from),
                bridges_weak: self
                    .config
                    .write_bridge_and_protocol_files
                    .then(|| Arc::downgrade(bridges)),
                protocols_weak: self
                    .config
                    .write_bridge_and_protocol_files
                    .then(|| Arc::downgrade(protocols)),
                file_blake3: pool_blake3,
                rolling_state_digest: pool_blake3,
            });
        }

        // Track generation files and prune only unpinned, inactive entries beyond retention (`D1-06`).
        {
            let mut q = self.retained_files.lock();
            q.push_back(RetainedGenerationFiles {
                pools: pool_path,
                bridges: bridge_path_buf,
                protocols: protocol_path_buf,
            });
        }
        self.prune_unpinned_generations();

        Ok((
            pool_path_str,
            pool_blake3,
            bridge_path_str,
            protocol_path_str,
        ))
    }

    fn prune_unpinned_generations(&self) {
        let retained_limit = self.config.retained_generations.max(1);
        if self.retained_files.lock().len() <= retained_limit {
            return;
        }

        // Snapshot all protected `.rkyv` paths (active published chains, latest staged disk file,
        // active WAL checkpoint, and last durable `GroupCommit` WAL checkpoint).
        let mut protected_paths: HashSet<PathBuf> =
            HashSet::with_capacity(self.latest_by_chain.len().saturating_add(3));
        self.latest_by_chain.iter_sync(|_, snap| {
            protected_paths.insert(PathBuf::from(snap.header.rkyv_snapshot_path.as_str()));
            true
        });
        if let Some(last) = self.last_disk.lock().as_ref() {
            protected_paths.insert(PathBuf::from(last.pools.as_str()));
        }
        {
            let pinned = self.pinned_paths.lock();
            if let Some(ref durable) = pinned.durable_checkpoint {
                protected_paths.insert(PathBuf::from(durable.as_path()));
            }
            if let Some(ref active) = pinned.active_checkpoint {
                protected_paths.insert(PathBuf::from(active.as_path()));
            }
        }

        let stale = {
            let mut q = self.retained_files.lock();
            partition_unpinned_generations(&mut q, &protected_paths, retained_limit)
        };
        for old in stale {
            let _ = fs::remove_file(&old.pools);
            if let Some(bp) = old.bridges {
                let _ = fs::remove_file(&bp);
            }
            if let Some(pp) = old.protocols {
                let _ = fs::remove_file(&pp);
            }
        }
    }
}

/// Single-pass `O(N)` partition of `retained` moving up to `retained.len() - retained_limit`
/// earliest unpinned entries into the returned stale list while preserving exact eviction and
/// retention ordering (`D1-06`).
fn partition_unpinned_generations(
    retained: &mut VecDeque<RetainedGenerationFiles>,
    protected_paths: &HashSet<PathBuf>,
    retained_limit: usize,
) -> Vec<RetainedGenerationFiles> {
    let initial_len = retained.len();
    let to_remove = initial_len.saturating_sub(retained_limit);
    if to_remove == 0 {
        return Vec::new();
    }

    let mut stale = Vec::new();
    let mut kept_count = 0usize;
    for _ in 0..initial_len {
        let Some(entry) = retained.pop_front() else {
            break;
        };
        if protected_paths.contains(&entry.pools) {
            retained.push_back(entry);
            kept_count = kept_count.saturating_add(1);
        } else {
            if stale.is_empty() {
                stale.reserve_exact(to_remove);
            }
            stale.push(entry);
            if stale.len() == to_remove {
                break;
            }
        }
    }
    if kept_count > 0 && kept_count < retained.len() {
        retained.rotate_right(kept_count);
    }
    stale
}

/// Safe-Rust zero-copy reader verifying `format_version == 8`, BLAKE3 integrity digest, and `rkyv
/// 0.8.18` `bytecheck` alignment over a crash-atomic `.rkyv` file (`SPEC-15 §5.3`, ZERO `unsafe`,
/// ZERO `mmap`).
///
/// # Errors
///
/// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) if `format_version` mismatches,
/// the BLAKE3 digest does not match [`PublishedSnapshotHeader::pool_snapshot_blake3`], or
/// [`PoolSnapshot::access_archived`] fails `bytecheck`.
pub fn verify_and_read_pool_snapshot(
    header: &PublishedSnapshotHeader,
) -> Result<AlignedVec, ExExIndexerError> {
    header.validate_format_version()?;
    let bytes = PoolSnapshot::read_aligned_file(Path::new(&header.rkyv_snapshot_path))?;
    let actual_blake3 = B256Bytes(*blake3::hash(bytes.as_slice()).as_bytes());
    if actual_blake3 != header.pool_snapshot_blake3 {
        return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
            "PoolSnapshot BLAKE3 mismatch at {}: expected {}, computed {}",
            header.rkyv_snapshot_path, header.pool_snapshot_blake3, actual_blake3
        )));
    }
    let _archived = PoolSnapshot::access_archived(bytes.as_slice()).map_err(|err| {
        ExExIndexerError::WalOrCheckpointCorrupt(format!("PoolSnapshot bytecheck failed: {err}"))
    })?;
    Ok(bytes)
}

/// Safe-Rust `HPMX` Unix-domain-socket server for `ExEx` #2 (`SPEC-15 §5.4`).
///
/// Streams `lane_id = 0` priority events (`ProtocolRiskSignal`, `EntityReorged`, `WatchlistAck`)
/// strictly ahead of `lane_id = 1` bulk events (`SnapshotPublished`, `BlockDelta`,
/// `EntityDiscovered`), while ingesting reverse `lane_id = 2` [`SentinelWatchlistSync`] frames.
#[derive(Debug)]
pub struct IndexerUdsServer {
    listener: SecureUdsListener,
    publisher: Arc<SnapshotPublisher>,
    watchlist_tx: mpsc::Sender<SentinelWatchlistSync>,
    max_hpmx_frame_bytes: u32,
}

impl IndexerUdsServer {
    /// Binds a `0600` + `SO_PEERCRED`-enforced [`SecureUdsListener`] at `socket_path` and returns
    /// `(server, watchlist_rx)`.
    ///
    /// Incoming [`SentinelWatchlistSync`] messages sent by verified peers on `lane_id = 2` are
    /// delivered on `watchlist_rx` for the single-writer [`crate::engine::ExExIndexerEngine`] to
    /// apply and acknowledge with [`WatchlistAck`] on `lane_id = 0`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::Core`] (`E9007` / `Io`) if the socket cannot be bound safely.
    pub fn bind(
        socket_path: impl AsRef<Path>,
        allowlist: PeerUidAllowlist,
        publisher: Arc<SnapshotPublisher>,
    ) -> Result<(Self, mpsc::Receiver<SentinelWatchlistSync>), ExExIndexerError> {
        let listener = SecureUdsListener::bind(socket_path, allowlist)?;
        let (watchlist_tx, watchlist_rx) = mpsc::channel(DEFAULT_WATCHLIST_CHANNEL_CAPACITY);
        let max_hpmx_frame_bytes = publisher.config().max_hpmx_frame_bytes;
        Ok((
            Self {
                listener,
                publisher,
                watchlist_tx,
                max_hpmx_frame_bytes,
            },
            watchlist_rx,
        ))
    }

    /// Returns the bound Unix socket filesystem path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        self.listener.socket_path()
    }

    /// Returns the attached [`SnapshotPublisher`].
    #[must_use]
    pub const fn publisher(&self) -> &Arc<SnapshotPublisher> {
        &self.publisher
    }

    /// Accepts one verified `SO_PEERCRED` peer connection and spawns its full-duplex outbound
    /// (`lane_id = 0`/`1`) and inbound (`lane_id = 2`) `HPMX` session tasks.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::Core`] (`E9130` for unauthorized peer UID or I/O error).
    pub async fn accept_and_spawn_one(&self) -> Result<PeerIdentity, ExExIndexerError> {
        let (stream, identity) = self.listener.accept_verified().await?;
        let (sub_id, receiver) = self.publisher.subscribe_uds_frames();
        let (read_half, write_half) = stream.into_split();

        let subscription = UdsSubscription {
            id: sub_id,
            publisher: Arc::downgrade(&self.publisher),
        };
        let writer = tokio::spawn(async move {
            let _subscription = subscription;
            run_outbound_peer_loop_with_writer(sub_id, receiver, write_half).await;
        });

        let watchlist_tx = self.watchlist_tx.clone();
        let max_bytes_in = self.max_hpmx_frame_bytes;
        let writer = writer.abort_handle();
        tokio::spawn(async move {
            run_inbound_peer_loop(identity, read_half, watchlist_tx, max_bytes_in, writer).await;
        });

        Ok(identity)
    }

    /// Runs the accept loop until `shutdown` transitions to `true`.
    pub async fn serve(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = self.accept_and_spawn_one() => {
                    match accepted {
                        Ok(peer) => {
                            tracing::debug!(
                                peer_uid = peer.uid,
                                peer_pid = ?peer.pid,
                                "accepted verified HPMX ExEx indexer peer"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                diag = %err.diag_code(),
                                error = %err,
                                "rejected or failed accepting UDS peer on exex-indexer socket"
                            );
                        }
                    }
                }
            }
        }
    }

    /// Convenience helper constructing an [`IndexerIpcEvent::WatchlistAck`] and publishing it on
    /// high-priority `lane_id = 0`.
    pub fn send_watchlist_ack(&self, ack: WatchlistAck) -> Vec<ExExIndexerWarning> {
        self.publisher
            .broadcast_event(&Arc::new(IndexerIpcEvent::from(ack)))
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

fn encode_shared_hpmx_frame(
    event: &IndexerIpcEvent,
    max_frame_bytes: u32,
) -> Result<Arc<PreencodedHpmxFrame>, ExExCoreError> {
    let payload = rkyv_to_aligned_bytes(event)?;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| ExExCoreError::IpcFraming("outbound payload exceeds u32::MAX".to_owned()))?;
    if payload_len == 0 || payload_len > max_frame_bytes {
        return Err(ExExCoreError::IpcFraming(format!(
            "invalid outbound HPMX payload_len {payload_len} (allowed 1..={max_frame_bytes})"
        )));
    }
    let header_bytes = HpmxHeader {
        wire_ver: HPMX_WIRE_VERSION,
        lane_id: event.lane_id(),
        flags: HPMX_FLAG_RESPONSE,
        payload_len,
        crc32c: crc32c(payload.as_slice()),
    }
    .encode();
    Ok(Arc::new(PreencodedHpmxFrame {
        header_bytes,
        payload,
    }))
}

/// Maximum pre-encoded `HPMX` frames coalesced into a single `writev(2)` batch per peer
/// (`64` frames = `128` `IoSlice`s, well below POSIX `IOV_MAX` / Linux `UIO_MAXIOV`).
const MAX_OUTBOUND_WRITEV_BATCH: usize = 64;
const MAX_OUTBOUND_IOVECS: usize = MAX_OUTBOUND_WRITEV_BATCH * 2;
/// Soft byte cap for a single bulk `writev(2)` batch (`64 KiB`) so large bulk payloads never
/// lock a peer onto `64 * 4 MiB` before re-checking `lane_id = 0` priority traffic.
const MAX_OUTBOUND_BULK_WRITEV_BYTES: usize = 64 * 1024;

async fn write_preencoded_hpmx_batch_vectored<W: AsyncWrite + Unpin + Send>(
    writer: &mut W,
    batch: &[Arc<PreencodedHpmxFrame>],
) -> Result<(), ExExCoreError> {
    let mut bufs: SmallVec<[IoSlice<'_>; MAX_OUTBOUND_IOVECS]> =
        SmallVec::with_capacity(batch.len().saturating_mul(2));
    for frame in batch {
        bufs.push(IoSlice::new(frame.header_bytes.as_slice()));
        bufs.push(IoSlice::new(frame.payload.as_slice()));
    }
    let mut idx = 0usize;
    while idx < bufs.len() {
        let slice = bufs.get(idx..).unwrap_or_default();
        let written = writer.write_vectored(slice).await?;
        if written == 0 {
            return Err(ExExCoreError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write complete HPMX frame batch",
            )));
        }
        let mut rem = written;
        while rem > 0 {
            let Some(slot) = bufs.get_mut(idx) else {
                break;
            };
            let len = slot.len();
            if rem >= len {
                rem = rem.saturating_sub(len);
                idx = idx.saturating_add(1);
            } else {
                slot.advance(rem);
                rem = 0;
            }
        }
    }
    writer.flush().await?;
    Ok(())
}

/// Finishes writing ONLY the remaining bytes of one `HPMX` frame that was partially emitted on the
/// wire at byte offset `written_in_frame`, restoring a clean frame boundary.
async fn write_preencoded_hpmx_frame_remainder<W: AsyncWrite + Unpin + Send>(
    writer: &mut W,
    frame: &PreencodedHpmxFrame,
    written_in_frame: usize,
) -> Result<(), ExExCoreError> {
    let mut header_rem: &[u8] = if written_in_frame < HPMX_HEADER_LEN {
        frame
            .header_bytes
            .as_slice()
            .get(written_in_frame..)
            .unwrap_or_default()
    } else {
        &[]
    };
    let mut payload_rem: &[u8] = if written_in_frame < HPMX_HEADER_LEN {
        frame.payload.as_slice()
    } else {
        frame
            .payload
            .as_slice()
            .get(written_in_frame.saturating_sub(HPMX_HEADER_LEN)..)
            .unwrap_or_default()
    };
    while !header_rem.is_empty() || !payload_rem.is_empty() {
        let written = if header_rem.is_empty() {
            writer.write(payload_rem).await?
        } else if payload_rem.is_empty() {
            writer.write(header_rem).await?
        } else {
            let bufs = [IoSlice::new(header_rem), IoSlice::new(payload_rem)];
            writer.write_vectored(&bufs).await?
        };
        if written == 0 {
            return Err(ExExCoreError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to finish partial HPMX bulk frame",
            )));
        }
        if written <= header_rem.len() {
            header_rem = header_rem.get(written..).unwrap_or_default();
        } else {
            let payload_adv = written.saturating_sub(header_rem.len());
            header_rem = &[];
            payload_rem = payload_rem.get(payload_adv..).unwrap_or_default();
        }
    }
    Ok(())
}

/// Writes a batch of `lane_id = 1` bulk frames in a single `writev(2)` fast path when socket send
/// buffer capacity accepts the whole batch immediately; if the kernel accepts only a partial write,
/// finishes ONLY the currently started frame to reach a clean frame boundary and returns the count
/// of completed frames (`1..=batch.len()`) so the caller immediately re-checks `lane_id = 0`
/// priority traffic and resync flags before resuming unsent bulk frames.
async fn write_preencoded_hpmx_bulk_batch_preemptible<W: AsyncWrite + Unpin + Send>(
    writer: &mut W,
    batch: &[Arc<PreencodedHpmxFrame>],
) -> Result<usize, ExExCoreError> {
    let mut bufs: SmallVec<[IoSlice<'_>; MAX_OUTBOUND_IOVECS]> =
        SmallVec::with_capacity(batch.len().saturating_mul(2));
    let mut total_bytes = 0usize;
    for frame in batch {
        total_bytes = total_bytes.saturating_add(frame.wire_len());
        bufs.push(IoSlice::new(frame.header_bytes.as_slice()));
        bufs.push(IoSlice::new(frame.payload.as_slice()));
    }

    let written = writer.write_vectored(bufs.as_slice()).await?;
    if written == 0 {
        return Err(ExExCoreError::Io(io::Error::new(
            io::ErrorKind::WriteZero,
            "failed to write HPMX bulk frame batch",
        )));
    }
    if written >= total_bytes {
        writer.flush().await?;
        return Ok(batch.len());
    }

    let mut rem = written;
    let mut completed = 0usize;
    for frame in batch {
        let flen = frame.wire_len();
        if rem >= flen {
            rem = rem.saturating_sub(flen);
            completed = completed.saturating_add(1);
        } else {
            break;
        }
    }
    if rem > 0
        && let Some(started) = batch.get(completed)
    {
        write_preencoded_hpmx_frame_remainder(writer, started, rem).await?;
        completed = completed.saturating_add(1);
    }
    writer.flush().await?;
    Ok(completed)
}

#[inline]
fn log_and_check_priority_resync(subscriber_id: u64, receiver: &UdsFrameReceiver) -> bool {
    if receiver.take_priority_resync_required() {
        tracing::error!(
            subscriber_id,
            missed_priority = receiver.missed_priority_count(),
            "closing wedged HPMX UDS peer stream to force full resync after lane_id = 0 overflow"
        );
        return true;
    }
    false
}

#[expect(
    clippy::too_many_lines,
    reason = "per-peer outbound writer loop enforcing strict lane_id = 0 priority preemption at bulk frame boundaries"
)]
async fn run_outbound_peer_loop_with_writer<W: AsyncWrite + Unpin + Send>(
    subscriber_id: u64,
    mut receiver: UdsFrameReceiver,
    mut writer: W,
) {
    let mut batch: Vec<Arc<PreencodedHpmxFrame>> = Vec::with_capacity(MAX_OUTBOUND_WRITEV_BATCH);
    let mut bulk_backlog: VecDeque<Arc<PreencodedHpmxFrame>> = VecDeque::new();

    'peer: loop {
        // Unsent frames are back in bulk_backlog. Release completed frames before waiting.
        batch.clear();

        // D1-08: If priority overflow saturated while this remote peer was wedged, close the UDS
        // stream immediately so the peer detects EOF and performs a full snapshot resync instead
        // of silently missing a risk signal or reorg.
        if log_and_check_priority_resync(subscriber_id, &receiver) {
            break 'peer;
        }

        // Strictly prefer `lane_id = 0` priority traffic ahead of any queued bulk backlog while
        // preserving exact FIFO ordering within `lane_id = 1`.
        let first_item = match receiver.try_recv() {
            Some(DualLaneItem::Priority(f)) => DualLaneItem::Priority(f),
            Some(DualLaneItem::Bulk(f)) => {
                if let Some(older) = bulk_backlog.pop_front() {
                    bulk_backlog.push_back(f);
                    DualLaneItem::Bulk(older)
                } else {
                    DualLaneItem::Bulk(f)
                }
            }
            None => {
                if let Some(older) = bulk_backlog.pop_front() {
                    DualLaneItem::Bulk(older)
                } else {
                    let Some(item) = receiver.recv().await else {
                        break 'peer;
                    };
                    if log_and_check_priority_resync(subscriber_id, &receiver) {
                        break 'peer;
                    }
                    item
                }
            }
        };

        let mut is_priority = match first_item {
            DualLaneItem::Priority(f) => {
                batch.push(f);
                true
            }
            DualLaneItem::Bulk(f) => {
                batch.push(f);
                false
            }
        };

        if !is_priority {
            let mut batch_bytes = batch.first().map_or(0, |f| f.wire_len());
            while batch.len() < MAX_OUTBOUND_WRITEV_BATCH {
                if let Some(front) = bulk_backlog.front() {
                    if batch_bytes.saturating_add(front.wire_len()) > MAX_OUTBOUND_BULK_WRITEV_BYTES
                    {
                        break;
                    }
                    if let Some(next_bulk) = bulk_backlog.pop_front() {
                        batch_bytes = batch_bytes.saturating_add(next_bulk.wire_len());
                        batch.push(next_bulk);
                    }
                    continue;
                }
                let Some(next) = receiver.try_recv() else {
                    break;
                };
                if log_and_check_priority_resync(subscriber_id, &receiver) {
                    break 'peer;
                }
                match next {
                    DualLaneItem::Priority(prio) => {
                        // Priority arrived while coalescing bulk: push unsent bulk frames back to
                        // the front of `bulk_backlog` in original FIFO order and preempt now.
                        while let Some(unsent) = batch.pop() {
                            bulk_backlog.push_front(unsent);
                        }
                        batch.push(prio);
                        is_priority = true;
                        break;
                    }
                    DualLaneItem::Bulk(next_bulk) => {
                        if batch_bytes.saturating_add(next_bulk.wire_len())
                            > MAX_OUTBOUND_BULK_WRITEV_BYTES
                        {
                            bulk_backlog.push_back(next_bulk);
                            break;
                        }
                        batch_bytes = batch_bytes.saturating_add(next_bulk.wire_len());
                        batch.push(next_bulk);
                    }
                }
            }
        }

        if is_priority {
            while batch.len() < MAX_OUTBOUND_WRITEV_BATCH && bulk_backlog.is_empty() {
                let Some(next) = receiver.try_recv() else {
                    break;
                };
                if log_and_check_priority_resync(subscriber_id, &receiver) {
                    break 'peer;
                }
                match next {
                    DualLaneItem::Priority(prio) => batch.push(prio),
                    DualLaneItem::Bulk(bulk) => {
                        bulk_backlog.push_back(bulk);
                        break;
                    }
                }
            }
            let write_res = if let [single] = batch.as_slice() {
                write_preencoded_hpmx_frame_vectored(
                    &mut writer,
                    &single.header_bytes,
                    single.payload.as_slice(),
                )
                .await
            } else {
                write_preencoded_hpmx_batch_vectored(&mut writer, &batch).await
            };
            if let Err(err) = write_res {
                tracing::debug!(
                    subscriber_id,
                    error = %err,
                    "closing HPMX outbound peer stream"
                );
                break 'peer;
            }
        } else if let [single] = batch.as_slice() {
            if let Err(err) = write_preencoded_hpmx_frame_vectored(
                &mut writer,
                &single.header_bytes,
                single.payload.as_slice(),
            )
            .await
            {
                tracing::debug!(
                    subscriber_id,
                    error = %err,
                    "closing HPMX outbound peer stream"
                );
                break 'peer;
            }
        } else {
            match write_preencoded_hpmx_bulk_batch_preemptible(&mut writer, &batch).await {
                Ok(completed) => {
                    while batch.len() > completed {
                        // Preserve exact FIFO order of unsent bulk frames while yielding control
                        // back to the top of `'peer` so priority/resync is checked immediately.
                        if let Some(unsent) = batch.pop() {
                            bulk_backlog.push_front(unsent);
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        subscriber_id,
                        error = %err,
                        "closing HPMX outbound peer stream"
                    );
                    break 'peer;
                }
            }
        }
    }
}

// Own the registration even if the writer is cancelled before its first poll. The writer
// must not keep its own sender alive. Once the last publisher drops, both lanes can drain.
struct UdsSubscription {
    id: u64,
    publisher: Weak<SnapshotPublisher>,
}

impl Drop for UdsSubscription {
    fn drop(&mut self) {
        if let Some(publisher) = self.publisher.upgrade() {
            publisher.unsubscribe_events(self.id);
        }
    }
}

async fn run_inbound_peer_loop(
    identity: PeerIdentity,
    mut reader: tokio::net::unix::OwnedReadHalf,
    watchlist_tx: mpsc::Sender<SentinelWatchlistSync>,
    max_frame_bytes: u32,
    writer: tokio::task::AbortHandle,
) {
    let mut scratch = AlignedVec::<16>::new();
    loop {
        match read_hpmx_frame_into(&mut reader, &mut scratch, max_frame_bytes).await {
            Ok(header) => {
                if header.lane_id != INDEXER_LANE_WATCHLIST_SYNC {
                    tracing::warn!(
                        peer_uid = identity.uid,
                        lane_id = header.lane_id,
                        "[E9007] unexpected inbound lane_id on exex-indexer socket; closing peer"
                    );
                    break;
                }
                match deserialize_rkyv_payload::<SentinelWatchlistSync>(&scratch) {
                    Ok(sync) => {
                        if watchlist_tx.send(sync).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            peer_uid = identity.uid,
                            error = %err,
                            "[E9007] malformed SentinelWatchlistSync payload; closing peer"
                        );
                        break;
                    }
                }
            }
            Err(ExExCoreError::PeerClosed) => {
                // An idle writer is waiting on the publisher, not the socket. Release
                // its subscription on a full hangup, but preserve notifications for
                // peers that only shut down their watchlist writes.
                // A zero-byte write checks for EPIPE without adding an HPMX frame.
                // If the result is inconclusive, keep the ordinary send path.
                if reader
                    .as_ref()
                    .try_write(&[])
                    .is_err_and(|err| err.kind() == io::ErrorKind::BrokenPipe)
                {
                    writer.abort();
                }
                break;
            }
            Err(err) => {
                tracing::warn!(
                    peer_uid = identity.uid,
                    error = %err,
                    "[E9007] HPMX inbound framing error; closing peer"
                );
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_domain::{BlockRef, DiagCode};
    use hpm_exex_core::{
        HPMX_FLAG_REQUEST, INDEXER_LANE_BULK, INDEXER_LANE_PRIORITY, ProtocolRiskKind,
        ProtocolRiskSignal, RiskSeverity, read_hpmx_frame, write_hpmx_rkyv,
    };
    use hpm_pool_state::{AddressBytes, PoolBitmaps, PoolGraphCsr, PoolSnapshotHeader};
    use tempfile::tempdir;
    use tokio::net::UnixStream;

    fn empty_pool_snapshot(block_number: u64) -> PoolSnapshot {
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: block_number,
            hash: alloy_primitives::B256::repeat_byte(
                u8::try_from(block_number % 250).unwrap_or(1),
            ),
            parent_hash: alloy_primitives::B256::repeat_byte(
                u8::try_from(block_number.saturating_sub(1) % 250).unwrap_or(0),
            ),
            state_root: alloy_primitives::B256::repeat_byte(0xAA),
            timestamp: 1_750_000_000u64.saturating_add(block_number),
        });
        let csr = PoolGraphCsr::build(0, &[], Vec::new()).expect("empty csr");
        PoolSnapshot::new(header, Vec::new(), csr, PoolBitmaps::default())
    }

    #[test]
    fn bulk_broadcast_prunes_dropped_readers_but_keeps_lagging_readers() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SnapshotPublisherConfig::new(dir.path());
        cfg.bulk_lane_capacity = 1;
        let publisher = SnapshotPublisher::new(cfg).expect("publisher");
        let (_, mut live) = publisher.subscribe_events();
        let (_, disconnected) = publisher.subscribe_events();
        let (_, mut lagging) = publisher.subscribe_events();
        let discovery = |block_number| {
            Arc::new(IndexerIpcEvent::EntityDiscovered(
                hpm_exex_core::DiscoveredEntityEvent {
                    chain_id: Chain::Base.chain_id().0,
                    block_number,
                    block_hash: B256Bytes([1; 32]),
                    entity_key: B256Bytes([2; 32]),
                    address: AddressBytes([3; 20]),
                    kind_tag: 1,
                    trust_tier: hpm_exex_core::DiscoveryTrustTier::ManifestPinned,
                },
            ))
        };

        let first = discovery(1);
        assert_eq!(
            publisher.broadcast_event(&first),
            Vec::<ExExIndexerWarning>::new()
        );
        assert_eq!(live.try_recv(), Some(DualLaneItem::Bulk(first)));
        drop(disconnected);

        // Broadcast directly before any subscriber query can clean up the dropped reader.
        let next = discovery(2);
        let retained = Arc::downgrade(&next);
        assert_eq!(
            publisher.broadcast_event(&next),
            [ExExIndexerWarning::SlowIpcSubscriberCoalesced { total_coalesced: 1 }]
        );
        assert_eq!(live.coalesced_bulk_count(), 0);
        assert_eq!(lagging.coalesced_bulk_count(), 1);
        assert_eq!(live.try_recv(), Some(DualLaneItem::Bulk(Arc::clone(&next))));
        assert_eq!(lagging.try_recv(), Some(DualLaneItem::Bulk(next)));
        assert!(
            retained.upgrade().is_none(),
            "dropped reader retained a bulk event"
        );

        drop(lagging);
        assert_eq!(publisher.subscriber_count(), 1);
        drop(live);
        assert!(!publisher.has_subscribers());
    }

    #[test]
    fn crash_atomic_publish_writes_verifiable_rkyv_and_prunes_old_generations() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
        cfg.retained_generations = 2;
        let publisher = SnapshotPublisher::new(cfg).expect("publisher");

        let mut watch_rx = publisher.subscribe_watch();
        let mut headers = Vec::new();
        for blk in 1u64..=4u64 {
            let outcome = publisher
                .publish(
                    Chain::Base,
                    Arc::new(empty_pool_snapshot(blk)),
                    Arc::new(BridgeStateSnapshot::empty(
                        Chain::Base,
                        blk,
                        B256Bytes([1; 32]),
                    )),
                    Arc::new(ProtocolStateSnapshot::empty(
                        Chain::Base,
                        blk,
                        B256Bytes([1; 32]),
                    )),
                    SnapshotDiskPolicy::ForceWrite,
                )
                .expect("publish");
            headers.push(outcome.snapshot.header.clone());
        }

        // Latest two generations remain on disk and pass zero-copy BLAKE3 + bytecheck read.
        let h0 = headers.first().expect("h0");
        let h1 = headers.get(1).expect("h1");
        let h2 = headers.get(2).expect("h2");
        let h3 = headers.get(3).expect("h3");
        assert!(!Path::new(&h0.rkyv_snapshot_path).exists());
        assert!(!Path::new(&h1.rkyv_snapshot_path).exists());
        assert!(Path::new(&h2.rkyv_snapshot_path).exists());
        assert!(Path::new(&h3.rkyv_snapshot_path).exists());

        let aligned = verify_and_read_pool_snapshot(h3).expect("zero-copy verified read");
        let archived = PoolSnapshot::access_archived(aligned.as_slice()).expect("archived");
        assert_eq!(archived.format_version, PoolSnapshot::FORMAT_VERSION);
        assert_eq!(archived.header.block_number, 4);

        // Both scc::HashMap and watch::Receiver reflect generation 4.
        let from_map = publisher.latest_for_chain(Chain::Base).expect("map latest");
        assert_eq!(from_map.header.generation, 4);
        let from_watch = watch_rx.borrow_and_update().clone().expect("watch latest");
        assert_eq!(from_watch.header.generation, 4);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "full live UnixStream HPMX dual-lane priority preemption and watchlist sync integration test"
    )]
    async fn live_uds_dual_lane_prioritizes_lane0_under_bulk_flood_and_round_trips_watchlist() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
        cfg.bulk_lane_capacity = 4; // small bulk lane to provoke W9252 coalescing under flood
        let publisher = Arc::new(SnapshotPublisher::new(cfg).expect("publisher"));

        let sock_path = dir.path().join("exex-indexer.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid allowlist");
        let (server, mut watchlist_rx) =
            IndexerUdsServer::bind(&sock_path, allowlist, Arc::clone(&publisher))
                .expect("bind uds");
        let server = Arc::new(server);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn({
            let srv = Arc::clone(&server);
            async move {
                srv.serve(shutdown_rx).await;
            }
        });

        let stream = UnixStream::connect(&sock_path).await.expect("connect uds");
        let (mut client_read, mut client_write) = stream.into_split();

        // Wait until server registers the connected subscriber.
        for _ in 0..50 {
            if publisher.subscriber_count() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(publisher.subscriber_count(), 1);

        // Flood lane_id = 1 with 12 bulk SnapshotPublished events (capacity = 4 -> W9252 coalescing).
        let mut coalesced_warnings = 0usize;
        for blk in 1u64..=12u64 {
            let outcome = publisher
                .publish(
                    Chain::Base,
                    Arc::new(empty_pool_snapshot(blk)),
                    Arc::new(BridgeStateSnapshot::empty(
                        Chain::Base,
                        blk,
                        B256Bytes([2; 32]),
                    )),
                    Arc::new(ProtocolStateSnapshot::empty(
                        Chain::Base,
                        blk,
                        B256Bytes([2; 32]),
                    )),
                    SnapshotDiskPolicy::OnCadence,
                )
                .expect("publish");
            for w in &outcome.warnings {
                if w.diag_code() == DiagCode::W9252 {
                    coalesced_warnings = coalesced_warnings.saturating_add(1);
                }
            }
        }
        assert!(coalesced_warnings > 0, "expected W9252 bulk coalescing");

        // Now send a high-priority lane_id = 0 ProtocolRiskSignal while bulk events are queued.
        let risk = ProtocolRiskSignal {
            chain_id: Chain::Base.chain_id().0,
            block_number: 12,
            block_hash: B256Bytes([0x12; 32]),
            tx_hash: B256Bytes([0x99; 32]),
            tx_index: 0,
            severity: RiskSeverity::Critical,
            kind: ProtocolRiskKind::ProxyImplementationChanged {
                contract: AddressBytes([0xAA; 20]),
                proxy_kind: 1,
                old_impl: AddressBytes([0xBB; 20]),
                new_impl: AddressBytes([0xCC; 20]),
                old_codehash: B256Bytes([0x11; 32]),
                new_codehash: B256Bytes([0x22; 32]),
            },
        };
        publisher.broadcast_event(&Arc::new(IndexerIpcEvent::ProtocolRiskSignal(risk.clone())));

        // Client sends SentinelWatchlistSync on lane_id = 2.
        let sync = SentinelWatchlistSync {
            chain_id: Chain::Base.chain_id().0,
            watchlist_revision: 42,
            watched_pools: vec![AddressBytes([0x55; 20])],
            watched_singleton_pool_ids: Vec::new(),
            watched_protocols_and_proxies: vec![AddressBytes([0xAA; 20])],
            watched_oracles: Vec::new(),
            watched_bridges: Vec::new(),
            watched_custody_accounts: Vec::new(),
        };
        write_hpmx_rkyv(
            &mut client_write,
            INDEXER_LANE_WATCHLIST_SYNC,
            HPMX_FLAG_REQUEST,
            &sync,
            DEFAULT_MAX_HPMX_FRAME_BYTES,
        )
        .await
        .expect("send watchlist sync");

        // Server receives SentinelWatchlistSync and emits WatchlistAck on lane_id = 0.
        let received_sync =
            tokio::time::timeout(std::time::Duration::from_secs(2), watchlist_rx.recv())
                .await
                .expect("timeout")
                .expect("watchlist sync received");
        assert_eq!(received_sync, sync);
        server.send_watchlist_ack(WatchlistAck {
            chain_id: sync.chain_id,
            revision: sync.watchlist_revision,
        });

        // Drain wire frames and assert BOTH lane_id = 0 frames arrive intact (zero drops!)
        // alongside bulk lane_id = 1 frames.
        let mut saw_risk = false;
        let mut saw_ack = false;
        let mut saw_bulk = false;
        for _ in 0..32 {
            let frame = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                read_hpmx_frame(&mut client_read, DEFAULT_MAX_HPMX_FRAME_BYTES),
            )
            .await
            .expect("frame timeout")
            .expect("read frame");
            let ev: IndexerIpcEvent = frame.deserialize_payload().expect("decode event");
            match (&frame.header.lane_id, ev) {
                (&INDEXER_LANE_PRIORITY, IndexerIpcEvent::ProtocolRiskSignal(sig)) => {
                    assert_eq!(sig, risk);
                    saw_risk = true;
                }
                (&INDEXER_LANE_PRIORITY, IndexerIpcEvent::WatchlistAck { chain_id, revision }) => {
                    assert_eq!(chain_id, Chain::Base.chain_id().0);
                    assert_eq!(revision, 42);
                    saw_ack = true;
                }
                (&INDEXER_LANE_BULK, IndexerIpcEvent::SnapshotPublished(_)) => {
                    saw_bulk = true;
                }
                _ => {}
            }
            if saw_risk && saw_ack && saw_bulk {
                break;
            }
        }
        assert!(saw_risk, "lane_id = 0 ProtocolRiskSignal must never drop");
        assert!(saw_ack, "lane_id = 0 WatchlistAck must never drop");
        assert!(saw_bulk, "lane_id = 1 SnapshotPublished expected");

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn idle_uds_disconnect_releases_only_the_fully_closed_subscription() {
        let dir = tempdir().expect("tempdir");
        let cfg = SnapshotPublisherConfig::new(dir.path().join("snapshots"));
        let publisher = Arc::new(SnapshotPublisher::new(cfg).expect("publisher"));
        let (server, _watchlist_rx) = IndexerUdsServer::bind(
            dir.path().join("indexer.sock"),
            PeerUidAllowlist::same_effective_uid().expect("allowlist"),
            Arc::clone(&publisher),
        )
        .expect("bind");
        let mut listening = UnixStream::connect(server.socket_path())
            .await
            .expect("connect");
        server.accept_and_spawn_one().await.expect("accept");
        let leaving = UnixStream::connect(server.socket_path())
            .await
            .expect("connect");
        server.accept_and_spawn_one().await.expect("accept");
        assert_eq!(publisher.subscriber_count(), 2);
        listening.shutdown().await.expect("finish watchlist writes");
        drop(leaving);

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            // Wait for both inbound loops and the disconnected writer before
            // publishing anything that could wake the writers.
            while server.watchlist_tx.strong_count() > 1 || publisher.subscriber_count() > 1 {
                tokio::task::yield_now().await;
            }
            assert_eq!(publisher.subscriber_count(), 1);
            let ack = Arc::new(IndexerIpcEvent::WatchlistAck {
                chain_id: Chain::Base.chain_id().0,
                revision: 1,
            });
            assert_eq!(publisher.broadcast_event(&ack), []);
            let frame = read_hpmx_frame(&mut listening, DEFAULT_MAX_HPMX_FRAME_BYTES)
                .await
                .expect("half-closed peer still receives notifications");
            assert_eq!(
                frame.deserialize_payload::<IndexerIpcEvent>().expect("ack"),
                *ack
            );
        })
        .await
        .expect("full hangup releases the idle subscription before the next broadcast");
    }

    #[tokio::test]
    async fn uds_writer_drains_queued_ack_without_keeping_publisher_alive() {
        let dir = tempdir().expect("tempdir");
        let config = SnapshotPublisherConfig::new(dir.path().join("snapshots"));
        let publisher = Arc::new(SnapshotPublisher::new(config).expect("publisher"));
        let owner = Arc::downgrade(&publisher);
        let (server, _watchlist_rx) = IndexerUdsServer::bind(
            dir.path().join("indexer.sock"),
            PeerUidAllowlist::same_effective_uid().expect("allowlist"),
            Arc::clone(&publisher),
        )
        .expect("bind");
        let mut client = UnixStream::connect(server.socket_path())
            .await
            .expect("connect");
        server.accept_and_spawn_one().await.expect("accept");
        drop(server);

        // A live publisher still owns its subscription even after the listener goes away.
        let ack = Arc::new(IndexerIpcEvent::WatchlistAck {
            chain_id: Chain::Base.chain_id().0,
            revision: 1,
        });
        assert_eq!(publisher.broadcast_event(&ack), []);
        drop(publisher);
        assert!(owner.upgrade().is_none());

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let frame = read_hpmx_frame(&mut client, DEFAULT_MAX_HPMX_FRAME_BYTES)
                .await
                .expect("queued frame");
            assert_eq!(
                frame.deserialize_payload::<IndexerIpcEvent>().expect("ack"),
                *ack
            );
            assert!(matches!(
                read_hpmx_frame(&mut client, DEFAULT_MAX_HPMX_FRAME_BYTES).await,
                Err(ExExCoreError::PeerClosed)
            ));
        })
        .await
        .expect("drain then EOF");
    }

    #[test]
    fn dropping_peer_runtime_unregisters_uds_receiver() {
        let dir = tempdir().expect("tempdir");
        let cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
        let publisher = Arc::new(SnapshotPublisher::new(cfg).expect("publisher"));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");

        let client = runtime.block_on(async {
            let socket = dir.path().join("peer.sock");
            let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
            let (server, _watchlist) =
                IndexerUdsServer::bind(&socket, allowlist, Arc::clone(&publisher)).expect("bind");
            let client = UnixStream::connect(&socket).await.expect("connect");
            server.accept_and_spawn_one().await.expect("accept");
            tokio::task::yield_now().await;
            assert_eq!(publisher.subscriber_count(), 1);
            client
        });

        // Cancel the writer while its peer and the publisher remain live.
        drop(runtime);
        assert_eq!(publisher.subscriber_count(), 0);
        assert!(!publisher.has_subscribers());
        drop(client);
    }

    #[test]
    fn d1_06_retention_preserves_active_and_durable_checkpoint_snapshots() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
        cfg.retained_generations = 1;
        let publisher = SnapshotPublisher::new(cfg).expect("publisher");

        // 1. Publish gen 1 and pin it as the durable GroupCommit checkpoint.
        let gen1 = publisher
            .publish(
                Chain::Base,
                Arc::new(empty_pool_snapshot(1)),
                Arc::new(BridgeStateSnapshot::empty(
                    Chain::Base,
                    1,
                    B256Bytes([1; 32]),
                )),
                Arc::new(ProtocolStateSnapshot::empty(
                    Chain::Base,
                    1,
                    B256Bytes([1; 32]),
                )),
                SnapshotDiskPolicy::ForceWrite,
            )
            .expect("gen 1");
        let gen1_path = PathBuf::from(&gen1.snapshot.header.rkyv_snapshot_path);
        publisher.pin_durable_checkpoint_path(&gen1_path);
        publisher.pin_active_checkpoint_path(&gen1_path);

        // 2. Stage gen 2 with retained_generations = 1: BEFORE activation, gen 1 MUST still exist!
        let staged2 = publisher
            .stage_publication(
                Chain::Base,
                Arc::new(empty_pool_snapshot(2)),
                Arc::new(BridgeStateSnapshot::empty(
                    Chain::Base,
                    2,
                    B256Bytes([2; 32]),
                )),
                Arc::new(ProtocolStateSnapshot::empty(
                    Chain::Base,
                    2,
                    B256Bytes([2; 32]),
                )),
                SnapshotDiskPolicy::ForceWrite,
            )
            .expect("stage gen 2");
        assert!(
            gen1_path.exists(),
            "staging with retention=1 must NEVER unlink active/durable checkpoint snapshot"
        );
        let gen2 = publisher.activate_staged(staged2);
        let gen2_path = PathBuf::from(&gen2.snapshot.header.rkyv_snapshot_path);
        publisher.pin_active_checkpoint_path(&gen2_path);

        // 3. Publish 6 more ForceWrite generations (simulating GroupCommit > 4 blocks without fsync).
        let mut last_path = gen2_path;
        for blk in 3u64..=8u64 {
            let out = publisher
                .publish(
                    Chain::Base,
                    Arc::new(empty_pool_snapshot(blk)),
                    Arc::new(BridgeStateSnapshot::empty(
                        Chain::Base,
                        blk,
                        B256Bytes([3; 32]),
                    )),
                    Arc::new(ProtocolStateSnapshot::empty(
                        Chain::Base,
                        blk,
                        B256Bytes([3; 32]),
                    )),
                    SnapshotDiskPolicy::ForceWrite,
                )
                .expect("publish");
            last_path = PathBuf::from(&out.snapshot.header.rkyv_snapshot_path);
            publisher.pin_active_checkpoint_path(&last_path);
            assert!(
                gen1_path.exists(),
                "durable GroupCommit checkpoint snapshot at block 1 must survive across block {blk}"
            );
        }

        // 4. Once durable checkpoint advances to block 8, gen 1 is unpinned and pruned!
        publisher.pin_durable_checkpoint_path(&last_path);
        assert!(
            !gen1_path.exists(),
            "superseded durable checkpoint snapshot should be pruned once unpinned"
        );
        assert!(last_path.exists());
    }

    #[test]
    fn d1_07_off_cadence_publication_digest_matches_advertised_snapshot_file() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
        cfg.rkyv_checkpoint_cadence_blocks = 5;
        let publisher = SnapshotPublisher::new(cfg).expect("publisher");

        // Block 100 writes to disk (cadence boundary); blocks 101..104 are off-cadence.
        let mut prev_rolling = None;
        for blk in 100u64..=105u64 {
            let staged = publisher
                .stage_publication_with_delta_digest(
                    Chain::Base,
                    Arc::new(empty_pool_snapshot(blk)),
                    Arc::new(BridgeStateSnapshot::empty(
                        Chain::Base,
                        blk,
                        B256Bytes([4; 32]),
                    )),
                    Arc::new(ProtocolStateSnapshot::empty(
                        Chain::Base,
                        blk,
                        B256Bytes([4; 32]),
                    )),
                    SnapshotDiskPolicy::OnCadence,
                    PoolValidationState::Unvalidated,
                    Some(&blk.to_le_bytes()),
                )
                .expect("stage");
            let out = publisher.activate_staged(staged);
            // EVERY advertised header MUST pass verify_and_read_pool_snapshot!
            let bytes = verify_and_read_pool_snapshot(&out.snapshot.header)
                .expect("advertised snapshot path and BLAKE3 digest must always match");
            assert!(!bytes.is_empty());

            // Meanwhile the separate rolling state digest advances on off-cadence blocks.
            let rolling = publisher.latest_rolling_state_digest().expect("rolling");
            if let Some(prev) = prev_rolling {
                assert_ne!(
                    rolling, prev,
                    "rolling state digest must still advance on block {blk}"
                );
            }
            prev_rolling = Some(rolling);
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises both in-process and live UDS priority lane saturation and resync behavior"
    )]
    async fn d1_08_priority_lane_saturation_buffers_bursts_and_signals_resync_in_process_and_uds() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
        cfg.priority_lane_capacity = 2;
        cfg.bulk_lane_capacity = 4;
        let publisher = Arc::new(SnapshotPublisher::new(cfg).expect("publisher"));

        // --- Part A: In-process subscriber ---
        let (_sub_id, mut rx) = publisher.subscribe_events();
        let make_ack = |rev: u64| {
            Arc::new(IndexerIpcEvent::WatchlistAck {
                chain_id: Chain::Base.chain_id().0,
                revision: rev,
            })
        };

        // 4 priority events with cap=2: 2 primary + 2 overflow ring => ZERO drops, ZERO resync!
        for rev in 1u64..=4u64 {
            let warns = publisher.broadcast_event(&make_ack(rev));
            assert_eq!(warns.len(), 0);
        }
        assert!(!rx.priority_resync_required());
        for expected in 1u64..=4u64 {
            let item = rx.try_recv().expect("buffered FIFO priority event");
            assert!(
                matches!(
                    item,
                    DualLaneItem::Priority(ref ev)
                        if matches!(
                            ev.as_ref(),
                            IndexerIpcEvent::WatchlistAck { revision, .. } if *revision == expected
                        )
                ),
                "expected priority WatchlistAck revision {expected}, got {item:?}"
            );
        }

        // Sustained saturation: 6 priority events with cap=2 => primary(2) + overflow(2) + 2 overflows!
        let mut saw_warning = false;
        for rev in 10u64..=15u64 {
            if !publisher.broadcast_event(&make_ack(rev)).is_empty() {
                saw_warning = true;
            }
        }
        assert!(
            saw_warning,
            "sustained priority overflow must surface warning"
        );
        assert!(
            rx.priority_resync_required(),
            "in-process subscriber must be explicitly flagged for resync on sustained overflow"
        );
        assert!(rx.missed_priority_count() >= 2);
        // Drain and verify the newest priority event (revision 15) was retained!
        let mut revs = Vec::new();
        while let Some(DualLaneItem::Priority(ev)) = rx.try_recv() {
            if let IndexerIpcEvent::WatchlistAck { revision, .. } = ev.as_ref() {
                revs.push(*revision);
            }
        }
        assert_eq!(revs.last().copied(), Some(15));

        // --- Part B: UDS subscriber overflow forces resync disconnect instead of silent drop ---
        let sock_path = dir.path().join("d1-08.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let (server, _wl_rx) =
            IndexerUdsServer::bind(&sock_path, allowlist, Arc::clone(&publisher)).expect("bind");
        let server = Arc::new(server);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn({
            let srv = Arc::clone(&server);
            async move {
                srv.serve(shutdown_rx).await;
            }
        });

        let stream = UnixStream::connect(&sock_path).await.expect("connect");
        let (mut client_read, _client_write) = stream.into_split();
        for _ in 0..50 {
            if publisher.uds_subscribers.lock().len() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(publisher.uds_subscribers.lock().len(), 1);

        // Send a tight synchronous burst of 32 priority events before yielding so the UDS
        // subscriber's priority cap=2 + overflow=2 saturates immediately!
        let mut uds_overflowed = false;
        for rev in 100u64..132u64 {
            if !publisher.broadcast_event(&make_ack(rev)).is_empty() {
                uds_overflowed = true;
            }
        }
        assert!(uds_overflowed, "expected UDS priority overflow");

        // The outbound peer loop must terminate the wedged stream with EOF (PeerClosed) so the
        // remote peer detects it and performs a full resync instead of silently missing alerts!
        let mut saw_eof = false;
        for _ in 0..64 {
            match tokio::time::timeout(
                std::time::Duration::from_secs(2),
                read_hpmx_frame(&mut client_read, DEFAULT_MAX_HPMX_FRAME_BYTES),
            )
            .await
            .expect("read timeout")
            {
                Ok(_) => {}
                Err(ExExCoreError::PeerClosed) => {
                    saw_eof = true;
                    break;
                }
                Err(other) => {
                    assert!(
                        matches!(other, ExExCoreError::PeerClosed),
                        "unexpected UDS read error: {other:?}"
                    );
                }
            }
        }
        assert!(
            saw_eof,
            "wedged UDS peer must be cleanly disconnected for resync upon priority overflow"
        );

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }

    fn reference_prune_unpinned(
        q: &mut VecDeque<RetainedGenerationFiles>,
        protected_paths: &[PathBuf],
        retained_limit: usize,
    ) -> Vec<RetainedGenerationFiles> {
        let mut stale = Vec::new();
        while q.len() > retained_limit {
            let removable_idx = q
                .iter()
                .position(|entry| !protected_paths.iter().any(|p| p == &entry.pools));
            if let Some(idx) = removable_idx {
                if let Some(old) = q.remove(idx) {
                    stale.push(old);
                }
            } else {
                break;
            }
        }
        stale
    }

    fn make_retained_entry(gen_id: usize) -> RetainedGenerationFiles {
        RetainedGenerationFiles {
            pools: PathBuf::from(format!("/snaps/pools-gen-{gen_id}.rkyv")),
            bridges: gen_id
                .is_multiple_of(2)
                .then(|| PathBuf::from(format!("/snaps/bridges-gen-{gen_id}.rkyv"))),
            protocols: gen_id
                .is_multiple_of(3)
                .then(|| PathBuf::from(format!("/snaps/protocols-gen-{gen_id}.rkyv"))),
        }
    }

    fn entry_tuple(e: &RetainedGenerationFiles) -> (PathBuf, Option<PathBuf>, Option<PathBuf>) {
        (e.pools.clone(), e.bridges.clone(), e.protocols.clone())
    }

    #[test]
    fn partition_unpinned_generations_matches_reference_across_edge_and_stress_cases() {
        let cases: Vec<(&str, Vec<usize>, Vec<usize>, usize)> = vec![
            ("empty", vec![], vec![], 1),
            ("at-limit", vec![0, 1, 2, 3], vec![1], 4),
            ("under-limit", vec![0, 1], vec![0], 4),
            (
                "all-pinned",
                vec![0, 1, 2, 3, 4, 5],
                vec![0, 1, 2, 3, 4, 5],
                2,
            ),
            ("none-pinned", vec![0, 1, 2, 3, 4, 5, 6], vec![], 3),
            (
                "front-pinned-early-stop",
                vec![0, 1, 2, 3, 4, 5, 6, 7],
                vec![0, 2],
                5,
            ),
            (
                "back-pinned-and-duplicates",
                vec![0, 1, 1, 2, 3, 2, 4, 5],
                vec![2, 5],
                3,
            ),
            (
                "mostly-pinned-exhaust",
                (0..16).collect(),
                (0..14).collect(),
                2,
            ),
            ("normal-24-p4", (0..24).collect(), vec![0, 5, 11, 23], 4),
            (
                "stress-2000-p32",
                (0..2_000).collect(),
                (0usize..32).map(|k| k.saturating_mul(61)).collect(),
                4,
            ),
        ];

        for (label, ids, pinned_ids, retained_limit) in cases {
            let mut q_ref: VecDeque<RetainedGenerationFiles> =
                ids.iter().map(|&id| make_retained_entry(id)).collect();
            let mut q_fast: VecDeque<RetainedGenerationFiles> =
                ids.iter().map(|&id| make_retained_entry(id)).collect();
            let prot_vec: Vec<PathBuf> = pinned_ids
                .iter()
                .map(|&id| PathBuf::from(format!("/snaps/pools-gen-{id}.rkyv")))
                .collect();
            let prot_set: HashSet<PathBuf> = prot_vec.iter().cloned().collect();

            let stale_ref = reference_prune_unpinned(&mut q_ref, &prot_vec, retained_limit);
            let stale_fast = partition_unpinned_generations(&mut q_fast, &prot_set, retained_limit);

            let stale_ref_keys: Vec<_> = stale_ref.iter().map(entry_tuple).collect();
            let stale_fast_keys: Vec<_> = stale_fast.iter().map(entry_tuple).collect();
            assert_eq!(
                stale_fast_keys, stale_ref_keys,
                "stale eviction mismatch for case `{label}`"
            );

            let kept_ref_keys: Vec<_> = q_ref.iter().map(entry_tuple).collect();
            let kept_fast_keys: Vec<_> = q_fast.iter().map(entry_tuple).collect();
            assert_eq!(
                kept_fast_keys, kept_ref_keys,
                "retained queue ordering mismatch for case `{label}`"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies 4 generations across hard-link dedup, pruning, and mutation"
    )]
    fn batched_dir_sync_and_hardlink_dedup_preserve_bytes_across_pruning_and_mutations() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
        cfg.retained_generations = 2;
        cfg.rkyv_checkpoint_cadence_blocks = 1;
        cfg.write_bridge_and_protocol_files = true;
        let publisher = SnapshotPublisher::new(cfg).expect("publisher");

        let shared_b = Arc::new(BridgeStateSnapshot::empty(
            Chain::Base,
            100,
            B256Bytes([0x11; 32]),
        ));
        let shared_p = Arc::new(ProtocolStateSnapshot::empty(
            Chain::Base,
            100,
            B256Bytes([0x11; 32]),
        ));
        let expected_b = shared_b.to_rkyv_bytes().expect("bridges rkyv");
        let expected_p = shared_p.to_rkyv_bytes().expect("protocols rkyv");

        let mut bridge_paths = Vec::new();
        let mut proto_paths = Vec::new();
        for blk in 100u64..=102 {
            let out = publisher
                .publish(
                    Chain::Base,
                    Arc::new(empty_pool_snapshot(blk)),
                    Arc::clone(&shared_b),
                    Arc::clone(&shared_p),
                    SnapshotDiskPolicy::ForceWrite,
                )
                .expect("publish");
            bridge_paths.push(PathBuf::from(
                out.snapshot
                    .header
                    .bridge_snapshot_path
                    .as_deref()
                    .expect("b"),
            ));
            proto_paths.push(PathBuf::from(
                out.snapshot
                    .header
                    .protocol_snapshot_path
                    .as_deref()
                    .expect("p"),
            ));
        }

        let [g1_b, g2_b, g3_b]: [PathBuf; 3] = bridge_paths.try_into().expect("3 bridge paths");
        let [_, _, g3_p]: [PathBuf; 3] = proto_paths.try_into().expect("3 proto paths");

        // Gen 1 was pruned beyond retained_generations = 2, while hard-linked Gen 2 & Gen 3
        // remain intact on disk with identical bytes and shared inode.
        assert!(!g1_b.exists(), "gen 1 bridge file must be pruned");
        assert_eq!(
            fs::read(&g2_b).expect("read g2 b").as_slice(),
            expected_b.as_slice()
        );
        assert_eq!(
            fs::read(&g3_b).expect("read g3 b").as_slice(),
            expected_b.as_slice()
        );
        assert_eq!(
            fs::read(&g3_p).expect("read g3 p").as_slice(),
            expected_p.as_slice()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                fs::metadata(&g2_b).expect("meta g2").ino(),
                fs::metadata(&g3_b).expect("meta g3").ino(),
                "unchanged bridge Arc must hard-link the same immutable inode"
            );
        }

        // Gen 4 with updated BridgeStateSnapshot & ProtocolStateSnapshot writes fresh files.
        let upd_b = Arc::new(BridgeStateSnapshot::empty(
            Chain::Base,
            103,
            B256Bytes([0x14; 32]),
        ));
        let upd_p = Arc::new(ProtocolStateSnapshot::empty(
            Chain::Base,
            103,
            B256Bytes([0x14; 32]),
        ));
        let g4 = publisher
            .publish(
                Chain::Base,
                Arc::new(empty_pool_snapshot(103)),
                Arc::clone(&upd_b),
                Arc::clone(&upd_p),
                SnapshotDiskPolicy::ForceWrite,
            )
            .expect("gen 4");
        let g4_b = PathBuf::from(
            g4.snapshot
                .header
                .bridge_snapshot_path
                .as_deref()
                .expect("g4 b"),
        );
        let g4_p = PathBuf::from(
            g4.snapshot
                .header
                .protocol_snapshot_path
                .as_deref()
                .expect("g4 p"),
        );
        assert_eq!(
            fs::read(&g4_b).expect("read g4 b").as_slice(),
            upd_b.to_rkyv_bytes().expect("upd b").as_slice()
        );
        assert_eq!(
            fs::read(&g4_p).expect("read g4 p").as_slice(),
            upd_p.to_rkyv_bytes().expect("upd p").as_slice()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_ne!(
                fs::metadata(&g3_b).expect("meta g3").ino(),
                fs::metadata(&g4_b).expect("meta g4").ino(),
                "mutated bridge Arc must produce a fresh inode"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies Arc strong/weak counts, engine buffer reuse across off-cadence blocks, and fresh-inode writes on in-place reuse"
    )]
    fn last_disk_cache_preserves_arc_strong_count_and_engine_buffer_reuse() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
        cfg.retained_generations = 4;
        cfg.rkyv_checkpoint_cadence_blocks = 4;
        cfg.write_bridge_and_protocol_files = true;
        let publisher = SnapshotPublisher::new(cfg).expect("publisher");

        // Block 100 (on-cadence checkpoint): LastDiskSnapshot must NOT add a strong reference.
        let mut b1 = Arc::new(BridgeStateSnapshot::empty(
            Chain::Base,
            100,
            B256Bytes([0x10; 32]),
        ));
        let mut p1 = Arc::new(ProtocolStateSnapshot::empty(
            Chain::Base,
            100,
            B256Bytes([0x10; 32]),
        ));
        let out1 = publisher
            .publish(
                Chain::Base,
                Arc::new(empty_pool_snapshot(100)),
                Arc::clone(&b1),
                Arc::clone(&p1),
                SnapshotDiskPolicy::OnCadence,
            )
            .expect("publish block 100");
        let g1_b = PathBuf::from(
            out1.snapshot
                .header
                .bridge_snapshot_path
                .as_deref()
                .expect("g1 b"),
        );
        let g1_p = PathBuf::from(
            out1.snapshot
                .header
                .protocol_snapshot_path
                .as_deref()
                .expect("g1 p"),
        );
        drop(out1);
        assert_eq!(
            Arc::strong_count(&b1),
            2,
            "only caller and active PublishedSnapshot may hold strong refs to BridgeStateSnapshot"
        );
        assert_eq!(
            Arc::strong_count(&p1),
            2,
            "only caller and active PublishedSnapshot may hold strong refs to ProtocolStateSnapshot"
        );

        // Block 101 (off-cadence, distinct Arcs as in ExExIndexerEngine): once activated, b1 & p1
        // must drop to strong_count == 1 AND weak_count == 0 so Arc::get_mut buffer reuse works.
        let b2 = Arc::new(BridgeStateSnapshot::empty(
            Chain::Base,
            101,
            B256Bytes([0x11; 32]),
        ));
        let p2 = Arc::new(ProtocolStateSnapshot::empty(
            Chain::Base,
            101,
            B256Bytes([0x11; 32]),
        ));
        let out2 = publisher
            .publish(
                Chain::Base,
                Arc::new(empty_pool_snapshot(101)),
                Arc::clone(&b2),
                Arc::clone(&p2),
                SnapshotDiskPolicy::OnCadence,
            )
            .expect("publish block 101");
        drop(out2);
        assert_eq!(
            Arc::strong_count(&b1),
            1,
            "superseded checkpoint bridge Arc must return to strong_count == 1 on off-cadence publish"
        );
        assert_eq!(
            Arc::weak_count(&b1),
            0,
            "superseded checkpoint bridge Arc must release Weak so Arc::get_mut succeeds"
        );
        assert_eq!(
            Arc::strong_count(&p1),
            1,
            "superseded checkpoint protocol Arc must return to strong_count == 1 on off-cadence publish"
        );
        assert_eq!(
            Arc::weak_count(&p1),
            0,
            "superseded checkpoint protocol Arc must release Weak so Arc::get_mut succeeds"
        );

        // Reuse b1 & p1 in place via Arc::get_mut (mirroring ExExIndexerEngine::spare_bridges /
        // spare_protocols) and advance to the next on-cadence checkpoint at block 104.
        let b1_mut =
            Arc::get_mut(&mut b1).expect("bridge buffer must be reusable via Arc::get_mut");
        b1_mut.block_number = 104;
        b1_mut.block_hash = B256Bytes([0x14; 32]);
        let p1_mut =
            Arc::get_mut(&mut p1).expect("protocol buffer must be reusable via Arc::get_mut");
        p1_mut.block_number = 104;
        p1_mut.block_hash = B256Bytes([0x14; 32]);

        let out4 = publisher
            .publish(
                Chain::Base,
                Arc::new(empty_pool_snapshot(104)),
                Arc::clone(&b1),
                Arc::clone(&p1),
                SnapshotDiskPolicy::OnCadence,
            )
            .expect("publish block 104");
        let g4_b = PathBuf::from(
            out4.snapshot
                .header
                .bridge_snapshot_path
                .as_deref()
                .expect("g4 b"),
        );
        let g4_p = PathBuf::from(
            out4.snapshot
                .header
                .protocol_snapshot_path
                .as_deref()
                .expect("g4 p"),
        );
        drop(out4);

        // On-disk bytes for block 104 MUST reflect the updated block_number/block_hash and must
        // NOT hard-link stale block-100 bytes despite reusing the same Arc allocation.
        assert_eq!(
            fs::read(&g4_b).expect("read g4 b").as_slice(),
            b1.to_rkyv_bytes().expect("b1 104 rkyv").as_slice()
        );
        assert_eq!(
            fs::read(&g4_p).expect("read g4 p").as_slice(),
            p1.to_rkyv_bytes().expect("p1 104 rkyv").as_slice()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_ne!(
                fs::metadata(&g1_b).expect("meta g1 b").ino(),
                fs::metadata(&g4_b).expect("meta g4 b").ino(),
                "reused-in-place bridge buffer with updated block metadata must write a fresh inode"
            );
            assert_ne!(
                fs::metadata(&g1_p).expect("meta g1 p").ino(),
                fs::metadata(&g4_p).expect("meta g4 p").ino(),
                "reused-in-place protocol buffer with updated block metadata must write a fresh inode"
            );
        }
    }

    #[test]
    fn weak_cache_hardlinks_unchanged_arc_across_off_cadence_without_bumping_strong_count() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
        cfg.retained_generations = 4;
        cfg.rkyv_checkpoint_cadence_blocks = 4;
        cfg.write_bridge_and_protocol_files = true;
        let publisher = SnapshotPublisher::new(cfg).expect("publisher");

        let shared_b = Arc::new(BridgeStateSnapshot::empty(
            Chain::Base,
            200,
            B256Bytes([0x20; 32]),
        ));
        let shared_p = Arc::new(ProtocolStateSnapshot::empty(
            Chain::Base,
            200,
            B256Bytes([0x20; 32]),
        ));

        let out1 = publisher
            .publish(
                Chain::Base,
                Arc::new(empty_pool_snapshot(200)),
                Arc::clone(&shared_b),
                Arc::clone(&shared_p),
                SnapshotDiskPolicy::OnCadence,
            )
            .expect("publish 200");
        let g1_b = PathBuf::from(
            out1.snapshot
                .header
                .bridge_snapshot_path
                .as_deref()
                .expect("g1 b"),
        );
        let g1_p = PathBuf::from(
            out1.snapshot
                .header
                .protocol_snapshot_path
                .as_deref()
                .expect("g1 p"),
        );
        drop(out1);
        assert_eq!(Arc::strong_count(&shared_b), 2);
        assert_eq!(Arc::strong_count(&shared_p), 2);

        // Off-cadence publication carrying the exact same immutable Arcs keeps hard-link dedup
        // eligible without bumping strong_count.
        let out2 = publisher
            .publish(
                Chain::Base,
                Arc::new(empty_pool_snapshot(201)),
                Arc::clone(&shared_b),
                Arc::clone(&shared_p),
                SnapshotDiskPolicy::OnCadence,
            )
            .expect("publish 201");
        drop(out2);
        assert_eq!(Arc::strong_count(&shared_b), 2);
        assert_eq!(Arc::strong_count(&shared_p), 2);

        // Next on-cadence checkpoint hard-links the immutable bridge & protocol inodes.
        let out3 = publisher
            .publish(
                Chain::Base,
                Arc::new(empty_pool_snapshot(204)),
                Arc::clone(&shared_b),
                Arc::clone(&shared_p),
                SnapshotDiskPolicy::OnCadence,
            )
            .expect("publish 204");
        let g3_b = PathBuf::from(
            out3.snapshot
                .header
                .bridge_snapshot_path
                .as_deref()
                .expect("g3 b"),
        );
        let g3_p = PathBuf::from(
            out3.snapshot
                .header
                .protocol_snapshot_path
                .as_deref()
                .expect("g3 p"),
        );
        drop(out3);
        assert_eq!(Arc::strong_count(&shared_b), 2);
        assert_eq!(Arc::strong_count(&shared_p), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                fs::metadata(&g1_b).expect("meta g1 b").ino(),
                fs::metadata(&g3_b).expect("meta g3 b").ino(),
                "unchanged bridge Arc across off-cadence must hard-link"
            );
            assert_eq!(
                fs::metadata(&g1_p).expect("meta g1 p").ino(),
                fs::metadata(&g3_p).expect("meta g3 p").ino(),
                "unchanged protocol Arc across off-cadence must hard-link"
            );
        }
    }

    struct PartialVectoredWriter {
        max_per_call: usize,
        out: Vec<u8>,
        flushed: usize,
        vectored_calls: usize,
    }

    impl AsyncWrite for PartialVectoredWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let take = buf.len().min(self.max_per_call);
            if let Some(chunk) = buf.get(..take) {
                self.out.extend_from_slice(chunk);
            }
            std::task::Poll::Ready(Ok(take))
        }

        fn poll_write_vectored(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> std::task::Poll<io::Result<usize>> {
            self.vectored_calls = self.vectored_calls.saturating_add(1);
            let mut rem = self.max_per_call;
            let mut written = 0usize;
            for b in bufs {
                if rem == 0 {
                    break;
                }
                let take = b.len().min(rem);
                if let Some(chunk) = b.get(..take) {
                    self.out.extend_from_slice(chunk);
                }
                written = written.saturating_add(take);
                rem = rem.saturating_sub(take);
            }
            std::task::Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.flushed = self.flushed.saturating_add(1);
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn batched_vectored_write_matches_single_frame_under_partial_writes_and_write_zero() {
        let mut frames = Vec::with_capacity(5);
        let mut expected_bytes = Vec::new();
        for seq in 0u64..5u64 {
            let ev = IndexerIpcEvent::WatchlistAck {
                chain_id: Chain::Base.chain_id().0,
                revision: seq.saturating_add(1),
            };
            let f = encode_shared_hpmx_frame(&ev, DEFAULT_MAX_HPMX_FRAME_BYTES).expect("encode");
            expected_bytes.extend_from_slice(&f.header_bytes);
            expected_bytes.extend_from_slice(f.payload.as_slice());
            frames.push(f);
        }

        // Tiny 7-byte chunks force partial splits across both headers and payloads.
        let mut partial = PartialVectoredWriter {
            max_per_call: 7,
            out: Vec::new(),
            flushed: 0,
            vectored_calls: 0,
        };
        write_preencoded_hpmx_batch_vectored(&mut partial, &frames)
            .await
            .expect("partial writev");
        assert_eq!(partial.out, expected_bytes);
        assert_eq!(partial.flushed, 1);
        assert!(partial.vectored_calls > frames.len());

        // Large write window writes all 5 frames in ONE writev syscall + ONE flush.
        let mut single_call = PartialVectoredWriter {
            max_per_call: 64 * 1024,
            out: Vec::new(),
            flushed: 0,
            vectored_calls: 0,
        };
        write_preencoded_hpmx_batch_vectored(&mut single_call, &frames)
            .await
            .expect("single writev");
        assert_eq!(single_call.out, expected_bytes);
        assert_eq!(single_call.vectored_calls, 1);
        assert_eq!(single_call.flushed, 1);

        // Zero-byte write fails closed with WriteZero.
        let mut zero_writer = PartialVectoredWriter {
            max_per_call: 0,
            out: Vec::new(),
            flushed: 0,
            vectored_calls: 0,
        };
        let err = write_preencoded_hpmx_batch_vectored(&mut zero_writer, &frames)
            .await
            .expect_err("zero write must fail");
        assert!(matches!(err, ExExCoreError::Io(e) if e.kind() == io::ErrorKind::WriteZero));
    }

    #[tokio::test]
    async fn live_uds_multi_batch_burst_preserves_exact_order_and_crc32c() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = SnapshotPublisherConfig::new(dir.path().join("snaps"));
        cfg.priority_lane_capacity = 512;
        let publisher = Arc::new(SnapshotPublisher::new(cfg).expect("publisher"));
        let sock_path = dir.path().join("exex-burst.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid allowlist");
        let (server, _watchlist_rx) =
            IndexerUdsServer::bind(&sock_path, allowlist, Arc::clone(&publisher))
                .expect("bind uds");
        let server = Arc::new(server);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn({
            let srv = Arc::clone(&server);
            async move { srv.serve(shutdown_rx).await }
        });

        let stream = UnixStream::connect(&sock_path).await.expect("connect");
        let (mut reader, _writer) = stream.into_split();
        for _ in 0..100 {
            if publisher.subscriber_count() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        assert_eq!(publisher.subscriber_count(), 1);

        let total = 150u64; // spans > 2 MAX_OUTBOUND_WRITEV_BATCH (64) batches
        for seq in 1u64..=total {
            let ev = Arc::new(IndexerIpcEvent::WatchlistAck {
                chain_id: Chain::Base.chain_id().0,
                revision: seq,
            });
            let warnings = publisher.broadcast_event(&ev);
            assert_eq!(warnings.len(), 0);
        }

        let mut scratch = AlignedVec::<16>::new();
        for seq in 1u64..=total {
            let hdr = read_hpmx_frame_into(&mut reader, &mut scratch, DEFAULT_MAX_HPMX_FRAME_BYTES)
                .await
                .expect("read burst frame");
            assert_eq!(hdr.lane_id, INDEXER_LANE_PRIORITY);
            let decoded: IndexerIpcEvent =
                deserialize_rkyv_payload(&scratch).expect("decode burst frame");
            assert_eq!(
                decoded,
                IndexerIpcEvent::WatchlistAck {
                    chain_id: Chain::Base.chain_id().0,
                    revision: seq,
                }
            );
        }

        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
    }

    enum OnFirstWriteAction {
        InjectPriority {
            tx: UdsFrameSender,
            frame: Arc<PreencodedHpmxFrame>,
        },
        SaturateResync {
            tx: UdsFrameSender,
        },
    }

    struct PreemptionInjectWriter {
        first_call_cap: usize,
        out: Arc<Mutex<Vec<u8>>>,
        vectored_calls: usize,
        on_first_write: Option<OnFirstWriteAction>,
    }

    impl AsyncWrite for PreemptionInjectWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.out.lock().extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_write_vectored(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> std::task::Poll<io::Result<usize>> {
            self.vectored_calls = self.vectored_calls.saturating_add(1);
            let cap = if self.vectored_calls == 1 {
                self.first_call_cap
            } else {
                usize::MAX
            };
            let mut rem = cap;
            let mut written = 0usize;
            {
                let mut dst = self.out.lock();
                for b in bufs {
                    if rem == 0 {
                        break;
                    }
                    let take = b.len().min(rem);
                    if let Some(chunk) = b.get(..take) {
                        dst.extend_from_slice(chunk);
                    }
                    written = written.saturating_add(take);
                    rem = rem.saturating_sub(take);
                }
            }
            if self.vectored_calls == 1
                && let Some(action) = self.on_first_write.take()
            {
                match action {
                    OnFirstWriteAction::InjectPriority { tx, frame } => {
                        let _ = tx.send_priority_or_buffer(frame);
                        drop(tx);
                    }
                    OnFirstWriteAction::SaturateResync { tx } => {
                        for idx in 1u32..=6u32 {
                            let _ = tx.send_priority_or_buffer(make_priority_risk_frame(idx));
                        }
                        drop(tx);
                    }
                }
            }
            std::task::Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn make_bulk_entity_frame(block_number: u64) -> Arc<PreencodedHpmxFrame> {
        let ev = IndexerIpcEvent::EntityDiscovered(hpm_exex_core::DiscoveredEntityEvent {
            chain_id: Chain::Base.chain_id().0,
            block_number,
            block_hash: B256Bytes([u8::try_from(block_number & 0xFF).unwrap_or(0); 32]),
            entity_key: B256Bytes([0x22; 32]),
            address: AddressBytes([0x33; 20]),
            kind_tag: 1,
            trust_tier: hpm_exex_core::DiscoveryTrustTier::ManifestPinned,
        });
        encode_shared_hpmx_frame(&ev, DEFAULT_MAX_HPMX_FRAME_BYTES).expect("encode bulk")
    }

    fn make_priority_risk_frame(tx_index: u32) -> Arc<PreencodedHpmxFrame> {
        let ev = IndexerIpcEvent::ProtocolRiskSignal(ProtocolRiskSignal {
            chain_id: Chain::Base.chain_id().0,
            block_number: 9_999,
            block_hash: B256Bytes([0x44; 32]),
            tx_hash: B256Bytes([0x55; 32]),
            tx_index,
            severity: RiskSeverity::Critical,
            kind: ProtocolRiskKind::MetamorphicOrSelfdestructDetected {
                contract: AddressBytes([0xAA; 20]),
                codehash: B256Bytes([0xBB; 32]),
            },
        });
        encode_shared_hpmx_frame(&ev, DEFAULT_MAX_HPMX_FRAME_BYTES).expect("encode priority")
    }

    #[test]
    fn idle_outbound_peer_releases_completed_frames() {
        let (tx, rx) = DualLaneChannel::with_capacities(2, 2);
        let wire = Arc::new(Mutex::new(Vec::new()));
        let writer = PreemptionInjectWriter {
            first_call_cap: usize::MAX,
            out: Arc::clone(&wire),
            vectored_calls: 0,
            on_first_write: None,
        };
        let mut peer = std::pin::pin!(run_outbound_peer_loop_with_writer(1, rx, writer));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());

        let bulk = [make_bulk_entity_frame(1), make_bulk_entity_frame(2)];
        let refs = bulk.each_ref().map(Arc::downgrade);
        let mut expected = Vec::new();
        for frame in bulk {
            expected.extend_from_slice(&frame.header_bytes);
            expected.extend_from_slice(&frame.payload);
            assert_eq!(tx.send_bulk(frame), BulkSendOutcome::Enqueued);
        }

        // The writer is always ready, so the peer can only park waiting for more frames.
        assert!(peer.as_mut().poll(&mut cx).is_pending());
        assert_eq!(*wire.lock(), expected);
        for frame in refs {
            assert!(frame.upgrade().is_none(), "idle peer retained a bulk frame");
        }

        let priority = make_priority_risk_frame(3);
        let sent = Arc::downgrade(&priority);
        expected.extend_from_slice(&priority.header_bytes);
        expected.extend_from_slice(&priority.payload);
        assert_eq!(
            tx.send_priority_or_buffer(priority),
            PrioritySendOutcome::Enqueued
        );
        assert!(peer.as_mut().poll(&mut cx).is_pending());
        assert_eq!(*wire.lock(), expected);
        assert!(
            sent.upgrade().is_none(),
            "idle peer retained a priority frame"
        );
    }

    #[tokio::test]
    async fn bulk_batch_partial_write_preempts_for_priority_at_frame_boundary_and_preserves_bulk_order()
     {
        let (tx, rx) = DualLaneChannel::with_capacities::<
            Arc<PreencodedHpmxFrame>,
            Arc<PreencodedHpmxFrame>,
        >(64, 64);

        let bulk_frames: Vec<Arc<PreencodedHpmxFrame>> =
            (1u64..=10u64).map(make_bulk_entity_frame).collect();
        let frame_wire_len = bulk_frames.first().expect("frame 0").wire_len();
        for f in &bulk_frames {
            let _ = tx.send_bulk(Arc::clone(f));
        }

        let prio_frame = make_priority_risk_frame(77);
        let wire_out = Arc::new(Mutex::new(Vec::<u8>::new()));
        // Allow frame 0 plus 17 bytes into frame 1 on the first writev, then inject a
        // high-priority ProtocolRiskSignal and drop the sender so the loop terminates cleanly.
        let writer = PreemptionInjectWriter {
            first_call_cap: frame_wire_len.saturating_add(17),
            out: Arc::clone(&wire_out),
            vectored_calls: 0,
            on_first_write: Some(OnFirstWriteAction::InjectPriority {
                tx,
                frame: prio_frame,
            }),
        };

        run_outbound_peer_loop_with_writer(1, rx, writer).await;

        let raw = wire_out.lock().clone();
        let mut cursor = raw.as_slice();
        let mut scratch = AlignedVec::<16>::new();
        let mut decoded_seq: Vec<(u8, u64)> = Vec::new();
        while !cursor.is_empty() {
            let hdr = read_hpmx_frame_into(&mut cursor, &mut scratch, DEFAULT_MAX_HPMX_FRAME_BYTES)
                .await
                .expect("valid HPMX frame on wire");
            let ev: IndexerIpcEvent =
                deserialize_rkyv_payload(&scratch).expect("valid rkyv payload");
            match ev {
                IndexerIpcEvent::EntityDiscovered(d) => {
                    decoded_seq.push((hdr.lane_id, d.block_number));
                }
                IndexerIpcEvent::ProtocolRiskSignal(sig) => {
                    decoded_seq.push((hdr.lane_id, u64::from(sig.tx_index)));
                }
                _ => decoded_seq.push((u8::MAX, 0)),
            }
        }

        // Frame 1 & Frame 2 (the started frame) finish cleanly, then priority tx_index=77
        // preempts unsent bulk frames 3..=10 immediately before bulk 3..=10 resume in exact FIFO!
        let expected: Vec<(u8, u64)> = vec![
            (INDEXER_LANE_BULK, 1),
            (INDEXER_LANE_BULK, 2),
            (INDEXER_LANE_PRIORITY, 77),
            (INDEXER_LANE_BULK, 3),
            (INDEXER_LANE_BULK, 4),
            (INDEXER_LANE_BULK, 5),
            (INDEXER_LANE_BULK, 6),
            (INDEXER_LANE_BULK, 7),
            (INDEXER_LANE_BULK, 8),
            (INDEXER_LANE_BULK, 9),
            (INDEXER_LANE_BULK, 10),
        ];
        assert_eq!(decoded_seq, expected);
    }

    #[tokio::test]
    async fn bulk_batch_exact_boundary_preempts_and_priority_resync_disconnects_before_backlog() {
        // Part A: exact frame boundary partial write (cap == 1 * frame_wire_len, rem == 0).
        let (tx, rx) = DualLaneChannel::with_capacities::<
            Arc<PreencodedHpmxFrame>,
            Arc<PreencodedHpmxFrame>,
        >(64, 64);
        let bulk_frames: Vec<Arc<PreencodedHpmxFrame>> =
            (1u64..=6u64).map(make_bulk_entity_frame).collect();
        let frame_wire_len = bulk_frames.first().expect("frame 0").wire_len();
        for f in &bulk_frames {
            let _ = tx.send_bulk(Arc::clone(f));
        }
        let prio_frame = make_priority_risk_frame(99);
        let wire_out = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writer = PreemptionInjectWriter {
            first_call_cap: frame_wire_len,
            out: Arc::clone(&wire_out),
            vectored_calls: 0,
            on_first_write: Some(OnFirstWriteAction::InjectPriority {
                tx,
                frame: prio_frame,
            }),
        };
        run_outbound_peer_loop_with_writer(2, rx, writer).await;

        let raw = wire_out.lock().clone();
        let mut cursor = raw.as_slice();
        let mut scratch = AlignedVec::<16>::new();
        let mut lanes_and_ids = Vec::new();
        while !cursor.is_empty() {
            let hdr = read_hpmx_frame_into(&mut cursor, &mut scratch, DEFAULT_MAX_HPMX_FRAME_BYTES)
                .await
                .expect("valid HPMX frame");
            let ev: IndexerIpcEvent = deserialize_rkyv_payload(&scratch).expect("decode");
            match ev {
                IndexerIpcEvent::EntityDiscovered(d) => {
                    lanes_and_ids.push((hdr.lane_id, d.block_number));
                }
                IndexerIpcEvent::ProtocolRiskSignal(s) => {
                    lanes_and_ids.push((hdr.lane_id, u64::from(s.tx_index)));
                }
                _ => lanes_and_ids.push((u8::MAX, 0)),
            }
        }
        assert_eq!(
            lanes_and_ids,
            vec![
                (INDEXER_LANE_BULK, 1),
                (INDEXER_LANE_PRIORITY, 99),
                (INDEXER_LANE_BULK, 2),
                (INDEXER_LANE_BULK, 3),
                (INDEXER_LANE_BULK, 4),
                (INDEXER_LANE_BULK, 5),
                (INDEXER_LANE_BULK, 6),
            ]
        );

        // Part B: priority overflow resync triggers mid-bulk-batch -> disconnects immediately
        // after the started frame rather than draining the remaining unsent bulk backlog.
        let (tx2, rx2) = DualLaneChannel::with_capacities::<
            Arc<PreencodedHpmxFrame>,
            Arc<PreencodedHpmxFrame>,
        >(2, 16);
        for f in &bulk_frames {
            let _ = tx2.send_bulk(Arc::clone(f));
        }
        let wire_out2 = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writer2 = PreemptionInjectWriter {
            first_call_cap: frame_wire_len,
            out: Arc::clone(&wire_out2),
            vectored_calls: 0,
            on_first_write: Some(OnFirstWriteAction::SaturateResync { tx: tx2 }),
        };
        run_outbound_peer_loop_with_writer(3, rx2, writer2).await;

        let raw2 = wire_out2.lock().clone();
        assert_eq!(
            raw2.len(),
            frame_wire_len,
            "stream must disconnect right at frame 1 boundary on priority_resync_required"
        );
    }
}
