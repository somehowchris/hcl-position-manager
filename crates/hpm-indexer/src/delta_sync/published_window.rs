//! [`NonLogRefreshMode::PublishedBlockOnly`]: logs for every block, pinned state once per window.
//!
//! A window is the run of blocks between two refreshed blocks. All of its work stays in memory until
//! its last block is refreshed; then one journal transaction commits every block of the window. An
//! error, a cancelled future or a crash before that commit leaves the previous refreshed block as the
//! durable tip, so no snapshot built from the store can hold pinned state older than its block.

use super::{
    B256, B256Bytes, BTreeMap, BTreeSet, BlockApplyCounts, BlockHeaderRecord, Chain, Cow,
    DecodedRefresh, DeltaSyncEngine, DeltaSyncReport, FactoryWatch, HashMap, IndexerError, Log,
    NewPools, PersistedDiscoveredPool, PersistedFactoryCreation, PoolAddressLookup,
    PoolRefreshMeta, PoolSeed, PoolSnapshot, ReorgRecoveryReport, ReversibleAuxiliaryDelta,
    ReversibleBlockDelta, SnapshotHeader, SnapshotSeedIndex, StructuralSnapshotSwap, apply_block,
    build_block_delta, decode_refresh, factory_creation_topic0s, group_creations_by_factory,
    has_pending_creation,
};

type JournalEntry = (
    BlockHeaderRecord,
    ReversibleBlockDelta,
    ReversibleAuxiliaryDelta,
);

/// Factory creations observed in one block, with the factories whose watermark must stay below it.
struct CreationBlock {
    block_number: u64,
    unhydrated_factories: BTreeSet<super::Address>,
}

/// Everything a window has produced so far. Dropping it undoes the window.
#[derive(Default)]
struct PendingWindow {
    entries: Vec<JournalEntry>,
    creations: Vec<PersistedFactoryCreation>,
    /// How many of `creations`, from the front, have been hydrated.
    hydrated_creations: usize,
    creation_blocks: Vec<CreationBlock>,
    hydrated_seeds: Vec<PersistedDiscoveredPool>,
    hydrated_pool_seeds: Vec<PoolSeed>,
}

impl PendingWindow {
    /// The creations of the oldest block that has some to hydrate, and all newer ones.
    fn next_unhydrated_block(&self) -> Option<(u64, NewPools<'_>)> {
        let waiting = self.creations.get(self.hydrated_creations..)?;
        let block_number = waiting.first()?.block_number;
        let count = waiting.partition_point(|creation| creation.block_number <= block_number);
        let (creations, newer) = waiting.split_at_checked(count)?;
        Some((block_number, NewPools { creations, newer }))
    }
}

/// How many blocks past its planned end a window may end instead, in the order they are tried.
const LATER_WINDOW_ENDS: [usize; 4] = [1, 2, 4, 8];

/// How many blocks to wait after each failed try to read the pools of an unreadable block. The last
/// try is always at the end of the window.
const HYDRATION_WAITS: [usize; 4] = [1, 2, 4, 8];

/// What to do about new pools whose state cannot be read at a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OnUnreadablePools {
    /// Leave them for a later block of the window.
    Wait,
    /// Fail: the window ends here.
    Fail,
}

/// Planned length of catch-up windows, and by how many blocks one may exceed it.
struct WindowPlan {
    blocks: u64,
    spare: u64,
}

/// State threaded through every window of one sync call.
struct WindowedSync<'s> {
    chain: Chain,
    factory_watch: &'s FactoryWatch,
    working: PoolSnapshot,
    lookup: PoolAddressLookup,
    refresh_meta: HashMap<super::Address, PoolRefreshMeta>,
    /// Logs of the blocks that are still to be applied.
    logs_by_block: BTreeMap<u64, Vec<Log>>,
    logs_processed: usize,
}

impl DeltaSyncEngine<'_> {
    /// How catch-up is split into windows. No window is ever longer than half the reorg depth, or
    /// than 64 blocks: snapshot files are written at the first refreshed block at or after each
    /// multiple of the planned length, so the newest file trails the journal tip by less than two
    /// windows, which keeps it inside the retained journal.
    fn window_plan(&self) -> WindowPlan {
        let longest = (self.config.max_reorg_depth / 2).clamp(1, 64);
        let blocks = self
            .snapshot_checkpoint_cadence_blocks
            .clamp(1, longest - longest / 8);
        WindowPlan {
            blocks,
            spare: (longest - blocks).min(8),
        }
    }

    /// Reads and decodes the pinned state of `header`'s block, which would end a window.
    async fn read_window_end(
        &self,
        sync: &WindowedSync<'_>,
        header: &SnapshotHeader,
    ) -> Result<DecodedRefresh, IndexerError> {
        let prefetched = self
            .prefetch_all_block_refreshes_pinned(&sync.working, header, &[], &sync.refresh_meta)
            .await?;
        decode_refresh(&sync.working, header, prefetched)
    }

    /// Newest block at or below `ancestor_block` whose pinned state was refreshed, or `None` when it
    /// is no longer journaled.
    pub(super) fn refreshed_ancestor(
        &self,
        chain: Chain,
        ancestor_block: u64,
        ancestor_hash: B256,
    ) -> Result<Option<(u64, B256)>, IndexerError> {
        let mut block = ancestor_block;
        while self.store.is_log_only_block(chain, block)? {
            let Some(below) = block.checked_sub(1) else {
                return Ok(None);
            };
            block = below;
        }
        if block == ancestor_block {
            return Ok(Some((ancestor_block, ancestor_hash)));
        }
        Ok(self
            .store
            .journal()
            .block_header(chain, block)?
            .map(|header| (block, header.block_hash.to_b256())))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "takes over the verified headers, logs and lookup state prepared by sync_to_block"
    )]
    pub(super) async fn sync_published_windows(
        &self,
        chain: Chain,
        working: PoolSnapshot,
        lookup: PoolAddressLookup,
        refresh_meta: HashMap<super::Address, PoolRefreshMeta>,
        factory_watch: &FactoryWatch,
        headers: &[SnapshotHeader],
        logs_by_block: BTreeMap<u64, Vec<Log>>,
        reorg_recovery: Option<ReorgRecoveryReport>,
    ) -> Result<DeltaSyncReport, IndexerError> {
        let synced_from_block = working.header.block_number;
        let mut sync = WindowedSync {
            chain,
            factory_watch,
            working,
            lookup,
            refresh_meta,
            logs_by_block,
            logs_processed: 0,
        };
        let plan = self.window_plan();
        let cadence = plan.blocks;
        let to_len =
            |blocks| usize::try_from(blocks).map_err(|_| IndexerError::Overflow("window length"));
        let (window_len, spare) = (to_len(plan.blocks)?, to_len(plan.spare)?);
        let mut last_disk_block = self
            .store
            .latest_snapshot_path(chain)
            .is_file()
            .then_some(synced_from_block);
        let mut blocks_applied: usize = 0;
        let mut counts = BlockApplyCounts::default();
        let mut factory_pool_creations = Vec::new();
        let mut published_snapshot_path = None;

        let mut rest = headers;
        while !rest.is_empty() {
            // Count windows back from the target, the short one first: the blocks that end windows then
            // move along with the target.
            let planned = match rest.len() % window_len {
                0 => window_len,
                short => short,
            };
            let reach = planned.saturating_add(spare).min(rest.len());
            let within_reach = rest.get(..reach).unwrap_or_default();
            let base_block = sync.working.header.block_number;
            let base_archive = sync
                .window_may_create_pools(within_reach)
                .then(|| sync.working.to_rkyv_bytes())
                .transpose()?;

            let mut pending = PendingWindow::default();
            let length = Box::pin(self.fill_window(
                &mut sync,
                &mut pending,
                rest,
                planned,
                reach,
                &mut counts,
            ))
            .await?;
            blocks_applied = blocks_applied.saturating_add(length);
            let (window, after) = rest.split_at(length);
            rest = after;

            let has_new_pools = !pending.hydrated_seeds.is_empty();
            self.commit_window(&sync, &mut pending, base_archive.as_deref(), window)?;
            factory_pool_creations.append(&mut pending.creations);
            let end_block = sync.working.header.block_number;
            let crossed_cadence = end_block / cadence > base_block / cadence
                || last_disk_block.is_none_or(|disk| end_block.saturating_sub(disk) >= cadence);
            if has_new_pools || crossed_cadence {
                published_snapshot_path =
                    Some(self.store.write_snapshot_files(chain, &sync.working)?);
                last_disk_block = Some(end_block);
            }
        }

        self.save_lost_pendle_routers(chain, &sync.working, &sync.refresh_meta)?;
        let snapshot = self
            .store
            .set_active_snapshot_in_memory(chain, sync.working)?;
        Ok(DeltaSyncReport {
            chain,
            synced_from_block,
            synced_to_block: snapshot.header.block_number,
            blocks_applied,
            logs_processed: sync.logs_processed,
            uni_v2_updates: counts.uni_v2,
            clmm_updates: counts.clmm,
            auxiliary_pool_updates: counts.auxiliary,
            factory_pool_creations,
            reorg_recovery,
            published_snapshot_path,
            snapshot,
        })
    }

    /// Applies blocks from the start of `rest` up to one whose pinned state can be read: the one at
    /// `planned`, or else a later one no further than `reach`. Returns how many blocks that took.
    async fn fill_window(
        &self,
        sync: &mut WindowedSync<'_>,
        pending: &mut PendingWindow,
        rest: &[SnapshotHeader],
        planned: usize,
        reach: usize,
        counts: &mut BlockApplyCounts,
    ) -> Result<usize, IndexerError> {
        let mut end = planned;
        let mut later_ends = LATER_WINDOW_ENDS.into_iter();
        let mut waits = HYDRATION_WAITS.into_iter();
        let mut hydrate_from: usize = 0;
        let mut length: usize = 0;
        for header in rest {
            length = length.saturating_add(1);
            let refreshed = if length == end {
                match Box::pin(self.read_window_end(sync, header)).await {
                    Ok(refreshed) => Some(refreshed),
                    Err(err) => {
                        // This block is only one of those a window can end at. End it a little later,
                        // unless it is the target or the chain itself moved.
                        let next = later_ends
                            .next()
                            .map(|later| planned.saturating_add(later).min(reach))
                            .filter(|&next| next > end && is_unreadable_state(&err));
                        let Some(next) = next else {
                            return Err(err);
                        };
                        tracing::warn!(
                            chain = %sync.chain,
                            block = header.block_number,
                            blocks_later = next.saturating_sub(end),
                            error = %err,
                            "pinned state of a catch-up block is unreadable; publishing a later one"
                        );
                        end = next;
                        None
                    }
                }
            } else {
                None
            };
            let is_last = refreshed.is_some();
            let applied = apply_window_block(sync, pending, header, refreshed)?;
            counts.uni_v2 = counts.uni_v2.saturating_add(applied.uni_v2);
            counts.clmm = counts.clmm.saturating_add(applied.clmm);
            counts.auxiliary = counts.auxiliary.saturating_add(applied.auxiliary);
            let later = rest.get(length..).unwrap_or_default();
            if is_last {
                let fail = OnUnreadablePools::Fail;
                Box::pin(self.hydrate_window_creations(sync, pending, header, later, fail)).await?;
                break;
            }
            let wait = OnUnreadablePools::Wait;
            if length >= hydrate_from
                && !Box::pin(self.hydrate_window_creations(sync, pending, header, later, wait))
                    .await?
            {
                hydrate_from = waits
                    .next()
                    .map_or(usize::MAX, |blocks| length.saturating_add(blocks));
            }
        }
        Ok(length)
    }

    /// Hydrates the new pools of the window at `header`'s block, and routes the logs of `later`
    /// blocks to them. Returns whether that is done.
    ///
    /// These are the pools `header`'s block created, and those of earlier blocks that were not
    /// readable. The latter start from their state at `header`'s block, which already contains every
    /// log up to there: only the last block of a window is published, so nobody sees them missing
    /// from the blocks in between.
    async fn hydrate_window_creations(
        &self,
        sync: &mut WindowedSync<'_>,
        pending: &mut PendingWindow,
        header: &SnapshotHeader,
        later: &[SnapshotHeader],
        on_unreadable: OnUnreadablePools,
    ) -> Result<bool, IndexerError> {
        // One creation block at a time, as if each had been hydrated right away.
        while let Some((created_in, created)) = pending.next_unhydrated_block() {
            let count = created.creations.len();
            // Hydration already caches what it learns about the new tokens.
            self.store.mark_unjournaled_records(sync.chain)?;
            let hydrated = Box::pin(self.hydrate_and_merge_factory_creations(
                sync.chain,
                &mut sync.working,
                header,
                created,
                &sync.factory_watch.venues,
                &sync.refresh_meta,
            ))
            .await;
            let mut hydrated = match hydrated {
                Ok(hydrated) => hydrated,
                // Every read comes before the merge, so `working` is as it was.
                Err(IndexerError::Rpc(err))
                    if on_unreadable == OnUnreadablePools::Wait && is_unreadable_rpc(&err) =>
                {
                    tracing::warn!(
                        chain = %sync.chain,
                        created_in,
                        block = header.block_number,
                        error = %err,
                        "new pools are unreadable at a catch-up block; reading them at a later one"
                    );
                    return Ok(false);
                }
                Err(err) => return Err(err),
            };
            pending.hydrated_creations = pending.hydrated_creations.saturating_add(count);
            pending.creation_blocks.push(CreationBlock {
                block_number: created_in,
                unhydrated_factories: hydrated.unhydrated_factories,
            });
            for pool in &mut hydrated.hydrated_seeds {
                pool.discovered_block = created_in;
            }
            pending.hydrated_seeds.append(&mut hydrated.hydrated_seeds);
            sync.refresh_meta
                .extend(crate::store::refresh_meta_from_seeds(
                    &hydrated.hydrated_pool_seeds,
                ));
            pending
                .hydrated_pool_seeds
                .append(&mut hydrated.hydrated_pool_seeds);
            if hydrated.new_watch_addresses.is_empty() {
                continue;
            }
            sync.lookup = PoolAddressLookup::from_snapshot(
                &sync.working,
                &sync.refresh_meta,
                &sync.factory_watch.factories,
            )?;
            self.fetch_and_merge_new_pool_logs(
                sync.chain,
                later,
                &sync.lookup,
                &hydrated.new_watch_addresses,
                &mut sync.logs_by_block,
            )
            .await?;
        }
        Ok(true)
    }

    /// Commits a refreshed window in the crash-safe order of the per-block path (`M8` / `R2-M3`):
    /// creation events and what later refreshes need to read the new pools, then every journal row in
    /// one transaction, then watermarks. The caller writes snapshot files last.
    fn commit_window(
        &self,
        sync: &WindowedSync<'_>,
        pending: &mut PendingWindow,
        base_archive: Option<&[u8]>,
        headers: &[SnapshotHeader],
    ) -> Result<(), IndexerError> {
        let chain = sync.chain;
        if !pending.hydrated_seeds.is_empty() {
            let base = base_archive.ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "missing window base archive for structural factory swap",
            )))?;
            collapse_into_structural_swap(&mut pending.entries, base, &sync.working)?;
        }
        if !pending.creations.is_empty() {
            self.store.record_unjournaled_creations(
                chain,
                &pending.creations,
                &pending.hydrated_seeds,
                &pending.hydrated_pool_seeds,
            )?;
        }
        self.store
            .append_published_window_atomic(chain, &pending.entries)?;
        let base_block = headers
            .first()
            .map_or(sync.working.header.block_number, |first| {
                first.block_number.saturating_sub(1)
            });
        let watermarks = self.window_watermarks(sync, base_block, &pending.creation_blocks)?;
        let committed = self
            .store
            .commit_sync_meta_batch(chain, &watermarks, headers);
        // As on the per-block path, a header-cache write alone may fail.
        if !watermarks.is_empty() {
            committed?;
        }
        Ok(())
    }

    /// Replays the watermark steps of the per-block path and returns only the final value per
    /// factory. That path advances at every creation block and at the last block of every run of
    /// blocks without one; a run of zero blocks advances nothing.
    fn window_watermarks(
        &self,
        sync: &WindowedSync<'_>,
        base_block: u64,
        creation_blocks: &[CreationBlock],
    ) -> Result<Vec<(super::Address, u64)>, IndexerError> {
        let factories: Vec<_> = sync
            .factory_watch
            .factories
            .iter()
            .map(|watch| watch.address)
            .collect();
        let scan = self
            .store
            .load_factory_watermark_scan(sync.chain, &factories)?;
        let mut seed_index = SnapshotSeedIndex::with_query_hint(scan.scanned_rows);
        let creations = group_creations_by_factory(&scan.creations);
        let end_block = sync.working.header.block_number;
        let mut updates = Vec::with_capacity(factories.len());
        for factory in factories {
            let floor = scan.watermarks.get(&factory).copied().unwrap_or(0);
            let events = creations.get(&factory).map_or(&[][..], Vec::as_slice);
            let mut reached = floor;
            let mut advance = |block: u64| -> Result<(), IndexerError> {
                if block > reached
                    && !has_pending_creation(
                        &sync.working,
                        &mut seed_index,
                        events,
                        reached,
                        block,
                    )?
                {
                    reached = block;
                }
                Ok(())
            };
            let mut last_step = base_block;
            for creation in creation_blocks {
                let before = creation.block_number.saturating_sub(1);
                if before > last_step {
                    advance(before)?;
                }
                if !creation.unhydrated_factories.contains(&factory) {
                    advance(creation.block_number)?;
                }
                last_step = creation.block_number;
            }
            if end_block > last_step {
                advance(end_block)?;
            }
            if reached > floor {
                updates.push((factory, reached));
            }
        }
        Ok(updates)
    }
}

impl WindowedSync<'_> {
    fn window_may_create_pools(&self, window: &[SnapshotHeader]) -> bool {
        let topics = factory_creation_topic0s();
        window
            .iter()
            .filter_map(|header| self.logs_by_block.get(&header.block_number))
            .flatten()
            .filter_map(|log| log.topics().first())
            .any(|topic| topics.contains(topic))
    }
}

/// Whether `err` says that a block's pinned state could not be read, rather than that the block is no
/// longer canonical or the store failed.
fn is_unreadable_state(err: &IndexerError) -> bool {
    match err {
        IndexerError::InvalidInput(_) | IndexerError::Overflow(_) => true,
        IndexerError::Rpc(err) => is_unreadable_rpc(err),
        _ => false,
    }
}

/// The part of [`is_unreadable_state`] that comes from the node.
fn is_unreadable_rpc(err: &hpm_rpc::RpcError) -> bool {
    matches!(err, hpm_rpc::RpcError::MulticallDecode(_)) || err.unavailable_reason().is_some()
}

/// Applies one block's logs, plus the pinned refresh when it ends the window, to memory only.
fn apply_window_block(
    sync: &mut WindowedSync<'_>,
    pending: &mut PendingWindow,
    header: &SnapshotHeader,
    refreshed: Option<DecodedRefresh>,
) -> Result<BlockApplyCounts, IndexerError> {
    let logs = sync
        .logs_by_block
        .get(&header.block_number)
        .map_or(&[][..], Vec::as_slice);
    // Same guard as the per-block path against torn log reads across a reorg (`M9`).
    for log in logs {
        if log.block_hash != Some(header.block_hash) {
            return Err(IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                chain: sync.chain,
                expected: header.block_hash,
                observed: log.block_hash.unwrap_or(B256::ZERO),
            }));
        }
    }
    let working = &mut sync.working;
    let (delta, mut aux, mut creations) = build_block_delta(working, &sync.lookup, header, logs)?;
    let counts = apply_block(working, header, &delta, &mut aux, refreshed)?;
    // No later step reads the logs of an applied block: hydration adds logs to later blocks only.
    if let Some(logs) = sync.logs_by_block.remove(&header.block_number) {
        sync.logs_processed = sync.logs_processed.saturating_add(logs.len());
    }

    pending.creations.append(&mut creations);
    pending.entries.push((
        BlockHeaderRecord {
            block_number: header.block_number,
            block_hash: B256Bytes::from(header.block_hash),
            parent_hash: B256Bytes::from(header.parent_hash),
            state_root: B256Bytes::from(header.state_root),
            timestamp: header.timestamp,
            base_fee_per_gas: header.base_fee_per_gas,
        },
        delta,
        aux,
    ));
    Ok(counts)
}

/// Records a window that added pools as one structural swap from its base block to its last block.
///
/// Swaps at the creation blocks themselves would archive snapshots whose pinned state is older than
/// their header. Both archives here are refreshed ones, and there is one pair per window however many
/// pools were created.
fn collapse_into_structural_swap(
    entries: &mut [JournalEntry],
    base_archive: &[u8],
    working: &PoolSnapshot,
) -> Result<(), IndexerError> {
    for (_, delta, aux) in entries.iter_mut() {
        delta.uni_v2_deltas.clear();
        delta.clmm_deltas.clear();
        *aux = ReversibleAuxiliaryDelta {
            block_number: aux.block_number,
            block_hash: aux.block_hash,
            aero_v2_deltas: Vec::new(),
            erc4626_deltas: Vec::new(),
            clmm_tick_net_deltas: Vec::new(),
            curve_ng_deltas: Vec::new(),
            balancer_deltas: Vec::new(),
            pendle_deltas: Vec::new(),
            extended_pool_deltas: Vec::new(),
            structural_swap: None,
        };
    }
    if let Some((_, _, aux)) = entries.last_mut() {
        aux.structural_swap = Some(StructuralSnapshotSwap {
            pre_block_snapshot_rkyv: base_archive.to_vec(),
            post_block_snapshot_rkyv: working.to_rkyv_bytes()?.into_vec(),
        });
    }
    Ok(())
}
