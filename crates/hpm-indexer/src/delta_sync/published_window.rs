//! [`NonLogRefreshMode::PublishedBlockOnly`]: logs for every block, pinned state once per window.
//!
//! A window is the run of blocks between two refreshed blocks. All of its work stays in memory until
//! its last block is refreshed; then one journal transaction commits every block of the window. An
//! error, a cancelled future or a crash before that commit leaves the previous refreshed block as the
//! durable tip, so no snapshot built from the store can hold pinned state older than its block.

use super::{
    B256, B256Bytes, BTreeMap, BTreeSet, BlockApplyCounts, BlockHeaderRecord, Chain,
    ClmmTickNetAuxDelta, Cow, DeltaSyncEngine, DeltaSyncReport, FactoryWatch, HashMap,
    IndexerError, Log, PersistedDiscoveredPool, PersistedFactoryCreation, PoolAddressLookup,
    PoolKindTag, PoolRefreshMeta, PoolSeed, PoolSnapshot, PrefetchedBlockRefresh,
    ReorgRecoveryReport, ReversibleAuxiliaryDelta, ReversibleBlockDelta, SnapshotHeader,
    SnapshotSeedIndex, StructuralSnapshotSwap, TickDeltaDirection, apply_clmm_tick_deltas_batch,
    apply_forward_auxiliary_delta, apply_forward_delta, build_block_delta,
    factory_creation_topic0s, group_creations_by_factory, has_pending_creation,
    is_contiguous_row_ordered_ranges, merge_prefetched_refresh, univ3_ext,
    validate_block_mutations,
};
use alloy_sol_types::SolEvent;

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
    independent_mints: Option<Vec<ClmmTickNetAuxDelta>>,
    creations: Vec<PersistedFactoryCreation>,
    creation_blocks: Vec<CreationBlock>,
    hydrated_seeds: Vec<PersistedDiscoveredPool>,
    hydrated_pool_seeds: Vec<PoolSeed>,
}

/// State threaded through every window of one sync call.
struct WindowedSync<'s> {
    chain: Chain,
    factory_watch: &'s FactoryWatch,
    working: PoolSnapshot,
    lookup: PoolAddressLookup,
    refresh_meta: HashMap<super::Address, PoolRefreshMeta>,
    logs_by_block: BTreeMap<u64, Vec<Log>>,
}

impl DeltaSyncEngine<'_> {
    /// Longest run of blocks between two refreshed blocks.
    ///
    /// Snapshot files are written at the first refreshed block at or after each multiple of the
    /// cadence, so the newest file trails the journal tip by less than two windows. Half the reorg
    /// depth keeps that inside the retained journal.
    fn published_window_blocks(&self) -> u64 {
        let longest = (self.config.max_reorg_depth / 2).clamp(1, 64);
        self.snapshot_checkpoint_cadence_blocks.clamp(1, longest)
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
        };
        let cadence = self.published_window_blocks();
        let window_len = usize::try_from(cadence)
            .map_err(|_| IndexerError::Overflow("published window length"))?;
        let mut last_disk_block = self
            .store
            .latest_snapshot_path(chain)
            .is_file()
            .then_some(synced_from_block);
        let mut blocks_applied: usize = 0;
        let mut logs_processed: usize = 0;
        let mut counts = BlockApplyCounts::default();
        let mut factory_pool_creations = Vec::new();
        let mut published_snapshot_path = None;

        let mut rest = headers;
        while !rest.is_empty() {
            // Count windows back from the target. The short one comes first, so a block whose pinned
            // state cannot be read is not a window end again once the target has moved.
            let first = match rest.len() % window_len {
                0 => window_len,
                short => short,
            };
            let (window, after) = rest.split_at(first);
            rest = after;
            let base_block = sync.working.header.block_number;
            let base_archive = sync
                .window_may_create_pools(window)
                .then(|| sync.working.to_rkyv_bytes())
                .transpose()?;

            let mut pending = PendingWindow {
                independent_mints: (base_archive.is_none() && sync.independent_v3_mints(window))
                    .then(Vec::new),
                ..PendingWindow::default()
            };
            for (offset, header) in window.iter().enumerate() {
                let refreshed = if offset.saturating_add(1) == window.len() {
                    pending.apply_mints(&mut sync.working)?;
                    let refresh = self.prefetch_all_block_refreshes_pinned(
                        &sync.working,
                        header,
                        &[],
                        &sync.refresh_meta,
                    );
                    Some(Box::pin(refresh).await?)
                } else {
                    None
                };
                let applied = apply_window_block(&mut sync, &mut pending, header, refreshed)?;
                // Hydration can merge more logs into later blocks. Count each bucket only
                // after applying it, then release it before the next pinned read.
                if let Some(logs) = sync.logs_by_block.remove(&header.block_number) {
                    logs_processed = logs_processed.saturating_add(logs.len());
                }
                counts.uni_v2 = counts.uni_v2.saturating_add(applied.uni_v2);
                counts.clmm = counts.clmm.saturating_add(applied.clmm);
                counts.auxiliary = counts.auxiliary.saturating_add(applied.auxiliary);
                blocks_applied = blocks_applied.saturating_add(1);
                let later = headers.get(blocks_applied..).unwrap_or_default();
                Box::pin(self.hydrate_window_creations(&mut sync, &mut pending, header, later))
                    .await?;
            }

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

        let snapshot = self
            .store
            .set_active_snapshot_in_memory(chain, sync.working)?;
        Ok(DeltaSyncReport {
            chain,
            synced_from_block,
            synced_to_block: snapshot.header.block_number,
            blocks_applied,
            logs_processed,
            uni_v2_updates: counts.uni_v2,
            clmm_updates: counts.clmm,
            auxiliary_pool_updates: counts.auxiliary,
            factory_pool_creations,
            reorg_recovery,
            published_snapshot_path,
            snapshot,
        })
    }

    /// Hydrates the pools created in `header`'s block at that block, and routes the logs of `later`
    /// blocks to them.
    async fn hydrate_window_creations(
        &self,
        sync: &mut WindowedSync<'_>,
        pending: &mut PendingWindow,
        header: &SnapshotHeader,
        later: &[SnapshotHeader],
    ) -> Result<(), IndexerError> {
        let first = pending
            .creations
            .partition_point(|ev| ev.block_number < header.block_number);
        let created = pending.creations.get(first..).unwrap_or_default();
        if created.is_empty() {
            return Ok(());
        }
        let mut hydrated = Box::pin(self.hydrate_and_merge_factory_creations(
            sync.chain,
            &mut sync.working,
            header,
            created,
            &sync.factory_watch.venues,
            &sync.refresh_meta,
        ))
        .await?;
        sync.refresh_meta
            .extend(crate::store::refresh_meta_from_seeds(
                &hydrated.hydrated_pool_seeds,
            ));
        pending.creation_blocks.push(CreationBlock {
            block_number: header.block_number,
            unhydrated_factories: hydrated.unhydrated_factories,
        });
        pending.hydrated_seeds.append(&mut hydrated.hydrated_seeds);
        pending
            .hydrated_pool_seeds
            .append(&mut hydrated.hydrated_pool_seeds);
        if hydrated.new_watch_addresses.is_empty() {
            return Ok(());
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
        .await
    }

    /// Commits a refreshed window in the crash-safe order of the per-block path (`M8` / `R2-M3`):
    /// creation events first, then every journal row in one transaction, then discovery metadata and
    /// watermarks. The caller writes snapshot files last.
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
            self.store
                .record_factory_creations(chain, &pending.creations)?;
        }
        self.store
            .append_published_window_atomic(chain, &pending.entries)?;
        if !pending.hydrated_seeds.is_empty() {
            self.store
                .upsert_discovered_pools(chain, &pending.hydrated_seeds)?;
            self.store
                .register_refresh_metadata_from_seeds(chain, &pending.hydrated_pool_seeds)?;
        }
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
    /// Only between refreshes, with no factory admissions. Each pool has at most
    /// one liquidity event, so later blocks can read its current price and active
    /// liquidity without needing a tick page changed by an earlier block.
    fn independent_v3_mints(&self, window: &[SnapshotHeader]) -> bool {
        let Some((_, between)) = window.split_last() else {
            return false;
        };
        if between.len() < 2 {
            return false;
        }
        let mut rows = super::HashSet::new();
        let mut blocks = 0usize;
        for header in between {
            let before = rows.len();
            for log in self
                .logs_by_block
                .get(&header.block_number)
                .into_iter()
                .flatten()
            {
                let Some(&topic) = log.topics().first() else {
                    continue;
                };
                if topic == univ3_ext::Burn::SIGNATURE_HASH {
                    return false;
                }
                if topic == univ3_ext::Mint::SIGNATURE_HASH {
                    let Some(&row) = self.lookup.uni_v3.get(&log.address()) else {
                        return false;
                    };
                    // Bound extra staging to 256 boundary changes per window.
                    if rows.len() == 128 || !rows.insert(row) {
                        return false;
                    }
                }
            }
            blocks += usize::from(rows.len() > before);
        }
        let table = &self.working.uni_v3;
        let len = table.ticks.tick_idx.len();
        blocks >= 2
            && u32::try_from(len.saturating_add(2 * rows.len())).is_ok()
            && is_contiguous_row_ordered_ranges(&table.tick_page_range, len)
    }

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

impl PendingWindow {
    /// Materialize new tick boundaries once, before the pinned refresh can
    /// observe the snapshot. The atomic writer checks every pre-value and
    /// the structural mutation still receives full snapshot validation.
    fn apply_mints(&mut self, working: &mut PoolSnapshot) -> Result<(), IndexerError> {
        if let Some(ticks) = self.independent_mints.take()
            && !ticks.is_empty()
        {
            apply_clmm_tick_deltas_batch(
                working,
                &ticks,
                working.header.block_number,
                TickDeltaDirection::Forward,
            )?;
            working.validate_invariants()?;
        }
        Ok(())
    }
}

/// Applies one block's logs, plus the pinned refresh when it ends the window, to memory only.
fn apply_window_block(
    sync: &mut WindowedSync<'_>,
    pending: &mut PendingWindow,
    header: &SnapshotHeader,
    refreshed: Option<PrefetchedBlockRefresh>,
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
    // Like the per-block path, decode against the state before this block's logs.
    if let Some(refreshed) = refreshed {
        merge_prefetched_refresh(working, header, refreshed, &mut aux)?;
    }
    let counts = BlockApplyCounts {
        uni_v2: delta.uni_v2_deltas.len(),
        clmm: delta.clmm_deltas.len().saturating_add(
            aux.extended_pool_deltas
                .iter()
                .filter(|delta| delta.is_native_clmm())
                .count(),
        ),
        auxiliary: aux.total_updates(),
    };

    apply_forward_delta(working, &delta)?;
    // Apply all scalar values immediately. Keep the original per-block tick
    // deltas in the journal, even when their physical page moves are combined.
    let deferred = if let Some(mints) = &mut pending.independent_mints
        && aux
            .clmm_tick_net_deltas
            .iter()
            .any(|d| d.prev_liquidity_gross == 0)
        && aux
            .clmm_tick_net_deltas
            .iter()
            .all(|d| d.protocol == PoolKindTag::UniV3 && d.next_liquidity_gross > 0)
    {
        mints.extend_from_slice(&aux.clmm_tick_net_deltas);
        Some(std::mem::take(&mut aux.clmm_tick_net_deltas))
    } else {
        None
    };
    apply_forward_auxiliary_delta(working, &aux)?;
    working.header.block_number = header.block_number;
    working.header.block_hash = B256Bytes::from(header.block_hash);
    working.header.parent_hash = B256Bytes::from(header.parent_hash);
    working.header.state_root = B256Bytes::from(header.state_root);
    working.header.timestamp = header.timestamp;
    validate_block_mutations(working, &delta, &aux)?;

    if let Some(ticks) = deferred {
        aux.clmm_tick_net_deltas = ticks;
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
