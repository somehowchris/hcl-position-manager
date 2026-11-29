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
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256};
use alloy_rpc_types_eth::Log;
use alloy_sol_types::SolEvent;
use hashbrown::HashMap;
use hpm_domain::Chain;
use hpm_pool_state::{
    B256Bytes, BlockHeaderRecord, ClmmDelta, ClmmSoA, JournalGeneration, PoolKindTag, PoolSnapshot,
    ReversibleBlockDelta, U256Bytes, UniV2Delta, apply_forward_delta,
};
use hpm_protocols::abi::{
    erc4626 as erc4626_abi, solidly_v2 as solidly_v2_abi, uniswap_v2 as uni_v2_abi,
    uniswap_v3 as uni_v3_abi, uniswap_v4 as uni_v4_abi,
};
use hpm_rpc::{DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS, ErpcClient, LogScanRequest, SnapshotHeader};

use crate::abi_ext::univ3_ext;
use crate::error::IndexerError;
use crate::hydration::compute_univ4_pool_id;
use crate::store::{
    AeroV2AuxDelta, ClmmTickNetAuxDelta, Erc4626AuxDelta, IndexerStore, ReversibleAuxiliaryDelta,
};

/// Default maximum reorg rollback search depth (`SPEC-06 §3.5`: 128 unfinalized blocks).
pub const DEFAULT_MAX_REORG_DEPTH: u64 = 128;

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
    /// Verified canonical common ancestor height restored.
    pub common_ancestor_block: u64,
    /// Verified common ancestor canonical block hash.
    pub common_ancestor_hash: B256,
    /// Number of orphaned blocks unwound in reverse order.
    pub unwound_blocks: usize,
    /// Atomically committed post-rollback [`JournalGeneration`].
    pub generation: JournalGeneration,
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
    /// Number of non-journaled pool updates applied (`AeroV2`, `ERC4626`).
    pub auxiliary_pool_updates: usize,
    /// Details of any L1/L2 reorg rollback performed during sync.
    pub reorg_recovery: Option<ReorgRecoveryReport>,
    /// Newly published crash-atomic `.rkyv` snapshot file path (if forward blocks advanced).
    pub published_snapshot_path: Option<PathBuf>,
    /// Active immutable `Arc<PoolSnapshot>` now published in [`IndexerStore`].
    pub snapshot: Arc<PoolSnapshot>,
}

/// Canonical delta-sync `topic0` event set covering `Swap`, `Sync`, `Mint`, `Burn`,
/// `ModifyLiquidity`, `Deposit`, and `Withdraw`.
#[must_use]
pub fn delta_sync_topic0s() -> Vec<B256> {
    vec![
        uni_v2_abi::Sync::SIGNATURE_HASH,
        uni_v2_abi::Swap::SIGNATURE_HASH,
        solidly_v2_abi::Sync::SIGNATURE_HASH,
        solidly_v2_abi::Swap::SIGNATURE_HASH,
        uni_v3_abi::Swap::SIGNATURE_HASH,
        univ3_ext::Mint::SIGNATURE_HASH,
        univ3_ext::Burn::SIGNATURE_HASH,
        uni_v4_abi::Swap::SIGNATURE_HASH,
        uni_v4_abi::ModifyLiquidity::SIGNATURE_HASH,
        erc4626_abi::Deposit::SIGNATURE_HASH,
        erc4626_abi::Withdraw::SIGNATURE_HASH,
    ]
}

/// Incremental log delta-sync & reorg-recovery coordinator over [`ErpcClient`] + [`IndexerStore`].
#[derive(Debug)]
pub struct DeltaSyncEngine<'a> {
    client: &'a ErpcClient,
    store: &'a IndexerStore,
    config: DeltaSyncConfig,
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
        }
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
        reason = "coordinates baseline journal seeding, reorg detection/rollback, adaptive log scan, per-block delta replay, and atomic rkyv publication"
    )]
    pub async fn sync_to_block(
        &self,
        chain: Chain,
        target_block: u64,
    ) -> Result<DeltaSyncReport, IndexerError> {
        let active = self
            .store
            .active_snapshot(chain)
            .ok_or(IndexerError::MissingActiveSnapshot(chain))?;
        let mut working = PoolSnapshot::clone(active.as_ref());

        // Seed baseline header into RedbJournal if this is the very first sync after hydration.
        self.ensure_baseline_journaled(chain, &working)?;

        // Check whether current local tip is still on the canonical chain; if diverged, unwind!
        let mut reorg_recovery = self.detect_and_recover_reorg(chain, &mut working).await?;

        let start_tip = working.header.block_number;
        if target_block <= start_tip {
            // Even if target_block == start_tip after rollback, ensure scc::HashMap holds latest.
            let published = self.store.set_active_snapshot_in_memory(chain, working)?;
            return Ok(DeltaSyncReport {
                chain,
                synced_from_block: start_tip,
                synced_to_block: start_tip,
                blocks_applied: 0,
                logs_processed: 0,
                uni_v2_updates: 0,
                clmm_updates: 0,
                auxiliary_pool_updates: 0,
                reorg_recovery,
                published_snapshot_path: None,
                snapshot: published,
            });
        }

        let from_block = start_tip
            .checked_add(1)
            .ok_or(IndexerError::Overflow("block number overflow"))?;

        // Build lookup indices over currently indexed pools for O(1) log dispatch.
        let lookup = PoolAddressLookup::from_snapshot(&working)?;

        // Fetch logs across [from_block, target_block] via adaptive chunked eth_getLogs.
        let mut scan_req = LogScanRequest::new(chain, from_block, target_block);
        scan_req.initial_chunk_size = self.config.initial_log_chunk_size.max(1);
        scan_req.addresses = lookup.watched_addresses();
        scan_req.topics[0] = Some(delta_sync_topic0s());

        let raw_logs = self.client.get_logs_adaptive(&scan_req).await?;
        let logs_by_block = group_canonical_logs_by_block(raw_logs);

        let mut blocks_applied: usize = 0;
        let mut logs_processed: usize = 0;
        let mut uni_v2_updates: usize = 0;
        let mut clmm_updates: usize = 0;
        let mut auxiliary_pool_updates: usize = 0;

        let mut next_block = from_block;
        while next_block <= target_block {
            let hdr = self
                .client
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(next_block))
                .await?;
            let expected_parent = working.header.block_hash.to_b256();
            if hdr.parent_hash != expected_parent {
                // Mid-sync parent-hash divergence detected! Unwind to canonical ancestor and resume.
                let recovery = self
                    .rollback_to_common_ancestor(chain, &mut working)
                    .await?;
                let resumed_from = recovery
                    .common_ancestor_block
                    .checked_add(1)
                    .ok_or(IndexerError::Overflow("resumed block overflow"))?;
                reorg_recovery = Some(recovery);

                // Re-fetch logs from canonical resumed_from..=target_block cleanly.
                let mut rescan = LogScanRequest::new(chain, resumed_from, target_block);
                rescan.initial_chunk_size = self.config.initial_log_chunk_size.max(1);
                rescan.addresses = lookup.watched_addresses();
                rescan.topics[0] = Some(delta_sync_topic0s());
                let fresh_logs = self.client.get_logs_adaptive(&rescan).await?;
                let fresh_by_block = group_canonical_logs_by_block(fresh_logs);
                return self
                    .apply_contiguous_blocks_and_publish(
                        chain,
                        working,
                        &lookup,
                        resumed_from,
                        target_block,
                        &fresh_by_block,
                        reorg_recovery,
                    )
                    .await;
            }

            let block_logs = logs_by_block
                .get(&next_block)
                .map_or(&[][..], Vec::as_slice);
            let counts = self.apply_and_journal_single_block(
                chain,
                &mut working,
                &lookup,
                &hdr,
                block_logs,
            )?;
            blocks_applied = blocks_applied.saturating_add(1);
            logs_processed = logs_processed.saturating_add(block_logs.len());
            uni_v2_updates = uni_v2_updates.saturating_add(counts.uni_v2);
            clmm_updates = clmm_updates.saturating_add(counts.clmm);
            auxiliary_pool_updates = auxiliary_pool_updates.saturating_add(counts.auxiliary);

            next_block = next_block
                .checked_add(1)
                .ok_or(IndexerError::Overflow("next_block overflow"))?;
        }

        let (published_arc, published_path) = self.store.publish_snapshot(chain, working)?;
        Ok(DeltaSyncReport {
            chain,
            synced_from_block: start_tip,
            synced_to_block: published_arc.header.block_number,
            blocks_applied,
            logs_processed,
            uni_v2_updates,
            clmm_updates,
            auxiliary_pool_updates,
            reorg_recovery,
            published_snapshot_path: Some(published_path),
            snapshot: published_arc,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal post-reorg resume continuation sharing already-prepared lookup and log map"
    )]
    async fn apply_contiguous_blocks_and_publish(
        &self,
        chain: Chain,
        mut working: PoolSnapshot,
        lookup: &PoolAddressLookup,
        from_block: u64,
        target_block: u64,
        logs_by_block: &BTreeMap<u64, Vec<Log>>,
        reorg_recovery: Option<ReorgRecoveryReport>,
    ) -> Result<DeltaSyncReport, IndexerError> {
        let start_tip = working.header.block_number;
        let mut blocks_applied: usize = 0;
        let mut logs_processed: usize = 0;
        let mut uni_v2_updates: usize = 0;
        let mut clmm_updates: usize = 0;
        let mut auxiliary_pool_updates: usize = 0;

        for blk_num in from_block..=target_block {
            let hdr = self
                .client
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(blk_num))
                .await?;
            let expected_parent = working.header.block_hash.to_b256();
            if hdr.parent_hash != expected_parent {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::ParentHashMismatch {
                        block_number: blk_num,
                        expected_parent: B256Bytes::from(expected_parent),
                        observed_parent: B256Bytes::from(hdr.parent_hash),
                    },
                ));
            }
            let block_logs = logs_by_block.get(&blk_num).map_or(&[][..], Vec::as_slice);
            let counts =
                self.apply_and_journal_single_block(chain, &mut working, lookup, &hdr, block_logs)?;
            blocks_applied = blocks_applied.saturating_add(1);
            logs_processed = logs_processed.saturating_add(block_logs.len());
            uni_v2_updates = uni_v2_updates.saturating_add(counts.uni_v2);
            clmm_updates = clmm_updates.saturating_add(counts.clmm);
            auxiliary_pool_updates = auxiliary_pool_updates.saturating_add(counts.auxiliary);
        }

        let (published_arc, published_path) = self.store.publish_snapshot(chain, working)?;
        Ok(DeltaSyncReport {
            chain,
            synced_from_block: start_tip,
            synced_to_block: published_arc.header.block_number,
            blocks_applied,
            logs_processed,
            uni_v2_updates,
            clmm_updates,
            auxiliary_pool_updates,
            reorg_recovery,
            published_snapshot_path: Some(published_path),
            snapshot: published_arc,
        })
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
        self.store
            .journal()
            .append_block_delta(chain, baseline_hdr, &baseline_delta)?;
        Ok(())
    }

    async fn detect_and_recover_reorg(
        &self,
        chain: Chain,
        working: &mut PoolSnapshot,
    ) -> Result<Option<ReorgRecoveryReport>, IndexerError> {
        let local_tip_num = working.header.block_number;
        let local_tip_hash = working.header.block_hash.to_b256();
        let canonical_at_tip = self
            .client
            .fetch_snapshot_header(chain, BlockNumberOrTag::Number(local_tip_num))
            .await;

        let tip_diverged = match canonical_at_tip {
            Ok(hdr) => hdr.block_hash != local_tip_hash,
            Err(hpm_rpc::RpcError::BlockNotFound { .. }) => true,
            Err(err) => return Err(IndexerError::Rpc(err)),
        };

        if !tip_diverged {
            return Ok(None);
        }

        let report = self.rollback_to_common_ancestor(chain, working).await?;
        Ok(Some(report))
    }

    async fn rollback_to_common_ancestor(
        &self,
        chain: Chain,
        working: &mut PoolSnapshot,
    ) -> Result<ReorgRecoveryReport, IndexerError> {
        let local_tip = working.header.block_number;
        let min_search = local_tip.saturating_sub(self.config.max_reorg_depth);
        let mut cursor = local_tip;

        let mut found_ancestor: Option<(u64, B256)> = None;
        loop {
            if let Some(journal_hdr) = self.store.journal().block_header(chain, cursor)?
                && let Ok(canonical_hdr) = self
                    .client
                    .fetch_snapshot_header(chain, BlockNumberOrTag::Number(cursor))
                    .await
                && canonical_hdr.block_hash == journal_hdr.block_hash.to_b256()
            {
                found_ancestor = Some((cursor, canonical_hdr.block_hash));
                break;
            }
            if cursor <= min_search || cursor == 0 {
                break;
            }
            cursor = cursor.saturating_sub(1);
        }

        let Some((ancestor_block, ancestor_hash)) = found_ancestor else {
            return Err(IndexerError::DeepReorgBeyondJournal {
                chain,
                local_tip,
                max_depth: self.config.max_reorg_depth,
            });
        };

        let ancestor_bytes = B256Bytes::from(ancestor_hash);
        // Validate unwind plan non-destructively first via `plan_rollback_to_block`.
        let planned =
            self.store
                .journal()
                .plan_rollback_to_block(chain, ancestor_block, ancestor_bytes)?;
        let planned_aux = self.store.plan_auxiliary_rollback(chain, ancestor_block)?;
        tracing::warn!(
            %chain,
            rolled_back_from = local_tip,
            common_ancestor = ancestor_block,
            unwound_blocks = planned.len(),
            "L1/L2 chain reorg detected — executing crash-atomic redb/rkyv rollback"
        );

        // Stage auxiliary reverse-deltas (AeroV2 & ERC-4626) onto a clone BEFORE durable rkyv
        // generation publication so the written snapshot file is 100% rolled back across ALL tables!
        let mut staged = PoolSnapshot::clone(working);
        apply_reverse_auxiliary_deltas(&mut staged, &planned_aux)?;

        let (generation, unwound) = self.store.journal().rollback_snapshot_to_block(
            chain,
            &mut staged,
            ancestor_block,
            ancestor_bytes,
            self.store.snapshot_dir(),
        )?;
        self.store
            .truncate_auxiliary_deltas_above(chain, ancestor_block)?;
        *working = staged;

        Ok(ReorgRecoveryReport {
            rolled_back_from_block: local_tip,
            common_ancestor_block: ancestor_block,
            common_ancestor_hash: ancestor_hash,
            unwound_blocks: unwound.len(),
            generation,
        })
    }

    fn apply_and_journal_single_block(
        &self,
        chain: Chain,
        working: &mut PoolSnapshot,
        lookup: &PoolAddressLookup,
        header: &SnapshotHeader,
        logs: &[Log],
    ) -> Result<BlockApplyCounts, IndexerError> {
        // Guard against torn eth_getLogs vs eth_getBlockByNumber reads across an in-flight reorg.
        for log in logs {
            if let Some(log_bh) = log.block_hash
                && log_bh != header.block_hash
            {
                return Err(IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain,
                    expected: header.block_hash,
                    observed: log_bh,
                }));
            }
        }

        let (delta, aux_delta) = build_block_delta(working, lookup, header, logs)?;
        let aux_count = aux_delta
            .aero_v2_deltas
            .len()
            .saturating_add(aux_delta.erc4626_deltas.len())
            .saturating_add(aux_delta.clmm_tick_net_deltas.len());
        let counts = BlockApplyCounts {
            uni_v2: delta.uni_v2_deltas.len(),
            clmm: delta.clmm_deltas.len(),
            auxiliary: aux_count,
        };

        apply_forward_delta(working, &delta)?;
        apply_forward_auxiliary_delta(working, &aux_delta)?;

        working.header.block_number = header.block_number;
        working.header.block_hash = B256Bytes::from(header.block_hash);
        working.header.parent_hash = B256Bytes::from(header.parent_hash);
        working.header.state_root = B256Bytes::from(header.state_root);
        working.header.timestamp = header.timestamp;
        working.validate_invariants()?;

        let hdr_record = BlockHeaderRecord {
            block_number: header.block_number,
            block_hash: B256Bytes::from(header.block_hash),
            parent_hash: B256Bytes::from(header.parent_hash),
            state_root: B256Bytes::from(header.state_root),
            timestamp: header.timestamp,
            base_fee_per_gas: header.base_fee_per_gas,
        };
        self.store
            .journal()
            .append_block_delta(chain, hdr_record, &delta)?;
        if aux_count > 0 {
            self.store.put_auxiliary_delta(chain, &aux_delta)?;
        }
        let _ = self.store.cache_block_header(header);

        Ok(counts)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct BlockApplyCounts {
    uni_v2: usize,
    clmm: usize,
    auxiliary: usize,
}

struct PoolAddressLookup {
    uni_v2: HashMap<Address, u32>,
    aero_v2: HashMap<Address, u32>,
    uni_v3: HashMap<Address, u32>,
    aero_cl: HashMap<Address, u32>,
    uni_v4_by_id: HashMap<B256, u32>,
    uni_v4_managers: Vec<Address>,
    erc4626: HashMap<Address, u32>,
}

impl PoolAddressLookup {
    fn from_snapshot(snap: &PoolSnapshot) -> Result<Self, IndexerError> {
        let mut uni_v2 = HashMap::with_capacity(snap.uni_v2.addresses.len());
        for (idx, addr) in snap.uni_v2.addresses.iter().enumerate() {
            if let Ok(r) = u32::try_from(idx) {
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
            if let Ok(r) = u32::try_from(idx) {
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
        let mut uni_v4_managers = Vec::new();
        for (idx, key) in snap.uni_v4.pool_keys.iter().enumerate() {
            let pid = compute_univ4_pool_id(key)?;
            if let Ok(r) = u32::try_from(idx) {
                uni_v4_by_id.insert(pid, r);
            }
            if let Some(mgr) = snap.uni_v4.clmm.addresses.get(idx) {
                let addr = mgr.to_address();
                if !uni_v4_managers.contains(&addr) {
                    uni_v4_managers.push(addr);
                }
            }
        }
        let mut erc4626 = HashMap::with_capacity(snap.erc4626.vault_addresses.len());
        for (idx, addr) in snap.erc4626.vault_addresses.iter().enumerate() {
            if let Ok(r) = u32::try_from(idx) {
                erc4626.insert(addr.to_address(), r);
            }
        }
        Ok(Self {
            uni_v2,
            aero_v2,
            uni_v3,
            aero_cl,
            uni_v4_by_id,
            uni_v4_managers,
            erc4626,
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
                .saturating_add(self.erc4626.len()),
        );
        set.extend(self.uni_v2.keys().copied());
        set.extend(self.aero_v2.keys().copied());
        set.extend(self.uni_v3.keys().copied());
        set.extend(self.aero_cl.keys().copied());
        set.extend(self.uni_v4_managers.iter().copied());
        set.extend(self.erc4626.keys().copied());
        set.sort_unstable();
        set.dedup();
        set
    }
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

#[expect(
    clippy::too_many_lines,
    reason = "decodes all canonical AMM/CLMM/ERC-4626 log delta events cleanly into reversible per-block diffs"
)]
fn build_block_delta(
    working: &PoolSnapshot,
    lookup: &PoolAddressLookup,
    header: &SnapshotHeader,
    logs: &[Log],
) -> Result<(ReversibleBlockDelta, ReversibleAuxiliaryDelta), IndexerError> {
    // Coalesce multiple events touching the same pool within one block into (block_start, block_end).
    let mut v2_staged: BTreeMap<u32, V2ReserveSpan> = BTreeMap::new();
    let mut clmm_staged: BTreeMap<(PoolKindTag, u32), (ClmmStatePoint, ClmmStatePoint)> =
        BTreeMap::new();
    let mut clmm_tick_net_staged: BTreeMap<(PoolKindTag, u32), (i128, i128)> = BTreeMap::new();
    let mut aero_v2_staged: BTreeMap<u32, U256PairSpan> = BTreeMap::new();
    let mut erc4626_staged: BTreeMap<u32, U256PairSpan> = BTreeMap::new();

    for log in logs {
        let Some(&topic0) = log.topics().first() else {
            continue;
        };
        let emitter = log.address();

        if topic0 == uni_v2_abi::Sync::SIGNATURE_HASH
            && let Some(&row_u32) = lookup.uni_v2.get(&emitter)
            && let Ok(decoded) = uni_v2_abi::Sync::decode_log_data(log.data())
        {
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
            && let Ok(decoded) = solidly_v2_abi::Sync::decode_log_data(log.data())
        {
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
            && let Ok(decoded) = uni_v3_abi::Swap::decode_log_data(log.data())
        {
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
            && let Ok(decoded) =
                univ3_ext::Mint::decode_raw_log(log.topics().iter().copied(), &log.data().data)
        {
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
            && let Ok(decoded) =
                univ3_ext::Burn::decode_raw_log(log.topics().iter().copied(), &log.data().data)
        {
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
            && let Ok(decoded) = uni_v4_abi::Swap::decode_log_data(log.data())
        {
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
            && let Ok(decoded) = uni_v4_abi::ModifyLiquidity::decode_log_data(log.data())
        {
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
            continue;
        }

        if topic0 == erc4626_abi::Deposit::SIGNATURE_HASH
            && let Some(&row_u32) = lookup.erc4626.get(&emitter)
            && let Ok(decoded) = erc4626_abi::Deposit::decode_log_data(log.data())
        {
            let row = usize::try_from(row_u32)
                .map_err(|_| IndexerError::Overflow("erc4626 row index"))?;
            let prev_assets = working
                .erc4626
                .total_assets
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            let prev_supply = working
                .erc4626
                .total_supply
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            let entry = erc4626_staged.entry(row_u32).or_insert(U256PairSpan {
                prev: (prev_assets, prev_supply),
                next: (prev_assets, prev_supply),
            });
            entry.next = (
                entry.next.0.saturating_add(decoded.assets),
                entry.next.1.saturating_add(decoded.shares),
            );
            continue;
        }

        if topic0 == erc4626_abi::Withdraw::SIGNATURE_HASH
            && let Some(&row_u32) = lookup.erc4626.get(&emitter)
            && let Ok(decoded) = erc4626_abi::Withdraw::decode_log_data(log.data())
        {
            let row = usize::try_from(row_u32)
                .map_err(|_| IndexerError::Overflow("erc4626 row index"))?;
            let prev_assets = working
                .erc4626
                .total_assets
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            let prev_supply = working
                .erc4626
                .total_supply
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            let entry = erc4626_staged.entry(row_u32).or_insert(U256PairSpan {
                prev: (prev_assets, prev_supply),
                next: (prev_assets, prev_supply),
            });
            entry.next = (
                entry.next.0.saturating_sub(decoded.assets),
                entry.next.1.saturating_sub(decoded.shares),
            );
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

    let mut erc4626_deltas = Vec::with_capacity(erc4626_staged.len());
    for (row_index, span) in erc4626_staged {
        if span.prev != span.next {
            erc4626_deltas.push(Erc4626AuxDelta {
                row_index,
                prev_total_assets: U256Bytes::from(span.prev.0),
                prev_total_supply: U256Bytes::from(span.prev.1),
                next_total_assets: U256Bytes::from(span.next.0),
                next_total_supply: U256Bytes::from(span.next.1),
            });
        }
    }

    let mut clmm_tick_net_deltas = Vec::with_capacity(clmm_tick_net_staged.len());
    for ((protocol, tick_entry_index), (prev_liquidity_net, next_liquidity_net)) in
        clmm_tick_net_staged
    {
        if prev_liquidity_net != next_liquidity_net {
            clmm_tick_net_deltas.push(ClmmTickNetAuxDelta {
                protocol,
                tick_entry_index,
                prev_liquidity_net,
                next_liquidity_net,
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
        erc4626_deltas,
        clmm_tick_net_deltas,
    };

    Ok((delta, aux_delta))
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

fn apply_clmm_liquidity_delta(
    working: &PoolSnapshot,
    clmm_staged: &mut BTreeMap<(PoolKindTag, u32), (ClmmStatePoint, ClmmStatePoint)>,
    clmm_tick_net_staged: &mut BTreeMap<(PoolKindTag, u32), (i128, i128)>,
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

    // Update hydrated TickPageStore `liquidity_net` entries at `tick_lower` (+delta) and
    // `tick_upper` (-delta) reversibly whenever those boundary ticks are hydrated in the window.
    let table = clmm_table_ref(working, mutation.tag)?;
    let row = usize::try_from(mutation.row_u32).map_err(|_| IndexerError::Overflow("clmm row"))?;
    if let Some(&range) = table.tick_page_range.get(row)
        && let Some((tick_indices, liq_nets)) = table.ticks.page(range)
    {
        let base_idx = usize::try_from(range.start)
            .map_err(|_| IndexerError::Overflow("clmm tick range start"))?;
        if let Ok(local_idx) = tick_indices.binary_search(&mutation.tick_lower)
            && let Some(&orig_net) = liq_nets.get(local_idx)
        {
            let flat_idx = u32::try_from(
                base_idx
                    .checked_add(local_idx)
                    .ok_or(IndexerError::Overflow("clmm tick_lower flat index"))?,
            )
            .map_err(|_| IndexerError::Overflow("clmm tick_lower flat index u32"))?;
            let staged = clmm_tick_net_staged
                .entry((mutation.tag, flat_idx))
                .or_insert((orig_net, orig_net));
            staged.1 = staged
                .1
                .checked_add(mutation.liq_delta)
                .ok_or(IndexerError::Overflow(
                    "CLMM tick_lower liquidity_net overflow",
                ))?;
        }
        if let Ok(local_idx) = tick_indices.binary_search(&mutation.tick_upper)
            && let Some(&orig_net) = liq_nets.get(local_idx)
        {
            let flat_idx = u32::try_from(
                base_idx
                    .checked_add(local_idx)
                    .ok_or(IndexerError::Overflow("clmm tick_upper flat index"))?,
            )
            .map_err(|_| IndexerError::Overflow("clmm tick_upper flat index u32"))?;
            let staged = clmm_tick_net_staged
                .entry((mutation.tag, flat_idx))
                .or_insert((orig_net, orig_net));
            staged.1 = staged
                .1
                .checked_sub(mutation.liq_delta)
                .ok_or(IndexerError::Overflow(
                    "CLMM tick_upper liquidity_net overflow",
                ))?;
        }
    }
    Ok(())
}

fn apply_forward_auxiliary_delta(
    working: &mut PoolSnapshot,
    aux: &ReversibleAuxiliaryDelta,
) -> Result<(), IndexerError> {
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
        *ta = d.next_total_assets;
        *ts = d.next_total_supply;
    }
    for d in &aux.clmm_tick_net_deltas {
        let idx = usize::try_from(d.tick_entry_index)
            .map_err(|_| IndexerError::Overflow("clmm tick entry index"))?;
        let table = clmm_table_mut(working, d.protocol)?;
        let slot = table
            .ticks
            .liquidity_net
            .get_mut(idx)
            .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                "CLMM tick liquidity_net index out of bounds",
            )))?;
        if *slot != d.prev_liquidity_net {
            return Err(IndexerError::PoolState(
                hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                    "clmm {:?} tick slot {idx} pre-value mismatch applying block {}",
                    d.protocol, aux.block_number
                )),
            ));
        }
        *slot = d.next_liquidity_net;
    }
    Ok(())
}

fn apply_reverse_auxiliary_deltas(
    working: &mut PoolSnapshot,
    reverse_deltas: &[ReversibleAuxiliaryDelta],
) -> Result<(), IndexerError> {
    for aux in reverse_deltas {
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
            if *ta != d.next_total_assets || *ts != d.next_total_supply {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "erc4626 row {row} post-value mismatch rolling back block {}",
                        aux.block_number
                    )),
                ));
            }
            *ta = d.prev_total_assets;
            *ts = d.prev_total_supply;
        }
        for d in aux.clmm_tick_net_deltas.iter().rev() {
            let idx = usize::try_from(d.tick_entry_index)
                .map_err(|_| IndexerError::Overflow("clmm tick entry index"))?;
            let table = clmm_table_mut(working, d.protocol)?;
            let slot = table
                .ticks
                .liquidity_net
                .get_mut(idx)
                .ok_or(IndexerError::InvalidInput(Cow::Borrowed(
                    "CLMM tick liquidity_net index out of bounds",
                )))?;
            if *slot != d.next_liquidity_net {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "clmm {:?} tick slot {idx} post-value mismatch rolling back block {}",
                        d.protocol, aux.block_number
                    )),
                ));
            }
            *slot = d.prev_liquidity_net;
        }
    }
    Ok(())
}
