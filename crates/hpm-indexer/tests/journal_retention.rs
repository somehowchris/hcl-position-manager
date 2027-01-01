//! `IndexerStore` keeps the block journal bounded without losing what reorg recovery or a crash
//! needs, and a reorg past the retained rows fails closed.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use alloy_primitives::{Address, B256, keccak256};
use hpm_domain::{BlockRef, Chain, DiagCode, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_indexer::{
    DeltaSyncConfig, DeltaSyncEngine, IndexerError, IndexerStore, NonLogRefreshMode,
    ReversibleAuxiliaryDelta,
};
use hpm_pool_state::{
    AddressBytes, B256Bytes, BlockHeaderRecord, CustodyKind, JournalGeneration, PoolBitmaps,
    PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader,
    PoolStateError, PoolVenueMeta, RedbJournal, ReversibleBlockDelta, TokenFlags, TokenId,
    TokenMeta, UniV2Delta,
};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

const CHAIN: Chain = Chain::Base;
const OTHER_CHAIN: Chain = Chain::ArbitrumOne;
const START: u64 = 1_000;
/// Two reorgs of the default 128 blocks, each unwinding up to 63 more: `2 * (128 + 64 - 1)`.
const WINDOW: u64 = 382;
const CRASH_DIR: &str = "HPM_TEST_RETENTION_CRASH_DIR";

/// Canonical hash of `block` on a chain that leaves the journaled one after `fork_after`.
fn hash(block: u64, fork_after: u64) -> B256 {
    if block <= fork_after {
        keccak256(block.to_be_bytes())
    } else {
        keccak256(keccak256(block.to_be_bytes()))
    }
}

const fn time(block: u64) -> u64 {
    1_795_000_000 + block * 2
}

fn snapshot_at(block: u64) -> Result<PoolSnapshot, PoolStateError> {
    snapshot_on(CHAIN, block)
}

fn snapshot_on(chain: Chain, block: u64) -> Result<PoolSnapshot, PoolStateError> {
    let token = |byte| TokenMeta {
        address: AddressBytes::from(Address::repeat_byte(byte)),
        decimals: 18,
        flags: TokenFlags::NONE,
        custody_kind: CustodyKind::FungibleErc20,
        base_price_hint_e18: 1,
    };
    let locator = PoolLocator {
        protocol_tag: PoolKindTag::UniV2,
        flags: PoolFlags::new(
            PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
        ),
        row_index: 0,
    };
    let csr = PoolGraphCsr::build(2, &[&[TokenId(0), TokenId(1)]], vec![locator])?;
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let pin = PoolSnapshotHeader::from_block_ref(BlockRef {
        chain,
        number: block,
        hash: hash(block, u64::MAX),
        parent_hash: hash(block - 1, u64::MAX),
        state_root: B256::ZERO,
        timestamp: time(block),
    });
    let mut snapshot = PoolSnapshot::new(pin, vec![token(1), token(2)], csr, bitmaps);
    snapshot.uni_v2.pool_ids.push(PoolId(0));
    snapshot
        .uni_v2
        .addresses
        .push(AddressBytes::from(Address::repeat_byte(3)));
    snapshot.uni_v2.reserve0.push(u128::from(block));
    snapshot.uni_v2.reserve1.push(7);
    snapshot.uni_v2.fee_bps.push(30);
    snapshot.uni_v2.gas_overhead.push(95_000);
    snapshot.set_venue_meta(vec![PoolVenueMeta {
        protocol_id: ProtocolId::UniswapV2,
        version: ProtocolVersion::V2,
        wire_abi: SwapWireAbi::UniV2,
        venue_anchor: AddressBytes::from(Address::repeat_byte(4)),
        base_gas_units: 100_000,
        per_step_gas_units: 0,
        singleton_group: 0,
    }])?;
    Ok(snapshot)
}

/// Appends canonical blocks; each moves the pool's `reserve0` from `block - 1` to `block`.
fn append(store: &IndexerStore, from: u64, to: u64) -> Result<(), IndexerError> {
    append_on(store, CHAIN, from, to)
}

fn append_on(store: &IndexerStore, chain: Chain, from: u64, to: u64) -> Result<(), IndexerError> {
    let rows: Vec<_> = (from..=to)
        .map(|block| {
            let own = B256Bytes::from(hash(block, u64::MAX));
            let parent = B256Bytes::from(hash(block - 1, u64::MAX));
            (
                BlockHeaderRecord {
                    block_number: block,
                    block_hash: own,
                    parent_hash: parent,
                    state_root: B256Bytes::from(B256::ZERO),
                    timestamp: time(block),
                    base_fee_per_gas: 1,
                },
                ReversibleBlockDelta {
                    block_number: block,
                    block_hash: own,
                    parent_hash: parent,
                    uni_v2_deltas: vec![UniV2Delta {
                        row_index: 0,
                        prev_reserve0: u128::from(block - 1),
                        prev_reserve1: 7,
                        next_reserve0: u128::from(block),
                        next_reserve1: 7,
                    }],
                    clmm_deltas: Vec::new(),
                },
                ReversibleAuxiliaryDelta {
                    block_number: block,
                    block_hash: own,
                    aero_v2_deltas: Vec::new(),
                    erc4626_deltas: Vec::new(),
                    clmm_tick_net_deltas: Vec::new(),
                    curve_ng_deltas: Vec::new(),
                    balancer_deltas: Vec::new(),
                    pendle_deltas: Vec::new(),
                    extended_pool_deltas: Vec::new(),
                    structural_swap: None,
                },
            )
        })
        .collect();
    store.append_block_deltas_batch_atomic(chain, &rows)
}

fn oldest(store: &IndexerStore, tip: u64) -> Result<Option<u64>, PoolStateError> {
    oldest_on(store, CHAIN, tip)
}

fn oldest_on(store: &IndexerStore, chain: Chain, tip: u64) -> Result<Option<u64>, PoolStateError> {
    for block in START..=tip {
        if store.journal().block_header(chain, block)?.is_some() {
            return Ok(Some(block));
        }
    }
    Ok(None)
}

/// Opens a store whose journal keeps [`WINDOW`] blocks, as a sync at the default depth would.
fn open(dir: &Path) -> Result<IndexerStore, IndexerError> {
    let store = IndexerStore::open(dir)?;
    store.retain_journal_for_reorg_depth(CHAIN, DeltaSyncConfig::default().max_reorg_depth);
    Ok(store)
}

/// A store at `tip` whose journal was pruned to [`WINDOW`].
fn pruned_store(dir: &Path, tip: u64) -> Result<IndexerStore, IndexerError> {
    let store = open(dir)?;
    let _ = store.publish_snapshot(CHAIN, snapshot_at(START)?)?;
    append(&store, START, tip - 1)?;
    let _ = store.publish_snapshot(CHAIN, snapshot_at(tip - 1)?)?;
    append(&store, tip, tip)?;
    let _ = store.publish_snapshot(CHAIN, snapshot_at(tip)?)?;
    if oldest(&store, tip)? == Some(tip - WINDOW) {
        return Ok(store);
    }
    Err(IndexerError::InvalidInput("the window did not bind".into()))
}

fn block_json(block: u64, fork_after: u64) -> Value {
    json!({
        "number": format!("{block:#x}"),
        "hash": hash(block, fork_after),
        "parentHash": hash(block - 1, fork_after),
        "nonce": "0x0000000000000000",
        "sha3Uncles": B256::ZERO,
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionsRoot": B256::ZERO,
        "stateRoot": B256::ZERO,
        "receiptsRoot": B256::ZERO,
        "miner": Address::ZERO,
        "mixHash": B256::ZERO,
        "difficulty": "0x0",
        "extraData": "0x",
        "gasLimit": "0x1c9c380",
        "gasUsed": "0x0",
        "timestamp": format!("{:#x}", time(block)),
        "baseFeePerGas": "0x1",
        "transactions": [],
        "uncles": []
    })
}

fn respond(request: &Value, head: u64, fork_after: u64) -> Value {
    let result = match request.get("method").and_then(Value::as_str) {
        Some("eth_getBlockByNumber") => {
            let tag = request.pointer("/params/0").and_then(Value::as_str);
            let block = tag
                .and_then(|t| u64::from_str_radix(t.trim_start_matches("0x"), 16).ok())
                .unwrap_or(head);
            if block <= head {
                block_json(block, fork_after)
            } else {
                Value::Null
            }
        }
        Some("eth_getLogs") => json!([]),
        _ => Value::Null,
    };
    json!({ "jsonrpc": "2.0", "id": request.get("id"), "result": result })
}

/// A node at `head` whose chain left the journaled one after `fork_after`; no block has logs.
async fn forked_node(head: u64, fork_after: u64) -> Result<ErpcClient, String> {
    rpc_node(move |request| Some(respond(request, head, fork_after))).await
}

/// Returning `None` drops the connection without sending a response.
async fn rpc_node(
    respond: impl Fn(&Value) -> Option<Value> + Send + Sync + 'static,
) -> Result<ErpcClient, String> {
    let respond = Arc::new(respond);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let respond = Arc::clone(&respond);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let body = loop {
                    if stream.read_buf(&mut raw).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let start = raw.windows(4).position(|w| w == b"\r\n\r\n");
                    let body = start.and_then(|at| raw.get(at + 4..));
                    if let Some(json) = body.and_then(|b| serde_json::from_slice::<Value>(b).ok()) {
                        break json;
                    }
                };
                let answer = body.as_array().map_or_else(
                    || respond(&body),
                    |batch| {
                        batch
                            .iter()
                            .map(&*respond)
                            .collect::<Option<Vec<_>>>()
                            .map(Value::Array)
                    },
                );
                let Some(answer) = answer else { return };
                let answer = answer.to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
                let _ = stream.write_all(http.as_bytes()).await;
            });
        }
    });
    let url = Url::parse(&format!("http://127.0.0.1:{port}")).map_err(|e| e.to_string())?;
    let config = ErpcConfig::from_endpoints(
        BTreeMap::from([(CHAIN, url.clone()), (OTHER_CHAIN, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )
    .map_err(|e| e.to_string())?;
    ErpcClient::new(config).map_err(|e| e.to_string())
}

fn config(max_reorg_depth: u64) -> DeltaSyncConfig {
    DeltaSyncConfig {
        max_reorg_depth,
        ..DeltaSyncConfig::default()
    }
}

#[tokio::test]
async fn canonical_tip_seeds_the_journal_and_reuses_the_verified_snapshot() {
    let store = IndexerStore::open_in_memory().unwrap();
    let active = store
        .set_active_snapshot_in_memory(CHAIN, snapshot_at(START).unwrap())
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let node = rpc_node(move |request| {
        assert_eq!(request.get("method")?, "eth_getBlockByNumber");
        assert_eq!(request.pointer("/params/0")?, &format!("{START:#x}"));
        observed.fetch_add(1, Ordering::Relaxed);
        Some(respond(request, START, u64::MAX))
    })
    .await
    .unwrap();
    let engine = DeltaSyncEngine::new(&node, &store, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(NonLogRefreshMode::PublishedBlockOnly);

    for target in [START, START, START - 1] {
        let report = engine.sync_to_block(CHAIN, target).await.unwrap();
        assert!(Arc::ptr_eq(&active, &report.snapshot));
        assert!(Arc::ptr_eq(&active, &store.active_snapshot(CHAIN).unwrap()));
        assert_eq!(report.synced_from_block, START);
        assert_eq!(report.synced_to_block, START);
        assert_eq!(report.blocks_applied, 0);
        assert_eq!(report.logs_processed, 0);
        assert_eq!(report.uni_v2_updates, 0);
        assert_eq!(report.clmm_updates, 0);
        assert_eq!(report.auxiliary_pool_updates, 0);
        assert_eq!(report.factory_pool_creations, []);
        assert!(report.reorg_recovery.is_none());
        assert!(report.published_snapshot_path.is_none());
        let seeded = store.journal().latest_block(CHAIN).unwrap().unwrap();
        assert_eq!(seeded.block_hash, active.header.block_hash);
        assert!(
            store
                .journal()
                .aux_delta_bytes(CHAIN, START)
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn same_tip_reconciles_pending_deltas_and_rejects_an_orphaned_baseline() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).unwrap();
    let (base, _) = store
        .publish_snapshot(CHAIN, snapshot_at(START).unwrap())
        .unwrap();
    let tip = START + 1;
    append(&store, START, tip).unwrap();
    let node = forked_node(tip, u64::MAX).await.unwrap();
    let engine = DeltaSyncEngine::new(&node, &store, DeltaSyncConfig::default());
    let report = engine.sync_to_block(CHAIN, tip).await.unwrap();
    assert_eq!(report.blocks_applied, 0);
    assert_eq!(report.snapshot.uni_v2.reserve0, [u128::from(tip)]);
    assert_eq!(base.uni_v2.reserve0, [u128::from(START)]);
    assert!(Arc::ptr_eq(
        &report.snapshot,
        &store.active_snapshot(CHAIN).unwrap()
    ));

    let mut orphan = snapshot_at(tip).unwrap();
    orphan.header.block_hash = B256Bytes::from(hash(tip, START));
    let _ = store.set_active_snapshot_in_memory(CHAIN, orphan).unwrap();
    assert!(refused(&engine.sync_to_block(CHAIN, tip).await));
}

#[tokio::test]
async fn same_tip_still_publishes_if_a_writer_replaces_the_snapshot_during_the_rpc() {
    let store = Arc::new(IndexerStore::open_in_memory().unwrap());
    let active = store
        .set_active_snapshot_in_memory(CHAIN, snapshot_at(START).unwrap())
        .unwrap();
    let writer = Arc::clone(&store);
    let node = rpc_node(move |request| {
        let mut replacement = snapshot_at(START).unwrap();
        replacement.uni_v2.reserve0.fill(42);
        let _ = writer
            .set_active_snapshot_in_memory(CHAIN, replacement)
            .unwrap();
        Some(respond(request, START, u64::MAX))
    })
    .await
    .unwrap();
    let engine = DeltaSyncEngine::new(&node, &store, DeltaSyncConfig::default());
    let report = engine.sync_to_block(CHAIN, START).await.unwrap();
    assert_eq!(report.snapshot.uni_v2.reserve0, active.uni_v2.reserve0);
    assert!(Arc::ptr_eq(
        &report.snapshot,
        &store.active_snapshot(CHAIN).unwrap()
    ));
}

#[tokio::test]
async fn same_tip_propagates_a_dropped_header_connection_without_publishing() {
    let store = IndexerStore::open_in_memory().unwrap();
    let active = store
        .set_active_snapshot_in_memory(CHAIN, snapshot_at(START).unwrap())
        .unwrap();
    let node = rpc_node(|_| None).await.unwrap();
    let engine = DeltaSyncEngine::new(&node, &store, DeltaSyncConfig::default());
    assert!(matches!(
        engine.sync_to_block(CHAIN, START).await,
        Err(IndexerError::Rpc(_))
    ));
    assert!(Arc::ptr_eq(&active, &store.active_snapshot(CHAIN).unwrap()));
    let seeded = store.journal().latest_block(CHAIN).unwrap().unwrap();
    assert_eq!(seeded.block_hash, active.header.block_hash);
}

#[tokio::test]
async fn reorgs_recover_up_to_the_limit_and_fail_closed_past_it() {
    let tip = START + 400;
    let default_depth = DeltaSyncConfig::default().max_reorg_depth;
    // The first three hit the engine's own search limit. The last three search deeper than the
    // rows a default-depth run left behind, so the retained window is the limit.
    for (max_depth, reorg, recovers) in [
        (default_depth, default_depth - 1, true),
        (default_depth, default_depth, true),
        (default_depth, default_depth + 1, false),
        (390, WINDOW - 1, true),
        (390, WINDOW, true),
        (390, WINDOW + 1, false),
    ] {
        let dir = TempDir::new().unwrap();
        let store = pruned_store(dir.path(), tip).unwrap();
        let ancestor = tip - reorg;
        let node = forked_node(tip, ancestor).await.unwrap();
        let engine = DeltaSyncEngine::new(&node, &store, config(max_depth));
        let original = store.active_snapshot(CHAIN).unwrap();
        let result = engine.sync_to_head(CHAIN).await;
        if recovers {
            let report = result.unwrap();
            let recovery = report.reorg_recovery.unwrap();
            assert_eq!(recovery.common_ancestor_block, ancestor);
            // The new fork has no swaps, so the pool stays at the ancestor's reserve.
            let snapshot = report.snapshot;
            assert!(!Arc::ptr_eq(&original, &snapshot));
            assert_eq!(original.uni_v2.reserve0, [u128::from(tip)]);
            assert!(Arc::ptr_eq(
                &snapshot,
                &store.active_snapshot(CHAIN).unwrap()
            ));
            assert_eq!(
                snapshot.uni_v2.reserve0.first(),
                Some(&u128::from(ancestor))
            );
            assert_eq!(snapshot.header.block_number, tip);
            assert_eq!(snapshot.header.block_hash.to_b256(), hash(tip, ancestor));
            continue;
        }

        let error = result.unwrap_err();
        assert!(
            matches!(error, IndexerError::DeepReorgBeyondJournal { .. }),
            "{error}"
        );
        assert_eq!(error.diag_code(), DiagCode::E7003);
        let latest = store.journal().latest_block(CHAIN).unwrap().unwrap();
        assert_eq!(latest.block_hash.to_b256(), hash(tip, u64::MAX));
        // `hpm index` answers this error by resetting the chain and hydrating it again.
        store.reset_chain_state_for_rehydrate(CHAIN).unwrap();
        assert_eq!(oldest(&store, tip).unwrap(), None);
        let _ = store
            .publish_snapshot(CHAIN, snapshot_at(ancestor).unwrap())
            .unwrap();
        let report = engine.sync_to_head(CHAIN).await.unwrap();
        assert_eq!(
            report.snapshot.header.block_hash.to_b256(),
            hash(tip, ancestor)
        );
    }
}

#[tokio::test]
async fn two_deepest_reorgs_back_to_back_recover() {
    let depth = DeltaSyncConfig::default().max_reorg_depth;
    let tip = START + 400;
    let dir = TempDir::new().unwrap();
    let store = pruned_store(dir.path(), tip).unwrap();
    for ancestor in [tip - depth, tip - 2 * depth] {
        // The node's head is the ancestor itself, so the chain does not regrow in between.
        let node = forked_node(ancestor, ancestor).await.unwrap();
        let engine = DeltaSyncEngine::new(&node, &store, config(depth));
        let report = engine.sync_to_head(CHAIN).await.unwrap();
        assert_eq!(report.blocks_applied, 0);
        assert_eq!(
            report.reorg_recovery.unwrap().common_ancestor_block,
            ancestor
        );
        assert!(Arc::ptr_eq(
            &report.snapshot,
            &store.active_snapshot(CHAIN).unwrap()
        ));
        assert_eq!(report.snapshot.header.block_number, ancestor);
        assert_eq!(
            report.snapshot.uni_v2.reserve0.first(),
            Some(&u128::from(ancestor))
        );
    }
}

#[tokio::test]
async fn an_engine_with_a_deeper_search_widens_the_window() {
    let tip = START + 300;
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).unwrap();
    let _ = store
        .publish_snapshot(CHAIN, snapshot_at(START).unwrap())
        .unwrap();
    append(&store, START, tip).unwrap();
    let node = forked_node(tip, u64::MAX).await.unwrap();
    for depth in [200, DeltaSyncConfig::default().max_reorg_depth] {
        let engine = DeltaSyncEngine::new(&node, &store, config(depth));
        let _ = engine.sync_to_head(CHAIN).await.unwrap();
    }
    append(&store, tip + 1, tip + 500).unwrap();
    let _ = store
        .publish_snapshot(CHAIN, snapshot_at(tip + 500).unwrap())
        .unwrap();
    append(&store, tip + 501, tip + 501).unwrap();
    assert_eq!(
        oldest(&store, tip + 501).unwrap(),
        Some(tip + 501 - 2 * (200 + 63))
    );
}

#[test]
fn recovery_replays_only_onto_a_snapshot_the_journal_still_reaches() {
    let tip = START + 400;
    let dir = TempDir::new().unwrap();
    drop(pruned_store(dir.path(), tip).unwrap());

    // A reopened store knows its on-disk snapshot, so pruning goes on without a new one.
    let store = open(dir.path()).unwrap();
    append(&store, tip + 1, tip + 20).unwrap();
    assert_eq!(oldest(&store, tip + 20).unwrap(), Some(tip + 20 - WINDOW));
    drop(store);
    let store = open(dir.path()).unwrap();
    let active = store.active_snapshot(CHAIN).unwrap();
    assert_eq!(active.header.block_number, tip + 20);
    assert_eq!(
        active.uni_v2.reserve0.first(),
        Some(&u128::from(tip + 20)),
        "the 20 blocks ahead of the snapshot are replayed"
    );
    drop(store);

    // Someone restores a snapshot file from before the window: opening refuses it.
    let latest = dir.path().join(format!(
        "snapshots/latest-chain-{}.rkyv",
        CHAIN.chain_id().0
    ));
    snapshot_at(START + 10)
        .unwrap()
        .write_rkyv_file(&latest)
        .unwrap();
    assert!(matches!(
        IndexerStore::open(dir.path()),
        Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(_)))
    ));
    let store = IndexerStore::open_resetting_chain(dir.path(), CHAIN).unwrap();
    assert!(store.active_snapshot(CHAIN).is_none());
}

fn rollback_one(store: &IndexerStore, tip: u64) -> Result<JournalGeneration, PoolStateError> {
    let (pin, _) = store.journal().rollback_snapshot_to_block(
        CHAIN,
        &mut snapshot_at(tip)?,
        tip - 1,
        B256Bytes::from(hash(tip - 1, u64::MAX)),
        store.snapshot_dir(),
    )?;
    Ok(pin)
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_requires_four_backups_free_of_publishers() {
    let dir = TempDir::new().unwrap();
    let tip = START + 400;
    let store = pruned_store(dir.path(), tip).unwrap();
    let generation = |n: u64| {
        store
            .snapshot_dir()
            .join(format!("snapshot-chain-8453-gen-{n}.rkyv"))
    };
    for n in 0..6 {
        rollback_one(&store, tip - n).unwrap();
    }
    // Generation 2 would be the fourth backup. A publisher is about to
    // replace it, so generation 1 is still needed.
    let writer = std::fs::File::open(generation(2)).unwrap();
    writer.try_lock().unwrap();
    let active = store
        .reconcile_snapshot_with_journal(CHAIN)
        .unwrap()
        .unwrap();
    assert_eq!(active.header.block_number, tip - 6);
    assert!((1..=6).all(|n| generation(n).is_file()));
    drop(writer);

    // A concurrent reader is compatible with keeping generation 2.
    let reader = std::fs::File::open(generation(2)).unwrap();
    reader.try_lock_shared().unwrap();
    append(&store, tip - 5, tip - 5).unwrap();
    let active = store
        .reconcile_snapshot_with_journal(CHAIN)
        .unwrap()
        .unwrap();
    assert_eq!(active.header.block_number, tip - 5);
    assert!(!generation(1).exists());
    assert!((2..=6).all(|n| generation(n).is_file()));
}

#[test]
fn reconciliation_and_replay_bound_both_snapshot_histories() {
    let dir = TempDir::new().unwrap();
    let tip = START + 400;
    let store = pruned_store(dir.path(), tip).unwrap();
    let snapshots = store.snapshot_dir().to_owned();
    let count = |prefix: &str| {
        std::fs::read_dir(&snapshots)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(prefix)
            })
            .count()
    };
    // Public paths remain available, including when internal recovery later
    // crosses the same blocks. Exercise a large directory
    // before the first rollback, then cross the direct lookup limit.
    let mut published = Vec::new();
    for block in tip - 255..=tip {
        let snapshot = snapshot_at(block).unwrap();
        let bytes = snapshot.to_rkyv_bytes().unwrap();
        let (_, path) = store.publish_snapshot(CHAIN, snapshot).unwrap();
        published.push((path, bytes));
    }
    let versioned = count("chain-8453-block-");
    assert_eq!(versioned, 257);
    for n in 0..17 {
        let pin = rollback_one(&store, tip - n).unwrap();
        let active = store
            .reconcile_snapshot_with_journal(CHAIN)
            .unwrap()
            .unwrap();
        assert_eq!(active.header.block_number, tip - n - 1);
        assert!(snapshots.join(pin.snapshot_file).is_file());
        if n == 15 || n == 16 {
            let retained = snapshots.join(format!("snapshot-chain-8453-gen-{}.rkyv", n - 3));
            let expired = snapshots.join(format!("snapshot-chain-8453-gen-{}.rkyv", n - 4));
            assert!(retained.is_file());
            assert_eq!(expired.is_file(), !cfg!(unix));
        }
    }
    assert_eq!(
        count("snapshot-chain-8453-gen-"),
        if cfg!(unix) { 5 } else { 17 }
    );
    assert_eq!(count("chain-8453-block-"), versioned);
    drop(store);

    // Each open store commits one more block. The next open replays it onto latest.
    for block in (tip - 16)..=tip {
        let store = open(dir.path()).unwrap();
        let active = store.active_snapshot(CHAIN).unwrap();
        assert_eq!(active.header.block_number, block - 1);
        assert_eq!(active.uni_v2.reserve0, [u128::from(block - 1)]);
        append(&store, block, block).unwrap();
    }
    let reopened = open(dir.path()).unwrap();
    let active = reopened.active_snapshot(CHAIN).unwrap();
    assert_eq!(active.header.block_number, tip);
    assert_eq!(active.uni_v2.reserve0, [u128::from(tip)]);
    assert_eq!(count("chain-8453-block-"), versioned);
    for (path, bytes) in published {
        assert_eq!(std::fs::read(path).unwrap(), bytes.as_slice());
    }
}

#[test]
fn recovery_keeps_four_verified_backups_across_large_directory_scan_limits() {
    let dir = TempDir::new().unwrap();
    let tip = START + 400;
    let store = pruned_store(dir.path(), tip).unwrap();
    let snapshots = store.snapshot_dir();
    let generation = |n: u64| snapshots.join(format!("snapshot-chain-8453-gen-{n}.rkyv"));
    // A large directory with unrelated entries must never make a partial scan
    // sufficient to prune. Include a gap and an unowned file among the newest.
    for n in 0..512 {
        std::fs::write(snapshots.join(format!("unrelated-{n}")), []).unwrap();
    }
    for n in 0..33 {
        let pin = rollback_one(&store, tip - n).unwrap();
        if n == 16 {
            std::fs::remove_file(generation(15)).unwrap();
            let replacement = snapshots.join("unrelated-0");
            std::fs::write(&replacement, b"replacement").unwrap();
            std::fs::rename(replacement, generation(14)).unwrap();
        }
        let active = store
            .reconcile_snapshot_with_journal(CHAIN)
            .unwrap()
            .unwrap();
        assert_eq!(active.header.block_number, tip - n - 1);
        assert!(snapshots.join(pin.snapshot_file).is_file());
        if n == 16 || n == 17 {
            assert!(generation(12).is_file());
            assert!(!generation(15).exists());
        }
        if n == 18 {
            assert_eq!(generation(12).exists(), !cfg!(unix));
        }
        if n == 31 || n == 32 {
            assert!(generation(n - 3).is_file());
            assert_eq!(generation(n - 4).exists(), !cfg!(unix));
        }
    }
    assert_eq!(std::fs::read(generation(14)).unwrap(), b"replacement");
    assert!(snapshots.join("unrelated-511").is_file());
}

#[test]
fn snapshot_temp_collisions_preserve_unowned_files() {
    // An isolated process makes both writers' process-local filename sequences deterministic.
    const CHILD: &str = "HPM_TEST_SNAPSHOT_COLLISIONS";
    if std::env::var_os(CHILD).is_none() {
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "snapshot_temp_collisions_preserve_unowned_files",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).unwrap();
    append(&store, START, START + 1).unwrap();
    let snapshots = store.snapshot_dir();
    let pid = std::process::id();
    let hex = format!("{:x}", hash(START, u64::MAX));
    let previous = [
        snapshots.join(format!(".snapshot-chain-8453-gen-1.rkyv.tmp.{pid}.0")),
        snapshots.join(format!(
            ".chain-8453-block-{START}-{hex:.16}.rkyv.tmp.{pid}.0"
        )),
        snapshots.join(format!(".latest-chain-8453.rkyv.link.{pid}.1")),
    ];
    for path in &previous {
        std::fs::write(path, b"previous run").unwrap();
    }

    assert!(
        matches!(rollback_one(&store, START + 1), Err(PoolStateError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists)
    );
    assert!(store.journal().current_generation(CHAIN).unwrap().is_none());
    assert_eq!(
        store
            .journal()
            .latest_block(CHAIN)
            .unwrap()
            .unwrap()
            .block_number,
        START + 1
    );
    assert_eq!(rollback_one(&store, START + 1).unwrap().generation, 1);

    let publish = || store.publish_snapshot(CHAIN, snapshot_at(START).unwrap());
    assert!(
        matches!(publish(), Err(IndexerError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists)
    );
    // The hard-link collision must leave the competing file alone and use the copy fallback.
    let (active, versioned) = publish().unwrap();
    let latest =
        IndexerStore::load_snapshot_file(&snapshots.join("latest-chain-8453.rkyv")).unwrap();
    assert_eq!(latest.header, active.header);
    let survivors = previous
        .iter()
        .filter(|path| std::fs::read(path).is_ok_and(|bytes| bytes == b"previous run"))
        .count();
    assert_eq!(survivors, previous.len());

    // A failed versioned rename must clean up only the temporary inode we created.
    let link = snapshots.join(format!(".latest-chain-8453.rkyv.link.{pid}.2"));
    std::fs::write(&link, b"previous run").unwrap();
    std::fs::remove_file(&versioned).unwrap();
    std::fs::create_dir(versioned).unwrap();
    assert!(matches!(publish(), Err(IndexerError::Io(_))));
    assert_eq!(std::fs::read(link).unwrap(), b"previous run");
    let own = snapshots.join(format!(
        ".chain-8453-block-{START}-{hex:.16}.rkyv.tmp.{pid}.2"
    ));
    assert!(!own.exists());
}

/// Die with an older latest file on disk and one more generation renamed but uncommitted.
#[test]
fn rollback_crash_child() {
    let Some(dir) = std::env::var_os(CRASH_DIR) else {
        return;
    };
    let store = open(Path::new(&dir)).unwrap();
    let tip = store.active_snapshot(CHAIN).unwrap().header.block_number;
    let pin = rollback_one(&store, tip).unwrap();
    assert_eq!(pin.generation, 13);
    let pending = store.snapshot_dir().join("snapshot-chain-8453-gen-14.rkyv");
    #[cfg(unix)]
    {
        // Allow rename but deny the subsequent directory sync inside the real rollback.
        set_mode(store.snapshot_dir(), NO_SYNC).unwrap();
        if std::fs::File::open(store.snapshot_dir()).is_err() {
            let failed = rollback_one(&store, tip - 1);
            assert!(matches!(failed, Err(PoolStateError::Io(_))));
            assert!(pending.is_file());
        }
        set_mode(store.snapshot_dir(), 0o700).unwrap();
    }
    // On platforms where permissions cannot force the failure, stage the same orphan.
    if !pending.exists() {
        snapshot_at(tip - 2)
            .unwrap()
            .write_rkyv_file(&pending)
            .unwrap();
    }
    assert_eq!(
        store.journal().current_generation(CHAIN).unwrap(),
        Some(pin)
    );
    println!("rollback committed");
    loop {
        std::thread::park();
    }
}

#[tokio::test]
async fn rollback_history_protects_recovery_and_future_files_across_restart() {
    let dir = TempDir::new().unwrap();
    let tip = START + 400;
    let store = pruned_store(dir.path(), tip).unwrap();
    let snapshots = store.snapshot_dir().to_owned();
    let generation = |n: u64| snapshots.join(format!("snapshot-chain-8453-gen-{n}.rkyv"));
    let untouched = [
        "snapshot-chain-1-gen-1.rkyv",
        "snapshot-chain-8453-gen-0.rkyv",
        "snapshot-chain-8453-gen-01.rkyv",
        "snapshot-chain-8453-gen-+1.rkyv",
        "snapshot-chain-8453-gen-18446744073709551616.rkyv",
        "snapshot-chain-8453-gen-1.RKYV",
        "snapshot-chain-8453-gen-1.rkyv.tmp",
        "snapshot-chain-8453-gen-1-copy.rkyv",
        "chain-8453-block-1-backup.rkyv",
        "chain-8453-block-1-aaaaaaaaaaaaaaaa.RKYV",
    ];
    for name in untouched {
        std::fs::write(snapshots.join(name), b"untouched").unwrap();
    }
    // A file can become visible before its journal commit.
    snapshot_at(tip - 1)
        .unwrap()
        .write_rkyv_file(&generation(13))
        .unwrap();
    for n in 1..=12 {
        let node = forked_node(tip - n, tip - n).await.unwrap();
        let engine = DeltaSyncEngine::new(&node, &store, config(16));
        let report = engine.sync_to_head(CHAIN).await.unwrap();
        let pin = report.reorg_recovery.unwrap().generation;
        assert_eq!(pin.generation, n);
        assert_eq!(
            IndexerStore::load_snapshot_file(&generation(n))
                .unwrap()
                .header,
            report.snapshot.header
        );
        assert!(generation(13).is_file());
        #[cfg(unix)]
        if n == 8 {
            assert!(!generation(1).exists());
            std::fs::create_dir(generation(1)).unwrap();
            std::os::unix::fs::symlink(generation(13), generation(2)).unwrap();
        }
    }
    #[cfg(unix)]
    {
        assert!(generation(1).is_dir());
        assert!(generation(2).is_symlink());
        for n in 3..=12 {
            assert_eq!(generation(n).is_file(), n >= 8, "generation {n}");
        }
    }
    #[cfg(not(unix))]
    assert!((1..=12).all(|n| generation(n).is_file()));
    for name in untouched {
        assert_eq!(std::fs::read(snapshots.join(name)).unwrap(), b"untouched");
    }
    // The block-versioned history still keeps the four highest unpinned blocks
    // independently of the newly published and still-active versions.
    let versioned = |block| {
        let hex = format!("{:x}", hash(block, u64::MAX));
        snapshots.join(format!("chain-8453-block-{block}-{hex:.16}.rkyv"))
    };
    for offset in 0..=12 {
        assert_eq!(
            versioned(tip - offset).is_file(),
            !(4..11).contains(&offset)
        );
    }
    let latest = snapshots.join("latest-chain-8453.rkyv");
    drop(store);

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "rollback_crash_child", "--nocapture"])
        .env(CRASH_DIR, dir.path())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(
        BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok)
            .any(|line| line.contains("rollback committed"))
    );
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());

    // Only generation 13 matches the journal. The stale latest is at 12, and 14 never committed.
    let reopened = open(dir.path()).unwrap();
    let expected = snapshot_at(tip - 13).unwrap();
    let active = reopened.active_snapshot(CHAIN).unwrap();
    assert_eq!(active.header, expected.header);
    assert_eq!(active.uni_v2.reserve0, expected.uni_v2.reserve0);
    assert!(
        generation(14).is_file(),
        "removed an uncommitted generation"
    );
    assert_eq!(
        IndexerStore::load_snapshot_file(&latest).unwrap().header,
        expected.header
    );
}

#[tokio::test]
async fn failed_latest_rename_keeps_rollback_history_until_a_successful_publish() {
    let dir = TempDir::new().unwrap();
    let tip = START + 400;
    let store = pruned_store(dir.path(), tip).unwrap();
    for n in 0..5 {
        rollback_one(&store, tip - n).unwrap();
    }
    drop(store);
    let store = open(dir.path()).unwrap();
    let snapshots = store.snapshot_dir().to_owned();
    let generation = |n: u64| snapshots.join(format!("snapshot-chain-8453-gen-{n}.rkyv"));
    let latest = snapshots.join("latest-chain-8453.rkyv");
    let stale = snapshots.join("saved-latest");
    // Force a real rename failure after the journal has committed generation 6.
    std::fs::rename(&latest, &stale).unwrap();
    std::fs::create_dir(&latest).unwrap();
    let node = forked_node(tip - 6, tip - 6).await.unwrap();
    let engine = DeltaSyncEngine::new(&node, &store, config(16));
    assert!(matches!(
        engine.sync_to_head(CHAIN).await,
        Err(IndexerError::Io(_) | IndexerError::PoolState(PoolStateError::Io(_)))
    ));
    let pin = store.journal().current_generation(CHAIN).unwrap().unwrap();
    assert_eq!(pin.generation, 6);
    assert!((1..=6).all(|n| generation(n).is_file()));
    drop(store);

    std::fs::remove_dir(&latest).unwrap();
    std::fs::rename(stale, &latest).unwrap();
    // Even an exact copy at the old name is a different file after a restore.
    let replacement = snapshots.join("restored-copy");
    std::fs::copy(generation(1), &replacement).unwrap();
    std::fs::rename(replacement, generation(1)).unwrap();
    let reopened = open(dir.path()).unwrap();
    let expected = snapshot_at(tip - 6).unwrap();
    assert_eq!(
        reopened.active_snapshot(CHAIN).unwrap().header,
        expected.header
    );
    assert_eq!(
        IndexerStore::load_snapshot_file(&latest).unwrap().header,
        expected.header
    );
    assert!(generation(1).is_file());
    let node = forked_node(tip - 7, tip - 7).await.unwrap();
    let engine = DeltaSyncEngine::new(&node, &reopened, config(16));
    let _ = engine.sync_to_head(CHAIN).await.unwrap();
    assert!(generation(1).is_file(), "removed the restored copy");
    assert_eq!(generation(2).is_file(), !cfg!(unix));
    assert!((3..=7).all(|n| generation(n).is_file()));
}

#[test]
fn a_restart_does_not_adopt_untracked_generations_for_cleanup() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).unwrap();
    let snapshots = store.snapshot_dir().to_owned();
    append(&store, START, START + 12).unwrap();
    drop(store);
    // Produce a legacy journal with a valid generation pin but no file identities.
    let plain = RedbJournal::open(&dir.path().join("index.redb")).unwrap();
    for tip in (START + 7..=START + 12).rev() {
        plain
            .rollback_snapshot_to_block(
                CHAIN,
                &mut snapshot_at(tip).unwrap(),
                tip - 1,
                B256Bytes::from(hash(tip - 1, u64::MAX)),
                &snapshots,
            )
            .unwrap();
    }
    drop(plain);
    let store = open(dir.path()).unwrap();
    assert_eq!(
        store.active_snapshot(CHAIN).unwrap().header.block_number,
        START + 6
    );
    for tip in (START + 1..=START + 6).rev() {
        rollback_one(&store, tip).unwrap();
    }
    drop(store);
    let store = open(dir.path()).unwrap();
    let mut scan = store
        .journal()
        .snapshot_cleanup(CHAIN, &snapshots)
        .unwrap()
        .unwrap();
    for n in 1..=12 {
        scan.consider(n);
    }
    scan.prune();
    for n in 1..=12 {
        let path = snapshots.join(format!("snapshot-chain-8453-gen-{n}.rkyv"));
        assert_eq!(path.exists(), !cfg!(unix) || n != 7, "generation {n}");
    }
}

#[test]
fn unknown_cleanup_table_cannot_authorize_deletion_or_block_recovery() {
    use redb::{ReadableDatabase, ReadableTable};

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("index.redb");
    let unknown = redb::TableDefinition::<u64, u64>::new("rollback_snapshot_files_v1");
    {
        let db = redb::Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(unknown).unwrap().insert(1, 123).unwrap();
        txn.commit().unwrap();
    }
    let store = open(dir.path()).unwrap();
    append(&store, START, START + 6).unwrap();
    for n in 0..6 {
        rollback_one(&store, START + 6 - n).unwrap();
    }
    drop(store);
    let store = open(dir.path()).unwrap();
    assert_eq!(
        store.active_snapshot(CHAIN).unwrap().header.block_number,
        START
    );
    let mut scan = store
        .journal()
        .snapshot_cleanup(CHAIN, store.snapshot_dir())
        .unwrap()
        .unwrap();
    for n in 1..=6 {
        scan.consider(n);
    }
    scan.prune();
    assert!(
        store
            .snapshot_dir()
            .join("snapshot-chain-8453-gen-1.rkyv")
            .is_file()
    );
    store.reset_chain_state_for_rehydrate(CHAIN).unwrap();
    drop(store);
    let db = redb::Database::open(path).unwrap();
    let table = db.begin_read().unwrap().open_table(unknown).unwrap();
    assert_eq!(table.get(1).unwrap().unwrap().value(), 123);
}

#[test]
fn unreadable_generation_metadata_skips_cleanup() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).unwrap();
    append(&store, START, START + 2).unwrap();
    let first = rollback_one(&store, START + 2).unwrap();
    let observed = rollback_one(&store, START + 1).unwrap();
    let snapshots = store.snapshot_dir().to_owned();
    drop(store);
    let path = dir.path().join("index.redb");
    {
        let db = redb::Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        let table = redb::TableDefinition::<u64, &[u8]>::new("generations");
        txn.open_table(table)
            .unwrap()
            .insert(CHAIN.chain_id().0, b"corrupt".as_slice())
            .unwrap();
        txn.commit().unwrap();
    }
    let journal = RedbJournal::open_with_snapshot_cleanup(&path, &snapshots).unwrap();
    assert!(journal.current_generation(CHAIN).is_err());
    assert!(journal.snapshot_cleanup(CHAIN, &snapshots).is_err());
    assert!(snapshots.join(first.snapshot_file).is_file());
    assert!(snapshots.join(observed.snapshot_file).is_file());
}

#[test]
fn a_replaced_snapshot_directory_invalidates_cleanup_even_if_pins_match() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).unwrap();
    let other = TempDir::new().unwrap();
    let second = open(other.path()).unwrap();
    for current in [&store, &second] {
        append(current, START, START + 6).unwrap();
        for n in 0..6 {
            rollback_one(current, START + 6 - n).unwrap();
        }
    }
    let journal = store.journal();
    let snapshots = store.snapshot_dir();
    assert_eq!(
        journal.current_generation(CHAIN).unwrap(),
        second.journal().current_generation(CHAIN).unwrap()
    );
    assert!(
        journal
            .snapshot_cleanup(CHAIN, second.snapshot_dir())
            .is_err()
    );
    let mut scan = journal.snapshot_cleanup(CHAIN, snapshots).unwrap().unwrap();
    for n in 1..=6 {
        scan.consider(n);
    }

    // The replacement is a real directory with the same filenames and valid headers.
    let original = dir.path().join("original");
    std::fs::rename(snapshots, &original).unwrap();
    std::fs::rename(second.snapshot_dir(), snapshots).unwrap();
    scan.prune();
    let oldest = "snapshot-chain-8453-gen-1.rkyv";
    assert!(
        snapshots.join(oldest).is_file(),
        "deleted from the replacement store"
    );
    assert!(original.join(oldest).is_file());
    #[cfg(unix)]
    assert!(journal.snapshot_cleanup(CHAIN, snapshots).is_err());

    std::fs::rename(snapshots, second.snapshot_dir()).unwrap();
    std::fs::rename(original, snapshots).unwrap();
    let mut fresh = journal.snapshot_cleanup(CHAIN, snapshots).unwrap().unwrap();
    for n in 1..=6 {
        fresh.consider(n);
    }
    fresh.prune();
    assert_eq!(snapshots.join(oldest).exists(), !cfg!(unix));
    assert!(second.snapshot_dir().join(oldest).is_file());
}

#[test]
fn cleanup_requires_an_explicit_directory_at_open() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("index.redb");
    let snapshots = dir.path().join("snapshots");
    let journal = RedbJournal::open_with_snapshot_cleanup(&path, &snapshots).unwrap();
    std::fs::create_dir(&snapshots).unwrap();
    assert!(!journal.can_prune_snapshots_in(&snapshots));
    drop(journal);
    let journal = RedbJournal::open(&path).unwrap();
    assert!(!journal.can_prune_snapshots_in(&snapshots));
    drop(journal);
    #[cfg(unix)]
    {
        let link = dir.path().join("alias");
        std::os::unix::fs::symlink(&snapshots, &link).unwrap();
        let journal = RedbJournal::open_with_snapshot_cleanup(&path, &link).unwrap();
        assert!(!journal.can_prune_snapshots_in(&link));
        assert!(!journal.can_prune_snapshots_in(&snapshots));
    }
}

#[test]
fn a_busy_writer_or_a_reset_invalidates_generation_cleanup() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).unwrap();
    let snapshots = store.snapshot_dir();
    let journal = store.journal();
    let tip = START + 10;
    let populate = || {
        append(&store, START, tip).unwrap();
        for n in 0..6 {
            rollback_one(&store, tip - n).unwrap();
        }
        journal.current_generation(CHAIN).unwrap().unwrap()
    };
    let scan = || {
        let mut scan = journal.snapshot_cleanup(CHAIN, snapshots).unwrap().unwrap();
        for n in 0..=8 {
            scan.consider(n);
        }
        scan
    };
    let old_pin = populate();
    let reused = snapshots.join("snapshot-chain-8453-gen-1.rkyv");
    let before_write = scan();
    let before_commit = scan();
    let before_reset = scan();
    let before_reuse = scan();

    // The old pin still matches, but the callback is inside an exclusive rollback.
    journal
        .rollback_snapshot_to_block_with_aux(
            CHAIN,
            &mut snapshot_at(tip - 6).unwrap(),
            tip - 7,
            B256Bytes::from(hash(tip - 7, u64::MAX)),
            snapshots,
            |_, _| {
                std::thread::scope(|scope| {
                    scope.spawn(|| before_write.prune());
                });
                assert!(reused.is_file());
                Ok(())
            },
        )
        .unwrap();
    before_commit.prune();
    assert!(reused.is_file(), "a changed pin invalidates the scan");

    store.reset_chain_state_for_rehydrate(CHAIN).unwrap();
    before_reset.prune();
    assert!(reused.is_file(), "no pin after reset");
    assert_eq!(
        populate(),
        old_pin,
        "recreate the exact generation, height and hash"
    );
    before_reuse.prune();
    assert!(
        reused.is_file(),
        "the old scan cannot delete the new generation 1"
    );

    let pinned = snapshots.join(&old_pin.snapshot_file);
    let moved = snapshots.join("missing-pin");
    std::fs::rename(&pinned, &moved).unwrap();
    scan().prune();
    assert!(reused.is_file(), "missing pin must prevent cleanup");
    snapshot_at(tip).unwrap().write_rkyv_file(&pinned).unwrap();
    scan().prune();
    assert!(reused.is_file(), "the pinned header must match the journal");
    snapshot_at(tip - 6)
        .unwrap()
        .write_rkyv_file(&pinned)
        .unwrap();
    scan().prune();
    assert!(
        reused.is_file(),
        "a matching header alone cannot authorize cleanup"
    );
    std::fs::rename(moved, &pinned).unwrap();
    rollback_one(&store, tip - 6).unwrap();
    scan().prune();
    assert_eq!(reused.exists(), !cfg!(unix));
    assert!(pinned.is_file());
    drop(store);
    let reopened = open(dir.path()).unwrap();
    assert_eq!(
        reopened.active_snapshot(CHAIN).unwrap().header.block_number,
        tip - 7
    );
}

#[tokio::test]
async fn each_publication_drains_at_most_four_generations_even_after_restart() {
    let dir = TempDir::new().unwrap();
    let tip = START + 400;
    let store = pruned_store(dir.path(), tip).unwrap();
    // Simulate a backlog predating cleanup. A crash left the next generation uncommitted.
    for n in 0..16 {
        rollback_one(&store, tip - n).unwrap();
    }
    let generation = |n: u64| {
        dir.path()
            .join(format!("snapshots/snapshot-chain-8453-gen-{n}.rkyv"))
    };
    snapshot_at(START)
        .unwrap()
        .write_rkyv_file(&generation(25))
        .unwrap();
    drop(store);

    for (n, backlog) in [(17, 8), (18, 5), (19, 2), (20, 0), (21, 0)] {
        let store = open(dir.path()).unwrap();
        assert_eq!(
            store.active_snapshot(CHAIN).unwrap().header.block_number,
            tip - n + 1
        );
        let node = forked_node(tip - n, tip - n).await.unwrap();
        let engine = DeltaSyncEngine::new(&node, &store, config(16));
        let report = engine.sync_to_head(CHAIN).await.unwrap();
        assert_eq!(report.reorg_recovery.unwrap().generation.generation, n);
        for id in 1..=n {
            assert_eq!(
                generation(id).exists(),
                !cfg!(unix) || id <= backlog || id >= n - 4,
                "pass {n}, file {id}"
            );
        }
        assert!(generation(25).is_file());
    }
}

#[test]
fn uncertain_files_are_neither_unlinked_nor_counted_as_retained() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).unwrap();
    let tip = START + 12;
    append(&store, START, tip).unwrap();
    for n in 0..9 {
        rollback_one(&store, tip - n).unwrap();
    }
    let generation = |n: u64| {
        store
            .snapshot_dir()
            .join(format!("snapshot-chain-8453-gen-{n}.rkyv"))
    };
    let mut scan = store
        .journal()
        .snapshot_cleanup(CHAIN, store.snapshot_dir())
        .unwrap()
        .unwrap();
    for n in 1..=10 {
        scan.consider(n);
        scan.consider(n);
    }
    // A malformed newer file must not count toward the four retained generations.
    std::fs::write(generation(7), b"not a snapshot").unwrap();
    snapshot_on(OTHER_CHAIN, START)
        .unwrap()
        .write_rkyv_file(&generation(2))
        .unwrap();
    #[cfg(unix)]
    std::fs::hard_link(generation(3), dir.path().join("another-link")).unwrap();
    scan.prune();
    assert_eq!(std::fs::read(generation(7)).unwrap(), b"not a snapshot");
    assert_eq!(
        IndexerStore::load_snapshot_file(&generation(2))
            .unwrap()
            .header
            .chain_id,
        OTHER_CHAIN.chain_id().0
    );
    assert!(generation(3).exists());
    assert_eq!(generation(1).exists(), !cfg!(unix));
    for n in [4, 5, 6, 8, 9] {
        assert!(generation(n).is_file());
    }
}

/// A sync writes disk checkpoints as it goes but moves the in-memory snapshot only when it ends.
/// If it fails after more than a window of blocks, the same process still holds a snapshot whose
/// row is gone.
#[test]
fn a_retry_after_a_long_failed_sync_continues_from_the_disk_checkpoint() {
    let tip = START + 400;
    let dir = TempDir::new().unwrap();
    let store = pruned_store(dir.path(), tip).unwrap();
    append(&store, tip + 1, tip + 5).unwrap();
    let stale = || {
        store
            .set_active_snapshot_in_memory(CHAIN, snapshot_at(START).unwrap())
            .unwrap()
    };
    let _ = stale();
    let caught_up = store
        .reconcile_snapshot_with_journal(CHAIN)
        .unwrap()
        .unwrap();
    assert_eq!(caught_up.header.block_number, tip + 5);
    assert_eq!(
        caught_up.uni_v2.reserve0.first(),
        Some(&u128::from(tip + 5))
    );

    // A checkpoint file that is not on the journaled chain is no way out.
    let _ = stale();
    let mut orphan = snapshot_at(tip + 5).unwrap();
    orphan.header.block_hash = B256Bytes::from(hash(tip + 5, START));
    let latest = format!("snapshots/latest-chain-{}.rkyv", CHAIN.chain_id().0);
    orphan.write_rkyv_file(&dir.path().join(latest)).unwrap();
    assert!(matches!(
        store.reconcile_snapshot_with_journal(CHAIN),
        Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(_)))
    ));
}

const fn refused<T>(result: &Result<T, IndexerError>) -> bool {
    matches!(
        result,
        Err(IndexerError::PoolState(PoolStateError::JournalIntegrity(_)))
    )
}

#[test]
fn publishing_a_snapshot_the_journal_cannot_reach_is_refused() {
    let tip = START + 400;
    let dir = TempDir::new().unwrap();
    let store = pruned_store(dir.path(), tip).unwrap();
    let mut orphan = snapshot_at(tip).unwrap();
    orphan.header.block_hash = B256Bytes::from(hash(tip, START));
    assert!(refused(&store.publish_snapshot(CHAIN, orphan)));
    for block in [tip - WINDOW - 1, tip + 1] {
        assert!(refused(
            &store.publish_snapshot(CHAIN, snapshot_at(block).unwrap())
        ));
    }
    // The oldest kept row is still a valid base, and publishing it holds that row.
    let base = tip - WINDOW;
    let _ = store
        .publish_snapshot(CHAIN, snapshot_at(base).unwrap())
        .unwrap();
    append(&store, tip + 1, tip + 40).unwrap();
    assert_eq!(oldest(&store, tip + 40).unwrap(), Some(base));
    drop(store);
    let store = open(dir.path()).unwrap();
    let active = store.active_snapshot(CHAIN).unwrap();
    assert_eq!(active.header.block_number, tip + 40);
}

/// Every round races the append that expires a row against publishing a snapshot at that row.
/// Whichever wins, an accepted snapshot keeps its row.
#[test]
fn a_snapshot_published_during_an_append_keeps_its_row() {
    let first = START + 400;
    let dir = TempDir::new().unwrap();
    let store = pruned_store(dir.path(), first).unwrap();
    let mut accepted = 0;
    for tip in first..first + 60 {
        let base = tip - WINDOW;
        let snapshot = snapshot_at(base).unwrap();
        // Both sides take milliseconds of file syncs; vary which one gets there first.
        let delay = |micros| std::thread::sleep(std::time::Duration::from_micros(micros));
        let late = (tip % 10) * 400;
        let gate = Barrier::new(3);
        let published = std::thread::scope(|scope| {
            let append = scope.spawn(|| {
                gate.wait();
                delay(late);
                append(&store, tip + 1, tip + 1)
            });
            let publish = scope.spawn(|| {
                gate.wait();
                delay(2_000);
                store.publish_snapshot(CHAIN, snapshot)
            });
            // Readers and in-memory publication take the same locks; none of this may deadlock.
            let _ = scope.spawn(|| {
                gate.wait();
                store.set_active_snapshot_in_memory(CHAIN, snapshot_at(tip)?)
            });
            append.join().unwrap().unwrap();
            publish.join().unwrap()
        });
        let kept = store.journal().block_header(CHAIN, base).unwrap().is_some();
        if published.is_ok() {
            assert!(kept, "row {base} is gone but its snapshot was accepted");
            accepted += 1;
        } else {
            assert!(refused(&published) && !kept);
        }
        // Release the row for the next round.
        let _ = store
            .publish_snapshot(CHAIN, snapshot_at(tip + 1).unwrap())
            .unwrap();
    }
    println!("{accepted} of 60 snapshots won the race");
    drop(store);
    assert!(IndexerStore::open(dir.path()).is_ok());
}

/// A directory that can be searched and written but not opened cannot be synced either, so this
/// is a real sync failure. Root ignores the mode: callers skip if the directory still opens.
#[cfg(unix)]
const NO_SYNC: u32 = 0o300;

#[cfg(unix)]
fn set_mode(dir: &Path, mode: u32) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
}

/// The rename may have happened although the publish failed, so either file can be on disk.
#[cfg(unix)]
#[test]
fn a_publish_whose_directory_sync_failed_keeps_the_rows_of_both_snapshots() {
    let tip = START + 400;
    let base = tip - WINDOW;
    let dir = TempDir::new().unwrap();
    let store = pruned_store(dir.path(), tip).unwrap();
    let snapshots = dir.path().join("snapshots");
    set_mode(&snapshots, NO_SYNC).unwrap();
    if std::fs::File::open(&snapshots).is_ok() {
        return;
    }
    let result = store.publish_snapshot(CHAIN, snapshot_at(base).unwrap());
    set_mode(&snapshots, 0o700).unwrap();
    assert!(matches!(result, Err(IndexerError::Io(_))));
    append(&store, tip + 1, tip + 40).unwrap();
    drop(store);
    let store = open(dir.path()).unwrap();
    let active = store.active_snapshot(CHAIN).unwrap();
    assert_eq!(active.header.block_number, tip + 40);
}

/// An earlier process may have died between renaming the snapshot and syncing its directory.
#[cfg(unix)]
#[test]
fn opening_syncs_the_snapshot_directory_before_trusting_the_file() {
    let tip = START + 400;
    let dir = TempDir::new().unwrap();
    drop(pruned_store(dir.path(), tip).unwrap());
    let snapshots = dir.path().join("snapshots");
    set_mode(&snapshots, NO_SYNC).unwrap();
    if std::fs::File::open(&snapshots).is_ok() {
        return;
    }
    let opened = IndexerStore::open(dir.path());
    set_mode(&snapshots, 0o700).unwrap();
    assert!(matches!(opened, Err(IndexerError::Io(_))));
}

#[test]
fn a_hole_inside_the_kept_rows_is_not_mistaken_for_pruning() {
    let tip = START + 400;
    let hole = tip - 100;
    let dir = TempDir::new().unwrap();
    let store = pruned_store(dir.path(), tip).unwrap();
    append(&store, tip + 1, tip + 5).unwrap();
    drop(store);
    {
        let table = redb::TableDefinition::<(u64, u64), &[u8]>::new("blocks");
        let db = redb::Database::open(dir.path().join("index.redb")).unwrap();
        let txn = db.begin_write().unwrap();
        let key = (CHAIN.chain_id().0, hole);
        let removed = txn
            .open_table(table)
            .unwrap()
            .remove(key)
            .unwrap()
            .is_some();
        assert!(removed);
        txn.commit().unwrap();
    }
    // Leaves the checkpoint at `tip`, above the hole, so opening does not read past it.
    let store = open(dir.path()).unwrap();
    append(&store, tip + 6, tip + 7).unwrap();
    let _ = store
        .set_active_snapshot_in_memory(CHAIN, snapshot_at(hole).unwrap())
        .unwrap();
    assert!(refused(&store.reconcile_snapshot_with_journal(CHAIN)));
}

#[tokio::test]
async fn each_chain_prunes_to_its_own_configured_depth_and_not_before_it_is_known() {
    let tip = START + 600;
    let dir = TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let chains = [CHAIN, OTHER_CHAIN];
    for chain in chains {
        let publish = |block| store.publish_snapshot(chain, snapshot_on(chain, block).unwrap());
        let _ = publish(START).unwrap();
        append_on(&store, chain, START, tip - 1).unwrap();
        let _ = publish(tip - 1).unwrap();
        append_on(&store, chain, tip, tip).unwrap();
        let _ = publish(tip).unwrap();
        // No engine has named a depth yet.
        assert_eq!(oldest_on(&store, chain, tip).unwrap(), Some(START));
    }
    let node = forked_node(tip, u64::MAX).await.unwrap();
    for (chain, depth) in [(CHAIN, 8), (OTHER_CHAIN, 150)] {
        let engine = DeltaSyncEngine::new(&node, &store, config(depth));
        let _ = engine.sync_to_head(chain).await.unwrap();
    }
    for (chain, kept) in [(CHAIN, 142), (OTHER_CHAIN, 426)] {
        append_on(&store, chain, tip + 1, tip + 1).unwrap();
        let first = oldest_on(&store, chain, tip + 1).unwrap();
        assert_eq!(first, Some(tip + 1 - kept));
    }
}

/// The process killed by [`kill_9_with_the_snapshot_far_behind_replays_every_block`]; a no-op in
/// the suite itself.
#[test]
fn store_crash_child() {
    let Some(dir) = std::env::var_os(CRASH_DIR) else {
        return;
    };
    let store = open(Path::new(&dir)).unwrap();
    let mut tip = START;
    loop {
        append(&store, tip + 1, tip + 16).unwrap();
        tip += 16;
        println!("tip {tip}");
    }
}

#[test]
fn kill_9_with_the_snapshot_far_behind_replays_every_block() {
    let dir = TempDir::new().unwrap();
    {
        let store = open(dir.path()).unwrap();
        let _ = store
            .publish_snapshot(CHAIN, snapshot_at(START).unwrap())
            .unwrap();
        append(&store, START, START).unwrap();
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "store_crash_child", "--nocapture"])
        .env(CRASH_DIR, dir.path())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // Well past the window, with no snapshot written since `START`.
    let acknowledged = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| line.rsplit_once("tip ")?.1.parse::<u64>().ok())
        .find(|tip| *tip > START + 2 * WINDOW)
        .unwrap();
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success(), "the child must be killed");

    let store = open(dir.path()).unwrap();
    let active = store.active_snapshot(CHAIN).unwrap();
    let tip = active.header.block_number;
    assert!(tip >= acknowledged, "a committed append is lost");
    assert_eq!(active.uni_v2.reserve0.first(), Some(&u128::from(tip)));
    assert_eq!(oldest(&store, tip).unwrap(), Some(START));

    // Opening published a fresh snapshot, so the next append may prune.
    append(&store, tip + 1, tip + 1).unwrap();
    assert_eq!(oldest(&store, tip + 1).unwrap(), Some(tip + 1 - WINDOW));
}
