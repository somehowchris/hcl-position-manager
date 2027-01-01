//! Loopback catch-up fixture. Array replies deliberately arrive in reverse request order.

use super::*;
use hpm_rpc::RpcError;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Served,
    Dropped,
    TooLarge,
}

#[derive(Clone, Copy)]
pub(super) enum Overflow {
    Declared,
    Streamed,
}

impl Overflow {
    pub(super) async fn send(self, stream: &mut tokio::net::TcpStream) {
        let head = match self {
            Self::Declared => {
                "HTTP/1.1 200 OK\r\nContent-Length: 8388609\r\nConnection: close\r\n\r\n"
            }
            Self::Streamed => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
        };
        let _ = stream.write_all(head.as_bytes()).await;
        if matches!(self, Self::Streamed) {
            // No Content-Length. Cross the limit without building a giant fixture.
            for _ in 0..1_025 {
                if stream.write_all(&[b' '; 8192]).await.is_err() {
                    break;
                }
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Gateway {
    posts: Vec<usize>,
    delay: Duration,
    drop_at: Option<u64>,
    trace: Option<BTreeMap<u64, Vec<Outcome>>>,
    drop_after: Option<usize>,
    max_batch: Option<usize>,
    transactions: usize,
    sparse_until: u64,
    batch_errors: BTreeMap<u64, (i64, &'static str)>,
    omit: Option<u64>,
    duplicate: bool,
    pub(super) overflow: Option<Overflow>,
    pub(super) streamed_tail: Option<&'static str>,
}

impl Gateway {
    pub(super) fn accept(&mut self, request: &Value) -> (Duration, bool, bool) {
        let array = request.as_array();
        self.posts.push(array.map_or(1, Vec::len));
        let calls = array.map_or_else(|| std::slice::from_ref(request), Vec::as_slice);
        let drop_reply = self.drop_at.is_some_and(|n| Self::height(&calls[0]) == n);
        if drop_reply {
            self.drop_at = None;
        }
        let drop_reply = drop_reply || self.drop_after.is_some_and(|n| self.posts.len() > n);
        let too_large = array.is_some_and(|items| self.max_batch.is_some_and(|n| items.len() > n));
        if let Some(trace) = &mut self.trace {
            for call in calls {
                trace
                    .entry(Self::height(call))
                    .or_default()
                    .push(if drop_reply {
                        Outcome::Dropped
                    } else if too_large {
                        Outcome::TooLarge
                    } else {
                        Outcome::Served
                    });
            }
        }
        (self.delay, drop_reply, too_large)
    }

    fn height(call: &Value) -> u64 {
        let tag = call["params"][0].as_str().unwrap();
        u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap()
    }
}

// The allocation scanner reads this fixture separately from its test-only parent.
#[cfg(test)]
impl TestRpc {
    pub(super) fn reply(&self, request: &Value) -> Value {
        if let Some(items) = request.as_array() {
            let replies = items.iter().rev().filter_map(|item| {
                let height = Gateway::height(item);
                if self.gateway.omit == Some(height) {
                    return None;
                }
                if let Some((code, message)) = self.gateway.batch_errors.get(&height) {
                    let error = json!({"code":code,"message":message});
                    return Some(json!({"jsonrpc":"2.0", "id":item["id"], "error":error}));
                }
                Some(self.reply(item))
            });
            let mut replies: Vec<_> = replies.collect();
            if self.gateway.duplicate {
                replies.push(replies.last().unwrap().clone());
            }
            return Value::Array(replies);
        }
        let method = request["method"].as_str().unwrap();
        let params = request["params"].as_array().unwrap();
        let id = &request["id"];
        let mut result = self.respond(method, params);
        if method == "eth_getBlockByNumber" {
            if let Some(block) = result.as_mut()
                && self.gateway.transactions != 0
            {
                let height = Gateway::height(request);
                let count = if height <= self.gateway.sparse_until {
                    4
                } else {
                    self.gateway.transactions
                };
                block["transactions"] = Value::Array(
                    (0..count)
                        .map(|index| {
                            let seed = (u128::from(height) << 64) | u128::try_from(index).unwrap();
                            json!(keccak256(seed.to_be_bytes()))
                        })
                        .collect(),
                );
            }
        } else if result.is_none() {
            return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":method}});
        }
        json!({"jsonrpc":"2.0","id":id,"result":result})
    }
}

#[cfg(test)]
fn chain(blocks: u64) -> (TestRpc, TestBlock, B256) {
    let base = TestBlock {
        number: 1_000,
        hash: keccak256(b"start"),
        parent_hash: keccak256(b"prev"),
        timestamp: 1_750_000_000,
    };
    let mut rpc = TestRpc::default();
    rpc.put_block(base.clone());
    let mut parent_hash = base.hash;
    for step in 1..=blocks {
        let hash = keccak256(step.to_be_bytes());
        rpc.put_block(TestBlock {
            number: base.number + step,
            hash,
            parent_hash,
            timestamp: base.timestamp + 2 * step,
        });
        parent_hash = hash;
    }
    (rpc, base, parent_hash)
}

#[tokio::test]
#[ignore = "manual end-to-end loopback timing, including journal commits and snapshot publication"]
async fn catchup_probe() {
    let setting =
        |key: &str, default: u64| std::env::var(key).map_or(default, |v| v.parse().unwrap());
    let n = setting("HPM_PROBE_BLOCKS", 1_600);
    let ms = setting("HPM_PROBE_MS", 75);
    let (mut rpc, base, tip) = chain(n);
    rpc.gateway.delay = Duration::from_millis(ms);
    rpc.gateway.drop_at = (setting("HPM_PROBE_DROP", 0) != 0).then_some(base.number + 1);
    rpc.gateway.transactions = usize::try_from(setting("HPM_PROBE_TXS", 0)).unwrap();
    rpc.gateway.sparse_until = base.number + setting("HPM_PROBE_SPARSE", 0);
    rpc.gateway.max_batch = std::env::var("HPM_PROBE_LIMIT")
        .ok()
        .map(|v| v.parse().unwrap());
    for step in (16..n).step_by(16).chain([n]) {
        let r0 = U112::from(10_000_000u64 + step * 1_000);
        let r1 = U112::from(10_000_000u64 - step * 500);
        rpc.logs.push(TestLog {
            block_number: base.number + step,
            block_hash: keccak256(step.to_be_bytes()),
            tx_index: 0,
            log_index: 0,
            address: P_V2,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: (r0, r1).abi_encode(),
        });
    }
    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&shared)).await;
    let (full, _) = build_five_family_snapshot(&base);
    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let csr = PoolGraphCsr::build(
        2,
        &[&[TokenId(0), TokenId(1)]],
        vec![PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: 0,
        }],
    )
    .unwrap();
    let bits = PoolBitmaps::from_csr(&csr);
    let mut snap = PoolSnapshot::new(full.header, full.tokens[..2].to_vec(), csr, bits);
    snap.uni_v2 = full.uni_v2;
    snap.set_venue_meta(full.venue_meta[..1].to_vec()).unwrap();
    snap.validate_invariants().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    store.publish_snapshot(Chain::Base, snap).unwrap();
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
        .with_watched_factories(vec![WatchedFactory {
            address: FACTORY_V2,
            pool_kind: PoolKindTag::UniV2,
        }]);
    let start = Instant::now();
    let report = engine
        .sync_to_block(Chain::Base, base.number + n)
        .await
        .unwrap();
    let elapsed = start.elapsed();
    let rpc = shared.read();
    assert_eq!(rpc.gateway.drop_at, None);
    assert_eq!(report.blocks_applied, usize::try_from(n).unwrap());
    assert_eq!(report.logs_processed, rpc.logs.len());
    assert_eq!(report.uni_v2_updates, rpc.logs.len());
    assert_eq!(
        report.snapshot.uni_v2.reserve0[0],
        u128::from(10_000_000u64 + n * 1_000)
    );
    assert_eq!(report.snapshot.header.block_hash.to_b256(), tip);
    let digest = blake3::hash(report.snapshot.to_rkyv_bytes().unwrap().as_slice());
    let posts = &rpc.gateway.posts;
    eprintln!(
        "PROBE n={n} ms={ms} us={} posts={} items={} result={digest}",
        elapsed.as_micros(),
        posts.len(),
        posts.iter().sum::<usize>()
    );
}

#[tokio::test]
async fn queued_tip_checks_require_a_fresh_successful_header() {
    let (rpc, base, _) = chain(0);
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let dir = tempfile::TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let (snap, _) = build_five_family_snapshot(&base);
    let active = store
        .set_active_snapshot_in_memory(Chain::Base, snap)
        .unwrap();
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());

    // The other callers enter after the first RPC starts. They need one
    // additional check, even with a successful result from the first caller.
    let sync = || Box::pin(engine.sync_to_block(Chain::Base, base.number));
    let results = tokio::join!(biased; sync(), sync(), sync(), sync());
    for result in <[_; 4]>::from(results) {
        let report = result.unwrap();
        assert!(Arc::ptr_eq(&active, &report.snapshot));
        assert_eq!(report.blocks_applied, 0);
        assert_eq!(report.synced_to_block, base.number);
        assert_eq!(report.reorg_recovery, None);
    }
    assert_eq!(rpc.read().gateway.posts, [1, 1]);

    // A later poll must detect a reorg, and errors are never shared.
    rpc.write().put_block(TestBlock {
        hash: keccak256(b"fork"),
        ..base.clone()
    });
    let results = tokio::join!(sync(), sync(), sync());
    for result in <[_; 3]>::from(results) {
        assert!(matches!(
            result,
            Err(IndexerError::DeepReorgBeyondJournal { .. })
        ));
    }
    assert_eq!(rpc.read().gateway.posts.len(), 8);
}

#[tokio::test]
async fn cancelled_tip_check_cannot_pass_an_earlier_success_to_a_waiter() {
    use std::task::{Context, Waker};

    let (rpc, base, _) = chain(0);
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let dir = tempfile::TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let (snap, _) = build_five_family_snapshot(&base);
    store
        .set_active_snapshot_in_memory(Chain::Base, snap)
        .unwrap();
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let sync = || Box::pin(engine.sync_to_block(Chain::Base, base.number));
    sync().await.unwrap();

    // Both callers observe the previous success before the next check starts.
    let lock = store.chain_sync_lock(Chain::Base);
    let guard = lock.lock().await;
    let mut checking = sync();
    let mut waiting = sync();
    {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(checking.as_mut().poll(&mut cx).is_pending());
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        drop(guard);
        assert!(checking.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(engine.tip_check.lock().started, 2);
    drop(checking);

    // The cancelled RPC cannot certify the old snapshot for the queued caller.
    rpc.write().put_block(TestBlock {
        hash: keccak256(b"fork"),
        ..base
    });
    assert!(matches!(
        waiting.await,
        Err(IndexerError::DeepReorgBeyondJournal { .. })
    ));
}

#[tokio::test]
async fn intervening_engine_cannot_leave_a_stale_success_for_a_waiter() {
    use std::task::{Context, Waker};

    for cancel in [true, false] {
        let (rpc, base, _) = chain(0);
        let rpc = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&rpc)).await;
        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let (snap, _) = build_five_family_snapshot(&base);
        let active = store
            .set_active_snapshot_in_memory(Chain::Base, snap)
            .unwrap();
        let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
        let other = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());

        // Queue all three before the first check starts, in chain lock order.
        let lock = store.chain_sync_lock(Chain::Base);
        let guard = lock.lock().await;
        let mut first = Box::pin(engine.sync_to_block(Chain::Base, base.number));
        let mut checking = Box::pin(other.sync_to_block(Chain::Base, base.number));
        let mut waiting = Box::pin(engine.sync_to_block(Chain::Base, base.number));
        for job in [&mut first, &mut checking, &mut waiting] {
            assert!(
                job.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        drop(guard);
        assert!(Arc::ptr_eq(&first.await.unwrap().snapshot, &active));
        rpc.write().put_block(TestBlock {
            hash: keccak256(b"fork"),
            ..base
        });
        if cancel {
            assert!(
                checking
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert!(other.tip_check.lock().started > 0);
            drop(checking);
        } else {
            assert!(matches!(
                checking.await,
                Err(IndexerError::DeepReorgBeyondJournal { .. })
            ));
        }
        assert!(
            matches!(
                waiting.await,
                Err(IndexerError::DeepReorgBeyondJournal { .. })
            ),
            "cancel = {cancel}"
        );
        assert!(Arc::ptr_eq(
            &active,
            &store.active_snapshot(Chain::Base).unwrap()
        ));
    }
}

#[tokio::test]
async fn queued_tip_checks_reject_a_replacement_at_the_same_hash() {
    use std::task::{Context, Waker};

    let (rpc, base, _) = chain(0);
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let dir = tempfile::TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let (snap, _) = build_five_family_snapshot(&base);
    let old = store
        .set_active_snapshot_in_memory(Chain::Base, snap)
        .unwrap();
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let lock = store.chain_sync_lock(Chain::Base);
    let guard = lock.lock().await;
    let mut first = Box::pin(engine.sync_to_block(Chain::Base, base.number));
    let mut second = Box::pin(engine.sync_to_block(Chain::Base, base.number));
    for job in [&mut first, &mut second] {
        assert!(
            job.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    drop(guard);
    assert!(Arc::ptr_eq(&first.await.unwrap().snapshot, &old));
    let replacement = store
        .set_active_snapshot_in_memory(Chain::Base, (*old).clone())
        .unwrap();
    assert!(Arc::ptr_eq(&second.await.unwrap().snapshot, &replacement));
    assert_eq!(rpc.read().gateway.posts, [1, 1]);
}

#[tokio::test]
async fn catchup_orders_reversed_replies_and_bounds_requests() {
    fn assert_send<T: Send>(future: T) -> T {
        future
    }
    for n in [1, 16, 33, 63, 64, 267, 601] {
        let (rpc, base, tip) = chain(n);
        let rpc = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&rpc)).await;
        let (headers, mismatch) = assert_send(fetch_contiguous_headers(
            &client,
            Chain::Base,
            1_001,
            1_000 + n,
            base.hash,
        ))
        .await
        .unwrap();
        assert_eq!(mismatch, None);
        assert_eq!(headers.len(), usize::try_from(n).unwrap());
        assert_eq!(headers.last().unwrap().block_hash, tip);
        let rpc = rpc.read();
        for (header, height) in headers.iter().zip(1_001..=1_000 + n) {
            assert_eq!(header.block_number, height);
            assert_eq!(header.block_hash, rpc.blocks_by_num[&height].hash);
        }
        let posts = &rpc.gateway.posts;
        assert_eq!(posts.iter().sum::<usize>(), headers.len());
        if n < 64 {
            assert!(posts.iter().all(|&width| width == 1));
        } else {
            assert_eq!(posts[0], 16);
            assert!(posts.iter().all(|&width| width <= 50));
            assert_eq!(posts.len(), 1 + (headers.len() - 16).div_ceil(50));
        }
    }
}

#[tokio::test]
async fn earlier_broken_link_beats_later_missing_height_and_rpc_failure() {
    for step in [4, 16, 17, 66, 267] {
        let (mut rpc, base, _) = chain(650);
        let height = 1_000 + step;
        let expected = rpc.blocks_by_num[&(height - 1)].hash;
        rpc.blocks_by_num.get_mut(&height).unwrap().parent_hash = B256::ZERO;
        rpc.blocks_by_num.remove(&(height + 7));
        rpc.gateway
            .batch_errors
            .insert(height + 8, (-32_000, "header not found"));
        let rpc = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&rpc)).await;
        let (prefix, mismatch) =
            fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_650, base.hash)
                .await
                .unwrap();
        assert_eq!(prefix.len(), usize::try_from(step - 1).unwrap());
        assert_eq!(mismatch, Some((height, expected, B256::ZERO)));
        let rpc = rpc.read();
        assert_eq!(
            rpc.gateway.posts.len(),
            1 + 5 * (prefix.len().saturating_sub(15)).div_ceil(250)
        );
    }
}

#[tokio::test]
async fn missing_and_malformed_headers_fail_closed_without_single_replay() {
    for case in ["null", "height", "hard", "omitted", "duplicate"] {
        let (mut rpc, base, _) = chain(128);
        match case {
            "null" => {
                rpc.blocks_by_num.remove(&1_004);
            }
            "height" => rpc.blocks_by_num.get_mut(&1_004).unwrap().number = 1_005,
            "hard" => {
                rpc.gateway
                    .batch_errors
                    .insert(1_004, (-32_000, "header not found"));
            }
            "duplicate" => rpc.gateway.duplicate = true,
            _ => rpc.gateway.omit = Some(1_004),
        }
        rpc.blocks_by_num.get_mut(&1_011).unwrap().parent_hash = B256::ZERO;
        let rpc = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&rpc)).await;
        let err = fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_128, base.hash)
            .await
            .unwrap_err();
        match case {
            "null" => assert!(
                matches!(err, IndexerError::Rpc(RpcError::BlockNotFound{selector, ..}) if selector=="0x3ec")
            ),
            "height" => assert!(matches!(
                err,
                IndexerError::Rpc(RpcError::BlockContextMismatch { block: 1_004, .. })
            )),
            _ => assert!(matches!(
                err,
                IndexerError::Rpc(RpcError::RpcCallFailed { .. })
            )),
        }
        assert_eq!(rpc.read().gateway.posts, [16]);
    }
}

#[tokio::test]
async fn partial_rejection_does_not_retry_later_null_or_hide_first_error() {
    let (mut rpc, base, _) = chain(64);
    rpc.gateway
        .batch_errors
        .insert(1_002, (-32_600, "batch requests unsupported"));
    rpc.blocks_by_num.remove(&1_004);
    rpc.gateway
        .batch_errors
        .insert(1_011, (-32_000, "header not found"));
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let err = fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_064, base.hash)
        .await
        .unwrap_err();
    assert!(
        matches!(err, IndexerError::Rpc(RpcError::BlockNotFound{selector, ..}) if selector=="0x3ec")
    );
    assert_eq!(rpc.read().gateway.posts, [16, 1]);
}

#[tokio::test]
async fn drop_and_payload_limits_recover_without_disabling_the_chain() {
    let (mut rpc, base, tip) = chain(512);
    rpc.gateway.drop_at = Some(1_001);
    rpc.gateway.max_batch = Some(20);
    rpc.gateway.transactions = 128;
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let (headers, mismatch) =
        fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_512, base.hash)
            .await
            .unwrap();
    assert_eq!(mismatch, None);
    assert_eq!(headers.len(), 512);
    assert_eq!(headers.last().unwrap().block_hash, tip);
    assert!(client.is_json_rpc_batch_supported(Chain::Base));
    let rpc = rpc.read();
    let posts = &rpc.gateway.posts;
    assert_eq!(posts[..2], [16, 16]);
    assert_eq!(posts.iter().filter(|&&n| n > 20).count(), 5);
    assert_eq!(posts.iter().sum::<usize>(), 512 + 16 + 250);
    assert!(posts.len() < 40);
}

#[tokio::test]
async fn unsupported_arrays_fall_back_once_for_the_range() {
    let (mut rpc, base, _) = chain(128);
    for height in 1_001..=1_016 {
        rpc.gateway
            .batch_errors
            .insert(height, (-32_600, "batch requests are not supported"));
    }
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let (headers, mismatch) =
        fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_128, base.hash)
            .await
            .unwrap();
    assert_eq!(mismatch, None);
    assert_eq!(headers.len(), 128);
    let rpc = rpc.read();
    assert_eq!(rpc.gateway.posts.len(), 129);
    assert_eq!(rpc.gateway.posts[0], 16);
}

#[tokio::test]
async fn throttled_member_retries_alone_and_stops_widening() {
    let (mut rpc, base, _) = chain(64);
    rpc.gateway
        .batch_errors
        .insert(1_007, (-32_005, "rate limit exceeded"));
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let (headers, mismatch) =
        fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_064, base.hash)
            .await
            .unwrap();
    assert_eq!(mismatch, None);
    assert_eq!(headers.len(), 64);
    let rpc = rpc.read();
    assert_eq!(rpc.gateway.posts[0], 16);
    assert_eq!(rpc.gateway.posts.len(), 1 + 1 + 48);
    assert_eq!(rpc.gateway.posts.iter().sum::<usize>(), 65);
}

#[tokio::test]
async fn empty_and_extreme_ranges_do_not_preallocate_or_wrap() {
    let (mut rpc, base, _) = chain(16);
    rpc.blocks_by_num.remove(&1_001);
    rpc.put_block(TestBlock {
        number: u64::MAX,
        ..base.clone()
    });
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let (empty, mismatch) = fetch_contiguous_headers(&client, Chain::Base, 2, 1, B256::ZERO)
        .await
        .unwrap();
    assert!(empty.is_empty() && mismatch.is_none());
    let err = fetch_contiguous_headers(&client, Chain::Base, 1_001, u64::MAX, base.hash)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        IndexerError::Rpc(RpcError::BlockNotFound { .. })
    ));
    let (last, mismatch) =
        fetch_contiguous_headers(&client, Chain::Base, u64::MAX, u64::MAX, base.parent_hash)
            .await
            .unwrap();
    assert_eq!(mismatch, None);
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].block_number, u64::MAX);
    assert_eq!(rpc.read().gateway.posts, [16, 1]);
}

#[tokio::test]
async fn failed_wave_does_not_multiply_retries_or_fall_back_to_singles() {
    for successful_posts in [0, 6] {
        let (mut rpc, base, _) = chain(700);
        rpc.gateway.drop_after = Some(successful_posts);
        let rpc = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&rpc)).await;
        let err = fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_700, base.hash)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            IndexerError::Rpc(RpcError::RpcCallFailed { .. })
        ));
        let rpc = rpc.read();
        let failed = &rpc.gateway.posts[successful_posts..];
        if successful_posts == 0 {
            assert_eq!(failed, [16, 16]);
        } else {
            assert_eq!(failed, [50; 6]);
        }
    }
}

#[tokio::test]
async fn later_wave_size_limit_preserves_reorg_and_missing_id_order() {
    for (broken, missing) in [(1_022, 1_043), (1_043, 1_022)] {
        let (mut rpc, base, _) = chain(400);
        let parent = rpc.blocks_by_num[&(broken - 1)].hash;
        rpc.blocks_by_num.get_mut(&broken).unwrap().parent_hash = B256::ZERO;
        rpc.gateway.max_batch = Some(20);
        rpc.gateway.omit = Some(missing);
        let rpc = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&rpc)).await;
        let dir = tempfile::TempDir::new().unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let (snapshot, _) = build_five_family_snapshot(&base);
        store.publish_snapshot(Chain::Base, snapshot).unwrap();
        let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
            .with_watched_factories(vec![WatchedFactory {
                address: FACTORY_V2,
                pool_kind: PoolKindTag::UniV2,
            }]);
        let err = engine.sync_to_block(Chain::Base, 1_400).await.unwrap_err();
        if broken < missing {
            assert!(matches!(err,
                IndexerError::PoolState(hpm_pool_state::PoolStateError::ParentHashMismatch {
                    block_number, expected_parent, ..
                }) if block_number == broken && expected_parent.to_b256() == parent
            ));
        } else {
            assert!(
                matches!(err, IndexerError::Rpc(RpcError::RpcCallFailed { detail, .. })
                    if detail.contains("missing response"))
            );
        }
        assert_eq!(
            store
                .active_snapshot(Chain::Base)
                .unwrap()
                .header
                .block_number,
            base.number
        );
        assert_eq!(
            store
                .journal()
                .latest_block(Chain::Base)
                .unwrap()
                .unwrap()
                .block_number,
            base.number
        );
        // A parent mismatch alone triggers exactly one rollback and recheck.
        let attempts = if broken < missing { 2 } else { 1 };
        assert!(rpc.read().gateway.posts.len() <= 12 * attempts);
    }
}

#[tokio::test]
async fn a_reorg_stops_recovery_of_later_oversized_members() {
    let (mut rpc, base, _) = chain(400);
    rpc.blocks_by_num.get_mut(&1_020).unwrap().parent_hash = B256::ZERO;
    rpc.gateway
        .batch_errors
        .insert(1_040, (-32_005, "response size exceeded"));
    rpc.gateway.omit = Some(1_080);
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let (prefix, mismatch) =
        fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_400, base.hash)
            .await
            .unwrap();
    assert_eq!(prefix.len(), 19);
    assert_eq!(mismatch.unwrap().0, 1_020);
    let rpc = rpc.read();
    assert!(rpc.gateway.posts.len() <= 6);
    assert!(rpc.gateway.posts.iter().all(|&n| n > 1));
}

#[tokio::test]
async fn a_limit_code_cannot_mask_a_hard_error() {
    let (mut rpc, base, _) = chain(256);
    rpc.gateway
        .batch_errors
        .insert(1_017, (-32_005, "execution reverted"));
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let result = fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_256, base.hash).await;
    assert!(
        matches!(result, Err(IndexerError::Rpc(RpcError::RpcCallFailed { detail, .. }))
            if detail.contains("execution reverted"))
    );
    assert!(rpc.read().gateway.posts.len() <= 6);
}

#[tokio::test]
async fn hash_heavy_probe_shrinks_subsequent_arrays() {
    let (mut rpc, base, _) = chain(96);
    rpc.gateway.transactions = 1_024;
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let (headers, mismatch) =
        fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_096, base.hash)
            .await
            .unwrap();
    assert_eq!(mismatch, None);
    assert_eq!(headers.len(), 96);
    assert_eq!(rpc.read().gateway.posts, [16; 6]);
}

#[tokio::test]
async fn sparse_probe_then_dense_replies_retry_only_failed_heights() {
    use Outcome::{Dropped, Served, TooLarge};

    let (mut rpc, base, tip) = chain(182);
    rpc.gateway.transactions = 1_024;
    rpc.gateway.sparse_until = base.number + 16;
    rpc.gateway.trace = Some(BTreeMap::new());
    rpc.gateway.max_batch = Some(20);
    // Two 50-member arrays get 413, the middle one disconnects. The tail succeeds.
    rpc.gateway.drop_at = Some(1_067);
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let (headers, mismatch) =
        fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_182, base.hash)
            .await
            .unwrap();
    assert_eq!(mismatch, None);
    assert_eq!(headers.len(), 182);
    assert_eq!(headers.last().unwrap().block_hash, tip);
    let rpc = rpc.read();
    let trace = rpc.gateway.trace.as_ref().unwrap();
    assert_eq!(trace.len(), 182);
    for height in 1_001..=1_182 {
        let expected: &[Outcome] = match height {
            1_017..=1_066 | 1_117..=1_166 => &[TooLarge, Served],
            1_067..=1_116 => &[Dropped, Served],
            _ => &[Served],
        };
        assert_eq!(trace[&height], expected, "unexpected replay at {height}");
    }
}

#[tokio::test]
async fn oversized_incomplete_or_blank_body_fails_without_replay() {
    for overflow in [Overflow::Declared, Overflow::Streamed] {
        let (mut rpc, base, _) = chain(64);
        rpc.gateway.overflow = Some(overflow);
        let rpc = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&rpc)).await;
        let result = fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_064, base.hash).await;
        assert!(
            matches!(result, Err(IndexerError::Rpc(RpcError::RpcCallFailed { detail, .. })) if detail.contains("8 MiB response limit"))
        );
        assert_eq!(rpc.read().gateway.posts, [16]);
    }
}

#[tokio::test]
async fn oversized_wave_preserves_reverse_order_parent_and_missing_id_priority() {
    // The first 16 blocks are sparse. Even with one omitted reply the reversed
    // 50-block array exceeds 8 MiB and the lowest heights arrive in the last buffer.
    for (broken, missing) in [
        (None, None),
        (Some(1_018), Some(1_062)),
        (Some(1_062), Some(1_018)),
    ] {
        let (mut rpc, base, tip) = chain(66);
        rpc.gateway.sparse_until = 1_016;
        rpc.gateway.transactions = 2_600;
        rpc.gateway.omit = missing;
        if let Some(n) = broken {
            rpc.blocks_by_num.get_mut(&n).unwrap().parent_hash = B256::ZERO;
            rpc.gateway.streamed_tail = Some("] \r\n");
        }
        let rpc = Arc::new(RwLock::new(rpc));
        let client = serve_test_rpc(Arc::clone(&rpc)).await;
        let result = fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_066, base.hash).await;
        match broken {
            None => {
                let (headers, mismatch) = result.unwrap();
                assert_eq!(headers.len(), 66);
                assert_eq!(headers.last().unwrap().block_hash, tip);
                assert_eq!(mismatch, None);
            }
            Some(1_018) => {
                let (headers, mismatch) = result.unwrap();
                assert_eq!(headers.len(), 17);
                assert_eq!(mismatch.unwrap().0, 1_018);
            }
            _ => assert!(
                matches!(result, Err(IndexerError::Rpc(RpcError::RpcCallFailed { detail, .. }))
                    if detail.contains("missing response"))
            ),
        }
        assert_eq!(rpc.read().gateway.posts, [16, 50]);
    }
}

#[tokio::test]
async fn malformed_oversized_array_never_commits_the_decoded_prefix() {
    let (mut rpc, base, _) = chain(66);
    rpc.gateway.sparse_until = 1_016;
    rpc.gateway.transactions = 2_500;
    rpc.gateway.streamed_tail = Some(",]");
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let mut visited = Vec::new();
    let result = client
        .visit_snapshot_headers(Chain::Base, base.number + 1..=1_066, |h| {
            visited.push(h.block_number);
            std::ops::ControlFlow::<()>::Continue(())
        })
        .await;
    assert!(matches!(result, Err(RpcError::RpcCallFailed { .. })));
    assert_eq!(visited, (1_001..=1_016).collect::<Vec<_>>());
    assert_eq!(rpc.read().gateway.posts, [16, 50]);
}

#[tokio::test]
async fn true_oversized_singleton_is_terminal_and_never_replayed() {
    // The last array contains a single valid block with over 8 MiB of transaction
    // hashes. It must not bypass the local bound via an unbounded single read.
    let (mut rpc, base, _) = chain(67);
    rpc.gateway.sparse_until = 1_066;
    rpc.gateway.transactions = 122_000;
    rpc.gateway.trace = Some(BTreeMap::new());
    let rpc = Arc::new(RwLock::new(rpc));
    let client = serve_test_rpc(Arc::clone(&rpc)).await;
    let result = fetch_contiguous_headers(&client, Chain::Base, 1_001, 1_067, base.hash).await;
    assert!(
        matches!(result, Err(IndexerError::Rpc(RpcError::RpcCallFailed { detail, .. }))
            if detail.contains("8 MiB"))
    );
    let rpc = rpc.read();
    assert_eq!(
        rpc.gateway.trace.as_ref().unwrap()[&1_067],
        [Outcome::Served]
    );
    assert_eq!(rpc.gateway.posts.len(), 3);
}
