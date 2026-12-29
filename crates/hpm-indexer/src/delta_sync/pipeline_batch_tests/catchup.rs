//! Loopback catch-up fixture. Array replies deliberately arrive in reverse request order.

use super::*;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Gateway {
    posts: Vec<usize>,
    delay: Duration,
    drop_first: bool,
    max_batch: Option<usize>,
    transactions: usize,
}

impl Gateway {
    pub(super) fn accept(&mut self, request: &Value) -> (Duration, bool, bool) {
        let array = request.as_array();
        self.posts.push(array.map_or(1, Vec::len));
        let drop_reply =
            self.drop_first && array.map_or(request, |items| &items[0])["params"][0] == "0x3e9";
        if drop_reply {
            self.drop_first = false;
        }
        let too_large = array.is_some_and(|items| self.max_batch.is_some_and(|n| items.len() > n));
        (self.delay, drop_reply, too_large)
    }
}

impl TestRpc {
    pub(super) fn reply(&self, request: &Value) -> Value {
        if let Some(items) = request.as_array() {
            return Value::Array(items.iter().rev().map(|item| self.reply(item)).collect());
        }
        let method = request["method"].as_str().unwrap();
        let params = request["params"].as_array().unwrap();
        let id = &request["id"];
        let mut result = self.respond(method, params);
        if method == "eth_getBlockByNumber" {
            if let Some(block) = result.as_mut()
                && self.gateway.transactions != 0
            {
                block["transactions"] =
                    json!(vec![B256::repeat_byte(1); self.gateway.transactions]);
            }
        } else if result.is_none() {
            return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":method}});
        }
        json!({"jsonrpc":"2.0","id":id,"result":result})
    }
}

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
    rpc.gateway.drop_first = setting("HPM_PROBE_DROP", 0) != 0;
    rpc.gateway.transactions = usize::try_from(setting("HPM_PROBE_TXS", 0)).unwrap();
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
    assert!(!rpc.gateway.drop_first);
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
