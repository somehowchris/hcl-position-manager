//! Check cold interpolation against a synthetic, independently searchable archive.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "the fixture asserts the exact RPC shape and injects faults at fixed array positions"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256};
use hpm_domain::Chain;
use hpm_indexer::{
    CacheOrigin, CheckpointCadence, IndexerError, IndexerStore, TimestampBlockResolution,
    resolve_checkpoint_schedule,
};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, RpcError};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const CHAIN: Chain = Chain::ArbitrumOne;
const LOW: u64 = 1_000_000;
const STEP: u64 = 3_600;
const COUNT: u64 = 96;
const HIGH: u64 = LOW + 4 * COUNT * STEP + 500;

const fn uneven(n: u64) -> u64 {
    1_700_000_000 + (n + (n / 7) % 2) / 4
}

fn hash(n: u64) -> B256 {
    let mut out = [1; 32];
    out[24..].copy_from_slice(&n.to_be_bytes());
    B256::from(out)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Fault {
    #[default]
    None,
    Reject,
    RejectMembers,
    RejectThenWrongHeight,
    Drop,
    Omit,
    Throttle,
    Null,
    WrongHeight,
    Reorg,
    Error,
    OmitThenNull,
    LimitThenError,
    Revert,
    LateDrop,
    Outage,
    LateThrottle,
    PartialReject,
    ReorgOnRetry,
    ReorgThenThrottle,
    ReorgThenNull,
    NullThenReorg,
    Limit,
    DenseJump,
    DenseBurst,
    BadSuffix,
    DroppedRejection,
    LargeMember,
    Pause,
    BadHash,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Delivery {
    Reversed,
    ChunkedReversed,
    ChunkedForward,
}

#[derive(Clone, Copy)]
struct Archive {
    timestamp: fn(u64) -> u64,
    fault: Fault,
    delay: Duration,
    transactions: usize,
    delivery: Delivery,
}

impl Default for Archive {
    fn default() -> Self {
        Self {
            timestamp: uneven,
            fault: Fault::None,
            delay: Duration::ZERO,
            transactions: 0,
            delivery: Delivery::Reversed,
        }
    }
}

#[derive(Default)]
struct Trace {
    sizes: Vec<usize>,
    requests: BTreeMap<u64, usize>,
    fifth_post: Vec<u64>,
    max_bytes: usize,
    max_after_jump: usize,
    paused: Arc<tokio::sync::Notify>,
    closed: Arc<tokio::sync::Notify>,
}

fn height(request: &Value) -> u64 {
    u64::from_str_radix(
        request["params"][0]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap()
}

impl Archive {
    fn reply(self, request: &Value) -> Value {
        assert_eq!(
            request["method"], "eth_getBlockByNumber",
            "archive reads only"
        );
        assert_eq!(
            request["params"][1], false,
            "request transaction hashes only"
        );
        let n = height(request);
        let timestamp = (self.timestamp)(n);
        json!({"jsonrpc":"2.0", "id":request["id"], "result":{
            "number":format!("{n:#x}"), "hash":hash(n), "parentHash":hash(n-1),
            "timestamp":format!("{timestamp:#x}"), "nonce":"0x0000000000000000",
            "sha3Uncles":B256::ZERO, "logsBloom":format!("0x{}", "00".repeat(256)),
            "transactionsRoot":B256::ZERO, "stateRoot":hash(1_000_000_000+n),
            "receiptsRoot":B256::ZERO, "miner":Address::ZERO, "difficulty":"0x0",
            "extraData":"0x", "gasLimit":"0x1c9c380", "gasUsed":"0x1c9c380",
            "baseFeePerGas":"0x3b9aca00", "mixHash":B256::repeat_byte(0x33),
            "transactions":vec![hash(n);self.transactions], "uncles":[]
        }})
    }

    fn batch(self, requests: &[Value], post: usize) -> Value {
        let mut replies: Vec<_> = requests.iter().map(|req| self.reply(req)).collect();
        // Two successful arrays first. Fault positions are in request order,
        // independent of the order of the HTTP response.
        if post == 5 {
            if matches!(self.fault, Fault::ReorgThenThrottle | Fault::ReorgThenNull) {
                replies[1]["result"]["parentHash"] = json!(B256::ZERO);
            }
            match self.fault {
                Fault::ReorgThenThrottle | Fault::LateThrottle | Fault::ReorgOnRetry => {
                    replies[5] = json!({"jsonrpc":"2.0","id":requests[5]["id"],
                        "error":{"code":429,"message":"rate limit"}});
                    if self.fault == Fault::ReorgOnRetry {
                        replies[7]["result"] = Value::Null;
                    }
                }
                Fault::BadHash => {
                    replies[4]["result"]["transactions"] = json!(vec![hash(1); 16_385]);
                    replies[4]["result"]["transactions"][16_384] = json!("0x00");
                }
                Fault::LargeMember => {
                    replies[4]["result"]["providerMeta"] = json!("x".repeat(8 * 1024 * 1024));
                }
                Fault::BadSuffix => {
                    // The malformed array must be discarded before visiting
                    // this mismatched header or attempting single recovery.
                    replies[1]["result"]["parentHash"] = json!(B256::ZERO);
                }
                Fault::PartialReject => {
                    replies[5] = json!({"jsonrpc":"2.0","id":requests[5]["id"],
                        "error":{"code":-32600,"message":"batch unsupported"}});
                }
                Fault::ReorgThenNull => replies[5]["result"] = Value::Null,
                Fault::NullThenReorg => {
                    replies[1]["result"] = Value::Null;
                    replies[5]["result"]["parentHash"] = json!(B256::ZERO);
                }
                _ => {}
            }
        }
        if post == 3
            || matches!(
                self.fault,
                Fault::Reject | Fault::RejectMembers | Fault::RejectThenWrongHeight
            )
        {
            let error = |code: i32, message: &str| {
                json!({
                    "jsonrpc":"2.0", "id":requests[0]["id"], "error":{"code":code,"message":message}
                })
            };
            match self.fault {
                Fault::Reject | Fault::RejectThenWrongHeight => {
                    return error(-32600, "invalid request");
                }
                Fault::RejectMembers => {
                    for reply in &mut replies {
                        *reply = json!({"jsonrpc":"2.0", "id":reply["id"],
                            "error":{"code":-32000,"message":"batch requests are not supported"}});
                    }
                }
                Fault::Revert => {
                    replies[0] = error(-32005, "execution reverted: archive unavailable");
                }
                Fault::Throttle => replies[0] = error(429, "rate limit"),
                Fault::Null => replies[1]["result"] = Value::Null,
                Fault::WrongHeight => replies[1]["result"]["number"] = json!("0x1"),
                Fault::Reorg => replies[1]["result"]["parentHash"] = json!(B256::ZERO),
                Fault::Omit | Fault::OmitThenNull => {
                    replies.remove(0);
                    if self.fault == Fault::OmitThenNull {
                        replies[0]["result"] = Value::Null;
                    }
                }
                Fault::Error | Fault::LimitThenError => {
                    if self.fault == Fault::LimitThenError {
                        replies[0] = error(-32005, "batch too large");
                    }
                    replies[1] = json!({"jsonrpc":"2.0","id":requests[1]["id"],
                        "error":{"code":-32000,"message":"archive unavailable"}});
                }
                _ => {}
            }
        }
        if self.delivery != Delivery::ChunkedForward {
            replies.reverse();
        }
        Value::Array(replies)
    }

    async fn write_response(
        self,
        stream: &mut TcpStream,
        post: usize,
        response: &str,
        posts: &Mutex<Trace>,
    ) -> std::io::Result<()> {
        if self.fault == Fault::Pause && post == 5 {
            // Stop after a complete 64 KiB window and part of the next member.
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                response.len()
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&response.as_bytes()[..96 * 1024]).await?;
            posts.lock().paused.notify_one();
            assert!(
                stream.read_u8().await.is_err(),
                "cancelled body must close the socket"
            );
            posts.lock().closed.notify_one();
            return Ok(());
        }
        if self.delivery == Delivery::Reversed {
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{response}",
                response.len()
            );
            return stream.write_all(reply.as_bytes()).await;
        }
        let status = match (post, self.fault) {
            (5, Fault::ReorgThenThrottle | Fault::LateThrottle) => "429 Too Many Requests",
            (5, Fault::DroppedRejection) => "400 Bad Request",
            _ => "200 OK",
        };
        stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n").as_bytes()).await?;
        for chunk in response.as_bytes().chunks(8191) {
            stream
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await?;
            stream.write_all(chunk).await?;
            stream.write_all(b"\r\n").await?;
        }
        if post == 5 && self.fault == Fault::DroppedRejection {
            return stream.shutdown().await;
        }
        stream.write_all(b"0\r\n\r\n").await
    }

    async fn serve(self, stream: TcpStream, posts: Arc<Mutex<Trace>>) {
        let mut reader = BufReader::new(stream);
        loop {
            let mut len = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or_default() == 0 {
                    return;
                }
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    len = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            reader.read_exact(&mut body).await.unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            let post = {
                let mut log = posts.lock();
                let items = request
                    .as_array()
                    .map_or_else(|| std::slice::from_ref(&request), Vec::as_slice);
                for item in items {
                    *log.requests.entry(height(item)).or_default() += 1;
                }
                log.sizes.push(items.len());
                if log.sizes.len() == 5 {
                    log.fifth_post = items.iter().map(height).collect();
                }
                log.sizes.len()
            };
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if (post == 3 && self.fault == Fault::Drop)
                || (post == 5 && self.fault == Fault::LateDrop)
                || (post == 6 && self.fault == Fault::ReorgOnRetry)
                || (post >= 5 && self.fault == Fault::Outage)
            {
                return;
            }
            if self.fault == Fault::Limit && request.as_array().is_some_and(|a| a.len() > 16) {
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n")
                    .await;
                continue;
            }
            let mut blocks = self;
            if (self.fault == Fault::DenseJump && post <= 3)
                || (self.fault == Fault::DenseBurst && !matches!(post, 5 | 6))
            {
                blocks.transactions = 0;
            }
            let mut response = request
                .as_array()
                .map_or_else(|| blocks.reply(&request), |batch| blocks.batch(batch, post));
            // Four live edges, a refused array and its four recovered singles.
            if post == 10 && self.fault == Fault::RejectThenWrongHeight {
                response["result"]["number"] = json!("0x1");
            }
            if post == 7 && self.fault == Fault::ReorgOnRetry {
                response["result"]["parentHash"] = json!(B256::ZERO);
            }
            if post == 6 && matches!(self.fault, Fault::BadSuffix | Fault::DroppedRejection) {
                response["result"] = Value::Null;
            }
            let mut response = response.to_string();
            if post == 5 && self.fault == Fault::BadSuffix {
                response.push(',');
            }
            {
                let mut log = posts.lock();
                log.max_bytes = log.max_bytes.max(response.len());
                let first_dense = if self.fault == Fault::DenseBurst {
                    5
                } else {
                    4
                };
                if post > first_dense {
                    log.max_after_jump = log.max_after_jump.max(response.len());
                }
            }
            if self
                .write_response(reader.get_mut(), post, &response, &posts)
                .await
                .is_err()
            {
                return;
            }
        }
    }

    async fn start(self) -> (ErpcClient, Arc<Mutex<Trace>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let posts = Arc::new(Mutex::new(Trace::default()));
        let log = Arc::clone(&posts);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(self.serve(stream, Arc::clone(&log)));
            }
        });
        (loopback_client(addr.port()), posts)
    }
}

fn loopback_client(port: u16) -> ErpcClient {
    let url = Url::parse(&format!(
        "http://127.0.0.1:{port}/main/evm/{}",
        CHAIN.chain_id().0
    ))
    .unwrap();
    let config = ErpcConfig::from_endpoints(
        BTreeMap::from([(CHAIN, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();
    ErpcClient::new(config).unwrap()
}

fn targets() -> Vec<u64> {
    (1..=COUNT).map(|i| uneven(LOW) + i * STEP + 123).collect()
}

async fn resolve(
    client: &ErpcClient,
    store: &IndexerStore,
    times: &[u64],
) -> Result<Vec<TimestampBlockResolution>, IndexerError> {
    resolve_checkpoint_schedule(
        client,
        store,
        CHAIN,
        *times.first().unwrap(),
        *times.last().unwrap(),
        &CheckpointCadence::ExplicitTimestamps(times.to_vec()),
        LOW,
        HIGH,
    )
    .await
}

fn check_schedule(
    archive: Archive,
    store: &IndexerStore,
    times: &[u64],
    schedule: &[TimestampBlockResolution],
) {
    let mut expected = Vec::new();
    for &ts in times {
        let mut left = LOW;
        let mut right = HIGH;
        while left < right {
            let mid = left + (right - left).div_ceil(2);
            if (archive.timestamp)(mid) <= ts {
                left = mid;
            } else {
                right = mid - 1;
            }
        }
        let cached = store.get_cached_ts_resolution(CHAIN, ts).unwrap();
        if left == HIGH {
            assert_eq!(cached, None, "unproven high endpoint at {ts}");
        } else {
            assert_eq!(
                cached.unwrap().block_hash,
                hash(left),
                "cached resolution at {ts}"
            );
            assert_eq!(
                store
                    .get_cached_block_header(CHAIN, left + 1)
                    .unwrap()
                    .unwrap()
                    .block_hash,
                hash(left + 1),
                "cached successor at {ts}"
            );
        }
        if expected.last().is_none_or(|&(_, n)| n != left) {
            expected.push((ts, left));
        }
    }
    assert_eq!(schedule.len(), expected.len(), "distinct resolved blocks");
    for (res, (ts, n)) in schedule.iter().zip(expected) {
        assert_eq!(res.target_unix_secs, ts, "earliest timestamp for {n}");
        assert_eq!(res.header.block_number, n, "last block at or before {ts}");
        assert_eq!(res.header.block_hash, hash(n), "hash at {n}");
        assert_eq!(res.header.parent_hash, hash(n - 1), "parent at {n}");
        assert_eq!(
            res.header.timestamp,
            (archive.timestamp)(n),
            "timestamp at {n}"
        );
    }
}

fn check_live_posts(log: &Mutex<Trace>, anchors: usize, singles: usize) {
    let mut trace = std::mem::take(&mut *log.lock());
    // The 16-header probe completes first. The four remaining batches race.
    assert_eq!(trace.sizes.len(), 5 + singles, "unexpected number of POSTs");
    trace.sizes[1..5].sort_unstable();
    assert_eq!(
        trace.sizes[..5],
        [16, anchors - 16 - 3 * 50, 50, 50, 50],
        "live verification must cover all {anchors} cached headers"
    );
    assert!(
        trace.sizes[5..].iter().all(|&n| n == 1),
        "uncached probes must remain single reads"
    );
    assert_eq!(trace.requests.len(), anchors + singles, "duplicate height");
}

#[tokio::test]
async fn cold_uneven_then_warm_and_mixed() {
    let archive = Archive::default();
    let (client, log) = archive.start().await;
    let store = IndexerStore::open_in_memory().unwrap();
    let mut times = targets();
    let cold = resolve(&client, &store, &times).await.unwrap();
    check_schedule(archive, &store, &times, &cold);
    assert!(cold.iter().all(|r| r.origin == CacheOrigin::RpcArchive));
    let posts = std::mem::take(&mut *log.lock()).sizes;
    assert_eq!(&posts[..5], &[1, 1, 4, 8, 16]);
    assert!(posts.len() <= 20 && posts.iter().all(|&n| n <= 16));
    assert_eq!(posts.iter().sum::<usize>(), 249);
    assert_eq!(cold.iter().map(|r| r.rpc_calls_used).sum::<usize>(), 247);

    for _ in 0..2 {
        let warm = resolve(&client, &store, &times).await.unwrap();
        check_schedule(archive, &store, &times, &warm);
        assert!(
            warm.iter()
                .all(|r| r.origin == CacheOrigin::RedbCache && r.rpc_calls_used == 0)
        );
        check_live_posts(&log, 192, 0);
    }
    times.insert(1, times[0] + STEP / 2);
    times.push(uneven(HIGH));
    let mixed = resolve(&client, &store, &times).await.unwrap();
    check_schedule(archive, &store, &times, &mixed);
    assert_eq!(mixed[0].origin, CacheOrigin::RedbCache);
    assert_eq!(mixed[1].origin, CacheOrigin::RpcArchive);
    // HIGH joins the cached anchors. LOW and the new midpoint still need single reads.
    check_live_posts(&log, 193, 1 + mixed[1].rpc_calls_used);
    let repeat = resolve(&client, &store, &times).await.unwrap();
    check_schedule(archive, &store, &times, &repeat);
    // The midpoint and its successor are now cached too.
    check_live_posts(&log, 195, 0);
}

#[tokio::test]
async fn persisted_anchor_without_timestamp_entries_keeps_live_verification() {
    let archive = Archive::default();
    let (client, log) = archive.start().await;
    let store = IndexerStore::open_in_memory().unwrap();
    let times = targets();
    let first = resolve(&client, &store, &times[..1]).await.unwrap()[0].header;
    let partial = IndexerStore::open_in_memory().unwrap();
    let stale = hpm_rpc::SnapshotHeader {
        block_hash: B256::ZERO,
        ..first
    };
    partial.cache_block_header(&stale).unwrap();
    log.lock().sizes.clear();
    let schedule = resolve(&client, &partial, &times).await.unwrap();
    check_schedule(archive, &partial, &times, &schedule);
    assert!(log.lock().sizes.iter().all(|&n| n == 1));
}

#[tokio::test]
async fn ethereum_skipped_slots_project_only_over_an_empty_interior() {
    let chain = Chain::EthereumMainnet;
    let low = 10_000_000;
    for (gaps, interior, offset, fault) in [
        (true, false, 0, Fault::None),
        (true, false, 1, Fault::None),
        (true, false, 11, Fault::None),
        (true, false, 1, Fault::Reject),
        (true, false, 1, Fault::RejectMembers),
        (true, false, 5, Fault::Reject),
        (true, false, 5, Fault::RejectMembers),
        (true, false, 11, Fault::Reject),
        (true, false, 11, Fault::RejectMembers),
        (true, false, 1, Fault::RejectThenWrongHeight),
        (true, true, 1, Fault::None),
        (false, false, 1, Fault::None),
    ] {
        let archive = Archive {
            fault,
            timestamp: if gaps {
                |n| 12 * (n + n / 99)
            } else {
                |n| 12 * n
            },
            ..Archive::default()
        };
        let (source, log) = archive.start().await;
        let port = source.config().endpoints()[&CHAIN].port().unwrap();
        let client = ErpcClient::new(
            ErpcConfig::from_base_url(&format!("http://127.0.0.1:{port}"), &[chain]).unwrap(),
        )
        .unwrap();
        let store = IndexerStore::open_in_memory().unwrap();
        let high = low + if gaps { 7_128 } else { 7_200 };
        let target = |n| (archive.timestamp)(n) + offset;
        for edge in [low, high] {
            hpm_indexer::resolve_block_by_timestamp_cached(
                &client,
                &store,
                chain,
                target(edge),
                edge,
                edge + 1,
            )
            .await
            .unwrap();
        }
        if interior {
            let anchor = client
                .fetch_snapshot_header(chain, alloy_eips::BlockNumberOrTag::Number(low + 10))
                .await
                .unwrap();
            store.cache_block_header(&anchor).unwrap();
        }
        *log.lock() = Trace::default();
        let schedule = resolve_checkpoint_schedule(
            &client,
            &store,
            chain,
            target(low),
            target(high),
            &CheckpointCadence::CustomIntervalSecs(900),
            low,
            high + 1,
        )
        .await;
        if fault == Fault::RejectThenWrongHeight {
            assert!(matches!(
                schedule,
                Err(IndexerError::Rpc(RpcError::BlockContextMismatch { .. }))
            ));
            assert!(
                store
                    .get_cached_block_header(chain, low + 74)
                    .unwrap()
                    .is_none()
            );
            continue;
        }
        let schedule = schedule.unwrap();
        check_ethereum_successors(&schedule, chain, archive, &store);
        let trace = log.lock();
        for edge in [low, low + 1, high, high + 1] {
            assert_eq!(trace.requests[&edge], 1);
        }
        if matches!(fault, Fault::Reject | Fault::RejectMembers) {
            check_rejected_schedule(&trace, &schedule, low, offset);
        } else if gaps && !interior {
            // Only the initial two pairs can each contain one unused height
            // on this regular clock. Every checkpoint still needs a successor.
            assert!(trace.requests.len() <= 2 * schedule.len() + 2);
            assert!(trace.requests.values().all(|&n| n == 1));
            assert_eq!(trace.sizes.len(), 18);
            assert!(trace.sizes.iter().all(|&n| n <= 16));
            assert_eq!(
                trace.sizes.iter().sum::<usize>(),
                4 + schedule.iter().map(|r| r.rpc_calls_used).sum::<usize>()
            );
        } else {
            assert!(trace.sizes.iter().all(|&n| n == 1));
        }
    }
}

fn check_ethereum_successors(
    schedule: &[TimestampBlockResolution],
    chain: Chain,
    archive: Archive,
    store: &IndexerStore,
) {
    assert_eq!(schedule.len(), 97, "every scheduled timestamp");
    for item in schedule {
        let n = item.header.block_number;
        assert!(
            item.header.timestamp <= item.target_unix_secs,
            "block {n} after target"
        );
        assert!(
            (archive.timestamp)(n + 1) > item.target_unix_secs,
            "successor of {n} must exceed target"
        );
        assert_eq!(item.header.block_hash, hash(n), "canonical hash at {n}");
        assert_eq!(
            store
                .get_cached_block_header(chain, n + 1)
                .unwrap()
                .unwrap()
                .block_hash,
            hash(n + 1),
            "cached successor of {n}"
        );
    }
}

fn check_rejected_schedule(
    trace: &Trace,
    schedule: &[TimestampBlockResolution],
    low: u64,
    offset: u64,
) {
    // On this clock two pairs start one block early at +1 s, only the
    // first does at +5 s, and both hit the required heights at +11 s.
    let sample = match offset {
        1 => [74, 75, 148, 149],
        5 => [74, 75, 149, 150],
        _ => [75, 76, 149, 150],
    };
    assert_eq!(
        trace.fifth_post,
        sample.map(|n| low + n),
        "unchanged sample"
    );
    assert!(
        trace.sizes[5..].iter().all(|&n| n == 1),
        "no more arrays after rejection"
    );
    // Count one successful read per anchor and proving successor. Only
    // the four refused heights should appear on the wire a second time.
    let mut expected = BTreeMap::new();
    for item in schedule {
        let n = item.header.block_number;
        let _ = expected.insert(n, 1);
        let _ = expected.insert(n + 1, 1);
    }
    for &n in &trace.fifth_post {
        *expected.entry(n).or_insert(1) += 1;
    }
    assert_eq!(
        trace.requests, expected,
        "unexpected probe or retry at +{offset}s"
    );
    assert_eq!(
        trace.sizes.len(),
        expected.len() + 1,
        "one refused POST and one single per height"
    );
    assert_eq!(
        schedule.iter().map(|r| r.rpc_calls_used).sum::<usize>(),
        expected.len() - 4,
        "count successful reads without the four shared edges"
    );
}

#[tokio::test]
async fn resolved_window_projects_only_the_empty_interior() {
    for (interior, repeated) in [(false, true), (true, true), (false, false)] {
        let archive = Archive {
            timestamp: if repeated {
                |n| 1_700_000_000 + n / 4
            } else {
                |n| 1_700_000_000 + 2 * n
            },
            ..Archive::default()
        };
        let (client, log) = archive.start().await;
        let low = LOW + 3;
        let stride = if repeated { 4 * STEP } else { STEP / 2 };
        let high = low + (COUNT - 1) * stride;
        let times: Vec<_> = (0..COUNT)
            .map(|i| (archive.timestamp)(low) + i * STEP)
            .collect();
        let store = IndexerStore::open_in_memory().unwrap();
        for ts in [times[0], times[times.len() - 1]] {
            hpm_indexer::resolve_block_by_timestamp_cached(&client, &store, CHAIN, ts, low, high)
                .await
                .unwrap();
        }
        if interior {
            let anchor = client
                .fetch_snapshot_header(CHAIN, alloy_eips::BlockNumberOrTag::Number(low + 8 * STEP))
                .await
                .unwrap();
            store.cache_block_header(&anchor).unwrap();
        }
        *log.lock() = Trace::default();
        let schedule = resolve_checkpoint_schedule(
            &client,
            &store,
            CHAIN,
            times[0],
            times[times.len() - 1],
            &CheckpointCadence::Hourly,
            low,
            high,
        )
        .await
        .unwrap();
        assert_eq!(schedule.len(), times.len());
        for (i, item) in schedule.iter().enumerate() {
            let height = low + u64::try_from(i).unwrap() * stride;
            assert_eq!(item.header.block_number, height);
            assert_eq!(item.header.block_hash, hash(height));
            assert_eq!(item.target_unix_secs, times[i]);
        }
        let trace = log.lock();
        for edge in [low, low + 1, high] {
            assert_eq!(
                trace.requests[&edge], 1,
                "every bound must be verified live"
            );
        }
        if interior || !repeated {
            assert!(trace.sizes.iter().all(|&n| n == 1));
        } else {
            assert!(trace.sizes.iter().any(|&n| n > 1));
            assert!(trace.sizes.len() < times.len());
            // Each interior target and its proving successor cost one read each.
            assert_eq!(trace.requests.len(), 3 + 2 * (times.len() - 2));
            assert!(trace.requests.values().all(|&calls| calls == 1));
        }
    }
}

#[tokio::test]
async fn partial_batch_must_not_hide_errors_or_commit_on_failure() {
    for fault in [
        Fault::Null,
        Fault::WrongHeight,
        Fault::Reorg,
        Fault::Error,
        Fault::Revert,
        Fault::OmitThenNull,
        Fault::LimitThenError,
    ] {
        let (client, _) = Archive {
            fault,
            ..Archive::default()
        }
        .start()
        .await;
        let store = IndexerStore::open_in_memory().unwrap();
        let error = resolve(&client, &store, &targets())
            .await
            .expect_err("fault must fail closed");
        let expected = match fault {
            Fault::Null | Fault::OmitThenNull => {
                matches!(error, IndexerError::Rpc(RpcError::BlockNotFound { .. }))
            }
            Fault::WrongHeight => matches!(
                error,
                IndexerError::Rpc(RpcError::BlockContextMismatch { .. })
            ),
            Fault::Reorg => matches!(error, IndexerError::Rpc(RpcError::ReorgDetected { .. })),
            _ => {
                matches!(error, IndexerError::Rpc(RpcError::RpcCallFailed { ref detail, .. }) if detail.contains("archive unavailable"))
            }
        };
        assert!(expected, "unexpected diagnostic for {fault:?} → {error}");
        assert_eq!(store.get_cached_block_header(CHAIN, LOW).unwrap(), None);
        assert_eq!(
            store.get_cached_ts_resolution(CHAIN, targets()[0]).unwrap(),
            None
        );
    }
}

#[tokio::test]
async fn dropped_throttled_partial_and_unsupported_arrays_recover() {
    for fault in [
        Fault::Drop,
        Fault::Throttle,
        Fault::Omit,
        Fault::Reject,
        Fault::RejectMembers,
    ] {
        let archive = Archive {
            fault,
            ..Archive::default()
        };
        let (client, log) = archive.start().await;
        let store = IndexerStore::open_in_memory().unwrap();
        let times = targets();
        let schedule = resolve(&client, &store, &times).await.unwrap();
        check_schedule(archive, &store, &times, &schedule);
        let calls = schedule.iter().map(|r| r.rpc_calls_used).sum::<usize>();
        let attempts = log.lock().sizes.iter().sum::<usize>();
        let retried = if matches!(fault, Fault::Omit | Fault::Throttle) {
            1
        } else {
            4
        };
        assert_eq!(attempts, calls + 2 + retried, "{fault:?}");
        if matches!(fault, Fault::Reject | Fault::RejectMembers) {
            assert!(!client.is_json_rpc_batch_supported(CHAIN));
            assert_eq!(log.lock().sizes.iter().filter(|&&n| n > 1).count(), 1);
            let second_store = IndexerStore::open_in_memory().unwrap();
            let second = resolve(&client, &second_store, &times).await.unwrap();
            check_schedule(archive, &second_store, &times, &second);
            assert_eq!(log.lock().sizes.iter().filter(|&&n| n > 1).count(), 1);
        } else {
            assert!(client.is_json_rpc_batch_supported(CHAIN));
        }
    }
}

#[tokio::test]
async fn plateaus_and_gaps_deduplicate_blocks_and_account_for_all_probes() {
    let clocks: [fn(u64) -> u64; 2] = [
        |n| 1_700_000_000 + (n + 2) / 4,
        |n| 1_700_000_000 + n / 4 + 20_000 * u64::from(n > LOW + 300_000),
    ];
    for timestamp in clocks {
        let archive = Archive {
            timestamp,
            ..Archive::default()
        };
        let (client, log) = archive.start().await;
        let store = IndexerStore::open_in_memory().unwrap();
        let times = targets();
        let schedule = resolve(&client, &store, &times).await.unwrap();
        check_schedule(archive, &store, &times, &schedule);
        let probes = log.lock().sizes.iter().filter(|&&n| n > 1).sum::<usize>();
        assert!(probes <= 4 * times.len());
        assert_eq!(
            schedule.iter().map(|r| r.rpc_calls_used).sum::<usize>() + 2,
            log.lock().sizes.iter().sum::<usize>()
        );
    }
}

#[tokio::test]
async fn a_large_clock_jump_stops_projection_after_the_first_array() {
    let archive = Archive {
        timestamp: |n| 1_700_000_000 + n / 4 + 1_000_000 * u64::from(n > LOW + 100_000),
        ..Archive::default()
    };
    let (client, log) = archive.start().await;
    let store = IndexerStore::open_in_memory().unwrap();
    let times = targets();
    let schedule = resolve(&client, &store, &times).await.unwrap();
    check_schedule(archive, &store, &times, &schedule);
    assert!(schedule.len() < times.len() / 2);
    let log = log.lock();
    assert_eq!(log.sizes.iter().filter(|&&n| n > 1).sum::<usize>(), 4);
    assert_eq!(
        schedule.iter().map(|r| r.rpc_calls_used).sum::<usize>() + 2,
        log.sizes.iter().sum::<usize>()
    );
}

#[tokio::test]
async fn dense_burst_reduces_the_next_array_without_replaying_a_large_valid_reply() {
    let archive = Archive {
        fault: Fault::DenseBurst,
        transactions: 8_192,
        ..Archive::default()
    };
    let (client, log) = archive.start().await;
    let store = IndexerStore::open_in_memory().unwrap();
    let times = targets();
    let schedule = resolve(&client, &store, &times).await.unwrap();
    check_schedule(archive, &store, &times, &schedule);
    let log = log.lock();
    assert_eq!(&log.sizes[..9], &[1, 1, 4, 8, 16, 4, 4, 8, 16]);
    assert!(log.max_bytes > 8 * 1024 * 1024);
    assert!(log.max_after_jump < 3 * 1024 * 1024);
    assert_eq!(log.requests.len(), 249);
    assert!(log.requests.values().all(|&n| n == 1));
    assert_eq!(
        schedule.iter().map(|r| r.rpc_calls_used).sum::<usize>() + 2,
        log.sizes.iter().sum::<usize>()
    );
}

#[tokio::test]
async fn late_failures_keep_request_order_and_do_not_publish_the_successful_prefix() {
    for (fault, delivery) in [
        (Fault::ReorgThenNull, Delivery::Reversed),
        (Fault::NullThenReorg, Delivery::Reversed),
        (Fault::ReorgThenNull, Delivery::ChunkedForward),
        (Fault::NullThenReorg, Delivery::ChunkedForward),
        (Fault::ReorgThenThrottle, Delivery::ChunkedReversed),
        (Fault::BadSuffix, Delivery::ChunkedReversed),
        (Fault::BadHash, Delivery::ChunkedForward),
        (Fault::DroppedRejection, Delivery::ChunkedForward),
        (Fault::ReorgOnRetry, Delivery::Reversed),
        (Fault::Outage, Delivery::Reversed),
    ] {
        let (client, log) = Archive {
            fault,
            delivery,
            transactions: if fault == Fault::ReorgOnRetry {
                4096
            } else {
                512
            },
            ..Archive::default()
        }
        .start()
        .await;
        let store = IndexerStore::open_in_memory().unwrap();
        let times = targets();
        let error = resolve(&client, &store, &times)
            .await
            .expect_err("late failure");
        let expected = match fault {
            Fault::Outage | Fault::BadHash => {
                matches!(error, IndexerError::Rpc(RpcError::RpcCallFailed { .. }))
            }
            Fault::NullThenReorg | Fault::BadSuffix | Fault::DroppedRejection => {
                matches!(error, IndexerError::Rpc(RpcError::BlockNotFound { .. }))
            }
            _ => matches!(error, IndexerError::Rpc(RpcError::ReorgDetected { .. })),
        };
        assert!(expected, "wrong error for {fault:?}: {error}");
        let trace = log.lock();
        match fault {
            Fault::Outage => {
                assert!(trace.sizes.len() <= 12, "bounded array and single retries");
                assert!(client.is_json_rpc_batch_supported(CHAIN));
            }
            Fault::ReorgOnRetry => {
                assert_eq!(&trace.sizes[..5], &[1, 1, 4, 8, 8]);
                assert_eq!(trace.sizes.len(), 7);
                assert_eq!(trace.requests[&trace.fifth_post[5]], 3);
            }
            Fault::BadSuffix | Fault::DroppedRejection => {
                assert_eq!(trace.sizes, [1, 1, 4, 8, 16, 1]);
                assert_eq!(trace.requests[&trace.fifth_post[0]], 2);
            }
            _ => assert_eq!(trace.sizes.len(), 5, "no recovery after {fault:?}"),
        }
        for &block in trace.requests.keys() {
            assert!(
                store
                    .get_cached_block_header(CHAIN, block)
                    .unwrap()
                    .is_none()
            );
        }
        for ts in times {
            assert!(store.get_cached_ts_resolution(CHAIN, ts).unwrap().is_none());
        }
    }
}

#[tokio::test]
async fn late_recovery_only_reissues_the_failed_heights() {
    for (fault, delivery) in [
        (Fault::LateThrottle, Delivery::Reversed),
        (Fault::LateThrottle, Delivery::ChunkedForward),
        (Fault::PartialReject, Delivery::Reversed),
        (Fault::LateDrop, Delivery::Reversed),
        (Fault::Limit, Delivery::Reversed),
        (Fault::LargeMember, Delivery::ChunkedReversed),
    ] {
        let archive = Archive {
            fault,
            delivery,
            transactions: if fault == Fault::LateThrottle { 512 } else { 0 },
            ..Archive::default()
        };
        let (client, log) = archive.start().await;
        let store = IndexerStore::open_in_memory().unwrap();
        let times = targets();
        let schedule = resolve(&client, &store, &times).await.unwrap();
        check_schedule(archive, &store, &times, &schedule);
        let trace = log.lock();
        assert_eq!(trace.requests.len(), 249);
        assert!(client.is_json_rpc_batch_supported(CHAIN));
        let retries = match fault {
            Fault::LateThrottle | Fault::PartialReject => &trace.fifth_post[5..6],
            Fault::LateDrop => &trace.fifth_post[..],
            _ => &[],
        };
        for (&n, &attempts) in &trace.requests {
            assert_eq!(
                attempts,
                1 + usize::from(retries.contains(&n)),
                "{fault:?} at {n}"
            );
        }
        assert_eq!(
            schedule.iter().map(|r| r.rpc_calls_used).sum::<usize>(),
            247
        );
    }
}

#[tokio::test]
async fn nonlinear_clocks_keep_the_search_result_and_charge_every_probe() {
    let clocks: [fn(u64) -> u64; 3] = [
        |n| uneven(n) + (n - LOW) / 4_013 * 7,
        |n| uneven(n) + n.saturating_sub(LOW + 320_000) / 8,
        |n| uneven(n) + 40_000 * u64::from(n >= LOW + 950_000),
    ];
    for timestamp in clocks {
        for count in [64_u64, 512] {
            let archive = Archive {
                timestamp,
                ..Archive::default()
            };
            let (client, log) = archive.start().await;
            let store = IndexerStore::open_in_memory().unwrap();
            let times: Vec<_> = (0..count)
                .map(|i| timestamp(LOW) + (timestamp(HIGH) - timestamp(LOW)) * i / (count - 1))
                .collect();
            let schedule = resolve(&client, &store, &times).await.unwrap();
            check_schedule(archive, &store, &times, &schedule);
            let log = log.lock();
            let projected = log.sizes.iter().filter(|&&n| n > 1).sum::<usize>();
            assert!(projected <= times.len() * 4);
            assert!(log.sizes.iter().all(|&n| n <= 16));
            let attempts = log.sizes.iter().sum::<usize>();
            assert_eq!(
                attempts,
                2 + schedule.iter().map(|r| r.rpc_calls_used).sum::<usize>()
            );
        }
    }
}

#[tokio::test]
async fn cancelling_during_a_fragmented_member_discards_staged_writes_and_releases_reader() {
    let archive = Archive {
        fault: Fault::Pause,
        transactions: 128,
        ..Archive::default()
    };
    let (client, log) = archive.start().await;
    let store = IndexerStore::open_in_memory().unwrap();
    let times = targets();
    let timeout = Duration::from_secs(10);
    let paused = Arc::clone(&log.lock().paused);
    let closed = Arc::clone(&log.lock().closed);
    let reached_pause = tokio::time::timeout(timeout, async {
        tokio::select! {
            _ = resolve(&client, &store, &times) => false,
            () = paused.notified() => true,
        }
    })
    .await
    .unwrap();
    assert!(reached_pause);
    tokio::time::timeout(timeout, closed.notified())
        .await
        .unwrap();
    {
        let trace = log.lock();
        assert_eq!(trace.sizes, [1, 1, 4, 8, 16]);
        for &block in trace.requests.keys() {
            assert!(
                store
                    .get_cached_block_header(CHAIN, block)
                    .unwrap()
                    .is_none()
            );
        }
    }
    for &ts in &times {
        assert!(store.get_cached_ts_resolution(CHAIN, ts).unwrap().is_none());
    }
    assert!(client.is_json_rpc_batch_supported(CHAIN));
    let schedule = resolve(&client, &store, &times).await.unwrap();
    check_schedule(archive, &store, &times, &schedule);
    assert_eq!(&log.lock().sizes[5..10], &[1, 1, 4, 8, 16]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "explicit synthetic loopback timing, no wall-time assertion"]
async fn cold_schedule_probe() {
    const PORT: &str = "HPM_COLD_PROBE_CHILD_PORT";
    let archive = Archive {
        delay: Duration::from_millis(std::env::var("DELAY").map_or(25, |v| v.parse().unwrap())),
        transactions: std::env::var("DENSE").map_or(0, |v| v.parse().unwrap()),
        delivery: if std::env::var_os("CHUNKED").is_some() {
            Delivery::ChunkedReversed
        } else {
            Delivery::Reversed
        },
        fault: if std::env::var_os("BURST").is_some() {
            Fault::DenseBurst
        } else if std::env::var_os("JUMP").is_some() {
            Fault::DenseJump
        } else if std::env::var_os("LIMIT").is_some() {
            Fault::Limit
        } else if std::env::var_os("DROP").is_some() {
            Fault::Drop
        } else {
            Fault::None
        },
        ..Archive::default()
    };
    // For peak-memory measurements the parent builds the synthetic responses.
    // Only the child runs the resolver and reports its Linux process high-water mark.
    let (client, log) = if let Ok(port) = std::env::var(PORT) {
        (loopback_client(port.parse().unwrap()), None)
    } else {
        let (client, log) = archive.start().await;
        if std::env::var_os("ISOLATE").is_some() {
            let port = client.config().endpoints()[&CHAIN].port().unwrap();
            let child = tokio::task::spawn_blocking(move || {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "cold_schedule_probe", "--ignored", "--nocapture"])
                    .env(PORT, port.to_string())
                    .status()
            })
            .await
            .unwrap()
            .unwrap();
            assert!(child.success());
            let trace = log.lock();
            println!(
                "posts={} attempts={} max_bytes={}",
                trace.sizes.len(),
                trace.sizes.iter().sum::<usize>(),
                trace.max_bytes
            );
            return;
        }
        (client, Some(log))
    };
    let dir = tempfile::tempdir().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let times = targets();
    let start = Instant::now();
    let schedule = resolve(&client, &store, &times).await.unwrap();
    let elapsed = start.elapsed();
    check_schedule(archive, &store, &times, &schedule);
    let Some(log) = log else {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let peak = status
            .lines()
            .find_map(|s| s.strip_prefix("VmHWM:"))
            .unwrap();
        println!("elapsed={elapsed:?} client_peak={}", peak.trim());
        return;
    };
    let log = log.lock();
    println!(
        "elapsed={elapsed:?} posts={} attempts={} largest={} logical={} max_bytes={} max_after_jump={}",
        log.sizes.len(),
        log.sizes.iter().sum::<usize>(),
        log.sizes.iter().max().unwrap(),
        schedule.iter().map(|r| r.rpc_calls_used).sum::<usize>() + 2,
        log.max_bytes,
        log.max_after_jump
    );
}
