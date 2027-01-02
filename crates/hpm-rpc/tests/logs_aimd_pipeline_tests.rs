//! Integration tests proving pipelined dynamic-AIMD chunking, JSON-RPC array batching,
//! single-request & partial-error fallback, dense-start recovery, hard-cap convergence,
//! out-of-order latency reassembly, and 429/timeout resilience for `ErpcClient::get_logs_adaptive`.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use alloy_primitives::{Address, B256};
use alloy_rpc_types_eth::Log;
use hpm_domain::Chain;
use hpm_rpc::{
    DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS, DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS, ErpcClient, ErpcConfig,
    ErpcEndpointPolicy, LogScanRequest, PathValidationMode, RpcError,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use url::Url;

fn parse_hex_u64(raw: &str) -> u64 {
    u64::from_str_radix(raw.trim_start_matches("0x"), 16).unwrap_or(0)
}

/// Keeps Tokio's paused-clock auto-advance from jumping straight to `reqwest`'s
/// `request_timeout` if the OS kernel briefly defers a loopback TCP delivery between
/// non-blocking `epoll` polls on a loaded host. Virtual time still advances past real
/// backoff/delay timers in sub-millisecond wall time, and the guard aborts cleanly on drop.
struct PausedClockPacingGuard(tokio::task::AbortHandle);

impl Drop for PausedClockPacingGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn spawn_paused_clock_pacing_guard() -> PausedClockPacingGuard {
    let handle = tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            std::thread::yield_now();
        }
    });
    PausedClockPacingGuard(handle.abort_handle())
}

fn append_synthetic_log(buf: &mut String, block: u64, log_index: u64) {
    use std::fmt::Write as _;
    let _ = write!(
        buf,
        concat!(
            r#"{{"address":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","#,
            r#""topics":["0x0101010101010101010101010101010101010101010101010101010101010101"],"#,
            r#""data":"0x{block:016x}{log_index:016x}","#,
            r#""blockHash":"0x{block:064x}","#,
            r#""blockNumber":"0x{block:x}","#,
            r#""transactionHash":"0x0202020202020202020202020202020202020202020202020202020202020202","#,
            r#""transactionIndex":"0x0","#,
            r#""logIndex":"0x{log_index:x}","#,
            r#""removed":false}}"#,
        ),
        block = block,
        log_index = log_index,
    );
}

fn append_rpc_ok_logs(buf: &mut String, id: &Value, pairs: &[(u64, u64)]) {
    use std::fmt::Write as _;
    buf.reserve(pairs.len().saturating_mul(320).saturating_add(48));
    let _ = write!(buf, r#"{{"jsonrpc":"2.0","id":{id},"result":["#);
    for (idx, &(block, log_index)) in pairs.iter().enumerate() {
        if idx > 0 {
            buf.push(',');
        }
        append_synthetic_log(buf, block, log_index);
    }
    buf.push_str("]}");
}

fn append_rpc_err(buf: &mut String, id: &Value, code: i64, message: &str) {
    use std::fmt::Write as _;
    let msg = Value::String(message.to_owned());
    let _ = write!(
        buf,
        r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{code},"message":{msg}}}}}"#,
    );
}

fn format_batch_or_single<F>(req: &Value, mut eval_one: F) -> String
where
    F: FnMut(&Value, &mut String),
{
    let mut out = String::new();
    if let Some(arr) = req.as_array() {
        out.push('[');
        for (idx, item) in arr.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            eval_one(item, &mut out);
        }
        out.push(']');
    } else {
        eval_one(req, &mut out);
    }
    out
}

fn synthetic_log(block: u64, log_index: u64) -> Value {
    json!({
        "address": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "topics": ["0x0101010101010101010101010101010101010101010101010101010101010101"],
        "data": format!("0x{block:016x}{log_index:016x}"),
        "blockHash": format!("0x{block:064x}"),
        "blockNumber": format!("0x{block:x}"),
        "transactionHash": "0x0202020202020202020202020202020202020202020202020202020202020202",
        "transactionIndex": "0x0",
        "logIndex": format!("0x{log_index:x}"),
        "removed": false
    })
}

fn extract_filter_range(item: &Value) -> (u64, u64) {
    let filter = item
        .get("params")
        .and_then(Value::as_array)
        .and_then(|params| params.first());
    let from = filter
        .and_then(|f| f.get("fromBlock"))
        .and_then(Value::as_str)
        .map_or(0, parse_hex_u64);
    let to = filter
        .and_then(|f| f.get("toBlock"))
        .and_then(Value::as_str)
        .map_or(0, parse_hex_u64);
    (from, to)
}

fn rpc_ok(id: &Value, result: &Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_err(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn assert_exact_log_pairs(logs: &[Log], expected: &[(u64, u64)]) {
    let observed: Vec<(u64, u64)> = logs
        .iter()
        .filter_map(|l| Some((l.block_number?, l.log_index?)))
        .collect();
    assert_eq!(
        observed.len(),
        logs.len(),
        "every log must carry block_number and log_index"
    );
    assert_eq!(observed.len(), expected.len(), "log count mismatch");
    assert_eq!(observed, expected, "log ordering or content mismatch");
}

fn test_client(chain: Chain, url: Url) -> Result<ErpcClient, RpcError> {
    let config = ErpcConfig::from_endpoints(
        BTreeMap::from([(chain, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )?;
    ErpcClient::new(config)
}

/// Spawns a keep-alive HTTP/1.1 mock JSON-RPC server whose handler returns an optional
/// `(status_code, reason, json_body)` triple (`None` drops the connection before headers).
async fn spawn_raw_http_mock<F, Fut>(chain: Chain, handler: F) -> Result<Url, String>
where
    F: Fn(Value) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Option<(u16, &'static str, String)>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let mut body = Vec::new();
                let mut wire = String::new();
                loop {
                    let mut content_length = None;
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                if line == "\r\n" || line == "\n" {
                                    break;
                                }
                                if let Some((name, val)) = line.split_once(':')
                                    && name.eq_ignore_ascii_case("content-length")
                                {
                                    content_length = val.trim().parse::<usize>().ok();
                                }
                            }
                        }
                    }
                    let Some(length) = content_length else {
                        return;
                    };
                    body.resize(length, 0);
                    if reader.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok(req_json) = serde_json::from_slice::<Value>(&body) else {
                        return;
                    };
                    let Some((status_code, reason, resp_str)) = handler(req_json).await else {
                        // Simulate a dropped connection before the response headers.
                        return;
                    };
                    wire.clear();
                    wire.reserve(resp_str.len().saturating_add(128));
                    let _ = std::fmt::Write::write_fmt(
                        &mut wire,
                        format_args!(
                            "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            resp_str.len()
                        ),
                    );
                    wire.push_str(&resp_str);
                    let sock = reader.get_mut();
                    if sock.write_all(wire.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    Url::parse(&format!(
        "http://127.0.0.1:{port}/main/evm/{}",
        chain.chain_id().0
    ))
    .map_err(|e| e.to_string())
}

/// Spawns a keep-alive HTTP/1.1 mock JSON-RPC server supporting both single objects and array
/// batches with async custom handlers.
async fn spawn_batch_capable_mock<F, Fut>(chain: Chain, handler: F) -> Result<Url, String>
where
    F: Fn(Value) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Value> + Send + 'static,
{
    let handler = Arc::new(handler);
    spawn_raw_http_mock(chain, move |req| {
        let handler = Arc::clone(&handler);
        async move {
            let response = handler(req).await;
            (!response.is_null()).then(|| (200, "OK", response.to_string()))
        }
    })
    .await
}

#[derive(Debug)]
struct ScanStats {
    posts: usize,
    items: usize,
    max_span: u64,
    elapsed: Duration,
}

fn collect_dense_prefix_pairs(
    from: u64,
    to: u64,
    dense_end_excl: u64,
    pairs: &mut Vec<(u64, u64)>,
) {
    pairs.clear();
    if from < dense_end_excl {
        let d_end = to.min(dense_end_excl - 1);
        for blk in from..=d_end {
            pairs.push((blk, 0));
            pairs.push((blk, 1));
            if pairs.len() > 30 {
                return;
            }
        }
    }
    let sparse_from = from.max(dense_end_excl);
    if sparse_from <= to {
        let mut blk = sparse_from.next_multiple_of(2_000);
        while blk <= to {
            pairs.push((blk, 0));
            if pairs.len() > 30 {
                return;
            }
            blk = blk.saturating_add(2_000);
        }
    }
}

async fn scan_dense_prefix(
    blocks: u64,
    dense_blocks: u64,
    initial: u64,
    hard_cap: Option<u64>,
    delay_ms: u64,
    dropped_posts: usize,
) -> Result<ScanStats, String> {
    let chain = Chain::EthereumMainnet;
    let base = 1_000_000_u64;
    let dense_end_excl = base + dense_blocks;
    let end_block = base + blocks - 1;

    let http_posts = Arc::new(AtomicUsize::new(0));
    let rpc_items = Arc::new(AtomicUsize::new(0));
    let max_span_observed = Arc::new(AtomicU64::new(0));

    let url = spawn_raw_http_mock(chain, {
        let http_posts = Arc::clone(&http_posts);
        let rpc_items = Arc::clone(&rpc_items);
        let max_span_observed = Arc::clone(&max_span_observed);
        move |req| {
            let http_posts = Arc::clone(&http_posts);
            let rpc_items = Arc::clone(&rpc_items);
            let max_span_observed = Arc::clone(&max_span_observed);
            async move {
                let post = http_posts.fetch_add(1, Ordering::SeqCst);
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                if post < dropped_posts {
                    return None;
                }
                let mut pairs = Vec::with_capacity(32);
                let body = format_batch_or_single(&req, |item, buf| {
                    rpc_items.fetch_add(1, Ordering::SeqCst);
                    let id = item.get("id").unwrap_or(&Value::Null);
                    let (from, to) = extract_filter_range(item);
                    let span = to.saturating_sub(from).saturating_add(1);
                    if hard_cap.is_some_and(|cap| span > cap) {
                        append_rpc_err(buf, id, -32005, "block range too large");
                        return;
                    }
                    collect_dense_prefix_pairs(from, to, dense_end_excl, &mut pairs);
                    // At two logs per dense block, only 15 dense blocks fit.
                    if pairs.len() > 30 {
                        append_rpc_err(buf, id, -32005, "Log response size exceeded");
                        return;
                    }
                    max_span_observed.fetch_max(span, Ordering::SeqCst);
                    append_rpc_ok_logs(buf, id, &pairs);
                });
                Some((200, "OK", body))
            }
        }
    })
    .await?;

    let client = test_client(chain, url).map_err(|err| err.to_string())?;
    let mut scan = LogScanRequest::new(chain, base, end_block);
    scan.initial_chunk_size = initial;
    scan.addresses.push(Address::repeat_byte(0xaa));
    scan.topics[0] = Some(vec![B256::repeat_byte(0x01)]);

    let start = std::time::Instant::now();
    let logs = client
        .get_logs_adaptive(&scan)
        .await
        .map_err(|err| err.to_string())?;
    let elapsed = start.elapsed();

    // Build exact reference expectation across [base..=end_block].
    let mut expected = Vec::new();
    for blk in base..dense_end_excl {
        expected.push((blk, 0));
        expected.push((blk, 1));
    }
    for blk in (dense_end_excl.next_multiple_of(2_000)..=end_block).step_by(2_000) {
        expected.push((blk, 0));
    }
    assert_exact_log_pairs(&logs, &expected);

    let posts = http_posts.load(Ordering::SeqCst);
    let items = rpc_items.load(Ordering::SeqCst);
    let max_span = max_span_observed.load(Ordering::SeqCst);
    Ok(ScanStats {
        posts,
        items,
        max_span,
        elapsed,
    })
}

#[tokio::test]
async fn dense_start_recovers_aimd_cuts_rpcs_and_matches_exact_sorted_logs() {
    let ScanStats {
        posts,
        items,
        max_span,
        ..
    } = scan_dense_prefix(101_000, 1_000, DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS, None, 0, 0)
        .await
        .unwrap();
    // Legacy frozen chunk=15 required ~6,734 HTTP POSTs across 101k blocks!
    assert!(
        posts <= 40,
        "expected >100x HTTP POST reduction via AIMD recovery + batching, got {posts} posts"
    );
    assert!(
        items <= 130,
        "expected >50x JSON-RPC item reduction via AIMD recovery, got {items} items"
    );
    assert!(
        max_span >= 16_000,
        "AIMD must recover past 1k to large sparse chunks, got max_span={max_span}"
    );
}

#[tokio::test(start_paused = true)]
async fn short_log_scans_pipeline_only_after_a_limit_shrinks_the_window() {
    let _clock_guard = spawn_paused_clock_pacing_guard();
    // Measure actual HTTP and JSON-RPC work separately. Elapsed time is diagnostic only.
    let (sparse, mild_cap, mixed, dense, factory) = tokio::try_join!(
        scan_dense_prefix(4_000, 0, 1_000, None, 10, 0),
        scan_dense_prefix(4_000, 0, 1_000, Some(999), 0, 0),
        scan_dense_prefix(4_000, 1_000, 1_000, None, 25, 1),
        scan_dense_prefix(4_000, 4_000, 1_000, None, 10, 0),
        scan_dense_prefix(20_001, 0, 10_000, Some(500), 15, 0),
    )
    .unwrap();
    for (label, stats) in [
        ("sparse", &sparse),
        ("mixed", &mixed),
        ("dense", &dense),
        ("factory", &factory),
    ] {
        println!(
            "{label} took {:?} with {} POSTs and {} RPC items",
            stats.elapsed, stats.posts, stats.items
        );
    }

    assert_eq!((sparse.posts, sparse.items, sparse.max_span), (3, 3, 2_000));
    assert!(
        mild_cap.items <= 8,
        "unnecessary range probes: {mild_cap:?}"
    );
    assert!(mixed.posts <= 40 && mixed.items <= 120, "mixed: {mixed:?}");
    assert!(dense.posts <= 50 && dense.items <= 320, "dense: {dense:?}");
    // The sequential scan used 69 RPC items. Batching alone hid 75 items when the
    // scheduler assigned the tail before learning that a wider window succeeds.
    assert!(
        factory.posts <= 32 && factory.items <= 69,
        "factory: {factory:?}"
    );
}

#[tokio::test]
async fn repeated_halving_does_not_trigger_probes_for_a_partial_fifth_window() {
    // The indexer's coalesced counterparty scan spans 100 swaps spaced ten blocks apart.
    // Two refusals shrink 991 blocks to 495 and then 247, leaving four windows plus 3 blocks.
    let chain = Chain::Base;
    let items = Arc::new(AtomicUsize::new(0));
    let url = spawn_batch_capable_mock(chain, {
        let items = Arc::clone(&items);
        move |req| {
            let items = Arc::clone(&items);
            async move {
                let respond = |item: &Value| {
                    items.fetch_add(1, Ordering::SeqCst);
                    let id = item.get("id").cloned().unwrap_or(Value::Null);
                    let (from, to) = extract_filter_range(item);
                    let logs: Vec<_> = (from.next_multiple_of(10)..=to)
                        .step_by(10)
                        .map(|block| synthetic_log(block, 0))
                        .collect();
                    if logs.len() > 30 {
                        return rpc_err(&id, -32005, "query returned more than max results");
                    }
                    rpc_ok(&id, &Value::Array(logs))
                };
                req.as_array().map_or_else(
                    || respond(&req),
                    |batch| Value::Array(batch.iter().map(respond).collect()),
                )
            }
        }
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let mut scan = LogScanRequest::new(chain, 30_000, 30_990);
    scan.initial_chunk_size = 991;
    let logs = client.get_logs_adaptive(&scan).await.unwrap();
    let expected: Vec<_> = (0..100).map(|i| (30_000 + i * 10, 0)).collect();
    assert_exact_log_pairs(&logs, &expected);
    let count = items.load(Ordering::SeqCst);
    assert!(count <= 8, "expected at most eight RPC items, got {count}");
}

#[tokio::test]
async fn short_scans_still_pipeline_a_dense_start_and_sustained_density() {
    // The first refusal can use lookahead beyond the dense prefix even if the
    // reduced width leaves only a partial fifth window.
    let mixed = scan_dense_prefix(2_001, 1_000, 1_000, None, 0, 0)
        .await
        .unwrap();
    assert!(mixed.items <= 100, "missed sparse tail: {mixed:?}");

    // At the same 991-block span as the counterparty case, a third refusal
    // leaves enough full windows for the pipeline to pay off.
    let dense = scan_dense_prefix(991, 991, 991, None, 0, 0).await.unwrap();
    assert!(dense.posts <= 45, "stayed sequential: {dense:?}");
}

#[tokio::test]
async fn promotion_keeps_the_prefix_and_previous_hard_cap_through_u64_max() {
    let chain = Chain::Base;
    let base = u64::MAX - 191;
    let (sent, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let url = spawn_batch_capable_mock(chain, move |req| {
        let sent = sent.clone();
        async move {
            let eval_one = |item: &Value| {
                let id = item.get("id").cloned().unwrap_or(Value::Null);
                let (from, to) = extract_filter_range(item);
                let span = to - from + 1;
                sent.send((from, span)).unwrap();
                // A 64-block success, then a hard limit leaves exactly four 32-block
                // windows. A density limit on the first of those triggers promotion.
                if from == base + 64 && span == 64 {
                    return rpc_err(&id, -32005, "block range too large");
                }
                if from == base + 64 && span == 32 {
                    return rpc_err(&id, -32005, "Log response size exceeded");
                }
                let logs = (from..=to)
                    .filter(|&b| b < base + 96 || b == u64::MAX)
                    .map(|b| synthetic_log(b, 0))
                    .collect();
                rpc_ok(&id, &Value::Array(logs))
            };
            req.as_array().map_or_else(
                || eval_one(&req),
                |arr| Value::Array(arr.iter().map(eval_one).collect()),
            )
        }
    })
    .await
    .unwrap();
    let mut scan = LogScanRequest::new(chain, base, u64::MAX);
    scan.initial_chunk_size = 64;
    let logs = test_client(chain, url)
        .unwrap()
        .get_logs_adaptive(&scan)
        .await
        .unwrap();
    let mut expected: Vec<_> = (base..base + 96).map(|b| (b, 0)).collect();
    expected.push((u64::MAX, 0));
    assert_exact_log_pairs(&logs, &expected);

    assert_eq!(requests.try_recv(), Ok((base, 64)));
    assert_eq!(requests.try_recv(), Ok((base + 64, 64)));
    assert_eq!(requests.try_recv(), Ok((base + 64, 32)));
    let mut covered = Vec::new();
    while let Ok((from, span)) = requests.try_recv() {
        assert!(span < 64, "retested a known hard limit");
        assert_ne!((from, span), (base + 64, 32), "repeated failed probe");
        covered.extend(from..=from + (span - 1));
    }
    covered.sort_unstable();
    assert_eq!(covered, (base + 64..=u64::MAX).collect::<Vec<_>>());
}

/// eRPC's reply, as captured from 0.5.0 and 0.7.0, to a range above its 30,000-block default.
fn erpc_range_cap_err(id: &Value, span: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {
        "code": -32012,
        "message": "getLogs request exceeded max allowed range",
        "data": {
            "code": "ErrGetLogsExceededMaxAllowedRange",
            "message": "getLogs request exceeded max allowed range",
            "details": {"requestRange": span, "maxAllowedRange": 30_000}
        }
    }})
}

#[tokio::test]
async fn erpc_range_cap_shrinks_windows_once_and_keeps_them_below_the_cap() {
    // 30 days of mainnet, then a span long enough to show that the cap is remembered.
    for (blocks, most_refusals) in [(216_000_u64, 2), (3_000_000, 6)] {
        let chain = Chain::EthereumMainnet;
        let base = 18_000_000_u64;
        let refusals = Arc::new(AtomicUsize::new(0));
        let url = spawn_batch_capable_mock(chain, {
            let refusals = Arc::clone(&refusals);
            move |req| {
                let refusals = Arc::clone(&refusals);
                async move {
                    let eval_one = |item: &Value| -> Value {
                        let id = item.get("id").cloned().unwrap_or(Value::Null);
                        let (from, to) = extract_filter_range(item);
                        let span = to.saturating_sub(from).saturating_add(1);
                        if span > 30_000 {
                            refusals.fetch_add(1, Ordering::SeqCst);
                            return erpc_range_cap_err(&id, span);
                        }
                        let logs = (from.next_multiple_of(5_000)..=to)
                            .step_by(5_000)
                            .map(|block| synthetic_log(block, 0))
                            .collect();
                        rpc_ok(&id, &Value::Array(logs))
                    };
                    req.as_array().map_or_else(
                        || eval_one(&req),
                        |arr| Value::Array(arr.iter().map(eval_one).collect()),
                    )
                }
            }
        })
        .await
        .unwrap();

        let client = test_client(chain, url).unwrap();
        let mut scan = LogScanRequest::new(chain, base, base + blocks - 1);
        scan.initial_chunk_size = DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS;
        let logs = client.get_logs_adaptive(&scan).await.unwrap();

        let expected: Vec<(u64, u64)> = (base..base + blocks)
            .step_by(5_000)
            .map(|block| (block, 0))
            .collect();
        assert_exact_log_pairs(&logs, &expected);
        let refused = refusals.load(Ordering::SeqCst);
        assert!(
            (1..=most_refusals).contains(&refused),
            "{blocks} blocks: {refused} windows above the cap"
        );
    }
}

/// Scans 60,000 blocks with a log in every 500th block and returns the widths that were asked for,
/// in order, with the result.
async fn scan_refusing_node<F>(
    refusal: F,
) -> Result<(Vec<u64>, usize, Result<Vec<Log>, RpcError>), String>
where
    F: Fn(&Value, u64, usize) -> Option<Value> + Send + Sync + 'static,
{
    let chain = Chain::EthereumMainnet;
    let (asked, mut widths) = tokio::sync::mpsc::unbounded_channel();
    let requests = AtomicUsize::new(0);
    let largest_batch = Arc::new(AtomicUsize::new(0));
    let url = spawn_batch_capable_mock(chain, {
        let largest_batch = Arc::clone(&largest_batch);
        move |req| {
            let answer = |item: &Value| {
                let id = item.get("id").cloned().unwrap_or(Value::Null);
                let (from, to) = extract_filter_range(item);
                let nth = requests.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = asked.send(to - from + 1);
                refusal(&id, to - from + 1, nth).unwrap_or_else(|| {
                    let logs = (from.next_multiple_of(500)..=to)
                        .step_by(500)
                        .map(|block| synthetic_log(block, 0))
                        .collect();
                    rpc_ok(&id, &Value::Array(logs))
                })
            };
            let reply = req.as_array().map_or_else(
                || answer(&req),
                |items| {
                    largest_batch.fetch_max(items.len(), Ordering::SeqCst);
                    Value::Array(items.iter().map(answer).collect())
                },
            );
            async move { reply }
        }
    })
    .await?;
    let client = test_client(chain, url).map_err(|err| err.to_string())?;
    let mut scan = LogScanRequest::new(chain, 1_000_000, 1_059_999);
    scan.initial_chunk_size = 5_000;
    let logs = client.get_logs_adaptive(&scan).await;
    let widths = std::iter::from_fn(|| widths.try_recv().ok()).collect();
    Ok((widths, largest_batch.load(Ordering::SeqCst), logs))
}

fn every_500th_block() -> Vec<(u64, u64)> {
    (1_000_000..1_060_000)
        .step_by(500)
        .map(|block| (block, 0))
        .collect()
}

#[tokio::test]
async fn a_refusal_that_names_its_limit_is_followed_at_once() {
    let (widths, batch, logs) = scan_refusing_node(|id, span, _| {
        (span > 1_000).then(|| {
            let message = format!("range {} exceeds limit of 1000", span - 1);
            rpc_err(id, -32602, &message)
        })
    })
    .await
    .unwrap();
    assert_exact_log_pairs(&logs.expect("logs"), &every_500th_block());
    assert_eq!(widths.first(), Some(&5_000));
    assert!(
        widths.iter().skip(1).all(|width| *width == 1_000),
        "{widths:?}"
    );
    assert_eq!(widths.len(), 61);
    assert!(batch > 1, "the refusal must not turn batching off");
}

#[tokio::test]
async fn a_refusal_in_unknown_words_never_costs_logs() {
    // The node accepts 200 blocks. Most of these texts do not say so, and some mislead.
    let refusals = [
        (-32602, "range 4999 exceeds limit of 500"),
        (-32602, "range 4999 exceeds limit of 1"),
        (-32602, "range 4999 exceeds limit of 10.000"),
        (-32602, "ranges over 50 blocks are not supported"),
        (-32005, "please ask for 200 blocks or fewer"),
        (-32000, "block range too wide, see request 1000042"),
        (
            -32602,
            "the span 1000000-1004999 is more than this plan allows",
        ),
        (-32000, "no more than 200 please"),
        (-32601, "method not found"),
        (-32000, "header not found: 0x00000413"),
        (-32001, "request 32005 failed"),
        (-32603, ""),
        (35, "区块范围超过限制 200"),
        (-32000, "100 requests per second"),
    ];
    let scans = refusals.map(|(code, message)| async move {
        let (widths, _, logs) =
            scan_refusing_node(move |id, span, _| (span > 200).then(|| rpc_err(id, code, message)))
                .await
                .unwrap();
        assert!(widths.len() < 1_300, "{message}: {}", widths.len());
        println!(
            "{message}: {} {:?}",
            widths.len(),
            logs.as_ref().map(Vec::len)
        );
        if let Ok(logs) = logs {
            assert_exact_log_pairs(&logs, &every_500th_block());
            return true;
        }
        false
    });
    let complete = futures_util::future::join_all(scans).await;
    assert!(complete.contains(&true) && complete.contains(&false));
}

#[tokio::test]
async fn a_node_that_lowers_its_limit_during_a_scan_loses_no_logs() {
    let (widths, batch, logs) = scan_refusing_node(|id, span, nth| {
        let limit = if nth > 12 { 300 } else { 1_000 };
        (span > limit).then(|| {
            let message = format!("range {} exceeds limit of {limit}", span - 1);
            rpc_err(id, -32602, &message)
        })
    })
    .await
    .unwrap();
    assert_exact_log_pairs(&logs.expect("logs"), &every_500th_block());
    assert!(widths.len() < 300, "{} requests", widths.len());
    assert!(batch > 1);
}

fn gateway_without_agreement(id: &Value, code: &str, labels: &[Value]) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {
        "code": -32603,
        "message": "not enough agreement among responses",
        "data": {
            "code": code,
            "message": "not enough agreement among responses",
            "details": {"participants": labels}
        }
    }})
}

#[tokio::test]
async fn a_gateway_settles_on_the_width_that_enough_nodes_accept() {
    // As sent by eRPC 0.5.0 for nodes that accept 100, 50 and 10,000 blocks. Two have to agree.
    let (widths, batch, logs) = scan_refusing_node(|id, span, _| {
        (span > 100).then(|| {
            gateway_without_agreement(
                id,
                "ErrConsensusDispute",
                &[
                    json!({"upstream": "a", "resultHash": "jsonrpc:-32601",
                    "errorSummary": "ErrUpstreamRequest/ErrEndpointUnsupported"}),
                    json!({"upstream": "b", "resultHash": "error:generic",
                    "errorSummary": "ErrUpstreamRequest/ErrEndpointRequestTooLarge"}),
                    json!({"upstream": "c", "resultHash":
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}),
                ],
            )
        })
    })
    .await
    .unwrap();
    assert_exact_log_pairs(&logs.expect("logs"), &every_500th_block());
    // 600 requests are the minimum at 100 blocks.
    assert!(widths.len() < 800, "{} requests", widths.len());
    assert!(batch > 1);
}

#[tokio::test]
async fn a_lost_vote_is_asked_for_again_but_a_dispute_is_not() {
    let reply = |id: &Value, code: &str| {
        gateway_without_agreement(
            id,
            code,
            &[json!({"upstream": "a", "resultHash": "4f53cda1"})],
        )
    };
    let (_, batch, logs) = scan_refusing_node(move |id, span, nth| {
        if span > 100 {
            Some(rpc_err(
                id,
                -32602,
                &format!("range {} exceeds limit of 100", span - 1),
            ))
        } else {
            (nth % 30 == 0).then(|| reply(id, "ErrConsensusLowParticipants"))
        }
    })
    .await
    .unwrap();
    assert_exact_log_pairs(&logs.expect("logs"), &every_500th_block());
    assert!(batch > 1);

    for (code, most) in [
        ("ErrConsensusLowParticipants", 2_000),
        ("ErrConsensusDispute", 200),
    ] {
        let (widths, _, logs) = scan_refusing_node(move |id, span, nth| {
            if span > 1_000 {
                Some(rpc_err(
                    id,
                    -32602,
                    &format!("range {} exceeds limit of 1000", span - 1),
                ))
            } else {
                (nth > 3).then(|| reply(id, code))
            }
        })
        .await
        .unwrap();
        assert!(
            logs.is_err(),
            "{code}: a failed vote must not become an empty answer"
        );
        assert!(widths.len() < most, "{code}: {} requests", widths.len());
    }
}

#[tokio::test]
async fn a_dropped_node_reply_that_the_gateway_passes_on_is_asked_for_again() {
    let dropped = |id: &Value| {
        json!({"jsonrpc": "2.0", "id": id, "error": {
            "code": -32603,
            "message": "Post \"\": read tcp 127.0.0.1:1->127.0.0.1:2: read: connection reset by peer",
            "data": {"code": "ErrUpstreamRequest", "cause": {"code": "ErrEndpointTransportFailure"}}
        }})
    };
    let (_, batch, logs) = scan_refusing_node(move |id, span, nth| {
        if span > 100 {
            let message = format!("range {} exceeds limit of 100", span - 1);
            Some(rpc_err(id, -32602, &message))
        } else {
            (nth % 9 == 0).then(|| dropped(id))
        }
    })
    .await
    .unwrap();
    assert_exact_log_pairs(&logs.expect("logs"), &every_500th_block());
    assert!(batch > 1);

    // A node that never answers ends the scan soon, and with an error.
    let (widths, _, logs) = scan_refusing_node(move |id, _, _| Some(dropped(id)))
        .await
        .unwrap();
    assert!(logs.is_err(), "a missing reply must not become empty");
    assert!(widths.len() < 40, "{} requests", widths.len());
}

#[tokio::test]
async fn a_node_that_refuses_every_width_fails_and_is_never_empty() {
    let (widths, _, logs) = scan_refusing_node(|id, _, _| {
        Some(gateway_without_agreement(
            id,
            "ErrConsensusDispute",
            &[json!({"upstream": "a",
            "resultHash": "jsonrpc:-32601",
            "errorSummary": "ErrUpstreamRequest/ErrEndpointUnsupported"})],
        ))
    })
    .await
    .unwrap();
    assert!(
        matches!(logs, Err(RpcError::ChunkLimitExhausted { .. })),
        "{logs:?}"
    );
    assert!(widths.len() < 40, "{} requests", widths.len());
}

#[tokio::test]
async fn hard_cap_2000_converges_without_thrashing_on_explicit_and_generic_32005() {
    for (label, generic_msg, init_chunk) in [
        (
            "explicit_init1k",
            "query exceeds max block range 2000",
            DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS,
        ),
        (
            "generic_init1k",
            "Log response size exceeded",
            DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS,
        ),
        (
            "explicit_init10k",
            "query exceeds max block range 2000",
            DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS,
        ),
    ] {
        let chain = Chain::Base;
        let base = 5_000_000_u64;
        let end_block = base + 299_999; // 300k blocks
        let limit_errors = Arc::new(AtomicUsize::new(0));
        let http_posts = Arc::new(AtomicUsize::new(0));

        let url = spawn_batch_capable_mock(chain, {
            let limit_errors = Arc::clone(&limit_errors);
            let http_posts = Arc::clone(&http_posts);
            move |req| {
                let limit_errors = Arc::clone(&limit_errors);
                let http_posts = Arc::clone(&http_posts);
                async move {
                    http_posts.fetch_add(1, Ordering::SeqCst);
                    let eval_one = |item: &Value| -> Value {
                        let id = item.get("id").cloned().unwrap_or(Value::Null);
                        let (from, to) = extract_filter_range(item);
                        let span = to.saturating_sub(from).saturating_add(1);
                        if span > 2_000 {
                            limit_errors.fetch_add(1, Ordering::SeqCst);
                            return rpc_err(&id, -32005, generic_msg);
                        }
                        let mut out = Vec::new();
                        let first = if from.is_multiple_of(5_000) {
                            from
                        } else {
                            from + (5_000 - (from % 5_000))
                        };
                        let mut blk = first;
                        while blk <= to {
                            out.push(synthetic_log(blk, 0));
                            blk = blk.saturating_add(5_000);
                        }
                        rpc_ok(&id, &Value::Array(out))
                    };

                    req.as_array().map_or_else(
                        || eval_one(&req),
                        |arr| Value::Array(arr.iter().map(eval_one).collect()),
                    )
                }
            }
        })
        .await
        .unwrap();

        let client = test_client(chain, url).unwrap();
        let mut scan = LogScanRequest::new(chain, base, end_block);
        scan.initial_chunk_size = init_chunk;
        let logs = client.get_logs_adaptive(&scan).await.expect(label);

        let expected: Vec<(u64, u64)> = (0_u64..60).map(|i| (base + i * 5_000, 0)).collect();
        assert_exact_log_pairs(&logs, &expected);

        let errs = limit_errors.load(Ordering::SeqCst);
        assert!(
            errs <= 14,
            "{label}: must converge below cap=2000 without thrashing, observed {errs} -32005 errors"
        );
        let posts = http_posts.load(Ordering::SeqCst);
        assert!(
            posts <= 40,
            "{label}: expected batched HTTP POSTs <= 40 over 300k blocks @ cap=2000, got {posts}"
        );
    }
}

#[tokio::test]
async fn dropped_log_batch_preserves_batching_once_then_falls_back_to_singles() {
    for drops in [1, usize::MAX] {
        let chain = Chain::Base;
        let arrays = Arc::new(AtomicUsize::new(0));
        let url = spawn_batch_capable_mock(chain, {
            let arrays = Arc::clone(&arrays);
            move |request| {
                let arrays = Arc::clone(&arrays);
                async move {
                    let reply = |item: &Value| {
                        let (from, to) = extract_filter_range(item);
                        let rows = (from..=to)
                            .filter(|height| height.is_multiple_of(10))
                            .map(|height| synthetic_log(height, 0))
                            .collect();
                        rpc_ok(item.get("id").unwrap(), &Value::Array(rows))
                    };
                    match request.as_array() {
                        Some(_) if arrays.fetch_add(1, Ordering::SeqCst) < drops => Value::Null,
                        Some(items) => Value::Array(items.iter().rev().map(reply).collect()),
                        None => reply(&request),
                    }
                }
            }
        })
        .await
        .unwrap();

        let client = test_client(chain, url).unwrap();
        let scan = LogScanRequest::new(chain, 1, 5_000).with_max_chunk_size(10);
        let logs = client.get_logs_adaptive(&scan).await.unwrap();
        let expected: Vec<_> = (1..=500).map(|n| (n * 10, 0)).collect();
        assert_exact_log_pairs(&logs, &expected);
        assert_eq!(client.is_json_rpc_batch_supported(chain), drops == 1);
        let attempts = arrays.load(Ordering::SeqCst);
        if drops == 1 {
            assert!(attempts > 17);
        } else {
            // No more than 16 initial POSTs and one replay, even if every array loses its reply.
            assert!((2..=17).contains(&attempts));
        }
    }
}

#[tokio::test]
async fn batch_rejection_disables_batching_and_falls_back_with_exact_parity() {
    let chain = Chain::Optimism;
    let batch_rejections = Arc::new(AtomicUsize::new(0));
    let single_calls = Arc::new(AtomicUsize::new(0));
    let url = spawn_batch_capable_mock(chain, {
        let batch_rejections = Arc::clone(&batch_rejections);
        let single_calls = Arc::clone(&single_calls);
        move |req| {
            let batch_rejections = Arc::clone(&batch_rejections);
            let single_calls = Arc::clone(&single_calls);
            async move {
                if req.is_array() {
                    batch_rejections.fetch_add(1, Ordering::SeqCst);
                    return rpc_err(&Value::Null, -32600, "batch requests are not supported");
                }
                single_calls.fetch_add(1, Ordering::SeqCst);
                let id = req.get("id").cloned().unwrap_or(Value::Null);
                let (from, to) = extract_filter_range(&req);
                let mut out = Vec::new();
                for blk in from..=to {
                    if blk.is_multiple_of(10) {
                        out.push(synthetic_log(blk, 0));
                    }
                }
                rpc_ok(&id, &Value::Array(out))
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    // Pin max_chunk_size = 10 over 500 blocks (50 windows > 16 concurrency) to guarantee batching.
    let mut scan = LogScanRequest::new(chain, 1_000, 1_499).with_max_chunk_size(10);
    scan.initial_chunk_size = 10;
    let logs = client.get_logs_adaptive(&scan).await.expect("fallback ok");
    let expected: Vec<(u64, u64)> = (1_000_u64..=1_499)
        .filter(|b| b.is_multiple_of(10))
        .map(|b| (b, 0))
        .collect();
    assert_exact_log_pairs(&logs, &expected);
    assert!(
        batch_rejections.load(Ordering::SeqCst) >= 1,
        "expected at least one batch attempt before fallback"
    );
    assert!(
        !client.is_json_rpc_batch_supported(chain),
        "client must cache batch_supported=false after -32600 batch rejection"
    );
    assert!(
        single_calls.load(Ordering::SeqCst) >= 50,
        "fallback must execute every sub-range individually"
    );
}

#[tokio::test]
async fn batch_partial_32005_splits_only_failing_item_without_dropping_siblings() {
    let chain = Chain::ArbitrumOne;
    let saw_batch = Arc::new(AtomicBool::new(false));
    let url = spawn_batch_capable_mock(chain, {
        let saw_batch = Arc::clone(&saw_batch);
        move |req| {
            let saw_batch = Arc::clone(&saw_batch);
            async move {
                let eval_one = |item: &Value| -> Value {
                    let id = item.get("id").cloned().unwrap_or(Value::Null);
                    let (from, to) = extract_filter_range(item);
                    let span = to.saturating_sub(from).saturating_add(1);
                    // Dense pocket specifically inside [1_220..=1_229]: fails if span > 3!
                    if from <= 1_229 && to >= 1_220 && span > 3 {
                        return rpc_err(&id, -32005, "Log response size exceeded");
                    }
                    let out: Vec<Value> = (from..=to)
                        .filter(|b| b.is_multiple_of(5))
                        .map(|b| synthetic_log(b, 0))
                        .collect();
                    rpc_ok(&id, &Value::Array(out))
                };
                req.as_array().map_or_else(
                    || eval_one(&req),
                    |arr| {
                        saw_batch.store(true, Ordering::SeqCst);
                        Value::Array(arr.iter().map(eval_one).collect())
                    },
                )
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let mut scan = LogScanRequest::new(chain, 1_000, 1_499).with_max_chunk_size(10);
    scan.initial_chunk_size = 10;
    let logs = client
        .get_logs_adaptive(&scan)
        .await
        .expect("partial batch error recovery ok");
    let expected: Vec<(u64, u64)> = (1_000_u64..=1_499)
        .filter(|b| b.is_multiple_of(5))
        .map(|b| (b, 0))
        .collect();
    assert_exact_log_pairs(&logs, &expected);
    assert!(
        saw_batch.load(Ordering::SeqCst),
        "expected JSON-RPC array batches to be exercised"
    );
    assert!(
        client.is_json_rpc_batch_supported(chain),
        "per-item -32005 inside a batch must NOT permanently disable chain batching"
    );
}

fn one_log_per_window(item: &Value) -> Value {
    let (from, _) = extract_filter_range(item);
    rpc_ok(
        item.get("id").unwrap_or(&Value::Null),
        &json!([synthetic_log(from, 0)]),
    )
}

#[tokio::test]
async fn batch_missing_response_id_replays_the_whole_array_once_per_scan() {
    let chain = Chain::EthereumMainnet;
    let remaining = Arc::new(AtomicUsize::new(0));
    let singles = Arc::new(AtomicUsize::new(0));
    let url = spawn_batch_capable_mock(chain, {
        let remaining = Arc::clone(&remaining);
        let singles = Arc::clone(&singles);
        move |req| {
            let remaining = Arc::clone(&remaining);
            let singles = Arc::clone(&singles);
            async move {
                let Some(arr) = req.as_array() else {
                    singles.fetch_add(1, Ordering::SeqCst);
                    return one_log_per_window(&req);
                };
                let mut replies: Vec<_> = arr.iter().rev().map(one_log_per_window).collect();
                if remaining
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
                {
                    let _ = replies.pop();
                    // Even a matched sibling from the incomplete array must be discarded.
                    let sibling = replies.first_mut().unwrap();
                    *sibling.get_mut("result").unwrap() = json!([synthetic_log(9_999, 0)]);
                }
                Value::Array(replies)
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    // One initial probe followed by two waves of 16 full, 16-item batches.
    let scan = LogScanRequest::new(chain, 1, 513).with_max_chunk_size(1);
    let expected: Vec<_> = (1..=513).map(|block| (block, 0)).collect();
    for omissions in [1, 1, 2] {
        remaining.store(omissions, Ordering::SeqCst);
        singles.store(0, Ordering::SeqCst);
        let logs = client.get_logs_adaptive(&scan).await.unwrap();
        assert_exact_log_pairs(&logs, &expected);
        assert_eq!(remaining.load(Ordering::SeqCst), 0);
        assert_eq!(client.is_json_rpc_batch_supported(chain), omissions == 1);
        if omissions == 1 {
            assert_eq!(singles.load(Ordering::SeqCst), 1 + 16);
        }
    }
}

#[tokio::test]
async fn ambiguous_or_rejected_log_batches_still_disable_batching() {
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        OneOfTwo,
        TwoMissing,
        MixedRejection,
        NodeError,
        Dropped,
    }

    let chain = Chain::Base;
    for (fault, windows) in [
        (Fault::OneOfTwo, 33),
        (Fault::TwoMissing, 65),
        (Fault::MixedRejection, 65),
        (Fault::NodeError, 65),
        (Fault::Dropped, 65),
    ] {
        let url = spawn_batch_capable_mock(chain, move |req| async move {
            let Some(arr) = req.as_array() else {
                return one_log_per_window(&req);
            };
            let mut replies: Vec<_> = arr.iter().map(one_log_per_window).collect();
            let first = arr.first().unwrap();
            // Only damage the array immediately after the initial single probe.
            if extract_filter_range(first).0 == 2 {
                let id = first.get("id").unwrap();
                match fault {
                    Fault::OneOfTwo => {
                        let _ = replies.pop();
                    }
                    Fault::TwoMissing => replies.truncate(arr.len() - 2),
                    Fault::MixedRejection => {
                        let _ = replies.pop();
                        *replies.first_mut().unwrap() = rpc_err(id, -32601, "method not found");
                    }
                    Fault::NodeError => {
                        *replies.first_mut().unwrap() =
                            rpc_err(id, -32001, "missing response for request with ID 0");
                    }
                    Fault::Dropped => return Value::Null,
                }
            }
            Value::Array(replies)
        })
        .await
        .unwrap();
        let client = test_client(chain, url).unwrap();
        let scan = LogScanRequest::new(chain, 1, windows).with_max_chunk_size(1);
        let logs = client.get_logs_adaptive(&scan).await.unwrap();
        let expected: Vec<_> = (1..=windows).map(|block| (block, 0)).collect();
        assert_exact_log_pairs(&logs, &expected);
        assert!(!client.is_json_rpc_batch_supported(chain), "{fault:?}");
    }
}

#[tokio::test]
async fn out_of_order_latency_injection_preserves_strict_ascending_order_and_completeness() {
    let chain = Chain::Base;
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let concurrency_ready = Arc::new(AtomicBool::new(false));
    let concurrency_notify = Arc::new(tokio::sync::Notify::new());
    let release_early = Arc::new(AtomicBool::new(false));
    let release_notify = Arc::new(tokio::sync::Notify::new());

    let url = spawn_raw_http_mock(chain, {
        let max_in_flight = Arc::clone(&max_in_flight);
        let in_flight = Arc::clone(&in_flight);
        let concurrency_ready = Arc::clone(&concurrency_ready);
        let concurrency_notify = Arc::clone(&concurrency_notify);
        let release_early = Arc::clone(&release_early);
        let release_notify = Arc::clone(&release_notify);
        move |req| {
            let max_in_flight = Arc::clone(&max_in_flight);
            let in_flight = Arc::clone(&in_flight);
            let concurrency_ready = Arc::clone(&concurrency_ready);
            let concurrency_notify = Arc::clone(&concurrency_notify);
            let release_early = Arc::clone(&release_early);
            let release_notify = Arc::clone(&release_notify);
            async move {
                let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_in_flight.fetch_max(active, Ordering::SeqCst);
                if active >= 4 && !concurrency_ready.swap(true, Ordering::SeqCst) {
                    concurrency_notify.notify_waiters();
                }

                let first_from = req.as_array().map_or_else(
                    || extract_filter_range(&req).0,
                    |arr| arr.first().map_or(0, |item| extract_filter_range(item).0),
                );
                // Deterministic barrier: hold earlier pipelined batches until >= 4 requests are
                // concurrently in flight and a later range (>= 10_400) has completed first, so
                // responses deterministically arrive out of order without wall-clock sleeps.
                if req.is_array() {
                    if first_from < 10_400 {
                        let notified = release_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if !release_early.load(Ordering::SeqCst) {
                            let _ = tokio::time::timeout(Duration::from_secs(2), notified).await;
                        }
                    } else {
                        let notified = concurrency_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if !concurrency_ready.load(Ordering::SeqCst) {
                            let _ = tokio::time::timeout(Duration::from_secs(2), notified).await;
                        }
                    }
                }
                in_flight.fetch_sub(1, Ordering::SeqCst);

                let mut pairs = Vec::with_capacity(8);
                let body = format_batch_or_single(&req, |item, buf| {
                    let id = item.get("id").unwrap_or(&Value::Null);
                    let (from, to) = extract_filter_range(item);
                    pairs.clear();
                    for blk in from..=to {
                        if blk.is_multiple_of(3) {
                            pairs.push((blk, 0));
                            pairs.push((blk, 1));
                        }
                    }
                    append_rpc_ok_logs(buf, id, &pairs);
                });
                if req.is_array()
                    && first_from >= 10_400
                    && !release_early.swap(true, Ordering::SeqCst)
                {
                    release_notify.notify_waiters();
                }
                Some((200, "OK", body))
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let mut scan = LogScanRequest::new(chain, 10_000, 10_599).with_max_chunk_size(10);
    scan.initial_chunk_size = 10;
    let logs = client
        .get_logs_adaptive(&scan)
        .await
        .expect("out-of-order scan ok");

    let mut expected = Vec::new();
    for blk in 10_000_u64..=10_599 {
        if blk.is_multiple_of(3) {
            expected.push((blk, 0));
            expected.push((blk, 1));
        }
    }
    assert_exact_log_pairs(&logs, &expected);
    assert!(
        max_in_flight.load(Ordering::SeqCst) >= 4,
        "expected pipelined concurrency >= 4"
    );
}

#[tokio::test]
async fn dense_middle_pocket_splits_locally_without_freezing_global_chunk_size() {
    let chain = Chain::EthereumMainnet;
    let base = 2_000_000_u64;
    let pocket_from = base + 300_000;
    let pocket_to = pocket_from + 19;
    let end_block = base + 999_999;

    let post_pocket_max_span = Arc::new(AtomicU64::new(0));

    let url = spawn_batch_capable_mock(chain, {
        let post_pocket_max_span = Arc::clone(&post_pocket_max_span);
        move |req| {
            let post_pocket_max_span = Arc::clone(&post_pocket_max_span);
            async move {
                let eval_one = |item: &Value| -> Value {
                    let id = item.get("id").cloned().unwrap_or(Value::Null);
                    let (from, to) = extract_filter_range(item);
                    let span = to.saturating_sub(from).saturating_add(1);
                    let overlaps_pocket = from <= pocket_to && to >= pocket_from;
                    if overlaps_pocket && span > 5 {
                        return rpc_err(&id, -32005, "Log response size exceeded");
                    }
                    if from > pocket_to {
                        post_pocket_max_span.fetch_max(span, Ordering::SeqCst);
                    }
                    let mut out = Vec::new();
                    if overlaps_pocket {
                        let lo = from.max(pocket_from);
                        let hi = to.min(pocket_to);
                        for blk in lo..=hi {
                            out.push(synthetic_log(blk, 0));
                        }
                    }
                    rpc_ok(&id, &Value::Array(out))
                };
                req.as_array().map_or_else(
                    || eval_one(&req),
                    |arr| Value::Array(arr.iter().map(eval_one).collect()),
                )
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let scan = LogScanRequest::new(chain, base, end_block);
    let logs = client.get_logs_adaptive(&scan).await.expect("scan ok");
    let expected: Vec<(u64, u64)> = (pocket_from..=pocket_to).map(|b| (b, 0)).collect();
    assert_exact_log_pairs(&logs, &expected);

    let post_max = post_pocket_max_span.load(Ordering::SeqCst);
    assert!(
        post_max >= 32_000,
        "local middle dense pocket must NOT freeze global chunk size; post-pocket max_span={post_max}"
    );
}

#[tokio::test(start_paused = true)]
async fn rate_limit_429_and_transient_timeouts_recover_and_single_block_limit_fails_closed() {
    let _clock_guard = spawn_paused_clock_pacing_guard();
    // 1. Periodic 429 rate-limits + transient timeouts recover cleanly with exact log parity.
    {
        let chain = Chain::Base;
        let seq = Arc::new(AtomicU64::new(0));
        let url = spawn_batch_capable_mock(chain, {
            let seq = Arc::clone(&seq);
            move |req| {
                let seq = Arc::clone(&seq);
                async move {
                    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let eval_one = |item: &Value| -> Value {
                        let id = item.get("id").cloned().unwrap_or(Value::Null);
                        if n == 2 || n == 6 {
                            return rpc_err(&id, -32005, "429 Too Many Requests: rate-limit");
                        }
                        if n == 4 {
                            return rpc_err(&id, -32000, "upstream request timed out");
                        }
                        let (from, to) = extract_filter_range(item);
                        let mut out = Vec::new();
                        let first = if from.is_multiple_of(5_000) {
                            from
                        } else {
                            from + (5_000 - (from % 5_000))
                        };
                        let mut blk = first;
                        while blk <= to {
                            out.push(synthetic_log(blk, 0));
                            blk = blk.saturating_add(5_000);
                        }
                        rpc_ok(&id, &Value::Array(out))
                    };
                    req.as_array().map_or_else(
                        || eval_one(&req),
                        |arr| Value::Array(arr.iter().map(eval_one).collect()),
                    )
                }
            }
        })
        .await
        .unwrap();

        let client = test_client(chain, url).unwrap();
        let scan = LogScanRequest::new(chain, 100_000, 199_999);
        let logs = client
            .get_logs_adaptive(&scan)
            .await
            .expect("429 & transient timeout recovery");
        let expected: Vec<(u64, u64)> = (0_u64..20).map(|i| (100_000 + i * 5_000, 0)).collect();
        assert_exact_log_pairs(&logs, &expected);
    }

    // 2. Fail closed on the same block for wide, promoted and single-block scans.
    {
        let chain = Chain::EthereumMainnet;
        let poison_block = 50_025_u64;
        let url = spawn_batch_capable_mock(chain, move |req| async move {
            let eval_one = |item: &Value| -> Value {
                let id = item.get("id").cloned().unwrap_or(Value::Null);
                let (from, to) = extract_filter_range(item);
                if from <= poison_block && poison_block <= to {
                    return rpc_err(&id, -32005, "Log response size exceeded");
                }
                rpc_ok(&id, &Value::Array(Vec::new()))
            };
            req.as_array().map_or_else(
                || eval_one(&req),
                |arr| Value::Array(arr.iter().map(eval_one).collect()),
            )
        })
        .await
        .unwrap();

        let client = test_client(chain, url).unwrap();
        for (from, to, initial) in [
            (50_000, 50_099, 10),
            (50_000, 50_099, 100),
            (poison_block, poison_block, 100),
        ] {
            let mut scan = LogScanRequest::new(chain, from, to);
            scan.initial_chunk_size = initial;
            let err = client
                .get_logs_adaptive(&scan)
                .await
                .expect_err("must fail closed at 1-block granularity");
            assert!(
                matches!(err, RpcError::ChunkLimitExhausted { block, .. } if block == poison_block),
                "expected ChunkLimitExhausted at {poison_block}, got {err:?}"
            );
        }
    }
}

async fn verify_dense_upward_probe_pocket_recovers_to_50k(
    dense_end_excl: u64,
) -> Result<(), String> {
    let chain = Chain::EthereumMainnet;
    let end_block = 1_299_999_u64;
    let post_dense_max_span = Arc::new(AtomicU64::new(0));
    let http_posts = Arc::new(AtomicUsize::new(0));

    let url = spawn_raw_http_mock(chain, {
        let post_dense_max_span = Arc::clone(&post_dense_max_span);
        let http_posts = Arc::clone(&http_posts);
        move |req| {
            let post_dense_max_span = Arc::clone(&post_dense_max_span);
            let http_posts = Arc::clone(&http_posts);
            async move {
                http_posts.fetch_add(1, Ordering::SeqCst);
                let mut pairs = Vec::with_capacity(204);
                let body = format_batch_or_single(&req, |item, buf| {
                    let id = item.get("id").unwrap_or(&Value::Null);
                    let (from, to) = extract_filter_range(item);
                    let span = to.saturating_sub(from).saturating_add(1);

                    // Dense pocket emits 1 log every 10 blocks (200 logs / 2k blocks => Dense,
                    // capped at 200 logs/call) while sparse tail emits 1 log every 50_000 blocks.
                    pairs.clear();
                    if from < dense_end_excl && to >= 1_000 {
                        let lo = from.max(1_000);
                        let hi = to.min(dense_end_excl - 1);
                        let first = if lo.is_multiple_of(10) {
                            lo
                        } else {
                            lo + (10 - (lo % 10))
                        };
                        let mut blk = first;
                        while blk <= hi {
                            pairs.push((blk, 0));
                            if pairs.len() > 200 {
                                break;
                            }
                            blk = blk.saturating_add(10);
                        }
                    }
                    if pairs.len() <= 200 && to >= dense_end_excl {
                        let lo = from.max(dense_end_excl);
                        let first = if lo.is_multiple_of(50_000) {
                            lo
                        } else {
                            lo + (50_000 - (lo % 50_000))
                        };
                        let mut blk = first;
                        while blk <= to {
                            pairs.push((blk, 0));
                            if pairs.len() > 200 {
                                break;
                            }
                            blk = blk.saturating_add(50_000);
                        }
                    }
                    if pairs.len() > 200 {
                        append_rpc_err(buf, id, -32005, "Log response size exceeded");
                        return;
                    }
                    if from >= dense_end_excl {
                        post_dense_max_span.fetch_max(span, Ordering::SeqCst);
                    }
                    append_rpc_ok_logs(buf, id, &pairs);
                });
                Some((200, "OK", body))
            }
        }
    })
    .await?;

    let client = test_client(chain, url).map_err(|err| err.to_string())?;
    let scan = LogScanRequest::new(chain, 0, end_block);
    let logs = client
        .get_logs_adaptive(&scan)
        .await
        .map_err(|err| format!("dense upward-probe pocket failed: {err}"))?;

    let mut expected = Vec::new();
    let mut blk = 1_000_u64;
    while blk < dense_end_excl {
        expected.push((blk, 0));
        blk += 10;
    }
    let mut sblk = if dense_end_excl.is_multiple_of(50_000) {
        dense_end_excl
    } else {
        dense_end_excl + (50_000 - (dense_end_excl % 50_000))
    };
    while sblk <= end_block {
        expected.push((sblk, 0));
        sblk += 50_000;
    }
    assert_exact_log_pairs(&logs, &expected);

    let max_span = post_dense_max_span.load(Ordering::SeqCst);
    assert_eq!(
        max_span, 50_000,
        "sparse tail after [1_000..{dense_end_excl}) must recover to 50_000-block chunks, got {max_span}"
    );
    let posts = http_posts.load(Ordering::SeqCst);
    assert!(
        posts <= 60,
        "expected <= 60 HTTP POSTs across 1.3M blocks after recovery, got {posts}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sparse_prefix_then_dense_upward_probe_pocket_recovers_to_50k_over_1_3m_blocks() {
    // Reproduces the exact Codex review scenario: 1.3M blocks with sparse [0..1_000), a dense
    // pocket at [1_000..63_000) (plus an extended [1_000..120_000) variant where even the 50k
    // ladder probe fails with generic -32005), and a sparse tail up to 1.3M blocks.
    tokio::try_join!(
        verify_dense_upward_probe_pocket_recovers_to_50k(63_000),
        verify_dense_upward_probe_pocket_recovers_to_50k(120_000),
    )
    .unwrap();
}

fn append_stride_15_reply(buf: &mut String, item: &Value, pairs: &mut Vec<(u64, u64)>) {
    let id = item.get("id").unwrap_or(&Value::Null);
    let (from, to) = extract_filter_range(item);
    pairs.clear();
    let first = from.next_multiple_of(15);
    let mut blk = first;
    while blk <= to {
        pairs.push((blk, 0));
        blk = blk.saturating_add(15);
    }
    append_rpc_ok_logs(buf, id, pairs);
}

#[derive(Clone, Copy)]
enum RateLimitMode {
    JsonRpc429,
    Http429,
}

impl RateLimitMode {
    const fn label(self) -> &'static str {
        match self {
            Self::JsonRpc429 => "jsonrpc_429",
            Self::Http429 => "http_429",
        }
    }
}

async fn verify_cu_limited_429_batch_halving(mode: RateLimitMode) -> Result<(), String> {
    let label = mode.label();
    let chain = Chain::Base;
    let base = 20_000_u64;
    let end_block = 22_999_u64; // 3,000 blocks @ chunk=10 => 300 disjoint windows
    let rejected_oversized = Arc::new(AtomicUsize::new(0));
    let max_rejected_batch = Arc::new(AtomicUsize::new(0));
    let succeeded_small_batches = Arc::new(AtomicUsize::new(0));

    let url = spawn_raw_http_mock(chain, {
        let rejected_oversized = Arc::clone(&rejected_oversized);
        let max_rejected_batch = Arc::clone(&max_rejected_batch);
        let succeeded_small_batches = Arc::clone(&succeeded_small_batches);
        move |req| {
            let rejected_oversized = Arc::clone(&rejected_oversized);
            let max_rejected_batch = Arc::clone(&max_rejected_batch);
            let succeeded_small_batches = Arc::clone(&succeeded_small_batches);
            async move {
                let mut pairs = Vec::with_capacity(4);
                if let Some(arr) = req.as_array() {
                    if arr.len() > 4 {
                        rejected_oversized.fetch_add(1, Ordering::SeqCst);
                        max_rejected_batch.fetch_max(arr.len(), Ordering::SeqCst);
                        if matches!(mode, RateLimitMode::Http429) {
                            return Some((
                                429,
                                "Too Many Requests",
                                r#"{"code":429,"message":"Your app has exceeded its compute units per second capacity"}"#
                                    .to_owned(),
                            ));
                        }
                        let body = format_batch_or_single(&req, |item, buf| {
                            let id = item.get("id").unwrap_or(&Value::Null);
                            append_rpc_err(
                                buf,
                                id,
                                -32005,
                                "429 Too Many Requests: compute units per second limit exceeded",
                            );
                        });
                        return Some((200, "OK", body));
                    }
                    if arr.len() >= 2 {
                        succeeded_small_batches.fetch_add(1, Ordering::SeqCst);
                    }
                    let body = format_batch_or_single(&req, |item, buf| {
                        append_stride_15_reply(buf, item, &mut pairs);
                    });
                    return Some((200, "OK", body));
                }

                let mut body = String::new();
                append_stride_15_reply(&mut body, &req, &mut pairs);
                Some((200, "OK", body))
            }
        }
    })
    .await?;

    let client = test_client(chain, url).map_err(|err| err.to_string())?;
    let mut scan = LogScanRequest::new(chain, base, end_block).with_max_chunk_size(10);
    scan.initial_chunk_size = 10;
    let logs = client
        .get_logs_adaptive(&scan)
        .await
        .map_err(|err| format!("{label}: CU-limited 429 scan failed: {err}"))?;

    let expected: Vec<(u64, u64)> = (base..=end_block)
        .filter(|b| b.is_multiple_of(15))
        .map(|b| (b, 0))
        .collect();
    assert_exact_log_pairs(&logs, &expected);
    assert!(
        rejected_oversized.load(Ordering::SeqCst) >= 1,
        "{label}: expected oversized batches > 4 to be rejected with 429"
    );
    assert!(
        max_rejected_batch.load(Ordering::SeqCst) > 4,
        "{label}: expected initial batch size > 4 before halving"
    );
    assert!(
        succeeded_small_batches.load(Ordering::SeqCst) >= 1,
        "{label}: expected active_batch_size to recover into 2..=4 small batches"
    );
    assert!(
        client.is_json_rpc_batch_supported(chain),
        "{label}: 429 batch halving must NOT permanently disable chain batching"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn cu_limited_upstream_429_on_batches_over_4_halves_batch_size_and_recovers_all_logs() {
    let _clock_guard = spawn_paused_clock_pacing_guard();
    // Tests both JSON-RPC per-item 429 and transport-level HTTP 429 against a CU/s-throttled
    // upstream that rejects every batch > 4 windows while succeeding on <= 4-window batches.
    tokio::try_join!(
        verify_cu_limited_429_batch_halving(RateLimitMode::JsonRpc429),
        verify_cu_limited_429_batch_halving(RateLimitMode::Http429),
    )
    .unwrap();
}

#[tokio::test]
async fn concurrent_scans_wait_for_a_shared_rate_limit() {
    // The node grants one call per 100 ms. Scans that back off on their own keep colliding, and
    // most of them run out of tries.
    let chain = Chain::Base;
    let last_grant = Arc::new(tokio::sync::Mutex::new(None::<tokio::time::Instant>));
    let calls = Arc::new(AtomicUsize::new(0));
    let url = spawn_batch_capable_mock(chain, move |req| {
        let last_grant = Arc::clone(&last_grant);
        let calls = Arc::clone(&calls);
        async move {
            let id = req.get("id").cloned().unwrap_or(Value::Null);
            let now = tokio::time::Instant::now();
            let mut last = last_grant.lock().await;
            if last.is_some_and(|last| now < last + Duration::from_millis(100)) {
                // As eRPC words it, depending on how many of its nodes have budget left.
                let names_the_limit = calls.fetch_add(1, Ordering::Relaxed).is_multiple_of(2);
                return if names_the_limit {
                    rpc_err(&id, -32005, "rate-limit exceeded")
                } else {
                    rpc_err(&id, -32603, "not enough participants: [node-a = 9dc1]")
                };
            }
            *last = Some(now);
            let (from, _) = extract_filter_range(&req);
            rpc_ok(&id, &json!([synthetic_log(from, 0)]))
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let scans = (0_u64..24).map(|scan| {
        let client = &client;
        async move {
            let from = 1_000 + scan * 100;
            let request = LogScanRequest::new(chain, from, from + 99);
            (from, client.get_logs_adaptive(&request).await)
        }
    });
    for (from, result) in futures_util::future::join_all(scans).await {
        let logs = result.expect("a throttled scan must wait for its turn");
        assert_exact_log_pairs(&logs, &[(from, 0)]);
    }
}

#[tokio::test]
async fn scans_wait_if_one_node_is_throttled_and_another_refuses_the_range() {
    // Of three nodes, one accepts 50 blocks and the others 100. So both of these have to answer,
    // and one of them has no budget left for some seconds when the scan asks for its last window.
    let chain = Chain::Base;
    let last_block = 10_999;
    let throttled_since = Arc::new(tokio::sync::Mutex::new(None));
    let url = spawn_batch_capable_mock(chain, move |req| {
        let throttled_since = Arc::clone(&throttled_since);
        async move {
            let mut throttled_since = throttled_since.lock().await;
            let mut answer = |item: &Value| {
                let id = item.get("id").cloned().unwrap_or(Value::Null);
                let (from, to) = extract_filter_range(item);
                if to - from >= 100 {
                    let detail = format!("range {} exceeds limit of 100", to - from);
                    return rpc_err(&id, -32602, &detail);
                }
                let now = tokio::time::Instant::now();
                let since = *throttled_since.get_or_insert(now);
                if to == last_block && now < since + Duration::from_secs(7) {
                    let labels = [
                        json!({"upstream": "a", "errorSummary": "ErrEndpointRequestTooLarge"}),
                        json!({"upstream": "b", "errorSummary": "ErrEndpointCapacityExceeded"}),
                        json!({"upstream": "c", "resultHash": "4f53cda1"}),
                    ];
                    return gateway_without_agreement(&id, "ErrConsensusLowParticipants", &labels);
                }
                rpc_ok(&id, &json!([synthetic_log(from, 0)]))
            };
            match req.as_array() {
                Some(items) => Value::Array(items.iter().map(answer).collect()),
                None => answer(&req),
            }
        }
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let request = LogScanRequest::new(chain, 10_000, last_block);
    let result = client.get_logs_adaptive(&request).await;
    let logs = result.expect("a throttled scan must wait for its turn");
    assert!(logs.len() >= 10, "{}", logs.len());
}

#[tokio::test]
async fn a_scan_that_lost_votes_asks_again_without_holding_back() {
    let chain = Chain::Base;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let url = spawn_batch_capable_mock(chain, move |req| {
        let call = seen.fetch_add(1, Ordering::Relaxed);
        async move {
            let id = req.get("id").cloned().unwrap_or(Value::Null);
            if call < 6 {
                return rpc_err(&id, -32603, "not enough participants: [node-a = 9dc1]");
            }
            let (from, _) = extract_filter_range(&req);
            rpc_ok(&id, &json!([synthetic_log(from, 0)]))
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let started = tokio::time::Instant::now();
    let logs = client
        .get_logs_adaptive(&LogScanRequest::new(chain, 1_000, 1_099))
        .await
        .unwrap();
    assert_exact_log_pairs(&logs, &[(1_000, 0)]);
    assert_eq!(calls.load(Ordering::Relaxed), 7);
    // Six waits for a test would take over three seconds.
    assert!(started.elapsed() < Duration::from_secs(2));
}

/// What eRPC 0.5.0 answers while it leaves out every node that could answer. It does not say why.
const NO_NODE: &str = "all upstream attempts failed";

/// Answers the first `refusals` log requests with `message`. Returns the client and the number of
/// requests so far.
async fn client_refused_with(
    chain: Chain,
    refusals: usize,
    message: &'static str,
) -> Result<(ErpcClient, Arc<AtomicUsize>), String> {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let url = spawn_batch_capable_mock(chain, move |req| {
        let call = seen.fetch_add(1, Ordering::Relaxed);
        async move {
            let id = req.get("id").cloned().unwrap_or(Value::Null);
            if call < refusals {
                return json!({"jsonrpc": "2.0", "id": id, "error": {
                    "code": -32603,
                    "message": message,
                    "data": {"code": "ErrUpstreamsExhausted", "message": message},
                }});
            }
            let (from, _) = extract_filter_range(&req);
            rpc_ok(&id, &json!([synthetic_log(from, 0)]))
        }
    })
    .await?;
    let client = test_client(chain, url).map_err(|error| error.to_string())?;
    Ok((client, calls))
}

#[tokio::test]
async fn a_scan_waits_while_the_gateway_has_no_node_to_ask() {
    let chain = Chain::Base;
    // A single request, then a scan that starts with arrays.
    for (to, windows) in [(1_099, 1), (40_999, 40)] {
        let (client, _) = client_refused_with(chain, 3, NO_NODE).await.unwrap();
        let request = LogScanRequest::new(chain, 1_000, to);
        let logs = client.get_logs_adaptive(&request).await;
        let logs = logs.expect("a gateway without a free node must be asked again");
        assert!(logs.len() <= windows && !logs.is_empty(), "{}", logs.len());
    }
}

#[tokio::test]
async fn a_gateway_that_never_has_a_node_ends_the_scan_after_ten_seconds() {
    let chain = Chain::Base;
    let (client, calls) = client_refused_with(chain, usize::MAX, NO_NODE)
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    let request = LogScanRequest::new(chain, 1_000, 40_999);
    let error = client.get_logs_adaptive(&request).await.unwrap_err();
    let waited = started.elapsed();
    assert!(error.to_string().contains(NO_NODE), "{error}");
    assert!(
        (Duration::from_secs(10)..Duration::from_secs(13)).contains(&waited),
        "{waited:?}"
    );
    let calls = calls.load(Ordering::Relaxed);
    assert!(calls < 80, "{calls}");
}

#[tokio::test]
async fn a_gateway_that_names_why_its_nodes_failed_is_not_asked_again() {
    let chain = Chain::Base;
    for cause in [
        "all upstream attempts failed (2 upstream missing data)",
        "all upstream attempts failed: ErrEndpointMissingData",
    ] {
        let (client, calls) = client_refused_with(chain, usize::MAX, cause).await.unwrap();
        let request = LogScanRequest::new(chain, 1_000, 1_099);
        let error = client.get_logs_adaptive(&request).await.unwrap_err();
        assert!(error.to_string().contains(cause), "{error}");
        assert_eq!(calls.load(Ordering::Relaxed), 1, "{cause}");
    }
}
