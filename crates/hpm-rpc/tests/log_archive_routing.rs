//! How `eth_getLogs` gets past gateway nodes that keep only the newest blocks: what is sent, with
//! which header, and how often. Refusals are copied from eRPC 0.5.0 and 0.7.0.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hpm_domain::Chain;
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, LogScanRequest, PathValidationMode, RpcError,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use url::Url;

const HEAD: u64 = 21_000_000;
/// Blocks kept by a "recent" node, as in `maxAvailableRecentBlocks`.
const KEPT: u64 = 128;

type Check = Result<(), String>;

/// One HTTP request as the gateway saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Post {
    /// Whether it carried `x-erpc-use-upstream: !*recent*`.
    skips_recent: bool,
    is_batch: bool,
    windows: Vec<(u64, u64)>,
}

/// One call as the handler sees it.
#[derive(Clone, Copy)]
struct Call {
    skips_recent: bool,
    is_batch: bool,
    /// Number of the HTTP request, from 0.
    post: usize,
    from: u64,
    to: u64,
}

impl Call {
    const fn needs_archive(self) -> bool {
        self.from + KEPT < HEAD
    }
}

struct Gateway {
    client: ErpcClient,
    posts: Arc<Mutex<Vec<Post>>>,
}

impl Gateway {
    /// Returns the requests seen since the last call.
    async fn take(&self) -> Vec<Post> {
        std::mem::take(&mut *self.posts.lock().await)
    }

    async fn scan(&self, from: u64, to: u64, width: u64) -> Result<Vec<u64>, RpcError> {
        let mut req = LogScanRequest::new(Chain::EthereumMainnet, from, to);
        req.initial_chunk_size = width;
        let logs = self
            .client
            .get_logs_adaptive(&req.with_max_chunk_size(width))
            .await?;
        Ok(logs.iter().filter_map(|log| log.block_number).collect())
    }
}

fn low_participants(participants: &str) -> Value {
    json!({
        "code": -32603,
        "message": format!("ErrConsensusLowParticipants: not enough participants: [{participants}]"),
        "data": {"code": "ErrConsensusLowParticipants", "message": "not enough participants"}
    })
}

/// A pruned node was picked as a voter.
fn pruned_voter() -> Value {
    low_participants("n/a = ErrUpstreamBlockUnavailable")
}

/// The same with another node's empty reply, whose hash happens to contain "429".
fn pruned_voter_and_429_in_a_hash() -> Value {
    low_participants(
        "n/a = ErrUpstreamBlockUnavailable, drpc-op-archive-10 = \
         e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
}

/// One node's own failure decides the vote.
fn node_failure(cause: &str) -> Value {
    json!({
        "code": -32603,
        "message": "read tcp 127.0.0.1:1->127.0.0.1:2: read: connection reset by peer",
        "data": {"code": "ErrUpstreamRequest", "cause": {"code": cause}}
    })
}

/// Two pruned nodes were picked and agree that they lack the block.
fn two_pruned_voters() -> Value {
    json!({
        "code": -32014,
        "message": "block not available: block not found for eth_getLogs",
        "data": {"code": "ErrUpstreamBlockUnavailable"}
    })
}

fn hex(value: Option<&Value>) -> u64 {
    value
        .and_then(Value::as_str)
        .and_then(|raw| u64::from_str_radix(raw.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0)
}

/// One log in the first block of the window.
fn answer(id: Option<&Value>, call: Call, outcome: Result<(), Value>) -> Value {
    match outcome {
        Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
        Ok(()) => json!({"jsonrpc": "2.0", "id": id, "result": [{
            "address": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "topics": [],
            "data": "0x",
            "blockHash": format!("0x{:064x}", call.from),
            "blockNumber": format!("0x{:x}", call.from),
            "transactionHash": format!("0x{:064x}", 2),
            "transactionIndex": "0x0",
            "logIndex": "0x0",
            "removed": false
        }]}),
    }
}

async fn read_post(reader: &mut BufReader<tokio::net::TcpStream>) -> Option<(bool, Value)> {
    let (mut length, mut skips_recent) = (0, false);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let Some((name, value)) = line.split_once(':') else {
            if line.trim().is_empty() {
                break;
            }
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().ok()?;
        } else if name.eq_ignore_ascii_case("x-erpc-use-upstream") {
            skips_recent = value.trim() == "!*recent*";
        }
    }
    let mut body = vec![0; length];
    let _ = reader.read_exact(&mut body).await.ok()?;
    Some((skips_recent, serde_json::from_slice(&body).ok()?))
}

/// Starts a gateway that answers each call with `handler`. An error of `null` makes it close the
/// connection instead of replying.
async fn gateway<F>(handler: F) -> Result<Gateway, String>
where
    F: Fn(Call) -> Result<(), Value> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let posts = Arc::new(Mutex::new(Vec::new()));
    let (seen, handler) = (Arc::clone(&posts), Arc::new(handler));
    let count = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (seen, handler) = (Arc::clone(&seen), Arc::clone(&handler));
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                while let Some((skips_recent, body)) = read_post(&mut reader).await {
                    let is_batch = body.is_array();
                    let items = body
                        .as_array()
                        .map_or_else(|| vec![body.clone()], Vec::clone);
                    let windows: Vec<(u64, u64)> = items
                        .iter()
                        .map(|item| {
                            let filter = item.pointer("/params/0");
                            let bound = |key| hex(filter.and_then(|f| f.get(key)));
                            (bound("fromBlock"), bound("toBlock"))
                        })
                        .collect();
                    let post = count.fetch_add(1, Ordering::SeqCst);
                    seen.lock().await.push(Post {
                        skips_recent,
                        is_batch,
                        windows: windows.clone(),
                    });
                    let mut replies: Vec<Value> = items
                        .iter()
                        .zip(windows)
                        .map(|(item, (from, to))| {
                            let call = Call {
                                skips_recent,
                                is_batch,
                                post,
                                from,
                                to,
                            };
                            answer(item.get("id"), call, handler(call))
                        })
                        .collect();
                    if replies
                        .iter()
                        .any(|reply| reply.get("error") == Some(&Value::Null))
                    {
                        return;
                    }
                    let reply = if is_batch {
                        Value::Array(replies)
                    } else {
                        replies.pop().unwrap_or(Value::Null)
                    }
                    .to_string();
                    let wire = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{reply}",
                        reply.len()
                    );
                    if reader.get_mut().write_all(wire.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let url = Url::parse(&format!("http://{addr}/main/evm/1")).map_err(|e| e.to_string())?;
    let config = ErpcConfig::from_endpoints(
        BTreeMap::from([(Chain::EthereumMainnet, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .map_err(|e| e.to_string())?;
    let client = ErpcClient::new(config).map_err(|e| e.to_string())?;
    Ok(Gateway { client, posts })
}

fn plain(from: u64, to: u64) -> Post {
    Post {
        skips_recent: false,
        is_batch: false,
        windows: vec![(from, to)],
    }
}

fn skipping(from: u64, to: u64) -> Post {
    Post {
        skips_recent: true,
        ..plain(from, to)
    }
}

fn expect<T: PartialEq + std::fmt::Debug>(what: &str, got: &T, want: &T) -> Check {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got:?}, want {want:?}"))
    }
}

/// Refuses old blocks as long as a pruned node may be asked.
fn picks_a_pruned_voter(call: Call) -> Result<(), Value> {
    if call.needs_archive() && !call.skips_recent {
        Err(pruned_voter())
    } else {
        Ok(())
    }
}

#[tokio::test]
async fn a_refused_old_read_is_repeated_once_without_recent_nodes() -> Check {
    let (from, to) = (HEAD - 50_000, HEAD - 49_900);
    for refusal in [
        pruned_voter,
        pruned_voter_and_429_in_a_hash,
        two_pruned_voters,
    ] {
        let gateway = gateway(move |call| {
            if call.skips_recent {
                Ok(())
            } else {
                Err(refusal())
            }
        })
        .await?;
        let logs = gateway
            .scan(from, to, 1_000)
            .await
            .map_err(|e| e.to_string())?;
        expect("logs", &logs, &vec![from])?;
        let want = vec![plain(from, to), skipping(from, to)];
        expect("requests", &gateway.take().await, &want)?;
    }
    Ok(())
}

#[tokio::test]
async fn later_old_windows_skip_recent_nodes_at_once_and_the_newest_never_do() -> Check {
    let gateway = gateway(picks_a_pruned_voter).await?;
    // Three windows of 1,000 blocks, then one inside the newest 128.
    let from = HEAD - 3_049;
    let want: Vec<u64> = (0..4).map(|i| from + i * 1_000).collect();
    for (scan, posts) in [("first", 5), ("second", 4)] {
        let logs = gateway
            .scan(from, HEAD, 1_000)
            .await
            .map_err(|e| e.to_string())?;
        expect("logs", &logs, &want)?;
        let seen = gateway.take().await;
        expect(scan, &seen.len(), &posts)?;
        for (i, post) in seen.iter().enumerate() {
            let newest = post.windows.iter().any(|w| w.0 + KEPT >= HEAD);
            if newest == post.skips_recent && !(scan == "first" && i == 0) {
                return Err(format!("wrong header in the {scan} scan: {seen:?}"));
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn nothing_changes_while_no_read_is_refused() -> Check {
    let gateway = gateway(|_| Ok(())).await?;
    let width = 1_000;
    let logs = gateway
        .scan(HEAD - 59_999, HEAD, width)
        .await
        .map_err(|e| e.to_string())?;
    expect("logs", &logs.len(), &60)?;
    let posts = gateway.take().await;
    if posts.iter().any(|post| post.skips_recent) {
        return Err(format!("a header without need: {posts:?}"));
    }
    let windows: usize = posts.iter().map(|post| post.windows.len()).sum();
    expect("each window is read once", &windows, &60)
}

#[tokio::test]
async fn a_mixed_batch_repeats_only_its_refused_old_windows() -> Check {
    // Refuses old windows in batches only, so that the first batches carry no header.
    let gateway = gateway(|call| {
        if call.is_batch {
            picks_a_pruned_voter(call)
        } else {
            Ok(())
        }
    })
    .await?;
    // The last window has 50 blocks.
    let from = HEAD - 60_049;
    let logs = gateway
        .scan(from, HEAD, 1_000)
        .await
        .map_err(|e| e.to_string())?;
    let want: Vec<u64> = (0..61).map(|i| from + i * 1_000).collect();
    expect("logs", &logs, &want)?;

    let posts = gateway.take().await;
    let is_newest = |w: &(u64, u64)| w.0 + KEPT >= HEAD;
    let newest: Vec<&Post> = posts
        .iter()
        .filter(|post| post.windows.iter().any(is_newest))
        .collect();
    if newest.iter().any(|post| post.skips_recent) || newest.len() != 1 {
        return Err(format!("the newest window has to go out once: {newest:?}"));
    }
    if !posts.iter().any(|post| post.skips_recent && post.is_batch) {
        return Err(format!("no batch skipped recent nodes: {posts:?}"));
    }
    let mut sent: BTreeMap<(u64, u64), usize> = BTreeMap::new();
    for window in posts.iter().flat_map(|post| &post.windows) {
        *sent.entry(*window).or_default() += 1;
    }
    if sent.values().any(|&times| times > 2) {
        return Err(format!("a window went out more than twice: {sent:?}"));
    }
    Ok(())
}

#[tokio::test]
async fn a_repeated_batch_whose_reply_is_lost_is_sent_again() -> Check {
    let lost = AtomicUsize::new(usize::MAX);
    let gateway = gateway(move |call| {
        // The first batch with the header repeats one that was refused.
        if call.is_batch
            && call.skips_recent
            && lost.fetch_min(call.post, Ordering::SeqCst) >= call.post
        {
            Err(Value::Null)
        } else if call.is_batch {
            picks_a_pruned_voter(call)
        } else {
            Ok(())
        }
    })
    .await?;
    let from = HEAD - 60_049;
    let logs = gateway
        .scan(from, HEAD, 1_000)
        .await
        .map_err(|e| e.to_string())?;
    let want: Vec<u64> = (0..61).map(|i| from + i * 1_000).collect();
    expect("logs", &logs, &want)
}

#[tokio::test]
async fn a_failing_repeat_names_both_errors_after_two_requests() -> Check {
    let gateway = gateway(|call| {
        Err(if call.skips_recent {
            let message = "all upstream attempts failed (2 upstream missing data)";
            json!({"code": -32603, "message": message})
        } else {
            pruned_voter()
        })
    })
    .await?;
    let error = match gateway.scan(HEAD - 50_000, HEAD - 49_900, 1_000).await {
        Err(error) => error.to_string(),
        Ok(logs) => return Err(format!("unexpected logs: {logs:?}")),
    };
    for part in [
        "ErrUpstreamBlockUnavailable",
        "all upstream attempts failed",
    ] {
        if !error.contains(part) {
            return Err(format!("{part} is lost: {error}"));
        }
    }
    expect("requests", &gateway.take().await.len(), &2)
}

#[tokio::test]
async fn limits_and_throttling_on_the_repeat_are_handled_as_usual() -> Check {
    // The archives refuse more than 500 blocks and throttle one read.
    let gateway = gateway(|call| {
        if !call.skips_recent {
            Err(pruned_voter())
        } else if call.to - call.from >= 500 {
            Err(json!({"code": -32005, "message": "query returned more than 10000 results"}))
        } else if call.post == 3 {
            Err(json!({"code": -32005, "message": "rate limit exceeded"}))
        } else {
            Ok(())
        }
    })
    .await?;
    let from = HEAD - 50_000;
    let logs = gateway
        .scan(from, from + 999, 1_000)
        .await
        .map_err(|e| e.to_string())?;
    expect("logs", &logs, &vec![from, from + 500])
}

#[tokio::test]
async fn recent_nodes_that_lack_the_block_do_not_hide_the_first_error() -> Check {
    // From the third request on, an archive is down.
    let gateway = gateway(|call| match (call.post, call.skips_recent) {
        (_, false) => Err(two_pruned_voters()),
        (2.., true) => Err(node_failure("ErrEndpointTransportFailure")),
        _ => Ok(()),
    })
    .await?;
    let (from, to) = (HEAD - 50_000, HEAD - 49_000);
    let logs = gateway
        .scan(from, to, 2_000)
        .await
        .map_err(|e| e.to_string())?;
    expect("logs", &logs, &vec![from])?;
    match gateway.scan(from, to, 2_000).await {
        Err(error) if error.to_string().contains("ErrEndpointTransportFailure") => Ok(()),
        other => Err(format!("the archive's failure is lost: {other:?}")),
    }
}

#[tokio::test]
async fn a_read_that_fails_without_recent_nodes_still_gets_the_usual_try() -> Check {
    // From the third request on, too few archives are left.
    let gateway = gateway(|call| match (call.post, call.skips_recent) {
        (0, _) => Err(pruned_voter()),
        (2.., true) => Err(low_participants("n/a = ErrUpstreamsExhausted")),
        _ => Ok(()),
    })
    .await?;
    let (from, to) = (HEAD - 50_000, HEAD - 49_000);
    for (scan, headers) in [
        ("first", vec![false, true]),
        // Six repeats for the missing votes come first.
        ("second", [vec![true; 7], vec![false]].concat()),
        // The failure is remembered as well.
        ("third", vec![false]),
    ] {
        let logs = gateway
            .scan(from, to, 2_000)
            .await
            .map_err(|e| format!("{scan}: {e}"))?;
        expect("logs", &logs, &vec![from])?;
        let sent: Vec<bool> = gateway
            .take()
            .await
            .iter()
            .map(|post| post.skips_recent)
            .collect();
        expect(scan, &sent, &headers)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_failed_node_is_avoided_for_old_windows_only() -> Check {
    for cause in ["ErrEndpointTransportFailure", "ErrEndpointCapacityExceeded"] {
        let gateway = gateway(move |call| {
            if call.skips_recent {
                Ok(())
            } else {
                Err(node_failure(cause))
            }
        })
        .await?;
        let (from, to) = (HEAD - 50_000, HEAD - 49_000);
        let logs = gateway
            .scan(from, to, 2_000)
            .await
            .map_err(|e| e.to_string())?;
        expect("logs", &logs, &vec![from])?;
        expect("old", &gateway.take().await.len(), &2)?;
        if gateway.scan(HEAD - 100, HEAD, 2_000).await.is_ok() {
            return Err(String::from("the newest blocks were read"));
        }
        expect(
            "newest",
            &gateway.take().await,
            &vec![plain(HEAD - 100, HEAD)],
        )?;
    }
    Ok(())
}

#[tokio::test]
async fn errors_that_no_other_node_can_cure_get_no_second_request() -> Check {
    for (code, message) in [
        (-32602, "invalid params"),
        // Not from eRPC: a direct provider without the block.
        (-32000, "missing trie node"),
        (-32000, "block range extends beyond current head block"),
    ] {
        let gateway = gateway(move |_| Err(json!({"code": code, "message": message}))).await?;
        if gateway
            .scan(HEAD - 50_000, HEAD - 50_000, 2_000)
            .await
            .is_ok()
        {
            return Err(String::from("unexpected logs"));
        }
        expect(message, &gateway.take().await.len(), &1)?;
    }
    Ok(())
}

/// The header leaves out nodes by name, so the shipped names have to say which nodes are pruned.
#[test]
fn shipped_gateways_call_exactly_their_pruned_nodes_recent() -> Check {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for path in ["infra/erpc/erpc.yaml", "infra/k8s/base/03-erpc.yaml"] {
        let config = std::fs::read_to_string(root.join(path)).map_err(|e| e.to_string())?;
        let mut kept_blocks: BTreeMap<&str, Option<u64>> = BTreeMap::new();
        let mut node = "";
        for line in config.lines().map(str::trim) {
            if let Some(id) = line.strip_prefix("- id: ") {
                node = id;
            } else if line.starts_with("endpoint: ") {
                let _ = kept_blocks.entry(node).or_default();
            } else if let Some(kept) = line.strip_prefix("maxAvailableRecentBlocks: ") {
                let _ = kept_blocks.insert(node, kept.parse().ok());
            }
        }
        if !kept_blocks.values().any(Option::is_some) {
            return Err(String::from("no pruned node found"));
        }
        for (node, kept) in kept_blocks {
            let want = node.contains("recent").then_some(KEPT);
            expect(node, &kept, &want)?;
        }
    }
    Ok(())
}
