//! What the `_retrying` reads take for an answer, how long they repeat what is not one, and when
//! they ask for less at once.
#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a malformed request or fixture in the loopback node should abort the test"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, U256, hex};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use futures_util::stream::{self, StreamExt};
use hpm_domain::{Chain, UnavailableReason};
use hpm_rpc::multicall::{
    MULTICALL3_ADDRESS, MulticallRequest, MulticallResult, Result3, aggregate3Call,
};
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, KnownReplies, LogScanRequest, PathValidationMode,
    RpcError, SnapshotHeader, remember_unreadable, unreadable_contracts,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Mutex;

const CHAIN: Chain = Chain::Base;
const SHORT: Duration = Duration::from_millis(600);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Reply {
    /// The correct result.
    Good,
    /// A JSON-RPC error with HTTP status 200.
    Rpc(i64, &'static str),
    /// Missing state as the most frequent error of the upstreams in this tally by eRPC.
    MissingState(&'static str),
    /// A JSON-RPC error with another HTTP status.
    HttpRpc(u16, i64, &'static str),
    /// As [`Self::Rpc`], with this `data`.
    RpcData(i64, &'static str, &'static str),
    /// This HTTP status, header line and body. The body is cut off if the header promises more.
    Raw(u16, &'static str, &'static str),
    /// This text as the result.
    Output(&'static str),
    /// An aggregate whose calls return this many bytes each.
    Lengths(&'static [usize]),
    /// The correct result after a delay.
    Slow(Duration),
}

/// The replies to the first state reads, and the reply to all later ones.
#[derive(Clone, Copy, Debug)]
struct Script(&'static [Reply], Reply);

/// What a contract does for which no aggregate runs.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Poison {
    /// It uses up any gas.
    Burning,
    /// It has a value, but needs too much gas for an aggregate with others. With little gas, it
    /// succeeds as well.
    Hungry,
    /// It returns too much.
    Long,
    /// It uses up any gas, unless it gets little.
    Hiding,
}

/// Replies to state reads as the script says. Headers are always served, with `live` as their hash.
struct Node {
    script: Script,
    live: B256,
    /// Reply to every aggregate with a call to this contract, and how the program sees that.
    poison: Option<(Address, Reply)>,
    poison_is: Poison,
    /// Reply to every request with the [program](asked).
    apart: Option<Reply>,
    /// Whether an aggregate in the program would need more gas than the node allows. Such a node has
    /// enough for one with nothing but that contract.
    has_little_gas: bool,
    /// Reply to every request with more calls than this.
    most_calls: (usize, Reply),
    /// Reply to every `eth_getCode`.
    code: Reply,
    /// Reply to every `eth_getBalance`, unless the script is for that method.
    balance: Option<Reply>,
    /// Block whose balances arrive all the same.
    kept: Option<B256>,
    /// Header line of every reply to a balance read.
    asked: &'static str,
    /// Status and body for the health checks whose name contains the text. The others succeed.
    health: (&'static str, u16, &'static str),
    /// How often this happens before that health check succeeds as well.
    failures: AtomicUsize,
    /// Time before every reply.
    delay: Duration,
    reads: AtomicUsize,
    /// Requests that `code` or `balance` replied to.
    checks: AtomicUsize,
    /// Aggregates whose client closes the connection afterwards.
    closing: AtomicUsize,
    /// Calls in each aggregate, or blocks in each log query, in order of arrival.
    batches: Mutex<Vec<usize>>,
}

/// How the client has calls run.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Aggregate,
    /// The client's own program runs each call with little gas.
    Apart,
    /// The program runs the aggregate.
    Whole,
}

/// The contracts that an `eth_call` runs. In a request with the program, the calls follow the program,
/// each with the address and the length of its data in front.
fn asked(transaction: &Value) -> (Vec<Address>, Kind) {
    let targets_in = |aggregate: &[u8]| -> Option<Vec<Address>> {
        let aggregate = aggregate3Call::abi_decode(aggregate).ok()?;
        Some(aggregate.calls.iter().map(|call| call.target).collect())
    };
    let input = hex::decode(transaction["input"].as_str().unwrap()).unwrap();
    if transaction["to"].is_string() {
        return (targets_in(&input).unwrap(), Kind::Aggregate);
    }
    let (program, mut calls) = input.split_at(192);
    let runs_with = |gas: u32| {
        let gas = [&[0x63], gas.to_be_bytes().as_slice()].concat();
        program.windows(5).any(|code| code == gas)
    };
    let mut targets = Vec::new();
    while let Some((target, rest)) = calls.split_first_chunk::<20>() {
        let (length, data) = rest.split_first_chunk::<2>().unwrap();
        let (data, rest) = data.split_at(usize::from(u16::from_be_bytes(*length)));
        if let Some(targets) = targets_in(data) {
            assert!(runs_with(20_000_000), "{program:?}");
            return (targets, Kind::Whole);
        }
        targets.push(Address::from(target));
        calls = rest;
    }
    assert!(runs_with(200_000), "{program:?}");
    (targets, Kind::Apart)
}

/// What the program returns for a call that ended with these flags.
fn outcome(flags: u8, data: &[u8]) -> Vec<u8> {
    let length = u32::try_from(data.len()).unwrap().to_be_bytes();
    [&[flags], &length[1..], data].concat()
}

/// An aggregate whose calls succeed and return this many bytes each.
fn aggregate(lengths: &[usize]) -> Vec<u8> {
    let word = U256::from(5).to_be_bytes::<32>();
    let results: Vec<Result3> = lengths
        .iter()
        .map(|&length| Result3 {
            success: true,
            returnData: word.repeat(8)[..length].to_vec().into(),
        })
        .collect();
    aggregate3Call::abi_encode_returns(&results)
}

fn header_json(hash: B256) -> Value {
    json!({
        "number": "0x7", "hash": hash, "parentHash": B256::ZERO, "nonce": "0x0000000000000000",
        "sha3Uncles": B256::ZERO, "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionsRoot": B256::ZERO, "stateRoot": B256::ZERO, "receiptsRoot": B256::ZERO,
        "miner": Address::ZERO, "mixHash": B256::ZERO, "difficulty": "0x0", "extraData": "0x",
        "gasLimit": "0x1c9c380", "gasUsed": "0x0", "timestamp": "0x7", "baseFeePerGas": "0x0",
        "transactions": [], "uncles": [],
    })
}

const fn header() -> SnapshotHeader {
    SnapshotHeader {
        chain: CHAIN,
        block_number: 7,
        block_hash: B256::repeat_byte(7),
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 7,
        base_fee_per_gas: 0,
        excess_blob_gas: None,
        prevrandao: None,
    }
}

const NO_CODE: Reply = Reply::Output("0x");
const CODE: Reply = Reply::Output("0x6001");
/// How many balances are read before a state counts as pruned.
const SURVEY: usize = 20;
/// As above, once nodes differed or a question got no reply.
const SURVEY_IF_MIXED: usize = 60;
/// As above, once more than two questions got no reply.
const SURVEY_IF_LOSSY: usize = 120;
const PRUNED: &str = "missing trie node 0b1e (path ) state 0xab is not available";

impl Default for Node {
    fn default() -> Self {
        Self {
            script: Script(&[], Reply::Good),
            live: header().block_hash,
            poison: None,
            poison_is: Poison::Burning,
            apart: None,
            has_little_gas: false,
            most_calls: (usize::MAX, Reply::Good),
            code: NO_CODE,
            balance: None,
            kept: None,
            asked: "",
            health: ("all:", 404, "not found"),
            failures: AtomicUsize::new(usize::MAX),
            delay: Duration::ZERO,
            reads: AtomicUsize::new(0),
            checks: AtomicUsize::new(0),
            closing: AtomicUsize::new(0),
            batches: Mutex::new(Vec::new()),
        }
    }
}

impl Node {
    /// What an `eth_call` returns, and the reply instead of that if it is not good.
    fn run(&self, targets: &[Address], kind: Kind) -> (Vec<u8>, Option<Reply>) {
        let is_poison = |target: &Address| self.poison.is_some_and(|(bad, _)| bad == *target);
        let has_poison = targets.iter().any(is_poison);
        let is_alone = has_poison && targets.len() == 1;
        let values = |has_failed: bool| {
            let results = targets.iter().map(|target| {
                let success = !(has_failed && is_poison(target));
                let word = U256::from(5).to_be_bytes::<32>();
                let returned = if success { word.as_slice() } else { &[] };
                Result3 {
                    success,
                    returnData: returned.to_vec().into(),
                }
            });
            aggregate3Call::abi_encode_returns(&results.collect::<Vec<_>>())
        };
        let refusal = self.poison.map(|(_, refusal)| refusal);
        let is_refused = has_poison && !(self.has_little_gas && is_alone);
        let has_too_little = self.has_little_gas && kind == Kind::Whole;
        let too_long = (targets.len() > self.most_calls.0).then_some(self.most_calls.1);
        let reply = if kind == Kind::Aggregate {
            too_long.or_else(|| refusal.filter(|_| is_refused))
        } else {
            let too_little = || has_too_little.then_some(REFUSALS[0]);
            self.apart.or(too_long).or_else(too_little)
        };
        let output = match kind {
            Kind::Aggregate => values(self.poison_is != Poison::Hungry),
            Kind::Apart => {
                let run = |target| {
                    let flags = match self.poison_is {
                        Poison::Burning if is_poison(target) => 2,
                        Poison::Hungry if is_poison(target) => 3,
                        Poison::Long if is_poison(target) => 5,
                        // A contract that gets too little gas may just fail.
                        _ => 0,
                    };
                    outcome(flags, &[])
                };
                targets.iter().flat_map(run).collect()
            }
            Kind::Whole => match self.poison_is {
                // It leaves enough gas to return the results of the others.
                Poison::Burning if has_poison => outcome(3, &values(true)),
                Poison::Hungry if is_alone => outcome(3, &values(false)),
                Poison::Hungry | Poison::Hiding if has_poison => outcome(2, &[]),
                Poison::Long if has_poison => outcome(5, &[]),
                _ => match values(false) {
                    long if long.len() > 18_000 => outcome(5, &long[..18_000]),
                    values => outcome(1, &values),
                },
            },
        };
        (output, reply)
    }

    async fn respond(&self, request: &Value) -> (u16, Value) {
        tokio::time::sleep(self.delay).await;
        if let Some(batch) = request.as_array() {
            // The script refuses or serves a batch of log reads as a whole.
            let read = self.reads.fetch_add(1, Ordering::SeqCst);
            let reply = self.script.0.get(read).copied().unwrap_or(self.script.1);
            if let Reply::HttpRpc(status, code, message) = reply {
                return (status, json!({"error": {"code": code, "message": message}}));
            }
            let served = batch
                .iter()
                .map(|one| json!({"jsonrpc": "2.0", "id": one["id"], "result": []}));
            return (200, served.collect());
        }
        let id = &request["id"];
        let good = |result: Value| (200, json!({"jsonrpc": "2.0", "id": id, "result": result}));
        let failed = |status, code: i64, message: &str| {
            let error = json!({"code": code, "message": message});
            (status, json!({"jsonrpc": "2.0", "id": id, "error": error}))
        };
        if request["method"] == "eth_getBlockByNumber" {
            return good(header_json(self.live));
        }
        let mut scripted_by_call = None;
        let output = if request["method"] == "eth_getLogs" {
            let filter = &request["params"][0];
            let block = |key: &str| {
                let hex = filter[key].as_str().unwrap().trim_start_matches("0x");
                usize::from_str_radix(hex, 16).unwrap()
            };
            let blocks = block("toBlock") - block("fromBlock") + 1;
            self.batches.lock().await.push(blocks);
            json!([])
        } else if request["method"] == "eth_call" {
            let (targets, kind) = asked(&request["params"][0]);
            self.batches.lock().await.push(targets.len());
            let (output, reply) = self.run(&targets, kind);
            scripted_by_call = reply;
            json!(hex::encode_prefixed(output))
        } else {
            json!("0x5")
        };
        let check = match request["method"].as_str() {
            Some("eth_getCode") => Some(self.code),
            Some("eth_getBalance") => {
                let of_kept = |kept: &B256| request["params"][1]["blockHash"] == json!(kept);
                let kept = self.kept.filter(of_kept);
                kept.map(|_| Reply::Good).or(self.balance)
            }
            _ => None,
        };
        let counter = check.map_or(&self.reads, |_| &self.checks);
        let read = counter.fetch_add(1, Ordering::SeqCst);
        let scripted = || self.script.0.get(read).copied().unwrap_or(self.script.1);
        let reply = check.or(scripted_by_call).unwrap_or_else(scripted);
        match reply {
            Reply::RpcData(code, message, data) => {
                let error = json!({"code": code, "message": message, "data": data});
                (200, json!({"jsonrpc": "2.0", "id": id, "error": error}))
            }
            Reply::Lengths(lengths) => good(json!(hex::encode_prefixed(aggregate(lengths)))),
            Reply::Good => good(output),
            Reply::Rpc(code, message) => failed(200, code, message),
            Reply::MissingState(tally) => {
                let data = json!({
                    "code": "ErrUpstreamsExhausted",
                    "message": format!("all upstream attempts failed ({tally})"),
                });
                let message = "missing trie node 0b1e (path ) state is not available";
                let error = json!({"code": -32014, "message": message, "data": data});
                (200, json!({"jsonrpc": "2.0", "id": id, "error": error}))
            }
            Reply::HttpRpc(status, code, message) => failed(status, code, message),
            // `serve` sends a raw reply itself, since it need not be JSON.
            Reply::Raw(_, _, text) | Reply::Output(text) => good(json!(text)),
            Reply::Slow(delay) => {
                tokio::time::sleep(delay).await;
                good(output)
            }
        }
    }

    async fn serve(self: Arc<Self>, stream: TcpStream) -> std::io::Result<()> {
        let mut stream = BufReader::new(stream);
        loop {
            let mut length = 0_usize;
            let mut asked = String::new();
            let mut closes = false;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await? == 0 {
                    return Ok(());
                }
                let line = line.trim().to_ascii_lowercase();
                if line.is_empty() {
                    break;
                }
                if let Some(value) = line.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap_or(0);
                }
                closes |= line == "connection: close";
                if line.starts_with("get ") {
                    asked = line.replace("%3a", ":");
                }
            }
            if !asked.is_empty() {
                assert!(
                    asked.starts_with("get /main/evm/8453/healthcheck?eval=all:"),
                    "{asked}"
                );
                let (check, status, body) = self.health;
                let once_less = |left: usize| left.checked_sub(1);
                let fails = asked.contains(check)
                    && self
                        .failures
                        .try_update(Ordering::SeqCst, Ordering::SeqCst, once_less)
                        .is_ok();
                let (status, body) = if fails {
                    (status, body)
                } else {
                    (200, r#"{"main":[{"id":"evm:8453","state":"OK"}]}"#)
                };
                let head = format!("HTTP/1.1 {status} X\r\nContent-Length: {}", body.len());
                stream
                    .write_all(format!("{head}\r\n\r\n{body}").as_bytes())
                    .await?;
                continue;
            }
            let mut body = vec![0_u8; length];
            let _ = stream.read_exact(&mut body).await?;
            let request: Value = serde_json::from_slice(&body)?;
            if closes && request["method"] == "eth_call" {
                let _ = self.closing.fetch_add(1, Ordering::SeqCst);
            }
            let read = self.reads.load(Ordering::SeqCst);
            if let Reply::Raw(status, header, body) =
                self.script.0.get(read).copied().unwrap_or(self.script.1)
            {
                let _ = self.reads.fetch_add(1, Ordering::SeqCst);
                let response = format!("HTTP/1.1 {status} X\r\n{header}\r\n\r\n{body}");
                stream.write_all(response.as_bytes()).await?;
                // Closing the connection ends the body.
                return Ok(());
            }
            let (status, body) = self.respond(&request).await;
            let body = body.to_string();
            let asked = if request["method"] == "eth_getBalance" {
                self.asked
            } else {
                ""
            };
            let head = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n{asked}");
            let response = format!("{head}Content-Length: {}\r\n\r\n{body}", body.len());
            stream.write_all(response.as_bytes()).await?;
        }
    }
}

/// Serves `node`, and returns the port.
async fn serve(node: Node) -> (u16, Arc<Node>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let node = Arc::new(node);
    let serving = Arc::clone(&node);
    let _server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _connection = tokio::spawn(Arc::clone(&serving).serve(stream));
        }
    });
    (port, node)
}

async fn client_of(node: Node, window: Duration) -> (ErpcClient, Arc<Node>) {
    let (port, node) = serve(node).await;
    let config = ErpcConfig::from_base_url(&format!("http://127.0.0.1:{port}"), &[CHAIN])
        .unwrap()
        .with_read_retry_window(window);
    (ErpcClient::new(config).unwrap(), node)
}

async fn node_at(live: B256, window: Duration, script: Script) -> (ErpcClient, Arc<Node>) {
    let node = Node {
        script,
        live,
        ..Node::default()
    };
    client_of(node, window).await
}

async fn node(window: Duration, script: Script) -> (ErpcClient, Arc<Node>) {
    node_at(header().block_hash, window, script).await
}

fn calls(count: usize) -> Vec<MulticallRequest> {
    vec![MulticallRequest::allow_failure(Address::ZERO, Bytes::new()); count]
}

#[tokio::test]
async fn a_failure_is_an_answer_only_with_evidence_of_a_revert_or_of_missing_state() {
    let answers = [
        Reply::Rpc(3, "execution reverted"),
        Reply::Rpc(-32000, "execution reverted: deadline exceeded"),
        Reply::Rpc(-32015, "VM execution error."),
        Reply::Rpc(
            -32000,
            "missing trie node 0b1e (path ) state 0xab is not available",
        ),
        Reply::Rpc(
            -32014,
            "missing trie node 0b1e (path ) state 0xab is not available",
        ),
        Reply::Rpc(-32000, "no state found for block 0x5"),
        Reply::Rpc(-32000, "state at block #5 is pruned"),
        Reply::Rpc(-32000, "old data not available due to pruning"),
        Reply::Rpc(-32603, "historical state 0xab is not available"),
        Reply::Rpc(-32000, "this request requires an archive node"),
        Reply::Rpc(4444, "pruned history unavailable"),
        Reply::MissingState("3 upstream missing data, 1 upstream not synced"),
        // Some nodes send these with a client error status.
        Reply::HttpRpc(400, 3, "execution reverted"),
    ];
    for reply in answers {
        let pruned = Node {
            script: Script(&[], reply),
            balance: Some(Reply::Rpc(-32000, PRUNED)),
            ..Node::default()
        };
        let (client, node) = client_of(pruned, SHORT).await;
        let call = MulticallRequest::revert_on_failure(Address::ZERO, Bytes::new());
        let error = client
            .multicall3_pinned_retrying(&header(), &[call])
            .await
            .unwrap_err();
        assert!(error.is_chain_answer(), "{reply:?}: {error}");
        assert_eq!(node.reads.load(Ordering::SeqCst), 1, "{reply:?}");
    }

    let no_answers = [
        Reply::Rpc(-32000, "drpc-eth-archive-1: connection reset by peer"),
        Reply::Rpc(
            -32603,
            "historical state 0xab is not available: Post \"\": read tcp: connection reset by peer",
        ),
        Reply::Rpc(-32014, "cannot query unfinalized block"),
        Reply::Rpc(-32014, "requested data is not available"),
        Reply::Rpc(
            -32014,
            "block not available: upstream does not have the requested block yet",
        ),
        Reply::Rpc(-32000, "pruned-node-1: request timed out"),
        Reply::Rpc(-32000, "revert-tracer-1: bad gateway"),
        Reply::Rpc(-32000, "archive requests require a paid plan"),
        Reply::HttpRpc(503, 3, "execution reverted"),
        Reply::HttpRpc(500, -32000, "missing trie node 0b1e (path )"),
        // The upstream that timed out may hold the state.
        Reply::MissingState("2 upstream missing data, 1 upstream timeout"),
        // eRPC 0.5.0 sends 429 if any upstream was rate limited, whatever the body names.
        Reply::HttpRpc(429, -32014, "missing trie node 0b1e (path )"),
    ];
    for reply in no_answers {
        let (client, node) = node(SHORT, Script(&[], reply)).await;
        let error = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await
            .unwrap_err();
        assert!(
            matches!(error, RpcError::ReadUnanswered { .. }),
            "{reply:?}: {error}"
        );
        assert!(node.reads.load(Ordering::SeqCst) > 1, "{reply:?}");
    }
}

/// How nodes refuse an aggregate that uses up all the gas, returns too much or takes too long.
const REFUSALS: [Reply; 6] = [
    Reply::Rpc(-32015, "VM execution error."),
    Reply::RpcData(-32015, "VM execution error.", "OutOfGas"),
    Reply::Rpc(3, "execution reverted"),
    Reply::Rpc(-32000, "out of gas"),
    Reply::Rpc(-32000, "execution aborted (timeout = 5s)"),
    Reply::Rpc(-32000, "gas required exceeds allowance (50000000)"),
];
/// Those that name a limit of gas or time.
const NAMES_LIMIT: [Reply; 4] = [REFUSALS[1], REFUSALS[3], REFUSALS[4], REFUSALS[5]];
const POISON: Address = Address::repeat_byte(0xbb);
const LONG: Duration = Duration::from_secs(10);

/// Runs `work` as an analysis, and returns the contracts that were unreadable in it as well.
async fn analyze<F: Future>(work: F) -> (F::Output, Vec<Address>) {
    remember_unreadable(async {
        let output = work.await;
        let unreadable = unreadable_contracts(CHAIN);
        (output, unreadable.into_iter().collect())
    })
    .await
}

/// An aggregate whose calls may all fail on their own cannot revert, so that says nothing about them.
#[tokio::test]
async fn a_batch_that_was_refused_once_is_read_apart() {
    for refusal in REFUSALS {
        let first: &'static [Reply] = Box::leak(Box::new([refusal]));
        // The second node does not run such programs, but aggregates.
        for apart in [None, Some(refusal), Some(Reply::Rpc(-32602, "missing to"))] {
            for count in [1, 4] {
                let node = Node {
                    script: Script(first, Reply::Good),
                    apart,
                    ..Node::default()
                };
                let (client, node) = client_of(node, LONG).await;
                let calls = calls(count);
                let (results, unreadable) =
                    analyze(client.multicall3_pinned_retrying(&header(), &calls)).await;
                let results = results.unwrap();
                assert_eq!(results.len(), count, "{refusal:?}");
                assert!(results.iter().all(|r| r.succeeded), "{refusal:?}");
                assert!(unreadable.is_empty(), "{refusal:?}");
                let requests = match apart {
                    // A node that names a limit may run a smaller aggregate.
                    _ if count > 1 && NAMES_LIMIT.contains(&refusal) => vec![4, 4, 2, 2],
                    Some(_) => vec![count; 3],
                    None => vec![count; 2],
                };
                assert_eq!(*node.batches.lock().await, requests, "{refusal:?}");
            }
        }
    }
}

/// Nethermind names the reason of a revert only in the data.
#[tokio::test]
async fn a_limit_named_in_the_data_splits_a_batch_that_may_revert() {
    const FIRST: &[Reply] = &[Reply::RpcData(-32015, "VM execution error.", "out of gas")];
    let call = MulticallRequest::revert_on_failure(Address::ZERO, Bytes::new());
    let (client, node) = node(SHORT, Script(FIRST, Reply::Good)).await;
    let results = client
        .multicall3_pinned_retrying(&header(), &vec![call; 4])
        .await;
    assert_eq!(results.unwrap().len(), 4);
    assert_eq!(*node.batches.lock().await, [4, 2, 2]);
}

/// Anybody can send a token to a wallet that uses up all the gas.
#[tokio::test]
async fn a_contract_that_uses_up_the_gas_loses_only_its_own_value() {
    for refusal in REFUSALS {
        // All of them, perhaps once more in the program, the search, the others, and that one.
        let of_nine = if NAMES_LIMIT.contains(&refusal) {
            vec![9, 9, 8, 1]
        } else {
            vec![9, 9, 9, 8, 1]
        };
        for (count, requests) in [(1, vec![1, 1]), (9, of_nine)] {
            let poisoned = Node {
                poison: Some((POISON, refusal)),
                ..Node::default()
            };
            let (client, node) = client_of(poisoned, LONG).await;
            let mut calls = calls(count);
            calls[count / 2].target = POISON;
            let (results, unreadable) =
                analyze(client.multicall3_pinned_retrying(&header(), &calls)).await;
            let results = results.unwrap();
            assert_eq!(results.len(), count, "{refusal:?}");
            for (index, result) in results.iter().enumerate() {
                assert_eq!(result.is_unreadable(), index == count / 2, "{refusal:?}");
                assert_eq!(result.succeeded, index != count / 2, "{refusal:?}");
            }
            assert_eq!(unreadable, [POISON], "{refusal:?}");
            assert_eq!(*node.batches.lock().await, requests, "{refusal:?}");
        }
    }
}

/// The node is at fault then, and not the calls. So it is if it does not show that a call is.
#[tokio::test]
async fn a_node_that_runs_nothing_fails_the_read() {
    let ask = async |refusal: Reply, count, poison| {
        let node = Node {
            script: Script(&[], refusal),
            poison,
            apart: Some(refusal),
            ..Node::default()
        };
        let (client, node) = client_of(node, Duration::from_secs(2)).await;
        let mut calls = calls(count);
        calls[0].target = POISON;
        let (read, unreadable) =
            analyze(client.multicall3_pinned_retrying(&header(), &calls)).await;
        let error = read.unwrap_err();
        assert!(
            matches!(error, RpcError::ReadUnanswered { .. }),
            "{refusal:?}: {error}"
        );
        assert!(unreadable.is_empty(), "{refusal:?}");
        assert!(node.reads.load(Ordering::SeqCst) < 80, "{refusal:?}");
    };
    let reads = REFUSALS.iter().flat_map(|&refusal| {
        [(1, None), (4, None), (4, Some((POISON, refusal)))]
            .map(|(count, poison)| ask(refusal, count, poison))
    });
    let _: Vec<()> = futures_util::future::join_all(reads).await;
}

/// A load balancer gives each request to the next of its nodes. Requests of two kinds that take
/// turns then reach different nodes every time.
#[tokio::test]
async fn a_node_that_runs_nothing_hides_no_value_behind_a_load_balancer() {
    for (nodes, broken) in [(2, 1), (3, 1), (3, 2), (4, 1)] {
        for first in 0..nodes {
            let refuses = |request| (first + request) % nodes < broken;
            let replies = (0..400).map(|request| {
                if refuses(request) {
                    REFUSALS[0]
                } else {
                    Reply::Good
                }
            });
            let replies: &'static [Reply] = Box::leak(replies.collect());
            let (client, _) = node(LONG, Script(replies, Reply::Good)).await;
            for count in [1, 2, 64] {
                let calls = calls(count);
                let (results, unreadable) =
                    analyze(client.multicall3_pinned_retrying(&header(), &calls)).await;
                let results = results.unwrap();
                let succeeded = results.iter().filter(|result| result.succeeded).count();
                assert_eq!(succeeded, count, "{broken} of {nodes}, from {first}");
                assert!(unreadable.is_empty(), "{broken} of {nodes}, from {first}");
            }
        }
    }
}

/// Our manifest lists no contract that uses up all the gas.
#[tokio::test]
async fn a_known_contract_is_never_unreadable() {
    let mut by_reply = KnownReplies::new();
    by_reply.insert(POISON, [1, 2, 3, 4], 32);
    let mut by_address = KnownReplies::new();
    by_address.insert_readable(POISON);
    for (known, contract) in [
        (by_reply, POISON),
        (by_address, POISON),
        (KnownReplies::new(), MULTICALL3_ADDRESS),
    ] {
        let poisoned = Node {
            poison: Some((contract, REFUSALS[0])),
            ..Node::default()
        };
        let (client, _) = client_of(poisoned, SHORT).await;
        let call = MulticallRequest::allow_failure(contract, Bytes::from_static(&[1, 2, 3, 4]));
        let error = client
            .multicall3_pinned_retrying_known(&header(), &[call], &known)
            .await
            .unwrap_err();
        assert!(matches!(error, RpcError::ReadUnanswered { .. }), "{error}");
        assert!(error.to_string().contains(&contract.to_string()), "{error}");
    }
}

/// The program returns an aggregate as the node runs it, so the same can be wrong with it.
#[tokio::test]
async fn a_known_contract_cannot_return_too_little_in_the_program_either() {
    const REFUSED: &[Reply] = &[REFUSALS[0]];
    let mut known = KnownReplies::new();
    known.insert(Address::ZERO, [1, 2, 3, 4], 32);
    let call = MulticallRequest::allow_failure(Address::ZERO, Bytes::from_static(&[1, 2, 3, 4]));
    for (length, is_good) in [(8, false), (32, true)] {
        let reply = hex::encode_prefixed(outcome(1, &aggregate(&[length])));
        let node = Node {
            script: Script(REFUSED, REFUSALS[0]),
            apart: Some(Reply::Output(Box::leak(reply.into_boxed_str()))),
            code: CODE,
            ..Node::default()
        };
        let (client, _) = client_of(node, SHORT).await;
        let calls = core::slice::from_ref(&call);
        let read = client
            .multicall3_pinned_retrying_known(&header(), calls, &known)
            .await;
        assert_eq!(read.is_ok(), is_good, "{length}");
    }
}

/// With little gas, a contract may fail at once or return something else, or behave well although it
/// does not otherwise.
#[tokio::test]
async fn no_value_comes_from_a_call_with_little_gas() {
    for refusal in REFUSALS {
        for (poison_is, has_little_gas) in [
            (Poison::Burning, false),
            (Poison::Burning, true),
            (Poison::Hungry, false),
            (Poison::Hungry, true),
            (Poison::Hiding, false),
            (Poison::Long, false),
        ] {
            let poisoned = Node {
                poison: Some((POISON, refusal)),
                poison_is,
                has_little_gas,
                ..Node::default()
            };
            let (client, node) = client_of(poisoned, LONG).await;
            let mut calls = calls(9);
            calls[4].target = POISON;
            let (results, unreadable) = analyze(async {
                let first = client.multicall3_pinned_retrying(&header(), &calls).await;
                let second = client.multicall3_pinned_retrying(&older(1), &calls).await;
                [first.unwrap(), second.unwrap()].concat()
            })
            .await;
            let has_value = poison_is == Poison::Hungry;
            for (index, result) in results.iter().enumerate() {
                let is_good = has_value || index % 9 != 4;
                assert_eq!(result.succeeded, is_good, "{refusal:?}, {poison_is:?}");
                assert_eq!(result.is_unreadable(), !is_good, "{refusal:?}");
            }
            assert_eq!(unreadable.is_empty(), has_value, "{refusal:?}");
            let requests = node.reads.load(Ordering::SeqCst);
            // The search does not find a contract that hides, so halves of the batch do.
            let most = if poison_is == Poison::Hiding { 24 } else { 12 };
            assert!(requests <= most, "{refusal:?}, {poison_is:?}: {requests}");
        }
    }
}

/// Such a contract is readable, so its further reads are not part of the search for others.
#[tokio::test(start_paused = true)]
async fn a_contract_that_needs_much_gas_costs_one_request_at_each_block() {
    const CHECKPOINTS: usize = 12;
    let hungry = Node {
        poison: Some((POISON, REFUSALS[3])),
        poison_is: Poison::Hungry,
        delay: Duration::from_secs(20),
        ..Node::default()
    };
    let (client, node) = client_of(hungry, LONG).await;
    let all = [calls(3), functions_of_poison(20)].concat();
    let reads_before = AtomicUsize::new(0);
    analyze(async {
        for blocks in (0..).take(CHECKPOINTS) {
            // Much longer than the search may take in all.
            let read = client
                .multicall3_pinned_retrying(&older(blocks % 7), &all)
                .await;
            assert!(read.unwrap().iter().all(|result| result.succeeded));
        }
        reads_before.store(node.reads.load(Ordering::SeqCst), Ordering::SeqCst);
        // There is still time for the search of another one.
        let more = functions_of_poison(21);
        let read = client.multicall3_pinned_retrying(&header(), &more).await;
        assert!(read.unwrap().iter().all(|result| result.succeeded));
    })
    .await;
    assert_eq!(
        reads_before.load(Ordering::SeqCst),
        2 + CHECKPOINTS * (1 + 20)
    );
}

/// The search costs much, so checkpoints that are read at the same time share it.
#[tokio::test(start_paused = true)]
async fn checkpoints_at_the_same_time_search_once() {
    let poisoned = Node {
        poison: Some((POISON, REFUSALS[3])),
        delay: Duration::from_secs(1),
        ..Node::default()
    };
    let (client, node) = client_of(poisoned, LONG).await;
    let all = [calls(3), functions_of_poison(5)].concat();
    let pinned: Vec<_> = (0..7).map(older).collect();
    let reads = pinned
        .iter()
        .map(|header| client.multicall3_pinned_retrying(header, &all));
    let (reads, _) = analyze(futures_util::future::join_all(reads)).await;
    assert!(reads.iter().all(Result::is_ok));
    // Each has its refused aggregate and one of the others. The first one searches and reads the
    // functions alone, and each other one tries all of these in one request.
    assert_eq!(node.reads.load(Ordering::SeqCst), 2 * 7 + 1 + 5 + 6);
}

/// The values of so many calls do not fit into the reply of the program, so they are read as usual.
#[tokio::test]
async fn a_large_batch_that_was_refused_once_is_read_again() {
    let node = Node {
        script: Script(&[REFUSALS[0]], Reply::Good),
        ..Node::default()
    };
    let (client, node) = client_of(node, LONG).await;
    let read = client
        .multicall3_pinned_retrying(&header(), &calls(200))
        .await;
    assert!(read.unwrap().iter().all(|result| result.succeeded));
    assert_eq!(*node.batches.lock().await, [200, 200, 200]);
}

/// Halves of a batch are small enough at some point, whatever the node says about the program.
#[tokio::test]
async fn a_node_with_a_low_limit_gets_smaller_batches() {
    let too_slow = Reply::Rpc(-32000, "execution aborted (timeout = 5s)");
    let reverted = Reply::Rpc(3, "execution reverted");
    for (most_calls, limit, apart) in [
        (20, too_slow, Some(too_slow)),
        (20, Reply::Rpc(-32000, "out of gas"), Some(reverted)),
        (20, Reply::Rpc(-32000, "out of gas"), None),
        // It names no limit, but runs the search.
        (50, REFUSALS[0], None),
    ] {
        let limited = Node {
            most_calls: (most_calls, limit),
            apart,
            ..Node::default()
        };
        let (client, node) = client_of(limited, SHORT).await;
        let (read, unreadable) =
            analyze(client.multicall3_pinned_retrying(&header(), &calls(90))).await;
        assert!(read.unwrap().iter().all(|result| result.succeeded));
        assert!(unreadable.is_empty(), "{unreadable:?}");
        // Seven batches are too large, and the search in each takes up to two requests.
        let requests = node.reads.load(Ordering::SeqCst);
        assert!(requests <= 26, "{limit:?}: {requests}");
    }
}

/// Only the time in which the node works counts. All these other reads come first.
#[tokio::test(start_paused = true)]
async fn the_wait_for_other_reads_is_not_part_of_the_search() {
    let poisoned = Node {
        poison: Some((POISON, REFUSALS[0])),
        delay: Duration::from_secs(25),
        ..Node::default()
    };
    let (client, _) = client_of(poisoned, LONG).await;
    let pinned = header();
    let others = stream::iter(0..)
        .map(|_: u64| client.get_balance_pinned_retrying(&pinned, Address::ZERO))
        .buffer_unordered(200)
        .for_each(|_| std::future::ready(()));
    let calls = functions_of_poison(40);
    let read = client.multicall3_pinned_retrying(&pinned, &calls);
    tokio::select! {
        () = others => unreachable!(),
        read = read => assert!(read.unwrap().iter().all(MulticallResult::is_unreadable)),
    }
}

fn functions_of_poison(count: u8) -> Vec<MulticallRequest> {
    let function = |id| Bytes::from(vec![id, 0, 0, 0]);
    (0..count)
        .map(|id| MulticallRequest::allow_failure(POISON, function(id)))
        .collect()
}

/// Every checkpoint of an analysis reads the same tokens.
#[tokio::test]
async fn an_analysis_searches_for_an_unreadable_contract_only_once() {
    const CHECKPOINTS: u64 = 7;
    let poisoned = || Node {
        poison: Some((POISON, REFUSALS[0])),
        ..Node::default()
    };
    let (client, node) = client_of(poisoned(), LONG).await;
    let (healthy, other_node) = client_of(Node::default(), LONG).await;
    // The results keep the order of the calls.
    let mut all = calls(150);
    for (at, call) in (0..).step_by(7).zip(functions_of_poison(10)) {
        all.insert(at, call);
    }
    let ((), unreadable) = analyze(async {
        for blocks in 0..CHECKPOINTS {
            let read = client
                .multicall3_pinned_retrying(&older(blocks), &all)
                .await;
            let results = read.unwrap();
            assert_eq!(results.len(), all.len());
            for (call, result) in all.iter().zip(&results) {
                assert_eq!(result.is_unreadable(), call.target == POISON);
                assert_eq!(result.succeeded, call.target != POISON);
            }
        }
        // The contract may be readable at another block. Its functions stay in requests of their own.
        let read = healthy.multicall3_pinned_retrying(&header(), &all).await;
        assert!(read.unwrap().iter().all(|result| result.succeeded));
    })
    .await;
    assert_eq!(unreadable, [POISON]);
    // The refused aggregate, once more in the program, its calls in parts of 50, the others, and each of
    // these tokens alone. A later checkpoint takes an aggregate of the others and one request for them.
    let requests = 1 + 1 + 4 + 1 + 10 + 2 * usize::try_from(CHECKPOINTS - 1).unwrap();
    assert_eq!(node.reads.load(Ordering::SeqCst), requests);
    assert_eq!(other_node.reads.load(Ordering::SeqCst), 2 + 10);

    // Another analysis on the same client neither knows nor tells of it.
    let (results, unreadable) =
        analyze(client.multicall3_pinned_retrying(&header(), &calls(3))).await;
    assert!(results.unwrap().iter().all(|result| result.succeeded));
    assert!(unreadable.is_empty(), "{unreadable:?}");
    assert!(unreadable_contracts(CHAIN).is_empty());
}

/// Its caller relies on an error then.
#[tokio::test]
async fn a_call_that_may_not_fail_is_never_unreadable() {
    let poisoned = Node {
        poison: Some((POISON, REFUSALS[0])),
        ..Node::default()
    };
    let (client, _) = client_of(poisoned, SHORT).await;
    let mut call = functions_of_poison(1);
    analyze(async {
        let read = client.multicall3_pinned_retrying(&header(), &call).await;
        assert!(read.unwrap()[0].is_unreadable());
        call[0] = MulticallRequest::revert_on_failure(POISON, call[0].call_data.clone());
        let read = client.multicall3_pinned_retrying(&header(), &call).await;
        assert!(read.unwrap_err().is_chain_answer());
    })
    .await;
}

/// The node takes its time to run out of gas, and there are many such tokens.
#[tokio::test]
async fn each_unreadable_contract_has_time_of_its_own() {
    // The second request is the first one that runs calls apart. Its error starts the clock of a window.
    const FIRST: &[Reply] = &[Reply::Good, Reply::Rpc(-32005, "rate-limit exceeded")];
    let poisoned = Node {
        script: Script(FIRST, Reply::Good),
        poison: Some((POISON, REFUSALS[0])),
        delay: SHORT / 3,
        ..Node::default()
    };
    let (client, _) = client_of(poisoned, SHORT).await;
    let started = Instant::now();
    let read = client
        .multicall3_pinned_retrying(&header(), &functions_of_poison(40))
        .await;
    assert!(read.unwrap().iter().all(MulticallResult::is_unreadable));
    assert!(started.elapsed() > SHORT);
}

/// Anybody could stop an analysis for hours otherwise. Time only passes while the test waits here.
#[tokio::test(start_paused = true)]
async fn an_analysis_runs_calls_alone_for_a_limited_time() {
    const DELAY: Duration = Duration::from_secs(25);
    for poison_is in [Poison::Burning, Poison::Hungry] {
        let poisoned = Node {
            poison: Some((POISON, REFUSALS[0])),
            poison_is,
            delay: DELAY,
            ..Node::default()
        };
        let (client, node) = client_of(poisoned, LONG).await;
        let (reads, unreadable) = analyze(async {
            let all = functions_of_poison(120);
            let mut reads = Vec::new();
            for some in all.chunks(40) {
                let read = client.multicall3_pinned_retrying(&header(), some).await;
                reads.push(read.is_ok());
                if let Err(error) = read {
                    let text = error.to_string();
                    assert!(text.contains(&POISON.to_string()), "{text}");
                }
            }
            reads
        })
        .await;
        // Half an hour is enough for 72 of them.
        assert_eq!(reads, [true, false, false], "{poison_is:?}");
        assert_eq!(unreadable.is_empty(), poison_is == Poison::Hungry);
        assert!(node.reads.load(Ordering::SeqCst) < 90, "{poison_is:?}");
    }
}

/// One lost reply must not use up the time of a read, and a slow node must still get to answer.
#[tokio::test]
async fn a_repeat_without_a_reply_gets_company() {
    const REFUSED: Reply = Reply::Rpc(-32005, "rate-limit exceeded");
    const LOST: Reply = Reply::Slow(Duration::from_secs(100));
    const SLOW: Reply = Reply::Slow(Duration::from_secs(7));
    let ask = async |first: &'static [Reply], later| {
        let (client, node) = node(Duration::from_secs(12), Script(first, later)).await;
        let started = Instant::now();
        let read = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await;
        assert!(read.is_ok(), "{first:?}: {read:?}");
        let took = started.elapsed().as_secs();
        (took, node.reads.load(Ordering::SeqCst))
    };
    let (lost, twice, slow, throttled) = tokio::join!(
        ask(&[REFUSED, LOST], Reply::Good),
        ask(&[REFUSED, LOST, LOST], Reply::Good),
        ask(&[REFUSED], SLOW),
        // The slow node refuses the further attempts.
        ask(&[REFUSED, SLOW], REFUSED),
    );
    assert_eq!(lost, (3, 3));
    assert_eq!(twice, (9, 4));
    assert_eq!(slow, (7, 3));
    // A reply during the wait for the next attempt counts after that wait.
    assert!((7..=8).contains(&throttled.0), "{throttled:?}");
}

/// They share the requests that a client may have open with all its other reads.
#[tokio::test]
async fn repeats_without_a_reply_leave_room_for_other_reads() {
    const REFUSED: Reply = Reply::Rpc(-32005, "rate-limit exceeded");
    // So many reads hang, and so many more attempts may run beside them. Each of the others replaces
    // one that hangs, so that every read is repeated.
    let check = async |reads: usize| {
        let first: &'static [Reply] = Box::leak(vec![REFUSED; reads].into());
        let hanging = Node {
            script: Script(first, Reply::Slow(Duration::from_secs(100))),
            balance: Some(Reply::Good),
            ..Node::default()
        };
        let (client, node) = client_of(hanging, LONG).await;
        let (pinned, calls) = (header(), calls(1));
        let hang = (0..reads).map(|_| client.multicall3_pinned_retrying(&pinned, &calls));
        let other = async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let started = Instant::now();
            let balance = client.get_balance_pinned_retrying(&pinned, Address::ZERO);
            assert!(balance.await.is_ok());
            started.elapsed()
        };
        let took = tokio::select! {
            took = other => took,
            reads = futures_util::future::join_all(hang) => panic!("{reads:?}"),
        };
        assert!(took < Duration::from_secs(1), "{reads}: {took:?}");
        assert_eq!(node.reads.load(Ordering::SeqCst), 3 * reads, "{reads}");
    };
    tokio::join!(check(24), check(56), check(63));
}

#[tokio::test]
async fn a_balance_cannot_revert() {
    const FIRST: &[Reply] = &[REFUSALS[0], REFUSALS[2]];
    let (client, node) = node(SHORT, Script(FIRST, Reply::Good)).await;
    let balance = client
        .get_balance_pinned_retrying(&header(), Address::ZERO)
        .await;
    assert_eq!(balance.unwrap(), U256::from(5));
    assert_eq!(node.reads.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_damaged_aggregate_is_repeated_and_a_missing_multicall_is_not() {
    let (client, _) = node(SHORT, Script(&[Reply::Output("0x1234")], Reply::Good)).await;
    let results = client
        .multicall3_pinned_retrying(&header(), &calls(2))
        .await
        .unwrap();
    assert_eq!(results.len(), 2);

    let (client, damaged) = node(SHORT, Script(&[], Reply::Output("0x1234"))).await;
    let error = client
        .multicall3_pinned_retrying(&header(), &calls(2))
        .await
        .unwrap_err();
    assert!(matches!(error, RpcError::ReadUnanswered { .. }), "{error}");
    assert!(damaged.reads.load(Ordering::SeqCst) > 1);

    let (client, missing) = node(SHORT, Script(&[], Reply::Output("0x"))).await;
    let error = client
        .multicall3_pinned_retrying(&header(), &calls(2))
        .await
        .unwrap_err();
    assert!(error.is_chain_answer(), "{error}");
    assert_eq!(missing.reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn only_a_size_or_gas_limit_splits_a_batch() {
    const LIMITS: [&[Reply]; 3] = [
        &[Reply::Rpc(-32005, "response too large")],
        &[Reply::HttpRpc(413, -32600, "refused")],
        // The limit is what the node names. Its data may say more.
        &[Reply::RpcData(
            -32000,
            "response too large",
            "timeout: 5s, try less",
        )],
    ];
    // One of the calls could be the cause, so the second request looks for it.
    const OF_WORK: [&[Reply]; 2] = [
        &[Reply::Rpc(-32000, "out of gas")],
        &[Reply::Rpc(-32000, "execution aborted (timeout = 5s)")],
    ];
    const OTHERS: [&[Reply]; 5] = [
        &[Reply::Rpc(-32005, "request refused")],
        &[Reply::Rpc(-32603, "context deadline exceeded")],
        &[Reply::Rpc(-32000, "request timed out")],
        &[Reply::HttpRpc(429, -32005, "gas limit reached")],
        &[Reply::HttpRpc(429, -32005, "response too large")],
    ];
    for (firsts, batches) in [
        (LIMITS.as_slice(), vec![4, 2, 2]),
        (OF_WORK.as_slice(), vec![4, 4, 2, 2]),
        (OTHERS.as_slice(), vec![4, 4]),
    ] {
        for &first in firsts {
            let (client, node) = node(SHORT, Script(first, Reply::Good)).await;
            let read = client
                .multicall3_pinned_retrying(&header(), &calls(4))
                .await;
            assert_eq!(read.unwrap().len(), 4, "{first:?}");
            assert_eq!(*node.batches.lock().await, batches, "{first:?}");
        }
    }
}

#[tokio::test]
async fn split_batches_share_one_window_and_repeats_end_with_it() {
    // The first request is too large. Half of it succeeds late, the other half is refused for ever.
    let (client, _) = node(
        SHORT,
        Script(
            &[
                Reply::Rpc(-32005, "response too large"),
                Reply::Rpc(-32005, "rate-limit exceeded"),
                Reply::Rpc(-32005, "rate-limit exceeded"),
                Reply::Good,
            ],
            Reply::Rpc(-32005, "rate-limit exceeded"),
        ),
    )
    .await;
    let started = Instant::now();
    let error = client
        .multicall3_pinned_retrying(&header(), &calls(2))
        .await
        .unwrap_err();
    assert!(matches!(error, RpcError::ReadUnanswered { .. }), "{error}");
    assert!(
        started.elapsed() < SHORT + SHORT / 4,
        "{:?}",
        started.elapsed()
    );

    // The second half hangs from its first attempt on, after the first half has started the window.
    let (client, _) = node(
        SHORT,
        Script(
            &[
                Reply::Rpc(-32005, "response too large"),
                Reply::Rpc(-32005, "rate-limit exceeded"),
                Reply::Good,
            ],
            Reply::Slow(Duration::from_secs(8)),
        ),
    )
    .await;
    let started = Instant::now();
    let error = client
        .multicall3_pinned_retrying(&header(), &calls(2))
        .await
        .unwrap_err();
    assert!(matches!(error, RpcError::ReadUnanswered { .. }), "{error}");
    assert!(started.elapsed() < 2 * SHORT, "{:?}", started.elapsed());

    // A repeat that hangs is cut off at the end of the window.
    let (client, _) = node(
        SHORT,
        Script(
            &[Reply::Rpc(-32005, "rate-limit exceeded")],
            Reply::Slow(Duration::from_secs(8)),
        ),
    )
    .await;
    let started = Instant::now();
    let error = client
        .get_balance_pinned_retrying(&header(), Address::ZERO)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("rate-limit exceeded"),
        "names the last failure: {error}"
    );
    assert!(started.elapsed() < 4 * SHORT, "{:?}", started.elapsed());

    // A first attempt may take longer than the window.
    let (client, _) = node(Duration::from_millis(50), Script(&[], Reply::Slow(SHORT))).await;
    let balance = client
        .get_balance_pinned_retrying(&header(), Address::ZERO)
        .await;
    assert_eq!(balance.unwrap(), U256::from(5));
}

#[tokio::test]
async fn a_reorg_needs_another_header_at_the_pinned_height() {
    const DENIED: &[Reply] = &[Reply::Rpc(-32000, "hash 0xab is not currently canonical")];
    let replaced = B256::repeat_byte(8);
    let same = header().block_hash;
    let texts = [
        Reply::Rpc(-32603, "reorg-monitor-1: connection reset by peer"),
        Reply::Rpc(-32000, "hash 0xab is not currently canonical"),
        Reply::Rpc(-32602, "block 0xab is not canonical"),
        Reply::Rpc(-32000, "header not found"),
    ];
    for reply in texts {
        let (client, node) = node_at(same, SHORT, Script(&[], reply)).await;
        let error = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await
            .unwrap_err();
        assert!(
            matches!(error, RpcError::ReadUnanswered { .. }),
            "{reply:?}: {error}"
        );
        assert!(node.reads.load(Ordering::SeqCst) > 1, "{reply:?}");
    }
    for reply in &texts[1..] {
        let (client, node) = node_at(replaced, Duration::from_secs(20), Script(&[], *reply)).await;
        let error = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await
            .unwrap_err();
        assert!(
            matches!(error, RpcError::ReorgDetected { observed, .. } if observed == replaced),
            "{reply:?}: {error}"
        );
        assert_eq!(node.reads.load(Ordering::SeqCst), 1, "{reply:?}");
    }

    // A lagging replica denies the block once.
    let (client, node) = node_at(same, SHORT, Script(DENIED, Reply::Good)).await;
    let read = client
        .multicall3_pinned_retrying(&header(), &calls(1))
        .await;
    assert_eq!(read.unwrap().len(), 1);
    assert_eq!(node.reads.load(Ordering::SeqCst), 2);
}

/// The CLI's relay has repeated the read itself when it reports a lost upstream, so repeating it
/// here would multiply both the wait and the load.
#[tokio::test]
async fn a_read_that_the_relay_gave_up_on_is_not_repeated() {
    const TEXT: &str = "upstream RPC transport error (http://127.0.0.1:4290/<redacted>): \
                        error sending request: connection reset by peer";
    for lost in [Reply::HttpRpc(502, -32000, TEXT), Reply::Rpc(-32000, TEXT)] {
        let window = Duration::from_secs(20);
        let (client, relay) = node(window, Script(&[], lost)).await;
        let aggregate = client
            .multicall3_pinned_retrying(&header(), &calls(4))
            .await
            .unwrap_err();
        assert_eq!(relay.reads.load(Ordering::SeqCst), 1, "{lost:?}");
        let balance = client
            .get_balance_pinned_retrying(&header(), Address::ZERO)
            .await
            .unwrap_err();
        assert_eq!(relay.reads.load(Ordering::SeqCst), 2, "{lost:?}");
        for error in [aggregate, balance] {
            assert!(!error.is_chain_answer(), "{error}");
            assert!(error.to_string().contains(TEXT), "{error}");
        }
    }

    // Nor by the short repeats of other reads.
    let lost = Reply::HttpRpc(502, -32000, TEXT);
    let (client, relay) = node(SHORT, Script(&[], lost)).await;
    let pinned = header();
    let read = client.get_transaction_count_pinned(&pinned, Address::ZERO);
    let error = read.await.unwrap_err();
    assert!(error.to_string().contains(TEXT), "{error}");
    assert_eq!(relay.reads.load(Ordering::SeqCst), 1);
}

const CONTRACT: Address = Address::repeat_byte(0xaa);
const FUNCTION: [u8; 4] = [1, 2, 3, 4];

const fn older(blocks: u64) -> SnapshotHeader {
    let mut older = header();
    older.block_number -= blocks;
    older
}

/// An address without code returns nothing. So does a gateway that lost the reply.
#[tokio::test]
async fn an_empty_reply_is_an_answer_only_if_the_contract_does_not_exist() {
    const DAMAGED: [&[Reply]; 4] = [
        &[Reply::Output("0x")],
        &[Reply::Lengths(&[0])],
        &[Reply::Lengths(&[32])],
        &[Reply::Lengths(&[65])],
    ];
    let mut known = KnownReplies::new();
    known.insert(CONTRACT, FUNCTION, 64);
    let call = MulticallRequest::allow_failure(CONTRACT, Bytes::from_static(&FUNCTION));
    let unknown = MulticallRequest::allow_failure(CONTRACT, Bytes::from_static(&[9; 4]));

    let aggregate = Reply::Output("0x");
    let one_call = Reply::Lengths(&[64, 0]);
    for empty in [aggregate, one_call] {
        for code in [CODE, NO_CODE] {
            let empties = Node {
                script: Script(&[], empty),
                code,
                ..Node::default()
            };
            let (client, node) = client_of(empties, SHORT).await;
            let calls = [call.clone(), call.clone()];
            // The code is read once for this block and all older ones, not once per read.
            for header in [header(), older(1), older(2)] {
                let read = client
                    .multicall3_pinned_retrying_known(&header, &calls, &known)
                    .await;
                let is_answer = match &read {
                    Ok(results) => results[1].return_data.is_empty(),
                    Err(error) => error.is_chain_answer(),
                };
                assert_eq!(is_answer, code == NO_CODE, "{empty:?} {code:?}: {read:?}");
                if code == CODE {
                    break;
                }
            }
            assert_eq!(node.checks.load(Ordering::SeqCst), 1, "{empty:?} {code:?}");
        }
    }

    // One damaged reply, then the right one.
    for damaged in DAMAGED {
        let node = Node {
            script: Script(damaged, Reply::Lengths(&[64])),
            code: CODE,
            ..Node::default()
        };
        let (client, _) = client_of(node, SHORT).await;
        let calls = [call.clone()];
        let read = client
            .multicall3_pinned_retrying_known(&header(), &calls, &known)
            .await;
        assert_eq!(read.unwrap()[0].return_data.len(), 64, "{damaged:?}");
    }

    // Any other contract may return anything.
    let (client, node) = node(SHORT, Script(&[], Reply::Lengths(&[3]))).await;
    let read = client
        .multicall3_pinned_retrying_known(&header(), &[unknown], &known)
        .await;
    assert_eq!(read.unwrap()[0].return_data.len(), 3);
    assert_eq!(node.checks.load(Ordering::SeqCst), 0);
}

/// eRPC does not say for `eth_call` that a node was silent while the others lack the state.
#[tokio::test]
async fn missing_state_is_an_answer_only_if_no_other_node_may_have_it() {
    const SILENT: Reply =
        Reply::MissingState("2 upstream missing data, 1 upstream transport errors");
    const MISSING: Reply = Reply::Rpc(-32014, PRUNED);
    let hanging = Reply::Slow(Duration::from_secs(8));
    let limited = Reply::Rpc(-32005, "rate limited");
    for balance in [Reply::Good, SILENT, limited, hanging] {
        for script in [Script(&[], MISSING), Script(&[MISSING; 2], Reply::Good)] {
            let recovers = !script.0.is_empty() && balance != hanging;
            let mixed = Node {
                script,
                balance: Some(balance),
                ..Node::default()
            };
            // An unanswered survey takes some seconds, a later read may still work.
            let window = if recovers { SHORT * 15 } else { SHORT };
            let (client, _) = client_of(mixed, window).await;
            let read = client
                .multicall3_pinned_retrying(&header(), &calls(1))
                .await;
            assert_eq!(read.is_ok(), recovers, "{balance:?}: {read:?}");
            if let Err(error) = read {
                assert!(!error.is_chain_answer(), "{balance:?}: {error}");
                assert!(
                    error
                        .to_string()
                        .contains("a node that may have this state")
                );
            }
        }
    }

    let tallied = Reply::MissingState("3 upstream missing data, 2 upstream not synced");
    for balance in [tallied, MISSING] {
        let pruned = Node {
            script: Script(&[], MISSING),
            balance: Some(balance),
            ..Node::default()
        };
        let (client, node) = client_of(pruned, SHORT).await;
        for header in [header(), older(1), older(2)] {
            let error = client
                .multicall3_pinned_retrying(&header, &calls(1))
                .await
                .unwrap_err();
            assert_eq!(
                error.unavailable_reason(),
                Some(UnavailableReason::ArchiveUnavailable)
            );
            assert!(error.is_chain_answer(), "{balance:?}: {error}");
        }
        assert_eq!(node.reads.load(Ordering::SeqCst), 3);
        assert_eq!(node.checks.load(Ordering::SeqCst), SURVEY);
    }
}

/// eRPC stops asking a failing node after some seconds and then no longer counts it.
#[tokio::test]
async fn a_silent_node_is_missed_until_it_is_back() {
    const SILENT: &[Reply] = &[
        Reply::Rpc(-32014, PRUNED),
        Reply::MissingState("2 upstream missing data, 1 upstream rate limited"),
    ];
    for (later, is_pruned) in [
        ("2 upstream missing data", false),
        ("2 upstream missing data, 1 upstream skipped", false),
        ("3 upstream missing data", true),
    ] {
        let (client, node) = node(SHORT, Script(SILENT, Reply::MissingState(later))).await;
        for _ in 0..2 {
            let error = client
                .multicall3_pinned_retrying(&header(), &calls(1))
                .await
                .unwrap_err();
            assert_eq!(error.is_chain_answer(), is_pruned, "{later}: {error}");
        }
        let reads = node.reads.load(Ordering::SeqCst);
        // A node that is held back once answers the other questions of the same survey.
        assert_eq!(reads == SURVEY + 2, is_pruned, "{later}: {reads}");
    }
}

/// eRPC may have stopped asking a node before this client existed. Its health check then tells.
#[tokio::test]
async fn missing_state_is_no_answer_while_the_gateway_finds_a_node_that_does_not_answer() {
    const FAILED: &str = r#"{"main":[{"id":"evm:8453","state":"ERROR"}]}"#;
    for (health, failures, is_pruned) in [
        (("activeupstreams", 502, FAILED), usize::MAX, false),
        (("eth_chainid", 502, FAILED), usize::MAX, false),
        // One lost reply of a node fails the check too.
        (("eth_chainid", 502, FAILED), 1, true),
        // eRPC asks a node again only some seconds after its health check finds it.
        (("eth_chainid", 502, FAILED), 3, false),
        (("all:", 502, FAILED), 0, true),
        // The gateway or a proxy in front of it cannot tell now.
        (("all:", 503, ""), usize::MAX, false),
        // Not eRPC.
        (("all:", 404, "not found"), usize::MAX, true),
    ] {
        let gateway = Node {
            script: Script(&[], Reply::Rpc(-32014, PRUNED)),
            balance: Some(Reply::MissingState("3 upstream missing data")),
            health,
            failures: AtomicUsize::new(failures),
            ..Node::default()
        };
        // Long enough for a repeat after the last failed check.
        let window = if failures == 3 { SHORT * 4 } else { SHORT };
        let (client, _) = client_of(gateway, window).await;
        let error = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await
            .unwrap_err();
        let case = format!("{health:?}, {failures} times: {error}");
        assert_eq!(error.is_chain_answer(), is_pruned, "{case}");
        let is_noted = error
            .to_string()
            .contains("a node that may have this state");
        assert_eq!(is_noted, !is_pruned, "{case}");
    }
}

/// The halves of a batch get no window of their own.
#[tokio::test]
async fn a_split_read_ends_with_its_window() {
    const FIRST: &[Reply] = &[
        Reply::Rpc(-32005, "rate limited"),
        Reply::Rpc(-32000, "response too large"),
    ];
    let hanging = Reply::Slow(Duration::from_secs(8));
    let (client, node) = node(SHORT, Script(FIRST, hanging)).await;
    let started = Instant::now();
    let read = client
        .multicall3_pinned_retrying(&header(), &calls(2))
        .await;
    assert!(
        matches!(read, Err(RpcError::ReadUnanswered { .. })),
        "{read:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(node.reads.load(Ordering::SeqCst) > 2);
}

#[tokio::test]
async fn a_refused_client_fails_at_once_and_a_status_survives_a_lost_body() {
    let body = r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32000,"message":"no such key"}}"#;
    for status in [401_u16, 403] {
        for refusal in [
            Reply::HttpRpc(status, -32000, "unauthorized"),
            Reply::Raw(status, "Content-Type: application/json", body),
        ] {
            let (client, node) = node(Duration::from_secs(20), Script(&[], refusal)).await;
            let error = client
                .multicall3_pinned_retrying(&header(), &calls(2))
                .await
                .unwrap_err();
            assert!(matches!(error, RpcError::ReadUnanswered { .. }), "{error}");
            assert!(error.to_string().contains(&status.to_string()), "{error}");
            let logs = client
                .get_logs_adaptive(&LogScanRequest::new(CHAIN, 0, 9))
                .await;
            assert!(logs.is_err(), "{logs:?}");
            assert_eq!(node.reads.load(Ordering::SeqCst), 2, "{refusal:?}");
        }
    }

    let cut = Reply::Raw(429, "Content-Length: 500", "{");
    let (client, node) = node(SHORT, Script(&[], cut)).await;
    let error = client
        .multicall3_pinned_retrying(&header(), &calls(1))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("HTTP error 429"), "{error}");
    assert!(node.reads.load(Ordering::SeqCst) > 1);
}

#[tokio::test]
async fn a_requested_delay_is_kept_if_the_window_allows_it() {
    const SOON: &[Reply] = &[Reply::Raw(429, "Retry-After: 1", "")];
    const LATE: &[Reply] = &[Reply::Raw(429, "Retry-After: 60", "")];
    for (refusal, waits) in [(SOON, true), (LATE, false)] {
        let window = Duration::from_secs(5);
        let (client, node) = node(window, Script(refusal, Reply::Good)).await;
        let started = Instant::now();
        let read = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await;
        assert!(read.is_ok(), "{read:?}");
        assert_eq!(node.reads.load(Ordering::SeqCst), 2);
        assert_eq!(started.elapsed() >= Duration::from_secs(1), waits);
    }
}

/// Providers put the key of an account into the path or the query of its URL.
#[tokio::test]
async fn an_error_never_names_the_credentials_of_the_endpoint() {
    const PATH_KEY: &str = "pathkey0123456789";
    const QUERY_KEY: &str = "querykey0123456789";
    const ECHO: &str = "cannot POST /v2/pathkey0123456789?key=querykey0123456789";
    const ECHO_RPC: &str = r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32000,
        "message":"bad url /v2/pathkey0123456789?key=querykey0123456789"}}"#;
    let hanging = Reply::Slow(Duration::from_secs(8));
    let replies = [
        None,
        Some(hanging),
        Some(Reply::Raw(200, "X: y", ECHO)),
        Some(Reply::Raw(200, "Content-Length: 500", ECHO)),
        Some(Reply::Raw(502, "X: y", ECHO)),
        Some(Reply::Raw(200, "X: y", ECHO_RPC)),
        Some(Reply::Raw(400, "X: y", ECHO_RPC)),
    ];
    for reply in replies {
        // Nothing listens on this port, but it is taken. Another test could get it otherwise.
        let closed = TcpSocket::new_v4().unwrap();
        closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = if let Some(reply) = reply {
            let node = Node {
                script: Script(&[], reply),
                ..Node::default()
            };
            serve(node).await.0
        } else {
            closed.local_addr().unwrap().port()
        };
        let url = format!("http://127.0.0.1:{port}/v2/{PATH_KEY}?key={QUERY_KEY}");
        let config = ErpcConfig::from_endpoints(
            BTreeMap::from([(CHAIN, url.parse().unwrap())]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .unwrap()
        .with_timeouts(Duration::from_millis(300), Duration::from_millis(300))
        .with_read_retry_window(Duration::ZERO);
        let client = ErpcClient::new(config).unwrap();
        let errors = [
            client
                .multicall3_pinned_retrying(&header(), &calls(1))
                .await
                .unwrap_err(),
            client
                .get_transaction_count_pinned(&header(), Address::ZERO)
                .await
                .unwrap_err(),
            client
                .get_logs_adaptive(&LogScanRequest::new(CHAIN, 0, 9))
                .await
                .unwrap_err(),
        ];
        for error in errors {
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(!text.contains(PATH_KEY), "{reply:?}: {text}");
                assert!(!text.contains(QUERY_KEY), "{reply:?}: {text}");
            }
            assert!(!error.public_message().contains("url"), "{error}");
            assert!(!error.public_message().contains("POST"), "{error}");
        }
    }

    // A page of a proxy is quoted in part.
    let (client, _) = node(Duration::ZERO, Script(&[], Reply::Raw(502, "X: y", PAGE))).await;
    let error = client
        .multicall3_pinned_retrying(&header(), &calls(1))
        .await
        .unwrap_err();
    assert!(error.to_string().len() < 700, "{error}");
}

const PAGE: &str = {
    const BYTES: [u8; 5_000] = [b'x'; 5_000];
    match core::str::from_utf8(&BYTES) {
        Ok(page) => page,
        Err(_) => "",
    }
};

/// A load balancer passes each request to another node.
#[tokio::test]
async fn a_state_that_one_of_several_nodes_has_is_never_pruned() {
    const MISSING: Reply = Reply::Rpc(-32014, PRUNED);
    // The last question of the survey reaches the node that has the state.
    const LAST: &[Reply] = &[MISSING; SURVEY];
    let (client, node) = node(SHORT, Script(LAST, Reply::Good)).await;
    let mark = client.pruning_mark(CHAIN).await;
    let read = client
        .multicall3_pinned_retrying(&header(), &calls(1))
        .await;
    assert!(read.is_ok(), "{read:?}");
    assert!(node.reads.load(Ordering::SeqCst) > SURVEY);
    let pruned = client.newest_pruned_since(CHAIN, mark, 0).await;
    assert_eq!(pruned.unwrap(), None);
}

/// A gateway stops counting a node that fails, but still passes a few requests on to it.
#[tokio::test]
async fn a_node_that_only_the_header_names_may_have_the_state() {
    for (asked, tally, is_pruned) in [
        (
            "X-ERPC-Upstreams: full-0=primary:missing_data:2ms;full-1=primary:missing_data:2ms;archive-0=mirror:rate_limited:2ms\r\n",
            "2 upstream missing data",
            false,
        ),
        (
            "X-ERPC-Upstreams: full-0=primary:missing_data:2ms;full-0=retry:missing_data:2ms;full-1=hedge:missing_data:2ms\r\n",
            "2 upstream missing data",
            true,
        ),
        (
            "X-ERPC-Upstreams: full-0=primary:missing_data:2ms;full-1=primary:not_synced:2ms\r\n",
            "1 upstream missing data, 1 upstream not synced",
            true,
        ),
    ] {
        let gateway = Node {
            script: Script(&[], Reply::Rpc(-32014, PRUNED)),
            balance: Some(Reply::MissingState(tally)),
            asked,
            ..Node::default()
        };
        let (client, _) = client_of(gateway, SHORT).await;
        let error = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await
            .unwrap_err();
        assert_eq!(error.is_chain_answer(), is_pruned, "{asked}: {error}");
    }
}

/// The values that were left out by then cannot be read again one by one.
#[tokio::test]
async fn a_state_that_turns_up_later_fails_what_was_built_without_it() {
    const MISSING: Reply = Reply::Rpc(-32014, PRUNED);
    const FIRST: &[Reply] = &[MISSING; SURVEY + 1];
    for (later, pruned) in [(MISSING, Some(7)), (Reply::Good, None)] {
        let (client, node) = node(SHORT, Script(FIRST, later)).await;
        let before = client.pruning_mark(CHAIN).await;
        let error = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await
            .unwrap_err();
        assert!(error.is_chain_answer(), "{error}");
        assert_eq!(node.reads.load(Ordering::SeqCst), FIRST.len());

        let after = client.pruning_mark(CHAIN).await;
        for (mark, from) in [(after, 0), (before, 8)] {
            let unaffected = client.newest_pruned_since(CHAIN, mark, from).await;
            assert_eq!(unaffected.unwrap(), None);
        }
        assert_eq!(node.reads.load(Ordering::SeqCst), FIRST.len());

        let newest = client.newest_pruned_since(CHAIN, before, 0).await;
        match pruned {
            Some(_) => {
                assert_eq!(newest.unwrap(), pruned);
                // An older block, about which another analysis need not have asked.
                let read = client
                    .multicall3_pinned_retrying(&older(1), &calls(1))
                    .await;
                assert!(read.is_err());
                let newest = client.newest_pruned_since(CHAIN, after, 0).await;
                assert_eq!(newest.unwrap(), Some(older(1).block_number));
            }
            None => assert!(!newest.unwrap_err().is_chain_answer()),
        }
    }
}

/// The nodes need not be asked again to know that.
#[tokio::test]
async fn a_later_read_of_a_state_withdraws_that_it_is_pruned() {
    const MISSING: Reply = Reply::Rpc(-32014, PRUNED);
    const FIRST: &[Reply] = &{
        let mut replies = [MISSING; SURVEY + 2];
        replies[SURVEY + 1] = Reply::Good;
        replies
    };
    let (client, node) = node(SHORT, Script(FIRST, MISSING)).await;
    let mark = client.pruning_mark(CHAIN).await;
    for is_read in [false, true] {
        let read = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await;
        assert_eq!(read.is_ok(), is_read, "{read:?}");
    }
    let error = client
        .newest_pruned_since(CHAIN, mark, 0)
        .await
        .unwrap_err();
    assert!(!error.is_chain_answer(), "{error}");
    assert_eq!(node.reads.load(Ordering::SeqCst), FIRST.len());
    let shown = error.public_message();
    assert!(shown.contains("left out by mistake; repeat"), "{shown}");
    // The node that had the state is gone. Users of the API have to know that waiting helps.
    let read = client
        .multicall3_pinned_retrying(&header(), &calls(1))
        .await;
    let shown = read.unwrap_err().public_message();
    assert!(shown.contains("after at most 10 minutes"), "{shown}");
    assert!(!shown.contains(PRUNED), "{shown}");
}

/// eRPC sends 429 if one of its nodes was rate limited, with the text of the others.
#[tokio::test]
async fn a_refused_range_is_narrowed_at_once_even_with_the_status_of_a_rate_limit() {
    const RESULTS: &[Reply] = &[Reply::HttpRpc(
        429,
        -32005,
        "query returned more than 10000 results",
    )];
    const RANGE: &[Reply] = &[Reply::HttpRpc(
        429,
        -32600,
        "eth_getLogs is limited to a block range of 1000",
    )];
    const THROTTLED: &[Reply] = &[Reply::HttpRpc(429, -32005, "limit exceeded")];
    for (refusal, narrows) in [(RESULTS, true), (RANGE, true), (THROTTLED, false)] {
        let (client, node) = node(SHORT, Script(refusal, Reply::Good)).await;
        let mut scan = LogScanRequest::new(CHAIN, 0, 1_999);
        scan.initial_chunk_size = 2_000;
        let logs = client.get_logs_adaptive(&scan).await;
        assert!(logs.is_ok(), "{refusal:?}: {logs:?}");
        let widths = node.batches.lock().await.clone();
        assert_eq!(widths[0], 2_000, "{refusal:?}: {widths:?}");
        assert_eq!(widths[1] < 2_000, narrows, "{refusal:?}: {widths:?}");
        // Together the later queries cover the range.
        assert!(
            widths[1..].iter().sum::<usize>() >= 2_000,
            "{refusal:?}: {widths:?}"
        );
    }
}

/// The reads that need the survey wait, so one question must not use up their time. A few more
/// questions then replace it. If many got no reply, a slow node may have the state.
#[tokio::test]
async fn only_few_questions_of_a_survey_may_get_no_reply() {
    const MISSING: Reply = Reply::Rpc(-32014, PRUNED);
    const LATE: Reply = Reply::Slow(Duration::from_secs(100));
    const fn late(questions: &[usize]) -> [Reply; 1 + SURVEY_IF_LOSSY] {
        let mut replies = [MISSING; 1 + SURVEY_IF_LOSSY];
        let mut next = 0;
        while next < questions.len() {
            replies[questions[next]] = LATE;
            next += 1;
        }
        replies
    }
    const ONE: &[Reply] = &[MISSING, LATE];
    const TWO: &[Reply] = &[MISSING, LATE, LATE];
    const FIVE: &[Reply] = &late(&[1, 2, 3, 30, 50]);
    const SIX: &[Reply] = &late(&[1, 2, 3, 30, 50, 70]);
    // The node that has the state is slow, and answers after all others.
    const SLOW: &[Reply] = &{
        let mut replies = [MISSING; 1 + SURVEY_IF_MIXED];
        replies[1] = Reply::Slow(Duration::from_secs(6));
        replies
    };
    // The node that has the state answers one of the additional questions, and then the read.
    const FOUND: &[Reply] = &{
        let mut replies = [MISSING; 2 * SURVEY];
        replies[1] = LATE;
        replies[2 * SURVEY - 1] = Reply::Good;
        replies
    };
    let ask = async |first: &'static [Reply], later| {
        let (client, node) = node(Duration::from_secs(18), Script(first, later)).await;
        let read = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await;
        let is_pruned = read.map_err(|error| assert!(error.is_chain_answer(), "{error}"));
        (is_pruned.is_err(), node.reads.load(Ordering::SeqCst))
    };
    let (one, two, five, six, slow, found) = tokio::join!(
        ask(ONE, MISSING),
        ask(TWO, MISSING),
        ask(FIVE, MISSING),
        ask(SIX, MISSING),
        ask(SLOW, Reply::Good),
        ask(FOUND, Reply::Good)
    );
    assert_eq!(one, (true, 1 + SURVEY_IF_MIXED));
    assert_eq!(two, (true, 1 + SURVEY_IF_MIXED));
    // The answers so far still count.
    assert_eq!(five, (true, 1 + SURVEY_IF_LOSSY));
    // The read and all questions are repeated.
    assert!(six.0 && six.1 > 2 + 2 * SURVEY_IF_MIXED, "{six:?}");
    assert!(!slow.0, "{slow:?}");
    assert!(!found.0, "{found:?}");
}

/// Each repeat of a read would need a survey otherwise. A load balancer may choose the node per
/// connection, so the repeats must not keep theirs.
#[tokio::test]
async fn reads_share_that_a_survey_found_a_node_with_the_state() {
    const AT_ONCE: usize = 4;
    let node = Node {
        script: Script(&[], Reply::Rpc(-32014, PRUNED)),
        balance: Some(Reply::Good),
        ..Node::default()
    };
    let (client, node) = client_of(node, Duration::from_secs(2)).await;
    let error = client
        .multicall3_pinned_retrying(&header(), &calls(1))
        .await
        .unwrap_err();
    assert!(!error.is_chain_answer(), "{error}");
    let reads = node.reads.load(Ordering::SeqCst);
    assert!(reads > 2, "{reads}");
    assert_eq!(node.closing.load(Ordering::SeqCst), reads - 1);
    assert!(node.checks.load(Ordering::SeqCst) <= AT_ONCE);
}

/// Nodes drop old state first, so one survey of the newest block settles the older ones. A survey for
/// each of them took longer than the reads may take if the node was slow.
#[tokio::test]
async fn a_survey_of_the_newest_block_settles_all_waiting_reads() {
    const SLOW: Duration = Duration::from_millis(200);
    let node = Node {
        script: Script(&[], Reply::Rpc(-32014, PRUNED)),
        delay: SLOW,
        ..Node::default()
    };
    let (client, node) = client_of(node, Duration::from_secs(20)).await;
    let calls = calls(1);
    let ask = async |blocks, wait| {
        tokio::time::sleep(wait).await;
        let read = client
            .multicall3_pinned_retrying(&older(blocks), &calls)
            .await;
        assert!(read.is_err_and(|error| error.is_chain_answer()));
    };
    // Newer blocks are wanted once the survey of the oldest one has begun.
    tokio::join!(
        ask(3, Duration::ZERO),
        ask(2, SLOW / 2),
        ask(1, SLOW),
        ask(0, SLOW / 2)
    );
    let questions = node.reads.load(Ordering::SeqCst) - 4;
    assert!(questions < 2 * SURVEY, "{questions}");
}

/// Such a survey starts again for each of them otherwise, until the time of the read is over.
#[tokio::test]
async fn reads_of_newer_blocks_do_not_keep_an_older_one_waiting() {
    const SLOW: Duration = Duration::from_millis(200);
    let node = Node {
        script: Script(&[], Reply::Rpc(-32014, PRUNED)),
        delay: SLOW,
        ..Node::default()
    };
    let (client, _) = client_of(node, Duration::from_secs(20)).await;
    let calls = calls(1);
    let ask = async |block: u32| {
        tokio::time::sleep(SLOW * block).await;
        let started = Instant::now();
        let mut pinned = header();
        pinned.block_number += u64::from(block);
        let read = client.multicall3_pinned_retrying(&pinned, &calls).await;
        assert!(read.is_err_and(|error| error.is_chain_answer()));
        started.elapsed()
    };
    let took = futures_util::future::join_all((0..40).map(ask)).await;
    // Its own survey takes five replies, and two for newer blocks go first.
    assert!(took[0] < SLOW * 20, "{took:?}");
}

#[tokio::test]
async fn a_node_with_the_newest_state_may_lack_older_ones() {
    const DELAY: Duration = Duration::from_millis(50);
    let node = Node {
        script: Script(&[], Reply::Rpc(-32014, PRUNED)),
        balance: Some(Reply::Rpc(-32014, PRUNED)),
        kept: Some(header().block_hash),
        delay: DELAY,
        ..Node::default()
    };
    let (client, _) = client_of(node, DELAY).await;
    let (new, mut old) = (header(), older(3));
    old.block_hash = B256::repeat_byte(4);
    old.timestamp = old.block_number;
    let calls = calls(1);
    // The survey for the older block turns to the newest one, and has to come back in time.
    let (newest, old) = tokio::join!(
        async {
            tokio::time::sleep(DELAY / 2).await;
            client.multicall3_pinned_retrying(&new, &calls).await
        },
        client.multicall3_pinned_retrying(&old, &calls),
    );
    assert!(newest.is_err_and(|error| !error.is_chain_answer()));
    assert!(old.is_err_and(|error| error.is_chain_answer()));
}

/// The nodes reply all the time, only too slowly for the time of the read.
#[tokio::test]
async fn a_survey_may_outlast_the_time_of_the_read() {
    let node = Node {
        script: Script(&[], Reply::Rpc(-32014, PRUNED)),
        delay: Duration::from_millis(200),
        ..Node::default()
    };
    let (client, _) = client_of(node, SHORT).await;
    let mark = client.pruning_mark(CHAIN).await;
    let read = client
        .multicall3_pinned_retrying(&header(), &calls(1))
        .await;
    assert!(read.is_err_and(|error| error.is_chain_answer()));
    let newest = client.newest_pruned_since(CHAIN, mark, 0).await;
    assert_eq!(newest.unwrap(), Some(7));
}

#[tokio::test]
async fn analyses_that_end_together_share_the_last_check() {
    const MISSING: Reply = Reply::Rpc(-32014, PRUNED);
    let (client, node) = node(SHORT, Script(&[], MISSING)).await;
    let mark = client.pruning_mark(CHAIN).await;
    let read = client
        .multicall3_pinned_retrying(&header(), &calls(1))
        .await;
    assert!(read.is_err());
    let before = node.reads.load(Ordering::SeqCst);
    let ends = (0..8).map(|_| client.newest_pruned_since(CHAIN, mark, 0));
    for newest in futures_util::future::join_all(ends).await {
        assert_eq!(newest.unwrap(), Some(7));
    }
    // The first check began before the others were asked for, so these share a second one.
    assert_eq!(node.reads.load(Ordering::SeqCst), before + 2 * SURVEY);
    // One that ends later needs a new check.
    let newest = client.newest_pruned_since(CHAIN, mark, 0).await;
    assert_eq!(newest.unwrap(), Some(7));
    assert_eq!(node.reads.load(Ordering::SeqCst), before + 3 * SURVEY);
}

#[tokio::test]
async fn a_withdrawn_verdict_only_concerns_analyses_of_such_blocks() {
    const MISSING: Reply = Reply::Rpc(-32014, PRUNED);
    const FIRST: &[Reply] = &[MISSING; SURVEY + 1];
    let (client, _) = node(SHORT, Script(FIRST, Reply::Good)).await;
    let mark = client.pruning_mark(CHAIN).await;
    for is_read in [false, true] {
        let read = client
            .multicall3_pinned_retrying(&header(), &calls(1))
            .await;
        assert_eq!(read.is_ok(), is_read, "{read:?}");
    }
    let concerned = client.newest_pruned_since(CHAIN, mark, 7).await;
    assert!(concerned.is_err());
    let other = client.newest_pruned_since(CHAIN, mark, 8).await;
    assert_eq!(other.unwrap(), None);
}
