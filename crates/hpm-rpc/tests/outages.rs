//! Reads of an analysis wait for an endpoint that is away. Other reads fail at once.
#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a malformed request in the loopback node should abort the test"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256};
use hpm_domain::Chain;
use hpm_rpc::{ErpcClient, ErpcConfig, LogScanRequest, RpcError, SnapshotHeader, wait_out_outages};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{sleep, timeout};

const CHAIN: Chain = Chain::Base;
const WINDOW: Duration = Duration::from_secs(10);
/// A read that does not wait gives up within half a second.
const AT_ONCE: Duration = Duration::from_secs(2);

fn hash(number: u64) -> B256 {
    B256::with_last_byte(u8::try_from(number).unwrap())
}

fn answer(call: &Value) -> Value {
    let result = match call["method"].as_str().unwrap() {
        "eth_getBlockByNumber" => {
            let digits = call["params"][0].as_str().unwrap().strip_prefix("0x");
            let number = digits.map_or(9, |digits| u64::from_str_radix(digits, 16).unwrap());
            json!({
                "number": format!("{number:#x}"), "hash": hash(number), "parentHash": B256::ZERO,
                "nonce": "0x0000000000000000", "sha3Uncles": B256::ZERO,
                "logsBloom": format!("0x{}", "00".repeat(256)), "transactionsRoot": B256::ZERO,
                "stateRoot": B256::ZERO, "receiptsRoot": B256::ZERO, "miner": Address::ZERO,
                "mixHash": B256::ZERO, "difficulty": "0x0", "extraData": "0x",
                "gasLimit": "0x1c9c380", "gasUsed": "0x0", "timestamp": format!("{number:#x}"),
                "baseFeePerGas": "0x0", "transactions": [], "uncles": [],
            })
        }
        "eth_getLogs" => json!([]),
        _ => json!("0x1"),
    };
    json!({"jsonrpc": "2.0", "id": call["id"], "result": result})
}

/// Replies to one request and closes the connection.
async fn serve(stream: TcpStream, status: u16) -> std::io::Result<()> {
    let mut stream = BufReader::new(stream);
    let mut length = 0;
    loop {
        let mut line = String::new();
        let _ = stream.read_line(&mut line).await?;
        let line = line.trim().to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    let _ = stream.read_exact(&mut body).await?;
    let request: Value = serde_json::from_slice(&body)?;
    let reply = request.as_array().map_or_else(
        || answer(&request),
        |calls| calls.iter().map(answer).collect(),
    );
    let body = reply.to_string();
    let head = "Content-Type: application/json\r\nConnection: close";
    let length = body.len();
    let reply = format!("HTTP/1.1 {status} X\r\n{head}\r\nContent-Length: {length}\r\n\r\n{body}");
    stream.write_all(reply.as_bytes()).await
}

/// Serves until dropped and returns how many requests arrived.
fn start(listener: TcpListener, status: u16) -> Arc<AtomicUsize> {
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&requests);
    let _server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = seen.fetch_add(1, Ordering::SeqCst);
            let _connection = tokio::spawn(serve(stream, status));
        }
    });
    requests
}

/// A port that refuses connections until the socket listens, and a client for it.
fn away() -> (TcpSocket, ErpcClient) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let endpoint = format!("http://{}", socket.local_addr().unwrap());
    let config = ErpcConfig::from_base_url(&endpoint, &[CHAIN]).unwrap();
    (socket, ErpcClient::new(config).unwrap())
}

async fn head(client: &ErpcClient) -> Result<SnapshotHeader, RpcError> {
    let latest = BlockNumberOrTag::Latest;
    client.fetch_snapshot_header(CHAIN, latest).await
}

const fn header(number: u64, block_hash: B256) -> SnapshotHeader {
    SnapshotHeader {
        chain: CHAIN,
        block_number: number,
        block_hash,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: number,
        base_fee_per_gas: 0,
        excess_blob_gas: None,
        prevrandao: None,
    }
}

#[tokio::test]
async fn every_read_of_an_analysis_waits_for_the_endpoint() {
    let (socket, client) = away();
    let client = &client;
    let started = Instant::now();
    let analysis = wait_out_outages(WINDOW, async {
        // This read is the first to ask whether the endpoint is back. Then it is cancelled.
        let cancelled = timeout(Duration::from_millis(300), head(client));
        let known = header(7, hash(7));
        let several = [known, header(8, hash(8))];
        let logs = LogScanRequest::new(CHAIN, 1, 5_000);
        let probes = client.header_probes(CHAIN).unwrap();
        let mut probed = 0;
        let (cancelled, head, probing, range, logs, balance, canonical, all_canonical) = tokio::join!(
            cancelled,
            head(client),
            probes.visit(&[1, 2, 3], |_| {
                probed += 1;
                Ok::<_, RpcError>(())
            }),
            client.fetch_snapshot_headers_by_number(CHAIN, &[4, 5]),
            client.get_logs_adaptive(&logs),
            client.get_balance_pinned_retrying(&known, Address::ZERO),
            client.verify_header_canonical(&known),
            client.verify_headers_canonical(&several),
        );
        assert!(cancelled.is_err(), "{cancelled:?}");
        assert_eq!(head.unwrap().block_number, 9);
        let _ = probing.unwrap();
        assert_eq!(probed, 3);
        assert!(range.unwrap().iter().all(Result::is_ok));
        assert_eq!(logs.unwrap(), []);
        assert_eq!(balance.unwrap().to::<u64>(), 1);
        canonical.unwrap();
        all_canonical.unwrap();
    });
    let returns = async {
        // Any other read of the same client still fails at once.
        let failed = head(client).await.unwrap_err().to_string();
        assert!(started.elapsed() < AT_ONCE, "{failed}");
        sleep(AT_ONCE.saturating_sub(started.elapsed())).await;
        start(socket.listen(64).unwrap(), 200)
    };
    let ((), _) = tokio::join!(analysis, returns);
    assert!(started.elapsed() >= AT_ONCE);
}

/// The default time of a `_retrying` read is much longer than the limit here.
#[tokio::test]
async fn all_reads_share_the_time_to_wait() {
    let (_socket, client) = away();
    let started = Instant::now();
    wait_out_outages(Duration::from_secs(1), async {
        let _ = head(&client).await.unwrap_err();
        assert!(started.elapsed() >= Duration::from_secs(1));
        let _ = head(&client).await.unwrap_err();
        let known = header(7, hash(7));
        let unread = client.get_balance_pinned_retrying(&known, Address::ZERO);
        let error = unread.await.unwrap_err();
        assert!(matches!(error, RpcError::ReadUnanswered { .. }), "{error}");
    })
    .await;
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn waiting_reads_do_not_hold_up_others() {
    let (_socket, client) = away();
    let client = &client;
    let waiting = wait_out_outages(WINDOW, async {
        // More than the client sends at once.
        let heights: Vec<u64> = (1..200).collect();
        let reads = client.fetch_snapshot_headers_by_number(CHAIN, &heights);
        let scans: Vec<_> = (0..40)
            .map(|_| LogScanRequest::new(CHAIN, 1, 5_000))
            .collect();
        let scans =
            futures_util::future::join_all(scans.iter().map(|q| client.get_logs_adaptive(q)));
        let _ = tokio::join!(reads, scans);
    });
    let others = async {
        sleep(Duration::from_millis(500)).await;
        let started = Instant::now();
        let logs = LogScanRequest::new(CHAIN, 1, 5_000);
        let (head, logs) = tokio::join!(head(client), client.get_logs_adaptive(&logs));
        assert!(head.is_err() && logs.is_err());
        assert!(started.elapsed() < AT_ONCE);
    };
    tokio::select! {
        () = waiting => unreachable!("the endpoint never came back"),
        () = others => {}
    }
}

#[tokio::test]
async fn a_refusal_is_not_an_outage() {
    for status in [429, 503] {
        let mut sent = Vec::new();
        for window in [Duration::ZERO, WINDOW] {
            let (socket, client) = away();
            let requests = start(socket.listen(64).unwrap(), status);
            let started = Instant::now();
            let read = wait_out_outages(window, head(&client)).await;
            assert!(read.is_err() && started.elapsed() < AT_ONCE, "{read:?}");
            sent.push(requests.load(Ordering::SeqCst));
        }
        assert_eq!(sent[0], sent[1], "{status}");
    }
}
