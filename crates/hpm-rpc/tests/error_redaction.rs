//! What errors may repeat of the endpoint's URL and of the text that an upstream sent.
#![expect(clippy::unwrap_used, reason = "integration test over local mock nodes")]

use std::collections::BTreeMap;
use std::time::Duration;

use alloy_primitives::bytes::Bytes;
use alloy_primitives::{Address, B256};
use hpm_domain::Chain;
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, LogScanRequest, MulticallRequest,
    PathValidationMode, RpcError, SnapshotHeader,
};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

const PATH_KEY: &str = "pathkey0123456789";
const QUERY_KEY: &str = "querykey0123456789";

#[derive(Clone, Debug)]
enum Node {
    /// Nothing listens on its port.
    Down,
    /// Accepts requests and never answers.
    Silent,
    /// Sends this text as it is.
    Sends(String),
}

/// Reads one request and answers it like `node`.
async fn answer(stream: TcpStream, node: Node) -> std::io::Result<()> {
    let mut stream = BufReader::new(stream);
    let mut length = 0_usize;
    loop {
        let mut line = String::new();
        let _ = stream.read_line(&mut line).await?;
        let line = line.trim().to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap_or(0);
        }
    }
    let _ = stream.read_exact(&mut vec![0_u8; length]).await?;
    match node {
        Node::Sends(reply) => stream.write_all(reply.as_bytes()).await,
        Node::Down | Node::Silent => std::future::pending().await,
    }
}

/// The errors of a call, a state read and a log scan at `node`.
async fn errors_of(node: Node) -> [RpcError; 3] {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    if matches!(node, Node::Down) {
        drop(listener);
    } else {
        let _server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let _connection = tokio::spawn(answer(stream, node.clone()));
            }
        });
    }
    let url = format!("http://127.0.0.1:{port}/v2/{PATH_KEY}?key={QUERY_KEY}");
    let config = ErpcConfig::from_endpoints(
        BTreeMap::from([(Chain::Base, url.parse().unwrap())]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )
    .unwrap()
    .with_timeouts(Duration::from_millis(300), Duration::from_millis(300));
    let client = ErpcClient::new(config).unwrap();
    let header = SnapshotHeader {
        chain: Chain::Base,
        block_number: 7,
        block_hash: B256::repeat_byte(7),
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 7,
        base_fee_per_gas: 0,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let calls = [MulticallRequest::allow_failure(Address::ZERO, Bytes::new())];
    let logs = LogScanRequest::new(Chain::Base, 0, 9);
    let (call, read, scan) = tokio::join!(
        client.multicall3_pinned(&header, &calls),
        client.get_transaction_count_pinned(&header, Address::ZERO),
        client.get_logs_adaptive(&logs),
    );
    [call.unwrap_err(), read.unwrap_err(), scan.unwrap_err()]
}

/// Providers put the key of an account into the path or the query of its URL.
#[tokio::test]
async fn an_error_never_names_the_credentials_of_the_endpoint() {
    let echo = format!("cannot POST /v2/{PATH_KEY}?key={QUERY_KEY}");
    let echo_rpc =
        format!(r#"{{"jsonrpc":"2.0","id":0,"error":{{"code":-32000,"message":"{echo}"}}}}"#);
    let raw = |status: u16, header: &str, body: &str| {
        Node::Sends(format!("HTTP/1.1 {status} X\r\n{header}\r\n\r\n{body}"))
    };
    for node in [
        Node::Down,
        Node::Silent,
        raw(200, "Connection: close", &echo),
        // The body is cut off.
        raw(200, "Content-Length: 500", &echo),
        raw(502, "Connection: close", &echo),
        raw(200, "Connection: close", &echo_rpc),
        raw(400, "Connection: close", &echo_rpc),
    ] {
        for error in errors_of(node.clone()).await {
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(!text.contains(PATH_KEY), "{node:?}: {text}");
                assert!(!text.contains(QUERY_KEY), "{node:?}: {text}");
            }
            assert!(!error.public_message().contains("url"), "{error}");
            assert!(!error.public_message().contains("POST"), "{error}");
        }
    }
}

#[tokio::test]
async fn the_page_of_a_proxy_is_quoted_in_part() {
    let page = format!(
        "HTTP/1.1 502 X\r\nConnection: close\r\n\r\n{}",
        "x".repeat(5_000)
    );
    let [call, ..] = errors_of(Node::Sends(page)).await;
    let text = call.to_string();
    assert!(text.contains("502") && text.contains("xxx"), "{text}");
    // The error quotes the page once for each of the two attempts.
    assert!(text.len() < 1_400, "{text}");
}
