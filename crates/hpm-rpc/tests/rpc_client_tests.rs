//! Integration tests for `hpm-rpc`: strict RPC-only endpoint guard, credential redaction,
//! EIP-1898 block-hash pinning, Multicall3 batching/splitting, adaptive `eth_getLogs` chunking,
//! and archive-tier historical calls against an in-process mock JSON-RPC server.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256, address, hex};
use alloy_rpc_types_eth::{Filter, TransactionInput, TransactionRequest};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use hpm_domain::{Chain, DiagCode, UnavailableReason};
use hpm_rpc::multicall::{
    ARB_SYS_ADDRESS, MULTICALL3_ADDRESS, Result3, aggregate3Call, arbBlockHashCall,
    arbBlockNumberCall, getBlockNumberCall, getCurrentBlockTimestampCall, getLastBlockHashCall,
};
use hpm_rpc::{
    AdaptiveRangeCursor, ErpcClient, ErpcConfig, ErpcEndpointPolicy, LogScanRequest,
    MulticallFailurePolicy, MulticallRequest, PathValidationMode, PinnedCallOutcome, RpcError,
    SnapshotHeader, decode_aggregate3_output, encode_aggregate3_call, partition_multicall_batches,
    redact_url_for_debug, validate_erpc_url,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use url::Url;

#[test]
fn rpc_only_guard_accepts_erpc_and_rejects_banned_or_external_urls() {
    // Valid loopback & cluster-internal eRPC URLs pass.
    let ok_local = Url::parse("http://127.0.0.1:4000/main/evm/8453").unwrap();
    validate_erpc_url(
        &ok_local,
        Chain::Base,
        &ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();

    let ok_cluster = Url::parse("http://erpc.hpm.svc.cluster.local:4000/main/evm/1").unwrap();
    validate_erpc_url(
        &ok_cluster,
        Chain::EthereumMainnet,
        &ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();

    let ok_k8s_short = Url::parse("http://erpc.hpm.svc:4000/main/evm/1").unwrap();
    validate_erpc_url(
        &ok_k8s_short,
        Chain::EthereumMainnet,
        &ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();

    // Public lookalike domains (e.g. erpc.attacker.com) MUST be rejected under LoopbackOrClusterInternal!
    for spoof in [
        "https://erpc.attacker.com/main/evm/1",
        "https://erpc.a.b.svc/main/evm/1",
        "https://.svc.cluster.local/main/evm/1",
    ] {
        let u = Url::parse(spoof).unwrap();
        let err = validate_erpc_url(
            &u,
            Chain::EthereumMainnet,
            &ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap_err();
        assert!(matches!(err, RpcError::DisallowedEndpoint { .. }));
    }

    // Banned non-RPC vendors ALWAYS rejected even when explicitly added to AllowlistedHosts!
    for bad in [
        "https://api.etherscan.io/main/evm/8453",
        "https://coins.llama.fi/main/evm/8453",
        "https://api.defillama.com/main/evm/8453",
        "https://api.thegraph.com/main/evm/8453",
        "https://api.tenderly.co/main/evm/8453",
        "https://api.coingecko.com/main/evm/8453",
        "https://api.propellerheads.xyz/main/evm/8453",
    ] {
        let u = Url::parse(bad).unwrap();
        let mut allow = BTreeSet::new();
        allow.insert(u.host_str().unwrap().to_owned());
        let err = validate_erpc_url(
            &u,
            Chain::Base,
            &ErpcEndpointPolicy::AllowlistedHosts(allow),
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap_err();
        assert!(matches!(err, RpcError::DisallowedEndpoint { .. }));
    }

    // External non-allowlisted RPC hosts, bad schemes, and wrong chain paths rejected.
    for bad in [
        "https://eth-mainnet.g.alchemy.com/v2/secret_key",
        "https://ethereum-rpc.publicnode.com/main/evm/1",
        "file:///etc/passwd",
        "http://127.0.0.1:4000/main/evm/1", // wrong chain ID for Base!
    ] {
        let u = Url::parse(bad).unwrap();
        let err = validate_erpc_url(
            &u,
            Chain::Base,
            &ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap_err();
        assert!(matches!(err, RpcError::DisallowedEndpoint { .. }));
    }

    // Credentials and query params are strictly redacted from Debug output.
    let with_secret =
        Url::parse("http://user:super_secret@127.0.0.1:4000/main/evm/1?api_key=xyz").unwrap();
    let redacted = redact_url_for_debug(&with_secret);
    assert!(!redacted.contains("super_secret"));
    assert!(!redacted.contains("xyz"));
    assert!(redacted.contains("?<redacted>"));
}

#[test]
fn multicall3_encode_decode_and_batch_partitioning() {
    let calls = vec![
        MulticallRequest {
            target: address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
            call_data: Bytes::from_static(&[0x18, 0x16, 0x0d, 0xdd]),
            failure_policy: MulticallFailurePolicy::RevertOnFailure,
        },
        MulticallRequest {
            target: address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
            call_data: Bytes::from_static(&[0x31, 0x3c, 0xe5, 0x67]),
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        },
    ];
    let encoded = encode_aggregate3_call(&calls);
    assert!(encoded.len() > 4);

    let fake_ret = aggregate3Call::abi_encode_returns(&vec![
        Result3 {
            success: true,
            returnData: vec![0x01].into(),
        },
        Result3 {
            success: false,
            returnData: vec![].into(),
        },
    ]);
    let decoded = decode_aggregate3_output(&fake_ret, 2).unwrap();
    assert_eq!(decoded.len(), 2);
    assert!(decoded.first().unwrap().succeeded);
    assert!(!decoded.get(1).unwrap().succeeded);

    let many: Vec<MulticallRequest> = (0..505)
        .map(|_| MulticallRequest {
            target: address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
            call_data: Bytes::from_static(&[0x01, 0x02, 0x03, 0x04]),
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        })
        .collect();
    let batches = partition_multicall_batches(&many);
    assert_eq!(batches.len(), 3);
    assert_eq!(batches.first().map(|b| b.len()), Some(250));
    assert_eq!(batches.get(1).map(|b| b.len()), Some(250));
    assert_eq!(batches.get(2).map(|b| b.len()), Some(5));
}

#[test]
fn adaptive_cursor_halves_cleanly_without_gaps_or_thrash() {
    let mut cur = AdaptiveRangeCursor::new(100, 199, 20).unwrap();
    assert_eq!(cur.next_window(), Some((100, 119)));
    // Upstream rejects 20 blocks -> learns soft_cap = 19, halves to 10.
    cur.on_limit_exceeded("-32005".to_owned()).unwrap();
    assert_eq!(cur.learned_soft_cap(), Some(19));
    assert_eq!(cur.current_chunk_size(), 10);
    assert_eq!(cur.next_window(), Some((100, 109)));

    // Single success MUST NOT double back to 20 (no 50% ping-pong thrash!).
    cur.on_success(109);
    assert_eq!(cur.current_chunk_size(), 10);
    assert_eq!(cur.next_window(), Some((110, 119)));

    // Second consecutive success triggers conservative additive growth (+25% = +2 -> 12).
    cur.on_success(119);
    assert_eq!(cur.current_chunk_size(), 12);
    assert_eq!(cur.next_window(), Some((120, 131)));

    // Drain remainder cleanly with zero gaps.
    while let Some((_s, e)) = cur.next_window() {
        cur.on_success(e);
    }
    assert_eq!(cur.next_window(), None);
}

fn has_eip1898_canonical_pin(params: &[Value]) -> bool {
    let pin = params.get(1);
    pin.and_then(|v| v.get("blockHash")).is_some()
        && pin
            .and_then(|v| v.get("requireCanonical"))
            .and_then(Value::as_bool)
            == Some(true)
}

fn mock_pinned_request(id: &Value, params: &[Value]) -> Value {
    if let [tx, pin] = params
        && has_eip1898_canonical_pin(params)
        && pin["blockHash"] == json!(B256::repeat_byte(0x11))
        && tx["from"] == json!(Address::repeat_byte(0x55))
        && tx["to"] == json!(Address::repeat_byte(0x66))
        && tx["input"] == "0x1234"
    {
        match tx["value"].as_str() {
            Some("0x1") => json!({"jsonrpc": "2.0", "id": id, "result": "0x2a"}),
            Some("0x2") => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": 3, "message": "custom error", "data": "0x12345678"}})
            }
            Some("0x3") => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32003, "message": "execution reverted"}})
            }
            _ => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": "header not found"}})
            }
        }
    } else {
        json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": "incorrect call context"}})
    }
}

fn build_mock_rpc_response(id: &Value, method: &str, params: &[Value]) -> Value {
    match method {
        "eth_getBlockByNumber" | "eth_getBlockByHash" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "number": "0x1406f40",
                "hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
                "parentHash": "0x2222222222222222222222222222222222222222222222222222222222222222",
                "nonce": "0x0000000000000000",
                "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                "logsBloom": format!("0x{}", "00".repeat(256)),
                "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                "stateRoot": "0x3333333333333333333333333333333333333333333333333333333333333333",
                "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                "miner": "0x0000000000000000000000000000000000000000",
                "mixHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
                "difficulty": "0x0",
                "extraData": "0x",
                "gasLimit": "0x1c9c380",
                "gasUsed": "0x0",
                "timestamp": "0x67000000",
                "baseFeePerGas": "0x3b9aca00",
                "transactions": [],
                "uncles": []
            }
        }),
        "eth_getTransactionCount" => {
            if has_eip1898_canonical_pin(params) {
                json!({"jsonrpc": "2.0", "id": id, "result": "0x7"})
            } else {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": "missing EIP-1898 blockHash pin"}})
            }
        }
        "eth_getCode" => {
            if has_eip1898_canonical_pin(params) {
                json!({"jsonrpc": "2.0", "id": id, "result": "0x6080604052"})
            } else {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": "missing EIP-1898 blockHash pin"}})
            }
        }
        "eth_call" if params.first().is_some_and(|tx| tx.get("from").is_some()) => {
            mock_pinned_request(id, params)
        }
        "eth_call" => {
            let pin = params.get(1);
            let is_archive_hex = pin.and_then(Value::as_str) == Some("0x1406f40");
            let is_eip1898 = pin.and_then(|v| v.get("blockHash")).is_some();
            if is_archive_hex || is_eip1898 {
                json!({"jsonrpc": "2.0", "id": id, "result": "0x000000000000000000000000000000000000000000000000000000000000002a"})
            } else {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": "unpinned eth_call rejected"}})
            }
        }
        "eth_getLogs" => {
            let flt = params.first();
            let from_hex = flt
                .and_then(|v| v.get("fromBlock"))
                .and_then(Value::as_str)
                .unwrap_or("0x0");
            let to_hex = flt
                .and_then(|v| v.get("toBlock"))
                .and_then(Value::as_str)
                .unwrap_or("0x0");
            let from_n = u64::from_str_radix(from_hex.trim_start_matches("0x"), 16).unwrap_or(0);
            let to_n = u64::from_str_radix(to_hex.trim_start_matches("0x"), 16).unwrap_or(0);
            if to_n.saturating_sub(from_n) >= 10 {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32005, "message": "Log response size exceeded"}
                })
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": [{
                        "address": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
                        "topics": [],
                        "data": "0x",
                        "blockHash": "0x1111111111111111111111111111111111111111111111111111111111111111",
                        "blockNumber": format!("0x{from_n:x}"),
                        "transactionHash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "transactionIndex": "0x0",
                        "logIndex": "0x0",
                        "removed": false
                    }]
                })
            }
        }
        _ => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "method not found"}})
        }
    }
}

/// Spawns a tiny single-file loopback mock JSON-RPC server validating wire payloads.
async fn spawn_mock_erpc() -> Result<(Url, Arc<AtomicUsize>), String> {
    spawn_scripted_erpc(Chain::EthereumMainnet, build_mock_rpc_response).await
}

async fn spawn_scripted_erpc(
    chain: Chain,
    respond: impl Fn(&Value, &str, &[Value]) -> Value + Send + Sync + 'static,
) -> Result<(Url, Arc<AtomicUsize>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    let call_counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&call_counter);
    let respond = Arc::new(respond);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter_clone);
            let respond = Arc::clone(&respond);
            tokio::spawn(async move {
                let mut read = BufReader::new(&mut stream);
                let mut line = String::new();
                let mut content_length = None;
                while let Ok(size) = read.read_line(&mut line).await {
                    if size == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        content_length = value.trim().parse::<usize>().ok();
                    }
                    line.clear();
                }
                let Some(length) = content_length else {
                    return;
                };
                let mut body = vec![0; length];
                if read.read_exact(&mut body).await.is_err() {
                    return;
                }
                let Ok(request) = serde_json::from_slice::<Value>(&body) else {
                    return;
                };
                let id = request.get("id").unwrap_or(&Value::Null);
                let method = request
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let params = request
                    .get("params")
                    .and_then(Value::as_array)
                    .map_or(&[][..], Vec::as_slice);
                counter.fetch_add(1, Ordering::SeqCst);
                let response = respond(id, method, params).to_string();
                let http_response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                    response.len()
                );
                let _ = stream.write_all(http_response.as_bytes()).await;
            });
        }
    });

    let url = Url::parse(&format!(
        "http://127.0.0.1:{port}/main/evm/{}",
        chain.chain_id().0
    ))
    .map_err(|error| error.to_string())?;
    Ok((url, call_counter))
}

fn test_client(chain: Chain, url: Url) -> Result<ErpcClient, RpcError> {
    let config = ErpcConfig::from_endpoints(
        BTreeMap::from([(chain, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )?;
    ErpcClient::new(config)
}

#[tokio::test]
async fn mock_erpc_verifies_eip1898_pinning_archive_calls_and_adaptive_logs() {
    let (url, _calls) = spawn_mock_erpc().await.unwrap();
    let mut endpoints = BTreeMap::new();
    endpoints.insert(Chain::EthereumMainnet, url);
    let config = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();
    let client = ErpcClient::new(config).unwrap();

    // 1. Pin snapshot header.
    let hdr: SnapshotHeader = client
        .fetch_snapshot_header(Chain::EthereumMainnet, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    assert_eq!(hdr.block_number, 21_000_000);
    assert_eq!(hdr.block_hash, B256::repeat_byte(0x11));
    assert_eq!(hdr.prevrandao, Some(B256::repeat_byte(0x44)));

    // 2. EIP-1898 pinned eth_getCode, eth_getTransactionCount, eth_getBlockByHash & eth_call succeed.
    let weth = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
    let code = client.get_code_pinned(&hdr, weth).await.unwrap();
    assert_eq!(code, Bytes::from_static(&[0x60, 0x80, 0x60, 0x40, 0x52]));

    let nonce = client
        .get_transaction_count_pinned(&hdr, weth)
        .await
        .unwrap();
    assert_eq!(nonce, 7);

    let by_hash = client
        .fetch_block_by_hash(Chain::EthereumMainnet, hdr.block_hash)
        .await
        .unwrap();
    assert_eq!(by_hash, hdr);

    // Mismatched hash from upstream MUST fail closed with ReorgDetected!
    let mismatch_err = client
        .fetch_block_by_hash(Chain::EthereumMainnet, B256::repeat_byte(0xEE))
        .await
        .unwrap_err();
    assert!(matches!(mismatch_err, RpcError::ReorgDetected { .. }));

    let pinned_ret = client
        .eth_call_pinned(&hdr, weth, Bytes::from_static(&[0x18, 0x16, 0x0d, 0xdd]))
        .await
        .unwrap();
    assert_eq!(U256::from_be_slice(&pinned_ret), U256::from(42u64));

    // 3. Archive-tier historical read at block 21_000_000 succeeds.
    let archive_ret = client
        .eth_call_archive(
            Chain::EthereumMainnet,
            21_000_000,
            weth,
            Bytes::from_static(&[0x18, 0x16, 0x0d, 0xdd]),
        )
        .await
        .unwrap();
    assert_eq!(U256::from_be_slice(&archive_ret), U256::from(42u64));

    // 4. Adaptive eth_getLogs halves initial chunk 32 -> 16 -> 8 on -32005, then AIMD-grows
    //    after 2 consecutive successes: [1000..=1007], [1008..=1015], [1016..=1024]!
    let mut scan = LogScanRequest::new(Chain::EthereumMainnet, 1_000, 1_024);
    scan.initial_chunk_size = 32;
    let logs = client.get_logs_adaptive(&scan).await.unwrap();
    let start_blocks: Vec<Option<u64>> = logs.iter().map(|l| l.block_number).collect();
    assert_eq!(start_blocks, vec![Some(1_000), Some(1_008), Some(1_016)]);

    // 5. resolve_block_by_timestamp returns BlockNotFound if low_block.timestamp > target_unix_secs.
    let ts_err = client
        .resolve_block_by_timestamp(Chain::EthereumMainnet, 1_000_000, 21_000_000, 21_000_010)
        .await
        .unwrap_err();
    assert!(matches!(ts_err, RpcError::BlockNotFound { .. }));
}

#[tokio::test]
async fn pinned_call_preserves_context_and_distinguishes_revert_from_rpc_error() {
    let (url, _) = spawn_mock_erpc().await.unwrap();
    let chain = Chain::EthereumMainnet;
    let config = ErpcConfig::from_endpoints(
        BTreeMap::from([(chain, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();
    let client = ErpcClient::new(config).unwrap();
    let hash = B256::repeat_byte(0x11);
    let request = |value| {
        TransactionRequest::default()
            .from(Address::repeat_byte(0x55))
            .to(Address::repeat_byte(0x66))
            .value(U256::from(value))
            .input(TransactionInput::new(alloy_primitives::Bytes::from_static(
                &[0x12, 0x34],
            )))
    };
    for (value, expected) in [
        (
            1_u64,
            PinnedCallOutcome::Success(Bytes::from_static(&[0x2a])),
        ),
        (
            2,
            PinnedCallOutcome::Reverted(Bytes::from_static(&[0x12, 0x34, 0x56, 0x78])),
        ),
        (3, PinnedCallOutcome::Reverted(Bytes::new())),
    ] {
        assert_eq!(
            client
                .eth_call_pinned_request(chain, hash, request(value))
                .await
                .unwrap(),
            expected
        );
    }
    assert!(matches!(
        client.eth_call_pinned_request(chain, hash, request(4)).await,
        Err(RpcError::RpcCallFailed { method: "eth_call", detail, .. }) if detail.contains("header not found")
    ));
}

#[tokio::test]
async fn erpc_client_refuses_http_redirects_to_unapproved_origins() {
    // Spawn a forbidden target server that MUST NEVER receive any request.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = Arc::clone(&target_hits);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = target_listener.accept().await {
            target_hits_clone.fetch_add(1, Ordering::SeqCst);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await;
        }
    });

    // Spawn an allowlisted loopback eRPC gateway returning HTTP 302 redirect to target_port.
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = gw_listener.accept().await {
            let mut buf = vec![0u8; 4_096];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/hijacked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let gw_url = Url::parse(&format!("http://127.0.0.1:{gw_port}/main/evm/1")).unwrap();
    let mut endpoints = BTreeMap::new();
    endpoints.insert(Chain::EthereumMainnet, gw_url);
    let config = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();
    let client = ErpcClient::new(config).unwrap();

    let err = client
        .fetch_snapshot_header(Chain::EthereumMainnet, BlockNumberOrTag::Latest)
        .await
        .unwrap_err();
    assert!(matches!(err, RpcError::RpcCallFailed { .. }));
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target MUST NOT receive any HTTP traffic"
    );
}

#[tokio::test]
async fn cached_get_code_pinned_revalidates_canonicality_and_detects_reorg() {
    let reorged = Arc::new(AtomicBool::new(false));
    let get_code_hits = Arc::new(AtomicUsize::new(0));
    let reorged_srv = Arc::clone(&reorged);
    let code_hits_srv = Arc::clone(&get_code_hits);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let r = Arc::clone(&reorged_srv);
            let hits = Arc::clone(&code_hits_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16_384];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let raw_req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let body = raw_req.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let req_json: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
                let id = req_json.get("id").cloned().unwrap_or_else(|| json!(1));
                let method = req_json.get("method").and_then(Value::as_str).unwrap_or("");
                let params = req_json
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();

                let resp = if method == "eth_getBlockByNumber" && r.load(Ordering::SeqCst) {
                    // Simulate canonical chain reorg replacing block hash 0x11..11 -> 0x99..99!
                    let mut v = build_mock_rpc_response(&id, method, &params);
                    if let Some(res) = v.get_mut("result").and_then(Value::as_object_mut) {
                        res.insert(
                            "hash".to_owned(),
                            json!(
                                "0x9999999999999999999999999999999999999999999999999999999999999999"
                            ),
                        );
                    }
                    v
                } else {
                    if method == "eth_getCode" {
                        hits.fetch_add(1, Ordering::SeqCst);
                    }
                    build_mock_rpc_response(&id, method, &params)
                };
                let resp_body = resp.to_string();
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(http_resp.as_bytes()).await;
            });
        }
    });

    let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/1")).unwrap();
    let mut endpoints = BTreeMap::new();
    endpoints.insert(Chain::EthereumMainnet, url);
    let config = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();
    let client = ErpcClient::new(config).unwrap();

    let hdr = client
        .fetch_snapshot_header(Chain::EthereumMainnet, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    let weth = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");

    // 1. First read populates cache (1 upstream eth_getCode call).
    let code1 = client.get_code_pinned(&hdr, weth).await.unwrap();
    assert_eq!(code1, Bytes::from_static(&[0x60, 0x80, 0x60, 0x40, 0x52]));
    assert_eq!(get_code_hits.load(Ordering::SeqCst), 1);

    // 2. While still canonical, cached read revalidates header and avoids re-fetching bytecode.
    let code2 = client.get_code_pinned(&hdr, weth).await.unwrap();
    assert_eq!(code2, code1);
    assert_eq!(get_code_hits.load(Ordering::SeqCst), 1);

    // 3. Uncached approval-critical read ALWAYS hits upstream eth_getCode directly.
    let code_uncached = client.get_code_pinned_uncached(&hdr, weth).await.unwrap();
    assert_eq!(code_uncached, code1);
    assert_eq!(get_code_hits.load(Ordering::SeqCst), 2);

    // 4. After chain reorg, cached get_code_pinned MUST fail closed with ReorgDetected!
    reorged.store(true, Ordering::SeqCst);
    let err = client.get_code_pinned(&hdr, weth).await.unwrap_err();
    assert!(matches!(err, RpcError::ReorgDetected { .. }));
}

fn rpc_result(id: &Value, result: Value) -> Value {
    Value::Object(
        [
            ("jsonrpc".to_owned(), json!("2.0")),
            ("id".to_owned(), id.clone()),
            ("result".to_owned(), result),
        ]
        .into_iter()
        .collect(),
    )
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn set_block_field(response: &mut Value, field: &str, value: Value) {
    if let Some(block) = response.get_mut("result").and_then(Value::as_object_mut) {
        block.insert(field.to_owned(), value);
    }
}

fn indexed_block(id: &Value, height: u64, timestamp: u64) -> Value {
    let mut response = build_mock_rpc_response(id, "eth_getBlockByNumber", &[]);
    set_block_field(&mut response, "number", json!(format!("0x{height:x}")));
    set_block_field(
        &mut response,
        "timestamp",
        json!(format!("0x{timestamp:x}")),
    );
    response
}

#[tokio::test]
async fn checked_multicall_adds_context_to_every_split_and_rejects_mismatched_context() {
    let chain = Chain::EthereumMainnet;
    let (url, requests) = spawn_scripted_erpc(chain, |id, method, params| {
        if method != "eth_call" {
            return build_mock_rpc_response(id, method, params);
        }
        assert!(has_eip1898_canonical_pin(params));
        let data = hex::decode(
            params
                .first()
                .and_then(|tx| tx.get("input"))
                .and_then(Value::as_str)
                .unwrap(),
        )
        .unwrap();
        let batch = aggregate3Call::abi_decode(&data).unwrap();
        let [calls @ .., number, timestamp, parent] = batch.calls.as_slice() else {
            return rpc_error(id, -32602, "context probes are absent");
        };
        assert_eq!(number.callData.as_ref(), &getBlockNumberCall::SELECTOR);
        assert_eq!(
            timestamp.callData.as_ref(),
            &getCurrentBlockTimestampCall::SELECTOR
        );
        assert_eq!(parent.callData.as_ref(), &getLastBlockHashCall::SELECTOR);
        if calls.len() > 2 {
            return rpc_error(id, -32005, "payload too large");
        }
        let mut results = calls
            .iter()
            .map(|call| Result3 {
                success: true,
                returnData: call.callData.clone(),
            })
            .collect::<Vec<_>>();
        results.extend(
            [
                U256::from(21_000_000).to_be_bytes::<32>(),
                U256::from(0x6700_0000).to_be_bytes::<32>(),
                B256::repeat_byte(0x22).0,
            ]
            .map(|word| Result3 {
                success: true,
                returnData: word.to_vec().into(),
            }),
        );
        rpc_result(
            id,
            json!(format!(
                "0x{}",
                hex::encode(aggregate3Call::abi_encode_returns(&results))
            )),
        )
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let mut header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    let calls = (1..=4)
        .map(|byte| MulticallRequest {
            target: Address::repeat_byte(1),
            call_data: Bytes::from(vec![byte; 4]),
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        })
        .collect::<Vec<_>>();
    let result = client
        .multicall3_pinned_checked(&header, &calls)
        .await
        .unwrap();
    assert!(result.iter().all(|item| item.succeeded));
    assert_eq!(
        result
            .iter()
            .map(|item| &item.return_data)
            .collect::<Vec<_>>(),
        calls.iter().map(|call| &call.call_data).collect::<Vec<_>>()
    );
    assert_eq!(
        requests.load(Ordering::SeqCst),
        4,
        "1 header, 1 limit, 2 halves"
    );

    header.parent_hash = B256::repeat_byte(0xff);
    let error = client
        .multicall3_pinned_checked(&header, calls.get(..1).unwrap())
        .await
        .unwrap_err();
    assert_eq!(error.diag_code(), DiagCode::E6100);
    assert!(matches!(
        error,
        RpcError::BlockContextMismatch {
            detail: "parent block hash",
            ..
        }
    ));
}

#[tokio::test]
async fn pinned_reads_retry_header_lag_but_never_retry_or_split_a_noncanonical_pin() {
    let chain = Chain::EthereumMainnet;
    let (url, requests) = spawn_scripted_erpc(chain, {
        let lag = AtomicUsize::new(0);
        move |id, method, params| match method {
            "eth_getCode" if lag.fetch_add(1, Ordering::SeqCst) < 3 => {
                assert!(has_eip1898_canonical_pin(params));
                rpc_error(id, -32000, "header not found")
            }
            "eth_call" => rpc_error(
                id,
                -32005,
                "unknown block after reorg: block is not canonical",
            ),
            _ => build_mock_rpc_response(id, method, params),
        }
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    assert_eq!(
        client
            .get_code_pinned_uncached(&header, Address::ZERO)
            .await
            .unwrap()
            .len(),
        5
    );
    assert_eq!(
        requests.load(Ordering::SeqCst),
        5,
        "one read and three retries"
    );

    let calls = [Address::repeat_byte(1), Address::repeat_byte(2)].map(|target| MulticallRequest {
        target,
        call_data: Bytes::new(),
        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
    });
    let error = client
        .multicall3_pinned_checked(&header, &calls)
        .await
        .unwrap_err();
    assert!(!error.is_payload_limit());
    assert_eq!(
        requests.load(Ordering::SeqCst),
        6,
        "one canonicality failure"
    );
}

#[tokio::test]
async fn canonical_receipts_preserve_reverts_and_reject_bad_identity_and_reorgs() {
    let chain = Chain::EthereumMainnet;
    let tx_hash = B256::repeat_byte(0x77);
    let reorged = Arc::new(AtomicBool::new(false));
    let (url, _) = spawn_scripted_erpc(chain, {
        let reorged = Arc::clone(&reorged);
        move |id, method, params| {
            if method == "eth_getTransactionReceipt" {
                if params.first() == Some(&json!(B256::repeat_byte(0xff))) {
                    return rpc_result(id, Value::Null);
                }
                return rpc_result(
                    id,
                    json!({
                        "transactionHash": tx_hash,
                        "transactionIndex": "0x0",
                        "blockHash": B256::repeat_byte(0x11),
                        "blockNumber": "0x1406f40",
                        "from": Address::repeat_byte(1),
                        "to": Address::repeat_byte(2),
                        "cumulativeGasUsed": "0x5208",
                        "gasUsed": "0x5208",
                        "effectiveGasPrice": "0x1",
                        "contractAddress": null,
                        "logs": [],
                        "logsBloom": format!("0x{}", "00".repeat(256)),
                        "status": "0x0",
                        "type": "0x2"
                    }),
                );
            }
            let mut response = build_mock_rpc_response(id, method, params);
            if method == "eth_getBlockByNumber" && reorged.load(Ordering::SeqCst) {
                set_block_field(&mut response, "hash", json!(B256::repeat_byte(0x99)));
            }
            response
        }
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let canonical = client
        .get_receipt_canonical(chain, tx_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(!canonical.receipt.status());
    assert_eq!(canonical.header.block_number, 21_000_000);
    assert!(
        client
            .get_receipt_canonical(chain, B256::repeat_byte(0xff))
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        client
            .get_receipt_canonical(chain, B256::repeat_byte(0x66))
            .await,
        Err(RpcError::InvalidReceipt { .. })
    ));
    reorged.store(true, Ordering::SeqCst);
    assert!(matches!(
        client.get_receipt_canonical(chain, tx_hash).await,
        Err(RpcError::ReorgDetected { .. })
    ));
}

#[tokio::test]
async fn checked_log_ranges_page_and_detect_reorgs_after_the_final_page() {
    let chain = Chain::Base;
    let requests = Arc::new(AtomicUsize::new(0));
    let emitter = Address::repeat_byte(0x42);
    let topic = B256::repeat_byte(0xaa);
    let (url, _) = spawn_scripted_erpc(chain, {
        let requests = Arc::clone(&requests);
        move |id, method, params| {
            if method == "eth_getLogs" {
                let filter = params.first().unwrap();
                assert_eq!(filter.get("address"), Some(&json!(emitter)));
                assert_eq!(filter.get("topics"), Some(&json!([topic])));
                let (from, to) = if requests.fetch_add(1, Ordering::SeqCst).is_multiple_of(2) {
                    ("0xa", "0x2719")
                } else {
                    ("0x271a", "0x271b")
                };
                assert_eq!(filter.get("fromBlock").and_then(Value::as_str), Some(from));
                assert_eq!(filter.get("toBlock").and_then(Value::as_str), Some(to));
                return rpc_result(id, json!([]));
            }
            let mut result = indexed_block(id, 10_011, 12_000);
            if requests.load(Ordering::SeqCst) == 4 {
                set_block_field(&mut result, "hash", json!(B256::repeat_byte(0xcc)));
            }
            result
        }
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    let filter = Filter::new()
        .address(emitter)
        .event_signature(topic)
        .from_block(1);
    let logs = client
        .get_logs_range_checked(&header, filter.clone(), 10)
        .await
        .unwrap();
    assert_eq!(logs.len(), 0);
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    assert!(matches!(
        client.get_logs_range_checked(&header, filter, 10).await,
        Err(RpcError::ReorgDetected { .. })
    ));
}

#[tokio::test]
async fn nonce_search_ignores_base_deposits_and_checks_block_ancestry() {
    let chain = Chain::Base;
    let from = Address::repeat_byte(0x77);
    let mined_hash = B256::repeat_byte(0x66);
    let broken_parent = Arc::new(AtomicBool::new(false));
    let (url, _) = spawn_scripted_erpc(chain, {
        let broken_parent = Arc::clone(&broken_parent);
        move |id, method, params| {
            assert_eq!(method, "eth_getBlockByNumber");
            let is_latest = params.first().and_then(Value::as_str) == Some("0xa");
            let mut response = indexed_block(id, if is_latest { 10 } else { 9 }, 200);
            set_block_field(
                &mut response,
                "hash",
                json!(B256::repeat_byte(if is_latest { 0x11 } else { 0x22 })),
            );
            if is_latest && broken_parent.load(Ordering::SeqCst) {
                set_block_field(&mut response, "parentHash", json!(B256::repeat_byte(0x99)));
            }
            if params.get(1).and_then(Value::as_bool) == Some(true) {
                let (hash, kind) = if is_latest {
                    (B256::repeat_byte(0x55), "0x7e")
                } else {
                    (mined_hash, "0x2")
                };
                set_block_field(
                    &mut response,
                    "transactions",
                    json!([{"hash": hash, "type": kind, "from": from, "nonce": "0x7"}]),
                );
            }
            response
        }
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    assert_eq!(
        client
            .find_tx_by_nonce(chain, from, 7, 9..=10)
            .await
            .unwrap(),
        Some(mined_hash)
    );
    assert_eq!(
        client
            .find_tx_by_nonce(chain, from, 8, 9..=10)
            .await
            .unwrap(),
        None
    );
    broken_parent.store(true, Ordering::SeqCst);
    assert!(matches!(
        client.find_tx_by_nonce(chain, from, 7, 9..=10).await,
        Err(RpcError::ReorgDetected { .. })
    ));
}

#[tokio::test]
async fn timestamp_search_returns_the_last_block_on_an_equal_timestamp_plateau() {
    let chain = Chain::ArbitrumOne;
    let (url, _) = spawn_scripted_erpc(chain, |id, method, params| {
        assert_eq!(method, "eth_getBlockByNumber");
        let number = u64::from_str_radix(
            params
                .first()
                .and_then(Value::as_str)
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        indexed_block(id, number, if number <= 8 { 1_000 } else { 1_005 })
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .resolve_block_by_timestamp(chain, 1_000, 5, 11)
        .await
        .unwrap();
    assert_eq!(header.block_number, 8);
}

#[test]
fn unavailable_rpc_observations_keep_their_distinct_reasons() {
    let error = |detail: &str| RpcError::RpcCallFailed {
        chain: Chain::Base,
        method: "eth_call",
        detail: detail.to_owned(),
    };
    assert_eq!(
        error("missing trie node").unavailable_reason(),
        Some(UnavailableReason::ArchiveUnavailable)
    );
    assert_eq!(
        error("execution reverted").unavailable_reason(),
        Some(UnavailableReason::ViewCallReverted)
    );
    assert_eq!(
        error("read timed out").unavailable_reason(),
        Some(UnavailableReason::RpcTimeout)
    );
    assert!(error("request payload too large").is_payload_limit());
    assert!(!error("invalid calldata includes address 0x413").is_payload_limit());
    assert_eq!(
        error("block is not canonical after reorg").unavailable_reason(),
        None
    );
    assert_eq!(error("non-canonical block").unavailable_reason(), None);
}

fn mock_log(block_number: u64, block_hash: B256) -> Value {
    json!({
        "address": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
        "topics": [],
        "data": "0x",
        "blockHash": block_hash,
        "blockNumber": format!("0x{block_number:x}"),
        "transactionHash": B256::repeat_byte(0xaa),
        "transactionIndex": "0x0",
        "logIndex": "0x0",
        "removed": false
    })
}

#[tokio::test]
async fn checked_log_ranges_use_block_hash_for_single_block_and_reject_orphaned_logs() {
    let chain = Chain::Base;
    let tip_hash = B256::repeat_byte(0x11);
    let parent_hash = B256::repeat_byte(0x22);
    let orphan_hash = B256::repeat_byte(0xee);
    let mode = Arc::new(AtomicUsize::new(0));
    let saw_block_hash_filter = Arc::new(AtomicBool::new(false));
    let (url, _) = spawn_scripted_erpc(chain, {
        let mode = Arc::clone(&mode);
        let saw_block_hash_filter = Arc::clone(&saw_block_hash_filter);
        move |id, method, params| {
            if method == "eth_getLogs" {
                let flt = params.first().unwrap();
                match mode.load(Ordering::SeqCst) {
                    // Mode 0: single-block query must use blockHash pin, not fromBlock/toBlock.
                    0 => {
                        assert_eq!(flt.get("blockHash"), Some(&json!(tip_hash)));
                        assert!(flt.get("fromBlock").is_none());
                        assert!(flt.get("toBlock").is_none());
                        saw_block_hash_filter.store(true, Ordering::SeqCst);
                        return rpc_result(id, json!([mock_log(100, tip_hash)]));
                    }
                    // Mode 1: parent block (99) log with mismatched blockHash != parent_hash.
                    1 => return rpc_result(id, json!([mock_log(99, orphan_hash)])),
                    // Mode 2: two logs at block 98 with conflicting blockHashes.
                    2 => {
                        return rpc_result(
                            id,
                            json!([
                                mock_log(98, B256::repeat_byte(0x33)),
                                mock_log(98, orphan_hash)
                            ]),
                        );
                    }
                    // Mode 3: historical block 95 log with orphaned blockHash != canonical header.
                    _ => return rpc_result(id, json!([mock_log(95, orphan_hash)])),
                }
            }
            let num_hex = params
                .first()
                .and_then(Value::as_str)
                .unwrap_or("0x64")
                .trim_start_matches("0x");
            let num = u64::from_str_radix(num_hex, 16).unwrap_or(100);
            let mut resp = indexed_block(id, num, 12_000 + num);
            let hash = match num {
                100 => tip_hash,
                99 => parent_hash,
                95 => B256::repeat_byte(0x95),
                _ => B256::repeat_byte(0x33),
            };
            set_block_field(&mut resp, "hash", json!(hash));
            set_block_field(&mut resp, "parentHash", json!(parent_hash));
            resp
        }
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Number(100))
        .await
        .unwrap();

    // 1. Single-block query uses AtBlockHash.
    let single = client
        .get_logs_range_checked(&header, Filter::new(), 100)
        .await
        .unwrap();
    assert_eq!(single.len(), 1);
    assert!(saw_block_hash_filter.load(Ordering::SeqCst));

    // 2. Parent-block hash mismatch fails closed with ReorgDetected.
    mode.store(1, Ordering::SeqCst);
    assert!(matches!(
        client
            .get_logs_range_checked(&header, Filter::new(), 95)
            .await,
        Err(RpcError::ReorgDetected { expected, observed, .. })
            if expected == parent_hash && observed == orphan_hash
    ));

    // 3. Conflicting block hashes for the same block_number fail closed with ReorgDetected.
    mode.store(2, Ordering::SeqCst);
    assert!(matches!(
        client
            .get_logs_range_checked(&header, Filter::new(), 95)
            .await,
        Err(RpcError::ReorgDetected { .. })
    ));

    // 4. Orphaned earlier log (< header.block_number - 1) fails canonicality verification.
    mode.store(3, Ordering::SeqCst);
    assert!(matches!(
        client
            .get_logs_range_checked(&header, Filter::new(), 95)
            .await,
        Err(RpcError::ReorgDetected { expected, observed, .. })
            if expected == B256::repeat_byte(0x95) && observed == orphan_hash
    ));
}

#[tokio::test]
async fn nonce_search_excludes_arbitrum_system_and_retryable_tx_types() {
    let chain = Chain::ArbitrumOne;
    let from = Address::repeat_byte(0x77);
    let eoa_tx = B256::repeat_byte(0x88);
    let unsigned_l1_to_l2_tx = B256::repeat_byte(0x65);
    let (url, _) = spawn_scripted_erpc(chain, move |id, method, params| {
        assert_eq!(method, "eth_getBlockByNumber");
        let is_latest = params.first().and_then(Value::as_str) == Some("0xa");
        let mut response = indexed_block(id, if is_latest { 10 } else { 9 }, 200);
        set_block_field(
            &mut response,
            "hash",
            json!(B256::repeat_byte(if is_latest { 0x11 } else { 0x22 })),
        );
        if params.get(1).and_then(Value::as_bool) == Some(true) {
            if is_latest {
                // Non-EOA-nonce Arbitrum Nitro system/deposit/contract/retryable tx types
                // (0x64, 0x66, 0x68, 0x69, 0x6a) must be skipped without error or false hit, while
                // 0x65 (ArbitrumUnsignedTx) carries & consumes sender nonce and MUST be found!
                set_block_field(
                    &mut response,
                    "transactions",
                    json!([
                        {"hash": B256::repeat_byte(0x01), "type": "0x64", "from": from, "nonce": null},
                        {"hash": unsigned_l1_to_l2_tx, "type": "0x65", "from": from, "nonce": "0x7"},
                        {"hash": B256::repeat_byte(0x03), "type": "0x66", "from": from, "nonce": null},
                        {"hash": B256::repeat_byte(0x04), "type": "0x68", "from": from, "nonce": "0x0"},
                        {"hash": B256::repeat_byte(0x05), "type": "0x69", "from": from, "nonce": "0x0"},
                        {"hash": B256::repeat_byte(0x06), "type": "0x6a", "from": from, "nonce": null}
                    ]),
                );
            } else {
                set_block_field(
                    &mut response,
                    "transactions",
                    json!([{"hash": eoa_tx, "type": "0x2", "from": from, "nonce": "0x0"}]),
                );
            }
        }
        response
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    // 1. Non-nonce deposit/retryable/internal types with null/0 nonce never shadow EOA nonce 0.
    assert_eq!(
        client
            .find_tx_by_nonce(chain, from, 0, 9..=10)
            .await
            .unwrap(),
        Some(eoa_tx)
    );
    // 2. Positive lookup: 0x65 (ArbitrumUnsignedTx) IS recognized as nonce-consuming!
    assert_eq!(
        client
            .find_tx_by_nonce(chain, from, 7, 9..=10)
            .await
            .unwrap(),
        Some(unsigned_l1_to_l2_tx)
    );
}

#[tokio::test]
async fn pinned_reads_map_canonicality_errors_to_reorg_and_multicall_splits_on_gas_cap() {
    let chain = Chain::EthereumMainnet;
    let mode = Arc::new(AtomicUsize::new(0));
    let (url, _) = spawn_scripted_erpc(chain, {
        let mode = Arc::clone(&mode);
        move |id, method, params| {
            if method == "eth_call" {
                if mode.load(Ordering::SeqCst) == 0 {
                    return rpc_error(id, -32000, "block is not canonical");
                }
                let data = hex::decode(
                    params
                        .first()
                        .and_then(|tx| tx.get("input"))
                        .and_then(Value::as_str)
                        .unwrap(),
                )
                .unwrap();
                let batch = aggregate3Call::abi_decode(&data).unwrap();
                if batch.calls.len() > 4 {
                    return rpc_error(id, -32000, "gas required exceeds allowance");
                }
                let [calls @ .., _, _, _] = batch.calls.as_slice() else {
                    return rpc_error(id, -32602, "missing context");
                };
                let mut results = calls
                    .iter()
                    .map(|c| Result3 {
                        success: true,
                        returnData: c.callData.clone(),
                    })
                    .collect::<Vec<_>>();
                results.extend(
                    [
                        U256::from(21_000_000).to_be_bytes::<32>(),
                        U256::from(0x6700_0000).to_be_bytes::<32>(),
                        B256::repeat_byte(0x22).0,
                    ]
                    .map(|w| Result3 {
                        success: true,
                        returnData: w.to_vec().into(),
                    }),
                );
                return rpc_result(
                    id,
                    json!(format!(
                        "0x{}",
                        hex::encode(aggregate3Call::abi_encode_returns(&results))
                    )),
                );
            }
            if method == "eth_getCode" {
                return rpc_error(id, -32000, "block is not currently canonical");
            }
            build_mock_rpc_response(id, method, params)
        }
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();

    // Canonicality errors map directly to ReorgDetected on pinned reads.
    assert!(matches!(
        client
            .eth_call_pinned(&header, Address::repeat_byte(1), Bytes::from_static(&[1, 2, 3, 4]))
            .await,
        Err(RpcError::ReorgDetected { expected, .. }) if expected == header.block_hash
    ));
    assert!(matches!(
        client
            .get_code_pinned_uncached(&header, Address::repeat_byte(1))
            .await,
        Err(RpcError::ReorgDetected { expected, .. }) if expected == header.block_hash
    ));
    assert!(matches!(
        client
            .eth_call_pinned_request(chain, header.block_hash, TransactionRequest::default())
            .await,
        Err(RpcError::ReorgDetected { expected, .. }) if expected == header.block_hash
    ));

    // Multicall3 splits on gas-cap errors when slice.len() > 1.
    mode.store(1, Ordering::SeqCst);
    let calls = [1_u8, 2].map(|b| MulticallRequest {
        target: Address::repeat_byte(b),
        call_data: Bytes::from(vec![b; 4]),
        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
    });
    let res = client
        .multicall3_pinned_checked(&header, &calls)
        .await
        .unwrap();
    assert_eq!(res.len(), 2);
}

#[tokio::test]
async fn strict_erpc_http_client_enforces_request_timeout_and_redacts_unparsed_urls() {
    let err = ErpcConfig::from_base_url(
        "http://user:topsecret@[invalid-host:4000?api_key=leak",
        &[Chain::EthereumMainnet],
    )
    .unwrap_err();
    let rendered = err.to_string();
    assert!(!rendered.contains("topsecret"));
    assert!(!rendered.contains("leak"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _stalled = tokio::spawn(async move {
        let Ok((_stream, _)) = listener.accept().await else {
            return;
        };
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    });
    let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/1")).unwrap();
    let config = ErpcConfig::from_endpoints(
        BTreeMap::from([(Chain::EthereumMainnet, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap()
    .with_timeouts(
        std::time::Duration::from_millis(100),
        std::time::Duration::from_millis(150),
    );
    let client = ErpcClient::new(config).unwrap();
    let start = std::time::Instant::now();
    let err = client
        .fetch_snapshot_header(Chain::EthereumMainnet, BlockNumberOrTag::Latest)
        .await
        .unwrap_err();
    assert!(matches!(err, RpcError::RpcCallFailed { .. }));
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}

#[tokio::test]
async fn eth_call_pinned_coalescer_handles_concurrent_failure_without_evicting_next_leader() {
    let chain = Chain::EthereumMainnet;
    let attempt = Arc::new(AtomicUsize::new(0));
    let (url, _) = spawn_scripted_erpc(chain, {
        let attempt = Arc::clone(&attempt);
        move |id, method, params| {
            if method == "eth_call" {
                let n = attempt.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return rpc_error(id, -32000, "temporary upstream failure");
                }
                return rpc_result(
                    id,
                    json!("0x000000000000000000000000000000000000000000000000000000000000002a"),
                );
            }
            build_mock_rpc_response(id, method, params)
        }
    })
    .await
    .unwrap();
    let client = Arc::new(test_client(chain, url).unwrap());
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    let target = Address::repeat_byte(0x42);
    let calldata = Bytes::from_static(&[0x18, 0x16, 0x0d, 0xdd]);

    // First call fails and cleans up its entry cleanly.
    assert!(
        client
            .eth_call_pinned(&header, target, Bytes::clone(&calldata))
            .await
            .is_err()
    );
    // Subsequent concurrent calls succeed and coalesce properly.
    let (r1, r2) = tokio::join!(
        client.eth_call_pinned(&header, target, Bytes::clone(&calldata)),
        client.eth_call_pinned(&header, target, Bytes::clone(&calldata)),
    );
    assert_eq!(U256::from_be_slice(&r1.unwrap()), U256::from(42u64));
    assert_eq!(U256::from_be_slice(&r2.unwrap()), U256::from(42u64));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "Wave-5 regression test covering Arbitrum ArbSys L2 block number & parent hash multicall probes"
)]
async fn w5_checked_multicall_on_arbitrum_verifies_via_arbsys_l2_height_and_parent_hash() {
    let chain = Chain::ArbitrumOne;
    let l2_block_number = 320_000_000_u64;
    let l1_block_number = 21_500_000_u64;
    let l2_timestamp = 1_764_500_000_u64;
    let l2_hash = B256::repeat_byte(0xaa);
    let l2_parent_hash = B256::repeat_byte(0xbb);
    let wrong_l2_height = Arc::new(AtomicBool::new(false));

    let (url, _) = spawn_scripted_erpc(chain, {
        let wrong_l2_height = Arc::clone(&wrong_l2_height);
        move |id, method, params| {
            if method == "eth_getBlockByNumber" {
                let mut resp = indexed_block(id, l2_block_number, l2_timestamp);
                set_block_field(&mut resp, "hash", json!(l2_hash));
                set_block_field(&mut resp, "parentHash", json!(l2_parent_hash));
                return resp;
            }
            if method == "eth_call" {
                let data = hex::decode(
                    params
                        .first()
                        .and_then(|tx| tx.get("input"))
                        .and_then(Value::as_str)
                        .unwrap(),
                )
                .unwrap();
                let batch = aggregate3Call::abi_decode(&data).unwrap();
                let [user_calls @ .., num_probe, ts_probe, parent_probe] = batch.calls.as_slice()
                else {
                    return rpc_error(id, -32602, "missing context probes");
                };
                // On Arbitrum One, block number & parent hash MUST target ArbSys (0x64), NOT
                // Multicall3's L1 `block.number` / `getLastBlockHash()`!
                assert_eq!(num_probe.target, ARB_SYS_ADDRESS);
                assert_eq!(num_probe.callData.as_ref(), &arbBlockNumberCall::SELECTOR);
                assert_eq!(ts_probe.target, MULTICALL3_ADDRESS);
                assert_eq!(
                    ts_probe.callData.as_ref(),
                    &getCurrentBlockTimestampCall::SELECTOR
                );
                assert_eq!(parent_probe.target, ARB_SYS_ADDRESS);
                let expected_parent_call = arbBlockHashCall {
                    arbBlockNum: U256::from(l2_block_number - 1),
                }
                .abi_encode();
                assert_eq!(
                    parent_probe.callData.as_ref(),
                    expected_parent_call.as_slice()
                );

                let mut results: Vec<Result3> = user_calls
                    .iter()
                    .map(|c| Result3 {
                        success: true,
                        returnData: c.callData.clone(),
                    })
                    .collect();
                let returned_height = if wrong_l2_height.load(Ordering::SeqCst) {
                    l1_block_number
                } else {
                    l2_block_number
                };
                results.extend(
                    [
                        U256::from(returned_height).to_be_bytes::<32>(),
                        U256::from(l2_timestamp).to_be_bytes::<32>(),
                        l2_parent_hash.0,
                    ]
                    .map(|word| Result3 {
                        success: true,
                        returnData: word.to_vec().into(),
                    }),
                );
                return rpc_result(
                    id,
                    json!(format!(
                        "0x{}",
                        hex::encode(aggregate3Call::abi_encode_returns(&results))
                    )),
                );
            }
            build_mock_rpc_response(id, method, params)
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    assert_eq!(header.block_number, l2_block_number);

    let calls = [MulticallRequest {
        target: Address::repeat_byte(0x42),
        call_data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
    }];
    let out = client
        .multicall3_pinned_checked(&header, &calls)
        .await
        .expect("canonical Arbitrum L2 block must pass checked Multicall via ArbSys");
    assert_eq!(out.len(), 1);
    assert_eq!(
        out.first().unwrap().return_data.as_ref(),
        &[0xde, 0xad, 0xbe, 0xef]
    );

    // Sanity check: mismatched block height from ArbSys still fails closed!
    wrong_l2_height.store(true, Ordering::SeqCst);
    let err = client
        .multicall3_pinned_checked(&header, &calls)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        RpcError::BlockContextMismatch {
            chain: Chain::ArbitrumOne,
            detail: "block number",
            ..
        }
    ));
}
