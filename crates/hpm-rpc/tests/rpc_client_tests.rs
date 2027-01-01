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
    AdaptiveRangeCursor, DEFAULT_CODE_BATCH_CONCURRENCY, DEFAULT_ERPC_POOL_IDLE_TIMEOUT,
    DEFAULT_ERPC_TCP_KEEPALIVE, ErpcClient, ErpcConfig, ErpcEndpointPolicy, LogScanRequest,
    MAX_MULTICALL_CALLDATA_BYTES, MulticallFailurePolicy, MulticallRequest, PathValidationMode,
    PinnedCallOutcome, RpcError, SnapshotHeader, build_strict_erpc_http_client,
    decode_aggregate3_output, encode_aggregate3_call, estimated_aggregate3_calldata_bytes,
    partition_multicall_batches, redact_url_for_debug, validate_erpc_url,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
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

#[tokio::test(start_paused = true)]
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

#[tokio::test(start_paused = true)]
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
    let (url, requests) = spawn_scripted_erpc(chain, {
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
                    // Mode 2: a matching duplicate, then a conflict before a malformed log.
                    2 => {
                        return rpc_result(
                            id,
                            json!([
                                mock_log(98, B256::repeat_byte(0x42)),
                                mock_log(97, B256::repeat_byte(0x33)),
                                mock_log(98, B256::repeat_byte(0x42)),
                                mock_log(98, orphan_hash),
                                mock_log(96, B256::ZERO)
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
    let before = requests.load(Ordering::SeqCst);
    assert!(matches!(
        client
            .get_logs_range_checked(&header, Filter::new(), 95)
            .await,
        Err(RpcError::ReorgDetected { expected, observed, .. })
            if expected == B256::repeat_byte(0x42) && observed == orphan_hash
    ));
    // The local conflict needs only the log query, with no header lookups.
    assert_eq!(requests.load(Ordering::SeqCst), before + 1);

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

#[tokio::test(start_paused = true)]
async fn eth_call_pinned_leaves_ambiguous_failures_to_one_caller() {
    let chain = Chain::EthereumMainnet;
    for (code, message, attempts) in [
        (-32000, "temporary upstream failure", 1),
        (-32000, "failed checking whether execution reverted", 1),
        (3, "temporary upstream failure", 1),
        (-32000, "reorg check timed out", 1),
        // Preserve the existing initial read and three retries for header lag.
        (-32000, "unknown block", 4),
        (3, "execution reverted: header not found", 4),
    ] {
        let (url, requests) = spawn_scripted_erpc(chain, {
            let calls = AtomicUsize::new(0);
            move |id, method, params| match method {
                "eth_call" if calls.fetch_add(1, Ordering::SeqCst) < attempts => {
                    rpc_error(id, code, message)
                }
                "eth_call" => rpc_result(id, json!("0x2a")),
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
        requests.store(0, Ordering::SeqCst);
        let call = || client.eth_call_pinned(&header, Address::ZERO, Bytes::new());
        let results = futures_util::future::join_all((0..32).map(|_| call())).await;
        assert_eq!(
            results.iter().filter(|r| r.is_err()).count(),
            1,
            "{message}"
        );
        for bytes in results.into_iter().flatten() {
            assert_eq!(bytes.as_ref(), [42]);
        }
        assert_eq!(requests.load(Ordering::SeqCst), attempts + 1, "{message}");

        let (first, second) = tokio::join!(call(), call());
        assert_eq!(first.unwrap().as_ref(), [42]);
        assert_eq!(second.unwrap().as_ref(), [42]);
        assert_eq!(
            requests.load(Ordering::SeqCst),
            attempts + 2,
            "fresh group after recovery"
        );
    }
}

#[tokio::test]
async fn eth_call_pinned_keeps_chain_hash_target_and_calldata_distinct() {
    let chain = Chain::EthereumMainnet;
    let target = Address::repeat_byte(0x42);
    let (url, requests) = spawn_scripted_erpc(chain, move |id, method, params| {
        if method != "eth_call" {
            return build_mock_rpc_response(id, method, params);
        }
        assert!(has_eip1898_canonical_pin(params));
        if let [tx, pin] = params
            && tx["to"] == json!(target)
            && tx["input"] == "0x01"
            && pin["blockHash"] == json!(B256::repeat_byte(0x11))
        {
            return rpc_error(id, 3, "execution reverted");
        }
        rpc_result(id, json!("0x2a"))
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    let other_block = SnapshotHeader {
        block_hash: B256::repeat_byte(0xab),
        ..header
    };
    let other_chain = SnapshotHeader {
        chain: Chain::Base,
        ..header
    };
    let data = Bytes::from_static(&[1]);
    requests.store(0, Ordering::SeqCst);
    let (first, duplicate, block, address, input, unconfigured) = tokio::join!(
        client.eth_call_pinned(&header, target, data.clone()),
        client.eth_call_pinned(&header, target, data.clone()),
        client.eth_call_pinned(&other_block, target, data.clone()),
        client.eth_call_pinned(&header, Address::ZERO, data.clone()),
        client.eth_call_pinned(&header, target, Bytes::from_static(&[2])),
        client.eth_call_pinned(&other_chain, target, data),
    );
    for result in [first, duplicate] {
        assert!(
            matches!(result, Err(RpcError::RpcCallFailed { method: "eth_call", detail, .. })
            if detail.contains("execution reverted"))
        );
    }
    for result in [block, address, input] {
        assert_eq!(result.unwrap().as_ref(), [42]);
    }
    assert!(matches!(
        unconfigured,
        Err(RpcError::UnconfiguredChain(Chain::Base))
    ));
    assert_eq!(requests.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn eth_call_pinned_cancelled_leader_releases_waiters_and_detaches_group() {
    let chain = Chain::EthereumMainnet;
    let started = Arc::new(tokio::sync::Notify::new());
    let (url, requests) = spawn_scripted_erpc(chain, {
        let started = Arc::clone(&started);
        move |id, method, params| {
            if method == "eth_call" {
                started.notify_one();
                return rpc_error(id, 3, "execution reverted");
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
    requests.store(0, Ordering::SeqCst);
    let call = || client.eth_call_pinned(&header, Address::ZERO, Bytes::new());
    let mut leader = Box::pin(call());
    let in_flight = tokio::select! {
        biased;
        () = started.notified() => true,
        _ = &mut leader => false,
    };
    assert!(in_flight, "leader completed before cancellation");
    let mut waiter = Box::pin(call());
    assert!(futures_util::poll!(&mut waiter).is_pending());
    drop(leader);

    // The old waiter must make progress on its detached cell. New calls share a fresh one.
    let results: [_; 3] = tokio::join!(waiter, call(), call()).into();
    for result in results {
        assert!(matches!(result, Err(RpcError::RpcCallFailed { detail, .. })
            if detail.contains("execution reverted")));
    }
    assert_eq!(requests.load(Ordering::SeqCst), 3);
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

/// Spawns an async mock eRPC server whose responder can await (for concurrency fan-out tests).
async fn spawn_async_scripted_erpc<F, Fut>(
    chain: Chain,
    respond: F,
) -> Result<(Url, Arc<AtomicUsize>), String>
where
    F: Fn(Value, String, Vec<Value>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Value> + Send + 'static,
{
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
                let id = request.get("id").cloned().unwrap_or(Value::Null);
                let method = request
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let params = request
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                counter.fetch_add(1, Ordering::SeqCst);
                let response = respond(id, method, params).await.to_string();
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

#[tokio::test]
async fn get_codes_pinned_batch_empty_input_makes_zero_rpc_calls() {
    let chain = Chain::EthereumMainnet;
    let (url, total_calls) = spawn_mock_erpc().await.unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    assert_eq!(total_calls.load(Ordering::SeqCst), 1);

    let out = client
        .get_codes_pinned_batch(&header, &[], DEFAULT_CODE_BATCH_CONCURRENCY)
        .await
        .unwrap();
    assert!(out.is_empty());
    assert_eq!(
        total_calls.load(Ordering::SeqCst),
        1,
        "empty batch must not issue canonicality or eth_getCode calls"
    );
    let telemetry = client.telemetry();
    assert_eq!(telemetry.canonical_checks, 0);
    assert_eq!(telemetry.code_cache_hits, 0);
    assert_eq!(telemetry.code_cache_misses, 0);
}

#[tokio::test]
async fn get_codes_pinned_batch_deduplicates_caches_and_checks_canonicality_once() {
    let chain = Chain::EthereumMainnet;
    let block_checks = Arc::new(AtomicUsize::new(0));
    let get_code_calls = Arc::new(AtomicUsize::new(0));

    let (url, _) = spawn_scripted_erpc(chain, {
        let block_checks = Arc::clone(&block_checks);
        let get_code_calls = Arc::clone(&get_code_calls);
        move |id, method, params| {
            if method == "eth_getBlockByNumber" {
                block_checks.fetch_add(1, Ordering::SeqCst);
                return build_mock_rpc_response(id, method, params);
            }
            if method == "eth_getCode" {
                assert!(
                    has_eip1898_canonical_pin(params),
                    "batch eth_getCode MUST preserve EIP-1898 canonical blockHash pin"
                );
                get_code_calls.fetch_add(1, Ordering::SeqCst);
                let addr_str = params.first().and_then(Value::as_str).unwrap();
                let addr: Address = addr_str.parse().unwrap();
                let tag = *addr.as_slice().last().unwrap();
                return rpc_result(id, json!(format!("0x60806040{tag:02x}")));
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
    assert_eq!(block_checks.load(Ordering::SeqCst), 1);

    let [a1, a2, a3, a4, a5, a6] = [1_u8, 2, 3, 4, 5, 6].map(Address::repeat_byte);

    // Pass 1: unsorted with duplicates -> 4 unique addresses fetched, 1 canonical check.
    let batch1 = client
        .get_codes_pinned_batch(
            &header,
            &[a3, a1, a2, a1, a4, a3, a2],
            DEFAULT_CODE_BATCH_CONCURRENCY,
        )
        .await
        .unwrap();
    assert_eq!(
        batch1.keys().copied().collect::<Vec<_>>(),
        vec![a1, a2, a3, a4]
    );
    for (addr, tag) in [(a1, 1_u8), (a2, 2), (a3, 3), (a4, 4)] {
        assert_eq!(
            batch1.get(&addr).unwrap().as_ref(),
            &[0x60, 0x80, 0x60, 0x40, tag]
        );
    }
    assert_eq!(block_checks.load(Ordering::SeqCst), 2);
    assert_eq!(get_code_calls.load(Ordering::SeqCst), 4);

    // Pass 2: all cache hits (with duplicates) -> ONLY 1 canonicality check and 0 eth_getCode!
    let batch2 = client
        .get_codes_pinned_batch(&header, &[a4, a2, a1, a3, a4, a1], 8)
        .await
        .unwrap();
    assert_eq!(batch2, batch1);
    assert_eq!(block_checks.load(Ordering::SeqCst), 3);
    assert_eq!(get_code_calls.load(Ordering::SeqCst), 4);

    // Pass 3: mixed hits (a1, a2) + misses (a5, a6) -> 1 canonicality check, 2 eth_getCode!
    let batch3 = client
        .get_codes_pinned_batch(&header, &[a5, a1, a6, a2, a5], 8)
        .await
        .unwrap();
    assert_eq!(batch3.len(), 4);
    assert_eq!(
        batch3.get(&a5).unwrap().as_ref(),
        &[0x60, 0x80, 0x60, 0x40, 0x05]
    );
    assert_eq!(
        batch3.get(&a6).unwrap().as_ref(),
        &[0x60, 0x80, 0x60, 0x40, 0x06]
    );
    assert_eq!(block_checks.load(Ordering::SeqCst), 4);
    assert_eq!(get_code_calls.load(Ordering::SeqCst), 6);

    // Assumed-canonical fast path: cache hit issues 0 block checks and 0 eth_getCode calls.
    let fast_hit = client
        .get_code_pinned_assumed_canonical(&header, a1)
        .await
        .unwrap();
    assert_eq!(fast_hit.as_ref(), &[0x60, 0x80, 0x60, 0x40, 0x01]);
    assert_eq!(block_checks.load(Ordering::SeqCst), 4);
    assert_eq!(get_code_calls.load(Ordering::SeqCst), 6);

    let telemetry = client.telemetry();
    assert_eq!(telemetry.canonical_checks, 3);
    assert_eq!(telemetry.code_cache_misses, 6);
    assert_eq!(telemetry.code_cache_hits, 7);
}

#[tokio::test]
async fn get_codes_pinned_batch_fans_out_concurrent_misses_and_coalesces_duplicates() {
    let chain = Chain::EthereumMainnet;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let get_code_calls = Arc::new(AtomicUsize::new(0));

    let (url, _) = spawn_async_scripted_erpc(chain, {
        let in_flight = Arc::clone(&in_flight);
        let max_in_flight = Arc::clone(&max_in_flight);
        let get_code_calls = Arc::clone(&get_code_calls);
        move |id, method, params| {
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let get_code_calls = Arc::clone(&get_code_calls);
            async move {
                if method == "eth_getCode" {
                    assert!(has_eip1898_canonical_pin(&params));
                    get_code_calls.fetch_add(1, Ordering::SeqCst);
                    let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    max_in_flight.fetch_max(active, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    let addr_str = params.first().and_then(Value::as_str).unwrap();
                    let addr: Address = addr_str.parse().unwrap();
                    let tag = *addr.as_slice().last().unwrap();
                    return rpc_result(&id, json!(format!("0x60{tag:02x}")));
                }
                build_mock_rpc_response(&id, &method, &params)
            }
        }
    })
    .await
    .unwrap();

    let client = Arc::new(test_client(chain, url).unwrap());
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();

    let addrs: Vec<Address> = (1_u8..=12).map(Address::repeat_byte).collect();
    let out = client
        .get_codes_pinned_batch(&header, &addrs, 4)
        .await
        .unwrap();
    assert_eq!(out.len(), 12);
    for (idx, addr) in addrs.iter().enumerate() {
        let tag = u8::try_from(idx + 1).unwrap();
        assert_eq!(out.get(addr).unwrap().as_ref(), &[0x60, tag]);
    }
    let observed_peak = max_in_flight.load(Ordering::SeqCst);
    assert!(
        observed_peak >= 2,
        "expected concurrent fan-out >= 2, observed {observed_peak}"
    );
    assert!(
        observed_peak <= 4,
        "concurrency must stay bounded by max_concurrency=4, observed {observed_peak}"
    );
    assert_eq!(get_code_calls.load(Ordering::SeqCst), 12);

    // Concurrency clamp: 0 clamps to 1 (strictly sequential).
    max_in_flight.store(0, Ordering::SeqCst);
    let seq_addrs: Vec<Address> = (20_u8..=22).map(Address::repeat_byte).collect();
    let seq_out = client
        .get_codes_pinned_batch(&header, &seq_addrs, 0)
        .await
        .unwrap();
    assert_eq!(seq_out.len(), 3);
    assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);

    // Concurrent singleflight coalescing across two overlapping batches for uncached addresses.
    let shared_addrs: Vec<Address> = (30_u8..=33).map(Address::repeat_byte).collect();
    let before = get_code_calls.load(Ordering::SeqCst);
    let (res_a, res_b) = tokio::join!(
        client.get_codes_pinned_batch(&header, &shared_addrs, 4),
        client.get_codes_pinned_batch(&header, &shared_addrs, 4),
    );
    assert_eq!(res_a.unwrap(), res_b.unwrap());
    assert_eq!(
        get_code_calls.load(Ordering::SeqCst) - before,
        4,
        "singleflight coalescing must issue exactly 1 upstream eth_getCode per overlapping address"
    );
}

#[tokio::test]
async fn get_codes_pinned_batch_propagates_errors_and_invalidates_cache_on_reorg() {
    let chain = Chain::EthereumMainnet;
    let reorg_header = Arc::new(AtomicBool::new(false));
    let fail_addr = Address::repeat_byte(0xfa);
    let reorg_code_addr = Address::repeat_byte(0xfb);
    let get_code_calls = Arc::new(AtomicUsize::new(0));

    let (url, _) = spawn_scripted_erpc(chain, {
        let reorg_header = Arc::clone(&reorg_header);
        let get_code_calls = Arc::clone(&get_code_calls);
        move |id, method, params| {
            if method == "eth_getBlockByNumber" && reorg_header.load(Ordering::SeqCst) {
                let mut v = build_mock_rpc_response(id, method, params);
                set_block_field(&mut v, "hash", json!(B256::repeat_byte(0x99)));
                return v;
            }
            if method == "eth_getCode" {
                get_code_calls.fetch_add(1, Ordering::SeqCst);
                let addr: Address = params
                    .first()
                    .and_then(Value::as_str)
                    .unwrap()
                    .parse()
                    .unwrap();
                if addr == fail_addr {
                    return rpc_error(id, -32000, "upstream eth_getCode execution failed");
                }
                if addr == reorg_code_addr {
                    return rpc_error(id, -32000, "block is not currently canonical");
                }
                return rpc_result(id, json!("0x6080604052"));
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

    let [a1, a2] = [0x11_u8, 0x12].map(Address::repeat_byte);
    assert_eq!(
        client
            .get_codes_pinned_batch(&header, &[a1, a2], 4)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(get_code_calls.load(Ordering::SeqCst), 2);

    // 1. Up-front reorg fails closed with ReorgDetected and purges code_cache for the block.
    reorg_header.store(true, Ordering::SeqCst);
    let err = client
        .get_codes_pinned_batch(&header, &[a1, a2], 4)
        .await
        .unwrap_err();
    assert!(matches!(err, RpcError::ReorgDetected { .. }));
    assert_eq!(get_code_calls.load(Ordering::SeqCst), 2);

    reorg_header.store(false, Ordering::SeqCst);
    let refetched = client
        .get_code_pinned_assumed_canonical(&header, a1)
        .await
        .unwrap();
    assert_eq!(
        refetched,
        Bytes::from_static(&[0x60, 0x80, 0x60, 0x40, 0x52])
    );
    assert_eq!(get_code_calls.load(Ordering::SeqCst), 3);

    // 2. Upstream RPC failure on any address propagates cleanly and does not wedge coalescer.
    let rpc_err = client
        .get_codes_pinned_batch(&header, &[a1, fail_addr, a2], 4)
        .await
        .unwrap_err();
    assert!(matches!(
        rpc_err,
        RpcError::RpcCallFailed {
            method: "eth_getCode",
            ..
        }
    ));
    assert_eq!(
        client
            .get_codes_pinned_batch(&header, &[a1, a2], 4)
            .await
            .unwrap()
            .len(),
        2
    );

    // 3. Mid-batch non-canonicality during eth_getCode maps to ReorgDetected and purges cache.
    let mid_reorg_err = client
        .get_codes_pinned_batch(&header, &[a1, reorg_code_addr], 4)
        .await
        .unwrap_err();
    assert!(matches!(
        mid_reorg_err,
        RpcError::ReorgDetected { expected, .. } if expected == header.block_hash
    ));
    let before_recheck = get_code_calls.load(Ordering::SeqCst);
    let _ = client
        .get_code_pinned_assumed_canonical(&header, a1)
        .await
        .unwrap();
    assert_eq!(get_code_calls.load(Ordering::SeqCst), before_recheck + 1);
}

#[test]
fn multicall3_wire_size_estimator_matches_abi_and_bounds_heterogeneous_chunks() {
    let heterogeneous: Vec<MulticallRequest> = (0_usize..400)
        .map(|idx| {
            let payload_len = match idx % 4 {
                0 => 4,
                1 => 36,
                2 => 196,
                _ => 1_024,
            };
            let payload = vec![u8::try_from(idx % 251).unwrap(); payload_len];
            let target = Address::repeat_byte(u8::try_from((idx % 250) + 1).unwrap());
            if idx % 5 == 0 {
                MulticallRequest::revert_on_failure(target, Bytes::from(payload))
            } else {
                MulticallRequest::allow_failure(target, Bytes::from(payload))
            }
        })
        .collect();

    assert_eq!(
        estimated_aggregate3_calldata_bytes(&[]),
        encode_aggregate3_call(&[]).len()
    );
    let prefix = heterogeneous.get(..17).unwrap();
    assert_eq!(
        estimated_aggregate3_calldata_bytes(prefix),
        encode_aggregate3_call(prefix).len()
    );

    let batches = partition_multicall_batches(&heterogeneous);
    assert!(batches.len() >= 2);
    let mut total_calls = 0_usize;
    for batch in batches {
        total_calls += batch.len();
        let encoded = encode_aggregate3_call(batch);
        assert_eq!(estimated_aggregate3_calldata_bytes(batch), encoded.len());
        assert!(
            encoded.len() <= MAX_MULTICALL_CALLDATA_BYTES,
            "partitioned heterogeneous batch wire size {} must stay <= {MAX_MULTICALL_CALLDATA_BYTES}",
            encoded.len()
        );
    }
    assert_eq!(total_calls, heterogeneous.len());
}

#[tokio::test]
async fn multicall3_pinned_concurrent_handles_large_heterogeneous_splits_failures_and_telemetry() {
    let chain = Chain::Base;
    let (url, _) = spawn_scripted_erpc(chain, move |id, method, params| {
        if method == "eth_call" {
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
            // Simulate upstream gas-cap limit forcing iterative halving on slices > 130 calls.
            if batch.calls.len() > 130 {
                return rpc_error(id, -32000, "gas required exceeds allowance (50000000)");
            }
            let results: Vec<Result3> = batch
                .calls
                .iter()
                .map(|call| {
                    let idx_bytes: [u8; 4] =
                        call.callData.as_ref().get(..4).unwrap().try_into().unwrap();
                    let idx = u32::from_be_bytes(idx_bytes);
                    // Simulate heterogeneous protocol call reverting every 7th entry while
                    // preserving sibling results (`allowFailure: true`).
                    if idx.is_multiple_of(7) {
                        assert!(call.allowFailure);
                        Result3 {
                            success: false,
                            returnData: vec![0xee, 0x01].into(),
                        }
                    } else {
                        Result3 {
                            success: true,
                            returnData: call.callData.clone(),
                        }
                    }
                })
                .collect();
            return rpc_result(
                id,
                json!(format!(
                    "0x{}",
                    hex::encode(aggregate3Call::abi_encode_returns(&results))
                )),
            );
        }
        build_mock_rpc_response(id, method, params)
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();

    // 520 calls partition into 3 chunks (250 + 250 + 20); both 250-call chunks halve to 125 + 125!
    let calls: Vec<MulticallRequest> = (0_u32..520)
        .map(|idx| {
            let mut payload = idx.to_be_bytes().to_vec();
            payload.resize(4 + usize::try_from(idx % 64).unwrap(), 0xab);
            MulticallRequest::allow_failure(
                Address::repeat_byte(u8::try_from((idx % 250) + 1).unwrap()),
                Bytes::from(payload),
            )
        })
        .collect();

    let results = client
        .multicall3_pinned_concurrent(&header, &calls, 4)
        .await
        .unwrap();
    assert_eq!(results.len(), calls.len());
    for (idx, (req, res)) in calls.iter().zip(results.iter()).enumerate() {
        if idx.is_multiple_of(7) {
            assert!(!res.succeeded);
            assert_eq!(res.return_data.as_ref(), &[0xee, 0x01]);
        } else {
            assert!(res.succeeded);
            assert_eq!(res.return_data, req.call_data);
        }
    }

    let telemetry = client.telemetry();
    assert_eq!(telemetry.multicall_calls_executed, 520);
    assert_eq!(
        telemetry.multicall_chunk_splits, 2,
        "both 250-call chunks halve once into 125 + 125"
    );
    assert_eq!(
        telemetry.multicall_chunks_executed, 7,
        "2 initial 250-call attempts + 4 halved 125-call chunks + 1 tail 20-call chunk"
    );
}

#[test]
fn batched_rpc_futures_are_send_for_axum_and_tokio_spawn_callers() {
    fn assert_send<F: Future + Send>(_: F) {}

    fn check_all<'a>(
        client: &'a ErpcClient,
        header: &'a SnapshotHeader,
        addrs: &'a [Address],
        calls: &'a [MulticallRequest],
    ) {
        assert_send(client.get_codes_pinned_batch(header, addrs, 8));
        assert_send(client.get_code_pinned_assumed_canonical(header, Address::ZERO));
        assert_send(client.get_account_state_pinned(header, Address::ZERO));
        assert_send(client.prefetch_accounts_and_storage_pinned(header, addrs, &[]));
        assert_send(client.get_receipts_canonical_batch(Chain::Base, &[]));
        assert_send(client.fetch_headers_by_number_batch(Chain::Base, &[]));
        assert_send(client.verify_headers_canonical(std::slice::from_ref(header)));
        assert_send(client.get_transaction_counts_pinned_batch(header, addrs));
        assert_send(client.fetch_snapshot_headers_batch(Chain::Base, &[1, 2, 3]));
        assert_send(client.multicall3_pinned(header, calls));
        assert_send(client.multicall3_pinned_concurrent(header, calls, 4));
        assert_send(client.multicall3_pinned_checked_concurrent(header, calls, 4));
        assert_send(client.find_tx_by_nonce(Chain::Base, Address::ZERO, 0, 1..=100));
        assert_send(client.get_logs_range_checked(header, Filter::new(), 0));
        assert_send(client.fetch_pinned_gas_quote(header));
        assert_send(client.resolve_block_by_timestamp(Chain::Base, 1_000, 1, 100));
    }

    let _ = check_all;
}

const fn gas_quote_header(chain: Chain) -> SnapshotHeader {
    SnapshotHeader {
        chain,
        block_number: 21_000_000,
        block_hash: B256::repeat_byte(0x11),
        parent_hash: B256::repeat_byte(0x22),
        state_root: B256::repeat_byte(0x33),
        timestamp: 0x6700_0000,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: None,
        prevrandao: None,
    }
}

#[tokio::test]
async fn mainnet_gas_quote_is_repeatable_and_saturates_the_effective_price() {
    let chain = Chain::EthereumMainnet;
    let (url, requests) = spawn_scripted_erpc(chain, |id, method, params| {
        assert_eq!(method, "eth_maxPriorityFeePerGas");
        let no_params: [Value; 0] = [];
        assert_eq!(params, no_params);
        rpc_result(id, json!("0x2"))
    })
    .await
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = SnapshotHeader {
        base_fee_per_gas: u128::MAX - 1,
        ..gas_quote_header(chain)
    };
    let quote = client.fetch_pinned_gas_quote(&header).await.unwrap();
    assert_eq!(quote, client.fetch_pinned_gas_quote(&header).await.unwrap());
    assert_eq!(quote.chain, chain);
    assert_eq!(quote.block_hash, header.block_hash);
    assert_eq!(quote.block_number, header.block_number);
    assert_eq!(quote.base_fee_wei, header.base_fee_per_gas);
    assert_eq!(quote.priority_fee_wei, 2);
    assert_eq!(quote.effective_gas_price_wei, u128::MAX);
    assert_eq!(quote.da_model, hpm_rpc::RollupDaModel::None);
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn fee_history_fallback_uses_pinned_height_and_rejects_a_reorg() {
    let chain = Chain::EthereumMainnet;
    for reorg in [false, true] {
        let (url, requests) = spawn_scripted_erpc(chain, move |id, method, params| match method {
            "eth_getBlockByHash" => {
                assert_eq!(params, [json!(B256::repeat_byte(0x11)), json!(false)]);
                build_mock_rpc_response(id, method, params)
            }
            "eth_maxPriorityFeePerGas" => rpc_error(id, -32601, "method not found"),
            "eth_feeHistory" => {
                assert_eq!(params, [json!("0x1"), json!("0x1406f40"), json!([50])]);
                rpc_result(
                    id,
                    json!({
                        "oldestBlock": "0x1406f40",
                        "baseFeePerGas": ["0x3b9aca00", "0x1"],
                        "gasUsedRatio": [0],
                        "reward": [["0x2a"]]
                    }),
                )
            }
            "eth_getBlockByNumber" => {
                assert_eq!(params, [json!("0x1406f40"), json!(false)]);
                let mut response = build_mock_rpc_response(id, method, params);
                if reorg {
                    set_block_field(&mut response, "hash", json!(B256::repeat_byte(0xac)));
                }
                response
            }
            _ => rpc_error(id, -32601, method),
        })
        .await
        .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = SnapshotHeader {
            base_fee_per_gas: 0,
            ..gas_quote_header(chain)
        };
        let quote = client.fetch_pinned_gas_quote(&header).await;
        if reorg {
            assert!(matches!(quote, Err(RpcError::ReorgDetected { .. })));
        } else {
            let quote = quote.unwrap();
            assert_eq!(quote.base_fee_wei, 1_000_000_000);
            assert_eq!(quote.priority_fee_wei, 42);
            assert_eq!(quote.effective_gas_price_wei, 1_000_000_042);
        }
        assert_eq!(requests.load(Ordering::SeqCst), 4);
    }
}

#[tokio::test]
async fn fee_history_fallback_preserves_operational_rpc_errors() {
    let chain = Chain::EthereumMainnet;
    let (url, requests) = spawn_scripted_erpc(chain, |id, method, _| {
        assert_eq!(method, "eth_maxPriorityFeePerGas");
        rpc_error(id, -32000, "upstream unavailable")
    })
    .await
    .unwrap();
    let error = test_client(chain, url)
        .unwrap()
        .fetch_pinned_gas_quote(&gas_quote_header(chain))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        RpcError::RpcCallFailed {
            method: "eth_maxPriorityFeePerGas",
            ..
        }
    ));
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

const TEST_GAS_PRICE_ORACLE: Address = address!("420000000000000000000000000000000000000f");
const TEST_OP_L1_BLOCK: Address = address!("4200000000000000000000000000000000000015");
const TEST_ARB_GAS_INFO: Address = address!("000000000000000000000000000000000000006c");

alloy_sol_types::sol! {
    function getL1Fee(bytes txBytes) external view returns (uint256);
}

fn gas_quote_pinned_call(params: &[Value]) -> Option<(Address, Vec<u8>)> {
    let [tx, pin] = params else { return None };
    (has_eip1898_canonical_pin(params) && pin["blockHash"] == json!(B256::repeat_byte(0x11)))
        .then_some(())?;
    let target = serde_json::from_value(tx["to"].clone()).ok()?;
    let data = hex::decode(tx["input"].as_str()?).ok()?;
    Some((target, data))
}

fn gas_quote_batch_result(
    id: &Value,
    data: &[u8],
    expected: &[(Address, &str, Option<&[u64]>)],
) -> Value {
    let Ok(batch) = aggregate3Call::abi_decode_validate(data) else {
        return rpc_error(id, -32602, "expected aggregate3 calldata");
    };
    assert_eq!(
        batch.calls.len(),
        expected.len(),
        "unexpected oracle call count"
    );
    let results: Vec<_> = batch
        .calls
        .iter()
        .zip(expected)
        .map(|(call, &(target, signature, words))| {
            assert_eq!(call.target, target, "wrong target for {signature}");
            assert!(
                call.allowFailure,
                "{signature} must allow an individual revert"
            );
            let hash = alloy_primitives::keccak256(signature.as_bytes());
            assert_eq!(
                Some(call.callData.as_ref()),
                hash.get(..4),
                "wrong selector for {signature}"
            );
            Result3 {
                success: words.is_some(),
                returnData: words
                    .unwrap_or_default()
                    .iter()
                    .flat_map(|word| U256::from(*word).to_be_bytes::<32>())
                    .collect::<Vec<_>>()
                    .into(),
            }
        })
        .collect();
    rpc_result(
        id,
        json!(format!(
            "0x{}",
            hex::encode(aggregate3Call::abi_encode_returns(&results))
        )),
    )
}

#[tokio::test]
async fn base_and_optimism_quote_pinned_ecotone_fjord_and_operator_parameters() {
    for (chain, is_fjord, operator_fee) in [
        (Chain::Base, true, true),
        (Chain::Optimism, true, false),
        (Chain::Optimism, false, false),
    ] {
        let (url, requests) = spawn_scripted_erpc(chain, move |id, method, params| match method {
            "eth_maxPriorityFeePerGas" => rpc_result(id, json!("0x7")),
            "eth_call" => {
                let (to, data) = gas_quote_pinned_call(params).unwrap();
                if to == TEST_GAS_PRICE_ORACLE {
                    let call = getL1FeeCall::abi_decode_validate(&data).unwrap();
                    assert_eq!(call.txBytes.as_ref(), [0x02, 0xc0]);
                    return rpc_result(
                        id,
                        json!(format!(
                            "0x{}",
                            hex::encode(getL1FeeCall::abi_encode_returns(&U256::from(1234)))
                        )),
                    );
                }
                assert_eq!(to, MULTICALL3_ADDRESS);
                let expected: [(Address, &str, Option<&[u64]>); 9] = [
                    (TEST_GAS_PRICE_ORACLE, "l1BaseFee()", Some(&[1_000_000_000])),
                    (
                        TEST_GAS_PRICE_ORACLE,
                        "blobBaseFee()",
                        Some(&[2_000_000_000]),
                    ),
                    (TEST_GAS_PRICE_ORACLE, "baseFeeScalar()", Some(&[1_000_000])),
                    (
                        TEST_GAS_PRICE_ORACLE,
                        "blobBaseFeeScalar()",
                        Some(&[500_000]),
                    ),
                    (TEST_GAS_PRICE_ORACLE, "isFjord()", is_fjord.then_some(&[1])),
                    (TEST_GAS_PRICE_ORACLE, "operatorFeeScalar()", None),
                    (TEST_GAS_PRICE_ORACLE, "operatorFeeConstant()", None),
                    (
                        TEST_OP_L1_BLOCK,
                        "operatorFeeScalar()",
                        operator_fee.then_some(&[19]),
                    ),
                    (
                        TEST_OP_L1_BLOCK,
                        "operatorFeeConstant()",
                        operator_fee.then_some(&[550]),
                    ),
                ];
                gas_quote_batch_result(id, &data, &expected)
            }
            _ => rpc_error(id, -32601, method),
        })
        .await
        .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = gas_quote_header(chain);
        let quote = client.fetch_pinned_gas_quote(&header).await.unwrap();
        assert_eq!(
            quote.da_model,
            hpm_rpc::RollupDaModel::OpStack {
                l1_base_fee_wei: 1_000_000_000,
                blob_base_fee_wei: 2_000_000_000,
                base_fee_scalar: 1_000_000,
                blob_fee_scalar: 500_000,
                is_fjord,
                operator_fee_scalar: if operator_fee { 19 } else { 0 },
                operator_fee_constant: if operator_fee { 550 } else { 0 },
            }
        );
        assert_eq!(quote, client.fetch_pinned_gas_quote(&header).await.unwrap());
        assert_eq!(quote.effective_gas_price_wei, 1_000_000_007);
        assert_eq!(client.telemetry().multicall_chunks_executed, 2);
        assert_eq!(
            client
                .estimate_op_stack_l1_fee_pinned(&header, &[0x02, 0xc0])
                .await
                .unwrap(),
            1234
        );
        assert_eq!(requests.load(Ordering::SeqCst), 5);
    }
}

#[tokio::test]
async fn arbitrum_quote_decodes_the_full_arb_gas_info_tuple_and_required_reverts() {
    let chain = Chain::ArbitrumOne;
    for (version, brotli_level, collects_tips, revert) in [
        (116, 1, true, false),
        (115, 1, false, false),
        (64, 0, true, false),
        (74, 0, false, false),
        (116, 1, true, true),
    ] {
        let (url, requests) = spawn_scripted_erpc(chain, move |id, method, params| match method {
            "eth_maxPriorityFeePerGas" => rpc_result(id, json!("0x7")),
            "eth_call" => {
                let (to, data) = gas_quote_pinned_call(params).unwrap();
                assert_eq!(to, MULTICALL3_ADDRESS);
                let level = [u64::from(brotli_level)];
                let tips = [u64::from(collects_tips)];
                let expected: [(Address, &str, Option<&[u64]>); 5] = [
                    (
                        TEST_ARB_GAS_INFO,
                        "getL1BaseFeeEstimate()",
                        (!revert).then_some(&[12]),
                    ),
                    (
                        TEST_ARB_GAS_INFO,
                        "getPricesInWei()",
                        Some(&[26_880, 192, 11, 13, 7, 20]),
                    ),
                    (
                        address!("0000000000000000000000000000000000000064"),
                        "arbOSVersion()",
                        Some(&[version]),
                    ),
                    (
                        address!("000000000000000000000000000000000000006b"),
                        "getBrotliCompressionLevel()",
                        (version >= 75).then_some(&level),
                    ),
                    (
                        address!("000000000000000000000000000000000000006b"),
                        "getCollectTips()",
                        (version >= 115).then_some(&tips),
                    ),
                ];
                gas_quote_batch_result(id, &data, &expected)
            }
            _ => rpc_error(id, -32601, method),
        })
        .await
        .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = gas_quote_header(chain);
        let quote = client.fetch_pinned_gas_quote(&header).await;
        if revert {
            assert!(matches!(
                quote,
                Err(RpcError::RpcCallFailed {
                    method: "eth_call",
                    ..
                })
            ));
        } else {
            let quote = quote.unwrap();
            assert_eq!(
                quote.da_model,
                hpm_rpc::RollupDaModel::ArbitrumNitro {
                    l1_base_fee_estimate_wei: 12,
                    per_l1_calldata_byte_wei: 192,
                    l2_base_fee_wei: 20,
                    brotli_level,
                    collects_tips,
                }
            );
            assert_eq!(quote.da_model.estimate_l1_da_fee_for_bytes(100), 19_200);
            assert_eq!(quote.priority_fee_wei, if collects_tips { 7 } else { 0 });
        }
        assert!(
            client
                .estimate_op_stack_l1_fee_pinned(&header, &[])
                .await
                .is_err()
        );
        assert_eq!(client.telemetry().multicall_chunks_executed, 1);
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1 + usize::from(collects_tips && !revert)
        );
    }
}

fn parse_hex_u64(raw: &str) -> Result<u64, std::num::ParseIntError> {
    u64::from_str_radix(raw.trim_start_matches("0x"), 16)
}

fn hash_for_block(height: u64) -> B256 {
    let mut bytes = [0_u8; 32];
    if let Some(tail) = bytes.get_mut(24..) {
        tail.copy_from_slice(&height.to_be_bytes());
    }
    B256::from(bytes)
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "integration test covering O(log R) nonce search, misses, boundaries, reorg, and fallback"
)]
async fn find_tx_by_nonce_binary_searches_tx_count_and_fetches_at_most_one_full_block() {
    let chain = Chain::Base;
    let from = Address::repeat_byte(0x77);
    let tx_at_start = B256::repeat_byte(0xa1);
    let tx_at_mid = B256::repeat_byte(0xa2);
    let tx_at_end = B256::repeat_byte(0xa3);
    let full_block_fetches = Arc::new(AtomicUsize::new(0));
    let tx_count_calls = Arc::new(AtomicUsize::new(0));
    let reject_tx_count = Arc::new(AtomicBool::new(false));
    let reorg_anchor = Arc::new(AtomicBool::new(false));
    let anchor_header_calls = Arc::new(AtomicUsize::new(0));

    let (url, _) = spawn_scripted_erpc(chain, {
        let full_block_fetches = Arc::clone(&full_block_fetches);
        let tx_count_calls = Arc::clone(&tx_count_calls);
        let reject_tx_count = Arc::clone(&reject_tx_count);
        let reorg_anchor = Arc::clone(&reorg_anchor);
        let anchor_header_calls = Arc::clone(&anchor_header_calls);
        move |id, method, params| {
            if method == "eth_getTransactionCount" {
                tx_count_calls.fetch_add(1, Ordering::SeqCst);
                if reject_tx_count.load(Ordering::SeqCst) {
                    return rpc_error(id, -32601, "method not found");
                }
                let block =
                    parse_hex_u64(params.get(1).and_then(Value::as_str).unwrap()).unwrap();
                // Nonce history for `from`:
                // - nonce 0..=4 mined before block 100 (tx_count(99) = 5)
                // - nonce 5 mined in block 100
                // - nonce 6 mined in block 437
                // - nonce 7 mined in block 1099
                let count: u64 = if block < 100 {
                    5
                } else if block < 437 {
                    6
                } else if block < 1099 {
                    7
                } else {
                    8
                };
                return rpc_result(id, json!(format!("0x{count:x}")));
            }
            if method == "eth_getBlockByNumber" {
                let height =
                    parse_hex_u64(params.first().and_then(Value::as_str).unwrap()).unwrap();
                let full_txs = params.get(1).and_then(Value::as_bool) == Some(true);
                if full_txs {
                    full_block_fetches.fetch_add(1, Ordering::SeqCst);
                } else if height == 1099 {
                    anchor_header_calls.fetch_add(1, Ordering::SeqCst);
                }
                let mut resp = indexed_block(id, height, 1_700_000_000 + height * 2);
                let hash = if !full_txs
                    && height == 1099
                    && reorg_anchor.load(Ordering::SeqCst)
                    && anchor_header_calls.load(Ordering::SeqCst) >= 2
                {
                    B256::repeat_byte(0xee)
                } else {
                    hash_for_block(height)
                };
                set_block_field(&mut resp, "hash", json!(hash));
                set_block_field(
                    &mut resp,
                    "parentHash",
                    json!(hash_for_block(height.saturating_sub(1))),
                );
                if full_txs {
                    let txs = match height {
                        100 => json!([{"hash": tx_at_start, "type": "0x2", "from": from, "nonce": "0x5"}]),
                        437 => json!([{"hash": tx_at_mid, "type": "0x2", "from": from, "nonce": "0x6"}]),
                        1099 => json!([{"hash": tx_at_end, "type": "0x2", "from": from, "nonce": "0x7"}]),
                        _ => json!([]),
                    };
                    set_block_field(&mut resp, "transactions", txs);
                }
                return resp;
            }
            rpc_error(id, -32601, method)
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();

    // 1. Out-of-range misses (before start AND after end): 0 full blocks fetched!
    assert_eq!(
        client
            .find_tx_by_nonce(chain, from, 4, 100..=1099)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        client
            .find_tx_by_nonce(chain, from, 8, 100..=1099)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        full_block_fetches.load(Ordering::SeqCst),
        0,
        "out-of-range nonce queries must fetch zero full blocks"
    );
    assert_eq!(tx_count_calls.load(Ordering::SeqCst), 4);

    // 2. Interior hit (block 437 in 1000-block range): exactly 1 full block and O(log R) probes!
    tx_count_calls.store(0, Ordering::SeqCst);
    assert_eq!(
        client
            .find_tx_by_nonce(chain, from, 6, 100..=1099)
            .await
            .unwrap(),
        Some(tx_at_mid)
    );
    assert_eq!(full_block_fetches.load(Ordering::SeqCst), 1);
    assert!(
        tx_count_calls.load(Ordering::SeqCst) <= 13,
        "expected O(log 1000) tx_count calls, observed {}",
        tx_count_calls.load(Ordering::SeqCst)
    );

    // 3. Exact start and end boundary hits: 1 full block each.
    assert_eq!(
        client
            .find_tx_by_nonce(chain, from, 5, 100..=1099)
            .await
            .unwrap(),
        Some(tx_at_start)
    );
    assert_eq!(
        client
            .find_tx_by_nonce(chain, from, 7, 100..=1099)
            .await
            .unwrap(),
        Some(tx_at_end)
    );
    assert_eq!(full_block_fetches.load(Ordering::SeqCst), 3);

    // 4. Reorg at anchor fails closed with ReorgDetected.
    anchor_header_calls.store(0, Ordering::SeqCst);
    reorg_anchor.store(true, Ordering::SeqCst);
    assert!(matches!(
        client.find_tx_by_nonce(chain, from, 6, 100..=1099).await,
        Err(RpcError::ReorgDetected { .. })
    ));
    reorg_anchor.store(false, Ordering::SeqCst);

    // 5. Fallback to linear scan when RPC does not support eth_getTransactionCount.
    reject_tx_count.store(true, Ordering::SeqCst);
    assert_eq!(
        client
            .find_tx_by_nonce(chain, from, 6, 435..=439)
            .await
            .unwrap(),
        Some(tx_at_mid)
    );
}

#[tokio::test]
async fn find_tx_by_nonce_anchors_before_probing_and_fails_closed_on_negative_lookup_reorg() {
    let chain = Chain::Base;
    let from = Address::repeat_byte(0x88);
    let anchor_header_calls = Arc::new(AtomicUsize::new(0));
    let tx_count_calls = Arc::new(AtomicUsize::new(0));
    let first_tx_count_saw_anchor = Arc::new(AtomicBool::new(false));

    let (url, _) = spawn_scripted_erpc(chain, {
        let anchor_header_calls = Arc::clone(&anchor_header_calls);
        let tx_count_calls = Arc::clone(&tx_count_calls);
        let first_tx_count_saw_anchor = Arc::clone(&first_tx_count_saw_anchor);
        move |id, method, params| {
            if method == "eth_getTransactionCount" {
                let n = tx_count_calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 && anchor_header_calls.load(Ordering::SeqCst) >= 1 {
                    first_tx_count_saw_anchor.store(true, Ordering::SeqCst);
                }
                let _block = parse_hex_u64(params.get(1).and_then(Value::as_str).unwrap()).unwrap();
                // Simulate a stale fork view during probes returning count=5 for both bounds,
                // which would produce an early `Ok(None)` for nonce 4 (below start) or nonce 8
                // (at/above end) unless canonicality is re-verified against the pre-probe anchor.
                let count: u64 = 5;
                return rpc_result(id, json!(format!("0x{count:x}")));
            }
            if method == "eth_getBlockByNumber" {
                let height =
                    parse_hex_u64(params.first().and_then(Value::as_str).unwrap()).unwrap();
                let call_idx = if height == 200 {
                    anchor_header_calls.fetch_add(1, Ordering::SeqCst) + 1
                } else {
                    1
                };
                let mut resp = indexed_block(id, height, 1_700_000_000 + height * 2);
                // First anchor call (before probing) sees hash_for_block(200);
                // post-probe canonicality check sees a reorged block hash!
                let hash = if height == 200 && call_idx >= 2 {
                    B256::repeat_byte(0xdd)
                } else {
                    hash_for_block(height)
                };
                set_block_field(&mut resp, "hash", json!(hash));
                set_block_field(
                    &mut resp,
                    "parentHash",
                    json!(hash_for_block(height.saturating_sub(1))),
                );
                return resp;
            }
            rpc_error(id, -32601, method)
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();

    // Negative lookup where `end_count <= nonce` (5 <= 8): must acquire anchor BEFORE probing and
    // reject mid-probe reorg with `ReorgDetected` instead of returning `Ok(None)`.
    let err_high = client
        .find_tx_by_nonce(chain, from, 8, 100..=200)
        .await
        .expect_err("reorg on high-nonce negative lookup must fail closed");
    assert!(
        matches!(err_high, RpcError::ReorgDetected { .. }),
        "expected ReorgDetected, got {err_high:?}"
    );
    assert!(
        first_tx_count_saw_anchor.load(Ordering::SeqCst),
        "anchor header must be fetched BEFORE any eth_getTransactionCount probe"
    );

    // Negative lookup where `start_prev_count > nonce` (5 > 4): must also fail closed on reorg.
    anchor_header_calls.store(0, Ordering::SeqCst);
    tx_count_calls.store(0, Ordering::SeqCst);
    first_tx_count_saw_anchor.store(false, Ordering::SeqCst);
    let err_low = client
        .find_tx_by_nonce(chain, from, 4, 100..=200)
        .await
        .expect_err("reorg on low-nonce negative lookup must fail closed");
    assert!(
        matches!(err_low, RpcError::ReorgDetected { .. }),
        "expected ReorgDetected, got {err_low:?}"
    );
    assert!(
        first_tx_count_saw_anchor.load(Ordering::SeqCst),
        "anchor header must be fetched BEFORE any eth_getTransactionCount probe"
    );
}

#[tokio::test]
async fn checked_log_ranges_verify_observed_block_headers_concurrently_and_fail_closed() {
    let chain = Chain::Base;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let corrupt_block_85 = Arc::new(AtomicBool::new(false));
    let wrong_height = Arc::new(AtomicBool::new(false));

    let (url, _) = spawn_async_scripted_erpc(chain, {
        let in_flight = Arc::clone(&in_flight);
        let max_in_flight = Arc::clone(&max_in_flight);
        let corrupt_block_85 = Arc::clone(&corrupt_block_85);
        let wrong_height = Arc::clone(&wrong_height);
        move |id, method, params| {
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let corrupt_block_85 = Arc::clone(&corrupt_block_85);
            let wrong_height = Arc::clone(&wrong_height);
            async move {
                if method == "eth_getLogs" {
                    let logs: Vec<Value> = (80_u64..92)
                        .map(|num| mock_log(num, hash_for_block(num)))
                        .collect();
                    return rpc_result(&id, Value::Array(logs));
                }
                if method == "eth_getBlockByNumber" {
                    let num =
                        parse_hex_u64(params.first().and_then(Value::as_str).unwrap()).unwrap();
                    if num < 99 {
                        let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_in_flight.fetch_max(active, Ordering::SeqCst);
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                    }
                    let reported = if num == 85 && wrong_height.load(Ordering::SeqCst) {
                        86
                    } else {
                        num
                    };
                    let mut resp = indexed_block(&id, reported, 12_000 + num);
                    let hash = if num == 85 && corrupt_block_85.load(Ordering::SeqCst) {
                        B256::repeat_byte(0xee)
                    } else {
                        hash_for_block(num)
                    };
                    set_block_field(&mut resp, "hash", json!(hash));
                    set_block_field(
                        &mut resp,
                        "parentHash",
                        json!(hash_for_block(num.saturating_sub(1))),
                    );
                    return resp;
                }
                rpc_error(&id, -32601, &method)
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Number(100))
        .await
        .unwrap();

    let logs = client
        .get_logs_range_checked(&header, Filter::new(), 80)
        .await
        .unwrap();
    assert_eq!(logs.len(), 12);
    let peak = max_in_flight.load(Ordering::SeqCst);
    assert!(
        peak >= 2,
        "expected concurrent block header verification >= 2 in flight, observed {peak}"
    );

    // A matching hash cannot establish a different block's height.
    wrong_height.store(true, Ordering::SeqCst);
    assert!(matches!(
        client
            .get_logs_range_checked(&header, Filter::new(), 80)
            .await,
        Err(RpcError::BlockContextMismatch { block: 85, .. })
    ));
    wrong_height.store(false, Ordering::SeqCst);

    // A single non-canonical historical block fails closed with ReorgDetected.
    corrupt_block_85.store(true, Ordering::SeqCst);
    assert!(matches!(
        client
            .get_logs_range_checked(&header, Filter::new(), 80)
            .await,
        Err(RpcError::ReorgDetected { expected, observed, .. })
            if expected == B256::repeat_byte(0xee) && observed == hash_for_block(85)
    ));
}

#[tokio::test]
async fn secant_timestamp_search_converges_in_few_probes_and_falls_back_on_skewed_curves() {
    let chain = Chain::EthereumMainnet;
    let mode = Arc::new(AtomicUsize::new(0));
    let (url, requests) = spawn_scripted_erpc(chain, {
        let mode = Arc::clone(&mode);
        move |id, method, params| {
            assert_eq!(method, "eth_getBlockByNumber");
            let num = parse_hex_u64(params.first().and_then(Value::as_str).unwrap()).unwrap();
            let ts = match mode.load(Ordering::SeqCst) {
                // Mode 0: steady 12-second Ethereum blocks over 1_000_000 blocks.
                0 => 1_700_000_000 + num * 12,
                // Mode 1: jittered block times (avg 12s +/- deterministic jitter).
                1 => 1_700_000_000 + num * 12 + (num % 5) * 2,
                // Mode 2: adversarial flat plateau across 50_000 blocks, then steep jump.
                _ => {
                    if num <= 49_900 {
                        1_700_000_000
                    } else {
                        1_700_000_000 + (num - 49_900) * 100
                    }
                }
            };
            indexed_block(id, num, ts)
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();

    // 1. Steady 1M-block range: secant resolves exact block in <= 5 total RPC calls!
    requests.store(0, Ordering::SeqCst);
    let target_block = 345_678_u64;
    let found = client
        .resolve_block_by_timestamp(chain, 1_700_000_000 + target_block * 12, 0, 1_000_000)
        .await
        .unwrap();
    assert_eq!(found.block_number, target_block);
    assert!(
        requests.load(Ordering::SeqCst) <= 5,
        "secant search should resolve 1M uniform blocks in <= 5 RPCs, took {}",
        requests.load(Ordering::SeqCst)
    );

    // 2. Jittered 100k-block range: exact latest block <= target in far fewer than 18 binary-search RPCs.
    mode.store(1, Ordering::SeqCst);
    requests.store(0, Ordering::SeqCst);
    let jitter_target_mid = 1_700_000_000 + 61_234 * 12 + 3;
    let found_jitter = client
        .resolve_block_by_timestamp(chain, jitter_target_mid, 0, 100_000)
        .await
        .unwrap();
    assert_eq!(found_jitter.block_number, 61_233);
    assert!(
        requests.load(Ordering::SeqCst) <= 10,
        "secant search on jittered 100k blocks took {} RPCs",
        requests.load(Ordering::SeqCst)
    );
    requests.store(0, Ordering::SeqCst);
    let jitter_target_exact = 1_700_000_000 + 61_234 * 12 + (61_234 % 5) * 2 + 1;
    let found_jitter_exact = client
        .resolve_block_by_timestamp(chain, jitter_target_exact, 0, 100_000)
        .await
        .unwrap();
    assert_eq!(found_jitter_exact.block_number, 61_234);
    assert!(
        requests.load(Ordering::SeqCst) <= 10,
        "secant search on jittered 100k blocks took {} RPCs",
        requests.load(Ordering::SeqCst)
    );

    // 3. Adversarial plateau: midpoint fallback guarantees O(log N) calls and exact last plateau block!
    mode.store(2, Ordering::SeqCst);
    requests.store(0, Ordering::SeqCst);
    let found_plateau = client
        .resolve_block_by_timestamp(chain, 1_700_000_000, 0, 50_000)
        .await
        .unwrap();
    assert_eq!(found_plateau.block_number, 49_900);
    assert!(
        requests.load(Ordering::SeqCst) <= 36,
        "midpoint fallback must bound worst-case plateau search to O(log N), took {}",
        requests.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn op_stack_gas_quote_dispatches_multicall_and_priority_fee_concurrently() {
    let chain = Chain::Base;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));

    let (url, _) = spawn_async_scripted_erpc(chain, {
        let in_flight = Arc::clone(&in_flight);
        let max_in_flight = Arc::clone(&max_in_flight);
        move |id, method, params| {
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            async move {
                let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_in_flight.fetch_max(active, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                match method.as_str() {
                    "eth_maxPriorityFeePerGas" => rpc_result(&id, json!("0x9")),
                    "eth_call" => {
                        let (to, data) = gas_quote_pinned_call(&params).unwrap();
                        assert_eq!(to, MULTICALL3_ADDRESS);
                        let expected: [(Address, &str, Option<&[u64]>); 9] = [
                            (TEST_GAS_PRICE_ORACLE, "l1BaseFee()", Some(&[1_000_000_000])),
                            (
                                TEST_GAS_PRICE_ORACLE,
                                "blobBaseFee()",
                                Some(&[2_000_000_000]),
                            ),
                            (TEST_GAS_PRICE_ORACLE, "baseFeeScalar()", Some(&[1_000_000])),
                            (
                                TEST_GAS_PRICE_ORACLE,
                                "blobBaseFeeScalar()",
                                Some(&[500_000]),
                            ),
                            (TEST_GAS_PRICE_ORACLE, "isFjord()", Some(&[1])),
                            (TEST_GAS_PRICE_ORACLE, "operatorFeeScalar()", None),
                            (TEST_GAS_PRICE_ORACLE, "operatorFeeConstant()", None),
                            (TEST_OP_L1_BLOCK, "operatorFeeScalar()", None),
                            (TEST_OP_L1_BLOCK, "operatorFeeConstant()", None),
                        ];
                        gas_quote_batch_result(&id, &data, &expected)
                    }
                    _ => rpc_error(&id, -32601, &method),
                }
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let quote = client
        .fetch_pinned_gas_quote(&gas_quote_header(chain))
        .await
        .unwrap();
    assert_eq!(quote.priority_fee_wei, 9);
    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        2,
        "OP Stack gas quote must dispatch multicall3_pinned and fetch_priority_fee concurrently"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end mock server verifying batched POST, automatic fallback, and cached non-batch path"
)]
async fn get_account_state_pinned_batches_into_one_http_post_and_falls_back_cleanly() {
    let chain = Chain::Base;
    let http_posts = Arc::new(AtomicUsize::new(0));
    let batch_enabled = Arc::new(AtomicBool::new(true));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let posts_clone = Arc::clone(&http_posts);
    let batch_clone = Arc::clone(&batch_enabled);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let posts = Arc::clone(&posts_clone);
            let allow_batch = Arc::clone(&batch_clone);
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
                let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                    return;
                };
                posts.fetch_add(1, Ordering::SeqCst);

                let reply_single = |item: &Value| {
                    let id = item.get("id").cloned().unwrap_or(Value::Null);
                    let method = item.get("method").and_then(Value::as_str).unwrap_or("");
                    match method {
                        "eth_getBalance" => rpc_result(&id, json!("0x1234")),
                        "eth_getCode" => rpc_result(&id, json!("0x60016000")),
                        "eth_getTransactionCount" => rpc_result(&id, json!("0x7")),
                        _ => rpc_error(&id, -32601, method),
                    }
                };

                let response_json = req.as_array().map_or_else(
                    || reply_single(&req),
                    |arr| {
                        if allow_batch.load(Ordering::SeqCst) {
                            Value::Array(arr.iter().map(reply_single).collect())
                        } else {
                            rpc_error(&Value::Null, -32600, "batch requests are not supported")
                        }
                    },
                );

                let response = response_json.to_string();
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
    .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = gas_quote_header(chain);

    // 1. Batch-capable server resolves balance + code + nonce in strictly 1 HTTP POST.
    let (bal, code, nonce) = client
        .get_account_state_pinned(&header, Address::repeat_byte(0x42))
        .await
        .unwrap();
    assert_eq!(bal, U256::from(0x1234_u64));
    assert_eq!(code, Bytes::from_static(&[0x60, 0x01, 0x60, 0x00]));
    assert_eq!(nonce, 7);
    assert_eq!(http_posts.load(Ordering::SeqCst), 1);
    assert!(client.is_json_rpc_batch_supported(chain));

    // 2. When server rejects batching, client falls back automatically and caches batch=false.
    batch_enabled.store(false, Ordering::SeqCst);
    http_posts.store(0, Ordering::SeqCst);
    let (bal2, code2, nonce2) = client
        .get_account_state_pinned(&header, Address::repeat_byte(0x43))
        .await
        .unwrap();
    assert_eq!(bal2, U256::from(0x1234_u64));
    assert_eq!(code2, Bytes::from_static(&[0x60, 0x01, 0x60, 0x00]));
    assert_eq!(nonce2, 7);
    assert!(!client.is_json_rpc_batch_supported(chain));
    assert_eq!(
        http_posts.load(Ordering::SeqCst),
        4,
        "1 rejected batch probe + 3 concurrent fallback reads"
    );

    // 3. Subsequent calls skip batching directly (strictly 3 HTTP POSTs).
    http_posts.store(0, Ordering::SeqCst);
    let _ = client
        .get_account_state_pinned(&header, Address::repeat_byte(0x44))
        .await
        .unwrap();
    assert_eq!(http_posts.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn multicall3_concurrent_unordered_preserves_order_when_earlier_chunk_lags() {
    let chain = Chain::Base;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));

    let (url, _) = spawn_async_scripted_erpc(chain, {
        let in_flight = Arc::clone(&in_flight);
        let max_in_flight = Arc::clone(&max_in_flight);
        move |id, method, params| {
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            async move {
                assert_eq!(method, "eth_call");
                let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_in_flight.fetch_max(active, Ordering::SeqCst);
                let data_hex = params
                    .first()
                    .and_then(|obj| obj.get("input").or_else(|| obj.get("data")))
                    .and_then(Value::as_str)
                    .unwrap();
                let raw = hex::decode(data_hex.trim_start_matches("0x")).unwrap();
                let decoded = aggregate3Call::abi_decode(&raw).unwrap();
                let first_tag = decoded
                    .calls
                    .first()
                    .and_then(|c| c.callData.first().copied())
                    .unwrap_or(0);
                // Delay chunk 0 so later chunks finish first, proving unordered completion reassembles in order.
                if first_tag == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(45)).await;
                } else {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                in_flight.fetch_sub(1, Ordering::SeqCst);
                let results: Vec<Result3> = decoded
                    .calls
                    .iter()
                    .map(|c| Result3 {
                        success: true,
                        returnData: c.callData.clone(),
                    })
                    .collect();
                rpc_result(
                    &id,
                    json!(format!(
                        "0x{}",
                        hex::encode(aggregate3Call::abi_encode_returns(&results))
                    )),
                )
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let header = gas_quote_header(chain);
    // 320 calls (> MAX_MULTICALL_CALLS = 100) splits into 4 chunks.
    let calls: Vec<MulticallRequest> = (0_u16..320)
        .map(|i| {
            let hi = u8::try_from(i / 100).unwrap();
            let lo = u8::try_from(i % 100).unwrap();
            MulticallRequest {
                target: Address::repeat_byte(0x11),
                call_data: Bytes::from(vec![hi, lo, 0xaa, 0xbb]),
                failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
            }
        })
        .collect();

    let out = client
        .multicall3_pinned_concurrent(&header, &calls, 4)
        .await
        .unwrap();
    assert_eq!(out.len(), calls.len());
    for (idx, (call, res)) in calls.iter().zip(out.iter()).enumerate() {
        assert!(res.succeeded, "call {idx} failed");
        assert_eq!(res.return_data, call.call_data, "order mismatch at {idx}");
    }
    assert!(
        max_in_flight.load(Ordering::SeqCst) >= 2,
        "expected concurrent multicall chunks in flight"
    );
}

#[tokio::test]
async fn wide_range_adaptive_logs_fanned_out_concurrently_preserves_block_order() {
    let chain = Chain::Base;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));

    let (url, _) = spawn_async_scripted_erpc(chain, {
        let in_flight = Arc::clone(&in_flight);
        let max_in_flight = Arc::clone(&max_in_flight);
        move |id, method, params| {
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            async move {
                assert_eq!(method, "eth_getLogs");
                let filter = params.first().unwrap();
                let from = parse_hex_u64(filter.get("fromBlock").and_then(Value::as_str).unwrap())
                    .unwrap();
                let to =
                    parse_hex_u64(filter.get("toBlock").and_then(Value::as_str).unwrap()).unwrap();
                let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_in_flight.fetch_max(active, Ordering::SeqCst);
                // Invert latency on early post-probe windows so out-of-order completion is exercised.
                let delay_ms = if from == 1005 { 40 } else { 8 };
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);

                let entries: Vec<Value> = (from..=to)
                    .map(|blk| {
                        json!({
                            "address": Address::repeat_byte(0xaa),
                            "topics": [B256::repeat_byte(0x01)],
                            "data": "0x",
                            "blockHash": hash_for_block(blk),
                            "blockNumber": format!("0x{blk:x}"),
                            "transactionHash": B256::repeat_byte(0x02),
                            "transactionIndex": "0x0",
                            "blockTimestamp": "0x67000000",
                            "logIndex": "0x0",
                            "removed": false
                        })
                    })
                    .collect();
                rpc_result(&id, Value::Array(entries))
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let mut req = LogScanRequest::new(chain, 1000, 1059);
    req.initial_chunk_size = 5;
    let logs = client.get_logs_adaptive(&req).await.unwrap();
    let block_nums: Vec<u64> = logs.iter().filter_map(|l| l.block_number).collect();
    let expected: Vec<u64> = (1000..=1059).collect();
    assert_eq!(block_nums, expected);
    assert!(
        max_in_flight.load(Ordering::SeqCst) >= 2,
        "wide log range must fan out multiple windows concurrently"
    );
}

#[tokio::test(start_paused = true)]
async fn adaptive_logs_retries_rate_limit_without_halving_chunk() {
    let chain = Chain::Optimism;
    let emitter = Address::repeat_byte(1);
    let topic = B256::repeat_byte(2);
    let attempts = Arc::new(AtomicUsize::new(0));
    let observed_spans = Arc::new(tokio::sync::Mutex::new(Vec::<u64>::new()));

    let (url, _) = spawn_async_scripted_erpc(chain, {
        let attempts = Arc::clone(&attempts);
        let observed_spans = Arc::clone(&observed_spans);
        move |id, method, params| {
            let attempts = Arc::clone(&attempts);
            let observed_spans = Arc::clone(&observed_spans);
            async move {
                assert_eq!(method, "eth_getLogs");
                let filter = params.first().unwrap();
                assert_eq!(filter.get("address"), Some(&json!(emitter)));
                assert_eq!(
                    filter.get("topics"),
                    Some(&json!([topic, null, null, topic]))
                );
                let from = parse_hex_u64(filter.get("fromBlock").and_then(Value::as_str).unwrap())
                    .unwrap();
                let to =
                    parse_hex_u64(filter.get("toBlock").and_then(Value::as_str).unwrap()).unwrap();
                observed_spans.lock().await.push(to - from + 1);
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32005,
                            "message": "rate-limit exceeded",
                            "data": {"code": "ErrUpstreamRateLimitRuleExceeded"}
                        }
                    });
                }
                rpc_result(&id, Value::Array(Vec::new()))
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let mut req = LogScanRequest::new(chain, 1000, 1099);
    req.addresses = vec![emitter, emitter];
    req.topics = [
        Some(vec![topic, topic]),
        None,
        Some(vec![]),
        Some(vec![topic]),
    ];
    req.initial_chunk_size = 100;
    let logs = client.get_logs_adaptive(&req).await.unwrap();
    assert_eq!(logs.len(), 0);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(*observed_spans.lock().await, vec![100, 100]);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive end-to-end test covering confirmed, reverted, pending, invalid, reorged, and batch-rejection fallback receipts"
)]
async fn get_receipts_canonical_batch_handles_mixed_outcomes_reorgs_and_batch_rejection_fallback() {
    let chain = Chain::Base;
    let tx_ok = B256::repeat_byte(0x11);
    let tx_rev = B256::repeat_byte(0x22);
    let tx_pending = B256::repeat_byte(0x33);
    let tx_bad_hash = B256::repeat_byte(0x44);
    let tx_bad_height = B256::repeat_byte(0x55);
    let first_blk_num = 21_000_000_u64;
    let second_blk_num = 21_000_001_u64;
    let first_blk_hash = hash_for_block(first_blk_num);
    let second_blk_hash = hash_for_block(second_blk_num);

    let http_posts = Arc::new(AtomicUsize::new(0));
    let batch_enabled = Arc::new(AtomicBool::new(true));
    let reorg_blk_b = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let posts_c = Arc::clone(&http_posts);
    let batch_c = Arc::clone(&batch_enabled);
    let reorg_c = Arc::clone(&reorg_blk_b);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let posts = Arc::clone(&posts_c);
            let allow_batch = Arc::clone(&batch_c);
            let reorg_b = Arc::clone(&reorg_c);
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
                let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                    return;
                };
                posts.fetch_add(1, Ordering::SeqCst);

                if req.as_array().is_some_and(|items| items.len() > 50) {
                    let response = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 15\r\nConnection: close\r\n\r\nbatch too large";
                    let _ = stream.write_all(response).await;
                    return;
                }

                let mk_receipt = |h: B256, blk_h: B256, blk_n: u64, status: &str| {
                    json!({
                        "transactionHash": h,
                        "transactionIndex": "0x0",
                        "blockHash": blk_h,
                        "blockNumber": format!("0x{blk_n:x}"),
                        "from": Address::repeat_byte(1),
                        "to": Address::repeat_byte(2),
                        "cumulativeGasUsed": "0x5208",
                        "gasUsed": "0x5208",
                        "effectiveGasPrice": "0x1",
                        "contractAddress": null,
                        "logs": [],
                        "logsBloom": format!("0x{}", "00".repeat(256)),
                        "status": status,
                        "type": "0x2"
                    })
                };

                let reply_single = |item: &Value| {
                    let id = item.get("id").cloned().unwrap_or(Value::Null);
                    let method = item.get("method").and_then(Value::as_str).unwrap_or("");
                    let params = item
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    match method {
                        "eth_getTransactionReceipt" => {
                            let req_hash = params
                                .first()
                                .and_then(Value::as_str)
                                .and_then(|s| s.parse::<B256>().ok());
                            match req_hash {
                                Some(h) if h == tx_ok => rpc_result(
                                    &id,
                                    mk_receipt(tx_ok, first_blk_hash, first_blk_num, "0x1"),
                                ),
                                Some(h) if h == tx_rev => rpc_result(
                                    &id,
                                    mk_receipt(tx_rev, second_blk_hash, second_blk_num, "0x0"),
                                ),
                                Some(h) if h == tx_bad_hash => rpc_result(
                                    &id,
                                    mk_receipt(
                                        B256::repeat_byte(0x99),
                                        first_blk_hash,
                                        first_blk_num,
                                        "0x1",
                                    ),
                                ),
                                Some(h) if h == tx_bad_height => rpc_result(
                                    &id,
                                    mk_receipt(
                                        tx_bad_height,
                                        first_blk_hash,
                                        second_blk_num,
                                        "0x1",
                                    ),
                                ),
                                _ => rpc_result(&id, Value::Null),
                            }
                        }
                        "eth_getBlockByHash" => {
                            let req_hash = params
                                .first()
                                .and_then(Value::as_str)
                                .and_then(|s| s.parse::<B256>().ok());
                            if req_hash == Some(second_blk_hash) {
                                let mut resp = indexed_block(&id, second_blk_num, 1_700_000_012);
                                set_block_field(&mut resp, "hash", json!(second_blk_hash));
                                resp
                            } else {
                                let mut resp = indexed_block(&id, first_blk_num, 1_700_000_000);
                                set_block_field(&mut resp, "hash", json!(first_blk_hash));
                                resp
                            }
                        }
                        "eth_getBlockByNumber" => {
                            let num = params
                                .first()
                                .and_then(Value::as_str)
                                .and_then(|s| parse_hex_u64(s).ok())
                                .unwrap_or(first_blk_num);
                            let mut resp =
                                indexed_block(&id, num, 1_700_000_000 + (num - first_blk_num) * 12);
                            let canonical_hash =
                                if num == second_blk_num && reorg_b.load(Ordering::SeqCst) {
                                    B256::repeat_byte(0xee)
                                } else {
                                    hash_for_block(num)
                                };
                            set_block_field(&mut resp, "hash", json!(canonical_hash));
                            resp
                        }
                        "eth_getTransactionCount" => rpc_result(&id, json!("0x9")),
                        "eth_getCode" => rpc_result(&id, json!("0x60016000")),
                        _ => rpc_error(&id, -32601, method),
                    }
                };

                let response_json = req.as_array().map_or_else(
                    || reply_single(&req),
                    |arr| {
                        if allow_batch.load(Ordering::SeqCst) {
                            Value::Array(arr.iter().map(reply_single).collect())
                        } else {
                            rpc_error(&Value::Null, -32600, "batch requests are not supported")
                        }
                    },
                );
                let response = response_json.to_string();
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
    .unwrap();
    let client = test_client(chain, url).unwrap();

    // 1. Empty slice and zero hash fail/return with zero HTTP traffic.
    assert!(
        client
            .get_receipts_canonical_batch(chain, &[])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        client
            .get_receipts_canonical_batch(chain, &[B256::ZERO])
            .await,
        Err(RpcError::InvalidReceipt { .. })
    ));
    assert_eq!(http_posts.load(Ordering::SeqCst), 0);

    // 2. All-pending batch completes in strictly 1 HTTP POST (no RTT 2 header checks).
    let pending_only = client
        .get_receipts_canonical_batch(chain, &[tx_pending, B256::repeat_byte(0x34)])
        .await
        .unwrap();
    assert_eq!(pending_only.len(), 2);
    assert!(pending_only.values().all(Option::is_none));
    assert_eq!(http_posts.load(Ordering::SeqCst), 1);

    // 3. Mixed confirmed (succeeded + reverted), missing/pending, and duplicate hash in strictly 2 HTTP POSTs.
    http_posts.store(0, Ordering::SeqCst);
    let batch = client
        .get_receipts_canonical_batch(chain, &[tx_ok, tx_rev, tx_pending, tx_ok])
        .await
        .unwrap();
    assert_eq!(http_posts.load(Ordering::SeqCst), 2);
    let ok_rec = batch.get(&tx_ok).unwrap().as_ref().unwrap();
    assert!(ok_rec.receipt.status());
    assert_eq!(ok_rec.header.block_number, first_blk_num);
    let rev_rec = batch.get(&tx_rev).unwrap().as_ref().unwrap();
    assert!(!rev_rec.receipt.status());
    assert_eq!(rev_rec.header.block_number, second_blk_num);
    assert!(batch.get(&tx_pending).unwrap().is_none());

    // An oversized array retries in two smaller POSTs and still checks both blocks.
    let mut large = vec![tx_ok, tx_rev, tx_pending, tx_ok];
    large.extend((0x80..0xc6).map(B256::repeat_byte));
    http_posts.store(0, Ordering::SeqCst);
    let split = client
        .get_receipts_canonical_batch(chain, &large)
        .await
        .unwrap();
    assert_eq!(http_posts.load(Ordering::SeqCst), 4);
    assert_eq!(split.len(), 73);
    for hash in [tx_ok, tx_rev] {
        let found = split.get(&hash).unwrap().as_ref().unwrap();
        let expected = batch.get(&hash).unwrap().as_ref().unwrap();
        assert_eq!(found.header, expected.header);
        assert_eq!(found.receipt, expected.receipt);
    }
    assert!(split.get(&tx_pending).unwrap().is_none());
    assert!(client.is_json_rpc_batch_supported(chain));

    reorg_blk_b.store(true, Ordering::SeqCst);
    assert!(matches!(
        client.get_receipts_canonical_batch(chain, &large).await,
        Err(RpcError::ReorgDetected { .. })
    ));
    reorg_blk_b.store(false, Ordering::SeqCst);
    large.push(tx_bad_hash);
    assert!(matches!(
        client.get_receipts_canonical_batch(chain, &large).await,
        Err(RpcError::InvalidReceipt { .. })
    ));

    // 4. Mismatched transaction_hash and mismatched block_number fail closed with InvalidReceipt.
    assert!(matches!(
        client
            .get_receipts_canonical_batch(chain, &[tx_ok, tx_bad_hash])
            .await,
        Err(RpcError::InvalidReceipt { .. })
    ));
    assert!(matches!(
        client
            .get_receipts_canonical_batch(chain, &[tx_ok, tx_bad_height])
            .await,
        Err(RpcError::InvalidReceipt { .. })
    ));

    // 5. Non-canonical / reorged receipt fails closed with ReorgDetected.
    reorg_blk_b.store(true, Ordering::SeqCst);
    assert!(matches!(
        client
            .get_receipts_canonical_batch(chain, &[tx_ok, tx_rev])
            .await,
        Err(RpcError::ReorgDetected { .. })
    ));
    reorg_blk_b.store(false, Ordering::SeqCst);

    // 6. Batch helpers for headers and nonces batch into 1 HTTP POST each when supported.
    http_posts.store(0, Ordering::SeqCst);
    let hdrs = client
        .fetch_headers_by_number_batch(chain, &[first_blk_num, second_blk_num, first_blk_num])
        .await
        .unwrap();
    assert_eq!(hdrs.len(), 2);
    assert_eq!(http_posts.load(Ordering::SeqCst), 1);

    let first_blk_hdr = *hdrs.get(&first_blk_num).unwrap();
    http_posts.store(0, Ordering::SeqCst);
    let counts = client
        .get_transaction_counts_pinned_batch(
            &first_blk_hdr,
            &[Address::repeat_byte(0x01), Address::repeat_byte(0x02)],
        )
        .await
        .unwrap();
    assert_eq!(counts.get(&Address::repeat_byte(0x01)), Some(&9));
    assert_eq!(counts.get(&Address::repeat_byte(0x02)), Some(&9));
    assert_eq!(http_posts.load(Ordering::SeqCst), 1);

    // 7. When upstream rejects array batching, client auto-disables batching and falls back cleanly.
    batch_enabled.store(false, Ordering::SeqCst);
    let fallback_res = client
        .get_receipts_canonical_batch(chain, &[tx_ok, tx_rev, tx_pending])
        .await
        .unwrap();
    assert!(!client.is_json_rpc_batch_supported(chain));
    assert!(
        fallback_res
            .get(&tx_ok)
            .unwrap()
            .as_ref()
            .unwrap()
            .receipt
            .status()
    );
    assert!(
        !fallback_res
            .get(&tx_rev)
            .unwrap()
            .as_ref()
            .unwrap()
            .receipt
            .status()
    );
    assert!(fallback_res.get(&tx_pending).unwrap().is_none());

    let fallback_counts = client
        .get_transaction_counts_pinned_batch(
            &first_blk_hdr,
            &[Address::repeat_byte(0x03), Address::repeat_byte(0x04)],
        )
        .await
        .unwrap();
    assert_eq!(fallback_counts.len(), 2);
}

struct BatchMockFlags {
    reject_batches: AtomicBool,
    fault_every_n: AtomicUsize,
    access_list_unsupported: AtomicBool,
    non_canonical: AtomicBool,
    http_counter: AtomicUsize,
    fault_seq: AtomicUsize,
}

impl Default for BatchMockFlags {
    fn default() -> Self {
        Self {
            reject_batches: AtomicBool::new(false),
            fault_every_n: AtomicUsize::new(0),
            access_list_unsupported: AtomicBool::new(false),
            non_canonical: AtomicBool::new(false),
            http_counter: AtomicUsize::new(0),
            fault_seq: AtomicUsize::new(0),
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "loopback JSON-RPC mock handles pinned state, access-list, and block-header methods for batch tests"
)]
fn handle_batch_mock_item(flags: &BatchMockFlags, item: &Value) -> Value {
    let id = item.get("id").cloned().unwrap_or_else(|| json!(1));
    let method = item.get("method").and_then(Value::as_str).unwrap_or("");
    let params = item
        .get("params")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if flags.non_canonical.load(Ordering::Acquire) {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32000, "message": "block is not canonical"}
        });
    }
    let f_n = flags.fault_every_n.load(Ordering::Acquire);
    if f_n > 0 && flags.fault_seq.fetch_add(1, Ordering::Relaxed) % f_n == (f_n - 1) {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32000, "message": "header not found"}
        });
    }
    match method {
        "eth_getBalance" => {
            let addr = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let last = u64::from(addr.as_slice().last().copied().unwrap_or(0));
            json!({"jsonrpc": "2.0", "id": id, "result": format!("{:#x}", last * 100)})
        }
        "eth_getCode" => {
            json!({"jsonrpc": "2.0", "id": id, "result": "0x60016000f3"})
        }
        "eth_getTransactionCount" => {
            let addr = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let last = u64::from(addr.as_slice().last().copied().unwrap_or(0));
            json!({"jsonrpc": "2.0", "id": id, "result": format!("{last:#x}")})
        }
        "eth_getStorageAt" => {
            let slot_str = params.get(1).and_then(Value::as_str).unwrap_or("0x0");
            let slot =
                U256::from_str_radix(slot_str.trim_start_matches("0x"), 16).unwrap_or(U256::ZERO);
            let word = B256::from(slot.saturating_add(U256::from(7u64)));
            json!({"jsonrpc": "2.0", "id": id, "result": format!("{word:#x}")})
        }
        "eth_createAccessList" => {
            if flags.access_list_unsupported.load(Ordering::Acquire) {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32601, "message": "method not found"}
                });
            }
            let to = params
                .first()
                .and_then(|v| v.get("to"))
                .and_then(Value::as_str)
                .unwrap_or("0x0000000000000000000000000000000000000000");
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "accessList": [{
                        "address": to,
                        "storageKeys": [format!("{:#x}", B256::with_last_byte(9))]
                    }],
                    "gasUsed": "0x5208"
                }
            })
        }
        "eth_getBlockByNumber" => {
            let num_str = params.first().and_then(Value::as_str).unwrap_or("0x0");
            let num = u64::from_str_radix(num_str.trim_start_matches("0x"), 16).unwrap_or(0);
            let hash = B256::from(U256::from(num));
            let parent = B256::from(U256::from(num.saturating_sub(1)));
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "number": format!("{num:#x}"),
                    "hash": format!("{hash:#x}"),
                    "parentHash": format!("{parent:#x}"),
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": format!("{:#x}", B256::repeat_byte(0x33)),
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x0000000000000000000000000000000000000000",
                    "mixHash": format!("{:#x}", B256::repeat_byte(0x44)),
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x0",
                    "timestamp": "0x67000000",
                    "baseFeePerGas": "0x3b9aca00",
                    "transactions": [],
                    "uncles": []
                }
            })
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": "method not found"}
        }),
    }
}

async fn spawn_batch_capable_mock(flags: Arc<BatchMockFlags>) -> Result<Url, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind loopback failed: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local addr failed: {e}"))?
        .port();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let flags = Arc::clone(&flags);
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                loop {
                    let mut content_len = 0usize;
                    let mut line = String::new();
                    let mut got_headers = false;
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                if line == "\r\n" || line == "\n" {
                                    break;
                                }
                                got_headers = true;
                                if let Some(v) =
                                    line.to_ascii_lowercase().strip_prefix("content-length:")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if !got_headers {
                        return;
                    }
                    let mut body = vec![0u8; content_len];
                    if reader.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    flags.http_counter.fetch_add(1, Ordering::Relaxed);
                    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let resp_val = match parsed {
                        Value::Array(_) if flags.reject_batches.load(Ordering::Acquire) => json!({
                            "jsonrpc": "2.0",
                            "id": null,
                            "error": {"code": -32600, "message": "batch requests disabled"}
                        }),
                        Value::Array(items) => Value::Array(
                            items
                                .iter()
                                .map(|item| handle_batch_mock_item(&flags, item))
                                .collect(),
                        ),
                        single => handle_batch_mock_item(&flags, &single),
                    };
                    let Ok(resp_bytes) = serde_json::to_vec(&resp_val) else {
                        return;
                    };
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        resp_bytes.len()
                    );
                    let mut frame = Vec::with_capacity(header.len() + resp_bytes.len());
                    frame.extend_from_slice(header.as_bytes());
                    frame.extend_from_slice(&resp_bytes);
                    if write_half.write_all(&frame).await.is_err()
                        || write_half.flush().await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });

    Url::parse(&format!("http://127.0.0.1:{port}/main/evm/1"))
        .map_err(|e| format!("url parse failed: {e}"))
}

#[tokio::test]
async fn nonce_http_413_splits_once_without_disabling_smaller_batches() {
    let chain = Chain::EthereumMainnet;
    let header = gas_quote_header(chain);
    let state = Arc::new(BatchFaultServerState::new());
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();

    // Both halves fit, one half fits, neither fits, then a normal smaller batch.
    for (len, limit, posts) in [(100, 50, 3), (99, 49, 53), (4, 1, 7), (48, 50, 1)] {
        state.reset_counters();
        state.max_batch_items.store(limit, Ordering::SeqCst);
        let addresses: Vec<_> = (1..=len).map(numbered_address).collect();
        let got = client
            .get_transaction_counts_pinned_batch(&header, &addresses)
            .await
            .unwrap();
        assert_eq!(got.len(), addresses.len());
        assert!(addresses.iter().all(|addr| got.get(addr) == Some(&42)));
        assert_eq!(state.nonce_items.load(Ordering::SeqCst), addresses.len());
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts);
        assert!(client.is_json_rpc_batch_supported(chain));
    }

    state.force_non_canonical.store(true, Ordering::SeqCst);
    let addresses: Vec<_> = (1..=100).map(numbered_address).collect();
    assert!(matches!(
        client
            .get_transaction_counts_pinned_batch(&header, &addresses)
            .await,
        Err(RpcError::ReorgDetected { .. })
    ));
}

#[tokio::test]
async fn prefetch_http_413_keeps_later_nonce_reads_batched() {
    let chain = Chain::EthereumMainnet;
    let state = Arc::new(BatchFaultServerState::new());
    state.max_batch_items.store(50, Ordering::SeqCst);
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = gas_quote_header(chain);
    let accounts: Vec<_> = (1..=48).map(numbered_address).collect();
    let storage: Vec<_> = (1_u64..=51)
        .map(|slot| (numbered_address(1), U256::from(slot)))
        .collect();

    let before = client
        .get_transaction_counts_pinned_batch(&header, &accounts)
        .await
        .unwrap();
    assert_eq!(before.len(), 48);
    assert_eq!(state.nonce_items.load(Ordering::SeqCst), 48);
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 1);

    state.reset_counters();
    let batch = client
        .prefetch_accounts_and_storage_pinned(&header, &[], &storage)
        .await
        .unwrap();
    assert_eq!(batch.storage.len(), storage.len());
    assert!(
        storage
            .iter()
            .all(|key| batch.storage.get(key) == Some(&B256::repeat_byte(0x5a)))
    );
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 52);

    state.reset_counters();
    let after = client
        .get_transaction_counts_pinned_batch(&header, &accounts)
        .await
        .unwrap();
    assert_eq!(after, before);
    assert_eq!(state.nonce_items.load(Ordering::SeqCst), 48);
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 1);
    assert!(client.is_json_rpc_batch_supported(chain));
}

#[tokio::test]
async fn prefetch_reduces_large_storage_arrays_once_preserving_pins_keys_and_order() {
    let chain = Chain::EthereumMainnet;
    let header = gas_quote_header(chain);
    let mut storage: Vec<_> = (1_u16..=2)
        .flat_map(|a| (0_u64..256).map(move |s| (numbered_address(a), U256::from(s))))
        .collect();
    storage.reverse();
    storage.push((numbered_address(1), U256::ZERO));
    for (cap, posts) in [
        (256, 2), // Clean path stays at full width.
        (50, 18), // Two HTTP 413s and sixteen 32-call arrays.
        (32, 18),
        (16, 522), // Stop after the first wave of eight rejections, then 512 singles.
    ] {
        let state = Arc::new(BatchFaultServerState {
            max_batch_items: AtomicUsize::new(cap),
            storage_errors: Some(BTreeMap::new()),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let batch = client
            .prefetch_accounts_and_storage_pinned(&header, &[], &storage)
            .await
            .unwrap();
        assert_eq!(batch.storage.len(), 512);
        for &(addr, slot) in &storage {
            assert_eq!(
                batch.storage.get(&(addr, slot)),
                Some(&(addr.into_word() ^ B256::from(slot)))
            );
        }
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts, "cap {cap}");
        assert!(client.is_json_rpc_batch_supported(chain));
    }
}

#[tokio::test]
async fn prefetch_reduces_mixed_arrays_without_replaying_accepted_reads() {
    let chain = Chain::EthereumMainnet;
    let header = gas_quote_header(chain);
    let accounts = [
        numbered_address(1),
        numbered_address(2),
        numbered_address(1),
    ];
    let slots: Vec<_> = (0_u64..514)
        .map(|s| (numbered_address(1), U256::from(s)))
        .collect();

    for (cap, posts) in [
        (256, 3),  // Two full arrays and one tail.
        (50, 19),  // Only the mixed and storage arrays need smaller requests.
        (16, 523), // The tail succeeds. Eight refusals, then 512 singles.
    ] {
        let state = Arc::new(BatchFaultServerState {
            max_batch_items: AtomicUsize::new(cap),
            storage_errors: Some(BTreeMap::new()),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let batch = client
            .prefetch_accounts_and_storage_pinned(&header, &accounts, &slots)
            .await
            .unwrap();

        assert_eq!(batch.accounts.len(), 2);
        for i in [1_u8, 2] {
            assert_eq!(
                batch.accounts.get(&numbered_address(u16::from(i))),
                Some(&(U256::from(0x1234), Bytes::from(vec![0x60, 0x80, 0, i]), 42))
            );
        }
        assert_eq!(batch.storage.len(), slots.len());
        for &(addr, slot) in &slots {
            assert_eq!(
                batch.storage.get(&(addr, slot)),
                Some(&(addr.into_word() ^ B256::from(slot)))
            );
        }
        assert_eq!(state.nonce_items.load(Ordering::SeqCst), 2);
        assert_eq!(state.code_items.load(Ordering::SeqCst), 2);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts, "cap {cap}");
        assert!(client.is_json_rpc_batch_supported(chain));
    }
}

#[tokio::test]
async fn prefetch_reduced_arrays_keep_first_terminal_error_unless_a_reorg_wins() {
    let chain = Chain::EthereumMainnet;
    let header = gas_quote_header(chain);
    let storage: Vec<_> = (1_u64..=64)
        .map(|s| (numbered_address(1), U256::from(s)))
        .collect();
    for (last, reorg) in [
        ("right failed", false),
        ("batch rejected: block is not canonical", true),
    ] {
        let state = Arc::new(BatchFaultServerState {
            max_batch_items: AtomicUsize::new(50),
            storage_errors: Some(BTreeMap::from([
                (U256::from(1), "batch unsupported"),
                (U256::from(2), "execution reverted: payload too large"),
                (U256::from(3), "left failed"),
                (U256::from(64), last),
            ])),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let err = client
            .prefetch_accounts_and_storage_pinned(&header, &[], &storage)
            .await
            .unwrap_err();
        if reorg {
            assert!(
                matches!(err, RpcError::ReorgDetected { expected, .. } if expected == header.block_hash)
            );
        } else {
            assert!(
                matches!(err, RpcError::RpcCallFailed { method: "eth_getStorageAt", detail, .. }
                if detail.contains("execution reverted: payload too large"))
            );
        }
        assert!(client.is_json_rpc_batch_supported(chain));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 3);
    }
}

#[tokio::test]
async fn prefetch_reduced_arrays_share_the_original_lag_budget() {
    let chain = Chain::EthereumMainnet;
    let header = gas_quote_header(chain);
    let storage: Vec<_> = (1_u64..=64)
        .map(|s| (numbered_address(1), U256::from(s)))
        .collect();
    for (hint, posts) in [
        (None, 5), // One rejection, two children, two retries for the lagging slot.
        (Some((-32005, "payload too large")), 7), // Two failed items per child need singles.
    ] {
        let state = Arc::new(BatchFaultServerState {
            max_batch_items: AtomicUsize::new(50),
            prefetch_item_limit: hint,
            storage_errors: hint
                .is_none()
                .then(|| BTreeMap::from([(U256::from(1), "header not found")])),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let result = client
            .prefetch_accounts_and_storage_pinned(&header, &[], &storage)
            .await;
        if hint.is_some() {
            assert_eq!(result.unwrap().storage.len(), storage.len());
        } else {
            assert!(
                matches!(result, Err(RpcError::RpcCallFailed { detail, .. }) if detail.contains("header not found"))
            );
        }
        assert!(client.is_json_rpc_batch_supported(chain));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts);
    }
}

#[tokio::test]
async fn prefetch_cancellation_drops_queued_storage_and_a_lost_reply_fails_closed() {
    let chain = Chain::EthereumMainnet;
    let header = gas_quote_header(chain);
    let storage: Vec<_> = (1_u64..=512)
        .map(|s| (numbered_address(1), U256::from(s)))
        .collect();
    let state = Arc::new(BatchFaultServerState::gated_code(50));
    let gate = state.code_gate.as_ref().unwrap();
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut prefetch =
            Box::pin(client.prefetch_accounts_and_storage_pinned(&header, &[], &storage));
        let blocked = tokio::select! {
            _ = &mut prefetch => false,
            arrived = gate.arrived.acquire_many(8) => arrived.is_ok(),
        };
        assert!(blocked);
        drop(prefetch);
        assert_eq!(gate.peak.load(Ordering::SeqCst), 8);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 10);
        gate.resume.add_permits(8);
        while gate.active.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
        gate.drop_once.store(true, Ordering::SeqCst);
        let short = storage.get(..64).unwrap();
        let result = client
            .prefetch_accounts_and_storage_pinned(&header, &[], short)
            .await;
        assert!(matches!(result, Err(RpcError::RpcCallFailed { .. })));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 13);
        assert!(client.is_json_rpc_batch_supported(chain));
        assert_eq!(
            client
                .prefetch_accounts_and_storage_pinned(&header, &[], short)
                .await
                .unwrap()
                .storage
                .len(),
            64
        );
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 16);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn prefetch_item_limit_preserves_partial_results_and_pending_retries() {
    let chain = Chain::EthereumMainnet;
    let header = gas_quote_header(chain);
    let address = numbered_address(1);
    for limit in [
        (-32005, "payload too large"),
        (-32600, "max batch size exceeded"),
    ] {
        let state = Arc::new(BatchFaultServerState {
            prefetch_item_limit: Some(limit),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let slot = (address, U256::ZERO);
        let batch = client
            .prefetch_accounts_and_storage_pinned(&header, &[address], &[slot])
            .await
            .unwrap();
        // Keep the balance, retry the lagging code and recover the nonce and remaining storage.
        assert_eq!(
            batch.accounts.get(&address),
            Some(&(
                U256::from(0x1234),
                Bytes::from_static(&[0x60, 0x80, 0, 1]),
                42
            ))
        );
        assert_eq!(batch.storage.get(&slot), Some(&B256::repeat_byte(0x5a)));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 4);
        assert!(client.is_json_rpc_batch_supported(chain));
    }
}

#[tokio::test]
async fn prefetch_disables_batching_only_on_unsupported_arrays() {
    let chain = Chain::EthereumMainnet;
    let state = Arc::new(BatchFaultServerState::new());
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = gas_quote_header(chain);
    let accounts = [numbered_address(1)];

    state.set_fault(FaultScript::Http502Once, 1);
    let err = client
        .prefetch_accounts_and_storage_pinned(&header, &accounts, &[])
        .await
        .unwrap_err();
    assert!(matches!(err, RpcError::RpcCallFailed { .. }));
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 1);
    assert!(client.is_json_rpc_batch_supported(chain));

    state.force_non_canonical.store(true, Ordering::SeqCst);
    let err = client
        .prefetch_accounts_and_storage_pinned(&header, &accounts, &[])
        .await
        .unwrap_err();
    assert!(matches!(err, RpcError::ReorgDetected { .. }));
    assert!(client.is_json_rpc_batch_supported(chain));

    state.force_non_canonical.store(false, Ordering::SeqCst);
    state.batch_supported.store(false, Ordering::SeqCst);
    state.reset_counters();
    let batch = client
        .prefetch_accounts_and_storage_pinned(&header, &accounts, &[])
        .await
        .unwrap();
    assert_eq!(batch.accounts.len(), 1);
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 4);
    assert!(!client.is_json_rpc_batch_supported(chain));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "integration test exercises 256-call chunking, partial fault retries, access-list fallback, header batching, batch rejection, and reorg fail-closed"
)]
async fn prefetch_accounts_and_storage_chunks_at_256_retries_partial_and_falls_back() {
    let header = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 25_000_000,
        block_hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0xA9),
        state_root: B256::repeat_byte(0x33),
        timestamp: 1_800_000_000,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0x44)),
    };

    let flags = Arc::new(BatchMockFlags::default());
    let url = spawn_batch_capable_mock(Arc::clone(&flags))
        .await
        .expect("mock server");
    let client = test_client(Chain::EthereumMainnet, url).expect("client");

    // 1. 100 accounts (300 calls) + 200 storage slots = 500 calls -> 2 batches of <=256 calls.
    let accounts: Vec<Address> = (1u8..=100).map(Address::with_last_byte).collect();
    let storage: Vec<(Address, U256)> = (0u64..200)
        .map(|s| (Address::with_last_byte(1), U256::from(s)))
        .collect();
    let batch = client
        .prefetch_accounts_and_storage_pinned(&header, &accounts, &storage)
        .await
        .expect("chunked prefetch");
    assert_eq!(batch.accounts.len(), 100, "all 100 accounts prefetched");
    assert_eq!(batch.storage.len(), 200, "all 200 storage slots prefetched");
    assert_eq!(
        flags.http_counter.load(Ordering::Relaxed),
        2,
        "500 calls must pack into exactly 2 JSON-RPC batches of <=256 calls"
    );
    assert_eq!(
        batch
            .accounts
            .get(&Address::with_last_byte(42))
            .map(|(b, _, n)| (*b, *n)),
        Some((U256::from(4_200u64), 42)),
        "prefetched balance and nonce must match mock state"
    );
    assert_eq!(
        batch
            .storage
            .get(&(Address::with_last_byte(1), U256::from(10u64))),
        Some(&B256::from(U256::from(17u64))),
        "prefetched storage word must match mock state"
    );

    // 2. Partial per-item retry under 5% lagging-replica faults succeeds cleanly.
    flags.http_counter.store(0, Ordering::Relaxed);
    flags.fault_every_n.store(20, Ordering::Release);
    let batch_fault = client
        .prefetch_accounts_and_storage_pinned(
            &header,
            accounts.get(..10).unwrap_or_default(),
            storage.get(..30).unwrap_or_default(),
        )
        .await
        .expect("fault-tolerant prefetch");
    assert_eq!(batch_fault.accounts.len(), 10, "10 accounts recovered");
    assert_eq!(batch_fault.storage.len(), 30, "30 slots recovered");
    assert!(
        flags.http_counter.load(Ordering::Relaxed) <= 3,
        "partial retry must keep HTTP batches bounded"
    );
    flags.fault_every_n.store(0, Ordering::Release);

    // 3. `create_access_lists_pinned_batch` works cleanly, then auto-disables on -32601.
    let tx_reqs: Vec<TransactionRequest> = [1u8, 2, 3]
        .into_iter()
        .map(|b| {
            TransactionRequest::default()
                .to(Address::with_last_byte(b))
                .input(TransactionInput::new(
                    Bytes::from_static(&[0x12, 0x34]).into(),
                ))
        })
        .collect();
    let lists = client
        .create_access_lists_pinned_batch(&header, &tx_reqs)
        .await
        .expect("access list batch");
    assert_eq!(lists.len(), 3, "1:1 access list count");
    assert!(
        lists.iter().all(Option::is_some),
        "all advisory access lists resolved"
    );

    flags.access_list_unsupported.store(true, Ordering::Release);
    let lists_unsup = client
        .create_access_lists_pinned_batch(&header, &tx_reqs)
        .await
        .expect("unsupported access list degrades cleanly");
    assert!(
        lists_unsup.iter().all(Option::is_none),
        "unsupported access list returns None"
    );
    assert!(
        !client.is_access_list_supported(Chain::EthereumMainnet),
        "access list auto-disables after -32601"
    );

    // 4. `fetch_headers_by_range_batch` fetches 64 headers in 1 batch and handles batch rejection.
    flags.http_counter.store(0, Ordering::Relaxed);
    let hdrs = client
        .fetch_headers_by_range_batch(Chain::EthereumMainnet, 100..=163)
        .await
        .expect("header batch");
    assert_eq!(hdrs.len(), 64, "all 64 headers fetched");
    assert_eq!(
        flags.http_counter.load(Ordering::Relaxed),
        1,
        "64 headers fit in 1 JSON-RPC batch"
    );

    flags.reject_batches.store(true, Ordering::Release);
    let hdrs_fb = client
        .fetch_headers_by_range_batch(Chain::EthereumMainnet, 200..=204)
        .await
        .expect("single-read header fallback");
    assert_eq!(hdrs_fb.len(), 5, "all 5 fallback headers fetched");
    assert!(
        !client.is_json_rpc_batch_supported(Chain::EthereumMainnet),
        "batch rejection disables JSON-RPC batching"
    );

    // 5. Non-canonical error fails closed with ReorgDetected.
    flags.non_canonical.store(true, Ordering::Release);
    let err = client
        .prefetch_accounts_and_storage_pinned(&header, &[Address::with_last_byte(1)], &[])
        .await
        .expect_err("non-canonical read must fail closed");
    assert!(
        matches!(err, RpcError::ReorgDetected { .. }),
        "expected ReorgDetected, got {err:?}"
    );
}

fn extract_yaml_string_lists(content: &str, key: &str) -> Vec<Vec<String>> {
    let mut blocks = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut idx = 0usize;
    while let Some(&line) = lines.get(idx) {
        let trimmed = line.trim();
        if trimmed == format!("{key}:") {
            let key_indent = line.len().saturating_sub(line.trim_start().len());
            let mut items = Vec::new();
            idx = idx.saturating_add(1);
            while let Some(&next_line) = lines.get(idx) {
                let next_trimmed = next_line.trim();
                if next_trimmed.is_empty() || next_trimmed.starts_with('#') {
                    idx = idx.saturating_add(1);
                    continue;
                }
                let next_indent = next_line.len().saturating_sub(next_line.trim_start().len());
                if next_indent <= key_indent {
                    break;
                }
                if let Some(rest) = next_trimmed.strip_prefix("- ") {
                    let val = rest.trim().trim_matches('"').trim_matches('\'').to_owned();
                    items.push(val);
                }
                idx = idx.saturating_add(1);
            }
            blocks.push(items);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    blocks
}

#[test]
fn deployed_erpc_configs_allow_eth_create_access_list_under_default_deny() {
    const SAFE_EXACT_METHODS: &[&str] = &[
        "eth_blockNumber",
        "eth_call",
        "eth_chainId",
        "eth_createAccessList",
        "eth_estimateGas",
        "eth_feeHistory",
        "eth_gasPrice",
        "eth_getBalance",
        "eth_getBlockByHash",
        "eth_getBlockByNumber",
        "eth_getBlockReceipts",
        "eth_getCode",
        "eth_getLogs",
        "eth_getProof",
        "eth_getStorageAt",
        "eth_getTransactionByHash",
        "eth_getTransactionCount",
        "eth_getTransactionReceipt",
        "eth_maxPriorityFeePerGas",
        "eth_sendRawTransaction",
        "net_version",
        "web3_clientVersion",
    ];
    const REQUIRED_IGNORED: &[&str] = &[
        "*",
        "eth_sendTransaction",
        "eth_sign*",
        "personal_*",
        "debug_*",
        "admin_*",
    ];

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let safe_set: BTreeSet<&str> = SAFE_EXACT_METHODS.iter().copied().collect();

    for (rel_path, expected_blocks) in [
        ("infra/erpc/erpc.yaml", 1usize),
        ("infra/k8s/base/03-erpc.yaml", 1usize),
        ("infra/helm/hpm-stack/templates/erpc.yaml", 1usize),
        ("infra/docker/reth/erpc-fork-lab.yaml", 2usize),
        ("infra/docker/reth/erpc-minimal-l1.yaml", 2usize),
    ] {
        let full_path = repo_root.join(rel_path);
        let raw = std::fs::read_to_string(&full_path).expect("deployed eRPC config readable");

        let allow_blocks = extract_yaml_string_lists(&raw, "allowMethods");
        let ignore_blocks = extract_yaml_string_lists(&raw, "ignoreMethods");
        assert_eq!(
            allow_blocks.len(),
            expected_blocks,
            "{rel_path}: unexpected allowMethods block count"
        );
        assert_eq!(
            ignore_blocks.len(),
            expected_blocks,
            "{rel_path}: unexpected ignoreMethods block count"
        );

        for (block_idx, allowed) in allow_blocks.iter().enumerate() {
            assert!(
                allowed.iter().any(|m| m == "eth_createAccessList"),
                "{rel_path} allowMethods[{block_idx}] must include read-only eth_createAccessList"
            );
            for method in allowed {
                assert!(
                    !method.is_empty()
                        && method
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                    "{rel_path} allowMethods[{block_idx}] contains non-literal entry {method:?}"
                );
                assert!(
                    safe_set.contains(method.as_str()),
                    "{rel_path} allowMethods[{block_idx}] contains unexpected method {method:?}"
                );
            }
        }

        for (block_idx, ignored) in ignore_blocks.iter().enumerate() {
            for &required in REQUIRED_IGNORED {
                assert!(
                    ignored.iter().any(|m| m == required),
                    "{rel_path} ignoreMethods[{block_idx}] missing required deny entry {required:?}"
                );
            }
            for entry in ignored {
                assert!(
                    !entry.starts_with('!'),
                    "{rel_path} ignoreMethods[{block_idx}] forbids negated entry {entry:?}"
                );
            }
        }
    }
}

mod live_headers;

#[derive(Default)]
struct LiveWire {
    edit: Option<fn(&mut Value)>,
    drop_when: Option<fn(&Value, usize) -> bool>,
    throttle_singles: AtomicUsize,
    dropped: AtomicUsize,
    status: Option<&'static str>,
    delay: std::time::Duration,
    items: AtomicUsize,
    batches: AtomicUsize,
    invalid: AtomicUsize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultScript {
    None,
    DropSocketOnce,
    Http502Once,
    Http503Once,
    Http504Once,
    Http429Once,
}

// Hold accepted code or storage requests open so concurrency and cancellation can be
// tested without depending on how quickly the loopback server responds.
struct CodeReplyGate {
    hold_first: Option<Address>,
    batch_reply: Option<(u16, &'static str)>,
    drop_once: AtomicBool,
    arrived: Semaphore,
    resume: Semaphore,
    active: AtomicUsize,
    peak: AtomicUsize,
}

impl CodeReplyGate {
    async fn finish_connection(&self, req: &Value, stream: &mut tokio::net::TcpStream) -> bool {
        let first = req
            .as_array()
            .and_then(|items| items.first())
            .unwrap_or(req);
        if !matches!(
            first.get("method").and_then(Value::as_str),
            Some("eth_getCode" | "eth_getStorageAt")
        ) || self.hold_first.is_some_and(|target| {
            first
                .pointer("/params/0")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                != Some(target)
        }) {
            return false;
        }
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        self.arrived.add_permits(1);
        let _permit = self.resume.acquire().await;
        self.active.fetch_sub(1, Ordering::SeqCst);
        if let Some((status, body)) = self.batch_reply
            && req.is_array()
        {
            let body = body
                .replace(
                    "FIRST",
                    &first.get("id").unwrap_or(&Value::Null).to_string(),
                )
                .replace(
                    "SECOND",
                    &req.pointer("/1/id").unwrap_or(&Value::Null).to_string(),
                );
            let reply = format!(
                "HTTP/1.1 {status} Rejected\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
            return true;
        }
        self.drop_once.swap(false, Ordering::SeqCst)
    }
}

enum CheckedLogScript {
    DropFirstArray(AtomicBool),
    MixedReorg,
    OmitIds(usize),
    MalformedPair(&'static str),
    RetryHintsWithData,
    TruncatedProbe(&'static str, AtomicBool),
    Dense(DenseReply),
    DensityShift { dense_first: bool },
}

#[derive(Clone, Copy)]
enum DenseReply {
    Valid,
    Large,
    Shuffled,
    MissingId,
    ProtocolError(&'static str),
    ShortTransactionHash,
    WrongHeight,
}

fn checked_log_rows(state: &BatchFaultServerState) -> Value {
    let last = match state.checked_logs {
        Some(CheckedLogScript::DensityShift { .. }) => 221,
        _ => 150,
    };
    let mut rows: Vec<_> = (100..=last)
        .map(|height| mock_log(height, hash_for_block(height)))
        .collect();
    rows.push(mock_log(120, hash_for_block(120)));
    Value::Array(rows)
}

impl CheckedLogScript {
    fn drop_request(&self, req: &Value, skip_cache: Option<&str>) -> bool {
        if req.is_array()
            || req.get("method").and_then(Value::as_str) == Some("eth_getBlockByNumber")
        {
            assert_eq!(
                skip_cache,
                Some("true"),
                "log verification must read live headers"
            );
        }
        req.is_array()
            && matches!(self, Self::DropFirstArray(armed) if armed.swap(false, Ordering::SeqCst))
    }
}

fn reply_batch_item_at(state: &BatchFaultServerState, index: usize, item: &Value) -> Value {
    let id = item.get("id").unwrap_or(&Value::Null);
    if let Some(CheckedLogScript::OmitIds(count)) = state.checked_logs
        && index < count
    {
        return rpc_result(&Value::Null, Value::Null);
    }
    if let Some(CheckedLogScript::MalformedPair(message)) = state.checked_logs
        && index < 2
    {
        return rpc_result(id, json!({ "error": message }));
    }
    if matches!(
        state.checked_logs,
        Some(CheckedLogScript::RetryHintsWithData)
    ) && index < 4
    {
        let (code, message, hint) = match index {
            0 => (-32005, "try again", "batch disabled"),
            1 => (-32000, "ReSpOnSe Too Large", "batch disabled"),
            2 => (-32000, "batch disabled", "Max Batch Size"),
            _ => (-32000, "try again", "RaTe-LiMiT"),
        };
        return json!({
            "jsonrpc": "2.0", "id": id,
            "error": {"code": code, "message": message,
                "data": {"context": "ab".repeat(4096), "hint": hint}},
        });
    }
    if matches!(state.checked_logs, Some(CheckedLogScript::MixedReorg)) {
        if index == 0 {
            return rpc_error(id, -32005, "payload too large");
        }
        if index == 1 {
            let mut orphan = reply_batch_fault_item(state, item, RequestShape::Batch);
            set_block_field(&mut orphan, "hash", json!(B256::repeat_byte(0xee)));
            return orphan;
        }
    }
    if let Some(CheckedLogScript::DensityShift { dense_first }) = state.checked_logs {
        let mut response = reply_batch_fault_item(state, item, RequestShape::Batch);
        let Some(height) = item
            .pointer("/params/0")
            .and_then(Value::as_str)
            .and_then(|number| parse_hex_u64(number).ok())
        else {
            return rpc_error(id, -32602, "invalid density probe height");
        };
        if (height < 124) == dense_first {
            let hashes = vec![json!(B256::repeat_byte(0x78)); 3_000];
            set_block_field(&mut response, "transactions", Value::Array(hashes));
        }
        return response;
    }
    if let Some(CheckedLogScript::Dense(reply)) = state.checked_logs {
        let mut response = reply_batch_fault_item(state, item, RequestShape::Batch);
        let count = if matches!(reply, DenseReply::Large) {
            3_000
        } else {
            700
        };
        let mut hashes = vec![json!(B256::repeat_byte(0x78)); count];
        // Block 125 is in the second array, after a successful live probe.
        if item.pointer("/params/0").and_then(Value::as_str) == Some("0x7d") {
            match reply {
                DenseReply::Valid | DenseReply::Large | DenseReply::Shuffled => {}
                DenseReply::ProtocolError(reason) => {
                    return json!({
                        "jsonrpc": "2.0", "id": id,
                        "error": {"code": -32003, "message": "invalid block selector",
                            "data": {"reason": reason}},
                    });
                }
                DenseReply::MissingId => return rpc_result(&Value::Null, Value::Null),
                DenseReply::ShortTransactionHash => hashes.push(json!("0x00")),
                DenseReply::WrongHeight => {
                    // The block hash still matches the log at the requested height.
                    set_block_field(&mut response, "number", json!("0x7e"));
                }
            }
        }
        set_block_field(&mut response, "transactions", Value::Array(hashes));
        return response;
    }
    match (state.prefetch_item_limit, index) {
        (Some(_), 1) => rpc_error(id, -32000, "header not found"),
        (Some((code, message)), 2) => rpc_error(id, code, message),
        _ => reply_batch_fault_item(state, item, RequestShape::Batch),
    }
}

struct BatchFaultServerState {
    checked_logs: Option<CheckedLogScript>,
    live: LiveWire,
    batch_supported: AtomicBool,
    max_batch_items: AtomicUsize,
    prefetch_item_limit: Option<(i64, &'static str)>,
    storage_errors: Option<BTreeMap<U256, &'static str>>,
    http_posts: AtomicUsize,
    nonce_items: AtomicUsize,
    code_items: AtomicUsize,
    code_gate: Option<CodeReplyGate>,
    header_items: AtomicUsize,
    code_errors: BTreeMap<Address, &'static str>,
    code_errors_in_batches_only: bool,
    reorg_code_addr: Address,
    missing_block: u64,
    mismatch_block: u64,
    fault_kind: AtomicUsize,
    fault_remaining: AtomicUsize,
    force_non_canonical: AtomicBool,
    revert_calls: AtomicBool,
}

impl BatchFaultServerState {
    fn new() -> Self {
        Self {
            checked_logs: None,
            live: LiveWire::default(),
            batch_supported: AtomicBool::new(true),
            max_batch_items: AtomicUsize::new(usize::MAX),
            prefetch_item_limit: None,
            storage_errors: None,
            http_posts: AtomicUsize::new(0),
            nonce_items: AtomicUsize::new(0),
            code_items: AtomicUsize::new(0),
            code_gate: None,
            header_items: AtomicUsize::new(0),
            code_errors: BTreeMap::new(),
            code_errors_in_batches_only: false,
            reorg_code_addr: Address::repeat_byte(0xfb),
            missing_block: u64::MAX,
            mismatch_block: u64::MAX,
            fault_kind: AtomicUsize::new(0),
            fault_remaining: AtomicUsize::new(0),
            force_non_canonical: AtomicBool::new(false),
            revert_calls: AtomicBool::new(false),
        }
    }

    fn gated_code(cap: usize) -> Self {
        Self {
            max_batch_items: AtomicUsize::new(cap),
            code_gate: Some(CodeReplyGate {
                hold_first: None,
                batch_reply: None,
                drop_once: AtomicBool::new(false),
                arrived: Semaphore::new(0),
                resume: Semaphore::new(0),
                active: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
            }),
            ..Self::new()
        }
    }

    fn reset_counters(&self) {
        self.http_posts.store(0, Ordering::SeqCst);
        self.nonce_items.store(0, Ordering::SeqCst);
        self.code_items.store(0, Ordering::SeqCst);
        self.header_items.store(0, Ordering::SeqCst);
    }

    fn reply_pinned_nonce(&self, id: &Value, params: &[Value]) -> Value {
        assert!(
            has_eip1898_canonical_pin(params),
            "eth_getTransactionCount MUST preserve EIP-1898 canonical blockHash pin"
        );
        self.nonce_items.fetch_add(1, Ordering::SeqCst);
        rpc_result(id, json!("0x2a"))
    }

    // Exercise response-ID matching only in the storage fixture.
    fn reply_order(&self, mut req: Value) -> Value {
        if self.storage_errors.is_some()
            && let Some(items) = req.as_array_mut()
        {
            items.reverse();
        }
        req
    }

    fn reply_pinned_storage(&self, id: &Value, params: &[Value]) -> Value {
        let [address, slot, pin] = params else {
            return rpc_error(id, -32602, "invalid storage request");
        };
        assert_eq!(
            pin.get("requireCanonical").and_then(Value::as_bool),
            Some(true),
            "eth_getStorageAt must preserve the EIP-1898 canonical pin"
        );
        let Some(errors) = &self.storage_errors else {
            return rpc_result(id, json!(B256::repeat_byte(0x5a)));
        };
        assert_eq!(
            pin.get("blockHash"),
            Some(&json!(B256::repeat_byte(0x11))),
            "wrong storage block"
        );
        let (Ok(address), Ok(slot)) = (Address::deserialize(address), U256::deserialize(slot))
        else {
            return rpc_error(id, -32602, "invalid storage key");
        };
        if let Some(message) = errors.get(&slot) {
            return rpc_error(id, -32000, message);
        }
        rpc_result(id, json!(address.into_word() ^ B256::from(slot)))
    }

    fn set_fault(&self, kind: FaultScript, count: usize) {
        let code = match kind {
            FaultScript::None => 0,
            FaultScript::DropSocketOnce => 1,
            FaultScript::Http502Once => 2,
            FaultScript::Http503Once => 3,
            FaultScript::Http504Once => 4,
            FaultScript::Http429Once => 5,
        };
        self.fault_kind.store(code, Ordering::SeqCst);
        self.fault_remaining.store(count, Ordering::SeqCst);
    }

    fn take_fault(&self) -> FaultScript {
        let code = self.fault_kind.load(Ordering::SeqCst);
        if code == 0 {
            return FaultScript::None;
        }
        loop {
            let rem = self.fault_remaining.load(Ordering::SeqCst);
            if rem == 0 {
                return FaultScript::None;
            }
            if self
                .fault_remaining
                .compare_exchange(rem, rem - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return match code {
                    1 => FaultScript::DropSocketOnce,
                    2 => FaultScript::Http502Once,
                    3 => FaultScript::Http503Once,
                    4 => FaultScript::Http504Once,
                    5 => FaultScript::Http429Once,
                    _ => FaultScript::None,
                };
            }
        }
    }
}

#[derive(Clone, Copy)]
enum RequestShape {
    Single,
    Batch,
}

fn reply_batch_fault_item(
    state: &BatchFaultServerState,
    item: &Value,
    shape: RequestShape,
) -> Value {
    let id = item.get("id").cloned().unwrap_or(Value::Null);
    let method = item.get("method").and_then(Value::as_str).unwrap_or("");
    let params = item
        .get("params")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);

    if state.force_non_canonical.load(Ordering::SeqCst) && method != "eth_getBlockByNumber" {
        return rpc_error(&id, -32000, "block is not canonical");
    }

    match method {
        "eth_getBlockByNumber" => {
            state.header_items.fetch_add(1, Ordering::SeqCst);
            let selector = params.first().and_then(Value::as_str).unwrap_or("latest");
            let num = if selector == "latest" {
                21_000_000
            } else {
                parse_hex_u64(selector).unwrap_or(21_000_000)
            };
            if num == state.missing_block {
                return rpc_result(&id, Value::Null);
            }
            let reported_num = if num == state.mismatch_block {
                num.saturating_add(1)
            } else {
                num
            };
            let mut resp = indexed_block(&id, reported_num, 1_700_000_000 + reported_num * 12);
            set_block_field(&mut resp, "hash", json!(hash_for_block(reported_num)));
            set_block_field(
                &mut resp,
                "parentHash",
                json!(hash_for_block(reported_num.saturating_sub(1))),
            );
            resp
        }
        "eth_getCode" => {
            assert!(
                has_eip1898_canonical_pin(params),
                "batched eth_getCode MUST preserve EIP-1898 canonical blockHash pin"
            );
            state.code_items.fetch_add(1, Ordering::SeqCst);
            let Some(addr) = params
                .first()
                .and_then(Value::as_str)
                .and_then(|raw| raw.parse::<Address>().ok())
            else {
                return rpc_error(&id, -32602, "missing address param");
            };
            if (matches!(shape, RequestShape::Batch) || !state.code_errors_in_batches_only)
                && let Some(message) = state.code_errors.get(&addr)
            {
                return rpc_error(&id, -32000, message);
            }
            if addr == state.reorg_code_addr {
                return rpc_error(&id, -32000, "block is not currently canonical");
            }
            let b18 = *addr.as_slice().get(18).unwrap_or(&0);
            let b19 = *addr.as_slice().get(19).unwrap_or(&0);
            rpc_result(&id, json!(format!("0x6080{b18:02x}{b19:02x}")))
        }
        "eth_getBalance" => {
            assert!(
                has_eip1898_canonical_pin(params),
                "eth_getBalance MUST preserve EIP-1898 canonical blockHash pin"
            );
            rpc_result(&id, json!("0x1234"))
        }
        "eth_getTransactionCount" => state.reply_pinned_nonce(&id, params),
        "eth_getStorageAt" => state.reply_pinned_storage(&id, params),
        "eth_call" => {
            assert!(
                has_eip1898_canonical_pin(params),
                "eth_call MUST preserve EIP-1898 canonical blockHash pin"
            );
            if state.revert_calls.load(Ordering::SeqCst) {
                return rpc_error(&id, 3, "execution reverted: absent method");
            }
            rpc_result(
                &id,
                json!("0x000000000000000000000000000000000000000000000000000000000000002a"),
            )
        }
        "eth_getLogs" if state.checked_logs.is_some() => rpc_result(&id, checked_log_rows(state)),
        "eth_getLogs" => rpc_result(&id, json!([])),
        "eth_sendRawTransaction" => rpc_result(&id, json!(B256::repeat_byte(0xaa))),
        _ => rpc_error(&id, -32601, method),
    }
}

const fn fault_http_response(fault: FaultScript) -> Option<&'static str> {
    match fault {
        FaultScript::Http502Once => Some(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 15\r\nConnection: keep-alive\r\n\r\n502 Bad Gateway",
        ),
        FaultScript::Http503Once => Some(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 19\r\nConnection: keep-alive\r\n\r\nService Unavailable",
        ),
        FaultScript::Http504Once => Some(
            "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 15\r\nConnection: keep-alive\r\n\r\nGateway Timeout",
        ),
        FaultScript::Http429Once => Some(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 17\r\nConnection: keep-alive\r\n\r\nToo Many Requests",
        ),
        FaultScript::None | FaultScript::DropSocketOnce => None,
    }
}

fn batch_fault_http_response(
    state: &BatchFaultServerState,
    req: &Value,
    mut resp_json: Value,
) -> String {
    if let Some(CheckedLogScript::TruncatedProbe(marker, armed)) = &state.checked_logs
        && req.is_array()
        && armed.swap(false, Ordering::SeqCst)
    {
        // Complete HTTP body, incomplete JSON document.
        let body = format!(r#"[{{"jsonrpc":"2.0","id":0,"result":{{"extra":"{marker}"#);
        return format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
            body.len()
        );
    }
    if let (Some(CheckedLogScript::Dense(reply)), Some(items)) =
        (state.checked_logs.as_ref(), resp_json.as_array_mut())
    {
        if matches!(reply, DenseReply::Shuffled)
            && let Some(id) = items.first().and_then(|item| item.get("id")).cloned()
        {
            // The first reply for each ID wins, regardless of wire order.
            items.reverse();
            items.push(rpc_result(&id, Value::Null));
            items.push(rpc_result(&json!("unknown"), Value::Null));
        }
        if matches!(reply, DenseReply::ProtocolError(_))
            && items.iter().any(|item| item.get("error").is_some())
        {
            // Throttle only the array carrying the scripted JSON-RPC error.
            return LiveWire {
                status: Some("429 Too Many Requests\r\nRetry-After: 1"),
                ..LiveWire::default()
            }
            .http_response(req, resp_json);
        }
    }
    state.live.http_response(req, resp_json)
}

async fn handle_batch_fault_connection(
    stream: tokio::net::TcpStream,
    state: Arc<BatchFaultServerState>,
) {
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        let mut content_length = None;
        let mut bypass = None;
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, val)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            content_length = val.trim().parse::<usize>().ok();
                        } else if name.eq_ignore_ascii_case("x-erpc-skip-cache-read") {
                            bypass = Some(val.trim().to_owned());
                        }
                    }
                }
            }
        }
        let Some(length) = content_length else {
            return;
        };
        let mut body = vec![0_u8; length];
        if reader.read_exact(&mut body).await.is_err() {
            return;
        }
        state.http_posts.fetch_add(1, Ordering::SeqCst);

        let Ok(req) = serde_json::from_slice::<Value>(&body) else {
            return;
        };
        if state.live.edit.is_some() {
            state.live.record(&req, bypass.as_deref()).await;
            if state.live.should_drop(&req) {
                return;
            }
        }
        let fault = state.take_fault();
        if fault == FaultScript::DropSocketOnce {
            drop(reader);
            return;
        }
        if let Some(resp) = fault_http_response(fault) {
            if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                return;
            }
            continue;
        }

        if state
            .checked_logs
            .as_ref()
            .is_some_and(|script| script.drop_request(&req, bypass.as_deref()))
        {
            return;
        }
        if let Some(arr) = req.as_array()
            && state.batch_supported.load(Ordering::SeqCst)
            && arr.len() > state.max_batch_items.load(Ordering::SeqCst)
        {
            let resp = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 15\r\nConnection: keep-alive\r\n\r\nbatch too large";
            if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                return;
            }
            continue;
        }
        if let Some(gate) = &state.code_gate
            && gate.finish_connection(&req, reader.get_mut()).await
        {
            return;
        }
        let req = state.reply_order(req);
        let resp_json = req.as_array().map_or_else(
            || reply_batch_fault_item(&state, &req, RequestShape::Single),
            |arr| {
                if state.batch_supported.load(Ordering::SeqCst) {
                    Value::Array(
                        arr.iter()
                            .enumerate()
                            .map(|(index, item)| reply_batch_item_at(&state, index, item))
                            .collect(),
                    )
                } else {
                    rpc_error(&Value::Null, -32600, "batch requests are not supported")
                }
            },
        );
        let http = batch_fault_http_response(&state, &req, resp_json);
        if reader.get_mut().write_all(http.as_bytes()).await.is_err() {
            return;
        }
    }
}

async fn spawn_batch_fault_server(
    chain: Chain,
    state: Arc<BatchFaultServerState>,
) -> Result<Url, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|err| err.to_string())?;
    let port = listener.local_addr().map_err(|err| err.to_string())?.port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(handle_batch_fault_connection(stream, Arc::clone(&state)));
        }
    });
    Url::parse(&format!(
        "http://127.0.0.1:{port}/main/evm/{}",
        chain.chain_id().0
    ))
    .map_err(|err| err.to_string())
}

#[tokio::test]
async fn speculative_header_http_413_retries_only_oversized_chunks_once() {
    let chain = Chain::EthereumMainnet;
    // The final short chunk fits already. A 63-item limit rejects all four
    // smaller arrays too, leaving only the first 256 heights to fetch singly.
    for (cap, posts) in [(256, 2), (64, 6), (63, 262)] {
        let state = Arc::new(BatchFaultServerState {
            missing_block: 100,
            ..BatchFaultServerState::new()
        });
        state.max_batch_items.store(cap, Ordering::SeqCst);
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let headers = client
            .fetch_headers_by_range_batch(chain, 1..=270)
            .await
            .unwrap();
        assert_eq!(headers.len(), 269);
        assert!(!headers.contains_key(&100));
        for (number, header) in headers {
            assert_eq!(header.block_number, number);
            assert_eq!(header.block_hash, hash_for_block(number));
        }
        assert_eq!(state.header_items.load(Ordering::SeqCst), 270);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts);
        assert!(client.is_json_rpc_batch_supported(chain));
        client
            .fetch_headers_by_range_batch(chain, 1..=8)
            .await
            .unwrap();
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts + 1);
    }
}

#[tokio::test]
async fn eth_call_pinned_shares_definite_failures_only_in_flight() {
    let chain = Chain::EthereumMainnet;
    let state = Arc::new(BatchFaultServerState::new());
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    let call = || {
        client.eth_call_pinned(
            &header,
            Address::repeat_byte(0x42),
            Bytes::from_static(&[0x18, 0x16, 0x0d, 0xdd]),
        )
    };
    for (count, fault, failure) in [
        (32, FaultScript::None, &state.revert_calls),
        (32, FaultScript::None, &state.force_non_canonical),
        (32, FaultScript::DropSocketOnce, &state.revert_calls),
        (128, FaultScript::None, &state.revert_calls),
    ] {
        state.reset_counters();
        failure.store(true, Ordering::SeqCst);
        state.set_fault(fault, 1);
        let results = futures_util::future::join_all((0..count).map(|_| call())).await;
        for result in results {
            if state.force_non_canonical.load(Ordering::SeqCst) {
                assert!(
                    matches!(result, Err(RpcError::ReorgDetected { chain: c, expected, observed })
                    if c == chain && expected == header.block_hash && observed == B256::ZERO)
                );
            } else {
                assert!(
                    matches!(result, Err(RpcError::RpcCallFailed { chain: c, method: "eth_call", detail })
                    if c == chain && detail.contains("execution reverted: absent method"))
                );
            }
        }
        let posts = state.http_posts.load(Ordering::SeqCst);
        failure.store(false, Ordering::SeqCst);
        assert_eq!(
            U256::from_be_slice(&call().await.unwrap()),
            U256::from(42u64)
        );
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts + 1);
        assert_eq!(posts, 1 + usize::from(fault == FaultScript::DropSocketOnce));
    }
}

fn numbered_address(idx: u16) -> Address {
    let mut bytes = [0_u8; 20];
    let hi_lo = idx.to_be_bytes();
    if let Some(tail) = bytes.get_mut(18..20) {
        tail.copy_from_slice(&hi_lo);
    }
    Address::from(bytes)
}

#[tokio::test]
async fn get_codes_pinned_batch_bounds_split_siblings_and_retries_only_the_dropped_child() {
    let chain = Chain::EthereumMainnet;
    // (addresses, upstream cap, concurrency, peak, drop a socket, POSTs including canonicality)
    for (n, cap, limit, peak, drop_once, posts) in [
        (4, 100, 4, 1, false, 2), // clean small batch
        (2, 1, 2, 2, true, 5),    // a dropped singleton still retries while admission is open
        (4, 2, 1, 1, true, 5),
        (4, 2, 2, 2, true, 5),    // retry one child while its sibling succeeds
        (32, 2, 4, 4, false, 32), // four sibling batches from a single root must overlap
        (200, 25, 3, 3, false, 15), // two roots share the same budget
        (
            64,
            1,
            usize::MAX,
            hpm_rpc::MAX_CODE_BATCH_CONCURRENCY,
            false,
            128,
        ),
    ] {
        let state = Arc::new(BatchFaultServerState::gated_code(cap));
        let gate = state.code_gate.as_ref().unwrap();
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = client
            .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
            .await
            .unwrap();
        let addrs: Vec<_> = (1..=n).map(numbered_address).collect();
        state.reset_counters();

        let release = async {
            gate.arrived
                .acquire_many(u32::try_from(peak).unwrap())
                .await
                .unwrap()
                .forget();
            let follower = client.get_code_pinned_assumed_canonical(&header, numbered_address(1));
            tokio::pin!(follower);
            assert!(futures_util::poll!(&mut follower).is_pending());
            gate.drop_once.store(drop_once, Ordering::SeqCst);
            gate.resume.add_permits(peak);
            assert_eq!(follower.await.unwrap().as_ref(), &[0x60, 0x80, 0, 1]);
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(
                client.get_codes_pinned_batch(&header, &addrs, limit),
                release
            )
        })
        .await
        .expect("split recovery must fill its available slots");
        let codes = result.unwrap();
        assert_eq!(gate.peak.load(Ordering::SeqCst), peak);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts);
        assert_eq!(state.code_items.load(Ordering::SeqCst), addrs.len());
        assert!(client.is_json_rpc_batch_supported(chain));
        for idx in 1..=n {
            let [hi, lo] = idx.to_be_bytes();
            assert_eq!(
                codes.get(&numbered_address(idx)).unwrap().as_ref(),
                &[0x60, 0x80, hi, lo]
            );
        }
        let warm = client
            .get_codes_pinned_batch(&header, &addrs, limit)
            .await
            .unwrap();
        assert_eq!(warm, codes);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts + 1);
    }
}

#[tokio::test]
async fn get_codes_pinned_batch_split_propagates_errors_and_purges_successes_on_reorg() {
    let chain = Chain::EthereumMainnet;
    let [left, right, cached, bad] = [1, 2, 3, 4].map(numbered_address);
    let state = Arc::new(BatchFaultServerState {
        max_batch_items: AtomicUsize::new(2),
        code_errors: BTreeMap::from([(bad, "upstream eth_getCode execution failed")]),
        ..BatchFaultServerState::new()
    });
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();

    // The first item in the failing child is resolved before its terminal error.
    let err = client
        .get_codes_pinned_batch(&header, &[left, right, cached, bad], 2)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        RpcError::RpcCallFailed {
            method: "eth_getCode",
            ..
        }
    ));
    let hits = client.telemetry().code_cache_hits;
    client
        .get_code_pinned_assumed_canonical(&header, cached)
        .await
        .unwrap();
    assert_eq!(client.telemetry().code_cache_hits, hits + 1);
    assert!(
        client
            .get_code_pinned_assumed_canonical(&header, bad)
            .await
            .is_err()
    );

    // A reorg in a different split must evict the old hit and any new sibling successes.
    let [first, second, third] = [5, 6, 7].map(numbered_address);
    let err = client
        .get_codes_pinned_batch(&header, &[first, second, third, state.reorg_code_addr], 2)
        .await
        .unwrap_err();
    assert!(
        matches!(err, RpcError::ReorgDetected { expected, .. } if expected == header.block_hash)
    );
    let misses = client.telemetry().code_cache_misses;
    for addr in [cached, first, second, third] {
        client
            .get_code_pinned_assumed_canonical(&header, addr)
            .await
            .unwrap();
    }
    assert_eq!(client.telemetry().code_cache_misses, misses + 4);
}

#[tokio::test]
async fn get_codes_pinned_batch_nested_limit_does_not_retry_a_terminal_item() {
    let chain = Chain::EthereumMainnet;
    let addresses: Vec<_> = (1..=8).map(numbered_address).collect();
    for (hint, terminal) in [
        ("payload too large", "execution reverted"),
        ("batch requests are not supported", "execution reverted"),
        ("payload too large", "execution reverted: batch denied"),
        ("batch unsupported", "execution reverted: payload too large"),
        ("payload too large", "forbidden: batch rejected"),
        ("payload too large", "missing trie node in batch"),
        ("payload too large", "unsupported block parameter in batch"),
    ] {
        let state = Arc::new(BatchFaultServerState {
            max_batch_items: AtomicUsize::new(2),
            // A retry as singles would succeed and mask the original error.
            code_errors_in_batches_only: true,
            code_errors: BTreeMap::from([
                (numbered_address(7), hint),
                (numbered_address(8), terminal),
            ]),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = client
            .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
            .await
            .unwrap();
        state.reset_counters();

        let err = client
            .get_codes_pinned_batch(&header, &addresses, 1)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, RpcError::RpcCallFailed { detail, .. } if detail.contains(terminal)),
            "{hint} hid {err:?}"
        );
        // One canonical check, three HTTP 413s and four two-address replies.
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 8);
        assert_eq!(state.code_items.load(Ordering::SeqCst), 8);
        assert!(client.is_json_rpc_batch_supported(chain));

        // The first three children stay cached. Both failed flights can be claimed again.
        for idx in 1..=8 {
            let [hi, lo] = u16::to_be_bytes(idx);
            let bytes = client
                .get_code_pinned_assumed_canonical(&header, numbered_address(idx))
                .await
                .unwrap();
            assert_eq!(bytes.as_ref(), &[0x60, 0x80, hi, lo]);
        }
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 10);
    }
}

// Script the final pair after three successful leaves. The mock still answers
// singles normally, so an incorrect replay would turn a hard error into success.
async fn scripted_code_pair(
    status: u16,
    body: &'static str,
) -> Result<(Arc<BatchFaultServerState>, ErpcClient, SnapshotHeader), String> {
    let chain = Chain::EthereumMainnet;
    let mut state = BatchFaultServerState::gated_code(2);
    let gate = state.code_gate.as_mut().ok_or("missing code gate")?;
    gate.hold_first = Some(numbered_address(7));
    gate.batch_reply = Some((status, body));
    gate.resume.add_permits(1);
    let state = Arc::new(state);
    let url = spawn_batch_fault_server(chain, Arc::clone(&state)).await?;
    let client = test_client(chain, url).map_err(|err| err.to_string())?;
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .map_err(|err| err.to_string())?;
    state.reset_counters();
    Ok((state, client, header))
}

// HTTP status, gateway body and expected diagnostic for the final pair.
const CODE_BATCH_FAILURES: &[(u16, &str, &str)] = &[
    (
        400,
        "unsupported batch parameter",
        "unsupported batch parameter",
    ),
    (
        400,
        "unsupported batch method eth_getCode",
        "unsupported batch method",
    ),
    (
        400,
        "batch is not supported for this block parameter",
        "block parameter",
    ),
    (
        200,
        r#"{"id":null,"error":{"code":-32602,"message":"unsupported batch parameter: invalid block parameter"}}"#,
        "invalid block parameter",
    ),
    (
        200,
        r#"[{"id":FIRST,"error":{"code":-32600,"message":"Batch requests are disabled"}},{"id":SECOND,"error":{"code":3,"message":"execution reverted"}}]"#,
        "execution reverted",
    ),
    (
        200,
        r#"[{"id":FIRST,"error":{"code":-32600,"message":"Batch requests are disabled"}},{"id":SECOND,"error":{"code":-32000,"message":"block is not canonical"}}]"#,
        "reorg",
    ),
    (400, "execution reverted", "execution reverted"),
    (413, "execution reverted", "execution reverted"),
    (
        503,
        "execution Reverted: batch too large",
        "execution Reverted",
    ),
    (401, "batch rejected", "401"),
    (403, "batch rejected", "403"),
    (413, "execution reverted: block is not canonical", "reorg"),
    (
        200,
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":3,"message":"execution reverted"}}"#,
        "execution reverted",
    ),
    (
        200,
        r#"[{"jsonrpc":"2.0","id":999,"error":{"code":3,"message":"execution reverted"}},{"jsonrpc":"2.0","id":FIRST,"error":{"code":-32005,"message":"batch too large"}}]"#,
        "execution reverted",
    ),
    (
        413,
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"block is not canonical"}}"#,
        "reorg",
    ),
    (
        200,
        r#"[{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"block is not canonical"}},{"jsonrpc":"2.0","id":FIRST,"error":{"code":3,"message":"execution reverted"}}]"#,
        "reorg",
    ),
    (
        200,
        r#"[{"jsonrpc":"2.0","id":null,"error":{"code":3,"message":"execution reverted"}},{"jsonrpc":"2.0","id":FIRST,"error":{"code":-32000,"message":"block is not canonical"}}]"#,
        "reorg",
    ),
    (400, "batch failed: state unavailable", "state unavailable"),
    (
        403,
        r#"{"id":null,"error":{"code":-32600,"message":"access denied"}}"#,
        "access denied",
    ),
    (
        200,
        r#"[{"id":SECOND,"error":{"code":-32602,"message":"invalid block parameter"}},{"id":FIRST,"error":{"code":-32005,"message":"batch too large"}}]"#,
        "invalid block parameter",
    ),
    (
        200,
        r#"[{"id":SECOND,"error":{"code":-32000,"message":"later failure"}},{"id":null,"error":{"code":3,"message":"request failure"}},{"id":FIRST,"error":{"code":-32000,"message":"first failure"}}]"#,
        "first failure",
    ),
    (
        200,
        r#"[{"id":FIRST,"error":{"code":-32005,"message":"batch too large"}},{"error":{"code":3,"message":"batch denied"}}]"#,
        "batch denied",
    ),
    (
        200,
        r#"[{"id":FIRST,"result":"0xab"},{"id":SECOND,"result":"0xcd"},{"id":FIRST,"error":{"code":-32000,"message":"block is not canonical"}}]"#,
        "reorg",
    ),
    (
        200,
        r#"[{"id":FIRST,"result":"0xab"},{"id":FIRST,"result":"0xcd"}]"#,
        "duplicate",
    ),
    (
        200,
        r#"[{"id":"FIRST","result":"0xab"},{"id":SECOND,"result":"0xcd"}]"#,
        "unexpected",
    ),
    (
        200,
        r#"{"id":null,"error":{"code":-32005,"message":"state unavailable"}}"#,
        "state unavailable",
    ),
];

#[tokio::test]
async fn get_codes_pinned_batch_rejects_terminal_gateway_errors_before_fallback() {
    let chain = Chain::EthereumMainnet;
    let addresses: Vec<_> = (1..=8).map(numbered_address).collect();
    for &(status, body, expected) in CODE_BATCH_FAILURES {
        let (state, client, header) = scripted_code_pair(status, body).await.unwrap();
        let err = client
            .get_codes_pinned_batch(&header, &addresses, 1)
            .await
            .unwrap_err();
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 8);
        assert!(client.is_json_rpc_batch_supported(chain));
        let reorg = expected == "reorg";
        if reorg {
            assert!(
                matches!(err, RpcError::ReorgDetected { expected, .. } if expected == header.block_hash)
            );
        } else {
            assert!(
                matches!(&err, RpcError::RpcCallFailed { detail, .. } if detail.contains(expected)),
                "{err:?}"
            );
        }
        for address in &addresses {
            client
                .get_code_pinned_assumed_canonical(&header, *address)
                .await
                .unwrap();
        }
        assert_eq!(
            state.http_posts.load(Ordering::SeqCst),
            if reorg { 16 } else { 10 }
        );
    }
}

#[tokio::test]
async fn get_codes_pinned_batch_recovers_explicit_array_rejections_after_split() {
    let addresses: Vec<_> = (1..=8).map(numbered_address).collect();
    for (status, body) in [
        (400, "batch requests are disabled"),
        (400, "JSON-RPC batching is disabled"),
        (400, "batching not supported"),
        (400, "batch is not supported"),
        (400, "batch requests not allowed"),
        (400, "batches are not supported"),
        (400, "unsupported batch"),
        (400, "unsupported batch requests"),
        (
            200,
            r#"{"id":null,"error":{"code":-32600,"message":"Batch requests are disabled."}}"#,
        ),
    ] {
        let (state, client, header) = scripted_code_pair(status, body).await.unwrap();
        let codes = client
            .get_codes_pinned_batch(&header, &addresses, 1)
            .await
            .unwrap();
        assert_eq!(codes.len(), 8);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 10, "{body}");
        assert!(!client.is_json_rpc_batch_supported(header.chain));
        for index in 1_u16..=8 {
            let [hi, lo] = index.to_be_bytes();
            let code = codes.get(&numbered_address(index)).unwrap();
            assert_eq!(code.as_ref(), &[0x60, 0x80, hi, lo]);
        }
    }
}

#[tokio::test]
async fn get_codes_pinned_batch_matches_exact_ids_and_retries_only_missing_bytes() {
    let addresses: Vec<_> = (1..=8).rev().map(numbered_address).collect();
    for (body, retries, supported) in [
        (
            r#"[{"id":SECOND,"result":"0xcc"},{"id":FIRST,"result":"0xbb"}]"#,
            0,
            true,
        ),
        (r#"[{"id":SECOND,"result":"0xcc"}]"#, 1, true),
        (
            r#"[{"id":SECOND,"result":"0xcc"},{"id":FIRST,"error":{"code":429,"message":"rate limit"}}]"#,
            1,
            true,
        ),
        (
            r#"{"id":null,"error":{"code":-32005,"message":"batch too large"}}"#,
            2,
            true,
        ),
        (
            r#"{"id":null,"error":{"code":-32600,"message":"batch unsupported"}}"#,
            2,
            false,
        ),
        (
            r#"{"id":null,"error":{"code":-32601,"message":"method not found"}}"#,
            2,
            false,
        ),
    ] {
        let (state, client, header) = scripted_code_pair(200, body).await.unwrap();
        let codes = client
            .get_codes_pinned_batch(&header, &addresses, 1)
            .await
            .unwrap();
        assert_eq!(codes.len(), 8);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 8 + retries);
        assert_eq!(client.is_json_rpc_batch_supported(header.chain), supported);
        let first: &[u8] = if retries == 0 {
            &[0xbb]
        } else {
            &[0x60, 0x80, 0, 7]
        };
        let second: &[u8] = if retries < 2 {
            &[0xcc]
        } else {
            &[0x60, 0x80, 0, 8]
        };
        assert_eq!(codes.get(&numbered_address(7)).unwrap().as_ref(), first);
        assert_eq!(codes.get(&numbered_address(8)).unwrap().as_ref(), second);
    }
}

#[tokio::test]
async fn get_codes_pinned_batch_recovers_only_unresolved_items_after_a_hint() {
    let chain = Chain::EthereumMainnet;
    let [first, second, third] = [1, 2, 3].map(numbered_address);
    for (hint, supported) in [("payload too large", true), ("batch unsupported", false)] {
        let state = Arc::new(BatchFaultServerState {
            code_errors_in_batches_only: true,
            code_errors: BTreeMap::from([(first, hint)]),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = client
            .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
            .await
            .unwrap();
        state.reset_counters();
        let codes = client
            .get_codes_pinned_batch(&header, &[third, second, first], 1)
            .await
            .unwrap();
        assert_eq!(codes.len(), 3);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 3);
        assert_eq!(state.code_items.load(Ordering::SeqCst), 4);
        assert_eq!(client.is_json_rpc_batch_supported(chain), supported);
    }
}

#[tokio::test]
async fn get_codes_pinned_batch_split_prefers_reorg_then_address_order_over_arrival() {
    let chain = Chain::EthereumMainnet;
    let [first, left, right, last] = [1, 2, 3, 4].map(numbered_address);
    for (first_error, late_error, reorg_status) in [
        (None, Some("block is not canonical"), None),
        (None, Some("left failed"), None),
        (Some("payload too large"), Some("left failed"), None),
        (
            Some("batch unsupported"),
            Some("block is not canonical"),
            None,
        ),
        (None, None, None),
        (None, None, Some(400)),
        (None, None, Some(413)),
        (None, None, Some(503)),
    ] {
        let mut state = BatchFaultServerState::gated_code(2);
        let gate = state.code_gate.as_mut().unwrap();
        gate.hold_first = Some(first);
        gate.batch_reply =
            reorg_status.map(|status| (status, "batch rejected: block is not canonical"));
        state.code_errors.insert(last, "right failed");
        if let Some(message) = first_error {
            state.code_errors.insert(first, message);
        }
        if let Some(message) = late_error {
            state.code_errors.insert(left, message);
        }
        let state = Arc::new(state);
        let gate = state.code_gate.as_ref().unwrap();
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = client
            .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
            .await
            .unwrap();
        state.reset_counters();

        // The right child's first item succeeds immediately before its terminal error.
        // Hold the left reply until the client has processed that response.
        let release = async {
            gate.arrived.acquire().await.unwrap().forget();
            while client.telemetry().code_cache_misses == 0 {
                tokio::task::yield_now().await;
            }
            gate.drop_once.store(
                late_error.is_none() && reorg_status.is_none(),
                Ordering::SeqCst,
            );
            gate.resume.add_permits(1);
        };
        let addresses = [last, right, left, first];
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(
                client.get_codes_pinned_batch(&header, &addresses, 2),
                release
            )
        })
        .await
        .unwrap();
        assert_eq!(
            state.http_posts.load(Ordering::SeqCst),
            4,
            "no retry after failure"
        );
        let err = result.unwrap_err();
        assert!(client.is_json_rpc_batch_supported(chain));
        if reorg_status.is_some() || late_error == Some("block is not canonical") {
            assert!(
                matches!(err, RpcError::ReorgDetected { expected, .. } if expected == header.block_hash)
            );
            let misses = client.telemetry().code_cache_misses;
            client
                .get_code_pinned_assumed_canonical(&header, right)
                .await
                .unwrap();
            assert_eq!(client.telemetry().code_cache_misses, misses + 1);
        } else {
            let expected = late_error.unwrap_or("right failed");
            assert!(
                matches!(err, RpcError::RpcCallFailed { detail, .. } if detail.contains(expected))
            );
        }
    }
}

#[tokio::test]
async fn get_codes_pinned_batch_checks_late_singletons_without_retrying_after_failure() {
    let chain = Chain::EthereumMainnet;
    let [first, second, last] = [1, 2, 3].map(numbered_address);
    for (late_error, expected) in [
        ("header not found", "right failed"),
        ("rate limit", "right failed"),
        ("left failed", "left failed"),
        ("block is not canonical", "reorg"),
    ] {
        // The 413 splits into one single read and a two-item array. Hold the
        // single until the array has published its success and failed.
        let mut state = BatchFaultServerState::gated_code(2);
        state.code_gate.as_mut().unwrap().hold_first = Some(first);
        state.code_errors.insert(first, late_error);
        state.code_errors.insert(last, "right failed");
        let state = Arc::new(state);
        let gate = state.code_gate.as_ref().unwrap();
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = client
            .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
            .await
            .unwrap();
        state.reset_counters();

        let release = async {
            gate.arrived.acquire().await.unwrap().forget();
            // One miss at singleton dispatch, the other at array item resolution.
            while client.telemetry().code_cache_misses < 2 {
                tokio::task::yield_now().await;
            }
            gate.resume.add_permits(1);
        };
        let addresses = [last, second, first];
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(
                client.get_codes_pinned_batch(&header, &addresses, 2),
                release
            )
        })
        .await
        .unwrap();
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 4, "{late_error}");
        let err = result.unwrap_err();
        if expected == "reorg" {
            assert!(
                matches!(err, RpcError::ReorgDetected { expected, .. } if expected == header.block_hash)
            );
            client
                .get_code_pinned_assumed_canonical(&header, second)
                .await
                .unwrap();
            assert_eq!(state.http_posts.load(Ordering::SeqCst), 5);
        } else {
            assert!(
                matches!(err, RpcError::RpcCallFailed { detail, .. } if detail.contains(expected))
            );
        }
    }
}

#[tokio::test]
async fn get_codes_pinned_batch_split_stops_queued_work_and_checks_remaining_reply_items() {
    let chain = Chain::EthereumMainnet;
    let mut state = BatchFaultServerState::gated_code(2);
    for i in (1..=8).step_by(2) {
        state
            .code_errors
            .insert(numbered_address(i), "ordinary failure");
        state
            .code_errors
            .insert(numbered_address(i + 1), "block is not canonical");
    }
    let state = Arc::new(state);
    let gate = state.code_gate.as_ref().unwrap();
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    state.reset_counters();
    let addresses: Vec<_> = (1..=8).map(numbered_address).collect();
    let release = async {
        gate.arrived.acquire_many(2).await.unwrap().forget();
        gate.resume.add_permits(2);
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            client.get_codes_pinned_batch(&header, &addresses, 2),
            release
        )
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(RpcError::ReorgDetected { .. })));
    // One header, three 413s, and only two of four leaves admitted.
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn dropping_code_batch_during_split_releases_active_and_queued_flights() {
    let chain = Chain::EthereumMainnet;
    let state = Arc::new(BatchFaultServerState::gated_code(2));
    let gate = state.code_gate.as_ref().unwrap();
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();
    let addrs: Vec<_> = (1..=8).map(numbered_address).collect();
    let mut leader = Box::pin(client.get_codes_pinned_batch(&header, &addrs, 2));
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        // Two of four leaves are in flight. Attach followers before dropping the entire queue.
        let blocked = tokio::select! {
            _ = &mut leader => false,
            arrived = gate.arrived.acquire_many(2) => arrived.is_ok(),
        };
        assert!(blocked);
        let followers = futures_util::future::join_all(
            addrs
                .iter()
                .map(|&address| client.get_code_pinned_assumed_canonical(&header, address)),
        );
        tokio::pin!(followers);
        assert!(futures_util::poll!(&mut followers).is_pending());
        drop(leader);
        gate.resume.add_permits(2);
        for (idx, result) in (1_u16..=8).zip(followers.await) {
            let [hi, lo] = idx.to_be_bytes();
            assert_eq!(result.unwrap().as_ref(), &[0x60, 0x80, hi, lo]);
        }
    })
    .await
    .expect("cancelled split guards must wake every follower");
}

#[tokio::test]
async fn checked_logs_batch_only_older_heights_and_recover_live_after_disconnect() {
    let chain = Chain::Base;
    let state = Arc::new(BatchFaultServerState {
        checked_logs: Some(CheckedLogScript::DropFirstArray(AtomicBool::new(true))),
        ..BatchFaultServerState::new()
    });
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(150))
        .await
        .unwrap();
    state.reset_counters();

    let logs = client
        .get_logs_range_checked(&header, Filter::new(), 100)
        .await
        .unwrap();
    assert_eq!(logs.len(), 52);
    assert_eq!(logs.last().and_then(|log| log.block_number), Some(120));
    assert_eq!(state.header_items.load(Ordering::SeqCst), 50);
    // Log query, tip check, three historical chunks and one retry.
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 6);
    assert!(client.is_json_rpc_batch_supported(chain));

    // A rejected 24-height probe needs seven POSTs to split to six.
    // The remaining 25 heights use five POSTs without repeating the 413s.
    for (cap, expected_posts) in [(8, 14), (usize::MAX, 5)] {
        state.max_batch_items.store(cap, Ordering::SeqCst);
        state.reset_counters();
        let repeated = client
            .get_logs_range_checked(&header, Filter::new(), 100)
            .await
            .unwrap();
        assert_eq!(repeated, logs);
        assert_eq!(state.header_items.load(Ordering::SeqCst), 50);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), expected_posts);
        assert!(client.is_json_rpc_batch_supported(chain));
    }

    state.batch_supported.store(false, Ordering::SeqCst);
    state.reset_counters();
    let recovered = client
        .get_logs_range_checked(&header, Filter::new(), 100)
        .await
        .unwrap();
    assert_eq!(recovered, logs);
    assert_eq!(state.header_items.load(Ordering::SeqCst), 50);
    // Log query, live tip, one rejected array and 49 live singles.
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 52);
    assert!(!client.is_json_rpc_batch_supported(chain));

    state.reset_counters();
    let repeated = client
        .get_logs_range_checked(&header, Filter::new(), 100)
        .await
        .unwrap();
    assert_eq!(repeated, logs);
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 51);
}

#[tokio::test]
async fn checked_logs_validate_dense_headers_after_the_probe() {
    let chain = Chain::Base;
    for reply in [
        DenseReply::Valid,
        DenseReply::Large,
        DenseReply::Shuffled,
        DenseReply::MissingId,
        DenseReply::ProtocolError("UnexpectedBlockSelector"),
        DenseReply::ProtocolError("RaTe LiMiT ReVeRt"),
        DenseReply::ShortTransactionHash,
        DenseReply::WrongHeight,
    ] {
        let state = Arc::new(BatchFaultServerState {
            checked_logs: Some(CheckedLogScript::Dense(reply)),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = client
            .fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(150))
            .await
            .unwrap();
        state.reset_counters();
        let result = client
            .get_logs_range_checked(&header, Filter::new(), 100)
            .await;
        if matches!(reply, DenseReply::WrongHeight) {
            assert!(matches!(
                result,
                Err(RpcError::BlockContextMismatch { block: 125, .. })
            ));
            continue;
        }
        if let DenseReply::ProtocolError(reason) = reply {
            // The JSON-RPC error takes precedence over HTTP 429. Reverts override
            // rate hints and terminal diagnostics retain the provider's spelling.
            assert!(matches!(
                result, Err(RpcError::RpcCallFailed {
                    method: "eth_getBlockByNumber", detail, ..
                }) if detail.contains("-32003") && detail.contains("invalid block selector")
                    && detail.contains(reason)
            ));
            assert!(client.is_json_rpc_batch_supported(chain));
            continue;
        }
        // A missing or malformed item must be retried live as a singleton.
        let retries = usize::from(matches!(
            reply,
            DenseReply::ShortTransactionHash | DenseReply::MissingId
        ));
        assert_eq!(result.unwrap().len(), 52);
        assert_eq!(state.header_items.load(Ordering::SeqCst), 50 + retries);
        // After the probe, 25 heights fit in [24, 1] or [12, 12, 1] for large blocks.
        let extra = usize::from(matches!(reply, DenseReply::Large));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 5 + extra + retries);
        assert!(client.is_json_rpc_batch_supported(chain));
    }
}

#[tokio::test]
async fn checked_logs_distinguish_incomplete_headers_from_size_hints() {
    let chain = Chain::Base;
    // One omitted ID per array needs two singleton retries. Two omissions
    // in the probe retain the fallback to singles for the last 25 heights.
    // Size hints inside malformed results still take precedence. Both
    // arrays retry two members each, without disabling further batches.
    for (script, posts, batching) in [
        (CheckedLogScript::OmitIds(1), 7, true),
        (CheckedLogScript::OmitIds(2), 30, false),
        // Size hints override batch rejection. Data-only rate hints also retry live.
        (CheckedLogScript::RetryHintsWithData, 13, true),
        (CheckedLogScript::MalformedPair("invalid header"), 30, false),
        (
            CheckedLogScript::MalformedPair("Response Too Large"),
            9,
            true,
        ),
    ] {
        let state = Arc::new(BatchFaultServerState {
            checked_logs: Some(script),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = client
            .fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(150))
            .await
            .unwrap();
        state.reset_counters();
        let logs = client
            .get_logs_range_checked(&header, Filter::new(), 100)
            .await
            .unwrap();
        assert_eq!(logs.len(), 52);
        assert_eq!(state.header_items.load(Ordering::SeqCst), 50);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts);
        assert_eq!(client.is_json_rpc_batch_supported(chain), batching);
    }
}

#[tokio::test]
async fn checked_logs_truncated_arrays_preserve_size_and_retry_precedence() {
    let chain = Chain::Base;
    for (marker, posts, batching) in [
        ("incomplete", 52, false),
        ("Rate Limit", 6, true),
        ("REVERT Rate Limit", 52, false),
        ("Max Batch Size", 8, true),
        ("Message Too Large", 8, true),
        ("Message Too Large Reorg", 52, false),
    ] {
        let state = Arc::new(BatchFaultServerState {
            checked_logs: Some(CheckedLogScript::TruncatedProbe(
                marker,
                AtomicBool::new(true),
            )),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = client
            .fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(150))
            .await
            .unwrap();
        state.reset_counters();
        let logs = client
            .get_logs_range_checked(&header, Filter::new(), 100)
            .await
            .unwrap();
        assert_eq!(logs.len(), 52);
        assert_eq!(state.header_items.load(Ordering::SeqCst), 74, "{marker}");
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts, "{marker}");
        assert_eq!(
            client.is_json_rpc_batch_supported(chain),
            batching,
            "{marker}"
        );
    }
}

#[tokio::test]
async fn checked_logs_size_replies_across_a_density_shift() {
    let chain = Chain::Base;
    // Of 120 older heights, the probe samples six of the first 24.
    // Six dense blocks keep width 24. Eighteen narrow it to 16.
    for (dense_first, posts) in [(true, 7), (false, 9)] {
        let state = Arc::new(BatchFaultServerState {
            checked_logs: Some(CheckedLogScript::DensityShift { dense_first }),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = client
            .fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(221))
            .await
            .unwrap();
        state.reset_counters();
        let logs = client
            .get_logs_range_checked(&header, Filter::new(), 100)
            .await
            .unwrap();
        assert_eq!(logs.len(), 123);
        assert_eq!(logs.last().and_then(|log| log.block_number), Some(120));
        assert_eq!(state.header_items.load(Ordering::SeqCst), 121);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts);
    }
}

#[tokio::test]
async fn checked_logs_keep_conflicting_hash_after_a_batch_limit_hint() {
    let chain = Chain::Base;
    // Block 100 asks for a retry and 101 already proves a reorg. Neither
    // a missing retry result nor a later missing header can mask it.
    for (missing_block, cap, posts) in [
        (u64::MAX, usize::MAX, 3),
        (100, usize::MAX, 3),
        (102, usize::MAX, 3),
        (100, 8, 5),
    ] {
        let state = Arc::new(BatchFaultServerState {
            checked_logs: Some(CheckedLogScript::MixedReorg),
            missing_block,
            max_batch_items: AtomicUsize::new(cap),
            ..BatchFaultServerState::new()
        });
        let url = spawn_batch_fault_server(chain, Arc::clone(&state))
            .await
            .unwrap();
        let client = test_client(chain, url).unwrap();
        let header = client
            .fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(150))
            .await
            .unwrap();
        state.reset_counters();
        let error = client
            .get_logs_range_checked(&header, Filter::new(), 100)
            .await
            .unwrap_err();
        assert!(
            matches!(error, RpcError::ReorgDetected { expected, observed, .. }
            if expected == B256::repeat_byte(0xee) && observed == hash_for_block(101))
        );
        // Logs, live tip and probe, plus two 413 splits when capped at eight.
        assert_eq!(state.http_posts.load(Ordering::SeqCst), posts);
    }
}

#[tokio::test]
async fn checked_logs_prioritize_tip_mismatch_and_purge_even_when_the_probe_fails() {
    let chain = Chain::Base;
    let state = Arc::new(BatchFaultServerState {
        checked_logs: Some(CheckedLogScript::MixedReorg),
        ..BatchFaultServerState::new()
    });
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();
    let mut header = client
        .fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(150))
        .await
        .unwrap();
    // The log's tip hash agrees, but the full live header check must still reject.
    header.state_root = B256::ZERO;
    let addr = numbered_address(73);
    client
        .get_code_pinned_assumed_canonical(&header, addr)
        .await
        .unwrap();
    assert_eq!(state.code_items.load(Ordering::SeqCst), 1);
    let error = client
        .get_logs_range_checked(&header, Filter::new(), 100)
        .await
        .unwrap_err();
    assert!(
        matches!(error, RpcError::ReorgDetected { expected, observed, .. }
        if expected == header.block_hash && observed == header.block_hash)
    );
    client
        .get_code_pinned_assumed_canonical(&header, addr)
        .await
        .unwrap();
    assert_eq!(state.code_items.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn get_codes_pinned_batch_uses_json_rpc_array_batches_and_falls_back_cleanly() {
    let chain = Chain::EthereumMainnet;
    let state = Arc::new(BatchFaultServerState::new());
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = Arc::new(test_client(chain, url).unwrap());

    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();

    // 1. 250 unique addresses + duplicates -> 1 canonical check + 3 JSON-RPC array batches (100+100+50).
    let mut addrs: Vec<Address> = (1_u16..=250).map(numbered_address).collect();
    addrs.push(numbered_address(1));
    addrs.push(numbered_address(42));
    state.reset_counters();
    let res = client
        .get_codes_pinned_batch(&header, &addrs, DEFAULT_CODE_BATCH_CONCURRENCY)
        .await
        .unwrap();
    assert_eq!(res.len(), 250);
    assert_eq!(
        state.http_posts.load(Ordering::SeqCst),
        4,
        "1 canonical check + 3 JSON-RPC array batches (100 + 100 + 50)"
    );
    assert_eq!(state.code_items.load(Ordering::SeqCst), 250);
    assert!(client.is_json_rpc_batch_supported(chain));
    for idx in 1_u16..=250 {
        let [hi, lo] = idx.to_be_bytes();
        assert_eq!(
            res.get(&numbered_address(idx)).unwrap().as_ref(),
            &[0x60, 0x80, hi, lo]
        );
    }

    // 2. Warm cache pass -> 1 canonical check + 0 eth_getCode RPCs!
    state.reset_counters();
    let cached = client
        .get_codes_pinned_batch(&header, &addrs, DEFAULT_CODE_BATCH_CONCURRENCY)
        .await
        .unwrap();
    assert_eq!(cached, res);
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 1);
    assert_eq!(state.code_items.load(Ordering::SeqCst), 0);

    // 3. Concurrent overlapping callers coalesce via singleflight over JSON-RPC batches.
    let overlap: Vec<Address> = (300_u16..=320).map(numbered_address).collect();
    state.reset_counters();
    let (a, b) = tokio::join!(
        client.get_codes_pinned_batch(&header, &overlap, 4),
        client.get_codes_pinned_batch(&header, &overlap, 4),
    );
    assert_eq!(a.unwrap(), b.unwrap());
    assert_eq!(
        state.code_items.load(Ordering::SeqCst),
        overlap.len(),
        "concurrent batched callers must coalesce identical addresses to 1 upstream eth_getCode each"
    );

    // 4. Upstream batch size cap (40 items) splits cleanly without disabling JSON-RPC batching!
    state.max_batch_items.store(40, Ordering::SeqCst);
    let capped_addrs: Vec<Address> = (400_u16..=479).map(numbered_address).collect();
    state.reset_counters();
    let capped_res = client
        .get_codes_pinned_batch(&header, &capped_addrs, 4)
        .await
        .unwrap();
    assert_eq!(capped_res.len(), 80);
    assert!(client.is_json_rpc_batch_supported(chain));
    state.max_batch_items.store(usize::MAX, Ordering::SeqCst);

    // 5. Mid-batch non-canonicality fails closed with ReorgDetected and invalidates cache.
    let reorg_batch = [numbered_address(500), state.reorg_code_addr];
    let reorg_err = client
        .get_codes_pinned_batch(&header, &reorg_batch, 4)
        .await
        .unwrap_err();
    assert!(matches!(
        reorg_err,
        RpcError::ReorgDetected { expected, .. } if expected == header.block_hash
    ));
    state.reset_counters();
    let _ = client
        .get_code_pinned_assumed_canonical(&header, numbered_address(1))
        .await
        .unwrap();
    assert_eq!(
        state.code_items.load(Ordering::SeqCst),
        1,
        "mid-batch reorg must purge previously cached block entries"
    );

    // 6. Upstream rejecting JSON-RPC array batches falls back automatically & caches unsupported.
    state.batch_supported.store(false, Ordering::SeqCst);
    let fb_addrs: Vec<Address> = (600_u16..=609).map(numbered_address).collect();
    state.reset_counters();
    let fb_res = client
        .get_codes_pinned_batch(&header, &fb_addrs, 4)
        .await
        .unwrap();
    assert_eq!(fb_res.len(), 10);
    assert!(!client.is_json_rpc_batch_supported(chain));
    assert_eq!(state.code_items.load(Ordering::SeqCst), 10);

    // Subsequent call skips batching directly (1 canonical check + 5 single POSTs = 6 HTTP POSTs).
    let next_addrs: Vec<Address> = (620_u16..=624).map(numbered_address).collect();
    state.reset_counters();
    let next_res = client
        .get_codes_pinned_batch(&header, &next_addrs, 4)
        .await
        .unwrap();
    assert_eq!(next_res.len(), 5);
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn fetch_snapshot_headers_batch_batches_deduplicates_validates_and_falls_back() {
    let chain = Chain::Base;
    let mut state_inner = BatchFaultServerState::new();
    state_inner.missing_block = 999_999;
    state_inner.mismatch_block = 888_888;
    let state = Arc::new(state_inner);
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url).unwrap();

    // 1. Empty slice issues zero HTTP requests.
    state.reset_counters();
    let empty = client
        .fetch_snapshot_headers_batch(chain, &[])
        .await
        .unwrap();
    assert!(empty.is_empty());
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 0);

    // 2. 150 unique blocks (unsorted with duplicates) -> 2 JSON-RPC array batch HTTP POSTs!
    let mut blocks: Vec<u64> = (10_000_u64..10_150).rev().collect();
    blocks.push(10_000);
    blocks.push(10_075);
    state.reset_counters();
    let headers = client
        .fetch_snapshot_headers_batch(chain, &blocks)
        .await
        .unwrap();
    assert_eq!(headers.len(), 150);
    assert_eq!(
        state.http_posts.load(Ordering::SeqCst),
        2,
        "150 headers must pack into 2 JSON-RPC batches (100 + 50)"
    );
    assert_eq!(state.header_items.load(Ordering::SeqCst), 150);
    for blk in 10_000_u64..10_150 {
        let hdr = headers.get(&blk).unwrap();
        assert_eq!(hdr.block_number, blk);
        assert_eq!(hdr.block_hash, hash_for_block(blk));
    }

    // 3. Missing block fails closed with BlockNotFound.
    let missing_err = client
        .fetch_snapshot_headers_batch(chain, &[10_001, 999_999, 10_002])
        .await
        .unwrap_err();
    assert!(matches!(missing_err, RpcError::BlockNotFound { .. }));

    // 4. Mismatched height fails closed with BlockContextMismatch.
    let mismatch_err = client
        .fetch_snapshot_headers_batch(chain, &[10_001, 888_888, 10_002])
        .await
        .unwrap_err();
    assert!(matches!(
        mismatch_err,
        RpcError::BlockContextMismatch { block: 888_888, .. }
    ));

    // 5. Batch-unsupported fallback returns exact map cleanly and caches unsupported flag.
    state.batch_supported.store(false, Ordering::SeqCst);
    let fb_blocks: Vec<u64> = (20_000_u64..20_012).collect();
    state.reset_counters();
    let fb_headers = client
        .fetch_snapshot_headers_batch(chain, &fb_blocks)
        .await
        .unwrap();
    assert_eq!(fb_headers.len(), 12);
    assert!(!client.is_json_rpc_batch_supported(chain));
    assert_eq!(state.header_items.load(Ordering::SeqCst), 12);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end fault injection matrix across EOF/502/503/504/429 plus non-retry proof for eth_sendRawTransaction and canonicality"
)]
async fn idempotent_reads_recover_from_eof_and_transient_http_faults_while_writes_never_retry() {
    assert_eq!(
        DEFAULT_ERPC_POOL_IDLE_TIMEOUT,
        std::time::Duration::from_secs(45)
    );
    assert_eq!(
        DEFAULT_ERPC_TCP_KEEPALIVE,
        std::time::Duration::from_secs(30)
    );

    let chain = Chain::EthereumMainnet;
    let state = Arc::new(BatchFaultServerState::new());
    let url = spawn_batch_fault_server(chain, Arc::clone(&state))
        .await
        .unwrap();
    let client = test_client(chain, url.clone()).unwrap();

    // Warm pooled keep-alive socket and acquire canonical header.
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();

    for (idx, fault) in [
        FaultScript::DropSocketOnce,
        FaultScript::Http502Once,
        FaultScript::Http503Once,
        FaultScript::Http504Once,
        FaultScript::Http429Once,
    ]
    .into_iter()
    .enumerate()
    {
        let tag = u16::try_from(idx + 1).unwrap();

        // fetch_snapshot_header
        state.reset_counters();
        state.set_fault(fault, 1);
        let h = client
            .fetch_snapshot_header(chain, BlockNumberOrTag::Number(21_000_100 + u64::from(tag)))
            .await
            .unwrap();
        assert_eq!(h.block_number, 21_000_100 + u64::from(tag));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 2);

        // fetch_snapshot_headers_batch (must recover AND keep batch_supported = true!)
        state.reset_counters();
        state.set_fault(fault, 1);
        let batch_h = client
            .fetch_snapshot_headers_batch(chain, &[21_000_200, 21_000_201, 21_000_202])
            .await
            .unwrap();
        assert_eq!(batch_h.len(), 3);
        assert!(client.is_json_rpc_batch_supported(chain));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 2);

        // eth_call_pinned
        state.reset_counters();
        state.set_fault(fault, 1);
        let call_ret = client
            .eth_call_pinned(
                &header,
                numbered_address(100 + tag),
                Bytes::from_static(&[1, 2, 3, 4]),
            )
            .await
            .unwrap();
        assert_eq!(U256::from_be_slice(&call_ret), U256::from(42_u64));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 2);

        // get_code_pinned
        state.reset_counters();
        state.set_fault(fault, 1);
        let code_ret = client
            .get_code_pinned(&header, numbered_address(200 + tag))
            .await
            .unwrap();
        assert_eq!(code_ret.len(), 4);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 2);

        // get_codes_pinned_batch (keeps batch_supported = true!)
        state.reset_counters();
        state.set_fault(fault, 1);
        let base_id = 300 + tag * 10;
        let code_batch = client
            .get_codes_pinned_batch(
                &header,
                &[
                    numbered_address(base_id),
                    numbered_address(base_id + 1),
                    numbered_address(base_id + 2),
                ],
                4,
            )
            .await
            .unwrap();
        assert_eq!(code_batch.len(), 3);
        assert!(client.is_json_rpc_batch_supported(chain));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 3);

        // get_balance_pinned & get_storage_at_pinned
        state.reset_counters();
        state.set_fault(fault, 1);
        let bal = client
            .get_balance_pinned(&header, numbered_address(400 + tag))
            .await
            .unwrap();
        assert_eq!(bal, U256::from(0x1234_u64));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 2);

        state.reset_counters();
        state.set_fault(fault, 1);
        let slot = client
            .get_storage_at_pinned(&header, numbered_address(500 + tag), U256::ZERO)
            .await
            .unwrap();
        assert_eq!(slot, B256::repeat_byte(0x5a));
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 2);

        // get_logs_adaptive
        state.reset_counters();
        state.set_fault(fault, 1);
        let logs = client
            .get_logs_adaptive(&LogScanRequest::new(chain, 1_000, 1_010))
            .await
            .unwrap();
        assert_eq!(logs.len(), 0);
        assert_eq!(state.http_posts.load(Ordering::SeqCst), 2);
    }

    // Safety invariant 1: write methods (eth_sendRawTransaction, eth_sendBundle, eth_cancelBundle)
    // over build_strict_erpc_http_client NEVER retry across EOF / 502 / 503 / 504 / 429!
    let raw_http = build_strict_erpc_http_client().unwrap();
    let tx_client = alloy_rpc_client::RpcClient::new_http_with_client(raw_http, url);
    for write_method in [
        "eth_sendRawTransaction",
        "eth_sendBundle",
        "eth_cancelBundle",
    ] {
        for fault in [
            FaultScript::DropSocketOnce,
            FaultScript::Http502Once,
            FaultScript::Http503Once,
            FaultScript::Http504Once,
            FaultScript::Http429Once,
        ] {
            state.reset_counters();
            state.set_fault(fault, 1);
            let res: Result<B256, _> = tx_client
                .request(
                    write_method,
                    (alloy_primitives::Bytes::from_static(&[0x02, 0xc0]),),
                )
                .await;
            assert!(res.is_err(), "{write_method} must fail on fault {fault:?}");
            assert_eq!(
                state.http_posts.load(Ordering::SeqCst),
                1,
                "{write_method} MUST NEVER be retried on fault {fault:?}"
            );
        }
    }

    // Safety invariant 2: canonicality mismatch fails closed immediately with 1 attempt!
    state.set_fault(FaultScript::None, 0);
    state.force_non_canonical.store(true, Ordering::SeqCst);
    state.reset_counters();
    let reorg_err = client
        .eth_call_pinned(
            &header,
            numbered_address(999),
            Bytes::from_static(&[1, 2, 3, 4]),
        )
        .await
        .unwrap_err();
    assert!(matches!(reorg_err, RpcError::ReorgDetected { .. }));
    assert_eq!(state.http_posts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn multicall3_breadth_first_split_runs_concurrent_waves_and_shares_learned_cap() {
    let chain = Chain::Base;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let rpc_calls = Arc::new(AtomicUsize::new(0));

    let (url, _) = spawn_async_scripted_erpc(chain, {
        let in_flight = Arc::clone(&in_flight);
        let max_in_flight = Arc::clone(&max_in_flight);
        let rpc_calls = Arc::clone(&rpc_calls);
        move |id, method, params| {
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let rpc_calls = Arc::clone(&rpc_calls);
            async move {
                assert_eq!(method, "eth_call");
                rpc_calls.fetch_add(1, Ordering::SeqCst);
                let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_in_flight.fetch_max(active, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);

                let data_hex = params
                    .first()
                    .and_then(|tx| tx.get("input").or_else(|| tx.get("data")))
                    .and_then(Value::as_str)
                    .unwrap();
                let raw = hex::decode(data_hex.trim_start_matches("0x")).unwrap();
                let batch = aggregate3Call::abi_decode(&raw).unwrap();
                if batch.calls.len() > 64 {
                    return rpc_error(&id, -32005, "gas required exceeds allowance");
                }
                let results: Vec<Result3> = batch
                    .calls
                    .iter()
                    .map(|c| Result3 {
                        success: true,
                        returnData: c.callData.clone(),
                    })
                    .collect();
                rpc_result(
                    &id,
                    json!(format!(
                        "0x{}",
                        hex::encode(aggregate3Call::abi_encode_returns(&results))
                    )),
                )
            }
        }
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let header = gas_quote_header(chain);

    // 1. Single 250-call batch splits breadth-first concurrently across waves (max_in_flight >= 2)
    //    and restores exact 1:1 ordering.
    let calls_250: Vec<MulticallRequest> = (0_u32..250)
        .map(|i| {
            MulticallRequest::allow_failure(
                Address::repeat_byte(0x42),
                Bytes::copy_from_slice(&i.to_be_bytes()),
            )
        })
        .collect();
    let out_250 = client.multicall3_pinned(&header, &calls_250).await.unwrap();
    assert_eq!(out_250.len(), 250);
    for (idx, (req, res)) in calls_250.iter().zip(out_250.iter()).enumerate() {
        assert!(res.succeeded, "call {idx} failed");
        assert_eq!(res.return_data, req.call_data, "order mismatch at {idx}");
    }
    assert!(
        max_in_flight.load(Ordering::SeqCst) >= 2,
        "BFS split waves must execute concurrently (observed max_in_flight={})",
        max_in_flight.load(Ordering::SeqCst)
    );

    // 2. Sibling 250-call chunks (1,000 calls = 4x250) at max_concurrency=2 share the learned
    //    safe cap so later chunks pre-split without repeating doomed 250-call / 125-call RPCs!
    rpc_calls.store(0, Ordering::SeqCst);
    let splits_before = client.telemetry().multicall_chunk_splits;
    let calls_1000: Vec<MulticallRequest> = (0_u32..1000)
        .map(|i| {
            MulticallRequest::allow_failure(
                Address::repeat_byte(0x42),
                Bytes::copy_from_slice(&i.to_be_bytes()),
            )
        })
        .collect();
    let out_1000 = client
        .multicall3_pinned_concurrent(&header, &calls_1000, 2)
        .await
        .unwrap();
    assert_eq!(out_1000.len(), 1000);
    for (idx, (req, res)) in calls_1000.iter().zip(out_1000.iter()).enumerate() {
        assert!(res.succeeded, "call {idx} failed");
        assert_eq!(res.return_data, req.call_data, "order mismatch at {idx}");
    }
    let total_rpc = rpc_calls.load(Ordering::SeqCst);
    let new_splits = client.telemetry().multicall_chunk_splits - splits_before;
    // Without learned-cap sharing, 4x250 chunks would require 4*7=28 RPCs and 4*3=12 splits.
    // With learned-cap sharing at concurrency=2: Wave 0 fails 2x250 (2 skipped), Wave 1 fails
    // 2x125 (6 skipped), Wave 2 runs 16x(62..63) -> 20 RPCs and 4 splits!
    assert!(
        total_rpc <= 22,
        "learned cap should avoid doomed sibling RPCs (expected <= 22, got {total_rpc})"
    );
    assert!(
        new_splits <= 6,
        "learned cap should avoid redundant sibling splits (expected <= 6, got {new_splits})"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "inline keep-alive mock RPC server reproducing mixed retryable + payload-limit batch responses"
)]
async fn get_codes_pinned_batch_preserves_earlier_retryable_fallbacks_when_later_item_hits_payload_limit()
 {
    let chain = Chain::EthereumMainnet;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let [a1, a2, a3, a4, a5, a6, a7] = [1_u16, 2, 3, 4, 5, 6, 7].map(numbered_address);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    let mut content_length = None;
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                if line == "\r\n" {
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
                    let mut body = vec![0_u8; length];
                    if reader.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                        return;
                    };

                    let code_reply = |item: &Value| {
                        let id = item.get("id").cloned().unwrap_or(Value::Null);
                        let method = item.get("method").and_then(Value::as_str).unwrap_or("");
                        let params = item
                            .get("params")
                            .and_then(Value::as_array)
                            .map_or(&[][..], Vec::as_slice);
                        if method == "eth_getBlockByNumber" {
                            return build_mock_rpc_response(&id, method, params);
                        }
                        let addr: Address = params
                            .first()
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(Address::ZERO);
                        let lo = *addr.as_slice().get(19).unwrap_or(&0);
                        rpc_result(&id, json!(format!("0x608000{lo:02x}")))
                    };

                    let resp_json = req.as_array().map_or_else(
                        || code_reply(&req),
                        |arr| {
                            if arr.len() == 4 {
                                // Item 0 returns retryable header lag (queued into single_fallbacks)
                                // BEFORE Item 1 hits a payload-limit error while resolved is empty!
                                Value::Array(
                                    arr.iter()
                                        .enumerate()
                                        .map(|(idx, item)| {
                                            let id = item.get("id").cloned().unwrap_or(Value::Null);
                                            if idx == 0 {
                                                rpc_error(&id, -32000, "header not found")
                                            } else {
                                                rpc_error(&id, -32005, "payload too large")
                                            }
                                        })
                                        .collect(),
                                )
                            } else if arr.len() == 3 {
                                // Item 0 succeeds, Item 1 hits payload limit mid-batch, Item 2 succeeds.
                                Value::Array(
                                    arr.iter()
                                        .enumerate()
                                        .map(|(idx, item)| {
                                            if idx == 1 {
                                                let id =
                                                    item.get("id").cloned().unwrap_or(Value::Null);
                                                rpc_error(&id, -32005, "payload too large")
                                            } else {
                                                code_reply(item)
                                            }
                                        })
                                        .collect(),
                                )
                            } else {
                                Value::Array(arr.iter().map(code_reply).collect())
                            }
                        },
                    );
                    let payload = resp_json.to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
                        payload.len()
                    );
                    if reader.get_mut().write_all(http.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/1")).unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();

    // Case 1: earlier retryable error + later payload-limit error must restore ALL 4 addresses.
    let res4 = client
        .get_codes_pinned_batch(&header, &[a1, a2, a3, a4], 4)
        .await
        .unwrap();
    assert_eq!(res4.len(), 4, "every requested address must be preserved");
    for (addr, tag) in [(a1, 1_u8), (a2, 2), (a3, 3), (a4, 4)] {
        assert_eq!(
            res4.get(&addr).unwrap().as_ref(),
            &[0x60, 0x80, 0x00, tag],
            "missing or mismatched bytecode for address {addr}"
        );
    }

    // Case 2: mid-batch payload limit after an earlier resolved item recovers via single fallback.
    let res3 = client
        .get_codes_pinned_batch(&header, &[a5, a6, a7], 4)
        .await
        .unwrap();
    assert_eq!(res3.len(), 3, "mid-batch payload-limit item must recover");
    for (addr, tag) in [(a5, 5_u8), (a6, 6), (a7, 7)] {
        assert_eq!(res3.get(&addr).unwrap().as_ref(), &[0x60, 0x80, 0x00, tag]);
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "inline keep-alive mock RPC server measuring peak concurrent fallback HTTP calls across 400 addresses"
)]
async fn get_codes_pinned_batch_shares_concurrency_budget_across_all_fallback_chunks() {
    let chain = Chain::EthereumMainnet;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let in_flight_srv = Arc::clone(&in_flight);
    let max_in_flight_srv = Arc::clone(&max_in_flight);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let in_flight = Arc::clone(&in_flight_srv);
            let max_in_flight = Arc::clone(&max_in_flight_srv);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    let mut content_length = None;
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                if line == "\r\n" {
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
                    let mut body = vec![0_u8; length];
                    if reader.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                        return;
                    };

                    let is_canonical_check = req
                        .get("method")
                        .and_then(Value::as_str)
                        .is_some_and(|m| m == "eth_getBlockByNumber");
                    if !is_canonical_check {
                        let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_in_flight.fetch_max(active, Ordering::SeqCst);
                        tokio::time::sleep(std::time::Duration::from_millis(4)).await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                    }

                    let resp_json = if req.is_array() {
                        rpc_error(&Value::Null, -32600, "batch requests are not supported")
                    } else {
                        let id = req.get("id").cloned().unwrap_or(Value::Null);
                        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                        let params = req
                            .get("params")
                            .and_then(Value::as_array)
                            .map_or(&[][..], Vec::as_slice);
                        if method == "eth_getCode" {
                            let addr: Address = params
                                .first()
                                .and_then(Value::as_str)
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(Address::ZERO);
                            let b18 = *addr.as_slice().get(18).unwrap_or(&0);
                            let b19 = *addr.as_slice().get(19).unwrap_or(&0);
                            rpc_result(&id, json!(format!("0x6080{b18:02x}{b19:02x}")))
                        } else {
                            build_mock_rpc_response(&id, method, params)
                        }
                    };

                    let payload = resp_json.to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
                        payload.len()
                    );
                    if reader.get_mut().write_all(http.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/1")).unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();

    // 400 unique addresses split into 4 x 100-address chunks; all 4 reject batching and fall back
    // to single calls. Shared call_budget MUST keep peak in-flight HTTP calls <= max_concurrency=4!
    let addrs: Vec<Address> = (1_u16..=400).map(numbered_address).collect();
    let res = client
        .get_codes_pinned_batch(&header, &addrs, 4)
        .await
        .unwrap();
    assert_eq!(res.len(), 400);
    assert!(!client.is_json_rpc_batch_supported(chain));
    for idx in 1_u16..=400 {
        let [hi, lo] = idx.to_be_bytes();
        assert_eq!(
            res.get(&numbered_address(idx)).unwrap().as_ref(),
            &[0x60, 0x80, hi, lo]
        );
    }
    let observed_peak = max_in_flight.load(Ordering::SeqCst);
    assert!(
        observed_peak >= 2,
        "expected concurrent fallback execution >= 2, observed {observed_peak}"
    );
    assert!(
        observed_peak <= 4,
        "shared fallback budget MUST bound peak in-flight HTTP calls <= 4 across 400 addresses, observed {observed_peak}"
    );
}

#[tokio::test]
async fn multicall3_bfs_split_preserves_exact_order_and_allow_failure_semantics() {
    let chain = Chain::Base;
    let revert_marker: u16 = 55;

    let (url, _) = spawn_async_scripted_erpc(chain, move |id, method, params| async move {
        assert_eq!(method, "eth_call");
        let data_hex = params
            .first()
            .and_then(|tx| tx.get("input").or_else(|| tx.get("data")))
            .and_then(Value::as_str)
            .unwrap();
        let raw = hex::decode(data_hex.trim_start_matches("0x")).unwrap();
        let batch = aggregate3Call::abi_decode(&raw).unwrap();
        if batch.calls.len() > 32 {
            return rpc_error(&id, -32005, "gas required exceeds allowance");
        }
        let mut results = Vec::with_capacity(batch.calls.len());
        for c in &batch.calls {
            let hi = *c.callData.first().unwrap_or(&0);
            let lo = *c.callData.get(1).unwrap_or(&0);
            let slot = u16::from_be_bytes([hi, lo]);
            if slot == revert_marker && !c.allowFailure {
                return rpc_error(&id, 3, "execution reverted: strict multicall slot reverted");
            }
            if c.allowFailure && slot.is_multiple_of(5) {
                results.push(Result3 {
                    success: false,
                    returnData: alloy_primitives::Bytes::from(vec![0xde, 0xad, hi, lo]),
                });
            } else {
                results.push(Result3 {
                    success: true,
                    returnData: alloy_primitives::Bytes::from(vec![
                        u8::from(c.allowFailure),
                        hi,
                        lo,
                    ]),
                });
            }
        }
        let encoded = hex::encode(aggregate3Call::abi_encode_returns(&results));
        rpc_result(&id, json!(format!("0x{encoded}")))
    })
    .await
    .unwrap();

    let client = test_client(chain, url).unwrap();
    let header = gas_quote_header(chain);

    // 1. Mixed allowFailure=true (with soft failures) & allowFailure=false across <=32 BFS waves.
    let mixed_calls: Vec<MulticallRequest> = (0_u16..180)
        .map(|slot| {
            let data = Bytes::copy_from_slice(&slot.to_be_bytes());
            if slot.is_multiple_of(3) {
                MulticallRequest::revert_on_failure(Address::repeat_byte(0x42), data)
            } else {
                MulticallRequest::allow_failure(Address::repeat_byte(0x42), data)
            }
        })
        .collect();
    let out = client
        .multicall3_pinned(&header, &mixed_calls)
        .await
        .unwrap();
    assert_eq!(out.len(), 180);
    for (slot_usize, res) in out.iter().enumerate() {
        let slot = u16::try_from(slot_usize).unwrap();
        let allow_failure = !slot.is_multiple_of(3);
        let [hi, lo] = slot.to_be_bytes();
        if allow_failure && slot.is_multiple_of(5) {
            assert!(!res.succeeded, "slot {slot} expected soft failure");
            assert_eq!(res.return_data.as_ref(), &[0xde, 0xad, hi, lo]);
        } else {
            assert!(res.succeeded, "slot {slot} expected success");
            assert_eq!(
                res.return_data.as_ref(),
                &[u8::from(allow_failure), hi, lo],
                "slot {slot} order or allowFailure flag corrupted across BFS split"
            );
        }
    }

    // 2. Strict allowFailure=false call reverting inside a split wave MUST fail closed.
    let strict_calls: Vec<MulticallRequest> = (0_u16..80)
        .map(|slot| {
            let data = Bytes::copy_from_slice(&slot.to_be_bytes());
            if slot == revert_marker {
                MulticallRequest::revert_on_failure(Address::repeat_byte(0x42), data)
            } else {
                MulticallRequest::allow_failure(Address::repeat_byte(0x42), data)
            }
        })
        .collect();
    let err = client
        .multicall3_pinned(&header, &strict_calls)
        .await
        .unwrap_err();
    assert!(
        matches!(err, RpcError::RpcCallFailed { ref detail, .. } if detail.contains("strict multicall slot reverted")),
        "strict allowFailure=false revert across BFS split must fail closed, got: {err:?}"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "inline keep-alive mock RPC server measuring peak concurrent per-item fallback recovery across 400 addresses"
)]
async fn get_codes_pinned_batch_shares_concurrency_budget_across_per_item_fallback_recovery() {
    let chain = Chain::EthereumMainnet;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let single_fallback_calls = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let in_flight_srv = Arc::clone(&in_flight);
    let max_in_flight_srv = Arc::clone(&max_in_flight);
    let single_fallback_srv = Arc::clone(&single_fallback_calls);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let in_flight = Arc::clone(&in_flight_srv);
            let max_in_flight = Arc::clone(&max_in_flight_srv);
            let single_fallback = Arc::clone(&single_fallback_srv);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    let mut content_length = None;
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                if line == "\r\n" {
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
                    let mut body = vec![0_u8; length];
                    if reader.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                        return;
                    };

                    let is_canonical_check = req
                        .get("method")
                        .and_then(Value::as_str)
                        .is_some_and(|m| m == "eth_getBlockByNumber");
                    if !is_canonical_check {
                        let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_in_flight.fetch_max(active, Ordering::SeqCst);
                        tokio::time::sleep(std::time::Duration::from_millis(4)).await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                    }

                    let resp_json = req.as_array().map_or_else(
                        || {
                            let id = req.get("id").cloned().unwrap_or(Value::Null);
                            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                            let params = req
                                .get("params")
                                .and_then(Value::as_array)
                                .map_or(&[][..], Vec::as_slice);
                            if method == "eth_getCode" {
                                single_fallback.fetch_add(1, Ordering::SeqCst);
                                let addr: Address = params
                                    .first()
                                    .and_then(Value::as_str)
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(Address::ZERO);
                                let b18 = *addr.as_slice().get(18).unwrap_or(&0);
                                let b19 = *addr.as_slice().get(19).unwrap_or(&0);
                                rpc_result(&id, json!(format!("0x6080{b18:02x}{b19:02x}")))
                            } else {
                                build_mock_rpc_response(&id, method, params)
                            }
                        },
                        |arr| {
                            // Batching stays supported, but every item returns a retryable
                            // lagging-replica error so all 4 chunks enter per-item single
                            // fallback recovery concurrently.
                            Value::Array(
                                arr.iter()
                                    .map(|item| {
                                        let id = item.get("id").cloned().unwrap_or(Value::Null);
                                        rpc_error(&id, -32000, "header not found")
                                    })
                                    .collect(),
                            )
                        },
                    );

                    let payload = resp_json.to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
                        payload.len()
                    );
                    if reader.get_mut().write_all(http.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/1")).unwrap();
    let client = test_client(chain, url).unwrap();
    let header = client
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .unwrap();

    // 400 unique addresses split into 4 x 100-address chunks; every chunk enters per-item
    // fallback recovery concurrently. Shared call_budget MUST keep peak in-flight <= 4!
    let addrs: Vec<Address> = (1_u16..=400).map(numbered_address).collect();
    let res = client
        .get_codes_pinned_batch(&header, &addrs, 4)
        .await
        .unwrap();
    assert_eq!(res.len(), 400);
    assert!(
        client.is_json_rpc_batch_supported(chain),
        "per-item retryable lag must not disable JSON-RPC batching"
    );
    assert_eq!(single_fallback_calls.load(Ordering::SeqCst), 400);
    for idx in 1_u16..=400 {
        let [hi, lo] = idx.to_be_bytes();
        assert_eq!(
            res.get(&numbered_address(idx)).unwrap().as_ref(),
            &[0x60, 0x80, hi, lo]
        );
    }
    let observed_peak = max_in_flight.load(Ordering::SeqCst);
    assert!(
        observed_peak >= 2,
        "expected concurrent per-item fallback recovery >= 2, observed {observed_peak}"
    );
    assert!(
        observed_peak <= 4,
        "shared fallback budget MUST bound peak in-flight HTTP calls <= 4 across per-item fallback recovery, observed {observed_peak}"
    );
}
