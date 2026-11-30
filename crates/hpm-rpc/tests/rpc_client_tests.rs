//! Integration tests for `hpm-rpc`: strict RPC-only endpoint guard, credential redaction,
//! EIP-1898 block-hash pinning, Multicall3 batching/splitting, adaptive `eth_getLogs` chunking,
//! and archive-tier historical calls against an in-process mock JSON-RPC server.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256, address};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use hpm_domain::Chain;
use hpm_rpc::multicall::{Result3, aggregate3Call};
use hpm_rpc::{
    AdaptiveRangeCursor, ErpcClient, ErpcConfig, ErpcEndpointPolicy, LogScanRequest,
    MulticallFailurePolicy, MulticallRequest, PathValidationMode, PinnedCallOutcome, RpcError,
    SnapshotHeader, decode_aggregate3_output, encode_aggregate3_call, partition_multicall_batches,
    redact_url_for_debug, validate_erpc_url,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
            let tx = &params[0];
            if !has_eip1898_canonical_pin(params)
                || params[1]["blockHash"] != json!(B256::repeat_byte(0x11))
                || tx["from"] != json!(Address::repeat_byte(0x55))
                || tx["to"] != json!(Address::repeat_byte(0x66))
                || tx["input"] != "0x1234"
            {
                return json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": "incorrect call context"}});
            }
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
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let call_counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&call_counter);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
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

                counter.fetch_add(1, Ordering::SeqCst);
                let resp_body = build_mock_rpc_response(&id, method, &params).to_string();
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(http_resp.as_bytes()).await;
            });
        }
    });

    let url =
        Url::parse(&format!("http://127.0.0.1:{port}/main/evm/1")).map_err(|e| e.to_string())?;
    Ok((url, call_counter))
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
    use std::sync::atomic::AtomicBool;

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
