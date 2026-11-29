//! Comprehensive unit, `proptest`, concurrent multi-saga `redb` CAS, crash-recovery, reorg
//! rollback, and loopback HTTP JSON-RPC mock suites for `hpm-bridge` (`SPEC-07`, `FC-07`,
//! `CrossChainSaga.tla`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, address, b256, keccak256};
use alloy_sol_types::{SolEvent, SolValue, sol};
use bytes::Bytes;
use hpm_bridge::{
    ACROSS_V3_SPOKEPOOL_BASE, ACROSS_V3_SPOKEPOOL_ETH, ApprovePostAsyncRequest,
    ArrivalCheckOutcome, ArrivalProtocolProbe, ArrivalScanWindow, ArrivalVerificationRequest,
    ArrivalVerifier, BridgeAdapter, BridgeBuildParams, BridgeError, BridgeLatencyClass, BridgeMask,
    BridgeProtocol, BridgeQuoteRequest, CCTP_V2_MESSAGE_TRANSMITTER, CCTP_V2_TOKEN_MESSENGER,
    CanonicalVerificationStatus, CctpRelayMode, CctpTransferSpeed, ConfirmationPolicy,
    ConfirmedDestExecutionProof, CreateSagaRequest, CrossChainSagaStore, DestReceiptStatus,
    HyperlaneCorridorContracts, L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
    OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY, OP_L2_STANDARD_BRIDGE_PREDEPLOY,
    OP_STACK_SEVEN_DAY_CHALLENGE_SECS, ObservedDestFill, PreAsyncDecision,
    PreAsyncEligibilityChecks, PreconditionStatus, RELAY_ROUTER, RefundCheckOutcome,
    RefundSemantics, RefundVerificationRequest, ReservationCasOutcome, STARGATE_V2_USDC_BASE,
    SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY, SagaState, SourceBridgeCorrelationId, SourceBroadcastRecord,
    SourceConfirmationRecord, StargateTransportMode, VerifiedArrival, ccip_chain_selector,
    cctp_domain, encode_cctp_v2_receive_message, encode_cctp_v2_used_nonces,
    evaluate_pre_async_admission, hyperlane_domain, layerzero_eid, net_chain_local_bridge_demand,
    select_best_bridge_quote, validate_arrival_request_against_saga,
};
use hpm_domain::{AssetId, AsyncExecutionStrategy, BoundaryId, Chain, DiagCode, ExecutionId};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, RpcError};
use proptest::prelude::*;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

const USDC_ETH: Address = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
const USDC_BASE: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const TEST_SENDER: Address = address!("1111111111111111111111111111111111111111");
const TEST_RECIPIENT: Address = address!("2222222222222222222222222222222222222222");

sol! {
    struct TestRelayExecInfo {
        bytes32 updatedRecipient;
        bytes32 updatedMessageHash;
        uint256 updatedOutputAmount;
        uint8 fillType;
    }

    event FilledRelay(
        bytes32 inputToken,
        bytes32 outputToken,
        uint256 inputAmount,
        uint256 outputAmount,
        uint256 repaymentChainId,
        uint256 indexed originChainId,
        uint256 indexed depositId,
        uint32 fillDeadline,
        uint32 exclusivityDeadline,
        bytes32 exclusiveRelayer,
        bytes32 indexed relayer,
        bytes32 depositor,
        bytes32 recipient,
        bytes32 messageHash,
        TestRelayExecInfo relayExecutionInfo
    );

    event ClaimedRelayerRefund(
        bytes32 indexed l2TokenAddress,
        bytes32 indexed refundAddress,
        uint256 amount,
        address indexed caller
    );

    event MessageReceived(
        address indexed caller,
        uint32 sourceDomain,
        bytes32 indexed nonce,
        bytes32 sender,
        uint32 indexed finalityThresholdExecuted,
        bytes messageBody
    );

    event MintAndWithdraw(
        address indexed mintRecipient,
        uint256 amount,
        address indexed mintToken,
        uint256 feeCollected
    );

    event OFTReceived(
        bytes32 indexed guid,
        uint32 srcEid,
        address indexed toAddress,
        uint256 amountReceivedLD
    );

    event ExecutionStateChanged(
        uint64 indexed sequenceNumber,
        bytes32 indexed messageId,
        uint8 state,
        bytes returnData
    );

    event RelayERC20(
        address indexed token,
        address indexed from,
        address indexed to,
        uint256 amount,
        uint256 source
    );

    event RelayedMessage(bytes32 indexed msgHash);

    event Transfer(address indexed from, address indexed to, uint256 value);

    event ProcessId(bytes32 indexed messageId);

    event ReceivedTransferRemote(uint32 indexed origin, bytes32 indexed recipient, uint256 amount);

    event ERC20BridgeFinalized(
        address indexed localToken,
        address indexed remoteToken,
        address indexed from,
        address to,
        uint256 amount,
        bytes extraData
    );
}

mod ccip_v16_ev {
    alloy_sol_types::sol! {
        event ExecutionStateChanged(
            uint64 indexed sourceChainSelector,
            uint64 indexed sequenceNumber,
            bytes32 indexed messageId,
            bytes32 messageHash,
            uint8 state,
            bytes returnData,
            uint256 gasUsed
        );
    }
}

mod l2_l2_ev {
    alloy_sol_types::sol! {
        event RelayedMessage(
            uint256 indexed source,
            uint256 indexed nonce,
            bytes32 indexed messageHash,
            bytes32 returnDataHash
        );
    }
}

mod relay_v2_ev {
    alloy_sol_types::sol! {
        event SolverCallExecuted(address to, bytes data, uint256 amount);
    }
}

mod relay_v3_ev {
    alloy_sol_types::sol! {
        event SolverCallExecuted(address to, bytes32 dataHash, uint256 amount);
    }
}

fn default_build_params(now: u64, min_out: U256) -> BridgeBuildParams {
    BridgeBuildParams {
        now_unix_secs: now,
        expected_amount_out: min_out,
        min_amount_out: min_out,
        native_msg_fee_wei: U256::from(2_000_000_000_000_000u64),
        deadline_offset_secs: 3_600,
        sla_timeout_offset_secs: 900,
        cctp_speed: CctpTransferSpeed::Fast,
        stargate_mode: StargateTransportMode::Taxi,
        relay_depository: Some(address!("3333333333333333333333333333333333333333")),
        hyperlane_routes: Some(HyperlaneCorridorContracts {
            src_warp_route: address!("4444444444444444444444444444444444444444"),
            dst_warp_route: address!("5555555555555555555555555555555555555555"),
            verified_ism: address!("6666666666666666666666666666666666666666"),
        }),
        op_stack_min_gas_limit: 200_000,
    }
}

const fn expected_dispatch_signature(protocol: BridgeProtocol) -> &'static str {
    match protocol {
        BridgeProtocol::AcrossV3 => {
            "depositV3(address,address,address,address,uint256,uint256,uint256,address,uint32,uint32,uint32,bytes)"
        }
        BridgeProtocol::CctpV2 => {
            "depositForBurn(uint256,uint32,bytes32,address,bytes32,uint256,uint32)"
        }
        BridgeProtocol::StargateV2 => {
            "send((uint32,bytes32,uint256,uint256,bytes,bytes,bytes),(uint256,uint256),address)"
        }
        BridgeProtocol::ChainlinkCcip => {
            "ccipSend(uint64,(bytes,bytes,(address,uint256)[],address,bytes))"
        }
        BridgeProtocol::Everclear => {
            "newIntent(uint32[],bytes32,address,bytes32,uint256,uint256,uint48,bytes)"
        }
        BridgeProtocol::Relay => "multicall((address,bool,uint256,bytes)[],address,address)",
        BridgeProtocol::Hyperlane => "transferRemote(uint32,bytes32,uint256)",
        BridgeProtocol::SuperchainErc20 => "sendERC20(address,address,uint256,uint256)",
        BridgeProtocol::NativeOpStack => {
            "bridgeERC20To(address,address,address,uint256,uint32,bytes)"
        }
    }
}

fn selector_hex(sig: &str) -> String {
    let hash = keccak256(sig.as_bytes());
    format!("0x{}", hex::encode(hash.as_slice().get(..4).unwrap_or(&[])))
}

#[test]
fn all_9_bridge_adapters_build_exact_abi_calldata_and_validate_constraints() {
    let now = 1_764_370_500;
    let amount_in = U256::from(10_000_000_000u64);
    let min_out = U256::from(9_990_000_000u64);

    for protocol in BridgeProtocol::ALL {
        let (src_chain, dst_chain, src_asset, dst_asset) = match protocol {
            BridgeProtocol::SuperchainErc20 => (
                Chain::Base,
                Chain::Optimism,
                AssetId::erc20(Chain::Base, USDC_BASE),
                AssetId::erc20(Chain::Optimism, USDC_BASE),
            ),
            _ => (
                Chain::EthereumMainnet,
                Chain::Base,
                AssetId::erc20(Chain::EthereumMainnet, USDC_ETH),
                AssetId::erc20(Chain::Base, USDC_BASE),
            ),
        };
        let req = BridgeQuoteRequest {
            src_chain,
            dst_chain,
            src_asset,
            dst_asset,
            amount_in,
            sender: TEST_SENDER,
            recipient: TEST_RECIPIENT,
            max_fee_bps: 50,
            max_latency_secs: 7_200,
            allowed_bridges: BridgeMask::single(protocol),
            cctp_mode: CctpRelayMode::RpcOnlyExternalRelayerObserver,
        };
        let quote = BridgeAdapter::from_protocol(protocol)
            .build_quote_and_calldata(&req, &default_build_params(now, min_out))
            .expect("adapter builds valid quote and ABI calldata");
        let dispatch_call = quote.execution_calls.last().expect("dispatch call");
        let expected_hash = keccak256(expected_dispatch_signature(protocol).as_bytes());
        assert_eq!(
            dispatch_call.calldata.get(..4),
            expected_hash.as_slice().get(..4),
            "exact 4-byte selector parity for {protocol}"
        );
        if protocol == BridgeProtocol::CctpV2 {
            assert!(
                matches!(
                    quote.refund_semantics,
                    RefundSemantics::IrreversibleBurnManualRelayOnly { .. }
                ),
                "CCTP v2 declares IrreversibleBurnManualRelayOnly"
            );
            assert!(
                !protocol.supports_automatic_source_refund(),
                "CCTP v2 never supports automatic source refund"
            );
        }
    }

    let recv_data =
        encode_cctp_v2_receive_message(Bytes::from_static(b"msg"), Bytes::from_static(b"att"));
    let expected_recv_sel = keccak256(b"receiveMessage(bytes,bytes)");
    assert_eq!(
        recv_data.get(..4),
        expected_recv_sel.as_slice().get(..4),
        "CCTP v2 receiveMessage selector matches manifest ABI"
    );
}

#[test]
fn b07_05_native_op_stack_seven_day_withdrawal_filtered_out_for_fast_rebalance() {
    let now = 1_764_370_500;
    let amount_in = U256::from(5_000_000_000u64);
    let min_out = U256::from(4_995_000_000u64);

    let fast_req = BridgeQuoteRequest {
        src_chain: Chain::Base,
        dst_chain: Chain::EthereumMainnet,
        src_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        dst_asset: AssetId::erc20(Chain::EthereumMainnet, USDC_ETH),
        amount_in,
        sender: TEST_SENDER,
        recipient: TEST_RECIPIENT,
        max_fee_bps: 50,
        max_latency_secs: 3_600,
        allowed_bridges: BridgeMask::ALL,
        cctp_mode: CctpRelayMode::RpcOnlyExternalRelayerObserver,
    };
    let params = default_build_params(now, min_out);

    let op_err = BridgeAdapter::NativeOpStack
        .build_quote_and_calldata(&fast_req, &params)
        .expect_err("Base->Mainnet NativeOpStack 7-day challenge rejected for fast rebalance");
    assert!(
        matches!(
            op_err,
            BridgeError::LatencyExceedsMax {
                protocol: BridgeProtocol::NativeOpStack,
                ..
            }
        ),
        "expected LatencyExceedsMax, got {op_err:?}"
    );
    assert_eq!(op_err.diag_code(), DiagCode::E6020, "maps to E6020");

    let mut slow_req = fast_req.clone();
    slow_req.max_latency_secs = OP_STACK_SEVEN_DAY_CHALLENGE_SECS + 10_000;
    let slow_op_quote = BridgeAdapter::NativeOpStack
        .build_quote_and_calldata(&slow_req, &params)
        .expect("explicit 8-day budget allows NativeOpStack");
    assert_eq!(
        slow_op_quote.latency_class,
        BridgeLatencyClass::SevenDayChallenge,
        "L2->L1 carries SevenDayChallenge class"
    );

    let across_quote = BridgeAdapter::AcrossV3
        .build_quote_and_calldata(&fast_req, &params)
        .expect("AcrossV3 fast quote");
    let cctp_quote = BridgeAdapter::CctpV2
        .build_quote_and_calldata(&fast_req, &params)
        .expect("CCTP v2 fast quote");
    let candidates = [slow_op_quote, cctp_quote, across_quote];
    let selected = select_best_bridge_quote(&candidates, &fast_req, now)
        .expect("select_best_bridge_quote picks fast bridge");
    assert_eq!(
        selected.protocol,
        BridgeProtocol::AcrossV3,
        "AcrossV3 selected while 7-day NativeOpStack is filtered out"
    );
}

#[test]
fn b07_02_chain_local_netting_and_b07_03_pre_async_preconditions() {
    // B07-02: 80k surplus vs 100k deficit on Base -> 80k netted locally, only 20k bridged!
    let netted = net_chain_local_bridge_demand(80_000, 100_000);
    assert_eq!(netted.netted, 80_000, "80k netted locally");
    assert_eq!(netted.remaining_supply, 0, "zero round-trip surplus");
    assert_eq!(
        netted.remaining_demand, 20_000,
        "only 20k residual requires cross-chain bridge"
    );

    let all_ok = PreAsyncEligibilityChecks::all_satisfied();
    assert_eq!(
        evaluate_pre_async_admission(AsyncExecutionStrategy::ParallelPreAsync, &all_ok),
        PreAsyncDecision::AdmitWave0,
        "ParallelPreAsync admits Wave 0 when all 5 preconditions hold"
    );
    assert!(
        matches!(
            evaluate_pre_async_admission(AsyncExecutionStrategy::SequentialSourceFirst, &all_ok),
            PreAsyncDecision::HoldBehindAsyncBoundary { .. }
        ),
        "SequentialSourceFirst holds all destination bundles"
    );

    let mut nonce_conflict = all_ok;
    nonce_conflict.disjoint_nonce_lane_and_cooldowns =
        PreconditionStatus::Violated("shared EOA nonce lane");
    assert!(
        matches!(
            evaluate_pre_async_admission(AsyncExecutionStrategy::ParallelPreAsync, &nonce_conflict),
            PreAsyncDecision::HoldBehindAsyncBoundary { .. }
        ),
        "shared nonce lane blocks ParallelPreAsync admission"
    );
}

// ============================================================================
// Loopback HTTP JSON-RPC Mock for 100% RPC-Only ArrivalVerifier Tests
// ============================================================================

struct MockBridgeRpcState {
    finalized_number: u64,
    safe_number: u64,
    block_hashes: BTreeMap<u64, B256>,
    logs: Vec<Value>,
    eth_call_responses: BTreeMap<(Address, String), String>,
}

async fn spawn_bridge_mock_rpc(state: Arc<AsyncMutex<MockBridgeRpcState>>) -> Result<Url, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let body = req_str.split("\r\n\r\n").nth(1).unwrap_or("");
                let parsed: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
                let id = parsed.get("id").cloned().unwrap_or_else(|| json!(1));
                let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
                let params = parsed
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();

                let resp = handle_bridge_rpc_call(method, &params, &id, &st).await;
                let payload = resp.to_string();
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = socket.write_all(http_resp.as_bytes()).await;
            });
        }
    });

    Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).map_err(|e| e.to_string())
}

fn mock_block_json(number: u64, hash: B256) -> Value {
    json!({
        "number": format!("0x{number:x}"),
        "hash": format!("{hash:#x}"),
        "parentHash": "0x2222222222222222222222222222222222222222222222222222222222222222",
        "nonce": "0x0000000000000000",
        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
        "stateRoot": "0x3333333333333333333333333333333333333333333333333333333333333333",
        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
        "miner": "0x0000000000000000000000000000000000000000",
        "difficulty": "0x0",
        "extraData": "0x",
        "size": "0x100",
        "gasLimit": "0x1c9c380",
        "gasUsed": "0x5208",
        "timestamp": "0x692a0000",
        "baseFeePerGas": "0x3b9aca00",
        "mixHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
        "transactions": [],
        "uncles": []
    })
}

async fn handle_bridge_rpc_call(
    method: &str,
    params: &[Value],
    id: &Value,
    state: &AsyncMutex<MockBridgeRpcState>,
) -> Value {
    let st = state.lock().await;
    match method {
        "eth_getBlockByNumber" => {
            let tag = params
                .first()
                .and_then(Value::as_str)
                .unwrap_or("finalized");
            let num = match tag {
                "finalized" => st.finalized_number,
                "safe" => st.safe_number,
                hex_num => u64::from_str_radix(hex_num.trim_start_matches("0x"), 16)
                    .unwrap_or(st.finalized_number),
            };
            let hash = st.block_hashes.get(&num).copied().unwrap_or(B256::ZERO);
            json!({ "jsonrpc": "2.0", "id": id, "result": mock_block_json(num, hash) })
        }
        "eth_getBlockByHash" => {
            let hash_str = params.first().and_then(Value::as_str).unwrap_or("");
            let requested = hash_str.parse::<B256>().unwrap_or(B256::ZERO);
            let found = st
                .block_hashes
                .iter()
                .find(|&(_, &h)| h == requested)
                .map(|(&num, &h)| mock_block_json(num, h));
            found.map_or_else(
                || json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }),
                |blk| json!({ "jsonrpc": "2.0", "id": id, "result": blk }),
            )
        }
        "eth_getLogs" => {
            let filter = params.first().cloned().unwrap_or_else(|| json!({}));
            let want_addr = filter.get("address").and_then(|v| {
                v.as_str()
                    .map(|s| vec![s.to_ascii_lowercase()])
                    .or_else(|| {
                        v.as_array().map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_ascii_lowercase)
                                .collect()
                        })
                    })
            });
            let filtered: Vec<Value> = st
                .logs
                .iter()
                .filter(|log| {
                    want_addr.as_ref().is_none_or(|addrs| {
                        let log_addr = log
                            .get("address")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        addrs.contains(&log_addr)
                    })
                })
                .cloned()
                .collect();
            json!({ "jsonrpc": "2.0", "id": id, "result": filtered })
        }
        "eth_call" => {
            let tx_obj = params.first().cloned().unwrap_or_else(|| json!({}));
            let to = tx_obj
                .get("to")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let input_hex = tx_obj
                .get("input")
                .or_else(|| tx_obj.get("data"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let selector = input_hex.get(..10).unwrap_or("").to_owned();
            let result_hex = st
                .eth_call_responses
                .get(&(to, input_hex))
                .or_else(|| st.eth_call_responses.get(&(to, selector)))
                .cloned()
                .unwrap_or_else(|| format!("0x{}", "00".repeat(32)));
            json!({ "jsonrpc": "2.0", "id": id, "result": result_hex })
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("unsupported {method}") }
        }),
    }
}

fn make_rpc_log(
    emitter: Address,
    topics: &[B256],
    data: &[u8],
    block_hash: B256,
    block_number: u64,
    tx_hash: B256,
    log_index: u64,
) -> Value {
    json!({
        "address": format!("{emitter:#x}"),
        "topics": topics.iter().map(|t| format!("{t:#x}")).collect::<Vec<String>>(),
        "data": format!("0x{}", hex::encode(data)),
        "blockHash": format!("{block_hash:#x}"),
        "blockNumber": format!("0x{block_number:x}"),
        "transactionHash": format!("{tx_hash:#x}"),
        "transactionIndex": "0x0",
        "logIndex": format!("0x{log_index:x}"),
        "removed": false
    })
}

fn build_bridge_erpc(chain: Chain, url: Url) -> Result<ErpcClient, RpcError> {
    let mut map = BTreeMap::new();
    map.insert(chain, url);
    let cfg = ErpcConfig::from_endpoints(
        map,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )?;
    ErpcClient::new(cfg)
}

fn build_cctp_v2_mock_state(
    blk_num: u64,
    blk_hash: B256,
    tx_hash: B256,
    delivered: U256,
    cctp_nonce: B256,
) -> MockBridgeRpcState {
    let msg_raw = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: cctp_nonce,
        sender: TEST_SENDER.into_word(),
        finalityThresholdExecuted: 1_000,
        messageBody: AlloyBytes::new(),
    }
    .encode_log_data();
    let mint_raw = MintAndWithdraw {
        mintRecipient: TEST_RECIPIENT,
        amount: delivered,
        mintToken: USDC_BASE,
        feeCollected: U256::from(500_000u64),
    }
    .encode_log_data();

    let mut block_hashes = BTreeMap::new();
    block_hashes.insert(blk_num, blk_hash);
    block_hashes.insert(
        blk_num + 10,
        b256!("9999999999999999999999999999999999999999999999999999999999999999"),
    );

    let mut eth_calls = BTreeMap::new();
    let used_nonce_calldata = format!("0x{}", hex::encode(encode_cctp_v2_used_nonces(cctp_nonce)));
    eth_calls.insert(
        (CCTP_V2_MESSAGE_TRANSMITTER, used_nonce_calldata),
        format!("0x{}", hex::encode(U256::from(1u64).abi_encode())),
    );
    eth_calls.insert(
        (USDC_BASE, selector_hex("balanceOf(address)")),
        format!("0x{}", hex::encode(delivered.abi_encode())),
    );

    MockBridgeRpcState {
        finalized_number: blk_num + 10,
        safe_number: blk_num + 10,
        block_hashes,
        logs: vec![
            make_rpc_log(
                CCTP_V2_MESSAGE_TRANSMITTER,
                msg_raw.topics(),
                msg_raw.data.as_ref(),
                blk_hash,
                blk_num,
                tx_hash,
                0,
            ),
            make_rpc_log(
                CCTP_V2_TOKEN_MESSENGER,
                mint_raw.topics(),
                mint_raw.data.as_ref(),
                blk_hash,
                blk_num,
                tx_hash,
                1,
            ),
        ],
        eth_call_responses: eth_calls,
    }
}

#[tokio::test]
async fn rpc_only_arrival_verifier_checks_cctp_v2_used_nonces_and_forbids_refund() {
    let blk_num = 1_000u64;
    let blk_hash = b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let tx_hash = b256!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let delivered = U256::from(5_000_000_000u64);
    let cctp_nonce = b256!("0101010101010101010101010101010101010101010101010101010101010101");

    let state = Arc::new(AsyncMutex::new(build_cctp_v2_mock_state(
        blk_num, blk_hash, tx_hash, delivered, cctp_nonce,
    )));
    let url = spawn_bridge_mock_rpc(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: U256::from(4_990_000_000u64),
        probe: ArrivalProtocolProbe::CctpV2 {
            message_transmitter: CCTP_V2_MESSAGE_TRANSMITTER,
            token_messenger: CCTP_V2_TOKEN_MESSENGER,
            nonce: cctp_nonce,
        },
    };
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };

    let res = verifier
        .verify_arrival(&req, &window)
        .await
        .expect("CCTP v2 verifies cleanly");
    assert!(
        matches!(
            res,
            ArrivalCheckOutcome::Finalized(VerifiedArrival {
                protocol: BridgeProtocol::CctpV2,
                delivered_amount,
                ..
            }) if delivered_amount == delivered
        ),
        "expected Finalized CCTP v2, got {res:?}"
    );

    // usedNonces(raw_nonce) == 0 MUST fail closed!
    let used_nonce_calldata = format!("0x{}", hex::encode(encode_cctp_v2_used_nonces(cctp_nonce)));
    state.lock().await.eth_call_responses.insert(
        (CCTP_V2_MESSAGE_TRANSMITTER, used_nonce_calldata),
        format!("0x{}", hex::encode(U256::ZERO.abi_encode())),
    );
    assert!(
        matches!(
            verifier.verify_arrival(&req, &window).await,
            Err(BridgeError::ArrivalVerificationFailed { .. })
        ),
        "usedNonces == 0 fails closed"
    );

    // CCTP v2 source refund ALWAYS rejected!
    let refund_err = verifier
        .verify_source_refund(
            &RefundVerificationRequest {
                protocol: BridgeProtocol::CctpV2,
                src_chain: Chain::Base,
                src_contract: CCTP_V2_TOKEN_MESSENGER,
                src_asset: AssetId::erc20(Chain::Base, USDC_BASE),
                refund_recipient: TEST_SENDER,
                intent_id: None,
                min_refund_amount: U256::from(1u64),
            },
            &window,
        )
        .await
        .expect_err("CCTP v2 refund forbidden");
    assert!(
        matches!(
            refund_err,
            BridgeError::ProtocolDoesNotSupportAutomaticRefund(BridgeProtocol::CctpV2)
        ),
        "expected ProtocolDoesNotSupportAutomaticRefund, got {refund_err:?}"
    );
}

struct MultiBridgeFixture {
    blk_num: u64,
    blk_hash: B256,
    delivered: U256,
    deposit_id: U256,
    guid: B256,
    ccip_msg_id: B256,
    off_ramp: Address,
    op_msg_hash: B256,
    state: Arc<AsyncMutex<MockBridgeRpcState>>,
}

fn encode_across_filled_relay(deposit_id: U256, delivered: U256) -> alloy_primitives::LogData {
    FilledRelay {
        inputToken: USDC_ETH.into_word(),
        outputToken: USDC_BASE.into_word(),
        inputAmount: U256::from(5_010_000_000u64),
        outputAmount: delivered,
        repaymentChainId: U256::from(1u64),
        originChainId: U256::from(1u64),
        depositId: deposit_id,
        fillDeadline: 1_800_000_000,
        exclusivityDeadline: 0,
        exclusiveRelayer: B256::ZERO,
        relayer: TEST_SENDER.into_word(),
        depositor: TEST_SENDER.into_word(),
        recipient: TEST_RECIPIENT.into_word(),
        messageHash: B256::ZERO,
        relayExecutionInfo: TestRelayExecInfo {
            updatedRecipient: B256::ZERO,
            updatedMessageHash: B256::ZERO,
            updatedOutputAmount: U256::ZERO,
            fillType: 0,
        },
    }
    .encode_log_data()
}

struct MultiBridgeIds {
    blk_num: u64,
    blk_hash: B256,
    tx_hash: B256,
    delivered: U256,
    deposit_id: U256,
    guid: B256,
    ccip_msg_id: B256,
    off_ramp: Address,
    op_msg_hash: B256,
}

fn build_multi_bridge_logs(ids: &MultiBridgeIds) -> Vec<Value> {
    let entries: [(Address, alloy_primitives::LogData); 6] = [
        (
            ACROSS_V3_SPOKEPOOL_BASE,
            encode_across_filled_relay(ids.deposit_id, ids.delivered),
        ),
        (
            STARGATE_V2_USDC_BASE,
            OFTReceived {
                guid: ids.guid,
                srcEid: layerzero_eid(Chain::EthereumMainnet),
                toAddress: TEST_RECIPIENT,
                amountReceivedLD: ids.delivered,
            }
            .encode_log_data(),
        ),
        (
            ids.off_ramp,
            ExecutionStateChanged {
                sequenceNumber: 1,
                messageId: ids.ccip_msg_id,
                state: 3,
                returnData: AlloyBytes::new(),
            }
            .encode_log_data(),
        ),
        (
            SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
            RelayERC20 {
                token: USDC_BASE,
                from: TEST_SENDER,
                to: TEST_RECIPIENT,
                amount: ids.delivered,
                source: U256::from(Chain::Optimism.chain_id().0),
            }
            .encode_log_data(),
        ),
        (
            L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
            l2_l2_ev::RelayedMessage {
                source: U256::from(Chain::Optimism.chain_id().0),
                nonce: U256::from(42u64),
                messageHash: ids.op_msg_hash,
                returnDataHash: B256::ZERO,
            }
            .encode_log_data(),
        ),
        (
            ACROSS_V3_SPOKEPOOL_ETH,
            ClaimedRelayerRefund {
                l2TokenAddress: USDC_BASE.into_word(),
                refundAddress: TEST_SENDER.into_word(),
                amount: ids.delivered,
                caller: TEST_SENDER,
            }
            .encode_log_data(),
        ),
    ];
    entries
        .into_iter()
        .enumerate()
        .map(|(idx, (addr, raw))| {
            make_rpc_log(
                addr,
                raw.topics(),
                raw.data.as_ref(),
                ids.blk_hash,
                ids.blk_num,
                ids.tx_hash,
                u64::try_from(idx).unwrap_or(0),
            )
        })
        .collect()
}

fn build_multi_bridge_fixture(finalized_offset_signed: i64) -> MultiBridgeFixture {
    let ids = MultiBridgeIds {
        blk_num: 2_000,
        blk_hash: b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        tx_hash: b256!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        delivered: U256::from(5_000_000_000u64),
        deposit_id: U256::from(77_777u64),
        guid: b256!("3333333333333333333333333333333333333333333333333333333333333333"),
        ccip_msg_id: b256!("4444444444444444444444444444444444444444444444444444444444444444"),
        off_ramp: address!("7777777777777777777777777777777777777777"),
        op_msg_hash: b256!("5555555555555555555555555555555555555555555555555555555555555555"),
    };

    let mut block_hashes = BTreeMap::new();
    block_hashes.insert(
        ids.blk_num - 1,
        b256!("1212121212121212121212121212121212121212121212121212121212121212"),
    );
    block_hashes.insert(ids.blk_num, ids.blk_hash);
    block_hashes.insert(
        ids.blk_num + 10,
        b256!("9999999999999999999999999999999999999999999999999999999999999999"),
    );

    let mut eth_calls = BTreeMap::new();
    eth_calls.insert(
        (USDC_BASE, selector_hex("balanceOf(address)")),
        format!("0x{}", hex::encode(ids.delivered.abi_encode())),
    );
    eth_calls.insert(
        (
            L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
            selector_hex("successfulMessages(bytes32)"),
        ),
        format!("0x{}", hex::encode(true.abi_encode())),
    );

    let finalized_number = ids.blk_num.saturating_add_signed(finalized_offset_signed);
    let state = Arc::new(AsyncMutex::new(MockBridgeRpcState {
        finalized_number,
        safe_number: finalized_number,
        block_hashes,
        logs: build_multi_bridge_logs(&ids),
        eth_call_responses: eth_calls,
    }));

    MultiBridgeFixture {
        blk_num: ids.blk_num,
        blk_hash: ids.blk_hash,
        delivered: ids.delivered,
        deposit_id: ids.deposit_id,
        guid: ids.guid,
        ccip_msg_id: ids.ccip_msg_id,
        off_ramp: ids.off_ramp,
        op_msg_hash: ids.op_msg_hash,
        state,
    }
}

#[tokio::test]
async fn rpc_only_arrival_verifier_handles_across_unfinalized_reorg_and_refund() {
    let fx = build_multi_bridge_fixture(-1);
    let url = spawn_bridge_mock_rpc(Arc::clone(&fx.state))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: fx.blk_num,
        to_block: fx.blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    let across_req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: U256::from(4_990_000_000u64),
        probe: ArrivalProtocolProbe::AcrossV3 {
            spoke_pool: ACROSS_V3_SPOKEPOOL_BASE,
            deposit_id: fx.deposit_id,
        },
    };

    assert!(
        matches!(
            verifier
                .verify_arrival(&across_req, &window)
                .await
                .expect("check"),
            ArrivalCheckOutcome::ObservedUnfinalized { .. }
        ),
        "unfinalized block returns ObservedUnfinalized"
    );
    fx.state.lock().await.block_hashes.insert(
        fx.blk_num,
        b256!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
    );
    assert_eq!(
        verifier
            .verify_arrival(&across_req, &window)
            .await
            .expect("reorg"),
        ArrivalCheckOutcome::Reorged {
            evicted_block_hash: fx.blk_hash
        },
        "evicted block returns Reorged"
    );

    {
        let mut st = fx.state.lock().await;
        st.finalized_number = fx.blk_num + 10;
        st.block_hashes.insert(fx.blk_num, fx.blk_hash);
    }
    assert!(
        matches!(
            verifier
                .verify_source_refund(
                    &RefundVerificationRequest {
                        protocol: BridgeProtocol::AcrossV3,
                        src_chain: Chain::Base,
                        src_contract: ACROSS_V3_SPOKEPOOL_ETH,
                        src_asset: AssetId::erc20(Chain::Base, USDC_BASE),
                        refund_recipient: TEST_SENDER,
                        intent_id: None,
                        min_refund_amount: fx.delivered,
                    },
                    &window,
                )
                .await
                .expect("refund"),
            RefundCheckOutcome::Refunded {
                refunded_amount,
                ..
            } if refunded_amount == fx.delivered
        ),
        "Across canonical source refund verified"
    );
}

#[tokio::test]
async fn rpc_only_arrival_verifier_handles_stargate_ccip_and_superchain() {
    let fx = build_multi_bridge_fixture(10);
    let url = spawn_bridge_mock_rpc(Arc::clone(&fx.state))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: fx.blk_num,
        to_block: fx.blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };

    assert!(
        matches!(
            verifier
                .verify_arrival(
                    &ArrivalVerificationRequest {
                        src_chain: Chain::EthereumMainnet,
                        dst_chain: Chain::Base,
                        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
                        recipient: TEST_RECIPIENT,
                        min_amount_out: fx.delivered,
                        probe: ArrivalProtocolProbe::StargateV2 {
                            dst_pool: STARGATE_V2_USDC_BASE,
                            guid: fx.guid,
                        },
                    },
                    &window,
                )
                .await
                .expect("stargate"),
            ArrivalCheckOutcome::Finalized(_)
        ),
        "Stargate OFTReceived finalized"
    );
    assert!(
        matches!(
            verifier
                .verify_arrival(
                    &ArrivalVerificationRequest {
                        src_chain: Chain::EthereumMainnet,
                        dst_chain: Chain::Base,
                        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
                        recipient: TEST_RECIPIENT,
                        min_amount_out: fx.delivered,
                        probe: ArrivalProtocolProbe::ChainlinkCcip {
                            off_ramp: fx.off_ramp,
                            message_id: fx.ccip_msg_id,
                        },
                    },
                    &window,
                )
                .await
                .expect("ccip"),
            ArrivalCheckOutcome::NeedsManualRelay {
                protocol: BridgeProtocol::ChainlinkCcip,
                ..
            }
        ),
        "CCIP state=3 FAILURE triggers NeedsManualRelay"
    );
    assert!(
        matches!(
            verifier
                .verify_arrival(
                    &ArrivalVerificationRequest {
                        src_chain: Chain::Optimism,
                        dst_chain: Chain::Base,
                        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
                        recipient: TEST_RECIPIENT,
                        min_amount_out: fx.delivered,
                        probe: ArrivalProtocolProbe::SuperchainErc20 {
                            token_bridge: SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
                            messenger: L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
                            expected_nonce: U256::from(42u64),
                            expected_msg_hash: fx.op_msg_hash,
                        },
                    },
                    &window,
                )
                .await
                .expect("superchain"),
            ArrivalCheckOutcome::Finalized(_)
        ),
        "SuperchainERC20 finalized"
    );
}

fn finalized_mock_state(blk_num: u64, blk_hash: B256, balance: U256) -> MockBridgeRpcState {
    let mut block_hashes = BTreeMap::new();
    block_hashes.insert(blk_num, blk_hash);
    block_hashes.insert(
        blk_num + 10,
        b256!("9999999999999999999999999999999999999999999999999999999999999999"),
    );
    let mut eth_call_responses = BTreeMap::new();
    eth_call_responses.insert(
        (USDC_BASE, selector_hex("balanceOf(address)")),
        format!("0x{}", hex::encode(balance.abi_encode())),
    );
    MockBridgeRpcState {
        finalized_number: blk_num + 10,
        safe_number: blk_num + 10,
        block_hashes,
        logs: Vec::new(),
        eth_call_responses,
    }
}

#[tokio::test]
async fn ccip_arrival_rejects_missing_same_tx_transfer_and_native_asset() {
    let blk_num = 3_000u64;
    let blk_hash = B256::repeat_byte(0xAA);
    let tx_hash = B256::repeat_byte(0xBB);
    let delivered = U256::from(2_500_000_000u64);
    let off_ramp = address!("7777777777777777777777777777777777777777");
    let msg_id = B256::repeat_byte(0xCC);
    let mut st = finalized_mock_state(blk_num, blk_hash, delivered);
    let ccip_ok = ExecutionStateChanged {
        sequenceNumber: 2,
        messageId: msg_id,
        state: 2,
        returnData: AlloyBytes::new(),
    }
    .encode_log_data();
    st.logs.push(make_rpc_log(
        off_ramp,
        ccip_ok.topics(),
        ccip_ok.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        0,
    ));
    let state = Arc::new(AsyncMutex::new(st));
    let url = spawn_bridge_mock_rpc(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };

    // 1. Native asset rejected for CCIP.
    let native_req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::native(Chain::Base),
        recipient: TEST_RECIPIENT,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::ChainlinkCcip {
            off_ramp,
            message_id: msg_id,
        },
    };
    assert!(matches!(
        verifier.verify_arrival(&native_req, &window).await,
        Err(BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::ChainlinkCcip,
            ..
        })
    ));

    // 2. ExecutionStateChanged(SUCCESS) WITHOUT same-tx ERC-20 Transfer MUST fail closed!
    let erc20_req = ArrivalVerificationRequest {
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        ..native_req
    };
    assert!(
        matches!(
            verifier.verify_arrival(&erc20_req, &window).await,
            Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::ChainlinkCcip,
                ..
            })
        ),
        "must never fabricate delivered_amount when same-tx ERC-20 Transfer is missing"
    );

    // 3. Adding matching same-tx ERC-20 Transfer to recipient verifies Finalized with exact amount!
    let xfer = Transfer {
        from: off_ramp,
        to: TEST_RECIPIENT,
        value: delivered,
    }
    .encode_log_data();
    state.lock().await.logs.push(make_rpc_log(
        USDC_BASE,
        xfer.topics(),
        xfer.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        1,
    ));
    assert!(matches!(
        verifier
            .verify_arrival(&erc20_req, &window)
            .await
            .expect("ccip finalized"),
        ArrivalCheckOutcome::Finalized(VerifiedArrival {
            delivered_amount,
            ..
        }) if delivered_amount == delivered
    ));
}

fn erc20_transfer_log(
    from: Address,
    to: Address,
    value: U256,
    blk_hash: B256,
    blk_num: u64,
    tx_hash: B256,
    log_idx: u64,
) -> Value {
    let raw = Transfer { from, to, value }.encode_log_data();
    make_rpc_log(
        USDC_BASE,
        raw.topics(),
        raw.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        log_idx,
    )
}

const fn relay_test_requests(
    delivered: U256,
    request_id: B256,
) -> (ArrivalVerificationRequest, RefundVerificationRequest) {
    (
        ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            recipient: TEST_RECIPIENT,
            min_amount_out: delivered,
            probe: ArrivalProtocolProbe::Relay {
                dst_router: RELAY_ROUTER,
                request_id,
            },
        },
        RefundVerificationRequest {
            protocol: BridgeProtocol::Relay,
            src_chain: Chain::Base,
            src_contract: RELAY_ROUTER,
            src_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            refund_recipient: TEST_SENDER,
            intent_id: None,
            min_refund_amount: delivered,
        },
    )
}

fn relay_solver_v2_log(
    request_id: B256,
    delivered: U256,
    blk_hash: B256,
    blk_num: u64,
    tx_hash: B256,
    log_idx: u64,
) -> Value {
    let solver = relay_v2_ev::SolverCallExecuted {
        to: TEST_RECIPIENT,
        data: AlloyBytes::copy_from_slice(request_id.as_slice()),
        amount: delivered,
    }
    .encode_log_data();
    make_rpc_log(
        RELAY_ROUTER,
        solver.topics(),
        solver.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        log_idx,
    )
}

#[tokio::test]
async fn relay_fill_and_refund_reject_unrelated_erc20_transfers() {
    let (blk_num, blk_hash, tx_unrelated, tx_router) = (
        3_100u64,
        B256::repeat_byte(0xAD),
        B256::repeat_byte(0xB1),
        B256::repeat_byte(0xB2),
    );
    let request_id = B256::repeat_byte(0xF3);
    let delivered = U256::from(1_000_000_000u64);
    let unrelated = address!("9999999999999999999999999999999999999999");

    let mut st = finalized_mock_state(blk_num, blk_hash, delivered);
    st.logs.extend([
        erc20_transfer_log(
            unrelated,
            TEST_RECIPIENT,
            delivered,
            blk_hash,
            blk_num,
            tx_unrelated,
            0,
        ),
        erc20_transfer_log(
            unrelated,
            TEST_SENDER,
            delivered,
            blk_hash,
            blk_num,
            tx_unrelated,
            1,
        ),
    ]);
    let state = Arc::new(AsyncMutex::new(st));
    let url = spawn_bridge_mock_rpc(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    let (fill_req, refund_req) = relay_test_requests(delivered, request_id);

    assert_eq!(
        verifier
            .verify_arrival(&fill_req, &window)
            .await
            .expect("ok"),
        ArrivalCheckOutcome::Pending,
        "unrelated ERC-20 transfer rejected for Relay fill"
    );
    assert_eq!(
        verifier
            .verify_source_refund(&refund_req, &window)
            .await
            .expect("ok"),
        RefundCheckOutcome::Pending,
        "unrelated ERC-20 transfer rejected for Relay refund"
    );

    state.lock().await.logs.extend([
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            delivered,
            blk_hash,
            blk_num,
            tx_router,
            2,
        ),
        relay_solver_v2_log(request_id, delivered, blk_hash, blk_num, tx_router, 3),
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_SENDER,
            delivered,
            blk_hash,
            blk_num,
            tx_router,
            4,
        ),
    ]);
    assert!(matches!(
        verifier
            .verify_arrival(&fill_req, &window)
            .await
            .expect("ok"),
        ArrivalCheckOutcome::Finalized(_)
    ));
    assert!(matches!(
        verifier
            .verify_source_refund(&refund_req, &window)
            .await
            .expect("ok"),
        RefundCheckOutcome::Refunded { .. }
    ));
}

#[tokio::test]
async fn hyperlane_arrival_requires_same_tx_mailbox_process_id() {
    let blk_num = 3_200u64;
    let blk_hash = B256::repeat_byte(0xAE);
    let tx_fill = B256::repeat_byte(0xC1);
    let tx_other = B256::repeat_byte(0xC2);
    let delivered = U256::from(3_000_000_000u64);
    let warp_route = address!("5555555555555555555555555555555555555555");
    let mailbox = address!("6666666666666666666666666666666666666666");
    let msg_id = B256::repeat_byte(0xD1);

    let mut st = finalized_mock_state(blk_num, blk_hash, delivered);
    st.eth_call_responses.insert(
        (mailbox, selector_hex("delivered(bytes32)")),
        format!("0x{}", hex::encode(true.abi_encode())),
    );
    let hyp_recv = ReceivedTransferRemote {
        origin: hyperlane_domain(Chain::EthereumMainnet),
        recipient: TEST_RECIPIENT.into_word(),
        amount: delivered,
    }
    .encode_log_data();
    let proc_id = ProcessId { messageId: msg_id }.encode_log_data();
    st.logs.extend([
        make_rpc_log(
            warp_route,
            hyp_recv.topics(),
            hyp_recv.data.as_ref(),
            blk_hash,
            blk_num,
            tx_fill,
            0,
        ),
        make_rpc_log(
            mailbox,
            proc_id.topics(),
            proc_id.data.as_ref(),
            blk_hash,
            blk_num,
            tx_other,
            1,
        ),
    ]);

    let state = Arc::new(AsyncMutex::new(st));
    let url = spawn_bridge_mock_rpc(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    let req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::Hyperlane {
            dst_warp_route: warp_route,
            dst_mailbox: mailbox,
            message_id: msg_id,
        },
    };

    assert_eq!(
        verifier.verify_arrival(&req, &window).await.expect("check"),
        ArrivalCheckOutcome::Pending,
        "ProcessId in different tx rejected"
    );
    state.lock().await.logs.push(make_rpc_log(
        mailbox,
        proc_id.topics(),
        proc_id.data.as_ref(),
        blk_hash,
        blk_num,
        tx_fill,
        2,
    ));
    assert!(matches!(
        verifier.verify_arrival(&req, &window).await.expect("ok"),
        ArrivalCheckOutcome::Finalized(_)
    ));
}

#[tokio::test]
async fn native_op_stack_arrival_requires_same_tx_relayed_message() {
    let blk_num = 3_300u64;
    let blk_hash = B256::repeat_byte(0xAF);
    let tx_fill = B256::repeat_byte(0xC3);
    let tx_other = B256::repeat_byte(0xC4);
    let delivered = U256::from(3_000_000_000u64);
    let op_hash = B256::repeat_byte(0xD2);

    let mut st = finalized_mock_state(blk_num, blk_hash, delivered);
    st.eth_call_responses.insert(
        (
            OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
            selector_hex("successfulMessages(bytes32)"),
        ),
        format!("0x{}", hex::encode(true.abi_encode())),
    );
    let op_fin = ERC20BridgeFinalized {
        localToken: USDC_BASE,
        remoteToken: USDC_ETH,
        from: TEST_SENDER,
        to: TEST_RECIPIENT,
        amount: delivered,
        extraData: AlloyBytes::new(),
    }
    .encode_log_data();
    let rel_msg = RelayedMessage { msgHash: op_hash }.encode_log_data();
    st.logs.extend([
        make_rpc_log(
            OP_L2_STANDARD_BRIDGE_PREDEPLOY,
            op_fin.topics(),
            op_fin.data.as_ref(),
            blk_hash,
            blk_num,
            tx_fill,
            0,
        ),
        make_rpc_log(
            OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
            rel_msg.topics(),
            rel_msg.data.as_ref(),
            blk_hash,
            blk_num,
            tx_other,
            1,
        ),
    ]);

    let state = Arc::new(AsyncMutex::new(st));
    let url = spawn_bridge_mock_rpc(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    let req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::NativeOpStack {
            dst_bridge: OP_L2_STANDARD_BRIDGE_PREDEPLOY,
            messenger: OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
            expected_msg_hash: op_hash,
        },
    };

    assert_eq!(
        verifier.verify_arrival(&req, &window).await.expect("check"),
        ArrivalCheckOutcome::Pending,
        "RelayedMessage in different tx rejected"
    );
    state.lock().await.logs.push(make_rpc_log(
        OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
        rel_msg.topics(),
        rel_msg.data.as_ref(),
        blk_hash,
        blk_num,
        tx_fill,
        2,
    ));
    assert!(matches!(
        verifier.verify_arrival(&req, &window).await.expect("ok"),
        ArrivalCheckOutcome::Finalized(_)
    ));
}

// ============================================================================
// Durable redb CrossChainSagaStore Tests (Multi-Saga CAS, CCTP v2, Reorgs, Crash)
// ============================================================================

const fn default_emitter_for(protocol: BridgeProtocol) -> Address {
    match protocol {
        BridgeProtocol::AcrossV3 => ACROSS_V3_SPOKEPOOL_BASE,
        BridgeProtocol::CctpV2 => CCTP_V2_MESSAGE_TRANSMITTER,
        BridgeProtocol::StargateV2 => STARGATE_V2_USDC_BASE,
        BridgeProtocol::ChainlinkCcip => address!("7777777777777777777777777777777777777777"),
        BridgeProtocol::Everclear => address!("8888888888888888888888888888888888888888"),
        BridgeProtocol::Relay => RELAY_ROUTER,
        BridgeProtocol::Hyperlane => address!("5555555555555555555555555555555555555555"),
        BridgeProtocol::SuperchainErc20 => SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
        BridgeProtocol::NativeOpStack => OP_L2_STANDARD_BRIDGE_PREDEPLOY,
    }
}

fn default_corr_for(protocol: BridgeProtocol, tag: u8) -> SourceBridgeCorrelationId {
    let nz = tag.max(1);
    match protocol {
        BridgeProtocol::AcrossV3 => SourceBridgeCorrelationId::AcrossDepositId(U256::from(nz)),
        BridgeProtocol::CctpV2 => {
            SourceBridgeCorrelationId::CctpMessageNonce(B256::repeat_byte(nz))
        }
        BridgeProtocol::StargateV2 => {
            SourceBridgeCorrelationId::StargateGuid(B256::repeat_byte(nz))
        }
        BridgeProtocol::ChainlinkCcip => {
            SourceBridgeCorrelationId::CcipMessageId(B256::repeat_byte(nz))
        }
        BridgeProtocol::Everclear => {
            SourceBridgeCorrelationId::EverclearIntentId(B256::repeat_byte(nz))
        }
        BridgeProtocol::Relay => SourceBridgeCorrelationId::RelayRequestId(B256::repeat_byte(nz)),
        BridgeProtocol::Hyperlane => {
            SourceBridgeCorrelationId::HyperlaneMessageId(B256::repeat_byte(nz))
        }
        BridgeProtocol::SuperchainErc20 => {
            SourceBridgeCorrelationId::SuperchainMessageHash(B256::repeat_byte(nz))
        }
        BridgeProtocol::NativeOpStack => {
            SourceBridgeCorrelationId::OpStackMessageHash(B256::repeat_byte(nz))
        }
    }
}

fn create_and_confirm_saga_with_corr(
    store: &CrossChainSagaStore,
    saga_byte: u8,
    protocol: BridgeProtocol,
    strategy: AsyncExecutionStrategy,
    source_bridge_id: SourceBridgeCorrelationId,
) -> Result<B256, BridgeError> {
    let saga_id = B256::repeat_byte(saga_byte);
    let _ = store.create_saga(CreateSagaRequest {
        saga_id,
        boundary_id: BoundaryId(u32::from(saga_byte)),
        protocol,
        strategy,
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        sender: TEST_SENDER,
        recipient: TEST_RECIPIENT,
        expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        expected_dst_emitter: default_emitter_for(protocol),
        expected_source_bridge_id: None,
        amount_in: U256::from(10_000_000u64),
        min_amount_out: U256::from(9_900_000u64),
        fill_deadline_unix_secs: 2_000,
        sla_timeout_unix_secs: 1_500,
        now_unix_secs: 1_000,
    })?;
    let _ = store.record_source_broadcasted(
        saga_id,
        SourceBroadcastRecord {
            source_exec_id: ExecutionId(B256::repeat_byte(saga_byte.wrapping_add(100))),
            approval_expires_at_unix_secs: 1_200,
            source_nonce_lease_digest: B256::repeat_byte(saga_byte.wrapping_add(50)),
            source_tx_hash: B256::repeat_byte(saga_byte.wrapping_add(75)),
            now_unix_secs: 1_010,
        },
    )?;
    let _ = store.record_source_confirmed(
        saga_id,
        SourceConfirmationRecord {
            source_block_hash: B256::repeat_byte(saga_byte.wrapping_add(10)),
            source_block_number: 26_514_900,
            source_bridge_id,
            now_unix_secs: 1_020,
        },
    )?;
    Ok(saga_id)
}

fn create_and_confirm_saga(
    store: &CrossChainSagaStore,
    saga_byte: u8,
    protocol: BridgeProtocol,
    strategy: AsyncExecutionStrategy,
) -> Result<B256, BridgeError> {
    create_and_confirm_saga_with_corr(
        store,
        saga_byte,
        protocol,
        strategy,
        default_corr_for(protocol, saga_byte),
    )
}

#[test]
fn concurrent_multi_saga_global_receipt_res_cas_elects_exactly_one_winner() {
    let dir = TempDir::new().expect("create tempdir");
    let store = Arc::new(
        CrossChainSagaStore::open(dir.path().join("cas_sagas.redb")).expect("open saga store"),
    );
    let contested_corr = SourceBridgeCorrelationId::AcrossDepositId(U256::from(999u64));
    let saga_ids: Vec<B256> = (1u8..=8u8)
        .map(|i| {
            create_and_confirm_saga_with_corr(
                &store,
                i,
                BridgeProtocol::AcrossV3,
                AsyncExecutionStrategy::ParallelPreAsync,
                contested_corr,
            )
            .expect("create & confirm saga")
        })
        .collect();

    let shared_receipt_key =
        contested_corr.canonical_receipt_key(Chain::EthereumMainnet, Chain::Base);
    let arrival = VerifiedArrival {
        protocol: BridgeProtocol::AcrossV3,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
        source_bridge_id: contested_corr,
        receipt_key: shared_receipt_key,
        dst_tx_hash: b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        dst_log_index: 4,
        dst_block_hash: b256!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        dst_block_number: 63_457_000,
        delivered_amount: U256::from(9_980_000u64),
        recipient: TEST_RECIPIENT,
    };

    let outcomes: Vec<(B256, ReservationCasOutcome)> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(saga_ids.len());
        for &sid in &saga_ids {
            let st = Arc::clone(&store);
            handles.push(scope.spawn(move || {
                let res = st
                    .finalize_and_reserve_credit(sid, &arrival, 1_100)
                    .expect("CAS succeeds");
                (sid, res)
            }));
        }
        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            results.push(handle.join().expect("join thread"));
        }
        results
    });

    let mut winners = Vec::new();
    let mut losers = Vec::new();
    let mut already_self_count = 0usize;
    for (sid, outcome) in &outcomes {
        match outcome {
            ReservationCasOutcome::Reserved(grant) => {
                assert_eq!(grant.saga_id, *sid, "grant matches winner");
                winners.push(*sid);
            }
            ReservationCasOutcome::SupersededBy { winner_saga_id } => {
                losers.push((*sid, *winner_saga_id));
            }
            ReservationCasOutcome::AlreadyReservedBySelf(_) => {
                already_self_count += 1;
            }
        }
    }

    assert_eq!(
        already_self_count, 0,
        "initial race cannot return AlreadyReservedBySelf"
    );
    assert_eq!(winners.len(), 1, "EXACTLY ONE saga wins receipt_res CAS");
    assert_eq!(losers.len(), 7, "ALL 7 losers become DuplicateSuperseded");
    let winner_id = *winners.first().expect("winner");
    for (loser_id, reported_winner) in losers {
        assert_eq!(reported_winner, winner_id, "loser observes exact winner");
        let rec = store.load_saga(loser_id).expect("load").expect("exists");
        assert_eq!(rec.state, SagaState::DuplicateSuperseded, "superseded");
        assert_eq!(rec.reserve_count, 0, "zero reserve count");
    }

    let replay = store
        .finalize_and_reserve_credit(winner_id, &arrival, 1_105)
        .expect("idempotent replay");
    assert!(
        matches!(replay, ReservationCasOutcome::AlreadyReservedBySelf(_)),
        "duplicate fill log is idempotent no-op"
    );
    let res_row = store
        .load_receipt_reservation(shared_receipt_key)
        .expect("load receipt_res")
        .expect("exists");
    assert_eq!(res_row.claim_count, 1, "global claim_count strictly 1");
    store
        .verify_store_invariants()
        .expect("all TLA+ invariants pass");
}

#[test]
fn cctp_v2_stall_transitions_to_needs_manual_relay_and_forbids_refund() {
    let dir = TempDir::new().expect("create tempdir");
    let store =
        CrossChainSagaStore::open(dir.path().join("cctp_saga.redb")).expect("open saga store");
    let saga_id = create_and_confirm_saga(
        &store,
        15,
        BridgeProtocol::CctpV2,
        AsyncExecutionStrategy::SequentialSourceFirst,
    )
    .expect("create CCTP saga");

    assert!(
        matches!(
            store.handle_timeout(saga_id, 1_499),
            Err(BridgeError::IllegalSagaTransition { .. })
        ),
        "premature CCTP timeout rejected"
    );
    let stalled = store
        .handle_timeout(saga_id, 1_500)
        .expect("CCTP stall transitions to NeedsManualRelay");
    assert_eq!(
        stalled.state,
        SagaState::NeedsManualRelay,
        "CCTP v2 transitions to NeedsManualRelay, never Refunded"
    );
    assert!(
        matches!(
            store.record_refunded(
                saga_id,
                b256!("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"),
                1_600,
            ),
            Err(BridgeError::ProtocolDoesNotSupportAutomaticRefund(
                BridgeProtocol::CctpV2
            ))
        ),
        "CCTP v2 automatic refund prohibited"
    );
    store
        .verify_store_invariants()
        .expect("CCTP v2 invariants pass");
}

fn drive_reorgs_crash_and_reserve(
    db_path: &std::path::Path,
) -> Result<(CrossChainSagaStore, B256), BridgeError> {
    let store = CrossChainSagaStore::open(db_path)?;
    let saga_id = create_and_confirm_saga(
        &store,
        22,
        BridgeProtocol::AcrossV3,
        AsyncExecutionStrategy::ParallelPreAsync,
    )?;
    // Mismatched evicted_source_block_hash MUST be rejected!
    if store
        .record_source_reorged(saga_id, B256::repeat_byte(0xFF), 1_029)
        .is_ok()
    {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: SagaState::SourceConfirmed,
            attempted: "record_source_reorged_wrong_hash",
            detail: "expected wrong evicted_source_block_hash to fail".into(),
        });
    }
    let _ = store.record_source_reorged(saga_id, B256::repeat_byte(32), 1_030)?;
    let corr = default_corr_for(BridgeProtocol::AcrossV3, 22);
    let _ = store.record_source_confirmed(
        saga_id,
        SourceConfirmationRecord {
            source_block_hash: B256::repeat_byte(33),
            source_block_number: 26_514_905,
            source_bridge_id: corr,
            now_unix_secs: 1_040,
        },
    )?;

    let receipt_key = corr.canonical_receipt_key(Chain::EthereumMainnet, Chain::Base);
    let unfin_blk = b256!("7777777777777777777777777777777777777777777777777777777777777777");
    let _ = store.record_dest_fill_observed(
        saga_id,
        ObservedDestFill {
            receipt_key,
            source_bridge_id: corr,
            dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
            dst_block_hash: unfin_blk,
            dst_block_number: 63_457_010,
            now_unix_secs: 1_050,
        },
    )?;
    let _ = store.record_dest_reorged(saga_id, unfin_blk, 1_060)?;
    drop(store);

    let recovered = CrossChainSagaStore::open(db_path)?;
    let arrival = VerifiedArrival {
        protocol: BridgeProtocol::AcrossV3,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
        source_bridge_id: corr,
        receipt_key,
        dst_tx_hash: b256!("6666666666666666666666666666666666666666666666666666666666666666"),
        dst_log_index: 1,
        dst_block_hash: b256!("5555555555555555555555555555555555555555555555555555555555555555"),
        dst_block_number: 63_457_050,
        delivered_amount: U256::from(9_950_000u64),
        recipient: TEST_RECIPIENT,
    };
    let _ = recovered.finalize_and_reserve_credit(saga_id, &arrival, 1_100)?;
    Ok((recovered, saga_id))
}

#[test]
fn independent_reorgs_crash_recovery_hold_and_exact_exec_id_settlement() {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join("lifecycle.redb");
    let (recovered, saga_id) =
        drive_reorgs_crash_and_reserve(&db_path).expect("reorg + crash recovery + reservation");

    let active = recovered.list_active_sagas().expect("list active");
    assert_eq!(active.len(), 1, "one active saga survives restart");
    assert_eq!(
        active.first().expect("saga").state,
        SagaState::CreditReserved,
        "reserved cleanly after DestReorged crash recovery"
    );

    let exec_v1 = ExecutionId(b256!(
        "1010101010101010101010101010101010101010101010101010101010101010"
    ));
    assert!(
        matches!(
            recovered.approve_post_async(ApprovePostAsyncRequest {
                saga_id,
                post_exec_id: exec_v1,
                spend_amt: U256::from(9_950_001u64),
                expires_at_unix_secs: 1_200,
                now_unix_secs: 1_110,
            }),
            Err(BridgeError::InsufficientDeliveredCredit { .. })
        ),
        "overspend rejected"
    );

    let proof_v1 = recovered
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_v1,
            spend_amt: U256::from(9_950_000u64),
            expires_at_unix_secs: 1_200,
            now_unix_secs: 1_110,
        })
        .expect("v1 approval");
    assert_eq!(
        proof_v1.reservation_digest,
        proof_v1.compute_digest(),
        "proof digest authenticated"
    );
    let _ = recovered
        .enter_recoverable_custody_hold(saga_id, "approval expired", 1_205)
        .expect("enter hold");

    let exec_v2 = ExecutionId(b256!(
        "2020202020202020202020202020202020202020202020202020202020202020"
    ));
    let _ = recovered
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_v2,
            spend_amt: U256::from(9_900_000u64),
            expires_at_unix_secs: 1_400,
            now_unix_secs: 1_250,
        })
        .expect("v2 approval");

    let mk_proof = |exec: ExecutionId, amt: u64| {
        ConfirmedDestExecutionProof::new_verified_succeeded(
            exec,
            U256::from(amt),
            Chain::Base,
            B256::repeat_byte(0xAB),
            B256::repeat_byte(0xBC),
            63_457_060,
        )
    };
    assert!(
        matches!(
            recovered.commit_post_async_settled(saga_id, &mk_proof(exec_v1, 9_900_000), 1_300),
            Err(BridgeError::ApprovalInvalid { .. })
        ),
        "stale exec_v1 rejected"
    );
    assert!(
        matches!(
            recovered.commit_post_async_settled(saga_id, &mk_proof(exec_v2, 9_950_000), 1_300),
            Err(BridgeError::ApprovalInvalid { .. })
        ),
        "mismatched spend_amt rejected"
    );

    let settled = recovered
        .commit_post_async_settled(saga_id, &mk_proof(exec_v2, 9_900_000), 1_300)
        .expect("exact approved (exec_v2, 9_900_000) settles");
    assert_eq!(settled.state, SagaState::Settled, "Settled");
    recovered
        .verify_store_invariants()
        .expect("all TLA+ invariants pass");
}

#[test]
fn b1_live_store_boundary_verification_rejects_held_expired_and_mismatched_spend() {
    let dir = TempDir::new().expect("tempdir");
    let store = CrossChainSagaStore::open(dir.path().join("b1.redb")).expect("open store");
    let saga_id = create_and_confirm_saga(
        &store,
        31,
        BridgeProtocol::AcrossV3,
        AsyncExecutionStrategy::ParallelPreAsync,
    )
    .expect("create saga");
    let corr = default_corr_for(BridgeProtocol::AcrossV3, 31);
    let arrival = VerifiedArrival {
        protocol: BridgeProtocol::AcrossV3,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
        source_bridge_id: corr,
        receipt_key: corr.canonical_receipt_key(Chain::EthereumMainnet, Chain::Base),
        dst_tx_hash: B256::repeat_byte(0xA1),
        dst_log_index: 0,
        dst_block_hash: B256::repeat_byte(0xB1),
        dst_block_number: 63_458_000,
        delivered_amount: U256::from(9_950_000u64),
        recipient: TEST_RECIPIENT,
    };
    let _ = store
        .finalize_and_reserve_credit(saga_id, &arrival, 1_100)
        .expect("reserve");
    let exec_id = ExecutionId(B256::repeat_byte(0xE1));
    let spend = U256::from(9_900_000u64);
    let _ = store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_id,
            spend_amt: spend,
            expires_at_unix_secs: 1_500,
            now_unix_secs: 1_110,
        })
        .expect("approve");

    let live = store
        .verify_live_post_async_boundary(BoundaryId(31), exec_id, spend, 1_200)
        .expect("live store verification passes");
    assert_eq!(live.reservation_digest, live.compute_digest());
    assert_eq!(live.approval_version, 1);

    // Mismatched exec_id, mismatched spend, and expired timestamp ALL fail closed!
    assert!(matches!(
        store.verify_live_post_async_boundary(
            BoundaryId(31),
            ExecutionId(B256::repeat_byte(0xE2)),
            spend,
            1_200,
        ),
        Err(BridgeError::ApprovalInvalid { .. })
    ));
    assert!(matches!(
        store.verify_live_post_async_boundary(
            BoundaryId(31),
            exec_id,
            spend + U256::from(1u64),
            1_200
        ),
        Err(BridgeError::ApprovalInvalid { .. })
    ));
    assert!(matches!(
        store.verify_live_post_async_boundary(BoundaryId(31), exec_id, spend, 1_500),
        Err(BridgeError::ApprovalInvalid { .. })
    ));

    // Once placed on RecoverableCustodyHold, live boundary verification MUST reject immediately!
    let _ = store
        .enter_recoverable_custody_hold(saga_id, "operator hold", 1_250)
        .expect("hold");
    assert!(matches!(
        store.verify_live_post_async_boundary(BoundaryId(31), exec_id, spend, 1_260),
        Err(BridgeError::ApprovalInvalid { .. })
    ));
}

#[test]
fn b2_two_legitimate_across_transfers_cannot_cross_credit_wrong_saga() {
    let dir = TempDir::new().expect("tempdir");
    let store = CrossChainSagaStore::open(dir.path().join("b2.redb")).expect("open store");
    let corr1 = SourceBridgeCorrelationId::AcrossDepositId(U256::from(1_001u64));
    let corr2 = SourceBridgeCorrelationId::AcrossDepositId(U256::from(1_002u64));
    let saga1 = create_and_confirm_saga_with_corr(
        &store,
        41,
        BridgeProtocol::AcrossV3,
        AsyncExecutionStrategy::ParallelPreAsync,
        corr1,
    )
    .expect("saga1");
    let saga2 = create_and_confirm_saga_with_corr(
        &store,
        42,
        BridgeProtocol::AcrossV3,
        AsyncExecutionStrategy::ParallelPreAsync,
        corr2,
    )
    .expect("saga2");

    // Probe for Transfer #1 fails validate_arrival_request_against_saga on Saga #2!
    let saga2_rec = store.load_saga(saga2).expect("load").expect("exists");
    let req1 = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: U256::from(9_900_000u64),
        probe: ArrivalProtocolProbe::AcrossV3 {
            spoke_pool: ACROSS_V3_SPOKEPOOL_BASE,
            deposit_id: U256::from(1_001u64),
        },
    };
    assert!(matches!(
        validate_arrival_request_against_saga(&req1, &saga2_rec),
        Err(BridgeError::ArrivalVerificationFailed { .. })
    ));

    // Observed fill AND finalized arrival for Transfer #1 BOTH fail closed against Saga #2!
    let rk1 = corr1.canonical_receipt_key(Chain::EthereumMainnet, Chain::Base);
    let obs1 = ObservedDestFill {
        receipt_key: rk1,
        source_bridge_id: corr1,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
        dst_block_hash: B256::repeat_byte(0xC1),
        dst_block_number: 63_459_000,
        now_unix_secs: 1_100,
    };
    assert!(matches!(
        store.record_dest_fill_observed(saga2, obs1),
        Err(BridgeError::ArrivalVerificationFailed { .. })
    ));
    let arrival1 = VerifiedArrival {
        protocol: BridgeProtocol::AcrossV3,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
        source_bridge_id: corr1,
        receipt_key: rk1,
        dst_tx_hash: B256::repeat_byte(0xD1),
        dst_log_index: 0,
        dst_block_hash: B256::repeat_byte(0xC1),
        dst_block_number: 63_459_000,
        delivered_amount: U256::from(9_950_000u64),
        recipient: TEST_RECIPIENT,
    };
    assert!(matches!(
        store.finalize_and_reserve_credit(saga2, &arrival1, 1_110),
        Err(BridgeError::ArrivalVerificationFailed { .. })
    ));

    // Saga #2 stays cleanly SourceConfirmed while Saga #1 claims Transfer #1!
    assert_eq!(
        store.load_saga(saga2).expect("load").expect("exists").state,
        SagaState::SourceConfirmed
    );
    assert!(matches!(
        store
            .finalize_and_reserve_credit(saga1, &arrival1, 1_120)
            .expect("saga1 claims transfer 1"),
        ReservationCasOutcome::Reserved(_)
    ));
    store.verify_store_invariants().expect("invariants pass");
}

#[test]
fn m2_settlement_requires_succeeded_canonical_verified_proof() {
    let dir = TempDir::new().expect("tempdir");
    let store = CrossChainSagaStore::open(dir.path().join("m2.redb")).expect("open store");
    let saga_id = create_and_confirm_saga(
        &store,
        51,
        BridgeProtocol::AcrossV3,
        AsyncExecutionStrategy::ParallelPreAsync,
    )
    .expect("create saga");
    let corr = default_corr_for(BridgeProtocol::AcrossV3, 51);
    let arrival_block = 63_460_000u64;
    let arrival = VerifiedArrival {
        protocol: BridgeProtocol::AcrossV3,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
        source_bridge_id: corr,
        receipt_key: corr.canonical_receipt_key(Chain::EthereumMainnet, Chain::Base),
        dst_tx_hash: B256::repeat_byte(0xA2),
        dst_log_index: 0,
        dst_block_hash: B256::repeat_byte(0xB2),
        dst_block_number: arrival_block,
        delivered_amount: U256::from(9_950_000u64),
        recipient: TEST_RECIPIENT,
    };
    let _ = store
        .finalize_and_reserve_credit(saga_id, &arrival, 1_100)
        .expect("reserve");
    let exec_id = ExecutionId(B256::repeat_byte(0xE3));
    let spend = U256::from(9_900_000u64);
    let _ = store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_id,
            spend_amt: spend,
            expires_at_unix_secs: 1_500,
            now_unix_secs: 1_110,
        })
        .expect("approve");

    let base_ok = ConfirmedDestExecutionProof::new_verified_succeeded(
        exec_id,
        spend,
        Chain::Base,
        B256::repeat_byte(0xC2),
        B256::repeat_byte(0xD2),
        arrival_block + 5,
    );
    let reverted = ConfirmedDestExecutionProof {
        receipt_status: DestReceiptStatus::Reverted,
        ..base_ok
    };
    let unverified = ConfirmedDestExecutionProof {
        canonical_status: CanonicalVerificationStatus::Unverified,
        ..base_ok
    };
    let bad_digest = ConfirmedDestExecutionProof {
        journal_confirmation_digest: B256::repeat_byte(0xFF),
        ..base_ok
    };
    let wrong_chain = ConfirmedDestExecutionProof::new_verified_succeeded(
        exec_id,
        spend,
        Chain::Optimism,
        B256::repeat_byte(0xC2),
        B256::repeat_byte(0xD2),
        arrival_block + 5,
    );
    let pre_arrival = ConfirmedDestExecutionProof::new_verified_succeeded(
        exec_id,
        spend,
        Chain::Base,
        B256::repeat_byte(0xC2),
        B256::repeat_byte(0xD2),
        arrival_block - 1,
    );
    for bad in [reverted, unverified, bad_digest, wrong_chain, pre_arrival] {
        assert!(matches!(
            store.commit_post_async_settled(saga_id, &bad, 1_200),
            Err(BridgeError::ApprovalInvalid { .. })
        ));
    }
    let settled = store
        .commit_post_async_settled(saga_id, &base_ok, 1_200)
        .expect("verified succeeded canonical proof settles");
    assert_eq!(settled.state, SagaState::Settled);
    assert_eq!(settled.post_async_block_number, Some(arrival_block + 5));
}

#[tokio::test]
async fn m4_native_op_stack_rejects_zero_msg_hash_and_m5_cctp_domain_scopes_key() {
    // M5: identical raw CCTP nonce from two different source chains MUST produce distinct CAS keys!
    let raw_nonce = B256::repeat_byte(0x77);
    let key_eth = SourceBridgeCorrelationId::CctpMessageNonce(raw_nonce)
        .canonical_receipt_key(Chain::EthereumMainnet, Chain::Base);
    let key_arb = SourceBridgeCorrelationId::CctpMessageNonce(raw_nonce)
        .canonical_receipt_key(Chain::ArbitrumOne, Chain::Base);
    assert_ne!(
        key_eth, key_arb,
        "CCTP v2 saga CAS receipt_key MUST be domain-scoped across source chains"
    );

    // M4: NativeOpStack rejects B256::ZERO expected_msg_hash fail-closed!
    let blk_num = 3_350u64;
    let blk_hash = B256::repeat_byte(0xAA);
    let state = Arc::new(AsyncMutex::new(finalized_mock_state(
        blk_num,
        blk_hash,
        U256::from(1_000_000u64),
    )));
    let url = spawn_bridge_mock_rpc(state).await.expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let zero_req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: U256::from(1_000_000u64),
        probe: ArrivalProtocolProbe::NativeOpStack {
            dst_bridge: OP_L2_STANDARD_BRIDGE_PREDEPLOY,
            messenger: OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
            expected_msg_hash: B256::ZERO,
        },
    };
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    assert!(matches!(
        verifier.verify_arrival(&zero_req, &window).await,
        Err(BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::NativeOpStack,
            ..
        })
    ));
}

fn build_m6_superchain_state(
    blk_num: u64,
    blk_hash: B256,
    tx_hash: B256,
    delivered: U256,
    msg_hash: B256,
) -> MockBridgeRpcState {
    let mut st = finalized_mock_state(blk_num, blk_hash, delivered);
    st.eth_call_responses.insert(
        (
            L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
            selector_hex("successfulMessages(bytes32)"),
        ),
        format!("0x{}", hex::encode(true.abi_encode())),
    );
    let relay_erc20 = RelayERC20 {
        token: USDC_BASE,
        from: TEST_SENDER,
        to: TEST_RECIPIENT,
        amount: delivered,
        source: U256::from(Chain::Optimism.chain_id().0),
    }
    .encode_log_data();
    let legacy_msg = RelayedMessage { msgHash: msg_hash }.encode_log_data();
    st.logs.extend([
        make_rpc_log(
            SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
            relay_erc20.topics(),
            relay_erc20.data.as_ref(),
            blk_hash,
            blk_num,
            tx_hash,
            0,
        ),
        make_rpc_log(
            L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
            legacy_msg.topics(),
            legacy_msg.data.as_ref(),
            blk_hash,
            blk_num,
            tx_hash,
            1,
        ),
    ]);
    st
}

#[tokio::test]
async fn m6_superchain_verifies_l2_to_l2_relayed_message_all_three_topics() {
    let (blk_num, blk_hash, tx_hash) = (3_400u64, B256::repeat_byte(0xAA), B256::repeat_byte(0xBB));
    let delivered = U256::from(2_000_000_000u64);
    let (msg_hash, nonce) = (B256::repeat_byte(0x55), U256::from(99u64));
    let state = Arc::new(AsyncMutex::new(build_m6_superchain_state(
        blk_num, blk_hash, tx_hash, delivered, msg_hash,
    )));
    let url = spawn_bridge_mock_rpc(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    let req = ArrivalVerificationRequest {
        src_chain: Chain::Optimism,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::SuperchainErc20 {
            token_bridge: SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
            messenger: L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
            expected_nonce: nonce,
            expected_msg_hash: msg_hash,
        },
    };
    assert_eq!(
        verifier.verify_arrival(&req, &window).await.expect("check"),
        ArrivalCheckOutcome::Pending,
        "legacy 1-topic RelayedMessage must NOT match L2ToL2CrossDomainMessenger"
    );

    let real_msg = l2_l2_ev::RelayedMessage {
        source: U256::from(Chain::Optimism.chain_id().0),
        nonce,
        messageHash: msg_hash,
        returnDataHash: B256::repeat_byte(0x11),
    }
    .encode_log_data();
    state.lock().await.logs.push(make_rpc_log(
        L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
        real_msg.topics(),
        real_msg.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        2,
    ));
    let wrong_nonce_req = ArrivalVerificationRequest {
        probe: ArrivalProtocolProbe::SuperchainErc20 {
            token_bridge: SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY,
            messenger: L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
            expected_nonce: nonce + U256::from(1u64),
            expected_msg_hash: msg_hash,
        },
        ..req
    };
    assert_eq!(
        verifier
            .verify_arrival(&wrong_nonce_req, &window)
            .await
            .expect("wrong nonce"),
        ArrivalCheckOutcome::Pending
    );
    assert!(matches!(
        verifier.verify_arrival(&req, &window).await.expect("ok"),
        ArrivalCheckOutcome::Finalized(_)
    ));
}

fn build_m7_ccip_state(
    blk_num: u64,
    blk_hash: B256,
    off_ramp: Address,
    delivered: U256,
    msg_v15: B256,
    msg_v16: B256,
) -> (MockBridgeRpcState, B256, B256) {
    let (tx_fail, tx_retry, tx_v16) = (
        B256::repeat_byte(0xB1),
        B256::repeat_byte(0xB2),
        B256::repeat_byte(0xB3),
    );
    let mut st = finalized_mock_state(blk_num, blk_hash, delivered);
    let v15_fail = ExecutionStateChanged {
        sequenceNumber: 1,
        messageId: msg_v15,
        state: 3,
        returnData: AlloyBytes::new(),
    }
    .encode_log_data();
    let v15_retry_ok = ExecutionStateChanged {
        sequenceNumber: 1,
        messageId: msg_v15,
        state: 2,
        returnData: AlloyBytes::new(),
    }
    .encode_log_data();
    let v16_ok = ccip_v16_ev::ExecutionStateChanged {
        sourceChainSelector: ccip_chain_selector(Chain::EthereumMainnet),
        sequenceNumber: 9,
        messageId: msg_v16,
        messageHash: B256::repeat_byte(0x99),
        state: 2,
        returnData: AlloyBytes::new(),
        gasUsed: U256::from(120_000u64),
    }
    .encode_log_data();
    st.logs.extend([
        make_rpc_log(
            off_ramp,
            v15_fail.topics(),
            v15_fail.data.as_ref(),
            blk_hash,
            blk_num,
            tx_fail,
            0,
        ),
        make_rpc_log(
            off_ramp,
            v15_retry_ok.topics(),
            v15_retry_ok.data.as_ref(),
            blk_hash,
            blk_num,
            tx_retry,
            1,
        ),
        erc20_transfer_log(
            off_ramp,
            TEST_RECIPIENT,
            delivered,
            blk_hash,
            blk_num,
            tx_retry,
            2,
        ),
        make_rpc_log(
            off_ramp,
            v16_ok.topics(),
            v16_ok.data.as_ref(),
            blk_hash,
            blk_num,
            tx_v16,
            3,
        ),
        erc20_transfer_log(
            off_ramp,
            TEST_RECIPIENT,
            delivered,
            blk_hash,
            blk_num,
            tx_v16,
            4,
        ),
    ]);
    (st, tx_retry, tx_v16)
}

#[tokio::test]
async fn m7_ccip_supports_v16_offramp_and_success_retry_after_failure() {
    let (blk_num, blk_hash) = (3_500u64, B256::repeat_byte(0xAC));
    let delivered = U256::from(4_000_000_000u64);
    let off_ramp = address!("7777777777777777777777777777777777777777");
    let (msg_v15, msg_v16) = (B256::repeat_byte(0xC1), B256::repeat_byte(0xC2));
    let (st, tx_retry, tx_v16) =
        build_m7_ccip_state(blk_num, blk_hash, off_ramp, delivered, msg_v15, msg_v16);

    let url = spawn_bridge_mock_rpc(Arc::new(AsyncMutex::new(st)))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };

    // 1. Earlier FAILURE + later SUCCESS retry in same window MUST return Finalized!
    let retry_req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::ChainlinkCcip {
            off_ramp,
            message_id: msg_v15,
        },
    };
    assert!(matches!(
        verifier.verify_arrival(&retry_req, &window).await.expect("retry ok"),
        ArrivalCheckOutcome::Finalized(VerifiedArrival { dst_tx_hash, .. }) if dst_tx_hash == tx_retry
    ));

    // 2. CCIP v1.6+ verifies with matching sourceChainSelector and rejects mismatched src_chain!
    let v16_req = ArrivalVerificationRequest {
        probe: ArrivalProtocolProbe::ChainlinkCcip {
            off_ramp,
            message_id: msg_v16,
        },
        ..retry_req
    };
    assert!(matches!(
        verifier.verify_arrival(&v16_req, &window).await.expect("v16 ok"),
        ArrivalCheckOutcome::Finalized(VerifiedArrival { dst_tx_hash, .. }) if dst_tx_hash == tx_v16
    ));
    let wrong_src_v16 = ArrivalVerificationRequest {
        src_chain: Chain::ArbitrumOne,
        ..v16_req
    };
    assert_eq!(
        verifier
            .verify_arrival(&wrong_src_v16, &window)
            .await
            .expect("wrong source selector"),
        ArrivalCheckOutcome::Pending
    );
}

#[tokio::test]
async fn codex_p1_3_relay_concurrent_transfers_isolated_by_request_id() {
    let blk_num = 3_600u64;
    let blk_hash = B256::repeat_byte(0xAE);
    let tx1 = B256::repeat_byte(0xE1);
    let tx2 = B256::repeat_byte(0xE2);
    let req_id_1 = B256::repeat_byte(0x11);
    let req_id_2 = B256::repeat_byte(0x22);
    let delivered = U256::from(1_500_000_000u64);

    let mut st = finalized_mock_state(blk_num, blk_hash, delivered);
    let v2_call = relay_v2_ev::SolverCallExecuted {
        to: TEST_RECIPIENT,
        data: AlloyBytes::copy_from_slice(req_id_1.as_slice()),
        amount: delivered,
    }
    .encode_log_data();
    st.logs.extend([
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            delivered,
            blk_hash,
            blk_num,
            tx1,
            0,
        ),
        make_rpc_log(
            RELAY_ROUTER,
            v2_call.topics(),
            v2_call.data.as_ref(),
            blk_hash,
            blk_num,
            tx1,
            1,
        ),
    ]);
    let state = Arc::new(AsyncMutex::new(st));
    let url = spawn_bridge_mock_rpc(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    let (probe1, _) = relay_test_requests(delivered, req_id_1);
    let (probe2, _) = relay_test_requests(delivered, req_id_2);

    // Transfer #1 matches ONLY probe1; probe2 stays Pending even with identical (token, recipient, amount)!
    assert!(matches!(
        verifier.verify_arrival(&probe1, &window).await.expect("probe1"),
        ArrivalCheckOutcome::Finalized(VerifiedArrival { dst_tx_hash, .. }) if dst_tx_hash == tx1
    ));
    assert_eq!(
        verifier
            .verify_arrival(&probe2, &window)
            .await
            .expect("probe2"),
        ArrivalCheckOutcome::Pending,
        "concurrent Relay transfer 1 MUST NOT credit saga 2"
    );

    // Once Transfer #2 lands with v3 SolverCallExecuted(dataHash == req_id_2), probe2 finalizes!
    let v3_call = relay_v3_ev::SolverCallExecuted {
        to: TEST_RECIPIENT,
        dataHash: req_id_2,
        amount: delivered,
    }
    .encode_log_data();
    state.lock().await.logs.extend([
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            delivered,
            blk_hash,
            blk_num,
            tx2,
            2,
        ),
        make_rpc_log(
            RELAY_ROUTER,
            v3_call.topics(),
            v3_call.data.as_ref(),
            blk_hash,
            blk_num,
            tx2,
            3,
        ),
    ]);
    assert!(matches!(
        verifier.verify_arrival(&probe2, &window).await.expect("probe2 ok"),
        ArrivalCheckOutcome::Finalized(VerifiedArrival { dst_tx_hash, .. }) if dst_tx_hash == tx2
    ));
}

proptest! {
    #[test]
    fn prop_random_interleaved_saga_transitions_preserve_all_tla_invariants(
        ops in prop::collection::vec((0usize..2usize, 0u8..10u8), 1..40),
        delivered_u64 in 9_900_000u64..10_000_000u64,
        spend_delta in 0u64..100_000u64,
    ) {
        let dir = TempDir::new().expect("tempdir");
        let store = CrossChainSagaStore::open(dir.path().join("prop.redb")).expect("open redb");
        let s1 = create_and_confirm_saga(
            &store,
            1,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
        ).expect("create s1");
        let s2 = create_and_confirm_saga(
            &store,
            2,
            BridgeProtocol::CctpV2,
            AsyncExecutionStrategy::SequentialSourceFirst,
        ).expect("create s2");
        let sagas = [s1, s2];
        let delivered = U256::from(delivered_u64);
        let spend = U256::from(delivered_u64.saturating_sub(spend_delta).max(1));
        let mut clock = 1_100u64;

        for (s_idx, op) in ops {
            clock = clock.saturating_add(50);
            let sid = *sagas.get(s_idx).unwrap_or(&s1);
            let (proto, tag) = if s_idx == 0 {
                (BridgeProtocol::AcrossV3, 1u8)
            } else {
                (BridgeProtocol::CctpV2, 2u8)
            };
            let corr = default_corr_for(proto, tag);
            let receipt_key = corr.canonical_receipt_key(Chain::EthereumMainnet, Chain::Base);
            let emitter = default_emitter_for(proto);
            let dst_asset = AssetId::erc20(Chain::Base, USDC_BASE);
            let arrival = VerifiedArrival {
                protocol: proto,
                dst_chain: Chain::Base,
                dst_asset,
                dst_emitter: emitter,
                source_bridge_id: corr,
                receipt_key,
                dst_tx_hash: B256::repeat_byte(0x41),
                dst_log_index: 0,
                dst_block_hash: B256::repeat_byte(0x42),
                dst_block_number: 63_458_000,
                delivered_amount: delivered,
                recipient: TEST_RECIPIENT,
            };
            match op {
                0 => { let _ = store.record_source_reorged(sid, B256::repeat_byte(0x11), clock); }
                1 => {
                    let _ = store.record_source_confirmed(
                        sid,
                        SourceConfirmationRecord {
                            source_block_hash: B256::repeat_byte(0x12),
                            source_block_number: 26_515_000,
                            source_bridge_id: corr,
                            now_unix_secs: clock,
                        },
                    );
                }
                2 => {
                    let _ = store.record_dest_fill_observed(
                        sid,
                        ObservedDestFill {
                            receipt_key,
                            source_bridge_id: corr,
                            dst_asset,
                            dst_emitter: emitter,
                            dst_block_hash: B256::repeat_byte(0x21),
                            dst_block_number: 63_457_900,
                            now_unix_secs: clock,
                        },
                    );
                }
                3 => { let _ = store.record_dest_reorged(sid, B256::repeat_byte(0x21), clock); }
                4 => { let _ = store.finalize_and_reserve_credit(sid, &arrival, clock); }
                5 => { let _ = store.handle_timeout(sid, clock.saturating_add(2_000)); }
                6 => { let _ = store.record_refunded(sid, B256::repeat_byte(0x31), clock); }
                7 => {
                    let _ = store.approve_post_async(ApprovePostAsyncRequest {
                        saga_id: sid,
                        post_exec_id: ExecutionId(B256::repeat_byte(0x51)),
                        spend_amt: spend,
                        expires_at_unix_secs: clock.saturating_add(500),
                        now_unix_secs: clock,
                    });
                }
                8 => { let _ = store.enter_recoverable_custody_hold(sid, "hold", clock); }
                _ => {
                    let proof = ConfirmedDestExecutionProof::new_verified_succeeded(
                        ExecutionId(B256::repeat_byte(0x51)),
                        spend,
                        Chain::Base,
                        B256::repeat_byte(0x61),
                        B256::repeat_byte(0x62),
                        63_458_010,
                    );
                    let _ = store.commit_post_async_settled(sid, &proof, clock);
                }
            }
            prop_assert!(
                store.verify_store_invariants().is_ok(),
                "CrossChainSaga.tla invariants MUST hold after every step"
            );
        }
    }
}
