//! Comprehensive unit, `proptest`, concurrent multi-saga `redb` CAS, crash-recovery, reorg
//! rollback, and loopback HTTP JSON-RPC mock suites for `hpm-bridge` (`SPEC-07`, `FC-07`,
//! `CrossChainSaga.tla`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_primitives::{
    Address, B256, Bytes as AlloyBytes, Signature, TxKind, U256, address, b256, keccak256,
};
use alloy_sol_types::{SolEvent, SolValue, sol};
use bytes::Bytes;
use hpm_bridge::{
    ACROSS_V3_SPOKEPOOL_BASE, ACROSS_V3_SPOKEPOOL_ETH, ApprovePostAsyncRequest,
    ArrivalCheckOutcome, ArrivalProtocolProbe, ArrivalScanWindow, ArrivalVerificationRequest,
    ArrivalVerifier, BatchClaimVerificationError, BridgeAdapter, BridgeBuildParams, BridgeError,
    BridgeLatencyClass, BridgeMask, BridgeProtocol, BridgeQuoteRequest,
    CCTP_V2_MESSAGE_TRANSMITTER, CCTP_V2_TOKEN_MESSENGER, CURRENT_SAGA_SCHEMA_VERSION,
    CctpRelayMode, CctpTransferSpeed, ConfirmationPolicy, CreateSagaRequest, CrossChainSagaStore,
    HyperlaneCorridorContracts, L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY,
    OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY, OP_L2_STANDARD_BRIDGE_PREDEPLOY,
    OP_STACK_SEVEN_DAY_CHALLENGE_SECS, PreAsyncDecision, PreAsyncEligibilityChecks,
    PreconditionStatus, RELAY_ROUTER, RefundCheckOutcome, RefundSemantics,
    RefundVerificationRequest, ReservationCasOutcome, STARGATE_V2_USDC_BASE,
    SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY, SagaBatchWriteOp, SagaBatchWriteResult, SagaState,
    SourceBridgeCorrelationId, SourceBroadcastRecord, StargateTransportMode,
    SubmissionClaimVerificationQuery, VerifiedArrival, VerifiedSourceConfirmation,
    canonical_wrapped_native, ccip_chain_selector, cctp_domain, compute_relay_erc20_v3_data_hash,
    encode_cctp_v2_receive_message, encode_cctp_v2_used_nonces, encode_erc20_transfer,
    evaluate_pre_async_admission, hyperlane_domain, layerzero_eid, net_chain_local_bridge_demand,
    select_best_bridge_quote, validate_arrival_request_against_saga,
};
use hpm_domain::{
    AssetId, AssetKind, AsyncExecutionStrategy, BlockRef, BorrowAuthority, BoundaryId, Bps, Chain,
    DiagCode, ExecutionId, ExecutionTarget, HealthBand, MandateMode, MetamorphicPolicy, PlanId,
    ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_registry::ContractRegistry;
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, RpcError, SnapshotHeader,
};
use hpm_sim::{
    AssetBasePrice, BaseL1FeeConfig, CertifiedWaveSpendAttestation, OfflineWitnessDb,
    OfflineWitnessSnapshot, PostConditionEnforcement, RegistryEnforcement, SimBackendDb,
    SimulationBlockMode, SimulationRequest, Simulator, TrackedBalanceQuery, WitnessMissPolicy,
};
use proptest::prelude::*;
use redb::{
    Database as RedbDatabase, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Barrier, Mutex as AsyncMutex};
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

    event V3FundsDeposited(
        address inputToken,
        address outputToken,
        uint256 inputAmount,
        uint256 outputAmount,
        uint256 indexed destinationChainId,
        uint32 indexed depositId,
        uint32 quoteTimestamp,
        uint32 fillDeadline,
        uint32 exclusivityDeadline,
        address indexed depositor,
        address recipient,
        address exclusiveRelayer,
        bytes message
    );

    event MessageSent(bytes message);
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
    receipts: BTreeMap<B256, Value>,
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

fn filter_mock_logs(logs: &[Value], params: &[Value]) -> Vec<Value> {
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
    logs.iter()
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
        .collect()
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
            let filtered = filter_mock_logs(&st.logs, params);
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
        "eth_getBalance" => {
            json!({ "jsonrpc": "2.0", "id": id, "result": "0x8ac7230489e80000" })
        }
        "eth_getTransactionCount" => {
            let sender = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let res = st
                .eth_call_responses
                .get(&(sender, "nonce".to_owned()))
                .cloned()
                .unwrap_or_else(|| "0x0".to_owned());
            json!({ "jsonrpc": "2.0", "id": id, "result": res })
        }
        "eth_getTransactionReceipt" => {
            let requested = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<B256>().ok())
                .unwrap_or(B256::ZERO);
            let res = st.receipts.get(&requested).cloned().unwrap_or(Value::Null);
            json!({ "jsonrpc": "2.0", "id": id, "result": res })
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

fn build_bridge_erpc_multi(chains: &[Chain], url: &Url) -> Result<ErpcClient, RpcError> {
    let mut map = BTreeMap::new();
    for &chain in chains {
        map.insert(chain, url.clone());
    }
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
                CCTP_V2_TOKEN_MESSENGER,
                mint_raw.topics(),
                mint_raw.data.as_ref(),
                blk_hash,
                blk_num,
                tx_hash,
                0,
            ),
            make_rpc_log(
                CCTP_V2_MESSAGE_TRANSMITTER,
                msg_raw.topics(),
                msg_raw.data.as_ref(),
                blk_hash,
                blk_num,
                tx_hash,
                1,
            ),
        ],
        eth_call_responses: eth_calls,
        receipts: BTreeMap::new(),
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
            ArrivalCheckOutcome::Finalized(ref arr)
                if arr.protocol() == BridgeProtocol::CctpV2
                    && arr.delivered_amount() == delivered
                    && arr.is_finalized()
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
        receipts: BTreeMap::new(),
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
            ArrivalCheckOutcome::ObservedUnfinalized(ref arr) if !arr.is_finalized()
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
        receipts: BTreeMap::new(),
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
        1,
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
        0,
    ));
    assert!(matches!(
        verifier
            .verify_arrival(&erc20_req, &window)
            .await
            .expect("ccip finalized"),
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == delivered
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
            intent_id: Some(B256::repeat_byte(0xF4)),
            min_refund_amount: delivered,
        },
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "test log fixture helper constructing strict Relay v2 SolverCallExecuted ERC-20 log"
)]
fn relay_solver_v2_erc20_log(
    token: Address,
    recipient: Address,
    request_id: B256,
    delivered: U256,
    blk_hash: B256,
    blk_num: u64,
    tx_hash: B256,
    log_idx: u64,
) -> Value {
    let mut payload = Vec::with_capacity(100);
    payload.extend_from_slice(encode_erc20_transfer(recipient, delivered).as_ref());
    payload.extend_from_slice(request_id.as_slice());
    let solver = relay_v2_ev::SolverCallExecuted {
        to: token,
        data: AlloyBytes::from(payload),
        amount: U256::ZERO,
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

#[expect(
    clippy::too_many_arguments,
    reason = "test log fixture helper constructing strict Relay v3 SolverCallExecuted ERC-20 log"
)]
fn relay_solver_v3_erc20_log(
    token: Address,
    recipient: Address,
    request_id: B256,
    delivered: U256,
    blk_hash: B256,
    blk_num: u64,
    tx_hash: B256,
    log_idx: u64,
) -> Value {
    let solver = relay_v3_ev::SolverCallExecuted {
        to: token,
        dataHash: compute_relay_erc20_v3_data_hash(recipient, delivered, request_id),
        amount: U256::ZERO,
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

fn build_relay_router_fill_and_refund_logs(
    request_id: B256,
    delivered: U256,
    blk_hash: B256,
    blk_num: u64,
    tx_router: B256,
) -> [Value; 4] {
    [
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            delivered,
            blk_hash,
            blk_num,
            tx_router,
            2,
        ),
        relay_solver_v2_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            request_id,
            delivered,
            blk_hash,
            blk_num,
            tx_router,
            3,
        ),
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_SENDER,
            delivered,
            blk_hash,
            blk_num,
            tx_router,
            4,
        ),
        relay_solver_v2_erc20_log(
            USDC_BASE,
            TEST_SENDER,
            B256::repeat_byte(0xF4),
            delivered,
            blk_hash,
            blk_num,
            tx_router,
            5,
        ),
    ]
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

    state
        .lock()
        .await
        .logs
        .extend(build_relay_router_fill_and_refund_logs(
            request_id, delivered, blk_hash, blk_num, tx_router,
        ));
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

#[derive(Clone, Copy)]
enum ReceiptStatusHex {
    Succeeded,
    Reverted,
}

const fn default_src_emitter_for(protocol: BridgeProtocol) -> Address {
    match protocol {
        BridgeProtocol::CctpV2 => CCTP_V2_MESSAGE_TRANSMITTER,
        _ => ACROSS_V3_SPOKEPOOL_ETH,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture builder encoding canonical source bridge receipts"
)]
#[expect(
    clippy::too_many_lines,
    reason = "encodes source-tx receipts across all 4 bridge protocols including canonical CCTP BurnMessageV2 + DepositForBurn"
)]
fn encode_source_receipt_json(
    protocol: BridgeProtocol,
    emitter: Address,
    tx_hash: B256,
    blk_hash: B256,
    blk_num: u64,
    corr: SourceBridgeCorrelationId,
    dst_asset: AssetId,
    recipient: Address,
    status: ReceiptStatusHex,
) -> Value {
    let status_hex = match status {
        ReceiptStatusHex::Succeeded => "0x1",
        ReceiptStatusHex::Reverted => "0x0",
    };
    let mut logs_json: Vec<Value> = Vec::new();
    match (protocol, corr) {
        (BridgeProtocol::AcrossV3, SourceBridgeCorrelationId::AcrossDepositId(dep_id)) => {
            let out_tok = match dst_asset.kind {
                AssetKind::Erc20(t) => t,
                AssetKind::Native => canonical_wrapped_native(dst_asset.chain),
            };
            let raw_log = V3FundsDeposited {
                inputToken: USDC_ETH,
                outputToken: out_tok,
                inputAmount: U256::from(10_000_000u64),
                outputAmount: U256::from(9_950_000u64),
                destinationChainId: U256::from(dst_asset.chain.chain_id().0),
                depositId: u32::try_from(dep_id).unwrap_or(1),
                quoteTimestamp: 1_764_370_000,
                fillDeadline: 1_800_000_000,
                exclusivityDeadline: 0,
                depositor: TEST_SENDER,
                recipient,
                exclusiveRelayer: Address::ZERO,
                message: AlloyBytes::new(),
            }
            .encode_log_data();
            logs_json.push(make_rpc_log(
                emitter,
                raw_log.topics(),
                raw_log.data.as_ref(),
                blk_hash,
                blk_num,
                tx_hash,
                0,
            ));
        }
        (BridgeProtocol::CctpV2, SourceBridgeCorrelationId::CctpMessageNonce(nonce)) => {
            alloy_sol_types::sol! {
                event DepositForBurn(
                    address indexed burnToken,
                    uint256 amount,
                    address indexed depositor,
                    bytes32 mintRecipient,
                    uint32 destinationDomain,
                    bytes32 destinationTokenMessenger,
                    bytes32 destinationCaller,
                    uint256 maxFee,
                    uint32 indexed minFinalityThreshold,
                    bytes hookData
                );
            }
            let burn_amount = U256::from(10_000_000u64);
            let body = build_cctp_v2_burn_message_body(
                USDC_ETH,
                recipient,
                burn_amount,
                TEST_SENDER,
                U256::ZERO,
                U256::ZERO,
                U256::ZERO,
                &[],
            );
            let mut msg = vec![0u8; 148 + body.len()];
            if let Some(dst) = msg.get_mut(..4) {
                dst.copy_from_slice(&1u32.to_be_bytes());
            }
            if let Some(dst) = msg.get_mut(4..8) {
                dst.copy_from_slice(&cctp_domain(Chain::EthereumMainnet).to_be_bytes());
            }
            if let Some(dst) = msg.get_mut(8..12) {
                dst.copy_from_slice(&cctp_domain(dst_asset.chain).to_be_bytes());
            }
            if let Some(dst) = msg.get_mut(12..44) {
                dst.copy_from_slice(nonce.as_slice());
            }
            if let Some(dst) = msg.get_mut(148..) {
                dst.copy_from_slice(&body);
            }
            let dfb_log = DepositForBurn {
                burnToken: USDC_ETH,
                amount: burn_amount,
                depositor: TEST_SENDER,
                mintRecipient: recipient.into_word(),
                destinationDomain: cctp_domain(dst_asset.chain),
                destinationTokenMessenger: CCTP_V2_TOKEN_MESSENGER.into_word(),
                destinationCaller: B256::ZERO,
                maxFee: U256::ZERO,
                minFinalityThreshold: 1_000,
                hookData: AlloyBytes::new(),
            }
            .encode_log_data();
            let msg_log = MessageSent {
                message: AlloyBytes::from(msg),
            }
            .encode_log_data();
            logs_json.push(make_rpc_log(
                CCTP_V2_TOKEN_MESSENGER,
                dfb_log.topics(),
                dfb_log.data.as_ref(),
                blk_hash,
                blk_num,
                tx_hash,
                0,
            ));
            logs_json.push(make_rpc_log(
                emitter,
                msg_log.topics(),
                msg_log.data.as_ref(),
                blk_hash,
                blk_num,
                tx_hash,
                1,
            ));
        }
        _ => {
            let raw_log = MessageSent {
                message: AlloyBytes::new(),
            }
            .encode_log_data();
            logs_json.push(make_rpc_log(
                emitter,
                raw_log.topics(),
                raw_log.data.as_ref(),
                blk_hash,
                blk_num,
                tx_hash,
                0,
            ));
        }
    }
    json!({
        "transactionHash": format!("{tx_hash:#x}"),
        "transactionIndex": "0x0",
        "blockHash": format!("{blk_hash:#x}"),
        "blockNumber": format!("0x{blk_num:x}"),
        "from": format!("{TEST_SENDER:#x}"),
        "to": format!("{emitter:#x}"),
        "cumulativeGasUsed": "0x5208",
        "gasUsed": "0x5208",
        "effectiveGasPrice": "0x3b9aca00",
        "contractAddress": Value::Null,
        "logs": logs_json,
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "type": "0x2",
        "status": status_hex
    })
}

fn encode_dest_exec_receipt_json(
    tx_hash: B256,
    blk_hash: B256,
    blk_num: u64,
    sender: Address,
    status: ReceiptStatusHex,
) -> Value {
    let status_hex = match status {
        ReceiptStatusHex::Succeeded => "0x1",
        ReceiptStatusHex::Reverted => "0x0",
    };
    json!({
        "transactionHash": format!("{tx_hash:#x}"),
        "transactionIndex": "0x0",
        "blockHash": format!("{blk_hash:#x}"),
        "blockNumber": format!("0x{blk_num:x}"),
        "from": format!("{sender:#x}"),
        "to": format!("{TEST_RECIPIENT:#x}"),
        "cumulativeGasUsed": "0x5208",
        "gasUsed": "0x5208",
        "effectiveGasPrice": "0x3b9aca00",
        "contractAddress": Value::Null,
        "logs": [],
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "type": "0x2",
        "status": status_hex
    })
}

struct SagaTestRpc {
    state: Arc<AsyncMutex<MockBridgeRpcState>>,
    erpc: ErpcClient,
}

const TEST_ERC20_MOCK_BYTECODE: [u8; 47] = [
    0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x60, 0x23, 0x57, 0x60,
    0x24, 0x35, 0x60, 0x00, 0x54, 0x03, 0x60, 0x00, 0x55, 0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20,
    0x60, 0x00, 0xf3, 0x5b, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArrivalTestFinality {
    Unfinalized,
    Finalized,
}

fn test_bridge_registry() -> Result<&'static ContractRegistry, String> {
    static REGISTRY: OnceLock<Result<ContractRegistry, String>> = OnceLock::new();
    let res = REGISTRY.get_or_init(|| {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        ContractRegistry::load_from_dir(&dir).map_err(|e| format!("load registry: {e}"))
    });
    res.as_ref().map_err(Clone::clone)
}

fn test_bridge_sim_mandate() -> Result<RiskMandate, String> {
    let mut chains = BTreeSet::new();
    chains.insert(Chain::EthereumMainnet);
    chains.insert(Chain::Base);
    let mut protocols = BTreeSet::new();
    protocols.insert(ProtocolId::Weth);
    let health = HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
        .map_err(|e| format!("health band: {e}"))?;
    Ok(RiskMandate {
        name: "bridge-test-mandate".to_owned(),
        chains,
        protocols,
        max_slippage_bps: Bps::new(50).map_err(|e| format!("slippage bps: {e}"))?,
        max_drain_bps: Bps::new(10_000).map_err(|e| format!("drain bps: {e}"))?,
        health,
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    })
}

struct MintedBridgeWaveBundle {
    bundle: LoweredBundle,
    attestation: CertifiedWaveSpendAttestation,
    signed_raw_txs: Vec<Vec<u8>>,
    tx_hash: B256,
    sender: Address,
}

fn build_signed_bridge_wave_bundle(
    debit_amount: U256,
    bundle_nonce: u64,
    sig_seed: u64,
    block_ref: BlockRef,
    mandate_hash: B256,
) -> Result<(LoweredBundle, Vec<u8>, B256, Address), String> {
    let calldata = encode_erc20_transfer(TEST_RECIPIENT, debit_amount);
    let tx = TxEip1559 {
        chain_id: Chain::Base.chain_id().0,
        nonce: bundle_nonce,
        gas_limit: 210_000,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 1_500_000_000,
        to: TxKind::Call(USDC_BASE),
        value: U256::ZERO,
        access_list: alloy_eips::eip2930::AccessList::default(),
        input: AlloyBytes::copy_from_slice(calldata.as_ref()),
    };
    // secp256k1 generator G.x is guaranteed to lie on the curve (y^2 = x^3 + 7 mod p),
    // and varying low-S `s` yields distinct valid ECDSA-recoverable signatures with zero key custody!
    let r_on_curve = U256::from_be_bytes(
        b256!("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").0,
    );
    let sig = Signature::new(
        r_on_curve,
        U256::from(0x2222_0000u64.saturating_add(sig_seed)),
        false,
    );
    let signed = tx.into_signed(sig);
    let sender = signed
        .recover_signer()
        .map_err(|e| format!("ecrecover failed: {e}"))?;
    let mut raw_buf = Vec::with_capacity(signed.eip2718_encoded_length());
    signed.eip2718_encode(&mut raw_buf);
    let tx_hash = *signed.hash();
    let bundle = LoweredBundle {
        bundle_id: u32::try_from(bundle_nonce).unwrap_or(1),
        program_id: ProgramId(B256::repeat_byte(0xAA)),
        wave: 1,
        chain: Chain::Base,
        target: ExecutionTarget::RawCalldata,
        sender,
        executor: sender,
        target_address: USDC_BASE,
        native_value: U256::ZERO,
        nonce: bundle_nonce,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 1_500_000_000,
        gas_limit: 210_000,
        block_ref,
        verified_codehashes: BTreeMap::from([(USDC_BASE, keccak256(TEST_ERC20_MOCK_BYTECODE))]),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash,
        expires_at_unix_secs: 1_800_000_000,
        transactions: vec![SealedTxEnvelope {
            to: USDC_BASE,
            value: U256::ZERO,
            nonce: bundle_nonce,
            data: calldata.clone(),
        }],
        required_boundaries: vec![BoundaryId(1)],
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata {
            txs: vec![RawCallTx {
                to: USDC_BASE,
                value: U256::ZERO,
                call_data: calldata,
            }],
        },
    };
    Ok((bundle, raw_buf, tx_hash, sender))
}

fn mint_bridge_wave_bundle(
    custody_account: Address,
    debit_amount: U256,
    bundle_nonce: u64,
    sig_seed: u64,
) -> Result<MintedBridgeWaveBundle, String> {
    let mandate = test_bridge_sim_mandate()?;
    let registry = test_bridge_registry()?;
    let dst_asset = AssetId::erc20(Chain::Base, USDC_BASE);
    let block_ref = BlockRef {
        chain: Chain::Base,
        number: 26_514_800,
        hash: b256!("1111111111111111111111111111111111111111111111111111111111111111"),
        parent_hash: b256!("2222222222222222222222222222222222222222222222222222222222222222"),
        state_root: b256!("3333333333333333333333333333333333333333333333333333333333333333"),
        timestamp: 1_764_370_000,
    };
    let header = SnapshotHeader {
        chain: Chain::Base,
        block_number: block_ref.number,
        block_hash: block_ref.hash,
        parent_hash: block_ref.parent_hash,
        state_root: block_ref.state_root,
        timestamp: block_ref.timestamp,
        base_fee_per_gas: 5_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0x77)),
    };
    let (bundle, raw_tx, tx_hash, sender) = build_signed_bridge_wave_bundle(
        debit_amount,
        bundle_nonce,
        sig_seed,
        block_ref,
        mandate.canonical_hash(),
    )?;
    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(
        sender,
        U256::from(100_000_000_000_000_000_000u128),
        bundle_nonce,
    );
    let _ = snap
        .try_insert_contract(USDC_BASE, &TEST_ERC20_MOCK_BYTECODE, U256::ZERO, 0)
        .map_err(|e| format!("insert mock usdc: {e}"))?;
    snap.insert_storage(
        USDC_BASE,
        U256::ZERO,
        debit_amount.saturating_add(U256::from(10_000_000_000u64)),
    );
    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(USDC_BASE);
    allowed_recipients.insert(TEST_RECIPIENT);
    let mut asset_prices = BTreeMap::new();
    asset_prices.insert(AssetId::native(Chain::Base), AssetBasePrice::one());
    asset_prices.insert(dst_asset, AssetBasePrice::one());
    let req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x41)),
        header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: address!("000000000000000000000000000000000000c01b"),
        prevrandao: B256::repeat_byte(0x77),
        base_l1_fee_config: BaseL1FeeConfig::realistic_offline_post_jovian(header.block_number),
        mandate,
        base_currency: dst_asset,
        expected_execution_id: Some(bundle.compute_execution_id()),
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::RequireManifestForCertification,
        registry: Some(registry),
        contract_checks: Vec::new(),
        tracked_balances: vec![TrackedBalanceQuery {
            account: custody_account,
            token: USDC_BASE,
        }],
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients,
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 128,
    };
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    )));
    let out = sim
        .simulate_bundle(&bundle, &req)
        .map_err(|e| format!("simulate_bundle: {e}"))?;
    let attestation = out
        .certify_wave_spend_for_recipient(&bundle, dst_asset, custody_account)
        .map_err(|e| format!("certify_wave_spend_for_recipient: {e}"))?;
    Ok(MintedBridgeWaveBundle {
        bundle,
        attestation,
        signed_raw_txs: vec![raw_tx],
        tx_hash,
        sender,
    })
}

type ArrivalMockParts = (
    ArrivalProtocolProbe,
    Vec<Value>,
    Option<((Address, String), String)>,
);

fn build_arrival_probe_and_logs(
    corr: SourceBridgeCorrelationId,
    blk_num: u64,
    blk_hash: B256,
    tx_hash: B256,
    log_idx: u64,
    delivered: U256,
) -> Result<ArrivalMockParts, String> {
    match corr {
        SourceBridgeCorrelationId::AcrossDepositId(deposit_id) => {
            let raw = encode_across_filled_relay(deposit_id, delivered);
            Ok((
                ArrivalProtocolProbe::AcrossV3 {
                    spoke_pool: ACROSS_V3_SPOKEPOOL_BASE,
                    deposit_id,
                },
                vec![make_rpc_log(
                    ACROSS_V3_SPOKEPOOL_BASE,
                    raw.topics(),
                    raw.data.as_ref(),
                    blk_hash,
                    blk_num,
                    tx_hash,
                    log_idx,
                )],
                None,
            ))
        }
        SourceBridgeCorrelationId::CctpMessageNonce(cctp_nonce) => {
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
            let used_call = format!("0x{}", hex::encode(encode_cctp_v2_used_nonces(cctp_nonce)));
            Ok((
                ArrivalProtocolProbe::CctpV2 {
                    message_transmitter: CCTP_V2_MESSAGE_TRANSMITTER,
                    token_messenger: CCTP_V2_TOKEN_MESSENGER,
                    nonce: cctp_nonce,
                },
                vec![
                    make_rpc_log(
                        CCTP_V2_TOKEN_MESSENGER,
                        mint_raw.topics(),
                        mint_raw.data.as_ref(),
                        blk_hash,
                        blk_num,
                        tx_hash,
                        log_idx,
                    ),
                    make_rpc_log(
                        CCTP_V2_MESSAGE_TRANSMITTER,
                        msg_raw.topics(),
                        msg_raw.data.as_ref(),
                        blk_hash,
                        blk_num,
                        tx_hash,
                        log_idx.saturating_add(1),
                    ),
                ],
                Some((
                    (CCTP_V2_MESSAGE_TRANSMITTER, used_call),
                    format!("0x{}", hex::encode(U256::from(1u64).abi_encode())),
                )),
            ))
        }
        other => Err(format!("unsupported test arrival corr: {other:?}")),
    }
}

impl SagaTestRpc {
    async fn spawn() -> Result<Self, String> {
        let state = Arc::new(AsyncMutex::new(MockBridgeRpcState {
            finalized_number: 70_000_000,
            safe_number: 70_000_000,
            block_hashes: BTreeMap::new(),
            logs: Vec::new(),
            eth_call_responses: BTreeMap::new(),
            receipts: BTreeMap::new(),
        }));
        let url = spawn_bridge_mock_rpc(Arc::clone(&state)).await?;
        let erpc = build_bridge_erpc_multi(&[Chain::EthereumMainnet, Chain::Base], &url)
            .map_err(|e| e.to_string())?;
        Ok(Self { state, erpc })
    }

    async fn register_dest_receipt(
        &self,
        tx_hash: B256,
        blk_num: u64,
        blk_hash: B256,
        sender: Address,
        status: ReceiptStatusHex,
    ) {
        let mut st = self.state.lock().await;
        st.block_hashes.insert(blk_num, blk_hash);
        st.receipts.insert(
            tx_hash,
            encode_dest_exec_receipt_json(tx_hash, blk_hash, blk_num, sender, status),
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper minting sealed VerifiedArrival via live loopback ArrivalVerifier"
    )]
    async fn mint_arrival(
        &self,
        corr: SourceBridgeCorrelationId,
        blk_num: u64,
        blk_hash: B256,
        tx_hash: B256,
        log_idx: u64,
        delivered: U256,
        finality: ArrivalTestFinality,
    ) -> Result<VerifiedArrival, String> {
        let finalized_num = match finality {
            ArrivalTestFinality::Finalized => blk_num.saturating_add(10),
            ArrivalTestFinality::Unfinalized => blk_num.saturating_sub(1),
        };
        let (probe, logs, extra_call) =
            build_arrival_probe_and_logs(corr, blk_num, blk_hash, tx_hash, log_idx, delivered)?;
        {
            let mut st = self.state.lock().await;
            st.finalized_number = finalized_num;
            st.safe_number = finalized_num;
            st.block_hashes.insert(blk_num, blk_hash);
            st.block_hashes
                .insert(finalized_num, B256::repeat_byte(0xEE));
            st.logs = logs;
            st.eth_call_responses.insert(
                (USDC_BASE, selector_hex("balanceOf(address)")),
                format!("0x{}", hex::encode(delivered.abi_encode())),
            );
            if let Some((k, v)) = extra_call {
                st.eth_call_responses.insert(k, v);
            }
        }
        let verifier = ArrivalVerifier::new(&self.erpc);
        let req = ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            recipient: TEST_RECIPIENT,
            min_amount_out: U256::from(1u64),
            probe,
        };
        let window = ArrivalScanWindow {
            from_block: blk_num,
            to_block: blk_num.saturating_add(5),
            policy: ConfirmationPolicy::Finalized,
        };
        let outcome = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("mint_arrival verify_arrival: {e}"))?;
        match (finality, outcome) {
            (ArrivalTestFinality::Finalized, ArrivalCheckOutcome::Finalized(arr))
            | (ArrivalTestFinality::Unfinalized, ArrivalCheckOutcome::ObservedUnfinalized(arr)) => {
                Ok(arr)
            }
            (want, got) => Err(format!("mint_arrival expected {want:?}, got {got:?}")),
        }
    }

    async fn confirm_existing_saga(
        &self,
        store: &CrossChainSagaStore,
        saga_id: B256,
        blk_num: u64,
        blk_hash: B256,
        corr: SourceBridgeCorrelationId,
        now: u64,
    ) -> Result<(), String> {
        let saga = store
            .load_saga(saga_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "missing saga".to_owned())?;
        let src_tx = saga
            .source_tx_hash
            .ok_or_else(|| "missing source_tx_hash".to_owned())?;
        let emitter = default_src_emitter_for(saga.protocol);
        {
            let mut st = self.state.lock().await;
            st.block_hashes.insert(blk_num, blk_hash);
            st.receipts.insert(
                src_tx,
                encode_source_receipt_json(
                    saga.protocol,
                    emitter,
                    src_tx,
                    blk_hash,
                    blk_num,
                    corr,
                    saga.expected_dst_asset,
                    saga.recipient,
                    ReceiptStatusHex::Succeeded,
                ),
            );
        }
        let verifier = ArrivalVerifier::new(&self.erpc);
        let conf = verifier
            .verify_source_tx_confirmation(store, saga_id, now)
            .await
            .map_err(|e| e.to_string())?;
        let _ = store
            .record_source_confirmed(&conf)
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn create_and_confirm_saga_with_corr(
        &self,
        store: &CrossChainSagaStore,
        saga_byte: u8,
        protocol: BridgeProtocol,
        strategy: AsyncExecutionStrategy,
        source_bridge_id: SourceBridgeCorrelationId,
    ) -> Result<B256, String> {
        let saga_id = B256::repeat_byte(saga_byte);
        let _ = store
            .create_saga(CreateSagaRequest {
                saga_id,
                boundary_id: BoundaryId(u32::from(saga_byte)),
                protocol,
                strategy,
                src_chain: Chain::EthereumMainnet,
                dst_chain: Chain::Base,
                sender: TEST_SENDER,
                recipient: TEST_RECIPIENT,
                expected_src_emitter: default_src_emitter_for(protocol),
                expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
                expected_dst_emitter: default_emitter_for(protocol),
                expected_source_bridge_id: None,
                amount_in: U256::from(10_000_000u64),
                min_amount_out: U256::from(9_900_000u64),
                fill_deadline_unix_secs: 2_000,
                sla_timeout_unix_secs: 1_500,
                now_unix_secs: 1_000,
            })
            .map_err(|e| e.to_string())?;
        let _ = store
            .record_source_broadcasted(
                saga_id,
                SourceBroadcastRecord {
                    source_exec_id: ExecutionId(B256::repeat_byte(saga_byte.wrapping_add(100))),
                    approval_expires_at_unix_secs: 1_200,
                    source_nonce_lease_digest: B256::repeat_byte(saga_byte.wrapping_add(50)),
                    source_tx_hash: B256::repeat_byte(saga_byte.wrapping_add(75)),
                    now_unix_secs: 1_010,
                },
            )
            .map_err(|e| e.to_string())?;
        self.confirm_existing_saga(
            store,
            saga_id,
            26_514_900u64.saturating_add(u64::from(saga_byte)),
            B256::repeat_byte(saga_byte.wrapping_add(10)),
            source_bridge_id,
            1_020,
        )
        .await?;
        Ok(saga_id)
    }

    async fn create_and_confirm_saga(
        &self,
        store: &CrossChainSagaStore,
        saga_byte: u8,
        protocol: BridgeProtocol,
        strategy: AsyncExecutionStrategy,
    ) -> Result<B256, String> {
        self.create_and_confirm_saga_with_corr(
            store,
            saga_byte,
            protocol,
            strategy,
            default_corr_for(protocol, saga_byte),
        )
        .await
    }
}

#[tokio::test]
async fn concurrent_multi_saga_global_receipt_res_cas_elects_exactly_one_winner() {
    let dir = TempDir::new().expect("create tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = Arc::new(
        CrossChainSagaStore::open(dir.path().join("cas_sagas.redb")).expect("open saga store"),
    );
    let contested_corr = SourceBridgeCorrelationId::AcrossDepositId(U256::from(999u64));
    let mut saga_ids = Vec::with_capacity(8);
    for i in 1u8..=8u8 {
        let sid = rpc
            .create_and_confirm_saga_with_corr(
                &store,
                i,
                BridgeProtocol::AcrossV3,
                AsyncExecutionStrategy::ParallelPreAsync,
                contested_corr,
            )
            .await
            .expect("create & confirm saga");
        saga_ids.push(sid);
    }

    let shared_receipt_key =
        contested_corr.canonical_receipt_key(Chain::EthereumMainnet, Chain::Base);
    let arrival = rpc
        .mint_arrival(
            contested_corr,
            63_457_000,
            b256!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            4,
            U256::from(9_980_000u64),
            ArrivalTestFinality::Finalized,
        )
        .await
        .expect("mint finalized arrival");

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

#[tokio::test]
async fn cctp_v2_stall_transitions_to_needs_manual_relay_and_forbids_refund() {
    let dir = TempDir::new().expect("create tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store =
        CrossChainSagaStore::open(dir.path().join("cctp_saga.redb")).expect("open saga store");
    let saga_id = rpc
        .create_and_confirm_saga(
            &store,
            15,
            BridgeProtocol::CctpV2,
            AsyncExecutionStrategy::SequentialSourceFirst,
        )
        .await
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

async fn drive_reorgs_crash_and_reserve(
    rpc: &SagaTestRpc,
    db_path: &Path,
) -> Result<(CrossChainSagaStore, B256), String> {
    let store = CrossChainSagaStore::open(db_path).map_err(|e| e.to_string())?;
    let saga_id = rpc
        .create_and_confirm_saga(
            &store,
            22,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
        )
        .await?;
    // Mismatched evicted_source_block_hash MUST be rejected!
    if store
        .record_source_reorged(saga_id, B256::repeat_byte(0xFF), 1_029)
        .is_ok()
    {
        return Err("expected wrong evicted_source_block_hash to fail".to_owned());
    }
    let _ = store
        .record_source_reorged(saga_id, B256::repeat_byte(32), 1_030)
        .map_err(|e| e.to_string())?;
    let corr = default_corr_for(BridgeProtocol::AcrossV3, 22);
    rpc.confirm_existing_saga(
        &store,
        saga_id,
        26_514_905,
        B256::repeat_byte(33),
        corr,
        1_040,
    )
    .await?;

    let unfin_blk = b256!("7777777777777777777777777777777777777777777777777777777777777777");
    let unfin_arrival = rpc
        .mint_arrival(
            corr,
            63_457_010,
            unfin_blk,
            b256!("6666666666666666666666666666666666666666666666666666666666666665"),
            0,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Unfinalized,
        )
        .await?;
    let _ = store
        .record_dest_fill_observed(saga_id, &unfin_arrival, 1_050)
        .map_err(|e| e.to_string())?;
    let _ = store
        .record_dest_reorged(saga_id, unfin_blk, 1_060)
        .map_err(|e| e.to_string())?;
    drop(store);

    let recovered = CrossChainSagaStore::open(db_path).map_err(|e| e.to_string())?;
    let arrival = rpc
        .mint_arrival(
            corr,
            63_457_050,
            b256!("5555555555555555555555555555555555555555555555555555555555555555"),
            b256!("6666666666666666666666666666666666666666666666666666666666666666"),
            1,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Finalized,
        )
        .await?;
    let _ = recovered
        .finalize_and_reserve_credit(saga_id, &arrival, 1_100)
        .map_err(|e| e.to_string())?;
    Ok((recovered, saga_id))
}

#[tokio::test]
async fn independent_reorgs_crash_recovery_hold_and_exact_exec_id_settlement() {
    let dir = TempDir::new().expect("create tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let db_path = dir.path().join("lifecycle.redb");
    let (recovered, saga_id) = drive_reorgs_crash_and_reserve(&rpc, &db_path)
        .await
        .expect("reorg + crash recovery + reservation");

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

    let wave_v2 =
        mint_bridge_wave_bundle(TEST_RECIPIENT, U256::from(9_900_000u64), 22, 1).expect("mint v2");
    let exec_v2 = wave_v2.attestation.execution_id();
    let _ = recovered
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_v2,
            spend_amt: U256::from(9_900_000u64),
            expires_at_unix_secs: 1_400,
            now_unix_secs: 1_250,
        })
        .expect("v2 approval");
    let claim = recovered
        .acquire_submission_claim(BoundaryId(22), &wave_v2.attestation, 1_255)
        .expect("acquire claim");

    rpc.register_dest_receipt(
        wave_v2.tx_hash,
        63_457_060,
        B256::repeat_byte(0xBC),
        wave_v2.sender,
        ReceiptStatusHex::Succeeded,
    )
    .await;
    recovered
        .bind_submission_claim_envelopes(&claim, &wave_v2.bundle, &wave_v2.signed_raw_txs, 1_260)
        .expect("bind authenticated envelope onto claim");
    assert!(
        matches!(
            recovered
                .verify_and_commit_post_async_settled(
                    saga_id,
                    B256::repeat_byte(0xFF),
                    &rpc.erpc,
                    1_300,
                )
                .await,
            Err(BridgeError::ApprovalInvalid { .. })
        ),
        "wrong claim_id rejected"
    );

    let settled = recovered
        .verify_and_commit_post_async_settled(saga_id, claim.claim_id(), &rpc.erpc, 1_300)
        .await
        .expect("exact approved claim settles deriving spend and tx hashes strictly from store");
    assert_eq!(settled.state, SagaState::Settled, "Settled");
    assert_eq!(settled.post_async_spent, U256::from(9_900_000u64));
    recovered
        .verify_store_invariants()
        .expect("all TLA+ invariants pass");
}

#[tokio::test]
async fn b1_live_store_boundary_verification_rejects_held_expired_and_mismatched_spend() {
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(dir.path().join("b1.redb")).expect("open store");
    let saga_id = rpc
        .create_and_confirm_saga(
            &store,
            31,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
        )
        .await
        .expect("create saga");
    let corr = default_corr_for(BridgeProtocol::AcrossV3, 31);
    let arrival = rpc
        .mint_arrival(
            corr,
            63_458_000,
            B256::repeat_byte(0xB1),
            B256::repeat_byte(0xA1),
            0,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Finalized,
        )
        .await
        .expect("mint arrival");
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

#[tokio::test]
async fn b2_two_legitimate_across_transfers_cannot_cross_credit_wrong_saga() {
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(dir.path().join("b2.redb")).expect("open store");
    let corr1 = SourceBridgeCorrelationId::AcrossDepositId(U256::from(1_001u64));
    let corr2 = SourceBridgeCorrelationId::AcrossDepositId(U256::from(1_002u64));
    let saga1 = rpc
        .create_and_confirm_saga_with_corr(
            &store,
            41,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
            corr1,
        )
        .await
        .expect("saga1");
    let saga2 = rpc
        .create_and_confirm_saga_with_corr(
            &store,
            42,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
            corr2,
        )
        .await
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
    let obs1 = rpc
        .mint_arrival(
            corr1,
            63_459_000,
            B256::repeat_byte(0xC1),
            B256::repeat_byte(0xD1),
            0,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Unfinalized,
        )
        .await
        .expect("mint unfinalized arrival 1");
    assert!(matches!(
        store.record_dest_fill_observed(saga2, &obs1, 1_100),
        Err(BridgeError::ArrivalVerificationFailed { .. })
    ));
    let arrival1 = rpc
        .mint_arrival(
            corr1,
            63_459_000,
            B256::repeat_byte(0xC1),
            B256::repeat_byte(0xD1),
            0,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Finalized,
        )
        .await
        .expect("mint finalized arrival 1");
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

async fn setup_m2_approved_saga(
    rpc: &SagaTestRpc,
    store: &CrossChainSagaStore,
    tag: u8,
    arrival_block: u64,
    exec_id: ExecutionId,
    spend: U256,
) -> Result<B256, String> {
    let saga_id = rpc
        .create_and_confirm_saga(
            store,
            tag,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
        )
        .await?;
    let corr = default_corr_for(BridgeProtocol::AcrossV3, tag);
    let arrival = rpc
        .mint_arrival(
            corr,
            arrival_block,
            B256::repeat_byte(tag.wrapping_add(0x60)),
            B256::repeat_byte(tag.wrapping_add(0x50)),
            0,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Finalized,
        )
        .await?;
    let _ = store
        .finalize_and_reserve_credit(saga_id, &arrival, 1_100)
        .map_err(|e| e.to_string())?;
    let _ = store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_id,
            spend_amt: spend,
            expires_at_unix_secs: 1_500,
            now_unix_secs: 1_110,
        })
        .map_err(|e| e.to_string())?;
    Ok(saga_id)
}

async fn seed_and_assert_bad_bound_settlement_txs(
    rpc: &SagaTestRpc,
    store: &CrossChainSagaStore,
    arrival_block: u64,
    spend: U256,
) -> Result<MintedBridgeWaveBundle, String> {
    let w_rev = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 52, 2)?;
    let w_pre = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 53, 3)?;
    let w_wrong = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 54, 4)?;
    for (idx, (wave, blk, h, sender, status)) in [
        (
            &w_rev,
            arrival_block + 6,
            0xD3,
            w_rev.sender,
            ReceiptStatusHex::Reverted,
        ),
        (
            &w_pre,
            arrival_block - 1,
            0xD4,
            w_pre.sender,
            ReceiptStatusHex::Succeeded,
        ),
        (
            &w_wrong,
            arrival_block + 7,
            0xD5,
            TEST_RECIPIENT,
            ReceiptStatusHex::Succeeded,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        rpc.register_dest_receipt(wave.tx_hash, blk, B256::repeat_byte(h), sender, status)
            .await;
        let tag = 52u8.saturating_add(u8::try_from(idx).unwrap_or(0));
        let bad_saga = setup_m2_approved_saga(
            rpc,
            store,
            tag,
            arrival_block,
            wave.attestation.execution_id(),
            spend,
        )
        .await?;
        let bad_claim = store
            .acquire_submission_claim(BoundaryId(u32::from(tag)), &wave.attestation, 1_120)
            .map_err(|e| e.to_string())?;
        store
            .bind_submission_claim_envelopes(&bad_claim, &wave.bundle, &wave.signed_raw_txs, 1_125)
            .map_err(|e| e.to_string())?;
        if store
            .verify_and_commit_post_async_settled(bad_saga, bad_claim.claim_id(), &rpc.erpc, 1_200)
            .await
            .is_ok()
        {
            return Err(format!(
                "bad bound receipt {:#x} unexpectedly settled",
                wave.tx_hash
            ));
        }
    }
    Ok(w_rev)
}

#[tokio::test]
async fn m2_settlement_requires_live_rpc_succeeded_canonical_envelopes_and_claim() {
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(dir.path().join("m2.redb")).expect("open store");
    let arrival_block = 63_460_000u64;
    let spend = U256::from(9_900_000u64);
    let wave_ok = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 51, 1).expect("mint wave");
    let saga_id = setup_m2_approved_saga(
        &rpc,
        &store,
        51,
        arrival_block,
        wave_ok.attestation.execution_id(),
        spend,
    )
    .await
    .expect("setup approved saga");
    rpc.register_dest_receipt(
        wave_ok.tx_hash,
        arrival_block + 5,
        B256::repeat_byte(0xD2),
        wave_ok.sender,
        ReceiptStatusHex::Succeeded,
    )
    .await;
    let wave_other = seed_and_assert_bad_bound_settlement_txs(&rpc, &store, arrival_block, spend)
        .await
        .expect("all bad bound receipts rejected");

    assert!(
        store
            .verify_and_commit_post_async_settled(
                saga_id,
                B256::repeat_byte(0xEE),
                &rpc.erpc,
                1_200,
            )
            .await
            .is_err(),
        "settlement without active submission claim rejected"
    );
    let claim = store
        .acquire_submission_claim(BoundaryId(51), &wave_ok.attestation, 1_120)
        .expect("acquire claim");
    assert!(
        store
            .verify_and_commit_post_async_settled(saga_id, claim.claim_id(), &rpc.erpc, 1_200)
            .await
            .is_err(),
        "unbound claim without bound envelopes rejected"
    );
    // R4-M1: Unrelated signed envelope, wrong count, and garbage bytes ALL fail closed!
    assert!(
        store
            .bind_submission_claim_envelopes(
                &claim,
                &wave_ok.bundle,
                &wave_other.signed_raw_txs,
                1_125
            )
            .is_err()
    );
    assert!(
        store
            .bind_submission_claim_envelopes(&claim, &wave_ok.bundle, &[vec![0x02, 0xff]], 1_125)
            .is_err()
    );
    store
        .bind_submission_claim_envelopes(&claim, &wave_ok.bundle, &wave_ok.signed_raw_txs, 1_130)
        .expect("bind authenticated wave_ok envelope");
    // Idempotent re-bind succeeds; unrelated envelope re-bind fails closed!
    store
        .bind_submission_claim_envelopes(&claim, &wave_ok.bundle, &wave_ok.signed_raw_txs, 1_131)
        .expect("idempotent re-bind succeeds");
    assert!(
        store
            .bind_submission_claim_envelopes(
                &claim,
                &wave_other.bundle,
                &wave_other.signed_raw_txs,
                1_131
            )
            .is_err()
    );
    let settled = store
        .verify_and_commit_post_async_settled(saga_id, claim.claim_id(), &rpc.erpc, 1_200)
        .await
        .expect("verified succeeded canonical receipt settles from store-bound hashes");
    assert_eq!(settled.state, SagaState::Settled);
    assert_eq!(settled.post_async_spent, spend);
    assert_eq!(settled.post_async_block_number, Some(arrival_block + 5));
}

#[tokio::test]
async fn r3_b2_post_expiry_bound_claim_blocks_hold_reapproval_reacquire_and_still_settles() {
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store =
        CrossChainSagaStore::open(dir.path().join("r3_b2_exp_bound.redb")).expect("open store");
    let arrival_block = 63_465_000u64;
    let spend = U256::from(9_900_000u64);
    let wave = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 71, 7).expect("mint wave");
    // Approval expires at unix_secs = 1_500.
    let saga_id = setup_m2_approved_saga(
        &rpc,
        &store,
        71,
        arrival_block,
        wave.attestation.execution_id(),
        spend,
    )
    .await
    .expect("setup approved saga");
    let claim = store
        .acquire_submission_claim(BoundaryId(71), &wave.attestation, 1_120)
        .expect("acquire claim");
    store
        .bind_submission_claim_envelopes(&claim, &wave.bundle, &wave.signed_raw_txs, 1_125)
        .expect("bind authenticated envelope before expiry");

    // Wall-clock advances strictly PAST approval_expires_at (1_500) before tx mines/settles!
    let post_expiry = 1_600u64;
    assert!(matches!(
        store.enter_recoverable_custody_hold(saga_id, "late hold attempt", post_expiry),
        Err(BridgeError::IllegalSagaTransition { .. })
    ));
    assert!(matches!(
        store.approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: ExecutionId(B256::repeat_byte(0xFE)),
            spend_amt: spend,
            expires_at_unix_secs: 2_000,
            now_unix_secs: post_expiry,
        }),
        Err(BridgeError::IllegalSagaTransition { .. })
    ));
    assert!(matches!(
        store.acquire_submission_claim(BoundaryId(71), &wave.attestation, post_expiry),
        Err(BridgeError::IllegalSagaTransition { .. })
    ));
    assert!(matches!(
        store.acquire_submission_claim(BoundaryId(71), &wave.attestation, 1_499),
        Err(BridgeError::IllegalSagaTransition { .. })
    ));

    // Bound tx mines/confirms on-chain after expiry -> settles cleanly using persisted claim!
    rpc.register_dest_receipt(
        wave.tx_hash,
        arrival_block + 12,
        B256::repeat_byte(0xE8),
        wave.sender,
        ReceiptStatusHex::Succeeded,
    )
    .await;
    let settled = store
        .verify_and_commit_post_async_settled(saga_id, claim.claim_id(), &rpc.erpc, post_expiry)
        .await
        .expect("bound tx still settles cleanly post-expiry");
    assert_eq!(settled.state, SagaState::Settled);
    assert_eq!(settled.post_async_spent, spend);
    assert_eq!(settled.post_async_block_number, Some(arrival_block + 12));
    store.verify_store_invariants().expect("invariants pass");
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
        erc20_transfer_log(
            off_ramp,
            TEST_RECIPIENT,
            delivered,
            blk_hash,
            blk_num,
            tx_retry,
            1,
        ),
        make_rpc_log(
            off_ramp,
            v15_retry_ok.topics(),
            v15_retry_ok.data.as_ref(),
            blk_hash,
            blk_num,
            tx_retry,
            2,
        ),
        erc20_transfer_log(
            off_ramp,
            TEST_RECIPIENT,
            delivered,
            blk_hash,
            blk_num,
            tx_v16,
            3,
        ),
        make_rpc_log(
            off_ramp,
            v16_ok.topics(),
            v16_ok.data.as_ref(),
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
        ArrivalCheckOutcome::Finalized(ref arr) if arr.dst_tx_hash() == tx_retry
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
        ArrivalCheckOutcome::Finalized(ref arr) if arr.dst_tx_hash() == tx_v16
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
        relay_solver_v2_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            req_id_1,
            delivered,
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
        ArrivalCheckOutcome::Finalized(ref arr) if arr.dst_tx_hash() == tx1
    ));
    assert_eq!(
        verifier
            .verify_arrival(&probe2, &window)
            .await
            .expect("probe2"),
        ArrivalCheckOutcome::Pending,
        "concurrent Relay transfer 1 MUST NOT credit saga 2"
    );

    // Once Transfer #2 lands with v3 SolverCallExecuted(dataHash == keccak256(transfer || req_id_2)), probe2 finalizes!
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
        relay_solver_v3_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            req_id_2,
            delivered,
            blk_hash,
            blk_num,
            tx2,
            3,
        ),
    ]);
    assert!(matches!(
        verifier.verify_arrival(&probe2, &window).await.expect("probe2 ok"),
        ArrivalCheckOutcome::Finalized(ref arr) if arr.dst_tx_hash() == tx2
    ));
}

async fn assert_across_native_enforces_canonical_weth9(
    rpc: &SagaTestRpc,
    verifier: &ArrivalVerifier<'_>,
) -> Result<(), String> {
    let (fill_blk, fill_hash, fill_tx) = (
        63_700_000u64,
        B256::repeat_byte(0x91),
        B256::repeat_byte(0x92),
    );
    let delivered = U256::from(1_000_000_000_000_000_000u128);
    let wrong_tok_fill = encode_across_filled_relay(U256::from(888u64), delivered);
    {
        let mut st = rpc.state.lock().await;
        st.block_hashes.insert(fill_blk, fill_hash);
        st.block_hashes.insert(70_000_000, B256::repeat_byte(0x99));
        st.logs.push(make_rpc_log(
            ACROSS_V3_SPOKEPOOL_BASE,
            wrong_tok_fill.topics(),
            wrong_tok_fill.data.as_ref(),
            fill_hash,
            fill_blk,
            fill_tx,
            0,
        ));
    }
    let native_req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::native(Chain::Base),
        recipient: TEST_RECIPIENT,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::AcrossV3 {
            spoke_pool: ACROSS_V3_SPOKEPOOL_BASE,
            deposit_id: U256::from(888u64),
        },
    };
    let window = ArrivalScanWindow {
        from_block: fill_blk,
        to_block: fill_blk + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    let wrong_res = verifier.verify_arrival(&native_req, &window).await;
    if !matches!(
        wrong_res,
        Err(BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::AcrossV3,
            ..
        })
    ) {
        return Err(format!(
            "expected ArrivalVerificationFailed for USDC fill on native asset, got {wrong_res:?}"
        ));
    }

    let weth_fill = FilledRelay {
        inputToken: canonical_wrapped_native(Chain::EthereumMainnet).into_word(),
        outputToken: canonical_wrapped_native(Chain::Base).into_word(),
        inputAmount: delivered,
        outputAmount: delivered,
        repaymentChainId: U256::from(1u64),
        originChainId: U256::from(1u64),
        depositId: U256::from(888u64),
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
    .encode_log_data();
    {
        let mut st = rpc.state.lock().await;
        st.logs.clear();
        st.logs.push(make_rpc_log(
            ACROSS_V3_SPOKEPOOL_BASE,
            weth_fill.topics(),
            weth_fill.data.as_ref(),
            fill_hash,
            fill_blk,
            B256::repeat_byte(0x93),
            1,
        ));
    }
    match verifier
        .verify_arrival(&native_req, &window)
        .await
        .map_err(|e| e.to_string())?
    {
        ArrivalCheckOutcome::Finalized(_) => Ok(()),
        other => Err(format!(
            "expected Finalized for canonical WETH9 fill, got {other:?}"
        )),
    }
}

#[tokio::test]
async fn r2_b3_source_confirmation_rejects_reverted_wrong_emitter_and_across_native_wrong_token() {
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(dir.path().join("r2_b3.redb")).expect("open store");
    let (saga_id, src_tx, blk_num, blk_hash) = (
        B256::repeat_byte(0x88),
        B256::repeat_byte(0x89),
        26_600_000u64,
        B256::repeat_byte(0x8A),
    );
    let corr = SourceBridgeCorrelationId::AcrossDepositId(U256::from(888u64));
    let _ = store
        .create_saga(CreateSagaRequest {
            saga_id,
            boundary_id: BoundaryId(88),
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: TEST_SENDER,
            recipient: TEST_RECIPIENT,
            expected_src_emitter: ACROSS_V3_SPOKEPOOL_ETH,
            expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            expected_dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
            expected_source_bridge_id: None,
            amount_in: U256::from(10_000_000u64),
            min_amount_out: U256::from(9_900_000u64),
            fill_deadline_unix_secs: 2_000,
            sla_timeout_unix_secs: 1_500,
            now_unix_secs: 1_000,
        })
        .expect("create saga");
    let _ = store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0x8B)),
                approval_expires_at_unix_secs: 1_200,
                source_nonce_lease_digest: B256::repeat_byte(0x8C),
                source_tx_hash: src_tx,
                now_unix_secs: 1_010,
            },
        )
        .expect("broadcast");
    let verifier = ArrivalVerifier::new(&rpc.erpc);

    {
        let mut st = rpc.state.lock().await;
        st.block_hashes.insert(blk_num, blk_hash);
        st.receipts.insert(
            src_tx,
            encode_source_receipt_json(
                BridgeProtocol::AcrossV3,
                ACROSS_V3_SPOKEPOOL_ETH,
                src_tx,
                blk_hash,
                blk_num,
                corr,
                AssetId::erc20(Chain::Base, USDC_BASE),
                TEST_RECIPIENT,
                ReceiptStatusHex::Reverted,
            ),
        );
    }
    assert!(
        verifier
            .verify_source_tx_confirmation(&store, saga_id, 1_020)
            .await
            .is_err(),
        "reverted source receipt MUST fail closed"
    );

    rpc.state.lock().await.receipts.insert(
        src_tx,
        encode_source_receipt_json(
            BridgeProtocol::AcrossV3,
            address!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            src_tx,
            blk_hash,
            blk_num,
            corr,
            AssetId::erc20(Chain::Base, USDC_BASE),
            TEST_RECIPIENT,
            ReceiptStatusHex::Succeeded,
        ),
    );
    assert!(
        verifier
            .verify_source_tx_confirmation(&store, saga_id, 1_020)
            .await
            .is_err(),
        "wrong source emitter MUST fail closed"
    );

    assert_across_native_enforces_canonical_weth9(&rpc, &verifier)
        .await
        .expect("Across native WETH9 check");
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture builder assembling batched and arbitrary-byte Relay logs"
)]
fn build_r2_m2_relay_state(
    blk_num: u64,
    blk_hash: B256,
    req_garbage: B256,
    req_a: B256,
    req_b: B256,
    req_native: B256,
    amt_a: U256,
    amt_b: U256,
    native_amt: U256,
) -> MockBridgeRpcState {
    let (tx_garbage, tx_batched, tx_native) = (
        B256::repeat_byte(0xF1),
        B256::repeat_byte(0xF2),
        B256::repeat_byte(0xF3),
    );
    let mut st = finalized_mock_state(blk_num, blk_hash, amt_b);
    let mut bogus_data = vec![0xde, 0xad, 0xbe, 0xef];
    bogus_data.extend_from_slice(req_garbage.as_slice());
    let bogus_solver = relay_v2_ev::SolverCallExecuted {
        to: USDC_BASE,
        data: AlloyBytes::from(bogus_data),
        amount: U256::ZERO,
    }
    .encode_log_data();
    let native_v3 = relay_v3_ev::SolverCallExecuted {
        to: TEST_RECIPIENT,
        dataHash: keccak256(req_native.as_slice()),
        amount: native_amt,
    }
    .encode_log_data();
    st.logs.extend([
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            amt_a,
            blk_hash,
            blk_num,
            tx_garbage,
            0,
        ),
        make_rpc_log(
            RELAY_ROUTER,
            bogus_solver.topics(),
            bogus_solver.data.as_ref(),
            blk_hash,
            blk_num,
            tx_garbage,
            1,
        ),
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            amt_a,
            blk_hash,
            blk_num,
            tx_batched,
            2,
        ),
        relay_solver_v2_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            req_a,
            amt_a,
            blk_hash,
            blk_num,
            tx_batched,
            3,
        ),
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            amt_b,
            blk_hash,
            blk_num,
            tx_batched,
            4,
        ),
        relay_solver_v2_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            req_b,
            amt_b,
            blk_hash,
            blk_num,
            tx_batched,
            5,
        ),
        make_rpc_log(
            RELAY_ROUTER,
            native_v3.topics(),
            native_v3.data.as_ref(),
            blk_hash,
            blk_num,
            tx_native,
            6,
        ),
    ]);
    st
}

#[tokio::test]
async fn r2_m2_relay_strict_decoding_isolates_same_tx_fills_and_rejects_arbitrary_bytes() {
    let (blk_num, blk_hash) = (3_700u64, B256::repeat_byte(0xAF));
    let (req_garbage, req_a, req_b, req_native) = (
        B256::repeat_byte(0x41),
        B256::repeat_byte(0x42),
        B256::repeat_byte(0x43),
        B256::repeat_byte(0x44),
    );
    let (amt_a, amt_b) = (U256::from(1_000_000u64), U256::from(2_500_000u64));
    let native_amt = U256::from(500_000_000_000_000_000u64);
    let st = build_r2_m2_relay_state(
        blk_num,
        blk_hash,
        req_garbage,
        req_a,
        req_b,
        req_native,
        amt_a,
        amt_b,
        native_amt,
    );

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

    let (probe_garbage, _) = relay_test_requests(amt_a, req_garbage);
    assert_eq!(
        verifier
            .verify_arrival(&probe_garbage, &window)
            .await
            .expect("garbage"),
        ArrivalCheckOutcome::Pending,
        "arbitrary 32-byte substring inside SolverCallExecuted MUST be rejected"
    );

    let (probe_a, _) = relay_test_requests(amt_a, req_a);
    let (probe_b, _) = relay_test_requests(amt_b, req_b);
    assert!(matches!(
        verifier.verify_arrival(&probe_a, &window).await.expect("a"),
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == amt_a
    ));
    assert!(matches!(
        verifier.verify_arrival(&probe_b, &window).await.expect("b"),
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == amt_b
    ));

    let native_probe = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::native(Chain::Base),
        recipient: TEST_RECIPIENT,
        min_amount_out: native_amt,
        probe: ArrivalProtocolProbe::Relay {
            dst_router: RELAY_ROUTER,
            request_id: req_native,
        },
    };
    assert!(matches!(
        verifier
            .verify_arrival(&native_probe, &window)
            .await
            .expect("native v3"),
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == native_amt
    ));
}

fn inject_legacy_v1_saga_row(
    db_path: &Path,
    saga_id: B256,
    src_tx: B256,
    src_blk: B256,
) -> Result<(), String> {
    const SAGAS_TBL: TableDefinition<'_, &[u8; 32], &[u8]> = TableDefinition::new("bridge_sagas");
    let legacy_json = json!({
        "saga_id": saga_id,
        "boundary_id": 77u32,
        "protocol": "across_v3",
        "strategy": "parallel_pre_async",
        "src_chain": Chain::EthereumMainnet,
        "dst_chain": Chain::Base,
        "sender": TEST_SENDER,
        "recipient": TEST_RECIPIENT,
        "amount_in": "0x989680",
        "min_amount_out": "0x970fe0",
        "fill_deadline_unix_secs": 2_000u64,
        "sla_timeout_unix_secs": 1_500u64,
        "state": "source_confirmed",
        "source_exec_id": B256::repeat_byte(0x71),
        "source_approval_expires_at": 1_200u64,
        "source_nonce_lease_digest": B256::repeat_byte(0x72),
        "source_tx_hash": src_tx,
        "source_block_hash": src_blk,
        "source_block_number": 26_550_000u64,
        "observed_receipt_key": Value::Null,
        "observed_dst_block_hash": Value::Null,
        "observed_dst_block_number": Value::Null,
        "reserved_receipt_key": Value::Null,
        "dst_tx_hash": Value::Null,
        "dst_block_hash": Value::Null,
        "dst_block_number": Value::Null,
        "verified_delivered_amount": "0x0",
        "reserve_count": 0u32,
        "post_async_approval": Value::Null,
        "post_async_approval_version": 0u64,
        "post_async_spent": "0x0",
        "post_async_tx_hash": Value::Null,
        "refund_tx_hash": Value::Null,
        "pre_async_executed": false,
        "status_note": Value::Null,
        "created_at_unix_secs": 1_000u64,
        "updated_at_unix_secs": 1_020u64
    });
    let db = RedbDatabase::open(db_path).map_err(|e| e.to_string())?;
    let wtxn = db.begin_write().map_err(|e| e.to_string())?;
    {
        let mut tbl = wtxn.open_table(SAGAS_TBL).map_err(|e| e.to_string())?;
        let bytes = serde_json::to_vec(&legacy_json).map_err(|e| e.to_string())?;
        let _ = tbl
            .insert(&saga_id.0, bytes.as_slice())
            .map_err(|e| e.to_string())?;
    }
    wtxn.commit().map_err(|e| e.to_string())
}

#[tokio::test]
async fn r2_m10_legacy_v1_saga_row_never_bricks_scans_fails_closed_and_migrates_via_source_receipt()
{
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("r2_m10_legacy_saga.redb");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let (saga_id, src_tx, src_blk) = (
        B256::repeat_byte(0x77),
        B256::repeat_byte(0x78),
        B256::repeat_byte(0x79),
    );
    let corr = SourceBridgeCorrelationId::AcrossDepositId(U256::from(777u64));
    let dst_asset = AssetId::erc20(Chain::Base, USDC_BASE);

    drop(CrossChainSagaStore::open(&db_path).expect("init tables"));
    inject_legacy_v1_saga_row(&db_path, saga_id, src_tx, src_blk).expect("inject v1 row");

    let store = CrossChainSagaStore::open(&db_path).expect("reopen with v1 row");
    // 1. Table scans and load_saga NEVER brick on legacy v1 rows!
    let active = store
        .list_active_sagas()
        .expect("list_active_sagas succeeds");
    assert_eq!(active.len(), 1);
    let legacy = store.load_saga(saga_id).expect("load").expect("exists");
    assert_eq!(legacy.schema_version, 0);
    assert!(legacy.needs_reverification());

    // 2. Arrival credit reservation FAILS CLOSED with LegacySagaNeedsReverification!
    let arrival = rpc
        .mint_arrival(
            corr,
            63_800_000,
            B256::repeat_byte(0x7B),
            B256::repeat_byte(0x7A),
            0,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Finalized,
        )
        .await
        .expect("mint arrival");
    assert!(matches!(
        store.finalize_and_reserve_credit(saga_id, &arrival, 1_100),
        Err(BridgeError::LegacySagaNeedsReverification { saga_id: sid }) if sid == saga_id
    ));

    // 3. Re-verify legacy saga against canonical onchain source receipt -> upgrades cleanly to v2!
    {
        let mut st = rpc.state.lock().await;
        st.block_hashes.insert(26_550_000, src_blk);
        st.receipts.insert(
            src_tx,
            encode_source_receipt_json(
                BridgeProtocol::AcrossV3,
                ACROSS_V3_SPOKEPOOL_ETH,
                src_tx,
                src_blk,
                26_550_000,
                corr,
                dst_asset,
                TEST_RECIPIENT,
                ReceiptStatusHex::Succeeded,
            ),
        );
    }
    let verifier = ArrivalVerifier::new(&rpc.erpc);
    let verified_src = verifier
        .verify_legacy_source_tx_confirmation(
            &store,
            saga_id,
            ACROSS_V3_SPOKEPOOL_ETH,
            dst_asset,
            ACROSS_V3_SPOKEPOOL_BASE,
            1_050,
        )
        .await
        .expect("legacy source receipt verifies");
    let migrated = store
        .reverify_legacy_saga_from_source(&verified_src)
        .expect("migrates cleanly to v2");
    assert_eq!(migrated.schema_version, CURRENT_SAGA_SCHEMA_VERSION);
    assert!(!migrated.needs_reverification());
    assert!(matches!(
        store
            .finalize_and_reserve_credit(saga_id, &arrival, 1_110)
            .expect("migrated saga reserves cleanly"),
        ReservationCasOutcome::Reserved(_)
    ));
    store.verify_store_invariants().expect("invariants pass");
}

#[tokio::test]
async fn r3_m2_relay_windowing_blocks_cross_call_transfer_reuse_and_erc20_false_return() {
    let (blk_num, blk_hash, tx_batch) =
        (3_800u64, B256::repeat_byte(0xC1), B256::repeat_byte(0xC2));
    let (req_1, req_2) = (B256::repeat_byte(0x61), B256::repeat_byte(0x62));
    let amt = U256::from(1_000_000u64);

    // Call #1 emits Transfer(idx=2) + SolverCallExecuted(req_1, idx=3).
    // Call #2 emits SolverCallExecuted(req_2, idx=4) for the EXACT SAME (token, recipient, amt)
    // with NO Transfer inside its exclusive window (3, 4) — e.g. ERC-20 transfer -> false or reuse!
    let mut st = finalized_mock_state(blk_num, blk_hash, amt);
    st.logs.extend([
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            amt,
            blk_hash,
            blk_num,
            tx_batch,
            2,
        ),
        relay_solver_v2_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            req_1,
            amt,
            blk_hash,
            blk_num,
            tx_batch,
            3,
        ),
        relay_solver_v2_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            req_2,
            amt,
            blk_hash,
            blk_num,
            tx_batch,
            4,
        ),
    ]);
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

    let (probe_1, _) = relay_test_requests(amt, req_1);
    let (probe_2, _) = relay_test_requests(amt, req_2);
    assert!(matches!(
        verifier.verify_arrival(&probe_1, &window).await.expect("req_1 ok"),
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == amt
    ));
    assert_eq!(
        verifier
            .verify_arrival(&probe_2, &window)
            .await
            .expect("req_2 must not reuse call #1 transfer"),
        ArrivalCheckOutcome::Pending,
        "R3-M2: call #2 without in-window Transfer MUST fail closed as Pending"
    );
}

#[tokio::test]
async fn r3_b3_sealed_arrival_forbids_unfinalized_reservation_and_source_verify_uses_persisted_intent()
 {
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(dir.path().join("r3_b3.redb")).expect("open store");
    let saga_id = rpc
        .create_and_confirm_saga(
            &store,
            61,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
        )
        .await
        .expect("create saga");
    let corr = default_corr_for(BridgeProtocol::AcrossV3, 61);

    // 1. Genuine sealed unfinalized VerifiedArrival is rejected by finalize_and_reserve_credit!
    let unfin = rpc
        .mint_arrival(
            corr,
            63_900_000,
            B256::repeat_byte(0x91),
            B256::repeat_byte(0x92),
            0,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Unfinalized,
        )
        .await
        .expect("mint unfinalized arrival");
    assert!(!unfin.is_finalized());
    assert!(matches!(
        store.finalize_and_reserve_credit(saga_id, &unfin, 1_100),
        Err(BridgeError::ArrivalVerificationFailed { .. })
    ));

    // 2. Same sealed unfinalized arrival transitions cleanly to DestFillObserved,
    //    and subsequent finalized VerifiedArrival reserves credit!
    let obs = store
        .record_dest_fill_observed(saga_id, &unfin, 1_105)
        .expect("unfinalized arrival records DestFillObserved");
    assert_eq!(obs.state, SagaState::DestFillObserved);
    let fin = rpc
        .mint_arrival(
            corr,
            63_900_000,
            B256::repeat_byte(0x91),
            B256::repeat_byte(0x92),
            0,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Finalized,
        )
        .await
        .expect("mint finalized arrival");
    assert!(fin.is_finalized());
    assert!(matches!(
        store
            .finalize_and_reserve_credit(saga_id, &fin, 1_110)
            .expect("finalized reserves"),
        ReservationCasOutcome::Reserved(_)
    ));
}

#[tokio::test]
async fn r3_m10_legacy_saga_migration_rejects_v2_overwrite_and_preserves_pinned_fields() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("r3_m10_guard.redb");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(&db_path).expect("open store");
    let dst_asset = AssetId::erc20(Chain::Base, USDC_BASE);
    let v2_saga = rpc
        .create_and_confirm_saga(
            &store,
            65,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
        )
        .await
        .expect("create v2 saga");

    // 1. Current v2 saga MUST reject verify_legacy_source_tx_confirmation!
    let verifier = ArrivalVerifier::new(&rpc.erpc);
    assert!(matches!(
        verifier
            .verify_legacy_source_tx_confirmation(
                &store,
                v2_saga,
                ACROSS_V3_SPOKEPOOL_ETH,
                dst_asset,
                ACROSS_V3_SPOKEPOOL_BASE,
                1_050,
            )
            .await,
        Err(BridgeError::IllegalSagaTransition { .. })
    ));

    // 2. Partial legacy row (schema_version=0) with already-pinned expected_src_emitter
    //    MUST reject conflicting fallback emitter instead of overwriting!
    drop(store);
    let legacy_id = B256::repeat_byte(0x66);
    let src_tx = B256::repeat_byte(0x67);
    let src_blk = B256::repeat_byte(0x68);
    let corr = SourceBridgeCorrelationId::AcrossDepositId(U256::from(666u64));
    inject_legacy_v1_saga_row(&db_path, legacy_id, src_tx, src_blk).expect("inject legacy");
    {
        const SAGAS_TBL: TableDefinition<'_, &[u8; 32], &[u8]> =
            TableDefinition::new("bridge_sagas");
        let db = RedbDatabase::open(&db_path).expect("open raw redb");
        let wtxn = db.begin_write().expect("wtxn");
        {
            let mut tbl = wtxn.open_table(SAGAS_TBL).expect("tbl");
            let existing = tbl
                .get(&legacy_id.0)
                .expect("get")
                .expect("exists")
                .value()
                .to_vec();
            let mut val: Value = serde_json::from_slice(&existing).expect("parse");
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "expected_src_emitter".to_owned(),
                    json!(ACROSS_V3_SPOKEPOOL_ETH),
                );
            }
            let updated = serde_json::to_vec(&val).expect("ser");
            let _ = tbl.insert(&legacy_id.0, updated.as_slice()).expect("put");
        }
        wtxn.commit().expect("commit");
    }
    let reopened = CrossChainSagaStore::open(&db_path).expect("reopen");
    {
        let mut st = rpc.state.lock().await;
        st.block_hashes.insert(26_550_000, src_blk);
        st.receipts.insert(
            src_tx,
            encode_source_receipt_json(
                BridgeProtocol::AcrossV3,
                ACROSS_V3_SPOKEPOOL_ETH,
                src_tx,
                src_blk,
                26_550_000,
                corr,
                dst_asset,
                TEST_RECIPIENT,
                ReceiptStatusHex::Succeeded,
            ),
        );
    }
    assert!(
        verifier
            .verify_legacy_source_tx_confirmation(
                &reopened,
                legacy_id,
                address!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
                dst_asset,
                ACROSS_V3_SPOKEPOOL_BASE,
                1_055,
            )
            .await
            .is_err(),
        "conflicting fallback emitter MUST NOT overwrite already-pinned legacy field"
    );
}

#[tokio::test]
async fn r4_b1_acquire_submission_claim_rejects_mismatched_attested_custody_account() {
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(dir.path().join("r4_b1.redb")).expect("open store");
    let arrival_block = 63_910_000u64;
    let spend = U256::from(9_900_000u64);
    let wrong_custody = address!("9999999999999999999999999999999999999999");
    let bad_wave = mint_bridge_wave_bundle(wrong_custody, spend, 81, 11).expect("mint bad wave");
    assert_eq!(
        bad_wave.attestation.attested_custody_account(),
        wrong_custody
    );
    let _saga_bad = setup_m2_approved_saga(
        &rpc,
        &store,
        81,
        arrival_block,
        bad_wave.attestation.execution_id(),
        spend,
    )
    .await
    .expect("setup saga");

    let err = store
        .acquire_submission_claim(BoundaryId(81), &bad_wave.attestation, 1_120)
        .expect_err("mismatched attested_custody_account MUST fail closed");
    assert!(
        matches!(err, BridgeError::ArrivalCorrelationMismatch { .. }),
        "expected ArrivalCorrelationMismatch, got {err:?}"
    );

    let ok_wave = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 82, 12).expect("mint ok wave");
    assert_eq!(
        ok_wave.attestation.attested_custody_account(),
        TEST_RECIPIENT
    );
    let _saga_ok = setup_m2_approved_saga(
        &rpc,
        &store,
        82,
        arrival_block,
        ok_wave.attestation.execution_id(),
        spend,
    )
    .await
    .expect("setup ok saga");
    let claim = store
        .acquire_submission_claim(BoundaryId(82), &ok_wave.attestation, 1_120)
        .expect("matching attested_custody_account acquires claim");
    assert_eq!(claim.recipient(), TEST_RECIPIENT);
}

mod ccip_src_ev {
    alloy_sol_types::sol! {
        struct CcipTokenAmt {
            address token;
            uint256 amount;
        }
        struct CcipV15Evm2EvmMessage {
            uint64 sourceChainSelector;
            address sender;
            address receiver;
            uint64 sequenceNumber;
            uint256 gasLimit;
            bool strict;
            uint64 nonce;
            address feeToken;
            uint256 feeTokenAmount;
            bytes data;
            CcipTokenAmt[] tokenAmounts;
            bytes[] sourceTokenData;
            bytes32 messageId;
        }
        event CCIPSendRequested(CcipV15Evm2EvmMessage message);

        struct CcipV16RampMessageHeader {
            bytes32 messageId;
            uint64 sourceChainSelector;
            uint64 destChainSelector;
            uint64 sequenceNumber;
            uint64 nonce;
        }
        struct CcipV16TokenAmt {
            address sourcePoolAddress;
            address destTokenAddress;
            bytes extraData;
            uint256 amount;
            bytes destExecData;
        }
        struct CcipV16Evm2AnyRampMessage {
            CcipV16RampMessageHeader header;
            address sender;
            bytes data;
            bytes receiver;
            bytes extraArgs;
            address feeToken;
            uint256 feeTokenAmount;
            uint256 feeValueJuels;
            CcipV16TokenAmt[] tokenAmounts;
        }
        event CCIPMessageSent(
            uint64 indexed destChainSelector,
            uint64 indexed sequenceNumber,
            CcipV16Evm2AnyRampMessage message
        );
    }
}

fn ccip_receipt_with_log(
    emitter: Address,
    tx_hash: B256,
    blk_hash: B256,
    blk_num: u64,
    topics: &[B256],
    data: &[u8],
) -> Value {
    json!({
        "transactionHash": format!("{tx_hash:#x}"),
        "transactionIndex": "0x0",
        "blockHash": format!("{blk_hash:#x}"),
        "blockNumber": format!("0x{blk_num:x}"),
        "from": format!("{TEST_SENDER:#x}"),
        "to": format!("{emitter:#x}"),
        "cumulativeGasUsed": "0x5208",
        "gasUsed": "0x5208",
        "effectiveGasPrice": "0x3b9aca00",
        "contractAddress": Value::Null,
        "logs": [make_rpc_log(emitter, topics, data, blk_hash, blk_num, tx_hash, 0)],
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "type": "0x2",
        "status": "0x1"
    })
}

fn encode_ccip_v15_source_receipt(
    emitter: Address,
    tx_hash: B256,
    blk_hash: B256,
    blk_num: u64,
    msg_id: B256,
    receiver: Address,
) -> Value {
    let raw = ccip_src_ev::CCIPSendRequested {
        message: ccip_src_ev::CcipV15Evm2EvmMessage {
            sourceChainSelector: ccip_chain_selector(Chain::EthereumMainnet),
            sender: TEST_SENDER,
            receiver,
            sequenceNumber: 1,
            gasLimit: U256::from(200_000u64),
            strict: false,
            nonce: 1,
            feeToken: Address::ZERO,
            feeTokenAmount: U256::ZERO,
            data: AlloyBytes::new(),
            tokenAmounts: Vec::new(),
            sourceTokenData: Vec::new(),
            messageId: msg_id,
        },
    }
    .encode_log_data();
    ccip_receipt_with_log(
        emitter,
        tx_hash,
        blk_hash,
        blk_num,
        raw.topics(),
        raw.data.as_ref(),
    )
}

fn encode_ccip_v16_source_receipt(
    emitter: Address,
    tx_hash: B256,
    blk_hash: B256,
    blk_num: u64,
    msg_id: B256,
    receiver_bytes: Vec<u8>,
) -> Value {
    let dst_sel = ccip_chain_selector(Chain::Base);
    let raw = ccip_src_ev::CCIPMessageSent {
        destChainSelector: dst_sel,
        sequenceNumber: 2,
        message: ccip_src_ev::CcipV16Evm2AnyRampMessage {
            header: ccip_src_ev::CcipV16RampMessageHeader {
                messageId: msg_id,
                sourceChainSelector: ccip_chain_selector(Chain::EthereumMainnet),
                destChainSelector: dst_sel,
                sequenceNumber: 2,
                nonce: 2,
            },
            sender: TEST_SENDER,
            data: AlloyBytes::new(),
            receiver: AlloyBytes::from(receiver_bytes),
            extraArgs: AlloyBytes::new(),
            feeToken: Address::ZERO,
            feeTokenAmount: U256::ZERO,
            feeValueJuels: U256::ZERO,
            tokenAmounts: Vec::new(),
        },
    }
    .encode_log_data();
    ccip_receipt_with_log(
        emitter,
        tx_hash,
        blk_hash,
        blk_num,
        raw.topics(),
        raw.data.as_ref(),
    )
}

fn create_broadcasted_ccip_saga(
    store: &CrossChainSagaStore,
    saga_id: B256,
    src_tx: B256,
    on_ramp: Address,
    off_ramp: Address,
) -> Result<(), BridgeError> {
    let _ = store.create_saga(CreateSagaRequest {
        saga_id,
        boundary_id: BoundaryId(94),
        protocol: BridgeProtocol::ChainlinkCcip,
        strategy: AsyncExecutionStrategy::ParallelPreAsync,
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        sender: TEST_SENDER,
        recipient: TEST_RECIPIENT,
        expected_src_emitter: on_ramp,
        expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        expected_dst_emitter: off_ramp,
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
            source_exec_id: ExecutionId(B256::repeat_byte(0x98)),
            approval_expires_at_unix_secs: 1_200,
            source_nonce_lease_digest: B256::repeat_byte(0x99),
            source_tx_hash: src_tx,
            now_unix_secs: 1_010,
        },
    )?;
    Ok(())
}

#[tokio::test]
async fn r4_b2_ccip_source_confirmation_enforces_decoded_v15_and_v16_receiver() {
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(dir.path().join("r4_b2.redb")).expect("open store");
    let on_ramp = address!("80226fc0Ee2b096224EeAc085Bb9a8cba1146f7D");
    let off_ramp = address!("9999999999999999999999999999999999991616");
    let (saga_id, src_tx, blk_num, blk_hash, msg_id) = (
        B256::repeat_byte(0x94),
        B256::repeat_byte(0x95),
        26_610_000u64,
        B256::repeat_byte(0x96),
        B256::repeat_byte(0x97),
    );
    create_broadcasted_ccip_saga(&store, saga_id, src_tx, on_ramp, off_ramp)
        .expect("create ccip saga");
    let verifier = ArrivalVerifier::new(&rpc.erpc);
    let wrong_rcpt = address!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
    rpc.state
        .lock()
        .await
        .block_hashes
        .insert(blk_num, blk_hash);

    // 1. CCIP v1.5 wrong receiver fails closed; exact receiver succeeds!
    rpc.state.lock().await.receipts.insert(
        src_tx,
        encode_ccip_v15_source_receipt(on_ramp, src_tx, blk_hash, blk_num, msg_id, wrong_rcpt),
    );
    assert!(
        verifier
            .verify_source_tx_confirmation(&store, saga_id, 1_020)
            .await
            .is_err(),
        "CCIP v1.5 wrong receiver MUST fail closed"
    );
    rpc.state.lock().await.receipts.insert(
        src_tx,
        encode_ccip_v15_source_receipt(on_ramp, src_tx, blk_hash, blk_num, msg_id, TEST_RECIPIENT),
    );
    let conf_v15 = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_020)
        .await
        .expect("CCIP v1.5 matching receiver succeeds");
    assert_eq!(conf_v15.verified_recipient(), TEST_RECIPIENT);

    // 2. CCIP v1.6 wrong receiver, malformed 20-byte length, and dirty upper 12 bytes ALL fail closed!
    let mut dirty_upper = TEST_RECIPIENT.into_word().0.to_vec();
    if let Some(first) = dirty_upper.first_mut() {
        *first = 0x01;
    }
    for bad_rcpt_bytes in [
        wrong_rcpt.into_word().0.to_vec(),
        TEST_RECIPIENT.as_slice().to_vec(),
        dirty_upper,
    ] {
        rpc.state.lock().await.receipts.insert(
            src_tx,
            encode_ccip_v16_source_receipt(
                on_ramp,
                src_tx,
                blk_hash,
                blk_num,
                msg_id,
                bad_rcpt_bytes,
            ),
        );
        assert!(
            verifier
                .verify_source_tx_confirmation(&store, saga_id, 1_025)
                .await
                .is_err(),
            "CCIP v1.6 invalid/mismatched receiver bytes MUST fail closed"
        );
    }
    rpc.state.lock().await.receipts.insert(
        src_tx,
        encode_ccip_v16_source_receipt(
            on_ramp,
            src_tx,
            blk_hash,
            blk_num,
            msg_id,
            TEST_RECIPIENT.into_word().0.to_vec(),
        ),
    );
    let conf_v16 = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_030)
        .await
        .expect("CCIP v1.6 canonical 32-byte matching receiver succeeds");
    assert_eq!(conf_v16.verified_recipient(), TEST_RECIPIENT);
}

#[tokio::test]
async fn r4_m2_relay_windowing_rejects_transfer_from_different_block_hash() {
    let (blk_num, blk_hash_a, blk_hash_b, tx_hash, req_id) = (
        3_850u64,
        B256::repeat_byte(0xA1),
        B256::repeat_byte(0xB2),
        B256::repeat_byte(0xC3),
        B256::repeat_byte(0xD4),
    );
    let amt = U256::from(1_000_000u64);

    // Same tx_hash & in-window log_index (2 < 3), BUT Transfer is from a DIFFERENT block_hash (blk_hash_b != blk_hash_a)!
    let mut st = finalized_mock_state(blk_num, blk_hash_a, amt);
    st.logs.extend([
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            amt,
            blk_hash_b,
            blk_num,
            tx_hash,
            2,
        ),
        relay_solver_v2_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            req_id,
            amt,
            blk_hash_a,
            blk_num,
            tx_hash,
            3,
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
    let (probe, _) = relay_test_requests(amt, req_id);
    assert_eq!(
        verifier
            .verify_arrival(&probe, &window)
            .await
            .expect("mismatched block_hash must return Pending"),
        ArrivalCheckOutcome::Pending,
        "R4-M2: Relay Transfer from a different block_hash MUST NOT match SolverCallExecuted"
    );

    // Same tx_hash with matching blk_hash_a DOES finalize!
    state.lock().await.logs.push(erc20_transfer_log(
        RELAY_ROUTER,
        TEST_RECIPIENT,
        amt,
        blk_hash_a,
        blk_num,
        tx_hash,
        2,
    ));
    assert!(matches!(
        verifier.verify_arrival(&probe, &window).await.expect("matching block_hash ok"),
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == amt
    ));
}

fn inject_baseline_v2_saga_row(
    db_path: &Path,
    saga_id: B256,
    src_tx: B256,
    src_blk: B256,
    dst_asset: AssetId,
) -> Result<(), String> {
    const SAGAS_TBL: TableDefinition<'_, &[u8; 32], &[u8]> = TableDefinition::new("bridge_sagas");
    drop(CrossChainSagaStore::open(db_path).map_err(|e| e.to_string())?);
    inject_legacy_v1_saga_row(db_path, saga_id, src_tx, src_blk)?;
    let db = RedbDatabase::open(db_path).map_err(|e| e.to_string())?;
    let wtxn = db.begin_write().map_err(|e| e.to_string())?;
    {
        let mut tbl = wtxn.open_table(SAGAS_TBL).map_err(|e| e.to_string())?;
        let existing = tbl
            .get(&saga_id.0)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "missing base row".to_owned())?
            .value()
            .to_vec();
        let mut val: Value = serde_json::from_slice(&existing).map_err(|e| e.to_string())?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("schema_version".to_owned(), json!(2u32));
            obj.insert("expected_dst_asset".to_owned(), json!(dst_asset));
            obj.insert(
                "expected_dst_emitter".to_owned(),
                json!(ACROSS_V3_SPOKEPOOL_BASE),
            );
            obj.insert("source_receipt_verified".to_owned(), json!(true));
        }
        let updated = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
        let _ = tbl
            .insert(&saga_id.0, updated.as_slice())
            .map_err(|e| e.to_string())?;
    }
    wtxn.commit().map_err(|e| e.to_string())
}

#[tokio::test]
async fn r4_m6_baseline_v2_saga_without_src_emitter_migrates_to_v3_and_v3_rejects_overwrite() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("r4_m6_v2_to_v3.redb");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let (saga_id, src_tx, src_blk) = (
        B256::repeat_byte(0x71),
        B256::repeat_byte(0x72),
        B256::repeat_byte(0x73),
    );
    let corr = SourceBridgeCorrelationId::AcrossDepositId(U256::from(717u64));
    let dst_asset = AssetId::erc20(Chain::Base, USDC_BASE);
    inject_baseline_v2_saga_row(&db_path, saga_id, src_tx, src_blk, dst_asset)
        .expect("inject baseline v2 row");

    let store = CrossChainSagaStore::open(&db_path).expect("reopen v2 row");
    let v2_row = store.load_saga(saga_id).expect("load").expect("exists");
    assert_eq!(v2_row.schema_version, 2);
    assert!(v2_row.expected_src_emitter.is_zero());
    assert!(v2_row.needs_reverification());

    {
        let mut st = rpc.state.lock().await;
        st.block_hashes.insert(26_550_000, src_blk);
        st.receipts.insert(
            src_tx,
            encode_source_receipt_json(
                BridgeProtocol::AcrossV3,
                ACROSS_V3_SPOKEPOOL_ETH,
                src_tx,
                src_blk,
                26_550_000,
                corr,
                dst_asset,
                TEST_RECIPIENT,
                ReceiptStatusHex::Succeeded,
            ),
        );
    }
    let verifier = ArrivalVerifier::new(&rpc.erpc);
    // Conflicting dst_emitter fallback MUST fail closed (preserving already-pinned v2 fields)!
    assert!(
        verifier
            .verify_legacy_source_tx_confirmation(
                &store,
                saga_id,
                ACROSS_V3_SPOKEPOOL_ETH,
                dst_asset,
                address!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
                1_050,
            )
            .await
            .is_err()
    );
    // Matching fallback migrates v2 -> v3 cleanly!
    let verified_src = verifier
        .verify_legacy_source_tx_confirmation(
            &store,
            saga_id,
            ACROSS_V3_SPOKEPOOL_ETH,
            dst_asset,
            ACROSS_V3_SPOKEPOOL_BASE,
            1_055,
        )
        .await
        .expect("baseline v2 row verifies against canonical source receipt");
    let migrated = store
        .reverify_legacy_saga_from_source(&verified_src)
        .expect("migrates cleanly to schema v3");
    assert_eq!(migrated.schema_version, CURRENT_SAGA_SCHEMA_VERSION);
    assert_eq!(migrated.schema_version, 3);
    assert_eq!(migrated.expected_src_emitter, ACROSS_V3_SPOKEPOOL_ETH);
    assert!(!migrated.needs_reverification());

    // Genuine v3 row MUST reject re-running legacy verification or migration!
    assert!(matches!(
        verifier
            .verify_legacy_source_tx_confirmation(
                &store,
                saga_id,
                ACROSS_V3_SPOKEPOOL_ETH,
                dst_asset,
                ACROSS_V3_SPOKEPOOL_BASE,
                1_060,
            )
            .await,
        Err(BridgeError::IllegalSagaTransition { .. })
    ));
    assert!(matches!(
        store.reverify_legacy_saga_from_source(&verified_src),
        Err(BridgeError::IllegalSagaTransition { .. })
    ));
}

fn strip_claim_envelopes_authenticated_in_redb(
    db_path: &Path,
    saga_id: B256,
) -> Result<(), String> {
    const CLAIMS_TBL: TableDefinition<'_, &[u8; 32], &[u8]> =
        TableDefinition::new("submission_claims");
    let db = RedbDatabase::open(db_path).map_err(|e| e.to_string())?;
    let wtxn = db.begin_write().map_err(|e| e.to_string())?;
    {
        let mut tbl = wtxn.open_table(CLAIMS_TBL).map_err(|e| e.to_string())?;
        let raw = tbl
            .get(&saga_id.0)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "missing submission_claims row".to_owned())?
            .value()
            .to_vec();
        let mut val: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        if let Some(obj) = val.as_object_mut() {
            let _ = obj.remove("envelopes_authenticated");
        }
        let updated = serde_json::to_vec(&val).map_err(|e| e.to_string())?;
        let _ = tbl
            .insert(&saga_id.0, updated.as_slice())
            .map_err(|e| e.to_string())?;
    }
    wtxn.commit().map_err(|e| e.to_string())
}

#[tokio::test]
async fn r5_m2_legacy_unauthenticated_bound_claim_fails_settlement_until_reauthenticated() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("r5_m2_legacy_claim.redb");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let tag = 91u8;
    let spend = U256::from(5_000_000u64);
    let wave = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 91, 91).expect("wave");

    let (saga_id, claim_id) = {
        let store = CrossChainSagaStore::open(&db_path).expect("open store");
        let saga_id = setup_m2_approved_saga(
            &rpc,
            &store,
            tag,
            63_495_000,
            wave.attestation.execution_id(),
            spend,
        )
        .await
        .expect("approved saga");
        let claim = store
            .acquire_submission_claim(BoundaryId(u32::from(tag)), &wave.attestation, 1_120)
            .expect("claim");
        store
            .bind_submission_claim_envelopes(&claim, &wave.bundle, &wave.signed_raw_txs, 1_125)
            .expect("bind");
        (saga_id, claim.claim_id())
    };
    rpc.register_dest_receipt(
        wave.tx_hash,
        63_495_010,
        B256::repeat_byte(0x92),
        wave.sender,
        ReceiptStatusHex::Succeeded,
    )
    .await;

    // Simulate an fb7f43a-era claim persisted with hash-only `bound_tx_hashes` and NO `envelopes_authenticated`!
    strip_claim_envelopes_authenticated_in_redb(&db_path, saga_id).expect("strip auth bit");
    let store = CrossChainSagaStore::open(&db_path).expect("reopen legacy claim store");
    let loaded = store
        .load_active_submission_claim(saga_id)
        .expect("load claim")
        .expect("claim exists");
    assert_eq!(loaded.bound_tx_hashes, vec![wave.tx_hash]);
    assert!(
        !loaded.envelopes_authenticated,
        "legacy fb7f43a claim must deserialize with envelopes_authenticated == false"
    );

    // 1. Settlement MUST fail closed with LegacySagaNeedsReverification until reauthenticated!
    assert!(matches!(
        store
            .verify_and_commit_post_async_settled(saga_id, claim_id, &rpc.erpc, 1_600)
            .await,
        Err(BridgeError::LegacySagaNeedsReverification { saga_id: err_id }) if err_id == saga_id
    ));

    // 2. Tampered signed envelope MUST be rejected by reauthenticate_legacy_claim_envelopes!
    let mut bad_raw = wave.signed_raw_txs.clone();
    if let Some(first_tx) = bad_raw.first_mut()
        && let Some(last_byte) = first_tx.last_mut()
    {
        *last_byte ^= 0x01;
    }
    assert!(matches!(
        store.reauthenticate_legacy_claim_envelopes(saga_id, claim_id, &wave.bundle, &bad_raw),
        Err(BridgeError::ApprovalInvalid { .. })
    ));
    assert!(
        !store
            .load_active_submission_claim(saga_id)
            .expect("load")
            .expect("exists")
            .envelopes_authenticated
    );

    // 3. Reauthenticating with the genuine sealed bundle + signed wire envelopes works EVEN post-expiry
    //    (now = 1_600 > approval_expires_at = 1_500) and unblocks settlement cleanly!
    store
        .reauthenticate_legacy_claim_envelopes(
            saga_id,
            claim_id,
            &wave.bundle,
            &wave.signed_raw_txs,
        )
        .expect("reauthenticate legacy claim envelopes");
    assert!(
        store
            .load_active_submission_claim(saga_id)
            .expect("load")
            .expect("exists")
            .envelopes_authenticated
    );
    let settled = store
        .verify_and_commit_post_async_settled(saga_id, claim_id, &rpc.erpc, 1_600)
        .await
        .expect("reauthenticated legacy claim settles cleanly");
    assert_eq!(settled.state, SagaState::Settled);
    assert_eq!(settled.post_async_spent, spend);
}

#[tokio::test]
async fn r5_m3_relay_source_refund_rejects_missing_zero_request_id_and_bare_transfer() {
    let blk_num = 3_600u64;
    let blk_hash = B256::repeat_byte(0xCA);
    let wrong_blk_hash = B256::repeat_byte(0xCB);
    let tx_refund = B256::repeat_byte(0xCC);
    let request_id = B256::repeat_byte(0xCD);
    let delivered = U256::from(2_000_000_000u64);

    let mut st = finalized_mock_state(blk_num, blk_hash, delivered);
    // Bare ERC-20 Transfer(RELAY_ROUTER -> TEST_SENDER) with ZERO SolverCallExecuted event!
    st.logs.push(erc20_transfer_log(
        RELAY_ROUTER,
        TEST_SENDER,
        delivered,
        blk_hash,
        blk_num,
        tx_refund,
        4,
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
    let make_req = |intent_id: Option<B256>| RefundVerificationRequest {
        protocol: BridgeProtocol::Relay,
        src_chain: Chain::Base,
        src_contract: RELAY_ROUTER,
        src_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        refund_recipient: TEST_SENDER,
        intent_id,
        min_refund_amount: delivered,
    };

    // 1. intent_id: None MUST fail closed (never bypassing SolverCallExecuted)!
    assert!(matches!(
        verifier
            .verify_source_refund(&make_req(None), &window)
            .await,
        Err(BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::Relay,
            ..
        })
    ));
    // 2. intent_id: Some(B256::ZERO) MUST fail closed!
    assert!(matches!(
        verifier
            .verify_source_refund(&make_req(Some(B256::ZERO)), &window)
            .await,
        Err(BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::Relay,
            ..
        })
    ));
    // 3. Valid non-zero request_id against bare Transfer WITHOUT SolverCallExecuted MUST stay Pending!
    assert_eq!(
        verifier
            .verify_source_refund(&make_req(Some(request_id)), &window)
            .await
            .expect("ok"),
        RefundCheckOutcome::Pending
    );
    // 4. SolverCallExecuted in a DIFFERENT block_hash (same tx_hash & block_number) MUST stay Pending!
    state.lock().await.logs.push(relay_solver_v2_erc20_log(
        USDC_BASE,
        TEST_SENDER,
        request_id,
        delivered,
        wrong_blk_hash,
        blk_num,
        tx_refund,
        5,
    ));
    assert_eq!(
        verifier
            .verify_source_refund(&make_req(Some(request_id)), &window)
            .await
            .expect("ok"),
        RefundCheckOutcome::Pending
    );
    // 5. Genuine in-window (tx_hash, block_hash, block_number) SolverCallExecuted returns Refunded!
    state.lock().await.logs.push(relay_solver_v2_erc20_log(
        USDC_BASE,
        TEST_SENDER,
        request_id,
        delivered,
        blk_hash,
        blk_num,
        tx_refund,
        5,
    ));
    assert!(matches!(
        verifier
            .verify_source_refund(&make_req(Some(request_id)), &window)
            .await
            .expect("ok"),
        RefundCheckOutcome::Refunded {
            src_tx_hash,
            src_block_hash,
            refunded_amount,
            ..
        } if src_tx_hash == tx_refund && src_block_hash == blk_hash && refunded_amount == delivered
    ));
}

struct PropRpcCache {
    rt: tokio::runtime::Runtime,
    erpc: ErpcClient,
    s1_initial: VerifiedSourceConfirmation,
    s1_reorg: VerifiedSourceConfirmation,
    s1_obs: VerifiedArrival,
    s1_fin: VerifiedArrival,
    s2_initial: VerifiedSourceConfirmation,
    s2_reorg: VerifiedSourceConfirmation,
    s2_obs: VerifiedArrival,
    s2_fin: VerifiedArrival,
    wave: MintedBridgeWaveBundle,
}

async fn mint_prop_source_pair(
    rpc: &SagaTestRpc,
    tmp: &CrossChainSagaStore,
    tag: u8,
    proto: BridgeProtocol,
    strat: AsyncExecutionStrategy,
) -> Result<(VerifiedSourceConfirmation, VerifiedSourceConfirmation), String> {
    let sid = B256::repeat_byte(tag);
    let corr = default_corr_for(proto, tag);
    let src_tx = B256::repeat_byte(tag.wrapping_add(75));
    let emitter = default_src_emitter_for(proto);
    let _ = tmp
        .create_saga(CreateSagaRequest {
            saga_id: sid,
            boundary_id: BoundaryId(u32::from(tag)),
            protocol: proto,
            strategy: strat,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: TEST_SENDER,
            recipient: TEST_RECIPIENT,
            expected_src_emitter: emitter,
            expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            expected_dst_emitter: default_emitter_for(proto),
            expected_source_bridge_id: None,
            amount_in: U256::from(10_000_000u64),
            min_amount_out: U256::from(9_900_000u64),
            fill_deadline_unix_secs: 2_000,
            sla_timeout_unix_secs: 1_500,
            now_unix_secs: 1_000,
        })
        .map_err(|e| e.to_string())?;
    let _ = tmp
        .record_source_broadcasted(
            sid,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(tag.wrapping_add(100))),
                approval_expires_at_unix_secs: 1_200,
                source_nonce_lease_digest: B256::repeat_byte(tag.wrapping_add(50)),
                source_tx_hash: src_tx,
                now_unix_secs: 1_010,
            },
        )
        .map_err(|e| e.to_string())?;
    let verifier = ArrivalVerifier::new(&rpc.erpc);
    let mint_at = async |blk: u64, hash: B256, now: u64| {
        {
            let mut st = rpc.state.lock().await;
            st.block_hashes.insert(blk, hash);
            st.receipts.insert(
                src_tx,
                encode_source_receipt_json(
                    proto,
                    emitter,
                    src_tx,
                    hash,
                    blk,
                    corr,
                    AssetId::erc20(Chain::Base, USDC_BASE),
                    TEST_RECIPIENT,
                    ReceiptStatusHex::Succeeded,
                ),
            );
        }
        verifier
            .verify_source_tx_confirmation(tmp, sid, now)
            .await
            .map_err(|e| e.to_string())
    };
    let init_c = mint_at(
        26_514_900u64.saturating_add(u64::from(tag)),
        B256::repeat_byte(tag.wrapping_add(10)),
        1_020,
    )
    .await?;
    let reorg_c = mint_at(
        26_515_000u64.saturating_add(u64::from(tag)),
        B256::repeat_byte(0x12u8.wrapping_add(tag)),
        1_150,
    )
    .await?;
    Ok((init_c, reorg_c))
}

fn init_prop_rpc_cache() -> Result<PropRpcCache, String> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let wave = mint_bridge_wave_bundle(TEST_RECIPIENT, U256::from(9_900_000u64), 99, 99)?;
    let (erpc, s1_initial, s1_reorg, s1_obs, s1_fin, s2_initial, s2_reorg, s2_obs, s2_fin) = rt
        .block_on(async {
            let rpc = SagaTestRpc::spawn().await?;
            rpc.register_dest_receipt(
                wave.tx_hash,
                63_458_010,
                B256::repeat_byte(0x62),
                wave.sender,
                ReceiptStatusHex::Succeeded,
            )
            .await;
            let dir = TempDir::new().map_err(|e| e.to_string())?;
            let tmp = CrossChainSagaStore::open(dir.path().join("init.redb"))
                .map_err(|e| e.to_string())?;
            let (s1_i, s1_r) = mint_prop_source_pair(
                &rpc,
                &tmp,
                1,
                BridgeProtocol::AcrossV3,
                AsyncExecutionStrategy::ParallelPreAsync,
            )
            .await?;
            let (s2_i, s2_r) = mint_prop_source_pair(
                &rpc,
                &tmp,
                2,
                BridgeProtocol::CctpV2,
                AsyncExecutionStrategy::SequentialSourceFirst,
            )
            .await?;
            let s1_corr = default_corr_for(BridgeProtocol::AcrossV3, 1);
            let s2_corr = default_corr_for(BridgeProtocol::CctpV2, 2);
            let delivered = U256::from(9_950_000u64);
            let s1_o = rpc
                .mint_arrival(
                    s1_corr,
                    63_457_900,
                    B256::repeat_byte(0x21),
                    B256::repeat_byte(0x41),
                    0,
                    delivered,
                    ArrivalTestFinality::Unfinalized,
                )
                .await?;
            let s1_f = rpc
                .mint_arrival(
                    s1_corr,
                    63_458_000,
                    B256::repeat_byte(0x42),
                    B256::repeat_byte(0x41),
                    0,
                    delivered,
                    ArrivalTestFinality::Finalized,
                )
                .await?;
            let s2_o = rpc
                .mint_arrival(
                    s2_corr,
                    63_457_900,
                    B256::repeat_byte(0x21),
                    B256::repeat_byte(0x43),
                    0,
                    delivered,
                    ArrivalTestFinality::Unfinalized,
                )
                .await?;
            let s2_f = rpc
                .mint_arrival(
                    s2_corr,
                    63_458_000,
                    B256::repeat_byte(0x42),
                    B256::repeat_byte(0x43),
                    0,
                    delivered,
                    ArrivalTestFinality::Finalized,
                )
                .await?;
            Ok::<_, String>((rpc.erpc, s1_i, s1_r, s1_o, s1_f, s2_i, s2_r, s2_o, s2_f))
        })?;
    Ok(PropRpcCache {
        rt,
        erpc,
        s1_initial,
        s1_reorg,
        s1_obs,
        s1_fin,
        s2_initial,
        s2_reorg,
        s2_obs,
        s2_fin,
        wave,
    })
}

fn prop_rpc_cache() -> Result<&'static PropRpcCache, &'static str> {
    static CACHE: OnceLock<Result<PropRpcCache, String>> = OnceLock::new();
    CACHE
        .get_or_init(init_prop_rpc_cache)
        .as_ref()
        .map_err(String::as_str)
}

fn setup_prop_saga(
    store: &CrossChainSagaStore,
    tag: u8,
    proto: BridgeProtocol,
    strat: AsyncExecutionStrategy,
    init_conf: &VerifiedSourceConfirmation,
) -> Result<B256, BridgeError> {
    let sid = B256::repeat_byte(tag);
    let _ = store.create_saga(CreateSagaRequest {
        saga_id: sid,
        boundary_id: BoundaryId(u32::from(tag)),
        protocol: proto,
        strategy: strat,
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        sender: TEST_SENDER,
        recipient: TEST_RECIPIENT,
        expected_src_emitter: default_src_emitter_for(proto),
        expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        expected_dst_emitter: default_emitter_for(proto),
        expected_source_bridge_id: None,
        amount_in: U256::from(10_000_000u64),
        min_amount_out: U256::from(9_900_000u64),
        fill_deadline_unix_secs: 2_000,
        sla_timeout_unix_secs: 1_500,
        now_unix_secs: 1_000,
    })?;
    let _ = store.record_source_broadcasted(
        sid,
        SourceBroadcastRecord {
            source_exec_id: ExecutionId(B256::repeat_byte(tag.wrapping_add(100))),
            approval_expires_at_unix_secs: 1_200,
            source_nonce_lease_digest: B256::repeat_byte(tag.wrapping_add(50)),
            source_tx_hash: B256::repeat_byte(tag.wrapping_add(75)),
            now_unix_secs: 1_010,
        },
    )?;
    let _ = store.record_source_confirmed(init_conf)?;
    Ok(sid)
}

proptest! {
    #[test]
    fn prop_random_interleaved_saga_transitions_preserve_all_tla_invariants(
        ops in prop::collection::vec((0usize..2usize, 0u8..11u8), 1..40),
        spend_delta in 0u64..50_000u64,
    ) {
        let cache = prop_rpc_cache().expect("prop rpc cache");
        let dir = TempDir::new().expect("tempdir");
        let store = CrossChainSagaStore::open(dir.path().join("prop.redb")).expect("open redb");
        let s1 = setup_prop_saga(
            &store,
            1,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
            &cache.s1_initial,
        ).expect("create s1");
        let s2 = setup_prop_saga(
            &store,
            2,
            BridgeProtocol::CctpV2,
            AsyncExecutionStrategy::SequentialSourceFirst,
            &cache.s2_initial,
        ).expect("create s2");
        let sagas = [s1, s2];
        let spend = U256::from(9_950_000u64.saturating_sub(spend_delta).max(1));
        let mut active_claims: [Option<B256>; 2] = [None, None];
        let mut clock = 1_100u64;

        for (s_idx, op) in ops {
            clock = clock.saturating_add(50);
            let sid = *sagas.get(s_idx).unwrap_or(&s1);
            let (tag, reorg_conf, obs_arr, fin_arr) = if s_idx == 0 {
                (1u8, &cache.s1_reorg, &cache.s1_obs, &cache.s1_fin)
            } else {
                (2u8, &cache.s2_reorg, &cache.s2_obs, &cache.s2_fin)
            };
            match op {
                0 => { let _ = store.record_source_reorged(sid, B256::repeat_byte(tag.wrapping_add(10)), clock); }
                1 => { let _ = store.record_source_confirmed(reorg_conf); }
                2 => { let _ = store.record_dest_fill_observed(sid, obs_arr, clock); }
                3 => { let _ = store.record_dest_reorged(sid, B256::repeat_byte(0x21), clock); }
                4 => { let _ = store.finalize_and_reserve_credit(sid, fin_arr, clock); }
                5 => { let _ = store.handle_timeout(sid, clock.saturating_add(2_000)); }
                6 => { let _ = store.record_refunded(sid, B256::repeat_byte(0x31), clock); }
                7 => {
                    let _ = store.approve_post_async(ApprovePostAsyncRequest {
                        saga_id: sid,
                        post_exec_id: cache.wave.attestation.execution_id(),
                        spend_amt: spend,
                        expires_at_unix_secs: clock.saturating_add(500),
                        now_unix_secs: clock,
                    });
                }
                8 => { let _ = store.enter_recoverable_custody_hold(sid, "hold", clock); }
                9 => {
                    if let Ok(claim) = store.acquire_submission_claim(
                        BoundaryId(u32::from(tag)),
                        &cache.wave.attestation,
                        clock,
                    ) {
                        let _ = store.bind_submission_claim_envelopes(
                            &claim,
                            &cache.wave.bundle,
                            &cache.wave.signed_raw_txs,
                            clock,
                        );
                        if let Some(slot) = active_claims.get_mut(s_idx) {
                            *slot = Some(claim.claim_id());
                        }
                    }
                }
                _ => {
                    let claim_id = active_claims
                        .get(s_idx)
                        .and_then(|c| *c)
                        .unwrap_or(B256::repeat_byte(0xFF));
                    let _ = cache.rt.block_on(store.verify_and_commit_post_async_settled(
                        sid,
                        claim_id,
                        &cache.erpc,
                        clock,
                    ));
                }
            }
            prop_assert!(
                store.verify_store_invariants().is_ok(),
                "CrossChainSaga.tla invariants MUST hold after every step"
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies Across native ETH WETH encoding, Stargate/CCTP USDC validation, and Relay transferFrom encoding"
)]
fn w3_across_native_eth_relay_transfer_from_stargate_and_cctp_asset_validation() {
    use hpm_bridge::{canonical_usdc, decode_relay_source_request_id, encode_erc20_transfer_from};

    // 1. Across V3 native ETH encodes WETH (never Address::ZERO) for inputToken & outputToken!
    let native_req = BridgeQuoteRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        src_asset: AssetId::native(Chain::EthereumMainnet),
        dst_asset: AssetId::native(Chain::Base),
        amount_in: U256::from(1_000_000_000_000_000_000u128),
        sender: TEST_SENDER,
        recipient: TEST_RECIPIENT,
        max_fee_bps: 50,
        max_latency_secs: 7_200,
        allowed_bridges: BridgeMask::ALL,
        cctp_mode: CctpRelayMode::RpcOnlyExternalRelayerObserver,
    };
    let params = BridgeBuildParams {
        now_unix_secs: 1_764_370_500,
        expected_amount_out: U256::from(999_000_000_000_000_000u128),
        min_amount_out: U256::from(995_000_000_000_000_000u128),
        native_msg_fee_wei: U256::from(100_000u64),
        deadline_offset_secs: 3_600,
        sla_timeout_offset_secs: 7_200,
        cctp_speed: CctpTransferSpeed::Fast,
        stargate_mode: StargateTransportMode::Taxi,
        relay_depository: Some(address!("1111111111111111111111111111111111111111")),
        hyperlane_routes: None,
        op_stack_min_gas_limit: 200_000,
    };
    let across_quote = BridgeAdapter::AcrossV3
        .build_quote_and_calldata(&native_req, &params)
        .expect("Across V3 native ETH quote");
    let call0 = across_quote
        .execution_calls
        .first()
        .expect("depositV3 call");
    assert_eq!(call0.value, native_req.amount_in);
    let src_weth = canonical_wrapped_native(Chain::EthereumMainnet);
    let dst_weth = canonical_wrapped_native(Chain::Base);
    // ABI words: selector(4) + depositor(32) + recipient(32) + inputToken(32) + outputToken(32)
    assert_eq!(
        call0.calldata.get(68..100),
        Some(src_weth.into_word().as_slice()),
        "Across V3 native inputToken must be WETH, never Address::ZERO"
    );
    assert_eq!(
        call0.calldata.get(100..132),
        Some(dst_weth.into_word().as_slice()),
        "Across V3 native outputToken must be WETH, never Address::ZERO"
    );

    // 2. Stargate v2 MUST reject native ETH and non-USDC ERC-20 (only USDC pools are pinned)!
    assert!(matches!(
        BridgeAdapter::StargateV2.build_quote_and_calldata(&native_req, &params),
        Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::StargateV2,
            ..
        })
    ));
    let non_usdc_req = BridgeQuoteRequest {
        src_asset: AssetId::erc20(Chain::EthereumMainnet, src_weth),
        dst_asset: AssetId::erc20(Chain::Base, dst_weth),
        ..native_req
    };
    assert!(matches!(
        BridgeAdapter::StargateV2.build_quote_and_calldata(&non_usdc_req, &params),
        Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::StargateV2,
            ..
        })
    ));
    assert!(matches!(
        BridgeAdapter::CctpV2.build_quote_and_calldata(&non_usdc_req, &params),
        Err(BridgeError::UnsupportedCorridor {
            protocol: BridgeProtocol::CctpV2,
            ..
        })
    ));

    // Canonical USDC passes BOTH Stargate v2 and CCTP v2!
    let usdc_req = BridgeQuoteRequest {
        src_asset: AssetId::erc20(
            Chain::EthereumMainnet,
            canonical_usdc(Chain::EthereumMainnet).expect("eth usdc"),
        ),
        dst_asset: AssetId::erc20(Chain::Base, canonical_usdc(Chain::Base).expect("base usdc")),
        amount_in: U256::from(1_000_000_000u64),
        ..native_req
    };
    let usdc_params = BridgeBuildParams {
        expected_amount_out: U256::from(999_000_000u64),
        min_amount_out: U256::from(995_000_000u64),
        ..params
    };
    assert!(
        BridgeAdapter::StargateV2
            .build_quote_and_calldata(&usdc_req, &usdc_params)
            .is_ok()
    );
    assert!(
        BridgeAdapter::CctpV2
            .build_quote_and_calldata(&usdc_req, &usdc_params)
            .is_ok()
    );

    // 3. Relay ERC-20 deposit encodes `transferFrom(sender, depository, amount) || intent_tag`!
    let depository = address!("1111111111111111111111111111111111111111");
    let intent_tag = B256::repeat_byte(0x5A);
    let mut expected_inner =
        encode_erc20_transfer_from(TEST_SENDER, depository, usdc_req.amount_in).to_vec();
    expected_inner.extend_from_slice(intent_tag.as_slice());
    assert_eq!(expected_inner.len(), 132);
    let relay_quote = BridgeAdapter::Relay
        .build_quote_and_calldata(&usdc_req, &usdc_params)
        .expect("Relay ERC-20 quote");
    let multicall = relay_quote.execution_calls.get(1).expect("Relay multicall");
    // Ensure inner transferFrom selector (0x23b872dd) appears in the encoded multicall calldata!
    assert!(
        multicall
            .calldata
            .windows(4)
            .any(|w| w == [0x23, 0xb8, 0x72, 0xdd]),
        "Relay ERC-20 deposit must encode transferFrom(sender, depository, amount)"
    );
    let ev = relay_v2_ev::SolverCallExecuted {
        to: USDC_ETH,
        data: AlloyBytes::from(expected_inner),
        amount: U256::ZERO,
    }
    .encode_log_data();
    assert_eq!(
        decode_relay_source_request_id(ev.topics(), ev.data.as_ref()),
        Some(intent_tag),
        "decode_relay_source_request_id must decode 132-byte transferFrom || intent_tag"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies live Circle EMPTY_NONCE source MessageSent decoding and body-correlated destination arrival"
)]
async fn w3_cctp_v2_empty_nonce_source_burn_and_body_correlated_destination_arrival() {
    use hpm_bridge::{
        CCTP_V2_BURN_MESSAGE_MIN_LEN, compute_cctp_v2_body_correlation,
        decode_cctp_source_message_sent,
    };

    // Build a realistic Circle CCTP v2 BurnMessageV2 body (228 bytes) + 148-byte MessageV2 header
    // with EMPTY_NONCE = bytes32(0)!
    let delivered = U256::from(5_000_000_000u64);
    let mut src_body = vec![0u8; CCTP_V2_BURN_MESSAGE_MIN_LEN];
    if let Some(s) = src_body.get_mut(0..4) {
        s.copy_from_slice(&1u32.to_be_bytes()); // BurnMessageV2 version = 1
    }
    if let Some(s) = src_body.get_mut(4..36) {
        s.copy_from_slice(USDC_ETH.into_word().as_slice()); // burnToken
    }
    if let Some(s) = src_body.get_mut(36..68) {
        s.copy_from_slice(TEST_RECIPIENT.into_word().as_slice()); // mintRecipient
    }
    if let Some(s) = src_body.get_mut(68..100) {
        s.copy_from_slice(&delivered.to_be_bytes::<32>()); // amount
    }
    if let Some(s) = src_body.get_mut(100..132) {
        s.copy_from_slice(TEST_SENDER.into_word().as_slice()); // messageSender
    }
    if let Some(s) = src_body.get_mut(132..164) {
        s.copy_from_slice(&U256::from(1_000_000u64).to_be_bytes::<32>()); // maxFee
    }
    // Source chain emits feeExecuted = 0 [164..196] and expirationBlock = 0 [196..228].
    let mut full_msg = vec![0u8; 148 + src_body.len()];
    if let Some(s) = full_msg.get_mut(..4) {
        s.copy_from_slice(&1u32.to_be_bytes());
    }
    if let Some(s) = full_msg.get_mut(4..8) {
        s.copy_from_slice(&cctp_domain(Chain::EthereumMainnet).to_be_bytes());
    }
    if let Some(s) = full_msg.get_mut(8..12) {
        s.copy_from_slice(&cctp_domain(Chain::Base).to_be_bytes());
    }
    // bytes[12..44] intentionally left ALL ZERO (`EMPTY_NONCE` emitted by live MessageTransmitterV2!)
    if let Some(s) = full_msg.get_mut(148..) {
        s.copy_from_slice(&src_body);
    }

    let msg_sent = MessageSent {
        message: AlloyBytes::from(full_msg),
    }
    .encode_log_data();
    let decoded_src = decode_cctp_source_message_sent(msg_sent.topics(), msg_sent.data.as_ref())
        .expect("live EMPTY_NONCE source MessageSent must decode");
    assert!(decoded_src.nonce.is_zero());
    let body_hash = decoded_src.message_body_hash.expect("body hash present");
    let expected_corr = compute_cctp_v2_body_correlation(
        cctp_domain(Chain::EthereumMainnet),
        cctp_domain(Chain::Base),
        body_hash,
    );

    // Destination MessageReceived carries Iris-populated non-zero nonce + identical BurnMessageV2!
    let iris_nonce = B256::repeat_byte(0x9E);
    let blk_num = 3_900u64;
    let blk_hash = B256::repeat_byte(0xE1);
    let tx_hash = B256::repeat_byte(0xE2);
    let mut st = finalized_mock_state(blk_num, blk_hash, delivered);
    let msg_recv = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: iris_nonce,
        sender: CCTP_V2_TOKEN_MESSENGER.into_word(),
        finalityThresholdExecuted: 1_000,
        messageBody: AlloyBytes::from(src_body),
    }
    .encode_log_data();
    let mint = MintAndWithdraw {
        mintRecipient: TEST_RECIPIENT,
        amount: delivered,
        mintToken: USDC_BASE,
        feeCollected: U256::ZERO,
    }
    .encode_log_data();
    // Circle MessageTransmitterV2.receiveMessage emits MintAndWithdraw BEFORE MessageReceived!
    st.logs.push(make_rpc_log(
        CCTP_V2_TOKEN_MESSENGER,
        mint.topics(),
        mint.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        0,
    ));
    st.logs.push(make_rpc_log(
        CCTP_V2_MESSAGE_TRANSMITTER,
        msg_recv.topics(),
        msg_recv.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        1,
    ));
    // Mock `usedNonces(iris_nonce) == 1` ONLY for the Iris-populated nonce (NOT `expected_corr`)!
    st.eth_call_responses.insert(
        (
            CCTP_V2_MESSAGE_TRANSMITTER,
            format!("0x{}", hex::encode(encode_cctp_v2_used_nonces(iris_nonce))),
        ),
        format!("0x{}", hex::encode(U256::from(1u64).abi_encode())),
    );
    let url = spawn_bridge_mock_rpc(Arc::new(AsyncMutex::new(st)))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::CctpV2 {
            message_transmitter: CCTP_V2_MESSAGE_TRANSMITTER,
            token_messenger: CCTP_V2_TOKEN_MESSENGER,
            nonce: expected_corr,
        },
    };
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    let out = verifier
        .verify_arrival(&req, &window)
        .await
        .expect("CCTP v2 body-correlated arrival succeeds");
    assert!(matches!(
        out,
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == delivered
    ));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies batched CCIP OffRamp exclusive log-index window, token check, and block_hash check"
)]
async fn w3_ccip_batched_offramp_prevents_double_counting_and_checks_token_and_block_hash() {
    let blk_num = 3_950u64;
    let blk_hash = B256::repeat_byte(0xC1);
    let tx_hash = B256::repeat_byte(0xC2);
    let off_ramp = address!("7777777777777777777777777777777777777777");
    let msg1 = B256::repeat_byte(0x11);
    let msg2 = B256::repeat_byte(0x22);
    let amt1 = U256::from(1_000_000_000u64);
    let amt2 = U256::from(2_500_000_000u64);

    let mut st = finalized_mock_state(blk_num, blk_hash, amt1 + amt2);
    let ev1 = ExecutionStateChanged {
        sequenceNumber: 1,
        messageId: msg1,
        state: 2,
        returnData: AlloyBytes::new(),
    }
    .encode_log_data();
    let ev2 = ExecutionStateChanged {
        sequenceNumber: 2,
        messageId: msg2,
        state: 2,
        returnData: AlloyBytes::new(),
    }
    .encode_log_data();
    // Batched tx: [Transfer(amt1)@0, Exec(msg1)@1, spoofed_token_Transfer@2, orphan_block_Transfer@3, Transfer(amt2)@4, Exec(msg2)@5]
    let spoofed_xfer = Transfer {
        from: off_ramp,
        to: TEST_RECIPIENT,
        value: U256::from(999_999_999u64),
    }
    .encode_log_data();
    st.logs.extend([
        erc20_transfer_log(
            off_ramp,
            TEST_RECIPIENT,
            amt1,
            blk_hash,
            blk_num,
            tx_hash,
            0,
        ),
        make_rpc_log(
            off_ramp,
            ev1.topics(),
            ev1.data.as_ref(),
            blk_hash,
            blk_num,
            tx_hash,
            1,
        ),
        make_rpc_log(
            address!("9999999999999999999999999999999999999999"),
            spoofed_xfer.topics(),
            spoofed_xfer.data.as_ref(),
            blk_hash,
            blk_num,
            tx_hash,
            2,
        ),
        erc20_transfer_log(
            off_ramp,
            TEST_RECIPIENT,
            U256::from(777_777_777u64),
            B256::repeat_byte(0xEE),
            blk_num,
            tx_hash,
            3,
        ),
        erc20_transfer_log(
            off_ramp,
            TEST_RECIPIENT,
            amt2,
            blk_hash,
            blk_num,
            tx_hash,
            4,
        ),
        make_rpc_log(
            off_ramp,
            ev2.topics(),
            ev2.data.as_ref(),
            blk_hash,
            blk_num,
            tx_hash,
            5,
        ),
    ]);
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

    for (msg_id, expected_amt) in [(msg1, amt1), (msg2, amt2)] {
        let req = ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            recipient: TEST_RECIPIENT,
            min_amount_out: expected_amt,
            probe: ArrivalProtocolProbe::ChainlinkCcip {
                off_ramp,
                message_id: msg_id,
            },
        };
        let out = verifier
            .verify_arrival(&req, &window)
            .await
            .expect("batched CCIP message verifies");
        assert!(
            matches!(out, ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == expected_amt),
            "batched CCIP message must credit exact window amount {expected_amt}, got {out:?}"
        );
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies RBF source update plus canonical-revert and nonce-supersession bound-claim recovery"
)]
async fn w3_saga_reconcile_failed_bound_claim_unblocks_reverted_and_superseded_txs() {
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(dir.path().join("w3_recover.redb")).expect("open");
    let delivered = U256::from(2_000_000_000u64);
    let spend = U256::from(1_000_000_000u64);
    let blk_num = 63_457_100u64;
    let blk_hash = B256::repeat_byte(0xD1);

    let wave = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 5, 88).expect("wave");
    let dst_tx_hash = wave.tx_hash;
    let corr = SourceBridgeCorrelationId::AcrossDepositId(U256::from(888u64));
    let saga_id = B256::repeat_byte(0x55);
    let src_tx1 = B256::repeat_byte(0xA1);
    let src_tx2 = B256::repeat_byte(0xA2);
    let now = 1_764_370_500u64;

    let _ = store
        .create_saga(CreateSagaRequest {
            saga_id,
            boundary_id: BoundaryId(1),
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: TEST_SENDER,
            recipient: TEST_RECIPIENT,
            expected_src_emitter: ACROSS_V3_SPOKEPOOL_ETH,
            expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            expected_dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
            expected_source_bridge_id: None,
            amount_in: delivered,
            min_amount_out: spend,
            fill_deadline_unix_secs: now + 3_600,
            sla_timeout_unix_secs: now + 1_800,
            now_unix_secs: now,
        })
        .expect("create saga");

    // 1. RBF source broadcast update from SourceBroadcasted MUST succeed!
    let _ = store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0x71)),
                source_nonce_lease_digest: B256::repeat_byte(0x72),
                source_tx_hash: src_tx1,
                approval_expires_at_unix_secs: now + 600,
                now_unix_secs: now + 1,
            },
        )
        .expect("initial broadcast");
    let rbf_saga = store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0x71)),
                source_nonce_lease_digest: B256::repeat_byte(0x73),
                source_tx_hash: src_tx2,
                approval_expires_at_unix_secs: now + 600,
                now_unix_secs: now + 2,
            },
        )
        .expect("RBF update from SourceBroadcasted succeeds");
    assert_eq!(rbf_saga.source_tx_hash, Some(src_tx2));

    rpc.confirm_existing_saga(
        &store,
        saga_id,
        26_514_999,
        B256::repeat_byte(0xC9),
        corr,
        now + 3,
    )
    .await
    .expect("confirm RBF source tx");
    let arrival = rpc
        .mint_arrival(
            corr,
            blk_num,
            blk_hash,
            B256::repeat_byte(0xB1),
            0,
            delivered,
            ArrivalTestFinality::Finalized,
        )
        .await
        .expect("mint arrival");
    let _ = store
        .finalize_and_reserve_credit(saga_id, &arrival, now + 4)
        .expect("reserve");
    let _ = store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: wave.attestation.execution_id(),
            spend_amt: spend,
            expires_at_unix_secs: now + 600,
            now_unix_secs: now + 5,
        })
        .expect("approve");
    let claim = store
        .acquire_submission_claim(BoundaryId(1), &wave.attestation, now + 6)
        .expect("claim");
    store
        .bind_submission_claim_envelopes(&claim, &wave.bundle, &wave.signed_raw_txs, now + 7)
        .expect("bind");

    // 2. While bound tx is still pending (no receipt & finalized nonce 5 <= 5), recovery MUST fail closed!
    rpc.state
        .lock()
        .await
        .eth_call_responses
        .insert((wave.sender, "nonce".to_owned()), format!("0x{:x}", 5u64));
    assert!(
        store
            .reconcile_failed_bound_claim_to_hold(
                saga_id,
                claim.claim_id(),
                &rpc.erpc,
                "still pending".to_owned(),
                now + 8,
            )
            .await
            .is_err(),
        "pending bound tx must NOT be released to hold"
    );

    // 3. Once bound tx canonically REVERTS (`status == 0x0`), recovery transitions to RecoverableCustodyHold!
    rpc.register_dest_receipt(
        dst_tx_hash,
        blk_num + 2,
        B256::repeat_byte(0xD2),
        wave.sender,
        ReceiptStatusHex::Reverted,
    )
    .await;
    let held = store
        .reconcile_failed_bound_claim_to_hold(
            saga_id,
            claim.claim_id(),
            &rpc.erpc,
            "destination tx reverted onchain".to_owned(),
            now + 9,
        )
        .await
        .expect("reverted bound tx transitions to RecoverableCustodyHold");
    assert_eq!(held.state, SagaState::RecoverableCustodyHold);
    assert!(
        store
            .load_active_submission_claim(saga_id)
            .expect("load claim")
            .is_none(),
        "stuck claim cleared"
    );
    store
        .verify_store_invariants()
        .expect("invariants hold after revert recovery");

    // 4. Operator re-approves from RecoverableCustodyHold; if next bound tx is dropped & nonce-superseded
    //    (`finalized_nonce == 6 > bound_nonce 5`), recovery AGAIN unsticks it cleanly!
    let _ = store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: wave.attestation.execution_id(),
            spend_amt: spend,
            expires_at_unix_secs: now + 900,
            now_unix_secs: now + 10,
        })
        .expect("re-approve after hold");
    let claim2 = store
        .acquire_submission_claim(BoundaryId(1), &wave.attestation, now + 11)
        .expect("claim2");
    store
        .bind_submission_claim_envelopes(&claim2, &wave.bundle, &wave.signed_raw_txs, now + 12)
        .expect("bind2");
    {
        let mut guard = rpc.state.lock().await;
        guard.receipts.remove(&dst_tx_hash);
        guard
            .eth_call_responses
            .insert((wave.sender, "nonce".to_owned()), format!("0x{:x}", 6u64));
    }
    let held2 = store
        .reconcile_failed_bound_claim_to_hold(
            saga_id,
            claim2.claim_id(),
            &rpc.erpc,
            "nonce superseded onchain".to_owned(),
            now + 13,
        )
        .await
        .expect("nonce-superseded bound tx transitions to RecoverableCustodyHold");
    assert_eq!(held2.state, SagaState::RecoverableCustodyHold);
    store
        .verify_store_invariants()
        .expect("invariants hold after nonce-supersession recovery");
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies Across native ETH refund WETH mapping, deferredRefunds rejection, and Everclear Settled refund check"
)]
async fn w3_source_refund_handles_across_native_rejects_deferred_and_requires_everclear_settled() {
    mod w3_refund_ev {
        alloy_sol_types::sol! {
            event ExecutedRelayerRefundRoot(
                uint256 amountToReturn,
                uint256 indexed chainId,
                uint256[] refundAmounts,
                uint32 indexed rootBundleId,
                uint32 indexed leafId,
                address l2TokenAddress,
                address[] refundAddresses,
                bool deferredRefunds,
                address caller
            );

            event Settled(
                bytes32 indexed _intentId,
                address _account,
                address _asset,
                uint256 _amount
            );
        }
    }

    let blk_num = 3_970u64;
    let blk_hash = B256::repeat_byte(0xF1);
    let tx_deferred = B256::repeat_byte(0xF2);
    let tx_immediate = B256::repeat_byte(0xF3);
    let tx_everclear = B256::repeat_byte(0xF4);
    let refund_amt = U256::from(1_000_000_000_000_000_000u128);
    let weth_eth = canonical_wrapped_native(Chain::EthereumMainnet);

    let mut st = finalized_mock_state(blk_num, blk_hash, refund_amt);
    // 1. Across V3 deferredRefunds == true MUST stay Pending (funds not transferred yet)!
    let deferred_ev = w3_refund_ev::ExecutedRelayerRefundRoot {
        amountToReturn: U256::ZERO,
        chainId: U256::from(1u64),
        refundAmounts: vec![refund_amt],
        rootBundleId: 1,
        leafId: 0,
        l2TokenAddress: weth_eth,
        refundAddresses: vec![TEST_SENDER],
        deferredRefunds: true,
        caller: TEST_RECIPIENT,
    }
    .encode_log_data();
    st.logs.push(make_rpc_log(
        ACROSS_V3_SPOKEPOOL_ETH,
        deferred_ev.topics(),
        deferred_ev.data.as_ref(),
        blk_hash,
        blk_num,
        tx_deferred,
        0,
    ));

    let state = Arc::new(AsyncMutex::new(st));
    let url = spawn_bridge_mock_rpc(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let erpc = build_bridge_erpc(Chain::EthereumMainnet, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };

    let across_native_req = RefundVerificationRequest {
        protocol: BridgeProtocol::AcrossV3,
        src_chain: Chain::EthereumMainnet,
        src_contract: ACROSS_V3_SPOKEPOOL_ETH,
        src_asset: AssetId::native(Chain::EthereumMainnet),
        refund_recipient: TEST_SENDER,
        intent_id: None,
        min_refund_amount: refund_amt,
    };
    assert_eq!(
        verifier
            .verify_source_refund(&across_native_req, &window)
            .await
            .expect("deferred check"),
        RefundCheckOutcome::Pending,
        "deferredRefunds == true must stay Pending"
    );

    // 2. Across V3 immediate ExecutedRelayerRefundRoot for WETH satisfies native ETH refund!
    let immediate_ev = w3_refund_ev::ExecutedRelayerRefundRoot {
        amountToReturn: U256::ZERO,
        chainId: U256::from(1u64),
        refundAmounts: vec![refund_amt],
        rootBundleId: 2,
        leafId: 0,
        l2TokenAddress: weth_eth,
        refundAddresses: vec![TEST_SENDER],
        deferredRefunds: false,
        caller: TEST_RECIPIENT,
    }
    .encode_log_data();
    state.lock().await.logs.push(make_rpc_log(
        ACROSS_V3_SPOKEPOOL_ETH,
        immediate_ev.topics(),
        immediate_ev.data.as_ref(),
        blk_hash,
        blk_num,
        tx_immediate,
        1,
    ));
    assert!(matches!(
        verifier
            .verify_source_refund(&across_native_req, &window)
            .await
            .expect("immediate across native refund"),
        RefundCheckOutcome::Refunded {
            src_tx_hash,
            refunded_amount,
            ..
        } if src_tx_hash == tx_immediate && refunded_amount == refund_amt
    ));

    // 3. Everclear source refund requires non-zero `intent_id` and matches `Settled` only!
    let everclear_spoke = address!("8888888888888888888888888888888888888888");
    let intent_id = B256::repeat_byte(0x42);
    let make_ec_req = |id: Option<B256>| RefundVerificationRequest {
        protocol: BridgeProtocol::Everclear,
        src_chain: Chain::EthereumMainnet,
        src_contract: everclear_spoke,
        src_asset: AssetId::erc20(Chain::EthereumMainnet, USDC_ETH),
        refund_recipient: TEST_SENDER,
        intent_id: id,
        min_refund_amount: U256::from(5_000_000u64),
    };
    assert!(matches!(
        verifier
            .verify_source_refund(&make_ec_req(None), &window)
            .await,
        Err(BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::Everclear,
            ..
        })
    ));
    assert!(matches!(
        verifier
            .verify_source_refund(&make_ec_req(Some(B256::ZERO)), &window)
            .await,
        Err(BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::Everclear,
            ..
        })
    ));
    let settled_ev = w3_refund_ev::Settled {
        _intentId: intent_id,
        _account: TEST_SENDER,
        _asset: USDC_ETH,
        _amount: U256::from(5_000_000u64),
    }
    .encode_log_data();
    state.lock().await.logs.push(make_rpc_log(
        everclear_spoke,
        settled_ev.topics(),
        settled_ev.data.as_ref(),
        blk_hash,
        blk_num,
        tx_everclear,
        2,
    ));
    assert!(matches!(
        verifier
            .verify_source_refund(&make_ec_req(Some(intent_id)), &window)
            .await
            .expect("everclear settled refund"),
        RefundCheckOutcome::Refunded {
            src_tx_hash,
            refunded_amount,
            ..
        } if src_tx_hash == tx_everclear && refunded_amount == U256::from(5_000_000u64)
    ));
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture mirroring the 8 explicit Circle BurnMessageV2 wire fields"
)]
fn build_cctp_v2_burn_message_body(
    burn_token: Address,
    mint_recipient: Address,
    amount: U256,
    message_sender: Address,
    max_fee: U256,
    fee_executed: U256,
    expiration_block: U256,
    hook_data: &[u8],
) -> Vec<u8> {
    let mut body = vec![0u8; hpm_bridge::CCTP_V2_BURN_MESSAGE_MIN_LEN + hook_data.len()];
    if let Some(s) = body.get_mut(0..4) {
        s.copy_from_slice(&1u32.to_be_bytes());
    }
    if let Some(s) = body.get_mut(4..36) {
        s.copy_from_slice(burn_token.into_word().as_slice());
    }
    if let Some(s) = body.get_mut(36..68) {
        s.copy_from_slice(mint_recipient.into_word().as_slice());
    }
    if let Some(s) = body.get_mut(68..100) {
        s.copy_from_slice(&amount.to_be_bytes::<32>());
    }
    if let Some(s) = body.get_mut(100..132) {
        s.copy_from_slice(message_sender.into_word().as_slice());
    }
    if let Some(s) = body.get_mut(132..164) {
        s.copy_from_slice(&max_fee.to_be_bytes::<32>());
    }
    if let Some(s) = body.get_mut(164..196) {
        s.copy_from_slice(&fee_executed.to_be_bytes::<32>());
    }
    if let Some(s) = body.get_mut(196..228) {
        s.copy_from_slice(&expiration_block.to_be_bytes::<32>());
    }
    if let Some(s) = body.get_mut(228..) {
        s.copy_from_slice(hook_data);
    }
    body
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "Wave-5 regression test covering CCTP v2 Iris-populated feeExecuted/expirationBlock matching and ambiguous duplicate burn fail-closed"
)]
async fn w5_cctp_v2_empty_nonce_matches_iris_populated_fields_and_rejects_ambiguous_duplicates() {
    use hpm_bridge::{
        compute_cctp_v2_body_correlation, decode_cctp_source_message_sent,
        hash_cctp_v2_immutable_burn_body,
    };

    let burned = U256::from(5_000_000_000u64);
    let fee_executed = U256::from(500_000u64);
    let delivered = burned - fee_executed;
    let hook_data = b"hpm-cctp-hook-v2";

    // Source BurnMessageV2 has feeExecuted = 0 and expirationBlock = 0.
    let src_body = build_cctp_v2_burn_message_body(
        USDC_ETH,
        TEST_RECIPIENT,
        burned,
        TEST_SENDER,
        U256::from(1_000_000u64),
        U256::ZERO,
        U256::ZERO,
        hook_data,
    );
    // Destination attested BurnMessageV2 has Iris-populated feeExecuted & expirationBlock!
    let dst_body = build_cctp_v2_burn_message_body(
        USDC_ETH,
        TEST_RECIPIENT,
        burned,
        TEST_SENDER,
        U256::from(1_000_000u64),
        fee_executed,
        U256::from(25_123_456u64),
        hook_data,
    );
    assert_ne!(src_body, dst_body, "mutable Iris fields changed full body");
    assert_eq!(
        hash_cctp_v2_immutable_burn_body(&src_body),
        hash_cctp_v2_immutable_burn_body(&dst_body),
        "immutable burn-body digest must ignore feeExecuted and expirationBlock"
    );

    let mut full_src_msg = vec![0u8; 148 + src_body.len()];
    if let Some(s) = full_src_msg.get_mut(..4) {
        s.copy_from_slice(&1u32.to_be_bytes());
    }
    if let Some(s) = full_src_msg.get_mut(4..8) {
        s.copy_from_slice(&cctp_domain(Chain::EthereumMainnet).to_be_bytes());
    }
    if let Some(s) = full_src_msg.get_mut(8..12) {
        s.copy_from_slice(&cctp_domain(Chain::Base).to_be_bytes());
    }
    if let Some(s) = full_src_msg.get_mut(148..) {
        s.copy_from_slice(&src_body);
    }
    let msg_sent = MessageSent {
        message: AlloyBytes::from(full_src_msg),
    }
    .encode_log_data();
    let decoded_src = decode_cctp_source_message_sent(msg_sent.topics(), msg_sent.data.as_ref())
        .expect("decode source MessageSent");
    let corr_digest = compute_cctp_v2_body_correlation(
        cctp_domain(Chain::EthereumMainnet),
        cctp_domain(Chain::Base),
        decoded_src.message_body_hash.expect("immutable body hash"),
    );

    let iris_nonce_1 = B256::repeat_byte(0xA1);
    let iris_nonce_2 = B256::repeat_byte(0xA2);
    let blk_num = 4_100u64;
    let blk_hash = B256::repeat_byte(0xD1);
    let tx_hash_1 = B256::repeat_byte(0xD2);
    let tx_hash_2 = B256::repeat_byte(0xD3);
    let mut st = finalized_mock_state(blk_num, blk_hash, delivered * U256::from(2u64));
    let mint_1 = MintAndWithdraw {
        mintRecipient: TEST_RECIPIENT,
        amount: delivered,
        mintToken: USDC_BASE,
        feeCollected: fee_executed,
    }
    .encode_log_data();
    let msg_recv_1 = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: iris_nonce_1,
        sender: CCTP_V2_TOKEN_MESSENGER.into_word(),
        finalityThresholdExecuted: 1_000,
        messageBody: AlloyBytes::from(dst_body.clone()),
    }
    .encode_log_data();
    st.logs.push(make_rpc_log(
        CCTP_V2_TOKEN_MESSENGER,
        mint_1.topics(),
        mint_1.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash_1,
        0,
    ));
    st.logs.push(make_rpc_log(
        CCTP_V2_MESSAGE_TRANSMITTER,
        msg_recv_1.topics(),
        msg_recv_1.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash_1,
        1,
    ));
    st.eth_call_responses.insert(
        (
            CCTP_V2_MESSAGE_TRANSMITTER,
            format!(
                "0x{}",
                hex::encode(encode_cctp_v2_used_nonces(iris_nonce_1))
            ),
        ),
        format!("0x{}", hex::encode(U256::from(1u64).abi_encode())),
    );

    let state = Arc::new(AsyncMutex::new(st));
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
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::CctpV2 {
            message_transmitter: CCTP_V2_MESSAGE_TRANSMITTER,
            token_messenger: CCTP_V2_TOKEN_MESSENGER,
            nonce: corr_digest,
        },
    };
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };

    // 1. Unique receive with Iris-populated feeExecuted & expirationBlock matches cleanly!
    let out = verifier
        .verify_arrival(&req, &window)
        .await
        .expect("receive with populated feeExecuted/expirationBlock must match");
    assert!(matches!(
        out,
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == delivered
    ));

    // 2. Adding a SECOND identical burn receive (distinct Iris nonce, same immutable burn fields)
    //    MUST fail closed as ambiguous rather than arbitrarily picking the first!
    let msg_recv_2 = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: iris_nonce_2,
        sender: CCTP_V2_TOKEN_MESSENGER.into_word(),
        finalityThresholdExecuted: 1_000,
        messageBody: AlloyBytes::from(dst_body),
    }
    .encode_log_data();
    {
        let mut locked = state.lock().await;
        locked.logs.push(make_rpc_log(
            CCTP_V2_TOKEN_MESSENGER,
            mint_1.topics(),
            mint_1.data.as_ref(),
            blk_hash,
            blk_num,
            tx_hash_2,
            2,
        ));
        locked.logs.push(make_rpc_log(
            CCTP_V2_MESSAGE_TRANSMITTER,
            msg_recv_2.topics(),
            msg_recv_2.data.as_ref(),
            blk_hash,
            blk_num,
            tx_hash_2,
            3,
        ));
    }
    let ambig = verifier.verify_arrival(&req, &window).await;
    assert!(
        matches!(
            ambig,
            Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::CctpV2,
                ..
            })
        ),
        "ambiguous duplicate empty-nonce CCTP burns must fail closed, got {ambig:?}"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "Wave-5 regression test covering batched CCTP v2 receives to same recipient & token in one tx"
)]
async fn w5_cctp_v2_batched_receives_credit_each_message_its_exact_paired_mint() {
    let blk_num = 4_200u64;
    let blk_hash = B256::repeat_byte(0xF1);
    let tx_hash = B256::repeat_byte(0xF2);
    let nonce_1 = B256::repeat_byte(0x11);
    let nonce_2 = B256::repeat_byte(0x22);
    let amt_1 = U256::from(1_000_000_000u64);
    let amt_2 = U256::from(2_750_000_000u64);

    let mut st = finalized_mock_state(blk_num, blk_hash, amt_1 + amt_2);
    // Two batched `receiveMessage` calls in the EXACT SAME transaction targeting the SAME
    // `(TEST_RECIPIENT, USDC_BASE)` with different amounts:
    //   Call 1: log 0 = MintAndWithdraw(amt_1), log 1 = MessageReceived(nonce_1)
    //   Call 2: log 2 = MintAndWithdraw(amt_2), log 3 = MessageReceived(nonce_2)
    let mint_1 = MintAndWithdraw {
        mintRecipient: TEST_RECIPIENT,
        amount: amt_1,
        mintToken: USDC_BASE,
        feeCollected: U256::ZERO,
    }
    .encode_log_data();
    let recv_1 = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: nonce_1,
        sender: CCTP_V2_TOKEN_MESSENGER.into_word(),
        finalityThresholdExecuted: 2_000,
        messageBody: AlloyBytes::new(),
    }
    .encode_log_data();
    let mint_2 = MintAndWithdraw {
        mintRecipient: TEST_RECIPIENT,
        amount: amt_2,
        mintToken: USDC_BASE,
        feeCollected: U256::ZERO,
    }
    .encode_log_data();
    let recv_2 = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: nonce_2,
        sender: CCTP_V2_TOKEN_MESSENGER.into_word(),
        finalityThresholdExecuted: 2_000,
        messageBody: AlloyBytes::new(),
    }
    .encode_log_data();

    st.logs.push(make_rpc_log(
        CCTP_V2_TOKEN_MESSENGER,
        mint_1.topics(),
        mint_1.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        0,
    ));
    st.logs.push(make_rpc_log(
        CCTP_V2_MESSAGE_TRANSMITTER,
        recv_1.topics(),
        recv_1.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        1,
    ));
    st.logs.push(make_rpc_log(
        CCTP_V2_TOKEN_MESSENGER,
        mint_2.topics(),
        mint_2.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        2,
    ));
    st.logs.push(make_rpc_log(
        CCTP_V2_MESSAGE_TRANSMITTER,
        recv_2.topics(),
        recv_2.data.as_ref(),
        blk_hash,
        blk_num,
        tx_hash,
        3,
    ));
    for n in [nonce_1, nonce_2] {
        st.eth_call_responses.insert(
            (
                CCTP_V2_MESSAGE_TRANSMITTER,
                format!("0x{}", hex::encode(encode_cctp_v2_used_nonces(n))),
            ),
            format!("0x{}", hex::encode(U256::from(1u64).abi_encode())),
        );
    }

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

    let make_req = |n: B256, min_out: U256| ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: min_out,
        probe: ArrivalProtocolProbe::CctpV2 {
            message_transmitter: CCTP_V2_MESSAGE_TRANSMITTER,
            token_messenger: CCTP_V2_TOKEN_MESSENGER,
            nonce: n,
        },
    };

    let out_1 = verifier
        .verify_arrival(&make_req(nonce_1, amt_1), &window)
        .await
        .expect("verify message 1");
    assert!(matches!(
        out_1,
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == amt_1 && arr.dst_log_index() == 0
    ));

    let out_2 = verifier
        .verify_arrival(&make_req(nonce_2, amt_2), &window)
        .await
        .expect("verify message 2");
    assert!(matches!(
        out_2,
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == amt_2 && arr.dst_log_index() == 2
    ));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "Wave-6 P1 #11 regression test covering DepositForBurn emitter and burn-amount verification"
)]
async fn w6_cctp_source_deposit_for_burn_rejects_spoofed_emitter_and_amount_mismatch() {
    alloy_sol_types::sol! {
        event DepositForBurn(
            address indexed burnToken,
            uint256 amount,
            address indexed depositor,
            bytes32 mintRecipient,
            uint32 destinationDomain,
            bytes32 destinationTokenMessenger,
            bytes32 destinationCaller,
            uint256 maxFee,
            uint32 indexed minFinalityThreshold,
            bytes hookData
        );
    }
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store =
        CrossChainSagaStore::open(dir.path().join("w6_cctp_emitter.redb")).expect("open store");

    let saga_id = B256::repeat_byte(0x71);
    let src_tx = B256::repeat_byte(0x72);
    let blk_num = 26_515_100u64;
    let blk_hash = B256::repeat_byte(0x73);
    let burned = U256::from(10_000_000u64);
    let src_body = build_cctp_v2_burn_message_body(
        USDC_ETH,
        TEST_RECIPIENT,
        burned,
        TEST_SENDER,
        U256::from(100_000u64),
        U256::ZERO,
        U256::ZERO,
        &[],
    );
    let mut full_src_msg = vec![0u8; 148 + src_body.len()];
    if let Some(s) = full_src_msg.get_mut(..4) {
        s.copy_from_slice(&1u32.to_be_bytes());
    }
    if let Some(s) = full_src_msg.get_mut(4..8) {
        s.copy_from_slice(&cctp_domain(Chain::EthereumMainnet).to_be_bytes());
    }
    if let Some(s) = full_src_msg.get_mut(8..12) {
        s.copy_from_slice(&cctp_domain(Chain::Base).to_be_bytes());
    }
    if let Some(s) = full_src_msg.get_mut(148..) {
        s.copy_from_slice(&src_body);
    }
    let msg_sent = MessageSent {
        message: AlloyBytes::from(full_src_msg),
    }
    .encode_log_data();

    let _ = store
        .create_saga(CreateSagaRequest {
            saga_id,
            boundary_id: BoundaryId(71),
            protocol: BridgeProtocol::CctpV2,
            strategy: AsyncExecutionStrategy::SequentialSourceFirst,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: TEST_SENDER,
            recipient: TEST_RECIPIENT,
            expected_src_emitter: CCTP_V2_MESSAGE_TRANSMITTER,
            expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            expected_dst_emitter: CCTP_V2_MESSAGE_TRANSMITTER,
            expected_source_bridge_id: None,
            amount_in: burned,
            min_amount_out: U256::from(9_900_000u64),
            fill_deadline_unix_secs: 2_000,
            sla_timeout_unix_secs: 1_500,
            now_unix_secs: 1_000,
        })
        .expect("create saga");
    let _ = store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0x74)),
                approval_expires_at_unix_secs: 1_200,
                source_nonce_lease_digest: B256::repeat_byte(0x75),
                source_tx_hash: src_tx,
                now_unix_secs: 1_010,
            },
        )
        .expect("broadcast");

    let build_receipt = |dfb_emitter: Address, dfb_amount: U256| {
        let dfb = DepositForBurn {
            burnToken: USDC_ETH,
            amount: dfb_amount,
            depositor: TEST_SENDER,
            mintRecipient: TEST_RECIPIENT.into_word(),
            destinationDomain: cctp_domain(Chain::Base),
            destinationTokenMessenger: CCTP_V2_TOKEN_MESSENGER.into_word(),
            destinationCaller: B256::ZERO,
            maxFee: U256::from(100_000u64),
            minFinalityThreshold: 1_000,
            hookData: AlloyBytes::new(),
        }
        .encode_log_data();
        json!({
            "transactionHash": format!("{src_tx:#x}"),
            "transactionIndex": "0x0",
            "blockHash": format!("{blk_hash:#x}"),
            "blockNumber": format!("{blk_num:#x}"),
            "from": format!("{TEST_SENDER:#x}"),
            "to": format!("{CCTP_V2_TOKEN_MESSENGER:#x}"),
            "cumulativeGasUsed": "0x5208",
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x1",
            "contractAddress": null,
            "logs": [
                make_rpc_log(
                    dfb_emitter,
                    dfb.topics(),
                    dfb.data.as_ref(),
                    blk_hash,
                    blk_num,
                    src_tx,
                    0,
                ),
                make_rpc_log(
                    CCTP_V2_MESSAGE_TRANSMITTER,
                    msg_sent.topics(),
                    msg_sent.data.as_ref(),
                    blk_hash,
                    blk_num,
                    src_tx,
                    1,
                ),
            ],
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "status": "0x1",
            "type": "0x2",
        })
    };

    let verifier = ArrivalVerifier::new(&rpc.erpc);

    // 1. Spoofed non-TokenMessenger DepositForBurn emitter MUST fail closed!
    {
        let mut st = rpc.state.lock().await;
        st.block_hashes.insert(blk_num, blk_hash);
        st.receipts
            .insert(src_tx, build_receipt(Address::repeat_byte(0x99), burned));
    }
    let err_spoof = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_020)
        .await
        .expect_err("spoofed DepositForBurn emitter must fail closed");
    assert!(matches!(
        err_spoof,
        BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::CctpV2,
            ..
        }
    ));

    // 2. Canonical emitter with mismatched burn amount MUST fail closed!
    {
        let mut st = rpc.state.lock().await;
        st.receipts.insert(
            src_tx,
            build_receipt(CCTP_V2_TOKEN_MESSENGER, burned - U256::from(1u64)),
        );
    }
    let err_amt = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_020)
        .await
        .expect_err("mismatched DepositForBurn amount must fail closed");
    assert!(matches!(
        err_amt,
        BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::CctpV2,
            ..
        }
    ));

    // 3. Canonical TokenMessenger emitter with exact matching amount SUCCEEDS!
    {
        let mut st = rpc.state.lock().await;
        st.receipts
            .insert(src_tx, build_receipt(CCTP_V2_TOKEN_MESSENGER, burned));
    }
    let conf = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_020)
        .await
        .expect("canonical DepositForBurn with matching amount succeeds");
    assert!(
        conf.legacy_source_bridge_id().is_some(),
        "empty-nonce BurnMessageV2 confirmation carries legacy compatibility correlation id"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "Wave-6 P1 regression test covering upgrade compatibility for in-flight pre-upgrade CCTP full-body correlation digests"
)]
async fn w6_cctp_legacy_full_body_correlation_matches_arrival_and_reconciles_in_flight_saga() {
    use hpm_bridge::{compute_cctp_v2_body_correlation, hash_cctp_v2_immutable_burn_body};
    alloy_sol_types::sol! {
        event DepositForBurn(
            address indexed burnToken,
            uint256 amount,
            address indexed depositor,
            bytes32 mintRecipient,
            uint32 destinationDomain,
            bytes32 destinationTokenMessenger,
            bytes32 destinationCaller,
            uint256 maxFee,
            uint32 indexed minFinalityThreshold,
            bytes hookData
        );
    }
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store =
        CrossChainSagaStore::open(dir.path().join("w6_cctp_legacy.redb")).expect("open store");

    let burned = U256::from(25_000_000u64);
    let fee_executed = U256::from(150_000u64);
    let delivered = burned - fee_executed;
    let hook_data = b"legacy-hook-data";

    let src_body = build_cctp_v2_burn_message_body(
        USDC_ETH,
        TEST_RECIPIENT,
        burned,
        TEST_SENDER,
        U256::from(500_000u64),
        U256::ZERO,
        U256::ZERO,
        hook_data,
    );
    let dst_body = build_cctp_v2_burn_message_body(
        USDC_ETH,
        TEST_RECIPIENT,
        burned,
        TEST_SENDER,
        U256::from(500_000u64),
        fee_executed,
        U256::from(25_555_555u64),
        hook_data,
    );

    // Pre-upgrade legacy full-body correlation digest persisted before immutable-body upgrade:
    let legacy_digest = compute_cctp_v2_body_correlation(
        cctp_domain(Chain::EthereumMainnet),
        cctp_domain(Chain::Base),
        keccak256(&src_body),
    );
    let new_immutable_digest = compute_cctp_v2_body_correlation(
        cctp_domain(Chain::EthereumMainnet),
        cctp_domain(Chain::Base),
        hash_cctp_v2_immutable_burn_body(&src_body).expect("immutable hash"),
    );
    assert_ne!(
        legacy_digest, new_immutable_digest,
        "legacy full-body digest differs from new immutable-body digest"
    );

    // 1. Source confirmation & saga reconciliation accept the pre-bound legacy digest!
    let saga_id = B256::repeat_byte(0x81);
    let src_tx = B256::repeat_byte(0x82);
    let src_blk_num = 26_515_200u64;
    let src_blk_hash = B256::repeat_byte(0x83);
    let mut full_src_msg = vec![0u8; 148 + src_body.len()];
    if let Some(s) = full_src_msg.get_mut(..4) {
        s.copy_from_slice(&1u32.to_be_bytes());
    }
    if let Some(s) = full_src_msg.get_mut(4..8) {
        s.copy_from_slice(&cctp_domain(Chain::EthereumMainnet).to_be_bytes());
    }
    if let Some(s) = full_src_msg.get_mut(8..12) {
        s.copy_from_slice(&cctp_domain(Chain::Base).to_be_bytes());
    }
    if let Some(s) = full_src_msg.get_mut(148..) {
        s.copy_from_slice(&src_body);
    }
    let msg_sent = MessageSent {
        message: AlloyBytes::from(full_src_msg),
    }
    .encode_log_data();
    let dfb = DepositForBurn {
        burnToken: USDC_ETH,
        amount: burned,
        depositor: TEST_SENDER,
        mintRecipient: TEST_RECIPIENT.into_word(),
        destinationDomain: cctp_domain(Chain::Base),
        destinationTokenMessenger: CCTP_V2_TOKEN_MESSENGER.into_word(),
        destinationCaller: B256::ZERO,
        maxFee: U256::from(500_000u64),
        minFinalityThreshold: 1_000,
        hookData: AlloyBytes::from(hook_data),
    }
    .encode_log_data();

    let _ = store
        .create_saga(CreateSagaRequest {
            saga_id,
            boundary_id: BoundaryId(81),
            protocol: BridgeProtocol::CctpV2,
            strategy: AsyncExecutionStrategy::SequentialSourceFirst,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: TEST_SENDER,
            recipient: TEST_RECIPIENT,
            expected_src_emitter: CCTP_V2_MESSAGE_TRANSMITTER,
            expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            expected_dst_emitter: CCTP_V2_MESSAGE_TRANSMITTER,
            expected_source_bridge_id: Some(SourceBridgeCorrelationId::CctpMessageNonce(
                legacy_digest,
            )),
            amount_in: burned,
            min_amount_out: delivered,
            fill_deadline_unix_secs: 2_000,
            sla_timeout_unix_secs: 1_500,
            now_unix_secs: 1_000,
        })
        .expect("create pre-upgrade saga");
    let _ = store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0x84)),
                approval_expires_at_unix_secs: 1_200,
                source_nonce_lease_digest: B256::repeat_byte(0x85),
                source_tx_hash: src_tx,
                now_unix_secs: 1_010,
            },
        )
        .expect("broadcast");
    {
        let mut st = rpc.state.lock().await;
        st.block_hashes.insert(src_blk_num, src_blk_hash);
        st.receipts.insert(
            src_tx,
            json!({
                "transactionHash": format!("{src_tx:#x}"),
                "transactionIndex": "0x0",
                "blockHash": format!("{src_blk_hash:#x}"),
                "blockNumber": format!("{src_blk_num:#x}"),
                "from": format!("{TEST_SENDER:#x}"),
                "to": format!("{CCTP_V2_TOKEN_MESSENGER:#x}"),
                "cumulativeGasUsed": "0x5208",
                "gasUsed": "0x5208",
                "effectiveGasPrice": "0x1",
                "contractAddress": null,
                "logs": [
                    make_rpc_log(
                        CCTP_V2_TOKEN_MESSENGER,
                        dfb.topics(),
                        dfb.data.as_ref(),
                        src_blk_hash,
                        src_blk_num,
                        src_tx,
                        0,
                    ),
                    make_rpc_log(
                        CCTP_V2_MESSAGE_TRANSMITTER,
                        msg_sent.topics(),
                        msg_sent.data.as_ref(),
                        src_blk_hash,
                        src_blk_num,
                        src_tx,
                        1,
                    ),
                ],
                "logsBloom": format!("0x{}", "00".repeat(256)),
                "status": "0x1",
                "type": "0x2",
            }),
        );
    }
    let verifier = ArrivalVerifier::new(&rpc.erpc);
    let conf = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_020)
        .await
        .expect("pre-upgrade legacy correlation id confirms cleanly");
    let confirmed_saga = store
        .record_source_confirmed(&conf)
        .expect("record source confirmed with legacy pre-bound digest");
    assert_eq!(confirmed_saga.state, SagaState::SourceConfirmed);

    // 2. Destination arrival matching succeeds for BOTH the legacy full-body digest AND the new
    //    immutable digest even when Iris populates `feeExecuted` & `expirationBlock`!
    let iris_nonce = B256::repeat_byte(0xC1);
    let dst_blk = 63_458_000u64;
    let dst_blk_hash = B256::repeat_byte(0xC2);
    let dst_tx_hash = B256::repeat_byte(0xC3);
    let mint = MintAndWithdraw {
        mintRecipient: TEST_RECIPIENT,
        amount: delivered,
        mintToken: USDC_BASE,
        feeCollected: fee_executed,
    }
    .encode_log_data();
    let msg_recv = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: iris_nonce,
        sender: CCTP_V2_TOKEN_MESSENGER.into_word(),
        finalityThresholdExecuted: 1_000,
        messageBody: AlloyBytes::from(dst_body),
    }
    .encode_log_data();
    {
        let mut st = rpc.state.lock().await;
        st.finalized_number = dst_blk + 10;
        st.safe_number = dst_blk + 10;
        st.block_hashes.insert(dst_blk, dst_blk_hash);
        st.block_hashes
            .insert(dst_blk + 10, B256::repeat_byte(0xEE));
        st.logs = vec![
            make_rpc_log(
                CCTP_V2_TOKEN_MESSENGER,
                mint.topics(),
                mint.data.as_ref(),
                dst_blk_hash,
                dst_blk,
                dst_tx_hash,
                0,
            ),
            make_rpc_log(
                CCTP_V2_MESSAGE_TRANSMITTER,
                msg_recv.topics(),
                msg_recv.data.as_ref(),
                dst_blk_hash,
                dst_blk,
                dst_tx_hash,
                1,
            ),
        ];
        st.eth_call_responses.insert(
            (USDC_BASE, selector_hex("balanceOf(address)")),
            format!("0x{}", hex::encode(delivered.abi_encode())),
        );
        st.eth_call_responses.insert(
            (
                CCTP_V2_MESSAGE_TRANSMITTER,
                format!("0x{}", hex::encode(encode_cctp_v2_used_nonces(iris_nonce))),
            ),
            format!("0x{}", hex::encode(U256::from(1u64).abi_encode())),
        );
    }

    let window = ArrivalScanWindow {
        from_block: dst_blk,
        to_block: dst_blk + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    for probe_digest in [legacy_digest, new_immutable_digest] {
        let req = ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            recipient: TEST_RECIPIENT,
            min_amount_out: delivered,
            probe: ArrivalProtocolProbe::CctpV2 {
                message_transmitter: CCTP_V2_MESSAGE_TRANSMITTER,
                token_messenger: CCTP_V2_TOKEN_MESSENGER,
                nonce: probe_digest,
            },
        };
        let out = verifier
            .verify_arrival(&req, &window)
            .await
            .expect("arrival must match both legacy and new digests");
        assert!(matches!(
            out,
            ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == delivered
        ));
    }

    // 3. And finalizing & reserving credit on the legacy-bound saga succeeds cleanly!
    let legacy_req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::CctpV2 {
            message_transmitter: CCTP_V2_MESSAGE_TRANSMITTER,
            token_messenger: CCTP_V2_TOKEN_MESSENGER,
            nonce: legacy_digest,
        },
    };
    let arrival = match verifier
        .verify_arrival(&legacy_req, &window)
        .await
        .expect("finalized arrival")
    {
        ArrivalCheckOutcome::Finalized(arr) => arr,
        other => {
            assert!(
                matches!(other, ArrivalCheckOutcome::Finalized(_)),
                "expected finalized arrival, got {other:?}"
            );
            return;
        }
    };
    let reserved = store
        .finalize_and_reserve_credit(saga_id, &arrival, 1_100)
        .expect("legacy-bound saga reserves credit cleanly");
    assert!(matches!(reserved, ReservationCasOutcome::Reserved(_)));
    store.verify_store_invariants().expect("invariants pass");
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "Wave-7 Round-2 #5 regression test verifying nonzero-nonce CCTP source receipts require a canonical DepositForBurn matching amount and recipient"
)]
async fn w7_cctp_nonzero_nonce_requires_canonical_deposit_for_burn_and_body_parity() {
    alloy_sol_types::sol! {
        event DepositForBurn(
            address indexed burnToken,
            uint256 amount,
            address indexed depositor,
            bytes32 mintRecipient,
            uint32 destinationDomain,
            bytes32 destinationTokenMessenger,
            bytes32 destinationCaller,
            uint256 maxFee,
            uint32 indexed minFinalityThreshold,
            bytes hookData
        );
    }
    let dir = TempDir::new().expect("tempdir");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(dir.path().join("w7_cctp_nz.redb")).expect("open store");

    let saga_id = B256::repeat_byte(0x91);
    let src_tx = B256::repeat_byte(0x92);
    let blk_num = 26_525_100u64;
    let blk_hash = B256::repeat_byte(0x93);
    let nonce = B256::repeat_byte(0x44);
    let burned = U256::from(25_000_000u64);

    let build_msg_sent = |with_burn_body: bool| {
        let body = if with_burn_body {
            build_cctp_v2_burn_message_body(
                USDC_ETH,
                TEST_RECIPIENT,
                burned,
                TEST_SENDER,
                U256::from(50_000u64),
                U256::ZERO,
                U256::ZERO,
                &[],
            )
        } else {
            vec![0xAB; 32]
        };
        let mut full_msg = vec![0u8; 148 + body.len()];
        if let Some(s) = full_msg.get_mut(..4) {
            s.copy_from_slice(&1u32.to_be_bytes());
        }
        if let Some(s) = full_msg.get_mut(4..8) {
            s.copy_from_slice(&cctp_domain(Chain::EthereumMainnet).to_be_bytes());
        }
        if let Some(s) = full_msg.get_mut(8..12) {
            s.copy_from_slice(&cctp_domain(Chain::Base).to_be_bytes());
        }
        if let Some(s) = full_msg.get_mut(12..44) {
            s.copy_from_slice(nonce.as_slice());
        }
        if let Some(s) = full_msg.get_mut(148..) {
            s.copy_from_slice(&body);
        }
        MessageSent {
            message: AlloyBytes::from(full_msg),
        }
        .encode_log_data()
    };

    let _ = store
        .create_saga(CreateSagaRequest {
            saga_id,
            boundary_id: BoundaryId(91),
            protocol: BridgeProtocol::CctpV2,
            strategy: AsyncExecutionStrategy::SequentialSourceFirst,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: TEST_SENDER,
            recipient: TEST_RECIPIENT,
            expected_src_emitter: CCTP_V2_MESSAGE_TRANSMITTER,
            expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            expected_dst_emitter: CCTP_V2_MESSAGE_TRANSMITTER,
            expected_source_bridge_id: None,
            amount_in: burned,
            min_amount_out: U256::from(24_900_000u64),
            fill_deadline_unix_secs: 2_000,
            sla_timeout_unix_secs: 1_500,
            now_unix_secs: 1_000,
        })
        .expect("create saga");
    let _ = store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0x94)),
                approval_expires_at_unix_secs: 1_200,
                source_nonce_lease_digest: B256::repeat_byte(0x95),
                source_tx_hash: src_tx,
                now_unix_secs: 1_010,
            },
        )
        .expect("broadcast");

    let build_receipt = |dfb_opt: Option<(Address, U256)>, with_burn_body: bool| {
        let mut logs = Vec::new();
        if let Some((dfb_emitter, dfb_amt)) = dfb_opt {
            let dfb = DepositForBurn {
                burnToken: USDC_ETH,
                amount: dfb_amt,
                depositor: TEST_SENDER,
                mintRecipient: TEST_RECIPIENT.into_word(),
                destinationDomain: cctp_domain(Chain::Base),
                destinationTokenMessenger: CCTP_V2_TOKEN_MESSENGER.into_word(),
                destinationCaller: B256::ZERO,
                maxFee: U256::from(50_000u64),
                minFinalityThreshold: 1_000,
                hookData: AlloyBytes::new(),
            }
            .encode_log_data();
            logs.push(make_rpc_log(
                dfb_emitter,
                dfb.topics(),
                dfb.data.as_ref(),
                blk_hash,
                blk_num,
                src_tx,
                0,
            ));
        }
        let msg_log = build_msg_sent(with_burn_body);
        logs.push(make_rpc_log(
            CCTP_V2_MESSAGE_TRANSMITTER,
            msg_log.topics(),
            msg_log.data.as_ref(),
            blk_hash,
            blk_num,
            src_tx,
            1,
        ));
        json!({
            "transactionHash": format!("{src_tx:#x}"),
            "transactionIndex": "0x0",
            "blockHash": format!("{blk_hash:#x}"),
            "blockNumber": format!("{blk_num:#x}"),
            "from": format!("{TEST_SENDER:#x}"),
            "to": format!("{CCTP_V2_TOKEN_MESSENGER:#x}"),
            "cumulativeGasUsed": "0x5208",
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x1",
            "contractAddress": null,
            "logs": logs,
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "status": "0x1",
            "type": "0x2",
        })
    };

    let verifier = ArrivalVerifier::new(&rpc.erpc);

    // 1. Zero DepositForBurn events on nonzero-nonce path MUST fail closed!
    {
        let mut st = rpc.state.lock().await;
        st.block_hashes.insert(blk_num, blk_hash);
        st.receipts.insert(src_tx, build_receipt(None, true));
    }
    let err_missing_burn = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_020)
        .await
        .expect_err("nonzero-nonce MessageSent without DepositForBurn must fail closed");
    assert!(matches!(
        err_missing_burn,
        BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::CctpV2,
            ..
        }
    ));

    // 2. Spoofed DepositForBurn emitter on nonzero-nonce path MUST fail closed!
    {
        let mut st = rpc.state.lock().await;
        st.receipts.insert(
            src_tx,
            build_receipt(Some((Address::repeat_byte(0xAA), burned)), true),
        );
    }
    let _ = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_020)
        .await
        .expect_err("nonzero-nonce with spoofed DepositForBurn emitter must fail closed");

    // 3. Canonical DepositForBurn but non-BurnMessageV2 body MUST fail closed!
    {
        let mut st = rpc.state.lock().await;
        st.receipts.insert(
            src_tx,
            build_receipt(Some((CCTP_V2_TOKEN_MESSENGER, burned)), false),
        );
    }
    let _ = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_020)
        .await
        .expect_err("nonzero-nonce with non-BurnMessageV2 body must fail closed");

    // 4. Canonical DepositForBurn with amount mismatch MUST fail closed!
    {
        let mut st = rpc.state.lock().await;
        st.receipts.insert(
            src_tx,
            build_receipt(
                Some((CCTP_V2_TOKEN_MESSENGER, burned - U256::from(1u64))),
                true,
            ),
        );
    }
    let _ = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_020)
        .await
        .expect_err("nonzero-nonce with mismatched DepositForBurn amount must fail closed");

    // 5. Canonical DepositForBurn matching BurnMessageV2 recipient + amount SUCCEEDS!
    {
        let mut st = rpc.state.lock().await;
        st.receipts.insert(
            src_tx,
            build_receipt(Some((CCTP_V2_TOKEN_MESSENGER, burned)), true),
        );
    }
    let conf = verifier
        .verify_source_tx_confirmation(&store, saga_id, 1_020)
        .await
        .expect("nonzero-nonce with canonical DepositForBurn and matching BurnMessageV2 succeeds");
    assert_eq!(
        conf.source_bridge_id(),
        SourceBridgeCorrelationId::CctpMessageNonce(nonce)
    );
}

// ============================================================================
// #16, #80, #36: Relay Inverted Scan, Concurrent CCIP Scans, Secondary Indexes
// ============================================================================

fn parse_hex_u64(raw: Option<&Value>) -> u64 {
    raw.and_then(Value::as_str)
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0)
}

fn filter_strict_mock_logs(logs: &[Value], params: &[Value]) -> Vec<Value> {
    let filter = params.first().cloned().unwrap_or_else(|| json!({}));
    let from_blk = parse_hex_u64(filter.get("fromBlock"));
    let to_blk = filter
        .get("toBlock")
        .map_or(u64::MAX, |v| parse_hex_u64(Some(v)));
    let topic_filters = filter.get("topics").and_then(Value::as_array);
    filter_mock_logs(logs, params)
        .into_iter()
        .filter(|log| {
            let blk = parse_hex_u64(log.get("blockNumber"));
            if blk < from_blk || blk > to_blk {
                return false;
            }
            let Some(tfilters) = topic_filters else {
                return true;
            };
            let log_topics = log
                .get("topics")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            tfilters.iter().enumerate().all(|(idx, tf)| {
                if tf.is_null() {
                    return true;
                }
                let Some(actual) = log_topics.get(idx).and_then(Value::as_str) else {
                    return false;
                };
                if let Some(one) = tf.as_str() {
                    return actual.eq_ignore_ascii_case(one);
                }
                tf.as_array().is_some_and(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .any(|cand| actual.eq_ignore_ascii_case(cand))
                })
            })
        })
        .collect()
}

struct CountingLogRpcState {
    inner: MockBridgeRpcState,
    get_logs_calls: Vec<(String, u64, u64)>,
}

async fn spawn_counting_log_mock_rpc(
    state: Arc<AsyncMutex<CountingLogRpcState>>,
) -> Result<Url, String> {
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

                let resp = if method == "eth_getLogs" {
                    let mut guard = st.lock().await;
                    let filter = params.first().cloned().unwrap_or_else(|| json!({}));
                    let addr_str = filter
                        .get("address")
                        .and_then(|v| {
                            v.as_str().map(str::to_ascii_lowercase).or_else(|| {
                                v.as_array()
                                    .and_then(|a| a.first())
                                    .and_then(Value::as_str)
                                    .map(str::to_ascii_lowercase)
                            })
                        })
                        .unwrap_or_default();
                    let from_b = parse_hex_u64(filter.get("fromBlock"));
                    let to_b = parse_hex_u64(filter.get("toBlock"));
                    guard.get_logs_calls.push((addr_str, from_b, to_b));
                    let filtered = filter_strict_mock_logs(&guard.inner.logs, &params);
                    json!({ "jsonrpc": "2.0", "id": id, "result": filtered })
                } else {
                    let inner_snapshot = {
                        let g = st.lock().await;
                        MockBridgeRpcState {
                            finalized_number: g.inner.finalized_number,
                            safe_number: g.inner.safe_number,
                            block_hashes: g.inner.block_hashes.clone(),
                            logs: Vec::new(),
                            eth_call_responses: g.inner.eth_call_responses.clone(),
                            receipts: g.inner.receipts.clone(),
                        }
                    };
                    let tmp = AsyncMutex::new(inner_snapshot);
                    handle_bridge_rpc_call(method, &params, &id, &tmp).await
                };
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

fn build_p8_16_initial_state(
    blk_base: u64,
    delivered: U256,
) -> Result<CountingLogRpcState, String> {
    let mut inner = finalized_mock_state(blk_base + 20, B256::repeat_byte(0x99), delivered);
    for offset in 0u64..=20u64 {
        let tag = u8::try_from(offset).unwrap_or(0).wrapping_add(0x10);
        inner
            .block_hashes
            .insert(blk_base + offset, B256::repeat_byte(tag));
    }
    // Seed 30 unrelated Relay router logs across 15 blocks + unrelated ERC-20 transfer.
    for offset in 0u64..15u64 {
        let blk = blk_base + offset;
        let blk_hash = inner
            .block_hashes
            .get(&blk)
            .copied()
            .ok_or_else(|| "missing seeded hash".to_owned())?;
        for i in 0u64..2u64 {
            let tag = u8::try_from(offset * 2 + i).unwrap_or(0).wrapping_add(0x40);
            inner.logs.push(relay_solver_v2_erc20_log(
                USDC_BASE,
                Address::repeat_byte(0x77),
                B256::repeat_byte(tag),
                delivered,
                blk_hash,
                blk,
                B256::repeat_byte(tag),
                i,
            ));
        }
    }
    let blk1_hash = inner
        .block_hashes
        .get(&(blk_base + 1))
        .copied()
        .ok_or_else(|| "missing blk+1 hash".to_owned())?;
    inner.logs.push(erc20_transfer_log(
        Address::repeat_byte(0x88),
        TEST_RECIPIENT,
        delivered,
        blk1_hash,
        blk_base + 1,
        B256::repeat_byte(0xEE),
        0,
    ));
    Ok(CountingLogRpcState {
        inner,
        get_logs_calls: Vec::new(),
    })
}

fn append_p8_16_candidate_transfers(
    g: &mut CountingLogRpcState,
    blk_base: u64,
    delivered: U256,
    req_other: B256,
    req_target: B256,
    req_later: B256,
) -> Result<(), String> {
    let blk3 = blk_base + 3;
    let hash3 = g
        .inner
        .block_hashes
        .get(&blk3)
        .copied()
        .ok_or_else(|| "missing hash3".to_owned())?;
    let blk7 = blk_base + 7;
    let hash7 = g
        .inner
        .block_hashes
        .get(&blk7)
        .copied()
        .ok_or_else(|| "missing hash7".to_owned())?;
    let (tx_a, tx_b, tx_c) = (
        B256::repeat_byte(0xC1),
        B256::repeat_byte(0xC2),
        B256::repeat_byte(0xC3),
    );
    g.inner.logs.extend([
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            delivered,
            hash3,
            blk3,
            tx_a,
            10,
        ),
        relay_solver_v2_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            req_other,
            delivered,
            hash3,
            blk3,
            tx_a,
            11,
        ),
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            delivered,
            hash3,
            blk3,
            tx_b,
            12,
        ),
        relay_solver_v3_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            req_target,
            delivered,
            hash3,
            blk3,
            tx_b,
            13,
        ),
        erc20_transfer_log(
            RELAY_ROUTER,
            TEST_RECIPIENT,
            delivered,
            hash7,
            blk7,
            tx_c,
            20,
        ),
        relay_solver_v2_erc20_log(
            USDC_BASE,
            TEST_RECIPIENT,
            req_later,
            delivered,
            hash7,
            blk7,
            tx_c,
            21,
        ),
    ]);
    Ok(())
}

#[tokio::test]
async fn p8_16_relay_erc20_inverts_scan_to_one_rpc_when_no_transfer_and_dedups_candidate_blocks() {
    let blk_base = 4_000u64;
    let delivered = U256::from(2_000_000u64);
    let (req_target, req_other, req_later) = (
        B256::repeat_byte(0xA1),
        B256::repeat_byte(0xA2),
        B256::repeat_byte(0xA3),
    );

    let initial_state = build_p8_16_initial_state(blk_base, delivered).expect("init state");
    let state = Arc::new(AsyncMutex::new(initial_state));
    let url = spawn_counting_log_mock_rpc(Arc::clone(&state))
        .await
        .expect("spawn counting rpc");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let window = ArrivalScanWindow {
        from_block: blk_base,
        to_block: blk_base + 20,
        policy: ConfirmationPolicy::Finalized,
    };
    let (probe_target, _) = relay_test_requests(delivered, req_target);
    let (probe_later, _) = relay_test_requests(delivered, req_later);

    // 1. ZERO matching ERC-20 transfers across 20 blocks with 30 router logs -> strictly 1 eth_getLogs call!
    assert_eq!(
        verifier
            .verify_arrival(&probe_target, &window)
            .await
            .expect("pending"),
        ArrivalCheckOutcome::Pending
    );
    {
        let calls = &state.lock().await.get_logs_calls;
        assert_eq!(
            calls.len(),
            1,
            "inverted Relay ERC-20 scan must fire strictly 1 eth_getLogs RPC when no transfer matches"
        );
        let first = calls.first().expect("one call");
        assert_eq!(first.0, format!("{USDC_BASE:#x}").to_ascii_lowercase());
        assert_eq!((first.1, first.2), (blk_base, blk_base + 20));
    }

    // 2. Two transfers in same block (blk_base + 3) + one in (blk_base + 7):
    //    matching req_target fires strictly 2 eth_getLogs calls (1 token + 1 deduplicated router block).
    {
        let mut g = state.lock().await;
        g.get_logs_calls.clear();
        append_p8_16_candidate_transfers(
            &mut g, blk_base, delivered, req_other, req_target, req_later,
        )
        .expect("append candidate transfers");
    }
    assert!(matches!(
        verifier
            .verify_arrival(&probe_target, &window)
            .await
            .expect("target finalized"),
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == delivered
    ));
    {
        let calls = &state.lock().await.get_logs_calls;
        assert_eq!(
            calls.len(),
            2,
            "two transfers in same block must deduplicate to strictly 1 token scan + 1 router block scan"
        );
        let second = calls.get(1).expect("router call");
        assert_eq!(second.0, format!("{RELAY_ROUTER:#x}").to_ascii_lowercase());
        assert_eq!((second.1, second.2), (blk_base + 3, blk_base + 3));
    }

    // 3. Matching req_later in blk_base + 7 scans token window once + deduplicated blk3 + blk7 (3 calls total).
    state.lock().await.get_logs_calls.clear();
    assert!(matches!(
        verifier
            .verify_arrival(&probe_later, &window)
            .await
            .expect("later finalized"),
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == delivered
    ));
    assert_eq!(
        state.lock().await.get_logs_calls.len(),
        3,
        "matching transfer in second candidate block scans strictly 1 token + 2 unique router blocks"
    );
}

async fn spawn_ccip_barrier_mock_rpc(
    state: Arc<AsyncMutex<MockBridgeRpcState>>,
    max_in_flight: Arc<AtomicUsize>,
    v15_topic: String,
    v16_topic: String,
) -> Result<Url, String> {
    let barrier = Arc::new(Barrier::new(2));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("addr failed: {e}"))?
        .port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let (st, bar, cur, mx) = (
                Arc::clone(&state),
                Arc::clone(&barrier),
                Arc::clone(&in_flight),
                Arc::clone(&max_in_flight),
            );
            let (t15, t16) = (v15_topic.clone(), v16_topic.clone());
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

                let is_ccip_version_scan = method == "eth_getLogs"
                    && params
                        .first()
                        .and_then(|f| f.get("topics"))
                        .and_then(Value::as_array)
                        .and_then(|t| t.first())
                        .and_then(Value::as_str)
                        .is_some_and(|t0| {
                            t0.eq_ignore_ascii_case(&t15) || t0.eq_ignore_ascii_case(&t16)
                        });

                let resp = if is_ccip_version_scan {
                    let active = cur.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                    let _ = mx.fetch_max(active, Ordering::SeqCst);
                    let waited = tokio::time::timeout(Duration::from_secs(3), bar.wait()).await;
                    let _ = cur.fetch_sub(1, Ordering::SeqCst);
                    if waited.is_err() {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "CCIP v1.5 and v1.6 scans were NOT concurrent" }
                        })
                    } else {
                        let logs = filter_strict_mock_logs(&st.lock().await.logs, &params);
                        json!({ "jsonrpc": "2.0", "id": id, "result": logs })
                    }
                } else {
                    handle_bridge_rpc_call(method, &params, &id, &st).await
                };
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
    Url::parse(&format!("http://127.0.0.1:{port}/")).map_err(|e| e.to_string())
}

#[tokio::test]
async fn p8_80_ccip_v15_and_v16_log_scans_execute_concurrently() {
    let (blk_num, blk_hash, tx_hash, msg_id) = (
        5_100u64,
        B256::repeat_byte(0x5B),
        B256::repeat_byte(0x5C),
        B256::repeat_byte(0x5D),
    );
    let off_ramp = address!("8888888888888888888888888888888888888888");
    let delivered = U256::from(7_500_000u64);

    let ccip_v16 = ccip_v16_ev::ExecutionStateChanged {
        sourceChainSelector: ccip_chain_selector(Chain::EthereumMainnet),
        sequenceNumber: 42,
        messageId: msg_id,
        messageHash: B256::repeat_byte(0x5E),
        state: 2,
        returnData: AlloyBytes::new(),
        gasUsed: U256::from(150_000u64),
    }
    .encode_log_data();

    let mut base_state = finalized_mock_state(blk_num, blk_hash, delivered);
    base_state.logs.extend([
        erc20_transfer_log(
            off_ramp,
            TEST_RECIPIENT,
            delivered,
            blk_hash,
            blk_num,
            tx_hash,
            2,
        ),
        make_rpc_log(
            off_ramp,
            ccip_v16.topics(),
            ccip_v16.data.as_ref(),
            blk_hash,
            blk_num,
            tx_hash,
            3,
        ),
    ]);

    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let url = spawn_ccip_barrier_mock_rpc(
        Arc::new(AsyncMutex::new(base_state)),
        Arc::clone(&max_in_flight),
        format!("{:#x}", hpm_bridge::ccip_execution_state_changed_topic()),
        format!(
            "{:#x}",
            hpm_bridge::ccip_v16_execution_state_changed_topic()
        ),
    )
    .await
    .expect("spawn barrier rpc");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);
    let req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
        recipient: TEST_RECIPIENT,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::ChainlinkCcip {
            off_ramp,
            message_id: msg_id,
        },
    };
    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };

    let outcome = verifier
        .verify_arrival(&req, &window)
        .await
        .expect("concurrent CCIP v1.5 + v1.6 barrier passed");
    assert!(matches!(
        outcome,
        ArrivalCheckOutcome::Finalized(ref arr) if arr.delivered_amount() == delivered
    ));
    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        2,
        "CCIP v1.5 and v1.6 eth_getLogs calls must be simultaneously in flight"
    );
}

fn seed_terminal_source_failed_saga(
    store: &CrossChainSagaStore,
    idx: u32,
    boundary_id: BoundaryId,
) -> Result<B256, String> {
    let mut id_bytes = [0u8; 32];
    id_bytes
        .get_mut(0..4)
        .ok_or_else(|| "slice".to_owned())?
        .copy_from_slice(&idx.to_be_bytes());
    if let Some(last) = id_bytes.get_mut(31) {
        *last = 0xAA;
    }
    let saga_id = B256::from(id_bytes);
    let _ = store
        .create_saga(CreateSagaRequest {
            saga_id,
            boundary_id,
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: TEST_SENDER,
            recipient: TEST_RECIPIENT,
            expected_src_emitter: ACROSS_V3_SPOKEPOOL_ETH,
            expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            expected_dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
            expected_source_bridge_id: None,
            amount_in: U256::from(10_000_000u64),
            min_amount_out: U256::from(9_900_000u64),
            fill_deadline_unix_secs: 2_000,
            sla_timeout_unix_secs: 2_500,
            now_unix_secs: 1_000,
        })
        .map_err(|e| e.to_string())?;
    let _ = store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(saga_id),
                source_nonce_lease_digest: saga_id,
                source_tx_hash: saga_id,
                approval_expires_at_unix_secs: 2_000,
                now_unix_secs: 1_010,
            },
        )
        .map_err(|e| e.to_string())?;
    let _ = store
        .record_source_failed(saga_id, "historical source tx reverted", 1_020)
        .map_err(|e| e.to_string())?;
    Ok(saga_id)
}

async fn assert_saga_manual_relay_and_reserve_index_sync(
    rpc: &SagaTestRpc,
    store: &CrossChainSagaStore,
) -> Result<B256, String> {
    let saga_id = rpc
        .create_and_confirm_saga(
            store,
            10,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
        )
        .await?;
    assert_eq!(
        store.list_active_sagas().map_err(|e| e.to_string())?.len(),
        1,
        "newly confirmed saga must appear in active_sagas_index"
    );
    store.verify_store_invariants().map_err(|e| e.to_string())?;

    let _ = store
        .record_needs_manual_relay(saga_id, "temporary relayer stall", 1_050)
        .map_err(|e| e.to_string())?;
    assert_eq!(
        store.list_active_sagas().map_err(|e| e.to_string())?.len(),
        0,
        "NeedsManualRelay must leave active_sagas_index"
    );
    store.verify_store_invariants().map_err(|e| e.to_string())?;

    let arrival = rpc
        .mint_arrival(
            default_corr_for(BridgeProtocol::AcrossV3, 10),
            63_900_000,
            B256::repeat_byte(0xD1),
            B256::repeat_byte(0xD2),
            0,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Finalized,
        )
        .await?;
    assert!(
        matches!(
            store
                .finalize_and_reserve_credit(saga_id, &arrival, 1_100)
                .map_err(|e| e.to_string())?,
            ReservationCasOutcome::Reserved(_)
        ),
        "NeedsManualRelay saga must reserve credit on finalized arrival"
    );
    assert_eq!(
        store.list_active_sagas().map_err(|e| e.to_string())?.len(),
        1,
        "NeedsManualRelay -> CreditReserved must re-insert into active_sagas_index"
    );
    store.verify_store_invariants().map_err(|e| e.to_string())?;
    Ok(saga_id)
}

async fn assert_saga_hold_reapprove_and_settle_index_sync(
    rpc: &SagaTestRpc,
    store: &CrossChainSagaStore,
    saga_id: B256,
) -> Result<(), String> {
    let spend = U256::from(9_900_000u64);
    let wave = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 10, 1)?;
    let exec_id = wave.attestation.execution_id();
    let _ = store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_id,
            spend_amt: spend,
            expires_at_unix_secs: 1_500,
            now_unix_secs: 1_110,
        })
        .map_err(|e| e.to_string())?;
    let _ = store
        .verify_live_post_async_boundary(BoundaryId(10), exec_id, spend, 1_115)
        .map_err(|e| e.to_string())?;

    let _ = store
        .enter_recoverable_custody_hold(saga_id, "hold before re-approve", 1_120)
        .map_err(|e| e.to_string())?;
    assert_eq!(
        store.list_active_sagas().map_err(|e| e.to_string())?.len(),
        0,
        "RecoverableCustodyHold must leave active_sagas_index"
    );
    assert!(
        store
            .verify_live_post_async_boundary(BoundaryId(10), exec_id, spend, 1_125)
            .is_err(),
        "held saga must not be returned by boundary index"
    );
    store.verify_store_invariants().map_err(|e| e.to_string())?;

    let _ = store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_id,
            spend_amt: spend,
            expires_at_unix_secs: 1_600,
            now_unix_secs: 1_130,
        })
        .map_err(|e| e.to_string())?;
    let claim = store
        .acquire_submission_claim(BoundaryId(10), &wave.attestation, 1_135)
        .map_err(|e| e.to_string())?;
    rpc.register_dest_receipt(
        wave.tx_hash,
        63_900_010,
        B256::repeat_byte(0xD3),
        wave.sender,
        ReceiptStatusHex::Succeeded,
    )
    .await;
    store
        .bind_submission_claim_envelopes(&claim, &wave.bundle, &wave.signed_raw_txs, 1_140)
        .map_err(|e| e.to_string())?;
    let settled = store
        .verify_and_commit_post_async_settled(saga_id, claim.claim_id(), &rpc.erpc, 1_150)
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(
        settled.state,
        SagaState::Settled,
        "post-async settlement must transition saga to Settled"
    );
    assert_eq!(
        store.list_active_sagas().map_err(|e| e.to_string())?.len(),
        0,
        "Settled saga must be evicted from active_sagas_index"
    );
    store.verify_store_invariants().map_err(|e| e.to_string())?;
    Ok(())
}

struct RawIndexSnapshot {
    sagas_len: u64,
    active_len: u64,
    by_boundary_len: u64,
    index_version: Option<u64>,
    indexed_count: Option<u64>,
}

fn read_raw_index_snapshot_and_wipe_for_backfill(
    db_path: &Path,
) -> Result<RawIndexSnapshot, String> {
    const BY_BOUNDARY_TBL: TableDefinition<'_, (u32, [u8; 32]), u8> =
        TableDefinition::new("saga_by_boundary");
    const ACTIVE_TBL: TableDefinition<'_, &[u8; 32], ()> =
        TableDefinition::new("active_sagas_index");
    const META_TBL: TableDefinition<'_, &str, u64> = TableDefinition::new("saga_meta");
    const SAGAS_TBL: TableDefinition<'_, &[u8; 32], &[u8]> = TableDefinition::new("bridge_sagas");

    let db = RedbDatabase::open(db_path).map_err(|e| e.to_string())?;
    let rtxn = db.begin_read().map_err(|e| e.to_string())?;
    let sagas_len = rtxn
        .open_table(SAGAS_TBL)
        .map_err(|e| e.to_string())?
        .len()
        .map_err(|e| e.to_string())?;
    let active_len = rtxn
        .open_table(ACTIVE_TBL)
        .map_err(|e| e.to_string())?
        .len()
        .map_err(|e| e.to_string())?;
    let by_boundary_len = rtxn
        .open_table(BY_BOUNDARY_TBL)
        .map_err(|e| e.to_string())?
        .len()
        .map_err(|e| e.to_string())?;
    let meta = rtxn.open_table(META_TBL).map_err(|e| e.to_string())?;
    let index_version = meta
        .get("secondary_index_version")
        .map_err(|e| e.to_string())?
        .map(|v| v.value());
    let indexed_count = meta
        .get("indexed_saga_count")
        .map_err(|e| e.to_string())?
        .map(|v| v.value());
    drop(meta);
    drop(rtxn);

    let wtxn = db.begin_write().map_err(|e| e.to_string())?;
    let _ = wtxn
        .delete_table(BY_BOUNDARY_TBL)
        .map_err(|e| e.to_string())?;
    let _ = wtxn.delete_table(ACTIVE_TBL).map_err(|e| e.to_string())?;
    let _ = wtxn.delete_table(META_TBL).map_err(|e| e.to_string())?;
    wtxn.commit().map_err(|e| e.to_string())?;
    Ok(RawIndexSnapshot {
        sagas_len,
        active_len,
        by_boundary_len,
        index_version,
        indexed_count,
    })
}

async fn assert_batch_claim_verification(
    rpc: &SagaTestRpc,
    store: &CrossChainSagaStore,
    wave_42: &MintedBridgeWaveBundle,
    live_42: B256,
    claim_42_id: B256,
    spend: U256,
) -> Result<(), String> {
    let exec_42 = wave_42.attestation.execution_id();
    assert_eq!(
        store
            .verify_active_submission_claims_batch(&[], exec_42, 1_135)
            .map_err(|e| e.to_string())?
            .len(),
        0,
        "empty batch succeeds with zero records"
    );
    let live_43 = setup_m2_approved_saga(rpc, store, 43, 63_910_005, exec_42, spend).await?;
    let claim_43 = store
        .acquire_submission_claim(BoundaryId(43), &wave_42.attestation, 1_132)
        .map_err(|e| e.to_string())?;

    let q_42 = SubmissionClaimVerificationQuery {
        claim_id: claim_42_id,
        saga_id: live_42,
        expected_boundary: BoundaryId(42),
    };
    let q_43 = SubmissionClaimVerificationQuery {
        claim_id: claim_43.claim_id(),
        saga_id: live_43,
        expected_boundary: BoundaryId(43),
    };
    let batch_ok = store
        .verify_active_submission_claims_batch(&[q_42, q_43], exec_42, 1_135)
        .map_err(|e| e.to_string())?;
    assert_eq!(
        batch_ok.len(),
        2,
        "both boundary claims verified in one snapshot"
    );
    assert_eq!(
        batch_ok.first().map(|c| (c.boundary_id, c.saga_id)),
        Some((BoundaryId(42), live_42)),
        "batch order preserves first boundary"
    );
    assert_eq!(
        batch_ok.get(1).map(|c| (c.boundary_id, c.saga_id)),
        Some((BoundaryId(43), live_43)),
        "batch order preserves second boundary"
    );

    let bad_q_43 = SubmissionClaimVerificationQuery {
        claim_id: B256::repeat_byte(0xFF),
        saga_id: live_43,
        expected_boundary: BoundaryId(43),
    };
    let batch_err: BatchClaimVerificationError =
        match store.verify_active_submission_claims_batch(&[q_42, bad_q_43], exec_42, 1_135) {
            Ok(_) => return Err("forged second claim must fail".to_owned()),
            Err(err) => err,
        };
    assert_eq!(
        batch_err.boundary_id,
        BoundaryId(43),
        "batch error reports exact failing boundary_id"
    );
    assert!(
        matches!(*batch_err.error, BridgeError::ApprovalInvalid { .. }),
        "forged claim returns ApprovalInvalid"
    );
    Ok(())
}

#[tokio::test]
async fn p8_36_saga_secondary_indexes_lifecycle_backfill_120_terminal_and_batch_claims() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("p8_36_indexes.redb");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
    let store = CrossChainSagaStore::open(&db_path).expect("open store");

    // 1. Lifecycle index sync (NeedsManualRelay -> CreditReserved -> Hold -> Re-Approve -> Settled).
    let lifecycle_id = assert_saga_manual_relay_and_reserve_index_sync(&rpc, &store)
        .await
        .expect("manual relay + reserve");
    assert_saga_hold_reapprove_and_settle_index_sync(&rpc, &store, lifecycle_id)
        .await
        .expect("hold + reapprove + settle");

    // 2. Seed 120 historical terminal sagas (60 sharing BoundaryId(42), 60 on distinct boundaries)
    //    + 1 live PostAsyncApproved saga on BoundaryId(42).
    for idx in 1u32..=60u32 {
        let _ = seed_terminal_source_failed_saga(&store, idx, BoundaryId(42))
            .expect("same-boundary terminal");
    }
    for idx in 61u32..=120u32 {
        let _ = seed_terminal_source_failed_saga(&store, idx, BoundaryId(100 + idx))
            .expect("distinct-boundary terminal");
    }

    let spend = U256::from(9_900_000u64);
    let wave_42 = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 42, 10).expect("wave 42");
    let exec_42 = wave_42.attestation.execution_id();
    let live_42 = setup_m2_approved_saga(&rpc, &store, 42, 63_910_000, exec_42, spend)
        .await
        .expect("setup approved 42");

    let active = store.list_active_sagas().expect("list active");
    assert_eq!(active.len(), 1, "only 1 non-terminal saga among 122 total");
    assert_eq!(active.first().map(|s| s.saga_id), Some(live_42));
    assert_eq!(
        store
            .verify_live_post_async_boundary(BoundaryId(42), exec_42, spend, 1_120)
            .expect("verify_live_post_async_boundary")
            .saga_id,
        live_42
    );
    let claim_42 = store
        .acquire_submission_claim(BoundaryId(42), &wave_42.attestation, 1_125)
        .expect("acquire_submission_claim");
    assert_eq!(claim_42.saga_id(), live_42);
    store.verify_store_invariants().expect("invariants pass");

    // 3. Verify raw secondary index cardinality == 1, wipe indexes to simulate legacy DB,
    //    test one-time backfill on open(), then test O(1) read-only reopen.
    drop(store);
    let raw = read_raw_index_snapshot_and_wipe_for_backfill(&db_path).expect("raw audit & wipe");
    assert_eq!(
        (
            raw.sagas_len,
            raw.active_len,
            raw.by_boundary_len,
            raw.index_version,
            raw.indexed_count
        ),
        (122, 1, 1, Some(1), Some(122)),
        "secondary indexes must hold strictly the 1 active saga out of 122 total rows"
    );

    let backfilled = CrossChainSagaStore::open(&db_path).expect("reopen backfill");
    backfilled
        .verify_store_invariants()
        .expect("backfilled invariants pass");
    assert_eq!(backfilled.list_active_sagas().expect("active").len(), 1);
    assert_eq!(
        backfilled
            .verify_live_post_async_boundary(BoundaryId(42), exec_42, spend, 1_130)
            .expect("boundary after backfill")
            .saga_id,
        live_42
    );
    drop(backfilled);

    let reopened_ro = CrossChainSagaStore::open(&db_path).expect("O(1) reopen");
    reopened_ro
        .verify_store_invariants()
        .expect("reopened invariants pass");

    // 4. Batched single-snapshot claim verification (`verify_active_submission_claims_batch`).
    assert_batch_claim_verification(
        &rpc,
        &reopened_ro,
        &wave_42,
        live_42,
        claim_42.claim_id(),
        spend,
    )
    .await
    .expect("batch claim verification");
}

fn simulate_pre_index_manual_relay_to_credit_reserved(
    db_path: &Path,
    saga_id: B256,
) -> Result<(), String> {
    use hpm_bridge::{ReceiptReservationRecord, SagaRecord};

    const SAGAS_TBL: TableDefinition<'_, &[u8; 32], &[u8]> = TableDefinition::new("bridge_sagas");
    const RECEIPT_RES_TBL: TableDefinition<'_, &[u8; 32], &[u8]> =
        TableDefinition::new("receipt_res");
    const BY_BOUNDARY_TBL: TableDefinition<'_, (u32, [u8; 32]), u8> =
        TableDefinition::new("saga_by_boundary");
    const ACTIVE_TBL: TableDefinition<'_, &[u8; 32], ()> =
        TableDefinition::new("active_sagas_index");
    const META_TBL: TableDefinition<'_, &str, u64> = TableDefinition::new("saga_meta");

    let receipt_key = B256::repeat_byte(0xC7);
    let dst_block_hash = B256::repeat_byte(0xD7);
    let dst_block_number = 63_910_077u64;
    let delivered = U256::from(9_950_000u64);

    let db = RedbDatabase::open(db_path).map_err(|e| e.to_string())?;
    let wtxn = db.begin_write().map_err(|e| e.to_string())?;
    {
        let mut sagas = wtxn.open_table(SAGAS_TBL).map_err(|e| e.to_string())?;
        let mut receipts = wtxn
            .open_table(RECEIPT_RES_TBL)
            .map_err(|e| e.to_string())?;
        let active = wtxn.open_table(ACTIVE_TBL).map_err(|e| e.to_string())?;
        let by_boundary = wtxn
            .open_table(BY_BOUNDARY_TBL)
            .map_err(|e| e.to_string())?;
        let meta = wtxn.open_table(META_TBL).map_err(|e| e.to_string())?;

        if sagas.len().map_err(|e| e.to_string())? != 1 {
            return Err("bridge_sagas must hold 1 saga before rollback write".to_owned());
        }
        if active.len().map_err(|e| e.to_string())? != 0 {
            return Err("active_sagas_index must be empty for NeedsManualRelay saga".to_owned());
        }
        if by_boundary.len().map_err(|e| e.to_string())? != 0 {
            return Err("saga_by_boundary must be empty for NeedsManualRelay saga".to_owned());
        }
        if meta
            .get("secondary_index_version")
            .map_err(|e| e.to_string())?
            .map(|v| v.value())
            != Some(1)
        {
            return Err("secondary_index_version must stay 1 across rollback".to_owned());
        }
        if meta
            .get("indexed_saga_count")
            .map_err(|e| e.to_string())?
            .map(|v| v.value())
            != Some(1)
        {
            return Err("indexed_saga_count must stay 1 across rollback".to_owned());
        }

        let raw_saga = sagas
            .get(&saga_id.0)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "saga row missing before rollback write".to_owned())?
            .value()
            .to_vec();
        let mut saga: SagaRecord = serde_json::from_slice(&raw_saga).map_err(|e| e.to_string())?;
        if saga.state != SagaState::NeedsManualRelay {
            return Err("saga must be in NeedsManualRelay before pre-index transition".to_owned());
        }

        let res_rec = ReceiptReservationRecord {
            receipt_key,
            owner_saga_id: saga_id,
            claim_count: 1,
            protocol: BridgeProtocol::AcrossV3,
            dst_block_hash,
            dst_block_number,
            verified_delivered_amount: delivered,
            reserved_at_unix_secs: 1_100,
        };
        let res_bytes = serde_json::to_vec(&res_rec).map_err(|e| e.to_string())?;
        let _ = receipts
            .insert(&receipt_key.0, res_bytes.as_slice())
            .map_err(|e| e.to_string())?;

        saga.state = SagaState::CreditReserved;
        saga.reserved_receipt_key = Some(receipt_key);
        saga.reserve_count = 1;
        saga.verified_delivered_amount = delivered;
        saga.dst_block_hash = Some(dst_block_hash);
        saga.dst_block_number = Some(dst_block_number);
        saga.updated_at_unix_secs = 1_100;
        let updated_bytes = serde_json::to_vec(&saga).map_err(|e| e.to_string())?;
        let _ = sagas
            .insert(&saga_id.0, updated_bytes.as_slice())
            .map_err(|e| e.to_string())?;
        if sagas.len().map_err(|e| e.to_string())? != 1 {
            return Err("primary row count must stay unchanged".to_owned());
        }
    }
    wtxn.commit().map_err(|e| e.to_string())
}

#[tokio::test]
async fn saga_reopen_detects_pre_index_writer_state_transition_with_unchanged_row_count() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("c1_07_rollback_drift.redb");
    let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");

    // 1. Upgrade #1: indexed writer creates a saga and moves it to `NeedsManualRelay`, evicting
    //    it from `active_sagas_index` and `saga_by_boundary`.
    let saga_id = {
        let store = CrossChainSagaStore::open(&db_path).expect("open indexed store");
        let id = rpc
            .create_and_confirm_saga(
                &store,
                77,
                BridgeProtocol::AcrossV3,
                AsyncExecutionStrategy::ParallelPreAsync,
            )
            .await
            .expect("create and confirm saga");
        let _ = store
            .record_needs_manual_relay(id, "temporary relayer stall", 1_050)
            .expect("record NeedsManualRelay");
        assert!(
            store.list_active_sagas().expect("active sagas").is_empty(),
            "NeedsManualRelay saga must be absent from active_sagas_index"
        );
        store
            .verify_store_invariants()
            .expect("initial indexed invariants");
        id
    };

    // 2. Rollback: simulate a pre-index writer transitioning `NeedsManualRelay` -> `CreditReserved`
    //    in `bridge_sagas` + `receipt_res` WITHOUT changing row count and WITHOUT touching
    //    `active_sagas_index`, `saga_by_boundary`, or `saga_meta`.
    simulate_pre_index_manual_relay_to_credit_reserved(&db_path, saga_id)
        .expect("simulate pre-index state transition");

    // 3. Upgrade #2: reopening MUST detect the primary content fingerprint drift and rebuild
    //    both secondary indexes so the `CreditReserved` saga is active and indexed by boundary.
    let reopened = CrossChainSagaStore::open(&db_path).expect("reopen after rollback drift");
    reopened
        .verify_store_invariants()
        .expect("re-indexed store must pass full invariants");
    let active_after = reopened.list_active_sagas().expect("list active sagas");
    assert_eq!(
        active_after.len(),
        1,
        "re-indexed active_sagas_index must contain the CreditReserved saga"
    );
    assert_eq!(
        active_after.first().map(|s| s.saga_id),
        Some(saga_id),
        "active_sagas_index must point to the migrated saga"
    );
    assert_eq!(
        active_after.first().map(|s| s.state),
        Some(SagaState::CreditReserved),
        "re-indexed active saga must report CreditReserved state"
    );

    // Approving post-async and verifying via boundary index proves `saga_by_boundary` was rebuilt too.
    let spend = U256::from(9_900_000u64);
    let wave = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 77, 1).expect("mint wave");
    let exec_id = wave.attestation.execution_id();
    let _ = reopened
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_id,
            spend_amt: spend,
            expires_at_unix_secs: 1_500,
            now_unix_secs: 1_110,
        })
        .expect("approve post-async after re-index");
    assert_eq!(
        reopened
            .verify_live_post_async_boundary(BoundaryId(77), exec_id, spend, 1_120)
            .expect("boundary index lookup after re-index")
            .saga_id,
        saga_id,
        "rebuilt saga_by_boundary index must match the approved saga"
    );
    reopened
        .verify_store_invariants()
        .expect("invariants pass after post-async approval");
    drop(reopened);

    // Subsequent reopen remains consistent on the read-only fast path.
    let reopened_again = CrossChainSagaStore::open(&db_path).expect("clean second reopen");
    reopened_again
        .verify_store_invariants()
        .expect("second reopen invariants pass");
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end atomic batch acquisition, duplicate-boundary rejection, last-element conflict rollback, and live verification test"
)]
async fn acquire_submission_claims_batch_commits_atomically_and_rolls_back_all_on_conflict() {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join("batch_claims_atomic.redb");
    let store = CrossChainSagaStore::open(&db_path).expect("open saga store");

    let spend = U256::from(9_900_000u64);
    let wave = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 77, 1).expect("mint wave");
    let exec_id = wave.attestation.execution_id();

    let mut saga_ids = Vec::with_capacity(4);
    let boundaries = [BoundaryId(1), BoundaryId(2), BoundaryId(3), BoundaryId(4)];
    for idx in 1u8..=4u8 {
        let rpc = SagaTestRpc::spawn().await.expect("spawn RPC");
        let saga_id = rpc
            .create_and_confirm_saga(
                &store,
                idx,
                BridgeProtocol::AcrossV3,
                AsyncExecutionStrategy::SequentialSourceFirst,
            )
            .await
            .expect("create+confirm saga");
        let corr = default_corr_for(BridgeProtocol::AcrossV3, idx);
        let arrival = rpc
            .mint_arrival(
                corr,
                63_457_050,
                B256::repeat_byte(idx),
                B256::repeat_byte(idx.wrapping_add(40)),
                u64::from(idx),
                U256::from(9_950_000u64),
                ArrivalTestFinality::Finalized,
            )
            .await
            .expect("mint finalized arrival");
        let _ = store
            .finalize_and_reserve_credit(saga_id, &arrival, 1_100)
            .expect("reserve credit");
        let _ = store
            .approve_post_async(ApprovePostAsyncRequest {
                saga_id,
                post_exec_id: exec_id,
                spend_amt: spend,
                expires_at_unix_secs: 2_000,
                now_unix_secs: 1_110,
            })
            .expect("approve post-async");
        saga_ids.push(saga_id);
    }

    // 1. Empty batch succeeds with zero mutations and does not bump write_epoch.
    let epoch_before_empty = store.write_epoch();
    let empty = store
        .acquire_submission_claims_batch(&[], 1_120)
        .expect("empty batch succeeds");
    assert!(empty.is_empty(), "empty batch must return empty claims vec");
    assert_eq!(
        store.write_epoch(),
        epoch_before_empty,
        "empty batch must not bump write_epoch"
    );

    // 2. Duplicate boundary ID inside the same batch MUST fail with IllegalSagaTransition
    //    (matching sequential behavior) and persist ZERO claims (all-or-nothing atomicity!).
    let dup_reqs = [
        (boundaries[0], wave.attestation),
        (boundaries[1], wave.attestation),
        (boundaries[0], wave.attestation),
    ];
    assert!(
        matches!(
            store.acquire_submission_claims_batch(&dup_reqs, 1_120),
            Err(BridgeError::IllegalSagaTransition {
                attempted: "acquire_submission_claim",
                ..
            })
        ),
        "duplicate boundary in batch must fail closed matching sequential behavior"
    );
    assert_eq!(
        store.write_epoch(),
        epoch_before_empty,
        "aborted duplicate-boundary batch must not bump write_epoch"
    );
    for &sid in &saga_ids {
        assert!(
            store
                .load_active_submission_claim(sid)
                .expect("load active claim")
                .is_none(),
            "duplicate-boundary batch failure must leave ZERO partial claims persisted"
        );
    }

    // 3. Conflict on the LAST boundary in a 4-boundary batch MUST abort atomically and leave
    //    ZERO claims persisted for boundaries 1..=3!
    let pre_claimed_last = store
        .acquire_submission_claim(boundaries[3], &wave.attestation, 1_120)
        .expect("pre-acquire boundary 4");
    let epoch_before_conflict = store.write_epoch();
    let full_reqs: Vec<_> = boundaries.iter().map(|&b| (b, wave.attestation)).collect();
    assert!(
        matches!(
            store.acquire_submission_claims_batch(&full_reqs, 1_120),
            Err(BridgeError::IllegalSagaTransition {
                attempted: "acquire_submission_claim",
                ..
            })
        ),
        "conflict on final boundary must abort entire batch"
    );
    assert_eq!(
        store.write_epoch(),
        epoch_before_conflict,
        "aborted conflict batch must not bump write_epoch"
    );
    for &sid in saga_ids.iter().take(3) {
        assert!(
            store
                .load_active_submission_claim(sid)
                .expect("load claim after conflict")
                .is_none(),
            "conflict on boundary 4 must leave boundaries 1..=3 completely unclaimed"
        );
    }
    let last_sid = *saga_ids.last().expect("fourth saga id");
    assert!(
        store
            .load_active_submission_claim(last_sid)
            .expect("load boundary 4 claim")
            .is_some(),
        "pre-existing claim on boundary 4 must remain intact"
    );
    store
        .release_submission_claim(pre_claimed_last)
        .expect("release pre-acquired boundary 4 claim");

    // 4. Clean 4-boundary atomic batch succeeds in one transaction, bumps write_epoch by 1,
    //    and preserves exact input order.
    let epoch_before_batch = store.write_epoch();
    let batch_claims = store
        .acquire_submission_claims_batch(&full_reqs, 1_120)
        .expect("atomic 4-boundary batch acquisition");
    assert_eq!(
        store.write_epoch(),
        epoch_before_batch.saturating_add(1),
        "4-boundary atomic batch must commit once and bump write_epoch by exactly 1"
    );
    assert_eq!(batch_claims.len(), 4, "must return all 4 claims");
    for ((claim, &expected_boundary), &expected_saga_id) in batch_claims
        .iter()
        .zip(boundaries.iter())
        .zip(saga_ids.iter())
    {
        assert_eq!(
            claim.boundary_id(),
            expected_boundary,
            "returned claims must preserve exact input boundary order"
        );
        assert_eq!(claim.saga_id(), expected_saga_id);
    }
    let queries: Vec<_> = batch_claims
        .iter()
        .map(|c| SubmissionClaimVerificationQuery {
            claim_id: c.claim_id(),
            saga_id: c.saga_id(),
            expected_boundary: c.boundary_id(),
        })
        .collect();
    let verified = store
        .verify_active_submission_claims_batch(&queries, exec_id, 1_120)
        .expect("batch verification passes for all 4 atomically acquired claims");
    assert_eq!(verified.len(), 4);
    store
        .verify_store_invariants()
        .expect("store invariants pass after atomic batch acquisition");
}

// ============================================================================
// 10WH Wave 2: Differential ArrivalVerifier::verify_arrivals, Fault Isolation,
// O(1) SAGA_BY_BOUNDARY_TABLE Lookups & Batched Durability::Immediate Writes
// ============================================================================

fn assert_arrival_result_bit_identical(
    label: &str,
    batched: &Result<ArrivalCheckOutcome, BridgeError>,
    sequential: &Result<ArrivalCheckOutcome, BridgeError>,
) {
    match (batched, sequential) {
        (Ok(b), Ok(s)) => assert_eq!(b, s, "{label}: Ok outcomes must be 100% bit-identical"),
        (Err(b), Err(s)) => {
            assert_eq!(
                b.diag_code(),
                s.diag_code(),
                "{label}: Err DiagCode must match (batched={b:?}, sequential={s:?})"
            );
            assert_eq!(
                b.to_string(),
                s.to_string(),
                "{label}: Err display must match (batched={b:?}, sequential={s:?})"
            );
        }
        (b, s) => assert_eq!(
            b.is_ok(),
            s.is_ok(),
            "{label}: Ok/Err mismatch: batched={b:?}, sequential={s:?}"
        ),
    }
}

struct DifferentialRpcConfig {
    finalized_number: u64,
    safe_number: u64,
    block_hashes: BTreeMap<u64, B256>,
    logs: Vec<(Address, Vec<B256>, u64, Value)>,
    eth_call_responses: BTreeMap<(Address, String), Vec<u8>>,
    support_multicall3: bool,
    fail_on_call_numbers: BTreeSet<usize>,
    fail_on_eth_call_keys: BTreeSet<(Address, String)>,
    fail_on_log_scans: BTreeSet<(Address, u64, u64)>,
    http_calls: AtomicUsize,
}

#[expect(
    clippy::too_many_lines,
    reason = "local JSON-RPC test fixture supporting eth_getLogs, eth_call, Multicall3, and deterministic fault injection"
)]
async fn spawn_differential_rpc(cfg: Arc<DifferentialRpcConfig>) -> Result<Url, String> {
    use alloy_sol_types::SolCall;
    use hpm_rpc::multicall::{MULTICALL3_ADDRESS, Result3, aggregate3Call, getEthBalanceCall};

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("addr failed: {e}"))?
        .port();

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&cfg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 262_144];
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
                let call_num = st.http_calls.fetch_add(1, Ordering::Relaxed) + 1;
                let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
                let params = parsed
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();

                let resp = if st.fail_on_call_numbers.contains(&call_num) {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32099, "message": "injected fault on call" }
                    })
                } else {
                    match method {
                        "eth_getBlockByNumber" => {
                            let tag = params
                                .first()
                                .and_then(Value::as_str)
                                .unwrap_or("finalized");
                            let num = match tag {
                                "finalized" => st.finalized_number,
                                "safe" => st.safe_number,
                                hex_num => {
                                    u64::from_str_radix(hex_num.trim_start_matches("0x"), 16)
                                        .unwrap_or(st.finalized_number)
                                }
                            };
                            let hash = st.block_hashes.get(&num).copied().unwrap_or(B256::ZERO);
                            if hash.is_zero() {
                                json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null })
                            } else {
                                json!({ "jsonrpc": "2.0", "id": id, "result": mock_block_json(num, hash) })
                            }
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
                            let from_b = filter
                                .get("fromBlock")
                                .and_then(Value::as_str)
                                .and_then(|s| {
                                    u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
                                })
                                .unwrap_or(0);
                            let to_b = filter
                                .get("toBlock")
                                .and_then(Value::as_str)
                                .and_then(|s| {
                                    u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
                                })
                                .unwrap_or(u64::MAX);
                            let want_addrs: Option<Vec<Address>> =
                                filter.get("address").and_then(|v| {
                                    v.as_str()
                                        .and_then(|s| s.parse::<Address>().ok())
                                        .map(|a| vec![a])
                                        .or_else(|| {
                                            v.as_array().map(|arr| {
                                                arr.iter()
                                                    .filter_map(Value::as_str)
                                                    .filter_map(|s| s.parse::<Address>().ok())
                                                    .collect()
                                            })
                                        })
                                });
                            let should_fail_log_scan = want_addrs.as_ref().is_some_and(|addrs| {
                                addrs.iter().any(|&addr| {
                                    st.fail_on_log_scans.contains(&(addr, from_b, to_b))
                                })
                            });
                            if should_fail_log_scan {
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -32097, "message": "injected targeted eth_getLogs failure" }
                                })
                            } else {
                                let topic_filters: Vec<Option<Vec<B256>>> = filter
                                    .get("topics")
                                    .and_then(Value::as_array)
                                    .map_or_default(|arr| {
                                        arr.iter()
                                            .map(|slot| {
                                                if slot.is_null() {
                                                    None
                                                } else if let Some(s) = slot.as_str() {
                                                    s.parse::<B256>().ok().map(|t| vec![t])
                                                } else {
                                                    slot.as_array().map(|opts| {
                                                        opts.iter()
                                                            .filter_map(Value::as_str)
                                                            .filter_map(|s| s.parse::<B256>().ok())
                                                            .collect()
                                                    })
                                                }
                                            })
                                            .collect()
                                    });
                                let out: Vec<Value> = st
                                    .logs
                                    .iter()
                                    .filter(|(addr, topics, bn, _)| {
                                        if *bn < from_b || *bn > to_b {
                                            return false;
                                        }
                                        if let Some(ref addrs) = want_addrs
                                            && !addrs.contains(addr)
                                        {
                                            return false;
                                        }
                                        for (pos, want_slot) in topic_filters.iter().enumerate() {
                                            if let Some(vals) = want_slot
                                                && topics.get(pos).is_none_or(|t| !vals.contains(t))
                                            {
                                                return false;
                                            }
                                        }
                                        true
                                    })
                                    .map(|(_, _, _, raw)| raw.clone())
                                    .collect();
                                json!({ "jsonrpc": "2.0", "id": id, "result": out })
                            }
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
                                .unwrap_or("0x")
                                .to_ascii_lowercase();
                            let selector = input_hex.get(..10).unwrap_or("").to_owned();
                            if st.fail_on_eth_call_keys.contains(&(to, input_hex.clone())) {
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -32098, "message": "injected per-saga eth_call failure" }
                                })
                            } else if to == MULTICALL3_ADDRESS && st.support_multicall3 {
                                let raw_in = hex::decode(input_hex.trim_start_matches("0x"))
                                    .unwrap_or_default();
                                if let Ok(decoded) = aggregate3Call::abi_decode(&raw_in) {
                                    let mut mc_res = Vec::with_capacity(decoded.calls.len());
                                    for call in decoded.calls {
                                        let sub_hex =
                                            format!("0x{}", hex::encode(call.callData.as_ref()));
                                        let sub_sel = sub_hex.get(..10).unwrap_or("").to_owned();
                                        if st
                                            .fail_on_eth_call_keys
                                            .contains(&(call.target, sub_hex.clone()))
                                        {
                                            mc_res.push(Result3 {
                                                success: false,
                                                returnData: AlloyBytes::new(),
                                            });
                                        } else if call.target == MULTICALL3_ADDRESS
                                            && getEthBalanceCall::abi_decode(call.callData.as_ref())
                                                .is_ok()
                                        {
                                            mc_res.push(Result3 {
                                                success: true,
                                                returnData: AlloyBytes::from(
                                                    U256::from(10_000_000_000_000_000_000u128)
                                                        .abi_encode(),
                                                ),
                                            });
                                        } else {
                                            let ret = st
                                                .eth_call_responses
                                                .get(&(call.target, sub_hex))
                                                .or_else(|| {
                                                    st.eth_call_responses
                                                        .get(&(call.target, sub_sel))
                                                })
                                                .cloned()
                                                .unwrap_or_else(|| vec![0u8; 32]);
                                            mc_res.push(Result3 {
                                                success: true,
                                                returnData: AlloyBytes::from(ret),
                                            });
                                        }
                                    }
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": format!("0x{}", hex::encode(mc_res.abi_encode()))
                                    })
                                } else {
                                    json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{}", "00".repeat(32)) })
                                }
                            } else {
                                let ret = st
                                    .eth_call_responses
                                    .get(&(to, input_hex))
                                    .or_else(|| st.eth_call_responses.get(&(to, selector)))
                                    .cloned()
                                    .unwrap_or_else(|| vec![0u8; 32]);
                                json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{}", hex::encode(ret)) })
                            }
                        }
                        "eth_getBalance" => {
                            json!({ "jsonrpc": "2.0", "id": id, "result": "0x8ac7230489e80000" })
                        }
                        _ => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": format!("unsupported {method}") }
                        }),
                    }
                };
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

    Url::parse(&format!("http://127.0.0.1:{port}/")).map_err(|e| e.to_string())
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive CCTP v2 differential parity test covering 8 scenarios with and without Multicall3"
)]
async fn verify_arrivals_differential_parity_cctp_v2_all_cases_with_and_without_multicall3() {
    let blk_fin = 50_000u64;
    let blk_unfin = 50_020u64;
    let blk_reorg = 50_005u64;
    let hash_fin = B256::repeat_byte(0xA1);
    let hash_unfin = B256::repeat_byte(0xA2);
    let hash_reorg_evicted = B256::repeat_byte(0xA3);
    let hash_reorg_live = B256::repeat_byte(0xA4);

    let mut block_hashes = BTreeMap::new();
    block_hashes.insert(blk_fin, hash_fin);
    block_hashes.insert(blk_fin + 10, B256::repeat_byte(0xFF));
    block_hashes.insert(blk_unfin, hash_unfin);
    block_hashes.insert(blk_reorg, hash_reorg_live);

    let amt_a = U256::from(2_000_000u64);
    let amt_b = U256::from(3_500_000u64);
    let amt_unfin = U256::from(1_500_000u64);
    let wrong_rcpt = address!("9999999999999999999999999999999999999999");

    let nonce_a = B256::repeat_byte(0x11);
    let nonce_b = B256::repeat_byte(0x12);
    let nonce_forged_rcpt = B256::repeat_byte(0x13);
    let nonce_unused_storage = B256::repeat_byte(0x14);
    let nonce_pending = B256::repeat_byte(0x15);
    let nonce_dup = B256::repeat_byte(0x16);
    let nonce_unfin = B256::repeat_byte(0x17);
    let nonce_reorg = B256::repeat_byte(0x18);

    let mut logs: Vec<(Address, Vec<B256>, u64, Value)> = Vec::new();
    let mut push_log =
        |emitter: Address, topics: &[B256], data: &[u8], bh: B256, bn: u64, tx: B256, idx: u64| {
            let raw = make_rpc_log(emitter, topics, data, bh, bn, tx, idx);
            logs.push((emitter, topics.to_vec(), bn, raw));
        };

    // Multi-log batched tx: Call 1 (nonce_a, amt_a) + Call 2 (nonce_b, amt_b) in SAME tx!
    let tx_batched = B256::repeat_byte(0xB1);
    for (idx_base, (nonce, amt)) in [(0u64, (nonce_a, amt_a)), (2u64, (nonce_b, amt_b))] {
        let mint = MintAndWithdraw {
            mintRecipient: TEST_RECIPIENT,
            amount: amt,
            mintToken: USDC_BASE,
            feeCollected: U256::ZERO,
        }
        .encode_log_data();
        let msg = MessageReceived {
            caller: TEST_SENDER,
            sourceDomain: cctp_domain(Chain::EthereumMainnet),
            nonce,
            sender: TEST_SENDER.into_word(),
            finalityThresholdExecuted: 1_000,
            messageBody: AlloyBytes::new(),
        }
        .encode_log_data();
        push_log(
            CCTP_V2_TOKEN_MESSENGER,
            mint.topics(),
            mint.data.as_ref(),
            hash_fin,
            blk_fin,
            tx_batched,
            idx_base,
        );
        push_log(
            CCTP_V2_MESSAGE_TRANSMITTER,
            msg.topics(),
            msg.data.as_ref(),
            hash_fin,
            blk_fin,
            tx_batched,
            idx_base + 1,
        );
    }

    // Forged/mismatched recipient tx
    let tx_forged = B256::repeat_byte(0xB2);
    let mint_forged = MintAndWithdraw {
        mintRecipient: wrong_rcpt,
        amount: amt_a,
        mintToken: USDC_BASE,
        feeCollected: U256::ZERO,
    }
    .encode_log_data();
    let msg_forged = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: nonce_forged_rcpt,
        sender: TEST_SENDER.into_word(),
        finalityThresholdExecuted: 1_000,
        messageBody: AlloyBytes::new(),
    }
    .encode_log_data();
    push_log(
        CCTP_V2_TOKEN_MESSENGER,
        mint_forged.topics(),
        mint_forged.data.as_ref(),
        hash_fin,
        blk_fin,
        tx_forged,
        10,
    );
    push_log(
        CCTP_V2_MESSAGE_TRANSMITTER,
        msg_forged.topics(),
        msg_forged.data.as_ref(),
        hash_fin,
        blk_fin,
        tx_forged,
        11,
    );

    // Valid logs but usedNonces == 0
    let tx_unused = B256::repeat_byte(0xB3);
    let mint_unused = MintAndWithdraw {
        mintRecipient: TEST_RECIPIENT,
        amount: amt_a,
        mintToken: USDC_BASE,
        feeCollected: U256::ZERO,
    }
    .encode_log_data();
    let msg_unused = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: nonce_unused_storage,
        sender: TEST_SENDER.into_word(),
        finalityThresholdExecuted: 1_000,
        messageBody: AlloyBytes::new(),
    }
    .encode_log_data();
    push_log(
        CCTP_V2_TOKEN_MESSENGER,
        mint_unused.topics(),
        mint_unused.data.as_ref(),
        hash_fin,
        blk_fin,
        tx_unused,
        20,
    );
    push_log(
        CCTP_V2_MESSAGE_TRANSMITTER,
        msg_unused.topics(),
        msg_unused.data.as_ref(),
        hash_fin,
        blk_fin,
        tx_unused,
        21,
    );

    // Duplicate identical nonce in same block -> ambiguous fail-closed!
    for (k, tx_byte) in [(30u64, 0xB4u8), (32u64, 0xB5u8)] {
        let msg_dup = MessageReceived {
            caller: TEST_SENDER,
            sourceDomain: cctp_domain(Chain::EthereumMainnet),
            nonce: nonce_dup,
            sender: TEST_SENDER.into_word(),
            finalityThresholdExecuted: 1_000,
            messageBody: AlloyBytes::new(),
        }
        .encode_log_data();
        push_log(
            CCTP_V2_MESSAGE_TRANSMITTER,
            msg_dup.topics(),
            msg_dup.data.as_ref(),
            hash_fin,
            blk_fin,
            B256::repeat_byte(tx_byte),
            k,
        );
    }

    // Unfinalized fill (blk_unfin > finalized_number = blk_fin + 10)
    let tx_unfin = B256::repeat_byte(0xB6);
    let mint_unfin = MintAndWithdraw {
        mintRecipient: TEST_RECIPIENT,
        amount: amt_unfin,
        mintToken: USDC_BASE,
        feeCollected: U256::ZERO,
    }
    .encode_log_data();
    let msg_unfin = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: nonce_unfin,
        sender: TEST_SENDER.into_word(),
        finalityThresholdExecuted: 1_000,
        messageBody: AlloyBytes::new(),
    }
    .encode_log_data();
    push_log(
        CCTP_V2_TOKEN_MESSENGER,
        mint_unfin.topics(),
        mint_unfin.data.as_ref(),
        hash_unfin,
        blk_unfin,
        tx_unfin,
        0,
    );
    push_log(
        CCTP_V2_MESSAGE_TRANSMITTER,
        msg_unfin.topics(),
        msg_unfin.data.as_ref(),
        hash_unfin,
        blk_unfin,
        tx_unfin,
        1,
    );

    // Reorged fill (block hash evicted!)
    let tx_reorg = B256::repeat_byte(0xB7);
    let mint_reorg = MintAndWithdraw {
        mintRecipient: TEST_RECIPIENT,
        amount: amt_a,
        mintToken: USDC_BASE,
        feeCollected: U256::ZERO,
    }
    .encode_log_data();
    let msg_reorg = MessageReceived {
        caller: TEST_SENDER,
        sourceDomain: cctp_domain(Chain::EthereumMainnet),
        nonce: nonce_reorg,
        sender: TEST_SENDER.into_word(),
        finalityThresholdExecuted: 1_000,
        messageBody: AlloyBytes::new(),
    }
    .encode_log_data();
    push_log(
        CCTP_V2_TOKEN_MESSENGER,
        mint_reorg.topics(),
        mint_reorg.data.as_ref(),
        hash_reorg_evicted,
        blk_reorg,
        tx_reorg,
        0,
    );
    push_log(
        CCTP_V2_MESSAGE_TRANSMITTER,
        msg_reorg.topics(),
        msg_reorg.data.as_ref(),
        hash_reorg_evicted,
        blk_reorg,
        tx_reorg,
        1,
    );

    let mut eth_call_responses: BTreeMap<(Address, String), Vec<u8>> = BTreeMap::new();
    for nonce in [
        nonce_a,
        nonce_b,
        nonce_forged_rcpt,
        nonce_unfin,
        nonce_reorg,
    ] {
        let cd = format!("0x{}", hex::encode(encode_cctp_v2_used_nonces(nonce)));
        eth_call_responses.insert(
            (CCTP_V2_MESSAGE_TRANSMITTER, cd),
            U256::from(1u64).abi_encode(),
        );
    }
    // nonce_unused_storage returns 0!
    let unused_cd = format!(
        "0x{}",
        hex::encode(encode_cctp_v2_used_nonces(nonce_unused_storage))
    );
    eth_call_responses.insert(
        (CCTP_V2_MESSAGE_TRANSMITTER, unused_cd),
        U256::ZERO.abi_encode(),
    );
    eth_call_responses.insert(
        (USDC_BASE, selector_hex("balanceOf(address)")),
        U256::from(10_000_000u64).abi_encode(),
    );

    let window = ArrivalScanWindow {
        from_block: blk_fin,
        to_block: blk_unfin,
        policy: ConfirmationPolicy::Finalized,
    };
    let mk_req = |nonce: B256, min_out: U256| {
        (
            ArrivalVerificationRequest {
                src_chain: Chain::EthereumMainnet,
                dst_chain: Chain::Base,
                dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
                recipient: TEST_RECIPIENT,
                min_amount_out: min_out,
                probe: ArrivalProtocolProbe::CctpV2 {
                    message_transmitter: CCTP_V2_MESSAGE_TRANSMITTER,
                    token_messenger: CCTP_V2_TOKEN_MESSENGER,
                    nonce,
                },
            },
            window,
        )
    };
    let batch = vec![
        mk_req(nonce_a, U256::from(1_900_000u64)),
        mk_req(nonce_b, U256::from(3_400_000u64)),
        mk_req(nonce_forged_rcpt, U256::from(1_000_000u64)),
        mk_req(nonce_unused_storage, U256::from(1_000_000u64)),
        mk_req(nonce_pending, U256::from(1_000_000u64)),
        mk_req(nonce_dup, U256::from(1_000_000u64)),
        mk_req(nonce_unfin, U256::from(1_400_000u64)),
        mk_req(nonce_reorg, U256::from(1_000_000u64)),
    ];

    for support_multicall3 in [true, false] {
        let cfg = Arc::new(DifferentialRpcConfig {
            finalized_number: blk_fin + 10,
            safe_number: blk_fin + 10,
            block_hashes: block_hashes.clone(),
            logs: logs.clone(),
            eth_call_responses: eth_call_responses.clone(),
            support_multicall3,
            fail_on_call_numbers: BTreeSet::new(),
            fail_on_eth_call_keys: BTreeSet::new(),
            fail_on_log_scans: BTreeSet::new(),
            http_calls: AtomicUsize::new(0),
        });
        let url = spawn_differential_rpc(Arc::clone(&cfg))
            .await
            .expect("spawn diff rpc");
        let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
        let verifier = ArrivalVerifier::new(&erpc);

        let batched = verifier.verify_arrivals(&batch).await;
        let mut sequential = Vec::with_capacity(batch.len());
        for (req, win) in &batch {
            sequential.push(verifier.verify_arrival(req, win).await);
        }

        assert_eq!(batched.len(), sequential.len());
        for (i, (b, s)) in batched.iter().zip(sequential.iter()).enumerate() {
            assert_arrival_result_bit_identical(
                &format!("cctp_v2 case {i} multicall3={support_multicall3}"),
                b,
                s,
            );
        }
        assert!(matches!(
            batched.first(),
            Some(Ok(ArrivalCheckOutcome::Finalized(a))) if a.delivered_amount() == amt_a
        ));
        assert!(matches!(
            batched.get(1),
            Some(Ok(ArrivalCheckOutcome::Finalized(a))) if a.delivered_amount() == amt_b
        ));
        assert!(matches!(
            batched.get(2),
            Some(Err(BridgeError::ArrivalVerificationFailed { .. }))
        ));
        assert!(matches!(
            batched.get(3),
            Some(Err(BridgeError::ArrivalVerificationFailed { .. }))
        ));
        assert!(matches!(
            batched.get(4),
            Some(Ok(ArrivalCheckOutcome::Pending))
        ));
        assert!(matches!(
            batched.get(5),
            Some(Err(BridgeError::ArrivalVerificationFailed { .. }))
        ));
        assert!(matches!(
            batched.get(6),
            Some(Ok(ArrivalCheckOutcome::ObservedUnfinalized(a))) if a.delivered_amount() == amt_unfin
        ));
        assert!(matches!(
            batched.get(7),
            Some(Ok(ArrivalCheckOutcome::Reorged { evicted_block_hash })) if *evicted_block_hash == hash_reorg_evicted
        ));
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "regression test covering wide-window coalesced CCTP v2 scan with targeted mint-log RPC faults and differential parity"
)]
async fn verify_arrivals_cctp_v2_wide_window_targeted_mint_log_fault_preserves_rpc_error() {
    let blk_ok = 50_000u64;
    let blk_fail_1 = blk_ok + hpm_rpc::DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS + 500;
    let blk_fail_2 = blk_fail_1 + hpm_rpc::DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS + 500;
    let blk_finalized = blk_fail_2 + 200;

    let hash_ok = B256::repeat_byte(0xD1);
    let hash_fail_1 = B256::repeat_byte(0xD2);
    let hash_fail_2 = B256::repeat_byte(0xD3);

    let mut block_hashes = BTreeMap::new();
    block_hashes.insert(blk_ok, hash_ok);
    block_hashes.insert(blk_fail_1, hash_fail_1);
    block_hashes.insert(blk_fail_2, hash_fail_2);
    block_hashes.insert(blk_finalized, B256::repeat_byte(0xDF));

    let amt_ok = U256::from(2_500_000u64);
    let nonce_ok = B256::repeat_byte(0x61);
    let nonce_fail_1 = B256::repeat_byte(0x62);
    let nonce_fail_2 = B256::repeat_byte(0x63);

    let mut logs: Vec<(Address, Vec<B256>, u64, Value)> = Vec::new();
    for (nonce, bh, bn, tx_byte) in [
        (nonce_ok, hash_ok, blk_ok, 0x71u8),
        (nonce_fail_1, hash_fail_1, blk_fail_1, 0x72u8),
        (nonce_fail_2, hash_fail_2, blk_fail_2, 0x73u8),
    ] {
        let tx = B256::repeat_byte(tx_byte);
        let mint = MintAndWithdraw {
            mintRecipient: TEST_RECIPIENT,
            amount: amt_ok,
            mintToken: USDC_BASE,
            feeCollected: U256::ZERO,
        }
        .encode_log_data();
        let msg = MessageReceived {
            caller: TEST_SENDER,
            sourceDomain: cctp_domain(Chain::EthereumMainnet),
            nonce,
            sender: TEST_SENDER.into_word(),
            finalityThresholdExecuted: 1_000,
            messageBody: AlloyBytes::new(),
        }
        .encode_log_data();
        logs.push((
            CCTP_V2_TOKEN_MESSENGER,
            mint.topics().to_vec(),
            bn,
            make_rpc_log(
                CCTP_V2_TOKEN_MESSENGER,
                mint.topics(),
                mint.data.as_ref(),
                bh,
                bn,
                tx,
                0,
            ),
        ));
        logs.push((
            CCTP_V2_MESSAGE_TRANSMITTER,
            msg.topics().to_vec(),
            bn,
            make_rpc_log(
                CCTP_V2_MESSAGE_TRANSMITTER,
                msg.topics(),
                msg.data.as_ref(),
                bh,
                bn,
                tx,
                1,
            ),
        ));
    }

    let mut eth_call_responses: BTreeMap<(Address, String), Vec<u8>> = BTreeMap::new();
    for nonce in [nonce_ok, nonce_fail_1, nonce_fail_2] {
        let cd = format!("0x{}", hex::encode(encode_cctp_v2_used_nonces(nonce)));
        eth_call_responses.insert(
            (CCTP_V2_MESSAGE_TRANSMITTER, cd),
            U256::from(1u64).abi_encode(),
        );
    }
    eth_call_responses.insert(
        (USDC_BASE, selector_hex("balanceOf(address)")),
        U256::from(10_000_000u64).abi_encode(),
    );

    // Inject targeted RPC failures ONLY for the single-block MintAndWithdraw fetches of sagas 1 & 2.
    let mut fail_on_log_scans = BTreeSet::new();
    let _ = fail_on_log_scans.insert((CCTP_V2_TOKEN_MESSENGER, blk_fail_1, blk_fail_1));
    let _ = fail_on_log_scans.insert((CCTP_V2_TOKEN_MESSENGER, blk_fail_2, blk_fail_2));

    let cfg = Arc::new(DifferentialRpcConfig {
        finalized_number: blk_finalized,
        safe_number: blk_finalized,
        block_hashes,
        logs,
        eth_call_responses,
        support_multicall3: true,
        fail_on_call_numbers: BTreeSet::new(),
        fail_on_eth_call_keys: BTreeSet::new(),
        fail_on_log_scans,
        http_calls: AtomicUsize::new(0),
    });
    let url = spawn_differential_rpc(Arc::clone(&cfg))
        .await
        .expect("spawn wide-window cctp rpc");
    let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
    let verifier = ArrivalVerifier::new(&erpc);

    // Coalesced scan window strictly exceeds DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS so targeted
    // per-matched-block MintAndWithdraw fetches run instead of Wave-1 speculative scans.
    let wide_window = ArrivalScanWindow {
        from_block: blk_ok,
        to_block: blk_fail_2 + 100,
        policy: ConfirmationPolicy::Finalized,
    };
    assert!(
        wide_window.to_block - wide_window.from_block > hpm_rpc::DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS
    );
    let mk_req = |nonce: B256| {
        (
            ArrivalVerificationRequest {
                src_chain: Chain::EthereumMainnet,
                dst_chain: Chain::Base,
                dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
                recipient: TEST_RECIPIENT,
                min_amount_out: U256::from(2_000_000u64),
                probe: ArrivalProtocolProbe::CctpV2 {
                    message_transmitter: CCTP_V2_MESSAGE_TRANSMITTER,
                    token_messenger: CCTP_V2_TOKEN_MESSENGER,
                    nonce,
                },
            },
            wide_window,
        )
    };
    let batch = vec![mk_req(nonce_ok), mk_req(nonce_fail_1), mk_req(nonce_fail_2)];

    let batched = verifier.verify_arrivals(&batch).await;
    let mut sequential = Vec::with_capacity(batch.len());
    for (req, win) in &batch {
        sequential.push(verifier.verify_arrival(req, win).await);
    }

    assert_eq!(batched.len(), 3);
    assert!(
        matches!(
            batched.first(),
            Some(Ok(ArrivalCheckOutcome::Finalized(a))) if a.delivered_amount() == amt_ok
        ),
        "healthy saga 0 must succeed despite sibling targeted mint-log failures: {:?}",
        batched.first()
    );
    for failed_pos in [1usize, 2usize] {
        let err = batched
            .get(failed_pos)
            .and_then(|res| res.as_ref().err())
            .expect("failed targeted mint-log member must return Err");
        assert!(
            matches!(err, BridgeError::Rpc(_)),
            "saga {failed_pos} must preserve BridgeError::Rpc (not ArrivalVerificationFailed/E7003): {err:?}"
        );
        assert_ne!(
            err.diag_code(),
            DiagCode::E7003,
            "saga {failed_pos} must not overwrite RPC error with E7003"
        );
    }
    for (i, (b, s)) in batched.iter().zip(sequential.iter()).enumerate() {
        assert_arrival_result_bit_identical(
            &format!("wide-window cctp targeted mint-log fault case {i}"),
            b,
            s,
        );
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive AcrossV3 differential parity and shared-RPC fault isolation test"
)]
async fn verify_arrivals_differential_parity_across_v3_and_partial_fault_isolation() {
    let blk_num = 60_000u64;
    let blk_hash = B256::repeat_byte(0xC1);
    let mut block_hashes = BTreeMap::new();
    block_hashes.insert(blk_num, blk_hash);
    block_hashes.insert(blk_num + 10, B256::repeat_byte(0xCF));

    let rcpt_ok = TEST_RECIPIENT;
    let rcpt_fault = address!("3333333333333333333333333333333333333333");
    let rcpt_wrong = address!("4444444444444444444444444444444444444444");
    let delivered = U256::from(5_000_000u64);

    let mut logs: Vec<(Address, Vec<B256>, u64, Value)> = Vec::new();
    let mut push_across = |dep_id: u64, rcpt: Address, amt: U256, idx: u64| {
        let ev = FilledRelay {
            inputToken: USDC_ETH.into_word(),
            outputToken: USDC_BASE.into_word(),
            inputAmount: U256::from(5_010_000u64),
            outputAmount: amt,
            repaymentChainId: U256::from(1u64),
            originChainId: U256::from(1u64),
            depositId: U256::from(dep_id),
            fillDeadline: 1_800_000_000,
            exclusivityDeadline: 0,
            exclusiveRelayer: B256::ZERO,
            relayer: TEST_SENDER.into_word(),
            depositor: TEST_SENDER.into_word(),
            recipient: rcpt.into_word(),
            messageHash: B256::ZERO,
            relayExecutionInfo: TestRelayExecInfo {
                updatedRecipient: B256::ZERO,
                updatedMessageHash: B256::ZERO,
                updatedOutputAmount: U256::ZERO,
                fillType: 0,
            },
        }
        .encode_log_data();
        let raw = make_rpc_log(
            ACROSS_V3_SPOKEPOOL_BASE,
            ev.topics(),
            ev.data.as_ref(),
            blk_hash,
            blk_num,
            B256::repeat_byte(u8::try_from(dep_id).unwrap_or(1)),
            idx,
        );
        logs.push((ACROSS_V3_SPOKEPOOL_BASE, ev.topics().to_vec(), blk_num, raw));
    };

    push_across(1, rcpt_ok, delivered, 0); // valid
    push_across(2, rcpt_wrong, delivered, 1); // recipient mismatch
    push_across(3, rcpt_ok, U256::from(1_000_000u64), 2); // under-delivery (< 4_900_000)
    push_across(4, rcpt_fault, delivered, 3); // balanceOf eth_call injected fault!
    push_across(5, rcpt_ok, delivered, 4); // valid sibling after fault

    let mut eth_call_responses: BTreeMap<(Address, String), Vec<u8>> = BTreeMap::new();
    let bal_ok_cd = format!(
        "0x{}",
        hex::encode(hpm_bridge::encode_erc20_balance_of(rcpt_ok))
    );
    eth_call_responses.insert(
        (USDC_BASE, bal_ok_cd),
        U256::from(20_000_000u64).abi_encode(),
    );

    let bal_fault_cd = format!(
        "0x{}",
        hex::encode(hpm_bridge::encode_erc20_balance_of(rcpt_fault))
    );
    let mut fail_eth_calls = BTreeSet::new();
    let _ = fail_eth_calls.insert((USDC_BASE, bal_fault_cd));

    let window = ArrivalScanWindow {
        from_block: blk_num,
        to_block: blk_num + 5,
        policy: ConfirmationPolicy::Finalized,
    };
    let mk_across = |dep_id: u64, rcpt: Address| {
        (
            ArrivalVerificationRequest {
                src_chain: Chain::EthereumMainnet,
                dst_chain: Chain::Base,
                dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
                recipient: rcpt,
                min_amount_out: U256::from(4_900_000u64),
                probe: ArrivalProtocolProbe::AcrossV3 {
                    spoke_pool: ACROSS_V3_SPOKEPOOL_BASE,
                    deposit_id: U256::from(dep_id),
                },
            },
            window,
        )
    };

    let batch = vec![
        mk_across(1, rcpt_ok),
        mk_across(2, rcpt_ok),    // log has rcpt_wrong -> recipient mismatch
        mk_across(3, rcpt_ok),    // under-delivery
        mk_across(4, rcpt_fault), // RPC eth_call failure isolated to index 3!
        mk_across(5, rcpt_ok),    // valid sibling must still succeed!
        mk_across(99, rcpt_ok),   // pending
    ];

    // Part A: Differential parity with deterministic per-saga RPC fault (with & without Multicall3)
    for support_multicall3 in [true, false] {
        let cfg = Arc::new(DifferentialRpcConfig {
            finalized_number: blk_num + 10,
            safe_number: blk_num + 10,
            block_hashes: block_hashes.clone(),
            logs: logs.clone(),
            eth_call_responses: eth_call_responses.clone(),
            support_multicall3,
            fail_on_call_numbers: BTreeSet::new(),
            fail_on_eth_call_keys: fail_eth_calls.clone(),
            fail_on_log_scans: BTreeSet::new(),
            http_calls: AtomicUsize::new(0),
        });
        let url = spawn_differential_rpc(Arc::clone(&cfg))
            .await
            .expect("spawn rpc");
        let erpc = build_bridge_erpc(Chain::Base, url).expect("erpc");
        let verifier = ArrivalVerifier::new(&erpc);

        let batched = verifier.verify_arrivals(&batch).await;
        let mut sequential = Vec::with_capacity(batch.len());
        for (req, win) in &batch {
            sequential.push(verifier.verify_arrival(req, win).await);
        }
        for (i, (b, s)) in batched.iter().zip(sequential.iter()).enumerate() {
            assert_arrival_result_bit_identical(
                &format!("across_v3 case {i} multicall3={support_multicall3}"),
                b,
                s,
            );
        }
        assert!(matches!(
            batched.first(),
            Some(Ok(ArrivalCheckOutcome::Finalized(_)))
        ));
        assert!(matches!(
            batched.get(1),
            Some(Err(BridgeError::ArrivalVerificationFailed { .. }))
        ));
        assert!(matches!(
            batched.get(2),
            Some(Err(BridgeError::ArrivalVerificationFailed { .. }))
        ));
        assert!(matches!(batched.get(3), Some(Err(BridgeError::Rpc(_)))));
        assert!(matches!(
            batched.get(4),
            Some(Ok(ArrivalCheckOutcome::Finalized(_)))
        ));
        assert!(matches!(
            batched.get(5),
            Some(Ok(ArrivalCheckOutcome::Pending))
        ));
    }

    // Part B: Fault on shared Wave 1 RPC call #2 triggers isolated per-saga recovery so healthy
    // siblings STILL succeed cleanly!
    let mut fail_calls = BTreeSet::new();
    let _ = fail_calls.insert(2usize);
    let cfg_shared_fault = Arc::new(DifferentialRpcConfig {
        finalized_number: blk_num + 10,
        safe_number: blk_num + 10,
        block_hashes,
        logs,
        eth_call_responses,
        support_multicall3: true,
        fail_on_call_numbers: fail_calls,
        fail_on_eth_call_keys: fail_eth_calls,
        fail_on_log_scans: BTreeSet::new(),
        http_calls: AtomicUsize::new(0),
    });
    let url_sf = spawn_differential_rpc(Arc::clone(&cfg_shared_fault))
        .await
        .expect("spawn shared-fault rpc");
    let erpc_sf = build_bridge_erpc(Chain::Base, url_sf).expect("erpc");
    let batched_sf = ArrivalVerifier::new(&erpc_sf).verify_arrivals(&batch).await;
    assert!(
        matches!(
            batched_sf.first(),
            Some(Ok(ArrivalCheckOutcome::Finalized(_)))
        ),
        "healthy saga 0 must recover via isolated fallback when shared Wave-1 RPC faults"
    );
    assert!(
        matches!(
            batched_sf.get(4),
            Some(Ok(ArrivalCheckOutcome::Finalized(_)))
        ),
        "healthy saga 4 must recover via isolated fallback when shared Wave-1 RPC faults"
    );
    assert!(
        matches!(batched_sf.get(3), Some(Err(BridgeError::Rpc(_)))),
        "faulted saga 3 must remain isolated as Err(Rpc)"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive O(1) boundary lookup parity and batched Durability::Immediate store invariant test"
)]
async fn saga_store_o1_boundary_lookup_parity_and_batched_immediate_write_invariants() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("batch_and_boundary_parity.redb");
    let rpc = SagaTestRpc::spawn().await.expect("spawn rpc");
    let store = CrossChainSagaStore::open(&db_path).expect("open store");

    // 1. Atomic create_sagas_batch (50 sagas in ONE Durability::Immediate commit)
    let mut create_reqs = Vec::new();
    for i in 0..50u32 {
        let mut sid = [0u8; 32];
        sid[0] = 0xE1;
        sid[28..32].copy_from_slice(&(i + 1).to_be_bytes());
        create_reqs.push(CreateSagaRequest {
            saga_id: B256::from(sid),
            boundary_id: BoundaryId((i % 10) + 1),
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: TEST_SENDER,
            recipient: TEST_RECIPIENT,
            expected_src_emitter: ACROSS_V3_SPOKEPOOL_ETH,
            expected_dst_asset: AssetId::erc20(Chain::Base, USDC_BASE),
            expected_dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
            expected_source_bridge_id: None,
            amount_in: U256::from(10_000_000u64),
            min_amount_out: U256::from(9_900_000u64),
            fill_deadline_unix_secs: 2_000,
            sla_timeout_unix_secs: 4_000,
            now_unix_secs: 1_000,
        });
    }
    let created = store
        .create_sagas_batch(&create_reqs)
        .expect("create_sagas_batch");
    assert_eq!(created.len(), 50);
    store
        .verify_store_invariants()
        .expect("invariants pass after create_sagas_batch");

    // 2. Atomic rollback: execute_batch_immediate with one invalid op MUST roll back ALL ops!
    let s0 = created.first().expect("created[0]").saga_id;
    let s1 = created.get(1).expect("created[1]").saga_id;
    let bad_atomic = store.execute_batch_immediate(&[
        SagaBatchWriteOp::RecordSourceBroadcasted {
            saga_id: s0,
            info: SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0x41)),
                approval_expires_at_unix_secs: 5_000,
                source_nonce_lease_digest: B256::repeat_byte(0x42),
                source_tx_hash: B256::repeat_byte(0x43),
                now_unix_secs: 1_010,
            },
        },
        SagaBatchWriteOp::RecordDestReorged {
            saga_id: s1, // illegal from Created!
            evicted_dst_block_hash: B256::repeat_byte(0x44),
            now_unix_secs: 1_010,
        },
    ]);
    assert!(bad_atomic.is_err(), "atomic batch must reject illegal op");
    assert_eq!(
        store.load_saga(s0).expect("load").expect("exists").state,
        SagaState::Created,
        "atomic batch rollback must leave s0 untouched in Created"
    );
    store
        .verify_store_invariants()
        .expect("invariants pass after atomic rollback");

    // 3. Isolated batch: execute_batch_isolated_immediate commits healthy ops & isolates invalid ops!
    let iso = store
        .execute_batch_isolated_immediate(&[
            SagaBatchWriteOp::RecordSourceBroadcasted {
                saga_id: s0,
                info: SourceBroadcastRecord {
                    source_exec_id: ExecutionId(B256::repeat_byte(0x41)),
                    approval_expires_at_unix_secs: 5_000,
                    source_nonce_lease_digest: B256::repeat_byte(0x42),
                    source_tx_hash: B256::repeat_byte(0x43),
                    now_unix_secs: 1_010,
                },
            },
            SagaBatchWriteOp::RecordDestReorged {
                saga_id: s1,
                evicted_dst_block_hash: B256::repeat_byte(0x44),
                now_unix_secs: 1_010,
            },
            SagaBatchWriteOp::RecordSourceBroadcasted {
                saga_id: s1,
                info: SourceBroadcastRecord {
                    source_exec_id: ExecutionId(B256::repeat_byte(0x45)),
                    approval_expires_at_unix_secs: 5_000,
                    source_nonce_lease_digest: B256::repeat_byte(0x46),
                    source_tx_hash: B256::repeat_byte(0x47),
                    now_unix_secs: 1_010,
                },
            },
            SagaBatchWriteOp::RecordSourceFailed {
                saga_id: s1,
                reason: std::borrow::Cow::Borrowed("reverted in batch"),
                now_unix_secs: 1_015,
            },
        ])
        .expect("isolated batch commits");
    assert!(
        iso.first().is_some_and(Result::is_ok),
        "s0 broadcast succeeds"
    );
    assert!(
        iso.get(1).is_some_and(Result::is_err),
        "illegal s1 DestReorged isolated"
    );
    assert!(
        iso.get(2).is_some_and(Result::is_ok),
        "s1 broadcast succeeds"
    );
    assert!(
        matches!(iso.get(3), Some(Ok(SagaBatchWriteResult { saga, .. })) if saga.state == SagaState::SourceFailed),
        "s1 transitions to terminal SourceFailed in same commit"
    );
    store
        .verify_store_invariants()
        .expect("invariants pass after isolated batch");

    // 4. Global receipt_res CAS inside ONE batched Durability::Immediate commit (AtMostOnceReservation!)
    let spend = U256::from(9_900_000u64);
    let wave_55 = mint_bridge_wave_bundle(TEST_RECIPIENT, spend, 55, 1).expect("wave 55");
    let exec_55 = wave_55.attestation.execution_id();
    let approved_55 = setup_m2_approved_saga(&rpc, &store, 55, 63_920_000, exec_55, spend)
        .await
        .expect("approved 55");
    let approved_56 = setup_m2_approved_saga(&rpc, &store, 56, 63_920_001, exec_55, spend)
        .await
        .expect("approved 56");

    // Competing two sagas sharing the exact same deposit_id finalized in ONE batch commit!
    let comp_a = rpc
        .create_and_confirm_saga(
            &store,
            88,
            BridgeProtocol::AcrossV3,
            AsyncExecutionStrategy::ParallelPreAsync,
        )
        .await
        .expect("comp_a");
    let comp_a_rec = store.load_saga(comp_a).expect("load").expect("exists");
    let comp_b = B256::repeat_byte(0xF9);
    let _ = store
        .create_saga(CreateSagaRequest {
            saga_id: comp_b,
            boundary_id: BoundaryId(88),
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: comp_a_rec.src_chain,
            dst_chain: comp_a_rec.dst_chain,
            sender: comp_a_rec.sender,
            recipient: comp_a_rec.recipient,
            expected_src_emitter: comp_a_rec.expected_src_emitter,
            expected_dst_asset: comp_a_rec.expected_dst_asset,
            expected_dst_emitter: comp_a_rec.expected_dst_emitter,
            expected_source_bridge_id: comp_a_rec.expected_source_bridge_id,
            amount_in: comp_a_rec.amount_in,
            min_amount_out: comp_a_rec.min_amount_out,
            fill_deadline_unix_secs: comp_a_rec.fill_deadline_unix_secs,
            sla_timeout_unix_secs: comp_a_rec.sla_timeout_unix_secs,
            now_unix_secs: 1_000,
        })
        .expect("create comp_b");
    let _ = store
        .record_source_broadcasted(
            comp_b,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0x71)),
                approval_expires_at_unix_secs: 5_000,
                source_nonce_lease_digest: B256::repeat_byte(0x72),
                source_tx_hash: comp_a_rec.source_tx_hash.expect("src tx"),
                now_unix_secs: 1_001,
            },
        )
        .expect("bcast comp_b");
    let conf_b = ArrivalVerifier::new(&rpc.erpc)
        .verify_source_tx_confirmation(&store, comp_b, 1_002)
        .await
        .expect("verify comp_b");
    let _ = store
        .record_source_confirmed(&conf_b)
        .expect("confirm comp_b");
    let arrival_88 = rpc
        .mint_arrival(
            comp_a_rec.expected_source_bridge_id.expect("corr"),
            63_920_010,
            B256::repeat_byte(0xAA),
            B256::repeat_byte(0xAB),
            0,
            U256::from(9_950_000u64),
            ArrivalTestFinality::Finalized,
        )
        .await
        .expect("mint arrival 88");

    let cas_batch = store
        .execute_batch_immediate(&[
            SagaBatchWriteOp::FinalizeAndReserveCredit {
                saga_id: comp_a,
                arrival: &arrival_88,
                now_unix_secs: 1_050,
            },
            SagaBatchWriteOp::FinalizeAndReserveCredit {
                saga_id: comp_b,
                arrival: &arrival_88,
                now_unix_secs: 1_050,
            },
        ])
        .expect("competing CAS batch");
    assert!(matches!(
        cas_batch.first().and_then(|r| r.reservation.as_ref()),
        Some(ReservationCasOutcome::Reserved(_))
    ));
    assert!(matches!(
        cas_batch.get(1).and_then(|r| r.reservation.as_ref()),
        Some(ReservationCasOutcome::SupersededBy { winner_saga_id }) if *winner_saga_id == comp_a
    ));
    store
        .verify_store_invariants()
        .expect("invariants pass after competing CAS batch");

    // 5. O(1) SAGA_BY_BOUNDARY_TABLE lookup bit-for-bit parity vs list_active_sagas() filter!
    let all_active = store.list_active_sagas().expect("list_active_sagas");
    for bid_num in 1u32..=100u32 {
        let bid = BoundaryId(bid_num);
        let mut expected: Vec<B256> = all_active
            .iter()
            .filter(|s| s.boundary_id == bid)
            .map(|s| s.saga_id)
            .collect();
        expected.sort_unstable();

        let mut indexed: Vec<B256> = store
            .list_active_sagas_for_boundary(bid)
            .expect("list_active_sagas_for_boundary")
            .into_iter()
            .map(|s| s.saga_id)
            .collect();
        indexed.sort_unstable();
        assert_eq!(
            indexed, expected,
            "O(1) boundary index must match list_active_sagas() filter bit-for-bit for {bid:?}"
        );

        let expected_approved: Vec<B256> = all_active
            .iter()
            .filter(|s| s.boundary_id == bid && s.state == SagaState::PostAsyncApproved)
            .map(|s| s.saga_id)
            .collect();
        let indexed_approved = store.find_unique_approved_saga_for_boundary(bid);
        if expected_approved.len() == 1 {
            assert_eq!(
                indexed_approved.expect("unique approved").saga_id,
                *expected_approved.first().expect("expected_approved[0]")
            );
        } else {
            assert!(
                matches!(indexed_approved, Err(BridgeError::ApprovalInvalid { .. })),
                "non-unique approved boundary {bid:?} must return ApprovalInvalid"
            );
        }
    }

    let multi = store
        .load_unique_approved_sagas_for_boundaries(&[BoundaryId(55), BoundaryId(56)])
        .expect("load_unique_approved_sagas_for_boundaries");
    assert_eq!(multi.first().expect("multi[0]").saga_id, approved_55);
    assert_eq!(multi.get(1).expect("multi[1]").saga_id, approved_56);

    // Batched submission claim acquire + release in single Durability::Immediate commits!
    let claims = store
        .acquire_submission_claims_batch(
            &[
                (BoundaryId(55), wave_55.attestation),
                (BoundaryId(56), wave_55.attestation),
            ],
            1_125,
        )
        .expect("acquire_submission_claims_batch");
    assert_eq!(claims.len(), 2);
    store
        .verify_store_invariants()
        .expect("invariants pass after batch claim acquire");
    store
        .release_submission_claims_batch(claims)
        .expect("release_submission_claims_batch");
    store
        .verify_store_invariants()
        .expect("invariants pass after batch claim release");
}
