//! End-to-end integration tests for `hpm-runtime` (`HpmRuntime` orchestrator).
//!
//! Exercises:
//! 1. `compile_hcl` + `plan_and_route` (HCL -> Flow 5-pass DAG + `ConvexRouter` over active `PoolSnapshot`)
//! 2. `lower_and_simulate` (mandatory `HpmPostConditionGuard`, local REVM 42, `hpm-accounting`
//!    dual-valuation + `ClaimGraph` anti-double-counting, non-self-approving plan eligibility)
//! 3. `execute_approved` fail-closed guards (`DryRunPreview`, missing cert, 1-byte tampered bundle,
//!    expired certificate, tampered `BoundaryProofEnvelope`)
//! 4. `advance_cross_chain_saga` enforcing `FC-07` atomic global `receipt_res` CAS, stale-snapshot
//!    rejection, Wave-0 rejection, and fresh post-arrival REVM re-sim + explicit re-approval!

#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests assert loudly on fixture setup and end-to-end lifecycle invariants"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, address, keccak256};
use alloy_sol_types::{SolEvent, sol};
use hpm_accounting::{
    ClaimAttribution, ClaimGraph, CustodyRootKey, DualValuationPolicy, OwnershipClaim,
    UnwindValuationInput,
};
use hpm_bridge::{
    ArrivalCheckOutcome, ArrivalProtocolProbe, ArrivalScanWindow, ArrivalVerificationRequest,
    ArrivalVerifier, BridgeProtocol, ConfirmationPolicy, CreateSagaRequest, CrossChainSagaStore,
    ReservationCasOutcome, SagaState, SourceBridgeCorrelationId, SourceBroadcastRecord,
    VerifiedArrival, canonical_wrapped_native,
};
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, BoundaryId, Bps, Chain, ExecutionId, ExecutionTarget, Known,
    PositionId, ProtocolId, ReceiptStandard,
};
use hpm_exec::{
    BroadcastClock, Broadcaster, Eip1559FeeParams, ExecutionJournal, ExecutionMode,
    ExecutionSigner, LocalPrivateKeySigner, sign_sealed_tx_to_raw_rlp,
};
use hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_RUNTIME_CODE;
use hpm_execution_ir::{SealedCodePin, SealedProxyExpectation};
use hpm_flow::{FlowPlannerConfig, VerifiedBundleAttestation};
use hpm_hcl::{CompileMode, CompileOptions};
use hpm_indexer::{CheckpointCadence, IndexerStore, WalletDiscoveryRequest, WalletHistoryRequest};
use hpm_kernel::CustodyNodeMode;
use hpm_lowering::{
    ArgMutability, AtomicityRequirement, BalanceFloorCheck, CallArg, CallArgRole, CallFailureMode,
    CallKind, CallerContextRequirement, CodehashCheck, LoweringCall, LoweringRequest,
    PostConditionBundle, ReturnCaptureMode, SafeErc20ReturnPolicy, build_post_condition_guard_spec,
};
use hpm_pool_state::{
    AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag,
    PoolLocator, PoolSnapshot, PoolSnapshotHeader, SubgraphFilterFlags, TokenFlags, TokenId,
    TokenMeta, UniV2SoA,
};
use hpm_registry::ContractRegistry;
use hpm_routing::{
    ExternalQuoteOptIn, ExternalQuoteSubmission, ProtocolMask, RevmVerificationState, RouteRequest,
    RoutingError, SwapRouter, TokenDemand, compute_external_calldata_hash,
};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader};
use hpm_runtime::{
    AccountingEvaluationInput, AdvanceSagaRequest, AnalyzeWalletHistoryRequest, ApprovalGrant,
    ExecuteApprovedRequest, ExecutionSigningInput, ExternalQuoteCompareRequest, HpmRuntime,
    LowerAndSimulateRequest, PlanAndRouteRequest, PlanInput, PostAsyncReapproval,
    PostAsyncResimAndApproval, RuntimeConfig, RuntimeError, SagaAdvanceOutcome,
    SimulationContextInput,
};
use hpm_sim::{
    AssetBasePrice, BASE_BERYL_TIMESTAMP, BaseL1FeeConfig,
    CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb,
    OfflineWitnessSnapshot, PostConditionEnforcement, RegistryEnforcement, SimBackendDb,
    SimulationBlockMode, TrackedBalanceQuery, WitnessMissPolicy,
};
use tempfile::TempDir;
use url::Url;

const SENDER: Address = address!("0x1111111111111111111111111111111111111111");
const COINBASE: Address = address!("0x2222222222222222222222222222222222222222");
const MULTICALL3: Address = address!("0x3333333333333333333333333333333333333333");
const GUARD_ADDR: Address = address!("0x4444444444444444444444444444444444444444");
const TOKEN_ADDR: Address = address!("0x5555555555555555555555555555555555555555");
const TOKEN_B: Address = address!("0x6666666666666666666666666666666666666666");
const POOL_ADDR: Address = address!("0x7777777777777777777777777777777777777777");
const SRC_SPOKE_POOL: Address = address!("0x5c7BCd6E7De5423a257D81B442095A1a6ced35C5");

sol! {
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

    struct V3RelayExecutionEventInfo {
        address updatedRecipient;
        bytes updatedMessage;
        uint256 updatedOutputAmount;
        uint8 fillType;
    }

    event FilledV3Relay(
        address inputToken,
        address outputToken,
        uint256 inputAmount,
        uint256 outputAmount,
        uint256 repaymentChainId,
        uint256 indexed originChainId,
        uint32 indexed depositId,
        uint32 fillDeadline,
        uint32 exclusivityDeadline,
        address exclusiveRelayer,
        address indexed relayer,
        address depositor,
        address recipient,
        bytes message,
        V3RelayExecutionEventInfo relayExecutionInfo
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "integration test helper serving canonical source bridge receipt over loopback mock RPC"
)]
fn confirm_across_source_via_mock_rpc(
    saga_store: &CrossChainSagaStore,
    saga_id: B256,
    deposit_id: u32,
    output_token: Address,
    output_amount: U256,
    src_block_number: u64,
    src_block_hash: B256,
    now_unix_secs: u64,
) {
    let saga = saga_store
        .load_saga(saga_id)
        .expect("load saga")
        .expect("saga exists");
    let tx_hash = saga.source_tx_hash.expect("source_tx_hash");
    let log_data = V3FundsDeposited {
        inputToken: output_token,
        outputToken: output_token,
        inputAmount: output_amount,
        outputAmount: output_amount,
        destinationChainId: U256::from(saga.dst_chain.chain_id().0),
        depositId: deposit_id,
        quoteTimestamp: 1,
        fillDeadline: u32::MAX,
        exclusivityDeadline: 0,
        depositor: saga.sender,
        recipient: saga.recipient,
        exclusiveRelayer: Address::ZERO,
        message: AlloyBytes::new(),
    }
    .encode_log_data();
    let topics_json: Vec<String> = log_data
        .topics()
        .iter()
        .map(|t| format!("{t:#x}"))
        .collect();
    let data_hex = format!("0x{}", hex::encode(log_data.data.as_ref()));
    let tx_hash_hex = format!("{tx_hash:#x}");
    let block_hash_hex = format!("{src_block_hash:#x}");
    let block_num_hex = format!("{src_block_number:#x}");
    let emitter_hex = format!("{SRC_SPOKE_POOL:#x}");
    let sender_hex = format!("{:#x}", saga.sender);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock src rpc");
    let port = listener.local_addr().expect("local addr").port();
    listener.set_nonblocking(true).expect("set nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(std::time::Duration::from_micros(200));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let mut buf = [0u8; 8_192];
            let Ok(n) = stream.read(&mut buf) else {
                continue;
            };
            let raw = String::from_utf8_lossy(&buf[..n]);
            let body = raw.split("\r\n\r\n").nth(1).unwrap_or("{}");
            let req_v: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result = match method {
                "eth_getTransactionReceipt" => serde_json::json!({
                    "transactionHash": tx_hash_hex,
                    "transactionIndex": "0x0",
                    "blockHash": block_hash_hex,
                    "blockNumber": block_num_hex,
                    "from": sender_hex,
                    "to": emitter_hex,
                    "cumulativeGasUsed": "0x5208",
                    "effectiveGasPrice": "0x3b9aca00",
                    "gasUsed": "0x5208",
                    "contractAddress": null,
                    "logs": [{
                        "address": emitter_hex,
                        "topics": topics_json,
                        "data": data_hex,
                        "blockHash": block_hash_hex,
                        "blockNumber": block_num_hex,
                        "transactionHash": tx_hash_hex,
                        "transactionIndex": "0x0",
                        "logIndex": "0x0",
                        "removed": false
                    }],
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "type": "0x2",
                    "status": "0x1"
                }),
                "eth_getBlockByHash" | "eth_getBlockByNumber" => serde_json::json!({
                    "number": block_num_hex,
                    "hash": block_hash_hex,
                    "parentHash": format!("{:#x}", B256::repeat_byte(0x99)),
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": format!("{:#x}", B256::repeat_byte(0x88)),
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x0000000000000000000000000000000000000000",
                    "mixHash": format!("{:#x}", B256::repeat_byte(0x77)),
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x5208",
                    "timestamp": format!("{:#x}", MAINNET_BPO2_TIMESTAMP + 3_600),
                    "baseFeePerGas": "0x3b9aca00",
                    "transactions": [],
                    "uncles": []
                }),
                _ => serde_json::json!(null),
            };
            let resp_body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        saga.src_chain,
        Url::parse(&format!("http://127.0.0.1:{port}")).expect("mock src url"),
    );
    let src_erpc = ErpcClient::new(
        ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("src erpc cfg"),
    )
    .expect("src erpc client");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    let confirmation = rt
        .block_on(
            ArrivalVerifier::new(&src_erpc).verify_source_tx_confirmation(
                saga_store,
                saga_id,
                now_unix_secs,
            ),
        )
        .expect("verify canonical source receipt");
    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
    let _ = saga_store
        .record_source_confirmed(&confirmation)
        .expect("record verified source confirmation");
}

#[expect(
    clippy::too_many_arguments,
    reason = "integration test helper minting a genuine sealed VerifiedArrival over loopback mock destination RPC"
)]
fn verify_across_arrival_via_mock_rpc(
    src_chain: Chain,
    dst_chain: Chain,
    spoke_pool: Address,
    deposit_id: u32,
    dst_asset: AssetId,
    recipient: Address,
    delivered_amount: U256,
    dst_header: SnapshotHeader,
    dst_tx_hash: B256,
) -> VerifiedArrival {
    let output_token = match dst_asset.kind {
        hpm_domain::AssetKind::Erc20(addr) => addr,
        hpm_domain::AssetKind::Native => canonical_wrapped_native(dst_chain),
    };
    let log_data = FilledV3Relay {
        inputToken: output_token,
        outputToken: output_token,
        inputAmount: delivered_amount,
        outputAmount: delivered_amount,
        repaymentChainId: U256::from(src_chain.chain_id().0),
        originChainId: U256::from(src_chain.chain_id().0),
        depositId: deposit_id,
        fillDeadline: u32::MAX,
        exclusivityDeadline: 0,
        exclusiveRelayer: Address::ZERO,
        relayer: Address::repeat_byte(0xAA),
        depositor: recipient,
        recipient,
        message: AlloyBytes::new(),
        relayExecutionInfo: V3RelayExecutionEventInfo {
            updatedRecipient: recipient,
            updatedMessage: AlloyBytes::new(),
            updatedOutputAmount: delivered_amount,
            fillType: 0,
        },
    }
    .encode_log_data();
    let topics_json: Vec<String> = log_data
        .topics()
        .iter()
        .map(|t| format!("{t:#x}"))
        .collect();
    let data_hex = format!("0x{}", hex::encode(log_data.data.as_ref()));
    let tx_hash_hex = format!("{dst_tx_hash:#x}");
    let block_hash_hex = format!("{:#x}", dst_header.block_hash);
    let block_num_hex = format!("{:#x}", dst_header.block_number);
    let emitter_hex = format!("{spoke_pool:#x}");
    let ts_hex = format!("{:#x}", dst_header.timestamp);
    let bal_hex = format!("{delivered_amount:#x}");
    let bal_word_hex = format!("0x{delivered_amount:064x}");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock dst rpc");
    let port = listener.local_addr().expect("local addr").port();
    listener.set_nonblocking(true).expect("set nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(std::time::Duration::from_micros(200));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let mut buf = [0u8; 8_192];
            let Ok(n) = stream.read(&mut buf) else {
                continue;
            };
            let raw = String::from_utf8_lossy(&buf[..n]);
            let body = raw.split("\r\n\r\n").nth(1).unwrap_or("{}");
            let req_v: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result = match method {
                "eth_getLogs" => serde_json::json!([{
                    "address": emitter_hex,
                    "topics": topics_json,
                    "data": data_hex,
                    "blockHash": block_hash_hex,
                    "blockNumber": block_num_hex,
                    "transactionHash": tx_hash_hex,
                    "transactionIndex": "0x0",
                    "logIndex": "0x3",
                    "removed": false
                }]),
                "eth_getBalance" => serde_json::json!(bal_hex),
                "eth_call" => serde_json::json!(bal_word_hex),
                "eth_getBlockByHash" | "eth_getBlockByNumber" => serde_json::json!({
                    "number": block_num_hex,
                    "hash": block_hash_hex,
                    "parentHash": format!("{:#x}", B256::repeat_byte(0x99)),
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": format!("{:#x}", B256::repeat_byte(0x88)),
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x0000000000000000000000000000000000000000",
                    "mixHash": format!("{:#x}", B256::repeat_byte(0x77)),
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x5208",
                    "timestamp": ts_hex,
                    "baseFeePerGas": "0x3b9aca00",
                    "transactions": [],
                    "uncles": []
                }),
                _ => serde_json::json!(null),
            };
            let resp_body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        dst_chain,
        Url::parse(&format!("http://127.0.0.1:{port}")).expect("mock dst url"),
    );
    let dst_erpc = ErpcClient::new(
        ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("dst erpc cfg"),
    )
    .expect("dst erpc client");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    let outcome = rt
        .block_on(ArrivalVerifier::new(&dst_erpc).verify_arrival(
            &ArrivalVerificationRequest {
                src_chain,
                dst_chain,
                dst_asset,
                recipient,
                min_amount_out: delivered_amount,
                probe: ArrivalProtocolProbe::AcrossV3 {
                    spoke_pool,
                    deposit_id: U256::from(deposit_id),
                },
            },
            &ArrivalScanWindow {
                from_block: dst_header.block_number,
                to_block: dst_header.block_number,
                policy: ConfirmationPolicy::Finalized,
            },
        ))
        .expect("verify sealed Across arrival");
    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
    match outcome {
        ArrivalCheckOutcome::Finalized(arrival) => arrival,
        other => panic!("expected Finalized VerifiedArrival from mock RPC, got {other:?}"),
    }
}

fn smallvec_demand(demand: TokenDemand) -> smallvec::SmallVec<[TokenDemand; 8]> {
    let mut v = smallvec::SmallVec::new();
    v.push(demand);
    v
}

fn collect_abi_files(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
    for entry in std::fs::read_dir(dir).expect("read contracts/abis directory") {
        let entry = entry.expect("read dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_abi_files(root, &path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let rel = path
                .strip_prefix(root)
                .expect("abi path relative to contracts/")
                .to_string_lossy()
                .replace('\\', "/");
            let raw = std::fs::read_to_string(&path).expect("read ABI json");
            out.insert(rel, raw);
        }
    }
}

fn load_workspace_registry() -> Arc<ContractRegistry> {
    static REGISTRY: OnceLock<Arc<ContractRegistry>> = OnceLock::new();
    Arc::clone(REGISTRY.get_or_init(|| {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let manifest_json = std::fs::read_to_string(dir.join("manifest.json"))
            .expect("read workspace contracts/manifest.json");
        let mut abis = BTreeMap::new();
        collect_abi_files(&dir, &dir.join("abis"), &mut abis);
        Arc::new(
            ContractRegistry::from_in_memory_lazy(&manifest_json, abis)
                .expect("load workspace contracts/manifest.json"),
        )
    }))
}

/// Minimal Multicall3 + `MockERC20` runtime bytecode fixtures (reads `contracts/out/` when present,
/// falling back to exact embedded Solc-compiled runtime bytecode so `hpm-runtime` tests pass even
/// without running `forge build` first, `R3-CI`).
fn minimal_multicall3_and_mintable_erc20() -> (Vec<u8>, Vec<u8>) {
    static BYTECODES: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    BYTECODES
        .get_or_init(|| {
            let mock_erc20 = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../contracts/out/HpmPostConditionGuard.t.sol/MockERC20.json");
            let erc20_bytes = if mock_erc20.exists() {
                let raw = std::fs::read_to_string(&mock_erc20).expect("read MockERC20.json");
                let parsed: serde_json::Value =
                    serde_json::from_str(&raw).expect("parse MockERC20.json");
                let hex_str = parsed["deployedBytecode"]["object"]
                    .as_str()
                    .expect("MockERC20 deployedBytecode.object");
                hex::decode(hex_str.strip_prefix("0x").unwrap_or(hex_str))
                    .expect("decode MockERC20")
            } else {
                hex::decode(FALLBACK_MOCK_ERC20_RUNTIME_HEX)
                    .expect("decode embedded fallback MockERC20 runtime hex")
            };
            (
                hex::decode(PROOF_MULTICALL3_RUNTIME_HEX).expect("decode multicall3"),
                erc20_bytes,
            )
        })
        .clone()
}

// Embedded Solc-compiled runtime bytecode fallback of MockERC20 (`R3-CI`).
const FALLBACK_MOCK_ERC20_RUNTIME_HEX: &str = "608060405234801561000f575f5ffd5b5060043610610055575f3560e01c80630b0a49c81461005957806370a082311461006e578063da46098c146100a8578063dd62ed3e146100e1578063e30443bc146100f4575b5f5ffd5b61006c6100673660046101f2565b61011d565b005b61009661007c366004610231565b6001600160a01b03165f9081526020819052604090205490565b60405190815260200160405180910390f35b61006c6100b6366004610251565b6001600160a01b039283165f9081526001602090815260408083209490951682529290925291902055565b6100966100ef36600461028b565b6101ab565b61006c6101023660046102bc565b6001600160a01b039091165f90815260208190526040902055565b5f61271061012b83856102f8565b610135919061030f565b9050825f5f876001600160a01b03166001600160a01b031681526020019081526020015f205f828254610168919061032e565b909155506101789050818461032e565b6001600160a01b0385165f908152602081905260408120805490919061019f908490610341565b90915550505050505050565b6001600160a01b038083165f908152600160209081526040808320938516835292905220545b92915050565b80356001600160a01b03811681146101ed575f5ffd5b919050565b5f5f5f5f60808587031215610205575f5ffd5b61020e856101d7565b935061021c602086016101d7565b93969395505050506040820135916060013590565b5f60208284031215610241575f5ffd5b61024a826101d7565b9392505050565b5f5f5f60608486031215610263575f5ffd5b61026c846101d7565b925061027a602085016101d7565b929592945050506040919091013590565b5f5f6040838503121561029c575f5ffd5b6102a5836101d7565b91506102b3602084016101d7565b90509250929050565b5f5f604083850312156102cd575f5ffd5b6102d6836101d7565b946020939093013593505050565b634e487b7160e01b5f52601160045260245ffd5b80820281158282048414176101d1576101d16102e4565b5f8261032957634e487b7160e01b5f52601260045260245ffd5b500490565b818103818111156101d1576101d16102e4565b808201808211156101d1576101d16102e456fea2646970667358221220809c8f2bc9cae59657b52512b70612a49700bd1486b8cf7e983dde963dbf50ee64736f6c63430008270033";

// Solc 0.8.24 compiled runtime bytecode of ProofMulticall3 (matching mds1/multicall3 ABI).
const PROOF_MULTICALL3_RUNTIME_HEX: &str = "608060405260043610610033575f3560e01c8063174dea71146100375780634d2301cc1461006057806382ad56cb14610095575b5f80fd5b61004a610045366004610446565b6100a8565b6040516100579190610485565b60405180910390f35b34801561006b575f80fd5b5061008761007a366004610531565b6001600160a01b03163190565b604051908152602001610057565b61004a6100a3366004610446565b610288565b60605f828067ffffffffffffffff8111156100c5576100c561055e565b60405190808252806020026020018201604052801561010a57816020015b604080518082019091525f8152606060208201528152602001906001900390816100e35790505b5092505f5b8181101561022c573686868381811061012a5761012a610572565b905060200281019061013c9190610586565b6040810135948501949091505f806101576020850185610531565b6001600160a01b03168361016e60608701876105a4565b60405161017c9291906105e7565b5f6040518083038185875af1925050503d805f81146101b6576040519150601f19603f3d011682016040523d82523d5f602084013e6101bb565b606091505b5090925090506101d160408501602086016105f6565b1580156101dc575081155b156101e957805160208201fd5b604051806040016040528083151581526020018281525088868151811061021257610212610572565b60200260200101819052508460010194505050505061010f565b508134146102805760405162461bcd60e51b815260206004820152601a60248201527f4d756c746963616c6c333a2076616c7565206d69736d61746368000000000000604482015260640160405180910390fd5b505092915050565b6060818067ffffffffffffffff8111156102a4576102a461055e565b6040519080825280602002602001820160405280156102e957816020015b604080518082019091525f8152606060208201528152602001906001900390816102c25790505b5091505f5b81811015610280573685858381811061030957610309610572565b905060200281019061031b9190610615565b90505f8061032c6020840184610531565b6001600160a01b031661034260408501856105a4565b6040516103509291906105e7565b5f604051808303815f865af19150503d805f8114610389576040519150601f19603f3d011682016040523d82523d5f602084013e61038e565b606091505b5090925090506103a460408401602085016105f6565b1580156103af575081155b156103bc57805160208201fd5b60405180604001604052808315158152602001828152508685815181106103e5576103e5610572565b60200260200101819052508360010193505050506102ee565b5f8083601f84011261040e575f80fd5b50813567ffffffffffffffff811115610425575f80fd5b6020830191508360208260051b850101111561043f575f80fd5b9250929050565b5f8060208385031215610457575f80fd5b823567ffffffffffffffff81111561046d575f80fd5b610479858286016103fe565b90969095509350505050565b5f60208083018184528085518083526040925060408601915060408160051b8701018488015f5b8381101561052357888303603f19018552815180511515845287015187840187905280518785018190525f5b818110156104f4578281018a01518682016060015289016104d8565b505f85820160609081019190915296890196601f909101601f19169094019093019250908601906001016104ac565b509098975050505050505050565b5f60208284031215610541575f80fd5b81356001600160a01b0381168114610557575f80fd5b9392505050565b634e487b7160e01b5f52604160045260245ffd5b634e487b7160e01b5f52603260045260245ffd5b5f8235607e1983360301811261059a575f80fd5b9190910192915050565b5f808335601e198436030181126105b9575f80fd5b83018035915067ffffffffffffffff8211156105d3575f80fd5b60200191503681900382131561043f575f80fd5b818382375f9101908152919050565b5f60208284031215610606575f80fd5b81358015158114610557575f80fd5b5f8235605e1983360301811261059a575f80fdfea2646970667358221220880ab64ae54a3b6fd3b6834c95034089f28135202cca1e76d809086240921d5864736f6c63430008180033";

fn build_test_univ2_snapshot(header: SnapshotHeader) -> PoolSnapshot {
    let snap_header = PoolSnapshotHeader::from_block_ref(header.to_block_ref());
    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(Address::ZERO),
            decimals: 18,
            flags: TokenFlags::new(0),
            custody_kind: CustodyKind::Native,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
        },
        TokenMeta {
            address: AddressBytes::from(TOKEN_ADDR),
            decimals: 18,
            flags: TokenFlags::new(0),
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
        TokenMeta {
            address: AddressBytes::from(TOKEN_B),
            decimals: 18,
            flags: TokenFlags::new(0),
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
    ];
    let locators = vec![PoolLocator {
        protocol_tag: PoolKindTag::UniV2,
        flags: PoolFlags::new(
            PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
        ),
        row_index: 0,
    }];
    let pair_tokens: [&[TokenId]; 1] = [&[TokenId(1), TokenId(2)]];
    let csr = PoolGraphCsr::build(3, &pair_tokens, locators).expect("build csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert(0);

    let mut snap = PoolSnapshot::new(snap_header, tokens, csr, bitmaps);
    snap.uni_v2 = UniV2SoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![AddressBytes::from(POOL_ADDR)],
        reserve0: vec![100_000_000_000_000_000_000u128],
        reserve1: vec![100_000_000_000_000_000_000u128],
        fee_bps: vec![30],
        gas_overhead: vec![110_000],
        ..UniV2SoA::default()
    };
    snap
}

const fn mainnet_header() -> SnapshotHeader {
    SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 25_000_000,
        block_hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0x99),
        state_root: B256::repeat_byte(0x88),
        timestamp: MAINNET_BPO2_TIMESTAMP + 3_600,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0x77)),
    }
}

const fn base_header(block_number: u64, hash_byte: u8) -> SnapshotHeader {
    SnapshotHeader {
        chain: Chain::Base,
        block_number,
        block_hash: B256::repeat_byte(hash_byte),
        parent_hash: B256::repeat_byte(hash_byte.wrapping_sub(1)),
        state_root: B256::repeat_byte(0xBC),
        timestamp: BASE_BERYL_TIMESTAMP + 3_600 + block_number,
        base_fee_per_gas: 1_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0x66)),
    }
}

#[tokio::test]
async fn live_planning_hydrates_candidate_tick_and_bin_pages_at_the_pinned_block() {
    use hpm_pool_state::{
        BinFlavor, ClmmSoA, DiscreteBinSoA, RangeU32, TickWordCoverage, U256Bytes,
    };

    let header = mainnet_header();
    let chain = header.chain;
    let base = AssetId::native(chain);
    let mut snapshot = build_test_univ2_snapshot(header);
    snapshot.uni_v2 = UniV2SoA::default();
    let locators = [PoolKindTag::UniV3, PoolKindTag::DiscreteBin].map(|protocol_tag| PoolLocator {
        protocol_tag,
        flags: PoolFlags::new(
            PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
        ),
        row_index: 0,
    });
    let pair: &[TokenId] = &[TokenId(1), TokenId(2)];
    snapshot.csr =
        PoolGraphCsr::build(3, &[pair; 2], locators.to_vec()).expect("build cold snapshot CSR");
    snapshot.bitmaps = PoolBitmaps::from_csr(&snapshot.csr);
    snapshot.bitmaps.liquid_tier_pools.extend([0, 1]);
    snapshot.uni_v3 = ClmmSoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![AddressBytes::from(POOL_ADDR)],
        sqrt_price_x96: vec![U256Bytes::from(U256::from(1u8) << 96usize)],
        tick: vec![0],
        liquidity: vec![10u128.pow(24)],
        fee_ppm: vec![500],
        tick_spacing: vec![10],
        tick_page_range: vec![RangeU32::default()],
        hydrated_word_bounds: vec![TickWordCoverage::None],
        ..ClmmSoA::default()
    };
    snapshot.discrete_bin = DiscreteBinSoA {
        pool_ids: vec![PoolId(1)],
        addresses: vec![AddressBytes::from(COINBASE)],
        pool_key_id: vec![hpm_pool_state::B256Bytes::default()],
        flavor: vec![BinFlavor::LiquidityBook],
        active_id: vec![1 << 23],
        bin_step: vec![20],
        base_factor: vec![5_000],
        var_fee_ctl: vec![0],
        vol_accum: vec![0],
        fee_a_in_ppm: vec![1_000],
        fee_b_in_ppm: vec![1_000],
        bin_page_range: vec![RangeU32::default()],
        ..DiscreteBinSoA::default()
    };
    snapshot
        .validate_invariants()
        .expect("valid header-only snapshot");
    let store = Arc::new(IndexerStore::open_in_memory().expect("open indexer store"));
    store
        .set_active_snapshot_in_memory(chain, snapshot)
        .expect("publish header-only snapshot");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock RPC");
    let port = listener.local_addr().expect("RPC address").port();
    let app = axum::Router::new().route(
        "/main/evm/1",
        axum::routing::post(
            move |axum::Json(request): axum::Json<serde_json::Value>| async move {
                axum::Json(candidate_page_rpc_response(header, &request))
            },
        ),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let endpoint = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/1")).expect("RPC URL");
    let erpc = Arc::new(
        ErpcClient::new(
            ErpcConfig::from_endpoints(
                BTreeMap::from([(chain, endpoint)]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::RequireErpcChainPath,
            )
            .expect("RPC config"),
        )
        .expect("RPC client"),
    );
    let runtime = HpmRuntime::new(
        RuntimeConfig::strict_defaults(base).expect("runtime config"),
        load_workspace_registry(),
    )
    .with_indexer_store(Arc::clone(&store))
    .with_erpc(Arc::clone(&erpc));

    let mut request = RouteRequest::single_swap(
        header.to_block_ref(),
        TokenDemand::simple(
            AssetId::erc20(chain, TOKEN_ADDR),
            AssetId::erc20(chain, TOKEN_B),
            U256::from(10u128.pow(18)),
            U256::ZERO,
        ),
        base,
        0,
    );
    request.budget = hpm_routing::SolveBudget::DETERMINISTIC;
    for (excluded, expected, min_rpc_batches) in [
        (PoolKindTag::DiscreteBin, PoolKindTag::UniV3, 1),
        (PoolKindTag::UniV3, PoolKindTag::DiscreteBin, 1),
    ] {
        request.exclude_protocols = ProtocolMask::NONE.with(excluded);
        let before = erpc.telemetry().multicall_chunks_executed;
        let route = runtime
            .plan_and_route_with_candidate_hydration(candidate_page_plan(&request), false)
            .await
            .expect("hydrate and route a cold candidate")
            .route
            .expect("route");
        assert_eq!(route.best.legs.len(), 1);
        assert_eq!(route.best.legs[0].protocol_tag, expected);
        assert!(route.best.legs[0].expected_amount_out > U256::ZERO);
        let after = erpc.telemetry().multicall_chunks_executed;
        assert_eq!(after - before, min_rpc_batches);

        let replay = runtime
            .plan_and_route_with_candidate_hydration(candidate_page_plan(&request), true)
            .await
            .expect("route using cached pages")
            .route
            .expect("cached route");
        assert_eq!(route.best.legs, replay.best.legs);
        assert_eq!(erpc.telemetry().multicall_chunks_executed, after);
    }

    let published = store.active_snapshot(chain).expect("published snapshot");
    assert!(published.needs_route_pages(PoolId(0)));
    assert!(published.needs_route_pages(PoolId(1)));
    server.abort();
}

fn candidate_page_plan(route_request: &RouteRequest) -> PlanAndRouteRequest<'_> {
    PlanAndRouteRequest {
        input: PlanInput::Arena(hpm_flow::FlowDagArena::new()),
        planner_config: None,
        initial_diagnostics: Vec::new(),
        route_request: Some(route_request),
        pool_snapshot: None,
    }
}

fn candidate_page_rpc_response(
    header: SnapshotHeader,
    request: &serde_json::Value,
) -> serde_json::Value {
    use alloy_sol_types::{SolCall, SolValue};
    use hpm_rpc::multicall::{
        Result3, aggregate3Call, getBlockNumberCall, getCurrentBlockTimestampCall,
        getLastBlockHashCall,
    };
    use serde_json::json;

    let result = match request["method"].as_str() {
        Some("eth_getBlockByNumber") => json!({
            "number": format!("{:#x}", header.block_number),
            "hash": format!("{:#x}", header.block_hash),
            "parentHash": format!("{:#x}", header.parent_hash),
            "stateRoot": format!("{:#x}", header.state_root),
            "timestamp": format!("{:#x}", header.timestamp),
            "sha3Uncles": format!("{:#x}", B256::ZERO),
            "transactionsRoot": format!("{:#x}", B256::ZERO),
            "receiptsRoot": format!("{:#x}", B256::ZERO),
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "miner": format!("{:#x}", Address::ZERO),
            "mixHash": format!("{:#x}", B256::repeat_byte(0x77)),
            "nonce": "0x0000000000000000",
            "difficulty": "0x0",
            "gasLimit": "0x1c9c380",
            "gasUsed": "0x5208",
            "extraData": "0x",
            "transactions": [],
            "uncles": [],
            "baseFeePerGas": "0x3b9aca00",
        }),
        Some("eth_call") => {
            assert_eq!(
                request["params"][1]["blockHash"],
                json!(header.block_hash),
                "hydrate at the routing snapshot hash"
            );
            assert_eq!(
                request["params"][1]["requireCanonical"], true,
                "require a canonical page pin"
            );
            let data = &request["params"][0];
            let bytes: AlloyBytes =
                serde_json::from_value(data.get("input").unwrap_or_else(|| &data["data"]).clone())
                    .expect("multicall calldata");
            let calls = aggregate3Call::abi_decode(&bytes).expect("aggregate3 calldata");
            let responses = calls
                .calls
                .into_iter()
                .map(|call| {
                    let args = &call.callData[4..];
                    let result = match &call.callData[..4] {
                        selector if selector == getBlockNumberCall::SELECTOR => {
                            U256::from(header.block_number).abi_encode()
                        }
                        selector if selector == getCurrentBlockTimestampCall::SELECTOR => {
                            U256::from(header.timestamp).abi_encode()
                        }
                        selector if selector == getLastBlockHashCall::SELECTOR => {
                            header.parent_hash.abi_encode()
                        }
                        selector
                            if selector
                                == hpm_indexer::abi_ext::univ3_ext::getPopulatedTicksInWordCall::SELECTOR =>
                        {
                            let decoded = hpm_indexer::abi_ext::univ3_ext::getPopulatedTicksInWordCall::abi_decode(
                                &call.callData,
                            )
                            .expect("decode TickLens.getPopulatedTicksInWord");
                            assert_eq!(
                                call.target,
                                hpm_protocols::amm_registry::UNIV3_TICK_LENS_ETH_OP_ARB,
                                "TickLens call targets canonical Ethereum TickLens"
                            );
                            assert_eq!(
                                decoded.pool, POOL_ADDR,
                                "TickLens reads stay on the selected CLMM"
                            );
                            let populated = match decoded.tickBitmapIndex {
                                -1 => vec![hpm_indexer::abi_ext::univ3_ext::PopulatedTick {
                                    tick: alloy_primitives::Signed::<24, 1>::try_from(-10)
                                        .expect("valid int24 tick"),
                                    liquidityNet: 0,
                                    liquidityGross: 10_000,
                                }],
                                0 => vec![hpm_indexer::abi_ext::univ3_ext::PopulatedTick {
                                    tick: alloy_primitives::Signed::<24, 1>::try_from(10)
                                        .expect("valid int24 tick"),
                                    liquidityNet: 0,
                                    liquidityGross: 10_000,
                                }],
                                _ => Vec::new(),
                            };
                            hpm_indexer::abi_ext::univ3_ext::getPopulatedTicksInWordCall::abi_encode_returns(&populated)
                        }
                        selector if selector == &keccak256("tickBitmap(int16)")[..4] => {
                            assert_eq!(
                                call.target, POOL_ADDR,
                                "tick reads stay on the selected CLMM"
                            );
                            let word = i16::from_be_bytes([args[30], args[31]]);
                            let bitmap = match word {
                                -1 => U256::from(1u8) << 255usize,
                                0 => U256::from(2u8),
                                _ => U256::ZERO,
                            };
                            bitmap.abi_encode()
                        }
                        selector if selector == &keccak256("ticks(int24)")[..4] => {
                            assert_eq!(
                                call.target, POOL_ADDR,
                                "tick reads stay on the selected CLMM"
                            );
                            (
                                10_000u128,
                                0i128,
                                U256::ZERO,
                                U256::ZERO,
                                alloy_primitives::I256::ZERO,
                                U256::ZERO,
                                0u32,
                                true,
                            )
                                .abi_encode()
                        }
                        selector if selector == &keccak256("getBin(uint24)")[..4] => {
                            assert_eq!(
                                call.target, COINBASE,
                                "bin reads stay on the selected pair"
                            );
                            let id = u32::from_be_bytes([0, args[29], args[30], args[31]]);
                            let reserve = if id == 1 << 23 { 10u128.pow(24) } else { 0 };
                            (reserve, reserve).abi_encode()
                        }
                        _ => panic!("unexpected multicall {:?}", call.callData),
                    };
                    Result3 {
                        success: true,
                        returnData: AlloyBytes::from(result),
                    }
                })
                .collect();
            json!(AlloyBytes::from(aggregate3Call::abi_encode_returns(
                &responses
            )))
        }
        method => panic!("unexpected RPC method {method:?}"),
    };
    json!({"jsonrpc": "2.0", "id": request["id"], "result": result})
}

#[test]
fn concurrent_first_routes_and_retries_preserve_quotes_and_errors() {
    let header = mainnet_header();
    let base = AssetId::native(header.chain);
    let config = RuntimeConfig::strict_defaults(base).expect("runtime config");
    let runtime = HpmRuntime::new(config, load_workspace_registry());
    let snapshot = Arc::new(build_test_univ2_snapshot(header));
    let mut request = RouteRequest::single_swap(
        header.to_block_ref(),
        TokenDemand::simple(
            AssetId::erc20(header.chain, TOKEN_ADDR),
            AssetId::erc20(header.chain, TOKEN_B),
            U256::from(10u128.pow(18)),
            U256::ZERO,
        ),
        base,
        header.base_fee_per_gas,
    );
    request.budget = hpm_routing::SolveBudget::DETERMINISTIC;
    let mut mismatched = request.clone();
    mismatched.chain_id = Chain::Base.chain_id();
    let plan = |route| PlanAndRouteRequest {
        pool_snapshot: Some(Arc::clone(&snapshot)),
        ..candidate_page_plan(route)
    };
    let quote = || {
        runtime
            .plan_and_route(plan(&request))
            .expect("plan")
            .route
            .expect("route")
            .best
    };
    let check_error = || {
        assert!(matches!(
            runtime.plan_and_route(plan(&mismatched)),
            Err(RuntimeError::Routing(RoutingError::SnapshotMismatch { .. }))
        ));
    };

    let start = std::sync::Barrier::new(2);
    let first = thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            check_error();
        });
        start.wait();
        quote()
    });
    check_error();
    let replay = quote();
    assert_eq!(first.legs.len(), 1);
    assert_eq!(first.legs, replay.legs);
    assert_eq!(first.expected_gas_units, replay.expected_gas_units);
}

#[test]
fn compile_hcl_plan_and_route_uses_indexer_snapshot_without_self_approving() {
    let registry = load_workspace_registry();
    let base_currency = AssetId::native(Chain::EthereumMainnet);
    let config = RuntimeConfig::strict_defaults(base_currency).expect("default config");

    let store = Arc::new(IndexerStore::open_in_memory().expect("open indexer store"));
    let header = mainnet_header();
    let snap = build_test_univ2_snapshot(header);
    let _ = store
        .set_active_snapshot_in_memory(Chain::EthereumMainnet, snap)
        .expect("publish active snapshot");

    let runtime = HpmRuntime::new(config, registry).with_indexer_store(store);

    let weth_entry = runtime
        .registry()
        .get_by_id(&hpm_domain::ContractId::new("weth_eth").expect("weth_eth id"))
        .expect("weth_eth in manifest");
    let hcl_source = format!(
        r#"
workspace "runtime_proof" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.eth
}}

asset "eth" {{
  chain    = "mainnet"
  native   = true
  decimals = 18
}}

asset "weth" {{
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
}}

contract "weth9" {{
  chain         = "mainnet"
  address       = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  verified_hash = "keccak256:{}"
  registry_ref  = "weth_eth"
}}

position "wrap_eth" {{
  chain            = "mainnet"
  owner            = "0x1111111111111111111111111111111111111111"
  protocol         = "weth"
  base_currency    = asset.eth
  layer_kind       = "base_asset"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth
}}

deposit "wrap_deposit" {{
  position     = position.wrap_eth
  mode         = "create"
  assets       = {{ (asset.eth) = units("1.0", asset.eth) }}
  slippage_bps = bps(25)
}}
"#,
        weth_entry.codehash
    );

    let compiled = runtime
        .compile_hcl(
            "wrap.hcl",
            &hcl_source,
            &CompileOptions {
                mode: CompileMode::Plan,
                ..CompileOptions::default()
            },
        )
        .expect("compile valid HCL program");
    assert!(
        !compiled.program_id.0.is_zero(),
        "program_id must be non-zero"
    );

    let route_req = RouteRequest {
        chain_id: Chain::EthereumMainnet.chain_id(),
        snapshot_block: header.to_block_ref(),
        demands: smallvec_demand(TokenDemand::simple(
            AssetId::erc20(Chain::EthereumMainnet, TOKEN_ADDR),
            AssetId::erc20(Chain::EthereumMainnet, TOKEN_B),
            U256::from(1_000_000_000_000_000_000u128),
            U256::from(900_000_000_000_000_000u128),
        )),
        base_currency,
        max_hops: 2,
        max_splits: 2,
        max_slippage_bps: 100,
        gas_price_wei: 1_000_000_000,
        l1_base_fee_wei: None,
        exclude_protocols: ProtocolMask::NONE,
        exclude_protocol_ids: hpm_domain::ProtocolIdMask::NONE,
        budget: hpm_routing::SolveBudget::WallClock { ms: 500 },
        top_m_candidates: 2,
        filter_flags: SubgraphFilterFlags::DEFAULT_ROUTING,
        netting: hpm_routing::NettingMode::RouterCow,
        allowed_pools: None,
        path_families: hpm_routing::PathFamilies::Mixed,
    };

    let planned = runtime
        .plan_and_route(PlanAndRouteRequest {
            input: PlanInput::Compiled {
                program: &compiled,
                default_target: Some(ExecutionTarget::Multicall3),
                default_sender: SENDER,
                default_executor: MULTICALL3,
            },
            planner_config: None,
            initial_diagnostics: Vec::new(),
            route_request: Some(&route_req),
            pool_snapshot: None,
        })
        .expect("plan_and_route succeeds");

    assert!(
        !planned.plan.response.can_approve,
        "planned DAG with active bundle MUST NOT self-approve prior to simulation"
    );
    let route = planned
        .route
        .expect("route result populated from IndexerStore");
    assert!(
        !route.finalists.is_empty(),
        "convex router should return at least 1 valid finalist"
    );
    assert!(
        route.best.position_allocations[0].allocated_amount_out
            >= U256::from(900_000_000_000_000_000u128),
        "replayed UniV2 quote must exceed slippage floor"
    );
}

#[test]
fn lower_and_simulate_enforces_guard_accounting_and_never_self_approves() {
    let registry = load_workspace_registry();
    let base_currency = AssetId::native(Chain::EthereumMainnet);
    let mut config = RuntimeConfig::strict_defaults(base_currency).expect("default config");
    config.mandate.max_slippage_bps = Bps::new(500).expect("500 bps");
    config.lowering_policy.erc20_return_policy =
        SafeErc20ReturnPolicy::RecordManifestForPostVerification;

    let runtime = HpmRuntime::new(config.clone(), registry);
    let header = mainnet_header();

    let (mc3_bytes, erc20_bytes) = minimal_multicall3_and_mintable_erc20();
    let guard_bytes = HPM_POST_CONDITION_GUARD_RUNTIME_CODE.to_vec();
    assert_eq!(
        keccak256(&guard_bytes),
        CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
        "guard runtime bytecode must match canonical codehash"
    );
    let mc3_hash = keccak256(&mc3_bytes);
    let erc20_hash = keccak256(&erc20_bytes);

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_eoa(COINBASE, U256::ZERO, 0);
    let _ = snap.insert_contract(MULTICALL3, &mc3_bytes, U256::ZERO, 1);
    let _ = snap.insert_contract(TOKEN_ADDR, &erc20_bytes, U256::ZERO, 1);
    let _ = snap.insert_contract(GUARD_ADDR, &guard_bytes, U256::ZERO, 1);
    let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));

    let mint_amount = U256::from(1_000_000_000_000_000_000u128);
    // MockERC20 `setBalance(address,uint256)` selector = `0xe30443bc`.
    let set_balance_selector: [u8; 4] = [0xe3, 0x04, 0x43, 0xbc];
    let guard_bundle = PostConditionBundle {
        deadline: U256::from(header.timestamp + 600),
        codeChecks: vec![CodehashCheck {
            target: TOKEN_ADDR,
            expectedHash: erc20_hash,
        }],
        balanceFloors: vec![BalanceFloorCheck {
            token: TOKEN_ADDR,
            account: SENDER,
            minPostBal: mint_amount,
        }],
        ..PostConditionBundle::default()
    };

    let mut verified_codehashes = BTreeMap::new();
    verified_codehashes.insert(MULTICALL3, mc3_hash);
    verified_codehashes.insert(TOKEN_ADDR, erc20_hash);
    verified_codehashes.insert(GUARD_ADDR, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH);

    let sealed_code_pins = vec![
        SealedCodePin {
            address: MULTICALL3,
            expected_runtime_codehash: mc3_hash,
            invoked_selectors: Vec::new(),
            proxy: SealedProxyExpectation::None,
        },
        SealedCodePin {
            address: TOKEN_ADDR,
            expected_runtime_codehash: erc20_hash,
            invoked_selectors: vec![set_balance_selector],
            proxy: SealedProxyExpectation::None,
        },
        SealedCodePin {
            address: GUARD_ADDR,
            expected_runtime_codehash: CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            invoked_selectors: Vec::new(),
            proxy: SealedProxyExpectation::None,
        },
    ];

    // Compile a minimal HCL plan so we have a matching FlowPlanOutput + program_id.
    let weth_entry = runtime
        .registry()
        .get_by_id(&hpm_domain::ContractId::new("weth_eth").expect("weth_eth id"))
        .expect("weth_eth in manifest");
    let hcl = format!(
        r#"
workspace "runtime_sim" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.eth
}}
asset "eth" {{
  chain    = "mainnet"
  native   = true
  decimals = 18
}}
asset "weth" {{
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
}}
contract "weth9" {{
  chain         = "mainnet"
  address       = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  verified_hash = "keccak256:{}"
  registry_ref  = "weth_eth"
}}
position "p" {{
  chain            = "mainnet"
  owner            = "0x1111111111111111111111111111111111111111"
  protocol         = "weth"
  base_currency    = asset.eth
  layer_kind       = "base_asset"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth
}}
deposit "enter_p" {{
  position     = position.p
  mode         = "create"
  assets       = {{ (asset.eth) = units("1.0", asset.eth) }}
  slippage_bps = bps(25)
}}
"#,
        weth_entry.codehash
    );
    let compiled = runtime
        .compile_hcl("p.hcl", &hcl, &CompileOptions::default())
        .expect("compile hcl");
    let mut planner_cfg = FlowPlannerConfig::new(base_currency);
    planner_cfg.observed_balances.insert(
        (Chain::EthereumMainnet, SENDER, base_currency),
        10_000_000_000_000_000_000u128,
    );
    let mut planned = runtime
        .plan_and_route(PlanAndRouteRequest {
            input: PlanInput::Compiled {
                program: &compiled,
                default_target: Some(ExecutionTarget::Multicall3),
                default_sender: SENDER,
                default_executor: MULTICALL3,
            },
            planner_config: Some(planner_cfg),
            initial_diagnostics: Vec::new(),
            route_request: None,
            pool_snapshot: None,
        })
        .expect("plan");
    let bundle_id = planned.plan.response.dag.atomic_bundles[0].bundle_id;

    let lowering_req = LoweringRequest {
        bundle_id,
        program_id: planned.plan.program_id,
        wave: 0,
        required_boundaries: Vec::new(),
        chain: Chain::EthereumMainnet,
        target: ExecutionTarget::Multicall3,
        sender: SENDER,
        executor: MULTICALL3,
        target_address: MULTICALL3,
        native_value: U256::ZERO,
        nonce: 0,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 500_000,
        block_ref: header.to_block_ref(),
        verified_codehashes,
        verified_impl_codehashes: BTreeMap::new(),
        sealed_code_pins,
        mandate_hash: config.mandate.canonical_hash(),
        expires_at_unix_secs: header.timestamp + 600,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls: vec![LoweringCall {
            target: TOKEN_ADDR,
            selector: Some(set_balance_selector),
            raw_calldata_override: None,
            call_kind: CallKind::Call,
            native_value: U256::ZERO,
            args: vec![
                CallArg::pinned_address(SENDER, CallArgRole::Recipient),
                CallArg::u256(
                    mint_amount,
                    CallArgRole::BoundedAmount,
                    ArgMutability::Pinned,
                ),
            ],
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        }],
        post_condition_guard: Some(build_post_condition_guard_spec(GUARD_ADDR, &guard_bundle)),
        makina: None,
    };

    // Build a ClaimGraph with a held root to verify deduplicated NAV accounting integration.
    let mut claim_graph = ClaimGraph::new(base_currency);
    let root = CustodyRootKey {
        chain: Chain::EthereumMainnet,
        owner: SENDER,
        protocol: ProtocolId::Weth,
        receipt_asset: AssetId::erc20(Chain::EthereumMainnet, TOKEN_ADDR),
        token_id: None,
    };
    let _ = claim_graph
        .upsert_claim(OwnershipClaim {
            root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: mint_amount,
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: mint_amount,
            realizable_value_base: mint_amount,
        })
        .expect("insert claim");
    claim_graph
        .add_attribution(ClaimAttribution {
            root,
            position_id: PositionId::new("p").expect("position id"),
            branch_tag: String::from("primary"),
            quantity: mint_amount,
            branch_mode: CustodyNodeMode::Held,
        })
        .expect("add attribution");

    let mut asset_prices = BTreeMap::new();
    asset_prices.insert(base_currency, AssetBasePrice::one());
    asset_prices.insert(
        AssetId::erc20(Chain::EthereumMainnet, TOKEN_ADDR),
        AssetBasePrice::one(),
    );

    let unwind_input = UnwindValuationInput::Executable {
        net_realizable_base: mint_amount,
        joint_realizable_base: None,
        exit_capacity_cap_base: None,
        slippage_base: U256::ZERO,
        protocol_exit_fees_base: U256::ZERO,
        gas_cost_base: U256::ZERO,
    };

    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(SENDER);
    allowed_recipients.insert(TOKEN_ADDR);

    let out = runtime
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &lowering_req,
            lowering_policy: None,
            backend,
            sim_context: SimulationContextInput {
                plan_id: planned.plan.response.plan_id,
                header,
                block_mode: SimulationBlockMode::HistoricalReplay,
                beneficiary: COINBASE,
                prevrandao: header.prevrandao.expect("prevrandao"),
                base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
                mandate: config.mandate.clone(),
                base_currency: Some(base_currency),
                postcondition_enforcement: Some(
                    PostConditionEnforcement::MandatoryForStateChanging,
                ),
                registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
                contract_checks: Vec::new(),
                tracked_balances: vec![TrackedBalanceQuery {
                    account: SENDER,
                    token: TOKEN_ADDR,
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
                max_call_frames: None,
            },
            accounting: Some(AccountingEvaluationInput {
                mark_input: Known::Known(mint_amount),
                unwind_input: &unwind_input,
                policy: DualValuationPolicy::standard(Bps::new(150).expect("bps"), 0),
                claim_graph: Some(&claim_graph),
            }),
            plan_output: Some(&mut planned.plan),
            expected_approval_digest: None,
            now_unix_secs: header.timestamp + 10,
        })
        .expect("lower_and_simulate succeeds");

    assert!(
        out.simulation.report.success,
        "REVM sim should succeed; alerts={:?} revert={:?}",
        out.simulation.report.risk_alerts, out.simulation.report.revert_reason
    );
    let cert = out
        .simulation
        .report
        .certificate
        .as_ref()
        .expect("certified simulation must issue SimulationCertificate");
    assert!(
        !out.approval_eligible && !planned.plan.response.can_approve,
        "MUST NEVER self-approve when expected_approval_digest is None"
    );
    let nav = out.nav_summary.expect("ClaimGraph NAV summary populated");
    assert_eq!(nav.net_mark_base, mint_amount);
    assert_eq!(nav.held_root_count, 1);

    // Now supply the independently computed approval digest externally and bind eligibility.
    let external_digest = out.simulation.report.approval_digest;
    let eligible = HpmRuntime::bind_plan_approval_eligibility(
        &mut planned.plan,
        &[VerifiedBundleAttestation {
            lowered_bundle: &out.sealed.bundle,
            expected_approval_digest: external_digest,
            certificate: cert,
        }],
        header.timestamp + 10,
    );
    assert!(
        eligible && planned.plan.response.can_approve,
        "explicit external attestation must enable can_approve; bundles={:?} sims={:?} diags={:?} alerts={:?} prog_plan={:?} prog_lb={:?}",
        planned.plan.response.dag.atomic_bundles,
        planned.plan.response.simulations,
        planned.plan.response.diagnostics,
        out.simulation.report.risk_alerts,
        planned.plan.program_id,
        out.sealed.bundle.program_id,
    );

    // Exercise execute_approved fail-closed rejections (no network calls occur because gates fail first!).
    let tmp = TempDir::new().expect("tempdir");
    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        Chain::EthereumMainnet,
        Url::parse("http://127.0.0.1:18545").expect("loopback url"),
    );
    let erpc = ErpcClient::new(
        ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("erpc config"),
    )
    .expect("erpc client");
    let journal = ExecutionJournal::open(tmp.path().join("exec.redb")).expect("open journal");
    let broadcaster = Arc::new(
        Broadcaster::with_clock(
            erpc,
            journal,
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(header.timestamp + 10))),
        )
        .expect("broadcaster"),
    );
    let exec_runtime =
        HpmRuntime::new(config, load_workspace_registry()).with_broadcaster(broadcaster);
    let signer = ExecutionSigner::LocalPrivateKey(
        LocalPrivateKeySigner::random_ephemeral().expect("ephemeral signer"),
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    // 1. DryRunPreview rejected fail-closed.
    let dry_res = rt.block_on(exec_runtime.execute_approved(ExecuteApprovedRequest {
        bundle: &out.sealed.bundle,
        certificate: Some(cert),
        simulation: Some(&out.simulation),
        grant: ApprovalGrant {
            execution_id: out.sealed.execution_id,
            expected_approval_digest: external_digest,
            now_unix_secs: header.timestamp + 10,
            mode: ExecutionMode::DryRunPreview,
        },
        signing: ExecutionSigningInput::Signer(&signer),
    }));
    assert!(dry_res.is_err(), "DryRunPreview must fail closed");

    // 2. 1-byte tampered bundle rejected before touching broadcaster/signer.
    let mut tampered = out.sealed.bundle.clone();
    tampered.gas_limit += 1;
    let tamper_res = rt.block_on(exec_runtime.execute_approved(ExecuteApprovedRequest {
        bundle: &tampered,
        certificate: Some(cert),
        simulation: Some(&out.simulation),
        grant: ApprovalGrant {
            execution_id: out.sealed.execution_id,
            expected_approval_digest: external_digest,
            now_unix_secs: header.timestamp + 10,
            mode: ExecutionMode::LiveBroadcast,
        },
        signing: ExecutionSigningInput::Signer(&signer),
    }));
    assert!(
        matches!(tamper_res, Err(RuntimeError::ApprovalRejected { .. })),
        "1-byte tampered bundle must fail closed with ApprovalRejected, got {tamper_res:?}"
    );

    // 3. Expired certificate rejected fail-closed.
    let expired_res = rt.block_on(exec_runtime.execute_approved(ExecuteApprovedRequest {
        bundle: &out.sealed.bundle,
        certificate: Some(cert),
        simulation: Some(&out.simulation),
        grant: ApprovalGrant {
            execution_id: out.sealed.execution_id,
            expected_approval_digest: external_digest,
            now_unix_secs: header.timestamp + 601,
            mode: ExecutionMode::LiveBroadcast,
        },
        signing: ExecutionSigningInput::Signer(&signer),
    }));
    assert!(expired_res.is_err(), "expired certificate must fail closed");

    // 4. R2-B2: Tampered SimulationReport `token_deltas` MUST fail cryptographic verification!
    let mut tampered_report = out.simulation.report.clone();
    tampered_report.token_deltas[0].delta_raw_signed = String::from("-1");
    assert!(
        hpm_sim::verify_report_matches_certificate(
            &tampered_report,
            cert,
            &out.simulation.outcome_evidence,
        )
        .is_err(),
        "R2-B2: 1-wei tampered SimulationReport token_deltas must fail closed"
    );
}

#[test]
fn advance_cross_chain_saga_enforces_fc07_fresh_snapshot_resim_and_reapproval() {
    let saga_store = Arc::new(CrossChainSagaStore::open_in_memory().expect("open saga store"));

    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        Chain::Base,
        Url::parse("http://127.0.0.1:18546").expect("loopback url"),
    );
    let erpc = Arc::new(
        ErpcClient::new(
            ErpcConfig::from_endpoints(
                endpoints,
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .expect("erpc config"),
        )
        .expect("erpc client"),
    );

    let base_currency = AssetId::native(Chain::Base);
    let mut config = RuntimeConfig::strict_defaults(base_currency).expect("default config");
    config.mandate.max_slippage_bps = Bps::new(500).expect("500 bps");
    config.lowering_policy.erc20_return_policy =
        SafeErc20ReturnPolicy::RecordManifestForPostVerification;
    let runtime = HpmRuntime::new(config.clone(), load_workspace_registry())
        .with_erpc(erpc)
        .with_saga_store(Arc::clone(&saga_store));

    let saga_id = B256::repeat_byte(0xA1);
    let competing_saga_id = B256::repeat_byte(0xA2);
    let boundary_id = BoundaryId(7);
    let delivered = U256::from(1_000_000_000_000_000_000u128);
    let arrived_block: u64 = 50_000;
    let arrival_hdr = base_header(arrived_block, 0xB1);
    let spoke_pool = address!("0x09aea4b2242abC8bb4BB78D537A67a245A7bEC64");
    let dst_asset = AssetId::erc20(Chain::Base, TOKEN_ADDR);
    let source_bridge_id = SourceBridgeCorrelationId::AcrossDepositId(U256::from(42u64));

    for sid in [saga_id, competing_saga_id] {
        let _ = saga_store
            .create_saga(CreateSagaRequest {
                saga_id: sid,
                boundary_id,
                protocol: BridgeProtocol::AcrossV3,
                strategy: AsyncExecutionStrategy::ParallelPreAsync,
                src_chain: Chain::EthereumMainnet,
                dst_chain: Chain::Base,
                sender: SENDER,
                recipient: SENDER,
                expected_src_emitter: SRC_SPOKE_POOL,
                expected_dst_asset: dst_asset,
                expected_dst_emitter: spoke_pool,
                expected_source_bridge_id: Some(source_bridge_id),
                amount_in: delivered,
                min_amount_out: delivered,
                fill_deadline_unix_secs: arrival_hdr.timestamp + 3_600,
                sla_timeout_unix_secs: arrival_hdr.timestamp + 7_200,
                now_unix_secs: arrival_hdr.timestamp,
            })
            .expect("create saga");
        let _ = saga_store
            .record_source_broadcasted(
                sid,
                SourceBroadcastRecord {
                    source_exec_id: ExecutionId(B256::repeat_byte(0x55)),
                    approval_expires_at_unix_secs: arrival_hdr.timestamp + 600,
                    source_nonce_lease_digest: B256::repeat_byte(0x56),
                    source_tx_hash: B256::repeat_byte(0x57),
                    now_unix_secs: arrival_hdr.timestamp + 1,
                },
            )
            .expect("record broadcast");
        confirm_across_source_via_mock_rpc(
            &saga_store,
            sid,
            42,
            TOKEN_ADDR,
            delivered,
            25_000_000,
            B256::repeat_byte(0x58),
            arrival_hdr.timestamp + 2,
        );
    }

    let arrival = verify_across_arrival_via_mock_rpc(
        Chain::EthereumMainnet,
        Chain::Base,
        spoke_pool,
        42,
        dst_asset,
        SENDER,
        delivered,
        arrival_hdr,
        B256::repeat_byte(0x92),
    );

    // Atomic global CAS: saga_id wins, competing_saga_id is superseded!
    let cas1 = saga_store
        .finalize_and_reserve_credit(saga_id, &arrival, arrival_hdr.timestamp + 10)
        .expect("winner CAS");
    assert!(matches!(cas1, ReservationCasOutcome::Reserved(_)));
    let cas2 = saga_store
        .finalize_and_reserve_credit(competing_saga_id, &arrival, arrival_hdr.timestamp + 11)
        .expect("competing CAS");
    assert!(matches!(
        cas2,
        ReservationCasOutcome::SupersededBy { winner_saga_id } if winner_saga_id == saga_id
    ));

    let dummy_arrival_req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset: AssetId::erc20(Chain::Base, TOKEN_ADDR),
        recipient: SENDER,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::AcrossV3 {
            spoke_pool: POOL_ADDR,
            deposit_id: U256::from(1u64),
        },
    };
    let dummy_window = ArrivalScanWindow {
        from_block: arrived_block,
        to_block: arrived_block + 10,
        policy: ConfirmationPolicy::Finalized,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    // Step A: Without fresh resim/reapproval, advance_cross_chain_saga pauses at CreditReservedRequiresFreshResim.
    let step_a = rt
        .block_on(runtime.advance_cross_chain_saga(AdvanceSagaRequest {
            saga_id,
            arrival_request: dummy_arrival_req,
            scan_window: dummy_window,
            now_unix_secs: arrival_hdr.timestamp + 12,
            post_async_resim: None,
        }))
        .expect("step A");
    assert!(matches!(
        step_a,
        SagaAdvanceOutcome::CreditReservedRequiresFreshResim { .. }
    ));

    // Prepare a real Base Wave-1 destination bundle with HpmPostConditionGuard.
    let (mc3_bytes, erc20_bytes) = minimal_multicall3_and_mintable_erc20();
    let guard_bytes = HPM_POST_CONDITION_GUARD_RUNTIME_CODE.to_vec();
    let mc3_hash = keccak256(&mc3_bytes);
    let erc20_hash = keccak256(&erc20_bytes);
    let set_balance_selector: [u8; 4] = [0xe3, 0x04, 0x43, 0xbc];

    let build_wave1_inputs = |hdr: SnapshotHeader, wave: u16, boundaries: Vec<BoundaryId>| {
        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(SENDER, U256::from(100_000_000_000_000_000_000u128), 0);
        snap.insert_eoa(COINBASE, U256::ZERO, 0);
        let _ = snap.insert_contract(MULTICALL3, &mc3_bytes, U256::ZERO, 1);
        let _ = snap.insert_contract(TOKEN_ADDR, &erc20_bytes, U256::ZERO, 1);
        let _ = snap.insert_contract(GUARD_ADDR, &guard_bytes, U256::ZERO, 1);
        let mut slot_key = [0u8; 64];
        slot_key[12..32].copy_from_slice(SENDER.as_slice());
        let sender_bal_slot = U256::from_be_bytes(keccak256(slot_key).0);
        snap.insert_storage(TOKEN_ADDR, sender_bal_slot, delivered * U256::from(2u64));

        let guard_bundle = PostConditionBundle {
            deadline: U256::from(hdr.timestamp + 600),
            codeChecks: vec![CodehashCheck {
                target: TOKEN_ADDR,
                expectedHash: erc20_hash,
            }],
            balanceFloors: vec![BalanceFloorCheck {
                token: TOKEN_ADDR,
                account: SENDER,
                minPostBal: delivered,
            }],
            ..PostConditionBundle::default()
        };

        let mut verified_codehashes = BTreeMap::new();
        verified_codehashes.insert(MULTICALL3, mc3_hash);
        verified_codehashes.insert(TOKEN_ADDR, erc20_hash);
        verified_codehashes.insert(GUARD_ADDR, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH);

        let lowering_req = LoweringRequest {
            bundle_id: 2,
            program_id: hpm_domain::ProgramId(B256::repeat_byte(0xDD)),
            wave,
            required_boundaries: boundaries,
            chain: Chain::Base,
            target: ExecutionTarget::Multicall3,
            sender: SENDER,
            executor: MULTICALL3,
            target_address: MULTICALL3,
            native_value: U256::ZERO,
            nonce: 0,
            max_fee_per_gas: 10_000_000,
            max_priority_fee_per_gas: 1_000_000,
            gas_limit: 500_000,
            block_ref: hdr.to_block_ref(),
            verified_codehashes,
            verified_impl_codehashes: BTreeMap::new(),
            sealed_code_pins: vec![
                SealedCodePin {
                    address: MULTICALL3,
                    expected_runtime_codehash: mc3_hash,
                    invoked_selectors: Vec::new(),
                    proxy: SealedProxyExpectation::None,
                },
                SealedCodePin {
                    address: TOKEN_ADDR,
                    expected_runtime_codehash: erc20_hash,
                    invoked_selectors: vec![set_balance_selector],
                    proxy: SealedProxyExpectation::None,
                },
                SealedCodePin {
                    address: GUARD_ADDR,
                    expected_runtime_codehash: CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
                    invoked_selectors: Vec::new(),
                    proxy: SealedProxyExpectation::None,
                },
            ],
            mandate_hash: config.mandate.canonical_hash(),
            expires_at_unix_secs: hdr.timestamp + 600,
            atomicity: AtomicityRequirement::AtomicSingleTx,
            calls: vec![LoweringCall {
                target: TOKEN_ADDR,
                selector: Some(set_balance_selector),
                raw_calldata_override: None,
                call_kind: CallKind::Call,
                native_value: U256::ZERO,
                args: vec![
                    CallArg::pinned_address(SENDER, CallArgRole::Recipient),
                    CallArg::u256(delivered, CallArgRole::BoundedAmount, ArgMutability::Pinned),
                ],
                return_mode: ReturnCaptureMode::Discard,
                caller_context: CallerContextRequirement::ContextAgnostic,
                failure_mode: CallFailureMode::MustSucceed,
            }],
            post_condition_guard: Some(build_post_condition_guard_spec(GUARD_ADDR, &guard_bundle)),
            makina: None,
        };

        let mut asset_prices = BTreeMap::new();
        asset_prices.insert(base_currency, AssetBasePrice::one());
        asset_prices.insert(
            AssetId::erc20(Chain::Base, TOKEN_ADDR),
            AssetBasePrice::one(),
        );
        let mut allowed_recipients = BTreeSet::new();
        allowed_recipients.insert(SENDER);
        allowed_recipients.insert(TOKEN_ADDR);

        let sim_ctx = SimulationContextInput {
            plan_id: hpm_domain::PlanId(B256::repeat_byte(0xEE)),
            header: hdr,
            block_mode: SimulationBlockMode::HistoricalReplay,
            beneficiary: COINBASE,
            prevrandao: hdr.prevrandao.expect("prevrandao"),
            base_l1_fee_config: BaseL1FeeConfig::realistic_offline_post_jovian(hdr.block_number),
            mandate: config.mandate.clone(),
            base_currency: Some(base_currency),
            postcondition_enforcement: Some(PostConditionEnforcement::MandatoryForStateChanging),
            registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
            contract_checks: Vec::new(),
            tracked_balances: vec![TrackedBalanceQuery {
                account: SENDER,
                token: TOKEN_ADDR,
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
            max_call_frames: None,
        };
        (
            lowering_req,
            SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
                snap,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
            sim_ctx,
        )
    };

    // Step B: Stale pre-arrival snapshot (block < arrived_block) MUST be rejected by FC-07!
    let stale_hdr = base_header(arrived_block - 1, 0xB0);
    let (stale_req, stale_db, stale_ctx) = build_wave1_inputs(stale_hdr, 1, vec![boundary_id]);
    let stale_outcome = rt.block_on(runtime.advance_cross_chain_saga(AdvanceSagaRequest {
        saga_id,
        arrival_request: dummy_arrival_req,
        scan_window: dummy_window,
        now_unix_secs: arrival_hdr.timestamp + 15,
        post_async_resim: Some(PostAsyncResimAndApproval {
            lowering_request: &stale_req,
            lowering_policy: None,
            backend: stale_db,
            sim_context: stale_ctx,
            accounting: None,
            reapproval: PostAsyncReapproval {
                expected_approval_digest: B256::repeat_byte(0x01),
                approved_spend_amount: delivered,
                expires_at_unix_secs: stale_hdr.timestamp + 600,
                now_unix_secs: arrival_hdr.timestamp + 15,
            },
        }),
    }));
    assert!(
        matches!(
            stale_outcome,
            Err(RuntimeError::PostAsyncReapprovalRequired { .. })
        ),
        "stale pre-arrival destination snapshot MUST fail closed, got {stale_outcome:?}"
    );

    // Step B2: Same-height forked/orphan destination block (block_number == arrived_block,
    // mismatched block_hash) MUST be rejected by FC-07 for BOTH sim_context.header AND
    // lowering_request.block_ref!
    let forked_hdr = base_header(arrived_block, 0xFF);
    assert_ne!(forked_hdr.block_hash, arrival_hdr.block_hash);
    let (forked_req, forked_db, forked_ctx) = build_wave1_inputs(forked_hdr, 1, vec![boundary_id]);
    let forked_outcome = rt.block_on(runtime.advance_cross_chain_saga(AdvanceSagaRequest {
        saga_id,
        arrival_request: dummy_arrival_req,
        scan_window: dummy_window,
        now_unix_secs: arrival_hdr.timestamp + 15,
        post_async_resim: Some(PostAsyncResimAndApproval {
            lowering_request: &forked_req,
            lowering_policy: None,
            backend: forked_db,
            sim_context: forked_ctx,
            accounting: None,
            reapproval: PostAsyncReapproval {
                expected_approval_digest: B256::repeat_byte(0x01),
                approved_spend_amount: delivered,
                expires_at_unix_secs: forked_hdr.timestamp + 600,
                now_unix_secs: arrival_hdr.timestamp + 15,
            },
        }),
    }));
    assert!(
        matches!(
            forked_outcome,
            Err(RuntimeError::PostAsyncReapprovalRequired { .. })
        ),
        "same-height forked header MUST fail closed, got {forked_outcome:?}"
    );

    // Also test canonical sim_context.header paired with a forked lowering_request.block_ref at
    // arrival height.
    let (mut mixed_fork_req, mixed_fork_db, mixed_fork_ctx) =
        build_wave1_inputs(arrival_hdr, 1, vec![boundary_id]);
    mixed_fork_req.block_ref.hash = B256::repeat_byte(0xFE);
    let mixed_fork_outcome = rt.block_on(runtime.advance_cross_chain_saga(AdvanceSagaRequest {
        saga_id,
        arrival_request: dummy_arrival_req,
        scan_window: dummy_window,
        now_unix_secs: arrival_hdr.timestamp + 15,
        post_async_resim: Some(PostAsyncResimAndApproval {
            lowering_request: &mixed_fork_req,
            lowering_policy: None,
            backend: mixed_fork_db,
            sim_context: mixed_fork_ctx,
            accounting: None,
            reapproval: PostAsyncReapproval {
                expected_approval_digest: B256::repeat_byte(0x01),
                approved_spend_amount: delivered,
                expires_at_unix_secs: arrival_hdr.timestamp + 600,
                now_unix_secs: arrival_hdr.timestamp + 15,
            },
        }),
    }));
    assert!(
        matches!(
            mixed_fork_outcome,
            Err(RuntimeError::PostAsyncReapprovalRequired { .. })
        ),
        "same-height forked lowering block_ref MUST fail closed, got {mixed_fork_outcome:?}"
    );

    // Step C: Fresh post-arrival destination snapshot + fresh REVM simulation + explicit re-approval!
    let fresh_hdr = base_header(arrived_block + 5, 0xB5);
    let (fresh_req, preview_db, preview_ctx) = build_wave1_inputs(fresh_hdr, 1, vec![boundary_id]);
    // Operator reviews fresh local REVM simulation first to obtain the exact approval_digest.
    let preview = runtime
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &fresh_req,
            lowering_policy: None,
            backend: preview_db,
            sim_context: preview_ctx,
            accounting: None,
            plan_output: None,
            expected_approval_digest: None,
            now_unix_secs: fresh_hdr.timestamp + 5,
        })
        .expect("fresh preview sim");
    assert!(
        preview.simulation.report.certificate.is_some(),
        "preview sim must certify: success={} alerts={:?} revert={:?}",
        preview.simulation.report.success,
        preview.simulation.report.risk_alerts,
        preview.simulation.report.revert_reason
    );
    let operator_approved_digest = preview.simulation.report.approval_digest;

    let (fresh_req2, fresh_db2, fresh_ctx2) = build_wave1_inputs(fresh_hdr, 1, vec![boundary_id]);
    let approved = rt
        .block_on(runtime.advance_cross_chain_saga(AdvanceSagaRequest {
            saga_id,
            arrival_request: dummy_arrival_req,
            scan_window: dummy_window,
            now_unix_secs: fresh_hdr.timestamp + 10,
            post_async_resim: Some(PostAsyncResimAndApproval {
                lowering_request: &fresh_req2,
                lowering_policy: None,
                backend: fresh_db2,
                sim_context: fresh_ctx2,
                accounting: None,
                reapproval: PostAsyncReapproval {
                    expected_approval_digest: operator_approved_digest,
                    approved_spend_amount: delivered,
                    expires_at_unix_secs: fresh_hdr.timestamp + 600,
                    now_unix_secs: fresh_hdr.timestamp + 10,
                },
            }),
        }))
        .expect("fresh resim + explicit reapproval succeeds");

    let SagaAdvanceOutcome::PostAsyncApproved {
        saga,
        proof_envelope: _,
        lowered_and_simulated,
    } = approved
    else {
        panic!("expected PostAsyncApproved, got {approved:?}");
    };
    assert_eq!(saga.state, SagaState::PostAsyncApproved);

    // R3-B2: Verify CrossChainSagaStore mints an exclusive linear BoundarySubmissionClaim ONLY
    // from a sealed hpm-sim CertifiedWaveSpendAttestation, rejects concurrent double acquisition,
    // and consumes the owned linear handle on release!
    let attestation = lowered_and_simulated
        .simulation
        .certify_wave_spend_for_recipient(&lowered_and_simulated.sealed.bundle, dst_asset, SENDER)
        .expect("mint sealed CertifiedWaveSpendAttestation");
    assert_eq!(attestation.attested_custody_account(), SENDER);
    assert_eq!(attestation.certified_debit_amount(), delivered);
    let claim = saga_store
        .acquire_submission_claim(boundary_id, &attestation, fresh_hdr.timestamp + 15)
        .expect("acquire exclusive linear submission claim");
    assert!(
        saga_store
            .acquire_submission_claim(boundary_id, &attestation, fresh_hdr.timestamp + 15)
            .is_err(),
        "R3-B2: concurrent second claim acquisition MUST fail closed while first claim is live"
    );
    let _active = saga_store
        .verify_active_submission_claim(
            claim.claim_id(),
            saga_id,
            boundary_id,
            lowered_and_simulated.sealed.execution_id,
            fresh_hdr.timestamp + 15,
        )
        .expect("live submission claim verifies");
    saga_store
        .release_submission_claim(claim)
        .expect("consume and release linear submission claim");

    // R2-M1 / M2: Settlement MUST fail closed when no broadcaster / verified onchain receipt exists
    // (real confirmed Anvil receipt settlement is verified end-to-end in hpm-fork-proofs!).
    let unverified_settle = rt.block_on(runtime.commit_post_async_settlement(
        saga_id,
        lowered_and_simulated.sealed.execution_id,
        fresh_hdr.timestamp + 20,
    ));
    assert!(
        matches!(
            unverified_settle,
            Err(RuntimeError::MissingComponent("broadcaster"))
        ),
        "R2-M1: settlement without verified broadcaster/journal MUST fail closed, got {unverified_settle:?}"
    );
}

#[test]
fn execute_approved_releases_unpersisted_claim_on_already_journaled_retry() {
    let local_signer = LocalPrivateKeySigner::random_ephemeral().expect("ephemeral signer");
    let sender = local_signer.address();
    let signer = ExecutionSigner::LocalPrivateKey(local_signer);

    let tmp = TempDir::new().expect("tempdir");
    let saga_store_1 = Arc::new(CrossChainSagaStore::open_in_memory().expect("open saga_store_1"));
    let saga_store_2 = Arc::new(CrossChainSagaStore::open_in_memory().expect("open saga_store_2"));

    let make_erpc = || {
        let mut endpoints = BTreeMap::new();
        endpoints.insert(
            Chain::Base,
            Url::parse("http://127.0.0.1:18549").expect("loopback"),
        );
        ErpcClient::new(
            ErpcConfig::from_endpoints(
                endpoints,
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .expect("erpc config"),
        )
        .expect("erpc client")
    };

    let base_currency = AssetId::native(Chain::Base);
    let mut config = RuntimeConfig::strict_defaults(base_currency).expect("config");
    config.lowering_policy.erc20_return_policy =
        SafeErc20ReturnPolicy::RecordManifestForPostVerification;

    let saga_id = B256::repeat_byte(0xB1);
    let boundary_id = BoundaryId(9);
    let delivered = U256::from(1_000_000_000_000_000_000u128);
    let arrived_block: u64 = 50_000;
    let arrival_hdr = base_header(arrived_block, 0xC1);
    let fresh_hdr = base_header(arrived_block + 5, 0xC2);
    let spoke_pool = address!("0x09aea4b2242abC8bb4BB78D537A67a245A7bEC64");
    let dst_asset = AssetId::erc20(Chain::Base, TOKEN_ADDR);
    let source_bridge_id = SourceBridgeCorrelationId::AcrossDepositId(U256::from(77u64));

    let arrival = verify_across_arrival_via_mock_rpc(
        Chain::EthereumMainnet,
        Chain::Base,
        spoke_pool,
        77,
        dst_asset,
        sender,
        delivered,
        arrival_hdr,
        B256::repeat_byte(0x93),
    );

    for store in [&saga_store_1, &saga_store_2] {
        let _ = store
            .create_saga(CreateSagaRequest {
                saga_id,
                boundary_id,
                protocol: BridgeProtocol::AcrossV3,
                strategy: AsyncExecutionStrategy::ParallelPreAsync,
                src_chain: Chain::EthereumMainnet,
                dst_chain: Chain::Base,
                sender,
                recipient: sender,
                expected_src_emitter: SRC_SPOKE_POOL,
                expected_dst_asset: dst_asset,
                expected_dst_emitter: spoke_pool,
                expected_source_bridge_id: Some(source_bridge_id),
                amount_in: delivered,
                min_amount_out: delivered,
                fill_deadline_unix_secs: arrival_hdr.timestamp + 3_600,
                sla_timeout_unix_secs: arrival_hdr.timestamp + 7_200,
                now_unix_secs: arrival_hdr.timestamp,
            })
            .expect("create saga");
        let _ = store
            .record_source_broadcasted(
                saga_id,
                SourceBroadcastRecord {
                    source_exec_id: ExecutionId(B256::repeat_byte(0x65)),
                    approval_expires_at_unix_secs: arrival_hdr.timestamp + 600,
                    source_nonce_lease_digest: B256::repeat_byte(0x66),
                    source_tx_hash: B256::repeat_byte(0x67),
                    now_unix_secs: arrival_hdr.timestamp + 1,
                },
            )
            .expect("record broadcast");
        confirm_across_source_via_mock_rpc(
            store,
            saga_id,
            77,
            TOKEN_ADDR,
            delivered,
            25_000_000,
            B256::repeat_byte(0x68),
            arrival_hdr.timestamp + 2,
        );
        let cas = store
            .finalize_and_reserve_credit(saga_id, &arrival, arrival_hdr.timestamp + 10)
            .expect("reserve credit");
        assert!(matches!(cas, ReservationCasOutcome::Reserved(_)));
    }

    let (mc3_bytes, erc20_bytes) = minimal_multicall3_and_mintable_erc20();
    let guard_bytes = HPM_POST_CONDITION_GUARD_RUNTIME_CODE.to_vec();
    let mc3_hash = keccak256(&mc3_bytes);
    let erc20_hash = keccak256(&erc20_bytes);
    let set_balance_selector: [u8; 4] = [0xe3, 0x04, 0x43, 0xbc];

    let build_inputs = || {
        let mut snap = OfflineWitnessSnapshot::pinned_to(fresh_hdr);
        snap.insert_eoa(sender, U256::from(100_000_000_000_000_000_000u128), 0);
        snap.insert_eoa(COINBASE, U256::ZERO, 0);
        let _ = snap.insert_contract(MULTICALL3, &mc3_bytes, U256::ZERO, 1);
        let _ = snap.insert_contract(TOKEN_ADDR, &erc20_bytes, U256::ZERO, 1);
        let _ = snap.insert_contract(GUARD_ADDR, &guard_bytes, U256::ZERO, 1);
        let mut slot_key = [0u8; 64];
        slot_key[12..32].copy_from_slice(sender.as_slice());
        let sender_bal_slot = U256::from_be_bytes(keccak256(slot_key).0);
        snap.insert_storage(TOKEN_ADDR, sender_bal_slot, delivered * U256::from(2u64));

        let guard_bundle = PostConditionBundle {
            deadline: U256::from(fresh_hdr.timestamp + 600),
            codeChecks: vec![CodehashCheck {
                target: TOKEN_ADDR,
                expectedHash: erc20_hash,
            }],
            balanceFloors: vec![BalanceFloorCheck {
                token: TOKEN_ADDR,
                account: sender,
                minPostBal: delivered,
            }],
            ..PostConditionBundle::default()
        };
        let mut verified_codehashes = BTreeMap::new();
        verified_codehashes.insert(MULTICALL3, mc3_hash);
        verified_codehashes.insert(TOKEN_ADDR, erc20_hash);
        verified_codehashes.insert(GUARD_ADDR, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH);

        let lowering_req = LoweringRequest {
            bundle_id: 3,
            program_id: hpm_domain::ProgramId(B256::repeat_byte(0xDD)),
            wave: 1,
            required_boundaries: vec![boundary_id],
            chain: Chain::Base,
            target: ExecutionTarget::Multicall3,
            sender,
            executor: MULTICALL3,
            target_address: MULTICALL3,
            native_value: U256::ZERO,
            nonce: 0,
            max_fee_per_gas: 10_000_000,
            max_priority_fee_per_gas: 1_000_000,
            gas_limit: 500_000,
            block_ref: fresh_hdr.to_block_ref(),
            verified_codehashes,
            verified_impl_codehashes: BTreeMap::new(),
            sealed_code_pins: vec![
                SealedCodePin {
                    address: MULTICALL3,
                    expected_runtime_codehash: mc3_hash,
                    invoked_selectors: Vec::new(),
                    proxy: SealedProxyExpectation::None,
                },
                SealedCodePin {
                    address: TOKEN_ADDR,
                    expected_runtime_codehash: erc20_hash,
                    invoked_selectors: vec![set_balance_selector],
                    proxy: SealedProxyExpectation::None,
                },
                SealedCodePin {
                    address: GUARD_ADDR,
                    expected_runtime_codehash: CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
                    invoked_selectors: Vec::new(),
                    proxy: SealedProxyExpectation::None,
                },
            ],
            mandate_hash: config.mandate.canonical_hash(),
            expires_at_unix_secs: fresh_hdr.timestamp + 600,
            atomicity: AtomicityRequirement::AtomicSingleTx,
            calls: vec![LoweringCall {
                target: TOKEN_ADDR,
                selector: Some(set_balance_selector),
                raw_calldata_override: None,
                call_kind: CallKind::Call,
                native_value: U256::ZERO,
                args: vec![
                    CallArg::pinned_address(sender, CallArgRole::Recipient),
                    CallArg::u256(delivered, CallArgRole::BoundedAmount, ArgMutability::Pinned),
                ],
                return_mode: ReturnCaptureMode::Discard,
                caller_context: CallerContextRequirement::ContextAgnostic,
                failure_mode: CallFailureMode::MustSucceed,
            }],
            post_condition_guard: Some(build_post_condition_guard_spec(GUARD_ADDR, &guard_bundle)),
            makina: None,
        };
        let mut asset_prices = BTreeMap::new();
        asset_prices.insert(base_currency, AssetBasePrice::one());
        asset_prices.insert(dst_asset, AssetBasePrice::one());
        let mut allowed_recipients = BTreeSet::new();
        allowed_recipients.insert(sender);
        allowed_recipients.insert(TOKEN_ADDR);

        let sim_ctx = SimulationContextInput {
            plan_id: hpm_domain::PlanId(B256::repeat_byte(0xEF)),
            header: fresh_hdr,
            block_mode: SimulationBlockMode::HistoricalReplay,
            beneficiary: COINBASE,
            prevrandao: fresh_hdr.prevrandao.expect("prevrandao"),
            base_l1_fee_config: BaseL1FeeConfig::realistic_offline_post_jovian(
                fresh_hdr.block_number,
            ),
            mandate: config.mandate.clone(),
            base_currency: Some(base_currency),
            postcondition_enforcement: Some(PostConditionEnforcement::MandatoryForStateChanging),
            registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
            contract_checks: Vec::new(),
            tracked_balances: vec![TrackedBalanceQuery {
                account: sender,
                token: TOKEN_ADDR,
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
            max_call_frames: None,
        };
        (
            lowering_req,
            SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
                snap,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
            sim_ctx,
        )
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    let helper_rt = HpmRuntime::new(config.clone(), load_workspace_registry());
    let (lr_preview, db_preview, ctx_preview) = build_inputs();
    let preview = helper_rt
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &lr_preview,
            lowering_policy: None,
            backend: db_preview,
            sim_context: ctx_preview,
            accounting: None,
            plan_output: None,
            expected_approval_digest: None,
            now_unix_secs: fresh_hdr.timestamp + 5,
        })
        .expect("preview sim");
    let approval_digest = preview.simulation.report.approval_digest;
    let cert = preview
        .simulation
        .report
        .certificate
        .as_ref()
        .expect("certified");

    let dummy_arrival_req = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset,
        recipient: sender,
        min_amount_out: delivered,
        probe: ArrivalProtocolProbe::AcrossV3 {
            spoke_pool: POOL_ADDR,
            deposit_id: U256::from(77u64),
        },
    };
    let dummy_window = ArrivalScanWindow {
        from_block: arrived_block,
        to_block: arrived_block + 10,
        policy: ConfirmationPolicy::Finalized,
    };

    for store in [&saga_store_1, &saga_store_2] {
        let rt_store = HpmRuntime::new(config.clone(), load_workspace_registry())
            .with_erpc(Arc::new(make_erpc()))
            .with_saga_store(Arc::clone(store));
        let (lr, db, ctx) = build_inputs();
        let outcome = rt
            .block_on(rt_store.advance_cross_chain_saga(AdvanceSagaRequest {
                saga_id,
                arrival_request: dummy_arrival_req,
                scan_window: dummy_window,
                now_unix_secs: fresh_hdr.timestamp + 10,
                post_async_resim: Some(PostAsyncResimAndApproval {
                    lowering_request: &lr,
                    lowering_policy: None,
                    backend: db,
                    sim_context: ctx,
                    accounting: None,
                    reapproval: PostAsyncReapproval {
                        expected_approval_digest: approval_digest,
                        approved_spend_amount: delivered,
                        expires_at_unix_secs: fresh_hdr.timestamp + 600,
                        now_unix_secs: fresh_hdr.timestamp + 10,
                    },
                }),
            }))
            .expect("approve post-async");
        assert!(matches!(
            outcome,
            SagaAdvanceOutcome::PostAsyncApproved { .. }
        ));
    }

    let signed_tx = sign_sealed_tx_to_raw_rlp(
        &signer,
        Chain::Base,
        &preview.sealed.bundle.transactions[0],
        Eip1559FeeParams {
            max_fee_per_gas: 10_000_000,
            max_priority_fee_per_gas: 1_000_000,
            gas_limit: 500_000,
        },
    )
    .expect("sign sealed tx");

    let shared_journal =
        ExecutionJournal::open(tmp.path().join("shared_exec.redb")).expect("open shared journal");
    let broadcaster = Arc::new(
        Broadcaster::with_clock(
            make_erpc(),
            shared_journal,
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(fresh_hdr.timestamp + 15))),
        )
        .expect("broadcaster"),
    );

    // Attempt 1: journals tx 0 with `claim_1` before dead-loopback RPC fails.
    // `claim_1` IS persisted in tx 0's `boundary_claim_refs`, so it MUST stay held in `saga_store_1`.
    let runtime_1 = HpmRuntime::new(config.clone(), load_workspace_registry())
        .with_saga_store(Arc::clone(&saga_store_1))
        .with_broadcaster(Arc::clone(&broadcaster));
    let attempt_1 = rt.block_on(runtime_1.execute_approved(ExecuteApprovedRequest {
        bundle: &preview.sealed.bundle,
        certificate: Some(cert),
        simulation: Some(&preview.simulation),
        grant: ApprovalGrant {
            execution_id: preview.sealed.execution_id,
            expected_approval_digest: approval_digest,
            now_unix_secs: fresh_hdr.timestamp + 15,
            mode: ExecutionMode::LiveBroadcast,
        },
        signing: ExecutionSigningInput::ExternallySignedRawTxs(std::slice::from_ref(
            &signed_tx.raw_eip2718,
        )),
    }));
    assert!(
        matches!(attempt_1, Err(RuntimeError::Exec(_))),
        "attempt 1 must fail at dead-loopback RPC after journaling tx 0, got {attempt_1:?}"
    );
    let tx0 = broadcaster
        .journal()
        .load_entry(preview.sealed.execution_id, 0)
        .expect("load tx0")
        .expect("tx0 must be persisted in journal");
    assert_eq!(tx0.boundary_claim_refs.len(), 1);
    let attestation = preview
        .simulation
        .certify_wave_spend_for_recipient(&preview.sealed.bundle, dst_asset, sender)
        .expect("certify wave spend");
    assert!(
        saga_store_1
            .acquire_submission_claim(boundary_id, &attestation, fresh_hdr.timestamp + 15)
            .is_err(),
        "persisted claim_1 must remain held in saga_store_1 for resume recovery"
    );

    // Attempt 2: retries against the SAME journal (tx 0 already exists with `claim_1`) while
    // acquiring a brand-new `claim_2` from `saga_store_2`, and fails pre-binding (empty raw tx
    // slice). Because `tx 0` already exists in the journal, the old `matches!(load_entry(..), Ok(None))`
    // check leaked `claim_2`; our fix checks `tx0.boundary_claim_refs` and releases `claim_2`!
    let runtime_2 = HpmRuntime::new(config, load_workspace_registry())
        .with_saga_store(Arc::clone(&saga_store_2))
        .with_broadcaster(broadcaster);
    let attempt_2 = rt.block_on(runtime_2.execute_approved(ExecuteApprovedRequest {
        bundle: &preview.sealed.bundle,
        certificate: Some(cert),
        simulation: Some(&preview.simulation),
        grant: ApprovalGrant {
            execution_id: preview.sealed.execution_id,
            expected_approval_digest: approval_digest,
            now_unix_secs: fresh_hdr.timestamp + 15,
            mode: ExecutionMode::LiveBroadcast,
        },
        signing: ExecutionSigningInput::ExternallySignedRawTxs(&[]),
    }));
    assert!(
        matches!(attempt_2, Err(RuntimeError::Exec(_))),
        "attempt 2 must fail on already-journaled tx 0, got {attempt_2:?}"
    );
    let fresh_claim = saga_store_2
        .acquire_submission_claim(boundary_id, &attestation, fresh_hdr.timestamp + 15)
        .expect(
            "unpersisted claim_2 must be released immediately on failed already-journaled retry",
        );
    saga_store_2
        .release_submission_claim(fresh_claim)
        .expect("cleanup check claim");
}

#[test]
fn advance_cross_chain_saga_rejects_mismatched_arrival_request_before_rpc_or_mutation() {
    let registry = load_workspace_registry();
    let base_currency = AssetId::native(Chain::Base);
    let config = RuntimeConfig::strict_defaults(base_currency).expect("config");

    let saga_store = Arc::new(CrossChainSagaStore::open_in_memory().expect("saga"));

    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        Chain::Base,
        Url::parse("http://127.0.0.1:18549").expect("loopback"),
    );
    let erpc = Arc::new(
        ErpcClient::new(
            ErpcConfig::from_endpoints(
                endpoints,
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .expect("erpc config"),
        )
        .expect("erpc"),
    );

    let arrival_hdr = base_header(60_000_200, 0xC1);
    let saga_id = B256::repeat_byte(0x42);
    let min_out = U256::from(1_000_000_000_000_000_000u128);
    let spoke_pool = address!("0x09aea4b2242abC8bb4BB78D537A67a245A7bEC64");
    let dst_asset = AssetId::erc20(Chain::Base, TOKEN_ADDR);
    let source_bridge_id = SourceBridgeCorrelationId::AcrossDepositId(U256::from(99u64));
    let _ = saga_store
        .create_saga(CreateSagaRequest {
            saga_id,
            boundary_id: BoundaryId(9),
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: SENDER,
            recipient: SENDER,
            expected_src_emitter: SRC_SPOKE_POOL,
            expected_dst_asset: dst_asset,
            expected_dst_emitter: spoke_pool,
            expected_source_bridge_id: Some(source_bridge_id),
            amount_in: min_out,
            min_amount_out: min_out,
            fill_deadline_unix_secs: arrival_hdr.timestamp + 3_600,
            sla_timeout_unix_secs: arrival_hdr.timestamp + 7_200,
            now_unix_secs: arrival_hdr.timestamp,
        })
        .expect("create saga");
    let _ = saga_store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0x11)),
                approval_expires_at_unix_secs: arrival_hdr.timestamp + 600,
                source_nonce_lease_digest: B256::repeat_byte(0x12),
                source_tx_hash: B256::repeat_byte(0x13),
                now_unix_secs: arrival_hdr.timestamp + 1,
            },
        )
        .expect("record src broadcast");
    confirm_across_source_via_mock_rpc(
        &saga_store,
        saga_id,
        99,
        TOKEN_ADDR,
        min_out,
        25_000_010,
        B256::repeat_byte(0x14),
        arrival_hdr.timestamp + 2,
    );

    let runtime = HpmRuntime::new(config, registry)
        .with_erpc(erpc)
        .with_saga_store(Arc::clone(&saga_store));

    let base_valid = ArrivalVerificationRequest {
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        dst_asset,
        recipient: SENDER,
        min_amount_out: min_out,
        probe: ArrivalProtocolProbe::AcrossV3 {
            spoke_pool,
            deposit_id: U256::from(99u64),
        },
    };
    let scan_window = ArrivalScanWindow {
        from_block: arrival_hdr.block_number,
        to_block: arrival_hdr.block_number + 5,
        policy: ConfirmationPolicy::Finalized,
    };

    let mismatched_cases = [
        {
            let mut r = base_valid;
            r.src_chain = Chain::Base;
            ("src_chain", r)
        },
        {
            let mut r = base_valid;
            r.dst_chain = Chain::EthereumMainnet;
            ("dst_chain", r)
        },
        {
            let mut r = base_valid;
            r.recipient = COINBASE;
            ("recipient", r)
        },
        {
            let mut r = base_valid;
            r.probe = ArrivalProtocolProbe::StargateV2 {
                dst_pool: spoke_pool,
                guid: B256::repeat_byte(0x77),
            };
            ("protocol", r)
        },
        {
            let mut r = base_valid;
            r.min_amount_out = min_out - U256::from(1u64);
            ("min_amount_out", r)
        },
        {
            let mut r = base_valid;
            r.dst_asset = AssetId::erc20(Chain::Base, TOKEN_B);
            ("expected_dst_asset", r)
        },
        {
            let mut r = base_valid;
            r.probe = ArrivalProtocolProbe::AcrossV3 {
                spoke_pool: GUARD_ADDR,
                deposit_id: U256::from(99u64),
            };
            ("expected_dst_emitter", r)
        },
        {
            let mut r = base_valid;
            r.probe = ArrivalProtocolProbe::AcrossV3 {
                spoke_pool,
                deposit_id: U256::from(100u64),
            };
            ("expected_source_bridge_id", r)
        },
    ];

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    for (label, bad_arrival) in mismatched_cases {
        let res = rt.block_on(runtime.advance_cross_chain_saga(AdvanceSagaRequest {
            saga_id,
            arrival_request: bad_arrival,
            scan_window,
            now_unix_secs: arrival_hdr.timestamp + 10,
            post_async_resim: None,
        }));
        assert!(
            matches!(res, Err(RuntimeError::Bridge(_))),
            "B2: mismatched {label} MUST fail upfront with BridgeError before RPC, got {res:?}"
        );
    }

    // Durable saga state MUST remain completely untouched (`SourceConfirmed`)!
    let loaded = saga_store
        .load_saga(saga_id)
        .expect("load saga")
        .expect("saga exists");
    assert_eq!(loaded.state, SagaState::SourceConfirmed);
    assert!(loaded.observed_dst_block_hash.is_none());
}

#[test]
fn analyze_wallet_history_rejects_mixed_chain_and_owner_requests() {
    let registry = load_workspace_registry();
    let base_currency = AssetId::native(Chain::EthereumMainnet);
    let config = RuntimeConfig::strict_defaults(base_currency).expect("config");
    let runtime = HpmRuntime::new(config, registry);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    // 1. Mixed chains (Mainnet discovery + Base history) MUST fail upfront with InvalidRequest.
    let mixed_chain_req = AnalyzeWalletHistoryRequest {
        discovery: WalletDiscoveryRequest::new(Chain::EthereumMainnet, SENDER, 100, 200),
        history: WalletHistoryRequest::new(
            Chain::Base,
            SENDER,
            1_700_000_000,
            1_700_003_600,
            CheckpointCadence::Hourly,
            100..=200,
            AssetId::native(Chain::Base),
        ),
        cost_basis_method: None,
        max_stale_blocks: None,
    };
    let chain_err = rt.block_on(runtime.analyze_wallet_history(&mixed_chain_req));
    assert!(
        matches!(chain_err, Err(RuntimeError::InvalidRequest(_))),
        "mixed-chain wallet history request must fail closed with InvalidRequest, got {chain_err:?}"
    );

    // 2. Mixed owners MUST fail upfront with InvalidRequest.
    let mixed_owner_req = AnalyzeWalletHistoryRequest {
        discovery: WalletDiscoveryRequest::new(Chain::EthereumMainnet, SENDER, 100, 200),
        history: WalletHistoryRequest::new(
            Chain::EthereumMainnet,
            COINBASE,
            1_700_000_000,
            1_700_003_600,
            CheckpointCadence::Hourly,
            100..=200,
            base_currency,
        ),
        cost_basis_method: None,
        max_stale_blocks: None,
    };
    let owner_err = rt.block_on(runtime.analyze_wallet_history(&mixed_owner_req));
    assert!(
        matches!(owner_err, Err(RuntimeError::InvalidRequest(_))),
        "mixed-owner wallet history request must fail closed with InvalidRequest, got {owner_err:?}"
    );
}

#[test]
fn simulate_and_compare_external_quote_binds_revm_evidence_and_rejects_inflated_quotes() {
    let registry = load_workspace_registry();
    let base_currency = AssetId::native(Chain::EthereumMainnet);
    let mut config = RuntimeConfig::strict_defaults(base_currency).expect("default config");
    config.mandate.max_slippage_bps = Bps::new(500).expect("500 bps");
    config.lowering_policy.erc20_return_policy =
        SafeErc20ReturnPolicy::RecordManifestForPostVerification;

    let runtime = HpmRuntime::new(config.clone(), registry);
    let header = mainnet_header();

    // Build a pinned PoolSnapshot with a Native ETH <-> TOKEN_B UniV2 pool (1:1 price hints).
    let snap_header = PoolSnapshotHeader::from_block_ref(header.to_block_ref());
    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(Address::ZERO),
            decimals: 18,
            flags: TokenFlags::new(0),
            custody_kind: CustodyKind::Native,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
        TokenMeta {
            address: AddressBytes::from(TOKEN_B),
            decimals: 18,
            flags: TokenFlags::new(0),
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
    ];
    let locators = vec![PoolLocator {
        protocol_tag: PoolKindTag::UniV2,
        flags: PoolFlags::new(
            PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
        ),
        row_index: 0,
    }];
    let pair_tokens: [&[TokenId]; 1] = [&[TokenId(0), TokenId(1)]];
    let csr = PoolGraphCsr::build(2, &pair_tokens, locators).expect("build csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert(0);
    let mut pool_snap = PoolSnapshot::new(snap_header, tokens, csr, bitmaps);
    pool_snap.uni_v2 = UniV2SoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![AddressBytes::from(POOL_ADDR)],
        reserve0: vec![100_000_000_000_000_000_000u128],
        reserve1: vec![100_000_000_000_000_000_000u128],
        fee_bps: vec![30],
        gas_overhead: vec![110_000],
        ..UniV2SoA::default()
    };

    // 1. Produce a real local convex RouteCandidate pinned to `header` and mark it REVM-verified.
    let token_in = base_currency;
    let token_out = AssetId::erc20(Chain::EthereumMainnet, TOKEN_B);
    let amount_in = U256::from(1_000_000_000_000_000_000u128);
    let route_req = RouteRequest {
        chain_id: Chain::EthereumMainnet.chain_id(),
        snapshot_block: header.to_block_ref(),
        demands: smallvec_demand(TokenDemand::simple(
            token_in,
            token_out,
            amount_in,
            U256::from(900_000_000_000_000_000u128),
        )),
        base_currency,
        max_hops: 2,
        max_splits: 2,
        max_slippage_bps: 100,
        gas_price_wei: 1_000_000_000,
        l1_base_fee_wei: None,
        exclude_protocols: ProtocolMask::NONE,
        exclude_protocol_ids: hpm_domain::ProtocolIdMask::NONE,
        budget: hpm_routing::SolveBudget::WallClock { ms: 500 },
        top_m_candidates: 2,
        filter_flags: SubgraphFilterFlags::DEFAULT_ROUTING,
        netting: hpm_routing::NettingMode::RouterCow,
        allowed_pools: None,
        path_families: hpm_routing::PathFamilies::Mixed,
    };
    let mut router = hpm_routing::ConvexRouter::new();
    let mut local_cand = router
        .route(&pool_snap, &route_req)
        .expect("local convex route")
        .finalists
        .into_iter()
        .next()
        .expect("at least 1 local finalist");
    let local_gross = local_cand
        .plan
        .net_out_by_token
        .iter()
        .find_map(|(asset, amt)| (*asset == token_out).then_some(*amt))
        .expect("local plan includes token_out");
    let local_net_expected = local_gross.saturating_sub(local_cand.plan.gas_cost_out_token);
    assert!(
        local_net_expected > U256::ZERO,
        "local convex route must yield positive net output after gas"
    );
    local_cand.revm_verified = RevmVerificationState::Verified {
        observed_net_out: local_gross,
        observed_gas_used: local_cand.plan.expected_gas_units,
        observed_net_value_base: local_gross,
    };

    // Payable minimal ERC-20 mock:
    //   balanceOf(address) (0x70a08231) -> returns sload(account)
    //   payable swap/setBalance(address,uint256) (0xe30443bc) -> accepts ETH value, sstore(account, amount)
    let (mc3_bytes, _nonpayable_erc20) = minimal_multicall3_and_mintable_erc20();
    let payable_erc20_bytes: Vec<u8> = vec![
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, // selector = calldataload(0) >> 224
        0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x60, 0x17, 0x57, // if balanceOf -> 0x17
        0x60, 0x24, 0x35, 0x60, 0x04, 0x35, 0x55, 0x00, // sstore(acct, amt); stop
        0x5b, 0x60, 0x04, 0x35, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00,
        0xf3, // return sload(acct)
    ];
    let guard_bytes = HPM_POST_CONDITION_GUARD_RUNTIME_CODE.to_vec();
    let mc3_hash = keccak256(&mc3_bytes);
    let erc20_hash = keccak256(&payable_erc20_bytes);
    let set_balance_selector: [u8; 4] = [0xe3, 0x04, 0x43, 0xbc];

    let build_external_inputs = |revm_mint_out: U256, hdr: SnapshotHeader| {
        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_eoa(COINBASE, U256::ZERO, 0);
        let _ = snap.insert_contract(MULTICALL3, &mc3_bytes, U256::ZERO, 1);
        let _ = snap.insert_contract(TOKEN_B, &payable_erc20_bytes, U256::ZERO, 1);
        let _ = snap.insert_contract(GUARD_ADDR, &guard_bytes, U256::ZERO, 1);

        let mut calldata = Vec::with_capacity(68);
        calldata.extend_from_slice(&set_balance_selector);
        calldata.extend_from_slice(&[0u8; 12]);
        calldata.extend_from_slice(SENDER.as_slice());
        calldata.extend_from_slice(&revm_mint_out.to_be_bytes::<32>());

        let guard_bundle = PostConditionBundle {
            deadline: U256::from(hdr.timestamp + 600),
            codeChecks: vec![CodehashCheck {
                target: TOKEN_B,
                expectedHash: erc20_hash,
            }],
            balanceFloors: vec![BalanceFloorCheck {
                token: TOKEN_B,
                account: SENDER,
                minPostBal: revm_mint_out,
            }],
            ..PostConditionBundle::default()
        };
        let mut verified_codehashes = BTreeMap::new();
        verified_codehashes.insert(MULTICALL3, mc3_hash);
        verified_codehashes.insert(TOKEN_B, erc20_hash);
        verified_codehashes.insert(GUARD_ADDR, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH);

        let lowering_req = LoweringRequest {
            bundle_id: 55,
            program_id: hpm_domain::ProgramId(B256::repeat_byte(0x55)),
            wave: 0,
            required_boundaries: Vec::new(),
            chain: Chain::EthereumMainnet,
            target: ExecutionTarget::Multicall3,
            sender: SENDER,
            executor: MULTICALL3,
            target_address: MULTICALL3,
            native_value: amount_in,
            nonce: 0,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 500_000,
            block_ref: hdr.to_block_ref(),
            verified_codehashes,
            verified_impl_codehashes: BTreeMap::new(),
            sealed_code_pins: vec![
                SealedCodePin {
                    address: MULTICALL3,
                    expected_runtime_codehash: mc3_hash,
                    invoked_selectors: Vec::new(),
                    proxy: SealedProxyExpectation::None,
                },
                SealedCodePin {
                    address: TOKEN_B,
                    expected_runtime_codehash: erc20_hash,
                    invoked_selectors: vec![set_balance_selector],
                    proxy: SealedProxyExpectation::None,
                },
                SealedCodePin {
                    address: GUARD_ADDR,
                    expected_runtime_codehash: CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
                    invoked_selectors: Vec::new(),
                    proxy: SealedProxyExpectation::None,
                },
            ],
            mandate_hash: config.mandate.canonical_hash(),
            expires_at_unix_secs: hdr.timestamp + 600,
            atomicity: AtomicityRequirement::AtomicSingleTx,
            calls: vec![LoweringCall {
                target: TOKEN_B,
                selector: Some(set_balance_selector),
                raw_calldata_override: None,
                call_kind: CallKind::CallWithValue,
                native_value: amount_in,
                args: vec![
                    CallArg::pinned_address(SENDER, CallArgRole::Recipient),
                    CallArg::u256(
                        revm_mint_out,
                        CallArgRole::BoundedAmount,
                        ArgMutability::Pinned,
                    ),
                ],
                return_mode: ReturnCaptureMode::Discard,
                caller_context: CallerContextRequirement::ContextAgnostic,
                failure_mode: CallFailureMode::MustSucceed,
            }],
            post_condition_guard: Some(build_post_condition_guard_spec(GUARD_ADDR, &guard_bundle)),
            makina: None,
        };

        let mut asset_prices = BTreeMap::new();
        asset_prices.insert(base_currency, AssetBasePrice::one());
        asset_prices.insert(token_out, AssetBasePrice::one());
        let mut allowed_recipients = BTreeSet::new();
        allowed_recipients.insert(SENDER);
        allowed_recipients.insert(TOKEN_B);

        let sim_ctx = SimulationContextInput {
            plan_id: hpm_domain::PlanId(B256::repeat_byte(0x56)),
            header: hdr,
            block_mode: SimulationBlockMode::HistoricalReplay,
            beneficiary: COINBASE,
            prevrandao: hdr.prevrandao.expect("prevrandao"),
            base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
            mandate: config.mandate.clone(),
            base_currency: Some(base_currency),
            postcondition_enforcement: Some(PostConditionEnforcement::MandatoryForStateChanging),
            registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
            contract_checks: Vec::new(),
            tracked_balances: vec![TrackedBalanceQuery {
                account: SENDER,
                token: TOKEN_B,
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
            max_call_frames: None,
        };
        (
            calldata,
            lowering_req,
            SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
                snap,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
            sim_ctx,
        )
    };

    // Case 1: Disabled opt-in MUST fail closed with E4021.
    let low_revm_out = local_net_expected - U256::from(10_000_000_000_000_000u128);
    assert!(low_revm_out > U256::ZERO && low_revm_out < local_net_expected);
    let (cd1, lr1, db1, ctx1) = build_external_inputs(low_revm_out, header);
    let inflated_submission = ExternalQuoteSubmission {
        source: SwapRouter::ExternalOneInchV6,
        snapshot_block_hash: header.block_hash,
        token_in,
        token_out,
        amount_in,
        target: TOKEN_B,
        calldata_hash: compute_external_calldata_hash(&cd1),
        // Provider inflates quoted_gross_out 100x — Stage 5 MUST ignore it!
        quoted_gross_out: U256::from(100_000_000_000_000_000_000u128),
        quoted_gas_units: 10_000,
        quote_latency_us: 15_000,
        block_delta: 0,
    };
    let disabled_err = runtime.simulate_and_compare_external_quote(ExternalQuoteCompareRequest {
        local_candidate: &local_cand,
        external_submission: &inflated_submission,
        external_calldata: &cd1,
        external_lowering_request: &lr1,
        lowering_policy: None,
        backend: db1,
        sim_context: ctx1,
        recipient: SENDER,
        pool_snapshot: &pool_snap,
        opt_in: ExternalQuoteOptIn::Disabled,
        now_unix_secs: header.timestamp + 10,
    });
    assert!(
        matches!(
            disabled_err,
            Err(RuntimeError::Routing(RoutingError::ExternalQuoteDisabled))
        ),
        "disabled external quote must fail closed with E4021, got {disabled_err:?}"
    );

    // Case 2: Tampered external_calldata (hash mismatch) MUST fail closed.
    let (cd2, lr2, db2, ctx2) = build_external_inputs(low_revm_out, header);
    let mut bad_cd = cd2;
    bad_cd[0] ^= 0xFF;
    let hash_err = runtime.simulate_and_compare_external_quote(ExternalQuoteCompareRequest {
        local_candidate: &local_cand,
        external_submission: &inflated_submission,
        external_calldata: &bad_cd,
        external_lowering_request: &lr2,
        lowering_policy: None,
        backend: db2,
        sim_context: ctx2,
        recipient: SENDER,
        pool_snapshot: &pool_snap,
        opt_in: ExternalQuoteOptIn::AllowedOneInchV6,
        now_unix_secs: header.timestamp + 10,
    });
    assert!(
        matches!(
            hash_err,
            Err(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified(_)
            ))
        ),
        "calldata hash mismatch must fail closed, got {hash_err:?}"
    );

    // Case 3: 100x inflated provider quote whose REVM-observed output is LOWER than local convex
    // MUST select `SwapRouter::LocalConvex` using strictly REVM-observed output & gas!
    let (cd3, lr3, db3, ctx3) = build_external_inputs(low_revm_out, header);
    let inflated_cmp = runtime
        .simulate_and_compare_external_quote(ExternalQuoteCompareRequest {
            local_candidate: &local_cand,
            external_submission: &inflated_submission,
            external_calldata: &cd3,
            external_lowering_request: &lr3,
            lowering_policy: None,
            backend: db3,
            sim_context: ctx3,
            recipient: SENDER,
            pool_snapshot: &pool_snap,
            opt_in: ExternalQuoteOptIn::AllowedOneInchV6,
            now_unix_secs: header.timestamp + 10,
        })
        .expect("inflated quote runs REVM and compares honestly");
    assert_eq!(
        inflated_cmp.comparison.selected_winner,
        SwapRouter::LocalConvex,
        "100x inflated external quote must NOT beat local convex when REVM output is lower"
    );
    assert_eq!(inflated_cmp.receipt.output_amount_credited(), low_revm_out);
    assert_eq!(inflated_cmp.receipt.input_amount_debited(), amount_in);
    assert!(inflated_cmp.receipt.revm_gas_used() > 0);
    assert!(inflated_cmp.receipt.fee_in_output_units() > U256::ZERO);

    // Case 4: Genuine superior external quote wins apples-to-apples Stage 5 with a sealed receipt!
    let high_revm_out = U256::from(1_150_000_000_000_000_000u128);
    let (cd4, lr4, db4, ctx4) = build_external_inputs(high_revm_out, header);
    let superior_submission = ExternalQuoteSubmission {
        source: SwapRouter::ExternalOneInchV6,
        snapshot_block_hash: header.block_hash,
        token_in,
        token_out,
        amount_in,
        target: TOKEN_B,
        calldata_hash: compute_external_calldata_hash(&cd4),
        quoted_gross_out: high_revm_out,
        quoted_gas_units: 120_000,
        quote_latency_us: 12_000,
        block_delta: 0,
    };
    let superior_cmp = runtime
        .simulate_and_compare_external_quote(ExternalQuoteCompareRequest {
            local_candidate: &local_cand,
            external_submission: &superior_submission,
            external_calldata: &cd4,
            external_lowering_request: &lr4,
            lowering_policy: None,
            backend: db4,
            sim_context: ctx4,
            recipient: SENDER,
            pool_snapshot: &pool_snap,
            opt_in: ExternalQuoteOptIn::AllowedOneInchV6,
            now_unix_secs: header.timestamp + 10,
        })
        .expect("genuine superior external quote wins after REVM verification");
    assert_eq!(
        superior_cmp.comparison.selected_winner,
        SwapRouter::ExternalOneInchV6
    );
    assert_eq!(superior_cmp.receipt.output_amount_credited(), high_revm_out);
    assert_eq!(
        superior_cmp.comparison.external_receipt_digest,
        superior_cmp.receipt.receipt_digest()
    );
    assert_eq!(
        superior_cmp.comparison.external_target,
        superior_cmp.receipt.quoted_target()
    );
    assert_eq!(
        superior_cmp.comparison.external_calldata_hash,
        superior_cmp.receipt.quoted_calldata_hash()
    );
    assert_eq!(
        superior_cmp
            .comparison
            .external_simulation_certificate_digest,
        superior_cmp.receipt.simulation_certificate_digest()
    );

    // Case 5 (R2-M7): Multi-call bundle attaching an extra mint call to inflate `recipient` output
    // MUST fail closed!
    let (cd5, mut lr5, db5, ctx5) = build_external_inputs(high_revm_out, header);
    let extra_call = lr5.calls[0].clone();
    lr5.calls.push(extra_call);
    let multicall_err = runtime.simulate_and_compare_external_quote(ExternalQuoteCompareRequest {
        local_candidate: &local_cand,
        external_submission: &superior_submission,
        external_calldata: &cd5,
        external_lowering_request: &lr5,
        lowering_policy: None,
        backend: db5,
        sim_context: ctx5,
        recipient: SENDER,
        pool_snapshot: &pool_snap,
        opt_in: ExternalQuoteOptIn::AllowedOneInchV6,
        now_unix_secs: header.timestamp + 10,
    });
    assert!(
        matches!(
            multicall_err,
            Err(RuntimeError::Routing(
                RoutingError::ExternalQuoteUnverified(_)
            ))
        ),
        "R2-M7: multi-call inflation bundle MUST fail closed, got {multicall_err:?}"
    );
}

#[test]
fn r3_ci_fallback_bytecodes_decode_and_match_canonical_guard_codehash() {
    assert_eq!(
        keccak256(HPM_POST_CONDITION_GUARD_RUNTIME_CODE),
        CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
        "R3-CI: the HpmPostConditionGuard artifact MUST match the canonical runtime codehash"
    );
    let erc20_bytes = hex::decode(FALLBACK_MOCK_ERC20_RUNTIME_HEX)
        .expect("decode embedded fallback MockERC20 runtime");
    assert!(
        !erc20_bytes.is_empty(),
        "R3-CI: embedded MockERC20 fallback bytecode must be non-empty"
    );
}

#[test]
fn analyze_wallet_history_shares_single_log_footprint_and_harmonizes_chunks() {
    use alloy_sol_types::{SolCall, SolValue};
    use hpm_rpc::multicall::{MULTICALL3_ADDRESS, Result3, aggregate3Call, getEthBalanceCall};
    use serde_json::{Value, json};

    let registry = load_workspace_registry();
    let usdc = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let wallet = address!("0x5555555555555555555555555555555555554321");
    let base_currency = AssetId::erc20(Chain::Base, usdc);
    let base_ts: u64 = 1_830_000_000;
    let start_block: u64 = 10_000;
    let end_block: u64 = 30_000; // 20_000 blocks -> 4 chunks @ 5_000 vs 20 chunks @ default 1_000!
    let log_calls = Arc::new(AtomicU64::new(0));
    let log_calls_srv = Arc::clone(&log_calls);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
    let port = listener.local_addr().expect("local_addr").port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv_thread = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut tmp) else {
                            break 0;
                        };
                        if n == 0 {
                            break 0;
                        }
                        buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    if header_end == 0 {
                        continue;
                    }
                    let head = String::from_utf8_lossy(buf.get(..header_end).unwrap_or(&[]));
                    let clen = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end.saturating_add(clen) {
                        let Ok(n) = stream.read(&mut tmp) else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                    }
                    let req: Value = serde_json::from_slice(buf.get(header_end..).unwrap_or(&[]))
                        .unwrap_or_else(|_| json!({}));
                    let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
                    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    let params = req
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();

                    let resp_val = match method {
                        "eth_getBlockByNumber" => {
                            let tag = params.first().and_then(Value::as_str).unwrap_or("0x0");
                            let num = u64::from_str_radix(tag.trim_start_matches("0x"), 16)
                                .unwrap_or(end_block);
                            let hash = keccak256(num.to_be_bytes());
                            let parent = keccak256(num.saturating_sub(1).to_be_bytes());
                            let sr = keccak256((num + 1_000_000).to_be_bytes());
                            let ts = base_ts + num.saturating_sub(start_block) * 2;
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
                                    "stateRoot": format!("{sr:#x}"),
                                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                                    "miner": "0x0000000000000000000000000000000000000000",
                                    "mixHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
                                    "difficulty": "0x0",
                                    "extraData": "0x",
                                    "gasLimit": "0x1c9c380",
                                    "gasUsed": "0x0",
                                    "timestamp": format!("{ts:#x}"),
                                    "baseFeePerGas": "0x3b9aca00",
                                    "transactions": [],
                                    "uncles": []
                                }
                            })
                        }
                        "eth_getLogs" => {
                            log_calls_srv.fetch_add(1, Ordering::SeqCst);
                            json!({ "jsonrpc": "2.0", "id": id, "result": [] })
                        }
                        "eth_getBalance" => {
                            json!({ "jsonrpc": "2.0", "id": id, "result": "0x0" })
                        }
                        "eth_call" => {
                            let tx = params.first();
                            let input_hex = tx
                                .and_then(|t| t.get("input").or_else(|| t.get("data")))
                                .and_then(Value::as_str)
                                .unwrap_or("0x");
                            let input =
                                hex::decode(input_hex.trim_start_matches("0x")).unwrap_or_default();
                            if let Ok(decoded) = aggregate3Call::abi_decode(&input) {
                                let results: Vec<Result3> = decoded
                                    .calls
                                    .into_iter()
                                    .map(|c| {
                                        if c.target == MULTICALL3_ADDRESS
                                            && c.callData.starts_with(&getEthBalanceCall::SELECTOR)
                                        {
                                            Result3 {
                                                success: true,
                                                returnData: U256::ZERO.abi_encode().into(),
                                            }
                                        } else {
                                            Result3 {
                                                success: true,
                                                returnData: U256::from(1_000_000_000u64)
                                                    .abi_encode()
                                                    .into(),
                                            }
                                        }
                                    })
                                    .collect();
                                let out = aggregate3Call::abi_encode_returns(&results);
                                json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{}", hex::encode(out)) })
                            } else {
                                json!({ "jsonrpc": "2.0", "id": id, "result": "0x" })
                            }
                        }
                        _ => json!({ "jsonrpc": "2.0", "id": id, "result": null }),
                    };
                    let body = resp_val.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_micros(200));
                }
                Err(_) => break,
            }
        }
    });

    let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/8453")).expect("url");
    let erpc = Arc::new(
        ErpcClient::new(
            ErpcConfig::from_endpoints(
                BTreeMap::from([(Chain::Base, url)]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::RequireErpcChainPath,
            )
            .expect("erpc cfg"),
        )
        .expect("erpc"),
    );
    let store = Arc::new(IndexerStore::open_in_memory().expect("store"));

    let config = RuntimeConfig::strict_defaults(base_currency).expect("config");
    let runtime = HpmRuntime::new(config, registry)
        .with_erpc(erpc)
        .with_indexer_store(store);

    let mut disc = WalletDiscoveryRequest::new(Chain::Base, wallet, start_block, end_block);
    disc.protocols = vec![ProtocolId::Weth];
    disc.extra_tokens = vec![usdc];
    disc.initial_log_chunk_size = 5_000;

    let mut hist = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + (end_block - start_block) * 2,
        CheckpointCadence::CustomIntervalSecs(10_000),
        start_block..=end_block,
        base_currency,
    );
    hist.protocols = vec![ProtocolId::Weth];
    hist.extra_tokens = vec![usdc];
    // Leave `hist.initial_log_chunk_size` at default (1_000) to verify harmonization to 5_000!
    let mut pricing = hpm_indexer::HistoricalPricingTable::default();
    pricing.default_by_token.insert(
        usdc,
        Known::Known(
            hpm_indexer::AssetBasePrice::from_base_units_per_token(6, U256::from(1_000_000u64))
                .expect("price"),
        ),
    );
    hist.pricing = pricing;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let bundle = rt
        .block_on(
            runtime.analyze_wallet_history(&AnalyzeWalletHistoryRequest {
                discovery: disc,
                history: hist,
                cost_basis_method: None,
                max_stale_blocks: None,
            }),
        )
        .expect("analyze_wallet_history");

    stop.store(true, Ordering::Relaxed);
    let _ = srv_thread.join();

    assert_eq!(bundle.history.checkpoints.len(), 5);
    assert_ne!(bundle.csv, "");
    assert_ne!(bundle.json, "");

    // Previously: discovery ran 4 chunks * 5 topic batches = 20 eth_getLogs AND history ran
    // 20 chunks * 5 topic batches = 100 eth_getLogs (= 120 eth_getLogs total!).
    // With shared WalletLogFootprint + chunk harmonization: strictly ONE 5k-chunk scan (<= 25)!
    let total_logs = log_calls.load(Ordering::SeqCst);
    assert!(
        total_logs <= 25,
        "shared WalletLogFootprint + chunk harmonization must eliminate duplicate/1k log scans, got {total_logs}"
    );
}
