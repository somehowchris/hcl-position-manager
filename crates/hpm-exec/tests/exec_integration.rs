//! Comprehensive integration, crash-recovery, loopback JSON-RPC mock, and `proptest` suites
//! for `hpm-exec` (`FC-01`, `FC-07`, `OFFCHAIN_EVM_DEVSECOPS`, `TM-19`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use alloy_primitives::{Address, B256, U256, address, b256, keccak256};
use bytes::Bytes;
use hpm_bridge::{
    ACROSS_V3_SPOKEPOOL_BASE, ACROSS_V3_SPOKEPOOL_ETH, ApprovePostAsyncRequest,
    ArrivalCheckOutcome, ArrivalProtocolProbe, ArrivalScanWindow, ArrivalVerificationRequest,
    ArrivalVerifier, BoundarySubmissionClaim, BridgeError, BridgeProtocol, ConfirmationPolicy,
    CreateSagaRequest, CrossChainSagaStore, SagaState, SourceBroadcastRecord,
    canonical_wrapped_native,
};
use hpm_domain::{
    AssetId, AssetKind, AsyncExecutionStrategy, BlockRef, BorrowAuthority, BoundaryId, Bps, Chain,
    DiagCode, ExecutionId, ExecutionTarget, HealthBand, MandateMode, MetamorphicPolicy, PlanId,
    ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate, SimulationCertificate,
};
use hpm_domain::{ExecutableId, IntentId, RunId};
use hpm_exec::{
    AttemptKind, FeeKind, GateFailureReason, MAX_GATE_AGE_SECS, ReceiptLog, SignedEnvelope, TxFees,
    executable_row, sign_cancel, sign_eoa_executable, verify_cancel, verify_executable_gate,
    verify_reprice,
};
use hpm_exec::{
    BackfillLegacyBroadcastRequest, BackfillPendingTxRequest, BroadcastAuthorization,
    BroadcastClock, Broadcaster, CURRENT_JOURNAL_SCHEMA_VERSION, Eip1559FeeParams, ExecError,
    ExecutionJournal, ExecutionMode, ExecutionSigner, ExternalWalletMode, KeystorePassphraseSource,
    KeystoreSigner, LeaseStatus, LocalPrivateKeySigner, ReceiptExecutionStatus,
    ReconciliationOutcome, SecretKeyMaterial, SecretPassphrase, TxConfirmation, TxJournalState,
    assemble_externally_signed_eip1559_tx, decode_and_recover_eip1559_raw_rlp,
    min_replacement_fee_bump, sign_eoa_tx_to_raw_rlp, sign_sealed_tx_to_raw_rlp,
    verify_pre_broadcast_gate, verify_signed_tx_matches_sealed,
};
use hpm_execution_ir::model::{
    ApprovedExecutable, Envelope, EoaTx, ExportNonce, FeeCeiling, GateCertificate, IntentIndex,
    PendingKind, PendingRecord, PendingState, PlanApproval, RECORD_SCHEMA_VERSION, ReceiptRules,
    SealedExecutable,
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
use redb::{Database as RedbDatabase, ReadableTable, TableDefinition};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

const TEST_KEYSTORE_ADDRESS: Address = address!("d41c057fd1c78805AAC12B0A94a405c0461A6FBb");
const TEST_KEYSTORE_JSON: &str = r#"{"crypto":{"cipher":"aes-128-ctr","cipherparams":{"iv":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"},"ciphertext":"8c798ff9f419b84987cccaf29d495cd48e0c09dbebc3d2bf06d1bca070c8685f","kdf":"pbkdf2","kdfparams":{"c":1024,"dklen":32,"prf":"hmac-sha256","salt":"abababababababababababababababababababababababababababababababab"},"mac":"c42fd73bc0c5c4ef8a7bfac8bd4b99f30d9dd0c556cb1dc56e943f0527ee2a48"},"id":"3198bc9c-6672-5ab3-d995-4942343ae5b6","version":3}"#;
const TEST_KEYSTORE_PASS: &str = "hpm-test-keystore-pass";

fn deterministic_signer(seed_byte: u8) -> Result<ExecutionSigner, ExecError> {
    let mut scalar = [0u8; 32];
    if let Some(last) = scalar.last_mut() {
        *last = seed_byte.max(1);
    }
    let local = LocalPrivateKeySigner::from_zeroized_bytes(&mut scalar)?;
    if scalar != [0u8; 32] {
        return Err(ExecError::SignerError(Cow::Borrowed(
            "caller key buffer was not zeroized",
        )));
    }
    Ok(ExecutionSigner::LocalPrivateKey(local))
}

const TEST_ERC20_MOCK_BYTECODE: [u8; 47] = [
    0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x60, 0x23, 0x57, 0x60,
    0x24, 0x35, 0x60, 0x00, 0x54, 0x03, 0x60, 0x00, 0x55, 0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20,
    0x60, 0x00, 0xf3, 0x5b, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
];

fn test_sim_mandate() -> Result<RiskMandate, String> {
    let mut chains = BTreeSet::new();
    chains.insert(Chain::EthereumMainnet);
    chains.insert(Chain::Base);
    let mut protocols = BTreeSet::new();
    protocols.insert(ProtocolId::Weth);
    let health = HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
        .map_err(|e| format!("health band: {e}"))?;
    Ok(RiskMandate {
        name: "exec-test-mandate".to_owned(),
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

const fn sample_block_ref(chain: Chain) -> BlockRef {
    BlockRef {
        chain,
        number: 26_514_800,
        hash: b256!("1111111111111111111111111111111111111111111111111111111111111111"),
        parent_hash: b256!("2222222222222222222222222222222222222222222222222222222222222222"),
        state_root: b256!("3333333333333333333333333333333333333333333333333333333333333333"),
        timestamp: 1_764_370_000,
    }
}

fn sample_raw_bundle(
    chain: Chain,
    sender: Address,
    nonce: u64,
    wave: u16,
    boundaries: Vec<BoundaryId>,
    expires_at: u64,
) -> LoweredBundle {
    let target = address!("000000000000000000000000000000000000dEaD");
    let calldata = Bytes::from_static(&[0xa9, 0x05, 0x9c, 0xbb, 0x00, 0x00, 0x00, 0x2a]);
    let value = U256::from(1_000_000_000_000_000u64);
    LoweredBundle {
        bundle_id: 7,
        program_id: ProgramId(b256!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        )),
        wave,
        chain,
        target: ExecutionTarget::RawCalldata,
        sender,
        executor: sender,
        target_address: target,
        native_value: value,
        nonce,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 1_500_000_000,
        gas_limit: 210_000,
        block_ref: sample_block_ref(chain),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: test_sim_mandate().map_or(B256::ZERO, |m| m.canonical_hash()),
        expires_at_unix_secs: expires_at,
        transactions: vec![SealedTxEnvelope {
            to: target,
            value,
            nonce,
            data: calldata.clone(),
        }],
        required_boundaries: boundaries,
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata {
            txs: vec![RawCallTx {
                to: target,
                value,
                call_data: calldata,
            }],
        },
    }
}

const MINIMAL_TEST_MANIFEST_JSON: &str = r#"{
  "schema_version": "1.0.0",
  "hash_algorithm": "sha256",
  "codehash_algorithm": "keccak256",
  "verification_policy": "minimal_exec_integration_test_manifest",
  "verified_blocks": {},
  "standards": [],
  "contracts": []
}"#;

fn cached_deterministic_signer(seed_byte: u8) -> Result<&'static ExecutionSigner, ExecError> {
    static CACHE: [OnceLock<ExecutionSigner>; 256] = [const { OnceLock::new() }; 256];
    let normalized = seed_byte.max(1);
    let slot = CACHE
        .get(usize::from(normalized))
        .ok_or(ExecError::SignerError(Cow::Borrowed(
            "seed out of deterministic cache range",
        )))?;
    if let Some(existing) = slot.get() {
        return Ok(existing);
    }
    let created = deterministic_signer(normalized)?;
    Ok(slot.get_or_init(|| created))
}

fn test_registry() -> Result<&'static ContractRegistry, String> {
    static REGISTRY: OnceLock<Result<ContractRegistry, String>> = OnceLock::new();
    let res = REGISTRY.get_or_init(|| {
        ContractRegistry::from_in_memory(MINIMAL_TEST_MANIFEST_JSON, &BTreeMap::new())
            .map_err(|e| format!("load minimal test registry: {e}"))
    });
    res.as_ref().map_err(Clone::clone)
}

fn simulate_and_certify_wave_bundle(
    bundle: &LoweredBundle,
    target_asset: AssetId,
) -> Result<(SimulationCertificate, CertifiedWaveSpendAttestation), String> {
    let mandate = test_sim_mandate()?;
    let registry = test_registry()?;
    let header = SnapshotHeader {
        chain: bundle.chain,
        block_number: bundle.block_ref.number,
        block_hash: bundle.block_ref.hash,
        parent_hash: bundle.block_ref.parent_hash,
        state_root: bundle.block_ref.state_root,
        timestamp: bundle.block_ref.timestamp,
        base_fee_per_gas: 5_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0x77)),
    };
    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(
        bundle.sender,
        U256::from(100_000_000_000_000_000_000u128),
        bundle.nonce,
    );
    let mut tracked_balances = Vec::new();
    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(address!("000000000000000000000000000000000000dEaD"));
    for tx in &bundle.transactions {
        allowed_recipients.insert(tx.to);
    }
    if let AssetKind::Erc20(token) = target_asset.kind {
        let _ = snap
            .try_insert_contract(token, &TEST_ERC20_MOCK_BYTECODE, U256::ZERO, 0)
            .map_err(|e| format!("insert mock erc20: {e}"))?;
        snap.insert_storage(token, U256::ZERO, U256::from(10_000_000_000_000u64));
        tracked_balances.push(TrackedBalanceQuery {
            account: bundle.sender,
            token,
        });
    }
    let mut asset_prices = BTreeMap::new();
    asset_prices.insert(AssetId::native(bundle.chain), AssetBasePrice::one());
    asset_prices.insert(target_asset, AssetBasePrice::one());
    let req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x41)),
        header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: address!("000000000000000000000000000000000000c01b"),
        prevrandao: B256::repeat_byte(0x77),
        base_l1_fee_config: BaseL1FeeConfig::realistic_offline_post_jovian(header.block_number),
        mandate,
        base_currency: target_asset,
        expected_execution_id: Some(bundle.compute_execution_id()),
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::RequireManifestForCertification,
        registry: Some(registry),
        contract_checks: Vec::new(),
        tracked_balances,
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
        .simulate_bundle(bundle, &req)
        .map_err(|e| format!("simulate_bundle failed: {e}"))?;
    let cert = out
        .report
        .certificate
        .clone()
        .ok_or_else(|| "missing simulation certificate".to_owned())?;
    let att = out
        .certify_wave_spend_for_recipient(bundle, target_asset, bundle.sender)
        .map_err(|e| format!("certify_wave_spend_for_recipient failed: {e}"))?;
    Ok((cert, att))
}

fn issue_valid_certificate(bundle: &LoweredBundle) -> SimulationCertificate {
    let exec_id = bundle.compute_execution_id();
    let outcome_digest = b256!("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
    SimulationCertificate::new_authenticated(
        exec_id.0,
        bundle.block_ref,
        bundle.mandate_hash,
        bundle.expires_at_unix_secs,
        outcome_digest,
    )
}

#[derive(Default)]
struct MockRpcState {
    submitted_raw_txs: AsyncMutex<Vec<String>>,
    fail_send_raw_once: AtomicBool,
    send_calls: AtomicUsize,
    receipt_calls: AtomicUsize,
    receipt_block_hash: AsyncMutex<Option<B256>>,
    receipt_from: AsyncMutex<Option<Address>>,
    receipt_tx_hash_override: AsyncMutex<Option<B256>>,
    receipt_reverted: AtomicBool,
    receipts_by_tx: AsyncMutex<BTreeMap<B256, Value>>,
    logs: AsyncMutex<Vec<Value>>,
    canonical_block_hash: AsyncMutex<B256>,
    onchain_nonce: AsyncMutex<u64>,
    advance_clock_on_send: AsyncMutex<Option<(Arc<AtomicU64>, u64)>>,
}

async fn spawn_mock_rpc_server(state: Arc<MockRpcState>) -> Result<Url, String> {
    use tokio::io::AsyncBufReadExt;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _peer)) = listener.accept().await else {
                break;
            };
            let _ = socket.set_nodelay(true);
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut reader = tokio::io::BufReader::new(&mut socket);
                let mut line = String::new();
                let mut content_length: Option<usize> = None;
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse::<usize>().ok();
                    }
                    line.clear();
                }
                let Some(len) = content_length else {
                    return;
                };
                let mut body = vec![0u8; len];
                if reader.read_exact(&mut body).await.is_err() {
                    return;
                }
                let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));

                let resp_json = if let Some(arr) = parsed.as_array() {
                    let has_send_raw = arr.iter().any(|item| {
                        item.get("method").and_then(Value::as_str) == Some("eth_sendRawTransaction")
                    });
                    if has_send_raw && st.fail_send_raw_once.swap(false, Ordering::SeqCst) {
                        let _ = st.send_calls.fetch_add(1, Ordering::SeqCst);
                        let payload = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32000, "message": "ambiguous network timeout after broadcast" }
                        })
                        .to_string();
                        let http_resp = format!(
                            "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = socket.write_all(http_resp.as_bytes()).await;
                        return;
                    }
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        let id = item.get("id").cloned().unwrap_or_else(|| json!(1));
                        let method = item.get("method").and_then(Value::as_str).unwrap_or("");
                        let params = item
                            .get("params")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        out.push(handle_mock_rpc_method(method, &params, &id, &st).await);
                    }
                    Value::Array(out)
                } else {
                    let id = parsed.get("id").cloned().unwrap_or_else(|| json!(1));
                    let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
                    let params = parsed
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    handle_mock_rpc_method(method, &params, &id, &st).await
                };

                let payload = resp_json.to_string();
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

fn mock_block_response(id: &Value, hash: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "number": "0x19496e0",
            "hash": hash,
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
        }
    })
}

fn mock_receipt_response(
    id: &Value,
    tx_hash_hex: &str,
    blk_hash: B256,
    from: Address,
    status_hex: &str,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "transactionHash": tx_hash_hex,
            "transactionIndex": "0x0",
            "blockHash": format!("{blk_hash:#x}"),
            "blockNumber": "0x19496e0",
            "from": format!("{from:#x}"),
            "to": "0x000000000000000000000000000000000000dEaD",
            "cumulativeGasUsed": "0x5208",
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x3b9aca00",
            "contractAddress": Value::Null,
            "logs": [],
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "type": "0x2",
            "status": status_hex
        }
    })
}

async fn handle_mock_rpc_method(
    method: &str,
    params: &[Value],
    id: &Value,
    state: &MockRpcState,
) -> Value {
    match method {
        "eth_sendRawTransaction" => {
            let _ = state.send_calls.fetch_add(1, Ordering::SeqCst);
            let raw_hex = params
                .first()
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            state.submitted_raw_txs.lock().await.push(raw_hex.clone());
            if state.fail_send_raw_once.swap(false, Ordering::SeqCst) {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": "ambiguous network timeout after broadcast" }
                });
            }
            let raw_bytes = hex::decode(raw_hex.trim_start_matches("0x")).unwrap_or_default();
            let tx_hash = keccak256(&raw_bytes);
            if let Some((clock, new_ts)) = state.advance_clock_on_send.lock().await.as_ref() {
                clock.store(*new_ts, Ordering::SeqCst);
            }
            json!({ "jsonrpc": "2.0", "id": id, "result": format!("{tx_hash:#x}") })
        }
        "eth_getTransactionReceipt" => {
            let _ = state.receipt_calls.fetch_add(1, Ordering::SeqCst);
            let requested_tx_hex = params
                .first()
                .and_then(Value::as_str)
                .unwrap_or("0x0000000000000000000000000000000000000000000000000000000000000000");
            if let Ok(req_hash) = requested_tx_hex.parse::<B256>()
                && let Some(custom) = state.receipts_by_tx.lock().await.get(&req_hash).cloned()
            {
                return json!({ "jsonrpc": "2.0", "id": id, "result": custom });
            }
            let tx_hash_hex = state
                .receipt_tx_hash_override
                .lock()
                .await
                .map_or_else(|| requested_tx_hex.to_owned(), |h| format!("{h:#x}"));
            let from = state
                .receipt_from
                .lock()
                .await
                .unwrap_or(address!("0000000000000000000000000000000000000001"));
            let status_hex = if state.receipt_reverted.load(Ordering::SeqCst) {
                "0x0"
            } else {
                "0x1"
            };
            let maybe_blk = *state.receipt_block_hash.lock().await;
            maybe_blk.map_or_else(
                || json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }),
                |blk_hash| mock_receipt_response(id, &tx_hash_hex, blk_hash, from, status_hex),
            )
        }
        "eth_getBlockByHash" | "eth_getBlockByNumber" => {
            let hash = if method == "eth_getBlockByHash" {
                params
                    .first()
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("{:#x}", B256::ZERO), ToOwned::to_owned)
            } else {
                let canonical = *state.canonical_block_hash.lock().await;
                format!("{canonical:#x}")
            };
            mock_block_response(id, &hash)
        }
        "eth_getTransactionCount" => {
            let n = *state.onchain_nonce.lock().await;
            json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{n:x}") })
        }
        "eth_getLogs" => {
            let logs = state.logs.lock().await.clone();
            json!({ "jsonrpc": "2.0", "id": id, "result": logs })
        }
        "eth_call" => {
            let bal_hex = format!(
                "0x{}",
                hex::encode(U256::from(10_000_000_000_000_000_000u128).to_be_bytes::<32>())
            );
            json!({ "jsonrpc": "2.0", "id": id, "result": bal_hex })
        }
        "eth_getBalance" => {
            json!({ "jsonrpc": "2.0", "id": id, "result": "0x8ac7230489e80000" })
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("unsupported method {method}") }
        }),
    }
}

fn build_test_erpc_multi(endpoints: BTreeMap<Chain, Url>) -> Result<ErpcClient, RpcError> {
    let cfg = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )?;
    ErpcClient::new(cfg)
}

fn build_test_erpc(chain: Chain, url: Url) -> Result<ErpcClient, RpcError> {
    let mut endpoints = BTreeMap::new();
    endpoints.insert(chain, url);
    build_test_erpc_multi(endpoints)
}

#[test]
fn secret_material_redacts_debug_display_and_zeroizes_caller_buffers() {
    let mut raw_bytes = [0x3Au8; 32];
    let secret = SecretKeyMaterial::take_and_zeroize(&mut raw_bytes);
    assert_eq!(
        raw_bytes, [0u8; 32],
        "take_and_zeroize must wipe caller buffer"
    );
    assert_eq!(format!("{secret:?}"), "<REDACTED>", "Debug redacted");
    assert_eq!(format!("{secret}"), "<REDACTED>", "Display redacted");

    let pass = SecretPassphrase::from_string("super-secret-pass".to_owned());
    let pass_dbg = format!("{pass:?}");
    assert_eq!(pass_dbg, "<REDACTED>", "Passphrase Debug redacted");
    assert!(
        !pass_dbg.contains("super"),
        "Passphrase Debug never leaks plaintext"
    );

    let mut hex_buf = format!("0x{}", "55".repeat(32));
    let local = LocalPrivateKeySigner::from_hex_zeroizing(&mut hex_buf)
        .expect("valid synthetic hex key parses");
    assert!(
        hex_buf.is_empty() || hex_buf.bytes().all(|b| b == 0),
        "hex input string scrubbed after parsing"
    );
    let signer_dbg = format!("{local:?}");
    assert!(
        !signer_dbg.contains("55555555"),
        "LocalPrivateKeySigner Debug never leaks key bytes"
    );
    assert!(
        signer_dbg.contains("<REDACTED>"),
        "LocalPrivateKeySigner Debug shows redaction marker"
    );
}

#[test]
fn keystore_file_decrypts_on_demand_signs_eip1559_and_rejects_wrong_passphrase() {
    let dir = TempDir::new().expect("create temp dir");
    let ks_path = dir.path().join("wallet.json");
    fs::write(&ks_path, TEST_KEYSTORE_JSON).expect("write keystore fixture");

    let pass_file = dir.path().join("pass.secret");
    fs::write(&pass_file, format!("{TEST_KEYSTORE_PASS}\n")).expect("write pass file");

    let signer_mem = ExecutionSigner::KeystoreFile(
        KeystoreSigner::new(
            ks_path.clone(),
            TEST_KEYSTORE_ADDRESS,
            KeystorePassphraseSource::InMemory(SecretPassphrase::from_string(
                TEST_KEYSTORE_PASS.to_owned(),
            )),
        )
        .expect("build in-memory keystore signer"),
    );

    let signer_file = ExecutionSigner::KeystoreFile(
        KeystoreSigner::new(
            ks_path.clone(),
            TEST_KEYSTORE_ADDRESS,
            KeystorePassphraseSource::SecretFile(pass_file),
        )
        .expect("build secret-file keystore signer"),
    );

    assert!(
        !format!("{signer_mem:?}").contains(TEST_KEYSTORE_PASS),
        "KeystoreSigner Debug never leaks passphrase"
    );

    let sealed = SealedTxEnvelope {
        to: address!("000000000000000000000000000000000000bEEF"),
        value: U256::from(42u64),
        nonce: 9,
        data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
    };
    let fees = Eip1559FeeParams {
        max_fee_per_gas: 10_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 100_000,
    };

    let tx_mem = sign_sealed_tx_to_raw_rlp(&signer_mem, Chain::Base, &sealed, fees)
        .expect("keystore in-memory signing succeeds");
    let tx_file = sign_sealed_tx_to_raw_rlp(&signer_file, Chain::Base, &sealed, fees)
        .expect("keystore secret-file signing succeeds");

    assert_eq!(
        tx_mem.raw_eip2718, tx_file.raw_eip2718,
        "deterministic RFC6979 k256 signing matches across passphrase sources"
    );
    let (_decoded, recovered, hash) =
        decode_and_recover_eip1559_raw_rlp(&tx_mem.raw_eip2718).expect("decode signed RLP");
    assert_eq!(
        recovered, TEST_KEYSTORE_ADDRESS,
        "recovered EOA matches keystore address"
    );
    assert_eq!(hash, tx_mem.tx_hash, "decoded tx hash matches");

    let bad_signer = ExecutionSigner::KeystoreFile(
        KeystoreSigner::new(
            ks_path,
            TEST_KEYSTORE_ADDRESS,
            KeystorePassphraseSource::InMemory(SecretPassphrase::from_string(
                "wrong-passphrase".to_owned(),
            )),
        )
        .expect("construct wrong-pass keystore signer"),
    );
    let err = sign_sealed_tx_to_raw_rlp(&bad_signer, Chain::Base, &sealed, fees)
        .expect_err("wrong passphrase must fail decryption");
    assert!(
        matches!(err, ExecError::KeystoreError(_)),
        "expected KeystoreError, got {err:?}"
    );
}

#[test]
fn pre_broadcast_gate_rejects_expired_and_1byte_tampered_sealed_tx() {
    let signer = deterministic_signer(3).expect("signer");
    let now = 1_764_370_500;
    let bundle = sample_raw_bundle(
        Chain::EthereumMainnet,
        signer.address(),
        12,
        0,
        Vec::new(),
        now + 60,
    );
    let cert = issue_valid_certificate(&bundle);

    let ticket = verify_pre_broadcast_gate(&bundle, &cert, cert.approval_digest, now, None, &[])
        .expect("valid wave-0 bundle passes pre-broadcast gate");
    assert_eq!(
        ticket.execution_id(),
        bundle.compute_execution_id(),
        "ticket execution_id matches bundle"
    );

    let err_at_boundary =
        verify_pre_broadcast_gate(&bundle, &cert, cert.approval_digest, now + 60, None, &[])
            .expect_err("now == expires_at must be rejected");
    assert!(
        matches!(err_at_boundary, ExecError::CertificateExpired { .. }),
        "expected CertificateExpired, got {err_at_boundary:?}"
    );
    assert_eq!(
        err_at_boundary.diag_code(),
        DiagCode::E7003,
        "expired cert maps to E7003"
    );

    // 1-byte tamper in SealedTxEnvelope calldata rejected fail-closed!
    let mut tampered = bundle;
    if let Some(first_tx) = tampered.transactions.first_mut() {
        let mut mutated = first_tx.data.to_vec();
        if let Some(last) = mutated.last_mut() {
            *last ^= 0x01;
        }
        first_tx.data = Bytes::from(mutated.clone());
        if let LoweredPayload::RawCalldata { ref mut txs } = tampered.payload
            && let Some(raw_tx) = txs.first_mut()
        {
            raw_tx.call_data = Bytes::from(mutated);
        }
    }
    let err_tamper =
        verify_pre_broadcast_gate(&tampered, &cert, cert.approval_digest, now, None, &[])
            .expect_err("1-byte calldata tamper must invalidate certificate");
    assert!(
        matches!(err_tamper, ExecError::CertificateMismatch { .. }),
        "expected CertificateMismatch on 1-byte tamper, got {err_tamper:?}"
    );
}

fn encode_across_v3_funds_deposited_receipt(
    tx_hash: B256,
    blk_hash: B256,
    sender: Address,
    dst_asset: AssetId,
    deposit_id: u32,
    amount: U256,
) -> Value {
    let dst_chain = dst_asset.chain;
    let topic0 = keccak256(
        b"V3FundsDeposited(address,address,uint256,uint256,uint256,uint32,uint32,uint32,uint32,address,address,address,bytes)",
    );
    let out_tok = match dst_asset.kind {
        AssetKind::Erc20(t) => t,
        AssetKind::Native => canonical_wrapped_native(dst_chain),
    };
    let mut data = Vec::with_capacity(352);
    data.extend_from_slice(out_tok.into_word().as_slice());
    data.extend_from_slice(out_tok.into_word().as_slice());
    data.extend_from_slice(&amount.to_be_bytes::<32>());
    data.extend_from_slice(&amount.to_be_bytes::<32>());
    data.extend_from_slice(&U256::from(1_764_370_000u64).to_be_bytes::<32>());
    data.extend_from_slice(&U256::from(1_800_000_000u64).to_be_bytes::<32>());
    data.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
    data.extend_from_slice(sender.into_word().as_slice());
    data.extend_from_slice(&[0u8; 32]);
    data.extend_from_slice(&U256::from(320u64).to_be_bytes::<32>());
    data.extend_from_slice(&[0u8; 32]);
    json!({
        "transactionHash": format!("{tx_hash:#x}"),
        "transactionIndex": "0x0",
        "blockHash": format!("{blk_hash:#x}"),
        "blockNumber": "0x19496e0",
        "from": format!("{sender:#x}"),
        "to": format!("{ACROSS_V3_SPOKEPOOL_ETH:#x}"),
        "cumulativeGasUsed": "0x5208",
        "gasUsed": "0x5208",
        "effectiveGasPrice": "0x3b9aca00",
        "contractAddress": Value::Null,
        "logs": [{
            "address": format!("{ACROSS_V3_SPOKEPOOL_ETH:#x}"),
            "topics": [
                format!("{topic0:#x}"),
                format!("{:#x}", B256::from(U256::from(dst_chain.chain_id().0))),
                format!("{:#x}", B256::from(U256::from(deposit_id))),
                format!("{:#x}", sender.into_word()),
            ],
            "data": format!("0x{}", hex::encode(&data)),
            "blockHash": format!("{blk_hash:#x}"),
            "blockNumber": "0x19496e0",
            "transactionHash": format!("{tx_hash:#x}"),
            "transactionIndex": "0x0",
            "logIndex": "0x0",
            "removed": false
        }],
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "type": "0x2",
        "status": "0x1"
    })
}

fn encode_across_v3_filled_relay_log(
    blk_hash: B256,
    tx_hash: B256,
    sender: Address,
    dst_asset: AssetId,
    deposit_id: u32,
    amount: U256,
) -> Value {
    let topic0 = keccak256(
        b"FilledRelay(bytes32,bytes32,uint256,uint256,uint256,uint256,uint256,uint32,uint32,bytes32,bytes32,bytes32,bytes32,bytes32,(bytes32,bytes32,uint256,uint8))",
    );
    let out_tok = match dst_asset.kind {
        AssetKind::Erc20(t) => t,
        AssetKind::Native => canonical_wrapped_native(dst_asset.chain),
    };
    let mut data = Vec::with_capacity(480);
    data.extend_from_slice(out_tok.into_word().as_slice());
    data.extend_from_slice(out_tok.into_word().as_slice());
    data.extend_from_slice(&amount.to_be_bytes::<32>());
    data.extend_from_slice(&amount.to_be_bytes::<32>());
    data.extend_from_slice(&U256::from(Chain::EthereumMainnet.chain_id().0).to_be_bytes::<32>());
    data.extend_from_slice(&U256::from(1_800_000_000u64).to_be_bytes::<32>());
    data.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
    data.extend_from_slice(&[0u8; 32]);
    data.extend_from_slice(sender.into_word().as_slice());
    data.extend_from_slice(sender.into_word().as_slice());
    data.extend_from_slice(&[0u8; 32]);
    data.extend_from_slice(sender.into_word().as_slice());
    data.extend_from_slice(&[0u8; 32]);
    data.extend_from_slice(&amount.to_be_bytes::<32>());
    data.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
    json!({
        "address": format!("{ACROSS_V3_SPOKEPOOL_BASE:#x}"),
        "topics": [
            format!("{topic0:#x}"),
            format!("{:#x}", B256::from(U256::from(Chain::EthereumMainnet.chain_id().0))),
            format!("{:#x}", B256::from(U256::from(deposit_id))),
            format!("{:#x}", B256::repeat_byte(0x99)),
        ],
        "data": format!("0x{}", hex::encode(&data)),
        "blockHash": format!("{blk_hash:#x}"),
        "blockNumber": "0x19496e0",
        "transactionHash": format!("{tx_hash:#x}"),
        "transactionIndex": "0x0",
        "logIndex": "0x0",
        "removed": false
    })
}

struct Wave1Fixture {
    store: CrossChainSagaStore,
    saga_id: B256,
    claim: BoundarySubmissionClaim,
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper confirming Across source receipt and destination fill against loopback mock RPC"
)]
async fn confirm_across_wave1_source_and_dest(
    store: &CrossChainSagaStore,
    rpc_url: Url,
    rpc_state: &MockRpcState,
    saga_id: B256,
    sender: Address,
    dst_asset: AssetId,
    delivered: u64,
    now: u64,
) -> Result<(), String> {
    let src_tx_hash = b256!("4545454545454545454545454545454545454545454545454545454545454545");
    let src_blk_hash = b256!("7777777777777777777777777777777777777777777777777777777777777777");
    let deposit_id = 4242u32;
    *rpc_state.canonical_block_hash.lock().await = src_blk_hash;
    rpc_state.receipts_by_tx.lock().await.insert(
        src_tx_hash,
        encode_across_v3_funds_deposited_receipt(
            src_tx_hash,
            src_blk_hash,
            sender,
            dst_asset,
            deposit_id,
            U256::from(delivered),
        ),
    );
    let _ = store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0xAA)),
                approval_expires_at_unix_secs: now + 300,
                source_nonce_lease_digest: B256::repeat_byte(0xBB),
                source_tx_hash: src_tx_hash,
                now_unix_secs: now.saturating_sub(15),
            },
        )
        .map_err(|e| e.to_string())?;
    let mut eps = BTreeMap::new();
    eps.insert(Chain::EthereumMainnet, rpc_url.clone());
    eps.insert(Chain::Base, rpc_url);
    let erpc = build_test_erpc_multi(eps).map_err(|e| e.to_string())?;
    let verifier = ArrivalVerifier::new(&erpc);
    let src_conf = verifier
        .verify_source_tx_confirmation(store, saga_id, now.saturating_sub(10))
        .await
        .map_err(|e| e.to_string())?;
    let _ = store
        .record_source_confirmed(&src_conf)
        .map_err(|e| e.to_string())?;

    let fill_log = encode_across_v3_filled_relay_log(
        src_blk_hash,
        B256::repeat_byte(0xC1),
        sender,
        dst_asset,
        deposit_id,
        U256::from(delivered),
    );
    *rpc_state.logs.lock().await = vec![fill_log];
    let outcome = verifier
        .verify_arrival(
            &ArrivalVerificationRequest {
                src_chain: Chain::EthereumMainnet,
                dst_chain: Chain::Base,
                dst_asset,
                recipient: sender,
                min_amount_out: U256::from(1u64),
                probe: ArrivalProtocolProbe::AcrossV3 {
                    spoke_pool: ACROSS_V3_SPOKEPOOL_BASE,
                    deposit_id: U256::from(deposit_id),
                },
            },
            &ArrivalScanWindow {
                from_block: 26_515_160,
                to_block: 26_515_168,
                policy: ConfirmationPolicy::Finalized,
            },
        )
        .await
        .map_err(|e| format!("verify_arrival: {e}"))?;
    let ArrivalCheckOutcome::Finalized(arrival) = outcome else {
        return Err(format!("expected Finalized arrival, got {outcome:?}"));
    };
    let _ = store
        .finalize_and_reserve_credit(saga_id, &arrival, now.saturating_sub(5))
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture builder creating a PostAsyncApproved saga before submission claim acquisition"
)]
async fn setup_approved_wave1_saga(
    db_path: &Path,
    rpc_url: Url,
    rpc_state: &MockRpcState,
    sender: Address,
    exec_id: ExecutionId,
    dst_asset: AssetId,
    delivered: u64,
    approved_spend: u64,
    now: u64,
    approval_expires_at: u64,
) -> Result<(CrossChainSagaStore, B256), String> {
    let saga_id = b256!("1212121212121212121212121212121212121212121212121212121212121212");
    let store = CrossChainSagaStore::open(db_path).map_err(|e| e.to_string())?;
    let _ = store
        .create_saga(CreateSagaRequest {
            saga_id,
            boundary_id: BoundaryId(42),
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender,
            recipient: sender,
            expected_src_emitter: ACROSS_V3_SPOKEPOOL_ETH,
            expected_dst_asset: dst_asset,
            expected_dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
            expected_source_bridge_id: None,
            amount_in: U256::from(delivered),
            min_amount_out: U256::from(approved_spend),
            fill_deadline_unix_secs: now + 3_600,
            sla_timeout_unix_secs: now + 1_800,
            now_unix_secs: now.saturating_sub(20),
        })
        .map_err(|e| e.to_string())?;
    confirm_across_wave1_source_and_dest(
        &store, rpc_url, rpc_state, saga_id, sender, dst_asset, delivered, now,
    )
    .await?;
    let _ = store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_id,
            spend_amt: U256::from(approved_spend),
            expires_at_unix_secs: approval_expires_at,
            now_unix_secs: now.saturating_sub(2),
        })
        .map_err(|e| e.to_string())?;
    Ok((store, saga_id))
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture builder creating a verified live PostAsyncApproved saga and submission claim"
)]
async fn setup_live_wave1_claim(
    db_path: &Path,
    rpc_url: Url,
    rpc_state: &MockRpcState,
    sender: Address,
    attestation: &CertifiedWaveSpendAttestation,
    dst_asset: AssetId,
    delivered: u64,
    approved_spend: u64,
    now: u64,
    approval_expires_at: u64,
) -> Result<Wave1Fixture, String> {
    let (store, saga_id) = setup_approved_wave1_saga(
        db_path,
        rpc_url,
        rpc_state,
        sender,
        attestation.execution_id(),
        dst_asset,
        delivered,
        approved_spend,
        now,
        approval_expires_at,
    )
    .await?;
    let claim = store
        .acquire_submission_claim(BoundaryId(42), attestation, now.saturating_sub(1))
        .map_err(|e| e.to_string())?;
    Ok(Wave1Fixture {
        store,
        saga_id,
        claim,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn pre_broadcast_gate_enforces_wave1_store_backed_submission_claims() {
    let dir = TempDir::new().expect("create tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(4).expect("signer");
    let now = 1_764_370_500;
    let wave1_bundle = sample_raw_bundle(
        Chain::Base,
        signer.address(),
        4,
        1,
        vec![BoundaryId(42)],
        now + 60,
    );
    let base_native = AssetId::native(Chain::Base);
    let (wave1_cert, wave1_att) =
        simulate_and_certify_wave_bundle(&wave1_bundle, base_native).expect("simulate wave1");
    let wave1_exec_id = wave1_bundle.compute_execution_id();
    let d = 1_000_000_000_000_000u64;
    assert_eq!(wave1_att.certified_debit_amount(), U256::from(d));

    // 1. Missing store / missing claims MUST fail closed!
    let err_missing = verify_pre_broadcast_gate(
        &wave1_bundle,
        &wave1_cert,
        wave1_cert.approval_digest,
        now,
        None,
        &[],
    )
    .expect_err("wave > 0 without store-backed claim must fail");
    assert!(matches!(
        err_missing,
        ExecError::MissingBoundaryReservation {
            boundary_id: BoundaryId(42)
        }
    ));

    // 2. Approved spend below REVM-certified debit (d - 1 < d) MUST fail closed at claim acquisition!
    let (under_store, _under_saga) = setup_approved_wave1_saga(
        &dir.path().join("under.redb"),
        url.clone(),
        &state,
        signer.address(),
        wave1_exec_id,
        base_native,
        d * 2,
        d - 1,
        now,
        now + 60,
    )
    .await
    .expect("setup under");
    assert!(matches!(
        under_store.acquire_submission_claim(BoundaryId(42), &wave1_att, now.saturating_sub(1)),
        Err(BridgeError::ApprovalInvalid { .. })
    ));

    // 3. Valid live store-backed claim passes at `now` and rejects once expired!
    let ok_fx = setup_live_wave1_claim(
        &dir.path().join("ok.redb"),
        url,
        &state,
        signer.address(),
        &wave1_att,
        base_native,
        d * 2,
        d,
        now,
        now + 30,
    )
    .await
    .expect("setup ok");
    let ticket = verify_pre_broadcast_gate(
        &wave1_bundle,
        &wave1_cert,
        wave1_cert.approval_digest,
        now,
        Some(&ok_fx.store),
        std::slice::from_ref(&ok_fx.claim),
    )
    .expect("valid live store-backed wave-1 claim passes");
    assert_eq!(ticket.execution_id(), wave1_exec_id, "ticket matches");
    assert!(matches!(
        verify_pre_broadcast_gate(
            &wave1_bundle,
            &wave1_cert,
            wave1_cert.approval_digest,
            now + 30,
            Some(&ok_fx.store),
            std::slice::from_ref(&ok_fx.claim),
        ),
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn b1_boundary_gate_rejects_erc20_calldata_debit_exceeding_approved_spend() {
    let dir = TempDir::new().expect("create tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(6).expect("signer");
    let now = 1_764_370_500;
    let usdc_base = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let mut transfer_data = vec![0xa9, 0x05, 0x9c, 0xbb]; // ERC-20 transfer(address,uint256)
    transfer_data.extend_from_slice(
        address!("000000000000000000000000000000000000dEaD")
            .into_word()
            .as_slice(),
    );
    transfer_data.extend_from_slice(&U256::from(2_000u64).to_be_bytes::<32>());

    let mut bundle = sample_raw_bundle(
        Chain::Base,
        signer.address(),
        7,
        1,
        vec![BoundaryId(42)],
        now + 60,
    );
    bundle.target_address = usdc_base;
    bundle.native_value = U256::ZERO;
    bundle
        .verified_codehashes
        .insert(usdc_base, keccak256(TEST_ERC20_MOCK_BYTECODE));
    if let Some(tx0) = bundle.transactions.first_mut() {
        tx0.to = usdc_base;
        tx0.value = U256::ZERO;
        tx0.data = Bytes::from(transfer_data.clone());
    }
    if let LoweredPayload::RawCalldata { ref mut txs } = bundle.payload
        && let Some(raw0) = txs.first_mut()
    {
        raw0.to = usdc_base;
        raw0.value = U256::ZERO;
        raw0.call_data = Bytes::from(transfer_data);
    }
    let dst_asset = AssetId::erc20(Chain::Base, usdc_base);
    let (cert, att) = simulate_and_certify_wave_bundle(&bundle, dst_asset).expect("simulate erc20");
    let exec_id = bundle.compute_execution_id();
    assert_eq!(att.certified_debit_amount(), U256::from(2_000u64));

    let (small_store, _small_saga) = setup_approved_wave1_saga(
        &dir.path().join("small.redb"),
        url.clone(),
        &state,
        signer.address(),
        exec_id,
        dst_asset,
        5_000,
        1_999,
        now,
        now + 60,
    )
    .await
    .expect("setup small");
    assert!(matches!(
        small_store.acquire_submission_claim(BoundaryId(42), &att, now.saturating_sub(1)),
        Err(BridgeError::ApprovalInvalid { .. })
    ));

    let exact_fx = setup_live_wave1_claim(
        &dir.path().join("exact.redb"),
        url,
        &state,
        signer.address(),
        &att,
        dst_asset,
        5_000,
        2_000,
        now,
        now + 60,
    )
    .await
    .expect("setup exact");
    let ticket = verify_pre_broadcast_gate(
        &bundle,
        &cert,
        cert.approval_digest,
        now,
        Some(&exact_fx.store),
        &[exact_fx.claim],
    )
    .expect("exact ERC-20 debit passes");
    assert_eq!(ticket.execution_id(), exec_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn broadcaster_rejects_dry_run_and_missing_cert_before_rpc() {
    let dir = TempDir::new().expect("create tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn mock RPC");
    let signer = deterministic_signer(8).expect("signer");
    let now = 1_764_370_500;
    let bundle = sample_raw_bundle(Chain::Base, signer.address(), 5, 0, Vec::new(), now + 120);
    let cert = issue_valid_certificate(&bundle);
    let journal = ExecutionJournal::open(dir.path().join("dry.redb")).expect("open journal");
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        journal,
        clock,
    )
    .expect("broadcaster");

    let dry_run_auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::DryRunPreview,
    };
    let err_dry = broadcaster
        .broadcast_bundle(&dry_run_auth, &signer)
        .await
        .expect_err("dry-run must be rejected");
    assert!(
        matches!(err_dry, ExecError::MissingCertificate { .. }),
        "expected MissingCertificate on dry-run, got {err_dry:?}"
    );

    let missing_cert_auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: None,
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let err_missing = broadcaster
        .broadcast_bundle(&missing_cert_auth, &signer)
        .await
        .expect_err("missing cert must be rejected");
    assert!(
        matches!(err_missing, ExecError::MissingCertificate { .. }),
        "expected MissingCertificate on None cert, got {err_missing:?}"
    );
    assert_eq!(
        state.send_calls.load(Ordering::SeqCst),
        0,
        "zero RPC calls on dry-run or missing cert"
    );
}

async fn submit_and_verify_ambiguous_send(
    broadcaster: &Broadcaster,
    state: &MockRpcState,
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    signer: &ExecutionSigner,
    now: u64,
) -> Result<B256, String> {
    state.fail_send_raw_once.store(true, Ordering::SeqCst);
    let live_auth = BroadcastAuthorization {
        bundle,
        certificate: Some(cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let send_err = broadcaster
        .broadcast_bundle(&live_auth, signer)
        .await
        .err()
        .ok_or_else(|| "ambiguous RPC timeout must return BroadcastFailed".to_owned())?;
    if !matches!(send_err, ExecError::BroadcastFailed { .. }) {
        return Err(format!("expected BroadcastFailed, got {send_err:?}"));
    }
    let submitted_hex = state
        .submitted_raw_txs
        .lock()
        .await
        .first()
        .cloned()
        .ok_or_else(|| "submitted raw tx was not captured".to_owned())?;
    let raw_bytes =
        hex::decode(submitted_hex.trim_start_matches("0x")).map_err(|err| err.to_string())?;
    let tx0 = bundle
        .transactions
        .first()
        .ok_or_else(|| "missing tx 0".to_owned())?;
    verify_signed_tx_matches_sealed(
        &raw_bytes,
        0,
        Chain::Base,
        signer.address(),
        tx0,
        Eip1559FeeParams {
            max_fee_per_gas: bundle.max_fee_per_gas,
            max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
            gas_limit: bundle.gas_limit,
        },
    )
    .map_err(|err| err.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn broadcaster_journals_before_send_blocks_duplicate_nonce_recovers_and_handles_reorg() {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join("exec_journal.redb");
    let state = Arc::new(MockRpcState::default());
    let canonical_blk = b256!("7777777777777777777777777777777777777777777777777777777777777777");
    *state.canonical_block_hash.lock().await = canonical_blk;
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn mock RPC");

    let signer = deterministic_signer(9).expect("signer");
    let now = 1_764_370_500;
    let bundle = sample_raw_bundle(Chain::Base, signer.address(), 5, 0, Vec::new(), now + 120);
    let cert = issue_valid_certificate(&bundle);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url.clone()).expect("erpc"),
        ExecutionJournal::open(&db_path).expect("open redb journal"),
        clock.clone(),
    )
    .expect("broadcaster");

    // 1. Ambiguous RPC timeout right after Journal-Before-Broadcast!
    let verified_tx_hash =
        submit_and_verify_ambiguous_send(&broadcaster, &state, &bundle, &cert, &signer, now)
            .await
            .expect("ambiguous broadcast verified");

    // 2. Crash & restart: reopen redb from disk and assert duplicate nonce is blocked!
    drop(broadcaster);
    let recovered_journal = ExecutionJournal::open(&db_path).expect("reopen redb after crash");
    let pending = recovered_journal
        .list_pending_entries()
        .expect("list pending");
    assert_eq!(pending.len(), 1, "crashed entry survives restart");
    assert_eq!(
        pending.first().expect("entry").state,
        TxJournalState::ReservedPendingBroadcast,
        "state persists across crash"
    );

    let recovered = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        recovered_journal,
        clock,
    )
    .expect("rebuild broadcaster");
    let mut different_bundle = bundle.clone();
    different_bundle.bundle_id = 99;
    let different_cert = issue_valid_certificate(&different_bundle);
    let dup_auth = BroadcastAuthorization {
        bundle: &different_bundle,
        certificate: Some(&different_cert),
        expected_approval_digest: different_cert.approval_digest,
        now_unix_secs: now + 1,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let dup_err = recovered
        .broadcast_bundle(&dup_auth, &signer)
        .await
        .expect_err("duplicate nonce after restart rejected");
    assert!(matches!(
        dup_err,
        ExecError::NonceLeaseConflict {
            requested_nonce: 5,
            ..
        }
    ));
    assert_eq!(state.send_calls.load(Ordering::SeqCst), 1);

    // 3. Reconcile Confirmed -> then simulate reorg evicting canonical_blk!
    *state.receipt_block_hash.lock().await = Some(canonical_blk);
    *state.receipt_from.lock().await = Some(signer.address());
    let exec_id = bundle.compute_execution_id();
    let confirmed = recovered
        .reconcile_journal_entry(exec_id, 0, now + 15)
        .await
        .expect("reconcile confirmed");
    assert_eq!(
        confirmed,
        ReconciliationOutcome::Confirmed {
            tx_hash: verified_tx_hash,
            block_hash: canonical_blk,
            block_number: 26_515_168,
            evm_succeeded: true,
            logs: Vec::new(),
        }
    );

    *state.canonical_block_hash.lock().await =
        b256!("9999999999999999999999999999999999999999999999999999999999999999");
    let reorged = recovered
        .reconcile_journal_entry(exec_id, 0, now + 30)
        .await
        .expect("reconcile reorg");
    assert_eq!(
        reorged,
        ReconciliationOutcome::Reorged {
            tx_hash: verified_tx_hash,
            evicted_block_hash: canonical_blk,
        }
    );
    let lease = recovered
        .journal()
        .load_nonce_lease(Chain::Base, signer.address(), 5)
        .expect("load lease")
        .expect("lease");
    assert_eq!(lease.status, LeaseStatus::Active, "reorg re-locks lease");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn reconciliation_persists_reverted_status_and_rejects_mismatched_receipt_identity() {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join("reconcile_revert.redb");
    let state = Arc::new(MockRpcState::default());
    let canonical_blk = b256!("7777777777777777777777777777777777777777777777777777777777777777");
    *state.canonical_block_hash.lock().await = canonical_blk;
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn mock RPC");

    let signer = deterministic_signer(13).expect("signer");
    let now = 1_764_370_600;
    let bundle = sample_raw_bundle(Chain::Base, signer.address(), 8, 0, Vec::new(), now + 120);
    let cert = issue_valid_certificate(&bundle);
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url.clone()).expect("erpc"),
        ExecutionJournal::open(&db_path).expect("open journal"),
        clock.clone(),
    )
    .expect("broadcaster");
    let auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let sent = broadcaster
        .broadcast_bundle(&auth, &signer)
        .await
        .expect("broadcast succeeds");
    let tx_hash = sent.transactions.first().expect("tx 0").tx_hash;
    let exec_id = bundle.compute_execution_id();

    // 1. Mismatched receipt.transaction_hash MUST fail closed without confirming.
    *state.receipt_block_hash.lock().await = Some(canonical_blk);
    *state.receipt_from.lock().await = Some(signer.address());
    *state.receipt_tx_hash_override.lock().await = Some(B256::repeat_byte(0xFE));
    let bad_hash = broadcaster
        .reconcile_journal_entry(exec_id, 0, now + 5)
        .await
        .expect_err("mismatched receipt tx_hash rejected");
    assert!(matches!(bad_hash, ExecError::BroadcastFailed { .. }));

    // 2. Mismatched receipt.from MUST fail closed without confirming.
    *state.receipt_tx_hash_override.lock().await = None;
    *state.receipt_from.lock().await = Some(address!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"));
    let bad_from = broadcaster
        .reconcile_journal_entry(exec_id, 0, now + 6)
        .await
        .expect_err("mismatched receipt from rejected");
    assert!(matches!(bad_from, ExecError::SenderMismatch { .. }));

    // 3. Reverted receipt (status=0x0) persists ReceiptExecutionStatus::Reverted across restarts!
    *state.receipt_from.lock().await = Some(signer.address());
    state.receipt_reverted.store(true, Ordering::SeqCst);
    let first = broadcaster
        .reconcile_journal_entry(exec_id, 0, now + 10)
        .await
        .expect("reconcile reverted");
    assert_eq!(
        first,
        ReconciliationOutcome::Confirmed {
            tx_hash,
            block_hash: canonical_blk,
            block_number: 26_515_168,
            evm_succeeded: false,
            logs: Vec::new(),
        }
    );

    drop(broadcaster);
    let reopened = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(&db_path).expect("reopen journal"),
        clock,
    )
    .expect("rebuild");
    let second = reopened
        .reconcile_journal_entry(exec_id, 0, now + 20)
        .await
        .expect("re-reconcile after restart");
    assert_eq!(
        second,
        ReconciliationOutcome::Confirmed {
            tx_hash,
            block_hash: canonical_blk,
            block_number: 26_515_168,
            evm_succeeded: false,
            logs: Vec::new(),
        },
        "reverted status must NEVER flip to evm_succeeded=true on subsequent reconciliation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn superseded_journal_entry_cannot_clobber_newer_nonce_lease() {
    let dir = TempDir::new().expect("create tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(15).expect("signer");
    let now = 1_764_370_500;
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(dir.path().join("lease_own.redb")).expect("open journal"),
        clock,
    )
    .expect("broadcaster");

    let mut bundle_a =
        sample_raw_bundle(Chain::Base, signer.address(), 42, 0, Vec::new(), now + 120);
    bundle_a.max_fee_per_gas = 80_000_000_000;
    bundle_a.max_priority_fee_per_gas = 2_000_000_000;
    let cert_a = issue_valid_certificate(&bundle_a);
    let exec_a = bundle_a.compute_execution_id();

    let mut bundle_b = bundle_a.clone();
    bundle_b.bundle_id = 8;
    bundle_b.max_fee_per_gas = 90_000_000_000;
    bundle_b.max_priority_fee_per_gas = 3_000_000_000;
    let cert_b = issue_valid_certificate(&bundle_b);
    let exec_b = bundle_b.compute_execution_id();

    let auth_a = BroadcastAuthorization {
        bundle: &bundle_a,
        certificate: Some(&cert_a),
        expected_approval_digest: cert_a.approval_digest,
        now_unix_secs: now,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let receipt_a = broadcaster
        .broadcast_bundle(&auth_a, &signer)
        .await
        .expect("broadcast exec_a");
    let hash_a = receipt_a.transactions.first().expect("tx0").tx_hash;

    let _ = broadcaster
        .journal()
        .mark_replaced(
            exec_a,
            0,
            B256::repeat_byte(0xBB),
            90_000_000_000,
            2_250_000_000,
            now + 5,
        )
        .expect("replace exec_a");

    let auth_b = BroadcastAuthorization {
        bundle: &bundle_b,
        certificate: Some(&cert_b),
        expected_approval_digest: cert_b.approval_digest,
        now_unix_secs: now + 6,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let _ = broadcaster
        .broadcast_bundle(&auth_b, &signer)
        .await
        .expect("broadcast exec_b at same nonce 42");

    // Mutating stale exec_a MUST be rejected and NEVER touch exec_b's active lease!
    let stale_err = broadcaster
        .journal()
        .mark_confirmed(
            exec_a,
            0,
            TxConfirmation {
                tx_hash: hash_a,
                block_hash: B256::repeat_byte(0x99),
                block_number: 100,
                execution_status: ReceiptExecutionStatus::Succeeded,
                now_unix_secs: now + 10,
                logs: Vec::new(),
            },
        )
        .expect_err("stale entry cannot mutate superseded lease");
    assert!(
        matches!(stale_err, ExecError::JournalTransitionError { .. }),
        "expected JournalTransitionError, got {stale_err:?}"
    );

    let lease = broadcaster
        .journal()
        .load_nonce_lease(Chain::Base, signer.address(), 42)
        .expect("load lease")
        .expect("lease exists");
    assert_eq!(lease.execution_id, exec_b, "lease remains owned by exec_b");
    assert_eq!(lease.status, LeaseStatus::Active, "lease remains Active");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn external_unsigned_wallet_export_and_tampered_signed_tx_rejection() {
    let dir = TempDir::new().expect("create tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn mock RPC");
    let real_signer = deterministic_signer(11).expect("signer");
    let external_signer = ExecutionSigner::UnsignedExternal {
        sender: real_signer.address(),
        mode: ExternalWalletMode::WalletConnect,
    };
    let now = 1_764_370_500;
    let bundle = sample_raw_bundle(
        Chain::EthereumMainnet,
        real_signer.address(),
        21,
        0,
        Vec::new(),
        now + 120,
    );
    let cert = issue_valid_certificate(&bundle);
    let auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let journal = ExecutionJournal::open(dir.path().join("ext.redb")).expect("open journal");
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::EthereumMainnet, url).expect("erpc"),
        journal,
        clock,
    )
    .expect("broadcaster");

    assert!(
        matches!(
            broadcaster.broadcast_bundle(&auth, &external_signer).await,
            Err(ExecError::ExternalSigningRequired { .. })
        ),
        "UnsignedExternal cannot sign locally"
    );
    let envelopes = broadcaster
        .prepare_unsigned_bundle(
            &auth,
            real_signer.address(),
            ExternalWalletMode::WalletConnect,
        )
        .expect("prepare unsigned bundle");
    let first_env = envelopes.first().expect("1 unsigned envelope");

    // Tampered externally signed tx (nonce 22 != 21) rejected BEFORE journal/RPC!
    let mut tampered_sealed = bundle.transactions.first().expect("tx 0").clone();
    tampered_sealed.nonce = 22;
    let fees = Eip1559FeeParams {
        max_fee_per_gas: bundle.max_fee_per_gas,
        max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
        gas_limit: bundle.gas_limit,
    };
    let tampered_signed =
        sign_sealed_tx_to_raw_rlp(&real_signer, Chain::EthereumMainnet, &tampered_sealed, fees)
            .expect("sign tampered");
    assert!(
        matches!(
            broadcaster
                .broadcast_externally_signed_bundle(&auth, &[tampered_signed.raw_eip2718])
                .await,
            Err(ExecError::EnvelopeTampered {
                tx_index: 0,
                field: "nonce"
            })
        ),
        "tampered externally signed tx rejected"
    );
    assert_eq!(
        state.send_calls.load(Ordering::SeqCst),
        0,
        "tampered tx makes zero RPC calls"
    );

    let sig = real_signer
        .sign_prehash(&first_env.signature_hash)
        .expect("external signs prehash");
    let assembled = assemble_externally_signed_eip1559_tx(
        Chain::EthereumMainnet,
        real_signer.address(),
        bundle.transactions.first().expect("tx 0"),
        fees,
        sig,
    )
    .expect("assemble valid signed tx");
    let receipt = broadcaster
        .broadcast_externally_signed_bundle(&auth, &[assembled.raw_eip2718])
        .await
        .expect("valid externally signed bundle broadcasts");
    assert_eq!(
        receipt.transactions.first().expect("tx 0").tx_hash,
        assembled.tx_hash,
        "receipt tx_hash matches"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[expect(
    clippy::too_many_lines,
    reason = "tests maxFee, priorityFee, self-replacement, and exact 12.5% boundary checks"
)]
async fn journal_replacement_enforces_minimum_12_5_percent_fee_bump() {
    let dir = TempDir::new().expect("create tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(17).expect("signer");
    let now = 1_764_370_500;
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::EthereumMainnet, url).expect("erpc"),
        ExecutionJournal::open(dir.path().join("bump.redb")).expect("open journal"),
        clock,
    )
    .expect("broadcaster");

    let mut bundle = sample_raw_bundle(
        Chain::EthereumMainnet,
        signer.address(),
        10,
        0,
        Vec::new(),
        now + 120,
    );
    bundle.max_fee_per_gas = 80_000_000_000;
    bundle.max_priority_fee_per_gas = 2_000_000_000;
    let cert = issue_valid_certificate(&bundle);
    let exec_id = bundle.compute_execution_id();
    let repl_hash = b256!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    let auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let receipt = broadcaster
        .broadcast_bundle(&auth, &signer)
        .await
        .expect("broadcast orig");
    let orig_hash = receipt.transactions.first().expect("tx0").tx_hash;

    let err = broadcaster
        .journal()
        .mark_replaced(
            exec_id,
            0,
            repl_hash,
            89_999_999_999,
            2_250_000_000,
            now + 5,
        )
        .expect_err("sub-12.5% maxFee replacement rejected");
    assert!(
        matches!(
            err,
            ExecError::FeeBumpInsufficient {
                fee: FeeKind::MaxFee,
                min_required: 90_000_000_000,
                ..
            }
        ),
        "expected FeeBumpInsufficient(90 gwei), got {err:?}"
    );

    // Sub-12.5% priority fee bump MUST also be rejected even when maxFee is bumped!
    let prio_err = broadcaster
        .journal()
        .mark_replaced(
            exec_id,
            0,
            repl_hash,
            90_000_000_000,
            2_249_999_999,
            now + 5,
        )
        .expect_err("sub-12.5% priorityFee replacement rejected");
    assert!(
        matches!(
            prio_err,
            ExecError::FeeBumpInsufficient {
                fee: FeeKind::PriorityFee,
                min_required: 2_250_000_000,
                ..
            }
        ),
        "expected PriorityFee FeeBumpInsufficient(2.25 gwei), got {prio_err:?}"
    );

    // Self-replacement (same tx hash) MUST be rejected!
    let self_err = broadcaster
        .journal()
        .mark_replaced(
            exec_id,
            0,
            orig_hash,
            90_000_000_000,
            2_250_000_000,
            now + 5,
        )
        .expect_err("self-replacement rejected");
    assert!(
        matches!(self_err, ExecError::JournalTransitionError { .. }),
        "expected self-replacement JournalTransitionError, got {self_err:?}"
    );

    let updated = broadcaster
        .journal()
        .mark_replaced(
            exec_id,
            0,
            repl_hash,
            90_000_000_000,
            2_250_000_000,
            now + 6,
        )
        .expect("exact 12.5% replacement on both fees succeeds");
    assert_eq!(
        updated.state,
        TxJournalState::Replaced {
            original_tx_hash: orig_hash,
            replacement_tx_hash: repl_hash,
            replacement_max_fee_per_gas: 90_000_000_000,
        },
        "state transitioned to Replaced"
    );
}

fn sample_two_tx_bundle(
    chain: Chain,
    sender: Address,
    nonce: u64,
    expires_at: u64,
) -> LoweredBundle {
    let target = address!("000000000000000000000000000000000000dEaD");
    let data0 = Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
    let data1 = Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd, 0x02]);
    let value = U256::from(500_000_000_000_000u64);
    let mut bundle = sample_raw_bundle(chain, sender, nonce, 0, Vec::new(), expires_at);
    bundle.native_value = value.saturating_mul(U256::from(2u64));
    bundle.transactions = vec![
        SealedTxEnvelope {
            to: target,
            value,
            nonce,
            data: data0.clone(),
        },
        SealedTxEnvelope {
            to: target,
            value,
            nonce: nonce.saturating_add(1),
            data: data1.clone(),
        },
    ];
    bundle.payload = LoweredPayload::RawCalldata {
        txs: vec![
            RawCallTx {
                to: target,
                value,
                call_data: data0,
            },
            RawCallTx {
                to: target,
                value,
                call_data: data1,
            },
        ],
    };
    bundle
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies SystemWallClock, near-expiry safety margin, and chunk-boundary M1 rollovers end-to-end"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn m1_broadcaster_enforces_system_wall_clock_and_mid_bundle_expiry() {
    let dir = TempDir::new().expect("create tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn mock RPC");
    let signer = deterministic_signer(21).expect("signer");

    // 1. Default Broadcaster::new uses SystemWallClock and rejects past expiry even with backdated caller_now!
    let past_bundle = sample_raw_bundle(
        Chain::Base,
        signer.address(),
        1,
        0,
        Vec::new(),
        1_700_000_000,
    );
    let past_cert = issue_valid_certificate(&past_bundle);
    let wall_broadcaster = Broadcaster::new(
        build_test_erpc(Chain::Base, url.clone()).expect("erpc"),
        ExecutionJournal::open(dir.path().join("wall.redb")).expect("journal"),
    )
    .expect("wall broadcaster");
    let backdated_auth = BroadcastAuthorization {
        bundle: &past_bundle,
        certificate: Some(&past_cert),
        expected_approval_digest: past_cert.approval_digest,
        now_unix_secs: 1_699_999_000,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let wall_err = wall_broadcaster
        .broadcast_bundle(&backdated_auth, &signer)
        .await
        .expect_err("SystemWallClock rejects backdated caller timestamp");
    assert!(
        matches!(wall_err, ExecError::CertificateExpired { .. }),
        "expected CertificateExpired from live wall clock, got {wall_err:?}"
    );
    assert_eq!(state.send_calls.load(Ordering::SeqCst), 0, "zero RPC calls");

    // 2a. Near-expiry safety margin: when remaining lifetime <= safety margin (2s), Broadcaster
    // automatically drops to per-tx live-clock checks so tx #1 aborts if clock rolls past expiry!
    let now = 1_764_370_500;
    let clock_atomic = Arc::new(AtomicU64::new(now));
    *state.advance_clock_on_send.lock().await = Some((Arc::clone(&clock_atomic), now + 5));
    let two_tx = sample_two_tx_bundle(Chain::Base, signer.address(), 10, now + 2);
    let two_cert = issue_valid_certificate(&two_tx);
    let exec_id_near = two_tx.compute_execution_id();
    let det_broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url.clone()).expect("erpc"),
        ExecutionJournal::open(dir.path().join("mid.redb")).expect("journal"),
        BroadcastClock::Deterministic(clock_atomic),
    )
    .expect("det broadcaster");
    let two_auth = BroadcastAuthorization {
        bundle: &two_tx,
        certificate: Some(&two_cert),
        expected_approval_digest: two_cert.approval_digest,
        now_unix_secs: now,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let mid_err = det_broadcaster
        .broadcast_bundle(&two_auth, &signer)
        .await
        .expect_err("tx #1 must abort when live clock crosses expires_at");
    assert!(
        matches!(mid_err, ExecError::CertificateExpired { .. }),
        "expected CertificateExpired on tx #1, got {mid_err:?}"
    );
    assert_eq!(
        state.send_calls.load(Ordering::SeqCst),
        1,
        "only tx #0 sent before deadline rollover"
    );
    let tx0_row = det_broadcaster
        .journal()
        .load_entry(exec_id_near, 0)
        .expect("load tx0")
        .expect("tx0 exists");
    let tx1_row = det_broadcaster
        .journal()
        .load_entry(exec_id_near, 1)
        .expect("load tx1")
        .expect("tx1 exists");
    assert!(
        matches!(tx0_row.state, TxJournalState::Broadcasted { .. }),
        "tx #0 succeeded before rollover and must be durably Broadcasted"
    );
    assert_eq!(
        tx1_row.state,
        TxJournalState::ReservedPendingBroadcast,
        "tx #1 aborted before send and must remain ReservedPendingBroadcast"
    );

    // 2b. Multi-chunk expiry rollover: with max_send_batch_size(1) and ample initial headroom
    // (60s), clock rolling past expires_at after chunk #0 aborts chunk #1 before send!
    let chunk_clock = Arc::new(AtomicU64::new(now));
    *state.advance_clock_on_send.lock().await = Some((Arc::clone(&chunk_clock), now + 65));
    let chunk_tx = sample_two_tx_bundle(Chain::Base, signer.address(), 20, now + 60);
    let chunk_cert = issue_valid_certificate(&chunk_tx);
    let chunk_broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(dir.path().join("mid_chunk.redb")).expect("journal"),
        BroadcastClock::Deterministic(chunk_clock),
    )
    .expect("chunk broadcaster")
    .with_max_send_batch_size(1);
    let chunk_auth = BroadcastAuthorization {
        bundle: &chunk_tx,
        certificate: Some(&chunk_cert),
        expected_approval_digest: chunk_cert.approval_digest,
        now_unix_secs: now,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let chunk_err = chunk_broadcaster
        .broadcast_bundle(&chunk_auth, &signer)
        .await
        .expect_err("chunk #1 must abort when live clock crosses expires_at");
    assert!(
        matches!(chunk_err, ExecError::CertificateExpired { .. }),
        "expected CertificateExpired on chunk #1, got {chunk_err:?}"
    );
    assert_eq!(
        state.send_calls.load(Ordering::SeqCst),
        2,
        "only chunk #0 sent before chunk #1 deadline rollover"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn m3_crash_before_send_resumes_persisted_raw_tx_without_stranding_nonce() {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join("m3_resume.redb");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn mock RPC");
    let signer = deterministic_signer(23).expect("signer");
    let now = 1_764_370_500;
    let bundle = sample_raw_bundle(Chain::Base, signer.address(), 14, 0, Vec::new(), now + 120);
    let cert = issue_valid_certificate(&bundle);
    let exec_id = bundle.compute_execution_id();
    let tx0 = bundle.transactions.first().expect("tx0");
    let signed_tx = sign_sealed_tx_to_raw_rlp(
        &signer,
        Chain::Base,
        tx0,
        Eip1559FeeParams {
            max_fee_per_gas: bundle.max_fee_per_gas,
            max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
            gas_limit: bundle.gas_limit,
        },
    )
    .expect("sign tx0");

    // 1. Simulate crash strictly AFTER durable redb reservation (ambiguous RPC send error)!
    let init_auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    {
        state.fail_send_raw_once.store(true, Ordering::SeqCst);
        let init_broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url.clone()).expect("erpc"),
            ExecutionJournal::open(&db_path).expect("open journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("init broadcaster");
        assert!(matches!(
            init_broadcaster.broadcast_bundle(&init_auth, &signer).await,
            Err(ExecError::BroadcastFailed { .. })
        ));
    }

    // 2. Reopen after crash: exact raw_eip2718 survived and resume_pending_broadcast submits it!
    let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 5)));
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url.clone()).expect("erpc"),
        ExecutionJournal::open(&db_path).expect("reopen journal"),
        clock.clone(),
    )
    .expect("broadcaster");
    let persisted = broadcaster
        .journal()
        .load_entry(exec_id, 0)
        .expect("load")
        .expect("entry survived");
    assert_eq!(
        persisted.raw_eip2718.as_slice(),
        signed_tx.raw_eip2718.as_ref(),
        "exact raw_eip2718 persisted in redb"
    );

    let resumed = broadcaster
        .resume_pending_broadcast(exec_id, 0, None, None, now + 5)
        .await
        .expect("resume submits persisted raw tx");
    assert_eq!(resumed.tx_hash, signed_tx.tx_hash, "resumed exact tx hash");
    assert_eq!(state.send_calls.load(Ordering::SeqCst), 2);

    // 3. Also prove idempotent broadcast_bundle retry after crash-before-send succeeds!
    let broadcaster2 = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(dir.path().join("m3_idempotent.redb")).expect("open journal 2"),
        clock,
    )
    .expect("broadcaster2");
    state.fail_send_raw_once.store(true, Ordering::SeqCst);
    let retry_auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now + 5,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    assert!(matches!(
        broadcaster2.broadcast_bundle(&retry_auth, &signer).await,
        Err(ExecError::BroadcastFailed { .. })
    ));
    let retry_receipt = broadcaster2
        .broadcast_bundle(&retry_auth, &signer)
        .await
        .expect("same-bundle retry resumes cleanly without NonceLeaseConflict");
    assert_eq!(
        retry_receipt.transactions.first().expect("tx0").tx_hash,
        signed_tx.tx_hash
    );
    assert_eq!(state.send_calls.load(Ordering::SeqCst), 4);
}

#[derive(Clone, Copy)]
enum MockTxReceiptOutcome {
    Succeeded,
    Reverted,
}

fn mock_custom_receipt_value(
    tx_hash: B256,
    blk_hash: B256,
    from: Address,
    outcome: MockTxReceiptOutcome,
) -> Value {
    let status_hex = match outcome {
        MockTxReceiptOutcome::Succeeded => "0x1",
        MockTxReceiptOutcome::Reverted => "0x0",
    };
    json!({
        "transactionHash": format!("{tx_hash:#x}"),
        "transactionIndex": "0x0",
        "blockHash": format!("{blk_hash:#x}"),
        "blockNumber": "0x19496e0",
        "from": format!("{from:#x}"),
        "to": "0x000000000000000000000000000000000000dEaD",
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

fn write_legacy_v1_pending_entry_to_redb(
    db_path: &Path,
    exec_id: ExecutionId,
    bundle: &LoweredBundle,
    sender: Address,
    raw_tx_digest: B256,
    now: u64,
) -> Result<(), String> {
    const JOURNAL_TBL: TableDefinition<'_, &[u8; 36], &[u8]> =
        TableDefinition::new("execution_journal");
    const LEASE_TBL: TableDefinition<'_, &[u8; 36], &[u8]> = TableDefinition::new("nonce_leases");
    const META_TBL: TableDefinition<'_, &str, u64> = TableDefinition::new("journal_meta");
    const PENDING_IDX_TBL: TableDefinition<'_, &[u8; 36], ()> =
        TableDefinition::new("pending_journal_index");
    let tx0 = bundle
        .transactions
        .first()
        .ok_or_else(|| "missing tx0".to_owned())?;
    let tx_env_hash = tx0.tx_digest(bundle.chain, sender);
    let legacy_entry_json = json!({
        "execution_id": exec_id,
        "tx_index": 0u32,
        "chain": bundle.chain,
        "sender": sender,
        "nonce": tx0.nonce,
        "tx_envelope_hash": tx_env_hash,
        "raw_tx_digest": raw_tx_digest,
        "max_fee_per_gas": bundle.max_fee_per_gas,
        "max_priority_fee_per_gas": bundle.max_priority_fee_per_gas,
        "created_at_unix_secs": now,
        "updated_at_unix_secs": now,
        "state": "reserved_pending_broadcast"
    });
    let lease_json = json!({
        "chain": bundle.chain,
        "sender": sender,
        "nonce": tx0.nonce,
        "execution_id": exec_id,
        "tx_index": 0u32,
        "tx_envelope_hash": tx_env_hash,
        "status": "active",
        "leased_at_unix_secs": now
    });
    let mut j_key = [0u8; 36];
    if let Some(dst) = j_key.get_mut(..32) {
        dst.copy_from_slice(exec_id.0.as_slice());
    }
    let mut l_key = [0u8; 36];
    if let Some(dst) = l_key.get_mut(..8) {
        dst.copy_from_slice(&bundle.chain.chain_id().0.to_be_bytes());
    }
    if let Some(dst) = l_key.get_mut(8..28) {
        dst.copy_from_slice(sender.as_slice());
    }
    if let Some(dst) = l_key.get_mut(28..36) {
        dst.copy_from_slice(&tx0.nonce.to_be_bytes());
    }
    let db = RedbDatabase::open(db_path).map_err(|e| e.to_string())?;
    let write_txn = db.begin_write().map_err(|e| e.to_string())?;
    let _ = write_txn.delete_table(META_TBL);
    let _ = write_txn.delete_table(PENDING_IDX_TBL);
    {
        let mut jt = write_txn
            .open_table(JOURNAL_TBL)
            .map_err(|e| e.to_string())?;
        let mut lt = write_txn.open_table(LEASE_TBL).map_err(|e| e.to_string())?;
        let jb = serde_json::to_vec(&legacy_entry_json).map_err(|e| e.to_string())?;
        let lb = serde_json::to_vec(&lease_json).map_err(|e| e.to_string())?;
        let _ = jt
            .insert(&j_key, jb.as_slice())
            .map_err(|e| e.to_string())?;
        let _ = lt
            .insert(&l_key, lb.as_slice())
            .map_err(|e| e.to_string())?;
    }
    write_txn.commit().map_err(|e| e.to_string())
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper exercising fresh Wave-1 crash recovery with live store-backed claim"
)]
async fn verify_fresh_wave1_resume_succeeds(
    dir: &TempDir,
    url: Url,
    state: &MockRpcState,
    signer: &ExecutionSigner,
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    att: &CertifiedWaveSpendAttestation,
    now: u64,
) -> Result<u64, String> {
    let debit = 1_000_000_000_000_000u64;
    let exec_id = bundle.compute_execution_id();
    let fx2 = setup_live_wave1_claim(
        &dir.path().join("r2_b1_saga2.redb"),
        url.clone(),
        state,
        signer.address(),
        att,
        AssetId::native(Chain::Base),
        debit * 2,
        debit,
        now,
        now + 40,
    )
    .await?;
    let b2 = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).map_err(|e| e.to_string())?,
        ExecutionJournal::open(dir.path().join("r2_b1_j2.redb")).map_err(|e| e.to_string())?,
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 5))),
    )
    .map_err(|e| e.to_string())?;
    state.fail_send_raw_once.store(true, Ordering::SeqCst);
    let auth2 = BroadcastAuthorization {
        bundle,
        certificate: Some(cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: Some(&fx2.store),
        boundary_claims: std::slice::from_ref(&fx2.claim),
        mode: ExecutionMode::LiveBroadcast,
    };
    let _ = b2.broadcast_bundle(&auth2, signer).await;
    let resumed = b2
        .resume_pending_broadcast(exec_id, 0, Some(&fx2.store), None, now + 5)
        .await
        .map_err(|e| e.to_string())?;
    Ok(resumed.nonce)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r2_b1_recovery_enforces_persisted_deadlines_and_live_saga_claim() {
    let dir = TempDir::new().expect("tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(31).expect("signer");
    let now = 1_764_370_500;
    let debit = 1_000_000_000_000_000u64;
    let bundle = sample_raw_bundle(
        Chain::Base,
        signer.address(),
        18,
        1,
        vec![BoundaryId(42)],
        now + 120,
    );
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();
    let fx = setup_live_wave1_claim(
        &dir.path().join("r2_b1_saga.redb"),
        url.clone(),
        &state,
        signer.address(),
        &att,
        AssetId::native(Chain::Base),
        debit * 2,
        debit,
        now,
        now + 40,
    )
    .await
    .expect("wave1 fixture");

    let clock_atomic = Arc::new(AtomicU64::new(now));
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url.clone()).expect("erpc"),
        ExecutionJournal::open(dir.path().join("r2_b1_j.redb")).expect("journal"),
        BroadcastClock::Deterministic(Arc::clone(&clock_atomic)),
    )
    .expect("broadcaster");
    state.fail_send_raw_once.store(true, Ordering::SeqCst);
    let auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: Some(&fx.store),
        boundary_claims: std::slice::from_ref(&fx.claim),
        mode: ExecutionMode::LiveBroadcast,
    };
    assert!(matches!(
        broadcaster.broadcast_bundle(&auth, &signer).await,
        Err(ExecError::BroadcastFailed { .. })
    ));

    // 1. Missing saga_store rejected on Wave-1 pending entry.
    assert!(matches!(
        broadcaster
            .resume_pending_broadcast(exec_id, 0, None, None, now + 5)
            .await,
        Err(ExecError::MissingBoundaryReservation {
            boundary_id: BoundaryId(42)
        })
    ));
    // 2. Clock past persisted approval_expires_at (now+40 < bundle now+120) rejects even with backdated caller_now!
    clock_atomic.store(now + 40, Ordering::SeqCst);
    assert!(matches!(
        broadcaster
            .resume_pending_broadcast(exec_id, 0, Some(&fx.store), None, now + 1)
            .await,
        Err(ExecError::CertificateExpired { .. })
    ));
    // 3. Releasing a bound claim after Broadcaster bound tx hashes MUST fail closed (R3-B2),
    //    and resuming against a store lacking the live claim MUST fail closed!
    clock_atomic.store(now + 10, Ordering::SeqCst);
    assert!(matches!(
        fx.store.release_submission_claim(fx.claim),
        Err(BridgeError::IllegalSagaTransition { .. })
    ));
    let empty_saga_store =
        CrossChainSagaStore::open(dir.path().join("r2_b1_empty_saga.redb")).expect("empty store");
    assert!(matches!(
        broadcaster
            .resume_pending_broadcast(exec_id, 0, Some(&empty_saga_store), None, now + 10)
            .await,
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));
    assert_eq!(
        state.send_calls.load(Ordering::SeqCst),
        1,
        "zero extra RPC sends"
    );

    // 4. Fresh Wave-1 crash with live unexpired claim resumes cleanly!
    let nonce =
        verify_fresh_wave1_resume_succeeds(&dir, url, &state, &signer, &bundle, &cert, &att, now)
            .await
            .expect("valid live claim before deadline resumes cleanly");
    assert_eq!(nonce, 18);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r2_b2_submission_claim_serialized_against_custody_hold_and_binds_outcome_digest() {
    let dir = TempDir::new().expect("tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(33).expect("signer");
    let now = 1_764_370_500;
    let debit = 1_000_000_000_000_000u64;
    let bundle = sample_raw_bundle(
        Chain::Base,
        signer.address(),
        25,
        1,
        vec![BoundaryId(42)],
        now + 90,
    );
    let (_cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();
    let fx = setup_live_wave1_claim(
        &dir.path().join("r2_b2.redb"),
        url,
        &state,
        signer.address(),
        &att,
        AssetId::native(Chain::Base),
        debit * 2,
        debit,
        now,
        now + 60,
    )
    .await
    .expect("wave1 fixture");

    // 1. Active unexpired submission claim atomically blocks RecoverableCustodyHold AND re-approval!
    assert!(matches!(
        fx.store
            .enter_recoverable_custody_hold(fx.saga_id, "attempted hold while active", now + 5),
        Err(BridgeError::IllegalSagaTransition { .. })
    ));
    assert!(matches!(
        fx.store.approve_post_async(ApprovePostAsyncRequest {
            saga_id: fx.saga_id,
            post_exec_id: ExecutionId(B256::repeat_byte(0xEE)),
            spend_amt: U256::from(debit),
            expires_at_unix_secs: now + 100,
            now_unix_secs: now + 5,
        }),
        Err(BridgeError::IllegalSagaTransition { .. })
    ));

    // 2. Different certificate simulation_outcome_digest fails gate even with matching approval_digest!
    let tampered_cert = SimulationCertificate::new_authenticated(
        exec_id.0,
        bundle.block_ref,
        bundle.mandate_hash,
        bundle.expires_at_unix_secs,
        B256::repeat_byte(0x55),
    );
    assert!(matches!(
        verify_pre_broadcast_gate(
            &bundle,
            &tampered_cert,
            tampered_cert.approval_digest,
            now + 5,
            Some(&fx.store),
            std::slice::from_ref(&fx.claim),
        ),
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));

    // 3. Linear-handle release consumes unbound claim, invalidates its persisted claim_id, and unblocks hold!
    let released_claim_id = fx.claim.claim_id();
    fx.store
        .release_submission_claim(fx.claim)
        .expect("release unbound claim");
    assert!(matches!(
        fx.store.verify_active_submission_claim(
            released_claim_id,
            fx.saga_id,
            BoundaryId(42),
            exec_id,
            now + 6,
        ),
        Err(BridgeError::ApprovalInvalid { .. })
    ));
    let held = fx
        .store
        .enter_recoverable_custody_hold(fx.saga_id, "safe hold after release", now + 7)
        .expect("hold succeeds once claim released");
    assert_eq!(held.state, SagaState::RecoverableCustodyHold);
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper isolating reverted second-envelope settlement rejection"
)]
async fn assert_reverted_second_tx_blocks_settlement(
    dir: &TempDir,
    url: Url,
    state: &MockRpcState,
    signer: &ExecutionSigner,
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    att: &CertifiedWaveSpendAttestation,
    tx1_hash: B256,
    blk: B256,
    now: u64,
) -> Result<(), String> {
    let total_debit = 1_000_000_000_000_000u64;
    let exec_id = bundle.compute_execution_id();
    let fx_rev = setup_live_wave1_claim(
        &dir.path().join("r2_m1_rev.redb"),
        url.clone(),
        state,
        signer.address(),
        att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await?;
    let b_rev = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).map_err(|e| e.to_string())?,
        ExecutionJournal::open(dir.path().join("r2_m1_jrev.redb")).map_err(|e| e.to_string())?,
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
    )
    .map_err(|e| e.to_string())?;
    let auth_rev = BroadcastAuthorization {
        bundle,
        certificate: Some(cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: Some(&fx_rev.store),
        boundary_claims: std::slice::from_ref(&fx_rev.claim),
        mode: ExecutionMode::LiveBroadcast,
    };
    let _ = b_rev
        .broadcast_bundle(&auth_rev, signer)
        .await
        .map_err(|e| e.to_string())?;
    state.receipts_by_tx.lock().await.insert(
        tx1_hash,
        mock_custom_receipt_value(
            tx1_hash,
            blk,
            signer.address(),
            MockTxReceiptOutcome::Reverted,
        ),
    );
    match b_rev
        .verify_and_settle_post_async_saga(&fx_rev.store, fx_rev.saga_id, exec_id, now + 10)
        .await
    {
        Err(ExecError::JournalTransitionError { tx_index: 1, .. }) => Ok(()),
        other => Err(format!(
            "expected JournalTransitionError(tx_index=1), got {other:?}"
        )),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r2_m1_multi_envelope_settlement_rejects_partial_or_reverted_bundle() {
    let dir = TempDir::new().expect("tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(35).expect("signer");
    let now = 1_764_370_500;
    let total_debit = 1_000_000_000_000_000u64;
    let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 40, now + 120);
    bundle.wave = 1;
    bundle.required_boundaries = vec![BoundaryId(42)];
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();
    let fx = setup_live_wave1_claim(
        &dir.path().join("r2_m1_a.redb"),
        url.clone(),
        &state,
        signer.address(),
        &att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await
    .expect("wave1 fixture");
    let blk = *state.canonical_block_hash.lock().await;
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url.clone()).expect("erpc"),
        ExecutionJournal::open(dir.path().join("r2_m1_ja.redb")).expect("journal"),
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
    )
    .expect("broadcaster");
    let auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: Some(&fx.store),
        boundary_claims: std::slice::from_ref(&fx.claim),
        mode: ExecutionMode::LiveBroadcast,
    };
    let receipt = broadcaster
        .broadcast_bundle(&auth, &signer)
        .await
        .expect("broadcast 2-tx wave-1 bundle");
    let tx0 = receipt.transactions.first().expect("tx0").tx_hash;
    let tx1 = receipt.transactions.get(1).expect("tx1").tx_hash;

    // 1. Only tx #0 confirmed (tx #1 still pending) MUST fail closed!
    state.receipts_by_tx.lock().await.insert(
        tx0,
        mock_custom_receipt_value(tx0, blk, signer.address(), MockTxReceiptOutcome::Succeeded),
    );
    assert!(matches!(
        broadcaster
            .verify_and_settle_post_async_saga(&fx.store, fx.saga_id, exec_id, now + 10)
            .await,
        Err(ExecError::JournalTransitionError { tx_index: 1, .. })
    ));

    // 2. Separate 2-tx run where tx #1 REVERTS (status=0x0) MUST fail closed!
    assert_reverted_second_tx_blocks_settlement(
        &dir, url, &state, &signer, &bundle, &cert, &att, tx1, blk, now,
    )
    .await
    .expect("reverted tx1 rejected");

    // 3. Once BOTH tx #0 and tx #1 succeed canonically on bundle A, settlement succeeds!
    state.receipts_by_tx.lock().await.insert(
        tx1,
        mock_custom_receipt_value(tx1, blk, signer.address(), MockTxReceiptOutcome::Succeeded),
    );
    let settled = broadcaster
        .verify_and_settle_post_async_saga(&fx.store, fx.saga_id, exec_id, now + 15)
        .await
        .expect("both succeeded envelopes settle cleanly");
    assert_eq!(settled.state, SagaState::Settled);
    fx.store.verify_store_invariants().expect("invariants pass");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r2_m10_legacy_pending_journal_entry_backfills_only_with_authorized_matching_bytes() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("r2_m10_legacy.redb");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(37).expect("signer");
    let now = 1_764_370_500;
    let bundle = sample_raw_bundle(Chain::Base, signer.address(), 55, 0, Vec::new(), now + 120);
    let cert = issue_valid_certificate(&bundle);
    let exec_id = bundle.compute_execution_id();
    let tx0 = bundle.transactions.first().expect("tx0");
    let signed_tx = sign_sealed_tx_to_raw_rlp(
        &signer,
        Chain::Base,
        tx0,
        Eip1559FeeParams {
            max_fee_per_gas: bundle.max_fee_per_gas,
            max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
            gas_limit: bundle.gas_limit,
        },
    )
    .expect("sign tx0");

    // 1. Initialize tables then write a genuine pre-v2 JSON row (missing schema_version, raw_eip2718, deadlines).
    drop(ExecutionJournal::open(&db_path).expect("init tables"));
    write_legacy_v1_pending_entry_to_redb(
        &db_path,
        exec_id,
        &bundle,
        signer.address(),
        signed_tx.tx_hash,
        now,
    )
    .expect("inject legacy v1 row");

    let journal = ExecutionJournal::open(&db_path).expect("reopen with legacy row");
    let pending = journal
        .list_pending_entries()
        .expect("legacy scan succeeds");
    assert_eq!(pending.len(), 1);
    let legacy = pending.first().expect("legacy row");
    assert_eq!(legacy.schema_version, 0, "legacy row defaults to schema 0");
    assert!(
        legacy.raw_eip2718.is_empty(),
        "legacy row lacks raw_eip2718"
    );

    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        journal,
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 5))),
    )
    .expect("broadcaster");
    // 2. Direct resume before backfill fails closed with zero RPC sends!
    assert!(matches!(
        broadcaster
            .resume_pending_broadcast(exec_id, 0, None, None, now + 5)
            .await,
        Err(ExecError::JournalTransitionError { .. })
    ));
    assert_eq!(state.send_calls.load(Ordering::SeqCst), 0);

    // 3. Backfill with 1-bit tampered raw bytes fails closed!
    let mut bad_raw = signed_tx.raw_eip2718.to_vec();
    if let Some(b) = bad_raw.last_mut() {
        *b ^= 0x01;
    }
    assert!(
        broadcaster
            .journal()
            .backfill_legacy_pending_entry(BackfillPendingTxRequest {
                execution_id: exec_id,
                tx_index: 0,
                raw_eip2718: bad_raw,
                bundle: &bundle,
                certificate: &cert,
                expected_approval_digest: cert.approval_digest,
                saga_store: None,
                boundary_claims: &[],
                now_unix_secs: now + 5,
            })
            .is_err(),
        "tampered backfill bytes rejected"
    );

    // 4. Backfill with authorized matching signed bytes upgrades schema -> v2 and unblocks resume!
    let upgraded = broadcaster
        .journal()
        .backfill_legacy_pending_entry(BackfillPendingTxRequest {
            execution_id: exec_id,
            tx_index: 0,
            raw_eip2718: signed_tx.raw_eip2718.to_vec(),
            bundle: &bundle,
            certificate: &cert,
            expected_approval_digest: cert.approval_digest,
            saga_store: None,
            boundary_claims: &[],
            now_unix_secs: now + 5,
        })
        .expect("authorized backfill upgrades legacy row");
    assert_eq!(upgraded.schema_version, CURRENT_JOURNAL_SCHEMA_VERSION);
    let resumed = broadcaster
        .resume_pending_broadcast(exec_id, 0, None, None, now + 5)
        .await
        .expect("resumes cleanly after authorized backfill");
    assert_eq!(resumed.tx_hash, signed_tx.tx_hash);
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper injecting genuine pre-v2 Broadcasted/Confirmed journal rows into redb"
)]
fn write_legacy_v1_broadcast_or_confirmed_entry_to_redb(
    db_path: &Path,
    exec_id: ExecutionId,
    tx_index: u32,
    bundle: &LoweredBundle,
    sender: Address,
    tx_hash: B256,
    state_json: &Value,
    lease_status: &str,
    now: u64,
) -> Result<(), String> {
    const JOURNAL_TBL: TableDefinition<'_, &[u8; 36], &[u8]> =
        TableDefinition::new("execution_journal");
    const LEASE_TBL: TableDefinition<'_, &[u8; 36], &[u8]> = TableDefinition::new("nonce_leases");
    const META_TBL: TableDefinition<'_, &str, u64> = TableDefinition::new("journal_meta");
    const PENDING_IDX_TBL: TableDefinition<'_, &[u8; 36], ()> =
        TableDefinition::new("pending_journal_index");
    let tx_idx_usize = usize::try_from(tx_index).map_err(|e| e.to_string())?;
    let tx = bundle
        .transactions
        .get(tx_idx_usize)
        .ok_or_else(|| format!("missing tx {tx_index}"))?;
    let tx_env_hash = tx.tx_digest(bundle.chain, sender);
    let legacy_entry_json = json!({
        "execution_id": exec_id,
        "tx_index": tx_index,
        "chain": bundle.chain,
        "sender": sender,
        "nonce": tx.nonce,
        "tx_envelope_hash": tx_env_hash,
        "raw_tx_digest": tx_hash,
        "max_fee_per_gas": bundle.max_fee_per_gas,
        "max_priority_fee_per_gas": bundle.max_priority_fee_per_gas,
        "created_at_unix_secs": now,
        "updated_at_unix_secs": now,
        "state": state_json
    });
    let lease_json = json!({
        "chain": bundle.chain,
        "sender": sender,
        "nonce": tx.nonce,
        "execution_id": exec_id,
        "tx_index": tx_index,
        "tx_envelope_hash": tx_env_hash,
        "status": lease_status,
        "leased_at_unix_secs": now
    });
    let mut j_key = [0u8; 36];
    if let Some(dst) = j_key.get_mut(..32) {
        dst.copy_from_slice(exec_id.0.as_slice());
    }
    if let Some(dst) = j_key.get_mut(32..36) {
        dst.copy_from_slice(&tx_index.to_be_bytes());
    }
    let mut l_key = [0u8; 36];
    if let Some(dst) = l_key.get_mut(..8) {
        dst.copy_from_slice(&bundle.chain.chain_id().0.to_be_bytes());
    }
    if let Some(dst) = l_key.get_mut(8..28) {
        dst.copy_from_slice(sender.as_slice());
    }
    if let Some(dst) = l_key.get_mut(28..36) {
        dst.copy_from_slice(&tx.nonce.to_be_bytes());
    }
    let db = RedbDatabase::open(db_path).map_err(|e| e.to_string())?;
    let write_txn = db.begin_write().map_err(|e| e.to_string())?;
    let _ = write_txn.delete_table(META_TBL);
    let _ = write_txn.delete_table(PENDING_IDX_TBL);
    {
        let mut jt = write_txn
            .open_table(JOURNAL_TBL)
            .map_err(|e| e.to_string())?;
        let mut lt = write_txn.open_table(LEASE_TBL).map_err(|e| e.to_string())?;
        let jb = serde_json::to_vec(&legacy_entry_json).map_err(|e| e.to_string())?;
        let lb = serde_json::to_vec(&lease_json).map_err(|e| e.to_string())?;
        let _ = jt
            .insert(&j_key, jb.as_slice())
            .map_err(|e| e.to_string())?;
        let _ = lt
            .insert(&l_key, lb.as_slice())
            .map_err(|e| e.to_string())?;
    }
    write_txn.commit().map_err(|e| e.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r3_b2_bound_claim_refuses_release_and_rejects_concurrent_acquisition() {
    let dir = TempDir::new().expect("tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(41).expect("signer");
    let now = 1_764_370_500;
    let debit = 1_000_000_000_000_000u64;
    let bundle = sample_raw_bundle(
        Chain::Base,
        signer.address(),
        60,
        1,
        vec![BoundaryId(42)],
        now + 120,
    );
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let fx = setup_live_wave1_claim(
        &dir.path().join("r3_b2_saga.redb"),
        url.clone(),
        &state,
        signer.address(),
        &att,
        AssetId::native(Chain::Base),
        debit * 2,
        debit,
        now,
        now + 90,
    )
    .await
    .expect("wave1 fixture");

    // 1. Exclusive single-owner acquisition: 2nd concurrent caller MUST fail closed!
    let dup_claim = fx.store.acquire_submission_claim(BoundaryId(42), &att, now);
    assert!(
        matches!(dup_claim, Err(BridgeError::IllegalSagaTransition { .. })),
        "concurrent unexpired submission claim acquisition must fail closed, got {dup_claim:?}"
    );

    // 2. Once Broadcaster binds tx hashes onto claim (even on ambiguous RPC failure),
    //    release_submission_claim(claim) MUST fail closed!
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(dir.path().join("r3_b2_j.redb")).expect("journal"),
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
    )
    .expect("broadcaster");
    state.fail_send_raw_once.store(true, Ordering::SeqCst);
    let auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: Some(&fx.store),
        boundary_claims: std::slice::from_ref(&fx.claim),
        mode: ExecutionMode::LiveBroadcast,
    };
    assert!(matches!(
        broadcaster.broadcast_bundle(&auth, &signer).await,
        Err(ExecError::BroadcastFailed { .. })
    ));
    let rel_err = fx
        .store
        .release_submission_claim(fx.claim)
        .expect_err("bound claim must refuse release");
    assert!(matches!(rel_err, BridgeError::IllegalSagaTransition { .. }));
}

fn seed_legacy_two_tx_wave1_rows(
    db_path: &Path,
    signer: &ExecutionSigner,
    bundle: &LoweredBundle,
    blk: B256,
    now: u64,
) -> Result<(B256, B256, Vec<Vec<u8>>), String> {
    let exec_id = bundle.compute_execution_id();
    let fees = Eip1559FeeParams {
        max_fee_per_gas: bundle.max_fee_per_gas,
        max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
        gas_limit: bundle.gas_limit,
    };
    let s0 = sign_sealed_tx_to_raw_rlp(
        signer,
        Chain::Base,
        bundle.transactions.first().ok_or("missing tx0")?,
        fees,
    )
    .map_err(|e| e.to_string())?;
    let s1 = sign_sealed_tx_to_raw_rlp(
        signer,
        Chain::Base,
        bundle.transactions.get(1).ok_or("missing tx1")?,
        fees,
    )
    .map_err(|e| e.to_string())?;
    drop(ExecutionJournal::open(db_path).map_err(|e| e.to_string())?);
    write_legacy_v1_broadcast_or_confirmed_entry_to_redb(
        db_path,
        exec_id,
        0,
        bundle,
        signer.address(),
        s0.tx_hash,
        &json!({ "confirmed": { "tx_hash": s0.tx_hash, "block_hash": blk, "block_number": 26_515_168u64, "execution_status": "succeeded" } }),
        "released_confirmed",
        now,
    )?;
    write_legacy_v1_broadcast_or_confirmed_entry_to_redb(
        db_path,
        exec_id,
        1,
        bundle,
        signer.address(),
        s1.tx_hash,
        &json!({ "broadcasted": { "tx_hash": s1.tx_hash } }),
        "active",
        now,
    )?;
    Ok((
        s0.tx_hash,
        s1.tx_hash,
        vec![s0.raw_eip2718.to_vec(), s1.raw_eip2718.to_vec()],
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r3_m10_legacy_broadcast_and_confirmed_wave1_backfill_settles_without_rebroadcast() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("r3_m10_j.redb");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(43).expect("signer");
    let now = 1_764_370_500;
    let total_debit = 1_000_000_000_000_000u64;
    let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 70, now + 120);
    bundle.wave = 1;
    bundle.required_boundaries = vec![BoundaryId(42)];
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();
    let fx = setup_live_wave1_claim(
        &dir.path().join("r3_m10_saga.redb"),
        url.clone(),
        &state,
        signer.address(),
        &att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await
    .expect("wave1 fixture");
    let blk = *state.canonical_block_hash.lock().await;
    let (tx0_hash, tx1_hash, all_raw) =
        seed_legacy_two_tx_wave1_rows(&db_path, &signer, &bundle, blk, now).expect("seed legacy");
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(&db_path).expect("reopen journal"),
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 10))),
    )
    .expect("broadcaster");

    assert!(
        broadcaster
            .verify_and_settle_post_async_saga(&fx.store, fx.saga_id, exec_id, now + 5)
            .await
            .is_err(),
        "un-backfilled legacy rows must fail settlement"
    );
    let make_req = |tx_index, ts| BackfillLegacyBroadcastRequest {
        execution_id: exec_id,
        tx_index,
        all_bundle_raw_eip2718: &all_raw,
        bundle: &bundle,
        certificate: &cert,
        expected_approval_digest: cert.approval_digest,
        saga_store: Some(&fx.store),
        boundary_claims: std::slice::from_ref(&fx.claim),
        now_unix_secs: ts,
    };
    for tx_index in [0u32, 1u32] {
        let up = broadcaster
            .journal()
            .backfill_legacy_broadcast_metadata(make_req(tx_index, now + 6))
            .expect("legacy broadcast/confirmed backfill succeeds");
        assert_eq!(up.schema_version, CURRENT_JOURNAL_SCHEMA_VERSION);
        assert_eq!(up.total_bundle_txs, 2);
        assert_eq!(
            up.boundary_claim_refs.first().map(|r| r.claim_id),
            Some(fx.claim.claim_id())
        );
    }
    assert!(
        broadcaster
            .journal()
            .backfill_legacy_broadcast_metadata(make_req(0, now + 7))
            .is_err(),
        "v2 row must reject legacy backfill"
    );
    for tx_hash in [tx0_hash, tx1_hash] {
        state.receipts_by_tx.lock().await.insert(
            tx_hash,
            mock_custom_receipt_value(
                tx_hash,
                blk,
                signer.address(),
                MockTxReceiptOutcome::Succeeded,
            ),
        );
    }
    let settled = broadcaster
        .verify_and_settle_post_async_saga(&fx.store, fx.saga_id, exec_id, now + 10)
        .await
        .expect("backfilled legacy Wave-1 rows settle cleanly without rebroadcast");
    assert_eq!(settled.state, SagaState::Settled);
    assert_eq!(state.send_calls.load(Ordering::SeqCst), 0);
}

fn assert_unrelated_signed_tx_rejected_by_claim_bind(
    fx: &Wave1Fixture,
    signer: &ExecutionSigner,
    bundle: &LoweredBundle,
    now: u64,
) -> Result<(), String> {
    let fees = Eip1559FeeParams {
        max_fee_per_gas: bundle.max_fee_per_gas,
        max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
        gas_limit: bundle.gas_limit,
    };
    let mut bogus_sealed = bundle
        .transactions
        .first()
        .ok_or_else(|| "missing tx0".to_owned())?
        .clone();
    bogus_sealed.value = U256::from(123u64);
    let bogus_signed = sign_sealed_tx_to_raw_rlp(signer, Chain::Base, &bogus_sealed, fees)
        .map_err(|e| e.to_string())?;
    let valid_tx1 = sign_sealed_tx_to_raw_rlp(
        signer,
        Chain::Base,
        bundle
            .transactions
            .get(1)
            .ok_or_else(|| "missing tx1".to_owned())?,
        fees,
    )
    .map_err(|e| e.to_string())?;
    if fx
        .store
        .bind_submission_claim_envelopes(
            &fx.claim,
            bundle,
            &[
                bogus_signed.raw_eip2718.to_vec(),
                valid_tx1.raw_eip2718.to_vec(),
            ],
            now,
        )
        .is_ok()
    {
        return Err("unrelated signed tx must fail bind_submission_claim_envelopes".to_owned());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r4_m1_journal_precedes_claim_binding_and_unbound_resume_fails_closed() {
    let dir = TempDir::new().expect("tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(45).expect("signer");
    let now = 1_764_370_500;
    let total_debit = 1_000_000_000_000_000u64;
    let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 80, now + 120);
    bundle.wave = 1;
    bundle.required_boundaries = vec![BoundaryId(42)];
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();

    let mk_fx = async |name: &str| {
        let path = dir.path().join(name);
        setup_live_wave1_claim(
            &path,
            url.clone(),
            &state,
            signer.address(),
            &att,
            AssetId::native(Chain::Base),
            total_debit * 2,
            total_debit,
            now,
            now + 90,
        )
        .await
    };
    let fx_bound = mk_fx("r4_m1_bound.redb").await.expect("bound fixture");
    let fx_unbound = mk_fx("r4_m1_unbound.redb").await.expect("unbound fixture");
    assert_eq!(fx_bound.claim.claim_id(), fx_unbound.claim.claim_id());
    assert_unrelated_signed_tx_rejected_by_claim_bind(&fx_unbound, &signer, &bundle, now)
        .expect("unrelated tx rejected");

    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(dir.path().join("r4_m1_j.redb")).expect("journal"),
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 2))),
    )
    .expect("broadcaster");
    state.fail_send_raw_once.store(true, Ordering::SeqCst);
    let auth_bound = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: Some(&fx_bound.store),
        boundary_claims: std::slice::from_ref(&fx_bound.claim),
        mode: ExecutionMode::LiveBroadcast,
    };
    assert!(matches!(
        broadcaster.broadcast_bundle(&auth_bound, &signer).await,
        Err(ExecError::BroadcastFailed { .. })
    ));
    assert_eq!(
        broadcaster
            .journal()
            .load_entries_for_execution(exec_id)
            .expect("load entries")
            .len(),
        2,
        "BOTH tx #0 and tx #1 durably journaled atomically before binding & send"
    );
    assert!(matches!(
        broadcaster
            .resume_pending_broadcast(exec_id, 0, Some(&fx_unbound.store), None, now + 2)
            .await,
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));
    assert_eq!(state.send_calls.load(Ordering::SeqCst), 1);

    let auth_unbound = BroadcastAuthorization {
        saga_store: Some(&fx_unbound.store),
        boundary_claims: std::slice::from_ref(&fx_unbound.claim),
        ..auth_bound
    };
    let retry_ok = broadcaster
        .broadcast_bundle(&auth_unbound, &signer)
        .await
        .expect("idempotent broadcast_bundle reuses journal rows, binds claim, and sends 0..2");
    assert_eq!(retry_ok.transactions.len(), 2);
    let live_bound = fx_unbound
        .store
        .verify_active_submission_claim(
            fx_unbound.claim.claim_id(),
            fx_unbound.saga_id,
            BoundaryId(42),
            exec_id,
            now + 2,
        )
        .expect("live bound claim");
    assert_eq!(live_bound.bound_tx_hashes.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r4_m6_rejected_legacy_broadcast_backfill_leaves_saga_store_unmutated() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("r4_m6_j.redb");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(47).expect("signer");
    let now = 1_764_370_500;
    let total_debit = 1_000_000_000_000_000u64;
    let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 85, now + 120);
    bundle.wave = 1;
    bundle.required_boundaries = vec![BoundaryId(42)];
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();
    let fx = setup_live_wave1_claim(
        &dir.path().join("r4_m6_saga.redb"),
        url,
        &state,
        signer.address(),
        &att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await
    .expect("wave1 fixture");
    let fees = Eip1559FeeParams {
        max_fee_per_gas: bundle.max_fee_per_gas,
        max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
        gas_limit: bundle.gas_limit,
    };
    let s0 = sign_sealed_tx_to_raw_rlp(
        &signer,
        Chain::Base,
        bundle.transactions.first().expect("tx0"),
        fees,
    )
    .expect("sign tx0");
    let s1 = sign_sealed_tx_to_raw_rlp(
        &signer,
        Chain::Base,
        bundle.transactions.get(1).expect("tx1"),
        fees,
    )
    .expect("sign tx1");
    let all_raw = vec![s0.raw_eip2718.to_vec(), s1.raw_eip2718.to_vec()];

    // Inject a legacy journal row in ReservedPendingBroadcast (rejected by backfill_legacy_broadcast_metadata!)
    drop(ExecutionJournal::open(&db_path).expect("init tables"));
    write_legacy_v1_pending_entry_to_redb(
        &db_path,
        exec_id,
        &bundle,
        signer.address(),
        s0.tx_hash,
        now,
    )
    .expect("write legacy pending row");
    let journal = ExecutionJournal::open(&db_path).expect("reopen journal");

    let err = journal
        .backfill_legacy_broadcast_metadata(BackfillLegacyBroadcastRequest {
            execution_id: exec_id,
            tx_index: 0,
            all_bundle_raw_eip2718: &all_raw,
            bundle: &bundle,
            certificate: &cert,
            expected_approval_digest: cert.approval_digest,
            saga_store: Some(&fx.store),
            boundary_claims: std::slice::from_ref(&fx.claim),
            now_unix_secs: now + 5,
        })
        .expect_err("ReservedPendingBroadcast row must be rejected by legacy broadcast backfill");
    assert!(matches!(err, ExecError::JournalTransitionError { .. }));

    // CrossChainSagaStore claim MUST remain completely unbound (zero partial mutation) and releasable!
    let live = fx
        .store
        .verify_active_submission_claim(
            fx.claim.claim_id(),
            fx.saga_id,
            BoundaryId(42),
            exec_id,
            now + 5,
        )
        .expect("claim still live");
    assert!(
        live.bound_tx_hashes.is_empty(),
        "rejected backfill must leave CrossChainSagaStore submission_claims unbound"
    );
    fx.store
        .release_submission_claim(fx.claim)
        .expect("unmutated unbound claim remains cleanly releasable");
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture simulating true process crash between atomic journal commit and claim binding"
)]
async fn seed_crash_between_journal_and_bind(
    journal_path: &Path,
    bound_saga_path: &Path,
    crash_saga_path: &Path,
    url: &Url,
    state: &Arc<MockRpcState>,
    signer: &ExecutionSigner,
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    att: &CertifiedWaveSpendAttestation,
    total_debit: u64,
    now: u64,
) -> Result<B256, String> {
    let fx_bound = setup_live_wave1_claim(
        bound_saga_path,
        url.clone(),
        state,
        signer.address(),
        att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await?;
    let fx_crash = setup_live_wave1_claim(
        crash_saga_path,
        url.clone(),
        state,
        signer.address(),
        att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await?;
    if fx_bound.claim.claim_id() != fx_crash.claim.claim_id() {
        return Err("bound and crash fixtures must derive identical claim_id".to_owned());
    }
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url.clone()).map_err(|e| e.to_string())?,
        ExecutionJournal::open(journal_path).map_err(|e| e.to_string())?,
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 2))),
    )
    .map_err(|e| e.to_string())?;
    state.fail_send_raw_once.store(true, Ordering::SeqCst);
    let auth = BroadcastAuthorization {
        bundle,
        certificate: Some(cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: Some(&fx_bound.store),
        boundary_claims: std::slice::from_ref(&fx_bound.claim),
        mode: ExecutionMode::LiveBroadcast,
    };
    if !matches!(
        broadcaster.broadcast_bundle(&auth, signer).await,
        Err(ExecError::BroadcastFailed { .. })
    ) {
        return Err("expected BroadcastFailed after atomic journal commit".to_owned());
    }
    let sid = fx_crash.saga_id;
    // TRUE CRASH: drop in-memory BoundarySubmissionClaim handle, ExecutionJournal, and store!
    drop(fx_crash);
    drop(fx_bound);
    drop(broadcaster);
    Ok(sid)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r5_m1_true_restart_drops_claim_handle_and_resumes_via_recovery_bundle() {
    let dir = TempDir::new().expect("tempdir");
    let journal_path = dir.path().join("r5_m1_journal.redb");
    let bound_saga_path = dir.path().join("r5_m1_bound_saga.redb");
    let crash_saga_path = dir.path().join("r5_m1_crash_saga.redb");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(49).expect("signer");
    let now = 1_764_370_500;
    let total_debit = 1_000_000_000_000_000u64;
    let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 90, now + 120);
    bundle.wave = 1;
    bundle.required_boundaries = vec![BoundaryId(42)];
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();

    let saga_id = seed_crash_between_journal_and_bind(
        &journal_path,
        &bound_saga_path,
        &crash_saga_path,
        &url,
        &state,
        &signer,
        &bundle,
        &cert,
        &att,
        total_debit,
        now,
    )
    .await
    .expect("seed crash state");

    // TRUE RESTART: reopen BOTH ExecutionJournal and CrossChainSagaStore from disk with ZERO claim handle!
    let reopened_store =
        CrossChainSagaStore::open(&crash_saga_path).expect("reopen unbound crash saga store");
    assert!(
        reopened_store
            .acquire_submission_claim(BoundaryId(42), &att, now + 2)
            .is_err(),
        "unexpired persisted unbound claim blocks reacquisition on restart"
    );
    let reopened_broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(&journal_path).expect("reopen journal"),
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 2))),
    )
    .expect("reopen broadcaster");
    let sends_before_resume = state.send_calls.load(Ordering::SeqCst);

    // 1. Missing or tampered recovery_bundle fails closed with zero sends!
    assert!(matches!(
        reopened_broadcaster
            .resume_pending_broadcast(exec_id, 0, Some(&reopened_store), None, now + 2)
            .await,
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));
    let mut tampered = bundle.clone();
    tampered.bundle_id = tampered.bundle_id.saturating_add(7);
    assert!(matches!(
        reopened_broadcaster
            .resume_pending_broadcast(exec_id, 0, Some(&reopened_store), Some(&tampered), now + 2)
            .await,
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));
    assert_eq!(state.send_calls.load(Ordering::SeqCst), sends_before_resume);

    // 2. Genuine recovery_bundle authenticates & binds persisted claim and resumes BOTH tx #0 and tx #1!
    let tx0 = reopened_broadcaster
        .resume_pending_broadcast(exec_id, 0, Some(&reopened_store), Some(&bundle), now + 2)
        .await
        .expect("true restart resumes tx #0 via bind_persisted_claim_envelopes_for_recovery");
    let tx1 = reopened_broadcaster
        .resume_pending_broadcast(exec_id, 1, Some(&reopened_store), None, now + 3)
        .await
        .expect("tx #1 resumes cleanly now that persisted claim is bound and authenticated");
    let persisted_claim = reopened_store
        .load_active_submission_claim(saga_id)
        .expect("load claim")
        .expect("claim exists");
    assert!(persisted_claim.envelopes_authenticated);
    assert_eq!(
        persisted_claim.bound_tx_hashes,
        vec![tx0.tx_hash, tx1.tx_hash]
    );

    // 3. Both txs confirm onchain and saga settles cleanly!
    let blk = *state.canonical_block_hash.lock().await;
    for tx_hash in [tx0.tx_hash, tx1.tx_hash] {
        state.receipts_by_tx.lock().await.insert(
            tx_hash,
            mock_custom_receipt_value(
                tx_hash,
                blk,
                signer.address(),
                MockTxReceiptOutcome::Succeeded,
            ),
        );
    }
    let settled = reopened_broadcaster
        .verify_and_settle_post_async_saga(&reopened_store, saga_id, exec_id, now + 10)
        .await
        .expect("recovered crash-between-journal-and-bind bundle settles cleanly");
    assert_eq!(settled.state, SagaState::Settled);
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper exercising concurrent mark_replaced vs backfill_legacy_broadcast_metadata serialization"
)]
async fn assert_concurrent_replaced_backfill_race_is_atomic(
    dir: &TempDir,
    url: Url,
    state: &Arc<MockRpcState>,
    signer: &ExecutionSigner,
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    att: &CertifiedWaveSpendAttestation,
    blk: B256,
    total_debit: u64,
    bumped: u128,
    now: u64,
) -> Result<(), String> {
    let exec_id = bundle.compute_execution_id();
    let race_db = dir.path().join("r5_m5_race_j.redb");
    let fx_race = setup_live_wave1_claim(
        &dir.path().join("r5_m5_race_saga.redb"),
        url,
        state,
        signer.address(),
        att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await?;
    let (_, _, race_raw) = seed_legacy_two_tx_wave1_rows(&race_db, signer, bundle, blk, now)?;
    let race_journal = Arc::new(ExecutionJournal::open(&race_db).map_err(|e| e.to_string())?);
    let bumped_prio =
        min_replacement_fee_bump(bundle.max_priority_fee_per_gas).map_err(|e| e.to_string())?;
    let j_repl = Arc::clone(&race_journal);
    let repl_handle = std::thread::spawn(move || {
        j_repl.mark_replaced(
            exec_id,
            1,
            B256::repeat_byte(0xE6),
            bumped,
            bumped_prio,
            now + 5,
        )
    });
    let backfill_res =
        race_journal.backfill_legacy_broadcast_metadata(BackfillLegacyBroadcastRequest {
            execution_id: exec_id,
            tx_index: 1,
            all_bundle_raw_eip2718: &race_raw,
            bundle,
            certificate: cert,
            expected_approval_digest: cert.approval_digest,
            saga_store: Some(&fx_race.store),
            boundary_claims: std::slice::from_ref(&fx_race.claim),
            now_unix_secs: now + 5,
        });
    let _repl_res = repl_handle
        .join()
        .map_err(|_| "mark_replaced thread panicked".to_owned())?;
    let final_row = race_journal
        .load_entry(exec_id, 1)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing final row".to_owned())?;
    let final_claim = fx_race
        .store
        .load_active_submission_claim(fx_race.saga_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing final claim".to_owned())?;
    if let Ok(up) = backfill_res {
        if up.schema_version != CURRENT_JOURNAL_SCHEMA_VERSION
            || !final_claim.envelopes_authenticated
            || final_claim.bound_tx_hashes.len() != 2
        {
            return Err(
                "winning backfill must upgrade journal to v2 and bind authenticated claim"
                    .to_owned(),
            );
        }
    } else if !matches!(final_row.state, TxJournalState::Replaced { .. })
        || !final_claim.bound_tx_hashes.is_empty()
        || final_claim.envelopes_authenticated
    {
        return Err(
            "losing backfill against mark_replaced must leave claim unbound and unauthenticated"
                .to_owned(),
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r5_m5_replaced_legacy_row_rejected_atomically_with_zero_saga_mutation() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("r5_m5_replaced_j.redb");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(51).expect("signer");
    let now = 1_764_370_500;
    let total_debit = 1_000_000_000_000_000u64;
    let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 95, now + 120);
    bundle.wave = 1;
    bundle.required_boundaries = vec![BoundaryId(42)];
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();
    let fx = setup_live_wave1_claim(
        &dir.path().join("r5_m5_saga.redb"),
        url.clone(),
        &state,
        signer.address(),
        &att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await
    .expect("wave1 fixture");
    let blk = *state.canonical_block_hash.lock().await;
    let (_tx0_hash, _tx1_hash, all_raw) =
        seed_legacy_two_tx_wave1_rows(&db_path, &signer, &bundle, blk, now).expect("seed legacy");
    let journal = Arc::new(ExecutionJournal::open(&db_path).expect("reopen journal"));

    // 1. Replace legacy tx #1 (Broadcasted -> Replaced) BEFORE backfill!
    let bumped = min_replacement_fee_bump(bundle.max_fee_per_gas).expect("fee bump");
    let bumped_prio =
        min_replacement_fee_bump(bundle.max_priority_fee_per_gas).expect("priority fee bump");
    let replaced = journal
        .mark_replaced(
            exec_id,
            1,
            B256::repeat_byte(0xE5),
            bumped,
            bumped_prio,
            now + 4,
        )
        .expect("mark_replaced transitions legacy Broadcasted row -> Replaced");
    assert!(matches!(replaced.state, TxJournalState::Replaced { .. }));

    // 2. Backfilling Replaced legacy row MUST fail closed inside redb begin_write() with ZERO saga mutation!
    let err = journal
        .backfill_legacy_broadcast_metadata(BackfillLegacyBroadcastRequest {
            execution_id: exec_id,
            tx_index: 1,
            all_bundle_raw_eip2718: &all_raw,
            bundle: &bundle,
            certificate: &cert,
            expected_approval_digest: cert.approval_digest,
            saga_store: Some(&fx.store),
            boundary_claims: std::slice::from_ref(&fx.claim),
            now_unix_secs: now + 5,
        })
        .expect_err("Replaced legacy row must be rejected by backfill_legacy_broadcast_metadata");
    assert!(matches!(err, ExecError::JournalTransitionError { .. }));
    let live = fx
        .store
        .verify_active_submission_claim(
            fx.claim.claim_id(),
            fx.saga_id,
            BoundaryId(42),
            exec_id,
            now + 5,
        )
        .expect("claim still live");
    assert!(
        live.bound_tx_hashes.is_empty() && !live.envelopes_authenticated,
        "rejected Replaced backfill must leave CrossChainSagaStore completely unmutated"
    );
    fx.store
        .release_submission_claim(fx.claim)
        .expect("unmutated claim remains releasable");

    // 3. Concurrent race between mark_replaced and backfill_legacy_broadcast_metadata serializes atomically!
    assert_concurrent_replaced_backfill_race_is_atomic(
        &dir,
        url,
        &state,
        &signer,
        &bundle,
        &cert,
        &att,
        blk,
        total_debit,
        bumped,
        now,
    )
    .await
    .expect("concurrent race serialized atomically");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r6_m1_consumed_nonce_before_recovery_bind_leaves_claim_unbound_and_recoverable() {
    let dir = TempDir::new().expect("tempdir");
    let journal_path = dir.path().join("r6_m1_journal.redb");
    let bound_saga_path = dir.path().join("r6_m1_bound_saga.redb");
    let crash_saga_path = dir.path().join("r6_m1_crash_saga.redb");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(53).expect("signer");
    let now = 1_764_370_500;
    let total_debit = 1_000_000_000_000_000u64;
    let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 90, now + 120);
    bundle.wave = 1;
    bundle.required_boundaries = vec![BoundaryId(42)];
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();

    let saga_id = seed_crash_between_journal_and_bind(
        &journal_path,
        &bound_saga_path,
        &crash_saga_path,
        &url,
        &state,
        &signer,
        &bundle,
        &cert,
        &att,
        total_debit,
        now,
    )
    .await
    .expect("seed crash state");

    // Another tx already consumed nonce 90 during the outage (`onchain_nonce = 91 > 90`, `receipt = None`)!
    *state.onchain_nonce.lock().await = 91;
    let sends_before = state.send_calls.load(Ordering::SeqCst);

    let reopened_store =
        CrossChainSagaStore::open(&crash_saga_path).expect("reopen unbound crash saga store");
    let reopened_broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(&journal_path).expect("reopen journal"),
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 2))),
    )
    .expect("reopen broadcaster");

    // 1. Resuming tx #0 (nonce 90 < 91) MUST fail closed BEFORE binding the unbound claim!
    assert!(matches!(
        reopened_broadcaster
            .resume_pending_broadcast(exec_id, 0, Some(&reopened_store), Some(&bundle), now + 2)
            .await,
        Err(ExecError::JournalTransitionError { .. })
    ));
    // 2. Resuming tx #1 (nonce 91 == 91, but earlier pending tx #0 has nonce 90 < 91) MUST ALSO fail
    //    closed WITHOUT binding the unbound claim!
    assert!(matches!(
        reopened_broadcaster
            .resume_pending_broadcast(exec_id, 1, Some(&reopened_store), Some(&bundle), now + 2)
            .await,
        Err(ExecError::JournalTransitionError { .. })
    ));
    assert_eq!(
        state.send_calls.load(Ordering::SeqCst),
        sends_before,
        "zero RPC sends when nonce already consumed"
    );
    let still_unbound = reopened_store
        .load_active_submission_claim(saga_id)
        .expect("load claim")
        .expect("claim exists");
    assert!(
        still_unbound.bound_tx_hashes.is_empty() && !still_unbound.envelopes_authenticated,
        "R6-M1: consumed nonce MUST leave previously unbound claim 100% unbound"
    );

    // 3. After expiry (now + 95 > now + 90), custody hold AND post-expiry re-approval/reacquisition
    //    succeed cleanly with ZERO stranded credit!
    let held = reopened_store
        .enter_recoverable_custody_hold(saga_id, "nonce consumed during outage", now + 95)
        .expect("expired unbound claim cleanly releases into RecoverableCustodyHold");
    assert_eq!(held.state, SagaState::RecoverableCustodyHold);
    assert!(
        reopened_store
            .load_active_submission_claim(saga_id)
            .expect("load claim")
            .is_none(),
        "expired unbound claim cleared on custody hold"
    );

    let mut replacement = sample_two_tx_bundle(Chain::Base, signer.address(), 91, now + 300);
    replacement.wave = 1;
    replacement.required_boundaries = vec![BoundaryId(42)];
    let (_repl_cert, repl_att) =
        simulate_and_certify_wave_bundle(&replacement, AssetId::native(Chain::Base))
            .expect("sim replacement");
    let _ = reopened_store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: repl_att.execution_id(),
            spend_amt: U256::from(total_debit),
            expires_at_unix_secs: now + 240,
            now_unix_secs: now + 100,
        })
        .expect("re-approve replacement bundle from RecoverableCustodyHold");
    let reacquired = reopened_store
        .acquire_submission_claim(BoundaryId(42), &repl_att, now + 101)
        .expect("reacquire fresh claim after nonce-consumed crash with zero stranded credit");
    assert_eq!(
        reacquired.reserved_for_execution_id(),
        repl_att.execution_id()
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper confirming Across source receipt & destination arrival for a custom deposit_id"
)]
async fn confirm_custom_across_boundary(
    store: &CrossChainSagaStore,
    rpc_url: Url,
    rpc_state: &MockRpcState,
    saga_id: B256,
    sender: Address,
    deposit_id: u32,
    dst_asset: AssetId,
    delivered: u64,
    now: u64,
) -> Result<(), String> {
    let src_tx_hash = B256::repeat_byte(0x46);
    let src_blk_hash = *rpc_state.canonical_block_hash.lock().await;
    rpc_state.receipts_by_tx.lock().await.insert(
        src_tx_hash,
        encode_across_v3_funds_deposited_receipt(
            src_tx_hash,
            src_blk_hash,
            sender,
            dst_asset,
            deposit_id,
            U256::from(delivered),
        ),
    );
    let _ = store
        .record_source_broadcasted(
            saga_id,
            SourceBroadcastRecord {
                source_exec_id: ExecutionId(B256::repeat_byte(0xAC)),
                approval_expires_at_unix_secs: now + 300,
                source_nonce_lease_digest: B256::repeat_byte(0xBD),
                source_tx_hash: src_tx_hash,
                now_unix_secs: now.saturating_sub(15),
            },
        )
        .map_err(|e| e.to_string())?;
    let mut eps = BTreeMap::new();
    eps.insert(Chain::EthereumMainnet, rpc_url.clone());
    eps.insert(Chain::Base, rpc_url);
    let erpc = build_test_erpc_multi(eps).map_err(|e| e.to_string())?;
    let verifier = ArrivalVerifier::new(&erpc);
    let src_conf = verifier
        .verify_source_tx_confirmation(store, saga_id, now.saturating_sub(10))
        .await
        .map_err(|e| e.to_string())?;
    let _ = store
        .record_source_confirmed(&src_conf)
        .map_err(|e| e.to_string())?;
    *rpc_state.logs.lock().await = vec![encode_across_v3_filled_relay_log(
        src_blk_hash,
        B256::repeat_byte(0xC2),
        sender,
        dst_asset,
        deposit_id,
        U256::from(delivered),
    )];
    let ArrivalCheckOutcome::Finalized(arrival) = verifier
        .verify_arrival(
            &ArrivalVerificationRequest {
                src_chain: Chain::EthereumMainnet,
                dst_chain: Chain::Base,
                dst_asset,
                recipient: sender,
                min_amount_out: U256::from(1u64),
                probe: ArrivalProtocolProbe::AcrossV3 {
                    spoke_pool: ACROSS_V3_SPOKEPOOL_BASE,
                    deposit_id: U256::from(deposit_id),
                },
            },
            &ArrivalScanWindow {
                from_block: 26_515_160,
                to_block: 26_515_168,
                policy: ConfirmationPolicy::Finalized,
            },
        )
        .await
        .map_err(|e| format!("verify_arrival: {e}"))?
    else {
        return Err("expected Finalized arrival".to_owned());
    };
    let _ = store
        .finalize_and_reserve_credit(saga_id, &arrival, now.saturating_sub(5))
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture adding a second independent boundary saga & claim into an existing CrossChainSagaStore"
)]
async fn add_second_boundary_claim_to_store(
    store: &CrossChainSagaStore,
    rpc_url: Url,
    rpc_state: &MockRpcState,
    sender: Address,
    boundary_id: BoundaryId,
    saga_id: B256,
    deposit_id: u32,
    attestation: &CertifiedWaveSpendAttestation,
    dst_asset: AssetId,
    delivered: u64,
    approved_spend: u64,
    now: u64,
    approval_expires_at: u64,
) -> Result<BoundarySubmissionClaim, String> {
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
            expected_src_emitter: ACROSS_V3_SPOKEPOOL_ETH,
            expected_dst_asset: dst_asset,
            expected_dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
            expected_source_bridge_id: None,
            amount_in: U256::from(delivered),
            min_amount_out: U256::from(approved_spend),
            fill_deadline_unix_secs: now + 3_600,
            sla_timeout_unix_secs: now + 1_800,
            now_unix_secs: now.saturating_sub(20),
        })
        .map_err(|e| e.to_string())?;
    confirm_custom_across_boundary(
        store, rpc_url, rpc_state, saga_id, sender, deposit_id, dst_asset, delivered, now,
    )
    .await?;
    let _ = store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: attestation.execution_id(),
            spend_amt: U256::from(approved_spend),
            expires_at_unix_secs: approval_expires_at,
            now_unix_secs: now.saturating_sub(2),
        })
        .map_err(|e| e.to_string())?;
    store
        .acquire_submission_claim(boundary_id, attestation, now.saturating_sub(1))
        .map_err(|e| e.to_string())
}

fn assert_atomic_batch_bind_aborts_cleanly_on_expired_second_boundary(
    fx0: &Wave1Fixture,
    saga1_id: B256,
    claim1: &BoundarySubmissionClaim,
    bundle: &LoweredBundle,
    all_raw: &[Vec<u8>],
    expired_now: u64,
) -> Result<(), String> {
    if fx0
        .store
        .bind_submission_claims_envelopes_atomic(
            &[&fx0.claim, claim1],
            bundle,
            all_raw,
            expired_now,
        )
        .is_ok()
    {
        return Err("expired boundary #1 must abort atomic batch bind".to_owned());
    }
    if fx0
        .store
        .bind_persisted_claims_envelopes_for_recovery_atomic(
            &[
                (fx0.saga_id, fx0.claim.claim_id()),
                (saga1_id, claim1.claim_id()),
            ],
            bundle,
            all_raw,
            expired_now,
        )
        .is_ok()
    {
        return Err("expired boundary #1 must abort atomic recovery batch bind".to_owned());
    }
    let b0 = fx0
        .store
        .load_active_submission_claim(fx0.saga_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing boundary #0 claim".to_owned())?;
    if !b0.bound_tx_hashes.is_empty() || b0.envelopes_authenticated {
        return Err("R6-M2: atomic batch abort must leave boundary #0 100% unbound".to_owned());
    }
    Ok(())
}

fn assert_missing_second_boundary_backfill_leaves_b0_unbound(
    journal: &ExecutionJournal,
    fx0: &Wave1Fixture,
    exec_id: ExecutionId,
    all_raw: &[Vec<u8>],
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    now: u64,
) -> Result<(), String> {
    let err = journal
        .backfill_legacy_broadcast_metadata(BackfillLegacyBroadcastRequest {
            execution_id: exec_id,
            tx_index: 1,
            all_bundle_raw_eip2718: all_raw,
            bundle,
            certificate: cert,
            expected_approval_digest: cert.approval_digest,
            saga_store: Some(&fx0.store),
            boundary_claims: std::slice::from_ref(&fx0.claim),
            now_unix_secs: now + 5,
        })
        .err()
        .ok_or_else(|| "missing second required boundary must fail closed".to_owned())?;
    if !matches!(
        err,
        ExecError::MissingBoundaryReservation {
            boundary_id: BoundaryId(43)
        }
    ) {
        return Err(format!(
            "expected MissingBoundaryReservation(43), got {err:?}"
        ));
    }
    let b0 = fx0
        .store
        .load_active_submission_claim(fx0.saga_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing boundary #0 claim".to_owned())?;
    if !b0.bound_tx_hashes.is_empty() || b0.envelopes_authenticated {
        return Err(
            "R6-M2: failed multi-boundary backfill must leave boundary #0 100% unbound".to_owned(),
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r6_m2_multi_boundary_legacy_backfill_and_batch_bind_leave_zero_partial_commits() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("r6_m2_journal.redb");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let signer = deterministic_signer(55).expect("signer");
    let now = 1_764_370_500;
    let total_debit = 1_000_000_000_000_000u64;
    let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 100, now + 120);
    bundle.wave = 1;
    bundle.required_boundaries = vec![BoundaryId(42), BoundaryId(43)];
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();

    let fx0 = setup_live_wave1_claim(
        &dir.path().join("r6_m2_saga.redb"),
        url.clone(),
        &state,
        signer.address(),
        &att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await
    .expect("boundary 42 claim");
    let blk = *state.canonical_block_hash.lock().await;
    let (_, _, all_raw) =
        seed_legacy_two_tx_wave1_rows(&db_path, &signer, &bundle, blk, now).expect("seed legacy");
    let journal = ExecutionJournal::open(&db_path).expect("reopen journal");

    // 1. Missing boundary #1 (BoundaryId(43)) fails closed leaving boundary #0 100% UNBOUND!
    assert_missing_second_boundary_backfill_leaves_b0_unbound(
        &journal, &fx0, exec_id, &all_raw, &bundle, &cert, now,
    )
    .expect("missing boundary #1 leaves boundary #0 unbound");

    // 2. Boundary #1 expiring earlier (now + 10) aborts BOTH atomic batch binders at now + 15 with
    //    ZERO partial commit to boundary #0!
    let saga1_id = B256::repeat_byte(0x43);
    let claim1 = add_second_boundary_claim_to_store(
        &fx0.store,
        url,
        &state,
        signer.address(),
        BoundaryId(43),
        saga1_id,
        4343,
        &att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 10,
    )
    .await
    .expect("boundary 43 claim");
    assert_atomic_batch_bind_aborts_cleanly_on_expired_second_boundary(
        &fx0,
        saga1_id,
        &claim1,
        &bundle,
        &all_raw,
        now + 15,
    )
    .expect("atomic batch aborts with zero partial commit");

    // 3. When BOTH boundaries are live & valid (now + 5), multi-boundary backfill binds BOTH atomically!
    let upgraded = journal
        .backfill_legacy_broadcast_metadata(BackfillLegacyBroadcastRequest {
            execution_id: exec_id,
            tx_index: 1,
            all_bundle_raw_eip2718: &all_raw,
            bundle: &bundle,
            certificate: &cert,
            expected_approval_digest: cert.approval_digest,
            saga_store: Some(&fx0.store),
            boundary_claims: &[fx0.claim, claim1],
            now_unix_secs: now + 5,
        })
        .expect("valid multi-boundary legacy backfill commits both claims atomically");
    assert_eq!(upgraded.schema_version, CURRENT_JOURNAL_SCHEMA_VERSION);
    for sid in [fx0.saga_id, saga1_id] {
        let c = fx0
            .store
            .load_active_submission_claim(sid)
            .expect("load bound")
            .expect("exists");
        assert!(c.envelopes_authenticated);
        assert_eq!(c.bound_tx_hashes.len(), 2);
    }
}

fn sign_sealed_with_unit_key_k1(
    chain: Chain,
    sender: Address,
    sealed: &SealedTxEnvelope,
    fees: Eip1559FeeParams,
) -> Result<(Bytes, B256), String> {
    // secp256k1 order n, half-n, and generator G.x (G.y is even -> y_parity = false).
    // For private key d = 1 and ephemeral nonce k = 1: s = (z + G.x) mod n recovers to Q = 1*G!
    let secp_n = U256::from_be_bytes(
        b256!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").0,
    );
    let secp_half_n = U256::from_be_bytes(
        b256!("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0").0,
    );
    let gx = U256::from_be_bytes(
        b256!("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").0,
    );
    let unsigned = hpm_exec::build_unsigned_eip1559_envelope(
        ExecutionId(B256::ZERO),
        0,
        chain,
        sender,
        sealed,
        fees,
        ExternalWalletMode::Eip1193,
    );
    let z = U256::from_be_bytes(unsigned.signature_hash.0);
    let raw_s = z.add_mod(gx, secp_n);
    let (s, v) = if raw_s > secp_half_n {
        (secp_n.wrapping_sub(raw_s), true)
    } else {
        (raw_s, false)
    };
    let sig = alloy_primitives::Signature::new(gx, s, v);
    let assembled = assemble_externally_signed_eip1559_tx(chain, sender, sealed, fees, sig)
        .map_err(|e| format!("assemble k=1 tx: {e}"))?;
    Ok((assembled.raw_eip2718, assembled.tx_hash))
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper setting up two live unbound boundary claims (BoundaryId 42 and 43) in one CrossChainSagaStore"
)]
async fn setup_two_boundary_claims_in_store(
    db_path: &Path,
    url: &Url,
    state: &Arc<MockRpcState>,
    sender: Address,
    saga_b: B256,
    att: &CertifiedWaveSpendAttestation,
    total_debit: u64,
    now: u64,
) -> Result<(Wave1Fixture, BoundarySubmissionClaim), String> {
    let fx_a = setup_live_wave1_claim(
        db_path,
        url.clone(),
        state,
        sender,
        att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await?;
    let claim_b = add_second_boundary_claim_to_store(
        &fx_a.store,
        url.clone(),
        state,
        sender,
        BoundaryId(43),
        saga_b,
        4343,
        att,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        now,
        now + 90,
    )
    .await?;
    Ok((fx_a, claim_b))
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture preparing mixed-state 2-boundary recovery DB (boundary A bound to sig set #1, boundary B unbound, journal holding sig set #2)"
)]
async fn seed_mixed_state_two_boundary_recovery(
    dir: &TempDir,
    url: &Url,
    state: &Arc<MockRpcState>,
    signer: &ExecutionSigner,
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    att: &CertifiedWaveSpendAttestation,
    total_debit: u64,
    now: u64,
) -> Result<(B256, B256, Vec<B256>), String> {
    let fees = Eip1559FeeParams {
        max_fee_per_gas: bundle.max_fee_per_gas,
        max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
        gas_limit: bundle.gas_limit,
    };
    let tx0 = bundle.transactions.first().ok_or("missing tx0")?;
    let tx1 = bundle.transactions.get(1).ok_or("missing tx1")?;
    let s1_0 =
        sign_sealed_tx_to_raw_rlp(signer, Chain::Base, tx0, fees).map_err(|e| e.to_string())?;
    let s1_1 =
        sign_sealed_tx_to_raw_rlp(signer, Chain::Base, tx1, fees).map_err(|e| e.to_string())?;
    let (s2_0_raw, s2_0_hash) =
        sign_sealed_with_unit_key_k1(Chain::Base, signer.address(), tx0, fees)?;
    let (s2_1_raw, s2_1_hash) =
        sign_sealed_with_unit_key_k1(Chain::Base, signer.address(), tx1, fees)?;
    if s1_0.tx_hash == s2_0_hash || s1_1.tx_hash == s2_1_hash {
        return Err("signature set #1 and #2 must have distinct tx hashes".to_owned());
    }
    let saga_b = B256::repeat_byte(0x43);
    let (seed_fx_a, seed_claim_b) = setup_two_boundary_claims_in_store(
        &dir.path().join("mixed_seed_saga.redb"),
        url,
        state,
        signer.address(),
        saga_b,
        att,
        total_debit,
        now,
    )
    .await?;
    let broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url.clone()).map_err(|e| e.to_string())?,
        ExecutionJournal::open(dir.path().join("mixed_journal.redb")).map_err(|e| e.to_string())?,
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 2))),
    )
    .map_err(|e| e.to_string())?;
    state.fail_send_raw_once.store(true, Ordering::SeqCst);
    let auth = BroadcastAuthorization {
        bundle,
        certificate: Some(cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now,
        saga_store: Some(&seed_fx_a.store),
        boundary_claims: &[seed_fx_a.claim, seed_claim_b],
        mode: ExecutionMode::LiveBroadcast,
    };
    let _ = broadcaster
        .broadcast_externally_signed_bundle(&auth, &[s2_0_raw, s2_1_raw])
        .await;

    // Crash store: boundary A ALREADY bound to sig set #1, boundary B 100% UNBOUND!
    let (crash_fx_a, _crash_claim_b) = setup_two_boundary_claims_in_store(
        &dir.path().join("mixed_crash_saga.redb"),
        url,
        state,
        signer.address(),
        saga_b,
        att,
        total_debit,
        now,
    )
    .await?;
    crash_fx_a
        .store
        .bind_submission_claim_envelopes(
            &crash_fx_a.claim,
            bundle,
            &[s1_0.raw_eip2718.to_vec(), s1_1.raw_eip2718.to_vec()],
            now,
        )
        .map_err(|e| e.to_string())?;
    Ok((crash_fx_a.saga_id, saga_b, vec![s1_0.tx_hash, s1_1.tx_hash]))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r6_m2_mixed_state_recovery_conflicting_bound_claim_aborts_and_leaves_unbound_recoverable()
{
    let dir = TempDir::new().expect("tempdir");
    let state = Arc::new(MockRpcState::default());
    let url = spawn_mock_rpc_server(Arc::clone(&state))
        .await
        .expect("spawn RPC");
    let mut unit_key = [0u8; 32];
    if let Some(last) = unit_key.last_mut() {
        *last = 1;
    }
    let signer = ExecutionSigner::LocalPrivateKey(
        LocalPrivateKeySigner::from_zeroized_bytes(&mut unit_key).expect("unit key signer"),
    );
    let now = 1_764_370_500;
    let total_debit = 1_000_000_000_000_000u64;
    let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 110, now + 120);
    bundle.wave = 1;
    bundle.required_boundaries = vec![BoundaryId(42), BoundaryId(43)];
    let (cert, att) =
        simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
    let exec_id = bundle.compute_execution_id();

    let (saga_a, saga_b, sig1_hashes) = Box::pin(seed_mixed_state_two_boundary_recovery(
        &dir,
        &url,
        &state,
        &signer,
        &bundle,
        &cert,
        &att,
        total_debit,
        now,
    ))
    .await
    .expect("seed mixed recovery state");

    // Reopen stores after crash (zero in-memory claim handles!):
    // journal holds sig set #2, boundary A is bound to sig set #1, boundary B is unbound!
    let reopened_store =
        CrossChainSagaStore::open(dir.path().join("mixed_crash_saga.redb")).expect("reopen saga");
    let reopened_broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(dir.path().join("mixed_journal.redb")).expect("reopen journal"),
        BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 2))),
    )
    .expect("reopen broadcaster");
    let sends_before = state.send_calls.load(Ordering::SeqCst);

    // 1. Recovery MUST fail closed because boundary A is bound to sig set #1 != journal sig set #2!
    assert!(matches!(
        reopened_broadcaster
            .resume_pending_broadcast(exec_id, 0, Some(&reopened_store), Some(&bundle), now + 2)
            .await,
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));
    assert_eq!(state.send_calls.load(Ordering::SeqCst), sends_before);

    // 2. Boundary A stays intact on sig set #1, AND boundary B MUST remain 100% UNBOUND!
    let claim_a = reopened_store
        .load_active_submission_claim(saga_a)
        .expect("load a")
        .expect("a exists");
    assert!(claim_a.envelopes_authenticated);
    assert_eq!(claim_a.bound_tx_hashes, sig1_hashes);
    let claim_b = reopened_store
        .load_active_submission_claim(saga_b)
        .expect("load b")
        .expect("b exists");
    assert!(
        claim_b.bound_tx_hashes.is_empty() && !claim_b.envelopes_authenticated,
        "mixed-state recovery abort MUST leave boundary B 100% unbound"
    );

    // 3. Boundary B cleanly enters RecoverableCustodyHold after expiry and can reacquire!
    let held_b = reopened_store
        .enter_recoverable_custody_hold(saga_b, "conflicting boundary A", now + 95)
        .expect("unbound boundary B releases cleanly into RecoverableCustodyHold");
    assert_eq!(held_b.state, SagaState::RecoverableCustodyHold);
    let mut repl_b = sample_two_tx_bundle(Chain::Base, signer.address(), 112, now + 300);
    repl_b.wave = 1;
    repl_b.required_boundaries = vec![BoundaryId(43)];
    let (_, repl_att) =
        simulate_and_certify_wave_bundle(&repl_b, AssetId::native(Chain::Base)).expect("sim repl");
    let _ = reopened_store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id: saga_b,
            post_exec_id: repl_att.execution_id(),
            spend_amt: U256::from(total_debit),
            expires_at_unix_secs: now + 240,
            now_unix_secs: now + 100,
        })
        .expect("re-approve boundary B");
    let reacquired_b = reopened_store
        .acquire_submission_claim(BoundaryId(43), &repl_att, now + 101)
        .expect("reacquire boundary B cleanly with zero stranded credit");
    assert_eq!(
        reacquired_b.reserved_for_execution_id(),
        repl_att.execution_id()
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared property assertion helper invoked by per-chain EIP-1559 proptest shards"
)]
fn assert_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection(
    chain: Chain,
    seed: u8,
    nonce: u64,
    value_lo: u64,
    priority_fee: u64,
    fee_delta: u64,
    gas_limit: u64,
    calldata: Vec<u8>,
    flip_pos: usize,
) -> Result<(), TestCaseError> {
    let key_signer = cached_deterministic_signer(seed)
        .map_err(|err| TestCaseError::fail(format!("signer: {err}")))?;
    let max_priority = u128::from(priority_fee);
    let max_fee = max_priority.saturating_add(u128::from(fee_delta));
    let fees = Eip1559FeeParams {
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: max_priority,
        gas_limit,
    };
    let sealed = SealedTxEnvelope {
        to: address!("000000000000000000000000000000000000c0de"),
        value: U256::from(value_lo),
        nonce,
        data: Bytes::from(calldata),
    };

    let signed = sign_sealed_tx_to_raw_rlp(key_signer, chain, &sealed, fees)
        .map_err(|err| TestCaseError::fail(format!("valid EIP-1559 signing failed: {err}")))?;
    let signed_eoa = sign_eoa_tx_to_raw_rlp(key_signer, &signed.tx)
        .map_err(|err| TestCaseError::fail(format!("direct EOA signing failed: {err}")))?;
    prop_assert_eq!(&signed.raw_eip2718, &signed_eoa.raw_eip2718);

    let hash = verify_signed_tx_matches_sealed(
        &signed.raw_eip2718,
        0,
        chain,
        key_signer.address(),
        &sealed,
        fees,
    )
    .map_err(|err| TestCaseError::fail(format!("unmodified signed tx failed verify: {err}")))?;
    prop_assert_eq!(hash, signed.tx_hash);

    let mut mutated = signed.raw_eip2718.to_vec();
    let idx = flip_pos % mutated.len();
    if let Some(byte) = mutated.get_mut(idx) {
        *byte ^= 0x01;
    }
    let tampered_res =
        verify_signed_tx_matches_sealed(&mutated, 0, chain, key_signer.address(), &sealed, fees);
    prop_assert!(
        tampered_res.is_err(),
        "single-bit flip at offset {idx} MUST be rejected fail-closed"
    );
    Ok(())
}

#[test]
fn cached_deterministic_signer_matches_fresh_signer_across_boundary_seeds() {
    let sealed = SealedTxEnvelope {
        to: address!("000000000000000000000000000000000000c0de"),
        value: U256::from(123_456u64),
        nonce: 7,
        data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
    };
    let fees = Eip1559FeeParams {
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 1_500_000_000,
        gas_limit: 100_000,
    };
    for seed in [0u8, 1, 42, 125, 126, 250, 255] {
        let fresh = deterministic_signer(seed).expect("fresh signer");
        let cached_first = cached_deterministic_signer(seed).expect("cached signer 1");
        let cached_second = cached_deterministic_signer(seed).expect("cached signer 2");
        assert!(std::ptr::eq(cached_first, cached_second));
        assert_eq!(fresh.address(), cached_first.address());
        let tx_fresh =
            sign_sealed_tx_to_raw_rlp(&fresh, Chain::Base, &sealed, fees).expect("sign with fresh");
        let tx_cached = sign_sealed_tx_to_raw_rlp(cached_first, Chain::Base, &sealed, fees)
            .expect("sign with cached");
        assert_eq!(tx_fresh.raw_eip2718, tx_cached.raw_eip2718);
        assert_eq!(tx_fresh.tx_hash, tx_cached.tx_hash);
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection_mainnet_lo(
        seed in 1u8..=125u8,
        nonce in 0u64..100_000u64,
        value_lo in 0u64..1_000_000_000u64,
        priority_fee in 0u64..10_000_000_000u64,
        fee_delta in 0u64..50_000_000_000u64,
        gas_limit in 21_000u64..5_000_000u64,
        calldata in prop::collection::vec(any::<u8>(), 0..96),
        flip_pos in 0usize..256usize,
    ) {
        assert_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection(
            Chain::EthereumMainnet,
            seed,
            nonce,
            value_lo,
            priority_fee,
            fee_delta,
            gas_limit,
            calldata,
            flip_pos,
        )?;
    }

    #[test]
    fn prop_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection_mainnet_hi(
        seed in 126u8..=250u8,
        nonce in 0u64..100_000u64,
        value_lo in 0u64..1_000_000_000u64,
        priority_fee in 0u64..10_000_000_000u64,
        fee_delta in 0u64..50_000_000_000u64,
        gas_limit in 21_000u64..5_000_000u64,
        calldata in prop::collection::vec(any::<u8>(), 0..96),
        flip_pos in 0usize..256usize,
    ) {
        assert_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection(
            Chain::EthereumMainnet,
            seed,
            nonce,
            value_lo,
            priority_fee,
            fee_delta,
            gas_limit,
            calldata,
            flip_pos,
        )?;
    }

    #[test]
    fn prop_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection_optimism_lo(
        seed in 1u8..=125u8,
        nonce in 0u64..100_000u64,
        value_lo in 0u64..1_000_000_000u64,
        priority_fee in 0u64..10_000_000_000u64,
        fee_delta in 0u64..50_000_000_000u64,
        gas_limit in 21_000u64..5_000_000u64,
        calldata in prop::collection::vec(any::<u8>(), 0..96),
        flip_pos in 0usize..256usize,
    ) {
        assert_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection(
            Chain::Optimism,
            seed,
            nonce,
            value_lo,
            priority_fee,
            fee_delta,
            gas_limit,
            calldata,
            flip_pos,
        )?;
    }

    #[test]
    fn prop_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection_optimism_hi(
        seed in 126u8..=250u8,
        nonce in 0u64..100_000u64,
        value_lo in 0u64..1_000_000_000u64,
        priority_fee in 0u64..10_000_000_000u64,
        fee_delta in 0u64..50_000_000_000u64,
        gas_limit in 21_000u64..5_000_000u64,
        calldata in prop::collection::vec(any::<u8>(), 0..96),
        flip_pos in 0usize..256usize,
    ) {
        assert_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection(
            Chain::Optimism,
            seed,
            nonce,
            value_lo,
            priority_fee,
            fee_delta,
            gas_limit,
            calldata,
            flip_pos,
        )?;
    }

    #[test]
    fn prop_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection_base_lo(
        seed in 1u8..=125u8,
        nonce in 0u64..100_000u64,
        value_lo in 0u64..1_000_000_000u64,
        priority_fee in 0u64..10_000_000_000u64,
        fee_delta in 0u64..50_000_000_000u64,
        gas_limit in 21_000u64..5_000_000u64,
        calldata in prop::collection::vec(any::<u8>(), 0..96),
        flip_pos in 0usize..256usize,
    ) {
        assert_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection(
            Chain::Base,
            seed,
            nonce,
            value_lo,
            priority_fee,
            fee_delta,
            gas_limit,
            calldata,
            flip_pos,
        )?;
    }

    #[test]
    fn prop_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection_base_hi(
        seed in 126u8..=250u8,
        nonce in 0u64..100_000u64,
        value_lo in 0u64..1_000_000_000u64,
        priority_fee in 0u64..10_000_000_000u64,
        fee_delta in 0u64..50_000_000_000u64,
        gas_limit in 21_000u64..5_000_000u64,
        calldata in prop::collection::vec(any::<u8>(), 0..96),
        flip_pos in 0usize..256usize,
    ) {
        assert_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection(
            Chain::Base,
            seed,
            nonce,
            value_lo,
            priority_fee,
            fee_delta,
            gas_limit,
            calldata,
            flip_pos,
        )?;
    }

    #[test]
    fn prop_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection_arbitrum_lo(
        seed in 1u8..=125u8,
        nonce in 0u64..100_000u64,
        value_lo in 0u64..1_000_000_000u64,
        priority_fee in 0u64..10_000_000_000u64,
        fee_delta in 0u64..50_000_000_000u64,
        gas_limit in 21_000u64..5_000_000u64,
        calldata in prop::collection::vec(any::<u8>(), 0..96),
        flip_pos in 0usize..256usize,
    ) {
        assert_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection(
            Chain::ArbitrumOne,
            seed,
            nonce,
            value_lo,
            priority_fee,
            fee_delta,
            gas_limit,
            calldata,
            flip_pos,
        )?;
    }

    #[test]
    fn prop_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection_arbitrum_hi(
        seed in 126u8..=250u8,
        nonce in 0u64..100_000u64,
        value_lo in 0u64..1_000_000_000u64,
        priority_fee in 0u64..10_000_000_000u64,
        fee_delta in 0u64..50_000_000_000u64,
        gas_limit in 21_000u64..5_000_000u64,
        calldata in prop::collection::vec(any::<u8>(), 0..96),
        flip_pos in 0usize..256usize,
    ) {
        assert_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection(
            Chain::ArbitrumOne,
            seed,
            nonce,
            value_lo,
            priority_fee,
            fee_delta,
            gas_limit,
            calldata,
            flip_pos,
        )?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_min_replacement_fee_bump_strictly_at_least_12_5_percent(
        current in 0u128..1_000_000_000_000_000_000_000_000u128,
    ) {
        let bumped = min_replacement_fee_bump(current).expect("bounded fee bump never overflows");
        prop_assert!(bumped > current, "replacement fee must strictly increase");
        let lhs = bumped.checked_mul(8).expect("lhs fits u128");
        let rhs = current.checked_mul(9).expect("rhs fits u128");
        prop_assert!(lhs >= rhs, "bumped * 8 must be >= current * 9");
    }
}

// ---------------------------------------------------------------------------------------------
// Desired-state executables (design §5.10): per-executable submission, re-pricing, cancels and
// crash recovery from the journaled bytes (tasks 24.2 and 24.5).
// ---------------------------------------------------------------------------------------------
#[cfg(test)]
mod desired_state {
    //! Tests of the desired-state executables; a `cfg(test)` module, so its fixtures may
    //! `expect`.

    use super::*;

    const V2_PLAN_TS: u64 = 1_794_000_000;
    const V2_EXPIRES: u64 = V2_PLAN_TS + 1_800;
    const V2_NOW: u64 = V2_PLAN_TS + 600;
    const V2_INTENT: IntentId = IntentId(B256::repeat_byte(0x1d));
    const V2_GAS_LIMIT: u64 = 160_000;
    const V2_FEES: TxFees = TxFees {
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000,
    };
    const V2_RECEIPT_BLOCK: B256 = B256::repeat_byte(0x5b);
    const V2_JOURNAL_TABLE: TableDefinition<'_, &[u8; 36], &[u8]> =
        TableDefinition::new("execution_journal");

    /// An approve of `from` at `nonce`, step `step` of a run, sealed with the approval's expiry.
    fn v2_executable(from: Address, step: u16, nonce: u64) -> SealedExecutable {
        SealedExecutable {
            id: ExecutableId(keccak256(step.to_be_bytes())),
            step,
            chain: Chain::Base,
            envelope: Envelope::Eoa(EoaTx {
                from,
                nonce,
                to: address!("00000000000000000000000000000000000000a1"),
                value: U256::ZERO,
                data: alloy_primitives::Bytes::from_static(&[0x09, 0x5e, 0xa7, 0xb3, 0x2a]),
            }),
            bounds: Vec::new(),
            code_pins: Vec::new(),
            gas_ceiling: 180_000,
            deadline: V2_EXPIRES,
            verify: Vec::new(),
            intents: vec![IntentIndex(u32::from(step))],
        }
    }

    fn v2_approval(exes: &[SealedExecutable]) -> PlanApproval {
        PlanApproval {
            intent_id: V2_INTENT,
            executables: exes
                .iter()
                .map(|exe| ApprovedExecutable {
                    id: exe.id,
                    gas_ceiling: exe.gas_ceiling,
                })
                .collect(),
            fee_ceilings: BTreeMap::from([(
                Chain::Base,
                FeeCeiling {
                    max_fee_per_gas: 3_000_000_000,
                    max_priority_fee_per_gas: 2_000_000,
                },
            )]),
            cancel_fee_ceilings: BTreeMap::from([(
                Chain::Base,
                FeeCeiling {
                    max_fee_per_gas: 6_000_000_000,
                    max_priority_fee_per_gas: 4_000_000,
                },
            )]),
            expires_at_unix: V2_EXPIRES,
            digest: RunId(B256::repeat_byte(0xa9)),
        }
    }

    const fn v2_block(number: u64, timestamp: u64) -> BlockRef {
        BlockRef {
            chain: Chain::Base,
            number,
            hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x12),
            timestamp,
        }
    }

    /// The certificate `simulate_signed` would give `signed` at a gate block ten seconds old.
    const fn v2_certificate(exe: &SealedExecutable, signed: &SignedEnvelope) -> GateCertificate {
        GateCertificate {
            executable: exe.id,
            intent: V2_INTENT,
            plan_block: v2_block(100, V2_PLAN_TS),
            gate_block: v2_block(110, V2_NOW - 10),
            signed_tx_hash: Some(signed.tx_hash()),
            gas_used: 150_000,
            outcome_digest: B256::repeat_byte(0x0d),
        }
    }

    struct V2Run {
        _dir: TempDir,
        db_path: std::path::PathBuf,
        state: Arc<MockRpcState>,
        url: Url,
        clock: Arc<AtomicU64>,
        broadcaster: Broadcaster,
        signer: ExecutionSigner,
        exe: SealedExecutable,
        approval: PlanApproval,
    }

    impl V2Run {
        async fn start(seed: u8) -> Self {
            let dir = TempDir::new().expect("tempdir");
            let db_path = dir.path().join("journal.redb");
            let state = Arc::new(MockRpcState::default());
            *state.canonical_block_hash.lock().await = V2_RECEIPT_BLOCK;
            let url = spawn_mock_rpc_server(Arc::clone(&state))
                .await
                .expect("spawn mock RPC");
            let clock = Arc::new(AtomicU64::new(V2_NOW));
            let broadcaster = Self::broadcaster(&url, &db_path, &clock);
            let signer = deterministic_signer(seed).expect("signer");
            let exe = v2_executable(signer.address(), 0, 9);
            let approval = v2_approval(std::slice::from_ref(&exe));
            Self {
                _dir: dir,
                db_path,
                state,
                url,
                clock,
                broadcaster,
                signer,
                exe,
                approval,
            }
        }

        fn broadcaster(url: &Url, db_path: &Path, clock: &Arc<AtomicU64>) -> Broadcaster {
            Broadcaster::with_clock(
                build_test_erpc(Chain::Base, url.clone()).expect("erpc"),
                ExecutionJournal::open(db_path).expect("open journal"),
                BroadcastClock::Deterministic(Arc::clone(clock)),
            )
            .expect("broadcaster")
        }

        /// Drops the broadcaster and its journal, as a crash does, and opens both again.
        fn restart(&mut self) {
            let dir = TempDir::new().expect("tempdir");
            let placeholder = Self::broadcaster(&self.url, &dir.path().join("j.redb"), &self.clock);
            drop(std::mem::replace(&mut self.broadcaster, placeholder));
            self.broadcaster = Self::broadcaster(&self.url, &self.db_path, &self.clock);
        }

        fn sign(&self, fees: TxFees) -> SignedEnvelope {
            sign_eoa_executable(&self.signer, &self.exe, &fees, V2_GAS_LIMIT).expect("sign")
        }

        async fn submit(
            &self,
            signed: &SignedEnvelope,
        ) -> Result<hpm_exec::SubmitOutcome, ExecError> {
            let auth = verify_executable_gate(
                &self.approval,
                &self.exe,
                &v2_certificate(&self.exe, signed),
                self.broadcaster.journal(),
                V2_NOW,
                signed,
            )?;
            self.broadcaster
                .submit_executable(&auth, signed.clone())
                .await
        }

        fn row(&self) -> Option<hpm_exec::JournalEntry> {
            let (id, index) = executable_row(self.exe.id);
            self.broadcaster
                .journal()
                .load_entry(id, index)
                .expect("load")
        }

        async fn submitted_raw(&self) -> Vec<String> {
            self.state.submitted_raw_txs.lock().await.clone()
        }

        /// Makes `tx_hash` the one attempt with a receipt, in the canonical block, with one log.
        async fn land(&self, tx_hash: B256) {
            self.land_with(tx_hash, V2_RECEIPT_BLOCK, |_| {}).await;
        }

        /// Gives `tx_hash` a successful receipt in `block` with one log, edited by `edit`.
        async fn land_with(&self, tx_hash: B256, block: B256, edit: impl FnOnce(&mut Value)) {
            let mut receipt = mock_custom_receipt_value(
                tx_hash,
                block,
                self.signer.address(),
                MockTxReceiptOutcome::Succeeded,
            );
            let mut log = json!({
                "address": "0x00000000000000000000000000000000000000a1",
                "topics": [format!("{:#x}", B256::repeat_byte(0xdd))],
                "data": "0x2a",
                "blockHash": format!("{block:#x}"),
                "blockNumber": "0x19496e0",
                "transactionHash": format!("{tx_hash:#x}"),
                "transactionIndex": "0x0",
                "logIndex": "0x3",
                "removed": false
            });
            edit(&mut log);
            if let Some(logs) = receipt.get_mut("logs") {
                *logs = json!([log]);
            }
            let _ = self
                .state
                .receipts_by_tx
                .lock()
                .await
                .insert(tx_hash, receipt);
        }
    }

    /// The pending record of `run`'s executable in `state`.
    fn v2_pending(run: &V2Run, state: PendingState) -> PendingRecord {
        PendingRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            executable: run.exe.id,
            run: run.approval.digest,
            intent: V2_INTENT,
            step: run.exe.step,
            chain: run.exe.chain,
            holder: run.signer.address(),
            kind: PendingKind::Approval,
            rules: ReceiptRules::default(),
            spends: Vec::new(),
            state,
        }
    }

    fn raw_hex(signed: &SignedEnvelope) -> String {
        format!("0x{}", hex::encode(signed.raw_eip2718()))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn submit_executable_journals_one_row_with_the_signed_bytes_and_never_waits_for_a_receipt()
     {
        let run = V2Run::start(31).await;
        let signed = run.sign(V2_FEES);
        let outcome = run.submit(&signed).await.expect("submit");
        assert_eq!(outcome.tx_hash, signed.tx_hash());
        assert_eq!(outcome.attempt, AttemptKind::Submit);
        assert_eq!((outcome.step, outcome.nonce), (0, 9));
        assert_eq!(outcome.executable, run.exe.id);
        assert_eq!(run.state.send_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            run.state.receipt_calls.load(Ordering::SeqCst),
            0,
            "submit never waits for a receipt"
        );
        assert_eq!(run.submitted_raw().await, [raw_hex(&signed)]);

        let (id, index) = executable_row(run.exe.id);
        assert_eq!(index, 0, "the row is keyed executable_id ‖ 0");
        let rows = run
            .broadcaster
            .journal()
            .load_entries_for_execution(id)
            .expect("rows");
        assert_eq!(rows.len(), 1, "one journal row per executable");
        let row = rows.first().expect("row");
        assert_eq!(row.raw_eip2718.as_slice(), signed.raw_eip2718().as_ref());
        assert_eq!(
            row.state,
            TxJournalState::Broadcasted {
                tx_hash: signed.tx_hash()
            }
        );
        let record = row.executable.as_ref().expect("executable row");
        assert_eq!((record.intent_id, record.step), (V2_INTENT, 0));
        let lease = run
            .broadcaster
            .journal()
            .load_nonce_lease(Chain::Base, run.signer.address(), 9)
            .expect("load")
            .expect("one nonce lease");
        assert_eq!(
            (lease.execution_id, lease.status),
            (id, LeaseStatus::Active)
        );

        let again = run.submit(&signed).await.expect_err("already submitted");
        assert_eq!(again.diag_code(), DiagCode::E8103, "{again}");
        assert_eq!(run.state.send_calls.load(Ordering::SeqCst), 1, "{again}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn submit_executable_refuses_unauthorised_bytes_a_stale_gate_and_an_expired_approval_before_journaling()
     {
        let run = V2Run::start(32).await;
        let signed = run.sign(V2_FEES);
        let auth = verify_executable_gate(
            &run.approval,
            &run.exe,
            &v2_certificate(&run.exe, &signed),
            run.broadcaster.journal(),
            V2_NOW,
            &signed,
        )
        .expect("gate");
        let other = run.sign(TxFees {
            max_fee_per_gas: 2_500_000_000,
            ..V2_FEES
        });
        let refused = run
            .broadcaster
            .submit_executable(&auth, other)
            .await
            .expect_err("not the authorised bytes");
        assert!(
            matches!(
                refused,
                ExecError::GateFailed {
                    reason: GateFailureReason::AuthorisedOtherBytes { .. },
                    ..
                }
            ),
            "{refused:?}"
        );
        assert_eq!(refused.diag_code(), DiagCode::E8102);

        // The gate block is ten seconds before `V2_NOW`; the gate refused a clock more than
        // `MAX_GATE_AGE_SECS` from it, and so does the submit.
        run.clock
            .store(V2_NOW - 10 + MAX_GATE_AGE_SECS + 1, Ordering::SeqCst);
        let stale = run
            .broadcaster
            .submit_executable(&auth, signed.clone())
            .await
            .expect_err("the gate went stale");
        assert!(
            matches!(
                stale,
                ExecError::GateFailed {
                    reason: GateFailureReason::GateStale { .. },
                    ..
                }
            ),
            "{stale:?}"
        );

        run.clock.store(V2_EXPIRES, Ordering::SeqCst);
        let expired = run
            .broadcaster
            .submit_executable(&auth, signed)
            .await
            .expect_err("expired by the clock");
        assert_eq!(expired.diag_code(), DiagCode::E8101, "{expired}");
        assert_eq!(run.row(), None, "nothing was journaled");
        assert_eq!(
            run.state.send_calls.load(Ordering::SeqCst),
            0,
            "nothing was sent"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn reprice_keeps_the_bytes_and_the_executable_id_within_the_ceiling() {
        let run = V2Run::start(33).await;
        let original = run.sign(V2_FEES);
        let _sent = run.submit(&original).await.expect("submit");

        let over = run.sign(TxFees {
            max_fee_per_gas: 3_000_000_001,
            max_priority_fee_per_gas: 1_200_000,
        });
        let refused = verify_reprice(
            &run.approval,
            &run.exe,
            run.broadcaster.journal(),
            V2_NOW,
            &over,
        )
        .expect_err("above the fee ceiling");
        assert_eq!(refused.diag_code(), DiagCode::E8104, "{refused}");

        let bumped = run.sign(TxFees {
            max_fee_per_gas: 2_300_000_000,
            max_priority_fee_per_gas: 1_200_000,
        });
        let auth = verify_reprice(
            &run.approval,
            &run.exe,
            run.broadcaster.journal(),
            V2_NOW + 30,
            &bumped,
        )
        .expect("a stuck submit is re-priced without a fresh approval");
        let outcome = run
            .broadcaster
            .submit_replacement(&auth, bumped.clone())
            .await
            .expect("re-price");
        assert_eq!(outcome.attempt, AttemptKind::Reprice);
        assert_eq!(outcome.executable, run.exe.id, "the executable id is kept");
        assert_eq!(outcome.nonce, 9, "the nonce is kept");
        assert_eq!(
            run.submitted_raw().await,
            [raw_hex(&original), raw_hex(&bumped)]
        );
        let (first, _, _) =
            decode_and_recover_eip1559_raw_rlp(original.raw_eip2718()).expect("decode");
        let (second, _, _) =
            decode_and_recover_eip1559_raw_rlp(bumped.raw_eip2718()).expect("decode");
        assert_eq!(
            (first.to, first.value, &first.input, first.nonce),
            (second.to, second.value, &second.input, second.nonce),
            "the same bytes at the same nonce"
        );
        assert_ne!(first.max_fee_per_gas, second.max_fee_per_gas);

        let row = run.row().expect("one row");
        assert_eq!(row.raw_tx_digest, bumped.tx_hash());
        assert_eq!(
            row.attempt_of(original.tx_hash()),
            Some(AttemptKind::Submit)
        );
        let (id, _) = executable_row(run.exe.id);
        assert_eq!(
            run.broadcaster
                .journal()
                .load_entries_for_execution(id)
                .expect("rows")
                .len(),
            1
        );

        assert_original_wins_with_its_logs(&run, &original).await;
    }

    /// The original attempt wins the race against its re-price: reconciliation still finds and
    /// confirms it, with its logs, and the nonce lease is released.
    async fn assert_original_wins_with_its_logs(run: &V2Run, original: &SignedEnvelope) {
        let (id, _) = executable_row(run.exe.id);
        run.land(original.tx_hash()).await;
        let outcome = run
            .broadcaster
            .reconcile_journal_entry(id, 0, V2_NOW + 60)
            .await
            .expect("reconcile");
        let expected_logs = [ReceiptLog {
            log_index: 3,
            address: address!("00000000000000000000000000000000000000a1"),
            topics: vec![B256::repeat_byte(0xdd)],
            data: alloy_primitives::Bytes::from_static(&[0x2a]),
        }];
        assert!(
            matches!(
                &outcome,
                ReconciliationOutcome::Confirmed {
                    tx_hash,
                    evm_succeeded: true,
                    logs,
                    ..
                } if *tx_hash == original.tx_hash() && *logs == expected_logs
            ),
            "the original is confirmed with its logs: {outcome:?}"
        );
        let lease = run
            .broadcaster
            .journal()
            .load_nonce_lease(Chain::Base, run.signer.address(), 9)
            .expect("load")
            .expect("lease");
        assert_eq!(lease.status, LeaseStatus::ReleasedConfirmed);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn cancel_submission_replaces_a_stuck_executable_once_the_approval_expired() {
        let run = V2Run::start(34).await;
        let original = run.sign(V2_FEES);
        let _sent = run.submit(&original).await.expect("submit");
        run.clock.store(V2_EXPIRES + 5, Ordering::SeqCst);

        let cancel_fees = TxFees {
            max_fee_per_gas: 2_300_000_000,
            max_priority_fee_per_gas: 1_200_000,
        };
        let cancel = sign_cancel(&run.signer, &run.exe, &cancel_fees).expect("sign cancel");
        let pending = v2_pending(
            &run,
            PendingState::Broadcast {
                tx_hash: original.tx_hash(),
                nonce: 9,
            },
        );
        let early = verify_cancel(
            &run.approval,
            &run.exe,
            &pending,
            &v2_block(139, V2_EXPIRES),
            &cancel,
        )
        .expect_err("not before chain time passes the expiry");
        assert_eq!(early.diag_code(), DiagCode::E8102, "{early}");

        let auth = verify_cancel(
            &run.approval,
            &run.exe,
            &pending,
            &v2_block(140, V2_EXPIRES + 1),
            &cancel,
        )
        .expect("an expired, broadcast nonce is cancelled");
        let outcome = run
            .broadcaster
            .submit_replacement(&auth, cancel.clone())
            .await
            .expect("send the cancel after expiry");
        assert_eq!(outcome.attempt, AttemptKind::Cancel);
        let (sent, from, _) =
            decode_and_recover_eip1559_raw_rlp(cancel.raw_eip2718()).expect("decode");
        assert_eq!(sent.to.to().copied(), Some(from), "a self-send");
        assert_eq!(
            (sent.value, sent.input.len(), sent.nonce),
            (U256::ZERO, 0, 9)
        );

        run.land(cancel.tx_hash()).await;
        let (id, _) = executable_row(run.exe.id);
        let confirmed = run
            .broadcaster
            .reconcile_journal_entry(id, 0, V2_EXPIRES + 30)
            .await
            .expect("reconcile");
        assert!(
            matches!(confirmed, ReconciliationOutcome::Confirmed { tx_hash, .. } if tx_hash == cancel.tx_hash()),
            "{confirmed:?}"
        );
        assert_eq!(
            run.row().expect("row").attempt_of(cancel.tx_hash()),
            Some(AttemptKind::Cancel),
            "the runtime records Dropped(Expired), not Included"
        );

        // A nonce that was only exported has no row: the cancel creates it.
        let exported = V2Run::start(35).await;
        exported.clock.store(V2_EXPIRES + 5, Ordering::SeqCst);
        let cancel = sign_cancel(&exported.signer, &exported.exe, &cancel_fees).expect("sign");
        let auth = verify_cancel(
            &exported.approval,
            &exported.exe,
            &v2_pending(
                &exported,
                PendingState::Exported {
                    nonce: ExportNonce::Eoa(9),
                    exported_at_block: 105,
                },
            ),
            &v2_block(140, V2_EXPIRES + 1),
            &cancel,
        )
        .expect("an exported nonce is cancelled");
        let _sent = exported
            .broadcaster
            .submit_replacement(&auth, cancel)
            .await
            .expect("send");
        assert_eq!(
            exported
                .row()
                .and_then(|row| row.executable)
                .map(|record| record.attempt),
            Some(AttemptKind::Cancel)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_held_reprice_never_replaces_a_sent_cancel() {
        let run = V2Run::start(38).await;
        let original = run.sign(V2_FEES);
        let _sent = run.submit(&original).await.expect("submit");
        let repriced = run.sign(TxFees {
            max_fee_per_gas: 2_300_000_000,
            max_priority_fee_per_gas: 1_200_000,
        });
        let held = verify_reprice(
            &run.approval,
            &run.exe,
            run.broadcaster.journal(),
            V2_EXPIRES - 5,
            &repriced,
        )
        .expect("a re-price before the expiry");

        let cancel = sign_cancel(
            &run.signer,
            &run.exe,
            &TxFees {
                max_fee_per_gas: 2_600_000_000,
                max_priority_fee_per_gas: 1_400_000,
            },
        )
        .expect("sign cancel");
        let pending = v2_pending(
            &run,
            PendingState::Broadcast {
                tx_hash: original.tx_hash(),
                nonce: 9,
            },
        );
        let auth = verify_cancel(
            &run.approval,
            &run.exe,
            &pending,
            &v2_block(140, V2_EXPIRES + 1),
            &cancel,
        )
        .expect("cancel gate");
        let _cancelled = run
            .broadcaster
            .submit_replacement(&auth, cancel)
            .await
            .expect("send the cancel");

        // A local clock behind chain time does not reopen the re-price window.
        run.clock.store(V2_EXPIRES - 1, Ordering::SeqCst);
        let refused = run
            .broadcaster
            .submit_replacement(&held, repriced)
            .await
            .expect_err("a cancel is one-way");
        assert!(
            matches!(refused, ExecError::JournalTransitionError { .. }),
            "{refused:?}"
        );
        assert_eq!(
            run.submitted_raw().await.len(),
            2,
            "only the submit and the cancel were sent"
        );
        assert_eq!(
            run.row()
                .and_then(|row| row.executable)
                .map(|record| record.attempt),
            Some(AttemptKind::Cancel)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn crash_between_reserve_and_send_resumes_from_the_journaled_bytes() {
        let mut run = V2Run::start(36).await;
        let signed = run.sign(V2_FEES);
        run.state.fail_send_raw_once.store(true, Ordering::SeqCst);
        let crashed = run.submit(&signed).await.expect_err("the send fails");
        assert!(
            matches!(crashed, ExecError::BroadcastFailed { .. }),
            "{crashed:?}"
        );
        let reserved = run.row().expect("the reservation is durable");
        assert_eq!(reserved.state, TxJournalState::ReservedPendingBroadcast);
        assert_eq!(
            reserved.raw_eip2718.as_slice(),
            signed.raw_eip2718().as_ref()
        );

        run.restart();
        let (id, index) = executable_row(run.exe.id);
        let resumed = run
            .broadcaster
            .resume_pending_broadcast(id, index, None, None, V2_NOW + 5)
            .await
            .expect("resume from the journaled bytes");
        assert_eq!(resumed.tx_hash, signed.tx_hash());
        assert_eq!(
            run.submitted_raw().await,
            [raw_hex(&signed), raw_hex(&signed)],
            "the exact journaled bytes are sent again"
        );
        assert_eq!(
            run.row().expect("row").state,
            TxJournalState::Broadcasted {
                tx_hash: signed.tx_hash()
            }
        );

        // A cancel journaled after expiry also resumes after expiry; a submit would not.
        run.clock.store(V2_EXPIRES + 5, Ordering::SeqCst);
        let cancel = sign_cancel(
            &run.signer,
            &run.exe,
            &TxFees {
                max_fee_per_gas: 2_300_000_000,
                max_priority_fee_per_gas: 1_200_000,
            },
        )
        .expect("sign cancel");
        let auth = verify_cancel(
            &run.approval,
            &run.exe,
            &v2_pending(
                &run,
                PendingState::Broadcast {
                    tx_hash: signed.tx_hash(),
                    nonce: 9,
                },
            ),
            &v2_block(140, V2_EXPIRES + 1),
            &cancel,
        )
        .expect("cancel gate");
        run.state.fail_send_raw_once.store(true, Ordering::SeqCst);
        let crashed = run
            .broadcaster
            .submit_replacement(&auth, cancel.clone())
            .await
            .expect_err("the cancel's send fails");
        assert!(
            matches!(crashed, ExecError::BroadcastFailed { .. }),
            "{crashed:?}"
        );
        run.restart();
        let resumed = run
            .broadcaster
            .resume_pending_broadcast(id, index, None, None, V2_EXPIRES + 10)
            .await
            .expect("a cancel has no send deadline");
        assert_eq!(resumed.tx_hash, cancel.tx_hash());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn migrated_v2_pending_row_still_resumes() {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("v2.redb");
        let state = Arc::new(MockRpcState::default());
        let url = spawn_mock_rpc_server(Arc::clone(&state))
            .await
            .expect("spawn mock RPC");
        let signer = deterministic_signer(37).expect("signer");
        let now = 1_764_370_500;
        let bundle = sample_raw_bundle(Chain::Base, signer.address(), 21, 0, Vec::new(), now + 120);
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();
        let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));
        {
            let broadcaster = Broadcaster::with_clock(
                build_test_erpc(Chain::Base, url.clone()).expect("erpc"),
                ExecutionJournal::open(&db_path).expect("open"),
                clock.clone(),
            )
            .expect("broadcaster");
            state.fail_send_raw_once.store(true, Ordering::SeqCst);
            let auth = BroadcastAuthorization {
                bundle: &bundle,
                certificate: Some(&cert),
                expected_approval_digest: cert.approval_digest,
                now_unix_secs: now,
                saga_store: None,
                boundary_claims: &[],
                mode: ExecutionMode::LiveBroadcast,
            };
            assert!(matches!(
                broadcaster.broadcast_bundle(&auth, &signer).await,
                Err(ExecError::BroadcastFailed { .. })
            ));
        }

        // Rewrite the reservation as schema 2 wrote it: no executable record.
        let mut key = [0_u8; 36];
        if let Some(head) = key.get_mut(..32) {
            head.copy_from_slice(exec_id.0.as_slice());
        }
        {
            const META_TBL: TableDefinition<'_, &str, u64> = TableDefinition::new("journal_meta");
            const PENDING_IDX_TBL: TableDefinition<'_, &[u8; 36], ()> =
                TableDefinition::new("pending_journal_index");
            let db = RedbDatabase::open(&db_path).expect("open redb");
            let write = db.begin_write().expect("write");
            let _ = write.delete_table(META_TBL);
            let _ = write.delete_table(PENDING_IDX_TBL);
            {
                let mut table = write.open_table(V2_JOURNAL_TABLE).expect("table");
                let current: Value = {
                    let guard = table.get(&key).expect("get").expect("row");
                    serde_json::from_slice(guard.value()).expect("json")
                };
                let mut v2 = current;
                let object = v2.as_object_mut().expect("object");
                let _ = object.insert("schema_version".into(), json!(2));
                let _ = object.remove("executable");
                let bytes = serde_json::to_vec(&v2).expect("bytes");
                let _ = table.insert(&key, bytes.as_slice()).expect("insert");
            }
            write.commit().expect("commit");
        }

        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(&db_path).expect("reopen migrates"),
            clock,
        )
        .expect("broadcaster");
        let migrated = broadcaster
            .journal()
            .load_entry(exec_id, 0)
            .expect("load")
            .expect("row");
        assert_eq!(migrated.schema_version, CURRENT_JOURNAL_SCHEMA_VERSION);
        assert_eq!(
            migrated.executable, None,
            "a bundle row has no executable record"
        );
        let resumed = broadcaster
            .resume_pending_broadcast(exec_id, 0, None, None, now + 5)
            .await
            .expect("a migrated v2 row resumes without a backfill");
        assert_eq!(resumed.tx_hash, migrated.raw_tx_digest);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn reconcile_refuses_a_removed_or_foreign_receipt_log() {
        let run = V2Run::start(38).await;
        let signed = run.sign(V2_FEES);
        let _sent = run.submit(&signed).await.expect("submit");
        let (id, index) = executable_row(run.exe.id);
        let edits: [(&str, Value); 3] = [
            ("removed", json!(true)),
            ("logIndex", Value::Null),
            (
                "transactionHash",
                json!(format!("{:#x}", B256::repeat_byte(0x77))),
            ),
        ];
        for (field, value) in edits {
            run.land_with(signed.tx_hash(), V2_RECEIPT_BLOCK, |log| {
                if let Some(slot) = log.get_mut(field) {
                    *slot = value;
                }
            })
            .await;
            let refused = run
                .broadcaster
                .reconcile_journal_entry(id, index, V2_NOW + 20)
                .await
                .expect_err("a receipt with that log is not trusted");
            assert!(
                matches!(refused, ExecError::BroadcastFailed { .. }),
                "{field}: {refused:?}"
            );
            assert_eq!(
                run.row().expect("row").state,
                TxJournalState::Broadcasted {
                    tx_hash: signed.tx_hash()
                },
                "{field}: the row stays unconfirmed"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_superseded_attempt_confirmed_then_reorged_is_confirmed_again() {
        let run = V2Run::start(39).await;
        let original = run.sign(V2_FEES);
        let _sent = run.submit(&original).await.expect("submit");
        let bumped = run.sign(TxFees {
            max_fee_per_gas: 2_300_000_000,
            max_priority_fee_per_gas: 1_200_000,
        });
        let auth = verify_reprice(
            &run.approval,
            &run.exe,
            run.broadcaster.journal(),
            V2_NOW,
            &bumped,
        )
        .expect("re-price gate");

        // The broadcaster's own clock refuses a re-price at expiry, before journaling it.
        run.clock.store(V2_EXPIRES, Ordering::SeqCst);
        let late = run
            .broadcaster
            .submit_replacement(&auth, bumped.clone())
            .await
            .expect_err("expired by the broadcaster's clock");
        assert_eq!(late.diag_code(), DiagCode::E8101, "{late}");
        assert_eq!(
            run.row().expect("row").raw_tx_digest,
            original.tx_hash(),
            "nothing was replaced"
        );
        run.clock.store(V2_NOW, Ordering::SeqCst);
        let _sent = run
            .broadcaster
            .submit_replacement(&auth, bumped)
            .await
            .expect("re-price");

        let (id, index) = executable_row(run.exe.id);
        run.land(original.tx_hash()).await;
        let first = run
            .broadcaster
            .reconcile_journal_entry(id, index, V2_NOW + 20)
            .await
            .expect("confirm");
        assert!(
            matches!(first, ReconciliationOutcome::Confirmed { tx_hash, .. } if tx_hash == original.tx_hash()),
            "{first:?}"
        );

        let new_block = B256::repeat_byte(0x5c);
        *run.state.canonical_block_hash.lock().await = new_block;
        let reorged = run
            .broadcaster
            .reconcile_journal_entry(id, index, V2_NOW + 30)
            .await
            .expect("reorg");
        assert!(
            matches!(reorged, ReconciliationOutcome::Reorged { tx_hash, .. } if tx_hash == original.tx_hash()),
            "{reorged:?}"
        );
        let lease = run
            .broadcaster
            .journal()
            .load_nonce_lease(Chain::Base, run.signer.address(), 9)
            .expect("load")
            .expect("lease");
        assert_eq!(
            lease.status,
            LeaseStatus::Active,
            "the nonce is locked again"
        );

        run.land_with(original.tx_hash(), new_block, |_| {}).await;
        let again = run
            .broadcaster
            .reconcile_journal_entry(id, index, V2_NOW + 40)
            .await
            .expect("re-included");
        assert!(
            matches!(again, ReconciliationOutcome::Confirmed { tx_hash, block_hash, .. }
                if tx_hash == original.tx_hash() && block_hash == new_block),
            "the superseded attempt is found again after the reorg: {again:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn w3_resume_pending_broadcast_checks_superseded_attempt_receipts() {
        let run = V2Run::start(41).await;
        let original = run.sign(V2_FEES);
        let _sent = run.submit(&original).await.expect("submit original");

        // Fail RPC on replacement send so the row stays ReservedPendingBroadcast with `original`
        // recorded in `executable.superseded`!
        let bumped = run.sign(TxFees {
            max_fee_per_gas: 2_300_000_000,
            max_priority_fee_per_gas: 1_200_000,
        });
        let auth = verify_reprice(
            &run.approval,
            &run.exe,
            run.broadcaster.journal(),
            V2_NOW,
            &bumped,
        )
        .expect("re-price gate");
        run.state.fail_send_raw_once.store(true, Ordering::SeqCst);
        let _err = run
            .broadcaster
            .submit_replacement(&auth, bumped.clone())
            .await
            .expect_err("simulated crash before replacement broadcast");

        // Meanwhile the SUPERSEDED `original` attempt lands onchain!
        run.land(original.tx_hash()).await;
        let (id, index) = executable_row(run.exe.id);
        let resume_err = run
            .broadcaster
            .resume_pending_broadcast(id, index, None, None, V2_NOW + 5)
            .await
            .expect_err(
                "resume_pending_broadcast MUST fail closed when a superseded attempt landed",
            );
        assert!(
            matches!(resume_err, ExecError::JournalTransitionError { .. }),
            "expected JournalTransitionError on mined superseded attempt, got {resume_err:?}"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "covers reorg recovery via rebroadcast and fee-bumped replacement with active lease retention"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn w3_rebroadcast_and_replace_unconfirmed_entry_recovers_reorged_tx() {
        let dir = TempDir::new().expect("tempdir");
        let state = Arc::new(MockRpcState::default());
        let url = spawn_mock_rpc_server(Arc::clone(&state))
            .await
            .expect("spawn RPC");
        let signer = deterministic_signer(42).expect("signer");
        let now = 1_764_370_500;
        let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));
        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("recover.redb")).expect("open journal"),
            clock,
        )
        .expect("broadcaster");

        let mut bundle =
            sample_raw_bundle(Chain::Base, signer.address(), 77, 0, Vec::new(), now + 120);
        bundle.max_fee_per_gas = 80_000_000_000;
        bundle.max_priority_fee_per_gas = 2_000_000_000;
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();
        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let approved_ceiling = FeeCeiling {
            max_fee_per_gas: 120_000_000_000,
            max_priority_fee_per_gas: 5_000_000_000,
        };
        let sent = broadcaster
            .broadcast_bundle_with_fee_ceiling(&auth, &signer, &approved_ceiling)
            .await
            .expect("initial broadcast");
        let orig_hash = sent.transactions.first().expect("tx0").tx_hash;

        // Confirm then evict via reorg so entry is in `Reorged` state.
        let evicted = B256::repeat_byte(0xAA);
        let _ = broadcaster
            .journal()
            .mark_confirmed(
                exec_id,
                0,
                TxConfirmation {
                    tx_hash: orig_hash,
                    block_hash: evicted,
                    block_number: 100,
                    execution_status: ReceiptExecutionStatus::Succeeded,
                    now_unix_secs: now + 2,
                    logs: Vec::new(),
                },
            )
            .expect("confirm");
        let _ = broadcaster
            .journal()
            .mark_reorged(exec_id, 0, evicted, now + 3)
            .expect("reorg");

        // 1. Rebroadcasting the Reorged entry succeeds and restores Broadcasted state!
        let rebroadcasted = broadcaster
            .rebroadcast_unconfirmed_entry(exec_id, 0, None, now + 4)
            .await
            .expect("rebroadcast Reorged entry");
        assert_eq!(rebroadcasted.tx_hash, orig_hash);

        // 2. Replacing with a bumped EIP-1559 tx succeeds, retains Active lease & superseded hash,
        //    and transitions to Broadcasted with the replacement hash!
        let mut repl_bundle = bundle.clone();
        repl_bundle.max_fee_per_gas = 90_000_000_000;
        repl_bundle.max_priority_fee_per_gas = 2_250_000_000;
        let repl_tx = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            repl_bundle.transactions.first().expect("tx0"),
            Eip1559FeeParams {
                max_fee_per_gas: repl_bundle.max_fee_per_gas,
                max_priority_fee_per_gas: repl_bundle.max_priority_fee_per_gas,
                gas_limit: repl_bundle.gas_limit,
            },
        )
        .expect("sign replacement");
        let replaced = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                0,
                repl_tx.raw_eip2718.clone(),
                &approved_ceiling,
                None,
                None,
                now + 5,
            )
            .await
            .expect("replace Broadcasted entry");
        assert_eq!(replaced.tx_hash, repl_tx.tx_hash);
        let final_entry = broadcaster
            .journal()
            .load_entry(exec_id, 0)
            .expect("load")
            .expect("entry");
        assert!(matches!(
            final_entry.state,
            TxJournalState::Broadcasted { tx_hash } if tx_hash == repl_tx.tx_hash
        ));
        assert_eq!(final_entry.raw_tx_digest, repl_tx.tx_hash);
        assert_eq!(final_entry.superseded_attempts.len(), 1);
        assert_eq!(
            final_entry
                .superseded_attempts
                .first()
                .expect("superseded")
                .tx_hash,
            orig_hash
        );
        let lease = broadcaster
            .journal()
            .load_nonce_lease(Chain::Base, signer.address(), 77)
            .expect("load lease")
            .expect("lease exists");
        assert_eq!(lease.status, LeaseStatus::Active);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Wave-5 regression test covering to/value/input/gas/ceiling/expiry binding before mutation or RPC send"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn w5_replace_unconfirmed_entry_rejects_payload_tampering_ceiling_and_expiry_before_send()
    {
        let dir = TempDir::new().expect("tempdir");
        let state = Arc::new(MockRpcState::default());
        let url = spawn_mock_rpc_server(Arc::clone(&state))
            .await
            .expect("spawn RPC");
        let signer = deterministic_signer(43).expect("signer");
        let now = 1_764_370_600;
        let clock_atom = Arc::new(AtomicU64::new(now));
        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("replace-binding.redb")).expect("open journal"),
            BroadcastClock::Deterministic(Arc::clone(&clock_atom)),
        )
        .expect("broadcaster");

        let mut bundle =
            sample_raw_bundle(Chain::Base, signer.address(), 88, 0, Vec::new(), now + 120);
        bundle.max_fee_per_gas = 40_000_000_000;
        bundle.max_priority_fee_per_gas = 2_000_000_000;
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();
        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let ceiling = FeeCeiling {
            max_fee_per_gas: 60_000_000_000,
            max_priority_fee_per_gas: 4_000_000_000,
        };
        let sent = broadcaster
            .broadcast_bundle_with_fee_ceiling(&auth, &signer, &ceiling)
            .await
            .expect("initial broadcast");
        let orig_hash = sent.transactions.first().expect("tx0").tx_hash;
        assert_eq!(state.send_calls.load(Ordering::SeqCst), 1);

        let bumped_fees = Eip1559FeeParams {
            max_fee_per_gas: 50_000_000_000,
            max_priority_fee_per_gas: 2_500_000_000,
            gas_limit: bundle.gas_limit,
        };
        let orig_sealed = bundle.transactions.first().expect("tx0");

        // 1. Different destination `to` (including self-send cancel attempt) MUST fail closed!
        let mut bad_to = orig_sealed.clone();
        bad_to.to = signer.address();
        let signed_bad_to =
            sign_sealed_tx_to_raw_rlp(&signer, Chain::Base, &bad_to, bumped_fees).expect("sign");
        let err_to = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                0,
                signed_bad_to.raw_eip2718,
                &ceiling,
                None,
                None,
                now,
            )
            .await
            .expect_err("different `to` must be rejected");
        assert!(matches!(
            err_to,
            ExecError::EnvelopeTampered { field: "to", .. }
        ));

        // 2. Different `value` MUST fail closed!
        let mut bad_val = orig_sealed.clone();
        bad_val.value = orig_sealed.value + U256::from(1u64);
        let signed_bad_val =
            sign_sealed_tx_to_raw_rlp(&signer, Chain::Base, &bad_val, bumped_fees).expect("sign");
        let err_val = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                0,
                signed_bad_val.raw_eip2718,
                &ceiling,
                None,
                None,
                now,
            )
            .await
            .expect_err("different `value` must be rejected");
        assert!(matches!(
            err_val,
            ExecError::EnvelopeTampered { field: "value", .. }
        ));

        // 3. Different `input`/calldata MUST fail closed!
        let mut bad_input = orig_sealed.clone();
        bad_input.data = Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]);
        let signed_bad_input =
            sign_sealed_tx_to_raw_rlp(&signer, Chain::Base, &bad_input, bumped_fees).expect("sign");
        let err_input = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                0,
                signed_bad_input.raw_eip2718,
                &ceiling,
                None,
                None,
                now,
            )
            .await
            .expect_err("different `input` must be rejected");
        assert!(matches!(
            err_input,
            ExecError::EnvelopeTampered { field: "input", .. }
        ));

        // 4. Altered `gas_limit` MUST fail closed!
        let signed_bad_gas = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            orig_sealed,
            Eip1559FeeParams {
                gas_limit: bundle.gas_limit + 50_000,
                ..bumped_fees
            },
        )
        .expect("sign");
        let err_gas = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                0,
                signed_bad_gas.raw_eip2718,
                &ceiling,
                None,
                None,
                now,
            )
            .await
            .expect_err("different `gas_limit` must be rejected");
        assert!(matches!(
            err_gas,
            ExecError::EnvelopeTampered {
                field: "gas_limit",
                ..
            }
        ));

        // 5. Fees above `FeeCeiling` MUST fail closed!
        let signed_over_ceiling = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            orig_sealed,
            Eip1559FeeParams {
                max_fee_per_gas: ceiling.max_fee_per_gas + 1,
                max_priority_fee_per_gas: 2_500_000_000,
                gas_limit: bundle.gas_limit,
            },
        )
        .expect("sign");
        let err_ceiling = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                0,
                signed_over_ceiling.raw_eip2718,
                &ceiling,
                None,
                None,
                now,
            )
            .await
            .expect_err("fees above ceiling must be rejected");
        assert!(matches!(err_ceiling, ExecError::AboveCeiling { .. }));

        // 6. Expired approval MUST fail closed before journal mutation or RPC send!
        clock_atom.store(bundle.expires_at_unix_secs, Ordering::SeqCst);
        let valid_repl = sign_sealed_tx_to_raw_rlp(&signer, Chain::Base, orig_sealed, bumped_fees)
            .expect("sign");
        let err_exp = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                0,
                valid_repl.raw_eip2718,
                &ceiling,
                None,
                None,
                now,
            )
            .await
            .expect_err("expired approval must be rejected");
        assert!(matches!(err_exp, ExecError::CertificateExpired { .. }));

        // Verify ZERO additional RPC sends and ZERO journal mutations occurred!
        assert_eq!(state.send_calls.load(Ordering::SeqCst), 1);
        let row = broadcaster
            .journal()
            .load_entry(exec_id, 0)
            .expect("load")
            .expect("entry");
        assert_eq!(row.raw_tx_digest, orig_hash);
        assert_eq!(row.superseded_attempts.len(), 0);
        assert!(matches!(
            row.state,
            TxJournalState::Broadcasted { tx_hash } if tx_hash == orig_hash
        ));
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Wave-5 regression test covering RPC failure recovery, active lease preservation, retry, and race-win confirmation"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn w5_replace_unconfirmed_entry_rpc_failure_keeps_pending_state_and_active_lease() {
        let dir = TempDir::new().expect("tempdir");
        let state = Arc::new(MockRpcState::default());
        let url = spawn_mock_rpc_server(Arc::clone(&state))
            .await
            .expect("spawn RPC");
        let signer = deterministic_signer(44).expect("signer");
        let now = 1_764_370_700;
        let clock = BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now)));
        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("replace-rpc-fail.redb")).expect("open journal"),
            clock,
        )
        .expect("broadcaster");

        let mut bundle =
            sample_raw_bundle(Chain::Base, signer.address(), 99, 0, Vec::new(), now + 120);
        bundle.max_fee_per_gas = 40_000_000_000;
        bundle.max_priority_fee_per_gas = 2_000_000_000;
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();
        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let ceiling = FeeCeiling {
            max_fee_per_gas: 100_000_000_000,
            max_priority_fee_per_gas: 5_000_000_000,
        };
        let sent = broadcaster
            .broadcast_bundle_with_fee_ceiling(&auth, &signer, &ceiling)
            .await
            .expect("initial broadcast");
        let orig_hash = sent.transactions.first().expect("tx0").tx_hash;

        let repl_tx = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            bundle.transactions.first().expect("tx0"),
            Eip1559FeeParams {
                max_fee_per_gas: 50_000_000_000,
                max_priority_fee_per_gas: 2_500_000_000,
                gas_limit: bundle.gas_limit,
            },
        )
        .expect("sign replacement");

        // Inject transient RPC failure on the replacement eth_sendRawTransaction!
        state.fail_send_raw_once.store(true, Ordering::SeqCst);
        let rpc_err = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                0,
                repl_tx.raw_eip2718.clone(),
                &ceiling,
                None,
                None,
                now + 2,
            )
            .await
            .expect_err("simulated RPC error must surface");
        assert!(matches!(rpc_err, ExecError::BroadcastFailed { .. }));

        // Journal MUST remain recoverable (`ReservedPendingBroadcast`), retain BOTH attempts, and
        // keep the nonce lease `Active` (NEVER terminal `Replaced` / `ReleasedReplaced`!).
        let staged = broadcaster
            .journal()
            .load_entry(exec_id, 0)
            .expect("load")
            .expect("entry");
        assert_eq!(staged.state, TxJournalState::ReservedPendingBroadcast);
        assert_eq!(staged.raw_tx_digest, repl_tx.tx_hash);
        assert_eq!(staged.superseded_attempts.len(), 1);
        assert_eq!(
            staged
                .superseded_attempts
                .first()
                .expect("superseded")
                .tx_hash,
            orig_hash
        );
        let lease = broadcaster
            .journal()
            .load_nonce_lease(Chain::Base, signer.address(), 99)
            .expect("load lease")
            .expect("lease");
        assert_eq!(lease.status, LeaseStatus::Active);

        // Reconciliation MUST report StillPending (NEVER AlreadyReplaced!).
        let recon = broadcaster
            .reconcile_journal_entry(exec_id, 0, now + 3)
            .await
            .expect("reconcile");
        assert!(matches!(
            recon,
            ReconciliationOutcome::StillPending {
                leased_nonce: 99,
                ..
            }
        ));

        // Retry with the exact same replacement succeeds cleanly and marks Broadcasted!
        let retried = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                0,
                repl_tx.raw_eip2718.clone(),
                &ceiling,
                None,
                None,
                now + 4,
            )
            .await
            .expect("retry after RPC failure must succeed");
        assert_eq!(retried.tx_hash, repl_tx.tx_hash);
        let after_retry = broadcaster
            .journal()
            .load_entry(exec_id, 0)
            .expect("load")
            .expect("entry");
        assert!(matches!(
            after_retry.state,
            TxJournalState::Broadcasted { tx_hash } if tx_hash == repl_tx.tx_hash
        ));
        assert_eq!(after_retry.superseded_attempts.len(), 1);

        // If the original superseded attempt actually wins the race onchain, reconciliation
        // confirms it and only THEN releases the nonce lease as `ReleasedConfirmed`!
        let block_hash = B256::repeat_byte(0x55);
        *state.canonical_block_hash.lock().await = block_hash;
        state.receipts_by_tx.lock().await.insert(
            orig_hash,
            json!({
                "transactionHash": format!("{orig_hash:#x}"),
                "transactionIndex": "0x0",
                "blockHash": format!("{block_hash:#x}"),
                "blockNumber": "0x19496e0",
                "from": format!("{:#x}", signer.address()),
                "to": format!("{:#x}", bundle.target_address),
                "cumulativeGasUsed": "0x5208",
                "gasUsed": "0x5208",
                "effectiveGasPrice": "0x1",
                "contractAddress": null,
                "logs": [],
                "logsBloom": format!("0x{}", "00".repeat(256)),
                "status": "0x1",
                "type": "0x2"
            }),
        );
        let confirmed = broadcaster
            .reconcile_journal_entry(exec_id, 0, now + 5)
            .await
            .expect("confirm superseded original");
        assert!(matches!(
            confirmed,
            ReconciliationOutcome::Confirmed {
                tx_hash,
                evm_succeeded: true,
                ..
            } if tx_hash == orig_hash
        ));
        let final_lease = broadcaster
            .journal()
            .load_nonce_lease(Chain::Base, signer.address(), 99)
            .expect("load final lease")
            .expect("final lease");
        assert_eq!(final_lease.status, LeaseStatus::ReleasedConfirmed);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Wave-6 P0 #4 regression test covering persisted approved_fee_ceiling, min(journal, caller) enforcement, and legacy fail-closed"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn w6_persisted_fee_ceiling_bounds_replacement_and_fails_closed_on_legacy_rows() {
        let dir = TempDir::new().expect("tempdir");
        let state = Arc::new(MockRpcState::default());
        let url = spawn_mock_rpc_server(Arc::clone(&state))
            .await
            .expect("spawn RPC");
        let signer = deterministic_signer(45).expect("signer");
        let now = 1_764_370_800;
        let db_path = dir.path().join("w6-ceiling.redb");
        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(&db_path).expect("open journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");

        // 1. Default `broadcast_bundle` persists ONLY the bundle's sealed fees as `approved_fee_ceiling`,
        //    so passing a higher caller `FeeCeiling` to `replace_unconfirmed_entry` MUST fail closed!
        let mut bundle_a =
            sample_raw_bundle(Chain::Base, signer.address(), 101, 0, Vec::new(), now + 120);
        bundle_a.max_fee_per_gas = 40_000_000_000;
        bundle_a.max_priority_fee_per_gas = 2_000_000_000;
        let cert_a = issue_valid_certificate(&bundle_a);
        let exec_a = bundle_a.compute_execution_id();
        let auth_a = BroadcastAuthorization {
            bundle: &bundle_a,
            certificate: Some(&cert_a),
            expected_approval_digest: cert_a.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let _ = broadcaster
            .broadcast_bundle(&auth_a, &signer)
            .await
            .expect("broadcast A");
        let repl_a = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            bundle_a.transactions.first().expect("tx0"),
            Eip1559FeeParams {
                max_fee_per_gas: 50_000_000_000,
                max_priority_fee_per_gas: 2_500_000_000,
                gas_limit: bundle_a.gas_limit,
            },
        )
        .expect("sign repl A");
        let caller_huge_ceiling = FeeCeiling {
            max_fee_per_gas: 500_000_000_000,
            max_priority_fee_per_gas: 50_000_000_000,
        };
        let err_a = broadcaster
            .replace_unconfirmed_entry(
                exec_a,
                0,
                repl_a.raw_eip2718,
                &caller_huge_ceiling,
                None,
                None,
                now + 2,
            )
            .await
            .expect_err("caller ceiling MUST NOT override tighter persisted ceiling");
        assert!(matches!(err_a, ExecError::AboveCeiling { .. }));

        // 2. `broadcast_bundle_with_fee_ceiling` persists `approved_ceiling`; `replace_unconfirmed_entry`
        //    enforces `<= min(journal_ceiling, caller_ceiling)`!
        let mut bundle_b =
            sample_raw_bundle(Chain::Base, signer.address(), 102, 0, Vec::new(), now + 120);
        bundle_b.max_fee_per_gas = 40_000_000_000;
        bundle_b.max_priority_fee_per_gas = 2_000_000_000;
        let cert_b = issue_valid_certificate(&bundle_b);
        let exec_b = bundle_b.compute_execution_id();
        let auth_b = BroadcastAuthorization {
            bundle: &bundle_b,
            certificate: Some(&cert_b),
            expected_approval_digest: cert_b.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let approved_b = FeeCeiling {
            max_fee_per_gas: 70_000_000_000,
            max_priority_fee_per_gas: 4_000_000_000,
        };
        let _ = broadcaster
            .broadcast_bundle_with_fee_ceiling(&auth_b, &signer, &approved_b)
            .await
            .expect("broadcast B");

        // 2a. Replacement between `approved_b` (70 gwei) and `caller_huge_ceiling` (500 gwei) fails!
        let over_journal = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            bundle_b.transactions.first().expect("tx0"),
            Eip1559FeeParams {
                max_fee_per_gas: 80_000_000_000,
                max_priority_fee_per_gas: 3_000_000_000,
                gas_limit: bundle_b.gas_limit,
            },
        )
        .expect("sign over_journal");
        let err_over_journal = broadcaster
            .replace_unconfirmed_entry(
                exec_b,
                0,
                over_journal.raw_eip2718,
                &caller_huge_ceiling,
                None,
                None,
                now + 3,
            )
            .await
            .expect_err("replacement above persisted journal ceiling must fail closed");
        assert!(matches!(err_over_journal, ExecError::AboveCeiling { .. }));

        // 2b. Tighter caller ceiling (55 gwei < 70 gwei) rejects 60 gwei replacement!
        let mid_repl = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            bundle_b.transactions.first().expect("tx0"),
            Eip1559FeeParams {
                max_fee_per_gas: 60_000_000_000,
                max_priority_fee_per_gas: 3_000_000_000,
                gas_limit: bundle_b.gas_limit,
            },
        )
        .expect("sign mid_repl");
        let tighter_caller = FeeCeiling {
            max_fee_per_gas: 55_000_000_000,
            max_priority_fee_per_gas: 3_500_000_000,
        };
        let err_over_caller = broadcaster
            .replace_unconfirmed_entry(
                exec_b,
                0,
                mid_repl.raw_eip2718.clone(),
                &tighter_caller,
                None,
                None,
                now + 4,
            )
            .await
            .expect_err("replacement above tighter caller ceiling must fail closed");
        assert!(matches!(err_over_caller, ExecError::AboveCeiling { .. }));

        // 2c. Within `min(approved_b, caller_huge_ceiling)` succeeds!
        let ok_repl = broadcaster
            .replace_unconfirmed_entry(
                exec_b,
                0,
                mid_repl.raw_eip2718,
                &caller_huge_ceiling,
                None,
                None,
                now + 5,
            )
            .await
            .expect("replacement within min(journal, caller) succeeds");
        assert_eq!(ok_repl.tx_hash, mid_repl.tx_hash);

        // 3. Legacy journal row missing `approved_fee_ceiling` (None) MUST fail closed!
        let mut legacy_entry = broadcaster
            .journal()
            .load_entry(exec_b, 0)
            .expect("load")
            .expect("entry");
        legacy_entry.approved_fee_ceiling = None;
        let legacy_bytes = serde_json::to_vec(&legacy_entry).expect("serialize");
        let mut legacy_key = [0u8; 36];
        legacy_key[..32].copy_from_slice(exec_b.0.as_slice());
        drop(broadcaster);
        {
            const TABLE: TableDefinition<'_, &[u8; 36], &[u8]> =
                TableDefinition::new("execution_journal");
            let db = redb::Database::open(&db_path).expect("reopen redb");
            let wtx = db.begin_write().expect("begin write");
            {
                let mut tbl = wtx.open_table(TABLE).expect("open table");
                let _ = tbl
                    .insert(&legacy_key, legacy_bytes.as_slice())
                    .expect("overwrite legacy");
            }
            wtx.commit().expect("commit");
        }
        let reopened = Broadcaster::with_clock(
            build_test_erpc(
                Chain::Base,
                spawn_mock_rpc_server(Arc::clone(&state))
                    .await
                    .expect("rpc"),
            )
            .expect("erpc"),
            ExecutionJournal::open(&db_path).expect("reopen journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now + 6))),
        )
        .expect("broadcaster");
        let next_repl = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            bundle_b.transactions.first().expect("tx0"),
            Eip1559FeeParams {
                max_fee_per_gas: 68_000_000_000,
                max_priority_fee_per_gas: 3_500_000_000,
                gas_limit: bundle_b.gas_limit,
            },
        )
        .expect("sign next_repl");
        let err_legacy = reopened
            .replace_unconfirmed_entry(
                exec_b,
                0,
                next_repl.raw_eip2718,
                &caller_huge_ceiling,
                None,
                None,
                now + 6,
            )
            .await
            .expect_err("legacy row without persisted approved_fee_ceiling must fail closed");
        assert!(matches!(
            err_legacy,
            ExecError::JournalTransitionError { .. }
        ));
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Wave-6 P1 regression test covering Wave 1+ fee-bump claim binding, tamper rejection, and settlement"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn w6_wave1_fee_bump_replacement_binds_claim_and_settles_while_rejecting_tampered_payload()
     {
        let dir = TempDir::new().expect("tempdir");
        let state = Arc::new(MockRpcState::default());
        let url = spawn_mock_rpc_server(Arc::clone(&state))
            .await
            .expect("spawn RPC");
        let signer = deterministic_signer(46).expect("signer");
        let now = 1_764_370_900;
        let total_debit: u64 = 1_000_000_000_000_000;
        let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 120, now + 180);
        bundle.wave = 1;
        bundle.required_boundaries = vec![BoundaryId(42)];
        bundle.max_fee_per_gas = 40_000_000_000;
        bundle.max_priority_fee_per_gas = 2_000_000_000;
        let (cert, att) =
            simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
        let exec_id = bundle.compute_execution_id();
        let fx = setup_live_wave1_claim(
            &dir.path().join("w6_wave1_saga.redb"),
            url.clone(),
            &state,
            signer.address(),
            &att,
            AssetId::native(Chain::Base),
            total_debit * 2,
            total_debit,
            now,
            now + 120,
        )
        .await
        .expect("wave1 fixture");
        let blk = *state.canonical_block_hash.lock().await;
        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("w6_wave1_journal.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");

        let ceiling = FeeCeiling {
            max_fee_per_gas: 100_000_000_000,
            max_priority_fee_per_gas: 5_000_000_000,
        };
        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: Some(&fx.store),
            boundary_claims: std::slice::from_ref(&fx.claim),
            mode: ExecutionMode::LiveBroadcast,
        };
        let receipt = broadcaster
            .broadcast_bundle_with_fee_ceiling(&auth, &signer, &ceiling)
            .await
            .expect("broadcast 2-tx wave-1 bundle");
        let tx0_hash = receipt.transactions.first().expect("tx0").tx_hash;
        let tx1_orig_hash = receipt.transactions.get(1).expect("tx1").tx_hash;

        let tx1_sealed = bundle.transactions.get(1).expect("tx1 sealed");
        let repl_tx1 = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            tx1_sealed,
            Eip1559FeeParams {
                max_fee_per_gas: 50_000_000_000,
                max_priority_fee_per_gas: 2_500_000_000,
                gas_limit: bundle.gas_limit,
            },
        )
        .expect("sign bumped tx1");

        // 1. Omitting `bundle` on Wave 1+ replacement MUST fail closed before RPC/mutation!
        let err_missing_bundle = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                1,
                repl_tx1.raw_eip2718.clone(),
                &ceiling,
                Some(&fx.store),
                None,
                now + 2,
            )
            .await
            .expect_err("Wave 1+ replacement without sealed bundle must fail closed");
        assert!(matches!(
            err_missing_bundle,
            ExecError::InvalidBoundaryReservation { .. }
        ));

        // 2. Different sealed bundle (different execution_id / payload) MUST fail closed!
        let mut tampered_bundle =
            sample_two_tx_bundle(Chain::Base, signer.address(), 120, now + 181);
        tampered_bundle.wave = 1;
        tampered_bundle.required_boundaries = vec![BoundaryId(42)];
        let err_wrong_bundle = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                1,
                repl_tx1.raw_eip2718.clone(),
                &ceiling,
                Some(&fx.store),
                Some(&tampered_bundle),
                now + 2,
            )
            .await
            .expect_err("tampered bundle must fail closed");
        assert!(matches!(
            err_wrong_bundle,
            ExecError::InvalidBoundaryReservation { .. }
        ));

        // 3. Valid Wave 1+ fee-bump replacement succeeds and binds alongside original tx hash!
        let replaced = broadcaster
            .replace_unconfirmed_entry(
                exec_id,
                1,
                repl_tx1.raw_eip2718.clone(),
                &ceiling,
                Some(&fx.store),
                Some(&bundle),
                now + 3,
            )
            .await
            .expect("Wave 1+ fee-bump replacement succeeds");
        assert_eq!(replaced.tx_hash, repl_tx1.tx_hash);

        let live_claim = fx
            .store
            .verify_active_submission_claim(
                fx.claim.claim_id(),
                fx.saga_id,
                BoundaryId(42),
                exec_id,
                now + 4,
            )
            .expect("live claim active");
        assert!(
            live_claim.is_tx_hash_bound_at(1, tx1_orig_hash),
            "original tx1 hash remains bound"
        );
        assert!(
            live_claim.is_tx_hash_bound_at(1, repl_tx1.tx_hash),
            "replacement tx1 hash is bound alongside original"
        );

        // 4. Both tx #0 (original) and tx #1 (fee-bumped replacement!) confirm canonically ->
        //    `verify_and_settle_post_async_saga` settles the saga cleanly!
        {
            let mut receipts = state.receipts_by_tx.lock().await;
            receipts.insert(
                tx0_hash,
                mock_custom_receipt_value(
                    tx0_hash,
                    blk,
                    signer.address(),
                    MockTxReceiptOutcome::Succeeded,
                ),
            );
            receipts.insert(
                repl_tx1.tx_hash,
                mock_custom_receipt_value(
                    repl_tx1.tx_hash,
                    blk,
                    signer.address(),
                    MockTxReceiptOutcome::Succeeded,
                ),
            );
        }
        let settled = broadcaster
            .verify_and_settle_post_async_saga(&fx.store, fx.saga_id, exec_id, now + 10)
            .await
            .expect("Wave 1+ saga settles cleanly via fee-bumped replacement tx");
        assert_eq!(settled.state, SagaState::Settled);
        fx.store.verify_store_invariants().expect("invariants pass");
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Wave-7 P1 regression test covering crash between Wave-1 journal fee-bump staging and saga binding across resume and replace retry"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn w7_wave1_fee_bump_crash_between_journal_stage_and_saga_bind_recovers_cleanly() {
        let dir = TempDir::new().expect("tempdir");
        let state = Arc::new(MockRpcState::default());
        let url = spawn_mock_rpc_server(Arc::clone(&state))
            .await
            .expect("spawn RPC");
        let signer = deterministic_signer(47).expect("signer");
        let now = 1_764_371_200;
        let total_debit: u64 = 1_000_000_000_000_000;
        let mut bundle = sample_two_tx_bundle(Chain::Base, signer.address(), 140, now + 240);
        bundle.wave = 1;
        bundle.required_boundaries = vec![BoundaryId(42)];
        bundle.max_fee_per_gas = 40_000_000_000;
        bundle.max_priority_fee_per_gas = 2_000_000_000;
        let (cert, att) =
            simulate_and_certify_wave_bundle(&bundle, AssetId::native(Chain::Base)).expect("sim");
        let exec_id = bundle.compute_execution_id();
        let ceiling = FeeCeiling {
            max_fee_per_gas: 120_000_000_000,
            max_priority_fee_per_gas: 6_000_000_000,
        };

        let tx1_sealed = bundle.transactions.get(1).expect("tx1 sealed");
        let repl_tx1 = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            tx1_sealed,
            Eip1559FeeParams {
                max_fee_per_gas: 50_000_000_000,
                max_priority_fee_per_gas: 2_500_000_000,
                gas_limit: bundle.gas_limit,
            },
        )
        .expect("sign repl_tx1");
        let repl_tx2 = sign_sealed_tx_to_raw_rlp(
            &signer,
            Chain::Base,
            tx1_sealed,
            Eip1559FeeParams {
                max_fee_per_gas: 70_000_000_000,
                max_priority_fee_per_gas: 3_500_000_000,
                gas_limit: bundle.gas_limit,
            },
        )
        .expect("sign repl_tx2");

        // Helper that broadcasts the initial 2-tx Wave-1 bundle, then simulates a crash right
        // between `journal.stage_bundle_replacement(repl_tx1)` and `saga_store.bind_fee_bump_replacement_atomic`:
        // the journal has `repl_tx1` staged in `ReservedPendingBroadcast` with `superseded_attempts = [tx1_orig]`,
        // while `crashed_saga_store` still binds ONLY `[tx0, tx1_orig]` (missing `repl_tx1`).
        let setup_crashed_stage = |tag: &'static str| {
            let dir_path = dir.path().to_path_buf();
            let url_c = url.clone();
            let state_c = Arc::clone(&state);
            let bundle_c = bundle.clone();
            let cert_c = cert.clone();
            let att_c = att;
            let repl_raw = repl_tx1.raw_eip2718.clone();
            let signer_c = deterministic_signer(47).expect("signer");
            async move {
                let fx_live = setup_live_wave1_claim(
                    &dir_path.join(format!("{tag}_live_saga.redb")),
                    url_c.clone(),
                    &state_c,
                    signer_c.address(),
                    &att_c,
                    AssetId::native(Chain::Base),
                    total_debit * 2,
                    total_debit,
                    now,
                    now + 180,
                )
                .await
                .expect("live saga fixture");
                let fx_crashed = setup_live_wave1_claim(
                    &dir_path.join(format!("{tag}_crashed_saga.redb")),
                    url_c.clone(),
                    &state_c,
                    signer_c.address(),
                    &att_c,
                    AssetId::native(Chain::Base),
                    total_debit * 2,
                    total_debit,
                    now,
                    now + 180,
                )
                .await
                .expect("crashed saga fixture");
                assert_eq!(fx_live.claim.claim_id(), fx_crashed.claim.claim_id());
                let broadcaster = Broadcaster::with_clock(
                    build_test_erpc(Chain::Base, url_c).expect("erpc"),
                    ExecutionJournal::open(dir_path.join(format!("{tag}_journal.redb")))
                        .expect("journal"),
                    BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
                )
                .expect("broadcaster");
                let auth = BroadcastAuthorization {
                    bundle: &bundle_c,
                    certificate: Some(&cert_c),
                    expected_approval_digest: cert_c.approval_digest,
                    now_unix_secs: now,
                    saga_store: Some(&fx_live.store),
                    boundary_claims: std::slice::from_ref(&fx_live.claim),
                    mode: ExecutionMode::LiveBroadcast,
                };
                let receipt = broadcaster
                    .broadcast_bundle_with_fee_ceiling(&auth, &signer_c, &ceiling)
                    .await
                    .expect("initial broadcast");
                let orig_raws: Vec<Vec<u8>> = receipt
                    .transactions
                    .iter()
                    .map(|t| t.raw_eip2718.to_vec())
                    .collect();
                fx_crashed
                    .store
                    .bind_submission_claim_envelopes(&fx_crashed.claim, &bundle_c, &orig_raws, now)
                    .expect("bind initial hashes on crashed store");

                // Stage `repl_tx1` in journal and abort RPC send once so journal remains
                // `ReservedPendingBroadcast(repl_tx1)` while `fx_crashed.store` still only binds
                // `tx1_orig` (exact post-crash state between journal staging and saga binding!).
                state_c.fail_send_raw_once.store(true, Ordering::SeqCst);
                let _ = broadcaster
                    .replace_unconfirmed_entry(
                        exec_id,
                        1,
                        repl_raw,
                        &ceiling,
                        Some(&fx_live.store),
                        Some(&bundle_c),
                        now + 2,
                    )
                    .await
                    .expect_err("simulated RPC fail leaves staged replacement pending");
                let row = broadcaster
                    .journal()
                    .load_entry(exec_id, 1)
                    .expect("load entry")
                    .expect("entry exists");
                assert_eq!(row.state, TxJournalState::ReservedPendingBroadcast);
                assert_eq!(row.raw_tx_digest, repl_tx1.tx_hash);
                let crashed_claim = fx_crashed
                    .store
                    .verify_active_submission_claim(
                        fx_crashed.claim.claim_id(),
                        fx_crashed.saga_id,
                        BoundaryId(42),
                        exec_id,
                        now + 3,
                    )
                    .expect("crashed claim live");
                assert!(
                    !crashed_claim.is_tx_hash_bound_at(1, repl_tx1.tx_hash),
                    "precondition: crashed saga store does NOT bind repl_tx1 yet"
                );
                let tx0_hash = receipt.transactions.first().expect("tx0").tx_hash;
                (broadcaster, fx_crashed, tx0_hash)
            }
        };

        // Case 1: Crash recovery via `resume_pending_broadcast`:
        // - Without `recovery_bundle`, fails closed without sending.
        // - With `Some(&bundle)`, atomically binds `repl_tx1` onto `fx_crashed.store`, sends, and settles!
        {
            let (broadcaster, fx_crashed, tx0_hash) = setup_crashed_stage("resume").await;
            let sends_before = state.send_calls.load(Ordering::SeqCst);
            let err_no_bundle = broadcaster
                .resume_pending_broadcast(exec_id, 1, Some(&fx_crashed.store), None, now + 4)
                .await
                .expect_err("resume without recovery_bundle must fail closed");
            assert!(matches!(
                err_no_bundle,
                ExecError::InvalidBoundaryReservation { .. }
            ));
            assert_eq!(state.send_calls.load(Ordering::SeqCst), sends_before);

            let resumed = broadcaster
                .resume_pending_broadcast(
                    exec_id,
                    1,
                    Some(&fx_crashed.store),
                    Some(&bundle),
                    now + 5,
                )
                .await
                .expect("resume_pending_broadcast reconciles staged fee bump and sends");
            assert_eq!(resumed.tx_hash, repl_tx1.tx_hash);

            let live = fx_crashed
                .store
                .verify_active_submission_claim(
                    fx_crashed.claim.claim_id(),
                    fx_crashed.saga_id,
                    BoundaryId(42),
                    exec_id,
                    now + 6,
                )
                .expect("claim live");
            assert!(live.is_tx_hash_bound_at(1, repl_tx1.tx_hash));

            let blk = *state.canonical_block_hash.lock().await;
            {
                let mut receipts = state.receipts_by_tx.lock().await;
                receipts.insert(
                    tx0_hash,
                    mock_custom_receipt_value(
                        tx0_hash,
                        blk,
                        signer.address(),
                        MockTxReceiptOutcome::Succeeded,
                    ),
                );
                receipts.insert(
                    repl_tx1.tx_hash,
                    mock_custom_receipt_value(
                        repl_tx1.tx_hash,
                        blk,
                        signer.address(),
                        MockTxReceiptOutcome::Succeeded,
                    ),
                );
            }
            let settled = broadcaster
                .verify_and_settle_post_async_saga(
                    &fx_crashed.store,
                    fx_crashed.saga_id,
                    exec_id,
                    now + 10,
                )
                .await
                .expect("resumed fee bump settles cleanly");
            assert_eq!(settled.state, SagaState::Settled);
        }

        // Case 2: Crash recovery via idempotent retry of `replace_unconfirmed_entry` with same `repl_tx1`!
        {
            let (broadcaster, fx_crashed, _tx0_hash) = setup_crashed_stage("retry_same").await;
            state.receipts_by_tx.lock().await.clear();
            let retried = broadcaster
                .replace_unconfirmed_entry(
                    exec_id,
                    1,
                    repl_tx1.raw_eip2718.clone(),
                    &ceiling,
                    Some(&fx_crashed.store),
                    Some(&bundle),
                    now + 5,
                )
                .await
                .expect("idempotent retry of staged replacement binds saga and broadcasts");
            assert_eq!(retried.tx_hash, repl_tx1.tx_hash);
            let live = fx_crashed
                .store
                .verify_active_submission_claim(
                    fx_crashed.claim.claim_id(),
                    fx_crashed.saga_id,
                    BoundaryId(42),
                    exec_id,
                    now + 6,
                )
                .expect("claim live");
            assert!(live.is_tx_hash_bound_at(1, repl_tx1.tx_hash));
        }

        // Case 3: Crash recovery via escalated retry of `replace_unconfirmed_entry` with higher `repl_tx2`!
        {
            let (broadcaster, fx_crashed, tx0_hash) = setup_crashed_stage("retry_higher").await;
            state.receipts_by_tx.lock().await.clear();
            let escalated = broadcaster
                .replace_unconfirmed_entry(
                    exec_id,
                    1,
                    repl_tx2.raw_eip2718.clone(),
                    &ceiling,
                    Some(&fx_crashed.store),
                    Some(&bundle),
                    now + 5,
                )
                .await
                .expect("higher fee-bump retry recovers from crashed stage and binds saga");
            assert_eq!(escalated.tx_hash, repl_tx2.tx_hash);
            let live = fx_crashed
                .store
                .verify_active_submission_claim(
                    fx_crashed.claim.claim_id(),
                    fx_crashed.saga_id,
                    BoundaryId(42),
                    exec_id,
                    now + 6,
                )
                .expect("claim live");
            assert!(live.is_tx_hash_bound_at(1, repl_tx2.tx_hash));
            let blk = *state.canonical_block_hash.lock().await;
            {
                let mut receipts = state.receipts_by_tx.lock().await;
                receipts.insert(
                    tx0_hash,
                    mock_custom_receipt_value(
                        tx0_hash,
                        blk,
                        signer.address(),
                        MockTxReceiptOutcome::Succeeded,
                    ),
                );
                receipts.insert(
                    repl_tx2.tx_hash,
                    mock_custom_receipt_value(
                        repl_tx2.tx_hash,
                        blk,
                        signer.address(),
                        MockTxReceiptOutcome::Succeeded,
                    ),
                );
            }
            let settled = broadcaster
                .verify_and_settle_post_async_saga(
                    &fx_crashed.store,
                    fx_crashed.saga_id,
                    exec_id,
                    now + 10,
                )
                .await
                .expect("escalated recovery replacement settles cleanly");
            assert_eq!(settled.state, SagaState::Settled);
        }
    }

    struct BatchMockRpcState {
        http_posts: AtomicUsize,
        latest_available: AsyncMutex<bool>,
        receipt_calls: AtomicUsize,
        tx_count_calls: AtomicUsize,
        canonical_block_hash: AsyncMutex<B256>,
        receipts_by_tx: AsyncMutex<BTreeMap<B256, Value>>,
        logs: AsyncMutex<Vec<Value>>,
        onchain_nonce_by_sender: AsyncMutex<BTreeMap<Address, u64>>,
    }

    impl Default for BatchMockRpcState {
        fn default() -> Self {
            Self {
                http_posts: AtomicUsize::new(0),
                latest_available: AsyncMutex::new(true),
                receipt_calls: AtomicUsize::new(0),
                tx_count_calls: AtomicUsize::new(0),
                canonical_block_hash: AsyncMutex::new(b256!(
                    "7777777777777777777777777777777777777777777777777777777777777777"
                )),
                receipts_by_tx: AsyncMutex::new(BTreeMap::new()),
                logs: AsyncMutex::new(Vec::new()),
                onchain_nonce_by_sender: AsyncMutex::new(BTreeMap::new()),
            }
        }
    }

    async fn spawn_batch_capable_mock_rpc(state: Arc<BatchMockRpcState>) -> Result<Url, String> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?;

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let mut read = BufReader::new(&mut stream);
                    let mut line = String::new();
                    let mut content_length = None;
                    while let Ok(n) = read.read_line(&mut line).await {
                        if n == 0 || line == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse::<usize>().ok();
                        }
                        line.clear();
                    }
                    let Some(len) = content_length else {
                        return;
                    };
                    let mut body = vec![0u8; len];
                    if read.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    st.http_posts.fetch_add(1, Ordering::SeqCst);
                    let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));

                    let resp_val = if let Some(arr) = parsed.as_array() {
                        let mut out = Vec::with_capacity(arr.len());
                        for item in arr {
                            out.push(handle_batch_mock_item(item, &st).await);
                        }
                        Value::Array(out)
                    } else {
                        handle_batch_mock_item(&parsed, &st).await
                    };
                    let payload = resp_val.to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                });
            }
        });
        Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).map_err(|e| e.to_string())
    }

    async fn handle_batch_mock_item(item: &Value, st: &BatchMockRpcState) -> Value {
        let id = item.get("id").cloned().unwrap_or_else(|| json!(1));
        let method = item.get("method").and_then(Value::as_str).unwrap_or("");
        let params = item
            .get("params")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        match method {
            "eth_sendRawTransaction" => {
                let raw_hex = params.first().and_then(Value::as_str).unwrap_or("");
                let raw_bytes = hex::decode(raw_hex.trim_start_matches("0x")).unwrap_or_default();
                let tx_hash = keccak256(&raw_bytes);
                json!({ "jsonrpc": "2.0", "id": id, "result": format!("{tx_hash:#x}") })
            }
            "eth_getTransactionReceipt" => {
                st.receipt_calls.fetch_add(1, Ordering::SeqCst);
                let req_hex = params.first().and_then(Value::as_str).unwrap_or("");
                if let Ok(h) = req_hex.parse::<B256>()
                    && let Some(rec) = st.receipts_by_tx.lock().await.get(&h).cloned()
                {
                    return json!({ "jsonrpc": "2.0", "id": id, "result": rec });
                }
                json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null })
            }
            "eth_getBlockByHash" => {
                let hash = params
                    .first()
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("{:#x}", B256::ZERO), ToOwned::to_owned);
                mock_block_response(&id, &hash)
            }
            "eth_getBlockByNumber" => {
                if params.first().and_then(Value::as_str) == Some("latest")
                    && !*st.latest_available.lock().await
                {
                    return json!({ "jsonrpc": "2.0", "id": id, "result": null });
                }
                let canonical = *st.canonical_block_hash.lock().await;
                mock_block_response(&id, &format!("{canonical:#x}"))
            }
            "eth_getTransactionCount" => {
                st.tx_count_calls.fetch_add(1, Ordering::SeqCst);
                let sender = params
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<Address>().ok())
                    .unwrap_or(Address::ZERO);
                let nonce = st
                    .onchain_nonce_by_sender
                    .lock()
                    .await
                    .get(&sender)
                    .copied()
                    .unwrap_or(0);
                json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{nonce:x}") })
            }
            "eth_getLogs" => {
                let logs = st.logs.lock().await.clone();
                json!({ "jsonrpc": "2.0", "id": id, "result": logs })
            }
            "eth_getBalance" => {
                json!({ "jsonrpc": "2.0", "id": id, "result": "0x8ac7230489e80000" })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unsupported method {method}") }
            }),
        }
    }

    fn make_multi_tx_bundle(
        chain: Chain,
        sender: Address,
        start_nonce: u64,
        count: usize,
        wave: u16,
        boundaries: Vec<BoundaryId>,
        expires_at: u64,
    ) -> LoweredBundle {
        let target = address!("000000000000000000000000000000000000dEaD");
        let value = U256::from(100_000_000_000_000u64);
        let mut txs = Vec::with_capacity(count);
        let mut raw_txs = Vec::with_capacity(count);
        for idx in 0..count {
            let idx_u64 = u64::try_from(idx).expect("idx fits u64");
            let mut data = vec![0xa9, 0x05, 0x9c, 0xbb, 0x00, 0x00];
            data.extend_from_slice(&idx_u64.to_be_bytes());
            let bytes = Bytes::from(data);
            txs.push(SealedTxEnvelope {
                to: target,
                value,
                nonce: start_nonce + idx_u64,
                data: Bytes::clone(&bytes),
            });
            raw_txs.push(RawCallTx {
                to: target,
                value,
                call_data: bytes,
            });
        }
        LoweredBundle {
            bundle_id: 501,
            program_id: ProgramId(b256!(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )),
            wave,
            chain,
            target: ExecutionTarget::RawCalldata,
            sender,
            executor: sender,
            target_address: target,
            native_value: value * U256::from(count),
            nonce: start_nonce,
            max_fee_per_gas: 20_000_000_000,
            max_priority_fee_per_gas: 1_500_000_000,
            gas_limit: 210_000,
            block_ref: sample_block_ref(chain),
            verified_codehashes: BTreeMap::new(),
            verified_impl_codehashes: BTreeMap::new(),
            mandate_hash: test_sim_mandate().expect("mandate").canonical_hash(),
            expires_at_unix_secs: expires_at,
            transactions: txs,
            required_boundaries: boundaries,
            sealed_code_pins: Vec::new(),
            postcondition_commitment: None,
            payload: LoweredPayload::RawCalldata { txs: raw_txs },
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies atomic rollback, batch confirmation, lease release, pending-index sync, and idempotency"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn mark_confirmed_batch_is_atomic_idempotent_and_syncs_pending_index() {
        let dir = TempDir::new().expect("tempdir");
        let state = Arc::new(BatchMockRpcState::default());
        let url = spawn_batch_capable_mock_rpc(Arc::clone(&state))
            .await
            .expect("spawn");
        let signer = deterministic_signer(71).expect("signer");
        let now = 1_764_370_500;
        let bundle = make_multi_tx_bundle(
            Chain::Base,
            signer.address(),
            10,
            4,
            0,
            Vec::new(),
            now + 120,
        );
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();
        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("batch_confirm.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");
        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let sent = broadcaster
            .broadcast_bundle(&auth, &signer)
            .await
            .expect("broadcast 4 txs");
        let blk = *state.canonical_block_hash.lock().await;
        assert_eq!(
            broadcaster
                .journal()
                .list_pending_entries()
                .expect("pending")
                .len(),
            4
        );

        // 1. One invalid tx_hash in batch MUST abort the ENTIRE write transaction (all-or-nothing!).
        let mut bad_batch = Vec::new();
        for tx in &sent.transactions {
            bad_batch.push((
                exec_id,
                tx.tx_index,
                TxConfirmation {
                    tx_hash: if tx.tx_index == 2 {
                        B256::repeat_byte(0xFE)
                    } else {
                        tx.tx_hash
                    },
                    block_hash: blk,
                    block_number: 26_515_168,
                    execution_status: ReceiptExecutionStatus::Succeeded,
                    now_unix_secs: now + 5,
                    logs: Vec::new(),
                },
            ));
        }
        assert!(matches!(
            broadcaster.journal().mark_confirmed_batch(bad_batch),
            Err(ExecError::JournalTransitionError { tx_index: 2, .. })
        ));
        assert_eq!(
            broadcaster
                .journal()
                .list_pending_entries()
                .expect("still pending")
                .len(),
            4,
            "failed mark_confirmed_batch must NOT partially confirm earlier rows"
        );
        assert_eq!(
            broadcaster
                .journal()
                .load_nonce_lease(Chain::Base, signer.address(), 10)
                .expect("lease")
                .expect("some")
                .status,
            LeaseStatus::Active
        );

        // 2. Valid batch confirms all 4 rows in ONE atomic transaction and clears pending index.
        let make_good_batch = || {
            sent.transactions
                .iter()
                .map(|tx| {
                    (
                        exec_id,
                        tx.tx_index,
                        TxConfirmation {
                            tx_hash: tx.tx_hash,
                            block_hash: blk,
                            block_number: 26_515_168,
                            execution_status: ReceiptExecutionStatus::Succeeded,
                            now_unix_secs: now + 10,
                            logs: Vec::new(),
                        },
                    )
                })
                .collect::<Vec<_>>()
        };
        let committed = broadcaster
            .journal()
            .mark_confirmed_batch(make_good_batch())
            .expect("batch confirm succeeds");
        assert_eq!(committed.len(), 4);
        assert_eq!(
            broadcaster
                .journal()
                .list_pending_entries()
                .expect("pending empty")
                .len(),
            0
        );
        for offset in 0..4_u64 {
            assert_eq!(
                broadcaster
                    .journal()
                    .load_nonce_lease(Chain::Base, signer.address(), 10 + offset)
                    .expect("lease")
                    .expect("some")
                    .status,
                LeaseStatus::ReleasedConfirmed
            );
        }

        // 3. Re-running identical batch is idempotent (zero-mutation abort path).
        let idempotent = broadcaster
            .journal()
            .mark_confirmed_batch(make_good_batch())
            .expect("idempotent batch confirm");
        assert_eq!(idempotent.len(), 4);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exercises pending nonce deduplication plus all 6 mixed reconciliation outcomes in one bundle"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn reconcile_execution_batch_deduplicates_sender_nonces_and_handles_mixed_states() {
        let dir = TempDir::new().expect("tempdir");
        let state = Arc::new(BatchMockRpcState::default());
        let url = spawn_batch_capable_mock_rpc(Arc::clone(&state))
            .await
            .expect("spawn");
        let signer = deterministic_signer(72).expect("signer");
        let now = 1_764_370_500;
        let bundle = make_multi_tx_bundle(
            Chain::Base,
            signer.address(),
            20,
            6,
            0,
            Vec::new(),
            now + 120,
        );
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();
        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("batch_reconcile.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");
        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let sent = broadcaster
            .broadcast_bundle(&auth, &signer)
            .await
            .expect("broadcast 6 txs");
        let blk = *state.canonical_block_hash.lock().await;

        // 1. All 6 pending: 1 sender -> strictly 1 `eth_getTransactionCount` call (NOT 6!).
        state
            .onchain_nonce_by_sender
            .lock()
            .await
            .insert(signer.address(), 20);
        state.http_posts.store(0, Ordering::SeqCst);
        state.tx_count_calls.store(0, Ordering::SeqCst);
        let pending_res = broadcaster
            .reconcile_execution_batch(exec_id, now + 5)
            .await
            .expect("batch pending reconcile");
        assert_eq!(pending_res.len(), 6);
        for (i, (tx_idx, outcome)) in pending_res.iter().enumerate() {
            assert_eq!(*tx_idx, u32::try_from(i).expect("u32"));
            assert_eq!(
                *outcome,
                ReconciliationOutcome::StillPending {
                    leased_nonce: 20 + u64::try_from(i).expect("u64"),
                    onchain_nonce: 20,
                }
            );
        }
        assert_eq!(
            state.tx_count_calls.load(Ordering::SeqCst),
            1,
            "6 pending txs from 1 sender must issue strictly 1 nonce query"
        );
        assert_eq!(
            state.http_posts.load(Ordering::SeqCst),
            3,
            "1 batched receipts POST + 1 overlapped Latest POST + 1 nonce POST"
        );

        // 2. Mixed states:
        //    - tx0: newly confirmed succeeded
        //    - tx1: newly confirmed reverted (status=0x0)
        //    - tx2: nonce consumed by another tx (onchain_nonce=23 > 22)
        //    - tx3: still pending (onchain_nonce=23 <= 23)
        //    - tx4: already replaced
        //    - tx5: previously confirmed at old blk, then reorged!
        let tx0 = sent.transactions.first().expect("tx0").tx_hash;
        let tx1 = sent.transactions.get(1).expect("tx1").tx_hash;
        let tx5 = sent.transactions.get(5).expect("tx5").tx_hash;
        let repl_hash = B256::repeat_byte(0xAA);
        broadcaster
            .journal()
            .mark_replaced(
                exec_id,
                4,
                repl_hash,
                30_000_000_000,
                2_500_000_000,
                now + 6,
            )
            .expect("mark tx4 replaced");
        broadcaster
            .journal()
            .mark_confirmed(
                exec_id,
                5,
                TxConfirmation {
                    tx_hash: tx5,
                    block_hash: B256::repeat_byte(0x66),
                    block_number: 26_515_168,
                    execution_status: ReceiptExecutionStatus::Succeeded,
                    now_unix_secs: now + 6,
                    logs: Vec::new(),
                },
            )
            .expect("confirm tx5 at evicted block");

        {
            let mut receipts = state.receipts_by_tx.lock().await;
            receipts.insert(
                tx0,
                mock_custom_receipt_value(
                    tx0,
                    blk,
                    signer.address(),
                    MockTxReceiptOutcome::Succeeded,
                ),
            );
            receipts.insert(
                tx1,
                mock_custom_receipt_value(
                    tx1,
                    blk,
                    signer.address(),
                    MockTxReceiptOutcome::Reverted,
                ),
            );
        }
        state
            .onchain_nonce_by_sender
            .lock()
            .await
            .insert(signer.address(), 23);

        // A missing head still fails a mixed batch before any confirmations or reorgs commit.
        let journal = broadcaster.journal();
        let before = journal
            .load_entries_for_execution(exec_id)
            .expect("entries");
        *state.latest_available.lock().await = false;
        assert!(matches!(
            broadcaster
                .reconcile_execution_batch(exec_id, now + 9)
                .await,
            Err(ExecError::Rpc(RpcError::BlockNotFound { .. }))
        ));
        assert_eq!(
            journal
                .load_entries_for_execution(exec_id)
                .expect("entries"),
            before
        );
        assert_eq!(state.tx_count_calls.load(Ordering::SeqCst), 1);
        *state.latest_available.lock().await = true;

        let mixed = broadcaster
            .reconcile_execution_batch(exec_id, now + 10)
            .await
            .expect("mixed batch reconcile");
        assert_eq!(mixed.len(), 6);
        assert!(matches!(
            mixed.first(),
            Some((0, ReconciliationOutcome::Confirmed { tx_hash, evm_succeeded: true, .. })) if *tx_hash == tx0
        ));
        assert!(matches!(
            mixed.get(1),
            Some((1, ReconciliationOutcome::Confirmed { tx_hash, evm_succeeded: false, .. })) if *tx_hash == tx1
        ));
        assert_eq!(
            mixed.get(2),
            Some(&(
                2,
                ReconciliationOutcome::NonceConsumedByOtherTx {
                    leased_nonce: 22,
                    onchain_nonce: 23,
                }
            ))
        );
        assert_eq!(
            mixed.get(3),
            Some(&(
                3,
                ReconciliationOutcome::StillPending {
                    leased_nonce: 23,
                    onchain_nonce: 23,
                }
            ))
        );
        assert_eq!(
            mixed.get(4),
            Some(&(
                4,
                ReconciliationOutcome::AlreadyReplaced {
                    replacement_tx_hash: repl_hash,
                }
            ))
        );
        assert_eq!(
            mixed.get(5),
            Some(&(
                5,
                ReconciliationOutcome::Reorged {
                    tx_hash: tx5,
                    evicted_block_hash: B256::repeat_byte(0x66),
                }
            ))
        );
        assert_eq!(
            broadcaster
                .journal()
                .load_nonce_lease(Chain::Base, signer.address(), 25)
                .expect("lease5")
                .expect("some")
                .status,
            LeaseStatus::Active,
            "reorged tx5 lease must be re-locked Active"
        );

        // 3. Reconcile a subset after tx2 and tx3 land. Neither previously
        // confirmed nor newly mined entries need a nonce, even on a revert.
        let targets = [(exec_id, 2), (exec_id, 0), (exec_id, 3)];
        let tx2 = sent.transactions.get(2).expect("tx2").tx_hash;
        let tx3 = sent.transactions.get(3).expect("tx3").tx_hash;
        {
            let mut receipts = state.receipts_by_tx.lock().await;
            for (hash, status) in [
                (tx2, MockTxReceiptOutcome::Succeeded),
                (tx3, MockTxReceiptOutcome::Reverted),
            ] {
                receipts.insert(
                    hash,
                    mock_custom_receipt_value(hash, blk, signer.address(), status),
                );
            }
        }
        let stalled_head = state.latest_available.lock().await;
        state.tx_count_calls.store(0, Ordering::SeqCst);
        let resolutions = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            broadcaster.reconcile_journal_entries_batch(&targets, now + 15),
        )
        .await
        .expect("a stalled latest block must not hold up canonical receipts")
        .expect("mined subset");
        drop(stalled_head);
        assert_eq!(state.tx_count_calls.load(Ordering::SeqCst), 0);
        assert_eq!(resolutions.len(), targets.len());
        for (actual, (hash, succeeded)) in
            resolutions
                .iter()
                .zip([(tx2, true), (tx0, true), (tx3, false)])
        {
            assert_eq!(
                *actual,
                ReconciliationOutcome::Confirmed {
                    tx_hash: hash,
                    block_hash: blk,
                    block_number: 26_515_168,
                    evm_succeeded: succeeded,
                    logs: Vec::new(),
                }
            );
        }
        let remaining = journal.list_pending_entries().expect("remaining");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining.first().expect("reorged tx5").tx_index, 5);
        for nonce in [22, 23] {
            let lease = journal
                .load_nonce_lease(Chain::Base, signer.address(), nonce)
                .expect("lease")
                .expect("present");
            assert_eq!(lease.status, LeaseStatus::ReleasedConfirmed);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end Wave-1 post-async settlement test proving 2-RTT single-probe execution and R3-M1 enforcement"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn verify_and_settle_post_async_saga_uses_single_batched_probe_and_enforces_r3_m1() {
        let dir = TempDir::new().expect("tempdir");
        let state = Arc::new(BatchMockRpcState::default());
        let url = spawn_batch_capable_mock_rpc(Arc::clone(&state))
            .await
            .expect("spawn");
        let signer = deterministic_signer(73).expect("signer");
        let now = 1_764_370_500;
        let bundle = make_multi_tx_bundle(
            Chain::Base,
            signer.address(),
            50,
            5,
            1,
            vec![BoundaryId(42)],
            now + 120,
        );
        let dst_asset = AssetId::native(Chain::Base);
        let (cert, att) = simulate_and_certify_wave_bundle(&bundle, dst_asset).expect("sim");
        let exec_id = bundle.compute_execution_id();
        let spend_u64 = u64::try_from(att.certified_debit_amount()).expect("u64");
        let delivered = spend_u64 * 2;

        let saga_id = b256!("1212121212121212121212121212121212121212121212121212121212121212");
        let store =
            CrossChainSagaStore::open(dir.path().join("r3_m1_batch_saga.redb")).expect("open saga");
        let blk = *state.canonical_block_hash.lock().await;
        let src_tx_hash = b256!("4545454545454545454545454545454545454545454545454545454545454545");
        let deposit_id = 4242u32;
        state.receipts_by_tx.lock().await.insert(
            src_tx_hash,
            encode_across_v3_funds_deposited_receipt(
                src_tx_hash,
                blk,
                signer.address(),
                dst_asset,
                deposit_id,
                U256::from(delivered),
            ),
        );
        let _ = store
            .create_saga(CreateSagaRequest {
                saga_id,
                boundary_id: BoundaryId(42),
                protocol: BridgeProtocol::AcrossV3,
                strategy: AsyncExecutionStrategy::ParallelPreAsync,
                src_chain: Chain::EthereumMainnet,
                dst_chain: Chain::Base,
                sender: signer.address(),
                recipient: signer.address(),
                expected_src_emitter: ACROSS_V3_SPOKEPOOL_ETH,
                expected_dst_asset: dst_asset,
                expected_dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
                expected_source_bridge_id: None,
                amount_in: U256::from(delivered),
                min_amount_out: U256::from(spend_u64),
                fill_deadline_unix_secs: now + 3_600,
                sla_timeout_unix_secs: now + 1_800,
                now_unix_secs: now - 20,
            })
            .expect("create");
        let _ = store
            .record_source_broadcasted(
                saga_id,
                SourceBroadcastRecord {
                    source_exec_id: ExecutionId(B256::repeat_byte(0xAA)),
                    approval_expires_at_unix_secs: now + 300,
                    source_nonce_lease_digest: B256::repeat_byte(0xBB),
                    source_tx_hash: src_tx_hash,
                    now_unix_secs: now - 15,
                },
            )
            .expect("src broadcast");
        let mut eps = BTreeMap::new();
        eps.insert(Chain::EthereumMainnet, url.clone());
        eps.insert(Chain::Base, url.clone());
        let verifier_erpc = build_test_erpc_multi(eps).expect("erpc");
        let verifier = ArrivalVerifier::new(&verifier_erpc);
        let src_conf = verifier
            .verify_source_tx_confirmation(&store, saga_id, now - 10)
            .await
            .expect("src conf");
        let _ = store.record_source_confirmed(&src_conf).expect("rec src");
        *state.logs.lock().await = vec![encode_across_v3_filled_relay_log(
            blk,
            B256::repeat_byte(0xC1),
            signer.address(),
            dst_asset,
            deposit_id,
            U256::from(delivered),
        )];
        let ArrivalCheckOutcome::Finalized(arrival) = verifier
            .verify_arrival(
                &ArrivalVerificationRequest {
                    src_chain: Chain::EthereumMainnet,
                    dst_chain: Chain::Base,
                    dst_asset,
                    recipient: signer.address(),
                    min_amount_out: U256::from(1u64),
                    probe: ArrivalProtocolProbe::AcrossV3 {
                        spoke_pool: ACROSS_V3_SPOKEPOOL_BASE,
                        deposit_id: U256::from(deposit_id),
                    },
                },
                &ArrivalScanWindow {
                    from_block: 26_515_160,
                    to_block: 26_515_168,
                    policy: ConfirmationPolicy::Finalized,
                },
            )
            .await
            .expect("arrival")
        else {
            return;
        };
        let _ = store
            .finalize_and_reserve_credit(saga_id, &arrival, now - 5)
            .expect("reserve");
        let _ = store
            .approve_post_async(ApprovePostAsyncRequest {
                saga_id,
                post_exec_id: exec_id,
                spend_amt: U256::from(spend_u64),
                expires_at_unix_secs: now + 90,
                now_unix_secs: now - 2,
            })
            .expect("approve");
        let claim = store
            .acquire_submission_claim(BoundaryId(42), &att, now - 1)
            .expect("claim");

        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("r3_m1_batch_j.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");
        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: Some(&store),
            boundary_claims: std::slice::from_ref(&claim),
            mode: ExecutionMode::LiveBroadcast,
        };
        let sent = broadcaster
            .broadcast_bundle(&auth, &signer)
            .await
            .expect("broadcast 5-tx wave-1 bundle");

        // 1. Wrong sender on tx #4 MUST fail closed BEFORE settling saga (R3-M1!).
        {
            let mut map = state.receipts_by_tx.lock().await;
            for tx in &sent.transactions {
                let from = if tx.tx_index == 4 {
                    address!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
                } else {
                    signer.address()
                };
                map.insert(
                    tx.tx_hash,
                    mock_custom_receipt_value(
                        tx.tx_hash,
                        blk,
                        from,
                        MockTxReceiptOutcome::Succeeded,
                    ),
                );
            }
        }
        assert!(matches!(
            broadcaster
                .verify_and_settle_post_async_saga(&store, saga_id, exec_id, now + 10)
                .await,
            Err(ExecError::SenderMismatch { .. })
        ));
        assert_eq!(
            store.load_saga(saga_id).expect("load").expect("some").state,
            SagaState::PostAsyncApproved
        );

        // 2. Fix tx #4 sender -> settles all 5 envelopes in STRICTLY 2 HTTP POSTs & 5 receipt RPCs (ZERO double fetch!).
        let tx4_hash = sent.transactions.get(4).expect("tx4").tx_hash;
        state.receipts_by_tx.lock().await.insert(
            tx4_hash,
            mock_custom_receipt_value(
                tx4_hash,
                blk,
                signer.address(),
                MockTxReceiptOutcome::Succeeded,
            ),
        );
        state.http_posts.store(0, Ordering::SeqCst);
        state.receipt_calls.store(0, Ordering::SeqCst);

        let settled = broadcaster
            .verify_and_settle_post_async_saga(&store, saga_id, exec_id, now + 15)
            .await
            .expect("5-tx wave-1 settles cleanly");
        assert_eq!(settled.state, SagaState::Settled);
        assert_eq!(
            state.http_posts.load(Ordering::SeqCst),
            2,
            "5-tx post-async settlement must issue strictly 2 batched HTTP POSTs (1 receipts + 1 canonical headers)"
        );
        assert_eq!(
            state.receipt_calls.load(Ordering::SeqCst),
            5,
            "ZERO double fetch: strictly 5 eth_getTransactionReceipt calls total across journal + saga"
        );
        assert_eq!(
            broadcaster
                .journal()
                .list_pending_entries()
                .expect("pending")
                .len(),
            0
        );
        store.verify_store_invariants().expect("invariants pass");
    }
}

mod wave3_batch_broadcast_tests {
    use super::*;
    use hpm_exec::sign_sealed_bundle_to_raw_rlp;

    #[derive(Clone, Copy)]
    enum BatchSendMode {
        Healthy,
        FailIndex(usize),
        MismatchHashAtIndex(usize),
        Http503AmbiguousOnSend,
        RejectArraysHttp400,
        RejectArraysJsonRpc32600,
    }

    struct BatchBroadcastMockState {
        mode: AsyncMutex<BatchSendMode>,
        probe_http_posts: AtomicUsize,
        send_http_posts: AtomicUsize,
        saw_send_array_payload: AtomicBool,
        saw_send_object_payload: AtomicBool,
        submitted_raw_txs: AsyncMutex<Vec<String>>,
    }

    impl Default for BatchBroadcastMockState {
        fn default() -> Self {
            Self {
                mode: AsyncMutex::new(BatchSendMode::Healthy),
                probe_http_posts: AtomicUsize::new(0),
                send_http_posts: AtomicUsize::new(0),
                saw_send_array_payload: AtomicBool::new(false),
                saw_send_object_payload: AtomicBool::new(false),
                submitted_raw_txs: AsyncMutex::new(Vec::new()),
            }
        }
    }

    fn respond_batch_broadcast_item(
        item: &Value,
        idx: usize,
        raw_hex: &str,
        mode: BatchSendMode,
    ) -> Value {
        let id = item.get("id").cloned().unwrap_or_else(|| json!(1));
        let method = item.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "eth_chainId" => json!({ "jsonrpc": "2.0", "id": id, "result": "0x2105" }),
            "eth_sendRawTransaction" => {
                if let BatchSendMode::FailIndex(fail_idx) = mode
                    && idx == fail_idx
                {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": "replacement underpriced" }
                    });
                }
                let raw_bytes = hex::decode(raw_hex.trim_start_matches("0x")).unwrap_or_default();
                let tx_hash = if let BatchSendMode::MismatchHashAtIndex(bad_idx) = mode
                    && idx == bad_idx
                {
                    B256::repeat_byte(0xFF)
                } else {
                    keccak256(&raw_bytes)
                };
                json!({ "jsonrpc": "2.0", "id": id, "result": format!("{tx_hash:#x}") })
            }
            "eth_getTransactionReceipt" => {
                json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null })
            }
            "eth_getBlockByNumber" => {
                mock_block_response(&id, &format!("{:#x}", B256::repeat_byte(0x11)))
            }
            "eth_getTransactionCount" => {
                json!({ "jsonrpc": "2.0", "id": id, "result": "0x0" })
            }
            "eth_getBalance" => {
                json!({ "jsonrpc": "2.0", "id": id, "result": "0x1000" })
            }
            "eth_getCode" => {
                json!({ "jsonrpc": "2.0", "id": id, "result": "0x" })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unsupported {method}") }
            }),
        }
    }

    async fn handle_batch_broadcast_request(
        parsed: &Value,
        mode: BatchSendMode,
        st: &BatchBroadcastMockState,
    ) -> (&'static str, String) {
        let is_send = parsed.as_array().map_or_else(
            || parsed.get("method").and_then(Value::as_str) == Some("eth_sendRawTransaction"),
            |arr| {
                arr.iter().any(|item| {
                    item.get("method").and_then(Value::as_str) == Some("eth_sendRawTransaction")
                })
            },
        );
        let is_probe = parsed.as_array().is_some_and(|arr| {
            !arr.is_empty()
                && arr
                    .iter()
                    .all(|item| item.get("method").and_then(Value::as_str) == Some("eth_chainId"))
        });
        if is_probe {
            st.probe_http_posts.fetch_add(1, Ordering::SeqCst);
        }
        if is_send {
            st.send_http_posts.fetch_add(1, Ordering::SeqCst);
        }

        if is_send && matches!(mode, BatchSendMode::Http503AmbiguousOnSend) {
            return (
                "503 Service Unavailable",
                r#"{"error":"upstream gateway timeout"}"#.to_owned(),
            );
        }

        if parsed.is_array() {
            if is_send {
                st.saw_send_array_payload.store(true, Ordering::SeqCst);
            }
            match mode {
                BatchSendMode::RejectArraysHttp400 => {
                    return (
                        "400 Bad Request",
                        r#"{"error":"batch requests are not allowed on this endpoint"}"#.to_owned(),
                    );
                }
                BatchSendMode::RejectArraysJsonRpc32600 => {
                    return (
                        "200 OK",
                        json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32600, "message": "Invalid Request: batch not supported" }
                        })
                        .to_string(),
                    );
                }
                _ => {}
            }
        } else if is_send {
            st.saw_send_object_payload.store(true, Ordering::SeqCst);
        }

        let resp_val = if let Some(arr) = parsed.as_array() {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let raw_hex = item
                    .get("params")
                    .and_then(Value::as_array)
                    .and_then(|p| p.first())
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if item.get("method").and_then(Value::as_str) == Some("eth_sendRawTransaction") {
                    st.submitted_raw_txs.lock().await.push(raw_hex.clone());
                }
                out.push(respond_batch_broadcast_item(item, idx, &raw_hex, mode));
            }
            Value::Array(out)
        } else {
            let raw_hex = parsed
                .get("params")
                .and_then(Value::as_array)
                .and_then(|p| p.first())
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if parsed.get("method").and_then(Value::as_str) == Some("eth_sendRawTransaction") {
                st.submitted_raw_txs.lock().await.push(raw_hex.clone());
            }
            respond_batch_broadcast_item(parsed, 0, &raw_hex, mode)
        };
        ("200 OK", resp_val.to_string())
    }

    async fn spawn_batch_broadcast_mock(
        state: Arc<BatchBroadcastMockState>,
    ) -> Result<Url, String> {
        use tokio::io::AsyncBufReadExt;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind batch broadcast mock: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local addr: {e}"))?;
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let mut reader = tokio::io::BufReader::new(&mut stream);
                    let mut line = String::new();
                    let mut content_length: Option<usize> = None;
                    while let Ok(n) = reader.read_line(&mut line).await {
                        if n == 0 || line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse::<usize>().ok();
                        }
                        line.clear();
                    }
                    let Some(len) = content_length else {
                        return;
                    };
                    let mut body = vec![0u8; len];
                    if reader.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
                    let mode = *st.mode.lock().await;
                    let (status_line, payload) =
                        handle_batch_broadcast_request(&parsed, mode, &st).await;
                    let http = format!(
                        "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                });
            }
        });
        Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).map_err(|e| e.to_string())
    }

    fn sample_n_tx_bundle(
        chain: Chain,
        sender: Address,
        start_nonce: u64,
        count: usize,
        expires_at: u64,
    ) -> LoweredBundle {
        let target = address!("000000000000000000000000000000000000dEaD");
        let value = U256::from(100_000_000_000_000u64);
        let mut txs = Vec::with_capacity(count);
        let mut raw_txs = Vec::with_capacity(count);
        for i in 0..count {
            let i_u32 = u32::try_from(i).unwrap_or(0);
            let mut data_vec = vec![0xaa, 0xbb, 0xcc, 0xdd];
            data_vec.extend_from_slice(&i_u32.to_be_bytes());
            let data = Bytes::from(data_vec);
            txs.push(SealedTxEnvelope {
                to: target,
                value,
                nonce: start_nonce.saturating_add(u64::from(i_u32)),
                data: data.clone(),
            });
            raw_txs.push(RawCallTx {
                to: target,
                value,
                call_data: data,
            });
        }
        let mut bundle = sample_raw_bundle(chain, sender, start_nonce, 0, Vec::new(), expires_at);
        bundle.native_value = value.saturating_mul(U256::from(u64::try_from(count).unwrap_or(0)));
        bundle.transactions = txs;
        bundle.payload = LoweredPayload::RawCalldata { txs: raw_txs };
        bundle
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn partial_batch_broadcast_persists_succeeded_and_leaves_failed_pending_with_zero_retry()
    {
        let dir = TempDir::new().expect("tempdir");
        let mock_state = Arc::new(BatchBroadcastMockState::default());
        *mock_state.mode.lock().await = BatchSendMode::FailIndex(2);
        let url = spawn_batch_broadcast_mock(Arc::clone(&mock_state))
            .await
            .expect("spawn batch mock");
        let signer = deterministic_signer(71).expect("signer");
        let now = 1_764_370_500;
        let bundle = sample_n_tx_bundle(Chain::Base, signer.address(), 10, 4, now + 120);
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();

        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("partial_batch.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");

        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };

        let err = broadcaster
            .broadcast_bundle(&auth, &signer)
            .await
            .expect_err("partial batch failure must return error");
        assert!(
            matches!(
                err,
                ExecError::BroadcastFailed {
                    chain: Chain::Base,
                    tx_index: 2,
                    ..
                }
            ),
            "expected BroadcastFailed for tx #2, got {err:?}"
        );
        assert_eq!(
            mock_state.probe_http_posts.load(Ordering::SeqCst),
            1,
            "cold broadcaster probes batch capability once via read-only eth_chainId"
        );
        assert_eq!(
            mock_state.send_http_posts.load(Ordering::SeqCst),
            1,
            "strict non-retry: exactly 1 batched eth_sendRawTransaction HTTP POST issued"
        );
        assert!(
            mock_state.saw_send_array_payload.load(Ordering::SeqCst),
            "multi-tx bundle must use ordered JSON-RPC batch array"
        );

        // Succeeded txs (0, 1, 3) MUST be persisted as Broadcasted; failed tx #2 stays ReservedPendingBroadcast!
        for idx in [0u32, 1u32, 3u32] {
            let entry = broadcaster
                .journal()
                .load_entry(exec_id, idx)
                .expect("load")
                .expect("entry exists");
            assert_eq!(
                entry.state,
                TxJournalState::Broadcasted {
                    tx_hash: entry.raw_tx_digest
                },
                "succeeded tx #{idx} must be durably marked Broadcasted on partial batch failure"
            );
        }
        let failed_entry = broadcaster
            .journal()
            .load_entry(exec_id, 2)
            .expect("load tx2")
            .expect("tx2 exists");
        assert_eq!(
            failed_entry.state,
            TxJournalState::ReservedPendingBroadcast,
            "failed tx #2 must remain ReservedPendingBroadcast for deterministic reconciliation/resume"
        );

        // Flip mock healthy and verify deterministic resume_pending_broadcast submits ONLY tx #2!
        *mock_state.mode.lock().await = BatchSendMode::Healthy;
        let resumed = broadcaster
            .resume_pending_broadcast(exec_id, 2, None, None, now + 5)
            .await
            .expect("resume tx #2 cleanly");
        assert_eq!(resumed.tx_index, 2);
        assert_eq!(resumed.tx_hash, failed_entry.raw_tx_digest);
        let resumed_entry = broadcaster
            .journal()
            .load_entry(exec_id, 2)
            .expect("load resumed tx2")
            .expect("tx2 exists");
        assert_eq!(
            resumed_entry.state,
            TxJournalState::Broadcasted {
                tx_hash: failed_entry.raw_tx_digest
            }
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn ambiguous_http_failure_never_resends_and_leaves_all_rows_pending() {
        let dir = TempDir::new().expect("tempdir");
        let mock_state = Arc::new(BatchBroadcastMockState::default());
        *mock_state.mode.lock().await = BatchSendMode::Http503AmbiguousOnSend;
        let url = spawn_batch_broadcast_mock(Arc::clone(&mock_state))
            .await
            .expect("spawn batch mock");
        let signer = deterministic_signer(72).expect("signer");
        let now = 1_764_370_500;
        let bundle = sample_n_tx_bundle(Chain::Base, signer.address(), 30, 4, now + 120);
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();

        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("ambiguous_http.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");

        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };

        let err = broadcaster
            .broadcast_bundle(&auth, &signer)
            .await
            .expect_err("HTTP 503 must fail closed");
        assert!(matches!(err, ExecError::BroadcastFailed { .. }), "{err:?}");
        assert_eq!(
            mock_state.send_http_posts.load(Ordering::SeqCst),
            1,
            "ZERO blind resend on ambiguous HTTP 503 failure during eth_sendRawTransaction"
        );

        let entries = broadcaster
            .journal()
            .load_entries_for_execution(exec_id)
            .expect("load entries");
        assert_eq!(entries.len(), 4);
        for entry in &entries {
            assert_eq!(
                entry.state,
                TxJournalState::ReservedPendingBroadcast,
                "unacknowledged tx #{} must remain ReservedPendingBroadcast",
                entry.tx_index
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn batch_rpc_hash_mismatch_leaves_mismatched_tx_pending_while_committing_valid_siblings()
    {
        let dir = TempDir::new().expect("tempdir");
        let mock_state = Arc::new(BatchBroadcastMockState::default());
        *mock_state.mode.lock().await = BatchSendMode::MismatchHashAtIndex(1);
        let url = spawn_batch_broadcast_mock(Arc::clone(&mock_state))
            .await
            .expect("spawn batch mock");
        let signer = deterministic_signer(73).expect("signer");
        let now = 1_764_370_500;
        let bundle = sample_n_tx_bundle(Chain::Base, signer.address(), 50, 3, now + 120);
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();

        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("hash_mismatch.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");

        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };

        let err = broadcaster
            .broadcast_bundle(&auth, &signer)
            .await
            .expect_err("hash mismatch on tx #1 must fail");
        assert!(
            matches!(err, ExecError::BroadcastFailed { tx_index: 1, .. }),
            "expected BroadcastFailed for tx #1, got {err:?}"
        );
        assert_eq!(mock_state.send_http_posts.load(Ordering::SeqCst), 1);

        let e0 = broadcaster
            .journal()
            .load_entry(exec_id, 0)
            .expect("load 0")
            .expect("exists");
        let e1 = broadcaster
            .journal()
            .load_entry(exec_id, 1)
            .expect("load 1")
            .expect("exists");
        let e2 = broadcaster
            .journal()
            .load_entry(exec_id, 2)
            .expect("load 2")
            .expect("exists");
        assert!(matches!(e0.state, TxJournalState::Broadcasted { .. }));
        assert_eq!(e1.state, TxJournalState::ReservedPendingBroadcast);
        assert!(matches!(e2.state, TxJournalState::Broadcasted { .. }));
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies KeystoreSigner::sign_bundle_envelopes, SecretFile passphrase, RFC 6979 parity, and batched broadcast end-to-end"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn keystore_file_multi_tx_bundle_parity_and_secret_file_support() {
        let dir = TempDir::new().expect("tempdir");
        let ks_path = dir.path().join("bundle_keystore.json");
        let pass_path = dir.path().join("bundle_pass.txt");
        fs::write(&ks_path, TEST_KEYSTORE_JSON).expect("write keystore");
        fs::write(&pass_path, format!("{TEST_KEYSTORE_PASS}\n")).expect("write pass file");

        let ks_in_mem = KeystoreSigner::new(
            ks_path.clone(),
            TEST_KEYSTORE_ADDRESS,
            KeystorePassphraseSource::InMemory(SecretPassphrase::from_string(
                TEST_KEYSTORE_PASS.to_owned(),
            )),
        )
        .expect("ks in memory");
        let ks_file_signer = ExecutionSigner::KeystoreFile(
            KeystoreSigner::new(
                ks_path,
                TEST_KEYSTORE_ADDRESS,
                KeystorePassphraseSource::SecretFile(pass_path),
            )
            .expect("ks secret file"),
        );

        let now = 1_764_370_500;
        let bundle = sample_n_tx_bundle(Chain::Base, TEST_KEYSTORE_ADDRESS, 70, 5, now + 120);
        let fees = Eip1559FeeParams {
            max_fee_per_gas: bundle.max_fee_per_gas,
            max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
            gas_limit: bundle.gas_limit,
        };

        // 1. Direct KeystoreSigner::sign_bundle_envelopes produces byte-for-byte identical envelopes
        //    to per-tx sign_sealed_tx_to_raw_rlp (RFC 6979 deterministic ECDSA!).
        let batch_signed = ks_in_mem
            .sign_bundle_envelopes(Chain::Base, &bundle.transactions, fees)
            .expect("batch sign keystore");
        let exec_signed =
            sign_sealed_bundle_to_raw_rlp(&ks_file_signer, Chain::Base, &bundle.transactions, fees)
                .expect("batch sign via ExecutionSigner::KeystoreFile(SecretFile)");
        assert_eq!(batch_signed.len(), 5);
        assert_eq!(batch_signed, exec_signed);
        for (idx, (sealed, signed_tx)) in bundle
            .transactions
            .iter()
            .zip(batch_signed.iter())
            .enumerate()
        {
            let tx_index = u32::try_from(idx).expect("idx fits u32");
            let single = sign_sealed_tx_to_raw_rlp(&ks_file_signer, Chain::Base, sealed, fees)
                .expect("single sign");
            assert_eq!(signed_tx, &single, "RFC 6979 exact parity for tx #{idx}");
            let verified_hash = verify_signed_tx_matches_sealed(
                signed_tx.raw_eip2718.as_ref(),
                tx_index,
                Chain::Base,
                TEST_KEYSTORE_ADDRESS,
                sealed,
                fees,
            )
            .expect("full decode + recovery matches sealed");
            assert_eq!(verified_hash, signed_tx.tx_hash);
        }

        // 2. Full Broadcaster::broadcast_bundle via KeystoreFile uses 1 HTTP batch & marks all 5 Broadcasted!
        let mock_state = Arc::new(BatchBroadcastMockState::default());
        let url = spawn_batch_broadcast_mock(Arc::clone(&mock_state))
            .await
            .expect("spawn batch mock");
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();
        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("ks_bundle.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");
        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let receipt = broadcaster
            .broadcast_bundle(&auth, &ks_file_signer)
            .await
            .expect("broadcast 5-tx keystore bundle");
        assert_eq!(receipt.transactions.len(), 5);
        assert_eq!(mock_state.send_http_posts.load(Ordering::SeqCst), 1);
        assert!(mock_state.saw_send_array_payload.load(Ordering::SeqCst));
        for (idx, (tx, expected)) in receipt
            .transactions
            .iter()
            .zip(batch_signed.iter())
            .enumerate()
        {
            assert_eq!(tx.tx_hash, expected.tx_hash);
            assert_eq!(tx.raw_eip2718, expected.raw_eip2718);
            let row = broadcaster
                .journal()
                .load_entry(exec_id, u32::try_from(idx).expect("idx"))
                .expect("load")
                .expect("exists");
            assert_eq!(
                row.state,
                TxJournalState::Broadcasted {
                    tx_hash: expected.tx_hash
                }
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn single_tx_bundle_uses_single_json_rpc_object_and_preserves_exact_receipt_parity() {
        let dir = TempDir::new().expect("tempdir");
        let mock_state = Arc::new(BatchBroadcastMockState::default());
        let url = spawn_batch_broadcast_mock(Arc::clone(&mock_state))
            .await
            .expect("spawn batch mock");
        let signer = deterministic_signer(74).expect("signer");
        let now = 1_764_370_500;
        let bundle = sample_raw_bundle(Chain::Base, signer.address(), 1, 0, Vec::new(), now + 120);
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();

        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("single_tx.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");

        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let receipt = broadcaster
            .broadcast_bundle(&auth, &signer)
            .await
            .expect("single-tx broadcast succeeds");
        assert_eq!(receipt.transactions.len(), 1);
        assert_eq!(mock_state.probe_http_posts.load(Ordering::SeqCst), 0);
        assert_eq!(mock_state.send_http_posts.load(Ordering::SeqCst), 1);
        assert!(
            mock_state.saw_send_object_payload.load(Ordering::SeqCst),
            "1-tx bundle must send standard single JSON-RPC object"
        );
        assert!(
            !mock_state.saw_send_array_payload.load(Ordering::SeqCst),
            "1-tx bundle must not wrap in batch array"
        );
        let row = broadcaster
            .journal()
            .load_entry(exec_id, 0)
            .expect("load")
            .expect("exists");
        assert_eq!(
            row.state,
            TxJournalState::Broadcasted {
                tx_hash: receipt.transactions.first().expect("tx0").tx_hash
            }
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn mark_broadcasted_batch_atomic_commit_idempotency_and_rollback_on_mismatch() {
        let dir = TempDir::new().expect("tempdir");
        let mock_state = Arc::new(BatchBroadcastMockState::default());
        *mock_state.mode.lock().await = BatchSendMode::Http503AmbiguousOnSend;
        let url = spawn_batch_broadcast_mock(Arc::clone(&mock_state))
            .await
            .expect("spawn batch mock");
        let signer = deterministic_signer(75).expect("signer");
        let now = 1_764_370_500;
        let bundle = sample_n_tx_bundle(Chain::Base, signer.address(), 90, 3, now + 120);
        let cert = issue_valid_certificate(&bundle);
        let exec_id = bundle.compute_execution_id();

        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("batch_journal.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");

        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let _ = broadcaster
            .broadcast_bundle(&auth, &signer)
            .await
            .expect_err("seed 3 ReservedPendingBroadcast rows");

        let journal = broadcaster.journal();
        let e0 = journal.load_entry(exec_id, 0).expect("l0").expect("e0");
        let e1 = journal.load_entry(exec_id, 1).expect("l1").expect("e1");
        let e2 = journal.load_entry(exec_id, 2).expect("l2").expect("e2");

        // 1. Empty batch is a clean no-op.
        let empty = journal
            .mark_broadcasted_batch(exec_id, &[], now + 1)
            .expect("empty batch succeeds");
        assert_eq!(empty.len(), 0);

        // 2. Mismatched hash on tx #1 MUST abort the entire atomic write txn (tx #0 stays Pending!).
        let bad = journal
            .mark_broadcasted_batch(
                exec_id,
                &[(0, e0.raw_tx_digest), (1, B256::repeat_byte(0xEE))],
                now + 2,
            )
            .expect_err("mismatched hash must fail closed");
        assert!(matches!(bad, ExecError::JournalTransitionError { .. }));
        assert_eq!(
            journal
                .load_entry(exec_id, 0)
                .expect("l0")
                .expect("e0")
                .state,
            TxJournalState::ReservedPendingBroadcast,
            "atomic rollback must keep tx #0 untouched"
        );

        // 3. Valid batch transitions all 3 atomically and is idempotent on replay!
        let pairs = [
            (0, e0.raw_tx_digest),
            (1, e1.raw_tx_digest),
            (2, e2.raw_tx_digest),
        ];
        let marked = journal
            .mark_broadcasted_batch(exec_id, &pairs, now + 3)
            .expect("batch mark succeeds");
        assert_eq!(marked.len(), 3);
        let idempotent = journal
            .mark_broadcasted_batch(exec_id, &pairs, now + 4)
            .expect("idempotent re-mark succeeds");
        assert_eq!(idempotent.len(), 3);
        for (idx, expected_hash) in pairs {
            let row = journal.load_entry(exec_id, idx).expect("l").expect("e");
            assert_eq!(
                row.state,
                TxJournalState::Broadcasted {
                    tx_hash: expected_hash
                }
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies HTTP 400 and JSON-RPC -32600 non-batch gateways, cached fallback, and ErpcClient capability inheritance"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn non_batch_gateway_http_400_and_rpc_32600_fall_back_to_singletons_without_retrying_txs()
    {
        let now = 1_764_370_500;
        let signer = deterministic_signer(76).expect("signer");

        for (tag, reject_mode) in [
            ("http400", BatchSendMode::RejectArraysHttp400),
            ("rpc32600", BatchSendMode::RejectArraysJsonRpc32600),
        ] {
            let dir = TempDir::new().expect("tempdir");
            let mock_state = Arc::new(BatchBroadcastMockState::default());
            *mock_state.mode.lock().await = reject_mode;
            let url = spawn_batch_broadcast_mock(Arc::clone(&mock_state))
                .await
                .expect("spawn non-batch mock");

            let broadcaster = Broadcaster::with_clock(
                build_test_erpc(Chain::Base, url).expect("erpc"),
                ExecutionJournal::open(dir.path().join(format!("{tag}.redb"))).expect("journal"),
                BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
            )
            .expect("broadcaster");

            // Bundle 1 (4 txs): probes once via read-only eth_chainId, detects Unsupported,
            // sends 4 singleton eth_sendRawTransaction objects with ZERO array sends or retries!
            let b1 = sample_n_tx_bundle(Chain::Base, signer.address(), 100, 4, now + 120);
            let c1 = issue_valid_certificate(&b1);
            let a1 = BroadcastAuthorization {
                bundle: &b1,
                certificate: Some(&c1),
                expected_approval_digest: c1.approval_digest,
                now_unix_secs: now,
                saga_store: None,
                boundary_claims: &[],
                mode: ExecutionMode::LiveBroadcast,
            };
            let r1 = broadcaster
                .broadcast_bundle(&a1, &signer)
                .await
                .expect("4-tx bundle succeeds on non-batch gateway via singleton fallback");
            assert_eq!(r1.transactions.len(), 4);
            assert_eq!(
                mock_state.probe_http_posts.load(Ordering::SeqCst),
                1,
                "{tag}: 1 read-only probe on first multi-tx bundle"
            );
            assert_eq!(
                mock_state.send_http_posts.load(Ordering::SeqCst),
                4,
                "{tag}: 4 singleton eth_sendRawTransaction POSTs"
            );
            assert!(
                !mock_state.saw_send_array_payload.load(Ordering::SeqCst),
                "{tag}: eth_sendRawTransaction must NEVER be attempted as an array on non-batch gateway"
            );
            assert!(mock_state.saw_send_object_payload.load(Ordering::SeqCst));

            // Bundle 2 (4 txs) on SAME Broadcaster: cached Unsupported -> 0 probes, 4 singletons!
            mock_state.probe_http_posts.store(0, Ordering::SeqCst);
            mock_state.send_http_posts.store(0, Ordering::SeqCst);
            let b2 = sample_n_tx_bundle(Chain::Base, signer.address(), 110, 4, now + 120);
            let c2 = issue_valid_certificate(&b2);
            let a2 = BroadcastAuthorization {
                bundle: &b2,
                certificate: Some(&c2),
                expected_approval_digest: c2.approval_digest,
                now_unix_secs: now,
                saga_store: None,
                boundary_claims: &[],
                mode: ExecutionMode::LiveBroadcast,
            };
            let r2 = broadcaster
                .broadcast_bundle(&a2, &signer)
                .await
                .expect("second 4-tx bundle uses cached singleton fallback");
            assert_eq!(r2.transactions.len(), 4);
            assert_eq!(
                mock_state.probe_http_posts.load(Ordering::SeqCst),
                0,
                "{tag}: cached Unsupported incurs 0 probe RTTs"
            );
            assert_eq!(mock_state.send_http_posts.load(Ordering::SeqCst), 4);
            assert!(!mock_state.saw_send_array_payload.load(Ordering::SeqCst));
        }

        // Also prove Broadcaster honors `ErpcClient::is_json_rpc_batch_supported == false` with 0 probes!
        let dir = TempDir::new().expect("tempdir");
        let mock_state = Arc::new(BatchBroadcastMockState::default());
        *mock_state.mode.lock().await = BatchSendMode::RejectArraysHttp400;
        let url = spawn_batch_broadcast_mock(Arc::clone(&mock_state))
            .await
            .expect("spawn erpc-detected mock");
        let erpc = build_test_erpc(Chain::Base, url).expect("erpc");
        let hdr = SnapshotHeader {
            chain: Chain::Base,
            block_number: 26_514_800,
            block_hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x22),
            state_root: B256::repeat_byte(0x33),
            timestamp: now,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x44)),
        };
        let _ = erpc
            .get_account_state_pinned(&hdr, signer.address())
            .await
            .expect("ErpcClient detects non-batch gateway and falls back");
        assert!(!erpc.is_json_rpc_batch_supported(Chain::Base));

        mock_state.probe_http_posts.store(0, Ordering::SeqCst);
        mock_state.send_http_posts.store(0, Ordering::SeqCst);
        let broadcaster = Broadcaster::with_clock(
            erpc,
            ExecutionJournal::open(dir.path().join("erpc_hint.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");
        let bundle = sample_n_tx_bundle(Chain::Base, signer.address(), 120, 3, now + 120);
        let cert = issue_valid_certificate(&bundle);
        let auth = BroadcastAuthorization {
            bundle: &bundle,
            certificate: Some(&cert),
            expected_approval_digest: cert.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let receipt = broadcaster
            .broadcast_bundle(&auth, &signer)
            .await
            .expect("inherits ErpcClient non-batch flag directly");
        assert_eq!(receipt.transactions.len(), 3);
        assert_eq!(
            mock_state.probe_http_posts.load(Ordering::SeqCst),
            0,
            "0 extra probes when ErpcClient already detected non-batch gateway"
        );
        assert_eq!(mock_state.send_http_posts.load(Ordering::SeqCst), 3);
        assert!(!mock_state.saw_send_array_payload.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn batch_capable_gateway_caches_supported_and_uses_one_http_batch_on_subsequent_bundles()
    {
        let dir = TempDir::new().expect("tempdir");
        let mock_state = Arc::new(BatchBroadcastMockState::default());
        let url = spawn_batch_broadcast_mock(Arc::clone(&mock_state))
            .await
            .expect("spawn batch mock");
        let signer = deterministic_signer(77).expect("signer");
        let now = 1_764_370_500;

        let broadcaster = Broadcaster::with_clock(
            build_test_erpc(Chain::Base, url).expect("erpc"),
            ExecutionJournal::open(dir.path().join("cached_batch.redb")).expect("journal"),
            BroadcastClock::Deterministic(Arc::new(AtomicU64::new(now))),
        )
        .expect("broadcaster");

        // Bundle 1 (cold): 1 read-only probe + 1 ordered JSON-RPC batch HTTP POST.
        let b1 = sample_n_tx_bundle(Chain::Base, signer.address(), 200, 4, now + 120);
        let c1 = issue_valid_certificate(&b1);
        let a1 = BroadcastAuthorization {
            bundle: &b1,
            certificate: Some(&c1),
            expected_approval_digest: c1.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let r1 = broadcaster
            .broadcast_bundle(&a1, &signer)
            .await
            .expect("first 4-tx bundle succeeds");
        assert_eq!(r1.transactions.len(), 4);
        assert_eq!(mock_state.probe_http_posts.load(Ordering::SeqCst), 1);
        assert_eq!(mock_state.send_http_posts.load(Ordering::SeqCst), 1);
        assert!(mock_state.saw_send_array_payload.load(Ordering::SeqCst));

        // Bundle 2 (warm): 0 probe RTTs + 1 ordered JSON-RPC batch HTTP POST!
        mock_state.probe_http_posts.store(0, Ordering::SeqCst);
        mock_state.send_http_posts.store(0, Ordering::SeqCst);
        mock_state
            .saw_send_array_payload
            .store(false, Ordering::SeqCst);
        let b2 = sample_n_tx_bundle(Chain::Base, signer.address(), 210, 4, now + 120);
        let c2 = issue_valid_certificate(&b2);
        let a2 = BroadcastAuthorization {
            bundle: &b2,
            certificate: Some(&c2),
            expected_approval_digest: c2.approval_digest,
            now_unix_secs: now,
            saga_store: None,
            boundary_claims: &[],
            mode: ExecutionMode::LiveBroadcast,
        };
        let r2 = broadcaster
            .broadcast_bundle(&a2, &signer)
            .await
            .expect("second 4-tx bundle succeeds with cached Supported");
        assert_eq!(r2.transactions.len(), 4);
        assert_eq!(
            mock_state.probe_http_posts.load(Ordering::SeqCst),
            0,
            "cached Supported must incur 0 probe RTTs"
        );
        assert_eq!(
            mock_state.send_http_posts.load(Ordering::SeqCst),
            1,
            "warm multi-tx bundle uses 1 JSON-RPC batch HTTP POST"
        );
        assert!(mock_state.saw_send_array_payload.load(Ordering::SeqCst));
    }
}
