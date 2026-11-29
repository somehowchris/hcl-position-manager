//! Comprehensive integration, crash-recovery, loopback JSON-RPC mock, and `proptest` suites
//! for `hpm-exec` (`FC-01`, `FC-07`, `OFFCHAIN_EVM_DEVSECOPS`, `TM-19`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use alloy_primitives::{Address, B256, U256, address, b256, keccak256};
use bytes::Bytes;
use hpm_bridge::{
    ACROSS_V3_SPOKEPOOL_BASE, ACROSS_V3_SPOKEPOOL_ETH, AcquireSubmissionClaimRequest,
    ApprovePostAsyncRequest, ArrivalVerifier, BoundarySubmissionClaim, BridgeProtocol,
    CreateSagaRequest, CrossChainSagaStore, SagaState, SourceBridgeCorrelationId,
    SourceBroadcastRecord, VerifiedArrival, canonical_wrapped_native,
};
use hpm_domain::{
    AssetId, AssetKind, AsyncExecutionStrategy, BlockRef, BoundaryId, Chain, DiagCode, ExecutionId,
    ExecutionTarget, ProgramId, SimulationCertificate,
};
use hpm_exec::{
    BackfillPendingTxRequest, BroadcastAuthorization, BroadcastClock, Broadcaster,
    CURRENT_JOURNAL_SCHEMA_VERSION, Eip1559FeeParams, ExecError, ExecutionJournal, ExecutionMode,
    ExecutionSigner, ExternalWalletMode, KeystorePassphraseSource, KeystoreSigner, LeaseStatus,
    LocalPrivateKeySigner, ReceiptExecutionStatus, ReconciliationOutcome, ReserveTxRequest,
    SecretKeyMaterial, SecretPassphrase, TxConfirmation, TxJournalState,
    assemble_externally_signed_eip1559_tx, decode_and_recover_eip1559_raw_rlp,
    min_replacement_fee_bump, sign_eoa_tx_to_raw_rlp, sign_sealed_tx_to_raw_rlp,
    verify_pre_broadcast_gate, verify_signed_tx_matches_sealed,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, RpcError};
use proptest::prelude::*;
use redb::{Database as RedbDatabase, TableDefinition};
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
        mandate_hash: b256!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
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
    receipt_block_hash: AsyncMutex<Option<B256>>,
    receipt_from: AsyncMutex<Option<Address>>,
    receipt_tx_hash_override: AsyncMutex<Option<B256>>,
    receipt_reverted: AtomicBool,
    receipts_by_tx: AsyncMutex<BTreeMap<B256, Value>>,
    canonical_block_hash: AsyncMutex<B256>,
    onchain_nonce: AsyncMutex<u64>,
    advance_clock_on_send: AsyncMutex<Option<(Arc<AtomicU64>, u64)>>,
}

async fn spawn_mock_rpc_server(state: Arc<MockRpcState>) -> Result<Url, String> {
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

                let resp_json = handle_mock_rpc_method(method, &params, &id, &st).await;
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

struct Wave1Fixture {
    store: CrossChainSagaStore,
    saga_id: B256,
    claim: BoundarySubmissionClaim,
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper confirming Across source receipt against loopback mock RPC"
)]
async fn confirm_across_wave1_source(
    store: &CrossChainSagaStore,
    rpc_url: Url,
    rpc_state: &MockRpcState,
    saga_id: B256,
    sender: Address,
    dst_asset: AssetId,
    delivered: u64,
    now: u64,
) -> Result<u32, String> {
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
    let saga = store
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
        .verify_source_tx_confirmation(&saga, ACROSS_V3_SPOKEPOOL_ETH, now.saturating_sub(10))
        .await
        .map_err(|e| e.to_string())?;
    let _ = store
        .record_source_confirmed(&src_conf)
        .map_err(|e| e.to_string())?;
    Ok(deposit_id)
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture builder creating a verified live PostAsyncApproved saga and submission claim"
)]
async fn setup_live_wave1_claim(
    db_path: &std::path::Path,
    rpc_url: Url,
    rpc_state: &MockRpcState,
    sender: Address,
    exec_id: ExecutionId,
    dst_asset: AssetId,
    delivered: u64,
    approved_spend: u64,
    outcome_digest: B256,
    now: u64,
    approval_expires_at: u64,
) -> Result<Wave1Fixture, String> {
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
    let deposit_id = confirm_across_wave1_source(
        &store, rpc_url, rpc_state, saga_id, sender, dst_asset, delivered, now,
    )
    .await?;
    let corr = SourceBridgeCorrelationId::AcrossDepositId(U256::from(deposit_id));
    let arrival = VerifiedArrival {
        protocol: BridgeProtocol::AcrossV3,
        dst_chain: Chain::Base,
        dst_asset,
        dst_emitter: ACROSS_V3_SPOKEPOOL_BASE,
        source_bridge_id: corr,
        receipt_key: corr.canonical_receipt_key(Chain::EthereumMainnet, Chain::Base),
        dst_tx_hash: B256::repeat_byte(0xC1),
        dst_log_index: 0,
        dst_block_hash: B256::repeat_byte(0x56),
        dst_block_number: 26_514_000,
        delivered_amount: U256::from(delivered),
        recipient: sender,
    };
    let _ = store
        .finalize_and_reserve_credit(saga_id, &arrival, now.saturating_sub(5))
        .map_err(|e| e.to_string())?;
    let _ = store
        .approve_post_async(ApprovePostAsyncRequest {
            saga_id,
            post_exec_id: exec_id,
            spend_amt: U256::from(approved_spend),
            expires_at_unix_secs: approval_expires_at,
            now_unix_secs: now.saturating_sub(2),
        })
        .map_err(|e| e.to_string())?;
    let claim = store
        .acquire_submission_claim(AcquireSubmissionClaimRequest {
            boundary_id: BoundaryId(42),
            expected_exec_id: exec_id,
            expected_dst_chain: Chain::Base,
            certified_debit_amount: U256::from(approved_spend),
            simulation_outcome_digest: outcome_digest,
            now_unix_secs: now.saturating_sub(1),
        })
        .map_err(|e| e.to_string())?;
    Ok(Wave1Fixture {
        store,
        saga_id,
        claim,
    })
}

#[tokio::test]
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
    let wave1_cert = issue_valid_certificate(&wave1_bundle);
    let wave1_exec_id = wave1_bundle.compute_execution_id();
    let base_native = AssetId::native(Chain::Base);
    let d = 1_000_000_000_000_000u64;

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

    // 2. Approved spend below bundle native debit (d - 1 < d) MUST fail closed!
    let under_fx = setup_live_wave1_claim(
        &dir.path().join("under.redb"),
        url.clone(),
        &state,
        signer.address(),
        wave1_exec_id,
        base_native,
        d * 2,
        d - 1,
        wave1_cert.simulation_outcome_digest,
        now,
        now + 60,
    )
    .await
    .expect("setup under");
    assert!(matches!(
        verify_pre_broadcast_gate(
            &wave1_bundle,
            &wave1_cert,
            wave1_cert.approval_digest,
            now,
            Some(&under_fx.store),
            &[under_fx.claim],
        ),
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));

    // 3. Valid live store-backed claim passes at `now` and rejects once expired!
    let ok_fx = setup_live_wave1_claim(
        &dir.path().join("ok.redb"),
        url,
        &state,
        signer.address(),
        wave1_exec_id,
        base_native,
        d * 2,
        d,
        wave1_cert.simulation_outcome_digest,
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
        &[ok_fx.claim],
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
            &[ok_fx.claim],
        ),
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));
}

#[tokio::test]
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
    let cert = issue_valid_certificate(&bundle);
    let exec_id = bundle.compute_execution_id();
    let dst_asset = AssetId::erc20(Chain::Base, usdc_base);

    let small_fx = setup_live_wave1_claim(
        &dir.path().join("small.redb"),
        url.clone(),
        &state,
        signer.address(),
        exec_id,
        dst_asset,
        5_000,
        1_999,
        cert.simulation_outcome_digest,
        now,
        now + 60,
    )
    .await
    .expect("setup small");
    assert!(matches!(
        verify_pre_broadcast_gate(
            &bundle,
            &cert,
            cert.approval_digest,
            now,
            Some(&small_fx.store),
            &[small_fx.claim],
        ),
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));
    let exact_fx = setup_live_wave1_claim(
        &dir.path().join("exact.redb"),
        url,
        &state,
        signer.address(),
        exec_id,
        dst_asset,
        5_000,
        2_000,
        cert.simulation_outcome_digest,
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

#[tokio::test]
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

#[tokio::test]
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

#[tokio::test]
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
        },
        "reverted status must NEVER flip to evm_succeeded=true on subsequent reconciliation"
    );
}

#[test]
fn superseded_journal_entry_cannot_clobber_newer_nonce_lease() {
    let dir = TempDir::new().expect("create tempdir");
    let journal = ExecutionJournal::open(dir.path().join("lease_own.redb")).expect("open journal");
    let sender = address!("0000000000000000000000000000000000004321");
    let exec_a = ExecutionId(B256::repeat_byte(0xAA));
    let exec_b = ExecutionId(B256::repeat_byte(0xBB));
    let raw_a = vec![0x02, 0xaa, 0x01];
    let raw_b = vec![0x02, 0xbb, 0x02];
    let hash_a = keccak256(&raw_a);
    let hash_b = keccak256(&raw_b);

    let _ = journal
        .reserve_nonce_and_journal_tx(ReserveTxRequest {
            execution_id: exec_a,
            tx_index: 0,
            total_bundle_txs: 1,
            chain: Chain::Base,
            sender,
            nonce: 42,
            tx_envelope_hash: B256::repeat_byte(0x01),
            raw_tx_digest: hash_a,
            raw_eip2718: raw_a,
            bundle_expires_at_unix_secs: 2_000,
            approval_expires_at_unix_secs: 2_000,
            wave: 0,
            required_boundaries: Vec::new(),
            boundary_claim_refs: Vec::new(),
            max_fee_per_gas: 80_000_000_000,
            max_priority_fee_per_gas: 2_000_000_000,
            now_unix_secs: 1_000,
        })
        .expect("reserve exec_a");
    let _ = journal
        .mark_replaced(exec_a, 0, hash_b, 90_000_000_000, 1_005)
        .expect("replace exec_a");
    let _ = journal
        .reserve_nonce_and_journal_tx(ReserveTxRequest {
            execution_id: exec_b,
            tx_index: 0,
            total_bundle_txs: 1,
            chain: Chain::Base,
            sender,
            nonce: 42,
            tx_envelope_hash: B256::repeat_byte(0x02),
            raw_tx_digest: hash_b,
            raw_eip2718: raw_b,
            bundle_expires_at_unix_secs: 2_000,
            approval_expires_at_unix_secs: 2_000,
            wave: 0,
            required_boundaries: Vec::new(),
            boundary_claim_refs: Vec::new(),
            max_fee_per_gas: 90_000_000_000,
            max_priority_fee_per_gas: 3_000_000_000,
            now_unix_secs: 1_006,
        })
        .expect("reserve exec_b at same nonce 42");

    // Mutating stale exec_a MUST be rejected and NEVER touch exec_b's active lease!
    let stale_err = journal
        .mark_confirmed(
            exec_a,
            0,
            TxConfirmation {
                tx_hash: hash_a,
                block_hash: B256::repeat_byte(0x99),
                block_number: 100,
                execution_status: ReceiptExecutionStatus::Succeeded,
                now_unix_secs: 1_010,
            },
        )
        .expect_err("stale entry cannot mutate superseded lease");
    assert!(
        matches!(stale_err, ExecError::JournalTransitionError { .. }),
        "expected JournalTransitionError, got {stale_err:?}"
    );

    let lease = journal
        .load_nonce_lease(Chain::Base, sender, 42)
        .expect("load lease")
        .expect("lease exists");
    assert_eq!(lease.execution_id, exec_b, "lease remains owned by exec_b");
    assert_eq!(lease.status, LeaseStatus::Active, "lease remains Active");
}

#[tokio::test]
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

#[test]
fn journal_replacement_enforces_minimum_12_5_percent_fee_bump() {
    let dir = TempDir::new().expect("create tempdir");
    let journal = ExecutionJournal::open(dir.path().join("bump.redb")).expect("open journal");
    let exec_id = ExecutionId(b256!(
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
    ));
    let sender = address!("0000000000000000000000000000000000001234");
    let raw_orig = vec![0x02, 0xee, 0x01];
    let orig_hash = keccak256(&raw_orig);
    let repl_hash = b256!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    let _lease = journal
        .reserve_nonce_and_journal_tx(ReserveTxRequest {
            execution_id: exec_id,
            tx_index: 0,
            total_bundle_txs: 1,
            chain: Chain::EthereumMainnet,
            sender,
            nonce: 10,
            tx_envelope_hash: b256!(
                "1010101010101010101010101010101010101010101010101010101010101010"
            ),
            raw_tx_digest: orig_hash,
            raw_eip2718: raw_orig,
            bundle_expires_at_unix_secs: 2_000,
            approval_expires_at_unix_secs: 2_000,
            wave: 0,
            required_boundaries: Vec::new(),
            boundary_claim_refs: Vec::new(),
            max_fee_per_gas: 80_000_000_000,
            max_priority_fee_per_gas: 2_000_000_000,
            now_unix_secs: 1_000,
        })
        .expect("reserve lease");
    let _ = journal
        .mark_broadcasted(exec_id, 0, orig_hash, 1_001)
        .expect("mark broadcasted");

    let err = journal
        .mark_replaced(exec_id, 0, repl_hash, 89_999_999_999, 1_005)
        .expect_err("sub-12.5% replacement rejected");
    assert!(
        matches!(
            err,
            ExecError::FeeBumpInsufficient {
                min_required: 90_000_000_000,
                ..
            }
        ),
        "expected FeeBumpInsufficient(90 gwei), got {err:?}"
    );

    let updated = journal
        .mark_replaced(exec_id, 0, repl_hash, 90_000_000_000, 1_006)
        .expect("exact 12.5% replacement succeeds");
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

#[tokio::test]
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

    // 2. Mid-bundle expiry: clock rolls past expires_at right after tx #0 -> tx #1 rejected before send!
    let now = 1_764_370_500;
    let clock_atomic = Arc::new(AtomicU64::new(now));
    *state.advance_clock_on_send.lock().await = Some((Arc::clone(&clock_atomic), now + 65));
    let two_tx = sample_two_tx_bundle(Chain::Base, signer.address(), 10, now + 60);
    let two_cert = issue_valid_certificate(&two_tx);
    let det_broadcaster = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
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
}

fn reserve_pending_tx0(
    journal: &ExecutionJournal,
    bundle: &LoweredBundle,
    sender: Address,
    signed_tx: &hpm_exec::SignedEip1559Tx,
    now: u64,
) -> Result<(), ExecError> {
    let tx0 = bundle
        .transactions
        .first()
        .ok_or(ExecError::RlpDecodeError(Cow::Borrowed("missing tx0")))?;
    let _ = journal.reserve_nonce_and_journal_tx(ReserveTxRequest {
        execution_id: bundle.compute_execution_id(),
        tx_index: 0,
        total_bundle_txs: u32::try_from(bundle.transactions.len()).unwrap_or(1),
        chain: bundle.chain,
        sender,
        nonce: tx0.nonce,
        tx_envelope_hash: tx0.tx_digest(bundle.chain, sender),
        raw_tx_digest: signed_tx.tx_hash,
        raw_eip2718: signed_tx.raw_eip2718.to_vec(),
        bundle_expires_at_unix_secs: bundle.expires_at_unix_secs,
        approval_expires_at_unix_secs: bundle.expires_at_unix_secs,
        wave: bundle.wave,
        required_boundaries: bundle.required_boundaries.as_slice().to_vec(),
        boundary_claim_refs: Vec::new(),
        max_fee_per_gas: bundle.max_fee_per_gas,
        max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
        now_unix_secs: now,
    })?;
    Ok(())
}

#[tokio::test]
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

    // 1. Simulate crash strictly AFTER durable redb reservation and BEFORE RPC send!
    {
        let journal = ExecutionJournal::open(&db_path).expect("open journal");
        reserve_pending_tx0(&journal, &bundle, signer.address(), &signed_tx, now)
            .expect("reserve pending");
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
        .resume_pending_broadcast(exec_id, 0, None, now + 5)
        .await
        .expect("resume submits persisted raw tx");
    assert_eq!(resumed.tx_hash, signed_tx.tx_hash, "resumed exact tx hash");
    assert_eq!(state.send_calls.load(Ordering::SeqCst), 1);

    // 3. Also prove idempotent broadcast_bundle retry after crash-before-send succeeds!
    let broadcaster2 = Broadcaster::with_clock(
        build_test_erpc(Chain::Base, url).expect("erpc"),
        ExecutionJournal::open(dir.path().join("m3_idempotent.redb")).expect("open journal 2"),
        clock,
    )
    .expect("broadcaster2");
    reserve_pending_tx0(
        broadcaster2.journal(),
        &bundle,
        signer.address(),
        &signed_tx,
        now,
    )
    .expect("pre-crash pending entry");
    let retry_auth = BroadcastAuthorization {
        bundle: &bundle,
        certificate: Some(&cert),
        expected_approval_digest: cert.approval_digest,
        now_unix_secs: now + 5,
        saga_store: None,
        boundary_claims: &[],
        mode: ExecutionMode::LiveBroadcast,
    };
    let retry_receipt = broadcaster2
        .broadcast_bundle(&retry_auth, &signer)
        .await
        .expect("same-bundle retry resumes cleanly without NonceLeaseConflict");
    assert_eq!(
        retry_receipt.transactions.first().expect("tx0").tx_hash,
        signed_tx.tx_hash
    );
    assert_eq!(state.send_calls.load(Ordering::SeqCst), 2);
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
    db_path: &std::path::Path,
    exec_id: ExecutionId,
    bundle: &LoweredBundle,
    sender: Address,
    raw_tx_digest: B256,
    now: u64,
) -> Result<(), String> {
    const JOURNAL_TBL: TableDefinition<'_, &[u8; 36], &[u8]> =
        TableDefinition::new("execution_journal");
    const LEASE_TBL: TableDefinition<'_, &[u8; 36], &[u8]> = TableDefinition::new("nonce_leases");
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

async fn verify_fresh_wave1_resume_succeeds(
    dir: &TempDir,
    url: Url,
    state: &MockRpcState,
    signer: &ExecutionSigner,
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    now: u64,
) -> Result<u64, String> {
    let debit = 1_000_000_000_000_000u64;
    let exec_id = bundle.compute_execution_id();
    let fx2 = setup_live_wave1_claim(
        &dir.path().join("r2_b1_saga2.redb"),
        url.clone(),
        state,
        signer.address(),
        exec_id,
        AssetId::native(Chain::Base),
        debit * 2,
        debit,
        cert.simulation_outcome_digest,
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
        boundary_claims: &[fx2.claim],
        mode: ExecutionMode::LiveBroadcast,
    };
    let _ = b2.broadcast_bundle(&auth2, signer).await;
    let resumed = b2
        .resume_pending_broadcast(exec_id, 0, Some(&fx2.store), now + 5)
        .await
        .map_err(|e| e.to_string())?;
    Ok(resumed.nonce)
}

#[tokio::test]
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
    let cert = issue_valid_certificate(&bundle);
    let exec_id = bundle.compute_execution_id();
    let fx = setup_live_wave1_claim(
        &dir.path().join("r2_b1_saga.redb"),
        url.clone(),
        &state,
        signer.address(),
        exec_id,
        AssetId::native(Chain::Base),
        debit * 2,
        debit,
        cert.simulation_outcome_digest,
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
        boundary_claims: &[fx.claim],
        mode: ExecutionMode::LiveBroadcast,
    };
    assert!(matches!(
        broadcaster.broadcast_bundle(&auth, &signer).await,
        Err(ExecError::BroadcastFailed { .. })
    ));

    // 1. Missing saga_store rejected on Wave-1 pending entry.
    assert!(matches!(
        broadcaster
            .resume_pending_broadcast(exec_id, 0, None, now + 5)
            .await,
        Err(ExecError::MissingBoundaryReservation {
            boundary_id: BoundaryId(42)
        })
    ));
    // 2. Clock past persisted approval_expires_at (now+40 < bundle now+120) rejects even with backdated caller_now!
    clock_atomic.store(now + 40, Ordering::SeqCst);
    assert!(matches!(
        broadcaster
            .resume_pending_broadcast(exec_id, 0, Some(&fx.store), now + 1)
            .await,
        Err(ExecError::CertificateExpired { .. })
    ));
    // 3. Releasing active claim rejects recovery even before expiry!
    clock_atomic.store(now + 10, Ordering::SeqCst);
    fx.store
        .release_submission_claim(fx.saga_id, fx.claim.claim_id())
        .expect("release claim");
    assert!(matches!(
        broadcaster
            .resume_pending_broadcast(exec_id, 0, Some(&fx.store), now + 10)
            .await,
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));
    assert_eq!(
        state.send_calls.load(Ordering::SeqCst),
        1,
        "zero extra RPC sends"
    );

    // 4. Fresh Wave-1 crash with live unexpired claim resumes cleanly!
    let nonce = verify_fresh_wave1_resume_succeeds(&dir, url, &state, &signer, &bundle, &cert, now)
        .await
        .expect("valid live claim before deadline resumes cleanly");
    assert_eq!(nonce, 18);
}

#[tokio::test]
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
    let cert = issue_valid_certificate(&bundle);
    let exec_id = bundle.compute_execution_id();
    let fx = setup_live_wave1_claim(
        &dir.path().join("r2_b2.redb"),
        url,
        &state,
        signer.address(),
        exec_id,
        AssetId::native(Chain::Base),
        debit * 2,
        debit,
        cert.simulation_outcome_digest,
        now,
        now + 60,
    )
    .await
    .expect("wave1 fixture");

    // 1. Active unexpired submission claim atomically blocks RecoverableCustodyHold AND re-approval!
    assert!(matches!(
        fx.store
            .enter_recoverable_custody_hold(fx.saga_id, "attempted hold while active", now + 5),
        Err(hpm_bridge::BridgeError::IllegalSagaTransition { .. })
    ));
    assert!(matches!(
        fx.store.approve_post_async(ApprovePostAsyncRequest {
            saga_id: fx.saga_id,
            post_exec_id: ExecutionId(B256::repeat_byte(0xEE)),
            spend_amt: U256::from(debit),
            expires_at_unix_secs: now + 100,
            now_unix_secs: now + 5,
        }),
        Err(hpm_bridge::BridgeError::IllegalSagaTransition { .. })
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
            &[fx.claim],
        ),
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));

    // 3. Releasing claim immediately invalidates gate and unblocks RecoverableCustodyHold!
    fx.store
        .release_submission_claim(fx.saga_id, fx.claim.claim_id())
        .expect("release claim");
    assert!(matches!(
        verify_pre_broadcast_gate(
            &bundle,
            &cert,
            cert.approval_digest,
            now + 6,
            Some(&fx.store),
            &[fx.claim],
        ),
        Err(ExecError::InvalidBoundaryReservation { .. })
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
        exec_id,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        cert.simulation_outcome_digest,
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
        boundary_claims: &[fx_rev.claim],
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

#[tokio::test]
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
    let cert = issue_valid_certificate(&bundle);
    let exec_id = bundle.compute_execution_id();
    let fx = setup_live_wave1_claim(
        &dir.path().join("r2_m1_a.redb"),
        url.clone(),
        &state,
        signer.address(),
        exec_id,
        AssetId::native(Chain::Base),
        total_debit * 2,
        total_debit,
        cert.simulation_outcome_digest,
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
        boundary_claims: &[fx.claim],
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
        &dir, url, &state, &signer, &bundle, &cert, tx1, blk, now,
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

#[tokio::test]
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
            .resume_pending_broadcast(exec_id, 0, None, now + 5)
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
        .resume_pending_broadcast(exec_id, 0, None, now + 5)
        .await
        .expect("resumes cleanly after authorized backfill");
    assert_eq!(resumed.tx_hash, signed_tx.tx_hash);
}

proptest! {
    #[test]
    fn prop_eip1559_sign_decode_recover_roundtrip_and_bitflip_rejection(
        seed in 1u8..=250u8,
        chain_idx in 0usize..4usize,
        nonce in 0u64..100_000u64,
        value_lo in 0u64..1_000_000_000u64,
        priority_fee in 0u64..10_000_000_000u64,
        fee_delta in 0u64..50_000_000_000u64,
        gas_limit in 21_000u64..5_000_000u64,
        calldata in prop::collection::vec(any::<u8>(), 0..96),
        flip_pos in 0usize..256usize,
    ) {
        let chain = Chain::ALL.get(chain_idx).copied().unwrap_or(Chain::Base);
        let signer = deterministic_signer(seed).expect("signer");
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

        let signed = sign_sealed_tx_to_raw_rlp(&signer, chain, &sealed, fees)
            .expect("valid EIP-1559 signing succeeds");
        let signed_eoa = sign_eoa_tx_to_raw_rlp(&signer, &signed.tx)
            .expect("direct EOA signing matches");
        prop_assert_eq!(&signed.raw_eip2718, &signed_eoa.raw_eip2718);

        let hash = verify_signed_tx_matches_sealed(
            &signed.raw_eip2718,
            0,
            chain,
            signer.address(),
            &sealed,
            fees,
        ).expect("unmodified signed tx verifies cleanly");
        prop_assert_eq!(hash, signed.tx_hash);

        let mut mutated = signed.raw_eip2718.to_vec();
        let idx = flip_pos % mutated.len();
        if let Some(byte) = mutated.get_mut(idx) {
            *byte ^= 0x01;
        }
        let tampered_res = verify_signed_tx_matches_sealed(
            &mutated,
            0,
            chain,
            signer.address(),
            &sealed,
            fees,
        );
        prop_assert!(
            tampered_res.is_err(),
            "single-bit flip at offset {idx} MUST be rejected fail-closed"
        );
    }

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
