//! Comprehensive integration, crash-recovery, loopback JSON-RPC mock, and `proptest` suites
//! for `hpm-exec` (`FC-01`, `FC-07`, `OFFCHAIN_EVM_DEVSECOPS`, `TM-19`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use alloy_primitives::{Address, B256, U256, address, b256};
use bytes::Bytes;
use hpm_domain::{
    AssetId, BlockRef, BoundaryId, Chain, DiagCode, ExecutionId, ExecutionTarget, ProgramId,
    SimulationCertificate,
};
use hpm_exec::{
    BoundaryReservationParams, BoundaryReservationProof, BroadcastAuthorization, BroadcastClock,
    Broadcaster, Eip1559FeeParams, ExecError, ExecutionJournal, ExecutionMode, ExecutionSigner,
    ExternalWalletMode, KeystorePassphraseSource, KeystoreSigner, LeaseStatus,
    LocalPrivateKeySigner, ReceiptExecutionStatus, ReconciliationOutcome, ReserveTxRequest,
    SecretKeyMaterial, SecretPassphrase, TxConfirmation, TxJournalState,
    assemble_externally_signed_eip1559_tx, decode_and_recover_eip1559_raw_rlp,
    min_replacement_fee_bump, sign_eoa_tx_to_raw_rlp, sign_sealed_tx_to_raw_rlp,
    verify_pre_broadcast_gate, verify_signed_tx_matches_sealed,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, RpcError};
use proptest::prelude::*;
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
            let tx_hash = alloy_primitives::keccak256(&raw_bytes);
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

fn build_test_erpc(chain: Chain, url: Url) -> Result<ErpcClient, RpcError> {
    let mut endpoints = BTreeMap::new();
    endpoints.insert(chain, url);
    let cfg = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )?;
    ErpcClient::new(cfg)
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

    let ticket = verify_pre_broadcast_gate(&bundle, &cert, cert.approval_digest, now, &[])
        .expect("valid wave-0 bundle passes pre-broadcast gate");
    assert_eq!(
        ticket.execution_id(),
        bundle.compute_execution_id(),
        "ticket execution_id matches bundle"
    );

    let err_at_boundary =
        verify_pre_broadcast_gate(&bundle, &cert, cert.approval_digest, now + 60, &[])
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
    let err_tamper = verify_pre_broadcast_gate(&tampered, &cert, cert.approval_digest, now, &[])
        .expect_err("1-byte calldata tamper must invalidate certificate");
    assert!(
        matches!(err_tamper, ExecError::CertificateMismatch { .. }),
        "expected CertificateMismatch on 1-byte tamper, got {err_tamper:?}"
    );
}

fn make_wave1_proof(
    exec_id: ExecutionId,
    dst_asset: AssetId,
    delivered: u64,
    approved_spend: u64,
    actual_spend: u64,
    approval_expires_at: u64,
) -> BoundaryReservationProof {
    BoundaryReservationProof::new_authenticated(BoundaryReservationParams {
        boundary_id: BoundaryId(42),
        saga_id: b256!("1212121212121212121212121212121212121212121212121212121212121212"),
        receipt_key: b256!("3434343434343434343434343434343434343434343434343434343434343434"),
        reserved_for_execution_id: exec_id,
        dst_asset,
        verified_delivered_amount: U256::from(delivered),
        approved_spend_amount: U256::from(approved_spend),
        actual_bundle_spend_amount: U256::from(actual_spend),
        approval_version: 1,
        approval_expires_at_unix_secs: approval_expires_at,
        store_verified_at_unix_secs: approval_expires_at.saturating_sub(30),
        dst_block_hash: b256!("5656565656565656565656565656565656565656565656565656565656565656"),
        dst_block_number: 63_456_600,
    })
}

#[test]
fn pre_broadcast_gate_enforces_wave1_boundary_reservation_proofs() {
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

    let err_missing = verify_pre_broadcast_gate(
        &wave1_bundle,
        &wave1_cert,
        wave1_cert.approval_digest,
        now,
        &[],
    )
    .expect_err("wave > 0 without BoundaryReservationProof must fail");
    assert!(matches!(
        err_missing,
        ExecError::MissingBoundaryReservation {
            boundary_id: BoundaryId(42)
        }
    ));

    // Overspend (> delivered), mismatched actual_spend, expired saga approval, and native debit > approved ALL fail!
    let d = 1_000_000_000_000_000u64;
    for bad in [
        make_wave1_proof(wave1_exec_id, base_native, d, d + 1, d + 1, now + 60),
        make_wave1_proof(wave1_exec_id, base_native, d * 2, d + 5, d, now + 60),
        make_wave1_proof(wave1_exec_id, base_native, d * 2, d, d, now),
        make_wave1_proof(wave1_exec_id, base_native, d * 2, d - 1, d - 1, now + 60),
    ] {
        assert!(matches!(
            verify_pre_broadcast_gate(
                &wave1_bundle,
                &wave1_cert,
                wave1_cert.approval_digest,
                now,
                &[bad],
            ),
            Err(ExecError::InvalidBoundaryReservation { .. })
        ));
    }

    let valid_proof = make_wave1_proof(wave1_exec_id, base_native, d * 2, d, d, now + 60);
    let ticket = verify_pre_broadcast_gate(
        &wave1_bundle,
        &wave1_cert,
        wave1_cert.approval_digest,
        now,
        &[valid_proof],
    )
    .expect("valid wave-1 proof must pass");
    assert_eq!(ticket.execution_id(), wave1_exec_id, "ticket matches");
}

#[test]
fn b1_boundary_gate_rejects_erc20_calldata_debit_exceeding_approved_spend() {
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

    let too_small = make_wave1_proof(exec_id, dst_asset, 5_000, 1_999, 1_999, now + 60);
    assert!(matches!(
        verify_pre_broadcast_gate(&bundle, &cert, cert.approval_digest, now, &[too_small]),
        Err(ExecError::InvalidBoundaryReservation { .. })
    ));
    let exact = make_wave1_proof(exec_id, dst_asset, 5_000, 2_000, 2_000, now + 60);
    let ticket = verify_pre_broadcast_gate(&bundle, &cert, cert.approval_digest, now, &[exact])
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
        boundary_proofs: &[],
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
        boundary_proofs: &[],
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
        boundary_proofs: &[],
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
        boundary_proofs: &[],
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
        boundary_proofs: &[],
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
    let hash_a = alloy_primitives::keccak256(&raw_a);
    let hash_b = alloy_primitives::keccak256(&raw_b);

    let _ = journal
        .reserve_nonce_and_journal_tx(ReserveTxRequest {
            execution_id: exec_a,
            tx_index: 0,
            chain: Chain::Base,
            sender,
            nonce: 42,
            tx_envelope_hash: B256::repeat_byte(0x01),
            raw_tx_digest: hash_a,
            raw_eip2718: raw_a,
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
            chain: Chain::Base,
            sender,
            nonce: 42,
            tx_envelope_hash: B256::repeat_byte(0x02),
            raw_tx_digest: hash_b,
            raw_eip2718: raw_b,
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
        boundary_proofs: &[],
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
    let orig_hash = alloy_primitives::keccak256(&raw_orig);
    let repl_hash = b256!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    let _lease = journal
        .reserve_nonce_and_journal_tx(ReserveTxRequest {
            execution_id: exec_id,
            tx_index: 0,
            chain: Chain::EthereumMainnet,
            sender,
            nonce: 10,
            tx_envelope_hash: b256!(
                "1010101010101010101010101010101010101010101010101010101010101010"
            ),
            raw_tx_digest: orig_hash,
            raw_eip2718: raw_orig,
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
        boundary_proofs: &[],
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
        boundary_proofs: &[],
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
        chain: bundle.chain,
        sender,
        nonce: tx0.nonce,
        tx_envelope_hash: tx0.tx_digest(bundle.chain, sender),
        raw_tx_digest: signed_tx.tx_hash,
        raw_eip2718: signed_tx.raw_eip2718.to_vec(),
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
        .resume_pending_broadcast(exec_id, 0, now + 120, now + 5)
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
        boundary_proofs: &[],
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
