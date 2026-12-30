//! Live loopback `WebSocket` + JSON-RPC mock end-to-end integration tests for `hpm-nitro-adapter`.
//!
//! Proves:
//! 1. Live loopback Nitro `WebSocket` relay + local JSON-RPC -> `PreconfDelta` -> `evm2 1.0.0`
//!    `StateOverlayStack::apply_preconf_subblock` -> canonical Stylus `0xEFF000` reconciliation ->
//!    `CanonicalCommitted` -> `StateOverlayStack::commit_canonical_block` backed by
//!    `CanonicalStateReader::NitroLocalIpc` (`NitroRpcStateBridge`).
//! 2. Live loopback `ArbGasInfo` (`0x6c`) / `ArbOwnerPublic` (`0x6b`) `getCollectTips()` PGA vs
//!    FCFS detection and graceful fallback.
//! 3. Canonical reorg ancestry resolution emitting `ChainFeedEvent::CanonicalReorged`.
//! 4. Automatic exponential-backoff reconnect recovery from `E9004` sequence gaps over live WS.
//! 5. Fail-closed `E9006` abort on tampered sequencer ECDSA signatures over live WS.
//! 6. Local Fast Feed auth-header redaction, Nitro Feed v2 handshake headers, and bounded
//!    backpressure delivery.

#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    reason = "integration tests assert fixture construction and expected outcomes with expect"
)]

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use alloy_consensus::{
    EthereumTxEnvelope, SignableTransaction as _, TxEip1559, TxEip4844, TxLegacy,
};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Signature as AlloySignature, TxKind, U256, keccak256,
};
use alloy_sol_types::{SolCall, sol};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures_util::SinkExt as _;
use hpm_domain::{BlockRef, Chain, DiagCode};
use hpm_exex_core::{
    CanonicalStateReader, ChainFeedEvent, OverlayPin, PreconfApplyOutcome, PreconfSubblock,
    StateOverlayStack,
};
use hpm_nitro_adapter::{
    ARB_GAS_INFO_PRECOMPILE, ARB_OWNER_PUBLIC_PRECOMPILE, ARB_SYS_PRECOMPILE,
    ARBITRUM_PGA_ROUND_INTERVAL_MS, ARBOS_V60_VERSION_NUMBER, ArbitrumOrderingMode,
    BroadcastFeedMessage, BroadcastMessage, ConfirmedSequenceNumberMessage, L1IncomingMessage,
    L1IncomingMessageHeader, L1MessageKind, L2MessageKind, MessageWithMetadata,
    NITRO_BROADCAST_FEED_VERSION, NITRO_HEADER_CHAIN_ID, NITRO_HEADER_FEED_CLIENT_VERSION,
    NitroCanonicalReconciler, NitroFeedClient, NitroFeedConfig, NitroRpcClient, NitroRpcConfig,
    NitroRpcStateBridge, PrestateAccountState, PrestateDiffFrame, PrestateTxTraceEntry,
    SignatureHashMode, address_from_verifying_key, compress_brotli_nitro,
    compute_feed_message_hash, is_stylus_wasm_bytecode,
};
use hpm_rpc::RollupDaModel;
use hpm_sim::{
    BaseL1FeeConfig, ChainSimulator, DEFAULT_SIM_MEMORY_LIMIT_BYTES, SimStateRead,
    SimulationBlockMode,
};
use k256::ecdsa::SigningKey;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use url::Url;

sol! {
    function getCollectTips() external view returns (bool);
    function getL1BaseFeeEstimate() external view returns (uint256);
    function arbOSVersion() external view returns (uint256);
    function getBrotliCompressionLevel() external view returns (uint64);
    function getPricesInWei() external view returns (
        uint256 perL2Tx,
        uint256 perL1CalldataByte,
        uint256 perStorageAllocation,
        uint256 perArbGasBase,
        uint256 perArbGasCongestion,
        uint256 perArbGasTotal
    );
}

// =================================================================================================
// Cryptographic & Nitro Frame Test Helpers
// =================================================================================================

fn test_key(seed: u8) -> (SigningKey, Address) {
    let mut raw = [seed; 32];
    if let Some(first) = raw.first_mut() {
        *first = seed.max(1);
    }
    let sk = SigningKey::from_slice(&raw).expect("valid secp256k1 test key");
    let addr = address_from_verifying_key(sk.verifying_key()).expect("derive address");
    (sk, addr)
}

fn sign_legacy_transfer_any_chain(
    sk: &SigningKey,
    nonce: u64,
    to: Address,
    value_wei: U256,
) -> (Bytes, B256) {
    let tx = TxLegacy {
        chain_id: None,
        nonce,
        gas_price: 20_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(to),
        value: value_wei,
        input: Bytes::new(),
    };
    let sighash = tx.signature_hash();
    let (sig, rec_id) = sk
        .sign_prehash_recoverable(sighash.as_slice())
        .expect("sign legacy tx");
    let bytes64 = sig.to_bytes();
    let r = U256::from_be_slice(bytes64.get(0..32).expect("r"));
    let s = U256::from_be_slice(bytes64.get(32..64).expect("s"));
    let alloy_sig = AlloySignature::new(r, s, rec_id.is_y_odd());
    let env = EthereumTxEnvelope::<TxEip4844>::Legacy(tx.into_signed(alloy_sig));
    let raw = Bytes::from(env.encoded_2718());
    let hash = keccak256(&raw);
    (raw, hash)
}

fn sign_eip1559_transfer(
    sk: &SigningKey,
    nonce: u64,
    to: Address,
    value_wei: U256,
) -> (Bytes, B256) {
    let tx = TxEip1559 {
        chain_id: Chain::ArbitrumOne.chain_id().0,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: 20_000_000,
        max_priority_fee_per_gas: 1_000_000,
        to: TxKind::Call(to),
        value: value_wei,
        input: Bytes::new(),
        access_list: AccessList::default(),
    };
    let sighash = tx.signature_hash();
    let (sig, rec_id) = sk
        .sign_prehash_recoverable(sighash.as_slice())
        .expect("sign eip1559");
    let bytes64 = sig.to_bytes();
    let r = U256::from_be_slice(bytes64.get(0..32).expect("r"));
    let s = U256::from_be_slice(bytes64.get(32..64).expect("s"));
    let alloy_sig = AlloySignature::new(r, s, rec_id.is_y_odd());
    let env = EthereumTxEnvelope::<TxEip4844>::Eip1559(tx.into_signed(alloy_sig));
    let raw = Bytes::from(env.encoded_2718());
    let hash = keccak256(&raw);
    (raw, hash)
}

fn build_signed_broadcast_item(
    seq: u64,
    delayed_read: u64,
    kind: L1MessageKind,
    l2_raw: &[u8],
    seq_sk: &SigningKey,
) -> BroadcastFeedMessage {
    let mut msg = BroadcastFeedMessage {
        sequence_number: seq,
        message: MessageWithMetadata {
            message: L1IncomingMessage {
                header: L1IncomingMessageHeader {
                    kind: kind.as_u8(),
                    sender: Address::ZERO,
                    block_number: 22_000_000,
                    timestamp: 1_796_350_000u64.saturating_add(seq),
                    request_id: (kind != L1MessageKind::L2Message)
                        .then_some(B256::repeat_byte(0x91)),
                    base_fee_l1: Some(U256::from(20_000_000_000u64)),
                },
                l2_msg: BASE64_STANDARD.encode(l2_raw),
            },
            delayed_messages_read: delayed_read,
        },
        signature: None,
        block_hash: None,
        block_metadata: None,
    };
    let digest = compute_feed_message_hash(
        Chain::ArbitrumOne.chain_id().0,
        &msg,
        l2_raw,
        SignatureHashMode::NitroFeedV2,
    );
    let (sig, rec_id) = seq_sk
        .sign_prehash_recoverable(digest.as_slice())
        .expect("sign feed item");
    let mut sig65 = Vec::with_capacity(65);
    sig65.extend_from_slice(&sig.to_bytes());
    sig65.push(rec_id.to_byte());
    msg.signature = Some(BASE64_STANDARD.encode(sig65));
    msg
}

fn wrap_brotli_signed_tx(raw_tx: &[u8]) -> Vec<u8> {
    let mut out = vec![L2MessageKind::SignedCompressedTx.as_u8()];
    out.extend_from_slice(&compress_brotli_nitro(raw_tx, 4).expect("brotli compress"));
    out
}

fn wrap_brotli_batch(items: &[Vec<u8>]) -> Vec<u8> {
    let mut batch = vec![L2MessageKind::Batch.as_u8()];
    for item in items {
        let len = u64::try_from(item.len()).expect("len u64");
        batch.extend_from_slice(&len.to_be_bytes());
        batch.extend_from_slice(item);
    }
    let mut out = vec![L2MessageKind::BrotliCompressed.as_u8()];
    out.extend_from_slice(&compress_brotli_nitro(&batch, 4).expect("brotli batch"));
    out
}

// =================================================================================================
// Loopback Mock Local Nitro HTTP JSON-RPC Server
// =================================================================================================

#[derive(Clone, Copy, Debug)]
enum MockTipMode {
    ArbGasInfoTrue,
    ArbGasInfoFalse,
    ArbGasInfoRevertArbOwnerTrue,
    BothRevertPreV60,
}

#[derive(Clone, Debug)]
struct MockAccountState {
    balance: U256,
    nonce: u64,
    code: Bytes,
    storage: BTreeMap<U256, U256>,
}

#[derive(Clone, Debug)]
struct MockBlockData {
    block_json: Value,
    receipts_json: Value,
    traces_json: Value,
    accounts: HashMap<Address, MockAccountState>,
}

#[derive(Clone, Debug)]
struct MockNitroRpcState {
    tip_mode: MockTipMode,
    arbos_version: u64,
    blocks_by_hash: HashMap<B256, MockBlockData>,
    blocks_by_number: HashMap<u64, B256>,
}

async fn spawn_mock_nitro_rpc(state: Arc<MockNitroRpcState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock nitro rpc");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                serve_http_connection(stream, st).await;
            });
        }
    });
    addr
}

async fn serve_http_connection(mut stream: TcpStream, state: Arc<MockNitroRpcState>) {
    let _ = stream.set_nodelay(true);
    let mut read_buf = Vec::with_capacity(2048);
    let mut resp_buf = Vec::with_capacity(2048);
    loop {
        let Some(body) = read_http_request_body(&mut stream, &mut read_buf).await else {
            return;
        };
        let Ok(req_json) = serde_json::from_slice::<Value>(&body) else {
            return;
        };
        let resp_json = if let Value::Array(items) = &req_json {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let id = item.get("id").cloned().unwrap_or_else(|| json!(1));
                let method = item
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let params = item
                    .get("params")
                    .and_then(Value::as_array)
                    .map_or(&[][..], Vec::as_slice);
                out.push(handle_mock_rpc_method(&id, method, params, &state));
            }
            Value::Array(out)
        } else {
            let id = req_json.get("id").cloned().unwrap_or_else(|| json!(1));
            let method = req_json
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let params = req_json
                .get("params")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            handle_mock_rpc_method(&id, method, params, &state)
        };
        let Ok(payload) = serde_json::to_vec(&resp_json) else {
            return;
        };
        resp_buf.clear();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            payload.len()
        );
        resp_buf.extend_from_slice(header.as_bytes());
        resp_buf.extend_from_slice(&payload);
        if stream.write_all(&resp_buf).await.is_err() {
            return;
        }
    }
}

async fn read_http_request_body(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(buf) {
            break pos;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(0..n)?);
    };
    let header_text = std::str::from_utf8(buf.get(0..header_end)?).ok()?;
    let content_len = header_text
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                val.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let body_start = header_end.saturating_add(4);
    let total_needed = body_start.saturating_add(content_len);
    while buf.len() < total_needed {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(0..n)?);
    }
    let body = buf.get(body_start..total_needed)?.to_vec();
    buf.drain(..total_needed);
    Some(body)
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn handle_mock_rpc_method(
    id: &Value,
    method: &str,
    params: &[Value],
    state: &MockNitroRpcState,
) -> Value {
    match method {
        "eth_call" => handle_mock_eth_call(id, params, state),
        "eth_getBlockByHash" => {
            let hash = parse_param_b256(params.first());
            let result = hash
                .and_then(|h| state.blocks_by_hash.get(&h))
                .map_or(Value::Null, |b| b.block_json.clone());
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
        "eth_getBlockByNumber" => {
            let num = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("0x"))
                .and_then(|h| u64::from_str_radix(h, 16).ok());
            let result = num
                .and_then(|n| state.blocks_by_number.get(&n))
                .and_then(|h| state.blocks_by_hash.get(h))
                .map_or(Value::Null, |b| b.block_json.clone());
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
        "eth_getBlockReceipts" => {
            let hash = parse_param_b256(params.first());
            let result = hash
                .and_then(|h| state.blocks_by_hash.get(&h))
                .map_or(Value::Null, |b| b.receipts_json.clone());
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
        "debug_traceBlockByHash" => {
            let hash = parse_param_b256(params.first());
            let result = hash
                .and_then(|h| state.blocks_by_hash.get(&h))
                .map_or(Value::Null, |b| b.traces_json.clone());
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
        "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode" | "eth_getStorageAt" => {
            handle_mock_pinned_state_read(id, method, params, state)
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("unsupported mock method {method}") }
        }),
    }
}

fn handle_mock_eth_call(id: &Value, params: &[Value], state: &MockNitroRpcState) -> Value {
    let call_obj = params.first();
    let to_opt = call_obj
        .and_then(|v| v.get("to"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Address>().ok());
    let data_bytes = call_obj
        .and_then(|v| v.get("data"))
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("0x"))
        .and_then(|h| hex::decode(h).ok())
        .unwrap_or_default();
    let selector = data_bytes.get(0..4).unwrap_or_default();

    let encoded: Option<Vec<u8>> = match (to_opt, selector) {
        (Some(addr), sel)
            if addr == ARB_GAS_INFO_PRECOMPILE && sel == getPricesInWeiCall::SELECTOR =>
        {
            Some(getPricesInWeiCall::abi_encode_returns(
                &getPricesInWeiReturn {
                    perL2Tx: U256::ZERO,
                    perL1CalldataByte: U256::from(1_200_000_000u64),
                    perStorageAllocation: U256::from(2_000_000_000u64),
                    perArbGasBase: U256::from(10_000_000u64),
                    perArbGasCongestion: U256::ZERO,
                    perArbGasTotal: U256::from(10_000_000u64),
                },
            ))
        }
        (Some(addr), sel)
            if addr == ARB_GAS_INFO_PRECOMPILE && sel == getL1BaseFeeEstimateCall::SELECTOR =>
        {
            Some(getL1BaseFeeEstimateCall::abi_encode_returns(&U256::from(
                20_000_000_000u64,
            )))
        }
        (Some(addr), sel) if addr == ARB_SYS_PRECOMPILE && sel == arbOSVersionCall::SELECTOR => {
            Some(arbOSVersionCall::abi_encode_returns(&U256::from(
                state.arbos_version,
            )))
        }
        (Some(addr), sel)
            if addr == ARB_OWNER_PUBLIC_PRECOMPILE
                && sel == getBrotliCompressionLevelCall::SELECTOR =>
        {
            Some(getBrotliCompressionLevelCall::abi_encode_returns(&1u64))
        }
        (Some(addr), sel)
            if addr == ARB_GAS_INFO_PRECOMPILE && sel == getCollectTipsCall::SELECTOR =>
        {
            match state.tip_mode {
                MockTipMode::ArbGasInfoTrue => Some(getCollectTipsCall::abi_encode_returns(&true)),
                MockTipMode::ArbGasInfoFalse => {
                    Some(getCollectTipsCall::abi_encode_returns(&false))
                }
                MockTipMode::ArbGasInfoRevertArbOwnerTrue | MockTipMode::BothRevertPreV60 => None,
            }
        }
        (Some(addr), sel)
            if addr == ARB_OWNER_PUBLIC_PRECOMPILE && sel == getCollectTipsCall::SELECTOR =>
        {
            match state.tip_mode {
                MockTipMode::ArbGasInfoTrue | MockTipMode::ArbGasInfoRevertArbOwnerTrue => {
                    Some(getCollectTipsCall::abi_encode_returns(&true))
                }
                MockTipMode::ArbGasInfoFalse => {
                    Some(getCollectTipsCall::abi_encode_returns(&false))
                }
                MockTipMode::BothRevertPreV60 => None,
            }
        }
        _ => None,
    };

    encoded.map_or_else(
        || {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": 3, "message": "execution reverted" }
            })
        },
        |bytes| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": format!("0x{}", hex::encode(bytes))
            })
        },
    )
}

fn handle_mock_pinned_state_read(
    id: &Value,
    method: &str,
    params: &[Value],
    state: &MockNitroRpcState,
) -> Value {
    let addr = params
        .first()
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Address>().ok());
    let pin_param = if method == "eth_getStorageAt" {
        params.get(2)
    } else {
        params.get(1)
    };
    let block_hash = pin_param
        .and_then(|v| v.get("blockHash"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<B256>().ok());
    let require_canonical = pin_param
        .and_then(|v| v.get("requireCanonical"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if !require_canonical {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": "missing EIP-1898 requireCanonical=true pin" }
        });
    }

    let (Some(addr), Some(block_hash)) = (addr, block_hash) else {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": "invalid address or blockHash" }
        });
    };
    let Some(block_data) = state.blocks_by_hash.get(&block_hash) else {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": "unknown pinned blockHash" }
        });
    };
    let acct = block_data.accounts.get(&addr);

    let result_str = match method {
        "eth_getBalance" => {
            let bal = acct.map_or(U256::ZERO, |a| a.balance);
            format!("0x{bal:x}")
        }
        "eth_getTransactionCount" => {
            let nonce = acct.map_or(0u64, |a| a.nonce);
            format!("0x{nonce:x}")
        }
        "eth_getCode" => {
            let code = acct.map_or(&[][..], |a| a.code.as_ref());
            format!("0x{}", hex::encode(code))
        }
        "eth_getStorageAt" => {
            let slot = params
                .get(1)
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("0x"))
                .and_then(|h| U256::from_str_radix(h, 16).ok())
                .unwrap_or(U256::ZERO);
            let val = acct
                .and_then(|a| a.storage.get(&slot).copied())
                .unwrap_or(U256::ZERO);
            format!("0x{val:064x}")
        }
        _ => "0x0".to_owned(),
    };

    json!({ "jsonrpc": "2.0", "id": id, "result": result_str })
}

fn parse_param_b256(param: Option<&Value>) -> Option<B256> {
    param.and_then(Value::as_str)?.parse::<B256>().ok()
}

fn make_mock_block_json(
    number: u64,
    hash: B256,
    parent_hash: B256,
    timestamp: u64,
    txs: &Value,
) -> Value {
    json!({
        "number": format!("0x{number:x}"),
        "hash": format!("{hash:#x}"),
        "parentHash": format!("{parent_hash:#x}"),
        "stateRoot": format!("{:#x}", B256::repeat_byte(0x55)),
        "timestamp": format!("0x{timestamp:x}"),
        "baseFeePerGas": "0x989680",
        "mixHash": format!("{:#x}", B256::repeat_byte(0x77)),
        "transactions": txs
    })
}

// =================================================================================================
// Loopback Mock Nitro WebSocket Relay Server
// =================================================================================================

struct NitroHeaderCheck {
    expected_auth: Option<String>,
}

impl tokio_tungstenite::tungstenite::handshake::server::Callback for NitroHeaderCheck {
    fn on_request(self, req: &Request, resp: Response) -> Result<Response, ErrorResponse> {
        let chain_ok = req
            .headers()
            .get(NITRO_HEADER_CHAIN_ID)
            .and_then(|v| v.to_str().ok())
            == Some("42161");
        let ver_ok = req
            .headers()
            .get(NITRO_HEADER_FEED_CLIENT_VERSION)
            .and_then(|v| v.to_str().ok())
            == Some("2");
        let auth_ok = self.expected_auth.as_deref().is_none_or(|expected| {
            req.headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                == Some(expected)
        });
        if chain_ok && ver_ok && auth_ok {
            Ok(resp)
        } else {
            Err(ErrorResponse::new(Some("missing nitro headers".to_owned())))
        }
    }
}

async fn spawn_mock_ws_relay(
    sessions: Vec<Vec<String>>,
    expected_auth: Option<String>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback ws relay");
    let addr = listener.local_addr().expect("ws local addr");
    let sessions = Arc::new(sessions);
    let session_idx = Arc::new(AtomicUsize::new(0));
    let seen_connections = Arc::new(AtomicUsize::new(0));
    let seen_clone = Arc::clone(&seen_connections);

    tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let idx = session_idx.fetch_add(1, Ordering::SeqCst);
            seen_clone.fetch_add(1, Ordering::SeqCst);
            let frames = sessions.get(idx).cloned().unwrap_or_default();
            let auth_check = expected_auth.clone();
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                let ws_res = accept_hdr_async(
                    stream,
                    NitroHeaderCheck {
                        expected_auth: auth_check,
                    },
                )
                .await;
                let Ok(mut ws) = ws_res else {
                    return;
                };
                for frame_text in frames {
                    if ws.send(Message::Text(frame_text.into())).await.is_err() {
                        return;
                    }
                }
                let _ = ws.close(None).await;
            });
        }
    });
    (addr, seen_connections)
}

// =================================================================================================
// E2E Tests
// =================================================================================================

struct E2eFixture {
    rpc_state: Arc<MockNitroRpcState>,
    ws_frame_json: String,
    seq_addr: Address,
    sender_addr: Address,
    recipient_addr: Address,
    stylus_addr: Address,
    stylus_code: Bytes,
    block_100_hash: B256,
    block_101_hash: B256,
}

struct Block101MockParams<'a> {
    block_100_hash: B256,
    block_101_hash: B256,
    sender_addr: Address,
    recipient_addr: Address,
    stylus_addr: Address,
    stylus_code: &'a Bytes,
    raw_tx0: &'a Bytes,
    tx0_hash: B256,
}

#[expect(
    clippy::too_many_lines,
    reason = "integration test block fixture constructs block JSON, receipts JSON, and traces JSON"
)]
fn build_block_101_mock(
    p: &Block101MockParams<'_>,
    accounts_101: HashMap<Address, MockAccountState>,
) -> MockBlockData {
    // Realistic Arbitrum system tx (type 0x69) raw envelope with hash = keccak256(raw).
    let sys_raw = Bytes::from_static(&[0x69, 0xc4, 0x80, 0x80, 0x80, 0x80]);
    let sys_tx_hash = keccak256(&sys_raw);
    let trace_101 = vec![
        PrestateTxTraceEntry {
            tx_hash: Some(p.tx0_hash),
            result: Some(PrestateDiffFrame {
                pre: BTreeMap::from([(
                    ARB_GAS_INFO_PRECOMPILE,
                    PrestateAccountState {
                        storage: BTreeMap::from([(U256::from(1u64), U256::from(10u64))]),
                        ..PrestateAccountState::default()
                    },
                )]),
                post: BTreeMap::from([
                    (
                        p.stylus_addr,
                        PrestateAccountState {
                            balance: Some(U256::ZERO),
                            nonce: Some(1),
                            code: Some(Bytes::clone(p.stylus_code)),
                            storage: BTreeMap::from([(U256::from(0u64), U256::from(88u64))]),
                        },
                    ),
                    (
                        ARB_GAS_INFO_PRECOMPILE,
                        PrestateAccountState {
                            storage: BTreeMap::from([(U256::from(1u64), U256::from(11u64))]),
                            ..PrestateAccountState::default()
                        },
                    ),
                ]),
            }),
            error: None,
        },
        PrestateTxTraceEntry {
            tx_hash: Some(sys_tx_hash),
            result: Some(PrestateDiffFrame::default()),
            error: None,
        },
    ];

    MockBlockData {
        block_json: make_mock_block_json(
            101,
            p.block_101_hash,
            p.block_100_hash,
            1_796_350_002,
            &json!([
                {
                    "hash": format!("{:#x}", p.tx0_hash),
                    "from": format!("{:#x}", p.sender_addr),
                    "to": format!("{:#x}", p.recipient_addr),
                    "type": "0x2",
                    "transactionIndex": "0x0",
                    "raw": format!("0x{}", hex::encode(p.raw_tx0)),
                    "input": "0x"
                },
                {
                    "hash": format!("{sys_tx_hash:#x}"),
                    "from": format!("{:#x}", p.sender_addr),
                    "to": format!("{:#x}", p.stylus_addr),
                    "type": "0x69",
                    "transactionIndex": "0x1",
                    "raw": format!("0x{}", hex::encode(&sys_raw)),
                    "input": "0x"
                }
            ]),
        ),
        receipts_json: json!([
            {
                "transactionHash": format!("{:#x}", p.tx0_hash),
                "transactionIndex": "0x0",
                "blockNumber": "0x65",
                "blockHash": format!("{:#x}", p.block_101_hash),
                "status": "0x1",
                "gasUsed": "0x5208",
                "logs": [
                    {
                        "address": format!("{:#x}", p.stylus_addr),
                        "topics": [format!("{:#x}", B256::repeat_byte(0xee))],
                        "data": "0xdead",
                        "blockNumber": "0x65",
                        "transactionHash": format!("{:#x}", p.tx0_hash),
                        "transactionIndex": "0x0",
                        "logIndex": "0x0",
                        "removed": false
                    }
                ]
            },
            {
                "transactionHash": format!("{sys_tx_hash:#x}"),
                "transactionIndex": "0x1",
                "blockNumber": "0x65",
                "blockHash": format!("{:#x}", p.block_101_hash),
                "status": "0x1",
                "gasUsed": "0x10000",
                "logs": []
            }
        ]),
        traces_json: serde_json::to_value(trace_101).expect("serialize traces"),
        accounts: accounts_101,
    }
}

fn empty_mock_block(
    number: u64,
    hash: B256,
    parent_hash: B256,
    timestamp: u64,
    accounts: HashMap<Address, MockAccountState>,
) -> MockBlockData {
    MockBlockData {
        block_json: make_mock_block_json(number, hash, parent_hash, timestamp, &json!([])),
        receipts_json: json!([]),
        traces_json: json!([]),
        accounts,
    }
}

fn build_e2e_ws_frame(seq_sk: &SigningKey, raw_tx0: &Bytes, raw_tx1: &Bytes) -> String {
    let mut signed_item = vec![L2MessageKind::SignedTx.as_u8()];
    signed_item.extend_from_slice(raw_tx1);
    let ws_frame = BroadcastMessage {
        version: NITRO_BROADCAST_FEED_VERSION,
        messages: vec![
            build_signed_broadcast_item(
                1000,
                5,
                L1MessageKind::L2Message,
                &wrap_brotli_signed_tx(raw_tx0),
                seq_sk,
            ),
            build_signed_broadcast_item(
                1001,
                5,
                L1MessageKind::L2Message,
                &wrap_brotli_batch(&[signed_item, vec![L2MessageKind::Heartbeat.as_u8()]]),
                seq_sk,
            ),
        ],
        confirmed_sequence_number_message: Some(ConfirmedSequenceNumberMessage {
            sequence_number: 999,
        }),
    };
    serde_json::to_string(&ws_frame).expect("serialize ws frame")
}

fn build_e2e_ws_and_rpc_fixture() -> E2eFixture {
    let (seq_sk, seq_addr) = test_key(0x11);
    let (sender_sk, sender_addr) = test_key(0x22);
    let recipient_addr = Address::repeat_byte(0x33);
    let stylus_addr = Address::repeat_byte(0x57);
    let stylus_code = Bytes::from_static(&[0xEF, 0xF0, 0x00, 0x01, 0x00, 0x61, 0x73, 0x6d]);
    assert!(
        is_stylus_wasm_bytecode(&stylus_code),
        "fixture must carry Stylus 0xEFF000 prefix"
    );

    let block_99_hash = B256::repeat_byte(0x99);
    let block_100_hash = B256::repeat_byte(0xa0);
    let block_101_hash = B256::repeat_byte(0xa1);
    let (raw_tx0, tx0_hash) =
        sign_legacy_transfer_any_chain(&sender_sk, 0, recipient_addr, U256::from(1_000_000u64));
    let (raw_tx1, _tx1_hash) =
        sign_legacy_transfer_any_chain(&sender_sk, 1, recipient_addr, U256::from(2_000_000u64));
    let ws_frame_json = build_e2e_ws_frame(&seq_sk, &raw_tx0, &raw_tx1);

    let accounts_100 = HashMap::from([
        (
            sender_addr,
            MockAccountState {
                balance: U256::from(10_000_000_000_000_000u64),
                nonce: 0,
                code: Bytes::new(),
                storage: BTreeMap::new(),
            },
        ),
        (
            recipient_addr,
            MockAccountState {
                balance: U256::from(500_000u64),
                nonce: 0,
                code: Bytes::new(),
                storage: BTreeMap::from([(U256::from(7u64), U256::from(1234u64))]),
            },
        ),
    ]);
    let mut accounts_101 = accounts_100.clone();
    accounts_101.insert(
        stylus_addr,
        MockAccountState {
            balance: U256::ZERO,
            nonce: 1,
            code: Bytes::clone(&stylus_code),
            storage: BTreeMap::from([(U256::from(0u64), U256::from(88u64))]),
        },
    );

    let block_101 = build_block_101_mock(
        &Block101MockParams {
            block_100_hash,
            block_101_hash,
            sender_addr,
            recipient_addr,
            stylus_addr,
            stylus_code: &stylus_code,
            raw_tx0: &raw_tx0,
            tx0_hash,
        },
        accounts_101,
    );
    let blocks_by_hash = HashMap::from([
        (
            block_99_hash,
            empty_mock_block(99, block_99_hash, B256::ZERO, 1_796_350_000, HashMap::new()),
        ),
        (
            block_100_hash,
            empty_mock_block(
                100,
                block_100_hash,
                block_99_hash,
                1_796_350_001,
                accounts_100,
            ),
        ),
        (block_101_hash, block_101),
    ]);

    E2eFixture {
        rpc_state: Arc::new(MockNitroRpcState {
            tip_mode: MockTipMode::ArbGasInfoTrue,
            arbos_version: ARBOS_V60_VERSION_NUMBER,
            blocks_by_hash,
            blocks_by_number: HashMap::from([
                (99, block_99_hash),
                (100, block_100_hash),
                (101, block_101_hash),
            ]),
        }),
        ws_frame_json,
        seq_addr,
        sender_addr,
        recipient_addr,
        stylus_addr,
        stylus_code,
        block_100_hash,
        block_101_hash,
    }
}

async fn verify_layer0_bridge_reads(
    reader_100: hpm_exex_core::NitroStateHandle,
    recipient: Address,
) {
    let (pre_recipient, absent, prev_hash, pre_slot) = tokio::task::spawn_blocking(move || {
        (
            reader_100.basic_account(recipient).expect("recipient"),
            reader_100
                .basic_account(Address::repeat_byte(0xf1))
                .expect("absent"),
            reader_100.block_hash(99).expect("block 99 hash"),
            reader_100
                .storage_at(recipient, U256::from(7u64))
                .expect("slot 7"),
        )
    })
    .await
    .expect("join blocking");
    assert_eq!(
        pre_recipient.expect("recipient exists").balance,
        U256::from(500_000u64),
        "pinned Layer-0 recipient balance mismatch"
    );
    assert_eq!(absent, None, "TMPO19-13 absent account must return None");
    assert_eq!(
        prev_hash,
        B256::repeat_byte(0x99),
        "historical block 99 hash mismatch"
    );
    assert_eq!(
        pre_slot,
        U256::from(1234u64),
        "pinned Layer-0 storage slot mismatch"
    );
}

async fn apply_preconf_events_to_stack(
    mut stack: StateOverlayStack,
    pin: OverlayPin,
    events: [ChainFeedEvent; 2],
) -> (StateOverlayStack, Vec<PreconfApplyOutcome>) {
    // Note: `hpm_sim::ChainSimulator::for_header` initializes `ArbitrumSimContext.da_model` to
    // `None` (currently `pub(crate)` in `hpm-sim`), so we execute pure EVM speculative state
    // derivation on `evm2 1.0.0` via `EthereumMainnet` header rules with the exact Layer-0
    // `CanonicalStateReader::NitroLocalIpc` backing database.
    let mut evm_hdr = pin.to_snapshot_header(None);
    evm_hdr.chain = Chain::EthereumMainnet;
    let evm_sim = ChainSimulator::for_header(
        evm_hdr,
        SimulationBlockMode::HypotheticalChildBlock {
            next_block_number: 101,
            next_timestamp: 1_796_350_002,
            next_base_fee: Some(10_000_000),
        },
        Address::ZERO,
        BaseL1FeeConfig::zero(100),
    )
    .expect("evm2 simulator");
    tokio::task::spawn_blocking(move || {
        let mut applied = Vec::new();
        for ev in events {
            if let ChainFeedEvent::PreconfDelta {
                parent_block_hash,
                payload_id,
                preconf_index,
                timestamp_ms,
                txs_raw_rlp,
                ..
            } = ev
            {
                let outcome = stack
                    .apply_preconf_subblock(
                        &evm_sim,
                        PreconfSubblock {
                            parent_block_hash,
                            payload_id,
                            preconf_index,
                            timestamp_ms,
                            txs_raw_rlp: &txs_raw_rlp,
                        },
                        DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                    )
                    .expect("apply preconf subblock");
                applied.push(outcome);
            }
        }
        (stack, applied)
    })
    .await
    .expect("join preconf")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_loopback_ws_and_rpc_into_state_overlay_stack() {
    let fx = build_e2e_ws_and_rpc_fixture();
    let rpc_addr = spawn_mock_nitro_rpc(Arc::clone(&fx.rpc_state)).await;
    let (ws_addr, _conns) = spawn_mock_ws_relay(vec![vec![fx.ws_frame_json.clone()]], None).await;
    let rpc_client =
        NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{rpc_addr}")).expect("cfg"))
            .expect("rpc client");

    let (nitro_handle_100, _bridge_guard_100) =
        NitroRpcStateBridge::spawn(&rpc_client, 100, fx.block_100_hash, 32, Vec::new())
            .expect("spawn bridge 100");
    let pin_100 = OverlayPin::from_block_ref(
        BlockRef {
            chain: Chain::ArbitrumOne,
            number: 100,
            hash: fx.block_100_hash,
            parent_hash: B256::repeat_byte(0x99),
            state_root: B256::repeat_byte(0x55),
            timestamp: 1_796_350_001,
        },
        10_000_000,
        B256::repeat_byte(0x77),
        0,
    );
    verify_layer0_bridge_reads(nitro_handle_100.share(), fx.recipient_addr).await;
    let stack = StateOverlayStack::new(
        pin_100,
        CanonicalStateReader::NitroLocalIpc(nitro_handle_100),
    );

    let mut client = build_e2e_feed_client(ws_addr, fx.seq_addr, &rpc_client, pin_100);
    let (tx, mut rx) = client.bounded_event_channel();
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let run_res = client.run_once(&tx, &mut shutdown_rx).await;
    assert!(matches!(run_res, Err(ref e) if e.diag_code() == DiagCode::E9004));

    let ev0 = rx.recv().await.expect("preconf 0");
    let ev1 = rx.recv().await.expect("preconf 1");
    let (mut stack, outcomes) = apply_preconf_events_to_stack(stack, pin_100, [ev0, ev1]).await;
    assert!(matches!(
        outcomes.as_slice(),
        [
            PreconfApplyOutcome::Applied {
                preconf_index: 0,
                tx_count: 1,
                ..
            },
            PreconfApplyOutcome::Applied {
                preconf_index: 1,
                tx_count: 1,
                ..
            }
        ]
    ));
    assert_eq!(
        stack
            .basic_account(fx.recipient_addr)
            .expect("recipient post-preconf")
            .expect("recipient present")
            .balance,
        U256::from(3_500_000u64)
    );
    assert_eq!(
        stack
            .basic_account(fx.sender_addr)
            .expect("sender post-preconf")
            .expect("sender present")
            .nonce,
        2
    );

    let summary = client
        .reconcile_canonical_block(fx.block_101_hash, &tx)
        .await
        .expect("reconcile block 101")
        .expect("new block 101 must emit canonical summary");
    assert_eq!(summary.delayed_or_system_tx_count, 1);
    assert_eq!(
        summary.arbos_precompiles_touched,
        vec![ARB_GAS_INFO_PRECOMPILE]
    );
    assert_eq!(
        summary.stylus_mutations.first().map(|m| m.address),
        Some(fx.stylus_addr)
    );

    let canonical_ev = rx.recv().await.expect("canonical committed event");
    verify_canonical_commit_and_stylus_code(
        &mut stack,
        &rpc_client,
        fx.block_101_hash,
        &fx.stylus_code,
        canonical_ev,
    );
}

fn verify_canonical_commit_and_stylus_code(
    stack: &mut StateOverlayStack,
    rpc_client: &NitroRpcClient,
    block_101_hash: B256,
    stylus_code: &Bytes,
    canonical_ev: ChainFeedEvent,
) {
    let ChainFeedEvent::CanonicalCommitted { blocks, diff, .. } = canonical_ev else {
        assert!(
            matches!(canonical_ev, ChainFeedEvent::CanonicalCommitted { .. }),
            "expected CanonicalCommitted, got {canonical_ev:?}"
        );
        return;
    };
    let frame_101 = blocks.first().expect("frame 101");
    let (nitro_handle_101, _bridge_guard_101) = NitroRpcStateBridge::spawn(
        rpc_client,
        101,
        block_101_hash,
        32,
        diff.deployed_codes.clone(),
    )
    .expect("spawn bridge 101");
    stack
        .commit_canonical_block(
            frame_101,
            CanonicalStateReader::NitroLocalIpc(nitro_handle_101),
        )
        .expect("commit canonical block 101");
    assert_eq!(
        stack.pin().canonical_block_number,
        101,
        "stack canonical pin must advance to block 101"
    );
    assert_eq!(
        stack.pin().preconf_index,
        None,
        "canonical commit must clear Layer-1 preconf_index"
    );

    let stylus_bytes = stack
        .code_by_hash(keccak256(stylus_code))
        .expect("load Stylus 0xEFF000 bytecode via code_by_hash");
    assert_eq!(
        stylus_bytes.original_byte_slice(),
        stylus_code.as_ref(),
        "Stylus bytecode loaded via code_by_hash must match deployed bytes"
    );
    assert!(
        is_stylus_wasm_bytecode(stylus_bytes.original_byte_slice()),
        "reconciled code_by_hash bytes must retain Stylus 0xEFF000 prefix"
    );
}

fn build_e2e_feed_client(
    ws_addr: SocketAddr,
    seq_addr: Address,
    rpc_client: &NitroRpcClient,
    pin_100: OverlayPin,
) -> NitroFeedClient {
    let mut feed_cfg = NitroFeedConfig::local(&format!("ws://{ws_addr}")).expect("ws cfg");
    feed_cfg.expected_sequencer_signer = Some(seq_addr);
    feed_cfg.initial_sequence_number = Some(1000);
    let mut reconciler = NitroCanonicalReconciler::new(rpc_client.share(), 16);
    reconciler.seed_canonical_tip(pin_100.to_block_ref());
    NitroFeedClient::new(feed_cfg)
        .expect("feed client")
        .with_reconciler(reconciler)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_arbgasinfo_get_collect_tips_pga_vs_fcfs_and_fallback() {
    let cases = [
        (
            MockTipMode::ArbGasInfoTrue,
            ARBOS_V60_VERSION_NUMBER,
            true,
            ArbitrumOrderingMode::PriorityGasAuction {
                round_interval_ms: ARBITRUM_PGA_ROUND_INTERVAL_MS,
            },
        ),
        (
            MockTipMode::ArbGasInfoFalse,
            ARBOS_V60_VERSION_NUMBER,
            false,
            ArbitrumOrderingMode::FirstComeFirstServed,
        ),
        (
            MockTipMode::ArbGasInfoRevertArbOwnerTrue,
            ARBOS_V60_VERSION_NUMBER,
            true,
            ArbitrumOrderingMode::PriorityGasAuction {
                round_interval_ms: ARBITRUM_PGA_ROUND_INTERVAL_MS,
            },
        ),
        (
            MockTipMode::BothRevertPreV60,
            110,
            false,
            ArbitrumOrderingMode::FirstComeFirstServed,
        ),
    ];

    for (tip_mode, arbos_version, expected_tips, expected_mode) in cases {
        let state = Arc::new(MockNitroRpcState {
            tip_mode,
            arbos_version,
            blocks_by_hash: HashMap::new(),
            blocks_by_number: HashMap::new(),
        });
        let addr = spawn_mock_nitro_rpc(state).await;
        let rpc =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr}")).expect("cfg"))
                .expect("client");
        let snapshot = rpc.probe_fee_mode("latest").await.expect("probe fee mode");
        assert_eq!(snapshot.collects_tips, expected_tips);
        assert_eq!(snapshot.ordering_mode, expected_mode);
        assert_eq!(
            snapshot.da_model,
            RollupDaModel::ArbitrumNitro {
                l1_base_fee_estimate_wei: 20_000_000_000,
                per_l1_calldata_byte_wei: 1_200_000_000,
                l2_base_fee_wei: 10_000_000,
                brotli_level: 1,
                collects_tips: expected_tips,
            }
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_canonical_reorg_emits_canonical_reorged_with_exact_ancestry() {
    let ancestor_100 = B256::repeat_byte(0x10);
    let orphaned_101 = B256::repeat_byte(0x11);
    let replacement_101 = B256::repeat_byte(0x21);
    let replacement_102 = B256::repeat_byte(0x22);

    let blocks_by_hash = HashMap::from([
        (
            ancestor_100,
            empty_mock_block(
                100,
                ancestor_100,
                B256::repeat_byte(0x09),
                1_796_351_000,
                HashMap::new(),
            ),
        ),
        (
            orphaned_101,
            empty_mock_block(
                101,
                orphaned_101,
                ancestor_100,
                1_796_351_001,
                HashMap::new(),
            ),
        ),
        (
            replacement_101,
            empty_mock_block(
                101,
                replacement_101,
                ancestor_100,
                1_796_351_002,
                HashMap::new(),
            ),
        ),
        (
            replacement_102,
            empty_mock_block(
                102,
                replacement_102,
                replacement_101,
                1_796_351_003,
                HashMap::new(),
            ),
        ),
    ]);

    let rpc_addr = spawn_mock_nitro_rpc(Arc::new(MockNitroRpcState {
        tip_mode: MockTipMode::ArbGasInfoTrue,
        arbos_version: ARBOS_V60_VERSION_NUMBER,
        blocks_by_hash,
        blocks_by_number: HashMap::new(),
    }))
    .await;
    let rpc =
        NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{rpc_addr}")).expect("cfg"))
            .expect("client");
    let mut reconciler = NitroCanonicalReconciler::new(rpc, 16);

    let (ev_100, _) = reconciler
        .reconcile_and_build_event(ancestor_100)
        .await
        .expect("commit 100")
        .expect("block 100 emits event");
    assert!(matches!(ev_100, ChainFeedEvent::CanonicalCommitted { .. }));
    let (ev_orphaned, _) = reconciler
        .reconcile_and_build_event(orphaned_101)
        .await
        .expect("commit orphaned 101")
        .expect("block 101 emits event");
    assert!(matches!(
        ev_orphaned,
        ChainFeedEvent::CanonicalCommitted { .. }
    ));

    let (reorg_ev, _) = reconciler
        .reconcile_and_build_event(replacement_102)
        .await
        .expect("reorg to replacement 102")
        .expect("reorg emits event");
    assert!(matches!(
        reorg_ev,
        ChainFeedEvent::CanonicalReorged {
            ref reverted_blocks,
            ref committed_blocks,
            ..
        } if reverted_blocks.len() == 1
            && reverted_blocks.first().is_some_and(|b| b.hash == orphaned_101)
            && committed_blocks.len() == 2
            && committed_blocks.first().is_some_and(|b| b.header.hash == replacement_101)
            && committed_blocks.get(1).is_some_and(|b| b.header.hash == replacement_102)
    ));
    assert_eq!(reconciler.tip().map(|t| t.hash), Some(replacement_102));
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end async WebSocket reconnect and canonical catch-up gating scenario"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_ws_reconnect_recovers_from_e9004_sequence_gap() {
    let (seq_sk, seq_addr) = test_key(0x61);
    let (sender_sk, _) = test_key(0x62);
    let to = Address::repeat_byte(0x63);

    let (tx0, _) = sign_eip1559_transfer(&sender_sk, 0, to, U256::from(1u64));
    let (tx1, _) = sign_eip1559_transfer(&sender_sk, 1, to, U256::from(2u64));
    let (tx2, _) = sign_eip1559_transfer(&sender_sk, 2, to, U256::from(3u64));

    // Session 1: sends seq 10, then jumps to seq 12 -> triggers E9004 sequence gap!
    let s1_msg10 = serde_json::to_string(&BroadcastMessage {
        version: NITRO_BROADCAST_FEED_VERSION,
        messages: vec![build_signed_broadcast_item(
            10,
            0,
            L1MessageKind::L2Message,
            &wrap_brotli_signed_tx(&tx0),
            &seq_sk,
        )],
        confirmed_sequence_number_message: None,
    })
    .expect("s1 msg10");
    let s1_gap12 = serde_json::to_string(&BroadcastMessage {
        version: NITRO_BROADCAST_FEED_VERSION,
        messages: vec![build_signed_broadcast_item(
            12,
            0,
            L1MessageKind::L2Message,
            &wrap_brotli_signed_tx(&tx1),
            &seq_sk,
        )],
        confirmed_sequence_number_message: None,
    })
    .expect("s1 gap12");

    // Session 2: resumes cleanly at seq 12 and 13 after backoff reconnect!
    let s2_resumed = serde_json::to_string(&BroadcastMessage {
        version: NITRO_BROADCAST_FEED_VERSION,
        messages: vec![
            build_signed_broadcast_item(
                12,
                0,
                L1MessageKind::L2Message,
                &wrap_brotli_signed_tx(&tx1),
                &seq_sk,
            ),
            build_signed_broadcast_item(
                13,
                0,
                L1MessageKind::L2Message,
                &wrap_brotli_signed_tx(&tx2),
                &seq_sk,
            ),
        ],
        confirmed_sequence_number_message: None,
    })
    .expect("s2 resumed");

    let (ws_addr, conns) =
        spawn_mock_ws_relay(vec![vec![s1_msg10, s1_gap12], vec![s2_resumed]], None).await;

    let mut cfg = NitroFeedConfig::local(&format!("ws://{ws_addr}")).expect("ws cfg");
    cfg.expected_sequencer_signer = Some(seq_addr);
    cfg.initial_sequence_number = Some(10);
    cfg.reconnect_backoff_initial = Duration::from_millis(2);
    cfg.reconnect_backoff_max = Duration::from_millis(5);
    cfg.max_reconnect_attempts = Some(3);

    let parent_before = B256::repeat_byte(0x41);
    let parent_after = B256::repeat_byte(0x42);
    let (parent_tx, parent_rx) = watch::channel(parent_before);

    let mut client = NitroFeedClient::new(cfg)
        .expect("client")
        .with_canonical_parent_watch(parent_rx);
    let telemetry = client.telemetry_handle();
    let (tx, mut rx) = client.bounded_event_channel();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let runner =
        tokio::spawn(async move { client.run_with_reconnect(&tx, &mut shutdown_rx).await });

    // First preconf arrives anchored to parent_before.
    let ev0 = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for initial preconf")
        .expect("event channel open");
    assert!(matches!(
        ev0,
        ChainFeedEvent::PreconfDelta {
            parent_block_hash,
            preconf_index: 0,
            ..
        } if parent_block_hash == parent_before
    ));

    // Wait until the E9004 sequence gap places the feed into AwaitingCanonicalSync.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !telemetry.awaiting_canonical_sync() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for AwaitingCanonicalSync after E9004 sequence gap"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    // D2-18: While canonical parent has NOT advanced past parent_before, NO post-gap PreconfDelta
    // may be emitted over the obsolete canonical parent! (20 ms = 4x max backoff window.)
    assert!(
        tokio::time::timeout(Duration::from_millis(20), rx.recv())
            .await
            .is_err(),
        "post-gap preconfirmations must remain suppressed until canonical catches up"
    );
    assert_eq!(conns.load(Ordering::SeqCst), 1);

    // Advance canonical state to parent_after -> client re-anchors, reconnects, and emits seq 12 & 13
    // cleanly anchored to parent_after!
    parent_tx
        .send(parent_after)
        .expect("publish new canonical parent");

    let mut received = vec![ev0];
    for expected_idx in 0u32..2 {
        let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting for recovered event")
            .expect("event channel open");
        assert!(matches!(
            ev,
            ChainFeedEvent::PreconfDelta {
                parent_block_hash,
                preconf_index,
                ..
            } if parent_block_hash == parent_after && preconf_index == expected_idx
        ));
        received.push(ev);
    }
    let _ = shutdown_tx.send(true);
    let _ = runner.await.expect("join runner");

    assert_eq!(received.len(), 3);
    let snap = telemetry.snapshot();
    assert_eq!(snap.sequence_gaps_e9004, 1);
    assert!(snap.reconnect_count >= 1);
    assert!(!telemetry.awaiting_canonical_sync());
    assert!(conns.load(Ordering::SeqCst) >= 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_ws_tampered_ecdsa_signature_fails_closed_with_e9006() {
    let (seq_sk, seq_addr) = test_key(0x71);
    let (sender_sk, _) = test_key(0x72);
    let (raw_tx, _) =
        sign_eip1559_transfer(&sender_sk, 0, Address::repeat_byte(0x73), U256::from(1u64));

    let mut item = build_signed_broadcast_item(
        1,
        0,
        L1MessageKind::L2Message,
        &wrap_brotli_signed_tx(&raw_tx),
        &seq_sk,
    );
    let mut sig_bytes = BASE64_STANDARD
        .decode(item.signature.as_ref().expect("sig"))
        .expect("decode");
    if let Some(b) = sig_bytes.get_mut(5) {
        *b ^= 0x80;
    }
    item.signature = Some(BASE64_STANDARD.encode(sig_bytes));

    let tampered_json = serde_json::to_string(&BroadcastMessage {
        version: NITRO_BROADCAST_FEED_VERSION,
        messages: vec![item],
        confirmed_sequence_number_message: None,
    })
    .expect("json");
    let (ws_addr, conns) = spawn_mock_ws_relay(vec![vec![tampered_json]], None).await;

    let mut cfg = NitroFeedConfig::local(&format!("ws://{ws_addr}")).expect("cfg");
    cfg.expected_sequencer_signer = Some(seq_addr);
    cfg.max_reconnect_attempts = Some(5);

    let mut client = NitroFeedClient::new(cfg).expect("client");
    let telemetry = client.telemetry_handle();
    let (tx, mut rx) = client.bounded_event_channel();
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let err = client
        .run_with_reconnect(&tx, &mut shutdown_rx)
        .await
        .expect_err("tampered signature must fail closed immediately");
    assert_eq!(err.diag_code(), DiagCode::E9006);
    assert!(err.is_signature_failure());
    let snap = telemetry.snapshot();
    assert_eq!(snap.signature_rejections_e9006, 1);
    assert_eq!(snap.reconnect_count, 0);
    assert_eq!(snap.preconf_events_emitted, 0);
    assert_eq!(conns.load(Ordering::SeqCst), 1);
    assert!(rx.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_ws_fast_feed_auth_redaction_and_bounded_backpressure() {
    let (seq_sk, seq_addr) = test_key(0x81);
    let (sender_sk, _) = test_key(0x82);
    let to = Address::repeat_byte(0x83);
    let secret_token = "Bearer super-secret-local-fast-feed-token";

    let mut frames = Vec::new();
    for i in 0u64..4 {
        let (raw_tx, _) = sign_eip1559_transfer(&sender_sk, i, to, U256::from(10u64));
        let frame = BroadcastMessage {
            version: NITRO_BROADCAST_FEED_VERSION,
            messages: vec![build_signed_broadcast_item(
                i,
                0,
                L1MessageKind::L2Message,
                &wrap_brotli_signed_tx(&raw_tx),
                &seq_sk,
            )],
            confirmed_sequence_number_message: None,
        };
        frames.push(serde_json::to_string(&frame).expect("frame json"));
    }

    let (fast_addr, _conns) =
        spawn_mock_ws_relay(vec![frames], Some(secret_token.to_owned())).await;

    let mut cfg = NitroFeedConfig::local("ws://127.0.0.1:9642").expect("relay cfg");
    cfg.fast_feed_url = Some(Url::parse(&format!("ws://{fast_addr}")).expect("fast url"));
    cfg.fast_feed_auth_header = Some(secret_token.to_owned());
    cfg.expected_sequencer_signer = Some(seq_addr);
    cfg.event_channel_capacity = 1; // Strict backpressure!

    // Secret Fast Feed token MUST NEVER leak in Debug logs!
    let debug_str = format!("{cfg:?}");
    assert!(!debug_str.contains("super-secret-local-fast-feed-token"));
    assert!(debug_str.contains("<redacted>"));

    let mut client = NitroFeedClient::new(cfg).expect("client");
    let (tx, mut rx) = client.bounded_event_channel();
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let producer = tokio::spawn(async move {
        let _ = client.run_once(&tx, &mut shutdown_rx).await;
    });

    let mut indices = Vec::new();
    for _ in 0..4 {
        let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("recv bounded event")
            .expect("channel open");
        if let ChainFeedEvent::PreconfDelta { preconf_index, .. } = ev {
            indices.push(preconf_index);
        }
    }
    let _ = producer.await;
    assert_eq!(indices, vec![0, 1, 2, 3]);
    assert_ne!(KECCAK256_EMPTY, B256::ZERO);
}

// =================================================================================================
// Concurrent Multi-Chunk Batch & Error-Isolation Fallback Tests + Empirical Release Benchmarks
// =================================================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NitroMockBatchPolicy {
    Allow,
    RejectBatch,
    PoisonSingleSlot(Address, U256),
}

struct NitroScaleMockState {
    rtt: Duration,
    policy: NitroMockBatchPolicy,
    raw_txs: Arc<HashMap<B256, Bytes>>,
    http_requests: AtomicUsize,
}

fn eval_single_nitro_rpc(state: &NitroScaleMockState, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").and_then(Value::as_array);
    match method {
        "eth_getBalance" => {
            let addr_hex = params
                .and_then(|p| p.first())
                .and_then(Value::as_str)
                .unwrap_or("");
            let seed = addr_hex.as_bytes().last().copied().map_or(1u64, u64::from);
            json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{:x}", seed.saturating_mul(1_000_000)) })
        }
        "eth_getTransactionCount" => {
            let addr_hex = params
                .and_then(|p| p.first())
                .and_then(Value::as_str)
                .unwrap_or("");
            let seed = addr_hex.as_bytes().last().copied().map_or(0u64, u64::from);
            json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{:x}", seed % 17) })
        }
        "eth_getCode" => {
            json!({ "jsonrpc": "2.0", "id": id, "result": "0x6001600055" })
        }
        "eth_getStorageAt" => {
            let addr_str = params
                .and_then(|p| p.first())
                .and_then(Value::as_str)
                .unwrap_or("");
            let slot_str = params
                .and_then(|p| p.get(1))
                .and_then(Value::as_str)
                .unwrap_or("");
            if let NitroMockBatchPolicy::PoisonSingleSlot(bad_addr, bad_slot) = state.policy {
                let parsed_addr = addr_str.parse::<Address>().ok();
                let parsed_slot = slot_str
                    .parse::<B256>()
                    .ok()
                    .map(|b| U256::from_be_bytes(b.0));
                if parsed_addr == Some(bad_addr) && parsed_slot == Some(bad_slot) {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": "pruned slot witness unavailable" }
                    });
                }
            }
            let h = keccak256(format!("{addr_str}:{slot_str}").as_bytes());
            json!({ "jsonrpc": "2.0", "id": id, "result": format!("{h:#x}") })
        }
        "eth_getRawTransactionByHash" => {
            let tx_hash_opt = params
                .and_then(|p| p.first())
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<B256>().ok());
            tx_hash_opt.and_then(|h| state.raw_txs.get(&h)).map_or_else(
                || json!({ "jsonrpc": "2.0", "id": id, "result": null }),
                |raw| json!({ "jsonrpc": "2.0", "id": id, "result": format!("{raw:#x}") }),
            )
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": "method not found" }
        }),
    }
}

async fn spawn_scale_nitro_rpc_mock(state: Arc<NitroScaleMockState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind scale nitro mock");
    let addr = listener.local_addr().expect("mock local_addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                let mut read_buf = Vec::with_capacity(4096);
                let mut resp_buf = Vec::with_capacity(4096);
                while let Some(body) = read_http_request_body(&mut stream, &mut read_buf).await {
                    st.http_requests.fetch_add(1, Ordering::SeqCst);
                    if !st.rtt.is_zero() {
                        tokio::time::sleep(st.rtt).await;
                    }
                    let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
                    let (status_line, resp_json) = parsed.as_array().map_or_else(
                        || ("HTTP/1.1 200 OK", eval_single_nitro_rpc(&st, &parsed)),
                        |arr| {
                            if st.policy == NitroMockBatchPolicy::RejectBatch {
                                (
                                    "HTTP/1.1 400 Bad Request",
                                    json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32600, "message": "batch requests disabled" } }),
                                )
                            } else {
                                let mut out = Vec::with_capacity(arr.len());
                                for item in arr {
                                    out.push(eval_single_nitro_rpc(&st, item));
                                }
                                ("HTTP/1.1 200 OK", Value::Array(out))
                            }
                        },
                    );
                    let payload = serde_json::to_vec(&resp_json).expect("encode resp");
                    resp_buf.clear();
                    let head = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        payload.len()
                    );
                    resp_buf.extend_from_slice(head.as_bytes());
                    resp_buf.extend_from_slice(&payload);
                    if stream.write_all(&resp_buf).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn make_deterministic_accounts_and_slots(
    acct_count: usize,
    slot_count: usize,
) -> (Vec<Address>, Vec<(Address, U256)>) {
    let mut accounts = Vec::with_capacity(acct_count);
    for i in 0..acct_count {
        let h = keccak256(format!("nitro-acct-{i}").as_bytes());
        accounts.push(Address::from_slice(h.as_slice().get(12..32).expect("addr")));
    }
    let mut slots = Vec::with_capacity(slot_count);
    for i in 0..slot_count {
        let owner = accounts
            .get(i % accounts.len().max(1))
            .copied()
            .unwrap_or(Address::ZERO);
        slots.push((owner, U256::from(u64::try_from(i).expect("slot idx"))));
    }
    (accounts, slots)
}

fn hash_prefetched_state(
    accounts: &[Address],
    slots: &[(Address, U256)],
    fetched: &hpm_nitro_adapter::PrefetchedNitroState,
) -> B256 {
    let mut buf = Vec::new();
    for &addr in accounts {
        buf.extend_from_slice(addr.as_slice());
        if let Some(Some(info)) = fetched.accounts.get(&addr) {
            buf.extend_from_slice(&info.balance.to_be_bytes::<32>());
            buf.extend_from_slice(&info.nonce.to_be_bytes());
            buf.extend_from_slice(info.code_hash.as_slice());
        }
    }
    for &key in slots {
        buf.extend_from_slice(key.0.as_slice());
        buf.extend_from_slice(&key.1.to_be_bytes::<32>());
        let val = fetched.storage.get(&key).copied().unwrap_or(U256::ZERO);
        buf.extend_from_slice(&val.to_be_bytes::<32>());
    }
    keccak256(&buf)
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies multi-chunk prefetch, raw-tx backfill, and mixed-batch error isolation parity in one test"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_concurrent_multichunk_prefetch_rawtx_and_isolated_fallback_parity() {
    let block_hash = B256::repeat_byte(0xAA);
    let empty_raw_txs = Arc::new(HashMap::new());

    // 1. Multi-chunk prefetch: Allow vs RejectBatch must produce identical Keccak-256 digest!
    let empty_for_part1 = Arc::clone(&empty_raw_txs);
    let part1 = async move {
        let (accounts, slots) = make_deterministic_accounts_and_slots(160, 320);
        let mock_batch = Arc::new(NitroScaleMockState {
            rtt: Duration::ZERO,
            policy: NitroMockBatchPolicy::Allow,
            raw_txs: Arc::clone(&empty_for_part1),
            http_requests: AtomicUsize::new(0),
        });
        let mock_single = Arc::new(NitroScaleMockState {
            rtt: Duration::ZERO,
            policy: NitroMockBatchPolicy::RejectBatch,
            raw_txs: empty_for_part1,
            http_requests: AtomicUsize::new(0),
        });
        let (addr_batch, addr_single) = tokio::join!(
            spawn_scale_nitro_rpc_mock(Arc::clone(&mock_batch)),
            spawn_scale_nitro_rpc_mock(Arc::clone(&mock_single)),
        );
        let client_batch = NitroRpcClient::new(
            NitroRpcConfig::local(&format!("http://{addr_batch}")).expect("cfg"),
        )
        .expect("client");
        let client_single = NitroRpcClient::new(
            NitroRpcConfig::local(&format!("http://{addr_single}")).expect("cfg"),
        )
        .expect("client");
        let (res_batch, res_single) = tokio::join!(
            client_batch.prefetch_accounts_and_slots_pinned(block_hash, &accounts, &slots),
            client_single.prefetch_accounts_and_slots_pinned(block_hash, &accounts, &slots),
        );
        let res_batch = res_batch.expect("batch prefetch");
        let res_single = res_single.expect("fallback prefetch");
        assert_eq!(
            hash_prefetched_state(&accounts, &slots, &res_batch),
            hash_prefetched_state(&accounts, &slots, &res_single),
            "multi-chunk batch prefetch and single-RPC fallback must match bit-for-bit"
        );
    };

    // 2. Multi-chunk raw tx backfill (350 txs = 4 chunks): Allow vs RejectBatch exact order parity!
    let part2 = async move {
        let (sk, _) = test_key(0x55);
        let to = Address::repeat_byte(0x56);
        let mut sign_tasks = Vec::with_capacity(4);
        for chunk_idx in 0u64..4 {
            let sk_c = sk.clone();
            let start = chunk_idx.saturating_mul(88);
            let end = start.saturating_add(88).min(350);
            sign_tasks.push(tokio::task::spawn_blocking(move || {
                let mut part =
                    Vec::with_capacity(usize::try_from(end.saturating_sub(start)).unwrap_or(0));
                for i in start..end {
                    let (raw, h) =
                        sign_eip1559_transfer(&sk_c, i, to, U256::from(i.saturating_add(1)));
                    part.push((h, raw));
                }
                part
            }));
        }
        let mut raw_map = HashMap::with_capacity(350);
        let mut tx_hashes = Vec::with_capacity(350);
        for task in sign_tasks {
            for (h, raw) in task.await.expect("sign chunk") {
                raw_map.insert(h, raw);
                tx_hashes.push(h);
            }
        }
        let raw_map = Arc::new(raw_map);
        let mock_tx_batch = Arc::new(NitroScaleMockState {
            rtt: Duration::ZERO,
            policy: NitroMockBatchPolicy::Allow,
            raw_txs: Arc::clone(&raw_map),
            http_requests: AtomicUsize::new(0),
        });
        let mock_tx_single = Arc::new(NitroScaleMockState {
            rtt: Duration::ZERO,
            policy: NitroMockBatchPolicy::RejectBatch,
            raw_txs: raw_map,
            http_requests: AtomicUsize::new(0),
        });
        let (addr_tx_b, addr_tx_s) = tokio::join!(
            spawn_scale_nitro_rpc_mock(Arc::clone(&mock_tx_batch)),
            spawn_scale_nitro_rpc_mock(Arc::clone(&mock_tx_single)),
        );
        let client_tx_b = NitroRpcClient::new(
            NitroRpcConfig::local(&format!("http://{addr_tx_b}")).expect("cfg"),
        )
        .expect("client");
        let client_tx_s = NitroRpcClient::new(
            NitroRpcConfig::local(&format!("http://{addr_tx_s}")).expect("cfg"),
        )
        .expect("client");
        let (out_b, out_s) = tokio::join!(
            client_tx_b.get_raw_transactions_by_hash_batch(&tx_hashes),
            client_tx_s.get_raw_transactions_by_hash_batch(&tx_hashes),
        );
        assert_eq!(
            out_b.expect("batch raw txs"),
            out_s.expect("fallback raw txs"),
            "multi-chunk raw tx batch must match fallback in exact order"
        );
    };

    // 3. Mixed-batch per-item error isolation via NitroRpcStateBridge!
    let part3 = async move {
        let (iso_accts, iso_slots) = make_deterministic_accounts_and_slots(16, 48);
        let poisoned = *iso_slots.last().expect("poisoned slot");
        let mock_iso = Arc::new(NitroScaleMockState {
            rtt: Duration::ZERO,
            policy: NitroMockBatchPolicy::PoisonSingleSlot(poisoned.0, poisoned.1),
            raw_txs: empty_raw_txs,
            http_requests: AtomicUsize::new(0),
        });
        let addr_iso = spawn_scale_nitro_rpc_mock(Arc::clone(&mock_iso)).await;
        let client_iso =
            NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr_iso}")).expect("cfg"))
                .expect("client");
        let (handle, guard) =
            NitroRpcStateBridge::spawn(&client_iso, 100, block_hash, 128, Vec::new())
                .expect("bridge");
        let mut handles = Vec::new();
        for &acct in &iso_accts {
            let h = handle.clone();
            handles.push(tokio::task::spawn_blocking(move || {
                h.basic_account(acct).is_ok()
            }));
        }
        for (idx, &(owner, slot)) in iso_slots.iter().enumerate() {
            let h = handle.clone();
            let expect_err = idx.saturating_add(1) == iso_slots.len();
            handles.push(tokio::task::spawn_blocking(move || {
                let res = h.storage_at(owner, slot);
                if expect_err {
                    res.is_err()
                } else {
                    res.is_ok()
                }
            }));
        }
        for jh in handles {
            assert!(jh.await.expect("join"), "error-isolation mismatch");
        }
        drop(handle);
        drop(guard);
    };

    let (r1, r2, r3) = tokio::join!(
        tokio::spawn(part1),
        tokio::spawn(part2),
        tokio::spawn(part3),
    );
    r1.expect("part1 join");
    r2.expect("part2 join");
    r3.expect("part3 join");
}

#[expect(
    clippy::too_many_lines,
    reason = "empirical release benchmark covering normal, stress, and adversarial fallback Nitro workloads"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "empirical release benchmark"]
async fn bench_nitro_concurrent_batch_and_fallback_release() {
    use std::time::Instant;

    let rtt = Duration::from_millis(20);
    let block_hash = B256::repeat_byte(0xBB);

    // Workload 1 (Normal): Multi-chunk state prefetch (160 accts + 320 slots = 800 ops = 8 chunks @ 20ms RTT)
    let (accts_n, slots_n) = make_deterministic_accounts_and_slots(160, 320);
    let mock1 = Arc::new(NitroScaleMockState {
        rtt,
        policy: NitroMockBatchPolicy::Allow,
        raw_txs: Arc::new(HashMap::new()),
        http_requests: AtomicUsize::new(0),
    });
    let addr1 = spawn_scale_nitro_rpc_mock(Arc::clone(&mock1)).await;
    let c1 = NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr1}")).expect("cfg"))
        .expect("c1");
    let t1 = Instant::now();
    let p1 = c1
        .prefetch_accounts_and_slots_pinned(block_hash, &accts_n, &slots_n)
        .await
        .expect("p1");
    let ms1 = t1.elapsed().as_secs_f64() * 1_000.0;
    let h1 = hash_prefetched_state(&accts_n, &slots_n, &p1);
    println!(
        "NITRO_BENCH | Normal prefetch 8 chunks (800 ops @ 20ms RTT)      | {:8.2} ms | reqs={:3} | keccak={:#x}",
        ms1,
        mock1.http_requests.load(Ordering::SeqCst),
        h1
    );

    // Workload 2 (Stress): Multi-chunk raw-tx backfill (1,000 txs = 10 chunks @ 20ms RTT)
    let (sk, _) = test_key(0x66);
    let to = Address::repeat_byte(0x67);
    let mut raw_map = HashMap::with_capacity(1000);
    let mut tx_hashes = Vec::with_capacity(1000);
    for i in 0u64..1000 {
        let (raw, h) = sign_eip1559_transfer(&sk, i, to, U256::from(i.saturating_add(1)));
        raw_map.insert(h, raw);
        tx_hashes.push(h);
    }
    let mock2 = Arc::new(NitroScaleMockState {
        rtt,
        policy: NitroMockBatchPolicy::Allow,
        raw_txs: Arc::new(raw_map),
        http_requests: AtomicUsize::new(0),
    });
    let addr2 = spawn_scale_nitro_rpc_mock(Arc::clone(&mock2)).await;
    let c2 = NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr2}")).expect("cfg"))
        .expect("c2");
    let t2 = Instant::now();
    let raws2 = c2
        .get_raw_transactions_by_hash_batch(&tx_hashes)
        .await
        .expect("raws2");
    let ms2 = t2.elapsed().as_secs_f64() * 1_000.0;
    let mut raw_concat = Vec::new();
    for r in &raws2 {
        raw_concat.extend_from_slice(r.as_ref());
    }
    let h2 = keccak256(&raw_concat);
    println!(
        "NITRO_BENCH | Stress raw-tx backfill 10 chunks (1000 txs @ 20ms) | {:8.2} ms | reqs={:3} | keccak={:#x}",
        ms2,
        mock2.http_requests.load(Ordering::SeqCst),
        h2
    );

    // Workload 3 (Adversarial): Mixed-batch error-isolation fallback (16 accts + 48 slots = 64 items, 1 poisoned @ 20ms RTT)
    let (iso_accts, iso_slots) = make_deterministic_accounts_and_slots(16, 48);
    let poisoned = *iso_slots.last().expect("poisoned");
    let mock3 = Arc::new(NitroScaleMockState {
        rtt,
        policy: NitroMockBatchPolicy::PoisonSingleSlot(poisoned.0, poisoned.1),
        raw_txs: Arc::new(HashMap::new()),
        http_requests: AtomicUsize::new(0),
    });
    let addr3 = spawn_scale_nitro_rpc_mock(Arc::clone(&mock3)).await;
    let c3 = NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr3}")).expect("cfg"))
        .expect("c3");
    let (handle, guard) =
        NitroRpcStateBridge::spawn(&c3, 100, block_hash, 128, Vec::new()).expect("bridge");
    let t3 = Instant::now();
    let mut joins = Vec::with_capacity(64);
    for &acct in &iso_accts {
        let h = handle.clone();
        joins.push(tokio::task::spawn_blocking(move || {
            h.basic_account(acct).is_ok()
        }));
    }
    for (idx, &(owner, slot)) in iso_slots.iter().enumerate() {
        let h = handle.clone();
        let expect_err = idx.saturating_add(1) == iso_slots.len();
        joins.push(tokio::task::spawn_blocking(move || {
            let res = h.storage_at(owner, slot);
            if expect_err {
                res.is_err()
            } else {
                res.is_ok()
            }
        }));
    }
    for j in joins {
        assert!(j.await.expect("join3"), "isolation parity failed");
    }
    let ms3 = t3.elapsed().as_secs_f64() * 1_000.0;
    drop(handle);
    drop(guard);
    println!(
        "NITRO_BENCH | Adversarial error-isolation fallback (64 @ 20ms)   | {:8.2} ms | reqs={:3}",
        ms3,
        mock3.http_requests.load(Ordering::SeqCst)
    );

    // Workload 4 (Adversarial): Non-batch endpoint fallback (16 accts + 48 slots = 96 ops @ 20ms RTT)
    let mock4 = Arc::new(NitroScaleMockState {
        rtt,
        policy: NitroMockBatchPolicy::RejectBatch,
        raw_txs: Arc::new(HashMap::new()),
        http_requests: AtomicUsize::new(0),
    });
    let addr4 = spawn_scale_nitro_rpc_mock(Arc::clone(&mock4)).await;
    let c4 = NitroRpcClient::new(NitroRpcConfig::local(&format!("http://{addr4}")).expect("cfg"))
        .expect("c4");
    let t4 = Instant::now();
    let p4 = c4
        .prefetch_accounts_and_slots_pinned(block_hash, &iso_accts, &iso_slots)
        .await
        .expect("p4");
    let ms4 = t4.elapsed().as_secs_f64() * 1_000.0;
    let h4 = hash_prefetched_state(&iso_accts, &iso_slots, &p4);
    println!(
        "NITRO_BENCH | Adversarial non-batch fallback (96 ops @ 20ms)     | {:8.2} ms | reqs={:3} | keccak={:#x}",
        ms4,
        mock4.http_requests.load(Ordering::SeqCst),
        h4
    );
}
