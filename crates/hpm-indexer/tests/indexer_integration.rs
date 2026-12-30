//! Comprehensive integration tests for `hpm-indexer`:
//! 1. Live RPC-only Multicall3 pool hydration across ALL 9 `PoolKindTag` families + CLMM tick pages
//!    + bytecode / `hpm-registry` codehash verification & rejection (`E3031`/`E3033`/`E3034`).
//! 2. Adaptive chunked `eth_getLogs` delta sync, `redb` reversible reorg journaling, L1/L2
//!    parent-hash divergence recovery (`plan_rollback_to_block` + `rollback_snapshot_to_block`),
//!    lock-free `scc::HashMap` publication, and crash-atomic `rkyv` restart recovery.
//! 3. Monotonic timestamp-to-block binary search with `redb` (`ts_to_block` + header bracket)
//!    zero-RPC repeat cache hits across process restarts.
//! 4. Generalized arbitrary-wallet position discovery across multiple synthetic wallets & Top-50
//!    protocols consuming `hpm_protocols::discovery::build_chain_discovery_spec` (zero hardcoded
//!    benchmark addresses).
//! 5. Historical checkpoint & cashflow reconstruction with honest `Known::Stale` /
//!    `Known::Unavailable` / `Known::Unknown` availability (never fabricating `"0"`) and end-to-end
//!    consumption by `hpm-accounting::build_historical_analytics_export`.

#![expect(
    clippy::too_many_lines,
    reason = "end-to-end loopback JSON-RPC integration test fixtures"
)]

mod support;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_primitives::{Address, B256, I256, Signed, U256, Uint, address, b256, keccak256};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use hpm_accounting::{
    HistoricalCheckpointInput, build_historical_analytics_export, export_historical_csv,
    export_historical_json,
};
use hpm_domain::{
    AssetId, Chain, ContractId, CostBasisMethod, DiagCode, Known, ProtocolId, UnavailableReason,
    UnixMs, UnknownReason, ValuationCompleteness,
};
use hpm_indexer::abi_ext::{
    balancer_ext, curve_ng_ext, pendle_ext, rewards_ext, slipstream_ext, solidly_v2_ext, univ2_ext,
    univ3_ext,
};
use hpm_indexer::merkl::{
    ImportedMerklProof, MerklError, MerklRewardScope, observe_merkl_campaign,
    verify_merkl_entitlement,
};
use hpm_indexer::{
    AssetBasePrice, BalancerVaultBinding, BytecodeCheckPolicy, CacheOrigin, CashflowDirection,
    CheckpointCadence, DeltaSyncConfig, DeltaSyncEngine, DiscoveredPositionKind,
    HistoricalPricingTable, HubTokenClass, HydrationConfig, IndexerError, IndexerStore,
    NonLogRefreshMode, PoolSeed, PositionActivityStatus, ReversibleAuxiliaryDelta,
    TickHydrationMode, TokenSeed, WalletDiscoveryRequest, WalletHistoryRequest,
    compute_univ4_pool_id, discover_wallet_positions, hydrate_latest_pool_snapshot,
    hydrate_pool_snapshot, reconstruct_wallet_history, resolve_block_by_timestamp_cached,
    resolve_checkpoint_schedule,
};
use hpm_pool_state::{
    AddressBytes, B256Bytes, BlockHeaderRecord, CustodyKind, HookPolicy, PoolKindTag, PoolSnapshot,
    ReversibleBlockDelta, SolidlyCurveKind, TickWordCoverage, TokenFlags, UniV2Delta, UniV4PoolKey,
    VaultPauseState,
};
use hpm_protocols::abi::{
    aave_v3 as aave_v3_abi, erc20 as erc20_abi, erc721 as erc721_abi, erc4626 as erc4626_abi,
    pendle as pendle_abi, solidly_v2 as solidly_v2_abi, tier2 as tier2_abi,
    uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi, uniswap_v4 as uni_v4_abi, weth as weth_abi,
};
use hpm_protocols::math::quote_pool_swap;
use hpm_registry::{ContractRegistry, EIP1967_IMPLEMENTATION_SLOT, ManifestFile};
use hpm_rpc::multicall::{Result3, aggregate3Call};
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, MULTICALL3_ADDRESS, PathValidationMode, RpcError,
    SnapshotHeader,
};
use parking_lot::RwLock;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

// ============================================================================
// Loopback HTTP JSON-RPC Mock eRPC Infrastructure
// ============================================================================

#[derive(Clone, Debug)]
struct MockBlock {
    number: u64,
    hash: B256,
    parent_hash: B256,
    state_root: B256,
    timestamp: u64,
    base_fee: u128,
}

impl MockBlock {
    fn to_rpc_json(&self) -> Value {
        json!({
            "number": format!("0x{:x}", self.number),
            "hash": format!("{:#x}", self.hash),
            "parentHash": format!("{:#x}", self.parent_hash),
            "nonce": "0x0000000000000000",
            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "stateRoot": format!("{:#x}", self.state_root),
            "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "miner": "0x0000000000000000000000000000000000000000",
            "mixHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
            "difficulty": "0x0",
            "extraData": "0x",
            "gasLimit": "0x1c9c380",
            "gasUsed": "0x0",
            "timestamp": format!("0x{:x}", self.timestamp),
            "baseFeePerGas": format!("0x{:x}", self.base_fee),
            "transactions": [],
            "uncles": []
        })
    }
}

#[derive(Clone, Debug)]
struct MockLogEntry {
    block_number: u64,
    block_hash: B256,
    tx_hash: B256,
    tx_index: u64,
    log_index: u64,
    address: Address,
    topics: Vec<B256>,
    data: Vec<u8>,
}

impl MockLogEntry {
    fn to_rpc_json(&self) -> Value {
        let topics_json: Vec<String> = self.topics.iter().map(|t| format!("{t:#x}")).collect();
        json!({
            "address": format!("{:#x}", self.address),
            "topics": topics_json,
            "data": format!("0x{}", hex_encode(&self.data)),
            "blockHash": format!("{:#x}", self.block_hash),
            "blockNumber": format!("0x{:x}", self.block_number),
            "transactionHash": format!("{:#x}", self.tx_hash),
            "transactionIndex": format!("0x{:x}", self.tx_index),
            "logIndex": format!("0x{:x}", self.log_index),
            "removed": false
        })
    }
}

type CallResponseMap = BTreeMap<(B256, Address, Vec<u8>), (bool, Vec<u8>)>;

#[derive(Clone, Debug)]
struct MidSyncReorgTrigger {
    trigger_on_log_call_num: usize,
    flip_before_log_read: bool,
    replacement_block: MockBlock,
    replacement_logs: Vec<MockLogEntry>,
    fired: bool,
}

#[derive(Clone, Debug)]
struct MidHistoryReorgTrigger {
    min_log_calls: usize,
    target_block: u64,
    trigger_on_match_num: usize,
    matches_seen: usize,
    replacement_blocks: Vec<MockBlock>,
    replacement_logs_from_block: u64,
    replacement_logs: Vec<MockLogEntry>,
    fired: bool,
}

#[derive(Clone, Debug)]
struct MidPrefetchReorgTrigger {
    trigger_block_hash: B256,
    replacement_blocks: Vec<MockBlock>,
    replacement_logs_from_block: u64,
    replacement_logs: Vec<MockLogEntry>,
    fired: bool,
}

#[derive(Default)]
struct MockRpcState {
    latest_block: u64,
    blocks: BTreeMap<u64, MockBlock>,
    code_by_addr: BTreeMap<Address, Vec<u8>>,
    storage: BTreeMap<(B256, Address, U256), B256>,
    /// Per-`(block_hash, target, calldata)` -> `Result3` (fallback to `(B256::ZERO, target, calldata)`).
    call_responses: CallResponseMap,
    /// Per-`(block_hash, address)` native balance (fallback to `(B256::ZERO, address)`).
    balances: BTreeMap<(B256, Address), U256>,
    /// Block hashes that simulate pruned archive state (`missing trie node`).
    pruned_block_hashes: BTreeMap<B256, String>,
    /// All canonical logs across blocks.
    logs: Vec<MockLogEntry>,
    /// Optional max block span for `eth_getLogs` (triggers `-32005` when exceeded).
    max_log_span: Option<u64>,
    /// Optional deterministic mid-sync reorg trigger on `eth_getLogs` (`M9` regression test).
    mid_sync_reorg: Option<MidSyncReorgTrigger>,
    /// Optional deterministic mid-checkpoint history reorg trigger (`R2-M6` regression test).
    mid_history_reorg: Option<MidHistoryReorgTrigger>,
    /// Optional deterministic mid-prefetch reorg trigger on pinned `eth_call` during pipelined `delta_sync`.
    mid_prefetch_reorg: Option<MidPrefetchReorgTrigger>,
    /// Counters for telemetry verification.
    block_header_calls: AtomicUsize,
    multicall_calls: AtomicUsize,
    log_calls: AtomicUsize,
    get_code_calls: AtomicUsize,
    unpinned_rejections: AtomicUsize,
}

impl MockRpcState {
    fn put_block(&mut self, blk: MockBlock) {
        if blk.number > self.latest_block {
            self.latest_block = blk.number;
        }
        self.blocks.insert(blk.number, blk);
    }

    fn set_call_ok(&mut self, block_hash: B256, target: Address, calldata: Vec<u8>, ret: Vec<u8>) {
        self.call_responses
            .insert((block_hash, target, calldata), (true, ret));
    }

    fn set_call_revert(&mut self, block_hash: B256, target: Address, calldata: Vec<u8>) {
        self.call_responses
            .insert((block_hash, target, calldata), (false, Vec::new()));
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(s: &str) -> Vec<u8> {
    let clean = s.trim_start_matches("0x");
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let pair = core::str::from_utf8(bytes.get(i..i + 2).unwrap_or(b"00")).unwrap_or("00");
        out.push(u8::from_str_radix(pair, 16).unwrap_or(0));
        i += 2;
    }
    out
}

fn parse_eip1898_hash(param: Option<&Value>) -> Option<B256> {
    let obj = param?.as_object()?;
    if obj.get("requireCanonical").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let hex_str = obj.get("blockHash")?.as_str()?;
    hex_str.parse::<B256>().ok()
}

fn parse_hex_u64(v: &str) -> u64 {
    u64::from_str_radix(v.trim_start_matches("0x"), 16).unwrap_or(0)
}

fn parse_topic_filter(val: Option<&Value>) -> Option<Vec<B256>> {
    match val? {
        Value::String(s) => s.parse::<B256>().ok().map(|h| vec![h]),
        Value::Array(arr) => {
            let mut out = Vec::new();
            for item in arr {
                if let Some(s) = item.as_str()
                    && let Ok(h) = s.parse::<B256>()
                {
                    out.push(h);
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn handle_mock_rpc(state: &MockRpcState, id: &Value, method: &str, params: &[Value]) -> Value {
    match method {
        "eth_getBlockByNumber" => {
            state.block_header_calls.fetch_add(1, Ordering::SeqCst);
            let tag = params.first().and_then(Value::as_str).unwrap_or("latest");
            let blk_num = if tag == "latest" {
                state.latest_block
            } else {
                parse_hex_u64(tag)
            };
            state.blocks.get(&blk_num).map_or_else(
                || json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }),
                |blk| json!({ "jsonrpc": "2.0", "id": id, "result": blk.to_rpc_json() }),
            )
        }
        "eth_getBlockByHash" => {
            state.block_header_calls.fetch_add(1, Ordering::SeqCst);
            let want = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<B256>().ok());
            let found = want.and_then(|h| state.blocks.values().find(|b| b.hash == h));
            found.map_or_else(
                || json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }),
                |blk| json!({ "jsonrpc": "2.0", "id": id, "result": blk.to_rpc_json() }),
            )
        }
        "eth_getCode" => {
            state.get_code_calls.fetch_add(1, Ordering::SeqCst);
            let Some(block_hash) = parse_eip1898_hash(params.get(1)) else {
                state.unpinned_rejections.fetch_add(1, Ordering::SeqCst);
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "missing EIP-1898 blockHash requireCanonical pin" }
                });
            };
            if let Some(msg) = state.pruned_block_hashes.get(&block_hash) {
                return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": msg } });
            }
            let addr = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let code = state.code_by_addr.get(&addr).map_or(&[][..], Vec::as_slice);
            json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{}", hex_encode(code)) })
        }
        "eth_getStorageAt" => {
            let Some(block_hash) = parse_eip1898_hash(params.get(2)) else {
                state.unpinned_rejections.fetch_add(1, Ordering::SeqCst);
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "unpinned storage read rejected" }
                });
            };
            let address = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok());
            let slot = params
                .get(1)
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<U256>().ok());
            let Some((address, slot)) = address.zip(slot) else {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "invalid storage address or slot" }
                });
            };
            let key = (block_hash, address, slot);
            json!({ "jsonrpc": "2.0", "id": id,
                "result": state.storage.get(&key).copied().unwrap_or_default() })
        }
        "eth_getBalance" => {
            let Some(block_hash) = parse_eip1898_hash(params.get(1)) else {
                state.unpinned_rejections.fetch_add(1, Ordering::SeqCst);
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "missing EIP-1898 pin on eth_getBalance" }
                });
            };
            if let Some(msg) = state.pruned_block_hashes.get(&block_hash) {
                return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": msg } });
            }
            let addr = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let bal = state
                .balances
                .get(&(block_hash, addr))
                .or_else(|| state.balances.get(&(B256::ZERO, addr)))
                .copied()
                .unwrap_or(U256::ZERO);
            json!({ "jsonrpc": "2.0", "id": id, "result": format!("{bal:#x}") })
        }
        "eth_call" => {
            let Some(block_hash) = parse_eip1898_hash(params.get(1)) else {
                state.unpinned_rejections.fetch_add(1, Ordering::SeqCst);
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "unpinned eth_call rejected" }
                });
            };
            if let Some(msg) = state.pruned_block_hashes.get(&block_hash) {
                return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": msg } });
            }
            let tx = params.first();
            let to = tx
                .and_then(|v| v.get("to"))
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Address>().ok())
                .unwrap_or(Address::ZERO);
            let input_hex = tx
                .and_then(|v| v.get("input").or_else(|| v.get("data")))
                .and_then(Value::as_str)
                .unwrap_or("0x");
            let input = hex_decode(input_hex);

            if to == MULTICALL3_ADDRESS {
                state.multicall_calls.fetch_add(1, Ordering::SeqCst);
                let Ok(decoded) = aggregate3Call::abi_decode(&input) else {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "invalid aggregate3 calldata" }
                    });
                };
                let mut res_vec = Vec::with_capacity(decoded.calls.len());
                for c in decoded.calls {
                    let key_exact = (block_hash, c.target, c.callData.to_vec());
                    let key_default = (B256::ZERO, c.target, c.callData.to_vec());
                    let (ok, ret) = state
                        .call_responses
                        .get(&key_exact)
                        .or_else(|| state.call_responses.get(&key_default))
                        .map_or((false, Vec::new()), |(s, d)| (*s, d.clone()));
                    if !ok && !c.allowFailure {
                        return json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": 3, "message": "execution reverted" }
                        });
                    }
                    res_vec.push(Result3 {
                        success: ok,
                        returnData: ret.into(),
                    });
                }
                let encoded = aggregate3Call::abi_encode_returns(&res_vec);
                json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{}", hex_encode(&encoded)) })
            } else {
                let key_exact = (block_hash, to, input.clone());
                let key_default = (B256::ZERO, to, input);
                match state
                    .call_responses
                    .get(&key_exact)
                    .or_else(|| state.call_responses.get(&key_default))
                {
                    Some((true, ret)) => {
                        json!({ "jsonrpc": "2.0", "id": id, "result": format!("0x{}", hex_encode(ret)) })
                    }
                    _ => {
                        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": 3, "message": "execution reverted" } })
                    }
                }
            }
        }
        "eth_getLogs" => {
            state.log_calls.fetch_add(1, Ordering::SeqCst);
            let flt = params.first();
            let from_n = flt
                .and_then(|v| v.get("fromBlock"))
                .and_then(Value::as_str)
                .map_or(0, parse_hex_u64);
            let to_n = flt
                .and_then(|v| v.get("toBlock"))
                .and_then(Value::as_str)
                .map_or(u64::MAX, parse_hex_u64);

            if let Some(max_span) = state.max_log_span
                && to_n.saturating_sub(from_n).saturating_add(1) > max_span
            {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32005, "message": "Log response size exceeded" }
                });
            }

            let addr_filter: Option<Vec<Address>> =
                flt.and_then(|v| v.get("address")).and_then(|a| match a {
                    Value::String(s) => s.parse::<Address>().ok().map(|x| vec![x]),
                    Value::Array(arr) => Some(
                        arr.iter()
                            .filter_map(|x| x.as_str().and_then(|s| s.parse::<Address>().ok()))
                            .collect(),
                    ),
                    _ => None,
                });
            let topics_arr = flt
                .and_then(|v| v.get("topics"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let t_filters: [Option<Vec<B256>>; 4] = [
                parse_topic_filter(topics_arr.first()),
                parse_topic_filter(topics_arr.get(1)),
                parse_topic_filter(topics_arr.get(2)),
                parse_topic_filter(topics_arr.get(3)),
            ];

            let mut matched = Vec::new();
            for log in &state.logs {
                if log.block_number < from_n || log.block_number > to_n {
                    continue;
                }
                if let Some(ref addrs) = addr_filter
                    && !addrs.is_empty()
                    && !addrs.contains(&log.address)
                {
                    continue;
                }
                let mut topic_ok = true;
                for (slot, want_opt) in t_filters.iter().enumerate() {
                    if let Some(want_list) = want_opt {
                        match log.topics.get(slot) {
                            Some(actual) if want_list.contains(actual) => {}
                            _ => {
                                topic_ok = false;
                                break;
                            }
                        }
                    }
                }
                if topic_ok {
                    matched.push(log.to_rpc_json());
                }
            }
            json!({ "jsonrpc": "2.0", "id": id, "result": matched })
        }
        _ => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "method not found" } })
        }
    }
}

async fn spawn_mock_erpc(
    chain: Chain,
    state: Arc<RwLock<MockRpcState>>,
) -> Result<ErpcClient, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let header_end;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let header_str = String::from_utf8_lossy(req_buf.get(..header_end).unwrap_or(&[]));
                let content_len = header_str
                    .lines()
                    .find_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        lower
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while req_buf.len() < header_end.saturating_add(content_len) {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                }

                let body_bytes = req_buf.get(header_end..).unwrap_or(&[]);
                let req_json: Value =
                    serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
                let id = req_json.get("id").cloned().unwrap_or_else(|| json!(1));
                let method = req_json.get("method").and_then(Value::as_str).unwrap_or("");
                let params = req_json
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();

                let resp_val = if method == "eth_getLogs" && st.read().mid_sync_reorg.is_some() {
                    let mut guard = st.write();
                    let next_call_num = guard.log_calls.load(Ordering::SeqCst).saturating_add(1);
                    let should_flip_before = guard.mid_sync_reorg.as_ref().is_some_and(|t| {
                        !t.fired
                            && t.flip_before_log_read
                            && t.trigger_on_log_call_num == next_call_num
                    });
                    if should_flip_before && let Some(mut trig) = guard.mid_sync_reorg.take() {
                        trig.fired = true;
                        let repl_num = trig.replacement_block.number;
                        guard.put_block(trig.replacement_block.clone());
                        guard.logs.retain(|l| l.block_number != repl_num);
                        guard.logs.extend(trig.replacement_logs.clone());
                        guard.mid_sync_reorg = Some(trig);
                    }
                    let resp = handle_mock_rpc(&guard, &id, method, &params);
                    let cur_call_num = guard.log_calls.load(Ordering::SeqCst);
                    let should_flip_after = guard.mid_sync_reorg.as_ref().is_some_and(|t| {
                        !t.fired
                            && !t.flip_before_log_read
                            && t.trigger_on_log_call_num == cur_call_num
                    });
                    if should_flip_after && let Some(mut trig) = guard.mid_sync_reorg.take() {
                        trig.fired = true;
                        let repl_num = trig.replacement_block.number;
                        guard.put_block(trig.replacement_block.clone());
                        guard.logs.retain(|l| l.block_number != repl_num);
                        guard.logs.extend(trig.replacement_logs.clone());
                        guard.mid_sync_reorg = Some(trig);
                    }
                    resp
                } else if method == "eth_getBlockByNumber" && st.read().mid_history_reorg.is_some()
                {
                    let mut guard = st.write();
                    let tag = params.first().and_then(Value::as_str).unwrap_or("latest");
                    let req_num = if tag == "latest" {
                        guard.latest_block
                    } else {
                        parse_hex_u64(tag)
                    };
                    let log_calls_so_far = guard.log_calls.load(Ordering::SeqCst);
                    let mut should_fire = false;
                    if let Some(trig) = guard.mid_history_reorg.as_mut()
                        && !trig.fired
                        && log_calls_so_far >= trig.min_log_calls
                        && req_num == trig.target_block
                    {
                        trig.matches_seen = trig.matches_seen.saturating_add(1);
                        if trig.matches_seen == trig.trigger_on_match_num {
                            should_fire = true;
                        }
                    }
                    if should_fire && let Some(mut trig) = guard.mid_history_reorg.take() {
                        trig.fired = true;
                        for blk in &trig.replacement_blocks {
                            guard.put_block(blk.clone());
                        }
                        let cut = trig.replacement_logs_from_block;
                        guard.logs.retain(|l| l.block_number < cut);
                        guard.logs.extend(trig.replacement_logs.clone());
                        guard.mid_history_reorg = Some(trig);
                    }
                    handle_mock_rpc(&guard, &id, method, &params)
                } else if method == "eth_call" && st.read().mid_prefetch_reorg.is_some() {
                    let mut guard = st.write();
                    let pinned_hash = parse_eip1898_hash(params.get(1));
                    let should_fire = guard
                        .mid_prefetch_reorg
                        .as_ref()
                        .is_some_and(|t| !t.fired && pinned_hash == Some(t.trigger_block_hash));
                    if should_fire && let Some(mut trig) = guard.mid_prefetch_reorg.take() {
                        trig.fired = true;
                        for blk in &trig.replacement_blocks {
                            guard.put_block(blk.clone());
                        }
                        let cut = trig.replacement_logs_from_block;
                        guard.logs.retain(|l| l.block_number < cut);
                        guard.logs.extend(trig.replacement_logs.clone());
                        guard.mid_prefetch_reorg = Some(trig);
                    }
                    handle_mock_rpc(&guard, &id, method, &params)
                } else {
                    let guard = st.read();
                    handle_mock_rpc(&guard, &id, method, &params)
                };
                let resp_body = resp_val.to_string();
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(http_resp.as_bytes()).await;
            });
        }
    });

    let url = Url::parse(&format!(
        "http://127.0.0.1:{port}/main/evm/{}",
        chain.chain_id().0
    ))
    .map_err(|e| e.to_string())?;
    let mut endpoints = BTreeMap::new();
    endpoints.insert(chain, url);
    let config = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .map_err(|e| e.to_string())?;
    ErpcClient::new(config).map_err(|e| e.to_string())
}

fn repo_contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("contracts")
}

fn load_workspace_registry() -> Result<ContractRegistry, String> {
    ContractRegistry::load_from_dir(&repo_contracts_dir()).map_err(|e| e.to_string())
}

const fn synthetic_block(
    number: u64,
    hash_byte: u8,
    parent_hash: B256,
    timestamp: u64,
) -> MockBlock {
    MockBlock {
        number,
        hash: B256::repeat_byte(hash_byte),
        parent_hash,
        state_root: B256::repeat_byte(hash_byte.wrapping_add(0x50)),
        timestamp,
        base_fee: 1_000_000_000,
    }
}

fn merkl_fixture(
    block: &MockBlock,
    contract_ids: &[&str],
) -> Result<(ContractRegistry, MockRpcState), String> {
    let dir = repo_contracts_dir();
    let manifest_file =
        std::fs::read_to_string(dir.join("manifest.toml")).map_err(|err| err.to_string())?;
    let mut manifest =
        ManifestFile::from_toml_str(&manifest_file).map_err(|err| err.to_string())?;
    manifest
        .contracts
        .retain(|entry| contract_ids.contains(&entry.id.as_str()));
    let mut state = MockRpcState::default();
    state.put_block(block.clone());
    let slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
    for entry in &mut manifest.contracts {
        let proxy = entry
            .address
            .parse::<Address>()
            .map_err(|err| err.to_string())?;
        let implementation = entry
            .implementation
            .as_deref()
            .ok_or("missing test implementation")?
            .parse::<Address>()
            .map_err(|err| err.to_string())?;
        let proxy_code = vec![0x60, 0x01, 0x00];
        let implementation_code = vec![0x60, 0x02, 0x00];
        entry.codehash = format!("{:#x}", keccak256(&proxy_code));
        entry.implementation_codehash = Some(format!("{:#x}", keccak256(&implementation_code)));
        state.code_by_addr.insert(proxy, proxy_code);
        state
            .code_by_addr
            .insert(implementation, implementation_code);
        state
            .storage
            .insert((block.hash, proxy, slot), implementation.into_word());
    }
    let registry =
        ContractRegistry::from_manifest(&dir, &manifest).map_err(|err| err.to_string())?;
    Ok((registry, state))
}

#[tokio::test]
async fn merkl_entitlement_uses_the_canonical_root_and_reconciles_the_onchain_counter() {
    let block = synthetic_block(90, 0x72, B256::repeat_byte(0x71), 1200);
    let (registry, mut state) = merkl_fixture(&block, &["merkl_distributor_base"]).unwrap();
    let distributor = registry
        .get_by_id(&ContractId::new("merkl_distributor_base").unwrap())
        .unwrap();
    let proxy = distributor.address;
    let implementation = distributor.implementation.unwrap();
    let proof = ImportedMerklProof {
        scope: MerklRewardScope {
            chain: Chain::Base,
            beneficiary: Address::repeat_byte(0x14),
            token: Address::repeat_byte(0x24),
        },
        cumulative_amount: U256::from(100),
        siblings: &[B256::repeat_byte(0x11), B256::repeat_byte(0xef)],
    };
    // Reference computed with cast ABI encoding followed by two sorted pair hashes.
    let effective_root = b256!("7f59d1d32e55a28439bc3c4ec5cc10328ab43f7517251bfbff08e0f09ef97ff2");
    let previous_root = B256::repeat_byte(0x77);
    let root_call = hex_decode("49590657");
    let mut claimed_call = hex_decode("0c9cbf0e");
    claimed_call.extend((proof.scope.beneficiary, proof.scope.token).abi_encode_params());
    let claim_response =
        |amount: u64| (U256::from(amount), U256::from(123), previous_root).abi_encode_params();
    let storage_key = (
        block.hash,
        proxy,
        U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
    );
    state.set_call_ok(
        block.hash,
        proxy,
        root_call.clone(),
        effective_root.to_vec(),
    );
    state.set_call_ok(block.hash, proxy, claimed_call.clone(), claim_response(30));
    let state = Arc::new(RwLock::new(state));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let header = client
        .fetch_snapshot_header(
            Chain::Base,
            alloy_eips::BlockNumberOrTag::Number(block.number),
        )
        .await
        .unwrap();
    let verify = || verify_merkl_entitlement(&client, &registry, &header, &proof);
    let entitlement = verify().await.unwrap();
    assert_eq!(entitlement.scope(), proof.scope);
    assert_eq!(entitlement.distributor(), proxy);
    assert_eq!(entitlement.block(), header.to_block_ref());
    assert_eq!(entitlement.effective_root(), effective_root);
    assert_eq!(entitlement.cumulative_amount(), U256::from(100));
    assert_eq!(entitlement.claimed_amount(), U256::from(30));
    assert_eq!(entitlement.outstanding_amount(), U256::from(70));

    state
        .write()
        .set_call_ok(block.hash, proxy, root_call.clone(), previous_root.to_vec());
    assert!(matches!(verify().await, Err(MerklError::InvalidProof)));
    state
        .write()
        .set_call_ok(block.hash, proxy, root_call.clone(), B256::ZERO.to_vec());
    assert!(matches!(verify().await, Err(MerklError::EmptyRoot)));
    state
        .write()
        .set_call_ok(block.hash, proxy, root_call, effective_root.to_vec());

    state
        .write()
        .set_call_ok(block.hash, proxy, claimed_call.clone(), claim_response(101));
    assert!(matches!(verify().await, Err(MerklError::Overclaimed)));
    state
        .write()
        .set_call_ok(block.hash, proxy, claimed_call.clone(), vec![0xff; 96]);
    assert!(matches!(verify().await, Err(MerklError::Decode(_))));
    state
        .write()
        .set_call_ok(block.hash, proxy, claimed_call, claim_response(100));
    assert_eq!(verify().await.unwrap().outstanding_amount(), U256::ZERO);

    state
        .write()
        .storage
        .insert(storage_key, Address::repeat_byte(0x44).into_word());
    assert!(matches!(
        verify().await,
        Err(MerklError::ImplementationMismatch)
    ));
    state
        .write()
        .storage
        .insert(storage_key, implementation.into_word());
    let original_code = state
        .write()
        .code_by_addr
        .insert(implementation, vec![0xff]);
    assert!(matches!(verify().await, Err(MerklError::Registry(_))));
    state
        .write()
        .code_by_addr
        .insert(implementation, original_code.unwrap());

    // The mock still answers hash-pinned state reads. The closing header check detects reorgs.
    state.write().put_block(synthetic_block(
        block.number,
        0x73,
        block.parent_hash,
        block.timestamp,
    ));
    assert!(matches!(
        verify().await,
        Err(MerklError::Rpc(RpcError::ReorgDetected { .. }))
    ));
}

#[tokio::test]
async fn merkl_campaign_reads_the_pinned_configuration_without_assigning_wallet_rewards() {
    let block = synthetic_block(90, 0x72, B256::repeat_byte(0x71), 1200);
    let (registry, mut state) =
        merkl_fixture(&block, &["merkl_creator_base", "merkl_distributor_base"]).unwrap();
    let creator = registry
        .get_by_id(&ContractId::new("merkl_creator_base").unwrap())
        .unwrap()
        .address;
    let distributor = registry
        .get_by_id(&ContractId::new("merkl_distributor_base").unwrap())
        .unwrap()
        .address;
    let campaign_id = B256::repeat_byte(0x93);
    let reward_token = Address::repeat_byte(0x24);
    let payload = alloy_primitives::Bytes::from(vec![0xde, 0xad, 0xbe, 0xef]);
    let campaign_response = |id: B256| {
        ((
            id,
            Address::repeat_byte(0x14),
            reward_token,
            U256::from(1_000_000),
            0x1234_u32,
            900_u32,
            300_u32,
            &payload,
        ),)
            .abi_encode_params()
    };
    let mut campaign_call = hex_decode("9414de3a");
    campaign_call.extend_from_slice(campaign_id.as_slice());
    let distributor_call = hex_decode("bfe10928");
    state.set_call_ok(
        block.hash,
        creator,
        campaign_call.clone(),
        campaign_response(campaign_id),
    );
    state.set_call_ok(
        block.hash,
        creator,
        distributor_call.clone(),
        distributor.into_word().to_vec(),
    );
    let state = Arc::new(RwLock::new(state));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let header = client
        .fetch_snapshot_header(
            Chain::Base,
            alloy_eips::BlockNumberOrTag::Number(block.number),
        )
        .await
        .unwrap();
    let read = || observe_merkl_campaign(&client, &registry, &header, campaign_id);
    let observed = read().await.unwrap();
    assert_eq!(observed.block(), header.to_block_ref());
    assert_eq!(observed.distribution_creator(), creator);
    assert_eq!(observed.distributor(), distributor);
    let config = observed.parameters();
    assert_eq!(config.id, campaign_id);
    assert_eq!(config.reward_token, reward_token);
    assert_eq!(config.reward_amount, U256::from(1_000_000));
    assert_eq!(config.campaign_type, 0x1234);
    assert_eq!(config.starts_at, 900);
    assert_eq!(config.duration, 300);
    assert_eq!(config.payload.as_ref(), payload.as_ref());

    state.write().set_call_ok(
        block.hash,
        creator,
        campaign_call.clone(),
        campaign_response(B256::ZERO),
    );
    assert!(matches!(read().await, Err(MerklError::CampaignIdMismatch)));
    state.write().set_call_ok(
        block.hash,
        creator,
        campaign_call.clone(),
        campaign_response(campaign_id),
    );
    state.write().set_call_ok(
        block.hash,
        creator,
        distributor_call.clone(),
        B256::ZERO.to_vec(),
    );
    assert!(matches!(read().await, Err(MerklError::DistributorMismatch)));

    // Wave-3 P0: zero campaign_id, zero creator, and zero reward_token MUST fail closed!
    assert!(matches!(
        observe_merkl_campaign(&client, &registry, &header, B256::ZERO).await,
        Err(MerklError::InvalidCampaignParameters(_))
    ));
    state.write().set_call_ok(
        block.hash,
        creator,
        distributor_call,
        distributor.into_word().to_vec(),
    );
    let zero_creator_resp = ((
        campaign_id,
        Address::ZERO,
        reward_token,
        U256::from(1_000_000),
        0x1234_u32,
        900_u32,
        300_u32,
        &payload,
    ),)
        .abi_encode_params();
    state.write().set_call_ok(
        block.hash,
        creator,
        campaign_call.clone(),
        zero_creator_resp,
    );
    assert!(matches!(
        read().await,
        Err(MerklError::InvalidCampaignParameters(_))
    ));
    let zero_token_resp = ((
        campaign_id,
        Address::repeat_byte(0x14),
        Address::ZERO,
        U256::from(1_000_000),
        0x1234_u32,
        900_u32,
        300_u32,
        &payload,
    ),)
        .abi_encode_params();
    state
        .write()
        .set_call_ok(block.hash, creator, campaign_call, zero_token_resp);
    assert!(matches!(
        read().await,
        Err(MerklError::InvalidCampaignParameters(_))
    ));
}

// ============================================================================
// Test 1: Live RPC-Only Pool Hydration across ALL 9 PoolKindTag Families +
//         CLMM Tick Pages + Bytecode & hpm-registry Codehash Validation
// ============================================================================

#[tokio::test]
async fn live_multicall3_hydration_covers_all_9_pool_families_ticks_and_registry_codehash_validation()
 {
    let registry = load_workspace_registry().unwrap();
    let weth_entry = registry
        .iter_contracts()
        .find(|c| c.chain_id == Chain::Base.chain_id() && c.id.as_str() == "weth_base")
        .expect("weth_base must exist in manifest.toml");

    // Safe non-empty runtime bytecode (STOP / PUSH1 0x80 ...)
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let good_codehash = keccak256(&good_code);

    // Tokens
    let weth = address!("4200000000000000000000000000000000000006");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let dai = address!("50c5725949A6F0c72E6C4a641F24049A917DB0Cb");
    let sy_tok = address!("0000000000000000000000000000000000001001");
    let pt_tok = address!("0000000000000000000000000000000000001002");
    let vault_share = address!("0000000000000000000000000000000000001003");

    // 9 pool contracts + 1 denied UniV4 + 4 rejected bad-bytecode contracts
    let p_v2 = address!("0000000000000000000000000000000000002001");
    let p_aero_v2 = address!("0000000000000000000000000000000000002002");
    let p_v3 = address!("0000000000000000000000000000000000002003");
    let p_aero_cl = address!("0000000000000000000000000000000000002004");
    let p_v4_state_view = address!("0000000000000000000000000000000000002005");
    let p_v4_manager = address!("0000000000000000000000000000000000002006");
    let p_curve = address!("0000000000000000000000000000000000002007");
    let p_balancer = address!("0000000000000000000000000000000000002008");
    let p_pendle = address!("0000000000000000000000000000000000002009");
    let p_pendle_router = address!("000000000000000000000000000000000000200A");
    let p_erc4626 = vault_share;

    let p_bad_codehash = address!("0000000000000000000000000000000000003001");
    let p_empty_code = address!("0000000000000000000000000000000000003002");
    let p_eip7702 = address!("0000000000000000000000000000000000003003");
    let p_selfdestruct = address!("0000000000000000000000000000000000003004");

    let blk = synthetic_block(25_000_000, 0x11, B256::repeat_byte(0x10), 1_735_000_000);
    let bh = blk.hash;

    let mut mock = MockRpcState::default();
    mock.put_block(blk);

    for addr in [
        p_v2,
        p_aero_v2,
        p_v3,
        p_aero_cl,
        p_v4_state_view,
        p_curve,
        p_balancer,
        p_pendle,
        p_erc4626,
        p_bad_codehash,
    ] {
        mock.code_by_addr.insert(addr, good_code.clone());
    }
    // Registry mismatch test: register weth_base address with different runtime bytecode!
    mock.code_by_addr
        .insert(weth_entry.address, vec![0x60, 0x01, 0x60, 0x02]);
    // Empty, EIP-7702, and SELFDESTRUCT contracts
    mock.code_by_addr.insert(p_empty_code, Vec::new());
    let mut eip7702_bytes = vec![0xef, 0x01, 0x00];
    eip7702_bytes.extend_from_slice(p_v2.as_slice());
    mock.code_by_addr.insert(p_eip7702, eip7702_bytes);
    mock.code_by_addr
        .insert(p_selfdestruct, vec![0x60, 0x00, 0xff]);

    // 1. UniV2 responses
    mock.set_call_ok(
        bh,
        p_v2,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        uni_v2_abi::getReservesCall::abi_encode_returns(&uni_v2_abi::getReservesReturn {
            reserve0: Uint::<112, 2>::from(500_000_000_000_000_000_000u128),
            reserve1: Uint::<112, 2>::from(1_500_000_000_000u128),
            blockTimestampLast: 1_735_000_000,
        }),
    );

    // 2. AeroV2 responses
    mock.set_call_ok(
        bh,
        p_aero_v2,
        solidly_v2_abi::getReservesCall {}.abi_encode(),
        solidly_v2_abi::getReservesCall::abi_encode_returns(&solidly_v2_abi::getReservesReturn {
            reserve0: U256::from(2_000_000_000_000u128),
            reserve1: U256::from(2_000_000_000_000_000_000_000_000u128),
            blockTimestampLast: U256::from(1_735_000_000u64),
        }),
    );
    mock.set_call_ok(
        bh,
        p_aero_v2,
        solidly_v2_ext::stableCall {}.abi_encode(),
        solidly_v2_ext::stableCall::abi_encode_returns(&true),
    );

    // 3. UniV3 + TickBitmap + Ticks
    let sqrt_p = Uint::<160, 3>::from(1u128 << 96);
    mock.set_call_ok(
        bh,
        p_v3,
        uni_v3_abi::slot0Call {}.abi_encode(),
        uni_v3_abi::slot0Call::abi_encode_returns(&uni_v3_abi::slot0Return {
            sqrtPriceX96: sqrt_p,
            tick: Signed::<24, 1>::try_from(60).unwrap(),
            observationIndex: 0,
            observationCardinality: 1,
            observationCardinalityNext: 1,
            feeProtocol: 0,
            unlocked: true,
        }),
    );
    mock.set_call_ok(
        bh,
        p_v3,
        univ3_ext::liquidityCall {}.abi_encode(),
        univ3_ext::liquidityCall::abi_encode_returns(&9_000_000_000_000_000_000u128),
    );
    mock.set_call_ok(
        bh,
        p_v3,
        univ3_ext::feeCall {}.abi_encode(),
        univ3_ext::feeCall::abi_encode_returns(&Uint::<24, 1>::from(3_000u32)),
    );
    mock.set_call_ok(
        bh,
        p_v3,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        univ3_ext::tickSpacingCall::abi_encode_returns(&Signed::<24, 1>::try_from(60).unwrap()),
    );
    // Word 0 has bit 0 (tick 0) and bit 2 (tick 120) set; adjacent words -1 & +1 are empty (`M11`).
    let mut bm0 = U256::ZERO;
    bm0.set_bit(0, true);
    bm0.set_bit(2, true);
    mock.set_call_ok(
        bh,
        p_v3,
        univ3_ext::tickBitmapCall { wordPosition: 0 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&bm0),
    );
    for empty_word in [-1i16, 1i16] {
        mock.set_call_ok(
            bh,
            p_v3,
            univ3_ext::tickBitmapCall {
                wordPosition: empty_word,
            }
            .abi_encode(),
            univ3_ext::tickBitmapCall::abi_encode_returns(&U256::ZERO),
        );
    }
    mock.set_call_ok(
        bh,
        p_v3,
        univ3_ext::ticksCall {
            tick: Signed::<24, 1>::try_from(0).unwrap(),
        }
        .abi_encode(),
        univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
            liquidityGross: 1_000,
            liquidityNet: 1_000,
            feeGrowthOutside0X128: U256::ZERO,
            feeGrowthOutside1X128: U256::ZERO,
            tickCumulativeOutside: Signed::<56, 1>::ZERO,
            secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
            secondsOutside: 0,
            initialized: true,
        }),
    );
    mock.set_call_ok(
        bh,
        p_v3,
        univ3_ext::ticksCall {
            tick: Signed::<24, 1>::try_from(120).unwrap(),
        }
        .abi_encode(),
        univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
            liquidityGross: 1_000,
            liquidityNet: -1_000,
            feeGrowthOutside0X128: U256::ZERO,
            feeGrowthOutside1X128: U256::ZERO,
            tickCumulativeOutside: Signed::<56, 1>::ZERO,
            secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
            secondsOutside: 0,
            initialized: true,
        }),
    );

    // 4. AeroCl Slipstream (6-field slot0 + Slipstream ticks)
    mock.set_call_ok(
        bh,
        p_aero_cl,
        slipstream_ext::slot0Call {}.abi_encode(),
        slipstream_ext::slot0Call::abi_encode_returns(&slipstream_ext::slot0Return {
            sqrtPriceX96: sqrt_p,
            tick: Signed::<24, 1>::try_from(100).unwrap(),
            observationIndex: 0,
            observationCardinality: 1,
            observationCardinalityNext: 1,
            unlocked: true,
        }),
    );
    mock.set_call_ok(
        bh,
        p_aero_cl,
        univ3_ext::liquidityCall {}.abi_encode(),
        univ3_ext::liquidityCall::abi_encode_returns(&5_000_000_000_000_000_000u128),
    );
    mock.set_call_ok(
        bh,
        p_aero_cl,
        univ3_ext::feeCall {}.abi_encode(),
        univ3_ext::feeCall::abi_encode_returns(&Uint::<24, 1>::from(500u32)),
    );
    mock.set_call_ok(
        bh,
        p_aero_cl,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        univ3_ext::tickSpacingCall::abi_encode_returns(&Signed::<24, 1>::try_from(100).unwrap()),
    );

    // 5. UniV4 via StateView (one Hookless + one DeniedHook)
    let v4_key_safe = UniV4PoolKey {
        currency0: AddressBytes::from(weth),
        currency1: AddressBytes::from(usdc),
        fee: 500,
        tick_spacing: 10,
        hooks: AddressBytes::from(Address::ZERO),
    };
    let v4_id_safe = compute_univ4_pool_id(&v4_key_safe).unwrap();
    mock.set_call_ok(
        bh,
        p_v4_state_view,
        uni_v4_abi::getSlot0Call { poolId: v4_id_safe }.abi_encode(),
        uni_v4_abi::getSlot0Call::abi_encode_returns(&uni_v4_abi::getSlot0Return {
            sqrtPriceX96: sqrt_p,
            tick: Signed::<24, 1>::try_from(20).unwrap(),
            protocolFee: Uint::<24, 1>::ZERO,
            lpFee: Uint::<24, 1>::from(500u32),
        }),
    );
    mock.set_call_ok(
        bh,
        p_v4_state_view,
        uni_v4_abi::getLiquidityCall { poolId: v4_id_safe }.abi_encode(),
        uni_v4_abi::getLiquidityCall::abi_encode_returns(&7_000_000_000_000_000_000u128),
    );
    let mut v4_bm = U256::ZERO;
    v4_bm.set_bit(1, true);
    mock.set_call_ok(
        bh,
        p_v4_state_view,
        uni_v4_abi::getTickBitmapCall {
            poolId: v4_id_safe,
            tick: 0,
        }
        .abi_encode(),
        uni_v4_abi::getTickBitmapCall::abi_encode_returns(&v4_bm),
    );
    for empty_word in [-1i16, 1i16] {
        mock.set_call_ok(
            bh,
            p_v4_state_view,
            uni_v4_abi::getTickBitmapCall {
                poolId: v4_id_safe,
                tick: empty_word,
            }
            .abi_encode(),
            uni_v4_abi::getTickBitmapCall::abi_encode_returns(&U256::ZERO),
        );
    }
    mock.set_call_ok(
        bh,
        p_v4_state_view,
        uni_v4_abi::getTickInfoCall {
            poolId: v4_id_safe,
            tick: Signed::<24, 1>::try_from(10).unwrap(),
        }
        .abi_encode(),
        uni_v4_abi::getTickInfoCall::abi_encode_returns(&uni_v4_abi::getTickInfoReturn {
            liquidityGross: 555,
            liquidityNet: 555,
            feeGrowthOutside0X128: U256::ZERO,
            feeGrowthOutside1X128: U256::ZERO,
        }),
    );

    let v4_key_denied = UniV4PoolKey {
        currency0: AddressBytes::from(weth),
        currency1: AddressBytes::from(dai),
        fee: 3_000,
        tick_spacing: 60,
        hooks: AddressBytes::from(address!("0000000000000000000000000000000000009999")),
    };
    let v4_id_denied = compute_univ4_pool_id(&v4_key_denied).unwrap();
    mock.set_call_ok(
        bh,
        p_v4_state_view,
        uni_v4_abi::getSlot0Call {
            poolId: v4_id_denied,
        }
        .abi_encode(),
        uni_v4_abi::getSlot0Call::abi_encode_returns(&uni_v4_abi::getSlot0Return {
            sqrtPriceX96: sqrt_p,
            tick: Signed::<24, 1>::ZERO,
            protocolFee: Uint::<24, 1>::ZERO,
            lpFee: Uint::<24, 1>::from(3_000u32),
        }),
    );
    mock.set_call_ok(
        bh,
        p_v4_state_view,
        uni_v4_abi::getLiquidityCall {
            poolId: v4_id_denied,
        }
        .abi_encode(),
        uni_v4_abi::getLiquidityCall::abi_encode_returns(&1_000_000_000u128),
    );

    // 6. CurveNg
    mock.set_call_ok(
        bh,
        p_curve,
        curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
        curve_ng_ext::balancesCall::abi_encode_returns(&U256::from(10_000_000_000_000u128)),
    );
    mock.set_call_ok(
        bh,
        p_curve,
        curve_ng_ext::balancesCall {
            i: U256::from(1u64),
        }
        .abi_encode(),
        curve_ng_ext::balancesCall::abi_encode_returns(&U256::from(
            10_000_000_000_000_000_000_000_000u128,
        )),
    );
    mock.set_call_ok(
        bh,
        p_curve,
        curve_ng_ext::stored_ratesCall {}.abi_encode(),
        curve_ng_ext::stored_ratesCall::abi_encode_returns(&vec![
            U256::from(1_000_000_000_000_000_000_000_000_000_000u128),
            U256::from(1_000_000_000_000_000_000u128),
        ]),
    );
    for (calldata, val) in [
        (curve_ng_ext::initial_ACall {}.abi_encode(), 500u64),
        (curve_ng_ext::future_ACall {}.abi_encode(), 500u64),
        (curve_ng_ext::initial_A_timeCall {}.abi_encode(), 0u64),
        (curve_ng_ext::future_A_timeCall {}.abi_encode(), 0u64),
        (curve_ng_ext::feeCall {}.abi_encode(), 4_000_000u64),
        (
            curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
            20_000_000_000u64,
        ),
        (
            curve_ng_ext::admin_feeCall {}.abi_encode(),
            5_000_000_000u64,
        ),
    ] {
        mock.set_call_ok(
            bh,
            p_curve,
            calldata,
            curve_ng_ext::feeCall::abi_encode_returns(&U256::from(val)),
        );
    }

    // 7. Balancer V2 via canonical IVault.getPoolTokens(poolId) (`M16`) — ZERO pool getBalances()!
    let bal_v2_vault = address!("BA12222222228d8Ba445958a75a0704d566BF2C8");
    let bal_v2_pool_id = B256::repeat_byte(0xB2);
    mock.set_call_ok(
        bh,
        bal_v2_vault,
        balancer_ext::getPoolTokensCall {
            poolId: bal_v2_pool_id,
        }
        .abi_encode(),
        balancer_ext::getPoolTokensCall::abi_encode_returns(&balancer_ext::getPoolTokensReturn {
            tokens: vec![weth, usdc],
            balances: vec![
                U256::from(100_000_000_000_000_000_000u128),
                U256::from(300_000_000_000u128),
            ],
            lastChangeBlock: U256::from(25_000_000u64),
        }),
    );
    mock.set_call_ok(
        bh,
        p_balancer,
        balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
        balancer_ext::getNormalizedWeightsCall::abi_encode_returns(&vec![
            U256::from(800_000_000_000_000_000u128),
            U256::from(200_000_000_000_000_000u128),
        ]),
    );
    mock.set_call_ok(
        bh,
        p_balancer,
        balancer_ext::getScalingFactorsCall {}.abi_encode(),
        balancer_ext::getScalingFactorsCall::abi_encode_returns(&vec![
            U256::from(1_000_000_000_000_000_000u128),
            U256::from(1_000_000_000_000_000_000_000_000_000_000u128),
        ]),
    );
    mock.set_call_ok(
        bh,
        p_balancer,
        balancer_ext::getSwapFeePercentageCall {}.abi_encode(),
        balancer_ext::getSwapFeePercentageCall::abi_encode_returns(&U256::from(
            3_000_000_000_000_000u64,
        )),
    );
    mock.set_call_ok(
        bh,
        p_balancer,
        balancer_ext::getAmplificationParameterCall {}.abi_encode(),
        balancer_ext::getAmplificationParameterCall::abi_encode_returns(
            &balancer_ext::getAmplificationParameterReturn {
                value: U256::ZERO,
                isUpdating: false,
                precision: U256::from(1000u64),
            },
        ),
    );

    // 8. Pendle
    mock.set_call_ok(
        bh,
        p_pendle,
        pendle_ext::readStateCall {
            router: p_pendle_router,
        }
        .abi_encode(),
        pendle_ext::readStateCall::abi_encode_returns(&pendle_ext::MarketState {
            totalPt: I256::try_from(500_000_000_000_000_000_000i128).unwrap(),
            totalSy: I256::try_from(480_000_000_000_000_000_000i128).unwrap(),
            totalLp: I256::try_from(490_000_000_000_000_000_000i128).unwrap(),
            treasury: Address::ZERO,
            scalarRoot: I256::try_from(50_000_000_000_000_000_000i128).unwrap(),
            expiry: U256::from(1_760_000_000u64),
            lnFeeRateRoot: U256::from(1_000_000_000_000_000u64),
            reserveFeePercent: U256::from(80u64),
            lastLnImpliedRate: U256::from(50_000_000_000_000_000u64),
        }),
    );
    mock.set_call_ok(
        bh,
        sy_tok,
        pendle_abi::exchangeRateCall {}.abi_encode(),
        pendle_abi::exchangeRateCall::abi_encode_returns(&U256::from(
            1_050_000_000_000_000_000u128,
        )),
    );

    // 9. ERC-4626
    mock.set_call_ok(
        bh,
        p_erc4626,
        erc4626_abi::totalAssetsCall {}.abi_encode(),
        erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(1_200_000_000_000u128)),
    );
    mock.set_call_ok(
        bh,
        p_erc4626,
        erc20_abi::totalSupplyCall {}.abi_encode(),
        erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(1_000_000_000_000u128)),
    );
    mock.set_call_ok(
        bh,
        p_erc4626,
        erc4626_abi::maxDepositCall {
            receiver: Address::ZERO,
        }
        .abi_encode(),
        erc4626_abi::maxDepositCall::abi_encode_returns(&U256::from(50_000_000_000u128)),
    );
    mock.set_call_ok(
        bh,
        usdc,
        erc20_abi::balanceOfCall { account: p_erc4626 }.abi_encode(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(600_000_000_000u128)),
    );

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();

    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: dai,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: sy_tok,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: pt_tok,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: vault_share,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::VaultShare,
            base_price_hint_e18: 1_200_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ];

    let pools = vec![
        PoolSeed::UniV2 {
            address: p_v2,
            token0: weth,
            token1: usdc,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: Some(good_codehash),
        },
        PoolSeed::AeroV2 {
            address: p_aero_v2,
            token0: usdc,
            token1: dai,
            curve_kind: SolidlyCurveKind::Volatile,
            fee_ppm: 400,
            expected_codehash: Some(good_codehash),
        },
        PoolSeed::UniV3 {
            address: p_v3,
            token0: weth,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 1,
            expected_codehash: Some(good_codehash),
        },
        PoolSeed::AeroCl {
            address: p_aero_cl,
            token0: weth,
            token1: usdc,
            fee_ppm: 500,
            tick_spacing: 100,
            tick_window_words: 0,
            expected_codehash: Some(good_codehash),
        },
        PoolSeed::UniV4 {
            state_view: p_v4_state_view,
            pool_manager: p_v4_manager,
            pool_key: v4_key_safe,
            hook_policy: HookPolicy::Hookless,
            tick_window_words: 1,
            expected_codehash: Some(good_codehash),
        },
        PoolSeed::UniV4 {
            state_view: p_v4_state_view,
            pool_manager: p_v4_manager,
            pool_key: v4_key_denied,
            hook_policy: HookPolicy::Denied,
            tick_window_words: 0,
            expected_codehash: Some(good_codehash),
        },
        PoolSeed::CurveNg {
            address: p_curve,
            coins: vec![usdc, dai],
            expected_codehash: Some(good_codehash),
        },
        PoolSeed::Balancer {
            address: p_balancer,
            vault_binding: BalancerVaultBinding::V2 {
                vault: bal_v2_vault,
                pool_id: bal_v2_pool_id,
            },
            tokens: vec![weth, usdc],
            expected_codehash: Some(good_codehash),
        },
        PoolSeed::Pendle {
            market: p_pendle,
            sy: sy_tok,
            pt: pt_tok,
            router: p_pendle_router,
            initial_anchor: 1_000_000_000_000_000_000,
            expected_codehash: Some(good_codehash),
        },
        PoolSeed::Erc4626 {
            vault: p_erc4626,
            asset: usdc,
            share: vault_share,
            entry_fee_bps: 0,
            exit_fee_bps: 5,
            pause_state: VaultPauseState::Active,
            expected_codehash: Some(good_codehash),
        },
        // 5 rejected pools testing bytecode/registry enforcement:
        PoolSeed::UniV2 {
            address: p_bad_codehash,
            token0: weth,
            token1: usdc,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: Some(B256::repeat_byte(0xAA)),
        },
        PoolSeed::UniV2 {
            address: p_empty_code,
            token0: weth,
            token1: usdc,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
        PoolSeed::UniV2 {
            address: p_eip7702,
            token0: weth,
            token1: usdc,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
        PoolSeed::UniV2 {
            address: p_selfdestruct,
            token0: weth,
            token1: usdc,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
        // Mismatched against real hpm-registry manifest codehash for weth_base!
        PoolSeed::UniV2 {
            address: weth_entry.address,
            token0: weth,
            token1: usdc,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
    ];

    let cfg = HydrationConfig {
        chain: Chain::Base,
        bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
        tick_mode: TickHydrationMode::HydrateActiveWindow,
        min_liquid_tier_e18: 1,
    };

    let report = hydrate_latest_pool_snapshot(&client, &cfg, &tokens, &pools, Some(&registry))
        .await
        .unwrap();

    // Every single RPC read was EIP-1898 pinned!
    assert_eq!(state.read().unpinned_rejections.load(Ordering::SeqCst), 0);

    // 10 valid pools across all 9 PoolKindTag families; 5 bad-bytecode pools rejected!
    assert_eq!(report.hydrated_pools, 10);
    assert_eq!(report.rejected_pools.len(), 5);
    assert!(
        report
            .rejected_pools
            .iter()
            .any(|r| r.address == p_bad_codehash && r.reason.contains("E3031"))
    );
    assert!(
        report
            .rejected_pools
            .iter()
            .any(|r| r.address == p_empty_code)
    );
    assert!(
        report
            .rejected_pools
            .iter()
            .any(|r| r.address == p_eip7702 && r.reason.contains("E3034"))
    );
    assert!(
        report
            .rejected_pools
            .iter()
            .any(|r| r.address == p_selfdestruct && r.reason.contains("E3033"))
    );
    assert!(
        report
            .rejected_pools
            .iter()
            .any(|r| r.address == weth_entry.address && r.reason.contains("E3031"))
    );

    let snap = &report.snapshot;
    snap.validate_invariants().unwrap();
    assert_eq!(snap.uni_v2.pool_ids.len(), 1);
    assert_eq!(snap.aero_v2.pool_ids.len(), 1);
    assert_eq!(
        snap.aero_v2.curve_kind.first(),
        Some(&SolidlyCurveKind::Stable)
    );
    assert_eq!(snap.uni_v3.pool_ids.len(), 1);
    assert_eq!(snap.aero_cl.pool_ids.len(), 1);
    assert_eq!(snap.uni_v4.clmm.pool_ids.len(), 2);
    assert_eq!(snap.curve_ng.pool_ids.len(), 1);
    assert_eq!(snap.balancer.pool_ids.len(), 1);
    assert_eq!(snap.pendle.pool_ids.len(), 1);
    assert_eq!(snap.erc4626.pool_ids.len(), 1);

    // Verify CLMM tick pages hydrated strictly ascending for both UniV3 and UniV4!
    let v3_range = *snap.uni_v3.tick_page_range.first().unwrap();
    let (v3_ticks, v3_nets) = snap.uni_v3.ticks.page(v3_range).unwrap();
    assert_eq!(v3_ticks, &[0, 120]);
    assert_eq!(v3_nets, &[1_000, -1_000]);

    let v4_range = *snap.uni_v4.clmm.tick_page_range.first().unwrap();
    let (v4_ticks, v4_nets) = snap.uni_v4.clmm.ticks.page(v4_range).unwrap();
    assert_eq!(v4_ticks, &[10]);
    assert_eq!(v4_nets, &[555]);

    // Verify Roaring bitmaps: all 9 seeded protocol partitions non-empty, denied UniV4 excluded from hook_safe!
    for tag in [
        PoolKindTag::UniV2,
        PoolKindTag::AeroV2,
        PoolKindTag::UniV3,
        PoolKindTag::AeroCl,
        PoolKindTag::UniV4,
        PoolKindTag::CurveNg,
        PoolKindTag::Balancer,
        PoolKindTag::Pendle,
        PoolKindTag::Erc4626,
    ] {
        assert!(
            !snap
                .bitmaps
                .by_protocol
                .get(tag.index())
                .unwrap()
                .is_empty(),
            "bitmap for {tag:?} must be populated"
        );
    }
    let denied_pid = snap.uni_v4.clmm.pool_ids.get(1).unwrap().0;
    assert!(!snap.bitmaps.hook_safe_pools.contains(denied_pid));
    assert_eq!(snap.bitmaps.active_pools.len(), 10);
    assert_eq!(snap.bitmaps.hook_safe_pools.len(), 9);
    // Pendle pool touches [PT, SY] (`M14`) which are non-hub tokens -> excluded from touching_hubs!
    let pendle_pid_typed = *snap.pendle.pool_ids.first().unwrap();
    let pendle_pid = pendle_pid_typed.0;
    assert!(!snap.bitmaps.touching_hubs.contains(pendle_pid));
    let pendle_tokens = snap.csr.tokens_for_pool(pendle_pid_typed).unwrap();
    assert_eq!(pendle_tokens.len(), 2);
    assert_eq!(
        snap.tokens
            .get(usize::try_from(pendle_tokens.first().unwrap().0).unwrap())
            .unwrap()
            .address
            .to_address(),
        pt_tok
    );
    assert_eq!(
        snap.tokens
            .get(usize::try_from(pendle_tokens.get(1).unwrap().0).unwrap())
            .unwrap()
            .address
            .to_address(),
        sy_tok
    );
    // ERC-4626 vault-wide max_redeem derived from asset.balanceOf(vault) (`M17`):
    // 600_000_000_000 * 1_000_000_000_000 / 1_200_000_000_000 = 500_000_000_000 shares!
    assert_eq!(
        snap.erc4626.max_redeem.first().map(|u| u.to_u256()),
        Some(U256::from(500_000_000_000u128))
    );

    // Crash-atomic rkyv publication + reload via IndexerStore!
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    let (arc_pub, path) = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(snap.as_ref()))
        .unwrap();
    assert!(path.is_file());
    assert_eq!(arc_pub.header.block_number, 25_000_000);
    assert!(store.active_snapshot(Chain::Base).is_some());

    drop(store);
    let reopened = IndexerStore::open(tmp.path()).unwrap();
    let recovered = reopened.active_snapshot(Chain::Base).unwrap();
    assert_eq!(recovered.header, snap.header);
    assert_eq!(recovered.uni_v2.reserve0, snap.uni_v2.reserve0);
    assert_eq!(recovered.pendle.total_pt, snap.pendle.total_pt);
}

// ============================================================================
// Test 2: Adaptive Log Delta Sync, redb Reorg Unwind & Crash Recovery
// ============================================================================

#[tokio::test]
async fn delta_sync_adaptive_logs_reorg_unwind_and_crash_recovery() {
    Box::pin(adaptive_logs_reorg_and_crash(
        NonLogRefreshMode::EveryBlock,
        1_002,
    ))
    .await;
}

#[tokio::test]
async fn adaptive_logs_reorg_and_crash_when_refreshing_only_published_blocks() {
    Box::pin(adaptive_logs_reorg_and_crash(
        NonLogRefreshMode::PublishedBlockOnly,
        1_000,
    ))
    .await;
}

#[expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_assert_message,
    reason = "body shared by the tests of the two refresh modes"
)]
async fn adaptive_logs_reorg_and_crash(mode: NonLogRefreshMode, restored_block: u64) {
    let weth = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
    let usdc = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    let share_tok = address!("0000000000000000000000000000000000005001");
    let v2_pair = address!("0000000000000000000000000000000000006001");
    let v3_pool = address!("0000000000000000000000000000000000006002");
    let vault = share_tok;

    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let b1000 = synthetic_block(1_000, 0x01, B256::repeat_byte(0x00), 1_700_000_000);
    let b1001 = synthetic_block(1_001, 0x02, b1000.hash, 1_700_000_012);
    let b1002 = synthetic_block(1_002, 0x03, b1001.hash, 1_700_000_024);
    let b1003_a = synthetic_block(1_003, 0x04, b1002.hash, 1_700_000_036);
    let b1004_a = synthetic_block(1_004, 0x05, b1003_a.hash, 1_700_000_048);

    let mut mock = MockRpcState {
        max_log_span: Some(2), // Forces adaptive chunk halving on 4-block range!
        ..MockRpcState::default()
    };
    mock.put_block(b1000.clone());
    mock.put_block(b1001.clone());
    mock.put_block(b1002.clone());
    mock.put_block(b1003_a.clone());
    mock.put_block(b1004_a.clone());

    for addr in [v2_pair, v3_pool, vault] {
        mock.code_by_addr.insert(addr, good_code.clone());
    }

    // Baseline state at block 1_000
    let sqrt_init = Uint::<160, 3>::from(1u128 << 96);
    mock.set_call_ok(
        b1000.hash,
        v2_pair,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        uni_v2_abi::getReservesCall::abi_encode_returns(&uni_v2_abi::getReservesReturn {
            reserve0: Uint::<112, 2>::from(1_000u128),
            reserve1: Uint::<112, 2>::from(2_000u128),
            blockTimestampLast: 1_700_000_000,
        }),
    );
    mock.set_call_ok(
        b1000.hash,
        v3_pool,
        uni_v3_abi::slot0Call {}.abi_encode(),
        uni_v3_abi::slot0Call::abi_encode_returns(&uni_v3_abi::slot0Return {
            sqrtPriceX96: sqrt_init,
            tick: Signed::<24, 1>::ZERO,
            observationIndex: 0,
            observationCardinality: 1,
            observationCardinalityNext: 1,
            feeProtocol: 0,
            unlocked: true,
        }),
    );
    mock.set_call_ok(
        b1000.hash,
        v3_pool,
        univ3_ext::liquidityCall {}.abi_encode(),
        univ3_ext::liquidityCall::abi_encode_returns(&10_000u128),
    );
    mock.set_call_ok(
        b1000.hash,
        v3_pool,
        univ3_ext::feeCall {}.abi_encode(),
        univ3_ext::feeCall::abi_encode_returns(&Uint::<24, 1>::from(3_000u32)),
    );
    mock.set_call_ok(
        b1000.hash,
        v3_pool,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        univ3_ext::tickSpacingCall::abi_encode_returns(&Signed::<24, 1>::try_from(60).unwrap()),
    );
    // Authoritative pinned ERC-4626 state across baseline + Fork A blocks (`M10` + `M17`):
    for (bh_pin, assets_val, supply_val) in [
        (b1000.hash, 5_000u64, 5_000u64),
        (b1001.hash, 5_500u64, 5_500u64),
        (b1002.hash, 5_500u64, 5_500u64),
        (b1003_a.hash, 14_500u64, 14_500u64),
        (b1004_a.hash, 14_500u64, 14_500u64),
    ] {
        mock.set_call_ok(
            bh_pin,
            vault,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(assets_val)),
        );
        mock.set_call_ok(
            bh_pin,
            vault,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(supply_val)),
        );
        mock.set_call_ok(
            bh_pin,
            usdc,
            erc20_abi::balanceOfCall { account: vault }.abi_encode(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(assets_val)),
        );
    }

    // Emit canonical logs on Fork A (blocks 1_001..=1_004):
    // Block 1_001: UniV2 Sync -> (1100, 1900), UniV3 Swap -> (sqrt+10, tick 5, liq 10_000), ERC4626 Deposit +500
    let sync_1001 = uni_v2_abi::Sync {
        reserve0: Uint::<112, 2>::from(1_100u128),
        reserve1: Uint::<112, 2>::from(1_900u128),
    };
    let sqrt_1001 = Uint::<160, 3>::from((1u128 << 96) + 10);
    let swap_1001 = uni_v3_abi::Swap {
        sender: Address::ZERO,
        recipient: Address::ZERO,
        amount0: I256::ZERO,
        amount1: I256::ZERO,
        sqrtPriceX96: sqrt_1001,
        liquidity: 10_000,
        tick: Signed::<24, 1>::try_from(5).unwrap(),
    };
    let dep_1001 = erc4626_abi::Deposit {
        sender: Address::ZERO,
        owner: Address::ZERO,
        assets: U256::from(500u64),
        shares: U256::from(500u64),
    };
    mock.logs.push(MockLogEntry {
        block_number: 1_001,
        block_hash: b1001.hash,
        tx_hash: B256::repeat_byte(0xA1),
        tx_index: 0,
        log_index: 0,
        address: v2_pair,
        topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
        data: sync_1001.encode_data(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 1_001,
        block_hash: b1001.hash,
        tx_hash: B256::repeat_byte(0xA1),
        tx_index: 0,
        log_index: 1,
        address: v3_pool,
        topics: vec![uni_v3_abi::Swap::SIGNATURE_HASH, B256::ZERO, B256::ZERO],
        data: swap_1001.encode_data(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 1_001,
        block_hash: b1001.hash,
        tx_hash: B256::repeat_byte(0xA1),
        tx_index: 0,
        log_index: 2,
        address: vault,
        topics: vec![erc4626_abi::Deposit::SIGNATURE_HASH, B256::ZERO, B256::ZERO],
        data: dep_1001.encode_data(),
    });

    // Block 1_002 (Common Ancestor!): UniV2 Sync -> (1200, 1800)
    let sync_1002 = uni_v2_abi::Sync {
        reserve0: Uint::<112, 2>::from(1_200u128),
        reserve1: Uint::<112, 2>::from(1_800u128),
    };
    mock.logs.push(MockLogEntry {
        block_number: 1_002,
        block_hash: b1002.hash,
        tx_hash: B256::repeat_byte(0xA2),
        tx_index: 0,
        log_index: 0,
        address: v2_pair,
        topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
        data: sync_1002.encode_data(),
    });

    // Block 1_003 Fork A (will be orphaned!): UniV2 Sync -> (9999, 9999), UniV3 Swap -> tick 99,
    // AND ERC4626 Deposit +9_000 (proves auxiliary ERC4626 delta ALSO unwinds cleanly on reorg!)
    let sync_1003_a = uni_v2_abi::Sync {
        reserve0: Uint::<112, 2>::from(9_999u128),
        reserve1: Uint::<112, 2>::from(9_999u128),
    };
    let sqrt_1003_a = Uint::<160, 3>::from((1u128 << 96) + 99);
    let swap_1003_a = uni_v3_abi::Swap {
        sender: Address::ZERO,
        recipient: Address::ZERO,
        amount0: I256::ZERO,
        amount1: I256::ZERO,
        sqrtPriceX96: sqrt_1003_a,
        liquidity: 77_777,
        tick: Signed::<24, 1>::try_from(99).unwrap(),
    };
    let dep_1003_a = erc4626_abi::Deposit {
        sender: Address::ZERO,
        owner: Address::ZERO,
        assets: U256::from(9_000u64),
        shares: U256::from(9_000u64),
    };
    mock.logs.push(MockLogEntry {
        block_number: 1_003,
        block_hash: b1003_a.hash,
        tx_hash: B256::repeat_byte(0xA3),
        tx_index: 0,
        log_index: 0,
        address: v2_pair,
        topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
        data: sync_1003_a.encode_data(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 1_003,
        block_hash: b1003_a.hash,
        tx_hash: B256::repeat_byte(0xA3),
        tx_index: 0,
        log_index: 1,
        address: v3_pool,
        topics: vec![uni_v3_abi::Swap::SIGNATURE_HASH, B256::ZERO, B256::ZERO],
        data: swap_1003_a.encode_data(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 1_003,
        block_hash: b1003_a.hash,
        tx_hash: B256::repeat_byte(0xA3),
        tx_index: 0,
        log_index: 2,
        address: vault,
        topics: vec![erc4626_abi::Deposit::SIGNATURE_HASH, B256::ZERO, B256::ZERO],
        data: dep_1003_a.encode_data(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::EthereumMainnet, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    // Hydrate baseline at block 1_000 and publish!
    let baseline_hdr = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 1_000,
        block_hash: b1000.hash,
        parent_hash: b1000.parent_hash,
        state_root: b1000.state_root,
        timestamp: b1000.timestamp,
        base_fee_per_gas: b1000.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: share_tok,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::VaultShare,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ];
    let seeds = vec![
        PoolSeed::UniV2 {
            address: v2_pair,
            token0: weth,
            token1: usdc,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
        PoolSeed::UniV3 {
            address: v3_pool,
            token0: weth,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 0,
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault,
            asset: usdc,
            share: share_tok,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
    ];
    let hyd = hydrate_pool_snapshot(
        &client,
        &baseline_hdr,
        &HydrationConfig::new(Chain::EthereumMainnet),
        &tokens,
        &seeds,
        None,
    )
    .await
    .unwrap();
    let _ = store
        .publish_snapshot(
            Chain::EthereumMainnet,
            PoolSnapshot::clone(hyd.snapshot.as_ref()),
        )
        .unwrap();

    // Sync forward across Fork A (1_001..=1_004) with initial chunk=8 hitting -32005 -> adaptive halving!
    let engine = DeltaSyncEngine::new(
        &client,
        &store,
        DeltaSyncConfig {
            initial_log_chunk_size: 8,
            max_reorg_depth: 128,
        },
    )
    .with_non_log_refresh_mode(mode);
    let rep_a = engine.sync_to_head(Chain::EthereumMainnet).await.unwrap();
    assert_eq!(rep_a.synced_to_block, 1_004);
    assert_eq!(rep_a.blocks_applied, 4);
    assert!(rep_a.reorg_recovery.is_none());
    assert_eq!(rep_a.snapshot.uni_v2.reserve0.first(), Some(&9_999));
    assert_eq!(rep_a.snapshot.uni_v3.tick.first(), Some(&99));
    assert_eq!(rep_a.snapshot.uni_v3.liquidity.first(), Some(&77_777));
    assert_eq!(
        rep_a
            .snapshot
            .erc4626
            .total_assets
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(14_500u64))
    );

    // Now inject a 2-block L1 reorg replacing 1_003 & 1_004 with Fork B (common ancestor = 1_002)!
    let b1003_b = synthetic_block(1_003, 0xB3, b1002.hash, 1_700_000_036);
    let b1004_b = synthetic_block(1_004, 0xB4, b1003_b.hash, 1_700_000_048);
    {
        let mut w = state.write();
        w.put_block(b1003_b.clone());
        w.put_block(b1004_b.clone());
        // Authoritative pinned ERC-4626 state on Fork B (no orphaned deposit -> remains 5_500):
        for bh_b in [b1003_b.hash, b1004_b.hash] {
            w.set_call_ok(
                bh_b,
                vault,
                erc4626_abi::totalAssetsCall {}.abi_encode(),
                erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(5_500u64)),
            );
            w.set_call_ok(
                bh_b,
                vault,
                erc20_abi::totalSupplyCall {}.abi_encode(),
                erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(5_500u64)),
            );
            w.set_call_ok(
                bh_b,
                usdc,
                erc20_abi::balanceOfCall { account: vault }.abi_encode(),
                erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(5_500u64)),
            );
        }
        // Replace orphaned Fork A logs at 1_003 with Fork B logs: UniV2 -> (1_500, 1_500)!
        w.logs.retain(|l| l.block_number <= 1_002);
        let sync_1003_b = uni_v2_abi::Sync {
            reserve0: Uint::<112, 2>::from(1_500u128),
            reserve1: Uint::<112, 2>::from(1_500u128),
        };
        w.logs.push(MockLogEntry {
            block_number: 1_003,
            block_hash: b1003_b.hash,
            tx_hash: B256::repeat_byte(0xB3),
            tx_index: 0,
            log_index: 0,
            address: v2_pair,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: sync_1003_b.encode_data(),
        });
    }

    // Sync again -> MUST detect reorg, unwind 1_004 & 1_003 back to 1_002, and apply Fork B!
    let rep_b = engine.sync_to_head(Chain::EthereumMainnet).await.unwrap();
    let rec = rep_b
        .reorg_recovery
        .as_ref()
        .expect("reorg recovery must trigger on parent-hash divergence");
    assert_eq!(rec.rolled_back_from_block, 1_004);
    assert_eq!(rec.common_ancestor_block, restored_block);
    let restored = if restored_block == 1_002 {
        &b1002
    } else {
        &b1000
    };
    assert_eq!(rec.common_ancestor_hash, restored.hash);
    assert_eq!(
        u64::try_from(rec.unwound_blocks).unwrap(),
        1_004 - restored_block
    );

    // Fork B reserves applied on top of unwound 1_002; UniV3 tick restored to block 1_001 state (5)!
    assert_eq!(rep_b.synced_to_block, 1_004);
    assert_eq!(rep_b.snapshot.header.block_hash.to_b256(), b1004_b.hash);
    assert_eq!(rep_b.snapshot.uni_v2.reserve0.first(), Some(&1_500));
    assert_eq!(rep_b.snapshot.uni_v2.reserve1.first(), Some(&1_500));
    assert_eq!(rep_b.snapshot.uni_v3.tick.first(), Some(&5));
    assert_eq!(rep_b.snapshot.uni_v3.liquidity.first(), Some(&10_000));
    // Orphaned Fork A ERC-4626 deposit (+9_000) MUST have unwound cleanly back to 5_500!
    assert_eq!(
        rep_b
            .snapshot
            .erc4626
            .total_assets
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(5_500u64))
    );

    // Crash recovery after post-reorg forward sync!
    drop(store);
    let reopened = IndexerStore::open(tmp.path()).unwrap();
    let recovered = reopened.active_snapshot(Chain::EthereumMainnet).unwrap();
    assert_eq!(recovered.header.block_hash.to_b256(), b1004_b.hash);
    assert_eq!(recovered.uni_v2.reserve0.first(), Some(&1_500));
    assert_eq!(recovered.uni_v3.tick.first(), Some(&5));
    assert_eq!(
        recovered.erc4626.total_assets.first().map(|u| u.to_u256()),
        Some(U256::from(5_500u64))
    );

    // Verify deep reorg beyond max_reorg_depth fails closed with E7003!
    {
        let mut w = state.write();
        for blk_n in 1_000..=1_004 {
            let hash_b = u8::try_from(0xD0 + (blk_n - 1_000)).unwrap();
            let parent = if blk_n == 1_000 {
                B256::repeat_byte(0xFF)
            } else {
                B256::repeat_byte(hash_b - 1)
            };
            w.put_block(synthetic_block(
                blk_n,
                hash_b,
                parent,
                1_700_000_000 + blk_n,
            ));
        }
    }
    let shallow_engine = DeltaSyncEngine::new(
        &client,
        &reopened,
        DeltaSyncConfig {
            initial_log_chunk_size: 4,
            max_reorg_depth: 2,
        },
    )
    .with_non_log_refresh_mode(mode);
    let deep_err = shallow_engine
        .sync_to_head(Chain::EthereumMainnet)
        .await
        .unwrap_err();
    assert!(matches!(
        deep_err,
        IndexerError::DeepReorgBeyondJournal { .. }
    ));
    assert_eq!(deep_err.diag_code(), DiagCode::E7003);
}

// ============================================================================
// Test 3: Monotonic Timestamp-to-Block Binary Search + Zero-RPC redb Cache
// ============================================================================

#[tokio::test]
async fn timestamp_to_block_monotonic_binary_search_and_redb_cache_hits() {
    let mut mock = MockRpcState::default();
    let base_block: u64 = 10_000;
    let base_ts: u64 = 1_700_000_000;
    let mut prev_hash = B256::ZERO;
    for i in 0u64..512u64 {
        let num = base_block + i;
        let hash = keccak256(num.to_be_bytes());
        mock.put_block(MockBlock {
            number: num,
            hash,
            parent_hash: prev_hash,
            state_root: keccak256((num + 1_000_000).to_be_bytes()),
            timestamp: base_ts + i * 12,
            base_fee: 1_000_000_000,
        });
        prev_hash = hash;
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::EthereumMainnet, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    // Target between block 10_300 (ts + 3600) and 10_301 (ts + 3612) -> must resolve to 10_300!
    let target_ts = base_ts + 3_605;
    let cold = resolve_block_by_timestamp_cached(
        &client,
        &store,
        Chain::EthereumMainnet,
        target_ts,
        base_block,
        base_block + 511,
    )
    .await
    .unwrap();
    assert_eq!(cold.header.block_number, 10_300);
    assert_eq!(cold.header.timestamp, base_ts + 3_600);
    assert_eq!(cold.origin, CacheOrigin::RpcArchive);
    assert!(cold.rpc_calls_used <= 12);

    // Repeat identical query -> redb cache hit with O(1) live canonicality verification (`M12`)!
    let calls_before = state.read().block_header_calls.load(Ordering::SeqCst);
    let warm = resolve_block_by_timestamp_cached(
        &client,
        &store,
        Chain::EthereumMainnet,
        target_ts,
        base_block,
        base_block + 511,
    )
    .await
    .unwrap();
    let calls_after = state.read().block_header_calls.load(Ordering::SeqCst);
    assert_eq!(warm.header.block_number, 10_300);
    assert_eq!(warm.origin, CacheOrigin::RedbCache);
    assert!(warm.rpc_calls_used <= 2);
    assert!(warm.rpc_calls_used < cold.rpc_calls_used);
    assert!(calls_after.saturating_sub(calls_before) <= 2);

    // Also cache block 10_301 directly or via a query -> then an intermediate timestamp (ts + 3611)
    // is proven adjacent by redb bracket with O(1) live canonicality checks (`M12`)!
    let _ = resolve_block_by_timestamp_cached(
        &client,
        &store,
        Chain::EthereumMainnet,
        base_ts + 3_612,
        base_block,
        base_block + 511,
    )
    .await
    .unwrap();
    let calls_before_adj = state.read().block_header_calls.load(Ordering::SeqCst);
    let adjacent = resolve_block_by_timestamp_cached(
        &client,
        &store,
        Chain::EthereumMainnet,
        base_ts + 3_611,
        base_block,
        base_block + 511,
    )
    .await
    .unwrap();
    assert_eq!(adjacent.header.block_number, 10_300);
    assert_eq!(adjacent.origin, CacheOrigin::RedbCache);
    assert!(adjacent.rpc_calls_used <= 2);
    assert!(
        state
            .read()
            .block_header_calls
            .load(Ordering::SeqCst)
            .saturating_sub(calls_before_adj)
            <= 2
    );

    // Schedule resolution + persistence across restart!
    let sched1 = resolve_checkpoint_schedule(
        &client,
        &store,
        Chain::EthereumMainnet,
        base_ts + 600,
        base_ts + 2_400,
        &CheckpointCadence::CustomIntervalSecs(600),
        base_block,
        base_block + 511,
    )
    .await
    .unwrap();
    assert_eq!(sched1.len(), 4);
    assert_eq!(
        sched1
            .iter()
            .map(|s| s.header.block_number)
            .collect::<Vec<_>>(),
        vec![10_050, 10_100, 10_150, 10_200]
    );

    // Drop & reopen store -> repeat schedule hits redb cache with O(1) canonicality checks (zero binary search)!
    drop(store);
    let reopened = IndexerStore::open(tmp.path()).unwrap();
    let calls_before_reopen = state.read().block_header_calls.load(Ordering::SeqCst);
    let sched2 = resolve_checkpoint_schedule(
        &client,
        &reopened,
        Chain::EthereumMainnet,
        base_ts + 600,
        base_ts + 2_400,
        &CheckpointCadence::CustomIntervalSecs(600),
        base_block,
        base_block + 511,
    )
    .await
    .unwrap();
    assert_eq!(sched2.len(), 4);
    assert!(sched2.iter().all(|s| s.origin == CacheOrigin::RedbCache));
    assert!(
        state
            .read()
            .block_header_calls
            .load(Ordering::SeqCst)
            .saturating_sub(calls_before_reopen)
            <= 8
    );

    // Timestamp strictly before low_block fails cleanly with BlockNotFound!
    let err = resolve_block_by_timestamp_cached(
        &client,
        &reopened,
        Chain::EthereumMainnet,
        base_ts - 100,
        base_block,
        base_block + 511,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        IndexerError::Rpc(RpcError::BlockNotFound { .. })
    ));
}

// ============================================================================
// Test 4: Generalized Arbitrary-Wallet Discovery Across Multiple Synthetic
//         Wallets & Top-50 Protocols (Zero Hardcoded Addresses!)
// ============================================================================

#[tokio::test]
async fn generalized_arbitrary_wallet_discovery_across_multiple_synthetic_wallets_and_protocols() {
    let registry = load_workspace_registry().unwrap();
    let aave_v3_pool = registry
        .iter_contracts()
        .find(|c| c.chain_id == Chain::Base.chain_id() && c.id.as_str() == "aave_v3_pool_base")
        .expect("aave_v3_pool_base in manifest")
        .address;

    // Two completely synthetic arbitrary wallets (NOT any held-out address!)
    let wallet_alpha = address!("111111111111111111111111111111111111aaaa");
    let wallet_beta = address!("222222222222222222222222222222222222bbbb");

    let discovered_erc20 = address!("0000000000000000000000000000000000007001");
    let closed_erc20 = address!("0000000000000000000000000000000000007002");
    let reverting_erc20 = address!("0000000000000000000000000000000000007003");
    let clmm_nfpm = address!("03a520b32C04BF3bEEf7BEb72E919cf822Ed34f1");
    let token_a = address!("0000000000000000000000000000000000007005");
    let token_b = address!("0000000000000000000000000000000000007006");

    let blk = synthetic_block(20_000, 0x55, B256::repeat_byte(0x54), 1_730_000_000);
    let bh = blk.hash;
    let mut mock = MockRpcState::default();
    mock.put_block(blk);

    mock.balances.insert(
        (bh, wallet_alpha),
        U256::from(2_500_000_000_000_000_000u128),
    );
    mock.balances
        .insert((bh, wallet_beta), U256::from(100_000_000_000_000_000u128));

    let alpha_topic = B256::left_padding_from(wallet_alpha.as_slice());
    let beta_topic = B256::left_padding_from(wallet_beta.as_slice());

    // Wallet Alpha logs:
    // 1. Inbound ERC-20 transfer of `discovered_erc20` (500 units)
    mock.logs.push(MockLogEntry {
        block_number: 19_910,
        block_hash: bh,
        tx_hash: B256::repeat_byte(0x11),
        tx_index: 0,
        log_index: 0,
        address: discovered_erc20,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, alpha_topic],
        data: U256::from(500u64).to_be_bytes::<32>().to_vec(),
    });
    // 2. Inbound then outbound ERC-20 transfer of `closed_erc20` (now 0 balance -> HistoricalClosed!)
    mock.logs.push(MockLogEntry {
        block_number: 19_920,
        block_hash: bh,
        tx_hash: B256::repeat_byte(0x12),
        tx_index: 0,
        log_index: 0,
        address: closed_erc20,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, alpha_topic],
        data: U256::from(1_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 19_930,
        block_hash: bh,
        tx_hash: B256::repeat_byte(0x13),
        tx_index: 0,
        log_index: 0,
        address: closed_erc20,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, alpha_topic, B256::ZERO],
        data: U256::from(1_000u64).to_be_bytes::<32>().to_vec(),
    });
    // 3. ERC-721 Transfer (4 topics) giving Wallet Alpha CLMM NFT tokenId = 4242!
    let token_id = U256::from(4_242u64);
    mock.logs.push(MockLogEntry {
        block_number: 19_950,
        block_hash: bh,
        tx_hash: B256::repeat_byte(0x14),
        tx_index: 0,
        log_index: 0,
        address: clmm_nfpm,
        topics: vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            B256::ZERO,
            alpha_topic,
            B256::from(token_id.to_be_bytes::<32>()),
        ],
        data: Vec::new(),
    });
    // 4. Solidly Gauge ClaimRewards event for Wallet Alpha!
    let gauge_addr = address!("0000000000000000000000000000000000007007");
    mock.logs.push(MockLogEntry {
        block_number: 19_960,
        block_hash: bh,
        tx_hash: B256::repeat_byte(0x15),
        tx_index: 0,
        log_index: 0,
        address: gauge_addr,
        topics: vec![rewards_ext::ClaimRewards::SIGNATURE_HASH, alpha_topic],
        data: U256::from(77u64).to_be_bytes::<32>().to_vec(),
    });

    // Wallet Beta logs: inbound transfer of `reverting_erc20` whose balanceOf REVERTS!
    mock.logs.push(MockLogEntry {
        block_number: 19_980,
        block_hash: bh,
        tx_hash: B256::repeat_byte(0x21),
        tx_index: 0,
        log_index: 0,
        address: reverting_erc20,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, beta_topic],
        data: U256::from(250u64).to_be_bytes::<32>().to_vec(),
    });

    // Multicall3 responses for Wallet Alpha:
    mock.set_call_ok(
        bh,
        discovered_erc20,
        erc20_abi::balanceOfCall {
            account: wallet_alpha,
        }
        .abi_encode(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(500u64)),
    );
    mock.set_call_ok(
        bh,
        closed_erc20,
        erc20_abi::balanceOfCall {
            account: wallet_alpha,
        }
        .abi_encode(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
    );
    mock.set_call_ok(
        bh,
        gauge_addr,
        erc20_abi::balanceOfCall {
            account: wallet_alpha,
        }
        .abi_encode(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(123u64)),
    );
    mock.set_call_ok(
        bh,
        aave_v3_pool,
        aave_v3_abi::getUserAccountDataCall { user: wallet_alpha }.abi_encode(),
        aave_v3_abi::getUserAccountDataCall::abi_encode_returns(
            &aave_v3_abi::getUserAccountDataReturn {
                totalCollateralBase: U256::from(100_000_000_000u64),
                totalDebtBase: U256::from(40_000_000_000u64),
                availableBorrowsBase: U256::from(40_000_000_000u64),
                currentLiquidationThreshold: U256::from(8_250u64),
                ltv: U256::from(8_000u64),
                healthFactor: U256::from(2_062_500_000_000_000_000u128),
            },
        ),
    );
    mock.set_call_ok(
        bh,
        clmm_nfpm,
        uni_v3_abi::positionsCall { tokenId: token_id }.abi_encode(),
        uni_v3_abi::positionsCall::abi_encode_returns(&uni_v3_abi::positionsReturn {
            nonce: Uint::<96, 2>::ZERO,
            operator: Address::ZERO,
            token0: token_a,
            token1: token_b,
            fee: Uint::<24, 1>::from(3_000u32),
            tickLower: Signed::<24, 1>::try_from(-600).unwrap(),
            tickUpper: Signed::<24, 1>::try_from(600).unwrap(),
            liquidity: 88_888,
            feeGrowthInside0LastX128: U256::ZERO,
            feeGrowthInside1LastX128: U256::ZERO,
            tokensOwed0: 15,
            tokensOwed1: 25,
        }),
    );

    // Multicall3 responses for Wallet Beta: reverting_erc20 explicitly REVERTS!
    mock.set_call_revert(
        bh,
        reverting_erc20,
        erc20_abi::balanceOfCall {
            account: wallet_beta,
        }
        .abi_encode(),
    );
    mock.set_call_ok(
        bh,
        aave_v3_pool,
        aave_v3_abi::getUserAccountDataCall { user: wallet_beta }.abi_encode(),
        aave_v3_abi::getUserAccountDataCall::abi_encode_returns(
            &aave_v3_abi::getUserAccountDataReturn {
                totalCollateralBase: U256::ZERO,
                totalDebtBase: U256::ZERO,
                availableBorrowsBase: U256::ZERO,
                currentLiquidationThreshold: U256::ZERO,
                ltv: U256::ZERO,
                healthFactor: U256::MAX,
            },
        ),
    );

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    // 1. Zero owner address MUST fail closed!
    let zero_req = WalletDiscoveryRequest::new(Chain::Base, Address::ZERO, 19_900, 20_000);
    assert!(matches!(
        discover_wallet_positions(&client, &registry, Some(&store), &zero_req).await,
        Err(IndexerError::InvalidInput(_))
    ));

    // 2. Discover Wallet Alpha across AaveV3 + Weth + AerodromeV2 + UniswapV3!
    let mut alpha_req = WalletDiscoveryRequest::new(Chain::Base, wallet_alpha, 19_900, 20_000);
    alpha_req.protocols = vec![
        ProtocolId::AaveV3,
        ProtocolId::AerodromeV2,
        ProtocolId::UniswapV3,
    ];
    let alpha_report = discover_wallet_positions(&client, &registry, Some(&store), &alpha_req)
        .await
        .unwrap();

    assert_eq!(
        alpha_report.native_balance,
        Known::Known(U256::from(2_500_000_000_000_000_000u128))
    );
    assert_eq!(alpha_report.interactions.len(), 5);

    let active_tok = alpha_report
        .positions
        .iter()
        .find(|p| p.contract == discovered_erc20)
        .expect("log-discovered active ERC-20 must appear");
    assert_eq!(active_tok.status, PositionActivityStatus::Active);
    assert_eq!(
        active_tok.balance_or_shares,
        Known::Known(U256::from(500u64))
    );

    let closed_tok = alpha_report
        .positions
        .iter()
        .find(|p| p.contract == closed_erc20)
        .expect("historically closed ERC-20 must be retained as HistoricalClosed");
    assert_eq!(closed_tok.status, PositionActivityStatus::HistoricalClosed);
    assert_eq!(closed_tok.balance_or_shares, Known::Known(U256::ZERO));

    let aave_pos = alpha_report
        .positions
        .iter()
        .find(|p| p.contract == aave_v3_pool)
        .expect("Aave v3 position must be discovered");
    assert_eq!(aave_pos.status, PositionActivityStatus::Active);
    assert_eq!(aave_pos.kind, DiscoveredPositionKind::LendingAccount);
    assert_eq!(
        aave_pos.debt_amount,
        Some(Known::Known(U256::from(40_000_000_000u64)))
    );

    let nft_pos = alpha_report
        .positions
        .iter()
        .find(|p| {
            p.contract == clmm_nfpm
                && p.kind == DiscoveredPositionKind::ClmmNft
                && p.clmm_detail.is_some()
        })
        .expect("CLMM NFT position must be discovered via ERC-721 Transfer + positions(tokenId)");
    assert_eq!(nft_pos.status, PositionActivityStatus::Active);
    let clmm_obs = nft_pos
        .clmm_detail
        .as_ref()
        .and_then(Known::as_fresh)
        .copied()
        .expect("expected decoded CLMM position observation");
    assert_eq!(clmm_obs.token_id, token_id);
    assert_eq!(clmm_obs.liquidity, 88_888);
    assert_eq!(clmm_obs.tokens_owed0, 15);

    // 3. Discover Wallet Beta -> completely isolated + honest Known::Unavailable on reverting token!
    let mut beta_req = WalletDiscoveryRequest::new(Chain::Base, wallet_beta, 19_900, 20_000);
    beta_req.protocols = vec![ProtocolId::AaveV3];
    let beta_report = discover_wallet_positions(&client, &registry, Some(&store), &beta_req)
        .await
        .unwrap();

    assert_eq!(beta_report.interactions.len(), 1);
    let rev_pos = beta_report
        .positions
        .iter()
        .find(|p| p.contract == reverting_erc20)
        .expect("reverting ERC-20 must surface honestly as Unverified");
    assert_eq!(rev_pos.status, PositionActivityStatus::Unverified);
    assert_eq!(
        rev_pos.balance_or_shares,
        Known::Unavailable(UnavailableReason::ViewCallReverted)
    );
    // Wallet Beta MUST NOT leak any of Wallet Alpha's positions!
    assert!(
        !beta_report
            .positions
            .iter()
            .any(|p| p.contract == discovered_erc20)
    );
    assert!(
        !beta_report
            .positions
            .iter()
            .any(|p| p.contract == clmm_nfpm)
    );
    assert_eq!(state.read().unpinned_rejections.load(Ordering::SeqCst), 0);
}

// ============================================================================
// Test 5: Historical Checkpoint & Cashflow Reconstruction, Known::Unavailable /
//         Known::Stale Honesty, redb Checkpoint Caching & hpm-accounting Bridge
// ============================================================================

#[tokio::test]
async fn historical_checkpoint_reconstruction_known_unavailable_honesty_and_accounting_bridge() {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("333333333333333333333333333333333333cccc");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let unpriced_tok = address!("0000000000000000000000000000000000008888");
    let base_asset = AssetId::erc20(Chain::Base, usdc);

    let base_ts: u64 = 1_720_000_000;
    let mut mock = MockRpcState::default();
    let mut prev = B256::ZERO;
    let mut block_hashes = BTreeMap::new();
    for b in 100u64..=400u64 {
        let h = keccak256(b.to_be_bytes());
        block_hashes.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 999).to_be_bytes()),
            timestamp: base_ts + (b - 100) * 60, // 1 minute per block
            base_fee: 1_000_000_000,
        });
        prev = h;
    }

    let h100 = *block_hashes.get(&100).unwrap();
    let h200 = *block_hashes.get(&200).unwrap();
    let h300 = *block_hashes.get(&300).unwrap();
    let h400 = *block_hashes.get(&400).unwrap();

    // Wallet receives 1,000 USDC at block 100, +500 USDC deposit at block 200, +100 unpriced_tok at block 400!
    let owner_topic = B256::left_padding_from(wallet.as_slice());
    mock.logs.push(MockLogEntry {
        block_number: 100,
        block_hash: h100,
        tx_hash: B256::repeat_byte(0xC1),
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, owner_topic],
        data: U256::from(1_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 200,
        block_hash: h200,
        tx_hash: B256::repeat_byte(0xC2),
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, owner_topic],
        data: U256::from(500_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 400,
        block_hash: h400,
        tx_hash: B256::repeat_byte(0xC4),
        tx_index: 0,
        log_index: 0,
        address: unpriced_tok,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, owner_topic],
        data: U256::from(100_000_000u64).to_be_bytes::<32>().to_vec(),
    });

    let usdc_bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();
    let unpriced_bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();
    let weth_base = address!("4200000000000000000000000000000000000006");

    // Block 100: 1,000 USDC, 0 WETH, 0 unpriced_tok, 0 ETH
    mock.set_call_ok(
        h100,
        weth_base,
        usdc_bal_call.clone(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
    );
    mock.set_call_ok(
        h100,
        usdc,
        usdc_bal_call.clone(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(1_000_000_000u64)),
    );
    mock.set_call_ok(
        h100,
        unpriced_tok,
        unpriced_bal_call.clone(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
    );

    // Block 200: 1,650 USDC (500 deposit + 150 yield!), 0 WETH, 0 unpriced_tok
    mock.set_call_ok(
        h200,
        weth_base,
        usdc_bal_call.clone(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
    );
    mock.set_call_ok(
        h200,
        usdc,
        usdc_bal_call.clone(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(1_650_000_000u64)),
    );
    mock.set_call_ok(
        h200,
        unpriced_tok,
        unpriced_bal_call.clone(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
    );

    // Block 300: PRUNED ARCHIVE STATE (`missing trie node`) -> MUST emit Known::Unavailable, NEVER 0!
    mock.pruned_block_hashes.insert(
        h300,
        "missing trie node for historical archive state".to_owned(),
    );

    // Block 400: 1,700 USDC + 100 unpriced_tok (NO price for unpriced_tok -> Known::Unknown!)
    mock.set_call_ok(
        h400,
        weth_base,
        usdc_bal_call.clone(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
    );
    mock.set_call_ok(
        h400,
        usdc,
        usdc_bal_call,
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(1_700_000_000u64)),
    );
    mock.set_call_ok(
        h400,
        unpriced_tok,
        unpriced_bal_call,
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(100_000_000u64)),
    );

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    // Pricing table: USDC = 1_000_000 base units per 10^6 raw units (* 1e18 scale);
    // STALE at block 200 (age = 5); unpriced_tok intentionally absent -> Known::Unknown!
    let mut pricing = HistoricalPricingTable::default();
    let usdc_fresh = AssetBasePrice::from_base_units_per_token(6, U256::from(1_000_000u64))
        .expect("exact USDC 1:1 base price");
    pricing
        .by_block_and_token
        .insert((100, usdc), Known::Known(usdc_fresh));
    pricing.by_block_and_token.insert(
        (200, usdc),
        Known::Stale {
            value: usdc_fresh,
            observed_at: UnixMs(1_720_005_000_000),
            older_than_blocks: 5,
        },
    );
    pricing
        .by_block_and_token
        .insert((400, usdc), Known::Known(usdc_fresh));

    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 300 * 60,
        CheckpointCadence::CustomIntervalSecs(100 * 60),
        100..=400,
        base_asset,
    );
    req.protocols = vec![ProtocolId::Weth];
    req.extra_tokens = vec![usdc];
    req.pricing = pricing;

    let report = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();

    assert_eq!(report.checkpoints.len(), 4);
    assert_eq!(
        report
            .checkpoints
            .iter()
            .map(|c| c.block_ref.number)
            .collect::<Vec<_>>(),
        vec![100, 200, 300, 400]
    );

    // Checkpoint 0 (block 100): fresh Known::Known(1_000_000_000), Complete!
    let cp0 = report.checkpoints.first().unwrap();
    assert_eq!(
        cp0.total_mark_base,
        Known::Known(U256::from(1_000_000_000u64))
    );
    assert_eq!(cp0.completeness, ValuationCompleteness::Complete);
    assert_eq!(cp0.external_cashflows.len(), 1);
    assert_eq!(
        cp0.external_cashflows.first().unwrap().direction,
        CashflowDirection::Inflow
    );

    // Checkpoint 1 (block 200): monotonically preserves Known::Stale(older_than_blocks = 5)!
    let cp1 = report.checkpoints.get(1).unwrap();
    assert!(matches!(
        cp1.total_mark_base,
        Known::Stale {
            value,
            older_than_blocks: 5,
            ..
        } if value == U256::from(1_650_000_000u64)
    ));

    // Checkpoint 2 (block 300): HONEST Known::Unavailable(ArchiveUnavailable), NEVER fabricated 0!
    let cp2 = report.checkpoints.get(2).unwrap();
    assert_eq!(
        cp2.native_balance,
        Known::Unavailable(UnavailableReason::ArchiveUnavailable)
    );
    assert_eq!(
        cp2.total_mark_base,
        Known::Unavailable(UnavailableReason::ArchiveUnavailable)
    );
    assert_eq!(cp2.completeness, ValuationCompleteness::Unavailable);

    // Checkpoint 3 (block 400): HONEST Known::Unknown(MissingOraclePrice) + Partial completeness!
    let cp3 = report.checkpoints.get(3).unwrap();
    assert_eq!(
        cp3.total_mark_base,
        Known::Unknown(UnknownReason::MissingOraclePrice)
    );
    assert_eq!(cp3.completeness, ValuationCompleteness::Partial);

    // Verify repeat call hits BOTH ts_to_block cache AND redb historical_checkpoints cache (0 Multicall3 RPCs)!
    let mc_before = state.read().multicall_calls.load(Ordering::SeqCst);
    let report_cached = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    let mc_after = state.read().multicall_calls.load(Ordering::SeqCst);
    assert_eq!(mc_before, mc_after);
    assert_eq!(report_cached.cached_timestamp_resolutions, 4);
    assert_eq!(report_cached.rpc_timestamp_resolutions, 0);
    assert!(
        report_cached
            .checkpoints
            .iter()
            .all(|c| c.origin == CacheOrigin::RedbCache)
    );

    // Bridge directly into hpm-accounting!
    // 1. Strict max_stale_blocks = 0 rejects stale cp1 -> onchain_mark_base = None!
    let strict_inputs: Vec<HistoricalCheckpointInput> = report.to_accounting_checkpoints(0);
    assert_eq!(
        strict_inputs.first().unwrap().onchain_mark_base,
        Some(U256::from(1_000_000_000u64))
    );
    assert_eq!(strict_inputs.get(1).unwrap().onchain_mark_base, None);
    assert_eq!(strict_inputs.get(2).unwrap().onchain_mark_base, None);
    assert_eq!(strict_inputs.get(3).unwrap().onchain_mark_base, None);

    // 2. Policy max_stale_blocks = 10 accepts cp1 (age 5), while STILL refusing unavailable cp2 & unpriced cp3!
    let relaxed_inputs = report.to_accounting_checkpoints(10);
    assert_eq!(
        relaxed_inputs.get(1).unwrap().onchain_mark_base,
        Some(U256::from(1_650_000_000u64))
    );
    assert_eq!(relaxed_inputs.get(2).unwrap().onchain_mark_base, None);
    assert_eq!(relaxed_inputs.get(3).unwrap().onchain_mark_base, None);

    // Pipe directly into hpm-accounting export (TWR/MWR/CSV/JSON) and verify deterministic output!
    let export = build_historical_analytics_export(
        wallet,
        base_asset,
        CostBasisMethod::Fifo,
        &relaxed_inputs,
    )
    .unwrap();
    assert!(export.series.len() >= 4);
    let csv = export_historical_csv(&export);
    assert!(csv.contains("timestamp_utc,chain_id,block_number"));
    assert!(csv.contains("unavailable"));
    let json_str = export_historical_json(&export).unwrap();
    assert!(json_str.contains("\"schema_version\""));
}

// ============================================================================
// Test 6: UniV4 Swap/ModifyLiquidity, UniV3 Mint/Burn In-Range vs Out-of-Range,
//         AeroV2 Reversible Delta & Crash Recovery Immediately After Rollback
// ============================================================================

#[tokio::test]
async fn univ4_and_clmm_mint_burn_aerov2_delta_sync_and_immediate_rollback_crash_recovery() {
    let weth = address!("4200000000000000000000000000000000000006");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let aero_v2_pool = address!("0000000000000000000000000000000000009001");
    let v3_pool = address!("0000000000000000000000000000000000009002");
    let v4_state_view = address!("0000000000000000000000000000000000009003");
    let v4_manager = address!("0000000000000000000000000000000000009004");

    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let v4_key = UniV4PoolKey {
        currency0: AddressBytes::from(weth),
        currency1: AddressBytes::from(usdc),
        fee: 500,
        tick_spacing: 10,
        hooks: AddressBytes::from(Address::ZERO),
    };
    let v4_id = compute_univ4_pool_id(&v4_key).unwrap();

    let b500 = synthetic_block(500, 0x10, B256::repeat_byte(0x0F), 1_740_000_000);
    let b501_a = synthetic_block(501, 0x11, b500.hash, 1_740_000_002);

    let mut mock = MockRpcState::default();
    mock.put_block(b500.clone());
    mock.put_block(b501_a.clone());
    for addr in [aero_v2_pool, v3_pool, v4_state_view] {
        mock.code_by_addr.insert(addr, good_code.clone());
    }

    let sqrt_init = Uint::<160, 3>::from(1u128 << 96);
    mock.set_call_ok(
        b500.hash,
        aero_v2_pool,
        solidly_v2_abi::getReservesCall {}.abi_encode(),
        solidly_v2_abi::getReservesCall::abi_encode_returns(&solidly_v2_abi::getReservesReturn {
            reserve0: U256::from(10_000u64),
            reserve1: U256::from(20_000u64),
            blockTimestampLast: U256::from(1_740_000_000u64),
        }),
    );
    mock.set_call_ok(
        b500.hash,
        aero_v2_pool,
        solidly_v2_ext::stableCall {}.abi_encode(),
        solidly_v2_ext::stableCall::abi_encode_returns(&false),
    );
    mock.set_call_ok(
        b500.hash,
        v3_pool,
        uni_v3_abi::slot0Call {}.abi_encode(),
        uni_v3_abi::slot0Call::abi_encode_returns(&uni_v3_abi::slot0Return {
            sqrtPriceX96: sqrt_init,
            tick: Signed::<24, 1>::try_from(100).unwrap(),
            observationIndex: 0,
            observationCardinality: 1,
            observationCardinalityNext: 1,
            feeProtocol: 0,
            unlocked: true,
        }),
    );
    mock.set_call_ok(
        b500.hash,
        v3_pool,
        univ3_ext::liquidityCall {}.abi_encode(),
        univ3_ext::liquidityCall::abi_encode_returns(&50_000u128),
    );
    mock.set_call_ok(
        b500.hash,
        v3_pool,
        univ3_ext::feeCall {}.abi_encode(),
        univ3_ext::feeCall::abi_encode_returns(&Uint::<24, 1>::from(3_000u32)),
    );
    mock.set_call_ok(
        b500.hash,
        v3_pool,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        univ3_ext::tickSpacingCall::abi_encode_returns(&Signed::<24, 1>::try_from(60).unwrap()),
    );
    mock.set_call_ok(
        b500.hash,
        v4_state_view,
        uni_v4_abi::getSlot0Call { poolId: v4_id }.abi_encode(),
        uni_v4_abi::getSlot0Call::abi_encode_returns(&uni_v4_abi::getSlot0Return {
            sqrtPriceX96: sqrt_init,
            tick: Signed::<24, 1>::try_from(50).unwrap(),
            protocolFee: Uint::<24, 1>::ZERO,
            lpFee: Uint::<24, 1>::from(500u32),
        }),
    );
    mock.set_call_ok(
        b500.hash,
        v4_state_view,
        uni_v4_abi::getLiquidityCall { poolId: v4_id }.abi_encode(),
        uni_v4_abi::getLiquidityCall::abi_encode_returns(&30_000u128),
    );

    // Block 501 Fork A logs:
    // 1. AeroV2 Sync -> (12_000, 18_000)
    mock.logs.push(MockLogEntry {
        block_number: 501,
        block_hash: b501_a.hash,
        tx_hash: B256::repeat_byte(0xE1),
        tx_index: 0,
        log_index: 0,
        address: aero_v2_pool,
        topics: vec![solidly_v2_abi::Sync::SIGNATURE_HASH],
        data: solidly_v2_abi::Sync {
            reserve0: U256::from(12_000u64),
            reserve1: U256::from(18_000u64),
        }
        .encode_data(),
    });
    // 2. UniV3 Mint IN-RANGE [0, 200) +5_000 AND Mint OUT-OF-RANGE [200, 400) +99_999 (ignored!)
    //    AND Burn IN-RANGE [0, 200) -2_000 -> net liquidity = 50_000 + 5_000 - 2_000 = 53_000!
    let mint_in = univ3_ext::Mint {
        sender: Address::ZERO,
        owner: Address::ZERO,
        tickLower: Signed::<24, 1>::ZERO,
        tickUpper: Signed::<24, 1>::try_from(200).unwrap(),
        amount: 5_000,
        amount0: U256::ZERO,
        amount1: U256::ZERO,
    };
    let mint_out = univ3_ext::Mint {
        sender: Address::ZERO,
        owner: Address::ZERO,
        tickLower: Signed::<24, 1>::try_from(200).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(400).unwrap(),
        amount: 99_999,
        amount0: U256::ZERO,
        amount1: U256::ZERO,
    };
    let burn_in = univ3_ext::Burn {
        owner: Address::ZERO,
        tickLower: Signed::<24, 1>::ZERO,
        tickUpper: Signed::<24, 1>::try_from(200).unwrap(),
        amount: 2_000,
        amount0: U256::ZERO,
        amount1: U256::ZERO,
    };
    let encode_i24_topic = |t: i32| -> B256 {
        let i = I256::try_from(t).unwrap();
        B256::from(i.to_be_bytes::<32>())
    };
    mock.logs.push(MockLogEntry {
        block_number: 501,
        block_hash: b501_a.hash,
        tx_hash: B256::repeat_byte(0xE1),
        tx_index: 0,
        log_index: 1,
        address: v3_pool,
        topics: vec![
            univ3_ext::Mint::SIGNATURE_HASH,
            B256::ZERO,
            encode_i24_topic(0),
            encode_i24_topic(200),
        ],
        data: mint_in.encode_data(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 501,
        block_hash: b501_a.hash,
        tx_hash: B256::repeat_byte(0xE1),
        tx_index: 0,
        log_index: 2,
        address: v3_pool,
        topics: vec![
            univ3_ext::Mint::SIGNATURE_HASH,
            B256::ZERO,
            encode_i24_topic(200),
            encode_i24_topic(400),
        ],
        data: mint_out.encode_data(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 501,
        block_hash: b501_a.hash,
        tx_hash: B256::repeat_byte(0xE1),
        tx_index: 0,
        log_index: 3,
        address: v3_pool,
        topics: vec![
            univ3_ext::Burn::SIGNATURE_HASH,
            B256::ZERO,
            encode_i24_topic(0),
            encode_i24_topic(200),
        ],
        data: burn_in.encode_data(),
    });
    // 3. UniV4 Swap (tick -> 60, liq -> 30_000) + ModifyLiquidity IN-RANGE [0, 100) +4_000 -> 34_000!
    mock.logs.push(MockLogEntry {
        block_number: 501,
        block_hash: b501_a.hash,
        tx_hash: B256::repeat_byte(0xE1),
        tx_index: 0,
        log_index: 4,
        address: v4_manager,
        topics: vec![uni_v4_abi::Swap::SIGNATURE_HASH, v4_id, B256::ZERO],
        data: uni_v4_abi::Swap {
            id: v4_id,
            sender: Address::ZERO,
            amount0: 0,
            amount1: 0,
            sqrtPriceX96: Uint::<160, 3>::from((1u128 << 96) + 50),
            liquidity: 30_000,
            tick: Signed::<24, 1>::try_from(60).unwrap(),
            fee: Uint::<24, 1>::from(500u32),
        }
        .encode_data(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 501,
        block_hash: b501_a.hash,
        tx_hash: B256::repeat_byte(0xE1),
        tx_index: 0,
        log_index: 5,
        address: v4_manager,
        topics: vec![
            uni_v4_abi::ModifyLiquidity::SIGNATURE_HASH,
            v4_id,
            B256::ZERO,
        ],
        data: uni_v4_abi::ModifyLiquidity {
            id: v4_id,
            sender: Address::ZERO,
            tickLower: Signed::<24, 1>::ZERO,
            tickUpper: Signed::<24, 1>::try_from(100).unwrap(),
            liquidityDelta: I256::try_from(4_000i128).unwrap(),
            salt: B256::ZERO,
        }
        .encode_data(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let hdr500 = SnapshotHeader {
        chain: Chain::Base,
        block_number: 500,
        block_hash: b500.hash,
        parent_hash: b500.parent_hash,
        state_root: b500.state_root,
        timestamp: b500.timestamp,
        base_fee_per_gas: b500.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
    ];
    let seeds = vec![
        PoolSeed::AeroV2 {
            address: aero_v2_pool,
            token0: weth,
            token1: usdc,
            curve_kind: SolidlyCurveKind::Volatile,
            fee_ppm: 3_000,
            expected_codehash: None,
        },
        PoolSeed::UniV3 {
            address: v3_pool,
            token0: weth,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 0,
            expected_codehash: None,
        },
        PoolSeed::UniV4 {
            state_view: v4_state_view,
            pool_manager: v4_manager,
            pool_key: v4_key,
            hook_policy: HookPolicy::Hookless,
            tick_window_words: 0,
            expected_codehash: None,
        },
    ];
    let hyd = hydrate_pool_snapshot(
        &client,
        &hdr500,
        &HydrationConfig::new(Chain::Base),
        &tokens,
        &seeds,
        None,
    )
    .await
    .unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hyd.snapshot.as_ref()))
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let rep1 = engine.sync_to_block(Chain::Base, 501).await.unwrap();
    assert_eq!(rep1.snapshot.uni_v3.liquidity.first(), Some(&53_000));
    assert_eq!(rep1.snapshot.uni_v4.clmm.tick.first(), Some(&60));
    assert_eq!(rep1.snapshot.uni_v4.clmm.liquidity.first(), Some(&34_000));
    assert_eq!(
        rep1.snapshot.aero_v2.reserve0.first().map(|v| v.to_u256()),
        Some(U256::from(12_000u64))
    );

    // Reorg block 501 off the chain (target_block == 500 -> immediate rollback without forward sync!)
    {
        let mut w = state.write();
        w.blocks.remove(&501);
        w.latest_block = 500;
    }
    let rep_rb = engine.sync_to_block(Chain::Base, 500).await.unwrap();
    assert!(rep_rb.reorg_recovery.is_some());
    assert_eq!(rep_rb.synced_to_block, 500);
    assert_eq!(rep_rb.snapshot.uni_v3.liquidity.first(), Some(&50_000));
    assert_eq!(rep_rb.snapshot.uni_v4.clmm.tick.first(), Some(&50));
    assert_eq!(rep_rb.snapshot.uni_v4.clmm.liquidity.first(), Some(&30_000));
    assert_eq!(
        rep_rb
            .snapshot
            .aero_v2
            .reserve0
            .first()
            .map(|v| v.to_u256()),
        Some(U256::from(10_000u64))
    );

    // Crash IMMEDIATELY after rollback -> reopen IndexerStore MUST recover exact block 500 generation!
    drop(store);
    let reopened = IndexerStore::open(tmp.path()).unwrap();
    let rec = reopened.active_snapshot(Chain::Base).unwrap();
    assert_eq!(rec.header.block_number, 500);
    assert_eq!(rec.header.block_hash.to_b256(), b500.hash);
    assert_eq!(rec.uni_v3.liquidity.first(), Some(&50_000));
    assert_eq!(rec.uni_v4.clmm.liquidity.first(), Some(&30_000));
    assert_eq!(
        rec.aero_v2.reserve0.first().map(|v| v.to_u256()),
        Some(U256::from(10_000u64))
    );
}

// ============================================================================
// Test 7: Transferred-Out ERC-721 CLMM NFT Classified HistoricalClosed
//         (Never Leaks New Owner's Live Liquidity!)
// ============================================================================

#[tokio::test]
async fn transferred_out_erc721_nft_is_classified_historical_closed_not_active() {
    let registry = load_workspace_registry().unwrap();
    let original_owner = address!("444444444444444444444444444444444444dddd");
    let new_owner = address!("555555555555555555555555555555555555eeee");
    let nfpm = address!("03a520b32C04BF3bEEf7BEb72E919cf822Ed34f1");
    let token_id = U256::from(9_001u64);

    let blk = synthetic_block(30_000, 0x66, B256::repeat_byte(0x65), 1_735_000_000);
    let bh = blk.hash;
    let mut mock = MockRpcState::default();
    mock.put_block(blk);

    let orig_topic = B256::left_padding_from(original_owner.as_slice());
    let new_topic = B256::left_padding_from(new_owner.as_slice());
    let tid_topic = B256::from(token_id.to_be_bytes::<32>());

    // Block 29_950: minted to original_owner
    mock.logs.push(MockLogEntry {
        block_number: 29_950,
        block_hash: bh,
        tx_hash: B256::repeat_byte(0x71),
        tx_index: 0,
        log_index: 0,
        address: nfpm,
        topics: vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            B256::ZERO,
            orig_topic,
            tid_topic,
        ],
        data: Vec::new(),
    });
    // Block 29_980: transferred from original_owner -> new_owner!
    mock.logs.push(MockLogEntry {
        block_number: 29_980,
        block_hash: bh,
        tx_hash: B256::repeat_byte(0x72),
        tx_index: 0,
        log_index: 0,
        address: nfpm,
        topics: vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            orig_topic,
            new_topic,
            tid_topic,
        ],
        data: Vec::new(),
    });
    // Onchain positions(9001) STILL has huge live liquidity (now owned by new_owner)!
    mock.set_call_ok(
        bh,
        nfpm,
        uni_v3_abi::positionsCall { tokenId: token_id }.abi_encode(),
        uni_v3_abi::positionsCall::abi_encode_returns(&uni_v3_abi::positionsReturn {
            nonce: Uint::<96, 2>::ZERO,
            operator: Address::ZERO,
            token0: address!("4200000000000000000000000000000000000006"),
            token1: address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            fee: Uint::<24, 1>::from(3_000u32),
            tickLower: Signed::<24, 1>::try_from(-600).unwrap(),
            tickUpper: Signed::<24, 1>::try_from(600).unwrap(),
            liquidity: 999_999_999,
            feeGrowthInside0LastX128: U256::ZERO,
            feeGrowthInside1LastX128: U256::ZERO,
            tokensOwed0: 0,
            tokensOwed1: 0,
        }),
    );

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let mut req = WalletDiscoveryRequest::new(Chain::Base, original_owner, 29_900, 30_000);
    req.protocols = vec![ProtocolId::UniswapV3];

    let rep = discover_wallet_positions(&client, &registry, None, &req)
        .await
        .unwrap();
    let nft = rep
        .positions
        .iter()
        .find(|p| {
            p.contract == nfpm
                && p.kind == DiscoveredPositionKind::ClmmNft
                && p.status == PositionActivityStatus::HistoricalClosed
        })
        .expect("transferred-out NFT must be tracked as HistoricalClosed");
    assert_eq!(nft.status, PositionActivityStatus::HistoricalClosed);
    assert_eq!(nft.balance_or_shares, Known::Known(U256::ZERO));
}

// ============================================================================
// Test 8: Clean Multi-Decimal (18-dec WETH + 6-dec USDC) History + Exact TWR
// ============================================================================

#[tokio::test]
async fn clean_multi_decimal_history_computes_exact_twr_in_hpm_accounting() {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("666666666666666666666666666666666666ffff");
    let weth = address!("4200000000000000000000000000000000000006");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let base_asset = AssetId::erc20(Chain::Base, usdc);

    let base_ts: u64 = 1_730_000_000;
    let mut mock = MockRpcState::default();
    let mut prev = B256::ZERO;
    let mut hashes = BTreeMap::new();
    for b in 10u64..=30u64 {
        let h = keccak256((b + 50_000).to_be_bytes());
        hashes.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: B256::ZERO,
            timestamp: base_ts + (b - 10) * 3_600,
            base_fee: 1_000_000_000,
        });
        prev = h;
    }

    let h10 = *hashes.get(&10).unwrap();
    let h20 = *hashes.get(&20).unwrap();
    let h30 = *hashes.get(&30).unwrap();
    let bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();

    // Hold 1 WETH across blocks 10, 20, 30 while WETH price rises 2,000 -> 2,200 -> 2,420 (+10%, +10% = +21% TWR!)
    for h in [h10, h20, h30] {
        mock.set_call_ok(
            h,
            weth,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(
                1_000_000_000_000_000_000u128,
            )),
        );
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let mut pricing = HistoricalPricingTable::default();
    pricing.by_block_and_token.insert(
        (10, weth),
        Known::Known(
            AssetBasePrice::from_base_units_per_token(18, U256::from(2_000_000_000u64)).unwrap(),
        ),
    );
    pricing.by_block_and_token.insert(
        (20, weth),
        Known::Known(
            AssetBasePrice::from_base_units_per_token(18, U256::from(2_200_000_000u64)).unwrap(),
        ),
    );
    pricing.by_block_and_token.insert(
        (30, weth),
        Known::Known(
            AssetBasePrice::from_base_units_per_token(18, U256::from(2_420_000_000u64)).unwrap(),
        ),
    );

    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 20 * 3_600,
        CheckpointCadence::ExplicitTimestamps(vec![
            base_ts,
            base_ts + 10 * 3_600,
            base_ts + 20 * 3_600,
        ]),
        10..=30,
        base_asset,
    );
    req.protocols = vec![ProtocolId::Weth];
    req.pricing = pricing;

    let report = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    assert_eq!(report.checkpoints.len(), 3);
    assert_eq!(
        report.checkpoints.first().unwrap().total_mark_base,
        Known::Known(U256::from(2_000_000_000u64))
    );
    assert_eq!(
        report.checkpoints.get(1).unwrap().total_mark_base,
        Known::Known(U256::from(2_200_000_000u64))
    );
    assert_eq!(
        report.checkpoints.get(2).unwrap().total_mark_base,
        Known::Known(U256::from(2_420_000_000u64))
    );

    let inputs = report.to_accounting_checkpoints(0);
    let export =
        build_historical_analytics_export(wallet, base_asset, CostBasisMethod::Fifo, &inputs)
            .unwrap();
    // Exact +21.00% = +2100 bps cumulative TWR!
    assert_eq!(export.summary.cumulative_twr_bps, Some(2_100));
}

// ============================================================================
// Test 9: Torn Log-vs-Header Detection, RequireExplicitPinForAll & Lending Debt
// ============================================================================

#[tokio::test]
async fn torn_log_block_hash_fails_closed_and_require_explicit_pin_rejects_unpinned_pool() {
    let weth = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
    let usdc = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    let pair = address!("0000000000000000000000000000000000009901");
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let good_hash = keccak256(&good_code);

    let b100 = synthetic_block(100, 0x20, B256::repeat_byte(0x1F), 1_750_000_000);
    let b101 = synthetic_block(101, 0x21, b100.hash, 1_750_000_012);

    let mut mock = MockRpcState::default();
    mock.put_block(b100.clone());
    mock.put_block(b101.clone());
    mock.code_by_addr.insert(pair, good_code);
    mock.set_call_ok(
        b100.hash,
        pair,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        uni_v2_abi::getReservesCall::abi_encode_returns(&uni_v2_abi::getReservesReturn {
            reserve0: Uint::<112, 2>::from(1_000u128),
            reserve1: Uint::<112, 2>::from(1_000u128),
            blockTimestampLast: 1_750_000_000,
        }),
    );
    // Inject a TORN log whose blockHash (0xFE..FE) disagrees with canonical b101.hash (0x21..21)!
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: B256::repeat_byte(0xFE),
        tx_hash: B256::repeat_byte(0xF1),
        tx_index: 0,
        log_index: 0,
        address: pair,
        topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
        data: uni_v2_abi::Sync {
            reserve0: Uint::<112, 2>::from(4_242u128),
            reserve1: Uint::<112, 2>::from(4_242u128),
        }
        .encode_data(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::EthereumMainnet, Arc::clone(&state))
        .await
        .unwrap();

    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
    ];
    let hdr100 = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 100,
        block_hash: b100.hash,
        parent_hash: b100.parent_hash,
        state_root: b100.state_root,
        timestamp: b100.timestamp,
        base_fee_per_gas: b100.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };

    // 1. Under RequireExplicitPinForAll, an unpinned pool seed MUST be rejected!
    let unpinned_seed = vec![PoolSeed::UniV2 {
        address: pair,
        token0: weth,
        token1: usdc,
        fee_bps: 30,
        gas_overhead: 90_000,
        expected_codehash: None,
    }];
    let strict_cfg = HydrationConfig {
        chain: Chain::EthereumMainnet,
        bytecode_policy: BytecodeCheckPolicy::RequireExplicitPinForAll,
        tick_mode: TickHydrationMode::HeaderOnly,
        min_liquid_tier_e18: 0,
    };
    let rejected_rep =
        hydrate_pool_snapshot(&client, &hdr100, &strict_cfg, &tokens, &unpinned_seed, None)
            .await
            .unwrap();
    assert_eq!(rejected_rep.hydrated_pools, 0);
    assert_eq!(rejected_rep.rejected_pools.len(), 1);

    // 2. With pinned expected_codehash, hydration succeeds; then delta sync rejects torn log blockHash!
    let pinned_seed = vec![PoolSeed::UniV2 {
        address: pair,
        token0: weth,
        token1: usdc,
        fee_bps: 30,
        gas_overhead: 90_000,
        expected_codehash: Some(good_hash),
    }];
    let ok_rep = hydrate_pool_snapshot(&client, &hdr100, &strict_cfg, &tokens, &pinned_seed, None)
        .await
        .unwrap();
    assert_eq!(ok_rep.hydrated_pools, 1);

    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    let _ = store
        .publish_snapshot(
            Chain::EthereumMainnet,
            PoolSnapshot::clone(ok_rep.snapshot.as_ref()),
        )
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let torn_err = engine
        .sync_to_block(Chain::EthereumMainnet, 101)
        .await
        .unwrap_err();
    assert!(matches!(
        torn_err,
        IndexerError::Rpc(RpcError::ReorgDetected { .. })
    ));
    assert_eq!(torn_err.diag_code(), DiagCode::E7003);
}

// ============================================================================
// Test 10: Balancer Scaling Fallback / Amplification Normalization & Tick Spacing Guards
// ============================================================================

#[tokio::test]
async fn balancer_scaling_fallback_amplification_normalization_and_tick_spacing_guards() {
    let mut mock = MockRpcState::default();
    let blk = synthetic_block(500, 0x55, B256::ZERO, 1_740_000_000);
    let bh = blk.hash;
    mock.put_block(blk.clone());

    let weth = address!("0000000000000000000000000000000000002001");
    let usdc = address!("0000000000000000000000000000000000002002");
    let bal_ok = address!("0000000000000000000000000000000000002010");
    let bal_zero_prec = address!("0000000000000000000000000000000000002011");
    let bal_huge_amp = address!("0000000000000000000000000000000000002012");
    let bal_no_sf = address!("0000000000000000000000000000000000002016");
    let aero_bad_ts = address!("0000000000000000000000000000000000002013");
    let v4_mgr = address!("0000000000000000000000000000000000002014");
    let v4_sv = address!("0000000000000000000000000000000000002015");

    for addr in [
        bal_ok,
        bal_zero_prec,
        bal_huge_amp,
        bal_no_sf,
        aero_bad_ts,
        v4_mgr,
        v4_sv,
    ] {
        mock.code_by_addr.insert(addr, vec![0x60, 0x00, 0x55]);
    }

    // 1. Balancer V2 pools via canonical IVault.getPoolTokens(poolId) (`M16` / `R3-M5`):
    //    `getScalingFactors()` is MANDATORY (no decimal-only fallback — `bal_no_sf` MUST be evicted!).
    let bal_vault = address!("BA12222222228d8Ba445958a75a0704d566BF2C8");
    let pid_ok = B256::repeat_byte(0x01);
    let pid_zero_prec = B256::repeat_byte(0x02);
    let pid_huge_amp = B256::repeat_byte(0x03);
    let pid_no_sf = B256::repeat_byte(0x04);
    for (pool, pool_id, has_sf) in [
        (bal_ok, pid_ok, true),
        (bal_zero_prec, pid_zero_prec, true),
        (bal_huge_amp, pid_huge_amp, true),
        (bal_no_sf, pid_no_sf, false),
    ] {
        mock.set_call_ok(
            bh,
            bal_vault,
            balancer_ext::getPoolTokensCall { poolId: pool_id }.abi_encode(),
            balancer_ext::getPoolTokensCall::abi_encode_returns(
                &balancer_ext::getPoolTokensReturn {
                    tokens: vec![weth, usdc],
                    balances: vec![
                        U256::from(10_000_000_000_000_000_000u128),
                        U256::from(30_000_000_000u128),
                    ],
                    lastChangeBlock: U256::from(500u64),
                },
            ),
        );
        if has_sf {
            mock.set_call_ok(
                bh,
                pool,
                balancer_ext::getScalingFactorsCall {}.abi_encode(),
                balancer_ext::getScalingFactorsCall::abi_encode_returns(&vec![
                    U256::from(1_000_000_000_000_000_000u128),
                    U256::from(1_000_000_000_000_000_000_000_000_000_000u128),
                ]),
            );
        } else {
            mock.set_call_revert(
                bh,
                pool,
                balancer_ext::getScalingFactorsCall {}.abi_encode(),
            );
        }
        mock.set_call_ok(
            bh,
            pool,
            balancer_ext::getSwapFeePercentageCall {}.abi_encode(),
            balancer_ext::getSwapFeePercentageCall::abi_encode_returns(&U256::from(
                400_000_000_000_000u64,
            )),
        );
    }
    mock.set_call_ok(
        bh,
        bal_ok,
        balancer_ext::getAmplificationParameterCall {}.abi_encode(),
        balancer_ext::getAmplificationParameterCall::abi_encode_returns(
            &balancer_ext::getAmplificationParameterReturn {
                value: U256::from(200_000u64),
                isUpdating: false,
                precision: U256::from(1_000u64),
            },
        ),
    );
    mock.set_call_ok(
        bh,
        bal_zero_prec,
        balancer_ext::getAmplificationParameterCall {}.abi_encode(),
        balancer_ext::getAmplificationParameterCall::abi_encode_returns(
            &balancer_ext::getAmplificationParameterReturn {
                value: U256::from(200_000u64),
                isUpdating: false,
                precision: U256::ZERO,
            },
        ),
    );
    mock.set_call_ok(
        bh,
        bal_huge_amp,
        balancer_ext::getAmplificationParameterCall {}.abi_encode(),
        balancer_ext::getAmplificationParameterCall::abi_encode_returns(
            &balancer_ext::getAmplificationParameterReturn {
                value: (U256::from(u64::MAX) + U256::from(1u64)) * U256::from(1_000u64),
                isUpdating: false,
                precision: U256::from(1_000u64),
            },
        ),
    );

    // 2. AeroCl with tickSpacing = 0 -> must fail with "AeroCL tickSpacing must be > 0"
    let sqrt_p = Uint::<160, 3>::from(1u128 << 96);
    mock.set_call_ok(
        bh,
        aero_bad_ts,
        slipstream_ext::slot0Call {}.abi_encode(),
        slipstream_ext::slot0Call::abi_encode_returns(&slipstream_ext::slot0Return {
            sqrtPriceX96: sqrt_p,
            tick: Signed::<24, 1>::ZERO,
            observationIndex: 0,
            observationCardinality: 1,
            observationCardinalityNext: 1,
            unlocked: true,
        }),
    );
    mock.set_call_ok(
        bh,
        aero_bad_ts,
        univ3_ext::liquidityCall {}.abi_encode(),
        univ3_ext::liquidityCall::abi_encode_returns(&1_000u128),
    );
    mock.set_call_ok(
        bh,
        aero_bad_ts,
        univ3_ext::feeCall {}.abi_encode(),
        univ3_ext::feeCall::abi_encode_returns(&Uint::<24, 1>::from(500u32)),
    );
    mock.set_call_ok(
        bh,
        aero_bad_ts,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        univ3_ext::tickSpacingCall::abi_encode_returns(&Signed::<24, 1>::ZERO),
    );

    // 3. UniV4 with tick_spacing <= 0
    let v4_bad_key = UniV4PoolKey {
        currency0: AddressBytes::from(weth),
        currency1: AddressBytes::from(usdc),
        fee: 500,
        tick_spacing: 0,
        hooks: AddressBytes::from(Address::ZERO),
    };
    let v4_bad_id = compute_univ4_pool_id(&v4_bad_key).unwrap();
    mock.set_call_ok(
        bh,
        v4_sv,
        uni_v4_abi::getSlot0Call { poolId: v4_bad_id }.abi_encode(),
        uni_v4_abi::getSlot0Call::abi_encode_returns(&uni_v4_abi::getSlot0Return {
            sqrtPriceX96: sqrt_p,
            tick: Signed::<24, 1>::ZERO,
            protocolFee: Uint::<24, 1>::ZERO,
            lpFee: Uint::<24, 1>::from(500u32),
        }),
    );
    mock.set_call_ok(
        bh,
        v4_sv,
        uni_v4_abi::getLiquidityCall { poolId: v4_bad_id }.abi_encode(),
        uni_v4_abi::getLiquidityCall::abi_encode_returns(&1_000u128),
    );

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let hdr = SnapshotHeader {
        chain: Chain::Base,
        block_number: 500,
        block_hash: bh,
        parent_hash: B256::ZERO,
        state_root: blk.state_root,
        timestamp: blk.timestamp,
        base_fee_per_gas: blk.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
    ];
    let seeds = vec![
        PoolSeed::Balancer {
            address: bal_ok,
            vault_binding: BalancerVaultBinding::V2 {
                vault: bal_vault,
                pool_id: pid_ok,
            },
            tokens: vec![weth, usdc],
            expected_codehash: None,
        },
        PoolSeed::Balancer {
            address: bal_zero_prec,
            vault_binding: BalancerVaultBinding::V2 {
                vault: bal_vault,
                pool_id: pid_zero_prec,
            },
            tokens: vec![weth, usdc],
            expected_codehash: None,
        },
        PoolSeed::Balancer {
            address: bal_huge_amp,
            vault_binding: BalancerVaultBinding::V2 {
                vault: bal_vault,
                pool_id: pid_huge_amp,
            },
            tokens: vec![weth, usdc],
            expected_codehash: None,
        },
        PoolSeed::Balancer {
            address: bal_no_sf,
            vault_binding: BalancerVaultBinding::V2 {
                vault: bal_vault,
                pool_id: pid_no_sf,
            },
            tokens: vec![weth, usdc],
            expected_codehash: None,
        },
        PoolSeed::AeroCl {
            address: aero_bad_ts,
            token0: weth,
            token1: usdc,
            fee_ppm: 500,
            tick_spacing: 100,
            tick_window_words: 0,
            expected_codehash: None,
        },
        PoolSeed::UniV4 {
            pool_manager: v4_mgr,
            state_view: v4_sv,
            pool_key: v4_bad_key,
            hook_policy: HookPolicy::Hookless,
            tick_window_words: 0,
            expected_codehash: None,
        },
    ];
    let cfg = HydrationConfig {
        chain: Chain::Base,
        bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
        tick_mode: TickHydrationMode::HeaderOnly,
        min_liquid_tier_e18: 0,
    };

    let rep = hydrate_pool_snapshot(&client, &hdr, &cfg, &tokens, &seeds, None)
        .await
        .unwrap();
    assert_eq!(rep.hydrated_pools, 1);
    assert_eq!(rep.rejected_pools.len(), 5);
    assert!(
        rep.rejected_pools.iter().any(|f| f.address == bal_no_sf),
        "Balancer V2 with reverted getScalingFactors MUST be evicted (no decimal fallback!)"
    );

    // Check normalized Balancer amplification == 200 and fallback WAD scaling factors [1e18, 1e30]!
    assert_eq!(rep.snapshot.balancer.amplification.first(), Some(&200u64));
    assert_eq!(
        rep.snapshot
            .balancer
            .scaling_factors
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(1_000_000_000_000_000_000u128))
    );
    assert_eq!(
        rep.snapshot
            .balancer
            .scaling_factors
            .get(1)
            .map(|u| u.to_u256()),
        Some(U256::from(1_000_000_000_000_000_000_000_000_000_000u128))
    );

    // Check exact fail-closed reasons for all 4 bad pools!
    let zero_prec_msg = rep
        .rejected_pools
        .iter()
        .find(|f| f.address == bal_zero_prec)
        .map(|f| f.reason.as_ref());
    assert_eq!(
        zero_prec_msg,
        Some("Balancer amplification precision is zero")
    );

    let huge_amp_msg = rep
        .rejected_pools
        .iter()
        .find(|f| f.address == bal_huge_amp)
        .map(|f| f.reason.as_ref());
    assert_eq!(huge_amp_msg, Some("Balancer amplification exceeds u64"));

    let aero_msg = rep
        .rejected_pools
        .iter()
        .find(|f| f.address == aero_bad_ts)
        .map(|f| f.reason.as_ref());
    assert_eq!(aero_msg, Some("AeroCL tickSpacing must be > 0"));

    let v4_msg = rep
        .rejected_pools
        .iter()
        .find(|f| f.address == v4_sv)
        .map(|f| f.reason.as_ref());
    assert_eq!(v4_msg, Some("UniV4 tick_spacing must be > 0"));
}

// ============================================================================
// Test 11: ERC-721 Self-Transfer Remains Active + Causal Per-Checkpoint History Slicing
// ============================================================================

#[tokio::test]
async fn erc721_self_transfer_stays_active_and_history_slices_footprint_causally() {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("000000000000000000000000000000000000AA01");
    let other_owner = address!("000000000000000000000000000000000000BB02");
    let nfpm = address!("03a520b32C04BF3bEEf7BEb72E919cf822Ed34f1");
    let tok_later = address!("000000000000000000000000000000000000CC03");
    let weth_base = address!("4200000000000000000000000000000000000006");

    let mut mock = MockRpcState::default();
    let base_ts: u64 = 1_750_000_000;
    let mut prev_hash = B256::ZERO;
    let mut blk_hashes: BTreeMap<u64, B256> = BTreeMap::new();
    for b in 100u64..=205u64 {
        let hash = keccak256((b + 50_000).to_be_bytes());
        mock.put_block(MockBlock {
            number: b,
            hash,
            parent_hash: prev_hash,
            state_root: keccak256((b + 90_000).to_be_bytes()),
            timestamp: base_ts + (b - 100) * 10,
            base_fee: 1_000_000,
        });
        blk_hashes.insert(b, hash);
        prev_hash = hash;
    }

    let bh100 = *blk_hashes.get(&100).unwrap();
    let bh105 = *blk_hashes.get(&105).unwrap();
    let bh150 = *blk_hashes.get(&150).unwrap();
    let bh200 = *blk_hashes.get(&200).unwrap();

    // Part A NFT #101: minted to wallet at block 100, then SELF-TRANSFERRED (from=wallet, to=wallet) at block 105!
    let tid_self = U256::from(101u64);
    mock.logs.push(MockLogEntry {
        block_number: 100,
        block_hash: bh100,
        tx_hash: B256::repeat_byte(0x11),
        tx_index: 0,
        log_index: 0,
        address: nfpm,
        topics: vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            B256::ZERO,
            B256::left_padding_from(wallet.as_slice()),
            B256::from(tid_self.to_be_bytes::<32>()),
        ],
        data: Vec::new(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 105,
        block_hash: bh105,
        tx_hash: B256::repeat_byte(0x12),
        tx_index: 0,
        log_index: 0,
        address: nfpm,
        topics: vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            B256::left_padding_from(wallet.as_slice()),
            B256::left_padding_from(wallet.as_slice()),
            B256::from(tid_self.to_be_bytes::<32>()),
        ],
        data: Vec::new(),
    });

    // Part B NFT #201: minted to wallet at block 100, transferred OUT to other_owner at block 150!
    let tid_out = U256::from(201u64);
    mock.logs.push(MockLogEntry {
        block_number: 100,
        block_hash: bh100,
        tx_hash: B256::repeat_byte(0x21),
        tx_index: 1,
        log_index: 1,
        address: nfpm,
        topics: vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            B256::ZERO,
            B256::left_padding_from(wallet.as_slice()),
            B256::from(tid_out.to_be_bytes::<32>()),
        ],
        data: Vec::new(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 150,
        block_hash: bh150,
        tx_hash: B256::repeat_byte(0x22),
        tx_index: 0,
        log_index: 0,
        address: nfpm,
        topics: vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            B256::left_padding_from(wallet.as_slice()),
            B256::left_padding_from(other_owner.as_slice()),
            B256::from(tid_out.to_be_bytes::<32>()),
        ],
        data: Vec::new(),
    });

    // Part B NFT #202: minted to wallet at block 150 (AFTER checkpoint 1 at block 100)!
    let tid_later = U256::from(202u64);
    mock.logs.push(MockLogEntry {
        block_number: 150,
        block_hash: bh150,
        tx_hash: B256::repeat_byte(0x23),
        tx_index: 1,
        log_index: 1,
        address: nfpm,
        topics: vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            B256::ZERO,
            B256::left_padding_from(wallet.as_slice()),
            B256::from(tid_later.to_be_bytes::<32>()),
        ],
        data: Vec::new(),
    });

    // Extra ERC-20 token first touched at block 150 (zero at block 100, positive at block 200).
    let xfer_later = erc20_abi::Transfer {
        from: other_owner,
        to: wallet,
        value: U256::from(5_000u64),
    };
    mock.logs.push(MockLogEntry {
        block_number: 150,
        block_hash: bh150,
        tx_hash: B256::repeat_byte(0x24),
        tx_index: 2,
        log_index: 2,
        address: tok_later,
        topics: vec![
            erc20_abi::Transfer::SIGNATURE_HASH,
            B256::left_padding_from(other_owner.as_slice()),
            B256::left_padding_from(wallet.as_slice()),
        ],
        data: xfer_later.encode_data(),
    });

    // Configure pinned Multicall3 probe returns across blocks 100, 105, and 200.
    for bh in [bh100, bh105, bh200] {
        mock.set_call_ok(
            bh,
            weth_base,
            erc20_abi::balanceOfCall { account: wallet }.abi_encode(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        // Wallet holds 2 NFTs at every checkpoint: {101, 201} at 100/105 and {101, 202} at 200.
        mock.set_call_ok(
            bh,
            nfpm,
            erc721_abi::balanceOfCall { owner: wallet }.abi_encode(),
            erc721_abi::balanceOfCall::abi_encode_returns(&U256::from(2u64)),
        );
        for (tid, liq) in [
            (tid_self, 7_777u128),
            (tid_out, 8_888u128),
            (tid_later, 9_999u128),
        ] {
            mock.set_call_ok(
                bh,
                nfpm,
                uni_v3_abi::positionsCall { tokenId: tid }.abi_encode(),
                uni_v3_abi::positionsCall::abi_encode_returns(&uni_v3_abi::positionsReturn {
                    nonce: Uint::<96, 2>::ZERO,
                    operator: Address::ZERO,
                    token0: weth_base,
                    token1: tok_later,
                    fee: Uint::<24, 1>::from(3_000u32),
                    tickLower: Signed::<24, 1>::try_from(-60).unwrap(),
                    tickUpper: Signed::<24, 1>::try_from(60).unwrap(),
                    liquidity: liq,
                    feeGrowthInside0LastX128: U256::ZERO,
                    feeGrowthInside1LastX128: U256::ZERO,
                    tokensOwed0: 0,
                    tokensOwed1: 0,
                }),
            );
        }
    }
    mock.set_call_ok(
        bh100,
        tok_later,
        erc20_abi::balanceOfCall { account: wallet }.abi_encode(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
    );
    mock.set_call_ok(
        bh200,
        tok_later,
        erc20_abi::balanceOfCall { account: wallet }.abi_encode(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(5_000u64)),
    );

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();

    // Part A: discover_wallet_positions at block 105 -> self-transferred NFT #101 MUST remain Active!
    let disc = discover_wallet_positions(
        &client,
        &registry,
        None,
        &WalletDiscoveryRequest {
            chain: Chain::Base,
            owner: wallet,
            from_block: 100,
            to_block: 105,
            snapshot_header: None,
            protocols: vec![ProtocolId::UniswapV3, ProtocolId::Weth],
            extra_tokens: Vec::new(),
            initial_log_chunk_size: 32,
        },
    )
    .await
    .unwrap();
    let self_pos = disc
        .positions
        .iter()
        .find(|p| {
            p.kind == DiscoveredPositionKind::ClmmNft
                && p.clmm_detail
                    .as_ref()
                    .is_some_and(|d| matches!(d, Known::Known(c) if c.token_id == tid_self))
        })
        .expect("self-transferred ERC-721 NFT #101 must remain Active");
    assert_eq!(self_pos.status, PositionActivityStatus::Active);
    assert_eq!(
        self_pos.balance_or_shares,
        Known::Known(U256::from(7_777u64))
    );

    // Part B: reconstruct_wallet_history across [CP1=block 100, CP2=block 200]!
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    let base_asset = AssetId::erc20(Chain::Base, tok_later);
    let mut pricing = HistoricalPricingTable::default();
    let unit_price = AssetBasePrice::from_base_units_per_token(18, U256::from(1u64)).unwrap();
    pricing
        .by_block_and_token
        .insert((100, Address::ZERO), Known::Known(unit_price));
    pricing
        .by_block_and_token
        .insert((200, Address::ZERO), Known::Known(unit_price));

    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 1_000,
        CheckpointCadence::CustomIntervalSecs(1_000),
        100..=205,
        base_asset,
    );
    req.protocols = vec![ProtocolId::UniswapV3, ProtocolId::Weth];
    req.pricing = pricing;
    req.initial_log_chunk_size = 64;
    req.cache_mode = hpm_indexer::CheckpointCacheMode::ForceRecompute;

    let hist = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();

    assert_eq!(hist.checkpoints.len(), 2);
    let cp1 = hist.checkpoints.first().unwrap();
    let cp2 = hist.checkpoints.get(1).unwrap();
    assert_eq!(cp1.block_ref.number, 100);
    assert_eq!(cp2.block_ref.number, 200);

    // At CP1 (block 100):
    // - Manifest NFPM balanceOf == 2 (Active)
    // - NFT #101 & NFT #201 are BOTH Active (7_777 and 8_888) — NFT #201 was NOT yet transferred out!
    // - NFT #202 (minted at 150) is ABSENT!
    // - tok_later (first touched at 150) is ABSENT!
    let cp1_nfts: Vec<(PositionActivityStatus, Known<U256>)> = cp1
        .balances
        .iter()
        .filter(|b| b.kind == DiscoveredPositionKind::ClmmNft)
        .map(|b| (b.status, b.quantity.clone()))
        .collect();
    assert_eq!(cp1_nfts.len(), 3);
    assert!(cp1_nfts.contains(&(
        PositionActivityStatus::Active,
        Known::Known(U256::from(2u64))
    )));
    assert!(cp1_nfts.contains(&(
        PositionActivityStatus::Active,
        Known::Known(U256::from(7_777u64))
    )));
    assert!(cp1_nfts.contains(&(
        PositionActivityStatus::Active,
        Known::Known(U256::from(8_888u64))
    )));
    assert!(!cp1_nfts.contains(&(
        PositionActivityStatus::Active,
        Known::Known(U256::from(9_999u64))
    )));
    assert!(!cp1.balances.iter().any(|b| b.contract == tok_later));

    // At CP2 (block 200):
    // - Manifest NFPM balanceOf == 2 (Active)
    // - NFT #101 (self-transferred at 105) is Active (7_777)
    // - NFT #201 (transferred out at 150) is HistoricalClosed with quantity 0 (NOT 8_888!)
    // - NFT #202 (minted at 150) is Active (9_999)
    // - tok_later (received at 150) is Active (5_000)
    let cp2_nfts: Vec<(PositionActivityStatus, Known<U256>)> = cp2
        .balances
        .iter()
        .filter(|b| b.kind == DiscoveredPositionKind::ClmmNft)
        .map(|b| (b.status, b.quantity.clone()))
        .collect();
    assert_eq!(cp2_nfts.len(), 4);
    assert!(cp2_nfts.contains(&(
        PositionActivityStatus::Active,
        Known::Known(U256::from(2u64))
    )));
    assert!(cp2_nfts.contains(&(
        PositionActivityStatus::Active,
        Known::Known(U256::from(7_777u64))
    )));
    assert!(cp2_nfts.contains(&(
        PositionActivityStatus::HistoricalClosed,
        Known::Known(U256::ZERO)
    )));
    assert!(!cp2_nfts.contains(&(
        PositionActivityStatus::Active,
        Known::Known(U256::from(8_888u64))
    )));
    assert!(cp2_nfts.contains(&(
        PositionActivityStatus::Active,
        Known::Known(U256::from(9_999u64))
    )));
    assert!(cp2.balances.iter().any(|b| {
        b.contract == tok_later
            && b.status == PositionActivityStatus::Active
            && b.quantity == Known::Known(U256::from(5_000u64))
    }));
}

// ============================================================================
// Test 12: L2 Equal Timestamps Upper-Bound Binary Search & No Clamped Cache Poisoning
// ============================================================================

#[tokio::test]
async fn timestamp_to_block_upper_bound_equal_timestamps_and_clamped_high_no_poisoning() {
    let mut mock = MockRpcState::default();
    let ts_dup: u64 = 1_760_000_000;
    let blocks = [
        (100u64, ts_dup),
        (101u64, ts_dup),
        (102u64, ts_dup),
        (103u64, ts_dup + 1),
        (104u64, ts_dup + 2),
    ];
    let mut prev = B256::ZERO;
    let mut blk100_hdr = None;
    for (num, ts) in blocks {
        let hash = keccak256((num + 70_000).to_be_bytes());
        let blk = MockBlock {
            number: num,
            hash,
            parent_hash: prev,
            state_root: keccak256((num + 80_000).to_be_bytes()),
            timestamp: ts,
            base_fee: 100_000_000,
        };
        if num == 100 {
            blk100_hdr = Some(SnapshotHeader {
                chain: Chain::ArbitrumOne,
                block_number: num,
                block_hash: hash,
                parent_hash: prev,
                state_root: blk.state_root,
                timestamp: ts,
                base_fee_per_gas: blk.base_fee,
                excess_blob_gas: None,
                prevrandao: None,
            });
        }
        mock.put_block(blk);
        prev = hash;
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::ArbitrumOne, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    // 1. Query clamped window [100, 101] -> returns 101, MUST NOT pollute ts_to_block!
    let clamped =
        resolve_block_by_timestamp_cached(&client, &store, Chain::ArbitrumOne, ts_dup, 100, 101)
            .await
            .unwrap();
    assert_eq!(clamped.header.block_number, 101);
    assert!(
        store
            .get_cached_ts_resolution(Chain::ArbitrumOne, ts_dup)
            .unwrap()
            .is_none(),
        "clamped high_block query must never poison ts_to_block"
    );

    // 2. Wider query [100, 104] -> MUST find true upper-bound block 102 (NOT 100 or 101)!
    let exact =
        resolve_block_by_timestamp_cached(&client, &store, Chain::ArbitrumOne, ts_dup, 100, 104)
            .await
            .unwrap();
    assert_eq!(exact.header.block_number, 102);

    // 3. Now ts_to_block holds block 102 (proven adjacent to 103 > ts_dup) -> repeat hits cache with 0 RPCs!
    let cached = store
        .get_cached_ts_resolution(Chain::ArbitrumOne, ts_dup)
        .unwrap()
        .expect("proven upper-bound block 102 must be cached in ts_to_block");
    assert_eq!(cached.block_number, 102);

    // 4. Caching an older block header with the same timestamp (block 100) MUST NOT overwrite ts_to_block!
    store.cache_block_header(&blk100_hdr.unwrap()).unwrap();
    let still_102 = store
        .get_cached_ts_resolution(Chain::ArbitrumOne, ts_dup)
        .unwrap()
        .unwrap();
    assert_eq!(still_102.block_number, 102);

    let before_rpcs = state.read().block_header_calls.load(Ordering::SeqCst);
    let warm =
        resolve_block_by_timestamp_cached(&client, &store, Chain::ArbitrumOne, ts_dup, 100, 104)
            .await
            .unwrap();
    assert_eq!(warm.header.block_number, 102);
    assert_eq!(warm.origin, CacheOrigin::RedbCache);
    assert!(warm.rpc_calls_used <= 2);
    assert!(
        state
            .read()
            .block_header_calls
            .load(Ordering::SeqCst)
            .saturating_sub(before_rpcs)
            <= 2
    );
}

// ============================================================================
// Test 13: CLMM TickPageStore Reversible liquidity_net + Checked Overflow Fail-Closed
// ============================================================================

#[tokio::test]
async fn clmm_mint_burn_modify_liquidity_updates_tick_net_reversibly_and_fails_closed_on_overflow()
{
    let mut mock = MockRpcState::default();
    let b1000 = synthetic_block(1_000, 0x10, B256::ZERO, 1_770_000_000);
    let b1001 = synthetic_block(1_001, 0x11, b1000.hash, 1_770_000_012);
    let b1002_a = synthetic_block(1_002, 0x12, b1001.hash, 1_770_000_024);
    mock.put_block(b1000.clone());
    mock.put_block(b1001.clone());
    mock.put_block(b1002_a.clone());

    let weth = address!("0000000000000000000000000000000000003001");
    let usdc = address!("0000000000000000000000000000000000003002");
    let p_v3 = address!("0000000000000000000000000000000000003010");
    let v4_mgr = address!("0000000000000000000000000000000000003011");
    let v4_sv = address!("0000000000000000000000000000000000003012");
    for addr in [p_v3, v4_mgr, v4_sv] {
        mock.code_by_addr.insert(addr, vec![0x60, 0x00, 0x55]);
    }

    let sqrt_p = Uint::<160, 3>::from(1u128 << 96);
    // Hydrate UniV3 at block 1000 with active tick 60, L = 10_000, ticks {0: +1_000, 120: -1_000}
    mock.set_call_ok(
        b1000.hash,
        p_v3,
        uni_v3_abi::slot0Call {}.abi_encode(),
        uni_v3_abi::slot0Call::abi_encode_returns(&uni_v3_abi::slot0Return {
            sqrtPriceX96: sqrt_p,
            tick: Signed::<24, 1>::try_from(60).unwrap(),
            observationIndex: 0,
            observationCardinality: 1,
            observationCardinalityNext: 1,
            feeProtocol: 0,
            unlocked: true,
        }),
    );
    mock.set_call_ok(
        b1000.hash,
        p_v3,
        univ3_ext::liquidityCall {}.abi_encode(),
        univ3_ext::liquidityCall::abi_encode_returns(&10_000u128),
    );
    mock.set_call_ok(
        b1000.hash,
        p_v3,
        univ3_ext::feeCall {}.abi_encode(),
        univ3_ext::feeCall::abi_encode_returns(&Uint::<24, 1>::from(3_000u32)),
    );
    mock.set_call_ok(
        b1000.hash,
        p_v3,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        univ3_ext::tickSpacingCall::abi_encode_returns(&Signed::<24, 1>::try_from(60).unwrap()),
    );
    let mut v3_bm = U256::ZERO;
    v3_bm.set_bit(0, true); // tick 0
    v3_bm.set_bit(2, true); // tick 120
    mock.set_call_ok(
        b1000.hash,
        p_v3,
        univ3_ext::tickBitmapCall { wordPosition: 0 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&v3_bm),
    );
    for empty_word in [-1i16, 1i16] {
        mock.set_call_ok(
            b1000.hash,
            p_v3,
            univ3_ext::tickBitmapCall {
                wordPosition: empty_word,
            }
            .abi_encode(),
            univ3_ext::tickBitmapCall::abi_encode_returns(&U256::ZERO),
        );
    }
    for (t, net) in [(0i32, 1_000i128), (120i32, -1_000i128)] {
        mock.set_call_ok(
            b1000.hash,
            p_v3,
            univ3_ext::ticksCall {
                tick: Signed::<24, 1>::try_from(t).unwrap(),
            }
            .abi_encode(),
            univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
                liquidityGross: 1_000,
                liquidityNet: net,
                feeGrowthOutside0X128: U256::ZERO,
                feeGrowthOutside1X128: U256::ZERO,
                tickCumulativeOutside: Signed::<56, 1>::ZERO,
                secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
                secondsOutside: 0,
                initialized: true,
            }),
        );
    }

    // Hydrate UniV4 at block 1000 with active tick 10, L = 5_000, ticks {0: +500, 40: -500}
    let v4_key = UniV4PoolKey {
        currency0: AddressBytes::from(weth),
        currency1: AddressBytes::from(usdc),
        fee: 500,
        tick_spacing: 10,
        hooks: AddressBytes::from(Address::ZERO),
    };
    let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
    mock.set_call_ok(
        b1000.hash,
        v4_sv,
        uni_v4_abi::getSlot0Call { poolId: v4_id }.abi_encode(),
        uni_v4_abi::getSlot0Call::abi_encode_returns(&uni_v4_abi::getSlot0Return {
            sqrtPriceX96: sqrt_p,
            tick: Signed::<24, 1>::try_from(10).unwrap(),
            protocolFee: Uint::<24, 1>::ZERO,
            lpFee: Uint::<24, 1>::from(500u32),
        }),
    );
    mock.set_call_ok(
        b1000.hash,
        v4_sv,
        uni_v4_abi::getLiquidityCall { poolId: v4_id }.abi_encode(),
        uni_v4_abi::getLiquidityCall::abi_encode_returns(&5_000u128),
    );
    let mut v4_bm = U256::ZERO;
    v4_bm.set_bit(0, true); // tick 0
    v4_bm.set_bit(4, true); // tick 40
    mock.set_call_ok(
        b1000.hash,
        v4_sv,
        uni_v4_abi::getTickBitmapCall {
            poolId: v4_id,
            tick: 0,
        }
        .abi_encode(),
        uni_v4_abi::getTickBitmapCall::abi_encode_returns(&v4_bm),
    );
    for empty_word in [-1i16, 1i16] {
        mock.set_call_ok(
            b1000.hash,
            v4_sv,
            uni_v4_abi::getTickBitmapCall {
                poolId: v4_id,
                tick: empty_word,
            }
            .abi_encode(),
            uni_v4_abi::getTickBitmapCall::abi_encode_returns(&U256::ZERO),
        );
    }
    for (t, net) in [(0i32, 500i128), (40i32, -500i128)] {
        mock.set_call_ok(
            b1000.hash,
            v4_sv,
            uni_v4_abi::getTickInfoCall {
                poolId: v4_id,
                tick: Signed::<24, 1>::try_from(t).unwrap(),
            }
            .abi_encode(),
            uni_v4_abi::getTickInfoCall::abi_encode_returns(&uni_v4_abi::getTickInfoReturn {
                liquidityGross: 500,
                liquidityNet: net,
                feeGrowthOutside0X128: U256::ZERO,
                feeGrowthOutside1X128: U256::ZERO,
            }),
        );
    }

    // Block 1001: UniV3 Mint(+2_500 on [0, 120]) + UniV4 ModifyLiquidity(+1_500 on [0, 40])
    let mint_v3 = univ3_ext::Mint {
        sender: weth,
        owner: weth,
        tickLower: Signed::<24, 1>::try_from(0).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(120).unwrap(),
        amount: 2_500u128,
        amount0: U256::from(100u64),
        amount1: U256::from(100u64),
    };
    let mint_raw = mint_v3.encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 1_001,
        block_hash: b1001.hash,
        tx_hash: B256::repeat_byte(0x31),
        tx_index: 0,
        log_index: 0,
        address: p_v3,
        topics: mint_raw.topics().to_vec(),
        data: mint_raw.data.to_vec(),
    });

    let mod_v4_1 = uni_v4_abi::ModifyLiquidity {
        id: v4_id,
        sender: weth,
        tickLower: Signed::<24, 1>::try_from(0).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(40).unwrap(),
        liquidityDelta: I256::try_from(1_500i128).unwrap(),
        salt: B256::ZERO,
    };
    let mod1_raw = mod_v4_1.encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 1_001,
        block_hash: b1001.hash,
        tx_hash: B256::repeat_byte(0x32),
        tx_index: 1,
        log_index: 1,
        address: v4_mgr,
        topics: mod1_raw.topics().to_vec(),
        data: mod1_raw.data.to_vec(),
    });

    // Block 1002 Fork A: UniV3 Burn(500 on [0, 120]) + UniV4 ModifyLiquidity(-300 on [0, 40])
    let burn_v3 = univ3_ext::Burn {
        owner: weth,
        tickLower: Signed::<24, 1>::try_from(0).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(120).unwrap(),
        amount: 500u128,
        amount0: U256::from(10u64),
        amount1: U256::from(10u64),
    };
    let burn_raw = burn_v3.encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 1_002,
        block_hash: b1002_a.hash,
        tx_hash: B256::repeat_byte(0x33),
        tx_index: 0,
        log_index: 0,
        address: p_v3,
        topics: burn_raw.topics().to_vec(),
        data: burn_raw.data.to_vec(),
    });

    let mod_v4_2 = uni_v4_abi::ModifyLiquidity {
        id: v4_id,
        sender: weth,
        tickLower: Signed::<24, 1>::try_from(0).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(40).unwrap(),
        liquidityDelta: I256::try_from(-300i128).unwrap(),
        salt: B256::ZERO,
    };
    let mod2_raw = mod_v4_2.encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 1_002,
        block_hash: b1002_a.hash,
        tx_hash: B256::repeat_byte(0x34),
        tx_index: 1,
        log_index: 1,
        address: v4_mgr,
        topics: mod2_raw.topics().to_vec(),
        data: mod2_raw.data.to_vec(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();

    let hdr1000 = SnapshotHeader {
        chain: Chain::Base,
        block_number: 1_000,
        block_hash: b1000.hash,
        parent_hash: B256::ZERO,
        state_root: b1000.state_root,
        timestamp: b1000.timestamp,
        base_fee_per_gas: b1000.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
    ];
    let seeds = vec![
        PoolSeed::UniV3 {
            address: p_v3,
            token0: weth,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 1,
            expected_codehash: None,
        },
        PoolSeed::UniV4 {
            pool_manager: v4_mgr,
            state_view: v4_sv,
            pool_key: v4_key,
            hook_policy: HookPolicy::Hookless,
            tick_window_words: 1,
            expected_codehash: None,
        },
    ];
    let cfg = HydrationConfig {
        chain: Chain::Base,
        bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
        tick_mode: TickHydrationMode::HydrateActiveWindow,
        min_liquid_tier_e18: 0,
    };
    let hydrated = hydrate_pool_snapshot(&client, &hdr1000, &cfg, &tokens, &seeds, None)
        .await
        .unwrap();
    assert_eq!(hydrated.hydrated_pools, 2);

    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hydrated.snapshot.as_ref()))
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let rep_a = engine.sync_to_head(Chain::Base).await.unwrap();
    assert_eq!(rep_a.synced_to_block, 1_002);
    assert_eq!(rep_a.snapshot.uni_v3.liquidity.first(), Some(&12_000u128));
    assert_eq!(
        rep_a.snapshot.uni_v3.ticks.liquidity_net,
        vec![3_000i128, -3_000i128]
    );
    assert_eq!(
        rep_a.snapshot.uni_v4.clmm.liquidity.first(),
        Some(&6_200u128)
    );
    assert_eq!(
        rep_a.snapshot.uni_v4.clmm.ticks.liquidity_net,
        vec![1_700i128, -1_700i128]
    );

    // Reorg block 1002 Fork A -> Fork B (empty block 1002): MUST unwind tick liquidity_net back to block 1001!
    let b1002_b = synthetic_block(1_002, 0x22, b1001.hash, 1_770_000_024);
    {
        let mut w = state.write();
        w.put_block(b1002_b.clone());
        w.logs.retain(|l| l.block_number <= 1_001);
    }
    let rep_b = engine.sync_to_head(Chain::Base).await.unwrap();
    assert!(rep_b.reorg_recovery.is_some());
    assert_eq!(rep_b.snapshot.uni_v3.liquidity.first(), Some(&12_500u128));
    assert_eq!(
        rep_b.snapshot.uni_v3.ticks.liquidity_net,
        vec![3_500i128, -3_500i128]
    );
    assert_eq!(
        rep_b.snapshot.uni_v4.clmm.liquidity.first(),
        Some(&6_500u128)
    );
    assert_eq!(
        rep_b.snapshot.uni_v4.clmm.ticks.liquidity_net,
        vec![2_000i128, -2_000i128]
    );

    // Verify crash recovery preserves rolled-back tick liquidity_net!
    drop(store);
    let reopened = IndexerStore::open(tmp.path()).unwrap();
    let rec = reopened.active_snapshot(Chain::Base).unwrap();
    assert_eq!(rec.uni_v3.ticks.liquidity_net, vec![3_500i128, -3_500i128]);
    assert_eq!(
        rec.uni_v4.clmm.ticks.liquidity_net,
        vec![2_000i128, -2_000i128]
    );

    // Overflow test 1: UniV3 Burn exceeding active L MUST fail closed with IndexerError::Overflow!
    let b1003_underflow = synthetic_block(1_003, 0x33, b1002_b.hash, 1_770_000_036);
    {
        let mut w = state.write();
        w.put_block(b1003_underflow.clone());
        let bad_burn = univ3_ext::Burn {
            owner: weth,
            tickLower: Signed::<24, 1>::try_from(0).unwrap(),
            tickUpper: Signed::<24, 1>::try_from(120).unwrap(),
            amount: 999_999u128,
            amount0: U256::ZERO,
            amount1: U256::ZERO,
        }
        .encode_log_data();
        w.logs.push(MockLogEntry {
            block_number: 1_003,
            block_hash: b1003_underflow.hash,
            tx_hash: B256::repeat_byte(0x91),
            tx_index: 0,
            log_index: 0,
            address: p_v3,
            topics: bad_burn.topics().to_vec(),
            data: bad_burn.data.to_vec(),
        });
    }
    let engine2 = DeltaSyncEngine::new(&client, &reopened, DeltaSyncConfig::default());
    let err_underflow = engine2.sync_to_head(Chain::Base).await.unwrap_err();
    assert!(matches!(err_underflow, IndexerError::Overflow(_)));

    // Overflow test 2: UniV4 ModifyLiquidity with I256::MAX (outside i128) MUST fail closed with Overflow!
    {
        let mut w = state.write();
        w.logs.retain(|l| l.block_number <= 1_002);
        let bad_mod = uni_v4_abi::ModifyLiquidity {
            id: v4_id,
            sender: weth,
            tickLower: Signed::<24, 1>::try_from(0).unwrap(),
            tickUpper: Signed::<24, 1>::try_from(40).unwrap(),
            liquidityDelta: I256::MAX,
            salt: B256::ZERO,
        }
        .encode_log_data();
        w.logs.push(MockLogEntry {
            block_number: 1_003,
            block_hash: b1003_underflow.hash,
            tx_hash: B256::repeat_byte(0x92),
            tx_index: 0,
            log_index: 0,
            address: v4_mgr,
            topics: bad_mod.topics().to_vec(),
            data: bad_mod.data.to_vec(),
        });
    }
    let err_i256 = engine2.sync_to_head(Chain::Base).await.unwrap_err();
    assert!(matches!(err_i256, IndexerError::Overflow(_)));
}

// ============================================================================
// Test 14: Cashflow Missing Block Header Fails Closed (Never Fabricates `from_ts`)
// ============================================================================

#[tokio::test]
async fn history_cashflow_missing_block_header_fails_closed_never_fabricates_from_ts() {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("000000000000000000000000000000000000DD01");
    let sender = address!("000000000000000000000000000000000000DD02");
    let token = address!("000000000000000000000000000000000000DD03");

    let mut mock = MockRpcState::default();
    let base_ts: u64 = 1_780_000_000;
    let mut prev = B256::ZERO;
    for b in 100u64..=205u64 {
        // Deliberately omit block 150 header (simulates pruned/missing archive header)!
        if b == 150 {
            continue;
        }
        let hash = keccak256((b + 120_000).to_be_bytes());
        mock.put_block(MockBlock {
            number: b,
            hash,
            parent_hash: prev,
            state_root: keccak256((b + 130_000).to_be_bytes()),
            timestamp: base_ts + (b - 100) * 10,
            base_fee: 1_000_000,
        });
        prev = hash;
    }

    // Add ERC-20 inflow log at missing block 150!
    let xfer = erc20_abi::Transfer {
        from: sender,
        to: wallet,
        value: U256::from(1_000_000u64),
    };
    mock.logs.push(MockLogEntry {
        block_number: 150,
        block_hash: B256::repeat_byte(0xEE),
        tx_hash: B256::repeat_byte(0xEF),
        tx_index: 0,
        log_index: 0,
        address: token,
        topics: vec![
            erc20_abi::Transfer::SIGNATURE_HASH,
            B256::left_padding_from(sender.as_slice()),
            B256::left_padding_from(wallet.as_slice()),
        ],
        data: xfer.encode_data(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    // Cadence selects block 100 (ts=base_ts) and block 200 (ts=base_ts+1000) without probing block 150;
    // then cashflow header resolution for block 150 MUST fail closed instead of fabricating `from_ts`!
    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 1_000,
        CheckpointCadence::CustomIntervalSecs(1_000),
        100..=205,
        AssetId::erc20(Chain::Base, token),
    );
    req.protocols = vec![ProtocolId::Weth];
    req.initial_log_chunk_size = 128;
    req.cache_mode = hpm_indexer::CheckpointCacheMode::ForceRecompute;

    let err = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap_err();

    assert!(
        matches!(err, IndexerError::Rpc(RpcError::BlockNotFound { .. })),
        "missing cashflow block header must fail closed with BlockNotFound, got: {err:?}"
    );
}

// ============================================================================
// Test 15 (M8 + Codex P1 #1): Interrupted Multi-Block Sync Retry & Ahead-of-Snapshot
//         Journal Crash Reconciliation (With Orphan Aux Delta Truncation)
// ============================================================================

#[tokio::test]
async fn m8_interrupted_sync_and_crash_ahead_of_snapshot_reconciles_without_parent_mismatch() {
    Box::pin(m8_interrupted_sync_and_crash(
        NonLogRefreshMode::EveryBlock,
        1_001,
    ))
    .await;
}

#[tokio::test]
async fn m8_interrupted_sync_and_crash_when_refreshing_only_published_blocks() {
    Box::pin(m8_interrupted_sync_and_crash(
        NonLogRefreshMode::PublishedBlockOnly,
        1_000,
    ))
    .await;
}

#[expect(
    clippy::unwrap_used,
    clippy::missing_assert_message,
    reason = "body shared by the tests of the two refresh modes"
)]
async fn m8_interrupted_sync_and_crash(mode: NonLogRefreshMode, tip_after_failure: u64) {
    let weth = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
    let usdc = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    let vault = address!("000000000000000000000000000000000000E101");
    let pair = address!("000000000000000000000000000000000000E102");
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];

    let b1000 = synthetic_block(1_000, 0x10, B256::repeat_byte(0x0F), 1_780_000_000);
    let b1001 = synthetic_block(1_001, 0x11, b1000.hash, 1_780_000_012);
    let b1002 = synthetic_block(1_002, 0x12, b1001.hash, 1_780_000_024);
    let b1003 = synthetic_block(1_003, 0x13, b1002.hash, 1_780_000_036);
    let b1004 = synthetic_block(1_004, 0x14, b1003.hash, 1_780_000_048);

    let mut mock = MockRpcState::default();
    for blk in [&b1000, &b1001, &b1002, &b1003, &b1004] {
        mock.put_block(blk.clone());
    }
    for addr in [pair, vault] {
        mock.code_by_addr.insert(addr, good_code.clone());
    }

    // Baseline at block 1000
    mock.set_call_ok(
        b1000.hash,
        pair,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        uni_v2_abi::getReservesCall::abi_encode_returns(&uni_v2_abi::getReservesReturn {
            reserve0: Uint::<112, 2>::from(1_000u128),
            reserve1: Uint::<112, 2>::from(2_000u128),
            blockTimestampLast: 1_780_000_000,
        }),
    );
    // ERC-4626 mocks valid at 1000 and 1001, DELIBERATELY REVERTING at 1002 initially!
    for (bh, assets) in [(b1000.hash, 5_000u64), (b1001.hash, 5_200u64)] {
        mock.set_call_ok(
            bh,
            vault,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(assets)),
        );
        mock.set_call_ok(
            bh,
            vault,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(5_000u64)),
        );
        mock.set_call_ok(
            bh,
            usdc,
            erc20_abi::balanceOfCall { account: vault }.abi_encode(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(assets)),
        );
    }
    mock.set_call_revert(
        b1002.hash,
        vault,
        erc4626_abi::totalAssetsCall {}.abi_encode(),
    );

    // Block 1001: UniV2 Sync -> (1500, 1600); Block 1002: UniV2 Sync -> (1600, 1500)
    mock.logs.push(MockLogEntry {
        block_number: 1_001,
        block_hash: b1001.hash,
        tx_hash: B256::repeat_byte(0xA1),
        tx_index: 0,
        log_index: 0,
        address: pair,
        topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
        data: uni_v2_abi::Sync {
            reserve0: Uint::<112, 2>::from(1_500u128),
            reserve1: Uint::<112, 2>::from(1_600u128),
        }
        .encode_data(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 1_002,
        block_hash: b1002.hash,
        tx_hash: B256::repeat_byte(0xA2),
        tx_index: 0,
        log_index: 0,
        address: pair,
        topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
        data: uni_v2_abi::Sync {
            reserve0: Uint::<112, 2>::from(1_600u128),
            reserve1: Uint::<112, 2>::from(1_500u128),
        }
        .encode_data(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::EthereumMainnet, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let hdr1000 = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 1_000,
        block_hash: b1000.hash,
        parent_hash: b1000.parent_hash,
        state_root: b1000.state_root,
        timestamp: b1000.timestamp,
        base_fee_per_gas: b1000.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: vault,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::VaultShare,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ];
    let seeds = vec![
        PoolSeed::UniV2 {
            address: pair,
            token0: weth,
            token1: usdc,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault,
            asset: usdc,
            share: vault,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
    ];
    let hyd = hydrate_pool_snapshot(
        &client,
        &hdr1000,
        &HydrationConfig::new(Chain::EthereumMainnet),
        &tokens,
        &seeds,
        None,
    )
    .await
    .unwrap();
    let _ = store
        .publish_snapshot(
            Chain::EthereumMainnet,
            PoolSnapshot::clone(hyd.snapshot.as_ref()),
        )
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(mode);

    // Scenario A: Multi-block sync 1000 -> 1002 commits block 1001, then fails closed on block 1002!
    // (`PublishedBlockOnly` never refreshed block 1001, so it keeps block 1000 instead.)
    let err_1002 = engine
        .sync_to_block(Chain::EthereumMainnet, 1_002)
        .await
        .unwrap_err();
    assert!(matches!(err_1002, IndexerError::InvalidInput(_)));
    // Per block, the journal is now at 1001 while the in-memory scc::HashMap is still at 1000!
    assert_eq!(
        store
            .journal()
            .latest_block(Chain::EthereumMainnet)
            .unwrap()
            .unwrap()
            .block_number,
        tip_after_failure
    );

    // Now restore block 1002 ERC-4626 responses and retry `sync_to_block(1002)` IN-PROCESS!
    // MUST reconcile ahead-of-snapshot journal cleanly without `parent_mismatch`!
    {
        let mut w = state.write();
        for (bh, assets) in [
            (b1002.hash, 5_300u64),
            (b1003.hash, 5_300u64),
            (b1004.hash, 5_400u64),
        ] {
            w.set_call_ok(
                bh,
                vault,
                erc4626_abi::totalAssetsCall {}.abi_encode(),
                erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(assets)),
            );
            w.set_call_ok(
                bh,
                vault,
                erc20_abi::totalSupplyCall {}.abi_encode(),
                erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(5_000u64)),
            );
            w.set_call_ok(
                bh,
                usdc,
                erc20_abi::balanceOfCall { account: vault }.abi_encode(),
                erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(assets)),
            );
        }
    }
    let rep_retry = engine
        .sync_to_block(Chain::EthereumMainnet, 1_002)
        .await
        .unwrap();
    assert_eq!(rep_retry.synced_to_block, 1_002);
    assert_eq!(rep_retry.snapshot.uni_v2.reserve0.first(), Some(&1_600));
    assert_eq!(
        rep_retry
            .snapshot
            .erc4626
            .total_assets
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(5_300u64))
    );

    // Scenario B: Simulate crash strictly AFTER atomic `append_block_delta_atomic(1003)`
    // and BEFORE `.rkyv` snapshot publication (leaving `.rkyv` stuck at block 1002 while the
    // single-txn primary+aux journal is at 1003).
    let aux_1003 = ReversibleAuxiliaryDelta {
        block_number: 1_003,
        block_hash: B256Bytes::from(b1003.hash),
        aero_v2_deltas: Vec::new(),
        erc4626_deltas: Vec::new(),
        clmm_tick_net_deltas: Vec::new(),
        curve_ng_deltas: Vec::new(),
        balancer_deltas: Vec::new(),
        pendle_deltas: Vec::new(),
        extended_pool_deltas: Vec::new(),
        structural_swap: None,
    };
    let delta_1003 = ReversibleBlockDelta {
        block_number: 1_003,
        block_hash: B256Bytes::from(b1003.hash),
        parent_hash: B256Bytes::from(b1002.hash),
        uni_v2_deltas: vec![UniV2Delta {
            row_index: 0,
            prev_reserve0: 1_600,
            prev_reserve1: 1_500,
            next_reserve0: 1_750,
            next_reserve1: 1_350,
        }],
        clmm_deltas: Vec::new(),
    };
    store
        .append_block_delta_atomic(
            Chain::EthereumMainnet,
            BlockHeaderRecord {
                block_number: 1_003,
                block_hash: B256Bytes::from(b1003.hash),
                parent_hash: B256Bytes::from(b1002.hash),
                state_root: B256Bytes::from(b1003.state_root),
                timestamp: b1003.timestamp,
                base_fee_per_gas: b1003.base_fee,
            },
            &delta_1003,
            &aux_1003,
        )
        .unwrap();

    // Crash & reopen! Startup MUST replay block 1003 forward onto `.rkyv` snapshot cleanly!
    drop(store);
    let reopened = IndexerStore::open(tmp.path()).unwrap();
    let rec = reopened.active_snapshot(Chain::EthereumMainnet).unwrap();
    assert_eq!(rec.header.block_number, 1_003);
    assert_eq!(rec.header.block_hash.to_b256(), b1003.hash);
    assert_eq!(rec.uni_v2.reserve0.first(), Some(&1_750));
    assert_eq!(rec.uni_v2.reserve1.first(), Some(&1_350));
    assert!(
        reopened
            .plan_auxiliary_rollback(Chain::EthereumMainnet, 1_003, B256Bytes::from(b1003.hash))
            .unwrap()
            .is_empty(),
        "no blocks exist above committed tip 1003"
    );

    // Scenario C (`R2-M3`): Concurrent `sync_to_block` invocations on the same chain serialize
    // cleanly via `chain_sync_lock` and preserve 100% of committed primary + auxiliary rollback data!
    let b1005 = synthetic_block(1_005, 0x15, b1004.hash, 1_780_000_060);
    {
        let mut w = state.write();
        w.put_block(b1005.clone());
        w.set_call_ok(
            b1005.hash,
            vault,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(5_500u64)),
        );
        w.set_call_ok(
            b1005.hash,
            vault,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(5_000u64)),
        );
        w.set_call_ok(
            b1005.hash,
            usdc,
            erc20_abi::balanceOfCall { account: vault }.abi_encode(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(5_500u64)),
        );
        w.logs.push(MockLogEntry {
            block_number: 1_004,
            block_hash: b1004.hash,
            tx_hash: B256::repeat_byte(0xA4),
            tx_index: 0,
            log_index: 0,
            address: pair,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: uni_v2_abi::Sync {
                reserve0: Uint::<112, 2>::from(1_900u128),
                reserve1: Uint::<112, 2>::from(1_200u128),
            }
            .encode_data(),
        });
        w.logs.push(MockLogEntry {
            block_number: 1_005,
            block_hash: b1005.hash,
            tx_hash: B256::repeat_byte(0xA5),
            tx_index: 0,
            log_index: 0,
            address: pair,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: uni_v2_abi::Sync {
                reserve0: Uint::<112, 2>::from(2_050u128),
                reserve1: Uint::<112, 2>::from(1_150u128),
            }
            .encode_data(),
        });
    }
    let engine2 = DeltaSyncEngine::new(&client, &reopened, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(mode);
    let (sync_first, sync_second) = tokio::join!(
        engine2.sync_to_block(Chain::EthereumMainnet, 1_005),
        engine2.sync_to_block(Chain::EthereumMainnet, 1_005),
    );
    let rep_first = sync_first.unwrap();
    let rep_second = sync_second.unwrap();
    assert_eq!(rep_first.synced_to_block, 1_005);
    assert_eq!(rep_second.synced_to_block, 1_005);
    assert_eq!(rep_first.snapshot.uni_v2.reserve0.first(), Some(&2_050));
    assert_eq!(
        rep_first
            .snapshot
            .erc4626
            .total_assets
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(5_500u64))
    );
    let aux_plan = reopened
        .plan_auxiliary_rollback(Chain::EthereumMainnet, 1_003, B256Bytes::from(b1003.hash))
        .unwrap();
    assert_eq!(
        aux_plan.len(),
        2,
        "both blocks 1005 and 1004 must retain atomic aux rollback rows after concurrent sync"
    );

    // Scenario D (`R2-M3`): Legacy primary-only journal entry WITHOUT an atomic aux row MUST fail
    // closed during BOTH `reconcile_snapshot_with_journal` AND `IndexerStore::open`!
    let b1006 = synthetic_block(1_006, 0x16, b1005.hash, 1_780_000_072);
    let delta_1006 = ReversibleBlockDelta {
        block_number: 1_006,
        block_hash: B256Bytes::from(b1006.hash),
        parent_hash: B256Bytes::from(b1005.hash),
        uni_v2_deltas: Vec::new(),
        clmm_deltas: Vec::new(),
    };
    reopened
        .journal()
        .append_block_delta(
            Chain::EthereumMainnet,
            BlockHeaderRecord {
                block_number: 1_006,
                block_hash: B256Bytes::from(b1006.hash),
                parent_hash: B256Bytes::from(b1005.hash),
                state_root: B256Bytes::from(b1006.state_root),
                timestamp: b1006.timestamp,
                base_fee_per_gas: b1006.base_fee,
            },
            &delta_1006,
        )
        .unwrap();
    let reconcile_err = reopened
        .reconcile_snapshot_with_journal(Chain::EthereumMainnet)
        .unwrap_err();
    assert!(
        matches!(
            reconcile_err,
            IndexerError::PoolState(hpm_pool_state::PoolStateError::JournalIntegrity(_))
        ),
        "reconcile_snapshot_with_journal must fail closed on missing aux row, got: {reconcile_err:?}"
    );
    drop(reopened);
    let open_err = IndexerStore::open(tmp.path()).unwrap_err();
    assert!(
        matches!(
            open_err,
            IndexerError::PoolState(hpm_pool_state::PoolStateError::JournalIntegrity(_))
        ),
        "IndexerStore::open must fail closed on missing aux row, got: {open_err:?}"
    );
}

// ============================================================================
// Test 16 (M9): Zero-Event -> Event Mid-Sync Reorg Never Attaches Stale Reserves
//         to Replacement Canonical Block Hash
// ============================================================================

#[tokio::test]
async fn m9_zero_event_to_event_reorg_mid_sync_never_publishes_stale_reserves_under_new_hash() {
    let weth = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
    let usdc = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    let pair = address!("000000000000000000000000000000000000E201");
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];

    let b1000 = synthetic_block(1_000, 0x20, B256::repeat_byte(0x1F), 1_785_000_000);
    // Fork A at 1001 has ZERO watched events; Fork B at 1001 retains SAME parent (b1000) WITH a Sync log!
    let b1001_a = synthetic_block(1_001, 0xAA, b1000.hash, 1_785_000_012);
    let b1001_b = synthetic_block(1_001, 0xBB, b1000.hash, 1_785_000_012);

    let sync_1001_b = MockLogEntry {
        block_number: 1_001,
        block_hash: b1001_b.hash,
        tx_hash: B256::repeat_byte(0xB1),
        tx_index: 0,
        log_index: 0,
        address: pair,
        topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
        data: uni_v2_abi::Sync {
            reserve0: Uint::<112, 2>::from(7_777u128),
            reserve1: Uint::<112, 2>::from(8_888u128),
        }
        .encode_data(),
    };

    let mut mock = MockRpcState::default();
    mock.put_block(b1000.clone());
    mock.put_block(b1001_a.clone());
    mock.code_by_addr.insert(pair, good_code);
    mock.set_call_ok(
        b1000.hash,
        pair,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        uni_v2_abi::getReservesCall::abi_encode_returns(&uni_v2_abi::getReservesReturn {
            reserve0: Uint::<112, 2>::from(1_000u128),
            reserve1: Uint::<112, 2>::from(2_000u128),
            blockTimestampLast: 1_785_000_000,
        }),
    );
    // Subtest A: Flip block 1001 from Fork A (0 logs) -> Fork B (with Sync log) RIGHT AFTER first eth_getLogs!
    mock.mid_sync_reorg = Some(MidSyncReorgTrigger {
        trigger_on_log_call_num: 1,
        flip_before_log_read: false,
        replacement_block: b1001_b.clone(),
        replacement_logs: vec![sync_1001_b],
        fired: false,
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::EthereumMainnet, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let hdr1000 = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 1_000,
        block_hash: b1000.hash,
        parent_hash: b1000.parent_hash,
        state_root: b1000.state_root,
        timestamp: b1000.timestamp,
        base_fee_per_gas: b1000.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
    ];
    let seeds = vec![PoolSeed::UniV2 {
        address: pair,
        token0: weth,
        token1: usdc,
        fee_bps: 30,
        gas_overhead: 90_000,
        expected_codehash: None,
    }];
    let hyd = hydrate_pool_snapshot(
        &client,
        &hdr1000,
        &HydrationConfig::new(Chain::EthereumMainnet),
        &tokens,
        &seeds,
        None,
    )
    .await
    .unwrap();
    let _ = store
        .publish_snapshot(
            Chain::EthereumMainnet,
            PoolSnapshot::clone(hyd.snapshot.as_ref()),
        )
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let rep_a = engine
        .sync_to_block(Chain::EthereumMainnet, 1_001)
        .await
        .unwrap();
    // MUST have detected post-scan canonicality drift, retried on Fork B, and published Fork B's reserves!
    assert_eq!(rep_a.snapshot.header.block_hash.to_b256(), b1001_b.hash);
    assert_eq!(rep_a.snapshot.uni_v2.reserve0.first(), Some(&7_777));
    assert_eq!(rep_a.snapshot.uni_v2.reserve1.first(), Some(&8_888));

    // Subtest B: Flip block 1002 BETWEEN header pin and eth_getLogs (returns torn log blockHash -> retries Fork B)!
    let b1002_a = synthetic_block(1_002, 0xCC, b1001_b.hash, 1_785_000_024);
    let b1002_b = synthetic_block(1_002, 0xDD, b1001_b.hash, 1_785_000_024);
    let sync_1002_b = MockLogEntry {
        block_number: 1_002,
        block_hash: b1002_b.hash,
        tx_hash: B256::repeat_byte(0xB2),
        tx_index: 0,
        log_index: 0,
        address: pair,
        topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
        data: uni_v2_abi::Sync {
            reserve0: Uint::<112, 2>::from(9_191u128),
            reserve1: Uint::<112, 2>::from(9_292u128),
        }
        .encode_data(),
    };
    {
        let mut w = state.write();
        w.put_block(b1002_a);
        let next_log_call = w.log_calls.load(Ordering::SeqCst).saturating_add(1);
        w.mid_sync_reorg = Some(MidSyncReorgTrigger {
            trigger_on_log_call_num: next_log_call,
            flip_before_log_read: true,
            replacement_block: b1002_b.clone(),
            replacement_logs: vec![sync_1002_b],
            fired: false,
        });
    }
    let rep_b = engine
        .sync_to_block(Chain::EthereumMainnet, 1_002)
        .await
        .unwrap();
    assert_eq!(rep_b.snapshot.header.block_hash.to_b256(), b1002_b.hash);
    assert_eq!(rep_b.snapshot.uni_v2.reserve0.first(), Some(&9_191));
    assert_eq!(rep_b.snapshot.uni_v2.reserve1.first(), Some(&9_292));
}

// ============================================================================
// Test 17 (M10): Pinned Per-Block Refresh of CurveNg, Balancer V2 & V3, Pendle,
//         and ERC-4626 (Yield Accrual/Donation) + Reversible Unwind + Fail-Closed
// ============================================================================

#[tokio::test]
async fn m10_delta_sync_refreshes_curve_balancer_pendle_erc4626_reversibly_and_fails_closed() {
    let weth = address!("4200000000000000000000000000000000000006");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let dai = address!("50c5725949A6F0c72E6C4a641F24049A917DB0Cb");
    let pt_tok = address!("000000000000000000000000000000000000E301");
    let sy_tok = address!("000000000000000000000000000000000000E302");
    let vault = address!("000000000000000000000000000000000000E303");

    let p_curve = address!("000000000000000000000000000000000000E310");
    let p_bal_v2 = address!("000000000000000000000000000000000000E311");
    let bal_v2_vault = address!("BA12222222228d8Ba445958a75a0704d566BF2C8");
    let bal_v2_pid = B256::repeat_byte(0x22);
    let p_bal_v3 = address!("000000000000000000000000000000000000E312");
    let bal_v3_vault = address!("bA1333333333a1BA1108E8412f11850A5C319bA9");
    let p_pendle = address!("000000000000000000000000000000000000E313");
    let p_pendle_router = address!("000000000000000000000000000000000000E314");

    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let b2000 = synthetic_block(2_000, 0x40, B256::repeat_byte(0x3F), 1_790_000_000);
    let b2001 = synthetic_block(2_001, 0x41, b2000.hash, 1_790_000_012);
    let b2002 = synthetic_block(2_002, 0x42, b2001.hash, 1_790_000_024);

    let mut mock = MockRpcState::default();
    for blk in [&b2000, &b2001, &b2002] {
        mock.put_block(blk.clone());
    }
    for addr in [p_curve, p_bal_v2, p_bal_v3, p_pendle, vault] {
        mock.code_by_addr.insert(addr, good_code.clone());
    }

    // Helper closure to install pinned state for all 5 non-log pools at a given block hash.
    let set_all_five = |m: &mut MockRpcState,
                        bh: B256,
                        curve_b0: u128,
                        bal2_b0: u128,
                        bal3_b0: u128,
                        pendle_pt: i128,
                        vault_assets: u128| {
        // 1. CurveNg
        m.set_call_ok(
            bh,
            p_curve,
            curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
            curve_ng_ext::balancesCall::abi_encode_returns(&U256::from(curve_b0)),
        );
        m.set_call_ok(
            bh,
            p_curve,
            curve_ng_ext::balancesCall {
                i: U256::from(1u64),
            }
            .abi_encode(),
            curve_ng_ext::balancesCall::abi_encode_returns(&U256::from(
                10_000_000_000_000_000_000_000_000u128,
            )),
        );
        m.set_call_ok(
            bh,
            p_curve,
            curve_ng_ext::stored_ratesCall {}.abi_encode(),
            curve_ng_ext::stored_ratesCall::abi_encode_returns(&vec![
                U256::from(1_000_000_000_000_000_000_000_000_000_000u128),
                U256::from(1_000_000_000_000_000_000u128),
            ]),
        );
        for (cd, v) in [
            (curve_ng_ext::initial_ACall {}.abi_encode(), 500u64),
            (curve_ng_ext::future_ACall {}.abi_encode(), 500u64),
            (curve_ng_ext::initial_A_timeCall {}.abi_encode(), 0u64),
            (curve_ng_ext::future_A_timeCall {}.abi_encode(), 0u64),
            (curve_ng_ext::feeCall {}.abi_encode(), 4_000_000u64),
            (
                curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
                20_000_000_000u64,
            ),
            (
                curve_ng_ext::admin_feeCall {}.abi_encode(),
                5_000_000_000u64,
            ),
        ] {
            m.set_call_ok(
                bh,
                p_curve,
                cd,
                curve_ng_ext::feeCall::abi_encode_returns(&U256::from(v)),
            );
        }

        // 2. Balancer V2
        m.set_call_ok(
            bh,
            bal_v2_vault,
            balancer_ext::getPoolTokensCall { poolId: bal_v2_pid }.abi_encode(),
            balancer_ext::getPoolTokensCall::abi_encode_returns(
                &balancer_ext::getPoolTokensReturn {
                    tokens: vec![weth, usdc],
                    balances: vec![U256::from(bal2_b0), U256::from(300_000_000_000u128)],
                    lastChangeBlock: U256::from(2_000u64),
                },
            ),
        );
        m.set_call_ok(
            bh,
            p_bal_v2,
            balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
            balancer_ext::getNormalizedWeightsCall::abi_encode_returns(&vec![
                U256::from(500_000_000_000_000_000u128),
                U256::from(500_000_000_000_000_000u128),
            ]),
        );
        m.set_call_ok(
            bh,
            p_bal_v2,
            balancer_ext::getScalingFactorsCall {}.abi_encode(),
            balancer_ext::getScalingFactorsCall::abi_encode_returns(&vec![
                U256::from(1_000_000_000_000_000_000u128),
                U256::from(1_000_000_000_000_000_000_000_000_000_000u128),
            ]),
        );
        m.set_call_ok(
            bh,
            p_bal_v2,
            balancer_ext::getSwapFeePercentageCall {}.abi_encode(),
            balancer_ext::getSwapFeePercentageCall::abi_encode_returns(&U256::from(
                3_000_000_000_000_000u64,
            )),
        );

        // 3. Balancer V3
        m.set_call_ok(
            bh,
            bal_v3_vault,
            balancer_ext::getHooksConfigCall { pool: p_bal_v3 }.abi_encode(),
            (
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                Address::ZERO,
            )
                .abi_encode(),
        );
        m.set_call_ok(
            bh,
            bal_v3_vault,
            balancer_ext::getPoolTokenInfoCall { pool: p_bal_v3 }.abi_encode(),
            balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
                &balancer_ext::getPoolTokenInfoReturn {
                    tokens: vec![weth, usdc],
                    tokenInfo: vec![
                        balancer_ext::TokenInfo {
                            tokenType: 0,
                            rateProvider: Address::ZERO,
                            paysYieldFees: false,
                        },
                        balancer_ext::TokenInfo {
                            tokenType: 0,
                            rateProvider: Address::ZERO,
                            paysYieldFees: false,
                        },
                    ],
                    balancesRaw: vec![U256::from(bal3_b0), U256::from(200_000_000_000u128)],
                    lastBalancesLiveScaled18: vec![
                        U256::from(bal3_b0),
                        U256::from(200_000_000_000_000_000_000_000u128),
                    ],
                },
            ),
        );
        m.set_call_ok(
            bh,
            p_bal_v3,
            balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
            balancer_ext::getNormalizedWeightsCall::abi_encode_returns(&vec![
                U256::from(500_000_000_000_000_000u128),
                U256::from(500_000_000_000_000_000u128),
            ]),
        );
        m.set_call_ok(
            bh,
            bal_v3_vault,
            balancer_ext::getPoolTokenRatesCall { pool: p_bal_v3 }.abi_encode(),
            balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
                &balancer_ext::getPoolTokenRatesReturn {
                    decimalScalingFactors: vec![U256::from(1u64), U256::from(1_000_000_000_000u64)],
                    tokenRates: vec![
                        U256::from(1_000_000_000_000_000_000u128),
                        U256::from(1_000_000_000_000_000_000u128),
                    ],
                },
            ),
        );
        m.set_call_ok(
            bh,
            bal_v3_vault,
            balancer_ext::getStaticSwapFeePercentageCall { pool: p_bal_v3 }.abi_encode(),
            balancer_ext::getStaticSwapFeePercentageCall::abi_encode_returns(&U256::from(
                2_500_000_000_000_000u64,
            )),
        );

        // 4. Pendle
        m.set_call_ok(
            bh,
            p_pendle,
            pendle_ext::readStateCall {
                router: p_pendle_router,
            }
            .abi_encode(),
            pendle_ext::readStateCall::abi_encode_returns(&pendle_ext::MarketState {
                totalPt: I256::try_from(pendle_pt).unwrap(),
                totalSy: I256::try_from(480_000_000_000_000_000_000i128).unwrap(),
                totalLp: I256::try_from(490_000_000_000_000_000_000i128).unwrap(),
                treasury: Address::ZERO,
                scalarRoot: I256::try_from(50_000_000_000_000_000_000i128).unwrap(),
                expiry: U256::from(1_820_000_000u64),
                lnFeeRateRoot: U256::from(1_000_000_000_000_000u64),
                reserveFeePercent: U256::from(80u64),
                lastLnImpliedRate: U256::from(50_000_000_000_000_000u64),
            }),
        );
        m.set_call_ok(
            bh,
            sy_tok,
            pendle_abi::exchangeRateCall {}.abi_encode(),
            pendle_abi::exchangeRateCall::abi_encode_returns(&U256::from(
                1_050_000_000_000_000_000u128,
            )),
        );

        // 5. ERC-4626 (yield accrual / direct donation changes totalAssets & balanceOf with ZERO logs!)
        for (calldata, output) in support::vault_previews(6, 6, [0, 0]) {
            m.set_call_ok(bh, vault, calldata, output);
        }
        m.set_call_ok(
            bh,
            vault,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(vault_assets)),
        );
        m.set_call_ok(
            bh,
            vault,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(1_000_000_000_000u128)),
        );
        m.set_call_ok(
            bh,
            usdc,
            erc20_abi::balanceOfCall { account: vault }.abi_encode(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(vault_assets)),
        );
    };

    // Baseline block 2000 vs mutated block 2001 (ZERO logs emitted!)
    set_all_five(
        &mut mock,
        b2000.hash,
        10_000_000_000_000,
        100_000_000_000_000_000_000,
        80_000_000_000_000_000_000,
        500_000_000_000_000_000_000,
        1_200_000_000_000,
    );
    set_all_five(
        &mut mock,
        b2001.hash,
        11_111_000_000_000,
        115_000_000_000_000_000_000,
        92_000_000_000_000_000_000,
        525_000_000_000_000_000_000,
        1_350_000_000_000,
    );
    // Block 2002: CurveNg stored_rates REVERTS -> MUST fail closed!
    set_all_five(
        &mut mock,
        b2002.hash,
        11_111_000_000_000,
        115_000_000_000_000_000_000,
        92_000_000_000_000_000_000,
        525_000_000_000_000_000_000,
        1_350_000_000_000,
    );
    mock.set_call_revert(
        b2002.hash,
        p_curve,
        curve_ng_ext::stored_ratesCall {}.abi_encode(),
    );

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let hdr2000 = SnapshotHeader {
        chain: Chain::Base,
        block_number: 2_000,
        block_hash: b2000.hash,
        parent_hash: b2000.parent_hash,
        state_root: b2000.state_root,
        timestamp: b2000.timestamp,
        base_fee_per_gas: b2000.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: dai,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: pt_tok,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: sy_tok,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: vault,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::VaultShare,
            base_price_hint_e18: 1_200_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ];
    let seeds = vec![
        PoolSeed::CurveNg {
            address: p_curve,
            coins: vec![usdc, dai],
            expected_codehash: None,
        },
        PoolSeed::Balancer {
            address: p_bal_v2,
            vault_binding: BalancerVaultBinding::V2 {
                vault: bal_v2_vault,
                pool_id: bal_v2_pid,
            },
            tokens: vec![weth, usdc],
            expected_codehash: None,
        },
        PoolSeed::Balancer {
            address: p_bal_v3,
            vault_binding: BalancerVaultBinding::V3 {
                vault: bal_v3_vault,
            },
            tokens: vec![weth, usdc],
            expected_codehash: None,
        },
        PoolSeed::Pendle {
            market: p_pendle,
            sy: sy_tok,
            pt: pt_tok,
            router: p_pendle_router,
            initial_anchor: 1_000_000_000_000_000_000,
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault,
            asset: usdc,
            share: vault,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
    ];
    let hyd = hydrate_pool_snapshot(
        &client,
        &hdr2000,
        &HydrationConfig::new(Chain::Base),
        &tokens,
        &seeds,
        None,
    )
    .await
    .unwrap();
    assert_eq!(hyd.hydrated_pools, 5);
    store
        .register_refresh_metadata_from_seeds(Chain::Base, &seeds)
        .unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hyd.snapshot.as_ref()))
        .unwrap();

    // 1. Advance to block 2001 with ZERO logs -> ALL 5 non-log pools MUST update authoritatively!
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let rep_2001 = engine.sync_to_block(Chain::Base, 2_001).await.unwrap();
    assert_eq!(rep_2001.logs_processed, 0);
    assert_eq!(rep_2001.auxiliary_pool_updates, 5);
    assert_eq!(
        rep_2001
            .snapshot
            .curve_ng
            .balances
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(11_111_000_000_000u128))
    );
    assert_eq!(
        rep_2001
            .snapshot
            .balancer
            .balances
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(115_000_000_000_000_000_000u128))
    );
    assert_eq!(
        rep_2001
            .snapshot
            .balancer
            .balances
            .get(2)
            .map(|u| u.to_u256()),
        Some(U256::from(92_000_000_000_000_000_000u128))
    );
    assert_eq!(
        rep_2001.snapshot.pendle.total_pt.first(),
        Some(&525_000_000_000_000_000_000i128)
    );
    assert_eq!(
        rep_2001
            .snapshot
            .erc4626
            .total_assets
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(1_350_000_000_000u128))
    );

    // 2. Fail-closed check: block 2002 has reverted CurveNg.stored_rates -> MUST refuse advancing header!
    let err_2002 = engine.sync_to_block(Chain::Base, 2_002).await.unwrap_err();
    assert!(matches!(err_2002, IndexerError::InvalidInput(_)));
    assert_eq!(
        store
            .active_snapshot(Chain::Base)
            .unwrap()
            .header
            .block_number,
        2_001
    );

    // 3. Reorg block 2001 off-chain -> ALL 5 pools unwind reversibly back to exact block 2000 state!
    {
        let mut w = state.write();
        w.blocks.remove(&2_001);
        w.blocks.remove(&2_002);
        w.latest_block = 2_000;
    }
    let rep_rb = engine.sync_to_block(Chain::Base, 2_000).await.unwrap();
    assert!(rep_rb.reorg_recovery.is_some());
    assert_eq!(
        rep_rb
            .snapshot
            .curve_ng
            .balances
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(10_000_000_000_000u128))
    );
    assert_eq!(
        rep_rb
            .snapshot
            .balancer
            .balances
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(100_000_000_000_000_000_000u128))
    );
    assert_eq!(
        rep_rb
            .snapshot
            .balancer
            .balances
            .get(2)
            .map(|u| u.to_u256()),
        Some(U256::from(80_000_000_000_000_000_000u128))
    );
    assert_eq!(
        rep_rb.snapshot.pendle.total_pt.first(),
        Some(&500_000_000_000_000_000_000i128)
    );
    assert_eq!(
        rep_rb
            .snapshot
            .erc4626
            .total_assets
            .first()
            .map(|u| u.to_u256()),
        Some(U256::from(1_200_000_000_000u128))
    );

    // Crash recovery after rollback preserves all 5 unwound pools!
    drop(store);
    let reopened = IndexerStore::open(tmp.path()).unwrap();
    let rec = reopened.active_snapshot(Chain::Base).unwrap();
    assert_eq!(rec.header.block_number, 2_000);
    assert_eq!(
        rec.curve_ng.balances.first().map(|u| u.to_u256()),
        Some(U256::from(10_000_000_000_000u128))
    );
    assert_eq!(
        rec.pendle.total_pt.first(),
        Some(&500_000_000_000_000_000_000i128)
    );
}

// ============================================================================
// Test 18 (M11 + Codex P1 #2): CLMM Dynamic Tick Insertion, Multi-Pool Range
//         Shifting, Quote Impact, Reorg Unwind & Hydration Fail-Closed on Gaps
// ============================================================================

#[tokio::test]
async fn m11_clmm_dynamic_tick_insertion_reorg_unwind_and_hydration_gap_fail_closed() {
    let weth = address!("000000000000000000000000000000000000E401");
    let usdc = address!("000000000000000000000000000000000000E402");
    let p0 = address!("000000000000000000000000000000000000E410");
    let p1 = address!("000000000000000000000000000000000000E411");
    let p_bad_bm = address!("000000000000000000000000000000000000E412");
    let p_bad_tick = address!("000000000000000000000000000000000000E413");
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];

    let b1000 = synthetic_block(1_000, 0x50, B256::repeat_byte(0x4F), 1_795_000_000);
    let b1001 = synthetic_block(1_001, 0x51, b1000.hash, 1_795_000_012);
    let mut mock = MockRpcState::default();
    mock.put_block(b1000.clone());
    mock.put_block(b1001.clone());
    for addr in [p0, p1, p_bad_bm, p_bad_tick] {
        mock.code_by_addr.insert(addr, good_code.clone());
    }

    // Price at tick 0 -> sqrtPriceX96 = 2^96; tick 30 -> slightly above 2^96 (1.0015 * 2^96).
    let sqrt_p0 = Uint::<160, 3>::from((1u128 << 96) + (1u128 << 86));
    let sqrt_p1 = Uint::<160, 3>::from(1u128 << 96);

    // Helper to mock basic UniV3 slot0/liquidity/fee/tickSpacing.
    let setup_v3_header =
        |m: &mut MockRpcState, addr: Address, sqrt: Uint<160, 3>, tick: i32, liq: u128| {
            m.set_call_ok(
                b1000.hash,
                addr,
                uni_v3_abi::slot0Call {}.abi_encode(),
                uni_v3_abi::slot0Call::abi_encode_returns(&uni_v3_abi::slot0Return {
                    sqrtPriceX96: sqrt,
                    tick: Signed::<24, 1>::try_from(tick).unwrap(),
                    observationIndex: 0,
                    observationCardinality: 1,
                    observationCardinalityNext: 1,
                    feeProtocol: 0,
                    unlocked: true,
                }),
            );
            m.set_call_ok(
                b1000.hash,
                addr,
                univ3_ext::liquidityCall {}.abi_encode(),
                univ3_ext::liquidityCall::abi_encode_returns(&liq),
            );
            m.set_call_ok(
                b1000.hash,
                addr,
                univ3_ext::feeCall {}.abi_encode(),
                univ3_ext::feeCall::abi_encode_returns(&Uint::<24, 1>::from(3_000u32)),
            );
            m.set_call_ok(
                b1000.hash,
                addr,
                univ3_ext::tickSpacingCall {}.abi_encode(),
                univ3_ext::tickSpacingCall::abi_encode_returns(
                    &Signed::<24, 1>::try_from(60).unwrap(),
                ),
            );
        };

    // Pool 0: tick 30, L = 1e15, initial ticks [0: +1e15, 180: -1e15]
    let base_liq_0: u128 = 1_000_000_000_000_000;
    setup_v3_header(&mut mock, p0, sqrt_p0, 30, base_liq_0);
    let mut bm_p0 = U256::ZERO;
    bm_p0.set_bit(0, true); // tick 0
    bm_p0.set_bit(3, true); // tick 180
    mock.set_call_ok(
        b1000.hash,
        p0,
        univ3_ext::tickBitmapCall { wordPosition: 0 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&bm_p0),
    );
    for ew in [-1i16, 1i16] {
        mock.set_call_ok(
            b1000.hash,
            p0,
            univ3_ext::tickBitmapCall { wordPosition: ew }.abi_encode(),
            univ3_ext::tickBitmapCall::abi_encode_returns(&U256::ZERO),
        );
    }
    for (t, net) in [
        (0i32, 1_000_000_000_000_000i128),
        (180i32, -1_000_000_000_000_000i128),
    ] {
        mock.set_call_ok(
            b1000.hash,
            p0,
            univ3_ext::ticksCall {
                tick: Signed::<24, 1>::try_from(t).unwrap(),
            }
            .abi_encode(),
            univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
                liquidityGross: base_liq_0,
                liquidityNet: net,
                feeGrowthOutside0X128: U256::ZERO,
                feeGrowthOutside1X128: U256::ZERO,
                tickCumulativeOutside: Signed::<56, 1>::ZERO,
                secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
                secondsOutside: 0,
                initialized: true,
            }),
        );
    }

    // Pool 1: tick 0, L = 5e14, initial ticks [-60: +5e14, 60: -5e14]
    let base_liq_1: u128 = 500_000_000_000_000;
    setup_v3_header(&mut mock, p1, sqrt_p1, 0, base_liq_1);
    let mut bm_p1_neg1 = U256::ZERO;
    bm_p1_neg1.set_bit(255, true); // compressed -1 -> tick -60
    let mut bm_p1_0 = U256::ZERO;
    bm_p1_0.set_bit(1, true); // compressed +1 -> tick +60
    mock.set_call_ok(
        b1000.hash,
        p1,
        univ3_ext::tickBitmapCall { wordPosition: -1 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&bm_p1_neg1),
    );
    mock.set_call_ok(
        b1000.hash,
        p1,
        univ3_ext::tickBitmapCall { wordPosition: 0 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&bm_p1_0),
    );
    mock.set_call_ok(
        b1000.hash,
        p1,
        univ3_ext::tickBitmapCall { wordPosition: 1 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&U256::ZERO),
    );
    for (t, net) in [
        (-60i32, 500_000_000_000_000i128),
        (60i32, -500_000_000_000_000i128),
    ] {
        mock.set_call_ok(
            b1000.hash,
            p1,
            univ3_ext::ticksCall {
                tick: Signed::<24, 1>::try_from(t).unwrap(),
            }
            .abi_encode(),
            univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
                liquidityGross: base_liq_1,
                liquidityNet: net,
                feeGrowthOutside0X128: U256::ZERO,
                feeGrowthOutside1X128: U256::ZERO,
                tickCumulativeOutside: Signed::<56, 1>::ZERO,
                secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
                secondsOutside: 0,
                initialized: true,
            }),
        );
    }

    // Part B Codex P1 #2 fail-closed pools:
    // p_bad_bm reverts on word +1; p_bad_tick reverts on ticks(120)!
    setup_v3_header(&mut mock, p_bad_bm, sqrt_p0, 30, base_liq_0);
    mock.set_call_ok(
        b1000.hash,
        p_bad_bm,
        univ3_ext::tickBitmapCall { wordPosition: -1 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&U256::ZERO),
    );
    mock.set_call_ok(
        b1000.hash,
        p_bad_bm,
        univ3_ext::tickBitmapCall { wordPosition: 0 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&U256::ZERO),
    );
    mock.set_call_revert(
        b1000.hash,
        p_bad_bm,
        univ3_ext::tickBitmapCall { wordPosition: 1 }.abi_encode(),
    );

    setup_v3_header(&mut mock, p_bad_tick, sqrt_p0, 30, base_liq_0);
    let mut bm_bad_tick = U256::ZERO;
    bm_bad_tick.set_bit(0, true); // tick 0
    bm_bad_tick.set_bit(2, true); // tick 120 (will revert!)
    mock.set_call_ok(
        b1000.hash,
        p_bad_tick,
        univ3_ext::tickBitmapCall { wordPosition: -1 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&U256::ZERO),
    );
    mock.set_call_ok(
        b1000.hash,
        p_bad_tick,
        univ3_ext::tickBitmapCall { wordPosition: 0 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&bm_bad_tick),
    );
    mock.set_call_ok(
        b1000.hash,
        p_bad_tick,
        univ3_ext::tickBitmapCall { wordPosition: 1 }.abi_encode(),
        univ3_ext::tickBitmapCall::abi_encode_returns(&U256::ZERO),
    );
    mock.set_call_ok(
        b1000.hash,
        p_bad_tick,
        univ3_ext::ticksCall {
            tick: Signed::<24, 1>::ZERO,
        }
        .abi_encode(),
        univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
            liquidityGross: 1_000,
            liquidityNet: 1_000,
            feeGrowthOutside0X128: U256::ZERO,
            feeGrowthOutside1X128: U256::ZERO,
            tickCumulativeOutside: Signed::<56, 1>::ZERO,
            secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
            secondsOutside: 0,
            initialized: true,
        }),
    );
    mock.set_call_revert(
        b1000.hash,
        p_bad_tick,
        univ3_ext::ticksCall {
            tick: Signed::<24, 1>::try_from(120).unwrap(),
        }
        .abi_encode(),
    );

    // Block 1001: Mint on Pool 0 initializing NEW interior boundaries [60, 120] with +50e15 liquidity!
    let new_liq: u128 = 50_000_000_000_000_000;
    let mint_new_ticks = univ3_ext::Mint {
        sender: weth,
        owner: weth,
        tickLower: Signed::<24, 1>::try_from(60).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(120).unwrap(),
        amount: new_liq,
        amount0: U256::from(1u64),
        amount1: U256::from(1u64),
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 1_001,
        block_hash: b1001.hash,
        tx_hash: B256::repeat_byte(0x55),
        tx_index: 0,
        log_index: 0,
        address: p0,
        topics: mint_new_ticks.topics().to_vec(),
        data: mint_new_ticks.data.to_vec(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let hdr1000 = SnapshotHeader {
        chain: Chain::Base,
        block_number: 1_000,
        block_hash: b1000.hash,
        parent_hash: b1000.parent_hash,
        state_root: b1000.state_root,
        timestamp: b1000.timestamp,
        base_fee_per_gas: b1000.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
    ];
    let cfg = HydrationConfig {
        chain: Chain::Base,
        bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
        tick_mode: TickHydrationMode::HydrateActiveWindow,
        min_liquid_tier_e18: 0,
    };

    // Part B assertion: failed tickBitmap and failed ticks MUST evict both pools (NEVER silent gap)!
    let bad_seeds = vec![
        PoolSeed::UniV3 {
            address: p_bad_bm,
            token0: weth,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 1,
            expected_codehash: None,
        },
        PoolSeed::UniV3 {
            address: p_bad_tick,
            token0: weth,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 1,
            expected_codehash: None,
        },
    ];
    let bad_rep = hydrate_pool_snapshot(&client, &hdr1000, &cfg, &tokens, &bad_seeds, None)
        .await
        .unwrap();
    assert_eq!(bad_rep.hydrated_pools, 0);
    assert_eq!(bad_rep.rejected_pools.len(), 2);
    assert!(bad_rep.rejected_pools.iter().any(|r| r.address == p_bad_bm));
    assert!(
        bad_rep
            .rejected_pools
            .iter()
            .any(|r| r.address == p_bad_tick)
    );

    // Part A: Hydrate p0 & p1, quote before block 1001, sync block 1001, quote after, then unwind!
    let good_seeds = vec![
        PoolSeed::UniV3 {
            address: p0,
            token0: weth,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 1,
            expected_codehash: None,
        },
        PoolSeed::UniV3 {
            address: p1,
            token0: weth,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 1,
            expected_codehash: None,
        },
    ];
    let hyd = hydrate_pool_snapshot(&client, &hdr1000, &cfg, &tokens, &good_seeds, None)
        .await
        .unwrap();
    assert_eq!(hyd.hydrated_pools, 2);

    let pid0 = *hyd.snapshot.uni_v3.pool_ids.first().unwrap();
    let tok_pair = hyd.snapshot.csr.tokens_for_pool(pid0).unwrap();
    let tok0 = *tok_pair.first().unwrap();
    let tok1 = *tok_pair.get(1).unwrap();
    // Quote a swap moving price UP across tick 60 (`tok1 -> tok0`) BEFORE new ticks exist!
    let swap_in = U256::from(5_000_000_000_000u128);
    let q_before = quote_pool_swap(&hyd.snapshot, pid0, tok1, tok0, swap_in).unwrap();

    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hyd.snapshot.as_ref()))
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let rep_1001 = engine.sync_to_block(Chain::Base, 1_001).await.unwrap();
    rep_1001.snapshot.validate_invariants().unwrap();

    // Pool 0 MUST now contain newly inserted ticks [0, 60, 120, 180] in sorted order!
    let r0 = *rep_1001.snapshot.uni_v3.tick_page_range.first().unwrap();
    let (p0_ticks, p0_nets) = rep_1001.snapshot.uni_v3.ticks.page(r0).unwrap();
    assert_eq!(p0_ticks, &[0, 60, 120, 180]);
    assert_eq!(
        p0_nets,
        &[
            1_000_000_000_000_000i128,
            50_000_000_000_000_000i128,
            -50_000_000_000_000_000i128,
            -1_000_000_000_000_000i128
        ]
    );

    // Pool 1's page range MUST have shifted cleanly without corrupting its ticks [-60, 60]!
    let r1 = *rep_1001.snapshot.uni_v3.tick_page_range.get(1).unwrap();
    assert_eq!(r1.start, 4);
    assert_eq!(r1.len, 2);
    let (p1_ticks, p1_nets) = rep_1001.snapshot.uni_v3.ticks.page(r1).unwrap();
    assert_eq!(p1_ticks, &[-60, 60]);
    assert_eq!(
        p1_nets,
        &[500_000_000_000_000i128, -500_000_000_000_000i128]
    );

    // Quote crossing tick 60 AFTER block 1001 MUST yield strictly more output thanks to +50e15 depth!
    let q_after = quote_pool_swap(&rep_1001.snapshot, pid0, tok1, tok0, swap_in).unwrap();
    assert!(
        q_after.amount_out > q_before.amount_out,
        "newly inserted tick [60, 120] liquidity must improve quote output: before={} after={}",
        q_before.amount_out,
        q_after.amount_out
    );

    // Reorg block 1001 off-chain -> ticks 60 & 120 MUST be removed and Pool 1 range unshifted!
    {
        let mut w = state.write();
        w.blocks.remove(&1_001);
        w.latest_block = 1_000;
    }
    let rep_rb = engine.sync_to_block(Chain::Base, 1_000).await.unwrap();
    assert!(rep_rb.reorg_recovery.is_some());
    rep_rb.snapshot.validate_invariants().unwrap();
    let r0_rb = *rep_rb.snapshot.uni_v3.tick_page_range.first().unwrap();
    let (p0_ticks_rb, p0_nets_rb) = rep_rb.snapshot.uni_v3.ticks.page(r0_rb).unwrap();
    assert_eq!(p0_ticks_rb, &[0, 180]);
    assert_eq!(
        p0_nets_rb,
        &[1_000_000_000_000_000i128, -1_000_000_000_000_000i128]
    );
    let r1_rb = *rep_rb.snapshot.uni_v3.tick_page_range.get(1).unwrap();
    assert_eq!(r1_rb.start, 2);
    assert_eq!(r1_rb.len, 2);
    let (p1_t_rb, _) = rep_rb.snapshot.uni_v3.ticks.page(r1_rb).unwrap();
    assert_eq!(p1_t_rb, &[-60, 60]);
}

// ============================================================================
// Test 19 (M12): History Verifies Live Canonicality on Cached Headers/Checkpoints,
//         Invalidates Stale redb Caches & Refetches Replacement Fork on Reorg
// ============================================================================

#[tokio::test]
async fn m12_history_verifies_cached_canonicality_invalidates_and_refetches_on_reorg() {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("7777777777777777777777777777777777771111");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let weth_base = address!("4200000000000000000000000000000000000006");
    let eoa = address!("7777777777777777777777777777777777779999");
    let base_asset = AssetId::erc20(Chain::Base, usdc);

    let base_ts: u64 = 1_798_000_000;
    let mut mock = MockRpcState::default();
    let mut prev = B256::ZERO;
    let mut hashes_a = BTreeMap::new();
    for b in 100u64..=210u64 {
        let h = keccak256((b + 300_000).to_be_bytes());
        hashes_a.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 310_000).to_be_bytes()),
            timestamp: base_ts + (b - 100) * 60,
            base_fee: 1_000_000,
        });
        prev = h;
    }

    let h100 = *hashes_a.get(&100).unwrap();
    let h200_a = *hashes_a.get(&200).unwrap();
    let bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();

    // Fork A: block 100 has 0 USDC; block 200 receives 1,000 USDC transfer and holds 1,000 USDC!
    for (bh, usdc_bal) in [(h100, 0u64), (h200_a, 1_000_000_000u64)] {
        mock.set_call_ok(
            bh,
            weth_base,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        mock.set_call_ok(
            bh,
            usdc,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(usdc_bal)),
        );
    }
    mock.logs.push(MockLogEntry {
        block_number: 200,
        block_hash: h200_a,
        tx_hash: B256::repeat_byte(0xAA),
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![
            erc20_abi::Transfer::SIGNATURE_HASH,
            B256::left_padding_from(eoa.as_slice()),
            B256::left_padding_from(wallet.as_slice()),
        ],
        data: U256::from(1_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let mut pricing = HistoricalPricingTable::default();
    let usdc_one = AssetBasePrice::from_base_units_per_token(6, U256::from(1_000_000u64)).unwrap();
    pricing
        .by_block_and_token
        .insert((100, usdc), Known::Known(usdc_one));
    pricing
        .by_block_and_token
        .insert((200, usdc), Known::Known(usdc_one));

    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 100 * 60,
        CheckpointCadence::CustomIntervalSecs(100 * 60),
        100..=210,
        base_asset,
    );
    req.protocols = vec![ProtocolId::Weth];
    req.extra_tokens = vec![usdc];
    req.pricing = pricing;

    // Run 1 on Fork A -> populates ts_to_block, block_header_cache, and historical_checkpoints!
    let rep_a = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    assert_eq!(rep_a.checkpoints.len(), 2);
    let cp200_a = rep_a.checkpoints.get(1).unwrap();
    assert_eq!(cp200_a.block_ref.hash, h200_a);
    assert_eq!(
        cp200_a.total_mark_base,
        Known::Known(U256::from(1_000_000_000u64))
    );
    assert_eq!(rep_a.all_cashflows.len(), 1);

    // Now REORG blocks 200..=210 onto Fork B: transfer REMOVED and balance is 0 USDC!
    let mut prev_b = *hashes_a.get(&199).unwrap();
    let mut h200_b = B256::ZERO;
    {
        let mut w = state.write();
        for b in 200u64..=210u64 {
            let h_b = keccak256((b + 900_000).to_be_bytes());
            if b == 200 {
                h200_b = h_b;
            }
            w.put_block(MockBlock {
                number: b,
                hash: h_b,
                parent_hash: prev_b,
                state_root: keccak256((b + 910_000).to_be_bytes()),
                timestamp: base_ts + (b - 100) * 60,
                base_fee: 1_000_000,
            });
            prev_b = h_b;
        }
        w.logs.retain(|l| l.block_number < 200);
        w.set_call_ok(
            h200_b,
            weth_base,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        w.set_call_ok(
            h200_b,
            usdc,
            bal_call,
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
    }
    assert_ne!(h200_a, h200_b);

    // Run 2 on the SAME store -> MUST detect Fork A is non-canonical, invalidate cached headers &
    // checkpoints >= 200, re-fetch Fork B, and return Fork B's 0 USDC (NEVER orphaned 1,000 USDC)!
    let rep_b = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    assert_eq!(rep_b.checkpoints.len(), 2);
    let cp200_b = rep_b.checkpoints.get(1).unwrap();
    assert_eq!(cp200_b.block_ref.hash, h200_b);
    assert_eq!(cp200_b.origin, CacheOrigin::RpcArchive);
    assert_eq!(cp200_b.total_mark_base, Known::Known(U256::ZERO));
    assert_eq!(rep_b.all_cashflows.len(), 0);
}

// ============================================================================
// Test 20 (M13): Internal Protocol Activity (ERC-4626 Deposit/Withdraw, WETH
//         Wrap, Opposing ERC-20 Swap) Excluded from External Cashflows & Never
//         Denominated in Vault Share Contract
// ============================================================================

#[tokio::test]
async fn m13_internal_protocol_activity_excluded_from_external_cashflows_and_never_denominated_in_share()
 {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("8888888888888888888888888888888888882222");
    let eoa = address!("8888888888888888888888888888888888889999");
    let dex = address!("8888888888888888888888888888888888887777");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let dai = address!("50c5725949A6F0c72E6C4a641F24049A917DB0Cb");
    let weth_base = address!("4200000000000000000000000000000000000006");
    let vault_18dec = address!("000000000000000000000000000000000000E501");
    let base_asset = AssetId::erc20(Chain::Base, usdc);

    let base_ts: u64 = 1_799_000_000;
    let mut mock = MockRpcState::default();
    let mut prev = B256::ZERO;
    let mut hashes = BTreeMap::new();
    for b in 100u64..=205u64 {
        let h = keccak256((b + 400_000).to_be_bytes());
        hashes.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 410_000).to_be_bytes()),
            timestamp: base_ts + (b - 100) * 60,
            base_fee: 1_000_000,
        });
        prev = h;
    }

    let h100 = *hashes.get(&100).unwrap();
    let h120 = *hashes.get(&120).unwrap();
    let h140 = *hashes.get(&140).unwrap();
    let h160 = *hashes.get(&160).unwrap();
    let h180 = *hashes.get(&180).unwrap();
    let h200 = *hashes.get(&200).unwrap();

    let wallet_t = B256::left_padding_from(wallet.as_slice());
    let eoa_t = B256::left_padding_from(eoa.as_slice());
    let vault_t = B256::left_padding_from(vault_18dec.as_slice());
    let dex_t = B256::left_padding_from(dex.as_slice());

    // Tx 1 (block 100): ONLY genuine external cashflow (+1,000 USDC from EOA -> wallet).
    mock.logs.push(MockLogEntry {
        block_number: 100,
        block_hash: h100,
        tx_hash: B256::repeat_byte(0x01),
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, eoa_t, wallet_t],
        data: U256::from(1_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });

    // Tx 2 (block 120): Internal ERC-4626 deposit (1,000 USDC -> 500e18 18-dec vault shares).
    let tx2 = B256::repeat_byte(0x02);
    mock.logs.push(MockLogEntry {
        block_number: 120,
        block_hash: h120,
        tx_hash: tx2,
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, vault_t],
        data: U256::from(1_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    let share_amt = U256::from(500_000_000_000_000_000_000u128);
    mock.logs.push(MockLogEntry {
        block_number: 120,
        block_hash: h120,
        tx_hash: tx2,
        tx_index: 0,
        log_index: 1,
        address: vault_18dec,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, wallet_t],
        data: share_amt.to_be_bytes::<32>().to_vec(),
    });
    let dep_ev = erc4626_abi::Deposit {
        sender: wallet,
        owner: wallet,
        assets: U256::from(1_000_000_000u64),
        shares: share_amt,
    };
    mock.logs.push(MockLogEntry {
        block_number: 120,
        block_hash: h120,
        tx_hash: tx2,
        tx_index: 0,
        log_index: 2,
        address: vault_18dec,
        topics: vec![erc4626_abi::Deposit::SIGNATURE_HASH, wallet_t, wallet_t],
        data: dep_ev.encode_data(),
    });

    // Tx 3 (block 140): Registered WETH wrap (explicit WETH9.Deposit + Transfer from 0x0 -> wallet).
    let tx3 = B256::repeat_byte(0x03);
    mock.logs.push(MockLogEntry {
        block_number: 140,
        block_hash: h140,
        tx_hash: tx3,
        tx_index: 0,
        log_index: 0,
        address: weth_base,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, wallet_t],
        data: U256::from(1_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 140,
        block_hash: h140,
        tx_hash: tx3,
        tx_index: 0,
        log_index: 1,
        address: weth_base,
        topics: vec![weth_abi::Deposit::SIGNATURE_HASH, wallet_t],
        data: weth_abi::Deposit {
            dst: wallet,
            wad: U256::from(1_000_000_000_000_000_000u128),
        }
        .encode_data(),
    });

    // Tx 4 (block 160): Opposing ERC-20 swap legs corroborated by decoded UniswapV2.Swap event!
    let tx4 = B256::repeat_byte(0x04);
    mock.logs.push(MockLogEntry {
        block_number: 160,
        block_hash: h160,
        tx_hash: tx4,
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, dex_t],
        data: U256::from(100_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 160,
        block_hash: h160,
        tx_hash: tx4,
        tx_index: 0,
        log_index: 1,
        address: dai,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, dex_t, wallet_t],
        data: U256::from(100_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });
    let swap_tx4 = uni_v2_abi::Swap {
        sender: wallet,
        amount0In: U256::from(100_000_000u64),
        amount1In: U256::ZERO,
        amount0Out: U256::ZERO,
        amount1Out: U256::from(100_000_000_000_000_000_000u128),
        to: wallet,
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 160,
        block_hash: h160,
        tx_hash: tx4,
        tx_index: 0,
        log_index: 2,
        address: dex,
        topics: swap_tx4.topics().to_vec(),
        data: swap_tx4.data.to_vec(),
    });

    // Tx 5 (block 180): Internal ERC-4626 withdrawal (500e18 shares burned -> 1,100 USDC received = +10% yield!).
    let tx5 = B256::repeat_byte(0x05);
    mock.logs.push(MockLogEntry {
        block_number: 180,
        block_hash: h180,
        tx_hash: tx5,
        tx_index: 0,
        log_index: 0,
        address: vault_18dec,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, B256::ZERO],
        data: share_amt.to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 180,
        block_hash: h180,
        tx_hash: tx5,
        tx_index: 0,
        log_index: 1,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, vault_t, wallet_t],
        data: U256::from(1_100_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    let wd_ev = erc4626_abi::Withdraw {
        sender: wallet,
        receiver: wallet,
        owner: wallet,
        assets: U256::from(1_100_000_000u64),
        shares: share_amt,
    };
    mock.logs.push(MockLogEntry {
        block_number: 180,
        block_hash: h180,
        tx_hash: tx5,
        tx_index: 0,
        log_index: 2,
        address: vault_18dec,
        topics: vec![
            erc4626_abi::Withdraw::SIGNATURE_HASH,
            wallet_t,
            wallet_t,
            wallet_t,
        ],
        data: wd_ev.encode_data(),
    });

    // Pin `vault_18dec.asset() -> usdc` AND `dex.token0()/token1() -> (usdc, dai)` (`R3-M6` / `R4-M3`).
    mock.set_call_ok(
        h200,
        vault_18dec,
        erc4626_abi::assetCall {}.abi_encode(),
        erc4626_abi::assetCall::abi_encode_returns(&usdc),
    );
    mock.set_call_ok(
        h200,
        dex,
        univ2_ext::token0Call {}.abi_encode(),
        univ2_ext::token0Call::abi_encode_returns(&usdc),
    );
    mock.set_call_ok(
        h200,
        dex,
        univ2_ext::token1Call {}.abi_encode(),
        univ2_ext::token1Call::abi_encode_returns(&dai),
    );
    // Checkpoint balances: block 100 holds 1,000 USDC; block 200 holds 1,100 USDC (all other balances 0).
    let bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();
    for (bh, usdc_bal) in [(h100, 1_000_000_000u64), (h200, 1_100_000_000u64)] {
        for (tok, val) in [
            (usdc, U256::from(usdc_bal)),
            (weth_base, U256::ZERO),
            (dai, U256::ZERO),
            (vault_18dec, U256::ZERO),
        ] {
            mock.set_call_ok(
                bh,
                tok,
                bal_call.clone(),
                erc20_abi::balanceOfCall::abi_encode_returns(&val),
            );
        }
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    // 1. Check discovery interaction classification: ERC4626.Deposit/Withdraw MUST be Neutral & share-denominated!
    let mut disc_req = WalletDiscoveryRequest::new(Chain::Base, wallet, 100, 200);
    disc_req.protocols = vec![ProtocolId::Weth];
    let disc = discover_wallet_positions(&client, &registry, Some(&store), &disc_req)
        .await
        .unwrap();
    let dep_inter = disc
        .interactions
        .iter()
        .find(|i| i.event_name == "ERC4626.Deposit")
        .expect("ERC4626.Deposit interaction must be decoded");
    assert_eq!(
        dep_inter.direction,
        hpm_indexer::InteractionDirection::Neutral
    );
    assert_eq!(dep_inter.asset, vault_18dec);
    assert_eq!(dep_inter.amount, share_amt);

    // 2. Reconstruct wallet history across [block 100, block 200]:
    //    ONLY Tx 1's genuine external 1,000 USDC inflow may appear in `all_cashflows`!
    let mut pricing = HistoricalPricingTable::default();
    let usdc_one = AssetBasePrice::from_base_units_per_token(6, U256::from(1_000_000u64)).unwrap();
    pricing
        .by_block_and_token
        .insert((100, usdc), Known::Known(usdc_one));
    pricing
        .by_block_and_token
        .insert((200, usdc), Known::Known(usdc_one));

    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 100 * 60,
        CheckpointCadence::CustomIntervalSecs(100 * 60),
        100..=205,
        base_asset,
    );
    req.protocols = vec![ProtocolId::Weth];
    req.extra_tokens = vec![usdc];
    req.pricing = pricing;

    let report = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    assert_eq!(
        report.all_cashflows.len(),
        1,
        "all internal ERC-4626/WETH/swap legs must be excluded; got: {:?}",
        report.all_cashflows
    );
    let only_cf = report.all_cashflows.first().unwrap();
    assert_eq!(only_cf.asset, usdc);
    assert_eq!(only_cf.direction, CashflowDirection::Inflow);
    assert_eq!(only_cf.amount_raw, U256::from(1_000_000_000u64));
    assert_eq!(only_cf.block_number, 100);

    // 3. Bridge into hpm-accounting -> Complete valuation & exact +10% (+1,000 bps) TWR!
    let inputs = report.to_accounting_checkpoints(0);
    let export =
        build_historical_analytics_export(wallet, base_asset, CostBasisMethod::Fifo, &inputs)
            .unwrap();
    assert_eq!(export.summary.cumulative_twr_bps, Some(1_000));
}

// ============================================================================
// Test 21 (M14 + M16 + M17): Pendle [PT, SY] Directional Quoting, Balancer V2 &
//         V3 Vault-Level Hydration (No Pool getBalances()), and ERC-4626 Vault-Wide
//         Redeem Capacity When maxRedeem(address(0)) == 0
// ============================================================================

#[tokio::test]
async fn m14_m16_m17_pendle_directional_quote_balancer_v2_v3_and_erc4626_zero_max_redeem() {
    let weth = address!("4200000000000000000000000000000000000006");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let pt_tok = address!("000000000000000000000000000000000000E601");
    let sy_tok = address!("000000000000000000000000000000000000E602");
    let vault_active = address!("000000000000000000000000000000000000E603");
    let vault_paused = address!("000000000000000000000000000000000000E604");

    let p_pendle = address!("000000000000000000000000000000000000E610");
    let p_pendle_router = address!("000000000000000000000000000000000000E611");
    let p_bal_v2 = address!("000000000000000000000000000000000000E612");
    let bal_v2_vault = address!("BA12222222228d8Ba445958a75a0704d566BF2C8");
    let bal_v2_pid = B256::repeat_byte(0x62);
    let p_bal_v3 = address!("000000000000000000000000000000000000E613");
    let bal_v3_vault = address!("bA1333333333a1BA1108E8412f11850A5C319bA9");

    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let now_ts: u64 = 1_750_000_000;
    let blk = synthetic_block(30_000_000, 0x66, B256::repeat_byte(0x65), now_ts);
    let bh = blk.hash;

    let mut mock = MockRpcState::default();
    mock.put_block(blk.clone());
    for addr in [p_pendle, p_bal_v2, p_bal_v3, vault_active, vault_paused] {
        mock.code_by_addr.insert(addr, good_code.clone());
    }

    // 1. Pendle market (180 days to maturity, positive yield -> 1 PT < 1 SY!)
    mock.set_call_ok(
        bh,
        p_pendle,
        pendle_ext::readStateCall {
            router: p_pendle_router,
        }
        .abi_encode(),
        pendle_ext::readStateCall::abi_encode_returns(&pendle_ext::MarketState {
            totalPt: I256::try_from(500_000_000_000_000_000_000i128).unwrap(),
            totalSy: I256::try_from(480_000_000_000_000_000_000i128).unwrap(),
            totalLp: I256::try_from(490_000_000_000_000_000_000i128).unwrap(),
            treasury: Address::ZERO,
            scalarRoot: I256::try_from(50_000_000_000_000_000_000i128).unwrap(),
            expiry: U256::from(now_ts + 180 * 86_400),
            lnFeeRateRoot: U256::from(1_000_000_000_000_000u64),
            reserveFeePercent: U256::from(80u64),
            lastLnImpliedRate: U256::from(100_000_000_000_000_000u64), // ~10.5% APY
        }),
    );
    mock.set_call_ok(
        bh,
        sy_tok,
        pendle_abi::exchangeRateCall {}.abi_encode(),
        pendle_abi::exchangeRateCall::abi_encode_returns(&U256::from(
            1_000_000_000_000_000_000u128,
        )),
    );

    // 2. Balancer V2 WeightedPool (NO pool-level getBalances() mocked -> proves Vault path!)
    mock.set_call_ok(
        bh,
        bal_v2_vault,
        balancer_ext::getPoolTokensCall { poolId: bal_v2_pid }.abi_encode(),
        balancer_ext::getPoolTokensCall::abi_encode_returns(&balancer_ext::getPoolTokensReturn {
            tokens: vec![weth, usdc],
            balances: vec![
                U256::from(100_000_000_000_000_000_000u128),
                U256::from(300_000_000_000u128),
            ],
            lastChangeBlock: U256::from(30_000_000u64),
        }),
    );
    mock.set_call_ok(
        bh,
        p_bal_v2,
        balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
        balancer_ext::getNormalizedWeightsCall::abi_encode_returns(&vec![
            U256::from(500_000_000_000_000_000u128),
            U256::from(500_000_000_000_000_000u128),
        ]),
    );
    mock.set_call_ok(
        bh,
        p_bal_v2,
        balancer_ext::getScalingFactorsCall {}.abi_encode(),
        balancer_ext::getScalingFactorsCall::abi_encode_returns(&vec![
            U256::from(1_000_000_000_000_000_000u128),
            U256::from(1_000_000_000_000_000_000_000_000_000_000u128),
        ]),
    );
    mock.set_call_ok(
        bh,
        p_bal_v2,
        balancer_ext::getSwapFeePercentageCall {}.abi_encode(),
        balancer_ext::getSwapFeePercentageCall::abi_encode_returns(&U256::from(
            3_000_000_000_000_000u64,
        )),
    );

    // 3. Balancer V3 WeightedPool (NO pool-level getBalances() mocked -> proves VaultExtension path!)
    mock.set_call_ok(
        bh,
        bal_v3_vault,
        balancer_ext::getHooksConfigCall { pool: p_bal_v3 }.abi_encode(),
        (
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            Address::ZERO,
        )
            .abi_encode(),
    );
    mock.set_call_ok(
        bh,
        bal_v3_vault,
        balancer_ext::getPoolTokenInfoCall { pool: p_bal_v3 }.abi_encode(),
        balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
            &balancer_ext::getPoolTokenInfoReturn {
                tokens: vec![weth, usdc],
                tokenInfo: vec![
                    balancer_ext::TokenInfo {
                        tokenType: 0,
                        rateProvider: Address::ZERO,
                        paysYieldFees: false,
                    },
                    balancer_ext::TokenInfo {
                        tokenType: 0,
                        rateProvider: Address::ZERO,
                        paysYieldFees: false,
                    },
                ],
                balancesRaw: vec![
                    U256::from(80_000_000_000_000_000_000u128),
                    U256::from(240_000_000_000u128),
                ],
                lastBalancesLiveScaled18: vec![
                    U256::from(80_000_000_000_000_000_000u128),
                    U256::from(240_000_000_000_000_000_000_000u128),
                ],
            },
        ),
    );
    mock.set_call_ok(
        bh,
        p_bal_v3,
        balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
        balancer_ext::getNormalizedWeightsCall::abi_encode_returns(&vec![
            U256::from(500_000_000_000_000_000u128),
            U256::from(500_000_000_000_000_000u128),
        ]),
    );
    mock.set_call_ok(
        bh,
        bal_v3_vault,
        balancer_ext::getPoolTokenRatesCall { pool: p_bal_v3 }.abi_encode(),
        balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
            &balancer_ext::getPoolTokenRatesReturn {
                decimalScalingFactors: vec![U256::from(1u64), U256::from(1_000_000_000_000u64)],
                tokenRates: vec![
                    U256::from(1_000_000_000_000_000_000u128),
                    U256::from(1_000_000_000_000_000_000u128),
                ],
            },
        ),
    );
    mock.set_call_ok(
        bh,
        bal_v3_vault,
        balancer_ext::getStaticSwapFeePercentageCall { pool: p_bal_v3 }.abi_encode(),
        balancer_ext::getStaticSwapFeePercentageCall::abi_encode_returns(&U256::from(
            2_000_000_000_000_000u64,
        )),
    );

    // 4 & 5. Standard EIP-4626 Vaults where maxRedeem(address(0)) EXPLICITLY returns 0!
    for v_addr in [vault_active, vault_paused] {
        mock.set_call_ok(
            bh,
            v_addr,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(1_200_000_000u64)),
        );
        mock.set_call_ok(
            bh,
            v_addr,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(1_000_000_000u64)),
        );
        mock.set_call_ok(
            bh,
            v_addr,
            erc4626_abi::maxDepositCall {
                receiver: Address::ZERO,
            }
            .abi_encode(),
            erc4626_abi::maxDepositCall::abi_encode_returns(&U256::from(5_000_000_000u64)),
        );
        // Standard EIP-4626 zero-address behavior: maxRedeem(address(0)) == 0!
        mock.set_call_ok(
            bh,
            v_addr,
            erc4626_abi::maxRedeemCall {
                owner: Address::ZERO,
            }
            .abi_encode(),
            erc4626_abi::maxRedeemCall::abi_encode_returns(&U256::ZERO),
        );
        // Underlying liquid balance held by the vault = 600 USDC -> 500 redeemable shares!
        mock.set_call_ok(
            bh,
            usdc,
            erc20_abi::balanceOfCall { account: v_addr }.abi_encode(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(600_000_000u64)),
        );
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let hdr = SnapshotHeader {
        chain: Chain::Base,
        block_number: blk.number,
        block_hash: bh,
        parent_hash: blk.parent_hash,
        state_root: blk.state_root,
        timestamp: blk.timestamp,
        base_fee_per_gas: blk.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: pt_tok,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 950_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: sy_tok,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: vault_active,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::VaultShare,
            base_price_hint_e18: 1_200_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: vault_paused,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::VaultShare,
            base_price_hint_e18: 1_200_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ];
    let seeds = vec![
        PoolSeed::Pendle {
            market: p_pendle,
            sy: sy_tok,
            pt: pt_tok,
            router: p_pendle_router,
            initial_anchor: 1_000_000_000_000_000_000,
            expected_codehash: None,
        },
        PoolSeed::Balancer {
            address: p_bal_v2,
            vault_binding: BalancerVaultBinding::V2 {
                vault: bal_v2_vault,
                pool_id: bal_v2_pid,
            },
            tokens: vec![weth, usdc],
            expected_codehash: None,
        },
        PoolSeed::Balancer {
            address: p_bal_v3,
            vault_binding: BalancerVaultBinding::V3 {
                vault: bal_v3_vault,
            },
            tokens: vec![weth, usdc],
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault: vault_active,
            asset: usdc,
            share: vault_active,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault: vault_paused,
            asset: usdc,
            share: vault_paused,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::RedemptionsPaused,
            expected_codehash: None,
        },
    ];
    let rep = hydrate_pool_snapshot(
        &client,
        &hdr,
        &HydrationConfig::new(Chain::Base),
        &tokens,
        &seeds,
        None,
    )
    .await
    .unwrap();
    assert_eq!(rep.hydrated_pools, 5);
    let snap = &rep.snapshot;

    let find_tok = |addr: Address| {
        let idx = snap
            .tokens
            .iter()
            .position(|t| t.address.to_address() == addr)
            .unwrap();
        hpm_pool_state::TokenId(u32::try_from(idx).unwrap())
    };
    let weth_id = find_tok(weth);
    let usdc_id = find_tok(usdc);
    let pt_id = find_tok(pt_tok);
    let sy_id = find_tok(sy_tok);
    let active_share_id = find_tok(vault_active);
    let paused_share_id = find_tok(vault_paused);

    // M14: Pendle CSR tokens MUST be [PT, SY], and directional quotes MUST match positive yield!
    let pendle_pid = *snap.pendle.pool_ids.first().unwrap();
    assert_eq!(
        snap.csr.tokens_for_pool(pendle_pid),
        Some(&[pt_id, sy_id][..])
    );
    let ten_e18 = U256::from(10_000_000_000_000_000_000u128);
    let pt_to_sy = quote_pool_swap(snap, pendle_pid, pt_id, sy_id, ten_e18).unwrap();
    let sy_to_pt = quote_pool_swap(snap, pendle_pid, sy_id, pt_id, ten_e18).unwrap();
    assert!(
        pt_to_sy.amount_out < ten_e18 && !pt_to_sy.amount_out.is_zero(),
        "selling discounted PT for SY must output < 10e18 SY, got {}",
        pt_to_sy.amount_out
    );
    assert!(
        sy_to_pt.amount_out > ten_e18,
        "buying discounted PT with SY must output > 10e18 PT, got {}",
        sy_to_pt.amount_out
    );

    // M16: Both Balancer V2 and V3 hydrate via Vault interfaces and quote cleanly!
    let bal_v2_pid_snap = *snap.balancer.pool_ids.first().unwrap();
    let bal_v3_pid_snap = *snap.balancer.pool_ids.get(1).unwrap();
    let one_weth = U256::from(1_000_000_000_000_000_000u128);
    let q_bal2 = quote_pool_swap(snap, bal_v2_pid_snap, weth_id, usdc_id, one_weth).unwrap();
    let q_bal3 = quote_pool_swap(snap, bal_v3_pid_snap, weth_id, usdc_id, one_weth).unwrap();
    assert!(q_bal2.amount_out > U256::from(2_900_000_000u64));
    assert!(q_bal3.amount_out > U256::from(2_900_000_000u64));

    // M17: Active ERC-4626 vault quotes positive redeem even though maxRedeem(address(0)) == 0;
    //      paused vault fails closed with max_redeem == 0!
    let active_v_pid = *snap.erc4626.pool_ids.first().unwrap();
    let paused_v_pid = *snap.erc4626.pool_ids.get(1).unwrap();
    assert_eq!(
        snap.erc4626.max_redeem.first().map(|u| u.to_u256()),
        Some(U256::from(500_000_000u64))
    );
    assert_eq!(
        snap.erc4626.max_redeem.get(1).map(|u| u.to_u256()),
        Some(U256::ZERO)
    );
    let q_redeem_ok = quote_pool_swap(
        snap,
        active_v_pid,
        active_share_id,
        usdc_id,
        U256::from(100_000_000u64),
    )
    .unwrap();
    assert_eq!(q_redeem_ok.amount_out, U256::from(120_000_000u64));
    assert!(
        quote_pool_swap(
            snap,
            paused_v_pid,
            paused_share_id,
            usdc_id,
            U256::from(100_000_000u64),
        )
        .is_err(),
        "redemptions-paused ERC-4626 vault must fail redeem quote"
    );
}

// ============================================================================
// Test 22 (R2-M4 / M11 + Codex P1 #2): Authoritative CLMM Hydrated Word Bounds,
//         Wide-Window Insertion, Full-Burn Tick Clearing (liquidity_gross == 0),
//         and Reversible Reorg Re-Insertion
// ============================================================================

#[tokio::test]
async fn r2_m4_clmm_wide_window_insertion_full_burn_tick_clearing_and_reorg_reinsertion() {
    let weth = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
    let usdc = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    let p_wide = address!("000000000000000000000000000000000000F401");
    let p_hdr_only = address!("000000000000000000000000000000000000F402");
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];

    let b1000 = synthetic_block(1_000, 0x40, B256::repeat_byte(0x3F), 1_795_000_000);
    let b1001 = synthetic_block(1_001, 0x41, b1000.hash, 1_795_000_012);
    let b1002 = synthetic_block(1_002, 0x42, b1001.hash, 1_795_000_024);
    let b1003_a = synthetic_block(1_003, 0x43, b1002.hash, 1_795_000_036);
    let b1003_b = synthetic_block(1_003, 0xB3, b1002.hash, 1_795_000_037);

    let mut mock = MockRpcState::default();
    for blk in [&b1000, &b1001, &b1002, &b1003_a] {
        mock.put_block(blk.clone());
    }
    for addr in [p_wide, p_hdr_only] {
        mock.code_by_addr.insert(addr, good_code.clone());
    }

    let sqrt_p = U256::from(1u128 << 96);
    let base_liq: u128 = 10_000;
    for pool in [p_wide, p_hdr_only] {
        mock.set_call_ok(
            b1000.hash,
            pool,
            uni_v3_abi::slot0Call {}.abi_encode(),
            uni_v3_abi::slot0Call::abi_encode_returns(&uni_v3_abi::slot0Return {
                sqrtPriceX96: Uint::<160, 3>::from(sqrt_p),
                tick: Signed::<24, 1>::ZERO,
                observationIndex: 0,
                observationCardinality: 1,
                observationCardinalityNext: 1,
                feeProtocol: 0,
                unlocked: true,
            }),
        );
        mock.set_call_ok(
            b1000.hash,
            pool,
            univ3_ext::liquidityCall {}.abi_encode(),
            univ3_ext::liquidityCall::abi_encode_returns(&base_liq),
        );
        mock.set_call_ok(
            b1000.hash,
            pool,
            univ3_ext::feeCall {}.abi_encode(),
            univ3_ext::feeCall::abi_encode_returns(&Uint::<24, 1>::from(3_000u32)),
        );
        mock.set_call_ok(
            b1000.hash,
            pool,
            univ3_ext::tickSpacingCall {}.abi_encode(),
            univ3_ext::tickSpacingCall::abi_encode_returns(&Signed::<24, 1>::try_from(60).unwrap()),
        );
    }

    // Wide hydrated window [-3, +3] on `p_wide` with ONLY [-60, +60] initially initialized!
    let mut bm_neg1 = U256::ZERO;
    bm_neg1.set_bit(255, true); // compressed -1 -> tick -60
    let mut bm_0 = U256::ZERO;
    bm_0.set_bit(1, true); // compressed +1 -> tick +60
    for word in -3i16..=3i16 {
        let bits = match word {
            -1 => bm_neg1,
            0 => bm_0,
            _ => U256::ZERO,
        };
        mock.set_call_ok(
            b1000.hash,
            p_wide,
            univ3_ext::tickBitmapCall { wordPosition: word }.abi_encode(),
            univ3_ext::tickBitmapCall::abi_encode_returns(&bits),
        );
    }
    for (t, net) in [(-60i32, 10_000i128), (60i32, -10_000i128)] {
        mock.set_call_ok(
            b1000.hash,
            p_wide,
            univ3_ext::ticksCall {
                tick: Signed::<24, 1>::try_from(t).unwrap(),
            }
            .abi_encode(),
            univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
                liquidityGross: base_liq,
                liquidityNet: net,
                feeGrowthOutside0X128: U256::ZERO,
                feeGrowthOutside1X128: U256::ZERO,
                tickCumulativeOutside: Signed::<56, 1>::ZERO,
                secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
                secondsOutside: 0,
                initialized: true,
            }),
        );
    }

    // Block 1001:
    //   1. Mint L=4_000 on `p_wide` at [30_720, 46_080] (words +2 and +3 -> INSIDE [-3, +3]!).
    //   2. Mint L=1_000 on `p_wide` at [76_800, 92_160] (words +5 and +6 -> OUTSIDE [-3, +3]!).
    //   3. Mint L=2_000 on `p_hdr_only` at [60, 120] (`TickWordCoverage::None` -> MUST NOT fabricate!).
    let mint_in_window = univ3_ext::Mint {
        sender: weth,
        owner: weth,
        tickLower: Signed::<24, 1>::try_from(30_720).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(46_080).unwrap(),
        amount: 4_000,
        amount0: U256::from(1u64),
        amount1: U256::from(1u64),
    }
    .encode_log_data();
    let mint_out_of_window = univ3_ext::Mint {
        sender: weth,
        owner: weth,
        tickLower: Signed::<24, 1>::try_from(76_800).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(92_160).unwrap(),
        amount: 1_000,
        amount0: U256::from(1u64),
        amount1: U256::from(1u64),
    }
    .encode_log_data();
    let mint_hdr_only = univ3_ext::Mint {
        sender: weth,
        owner: weth,
        tickLower: Signed::<24, 1>::try_from(60).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(120).unwrap(),
        amount: 2_000,
        amount0: U256::from(1u64),
        amount1: U256::from(1u64),
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 1_001,
        block_hash: b1001.hash,
        tx_hash: B256::repeat_byte(0xD1),
        tx_index: 0,
        log_index: 0,
        address: p_wide,
        topics: mint_in_window.topics().to_vec(),
        data: mint_in_window.data.to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 1_001,
        block_hash: b1001.hash,
        tx_hash: B256::repeat_byte(0xD2),
        tx_index: 1,
        log_index: 1,
        address: p_wide,
        topics: mint_out_of_window.topics().to_vec(),
        data: mint_out_of_window.data.to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 1_001,
        block_hash: b1001.hash,
        tx_hash: B256::repeat_byte(0xD3),
        tx_index: 2,
        log_index: 2,
        address: p_hdr_only,
        topics: mint_hdr_only.topics().to_vec(),
        data: mint_hdr_only.data.to_vec(),
    });

    // Block 1002: Partial Burn of 1_500 on `p_wide` [30_720, 46_080] (gross 4_000 -> 2_500 > 0).
    let partial_burn = univ3_ext::Burn {
        owner: weth,
        tickLower: Signed::<24, 1>::try_from(30_720).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(46_080).unwrap(),
        amount: 1_500,
        amount0: U256::from(1u64),
        amount1: U256::from(1u64),
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 1_002,
        block_hash: b1002.hash,
        tx_hash: B256::repeat_byte(0xD4),
        tx_index: 0,
        log_index: 0,
        address: p_wide,
        topics: partial_burn.topics().to_vec(),
        data: partial_burn.data.to_vec(),
    });

    // Block 1003_a: Full Burn of remaining 2_500 on `p_wide` [30_720, 46_080] (gross 2_500 -> 0 -> CLEARED!).
    let full_burn = univ3_ext::Burn {
        owner: weth,
        tickLower: Signed::<24, 1>::try_from(30_720).unwrap(),
        tickUpper: Signed::<24, 1>::try_from(46_080).unwrap(),
        amount: 2_500,
        amount0: U256::from(1u64),
        amount1: U256::from(1u64),
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 1_003,
        block_hash: b1003_a.hash,
        tx_hash: B256::repeat_byte(0xD5),
        tx_index: 0,
        log_index: 0,
        address: p_wide,
        topics: full_burn.topics().to_vec(),
        data: full_burn.data.to_vec(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::EthereumMainnet, Arc::clone(&state))
        .await
        .unwrap();
    let hdr = client
        .fetch_snapshot_header(
            Chain::EthereumMainnet,
            alloy_eips::BlockNumberOrTag::Number(1_000),
        )
        .await
        .unwrap();

    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            hub_class: HubTokenClass::Hub,
            base_price_hint_e18: 0,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            hub_class: HubTokenClass::Hub,
            base_price_hint_e18: 0,
        },
    ];
    let seeds = vec![
        PoolSeed::UniV3 {
            address: p_wide,
            token0: weth,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 3,
            expected_codehash: None,
        },
        PoolSeed::UniV3 {
            address: p_hdr_only,
            token0: weth,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 0,
            expected_codehash: None,
        },
    ];

    let rep = hydrate_pool_snapshot(
        &client,
        &hdr,
        &HydrationConfig::new(Chain::EthereumMainnet),
        &tokens,
        &seeds,
        None,
    )
    .await
    .unwrap();
    assert_eq!(rep.hydrated_pools, 2);
    assert_eq!(
        rep.snapshot.uni_v3.hydrated_word_bounds,
        vec![TickWordCoverage::inclusive(-3, 3), TickWordCoverage::None]
    );

    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    let _ = store
        .publish_snapshot(
            Chain::EthereumMainnet,
            PoolSnapshot::clone(rep.snapshot.as_ref()),
        )
        .unwrap();
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());

    // Sync block 1001: wide-window [30_720, 46_080] inserted; out-of-window & HeaderOnly ignored!
    let r1 = engine
        .sync_to_block(Chain::EthereumMainnet, 1_001)
        .await
        .unwrap();
    let r0_range = *r1.snapshot.uni_v3.tick_page_range.first().unwrap();
    let (t1, net1, gross1) = r1.snapshot.uni_v3.ticks.page_with_gross(r0_range).unwrap();
    assert_eq!(t1, &[-60, 60, 30_720, 46_080]);
    assert_eq!(net1, &[10_000, -10_000, 4_000, -4_000]);
    assert_eq!(gross1, &[10_000, 10_000, 4_000, 4_000]);
    let hdr_only_range = *r1.snapshot.uni_v3.tick_page_range.get(1).unwrap();
    assert_eq!(hdr_only_range.len, 0);

    // Sync block 1002: partial burn shrinks gross & net to 2_500 while keeping ticks initialized.
    let r2 = engine
        .sync_to_block(Chain::EthereumMainnet, 1_002)
        .await
        .unwrap();
    let r0_range_2 = *r2.snapshot.uni_v3.tick_page_range.first().unwrap();
    let (t2, net2, gross2) = r2
        .snapshot
        .uni_v3
        .ticks
        .page_with_gross(r0_range_2)
        .unwrap();
    assert_eq!(t2, &[-60, 60, 30_720, 46_080]);
    assert_eq!(net2, &[10_000, -10_000, 2_500, -2_500]);
    assert_eq!(gross2, &[10_000, 10_000, 2_500, 2_500]);

    // Sync block 1003_a: full burn drops liquidity_gross to 0 -> BOTH ticks REMOVED cleanly!
    let r3 = engine
        .sync_to_block(Chain::EthereumMainnet, 1_003)
        .await
        .unwrap();
    let r0_range_3 = *r3.snapshot.uni_v3.tick_page_range.first().unwrap();
    let (t3, net3, gross3) = r3
        .snapshot
        .uni_v3
        .ticks
        .page_with_gross(r0_range_3)
        .unwrap();
    assert_eq!(
        t3,
        &[-60, 60],
        "cleared ticks must be removed from TickPageStore"
    );
    assert_eq!(net3, &[10_000, -10_000]);
    assert_eq!(gross3, &[10_000, 10_000]);
    r3.snapshot.validate_invariants().unwrap();

    // Reorg block 1003_a -> 1003_b (no burn): cleared ticks MUST be RE-INSERTED symmetrically!
    {
        let mut w = state.write();
        w.put_block(b1003_b.clone());
        w.logs.retain(|l| l.block_number < 1_003);
    }
    let r3_b = engine
        .sync_to_block(Chain::EthereumMainnet, 1_003)
        .await
        .unwrap();
    let rb = r3_b
        .reorg_recovery
        .expect("block 1003 reorg must trigger unwind");
    assert_eq!(rb.common_ancestor_block, 1_002);
    let r0_range_b = *r3_b.snapshot.uni_v3.tick_page_range.first().unwrap();
    let (ticks_rb, nets_rb, grosses_rb) = r3_b
        .snapshot
        .uni_v3
        .ticks
        .page_with_gross(r0_range_b)
        .unwrap();
    assert_eq!(ticks_rb, &[-60, 60, 30_720, 46_080]);
    assert_eq!(nets_rb, &[10_000, -10_000, 2_500, -2_500]);
    assert_eq!(grosses_rb, &[10_000, 10_000, 2_500, 2_500]);
    r3_b.snapshot.validate_invariants().unwrap();
}

// ============================================================================
// Test 23 (R2-M5 / M10 + M14 + M16 + M17): Fail-Closed Balancer V3/V2 Rate Reads,
//         ERC-4626 Failed Balance -> Zero Liquidity, and Pendle reserveFeePercent
//         Hydration + Delta Refresh + Reorg Rollback
// ============================================================================

#[tokio::test]
async fn r2_m5_balancer_v3_failed_rates_erc4626_failed_balance_and_pendle_reserve_fee_percent() {
    let weth = address!("4200000000000000000000000000000000000006");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let pt_tok = address!("000000000000000000000000000000000000F501");
    let sy_tok = address!("000000000000000000000000000000000000F502");
    let p_pendle = address!("000000000000000000000000000000000000F510");
    let p_pendle_router = address!("000000000000000000000000000000000000F511");
    let p_bal_v3_bad = address!("000000000000000000000000000000000000F512");
    let p_bal_v3_live = address!("000000000000000000000000000000000000F513");
    let p_bal_v2_rate = address!("000000000000000000000000000000000000F514");
    let bal_v2_vault = address!("BA12222222228d8Ba445958a75a0704d566BF2C8");
    let bal_v2_pid = B256::repeat_byte(0x72);
    let bal_v3_vault = address!("bA1333333333a1BA1108E8412f11850A5C319bA9");
    let vault_bad_bal = address!("000000000000000000000000000000000000F520");
    let vault_flaky_bal = address!("000000000000000000000000000000000000F521");
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];

    let now_ts: u64 = 1_760_000_000;
    let b1000 = synthetic_block(1_000, 0x50, B256::repeat_byte(0x4F), now_ts);
    let b1001_a = synthetic_block(1_001, 0x51, b1000.hash, now_ts + 12);
    let b1001_b = synthetic_block(1_001, 0xE1, b1000.hash, now_ts + 13);

    let mut mock = MockRpcState::default();
    mock.put_block(b1000.clone());
    mock.put_block(b1001_a.clone());
    for addr in [
        p_pendle,
        p_bal_v3_bad,
        p_bal_v3_live,
        p_bal_v2_rate,
        vault_bad_bal,
        vault_flaky_bal,
    ] {
        mock.code_by_addr.insert(addr, good_code.clone());
    }

    // 1. Balancer V3 whose `getPoolTokenRates` reverts at hydration -> MUST be evicted (NOT decimal fallback)!
    mock.set_call_ok(
        b1000.hash,
        bal_v3_vault,
        balancer_ext::getHooksConfigCall { pool: p_bal_v3_bad }.abi_encode(),
        (
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            Address::ZERO,
        )
            .abi_encode(),
    );
    mock.set_call_ok(
        b1000.hash,
        bal_v3_vault,
        balancer_ext::getPoolTokenInfoCall { pool: p_bal_v3_bad }.abi_encode(),
        balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
            &balancer_ext::getPoolTokenInfoReturn {
                tokens: vec![weth, usdc],
                tokenInfo: vec![
                    balancer_ext::TokenInfo {
                        tokenType: 1,
                        rateProvider: p_pendle_router,
                        paysYieldFees: true,
                    },
                    balancer_ext::TokenInfo {
                        tokenType: 0,
                        rateProvider: Address::ZERO,
                        paysYieldFees: false,
                    },
                ],
                balancesRaw: vec![U256::from(100u64), U256::from(100u64)],
                lastBalancesLiveScaled18: vec![U256::from(100u64), U256::from(100u64)],
            },
        ),
    );
    mock.set_call_ok(
        b1000.hash,
        p_bal_v3_bad,
        balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
        balancer_ext::getNormalizedWeightsCall::abi_encode_returns(&vec![
            U256::from(500_000_000_000_000_000u128),
            U256::from(500_000_000_000_000_000u128),
        ]),
    );
    mock.set_call_revert(
        b1000.hash,
        bal_v3_vault,
        balancer_ext::getPoolTokenRatesCall { pool: p_bal_v3_bad }.abi_encode(),
    );
    mock.set_call_ok(
        b1000.hash,
        bal_v3_vault,
        balancer_ext::getStaticSwapFeePercentageCall { pool: p_bal_v3_bad }.abi_encode(),
        balancer_ext::getStaticSwapFeePercentageCall::abi_encode_returns(&U256::from(
            1_000_000_000_000_000u64,
        )),
    );

    // 2. ERC-4626 vault whose `usdc.balanceOf(vault)` reverts at hydration AND block 1001_a -> max_redeem == ZERO!
    for bh in [b1000.hash, b1001_a.hash] {
        mock.set_call_ok(
            bh,
            vault_bad_bal,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(10_000u64)),
        );
        mock.set_call_ok(
            bh,
            vault_bad_bal,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(10_000u64)),
        );
        mock.set_call_revert(
            bh,
            usdc,
            erc20_abi::balanceOfCall {
                account: vault_bad_bal,
            }
            .abi_encode(),
        );
    }

    // 3. ERC-4626 vault valid at block 1000 (`balanceOf = 6_000`), malformed bytes at block 1001_a!
    for (bh, assets) in [(b1000.hash, 8_000u64), (b1001_a.hash, 8_500u64)] {
        mock.set_call_ok(
            bh,
            vault_flaky_bal,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(assets)),
        );
        mock.set_call_ok(
            bh,
            vault_flaky_bal,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(8_000u64)),
        );
    }
    mock.set_call_ok(
        b1000.hash,
        usdc,
        erc20_abi::balanceOfCall {
            account: vault_flaky_bal,
        }
        .abi_encode(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(6_000u64)),
    );
    mock.set_call_ok(
        b1001_a.hash,
        usdc,
        erc20_abi::balanceOfCall {
            account: vault_flaky_bal,
        }
        .abi_encode(),
        vec![0xDE, 0xAD], // malformed return bytes -> MUST fail closed to ZERO!
    );

    // 4. Pendle market with `reserveFeePercent = 25` at block 1000, `50` at block 1001_a!
    for (bh, reserve_fee) in [(b1000.hash, 25u64), (b1001_a.hash, 50u64)] {
        mock.set_call_ok(
            bh,
            p_pendle,
            pendle_ext::readStateCall {
                router: p_pendle_router,
            }
            .abi_encode(),
            pendle_ext::readStateCall::abi_encode_returns(&pendle_ext::MarketState {
                totalPt: I256::try_from(500_000_000_000_000_000_000i128).unwrap(),
                totalSy: I256::try_from(480_000_000_000_000_000_000i128).unwrap(),
                totalLp: I256::try_from(490_000_000_000_000_000_000i128).unwrap(),
                treasury: Address::ZERO,
                scalarRoot: I256::try_from(50_000_000_000_000_000_000i128).unwrap(),
                expiry: U256::from(now_ts + 180 * 86_400),
                lnFeeRateRoot: U256::from(1_000_000_000_000_000u64),
                reserveFeePercent: U256::from(reserve_fee),
                lastLnImpliedRate: U256::from(80_000_000_000_000_000u64),
            }),
        );
        mock.set_call_ok(
            bh,
            sy_tok,
            pendle_abi::exchangeRateCall {}.abi_encode(),
            pendle_abi::exchangeRateCall::abi_encode_returns(&U256::from(
                1_000_000_000_000_000_000u128,
            )),
        );
    }

    // 5. Live Balancer V3 pool (valid at 1000, `getPoolTokenRates` reverts at 1001_a) AND
    //    rate-bearing Balancer V2 pool (non-decimal scaling `1.05e18` at 1000, reverts at 1001_a).
    for bh in [b1000.hash, b1001_a.hash] {
        mock.set_call_ok(
            bh,
            bal_v3_vault,
            balancer_ext::getHooksConfigCall {
                pool: p_bal_v3_live,
            }
            .abi_encode(),
            (
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                Address::ZERO,
            )
                .abi_encode(),
        );
        mock.set_call_ok(
            bh,
            bal_v3_vault,
            balancer_ext::getPoolTokenInfoCall {
                pool: p_bal_v3_live,
            }
            .abi_encode(),
            balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
                &balancer_ext::getPoolTokenInfoReturn {
                    tokens: vec![weth, usdc],
                    tokenInfo: vec![
                        balancer_ext::TokenInfo {
                            tokenType: 1,
                            rateProvider: p_pendle_router,
                            paysYieldFees: true,
                        },
                        balancer_ext::TokenInfo {
                            tokenType: 0,
                            rateProvider: Address::ZERO,
                            paysYieldFees: false,
                        },
                    ],
                    balancesRaw: vec![
                        U256::from(50_000_000_000_000_000_000u128),
                        U256::from(150_000_000_000u128),
                    ],
                    lastBalancesLiveScaled18: vec![
                        U256::from(54_000_000_000_000_000_000u128),
                        U256::from(150_000_000_000_000_000_000_000u128),
                    ],
                },
            ),
        );
        mock.set_call_ok(
            bh,
            p_bal_v3_live,
            balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
            balancer_ext::getNormalizedWeightsCall::abi_encode_returns(&vec![
                U256::from(500_000_000_000_000_000u128),
                U256::from(500_000_000_000_000_000u128),
            ]),
        );
        mock.set_call_ok(
            bh,
            bal_v3_vault,
            balancer_ext::getStaticSwapFeePercentageCall {
                pool: p_bal_v3_live,
            }
            .abi_encode(),
            balancer_ext::getStaticSwapFeePercentageCall::abi_encode_returns(&U256::from(
                2_000_000_000_000_000u64,
            )),
        );
        mock.set_call_ok(
            bh,
            bal_v2_vault,
            balancer_ext::getPoolTokensCall { poolId: bal_v2_pid }.abi_encode(),
            balancer_ext::getPoolTokensCall::abi_encode_returns(
                &balancer_ext::getPoolTokensReturn {
                    tokens: vec![weth, usdc],
                    balances: vec![
                        U256::from(50_000_000_000_000_000_000u128),
                        U256::from(150_000_000_000u128),
                    ],
                    lastChangeBlock: U256::from(1_000u64),
                },
            ),
        );
        mock.set_call_ok(
            bh,
            p_bal_v2_rate,
            balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
            balancer_ext::getNormalizedWeightsCall::abi_encode_returns(&vec![
                U256::from(500_000_000_000_000_000u128),
                U256::from(500_000_000_000_000_000u128),
            ]),
        );
        mock.set_call_ok(
            bh,
            p_bal_v2_rate,
            balancer_ext::getSwapFeePercentageCall {}.abi_encode(),
            balancer_ext::getSwapFeePercentageCall::abi_encode_returns(&U256::from(
                3_000_000_000_000_000u64,
            )),
        );
    }
    mock.set_call_ok(
        b1000.hash,
        bal_v3_vault,
        balancer_ext::getPoolTokenRatesCall {
            pool: p_bal_v3_live,
        }
        .abi_encode(),
        balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
            &balancer_ext::getPoolTokenRatesReturn {
                decimalScalingFactors: vec![U256::from(1u64), U256::from(1_000_000_000_000u64)],
                tokenRates: vec![
                    U256::from(1_080_000_000_000_000_000u128),
                    U256::from(1_000_000_000_000_000_000u128),
                ],
            },
        ),
    );
    mock.set_call_revert(
        b1001_a.hash,
        bal_v3_vault,
        balancer_ext::getPoolTokenRatesCall {
            pool: p_bal_v3_live,
        }
        .abi_encode(),
    );
    mock.set_call_ok(
        b1000.hash,
        p_bal_v2_rate,
        balancer_ext::getScalingFactorsCall {}.abi_encode(),
        balancer_ext::getScalingFactorsCall::abi_encode_returns(&vec![
            U256::from(1_050_000_000_000_000_000u128), // non-decimal rate on 18-dec WETH!
            U256::from(1_000_000_000_000_000_000_000_000_000_000u128),
        ]),
    );
    mock.set_call_revert(
        b1001_a.hash,
        p_bal_v2_rate,
        balancer_ext::getScalingFactorsCall {}.abi_encode(),
    );

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let hdr = client
        .fetch_snapshot_header(Chain::Base, alloy_eips::BlockNumberOrTag::Number(1_000))
        .await
        .unwrap();

    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            hub_class: HubTokenClass::Hub,
            base_price_hint_e18: 0,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            hub_class: HubTokenClass::Hub,
            base_price_hint_e18: 0,
        },
        TokenSeed {
            address: pt_tok,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            hub_class: HubTokenClass::Standard,
            base_price_hint_e18: 0,
        },
        TokenSeed {
            address: sy_tok,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            hub_class: HubTokenClass::Standard,
            base_price_hint_e18: 0,
        },
        TokenSeed {
            address: vault_bad_bal,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            hub_class: HubTokenClass::Standard,
            base_price_hint_e18: 0,
        },
        TokenSeed {
            address: vault_flaky_bal,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            hub_class: HubTokenClass::Standard,
            base_price_hint_e18: 0,
        },
    ];

    // Part 1: Hydrate bad Balancer V3 + bad-balance ERC-4626 + flaky ERC-4626 + Pendle!
    let seeds_main = vec![
        PoolSeed::Balancer {
            address: p_bal_v3_bad,
            vault_binding: BalancerVaultBinding::V3 {
                vault: bal_v3_vault,
            },
            tokens: vec![weth, usdc],
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault: vault_bad_bal,
            asset: usdc,
            share: vault_bad_bal,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault: vault_flaky_bal,
            asset: usdc,
            share: vault_flaky_bal,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
        PoolSeed::Pendle {
            market: p_pendle,
            sy: sy_tok,
            pt: pt_tok,
            router: p_pendle_router,
            initial_anchor: 1_000_000_000_000_000_000,
            expected_codehash: None,
        },
    ];
    let rep_main = hydrate_pool_snapshot(
        &client,
        &hdr,
        &HydrationConfig::new(Chain::Base),
        &tokens,
        &seeds_main,
        None,
    )
    .await
    .unwrap();
    // Balancer V3 with reverted `getPoolTokenRates` MUST be rejected (never decimal fallback)!
    assert!(
        rep_main
            .rejected_pools
            .iter()
            .any(|r| r.address == p_bal_v3_bad),
        "Balancer V3 with failed getPoolTokenRates must be evicted into rejected_pools"
    );
    assert_eq!(rep_main.hydrated_pools, 3);
    // ERC-4626 with reverted `balanceOf(vault)` MUST have max_redeem == ZERO (never totalAssets)!
    assert_eq!(
        rep_main
            .snapshot
            .erc4626
            .max_redeem
            .first()
            .map(|u| u.to_u256()),
        Some(U256::ZERO)
    );
    assert_eq!(
        rep_main
            .snapshot
            .erc4626
            .max_redeem
            .get(1)
            .map(|u| u.to_u256()),
        Some(U256::from(6_000u64))
    );
    // Pendle carries pinned `reserveFeePercent == 25`!
    assert_eq!(rep_main.snapshot.pendle.reserve_fee_percent, vec![25u8]);

    // Delta sync block 1001_a: flaky vault returns malformed bytes -> ZERO; Pendle fee updates 25 -> 50;
    // then reorg 1001_a -> 1001_b restores flaky vault to 6_000 and Pendle reserve_fee_percent to 25!
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    store
        .register_refresh_metadata_from_seeds(Chain::Base, &seeds_main)
        .unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(rep_main.snapshot.as_ref()))
        .unwrap();
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let synced = engine.sync_to_block(Chain::Base, 1_001).await.unwrap();
    assert_eq!(
        synced
            .snapshot
            .erc4626
            .max_redeem
            .get(1)
            .map(|u| u.to_u256()),
        Some(U256::ZERO),
        "malformed ERC-4626 balanceOf(vault) on delta refresh must fail closed to ZERO"
    );
    assert_eq!(synced.snapshot.pendle.reserve_fee_percent, vec![50u8]);

    {
        let mut w = state.write();
        w.put_block(b1001_b);
    }
    let rewound = engine.sync_to_block(Chain::Base, 1_000).await.unwrap();
    assert_eq!(rewound.reorg_recovery.unwrap().common_ancestor_block, 1_000);
    assert_eq!(
        rewound
            .snapshot
            .erc4626
            .max_redeem
            .get(1)
            .map(|u| u.to_u256()),
        Some(U256::from(6_000u64))
    );
    assert_eq!(rewound.snapshot.pendle.reserve_fee_percent, vec![25u8]);

    // Restore block 1001_a to test Balancer V3 & rate-bearing V2 fail-closed delta refresh!
    {
        let mut w = state.write();
        w.put_block(b1001_a.clone());
    }

    // Part 2: Balancer V3 hydrated with live rates fails closed on block 1001 `getPoolTokenRates` revert!
    let seeds_v3 = [PoolSeed::Balancer {
        address: p_bal_v3_live,
        vault_binding: BalancerVaultBinding::V3 {
            vault: bal_v3_vault,
        },
        tokens: vec![weth, usdc],
        expected_codehash: None,
    }];
    let rep_v3 = hydrate_pool_snapshot(
        &client,
        &hdr,
        &HydrationConfig::new(Chain::Base),
        &tokens,
        &seeds_v3,
        None,
    )
    .await
    .unwrap();
    assert_eq!(rep_v3.hydrated_pools, 1);
    let tmp_v3 = TempDir::new().unwrap();
    let store_v3 = IndexerStore::open(tmp_v3.path()).unwrap();
    store_v3
        .register_refresh_metadata_from_seeds(Chain::Base, &seeds_v3)
        .unwrap();
    let _ = store_v3
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(rep_v3.snapshot.as_ref()))
        .unwrap();
    let eng_v3 = DeltaSyncEngine::new(&client, &store_v3, DeltaSyncConfig::default());
    assert!(
        eng_v3.sync_to_block(Chain::Base, 1_001).await.is_err(),
        "Balancer V3 delta refresh must fail closed when getPoolTokenRates reverts"
    );

    // Part 3: Rate-bearing Balancer V2 fails closed on block 1001 `getScalingFactors` revert!
    let seeds_v2 = [PoolSeed::Balancer {
        address: p_bal_v2_rate,
        vault_binding: BalancerVaultBinding::V2 {
            vault: bal_v2_vault,
            pool_id: bal_v2_pid,
        },
        tokens: vec![weth, usdc],
        expected_codehash: None,
    }];
    let rep_v2 = hydrate_pool_snapshot(
        &client,
        &hdr,
        &HydrationConfig::new(Chain::Base),
        &tokens,
        &seeds_v2,
        None,
    )
    .await
    .unwrap();
    assert_eq!(rep_v2.hydrated_pools, 1);
    let tmp_v2 = TempDir::new().unwrap();
    let store_v2 = IndexerStore::open(tmp_v2.path()).unwrap();
    store_v2
        .register_refresh_metadata_from_seeds(Chain::Base, &seeds_v2)
        .unwrap();
    let _ = store_v2
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(rep_v2.snapshot.as_ref()))
        .unwrap();
    let eng_v2 = DeltaSyncEngine::new(&client, &store_v2, DeltaSyncConfig::default());
    assert!(
        eng_v2.sync_to_block(Chain::Base, 1_001).await.is_err(),
        "rate-bearing Balancer V2 delta refresh must fail closed when getScalingFactors reverts"
    );

    // Part 4 (`R3-M5`): Balancer V2 whose initial `getScalingFactors` equals pure `1.0` decimal
    // scaling `[1e18, 1e30]` (e.g. a rate-provider pool initialized at 1.0!) MUST ALSO fail closed
    // when `getScalingFactors` reverts on delta refresh — ZERO `1.0` numeric-scale inference!
    let p_bal_v2_unit = address!("000000000000000000000000000000000000F515");
    let bal_v2_unit_pid = B256::repeat_byte(0x73);
    {
        let mut w = state.write();
        w.code_by_addr.insert(p_bal_v2_unit, good_code);
        for bh in [b1000.hash, b1001_a.hash] {
            w.set_call_ok(
                bh,
                bal_v2_vault,
                balancer_ext::getPoolTokensCall {
                    poolId: bal_v2_unit_pid,
                }
                .abi_encode(),
                balancer_ext::getPoolTokensCall::abi_encode_returns(
                    &balancer_ext::getPoolTokensReturn {
                        tokens: vec![weth, usdc],
                        balances: vec![
                            U256::from(50_000_000_000_000_000_000u128),
                            U256::from(150_000_000_000u128),
                        ],
                        lastChangeBlock: U256::from(1_000u64),
                    },
                ),
            );
            w.set_call_ok(
                bh,
                p_bal_v2_unit,
                balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
                balancer_ext::getNormalizedWeightsCall::abi_encode_returns(&vec![
                    U256::from(500_000_000_000_000_000u128),
                    U256::from(500_000_000_000_000_000u128),
                ]),
            );
            w.set_call_ok(
                bh,
                p_bal_v2_unit,
                balancer_ext::getSwapFeePercentageCall {}.abi_encode(),
                balancer_ext::getSwapFeePercentageCall::abi_encode_returns(&U256::from(
                    3_000_000_000_000_000u64,
                )),
            );
        }
        w.set_call_ok(
            b1000.hash,
            p_bal_v2_unit,
            balancer_ext::getScalingFactorsCall {}.abi_encode(),
            balancer_ext::getScalingFactorsCall::abi_encode_returns(&vec![
                U256::from(1_000_000_000_000_000_000u128),
                U256::from(1_000_000_000_000_000_000_000_000_000_000u128),
            ]),
        );
        w.set_call_revert(
            b1001_a.hash,
            p_bal_v2_unit,
            balancer_ext::getScalingFactorsCall {}.abi_encode(),
        );
    }
    let seeds_v2_unit = [PoolSeed::Balancer {
        address: p_bal_v2_unit,
        vault_binding: BalancerVaultBinding::V2 {
            vault: bal_v2_vault,
            pool_id: bal_v2_unit_pid,
        },
        tokens: vec![weth, usdc],
        expected_codehash: None,
    }];
    let rep_v2_unit = hydrate_pool_snapshot(
        &client,
        &hdr,
        &HydrationConfig::new(Chain::Base),
        &tokens,
        &seeds_v2_unit,
        None,
    )
    .await
    .unwrap();
    assert_eq!(rep_v2_unit.hydrated_pools, 1);
    let tmp_v2_unit = TempDir::new().unwrap();
    let store_v2_unit = IndexerStore::open(tmp_v2_unit.path()).unwrap();
    store_v2_unit
        .register_refresh_metadata_from_seeds(Chain::Base, &seeds_v2_unit)
        .unwrap();
    let _ = store_v2_unit
        .publish_snapshot(
            Chain::Base,
            PoolSnapshot::clone(rep_v2_unit.snapshot.as_ref()),
        )
        .unwrap();
    let eng_v2_unit = DeltaSyncEngine::new(&client, &store_v2_unit, DeltaSyncConfig::default());
    assert!(
        eng_v2_unit.sync_to_block(Chain::Base, 1_001).await.is_err(),
        "Balancer V2 pool at 1.0 scaling must STILL fail closed when getScalingFactors reverts"
    );
}

// ============================================================================
// Test 24 (R2-M6 / M12 + M13): Mid-Checkpoint Reorg Restarts Whole Branch
//         Atomically AND Exact 1:1 Leg Matching Preserves External Transfers
//         Sharing Batch / Vault / NFT / Swap Transactions
// ============================================================================

#[tokio::test]
async fn r2_m6_history_mid_checkpoint_reorg_restarts_whole_branch_and_exact_leg_matching() {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("9999999999999999999999999999999999993333");
    let external_funder = address!("9999999999999999999999999999999999998888");
    let alice = address!("999999999999999999999999999999999999AAA1");
    let bob = address!("999999999999999999999999999999999999BBB2");
    let dex = address!("999999999999999999999999999999999999DDD3");
    let vault = address!("000000000000000000000000000000000000F601");
    let nfpm = address!("000000000000000000000000000000000000F602");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let dai = address!("50c5725949A6F0c72E6C4a641F24049A917DB0Cb");
    let weth_base = address!("4200000000000000000000000000000000000006");
    let base_asset = AssetId::erc20(Chain::Base, usdc);

    let wallet_t = B256::left_padding_from(wallet.as_slice());
    let funder_t = B256::left_padding_from(external_funder.as_slice());
    let alice_t = B256::left_padding_from(alice.as_slice());
    let bob_t = B256::left_padding_from(bob.as_slice());
    let dex_t = B256::left_padding_from(dex.as_slice());
    let vault_t = B256::left_padding_from(vault.as_slice());

    // ---- Part A: Mid-checkpoint reorg during cached CP2 verification MUST restart whole branch! ----
    let base_ts: u64 = 1_800_000_000;
    let mut mock_a = MockRpcState::default();
    let mut prev = B256::ZERO;
    let mut hashes_a = BTreeMap::new();
    for b in 100u64..=210u64 {
        let h = keccak256((b + 500_000).to_be_bytes());
        hashes_a.insert(b, h);
        mock_a.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 510_000).to_be_bytes()),
            timestamp: base_ts + (b - 100) * 60,
            base_fee: 1_000_000,
        });
        prev = h;
    }
    let h100 = *hashes_a.get(&100).unwrap();
    let h150_a = *hashes_a.get(&150).unwrap();
    let h200_a = *hashes_a.get(&200).unwrap();
    let bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();

    for (bh, usdc_bal) in [(h100, 0u64), (h200_a, 1_000_000_000u64)] {
        mock_a.set_call_ok(
            bh,
            weth_base,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        mock_a.set_call_ok(
            bh,
            usdc,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(usdc_bal)),
        );
    }
    mock_a.logs.push(MockLogEntry {
        block_number: 150,
        block_hash: h150_a,
        tx_hash: B256::repeat_byte(0xA1),
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, funder_t, wallet_t],
        data: U256::from(1_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });

    // Build Fork B blocks 150..=210 (different transfer +4,500 USDC at block 150, 4,500 USDC at block 200).
    let mut prev_b = *hashes_a.get(&149).unwrap();
    let mut repl_blocks = Vec::new();
    let mut h150_b = B256::ZERO;
    let mut h200_b = B256::ZERO;
    for b in 150u64..=210u64 {
        let hb = keccak256((b + 950_000).to_be_bytes());
        if b == 150 {
            h150_b = hb;
        }
        if b == 200 {
            h200_b = hb;
        }
        repl_blocks.push(MockBlock {
            number: b,
            hash: hb,
            parent_hash: prev_b,
            state_root: keccak256((b + 960_000).to_be_bytes()),
            timestamp: base_ts + (b - 100) * 60,
            base_fee: 1_000_000,
        });
        prev_b = hb;
    }
    mock_a.set_call_ok(
        h200_b,
        weth_base,
        bal_call.clone(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
    );
    mock_a.set_call_ok(
        h200_b,
        usdc,
        bal_call.clone(),
        erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(4_500_000_000u64)),
    );
    let repl_logs = vec![MockLogEntry {
        block_number: 150,
        block_hash: h150_b,
        tx_hash: B256::repeat_byte(0xB1),
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, funder_t, wallet_t],
        data: U256::from(4_500_000_000u64).to_be_bytes::<32>().to_vec(),
    }];

    let state_a = Arc::new(RwLock::new(mock_a));
    let client_a = spawn_mock_erpc(Chain::Base, Arc::clone(&state_a))
        .await
        .unwrap();
    let tmp_a = TempDir::new().unwrap();
    let store_a = IndexerStore::open(tmp_a.path()).unwrap();

    let mut pricing_a = HistoricalPricingTable::default();
    let usdc_one = AssetBasePrice::from_base_units_per_token(6, U256::from(1_000_000u64)).unwrap();
    pricing_a
        .default_by_token
        .insert(usdc, Known::Known(usdc_one));

    let mut req_a = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 100 * 60,
        CheckpointCadence::CustomIntervalSecs(100 * 60),
        100..=210,
        base_asset,
    );
    req_a.protocols = vec![ProtocolId::Weth];
    req_a.extra_tokens = vec![usdc];
    req_a.pricing = pricing_a;

    // Run 1 on Fork A populates redb cache for blocks 100 & 200.
    let rep1 = reconstruct_wallet_history(&client_a, &registry, &store_a, &req_a)
        .await
        .unwrap();
    assert_eq!(rep1.checkpoints.get(1).unwrap().block_ref.hash, h200_a);
    assert_eq!(
        rep1.all_cashflows.first().unwrap().amount_raw,
        U256::from(1_000_000_000u64)
    );

    // Arm one-shot mid-checkpoint reorg trigger: fires RIGHT when Step 3 verifies cached CP2 (200)
    // AFTER Run 2's eth_getLogs scan on Fork A has ALREADY finished!
    let logs_after_run1 = state_a.read().log_calls.load(Ordering::SeqCst);
    state_a.write().mid_history_reorg = Some(MidHistoryReorgTrigger {
        min_log_calls: logs_after_run1 + 1,
        target_block: 200,
        trigger_on_match_num: 2, // #1 = post-scan canonicality check; #2 = mid-checkpoint CP2 check!
        matches_seen: 0,
        replacement_blocks: repl_blocks,
        replacement_logs_from_block: 150,
        replacement_logs: repl_logs,
        fired: false,
    });

    let rep2 = reconstruct_wallet_history(&client_a, &registry, &store_a, &req_a)
        .await
        .unwrap();
    assert!(
        state_a
            .read()
            .mid_history_reorg
            .as_ref()
            .is_some_and(|t| t.fired),
        "mid-checkpoint reorg trigger must have fired during Step 3"
    );
    let cp200_rep2 = rep2.checkpoints.get(1).unwrap();
    assert_eq!(cp200_rep2.block_ref.hash, h200_b);
    assert_eq!(
        cp200_rep2.total_mark_base,
        Known::Known(U256::from(4_500_000_000u64))
    );
    assert_eq!(
        rep2.all_cashflows.len(),
        1,
        "must return ONLY Fork B cashflow after branch-atomic restart"
    );
    assert_eq!(
        rep2.all_cashflows.first().unwrap().amount_raw,
        U256::from(4_500_000_000u64),
        "must NEVER pair Fork B checkpoint with Fork A's orphaned 1,000 USDC cashflow!"
    );

    // ---- Part B: Exact 1:1 leg-level matching preserves external transfers in batch/NFT/swap txs! ----
    let mut mock_b = MockRpcState::default();
    let mut prev2 = B256::ZERO;
    let mut h_map = BTreeMap::new();
    for b in 100u64..=120u64 {
        let h = keccak256((b + 600_000).to_be_bytes());
        h_map.insert(b, h);
        mock_b.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev2,
            state_root: keccak256((b + 610_000).to_be_bytes()),
            timestamp: base_ts + (b - 100) * 60,
            base_fee: 1_000_000,
        });
        prev2 = h;
    }
    let part_b_100 = *h_map.get(&100).unwrap();
    let part_b_105 = *h_map.get(&105).unwrap();
    let part_b_106 = *h_map.get(&106).unwrap();
    let part_b_107 = *h_map.get(&107).unwrap();
    let part_b_108 = *h_map.get(&108).unwrap();
    let part_b_109 = *h_map.get(&109).unwrap();
    let part_b_110 = *h_map.get(&110).unwrap();

    // Tx 1 (block 105): Batch tx combining ERC-4626 Deposit (1,000 USDC -> 500e18 shares) AND a
    // genuine external +2,500 USDC inflow from `external_funder`!
    let tx_batch = B256::repeat_byte(0xC1);
    let share_amt = U256::from(500_000_000_000_000_000_000u128);
    mock_b.logs.push(MockLogEntry {
        block_number: 105,
        block_hash: part_b_105,
        tx_hash: tx_batch,
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, vault_t],
        data: U256::from(1_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock_b.logs.push(MockLogEntry {
        block_number: 105,
        block_hash: part_b_105,
        tx_hash: tx_batch,
        tx_index: 0,
        log_index: 1,
        address: vault,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, wallet_t],
        data: share_amt.to_be_bytes::<32>().to_vec(),
    });
    let dep_ev = erc4626_abi::Deposit {
        sender: wallet,
        owner: wallet,
        assets: U256::from(1_000_000_000u64),
        shares: share_amt,
    };
    mock_b.logs.push(MockLogEntry {
        block_number: 105,
        block_hash: part_b_105,
        tx_hash: tx_batch,
        tx_index: 0,
        log_index: 2,
        address: vault,
        topics: vec![erc4626_abi::Deposit::SIGNATURE_HASH, wallet_t, wallet_t],
        data: dep_ev.encode_data(),
    });
    mock_b.logs.push(MockLogEntry {
        block_number: 105,
        block_hash: part_b_105,
        tx_hash: tx_batch,
        tx_index: 0,
        log_index: 3,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, funder_t, wallet_t],
        data: U256::from(2_500_000_000u64).to_be_bytes::<32>().to_vec(),
    });

    // Tx 2 (block 106): ERC-721 NFT mint + genuine external +750 USDC inflow in the SAME tx!
    let tx_nft = B256::repeat_byte(0xC2);
    mock_b.logs.push(MockLogEntry {
        block_number: 106,
        block_hash: part_b_106,
        tx_hash: tx_nft,
        tx_index: 0,
        log_index: 0,
        address: nfpm,
        topics: vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            B256::ZERO,
            wallet_t,
            B256::from(U256::from(99u64).to_be_bytes::<32>()),
        ],
        data: Vec::new(),
    });
    mock_b.logs.push(MockLogEntry {
        block_number: 106,
        block_hash: part_b_106,
        tx_hash: tx_nft,
        tx_index: 0,
        log_index: 1,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, funder_t, wallet_t],
        data: U256::from(750_000_000u64).to_be_bytes::<32>().to_vec(),
    });

    // Tx 3 (block 107): DEX swap (100 USDC -> dex, 100 DAI <- dex) + genuine external +300 USDC!
    let tx_swap_plus_ext = B256::repeat_byte(0xC3);
    mock_b.logs.push(MockLogEntry {
        block_number: 107,
        block_hash: part_b_107,
        tx_hash: tx_swap_plus_ext,
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, dex_t],
        data: U256::from(100_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock_b.logs.push(MockLogEntry {
        block_number: 107,
        block_hash: part_b_107,
        tx_hash: tx_swap_plus_ext,
        tx_index: 0,
        log_index: 1,
        address: dai,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, dex_t, wallet_t],
        data: U256::from(100_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });
    mock_b.logs.push(MockLogEntry {
        block_number: 107,
        block_hash: part_b_107,
        tx_hash: tx_swap_plus_ext,
        tx_index: 0,
        log_index: 2,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, funder_t, wallet_t],
        data: U256::from(300_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    let swap_tx_batch = uni_v2_abi::Swap {
        sender: wallet,
        amount0In: U256::from(100_000_000u64),
        amount1In: U256::ZERO,
        amount0Out: U256::ZERO,
        amount1Out: U256::from(100_000_000_000_000_000_000u128),
        to: wallet,
    }
    .encode_log_data();
    mock_b.logs.push(MockLogEntry {
        block_number: 107,
        block_hash: part_b_107,
        tx_hash: tx_swap_plus_ext,
        tx_index: 0,
        log_index: 3,
        address: dex,
        topics: swap_tx_batch.topics().to_vec(),
        data: swap_tx_batch.data.to_vec(),
    });

    // Tx 4 (block 108): Two unrelated transfers to DIFFERENT counterparties (`alice != bob`) in
    // ONE batch tx -> NEITHER may be falsely treated as a swap; BOTH must be preserved!
    let tx_diff_cp = B256::repeat_byte(0xC4);
    mock_b.logs.push(MockLogEntry {
        block_number: 108,
        block_hash: part_b_108,
        tx_hash: tx_diff_cp,
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, alice_t],
        data: U256::from(50_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock_b.logs.push(MockLogEntry {
        block_number: 108,
        block_hash: part_b_108,
        tx_hash: tx_diff_cp,
        tx_index: 0,
        log_index: 1,
        address: dai,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, bob_t, wallet_t],
        data: U256::from(200_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });

    // Tx 5 (block 109): Genuine external WETH transfer from non-zero EOA -> PRESERVED!
    // Tx 6 (block 110): Internal WETH wrap (explicit WETH9.Deposit + Transfer from 0x0) -> EXCLUDED!
    mock_b.logs.push(MockLogEntry {
        block_number: 109,
        block_hash: part_b_109,
        tx_hash: B256::repeat_byte(0xC5),
        tx_index: 0,
        log_index: 0,
        address: weth_base,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, funder_t, wallet_t],
        data: U256::from(1_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });
    let tx_wrap_b = B256::repeat_byte(0xC6);
    mock_b.logs.push(MockLogEntry {
        block_number: 110,
        block_hash: part_b_110,
        tx_hash: tx_wrap_b,
        tx_index: 0,
        log_index: 0,
        address: weth_base,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, wallet_t],
        data: U256::from(2_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });
    mock_b.logs.push(MockLogEntry {
        block_number: 110,
        block_hash: part_b_110,
        tx_hash: tx_wrap_b,
        tx_index: 0,
        log_index: 1,
        address: weth_base,
        topics: vec![weth_abi::Deposit::SIGNATURE_HASH, wallet_t],
        data: weth_abi::Deposit {
            dst: wallet,
            wad: U256::from(2_000_000_000_000_000_000u128),
        }
        .encode_data(),
    });

    mock_b.set_call_ok(
        part_b_110,
        vault,
        erc4626_abi::assetCall {}.abi_encode(),
        erc4626_abi::assetCall::abi_encode_returns(&usdc),
    );
    mock_b.set_call_ok(
        part_b_110,
        dex,
        univ2_ext::token0Call {}.abi_encode(),
        univ2_ext::token0Call::abi_encode_returns(&usdc),
    );
    mock_b.set_call_ok(
        part_b_110,
        dex,
        univ2_ext::token1Call {}.abi_encode(),
        univ2_ext::token1Call::abi_encode_returns(&dai),
    );
    for bh in [part_b_100, part_b_110] {
        for tok in [usdc, dai, weth_base, vault] {
            mock_b.set_call_ok(
                bh,
                tok,
                bal_call.clone(),
                erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
            );
        }
    }

    let state_b = Arc::new(RwLock::new(mock_b));
    let client_b = spawn_mock_erpc(Chain::Base, Arc::clone(&state_b))
        .await
        .unwrap();
    let tmp_b = TempDir::new().unwrap();
    let store_b = IndexerStore::open(tmp_b.path()).unwrap();

    let mut req_b = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 10 * 60,
        CheckpointCadence::CustomIntervalSecs(10 * 60),
        100..=120,
        base_asset,
    );
    req_b.protocols = vec![ProtocolId::Weth];
    req_b.extra_tokens = vec![usdc, dai];

    let report_part_b = reconstruct_wallet_history(&client_b, &registry, &store_b, &req_b)
        .await
        .unwrap();
    let summary: Vec<(u64, Address, CashflowDirection, U256)> = report_part_b
        .all_cashflows
        .iter()
        .map(|c| (c.block_number, c.asset, c.direction, c.amount_raw))
        .collect();
    assert_eq!(
        summary,
        vec![
            (
                105,
                usdc,
                CashflowDirection::Inflow,
                U256::from(2_500_000_000u64)
            ),
            (
                106,
                usdc,
                CashflowDirection::Inflow,
                U256::from(750_000_000u64)
            ),
            (
                107,
                usdc,
                CashflowDirection::Inflow,
                U256::from(300_000_000u64)
            ),
            (
                108,
                usdc,
                CashflowDirection::Outflow,
                U256::from(50_000_000u64)
            ),
            (
                108,
                dai,
                CashflowDirection::Inflow,
                U256::from(200_000_000_000_000_000_000u128),
            ),
            (
                109,
                weth_base,
                CashflowDirection::Inflow,
                U256::from(1_000_000_000_000_000_000u128),
            ),
        ],
        "exact 1:1 leg matching must preserve all 6 genuine external cashflows and exclude ONLY internal legs"
    );
}

// ============================================================================
// Test 25 (R3-M6): Concrete ERC-4626 `asset()` Token Resolution (Zero Wildcard),
//         Explicit WETH9 Deposit/Withdrawal Event Corroboration, and Decoded DEX
//         Swap Event Corroboration (OTC Same-Counterparty Preserved; Balancer V2
//         & UniV3 Router Swaps Excluded)
// ============================================================================

#[tokio::test]
async fn r3_m6_erc4626_asset_resolution_weth_event_and_dex_swap_corroboration_guards() {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA4444");
    let vault_ok = address!("000000000000000000000000000000000000F701");
    let vault_bad_asset = address!("000000000000000000000000000000000000F702");
    let otc_desk = address!("000000000000000000000000000000000000F703");
    let bal_vault = address!("BA12222222228d8Ba445958a75a0704d566BF2C8");
    let v3_pool = address!("000000000000000000000000000000000000F704");
    let v3_router = address!("000000000000000000000000000000000000F705");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let dai = address!("50c5725949A6F0c72E6C4a641F24049A917DB0Cb");
    let weth_base = address!("4200000000000000000000000000000000000006");
    let base_asset = AssetId::erc20(Chain::Base, usdc);

    let wallet_t = B256::left_padding_from(wallet.as_slice());
    let vault_ok_t = B256::left_padding_from(vault_ok.as_slice());
    let vault_bad_t = B256::left_padding_from(vault_bad_asset.as_slice());
    let otc_t = B256::left_padding_from(otc_desk.as_slice());
    let bal_v_t = B256::left_padding_from(bal_vault.as_slice());
    let v3_pool_t = B256::left_padding_from(v3_pool.as_slice());
    let v3_router_t = B256::left_padding_from(v3_router.as_slice());

    let base_ts: u64 = 1_805_000_000;
    let mut mock = MockRpcState::default();
    let mut prev = B256::ZERO;
    let mut h_map = BTreeMap::new();
    for b in 100u64..=120u64 {
        let h = keccak256((b + 700_000).to_be_bytes());
        h_map.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 710_000).to_be_bytes()),
            timestamp: base_ts + (b - 100) * 60,
            base_fee: 1_000_000,
        });
        prev = h;
    }
    let h100 = *h_map.get(&100).unwrap();
    let h101 = *h_map.get(&101).unwrap();
    let h102 = *h_map.get(&102).unwrap();
    let h103 = *h_map.get(&103).unwrap();
    let h104 = *h_map.get(&104).unwrap();
    let h105 = *h_map.get(&105).unwrap();
    let h106 = *h_map.get(&106).unwrap();
    let h107 = *h_map.get(&107).unwrap();
    let h110 = *h_map.get(&110).unwrap();

    // Pin `vault_ok.asset() -> usdc`, `v3_pool.token0()/token1() -> (usdc, dai)`, and revert `vault_bad_asset.asset()`!
    mock.set_call_ok(
        h110,
        vault_ok,
        erc4626_abi::assetCall {}.abi_encode(),
        erc4626_abi::assetCall::abi_encode_returns(&usdc),
    );
    mock.set_call_ok(
        h110,
        v3_pool,
        univ2_ext::token0Call {}.abi_encode(),
        univ2_ext::token0Call::abi_encode_returns(&usdc),
    );
    mock.set_call_ok(
        h110,
        v3_pool,
        univ2_ext::token1Call {}.abi_encode(),
        univ2_ext::token1Call::abi_encode_returns(&dai),
    );
    mock.set_call_revert(
        h110,
        vault_bad_asset,
        erc4626_abi::assetCall {}.abi_encode(),
    );

    // Tx 1 (block 101): ERC-4626 Deposit of 1,000 USDC into `vault_ok` PLUS a separate transfer of
    // DIFFERENT token DAI (same direction Outflow, same counterparty `vault_ok`, same raw amount
    // `1_000_000_000`!) -> USDC deposit excluded, DAI transfer PRESERVED (zero wildcard token)!
    let tx1 = B256::repeat_byte(0xE1);
    let shares_1 = U256::from(500_000_000_000_000_000_000u128);
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: h101,
        tx_hash: tx1,
        tx_index: 0,
        log_index: 0,
        address: dai,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, vault_ok_t],
        data: U256::from(1_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: h101,
        tx_hash: tx1,
        tx_index: 0,
        log_index: 1,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, vault_ok_t],
        data: U256::from(1_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: h101,
        tx_hash: tx1,
        tx_index: 0,
        log_index: 2,
        address: vault_ok,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, wallet_t],
        data: shares_1.to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: h101,
        tx_hash: tx1,
        tx_index: 0,
        log_index: 3,
        address: vault_ok,
        topics: vec![erc4626_abi::Deposit::SIGNATURE_HASH, wallet_t, wallet_t],
        data: erc4626_abi::Deposit {
            sender: wallet,
            owner: wallet,
            assets: U256::from(1_000_000_000u64),
            shares: shares_1,
        }
        .encode_data(),
    });

    // Tx 2 (block 102): ERC-4626 Deposit on `vault_bad_asset` whose `asset()` reverts -> share leg
    // excluded (concrete share token), underlying USDC transfer PRESERVED (fail closed, no wildcard)!
    let tx2 = B256::repeat_byte(0xE2);
    let shares_2 = U256::from(250_000_000_000_000_000_000u128);
    mock.logs.push(MockLogEntry {
        block_number: 102,
        block_hash: h102,
        tx_hash: tx2,
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, vault_bad_t],
        data: U256::from(500_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 102,
        block_hash: h102,
        tx_hash: tx2,
        tx_index: 0,
        log_index: 1,
        address: vault_bad_asset,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, wallet_t],
        data: shares_2.to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 102,
        block_hash: h102,
        tx_hash: tx2,
        tx_index: 0,
        log_index: 2,
        address: vault_bad_asset,
        topics: vec![erc4626_abi::Deposit::SIGNATURE_HASH, wallet_t, wallet_t],
        data: erc4626_abi::Deposit {
            sender: wallet,
            owner: wallet,
            assets: U256::from(500_000_000u64),
            shares: shares_2,
        }
        .encode_data(),
    });

    // Tx 3 (block 103): WETH Transfer from 0x0 WITHOUT `WETH9.Deposit` event -> PRESERVED!
    mock.logs.push(MockLogEntry {
        block_number: 103,
        block_hash: h103,
        tx_hash: B256::repeat_byte(0xE3),
        tx_index: 0,
        log_index: 0,
        address: weth_base,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, B256::ZERO, wallet_t],
        data: U256::from(2_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });

    // Tx 4 (block 104): WETH Transfer to 0x0 WITH explicit `WETH9.Withdrawal` -> EXCLUDED!
    let tx4 = B256::repeat_byte(0xE4);
    mock.logs.push(MockLogEntry {
        block_number: 104,
        block_hash: h104,
        tx_hash: tx4,
        tx_index: 0,
        log_index: 0,
        address: weth_base,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, B256::ZERO],
        data: U256::from(1_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 104,
        block_hash: h104,
        tx_hash: tx4,
        tx_index: 0,
        log_index: 1,
        address: weth_base,
        topics: vec![weth_abi::Withdrawal::SIGNATURE_HASH, wallet_t],
        data: weth_abi::Withdrawal {
            src: wallet,
            wad: U256::from(1_000_000_000_000_000_000u128),
        }
        .encode_data(),
    });

    // Tx 5 (block 105): Opposite-direction transfers to SAME counterparty `otc_desk` WITHOUT any
    // decoded DEX `Swap` event -> BOTH MUST BE PRESERVED!
    let tx5 = B256::repeat_byte(0xE5);
    mock.logs.push(MockLogEntry {
        block_number: 105,
        block_hash: h105,
        tx_hash: tx5,
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, otc_t],
        data: U256::from(100_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 105,
        block_hash: h105,
        tx_hash: tx5,
        tx_index: 0,
        log_index: 1,
        address: dai,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, otc_t, wallet_t],
        data: U256::from(100_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });

    // Tx 6 (block 106): Balancer V2 Vault.Swap (no `owner` in topics!) -> targeted single-block
    // counterparty Swap lookup corroborates & EXCLUDES both swap legs!
    let tx6 = B256::repeat_byte(0xE6);
    mock.logs.push(MockLogEntry {
        block_number: 106,
        block_hash: h106,
        tx_hash: tx6,
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, bal_v_t],
        data: U256::from(250_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 106,
        block_hash: h106,
        tx_hash: tx6,
        tx_index: 0,
        log_index: 1,
        address: dai,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, bal_v_t, wallet_t],
        data: U256::from(250_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });
    let bal_swap_ev = balancer_ext::Swap {
        poolId: B256::repeat_byte(0x77),
        tokenIn: usdc,
        tokenOut: dai,
        amountIn: U256::from(250_000_000u64),
        amountOut: U256::from(250_000_000_000_000_000_000u128),
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 106,
        block_hash: h106,
        tx_hash: tx6,
        tx_index: 0,
        log_index: 2,
        address: bal_vault,
        topics: bal_swap_ev.topics().to_vec(),
        data: bal_swap_ev.data.to_vec(),
    });

    // Tx 7 (block 107): Router-mediated UniswapV3.Swap (wallet -> v3_router, v3_pool -> wallet) ->
    // decoded Swap corroborates BOTH legs & EXCLUDES them!
    let tx7 = B256::repeat_byte(0xE7);
    mock.logs.push(MockLogEntry {
        block_number: 107,
        block_hash: h107,
        tx_hash: tx7,
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, v3_router_t],
        data: U256::from(50_000_000u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 107,
        block_hash: h107,
        tx_hash: tx7,
        tx_index: 0,
        log_index: 1,
        address: dai,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, v3_pool_t, wallet_t],
        data: U256::from(50_000_000_000_000_000_000u128)
            .to_be_bytes::<32>()
            .to_vec(),
    });
    let v3_swap_ev = uni_v3_abi::Swap {
        sender: v3_router,
        recipient: wallet,
        amount0: I256::try_from(50_000_000i128).unwrap(),
        amount1: I256::try_from(-50_000_000_000_000_000_000i128).unwrap(),
        sqrtPriceX96: Uint::<160, 3>::from(1u128 << 96),
        liquidity: 1_000_000u128,
        tick: Signed::<24, 1>::ZERO,
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 107,
        block_hash: h107,
        tx_hash: tx7,
        tx_index: 0,
        log_index: 2,
        address: v3_pool,
        topics: v3_swap_ev.topics().to_vec(),
        data: v3_swap_ev.data.to_vec(),
    });

    let bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();
    for bh in [h100, h110] {
        for tok in [usdc, dai, weth_base, vault_ok, vault_bad_asset] {
            mock.set_call_ok(
                bh,
                tok,
                bal_call.clone(),
                erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
            );
        }
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 10 * 60,
        CheckpointCadence::CustomIntervalSecs(10 * 60),
        100..=120,
        base_asset,
    );
    req.protocols = vec![ProtocolId::Weth];
    req.extra_tokens = vec![usdc, dai];

    let report = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    let summary: Vec<(u64, Address, CashflowDirection, U256)> = report
        .all_cashflows
        .iter()
        .map(|c| (c.block_number, c.asset, c.direction, c.amount_raw))
        .collect();
    assert_eq!(
        summary,
        vec![
            (
                101,
                dai,
                CashflowDirection::Outflow,
                U256::from(1_000_000_000u64)
            ),
            (
                102,
                usdc,
                CashflowDirection::Outflow,
                U256::from(500_000_000u64)
            ),
            (
                103,
                weth_base,
                CashflowDirection::Inflow,
                U256::from(2_000_000_000_000_000_000u128),
            ),
            (
                105,
                usdc,
                CashflowDirection::Outflow,
                U256::from(100_000_000u64)
            ),
            (
                105,
                dai,
                CashflowDirection::Inflow,
                U256::from(100_000_000_000_000_000_000u128),
            ),
        ],
        "R3-M6: must preserve non-asset ERC-4626 token, unresolved-asset vault transfer, bare 0x0 WETH mint, and non-Swap same-counterparty transfers while excluding ONLY event-corroborated legs!"
    );
}

// ============================================================================
// Test 26 (R4-M3): Concrete On-Chain Pool Token Resolution & Recipient Binding
//         for DEX Swap Corroboration (Batched Same-Amount Unrelated Pair
//         Preserved; Unresolved Pool & Third-Party Recipient Fail Closed; Curve
//         `coins(i)` Resolution Enforced)
// ============================================================================

#[tokio::test]
async fn r4_m3_dex_swap_resolves_concrete_tokens_and_recipient_preserving_same_amount_unrelated_pairs()
 {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB5555");
    let third_party = address!("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB9999");
    let router = address!("000000000000000000000000000000000000F801");
    let v3_pool_ab = address!("000000000000000000000000000000000000F802");
    let v3_pool_unres = address!("000000000000000000000000000000000000F803");
    let curve_pool = address!("000000000000000000000000000000000000F804");
    let token_a = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let token_b = address!("50c5725949A6F0c72E6C4a641F24049A917DB0Cb");
    let token_c = address!("000000000000000000000000000000000000F81C");
    let token_d = address!("000000000000000000000000000000000000F81D");
    let base_asset = AssetId::erc20(Chain::Base, token_a);

    let wallet_t = B256::left_padding_from(wallet.as_slice());
    let router_t = B256::left_padding_from(router.as_slice());
    let v3_ab_t = B256::left_padding_from(v3_pool_ab.as_slice());
    let v3_unres_t = B256::left_padding_from(v3_pool_unres.as_slice());
    let curve_t = B256::left_padding_from(curve_pool.as_slice());

    let base_ts: u64 = 1_810_000_000;
    let mut mock = MockRpcState::default();
    let mut prev = B256::ZERO;
    let mut h_map = BTreeMap::new();
    for b in 100u64..=115u64 {
        let h = keccak256((b + 800_000).to_be_bytes());
        h_map.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 810_000).to_be_bytes()),
            timestamp: base_ts + (b - 100) * 60,
            base_fee: 1_000_000,
        });
        prev = h;
    }
    let h100 = *h_map.get(&100).unwrap();
    let h101 = *h_map.get(&101).unwrap();
    let h102 = *h_map.get(&102).unwrap();
    let h103 = *h_map.get(&103).unwrap();
    let h104 = *h_map.get(&104).unwrap();
    let h105 = *h_map.get(&105).unwrap();
    let h106 = *h_map.get(&106).unwrap();
    let h110 = *h_map.get(&110).unwrap();

    // Pinned pool token resolution at h110:
    // - `v3_pool_ab`: token0=token_a, token1=token_b
    // - `v3_pool_unres`: token0()/token1() REVERT!
    // - `curve_pool`: coins(0)=token_a, coins(1)=token_b
    mock.set_call_ok(
        h110,
        v3_pool_ab,
        univ2_ext::token0Call {}.abi_encode(),
        univ2_ext::token0Call::abi_encode_returns(&token_a),
    );
    mock.set_call_ok(
        h110,
        v3_pool_ab,
        univ2_ext::token1Call {}.abi_encode(),
        univ2_ext::token1Call::abi_encode_returns(&token_b),
    );
    mock.set_call_revert(h110, v3_pool_unres, univ2_ext::token0Call {}.abi_encode());
    mock.set_call_revert(h110, v3_pool_unres, univ2_ext::token1Call {}.abi_encode());
    mock.set_call_ok(
        h110,
        curve_pool,
        curve_ng_ext::coinsCall { i: U256::ZERO }.abi_encode(),
        curve_ng_ext::coinsCall::abi_encode_returns(&token_a),
    );
    mock.set_call_ok(
        h110,
        curve_pool,
        curve_ng_ext::coinsCall {
            i: U256::from(1u64),
        }
        .abi_encode(),
        curve_ng_ext::coinsCall::abi_encode_returns(&token_b),
    );

    // Tx 1 (block 101): Batched tx through `router` with:
    //   - Unrelated same-amount transfer pair (token_c -> router 100, router -> wallet 200 token_d) FIRST
    //   - Real UniV3 swap (token_a -> router 100, router -> wallet 200 token_b) with
    //     `UniV3.Swap(sender=router, recipient=router, amount0=+100, amount1=-200)` on `v3_pool_ab`!
    // Concrete token resolution MUST suppress ONLY `(token_a, token_b)` and PRESERVE `(token_c, token_d)`!
    let tx1 = B256::repeat_byte(0xF1);
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: h101,
        tx_hash: tx1,
        tx_index: 0,
        log_index: 0,
        address: token_c,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, router_t],
        data: U256::from(100u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: h101,
        tx_hash: tx1,
        tx_index: 0,
        log_index: 1,
        address: token_d,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, router_t, wallet_t],
        data: U256::from(200u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: h101,
        tx_hash: tx1,
        tx_index: 0,
        log_index: 2,
        address: token_a,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, router_t],
        data: U256::from(100u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: h101,
        tx_hash: tx1,
        tx_index: 0,
        log_index: 3,
        address: token_b,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, v3_ab_t, wallet_t],
        data: U256::from(200u64).to_be_bytes::<32>().to_vec(),
    });
    let swap_tx1 = uni_v3_abi::Swap {
        sender: router,
        recipient: wallet,
        amount0: I256::try_from(100i128).unwrap(),
        amount1: I256::try_from(-200i128).unwrap(),
        sqrtPriceX96: Uint::<160, 3>::from(1u128 << 96),
        liquidity: 1_000_000u128,
        tick: Signed::<24, 1>::ZERO,
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: h101,
        tx_hash: tx1,
        tx_index: 0,
        log_index: 4,
        address: v3_pool_ab,
        topics: swap_tx1.topics().to_vec(),
        data: swap_tx1.data.to_vec(),
    });

    // Tx 2 (block 102): UniV3 Swap on `v3_pool_unres` whose `token0()`/`token1()` REVERT ->
    // fail closed (NO wildcard DexSwapEvidence) -> BOTH transfers MUST be preserved!
    let tx2 = B256::repeat_byte(0xF2);
    mock.logs.push(MockLogEntry {
        block_number: 102,
        block_hash: h102,
        tx_hash: tx2,
        tx_index: 0,
        log_index: 0,
        address: token_a,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, v3_unres_t],
        data: U256::from(400u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 102,
        block_hash: h102,
        tx_hash: tx2,
        tx_index: 0,
        log_index: 1,
        address: token_b,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, v3_unres_t, wallet_t],
        data: U256::from(401u64).to_be_bytes::<32>().to_vec(),
    });
    let swap_tx2 = uni_v3_abi::Swap {
        sender: wallet,
        recipient: wallet,
        amount0: I256::try_from(400i128).unwrap(),
        amount1: I256::try_from(-401i128).unwrap(),
        sqrtPriceX96: Uint::<160, 3>::from(1u128 << 96),
        liquidity: 1_000_000u128,
        tick: Signed::<24, 1>::ZERO,
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 102,
        block_hash: h102,
        tx_hash: tx2,
        tx_index: 0,
        log_index: 2,
        address: v3_pool_unres,
        topics: swap_tx2.topics().to_vec(),
        data: swap_tx2.data.to_vec(),
    });

    // Tx 3 (block 103): UniV3 Swap on `v3_pool_ab` with `sender = wallet`, `recipient = third_party`
    // (swap output sent to third party, NOT wallet!) -> recipient binding MUST reject suppression
    // and PRESERVE wallet's `(token_a 500, token_b 501)` transfers!
    let tx3 = B256::repeat_byte(0xF3);
    mock.logs.push(MockLogEntry {
        block_number: 103,
        block_hash: h103,
        tx_hash: tx3,
        tx_index: 0,
        log_index: 0,
        address: token_a,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, v3_ab_t],
        data: U256::from(500u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 103,
        block_hash: h103,
        tx_hash: tx3,
        tx_index: 0,
        log_index: 1,
        address: token_b,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, v3_ab_t, wallet_t],
        data: U256::from(501u64).to_be_bytes::<32>().to_vec(),
    });
    let swap_tx3 = uni_v3_abi::Swap {
        sender: wallet,
        recipient: third_party,
        amount0: I256::try_from(500i128).unwrap(),
        amount1: I256::try_from(-501i128).unwrap(),
        sqrtPriceX96: Uint::<160, 3>::from(1u128 << 96),
        liquidity: 1_000_000u128,
        tick: Signed::<24, 1>::ZERO,
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 103,
        block_hash: h103,
        tx_hash: tx3,
        tx_index: 0,
        log_index: 2,
        address: v3_pool_ab,
        topics: swap_tx3.topics().to_vec(),
        data: swap_tx3.data.to_vec(),
    });

    // Tx 4 (block 104): Curve `TokenExchange(buyer=wallet, 0 -> 1, 300 -> 299)` with pinned
    // `coins(0)=token_a, coins(1)=token_b` PLUS unrelated same-amount `(token_c 300, token_d 299)` ->
    // suppresses ONLY `(token_a, token_b)` and preserves `(token_c, token_d)`!
    let tx4 = B256::repeat_byte(0xF4);
    mock.logs.push(MockLogEntry {
        block_number: 104,
        block_hash: h104,
        tx_hash: tx4,
        tx_index: 0,
        log_index: 0,
        address: token_c,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, curve_t],
        data: U256::from(300u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 104,
        block_hash: h104,
        tx_hash: tx4,
        tx_index: 0,
        log_index: 1,
        address: token_d,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, curve_t, wallet_t],
        data: U256::from(299u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 104,
        block_hash: h104,
        tx_hash: tx4,
        tx_index: 0,
        log_index: 2,
        address: token_a,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, curve_t],
        data: U256::from(300u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 104,
        block_hash: h104,
        tx_hash: tx4,
        tx_index: 0,
        log_index: 3,
        address: token_b,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, curve_t, wallet_t],
        data: U256::from(299u64).to_be_bytes::<32>().to_vec(),
    });
    let curve_ev = tier2_abi::TokenExchange {
        buyer: wallet,
        sold_id: 0,
        tokens_sold: U256::from(300u64),
        bought_id: 1,
        tokens_bought: U256::from(299u64),
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 104,
        block_hash: h104,
        tx_hash: tx4,
        tx_index: 0,
        log_index: 4,
        address: curve_pool,
        topics: curve_ev.topics().to_vec(),
        data: curve_ev.data.to_vec(),
    });

    // Tx 5 (block 105 — `R5-M4`): Curve `TokenExchange(buyer=wallet)` where Curve sent swap output
    // to a third-party `_receiver` (so NO `Transfer(curve_pool -> wallet)` exists!), while in the
    // SAME tx `router` sends an unrelated same-amount `token_b` transfer (`router -> wallet, 601`)!
    // Strict `in_cp == curve_pool` (`in_cp_alt == None`) MUST preserve BOTH wallet transfers!
    let tx5 = B256::repeat_byte(0xF5);
    mock.logs.push(MockLogEntry {
        block_number: 105,
        block_hash: h105,
        tx_hash: tx5,
        tx_index: 0,
        log_index: 0,
        address: token_a,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, curve_t],
        data: U256::from(600u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 105,
        block_hash: h105,
        tx_hash: tx5,
        tx_index: 0,
        log_index: 1,
        address: token_b,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, router_t, wallet_t],
        data: U256::from(601u64).to_be_bytes::<32>().to_vec(),
    });
    let curve_ev_third_party = tier2_abi::TokenExchange {
        buyer: wallet,
        sold_id: 0,
        tokens_sold: U256::from(600u64),
        bought_id: 1,
        tokens_bought: U256::from(601u64),
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 105,
        block_hash: h105,
        tx_hash: tx5,
        tx_index: 0,
        log_index: 2,
        address: curve_pool,
        topics: curve_ev_third_party.topics().to_vec(),
        data: curve_ev_third_party.data.to_vec(),
    });

    // Tx 6 (block 106 — `R5-M4`): Curve `TokenExchange(buyer=router)` where Curve sent output to a
    // third-party `_receiver` while `wallet` transfers `token_a -> router (700)` and receives an
    // unrelated `router -> wallet (701 token_b)` in the same tx! Strict `buyer == owner` MUST
    // emit NO `DexSwapEvidence` and preserve BOTH wallet transfers!
    let tx6 = B256::repeat_byte(0xF6);
    mock.logs.push(MockLogEntry {
        block_number: 106,
        block_hash: h106,
        tx_hash: tx6,
        tx_index: 0,
        log_index: 0,
        address: token_a,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, wallet_t, router_t],
        data: U256::from(700u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLogEntry {
        block_number: 106,
        block_hash: h106,
        tx_hash: tx6,
        tx_index: 0,
        log_index: 1,
        address: token_b,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, router_t, wallet_t],
        data: U256::from(701u64).to_be_bytes::<32>().to_vec(),
    });
    let curve_ev_router = tier2_abi::TokenExchange {
        buyer: router,
        sold_id: 0,
        tokens_sold: U256::from(700u64),
        bought_id: 1,
        tokens_bought: U256::from(701u64),
    }
    .encode_log_data();
    mock.logs.push(MockLogEntry {
        block_number: 106,
        block_hash: h106,
        tx_hash: tx6,
        tx_index: 0,
        log_index: 2,
        address: curve_pool,
        topics: curve_ev_router.topics().to_vec(),
        data: curve_ev_router.data.to_vec(),
    });

    let bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();
    for bh in [h100, h110] {
        for tok in [token_a, token_b, token_c, token_d] {
            mock.set_call_ok(
                bh,
                tok,
                bal_call.clone(),
                erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
            );
        }
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 10 * 60,
        CheckpointCadence::CustomIntervalSecs(10 * 60),
        100..=115,
        base_asset,
    );
    req.protocols = vec![ProtocolId::Weth];
    req.extra_tokens = vec![token_a, token_b, token_c, token_d];

    let report = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    let summary: Vec<(u64, Address, CashflowDirection, U256)> = report
        .all_cashflows
        .iter()
        .map(|c| (c.block_number, c.asset, c.direction, c.amount_raw))
        .collect();
    assert_eq!(
        summary,
        vec![
            (101, token_c, CashflowDirection::Outflow, U256::from(100u64)),
            (101, token_d, CashflowDirection::Inflow, U256::from(200u64)),
            (102, token_a, CashflowDirection::Outflow, U256::from(400u64)),
            (102, token_b, CashflowDirection::Inflow, U256::from(401u64)),
            (103, token_a, CashflowDirection::Outflow, U256::from(500u64)),
            (103, token_b, CashflowDirection::Inflow, U256::from(501u64)),
            (104, token_c, CashflowDirection::Outflow, U256::from(300u64)),
            (104, token_d, CashflowDirection::Inflow, U256::from(299u64)),
            (105, token_a, CashflowDirection::Outflow, U256::from(600u64)),
            (105, token_b, CashflowDirection::Inflow, U256::from(601u64)),
            (106, token_a, CashflowDirection::Outflow, U256::from(700u64)),
            (106, token_b, CashflowDirection::Inflow, U256::from(701u64)),
        ],
        "R4-M3 / R5-M4: must suppress ONLY concrete resolved (token_in, token_out) swaps with valid recipient and direct Curve pool counterparties!"
    );
}

#[tokio::test]
async fn w3_reorg_crash_recovery_updates_latest_and_purges_history_ts_cache() {
    let dir = TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let mut mock = MockRpcState::default();
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let weth = address!("4200000000000000000000000000000000000006");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let pool = address!("0000000000000000000000000000000000009001");
    mock.code_by_addr.insert(pool, good_code);

    let b100 = synthetic_block(100, 0x10, B256::repeat_byte(0x09), 1_750_000_000);
    let b101_old = synthetic_block(101, 0x11, b100.hash, 1_750_000_010);
    let b102_old = synthetic_block(102, 0x12, b101_old.hash, 1_750_000_020);
    mock.put_block(b100.clone());
    mock.put_block(b101_old.clone());
    mock.put_block(b102_old.clone());

    mock.set_call_ok(
        b100.hash,
        pool,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        uni_v2_abi::getReservesCall::abi_encode_returns(&uni_v2_abi::getReservesReturn {
            reserve0: Uint::<112, 2>::from(1_000_000_000u128),
            reserve1: Uint::<112, 2>::from(2_000_000_000u128),
            blockTimestampLast: 1_750_000_000,
        }),
    );

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
    ];
    let pools = vec![PoolSeed::UniV2 {
        address: pool,
        token0: weth,
        token1: usdc,
        fee_bps: 30,
        gas_overhead: 90_000,
        expected_codehash: None,
    }];
    let cfg = HydrationConfig {
        chain: Chain::Base,
        bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
        tick_mode: TickHydrationMode::HeaderOnly,
        min_liquid_tier_e18: 0,
    };
    let h100 = client
        .fetch_snapshot_header(Chain::Base, alloy_eips::BlockNumberOrTag::Number(100))
        .await
        .unwrap();
    let hyd = hydrate_pool_snapshot(&client, &h100, &cfg, &tokens, &pools, None)
        .await
        .unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hyd.snapshot.as_ref()))
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let _ = engine.sync_to_block(Chain::Base, 102).await.unwrap();

    // Populate `ts_to_block(1_750_000_005) -> block 100` (which relies on block 101 having ts=10!).
    let res_before =
        resolve_block_by_timestamp_cached(&client, &store, Chain::Base, 1_750_000_005, 100, 102)
            .await
            .unwrap();
    assert_eq!(res_before.header.block_number, 100);
    assert!(
        store
            .get_cached_ts_resolution(Chain::Base, 1_750_000_005)
            .unwrap()
            .is_some()
    );

    // Reorg at block 101: new canonical block 101 has LOWER timestamp `1_750_000_004`!
    let b101_new = synthetic_block(101, 0x21, b100.hash, 1_750_000_004);
    let b102_new = synthetic_block(102, 0x22, b101_new.hash, 1_750_000_015);
    {
        let mut w = state.write();
        w.put_block(b101_new.clone());
        w.put_block(b102_new);
    }
    // Sync to block 100 triggers rollback from 102 -> 100!
    let report = engine.sync_to_block(Chain::Base, 100).await.unwrap();
    assert!(report.reorg_recovery.is_some());
    assert_eq!(report.snapshot.header.block_number, 100);
    assert_eq!(
        report.snapshot.header.block_hash,
        B256Bytes::from(b100.hash)
    );

    // 1. `latest-chain-8453.rkyv` MUST have been updated on rollback (never orphaned 102!).
    let latest_disk =
        IndexerStore::load_snapshot_file(&dir.path().join("snapshots/latest-chain-8453.rkyv"))
            .unwrap();
    assert_eq!(latest_disk.header.block_number, 100);
    assert_eq!(latest_disk.header.block_hash, B256Bytes::from(b100.hash));

    // 2. `ts_to_block(1_750_000_005)` (which resolved to `from_block - 1 == 100`) MUST have been
    //    purged by rollback so querying 1_750_000_005 now returns new canonical block 101!
    assert!(
        store
            .get_cached_ts_resolution(Chain::Base, 1_750_000_005)
            .unwrap()
            .is_none(),
        "from_block - 1 ts_to_block cache must be purged on reorg rollback"
    );
    let res_after =
        resolve_block_by_timestamp_cached(&client, &store, Chain::Base, 1_750_000_005, 100, 102)
            .await
            .unwrap();
    assert_eq!(res_after.header.block_number, 101);
    assert_eq!(res_after.header.block_hash, b101_new.hash);

    // 3. Simulate crash where `latest-chain-8453.rkyv` still holds orphaned block 102 while
    //    `gen-1.rkyv` + `RedbJournal` are at canonical block 100 -> `IndexerStore::open` MUST
    //    recover canonical block 100 and repair `latest-chain-8453.rkyv` (NEVER resurrect 102!).
    let mut orphaned = PoolSnapshot::clone(report.snapshot.as_ref());
    orphaned.header.block_number = 102;
    orphaned.header.block_hash = B256Bytes::from(b102_old.hash);
    orphaned
        .write_rkyv_file(&dir.path().join("snapshots/latest-chain-8453.rkyv"))
        .unwrap();
    drop(store);

    let reopened = IndexerStore::open(dir.path()).unwrap();
    let recovered = reopened.active_snapshot(Chain::Base).unwrap();
    assert_eq!(recovered.header.block_number, 100);
    assert_eq!(recovered.header.block_hash, B256Bytes::from(b100.hash));
}

/// A constant-product pool with a `Sync` in every block above 100 and a constant ERC-4626 vault, on
/// an old branch up to block 102 and a new branch that leaves it after block 100.
struct ReorgAfterBlock100 {
    state: Arc<RwLock<MockRpcState>>,
    client: ErpcClient,
    new_branch: Vec<MockBlock>,
    new_logs: Vec<MockLogEntry>,
}

const REORG_POOL: Address = address!("0000000000000000000000000000000000009001");
const REORG_VAULT: Address = address!("0000000000000000000000000000000000009002");
const REORG_WETH: Address = address!("4200000000000000000000000000000000000006");
const REORG_USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");

#[expect(
    clippy::unwrap_used,
    reason = "test helper over a deterministic mock chain"
)]
impl ReorgAfterBlock100 {
    async fn start() -> Self {
        let mut mock = MockRpcState::default();
        for address in [REORG_POOL, REORG_VAULT] {
            mock.code_by_addr
                .insert(address, vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00]);
        }
        // Answers for the zero hash hold at every block.
        let amount = U256::from(5_000_000_000u64).abi_encode();
        for (target, calldata) in [
            (REORG_VAULT, erc4626_abi::totalAssetsCall {}.abi_encode()),
            (REORG_VAULT, erc20_abi::totalSupplyCall {}.abi_encode()),
            (
                REORG_USDC,
                erc20_abi::balanceOfCall {
                    account: REORG_VAULT,
                }
                .abi_encode(),
            ),
        ] {
            mock.set_call_ok(B256::ZERO, target, calldata, amount.clone());
        }
        let b100 = synthetic_block(100, 0x10, B256::repeat_byte(0x09), 1_750_000_000);
        mock.set_call_ok(
            b100.hash,
            REORG_POOL,
            uni_v2_abi::getReservesCall {}.abi_encode(),
            uni_v2_abi::getReservesCall::abi_encode_returns(&uni_v2_abi::getReservesReturn {
                reserve0: Uint::<112, 2>::from(1_000_000_000u128),
                reserve1: Uint::<112, 2>::from(2_000_000_000u128),
                blockTimestampLast: 1_750_000_000,
            }),
        );
        mock.put_block(b100.clone());
        let branch = |first_byte: u8, blocks: u64, step: u128| {
            let mut parent = b100.clone();
            let mut out = (Vec::new(), Vec::new());
            for (offset, number) in (101..101 + blocks).enumerate() {
                let offset = u8::try_from(offset).unwrap();
                let block = synthetic_block(
                    number,
                    first_byte + offset,
                    parent.hash,
                    parent.timestamp + 2,
                );
                out.1.push(MockLogEntry {
                    block_number: number,
                    block_hash: block.hash,
                    tx_hash: B256::repeat_byte(first_byte + offset),
                    tx_index: 0,
                    log_index: 0,
                    address: REORG_POOL,
                    topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
                    data: uni_v2_abi::Sync {
                        reserve0: Uint::from(1_000_000_000 + step * u128::from(offset + 1)),
                        reserve1: Uint::from(2_000_000_000 - step * u128::from(offset + 1)),
                    }
                    .encode_data(),
                });
                parent = block.clone();
                out.0.push(block);
            }
            out
        };
        let (old_branch, old_logs) = branch(0x11, 2, 1_000);
        let (new_branch, new_logs) = branch(0x21, 6, 777);
        for block in old_branch {
            mock.put_block(block);
        }
        mock.logs = old_logs;
        let state = Arc::new(RwLock::new(mock));
        let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
            .await
            .unwrap();
        Self {
            state,
            client,
            new_branch,
            new_logs,
        }
    }

    async fn store_at_block_100(&self, dir: &TempDir) -> IndexerStore {
        let token = |address, custody_kind| TokenSeed {
            address,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        };
        let header = self
            .client
            .fetch_snapshot_header(Chain::Base, alloy_eips::BlockNumberOrTag::Number(100))
            .await
            .unwrap();
        let hydrated = hydrate_pool_snapshot(
            &self.client,
            &header,
            &HydrationConfig::new(Chain::Base),
            &[
                token(REORG_WETH, CustodyKind::FungibleErc20),
                token(REORG_USDC, CustodyKind::FungibleErc20),
                token(REORG_VAULT, CustodyKind::VaultShare),
            ],
            &[
                PoolSeed::UniV2 {
                    address: REORG_POOL,
                    token0: REORG_WETH,
                    token1: REORG_USDC,
                    fee_bps: 30,
                    gas_overhead: 90_000,
                    expected_codehash: None,
                },
                PoolSeed::Erc4626 {
                    vault: REORG_VAULT,
                    asset: REORG_USDC,
                    share: REORG_VAULT,
                    entry_fee_bps: 0,
                    exit_fee_bps: 0,
                    pause_state: VaultPauseState::Active,
                    expected_codehash: None,
                },
            ],
            None,
        )
        .await
        .unwrap();
        let store = IndexerStore::open(dir.path()).unwrap();
        let _ = store
            .publish_snapshot(Chain::Base, PoolSnapshot::clone(hydrated.snapshot.as_ref()))
            .unwrap();
        store
    }

    /// Makes the new branch canonical.
    fn switch_branch(&self) {
        let mut mock = self.state.write();
        for block in &self.new_branch {
            mock.put_block(block.clone());
        }
        mock.logs.clone_from(&self.new_logs);
    }

    fn new_block(&self, number: u64) -> B256 {
        self.new_branch
            .iter()
            .find(|block| block.number == number)
            .unwrap()
            .hash
    }

    async fn sync(&self, store: &IndexerStore, target: u64) -> Result<Vec<u8>, IndexerError> {
        self.sync_in_mode(store, target, NonLogRefreshMode::EveryBlock)
            .await
    }

    /// Windows of [`NonLogRefreshMode::PublishedBlockOnly`] are two blocks long.
    async fn sync_in_mode(
        &self,
        store: &IndexerStore,
        target: u64,
        mode: NonLogRefreshMode,
    ) -> Result<Vec<u8>, IndexerError> {
        let mut engine = DeltaSyncEngine::new(&self.client, store, DeltaSyncConfig::default())
            .with_non_log_refresh_mode(mode);
        if mode == NonLogRefreshMode::PublishedBlockOnly {
            engine = engine.with_snapshot_checkpoint_cadence_blocks(2);
        }
        let report = engine.sync_to_block(Chain::Base, target).await?;
        Ok(report.snapshot.to_rkyv_bytes().unwrap().to_vec())
    }

    /// The snapshot at `block` of a store that never saw the old branch.
    async fn clean_snapshot(&self, block: u64) -> Vec<u8> {
        let dir = TempDir::new().unwrap();
        let store = self.store_at_block_100(&dir).await;
        self.sync(&store, block).await.unwrap()
    }
}

/// A sync that rolls the journal back and then fails leaves the snapshot of the abandoned branch
/// in memory. The next sync in the same process must not replay the new branch onto it.
#[tokio::test]
async fn a_failed_sync_after_a_rollback_does_not_block_the_next_one() {
    for unreadable in 101..=106 {
        let chain = ReorgAfterBlock100::start().await;
        let dir = TempDir::new().unwrap();
        let store = chain.store_at_block_100(&dir).await;
        chain.sync(&store, 102).await.unwrap();
        chain.switch_branch();

        let total_assets = erc4626_abi::totalAssetsCall {}.abi_encode();
        let pinned = (chain.new_block(unreadable), REORG_VAULT, total_assets);
        chain
            .state
            .write()
            .call_responses
            .insert(pinned.clone(), (false, Vec::new()));
        chain.sync(&store, 106).await.unwrap_err();
        let tip = store.journal().latest_block(Chain::Base).unwrap().unwrap();
        assert_eq!(tip.block_number, unreadable - 1);
        let active = store.active_snapshot(Chain::Base).unwrap();
        assert_eq!(active.header.block_number, 102, "nothing was published");

        chain.state.write().call_responses.remove(&pinned);
        let recovered = chain.sync(&store, 106).await;
        assert!(
            recovered.is_ok(),
            "sync after a failure at block {unreadable}: {recovered:?}"
        );
        assert!(recovered.unwrap() == chain.clean_snapshot(106).await);
    }
}

/// The same with windows of blocks: the replacement branch is committed up to a window end below, at
/// or above the height of the abandoned tip before the state of every later block fails to load.
#[tokio::test]
async fn a_failed_window_after_a_rollback_does_not_block_the_next_one() {
    let mode = NonLogRefreshMode::PublishedBlockOnly;
    for (first_unreadable, committed) in [(101, 100), (103, 102), (105, 104)] {
        let chain = ReorgAfterBlock100::start().await;
        let dir = TempDir::new().unwrap();
        let store = chain.store_at_block_100(&dir).await;
        chain.sync_in_mode(&store, 102, mode).await.unwrap();
        chain.switch_branch();

        let total_assets = erc4626_abi::totalAssetsCall {}.abi_encode();
        let pinned: Vec<_> = (first_unreadable..=106)
            .map(|number| (chain.new_block(number), REORG_VAULT, total_assets.clone()))
            .collect();
        for call in &pinned {
            let mut state = chain.state.write();
            let _ = state
                .call_responses
                .insert(call.clone(), (false, Vec::new()));
        }
        chain.sync_in_mode(&store, 106, mode).await.unwrap_err();
        let tip = store.journal().latest_block(Chain::Base).unwrap().unwrap();
        assert_eq!(tip.block_number, committed);

        for call in &pinned {
            let _ = chain.state.write().call_responses.remove(call);
        }
        let recovered = chain.sync_in_mode(&store, 106, mode).await;
        assert!(
            recovered.is_ok(),
            "sync after blocks up to {committed} were replaced: {recovered:?}"
        );
        assert!(recovered.unwrap() == chain.clean_snapshot(106).await);
    }
}

/// Cutting the journal and purging what was discovered in the cut blocks are separate commits.
#[tokio::test]
async fn a_rollback_that_stops_before_the_purge_is_finished_later() {
    for reopen in [false, true] {
        let chain = ReorgAfterBlock100::start().await;
        let dir = TempDir::new().unwrap();
        let mut store = chain.store_at_block_100(&dir).await;
        chain.sync(&store, 102).await.unwrap();
        let factory = Address::repeat_byte(0xFA);
        store
            .set_factory_watermark(Chain::Base, factory, 102)
            .unwrap();
        let old_branch_pool = hpm_indexer::PersistedDiscoveredPool {
            discovered_block: 101,
            factory_address: AddressBytes::from(factory),
            fee_cap_ppm: 0,
            seed: hpm_indexer::ArchivedPoolSeedPayload::from_seed(&PoolSeed::UniV2 {
                address: Address::repeat_byte(0xAB),
                token0: REORG_WETH,
                token1: REORG_USDC,
                fee_bps: 30,
                gas_overhead: 90_000,
                expected_codehash: None,
            }),
        };
        store
            .upsert_discovered_pools(Chain::Base, &[old_branch_pool])
            .unwrap();

        // The rollback cuts the journal and then fails to replace the published snapshot.
        chain.switch_branch();
        let latest = dir.path().join("snapshots/latest-chain-8453.rkyv");
        let aside = dir.path().join("aside.rkyv");
        std::fs::rename(&latest, &aside).unwrap();
        std::fs::create_dir_all(latest.join("in-the-way")).unwrap();
        chain.sync(&store, 101).await.unwrap_err();
        let tip = store.journal().latest_block(Chain::Base).unwrap().unwrap();
        assert_eq!(tip.block_number, 100, "the journal was cut");
        std::fs::remove_dir_all(&latest).unwrap();
        std::fs::rename(&aside, &latest).unwrap();

        if reopen {
            drop(store);
            store = IndexerStore::open(dir.path()).unwrap();
        } else {
            chain.sync(&store, 100).await.unwrap();
        }
        let watermark = store.get_factory_watermark(Chain::Base, factory).unwrap();
        assert_eq!(watermark, Some(100), "reopen: {reopen}");
        let pools = store.load_discovered_pools(Chain::Base).unwrap();
        assert!(pools.is_empty(), "reopen: {reopen}, kept {pools:?}");
        assert_eq!(
            chain.sync(&store, 106).await.unwrap(),
            chain.clean_snapshot(106).await
        );
    }
}

#[tokio::test]
async fn w3_balancer_stable_erc4626_max_deposit_univ4_emitter_dynamic_fee_and_clmm_tvl() {
    let mut mock = MockRpcState::default();
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let wbtc = address!("0000000000000000000000000000000000008001");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let vault_share = address!("0000000000000000000000000000000000008002");
    let bal_vault = address!("0000000000000000000000000000000000008003");
    let bal_bad_pool = address!("0000000000000000000000000000000000008004");
    let bal_stable_pool = address!("0000000000000000000000000000000000008005");
    let v4_sv = address!("0000000000000000000000000000000000008006");
    let v4_pm = address!("0000000000000000000000000000000000008007");
    let v3_wbtc_usdc = address!("0000000000000000000000000000000000008008");
    let spoofed_emitter = address!("0000000000000000000000000000000000008099");

    for a in [
        vault_share,
        bal_bad_pool,
        bal_stable_pool,
        v4_sv,
        v3_wbtc_usdc,
        spoofed_emitter,
    ] {
        mock.code_by_addr.insert(a, good_code.clone());
    }
    let b100 = synthetic_block(100, 0x30, B256::repeat_byte(0x2F), 1_750_000_000);
    let b101 = synthetic_block(101, 0x31, b100.hash, 1_750_000_010);
    let b102 = synthetic_block(102, 0x32, b101.hash, 1_750_000_020);
    mock.put_block(b100.clone());
    mock.put_block(b101.clone());
    mock.put_block(b102.clone());

    let bad_pid = B256::repeat_byte(0x41);
    let stable_pid = B256::repeat_byte(0x42);

    // 1. Balancer pool where BOTH getNormalizedWeights AND getAmplificationParameter revert -> REJECTED!
    mock.set_call_ok(
        b100.hash,
        bal_vault,
        balancer_ext::getPoolTokensCall { poolId: bad_pid }.abi_encode(),
        balancer_ext::getPoolTokensCall::abi_encode_returns(&balancer_ext::getPoolTokensReturn {
            tokens: vec![wbtc, usdc],
            balances: vec![U256::from(100_000_000u64), U256::from(100_000_000_000u64)],
            lastChangeBlock: U256::from(100u64),
        }),
    );
    mock.set_call_revert(
        b100.hash,
        bal_bad_pool,
        balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
    );
    mock.set_call_ok(
        b100.hash,
        bal_bad_pool,
        balancer_ext::getScalingFactorsCall {}.abi_encode(),
        balancer_ext::getScalingFactorsCall::abi_encode_returns(&vec![
            U256::from(10_000_000_000u64),
            U256::from(1_000_000_000_000u64),
        ]),
    );
    mock.set_call_ok(
        b100.hash,
        bal_bad_pool,
        balancer_ext::getSwapFeePercentageCall {}.abi_encode(),
        balancer_ext::getSwapFeePercentageCall::abi_encode_returns(&U256::from(
            1_000_000_000_000_000u64,
        )),
    );
    mock.set_call_revert(
        b100.hash,
        bal_bad_pool,
        balancer_ext::getAmplificationParameterCall {}.abi_encode(),
    );

    // 2. Valid Balancer StablePool at b100 (amp=200), whose getAmplificationParameter reverts at b101!
    for bh in [b100.hash, b101.hash, b102.hash] {
        mock.set_call_ok(
            bh,
            bal_vault,
            balancer_ext::getPoolTokensCall { poolId: stable_pid }.abi_encode(),
            balancer_ext::getPoolTokensCall::abi_encode_returns(
                &balancer_ext::getPoolTokensReturn {
                    tokens: vec![wbtc, usdc],
                    balances: vec![U256::from(100_000_000u64), U256::from(100_000_000_000u64)],
                    lastChangeBlock: U256::from(100u64),
                },
            ),
        );
        mock.set_call_revert(
            bh,
            bal_stable_pool,
            balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
        );
        mock.set_call_ok(
            bh,
            bal_stable_pool,
            balancer_ext::getScalingFactorsCall {}.abi_encode(),
            balancer_ext::getScalingFactorsCall::abi_encode_returns(&vec![
                U256::from(10_000_000_000u64),
                U256::from(1_000_000_000_000u64),
            ]),
        );
        mock.set_call_ok(
            bh,
            bal_stable_pool,
            balancer_ext::getSwapFeePercentageCall {}.abi_encode(),
            balancer_ext::getSwapFeePercentageCall::abi_encode_returns(&U256::from(
                400_000_000_000_000u64,
            )),
        );
        mock.set_call_ok(
            bh,
            bal_stable_pool,
            balancer_ext::getVaultCall {}.abi_encode(),
            balancer_ext::getVaultCall::abi_encode_returns(&bal_vault),
        );
        mock.set_call_ok(
            bh,
            bal_stable_pool,
            balancer_ext::getPoolIdCall {}.abi_encode(),
            balancer_ext::getPoolIdCall::abi_encode_returns(&stable_pid),
        );
    }
    mock.set_call_ok(
        b100.hash,
        bal_stable_pool,
        balancer_ext::getAmplificationParameterCall {}.abi_encode(),
        balancer_ext::getAmplificationParameterCall::abi_encode_returns(
            &balancer_ext::getAmplificationParameterReturn {
                value: U256::from(200_000u64),
                isUpdating: false,
                precision: U256::from(1_000u64),
            },
        ),
    );
    mock.set_call_ok(
        b101.hash,
        bal_stable_pool,
        balancer_ext::getAmplificationParameterCall {}.abi_encode(),
        balancer_ext::getAmplificationParameterCall::abi_encode_returns(
            &balancer_ext::getAmplificationParameterReturn {
                value: U256::from(200_000u64),
                isUpdating: false,
                precision: U256::from(1_000u64),
            },
        ),
    );
    // At b102, StablePool's getAmplificationParameter reverts!
    mock.set_call_revert(
        b102.hash,
        bal_stable_pool,
        balancer_ext::getAmplificationParameterCall {}.abi_encode(),
    );

    // 3. ERC-4626 vault whose `maxDeposit(0)` reverts -> MUST fail closed to `U256::ZERO` (never MAX)!
    for bh in [b100.hash, b101.hash, b102.hash] {
        mock.set_call_ok(
            bh,
            vault_share,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(5_000_000_000u64)),
        );
        mock.set_call_ok(
            bh,
            vault_share,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(5_000_000_000u64)),
        );
        mock.set_call_revert(
            bh,
            vault_share,
            erc4626_abi::maxDepositCall {
                receiver: Address::ZERO,
            }
            .abi_encode(),
        );
        mock.set_call_ok(
            bh,
            usdc,
            erc20_abi::balanceOfCall {
                account: vault_share,
            }
            .abi_encode(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(5_000_000_000u64)),
        );
    }

    // 4. UniV4 dynamic-fee pool (`fee == 0x800000`, `lpFee == 0`) -> effective_fee == 0 (never 0x800000)!
    let v4_key = UniV4PoolKey {
        currency0: AddressBytes::from(wbtc),
        currency1: AddressBytes::from(usdc),
        fee: 0x80_0000,
        tick_spacing: 60,
        hooks: AddressBytes::from(Address::ZERO),
    };
    let v4_pid = compute_univ4_pool_id(&v4_key).unwrap();
    mock.set_call_ok(
        b100.hash,
        v4_sv,
        uni_v4_abi::getSlot0Call { poolId: v4_pid }.abi_encode(),
        uni_v4_abi::getSlot0Call::abi_encode_returns(&uni_v4_abi::getSlot0Return {
            sqrtPriceX96: Uint::<160, 3>::from(31u128 << 96),
            tick: Signed::<24, 1>::ZERO,
            protocolFee: Uint::<24, 1>::ZERO,
            lpFee: Uint::<24, 1>::ZERO,
        }),
    );
    mock.set_call_ok(
        b100.hash,
        v4_sv,
        uni_v4_abi::getLiquidityCall { poolId: v4_pid }.abi_encode(),
        uni_v4_abi::getLiquidityCall::abi_encode_returns(&158_000_000_000u128),
    );

    // 5. WBTC (8 dec, $100k) / USDC (6 dec, $1) UniV3 CLMM pool with L = 1.58e11 ($10M TVL!).
    //    Old code compared raw L (1.58e11) against min_liquid_tier_e18 (1e21 = $1000) and PRUNED it!
    mock.set_call_ok(
        b100.hash,
        v3_wbtc_usdc,
        uni_v3_abi::slot0Call {}.abi_encode(),
        uni_v3_abi::slot0Call::abi_encode_returns(&uni_v3_abi::slot0Return {
            sqrtPriceX96: Uint::<160, 3>::from(31u128 << 96),
            tick: Signed::<24, 1>::ZERO,
            observationIndex: 0,
            observationCardinality: 1,
            observationCardinalityNext: 1,
            feeProtocol: 0,
            unlocked: true,
        }),
    );
    mock.set_call_ok(
        b100.hash,
        v3_wbtc_usdc,
        univ3_ext::liquidityCall {}.abi_encode(),
        univ3_ext::liquidityCall::abi_encode_returns(&158_000_000_000u128),
    );
    mock.set_call_ok(
        b100.hash,
        v3_wbtc_usdc,
        univ3_ext::feeCall {}.abi_encode(),
        univ3_ext::feeCall::abi_encode_returns(&Uint::<24, 1>::from(3_000u32)),
    );
    mock.set_call_ok(
        b100.hash,
        v3_wbtc_usdc,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        univ3_ext::tickSpacingCall::abi_encode_returns(&Signed::<24, 1>::try_from(60).unwrap()),
    );

    // At b101, emit a SPOOFED UniV4 Swap log from `v3_wbtc_usdc` (a watched pool, NOT `v4_pm`)!
    // MUST be ignored (never mutate UniV4 state)!
    let spoofed_v4_swap = uni_v4_abi::Swap {
        id: v4_pid,
        sender: Address::repeat_byte(0xAA),
        amount0: 0,
        amount1: 0,
        sqrtPriceX96: Uint::<160, 3>::from(999u128 << 96),
        liquidity: 1,
        tick: Signed::<24, 1>::try_from(500).unwrap(),
        fee: Uint::<24, 1>::ZERO,
    };
    mock.logs.push(MockLogEntry {
        block_number: 101,
        block_hash: b101.hash,
        tx_hash: B256::repeat_byte(0xE1),
        tx_index: 0,
        log_index: 0,
        address: v3_wbtc_usdc,
        topics: vec![uni_v4_abi::Swap::SIGNATURE_HASH, v4_pid, B256::ZERO],
        data: spoofed_v4_swap.encode_data(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tokens = vec![
        TokenSeed {
            address: wbtc,
            decimals: 8,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 100_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: vault_share,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::VaultShare,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ];
    let pools = vec![
        PoolSeed::Balancer {
            address: bal_bad_pool,
            vault_binding: BalancerVaultBinding::V2 {
                vault: bal_vault,
                pool_id: bad_pid,
            },
            tokens: vec![wbtc, usdc],
            expected_codehash: None,
        },
        PoolSeed::Balancer {
            address: bal_stable_pool,
            vault_binding: BalancerVaultBinding::V2 {
                vault: bal_vault,
                pool_id: stable_pid,
            },
            tokens: vec![wbtc, usdc],
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault: vault_share,
            asset: usdc,
            share: vault_share,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
        PoolSeed::UniV4 {
            state_view: v4_sv,
            pool_manager: v4_pm,
            pool_key: v4_key,
            hook_policy: HookPolicy::Hookless,
            tick_window_words: 1,
            expected_codehash: None,
        },
        PoolSeed::UniV3 {
            address: v3_wbtc_usdc,
            token0: wbtc,
            token1: usdc,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 1,
            expected_codehash: None,
        },
    ];
    let cfg = HydrationConfig {
        chain: Chain::Base,
        bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
        tick_mode: TickHydrationMode::HeaderOnly,
        // $1,000 minimum liquid tier (>> raw virtual liquidity L = 1.58e11!)
        min_liquid_tier_e18: 1_000_000_000_000_000_000_000,
    };
    let h100 = client
        .fetch_snapshot_header(Chain::Base, alloy_eips::BlockNumberOrTag::Number(100))
        .await
        .unwrap();
    let hyd = hydrate_pool_snapshot(&client, &h100, &cfg, &tokens, &pools, None)
        .await
        .unwrap();

    // Balancer pool with both weights & amp failing MUST be rejected!
    assert!(hyd.rejected_pools.iter().any(|r| r.address == bal_bad_pool));
    assert_eq!(hyd.snapshot.balancer.addresses.len(), 1);
    assert_eq!(hyd.snapshot.balancer.amplification, vec![200]);
    // ERC-4626 reverting maxDeposit MUST fail closed to ZERO!
    assert_eq!(
        hyd.snapshot.erc4626.max_deposit.first().unwrap().to_u256(),
        U256::ZERO
    );
    // UniV4 dynamic-fee pool with lpFee == 0 MUST have fee_ppm == 0 (never 0x800000)!
    assert_eq!(hyd.snapshot.uni_v4.clmm.fee_ppm, vec![0]);
    // WBTC/USDC CLMM pool MUST be included in `liquid_tier_pools` (NOT pruned by raw L)!
    let v3_pid = *hyd.snapshot.uni_v3.pool_ids.first().unwrap();
    assert!(
        hyd.snapshot.bitmaps.liquid_tier_pools.contains(v3_pid.0),
        "WBTC/USDC CLMM pool with $10M virtual TVL must pass $1k liquid tier!"
    );

    let dir = TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hyd.snapshot.as_ref()))
        .unwrap();
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());

    // Sync to b101: spoofed UniV4 Swap emitted by `v3_wbtc_usdc` MUST be ignored!
    let rep101 = engine.sync_to_block(Chain::Base, 101).await.unwrap();
    assert_eq!(rep101.snapshot.uni_v4.clmm.tick, vec![0]);
    assert_eq!(rep101.snapshot.uni_v4.clmm.liquidity, vec![158_000_000_000]);

    // Sync to b102: StablePool `getAmplificationParameter` reverts -> MUST fail closed!
    assert!(
        engine.sync_to_block(Chain::Base, 102).await.is_err(),
        "Balancer StablePool amplification revert on refresh MUST fail closed"
    );

    // Replace b102 with valid amp + malformed watched UniV3 Swap log -> MUST fail with AbiDecode!
    {
        let mut w = state.write();
        w.set_call_ok(
            b102.hash,
            bal_stable_pool,
            balancer_ext::getAmplificationParameterCall {}.abi_encode(),
            balancer_ext::getAmplificationParameterCall::abi_encode_returns(
                &balancer_ext::getAmplificationParameterReturn {
                    value: U256::from(200_000u64),
                    isUpdating: false,
                    precision: U256::from(1_000u64),
                },
            ),
        );
        w.logs.push(MockLogEntry {
            block_number: 102,
            block_hash: b102.hash,
            tx_hash: B256::repeat_byte(0xE2),
            tx_index: 0,
            log_index: 0,
            address: v3_wbtc_usdc,
            topics: vec![uni_v3_abi::Swap::SIGNATURE_HASH, B256::ZERO, B256::ZERO],
            data: vec![0xde, 0xad],
        });
    }
    let err = engine.sync_to_block(Chain::Base, 102).await.unwrap_err();
    assert!(
        matches!(err, IndexerError::AbiDecode { .. }),
        "malformed watched-pool log must return IndexerError::AbiDecode, got {err:?}"
    );
}

#[tokio::test]
async fn w3_discovery_protects_aave_from_bogus_erc20_ignores_spam_nfts_and_rejects_moonwell_err() {
    use hpm_protocols::abi::moonwell as moonwell_abi;

    let registry = load_workspace_registry().unwrap();
    let aave_pool = registry
        .iter_contracts()
        .find(|c| c.chain_id == Chain::Base.chain_id() && c.id.as_str() == "aave_v3_pool_base")
        .unwrap()
        .address;
    let moonwell_comp = registry
        .iter_contracts()
        .find(|c| {
            c.chain_id == Chain::Base.chain_id() && c.id.as_str() == "moonwell_comptroller_base"
        })
        .unwrap()
        .address;
    let wallet = address!("7777777777777777777777777777777777777777");
    let spam_nft = address!("0000000000000000000000000000000000009999");

    let blk = synthetic_block(200, 0x51, B256::repeat_byte(0x50), 1_750_000_000);
    let bh = blk.hash;
    let mut mock = MockRpcState::default();
    mock.put_block(blk);

    // 1. Wallet has an AaveV3.Supply event emitted by `aave_pool` (which puts `aave_pool` in
    //    `touched_contracts`) AND `aave_pool.balanceOf(wallet)` REVERTS!
    let supply = aave_v3_abi::Supply {
        reserve: address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        user: wallet,
        onBehalfOf: wallet,
        amount: U256::from(1_000_000_000u64),
        referralCode: 0,
    };
    mock.logs.push(MockLogEntry {
        block_number: 195,
        block_hash: bh,
        tx_hash: B256::repeat_byte(0x91),
        tx_index: 0,
        log_index: 0,
        address: aave_pool,
        topics: vec![
            aave_v3_abi::Supply::SIGNATURE_HASH,
            B256::left_padding_from(supply.reserve.as_slice()),
            B256::left_padding_from(wallet.as_slice()),
            B256::ZERO,
        ],
        data: supply.encode_data(),
    });
    mock.set_call_ok(
        bh,
        aave_pool,
        aave_v3_abi::getUserAccountDataCall { user: wallet }.abi_encode(),
        aave_v3_abi::getUserAccountDataCall::abi_encode_returns(
            &aave_v3_abi::getUserAccountDataReturn {
                totalCollateralBase: U256::from(50_000_000_000u64),
                totalDebtBase: U256::from(10_000_000_000u64),
                availableBorrowsBase: U256::from(30_000_000_000u64),
                currentLiquidationThreshold: U256::from(8_250u64),
                ltv: U256::from(8_000u64),
                healthFactor: U256::from(4_000_000_000_000_000_000u128),
            },
        ),
    );
    mock.set_call_revert(
        bh,
        aave_pool,
        erc20_abi::balanceOfCall { account: wallet }.abi_encode(),
    );

    // 2. Spam/non-CLMM ERC-721 Transfer to wallet from unverified contract `spam_nft`!
    mock.logs.push(MockLogEntry {
        block_number: 196,
        block_hash: bh,
        tx_hash: B256::repeat_byte(0x92),
        tx_index: 0,
        log_index: 1,
        address: spam_nft,
        topics: vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            B256::ZERO,
            B256::left_padding_from(wallet.as_slice()),
            B256::from(U256::from(42u64).to_be_bytes::<32>()),
        ],
        data: Vec::new(),
    });

    // 3. Moonwell Comptroller returns `err == 13` (oracle failure) -> MUST fail closed as Unverified!
    mock.set_call_ok(
        bh,
        moonwell_comp,
        moonwell_abi::getAccountLiquidityCall { account: wallet }.abi_encode(),
        moonwell_abi::getAccountLiquidityCall::abi_encode_returns(
            &moonwell_abi::getAccountLiquidityReturn {
                err: U256::from(13u64),
                liquidity: U256::from(999_000_000u64),
                shortfall: U256::ZERO,
            },
        ),
    );

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let mut req = WalletDiscoveryRequest::new(Chain::Base, wallet, 190, 200);
    req.protocols = vec![ProtocolId::AaveV3, ProtocolId::MoonwellCore];
    let rep = discover_wallet_positions(&client, &registry, None, &req)
        .await
        .unwrap();

    // Aave collateral MUST remain Known(50_000_000_000) — NOT clobbered to Unavailable by balanceOf!
    let aave_pos = rep
        .positions
        .iter()
        .find(|p| p.contract == aave_pool)
        .expect("Aave position present");
    assert_eq!(aave_pos.status, PositionActivityStatus::Active);
    assert_eq!(
        aave_pos.balance_or_shares,
        Known::Known(U256::from(50_000_000_000u64))
    );

    // Non-CLMM spam NFT MUST NOT produce a fake ClmmNft position!
    assert!(
        !rep.positions.iter().any(|p| p.contract == spam_nft),
        "non-CLMM ERC-721 spam NFT must NOT be probed as ClmmNft or ERC-20"
    );

    // Moonwell `err != 0` MUST fail closed as Unverified with Unavailable balance!
    let mw_pos = rep
        .positions
        .iter()
        .find(|p| p.contract == moonwell_comp)
        .expect("Moonwell failed probe surfaces honestly");
    assert_eq!(mw_pos.status, PositionActivityStatus::Unverified);
    assert_eq!(
        mw_pos.balance_or_shares,
        Known::Unavailable(UnavailableReason::ViewCallReverted)
    );
}

#[tokio::test]
async fn w3_history_checkpoint_fingerprint_includes_scan_from_for_wider_lookbacks() {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("8888888888888888888888888888888888888888");
    let early_token = address!("0000000000000000000000000000000000007701");
    let base_usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");

    let mut mock = MockRpcState::default();
    let base_ts = 1_760_000_000u64;
    let mut prev = B256::ZERO;
    let mut hashes = BTreeMap::new();
    for b in 500u64..=2000u64 {
        let hash = keccak256((b + 900_000).to_be_bytes());
        mock.put_block(MockBlock {
            number: b,
            hash,
            parent_hash: prev,
            state_root: keccak256((b + 950_000).to_be_bytes()),
            timestamp: base_ts + (b - 500) * 10,
            base_fee: 1_000_000,
        });
        hashes.insert(b, hash);
        prev = hash;
    }

    // Wallet acquired `early_token` at block 600 (BEFORE narrow scan `[1000, 2000]`)!
    mock.logs.push(MockLogEntry {
        block_number: 600,
        block_hash: *hashes.get(&600).unwrap(),
        tx_hash: B256::repeat_byte(0xAA),
        tx_index: 0,
        log_index: 0,
        address: early_token,
        topics: vec![
            erc20_abi::Transfer::SIGNATURE_HASH,
            B256::ZERO,
            B256::left_padding_from(wallet.as_slice()),
        ],
        data: U256::from(7_777u64).to_be_bytes::<32>().to_vec(),
    });
    for b in [500u64, 1000, 2000] {
        mock.set_call_ok(
            *hashes.get(&b).unwrap(),
            early_token,
            erc20_abi::balanceOfCall { account: wallet }.abi_encode(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(if b >= 600 {
                7_777u64
            } else {
                0
            })),
        );
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let dir = TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();

    // 1. Narrow scan covering blocks [1000, 2000]: populates cache at block 2000 WITHOUT `early_token`!
    let mut narrow_req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts + 500 * 10,
        base_ts + 1500 * 10,
        CheckpointCadence::CustomIntervalSecs(10_000),
        500..=2000,
        AssetId::erc20(Chain::Base, base_usdc),
    );
    narrow_req.protocols = vec![ProtocolId::Weth];
    let narrow_out = reconstruct_wallet_history(&client, &registry, &store, &narrow_req)
        .await
        .unwrap();
    let narrow_cp2000 = narrow_out.checkpoints.last().unwrap();
    assert_eq!(narrow_cp2000.block_ref.number, 2000);
    assert!(
        !narrow_cp2000
            .balances
            .iter()
            .any(|b| b.contract == early_token)
    );

    // 2. Wider scan covering blocks [500, 2000]: MUST NOT get a stale narrow-scan cache hit at
    //    block 2000, and MUST discover `early_token` with balance 7_777!
    let mut wide_req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 1500 * 10,
        CheckpointCadence::CustomIntervalSecs(15_000),
        500..=2000,
        AssetId::erc20(Chain::Base, base_usdc),
    );
    wide_req.protocols = vec![ProtocolId::Weth];
    let wide_out = reconstruct_wallet_history(&client, &registry, &store, &wide_req)
        .await
        .unwrap();
    let wide_cp2000 = wide_out.checkpoints.last().unwrap();
    assert_eq!(wide_cp2000.block_ref.number, 2000);
    assert_eq!(wide_cp2000.origin, CacheOrigin::RpcArchive);
    assert!(
        wide_cp2000
            .balances
            .iter()
            .any(|b| b.contract == early_token && b.quantity == Known::Known(U256::from(7_777u64))),
        "wider lookback must NOT serve incomplete narrow-scan checkpoint cache!"
    );

    // The deferred probe must persist the newly computed fingerprint, never
    // the rejected narrow one. The next wide request should hit both rows.
    let warm = reconstruct_wallet_history(&client, &registry, &store, &wide_req)
        .await
        .unwrap();
    assert!(
        warm.checkpoints
            .iter()
            .all(|cp| cp.origin == CacheOrigin::RedbCache)
    );
    assert_eq!(
        warm.checkpoints.last().unwrap().balances,
        wide_cp2000.balances
    );
}

#[test]
fn w7_reset_chain_state_for_rehydrate_clears_journal_and_discovery_cleanly_across_reopen() {
    use hpm_domain::BlockRef;
    use hpm_pool_state::{
        PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolLocator, PoolSnapshotHeader, TokenId,
        TokenMeta,
    };

    let dir = TempDir::new().unwrap();

    let base_b1000 = BlockRef {
        chain: Chain::Base,
        number: 1_000,
        hash: B256::repeat_byte(0x10),
        parent_hash: B256::repeat_byte(0x09),
        state_root: B256::repeat_byte(0x01),
        timestamp: 1_795_000_000,
    };
    let base_b1001 = BlockRef {
        chain: Chain::Base,
        number: 1_001,
        hash: B256::repeat_byte(0x11),
        parent_hash: base_b1000.hash,
        state_root: B256::repeat_byte(0x02),
        timestamp: 1_795_000_002,
    };
    let arb_b2000 = BlockRef {
        chain: Chain::ArbitrumOne,
        number: 2_000,
        hash: B256::repeat_byte(0x20),
        parent_hash: B256::repeat_byte(0x1F),
        state_root: B256::repeat_byte(0x03),
        timestamp: 1_795_000_000,
    };
    // Brand-new forked/rehydrated Base snapshot at a higher block with unrelated parent hash
    // (previously caused `JournalIntegrity` mismatch on reopen when old journal remained!).
    let base_rehydrated_b1050 = BlockRef {
        chain: Chain::Base,
        number: 1_050,
        hash: B256::repeat_byte(0x99),
        parent_hash: B256::repeat_byte(0x98),
        state_root: B256::repeat_byte(0x04),
        timestamp: 1_795_000_100,
    };

    let make_snap = |block: BlockRef, r0: u128| {
        let token_a = address!("1111111111111111111111111111111111111111");
        let token_b = address!("2222222222222222222222222222222222222222");
        let pool_addr = address!("3333333333333333333333333333333333333333");
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(token_a),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(token_b),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let loc = PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: PoolFlags::new(
                PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
            ),
            row_index: 0,
        };
        let csr = PoolGraphCsr::build(2, &[&[TokenId(0), TokenId(1)]], vec![loc]).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );
        snap.uni_v2.pool_ids.push(PoolId(0));
        snap.uni_v2.addresses.push(AddressBytes::from(pool_addr));
        snap.uni_v2.reserve0.push(r0);
        snap.uni_v2.reserve1.push(r0);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(90_000);
        snap.validate_invariants().unwrap();
        snap
    };

    let factory = address!("F100000000000000000000000000000000000001");
    let pool_seed = hpm_indexer::PersistedDiscoveredPool {
        discovered_block: 1_000,
        factory_address: AddressBytes::from(factory),
        fee_cap_ppm: 3_000,
        seed: hpm_indexer::ArchivedPoolSeedPayload::UniV2 {
            address: AddressBytes::from(address!("3333333333333333333333333333333333333333")),
            token0: AddressBytes::from(address!("1111111111111111111111111111111111111111")),
            token1: AddressBytes::from(address!("2222222222222222222222222222222222222222")),
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
    };

    {
        let store = IndexerStore::open(dir.path()).unwrap();
        let _ = store
            .publish_snapshot(Chain::Base, make_snap(base_b1000, 1_000))
            .unwrap();
        let _ = store
            .publish_snapshot(Chain::ArbitrumOne, make_snap(arb_b2000, 2_000))
            .unwrap();

        // Populate Base & Arbitrum journals + discovery metadata
        for (chain, blk) in [
            (Chain::Base, base_b1000),
            (Chain::Base, base_b1001),
            (Chain::ArbitrumOne, arb_b2000),
        ] {
            let hdr = BlockHeaderRecord {
                block_number: blk.number,
                block_hash: B256Bytes::from(blk.hash),
                parent_hash: B256Bytes::from(blk.parent_hash),
                state_root: B256Bytes::from(blk.state_root),
                timestamp: blk.timestamp,
                base_fee_per_gas: 1,
            };
            let delta = ReversibleBlockDelta {
                block_number: blk.number,
                block_hash: B256Bytes::from(blk.hash),
                parent_hash: B256Bytes::from(blk.parent_hash),
                uni_v2_deltas: Vec::new(),
                clmm_deltas: Vec::new(),
            };
            let aux = ReversibleAuxiliaryDelta {
                block_number: blk.number,
                block_hash: B256Bytes::from(blk.hash),
                aero_v2_deltas: Vec::new(),
                erc4626_deltas: Vec::new(),
                clmm_tick_net_deltas: Vec::new(),
                curve_ng_deltas: Vec::new(),
                balancer_deltas: Vec::new(),
                pendle_deltas: Vec::new(),
                extended_pool_deltas: Vec::new(),
                structural_swap: None,
            };
            store
                .append_block_delta_atomic(chain, hdr, &delta, &aux)
                .unwrap();
        }
        store
            .upsert_discovered_pools(Chain::Base, std::slice::from_ref(&pool_seed))
            .unwrap();
        store
            .upsert_discovered_pools(Chain::ArbitrumOne, std::slice::from_ref(&pool_seed))
            .unwrap();
        store
            .set_factory_watermark(Chain::Base, factory, 1_001)
            .unwrap();
        store
            .set_factory_watermark(Chain::ArbitrumOne, factory, 2_000)
            .unwrap();

        // Reset ONLY Chain::Base for full rehydrate / deep-reorg recovery!
        store.reset_chain_state_for_rehydrate(Chain::Base).unwrap();

        // Base state is completely wiped:
        assert!(store.active_snapshot(Chain::Base).is_none());
        assert!(store.journal().latest_block(Chain::Base).unwrap().is_none());
        assert!(
            store
                .journal()
                .current_generation(Chain::Base)
                .unwrap()
                .is_none()
        );
        assert_eq!(store.load_discovered_pools(Chain::Base).unwrap().len(), 0);
        assert!(
            store
                .get_factory_watermark(Chain::Base, factory)
                .unwrap()
                .is_none()
        );
        assert!(
            !store
                .snapshot_dir()
                .join(format!("latest-chain-{}.rkyv", Chain::Base.chain_id().0))
                .exists()
        );

        // Arbitrum state is 100% untouched!
        assert_eq!(
            store
                .active_snapshot(Chain::ArbitrumOne)
                .unwrap()
                .header
                .block_number,
            2_000
        );
        assert_eq!(
            store
                .journal()
                .latest_block(Chain::ArbitrumOne)
                .unwrap()
                .unwrap()
                .block_number,
            2_000
        );
        assert_eq!(
            store
                .load_discovered_pools(Chain::ArbitrumOne)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .get_factory_watermark(Chain::ArbitrumOne, factory)
                .unwrap(),
            Some(2_000)
        );

        // Publish brand-new forked/rehydrated Base snapshot at block 1050!
        let _ = store
            .publish_snapshot(Chain::Base, make_snap(base_rehydrated_b1050, 5_000))
            .unwrap();
    }

    // Reopen fresh IndexerStore from disk: MUST reconcile cleanly with ZERO JournalIntegrity error!
    let reopened = IndexerStore::open(dir.path()).unwrap();
    let base_snap = reopened
        .reconcile_snapshot_with_journal(Chain::Base)
        .unwrap()
        .expect("rehydrated Base snapshot must survive reopen");
    assert_eq!(base_snap.header.block_number, 1_050);
    assert_eq!(
        base_snap.header.block_hash.to_b256(),
        base_rehydrated_b1050.hash
    );
    assert_eq!(base_snap.uni_v2.reserve0.first().copied(), Some(5_000));

    let arb_snap = reopened
        .reconcile_snapshot_with_journal(Chain::ArbitrumOne)
        .unwrap()
        .expect("untouched Arbitrum snapshot must survive reopen");
    assert_eq!(arb_snap.header.block_number, 2_000);
}

#[test]
fn w7b_open_resetting_chain_recovers_from_journal_integrity_mismatch_and_unlinks_snapshots_first() {
    use hpm_pool_state::{
        PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolLocator, PoolSnapshotHeader, TokenId,
        TokenMeta,
    };
    let dir = TempDir::new().unwrap();
    let base_b1000 = synthetic_block(1_000, 0x10, B256::repeat_byte(0x09), 1_750_000_000);
    let base_b1001 = synthetic_block(1_001, 0x11, base_b1000.hash, 1_750_000_002);
    let base_corrupt_b1001 = synthetic_block(1_001, 0xEE, base_b1000.hash, 1_750_000_002);
    let base_rehydrated_b1050 =
        synthetic_block(1_050, 0x50, B256::repeat_byte(0x4F), 1_750_000_100);
    let arb_b2000 = synthetic_block(2_000, 0x20, B256::repeat_byte(0x1F), 1_750_000_000);

    let make_snap = |blk: &MockBlock, cid: u64, r0: u128| -> PoolSnapshot {
        let asset_a = address!("1111111111111111111111111111111111111111");
        let asset_b = address!("2222222222222222222222222222222222222222");
        let pool_addr = address!("3333333333333333333333333333333333333333");
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(asset_a),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(asset_b),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let csr = PoolGraphCsr::build(
            2,
            &[&[TokenId(0), TokenId(1)]],
            vec![PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: PoolFlags::new(
                    PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
                ),
                row_index: 0,
            }],
        )
        .unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader {
            chain_id: cid,
            block_number: blk.number,
            block_hash: B256Bytes::from(blk.hash),
            parent_hash: B256Bytes::from(blk.parent_hash),
            state_root: B256Bytes::from(blk.state_root),
            timestamp: blk.timestamp,
        };
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        snap.uni_v2.pool_ids.push(PoolId(0));
        snap.uni_v2.addresses.push(AddressBytes::from(pool_addr));
        snap.uni_v2.reserve0.push(r0);
        snap.uni_v2.reserve1.push(r0);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(90_000);
        snap.validate_invariants().unwrap();
        snap
    };

    {
        let store = IndexerStore::open(dir.path()).unwrap();
        let _ = store
            .publish_snapshot(
                Chain::Base,
                make_snap(&base_b1000, Chain::Base.chain_id().0, 1_000),
            )
            .unwrap();
        let _ = store
            .publish_snapshot(
                Chain::ArbitrumOne,
                make_snap(&arb_b2000, Chain::ArbitrumOne.chain_id().0, 2_000),
            )
            .unwrap();

        for (chain, blk) in [
            (Chain::Base, &base_b1000),
            (Chain::Base, &base_b1001),
            (Chain::ArbitrumOne, &arb_b2000),
        ] {
            let hdr = BlockHeaderRecord {
                block_number: blk.number,
                block_hash: B256Bytes::from(blk.hash),
                parent_hash: B256Bytes::from(blk.parent_hash),
                state_root: B256Bytes::from(blk.state_root),
                timestamp: blk.timestamp,
                base_fee_per_gas: 1,
            };
            let delta = ReversibleBlockDelta {
                block_number: blk.number,
                block_hash: B256Bytes::from(blk.hash),
                parent_hash: B256Bytes::from(blk.parent_hash),
                uni_v2_deltas: Vec::new(),
                clmm_deltas: Vec::new(),
            };
            let aux = ReversibleAuxiliaryDelta {
                block_number: blk.number,
                block_hash: B256Bytes::from(blk.hash),
                aero_v2_deltas: Vec::new(),
                erc4626_deltas: Vec::new(),
                clmm_tick_net_deltas: Vec::new(),
                curve_ng_deltas: Vec::new(),
                balancer_deltas: Vec::new(),
                pendle_deltas: Vec::new(),
                extended_pool_deltas: Vec::new(),
                structural_swap: None,
            };
            store
                .append_block_delta_atomic(chain, hdr, &delta, &aux)
                .unwrap();
        }

        // Induce a real `JournalIntegrity` mismatch on disk: overwrite `latest-chain-8453.rkyv`
        // with a conflicting fork snapshot at block 1001 (hash 0xEE != journal tip 0x11).
        let corrupt_snap = make_snap(&base_corrupt_b1001, Chain::Base.chain_id().0, 9_999);
        let latest_base_path = store
            .snapshot_dir()
            .join(format!("latest-chain-{}.rkyv", Chain::Base.chain_id().0));
        corrupt_snap.write_rkyv_file(&latest_base_path).unwrap();
    }

    // 1. Normal `IndexerStore::open` MUST fail closed with `JournalIntegrity`!
    let normal_open_err = IndexerStore::open(dir.path()).unwrap_err();
    assert!(
        matches!(
            normal_open_err,
            IndexerError::PoolState(hpm_pool_state::PoolStateError::JournalIntegrity(_))
        ),
        "expected JournalIntegrity from normal open on mismatched snapshot/journal, got: {normal_open_err:?}"
    );

    // 2. `IndexerStore::open_resetting_chain` (used by `hpm index --full-rehydrate`) MUST recover
    //    cleanly BEFORE recovery runs, wiping ALL Base `.rkyv` files while keeping Arbitrum intact!
    {
        let recovered = IndexerStore::open_resetting_chain(dir.path(), Chain::Base).unwrap();
        assert!(recovered.active_snapshot(Chain::Base).is_none());
        assert!(
            recovered
                .journal()
                .latest_block(Chain::Base)
                .unwrap()
                .is_none()
        );
        let base_prefix = format!("chain-{}-block-", Chain::Base.chain_id().0);
        let remaining_base_files: Vec<String> = std::fs::read_dir(recovered.snapshot_dir())
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|name| {
                name.starts_with(&base_prefix)
                    || name == &format!("latest-chain-{}.rkyv", Chain::Base.chain_id().0)
            })
            .collect();
        assert!(
            remaining_base_files.is_empty(),
            "all Base snapshot .rkyv files must be unlinked during reset, found: {remaining_base_files:?}"
        );
        // Arbitrum remains 100% intact!
        assert_eq!(
            recovered
                .active_snapshot(Chain::ArbitrumOne)
                .unwrap()
                .header
                .block_number,
            2_000
        );

        // Publish brand-new rehydrated Base baseline snapshot at block 1050.
        let _ = recovered
            .publish_snapshot(
                Chain::Base,
                make_snap(&base_rehydrated_b1050, Chain::Base.chain_id().0, 7_777),
            )
            .unwrap();
    }

    // 3. Subsequent normal `IndexerStore::open` MUST succeed cleanly for BOTH chains!
    let reopened = IndexerStore::open(dir.path()).unwrap();
    let base_snap = reopened
        .reconcile_snapshot_with_journal(Chain::Base)
        .unwrap()
        .expect("rehydrated Base snapshot must load cleanly after recovery");
    assert_eq!(base_snap.header.block_number, 1_050);
    assert_eq!(base_snap.uni_v2.reserve0.first().copied(), Some(7_777));
    let arb_snap = reopened
        .reconcile_snapshot_with_journal(Chain::ArbitrumOne)
        .unwrap()
        .expect("sibling Arbitrum snapshot must survive Base recovery");
    assert_eq!(arb_snap.header.block_number, 2_000);
}

#[test]
fn w7c_open_purges_orphaned_journal_and_discovery_state_after_interrupted_reset() {
    use hpm_pool_state::{
        PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolLocator, PoolSnapshotHeader, TokenId,
        TokenMeta,
    };

    let dir = TempDir::new().unwrap();
    let base_b1000 = synthetic_block(1_000, 0x10, B256::repeat_byte(0x09), 1_750_000_000);
    let arb_b2000 = synthetic_block(2_000, 0x20, B256::repeat_byte(0x1F), 1_750_000_000);
    let factory = address!("F100000000000000000000000000000000000001");
    let pool_seed = hpm_indexer::PersistedDiscoveredPool {
        discovered_block: 1_000,
        factory_address: AddressBytes::from(factory),
        fee_cap_ppm: 3_000,
        seed: hpm_indexer::ArchivedPoolSeedPayload::UniV2 {
            address: AddressBytes::from(address!("3333333333333333333333333333333333333333")),
            token0: AddressBytes::from(address!("1111111111111111111111111111111111111111")),
            token1: AddressBytes::from(address!("2222222222222222222222222222222222222222")),
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
    };

    let make_snap = |blk: &MockBlock, cid: u64, r0: u128| -> PoolSnapshot {
        let asset_a = address!("1111111111111111111111111111111111111111");
        let asset_b = address!("2222222222222222222222222222222222222222");
        let pool_addr = address!("3333333333333333333333333333333333333333");
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(asset_a),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(asset_b),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let csr = PoolGraphCsr::build(
            2,
            &[&[TokenId(0), TokenId(1)]],
            vec![PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: PoolFlags::new(
                    PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
                ),
                row_index: 0,
            }],
        )
        .unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader {
            chain_id: cid,
            block_number: blk.number,
            block_hash: B256Bytes::from(blk.hash),
            parent_hash: B256Bytes::from(blk.parent_hash),
            state_root: B256Bytes::from(blk.state_root),
            timestamp: blk.timestamp,
        };
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        snap.uni_v2.pool_ids.push(PoolId(0));
        snap.uni_v2.addresses.push(AddressBytes::from(pool_addr));
        snap.uni_v2.reserve0.push(r0);
        snap.uni_v2.reserve1.push(r0);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(90_000);
        snap.validate_invariants().unwrap();
        snap
    };

    // Simulate a crash right after snapshot unlink (leaving stale journal + stale discovery
    // seeds/watermarks on disk for Chain::Base, while Chain::ArbitrumOne has a healthy snapshot!).
    {
        let store = IndexerStore::open(dir.path()).unwrap();
        let _ = store
            .publish_snapshot(
                Chain::Base,
                make_snap(&base_b1000, Chain::Base.chain_id().0, 1_000),
            )
            .unwrap();
        let _ = store
            .publish_snapshot(
                Chain::ArbitrumOne,
                make_snap(&arb_b2000, Chain::ArbitrumOne.chain_id().0, 2_000),
            )
            .unwrap();

        for (chain, blk) in [(Chain::Base, &base_b1000), (Chain::ArbitrumOne, &arb_b2000)] {
            let hdr = BlockHeaderRecord {
                block_number: blk.number,
                block_hash: B256Bytes::from(blk.hash),
                parent_hash: B256Bytes::from(blk.parent_hash),
                state_root: B256Bytes::from(blk.state_root),
                timestamp: blk.timestamp,
                base_fee_per_gas: 1,
            };
            let delta = ReversibleBlockDelta {
                block_number: blk.number,
                block_hash: B256Bytes::from(blk.hash),
                parent_hash: B256Bytes::from(blk.parent_hash),
                uni_v2_deltas: Vec::new(),
                clmm_deltas: Vec::new(),
            };
            let aux = ReversibleAuxiliaryDelta {
                block_number: blk.number,
                block_hash: B256Bytes::from(blk.hash),
                aero_v2_deltas: Vec::new(),
                erc4626_deltas: Vec::new(),
                clmm_tick_net_deltas: Vec::new(),
                curve_ng_deltas: Vec::new(),
                balancer_deltas: Vec::new(),
                pendle_deltas: Vec::new(),
                extended_pool_deltas: Vec::new(),
                structural_swap: None,
            };
            store
                .append_block_delta_atomic(chain, hdr, &delta, &aux)
                .unwrap();
            store
                .upsert_discovered_pools(chain, std::slice::from_ref(&pool_seed))
                .unwrap();
            store
                .set_factory_watermark(chain, factory, blk.number)
                .unwrap();
        }

        // Simulate crash immediately after Step 1 (unlinking Base snapshot file) BEFORE clearing
        // discovery metadata or journal!
        let latest_base = store
            .snapshot_dir()
            .join(format!("latest-chain-{}.rkyv", Chain::Base.chain_id().0));
        std::fs::remove_file(&latest_base).unwrap();
    }

    // Ordinary `IndexerStore::open` MUST automatically purge Base's orphaned journal & stale
    // discovery seeds/watermarks while leaving Arbitrum 100% untouched!
    let reopened = IndexerStore::open(dir.path()).unwrap();
    assert!(reopened.active_snapshot(Chain::Base).is_none());
    assert!(
        reopened
            .journal()
            .latest_block(Chain::Base)
            .unwrap()
            .is_none(),
        "orphaned journal for snapshot-less Base must be purged on open"
    );
    assert_eq!(
        reopened.load_discovered_pools(Chain::Base).unwrap().len(),
        0,
        "stale discovered pool seeds for snapshot-less Base must be purged on open"
    );
    assert_eq!(
        reopened
            .get_factory_watermark(Chain::Base, factory)
            .unwrap(),
        None,
        "stale factory watermark for snapshot-less Base must be purged on open"
    );

    // Arbitrum remains completely intact!
    assert_eq!(
        reopened
            .active_snapshot(Chain::ArbitrumOne)
            .unwrap()
            .header
            .block_number,
        2_000
    );
    assert_eq!(
        reopened
            .load_discovered_pools(Chain::ArbitrumOne)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        reopened
            .get_factory_watermark(Chain::ArbitrumOne, factory)
            .unwrap(),
        Some(2_000)
    );
}

#[tokio::test]
async fn concurrent_header_batch_sync_over_twelve_blocks_and_touched_only_non_log_refresh() {
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let vault = address!("000000000000000000000000000000000000E901");
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];

    let mut mock = MockRpcState::default();
    mock.code_by_addr.insert(vault, good_code);

    // Build 13 contiguous blocks (3000..=3012 -> 12 forward blocks across 2 concurrent header batches).
    let mut blocks = Vec::with_capacity(13);
    let mut parent = B256::repeat_byte(0x2F);
    for offset in 0u64..=12u64 {
        let num = 3_000u64.saturating_add(offset);
        let tag = u8::try_from(0x30u64.saturating_add(offset)).unwrap_or(0xFF);
        let blk = synthetic_block(
            num,
            tag,
            parent,
            1_795_000_000u64.saturating_add(offset * 12),
        );
        parent = blk.hash;
        mock.put_block(blk.clone());
        blocks.push(blk);
    }

    let seed_vault_state = |m: &mut MockRpcState, bh: B256, assets: u128| {
        for (calldata, output) in support::vault_previews(6, 6, [0, 0]) {
            m.set_call_ok(bh, vault, calldata, output);
        }
        m.set_call_ok(
            bh,
            vault,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(assets)),
        );
        m.set_call_ok(
            bh,
            vault,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(1_000_000_000u128)),
        );
        m.set_call_ok(
            bh,
            usdc,
            erc20_abi::balanceOfCall { account: vault }.abi_encode(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(assets)),
        );
    };

    // Baseline block 3000 has assets = 1_000_000_000; block 3012 has a Deposit log + assets = 2_500_000_000.
    // Intermediate blocks 3001..=3011 intentionally have NO vault call mocks registered to prove
    // `NonLogRefreshMode::TouchedByLogsOnly` skips untouched blocks with zero non-log RPCs!
    let b3000 = blocks.first().unwrap().clone();
    let b3012 = blocks.last().unwrap().clone();
    seed_vault_state(&mut mock, b3000.hash, 1_000_000_000);
    seed_vault_state(&mut mock, b3012.hash, 2_500_000_000);
    mock.logs.push(MockLogEntry {
        block_number: b3012.number,
        block_hash: b3012.hash,
        tx_hash: B256::repeat_byte(0xD1),
        tx_index: 0,
        log_index: 0,
        address: vault,
        topics: vec![
            erc4626_abi::Deposit::SIGNATURE_HASH,
            B256::left_padding_from(
                address!("00000000000000000000000000000000000000AA").as_slice(),
            ),
            B256::left_padding_from(
                address!("00000000000000000000000000000000000000AA").as_slice(),
            ),
        ],
        data: (U256::from(1_500_000_000u128), U256::from(1_500_000_000u128)).abi_encode(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let hdr3000 = SnapshotHeader {
        chain: Chain::Base,
        block_number: b3000.number,
        block_hash: b3000.hash,
        parent_hash: b3000.parent_hash,
        state_root: b3000.state_root,
        timestamp: b3000.timestamp,
        base_fee_per_gas: b3000.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: vault,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ];
    let seeds = vec![PoolSeed::Erc4626 {
        vault,
        asset: usdc,
        share: vault,
        entry_fee_bps: 0,
        exit_fee_bps: 0,
        pause_state: VaultPauseState::Active,
        expected_codehash: None,
    }];
    let hyd = hydrate_pool_snapshot(
        &client,
        &hdr3000,
        &HydrationConfig::new(Chain::Base),
        &tokens,
        &seeds,
        None,
    )
    .await
    .unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hyd.snapshot.as_ref()))
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(NonLogRefreshMode::TouchedByLogsOnly);
    let rep = engine.sync_to_block(Chain::Base, 3_012).await.unwrap();
    assert_eq!(rep.blocks_applied, 12);
    assert_eq!(rep.synced_to_block, 3_012);
    assert_eq!(rep.snapshot.header.block_hash.to_b256(), b3012.hash);
    assert_eq!(
        rep.snapshot
            .erc4626
            .total_assets
            .first()
            .copied()
            .map(hpm_pool_state::U256Bytes::to_u256),
        Some(U256::from(2_500_000_000u128))
    );
}

#[tokio::test]
async fn touched_by_logs_only_refreshes_arbitrary_vault_event_and_pendle_sy_log() {
    use hpm_indexer::{
        HydrationRequest, HydrationStrictness, delta_sync_topic0s, hydrate_pool_snapshot_with_store,
    };
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let vault = address!("000000000000000000000000000000000000E911");
    let pendle_market = address!("000000000000000000000000000000000000E912");
    let pendle_sy = address!("000000000000000000000000000000000000E913");
    let pendle_pt = address!("000000000000000000000000000000000000E914");
    let pendle_router = address!("000000000000000000000000000000000000E915");
    let good_code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];

    let mut mock = MockRpcState::default();
    mock.code_by_addr.insert(vault, good_code.clone());
    mock.code_by_addr.insert(pendle_market, good_code);

    // Build 5 contiguous blocks (4000..=4004):
    // - 4000: baseline hydration
    // - 4001: completely untouched (no mocks registered -> verifies untouched blocks skip RPC)
    // - 4002: ERC-4626 vault emits an arbitrary non-delta_sync_topic0s StrategyReported event
    // - 4003: untouched (no mocks registered)
    // - 4004: Pendle SY contract (NOT the market!) emits an arbitrary non-delta_sync_topic0s log
    let mut blocks = Vec::with_capacity(5);
    let mut parent = B256::repeat_byte(0x4F);
    for offset in 0u64..=4u64 {
        let num = 4_000u64.saturating_add(offset);
        let tag = u8::try_from(0x50u64.saturating_add(offset)).unwrap_or(0xFF);
        let blk = synthetic_block(
            num,
            tag,
            parent,
            1_796_000_000u64.saturating_add(offset * 12),
        );
        parent = blk.hash;
        mock.put_block(blk.clone());
        blocks.push(blk);
    }

    let seed_vault = |m: &mut MockRpcState, bh: B256, assets: u128| {
        for (calldata, output) in support::vault_previews(6, 6, [0, 0]) {
            m.set_call_ok(bh, vault, calldata, output);
        }
        m.set_call_ok(
            bh,
            vault,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            erc4626_abi::totalAssetsCall::abi_encode_returns(&U256::from(assets)),
        );
        m.set_call_ok(
            bh,
            vault,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            erc20_abi::totalSupplyCall::abi_encode_returns(&U256::from(1_000_000_000u128)),
        );
        m.set_call_ok(
            bh,
            vault,
            erc4626_abi::maxDepositCall {
                receiver: Address::ZERO,
            }
            .abi_encode(),
            erc4626_abi::maxDepositCall::abi_encode_returns(&U256::from(50_000_000_000u128)),
        );
        m.set_call_ok(
            bh,
            usdc,
            erc20_abi::balanceOfCall { account: vault }.abi_encode(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(assets)),
        );
    };

    let seed_pendle = |m: &mut MockRpcState, bh: B256, sy_rate: u128, total_sy: i128| {
        m.set_call_ok(
            bh,
            pendle_market,
            pendle_ext::readStateCall {
                router: pendle_router,
            }
            .abi_encode(),
            pendle_ext::readStateCall::abi_encode_returns(&pendle_ext::MarketState {
                totalPt: I256::try_from(500_000_000_000_000_000_000i128).unwrap(),
                totalSy: I256::try_from(total_sy).unwrap(),
                totalLp: I256::try_from(490_000_000_000_000_000_000i128).unwrap(),
                treasury: Address::ZERO,
                scalarRoot: I256::try_from(50_000_000_000_000_000_000i128).unwrap(),
                expiry: U256::from(1_900_000_000u64),
                lnFeeRateRoot: U256::from(1_000_000_000_000_000u64),
                reserveFeePercent: U256::from(80u64),
                lastLnImpliedRate: U256::from(50_000_000_000_000_000u64),
            }),
        );
        m.set_call_ok(
            bh,
            pendle_sy,
            pendle_abi::exchangeRateCall {}.abi_encode(),
            pendle_abi::exchangeRateCall::abi_encode_returns(&U256::from(sy_rate)),
        );
    };

    let b4000 = blocks.first().unwrap().clone();
    let b4002 = blocks.get(2).unwrap().clone();
    let b4004 = blocks.get(4).unwrap().clone();

    seed_vault(&mut mock, b4000.hash, 1_000_000_000);
    seed_pendle(
        &mut mock,
        b4000.hash,
        1_050_000_000_000_000_000,
        480_000_000_000_000_000_000,
    );

    // Block 4002: only the vault has mocks registered (proving Pendle is skipped), and the vault
    // emits a custom StrategyReported topic0 that is NOT in `delta_sync_topic0s()`.
    let strategy_reported_topic0 = keccak256(b"StrategyReported(address,uint256,uint256)");
    assert!(!delta_sync_topic0s().contains(&strategy_reported_topic0));
    seed_vault(&mut mock, b4002.hash, 1_750_000_000);
    mock.logs.push(MockLogEntry {
        block_number: b4002.number,
        block_hash: b4002.hash,
        tx_hash: B256::repeat_byte(0xE1),
        tx_index: 0,
        log_index: 0,
        address: vault,
        topics: vec![strategy_reported_topic0],
        data: Vec::new(),
    });

    // Block 4004: only Pendle has mocks registered (proving the vault is skipped), and ONLY the
    // Pendle SY token (not the market!) emits a custom AccrueYield event outside `delta_sync_topic0s()`.
    let sy_accrue_topic0 = keccak256(b"AccrueYield(uint256)");
    assert!(!delta_sync_topic0s().contains(&sy_accrue_topic0));
    seed_pendle(
        &mut mock,
        b4004.hash,
        1_125_000_000_000_000_000,
        485_000_000_000_000_000_000,
    );
    mock.logs.push(MockLogEntry {
        block_number: b4004.number,
        block_hash: b4004.hash,
        tx_hash: B256::repeat_byte(0xE2),
        tx_index: 0,
        log_index: 0,
        address: pendle_sy,
        topics: vec![sy_accrue_topic0],
        data: Vec::new(),
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let hdr4000 = SnapshotHeader {
        chain: Chain::Base,
        block_number: b4000.number,
        block_hash: b4000.hash,
        parent_hash: b4000.parent_hash,
        state_root: b4000.state_root,
        timestamp: b4000.timestamp,
        base_fee_per_gas: b4000.base_fee,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: vault,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: pendle_sy,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
        TokenSeed {
            address: pendle_pt,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ];
    let seeds = vec![
        PoolSeed::Erc4626 {
            vault,
            asset: usdc,
            share: vault,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
        PoolSeed::Pendle {
            market: pendle_market,
            sy: pendle_sy,
            pt: pendle_pt,
            router: pendle_router,
            initial_anchor: 1_000_000_000_000_000_000,
            expected_codehash: None,
        },
    ];
    let fee_caps = BTreeMap::new();
    let hyd_req = HydrationRequest {
        config: HydrationConfig::new(Chain::Base),
        strictness: HydrationStrictness::SeedFallback,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let hyd = hydrate_pool_snapshot_with_store(&client, &hdr4000, &hyd_req, Some(&store), None)
        .await
        .unwrap();
    assert_eq!(
        hyd.hydrated_pools, 2,
        "both ERC-4626 and Pendle pools must hydrate"
    );
    store
        .register_refresh_metadata_from_seeds(Chain::Base, &seeds)
        .unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hyd.snapshot.as_ref()))
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(NonLogRefreshMode::TouchedByLogsOnly);
    let rep = engine.sync_to_block(Chain::Base, 4_004).await.unwrap();

    assert_eq!(rep.blocks_applied, 4);
    assert_eq!(rep.synced_to_block, 4_004);
    assert_eq!(
        rep.snapshot
            .erc4626
            .total_assets
            .first()
            .copied()
            .map(hpm_pool_state::U256Bytes::to_u256),
        Some(U256::from(1_750_000_000u128)),
        "ERC-4626 vault emitting arbitrary non-delta_sync_topic0s event must refresh"
    );
    assert_eq!(
        rep.snapshot
            .pendle
            .py_index_stored
            .first()
            .copied()
            .map(hpm_pool_state::U256Bytes::to_u256),
        Some(U256::from(1_125_000_000_000_000_000u128)),
        "Pendle market whose SY token emitted a log must refresh"
    );
    assert_eq!(
        rep.snapshot.pendle.total_sy.first().copied(),
        Some(485_000_000_000_000_000_000i128),
        "Pendle market readState must also refresh when SY emits a log"
    );
}

// ============================================================================
// 10WH Tests: Concurrent Secant Convergence, Cold vs Warm Parity, Multicall3
// getEthBalance Folding, Reorg Mid-History, Slow Network Concurrency Bounds,
// and Pipelined Multi-Block DeltaSync Parity
// ============================================================================

#[tokio::test]
async fn history_secant_converges_fast_and_falls_back_cleanly_on_irregular_timestamps() {
    // 1. Near-constant 2s blocks over a 1_000_000-block span: secant converges in <= 5 RPCs!
    let base_block = 20_000_000u64;
    let base_ts = 1_750_000_000u64;
    let blk_calls = Arc::new(AtomicUsize::new(0));
    let blk_calls_srv = Arc::clone(&blk_calls);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let bc = Arc::clone(&blk_calls_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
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
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                }
                let req: Value =
                    serde_json::from_slice(buf.get(header_end..).unwrap_or(&[])).unwrap();
                let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
                let params = req
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let tag = params.first().and_then(Value::as_str).unwrap_or("0x0");
                let num = parse_hex_u64(tag);
                bc.fetch_add(1, Ordering::SeqCst);

                // First 500k blocks: smooth 2s spacing; then 64 duplicate-timestamp blocks at
                // `base_block + 600_000..=base_block + 600_063`, then a 50_000s jump!
                let rel = num.saturating_sub(base_block);
                let ts = if rel < 600_000 {
                    base_ts + rel * 2
                } else if rel <= 600_063 {
                    base_ts + 600_000 * 2
                } else {
                    base_ts + 600_000 * 2 + 50_000 + (rel - 600_064) * 2
                };
                let hash = keccak256(num.to_be_bytes());
                let parent = keccak256(num.saturating_sub(1).to_be_bytes());
                let sr = keccak256((num + 1_000_000).to_be_bytes());
                let body = json!({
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
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/8453")).unwrap();
    let client = ErpcClient::new(
        ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap(),
    )
    .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    // Smooth region over 500k blocks -> secant MUST converge in <= 5 RPCs (vs ~19 for bisection)!
    let smooth_res = resolve_block_by_timestamp_cached(
        &client,
        &store,
        Chain::Base,
        base_ts + 250_000 * 2 + 1,
        base_block,
        base_block + 500_000,
    )
    .await
    .unwrap();
    assert_eq!(smooth_res.header.block_number, base_block + 250_000);
    assert!(
        smooth_res.rpc_calls_used <= 5,
        "secant interpolation over constant 2s blocks must converge in <=5 RPCs, used {}",
        smooth_res.rpc_calls_used
    );

    // Pathological region: 64 identical timestamps followed by a 50_000s jump -> hybrid bisection
    // fallback MUST find exact upper bound `base_block + 600_063` in O(log N) RPCs!
    let irregular_res = resolve_block_by_timestamp_cached(
        &client,
        &store,
        Chain::Base,
        base_ts + 600_000 * 2,
        base_block,
        base_block + 1_000_000,
    )
    .await
    .unwrap();
    assert_eq!(
        irregular_res.header.block_number,
        base_block + 600_063,
        "must find true upper bound across 64 duplicate-timestamp blocks + clock jump"
    );
    assert!(
        irregular_res.rpc_calls_used <= 45,
        "hybrid bisection fallback must stay O(log N), used {}",
        irregular_res.rpc_calls_used
    );
}

#[tokio::test]
async fn history_cold_vs_warm_exact_report_equality_and_multicall_eth_balance_folding() {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("6666666666666666666666666666666666661010");
    let eoa = address!("6666666666666666666666666666666666669999");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let weth_base = address!("4200000000000000000000000000000000000006");
    let base_asset = AssetId::erc20(Chain::Base, usdc);

    let base_ts: u64 = 1_810_000_000;
    let mut mock = MockRpcState::default();
    let mut prev = B256::ZERO;
    let mut hashes = BTreeMap::new();
    for b in 1_000u64..=1_400u64 {
        let h = keccak256((b + 770_000).to_be_bytes());
        hashes.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 780_000).to_be_bytes()),
            timestamp: base_ts + (b - 1_000) * 60,
            base_fee: 1_000_000,
        });
        prev = h;
    }

    let bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();
    let eth_bal_call = hpm_rpc::multicall::getEthBalanceCall { addr: wallet }.abi_encode();
    for &(blk, usdc_amt, eth_amt) in &[
        (1_000u64, 1_000_000_000u64, 2_000_000_000_000_000_000u128),
        (1_100u64, 2_500_000_000u64, 3_000_000_000_000_000_000u128),
        (1_200u64, 4_000_000_000u64, 4_000_000_000_000_000_000u128),
        (1_300u64, 5_500_000_000u64, 5_000_000_000_000_000_000u128),
    ] {
        let bh = *hashes.get(&blk).unwrap();
        mock.set_call_ok(
            bh,
            weth_base,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        mock.set_call_ok(
            bh,
            usdc,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(usdc_amt)),
        );
        // Answer `Multicall3.getEthBalance(wallet)` directly in Multicall3!
        mock.set_call_ok(
            bh,
            MULTICALL3_ADDRESS,
            eth_bal_call.clone(),
            U256::from(eth_amt).abi_encode(),
        );
        // Set DIFFERENT value on `eth_getBalance` to prove folded `Multicall3.getEthBalance` was used!
        mock.balances.insert((bh, wallet), U256::from(1u64));
    }

    // Add two cashflows between checkpoints.
    let h1050 = *hashes.get(&1_050).unwrap();
    let h1250 = *hashes.get(&1_250).unwrap();
    for (idx, (blk, bh)) in [(1_050u64, h1050), (1_250u64, h1250)]
        .into_iter()
        .enumerate()
    {
        mock.logs.push(MockLogEntry {
            block_number: blk,
            block_hash: bh,
            tx_hash: B256::repeat_byte(0xE0 + u8::try_from(idx).unwrap()),
            tx_index: 0,
            log_index: 0,
            address: usdc,
            topics: vec![
                erc20_abi::Transfer::SIGNATURE_HASH,
                B256::left_padding_from(eoa.as_slice()),
                B256::left_padding_from(wallet.as_slice()),
            ],
            data: U256::from(1_500_000_000u64).to_be_bytes::<32>().to_vec(),
        });
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let mut pricing = HistoricalPricingTable::default();
    let usdc_one = AssetBasePrice::from_base_units_per_token(6, U256::from(1_000_000u64)).unwrap();
    let eth_2k =
        AssetBasePrice::from_base_units_per_token(18, U256::from(2_000_000_000u64)).unwrap();
    pricing
        .default_by_token
        .insert(usdc, Known::Known(usdc_one));
    pricing
        .default_by_token
        .insert(Address::ZERO, Known::Known(eth_2k));

    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 300 * 60,
        CheckpointCadence::CustomIntervalSecs(100 * 60),
        1_000..=1_400,
        base_asset,
    );
    req.protocols = vec![ProtocolId::Weth];
    req.extra_tokens = vec![usdc];
    req.pricing = pricing;

    let cold = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    assert_eq!(cold.checkpoints.len(), 4);
    assert_eq!(
        cold.checkpoints.first().unwrap().native_balance,
        Known::Known(U256::from(2_000_000_000_000_000_000u128)),
        "folded Multicall3.getEthBalance must supply exact native balance without eth_getBalance"
    );
    assert_eq!(
        cold.checkpoints.get(3).unwrap().native_balance,
        Known::Known(U256::from(5_000_000_000_000_000_000u128))
    );

    let mc_before_warm = state.read().multicall_calls.load(Ordering::SeqCst);
    let hdr_before_warm = state.read().block_header_calls.load(Ordering::SeqCst);
    let warm = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    let mc_warm_delta = state
        .read()
        .multicall_calls
        .load(Ordering::SeqCst)
        .saturating_sub(mc_before_warm);
    let hdr_warm_delta = state
        .read()
        .block_header_calls
        .load(Ordering::SeqCst)
        .saturating_sub(hdr_before_warm);

    assert_eq!(
        mc_warm_delta, 0,
        "warm checkpoint cache hit must issue 0 Multicall3 probes"
    );
    assert!(
        warm.checkpoints
            .iter()
            .all(|cp| cp.origin == CacheOrigin::RedbCache),
        "all 4 checkpoints must hit redb cache on warm pass"
    );
    // Deduplicated canonical verification: 4 checkpoints (4+4 headers in Step 1) + 1 post-scan
    // pin + 2 cashflows + 4 full-schedule final live checks = 15 total block header checks.
    assert!(
        hdr_warm_delta <= 15,
        "deduplicated warm canonicality checks must avoid redundant re-verifications, got {hdr_warm_delta}"
    );

    let mut cold_norm = cold;
    let mut warm_norm = warm;
    for cp in &mut cold_norm.checkpoints {
        cp.origin = CacheOrigin::RpcArchive;
    }
    for cp in &mut warm_norm.checkpoints {
        cp.origin = CacheOrigin::RpcArchive;
    }
    cold_norm.rpc_timestamp_resolutions = 0;
    cold_norm.cached_timestamp_resolutions = 0;
    warm_norm.rpc_timestamp_resolutions = 0;
    warm_norm.cached_timestamp_resolutions = 0;
    assert_eq!(
        cold_norm, warm_norm,
        "cold and warm WalletHistoryReport must be 100% identical"
    );

    // Seed every mixed subset of the four checkpoints using real cache rows.
    // The first touch at 1050 and the later touch at 1250 must advance the sweep
    // even when a warm hit separates two cold probes.
    for mask in 1u8..15 {
        let partial = IndexerStore::open_in_memory().unwrap();
        for (idx, checkpoint) in cold_norm.checkpoints.iter().enumerate() {
            if mask & (1 << idx) != 0 {
                let block = checkpoint.block_ref.number;
                let row = store
                    .get_raw_historical_checkpoint(req.chain, wallet, block)
                    .unwrap()
                    .unwrap();
                partial
                    .put_raw_historical_checkpoint(req.chain, wallet, block, &row)
                    .unwrap();
            }
        }
        let mut mixed = reconstruct_wallet_history(&client, &registry, &partial, &req)
            .await
            .unwrap();
        for (idx, cp) in mixed.checkpoints.iter_mut().enumerate() {
            let expected_origin = if mask & (1 << idx) == 0 {
                CacheOrigin::RpcArchive
            } else {
                CacheOrigin::RedbCache
            };
            assert_eq!(cp.origin, expected_origin, "mask {mask:04b}, index {idx}");
            cp.origin = CacheOrigin::RpcArchive;
        }
        mixed.rpc_timestamp_resolutions = 0;
        mixed.cached_timestamp_resolutions = 0;
        assert_eq!(mixed, cold_norm, "mixed checkpoint mask {mask:04b}");
    }
}

#[tokio::test]
async fn history_slow_network_respects_concurrency_bounds_and_fails_closed_on_drops() {
    use std::time::Duration;

    let base_block = 5_000_000u64;
    let base_ts = 1_760_000_000u64;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let drop_all = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let if_srv = Arc::clone(&in_flight);
    let max_srv = Arc::clone(&max_in_flight);
    let drop_srv = Arc::clone(&drop_all);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let inf = Arc::clone(&if_srv);
            let maxf = Arc::clone(&max_srv);
            let drop_flag = Arc::clone(&drop_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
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
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                }

                if drop_flag.load(Ordering::SeqCst) {
                    // Simulate abrupt socket drop / network partition.
                    drop(stream);
                    return;
                }

                let cur = inf.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                let _ = maxf.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(25)).await;
                let _ = inf.fetch_sub(1, Ordering::SeqCst);

                let req: Value =
                    serde_json::from_slice(buf.get(header_end..).unwrap_or(&[])).unwrap();
                let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
                let params = req
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let tag = params.first().and_then(Value::as_str).unwrap_or("0x0");
                let num = parse_hex_u64(tag);
                let ts = base_ts + num.saturating_sub(base_block) * 2;
                let hash = keccak256(num.to_be_bytes());
                let parent = keccak256(num.saturating_sub(1).to_be_bytes());
                let sr = keccak256((num + 1_000_000).to_be_bytes());
                let body = json!({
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
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/8453")).unwrap();
    let client = ErpcClient::new(
        ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap(),
    )
    .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    // 24 daily checkpoints over slow 25ms mock network: MUST run concurrently (>= 4 in-flight)
    // AND strictly respect the bounded concurrency ceiling (<= 16)!
    let sched = resolve_checkpoint_schedule(
        &client,
        &store,
        Chain::Base,
        base_ts + 86_400,
        base_ts + 24 * 86_400,
        &CheckpointCadence::Daily,
        base_block,
        base_block + 25 * 43_200,
    )
    .await
    .unwrap();
    assert_eq!(sched.len(), 24);
    let peak = max_in_flight.load(Ordering::SeqCst);
    assert!(
        (4..=16).contains(&peak),
        "expected bounded concurrency in 4..=16 on slow network, observed peak={peak}"
    );

    // Dropped network connections MUST fail closed cleanly without hanging!
    drop_all.store(true, Ordering::SeqCst);
    let err = resolve_checkpoint_schedule(
        &client,
        &store,
        Chain::Base,
        base_ts + 2 * 86_400,
        base_ts + 5 * 86_400,
        &CheckpointCadence::Daily,
        base_block,
        base_block + 25 * 43_200,
    )
    .await
    .expect_err("abrupt TCP drops must fail closed");
    assert!(matches!(err, IndexerError::Rpc(_)));
}

#[tokio::test]
async fn delta_sync_pipelined_multiblock_refresh_chain_and_reorg_rollback_parity() {
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let vault = address!("000000000000000000000000000000000000E777");
    let base_ts: u64 = 1_820_000_000;
    let mut mock = MockRpcState::default();
    mock.code_by_addr.insert(vault, vec![0x60, 0x00, 0x55]);
    mock.code_by_addr.insert(usdc, vec![0x60, 0x00, 0x55]);

    let mut prev = B256::ZERO;
    let mut hashes_a = BTreeMap::new();
    for b in 5_000u64..=5_012u64 {
        let h = keccak256((b + 910_000).to_be_bytes());
        hashes_a.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 920_000).to_be_bytes()),
            timestamp: base_ts + (b - 5_000) * 2,
            base_fee: 1_000_000,
        });
        prev = h;

        // Every single block mutates ERC-4626 totalAssets monotonically by +100_000 so a pipelined
        // 12-block catch-up window (8 + 4) MUST chain `prev -> next` deltas strictly block-by-block!
        let step = b - 5_000;
        let assets = U256::from(1_000_000_000u64 + step * 100_000);
        let supply = U256::from(1_000_000_000u64);
        mock.set_call_ok(
            h,
            vault,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            assets.abi_encode(),
        );
        mock.set_call_ok(
            h,
            vault,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            supply.abi_encode(),
        );
        mock.set_call_ok(
            h,
            vault,
            erc4626_abi::maxDepositCall {
                receiver: Address::ZERO,
            }
            .abi_encode(),
            assets.abi_encode(),
        );
        mock.set_call_ok(
            h,
            usdc,
            erc20_abi::balanceOfCall { account: vault }.abi_encode(),
            assets.abi_encode(),
        );
        for (cd, ret) in support::vault_previews(6, 6, [0, 0]) {
            mock.set_call_ok(h, vault, cd, ret);
        }
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let hdr5000 = SnapshotHeader {
        chain: Chain::Base,
        block_number: 5_000,
        block_hash: *hashes_a.get(&5_000).unwrap(),
        parent_hash: B256::ZERO,
        state_root: keccak256((5_000u64 + 920_000).to_be_bytes()),
        timestamp: base_ts,
        base_fee_per_gas: 1_000_000,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: vault,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ];
    let seeds = vec![PoolSeed::Erc4626 {
        vault,
        asset: usdc,
        share: vault,
        entry_fee_bps: 0,
        exit_fee_bps: 0,
        pause_state: VaultPauseState::Active,
        expected_codehash: None,
    }];
    let fee_caps = BTreeMap::new();
    let hyd_req = hpm_indexer::HydrationRequest {
        config: HydrationConfig::new(Chain::Base),
        strictness: hpm_indexer::HydrationStrictness::SeedFallback,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let hyd = hpm_indexer::hydrate_pool_snapshot_with_store(
        &client,
        &hdr5000,
        &hyd_req,
        Some(&store),
        None,
    )
    .await
    .unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hyd.snapshot.as_ref()))
        .unwrap();

    // Sync 12 blocks across 2 pipelined prefetch windows (8 + 4).
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(NonLogRefreshMode::EveryBlock);
    let rep_a = engine.sync_to_block(Chain::Base, 5_012).await.unwrap();
    assert_eq!(rep_a.blocks_applied, 12);
    assert_eq!(rep_a.auxiliary_pool_updates, 12);
    assert_eq!(
        rep_a
            .snapshot
            .erc4626
            .total_assets
            .first()
            .copied()
            .map(hpm_pool_state::U256Bytes::to_u256),
        Some(U256::from(1_001_200_000u64)),
        "pipelined 12-block catch-up must apply every block's state mutation accurately"
    );

    // Trigger a 5-block reorg from block 5_008..=5_012 onto Fork B with assets = 2_000_000_000:
    // proves every journaled delta in the pipelined window unwinds cleanly back to block 5_007!
    {
        let mut w = state.write();
        let mut prev_b = *hashes_a.get(&5_007).unwrap();
        for b in 5_008u64..=5_012u64 {
            let hb = keccak256((b + 990_000).to_be_bytes());
            w.put_block(MockBlock {
                number: b,
                hash: hb,
                parent_hash: prev_b,
                state_root: keccak256((b + 995_000).to_be_bytes()),
                timestamp: base_ts + (b - 5_000) * 2,
                base_fee: 1_000_000,
            });
            prev_b = hb;
            let assets_b = U256::from(2_000_000_000u64 + (b - 5_007) * 50_000);
            w.set_call_ok(
                hb,
                vault,
                erc4626_abi::totalAssetsCall {}.abi_encode(),
                assets_b.abi_encode(),
            );
            w.set_call_ok(
                hb,
                vault,
                erc20_abi::totalSupplyCall {}.abi_encode(),
                U256::from(1_000_000_000u64).abi_encode(),
            );
            w.set_call_ok(
                hb,
                vault,
                erc4626_abi::maxDepositCall {
                    receiver: Address::ZERO,
                }
                .abi_encode(),
                assets_b.abi_encode(),
            );
            w.set_call_ok(
                hb,
                usdc,
                erc20_abi::balanceOfCall { account: vault }.abi_encode(),
                assets_b.abi_encode(),
            );
            for (cd, ret) in support::vault_previews(6, 6, [0, 0]) {
                w.set_call_ok(hb, vault, cd, ret);
            }
        }
    }

    let rep_b = engine.sync_to_block(Chain::Base, 5_012).await.unwrap();
    let rec = rep_b
        .reorg_recovery
        .as_ref()
        .expect("reorg recovery must trigger on Fork B");
    assert_eq!(rec.common_ancestor_block, 5_007);
    assert_eq!(rec.unwound_blocks, 5);
    assert_eq!(
        rep_b
            .snapshot
            .erc4626
            .total_assets
            .first()
            .copied()
            .map(hpm_pool_state::U256Bytes::to_u256),
        Some(U256::from(2_000_250_000u64)),
        "after unwinding 5 pipelined blocks and replaying Fork B, state must match Fork B exactly"
    );
}

#[tokio::test]
async fn history_mid_history_cold_wave_reorg_discards_uncommitted_cache_and_restarts_atomically() {
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("4444444444444444444444444444444444445555");
    let eoa = address!("4444444444444444444444444444444444449999");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let weth_base = address!("4200000000000000000000000000000000000006");
    let base_asset = AssetId::erc20(Chain::Base, usdc);
    let base_ts: u64 = 1_840_000_000;

    let mut mock = MockRpcState::default();
    let mut prev = B256::ZERO;
    let mut hashes_a = BTreeMap::new();
    for b in 2_000u64..=2_505u64 {
        let h = keccak256((b + 620_000).to_be_bytes());
        hashes_a.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 630_000).to_be_bytes()),
            timestamp: base_ts + (b - 2_000) * 60,
            base_fee: 1_000_000,
        });
        prev = h;
    }

    let bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();
    let eth_bal_call = hpm_rpc::multicall::getEthBalanceCall { addr: wallet }.abi_encode();
    for blk in [2_000u64, 2_100, 2_200, 2_300, 2_400, 2_500] {
        let bh = *hashes_a.get(&blk).unwrap();
        mock.set_call_ok(
            bh,
            weth_base,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        mock.set_call_ok(
            bh,
            usdc,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(1_000_000_000u64)),
        );
        mock.set_call_ok(
            bh,
            MULTICALL3_ADDRESS,
            eth_bal_call.clone(),
            U256::ZERO.abi_encode(),
        );
    }
    mock.logs.push(MockLogEntry {
        block_number: 2_450,
        block_hash: *hashes_a.get(&2_450).unwrap(),
        tx_hash: B256::repeat_byte(0xAA),
        tx_index: 0,
        log_index: 0,
        // Fork B touches USDC instead. A leaked Fork A footprint would still
        // contain this address, even if the replacement balances were correct.
        address: weth_base,
        topics: vec![
            erc20_abi::Transfer::SIGNATURE_HASH,
            B256::left_padding_from(eoa.as_slice()),
            B256::left_padding_from(wallet.as_slice()),
        ],
        data: U256::from(1_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });

    // Build Fork B replacing blocks 2_400..=2_505 (unfinalized tail) with 7_777 USDC!
    let mut prev_b = *hashes_a.get(&2_399).unwrap();
    let mut repl_blocks = Vec::new();
    let mut h2400_b = B256::ZERO;
    let mut h2450_b = B256::ZERO;
    let mut h2500_b = B256::ZERO;
    for b in 2_400u64..=2_505u64 {
        let hb = keccak256((b + 980_000).to_be_bytes());
        if b == 2_400 {
            h2400_b = hb;
        }
        if b == 2_450 {
            h2450_b = hb;
        }
        if b == 2_500 {
            h2500_b = hb;
        }
        repl_blocks.push(MockBlock {
            number: b,
            hash: hb,
            parent_hash: prev_b,
            state_root: keccak256((b + 985_000).to_be_bytes()),
            timestamp: base_ts + (b - 2_000) * 60,
            base_fee: 1_000_000,
        });
        prev_b = hb;
    }
    for bh in [h2400_b, h2500_b] {
        mock.set_call_ok(
            bh,
            weth_base,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        mock.set_call_ok(
            bh,
            usdc,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(7_777_000_000u64)),
        );
        mock.set_call_ok(
            bh,
            MULTICALL3_ADDRESS,
            eth_bal_call.clone(),
            U256::ZERO.abi_encode(),
        );
    }

    // Fire mid-history reorg on the final post-checkpoint canonicality gate (match #2 on tip 2500
    // after eth_getLogs has completed)!
    mock.mid_history_reorg = Some(MidHistoryReorgTrigger {
        min_log_calls: 1,
        target_block: 2_500,
        trigger_on_match_num: 2,
        matches_seen: 0,
        replacement_blocks: repl_blocks,
        replacement_logs_from_block: 2_400,
        replacement_logs: vec![MockLogEntry {
            block_number: 2_450,
            block_hash: h2450_b,
            tx_hash: B256::repeat_byte(0xBB),
            tx_index: 0,
            log_index: 0,
            address: usdc,
            topics: vec![
                erc20_abi::Transfer::SIGNATURE_HASH,
                B256::left_padding_from(eoa.as_slice()),
                B256::left_padding_from(wallet.as_slice()),
            ],
            data: U256::from(7_777_000_000u64).to_be_bytes::<32>().to_vec(),
        }],
        fired: false,
    });

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let mut pricing = HistoricalPricingTable::default();
    pricing.default_by_token.insert(
        usdc,
        Known::Known(
            AssetBasePrice::from_base_units_per_token(6, U256::from(1_000_000u64)).unwrap(),
        ),
    );
    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 500 * 60,
        CheckpointCadence::CustomIntervalSecs(100 * 60),
        2_000..=2_505,
        base_asset,
    );
    req.protocols = vec![ProtocolId::Weth];
    req.extra_tokens = vec![usdc];
    req.pricing = pricing;

    let rep = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    assert!(
        state
            .read()
            .mid_history_reorg
            .as_ref()
            .is_some_and(|t| t.fired),
        "mid-history cold-wave reorg trigger must have fired"
    );
    assert_eq!(rep.checkpoints.len(), 6);
    assert_eq!(rep.checkpoints.get(4).unwrap().block_ref.hash, h2400_b);
    assert_eq!(rep.checkpoints.get(5).unwrap().block_ref.hash, h2500_b);
    assert_eq!(
        rep.checkpoints.get(5).unwrap().total_mark_base,
        Known::Known(U256::from(7_777_000_000u64)),
        "cold-wave reorg must discard Fork A pending writes and return Fork B mark"
    );
    assert_eq!(rep.all_cashflows.len(), 1);
    assert_eq!(
        rep.all_cashflows.first().unwrap().amount_raw,
        U256::from(7_777_000_000u64),
        "cashflows must reflect Fork B atomically with zero Fork A bleed"
    );

    // Include the persisted fingerprint in the comparison. A warm retry alone
    // could mask a stale row by recomputing and replacing it.
    let fresh = IndexerStore::open_in_memory().unwrap();
    let canonical = reconstruct_wallet_history(&client, &registry, &fresh, &req)
        .await
        .unwrap();
    assert_eq!(rep.checkpoints, canonical.checkpoints);
    for checkpoint in &rep.checkpoints {
        let block = checkpoint.block_ref.number;
        let read_row = |db: &IndexerStore| {
            db.get_raw_historical_checkpoint(req.chain, wallet, block)
                .unwrap()
                .unwrap()
        };
        assert_eq!(read_row(&store), read_row(&fresh), "block {block}");
    }

    // Repeat warm query on the SAME store -> must serve Fork B from cache with 0 reorgs!
    let rep_warm = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    assert_eq!(rep_warm.checkpoints.get(5).unwrap().block_ref.hash, h2500_b);
    assert_eq!(
        rep_warm.checkpoints.get(5).unwrap().total_mark_base,
        Known::Known(U256::from(7_777_000_000u64))
    );
    assert!(
        rep_warm
            .checkpoints
            .iter()
            .all(|cp| cp.origin == CacheOrigin::RedbCache)
    );
}

#[tokio::test]
async fn history_deep_reorg_beyond_128_blocks_during_schedule_resolution_reanchors_old_cached_checkpoint()
 {
    // Regression test for Codex P2: a reorg deeper than 128 blocks (`1_000..=2_005`, 1,000 blocks
    // below the tip!) fires mid-schedule resolution AFTER an earlier cached anchor (`1_000`) was
    // verified on Fork A and recorded in `run_cache`, while the tip (`2_000`) resolves on Fork B.
    // The final live canonicality barrier MUST verify ALL schedule anchors (not just the trailing
    // 128 blocks), detect the orphaned `1_000` Fork A anchor, invalidate `redb` from `1_000`, and
    // re-anchor the entire report cleanly onto Fork B!
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("7777777777777777777777777777777777776666");
    let eoa = address!("7777777777777777777777777777777777779999");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let weth_base = address!("4200000000000000000000000000000000000006");
    let base_asset = AssetId::erc20(Chain::Base, usdc);
    let base_ts: u64 = 1_850_000_000;

    let mut mock = MockRpcState::default();
    let mut prev = B256::ZERO;
    let mut hashes_a = BTreeMap::new();
    for b in 1_000u64..=2_005u64 {
        let h = keccak256((b + 710_000).to_be_bytes());
        hashes_a.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 720_000).to_be_bytes()),
            timestamp: base_ts + (b - 1_000) * 60,
            base_fee: 1_000_000,
        });
        prev = h;
    }

    let bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();
    let eth_bal_call = hpm_rpc::multicall::getEthBalanceCall { addr: wallet }.abi_encode();
    for blk in [1_000u64, 1_500, 2_000] {
        let bh = *hashes_a.get(&blk).unwrap();
        mock.set_call_ok(
            bh,
            weth_base,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        mock.set_call_ok(
            bh,
            usdc,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(1_000_000_000u64)),
        );
        mock.set_call_ok(
            bh,
            MULTICALL3_ADDRESS,
            eth_bal_call.clone(),
            U256::ZERO.abi_encode(),
        );
    }
    mock.logs.push(MockLogEntry {
        block_number: 1_250,
        block_hash: *hashes_a.get(&1_250).unwrap(),
        tx_hash: B256::repeat_byte(0xC1),
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![
            erc20_abi::Transfer::SIGNATURE_HASH,
            B256::left_padding_from(eoa.as_slice()),
            B256::left_padding_from(wallet.as_slice()),
        ],
        data: U256::from(1_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });

    // Build Fork B replacing the ENTIRE 1,006-block span `1_000..=2_005` (`>> 128` blocks deep!)
    // with distinct block hashes and 9,999 USDC balances/cashflows!
    let mut prev_b = B256::repeat_byte(0x99);
    let mut repl_blocks = Vec::with_capacity(1_006);
    let mut h1000_b = B256::ZERO;
    let mut h1250_b = B256::ZERO;
    let mut h1500_b = B256::ZERO;
    let mut h2000_b = B256::ZERO;
    for b in 1_000u64..=2_005u64 {
        let hb = keccak256((b + 910_000).to_be_bytes());
        if b == 1_000 {
            h1000_b = hb;
        } else if b == 1_250 {
            h1250_b = hb;
        } else if b == 1_500 {
            h1500_b = hb;
        } else if b == 2_000 {
            h2000_b = hb;
        }
        repl_blocks.push(MockBlock {
            number: b,
            hash: hb,
            parent_hash: prev_b,
            state_root: keccak256((b + 920_000).to_be_bytes()),
            timestamp: base_ts + (b - 1_000) * 60,
            base_fee: 1_000_000,
        });
        prev_b = hb;
    }
    for bh in [h1000_b, h1500_b, h2000_b] {
        mock.set_call_ok(
            bh,
            weth_base,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        mock.set_call_ok(
            bh,
            usdc,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(9_999_000_000u64)),
        );
        mock.set_call_ok(
            bh,
            MULTICALL3_ADDRESS,
            eth_bal_call.clone(),
            U256::ZERO.abi_encode(),
        );
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let mut pricing = HistoricalPricingTable::default();
    pricing.default_by_token.insert(
        usdc,
        Known::Known(
            AssetBasePrice::from_base_units_per_token(6, U256::from(1_000_000u64)).unwrap(),
        ),
    );

    // Run 1 (Fork A): populate redb caches ONLY for block 1_000 (+ proving successor 1_001) on
    // Fork A (`1_000 USDC`), leaving 1_500 and 2_000 cold.
    let mut seed_req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts,
        CheckpointCadence::CustomIntervalSecs(500 * 60),
        1_000..=1_005,
        base_asset,
    );
    seed_req.protocols = vec![ProtocolId::Weth];
    seed_req.extra_tokens = vec![usdc];
    seed_req.pricing = pricing.clone();
    let seed_report = reconstruct_wallet_history(&client, &registry, &store, &seed_req)
        .await
        .unwrap();
    assert_eq!(seed_report.checkpoints.len(), 1);
    assert_eq!(
        seed_report.checkpoints.first().unwrap().block_ref.hash,
        *hashes_a.get(&1_000).unwrap()
    );
    assert_eq!(
        seed_report.checkpoints.first().unwrap().total_mark_base,
        Known::Known(U256::from(1_000_000_000u64))
    );

    // Arm deterministic deep reorg firing during Run 2's Step 1.2 endpoint prefetch (`2_005`),
    // strictly AFTER Step 1.1 warm verification has ALREADY verified `1_000` (`h1000_a`) and
    // `1_001` (`h1001_a`) on Fork A and stored `h1000_a` in `run_cache`!
    state.write().mid_history_reorg = Some(MidHistoryReorgTrigger {
        min_log_calls: 0,
        target_block: 2_005,
        trigger_on_match_num: 1,
        matches_seen: 0,
        replacement_blocks: repl_blocks,
        replacement_logs_from_block: 1_000,
        replacement_logs: vec![MockLogEntry {
            block_number: 1_250,
            block_hash: h1250_b,
            tx_hash: B256::repeat_byte(0xC2),
            tx_index: 0,
            log_index: 0,
            address: usdc,
            topics: vec![
                erc20_abi::Transfer::SIGNATURE_HASH,
                B256::left_padding_from(eoa.as_slice()),
                B256::left_padding_from(wallet.as_slice()),
            ],
            data: U256::from(9_999_000_000u64).to_be_bytes::<32>().to_vec(),
        }],
        fired: false,
    });

    // Run 2 across `1_000..=2_005` (`[1_000, 1_500, 2_000]` -> `1_000` is 1,000 blocks below tip!).
    let mut full_req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 1_000 * 60,
        CheckpointCadence::CustomIntervalSecs(500 * 60),
        1_000..=2_005,
        base_asset,
    );
    full_req.protocols = vec![ProtocolId::Weth];
    full_req.extra_tokens = vec![usdc];
    full_req.pricing = pricing;

    let rep = reconstruct_wallet_history(&client, &registry, &store, &full_req)
        .await
        .unwrap();
    assert!(
        state
            .read()
            .mid_history_reorg
            .as_ref()
            .is_some_and(|t| t.fired),
        "deep >128-block mid-schedule reorg trigger must have fired"
    );
    assert_eq!(rep.checkpoints.len(), 3);
    assert_eq!(
        rep.checkpoints.first().unwrap().block_ref.hash,
        h1000_b,
        "older anchor >128 blocks below tip MUST be re-anchored onto Fork B, never silently kept on orphaned Fork A"
    );
    assert_eq!(rep.checkpoints.get(1).unwrap().block_ref.hash, h1500_b);
    assert_eq!(rep.checkpoints.get(2).unwrap().block_ref.hash, h2000_b);
    for (idx, cp) in rep.checkpoints.iter().enumerate() {
        assert_eq!(
            cp.total_mark_base,
            Known::Known(U256::from(9_999_000_000u64)),
            "checkpoint {idx} must reflect Fork B balance with zero orphaned Fork A cache bleed"
        );
    }
    assert_eq!(rep.all_cashflows.len(), 1);
    assert_eq!(
        rep.all_cashflows.first().unwrap().amount_raw,
        U256::from(9_999_000_000u64),
        "cashflows must reflect Fork B atomically"
    );

    // Run 3 (warm repeat on same store): must serve Fork B from cache with 0 Multicall3 probes!
    let mc_before_warm = state.read().multicall_calls.load(Ordering::SeqCst);
    let rep_warm = reconstruct_wallet_history(&client, &registry, &store, &full_req)
        .await
        .unwrap();
    assert_eq!(
        state.read().multicall_calls.load(Ordering::SeqCst),
        mc_before_warm,
        "post-reorg warm query must hit invalidated+repopulated Fork B cache with 0 Multicall3 calls"
    );
    assert_eq!(
        rep_warm.checkpoints.first().unwrap().block_ref.hash,
        h1000_b
    );
    assert_eq!(
        rep_warm.checkpoints.first().unwrap().total_mark_base,
        Known::Known(U256::from(9_999_000_000u64))
    );
    assert!(
        rep_warm
            .checkpoints
            .iter()
            .all(|cp| cp.origin == CacheOrigin::RedbCache)
    );
}

#[tokio::test]
async fn history_mid_run_parent_hash_reorg_invalidates_run_cache_and_matches_fresh_uncached_scan_bit_for_bit()
 {
    // Hardening regression test:
    // 1. Seed redb on Fork A for blocks 3_000..=3_003.
    // 2. On Run 2, trigger a mid-schedule reorg right when fetching block 3_001 AFTER block 3_000
    //    was already verified on Fork A in `RunHeaderCache`. Because `3_001_b.parent_hash !=
    //    3_000_a.block_hash`, `RunHeaderCache::insert_checked` immediately detects the parent-hash
    //    reorg, atomically clears the per-run cache, invalidates stale `redb` rows, and retries
    //    cleanly onto canonical Fork B.
    // 3. Compare the recovered `WalletHistoryReport` against a completely fresh uncached
    //    `IndexerStore` scan on Fork B and assert bit-for-bit equality!
    let registry = load_workspace_registry().unwrap();
    let wallet = address!("8888888888888888888888888888888888887777");
    let eoa = address!("8888888888888888888888888888888888889999");
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let weth_base = address!("4200000000000000000000000000000000000006");
    let base_asset = AssetId::erc20(Chain::Base, usdc);
    let base_ts: u64 = 1_860_000_000;

    let mut mock = MockRpcState::default();
    let mut prev = B256::repeat_byte(0x11);
    let mut hashes_a = BTreeMap::new();
    for b in 3_000u64..=3_005u64 {
        let h = keccak256((b + 810_000).to_be_bytes());
        hashes_a.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 820_000).to_be_bytes()),
            timestamp: base_ts + (b - 3_000) * 60,
            base_fee: 1_000_000,
        });
        prev = h;
    }

    let bal_call = erc20_abi::balanceOfCall { account: wallet }.abi_encode();
    let eth_bal_call = hpm_rpc::multicall::getEthBalanceCall { addr: wallet }.abi_encode();
    for blk in 3_000u64..=3_005u64 {
        let bh = *hashes_a.get(&blk).unwrap();
        mock.set_call_ok(
            bh,
            weth_base,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        mock.set_call_ok(
            bh,
            usdc,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(2_000_000_000u64)),
        );
        mock.set_call_ok(
            bh,
            MULTICALL3_ADDRESS,
            eth_bal_call.clone(),
            U256::from(1_000_000_000_000_000_000u128).abi_encode(),
        );
    }
    mock.logs.push(MockLogEntry {
        block_number: 3_002,
        block_hash: *hashes_a.get(&3_002).unwrap(),
        tx_hash: B256::repeat_byte(0xD1),
        tx_index: 0,
        log_index: 0,
        address: usdc,
        topics: vec![
            erc20_abi::Transfer::SIGNATURE_HASH,
            B256::left_padding_from(eoa.as_slice()),
            B256::left_padding_from(wallet.as_slice()),
        ],
        data: U256::from(2_000_000_000u64).to_be_bytes::<32>().to_vec(),
    });

    // Build Fork B replacing 3_000..=3_005 with distinct hashes, parent chain, and 6,500 USDC / 3 ETH.
    let mut prev_b = B256::repeat_byte(0x22);
    let mut repl_blocks = Vec::new();
    let mut hashes_b = BTreeMap::new();
    for b in 3_000u64..=3_005u64 {
        let hb = keccak256((b + 930_000).to_be_bytes());
        hashes_b.insert(b, hb);
        repl_blocks.push(MockBlock {
            number: b,
            hash: hb,
            parent_hash: prev_b,
            state_root: keccak256((b + 940_000).to_be_bytes()),
            timestamp: base_ts + (b - 3_000) * 60,
            base_fee: 1_000_000,
        });
        prev_b = hb;
    }
    for blk in 3_000u64..=3_005u64 {
        let bh = *hashes_b.get(&blk).unwrap();
        mock.set_call_ok(
            bh,
            weth_base,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::ZERO),
        );
        mock.set_call_ok(
            bh,
            usdc,
            bal_call.clone(),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(6_500_000_000u64)),
        );
        mock.set_call_ok(
            bh,
            MULTICALL3_ADDRESS,
            eth_bal_call.clone(),
            U256::from(3_000_000_000_000_000_000u128).abi_encode(),
        );
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let mut pricing = HistoricalPricingTable::default();
    pricing.default_by_token.insert(
        usdc,
        Known::Known(
            AssetBasePrice::from_base_units_per_token(6, U256::from(1_000_000u64)).unwrap(),
        ),
    );
    pricing.default_by_token.insert(
        Address::ZERO,
        Known::Known(
            AssetBasePrice::from_base_units_per_token(18, U256::from(2_000_000_000u64)).unwrap(),
        ),
    );

    // Seed block 3_000 on Fork A in redb (`ts_to_block(base_ts) = 3_000`, verified with 3_001).
    let mut seed_req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts,
        CheckpointCadence::CustomIntervalSecs(60),
        3_000..=3_001,
        base_asset,
    );
    seed_req.protocols = vec![ProtocolId::Weth];
    seed_req.extra_tokens = vec![usdc];
    seed_req.pricing = pricing.clone();
    let seed_report = reconstruct_wallet_history(&client, &registry, &store, &seed_req)
        .await
        .unwrap();
    assert_eq!(
        seed_report.checkpoints.first().unwrap().block_ref.hash,
        *hashes_a.get(&3_000).unwrap()
    );

    // Arm mid-run reorg firing right when `3_001` is queried on Run 2 (AFTER `3_000` was already
    // verified on Fork A in Step 1.1 or endpoint fetch, creating an immediate parent-hash conflict
    // `3_001_b.parent_hash != 3_000_a.block_hash` in `RunHeaderCache`!).
    state.write().mid_history_reorg = Some(MidHistoryReorgTrigger {
        min_log_calls: 0,
        target_block: 3_001,
        trigger_on_match_num: 1,
        matches_seen: 0,
        replacement_blocks: repl_blocks,
        replacement_logs_from_block: 3_000,
        replacement_logs: vec![MockLogEntry {
            block_number: 3_002,
            block_hash: *hashes_b.get(&3_002).unwrap(),
            tx_hash: B256::repeat_byte(0xD2),
            tx_index: 0,
            log_index: 0,
            address: usdc,
            topics: vec![
                erc20_abi::Transfer::SIGNATURE_HASH,
                B256::left_padding_from(eoa.as_slice()),
                B256::left_padding_from(wallet.as_slice()),
            ],
            data: U256::from(6_500_000_000u64).to_be_bytes::<32>().to_vec(),
        }],
        fired: false,
    });

    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        wallet,
        base_ts,
        base_ts + 4 * 60,
        CheckpointCadence::CustomIntervalSecs(60),
        3_000..=3_005,
        base_asset,
    );
    req.protocols = vec![ProtocolId::Weth];
    req.extra_tokens = vec![usdc];
    req.pricing = pricing;

    let recovered = reconstruct_wallet_history(&client, &registry, &store, &req)
        .await
        .unwrap();
    assert!(
        state
            .read()
            .mid_history_reorg
            .as_ref()
            .is_some_and(|t| t.fired),
        "mid-run parent-hash reorg trigger must have fired"
    );

    // Run a completely fresh uncached scan on canonical Fork B using a brand-new IndexerStore
    // and assert BIT-FOR-BIT parity with the recovered report!
    let fresh_tmp = TempDir::new().unwrap();
    let fresh_store = IndexerStore::open(fresh_tmp.path()).unwrap();
    let mut fresh_req = req.clone();
    fresh_req.cache_mode = hpm_indexer::CheckpointCacheMode::ForceRecompute;
    let fresh = reconstruct_wallet_history(&client, &registry, &fresh_store, &fresh_req)
        .await
        .unwrap();

    let mut recovered_norm = recovered;
    let mut fresh_norm = fresh;
    for cp in &mut recovered_norm.checkpoints {
        cp.origin = CacheOrigin::RpcArchive;
    }
    for cp in &mut fresh_norm.checkpoints {
        cp.origin = CacheOrigin::RpcArchive;
    }
    recovered_norm.rpc_timestamp_resolutions = 0;
    recovered_norm.cached_timestamp_resolutions = 0;
    fresh_norm.rpc_timestamp_resolutions = 0;
    fresh_norm.cached_timestamp_resolutions = 0;

    assert_eq!(
        recovered_norm, fresh_norm,
        "mid-run reorg recovery MUST match a fresh uncached scan on canonical Fork B bit-for-bit"
    );
    assert_eq!(
        recovered_norm.checkpoints.first().unwrap().block_ref.hash,
        *hashes_b.get(&3_000).unwrap()
    );
    assert_eq!(
        recovered_norm.checkpoints.last().unwrap().block_ref.hash,
        *hashes_b.get(&3_004).unwrap()
    );
}

#[tokio::test]
async fn delta_sync_mid_pipelined_prefetch_reorg_fails_closed_and_matches_fresh_uncached_scan_bit_for_bit()
 {
    // Hardening regression test for pipelined `DeltaSyncEngine::prefetch_block_window`:
    // Proves BOTH:
    //  (A) Single-window mid-prefetch reorg (even when archive node still serves orphaned blockHash
    //      state!): post-prefetch canonicality barrier fails closed with `RpcError::ReorgDetected`
    //      before applying a single orphaned block, and the recovery sync matches a fresh uncached
    //      sync on canonical Fork B bit-for-bit (`PoolSnapshot::to_rkyv_bytes()`).
    //  (B) Multi-window catch-up (`6_001..=6_020`, Window 1 = 16 blocks + Window 2 = 4 blocks)
    //      where a deep reorg into Window 1 (`6_012..=6_020`) fires mid-Window-2 prefetch: Window 2
    //      fails closed without applying any orphaned Window 2 block, and the recovery sync
    //      reconciles Window 1, unwinds `6_016..=6_012` back to common ancestor `6_011`, applies
    //      Fork B `6_012..=6_020`, and matches a fresh uncached sync on Fork B bit-for-bit!
    let usdc = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let weth = address!("4200000000000000000000000000000000000006");
    let pair = address!("000000000000000000000000000000000000A601");
    let vault = address!("000000000000000000000000000000000000E601");
    let base_ts: u64 = 1_870_000_000;

    let setup_vault_block = |mock: &mut MockRpcState, h: B256, assets: U256| {
        mock.set_call_ok(
            h,
            vault,
            erc4626_abi::totalAssetsCall {}.abi_encode(),
            assets.abi_encode(),
        );
        mock.set_call_ok(
            h,
            vault,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            U256::from(1_000_000_000u64).abi_encode(),
        );
        mock.set_call_ok(
            h,
            vault,
            erc4626_abi::maxDepositCall {
                receiver: Address::ZERO,
            }
            .abi_encode(),
            assets.abi_encode(),
        );
        mock.set_call_ok(
            h,
            usdc,
            erc20_abi::balanceOfCall { account: vault }.abi_encode(),
            assets.abi_encode(),
        );
        for (cd, ret) in support::vault_previews(6, 6, [0, 0]) {
            mock.set_call_ok(h, vault, cd, ret);
        }
    };

    let mut mock = MockRpcState::default();
    mock.code_by_addr.insert(vault, vec![0x60, 0x00, 0x55]);
    mock.code_by_addr.insert(pair, vec![0x60, 0x00, 0x55]);
    mock.code_by_addr.insert(usdc, vec![0x60, 0x00, 0x55]);
    mock.code_by_addr.insert(weth, vec![0x60, 0x00, 0x55]);

    let mut prev = B256::ZERO;
    let mut hashes_a = BTreeMap::new();
    for b in 6_000u64..=6_020u64 {
        let h = keccak256((b + 1_100_000).to_be_bytes());
        hashes_a.insert(b, h);
        mock.put_block(MockBlock {
            number: b,
            hash: h,
            parent_hash: prev,
            state_root: keccak256((b + 1_110_000).to_be_bytes()),
            timestamp: base_ts + (b - 6_000) * 2,
            base_fee: 1_000_000,
        });
        prev = h;

        let step = b - 6_000;
        let assets = U256::from(1_000_000_000u64 + step * 250_000);
        setup_vault_block(&mut mock, h, assets);
        if b == 6_000 {
            mock.set_call_ok(
                h,
                pair,
                uni_v2_abi::getReservesCall {}.abi_encode(),
                uni_v2_abi::getReservesCall::abi_encode_returns(&uni_v2_abi::getReservesReturn {
                    reserve0: Uint::<112, 2>::from(50_000u128),
                    reserve1: Uint::<112, 2>::from(100_000u128),
                    blockTimestampLast: u32::try_from(base_ts).unwrap(),
                }),
            );
        } else {
            mock.logs.push(MockLogEntry {
                block_number: b,
                block_hash: h,
                tx_hash: keccak256((b + 1_120_000).to_be_bytes()),
                tx_index: 0,
                log_index: 0,
                address: pair,
                topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
                data: uni_v2_abi::Sync {
                    reserve0: Uint::<112, 2>::from(50_000u128 + u128::from(step) * 10),
                    reserve1: Uint::<112, 2>::from(100_000u128 + u128::from(step) * 20),
                }
                .encode_data(),
            });
        }
    }

    // Prepare Fork B1 (replacing 6_004..=6_008) for Subtest A!
    let mut prev_b1 = *hashes_a.get(&6_003).unwrap();
    let mut repl_blocks_b1 = Vec::new();
    let mut repl_logs_b1 = Vec::new();
    let mut hashes_b1 = BTreeMap::new();
    for b in 6_004u64..=6_008u64 {
        let hb = keccak256((b + 1_200_000).to_be_bytes());
        hashes_b1.insert(b, hb);
        repl_blocks_b1.push(MockBlock {
            number: b,
            hash: hb,
            parent_hash: prev_b1,
            state_root: keccak256((b + 1_210_000).to_be_bytes()),
            timestamp: base_ts + (b - 6_000) * 2,
            base_fee: 1_000_000,
        });
        prev_b1 = hb;
        let step = b - 6_000;
        setup_vault_block(&mut mock, hb, U256::from(3_000_000_000u64 + step * 777_000));
        repl_logs_b1.push(MockLogEntry {
            block_number: b,
            block_hash: hb,
            tx_hash: keccak256((b + 1_220_000).to_be_bytes()),
            tx_index: 0,
            log_index: 0,
            address: pair,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: uni_v2_abi::Sync {
                reserve0: Uint::<112, 2>::from(88_000u128 + u128::from(step) * 33),
                reserve1: Uint::<112, 2>::from(177_000u128 + u128::from(step) * 44),
            }
            .encode_data(),
        });
    }

    let state = Arc::new(RwLock::new(mock));
    let client = spawn_mock_erpc(Chain::Base, Arc::clone(&state))
        .await
        .unwrap();

    let hdr6000 = SnapshotHeader {
        chain: Chain::Base,
        block_number: 6_000,
        block_hash: *hashes_a.get(&6_000).unwrap(),
        parent_hash: B256::ZERO,
        state_root: keccak256((6_000u64 + 1_110_000).to_be_bytes()),
        timestamp: base_ts,
        base_fee_per_gas: 1_000_000,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let tokens = vec![
        TokenSeed {
            address: weth,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: usdc,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: vault,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ];
    let seeds = vec![
        PoolSeed::UniV2 {
            address: pair,
            token0: weth,
            token1: usdc,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault,
            asset: usdc,
            share: vault,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
    ];
    let fee_caps = BTreeMap::new();
    let hyd_req = hpm_indexer::HydrationRequest {
        config: HydrationConfig::new(Chain::Base),
        strictness: hpm_indexer::HydrationStrictness::SeedFallback,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };

    // ---- Subtest A: Single-window mid-prefetch reorg (6_001..=6_008) ----
    let tmp_a = TempDir::new().unwrap();
    let store_a = IndexerStore::open(tmp_a.path()).unwrap();
    let hyd_a = hpm_indexer::hydrate_pool_snapshot_with_store(
        &client,
        &hdr6000,
        &hyd_req,
        Some(&store_a),
        None,
    )
    .await
    .unwrap();
    let _ = store_a
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hyd_a.snapshot.as_ref()))
        .unwrap();

    // Arm reorg firing right during `prefetch_block_window` when pinned `eth_call` hits `6_005_a`
    // (archive mock STILL answers orphaned `6_004_a..=6_008_a` hashes!).
    state.write().mid_prefetch_reorg = Some(MidPrefetchReorgTrigger {
        trigger_block_hash: *hashes_a.get(&6_005).unwrap(),
        replacement_blocks: repl_blocks_b1,
        replacement_logs_from_block: 6_004,
        replacement_logs: repl_logs_b1,
        fired: false,
    });

    let engine_a = DeltaSyncEngine::new(&client, &store_a, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(NonLogRefreshMode::EveryBlock);
    let err_a = engine_a
        .sync_to_block(Chain::Base, 6_008)
        .await
        .expect_err("mid-prefetch reorg MUST fail closed before committing orphaned window");
    assert!(
        matches!(err_a, IndexerError::Rpc(RpcError::ReorgDetected { .. })),
        "expected ReorgDetected on mid-prefetch reorg, got {err_a:?}"
    );
    assert!(
        state
            .read()
            .mid_prefetch_reorg
            .as_ref()
            .is_some_and(|t| t.fired),
        "mid-prefetch reorg trigger must have fired during prefetch_block_window"
    );
    assert_eq!(
        store_a
            .active_snapshot(Chain::Base)
            .unwrap()
            .header
            .block_number,
        6_000,
        "reorged prefetch window must NOT publish any orphaned block"
    );
    assert_eq!(
        store_a
            .journal()
            .latest_block(Chain::Base)
            .unwrap()
            .map(|h| h.block_number),
        Some(6_000),
        "reorged prefetch window must NOT journal any orphaned block"
    );

    // Retry sync on canonical Fork B1 and compare bit-for-bit against a fresh uncached store!
    let rep_a = engine_a.sync_to_block(Chain::Base, 6_008).await.unwrap();
    let tmp_fresh_a = TempDir::new().unwrap();
    let store_fresh_a = IndexerStore::open(tmp_fresh_a.path()).unwrap();
    let hyd_fresh_a = hpm_indexer::hydrate_pool_snapshot_with_store(
        &client,
        &hdr6000,
        &hyd_req,
        Some(&store_fresh_a),
        None,
    )
    .await
    .unwrap();
    let _ = store_fresh_a
        .publish_snapshot(
            Chain::Base,
            PoolSnapshot::clone(hyd_fresh_a.snapshot.as_ref()),
        )
        .unwrap();
    let engine_fresh_a = DeltaSyncEngine::new(&client, &store_fresh_a, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(NonLogRefreshMode::EveryBlock);
    let rep_fresh_a = engine_fresh_a
        .sync_to_block(Chain::Base, 6_008)
        .await
        .unwrap();
    assert_eq!(
        rep_a.snapshot.to_rkyv_bytes().unwrap().as_slice(),
        rep_fresh_a.snapshot.to_rkyv_bytes().unwrap().as_slice(),
        "recovered single-window pipelined snapshot must match fresh uncached Fork B1 scan bit-for-bit"
    );

    // ---- Subtest B: Multi-window catch-up (6_001..=6_020: Window 1=16, Window 2=4) with deep
    //      reorg back into Window 1 (`6_012..=6_020`) firing mid-Window-2 prefetch! ----
    // First extend canonical chain seamlessly from `6_008_b1` to `6_020_a2` so Window 1 covers
    // `6_001..=6_016` and Window 2 covers `6_017..=6_020`.
    let mut ext_hashes = BTreeMap::new();
    let mut repl_blocks_b2 = Vec::new();
    let mut repl_logs_b2 = Vec::new();
    {
        let mut w = state.write();
        w.logs.retain(|l| l.block_number <= 6_008);
        let mut ext_prev = *hashes_b1.get(&6_008).unwrap();
        for b in 6_009u64..=6_020u64 {
            let h = keccak256((b + 1_300_000).to_be_bytes());
            ext_hashes.insert(b, h);
            w.put_block(MockBlock {
                number: b,
                hash: h,
                parent_hash: ext_prev,
                state_root: keccak256((b + 1_310_000).to_be_bytes()),
                timestamp: base_ts + (b - 6_000) * 2,
                base_fee: 1_000_000,
            });
            ext_prev = h;
            let step = b - 6_000;
            setup_vault_block(&mut w, h, U256::from(4_000_000_000u64 + step * 111_000));
            w.logs.push(MockLogEntry {
                block_number: b,
                block_hash: h,
                tx_hash: keccak256((b + 1_320_000).to_be_bytes()),
                tx_index: 0,
                log_index: 0,
                address: pair,
                topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
                data: uni_v2_abi::Sync {
                    reserve0: Uint::<112, 2>::from(91_000u128 + u128::from(step) * 15),
                    reserve1: Uint::<112, 2>::from(182_000u128 + u128::from(step) * 25),
                }
                .encode_data(),
            });
        }

        // Build Fork B2 replacing `6_012..=6_020` (common ancestor = 6_011 inside Window 1!).
        let mut prev_b2 = *ext_hashes.get(&6_011).unwrap();
        for b in 6_012u64..=6_020u64 {
            let hb = keccak256((b + 1_400_000).to_be_bytes());
            repl_blocks_b2.push(MockBlock {
                number: b,
                hash: hb,
                parent_hash: prev_b2,
                state_root: keccak256((b + 1_410_000).to_be_bytes()),
                timestamp: base_ts + (b - 6_000) * 2,
                base_fee: 1_000_000,
            });
            prev_b2 = hb;
            let step = b - 6_000;
            setup_vault_block(&mut w, hb, U256::from(5_500_000_000u64 + step * 333_000));
            repl_logs_b2.push(MockLogEntry {
                block_number: b,
                block_hash: hb,
                tx_hash: keccak256((b + 1_420_000).to_be_bytes()),
                tx_index: 0,
                log_index: 0,
                address: pair,
                topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
                data: uni_v2_abi::Sync {
                    reserve0: Uint::<112, 2>::from(120_000u128 + u128::from(step) * 51),
                    reserve1: Uint::<112, 2>::from(240_000u128 + u128::from(step) * 62),
                }
                .encode_data(),
            });
        }
        // Trigger deep reorg mid-Window-2 prefetch on block `6_018_a2`!
        w.mid_prefetch_reorg = Some(MidPrefetchReorgTrigger {
            trigger_block_hash: *ext_hashes.get(&6_018).unwrap(),
            replacement_blocks: repl_blocks_b2,
            replacement_logs_from_block: 6_012,
            replacement_logs: repl_logs_b2,
            fired: false,
        });
    }

    let tmp_b = TempDir::new().unwrap();
    let store_b = IndexerStore::open(tmp_b.path()).unwrap();
    let hyd_b = hpm_indexer::hydrate_pool_snapshot_with_store(
        &client,
        &hdr6000,
        &hyd_req,
        Some(&store_b),
        None,
    )
    .await
    .unwrap();
    let _ = store_b
        .publish_snapshot(Chain::Base, PoolSnapshot::clone(hyd_b.snapshot.as_ref()))
        .unwrap();
    let engine_b = DeltaSyncEngine::new(&client, &store_b, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(NonLogRefreshMode::EveryBlock);

    let err_b = engine_b
        .sync_to_block(Chain::Base, 6_020)
        .await
        .expect_err("mid-Window-2 prefetch reorg must fail closed");
    assert!(matches!(
        err_b,
        IndexerError::Rpc(RpcError::ReorgDetected { .. })
    ));
    assert!(
        state
            .read()
            .mid_prefetch_reorg
            .as_ref()
            .is_some_and(|t| t.fired),
        "mid-Window-2 reorg trigger must have fired"
    );
    // Window 1 (`6_001..=6_016`) flushed cleanly; ZERO Window 2 blocks (`6_017..=6_020`) were journaled.
    assert_eq!(
        store_b
            .journal()
            .latest_block(Chain::Base)
            .unwrap()
            .map(|h| h.block_number),
        Some(6_016)
    );

    // Recovery sync MUST reconcile Window 1 (`6_016`), unwind `6_016..=6_012` back to `6_011`,
    // replay canonical Fork B2 (`6_012..=6_020`), and match a fresh uncached sync bit-for-bit!
    let rep_b = engine_b.sync_to_block(Chain::Base, 6_020).await.unwrap();
    let recovery_b = rep_b
        .reorg_recovery
        .as_ref()
        .expect("recovery sync must unwind Window 1 orphaned tail back to 6_011");
    assert_eq!(recovery_b.common_ancestor_block, 6_011);
    assert_eq!(recovery_b.unwound_blocks, 5);

    let tmp_fresh_b = TempDir::new().unwrap();
    let store_fresh_b = IndexerStore::open(tmp_fresh_b.path()).unwrap();
    let hyd_fresh_b = hpm_indexer::hydrate_pool_snapshot_with_store(
        &client,
        &hdr6000,
        &hyd_req,
        Some(&store_fresh_b),
        None,
    )
    .await
    .unwrap();
    let _ = store_fresh_b
        .publish_snapshot(
            Chain::Base,
            PoolSnapshot::clone(hyd_fresh_b.snapshot.as_ref()),
        )
        .unwrap();
    let engine_fresh_b = DeltaSyncEngine::new(&client, &store_fresh_b, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(NonLogRefreshMode::EveryBlock);
    let rep_fresh_b = engine_fresh_b
        .sync_to_block(Chain::Base, 6_020)
        .await
        .unwrap();

    assert_eq!(
        rep_b.snapshot.to_rkyv_bytes().unwrap().as_slice(),
        rep_fresh_b.snapshot.to_rkyv_bytes().unwrap().as_slice(),
        "multi-window mid-prefetch reorg recovery MUST match fresh uncached Fork B2 scan bit-for-bit"
    );
}
