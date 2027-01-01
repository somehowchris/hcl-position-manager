//! Integration tests verifying the three wallet discovery RPC optimizations:
//! 1. Collapsing 5 full-chain wallet `eth_getLogs` scans to 3 (40% RPC reduction) with bit-identical
//!    log footprint and deduplication across overlapping signatures.
//! 2. Coalescing `fetch_corroborating_counterparty_swaps` into compact block-span / address-array
//!    batches across single-block, multi-block, multi-counterparty, sparse/wide-gap, and `-32005`
//!    density-split scenarios (`>10x` RPC reduction on 100 swaps).
//! 3. Folding `Multicall3.getEthBalance(owner)` into `execute_pinned_discovery_probes` with clean
//!    fallback to `eth_getBalance` on subcall revert, malformed payload, whole-batch failure, and
//!    reorg detection.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration tests use explicit loopback mock RPC fixtures and direct assertions"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_primitives::{
    Address, B256, Bytes as AlloyBytes, I256, Signed, U256, Uint, address, keccak256,
};
use alloy_sol_types::{SolCall, SolEvent};
use hpm_domain::{AssetId, Chain, Known, ProtocolId, UnavailableReason};
use hpm_indexer::abi_ext::{balancer_ext, rewards_ext, univ2_ext};
use hpm_indexer::{
    AssetBasePrice, CashflowDirection, CheckpointCadence, HistoricalPricingTable, IndexerError,
    IndexerStore, PositionActivityStatus, WalletDiscoveryRequest, WalletHistoryRequest,
    discover_wallet_positions, reconstruct_wallet_history,
};
use hpm_protocols::abi::{
    erc20 as erc20_abi, erc721 as erc721_abi, erc4626 as erc4626_abi, solidly_v2 as solidly_v2_abi,
    uniswap_v3 as uni_v3_abi, weth as weth_abi,
};
use hpm_registry::ContractRegistry;
use hpm_rpc::multicall::{Result3, aggregate3Call, getEthBalanceCall};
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

const BASE_WETH: Address = address!("4200000000000000000000000000000000000006");
const BASE_USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const BASE_DAI: Address = address!("50c5725949A6F0c72E6C4a641F24049A917DB0Cb");
const WALLET: Address = address!("121212121212121212121212121212121212abcd");
const EXTERNAL: Address = address!("343434343434343434343434343434343434ef01");

#[derive(Clone)]
struct MockLog {
    block_number: u64,
    block_hash: B256,
    tx_hash: B256,
    tx_index: u64,
    log_index: u64,
    address: Address,
    topics: Vec<B256>,
    data: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EthBalanceMulticallMode {
    Succeed,
    RevertSubcall,
    MalformedReturn,
    FailWholeBatchPruned,
    FailWholeBatchPreMulticall,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirectBalanceMode {
    Succeed,
    ArchivePruned,
    ReorgCanonicalityError,
}

struct DiscoveryOptMockRpc {
    blocks: BTreeMap<u64, SnapshotHeader>,
    balances: BTreeMap<Address, U256>,
    calls: BTreeMap<(Address, Vec<u8>), Vec<u8>>,
    logs: Vec<MockLog>,
    eth_balance_mc_mode: EthBalanceMulticallMode,
    direct_balance_mode: DirectBalanceMode,
    max_log_span: Option<u64>,
    max_topics: Option<usize>,
    max_logs_per_response: Option<usize>,
    wallet_get_logs_calls: AtomicUsize,
    counterparty_get_logs_calls: AtomicUsize,
    get_logs_limit_errors: AtomicUsize,
    get_balance_calls: AtomicUsize,
    multicall_calls: AtomicUsize,
    recorded_cp_ranges: RwLock<Vec<(u64, u64, usize)>>,
    recorded_wallet_filters: RwLock<Vec<[Option<Vec<B256>>; 4]>>,
}

impl DiscoveryOptMockRpc {
    const fn new() -> Self {
        Self {
            blocks: BTreeMap::new(),
            balances: BTreeMap::new(),
            calls: BTreeMap::new(),
            logs: Vec::new(),
            eth_balance_mc_mode: EthBalanceMulticallMode::Succeed,
            direct_balance_mode: DirectBalanceMode::Succeed,
            max_log_span: None,
            max_topics: None,
            max_logs_per_response: None,
            wallet_get_logs_calls: AtomicUsize::new(0),
            counterparty_get_logs_calls: AtomicUsize::new(0),
            get_logs_limit_errors: AtomicUsize::new(0),
            get_balance_calls: AtomicUsize::new(0),
            multicall_calls: AtomicUsize::new(0),
            recorded_cp_ranges: RwLock::new(Vec::new()),
            recorded_wallet_filters: RwLock::new(Vec::new()),
        }
    }

    fn add_block(&mut self, number: u64, ts: u64) -> SnapshotHeader {
        let hash = keccak256(number.to_be_bytes());
        let parent_hash = keccak256(number.saturating_sub(1).to_be_bytes());
        let hdr = SnapshotHeader {
            chain: Chain::Base,
            block_number: number,
            block_hash: hash,
            parent_hash,
            state_root: B256::repeat_byte(0x22),
            timestamp: ts,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        };
        self.blocks.insert(number, hdr);
        hdr
    }

    fn respond(&self, method: &str, params: &[Value], id: &Value) -> Value {
        match method {
            "eth_getBlockByNumber" => {
                let tag = params.first().and_then(Value::as_str).unwrap_or("latest");
                let num = if tag == "latest" {
                    self.blocks.keys().next_back().copied().unwrap_or(0)
                } else {
                    u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap_or(0)
                };
                let hdr = self.blocks.get(&num).copied().unwrap_or_else(|| {
                    let hash = keccak256(num.to_be_bytes());
                    SnapshotHeader {
                        chain: Chain::Base,
                        block_number: num,
                        block_hash: hash,
                        parent_hash: keccak256(num.saturating_sub(1).to_be_bytes()),
                        state_root: B256::repeat_byte(0x22),
                        timestamp: 1_795_000_000 + num.saturating_mul(2),
                        base_fee_per_gas: 1_000_000,
                        excess_blob_gas: None,
                        prevrandao: None,
                    }
                });
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "number": format!("{:#x}", hdr.block_number),
                        "hash": format!("{:#x}", hdr.block_hash),
                        "parentHash": format!("{:#x}", hdr.parent_hash),
                        "nonce": "0x0000000000000000",
                        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                        "logsBloom": format!("0x{}", "00".repeat(256)),
                        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "stateRoot": format!("{:#x}", hdr.state_root),
                        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "miner": "0x0000000000000000000000000000000000000000",
                        "mixHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
                        "difficulty": "0x0",
                        "extraData": "0x",
                        "gasLimit": "0x1c9c380",
                        "gasUsed": "0x0",
                        "timestamp": format!("{:#x}", hdr.timestamp),
                        "baseFeePerGas": format!("{:#x}", hdr.base_fee_per_gas),
                        "transactions": [],
                        "uncles": []
                    }
                })
            }
            "eth_getBalance" => {
                self.get_balance_calls.fetch_add(1, Ordering::SeqCst);
                match self.direct_balance_mode {
                    DirectBalanceMode::ArchivePruned => {
                        return json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "missing trie node" }
                        });
                    }
                    DirectBalanceMode::ReorgCanonicalityError => {
                        return json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "block is not canonical" }
                        });
                    }
                    DirectBalanceMode::Succeed => {}
                }
                let addr: Address = params
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(Address::ZERO);
                let bal = self.balances.get(&addr).copied().unwrap_or(U256::ZERO);
                json!({ "jsonrpc": "2.0", "id": id, "result": format!("{bal:#x}") })
            }
            "eth_call" => {
                let tx = params.first().unwrap();
                let to: Address = tx
                    .get("to")
                    .and_then(Value::as_str)
                    .unwrap()
                    .parse()
                    .unwrap();
                let input: AlloyBytes = tx
                    .get("input")
                    .or_else(|| tx.get("data"))
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                if to == MULTICALL3_ADDRESS {
                    self.multicall_calls.fetch_add(1, Ordering::SeqCst);
                    match self.eth_balance_mc_mode {
                        EthBalanceMulticallMode::FailWholeBatchPruned => {
                            return json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32000, "message": "missing trie node" }
                            });
                        }
                        EthBalanceMulticallMode::FailWholeBatchPreMulticall => {
                            return json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": 3, "message": "execution reverted" }
                            });
                        }
                        _ => {}
                    }
                    let decoded = aggregate3Call::abi_decode(&input).unwrap();
                    let res: Vec<Result3> = decoded
                        .calls
                        .into_iter()
                        .map(|c| {
                            if c.target == MULTICALL3_ADDRESS
                                && let Ok(eth_call) = getEthBalanceCall::abi_decode(&c.callData)
                            {
                                return match self.eth_balance_mc_mode {
                                    EthBalanceMulticallMode::Succeed => {
                                        let bal = self
                                            .balances
                                            .get(&eth_call.addr)
                                            .copied()
                                            .unwrap_or(U256::ZERO);
                                        Result3 {
                                            success: true,
                                            returnData: AlloyBytes::from(
                                                getEthBalanceCall::abi_encode_returns(&bal),
                                            ),
                                        }
                                    }
                                    EthBalanceMulticallMode::RevertSubcall => Result3 {
                                        success: false,
                                        returnData: AlloyBytes::new(),
                                    },
                                    EthBalanceMulticallMode::MalformedReturn => Result3 {
                                        success: true,
                                        returnData: AlloyBytes::from_static(&[0xde, 0xad]),
                                    },
                                    EthBalanceMulticallMode::FailWholeBatchPruned
                                    | EthBalanceMulticallMode::FailWholeBatchPreMulticall => {
                                        Result3 {
                                            success: false,
                                            returnData: AlloyBytes::new(),
                                        }
                                    }
                                };
                            }
                            self.calls.get(&(c.target, c.callData.to_vec())).map_or(
                                Result3 {
                                    success: false,
                                    returnData: AlloyBytes::new(),
                                },
                                |d| Result3 {
                                    success: true,
                                    returnData: AlloyBytes::from(d.clone()),
                                },
                            )
                        })
                        .collect();
                    let encoded = aggregate3Call::abi_encode_returns(&res);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": format!("{}", AlloyBytes::from(encoded))
                    })
                } else {
                    self.calls.get(&(to, input.to_vec())).map_or_else(
                        || {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": 3, "message": "execution reverted" }
                            })
                        },
                        |ret| {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": format!("{}", AlloyBytes::from(ret.clone()))
                            })
                        },
                    )
                }
            }
            "eth_getLogs" => {
                let flt = params.first().unwrap();
                let from_n = flt.get("fromBlock").and_then(Value::as_str).map_or(0, |s| {
                    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0)
                });
                let to_n = flt
                    .get("toBlock")
                    .and_then(Value::as_str)
                    .map_or(u64::MAX, |s| {
                        u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(u64::MAX)
                    });
                let addrs: Vec<Address> = match flt.get("address") {
                    Some(Value::String(s)) => s.parse().ok().into_iter().collect(),
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| v.as_str()?.parse().ok())
                        .collect(),
                    _ => Vec::new(),
                };
                let topics_arr = flt
                    .get("topics")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let parse_t = |v: Option<&Value>| -> Option<Vec<B256>> {
                    match v? {
                        Value::String(s) => s.parse().ok().map(|x| vec![x]),
                        Value::Array(arr) => Some(
                            arr.iter()
                                .filter_map(|x| x.as_str()?.parse().ok())
                                .collect(),
                        ),
                        _ => None,
                    }
                };
                let t_filters = [
                    parse_t(topics_arr.first()),
                    parse_t(topics_arr.get(1)),
                    parse_t(topics_arr.get(2)),
                    parse_t(topics_arr.get(3)),
                ];

                if addrs.is_empty() {
                    self.wallet_get_logs_calls.fetch_add(1, Ordering::SeqCst);
                    self.recorded_wallet_filters.write().push(t_filters.clone());
                } else {
                    self.counterparty_get_logs_calls
                        .fetch_add(1, Ordering::SeqCst);
                    self.recorded_cp_ranges
                        .write()
                        .push((from_n, to_n, addrs.len()));
                }

                if let Some(cap) = self.max_topics
                    && t_filters[0]
                        .as_ref()
                        .is_some_and(|topics| topics.len() > cap)
                {
                    self.get_logs_limit_errors.fetch_add(1, Ordering::SeqCst);
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32005, "message": "Too many topics" }
                    });
                }

                if let Some(max_span) = self.max_log_span
                    && to_n.saturating_sub(from_n).saturating_add(1) > max_span
                {
                    self.get_logs_limit_errors.fetch_add(1, Ordering::SeqCst);
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32005, "message": "Log response size exceeded" }
                    });
                }

                let start_idx = self.logs.partition_point(|l| l.block_number < from_n);
                let mut matched = Vec::new();
                for log in &self.logs[start_idx..] {
                    if log.block_number > to_n {
                        break;
                    }
                    if !addrs.is_empty() && !addrs.contains(&log.address) {
                        continue;
                    }
                    let mut ok = true;
                    for (slot, want) in t_filters.iter().enumerate() {
                        if let Some(allowed) = want
                            && log.topics.get(slot).is_none_or(|t| !allowed.contains(t))
                        {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        continue;
                    }
                    matched.push(json!({
                        "address": format!("{:#x}", log.address),
                        "topics": log.topics.iter().map(|t| format!("{t:#x}")).collect::<Vec<_>>(),
                        "data": format!("{}", AlloyBytes::from(log.data.clone())),
                        "blockNumber": format!("{:#x}", log.block_number),
                        "blockHash": format!("{:#x}", log.block_hash),
                        "transactionHash": format!("{:#x}", log.tx_hash),
                        "transactionIndex": format!("{:#x}", log.tx_index),
                        "logIndex": format!("{:#x}", log.log_index),
                        "removed": false
                    }));
                    if let Some(cap) = self.max_logs_per_response
                        && matched.len() > cap
                    {
                        self.get_logs_limit_errors.fetch_add(1, Ordering::SeqCst);
                        return json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32005,
                                "message": "query returned more than max results"
                            }
                        });
                    }
                }
                json!({ "jsonrpc": "2.0", "id": id, "result": matched })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": method }
            }),
        }
    }
}

async fn spawn_mock(rpc: Arc<DiscoveryOptMockRpc>) -> ErpcClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let rpc = Arc::clone(&rpc);
            tokio::spawn(async move {
                let mut carry = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let body = loop {
                        if let Some(pos) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head_end = pos + 4;
                            let head = String::from_utf8_lossy(&carry[..head_end]).into_owned();
                            let len: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse().ok())
                                })
                                .unwrap_or(0);
                            if carry.len() >= head_end + len {
                                let body = carry[head_end..head_end + len].to_vec();
                                carry.drain(..head_end + len);
                                break body;
                            }
                        }
                        let n = match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        carry.extend_from_slice(&buf[..n]);
                    };

                    let call: Value = serde_json::from_slice(&body).unwrap();
                    let eval_one = |item: &Value| -> Value {
                        let method = item.get("method").and_then(Value::as_str).unwrap();
                        let params = item
                            .get("params")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let id = item.get("id").cloned().unwrap_or_else(|| json!(1));
                        rpc.respond(method, &params, &id)
                    };
                    let reply = match &call {
                        Value::Array(items) => {
                            Value::Array(items.iter().map(eval_one).collect()).to_string()
                        }
                        _ => eval_one(&call).to_string(),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{}",
                        reply.len(),
                        reply
                    );
                    if stream.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/8453")).unwrap();
    let cfg = ErpcConfig::from_endpoints(
        BTreeMap::from([(Chain::Base, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();
    ErpcClient::new(cfg).unwrap()
}

const fn block_ts(num: u64) -> u64 {
    1_795_000_000 + num.saturating_mul(2)
}

fn load_registry() -> ContractRegistry {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    ContractRegistry::load_from_dir(&dir).unwrap()
}

fn make_counterparty(idx: u64) -> Address {
    let mut bytes = [0_u8; 20];
    bytes[0] = 0xBA;
    bytes[12..20].copy_from_slice(&idx.to_be_bytes());
    Address::from(bytes)
}

#[tokio::test]
async fn merged_three_scan_wallet_footprint_is_bit_identical_and_cuts_log_rpcs_by_40_percent() {
    let registry = load_registry();
    let mut mock = DiscoveryOptMockRpc::new();
    let from = 10_000_u64;
    let to = 19_999_u64; // 10_000 blocks -> 10 chunks of 1_000 blocks.
    mock.add_block(to, 1_795_020_000);
    mock.balances
        .insert(WALLET, U256::from(5_000_000_000_000_000_000_u128));

    let owner_t = B256::left_padding_from(WALLET.as_slice());
    let ext_t = B256::left_padding_from(EXTERNAL.as_slice());
    let vault = address!("0000000000000000000000000000000000007001");
    let gauge = address!("0000000000000000000000000000000000007002");
    let pool_v3 = address!("0000000000000000000000000000000000007003");
    let pool_solidly = address!("0000000000000000000000000000000000007004");
    let clmm_nfpm = registry
        .iter_contracts()
        .find(|c| c.chain_id == Chain::Base.chain_id() && c.id.as_str().contains("nfpm"))
        .unwrap()
        .address;

    let mut push_log = |blk: u64, log_idx: u64, addr: Address, topics: Vec<B256>, data: Vec<u8>| {
        mock.logs.push(MockLog {
            block_number: blk,
            block_hash: keccak256(blk.to_be_bytes()),
            tx_hash: keccak256((blk, log_idx).0.to_be_bytes()),
            tx_index: 0,
            log_index: log_idx,
            address: addr,
            topics,
            data,
        });
    };

    // 1. Outbound & inbound ERC-20 transfers + self-transfer (matches BOTH topic1 & topic2!).
    push_log(
        10_010,
        0,
        BASE_USDC,
        vec![erc20_abi::Transfer::SIGNATURE_HASH, ext_t, owner_t],
        U256::from(1_000_u64).to_be_bytes::<32>().to_vec(),
    );
    push_log(
        11_010,
        1,
        BASE_DAI,
        vec![erc20_abi::Transfer::SIGNATURE_HASH, owner_t, ext_t],
        U256::from(500_u64).to_be_bytes::<32>().to_vec(),
    );
    push_log(
        12_010,
        2,
        BASE_USDC,
        vec![erc20_abi::Transfer::SIGNATURE_HASH, owner_t, owner_t],
        U256::from(250_u64).to_be_bytes::<32>().to_vec(),
    );
    // 2. Topic1-only events: WETH9.Deposit + SolidlyGauge.ClaimRewards.
    push_log(
        13_010,
        3,
        BASE_WETH,
        vec![weth_abi::Deposit::SIGNATURE_HASH, owner_t],
        U256::from(777_u64).to_be_bytes::<32>().to_vec(),
    );
    push_log(
        14_010,
        4,
        gauge,
        vec![rewards_ext::ClaimRewards::SIGNATURE_HASH, owner_t],
        U256::from(888_u64).to_be_bytes::<32>().to_vec(),
    );
    // 3. Topic2-only + Topic3-only events: ERC4626 Deposit & Withdraw.
    let dep = erc4626_abi::Deposit {
        sender: EXTERNAL,
        owner: WALLET,
        assets: U256::from(1_500_u64),
        shares: U256::from(1_500_u64),
    }
    .encode_log_data();
    push_log(15_010, 5, vault, dep.topics().to_vec(), dep.data.to_vec());
    let wdr = erc4626_abi::Withdraw {
        sender: EXTERNAL,
        receiver: EXTERNAL,
        owner: WALLET,
        assets: U256::from(300_u64),
        shares: U256::from(300_u64),
    }
    .encode_log_data();
    push_log(16_010, 6, vault, wdr.topics().to_vec(), wdr.data.to_vec());
    // 4. Overlapping Topic1OrTopic2 + Topic2 signatures: SolidlyV2.Swap & UniswapV3.Swap.
    let s2 = solidly_v2_abi::Swap {
        sender: WALLET,
        to: WALLET,
        amount0In: U256::from(100_u64),
        amount1In: U256::ZERO,
        amount0Out: U256::ZERO,
        amount1Out: U256::from(99_u64),
    }
    .encode_log_data();
    push_log(
        17_010,
        7,
        pool_solidly,
        s2.topics().to_vec(),
        s2.data.to_vec(),
    );
    let v3 = uni_v3_abi::Swap {
        sender: EXTERNAL,
        recipient: WALLET,
        amount0: I256::try_from(200_i128).unwrap(),
        amount1: I256::try_from(-198_i128).unwrap(),
        sqrtPriceX96: Uint::<160, 3>::from(1_u128 << 96),
        liquidity: 1_000,
        tick: Signed::<24, 1>::ZERO,
    }
    .encode_log_data();
    push_log(18_010, 8, pool_v3, v3.topics().to_vec(), v3.data.to_vec());
    // 5. Verified CLMM NFPM ERC-721 Transfer (same topic0 as ERC20.Transfer, 4 topics).
    push_log(
        19_010,
        9,
        clmm_nfpm,
        vec![
            erc721_abi::Transfer::SIGNATURE_HASH,
            B256::ZERO,
            owner_t,
            B256::from(U256::from(42_u64).to_be_bytes::<32>()),
        ],
        Vec::new(),
    );
    // 6. Unrelated other-wallet transfer (MUST NOT appear).
    push_log(
        15_500,
        10,
        BASE_USDC,
        vec![erc20_abi::Transfer::SIGNATURE_HASH, ext_t, ext_t],
        U256::from(999_999_u64).to_be_bytes::<32>().to_vec(),
    );

    mock.logs
        .sort_by_key(|l| (l.block_number, l.tx_index, l.log_index));
    mock.calls.insert(
        (vault, erc4626_abi::assetCall {}.abi_encode()),
        erc4626_abi::assetCall::abi_encode_returns(&BASE_USDC),
    );
    for pool in [pool_v3, pool_solidly] {
        mock.calls.insert(
            (pool, univ2_ext::token0Call {}.abi_encode()),
            univ2_ext::token0Call::abi_encode_returns(&BASE_USDC),
        );
        mock.calls.insert(
            (pool, univ2_ext::token1Call {}.abi_encode()),
            univ2_ext::token1Call::abi_encode_returns(&BASE_DAI),
        );
    }
    let bal_call = erc20_abi::balanceOfCall { account: WALLET }.abi_encode();
    for (tok, bal) in [
        (BASE_USDC, U256::from(1_000_u64)),
        (BASE_DAI, U256::from(500_u64)),
        (BASE_WETH, U256::from(777_u64)),
        (vault, U256::from(1_200_u64)),
        (gauge, U256::from(888_u64)),
    ] {
        mock.calls.insert(
            (tok, bal_call.clone()),
            erc20_abi::balanceOfCall::abi_encode_returns(&bal),
        );
    }

    let rpc = Arc::new(mock);
    let client = spawn_mock(Arc::clone(&rpc)).await;

    let req = WalletDiscoveryRequest::new(Chain::Base, WALLET, from, to);
    let rep = discover_wallet_positions(&client, &registry, None, &req)
        .await
        .unwrap();

    // Dynamic AIMD upward ladder covers 10_000 sparse blocks in 4 windows (1k, 2k, 4k, 3k) per
    // topic scan: 4 windows * 3 merged owner-slot scans = 12 eth_getLogs RPCs (exact 40% reduction
    // vs legacy 5 * 4 = 20 AIMD scans, and 76% fewer than pre-AIMD 5 * 10 = 50 fixed-1k scans).
    assert_eq!(rpc.wallet_get_logs_calls.load(Ordering::SeqCst), 12);
    // Distinct filter shapes issued (ignoring wire order of topics[0] OR-list) must be exactly 3
    // (owner in slot 1, slot 2, and slot 3), each issued identically across the 4 AIMD windows.
    let mut filter_counts: BTreeMap<[Option<BTreeSet<B256>>; 4], usize> = BTreeMap::new();
    for f in rpc.recorded_wallet_filters.read().iter() {
        let key = [
            f[0].as_ref().map(|v| v.iter().copied().collect()),
            f[1].as_ref().map(|v| v.iter().copied().collect()),
            f[2].as_ref().map(|v| v.iter().copied().collect()),
            f[3].as_ref().map(|v| v.iter().copied().collect()),
        ];
        *filter_counts.entry(key).or_insert(0) += 1;
    }
    assert_eq!(filter_counts.len(), 3);
    assert!(
        filter_counts.values().all(|&count| count == 4),
        "expected each of the 3 merged owner-slot scans to execute 4 AIMD windows, got {filter_counts:?}"
    );
    let unique_filters: BTreeSet<[Option<BTreeSet<B256>>; 4]> = filter_counts.into_keys().collect();
    assert_eq!(unique_filters.len(), 3);

    // Every single one of the 10 wallet-scoped events (deduplicated on self-transfer & swaps)
    // must appear in exact canonical chronological order, excluding the unrelated 11th log.
    assert_eq!(rep.interactions.len(), 10);
    let observed_blocks: Vec<u64> = rep.interactions.iter().map(|i| i.block_number).collect();
    assert_eq!(
        observed_blocks,
        vec![
            10_010, 11_010, 12_010, 13_010, 14_010, 15_010, 16_010, 17_010, 18_010, 19_010
        ]
    );
    assert_eq!(rep.interactions[2].event_name, "ERC20.Transfer");
    assert_eq!(rep.interactions[9].event_name, "ERC721.Transfer");
    assert_eq!(rep.interactions[9].token_id, Some(U256::from(42_u64)));

    // Under a 1_000-block upstream hard cap (-32005 + AIMD convergence + JSON-RPC batching),
    // the 3 merged owner-slot scans must remain 100% bit-identical to the unbounded AIMD run.
    let mut capped_mock = DiscoveryOptMockRpc::new();
    capped_mock.blocks.clone_from(&rpc.blocks);
    capped_mock.balances.clone_from(&rpc.balances);
    capped_mock.calls.clone_from(&rpc.calls);
    capped_mock.logs.clone_from(&rpc.logs);
    capped_mock.max_log_span = Some(1_000);
    let capped_rpc = Arc::new(capped_mock);
    let capped_client = spawn_mock(Arc::clone(&capped_rpc)).await;
    let capped_rep = discover_wallet_positions(&capped_client, &registry, None, &req)
        .await
        .unwrap();
    assert_eq!(capped_rep.interactions, rep.interactions);
    assert_eq!(capped_rep.positions, rep.positions);
    assert_eq!(capped_rep.native_balance, rep.native_balance);
    let capped_filters: BTreeSet<[Option<BTreeSet<B256>>; 4]> = capped_rpc
        .recorded_wallet_filters
        .read()
        .iter()
        .map(|f| {
            [
                f[0].as_ref().map(|v| v.iter().copied().collect()),
                f[1].as_ref().map(|v| v.iter().copied().collect()),
                f[2].as_ref().map(|v| v.iter().copied().collect()),
                f[3].as_ref().map(|v| v.iter().copied().collect()),
            ]
        })
        .collect();
    assert_eq!(capped_filters, unique_filters);
}

fn add_balancer_swap_tx(
    mock: &mut DiscoveryOptMockRpc,
    blk: u64,
    tx_idx: u64,
    base_log_idx: u64,
    cp: Address,
    amt_in: U256,
    amt_out: U256,
) {
    let owner_t = B256::left_padding_from(WALLET.as_slice());
    let cp_t = B256::left_padding_from(cp.as_slice());
    let bh = keccak256(blk.to_be_bytes());
    let tx_hash = keccak256((blk, tx_idx, base_log_idx).2.to_be_bytes());

    mock.logs.push(MockLog {
        block_number: blk,
        block_hash: bh,
        tx_hash,
        tx_index: tx_idx,
        log_index: base_log_idx,
        address: BASE_USDC,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, owner_t, cp_t],
        data: amt_in.to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLog {
        block_number: blk,
        block_hash: bh,
        tx_hash,
        tx_index: tx_idx,
        log_index: base_log_idx + 1,
        address: BASE_DAI,
        topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, cp_t, owner_t],
        data: amt_out.to_be_bytes::<32>().to_vec(),
    });
    let swap_ev = balancer_ext::Swap {
        poolId: B256::repeat_byte(0x44),
        tokenIn: BASE_USDC,
        tokenOut: BASE_DAI,
        amountIn: amt_in,
        amountOut: amt_out,
    }
    .encode_log_data();
    mock.logs.push(MockLog {
        block_number: blk,
        block_hash: bh,
        tx_hash,
        tx_index: tx_idx,
        log_index: base_log_idx + 2,
        address: cp,
        topics: swap_ev.topics().to_vec(),
        data: swap_ev.data.to_vec(),
    });
}

fn default_history_pricing() -> HistoricalPricingTable {
    let mut pricing = HistoricalPricingTable::default();
    let one = AssetBasePrice::from_base_units_per_token(6, U256::from(1_000_000_u64)).unwrap();
    pricing
        .default_by_token
        .insert(BASE_USDC, Known::Known(one));
    pricing.default_by_token.insert(BASE_DAI, Known::Known(one));
    pricing
}

#[tokio::test]
async fn coalesced_counterparty_swaps_handles_single_multi_sparse_and_32005_splits() {
    let registry = load_registry();

    // ---- Case A: Single-block single-counterparty ----
    {
        let mut mock = DiscoveryOptMockRpc::new();
        let from = 100_u64;
        let to = 140_u64;
        mock.add_block(from, block_ts(from));
        mock.add_block(to, block_ts(to));
        add_balancer_swap_tx(
            &mut mock,
            120,
            0,
            0,
            make_counterparty(1),
            U256::from(500_u64),
            U256::from(495_u64),
        );
        let rpc = Arc::new(mock);
        let client = spawn_mock(Arc::clone(&rpc)).await;
        let tmp = TempDir::new().unwrap();
        let store = IndexerStore::open(tmp.path()).unwrap();
        let mut req = WalletHistoryRequest::new(
            Chain::Base,
            WALLET,
            block_ts(from),
            block_ts(to),
            CheckpointCadence::CustomIntervalSecs(block_ts(to) - block_ts(from)),
            from..=to,
            AssetId::erc20(Chain::Base, BASE_USDC),
        );
        req.protocols = vec![ProtocolId::Weth];
        req.pricing = default_history_pricing();
        let rep = reconstruct_wallet_history(&client, &registry, &store, &req)
            .await
            .unwrap();
        assert_eq!(rep.all_cashflows.len(), 0);
        assert_eq!(rpc.counterparty_get_logs_calls.load(Ordering::SeqCst), 1);
    }

    // ---- Case B: 100 multi-block multi-counterparty swaps across 1k blocks + OTC & wrong-cp trap ----
    {
        let mut mock = DiscoveryOptMockRpc::new();
        let from = 20_000_u64;
        let to = 20_999_u64;
        mock.add_block(from, block_ts(from));
        mock.add_block(to, block_ts(to));
        for i in 0_u64..100 {
            let blk = from + i * 10;
            let cp = make_counterparty((i % 16) + 1);
            add_balancer_swap_tx(
                &mut mock,
                blk,
                i,
                i * 3,
                cp,
                U256::from(10_000_u64 + i),
                U256::from(9_900_u64 + i),
            );
        }
        // Uncorroborated opposing-token OTC transfer at block 20_505 MUST be preserved, even
        // when ANOTHER counterparty in the same coalesced batch (`cp_1`) emits a Swap log in that
        // exact same tx (verifies strict local `(block, emitter)` filtering!).
        let otc_cp = make_counterparty(99);
        let other_cp = make_counterparty(1);
        let owner_t = B256::left_padding_from(WALLET.as_slice());
        let otc_t = B256::left_padding_from(otc_cp.as_slice());
        let trap_tx = keccak256(b"trap-tx-cross-counterparty");
        let bh_trap = keccak256(20_505_u64.to_be_bytes());
        mock.logs.push(MockLog {
            block_number: 20_505,
            block_hash: bh_trap,
            tx_hash: trap_tx,
            tx_index: 500,
            log_index: 5_000,
            address: BASE_USDC,
            topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, owner_t, otc_t],
            data: U256::from(77_777_u64).to_be_bytes::<32>().to_vec(),
        });
        mock.logs.push(MockLog {
            block_number: 20_505,
            block_hash: bh_trap,
            tx_hash: trap_tx,
            tx_index: 500,
            log_index: 5_001,
            address: BASE_DAI,
            topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, otc_t, owner_t],
            data: U256::from(77_777_u64).to_be_bytes::<32>().to_vec(),
        });
        // `other_cp` (which IS in the same coalesced address batch!) emits a swap in `trap_tx`,
        // but `otc_cp` did NOT emit any swap -> MUST NOT corroborate `otc_cp`'s transfers!
        let decoy_swap = balancer_ext::Swap {
            poolId: B256::repeat_byte(0x99),
            tokenIn: BASE_USDC,
            tokenOut: BASE_DAI,
            amountIn: U256::from(77_777_u64),
            amountOut: U256::from(77_777_u64),
        }
        .encode_log_data();
        mock.logs.push(MockLog {
            block_number: 20_505,
            block_hash: bh_trap,
            tx_hash: trap_tx,
            tx_index: 500,
            log_index: 5_002,
            address: other_cp,
            topics: decoy_swap.topics().to_vec(),
            data: decoy_swap.data.to_vec(),
        });
        mock.logs
            .sort_by_key(|l| (l.block_number, l.tx_index, l.log_index));

        let rpc = Arc::new(mock);
        let client = spawn_mock(Arc::clone(&rpc)).await;
        let tmp = TempDir::new().unwrap();
        let store = IndexerStore::open(tmp.path()).unwrap();
        let mut req = WalletHistoryRequest::new(
            Chain::Base,
            WALLET,
            block_ts(from),
            block_ts(to),
            CheckpointCadence::CustomIntervalSecs(block_ts(to) - block_ts(from)),
            from..=to,
            AssetId::erc20(Chain::Base, BASE_USDC),
        );
        req.protocols = vec![ProtocolId::Weth];
        req.pricing = default_history_pricing();
        let rep = reconstruct_wallet_history(&client, &registry, &store, &req)
            .await
            .unwrap();

        // 101 counterparty lookups across 1_000 blocks & 17 distinct counterparties -> 1 single RPC (>100x reduction)!
        assert_eq!(rpc.counterparty_get_logs_calls.load(Ordering::SeqCst), 1);
        // All 100 genuine Balancer swaps excluded; ONLY the 2 uncorroborated OTC legs remain!
        let summary: Vec<(u64, Address, CashflowDirection, U256)> = rep
            .all_cashflows
            .iter()
            .map(|c| (c.block_number, c.asset, c.direction, c.amount_raw))
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    20_505,
                    BASE_USDC,
                    CashflowDirection::Outflow,
                    U256::from(77_777_u64)
                ),
                (
                    20_505,
                    BASE_DAI,
                    CashflowDirection::Inflow,
                    U256::from(77_777_u64)
                ),
            ]
        );
    }

    // ---- Case C: Sparse / wide gaps (blocks 100..=105 and 50_100..=50_105) ----
    {
        let mut mock = DiscoveryOptMockRpc::new();
        let from = 100_u64;
        let to = 50_110_u64;
        mock.add_block(from, block_ts(from));
        mock.add_block(to, block_ts(to));
        for (idx, blk) in [100_u64, 105, 50_100, 50_105].into_iter().enumerate() {
            let idx_u64 = u64::try_from(idx).unwrap();
            add_balancer_swap_tx(
                &mut mock,
                blk,
                idx_u64,
                idx_u64 * 3,
                make_counterparty(1),
                U256::from(1_000_u64 + idx_u64),
                U256::from(990_u64 + idx_u64),
            );
        }
        let rpc = Arc::new(mock);
        let client = spawn_mock(Arc::clone(&rpc)).await;
        let tmp = TempDir::new().unwrap();
        let store = IndexerStore::open(tmp.path()).unwrap();
        let mut req = WalletHistoryRequest::new(
            Chain::Base,
            WALLET,
            block_ts(from),
            block_ts(to),
            CheckpointCadence::CustomIntervalSecs(block_ts(to) - block_ts(from)),
            from..=to,
            AssetId::erc20(Chain::Base, BASE_USDC),
        );
        req.protocols = vec![ProtocolId::Weth];
        req.pricing = default_history_pricing();
        let rep = reconstruct_wallet_history(&client, &registry, &store, &req)
            .await
            .unwrap();
        assert_eq!(rep.all_cashflows.len(), 0);
        // Exactly 2 tight spans: [100, 105] and [50_100, 50_105] (never scanning the 50k gap!).
        assert_eq!(rpc.counterparty_get_logs_calls.load(Ordering::SeqCst), 2);
        let ranges: Vec<(u64, u64)> = rpc
            .recorded_cp_ranges
            .read()
            .iter()
            .map(|&(lo, hi, _)| (lo, hi))
            .collect();
        assert_eq!(ranges, vec![(100, 105), (50_100, 50_105)]);
    }

    // ---- Case D: -32005 density split on 100 swaps across 1_000 blocks ----
    {
        let mut mock = DiscoveryOptMockRpc::new();
        let from = 30_000_u64;
        let to = 30_999_u64;
        mock.add_block(from, block_ts(from));
        mock.add_block(to, block_ts(to));
        // Trigger -32005 whenever a single eth_getLogs returns > 30 logs!
        mock.max_logs_per_response = Some(30);
        for i in 0_u64..100 {
            let blk = from + i * 10;
            add_balancer_swap_tx(
                &mut mock,
                blk,
                i,
                i * 3,
                make_counterparty(1),
                U256::from(5_000_u64 + i),
                U256::from(4_950_u64 + i),
            );
        }
        let rpc = Arc::new(mock);
        let client = spawn_mock(Arc::clone(&rpc)).await;
        let tmp = TempDir::new().unwrap();
        let store = IndexerStore::open(tmp.path()).unwrap();
        let mut req = WalletHistoryRequest::new(
            Chain::Base,
            WALLET,
            block_ts(from),
            block_ts(to),
            CheckpointCadence::CustomIntervalSecs(block_ts(to) - block_ts(from)),
            from..=to,
            AssetId::erc20(Chain::Base, BASE_USDC),
        );
        req.protocols = vec![ProtocolId::Weth];
        req.pricing = default_history_pricing();
        let rep = reconstruct_wallet_history(&client, &registry, &store, &req)
            .await
            .unwrap();

        // Adaptive splitting must have triggered and STILL corroborated all 100 swaps cleanly
        // in far fewer RPCs than the legacy 100 per-swap RPCs!
        assert!(rpc.get_logs_limit_errors.load(Ordering::SeqCst) > 0);
        let cp_rpcs = rpc.counterparty_get_logs_calls.load(Ordering::SeqCst);
        assert!(cp_rpcs < 15);
        assert_eq!(rep.all_cashflows.len(), 0);
    }
}

#[tokio::test]
async fn pinned_discovery_probes_folds_get_eth_balance_into_multicall3_and_falls_back_cleanly() {
    let registry = load_registry();
    let blk = 40_000_u64;
    let bal_call = erc20_abi::balanceOfCall { account: WALLET }.abi_encode();

    let build_mock = |mc_mode: EthBalanceMulticallMode, bal_mode: DirectBalanceMode| {
        let mut mock = DiscoveryOptMockRpc::new();
        mock.add_block(blk, 1_795_000_000);
        mock.eth_balance_mc_mode = mc_mode;
        mock.direct_balance_mode = bal_mode;
        mock.balances
            .insert(WALLET, U256::from(7_500_000_000_000_000_000_u128));
        mock.calls.insert(
            (BASE_WETH, bal_call.clone()),
            erc20_abi::balanceOfCall::abi_encode_returns(&U256::from(123_456_u64)),
        );
        Arc::new(mock)
    };

    // Case A: Multicall3.getEthBalance succeeds -> 0 eth_getBalance RPCs, 1 Multicall3 RPC!
    let rpc_ok = build_mock(EthBalanceMulticallMode::Succeed, DirectBalanceMode::Succeed);
    let client_ok = spawn_mock(Arc::clone(&rpc_ok)).await;
    let mut req = WalletDiscoveryRequest::new(Chain::Base, WALLET, blk, blk);
    req.protocols = vec![ProtocolId::Weth];
    let rep_ok = discover_wallet_positions(&client_ok, &registry, None, &req)
        .await
        .unwrap();
    assert_eq!(
        rep_ok.native_balance,
        Known::Known(U256::from(7_500_000_000_000_000_000_u128))
    );
    assert_eq!(rpc_ok.get_balance_calls.load(Ordering::SeqCst), 0);
    assert_eq!(rpc_ok.multicall_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rep_ok.failed_probe_count, 0);
    assert_eq!(rep_ok.positions.len(), 1);
    assert_eq!(
        rep_ok.positions[0].balance_or_shares,
        Known::Known(U256::from(123_456_u64))
    );

    // Case B: Multicall3.getEthBalance subcall reverts -> seamless fallback to eth_getBalance,
    //         ZERO pollution of failed_probe_count, identical discovered positions!
    let rpc_rev = build_mock(
        EthBalanceMulticallMode::RevertSubcall,
        DirectBalanceMode::Succeed,
    );
    let client_rev = spawn_mock(Arc::clone(&rpc_rev)).await;
    let rep_rev = discover_wallet_positions(&client_rev, &registry, None, &req)
        .await
        .unwrap();
    assert_eq!(rep_rev.native_balance, rep_ok.native_balance);
    assert_eq!(rep_rev.positions, rep_ok.positions);
    assert_eq!(rep_rev.failed_probe_count, 0);
    assert_eq!(rpc_rev.multicall_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rpc_rev.get_balance_calls.load(Ordering::SeqCst), 1);

    // Case C: Multicall3.getEthBalance returns malformed bytes -> seamless fallback!
    let rpc_bad = build_mock(
        EthBalanceMulticallMode::MalformedReturn,
        DirectBalanceMode::Succeed,
    );
    let client_bad = spawn_mock(Arc::clone(&rpc_bad)).await;
    let rep_bad = discover_wallet_positions(&client_bad, &registry, None, &req)
        .await
        .unwrap();
    assert_eq!(rep_bad.native_balance, rep_ok.native_balance);
    assert_eq!(rep_bad.positions, rep_ok.positions);
    assert_eq!(rep_bad.failed_probe_count, 0);
    assert_eq!(rpc_bad.get_balance_calls.load(Ordering::SeqCst), 1);

    // Case D1: Whole-batch Multicall3 failure on pre-Multicall3 block -> native balance still
    //          resolves via eth_getBalance while positions fail closed as Unverified!
    let rpc_pre = build_mock(
        EthBalanceMulticallMode::FailWholeBatchPreMulticall,
        DirectBalanceMode::Succeed,
    );
    let client_pre = spawn_mock(Arc::clone(&rpc_pre)).await;
    let rep_pre = discover_wallet_positions(&client_pre, &registry, None, &req)
        .await
        .unwrap();
    assert_eq!(rep_pre.native_balance, rep_ok.native_balance);
    assert_eq!(rpc_pre.get_balance_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rep_pre.positions.len(), 1);
    assert_eq!(
        rep_pre.positions[0].status,
        PositionActivityStatus::Unverified
    );

    // Case D2: Whole-batch archive pruned -> honest Known::Unavailable(ArchiveUnavailable)!
    let rpc_pruned = build_mock(
        EthBalanceMulticallMode::FailWholeBatchPruned,
        DirectBalanceMode::ArchivePruned,
    );
    let client_pruned = spawn_mock(Arc::clone(&rpc_pruned)).await;
    let rep_pruned = discover_wallet_positions(&client_pruned, &registry, None, &req)
        .await
        .unwrap();
    assert_eq!(
        rep_pruned.native_balance,
        Known::Unavailable(UnavailableReason::ArchiveUnavailable)
    );
    assert_eq!(
        rep_pruned.positions[0].balance_or_shares,
        Known::Unavailable(UnavailableReason::ArchiveUnavailable)
    );

    // Case E: Fallback eth_getBalance detects canonicality reorg -> propagates ReorgDetected!
    let rpc_reorg = build_mock(
        EthBalanceMulticallMode::RevertSubcall,
        DirectBalanceMode::ReorgCanonicalityError,
    );
    let client_reorg = spawn_mock(Arc::clone(&rpc_reorg)).await;
    let err = discover_wallet_positions(&client_reorg, &registry, None, &req)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        IndexerError::Rpc(RpcError::ReorgDetected { .. })
    ));
}

fn push_noise_balancer_swaps(
    mock: &mut DiscoveryOptMockRpc,
    blk: u64,
    cp: Address,
    count: u64,
    base_log_idx: u64,
) {
    let bh = keccak256(blk.to_be_bytes());
    for i in 0..count {
        let swap_ev = balancer_ext::Swap {
            poolId: B256::repeat_byte(0x77),
            tokenIn: BASE_USDC,
            tokenOut: BASE_DAI,
            amountIn: U256::from(1_000_u64 + i),
            amountOut: U256::from(990_u64 + i),
        }
        .encode_log_data();
        mock.logs.push(MockLog {
            block_number: blk,
            block_hash: bh,
            tx_hash: keccak256((blk, cp.0[19], i).0.to_be_bytes()),
            tx_index: 1_000 + i,
            log_index: base_log_idx + i,
            address: cp,
            topics: swap_ev.topics().to_vec(),
            data: swap_ev.data.to_vec(),
        });
    }
}

#[tokio::test]
async fn sparse_swaps_filter_by_transaction_before_keeping_the_first_duplicate() {
    let mut mock = DiscoveryOptMockRpc::new();
    let (from, to) = (100, 700);
    mock.add_block(from, block_ts(from));
    mock.add_block(to, block_ts(to));
    let cp = make_counterparty(1);
    for block in [110, 610] {
        add_balancer_swap_tx(
            &mut mock,
            block,
            7,
            block,
            cp,
            U256::from(500),
            U256::from(495),
        );
        let valid = mock.logs.pop().unwrap();
        // An unrelated transaction must not claim the same (block, tx index, log index).
        mock.logs.push(MockLog {
            tx_hash: B256::repeat_byte(0xab),
            ..valid.clone()
        });
        let mut conflict = valid.clone();
        conflict.data.fill(0);
        if block == 110 {
            mock.logs.extend([valid, conflict]);
            push_noise_balancer_swaps(&mut mock, 300, cp, 16, 0);
        } else {
            mock.logs.extend([conflict, valid]);
        }
    }

    let rpc = Arc::new(mock);
    let client = spawn_mock(Arc::clone(&rpc)).await;
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    let mut req = WalletHistoryRequest::new(
        Chain::Base,
        WALLET,
        block_ts(from),
        block_ts(to),
        CheckpointCadence::CustomIntervalSecs(block_ts(to) - block_ts(from)),
        from..=to,
        AssetId::erc20(Chain::Base, BASE_USDC),
    );
    req.protocols = vec![ProtocolId::Weth];
    req.pricing = default_history_pricing();
    let rep = reconstruct_wallet_history(&client, &load_registry(), &store, &req)
        .await
        .unwrap();

    assert_eq!(rpc.recorded_cp_ranges.read().as_slice(), &[(110, 610, 1)]);
    // Only block 610 keeps the zero-amount swap, leaving both transfers external.
    let flows: Vec<_> = rep
        .all_cashflows
        .iter()
        .map(|c| (c.block_number, c.asset))
        .collect();
    assert_eq!(flows, [(610, BASE_USDC), (610, BASE_DAI)]);
}

#[tokio::test]
async fn coalesced_counterparty_swaps_falls_back_on_single_block_and_intervening_block_exhaustion()
{
    let registry = load_registry();

    // ---- Case 1: Two counterparties in the SAME single block exceed per-response limit together,
    //      while each counterparty individually fits under the limit! ----
    {
        let mut mock = DiscoveryOptMockRpc::new();
        let from = 60_000_u64;
        let to = 60_040_u64;
        let hot_blk = 60_020_u64;
        mock.add_block(from, block_ts(from));
        mock.add_block(to, block_ts(to));
        // Per-response cap = 25 logs: each counterparty has 1 wallet swap + 18 unrelated swaps
        // (= 19 <= 25 individually), but together in `hot_blk` they produce 38 > 25 logs!
        mock.max_logs_per_response = Some(25);

        let cp_a = make_counterparty(1);
        let cp_b = make_counterparty(2);
        add_balancer_swap_tx(
            &mut mock,
            hot_blk,
            0,
            0,
            cp_a,
            U256::from(10_000_u64),
            U256::from(9_950_u64),
        );
        add_balancer_swap_tx(
            &mut mock,
            hot_blk,
            1,
            3,
            cp_b,
            U256::from(20_000_u64),
            U256::from(19_900_u64),
        );
        push_noise_balancer_swaps(&mut mock, hot_blk, cp_a, 18, 100);
        push_noise_balancer_swaps(&mut mock, hot_blk, cp_b, 18, 200);
        mock.logs
            .sort_by_key(|l| (l.block_number, l.tx_index, l.log_index));

        let rpc = Arc::new(mock);
        let client = spawn_mock(Arc::clone(&rpc)).await;
        let tmp = TempDir::new().unwrap();
        let store = IndexerStore::open(tmp.path()).unwrap();
        let mut req = WalletHistoryRequest::new(
            Chain::Base,
            WALLET,
            block_ts(from),
            block_ts(to),
            CheckpointCadence::CustomIntervalSecs(block_ts(to) - block_ts(from)),
            from..=to,
            AssetId::erc20(Chain::Base, BASE_USDC),
        );
        req.protocols = vec![ProtocolId::Weth];
        req.pricing = default_history_pricing();

        let rep = reconstruct_wallet_history(&client, &registry, &store, &req)
            .await
            .unwrap();
        // Initial coalesced `(hot_blk, [cp_a, cp_b])` hit -32005 -> ChunkLimitExhausted ->
        // fallback split `[cp_a]` and `[cp_b]` succeeded and corroborated BOTH swaps!
        assert!(rpc.get_logs_limit_errors.load(Ordering::SeqCst) >= 1);
        assert_eq!(rpc.counterparty_get_logs_calls.load(Ordering::SeqCst), 3);
        assert_eq!(rep.all_cashflows.len(), 0);
    }

    // ---- Case 2: Intervening UNREQUESTED block inside a coalesced span exceeds single-block
    //      per-response limit -> fallback excludes the intervening block while keeping left/right
    //      spans coalesced! ----
    {
        let mut mock = DiscoveryOptMockRpc::new();
        let from = 70_000_u64;
        let to = 70_250_u64;
        mock.add_block(from, block_ts(from));
        mock.add_block(to, block_ts(to));
        mock.max_logs_per_response = Some(25);

        let cp = make_counterparty(1);
        // 5 wallet swaps before hot intervening block (70_010..=70_014) and 5 after (70_200..=70_204).
        for i in 0_u64..5 {
            add_balancer_swap_tx(
                &mut mock,
                70_010 + i,
                i,
                i * 3,
                cp,
                U256::from(1_000_u64 + i),
                U256::from(990_u64 + i),
            );
            add_balancer_swap_tx(
                &mut mock,
                70_200 + i,
                10 + i,
                100 + i * 3,
                cp,
                U256::from(2_000_u64 + i),
                U256::from(1_990_u64 + i),
            );
        }
        // Intervening unrequested block 70_100 has 40 unrelated swaps (> 25 single-block cap)!
        push_noise_balancer_swaps(&mut mock, 70_100, cp, 40, 500);
        mock.logs
            .sort_by_key(|l| (l.block_number, l.tx_index, l.log_index));

        let rpc = Arc::new(mock);
        let client = spawn_mock(Arc::clone(&rpc)).await;
        let tmp = TempDir::new().unwrap();
        let store = IndexerStore::open(tmp.path()).unwrap();
        let mut req = WalletHistoryRequest::new(
            Chain::Base,
            WALLET,
            block_ts(from),
            block_ts(to),
            CheckpointCadence::CustomIntervalSecs(block_ts(to) - block_ts(from)),
            from..=to,
            AssetId::erc20(Chain::Base, BASE_USDC),
        );
        req.protocols = vec![ProtocolId::Weth];
        req.pricing = default_history_pricing();

        let rep = reconstruct_wallet_history(&client, &registry, &store, &req)
            .await
            .unwrap();
        assert!(rpc.get_logs_limit_errors.load(Ordering::SeqCst) >= 1);
        // All 10 wallet swaps corroborated with zero residual external cashflows!
        assert_eq!(rep.all_cashflows.len(), 0);
        // Fallback re-queried tight coalesced `[70_010, 70_014]` and `[70_200, 70_204]` excluding 70_100!
        let ranges = rpc.recorded_cp_ranges.read().clone();
        assert!(ranges.contains(&(70_010, 70_014, 1)));
        assert!(ranges.contains(&(70_200, 70_204, 1)));
    }

    // ---- Case 3: Irreducible single `(block, counterparty)` exceeding the limit STILL fails
    //      closed with `ChunkLimitExhausted` (never silently drops logs!). ----
    {
        let mut mock = DiscoveryOptMockRpc::new();
        let from = 80_000_u64;
        let to = 80_040_u64;
        let hot_blk = 80_020_u64;
        mock.add_block(from, block_ts(from));
        mock.add_block(to, block_ts(to));
        mock.max_logs_per_response = Some(10);

        let cp = make_counterparty(1);
        add_balancer_swap_tx(
            &mut mock,
            hot_blk,
            0,
            0,
            cp,
            U256::from(500_u64),
            U256::from(495_u64),
        );
        push_noise_balancer_swaps(&mut mock, hot_blk, cp, 15, 100);
        mock.logs
            .sort_by_key(|l| (l.block_number, l.tx_index, l.log_index));

        let rpc = Arc::new(mock);
        let client = spawn_mock(Arc::clone(&rpc)).await;
        let req = WalletDiscoveryRequest::new(Chain::Base, WALLET, from, to);
        let err = discover_wallet_positions(&client, &registry, None, &req)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            IndexerError::Rpc(RpcError::ChunkLimitExhausted { block, .. }) if block == hot_blk
        ));
    }
}

#[tokio::test]
async fn merged_wallet_log_scan_falls_back_by_halving_topic0s_on_single_block_limit_exhaustion() {
    let registry = load_registry();
    let mut mock = DiscoveryOptMockRpc::new();
    let from = 90_000_u64;
    let to = 90_010_u64;
    let hot_blk = 90_005_u64;
    mock.add_block(from, block_ts(from));
    mock.add_block(to, block_ts(to));
    // Cap = 25 logs: 18 outbound ERC20.Transfers + 18 WETH9.Deposits in the SAME single block
    // both share `topics[1] = owner` (combined = 36 > 25, while each signature alone = 18 <= 25).
    mock.max_logs_per_response = Some(25);
    mock.balances
        .insert(WALLET, U256::from(1_000_000_000_000_000_000_u128));

    let owner_t = B256::left_padding_from(WALLET.as_slice());
    let ext_t = B256::left_padding_from(EXTERNAL.as_slice());
    let bh = keccak256(hot_blk.to_be_bytes());
    for i in 0_u64..18 {
        mock.logs.push(MockLog {
            block_number: hot_blk,
            block_hash: bh,
            tx_hash: keccak256((0x11_u64, i).1.to_be_bytes()),
            tx_index: i,
            log_index: i * 2,
            address: BASE_USDC,
            topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, owner_t, ext_t],
            data: U256::from(100_u64 + i).to_be_bytes::<32>().to_vec(),
        });
        mock.logs.push(MockLog {
            block_number: hot_blk,
            block_hash: bh,
            tx_hash: keccak256((0x22_u64, i).1.to_be_bytes()),
            tx_index: 100 + i,
            log_index: i * 2 + 1,
            address: BASE_WETH,
            topics: vec![weth_abi::Deposit::SIGNATURE_HASH, owner_t],
            data: U256::from(200_u64 + i).to_be_bytes::<32>().to_vec(),
        });
    }
    // Also add 1 event before and 1 event after `hot_blk` to verify prefix/suffix spans survive intact.
    mock.logs.push(MockLog {
        block_number: from,
        block_hash: keccak256(from.to_be_bytes()),
        tx_hash: keccak256(b"before-hot"),
        tx_index: 0,
        log_index: 0,
        address: BASE_WETH,
        topics: vec![weth_abi::Deposit::SIGNATURE_HASH, owner_t],
        data: U256::from(1_u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs.push(MockLog {
        block_number: to,
        block_hash: keccak256(to.to_be_bytes()),
        tx_hash: keccak256(b"after-hot"),
        tx_index: 0,
        log_index: 0,
        address: BASE_WETH,
        topics: vec![weth_abi::Deposit::SIGNATURE_HASH, owner_t],
        data: U256::from(2_u64).to_be_bytes::<32>().to_vec(),
    });
    mock.logs
        .sort_by_key(|l| (l.block_number, l.tx_index, l.log_index));

    let rpc = Arc::new(mock);
    let client = spawn_mock(Arc::clone(&rpc)).await;
    let mut req = WalletDiscoveryRequest::new(Chain::Base, WALLET, from, to);
    req.protocols = vec![ProtocolId::Weth];

    let rep = discover_wallet_positions(&client, &registry, None, &req)
        .await
        .unwrap();
    assert!(rpc.get_logs_limit_errors.load(Ordering::SeqCst) >= 1);
    // Exact 1 (prefix) + 18 (ERC20.Transfer) + 18 (WETH9.Deposit) + 1 (suffix) = 38 interactions!
    assert_eq!(rep.interactions.len(), 38);
    let transfer_count = rep
        .interactions
        .iter()
        .filter(|i| i.event_name == "ERC20.Transfer")
        .count();
    let weth_dep_count = rep
        .interactions
        .iter()
        .filter(|i| i.event_name == "WETH9.Deposit")
        .count();
    assert_eq!(transfer_count, 18);
    assert_eq!(weth_dep_count, 20);
}

#[tokio::test]
async fn topic_count_refusal_splits_pending_range_and_preserves_the_wallet_report() {
    let registry = load_registry();
    let from = 91_000_u64;
    let to = from + 75;
    let owner = B256::left_padding_from(WALLET.as_slice());
    let other = B256::left_padding_from(EXTERNAL.as_slice());
    let fixture = |max_topics| {
        let mut rpc = DiscoveryOptMockRpc::new();
        rpc.max_topics = max_topics;
        rpc.add_block(to, block_ts(to));
        for block in [from, from + 37, to] {
            rpc.logs.push(MockLog {
                block_number: block,
                block_hash: keccak256(block.to_be_bytes()),
                tx_hash: keccak256(block.to_be_bytes()),
                tx_index: 0,
                log_index: 0,
                address: BASE_USDC,
                topics: vec![erc20_abi::Transfer::SIGNATURE_HASH, other, owner],
                data: U256::from(37_u64).to_be_bytes::<32>().to_vec(),
            });
        }
        Arc::new(rpc)
    };
    let req = WalletDiscoveryRequest::new(Chain::Base, WALLET, from, to);
    let reference = spawn_mock(fixture(None)).await;
    let expected = discover_wallet_positions(&reference, &registry, None, &req)
        .await
        .unwrap();
    assert_eq!(expected.interactions.len(), 3);
    let rpc = fixture(Some(8));
    let client = spawn_mock(Arc::clone(&rpc)).await;
    let actual = discover_wallet_positions(&client, &registry, None, &req)
        .await
        .unwrap();
    assert_eq!(actual, expected);
    assert!(rpc.get_logs_limit_errors.load(Ordering::SeqCst) > 0);
    assert!(rpc.wallet_get_logs_calls.load(Ordering::SeqCst) < 76);
    assert!(rpc.recorded_wallet_filters.read().iter().all(|filter| {
        filter[1..]
            .iter()
            .any(|slot| slot.as_deref() == Some(&[owner][..]))
    }));
}

#[tokio::test]
async fn topic_count_refusal_for_one_signature_is_terminal() {
    let registry = load_registry();
    let mut mock = DiscoveryOptMockRpc::new();
    mock.max_topics = Some(0);
    mock.add_block(91_000, block_ts(91_000));
    let client = spawn_mock(Arc::new(mock)).await;
    let req = WalletDiscoveryRequest::new(Chain::Base, WALLET, 91_000, 91_000);
    let result = discover_wallet_positions(&client, &registry, None, &req).await;
    assert!(matches!(
        result,
        Err(IndexerError::Rpc(RpcError::ChunkLimitExhausted {
            block: 91_000,
            ..
        }))
    ));
}
