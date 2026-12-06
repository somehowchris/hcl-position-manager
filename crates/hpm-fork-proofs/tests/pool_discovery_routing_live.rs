//! End-to-end RPC-only multi-protocol pool discovery, fail-closed 9-family hydration,
//! 5-stage `ConvexRouter` optimization + Stage-4 exact `U256` sequential replay, `DeltaSyncEngine`
//! forward sync + L1/L2 reorg rollback, and env-gated live Base / Ethereum Mainnet ephemeral
//! Anvil + local REVM 43 execution parity proofs (`SPEC-06`, `ADR-001`, `ADR-003`).
//!
//! Strictly enforces:
//! - 100% RPC-only data plane (`ADR-001` / `INV-CLI-04`) — zero third-party indexers or APIs.
//! - Zero account impersonation and zero state cheats (`ADR-003`); all live proofs run strictly
//!   read-only discovery, hydration, routing, and local REVM 43 (`ErpcForkDb`) verification on
//!   ephemeral `anvil` forks.
//! - Zero first-party `dyn`, zero `unsafe`, and zero floats in monetary/swap outputs.

#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::print_stdout,
    reason = "integration and live fork proofs construct deterministic fixtures and assert loudly"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, I256, U256, address, keccak256};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use hpm_domain::{
    AssetId, AssetKind, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, PositionId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
    SwapWireAbi,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_fork_proofs::{
    AnvilLaunchConfig, EphemeralAnvilHarness, workspace_root_dir, zero_l1_fee_base_config,
};
use hpm_indexer::abi_ext::{
    balancer_ext, curve_ng_ext, erc20_ext, pendle_ext, slipstream_ext, solidly_v2_ext, univ2_ext,
    univ3_ext,
};
use hpm_indexer::{
    BytecodeCheckPolicy, DEFAULT_ACTIVE_TICK_WINDOW_WORDS, DeltaSyncConfig, DeltaSyncEngine,
    HydrationConfig, HydrationRequest, HydrationStrictness, IndexerStore, PoolDiscoveryConfig,
    PoolSeed, TickHydrationMode, compute_univ4_pool_id, discover_chain_pools,
    hydrate_pool_snapshot_with,
};
use hpm_pool_state::{
    AddressBytes, CustodyKind, PmmFlavor, PoolBitmaps, PoolGraphCsr, PoolId, PoolKindTag,
    PoolLocator, PoolSnapshot, PoolSnapshotHeader, PoolVenueMeta, ProactivePmmSoA, ShiftedCpSoA,
    ShiftedFlavor, TokenId, TokenMeta, U256Bytes, UniV4PoolKey,
};
use hpm_protocols::abi::{
    erc20 as erc20_abi, erc4626 as erc4626_abi, pendle as pendle_abi, solidly_v2 as solidly_v2_abi,
    uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi, uniswap_v4 as uni_v4_abi,
};
use hpm_registry::ContractRegistry;
use hpm_routing::{
    ConvexRouter, NettingMode, PathHop, PoolStateOverlay, ProtocolMask, RouteRequest, SolveBudget,
    SwapDemandKind, SwapLeg, TokenDemand, TradeOutcome, clmm_sqrt_ratio_at_tick,
};
use hpm_rpc::multicall::{Result3, aggregate3Call};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader};
use hpm_sim::{
    BaseL1FeeConfig, ErpcForkDb, PostConditionEnforcement, RegistryEnforcement, SimBackendDb,
    SimulationBlockMode, SimulationRequest, Simulator,
};
use parking_lot::RwLock;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const WAD: u128 = 1_000_000_000_000_000_000;
const BASE_WETH: Address = address!("4200000000000000000000000000000000000006");
const BASE_DAI: Address = address!("50c5725949A6F0c72E6C4a641F24049A917DB0Cb");
const BASE_USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");

const MAINNET_WETH: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
const MAINNET_USDC: Address = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");

mod quote_abi {
    use alloy_sol_types::sol;

    sol! {
        /// Canonical Uniswap V2 Router02 read-only `getAmountsOut` quote entrypoint.
        interface IUniswapV2Router02Quote {
            function getAmountsOut(uint256 amountIn, address[] calldata path) external view returns (uint256[] memory amounts);
        }

        /// Canonical Uniswap V3 `QuoterV2` `quoteExactInputSingle` entrypoint.
        interface IUniswapV3QuoterV2 {
            struct QuoteExactInputSingleParams {
                address tokenIn;
                address tokenOut;
                uint256 amountIn;
                uint24 fee;
                uint160 sqrtPriceLimitX96;
            }

            function quoteExactInputSingle(QuoteExactInputSingleParams memory params)
                external
                returns (
                    uint256 amountOut,
                    uint160 sqrtPriceX96After,
                    uint32 initializedTicksCrossed,
                    uint256 gasEstimate
                );
        }

        /// Canonical Uniswap V4 `V4Quoter` `quoteExactInputSingle` entrypoint.
        interface IUniswapV4Quoter {
            struct PoolKey {
                address currency0;
                address currency1;
                uint24 fee;
                int24 tickSpacing;
                address hooks;
            }

            struct QuoteExactSingleParams {
                PoolKey poolKey;
                bool zeroForOne;
                uint128 exactAmount;
                bytes hookData;
            }

            function quoteExactInputSingle(QuoteExactSingleParams memory params)
                external
                returns (uint256 amountOut, uint256 gasEstimate);
        }

        /// Canonical Aerodrome Slipstream `Metaquoter` `quoteExactInputSingleV3` entrypoint.
        interface IAeroMetaquoter {
            function quoteExactInputSingleV3(
                address pool,
                address tokenIn,
                uint256 amountIn,
                uint160 sqrtPriceLimitX96
            )
                external
                returns (
                    uint256 amountOut,
                    uint160 sqrtPriceX96After,
                    uint32 initializedTicksCrossed
                );
        }

        /// Canonical Curve StableSwap-NG `get_dy` read-only quote entrypoint.
        interface ICurveNgQuote {
            function get_dy(int128 i, int128 j, uint256 dx) external view returns (uint256);
        }

        /// Canonical Curve `CryptoSwap` v2 / TwoCrypto-NG / TriCrypto-NG `get_dy` read-only quote entrypoint.
        interface ICurveCryptoQuote {
            function get_dy(uint256 i, uint256 j, uint256 dx) external view returns (uint256);
        }

        /// Canonical ERC-4626 `previewDeposit` / `previewRedeem` read-only quote entrypoints.
        interface IErc4626PreviewQuote {
            function previewDeposit(uint256 assets) external view returns (uint256);
            function previewRedeem(uint256 shares) external view returns (uint256);
        }
    }
}

use quote_abi::{
    IAeroMetaquoter, ICurveCryptoQuote, ICurveNgQuote, IErc4626PreviewQuote,
    IUniswapV2Router02Quote, IUniswapV3QuoterV2, IUniswapV4Quoter,
};

// ---------------------------------------------------------------------------
// Deterministic multi-block, block-hash-pinned loopback mock eRPC server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockBlock {
    number: u64,
    hash: B256,
    parent_hash: B256,
    timestamp: u64,
}

#[derive(Clone)]
struct MockLog {
    block_number: u64,
    block_hash: B256,
    tx_index: u64,
    log_index: u64,
    address: Address,
    topics: Vec<B256>,
    data: Vec<u8>,
}

#[derive(Default)]
struct MockPipelineRpc {
    blocks_by_num: BTreeMap<u64, MockBlock>,
    blocks_by_hash: BTreeMap<B256, MockBlock>,
    code: BTreeMap<Address, Vec<u8>>,
    /// Block-hash-scoped `Multicall3` inner call responses: `(block_hash, target, calldata) -> ret`.
    calls: BTreeMap<(B256, Address, Vec<u8>), Vec<u8>>,
    /// Fallback block-independent answers (used when no block-specific override exists).
    default_calls: BTreeMap<(Address, Vec<u8>), Vec<u8>>,
    logs: Vec<MockLog>,
}

impl MockPipelineRpc {
    fn put_block(&mut self, block: MockBlock) {
        self.blocks_by_num.insert(block.number, block.clone());
        self.blocks_by_hash.insert(block.hash, block);
    }

    fn set_code(&mut self, addr: Address) {
        self.code
            .insert(addr, vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00]);
    }

    fn answer_default(&mut self, target: Address, calldata: Vec<u8>, ret: Vec<u8>) {
        self.default_calls.insert((target, calldata), ret);
    }

    fn answer_at(&mut self, block_hash: B256, target: Address, calldata: Vec<u8>, ret: Vec<u8>) {
        self.calls.insert((block_hash, target, calldata), ret);
    }

    fn respond(&self, method: &str, params: &[Value]) -> Option<Value> {
        match method {
            "eth_getBlockByNumber" => {
                let tag = params.first()?.as_str()?;
                let blk = if tag == "latest" {
                    self.blocks_by_num.values().next_back()?
                } else {
                    let n = u64::from_str_radix(tag.trim_start_matches("0x"), 16).ok()?;
                    self.blocks_by_num.get(&n)?
                };
                Some(block_json(blk))
            }
            "eth_getBlockByHash" => {
                let h: B256 = params.first()?.as_str()?.parse().ok()?;
                let blk = self.blocks_by_hash.get(&h)?;
                Some(block_json(blk))
            }
            "eth_getCode" => {
                let addr: Address = params.first()?.as_str()?.parse().ok()?;
                let bytes = self.code.get(&addr).cloned().unwrap_or_default();
                Some(json!(AlloyBytes::from(bytes)))
            }
            "eth_call" => {
                let obj = params.first()?;
                let input_str = obj.get("input").or_else(|| obj.get("data"))?.as_str()?;
                let input: AlloyBytes = input_str.parse().ok()?;
                let blk_hash = parse_block_hash_param(params.get(1), self)?;
                let calls = aggregate3Call::abi_decode(&input).ok()?.calls;
                let results: Vec<Result3> = calls
                    .into_iter()
                    .map(|c| {
                        let calldata_vec = c.callData.to_vec();
                        let found = self
                            .calls
                            .get(&(blk_hash, c.target, calldata_vec.clone()))
                            .or_else(|| self.default_calls.get(&(c.target, calldata_vec)));
                        found.map_or(
                            Result3 {
                                success: false,
                                returnData: AlloyBytes::new(),
                            },
                            |data| Result3 {
                                success: true,
                                returnData: AlloyBytes::from(data.clone()),
                            },
                        )
                    })
                    .collect();
                Some(json!(AlloyBytes::from(aggregate3Call::abi_encode_returns(
                    &results
                ))))
            }
            "eth_getLogs" => {
                let flt = params.first()?;
                let filter_block_hash = flt
                    .get("blockHash")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<B256>().ok());
                let from_b = flt
                    .get("fromBlock")
                    .and_then(Value::as_str)
                    .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                    .unwrap_or(0);
                let to_b = flt
                    .get("toBlock")
                    .and_then(Value::as_str)
                    .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                    .unwrap_or(u64::MAX);
                let addrs: Vec<Address> = match flt.get("address") {
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                        .collect(),
                    Some(Value::String(s)) => s.parse().into_iter().collect(),
                    _ => Vec::new(),
                };
                let topic0s: Vec<B256> = flt
                    .get("topics")
                    .and_then(Value::as_array)
                    .and_then(|t| t.first())
                    .map_or_default(|t0| match t0 {
                        Value::Array(arr) => arr
                            .iter()
                            .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                            .collect(),
                        Value::String(s) => s.parse().into_iter().collect(),
                        _ => Vec::new(),
                    });
                let mut out = Vec::new();
                for l in &self.logs {
                    if let Some(bh) = filter_block_hash {
                        if l.block_hash != bh {
                            continue;
                        }
                    } else {
                        if l.block_number < from_b || l.block_number > to_b {
                            continue;
                        }
                        let Some(canon) = self.blocks_by_num.get(&l.block_number) else {
                            continue;
                        };
                        if canon.hash != l.block_hash {
                            continue;
                        }
                    }
                    if !addrs.is_empty() && !addrs.contains(&l.address) {
                        continue;
                    }
                    if !topic0s.is_empty()
                        && l.topics.first().is_none_or(|t0| !topic0s.contains(t0))
                    {
                        continue;
                    }
                    out.push(json!({
                        "address": format!("{:#x}", l.address),
                        "topics": l.topics.iter().map(|t| format!("{t:#x}")).collect::<Vec<_>>(),
                        "data": format!("{}", AlloyBytes::from(l.data.clone())),
                        "blockNumber": format!("{:#x}", l.block_number),
                        "blockHash": format!("{:#x}", l.block_hash),
                        "transactionHash": format!("{:#x}", keccak256(l.log_index.to_be_bytes())),
                        "transactionIndex": format!("{:#x}", l.tx_index),
                        "logIndex": format!("{:#x}", l.log_index),
                        "removed": false
                    }));
                }
                Some(Value::Array(out))
            }
            _ => None,
        }
    }
}

fn parse_block_hash_param(param: Option<&Value>, rpc: &MockPipelineRpc) -> Option<B256> {
    let p = param?;
    if let Some(obj) = p.as_object()
        && let Some(h) = obj.get("blockHash").and_then(Value::as_str)
    {
        return h.parse().ok();
    }
    if let Some(s) = p.as_str() {
        if s == "latest" {
            return rpc.blocks_by_num.values().next_back().map(|b| b.hash);
        }
        if let Ok(n) = u64::from_str_radix(s.trim_start_matches("0x"), 16) {
            return rpc.blocks_by_num.get(&n).map(|b| b.hash);
        }
    }
    None
}

fn block_json(b: &MockBlock) -> Value {
    json!({
        "number": format!("{:#x}", b.number),
        "hash": format!("{:#x}", b.hash),
        "parentHash": format!("{:#x}", b.parent_hash),
        "stateRoot": format!("{:#x}", B256::repeat_byte(0x22)),
        "mixHash": format!("{:#x}", B256::ZERO),
        "timestamp": format!("{:#x}", b.timestamp),
        "baseFeePerGas": "0xf4240",
        "nonce": "0x0000000000000000",
        "sha3Uncles": format!("{:#x}", B256::ZERO),
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionsRoot": format!("{:#x}", B256::ZERO),
        "receiptsRoot": format!("{:#x}", B256::ZERO),
        "miner": format!("{:#x}", Address::ZERO),
        "difficulty": "0x0",
        "extraData": "0x",
        "gasLimit": "0x1c9c380",
        "gasUsed": "0x0",
        "transactions": [],
        "uncles": []
    })
}

async fn serve_mock_rpc(state: Arc<RwLock<MockPipelineRpc>>, chain: Chain) -> ErpcClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 262_144];
                let mut filled = 0usize;
                let header_end = loop {
                    let Ok(n) = stream.read(&mut buf[filled..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    filled = filled.saturating_add(n);
                    if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos.saturating_add(4);
                    }
                    if filled == buf.len() {
                        buf.resize(buf.len().saturating_mul(2), 0);
                    }
                };
                let headers_str = String::from_utf8_lossy(&buf[..header_end]);
                let content_len: usize = headers_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let total_needed = header_end.saturating_add(content_len);
                if total_needed > buf.len() {
                    buf.resize(total_needed, 0);
                }
                while filled < total_needed {
                    let Ok(n) = stream.read(&mut buf[filled..total_needed]).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    filled = filled.saturating_add(n);
                }
                let body = &buf[header_end..filled.min(total_needed)];
                let resp_val = match serde_json::from_slice::<Value>(body) {
                    Ok(Value::Array(batch)) => {
                        let guard = st.read();
                        Value::Array(
                            batch
                                .into_iter()
                                .map(|item| handle_single_rpc(&guard, &item))
                                .collect(),
                        )
                    }
                    Ok(single) => {
                        let guard = st.read();
                        handle_single_rpc(&guard, &single)
                    }
                    Err(_) => {
                        json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}})
                    }
                };
                let resp_bytes = serde_json::to_vec(&resp_val).unwrap_or_default();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&resp_bytes).await;
            });
        }
    });

    let url: url::Url = format!(
        "http://127.0.0.1:{}/main/evm/{}",
        addr.port(),
        chain.chain_id().0
    )
    .parse()
    .unwrap();
    let cfg = ErpcConfig::from_endpoints(
        BTreeMap::from([(chain, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )
    .unwrap();
    ErpcClient::new(cfg).unwrap()
}

fn handle_single_rpc(rpc: &MockPipelineRpc, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req
        .get("params")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    rpc.respond(method, params).map_or_else(
        || {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": format!("unmocked {method}")}})
        },
        |result| json!({"jsonrpc": "2.0", "id": id, "result": result}),
    )
}

/// Computes `(word_pos, bit_pos)` for an initialized CLMM tick at `tick_spacing`.
fn clmm_word_and_bit(tick: i32, tick_spacing: i32) -> (i16, u32) {
    let compressed = tick.div_euclid(tick_spacing);
    let word_i32 = compressed >> 8;
    let bit_i32 = compressed & 0xFF;
    (
        i16::try_from(word_i32).expect("word fits i16"),
        u32::try_from(bit_i32).expect("bit in 0..256"),
    )
}

/// Independently replays every concrete `SwapLeg` in sequential order against a fresh mutable
/// [`PoolStateOverlay`] and asserts 0-wei and 0-tick parity against `ConvexRouter` Stage 4.
fn assert_stage4_sequential_replay_parity(snapshot: &PoolSnapshot, legs: &[SwapLeg]) {
    let mut overlay = PoolStateOverlay::new(snapshot);
    for (idx, leg) in legs.iter().enumerate() {
        let tid_in = asset_token_id(snapshot, leg.token_in);
        let tid_out = asset_token_id(snapshot, leg.token_out);
        let replayed = overlay
            .execute_hop(
                PathHop {
                    pool_id: leg.pool_id,
                    token_in: tid_in,
                    token_out: tid_out,
                },
                leg.amount_in,
            )
            .expect("Stage-4 exact U256 replay succeeds for every routed leg");
        assert_eq!(
            replayed.amount_out, leg.expected_amount_out,
            "leg {idx} ({:?} {:?}) Stage-4 exact U256 replay mismatch",
            leg.protocol_tag, leg.pool_address
        );
        assert_eq!(
            replayed.crossed_ticks, leg.crossed_ticks,
            "leg {idx} crossed-tick count mismatch"
        );
        assert_eq!(
            replayed.pool_address, leg.pool_address,
            "leg {idx} pool address mismatch"
        );
        assert_eq!(
            replayed.protocol_tag, leg.protocol_tag,
            "leg {idx} protocol tag mismatch"
        );
        assert!(
            leg.min_amount_out <= leg.expected_amount_out,
            "leg {idx} slippage floor exceeds expected output"
        );
    }
}

fn asset_token_id(snapshot: &PoolSnapshot, asset: AssetId) -> TokenId {
    match asset.kind {
        AssetKind::Native => snapshot
            .token_id(Address::ZERO)
            .expect("native token present in snapshot"),
        AssetKind::Erc20(addr) => snapshot
            .token_id(addr)
            .expect("ERC-20 token present in snapshot"),
    }
}

// ---------------------------------------------------------------------------
// Test 1: Unconditional offline deterministic 9-family discovery -> FailClosed
// hydration (HydrateActiveWindow) -> ConvexRouter 5-stage + Stage-4 replay ->
// DeltaSyncEngine forward sync + factory creation -> L1/L2 reorg rollback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn offline_mock_rpc_factory_discovery_nine_family_hydration_convex_routing_and_reorg_rollback()
 {
    let manifest_dir = workspace_root_dir().join("contracts");
    let registry = ContractRegistry::load_from_dir(&manifest_dir).expect("load manifest registry");

    let lookup = |id: &str| -> Address {
        registry
            .iter_contracts()
            .find(|c| c.id.as_str() == id)
            .expect("manifest contract exists")
            .address
    };
    let v2_factory = lookup("uniswap_v2_factory_base");
    let aero_v2_factory = lookup("aerodrome_v2_pool_factory_base");
    let v3_factory = lookup("uniswap_v3_factory_base");
    let aero_cl_factory = lookup("aerodrome_cl_factory_base");
    let v4_mgr = lookup("uniswap_v4_pool_manager_base");
    let v4_view = lookup("uniswap_v4_state_view_base");
    let curve_factory = lookup("curve_stableswap_ng_factory_base");
    let bal_vault = lookup("balancer_v3_vault_base");
    let pendle_factory = lookup("pendle_market_factory_v6_base");
    let pendle_router = lookup("pendle_router_v4_base");
    let vault_eth = lookup("moonwell_metamorpho_eth_base");

    let p_v2 = address!("2000000000000000000000000000000000000001");
    let p_aero_v2 = address!("2000000000000000000000000000000000000002");
    let p_v3 = address!("2000000000000000000000000000000000000003");
    let p_aero_cl = address!("2000000000000000000000000000000000000004");
    let p_curve = address!("2000000000000000000000000000000000000005");
    let p_bal = address!("2000000000000000000000000000000000000006");
    let p_pendle = address!("2000000000000000000000000000000000000007");
    let p_v2_created = address!("2000000000000000000000000000000000000099");

    let bh_49999 = keccak256(b"w6-e2e-block-49999");
    let bh_50000 = keccak256(b"w6-e2e-block-50000");
    let bh_50001_a = keccak256(b"w6-e2e-block-50001-fork-a");
    let bh_50001_b = keccak256(b"w6-e2e-block-50001-fork-b");
    let base_ts = 1_795_000_000u64;

    let mut rpc = MockPipelineRpc::default();
    rpc.put_block(MockBlock {
        number: 49_999,
        hash: bh_49999,
        parent_hash: B256::repeat_byte(0x01),
        timestamp: base_ts - 2,
    });
    rpc.put_block(MockBlock {
        number: 50_000,
        hash: bh_50000,
        parent_hash: bh_49999,
        timestamp: base_ts,
    });

    for addr in [
        p_v2,
        p_aero_v2,
        p_v3,
        p_aero_cl,
        v4_mgr,
        v4_view,
        p_curve,
        p_bal,
        p_pendle,
        vault_eth,
        p_v2_created,
    ] {
        rpc.set_code(addr);
    }

    // Real ERC-20 decimals() responses
    rpc.answer_default(
        BASE_WETH,
        erc20_ext::decimalsCall {}.abi_encode(),
        erc20_ext::decimalsCall::abi_encode_returns(&18u8),
    );
    rpc.answer_default(
        BASE_USDC,
        erc20_ext::decimalsCall {}.abi_encode(),
        erc20_ext::decimalsCall::abi_encode_returns(&6u8),
    );
    rpc.answer_default(
        BASE_DAI,
        erc20_ext::decimalsCall {}.abi_encode(),
        erc20_ext::decimalsCall::abi_encode_returns(&18u8),
    );
    rpc.answer_default(
        vault_eth,
        erc20_ext::decimalsCall {}.abi_encode(),
        erc20_ext::decimalsCall::abi_encode_returns(&18u8),
    );

    // 1. UniV2 WETH/USDC (500 WETH / 1,500,000 USDC @ $3,000/WETH, 30 bps)
    let v2_r0_base = U256::from(500u128 * WAD);
    let v2_r1_base = U256::from(1_500_000u128 * 1_000_000);
    rpc.answer_default(
        v2_factory,
        univ2_ext::allPairsLengthCall {}.abi_encode(),
        U256::from(1u64).abi_encode(),
    );
    rpc.answer_default(
        v2_factory,
        univ2_ext::allPairsCall { index: U256::ZERO }.abi_encode(),
        p_v2.abi_encode(),
    );
    rpc.answer_default(
        p_v2,
        univ2_ext::token0Call {}.abi_encode(),
        BASE_WETH.abi_encode(),
    );
    rpc.answer_default(
        p_v2,
        univ2_ext::token1Call {}.abi_encode(),
        BASE_USDC.abi_encode(),
    );
    rpc.answer_default(
        p_v2,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        (v2_r0_base, v2_r1_base, U256::from(base_ts)).abi_encode(),
    );

    // 2. AeroV2 Volatile WETH/USDC (400 WETH / 1,200,000 USDC, 20 bps)
    rpc.answer_default(
        aero_v2_factory,
        solidly_v2_abi::allPoolsLengthCall {}.abi_encode(),
        U256::from(1u64).abi_encode(),
    );
    rpc.answer_default(
        aero_v2_factory,
        solidly_v2_ext::allPoolsCall { index: U256::ZERO }.abi_encode(),
        p_aero_v2.abi_encode(),
    );
    rpc.answer_default(
        p_aero_v2,
        univ2_ext::token0Call {}.abi_encode(),
        BASE_WETH.abi_encode(),
    );
    rpc.answer_default(
        p_aero_v2,
        univ2_ext::token1Call {}.abi_encode(),
        BASE_USDC.abi_encode(),
    );
    rpc.answer_default(
        p_aero_v2,
        solidly_v2_ext::POOL_TYPECall {}.abi_encode(),
        B256::right_padding_from(b"V2_VOLATILE").abi_encode(),
    );
    rpc.answer_default(
        aero_v2_factory,
        solidly_v2_ext::getFeeCall {
            pool: p_aero_v2,
            stable: false,
        }
        .abi_encode(),
        U256::from(20u64).abi_encode(),
    );
    rpc.answer_default(
        p_aero_v2,
        solidly_v2_abi::getReservesCall {}.abi_encode(),
        (
            U256::from(400u128 * WAD),
            U256::from(1_200_000u128 * 1_000_000),
            U256::from(base_ts),
        )
            .abi_encode(),
    );

    // 3. UniV3 WETH/USDC (500 ppm, tick_spacing 10) with active initialized ticks including an
    // inner tick `-196_260` that a multi-WETH ZeroForOne swap crosses!
    let v3_tick = -196_250i32;
    let v3_sqrt = clmm_sqrt_ratio_at_tick(v3_tick).expect("valid sqrt price at -196250");
    let v3_liq: u128 = 200_000_000_000_000_000; // 2e17 -> crosses inner tick -196260 at ~1.82 WETH, ~66 WETH total depth!
    rpc.answer_default(
        v3_factory,
        univ3_ext::getPoolCall {
            tokenA: BASE_WETH,
            tokenB: BASE_USDC,
            fee: alloy_primitives::Uint::<24, 1>::from(500u32),
        }
        .abi_encode(),
        p_v3.abi_encode(),
    );
    rpc.answer_default(
        p_v3,
        univ2_ext::token0Call {}.abi_encode(),
        BASE_WETH.abi_encode(),
    );
    rpc.answer_default(
        p_v3,
        univ2_ext::token1Call {}.abi_encode(),
        BASE_USDC.abi_encode(),
    );
    rpc.answer_default(
        p_v3,
        univ3_ext::feeCall {}.abi_encode(),
        U256::from(500u32).abi_encode(),
    );
    rpc.answer_default(
        p_v3,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        I256::try_from(10i32).unwrap().abi_encode(),
    );
    rpc.answer_default(
        p_v3,
        uni_v3_abi::slot0Call {}.abi_encode(),
        (
            v3_sqrt,
            I256::try_from(v3_tick).unwrap(),
            U256::ZERO,
            U256::from(1u64),
            U256::from(1u64),
            U256::ZERO,
            true,
        )
            .abi_encode(),
    );
    rpc.answer_default(
        p_v3,
        univ3_ext::liquidityCall {}.abi_encode(),
        v3_liq.abi_encode(),
    );
    let (v3_active_word, _) = clmm_word_and_bit(v3_tick, 10);
    let v3_ticks_spec: [(i32, i128); 3] = [
        (-196_500, i128::try_from(v3_liq).unwrap()),
        (-196_260, -i128::try_from(v3_liq / 2).unwrap()), // crossing downward adds +v3_liq/2
        (-196_000, -i128::try_from(v3_liq).unwrap()),
    ];
    let mut v3_bitmaps: BTreeMap<i16, U256> = BTreeMap::new();
    for (tick, liq_net) in v3_ticks_spec {
        let (w, bit) = clmm_word_and_bit(tick, 10);
        *v3_bitmaps.entry(w).or_insert(U256::ZERO) |= U256::from(1u64) << bit;
        rpc.answer_default(
            p_v3,
            univ3_ext::ticksCall {
                tick: alloy_primitives::Signed::<24, 1>::try_from(tick).unwrap(),
            }
            .abi_encode(),
            (
                U256::from(v3_liq),
                I256::try_from(liq_net).unwrap(),
                U256::ZERO,
                U256::ZERO,
                I256::ZERO,
                U256::ZERO,
                U256::ZERO,
                true,
            )
                .abi_encode(),
        );
    }
    let window_i16 = i16::try_from(DEFAULT_ACTIVE_TICK_WINDOW_WORDS).unwrap();
    for w in (v3_active_word - window_i16)..=(v3_active_word + window_i16) {
        let word_val = v3_bitmaps.get(&w).copied().unwrap_or(U256::ZERO);
        rpc.answer_default(
            p_v3,
            univ3_ext::tickBitmapCall { wordPosition: w }.abi_encode(),
            word_val.abi_encode(),
        );
    }

    // 4. AeroCL WETH/USDC (400 ppm, tick_spacing 50)
    let aero_cl_tick = -196_250i32;
    let aero_cl_sqrt = clmm_sqrt_ratio_at_tick(aero_cl_tick).expect("valid aero cl sqrt");
    let aero_cl_liq: u128 = 500_000_000_000_000_000;
    rpc.answer_default(
        aero_cl_factory,
        slipstream_ext::allPoolsLengthCall {}.abi_encode(),
        U256::from(1u64).abi_encode(),
    );
    rpc.answer_default(
        aero_cl_factory,
        slipstream_ext::allPoolsCall { index: U256::ZERO }.abi_encode(),
        p_aero_cl.abi_encode(),
    );
    rpc.answer_default(
        p_aero_cl,
        univ2_ext::token0Call {}.abi_encode(),
        BASE_WETH.abi_encode(),
    );
    rpc.answer_default(
        p_aero_cl,
        univ2_ext::token1Call {}.abi_encode(),
        BASE_USDC.abi_encode(),
    );
    rpc.answer_default(
        p_aero_cl,
        univ3_ext::feeCall {}.abi_encode(),
        U256::from(400u32).abi_encode(),
    );
    rpc.answer_default(
        p_aero_cl,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        I256::try_from(50i32).unwrap().abi_encode(),
    );
    rpc.answer_default(
        p_aero_cl,
        slipstream_ext::slot0Call {}.abi_encode(),
        (
            aero_cl_sqrt,
            I256::try_from(aero_cl_tick).unwrap(),
            U256::ZERO,
            U256::from(1u64),
            U256::from(1u64),
            true,
        )
            .abi_encode(),
    );
    rpc.answer_default(
        p_aero_cl,
        univ3_ext::liquidityCall {}.abi_encode(),
        aero_cl_liq.abi_encode(),
    );
    let (aero_word, _) = clmm_word_and_bit(aero_cl_tick, 50);
    let mut aero_bitmaps: BTreeMap<i16, U256> = BTreeMap::new();
    for (tick, liq_net) in [
        (-196_500i32, i128::try_from(aero_cl_liq).unwrap()),
        (-196_000i32, -i128::try_from(aero_cl_liq).unwrap()),
    ] {
        let (w, bit) = clmm_word_and_bit(tick, 50);
        *aero_bitmaps.entry(w).or_insert(U256::ZERO) |= U256::from(1u64) << bit;
        rpc.answer_default(
            p_aero_cl,
            univ3_ext::ticksCall {
                tick: alloy_primitives::Signed::<24, 1>::try_from(tick).unwrap(),
            }
            .abi_encode(),
            (
                U256::from(aero_cl_liq),
                I256::try_from(liq_net).unwrap(),
                U256::ZERO,
                U256::ZERO,
                I256::ZERO,
                U256::ZERO,
                U256::ZERO,
                true,
            )
                .abi_encode(),
        );
    }
    for w in (aero_word - window_i16)..=(aero_word + window_i16) {
        rpc.answer_default(
            p_aero_cl,
            univ3_ext::tickBitmapCall { wordPosition: w }.abi_encode(),
            aero_bitmaps
                .get(&w)
                .copied()
                .unwrap_or(U256::ZERO)
                .abi_encode(),
        );
    }

    // 5. UniV4 WETH/USDC (3000 ppm, tick_spacing 60) discovered from `Initialize` log
    let v4_tick = -196_260i32;
    let v4_sqrt = clmm_sqrt_ratio_at_tick(v4_tick).expect("valid v4 sqrt");
    let v4_liq: u128 = 300_000_000_000_000_000;
    let v4_key = UniV4PoolKey {
        currency0: AddressBytes::from(BASE_WETH),
        currency1: AddressBytes::from(BASE_USDC),
        fee: 3_000,
        tick_spacing: 60,
        hooks: AddressBytes::from(Address::ZERO),
    };
    let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
    rpc.logs.push(MockLog {
        block_number: 49_999,
        block_hash: bh_49999,
        tx_index: 0,
        log_index: 1,
        address: v4_mgr,
        topics: vec![
            uni_v4_abi::Initialize::SIGNATURE_HASH,
            v4_id,
            B256::left_padding_from(BASE_WETH.as_slice()),
            B256::left_padding_from(BASE_USDC.as_slice()),
        ],
        data: (
            U256::from(3_000u32),
            I256::try_from(60i32).unwrap(),
            Address::ZERO,
            v4_sqrt,
            I256::try_from(v4_tick).unwrap(),
        )
            .abi_encode(),
    });
    rpc.answer_default(
        v4_view,
        uni_v4_abi::getSlot0Call { poolId: v4_id }.abi_encode(),
        (
            v4_sqrt,
            I256::try_from(v4_tick).unwrap(),
            U256::ZERO,
            U256::from(3_000u32),
        )
            .abi_encode(),
    );
    rpc.answer_default(
        v4_view,
        uni_v4_abi::getLiquidityCall { poolId: v4_id }.abi_encode(),
        v4_liq.abi_encode(),
    );
    let (v4_word, _) = clmm_word_and_bit(v4_tick, 60);
    let mut v4_bitmaps: BTreeMap<i16, U256> = BTreeMap::new();
    for (tick, liq_net) in [
        (-196_560i32, i128::try_from(v4_liq).unwrap()),
        (-195_960i32, -i128::try_from(v4_liq).unwrap()),
    ] {
        let (w, bit) = clmm_word_and_bit(tick, 60);
        *v4_bitmaps.entry(w).or_insert(U256::ZERO) |= U256::from(1u64) << bit;
        rpc.answer_default(
            v4_view,
            uni_v4_abi::getTickInfoCall {
                poolId: v4_id,
                tick: alloy_primitives::Signed::<24, 1>::try_from(tick).unwrap(),
            }
            .abi_encode(),
            (
                U256::from(v4_liq),
                I256::try_from(liq_net).unwrap(),
                U256::ZERO,
                U256::ZERO,
            )
                .abi_encode(),
        );
    }
    for w in (v4_word - window_i16)..=(v4_word + window_i16) {
        rpc.answer_default(
            v4_view,
            uni_v4_abi::getTickBitmapCall {
                poolId: v4_id,
                tick: w,
            }
            .abi_encode(),
            v4_bitmaps
                .get(&w)
                .copied()
                .unwrap_or(U256::ZERO)
                .abi_encode(),
        );
    }

    // 6. CurveNG DAI/USDC StableSwap-NG (5M DAI / 5M USDC, 1:1 peg)
    let wad_u256 = U256::from(WAD);
    let rate_usdc = U256::from(WAD) * U256::from(1_000_000_000_000u64); // 1e30 for 6-dec coin
    rpc.answer_default(
        curve_factory,
        curve_ng_ext::pool_countCall {}.abi_encode(),
        U256::from(1u64).abi_encode(),
    );
    rpc.answer_default(
        curve_factory,
        curve_ng_ext::pool_listCall { index: U256::ZERO }.abi_encode(),
        p_curve.abi_encode(),
    );
    rpc.answer_default(
        curve_factory,
        curve_ng_ext::get_coinsCall { pool: p_curve }.abi_encode(),
        vec![BASE_DAI, BASE_USDC].abi_encode(),
    );
    rpc.answer_default(
        p_curve,
        curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
        (U256::from(5_000_000u64) * wad_u256).abi_encode(),
    );
    rpc.answer_default(
        p_curve,
        curve_ng_ext::balancesCall {
            i: U256::from(1u64),
        }
        .abi_encode(),
        U256::from(5_000_000u128 * 1_000_000).abi_encode(),
    );
    rpc.answer_default(
        p_curve,
        curve_ng_ext::stored_ratesCall {}.abi_encode(),
        vec![wad_u256, rate_usdc].abi_encode(),
    );
    rpc.answer_default(
        p_curve,
        curve_ng_ext::initial_ACall {}.abi_encode(),
        U256::from(200_000u64).abi_encode(),
    );
    rpc.answer_default(
        p_curve,
        curve_ng_ext::future_ACall {}.abi_encode(),
        U256::from(200_000u64).abi_encode(),
    );
    rpc.answer_default(
        p_curve,
        curve_ng_ext::initial_A_timeCall {}.abi_encode(),
        U256::from(1_700_000_000u64).abi_encode(),
    );
    rpc.answer_default(
        p_curve,
        curve_ng_ext::future_A_timeCall {}.abi_encode(),
        U256::from(1_700_000_000u64).abi_encode(),
    );
    rpc.answer_default(
        p_curve,
        curve_ng_ext::feeCall {}.abi_encode(),
        U256::from(4_000_000u64).abi_encode(), // 4 bps
    );
    rpc.answer_default(
        p_curve,
        curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
        U256::from(20_000_000_000u64).abi_encode(),
    );
    rpc.answer_default(
        p_curve,
        curve_ng_ext::admin_feeCall {}.abi_encode(),
        U256::from(5_000_000_000u64).abi_encode(),
    );

    // 7. Balancer V3 50/50 Weighted WETH/USDC (300 WETH / 900,000 USDC, 25 bps)
    let half = U256::from(500_000_000_000_000_000u128);
    rpc.logs.push(MockLog {
        block_number: 49_999,
        block_hash: bh_49999,
        tx_index: 0,
        log_index: 2,
        address: bal_vault,
        topics: vec![
            balancer_ext::PoolInitialized::SIGNATURE_HASH,
            B256::left_padding_from(p_bal.as_slice()),
        ],
        data: Vec::new(),
    });
    rpc.answer_default(
        bal_vault,
        balancer_ext::getHooksConfigCall { pool: p_bal }.abi_encode(),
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
    rpc.answer_default(
        bal_vault,
        balancer_ext::getPoolTokenInfoCall { pool: p_bal }.abi_encode(),
        balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
            &balancer_ext::getPoolTokenInfoReturn {
                tokens: vec![BASE_WETH, BASE_USDC],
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
                    U256::from(300u128 * WAD),
                    U256::from(900_000u128 * 1_000_000),
                ],
                lastBalancesLiveScaled18: vec![
                    U256::from(300u128 * WAD),
                    U256::from(900_000u64) * wad_u256,
                ],
            },
        ),
    );
    rpc.answer_default(
        p_bal,
        balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
        vec![half, half].abi_encode(),
    );
    rpc.answer_default(
        bal_vault,
        balancer_ext::getPoolTokenRatesCall { pool: p_bal }.abi_encode(),
        balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
            &balancer_ext::getPoolTokenRatesReturn {
                decimalScalingFactors: vec![U256::from(1u64), U256::from(1_000_000_000_000u64)],
                tokenRates: vec![wad_u256, wad_u256],
            },
        ),
    );
    rpc.answer_default(
        bal_vault,
        balancer_ext::getStaticSwapFeePercentageCall { pool: p_bal }.abi_encode(),
        U256::from(2_500_000_000_000_000u64).abi_encode(), // 25 bps
    );

    // 8. Pendle Market (SY = BASE_WETH, PT = BASE_DAI)
    rpc.logs.push(MockLog {
        block_number: 49_999,
        block_hash: bh_49999,
        tx_index: 0,
        log_index: 3,
        address: pendle_factory,
        topics: vec![
            pendle_abi::CreateNewMarket::SIGNATURE_HASH,
            B256::left_padding_from(p_pendle.as_slice()),
            B256::left_padding_from(BASE_DAI.as_slice()),
        ],
        data: (
            I256::try_from(50_000_000_000_000_000_000_i128).unwrap(),
            I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
            U256::from(1_000_000_000_000_000u64),
        )
            .abi_encode(),
    });
    rpc.answer_default(
        p_pendle,
        pendle_abi::readTokensCall {}.abi_encode(),
        (BASE_WETH, BASE_DAI, BASE_DAI).abi_encode(),
    );
    rpc.answer_default(
        p_pendle,
        pendle_ext::readStateCall {
            router: pendle_router,
        }
        .abi_encode(),
        pendle_ext::readStateCall::abi_encode_returns(&pendle_ext::MarketState {
            totalPt: I256::try_from(1_000_i128 * i128::try_from(WAD).unwrap()).unwrap(),
            totalSy: I256::try_from(1_000_i128 * i128::try_from(WAD).unwrap()).unwrap(),
            totalLp: I256::try_from(1_000_i128 * i128::try_from(WAD).unwrap()).unwrap(),
            treasury: Address::repeat_byte(0xFE),
            scalarRoot: I256::try_from(50_000_000_000_000_000_000_i128).unwrap(),
            expiry: U256::from(base_ts + 86_400 * 30),
            lnFeeRateRoot: U256::from(1_000_000_000_000_000u64),
            reserveFeePercent: U256::from(80u64),
            lastLnImpliedRate: U256::from(50_000_000_000_000_000u64),
        }),
    );
    rpc.answer_default(
        BASE_WETH,
        pendle_abi::exchangeRateCall {}.abi_encode(),
        wad_u256.abi_encode(),
    );

    // 9. Manifest ERC-4626 Vault (`moonwell_metamorpho_eth_base`, asset = BASE_WETH)
    let vault_assets = U256::from(1_000u128 * WAD);
    rpc.answer_default(
        vault_eth,
        erc4626_abi::assetCall {}.abi_encode(),
        BASE_WETH.abi_encode(),
    );
    rpc.answer_default(
        vault_eth,
        erc4626_abi::totalAssetsCall {}.abi_encode(),
        vault_assets.abi_encode(),
    );
    rpc.answer_default(
        vault_eth,
        erc20_abi::totalSupplyCall {}.abi_encode(),
        vault_assets.abi_encode(),
    );
    rpc.answer_default(
        vault_eth,
        erc4626_abi::maxDepositCall {
            receiver: Address::ZERO,
        }
        .abi_encode(),
        vault_assets.abi_encode(),
    );
    rpc.answer_default(
        BASE_WETH,
        erc20_abi::balanceOfCall { account: vault_eth }.abi_encode(),
        vault_assets.abi_encode(),
    );

    for units in [100_u128, 1_000] {
        let sample = U256::from(units * WAD);
        for call in [
            erc4626_abi::convertToAssetsCall { shares: sample }.abi_encode(),
            erc4626_abi::convertToSharesCall { assets: sample }.abi_encode(),
            erc4626_abi::previewDepositCall { assets: sample }.abi_encode(),
            erc4626_abi::previewRedeemCall { shares: sample }.abi_encode(),
        ] {
            rpc.answer_default(vault_eth, call, sample.abi_encode());
        }
    }

    let shared_rpc = Arc::new(RwLock::new(rpc));
    let client = serve_mock_rpc(Arc::clone(&shared_rpc), Chain::Base).await;
    let tmp = TempDir::new().expect("temp store dir");
    let store = IndexerStore::open(tmp.path()).expect("open IndexerStore");

    let header_50000 = client
        .fetch_snapshot_header(Chain::Base, BlockNumberOrTag::Latest)
        .await
        .expect("fetch header 50000");
    assert_eq!(header_50000.block_number, 50_000);
    assert_eq!(header_50000.block_hash, bh_50000);

    // === Phase 1: RPC-only factory discovery across all 9 families ===
    let disc_cfg = PoolDiscoveryConfig {
        from_block: Some(49_990),
        max_pools_per_factory: 8,
        ..PoolDiscoveryConfig::new(Chain::Base)
    };
    let disc = discover_chain_pools(&client, &header_50000, &registry, Some(&store), &disc_cfg)
        .await
        .expect("discover_chain_pools");
    assert_eq!(disc.pools.len(), 9, "expected all 9 families discovered");
    assert!(
        disc.tokens
            .iter()
            .any(|t| t.address == Address::ZERO && t.custody_kind == CustodyKind::Native),
        "discovered token set must include native gas token for ConvexRouter gas pricing"
    );
    for seed in &disc.pools {
        match seed {
            PoolSeed::UniV3 {
                tick_window_words, ..
            }
            | PoolSeed::AeroCl {
                tick_window_words, ..
            }
            | PoolSeed::UniV4 {
                tick_window_words, ..
            } => assert_eq!(*tick_window_words, DEFAULT_ACTIVE_TICK_WINDOW_WORDS),
            _ => {}
        }
    }

    // === Phase 2: 9-family FailClosed hydration with HydrateActiveWindow ===
    let hyd_req = HydrationRequest {
        config: HydrationConfig {
            bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
            tick_mode: TickHydrationMode::HydrateActiveWindow,
            ..HydrationConfig::new(Chain::Base)
        },
        strictness: HydrationStrictness::FailClosed,
        tokens: &disc.tokens,
        pools: &disc.pools,
        fee_caps: &disc.fee_caps,
        registry: None,
    };
    let hyd = hydrate_pool_snapshot_with(&client, &header_50000, &hyd_req)
        .await
        .expect("9-family FailClosed hydration");
    assert!(
        hyd.rejected_pools.is_empty(),
        "zero rejections expected: {:?}",
        hyd.rejected_pools
    );
    assert_eq!(hyd.hydrated_pools, 9);
    assert!(
        hyd.snapshot.uni_v3.ticks.tick_idx.contains(&-196_260),
        "HydrateActiveWindow must populate UniV3 inner tick -196260: {:?}",
        hyd.snapshot.uni_v3.ticks.tick_idx
    );
    assert_eq!(hyd.snapshot.uni_v2.pool_ids.len(), 1);
    assert_eq!(hyd.snapshot.aero_v2.pool_ids.len(), 1);
    assert_eq!(hyd.snapshot.uni_v3.pool_ids.len(), 1);
    assert_eq!(hyd.snapshot.aero_cl.pool_ids.len(), 1);
    assert_eq!(hyd.snapshot.uni_v4.clmm.pool_ids.len(), 1);
    assert_eq!(hyd.snapshot.curve_ng.pool_ids.len(), 1);
    assert_eq!(hyd.snapshot.balancer.pool_ids.len(), 1);
    assert_eq!(hyd.snapshot.pendle.pool_ids.len(), 1);
    assert_eq!(hyd.snapshot.erc4626.pool_ids.len(), 1);

    // Publish baseline snapshot & refresh metadata to IndexerStore for DeltaSyncEngine.
    store
        .publish_snapshot(Chain::Base, (*hyd.snapshot).clone())
        .expect("publish baseline snapshot 50000");
    store
        .register_refresh_metadata_from_seeds(Chain::Base, &disc.pools)
        .expect("register refresh metadata from discovered seeds");

    // === Phase 3: ConvexRouter all 5 stages + Stage-4 exact U256 sequential replay ===
    let weth_asset = AssetId::erc20(Chain::Base, BASE_WETH);
    let usdc_asset = AssetId::erc20(Chain::Base, BASE_USDC);
    let custody_domain = [0x42u8; 32];

    let mut demand_sell_weth = TokenDemand::simple(
        weth_asset,
        usdc_asset,
        U256::from(25u128 * WAD),
        U256::from(70_000u64 * 1_000_000),
    );
    demand_sell_weth.position_id = PositionId::new("pos_weth_seller").ok();
    demand_sell_weth.custody_domain = custody_domain;

    let mut demand_buy_weth = TokenDemand::simple(
        usdc_asset,
        weth_asset,
        U256::from(15_000u64 * 1_000_000),
        U256::from(4u128 * WAD),
    );
    demand_buy_weth.position_id = PositionId::new("pos_usdc_seller").ok();
    demand_buy_weth.custody_domain = custody_domain;

    let mut req_5stage = RouteRequest::single_swap(
        header_50000.to_block_ref(),
        demand_sell_weth,
        usdc_asset,
        10_000_000, // 0.01 gwei Base L2 gas
    );
    req_5stage.demands.push(demand_buy_weth);
    req_5stage.l1_base_fee_wei = Some(2_000_000_000);
    req_5stage.budget = SolveBudget::DETERMINISTIC;

    let mut router = ConvexRouter::new();
    let res_base = router
        .route(&hyd.snapshot, &req_5stage)
        .expect("5-stage ConvexRouter solve on discovered 9-family snapshot");

    // Stage 0: CoW netting matched opposing WETH/USDC flows at zero AMM fee!
    assert!(
        !res_base.best.cow_netting.is_empty(),
        "expected Stage-0 CoW netting record"
    );
    assert_eq!(res_base.best.telemetry.cow_netted_pairs, 1);
    // Stage 1: Multi-family candidate subgraph selected!
    assert!(
        res_base.best.telemetry.candidate_pools_selected >= 4,
        "expected >=4 candidate WETH/USDC pools across families, got {}",
        res_base.best.telemetry.candidate_pools_selected
    );
    // Stage 2 + 3 + 5: Discontinuous gas cost > 0 & ranked Top-M finalists!
    assert_ne!(
        res_base.best.legs.len(),
        0,
        "expected at least one routed swap leg"
    );
    assert!(
        res_base.best.expected_gas_units > 45_000,
        "expected gas above base tx overhead"
    );
    assert!(
        res_base.best.gas_cost_out_token > U256::ZERO,
        "expected non-zero discontinuous gas cost in output token"
    );
    assert!(
        res_base.best.net_output_after_gas > U256::ZERO,
        "expected positive net output after gas"
    );
    assert_ne!(
        res_base.finalists.len(),
        0,
        "expected ranked Stage-5 finalists"
    );
    // Stage 4: Independent exact U256 sequential replay parity!
    assert_stage4_sequential_replay_parity(&hyd.snapshot, &res_base.best.legs);

    // Dedicated CLMM active-tick-window crossing proof (UniV3 only, 10 WETH -> USDC crosses -196_260)
    let mut clmm_req = RouteRequest::single_swap(
        header_50000.to_block_ref(),
        TokenDemand::simple(
            weth_asset,
            usdc_asset,
            U256::from(10u128 * WAD),
            U256::from(25_000u64 * 1_000_000),
        ),
        usdc_asset,
        10_000_000,
    );
    clmm_req.exclude_protocols = ProtocolMask::ALL.without(PoolKindTag::UniV3);
    clmm_req.budget = SolveBudget::DETERMINISTIC;
    let clmm_outcome = router
        .route(&hyd.snapshot, &clmm_req)
        .expect("UniV3-only CLMM route crossing hydrated active tick window");
    assert_eq!(clmm_outcome.best.legs.len(), 1);
    assert_eq!(clmm_outcome.best.legs[0].protocol_tag, PoolKindTag::UniV3);
    assert!(
        clmm_outcome.best.legs[0].crossed_ticks >= 1,
        "expected UniV3 leg to cross hydrated active tick -196260, got {}",
        clmm_outcome.best.legs[0].crossed_ticks
    );
    assert_stage4_sequential_replay_parity(&hyd.snapshot, &clmm_outcome.best.legs);

    // Desired-state `route_v2` exact-output (`CoverDeficit`) verification over discovered snapshot
    let mut v2_req = RouteRequest::single_swap(
        header_50000.to_block_ref(),
        TokenDemand::cover_deficit(
            weth_asset,
            usdc_asset,
            U256::from(10u128 * WAD),
            U256::from(15_000u64 * 1_000_000),
            U256::from(14_500u64 * 1_000_000),
        ),
        usdc_asset,
        10_000_000,
    );
    v2_req.netting = NettingMode::FlowOnly;
    v2_req.budget = SolveBudget::DETERMINISTIC;
    let v2_outcome = router
        .route_v2(&hyd.snapshot, &v2_req)
        .expect("route_v2 CoverDeficit on discovered 9-family snapshot");
    assert_eq!(v2_outcome.trades.len(), 1);
    match &v2_outcome.trades[0] {
        TradeOutcome::Routed(trade_plan) => {
            assert!(
                matches!(trade_plan.kind, SwapDemandKind::CoverDeficit { .. }),
                "expected CoverDeficit trade kind"
            );
            assert!(
                trade_plan.amount_out >= U256::from(15_000u64 * 1_000_000),
                "CoverDeficit output must meet target"
            );
            assert!(
                trade_plan.amount_in <= U256::from(10u128 * WAD),
                "CoverDeficit input must respect spend ceiling"
            );
            assert_stage4_sequential_replay_parity(&hyd.snapshot, &trade_plan.legs);
        }
        TradeOutcome::Unroutable { reason, .. } => {
            assert_eq!(
                format!("{reason}"),
                "",
                "expected CoverDeficit to route cleanly, got Unroutable"
            );
        }
    }

    // Baseline single-swap benchmark (20 WETH -> USDC) for pre/post delta & reorg comparison
    let mut bench_req_50000 = RouteRequest::single_swap(
        header_50000.to_block_ref(),
        TokenDemand::simple(
            weth_asset,
            usdc_asset,
            U256::from(20u128 * WAD),
            U256::from(50_000u64 * 1_000_000),
        ),
        usdc_asset,
        10_000_000,
    );
    bench_req_50000.budget = SolveBudget::DETERMINISTIC;
    let bench_50000 = router
        .route(&hyd.snapshot, &bench_req_50000)
        .expect("baseline 20 WETH route at block 50000");
    let baseline_out_50000 = bench_50000.best.net_output_after_gas;

    // === Phase 4: DeltaSyncEngine forward sync (Block 50_001 Fork A) + live factory hydration ===
    let v2_r1_boosted = U256::from(3_000_000u128 * 1_000_000); // 2x deeper USDC reserve on UniV2!
    let created_r0 = U256::from(100u128 * WAD); // 100 WETH
    let created_r1 = U256::from(300_000u128 * WAD); // 300,000 DAI
    let discovered_before_sync = store.load_discovered_pools(Chain::Base).unwrap().len();
    {
        let mut guard = shared_rpc.write();
        guard.put_block(MockBlock {
            number: 50_001,
            hash: bh_50001_a,
            parent_hash: bh_50000,
            timestamp: base_ts + 2,
        });
        guard.answer_at(
            bh_50001_a,
            p_v2,
            uni_v2_abi::getReservesCall {}.abi_encode(),
            (v2_r0_base, v2_r1_boosted, U256::from(base_ts + 2)).abi_encode(),
        );
        // Seed live on-chain metadata & reserves for `p_v2_created` (WETH/DAI) on Fork A so
        // `DeltaSyncEngine` probes & fail-closed hydrates it directly into `PoolSnapshot`!
        guard.set_code(p_v2_created);
        guard.answer_at(
            bh_50001_a,
            p_v2_created,
            univ2_ext::token0Call {}.abi_encode(),
            BASE_WETH.abi_encode(),
        );
        guard.answer_at(
            bh_50001_a,
            p_v2_created,
            univ2_ext::token1Call {}.abi_encode(),
            BASE_DAI.abi_encode(),
        );
        guard.answer_at(
            bh_50001_a,
            p_v2_created,
            uni_v2_abi::getReservesCall {}.abi_encode(),
            (created_r0, created_r1, U256::from(base_ts + 2)).abi_encode(),
        );
        // Emit UniV2.Sync boosting p_v2 USDC reserve
        guard.logs.push(MockLog {
            block_number: 50_001,
            block_hash: bh_50001_a,
            tx_index: 0,
            log_index: 10,
            address: p_v2,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: (v2_r0_base, v2_r1_boosted).abi_encode(),
        });
        // Emit UniV2.PairCreated deploying p_v2_created on Fork A
        guard.logs.push(MockLog {
            block_number: 50_001,
            block_hash: bh_50001_a,
            tx_index: 1,
            log_index: 11,
            address: v2_factory,
            topics: vec![
                uni_v2_abi::PairCreated::SIGNATURE_HASH,
                B256::left_padding_from(BASE_WETH.as_slice()),
                B256::left_padding_from(BASE_DAI.as_slice()),
            ],
            data: (p_v2_created, U256::from(2u64)).abi_encode(),
        });
    }

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
        .with_registry_factories(&registry, Chain::Base);
    let sync_a = engine
        .sync_to_head(Chain::Base)
        .await
        .expect("DeltaSyncEngine forward sync to block 50001 Fork A");
    assert_eq!(sync_a.synced_to_block, 50_001);
    assert_eq!(sync_a.blocks_applied, 1);
    assert_eq!(sync_a.uni_v2_updates, 1);
    assert_eq!(sync_a.factory_pool_creations.len(), 1);
    assert_eq!(
        sync_a.factory_pool_creations[0].pool_address.to_address(),
        p_v2_created
    );
    assert_eq!(
        sync_a.snapshot.uni_v2.reserve1[0],
        u128::try_from(v2_r1_boosted).unwrap()
    );
    assert_eq!(
        sync_a.snapshot.uni_v2.addresses.len(),
        2,
        "newly created UniV2 pair p_v2_created must be hydrated live into PoolSnapshot"
    );
    assert_eq!(
        sync_a.snapshot.uni_v2.addresses[1].to_address(),
        p_v2_created
    );
    assert_eq!(
        store.load_discovered_pools(Chain::Base).unwrap().len(),
        discovered_before_sync + 1
    );
    assert_eq!(store.load_factory_creations(Chain::Base).unwrap().len(), 1);

    // Route directly through the newly created & hydrated `p_v2_created` (WETH -> DAI) pool!
    let dai_asset = AssetId::erc20(Chain::Base, BASE_DAI);
    let mut created_req = RouteRequest::single_swap(
        sync_a
            .snapshot
            .header
            .to_block_ref()
            .expect("Fork A block ref"),
        TokenDemand::simple(
            weth_asset,
            dai_asset,
            U256::from(WAD),
            U256::from(2_000u128 * WAD),
        ),
        dai_asset,
        10_000_000,
    );
    created_req.budget = SolveBudget::DETERMINISTIC;
    created_req.exclude_protocols = ProtocolMask::ALL.without(PoolKindTag::UniV2);
    let created_route = router.route(&sync_a.snapshot, &created_req).expect(
        "ConvexRouter must immediately route WETH -> DAI across newly hydrated p_v2_created",
    );
    assert!(
        created_route
            .best
            .legs
            .iter()
            .any(|leg| leg.pool_address == p_v2_created),
        "expected winning UniV2 route to execute over newly hydrated p_v2_created"
    );
    assert_stage4_sequential_replay_parity(&sync_a.snapshot, &created_route.best.legs);

    // Re-route at Block 50_001 Fork A: boosted USDC liquidity MUST strictly increase output!
    let mut bench_req_50001_a = bench_req_50000.clone();
    bench_req_50001_a.snapshot_block = sync_a
        .snapshot
        .header
        .to_block_ref()
        .expect("Fork A block ref");
    let bench_50001_a = router
        .route(&sync_a.snapshot, &bench_req_50001_a)
        .expect("route at block 50001 Fork A");
    assert!(
        bench_50001_a.best.net_output_after_gas > baseline_out_50000,
        "boosted UniV2 reserve on Fork A must strictly increase net output ({} > {})",
        bench_50001_a.best.net_output_after_gas,
        baseline_out_50000
    );
    assert_stage4_sequential_replay_parity(&sync_a.snapshot, &bench_50001_a.best.legs);

    // === Phase 5: Canonical L2 Reorg (Fork A replaced by Fork B with parent = 50_000) ===
    {
        let mut guard = shared_rpc.write();
        guard.put_block(MockBlock {
            number: 50_001,
            hash: bh_50001_b,
            parent_hash: bh_50000,
            timestamp: base_ts + 2,
        });
        // Fork B has NO Sync log and NO PairCreated log — p_v2 remains at exact Block 50_000 reserves.
    }

    let sync_reorg = engine
        .sync_to_head(Chain::Base)
        .await
        .expect("DeltaSyncEngine reorg rollback and recovery to Fork B");
    let reorg = sync_reorg
        .reorg_recovery
        .as_ref()
        .expect("reorg recovery report must be populated");
    assert_eq!(reorg.rolled_back_from_block, 50_001);
    assert_eq!(reorg.common_ancestor_block, 50_000);
    assert_eq!(reorg.common_ancestor_hash, bh_50000);
    assert_eq!(reorg.unwound_blocks, 1);
    assert_eq!(sync_reorg.synced_to_block, 50_001);
    assert_eq!(sync_reorg.snapshot.header.block_hash.to_b256(), bh_50001_b);
    // Orphaned UniV2 reserve mutation AND newly hydrated pool rolled back to exact Block 50_000 state!
    assert_eq!(
        sync_reorg.snapshot.uni_v2.addresses.len(),
        1,
        "orphaned Fork A newly hydrated p_v2_created must be rolled back out of PoolSnapshot"
    );
    assert_eq!(
        sync_reorg.snapshot.uni_v2.reserve1[0],
        u128::try_from(v2_r1_base).unwrap()
    );
    assert_eq!(
        store.load_discovered_pools(Chain::Base).unwrap().len(),
        discovered_before_sync,
        "orphaned Fork A discovered pool seed must be purged on reorg rollback"
    );
    // Orphaned factory creation from Fork A MUST be pruned from IndexerStore!
    assert!(
        store
            .load_factory_creations(Chain::Base)
            .unwrap()
            .is_empty(),
        "orphaned Fork A PairCreated must be pruned on reorg rollback"
    );

    // Re-routing on post-reorg Fork B must match baseline Block 50_000 to the EXACT wei!
    let mut bench_req_50001_b = bench_req_50000;
    bench_req_50001_b.snapshot_block = sync_reorg
        .snapshot
        .header
        .to_block_ref()
        .expect("Fork B block ref");
    let bench_50001_b = router
        .route(&sync_reorg.snapshot, &bench_req_50001_b)
        .expect("route on post-reorg Fork B");
    assert_eq!(
        bench_50001_b.best.net_output_after_gas, baseline_out_50000,
        "post-reorg routing must match Block 50_000 baseline to the exact wei"
    );
    assert_stage4_sequential_replay_parity(&sync_reorg.snapshot, &bench_50001_b.best.legs);
}

// ---------------------------------------------------------------------------
// Live Ephemeral Anvil Fork + REVM 43 Quoter Execution Parity Helpers
// ---------------------------------------------------------------------------

fn build_read_only_mandate(chain: Chain) -> RiskMandate {
    RiskMandate {
        name: "pool-discovery-revm-parity".to_owned(),
        chains: BTreeSet::from([chain]),
        protocols: BTreeSet::from([ProtocolId::UniswapV2, ProtocolId::UniswapV3]),
        max_slippage_bps: Bps::new(0).expect("bps"),
        max_drain_bps: Bps::new(0).expect("bps"),
        health: HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
            .expect("health band"),
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    }
}

/// Executes a read-only quoter/router call in local REVM 43 (`hpm-sim::Simulator` backed by
/// EIP-1898-pinned `ErpcForkDb`) at `header`, returning the raw EVM return bytes.
fn execute_revm_read_call(
    erpc: Arc<ErpcClient>,
    header: SnapshotHeader,
    target: Address,
    calldata: Vec<u8>,
) -> AlloyBytes {
    let caller = address!("1111111111111111111111111111111111111111");
    let mandate = build_read_only_mandate(header.chain);
    let data = bytes::Bytes::from(calldata);
    let txs = vec![RawCallTx {
        to: target,
        value: U256::ZERO,
        call_data: data.clone(),
    }];
    let transactions = vec![SealedTxEnvelope {
        to: target,
        value: U256::ZERO,
        nonce: 0,
        data,
    }];
    let bundle = LoweredBundle {
        bundle_id: 1,
        program_id: ProgramId(keccak256("hpm.fork-proofs.pool_discovery_routing_live")),
        wave: 0,
        chain: header.chain,
        target: ExecutionTarget::RawCalldata,
        sender: caller,
        executor: caller,
        target_address: target,
        native_value: U256::ZERO,
        nonce: 0,
        max_fee_per_gas: 0,
        max_priority_fee_per_gas: 0,
        gas_limit: 5_000_000,
        block_ref: header.to_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: header.timestamp.saturating_add(600),
        transactions,
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata { txs },
    };
    let child_block = header.block_number.saturating_add(1);
    let base_l1_fee_config = match header.chain {
        Chain::Base => zero_l1_fee_base_config(child_block),
        _ => BaseL1FeeConfig::LoadFromPredeploy,
    };
    let req = SimulationRequest {
        plan_id: PlanId(keccak256(
            "hpm.fork-proofs.pool_discovery_routing_live.plan",
        )),
        header,
        block_mode: SimulationBlockMode::HypotheticalChildBlock {
            next_block_number: child_block,
            next_timestamp: header.timestamp.saturating_add(2),
            next_base_fee: Some(0),
        },
        beneficiary: Address::ZERO,
        prevrandao: header.prevrandao.unwrap_or(B256::ZERO),
        base_l1_fee_config,
        mandate,
        base_currency: AssetId::native(header.chain),
        expected_execution_id: None,
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
        registry: None,
        contract_checks: Vec::new(),
        tracked_balances: Vec::new(),
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients: BTreeSet::new(),
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices: BTreeMap::new(),
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 4_096,
    };
    let fork_db = ErpcForkDb::new(erpc, header, BTreeMap::new()).expect("build ErpcForkDb");
    let simulator = Simulator::new(SimBackendDb::ErpcFork(fork_db));
    let out = simulator
        .simulate_bundle(&bundle, &req)
        .expect("REVM 43 simulation of onchain quoter call");
    assert!(
        out.report.success,
        "REVM 43 quoter call reverted: {:?}",
        out.report.revert_reason
    );
    out.call_frames
        .into_iter()
        .find(|f| f.depth == 0 && f.target == target && f.succeeded)
        .expect("top-level REVM quoter call frame")
        .output
}

async fn verify_live_chain_discovery_routing_and_revm_parity(
    chain: Chain,
    fork_url: String,
    weth: Address,
    usdc: Address,
    amount_in: U256,
    v2_router_id: &str,
    v3_quoter_id: &str,
) {
    let manifest_dir = workspace_root_dir().join("contracts");
    let registry = ContractRegistry::load_from_dir(&manifest_dir).expect("load manifest registry");
    let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::live_fork(chain, fork_url))
        .await
        .expect("spawn ephemeral Anvil live fork");
    let erpc = harness.erpc();
    let header = harness.latest_header().await.expect("pinned fork head");

    let tmp = TempDir::new().expect("temp store");
    let store = IndexerStore::open(tmp.path()).expect("open IndexerStore");

    let disc_cfg = PoolDiscoveryConfig {
        max_pools_per_factory: 8,
        default_log_lookback_blocks: 200,
        clmm_tick_window_words: DEFAULT_ACTIVE_TICK_WINDOW_WORDS,
        ..PoolDiscoveryConfig::new(chain)
    };
    let disc = discover_chain_pools(&erpc, &header, &registry, Some(&store), &disc_cfg)
        .await
        .expect("live RPC factory discovery");
    assert!(
        !disc.pools.is_empty(),
        "live {chain:?} discovery must find verified pools"
    );
    assert!(
        disc.factories_scanned > 0,
        "live {chain:?} discovery must scan manifest factories"
    );

    let hyd_req = HydrationRequest {
        config: HydrationConfig {
            bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
            tick_mode: TickHydrationMode::HydrateActiveWindow,
            ..HydrationConfig::new(chain)
        },
        strictness: HydrationStrictness::FailClosed,
        tokens: &disc.tokens,
        pools: &disc.pools,
        fee_caps: &disc.fee_caps,
        registry: None,
    };
    let hyd = hydrate_pool_snapshot_with(&erpc, &header, &hyd_req)
        .await
        .expect("live FailClosed hydration with HydrateActiveWindow");
    assert!(
        hyd.hydrated_pools > 0,
        "live {chain:?} FailClosed hydration must hydrate active pools (rejected: {:?})",
        hyd.rejected_pools
    );

    let weth_asset = AssetId::erc20(chain, weth);
    let usdc_asset = AssetId::erc20(chain, usdc);
    let mut route_req = RouteRequest::single_swap(
        header.to_block_ref(),
        TokenDemand::simple(weth_asset, usdc_asset, amount_in, U256::from(1u64)),
        usdc_asset,
        header.base_fee_per_gas.max(1_000_000),
    );
    route_req.budget = SolveBudget::DETERMINISTIC;

    let mut router = ConvexRouter::new();
    let result = router
        .route(&hyd.snapshot, &route_req)
        .expect("ConvexRouter 5-stage solve on live hydrated snapshot");
    assert_ne!(
        result.best.legs.len(),
        0,
        "live {chain:?} route must produce at least one swap leg"
    );
    assert!(
        result.best.net_output_after_gas > U256::ZERO,
        "live {chain:?} route must produce positive net output after gas"
    );
    assert_stage4_sequential_replay_parity(&hyd.snapshot, &result.best.legs);

    // Local REVM 43 (`ErpcForkDb`) execution parity strictly on the actual leg(s) of the winning
    // route (`result.best.legs`) against canonical onchain quoters & pools (ZERO fallback route!).
    let v2_router = registry
        .iter_contracts()
        .find(|c| c.id.as_str() == v2_router_id)
        .map(|c| c.address);
    let v3_quoter = registry
        .iter_contracts()
        .find(|c| c.id.as_str() == v3_quoter_id)
        .map(|c| c.address);
    let v4_quoter_id = match chain {
        Chain::Base => "uniswap_v4_quoter_base",
        Chain::EthereumMainnet => "uniswap_v4_quoter_eth",
        _ => "",
    };
    let v4_quoter = (!v4_quoter_id.is_empty())
        .then(|| {
            registry
                .iter_contracts()
                .find(|c| c.id.as_str() == v4_quoter_id)
                .map(|c| c.address)
        })
        .flatten();
    let aero_metaquoter = (chain == Chain::Base)
        .then(|| {
            registry
                .iter_contracts()
                .find(|c| c.id.as_str() == "aero_metaquoter_base")
                .map(|c| c.address)
        })
        .flatten();

    let mut revm_verified_legs = 0usize;
    for leg in &result.best.legs {
        let (AssetKind::Erc20(t_in), AssetKind::Erc20(t_out)) =
            (leg.token_in.kind, leg.token_out.kind)
        else {
            continue;
        };
        let venue_meta = hyd.snapshot.venue_meta(leg.pool_id);
        let venue_proto = venue_meta.map(|m| m.protocol_id);
        match leg.protocol_tag {
            PoolKindTag::UniV2 => {
                if matches!(venue_proto, None | Some(ProtocolId::UniswapV2))
                    && let Some(target) = v2_router
                {
                    let calldata = IUniswapV2Router02Quote::getAmountsOutCall {
                        amountIn: leg.amount_in,
                        path: vec![t_in, t_out],
                    }
                    .abi_encode();
                    let sim_erpc = Arc::clone(&erpc);
                    let ret = tokio::task::spawn_blocking(move || {
                        execute_revm_read_call(sim_erpc, header, target, calldata)
                    })
                    .await
                    .expect("REVM task joins");
                    let amounts =
                        IUniswapV2Router02Quote::getAmountsOutCall::abi_decode_returns(&ret)
                            .expect("decode UniV2 getAmountsOut");
                    let revm_out = *amounts.last().expect("output amount");
                    assert_eq!(
                        revm_out, leg.expected_amount_out,
                        "live {chain:?} UniV2 Stage-4 vs local REVM 43 must match to 0 wei"
                    );
                    revm_verified_legs = revm_verified_legs.saturating_add(1);
                }
            }
            PoolKindTag::AeroV2 => {
                let target = leg.pool_address;
                let calldata = solidly_v2_abi::getAmountOutCall {
                    amountIn: leg.amount_in,
                    tokenIn: t_in,
                }
                .abi_encode();
                let sim_erpc = Arc::clone(&erpc);
                let ret = tokio::task::spawn_blocking(move || {
                    execute_revm_read_call(sim_erpc, header, target, calldata)
                })
                .await
                .expect("REVM task joins");
                let revm_out = solidly_v2_abi::getAmountOutCall::abi_decode_returns(&ret)
                    .expect("decode AeroV2 Pool.getAmountOut");
                let diff = revm_out.abs_diff(leg.expected_amount_out);
                let max_tol = revm_out / U256::from(5_000u64); // <= 2 bps
                assert!(
                    diff <= max_tol,
                    "live {chain:?} AeroV2 Stage-4 ({}) vs REVM 43 ({}) exceeded 2 bps tolerance",
                    leg.expected_amount_out,
                    revm_out
                );
                revm_verified_legs = revm_verified_legs.saturating_add(1);
            }
            PoolKindTag::UniV3 => {
                if matches!(venue_proto, None | Some(ProtocolId::UniswapV3))
                    && let Some(target) = v3_quoter
                {
                    let row = hyd
                        .snapshot
                        .uni_v3
                        .addresses
                        .iter()
                        .position(|a| a.to_address() == leg.pool_address)
                        .expect("UniV3 row");
                    let fee_ppm = hyd.snapshot.uni_v3.fee_ppm[row];
                    let calldata = IUniswapV3QuoterV2::quoteExactInputSingleCall {
                        params: IUniswapV3QuoterV2::QuoteExactInputSingleParams {
                            tokenIn: t_in,
                            tokenOut: t_out,
                            amountIn: leg.amount_in,
                            fee: alloy_primitives::Uint::<24, 1>::try_from(fee_ppm)
                                .expect("uint24"),
                            sqrtPriceLimitX96: alloy_primitives::Uint::<160, 3>::ZERO,
                        },
                    }
                    .abi_encode();
                    let sim_erpc = Arc::clone(&erpc);
                    let ret = tokio::task::spawn_blocking(move || {
                        execute_revm_read_call(sim_erpc, header, target, calldata)
                    })
                    .await
                    .expect("REVM task joins");
                    let decoded =
                        IUniswapV3QuoterV2::quoteExactInputSingleCall::abi_decode_returns(&ret)
                            .expect("decode UniV3 QuoterV2");
                    let diff = decoded.amountOut.abs_diff(leg.expected_amount_out);
                    let max_tol = decoded.amountOut / U256::from(5_000u64); // <= 2 bps
                    assert!(
                        diff <= max_tol,
                        "live {chain:?} UniV3 Stage-4 ({}) vs REVM 43 QuoterV2 ({}) exceeded 2 bps tolerance",
                        leg.expected_amount_out,
                        decoded.amountOut
                    );
                    revm_verified_legs = revm_verified_legs.saturating_add(1);
                }
            }
            PoolKindTag::AeroCl => {
                if matches!(
                    venue_proto,
                    None | Some(ProtocolId::AerodromeSlipstream | ProtocolId::AeroMetaDex)
                ) && let Some(target) = aero_metaquoter
                {
                    let calldata = IAeroMetaquoter::quoteExactInputSingleV3Call {
                        pool: leg.pool_address,
                        tokenIn: t_in,
                        amountIn: leg.amount_in,
                        sqrtPriceLimitX96: alloy_primitives::Uint::<160, 3>::ZERO,
                    }
                    .abi_encode();
                    let sim_erpc = Arc::clone(&erpc);
                    let ret = tokio::task::spawn_blocking(move || {
                        execute_revm_read_call(sim_erpc, header, target, calldata)
                    })
                    .await
                    .expect("REVM task joins");
                    let decoded =
                        IAeroMetaquoter::quoteExactInputSingleV3Call::abi_decode_returns(&ret)
                            .expect("decode Aero Metaquoter quoteExactInputSingleV3");
                    let diff = decoded.amountOut.abs_diff(leg.expected_amount_out);
                    let max_tol = decoded.amountOut / U256::from(5_000u64); // <= 2 bps
                    assert!(
                        diff <= max_tol,
                        "live {chain:?} AeroCl Stage-4 ({}) vs REVM 43 Metaquoter ({}) exceeded 2 bps tolerance",
                        leg.expected_amount_out,
                        decoded.amountOut
                    );
                    revm_verified_legs = revm_verified_legs.saturating_add(1);
                }
            }
            PoolKindTag::UniV4 => {
                if matches!(venue_proto, None | Some(ProtocolId::UniswapV4))
                    && let Some(target) = v4_quoter
                {
                    let loc = hyd
                        .snapshot
                        .csr
                        .locator(leg.pool_id)
                        .expect("UniV4 pool locator");
                    let row = usize::try_from(loc.row_index).expect("UniV4 row");
                    let key = hyd.snapshot.uni_v4.pool_keys[row];
                    let zero_for_one = t_in == key.currency0.to_address();
                    let exact_amount = u128::try_from(leg.amount_in).expect("UniV4 amount_in u128");
                    let calldata = IUniswapV4Quoter::quoteExactInputSingleCall {
                        params: IUniswapV4Quoter::QuoteExactSingleParams {
                            poolKey: IUniswapV4Quoter::PoolKey {
                                currency0: key.currency0.to_address(),
                                currency1: key.currency1.to_address(),
                                fee: alloy_primitives::Uint::<24, 1>::try_from(key.fee)
                                    .expect("uint24"),
                                tickSpacing: alloy_primitives::Signed::<24, 1>::try_from(
                                    key.tick_spacing,
                                )
                                .expect("int24"),
                                hooks: key.hooks.to_address(),
                            },
                            zeroForOne: zero_for_one,
                            exactAmount: exact_amount,
                            hookData: AlloyBytes::new(),
                        },
                    }
                    .abi_encode();
                    let sim_erpc = Arc::clone(&erpc);
                    let ret = tokio::task::spawn_blocking(move || {
                        execute_revm_read_call(sim_erpc, header, target, calldata)
                    })
                    .await
                    .expect("REVM task joins");
                    let decoded =
                        IUniswapV4Quoter::quoteExactInputSingleCall::abi_decode_returns(&ret)
                            .expect("decode UniV4 V4Quoter");
                    let diff = decoded.amountOut.abs_diff(leg.expected_amount_out);
                    let max_tol = decoded.amountOut / U256::from(5_000u64); // <= 2 bps
                    assert!(
                        diff <= max_tol,
                        "live {chain:?} UniV4 Stage-4 ({}) vs REVM 43 V4Quoter ({}) exceeded 2 bps tolerance",
                        leg.expected_amount_out,
                        decoded.amountOut
                    );
                    revm_verified_legs = revm_verified_legs.saturating_add(1);
                }
            }
            PoolKindTag::CurveNg => {
                let target = leg.pool_address;
                let pool_tokens = hyd
                    .snapshot
                    .csr
                    .tokens_for_pool(leg.pool_id)
                    .expect("CurveNg pool tokens");
                let tin_id = hyd.snapshot.token_id(t_in).expect("CurveNg token_in id");
                let tout_id = hyd.snapshot.token_id(t_out).expect("CurveNg token_out id");
                let i_idx = pool_tokens
                    .iter()
                    .position(|&t| t == tin_id)
                    .expect("CurveNg i index");
                let j_idx = pool_tokens
                    .iter()
                    .position(|&t| t == tout_id)
                    .expect("CurveNg j index");
                let calldata = ICurveNgQuote::get_dyCall {
                    i: i128::try_from(i_idx).expect("i128"),
                    j: i128::try_from(j_idx).expect("i128"),
                    dx: leg.amount_in,
                }
                .abi_encode();
                let sim_erpc = Arc::clone(&erpc);
                let ret = tokio::task::spawn_blocking(move || {
                    execute_revm_read_call(sim_erpc, header, target, calldata)
                })
                .await
                .expect("REVM task joins");
                let revm_out = ICurveNgQuote::get_dyCall::abi_decode_returns(&ret)
                    .expect("decode CurveNg get_dy");
                let diff = revm_out.abs_diff(leg.expected_amount_out);
                let max_tol = revm_out / U256::from(5_000u64); // <= 2 bps
                assert!(
                    diff <= max_tol,
                    "live {chain:?} CurveNg Stage-4 ({}) vs REVM 43 get_dy ({}) exceeded 2 bps tolerance",
                    leg.expected_amount_out,
                    revm_out
                );
                revm_verified_legs = revm_verified_legs.saturating_add(1);
            }
            PoolKindTag::CurveCrypto => {
                let target = leg.pool_address;
                let pool_tokens = hyd
                    .snapshot
                    .csr
                    .tokens_for_pool(leg.pool_id)
                    .expect("CurveCrypto pool tokens");
                let tin_id = hyd
                    .snapshot
                    .token_id(t_in)
                    .expect("CurveCrypto token_in id");
                let tout_id = hyd
                    .snapshot
                    .token_id(t_out)
                    .expect("CurveCrypto token_out id");
                let i_idx = pool_tokens
                    .iter()
                    .position(|&t| t == tin_id)
                    .expect("CurveCrypto i index");
                let j_idx = pool_tokens
                    .iter()
                    .position(|&t| t == tout_id)
                    .expect("CurveCrypto j index");
                let calldata = ICurveCryptoQuote::get_dyCall {
                    i: U256::from(i_idx),
                    j: U256::from(j_idx),
                    dx: leg.amount_in,
                }
                .abi_encode();
                let sim_erpc = Arc::clone(&erpc);
                let ret = tokio::task::spawn_blocking(move || {
                    execute_revm_read_call(sim_erpc, header, target, calldata)
                })
                .await
                .expect("REVM task joins");
                let revm_out = ICurveCryptoQuote::get_dyCall::abi_decode_returns(&ret)
                    .expect("decode CurveCrypto get_dy");
                let diff = revm_out.abs_diff(leg.expected_amount_out);
                let max_tol = revm_out / U256::from(5_000u64); // <= 2 bps
                assert!(
                    diff <= max_tol,
                    "live {chain:?} CurveCrypto Stage-4 ({}) vs REVM 43 get_dy ({}) exceeded 2 bps tolerance",
                    leg.expected_amount_out,
                    revm_out
                );
                revm_verified_legs = revm_verified_legs.saturating_add(1);
            }
            PoolKindTag::Erc4626 => {
                if venue_meta.is_none_or(|m| m.wire_abi == SwapWireAbi::Erc4626Vault) {
                    let target = leg.pool_address;
                    let loc = hyd
                        .snapshot
                        .csr
                        .locator(leg.pool_id)
                        .expect("ERC-4626 pool locator");
                    let row = usize::try_from(loc.row_index).expect("ERC-4626 row");
                    let asset_tid = hyd.snapshot.erc4626.asset_token[row];
                    let is_deposit = hyd.snapshot.token_id(t_in) == Some(asset_tid);
                    let calldata = if is_deposit {
                        IErc4626PreviewQuote::previewDepositCall {
                            assets: leg.amount_in,
                        }
                        .abi_encode()
                    } else {
                        IErc4626PreviewQuote::previewRedeemCall {
                            shares: leg.amount_in,
                        }
                        .abi_encode()
                    };
                    let sim_erpc = Arc::clone(&erpc);
                    let ret = tokio::task::spawn_blocking(move || {
                        execute_revm_read_call(sim_erpc, header, target, calldata)
                    })
                    .await
                    .expect("REVM task joins");
                    let revm_out = if is_deposit {
                        IErc4626PreviewQuote::previewDepositCall::abi_decode_returns(&ret)
                            .expect("decode ERC4626 previewDeposit")
                    } else {
                        IErc4626PreviewQuote::previewRedeemCall::abi_decode_returns(&ret)
                            .expect("decode ERC4626 previewRedeem")
                    };
                    let diff = revm_out.abs_diff(leg.expected_amount_out);
                    let max_tol = revm_out / U256::from(5_000u64); // <= 2 bps
                    assert!(
                        diff <= max_tol,
                        "live {chain:?} ERC-4626 Stage-4 ({}) vs REVM 43 preview ({}) exceeded 2 bps tolerance",
                        leg.expected_amount_out,
                        revm_out
                    );
                    revm_verified_legs = revm_verified_legs.saturating_add(1);
                }
            }
            PoolKindTag::Balancer
            | PoolKindTag::Pendle
            | PoolKindTag::GyroElliptic
            | PoolKindTag::DiscreteBin
            | PoolKindTag::ProactivePmm
            | PoolKindTag::ShiftedCp => {
                // Stage-4 exact U256 sequential replay parity is already enforced above; live
                // single-call REVM quoter dispatch for these families uses protocol-specific
                // vaults/quoters (Balancer Vault / Pendle Router / LB Quoter / DODO / WOOFi / Fluid).
            }
        }
    }

    assert!(
        revm_verified_legs > 0,
        "live {chain:?} proof must verify at least one actual leg of the winning route via local REVM 43 (winning legs: {:?})",
        result
            .best
            .legs
            .iter()
            .map(|l| (l.protocol_tag, l.pool_address))
            .collect::<Vec<_>>()
    );

    println!(
        "LIVE {chain:?} PROOF PASS: block={}, discovered={}, hydrated={}, legs={}, net_out={}, revm_verified_legs={revm_verified_legs}",
        header.block_number,
        disc.pools.len(),
        hyd.hydrated_pools,
        result.best.legs.len(),
        result.best.net_output_after_gas
    );

    harness
        .finish()
        .await
        .expect("ephemeral Anvil node served every read cleanly");
}

// ---------------------------------------------------------------------------
// Test 2: Env-gated live Base Anvil fork proof (`HPM_BASE_RPC_URL` / `HPM_BASE_FORK_URL`)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live network RPC fork"]
async fn live_base_anvil_fork_discovery_routing_and_revm_parity() {
    let fork_url = std::env::var("HPM_BASE_RPC_URL")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            hpm_fork_proofs::base_fork_url().expect("HPM_BASE_FORK_URL must be valid UTF-8")
        });
    Box::pin(verify_live_chain_discovery_routing_and_revm_parity(
        Chain::Base,
        fork_url,
        BASE_WETH,
        BASE_USDC,
        U256::from(100_000_000_000_000_000u128), // 0.1 WETH
        "uniswap_v2_router02_base",
        "uniswap_v3_quoter_v2_base",
    ))
    .await;
}

// ---------------------------------------------------------------------------
// Test 3: Env-gated live Ethereum Mainnet Anvil fork proof (`HPM_ETH_RPC_URL`)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live network RPC fork"]
async fn live_mainnet_anvil_fork_discovery_routing_and_revm_parity() {
    let fork_url = std::env::var("HPM_ETH_RPC_URL")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            std::env::var("HPM_MAINNET_FORK_URL")
                .ok()
                .filter(|v| !v.is_empty())
        })
        .expect("HPM_ETH_RPC_URL (or HPM_MAINNET_FORK_URL) must point to an Ethereum Mainnet RPC");
    Box::pin(verify_live_chain_discovery_routing_and_revm_parity(
        Chain::EthereumMainnet,
        fork_url,
        MAINNET_WETH,
        MAINNET_USDC,
        U256::from(WAD), // 1.0 WETH
        "uniswap_v2_router02_eth",
        "uniswap_v3_quoter_v2_eth",
    ))
    .await;
}

// ---------------------------------------------------------------------------
// Test 4: Offline generalized PoolVenueMeta -> ConvexRouter -> venue resolution
//         -> SwapBatchLowering end-to-end invariant check (Fluid DEX + WOOFi sPMM)
// ---------------------------------------------------------------------------

#[test]
fn generalized_venue_meta_routing_resolution_and_lowering_end_to_end() {
    use hpm_lowering::{
        EncodedSwapBatch, FLUID_DEX_SWAP_IN_SELECTOR, SwapBatchLeg, SwapBatchLowering,
        SwapBatchPlan, SwapVenueEncoding, WOOFI_ROUTER_SWAP_SELECTOR,
    };
    use hpm_pool_state::{B256Bytes, FluidDualCurve, PoolFlags, TokenFlags};
    use hpm_runtime::resolve_swap_leg_venue_with;

    let token_a = BASE_WETH;
    let token_b = BASE_DAI;
    let fluid_pool = address!("3333333333333333333333333333333333333333");
    let woofi_pool = hpm_protocols::amm_registry::WOOFI_WOO_PP_V2;
    let woofi_router = hpm_protocols::amm_registry::WOOFI_ROUTER_V2;
    let holder = address!("6666666666666666666666666666666666666666");

    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(token_a),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: WAD,
        },
        TokenMeta {
            address: AddressBytes::from(token_b),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: WAD,
        },
        TokenMeta {
            address: AddressBytes::from(Address::ZERO),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::Native,
            base_price_hint_e18: WAD,
        },
    ];
    let active =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let csr = PoolGraphCsr::build(
        3,
        &[&[TokenId(0), TokenId(1)], &[TokenId(0), TokenId(1)]],
        vec![
            PoolLocator {
                protocol_tag: PoolKindTag::ShiftedCp,
                flags: active,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::ProactivePmm,
                flags: active,
                row_index: 0,
            },
        ],
    )
    .expect("build 2-venue generalized CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert(0);
    bitmaps.liquid_tier_pools.insert(1);

    let header = PoolSnapshotHeader {
        chain_id: Chain::Base.chain_id().0,
        block_number: 25_000_000,
        block_hash: B256Bytes::from(B256::repeat_byte(0xAA)),
        parent_hash: B256Bytes::from(B256::repeat_byte(0xBB)),
        state_root: B256Bytes::from(B256::repeat_byte(0xCC)),
        timestamp: 1_750_000_000,
    };
    let mut snapshot = PoolSnapshot::new(header, tokens, csr, bitmaps);
    snapshot.shifted_cp = ShiftedCpSoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![AddressBytes::from(fluid_pool)],
        flavor: vec![ShiftedFlavor::FluidDex],
        real_r0: vec![U256Bytes::from(U256::from(10_000u128 * WAD))],
        real_r1: vec![U256Bytes::from(U256::from(10_000u128 * WAD))],
        virtual_r0: vec![U256Bytes::from(U256::from(90_000u128 * WAD))],
        virtual_r1: vec![U256Bytes::from(U256::from(90_000u128 * WAD))],
        fee_ppm_01: vec![100],
        fee_ppm_10: vec![100],
        fluid_curves: vec![Some(FluidDualCurve {
            col_r0: U256::from(100_000_000_000_000_000u64).into(),
            col_r1: U256::from(100_000_000_000_000_000u64).into(),
            col_max_out_0: U256::from(10_000_000_000_000_000u64).into(),
            col_max_out_1: U256::from(10_000_000_000_000_000u64).into(),
            flags: FluidDualCurve::COLLATERAL_ENABLED,
            ..FluidDualCurve::default()
        })],
        ..ShiftedCpSoA::default()
    };
    snapshot.proactive_pmm = ProactivePmmSoA {
        pool_ids: vec![PoolId(1)],
        addresses: vec![AddressBytes::from(woofi_pool)],
        flavor: vec![PmmFlavor::WooFiSpmm],
        reserve0: vec![U256Bytes::from(U256::from(10_000u128 * WAD))],
        reserve1: vec![U256Bytes::from(U256::from(10_000u128 * WAD))],
        guide_price_e18: vec![U256Bytes::from(U256::from(WAD))],
        k_e18: vec![U256Bytes::from(U256::ZERO)],
        b0: vec![U256Bytes::from(U256::ZERO)],
        q0: vec![U256Bytes::from(U256::ZERO)],
        r_state: vec![0],
        lp_fee_e18: vec![250_000_000_000_000],
        mt_fee_e18: vec![0],
        spread_e18: vec![100_000_000_000_000],
        coeff_e18: vec![500_000_000_000_000],
        max_gamma_e18: vec![100_000_000_000_000_000],
        ..ProactivePmmSoA::default()
    };
    snapshot
        .set_venue_meta(vec![
            PoolVenueMeta {
                protocol_id: ProtocolId::FluidDex,
                version: hpm_domain::ProtocolVersion::V1,
                wire_abi: SwapWireAbi::FluidDex,
                venue_anchor: AddressBytes::from(fluid_pool),
                base_gas_units: 135_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
            PoolVenueMeta {
                protocol_id: ProtocolId::WooFi,
                version: hpm_domain::ProtocolVersion::Spmm,
                wire_abi: SwapWireAbi::WooFiRouter,
                venue_anchor: AddressBytes::from(woofi_pool),
                base_gas_units: 120_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
        ])
        .expect("attach generalized venue_meta");

    let amount_in = U256::from(500u128 * WAD);
    let asset_a = AssetId::erc20(Chain::Base, token_a);
    let asset_b = AssetId::erc20(Chain::Base, token_b);
    let mut route_req = RouteRequest::single_swap(
        header.to_block_ref().expect("valid snapshot block ref"),
        TokenDemand::simple(asset_a, asset_b, amount_in, U256::from(1u64)),
        asset_b,
        1_000_000,
    );
    route_req.budget = SolveBudget::DETERMINISTIC;
    route_req.max_splits = 2;

    let mut router = ConvexRouter::new();
    let outcome = router
        .route(&snapshot, &route_req)
        .expect("ConvexRouter routes generalized ShiftedCp + ProactivePmm snapshot");
    assert_ne!(outcome.best.legs.len(), 0);
    assert_stage4_sequential_replay_parity(&snapshot, &outcome.best.legs);

    let contracts_dir = workspace_root_dir().join("contracts");
    let registry =
        ContractRegistry::load_from_dir(&contracts_dir).expect("load canonical contracts manifest");

    let mut leg_specs = Vec::with_capacity(outcome.best.legs.len());
    for leg in &outcome.best.legs {
        let encoding = resolve_swap_leg_venue_with(
            leg,
            &snapshot,
            &registry,
            Chain::Base,
            hpm_protocols::amm_registry::router_for_venue,
        )
        .expect("deterministic PoolVenueMeta resolution");
        match leg.protocol_tag {
            PoolKindTag::ShiftedCp => {
                assert_eq!(encoding, SwapVenueEncoding::FluidDex { pool: fluid_pool });
            }
            PoolKindTag::ProactivePmm => {
                assert_eq!(
                    encoding,
                    SwapVenueEncoding::WooFiRouter {
                        router: woofi_router
                    }
                );
            }
            other => {
                assert_eq!(
                    other,
                    PoolKindTag::ShiftedCp,
                    "unexpected winning protocol_tag in 2-venue snapshot: {other:?}"
                );
            }
        }
        leg_specs.push(SwapBatchLeg {
            pool_address: leg.pool_address,
            token_in: leg.token_in,
            token_out: leg.token_out,
            amount_in: leg.amount_in,
            min_amount_out: leg.min_amount_out,
            venue: encoding,
        });
    }

    let empty_zero_reset = BTreeSet::new();
    let lowered = SwapBatchLowering::encode_route_plan_calls(&SwapBatchPlan {
        chain: Chain::Base,
        holder,
        executor: holder,
        token_in: asset_a,
        token_out: asset_b,
        total_amount_in: amount_in,
        deadline: 1_800_000_000,
        legs: &leg_specs,
        zero_reset_tokens: &empty_zero_reset,
    })
    .expect("lower generalized FluidDex/WooFi batch");

    match lowered {
        EncodedSwapBatch::DirectRawCall {
            selector,
            approvals,
            ..
        } => {
            assert!(
                selector == FLUID_DEX_SWAP_IN_SELECTOR || selector == WOOFI_ROUTER_SWAP_SELECTOR,
                "unexpected selector {selector:#x?}"
            );
            let total_approved: U256 = approvals
                .iter()
                .fold(U256::ZERO, |acc, a| acc.saturating_add(a.exact_amount));
            assert_eq!(total_approved, amount_in);
        }
        EncodedSwapBatch::DirectHolderSequence {
            target_selectors,
            approvals,
            ..
        } => {
            let has_expected_selector = target_selectors
                .values()
                .flatten()
                .any(|&sel| sel == FLUID_DEX_SWAP_IN_SELECTOR || sel == WOOFI_ROUTER_SWAP_SELECTOR);
            assert!(
                has_expected_selector,
                "expected FluidDex or WOOFi swap selector in target_selectors: {target_selectors:#x?}"
            );
            let total_approved: U256 = approvals
                .iter()
                .fold(U256::ZERO, |acc, a| acc.saturating_add(a.exact_amount));
            assert_eq!(total_approved, amount_in);
        }
        EncodedSwapBatch::PrivateExecutorBatch { executor, .. } => {
            assert_eq!(
                executor, holder,
                "holder == executor must lower to DirectRawCall or DirectHolderSequence"
            );
        }
    }
}
