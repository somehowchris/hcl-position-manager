//! Integration tests & `--release` benchmark harness for:
//! 1. Single-pass CLMM `TickLens.getPopulatedTicksInWord(address,int16)` word-batching
//!    (including descending -> ascending canonical sort and 36-word conservative gas chunking).
//! 2. Automatic graceful fallback to 2-pass `tickBitmap(int16)` + `ticks(int24)` when
//!    `TickLens` reverts, is undeployed (empty 0-byte return), or returns invalid out-of-word ticks.
//! 3. Parallel Ekubo + UniV3/AeroCL tick hydration (`tokio::try_join!`) across both
//!    `hydrate_pool_snapshot_with` and `hydrate_candidate_pages`.
//! 4. Parallel `read_bancor_states` + `multicall3` in `refresh_extended_pools` via
//!    `DeltaSyncEngine`.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration tests and release benchmark report exact metrics and assertions"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use alloy_primitives::{
    Address, B256, Bytes as AlloyBytes, I256, Signed, U256, Uint, address, keccak256,
};
use alloy_sol_types::{SolCall, SolValue};
use hpm_domain::Chain;
use hpm_indexer::abi_ext::{shifted_cp_ext, slipstream_ext, univ3_ext};
use hpm_indexer::{
    DeltaSyncConfig, DeltaSyncEngine, HubTokenClass, HydrationConfig, HydrationRequest,
    HydrationStrictness, IndexerStore, LazyPageCache, PoolSeed, TickHydrationMode, TokenSeed,
    fee_caps_from_keys, hydrate_candidate_pages, hydrate_pool_snapshot_with,
    hydrate_pool_snapshot_with_store,
};
use hpm_pool_state::{CustodyKind, ShiftedFlavor, TokenFlags};
use hpm_protocols::abi::uniswap_v3 as uni_v3_abi;
use hpm_protocols::amm_registry::{UNIV3_TICK_LENS_BASE, UNIV3_TICK_LENS_ETH_OP_ARB};
use hpm_rpc::multicall::{Result3, aggregate3Call};
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, MULTICALL3_ADDRESS, PathValidationMode,
    SnapshotHeader,
};
use parking_lot::RwLock;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ETH_WETH: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
const ETH_USDC: Address = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
const ETH_BNT: Address = address!("1F573D6Fb3F13d689FF844B4cE37794d79a7FF1C");
const BANCOR_NETWORK_ETH: Address = address!("eEF417e1D5CC832e619ae18D2F140De2999dD4fB");

const BASE_TS: u64 = 1_795_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TickLensMode {
    Enabled,
    Disabled,
    EmptyCodeEoa,
    PartialRevertEvery(usize),
    MalformedTickOnWord(i16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MockPoolFlavor {
    UniV3,
    AeroCl,
}

struct DensePoolSpec {
    tick_spacing: i32,
    active_tick: i32,
    sqrt_price_x96: U256,
    liquidity: u128,
    fee_ppm: u32,
    /// Map of `word_pos` -> 256-bit bitmap.
    words: BTreeMap<i16, U256>,
    /// Map of `tick_idx` -> (`liquidity_gross`, `liquidity_net`).
    ticks: BTreeMap<i32, (u128, i128)>,
    flavor: MockPoolFlavor,
}

struct MockRpcState {
    rtt: Duration,
    tick_lens_addr: Address,
    tick_lens_mode: TickLensMode,
    blocks: BTreeMap<u64, SnapshotHeader>,
    code: BTreeMap<Address, Vec<u8>>,
    /// Static `(block_hash_or_zero, target, calldata) -> return_bytes` table (Ekubo, Bancor, Kyber).
    calls: BTreeMap<(B256, Address, Vec<u8>), Vec<u8>>,
    /// Algorithmic dense UniV3/AeroCL pool responder.
    dense_pools: BTreeMap<Address, DensePoolSpec>,
    http_multicalls: AtomicUsize,
    abi_subcalls: AtomicUsize,
    max_tick_lens_batch_size: AtomicUsize,
    tick_lens_subcalls: AtomicUsize,
    tick_bitmap_subcalls: AtomicUsize,
    ticks_subcalls: AtomicUsize,
    tick_lens_call_seq: AtomicUsize,
}

impl MockRpcState {
    const fn new(chain: Chain, rtt: Duration, tick_lens_mode: TickLensMode) -> Self {
        let tick_lens_addr = match chain {
            Chain::Base => UNIV3_TICK_LENS_BASE,
            _ => UNIV3_TICK_LENS_ETH_OP_ARB,
        };
        Self {
            rtt,
            tick_lens_addr,
            tick_lens_mode,
            blocks: BTreeMap::new(),
            code: BTreeMap::new(),
            calls: BTreeMap::new(),
            dense_pools: BTreeMap::new(),
            http_multicalls: AtomicUsize::new(0),
            abi_subcalls: AtomicUsize::new(0),
            max_tick_lens_batch_size: AtomicUsize::new(0),
            tick_lens_subcalls: AtomicUsize::new(0),
            tick_bitmap_subcalls: AtomicUsize::new(0),
            ticks_subcalls: AtomicUsize::new(0),
            tick_lens_call_seq: AtomicUsize::new(0),
        }
    }

    fn reset_counters(&self) {
        self.http_multicalls.store(0, Ordering::SeqCst);
        self.abi_subcalls.store(0, Ordering::SeqCst);
        self.max_tick_lens_batch_size.store(0, Ordering::SeqCst);
        self.tick_lens_subcalls.store(0, Ordering::SeqCst);
        self.tick_bitmap_subcalls.store(0, Ordering::SeqCst);
        self.ticks_subcalls.store(0, Ordering::SeqCst);
        self.tick_lens_call_seq.store(0, Ordering::SeqCst);
    }

    fn set_default_code(&mut self, addr: Address) {
        self.code
            .insert(addr, vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00]);
    }

    fn add_dense_pool(
        &mut self,
        pool_idx: usize,
        tick_spacing: i32,
        half_words: i16,
        ticks_per_word: usize,
        flavor: MockPoolFlavor,
    ) -> Address {
        let mut raw = [0u8; 20];
        raw[0] = match flavor {
            MockPoolFlavor::AeroCl => 0xAE,
            MockPoolFlavor::UniV3 => 0x33,
        };
        raw[18] = u8::try_from((pool_idx >> 8) & 0xff).unwrap();
        raw[19] = u8::try_from((pool_idx & 0xff) + 1).unwrap();
        let address = Address::new(raw);
        self.set_default_code(address);

        let mut words = BTreeMap::new();
        let mut ticks = BTreeMap::new();
        let stride = (256usize / ticks_per_word.max(1)).max(1);

        for word in -half_words..=half_words {
            let mut bitmap = U256::ZERO;
            for (placed, bit) in (0usize..256usize).step_by(stride).enumerate() {
                if placed >= ticks_per_word {
                    break;
                }
                bitmap |= U256::ONE << bit;
                let compressed = i32::from(word) * 256 + i32::try_from(bit).unwrap();
                let tick_idx = compressed * tick_spacing;
                let gross = 1_000_000_000u128
                    + u128::try_from(pool_idx).unwrap() * 10_000
                    + u128::try_from(bit).unwrap() * 137;
                let net_mag = i128::try_from(gross / 2).unwrap();
                let net = if (bit + pool_idx).is_multiple_of(2) {
                    net_mag
                } else {
                    -net_mag
                };
                ticks.insert(tick_idx, (gross, net));
            }
            words.insert(word, bitmap);
        }

        self.dense_pools.insert(
            address,
            DensePoolSpec {
                tick_spacing,
                active_tick: 0,
                sqrt_price_x96: U256::ONE << 96usize,
                liquidity: 50_000_000_000_000_000_000u128,
                fee_ppm: 500,
                words,
                ticks,
                flavor,
            },
        );
        address
    }

    fn dispatch_inner(&self, block_hash: B256, target: Address, calldata: &[u8]) -> Result3 {
        // 1. TickLens.getPopulatedTicksInWord(address,int16)
        if target == self.tick_lens_addr
            && let Ok(call) = univ3_ext::getPopulatedTicksInWordCall::abi_decode(calldata)
        {
            self.tick_lens_subcalls.fetch_add(1, Ordering::SeqCst);
            let seq = self.tick_lens_call_seq.fetch_add(1, Ordering::SeqCst);
            if let Some(pool) = self.dense_pools.get(&call.pool) {
                // Real Uniswap V3 TickLens reverts on AeroCL 10-field ticks().
                if pool.flavor == MockPoolFlavor::AeroCl {
                    return Result3 {
                        success: false,
                        returnData: AlloyBytes::new(),
                    };
                }
                match self.tick_lens_mode {
                    TickLensMode::Disabled => {
                        return Result3 {
                            success: false,
                            returnData: AlloyBytes::new(),
                        };
                    }
                    TickLensMode::EmptyCodeEoa => {
                        // In EVM, CALL to an undeployed address succeeds with 0 return bytes.
                        return Result3 {
                            success: true,
                            returnData: AlloyBytes::new(),
                        };
                    }
                    TickLensMode::PartialRevertEvery(n) if n > 0 && seq.is_multiple_of(n) => {
                        return Result3 {
                            success: false,
                            returnData: AlloyBytes::new(),
                        };
                    }
                    TickLensMode::MalformedTickOnWord(bad_word)
                        if call.tickBitmapIndex == bad_word =>
                    {
                        let bogus_tick = (i32::from(bad_word) + 10) * 256 * pool.tick_spacing;
                        let bogus = vec![univ3_ext::PopulatedTick {
                            tick: Signed::<24, 1>::try_from(bogus_tick).unwrap(),
                            liquidityNet: 123,
                            liquidityGross: 456,
                        }];
                        return Result3 {
                            success: true,
                            returnData: AlloyBytes::from(
                                univ3_ext::getPopulatedTicksInWordCall::abi_encode_returns(&bogus),
                            ),
                        };
                    }
                    _ => {}
                }
                let word_val = pool
                    .words
                    .get(&call.tickBitmapIndex)
                    .copied()
                    .unwrap_or(U256::ZERO);
                // Match real Solidity TickLens.sol: populate array in DESCENDING tick order!
                let mut populated = Vec::new();
                for bit in (0u16..256u16).rev() {
                    if !word_val.bit(usize::from(bit)) {
                        continue;
                    }
                    let compressed = i32::from(call.tickBitmapIndex) * 256 + i32::from(bit);
                    let tick_idx = compressed * pool.tick_spacing;
                    let (gross, net) = pool.ticks.get(&tick_idx).copied().unwrap_or((0, 0));
                    populated.push(univ3_ext::PopulatedTick {
                        tick: Signed::<24, 1>::try_from(tick_idx).unwrap(),
                        liquidityNet: net,
                        liquidityGross: gross,
                    });
                }
                return Result3 {
                    success: true,
                    returnData: AlloyBytes::from(
                        univ3_ext::getPopulatedTicksInWordCall::abi_encode_returns(&populated),
                    ),
                };
            }
            return Result3 {
                success: false,
                returnData: AlloyBytes::new(),
            };
        }

        // 2. Dense UniV3/AeroCL pool methods.
        if let Some(pool) = self.dense_pools.get(&target) {
            if calldata == uni_v3_abi::slot0Call::SELECTOR {
                let encoded = if pool.flavor == MockPoolFlavor::AeroCl {
                    slipstream_ext::slot0Call::abi_encode_returns(&slipstream_ext::slot0Return {
                        sqrtPriceX96: Uint::<160, 3>::from(pool.sqrt_price_x96),
                        tick: Signed::<24, 1>::try_from(pool.active_tick).unwrap(),
                        observationIndex: 0,
                        observationCardinality: 1,
                        observationCardinalityNext: 1,
                        unlocked: true,
                    })
                } else {
                    uni_v3_abi::slot0Call::abi_encode_returns(&uni_v3_abi::slot0Return {
                        sqrtPriceX96: Uint::<160, 3>::from(pool.sqrt_price_x96),
                        tick: Signed::<24, 1>::try_from(pool.active_tick).unwrap(),
                        observationIndex: 0,
                        observationCardinality: 1,
                        observationCardinalityNext: 1,
                        feeProtocol: 0,
                        unlocked: true,
                    })
                };
                return Result3 {
                    success: true,
                    returnData: AlloyBytes::from(encoded),
                };
            }
            if calldata == univ3_ext::liquidityCall::SELECTOR {
                return Result3 {
                    success: true,
                    returnData: AlloyBytes::from(univ3_ext::liquidityCall::abi_encode_returns(
                        &pool.liquidity,
                    )),
                };
            }
            if calldata == univ3_ext::feeCall::SELECTOR {
                return Result3 {
                    success: true,
                    returnData: AlloyBytes::from(univ3_ext::feeCall::abi_encode_returns(&Uint::<
                        24,
                        1,
                    >::from(
                        pool.fee_ppm,
                    ))),
                };
            }
            if calldata == univ3_ext::tickSpacingCall::SELECTOR {
                return Result3 {
                    success: true,
                    returnData: AlloyBytes::from(univ3_ext::tickSpacingCall::abi_encode_returns(
                        &Signed::<24, 1>::try_from(pool.tick_spacing).unwrap(),
                    )),
                };
            }
            if let Ok(bm) = univ3_ext::tickBitmapCall::abi_decode(calldata) {
                self.tick_bitmap_subcalls.fetch_add(1, Ordering::SeqCst);
                let word = pool
                    .words
                    .get(&bm.wordPosition)
                    .copied()
                    .unwrap_or(U256::ZERO);
                return Result3 {
                    success: true,
                    returnData: AlloyBytes::from(univ3_ext::tickBitmapCall::abi_encode_returns(
                        &word,
                    )),
                };
            }
            if let Ok(tc) = univ3_ext::ticksCall::abi_decode(calldata) {
                self.ticks_subcalls.fetch_add(1, Ordering::SeqCst);
                let tick_idx = tc.tick.as_i32();
                let (gross, net) = pool.ticks.get(&tick_idx).copied().unwrap_or((0, 0));
                let encoded = if pool.flavor == MockPoolFlavor::AeroCl {
                    slipstream_ext::ticksCall::abi_encode_returns(&slipstream_ext::ticksReturn {
                        liquidityGross: gross,
                        liquidityNet: net,
                        stakedLiquidityNet: 0,
                        feeGrowthOutside0X128: U256::ZERO,
                        feeGrowthOutside1X128: U256::ZERO,
                        rewardGrowthOutsideX128: U256::ZERO,
                        tickCumulativeOutside: Signed::<56, 1>::ZERO,
                        secondsPerLiquidityOutsideX128: Uint::<160, 3>::from(1_234_567u64),
                        secondsOutside: 0,
                        initialized: gross > 0,
                    })
                } else {
                    univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
                        liquidityGross: gross,
                        liquidityNet: net,
                        feeGrowthOutside0X128: U256::ZERO,
                        feeGrowthOutside1X128: U256::ZERO,
                        tickCumulativeOutside: Signed::<56, 1>::ZERO,
                        secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
                        secondsOutside: 0,
                        initialized: gross > 0,
                    })
                };
                return Result3 {
                    success: true,
                    returnData: AlloyBytes::from(encoded),
                };
            }
        }

        // 3. Static exact / fallback map (Ekubo, Bancor, Kyber, etc.).
        let exact = (block_hash, target, calldata.to_vec());
        let fallback = (B256::ZERO, target, calldata.to_vec());
        self.calls
            .get(&exact)
            .or_else(|| self.calls.get(&fallback))
            .map_or(
                Result3 {
                    success: false,
                    returnData: AlloyBytes::new(),
                },
                |data| Result3 {
                    success: true,
                    returnData: AlloyBytes::from(data.clone()),
                },
            )
    }

    fn respond(&self, method: &str, params: &[Value]) -> Option<Value> {
        match method {
            "eth_getBlockByHash" => {
                let bh: B256 = params.first()?.as_str()?.parse().ok()?;
                let hdr = self.blocks.values().find(|h| h.block_hash == bh)?;
                Some(encode_block_json(hdr))
            }
            "eth_getBlockByNumber" => {
                let tag = params.first()?.as_str()?;
                let num = if tag == "latest" {
                    *self.blocks.keys().next_back()?
                } else {
                    u64::from_str_radix(tag.trim_start_matches("0x"), 16).ok()?
                };
                let hdr = self.blocks.get(&num)?;
                Some(encode_block_json(hdr))
            }
            "eth_getCode" => {
                let addr: Address = params.first()?.as_str()?.parse().ok()?;
                let code = self.code.get(&addr).cloned().unwrap_or_default();
                Some(json!(AlloyBytes::from(code)))
            }
            "eth_getLogs" => Some(Value::Array(Vec::new())),
            "eth_call" => {
                let block_hash: B256 = params
                    .get(1)
                    .and_then(|v| v.get("blockHash"))
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(B256::ZERO);
                let tx = params.first()?;
                let to: Address = tx.get("to").and_then(Value::as_str)?.parse().ok()?;
                let input: AlloyBytes = tx
                    .get("input")
                    .or_else(|| tx.get("data"))?
                    .as_str()?
                    .parse()
                    .ok()?;
                if to == MULTICALL3_ADDRESS {
                    self.http_multicalls.fetch_add(1, Ordering::SeqCst);
                    let calls = aggregate3Call::abi_decode(&input).ok()?.calls;
                    self.abi_subcalls.fetch_add(calls.len(), Ordering::SeqCst);
                    let tl_in_batch = calls
                        .iter()
                        .filter(|c| c.target == self.tick_lens_addr)
                        .count();
                    if tl_in_batch > 0 {
                        self.max_tick_lens_batch_size
                            .fetch_max(tl_in_batch, Ordering::SeqCst);
                    }
                    let res: Vec<Result3> = calls
                        .into_iter()
                        .map(|c| self.dispatch_inner(block_hash, c.target, c.callData.as_ref()))
                        .collect();
                    Some(json!(AlloyBytes::from(aggregate3Call::abi_encode_returns(
                        &res
                    ))))
                } else {
                    let r = self.dispatch_inner(block_hash, to, input.as_ref());
                    r.success.then(|| json!(r.returnData))
                }
            }
            _ => None,
        }
    }
}

fn encode_block_json(hdr: &SnapshotHeader) -> Value {
    json!({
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
    })
}

/// Unbiased `TCP_NODELAY` HTTP/1.1 keep-alive mock JSON-RPC server with configurable RTT.
async fn serve_keepalive_mock(chain: Chain, rpc: Arc<RwLock<MockRpcState>>) -> ErpcClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let rpc = Arc::clone(&rpc);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(16 * 1024);
                let mut chunk = [0u8; 8192];
                loop {
                    let (header_end, content_len) = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let len: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse().ok())
                                })
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + len {
                                break (pos + 4, len);
                            }
                        }
                        let read = match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..read]);
                    };

                    let body_bytes = buf[header_end..header_end + content_len].to_vec();
                    buf.drain(..header_end + content_len);

                    let rtt = rpc.read().rtt;
                    if !rtt.is_zero() {
                        tokio::time::sleep(rtt).await;
                    }

                    let payload: Value = serde_json::from_slice(&body_bytes).unwrap();
                    let reply = payload.as_array().map_or_else(
                        || handle_one_rpc(&rpc, &payload).to_string(),
                        |arr| {
                            let out: Vec<Value> =
                                arr.iter().map(|call| handle_one_rpc(&rpc, call)).collect();
                            Value::Array(out).to_string()
                        },
                    );

                    let mut resp = Vec::with_capacity(128 + reply.len());
                    resp.extend_from_slice(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            reply.len()
                        )
                        .as_bytes(),
                    );
                    resp.extend_from_slice(reply.as_bytes());
                    if stream.write_all(&resp).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let url = url::Url::parse(&format!(
        "http://127.0.0.1:{port}/main/evm/{}",
        chain.chain_id().0
    ))
    .unwrap();
    let cfg = ErpcConfig::from_endpoints(
        BTreeMap::from([(chain, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();
    ErpcClient::new(cfg).unwrap()
}

fn handle_one_rpc(rpc: &Arc<RwLock<MockRpcState>>, call: &Value) -> Value {
    let method = call.get("method").and_then(Value::as_str).unwrap_or("");
    let params = call
        .get("params")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let id = call.get("id").cloned().unwrap_or_else(|| json!(1));
    rpc.read().respond(method, &params).map_or_else(
        || {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": method }
            })
        },
        |result| json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    )
}

fn native_sload(slot: B256) -> Vec<u8> {
    let mut calldata = Vec::with_capacity(36);
    calldata.extend([0x38, 0x0e, 0xb4, 0xe0]);
    calldata.extend(slot.as_slice());
    calldata
}

fn add_mock_ekubo_pool(
    rpc: &mut MockRpcState,
    block: B256,
    core: Address,
    tokens: [Address; 2],
    fee: u64,
    spacing: u32,
    radius: i32,
) -> PoolSeed {
    rpc.set_default_code(core);
    let config = B256::from((U256::from(fee) << 32usize) | U256::from(spacing));
    let key = keccak256((tokens[0], tokens[1], config).abi_encode());
    let map = |slot: u8| keccak256((key, U256::from(slot)).abi_encode());
    let tick = 0i32;
    let liquidity = 1_000_000_000_000u128;
    let ratio = hpm_protocols::math::clmm::get_ekubo_sqrt_ratio_at_tick(tick).unwrap();
    let tier = if ratio < U256::ONE << 96usize {
        0
    } else if ratio < U256::ONE << 128usize {
        1
    } else if ratio < U256::ONE << 160usize {
        2
    } else {
        3
    };
    let packed_price = (U256::from(tier) << 94usize) | (ratio >> (2usize + 32 * tier));
    let packed_tick = U256::from(u32::from_be_bytes(tick.to_be_bytes())) << 96usize;
    let state = (U256::from(liquidity) << 128usize) | packed_tick | packed_price;
    rpc.calls
        .insert((block, core, native_sload(map(2))), state.abi_encode());

    let spacing_i32 = i32::try_from(spacing).unwrap();
    let boundaries = [-1_000i32, 1_000i32];
    let center = tick.div_euclid(spacing_i32).div_euclid(256);
    let max_radius = radius.max(4);
    for word in (89_421_695i32 + (center - max_radius) * 256).div_euclid(256)
        ..=(89_421_695i32 + (center + max_radius) * 256 + 255).div_euclid(256)
    {
        let mut bits = U256::ZERO;
        for boundary in boundaries {
            let compressed: i32 = 89_421_695 + boundary / spacing_i32;
            if compressed.div_euclid(256) == word {
                bits |= U256::ONE << usize::try_from(compressed.rem_euclid(256)).unwrap();
            }
        }
        rpc.calls.insert(
            (
                block,
                core,
                native_sload(keccak256(
                    (U256::from(word.unsigned_abs()), map(7)).abi_encode(),
                )),
            ),
            bits.abi_encode(),
        );
    }
    for (boundary, is_upper) in [(-1_000i32, false), (1_000i32, true)] {
        let mag = i128::try_from(liquidity).unwrap();
        let net = if is_upper { -mag } else { mag };
        let storage = (U256::from(liquidity) << 128usize)
            | U256::from(u128::from_be_bytes(net.to_be_bytes()));
        let slot = keccak256((I256::try_from(boundary).unwrap(), map(5)).abi_encode());
        rpc.calls
            .insert((block, core, native_sload(slot)), storage.abi_encode());
    }

    PoolSeed::Ekubo {
        core,
        token0: tokens[0],
        token1: tokens[1],
        fee,
        tick_spacing: spacing,
        extension: Address::ZERO,
    }
}

fn make_header(chain: Chain, block_number: u64, label: &[u8]) -> SnapshotHeader {
    SnapshotHeader {
        chain,
        block_number,
        block_hash: keccak256(label),
        parent_hash: B256::repeat_byte(0x09),
        state_root: B256::repeat_byte(0x22),
        timestamp: BASE_TS,
        base_fee_per_gas: 1_000_000,
        excess_blob_gas: None,
        prevrandao: None,
    }
}

const fn default_tokens() -> [TokenSeed; 3] {
    [
        TokenSeed {
            address: ETH_WETH,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 3_000_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: ETH_USDC,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: ETH_BNT,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
            hub_class: HubTokenClass::Standard,
        },
    ]
}

struct BenchMetrics {
    wall_ms: f64,
    http_multicalls: usize,
    abi_subcalls: usize,
    max_tick_lens_batch_size: usize,
    tick_lens_subcalls: usize,
    tick_bitmap_subcalls: usize,
    ticks_subcalls: usize,
    blake3_hex: String,
    total_ticks: usize,
}

async fn run_candidate_pages_bench(
    chain: Chain,
    rtt: Duration,
    mode: TickLensMode,
    num_clmm: usize,
    half_words: u16,
    ticks_per_word: usize,
    num_ekubo: usize,
) -> BenchMetrics {
    let hdr = make_header(chain, 26_514_793, b"bench-hdr-v1");
    let mut rpc = MockRpcState::new(chain, Duration::ZERO, mode);
    rpc.blocks.insert(hdr.block_number, hdr);

    let half_i16 = i16::try_from(half_words).unwrap();
    let mut seeds = Vec::with_capacity(num_clmm + num_ekubo);
    for i in 0..num_clmm {
        let addr = rpc.add_dense_pool(i, 10, half_i16, ticks_per_word, MockPoolFlavor::UniV3);
        seeds.push(PoolSeed::UniV3 {
            address: addr,
            token0: ETH_WETH,
            token1: ETH_USDC,
            fee_ppm: 500,
            tick_spacing: 10,
            tick_window_words: half_words,
            expected_codehash: None,
        });
    }
    for e in 0..num_ekubo {
        let core = Address::with_last_byte(u8::try_from(0x80 + e).unwrap());
        seeds.push(add_mock_ekubo_pool(
            &mut rpc,
            hdr.block_hash,
            core,
            [ETH_WETH, ETH_USDC],
            u64::try_from(e + 1).unwrap(),
            100,
            i32::from(half_words),
        ));
    }

    let tokens = default_tokens();
    let fee_caps = fee_caps_from_keys(
        &seeds
            .iter()
            .map(|s| (s.fee_cap_key().unwrap(), 10_000u32))
            .collect(),
    );
    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_keepalive_mock(chain, Arc::clone(&shared)).await;

    let header_req = HydrationRequest {
        config: HydrationConfig {
            tick_mode: TickHydrationMode::HeaderOnly,
            ..HydrationConfig::new(chain)
        },
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let tier1 = hydrate_pool_snapshot_with(&client, &hdr, &header_req)
        .await
        .unwrap();
    assert!(
        tier1.rejected_pools.is_empty(),
        "{:?}",
        tier1.rejected_pools
    );
    let mut snapshot = (*tier1.snapshot).clone();
    let candidate_ids: Vec<_> = snapshot.uni_v3.pool_ids.clone();

    shared.write().rtt = rtt;
    shared.read().reset_counters();
    let cache = LazyPageCache::default();
    let t0 = Instant::now();
    let report = Box::pin(hydrate_candidate_pages(
        &client,
        &hdr,
        &mut snapshot,
        &candidate_ids,
        &cache,
        half_words,
        0,
    ))
    .await
    .unwrap();
    let wall_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    assert_eq!(
        report.hydrated_clmm_pools,
        num_clmm + num_ekubo,
        "every candidate CLMM + Ekubo pool must hydrate"
    );

    // Every hydrated pool tick page must be strictly sorted ascending.
    for row in 0..snapshot.uni_v3.pool_ids.len() {
        let range = snapshot.uni_v3.tick_page_range[row];
        let (ticks, _) = snapshot.uni_v3.ticks.page(range).unwrap();
        assert!(
            ticks.windows(2).all(|w| w[0] < w[1]),
            "row {row} ticks not strictly ascending"
        );
    }

    let rkyv_bytes = snapshot.to_rkyv_bytes().unwrap();
    let digest = blake3::hash(rkyv_bytes.as_slice()).to_hex().to_string();
    let state = shared.read();
    BenchMetrics {
        wall_ms,
        http_multicalls: state.http_multicalls.load(Ordering::SeqCst),
        abi_subcalls: state.abi_subcalls.load(Ordering::SeqCst),
        max_tick_lens_batch_size: state.max_tick_lens_batch_size.load(Ordering::SeqCst),
        tick_lens_subcalls: state.tick_lens_subcalls.load(Ordering::SeqCst),
        tick_bitmap_subcalls: state.tick_bitmap_subcalls.load(Ordering::SeqCst),
        ticks_subcalls: state.ticks_subcalls.load(Ordering::SeqCst),
        blake3_hex: digest,
        total_ticks: snapshot.uni_v3.ticks.tick_idx.len(),
    }
}

async fn run_full_hydrate_bench(
    chain: Chain,
    rtt: Duration,
    mode: TickLensMode,
    num_clmm: usize,
    half_words: u16,
    ticks_per_word: usize,
    num_ekubo: usize,
) -> BenchMetrics {
    let hdr = make_header(chain, 26_514_793, b"bench-full-v1");
    let mut rpc = MockRpcState::new(chain, Duration::ZERO, mode);
    rpc.blocks.insert(hdr.block_number, hdr);

    let half_i16 = i16::try_from(half_words).unwrap();
    let mut seeds = Vec::with_capacity(num_clmm + num_ekubo);
    for i in 0..num_clmm {
        let addr = rpc.add_dense_pool(i, 10, half_i16, ticks_per_word, MockPoolFlavor::UniV3);
        seeds.push(PoolSeed::UniV3 {
            address: addr,
            token0: ETH_WETH,
            token1: ETH_USDC,
            fee_ppm: 500,
            tick_spacing: 10,
            tick_window_words: half_words,
            expected_codehash: None,
        });
    }
    for e in 0..num_ekubo {
        let core = Address::with_last_byte(u8::try_from(0x80 + e).unwrap());
        seeds.push(add_mock_ekubo_pool(
            &mut rpc,
            hdr.block_hash,
            core,
            [ETH_WETH, ETH_USDC],
            u64::try_from(e + 1).unwrap(),
            100,
            4,
        ));
    }

    let tokens = default_tokens();
    let fee_caps = fee_caps_from_keys(
        &seeds
            .iter()
            .map(|s| (s.fee_cap_key().unwrap(), 10_000u32))
            .collect(),
    );
    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_keepalive_mock(chain, Arc::clone(&shared)).await;

    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    let warmup_req = HydrationRequest {
        config: HydrationConfig {
            tick_mode: TickHydrationMode::HeaderOnly,
            ..HydrationConfig::new(chain)
        },
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let _ = hydrate_pool_snapshot_with_store(&client, &hdr, &warmup_req, Some(&store), None)
        .await
        .unwrap();

    shared.write().rtt = rtt;
    shared.read().reset_counters();
    let req = HydrationRequest {
        config: HydrationConfig {
            tick_mode: TickHydrationMode::HydrateActiveWindow,
            ..HydrationConfig::new(chain)
        },
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let t0 = Instant::now();
    let report = hydrate_pool_snapshot_with_store(&client, &hdr, &req, Some(&store), None)
        .await
        .unwrap();
    let wall_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    assert!(
        report.rejected_pools.is_empty(),
        "{:?}",
        report.rejected_pools
    );

    let rkyv_bytes = report.snapshot.to_rkyv_bytes().unwrap();
    let digest = blake3::hash(rkyv_bytes.as_slice()).to_hex().to_string();
    let state = shared.read();
    BenchMetrics {
        wall_ms,
        http_multicalls: state.http_multicalls.load(Ordering::SeqCst),
        abi_subcalls: state.abi_subcalls.load(Ordering::SeqCst),
        max_tick_lens_batch_size: state.max_tick_lens_batch_size.load(Ordering::SeqCst),
        tick_lens_subcalls: state.tick_lens_subcalls.load(Ordering::SeqCst),
        tick_bitmap_subcalls: state.tick_bitmap_subcalls.load(Ordering::SeqCst),
        ticks_subcalls: state.ticks_subcalls.load(Ordering::SeqCst),
        blake3_hex: digest,
        total_ticks: report.snapshot.uni_v3.ticks.tick_idx.len(),
    }
}

async fn run_bancor_refresh_bench(rtt: Duration) -> (f64, usize, String) {
    let chain = Chain::EthereumMainnet;
    let hdr1 = make_header(chain, 26_514_793, b"bancor-refresh-b1");
    let hdr2 = SnapshotHeader {
        block_number: hdr1.block_number + 1,
        block_hash: keccak256(b"bancor-refresh-b2"),
        parent_hash: hdr1.block_hash,
        timestamp: hdr1.timestamp + 12,
        ..hdr1
    };
    let mut rpc = MockRpcState::new(chain, Duration::ZERO, TickLensMode::Enabled);
    rpc.blocks.insert(hdr1.block_number, hdr1);
    rpc.blocks.insert(hdr2.block_number, hdr2);

    let collection = Address::with_last_byte(0xBB);
    let kyber_pool = Address::with_last_byte(0xCC);
    rpc.set_default_code(BANCOR_NETWORK_ETH);
    rpc.set_default_code(collection);
    rpc.set_default_code(kyber_pool);

    for (bh, base_liq, bnt_liq, kr0, kr1) in [
        (
            hdr1.block_hash,
            10_000_000_000_000_000_000u128,
            20_000_000_000_000_000_000u128,
            5_000_000_000_000_000_000u128,
            15_000_000_000u128,
        ),
        (
            hdr2.block_hash,
            11_000_000_000_000_000_000u128,
            19_000_000_000_000_000_000u128,
            5_500_000_000_000_000_000u128,
            14_500_000_000u128,
        ),
    ] {
        rpc.calls.insert(
            (
                bh,
                BANCOR_NETWORK_ETH,
                shifted_cp_ext::collectionByPoolCall { pool: ETH_WETH }.abi_encode(),
            ),
            shifted_cp_ext::collectionByPoolCall::abi_encode_returns(&collection),
        );
        rpc.calls.insert(
            (
                bh,
                collection,
                shifted_cp_ext::poolLiquidityCall { pool: ETH_WETH }.abi_encode(),
            ),
            shifted_cp_ext::poolLiquidityCall::abi_encode_returns(
                &shifted_cp_ext::poolLiquidityReturn {
                    bntTradingLiquidity: bnt_liq,
                    baseTokenTradingLiquidity: base_liq,
                    stakedBalance: U256::from(base_liq),
                },
            ),
        );
        rpc.calls.insert(
            (
                bh,
                collection,
                shifted_cp_ext::tradingFeePPMCall { pool: ETH_WETH }.abi_encode(),
            ),
            shifted_cp_ext::tradingFeePPMCall::abi_encode_returns(&2_000u32),
        );
        rpc.calls.insert(
            (
                bh,
                collection,
                shifted_cp_ext::tradingEnabledCall { pool: ETH_WETH }.abi_encode(),
            ),
            shifted_cp_ext::tradingEnabledCall::abi_encode_returns(&true),
        );
        rpc.calls.insert(
            (
                bh,
                kyber_pool,
                shifted_cp_ext::getTradeInfoCall {}.abi_encode(),
            ),
            shifted_cp_ext::getTradeInfoCall::abi_encode_returns(
                &shifted_cp_ext::getTradeInfoReturn {
                    reserve0: Uint::<112, 2>::from(kr0),
                    reserve1: Uint::<112, 2>::from(kr1),
                    _vReserve0: Uint::<112, 2>::from(kr0 * 2),
                    _vReserve1: Uint::<112, 2>::from(kr1 * 2),
                    feeInPrecision: U256::from(3_000_000_000_000_000u64),
                },
            ),
        );
    }

    let seeds = [
        PoolSeed::ShiftedCp {
            address: BANCOR_NETWORK_ETH,
            token0: ETH_WETH,
            token1: ETH_BNT,
            flavor: ShiftedFlavor::BancorV3,
            fee_ppm_01: 2_000,
            fee_ppm_10: 2_000,
            expected_codehash: None,
        },
        PoolSeed::ShiftedCp {
            address: kyber_pool,
            token0: ETH_WETH,
            token1: ETH_USDC,
            flavor: ShiftedFlavor::KyberDmm,
            fee_ppm_01: 3_000,
            fee_ppm_10: 3_000,
            expected_codehash: None,
        },
    ];
    let tokens = default_tokens();
    let fee_caps = fee_caps_from_keys(
        &seeds
            .iter()
            .map(|s| (s.fee_cap_key().unwrap(), 10_000u32))
            .collect(),
    );
    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_keepalive_mock(chain, Arc::clone(&shared)).await;

    let req = HydrationRequest {
        config: HydrationConfig::new(chain),
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let baseline = Box::pin(hydrate_pool_snapshot_with(&client, &hdr1, &req))
        .await
        .unwrap();
    assert_eq!(
        baseline.hydrated_pools, 2,
        "Bancor + Kyber baseline must hydrate both pools"
    );

    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    store
        .publish_snapshot(chain, (*baseline.snapshot).clone())
        .unwrap();

    shared.write().rtt = rtt;
    shared.read().reset_counters();
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let t0 = Instant::now();
    let sync = Box::pin(engine.sync_to_block(chain, hdr2.block_number))
        .await
        .unwrap();
    let wall_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    let updated = sync.snapshot;
    assert_eq!(
        updated.shifted_cp.real_r0.len(),
        2,
        "both ShiftedCp rows must persist after refresh"
    );
    assert_eq!(
        updated.shifted_cp.real_r0[0].to_u256(),
        U256::from(11_000_000_000_000_000_000u128),
        "Bancor V3 base liquidity must update to block 2"
    );
    assert_eq!(
        updated.shifted_cp.real_r0[1].to_u256(),
        U256::from(5_500_000_000_000_000_000u128),
        "Kyber DMM reserve0 must update to block 2"
    );
    let rkyv_bytes = updated.to_rkyv_bytes().unwrap();
    let digest = blake3::hash(rkyv_bytes.as_slice()).to_hex().to_string();
    let mcs = shared.read().http_multicalls.load(Ordering::SeqCst);
    (wall_ms, mcs, digest)
}

// ============================================================================
// Permanent Correctness, Parity, Fallback & Concurrency Tests
// ============================================================================

#[tokio::test]
async fn tick_lens_matches_two_pass_bitmap_ticks_bit_for_bit_on_eth_and_base() {
    for chain in [Chain::EthereumMainnet, Chain::Base] {
        // 1. Full snapshot hydration (`hydrate_clmm_tick_pages`): TickLens vs 2-pass fallback.
        let full_tl =
            run_full_hydrate_bench(chain, Duration::ZERO, TickLensMode::Enabled, 3, 2, 32, 0).await;
        let full_fb =
            run_full_hydrate_bench(chain, Duration::ZERO, TickLensMode::Disabled, 3, 2, 32, 0)
                .await;
        assert_eq!(full_tl.total_ticks, 3 * 5 * 32);
        assert_eq!(
            full_tl.blake3_hex, full_fb.blake3_hex,
            "{chain:?} full hydration TickLens must produce 0-bit diff vs 2-pass tickBitmap+ticks"
        );
        assert_eq!(full_tl.tick_lens_subcalls, 15);
        assert_eq!(full_tl.tick_bitmap_subcalls, 0);
        assert_eq!(full_tl.ticks_subcalls, 0);
        assert_eq!(full_fb.tick_bitmap_subcalls, 15);
        assert_eq!(full_fb.ticks_subcalls, 3 * 5 * 32);

        // 2. Tier-2 candidate hydration (`hydrate_candidate_pages`): TickLens vs 2-pass fallback.
        let cand_tl =
            run_candidate_pages_bench(chain, Duration::ZERO, TickLensMode::Enabled, 3, 2, 32, 0)
                .await;
        let cand_fb =
            run_candidate_pages_bench(chain, Duration::ZERO, TickLensMode::Disabled, 3, 2, 32, 0)
                .await;
        assert_eq!(cand_tl.total_ticks, 3 * 5 * 32);
        assert_eq!(
            cand_tl.blake3_hex, cand_fb.blake3_hex,
            "{chain:?} candidate page TickLens must produce 0-bit diff vs 2-pass tickBitmap+ticks"
        );
        assert_eq!(cand_tl.http_multicalls, 1);
        assert_eq!(cand_tl.tick_lens_subcalls, 15);
        assert_eq!(cand_tl.tick_bitmap_subcalls, 0);
        assert_eq!(cand_tl.ticks_subcalls, 0);
    }
}

#[tokio::test]
async fn tick_lens_graceful_fallback_handles_partial_revert_empty_eoa_and_malformed_ticks() {
    let reference = run_candidate_pages_bench(
        Chain::EthereumMainnet,
        Duration::ZERO,
        TickLensMode::Disabled,
        2,
        2,
        24,
        0,
    )
    .await;

    // 1. Partial revert: every 3rd word reverts -> ONLY reverted words fall back to tickBitmap+ticks!
    let partial = run_candidate_pages_bench(
        Chain::EthereumMainnet,
        Duration::ZERO,
        TickLensMode::PartialRevertEvery(3),
        2,
        2,
        24,
        0,
    )
    .await;
    assert_eq!(partial.blake3_hex, reference.blake3_hex);
    assert_eq!(partial.tick_lens_subcalls, 10);
    assert_eq!(partial.tick_bitmap_subcalls, 4); // indices 0, 3, 6, 9
    assert_eq!(partial.ticks_subcalls, 4 * 24);

    // 2. Undeployed EOA TickLens (success=true, 0-byte returnData) -> seamless full fallback!
    let eoa = run_candidate_pages_bench(
        Chain::EthereumMainnet,
        Duration::ZERO,
        TickLensMode::EmptyCodeEoa,
        2,
        2,
        24,
        0,
    )
    .await;
    assert_eq!(eoa.blake3_hex, reference.blake3_hex);
    assert_eq!(eoa.tick_bitmap_subcalls, 10);
    assert_eq!(eoa.ticks_subcalls, 10 * 24);

    // 3. Malformed out-of-word tick on word 0 -> rejected by validator and healed via fallback!
    let malformed = run_candidate_pages_bench(
        Chain::EthereumMainnet,
        Duration::ZERO,
        TickLensMode::MalformedTickOnWord(0),
        2,
        2,
        24,
        0,
    )
    .await;
    assert_eq!(malformed.blake3_hex, reference.blake3_hex);
    assert_eq!(malformed.tick_bitmap_subcalls, 2); // word 0 on both pools
    assert_eq!(malformed.ticks_subcalls, 2 * 24);
}

#[tokio::test]
async fn tick_lens_respects_conservative_gas_chunk_limit_and_skips_aerocl_slipstream() {
    // 1. 10 pools x 9 words = 90 TickLens words -> must chunk conservatively (<= 36 words/Multicall3).
    let chunked = run_candidate_pages_bench(
        Chain::EthereumMainnet,
        Duration::ZERO,
        TickLensMode::Enabled,
        10,
        4,
        16,
        0,
    )
    .await;
    assert_eq!(chunked.tick_lens_subcalls, 90);
    assert_eq!(chunked.http_multicalls, 3); // 36 + 36 + 18
    assert!(
        chunked.max_tick_lens_batch_size <= 36,
        "TickLens Multicall3 batch exceeded 36-word conservative cap: {}",
        chunked.max_tick_lens_batch_size
    );

    // 2. AeroCl Slipstream pool bypasses UniV3 TickLens completely (0 TickLens calls!).
    let chain = Chain::Base;
    let hdr = make_header(chain, 75_235_133, b"aerocl-bypass");
    let mut rpc = MockRpcState::new(chain, Duration::ZERO, TickLensMode::Enabled);
    rpc.blocks.insert(hdr.block_number, hdr);
    let aero_addr = rpc.add_dense_pool(0, 100, 1, 8, MockPoolFlavor::AeroCl);
    let seeds = [PoolSeed::AeroCl {
        address: aero_addr,
        token0: ETH_WETH,
        token1: ETH_USDC,
        fee_ppm: 500,
        tick_spacing: 100,
        tick_window_words: 1,
        expected_codehash: None,
    }];
    let tokens = default_tokens();
    let fee_caps = fee_caps_from_keys(
        &seeds
            .iter()
            .map(|s| (s.fee_cap_key().unwrap(), 10_000u32))
            .collect(),
    );
    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_keepalive_mock(chain, Arc::clone(&shared)).await;
    let req = HydrationRequest {
        config: HydrationConfig::new(chain),
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let report = hydrate_pool_snapshot_with(&client, &hdr, &req)
        .await
        .unwrap();
    assert!(
        report.rejected_pools.is_empty(),
        "{:?}",
        report.rejected_pools
    );
    assert_eq!(report.snapshot.aero_cl.ticks.tick_idx.len(), 3 * 8);
    assert_eq!(
        shared.read().tick_lens_subcalls.load(Ordering::SeqCst),
        0,
        "AeroCl Slipstream pools must bypass UniV3 TickLens directly"
    );
    assert_eq!(shared.read().tick_bitmap_subcalls.load(Ordering::SeqCst), 3);
    assert_eq!(shared.read().ticks_subcalls.load(Ordering::SeqCst), 24);
}

#[tokio::test]
async fn parallel_ekubo_and_bancor_refresh_preserve_exact_parity() {
    // 1. Mixed UniV3 + Ekubo parity across both TickLens and fallback modes.
    let mixed_tl = run_full_hydrate_bench(
        Chain::EthereumMainnet,
        Duration::ZERO,
        TickLensMode::Enabled,
        2,
        2,
        16,
        2,
    )
    .await;
    let mixed_fb = run_full_hydrate_bench(
        Chain::EthereumMainnet,
        Duration::ZERO,
        TickLensMode::Disabled,
        2,
        2,
        16,
        2,
    )
    .await;
    assert_eq!(mixed_tl.total_ticks, 2 * 5 * 16 + 2 * 2);
    assert_eq!(mixed_tl.blake3_hex, mixed_fb.blake3_hex);

    // 2. Mixed Tier-2 candidate pages parity (UniV3 + Ekubo).
    let cand_mixed_tl = run_candidate_pages_bench(
        Chain::EthereumMainnet,
        Duration::ZERO,
        TickLensMode::Enabled,
        2,
        2,
        16,
        2,
    )
    .await;
    let cand_mixed_fb = run_candidate_pages_bench(
        Chain::EthereumMainnet,
        Duration::ZERO,
        TickLensMode::Disabled,
        2,
        2,
        16,
        2,
    )
    .await;
    assert_eq!(cand_mixed_tl.total_ticks, 2 * 5 * 16 + 2 * 2);
    assert_eq!(cand_mixed_tl.blake3_hex, cand_mixed_fb.blake3_hex);

    // 3. Bancor + Kyber parallel extended refresh produces deterministic state.
    // Warm Bancor collection hint collapses Bancor refresh from 2 multicalls to 1 (2 total with Kyber).
    let (_ms1, mcs1, hash1) = run_bancor_refresh_bench(Duration::ZERO).await;
    let (_ms2, mcs2, hash2) = run_bancor_refresh_bench(Duration::ZERO).await;
    assert_eq!(mcs1, 2);
    assert_eq!(mcs2, 2);
    assert_eq!(hash1, hash2);
}

#[tokio::test]
async fn tick_lens_wave16_preserves_all_chunks_above_eight_batches_and_matches_two_pass_parity() {
    // 36 UniV3 pools x 9 words = 324 TickLens words -> 9 chunks of 36 (> 8 chunks!).
    // 64 UniV3 pools x 9 words = 576 TickLens words -> 16 chunks of 36 (full 16-wide wave).
    // 100 UniV3 pools x 9 words = 900 TickLens words -> 25 chunks of 36 (multi-wave: 16 + 9).
    for (clmm_pools, expected_words) in [(36usize, 324usize), (64, 576), (100, 900)] {
        let tl = run_full_hydrate_bench(
            Chain::EthereumMainnet,
            Duration::ZERO,
            TickLensMode::Enabled,
            clmm_pools,
            4,
            16,
            0,
        )
        .await;
        let fb = run_full_hydrate_bench(
            Chain::EthereumMainnet,
            Duration::ZERO,
            TickLensMode::Disabled,
            clmm_pools,
            4,
            16,
            0,
        )
        .await;
        assert_eq!(
            tl.tick_lens_subcalls, expected_words,
            "every TickLens word must execute for {clmm_pools} pools"
        );
        assert_eq!(
            tl.total_ticks,
            expected_words * 16,
            "all populated ticks must hydrate without silent wave truncation"
        );
        assert_eq!(
            tl.blake3_hex, fb.blake3_hex,
            "TickLens wave-16 snapshot for {clmm_pools} pools must match 2-pass oracle bit-for-bit"
        );
    }
}

#[tokio::test]
#[ignore = "empirical release benchmark"]
async fn bench_tick_lens_wave16_scale_release() {
    for (label, clmm_pools, rtt_ms) in [
        ("Normal 36 pools (324w = 9 chunks @ 50ms)", 36usize, 50u64),
        ("Stress 64 pools (576w = 16 chunks @ 50ms)", 64, 50),
        ("Stress 64 pools (576w = 16 chunks @ 200ms)", 64, 200),
        ("Adversarial 100 pools (900w = 25 chunks @ 50ms)", 100, 50),
    ] {
        let tl = run_candidate_pages_bench(
            Chain::EthereumMainnet,
            Duration::from_millis(rtt_ms),
            TickLensMode::Enabled,
            clmm_pools,
            4,
            32,
            0,
        )
        .await;
        let fb = run_candidate_pages_bench(
            Chain::EthereumMainnet,
            Duration::from_millis(rtt_ms),
            TickLensMode::Disabled,
            clmm_pools,
            4,
            32,
            0,
        )
        .await;
        assert_eq!(
            tl.blake3_hex, fb.blake3_hex,
            "BLAKE3 parity mismatch for {label}"
        );
        println!(
            "WAVE16 | {label:<48} | tl={:8.2} ms (mcs={:3}) | 2pass={:8.2} ms (mcs={:3}) | speedup={:5.2}x | ticks={:6} | blake3={}",
            tl.wall_ms,
            tl.http_multicalls,
            fb.wall_ms,
            fb.http_multicalls,
            fb.wall_ms / tl.wall_ms,
            tl.total_ticks,
            &tl.blake3_hex[..16],
        );
    }
}

// ============================================================================
// Empirical `--release` Benchmark Suite
// ============================================================================

#[tokio::test]
#[ignore = "empirical release benchmark"]
async fn bench_clmm_ticklens_parallel_ekubo_release() {
    let cases = [
        (
            "Normal Pure CLMM (4x5w=2,560t @ 50ms)",
            Duration::from_millis(50),
            TickLensMode::Enabled,
            4usize,
            2u16,
            128usize,
            0usize,
        ),
        (
            "Normal Mixed CLMM+Ekubo (4x5w+1E @ 50ms)",
            Duration::from_millis(50),
            TickLensMode::Enabled,
            4,
            2,
            128,
            1,
        ),
        (
            "Stress Pure CLMM (20x9w=23,040t @ 200ms)",
            Duration::from_millis(200),
            TickLensMode::Enabled,
            20,
            4,
            128,
            0,
        ),
        (
            "Stress Mixed CLMM+Ekubo (20x9w+4E @ 200ms)",
            Duration::from_millis(200),
            TickLensMode::Enabled,
            20,
            4,
            128,
            4,
        ),
        (
            "Fallback Partial Revert (4x5w every 3rd @ 50ms)",
            Duration::from_millis(50),
            TickLensMode::PartialRevertEvery(3),
            4,
            2,
            128,
            0,
        ),
        (
            "Fallback Total Revert (4x5w @ 50ms)",
            Duration::from_millis(50),
            TickLensMode::Disabled,
            4,
            2,
            128,
            0,
        ),
    ];

    println!("=== TIER-2 hydrate_candidate_pages BENCHMARKS ===");
    for (label, rtt, mode, clmm, half_w, tpw, ekubo) in cases {
        let m =
            run_candidate_pages_bench(Chain::EthereumMainnet, rtt, mode, clmm, half_w, tpw, ekubo)
                .await;
        println!(
            "CAND | {label:<48} | {:8.2} ms | mcs={:3} | sub={:5} (tl={:3}, bm={:3}, tk={:5}, max_tl={:2}) | ticks={:5} | blake3={}",
            m.wall_ms,
            m.http_multicalls,
            m.abi_subcalls,
            m.tick_lens_subcalls,
            m.tick_bitmap_subcalls,
            m.ticks_subcalls,
            m.max_tick_lens_batch_size,
            m.total_ticks,
            &m.blake3_hex[..16],
        );
    }

    println!("\n=== FULL hydrate_pool_snapshot_with_store BENCHMARKS ===");
    for (label, rtt, mode, clmm, half_w, tpw, ekubo) in cases {
        let m = run_full_hydrate_bench(Chain::EthereumMainnet, rtt, mode, clmm, half_w, tpw, ekubo)
            .await;
        println!(
            "FULL | {label:<48} | {:8.2} ms | mcs={:3} | sub={:5} (tl={:3}, bm={:3}, tk={:5}, max_tl={:2}) | ticks={:5} | blake3={}",
            m.wall_ms,
            m.http_multicalls,
            m.abi_subcalls,
            m.tick_lens_subcalls,
            m.tick_bitmap_subcalls,
            m.ticks_subcalls,
            m.max_tick_lens_batch_size,
            m.total_ticks,
            &m.blake3_hex[..16],
        );
    }

    println!("\n=== REFRESH refresh_extended_pools (Bancor + Kyber) BENCHMARKS ===");
    for rtt_ms in [50u64, 200u64] {
        let (wall_ms, mcs, blake3_hex) =
            run_bancor_refresh_bench(Duration::from_millis(rtt_ms)).await;
        println!(
            "REFR | Bancor+Kyber refresh @ {rtt_ms:>3}ms RTT               | {wall_ms:8.2} ms | mcs={mcs:3} | blake3={}",
            &blake3_hex[..16],
        );
    }
}
