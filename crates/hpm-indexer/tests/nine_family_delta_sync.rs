//! Multi-family (all 9 `PoolKindTag` families) `DeltaSyncEngine` + factory-creation + reorg
//! rollback integration tests.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::large_futures,
    clippy::missing_assert_message,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::indexing_slicing,
    reason = "integration test harness constructing deterministic 9-family mock-RPC state"
)]

mod support;

use std::collections::BTreeMap;
use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, I256, U256, address, keccak256};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use hpm_domain::Chain;
use hpm_indexer::abi_ext::{
    balancer_ext, curve_ng_ext, pancake_v3_ext, pendle_ext, ramses_v3_ext, slipstream_ext,
    solidly_v2_ext, univ2_ext, univ3_ext,
};
use hpm_indexer::{
    BalancerVaultBinding, DeltaSyncConfig, DeltaSyncEngine, HubTokenClass, HydrationConfig,
    HydrationStrictness, IndexerStore, NonLogRefreshMode, PoolFeeCapKey, PoolSeed,
    TickHydrationMode, TokenSeed, WatchedFactory, compute_univ4_pool_id, delta_sync_topic0s,
    factory_creation_topic0s, hydrate_pool_snapshot_with_fee_cap_keys,
};
use hpm_pool_state::{
    AddressBytes, CustodyKind, HookPolicy, PoolKindTag, SolidlyCurveKind, TokenFlags, UniV4PoolKey,
    VaultPauseState,
};
use hpm_protocols::abi::{
    erc20 as erc20_abi, erc4626 as erc4626_abi, pendle as pendle_abi, solidly_cl as solidly_cl_abi,
    solidly_v2 as solidly_v2_abi, tier2 as tier2_abi, uniswap_v2 as uni_v2_abi,
    uniswap_v3 as uni_v3_abi, uniswap_v4 as uni_v4_abi,
};
use hpm_rpc::multicall::{Result3, aggregate3Call};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader};
use parking_lot::RwLock;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const T0: Address = address!("1111111111111111111111111111111111111111");
const T1: Address = address!("2222222222222222222222222222222222222222");

const P_V2: Address = address!("9100000000000000000000000000000000000001");
const P_AERO_V2: Address = address!("9200000000000000000000000000000000000002");
const P_V3: Address = address!("9300000000000000000000000000000000000003");
const P_AERO_CL: Address = address!("9400000000000000000000000000000000000004");
const P_V4_MGR: Address = address!("9500000000000000000000000000000000000005");
const P_V4_VIEW: Address = address!("9600000000000000000000000000000000000006");
const P_CURVE: Address = address!("9700000000000000000000000000000000000007");
const P_BAL: Address = address!("9800000000000000000000000000000000000008");
const P_BAL_VAULT: Address = address!("9900000000000000000000000000000000000009");
const P_PENDLE: Address = address!("9A0000000000000000000000000000000000000A");
const P_PENDLE_ROUTER: Address = address!("9B0000000000000000000000000000000000000B");
const P_VAULT: Address = address!("9C0000000000000000000000000000000000000C");

const FACTORY_V2: Address = address!("02a84c1b3BBD7401a5f7fa98a384EBC70bB5749E");
const FACTORY_V3: Address = address!("F200000000000000000000000000000000000002");
const FACTORY_PENDLE: Address = address!("F300000000000000000000000000000000000003");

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
struct MockRpc {
    blocks_by_num: BTreeMap<u64, MockBlock>,
    blocks_by_hash: BTreeMap<B256, MockBlock>,
    code: BTreeMap<Address, Vec<u8>>,
    calls: BTreeMap<(B256, Address, Vec<u8>), Vec<u8>>,
    logs: Vec<MockLog>,
}

impl MockRpc {
    fn put_block(&mut self, b: MockBlock) {
        self.blocks_by_num.insert(b.number, b.clone());
        self.blocks_by_hash.insert(b.hash, b);
    }

    fn set_code(&mut self, addr: Address) {
        self.code
            .insert(addr, vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00]);
    }

    fn answer(&mut self, block_hash: B256, target: Address, calldata: Vec<u8>, ret: Vec<u8>) {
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
                let input_str = params
                    .first()?
                    .get("input")
                    .or_else(|| params.first()?.get("data"))?
                    .as_str()?;
                let input: AlloyBytes = input_str.parse().ok()?;
                let blk_hash = parse_block_hash_param(params.get(1), self)?;
                let calls = aggregate3Call::abi_decode(&input).ok()?.calls;
                let results: Vec<Result3> = calls
                    .into_iter()
                    .map(|c| {
                        let key = (blk_hash, c.target, c.callData.to_vec());
                        self.calls.get(&key).map_or(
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
                let addrs: Vec<Address> = flt
                    .get("address")
                    .and_then(Value::as_array)
                    .map_or_default(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                            .collect()
                    });
                let topic0s: Vec<B256> = flt
                    .get("topics")
                    .and_then(Value::as_array)
                    .and_then(|t| t.first())
                    .and_then(Value::as_array)
                    .map_or_default(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                            .collect()
                    });
                let mut out = Vec::new();
                for l in &self.logs {
                    if l.block_number < from_b || l.block_number > to_b {
                        continue;
                    }
                    // Serve only logs on the current canonical chain hash for `block_number`
                    let Some(canon) = self.blocks_by_num.get(&l.block_number) else {
                        continue;
                    };
                    if canon.hash != l.block_hash {
                        continue;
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
                        "transactionHash": format!("{:#x}", B256::repeat_byte(0xAA)),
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

fn parse_block_hash_param(param: Option<&Value>, rpc: &MockRpc) -> Option<B256> {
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
        "timestamp": format!("{:#x}", b.timestamp),
        "baseFeePerGas": "0x3b9aca00",
        "nonce": "0x0000000000000000",
        "sha3Uncles": format!("{:#x}", B256::ZERO),
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionsRoot": format!("{:#x}", B256::ZERO),
        "receiptsRoot": format!("{:#x}", B256::ZERO),
        "miner": format!("{:#x}", Address::ZERO),
        "mixHash": format!("{:#x}", B256::ZERO),
        "difficulty": "0x0",
        "extraData": "0x",
        "gasLimit": "0x1c9c380",
        "gasUsed": "0x0",
        "transactions": []
    })
}

fn respond_jsonrpc_item(rpc: &MockRpc, call: &Value) -> Value {
    let id = call.get("id").cloned().unwrap_or_else(|| json!(1));
    let Some(method) = call.get("method").and_then(Value::as_str) else {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32600, "message": "invalid request" }
        });
    };
    let params = call
        .get("params")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    rpc.respond(method, params).map_or_else(
        || json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": method } }),
        |result| json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    )
}

async fn serve_mock(rpc: Arc<RwLock<MockRpc>>) -> ErpcClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let rpc = Arc::clone(&rpc);
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                let mut req = Vec::with_capacity(4096);
                let mut buf = [0u8; 8192];
                loop {
                    let (body_start, body_end) = loop {
                        if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head_end = pos.saturating_add(4);
                            let head = std::str::from_utf8(&req[..pos]).unwrap_or_default();
                            let len: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            let total = head_end.saturating_add(len);
                            if req.len() >= total {
                                break (head_end, total);
                            }
                        }
                        let Ok(read) = stream.read(&mut buf).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        req.extend_from_slice(&buf[..read]);
                    };
                    let Ok(call) = serde_json::from_slice::<Value>(&req[body_start..body_end])
                    else {
                        return;
                    };
                    req.drain(..body_end);
                    let reply = {
                        let guard = rpc.read();
                        match &call {
                            Value::Array(items) => Value::Array(
                                items
                                    .iter()
                                    .map(|item| respond_jsonrpc_item(&guard, item))
                                    .collect(),
                            ),
                            _ => respond_jsonrpc_item(&guard, &call),
                        }
                        .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{reply}",
                        reply.len()
                    );
                    if stream.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let url = url::Url::parse(&format!(
        "http://127.0.0.1:{port}/main/evm/{}",
        Chain::Base.chain_id().0
    ))
    .unwrap();
    let cfg = ErpcConfig::from_endpoints(
        BTreeMap::from([(Chain::Base, url)]),
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::RequireErpcChainPath,
    )
    .unwrap();
    ErpcClient::new(cfg).unwrap()
}

fn seed_block_state(
    rpc: &mut MockRpc,
    block_hash: B256,
    v4_id: B256,
    curve_bal0: u64,
    bal_raw0: u64,
    pendle_pt: i128,
    vault_assets: u128,
    expiry: u64,
) {
    let wad = U256::from(1_000_000_000_000_000_000u128);
    // UniV2
    rpc.answer(
        block_hash,
        P_V2,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        (
            U256::from(10_000_000u64),
            U256::from(10_000_000u64),
            U256::from(1u64),
        )
            .abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_V2,
        univ2_ext::token0Call {}.abi_encode(),
        T0.abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_V2,
        univ2_ext::token1Call {}.abi_encode(),
        T1.abi_encode(),
    );

    // AeroV2
    rpc.answer(
        block_hash,
        P_AERO_V2,
        solidly_v2_abi::getReservesCall {}.abi_encode(),
        (
            U256::from(5_000_000u64),
            U256::from(5_000_000u64),
            U256::from(1u64),
        )
            .abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_AERO_V2,
        solidly_v2_ext::POOL_TYPECall {}.abi_encode(),
        B256::right_padding_from(b"V2_STABLE").abi_encode(),
    );

    // UniV3
    let sqrt1 = U256::from(1u128 << 96);
    rpc.answer(
        block_hash,
        P_V3,
        uni_v3_abi::slot0Call {}.abi_encode(),
        (
            sqrt1,
            I256::ZERO,
            U256::ZERO,
            U256::from(1u64),
            U256::from(1u64),
            U256::ZERO,
            true,
        )
            .abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_V3,
        univ3_ext::liquidityCall {}.abi_encode(),
        1_000_000u128.abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_V3,
        univ3_ext::feeCall {}.abi_encode(),
        U256::from(500u32).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_V3,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        I256::try_from(10i32).unwrap().abi_encode(),
    );

    // AeroCL
    rpc.answer(
        block_hash,
        P_AERO_CL,
        slipstream_ext::slot0Call {}.abi_encode(),
        (
            sqrt1,
            I256::ZERO,
            U256::ZERO,
            U256::from(1u64),
            U256::from(1u64),
            true,
        )
            .abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_AERO_CL,
        univ3_ext::liquidityCall {}.abi_encode(),
        2_000_000u128.abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_AERO_CL,
        univ3_ext::feeCall {}.abi_encode(),
        U256::from(400u32).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_AERO_CL,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        I256::try_from(50i32).unwrap().abi_encode(),
    );

    // UniV4
    rpc.answer(
        block_hash,
        P_V4_VIEW,
        uni_v4_abi::getSlot0Call { poolId: v4_id }.abi_encode(),
        (sqrt1, I256::ZERO, U256::ZERO, U256::from(3_000u32)).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_V4_VIEW,
        uni_v4_abi::getLiquidityCall { poolId: v4_id }.abi_encode(),
        3_000_000u128.abi_encode(),
    );

    // CurveNg
    rpc.answer(
        block_hash,
        P_CURVE,
        curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
        U256::from(curve_bal0).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_CURVE,
        curve_ng_ext::balancesCall {
            i: U256::from(1u64),
        }
        .abi_encode(),
        U256::from(5_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_CURVE,
        curve_ng_ext::stored_ratesCall {}.abi_encode(),
        vec![wad, wad].abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_CURVE,
        curve_ng_ext::initial_ACall {}.abi_encode(),
        U256::from(200u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_CURVE,
        curve_ng_ext::future_ACall {}.abi_encode(),
        U256::from(200u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_CURVE,
        curve_ng_ext::initial_A_timeCall {}.abi_encode(),
        U256::from(1_700_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_CURVE,
        curve_ng_ext::future_A_timeCall {}.abi_encode(),
        U256::from(1_700_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_CURVE,
        curve_ng_ext::feeCall {}.abi_encode(),
        U256::from(4_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_CURVE,
        curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
        U256::from(20_000_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_CURVE,
        curve_ng_ext::admin_feeCall {}.abi_encode(),
        U256::from(5_000_000_000u64).abi_encode(),
    );

    // Balancer V3
    let half = U256::from(500_000_000_000_000_000u128);
    rpc.answer(
        block_hash,
        P_BAL_VAULT,
        balancer_ext::getHooksConfigCall { pool: P_BAL }.abi_encode(),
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
    rpc.answer(
        block_hash,
        P_BAL_VAULT,
        balancer_ext::getPoolTokenInfoCall { pool: P_BAL }.abi_encode(),
        balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
            &balancer_ext::getPoolTokenInfoReturn {
                tokens: vec![T0, T1],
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
                balancesRaw: vec![U256::from(bal_raw0), U256::from(1_000_000u64)],
                lastBalancesLiveScaled18: vec![wad, wad],
            },
        ),
    );
    rpc.answer(
        block_hash,
        P_BAL,
        balancer_ext::getNormalizedWeightsCall {}.abi_encode(),
        vec![half, half].abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_BAL_VAULT,
        balancer_ext::getPoolTokenRatesCall { pool: P_BAL }.abi_encode(),
        balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
            &balancer_ext::getPoolTokenRatesReturn {
                decimalScalingFactors: vec![U256::from(1u64), U256::from(1_000_000_000_000u64)],
                tokenRates: vec![wad, wad],
            },
        ),
    );
    rpc.answer(
        block_hash,
        P_BAL_VAULT,
        balancer_ext::getStaticSwapFeePercentageCall { pool: P_BAL }.abi_encode(),
        U256::from(3_000_000_000_000_000u64).abi_encode(),
    );

    // Pendle
    let state = pendle_ext::MarketState {
        totalPt: I256::try_from(pendle_pt).unwrap(),
        totalSy: I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
        totalLp: I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
        treasury: Address::repeat_byte(0xFE),
        scalarRoot: I256::try_from(50_000_000_000_000_000_000_i128).unwrap(),
        expiry: U256::from(expiry),
        lnFeeRateRoot: U256::from(1_000_000_000_000_000u64),
        reserveFeePercent: U256::from(80u64),
        lastLnImpliedRate: U256::from(50_000_000_000_000_000u64),
    };
    rpc.answer(
        block_hash,
        P_PENDLE,
        pendle_ext::readStateCall {
            router: P_PENDLE_ROUTER,
        }
        .abi_encode(),
        pendle_ext::readStateCall::abi_encode_returns(&state),
    );
    rpc.answer(
        block_hash,
        T0,
        pendle_abi::exchangeRateCall {}.abi_encode(),
        wad.abi_encode(),
    );

    for (calldata, output) in support::vault_previews(18, 6, [0, 0]) {
        rpc.answer(block_hash, P_VAULT, calldata, output);
    }
    // ERC-4626
    let assets_u256 = U256::from(vault_assets);
    rpc.answer(
        block_hash,
        P_VAULT,
        erc4626_abi::totalAssetsCall {}.abi_encode(),
        assets_u256.abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_VAULT,
        erc20_abi::totalSupplyCall {}.abi_encode(),
        wad.abi_encode(),
    );
    rpc.answer(
        block_hash,
        P_VAULT,
        erc4626_abi::maxDepositCall {
            receiver: Address::ZERO,
        }
        .abi_encode(),
        assets_u256.abi_encode(),
    );
    rpc.answer(
        block_hash,
        T0,
        erc20_abi::balanceOfCall { account: P_VAULT }.abi_encode(),
        assets_u256.abi_encode(),
    );
}

#[test]
fn delta_sync_topic0s_cover_all_nine_families_and_factory_creations() {
    let topics = delta_sync_topic0s();
    let creations = factory_creation_topic0s();
    for expected in [
        uni_v2_abi::Sync::SIGNATURE_HASH,
        solidly_v2_abi::Sync::SIGNATURE_HASH,
        uni_v3_abi::Swap::SIGNATURE_HASH,
        pancake_v3_ext::Swap::SIGNATURE_HASH,
        univ3_ext::Mint::SIGNATURE_HASH,
        ramses_v3_ext::Mint::SIGNATURE_HASH,
        univ3_ext::Burn::SIGNATURE_HASH,
        uni_v4_abi::Swap::SIGNATURE_HASH,
        uni_v4_abi::ModifyLiquidity::SIGNATURE_HASH,
        tier2_abi::TokenExchange::SIGNATURE_HASH,
        curve_ng_ext::TokenExchangeUnderlying::SIGNATURE_HASH,
        curve_ng_ext::AddLiquidity::SIGNATURE_HASH,
        curve_ng_ext::RemoveLiquidity::SIGNATURE_HASH,
        balancer_ext::Swap::SIGNATURE_HASH,
        balancer_ext::PoolBalanceChanged::SIGNATURE_HASH,
        tier2_abi::Swap::SIGNATURE_HASH,
        balancer_ext::LiquidityAdded::SIGNATURE_HASH,
        balancer_ext::LiquidityRemoved::SIGNATURE_HASH,
        pendle_abi::Swap::SIGNATURE_HASH,
        pendle_ext::Mint::SIGNATURE_HASH,
        pendle_ext::Burn::SIGNATURE_HASH,
        erc4626_abi::Deposit::SIGNATURE_HASH,
        erc4626_abi::Withdraw::SIGNATURE_HASH,
        uni_v2_abi::PairCreated::SIGNATURE_HASH,
        solidly_v2_abi::PoolCreated::SIGNATURE_HASH,
        uni_v3_abi::PoolCreated::SIGNATURE_HASH,
        solidly_cl_abi::PoolCreated::SIGNATURE_HASH,
        uni_v4_abi::Initialize::SIGNATURE_HASH,
        tier2_abi::PlainPoolDeployed::SIGNATURE_HASH,
        curve_ng_ext::MetaPoolDeployed::SIGNATURE_HASH,
        balancer_ext::PoolRegistered::SIGNATURE_HASH,
        balancer_ext::PoolInitialized::SIGNATURE_HASH,
        pendle_abi::CreateNewMarket::SIGNATURE_HASH,
    ] {
        assert!(topics.contains(&expected), "missing topic0 {expected:#x}");
    }
    assert!(creations.contains(&balancer_ext::LOG_NEW_POOL::SIGNATURE_HASH));
}

#[tokio::test]
async fn nine_family_delta_sync_with_factory_creations_and_reorg_rollback() {
    nine_family_creations_and_reorg(NonLogRefreshMode::EveryBlock).await;
}

#[tokio::test]
async fn nine_family_creations_and_reorg_when_refreshing_only_published_blocks() {
    nine_family_creations_and_reorg(NonLogRefreshMode::PublishedBlockOnly).await;
}

async fn nine_family_creations_and_reorg(mode: NonLogRefreshMode) {
    let base_ts = 1_795_000_000u64;
    let expiry = base_ts + 86_400;
    let v4_key = UniV4PoolKey {
        currency0: AddressBytes::from(T0),
        currency1: AddressBytes::from(T1),
        fee: 3_000,
        tick_spacing: 60,
        hooks: AddressBytes::from(Address::ZERO),
    };
    let v4_id = compute_univ4_pool_id(&v4_key).unwrap();

    let h1000 = keccak256(b"blk-1000");
    let h1001_a = keccak256(b"blk-1001-fork-a");
    let h1001_b = keccak256(b"blk-1001-fork-b");

    let mut rpc = MockRpc::default();
    for addr in [
        P_V2, P_AERO_V2, P_V3, P_AERO_CL, P_V4_MGR, P_V4_VIEW, P_CURVE, P_BAL, P_PENDLE, P_VAULT,
    ] {
        rpc.set_code(addr);
    }
    rpc.put_block(MockBlock {
        number: 1000,
        hash: h1000,
        parent_hash: B256::repeat_byte(0x09),
        timestamp: base_ts,
    });
    rpc.put_block(MockBlock {
        number: 1001,
        hash: h1001_a,
        parent_hash: h1000,
        timestamp: base_ts + 2,
    });

    // Baseline block 1000 state across all 9 families
    let one_e18 = 1_000_000_000_000_000_000u128;
    seed_block_state(
        &mut rpc,
        h1000,
        v4_id,
        5_000_000,
        1_000_000,
        1_000_000_000_000_000_000,
        one_e18,
        expiry,
    );

    // Fork A block 1001: mutate CurveNg, Balancer, Pendle, ERC-4626 via pinned state,
    // AND emit logs for UniV2, AeroV2, UniV3, AeroCL, UniV4, CurveNg, Balancer, Pendle, ERC-4626,
    // PLUS 3 factory creation events (UniV2.PairCreated, UniV3.PoolCreated, Pendle.CreateNewMarket)!
    seed_block_state(
        &mut rpc,
        h1001_a,
        v4_id,
        6_500_000,
        1_800_000,
        1_250_000_000_000_000_000,
        1_100_000_000_000_000_000,
        expiry,
    );

    rpc.answer(
        h1001_a,
        P_V4_VIEW,
        uni_v4_abi::getSlot0Call { poolId: v4_id }.abi_encode(),
        (
            U256::from(1u128 << 96),
            0_i32,
            (0x320_u32 << 12) | 0x64,
            3_000_u32,
        )
            .abi_encode(),
    );
    let sqrt_a = U256::from((1u128 << 96) + 123_456);
    let new_v2_pair = address!("AAAA000000000000000000000000000000000001");
    let new_v3_pool = address!("BBBB000000000000000000000000000000000002");
    let new_pendle_mkt = address!("CCCC000000000000000000000000000000000003");
    // Seed live on-chain metadata + reserves for `new_v2_pair` at Fork A (block 1001) so
    // `DeltaSyncEngine` probes & fail-closed hydrates it directly into `PoolSnapshot` +
    // `DISCOVERED_POOL_SEEDS_TABLE`, while leaving `new_v3_pool` and `new_pendle_mkt` unseeded
    // to prove their factories NEVER advance `FACTORY_WATERMARK_TABLE` past unhydrated creations!
    rpc.set_code(new_v2_pair);
    rpc.answer(
        h1001_a,
        new_v2_pair,
        univ2_ext::token0Call {}.abi_encode(),
        T0.abi_encode(),
    );
    rpc.answer(
        h1001_a,
        new_v2_pair,
        univ2_ext::token1Call {}.abi_encode(),
        T1.abi_encode(),
    );
    rpc.answer(
        h1001_a,
        new_v2_pair,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        (
            U256::from(25_000_000u64),
            U256::from(30_000_000u64),
            U256::from(base_ts + 2),
        )
            .abi_encode(),
    );
    rpc.logs.extend([
        // UniV2 Sync
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 0,
            log_index: 0,
            address: P_V2,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: (U256::from(12_000_000u64), U256::from(8_500_000u64)).abi_encode(),
        },
        // AeroV2 Sync
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 0,
            log_index: 1,
            address: P_AERO_V2,
            topics: vec![solidly_v2_abi::Sync::SIGNATURE_HASH],
            data: (U256::from(6_200_000u64), U256::from(4_100_000u64)).abi_encode(),
        },
        // UniV3 Swap
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 0,
            log_index: 2,
            address: P_V3,
            topics: vec![
                uni_v3_abi::Swap::SIGNATURE_HASH,
                B256::left_padding_from(T0.as_slice()),
                B256::left_padding_from(T1.as_slice()),
            ],
            data: (
                I256::try_from(1_000i64).unwrap(),
                I256::try_from(-990i64).unwrap(),
                sqrt_a,
                U256::from(1_050_000u64),
                I256::try_from(12i32).unwrap(),
            )
                .abi_encode(),
        },
        // AeroCL Swap
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 0,
            log_index: 3,
            address: P_AERO_CL,
            topics: vec![
                uni_v3_abi::Swap::SIGNATURE_HASH,
                B256::left_padding_from(T0.as_slice()),
                B256::left_padding_from(T1.as_slice()),
            ],
            data: (
                I256::try_from(2_000i64).unwrap(),
                I256::try_from(-1_990i64).unwrap(),
                sqrt_a,
                U256::from(2_100_000u64),
                I256::try_from(50i32).unwrap(),
            )
                .abi_encode(),
        },
        // UniV4 Swap
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 0,
            log_index: 4,
            address: P_V4_MGR,
            topics: vec![
                uni_v4_abi::Swap::SIGNATURE_HASH,
                v4_id,
                B256::left_padding_from(T0.as_slice()),
            ],
            data: (
                I256::try_from(500i64).unwrap(),
                I256::try_from(-495i64).unwrap(),
                sqrt_a,
                U256::from(3_150_000u64),
                I256::try_from(60i32).unwrap(),
                U256::from(3_000u32),
            )
                .abi_encode(),
        },
        // CurveNg TokenExchange log (watched via 9-family PoolAddressLookup)
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 0,
            log_index: 5,
            address: P_CURVE,
            topics: vec![
                tier2_abi::TokenExchange::SIGNATURE_HASH,
                B256::left_padding_from(T0.as_slice()),
            ],
            data: (
                I256::ZERO,
                U256::from(1_500_000u64),
                I256::ONE,
                U256::from(1_499_000u64),
            )
                .abi_encode(),
        },
        // Balancer V3 Swap log (watched via vault address in PoolAddressLookup)
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 0,
            log_index: 6,
            address: P_BAL_VAULT,
            topics: vec![
                tier2_abi::Swap::SIGNATURE_HASH,
                B256::left_padding_from(P_BAL.as_slice()),
                B256::left_padding_from(T0.as_slice()),
                B256::left_padding_from(T1.as_slice()),
            ],
            data: (
                U256::from(800_000u64),
                U256::from(798_000u64),
                U256::from(3_000_000_000_000_000u64),
                U256::from(2_400u64),
            )
                .abi_encode(),
        },
        // Factory creations on Fork A!
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 1,
            log_index: 7,
            address: FACTORY_V2,
            topics: vec![
                uni_v2_abi::PairCreated::SIGNATURE_HASH,
                B256::left_padding_from(T0.as_slice()),
                B256::left_padding_from(T1.as_slice()),
            ],
            data: (new_v2_pair, U256::from(1u64)).abi_encode(),
        },
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 1,
            log_index: 8,
            address: FACTORY_V3,
            topics: vec![
                uni_v3_abi::PoolCreated::SIGNATURE_HASH,
                B256::left_padding_from(T0.as_slice()),
                B256::left_padding_from(T1.as_slice()),
                B256::from(U256::from(500u32)),
            ],
            data: (I256::try_from(10i32).unwrap(), new_v3_pool).abi_encode(),
        },
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 1,
            log_index: 9,
            address: FACTORY_PENDLE,
            topics: vec![
                pendle_abi::CreateNewMarket::SIGNATURE_HASH,
                B256::left_padding_from(new_pendle_mkt.as_slice()),
                B256::left_padding_from(T1.as_slice()),
            ],
            data: (
                I256::try_from(50_000_000_000_000_000_000_i128).unwrap(),
                I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
                U256::from(1_000_000_000_000_000u64),
            )
                .abi_encode(),
        },
    ]);

    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_mock(Arc::clone(&shared)).await;

    // 1. Hydrate all 9 families at block 1000 under FailClosed
    let tokens = vec![
        TokenSeed {
            address: T0,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: one_e18,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: T1,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: one_e18,
            hub_class: HubTokenClass::Hub,
        },
    ];
    let seeds = vec![
        PoolSeed::UniV2 {
            address: P_V2,
            token0: T0,
            token1: T1,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
        PoolSeed::AeroV2 {
            address: P_AERO_V2,
            token0: T0,
            token1: T1,
            curve_kind: SolidlyCurveKind::Volatile,
            fee_ppm: 3_000,
            expected_codehash: None,
        },
        PoolSeed::UniV3 {
            address: P_V3,
            token0: T0,
            token1: T1,
            fee_ppm: 500,
            tick_spacing: 10,
            tick_window_words: 0,
            expected_codehash: None,
        },
        PoolSeed::AeroCl {
            address: P_AERO_CL,
            token0: T0,
            token1: T1,
            fee_ppm: 400,
            tick_spacing: 50,
            tick_window_words: 0,
            expected_codehash: None,
        },
        PoolSeed::UniV4 {
            state_view: P_V4_VIEW,
            pool_manager: P_V4_MGR,
            pool_key: v4_key,
            hook_policy: HookPolicy::Hookless,
            tick_window_words: 0,
            expected_codehash: None,
        },
        PoolSeed::CurveNg {
            address: P_CURVE,
            coins: vec![T0, T1],
            expected_codehash: None,
        },
        PoolSeed::Balancer {
            address: P_BAL,
            vault_binding: BalancerVaultBinding::V3 { vault: P_BAL_VAULT },
            tokens: vec![T0, T1],
            expected_codehash: None,
        },
        PoolSeed::Pendle {
            market: P_PENDLE,
            sy: T0,
            pt: T1,
            router: P_PENDLE_ROUTER,
            initial_anchor: 1_000_000_000_000_000_000,
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault: P_VAULT,
            asset: T0,
            share: T1,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
    ];
    let fee_caps = BTreeMap::from([
        (PoolFeeCapKey::Contract(P_V2), 3_000),
        (PoolFeeCapKey::Contract(P_AERO_V2), 5_000),
        (PoolFeeCapKey::Contract(P_V3), 500),
        (PoolFeeCapKey::Contract(P_AERO_CL), 400),
        (PoolFeeCapKey::UniV4PoolId(v4_id), 3_000),
        (PoolFeeCapKey::Contract(P_CURVE), 1_000),
        (PoolFeeCapKey::Contract(P_BAL), 3_000),
        (PoolFeeCapKey::Contract(P_PENDLE), 1_000),
        (PoolFeeCapKey::Contract(P_VAULT), 1_000),
    ]);
    let hdr1000 = SnapshotHeader {
        chain: Chain::Base,
        block_number: 1000,
        block_hash: h1000,
        parent_hash: B256::repeat_byte(0x09),
        state_root: B256::repeat_byte(0x22),
        timestamp: base_ts,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let cfg = HydrationConfig {
        tick_mode: TickHydrationMode::HeaderOnly,
        ..HydrationConfig::new(Chain::Base)
    };
    let report0 = hydrate_pool_snapshot_with_fee_cap_keys(
        &client,
        &hdr1000,
        cfg,
        HydrationStrictness::FailClosed,
        &tokens,
        &seeds,
        &fee_caps,
        None,
    )
    .await
    .unwrap();
    assert_eq!(report0.hydrated_pools, 9);

    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    store
        .register_refresh_metadata_from_seeds(Chain::Base, &seeds)
        .unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, Arc::unwrap_or_clone(report0.snapshot))
        .unwrap();

    // 2. Sync forward to block 1001 (Fork A) across all 9 families + 3 watched factories
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(mode)
        .with_watched_factories(vec![
            WatchedFactory {
                address: FACTORY_V2,
                pool_kind: PoolKindTag::UniV2,
            },
            WatchedFactory {
                address: FACTORY_V3,
                pool_kind: PoolKindTag::UniV3,
            },
            WatchedFactory {
                address: FACTORY_PENDLE,
                pool_kind: PoolKindTag::Pendle,
            },
        ]);
    let rep_a = engine.sync_to_block(Chain::Base, 1001).await.unwrap();
    assert_eq!(rep_a.blocks_applied, 1);
    assert_eq!(rep_a.logs_processed, 10);
    assert_eq!(rep_a.uni_v2_updates, 1);
    assert_eq!(rep_a.clmm_updates, 3);
    assert_eq!(rep_a.auxiliary_pool_updates, 6);
    assert_eq!(rep_a.factory_pool_creations.len(), 3);
    assert_eq!(store.load_factory_creations(Chain::Base).unwrap().len(), 3);
    // `new_v2_pair` hydrated cleanly -> merged into `PoolSnapshot` + `DISCOVERED_POOL_SEEDS_TABLE`
    // and advanced `FACTORY_V2` watermark to 1001!
    assert_eq!(rep_a.snapshot.uni_v2.addresses.len(), 2);
    assert_eq!(rep_a.snapshot.uni_v2.addresses[1].to_address(), new_v2_pair);
    assert_eq!(rep_a.snapshot.uni_v2.reserve0[1], 25_000_000);
    assert_eq!(rep_a.snapshot.uni_v2.fee_bps[1], 25);
    assert_eq!(rep_a.snapshot.uni_v2.reserve1[1], 30_000_000);
    assert_eq!(store.load_discovered_pools(Chain::Base).unwrap().len(), 1);
    assert_eq!(
        store
            .get_factory_watermark(Chain::Base, FACTORY_V2)
            .unwrap(),
        Some(1001)
    );
    // `new_v3_pool` and `new_pendle_mkt` were NOT hydrated -> their factory watermarks MUST NOT
    // advance past block 1001!
    assert_eq!(
        store
            .get_factory_watermark(Chain::Base, FACTORY_V3)
            .unwrap(),
        None,
        "unhydrated UniV3 factory creation must NOT advance FACTORY_WATERMARK_TABLE"
    );
    assert_eq!(
        store
            .get_factory_watermark(Chain::Base, FACTORY_PENDLE)
            .unwrap(),
        None,
        "unhydrated Pendle factory creation must NOT advance FACTORY_WATERMARK_TABLE"
    );

    let s_a = &rep_a.snapshot;
    assert_eq!(s_a.uni_v2.reserve0[0], 12_000_000);
    assert_eq!(s_a.aero_v2.reserve0[0].to_u256(), U256::from(6_200_000u64));
    assert_eq!(s_a.uni_v3.liquidity[0], 1_050_000);
    assert_eq!(s_a.aero_cl.liquidity[0], 2_100_000);
    assert_eq!(s_a.uni_v4.clmm.liquidity[0], 3_150_000);
    assert_eq!(s_a.uni_v4.protocol_fee_01_ppm, [100]);
    assert_eq!(s_a.uni_v4.protocol_fee_10_ppm, [800]);
    assert_eq!(s_a.curve_ng.balances[0].to_u256(), U256::from(6_500_000u64));
    assert_eq!(s_a.balancer.balances[0].to_u256(), U256::from(1_800_000u64));
    assert_eq!(s_a.pendle.total_pt[0], 1_250_000_000_000_000_000);
    assert_eq!(
        s_a.erc4626.total_assets[0].to_u256(),
        U256::from(1_100_000_000_000_000_000u128)
    );

    // 3. Reorg block 1001 from Fork A -> Fork B (distinct state across all 9 families & NO factory creations!)
    {
        let mut guard = shared.write();
        guard.put_block(MockBlock {
            number: 1001,
            hash: h1001_b,
            parent_hash: h1000,
            timestamp: base_ts + 3,
        });
        seed_block_state(
            &mut guard,
            h1001_b,
            v4_id,
            5_100_000,
            1_050_000,
            1_010_000_000_000_000_000,
            1_020_000_000_000_000_000,
            expiry,
        );
        guard.logs.push(MockLog {
            block_number: 1001,
            block_hash: h1001_b,
            tx_index: 0,
            log_index: 0,
            address: P_V2,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: (U256::from(10_111_000u64), U256::from(9_900_000u64)).abi_encode(),
        });
    }

    let rep_b = engine.sync_to_block(Chain::Base, 1001).await.unwrap();
    let reorg = rep_b
        .reorg_recovery
        .expect("must detect and unwind Fork A reorg");
    assert_eq!(reorg.common_ancestor_block, 1000);
    assert_eq!(reorg.unwound_blocks, 1);

    // Every single one of the 9 families MUST match Fork B (and orphaned Fork A state/creations MUST be gone!)
    let s_b = &rep_b.snapshot;
    assert_eq!(s_b.header.block_hash.to_b256(), h1001_b);
    assert_eq!(s_b.uni_v2.reserve0[0], 10_111_000);
    assert_eq!(s_b.aero_v2.reserve0[0].to_u256(), U256::from(5_000_000u64));
    assert_eq!(s_b.uni_v3.liquidity[0], 1_000_000);
    assert_eq!(s_b.aero_cl.liquidity[0], 2_000_000);
    assert_eq!(s_b.uni_v4.clmm.liquidity[0], 3_000_000);
    assert_eq!(s_b.uni_v4.protocol_fee_01_ppm, [0]);
    assert_eq!(s_b.uni_v4.protocol_fee_10_ppm, [0]);
    assert_eq!(s_b.curve_ng.balances[0].to_u256(), U256::from(5_100_000u64));
    assert_eq!(s_b.balancer.balances[0].to_u256(), U256::from(1_050_000u64));
    assert_eq!(s_b.pendle.total_pt[0], 1_010_000_000_000_000_000);
    assert_eq!(
        s_b.erc4626.total_assets[0].to_u256(),
        U256::from(1_020_000_000_000_000_000u128)
    );
    assert_eq!(rep_b.factory_pool_creations.len(), 0);
    assert_eq!(
        s_b.uni_v2.addresses.len(),
        1,
        "orphaned Fork A newly hydrated UniV2 pool must be rolled back out of PoolSnapshot"
    );
    assert_eq!(s_b.uni_v2.addresses[0].to_address(), P_V2);
    assert_eq!(
        store.load_discovered_pools(Chain::Base).unwrap().len(),
        0,
        "orphaned Fork A discovered pool seed must be purged during reorg rollback"
    );
    assert_eq!(
        store.load_factory_creations(Chain::Base).unwrap().len(),
        0,
        "orphaned Fork A factory creations must be purged during reorg rollback"
    );
}

#[tokio::test]
async fn w7_incremental_factory_hydration_tracks_subsequent_swaps_pins_unhydrated_watermark_and_rolls_back_inductively()
 {
    w7_incremental_factory_hydration(NonLogRefreshMode::EveryBlock).await;
}

#[tokio::test]
async fn w7_incremental_factory_hydration_when_refreshing_only_published_blocks() {
    w7_incremental_factory_hydration(NonLogRefreshMode::PublishedBlockOnly).await;
}

async fn w7_incremental_factory_hydration(mode: NonLogRefreshMode) {
    let base_ts = 1_795_000_000u64;
    let one_e18 = 1_000_000_000_000_000_000u128;
    let h1000 = B256::repeat_byte(0x40);
    let h1001_a = B256::repeat_byte(0x41);
    let h1002_a = B256::repeat_byte(0x42);
    let h1001_b = B256::repeat_byte(0x51);
    let h1002_b = B256::repeat_byte(0x52);
    let new_v2_pair = address!("AAAA0000000000000000000000000000000000A1");
    let unfunded_v3_pool = address!("BBBB0000000000000000000000000000000000B2");

    let mut rpc = MockRpc::default();
    rpc.set_code(P_V2);
    rpc.set_code(new_v2_pair);
    rpc.put_block(MockBlock {
        number: 1000,
        hash: h1000,
        parent_hash: B256::repeat_byte(0x3F),
        timestamp: base_ts,
    });
    rpc.put_block(MockBlock {
        number: 1001,
        hash: h1001_a,
        parent_hash: h1000,
        timestamp: base_ts + 2,
    });
    rpc.put_block(MockBlock {
        number: 1002,
        hash: h1002_a,
        parent_hash: h1001_a,
        timestamp: base_ts + 4,
    });

    // Block 1000 baseline `P_V2` state
    rpc.answer(
        h1000,
        P_V2,
        univ2_ext::token0Call {}.abi_encode(),
        T0.abi_encode(),
    );
    rpc.answer(
        h1000,
        P_V2,
        univ2_ext::token1Call {}.abi_encode(),
        T1.abi_encode(),
    );
    rpc.answer(
        h1000,
        P_V2,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        (
            U256::from(10_000_000u64),
            U256::from(10_000_000u64),
            U256::from(base_ts),
        )
            .abi_encode(),
    );
    // Block 1001 Fork A: `new_v2_pair` deployed + funded, `unfunded_v3_pool` deployed with NO code
    rpc.answer(
        h1001_a,
        new_v2_pair,
        univ2_ext::token0Call {}.abi_encode(),
        T0.abi_encode(),
    );
    rpc.answer(
        h1001_a,
        new_v2_pair,
        univ2_ext::token1Call {}.abi_encode(),
        T1.abi_encode(),
    );
    rpc.answer(
        h1001_a,
        new_v2_pair,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        (
            U256::from(50_000_000u64),
            U256::from(60_000_000u64),
            U256::from(base_ts + 2),
        )
            .abi_encode(),
    );
    rpc.logs.extend([
        // Block 1001: funded UniV2 PairCreated + unhydrated UniV3 PoolCreated
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 0,
            log_index: 0,
            address: FACTORY_V2,
            topics: vec![
                uni_v2_abi::PairCreated::SIGNATURE_HASH,
                B256::left_padding_from(T0.as_slice()),
                B256::left_padding_from(T1.as_slice()),
            ],
            data: (new_v2_pair, U256::from(1u64)).abi_encode(),
        },
        MockLog {
            block_number: 1001,
            block_hash: h1001_a,
            tx_index: 0,
            log_index: 1,
            address: FACTORY_V3,
            topics: vec![
                uni_v3_abi::PoolCreated::SIGNATURE_HASH,
                B256::left_padding_from(T0.as_slice()),
                B256::left_padding_from(T1.as_slice()),
                B256::from(U256::from(500u32)),
            ],
            data: (I256::try_from(10i32).unwrap(), unfunded_v3_pool).abi_encode(),
        },
        // Block 1002: Swap/Sync directly on the newly hydrated `new_v2_pair`!
        MockLog {
            block_number: 1002,
            block_hash: h1002_a,
            tx_index: 0,
            log_index: 0,
            address: new_v2_pair,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: (U256::from(77_000_000u64), U256::from(42_000_000u64)).abi_encode(),
        },
    ]);

    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_mock(Arc::clone(&shared)).await;

    let tokens = vec![
        TokenSeed {
            address: T0,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: one_e18,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: T1,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: one_e18,
            hub_class: HubTokenClass::Hub,
        },
    ];
    let seeds = vec![PoolSeed::UniV2 {
        address: P_V2,
        token0: T0,
        token1: T1,
        fee_bps: 30,
        gas_overhead: 90_000,
        expected_codehash: None,
    }];
    let fee_caps = BTreeMap::from([(PoolFeeCapKey::Contract(P_V2), 3_000)]);
    let hdr1000 = SnapshotHeader {
        chain: Chain::Base,
        block_number: 1000,
        block_hash: h1000,
        parent_hash: B256::repeat_byte(0x3F),
        state_root: B256::repeat_byte(0x22),
        timestamp: base_ts,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let report0 = hydrate_pool_snapshot_with_fee_cap_keys(
        &client,
        &hdr1000,
        HydrationConfig {
            tick_mode: TickHydrationMode::HeaderOnly,
            ..HydrationConfig::new(Chain::Base)
        },
        HydrationStrictness::FailClosed,
        &tokens,
        &seeds,
        &fee_caps,
        None,
    )
    .await
    .unwrap();
    assert_eq!(report0.hydrated_pools, 1);

    let tmp = TempDir::new().unwrap();
    let baseline_snap = Arc::unwrap_or_clone(report0.snapshot);
    let store = IndexerStore::open(tmp.path()).unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, baseline_snap.clone())
        .unwrap();
    store
        .set_factory_watermark(Chain::Base, FACTORY_V2, 1000)
        .unwrap();
    store
        .set_factory_watermark(Chain::Base, FACTORY_V3, 1000)
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(mode)
        .with_watched_factories(vec![
            WatchedFactory {
                address: FACTORY_V2,
                pool_kind: PoolKindTag::UniV2,
            },
            WatchedFactory {
                address: FACTORY_V3,
                pool_kind: PoolKindTag::UniV3,
            },
        ]);

    // Single multi-block sync `1000 -> 1002`:
    // - Block 1001 hydrates `new_v2_pair` (50M / 60M) and fails closed on `unfunded_v3_pool`
    // - Block 1002 dynamically fetches & applies `Sync(77M, 42M)` on `new_v2_pair`
    let rep_a = engine.sync_to_block(Chain::Base, 1002).await.unwrap();
    assert_eq!(rep_a.blocks_applied, 2);
    assert_eq!(rep_a.snapshot.uni_v2.addresses.len(), 2);
    assert_eq!(rep_a.snapshot.uni_v2.addresses[1].to_address(), new_v2_pair);
    assert_eq!(rep_a.snapshot.uni_v2.reserve0[1], 77_000_000);
    assert_eq!(rep_a.snapshot.uni_v2.reserve1[1], 42_000_000);
    assert_eq!(store.load_discovered_pools(Chain::Base).unwrap().len(), 1);
    assert_eq!(
        store
            .get_factory_watermark(Chain::Base, FACTORY_V2)
            .unwrap(),
        Some(1002),
        "hydrated UniV2 factory watermark advances cleanly through block 1002"
    );
    assert_eq!(
        store
            .get_factory_watermark(Chain::Base, FACTORY_V3)
            .unwrap(),
        Some(1000),
        "FACTORY_V3 watermark MUST stay pinned at 1000 even after block 1002 had no creations!"
    );

    // Crash-recovery forward replay check: overwrite `latest-chain-8453.rkyv` with block 1000's
    // baseline snapshot while the journal is at 1002 (1001 = StructuralSnapshotSwap, 1002 = Sync
    // on row 1), drop the open store, and verify a fresh `IndexerStore::open` replays BOTH blocks
    // cleanly to 1002!
    let latest_path = store
        .snapshot_dir()
        .join(format!("latest-chain-{}.rkyv", Chain::Base.chain_id().0));
    drop(engine);
    drop(store);
    baseline_snap.write_rkyv_file(&latest_path).unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    let replayed = store
        .reconcile_snapshot_with_journal(Chain::Base)
        .unwrap()
        .expect("reconcile_snapshot_with_journal must replay StructuralSnapshotSwap + Sync");
    assert_eq!(replayed.header.block_number, 1002);
    assert_eq!(replayed.uni_v2.addresses.len(), 2);
    assert_eq!(replayed.uni_v2.addresses[1].to_address(), new_v2_pair);
    assert_eq!(replayed.uni_v2.reserve0[1], 77_000_000);
    assert_eq!(replayed.uni_v2.reserve1[1], 42_000_000);

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(mode)
        .with_watched_factories(vec![
            WatchedFactory {
                address: FACTORY_V2,
                pool_kind: PoolKindTag::UniV2,
            },
            WatchedFactory {
                address: FACTORY_V3,
                pool_kind: PoolKindTag::UniV3,
            },
        ]);

    // Trigger 2-block reorg replacing Fork A (1001, 1002) with Fork B (parent = h1000, NO creations)
    {
        let mut guard = shared.write();
        guard.put_block(MockBlock {
            number: 1001,
            hash: h1001_b,
            parent_hash: h1000,
            timestamp: base_ts + 2,
        });
        guard.put_block(MockBlock {
            number: 1002,
            hash: h1002_b,
            parent_hash: h1001_b,
            timestamp: base_ts + 4,
        });
        guard.logs.push(MockLog {
            block_number: 1002,
            block_hash: h1002_b,
            tx_index: 0,
            log_index: 0,
            address: P_V2,
            topics: vec![uni_v2_abi::Sync::SIGNATURE_HASH],
            data: (U256::from(11_111_000u64), U256::from(9_999_000u64)).abi_encode(),
        });
    }

    let rep_b = engine.sync_to_block(Chain::Base, 1002).await.unwrap();
    let reorg = rep_b
        .reorg_recovery
        .expect("must detect and inductively unwind 2-block Fork A reorg");
    assert_eq!(reorg.common_ancestor_block, 1000);
    assert_eq!(reorg.unwound_blocks, 2);
    assert_eq!(rep_b.snapshot.header.block_hash.to_b256(), h1002_b);
    assert_eq!(
        rep_b.snapshot.uni_v2.addresses.len(),
        1,
        "inductive per-block rollback must unwind block 1002 Sync then block 1001 StructuralSnapshotSwap"
    );
    assert_eq!(rep_b.snapshot.uni_v2.addresses[0].to_address(), P_V2);
    assert_eq!(rep_b.snapshot.uni_v2.reserve0[0], 11_111_000);
    assert_eq!(rep_b.snapshot.uni_v2.reserve1[0], 9_999_000);
    assert_eq!(store.load_discovered_pools(Chain::Base).unwrap().len(), 0);
    assert_eq!(store.load_factory_creations(Chain::Base).unwrap().len(), 0);
    assert_eq!(
        store
            .get_factory_watermark(Chain::Base, FACTORY_V3)
            .unwrap(),
        Some(1002),
        "after unhydrated Fork A creation reorged out, Fork B advances FACTORY_V3 cleanly to 1002"
    );
}

fn seed_curve_pool_calls(rpc: &mut MockRpc, block_hash: B256, pool: Address) {
    let wad = U256::from(1_000_000_000_000_000_000u128);
    rpc.set_code(pool);
    rpc.answer(
        block_hash,
        pool,
        curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
        U256::from(5_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        pool,
        curve_ng_ext::balancesCall {
            i: U256::from(1u64),
        }
        .abi_encode(),
        U256::from(5_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        pool,
        curve_ng_ext::stored_ratesCall {}.abi_encode(),
        vec![wad, wad].abi_encode(),
    );
    rpc.answer(
        block_hash,
        pool,
        curve_ng_ext::initial_ACall {}.abi_encode(),
        U256::from(200u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        pool,
        curve_ng_ext::future_ACall {}.abi_encode(),
        U256::from(200u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        pool,
        curve_ng_ext::initial_A_timeCall {}.abi_encode(),
        U256::from(1_700_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        pool,
        curve_ng_ext::future_A_timeCall {}.abi_encode(),
        U256::from(1_700_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        pool,
        curve_ng_ext::feeCall {}.abi_encode(),
        U256::from(4_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        pool,
        curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
        U256::from(20_000_000_000u64).abi_encode(),
    );
    rpc.answer(
        block_hash,
        pool,
        curve_ng_ext::admin_feeCall {}.abi_encode(),
        U256::from(5_000_000_000u64).abi_encode(),
    );
}

#[tokio::test]
async fn w7b_curve_ng_five_creations_partial_hydration_pins_watermark_and_full_five_advances() {
    w7b_curve_ng_five_creations(NonLogRefreshMode::EveryBlock, SyncSchedule::OneBlockAtATime).await;
}

#[tokio::test]
async fn w7b_curve_ng_five_creations_when_refreshing_only_published_blocks() {
    w7b_curve_ng_five_creations(
        NonLogRefreshMode::PublishedBlockOnly,
        SyncSchedule::OneBlockAtATime,
    )
    .await;
}

#[tokio::test]
async fn catch_up_refreshes_the_first_pinned_pools_after_factory_admission() {
    w7b_curve_ng_five_creations(NonLogRefreshMode::EveryBlock, SyncSchedule::CatchUp).await;
}

enum SyncSchedule {
    OneBlockAtATime,
    CatchUp,
}

async fn w7b_curve_ng_five_creations(mode: NonLogRefreshMode, schedule: SyncSchedule) {
    let catch_up = matches!(schedule, SyncSchedule::CatchUp);
    let base_ts = 1_750_000_000u64;
    let one_e18 = 1_000_000_000_000_000_000u128;
    let h1000 = B256::repeat_byte(0x30);
    let h1001 = B256::repeat_byte(0x31);
    let h1002 = B256::repeat_byte(0x32);

    let factory_partial = address!("FC00000000000000000000000000000000000001");
    let factory_full = address!("FC00000000000000000000000000000000000002");

    let partial_pools = [
        address!("C100000000000000000000000000000000000001"),
        address!("C100000000000000000000000000000000000002"),
        address!("C100000000000000000000000000000000000003"),
        address!("C100000000000000000000000000000000000004"),
        address!("C100000000000000000000000000000000000005"),
    ];
    let full_pools = [
        address!("C200000000000000000000000000000000000001"),
        address!("C200000000000000000000000000000000000002"),
        address!("C200000000000000000000000000000000000003"),
        address!("C200000000000000000000000000000000000004"),
        address!("C200000000000000000000000000000000000005"),
    ];

    let mut rpc = MockRpc::default();
    rpc.set_code(P_V2);
    rpc.set_code(factory_partial);
    rpc.set_code(factory_full);

    rpc.put_block(MockBlock {
        number: 1000,
        hash: h1000,
        parent_hash: B256::repeat_byte(0x2F),
        timestamp: base_ts,
    });
    rpc.put_block(MockBlock {
        number: 1001,
        hash: h1001,
        parent_hash: h1000,
        timestamp: base_ts + 2,
    });
    rpc.put_block(MockBlock {
        number: 1002,
        hash: h1002,
        parent_hash: h1001,
        timestamp: base_ts + 4,
    });

    // Baseline UniV2 pool at block 1000
    rpc.answer(
        h1000,
        P_V2,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        (
            U256::from(10_000_000u64),
            U256::from(10_000_000u64),
            1_750_000_000u32,
        )
            .abi_encode(),
    );

    // Block 1001: BOTH factories have `pool_count() == 6` where slot 0 is an OLDER previously-
    // unindexed valid Curve NG pool and slots 1..=5 are the 5 creations emitted in block 1001!
    // - `factory_partial`: slot 0 is a valid older unindexed pool, slots 1..=4 hydrate, slot 5
    //   (`partial_pools[4]`) has no bytecode -> ONLY 4 of 5 current creations hydrate! Slot 0 MUST
    //   NOT be probed or counted toward block 1001's 5-creation quota, so watermark stays `None`!
    // - `factory_full`: slot 0 is a valid older unindexed pool, slots 1..=5 ALL hydrate -> exactly
    //   all 5 current creations hydrate (proving the old 4-pool cap is gone and slot 0 is NOT
    //   erroneously included!), and watermark advances cleanly to 1001 & 1002!
    let older_partial_pool = address!("C000000000000000000000000000000000000001");
    let older_full_pool = address!("C000000000000000000000000000000000000002");

    rpc.answer(
        h1001,
        factory_partial,
        curve_ng_ext::pool_countCall {}.abi_encode(),
        U256::from(6u64).abi_encode(),
    );
    rpc.answer(
        h1001,
        factory_full,
        curve_ng_ext::pool_countCall {}.abi_encode(),
        U256::from(6u64).abi_encode(),
    );

    // Seed slot 0 on BOTH factories as valid older unindexed pools — if probe window over-reaches
    // past `pool_count - events_in_block`, slot 0 would falsely satisfy the 5-pool count!
    for (factory, older_pool) in [
        (factory_partial, older_partial_pool),
        (factory_full, older_full_pool),
    ] {
        rpc.answer(
            h1001,
            factory,
            curve_ng_ext::pool_listCall { index: U256::ZERO }.abi_encode(),
            older_pool.abi_encode(),
        );
        rpc.answer(
            h1001,
            factory,
            curve_ng_ext::get_coinsCall { pool: older_pool }.abi_encode(),
            vec![T0, T1].abi_encode(),
        );
        seed_curve_pool_calls(&mut rpc, h1001, older_pool);
        seed_curve_pool_calls(&mut rpc, h1002, older_pool);
    }

    let mut log_idx = 0u64;
    for (idx, &pool) in partial_pools.iter().enumerate() {
        rpc.answer(
            h1001,
            factory_partial,
            curve_ng_ext::pool_listCall {
                index: U256::from(idx + 1),
            }
            .abi_encode(),
            pool.abi_encode(),
        );
        rpc.answer(
            h1001,
            factory_partial,
            curve_ng_ext::get_coinsCall { pool }.abi_encode(),
            vec![T0, T1].abi_encode(),
        );
        // Only the first 4 of 5 current-block pools have valid code & Curve NG state!
        if idx < 4 {
            seed_curve_pool_calls(&mut rpc, h1001, pool);
            seed_curve_pool_calls(&mut rpc, h1002, pool);
        }
        rpc.logs.push(MockLog {
            block_number: 1001,
            block_hash: h1001,
            tx_index: 0,
            log_index: log_idx,
            address: factory_partial,
            topics: vec![tier2_abi::PlainPoolDeployed::SIGNATURE_HASH],
            data: tier2_abi::PlainPoolDeployed {
                coins: vec![T0, T1],
                A: U256::from(200u64),
                fee: U256::from(4_000_000u64),
                deployer: T0,
            }
            .encode_data(),
        });
        log_idx += 1;
    }

    for (idx, &pool) in full_pools.iter().enumerate() {
        rpc.answer(
            h1001,
            factory_full,
            curve_ng_ext::pool_listCall {
                index: U256::from(idx + 1),
            }
            .abi_encode(),
            pool.abi_encode(),
        );
        rpc.answer(
            h1001,
            factory_full,
            curve_ng_ext::get_coinsCall { pool }.abi_encode(),
            vec![T0, T1].abi_encode(),
        );
        seed_curve_pool_calls(&mut rpc, h1001, pool);
        seed_curve_pool_calls(&mut rpc, h1002, pool);
        rpc.logs.push(MockLog {
            block_number: 1001,
            block_hash: h1001,
            tx_index: 1,
            log_index: log_idx,
            address: factory_full,
            topics: vec![tier2_abi::PlainPoolDeployed::SIGNATURE_HASH],
            data: tier2_abi::PlainPoolDeployed {
                coins: vec![T0, T1],
                A: U256::from(200u64),
                fee: U256::from(4_000_000u64),
                deployer: T0,
            }
            .encode_data(),
        });
        log_idx += 1;
    }

    if catch_up {
        // Only the pinned reads at 1002 can observe this change.
        for pool in full_pools {
            rpc.answer(
                h1002,
                pool,
                curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
                U256::from(6_000_000u64).abi_encode(),
            );
        }
    }

    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_mock(Arc::clone(&shared)).await;

    let tokens = vec![
        TokenSeed {
            address: T0,
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: one_e18,
            hub_class: HubTokenClass::Hub,
        },
        TokenSeed {
            address: T1,
            decimals: 6,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: one_e18,
            hub_class: HubTokenClass::Hub,
        },
    ];
    let seeds = vec![PoolSeed::UniV2 {
        address: P_V2,
        token0: T0,
        token1: T1,
        fee_bps: 30,
        gas_overhead: 90_000,
        expected_codehash: None,
    }];
    let fee_caps = BTreeMap::from([(PoolFeeCapKey::Contract(P_V2), 3_000)]);
    let hdr1000 = SnapshotHeader {
        chain: Chain::Base,
        block_number: 1000,
        block_hash: h1000,
        parent_hash: B256::repeat_byte(0x2F),
        state_root: B256::repeat_byte(0x22),
        timestamp: base_ts,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: None,
        prevrandao: None,
    };
    let report0 = hydrate_pool_snapshot_with_fee_cap_keys(
        &client,
        &hdr1000,
        HydrationConfig {
            tick_mode: TickHydrationMode::HeaderOnly,
            ..HydrationConfig::new(Chain::Base)
        },
        HydrationStrictness::FailClosed,
        &tokens,
        &seeds,
        &fee_caps,
        None,
    )
    .await
    .unwrap();

    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();
    let _ = store
        .publish_snapshot(Chain::Base, Arc::unwrap_or_clone(report0.snapshot))
        .unwrap();

    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default())
        .with_non_log_refresh_mode(mode)
        .with_watched_factories(vec![
            WatchedFactory {
                address: factory_partial,
                pool_kind: PoolKindTag::CurveNg,
            },
            WatchedFactory {
                address: factory_full,
                pool_kind: PoolKindTag::CurveNg,
            },
        ]);

    if catch_up {
        let report = engine.sync_to_block(Chain::Base, 1002).await.unwrap();
        assert_eq!(report.blocks_applied, 2);
        assert_eq!(
            report
                .snapshot
                .curve_ng
                .balances
                .iter()
                .filter(|balance| balance.to_u256() == U256::from(6_000_000u64))
                .count(),
            full_pools.len()
        );
        return;
    }

    let rep_1001 = engine.sync_to_block(Chain::Base, 1001).await.unwrap();
    assert_eq!(rep_1001.factory_pool_creations.len(), 10);
    // 4 hydrated from `factory_partial` + all 5 hydrated from `factory_full` = 9 Curve NG pools!
    // Neither older slot-0 unindexed pool may be included!
    assert_eq!(
        rep_1001.snapshot.curve_ng.addresses.len(),
        9,
        "probe window must cover strictly the 5 current-block creations (not capped at 4 and never over-reaching into slot 0!)"
    );
    assert!(
        !rep_1001
            .snapshot
            .curve_ng
            .addresses
            .iter()
            .any(|a| a.to_address() == older_partial_pool || a.to_address() == older_full_pool),
        "older slot-0 unindexed Curve NG pools must NOT be counted toward block 1001's creations"
    );
    assert_eq!(
        store
            .get_factory_watermark(Chain::Base, factory_partial)
            .unwrap(),
        None,
        "4/5 hydrated Curve NG creations MUST NOT advance factory_partial watermark past block 1001"
    );
    assert_eq!(
        store
            .get_factory_watermark(Chain::Base, factory_full)
            .unwrap(),
        Some(1001),
        "5/5 hydrated Curve NG creations MUST advance factory_full watermark to 1001"
    );

    // Block 1002 has no new creations: `factory_partial` MUST stay pinned (None) while
    // `factory_full` advances cleanly to 1002!
    let _ = engine.sync_to_block(Chain::Base, 1002).await.unwrap();
    assert_eq!(
        store
            .get_factory_watermark(Chain::Base, factory_partial)
            .unwrap(),
        None,
        "factory_partial watermark must remain pinned across subsequent blocks while block 1001 has unhydrated Curve NG creation"
    );
    assert_eq!(
        store
            .get_factory_watermark(Chain::Base, factory_full)
            .unwrap(),
        Some(1002),
        "factory_full watermark must advance cleanly to 1002"
    );
}
