//! Wave 2C end-to-end tests for 29-protocol discovery, batched bytecode verification,
//! EIP-1167 minimal-proxy deduplication, 14-family Tier-1 header hydration, Tier-2
//! subgraph-scoped lazy page caching & reorg eviction, `PoolVenueMeta` 1:1 population,
//! and persisted snapshot format migration.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration tests use explicit assertions and end-to-end mock RPC fixtures"
)]

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_primitives::{
    Address, B256, Bytes as AlloyBytes, I256, Signed, U256, Uint, address, keccak256,
};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use hpm_domain::{Chain, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_indexer::abi_ext::{
    balancer_ext, convex_ext, curve_crypto_ext, curve_ng_ext, discrete_bin_ext, erc20_ext,
    pendle_ext, pmm_ext, shifted_cp_ext, singleton_ext, slipstream_ext, solidly_v2_ext, univ2_ext,
    univ3_ext,
};
use hpm_indexer::{
    BalancerVaultBinding, BytecodeCheckPolicy, DeltaSyncConfig, DeltaSyncEngine, HubTokenClass,
    HydrationConfig, HydrationRequest, HydrationStrictness, IndexerStore, LazyPageCache,
    PairDiscoveryRequest, PoolDiscoveryConfig, PoolFeeCapKey, PoolSeed, TickHydrationMode,
    TokenSeed, UNIV4_DYNAMIC_FEE_FLAG, composed_venues_for_chain, compute_univ4_pool_id,
    discover_chain_pools, discover_pools_for_pair, extract_eip1167_implementation,
    fee_caps_from_keys, hydrate_candidate_pages, hydrate_candidate_pages_for_snapshot,
    hydrate_pool_snapshot_with_store,
};
use hpm_pool_state::{
    AddressBytes, B256Bytes, BinFlavor, ClmmFlavor, CustodyKind, GyroFlavor, HookPolicy,
    PancakeInfinityPoolKey, PmmFlavor, PoolKindTag, PoolSnapshot, PoolSnapshotHeader,
    PoolVenueMeta, ShiftedFlavor, SolidlyCurveKind, TokenFlags, UniV4PoolKey, VaultPauseState,
};
use hpm_protocols::abi::{
    erc20 as erc20_abi, erc4626 as erc4626_abi, pendle as pendle_abi, smardex,
    solidly_v2 as solidly_v2_abi, uniswap_v2 as uni_v2_abi, uniswap_v3 as uni_v3_abi,
    uniswap_v4 as uni_v4_abi,
};
use hpm_protocols::amm_registry::{
    AERO_DYNAMIC_SWAP_FEE_HOOK_BASE, BALANCER_V2_VAULT, DiscoveryAdapterKind, venues_for_chain,
};
use hpm_registry::ContractRegistry;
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

const BASE_WETH: Address = address!("4200000000000000000000000000000000000006");
const BASE_USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const ETH_WETH: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
const ETH_USDC: Address = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
const ARB_WETH: Address = address!("82aF49447D8a07e3bd95BD0d56f35241523fBab1");
const ARB_USDC: Address = address!("af88d065e77c8cC2239327C5EDb3A432268e5831");

const BASE_TS: u64 = 1_795_000_000;

fn load_registry() -> ContractRegistry {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    ContractRegistry::load_from_dir(&dir).unwrap()
}

const fn make_header(chain: Chain, block_number: u64, block_hash: B256) -> SnapshotHeader {
    SnapshotHeader {
        chain,
        block_number,
        block_hash,
        parent_hash: B256::repeat_byte(0x09),
        state_root: B256::repeat_byte(0x22),
        timestamp: BASE_TS,
        base_fee_per_gas: 1_000_000,
        excess_blob_gas: None,
        prevrandao: None,
    }
}

fn eip1167_proxy_code(implementation: Address) -> Vec<u8> {
    let mut code = Vec::with_capacity(45);
    code.extend_from_slice(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]);
    code.extend_from_slice(implementation.as_slice());
    code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    code
}

#[derive(Default)]
struct Wave2cMockRpc {
    blocks: BTreeMap<u64, SnapshotHeader>,
    code: BTreeMap<Address, Vec<u8>>,
    calls: BTreeMap<(B256, Address, Vec<u8>), Vec<u8>>,
    logs: Vec<(u64, Address, Vec<B256>, Vec<u8>)>,
    get_code_calls: AtomicUsize,
    header_reads: AtomicUsize,
    get_code_addrs: RwLock<Vec<Address>>,
    multicall_calls: AtomicUsize,
    paused_page: Option<(B256, Arc<PausedPageReply>)>,
}

impl Wave2cMockRpc {
    fn register_block(&mut self, hdr: SnapshotHeader) {
        self.blocks.insert(hdr.block_number, hdr);
    }

    fn set_code(&mut self, addr: Address, bytecode: Vec<u8>) {
        self.code.insert(addr, bytecode);
    }

    fn set_default_code(&mut self, addr: Address) {
        self.set_code(addr, vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00]);
    }

    fn answer(&mut self, target: Address, calldata: Vec<u8>, ret: Vec<u8>) {
        self.calls.insert((B256::ZERO, target, calldata), ret);
    }

    fn answer_at(&mut self, block_hash: B256, target: Address, calldata: Vec<u8>, ret: Vec<u8>) {
        self.calls.insert((block_hash, target, calldata), ret);
    }

    fn respond(&self, method: &str, params: &[Value]) -> Option<Value> {
        match method {
            "eth_getBlockByNumber" => {
                self.header_reads.fetch_add(1, Ordering::SeqCst);
                let tag = params.first()?.as_str()?;
                let num = if tag == "latest" {
                    *self.blocks.keys().next_back()?
                } else {
                    u64::from_str_radix(tag.trim_start_matches("0x"), 16).ok()?
                };
                let hdr = self.blocks.get(&num)?;
                Some(json!({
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
                }))
            }
            "eth_getCode" => {
                self.get_code_calls.fetch_add(1, Ordering::SeqCst);
                let addr: Address = params.first()?.as_str()?.parse().ok()?;
                self.get_code_addrs.write().push(addr);
                let code = self.code.get(&addr).cloned().unwrap_or_default();
                Some(json!(AlloyBytes::from(code)))
            }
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
                    self.multicall_calls.fetch_add(1, Ordering::SeqCst);
                    let calls = aggregate3Call::abi_decode(&input).ok()?.calls;
                    let res: Vec<Result3> = calls
                        .into_iter()
                        .map(|c| {
                            let exact = (block_hash, c.target, c.callData.to_vec());
                            let fallback = (B256::ZERO, c.target, c.callData.to_vec());
                            self.calls
                                .get(&exact)
                                .or_else(|| self.calls.get(&fallback))
                                .map_or(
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
                    Some(json!(AlloyBytes::from(aggregate3Call::abi_encode_returns(
                        &res
                    ))))
                } else {
                    let exact = (block_hash, to, input.to_vec());
                    let fallback = (B256::ZERO, to, input.to_vec());
                    let ret = self
                        .calls
                        .get(&exact)
                        .or_else(|| self.calls.get(&fallback))?;
                    Some(json!(AlloyBytes::from(ret.clone())))
                }
            }
            "eth_getLogs" => {
                let filter = params.first()?;
                let from_blk = filter
                    .get("fromBlock")
                    .and_then(Value::as_str)
                    .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                    .unwrap_or(0);
                let to_blk = filter
                    .get("toBlock")
                    .and_then(Value::as_str)
                    .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                    .unwrap_or(u64::MAX);
                let addrs: Vec<Address> = match filter.get("address") {
                    Some(Value::String(s)) => s.parse().ok().into_iter().collect(),
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| v.as_str()?.parse().ok())
                        .collect(),
                    _ => Vec::new(),
                };
                let topic0s: Vec<B256> = match filter.get("topics").and_then(|t| t.get(0)) {
                    Some(Value::String(s)) => s.parse().ok().into_iter().collect(),
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| v.as_str()?.parse().ok())
                        .collect(),
                    _ => Vec::new(),
                };
                let default_hash = self
                    .blocks
                    .values()
                    .next_back()
                    .map_or(B256::ZERO, |h| h.block_hash);
                let mut matched = Vec::new();
                for (idx, (blk, addr, topics, data)) in self.logs.iter().enumerate() {
                    if *blk < from_blk || *blk > to_blk {
                        continue;
                    }
                    if !addrs.is_empty() && !addrs.contains(addr) {
                        continue;
                    }
                    if !topic0s.is_empty() && topics.first().is_none_or(|t0| !topic0s.contains(t0))
                    {
                        continue;
                    }
                    let bh = self.blocks.get(blk).map_or(default_hash, |h| h.block_hash);
                    matched.push(json!({
                        "address": format!("{addr:#x}"),
                        "topics": topics.iter().map(|t| format!("{t:#x}")).collect::<Vec<_>>(),
                        "data": format!("{}", AlloyBytes::from(data.clone())),
                        "blockNumber": format!("{blk:#x}"),
                        "blockHash": format!("{bh:#x}"),
                        "transactionHash": format!("{:#x}", B256::repeat_byte(0xAA)),
                        "transactionIndex": "0x0",
                        "logIndex": format!("{idx:#x}"),
                        "removed": false
                    }));
                }
                Some(Value::Array(matched))
            }
            _ => None,
        }
    }
}

async fn serve_mock(chain: Chain, rpc: Arc<RwLock<Wave2cMockRpc>>) -> ErpcClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let rpc = Arc::clone(&rpc);
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 8192];
                let body = loop {
                    let read = stream.read(&mut buf).await.unwrap();
                    if read == 0 {
                        return;
                    }
                    req.extend_from_slice(&buf[..read]);
                    let txt = String::from_utf8_lossy(&req).into_owned();
                    if let Some((head, body)) = txt.split_once("\r\n\r\n") {
                        let len: usize = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse().ok())
                            })
                            .unwrap_or(0);
                        if body.len() >= len {
                            break body[..len].to_owned();
                        }
                    }
                };
                let call: Value = serde_json::from_str(&body).unwrap();
                let method = call.get("method").and_then(Value::as_str).unwrap();
                let params = call
                    .get("params")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let id = call.get("id").cloned().unwrap_or_else(|| json!(1));
                let reply = rpc
                    .read()
                    .respond(method, &params)
                    .map_or_else(
                        || {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32601, "message": method }
                            })
                        },
                        |result| json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                    )
                    .to_string();
                let pause = if method == "eth_call" {
                    let mut rpc = rpc.write();
                    let hash = params
                        .get(1)
                        .and_then(|pin| pin["blockHash"].as_str())
                        .and_then(|hash| hash.parse::<B256>().ok());
                    if rpc
                        .paused_page
                        .as_ref()
                        .is_some_and(|(block, _)| Some(*block) == hash)
                    {
                        rpc.paused_page.take().map(|(_, pause)| pause)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(pause) = pause {
                    pause.arrived.notify_one();
                    pause.resume.notified().await;
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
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

fn balancer_hooks(hook: Address) -> Vec<u8> {
    (
        false,
        false,
        false,
        !hook.is_zero(),
        false,
        false,
        false,
        false,
        false,
        false,
        hook,
    )
        .abi_encode()
}

const fn token_seed(address: Address, decimals: u8, hub_class: HubTokenClass) -> TokenSeed {
    TokenSeed {
        address,
        decimals,
        flags: TokenFlags::NONE,
        custody_kind: CustodyKind::FungibleErc20,
        base_price_hint_e18: 1_000_000_000_000_000_000,
        hub_class,
    }
}

// ============================================================================
// 1. 29-Protocol Venue Composition (Manifest Precedence + Zero Duplicates)
// ============================================================================

#[test]
fn composed_venues_29_protocol_resolution_manifest_precedence_and_zero_duplicates() {
    let registry = load_registry();
    let mut all_protocols: BTreeSet<ProtocolId> = BTreeSet::new();

    for chain in Chain::ALL {
        let venues = composed_venues_for_chain(&registry, chain);
        assert!(!venues.is_empty(), "venues for {chain} must be non-empty");

        // Zero duplicate `(factory_or_vault, discovery_adapter)` pairs.
        let mut seen = BTreeSet::new();
        for v in &venues {
            assert!(
                seen.insert((v.factory_or_vault, v.discovery_adapter)),
                "duplicate venue on {chain}: {:?} at {}",
                v.discovery_adapter,
                v.factory_or_vault
            );
            all_protocols.insert(v.protocol_id);
        }

        // Every `amm_registry` venue on `chain` must be covered.
        for desc in venues_for_chain(chain) {
            assert!(
                seen.contains(&(desc.factory_or_vault, desc.discovery_adapter)),
                "missing amm_registry venue {:?} ({}) on {chain}",
                desc.protocol_id,
                desc.factory_or_vault
            );
        }
    }

    // Verify Base manifest-pinned venues retain `manifest_pinned == true` precedence.
    let base_venues = composed_venues_for_chain(&registry, Chain::Base);
    let manifest_pinned_count = base_venues.iter().filter(|v| v.manifest_pinned).count();
    assert!(
        manifest_pinned_count >= 5,
        "expected manifest-pinned factories on Base, got {manifest_pinned_count}"
    );
    assert!(
        base_venues
            .iter()
            .any(|v| { v.discovery_adapter == DiscoveryAdapterKind::SolidlyFactoryRegistry }),
        "Base must include Aerodrome/Aero.xyz SolidlyFactoryRegistry"
    );

    // Verify flagship Wave 2C protocol families are present across the 4 chains.
    for required in [
        ProtocolId::UniswapV2,
        ProtocolId::UniswapV3,
        ProtocolId::UniswapV4,
        ProtocolId::AerodromeV2,
        ProtocolId::AerodromeSlipstream,
        ProtocolId::VelodromeV2,
        ProtocolId::AeroMetaDex,
        ProtocolId::CurveStableSwapNg,
        ProtocolId::CurveCryptoSwap,
        ProtocolId::BalancerV2,
        ProtocolId::BalancerV3,
        ProtocolId::Gyroscope,
        ProtocolId::Convex,
        ProtocolId::TraderJoeLb,
        ProtocolId::MaverickV2,
        ProtocolId::FluidDex,
        ProtocolId::Dodo,
        ProtocolId::WooFi,
        ProtocolId::CamelotV3,
        ProtocolId::Ambient,
        ProtocolId::Ekubo,
        ProtocolId::SmarDex,
        ProtocolId::CowAmm,
        ProtocolId::Fraxswap,
        ProtocolId::BancorV3,
        ProtocolId::CarbonDefi,
        ProtocolId::KyberSwapClassic,
    ] {
        assert!(
            all_protocols.contains(&required),
            "composed_venues_for_chain missing required Wave 2C protocol {required:?}"
        );
    }
}

// ============================================================================
// 2. Mode-1 Pair-Directed Discovery (Hub Expansion + Multicall3 Batching)
// ============================================================================

#[tokio::test]
async fn mode1_pair_directed_discovery_batches_multicall3_and_attaches_venue_meta() {
    let registry = load_registry();
    let bh = keccak256(b"wave2c-pair-discovery-arb");
    let hdr = make_header(Chain::ArbitrumOne, 280_000_000, bh);

    let custom_src = address!("a000000000000000000000000000000000000001");
    let custom_dst = address!("b000000000000000000000000000000000000002");

    // Pick live Arbitrum venues from composed_venues_for_chain so addresses match 1:1.
    let arb_venues = composed_venues_for_chain(&registry, Chain::ArbitrumOne);
    let v2_factory = arb_venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::UniV2Factory)
        .unwrap()
        .factory_or_vault;
    let v3_factory = arb_venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::UniV3Factory)
        .unwrap()
        .factory_or_vault;
    let lb_factory = arb_venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::LiquidityBookFactory)
        .unwrap()
        .factory_or_vault;
    let curve_meta = arb_venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::CurveMetaRegistry)
        .unwrap()
        .factory_or_vault;
    let woo_venue = arb_venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::WooFiPool)
        .unwrap();
    let woo_router = woo_venue.router.unwrap_or(woo_venue.factory_or_vault);

    let p_v2_direct = address!("2000000000000000000000000000000000000001");
    let p_hub_hub = address!("2000000000000000000000000000000000000007");
    let p_v3_hub = address!("2000000000000000000000000000000000000002");
    let p_lb_hub = address!("2000000000000000000000000000000000000003");
    let p_curve_direct = address!("2000000000000000000000000000000000000004");
    let p_woo_pool = address!("2000000000000000000000000000000000000005");
    let p_woo_oracle = address!("2000000000000000000000000000000000000006");

    let mut rpc = Wave2cMockRpc::default();
    rpc.register_block(hdr);

    // Token decimals
    for (tok, dec) in [
        (custom_src, 18u8),
        (custom_dst, 18u8),
        (ARB_WETH, 18u8),
        (ARB_USDC, 6u8),
    ] {
        rpc.answer(
            tok,
            erc20_ext::decimalsCall {}.abi_encode(),
            erc20_ext::decimalsCall::abi_encode_returns(&dec),
        );
    }

    let hub_pair = if ARB_WETH < ARB_USDC {
        [ARB_WETH, ARB_USDC]
    } else {
        [ARB_USDC, ARB_WETH]
    };
    let [hub0, hub1] = hub_pair;
    rpc.answer(
        v2_factory,
        univ2_ext::getPairCall {
            tokenA: hub0,
            tokenB: hub1,
        }
        .abi_encode(),
        p_hub_hub.abi_encode(),
    );
    rpc.answer(
        p_hub_hub,
        univ2_ext::token0Call {}.abi_encode(),
        hub0.abi_encode(),
    );
    rpc.answer(
        p_hub_hub,
        univ2_ext::token1Call {}.abi_encode(),
        hub1.abi_encode(),
    );

    // 1. Direct pair (custom_src, custom_dst) on UniV2
    let (a_dir, b_dir) = if custom_src < custom_dst {
        (custom_src, custom_dst)
    } else {
        (custom_dst, custom_src)
    };
    rpc.answer(
        v2_factory,
        univ2_ext::getPairCall {
            tokenA: a_dir,
            tokenB: b_dir,
        }
        .abi_encode(),
        p_v2_direct.abi_encode(),
    );
    rpc.answer(
        p_v2_direct,
        univ2_ext::token0Call {}.abi_encode(),
        a_dir.abi_encode(),
    );
    rpc.answer(
        p_v2_direct,
        univ2_ext::token1Call {}.abi_encode(),
        b_dir.abi_encode(),
    );

    // 2. Hub-bridged pair (custom_src, ARB_WETH) on UniV3 (500 ppm tier)
    let (a_h1, b_h1) = if custom_src < ARB_WETH {
        (custom_src, ARB_WETH)
    } else {
        (ARB_WETH, custom_src)
    };
    rpc.answer(
        v3_factory,
        univ3_ext::getPoolCall {
            tokenA: a_h1,
            tokenB: b_h1,
            fee: Uint::<24, 1>::from(500u32),
        }
        .abi_encode(),
        p_v3_hub.abi_encode(),
    );
    rpc.answer(
        p_v3_hub,
        univ2_ext::token0Call {}.abi_encode(),
        a_h1.abi_encode(),
    );
    rpc.answer(
        p_v3_hub,
        univ2_ext::token1Call {}.abi_encode(),
        b_h1.abi_encode(),
    );
    rpc.answer(
        p_v3_hub,
        univ3_ext::feeCall {}.abi_encode(),
        U256::from(500u32).abi_encode(),
    );
    rpc.answer(
        p_v3_hub,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        I256::try_from(10i32).unwrap().abi_encode(),
    );

    // 3. Hub-bridged pair (ARB_WETH, custom_dst) on Trader Joe Liquidity Book
    let (a_h2, b_h2) = if ARB_WETH < custom_dst {
        (ARB_WETH, custom_dst)
    } else {
        (custom_dst, ARB_WETH)
    };
    rpc.answer(
        lb_factory,
        discrete_bin_ext::getAllLBPairsCall {
            tokenX: a_h2,
            tokenY: b_h2,
        }
        .abi_encode(),
        discrete_bin_ext::getAllLBPairsCall::abi_encode_returns(&vec![
            discrete_bin_ext::LBPairInformation {
                binStep: 20,
                lbPair: p_lb_hub,
                createdByOwner: true,
                ignoredForRouting: false,
            },
        ]),
    );
    rpc.answer(
        p_lb_hub,
        discrete_bin_ext::getTokenXCall {}.abi_encode(),
        a_h2.abi_encode(),
    );
    rpc.answer(
        p_lb_hub,
        discrete_bin_ext::getTokenYCall {}.abi_encode(),
        b_h2.abi_encode(),
    );
    rpc.answer(
        p_lb_hub,
        discrete_bin_ext::getBinStepCall {}.abi_encode(),
        discrete_bin_ext::getBinStepCall::abi_encode_returns(&20u16),
    );

    // 4. Direct pair on Curve MetaRegistry
    rpc.answer(
        curve_meta,
        curve_ng_ext::find_pools_for_coinsCall {
            _from: a_dir,
            _to: b_dir,
        }
        .abi_encode(),
        curve_ng_ext::find_pools_for_coinsCall::abi_encode_returns(&vec![p_curve_direct]),
    );
    rpc.answer(
        curve_meta,
        curve_ng_ext::get_coinsCall {
            pool: p_curve_direct,
        }
        .abi_encode(),
        curve_ng_ext::get_coinsCall::abi_encode_returns(&vec![a_dir, b_dir]),
    );

    // 5. WOOFi router -> wooPool -> quoteToken(ARB_USDC) + wooracle
    rpc.answer(
        woo_router,
        pmm_ext::wooPoolCall {}.abi_encode(),
        p_woo_pool.abi_encode(),
    );
    rpc.answer(
        p_woo_pool,
        pmm_ext::quoteTokenCall {}.abi_encode(),
        ARB_USDC.abi_encode(),
    );
    rpc.answer(
        p_woo_pool,
        pmm_ext::wooracleCall {}.abi_encode(),
        p_woo_oracle.abi_encode(),
    );
    rpc.answer(
        p_woo_pool,
        pmm_ext::tokenInfosCall { token: custom_src }.abi_encode(),
        pmm_ext::tokenInfosCall::abi_encode_returns(&pmm_ext::tokenInfosReturn {
            reserve: Uint::<192, 3>::from(1_000_000_000_000_000_000u128),
            feeRate: 25,
            maxGamma: 123_000_000_000,
            maxNotionalSwap: 1_000_000_000,
        }),
    );

    let rpc_arc = Arc::new(RwLock::new(rpc));
    let client = serve_mock(Chain::ArbitrumOne, Arc::clone(&rpc_arc)).await;

    let req = PairDiscoveryRequest::new(Chain::ArbitrumOne, custom_src, custom_dst);
    let report = discover_pools_for_pair(&client, &hdr, &registry, None, &req)
        .await
        .unwrap();

    assert!(report.pools.iter().any(|seed| matches!(seed,
        PoolSeed::UniV2 { address, token0, token1, .. }
            if *address == p_hub_hub && [*token0, *token1] == hub_pair)));
    let discovered_addrs: BTreeSet<Address> = report
        .pools
        .iter()
        .filter_map(PoolSeed::fee_cap_address)
        .collect();
    for expected in [p_v2_direct, p_v3_hub, p_lb_hub, p_curve_direct, p_woo_pool] {
        assert!(
            discovered_addrs.contains(&expected),
            "expected pair-directed discovery to find {expected}; found {discovered_addrs:?}"
        );
        assert!(
            report.venue_meta.contains_key(&expected),
            "expected PoolVenueMeta attached for {expected}"
        );
    }

    // Verify Multicall3 batching kept RPC count compact (not O(N_venues * N_pairs)).
    let mc_count = rpc_arc.read().multicall_calls.load(Ordering::SeqCst);
    assert!(
        mc_count <= 20,
        "pair-directed discovery must batch into a few Multicall3 calls, got {mc_count}"
    );

    // Moving the same non-hub token from source to destination and changing the
    // hub must leave the entire ordered discovery payload unchanged.
    let from = PairDiscoveryRequest::new(hdr.chain, custom_src, ARB_WETH);
    let to = PairDiscoveryRequest::new(hdr.chain, ARB_USDC, custom_src);
    let first = discover_pools_for_pair(&client, &hdr, &registry, None, &from)
        .await
        .unwrap();
    let second = discover_pools_for_pair(&client, &hdr, &registry, None, &to)
        .await
        .unwrap();
    assert!(first.venue_meta.contains_key(&p_hub_hub));
    assert!(first.venue_meta.contains_key(&p_v3_hub));
    assert!(!first.venue_meta.contains_key(&p_v2_direct));
    assert_eq!(first.pools, second.pools);
    assert_eq!(first.tokens, second.tokens);
    assert_eq!(first.fee_caps, second.fee_caps);
    assert_eq!(first.venue_meta, second.venue_meta);
}

// ============================================================================
// 3. Mode-2 Upgrades: SolidlyFactoryRegistry, Tail Pagination, Balancer V3
//    ERC-4626 Buffers, Convex Booster -> Curve LP, UniV4 Dynamic-Fee Hooks
// ============================================================================

#[tokio::test]
async fn mode2_upgrades_dynamic_solidly_tail_pagination_balancer_buffers_convex_and_v4_dynamic_fee()
{
    const V4_HOOKS: &[Address] = &[address!("3500000000000000000000000000000000000080")];
    let registry = load_registry();
    let bh = keccak256(b"wave2c-mode2-base");
    let hdr = make_header(Chain::Base, 30_000_000, bh);

    let base_venues = composed_venues_for_chain(&registry, Chain::Base);
    let v2_factory = base_venues
        .iter()
        .find(|v| {
            v.protocol_id == ProtocolId::UniswapV2
                && v.discovery_adapter == DiscoveryAdapterKind::UniV2Factory
        })
        .unwrap()
        .factory_or_vault;
    let solidly_registry = base_venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::SolidlyFactoryRegistry)
        .unwrap()
        .factory_or_vault;
    let bal_v3_vault = base_venues
        .iter()
        .find(|v| {
            v.protocol_id == ProtocolId::BalancerV3
                && v.discovery_adapter == DiscoveryAdapterKind::BalancerV3Vault
        })
        .unwrap()
        .factory_or_vault;
    let v4_mgr = base_venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::UniV4Singleton)
        .unwrap()
        .factory_or_vault;

    let mut rpc = Wave2cMockRpc::default();
    rpc.register_block(hdr);

    // 3a. Tail pagination: UniV2 factory has 10 pools; max_pools_per_factory = 3 -> must fetch indices 7, 8, 9!
    rpc.answer(
        v2_factory,
        univ2_ext::allPairsLengthCall {}.abi_encode(),
        U256::from(10u64).abi_encode(),
    );
    let mut tail_pools = Vec::new();
    for idx in 0u64..10 {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x31;
        bytes[19] = u8::try_from(idx + 1).unwrap();
        let p = Address::from(bytes);
        rpc.answer(
            v2_factory,
            univ2_ext::allPairsCall {
                index: U256::from(idx),
            }
            .abi_encode(),
            p.abi_encode(),
        );
        rpc.answer(
            p,
            univ2_ext::token0Call {}.abi_encode(),
            BASE_WETH.abi_encode(),
        );
        rpc.answer(
            p,
            univ2_ext::token1Call {}.abi_encode(),
            BASE_USDC.abi_encode(),
        );
        if idx >= 7 {
            tail_pools.push(p);
        }
    }

    // 3b. Dynamic SolidlyFactoryRegistry.poolFactories() returning a brand-new dynamic factory
    let dyn_solidly_factory = address!("3200000000000000000000000000000000000001");
    let dyn_solidly_pool = address!("3200000000000000000000000000000000000002");
    rpc.answer(
        solidly_registry,
        solidly_v2_ext::poolFactoriesCall {}.abi_encode(),
        solidly_v2_ext::poolFactoriesCall::abi_encode_returns(&vec![dyn_solidly_factory]),
    );
    let aero_registry = base_venues
        .iter()
        .find(|v| {
            v.discovery_adapter == DiscoveryAdapterKind::SolidlyFactoryRegistry
                && v.protocol_id == ProtocolId::AeroMetaDex
        })
        .unwrap()
        .factory_or_vault;
    rpc.answer(
        aero_registry,
        solidly_v2_ext::targetFactoriesCall {}.abi_encode(),
        solidly_v2_ext::targetFactoriesCall::abi_encode_returns(&vec![dyn_solidly_factory]),
    );
    for (token_a, token_b) in [(BASE_WETH, BASE_USDC), (BASE_USDC, BASE_WETH)] {
        rpc.answer(
            dyn_solidly_factory,
            solidly_v2_ext::getPoolCall {
                tokenA: token_a,
                tokenB: token_b,
                stable: true,
            }
            .abi_encode(),
            dyn_solidly_pool.abi_encode(),
        );
    }
    rpc.answer(
        dyn_solidly_factory,
        slipstream_ext::allPoolsLengthCall {}.abi_encode(),
        U256::from(1u64).abi_encode(),
    );
    rpc.answer(
        dyn_solidly_factory,
        solidly_v2_ext::allPoolsCall { index: U256::ZERO }.abi_encode(),
        dyn_solidly_pool.abi_encode(),
    );
    rpc.answer(
        dyn_solidly_pool,
        univ2_ext::token0Call {}.abi_encode(),
        BASE_WETH.abi_encode(),
    );
    rpc.answer(
        dyn_solidly_pool,
        univ2_ext::token1Call {}.abi_encode(),
        BASE_USDC.abi_encode(),
    );
    rpc.answer(
        dyn_solidly_pool,
        solidly_v2_ext::stableCall {}.abi_encode(),
        true.abi_encode(),
    );

    let v2_vault = base_venues
        .iter()
        .find(|venue| venue.discovery_adapter == DiscoveryAdapterKind::BalancerV2Vault)
        .unwrap()
        .factory_or_vault;
    let bal_v2_pool = address!("3300000000000000000000000000000000000003");
    let bal_v2_id = keccak256(b"cold Balancer V2 pool");
    rpc.logs.push((
        29_999_901,
        v2_vault,
        vec![
            balancer_ext::PoolRegistered::SIGNATURE_HASH,
            bal_v2_id,
            B256::left_padding_from(bal_v2_pool.as_slice()),
        ],
        U256::ZERO.abi_encode(),
    ));
    rpc.answer(
        v2_vault,
        balancer_ext::getPoolTokensCall { poolId: bal_v2_id }.abi_encode(),
        balancer_ext::getPoolTokensCall::abi_encode_returns(&balancer_ext::getPoolTokensReturn {
            tokens: vec![BASE_WETH, BASE_USDC],
            balances: vec![U256::from(1_000_000); 2],
            lastChangeBlock: U256::ZERO,
        }),
    );
    // 3c. Balancer V3 PoolInitialized + ERC-4626 buffer auto-discovery
    let bal_v3_pool = address!("3300000000000000000000000000000000000001");
    let yield_buffer_tok = address!("3300000000000000000000000000000000000002");
    rpc.logs.push((
        29_999_900,
        bal_v3_vault,
        vec![
            balancer_ext::PoolInitialized::SIGNATURE_HASH,
            B256::left_padding_from(bal_v3_pool.as_slice()),
        ],
        Vec::new(),
    ));
    rpc.answer(
        bal_v3_vault,
        balancer_ext::getPoolTokenInfoCall { pool: bal_v3_pool }.abi_encode(),
        balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
            &balancer_ext::getPoolTokenInfoReturn {
                tokens: vec![yield_buffer_tok, BASE_USDC],
                tokenInfo: vec![
                    balancer_ext::TokenInfo {
                        tokenType: 2,
                        rateProvider: Address::ZERO,
                        paysYieldFees: false,
                    },
                    balancer_ext::TokenInfo {
                        tokenType: 0,
                        rateProvider: Address::ZERO,
                        paysYieldFees: false,
                    },
                ],
                balancesRaw: vec![U256::from(1_000_000u64), U256::from(1_000_000u64)],
                lastBalancesLiveScaled18: vec![
                    U256::from(1_000_000_000_000_000_000u128),
                    U256::from(1_000_000_000_000_000_000u128),
                ],
            },
        ),
    );
    // `yield_buffer_tok.asset()` -> BASE_WETH triggers ERC-4626 buffer auto-discovery!
    rpc.answer(
        yield_buffer_tok,
        erc4626_abi::assetCall {}.abi_encode(),
        BASE_WETH.abi_encode(),
    );

    // 3d. Uniswap v4 dynamic-fee (0x800000) + hooked pool admitted (NOT blindly dropped!)
    let v4_hook = V4_HOOKS[0];
    let v4_key = UniV4PoolKey {
        currency0: AddressBytes::from(BASE_WETH),
        currency1: AddressBytes::from(BASE_USDC),
        fee: UNIV4_DYNAMIC_FEE_FLAG,
        tick_spacing: 60,
        hooks: AddressBytes::from(v4_hook),
    };
    let v4_pool_id = compute_univ4_pool_id(&v4_key).unwrap();
    rpc.logs.push((
        29_999_950,
        v4_mgr,
        vec![
            uni_v4_abi::Initialize::SIGNATURE_HASH,
            v4_pool_id,
            B256::left_padding_from(BASE_WETH.as_slice()),
            B256::left_padding_from(BASE_USDC.as_slice()),
        ],
        (
            U256::from(UNIV4_DYNAMIC_FEE_FLAG),
            I256::try_from(60i32).unwrap(),
            v4_hook,
            U256::from(1u128 << 96),
            I256::ZERO,
        )
            .abi_encode(),
    ));

    let plain_v4 = UniV4PoolKey {
        fee: 500,
        hooks: AddressBytes::default(),
        ..v4_key
    };
    rpc.logs.push((
        29_999_951,
        v4_mgr,
        vec![
            uni_v4_abi::Initialize::SIGNATURE_HASH,
            compute_univ4_pool_id(&plain_v4).unwrap(),
            B256::left_padding_from(BASE_WETH.as_slice()),
            B256::left_padding_from(BASE_USDC.as_slice()),
        ],
        (
            U256::from(500),
            I256::try_from(60i32).unwrap(),
            Address::ZERO,
            U256::from(1u128 << 96),
            I256::ZERO,
        )
            .abi_encode(),
    ));

    // Token decimals
    for (tok, dec) in [
        (BASE_WETH, 18u8),
        (BASE_USDC, 6u8),
        (yield_buffer_tok, 18u8),
    ] {
        rpc.answer(
            tok,
            erc20_ext::decimalsCall {}.abi_encode(),
            erc20_ext::decimalsCall::abi_encode_returns(&dec),
        );
    }

    let client = serve_mock(Chain::Base, Arc::new(RwLock::new(rpc))).await;
    let empty_store_dir = TempDir::new().unwrap();
    let empty_store = IndexerStore::open(empty_store_dir.path()).unwrap();
    assert_eq!(
        empty_store.load_discovered_pools(Chain::Base).unwrap(),
        Vec::<hpm_indexer::PersistedDiscoveredPool>::new(),
    );
    let mut pair = PairDiscoveryRequest::new(Chain::Base, BASE_WETH, BASE_USDC);
    pair.hubs.push(yield_buffer_tok);
    let cold = discover_pools_for_pair(&client, &hdr, &registry, Some(&empty_store), &pair)
        .await
        .unwrap();
    assert!(cold.pools.iter().any(|seed| matches!(seed,
        PoolSeed::Balancer { address, vault_binding: BalancerVaultBinding::V2 { pool_id, .. }, .. }
            if *address == bal_v2_pool && *pool_id == bal_v2_id)));
    assert!(
        cold.pools.iter().any(
            |seed| matches!(seed, PoolSeed::Balancer { address, .. } if *address == bal_v3_pool)
        )
    );
    assert!(cold.pools.iter().any(
        |seed| matches!(seed, PoolSeed::AeroV2 { address, .. } if *address == dyn_solidly_pool)
    ));
    assert!(
        cold.pools
            .iter()
            .any(|seed| matches!(seed, PoolSeed::UniV4 { pool_key, .. } if pool_key.fee == 500))
    );

    let cfg = PoolDiscoveryConfig {
        from_block: Some(29_999_800),
        max_pools_per_factory: 3,
        allowlisted_v4_hooks: V4_HOOKS,
        admit_v4_dynamic_fee_hooks: true,
        ..PoolDiscoveryConfig::new(Chain::Base)
    };
    let report = discover_chain_pools(&client, &hdr, &registry, None, &cfg)
        .await
        .unwrap();

    // Assert tail pagination selected newest indices 7, 8, 9 (and NOT index 0!).
    let found_v2: BTreeSet<Address> = report
        .pools
        .iter()
        .filter_map(|p| match p {
            PoolSeed::UniV2 { address, .. } => Some(*address),
            _ => None,
        })
        .collect();
    let expected_tail: BTreeSet<Address> = tail_pools.into_iter().collect();
    assert_eq!(
        found_v2, expected_tail,
        "tail pagination must pick newest 3 pools (indices 7, 8, 9)"
    );

    // Assert dynamic SolidlyFactoryRegistry pool was discovered.
    assert!(
        report
            .pools
            .iter()
            .any(|p| matches!(p, PoolSeed::AeroV2 { address, .. } if *address == dyn_solidly_pool)),
        "SolidlyFactoryRegistry.poolFactories() must discover dynamic pool"
    );

    // Assert Balancer V3 pool AND auto-discovered ERC-4626 buffer vault were both emitted.
    assert!(
        report
            .pools
            .iter()
            .any(|p| matches!(p, PoolSeed::Balancer { address, .. } if *address == bal_v3_pool)),
        "Balancer V3 pool must be discovered"
    );
    assert!(
        report.pools.iter().any(|p| matches!(
            p,
            PoolSeed::Erc4626 { vault, asset, .. }
                if *vault == yield_buffer_tok && *asset == BASE_WETH
        )),
        "Balancer V3 ERC-4626 yield buffer must be auto-discovered"
    );

    // Assert UniV4 dynamic-fee hooked pool was admitted with AllowlistedDeterministic policy!
    assert!(
        report.pools.iter().any(|p| matches!(
            p,
            PoolSeed::UniV4 {
                pool_key,
                hook_policy: HookPolicy::AllowlistedDeterministic(_),
                ..
            } if pool_key.fee == UNIV4_DYNAMIC_FEE_FLAG && pool_key.hooks.to_address() == v4_hook
        )),
        "UniV4 dynamic-fee hooked pool must be admitted when admit_v4_dynamic_fee_hooks=true"
    );

    // 3e. Ethereum Mainnet: Convex Booster poolLength/poolInfo -> Curve MetaRegistry.get_pool_from_lp_token
    let eth_bh = keccak256(b"wave2c-mode2-eth-convex");
    let eth_hdr = make_header(Chain::EthereumMainnet, 22_000_000, eth_bh);
    let eth_venues = composed_venues_for_chain(&registry, Chain::EthereumMainnet);
    let convex_booster = eth_venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::ConvexBooster)
        .unwrap()
        .factory_or_vault;
    let eth_curve_meta = eth_venues
        .iter()
        .find(|v| v.discovery_adapter == DiscoveryAdapterKind::CurveMetaRegistry)
        .unwrap()
        .factory_or_vault;

    let convex_lp = address!("3400000000000000000000000000000000000001");
    let convex_curve_pool = address!("3400000000000000000000000000000000000002");
    let mut eth_rpc = Wave2cMockRpc::default();
    eth_rpc.register_block(eth_hdr);
    eth_rpc.answer(
        convex_booster,
        convex_ext::poolLengthCall {}.abi_encode(),
        U256::from(1u64).abi_encode(),
    );
    eth_rpc.answer(
        convex_booster,
        convex_ext::poolInfoCall { pid: U256::ZERO }.abi_encode(),
        convex_ext::poolInfoCall::abi_encode_returns(&convex_ext::poolInfoReturn {
            lptoken: convex_lp,
            token: address!("3400000000000000000000000000000000000003"),
            gauge: address!("3400000000000000000000000000000000000004"),
            crvRewards: address!("3400000000000000000000000000000000000005"),
            stash: Address::ZERO,
            shutdown: false,
        }),
    );
    eth_rpc.answer(
        eth_curve_meta,
        curve_ng_ext::get_pool_from_lp_tokenCall { _token: convex_lp }.abi_encode(),
        convex_curve_pool.abi_encode(),
    );
    eth_rpc.answer(
        eth_curve_meta,
        curve_ng_ext::get_coinsCall {
            pool: convex_curve_pool,
        }
        .abi_encode(),
        curve_ng_ext::get_coinsCall::abi_encode_returns(&vec![ETH_WETH, ETH_USDC]),
    );
    eth_rpc.answer(
        ETH_WETH,
        erc20_ext::decimalsCall {}.abi_encode(),
        erc20_ext::decimalsCall::abi_encode_returns(&18u8),
    );
    eth_rpc.answer(
        ETH_USDC,
        erc20_ext::decimalsCall {}.abi_encode(),
        erc20_ext::decimalsCall::abi_encode_returns(&6u8),
    );
    let eth_client = serve_mock(Chain::EthereumMainnet, Arc::new(RwLock::new(eth_rpc))).await;
    let eth_cfg = PoolDiscoveryConfig {
        from_block: Some(21_999_900),
        max_pools_per_factory: 3,
        ..PoolDiscoveryConfig::new(Chain::EthereumMainnet)
    };
    let eth_report = discover_chain_pools(&eth_client, &eth_hdr, &registry, None, &eth_cfg)
        .await
        .unwrap();
    assert!(eth_report.pools.iter().any(|seed| matches!(seed,
        PoolSeed::ConvexBooster { pid: 0, lp_token, underlying_curve_pool, .. }
            if *lp_token == convex_lp && *underlying_curve_pool == convex_curve_pool)));
    assert!(
        eth_report.pools.iter().any(
            |p| matches!(p, PoolSeed::CurveNg { address, .. } if *address == convex_curve_pool)
        ),
        "Convex Booster must resolve underlying Curve pool via MetaRegistry"
    );
}

// ============================================================================
// 4. Batched Bytecode Verification + EIP-1167 Dedup + Store Persistence
// ============================================================================

#[tokio::test]
async fn batched_bytecode_verification_eip1167_dedup_and_store_persistence() {
    let bh = keccak256(b"wave2c-bytecode-dedup");
    let hdr = make_header(Chain::Base, 31_000_000, bh);

    let impl_valid = address!("4100000000000000000000000000000000000001");
    let impl_empty = address!("4100000000000000000000000000000000000002");
    let proxy_a = address!("4200000000000000000000000000000000000001");
    let proxy_b = address!("4200000000000000000000000000000000000002");
    let proxy_bad = address!("4200000000000000000000000000000000000003");
    let plain_pool = address!("4200000000000000000000000000000000000004");

    // Sanity-check EIP-1167 parser helper directly.
    assert_eq!(
        extract_eip1167_implementation(&eip1167_proxy_code(impl_valid)),
        Some(impl_valid)
    );
    assert_eq!(extract_eip1167_implementation(&[0x60, 0x80, 0x00]), None);

    let mut rpc = Wave2cMockRpc::default();
    rpc.register_block(hdr);
    rpc.set_code(impl_valid, vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x01]);
    // impl_empty has NO bytecode -> proxy_bad MUST be rejected!
    rpc.set_code(proxy_a, eip1167_proxy_code(impl_valid));
    rpc.set_code(proxy_b, eip1167_proxy_code(impl_valid));
    rpc.set_code(proxy_bad, eip1167_proxy_code(impl_empty));
    rpc.set_default_code(plain_pool);

    for p in [proxy_a, proxy_b, proxy_bad, plain_pool] {
        rpc.answer(
            p,
            uni_v2_abi::getReservesCall {}.abi_encode(),
            (
                U256::from(10_000_000u64),
                U256::from(10_000_000u64),
                U256::from(1u64),
            )
                .abi_encode(),
        );
        rpc.answer(
            p,
            univ2_ext::token0Call {}.abi_encode(),
            BASE_WETH.abi_encode(),
        );
        rpc.answer(
            p,
            univ2_ext::token1Call {}.abi_encode(),
            BASE_USDC.abi_encode(),
        );
    }

    let rpc_arc = Arc::new(RwLock::new(rpc));
    let client = serve_mock(Chain::Base, Arc::clone(&rpc_arc)).await;
    let tmp = TempDir::new().unwrap();
    let store = IndexerStore::open(tmp.path()).unwrap();

    let tokens = vec![
        token_seed(BASE_WETH, 18, HubTokenClass::Hub),
        token_seed(BASE_USDC, 6, HubTokenClass::Hub),
    ];
    let mk_seed = |address| PoolSeed::UniV2 {
        address,
        token0: BASE_WETH,
        token1: BASE_USDC,
        fee_bps: 30,
        gas_overhead: 90_000,
        expected_codehash: None,
    };
    let all_seeds = vec![
        mk_seed(proxy_a),
        mk_seed(proxy_b),
        mk_seed(proxy_bad),
        mk_seed(plain_pool),
    ];
    let fee_caps = BTreeMap::from([
        (proxy_a, 3_000),
        (proxy_b, 3_000),
        (proxy_bad, 3_000),
        (plain_pool, 3_000),
    ]);
    let cfg = HydrationConfig {
        tick_mode: TickHydrationMode::HeaderOnly,
        bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
        ..HydrationConfig::new(Chain::Base)
    };
    let req = HydrationRequest {
        config: cfg,
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &all_seeds,
        fee_caps: &fee_caps,
        registry: None,
    };

    // Pass 1 (cold store): proxy_a, proxy_b, plain_pool hydrate; proxy_bad rejected!
    let report1 = hydrate_pool_snapshot_with_store(&client, &hdr, &req, Some(&store), None)
        .await
        .unwrap();
    assert_eq!(report1.hydrated_pools, 3);
    assert_eq!(report1.rejected_pools.len(), 1);
    assert_eq!(report1.rejected_pools[0].address, proxy_bad);

    // Confirm EIP-1167 implementation `impl_valid` was deduplicated (queried ONCE for 2 proxies).
    let impl_queries = rpc_arc
        .read()
        .get_code_addrs
        .read()
        .iter()
        .filter(|&&a| a == impl_valid)
        .count();
    assert_eq!(
        impl_queries, 1,
        "shared EIP-1167 implementation must be queried once across multiple clones"
    );

    // Confirm verified codehashes were persisted to IndexerStore!
    let persisted = store
        .get_verified_codehashes_batch(Chain::Base, &[proxy_a, proxy_b, plain_pool, proxy_bad])
        .unwrap();
    assert_eq!(persisted.len(), 3);
    assert_eq!(
        persisted.get(&proxy_a).unwrap().eip1167_impl,
        Some(AddressBytes::from(impl_valid))
    );
    assert!(!persisted.contains_key(&proxy_bad));

    // Pass 2 (warm store, valid pools only): ZERO `eth_getCode` RPC calls!
    rpc_arc.read().get_code_calls.store(0, Ordering::SeqCst);
    let valid_seeds = vec![mk_seed(proxy_a), mk_seed(proxy_b), mk_seed(plain_pool)];
    let req2 = HydrationRequest {
        config: cfg,
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &valid_seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let report2 = hydrate_pool_snapshot_with_store(&client, &hdr, &req2, Some(&store), None)
        .await
        .unwrap();
    assert_eq!(report2.hydrated_pools, 3);
    assert_eq!(
        rpc_arc.read().get_code_calls.load(Ordering::SeqCst),
        0,
        "warm IndexerStore codehash cache must issue 0 eth_getCode calls"
    );
}

// ============================================================================
// 5. Tier-1 Header Hydration Across ALL 14 PoolKindTag Families + PoolVenueMeta
// ============================================================================

#[tokio::test]
async fn tier1_header_hydration_all_14_pool_families_and_venue_meta_population() {
    let bh = keccak256(b"wave2c-all-14-families");
    let hdr = make_header(Chain::Base, 32_000_000, bh);

    let p_v2 = address!("5000000000000000000000000000000000000001");
    let p_aero_v2 = address!("5000000000000000000000000000000000000002");
    let p_v3 = address!("5000000000000000000000000000000000000003");
    let p_aero_cl = address!("5000000000000000000000000000000000000004");
    let p_v4_mgr = address!("5000000000000000000000000000000000000005");
    let p_v4_view = address!("5000000000000000000000000000000000000006");
    let p_v4_hook = address!("5500000000000000000000000000000000000080");
    let p_curve_ng = address!("5000000000000000000000000000000000000007");
    let p_bal_vault = address!("5000000000000000000000000000000000000008");
    let p_bal = address!("5000000000000000000000000000000000000009");
    let p_pendle = address!("500000000000000000000000000000000000000a");
    let p_pendle_router = address!("500000000000000000000000000000000000000b");
    let p_vault = address!("500000000000000000000000000000000000000c");
    let p_curve_crypto = address!("500000000000000000000000000000000000000d");
    let p_gyro = address!("500000000000000000000000000000000000000e");
    let p_bin = address!("500000000000000000000000000000000000000f");
    let p_pmm = address!("5000000000000000000000000000000000000010");
    let p_shifted = address!("5000000000000000000000000000000000000011");

    let wad = U256::from(1_000_000_000_000_000_000u128);
    let sqrt1 = U256::from(1u128 << 96);

    let mut rpc = Wave2cMockRpc::default();
    rpc.register_block(hdr);
    for addr in [
        p_v2,
        p_aero_v2,
        p_v3,
        p_aero_cl,
        p_v4_mgr,
        p_v4_view,
        p_v4_hook,
        p_curve_ng,
        p_bal,
        p_pendle,
        p_vault,
        p_curve_crypto,
        p_gyro,
        p_bin,
        p_pmm,
        p_shifted,
    ] {
        rpc.set_default_code(addr);
    }

    // 1. UniV2
    rpc.answer(
        p_v2,
        uni_v2_abi::getReservesCall {}.abi_encode(),
        (
            U256::from(5_000_000u64),
            U256::from(5_000_000u64),
            U256::from(1u64),
        )
            .abi_encode(),
    );
    rpc.answer(
        p_v2,
        univ2_ext::token0Call {}.abi_encode(),
        BASE_WETH.abi_encode(),
    );
    rpc.answer(
        p_v2,
        univ2_ext::token1Call {}.abi_encode(),
        BASE_USDC.abi_encode(),
    );

    // 2. AeroV2
    rpc.answer(
        p_aero_v2,
        solidly_v2_abi::getReservesCall {}.abi_encode(),
        (
            U256::from(5_000_000u64),
            U256::from(7_000_000u64),
            U256::from(1u64),
        )
            .abi_encode(),
    );
    rpc.answer(
        p_aero_v2,
        solidly_v2_ext::stableCall {}.abi_encode(),
        false.abi_encode(),
    );

    // 3. UniV3
    rpc.answer(
        p_v3,
        uni_v3_abi::slot0Call {}.abi_encode(),
        (sqrt1, I256::ZERO, 0u16, 1u16, 1u16, U256::ZERO, true).abi_encode(),
    );
    rpc.answer(
        p_v3,
        univ3_ext::liquidityCall {}.abi_encode(),
        10_000_000u128.abi_encode(),
    );
    rpc.answer(
        p_v3,
        univ3_ext::feeCall {}.abi_encode(),
        U256::from(500u32).abi_encode(),
    );
    rpc.answer(
        p_v3,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        I256::try_from(10i32).unwrap().abi_encode(),
    );

    // 4. AeroCl + Aero.xyz DynamicSwapFeeHook.dynamicFeeConfig on Base!
    rpc.answer(
        p_aero_cl,
        slipstream_ext::slot0Call {}.abi_encode(),
        (sqrt1, I256::ZERO, 0u16, 1u16, 1u16, true).abi_encode(),
    );
    rpc.answer(
        p_aero_cl,
        univ3_ext::liquidityCall {}.abi_encode(),
        8_000_000u128.abi_encode(),
    );
    rpc.answer(
        p_aero_cl,
        univ3_ext::feeCall {}.abi_encode(),
        U256::from(400u32).abi_encode(),
    );
    rpc.answer(
        p_aero_cl,
        univ3_ext::tickSpacingCall {}.abi_encode(),
        I256::try_from(50i32).unwrap().abi_encode(),
    );
    rpc.answer(
        AERO_DYNAMIC_SWAP_FEE_HOOK_BASE,
        solidly_v2_ext::dynamicFeeConfigCall { _pool: p_aero_cl }.abi_encode(),
        solidly_v2_ext::dynamicFeeConfigCall::abi_encode_returns(
            &solidly_v2_ext::dynamicFeeConfigReturn {
                _baseFee: Uint::<24, 1>::from(650u32),
                _feeCap: Uint::<24, 1>::from(2_500u32),
                _scalingFactor: 10_000,
                _initialFeeEnabled: false,
                _initialFee: Uint::<24, 1>::ZERO,
            },
        ),
    );

    // 5. UniV4 with dynamic lpFee (1_200 ppm)
    let v4_key = UniV4PoolKey {
        currency0: AddressBytes::from(BASE_WETH),
        currency1: AddressBytes::from(BASE_USDC),
        fee: UNIV4_DYNAMIC_FEE_FLAG,
        tick_spacing: 60,
        hooks: AddressBytes::from(address!("5500000000000000000000000000000000000080")),
    };
    let v4_id = compute_univ4_pool_id(&v4_key).unwrap();
    rpc.answer(
        p_v4_view,
        uni_v4_abi::getSlot0Call { poolId: v4_id }.abi_encode(),
        (sqrt1, I256::ZERO, U256::ZERO, U256::from(1_200u32)).abi_encode(),
    );
    rpc.answer(
        p_v4_view,
        uni_v4_abi::getLiquidityCall { poolId: v4_id }.abi_encode(),
        6_000_000u128.abi_encode(),
    );

    // 6. CurveNg
    rpc.answer(
        p_curve_ng,
        curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
        wad.abi_encode(),
    );
    rpc.answer(
        p_curve_ng,
        curve_ng_ext::balancesCall {
            i: U256::from(1u64),
        }
        .abi_encode(),
        wad.abi_encode(),
    );
    rpc.answer(
        p_curve_ng,
        curve_ng_ext::stored_ratesCall {}.abi_encode(),
        curve_ng_ext::stored_ratesCall::abi_encode_returns(&vec![wad, wad]),
    );
    rpc.answer(
        p_curve_ng,
        curve_ng_ext::initial_ACall {}.abi_encode(),
        U256::from(20_000u64).abi_encode(),
    );
    rpc.answer(
        p_curve_ng,
        curve_ng_ext::future_ACall {}.abi_encode(),
        U256::from(20_000u64).abi_encode(),
    );
    rpc.answer(
        p_curve_ng,
        curve_ng_ext::initial_A_timeCall {}.abi_encode(),
        U256::ZERO.abi_encode(),
    );
    rpc.answer(
        p_curve_ng,
        curve_ng_ext::future_A_timeCall {}.abi_encode(),
        U256::ZERO.abi_encode(),
    );
    rpc.answer(
        p_curve_ng,
        curve_ng_ext::feeCall {}.abi_encode(),
        U256::from(4_000_000u64).abi_encode(),
    );
    rpc.answer(
        p_curve_ng,
        curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
        U256::from(20_000_000_000u64).abi_encode(),
    );
    rpc.answer(
        p_curve_ng,
        curve_ng_ext::admin_feeCall {}.abi_encode(),
        U256::from(5_000_000_000u64).abi_encode(),
    );

    // 7. Balancer V3 Stable with non-divisible amp_precision (value=250_500, precision=1_000)
    rpc.answer(
        p_bal_vault,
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
                balancesRaw: vec![wad, U256::from(1_000_000_000u64)],
                lastBalancesLiveScaled18: vec![wad, wad],
            },
        ),
    );
    rpc.answer(
        p_bal_vault,
        balancer_ext::getPoolTokenRatesCall { pool: p_bal }.abi_encode(),
        balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
            &balancer_ext::getPoolTokenRatesReturn {
                decimalScalingFactors: vec![U256::from(1u64), U256::from(1_000_000_000_000u64)],
                tokenRates: vec![wad, wad],
            },
        ),
    );
    rpc.answer(
        p_bal_vault,
        balancer_ext::getStaticSwapFeePercentageCall { pool: p_bal }.abi_encode(),
        U256::from(1_000_000_000_000_000u64).abi_encode(),
    );
    rpc.answer(
        p_bal,
        balancer_ext::getAmplificationParameterCall {}.abi_encode(),
        balancer_ext::getAmplificationParameterCall::abi_encode_returns(
            &balancer_ext::getAmplificationParameterReturn {
                value: U256::from(250_500u64),
                isUpdating: false,
                precision: U256::from(1_000u64),
            },
        ),
    );

    let surge_hook = address!("5000000000000000000000000000000000000050");
    rpc.answer(
        p_bal_vault,
        balancer_ext::getHooksConfigCall { pool: p_bal }.abi_encode(),
        (
            false, false, false, true, false, false, false, false, false, false, surge_hook,
        )
            .abi_encode(),
    );
    rpc.answer(
        surge_hook,
        balancer_ext::getMaxSurgeFeePercentageCall { pool: p_bal }.abi_encode(),
        U256::from(2_000_000_000_000_000u64).abi_encode(),
    );
    rpc.answer(
        surge_hook,
        balancer_ext::getSurgeThresholdPercentageCall { pool: p_bal }.abi_encode(),
        U256::from(300_000_000_000_000_000u64).abi_encode(),
    );

    // 8. Pendle
    rpc.answer(
        p_pendle,
        pendle_ext::readStateCall {
            router: p_pendle_router,
        }
        .abi_encode(),
        pendle_ext::readStateCall::abi_encode_returns(&pendle_ext::MarketState {
            totalPt: I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
            totalSy: I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
            totalLp: I256::try_from(1_000_000_000_000_000_000_i128).unwrap(),
            treasury: Address::repeat_byte(0xFE),
            scalarRoot: I256::try_from(50_000_000_000_000_000_000_i128).unwrap(),
            expiry: U256::from(BASE_TS + 86_400),
            lnFeeRateRoot: U256::from(1_000_000_000_000_000u64),
            reserveFeePercent: U256::from(80u64),
            lastLnImpliedRate: U256::from(50_000_000_000_000_000u64),
        }),
    );
    rpc.answer(
        BASE_WETH,
        pendle_abi::exchangeRateCall {}.abi_encode(),
        wad.abi_encode(),
    );

    // 9. ERC-4626
    rpc.answer(
        p_vault,
        erc4626_abi::totalAssetsCall {}.abi_encode(),
        wad.abi_encode(),
    );
    rpc.answer(
        p_vault,
        erc20_abi::totalSupplyCall {}.abi_encode(),
        wad.abi_encode(),
    );
    rpc.answer(
        p_vault,
        erc4626_abi::maxDepositCall {
            receiver: Address::ZERO,
        }
        .abi_encode(),
        wad.abi_encode(),
    );
    rpc.answer(
        BASE_WETH,
        erc20_abi::balanceOfCall { account: p_vault }.abi_encode(),
        wad.abi_encode(),
    );

    // 10. CurveCrypto (TwoCrypto-NG)
    rpc.answer(
        p_curve_crypto,
        curve_crypto_ext::future_A_gamma_timeCall {}.abi_encode(),
        U256::from(hdr.timestamp + 300).abi_encode(),
    );
    rpc.answer(
        p_curve_crypto,
        curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
        wad.abi_encode(),
    );
    rpc.answer(
        p_curve_crypto,
        curve_ng_ext::balancesCall {
            i: U256::from(1u64),
        }
        .abi_encode(),
        wad.abi_encode(),
    );
    rpc.answer(
        p_curve_crypto,
        curve_ng_ext::ACall {}.abi_encode(),
        U256::from(400_000u64).abi_encode(),
    );
    rpc.answer(
        p_curve_crypto,
        curve_crypto_ext::gammaCall {}.abi_encode(),
        U256::from(145_000_000_000_000u64).abi_encode(),
    );
    rpc.answer(
        p_curve_crypto,
        curve_crypto_ext::DCall {}.abi_encode(),
        U256::from(2_000_000_000_000_000_000u128).abi_encode(),
    );
    rpc.answer(
        p_curve_crypto,
        curve_crypto_ext::mid_feeCall {}.abi_encode(),
        U256::from(26_000_000u64).abi_encode(),
    );
    rpc.answer(
        p_curve_crypto,
        curve_crypto_ext::out_feeCall {}.abi_encode(),
        U256::from(45_000_000u64).abi_encode(),
    );
    rpc.answer(
        p_curve_crypto,
        curve_crypto_ext::fee_gammaCall {}.abi_encode(),
        U256::from(230_000_000_000_000u64).abi_encode(),
    );
    rpc.answer(
        p_curve_crypto,
        curve_crypto_ext::ADMIN_FEECall {}.abi_encode(),
        U256::from(5_000_000_000u64).abi_encode(),
    );
    rpc.answer(
        p_curve_crypto,
        curve_crypto_ext::price_scaleCall {}.abi_encode(),
        wad.abi_encode(),
    );

    // 11. GyroElliptic (Gyro2 on Balancer V3)
    rpc.answer(
        p_bal_vault,
        balancer_ext::getHooksConfigCall { pool: p_gyro }.abi_encode(),
        balancer_hooks(Address::ZERO),
    );
    rpc.answer(
        p_bal_vault,
        balancer_ext::getPoolTokenInfoCall { pool: p_gyro }.abi_encode(),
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
                balancesRaw: vec![wad, U256::from(1_000_000_000u64)],
                lastBalancesLiveScaled18: vec![wad, wad],
            },
        ),
    );
    rpc.answer(
        p_bal_vault,
        balancer_ext::getPoolTokenRatesCall { pool: p_gyro }.abi_encode(),
        balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
            &balancer_ext::getPoolTokenRatesReturn {
                decimalScalingFactors: vec![U256::from(1u64), U256::from(1_000_000_000_000u64)],
                tokenRates: vec![wad, wad],
            },
        ),
    );
    rpc.answer(
        p_bal_vault,
        balancer_ext::getStaticSwapFeePercentageCall { pool: p_gyro }.abi_encode(),
        U256::from(1_000_000_000_000_000u64).abi_encode(),
    );
    rpc.answer(
        p_gyro,
        balancer_ext::getSqrtParametersCall {}.abi_encode(),
        balancer_ext::getSqrtParametersCall::abi_encode_returns(
            &balancer_ext::getSqrtParametersReturn {
                sqrtAlpha: U256::from(990_000_000_000_000_000u128),
                sqrtBeta: U256::from(1_010_000_000_000_000_000u128),
            },
        ),
    );

    // 12. DiscreteBin (Liquidity Book v2.2)
    rpc.answer(
        p_bin,
        discrete_bin_ext::getActiveIdCall {}.abi_encode(),
        discrete_bin_ext::getActiveIdCall::abi_encode_returns(&Uint::<24, 1>::from(8_388_608u32)),
    );
    rpc.answer(
        p_bin,
        discrete_bin_ext::getBinStepCall {}.abi_encode(),
        discrete_bin_ext::getBinStepCall::abi_encode_returns(&20u16),
    );
    rpc.answer(
        p_bin,
        discrete_bin_ext::getStaticFeeParametersCall {}.abi_encode(),
        discrete_bin_ext::getStaticFeeParametersCall::abi_encode_returns(
            &discrete_bin_ext::getStaticFeeParametersReturn {
                baseFactor: 5_000,
                filterPeriod: 30,
                decayPeriod: 600,
                reductionFactor: 5_000,
                variableFeeControl: Uint::<24, 1>::from(40_000u32),
                protocolShare: 1_000,
                maxVolatilityAccumulator: Uint::<24, 1>::from(350_000u32),
            },
        ),
    );
    rpc.answer(
        p_bin,
        discrete_bin_ext::getVariableFeeParametersCall {}.abi_encode(),
        discrete_bin_ext::getVariableFeeParametersCall::abi_encode_returns(
            &discrete_bin_ext::getVariableFeeParametersReturn {
                volatilityAccumulator: Uint::<24, 1>::from(100u32),
                volatilityReference: Uint::<24, 1>::from(50u32),
                idReference: Uint::<24, 1>::from(8_388_608u32),
                timeOfLastUpdate: Uint::<40, 1>::from(BASE_TS),
            },
        ),
    );

    // 13. ProactivePmm (DODO)
    rpc.answer(
        p_pmm,
        pmm_ext::getPMMStateForCallCall {}.abi_encode(),
        pmm_ext::getPMMStateForCallCall::abi_encode_returns(&pmm_ext::getPMMStateForCallReturn {
            i: wad,
            K: U256::from(500_000_000_000_000_000u128),
            B: wad,
            Q: wad,
            B0: wad,
            Q0: wad,
            R: U256::ZERO,
        }),
    );
    rpc.answer(
        p_pmm,
        pmm_ext::getUserFeeRateCall {
            trader: Address::ZERO,
        }
        .abi_encode(),
        (
            U256::from(1_000_000_000_000_000u64),
            U256::from(200_000_000_000_000u64),
        )
            .abi_encode(),
    );

    // 14. ShiftedCp (SmarDex Fictive)
    rpc.answer(
        p_shifted,
        vec![0x09, 0x02, 0xf1, 0xac],
        (U256::from(10_000_000u64), U256::from(10_000_000u64)).abi_encode(),
    );
    rpc.answer(
        p_shifted,
        vec![0x9a, 0x20, 0x76, 0x7b],
        smardex::getFictiveReservesCall::abi_encode_returns(&smardex::getFictiveReservesReturn {
            reserve0: U256::from(12_000_000u64),
            reserve1: U256::from(12_000_000u64),
        }),
    );
    rpc.answer(
        p_shifted,
        vec![0x00, 0x3b, 0x15, 0xfd],
        smardex::getPairFeesCall::abi_encode_returns(&smardex::getPairFeesReturn {
            feesLP: 500,
            feesPool: 200,
        }),
    );

    let seeds = vec![
        PoolSeed::UniV2 {
            address: p_v2,
            token0: BASE_WETH,
            token1: BASE_USDC,
            fee_bps: 30,
            gas_overhead: 90_000,
            expected_codehash: None,
        },
        PoolSeed::AeroV2 {
            address: p_aero_v2,
            token0: BASE_WETH,
            token1: BASE_USDC,
            curve_kind: SolidlyCurveKind::Volatile,
            fee_ppm: 3_000,
            expected_codehash: None,
        },
        PoolSeed::UniV3 {
            address: p_v3,
            token0: BASE_WETH,
            token1: BASE_USDC,
            fee_ppm: 500,
            tick_spacing: 10,
            tick_window_words: 1,
            expected_codehash: None,
        },
        PoolSeed::AeroCl {
            address: p_aero_cl,
            token0: BASE_WETH,
            token1: BASE_USDC,
            fee_ppm: 400,
            tick_spacing: 50,
            tick_window_words: 1,
            expected_codehash: None,
        },
        PoolSeed::UniV4 {
            state_view: p_v4_view,
            pool_manager: p_v4_mgr,
            pool_key: v4_key,
            hook_policy: HookPolicy::AllowlistedDeterministic(1),
            tick_window_words: 1,
            expected_codehash: None,
        },
        PoolSeed::CurveNg {
            address: p_curve_ng,
            coins: vec![BASE_WETH, BASE_USDC],
            expected_codehash: None,
        },
        PoolSeed::Balancer {
            address: p_bal,
            vault_binding: BalancerVaultBinding::V3 { vault: p_bal_vault },
            tokens: vec![BASE_WETH, BASE_USDC],
            expected_codehash: None,
        },
        PoolSeed::Pendle {
            market: p_pendle,
            sy: BASE_WETH,
            pt: BASE_USDC,
            router: p_pendle_router,
            initial_anchor: 1_000_000_000_000_000_000,
            expected_codehash: None,
        },
        PoolSeed::Erc4626 {
            vault: p_vault,
            asset: BASE_WETH,
            share: p_vault,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: VaultPauseState::Active,
            expected_codehash: None,
        },
        PoolSeed::CurveCrypto {
            address: p_curve_crypto,
            coins: vec![BASE_WETH, BASE_USDC],
            expected_codehash: None,
        },
        PoolSeed::GyroElliptic {
            address: p_gyro,
            vault_binding: BalancerVaultBinding::V3 { vault: p_bal_vault },
            flavor: GyroFlavor::Gyro2,
            tokens: vec![BASE_WETH, BASE_USDC],
            expected_codehash: None,
        },
        PoolSeed::DiscreteBin {
            address: p_bin,
            pool_key_id: B256::ZERO,
            flavor: BinFlavor::LiquidityBook,
            token0: BASE_WETH,
            token1: BASE_USDC,
            bin_step: 20,
            bin_window: 32,
            expected_codehash: None,
        },
        PoolSeed::ProactivePmm {
            address: p_pmm,
            flavor: PmmFlavor::Dodo,
            token0: BASE_WETH,
            token1: BASE_USDC,
            oracle: Address::ZERO,
            expected_codehash: None,
        },
        PoolSeed::ShiftedCp {
            address: p_shifted,
            flavor: ShiftedFlavor::SmardexFictitious,
            token0: BASE_WETH,
            token1: BASE_USDC,
            fee_ppm_01: 700,
            fee_ppm_10: 700,
            expected_codehash: None,
        },
    ];

    let fee_caps = fee_caps_from_keys(&BTreeMap::from([
        (PoolFeeCapKey::Contract(p_v2), 3_000),
        (PoolFeeCapKey::Contract(p_aero_v2), 5_000),
        (PoolFeeCapKey::Contract(p_v3), 500),
        (PoolFeeCapKey::Contract(p_aero_cl), 500),
        (PoolFeeCapKey::UniV4PoolId(v4_id), 3_000),
        (PoolFeeCapKey::Contract(p_curve_ng), 1_000),
        (PoolFeeCapKey::Contract(p_bal), 3_000),
        (PoolFeeCapKey::Contract(p_pendle), 1_000),
        (PoolFeeCapKey::Contract(p_vault), 1_000),
        (PoolFeeCapKey::Contract(p_curve_crypto), 5_000),
        (PoolFeeCapKey::Contract(p_gyro), 3_000),
        (PoolFeeCapKey::Contract(p_bin), 5_000),
        (PoolFeeCapKey::Contract(p_pmm), 5_000),
        (PoolFeeCapKey::Contract(p_shifted), 3_000),
    ]));

    // Supply explicit venue metadata override for p_bin to verify override precedence.
    let bin_override = PoolVenueMeta {
        protocol_id: ProtocolId::TraderJoeLb,
        version: ProtocolVersion::V2_2,
        wire_abi: SwapWireAbi::LiquidityBook,
        venue_anchor: AddressBytes::from(p_bin),
        base_gas_units: 125_000,
        per_step_gas_units: 9_000,
        singleton_group: 0,
    };
    let registry = load_registry();
    let venues = composed_venues_for_chain(&registry, Chain::Base);
    let mut overrides: BTreeMap<_, _> = seeds
        .iter()
        .filter_map(|seed| {
            let meta = venues
                .iter()
                .find(|v| v.pool_kind == seed.kind_tag())
                .map_or(
                    bin_override,
                    hpm_indexer::ComposedDiscoveryVenue::to_pool_venue_meta,
                );
            Some((seed.fee_cap_address()?, meta))
        })
        .collect();
    overrides.insert(p_bin, bin_override);
    for (calldata, output) in support::vault_previews(18, 18, [0, 0]) {
        rpc.answer(p_vault, calldata, output);
    }
    let solidly_factory = overrides[&p_aero_v2].venue_anchor.to_address();
    rpc.answer(
        solidly_factory,
        solidly_v2_ext::getFeeCall {
            pool: p_aero_v2,
            stable: false,
        }
        .abi_encode(),
        U256::from(30u8).abi_encode(),
    );
    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_mock(Chain::Base, Arc::clone(&shared)).await;
    let tokens = vec![
        token_seed(BASE_WETH, 18, HubTokenClass::Hub),
        token_seed(BASE_USDC, 6, HubTokenClass::Hub),
        token_seed(p_vault, 18, HubTokenClass::Standard),
    ];
    let cfg = HydrationConfig {
        tick_mode: TickHydrationMode::HeaderOnly,
        ..HydrationConfig::new(Chain::Base)
    };
    let req = HydrationRequest {
        config: cfg,
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };

    let report = hydrate_pool_snapshot_with_store(&client, &hdr, &req, None, Some(&overrides))
        .await
        .unwrap();
    assert_eq!(
        report.hydrated_pools, 14,
        "all 14 PoolKindTag families must hydrate: {:?}",
        report.rejected_pools
    );
    assert_eq!(report.rejected_pools.len(), 0);

    let snap = &report.snapshot;
    // All 14 Roaring protocol partitions populated!
    for tag in PoolKindTag::ALL {
        assert_eq!(
            snap.bitmaps.by_protocol[tag.index()].len(),
            1,
            "bitmap for {tag:?} must have 1 pool"
        );
    }

    // Verify 1:1 PoolVenueMeta population & explicit override preservation.
    assert_eq!(snap.venue_meta.len(), 14);
    assert_eq!(snap.venue_meta.len(), snap.csr.pool_locator.len());
    let bin_pid = snap.discrete_bin.pool_ids[0];
    assert_eq!(
        snap.venue_meta[usize::try_from(bin_pid.0).unwrap()],
        bin_override
    );

    // Verify Aero dynamicFeeConfig, UniV4 dynamic lpFee, Balancer amp_precision!
    assert_eq!(snap.aero_cl.fee_ppm, vec![400]);
    assert_eq!(snap.aero_cl.fee_cap_ppm, vec![2_500]);
    assert_eq!(snap.uni_v4.dynamic_lp_fee_ppm, vec![1_200]);
    assert_eq!(snap.balancer.amplification, vec![250_500]);
    assert_eq!(snap.balancer.amp_precision, vec![1_000]);

    assert_eq!(
        snap.balancer.flavor,
        [hpm_pool_state::BalancerFlavor::StableSurge]
    );
    assert_eq!(snap.balancer.max_surge_fee_wad, [2_000_000_000_000_000]);
    assert_eq!(snap.balancer.surge_threshold_wad, [300_000_000_000_000_000]);
    assert_eq!(snap.curve_crypto.a[0].to_u256(), U256::from(400_000u64));
    assert_eq!(snap.curve_crypto.d[0].to_u256(), wad * U256::from(2));
    assert_eq!(
        snap.venue_meta(snap.curve_crypto.pool_ids[0])
            .unwrap()
            .wire_abi,
        SwapWireAbi::CurveCryptoReceiver
    );
    assert_eq!(snap.discrete_bin.protocol_share_bps, [1_000]);
    assert_eq!(snap.discrete_bin.id_reference, [8_388_608]);
    assert_eq!(snap.discrete_bin.volatility_reference, [50]);
    assert_eq!(snap.discrete_bin.max_volatility_accumulator, [350_000]);
    assert_eq!(snap.discrete_bin.filter_period, [30]);
    assert_eq!(snap.discrete_bin.decay_period, [600]);
    assert_eq!(snap.discrete_bin.reduction_factor, [5_000]);
    assert_eq!(snap.discrete_bin.time_of_last_update, [BASE_TS]);
    assert_eq!(snap.curve_crypto.future_a_gamma_time, [hdr.timestamp + 300]);

    // Verify the current rkyv format round-trips cleanly.
    assert_eq!(PoolSnapshot::FORMAT_VERSION, 8);
    let encoded = snap.to_rkyv_bytes().unwrap();
    let decoded = PoolSnapshot::from_rkyv_bytes(encoded.as_slice()).unwrap();
    assert_eq!(decoded.header, snap.header);
    assert_eq!(decoded.venue_meta, snap.venue_meta);
    assert_eq!(decoded.curve_crypto.pool_ids.len(), 1);
    assert_eq!(decoded.gyro.pool_ids.len(), 1);
    assert_eq!(decoded.discrete_bin.pool_ids.len(), 1);
    assert_eq!(decoded.proactive_pmm.pool_ids.len(), 1);
    assert_eq!(decoded.shifted_cp.pool_ids.len(), 1);

    shared.write().calls.remove(&(
        B256::ZERO,
        surge_hook,
        balancer_ext::getSurgeThresholdPercentageCall { pool: p_bal }.abi_encode(),
    ));
    let stable_req = HydrationRequest {
        pools: &seeds[6..7],
        ..req
    };
    let unmodeled =
        hydrate_pool_snapshot_with_store(&client, &hdr, &stable_req, None, Some(&overrides))
            .await
            .unwrap();
    assert!(unmodeled.snapshot.bitmaps.active_pools.is_empty());
    assert_eq!(unmodeled.rejected_pools.len(), 1);
    assert!(
        unmodeled.rejected_pools[0]
            .reason
            .contains("dynamic swap fee")
    );

    let gyro_req = HydrationRequest {
        pools: &seeds[10..11],
        ..req
    };
    let gyro_hook = balancer_ext::getHooksConfigCall { pool: p_gyro }.abi_encode();
    shared
        .write()
        .answer(p_bal_vault, gyro_hook.clone(), balancer_hooks(surge_hook));
    let hooked_gyro = hydrate_pool_snapshot_with_store(&client, &hdr, &gyro_req, None, None)
        .await
        .unwrap();
    assert!(hooked_gyro.snapshot.bitmaps.active_pools.is_empty());
    assert!(
        hooked_gyro.rejected_pools[0]
            .reason
            .contains("Gyro V3 dynamic swap fee")
    );
    let price_adjusting_hook = (
        true, false, false, false, false, true, false, false, false, false, surge_hook,
    )
        .abi_encode();
    let balancer_hook = balancer_ext::getHooksConfigCall { pool: p_bal }.abi_encode();
    shared.write().answer(
        p_bal_vault,
        balancer_hook.clone(),
        price_adjusting_hook.clone(),
    );
    let adjusting_balancer =
        hydrate_pool_snapshot_with_store(&client, &hdr, &stable_req, None, Some(&overrides))
            .await
            .unwrap();
    assert!(adjusting_balancer.snapshot.bitmaps.active_pools.is_empty());
    assert!(
        adjusting_balancer.rejected_pools[0]
            .reason
            .contains("swap hook")
    );
    shared.write().answer(
        p_bal_vault,
        balancer_hook.clone(),
        balancer_hooks(surge_hook),
    );
    shared
        .write()
        .answer(p_bal_vault, gyro_hook.clone(), price_adjusting_hook.clone());
    let adjusting_gyro = hydrate_pool_snapshot_with_store(&client, &hdr, &gyro_req, None, None)
        .await
        .unwrap();
    assert!(adjusting_gyro.snapshot.bitmaps.active_pools.is_empty());
    assert!(
        adjusting_gyro.rejected_pools[0]
            .reason
            .contains("afterSwap")
    );
    shared
        .write()
        .answer(p_bal_vault, gyro_hook, balancer_hooks(Address::ZERO));
    shared.write().answer(
        surge_hook,
        balancer_ext::getSurgeThresholdPercentageCall { pool: p_bal }.abi_encode(),
        U256::from(300_000_000_000_000_000u64).abi_encode(),
    );

    // Isolate Balancer and the extended family refresh paths.
    let selected = std::iter::once(&seeds[6])
        .chain(&seeds[9..])
        .cloned()
        .collect::<Vec<_>>();
    let extended_req = HydrationRequest {
        pools: &selected,
        ..req
    };
    let baseline = hydrate_pool_snapshot_with_store(&client, &hdr, &extended_req, None, None)
        .await
        .unwrap();
    let temp = TempDir::new().unwrap();
    let store = IndexerStore::open(temp.path()).unwrap();
    store
        .register_refresh_metadata_from_seeds(Chain::Base, &selected)
        .unwrap();
    store
        .publish_snapshot(Chain::Base, Arc::unwrap_or_clone(baseline.snapshot))
        .unwrap();
    let next = SnapshotHeader {
        block_number: hdr.block_number + 1,
        block_hash: keccak256(b"extended-fork-a"),
        parent_hash: hdr.block_hash,
        timestamp: hdr.timestamp + 1_000,
        ..hdr
    };
    let fork = SnapshotHeader {
        block_hash: keccak256(b"extended-fork-b"),
        ..next
    };
    let balance_call = curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode();
    let active_id = 8_388_608u32;
    {
        let mut rpc = shared.write();
        rpc.register_block(next);
        rpc.answer_at(
            next.block_hash,
            p_curve_crypto,
            curve_crypto_ext::future_A_gamma_timeCall {}.abi_encode(),
            U256::from(hdr.timestamp + 900).abi_encode(),
        );
        rpc.answer_at(
            next.block_hash,
            surge_hook,
            balancer_ext::getMaxSurgeFeePercentageCall { pool: p_bal }.abi_encode(),
            U256::from(2_500_000_000_000_000u64).abi_encode(),
        );
        rpc.answer_at(
            next.block_hash,
            surge_hook,
            balancer_ext::getSurgeThresholdPercentageCall { pool: p_bal }.abi_encode(),
            U256::from(400_000_000_000_000_000u64).abi_encode(),
        );
        let variable_call = discrete_bin_ext::getVariableFeeParametersCall {}.abi_encode();
        let mut variable = discrete_bin_ext::getVariableFeeParametersCall::abi_decode_returns(
            rpc.calls
                .get(&(B256::ZERO, p_bin, variable_call.clone()))
                .unwrap(),
        )
        .unwrap();
        variable.timeOfLastUpdate = Uint::<40, 1>::from(next.timestamp - 601);
        variable.idReference = Uint::<24, 1>::from(8_388_598u32);
        rpc.answer_at(
            next.block_hash,
            p_bin,
            variable_call,
            discrete_bin_ext::getVariableFeeParametersCall::abi_encode_returns(&variable),
        );

        rpc.answer_at(
            next.block_hash,
            p_curve_crypto,
            balance_call.clone(),
            (wad * U256::from(2)).abi_encode(),
        );
        let gyro_call = balancer_ext::getPoolTokenInfoCall { pool: p_gyro }.abi_encode();
        let mut gyro_state = balancer_ext::getPoolTokenInfoCall::abi_decode_returns(
            rpc.calls
                .get(&(B256::ZERO, p_bal_vault, gyro_call.clone()))
                .unwrap(),
        )
        .unwrap();
        gyro_state.balancesRaw[0] = wad * U256::from(3);
        rpc.answer_at(
            next.block_hash,
            p_bal_vault,
            gyro_call,
            balancer_ext::getPoolTokenInfoCall::abi_encode_returns(&gyro_state),
        );
        for id in (active_id - 32)..=(active_id + 32) {
            let call = discrete_bin_ext::getBinCall {
                id: Uint::<24, 1>::from(id),
            }
            .abi_encode();
            let reserve = if id == active_id { 1234u128 } else { 0 };
            rpc.answer_at(
                next.block_hash,
                p_bin,
                call.clone(),
                (reserve, reserve).abi_encode(),
            );
            rpc.answer_at(fork.block_hash, p_bin, call, (0u128, 0u128).abi_encode());
        }
        let pmm_call = pmm_ext::getPMMStateForCallCall {}.abi_encode();
        let mut pmm_state = pmm_ext::getPMMStateForCallCall::abi_decode_returns(
            rpc.calls
                .get(&(B256::ZERO, p_pmm, pmm_call.clone()))
                .unwrap(),
        )
        .unwrap();
        pmm_state.B = wad * U256::from(4);
        rpc.answer_at(
            next.block_hash,
            p_pmm,
            pmm_call,
            pmm_ext::getPMMStateForCallCall::abi_encode_returns(&pmm_state),
        );
        rpc.answer_at(
            next.block_hash,
            p_shifted,
            vec![0x09, 0x02, 0xf1, 0xac],
            (U256::from(11_000_000u64), U256::from(10_000_000u64)).abi_encode(),
        );
    }
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let first = engine
        .sync_to_block(Chain::Base, next.block_number)
        .await
        .unwrap();
    assert_eq!(first.auxiliary_pool_updates, 6);
    assert_eq!(first.snapshot.balancer.amplification, [250_500]);
    assert_eq!(first.snapshot.balancer.amp_precision, [1_000]);
    assert_eq!(
        first.snapshot.balancer.max_surge_fee_wad,
        [2_500_000_000_000_000]
    );
    assert_eq!(
        first.snapshot.balancer.surge_threshold_wad,
        [400_000_000_000_000_000]
    );
    assert_eq!(
        first.snapshot.curve_crypto.future_a_gamma_time,
        [hdr.timestamp + 900]
    );
    assert_eq!(
        first.snapshot.discrete_bin.time_of_last_update,
        [next.timestamp - 601]
    );
    let lb_pid = first.snapshot.discrete_bin.pool_ids[0];
    let pair = first.snapshot.csr.tokens_for_pool(lb_pid).unwrap();
    let current = hpm_protocols::quote_pool_swap(
        &first.snapshot,
        lb_pid,
        pair[0],
        pair[1],
        U256::from(1_000),
    )
    .unwrap();
    assert_eq!(current.amount_out, U256::from(999));
    assert_eq!(current.fee_paid, U256::ONE);
    let mut earlier = PoolSnapshot::clone(&first.snapshot);
    earlier.header.timestamp = next.timestamp - 600;
    let stale =
        hpm_protocols::quote_pool_swap(&earlier, lb_pid, pair[0], pair[1], U256::from(1_000))
            .unwrap();
    assert!(stale.fee_paid > current.fee_paid);
    assert_eq!(
        first.snapshot.curve_crypto.balances[0].to_u256(),
        wad * U256::from(2)
    );
    assert_eq!(
        first.snapshot.gyro.balances[0].to_u256(),
        wad * U256::from(3)
    );
    assert_eq!(first.snapshot.discrete_bin.bins.reserve_x, [1234]);
    assert_eq!(
        first.snapshot.proactive_pmm.reserve0[0].to_u256(),
        wad * U256::from(4)
    );
    assert_eq!(
        first.snapshot.shifted_cp.real_r0[0].to_u256(),
        U256::from(11_000_000u64)
    );
    {
        let mut rpc = shared.write();
        rpc.register_block(fork);
        rpc.answer_at(
            fork.block_hash,
            p_bal_vault,
            balancer_hook,
            price_adjusting_hook.clone(),
        );
        rpc.answer_at(
            fork.block_hash,
            p_bal_vault,
            balancer_ext::getHooksConfigCall { pool: p_gyro }.abi_encode(),
            price_adjusting_hook,
        );
        rpc.calls
            .remove(&(B256::ZERO, p_curve_crypto, balance_call));
    }
    let second = engine
        .sync_to_block(Chain::Base, fork.block_number)
        .await
        .unwrap();
    assert!(second.reorg_recovery.is_some());
    assert!(
        !second
            .snapshot
            .bitmaps
            .active_pools
            .contains(second.snapshot.balancer.pool_ids[0].0)
    );
    assert_eq!(second.snapshot.balancer.amplification, [250_500]);
    assert_eq!(second.snapshot.balancer.amp_precision, [1_000]);
    assert_eq!(
        second.snapshot.balancer.max_surge_fee_wad,
        [2_000_000_000_000_000]
    );
    assert_eq!(
        second.snapshot.balancer.surge_threshold_wad,
        [300_000_000_000_000_000]
    );
    assert_eq!(
        second.snapshot.curve_crypto.future_a_gamma_time,
        [hdr.timestamp + 300]
    );
    assert_eq!(second.snapshot.discrete_bin.time_of_last_update, [BASE_TS]);
    assert_eq!(second.snapshot.curve_crypto.balances[0].to_u256(), wad);
    assert_eq!(second.snapshot.gyro.balances[0].to_u256(), wad);
    assert!(
        !second
            .snapshot
            .bitmaps
            .active_pools
            .contains(second.snapshot.gyro.pool_ids[0].0)
    );
    assert_eq!(
        second.snapshot.discrete_bin.bins.reserve_x,
        Vec::<u128>::new()
    );
    assert_eq!(second.snapshot.proactive_pmm.reserve0[0].to_u256(), wad);
    assert_eq!(
        second.snapshot.shifted_cp.real_r0[0].to_u256(),
        U256::from(10_000_000u64)
    );
    assert!(
        !second
            .snapshot
            .bitmaps
            .active_pools
            .contains(second.snapshot.curve_crypto.pool_ids[0].0)
    );
}

// ============================================================================
// 6. Tier-2 Subgraph-Scoped Lazy Page Hydration + Cache Hit + Reorg Eviction
// ============================================================================

#[tokio::test]
async fn tier2_lazy_page_hydration_clmm_and_discrete_bin_cache_hit_and_reorg_eviction() {
    let bh1 = keccak256(b"wave2c-tier2-block-1");
    let bh_reorg = keccak256(b"wave2c-tier2-block-1-reorg");
    let hdr1 = make_header(Chain::EthereumMainnet, 22_000_000, bh1);
    let hdr_reorg = make_header(Chain::EthereumMainnet, 22_000_000, bh_reorg);

    let p_v3_cand = address!("6000000000000000000000000000000000000001");
    let p_v3_cold = address!("6000000000000000000000000000000000000002");
    let p_bin_cand = address!("6000000000000000000000000000000000000003");
    let sqrt1 = U256::from(1u128 << 96);
    let active_bin: u32 = 8_388_608;

    let mut rpc = Wave2cMockRpc::default();
    rpc.register_block(hdr1);
    for p in [p_v3_cand, p_v3_cold, p_bin_cand] {
        rpc.set_default_code(p);
    }

    // UniV3 headers for candidate & cold pool
    for p in [p_v3_cand, p_v3_cold] {
        rpc.answer(
            p,
            uni_v3_abi::slot0Call {}.abi_encode(),
            (sqrt1, I256::ZERO, 0u16, 1u16, 1u16, U256::ZERO, true).abi_encode(),
        );
        rpc.answer(
            p,
            univ3_ext::liquidityCall {}.abi_encode(),
            10_000_000u128.abi_encode(),
        );
        rpc.answer(
            p,
            univ3_ext::feeCall {}.abi_encode(),
            U256::from(500u32).abi_encode(),
        );
        rpc.answer(
            p,
            univ3_ext::tickSpacingCall {}.abi_encode(),
            I256::try_from(10i32).unwrap().abi_encode(),
        );
    }
    // Tick bitmap & ticks for p_v3_cand at block bh1 (word 0 has bit 0 & bit 1 -> ticks 0 & 10)
    for w in -1i16..=1i16 {
        let word = if w == 0 {
            U256::from(0b11u64)
        } else {
            U256::ZERO
        };
        rpc.answer_at(
            bh1,
            p_v3_cand,
            univ3_ext::tickBitmapCall { wordPosition: w }.abi_encode(),
            word.abi_encode(),
        );
        // At bh_reorg, word 0 has bit 2 only -> tick 20!
        let word_r = if w == 0 {
            U256::from(0b100u64)
        } else {
            U256::ZERO
        };
        rpc.answer_at(
            bh_reorg,
            p_v3_cand,
            univ3_ext::tickBitmapCall { wordPosition: w }.abi_encode(),
            word_r.abi_encode(),
        );
    }
    for (tick_i, net_liq) in [(0i32, 1_000i128), (10i32, -1_000i128), (20i32, 777i128)] {
        rpc.answer(
            p_v3_cand,
            univ3_ext::ticksCall {
                tick: Signed::<24, 1>::try_from(tick_i).unwrap(),
            }
            .abi_encode(),
            (
                10_000u128,
                net_liq,
                U256::ZERO,
                U256::ZERO,
                I256::ZERO,
                U256::ZERO,
                0u32,
                true,
            )
                .abi_encode(),
        );
    }

    // DiscreteBin header + ±2 bin window answers
    rpc.answer(
        p_bin_cand,
        discrete_bin_ext::getActiveIdCall {}.abi_encode(),
        discrete_bin_ext::getActiveIdCall::abi_encode_returns(&Uint::<24, 1>::from(active_bin)),
    );
    rpc.answer(
        p_bin_cand,
        discrete_bin_ext::getBinStepCall {}.abi_encode(),
        discrete_bin_ext::getBinStepCall::abi_encode_returns(&20u16),
    );
    rpc.answer(
        p_bin_cand,
        discrete_bin_ext::getStaticFeeParametersCall {}.abi_encode(),
        discrete_bin_ext::getStaticFeeParametersCall::abi_encode_returns(
            &discrete_bin_ext::getStaticFeeParametersReturn {
                baseFactor: 5_000,
                filterPeriod: 30,
                decayPeriod: 600,
                reductionFactor: 5_000,
                variableFeeControl: Uint::<24, 1>::from(40_000u32),
                protocolShare: 1_000,
                maxVolatilityAccumulator: Uint::<24, 1>::from(350_000u32),
            },
        ),
    );
    rpc.answer(
        p_bin_cand,
        discrete_bin_ext::getVariableFeeParametersCall {}.abi_encode(),
        discrete_bin_ext::getVariableFeeParametersCall::abi_encode_returns(
            &discrete_bin_ext::getVariableFeeParametersReturn {
                volatilityAccumulator: Uint::<24, 1>::ZERO,
                volatilityReference: Uint::<24, 1>::ZERO,
                idReference: Uint::<24, 1>::from(active_bin),
                timeOfLastUpdate: Uint::<40, 1>::from(BASE_TS),
            },
        ),
    );
    for off in -2i32..=2i32 {
        let bin_id = u32::try_from(i32::try_from(active_bin).unwrap() + off).unwrap();
        let (rx, ry) = match off.cmp(&0) {
            std::cmp::Ordering::Equal => (500_000u128, 500_000u128),
            std::cmp::Ordering::Less => (0u128, 250_000u128),
            std::cmp::Ordering::Greater => (250_000u128, 0u128),
        };
        rpc.answer_at(
            bh1,
            p_bin_cand,
            discrete_bin_ext::getBinCall {
                id: Uint::<24, 1>::from(bin_id),
            }
            .abi_encode(),
            discrete_bin_ext::getBinCall::abi_encode_returns(&discrete_bin_ext::getBinReturn {
                binReserveX: rx,
                binReserveY: ry,
            }),
        );
        // After reorg, bin reserves double!
        rpc.answer_at(
            bh_reorg,
            p_bin_cand,
            discrete_bin_ext::getBinCall {
                id: Uint::<24, 1>::from(bin_id),
            }
            .abi_encode(),
            discrete_bin_ext::getBinCall::abi_encode_returns(&discrete_bin_ext::getBinReturn {
                binReserveX: rx * 2,
                binReserveY: ry * 2,
            }),
        );
    }

    let rpc_arc = Arc::new(RwLock::new(rpc));
    let client = serve_mock(Chain::EthereumMainnet, Arc::clone(&rpc_arc)).await;
    let tokens = vec![
        token_seed(ETH_WETH, 18, HubTokenClass::Hub),
        token_seed(ETH_USDC, 6, HubTokenClass::Hub),
    ];
    let seeds = vec![
        PoolSeed::UniV3 {
            address: p_v3_cand,
            token0: ETH_WETH,
            token1: ETH_USDC,
            fee_ppm: 500,
            tick_spacing: 10,
            tick_window_words: 1,
            expected_codehash: None,
        },
        PoolSeed::UniV3 {
            address: p_v3_cold,
            token0: ETH_WETH,
            token1: ETH_USDC,
            fee_ppm: 500,
            tick_spacing: 10,
            tick_window_words: 1,
            expected_codehash: None,
        },
        PoolSeed::DiscreteBin {
            address: p_bin_cand,
            pool_key_id: B256::ZERO,
            flavor: BinFlavor::LiquidityBook,
            token0: ETH_WETH,
            token1: ETH_USDC,
            bin_step: 20,
            bin_window: 2,
            expected_codehash: None,
        },
    ];
    let fee_caps = BTreeMap::from([(p_v3_cand, 500), (p_v3_cold, 500), (p_bin_cand, 5_000)]);
    let cfg = HydrationConfig {
        tick_mode: TickHydrationMode::HeaderOnly,
        ..HydrationConfig::new(Chain::EthereumMainnet)
    };
    let req = HydrationRequest {
        config: cfg,
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };

    // Tier-1 HeaderOnly snapshot has ZERO ticks & ZERO bins hydrated.
    let tier1 = hydrate_pool_snapshot_with_store(&client, &hdr1, &req, None, None)
        .await
        .unwrap();
    assert_eq!(tier1.hydrated_pools, 3);
    let mut snap = (*tier1.snapshot).clone();
    assert_eq!(snap.uni_v3.ticks.tick_idx.len(), 0);
    assert_eq!(snap.discrete_bin.bins.bin_id.len(), 0);

    let v3_cand_pid = snap.uni_v3.pool_ids[0];
    let bin_cand_pid = snap.discrete_bin.pool_ids[0];
    let cache = LazyPageCache::new();

    // Tier-2 Pass 1 (cache miss): hydrate ONLY `[v3_cand_pid, bin_cand_pid]` (NOT `p_v3_cold`).
    let rep1 = hydrate_candidate_pages(
        &client,
        &hdr1,
        &mut snap,
        &[v3_cand_pid, bin_cand_pid],
        &cache,
        1,
        2,
    )
    .await
    .unwrap();
    assert_eq!(rep1.cache_hits, 0);
    assert_eq!(rep1.hydrated_clmm_pools, 1);
    assert_eq!(rep1.hydrated_bin_pools, 1);
    assert!(rep1.rpc_multicalls >= 2);
    assert_eq!(cache.len(), 2);

    // Candidate UniV3 hydrated; cold UniV3 untouched!
    let (cand_ticks, cand_nets) = snap
        .uni_v3
        .ticks
        .page(snap.uni_v3.tick_page_range[0])
        .unwrap();
    assert_eq!(cand_ticks, &[0, 10]);
    assert_eq!(cand_nets, &[1_000, -1_000]);
    assert_eq!(snap.uni_v3.tick_page_range[1].len, 0);

    // Candidate DiscreteBin ±2 bins hydrated!
    let bin_range = snap.discrete_bin.bin_page_range[0];
    assert_eq!(bin_range.len, 5);
    assert_eq!(
        snap.discrete_bin.bins.reserve_x[usize::try_from(bin_range.start).unwrap() + 2],
        500_000
    );

    // Tier-2 Pass 2 (same block hash -> 100% cache hit, ZERO RPC calls!).
    rpc_arc.read().multicall_calls.store(0, Ordering::SeqCst);
    rpc_arc.read().header_reads.store(0, Ordering::SeqCst);
    let mut snap_warm = (*tier1.snapshot).clone();
    let rep2 = hydrate_candidate_pages(
        &client,
        &hdr1,
        &mut snap_warm,
        &[v3_cand_pid, bin_cand_pid],
        &cache,
        1,
        2,
    )
    .await
    .unwrap();
    assert_eq!(rep2.cache_hits, 2);
    assert_eq!(rpc_arc.read().header_reads.load(Ordering::SeqCst), 1);
    assert_eq!(rep2.hydrated_clmm_pools, 0);
    assert_eq!(rep2.hydrated_bin_pools, 0);
    assert_eq!(rep2.rpc_multicalls, 0);
    assert_eq!(rpc_arc.read().multicall_calls.load(Ordering::SeqCst), 0);
    let (warm_ticks, _) = snap_warm
        .uni_v3
        .ticks
        .page(snap_warm.uni_v3.tick_page_range[0])
        .unwrap();
    assert_eq!(warm_ticks, &[0, 10]);

    // A separate snapshot can assign PoolId(0) to a different pool at the same block hash.
    let cold_request = HydrationRequest {
        pools: &seeds[1..2],
        ..req
    };
    let cold_report = hydrate_pool_snapshot_with_store(&client, &hdr1, &cold_request, None, None)
        .await
        .unwrap();
    let mut cold_snapshot = Arc::unwrap_or_clone(cold_report.snapshot);
    let cold_id = cold_snapshot.uni_v3.pool_ids[0];
    assert_eq!(cold_id, v3_cand_pid);
    let collision =
        hydrate_candidate_pages_for_snapshot(&client, &mut cold_snapshot, &[cold_id], &cache, 1, 0)
            .await
            .unwrap();
    assert_eq!(collision.cache_hits, 0);
    assert_eq!(cold_snapshot.uni_v3.ticks.tick_idx, Vec::<i32>::new());

    let mut narrower = (*tier1.snapshot).clone();
    let coverage_miss =
        hydrate_candidate_pages(&client, &hdr1, &mut narrower, &[bin_cand_pid], &cache, 1, 1)
            .await
            .unwrap();
    assert_eq!(coverage_miss.cache_hits, 0);
    assert_eq!(coverage_miss.hydrated_bin_pools, 1);
    // Tier-2 Pass 3 (reorg to bh_reorg -> stale bh1 pages evicted, fresh bh_reorg pages fetched!).
    rpc_arc.write().register_block(hdr_reorg);
    let mut orphaned = (*tier1.snapshot).clone();
    assert!(
        hydrate_candidate_pages(&client, &hdr1, &mut orphaned, &[v3_cand_pid], &cache, 1, 2)
            .await
            .is_err()
    );
    assert!(cache.is_empty());
    let mut snap_reorg = (*tier1.snapshot).clone();
    snap_reorg.header.block_hash = B256Bytes::from(bh_reorg);
    let rep3 = hydrate_candidate_pages(
        &client,
        &hdr_reorg,
        &mut snap_reorg,
        &[v3_cand_pid, bin_cand_pid],
        &cache,
        1,
        2,
    )
    .await
    .unwrap();
    assert_eq!(rep3.cache_hits, 0);
    assert_eq!(rep3.hydrated_clmm_pools, 1);
    assert_eq!(rep3.hydrated_bin_pools, 1);
    assert_eq!(cache.len(), 2);

    let (reorg_ticks, reorg_nets) = snap_reorg
        .uni_v3
        .ticks
        .page(snap_reorg.uni_v3.tick_page_range[0])
        .unwrap();
    assert_eq!(reorg_ticks, &[20]);
    assert_eq!(reorg_nets, &[777]);
    let reorg_bin_range = snap_reorg.discrete_bin.bin_page_range[0];
    assert_eq!(
        snap_reorg.discrete_bin.bins.reserve_x[usize::try_from(reorg_bin_range.start).unwrap() + 2],
        1_000_000
    );
}

// ============================================================================
// 7. IndexerStore Migration from an Unsupported Legacy Snapshot
// ============================================================================

#[test]
fn store_resets_an_unsupported_legacy_snapshot() {
    let tmp = TempDir::new().unwrap();
    let bh = keccak256(b"wave2c-migration-base");
    let hdr = make_header(Chain::Base, 40_000_000, bh);

    // 1. Open store and publish a current snapshot first so snapshot files exist on disk.
    let store = IndexerStore::open(tmp.path()).unwrap();
    assert_eq!(
        store.persisted_snapshot_format_version().unwrap(),
        Some(PoolSnapshot::FORMAT_VERSION)
    );
    let empty_csr = hpm_pool_state::PoolGraphCsr::build(0, &[], Vec::new()).unwrap();
    let empty_bitmaps = hpm_pool_state::PoolBitmaps::from_csr(&empty_csr);
    let snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(hdr.to_block_ref()),
        Vec::new(),
        empty_csr,
        empty_bitmaps,
    );
    let (_, versioned_path) = store.publish_snapshot(Chain::Base, snap.clone()).unwrap();
    let latest_path = store
        .snapshot_dir()
        .join(format!("latest-chain-{}.rkyv", Chain::Base.chain_id().0));
    drop(store);

    // 2. Simulate an older persisted schema version (v3) in `history_cache.redb` and write
    //    incompatible pre-v4 bytes into the snapshot files.
    {
        let meta_db = redb::Database::open(tmp.path().join("history_cache.redb")).unwrap();
        let wtxn = meta_db.begin_write().unwrap();
        {
            let table_def: redb::TableDefinition<'_, &str, u32> =
                redb::TableDefinition::new("store_schema_meta");
            let mut tbl = wtxn.open_table(table_def).unwrap();
            let _ = tbl.insert("snapshot_format_version", 3u32).unwrap();
        }
        wtxn.commit().unwrap();
    }
    std::fs::write(&versioned_path, b"legacy-v3-rkyv-bytes").unwrap();
    std::fs::write(&latest_path, b"legacy-v3-rkyv-bytes").unwrap();

    // 3. Re-opening `IndexerStore::open` must cleanly migrate (reset stale v3 chain state for
    //    re-index instead of erroring out), record the current format version, and accept a fresh publish.
    let reopened = IndexerStore::open(tmp.path()).unwrap();
    assert!(
        reopened.active_snapshot(Chain::Base).is_none(),
        "legacy pre-v4 chain snapshot must be cleared for clean re-index"
    );
    assert_eq!(
        reopened.persisted_snapshot_format_version().unwrap(),
        Some(PoolSnapshot::FORMAT_VERSION)
    );

    let (published, _) = reopened.publish_snapshot(Chain::Base, snap).unwrap();
    assert_eq!(published.header.block_number, 40_000_000);
    assert_eq!(
        reopened
            .active_snapshot(Chain::Base)
            .unwrap()
            .header
            .block_number,
        40_000_000
    );
}

#[tokio::test]
async fn cold_balancer_pair_discovery_counts_only_matching_registrations() {
    let chain = Chain::EthereumMainnet;
    let hdr = make_header(chain, 22_000_000, keccak256(b"cold-balancer-pair"));
    let src = Address::with_last_byte(241);
    let dst = Address::with_last_byte(242);
    let mut rpc = Wave2cMockRpc::default();
    rpc.register_block(hdr);
    let matching = Address::with_last_byte(65);
    for index in 1u8..=65 {
        let pool = Address::with_last_byte(index);
        let pool_id = keccak256([index]);
        rpc.logs.push((
            hdr.block_number - 1,
            BALANCER_V2_VAULT,
            vec![
                balancer_ext::PoolRegistered::SIGNATURE_HASH,
                pool_id,
                B256::left_padding_from(pool.as_slice()),
            ],
            U256::ZERO.abi_encode(),
        ));
        let tokens = if pool == matching {
            vec![src, dst]
        } else {
            vec![Address::with_last_byte(245), Address::with_last_byte(246)]
        };
        rpc.answer(
            BALANCER_V2_VAULT,
            balancer_ext::getPoolTokensCall { poolId: pool_id }.abi_encode(),
            balancer_ext::getPoolTokensCall::abi_encode_returns(
                &balancer_ext::getPoolTokensReturn {
                    tokens,
                    balances: vec![U256::from(1_000_000); 2],
                    lastChangeBlock: U256::from(hdr.block_number),
                },
            ),
        );
        rpc.set_default_code(pool);
    }
    for token in [src, dst] {
        rpc.answer(
            token,
            erc20_ext::decimalsCall {}.abi_encode(),
            U256::from(18).abi_encode(),
        );
    }
    let client = serve_mock(chain, Arc::new(RwLock::new(rpc))).await;
    let result = discover_pools_for_pair(
        &client,
        &hdr,
        &load_registry(),
        None,
        &PairDiscoveryRequest::new(chain, src, dst),
    )
    .await
    .unwrap();
    let balancer: Vec<_> = result
        .pools
        .iter()
        .filter_map(|seed| match seed {
            PoolSeed::Balancer { address, .. } => Some(*address),
            _ => None,
        })
        .collect();
    assert_eq!(balancer, [matching]);
}

#[derive(Default)]
struct PausedPageReply {
    arrived: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

fn native_sload(slot: B256) -> Vec<u8> {
    let mut call = vec![0x38, 0x0e, 0xb4, 0xe0];
    call.extend(slot.as_slice());
    call
}

#[expect(
    clippy::too_many_arguments,
    reason = "models independently pinned singleton fixture fields"
)]
fn mock_ekubo(
    rpc: &mut Wave2cMockRpc,
    block: B256,
    core: Address,
    tokens: [Address; 2],
    fee: u64,
    spacing: u32,
    tick: i32,
    liquidity: u128,
    ticks: Option<[i32; 2]>,
) -> B256 {
    let config = B256::from(U256::from(fee) << 32usize | U256::from(spacing));
    let key = keccak256((tokens[0], tokens[1], config).abi_encode());
    let map = |slot: u8| keccak256((key, U256::from(slot)).abi_encode());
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
    rpc.answer_at(block, core, native_sload(map(2)), state.abi_encode());
    if spacing == 0 {
        return key;
    }
    let spacing = i32::try_from(spacing).unwrap();
    let center = tick.div_euclid(spacing).div_euclid(256);
    for word in (89_421_695i32 + (center - 4) * 256).div_euclid(256)
        ..=(89_421_695i32 + (center + 4) * 256 + 255).div_euclid(256)
    {
        let mut bits = U256::ZERO;
        for boundary in ticks.into_iter().flatten() {
            let compressed: i32 = 89_421_695 + boundary / spacing;
            if compressed.div_euclid(256) == word {
                bits |= U256::ONE << usize::try_from(compressed.rem_euclid(256)).unwrap();
            }
        }
        rpc.answer_at(
            block,
            core,
            native_sload(keccak256(
                (U256::from(word.unsigned_abs()), map(7)).abi_encode(),
            )),
            bits.abi_encode(),
        );
    }
    for (boundary, is_upper) in ticks
        .into_iter()
        .flat_map(|[lo, hi]| [(lo, false), (hi, true)])
    {
        let magnitude = i128::try_from(liquidity).unwrap();
        let net = if is_upper { -magnitude } else { magnitude };
        let storage =
            U256::from(liquidity) << 128usize | U256::from(u128::from_be_bytes(net.to_be_bytes()));
        let slot = keccak256((I256::try_from(boundary).unwrap(), map(5)).abi_encode());
        rpc.answer_at(block, core, native_sload(slot), storage.abi_encode());
    }
    key
}

fn mock_ambient(
    rpc: &mut Wave2cMockRpc,
    block: B256,
    query: Address,
    [base, quote]: [Address; 2],
    tick: i32,
    concentrated: u128,
) {
    let pool_idx = U256::from(420);
    let price = (1u128 << 64) + u128::from(tick.unsigned_abs());
    rpc.answer_at(
        block,
        query,
        singleton_ext::queryCurveCall {
            base,
            quote,
            poolIdx: pool_idx,
        }
        .abi_encode(),
        (price, 10u128, concentrated, 0u64, 0u64).abi_encode(),
    );
    rpc.answer_at(
        block,
        query,
        singleton_ext::queryLiquidityCall {
            base,
            quote,
            poolIdx: pool_idx,
        }
        .abi_encode(),
        (concentrated + 10).abi_encode(),
    );
    rpc.answer_at(
        block,
        query,
        singleton_ext::queryCurveTickCall {
            base,
            quote,
            poolIdx: pool_idx,
        }
        .abi_encode(),
        tick.abi_encode(),
    );
    rpc.answer_at(
        block,
        query,
        singleton_ext::queryPoolParamsCall {
            base,
            quote,
            poolIdx: pool_idx,
        }
        .abi_encode(),
        (1u16, 700u16, 0u16, 1u16, 0u16, 0u16, 0u16).abi_encode(),
    );
}

fn mock_infinity(
    rpc: &mut Wave2cMockRpc,
    block: B256,
    key: PancakeInfinityPoolKey,
    tick: i32,
    liquidity: u128,
) {
    let manager = key.pool_manager.to_address();
    let id = keccak256(
        (
            key.currency0.to_address(),
            key.currency1.to_address(),
            key.hooks.to_address(),
            manager,
            Uint::<24, 1>::from(key.fee),
            key.parameters.to_b256(),
        )
            .abi_encode(),
    );
    rpc.answer_at(
        block,
        manager,
        singleton_ext::infinity_cl::getSlot0Call { id }.abi_encode(),
        (
            U256::from((1u128 << 96) + u128::from(tick.unsigned_abs())),
            tick,
            0u32,
            key.fee,
        )
            .abi_encode(),
    );
    rpc.answer_at(
        block,
        manager,
        singleton_ext::getLiquidityCall { id }.abi_encode(),
        liquidity.abi_encode(),
    );
    for word in -4i16..=4 {
        rpc.answer_at(
            block,
            manager,
            singleton_ext::getPoolBitmapInfoCall { id, word }.abi_encode(),
            U256::ZERO.abi_encode(),
        );
    }
}

#[tokio::test]
async fn native_singleton_pages_and_pinned_delta_survive_reorg() {
    let chain = Chain::Base;
    let hdr = make_header(chain, 40_000_000, keccak256(b"native-singletons-baseline"));
    let next = SnapshotHeader {
        block_number: hdr.block_number + 1,
        block_hash: keccak256(b"native-singletons-swap"),
        parent_hash: hdr.block_hash,
        timestamp: hdr.timestamp + 12,
        ..hdr
    };
    let core = Address::with_last_byte(51);
    let dex = Address::with_last_byte(52);
    let query = Address::with_last_byte(53);
    let manager = Address::with_last_byte(54);
    let pair = [BASE_WETH, BASE_USDC];
    let key = PancakeInfinityPoolKey {
        currency0: pair[0].into(),
        currency1: pair[1].into(),
        pool_manager: manager.into(),
        fee: 500,
        parameters: B256::from(U256::from(10) << 16usize).into(),
        ..PancakeInfinityPoolKey::default()
    };
    let seeds = [
        PoolSeed::Ekubo {
            core,
            token0: pair[0],
            token1: pair[1],
            fee: 1,
            tick_spacing: 100,
            extension: Address::ZERO,
        },
        PoolSeed::Ambient {
            dex,
            query,
            base: pair[0],
            quote: pair[1],
            pool_idx: 420,
        },
        PoolSeed::PancakeInfinityCl { key },
    ];
    let mut rpc = Wave2cMockRpc::default();
    rpc.register_block(hdr);
    rpc.register_block(next);
    for address in [core, dex, query, manager] {
        rpc.set_default_code(address);
    }
    let liquidity = 1_000_000_000_000;
    let id = mock_ekubo(
        &mut rpc,
        hdr.block_hash,
        core,
        pair,
        1,
        100,
        0,
        liquidity,
        Some([-1_000, 1_000]),
    );
    mock_ekubo(
        &mut rpc,
        next.block_hash,
        core,
        pair,
        1,
        100,
        30_000,
        liquidity + 1,
        Some([29_100, 31_100]),
    );
    mock_ambient(&mut rpc, hdr.block_hash, query, pair, 0, 50);
    mock_ambient(&mut rpc, next.block_hash, query, pair, -1, 60);
    mock_infinity(&mut rpc, hdr.block_hash, key, 0, 100);
    mock_infinity(&mut rpc, next.block_hash, key, 1, 200);

    let empty = SnapshotHeader {
        block_number: next.block_number + 1,
        block_hash: keccak256(b"native-clarity-empty-page"),
        parent_hash: next.block_hash,
        timestamp: next.timestamp + 12,
        ..next
    };
    rpc.register_block(empty);
    mock_ekubo(
        &mut rpc,
        empty.block_hash,
        core,
        pair,
        1,
        100,
        0,
        liquidity,
        None,
    );

    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_mock(chain, Arc::clone(&shared)).await;
    let tokens = pair.map(|token| token_seed(token, 12, HubTokenClass::Hub));
    let fee_caps = fee_caps_from_keys(
        &seeds
            .iter()
            .map(|seed| (seed.fee_cap_key().unwrap(), 5_000))
            .collect(),
    );
    let request = HydrationRequest {
        config: HydrationConfig {
            min_liquid_tier_e18: 0,
            ..HydrationConfig::new(chain)
        },
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let baseline = hydrate_pool_snapshot_with_store(&client, &hdr, &request, None, None)
        .await
        .unwrap();
    assert!(
        baseline.rejected_pools.is_empty(),
        "{:?}",
        baseline.rejected_pools
    );
    let snapshot = baseline.snapshot;
    let ekubo = snapshot.uni_v3.pool_ids[0];
    assert_eq!(snapshot.uni_v3.flavor[0], ClmmFlavor::EkuboQ128);
    assert_eq!(snapshot.uni_v3.pool_key_id[0].to_b256(), id);
    assert_eq!(snapshot.uni_v3.ekubo_fee_q64_at(0), Some(1));
    assert_eq!(snapshot.uni_v3.ticks.tick_idx, [-1_000, 1_000]);
    assert!(snapshot.bitmaps.active_pools.contains(ekubo.0));
    let order = snapshot.csr.tokens_for_pool(ekubo).unwrap();
    let quote =
        hpm_protocols::quote_pool_swap(&snapshot, ekubo, order[0], order[1], U256::from(1_000_001))
            .unwrap();
    assert_eq!(quote.amount_out, U256::from(999_999));
    assert_eq!(quote.fee_paid, U256::ONE);

    let empty_page = hydrate_pool_snapshot_with_store(
        &client,
        &empty,
        &HydrationRequest {
            pools: &seeds[..1],
            ..request
        },
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(empty_page.snapshot.uni_v3.tick_page_range[0].len, 0);
    assert!(empty_page.snapshot.bitmaps.active_pools.contains(ekubo.0));
    assert_eq!(
        hpm_protocols::quote_pool_swap(
            &empty_page.snapshot,
            ekubo,
            order[0],
            order[1],
            U256::from(100),
        )
        .unwrap()
        .amount_out,
        U256::from(98)
    );
    assert!(matches!(
        hpm_protocols::quote_pool_swap(
            &empty_page.snapshot,
            ekubo,
            order[0],
            order[1],
            U256::from(liquidity),
        ),
        Err(hpm_protocols::ProtocolError::TickWindowExhausted { .. })
    ));

    let header_only = HydrationRequest {
        config: HydrationConfig {
            tick_mode: TickHydrationMode::HeaderOnly,
            ..request.config
        },
        ..request
    };
    let mut lazy = Arc::unwrap_or_clone(
        hydrate_pool_snapshot_with_store(&client, &hdr, &header_only, None, None)
            .await
            .unwrap()
            .snapshot,
    );
    assert!(!lazy.bitmaps.active_pools.contains(ekubo.0));
    assert!(lazy.needs_route_pages(ekubo));
    // Loading a snapshot derives eligibility again. A first read is already right: this pool lacks
    // its pages, not its liquidity, and has to stay in the liquid tier to be offered for them.
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("first-read.rkyv");
    lazy.write_rkyv_file(&path).unwrap();
    let loaded = IndexerStore::load_snapshot_file(&path).unwrap();
    assert!(loaded.bitmaps.liquid_tier_pools.contains(ekubo.0));
    assert_eq!(loaded.bitmaps, lazy.bitmaps);
    assert_eq!(loaded.csr.pool_locator, lazy.csr.pool_locator);
    hydrate_candidate_pages_for_snapshot(&client, &mut lazy, &[ekubo], &LazyPageCache::new(), 4, 0)
        .await
        .unwrap();
    assert!(lazy.bitmaps.active_pools.contains(ekubo.0));
    assert_eq!(lazy.uni_v3.ticks.tick_idx, snapshot.uni_v3.ticks.tick_idx);

    let mut block_a = Arc::unwrap_or_clone(
        hydrate_pool_snapshot_with_store(&client, &hdr, &header_only, None, None)
            .await
            .unwrap()
            .snapshot,
    );
    let mut block_b = Arc::unwrap_or_clone(
        hydrate_pool_snapshot_with_store(&client, &next, &header_only, None, None)
            .await
            .unwrap()
            .snapshot,
    );
    let cache = LazyPageCache::new();
    let mut cached_a = block_a.clone();
    hydrate_candidate_pages_for_snapshot(&client, &mut cached_a, &[ekubo], &cache, 3, 0)
        .await
        .unwrap();
    assert_eq!(cache.len(), 1);
    let pause = Arc::new(PausedPageReply::default());
    shared.write().paused_page = Some((hdr.block_hash, Arc::clone(&pause)));
    let candidates = [ekubo];
    let in_flight =
        hydrate_candidate_pages_for_snapshot(&client, &mut block_a, &candidates, &cache, 4, 0);
    let advance = async {
        tokio::time::timeout(std::time::Duration::from_secs(5), pause.arrived.notified())
            .await
            .unwrap();
        hydrate_candidate_pages_for_snapshot(&client, &mut block_b, &candidates, &cache, 4, 0)
            .await
            .unwrap();
        assert_eq!(cache.len(), 1);
        pause.resume.notify_one();
    };
    let (old_result, ()) = tokio::join!(in_flight, advance);
    assert_eq!(old_result.unwrap().hydrated_clmm_pools, 1);
    assert_eq!(
        cache.len(),
        1,
        "evicted block A must not repopulate the cache"
    );

    let dir = TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    store
        .publish_snapshot(chain, PoolSnapshot::clone(&snapshot))
        .unwrap();
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let updated = engine
        .sync_to_block(chain, next.block_number)
        .await
        .unwrap();
    assert_eq!(updated.clmm_updates, 3);
    assert_eq!(updated.snapshot.uni_v3.tick, [30_000, 1, 1]);
    assert_eq!(updated.snapshot.uni_v3.liquidity, [liquidity + 1, 60, 200]);
    assert_eq!(updated.snapshot.uni_v3.ticks.tick_idx, [29_100, 31_100]);
    assert_ne!(
        updated.snapshot.uni_v3.sqrt_price_x96[1..],
        snapshot.uni_v3.sqrt_price_x96[1..]
    );
    assert_ne!(
        updated.snapshot.uni_v3.hydrated_word_bounds[0],
        snapshot.uni_v3.hydrated_word_bounds[0],
    );
    assert_ne!(
        updated.snapshot.uni_v3.sqrt_price_x96[0],
        snapshot.uni_v3.sqrt_price_x96[0]
    );
    let raw = store
        .journal()
        .aux_delta_bytes(chain, next.block_number)
        .unwrap()
        .unwrap();
    assert!(raw.starts_with(b"HPM-AUX-8\0"));
    assert_eq!(
        IndexerStore::decode_auxiliary_delta_bytes(&raw)
            .unwrap()
            .extended_pool_deltas
            .len(),
        3
    );

    let refreshed = engine
        .sync_to_block(chain, empty.block_number)
        .await
        .unwrap();
    assert_eq!(
        refreshed
            .snapshot
            .bitmaps
            .active_pools
            .iter()
            .collect::<Vec<_>>(),
        [ekubo.0],
    );
    assert_eq!(refreshed.snapshot.uni_v3.tick_page_range[0].len, 0);
    assert_eq!(&refreshed.snapshot.uni_v3.liquidity[1..], &[0, 0]);
    assert!(
        refreshed.snapshot.uni_v3.hydrated_word_bounds[1..]
            .iter()
            .all(|coverage| coverage.bounds().is_none())
    );
    let fork_hash = keccak256(b"native-singletons-reorg");
    {
        let mut rpc = shared.write();
        rpc.register_block(SnapshotHeader {
            block_hash: fork_hash,
            ..next
        });
        rpc.register_block(SnapshotHeader {
            block_hash: keccak256(b"native-singletons-reorg-child"),
            parent_hash: fork_hash,
            ..empty
        });
    }
    let rolled_back = engine.sync_to_block(chain, hdr.block_number).await.unwrap();
    assert_eq!(rolled_back.reorg_recovery.unwrap().unwound_blocks, 2);
    assert_eq!(rolled_back.snapshot.uni_v3, snapshot.uni_v3);
    assert_eq!(
        rolled_back.snapshot.bitmaps.active_pools,
        snapshot.bitmaps.active_pools
    );
}

#[tokio::test]
async fn ekubo_full_range_hydrates_zero_native_fee_without_bitmap_reads() {
    let chain = Chain::Base;
    let header = make_header(chain, 40_000_000, keccak256(b"ekubo-full-range"));
    let core = Address::with_last_byte(51);
    let pair = [BASE_WETH, BASE_USDC];
    let seeds = [PoolSeed::Ekubo {
        core,
        token0: pair[0],
        token1: pair[1],
        fee: 0,
        tick_spacing: 0,
        extension: Address::ZERO,
    }];
    let mut rpc = Wave2cMockRpc::default();
    rpc.register_block(header);
    rpc.set_default_code(core);
    let liquidity = 1_000_000_000_000;
    mock_ekubo(
        &mut rpc,
        header.block_hash,
        core,
        pair,
        0,
        0,
        0,
        liquidity,
        None,
    );
    let client = serve_mock(chain, Arc::new(RwLock::new(rpc))).await;
    let tokens = pair.map(|token| token_seed(token, 12, HubTokenClass::Hub));
    let fee_caps = fee_caps_from_keys(&BTreeMap::from([(seeds[0].fee_cap_key().unwrap(), 5_000)]));
    let request = HydrationRequest {
        config: HydrationConfig {
            min_liquid_tier_e18: 0,
            ..HydrationConfig::new(chain)
        },
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fee_caps,
        registry: None,
    };
    let report = hydrate_pool_snapshot_with_store(&client, &header, &request, None, None)
        .await
        .unwrap();
    assert!(
        report.rejected_pools.is_empty(),
        "{:?}",
        report.rejected_pools
    );
    let snapshot = &report.snapshot;
    let pool = hpm_pool_state::PoolId(0);
    assert!(snapshot.bitmaps.active_pools.contains(pool.0));
    assert!(!snapshot.needs_route_pages(pool));
    assert_eq!(snapshot.uni_v3.ekubo_fee_q64_at(0), Some(0));
    assert_eq!(snapshot.uni_v3.tick_page_range[0].len, 0);
    let tokens = snapshot.csr.tokens_for_pool(pool).unwrap();
    let quote =
        hpm_protocols::quote_pool_swap(snapshot, pool, tokens[0], tokens[1], U256::from(100))
            .unwrap();
    assert_eq!(quote.amount_out, U256::from(99));
    assert_eq!(quote.fee_paid, U256::ZERO);
}

#[tokio::test]
async fn fluid_and_carbon_quote_native_curves_and_restore_them_after_reorg() {
    let chain = Chain::Base;
    let hdr = make_header(chain, 40_000_000, keccak256(b"native-shifted-baseline"));
    let next = SnapshotHeader {
        block_number: hdr.block_number + 1,
        block_hash: keccak256(b"native-shifted-change"),
        parent_hash: hdr.block_hash,
        timestamp: hdr.timestamp + 12,
        ..hdr
    };
    let fluid = Address::with_last_byte(61);
    let carbon = Address::with_last_byte(62);
    let resolver = address!("05Bd8269A20C472b148246De20E6852091BF16Ff");
    let tokens = [BASE_WETH, BASE_USDC];
    let seeds = [
        (fluid, ShiftedFlavor::FluidDex),
        (carbon, ShiftedFlavor::CarbonAsym),
    ]
    .map(|(address, flavor)| PoolSeed::ShiftedCp {
        address,
        token0: tokens[0],
        token1: tokens[1],
        flavor,
        fee_ppm_01: 0,
        fee_ppm_10: 0,
        expected_codehash: None,
    });
    let limit = |available| shifted_cp_ext::FluidTokenLimit {
        available: U256::from(available),
        expandsTo: U256::from(available),
        expandDuration: U256::ZERO,
    };
    let fluid_reserves = |collateral_r1| {
        shifted_cp_ext::getPoolReservesAdjustedCall::abi_encode_returns(
            &shifted_cp_ext::FluidPoolReserves {
                pool: fluid,
                token0: tokens[0],
                token1: tokens[1],
                fee: U256::ZERO,
                centerPrice: U256::ONE,
                collateral: shifted_cp_ext::FluidCollateralReserves {
                    real0: U256::from(1_000),
                    real1: U256::from(1_000),
                    imaginary0: U256::from(1_000),
                    imaginary1: U256::from(collateral_r1),
                },
                debt: shifted_cp_ext::FluidDebtReserves {
                    debt0: U256::ONE,
                    debt1: U256::ONE,
                    real0: U256::from(1_000),
                    real1: U256::from(100),
                    imaginary0: U256::from(1_000),
                    imaginary1: U256::from(100),
                },
                limits: shifted_cp_ext::FluidDexLimits {
                    withdrawable0: limit(1_000),
                    withdrawable1: limit(1_000),
                    borrowable0: limit(1_000),
                    borrowable1: limit(100),
                },
            },
        )
    };
    let strategy_id = (U256::from(7) << 128usize) | U256::from(21);
    let strategy = |inventory| shifted_cp_ext::CarbonStrategy {
        id: strategy_id,
        owner: Address::with_last_byte(63),
        tokens,
        orders: [
            shifted_cp_ext::CarbonOrder {
                y: 1_000,
                z: 1_000,
                A: 0,
                B: 1 << 46,
            },
            shifted_cp_ext::CarbonOrder {
                y: inventory,
                z: 1_000,
                A: 1 << 46,
                B: 1 << 46,
            },
        ],
    };
    let mut rpc = Wave2cMockRpc::default();
    for block in [hdr, next] {
        rpc.register_block(block);
    }
    for address in [fluid, carbon] {
        rpc.set_default_code(address);
    }
    let fluid_call = shifted_cp_ext::getPoolReservesAdjustedCall { pool: fluid }.abi_encode();
    rpc.answer(resolver, fluid_call.clone(), fluid_reserves(1_000));
    rpc.answer_at(next.block_hash, resolver, fluid_call, fluid_reserves(1_200));
    let fluid_config = shifted_cp_ext::readFromStorageCall {
        slot: B256::from(U256::ONE),
    }
    .abi_encode();
    rpc.answer(fluid, fluid_config.clone(), U256::from(3u8).abi_encode());
    rpc.answer_at(
        next.block_hash,
        fluid,
        fluid_config,
        U256::from(3 | (17 << 19)).abi_encode(),
    );
    rpc.answer(
        carbon,
        shifted_cp_ext::strategiesByPairCall {
            token0: tokens[0],
            token1: tokens[1],
            startIndex: U256::ZERO,
            endIndex: U256::from(32),
        }
        .abi_encode(),
        vec![strategy(1_000)].abi_encode(),
    );
    rpc.answer_at(
        next.block_hash,
        carbon,
        shifted_cp_ext::strategyCall { id: strategy_id }.abi_encode(),
        shifted_cp_ext::strategyCall::abi_encode_returns(&strategy(900)),
    );
    rpc.answer(
        carbon,
        shifted_cp_ext::pairTradingFeePPMCall {
            token0: tokens[0],
            token1: tokens[1],
        }
        .abi_encode(),
        U256::ZERO.abi_encode(),
    );

    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_mock(chain, Arc::clone(&shared)).await;
    let tok = tokens.map(|token| token_seed(token, 12, HubTokenClass::Hub));
    let caps = BTreeMap::from([(fluid, 5_000), (carbon, 5_000)]);
    let request = HydrationRequest {
        config: HydrationConfig::new(chain),
        strictness: HydrationStrictness::FailClosed,
        tokens: &tok,
        pools: &seeds,
        fee_caps: &caps,
        registry: None,
    };
    let baseline = hydrate_pool_snapshot_with_store(&client, &hdr, &request, None, None)
        .await
        .unwrap();
    assert!(
        baseline.rejected_pools.is_empty(),
        "{:?}",
        baseline.rejected_pools
    );
    let snapshot = baseline.snapshot;
    for (row, expected) in [(0, 90), (1, 24)] {
        let id = snapshot.shifted_cp.pool_ids[row];
        let pair = snapshot.csr.tokens_for_pool(id).unwrap();
        let quote =
            hpm_protocols::quote_pool_swap(&snapshot, id, pair[0], pair[1], U256::from(100))
                .unwrap();
        assert_eq!(quote.amount_out, U256::from(expected));
    }
    let carbon_orders = snapshot.shifted_cp.carbon_orders_at(1).unwrap();
    assert_eq!([carbon_orders[0].a, carbon_orders[0].b], [0, 1 << 46]);
    assert_eq!(
        snapshot.shifted_cp.carbon_strategy_id[1].to_u256(),
        strategy_id
    );

    let dir = TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    store
        .publish_snapshot(chain, PoolSnapshot::clone(&snapshot))
        .unwrap();
    let sync = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let updated = sync.sync_to_block(chain, next.block_number).await.unwrap();
    assert_eq!(
        updated.snapshot.shifted_cp.carbon_orders_at(1).unwrap()[1].y,
        900
    );
    let fluid_curve = updated.snapshot.shifted_cp.fluid_curves_at(0).unwrap();
    assert_eq!(fluid_curve.col_r1.to_u256(), U256::from(1_200));
    assert_eq!(fluid_curve.revenue_cut_percent, 17);

    shared.write().register_block(SnapshotHeader {
        block_hash: keccak256(b"native-shifted-reorg"),
        ..next
    });
    let rollback = sync.sync_to_block(chain, hdr.block_number).await.unwrap();
    assert!(rollback.reorg_recovery.is_some());
    assert_eq!(rollback.snapshot.shifted_cp, snapshot.shifted_cp);
}

#[test]
fn store_checkpoints_only_v5_and_v7_auxiliary_journals_and_preserves_snapshot() {
    for (raw, checkpoint) in [
        (Some(b"HPM-AUX-5\0".as_slice()), true),
        (Some(b"HPM-AUX-7\0\xff"), true),
        (Some(b"HPM-AUX-7"), false),
        (Some(b"HPM-AUX-5\xff"), false),
        (Some(b"HPM-AUX-8L\0"), false),
        (Some(b"HPM-AUX-8\0"), false),
        (None, false),
    ] {
        assert_eq!(
            auxiliary_tip_was_checkpointed(raw),
            checkpoint,
            "row {raw:?}"
        );
    }
}

fn auxiliary_tip_was_checkpointed(raw: Option<&[u8]>) -> bool {
    let dir = TempDir::new().unwrap();
    let chain = Chain::Base;
    let pinned = make_header(chain, 40_000_000, keccak256(b"auxiliary-checkpoint"));
    let store = IndexerStore::open(dir.path()).unwrap();
    let csr = hpm_pool_state::PoolGraphCsr::build(0, &[], Vec::new()).unwrap();
    let snapshot = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(pinned.to_block_ref()),
        Vec::new(),
        csr,
        hpm_pool_state::PoolBitmaps::default(),
    );
    store.publish_snapshot(chain, snapshot).unwrap();
    let header = hpm_pool_state::BlockHeaderRecord {
        block_number: pinned.block_number,
        block_hash: pinned.block_hash.into(),
        parent_hash: pinned.parent_hash.into(),
        state_root: pinned.state_root.into(),
        timestamp: pinned.timestamp,
        base_fee_per_gas: pinned.base_fee_per_gas,
    };
    let delta = hpm_pool_state::ReversibleBlockDelta {
        block_number: pinned.block_number,
        block_hash: pinned.block_hash.into(),
        parent_hash: pinned.parent_hash.into(),
        uni_v2_deltas: Vec::new(),
        clmm_deltas: Vec::new(),
    };
    if let Some(raw) = raw {
        store
            .journal()
            .append_block_delta_with_aux(chain, header, &delta, raw)
            .unwrap();
    } else {
        store
            .journal()
            .append_block_delta(chain, header, &delta)
            .unwrap();
    }
    drop(store);
    let migrated = IndexerStore::open(dir.path()).unwrap();
    assert_eq!(
        migrated
            .active_snapshot(chain)
            .unwrap()
            .header
            .block_hash
            .to_b256(),
        pinned.block_hash,
        "recovery must preserve the pinned snapshot for row {raw:?}"
    );
    assert_eq!(
        migrated.persisted_snapshot_format_version().unwrap(),
        Some(8),
        "recovery must preserve the current snapshot format for row {raw:?}"
    );
    migrated.journal().latest_block(chain).unwrap().is_none()
}

#[tokio::test]
async fn cow_bpool_refresh_and_reorg_use_native_pool_state() {
    let chain = Chain::Base;
    let base = make_header(chain, 50_000_000, keccak256(b"cow-bpool-base"));
    let next = SnapshotHeader {
        block_number: base.block_number + 1,
        block_hash: keccak256(b"cow-bpool-forward"),
        parent_hash: base.block_hash,
        timestamp: base.timestamp + 12,
        ..base
    };
    let fork = SnapshotHeader {
        block_hash: keccak256(b"cow-bpool-fork"),
        ..next
    };
    let pool = Address::repeat_byte(0x96);
    let tokens = [
        token_seed(BASE_WETH, 18, HubTokenClass::Hub),
        token_seed(BASE_USDC, 6, HubTokenClass::Hub),
    ];
    let seeds = [PoolSeed::CowBPool {
        address: pool,
        tokens: vec![BASE_WETH, BASE_USDC],
    }];
    let mut rpc = Wave2cMockRpc::default();
    rpc.register_block(base);
    rpc.register_block(next);
    rpc.set_default_code(pool);
    rpc.answer(
        pool,
        balancer_ext::isFinalizedCall {}.abi_encode(),
        true.abi_encode(),
    );
    rpc.answer(
        pool,
        balancer_ext::getFinalTokensCall {}.abi_encode(),
        vec![BASE_WETH, BASE_USDC].abi_encode(),
    );
    rpc.answer(
        pool,
        balancer_ext::getSwapFeeCall {}.abi_encode(),
        U256::from(1_000_000_000_000_000u64).abi_encode(),
    );
    for token in [BASE_WETH, BASE_USDC] {
        rpc.answer(
            pool,
            balancer_ext::getBalanceCall { token }.abi_encode(),
            U256::from(20_000).abi_encode(),
        );
        rpc.answer(
            pool,
            balancer_ext::getNormalizedWeightCall { token }.abi_encode(),
            U256::from(500_000_000_000_000_000u64).abi_encode(),
        );
    }
    rpc.answer_at(
        next.block_hash,
        pool,
        balancer_ext::getBalanceCall { token: BASE_WETH }.abi_encode(),
        U256::from(25_000).abi_encode(),
    );
    let shared = Arc::new(RwLock::new(rpc));
    let client = serve_mock(chain, Arc::clone(&shared)).await;
    let dir = TempDir::new().unwrap();
    let store = IndexerStore::open(dir.path()).unwrap();
    let fees = BTreeMap::from([(pool, 3_000)]);
    let request = HydrationRequest {
        config: HydrationConfig::new(chain),
        strictness: HydrationStrictness::FailClosed,
        tokens: &tokens,
        pools: &seeds,
        fee_caps: &fees,
        registry: None,
    };
    let baseline = hydrate_pool_snapshot_with_store(&client, &base, &request, Some(&store), None)
        .await
        .unwrap();
    assert_eq!(baseline.hydrated_pools, 1, "{:?}", baseline.rejected_pools);
    assert_eq!(
        baseline.snapshot.balancer.flavor,
        [hpm_pool_state::BalancerFlavor::CowBPool]
    );
    store
        .publish_snapshot(chain, Arc::unwrap_or_clone(baseline.snapshot))
        .unwrap();
    let engine = DeltaSyncEngine::new(&client, &store, DeltaSyncConfig::default());
    let forward = engine
        .sync_to_block(chain, next.block_number)
        .await
        .unwrap();
    assert_eq!(
        forward.snapshot.balancer.balances[0].to_u256(),
        U256::from(25_000)
    );
    let _ = forward;
    shared.write().register_block(fork);
    let canonical = engine
        .sync_to_block(chain, fork.block_number)
        .await
        .unwrap();
    assert_eq!(canonical.reorg_recovery.unwrap().unwound_blocks, 1);
    assert_eq!(
        canonical.snapshot.balancer.balances[0].to_u256(),
        U256::from(20_000)
    );
}
