//! PR-38.4 sans-IO session integration tests over the real `protocols/aero/provider.hcl`,
//! `protocols/uniswap_v3/provider.hcl`, and `protocols/weth/provider.hcl` modules:
//! - Observation of a bound staked CL position (`present = Known(true)`, `staked = Known(true)`,
//!   `range`, `absorbs = Pair`, ERC-721 custody probes, `evaluate_import = Owned`);
//! - Observation of a bound unstaked CL position (`staked = Known(false)`, `evaluate_import = Owned`
//!   when `liquidity > 0` and `Refused { name: "empty" }` when `liquidity == 0`);
//! - Discovery of unbound matching NFTs across wallet `owned_ids` and `cl_gauge::stakedValues`
//!   filtered by `nfpm::positions`;
//! - Resolution + Binding of `create`, `update "staked"`, `increase`, and `harvest` including
//!   `ReceiptRules` round-trip through `hpm_execution_ir::model::decode_logs`;
//! - Venue reads & decoding (`aero/metarouter` dynamic fee cap + `clone_of` TWAP, `uniswap_v3`).

#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration test fixtures and assertions"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::OnceLock;

use alloy_dyn_abi::DynSolValue;
use alloy_primitives::{Address, B256, Bytes, I256, U256, address, b256, keccak256};
use hpm_domain::{
    AssetId, BlockRef, Chain, FileId, PolicyId, ResourceAddress, SourceFile, UnavailableReason,
};
use hpm_execution_ir::model::{
    AbsorbTarget, AttrName, AttrValue, BindingIdentity, BindingOrigin, BindingRecord, BoundKind,
    BoundSource, ChainObservation, ChainRulesProbe, ChangeReason, DecodableLog, Finality,
    FlowAmount, Intent, IntentIndex, IntentKind, IntentSet, IntentStatus, Management, Observed,
    ObservedAttr, ObservedState, OperatorScan, PoolKindSlug, RECORD_SCHEMA_VERSION, ReadKind,
    ReadOutcome, ReadResult, RequestQuantity, Reversibility, RoundPlan, StateSnapshot,
    TokenStandard, TransitionKey, TransitionRequest, decode_logs,
};
use hpm_hcl::{
    CallBinder, CompileMode, CompileOptions, CompiledFile, CompiledStrategy, ImportVerdict,
    ModuleResolutionPolicy, ObservationParts, ObservationSession, TransitionResolver, compile_any,
    evaluate_import,
};
use hpm_registry::{ContractRegistry, ManifestFile};
use sha2::{Digest, Sha256};

const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
const WETH_BASE: Address = address!("0x4200000000000000000000000000000000000006");
const USDC_BASE: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const POOL_ADDR: Address = address!("0xaa00000000000000000000000000000000000001");
const GAUGE_ADDR: Address = address!("0xaa00000000000000000000000000000000000002");
const UNI_POOL_ADDR: Address = address!("0xbb00000000000000000000000000000000000003");
const ZERO_ADDR: Address = Address::ZERO;

// Canonical Base addresses pinned in protocols/aero/provider.hcl.
const AERO_TOKEN: Address = address!("0x3f5bF3EdAc59d650D8fDf9657a71F2f904A3a4Ee");
const AERO_FACTORY_REG: Address = address!("0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E");
const AERO_CL_FACTORY: Address = address!("0x9CB220581b91b0C83223012FE69688b92aD07a76");
const AERO_NFPM: Address = address!("0x4857DB576eE0e45F10525eC59527BfD10beeC60b");
const AERO_CL_POOL_IMPL: Address = address!("0x1642634C8CB1C9f1B84c9a1a08534F8c3F4E89f8");
const AERO_CL_GAUGE_IMPL: Address = address!("0x89E91A960154b1ed6c093039a8F0725ab67D14E0");
const AERO_FEE_HOOK: Address = address!("0xC0ed888AfE87ed1AcF01D9f19bB850159e3ce434");
const UNI_FACTORY_BASE: Address = address!("0x33128a8fC17869897dcE68Ed026d694621f6FDfD");

const SYNTHETIC_RUNTIME: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn selector_of(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    let mut sel = [0_u8; 4];
    sel.copy_from_slice(h.as_slice().get(..4).expect("4-byte selector"));
    sel
}

const fn base_block() -> BlockRef {
    BlockRef {
        chain: Chain::Base,
        number: 64_184_800,
        hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        parent_hash: b256!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
        timestamp: 1_750_000_000,
    }
}

fn eip1167_clone_bytecode(implementation: Address) -> Bytes {
    let mut code = Vec::with_capacity(45);
    code.extend_from_slice(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]);
    code.extend_from_slice(implementation.as_slice());
    code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    Bytes::from(code)
}

fn sha_pin(text: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(text.as_bytes())))
}

/// Offline harness that loads the verbatim production `protocols/{aero,uniswap_v3,weth}/provider.hcl`
/// and `fixtures/v2/aero-cl.hcl`, substituting only the `verified_hash` / manifest `codehash`
/// values for the 18 pinned contracts with `keccak256(SYNTHETIC_RUNTIME)` so sans-IO `ReadKind::Code`
/// checks run offline without live RPC bytecode.
struct OfflineAeroHarness {
    strategy: CompiledStrategy,
}

fn harness() -> &'static OfflineAeroHarness {
    static HARNESS: OnceLock<OfflineAeroHarness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let root = repo_root();
        let contracts_dir = root.join("contracts");
        let synthetic_hash = format!("{:#x}", keccak256(SYNTHETIC_RUNTIME));

        let contract_ids = [
            "aero_token_base",
            "aero_staking_escrow_base",
            "aero_voter_base",
            "aero_leaf_voter_base",
            "aero_factory_registry_base",
            "aero_metarouter_base",
            "aero_metaquoter_base",
            "aero_cl_factory_base",
            "aero_cl_nfpm_base",
            "aero_cl_pool_impl_base",
            "aero_cl_gauge_impl_base",
            "aero_cl_dynamic_swap_fee_hook_base",
            "uniswap_v3_factory_base",
            "uniswap_v3_factory_eth",
            "uniswap_v3_swap_router02_base",
            "uniswap_v3_swap_router02_eth",
            "weth_base",
            "weth_eth",
        ];
        // `protocols/uniswap_v3/provider.hcl` also references `abi = "uniswap/UniswapV3Pool"`,
        // which is registered via `uniswap_v3_pool_sample_eth`.
        let abi_only_ids = ["uniswap_v3_pool_sample_eth"];

        let manifest_text = std::fs::read_to_string(contracts_dir.join("manifest.toml"))
            .expect("read contracts/manifest.toml");
        let mut manifest =
            ManifestFile::from_toml_str(&manifest_text).expect("parse manifest.toml");
        manifest.contracts.retain(|c| {
            contract_ids.contains(&c.id.as_str()) || abi_only_ids.contains(&c.id.as_str())
        });

        let mut aero_hcl = std::fs::read_to_string(root.join("protocols/aero/provider.hcl"))
            .expect("read aero provider");
        let mut uni_hcl = std::fs::read_to_string(root.join("protocols/uniswap_v3/provider.hcl"))
            .expect("read uniswap_v3 provider");
        let mut weth_hcl = std::fs::read_to_string(root.join("protocols/weth/provider.hcl"))
            .expect("read weth provider");

        for id in contract_ids {
            let entry = manifest
                .contracts
                .iter_mut()
                .find(|c| c.id == id)
                .expect("manifest entry");
            let real_hash = entry.codehash.to_ascii_lowercase();
            entry.codehash.clone_from(&synthetic_hash);
            aero_hcl = aero_hcl.replace(&real_hash, &synthetic_hash);
            uni_hcl = uni_hcl.replace(&real_hash, &synthetic_hash);
            weth_hcl = weth_hcl.replace(&real_hash, &synthetic_hash);
        }

        let reg = ContractRegistry::from_manifest(&contracts_dir, &manifest)
            .expect("offline patched registry");

        let fixture_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v2/aero-cl.hcl");
        let mut patched_strategy = std::fs::read_to_string(&fixture_path).expect("read fixture");
        for (source_path, hcl) in [
            ("protocols/aero/provider.hcl", &aero_hcl),
            ("protocols/uniswap_v3/provider.hcl", &uni_hcl),
            ("protocols/weth/provider.hcl", &weth_hcl),
        ] {
            let new_pin = sha_pin(hcl);
            let marker = format!("source  = \"{source_path}\"");
            let pos = patched_strategy.find(&marker).expect("module source");
            let tail = patched_strategy.get(pos..).expect("slice");
            let sha_rel = tail.find("sha256:").expect("sha256 pin");
            let sha_start = pos + sha_rel;
            let sha_end = sha_start + 7 + 64;
            patched_strategy.replace_range(sha_start..sha_end, &new_pin);
        }

        let mut modules = BTreeMap::new();
        modules.insert(String::from("protocols/aero/provider.hcl"), aero_hcl);
        modules.insert(String::from("protocols/uniswap_v3/provider.hcl"), uni_hcl);
        modules.insert(String::from("protocols/weth/provider.hcl"), weth_hcl);

        let file = SourceFile::new(FileId(0), "aero-cl.hcl", patched_strategy).expect("source");
        let opts = CompileOptions {
            mode: CompileMode::Check,
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            modules,
            ..CompileOptions::default()
        };
        let outcome = compile_any(&file, Some(&reg), &opts);
        assert!(
            !outcome.diagnostics.has_errors(),
            "offline aero strategy failed to compile: {:?}",
            outcome.diagnostics.diagnostics
        );
        let strategy = match outcome.file {
            Some(CompiledFile::V2(s)) => Some(*s),
            _ => None,
        }
        .expect("expected CompiledFile::V2");
        OfflineAeroHarness { strategy }
    })
}

fn encode_slot0(sqrt_price_x96: U256, tick: i32) -> Bytes {
    Bytes::from(
        DynSolValue::Tuple(vec![
            DynSolValue::Uint(sqrt_price_x96, 160),
            DynSolValue::Int(I256::try_from(tick).expect("tick"), 24),
            DynSolValue::Uint(U256::ZERO, 16),
            DynSolValue::Uint(U256::from(10_u32), 16),
            DynSolValue::Uint(U256::from(10_u32), 16),
            DynSolValue::Bool(true),
        ])
        .abi_encode_params(),
    )
}

fn encode_nfpm_position(
    token0: Address,
    token1: Address,
    tick_spacing: i32,
    tick_lower: i32,
    tick_upper: i32,
    liquidity: u128,
) -> Bytes {
    Bytes::from(
        DynSolValue::Tuple(vec![
            DynSolValue::Uint(U256::ZERO, 96),
            DynSolValue::Address(ZERO_ADDR),
            DynSolValue::Address(token0),
            DynSolValue::Address(token1),
            DynSolValue::Int(I256::try_from(tick_spacing).expect("ts"), 24),
            DynSolValue::Int(I256::try_from(tick_lower).expect("tl"), 24),
            DynSolValue::Int(I256::try_from(tick_upper).expect("tu"), 24),
            DynSolValue::Uint(U256::from(liquidity), 128),
            DynSolValue::Uint(U256::ZERO, 256),
            DynSolValue::Uint(U256::ZERO, 256),
            DynSolValue::Uint(U256::ZERO, 128),
            DynSolValue::Uint(U256::ZERO, 128),
        ])
        .abi_encode_params(),
    )
}

fn encode_u256_array(ids: &[u64]) -> Bytes {
    Bytes::from(
        DynSolValue::Array(
            ids.iter()
                .map(|&id| DynSolValue::Uint(U256::from(id), 256))
                .collect(),
        )
        .abi_encode(),
    )
}

fn encode_twap_return(tick_ago: i64, tick_now: i64) -> Bytes {
    let ticks = DynSolValue::Array(vec![
        DynSolValue::Int(I256::try_from(tick_ago).expect("tick_ago"), 56),
        DynSolValue::Int(I256::try_from(tick_now).expect("tick_now"), 56),
    ]);
    let secs = DynSolValue::Array(vec![
        DynSolValue::Uint(U256::ZERO, 160),
        DynSolValue::Uint(U256::ZERO, 160),
    ]);
    Bytes::from(DynSolValue::Tuple(vec![ticks, secs]).abi_encode_params())
}

fn decode_u256_arg(calldata: &[u8]) -> u64 {
    let mut word = [0_u8; 32];
    word.copy_from_slice(calldata.get(4..36).expect("first uint256 arg"));
    U256::from_be_bytes(word).to::<u64>()
}

struct CannedClChain {
    /// `token_id -> (owner, is_staked, tick_lower, tick_upper, liquidity)`
    positions: BTreeMap<u64, (Address, bool, i32, i32, u128)>,
    owned_log_ids: Vec<u64>,
    staked_ids: Vec<u64>,
    earned: U256,
}

impl CannedClChain {
    fn answer(&self, kind: &ReadKind) -> ReadOutcome {
        let sel_get_pool = selector_of("getPool(address,address,int24)");
        let sel_slot0 = selector_of("slot0()");
        let sel_target_to_gauge = selector_of("targetToGauge(address)");
        let sel_owner_of = selector_of("ownerOf(uint256)");
        let sel_staked_contains = selector_of("stakedContains(address,uint256)");
        let sel_positions = selector_of("positions(uint256)");
        let sel_earned = selector_of("earned(address)");
        let sel_staked_values = selector_of("stakedValues(address)");
        let sel_get_approved = selector_of("getApproved(uint256)");
        let sel_is_approved_all = selector_of("isApprovedForAll(address,address)");
        let sel_balance_of = selector_of("balanceOf(address)");
        let sel_allowance = selector_of("allowance(address,address)");

        match kind {
            ReadKind::Code { address } if *address == POOL_ADDR => {
                ReadOutcome::Returned(eip1167_clone_bytecode(AERO_CL_POOL_IMPL))
            }
            ReadKind::Code { address } if *address == GAUGE_ADDR => {
                ReadOutcome::Returned(eip1167_clone_bytecode(AERO_CL_GAUGE_IMPL))
            }
            ReadKind::Code { address } if *address == HOLDER => ReadOutcome::Returned(Bytes::new()),
            ReadKind::Code { .. } => ReadOutcome::Returned(Bytes::from_static(SYNTHETIC_RUNTIME)),
            ReadKind::NativeBalance { .. } => ReadOutcome::Returned(Bytes::from(
                DynSolValue::Uint(U256::from(1_000_000_000_000_000_000_u128), 256).abi_encode(),
            )),
            ReadKind::Logs {
                address, topics, ..
            } if *address == AERO_NFPM => {
                let transfer_topic = keccak256(b"Transfer(address,address,uint256)");
                if topics[0] == Some(transfer_topic) {
                    ReadOutcome::Returned(encode_u256_array(&self.owned_log_ids))
                } else {
                    ReadOutcome::Returned(Bytes::new())
                }
            }
            ReadKind::EthCall { target, calldata } if *target == AERO_CL_FACTORY => {
                assert!(calldata.starts_with(&sel_get_pool), "expected getPool");
                ReadOutcome::Returned(Bytes::from(DynSolValue::Address(POOL_ADDR).abi_encode()))
            }
            ReadKind::EthCall { target, calldata } if *target == POOL_ADDR => {
                assert!(calldata.starts_with(&sel_slot0), "expected slot0");
                ReadOutcome::Returned(encode_slot0(U256::from(1_u128 << 96), -195_000))
            }
            ReadKind::EthCall { target, calldata } if *target == AERO_FACTORY_REG => {
                assert!(
                    calldata.starts_with(&sel_target_to_gauge),
                    "expected targetToGauge"
                );
                ReadOutcome::Returned(Bytes::from(DynSolValue::Address(GAUGE_ADDR).abi_encode()))
            }
            ReadKind::EthCall { target, calldata } if *target == AERO_NFPM => {
                if calldata.starts_with(&sel_owner_of) {
                    let id = decode_u256_arg(calldata);
                    match self.positions.get(&id) {
                        Some((owner, ..)) => ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(*owner).abi_encode(),
                        )),
                        None => ReadOutcome::Reverted(Bytes::new()),
                    }
                } else if calldata.starts_with(&sel_positions) {
                    let id = decode_u256_arg(calldata);
                    match self.positions.get(&id) {
                        Some((_, _, tl, tu, liq)) => ReadOutcome::Returned(encode_nfpm_position(
                            WETH_BASE, USDC_BASE, 100, *tl, *tu, *liq,
                        )),
                        None => ReadOutcome::Reverted(Bytes::new()),
                    }
                } else if calldata.starts_with(&sel_get_approved) {
                    ReadOutcome::Returned(Bytes::from(DynSolValue::Address(ZERO_ADDR).abi_encode()))
                } else if calldata.starts_with(&sel_is_approved_all) {
                    ReadOutcome::Returned(Bytes::from(DynSolValue::Bool(false).abi_encode()))
                } else {
                    ReadOutcome::Reverted(Bytes::new())
                }
            }
            ReadKind::EthCall { target, calldata } if *target == GAUGE_ADDR => {
                if calldata.starts_with(&sel_staked_contains) {
                    let mut word = [0_u8; 32];
                    word.copy_from_slice(calldata.get(36..68).expect("second arg"));
                    let id = U256::from_be_bytes(word).to::<u64>();
                    let staked = self.positions.get(&id).is_some_and(|p| p.1);
                    ReadOutcome::Returned(Bytes::from(DynSolValue::Bool(staked).abi_encode()))
                } else if calldata.starts_with(&sel_earned) {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Uint(self.earned, 256).abi_encode(),
                    ))
                } else if calldata.starts_with(&sel_staked_values) {
                    ReadOutcome::Returned(encode_u256_array(&self.staked_ids))
                } else {
                    ReadOutcome::Reverted(Bytes::new())
                }
            }
            ReadKind::EthCall { calldata, .. } if calldata.starts_with(&sel_balance_of) => {
                ReadOutcome::Returned(Bytes::from(
                    DynSolValue::Uint(U256::from(2_000_000_000_u64), 256).abi_encode(),
                ))
            }
            ReadKind::EthCall { calldata, .. } if calldata.starts_with(&sel_allowance) => {
                ReadOutcome::Returned(Bytes::from(DynSolValue::Uint(U256::ZERO, 256).abi_encode()))
            }
            _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
        }
    }
}

fn observed_state_from_parts(block: BlockRef, parts: ObservationParts) -> ObservedState {
    let balances = parts
        .balances
        .into_iter()
        .map(|((_, h, a), v)| ((h, a), v))
        .collect();
    let allowances = parts
        .allowances
        .into_iter()
        .map(|((_, o, t, s), v)| ((o, t, s), v))
        .collect();
    let nft_approvals = parts
        .nft_approvals
        .into_iter()
        .map(|((_, c, id), v)| ((c, id), v))
        .collect();
    let code = parts.code.into_iter().map(|((_, a), c)| (a, c)).collect();
    let nft_custody = parts
        .nft_custody
        .into_iter()
        .map(|((_, c, id), v)| ((c, id), v))
        .collect();
    let mut chains = BTreeMap::new();
    chains.insert(
        block.chain,
        ChainObservation {
            block,
            base_fee_per_gas: 1_000_000_000,
            priority_fee_per_gas: 1_000_000,
            accounts: BTreeMap::new(),
            balances,
            allowances,
            nft_approvals,
            resources: parts.resources,
            prices: BTreeMap::new(),
            code,
            nft_custody,
            outflows: BTreeMap::new(),
            chain_rules: ChainRulesProbe::default(),
        },
    );
    ObservedState { chains }
}

fn run_observation(
    strategy: &CompiledStrategy,
    state: &StateSnapshot,
    chain: &CannedClChain,
) -> ObservedState {
    let mut blocks = BTreeMap::new();
    blocks.insert(Chain::Base, base_block());
    let mut session = ObservationSession::new(strategy, state, &blocks).expect("start observe");
    let mut rounds = 0_u32;
    while let Some(batch) = session.next_batch() {
        rounds += 1;
        assert!(rounds < 16, "observation loop did not converge");
        let results: Vec<ReadResult> = batch
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: chain.answer(&c.kind),
            })
            .collect();
        session.ingest(results).expect("ingest batch");
    }
    let parts = session.finish().expect("finish observation");
    observed_state_from_parts(base_block(), parts)
}

fn bound_snapshot(strategy: &CompiledStrategy, token_id: u64) -> StateSnapshot {
    let addr = ResourceAddress::new("weth_usdc_cl", None).expect("addr");
    let desired = strategy.desired.resources.get(&addr).expect("desired");
    let mut bindings = BTreeMap::new();
    bindings.insert(
        addr.clone(),
        BindingRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            workspace: String::from("aero_cl_example"),
            address: addr,
            type_ref: desired.type_ref.clone(),
            chain: Chain::Base,
            holder: HOLDER,
            identity: BindingIdentity::Bound {
                id: U256::from(token_id),
            },
            management: Management::Managed,
            origin: BindingOrigin::Imported {
                block: base_block().number,
            },
            basis: None,
            last_intent: None,
            finality: Finality::Final,
            updated_at_block: base_block().number,
            operators: Some(OperatorScan {
                collection: AERO_NFPM,
                approved: Vec::new(),
                scanned_to_block: base_block().number,
            }),
        },
    );
    StateSnapshot {
        bindings,
        pending: Vec::new(),
        earmarks: Vec::new(),
        runs: Vec::new(),
    }
}

const fn empty_snapshot() -> StateSnapshot {
    StateSnapshot {
        bindings: BTreeMap::new(),
        pending: Vec::new(),
        earmarks: Vec::new(),
        runs: Vec::new(),
    }
}

#[test]
fn observe_bound_staked_and_unstaked_cl_positions_and_import_verdicts() {
    let strategy = &harness().strategy;
    let addr = ResourceAddress::new("weth_usdc_cl", None).expect("addr");
    let weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let usdc = AssetId::erc20(Chain::Base, USDC_BASE);

    // 1. Staked bound position (owned by gauge, stakedContains = true).
    let mut positions = BTreeMap::new();
    positions.insert(77_u64, (GAUGE_ADDR, true, -200_000, -190_000, 5_000_000));
    let staked_chain = CannedClChain {
        positions,
        owned_log_ids: vec![],
        staked_ids: vec![77],
        earned: U256::from(123_456_u64),
    };
    let obs_staked = run_observation(strategy, &bound_snapshot(strategy, 77), &staked_chain);
    let base_obs = obs_staked.chains.get(&Chain::Base).expect("base chain");
    let res_obs = base_obs.resources.get(&addr).expect("observed resource");
    assert_eq!(res_obs.present, Observed::Known(true));
    assert_eq!(
        res_obs.attrs.get(&AttrName::new("staked").expect("staked")),
        Some(&Observed::Known(ObservedAttr::Exact(AttrValue::Flag(true))))
    );
    assert_eq!(
        res_obs.attrs.get(&AttrName::new("range").expect("range")),
        Some(&Observed::Known(ObservedAttr::Exact(
            AttrValue::TickRange {
                lower: -200_000,
                upper: -190_000,
            }
        )))
    );
    assert_eq!(
        res_obs.absorbs,
        Some(Observed::Known(AbsorbTarget::Pair {
            token0: weth,
            token1: usdc,
        }))
    );
    assert!(
        base_obs
            .nft_custody
            .contains_key(&(AERO_NFPM, U256::from(77_u64))),
        "bound CL position must produce ERC-721 custody observation"
    );
    assert_eq!(
        evaluate_import(strategy, &addr, res_obs),
        ImportVerdict::Owned
    );

    // 2. Unstaked bound position with liquidity > 0 -> Owned; liquidity == 0 -> Refused("empty").
    let mut unstaked_pos = BTreeMap::new();
    unstaked_pos.insert(88_u64, (HOLDER, false, -200_000, -190_000, 9_000_000));
    let unstaked_chain = CannedClChain {
        positions: unstaked_pos,
        owned_log_ids: vec![88],
        staked_ids: vec![],
        earned: U256::ZERO,
    };
    let obs_unstaked = run_observation(strategy, &bound_snapshot(strategy, 88), &unstaked_chain);
    let u_obs = obs_unstaked
        .chains
        .get(&Chain::Base)
        .expect("base")
        .resources
        .get(&addr)
        .expect("unstaked obs");
    assert_eq!(u_obs.present, Observed::Known(true));
    assert_eq!(
        u_obs.attrs.get(&AttrName::new("staked").expect("staked")),
        Some(&Observed::Known(ObservedAttr::Exact(AttrValue::Flag(
            false
        ))))
    );
    assert_eq!(
        evaluate_import(strategy, &addr, u_obs),
        ImportVerdict::Owned
    );

    let mut empty_pos = BTreeMap::new();
    empty_pos.insert(88_u64, (HOLDER, false, -200_000, -190_000, 0));
    let empty_chain = CannedClChain {
        positions: empty_pos,
        owned_log_ids: vec![88],
        staked_ids: vec![],
        earned: U256::ZERO,
    };
    let obs_empty = run_observation(strategy, &bound_snapshot(strategy, 88), &empty_chain);
    let e_obs = obs_empty
        .chains
        .get(&Chain::Base)
        .expect("base")
        .resources
        .get(&addr)
        .expect("empty obs");
    assert!(matches!(
        evaluate_import(strategy, &addr, e_obs),
        ImportVerdict::Refused { ref name, .. } if name == "empty"
    ));
}

#[test]
fn discover_unbound_matching_nfts_across_wallet_and_gauge() {
    let strategy = &harness().strategy;
    let addr = ResourceAddress::new("weth_usdc_cl", None).expect("addr");

    let mut positions = BTreeMap::new();
    // Wallet-owned, matching range & liquidity > 0 -> MUST be discovered.
    positions.insert(42_u64, (HOLDER, false, -200_000, -190_000, 1_000));
    // Gauge-staked, DIFFERENT range -> MUST be filtered out.
    positions.insert(99_u64, (GAUGE_ADDR, true, -100_000, -90_000, 1_000));
    // Gauge-staked, matching range & liquidity > 0 -> MUST be discovered.
    positions.insert(100_u64, (GAUGE_ADDR, true, -200_000, -190_000, 2_000));
    // Wallet-owned, zero liquidity -> MUST be filtered out.
    positions.insert(101_u64, (HOLDER, false, -200_000, -190_000, 0));

    let chain = CannedClChain {
        positions,
        owned_log_ids: vec![42, 101],
        staked_ids: vec![99, 100],
        earned: U256::ZERO,
    };
    let obs = run_observation(strategy, &empty_snapshot(), &chain);
    let res_obs = obs
        .chains
        .get(&Chain::Base)
        .expect("base")
        .resources
        .get(&addr)
        .expect("observed resource");
    assert_eq!(res_obs.present, Observed::Known(false));
    assert_eq!(
        res_obs.discovered,
        Some(Observed::Known(vec![
            U256::from(42_u64),
            U256::from(100_u64)
        ])),
        "must discover both wallet-owned #42 and gauge-staked #100 and exclude wrong-range/empty"
    );
}

#[test]
fn resolve_bind_and_decode_logs_for_create_stake_increase_and_harvest() {
    let strategy = &harness().strategy;
    let addr = ResourceAddress::new("weth_usdc_cl", None).expect("addr");
    let weth = AssetId::erc20(Chain::Base, WETH_BASE);
    let usdc = AssetId::erc20(Chain::Base, USDC_BASE);
    let aero_asset = AssetId::erc20(Chain::Base, AERO_TOKEN);
    let deadline = 1_750_000_600_u64;

    let mut positions = BTreeMap::new();
    positions.insert(77_u64, (GAUGE_ADDR, true, -200_000, -190_000, 5_000_000));
    let chain = CannedClChain {
        positions,
        owned_log_ids: vec![],
        staked_ids: vec![77],
        earned: U256::from(50_000_u64),
    };
    let obs = run_observation(strategy, &bound_snapshot(strategy, 77), &chain);

    let staked_attr = AttrName::new("staked").expect("staked");
    let requests = vec![
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Create,
            reason: ChangeReason::Create,
            quantity: RequestQuantity::Pair {
                amount0: U256::from(500_000_000_000_000_000_u128),
                amount1: U256::from(1_000_000_000_u64),
            },
        },
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Update(staked_attr.clone()),
            reason: ChangeReason::Drift { attr: staked_attr },
            quantity: RequestQuantity::None,
        },
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Increase,
            reason: ChangeReason::Drift {
                attr: AttrName::new("range").expect("range"),
            },
            quantity: RequestQuantity::Pair {
                amount0: U256::from(100_000_000_000_000_000_u128),
                amount1: U256::from(200_000_000_u64),
            },
        },
        TransitionRequest {
            resource: addr,
            transition: TransitionKey::Harvest,
            reason: ChangeReason::Policy {
                policy: PolicyId(B256::repeat_byte(0x11)),
                leg: None,
            },
            quantity: RequestQuantity::None,
        },
    ];

    let mut session = TransitionResolver::new(strategy, &obs, requests, deadline);
    assert!(
        session.next_batch().is_none(),
        "aero.cl_position actions have no pre-route quotes"
    );
    let results: Vec<_> = session
        .finish()
        .into_iter()
        .map(|r| r.expect("transition resolves"))
        .collect();
    assert_eq!(results.len(), 4);

    // 1. Create: binds ERC-721 from NFPM, consumes token0 + token1, reversible.
    let create_tr = results[0].clone();
    assert_eq!(create_tr.reversibility, Reversibility::Reversible);
    assert_eq!(create_tr.consumes.len(), 2);
    assert_eq!(create_tr.consumes[0].asset, weth);
    assert_eq!(
        create_tr.consumes[0].amount,
        FlowAmount::Exact(U256::from(500_000_000_000_000_000_u128))
    );
    assert_eq!(create_tr.consumes[1].asset, usdc);
    assert!(
        create_tr.receipt_rules.binds.is_some(),
        "create must declare ERC-721 binds rule"
    );

    // 2. Increase and Harvest both declare `emissions` yields_discovered rule.
    let stake_tr = results[1].clone();
    let increase_tr = &results[2];
    let harvest_tr = results[3].clone();
    assert_eq!(increase_tr.receipt_rules.yields.len(), 1);
    assert_eq!(harvest_tr.receipt_rules.yields.len(), 1);

    // Round-trip `harvest` ReceiptRules through pure `decode_logs`!
    let transfer_topic = keccak256(b"Transfer(address,address,uint256)");
    let mut from_topic = [0_u8; 32];
    from_topic[12..32].copy_from_slice(GAUGE_ADDR.as_slice());
    let mut to_topic = [0_u8; 32];
    to_topic[12..32].copy_from_slice(HOLDER.as_slice());
    let log = DecodableLog {
        log_index: 7,
        address: AERO_TOKEN,
        topics: vec![transfer_topic, B256::from(from_topic), B256::from(to_topic)],
        data: Bytes::from(DynSolValue::Uint(U256::from(50_000_u64), 256).abi_encode()),
        removed: false,
    };
    let decoded = decode_logs(
        Chain::Base,
        &harvest_tr.receipt_rules,
        &[log],
        HOLDER,
        &BTreeSet::new(),
    )
    .expect("decode harvest emissions log");
    assert_eq!(decoded.proceeds.len(), 1);
    assert_eq!(decoded.proceeds[0].asset, aero_asset);
    assert_eq!(decoded.proceeds[0].amount, U256::from(50_000_u64));
    assert_eq!(decoded.proceeds[0].origin, POOL_ADDR);

    // Bind approvals + create + update "staked" + harvest through CallBinder.
    let approve_t0 = create_tr.approvals[0];
    let approve_t1 = create_tr.approvals[1];
    let approve_nft = stake_tr.approvals[0];
    assert_eq!(approve_nft.standard, TokenStandard::Erc721);
    assert_eq!(approve_nft.spender, GAUGE_ADDR);
    assert_eq!(approve_nft.amount, U256::from(77_u64));

    let set = IntentSet {
        intents: vec![
            Intent {
                index: IntentIndex(0),
                kind: IntentKind::Approve(approve_t0),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
            Intent {
                index: IntentIndex(1),
                kind: IntentKind::Approve(approve_t1),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
            Intent {
                index: IntentIndex(2),
                kind: IntentKind::Transition(Box::new(create_tr)),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
            Intent {
                index: IntentIndex(3),
                kind: IntentKind::Approve(approve_nft),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
            Intent {
                index: IntentIndex(4),
                kind: IntentKind::Transition(Box::new(stake_tr)),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
            Intent {
                index: IntentIndex(5),
                kind: IntentKind::Transition(Box::new(harvest_tr)),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
        ],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round = RoundPlan {
        order: vec![
            IntentIndex(0),
            IntentIndex(1),
            IntentIndex(2),
            IntentIndex(3),
            IntentIndex(4),
            IntentIndex(5),
        ],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: Vec::new(),
    };

    let mut binder = CallBinder::new(strategy, &obs, &set, &round, deadline);
    while let Some(batch) = binder.next_batch() {
        let res_vec: Vec<ReadResult> = batch
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: chain.answer(&c.kind),
            })
            .collect();
        binder.ingest(res_vec).expect("ingest binder");
    }
    let bound = binder.finish().expect("finish binder");
    assert!(
        bound.blocked.is_empty(),
        "no blocked intents expected: {:?}",
        bound.blocked
    );
    assert_eq!(bound.calls.len(), 6);

    // Call 2: nfpm.mint(...) with deadline & recipient bounds.
    let mint_call = &bound.calls[2];
    assert_eq!(mint_call.target, AERO_NFPM);
    assert!(mint_call.bounds.iter().any(|b| matches!(
        (&b.kind, &b.by),
        (BoundKind::Deadline { unix }, BoundSource::Arg { .. }) if *unix == deadline
    )));
    assert!(mint_call.bounds.iter().any(|b| matches!(
        (&b.kind, &b.by),
        (BoundKind::Recipient { address }, BoundSource::Arg { .. }) if *address == HOLDER
    )));

    // Call 3: ERC-721 approve(gauge, 77); Call 4: gauge.deposit(77) with stakedContains verify.
    assert_eq!(bound.calls[3].target, AERO_NFPM);
    assert_eq!(bound.calls[3].approval, Some(approve_nft));
    let deposit_call = &bound.calls[4];
    assert_eq!(deposit_call.target, GAUGE_ADDR);
    assert_eq!(deposit_call.verify.len(), 1);

    // Call 5: gauge.claimEmissions(HOLDER, HOLDER) with recipient bound.
    let claim_call = &bound.calls[5];
    assert_eq!(claim_call.target, GAUGE_ADDR);
    assert!(claim_call.bounds.iter().any(|b| matches!(
        (&b.kind, &b.by),
        (BoundKind::Recipient { address }, BoundSource::Arg { .. }) if *address == HOLDER
    )));
}

#[test]
fn real_aero_and_uniswap_v3_venue_reads_decode_fee_caps_twap_and_eligibility() {
    let strategy = &harness().strategy;
    let aero_slug = PoolKindSlug::new("aero_cl").expect("aero_cl");
    let uni_slug = PoolKindSlug::new("uni_v3").expect("uni_v3");
    let pools = [(POOL_ADDR, aero_slug), (UNI_POOL_ADDR, uni_slug)];
    let batch = strategy.providers.venue_reads(base_block(), &pools, 300);

    let sel_target_to_factory = selector_of("targetToFactory(address)");
    let sel_dynamic_fee = selector_of("dynamicFeeConfig(address)");
    let sel_observe = selector_of("observe(uint32[])");
    let sel_fee = selector_of("fee()");
    let sel_factory = selector_of("factory()");

    let results: Vec<ReadResult> = batch
        .calls
        .iter()
        .map(|call| ReadResult {
            id: call.id,
            outcome: match &call.kind {
                ReadKind::Code { address } if *address == POOL_ADDR => {
                    ReadOutcome::Returned(eip1167_clone_bytecode(AERO_CL_POOL_IMPL))
                }
                ReadKind::Code { .. } => {
                    ReadOutcome::Returned(Bytes::from_static(SYNTHETIC_RUNTIME))
                }
                ReadKind::EthCall { target, calldata }
                    if *target == AERO_FACTORY_REG
                        && calldata.starts_with(&sel_target_to_factory) =>
                {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Address(AERO_CL_FACTORY).abi_encode(),
                    ))
                }
                ReadKind::EthCall { target, calldata }
                    if *target == AERO_FEE_HOOK && calldata.starts_with(&sel_dynamic_fee) =>
                {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Tuple(vec![
                            DynSolValue::Uint(U256::from(100_u32), 24),
                            DynSolValue::Uint(U256::from(3_000_u32), 24),
                            DynSolValue::Uint(U256::from(1_000_u64), 64),
                            DynSolValue::Bool(false),
                            DynSolValue::Uint(U256::ZERO, 24),
                        ])
                        .abi_encode_params(),
                    ))
                }
                ReadKind::EthCall { target, calldata }
                    if *target == POOL_ADDR && calldata.starts_with(&sel_observe) =>
                {
                    ReadOutcome::Returned(encode_twap_return(0, -195_000_i64 * 300))
                }
                ReadKind::EthCall { target, calldata }
                    if *target == UNI_POOL_ADDR && calldata.starts_with(&sel_observe) =>
                {
                    ReadOutcome::Returned(encode_twap_return(0, 120 * 300))
                }
                ReadKind::EthCall { target, calldata }
                    if *target == UNI_POOL_ADDR && calldata.starts_with(&sel_fee) =>
                {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Uint(U256::from(500_u32), 24).abi_encode(),
                    ))
                }
                ReadKind::EthCall { target, calldata }
                    if *target == UNI_POOL_ADDR && calldata.starts_with(&sel_factory) =>
                {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Address(UNI_FACTORY_BASE).abi_encode(),
                    ))
                }
                _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
            },
        })
        .collect();

    let facts = strategy
        .providers
        .decode_venue_reads(Chain::Base, &pools, 300, &results);
    assert_eq!(facts.eligible.get(&POOL_ADDR), Some(&Observed::Known(true)));
    assert_eq!(
        facts.fee_cap_ppm.get(&POOL_ADDR),
        Some(&Observed::Known(3_000))
    );
    assert_eq!(
        facts.mean_tick.get(&POOL_ADDR),
        Some(&Observed::Known(-195_000))
    );

    assert_eq!(
        facts.eligible.get(&UNI_POOL_ADDR),
        Some(&Observed::Known(true))
    );
    assert_eq!(
        facts.fee_cap_ppm.get(&UNI_POOL_ADDR),
        Some(&Observed::Known(500))
    );
    assert_eq!(
        facts.mean_tick.get(&UNI_POOL_ADDR),
        Some(&Observed::Known(120))
    );
}

#[test]
fn resolve_and_bind_staked_increase_decrease_and_destroy() {
    let strategy = &harness().strategy;
    let addr = ResourceAddress::new("weth_usdc_cl", None).expect("addr");
    let deadline = 1_750_000_600_u64;

    let mut positions = BTreeMap::new();
    positions.insert(77_u64, (GAUGE_ADDR, true, -200_000, -190_000, 5_000_000));
    let chain = CannedClChain {
        positions,
        owned_log_ids: vec![],
        staked_ids: vec![77],
        earned: U256::from(50_000_u64),
    };
    let obs = run_observation(strategy, &bound_snapshot(strategy, 77), &chain);

    let requests = vec![
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Increase,
            reason: ChangeReason::Drift {
                attr: AttrName::new("range").expect("range"),
            },
            quantity: RequestQuantity::Pair {
                amount0: U256::from(100_000_000_000_000_000_u128),
                amount1: U256::from(200_000_000_u64),
            },
        },
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Decrease,
            reason: ChangeReason::Drift {
                attr: AttrName::new("range").expect("range"),
            },
            quantity: RequestQuantity::Delta(U256::from(1_000_000_u64)),
        },
        TransitionRequest {
            resource: addr,
            transition: TransitionKey::Destroy,
            reason: ChangeReason::Destroy,
            quantity: RequestQuantity::None,
        },
    ];
    let mut resolver = TransitionResolver::new(strategy, &obs, requests, deadline);
    assert!(
        resolver.next_batch().is_none(),
        "no pre-route quotes for increase/decrease/destroy"
    );
    let trs: Vec<_> = resolver
        .finish()
        .into_iter()
        .map(|r| r.expect("transition resolves"))
        .collect();
    assert_eq!(trs.len(), 3);
    for tr in &trs {
        assert_eq!(tr.reversibility, Reversibility::Reversible);
        assert_eq!(
            tr.receipt_rules.yields.len(),
            1,
            "staked increase/decrease/destroy all declare gauge.withdraw emissions rule"
        );
    }

    let set = IntentSet {
        intents: trs
            .into_iter()
            .enumerate()
            .map(|(i, tr)| Intent {
                index: IntentIndex(u32::try_from(i).expect("idx")),
                kind: IntentKind::Transition(Box::new(tr)),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            })
            .collect(),
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round = RoundPlan {
        order: vec![IntentIndex(0), IntentIndex(1), IntentIndex(2)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: Vec::new(),
    };
    let mut binder = CallBinder::new(strategy, &obs, &set, &round, deadline);
    while let Some(batch) = binder.next_batch() {
        let res_vec: Vec<ReadResult> = batch
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: chain.answer(&c.kind),
            })
            .collect();
        binder.ingest(res_vec).expect("ingest binder");
    }
    let bound = binder.finish().expect("finish binder");
    assert!(
        bound.blocked.is_empty(),
        "increase/decrease/destroy must bind cleanly: {:?}",
        bound.blocked
    );
    // increase: withdraw + increaseLiquidity + deposit (3)
    // decrease: withdraw + decreaseLiquidity + collect + deposit (4)
    // destroy: withdraw + decreaseLiquidity + collect + burn (4)
    assert_eq!(bound.calls.len(), 3 + 4 + 4);
    assert_eq!(bound.calls[0].target, GAUGE_ADDR);
    assert_eq!(bound.calls[1].target, AERO_NFPM);
    assert_eq!(bound.calls[2].target, GAUGE_ADDR);
    assert_eq!(bound.calls[10].target, AERO_NFPM);
}
