//! Sans-IO session integration proofs for PR-18 (design §5.1; tasks 18.1–18.5):
//! - `ObservationSession`: DAG layers, deduplication, dynamic code pins (`attested_by`,
//!   `observed`, `clone_of` + implementation manifest pin Rev-5.1 P2-2), `Unavailable(CodePin)`
//!   propagation & digest distinction, ERC-721 custody probes (DD-45), balances & allowances.
//! - `TransitionResolver`: pre-route quotes, Aave `no_debt` precondition with reason, bucket
//!   amounts staying `FlowAmount::Bucket`, `AmountSource` provenance, `reversibility`.
//! - `CallBinder`: exact ABI calldata for Aave `supply`/`withdraw`/`withdraw(max)` and ERC-4626
//!   `approve(max_in(previewMint(s)))` + `mint(s, holder)`, bounds & pins, late precondition
//!   failures landing in `BoundRound.blocked`, swap groups returning `E1212`, missing mandate
//!   failing closed with `E5050`.
//! - `evaluate_import`: `Owned`, `NotOwned`, `Refused { name, reason }`, and fail-closed refusal.
//! - Proptest: batch result permutation and duplicate-read invariance.

#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration test assertions and fixture setup"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use alloy_primitives::{Address, B256, Bytes, U256, address, b256, keccak256};
use hpm_domain::{
    AssetId, BlockRef, Chain, DiagCode, FileId, ResourceAddress, SourceFile, UnavailableReason,
};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, AbiValue, AbsorbTarget, ArgPath, AttrName, BindingIdentity, BindingOrigin,
    BindingRecord, BoundKind, BoundSource, BucketId, ChainObservation, ChainRulesProbe,
    ChangeReason, CodeIdentity, Enforced, Finality, FlowAmount, Holding, Intent, IntentIndex,
    IntentKind, IntentSet, IntentStatus, Management, ManifestProxyEvidence, Observed, ObservedAttr,
    ObservedState, ReadCallId, ReadKind, ReadOutcome, ReadResult, RequestQuantity, Reversibility,
    RoundPlan, StateSnapshot, SwapGroup, TransitionKey, TransitionRequest,
};
use hpm_hcl::abi_shape::encode_call;
use hpm_hcl::{
    BindError, BoundUnit, CallBinder, CompileMode, CompileOptions, CompiledFile, CompiledStrategy,
    ImportVerdict, ModuleResolutionPolicy, ObservationParts, ObservationSession, ObserveError,
    ResolveError, TransitionResolver, compile_any, evaluate_import,
};
use hpm_registry::{
    ContractRegistry, EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, IMPLEMENTATION_SELECTOR,
    ManifestFile,
};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
const USDC_BASE: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const AAVE_POOL_BASE: Address = address!("0xA238Dd80C259a72e81d7e4664a9801593F98d1c5");
const AAVE_POOL_IMPL_BASE: Address = address!("0xf248Dd0AdB01e78043e8a423b8504c8129F11918");
const A_USDC_BASE: Address = address!("0x4e65fE4DbA92790696d040ac24Aa414708F5c0AB");
const VAULT_ADDR: Address = address!("0x2222222222222222222222222222222222222222");
const NFT_COLLECTION: Address = address!("0x3333333333333333333333333333333333333333");
const OPERATOR_A: Address = address!("0x4444444444444444444444444444444444444444");
const OPERATOR_B: Address = address!("0x5555555555555555555555555555555555555555");
const CLEAN_RUNTIME_CODE: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];
const AAVE_POOL_PROXY_CODE: &[u8] = &[0x60, 0x01, 0x60, 0x00, 0xf3];
const AAVE_POOL_IMPL_CODE: &[u8] = &[0x60, 0x02, 0x60, 0x00, 0xf3];

const SEL_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const SEL_ALLOWANCE: [u8; 4] = [0xdd, 0x62, 0xed, 0x3e];
const SEL_APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
const SEL_GET_RESERVE_DATA: [u8; 4] = [0x35, 0xea, 0x6a, 0x75];
const SEL_GET_USER_ACCOUNT_DATA: [u8; 4] = [0xbf, 0x92, 0x85, 0x7c];
const SEL_SUPPLY: [u8; 4] = [0x61, 0x7b, 0xa0, 0x37];
const SEL_WITHDRAW_AAVE: [u8; 4] = [0x69, 0x32, 0x8d, 0xec];
const SEL_PREVIEW_DEPOSIT: [u8; 4] = [0xef, 0x8b, 0x30, 0xf7];
const SEL_PREVIEW_MINT: [u8; 4] = [0xb3, 0xd7, 0xf6, 0xb9];
const SEL_CONVERT_TO_ASSETS: [u8; 4] = [0x07, 0xa2, 0xd1, 0x3a];
const SEL_MINT_4626: [u8; 4] = [0x94, 0xbf, 0x80, 0x4d];
const SEL_GET_APPROVED: [u8; 4] = [0x08, 0x18, 0x12, 0xfc];
const SEL_IS_APPROVED_FOR_ALL: [u8; 4] = [0xe9, 0x85, 0xe9, 0xc5];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn registry() -> &'static ContractRegistry {
    static REG: OnceLock<ContractRegistry> = OnceLock::new();
    REG.get_or_init(|| {
        const USED_IDS: &[&str] = &["aave_v3_pool_eth", "aave_v3_pool_base"];
        let contracts = repo_root().join("contracts");
        let raw = std::fs::read_to_string(contracts.join("manifest.toml"))
            .expect("read contracts/manifest.toml");
        let mut manifest = ManifestFile::from_toml_str(&raw).expect("parse manifest.toml");
        manifest
            .contracts
            .retain(|c| USED_IDS.contains(&c.id.as_str()));
        ContractRegistry::from_manifest(&contracts, &manifest)
            .expect("filtered canonical contracts registry")
    })
}

fn sha_pin(text: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(text.as_bytes())))
}

const fn base_block() -> BlockRef {
    BlockRef {
        chain: Chain::Base,
        number: 25_000_000,
        hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        parent_hash: b256!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
        timestamp: 1_750_000_000,
    }
}

fn abi_word_u256(v: U256) -> Bytes {
    Bytes::copy_from_slice(&v.to_be_bytes::<32>())
}

fn abi_word_addr(addr: Address) -> Bytes {
    let mut out = [0u8; 32];
    out[12..32].copy_from_slice(addr.as_slice());
    Bytes::copy_from_slice(&out)
}

#[derive(Clone, Copy)]
enum AbiBool {
    False,
    True,
}

fn abi_word_bool(flag: AbiBool) -> Bytes {
    let mut out = [0u8; 32];
    out[31] = match flag {
        AbiBool::False => 0,
        AbiBool::True => 1,
    };
    Bytes::copy_from_slice(&out)
}

/// Encodes Aave v3 `getReserveData(address)` 15-field static tuple output with `aTokenAddress` at slot 8.
fn encode_aave_reserve_data(a_token: Address) -> Bytes {
    let mut out = Vec::with_capacity(15 * 32);
    for slot in 0..15 {
        if slot == 8 {
            out.extend_from_slice(&[0u8; 12]);
            out.extend_from_slice(a_token.as_slice());
        } else {
            out.extend_from_slice(&[0u8; 32]);
        }
    }
    Bytes::from(out)
}

/// Encodes Aave v3 `getUserAccountData(address)` 6-uint256 tuple output.
fn encode_aave_account_data(collateral_base: U256, debt_base: U256) -> Bytes {
    let mut out = Vec::with_capacity(6 * 32);
    out.extend_from_slice(&collateral_base.to_be_bytes::<32>());
    out.extend_from_slice(&debt_base.to_be_bytes::<32>());
    out.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(8_000_u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(7_500_u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::MAX.to_be_bytes::<32>());
    Bytes::from(out)
}

/// Encodes ABI `address[]` return payload for `ReadKind::Logs` operator scan.
fn encode_address_array(addrs: &[Address]) -> Bytes {
    let mut out = Vec::with_capacity((2 + addrs.len()) * 32);
    out.extend_from_slice(&U256::from(32_u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(addrs.len()).to_be_bytes::<32>());
    for addr in addrs {
        out.extend_from_slice(&[0u8; 12]);
        out.extend_from_slice(addr.as_slice());
    }
    Bytes::from(out)
}

/// Builds a valid 45-byte EIP-1167 minimal proxy clone runtime bytecode pointing to `implementation`.
fn eip1167_clone_bytecode(implementation: Address) -> Bytes {
    let mut code = Vec::with_capacity(45);
    code.extend_from_slice(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]);
    code.extend_from_slice(implementation.as_slice());
    code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    Bytes::from(code)
}

fn compile_v2_strategy(
    strategy_text: &str,
    mounted_modules: BTreeMap<String, String>,
    reg: &ContractRegistry,
) -> CompiledStrategy {
    let file = SourceFile::new(FileId(0), "strategy.hcl", strategy_text).expect("source");
    let opts = CompileOptions {
        mode: CompileMode::Check,
        module_resolution: ModuleResolutionPolicy::RegistryOnly,
        modules: mounted_modules,
        ..CompileOptions::default()
    };
    let outcome = compile_any(&file, Some(reg), &opts);
    assert!(
        !outcome.diagnostics.has_errors(),
        "strategy failed to compile: {:?}",
        outcome.diagnostics.diagnostics
    );
    match outcome.file {
        Some(CompiledFile::V2(s)) => Some(*s),
        _ => None,
    }
    .expect("compile_v2_strategy expects CompiledFile::V2")
}

struct OfflineAaveFixture {
    registry: ContractRegistry,
    provider_src: String,
    provider_pin: String,
}

fn offline_aave_fixture() -> &'static OfflineAaveFixture {
    static FIXTURE: OnceLock<OfflineAaveFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let root = repo_root();
        let tmp = tempfile::tempdir().expect("tempdir");
        let aave_abi = std::fs::read_to_string(root.join("contracts/abis/aave/AaveV3Pool.json"))
            .expect("AaveV3Pool abi");
        let erc20_abi = std::fs::read_to_string(root.join("contracts/abis/standards/ERC20.json"))
            .expect("ERC20 abi");
        std::fs::create_dir_all(tmp.path().join("abis/aave")).expect("mkdir aave");
        std::fs::create_dir_all(tmp.path().join("abis/standards")).expect("mkdir standards");
        std::fs::write(tmp.path().join("abis/aave/AaveV3Pool.json"), &aave_abi)
            .expect("write aave abi");
        std::fs::write(tmp.path().join("abis/standards/ERC20.json"), &erc20_abi)
            .expect("write erc20 abi");

        let aave_abi_sha = hex::encode(Sha256::digest(aave_abi.as_bytes()));
        let aave_abi_entries = serde_json::from_str::<serde_json::Value>(&aave_abi)
            .expect("parse aave abi")
            .as_array()
            .map_or(0, Vec::len);
        let erc20_abi_sha = hex::encode(Sha256::digest(erc20_abi.as_bytes()));
        let erc20_abi_entries = serde_json::from_str::<serde_json::Value>(&erc20_abi)
            .expect("parse erc20 abi")
            .as_array()
            .map_or(0, Vec::len);

        let proxy_hash = keccak256(AAVE_POOL_PROXY_CODE);
        let impl_hash = keccak256(AAVE_POOL_IMPL_CODE);
        let manifest = format!(
            r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"

[verified_blocks]
"1" = 26514793
"8453" = 63456538

[[standards]]
id = "erc20"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{erc20_abi_sha}"
abi_entries = {erc20_abi_entries}

[[contracts]]
id = "aave_v3_pool_eth"
protocol = "aave-v3"
version = "v3"
tier = 1
archetype = "LendingPool"
chain_id = 1
chain_name = "ethereum"
address = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"
abi_path = "abis/aave/AaveV3Pool.json"
abi_sha256 = "{aave_abi_sha}"
abi_entries = {aave_abi_entries}
abi_source = "test-fixture"
codehash = "{proxy_hash}"
proxy_kind = "Eip1967"
implementation = "0x4295Fe69b3e978Eb511e4558B4407AD871612fCb"
implementation_codehash = "{impl_hash}"
verified_at_block = 26514793
verified_rpc = "http://127.0.0.1:8545"
source_repo = "aave/aave-v3-core"

[[contracts]]
id = "aave_v3_pool_base"
protocol = "aave-v3"
version = "v3"
tier = 1
archetype = "LendingPool"
chain_id = 8453
chain_name = "base"
address = "{AAVE_POOL_BASE}"
abi_path = "abis/aave/AaveV3Pool.json"
abi_sha256 = "{aave_abi_sha}"
abi_entries = {aave_abi_entries}
abi_source = "test-fixture"
codehash = "{proxy_hash}"
proxy_kind = "Eip1967"
implementation = "{AAVE_POOL_IMPL_BASE}"
implementation_codehash = "{impl_hash}"
verified_at_block = 63456538
verified_rpc = "http://127.0.0.1:8545"
source_repo = "aave/aave-v3-core"
"#
        );
        std::fs::write(tmp.path().join("manifest.toml"), manifest).expect("write manifest");
        let registry = ContractRegistry::load_from_dir(tmp.path()).expect("offline aave registry");

        let shipped_provider = std::fs::read_to_string(root.join("protocols/aave_v3/provider.hcl"))
            .expect("aave provider");
        let proxy_hash_str = format!("{proxy_hash}");
        let provider_src = shipped_provider
            .replace(
                "0x96107dc4006b4c7fecd1827cfb275ffeef31e6194cd50466f85f8eb24ccf2679",
                &proxy_hash_str,
            )
            .replace(
                "0xffcb26fbebbe09d9b0d8baef76a1fa218989be6c279b7acf9865d8fb6e0718ce",
                &proxy_hash_str,
            );
        let provider_pin = sha_pin(&provider_src);
        OfflineAaveFixture {
            registry,
            provider_src,
            provider_pin,
        }
    })
}

fn compile_aave_example01() -> CompiledStrategy {
    let fixture = offline_aave_fixture();
    let root = repo_root();
    let shipped_provider =
        std::fs::read_to_string(root.join("protocols/aave_v3/provider.hcl")).expect("aave");
    let shipped_pin = sha_pin(&shipped_provider);
    let strategy_src =
        std::fs::read_to_string(root.join("crates/hpm-hcl/tests/fixtures/v2/01-aave-supply.hcl"))
            .expect("01-aave-supply")
            .replace(&shipped_pin, &fixture.provider_pin);
    let mut modules = BTreeMap::new();
    modules.insert(
        "protocols/aave_v3/provider.hcl".to_owned(),
        fixture.provider_src.clone(),
    );
    compile_v2_strategy(&strategy_src, modules, &fixture.registry)
}

fn compile_shipped_aave_example01() -> CompiledStrategy {
    let root = repo_root();
    let provider_src = std::fs::read_to_string(root.join("protocols/aave_v3/provider.hcl"))
        .expect("aave provider");
    let strategy_src =
        std::fs::read_to_string(root.join("crates/hpm-hcl/tests/fixtures/v2/01-aave-supply.hcl"))
            .expect("01-aave-supply");
    let mut modules = BTreeMap::new();
    modules.insert("protocols/aave_v3/provider.hcl".to_owned(), provider_src);
    compile_v2_strategy(&strategy_src, modules, registry())
}

fn compile_erc4626_strategy() -> CompiledStrategy {
    let root = repo_root();
    let provider_src =
        std::fs::read_to_string(root.join("protocols/archetypes/erc4626/provider.hcl"))
            .expect("erc4626 provider");
    let pin = sha_pin(&provider_src);
    let strategy_src = format!(
        r#"
workspace "vault_usdc" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}

account "holder" {{
  kind    = "eoa"
  address = "0x1111111111111111111111111111111111111111"
}}

module "erc4626" {{
  source  = "protocols/archetypes/erc4626/provider.hcl"
  version = "2.0.0"
  sha256  = "{pin}"
}}

asset "usdc" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}}

risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["erc4626"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}

position "vault_pos" {{
  type   = erc4626.vault_position
  chain  = "base"
  vault  = "0x2222222222222222222222222222222222222222"
  asset  = asset.usdc
  amount = units("10000", asset.usdc)
}}
"#
    );
    let mut modules = BTreeMap::new();
    modules.insert(
        "protocols/archetypes/erc4626/provider.hcl".to_owned(),
        provider_src,
    );
    compile_v2_strategy(&strategy_src, modules, registry())
}

fn parts_to_observed_state(parts: ObservationParts, block: BlockRef) -> ObservedState {
    let mut balances = BTreeMap::new();
    for ((c, holder, asset), val) in parts.balances {
        if c == block.chain {
            balances.insert((holder, asset), val);
        }
    }
    let mut allowances = BTreeMap::new();
    for ((c, owner, token, spender), val) in parts.allowances {
        if c == block.chain {
            allowances.insert((owner, token, spender), val);
        }
    }
    let mut nft_approvals = BTreeMap::new();
    for ((c, col, id), val) in parts.nft_approvals {
        if c == block.chain {
            nft_approvals.insert((col, id), val);
        }
    }
    let mut code = BTreeMap::new();
    for ((c, addr), id) in parts.code {
        if c == block.chain {
            code.insert(addr, id);
        }
    }
    let mut nft_custody = BTreeMap::new();
    for ((c, col, id), cust) in parts.nft_custody {
        if c == block.chain {
            nft_custody.insert((col, id), cust);
        }
    }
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

fn answer_aave_read(
    kind: &ReadKind,
    a_balance: U256,
    debt_base: U256,
    atoken_code: &[u8],
    usdc_balance: U256,
    usdc_allowance: U256,
) -> ReadOutcome {
    match kind {
        ReadKind::EthCall { target, calldata } if *target == AAVE_POOL_BASE => {
            if calldata.starts_with(&SEL_GET_RESERVE_DATA) {
                ReadOutcome::Returned(encode_aave_reserve_data(A_USDC_BASE))
            } else if calldata.starts_with(&SEL_GET_USER_ACCOUNT_DATA) {
                ReadOutcome::Returned(encode_aave_account_data(a_balance, debt_base))
            } else {
                ReadOutcome::Unavailable(UnavailableReason::ViewCallReverted)
            }
        }
        ReadKind::Code { address } if *address == AAVE_POOL_BASE => {
            ReadOutcome::Returned(Bytes::copy_from_slice(AAVE_POOL_PROXY_CODE))
        }
        ReadKind::Storage { address, slot }
            if *address == AAVE_POOL_BASE && *slot == EIP1967_IMPLEMENTATION_SLOT =>
        {
            ReadOutcome::Returned(abi_word_addr(AAVE_POOL_IMPL_BASE))
        }
        ReadKind::Code { address } if *address == AAVE_POOL_IMPL_BASE => {
            ReadOutcome::Returned(Bytes::copy_from_slice(AAVE_POOL_IMPL_CODE))
        }
        ReadKind::EthCall { target, calldata } if *target == A_USDC_BASE => {
            if calldata.starts_with(&SEL_BALANCE_OF) {
                ReadOutcome::Returned(abi_word_u256(a_balance))
            } else {
                ReadOutcome::Unavailable(UnavailableReason::ViewCallReverted)
            }
        }
        ReadKind::Code { address } if *address == A_USDC_BASE => {
            ReadOutcome::Returned(Bytes::copy_from_slice(atoken_code))
        }
        ReadKind::NativeBalance { .. } => {
            ReadOutcome::Returned(abi_word_u256(U256::from(10_u64.pow(18))))
        }
        ReadKind::EthCall { target, calldata } if *target == USDC_BASE => {
            if calldata.starts_with(&SEL_BALANCE_OF) {
                ReadOutcome::Returned(abi_word_u256(usdc_balance))
            } else if calldata.starts_with(&SEL_ALLOWANCE) {
                ReadOutcome::Returned(abi_word_u256(usdc_allowance))
            } else {
                ReadOutcome::Unavailable(UnavailableReason::ViewCallReverted)
            }
        }
        _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
    }
}

fn drive_aave_observe(
    strategy: &CompiledStrategy,
    a_balance: U256,
    debt_base: U256,
    atoken_code: &[u8],
) -> (ObservationParts, usize) {
    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snapshot = StateSnapshot::default();
    let mut session = ObservationSession::new(strategy, &snapshot, &blocks).expect("session new");
    let mut batches = 0usize;
    while let Some(batch) = session.next_batch() {
        batches += 1;
        let results = batch
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: answer_aave_read(
                    &c.kind,
                    a_balance,
                    debt_base,
                    atoken_code,
                    U256::from(50_000_000_000_u64),
                    U256::from(1_000_000_u64),
                ),
            })
            .collect();
        session.ingest(results).expect("ingest");
    }
    (session.finish().expect("finish"), batches)
}

// ============================================================================
// 18.1 ObservationSession: Aave v3 DAG, CodePin, clone_of, deduplication, custody
// ============================================================================

#[test]
fn aave_v3_observation_session_follows_dag_pins_and_tail_balances() {
    let strategy = compile_aave_example01();
    let (parts, batch_count) = drive_aave_observe(
        &strategy,
        U256::from(10_000_000_000_u64),
        U256::ZERO,
        CLEAN_RUNTIME_CODE,
    );
    // Layer 1 (reserve + account + Code(pool) + Storage(EIP1967_SLOT))
    // -> Layer 2 (Code(pool_impl))
    // -> Layer 3 (a_balance + Code(aToken))
    // -> Layer 4 (balances + allowances)
    assert_eq!(batch_count, 4);

    let addr = ResourceAddress::new("usdc_supply", None).expect("addr");
    let res = parts.resources.get(&addr).expect("usdc_supply observed");
    assert_eq!(res.present, Observed::Known(true));
    assert_eq!(
        res.attrs.get(&AttrName::new("amount").expect("attr")),
        Some(&Observed::Known(ObservedAttr::Quantity(U256::from(
            10_000_000_000_u64
        ))))
    );
    let usdc = AssetId::erc20(Chain::Base, USDC_BASE);
    assert_eq!(
        res.valuation,
        vec![Holding {
            asset: usdc,
            amount: U256::from(10_000_000_000_u64)
        }]
    );
    assert!(matches!(
        parts.code.get(&(Chain::Base, A_USDC_BASE)),
        Some(CodeIdentity::Attested { .. })
    ));
    assert!(matches!(
        parts.code.get(&(Chain::Base, AAVE_POOL_BASE)),
        Some(CodeIdentity::Manifest { id, .. }) if id == "aave_v3_pool_base"
    ));
    assert_eq!(
        parts.balances.get(&(Chain::Base, HOLDER, usdc)),
        Some(&Observed::Known(U256::from(50_000_000_000_u64)))
    );
    assert_eq!(
        parts
            .balances
            .get(&(Chain::Base, HOLDER, AssetId::native(Chain::Base))),
        Some(&Observed::Known(U256::from(10_u64.pow(18))))
    );
    assert_eq!(
        parts
            .allowances
            .get(&(Chain::Base, HOLDER, USDC_BASE, AAVE_POOL_BASE)),
        Some(&Observed::Known(U256::from(1_000_000_u64)))
    );
}

#[test]
fn failed_code_pin_propagates_codepin_and_changes_observed_digest() {
    let strategy = compile_aave_example01();
    let addr = ResourceAddress::new("usdc_supply", None).expect("addr");

    // 1. Empty code at aTokenAddress fails `attested_by` code pin -> Unavailable(CodePin).
    let (pin_failed_parts, _) =
        drive_aave_observe(&strategy, U256::from(10_000_000_000_u64), U256::ZERO, &[]);
    let res = pin_failed_parts.resources.get(&addr).expect("res");
    assert_eq!(
        res.present,
        Observed::Unavailable(UnavailableReason::CodePin)
    );
    assert_eq!(
        res.attrs.get(&AttrName::new("amount").expect("attr")),
        Some(&Observed::Unavailable(UnavailableReason::CodePin))
    );

    // 2. Compare against a view-call revert (same structure, different UnavailableReason -> different digest!).
    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snapshot = StateSnapshot::default();
    let mut revert_session =
        ObservationSession::new(&strategy, &snapshot, &blocks).expect("session");
    while let Some(batch) = revert_session.next_batch() {
        let results = batch
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::EthCall { target, .. } if *target == A_USDC_BASE => {
                        ReadOutcome::Reverted(Bytes::new())
                    }
                    _ => answer_aave_read(
                        &c.kind,
                        U256::from(10_000_000_000_u64),
                        U256::ZERO,
                        CLEAN_RUNTIME_CODE,
                        U256::from(50_000_000_000_u64),
                        U256::from(1_000_000_u64),
                    ),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        revert_session.ingest(results).expect("ingest");
    }
    let revert_parts = revert_session.finish().expect("finish");
    let revert_res = revert_parts.resources.get(&addr).expect("res");
    assert_eq!(
        revert_res.present,
        Observed::Unavailable(UnavailableReason::ViewCallReverted)
    );

    let state_code_pin = parts_to_observed_state(pin_failed_parts, base_block());
    let state_reverted = parts_to_observed_state(revert_parts, base_block());
    assert_ne!(
        state_code_pin.digest(),
        state_reverted.digest(),
        "Unavailable(CodePin) must produce a distinct ObservedState::digest (tag 2 vs tag 1)"
    );
}

#[test]
fn clone_of_pin_fetches_both_target_and_impl_code_in_same_layer_and_checks_impl_manifest() {
    // Use real `weth_base` from contracts/manifest.toml? No, we need the exact preimage bytes for
    // the manifest codehash in our offline test, so build a tiny temporary contracts dir containing
    // one manifest contract whose `codehash = keccak256(CLEAN_RUNTIME_CODE)`!
    let tmp = tempfile::tempdir().expect("tempdir");
    let abi_src = std::fs::read_to_string(repo_root().join("contracts/abis/standards/ERC20.json"))
        .expect("ERC20 abi");
    let abis_dir = tmp.path().join("abis/standards");
    std::fs::create_dir_all(&abis_dir).expect("mkdir");
    std::fs::write(abis_dir.join("ERC20.json"), &abi_src).expect("write abi");
    let abi_sha = hex::encode(Sha256::digest(abi_src.as_bytes()));
    let abi_entries = serde_json::from_str::<serde_json::Value>(&abi_src)
        .expect("parse abi json")
        .as_array()
        .map_or(0, Vec::len);
    let impl_code = CLEAN_RUNTIME_CODE;
    let impl_codehash = keccak256(impl_code);
    let impl_addr = address!("0x6666666666666666666666666666666666666666");
    let clone_addr = address!("0x7777777777777777777777777777777777777777");

    let manifest = format!(
        r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"

[verified_blocks]
"8453" = 25000000

[[standards]]
id = "erc20"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{abi_sha}"
abi_entries = {abi_entries}

[[contracts]]
id = "clone_impl_base"
protocol = "clone_test"
version = "v1"
tier = 1
archetype = "Erc4626Vault"
chain_id = 8453
chain_name = "base"
address = "{impl_addr}"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{abi_sha}"
abi_entries = {abi_entries}
abi_source = "test-fixture"
codehash = "{impl_codehash}"
proxy_kind = "None"
verified_at_block = 25000000
verified_rpc = "http://127.0.0.1:8545"
source_repo = "test/clone-fixture"
"#
    );
    std::fs::write(tmp.path().join("manifest.toml"), manifest).expect("write manifest");
    let reg = ContractRegistry::load_from_dir(tmp.path()).expect("load temp registry");

    let provider_src = format!(
        r#"
protocol "clone_proto" {{
  version = "2.0.0"
  chains  = ["base"]
}}

contract "impl_c" {{
  chain         = "base"
  address       = "{impl_addr}"
  registry_ref  = "clone_impl_base"
  verified_hash = "{impl_codehash}"
}}

interface "erc20" {{
  abi = "standards/ERC20"
}}

resource "cloned_pos" {{
  identity = "derived"
  chains   = ["base"]
  schema {{
    target = {{ type = "address", role = "identity" }}
    amount = {{ type = "quantity", role = "target", unit = "shares", accrual = "none", tolerance_bps = 0, min_change = "0" }}
  }}
  observe {{
    read "bal" {{
      target = self.target
      pin    = clone_of(contract.impl_c)
      call   = erc20::balanceOf(self.account)
    }}
    present = read.bal > 0
    state {{
      amount = read.bal
    }}
  }}
  action "create" {{
    reversibility = reversible()
    call "noop" {{
      call = impl_c::balanceOf(self.account)
    }}
  }}
}}
"#
    );
    let pin = sha_pin(&provider_src);
    let strategy_src = format!(
        r#"
workspace "clone_ws" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
}}
module "cp" {{
  source  = "protocols/clone_test/provider.hcl"
  version = "2.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["clone_proto"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}
position "p" {{
  type   = cp.cloned_pos
  chain  = "base"
  target = "{clone_addr}"
  amount = 100
}}
"#
    );
    let mut modules = BTreeMap::new();
    modules.insert("protocols/clone_test/provider.hcl".to_owned(), provider_src);
    let strategy = compile_v2_strategy(&strategy_src, modules, &reg);

    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snap = StateSnapshot::default();
    let addr = ResourceAddress::new("p", None).expect("addr");

    // Case A: valid EIP-1167 clone bytecode AND valid impl bytecode -> passes!
    let mut sess_ok = ObservationSession::new(&strategy, &snap, &blocks).expect("session");
    let first_batch = sess_ok.next_batch().expect("layer 1");
    assert!(
        first_batch.calls.iter().any(|c| c.kind
            == ReadKind::Code {
                address: clone_addr
            }),
        "clone_of must read target code in layer 1"
    );
    assert!(
        first_batch
            .calls
            .iter()
            .any(|c| c.kind == ReadKind::Code { address: impl_addr }),
        "clone_of must ALSO read implementation code in the SAME layer (Rev-5.1 P2-2)"
    );
    let valid_clone_bytes = eip1167_clone_bytecode(impl_addr);
    let answer_batch = |batch: &hpm_execution_ir::model::ReadBatch, impl_bytes: &[u8]| {
        batch
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { address } if *address == clone_addr => {
                        ReadOutcome::Returned(valid_clone_bytes.clone())
                    }
                    ReadKind::Code { address } if *address == impl_addr => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(impl_bytes))
                    }
                    ReadKind::EthCall { .. } | ReadKind::NativeBalance { .. } => {
                        ReadOutcome::Returned(abi_word_u256(U256::from(500_u64)))
                    }
                    _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect()
    };
    sess_ok
        .ingest(answer_batch(&first_batch, impl_code))
        .expect("ingest 1");
    while let Some(b) = sess_ok.next_batch() {
        sess_ok
            .ingest(answer_batch(&b, impl_code))
            .expect("ingest tail");
    }
    let parts_ok = sess_ok.finish().expect("finish ok");
    assert_eq!(
        parts_ok.resources.get(&addr).expect("p").present,
        Observed::Known(true)
    );
    assert_eq!(
        parts_ok.code.get(&(Chain::Base, clone_addr)),
        Some(&CodeIdentity::Clone {
            implementation: impl_addr
        })
    );

    // Case B: valid clone bytecode, BUT tampered impl bytecode -> Unavailable(CodePin)!
    let mut sess_bad = ObservationSession::new(&strategy, &snap, &blocks).expect("session");
    let tampered_impl = &[0x60, 0x01, 0x60, 0x00, 0xf3];
    while let Some(b) = sess_bad.next_batch() {
        sess_bad
            .ingest(answer_batch(&b, tampered_impl))
            .expect("ingest bad");
    }
    let parts_bad = sess_bad.finish().expect("finish bad");
    let bad_res = parts_bad.resources.get(&addr).expect("p");
    assert_eq!(
        bad_res.present,
        Observed::Unavailable(UnavailableReason::CodePin),
        "tampered implementation under clone_of must fail with CodePin"
    );
    assert_eq!(
        bad_res.attrs.get(&AttrName::new("amount").expect("attr")),
        Some(&Observed::Unavailable(UnavailableReason::CodePin))
    );
}

#[test]
fn identical_reads_across_two_positions_deduplicate_by_read_call_id() {
    let root = repo_root();
    let provider_src = std::fs::read_to_string(root.join("protocols/aave_v3/provider.hcl"))
        .expect("aave provider");
    let pin = sha_pin(&provider_src);
    let strategy_src = format!(
        r#"
workspace "two_pos" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
}}
module "aave_v3" {{
  source  = "protocols/aave_v3/provider.hcl"
  version = "2.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["aave_v3"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}
position "first" {{
  type   = aave_v3.supply
  chain  = "base"
  asset  = asset.usdc
  amount = units("100", asset.usdc)
}}
position "second" {{
  type   = aave_v3.supply
  chain  = "base"
  asset  = asset.usdc
  amount = units("200", asset.usdc)
}}
"#
    );
    let mut modules = BTreeMap::new();
    modules.insert("protocols/aave_v3/provider.hcl".to_owned(), provider_src);
    let strategy = compile_v2_strategy(&strategy_src, modules, registry());

    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snap = StateSnapshot::default();
    let mut sess = ObservationSession::new(&strategy, &snap, &blocks).expect("session");
    let batch1 = sess.next_batch().expect("batch1");
    // Only 4 unique calls (getReserveData + getUserAccountData + Code(pool) + Storage(EIP1967)), NOT 8!
    assert_eq!(batch1.calls.len(), 4);
}

#[test]
fn erc721_custody_probes_scan_logs_and_recheck_operators() {
    let strategy = compile_aave_example01();
    let addr = ResourceAddress::new("usdc_supply", None).expect("addr");
    let desired = strategy.desired.resources.get(&addr).expect("desired");
    let binding = BindingRecord {
        schema_version: 1,
        workspace: "aave_usdc_supply".to_owned(),
        address: addr.clone(),
        type_ref: desired.type_ref.clone(),
        chain: Chain::Base,
        holder: HOLDER,
        identity: BindingIdentity::Bound {
            id: U256::from(42_u64),
        },
        management: Management::Managed,
        origin: BindingOrigin::Imported { block: 24_999_000 },
        basis: None,
        last_intent: None,
        finality: Finality::Final,
        updated_at_block: 24_999_000,
        operators: Some(hpm_execution_ir::model::OperatorScan {
            collection: NFT_COLLECTION,
            approved: vec![OPERATOR_A],
            scanned_to_block: 24_999_900,
        }),
    };
    let snapshot = StateSnapshot {
        bindings: BTreeMap::from([(addr, binding)]),
        ..StateSnapshot::default()
    };
    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let mut sess = ObservationSession::new(&strategy, &snapshot, &blocks).expect("session");

    while let Some(batch) = sess.next_batch() {
        let results = batch
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Logs { address, .. } if *address == NFT_COLLECTION => {
                        ReadOutcome::Returned(encode_address_array(&[OPERATOR_B]))
                    }
                    ReadKind::EthCall { target, calldata } if *target == NFT_COLLECTION => {
                        if calldata.starts_with(&SEL_GET_APPROVED) {
                            ReadOutcome::Returned(abi_word_addr(OPERATOR_A))
                        } else if calldata.starts_with(&SEL_IS_APPROVED_FOR_ALL) {
                            // OPERATOR_A revoked (false), OPERATOR_B active (true).
                            let is_op_b = if calldata.ends_with(OPERATOR_B.as_slice()) {
                                AbiBool::True
                            } else {
                                AbiBool::False
                            };
                            ReadOutcome::Returned(abi_word_bool(is_op_b))
                        } else {
                            ReadOutcome::Unavailable(UnavailableReason::ViewCallReverted)
                        }
                    }
                    _ => answer_aave_read(
                        &c.kind,
                        U256::from(10_000_000_000_u64),
                        U256::ZERO,
                        CLEAN_RUNTIME_CODE,
                        U256::from(50_000_000_000_u64),
                        U256::ZERO,
                    ),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        sess.ingest(results).expect("ingest");
    }

    let parts = sess.finish().expect("finish");
    let custody = parts
        .nft_custody
        .get(&(Chain::Base, NFT_COLLECTION, U256::from(42_u64)))
        .expect("nft custody populated");
    assert_eq!(custody.approved, Observed::Known(OPERATOR_A));
    assert_eq!(custody.operators, Observed::Known(vec![OPERATOR_B]));
    assert_eq!(custody.scanned_to_block, base_block().number);
    assert_eq!(
        parts
            .nft_approvals
            .get(&(Chain::Base, NFT_COLLECTION, U256::from(42_u64))),
        Some(&Observed::Known(OPERATOR_A))
    );
}

// ============================================================================
// 18.2 & 18.3 TransitionResolver + CallBinder: Aave v3 & ERC-4626 exact calldata
// ============================================================================

#[test]
fn aave_v3_resolve_no_debt_bucket_and_bind_exact_calldata() {
    let strategy = compile_aave_example01();
    let addr = ResourceAddress::new("usdc_supply", None).expect("addr");
    let usdc = AssetId::erc20(Chain::Base, USDC_BASE);
    let a_usdc = AssetId::erc20(Chain::Base, A_USDC_BASE);

    // 1. Debt > 0 blocks `decrease` via early precondition `no_debt`.
    let (parts_debt, _) = drive_aave_observe(
        &strategy,
        U256::from(10_000_000_000_u64),
        U256::from(500_u64),
        CLEAN_RUNTIME_CODE,
    );
    let obs_debt = parts_to_observed_state(parts_debt, base_block());
    let bucket_id = BucketId(b256!(
        "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
    ));

    let reqs = vec![
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Decrease,
            reason: ChangeReason::Drift {
                attr: AttrName::new("amount").expect("attr"),
            },
            quantity: RequestQuantity::Delta(U256::from(5_000_000_000_u64)),
        },
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Increase,
            reason: ChangeReason::Policy {
                policy: hpm_domain::PolicyId(B256::repeat_byte(1)),
                leg: Some(0),
            },
            quantity: RequestQuantity::Bucket(bucket_id),
        },
    ];
    let mut debt_resolver = TransitionResolver::new(&strategy, &obs_debt, reqs, 1_750_000_600);
    assert!(debt_resolver.next_batch().is_none());
    let resolved = debt_resolver.finish();
    assert_eq!(resolved.len(), 2);

    let dec = resolved[0].as_ref().expect("decrease resolved");
    assert_eq!(dec.reversibility, Reversibility::Reversible);
    assert_eq!(dec.preconditions.len(), 1);
    assert_eq!(dec.preconditions[0].name, "no_debt");
    assert_eq!(dec.preconditions[0].holds, Observed::Known(false));
    assert!(
        dec.preconditions[0].reason.contains("debt"),
        "reason: {}",
        dec.preconditions[0].reason
    );

    let inc_bucket = resolved[1].as_ref().expect("bucket increase resolved");
    assert_eq!(inc_bucket.consumes.len(), 1);
    assert_eq!(inc_bucket.consumes[0].asset, usdc);
    assert_eq!(inc_bucket.consumes[0].amount, FlowAmount::Bucket(bucket_id));
    assert_eq!(
        inc_bucket.consumes[0].source,
        hpm_execution_ir::model::AmountSource::Earmark
    );

    // 2. Zero debt: resolve & bind `create` (`supply`), `decrease` (`withdraw`), and `destroy` (`withdraw(max)`).
    let (parts_ok, _) = drive_aave_observe(
        &strategy,
        U256::from(10_000_000_000_u64),
        U256::ZERO,
        CLEAN_RUNTIME_CODE,
    );
    let obs_ok = parts_to_observed_state(parts_ok, base_block());
    let reqs_ok = vec![
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Create,
            reason: ChangeReason::Create,
            quantity: RequestQuantity::Delta(U256::from(25_000_000_000_u64)),
        },
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Decrease,
            reason: ChangeReason::Drift {
                attr: AttrName::new("amount").expect("attr"),
            },
            quantity: RequestQuantity::Delta(U256::from(5_000_000_000_u64)),
        },
        TransitionRequest {
            resource: addr,
            transition: TransitionKey::Destroy,
            reason: ChangeReason::Destroy,
            quantity: RequestQuantity::None,
        },
    ];
    let mut ok_resolver = TransitionResolver::new(&strategy, &obs_ok, reqs_ok, 1_750_000_600);
    assert!(ok_resolver.next_batch().is_none());
    let mut resolved_ok: Vec<_> = ok_resolver
        .finish()
        .into_iter()
        .map(|r| r.expect("resolved"))
        .collect();
    assert_eq!(
        resolved_ok[0].consumes[0].source,
        hpm_execution_ir::model::AmountSource::Attribute {
            attr: AttrName::new("amount").expect("attr")
        }
    );
    assert_eq!(
        resolved_ok[0].yields[0].asset,
        hpm_execution_ir::model::YieldAsset::Known(a_usdc)
    );
    assert_eq!(
        resolved_ok[0].yields[0].enforced,
        Enforced::MinOut(U256::from(24_999_999_998_u64))
    );

    let destroy_tr = resolved_ok.pop().expect("destroy");
    let decrease_tr = resolved_ok.pop().expect("decrease");
    let create_tr = resolved_ok.pop().expect("create");
    let approve_spec = create_tr.approvals[0];

    let set = IntentSet {
        intents: vec![
            Intent {
                index: IntentIndex(0),
                kind: IntentKind::Approve(approve_spec),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
            Intent {
                index: IntentIndex(1),
                kind: IntentKind::Transition(Box::new(create_tr)),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
            Intent {
                index: IntentIndex(2),
                kind: IntentKind::Transition(Box::new(decrease_tr)),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
            Intent {
                index: IntentIndex(3),
                kind: IntentKind::Transition(Box::new(destroy_tr)),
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
        ],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: Vec::new(),
    };

    let mut binder = CallBinder::new(&strategy, &obs_ok, &set, &round, 1_750_000_600);
    assert!(binder.next_batch().is_none());
    let bound = binder.finish().expect("bind ok");
    assert_eq!(bound.blocked, Vec::new());
    assert_eq!(bound.calls.len(), 4);
    assert_eq!(
        bound.order,
        vec![
            BoundUnit::Call(0),
            BoundUnit::Call(1),
            BoundUnit::Call(2),
            BoundUnit::Call(3)
        ]
    );

    // Call 0: ERC-20 approve(pool_base, 25_000_000_000)
    assert_eq!(bound.calls[0].target, USDC_BASE);
    assert_eq!(bound.calls[0].approval, Some(approve_spec));
    assert!(bound.calls[0].calldata.starts_with(&SEL_APPROVE));

    // Call 1: Aave supply(usdc, 25_000_000_000, holder, 0)
    let expected_supply = encode_call(
        SEL_SUPPLY,
        &[
            AbiValue::Address(USDC_BASE),
            AbiValue::Uint(U256::from(25_000_000_000_u64), 256),
            AbiValue::Address(HOLDER),
            AbiValue::Uint(U256::ZERO, 16),
        ],
        &AbiShape::Tuple(vec![
            (None, AbiShape::Scalar(AbiScalar::Address)),
            (None, AbiShape::Scalar(AbiScalar::Uint(256))),
            (None, AbiShape::Scalar(AbiScalar::Address)),
            (None, AbiShape::Scalar(AbiScalar::Uint(16))),
        ]),
    )
    .expect("encode supply");
    assert_eq!(bound.calls[1].target, AAVE_POOL_BASE);
    assert_eq!(bound.calls[1].calldata, expected_supply);
    assert_eq!(bound.calls[1].bounds.len(), 2);
    assert_eq!(
        bound.calls[1].bounds[0].by,
        BoundSource::Arg {
            path: ArgPath::new("amount").expect("path")
        }
    );
    assert!(matches!(
        bound.calls[1].pins.as_slice(),
        [(addr, CodeIdentity::Manifest { id, .. })] if *addr == AAVE_POOL_BASE && id == "aave_v3_pool_base"
    ));

    // Call 2: Aave withdraw(usdc, 5_000_000_000, holder)
    let withdraw_shape = AbiShape::Tuple(vec![
        (None, AbiShape::Scalar(AbiScalar::Address)),
        (None, AbiShape::Scalar(AbiScalar::Uint(256))),
        (None, AbiShape::Scalar(AbiScalar::Address)),
    ]);
    let expected_withdraw = encode_call(
        SEL_WITHDRAW_AAVE,
        &[
            AbiValue::Address(USDC_BASE),
            AbiValue::Uint(U256::from(5_000_000_000_u64), 256),
            AbiValue::Address(HOLDER),
        ],
        &withdraw_shape,
    )
    .expect("encode withdraw");
    assert_eq!(bound.calls[2].calldata, expected_withdraw);

    // Call 3: Aave withdraw(usdc, U256::MAX, holder)
    let expected_withdraw_max = encode_call(
        SEL_WITHDRAW_AAVE,
        &[
            AbiValue::Address(USDC_BASE),
            AbiValue::Uint(U256::MAX, 256),
            AbiValue::Address(HOLDER),
        ],
        &withdraw_shape,
    )
    .expect("encode withdraw max");
    assert_eq!(bound.calls[3].calldata, expected_withdraw_max);
}

#[test]
fn erc4626_observe_resolve_and_bind_with_quotes_and_allowance_cap() {
    let strategy = compile_erc4626_strategy();
    let addr = ResourceAddress::new("vault_pos", None).expect("addr");
    let usdc = AssetId::erc20(Chain::Base, USDC_BASE);
    let vault_asset = AssetId::erc20(Chain::Base, VAULT_ADDR);

    // 1. Observe ERC-4626 position: shares=5_000_000, assets=5_500_000.
    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snap = StateSnapshot::default();
    let mut obs_sess = ObservationSession::new(&strategy, &snap, &blocks).expect("session");
    while let Some(batch) = obs_sess.next_batch() {
        let results = batch
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { address } if *address == VAULT_ADDR => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                    }
                    ReadKind::EthCall { target, calldata } if *target == VAULT_ADDR => {
                        if calldata.starts_with(&SEL_BALANCE_OF) {
                            ReadOutcome::Returned(abi_word_u256(U256::from(5_000_000_u64)))
                        } else if calldata.starts_with(&SEL_CONVERT_TO_ASSETS) {
                            ReadOutcome::Returned(abi_word_u256(U256::from(5_500_000_u64)))
                        } else {
                            ReadOutcome::Unavailable(UnavailableReason::ViewCallReverted)
                        }
                    }
                    ReadKind::EthCall { target, calldata } if *target == USDC_BASE => {
                        if calldata.starts_with(&SEL_BALANCE_OF) {
                            ReadOutcome::Returned(abi_word_u256(U256::from(20_000_000_000_u64)))
                        } else if calldata.starts_with(&SEL_ALLOWANCE) {
                            ReadOutcome::Returned(abi_word_u256(U256::ZERO))
                        } else {
                            ReadOutcome::Unavailable(UnavailableReason::ViewCallReverted)
                        }
                    }
                    ReadKind::NativeBalance { .. } => {
                        ReadOutcome::Returned(abi_word_u256(U256::from(10_u64.pow(18))))
                    }
                    _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        obs_sess.ingest(results).expect("ingest");
    }
    let parts = obs_sess.finish().expect("finish");
    let res_obs = parts.resources.get(&addr).expect("vault_pos");
    assert_eq!(res_obs.present, Observed::Known(true));
    assert_eq!(res_obs.absorbs, None);
    assert_eq!(
        res_obs.attrs.get(&AttrName::new("amount").expect("attr")),
        Some(&Observed::Known(ObservedAttr::Quantity(U256::from(
            5_500_000_u64
        ))))
    );
    let obs_state = parts_to_observed_state(parts, base_block());

    // 2. Resolve `increase` by 4_500_000 assets:
    //    previewDeposit(4_500_000) -> 4_000_000 shares
    //    previewMint(4_000_000)    -> 4_499_999 cost
    //    max_in(4_499_999) @ 50bps = ceil(4_499_999 * 10050 / 10000) = 4_522_499
    let quoted_shares = U256::from(4_000_000_u64);
    let quoted_cost = U256::from(4_499_999_u64);
    let expected_max_in = U256::from(4_522_499_u64);

    let answer_quotes = |batch: &hpm_execution_ir::model::ReadBatch| -> Vec<ReadResult> {
        batch
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::EthCall { target, calldata } if *target == VAULT_ADDR => {
                        if calldata.starts_with(&SEL_PREVIEW_DEPOSIT) {
                            ReadOutcome::Returned(abi_word_u256(quoted_shares))
                        } else if calldata.starts_with(&SEL_PREVIEW_MINT) {
                            ReadOutcome::Returned(abi_word_u256(quoted_cost))
                        } else {
                            ReadOutcome::Unavailable(UnavailableReason::ViewCallReverted)
                        }
                    }
                    _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect()
    };

    let req = TransitionRequest {
        resource: addr,
        transition: TransitionKey::Increase,
        reason: ChangeReason::Drift {
            attr: AttrName::new("amount").expect("attr"),
        },
        quantity: RequestQuantity::Delta(U256::from(4_500_000_u64)),
    };
    let mut vault_resolver =
        TransitionResolver::new(&strategy, &obs_state, vec![req], 1_750_000_600);
    let mut quote_batches = 0usize;
    while let Some(batch) = vault_resolver.next_batch() {
        quote_batches += 1;
        vault_resolver
            .ingest(answer_quotes(&batch))
            .expect("ingest");
    }
    assert_eq!(
        quote_batches, 2,
        "previewDeposit -> previewMint two-layer quote DAG"
    );
    let resolved = vault_resolver
        .finish()
        .pop()
        .expect("one")
        .expect("erc4626 increase resolved");
    assert_eq!(
        resolved.consumes[0].amount,
        FlowAmount::Exact(expected_max_in)
    );
    assert_eq!(resolved.approvals[0].amount, expected_max_in);
    assert_eq!(
        resolved.yields[0].enforced,
        Enforced::ExactOut(quoted_shares)
    );

    // 3. Bind `approve(max_in(previewMint(s)))` + `mint(s, holder)`.
    let approve_spec = resolved.approvals[0];
    let set = IntentSet {
        intents: vec![
            Intent {
                index: IntentIndex(0),
                kind: IntentKind::Approve(approve_spec),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
            Intent {
                index: IntentIndex(1),
                kind: IntentKind::Transition(Box::new(resolved)),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
        ],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round = RoundPlan {
        order: vec![IntentIndex(0), IntentIndex(1)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: Vec::new(),
    };
    let mut binder = CallBinder::new(&strategy, &obs_state, &set, &round, 1_750_000_600);
    let mut bind_batches = 0usize;
    while let Some(batch) = binder.next_batch() {
        bind_batches += 1;
        binder.ingest(answer_quotes(&batch)).expect("ingest");
    }
    assert_eq!(bind_batches, 2);
    let bound = binder.finish().expect("bind ok");
    assert_eq!(bound.blocked, Vec::new());
    assert_eq!(bound.calls.len(), 2);

    // Call 0: approve(vault, 4_522_499)
    let expected_approve = encode_call(
        SEL_APPROVE,
        &[
            AbiValue::Address(VAULT_ADDR),
            AbiValue::Uint(expected_max_in, 256),
        ],
        &AbiShape::Tuple(vec![
            (None, AbiShape::Scalar(AbiScalar::Address)),
            (None, AbiShape::Scalar(AbiScalar::Uint(256))),
        ]),
    )
    .expect("approve");
    assert_eq!(bound.calls[0].calldata, expected_approve);

    // Call 1: mint(4_000_000, holder) with allowance bound pointing at call 0!
    let expected_mint = encode_call(
        SEL_MINT_4626,
        &[
            AbiValue::Uint(quoted_shares, 256),
            AbiValue::Address(HOLDER),
        ],
        &AbiShape::Tuple(vec![
            (None, AbiShape::Scalar(AbiScalar::Uint(256))),
            (None, AbiShape::Scalar(AbiScalar::Address)),
        ]),
    )
    .expect("mint");
    assert_eq!(bound.calls[1].target, VAULT_ADDR);
    assert_eq!(bound.calls[1].calldata, expected_mint);
    assert_eq!(
        bound.calls[1].bounds[0].by,
        BoundSource::Allowance { approval_call: 0 }
    );
    assert_eq!(
        bound.calls[1].bounds[0].kind,
        BoundKind::MaxSpent {
            asset: usdc,
            amount: expected_max_in,
        }
    );
    assert_eq!(
        bound.calls[1].bounds[1].kind,
        BoundKind::MinReceived {
            asset: vault_asset,
            amount: quoted_shares,
            class: hpm_execution_ir::model::YieldClass::ProtocolRate,
        }
    );
    assert_eq!(
        bound.calls[1].pins,
        vec![(
            VAULT_ADDR,
            CodeIdentity::Observed(keccak256(CLEAN_RUNTIME_CODE))
        )]
    );
}

#[test]
fn binder_blocks_late_precondition_failure_and_refuses_swap_groups_with_e1212() {
    // Provider with a quote-dependent late precondition (`quote.shares >= 1000`).
    let provider_src = r#"
protocol "late_pre" {
  version = "2.0.0"
  chains  = ["base"]
}

interface "vault" {
  abi = "standards/ERC4626"
}

resource "pos" {
  identity = "derived"
  chains   = ["base"]
  schema {
    vault  = { type = "address", role = "identity" }
    asset  = { type = "asset", role = "identity" }
    amount = { type = "quantity", role = "target", of = "asset", unit = "asset", accrual = "none", tolerance_bps = 0, min_change = "0" }
  }
  observe {
    read "shares" {
      target = self.vault
      pin    = observed()
      call   = vault::balanceOf(self.account)
    }
    present = read.shares > 0
    state {
      amount = read.shares
    }
  }
  action "increase" {
    quote "shares" {
      target = self.vault
      pin    = observed()
      call   = vault::previewDeposit(plan.amount)
    }
    precondition "enough_shares" {
      holds  = quote.shares >= 1000
      reason = "quoted shares below minimum floor"
    }
    reversibility = reversible()
    call "mint" {
      target = self.vault
      pin    = observed()
      call   = vault::mint(quote.shares, self.account)
    }
  }
}
"#;
    let pin = sha_pin(provider_src);
    let strategy_src = format!(
        r#"
workspace "lp" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
}}
module "lp" {{
  source  = "protocols/late_pre/provider.hcl"
  version = "2.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["late_pre"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}
position "p" {{
  type   = lp.pos
  chain  = "base"
  vault  = "{VAULT_ADDR}"
  asset  = asset.usdc
  amount = units("100", asset.usdc)
}}
"#
    );
    let mut modules = BTreeMap::new();
    modules.insert(
        "protocols/late_pre/provider.hcl".to_owned(),
        provider_src.to_owned(),
    );
    let strategy = compile_v2_strategy(&strategy_src, modules, registry());

    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snap = StateSnapshot::default();
    let mut obs_sess = ObservationSession::new(&strategy, &snap, &blocks).expect("obs");
    while let Some(batch) = obs_sess.next_batch() {
        let res = batch
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { .. } => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                    }
                    _ => ReadOutcome::Returned(abi_word_u256(U256::from(50_u64))),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        obs_sess.ingest(res).expect("ingest");
    }
    let obs = parts_to_observed_state(obs_sess.finish().expect("finish"), base_block());

    let req = TransitionRequest {
        resource: ResourceAddress::new("p", None).expect("addr"),
        transition: TransitionKey::Increase,
        reason: ChangeReason::Drift {
            attr: AttrName::new("amount").expect("attr"),
        },
        quantity: RequestQuantity::Delta(U256::from(50_u64)),
    };
    let mut resolver = TransitionResolver::new(&strategy, &obs, vec![req], 1_750_000_600);
    while let Some(b) = resolver.next_batch() {
        let res = b
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: ReadOutcome::Returned(abi_word_u256(U256::from(500_u64))),
            })
            .collect();
        resolver.ingest(res).expect("ingest");
    }
    let tr = resolver.finish().pop().expect("one").expect("ok");
    // Late precondition was skipped by TransitionResolver (`uses_bind_stage == true`).
    assert_eq!(tr.preconditions, Vec::new());

    let set = IntentSet {
        intents: vec![Intent {
            index: IntentIndex(0),
            kind: IntentKind::Transition(Box::new(tr)),
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        }],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round = RoundPlan {
        order: vec![IntentIndex(0)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: Vec::new(),
    };

    // Quote returns 500 < 1000 -> late precondition fails -> lands in `blocked` with E6103!
    let mut binder = CallBinder::new(&strategy, &obs, &set, &round, 1_750_000_600);
    while let Some(b) = binder.next_batch() {
        let res = b
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: ReadOutcome::Returned(abi_word_u256(U256::from(500_u64))),
            })
            .collect();
        binder.ingest(res).expect("ingest");
    }
    let bound = binder.finish().expect("bind finish");
    assert_eq!(bound.calls, Vec::new());
    assert_eq!(
        bound.blocked,
        vec![(
            IntentIndex(0),
            DiagCode::E6103,
            "quoted shares below minimum floor".to_owned()
        )]
    );

    // Swap group referencing an undeclared venue fails closed with UnknownVenue (E2100).
    let swap_round = RoundPlan {
        order: Vec::new(),
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: vec![SwapGroup {
            venue: "router".to_owned(),
            legs: Vec::new(),
            checks: Vec::new(),
        }],
    };
    let swap_binder = CallBinder::new(&strategy, &obs, &set, &swap_round, 1_750_000_600);
    let err = swap_binder.finish().expect_err("unknown swap venue");
    assert_eq!(
        err,
        BindError::UnknownVenue {
            venue: "router".to_owned(),
            chain: Chain::Base,
        }
    );
    assert_eq!(err.diag_code(), DiagCode::E2100);
}

#[test]
fn missing_mandate_fails_closed_with_e5050_across_all_sessions() {
    let mut strategy = compile_aave_example01();
    strategy.desired.mandates.clear();

    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snap = StateSnapshot::default();
    let obs_err = ObservationSession::new(&strategy, &snap, &blocks)
        .expect_err("missing mandate must fail closed");
    assert_eq!(obs_err, ObserveError::MissingMandate);
    assert_eq!(obs_err.diag_code(), DiagCode::E5050);

    let obs_empty = ObservedState {
        chains: BTreeMap::new(),
    };
    let req = TransitionRequest {
        resource: ResourceAddress::new("usdc_supply", None).expect("addr"),
        transition: TransitionKey::Create,
        reason: ChangeReason::Create,
        quantity: RequestQuantity::Delta(U256::from(1_u64)),
    };
    let resolver = TransitionResolver::new(&strategy, &obs_empty, vec![req], 1_750_000_600);
    let res_err = resolver
        .finish()
        .pop()
        .expect("one")
        .expect_err("missing mandate");
    assert_eq!(res_err, ResolveError::MissingMandate);
    assert_eq!(res_err.diag_code(), DiagCode::E5050);

    let set = IntentSet {
        intents: Vec::new(),
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round = RoundPlan {
        order: Vec::new(),
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: Vec::new(),
    };
    let binder = CallBinder::new(&strategy, &obs_empty, &set, &round, 1_750_000_600);
    let bind_err = binder.finish().expect_err("missing mandate");
    assert_eq!(bind_err, BindError::MissingMandate);
    assert_eq!(bind_err.diag_code(), DiagCode::E5050);
}

// ============================================================================
// 18.4 evaluate_import: Owned, NotOwned, Refused { name, reason }
// ============================================================================

#[test]
fn evaluate_import_returns_owned_not_owned_and_refused_with_fail_closed_guard() {
    let provider_src = r#"
protocol "imp_proto" {
  version = "2.0.0"
  chains  = ["base"]
}

interface "erc20" {
  abi = "standards/ERC20"
}

resource "pos" {
  identity = "derived"
  chains   = ["base"]
  absorbs  = self.token
  schema {
    token  = { type = "asset", role = "identity" }
    debt   = { type = "asset", role = "identity" }
    amount = { type = "quantity", role = "target", of = "token", unit = "asset", accrual = "none", tolerance_bps = 0, min_change = "0" }
  }
  observe {
    read "bal" {
      target = self.token
      pin    = observed()
      call   = erc20::balanceOf(self.account)
    }
    read "debt_bal" {
      target = self.debt
      pin    = observed()
      call   = erc20::balanceOf(self.account)
    }
    present = read.bal > 0
    state {
      amount = read.bal
    }
  }
  import {
    owned = read.bal > 0
    refuse "has_debt" {
      when   = read.debt_bal > 0
      reason = "position carries active debt"
    }
  }
  action "create" {
    reversibility = reversible()
    call "noop" {
      target = self.token
      pin    = observed()
      call   = erc20::balanceOf(self.account)
    }
  }
}
"#;
    let pin = sha_pin(provider_src);
    let debt_token = address!("0x8888888888888888888888888888888888888888");
    let strategy_src = format!(
        r#"
workspace "imp_ws" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
}}
module "ip" {{
  source  = "protocols/imp/provider.hcl"
  version = "2.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}
asset "debt" {{
  chain    = "base"
  address  = "{debt_token}"
  decimals = 6
  symbol   = "DEBT"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["imp_proto"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}
position "p" {{
  type   = ip.pos
  chain  = "base"
  token  = asset.usdc
  debt   = asset.debt
  amount = units("100", asset.usdc)
}}
"#
    );
    let mut modules = BTreeMap::new();
    modules.insert(
        "protocols/imp/provider.hcl".to_owned(),
        provider_src.to_owned(),
    );
    let strategy = compile_v2_strategy(&strategy_src, modules, registry());
    let addr = ResourceAddress::new("p", None).expect("addr");
    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snap = StateSnapshot::default();

    let observe_pair =
        |bal: ReadOutcome, debt_out: ReadOutcome| -> hpm_execution_ir::model::ResourceObservation {
            let mut sess = ObservationSession::new(&strategy, &snap, &blocks).expect("session");
            while let Some(batch) = sess.next_batch() {
                let res = batch
                    .calls
                    .iter()
                    .map(|c| {
                        let outcome = match &c.kind {
                            ReadKind::Code { .. } => {
                                ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                            }
                            ReadKind::EthCall { target, .. } if *target == USDC_BASE => bal.clone(),
                            ReadKind::EthCall { target, .. } if *target == debt_token => {
                                debt_out.clone()
                            }
                            _ => ReadOutcome::Returned(abi_word_u256(U256::ZERO)),
                        };
                        ReadResult { id: c.id, outcome }
                    })
                    .collect();
                sess.ingest(res).expect("ingest");
            }
            sess.finish()
                .expect("finish")
                .resources
                .remove(&addr)
                .expect("p")
        };

    // Owned (bal > 0, debt == 0), plus verified `absorbs` evaluation!
    let obs_owned = observe_pair(
        ReadOutcome::Returned(abi_word_u256(U256::from(1_000_u64))),
        ReadOutcome::Returned(abi_word_u256(U256::ZERO)),
    );
    assert_eq!(
        obs_owned.absorbs,
        Some(Observed::Known(AbsorbTarget::Single(AssetId::erc20(
            Chain::Base,
            USDC_BASE
        ))))
    );
    assert_eq!(
        evaluate_import(&strategy, &addr, &obs_owned),
        ImportVerdict::Owned
    );

    // NotOwned (bal == 0)
    let obs_zero = observe_pair(
        ReadOutcome::Returned(abi_word_u256(U256::ZERO)),
        ReadOutcome::Returned(abi_word_u256(U256::ZERO)),
    );
    assert_eq!(
        evaluate_import(&strategy, &addr, &obs_zero),
        ImportVerdict::NotOwned
    );

    // Refused (bal > 0, debt > 0)
    let obs_debt = observe_pair(
        ReadOutcome::Returned(abi_word_u256(U256::from(1_000_u64))),
        ReadOutcome::Returned(abi_word_u256(U256::from(5_u64))),
    );
    assert_eq!(
        evaluate_import(&strategy, &addr, &obs_debt),
        ImportVerdict::Refused {
            name: "has_debt".to_owned(),
            reason: "position carries active debt".to_owned(),
        }
    );

    // Fail-closed Refused when debt read reverts (must never blindly admit!)
    let obs_debt_reverted = observe_pair(
        ReadOutcome::Returned(abi_word_u256(U256::from(1_000_u64))),
        ReadOutcome::Reverted(Bytes::new()),
    );
    assert!(matches!(
        evaluate_import(&strategy, &addr, &obs_debt_reverted),
        ImportVerdict::Refused { name, .. } if name == "has_debt"
    ));
}

// ============================================================================
// 18.5 Proptest: batch order & duplicate reads invariance
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn observation_session_is_invariant_to_result_order_and_consistent_duplicates(
        seed in any::<u64>(),
        dup_mask in any::<u8>(),
    ) {
        let strategy = compile_aave_example01();
        let (canonical, _) = drive_aave_observe(
            &strategy,
            U256::from(12_345_678_u64),
            U256::ZERO,
            CLEAN_RUNTIME_CODE,
        );

        let blocks = BTreeMap::from([(Chain::Base, base_block())]);
        let snap = StateSnapshot::default();
        let mut sess = ObservationSession::new(&strategy, &snap, &blocks).expect("session");
        let mut state = seed;

        while let Some(batch) = sess.next_batch() {
            let mut results: Vec<ReadResult> = batch
                .calls
                .iter()
                .map(|c| ReadResult {
                    id: c.id,
                    outcome: answer_aave_read(
                        &c.kind,
                        U256::from(12_345_678_u64),
                        U256::ZERO,
                        CLEAN_RUNTIME_CODE,
                        U256::from(50_000_000_000_u64),
                        U256::from(1_000_000_u64),
                    ),
                })
                .collect();

            // Inject consistent duplicates according to dup_mask.
            let orig_len = results.len();
            for i in 0..orig_len {
                if ((dup_mask >> (i % 8)) & 1) == 1 {
                    results.push(results[i].clone());
                }
            }

            // Deterministic Fisher-Yates shuffle driven by `seed`.
            for i in (1..results.len()).rev() {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let j = usize::try_from(state).unwrap_or(0) % (i + 1);
                results.swap(i, j);
            }

            sess.ingest(results).expect("permuted + duplicated ingest must succeed");
        }

        let observed = sess.finish().expect("finish");
        prop_assert_eq!(observed, canonical);
    }
}

#[test]
fn conflicting_duplicate_read_results_fail_closed_with_e6100() {
    let strategy = compile_aave_example01();
    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snap = StateSnapshot::default();
    let mut sess = ObservationSession::new(&strategy, &snap, &blocks).expect("session");
    let batch = sess.next_batch().expect("batch 1");
    let first_id: ReadCallId = batch.calls[0].id;
    let mut results: Vec<ReadResult> = batch
        .calls
        .iter()
        .map(|c| ReadResult {
            id: c.id,
            outcome: ReadOutcome::Returned(Bytes::new()),
        })
        .collect();
    results.push(ReadResult {
        id: first_id,
        outcome: ReadOutcome::Reverted(Bytes::new()),
    });
    let err = sess.ingest(results).expect_err("conflicting duplicate");
    assert_eq!(err, ObserveError::InconsistentReadResult { id: first_id });
    assert_eq!(err.diag_code(), DiagCode::E6100);
}

// ============================================================================
// Wave 5 Adversarial Review Regressions (Findings #1, #2, #3)
// ============================================================================

/// Helper building an offline registry with one non-proxy `ERC20` manifest contract whose
/// pinned `codehash = keccak256(impl_code)`.
fn build_single_erc20_registry(
    contract_id: &str,
    addr: Address,
    impl_code: &[u8],
) -> ContractRegistry {
    let tmp = tempfile::tempdir().expect("tempdir");
    let abi_src = std::fs::read_to_string(repo_root().join("contracts/abis/standards/ERC20.json"))
        .expect("ERC20 abi");
    let abis_dir = tmp.path().join("abis/standards");
    std::fs::create_dir_all(&abis_dir).expect("mkdir");
    std::fs::write(abis_dir.join("ERC20.json"), &abi_src).expect("write abi");
    let abi_sha = hex::encode(Sha256::digest(abi_src.as_bytes()));
    let abi_entries = serde_json::from_str::<serde_json::Value>(&abi_src)
        .expect("parse abi")
        .as_array()
        .map_or(0, Vec::len);
    let codehash = keccak256(impl_code);
    let manifest = format!(
        r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"

[verified_blocks]
"8453" = 25000000

[[standards]]
id = "erc20"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{abi_sha}"
abi_entries = {abi_entries}

[[contracts]]
id = "{contract_id}"
protocol = "w5_test"
version = "v1"
tier = 1
archetype = "Erc4626Vault"
chain_id = 8453
chain_name = "base"
address = "{addr}"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{abi_sha}"
abi_entries = {abi_entries}
abi_source = "test-fixture"
codehash = "{codehash}"
proxy_kind = "None"
verified_at_block = 25000000
verified_rpc = "http://127.0.0.1:8545"
source_repo = "test/w5-fixture"
"#
    );
    std::fs::write(tmp.path().join("manifest.toml"), manifest).expect("write manifest");
    ContractRegistry::load_from_dir(tmp.path()).expect("load w5 temp registry")
}

#[test]
fn blocked_multi_call_transition_pin_calldata_and_verify_failures_emit_zero_calls() {
    let impl_addr = address!("0x6666666666666666666666666666666666666666");
    let bad_target = address!("0x7777777777777777777777777777777777777777");
    let impl_code = &[0x60, 0x05, 0x60, 0x00, 0xf3];
    let impl_hash = keccak256(impl_code);
    let reg = build_single_erc20_registry("w5_impl_base", impl_addr, impl_code);

    let provider_src = format!(
        r#"
protocol "w5_atomic" {{
  version = "2.0.0"
  chains  = ["base"]
}}

contract "impl_c" {{
  chain         = "base"
  address       = "{impl_addr}"
  registry_ref  = "w5_impl_base"
  verified_hash = "{impl_hash}"
}}

interface "erc20" {{
  abi = "standards/ERC20"
}}

resource "pos" {{
  identity = "derived"
  chains   = ["base"]
  schema {{
    token  = {{ type = "asset", role = "identity" }}
    target = {{ type = "address", role = "identity" }}
    amount = {{ type = "quantity", role = "target", of = "token", unit = "asset", accrual = "none", tolerance_bps = 0, min_change = "0" }}
  }}
  observe {{
    read "bal" {{
      target = self.token
      pin    = observed()
      call   = erc20::balanceOf(self.account)
    }}
    present = read.bal > 0
    state {{
      amount = read.bal
    }}
  }}
  # Case A: Call 1 succeeds (observed), Call 2 fails pin (clone_of on non-clone target).
  action "create" {{
    consumes      = [{{ asset = self.token, amount = plan.amount }}]
    reversibility = reversible()
    call "step1_ok" {{
      target = self.token
      pin    = observed()
      call   = erc20::transfer(self.account, plan.amount)
    }}
    call "step2_bad_pin" {{
      target = self.target
      pin    = clone_of(contract.impl_c)
      call   = erc20::transfer(self.account, plan.amount)
    }}
  }}
  # Case B: Call 1 succeeds, Call 2 fails calldata because quote reverts.
  action "increase" {{
    quote "bad_q" {{
      target = self.token
      pin    = observed()
      call   = erc20::balanceOf(self.account)
    }}
    reversibility = reversible()
    call "step1_ok" {{
      target = self.token
      pin    = observed()
      call   = erc20::transfer(self.account, plan.amount)
    }}
    call "step2_bad_calldata" {{
      target = self.token
      pin    = observed()
      call   = erc20::transfer(self.account, quote.bad_q)
    }}
  }}
  # Case C: Call 1 & Call 2 succeed, trailing verify fails pin.
  action "decrease" {{
    reversibility = reversible()
    call "step1_ok" {{
      target = self.token
      pin    = observed()
      call   = erc20::transfer(self.account, plan.amount)
    }}
    call "step2_ok" {{
      target = self.token
      pin    = observed()
      call   = erc20::transfer(self.account, plan.amount)
    }}
    verify "bad_verify_pin" {{
      target   = self.target
      pin      = clone_of(contract.impl_c)
      call     = erc20::balanceOf(self.account)
      at_least = 0
      reason   = "verify target must be valid clone"
    }}
  }}
}}
"#
    );
    let pin = sha_pin(&provider_src);
    let strategy_src = format!(
        r#"
workspace "w5_atomic_ws" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
}}
module "w5" {{
  source  = "protocols/w5_atomic/provider.hcl"
  version = "2.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["w5_atomic"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}
position "p" {{
  type   = w5.pos
  chain  = "base"
  token  = asset.usdc
  target = "{bad_target}"
  amount = units("100", asset.usdc)
}}
"#
    );
    let mut modules = BTreeMap::new();
    modules.insert("protocols/w5_atomic/provider.hcl".to_owned(), provider_src);
    let strategy = compile_v2_strategy(&strategy_src, modules, &reg);
    let addr = ResourceAddress::new("p", None).expect("addr");
    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snap = StateSnapshot::default();

    let mut obs_sess = ObservationSession::new(&strategy, &snap, &blocks).expect("obs");
    while let Some(b) = obs_sess.next_batch() {
        let res = b
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { .. } => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                    }
                    _ => ReadOutcome::Returned(abi_word_u256(U256::from(100_u64))),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        obs_sess.ingest(res).expect("ingest");
    }
    let obs = parts_to_observed_state(obs_sess.finish().expect("finish"), base_block());

    // Resolve all 3 transition intents.
    let transition_reqs = vec![
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Create,
            reason: ChangeReason::Create,
            quantity: RequestQuantity::Delta(U256::from(10_u64)),
        },
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Increase,
            reason: ChangeReason::Drift {
                attr: AttrName::new("amount").expect("attr"),
            },
            quantity: RequestQuantity::Delta(U256::from(10_u64)),
        },
        TransitionRequest {
            resource: addr.clone(),
            transition: TransitionKey::Decrease,
            reason: ChangeReason::Drift {
                attr: AttrName::new("amount").expect("attr"),
            },
            quantity: RequestQuantity::Delta(U256::from(10_u64)),
        },
    ];
    let mut tr_session = TransitionResolver::new(&strategy, &obs, transition_reqs, 1_750_000_600);
    while let Some(b) = tr_session.next_batch() {
        let answers = b
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: ReadOutcome::Returned(abi_word_u256(U256::from(10_u64))),
            })
            .collect();
        tr_session.ingest(answers).expect("ingest");
    }
    let mut resolved: Vec<_> = tr_session
        .finish()
        .into_iter()
        .map(|r| r.expect("resolved"))
        .collect();
    let dec_tr = resolved.pop().expect("decrease");
    let inc_tr = resolved.pop().expect("increase");
    let create_tr = resolved.pop().expect("create");

    // Case A: Call 1 succeeds, Call 2 fails pin -> ZERO calls emitted for intent 0, sibling
    // Transfer intent (index 1) still binds cleanly at call index 0!
    let sibling_transfer = hpm_execution_ir::model::TransferIntent {
        recipient: "treasury".to_owned(),
        asset: AssetId::erc20(Chain::Base, USDC_BASE),
        to: OPERATOR_A,
        amount: U256::from(5_u64),
    };
    let set_a = IntentSet {
        intents: vec![
            Intent {
                index: IntentIndex(0),
                kind: IntentKind::Transition(Box::new(create_tr)),
                status: IntentStatus::Executable,
                inputs: vec![hpm_execution_ir::model::BucketInput::Projected {
                    key: hpm_execution_ir::model::ProjectedKey {
                        harvest: IntentIndex(99),
                        source: addr,
                        origin: USDC_BASE,
                        leg: 0,
                    },
                    asset: AssetId::erc20(Chain::Base, USDC_BASE),
                    amount: 10,
                }],
            },
            Intent {
                index: IntentIndex(1),
                kind: IntentKind::Transfer(sibling_transfer),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            },
        ],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round_a = RoundPlan {
        order: vec![IntentIndex(0), IntentIndex(1)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: Vec::new(),
    };
    let mut binder_a = CallBinder::new(&strategy, &obs, &set_a, &round_a, 1_750_000_600);
    while let Some(b) = binder_a.next_batch() {
        let answers = b
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { address } if *address == impl_addr => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(impl_code))
                    }
                    ReadKind::Code { address } if *address == bad_target => {
                        // Non-clone bytecode -> clone_of MUST fail!
                        ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                    }
                    _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        binder_a.ingest(answers).expect("ingest a");
    }
    let bound_a = binder_a.finish().expect("finish a");
    assert_eq!(bound_a.blocked.len(), 1);
    assert_eq!(bound_a.blocked[0].0, IntentIndex(0));
    assert_eq!(bound_a.blocked[0].1, DiagCode::E6101);
    assert!(
        bound_a.calls.iter().all(|c| c.intent != IntentIndex(0)),
        "blocked multi-call intent must leak ZERO calls: {:?}",
        bound_a.calls
    );
    assert_eq!(bound_a.calls.len(), 1, "only sibling intent 1 binds");
    assert_eq!(bound_a.calls[0].intent, IntentIndex(1));
    assert_eq!(bound_a.calls[0].index, 0, "indices stay contiguous");
    assert_eq!(bound_a.order, vec![BoundUnit::Call(0)]);
    assert!(
        bound_a.coverage.is_empty(),
        "blocked intent must emit zero coverage"
    );

    // Case B: Call 1 succeeds, Call 2 fails calldata (reverted quote) -> ZERO calls & ZERO order!
    let set_b = IntentSet {
        intents: vec![Intent {
            index: IntentIndex(0),
            kind: IntentKind::Transition(Box::new(inc_tr)),
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        }],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round_b = RoundPlan {
        order: vec![IntentIndex(0)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: Vec::new(),
    };
    let mut binder_b = CallBinder::new(&strategy, &obs, &set_b, &round_b, 1_750_000_600);
    while let Some(b) = binder_b.next_batch() {
        let answers = b
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: ReadOutcome::Reverted(Bytes::new()),
            })
            .collect();
        binder_b.ingest(answers).expect("ingest b");
    }
    let bound_b = binder_b.finish().expect("finish b");
    assert_eq!(bound_b.calls, Vec::new());
    assert_eq!(bound_b.order, Vec::new());
    assert_eq!(bound_b.blocked.len(), 1);
    assert_eq!(bound_b.blocked[0].0, IntentIndex(0));
    assert_eq!(bound_b.blocked[0].1, DiagCode::E6001);

    // Case C: Calls 1 & 2 succeed, trailing verify fails pin -> ZERO calls & ZERO order!
    let set_c = IntentSet {
        intents: vec![Intent {
            index: IntentIndex(0),
            kind: IntentKind::Transition(Box::new(dec_tr)),
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        }],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let mut binder_c = CallBinder::new(&strategy, &obs, &set_c, &round_b, 1_750_000_600);
    while let Some(b) = binder_c.next_batch() {
        let answers = b
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { address } if *address == impl_addr => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(impl_code))
                    }
                    ReadKind::Code { address } if *address == bad_target => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                    }
                    _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        binder_c.ingest(answers).expect("ingest c");
    }
    let bound_c = binder_c.finish().expect("finish c");
    assert_eq!(bound_c.calls, Vec::new());
    assert_eq!(bound_c.order, Vec::new());
    assert_eq!(bound_c.blocked.len(), 1);
    assert_eq!(bound_c.blocked[0].0, IntentIndex(0));
    assert_eq!(bound_c.blocked[0].1, DiagCode::E6101);
}

#[test]
fn static_provider_read_verifies_live_code_and_proxy_impl_before_attestation() {
    let strategy = compile_aave_example01();
    let addr = ResourceAddress::new("usdc_supply", None).expect("addr");
    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snap = StateSnapshot::default();
    let attacker_atoken = address!("0xdeAdBeef00000000000000000000000000000001");
    let tampered_impl_code: &[u8] = &[0x60, 0xee, 0x60, 0x00, 0xf3];

    // 1. Mutated EIP-1967 proxy implementation: proxy bytecode & slot look valid and pool
    //    returns an attacker aToken, BUT impl bytecode disagrees with manifest -> MUST fail
    //    attestation and NEVER treat pool return as PinnedRead or call attacker_atoken!
    let mut sess_bad_impl = ObservationSession::new(&strategy, &snap, &blocks).expect("session");
    let mut queried_attacker = false;
    while let Some(batch) = sess_bad_impl.next_batch() {
        let results = batch
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::EthCall { target, .. } | ReadKind::Code { address: target }
                        if *target == attacker_atoken =>
                    {
                        queried_attacker = true;
                        ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                    }
                    ReadKind::EthCall { target, calldata }
                        if *target == AAVE_POOL_BASE
                            && calldata.starts_with(&SEL_GET_RESERVE_DATA) =>
                    {
                        ReadOutcome::Returned(encode_aave_reserve_data(attacker_atoken))
                    }
                    ReadKind::Code { address } if *address == AAVE_POOL_IMPL_BASE => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(tampered_impl_code))
                    }
                    _ => answer_aave_read(
                        &c.kind,
                        U256::from(10_000_u64),
                        U256::ZERO,
                        CLEAN_RUNTIME_CODE,
                        U256::from(50_000_u64),
                        U256::ZERO,
                    ),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        sess_bad_impl.ingest(results).expect("ingest");
    }
    let parts_bad_impl = sess_bad_impl.finish().expect("finish");
    assert!(
        !queried_attacker,
        "mutated pool impl MUST fail attestation before reading attacker aToken"
    );
    assert!(
        !parts_bad_impl
            .code
            .contains_key(&(Chain::Base, AAVE_POOL_BASE)),
        "mutated pool impl MUST NOT populate Manifest pin in parts.code"
    );
    assert!(
        !parts_bad_impl
            .code
            .contains_key(&(Chain::Base, attacker_atoken)),
        "attacker aToken MUST NOT be attested"
    );
    let res_bad_impl = parts_bad_impl.resources.get(&addr).expect("res");
    assert_eq!(
        res_bad_impl.present,
        Observed::Unavailable(UnavailableReason::CodePin)
    );
    assert_eq!(
        res_bad_impl
            .attrs
            .get(&AttrName::new("amount").expect("attr")),
        Some(&Observed::Unavailable(UnavailableReason::CodePin))
    );

    // 2. Mutated proxy bytecode at AAVE_POOL_BASE -> fails immediately in Layer 1 without
    //    fetching impl code or attesting aToken.
    let mut sess_bad_proxy = ObservationSession::new(&strategy, &snap, &blocks).expect("session");
    let mut fetched_impl_code = false;
    while let Some(batch) = sess_bad_proxy.next_batch() {
        let results = batch
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { address } if *address == AAVE_POOL_BASE => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(tampered_impl_code))
                    }
                    ReadKind::Code { address } if *address == AAVE_POOL_IMPL_BASE => {
                        fetched_impl_code = true;
                        ReadOutcome::Returned(Bytes::copy_from_slice(AAVE_POOL_IMPL_CODE))
                    }
                    _ => answer_aave_read(
                        &c.kind,
                        U256::from(10_000_u64),
                        U256::ZERO,
                        CLEAN_RUNTIME_CODE,
                        U256::from(50_000_u64),
                        U256::ZERO,
                    ),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        sess_bad_proxy.ingest(results).expect("ingest");
    }
    let parts_bad_proxy = sess_bad_proxy.finish().expect("finish");
    assert!(
        !fetched_impl_code,
        "tampered proxy code fails immediately before fetching impl code"
    );
    assert!(
        !parts_bad_proxy
            .code
            .contains_key(&(Chain::Base, AAVE_POOL_BASE))
    );
    assert_eq!(
        parts_bad_proxy.resources.get(&addr).expect("res").present,
        Observed::Unavailable(UnavailableReason::CodePin)
    );

    // 3. Zero EIP-1967 implementation storage slot -> fails closed with Unavailable(CodePin).
    let mut sess_zero_slot = ObservationSession::new(&strategy, &snap, &blocks).expect("session");
    while let Some(batch) = sess_zero_slot.next_batch() {
        let results = batch
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Storage { address, slot }
                        if *address == AAVE_POOL_BASE && *slot == EIP1967_IMPLEMENTATION_SLOT =>
                    {
                        ReadOutcome::Returned(abi_word_u256(U256::ZERO))
                    }
                    _ => answer_aave_read(
                        &c.kind,
                        U256::from(10_000_u64),
                        U256::ZERO,
                        CLEAN_RUNTIME_CODE,
                        U256::from(50_000_u64),
                        U256::ZERO,
                    ),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        sess_zero_slot.ingest(results).expect("ingest");
    }
    let parts_zero_slot = sess_zero_slot.finish().expect("finish");
    assert!(
        !parts_zero_slot
            .code
            .contains_key(&(Chain::Base, AAVE_POOL_BASE))
    );
    assert_eq!(
        parts_zero_slot.resources.get(&addr).expect("res").present,
        Observed::Unavailable(UnavailableReason::CodePin)
    );

    // 4. Shipped real `protocols/aave_v3/provider.hcl` + real `contracts/manifest.toml` MUST
    //    fail closed when mock bytecode does not match the real Base manifest codehash!
    let shipped = compile_shipped_aave_example01();
    let mut sess_shipped = ObservationSession::new(&shipped, &snap, &blocks).expect("shipped");
    while let Some(batch) = sess_shipped.next_batch() {
        let results = batch
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: answer_aave_read(
                    &c.kind,
                    U256::from(10_000_u64),
                    U256::ZERO,
                    CLEAN_RUNTIME_CODE,
                    U256::from(50_000_u64),
                    U256::ZERO,
                ),
            })
            .collect();
        sess_shipped.ingest(results).expect("ingest");
    }
    let parts_shipped = sess_shipped.finish().expect("finish");
    assert_eq!(
        parts_shipped.resources.get(&addr).expect("res").present,
        Observed::Unavailable(UnavailableReason::CodePin)
    );
    assert!(
        !parts_shipped
            .code
            .contains_key(&(Chain::Base, AAVE_POOL_BASE))
    );

    // 5. Non-proxy static manifest contract (`ProxyKind::None`) with wrong live bytecode fails
    //    closed with Unavailable(CodePin).
    let static_addr = address!("0x6666666666666666666666666666666666666666");
    let expected_code = &[0x60, 0x09, 0x60, 0x00, 0xf3];
    let expected_hash = keccak256(expected_code);
    let static_reg = build_single_erc20_registry("static_erc20_base", static_addr, expected_code);
    let static_provider = format!(
        r#"
protocol "static_pin_proto" {{
  version = "2.0.0"
  chains  = ["base"]
}}
contract "tok" {{
  chain         = "base"
  address       = "{static_addr}"
  registry_ref  = "static_erc20_base"
  verified_hash = "{expected_hash}"
}}
resource "pos" {{
  identity = "derived"
  chains   = ["base"]
  schema {{
    amount = {{ type = "quantity", role = "target", unit = "shares", accrual = "none", tolerance_bps = 0, min_change = "0" }}
  }}
  observe {{
    read "bal" {{
      call = tok::balanceOf(self.account)
    }}
    present = read.bal > 0
    state {{
      amount = read.bal
    }}
  }}
  action "create" {{
    reversibility = reversible()
    call "noop" {{
      call = tok::balanceOf(self.account)
    }}
  }}
}}
"#
    );
    let sp_pin = sha_pin(&static_provider);
    let static_strat_src = format!(
        r#"
workspace "sp_ws" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
}}
module "sp" {{
  source  = "protocols/static_pin/provider.hcl"
  version = "2.0.0"
  sha256  = "{sp_pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["static_pin_proto"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}
position "p" {{
  type   = sp.pos
  chain  = "base"
  amount = 10
}}
"#
    );
    let mut mods = BTreeMap::new();
    mods.insert(
        "protocols/static_pin/provider.hcl".to_owned(),
        static_provider,
    );
    let static_strat = compile_v2_strategy(&static_strat_src, mods, &static_reg);
    let mut sess_static = ObservationSession::new(&static_strat, &snap, &blocks).expect("sess");
    while let Some(b) = sess_static.next_batch() {
        let res = b
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { address } if *address == static_addr => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(tampered_impl_code))
                    }
                    _ => ReadOutcome::Returned(abi_word_u256(U256::from(100_u64))),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        sess_static.ingest(res).expect("ingest");
    }
    let parts_static = sess_static.finish().expect("finish");
    let p_addr = ResourceAddress::new("p", None).expect("p");
    assert_eq!(
        parts_static.resources.get(&p_addr).expect("p").present,
        Observed::Unavailable(UnavailableReason::CodePin)
    );
    assert!(!parts_static.code.contains_key(&(Chain::Base, static_addr)));
}

#[test]
fn weaker_observed_pin_never_satisfies_stronger_quote_or_write_pin() {
    let impl_addr = address!("0x6666666666666666666666666666666666666666");
    let target_addr = address!("0x7777777777777777777777777777777777777777");
    let impl_code = &[0x60, 0x07, 0x60, 0x00, 0xf3];
    let impl_hash = keccak256(impl_code);
    let reg = build_single_erc20_registry("w5_pin_impl", impl_addr, impl_code);

    // Provider observes `self.target` ONLY under `pin = observed()`, then:
    // - `action "create"` quotes AND writes `self.target` under `pin = clone_of(contract.impl_c)`
    // - `action "increase"` has NO quote, only a write `call` requiring `pin = clone_of(contract.impl_c)`
    // - `action "decrease"` has NO quote, only a write `call` requiring `pin = manifest(contract.impl_c)`
    let provider_src = format!(
        r#"
protocol "w5_pin_upgrade" {{
  version = "2.0.0"
  chains  = ["base"]
}}

contract "impl_c" {{
  chain         = "base"
  address       = "{impl_addr}"
  registry_ref  = "w5_pin_impl"
  verified_hash = "{impl_hash}"
}}

interface "erc20" {{
  abi = "standards/ERC20"
}}

resource "pos" {{
  identity = "derived"
  chains   = ["base"]
  schema {{
    target = {{ type = "address", role = "identity" }}
    amount = {{ type = "quantity", role = "target", unit = "shares", accrual = "none", tolerance_bps = 0, min_change = "0" }}
  }}
  observe {{
    read "bal" {{
      target = self.target
      pin    = observed()
      call   = erc20::balanceOf(self.account)
    }}
    present = read.bal > 0
    state {{
      amount = read.bal
    }}
  }}
  action "create" {{
    quote "q" {{
      target = self.target
      pin    = clone_of(contract.impl_c)
      call   = erc20::balanceOf(self.account)
    }}
    reversibility = reversible()
    call "exec" {{
      target = self.target
      pin    = clone_of(contract.impl_c)
      call   = erc20::transfer(self.account, quote.q)
    }}
  }}
  action "increase" {{
    reversibility = reversible()
    call "exec" {{
      target = self.target
      pin    = clone_of(contract.impl_c)
      call   = erc20::transfer(self.account, plan.amount)
    }}
  }}
  action "decrease" {{
    reversibility = reversible()
    call "exec" {{
      target = self.target
      pin    = manifest(contract.impl_c)
      call   = erc20::transfer(self.account, plan.amount)
    }}
  }}
}}
"#
    );
    let pin = sha_pin(&provider_src);
    let strategy_src = format!(
        r#"
workspace "w5_pin_ws" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
}}
module "w5p" {{
  source  = "protocols/w5_pin/provider.hcl"
  version = "2.0.0"
  sha256  = "{pin}"
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
  symbol   = "USDC"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["w5_pin_upgrade"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}
position "p" {{
  type   = w5p.pos
  chain  = "base"
  target = "{target_addr}"
  amount = 100
}}
"#
    );
    let mut modules = BTreeMap::new();
    modules.insert(
        "protocols/w5_pin/provider.hcl".to_owned(),
        provider_src.clone(),
    );
    let strategy = compile_v2_strategy(&strategy_src, modules, &reg);
    let addr = ResourceAddress::new("p", None).expect("addr");
    let blocks = BTreeMap::from([(Chain::Base, base_block())]);
    let snap = StateSnapshot::default();

    // Observe `target_addr` under `observed()` with non-clone CLEAN_RUNTIME_CODE -> obs.code
    // records `CodeIdentity::Observed(keccak256(CLEAN_RUNTIME_CODE))`.
    let mut obs_sess = ObservationSession::new(&strategy, &snap, &blocks).expect("obs");
    while let Some(b) = obs_sess.next_batch() {
        let res = b
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { .. } => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                    }
                    _ => ReadOutcome::Returned(abi_word_u256(U256::from(50_u64))),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        obs_sess.ingest(res).expect("ingest");
    }
    let parts = obs_sess.finish().expect("finish");
    assert_eq!(
        parts.code.get(&(Chain::Base, target_addr)),
        Some(&CodeIdentity::Observed(keccak256(CLEAN_RUNTIME_CODE)))
    );
    let obs_non_clone = parts_to_observed_state(parts, base_block());

    // 1. Quote requiring `clone_of` in TransitionResolver MUST NOT reuse `Observed`!
    let req_create = TransitionRequest {
        resource: addr.clone(),
        transition: TransitionKey::Create,
        reason: ChangeReason::Create,
        quantity: RequestQuantity::Delta(U256::from(25_u64)),
    };
    let mut resolver =
        TransitionResolver::new(&strategy, &obs_non_clone, vec![req_create], 1_750_000_600);
    let q_batch = resolver
        .next_batch()
        .expect("quote batch must run clone_of verification");
    assert!(
        q_batch.calls.iter().any(|c| c.kind
            == ReadKind::Code {
                address: target_addr
            }),
        "TransitionResolver must re-verify target code for stronger clone_of pin"
    );
    assert!(
        q_batch
            .calls
            .iter()
            .any(|c| c.kind == ReadKind::Code { address: impl_addr }),
        "TransitionResolver must verify impl code for clone_of pin"
    );
    let q_res = q_batch
        .calls
        .iter()
        .map(|c| {
            let outcome = match &c.kind {
                ReadKind::Code { address } if *address == target_addr => {
                    ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                }
                ReadKind::Code { address } if *address == impl_addr => {
                    ReadOutcome::Returned(Bytes::copy_from_slice(impl_code))
                }
                _ => ReadOutcome::Returned(abi_word_u256(U256::from(25_u64))),
            };
            ReadResult { id: c.id, outcome }
        })
        .collect();
    resolver.ingest(q_res).expect("ingest");
    let tr_create = resolver
        .finish()
        .pop()
        .expect("one")
        .expect("create resolved");

    // 2. Quote requiring `clone_of` in CallBinder MUST NOT reuse `Observed` -> fails with E6101!
    let set_create = IntentSet {
        intents: vec![Intent {
            index: IntentIndex(0),
            kind: IntentKind::Transition(Box::new(tr_create)),
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        }],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round_0 = RoundPlan {
        order: vec![IntentIndex(0)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: Vec::new(),
    };
    let mut binder_q = CallBinder::new(
        &strategy,
        &obs_non_clone,
        &set_create,
        &round_0,
        1_750_000_600,
    );
    let mut binder_q_checked_code = false;
    while let Some(b) = binder_q.next_batch() {
        if b.calls.iter().any(|c| {
            c.kind
                == ReadKind::Code {
                    address: target_addr,
                }
        }) {
            binder_q_checked_code = true;
        }
        let res = b
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { address } if *address == target_addr => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                    }
                    ReadKind::Code { address } if *address == impl_addr => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(impl_code))
                    }
                    _ => ReadOutcome::Returned(abi_word_u256(U256::from(25_u64))),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        binder_q.ingest(res).expect("ingest");
    }
    assert!(
        binder_q_checked_code,
        "CallBinder quote must re-verify target code for clone_of instead of reusing Observed"
    );
    let bound_q = binder_q.finish().expect("finish");
    assert_eq!(bound_q.calls, Vec::new());
    assert_eq!(bound_q.blocked.len(), 1);
    assert_eq!(bound_q.blocked[0].1, DiagCode::E6101);

    // 3. Write-only action (`increase`, NO quotes!) requiring `clone_of` MUST NOT reuse
    //    `Observed` -> fails with E6101 on non-clone bytecode!
    let req_inc = TransitionRequest {
        resource: addr.clone(),
        transition: TransitionKey::Increase,
        reason: ChangeReason::Drift {
            attr: AttrName::new("amount").expect("attr"),
        },
        quantity: RequestQuantity::Delta(U256::from(25_u64)),
    };
    let mut inc_res =
        TransitionResolver::new(&strategy, &obs_non_clone, vec![req_inc], 1_750_000_600);
    assert!(inc_res.next_batch().is_none());
    let tr_inc = inc_res.finish().pop().expect("one").expect("ok");
    let set_inc = IntentSet {
        intents: vec![Intent {
            index: IntentIndex(0),
            kind: IntentKind::Transition(Box::new(tr_inc)),
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        }],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let mut binder_w_bad =
        CallBinder::new(&strategy, &obs_non_clone, &set_inc, &round_0, 1_750_000_600);
    let w_batch = binder_w_bad
        .next_batch()
        .expect("write requiring clone_of after observed() must emit verification batch");
    assert!(w_batch.calls.iter().any(|c| c.kind
        == ReadKind::Code {
            address: target_addr
        }));
    let w_res = w_batch
        .calls
        .iter()
        .map(|c| {
            let outcome = match &c.kind {
                ReadKind::Code { address } if *address == target_addr => {
                    ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                }
                ReadKind::Code { address } if *address == impl_addr => {
                    ReadOutcome::Returned(Bytes::copy_from_slice(impl_code))
                }
                _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
            };
            ReadResult { id: c.id, outcome }
        })
        .collect();
    binder_w_bad.ingest(w_res).expect("ingest");
    assert!(binder_w_bad.next_batch().is_none());
    let bound_w_bad = binder_w_bad.finish().expect("finish");
    assert_eq!(bound_w_bad.calls, Vec::new());
    assert_eq!(bound_w_bad.order, Vec::new());
    assert_eq!(bound_w_bad.blocked.len(), 1);
    assert_eq!(bound_w_bad.blocked[0].1, DiagCode::E6101);

    // 4. Positive control: target previously verified only under `observed()` SUCCEEDS when
    //    live bytecode genuinely IS a valid EIP-1167 clone of `impl_c`!
    let valid_clone_bytes = eip1167_clone_bytecode(impl_addr);
    let mut obs_sess_clone = ObservationSession::new(&strategy, &snap, &blocks).expect("obs");
    while let Some(b) = obs_sess_clone.next_batch() {
        let res = b
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { .. } => ReadOutcome::Returned(valid_clone_bytes.clone()),
                    _ => ReadOutcome::Returned(abi_word_u256(U256::from(50_u64))),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        obs_sess_clone.ingest(res).expect("ingest");
    }
    let parts_clone = obs_sess_clone.finish().expect("finish");
    assert_eq!(
        parts_clone.code.get(&(Chain::Base, target_addr)),
        Some(&CodeIdentity::Observed(keccak256(&valid_clone_bytes)))
    );
    let obs_clone_observed_only = parts_to_observed_state(parts_clone, base_block());

    let mut binder_w_ok = CallBinder::new(
        &strategy,
        &obs_clone_observed_only,
        &set_inc,
        &round_0,
        1_750_000_600,
    );
    while let Some(b) = binder_w_ok.next_batch() {
        let res = b
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { address } if *address == target_addr => {
                        ReadOutcome::Returned(valid_clone_bytes.clone())
                    }
                    ReadKind::Code { address } if *address == impl_addr => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(impl_code))
                    }
                    _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        binder_w_ok.ingest(res).expect("ingest");
    }
    let bound_w_ok = binder_w_ok.finish().expect("finish ok");
    assert_eq!(bound_w_ok.blocked, Vec::new());
    assert_eq!(bound_w_ok.calls.len(), 1);
    assert_eq!(
        bound_w_ok.calls[0].pins,
        vec![
            (
                target_addr,
                CodeIdentity::Clone {
                    implementation: impl_addr
                }
            ),
            (
                impl_addr,
                CodeIdentity::Manifest {
                    id: "w5_pin_impl".to_owned(),
                    codehash: impl_hash,
                    proxy: None,
                }
            ),
        ]
    );

    // 5. Write requiring `manifest(contract.impl_c)` after `observed()` on mismatched target
    //    address (`target_addr != impl_addr`) MUST also fail closed with E6101!
    let req_dec = TransitionRequest {
        resource: addr,
        transition: TransitionKey::Decrease,
        reason: ChangeReason::Drift {
            attr: AttrName::new("amount").expect("attr"),
        },
        quantity: RequestQuantity::Delta(U256::from(10_u64)),
    };
    let mut dec_res =
        TransitionResolver::new(&strategy, &obs_non_clone, vec![req_dec], 1_750_000_600);
    assert!(dec_res.next_batch().is_none());
    let tr_dec = dec_res.finish().pop().expect("one").expect("ok");
    let set_dec = IntentSet {
        intents: vec![Intent {
            index: IntentIndex(0),
            kind: IntentKind::Transition(Box::new(tr_dec)),
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        }],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let mut binder_m =
        CallBinder::new(&strategy, &obs_non_clone, &set_dec, &round_0, 1_750_000_600);
    assert!(
        binder_m.next_batch().is_none(),
        "manifest pin on wrong address fails immediately without extra RPC"
    );
    let bound_m = binder_m.finish().expect("finish m");
    assert_eq!(bound_m.calls, Vec::new());
    assert_eq!(bound_m.blocked.len(), 1);
    assert_eq!(bound_m.blocked[0].1, DiagCode::E6101);

    // 6. Same-address observed() -> manifest(contract.impl_c): when `obs.code[impl_addr]` only
    //    holds `CodeIdentity::Observed(...)` and live bytecode disagrees with manifest hash,
    //    `CallBinder` MUST re-verify and fail closed with E6101!
    let same_addr_strat_src = strategy_src.replace(
        &format!("target = \"{target_addr}\""),
        &format!("target = \"{impl_addr}\""),
    );
    let mut mods_same = BTreeMap::new();
    mods_same.insert("protocols/w5_pin/provider.hcl".to_owned(), provider_src);
    let strat_same = compile_v2_strategy(&same_addr_strat_src, mods_same, &reg);
    let mut obs_same_sess = ObservationSession::new(&strat_same, &snap, &blocks).expect("obs same");
    while let Some(b) = obs_same_sess.next_batch() {
        let answers = b
            .calls
            .iter()
            .map(|c| {
                let outcome = match &c.kind {
                    ReadKind::Code { .. } => {
                        ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE))
                    }
                    _ => ReadOutcome::Returned(abi_word_u256(U256::from(50_u64))),
                };
                ReadResult { id: c.id, outcome }
            })
            .collect();
        obs_same_sess.ingest(answers).expect("ingest same");
    }
    let obs_same = parts_to_observed_state(obs_same_sess.finish().expect("finish"), base_block());
    assert_eq!(
        obs_same.chains[&Chain::Base].code.get(&impl_addr),
        Some(&CodeIdentity::Observed(keccak256(CLEAN_RUNTIME_CODE)))
    );
    let req_dec_same = TransitionRequest {
        resource: ResourceAddress::new("p", None).expect("addr"),
        transition: TransitionKey::Decrease,
        reason: ChangeReason::Drift {
            attr: AttrName::new("amount").expect("attr"),
        },
        quantity: RequestQuantity::Delta(U256::from(10_u64)),
    };
    let mut dec_same_res =
        TransitionResolver::new(&strat_same, &obs_same, vec![req_dec_same], 1_750_000_600);
    assert!(dec_same_res.next_batch().is_none());
    let tr_dec_same = dec_same_res.finish().pop().expect("one").expect("ok");
    let set_dec_same = IntentSet {
        intents: vec![Intent {
            index: IntentIndex(0),
            kind: IntentKind::Transition(Box::new(tr_dec_same)),
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        }],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let mut binder_same_bad = CallBinder::new(
        &strat_same,
        &obs_same,
        &set_dec_same,
        &round_0,
        1_750_000_600,
    );
    let batch_same = binder_same_bad
        .next_batch()
        .expect("manifest pin must not reuse Observed on the same address");
    assert!(
        batch_same
            .calls
            .iter()
            .any(|c| c.kind == ReadKind::Code { address: impl_addr })
    );
    let answers_same: Vec<ReadResult> = batch_same
        .calls
        .iter()
        .map(|c| ReadResult {
            id: c.id,
            outcome: ReadOutcome::Returned(Bytes::copy_from_slice(CLEAN_RUNTIME_CODE)),
        })
        .collect();
    binder_same_bad.ingest(answers_same).expect("ingest");
    let bound_same_bad = binder_same_bad.finish().expect("finish");
    assert_eq!(bound_same_bad.calls, Vec::new());
    assert_eq!(bound_same_bad.blocked.len(), 1);
    assert_eq!(bound_same_bad.blocked[0].1, DiagCode::E6101);
}

fn build_beacon_registry_and_strategy(
    proxy_addr: Address,
    proxy_code: &[u8],
    pinned_beacon: Option<(Address, B256)>,
    impl_addr: Address,
    impl_code: &[u8],
) -> CompiledStrategy {
    let root = repo_root();
    let tmp = tempfile::tempdir().expect("tempdir");
    let abis_dir = tmp.path().join("abis/standards");
    std::fs::create_dir_all(&abis_dir).expect("mkdir abis");
    let erc20_src = std::fs::read(root.join("contracts/abis/standards/ERC20.json")).expect("erc20");
    std::fs::write(abis_dir.join("ERC20.json"), &erc20_src).expect("write erc20");
    let erc20_sha = hex::encode(Sha256::digest(&erc20_src));
    let erc20_entries = serde_json::from_slice::<Vec<serde_json::Value>>(&erc20_src)
        .expect("json")
        .len();

    let proxy_hash = keccak256(proxy_code);
    let impl_hash = keccak256(impl_code);
    let beacon_lines = match pinned_beacon {
        Some((addr, hash)) => format!(
            "beacon_address = \"{}\"\nbeacon_codehash = \"{hash}\"\n",
            addr.to_checksum(None)
        ),
        None => String::new(),
    };
    let manifest = format!(
        r#"schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"

[verified_blocks]
"8453" = 64184800

[[standards]]
id = "erc20"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{erc20_sha}"
abi_entries = {erc20_entries}

[[contracts]]
id = "w6_beacon_proxy_base"
protocol = "test"
version = "1.0.0"
tier = 1
archetype = "LendingPool"
chain_id = 8453
chain_name = "base"
address = "{proxy_addr}"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{erc20_sha}"
abi_entries = {erc20_entries}
abi_source = "test-fixture"
codehash = "{proxy_hash}"
proxy_kind = "Eip1967Beacon"
{beacon_lines}implementation = "{impl_addr}"
implementation_codehash = "{impl_hash}"
verified_at_block = 64184800
verified_rpc = "http://127.0.0.1:8545"
source_repo = "test/beacon"
"#
    );
    std::fs::write(tmp.path().join("manifest.toml"), manifest).expect("write manifest");
    let reg = ContractRegistry::load_from_dir(tmp.path()).expect("load beacon registry");

    let provider_src = format!(
        r#"protocol "w6_beacon" {{
  version = "1.0.0"
  chains  = ["base"]
}}
contract "vault" {{
  chain         = "base"
  address       = "{proxy_addr}"
  registry_ref  = "w6_beacon_proxy_base"
  verified_hash = "{proxy_hash}"
}}
resource "pos" {{
  identity = "derived"
  chains   = ["base"]
  schema {{
    amount = {{ type = "quantity", role = "target", unit = "shares" }}
  }}
  observe {{
    read "bal" {{
      call = vault::balanceOf(self.account)
    }}
    present = read.bal > 0
    state {{ amount = read.bal }}
  }}
  action "increase" {{
    reversibility = reversible()
    quote "preview" {{
      call = vault::balanceOf(self.account)
    }}
    call "touch" {{
      call = vault::transfer(self.account, plan.amount)
    }}
  }}
}}
"#
    );
    let provider_pin = sha_pin(&provider_src);
    let strategy_src = format!(
        r#"workspace "w6_beacon_ws" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}}
account "holder" {{
  kind    = "eoa"
  address = "{HOLDER}"
  chains  = ["base"]
}}
asset "usdc" {{
  chain    = "base"
  address  = "{USDC_BASE}"
  decimals = 6
}}
module "b" {{
  source  = "protocols/w6_beacon/provider.hcl"
  version = "1.0.0"
  sha256  = "{provider_pin}"
}}
risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["w6_beacon"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}}
position "p" {{
  type   = b.pos
  chain  = "base"
  amount = 100
}}
"#
    );
    let mut modules = BTreeMap::new();
    modules.insert("protocols/w6_beacon/provider.hcl".to_owned(), provider_src);
    compile_v2_strategy(&strategy_src, modules, &reg)
}

#[test]
fn p0_2_beacon_proxy_pin_rejects_rogue_tampered_and_unpinned_beacons() {
    let proxy_addr = address!("0x7111111111111111111111111111111111111111");
    let pinned_beacon_addr = address!("0x7222222222222222222222222222222222222222");
    let rogue_beacon_addr = address!("0x7333333333333333333333333333333333333333");
    let impl_addr = address!("0x7444444444444444444444444444444444444444");

    let proxy_code: &[u8] = &[0x60, 0x01, 0x60, 0x00, 0xf3];
    let pinned_beacon_code: &[u8] = &[0x60, 0x02, 0x60, 0x00, 0xf3];
    let tampered_beacon_code: &[u8] = &[0x60, 0x09, 0x60, 0x00, 0xf3];
    let impl_code: &[u8] = &[0x60, 0x03, 0x60, 0x00, 0xf3];
    let pinned_beacon_hash = keccak256(pinned_beacon_code);
    let impl_hash = keccak256(impl_code);

    let drive = |strategy: &CompiledStrategy,
                 slot_beacon: Address,
                 beacon_code_reply: &[u8]|
     -> ObservationParts {
        let records = StateSnapshot::default();
        let blocks = BTreeMap::from([(Chain::Base, base_block())]);
        let mut session = ObservationSession::new(strategy, &records, &blocks).expect("session");
        while let Some(batch) = session.next_batch() {
            let results: Vec<ReadResult> = batch
                .calls
                .iter()
                .map(|c| {
                    let outcome = match &c.kind {
                        ReadKind::Code { address } if *address == proxy_addr => {
                            ReadOutcome::Returned(Bytes::copy_from_slice(proxy_code))
                        }
                        ReadKind::Storage { address, slot }
                            if *address == proxy_addr && *slot == EIP1967_BEACON_SLOT =>
                        {
                            ReadOutcome::Returned(abi_word_addr(slot_beacon))
                        }
                        ReadKind::Code { address } if *address == slot_beacon => {
                            ReadOutcome::Returned(Bytes::copy_from_slice(beacon_code_reply))
                        }
                        ReadKind::EthCall { target, calldata }
                            if *target == slot_beacon
                                && calldata.as_ref() == IMPLEMENTATION_SELECTOR =>
                        {
                            // Even a rogue/tampered beacon returns the valid pinned implementation!
                            ReadOutcome::Returned(abi_word_addr(impl_addr))
                        }
                        ReadKind::Code { address } if *address == impl_addr => {
                            ReadOutcome::Returned(Bytes::copy_from_slice(impl_code))
                        }
                        ReadKind::EthCall { target, calldata }
                            if *target == proxy_addr && calldata.starts_with(&SEL_BALANCE_OF) =>
                        {
                            ReadOutcome::Returned(abi_word_u256(U256::from(50_u64)))
                        }
                        ReadKind::NativeBalance { .. } => {
                            ReadOutcome::Returned(abi_word_u256(U256::from(1_000_u64)))
                        }
                        ReadKind::EthCall { target, calldata }
                            if *target == USDC_BASE && calldata.starts_with(&SEL_BALANCE_OF) =>
                        {
                            ReadOutcome::Returned(abi_word_u256(U256::from(1_000_u64)))
                        }
                        _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
                    };
                    ReadResult { id: c.id, outcome }
                })
                .collect();
            session.ingest(results).expect("ingest");
        }
        session.finish().expect("finish")
    };

    let strategy_pinned = build_beacon_registry_and_strategy(
        proxy_addr,
        proxy_code,
        Some((pinned_beacon_addr, pinned_beacon_hash)),
        impl_addr,
        impl_code,
    );
    let addr = ResourceAddress::new("p", None).expect("addr");

    // 1. Happy path: pinned beacon address & codehash + pinned impl -> succeeds & records full Beacon evidence!
    let ok_parts = drive(&strategy_pinned, pinned_beacon_addr, pinned_beacon_code);
    assert_eq!(ok_parts.resources[&addr].present, Observed::Known(true));
    assert_eq!(
        ok_parts.code.get(&(Chain::Base, proxy_addr)),
        Some(&CodeIdentity::Manifest {
            id: "w6_beacon_proxy_base".to_owned(),
            codehash: keccak256(proxy_code),
            proxy: Some(Box::new(ManifestProxyEvidence::Beacon {
                beacon: pinned_beacon_addr,
                beacon_codehash: pinned_beacon_hash,
                implementation: impl_addr,
                implementation_codehash: impl_hash,
            })),
        })
    );

    // 2. Rogue beacon address (different address returning valid pinned impl) -> MUST fail closed with CodePin!
    let rogue_parts = drive(&strategy_pinned, rogue_beacon_addr, pinned_beacon_code);
    assert_eq!(
        rogue_parts.resources[&addr].present,
        Observed::Unavailable(UnavailableReason::CodePin),
        "rogue beacon address returning valid implementation must fail closed with CodePin"
    );
    assert!(
        !rogue_parts.code.contains_key(&(Chain::Base, proxy_addr)),
        "rogue beacon must never record a verified CodeIdentity"
    );

    // 3. Tampered beacon bytecode at pinned address (still returning valid impl) -> MUST fail closed with CodePin!
    let tampered_parts = drive(&strategy_pinned, pinned_beacon_addr, tampered_beacon_code);
    assert_eq!(
        tampered_parts.resources[&addr].present,
        Observed::Unavailable(UnavailableReason::CodePin),
        "tampered beacon codehash must fail closed with CodePin"
    );

    // 4. Unpinned beacon manifest entry (beacon_address/beacon_codehash omitted) -> MUST fail closed with CodePin!
    let strategy_unpinned =
        build_beacon_registry_and_strategy(proxy_addr, proxy_code, None, impl_addr, impl_code);
    let unpinned_parts = drive(&strategy_unpinned, pinned_beacon_addr, pinned_beacon_code);
    assert_eq!(
        unpinned_parts.resources[&addr].present,
        Observed::Unavailable(UnavailableReason::CodePin),
        "Eip1967Beacon manifest entry without beacon pins must fail closed with CodePin"
    );
}

#[test]
fn p0_3_deserialized_legacy_manifest_identity_lacking_proxy_evidence_fails_closed() {
    // Part 1: EIP-1967 proxy (`aave_v3_pool_base`)
    let strategy = compile_aave_example01();
    let (fresh_parts, _) =
        drive_aave_observe(&strategy, U256::ZERO, U256::ZERO, CLEAN_RUNTIME_CODE);
    let fresh_obs = parts_to_observed_state(fresh_parts, base_block());

    // Fresh observation records full SingleImpl proxy verification evidence.
    assert_eq!(
        fresh_obs.chains[&Chain::Base].code.get(&AAVE_POOL_BASE),
        Some(&CodeIdentity::Manifest {
            id: "aave_v3_pool_base".to_owned(),
            codehash: keccak256(AAVE_POOL_PROXY_CODE),
            proxy: Some(Box::new(ManifestProxyEvidence::SingleImpl {
                implementation: AAVE_POOL_IMPL_BASE,
                implementation_codehash: keccak256(AAVE_POOL_IMPL_CODE),
            })),
        })
    );

    // Simulate deserializing a legacy serialized ObservedState whose `Manifest` entry lacks `proxy`.
    let mut legacy_json: serde_json::Value =
        serde_json::to_value(&fresh_obs).expect("serialize obs");
    let chains_arr = legacy_json["chains"]
        .as_array_mut()
        .expect("chains pairs array");
    for pair in chains_arr {
        let code_pairs = pair[1]["code"].as_array_mut().expect("code pairs array");
        for entry in code_pairs {
            if let Some(manifest_obj) = entry[1].get_mut("manifest").and_then(|v| v.as_object_mut())
            {
                manifest_obj.remove("proxy");
            }
        }
    }
    let legacy_obs: ObservedState =
        serde_json::from_value(legacy_json).expect("deserialize legacy obs");
    assert!(
        matches!(
            legacy_obs.chains[&Chain::Base].code.get(&AAVE_POOL_BASE),
            Some(CodeIdentity::Manifest { proxy: None, .. })
        ),
        "legacy deserialized Manifest entry must have proxy: None"
    );

    let addr = ResourceAddress::new("usdc_supply", None).expect("addr");
    let req = TransitionRequest {
        resource: addr,
        transition: TransitionKey::Create,
        reason: ChangeReason::Create,
        quantity: RequestQuantity::Delta(U256::from(5_000_000_000_u64)),
    };
    let mut resolver = TransitionResolver::new(&strategy, &legacy_obs, vec![req], 1_750_000_600);
    assert!(resolver.next_batch().is_none());
    let tr = resolver.finish().pop().expect("one").expect("resolved");
    let set = IntentSet {
        intents: vec![Intent {
            index: IntentIndex(0),
            kind: IntentKind::Transition(Box::new(tr)),
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        }],
        buckets: Vec::new(),
        spend_ceilings: BTreeMap::new(),
    };
    let round = RoundPlan {
        order: vec![IntentIndex(0)],
        bucket_amounts: BTreeMap::new(),
        coupled_increase: BTreeMap::new(),
        swap_groups: Vec::new(),
    };

    // CallBinder MUST reject the legacy `proxy: None` entry and demand live proxy verification!
    let mut binder_tampered = CallBinder::new(&strategy, &legacy_obs, &set, &round, 1_750_000_600);
    let batch1 = binder_tampered
        .next_batch()
        .expect("legacy Manifest without proxy evidence must trigger live proxy verification");
    assert!(batch1.calls.iter().any(|c| {
        c.kind
            == ReadKind::Storage {
                address: AAVE_POOL_BASE,
                slot: EIP1967_IMPLEMENTATION_SLOT,
            }
    }));
    // Answer round 1 with valid proxy code + impl slot, then round 2 with tampered impl code.
    let ans1: Vec<ReadResult> = batch1
        .calls
        .iter()
        .map(|c| ReadResult {
            id: c.id,
            outcome: answer_aave_read(
                &c.kind,
                U256::ZERO,
                U256::ZERO,
                CLEAN_RUNTIME_CODE,
                U256::ZERO,
                U256::ZERO,
            ),
        })
        .collect();
    binder_tampered.ingest(ans1).expect("ingest r1");
    let batch2 = binder_tampered
        .next_batch()
        .expect("round 2 must request implementation bytecode");
    let ans2: Vec<ReadResult> = batch2
        .calls
        .iter()
        .map(|c| ReadResult {
            id: c.id,
            outcome: ReadOutcome::Returned(Bytes::copy_from_slice(&[0x60, 0xee, 0x60, 0x00, 0xf3])),
        })
        .collect();
    binder_tampered.ingest(ans2).expect("ingest r2");
    assert!(binder_tampered.next_batch().is_none());
    let bound_tampered = binder_tampered.finish().expect("finish");
    assert_eq!(bound_tampered.calls, Vec::new());
    assert_eq!(bound_tampered.blocked.len(), 1);
    assert_eq!(bound_tampered.blocked[0].1, DiagCode::E6101);

    // Part 2: EIP-1967 Beacon proxy (`TransitionResolver` quote + `CallBinder` write)
    let proxy_addr = address!("0x8111111111111111111111111111111111111111");
    let beacon_addr = address!("0x8222222222222222222222222222222222222222");
    let impl_addr = address!("0x8333333333333333333333333333333333333333");
    let proxy_code: &[u8] = &[0x60, 0x11, 0x60, 0x00, 0xf3];
    let beacon_code: &[u8] = &[0x60, 0x22, 0x60, 0x00, 0xf3];
    let impl_code: &[u8] = &[0x60, 0x33, 0x60, 0x00, 0xf3];
    let beacon_strategy = build_beacon_registry_and_strategy(
        proxy_addr,
        proxy_code,
        Some((beacon_addr, keccak256(beacon_code))),
        impl_addr,
        impl_code,
    );
    let pos_addr = ResourceAddress::new("p", None).expect("addr");
    let legacy_beacon_obs = ObservedState {
        chains: BTreeMap::from([(
            Chain::Base,
            ChainObservation {
                block: base_block(),
                base_fee_per_gas: 1_000_000,
                priority_fee_per_gas: 1_000,
                accounts: BTreeMap::new(),
                balances: BTreeMap::new(),
                allowances: BTreeMap::new(),
                nft_approvals: BTreeMap::new(),
                resources: BTreeMap::from([(
                    pos_addr.clone(),
                    hpm_execution_ir::model::ResourceObservation {
                        present: Observed::Known(true),
                        attrs: BTreeMap::new(),
                        absorbs: None,
                        origin_assets: BTreeMap::new(),
                        discovered: None,
                        valuation: Vec::new(),
                        estimates: Vec::new(),
                        reads: hpm_execution_ir::model::ReadValues::default(),
                    },
                )]),
                prices: BTreeMap::new(),
                code: BTreeMap::from([(
                    proxy_addr,
                    CodeIdentity::Manifest {
                        id: "w6_beacon_proxy_base".to_owned(),
                        codehash: keccak256(proxy_code),
                        proxy: None, // Legacy deserialized entry lacking Beacon evidence!
                    },
                )]),
                nft_custody: BTreeMap::new(),
                outflows: BTreeMap::new(),
                chain_rules: ChainRulesProbe::default(),
            },
        )]),
    };
    let inc_req = TransitionRequest {
        resource: pos_addr,
        transition: TransitionKey::Increase,
        reason: ChangeReason::Drift {
            attr: AttrName::new("amount").expect("attr"),
        },
        quantity: RequestQuantity::Delta(U256::from(10_u64)),
    };
    // TransitionResolver quote MUST NOT accept legacy `proxy: None` for a Beacon contract!
    let mut b_res = TransitionResolver::new(
        &beacon_strategy,
        &legacy_beacon_obs,
        vec![inc_req],
        1_750_000_600,
    );
    let q_batch = b_res
        .next_batch()
        .expect("quote on legacy beacon Manifest must demand fresh beacon verification");
    assert!(
        q_batch.calls.iter().any(|c| {
            c.kind
                == ReadKind::Storage {
                    address: proxy_addr,
                    slot: EIP1967_BEACON_SLOT,
                }
        }),
        "TransitionResolver must request live EIP1967_BEACON_SLOT read when cached Manifest lacks Beacon evidence"
    );
}
