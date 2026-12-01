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
    IntentKind, IntentSet, IntentStatus, Management, Observed, ObservedAttr, ObservedState,
    ReadCallId, ReadKind, ReadOutcome, ReadResult, RequestQuantity, Reversibility, RoundPlan,
    StateSnapshot, SwapGroup, TransitionKey, TransitionRequest,
};
use hpm_hcl::abi_shape::encode_call;
use hpm_hcl::{
    BindError, BoundUnit, CallBinder, CompileMode, CompileOptions, CompiledFile, CompiledStrategy,
    ImportVerdict, ModuleResolutionPolicy, ObservationParts, ObservationSession, ObserveError,
    ResolveError, TransitionResolver, compile_any, evaluate_import,
};
use hpm_registry::ContractRegistry;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
const USDC_BASE: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const AAVE_POOL_BASE: Address = address!("0xA238Dd80C259a72e81d7e4664a9801593F98d1c5");
const A_USDC_BASE: Address = address!("0x4e65fE4DbA92790696d040ac24Aa414708F5c0AB");
const VAULT_ADDR: Address = address!("0x2222222222222222222222222222222222222222");
const NFT_COLLECTION: Address = address!("0x3333333333333333333333333333333333333333");
const OPERATOR_A: Address = address!("0x4444444444444444444444444444444444444444");
const OPERATOR_B: Address = address!("0x5555555555555555555555555555555555555555");
const CLEAN_RUNTIME_CODE: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xf3];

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
        ContractRegistry::load_from_dir(&repo_root().join("contracts"))
            .expect("canonical contracts registry")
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

fn compile_aave_example01() -> CompiledStrategy {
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
    // Layer 1 (reserve + account) -> Layer 2 (a_balance + Code(aToken)) -> Layer 3 (balances + allowances)
    assert_eq!(batch_count, 3);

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
    // Only 2 unique calls (getReserveData + getUserAccountData), NOT 4!
    assert_eq!(batch1.calls.len(), 2);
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

    // Swap groups return E1212.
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
    let err = swap_binder.finish().expect_err("swap groups reserved");
    assert_eq!(err, BindError::SwapGroupsReserved);
    assert_eq!(err.diag_code(), DiagCode::E1212);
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
