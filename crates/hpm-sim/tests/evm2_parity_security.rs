//! Dedicated `evm2 1.0.0` security, budget, `TMPO19-*`, and multi-layer `ExEx` `CoW` replay tests.
//!
//! All tests use strictly `hpm-sim`'s clean engine-agnostic public API (zero `evm2`, `revm`,
//! `alloy-evm`, or `base-common-evm` imports).

#![expect(
    clippy::expect_used,
    reason = "integration tests assert fixture construction and expected outcomes with expect"
)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_consensus::transaction::SignerRecoverable;
use alloy_consensus::{EthereumTxEnvelope, SignableTransaction, TxEip1559, TxEip4844};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Signature, TxKind, U256, address, keccak256,
};
use alloy_sol_types::{SolCall, sol};
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    AccessListMode, AssetBasePrice, BASE_DENIM_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT,
    BASE_OPERATOR_FEE_VAULT, BaseL1FeeConfig, BaseSimContext, BaseUpgradeId, ChainSimulator,
    CoWStateDelta, DEFAULT_SIM_MEMORY_LIMIT_BYTES, EnvelopeFeeInput, Evm2ReplaySession,
    LayeredOverlayDb, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb, OfflineWitnessSnapshot,
    PostConditionEnforcement, RegistryEnforcement, ReplayOptions, ReplayStopReason,
    ReplayTxRequest, SimAccountInfo, SimBackendDb, SimBytecode, SimError, SimStateRead,
    SimulationBlockMode, SimulationRequest, Simulator, WitnessMissPolicy, derive_subblock_overlay,
    encode_placeholder_eip1559_envelope,
};

/// Compiled Solidity runtime bytecode hex for `MockERC20.json` (`setBalance`, `balanceOf`,
/// `setAllowance`, `allowance`, `transferWithTax`).
const MOCK_ERC20_HEX: &str = "608060405234801561000f575f5ffd5b5060043610610055575f3560e01c80630b0a49c81461005957806370a082311461006e578063da46098c146100a8578063dd62ed3e146100e1578063e30443bc146100f4575b5f5ffd5b61006c6100673660046101f2565b61011d565b005b61009661007c366004610231565b6001600160a01b03165f9081526020819052604090205490565b60405190815260200160405180910390f35b61006c6100b6366004610251565b6001600160a01b039283165f9081526001602090815260408083209490951682529290925291902055565b6100966100ef36600461028b565b6101ab565b61006c6101023660046102bc565b6001600160a01b039091165f90815260208190526040902055565b5f61271061012b83856102f8565b610135919061030f565b9050825f5f876001600160a01b03166001600160a01b031681526020019081526020015f205f828254610168919061032e565b909155506101789050818461032e565b6001600160a01b0385165f908152602081905260408120805490919061019f908490610341565b90915550505050505050565b6001600160a01b038083165f908152600160209081526040808320938516835292905220545b92915050565b80356001600160a01b03811681146101ed575f5ffd5b919050565b5f5f5f5f60808587031215610205575f5ffd5b61020e856101d7565b935061021c602086016101d7565b93969395505050506040820135916060013590565b5f60208284031215610241575f5ffd5b61024a826101d7565b9392505050565b5f5f5f60608486031215610263575f5ffd5b61026c846101d7565b925061027a602085016101d7565b929592945050506040919091013590565b5f5f6040838503121561029c575f5ffd5b6102a5836101d7565b91506102b3602084016101d7565b90509250929050565b5f5f604083850312156102cd575f5ffd5b6102d6836101d7565b946020939093013593505050565b634e487b7160e01b5f52601160045260245ffd5b80820281158282048414176101d1576101d16102e4565b5f8261032957634e487b7160e01b5f52601260045260245ffd5b500490565b818103818111156101d1576101d16102e4565b808201808211156101d1576101d16102e456fea2646970667358221220809c8f2bc9cae59657b52512b70612a49700bd1486b8cf7e983dde963dbf50ee64736f6c63430008270033";

fn mock_erc20_bytecode() -> Vec<u8> {
    hex::decode(MOCK_ERC20_HEX).expect("valid compiled MockERC20 hex")
}

const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
const RECEIVER: Address = address!("0x2000000000000000000000000000000000000002");
const COINBASE: Address = address!("0x3000000000000000000000000000000000000003");
const CONTRACT: Address = address!("0x4000000000000000000000000000000000000004");
const TOKEN: Address = address!("0x5000000000000000000000000000000000000005");
const ALT_RECEIVER: Address = address!("0x6000000000000000000000000000000000000006");

sol! {
    function setBalance(address account, uint256 amount) external;
    function balanceOf(address account) external view returns (uint256);
    function transferWithTax(address from, address to, uint256 amount, uint256 taxBps) external;
}

const fn mainnet_header() -> SnapshotHeader {
    SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 25_800_000,
        block_hash: B256::repeat_byte(0xA1),
        parent_hash: B256::repeat_byte(0xA0),
        state_root: B256::repeat_byte(0xA2),
        timestamp: MAINNET_BPO2_TIMESTAMP + 3_600,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0xA3)),
    }
}

const fn base_denim_header() -> SnapshotHeader {
    SnapshotHeader {
        chain: Chain::Base,
        block_number: 64_100_000,
        block_hash: B256::repeat_byte(0xB1),
        parent_hash: B256::repeat_byte(0xB0),
        state_root: B256::repeat_byte(0xB2),
        timestamp: BASE_DENIM_TIMESTAMP + 3_600,
        base_fee_per_gas: 5_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0xB3)),
    }
}

fn test_mandate(chain: Chain) -> RiskMandate {
    RiskMandate {
        name: "evm2-test-mandate".to_owned(),
        chains: BTreeSet::from([chain]),
        protocols: BTreeSet::from([ProtocolId::Weth]),
        max_slippage_bps: Bps::new(100).expect("slippage"),
        max_drain_bps: Bps::new(1_000).expect("drain"),
        health: HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden).expect("health"),
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    }
}

struct RawBundleSpec {
    to: Address,
    value: U256,
    call_data: bytes::Bytes,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
}

fn build_raw_bundle(
    header: &SnapshotHeader,
    mandate: &RiskMandate,
    spec: RawBundleSpec,
) -> LoweredBundle {
    let tx = RawCallTx {
        to: spec.to,
        value: spec.value,
        call_data: spec.call_data.clone(),
    };
    LoweredBundle {
        bundle_id: 1,
        program_id: ProgramId(B256::repeat_byte(0x21)),
        wave: 0,
        chain: header.chain,
        target: ExecutionTarget::RawCalldata,
        sender: SENDER,
        executor: SENDER,
        target_address: spec.to,
        native_value: spec.value,
        nonce: 0,
        max_fee_per_gas: spec.max_fee_per_gas,
        max_priority_fee_per_gas: spec.max_priority_fee_per_gas,
        gas_limit: spec.gas_limit,
        block_ref: header.to_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: header.timestamp + 600,
        transactions: vec![SealedTxEnvelope {
            to: spec.to,
            value: spec.value,
            nonce: 0,
            data: spec.call_data,
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata { txs: vec![tx] },
    }
}

fn dry_run_request(
    header: SnapshotHeader,
    mandate: RiskMandate,
    base_l1_fee_config: BaseL1FeeConfig,
    allowed_recipient: Address,
) -> SimulationRequest<'static> {
    SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x31)),
        header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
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
        allowed_recipients: BTreeSet::from([allowed_recipient]),
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices: BTreeMap::from([(AssetId::native(header.chain), AssetBasePrice::one())]),
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 64,
    }
}

/// Bytecode that touches 256 KiB of EVM memory (`PUSH3 0x040000; MLOAD; POP; STOP`).
///
/// With a 64 KiB `memory_limit` it MUST abort with `SimError::ResourceBudgetExceeded`;
/// with an 8 MiB `memory_limit` it succeeds cleanly.
fn memory_bomb_bytecode_256kib() -> Vec<u8> {
    vec![
        0x62, 0x04, 0x00, 0x00, // PUSH3 0x040000 (262,144 bytes = 256 KiB)
        0x51, // MLOAD (expands memory to 262,176 bytes)
        0x50, // POP
        0x00, // STOP
    ]
}

// =========================================================================
// (a) evm2 Version::memory_limit OOM Enforcement (Previously Dead on REVM!)
// =========================================================================

#[test]
fn evm2_memory_limit_enforces_resource_budget_exceeded_on_mainnet_and_base() {
    let bomb = memory_bomb_bytecode_256kib();
    let bomb_hash = keccak256(&bomb);

    for (header, l1_cfg, max_fee, priority_fee) in [
        (
            mainnet_header(),
            BaseL1FeeConfig::LoadFromPredeploy,
            5_000_000_000u128,
            1_000_000_000u128,
        ),
        (
            base_denim_header(),
            BaseL1FeeConfig::realistic_offline_post_jovian(base_denim_header().block_number),
            10_000_000u128,
            1_000_000u128,
        ),
    ] {
        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_eoa(SENDER, U256::from(10u128.pow(19)), 0);
        snap.insert_contract(CONTRACT, &bomb, U256::ZERO, 1);
        for acct in [
            COINBASE,
            BASE_FEE_VAULT,
            BASE_L1_FEE_VAULT,
            BASE_OPERATOR_FEE_VAULT,
        ] {
            snap.insert_empty_account(acct);
        }
        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::FailClosed,
        ));
        let mandate = test_mandate(header.chain);
        let mut bundle = build_raw_bundle(
            &header,
            &mandate,
            RawBundleSpec {
                to: CONTRACT,
                value: U256::ZERO,
                call_data: bytes::Bytes::new(),
                gas_limit: 5_000_000,
                max_fee_per_gas: max_fee,
                max_priority_fee_per_gas: priority_fee,
            },
        );
        bundle.verified_codehashes.insert(CONTRACT, bomb_hash);
        let req = dry_run_request(header, mandate, l1_cfg.clone(), CONTRACT);

        // 1. Tight 64 KiB cap -> MUST fail closed with SimError::ResourceBudgetExceeded!
        let tight_sim = Simulator::new(backend.clone()).with_memory_limit_bytes(64 * 1024);
        let err = tight_sim
            .simulate_bundle(&bundle, &req)
            .expect_err("256 KiB memory expansion MUST trip 64 KiB evm2 memory_limit");
        assert!(
            matches!(err, SimError::ResourceBudgetExceeded),
            "{}: expected ResourceBudgetExceeded under 64 KiB memory_limit, got {err:?}",
            header.chain
        );

        // 2. Generous 8 MiB cap -> same bytecode succeeds cleanly!
        let wide_sim = Simulator::new(backend.clone()).with_memory_limit_bytes(8 * 1024 * 1024);
        let ok = wide_sim
            .simulate_bundle(&bundle, &req)
            .expect("256 KiB memory expansion fits under 8 MiB memory_limit");
        assert!(
            ok.report.success,
            "{}: expected success under 8 MiB memory_limit",
            header.chain
        );

        // 3. Also verify static_view_call enforces memory_limit fail-closed!
        let chain_sim = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            l1_cfg,
        )
        .expect("chain_sim")
        .with_prevrandao(header.prevrandao.expect("prevrandao"))
        .with_memory_limit_bytes(64 * 1024);
        let mut session = Evm2ReplaySession::new(chain_sim, &backend);
        let view_err = session
            .static_view_call(CONTRACT, Bytes::new())
            .expect_err("static_view_call MUST also enforce evm2 memory_limit");
        assert!(
            matches!(view_err, SimError::ResourceBudgetExceeded),
            "{}: expected ResourceBudgetExceeded in static_view_call, got {view_err:?}",
            header.chain
        );
    }
}

// =========================================================================
// (b) Base Non-B20 DeFi Fees, Vault Deltas & Hybrid B20 Coexistence
// =========================================================================

fn assert_base_vault_balances<D: SimStateRead>(
    view: &D,
    exp_l1: U256,
    exp_op: U256,
    exp_base_fee: U256,
    exp_tip: U256,
) {
    let read_bal = |acct| {
        view.basic_account(acct)
            .expect("vault lookup")
            .expect("vault exists")
            .balance
    };
    assert_eq!(
        read_bal(BASE_L1_FEE_VAULT),
        exp_l1,
        "BASE_L1_FEE_VAULT credited exact L1 fee"
    );
    assert_eq!(
        read_bal(BASE_OPERATOR_FEE_VAULT),
        exp_op,
        "BASE_OPERATOR_FEE_VAULT credited exact operator fee"
    );
    assert_eq!(
        read_bal(BASE_FEE_VAULT),
        exp_base_fee,
        "BASE_FEE_VAULT credited exact base fee"
    );
    assert_eq!(read_bal(COINBASE), exp_tip, "COINBASE credited exact tip");
}

fn build_base_denim_erc20_fixture() -> (SnapshotHeader, BaseSimContext, SimBackendDb) {
    let header = base_denim_header();
    let l1_cfg = BaseL1FeeConfig::realistic_offline_post_jovian(header.block_number);
    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(SENDER, U256::from(10u128.pow(19)), 0);
    snap.insert_eoa(RECEIVER, U256::ZERO, 0);
    snap.insert_contract(TOKEN, &mock_erc20_bytecode(), U256::ZERO, 1);
    for acct in [
        COINBASE,
        BASE_FEE_VAULT,
        BASE_L1_FEE_VAULT,
        BASE_OPERATOR_FEE_VAULT,
    ] {
        snap.insert_empty_account(acct);
    }
    let backend =
        SimBackendDb::OfflineWitness(OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed));
    let base_ctx = BaseSimContext::from_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        COINBASE,
        l1_cfg,
    )
    .expect("base denim ctx")
    .with_prevrandao(header.prevrandao.expect("prevrandao"));
    (header, base_ctx, backend)
}

#[test]
fn base_denim_native_evm2_erc20_defi_matches_l1_operator_fees_and_vault_credits() {
    let (header, base_ctx, backend) = build_base_denim_erc20_fixture();
    assert_eq!(base_ctx.upgrade, BaseUpgradeId::Denim);

    let mut session =
        Evm2ReplaySession::new(ChainSimulator::BaseMainnet(base_ctx.clone()), &backend);
    let opts = ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

    // Tx 0: setBalance(SENDER, 1_000_000)
    let mint_input = Bytes::from(
        setBalanceCall {
            account: SENDER,
            amount: U256::from(1_000_000u64),
        }
        .abi_encode(),
    );
    let mint_req = ReplayTxRequest::eip1559_call(
        SENDER,
        TOKEN,
        U256::ZERO,
        mint_input.clone(),
        0,
        200_000,
        10_000_000,
        1_000_000,
    );
    let mint_out = session.execute_tx(&mint_req, opts).expect("mint tx");
    assert!(mint_out.is_success(), "MockERC20 mint must succeed");
    assert!(mint_out.l1_fee_wei > U256::ZERO, "Fjord L1 DA fee > 0");
    assert!(
        mint_out.operator_fee_wei > U256::ZERO,
        "Jovian operator fee > 0"
    );

    // Check exact fee formula parity against BaseSimContext::compute_l1_and_operator_fees.
    let expected_l1_info = match &base_ctx.l1_fee_config {
        BaseL1FeeConfig::Explicit(info) => Some(info.as_ref()),
        BaseL1FeeConfig::LoadFromPredeploy => None,
    }
    .expect("explicit L1 fee config");
    let env_bytes = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
        chain_id: Chain::Base.chain_id().0,
        nonce: 0,
        gas_limit: 200_000,
        max_fee_per_gas: 10_000_000,
        max_priority_fee_per_gas: 1_000_000,
        to: TOKEN,
        value: U256::ZERO,
        input: mint_input,
    });
    let (exp_l1, exp_op) =
        base_ctx.compute_l1_and_operator_fees(expected_l1_info, &env_bytes, mint_out.gas_used);
    assert_eq!(mint_out.l1_fee_wei, exp_l1, "exact L1 DA fee parity");
    assert_eq!(
        mint_out.operator_fee_wei, exp_op,
        "exact Jovian operator fee parity"
    );
    assert_base_vault_balances(
        &session.state_view(),
        exp_l1,
        exp_op,
        U256::from(mint_out.gas_used) * U256::from(header.base_fee_per_gas),
        U256::from(mint_out.gas_used) * U256::from(1_000_000u128),
    );

    // Tx 1: transferWithTax(SENDER, RECEIVER, 400_000, 0) + static_view_call balanceOf!
    let xfer_req = ReplayTxRequest::eip1559_call(
        SENDER,
        TOKEN,
        U256::ZERO,
        Bytes::from(
            transferWithTaxCall {
                from: SENDER,
                to: RECEIVER,
                amount: U256::from(400_000u64),
                taxBps: U256::ZERO,
            }
            .abi_encode(),
        ),
        1,
        200_000,
        10_000_000,
        1_000_000,
    );
    assert!(
        session
            .execute_tx(&xfer_req, opts)
            .expect("transfer")
            .is_success(),
        "transferWithTax must succeed"
    );

    let recv_raw = session
        .static_view_bytes(TOKEN, &balanceOfCall { account: RECEIVER }.abi_encode())
        .expect("balanceOf RECEIVER");
    let sender_raw = session
        .static_view_bytes(TOKEN, &balanceOfCall { account: SENDER }.abi_encode())
        .expect("balanceOf SENDER");
    assert_eq!(
        balanceOfCall::abi_decode_returns(&recv_raw).expect("decode recv"),
        U256::from(400_000u64)
    );
    assert_eq!(
        balanceOfCall::abi_decode_returns(&sender_raw).expect("decode sender"),
        U256::from(600_000u64)
    );
}

// =========================================================================
// (c) TMPO19-13 / 19 / 24 / 29, Malformed EIP-7702 & Runtime OOG Balancing
// =========================================================================

#[test]
fn tmpo19_13_19_29_absent_vs_empty_account_deletion_shadowing_and_code_by_hash() {
    let header = mainnet_header();
    let code_bytes = vec![0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]; // returns 42
    let code_hash = keccak256(&code_bytes);

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(SENDER, U256::from(1_000u64), 3);
    snap.insert_empty_account(RECEIVER);
    snap.insert_contract(CONTRACT, &code_bytes, U256::from(500u64), 1);
    snap.insert_storage(CONTRACT, U256::from(7u64), U256::from(999u64));
    let base = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);

    // TMPO19-13: absent account returns None; explicitly inserted empty account returns Some(empty).
    assert!(
        base.basic_account(ALT_RECEIVER)
            .expect("absent lookup")
            .is_none(),
        "TMPO19-13: absent account MUST return None"
    );
    let empty_acc = base
        .basic_account(RECEIVER)
        .expect("empty lookup")
        .expect("explicit empty account returns Some");
    assert!(
        empty_acc.is_empty(),
        "empty account has 0 balance/nonce/empty code"
    );
    assert_eq!(empty_acc.code_hash, KECCAK256_EMPTY);

    // TMPO19-29: CoWStateDelta::insert_account strips inline code and stores it in `contracts`.
    let mut l1 = CoWStateDelta::new();
    let sim_code = SimBytecode::from_raw_checked(Bytes::from(code_bytes.clone()))
        .expect("valid legacy bytecode");
    l1.insert_account(
        ALT_RECEIVER,
        SimAccountInfo::new(U256::from(5u64), 1, code_hash, Some(sim_code)),
    );
    let overlay_l1 = LayeredOverlayDb::with_layers(&base, Some(&l1), None, None);
    let l1_acc = overlay_l1
        .basic_account(ALT_RECEIVER)
        .expect("l1 lookup")
        .expect("l1 account exists");
    assert!(
        l1_acc.code.is_none(),
        "TMPO19-29: cached account header MUST strip inline code to None"
    );
    assert_eq!(l1_acc.code_hash, code_hash);
    let resolved_code = overlay_l1
        .code_by_hash(l1_acc.code_hash)
        .expect("TMPO19-29: code_by_hash resolves stripped bytecode");
    assert_eq!(resolved_code.original_byte_slice(), code_bytes.as_slice());

    // TMPO19-19: CoWStateDelta::delete_account in L2 shadows L0 account AND wipes L0 storage!
    let mut l2 = CoWStateDelta::new();
    l2.delete_account(CONTRACT);
    let overlay_l2 = LayeredOverlayDb::with_layers(&base, Some(&l1), Some(&l2), None);
    assert!(
        overlay_l2
            .basic_account(CONTRACT)
            .expect("deleted lookup")
            .is_none(),
        "TMPO19-19: deleted account in L2 MUST shadow L0 as None"
    );
    assert_eq!(
        overlay_l2
            .storage_at(CONTRACT, U256::from(7u64))
            .expect("wiped storage lookup"),
        U256::ZERO,
        "TMPO19-19: deleted account storage MUST read as zero, never leaking L0 slot 7"
    );
}

#[test]
fn tmpo19_24_session_cache_invalidates_across_overlay_mutations_and_block_resets() {
    let header_a = mainnet_header();
    let header_b = SnapshotHeader {
        block_number: header_a.block_number + 1,
        block_hash: B256::repeat_byte(0xAA),
        parent_hash: header_a.block_hash,
        timestamp: header_a.timestamp + 12,
        ..header_a
    };
    // Contract returning SLOAD(0) when calldata is empty, or NUMBER when calldata is non-empty.
    // 00: CALLDATASIZE       (36)
    // 01: PUSH1 0x0b         (60 0b)
    // 03: JUMPI              (57)
    // 04: PUSH1 0x00         (60 00)
    // 06: SLOAD              (54)
    // 07: PUSH1 0x0d         (60 0d)
    // 09: JUMP               (56)
    // 0a: STOP               (00)
    // 0b: JUMPDEST           (5b)
    // 0c: NUMBER             (43)
    // 0d: JUMPDEST           (5b)
    // 0e: PUSH1 0x00         (60 00)
    // 10: MSTORE             (52)
    // 11: PUSH1 0x20         (60 20)
    // 13: PUSH1 0x00         (60 00)
    // 15: RETURN             (f3)
    let reader_code: Vec<u8> = vec![
        0x36, 0x60, 0x0b, 0x57, 0x60, 0x00, 0x54, 0x60, 0x0d, 0x56, 0x00, 0x5b, 0x43, 0x5b, 0x60,
        0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ];

    let mut snap = OfflineWitnessSnapshot::pinned_to(header_a);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(CONTRACT, &reader_code, U256::ZERO, 1);
    snap.insert_storage(CONTRACT, U256::ZERO, U256::from(10u64));
    let backend =
        SimBackendDb::OfflineWitness(OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed));

    let sim_a = ChainSimulator::for_header(
        header_a,
        SimulationBlockMode::HistoricalReplay,
        COINBASE,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("sim_a")
    .with_prevrandao(header_a.prevrandao.expect("prevrandao"));
    let mut session = Evm2ReplaySession::new(sim_a, &backend);

    // 1. Warm view_evm cache by reading slot 0 -> 10.
    let v1 = U256::from_be_slice(
        &session
            .static_view_bytes(CONTRACT, &[])
            .expect("initial SLOAD(0)"),
    );
    assert_eq!(v1, U256::from(10u64));

    // 2. Apply external overlay delta mutating slot 0 -> 99: view_evm MUST flush stale read!
    let mut delta = CoWStateDelta::new();
    delta.insert_storage(CONTRACT, U256::ZERO, U256::from(99u64));
    session.apply_overlay_delta(&delta);
    let v2 = U256::from_be_slice(
        &session
            .static_view_bytes(CONTRACT, &[])
            .expect("post-overlay SLOAD(0)"),
    );
    assert_eq!(
        v2,
        U256::from(99u64),
        "TMPO19-24: view_evm MUST observe updated overlay slot, never stale cached 10"
    );

    // 3. Commit/extract overlay -> clears active session overlay & invalidates caches -> back to 10!
    let extracted = session.commit_overlay();
    assert!(!extracted.is_empty());
    let v3 = U256::from_be_slice(
        &session
            .static_view_bytes(CONTRACT, &[])
            .expect("post-commit_overlay SLOAD(0)"),
    );
    assert_eq!(
        v3,
        U256::from(10u64),
        "TMPO19-24: commit_overlay MUST invalidate view_evm cache back to base state"
    );

    // 4. Reset session to next block header_b -> NUMBER opcode MUST reflect block_number + 1!
    let blk_a = U256::from_be_slice(
        &session
            .static_view_bytes(CONTRACT, &[0x01])
            .expect("NUMBER on block A"),
    );
    assert_eq!(blk_a, U256::from(header_a.block_number));

    let sim_b = ChainSimulator::for_header(
        header_b,
        SimulationBlockMode::HistoricalReplay,
        COINBASE,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("sim_b")
    .with_prevrandao(header_b.prevrandao.expect("prevrandao"));
    session.reset_for_chain_sim(sim_b);
    let blk_b = U256::from_be_slice(
        &session
            .static_view_bytes(CONTRACT, &[0x01])
            .expect("NUMBER on block B"),
    );
    assert_eq!(
        blk_b,
        U256::from(header_b.block_number),
        "TMPO19-24: reset_for_chain_sim MUST update block env cleanly"
    );
}

#[test]
fn eip7702_malformed_bytecode_fails_closed_while_valid_designator_parses() {
    let delegate = address!("0x7702000000000000000000000000000000007702");

    // Valid 23-byte EIP-7702 delegation designator (`0xef0100 || delegate`).
    let mut valid = vec![0xef, 0x01, 0x00];
    valid.extend_from_slice(delegate.as_slice());
    let parsed = SimBytecode::from_raw_checked(Bytes::from(valid)).expect("valid 7702 designator");
    assert!(parsed.is_eip7702(), "recognized as EIP-7702 delegation");
    assert_eq!(parsed.eip7702_address(), Some(delegate));

    // Malformed EIP-7702 payloads: truncated, oversized, and wrong version byte.
    let truncated = vec![0xef, 0x01, 0x00, 0xaa, 0xbb];
    let mut oversized = vec![0xef, 0x01, 0x00];
    oversized.extend_from_slice(delegate.as_slice());
    oversized.push(0x00);
    let mut wrong_version = vec![0xef, 0x01, 0x01];
    wrong_version.extend_from_slice(delegate.as_slice());

    for bad in [truncated, oversized, wrong_version] {
        let err = SimBytecode::from_raw_checked(Bytes::from(bad.clone()))
            .expect_err("malformed EIP-7702 bytecode MUST fail closed");
        assert!(
            matches!(err, SimError::InvalidTxEnv(_)),
            "expected InvalidTxEnv for malformed 7702 bytecode, got {err:?}"
        );

        let mut snap = OfflineWitnessSnapshot::pinned_to(mainnet_header());
        let snap_err = snap
            .try_insert_contract(CONTRACT, &bad, U256::ZERO, 0)
            .expect_err("OfflineWitnessSnapshot::try_insert_contract MUST reject malformed 7702");
        assert!(
            matches!(snap_err, SimError::InvalidTxEnv(_)),
            "expected InvalidTxEnv from try_insert_contract, got {snap_err:?}"
        );
    }
}

#[test]
fn top_level_runtime_oog_balances_call_frames_and_reports_clean_halt() {
    let header = mainnet_header();
    // Infinite loop: JUMPDEST (0x5b), PUSH1 0 (0x60 0x00), JUMP (0x56) -> burns all gas (OutOfGas).
    let infinite_loop = vec![0x5b, 0x60, 0x00, 0x56];
    let loop_hash = keccak256(&infinite_loop);

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(SENDER, U256::from(10u128.pow(19)), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(CONTRACT, &infinite_loop, U256::ZERO, 1);
    let backend =
        SimBackendDb::OfflineWitness(OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed));

    // 1. Direct Evm2ReplaySession execution.
    let chain_sim = ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        COINBASE,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("chain_sim")
    .with_prevrandao(header.prevrandao.expect("prevrandao"));
    let mut session = Evm2ReplaySession::new(chain_sim, &backend);
    let outcome = session
        .execute_tx(
            &ReplayTxRequest::eip1559_call(
                SENDER,
                CONTRACT,
                U256::ZERO,
                Bytes::new(),
                0,
                30_000,
                5_000_000_000,
                1_000_000_000,
            ),
            ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
        )
        .expect("runtime OOG returns clean ReplayTxOutcome");
    assert!(outcome.is_halt(), "infinite loop must halt");
    assert_eq!(outcome.stop_reason, ReplayStopReason::OutOfGas);
    assert_eq!(
        outcome.call_frames.len(),
        1,
        "top-level runtime OOG MUST record exactly 1 balanced depth-0 CallFrame"
    );
    let frame0 = outcome.call_frames.first().expect("frame 0");
    assert_eq!(frame0.depth, 0);
    assert_eq!(frame0.target, CONTRACT);
    assert!(!frame0.succeeded);
    assert!(!frame0.committed);
    drop(session);

    // 2. Full 7-step Simulator pipeline execution.
    let mandate = test_mandate(Chain::EthereumMainnet);
    let mut bundle = build_raw_bundle(
        &header,
        &mandate,
        RawBundleSpec {
            to: CONTRACT,
            value: U256::ZERO,
            call_data: bytes::Bytes::new(),
            gas_limit: 30_000,
            max_fee_per_gas: 5_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
        },
    );
    bundle.verified_codehashes.insert(CONTRACT, loop_hash);
    let req = dry_run_request(
        header,
        mandate,
        BaseL1FeeConfig::LoadFromPredeploy,
        CONTRACT,
    );
    let sim_out = Simulator::new(backend)
        .simulate_bundle(&bundle, &req)
        .expect("OOG produces failed SimulationReport, not panic");
    assert!(!sim_out.report.success);
    assert!(sim_out.report.certificate.is_none());
    let revert = sim_out
        .report
        .revert_reason
        .as_ref()
        .expect("halt populates revert_reason");
    assert_eq!(revert.target, CONTRACT);
}

// =========================================================================
// (d) Multi-Layer ExEx CoW Replay, derive_subblock_overlay & Screening Mode
// =========================================================================

fn encode_signed_eip1559_tx(tx: TxEip1559) -> (Address, Bytes) {
    // Deterministic valid secp256k1 signature (r=1, s=1, v=false) — recovers a real non-zero EOA
    // via ECDSA ecrecover without touching private keys or `alloy-signer-local` (`INV-CLI-06`).
    let sig = Signature::new(U256::from(1u64), U256::from(1u64), false);
    let envelope = EthereumTxEnvelope::<TxEip4844>::Eip1559(tx.into_signed(sig));
    let recovered = envelope
        .recover_signer()
        .expect("valid r=1,s=1 signature recovers deterministic signer");
    let raw = Bytes::from(envelope.encoded_2718());
    (recovered, raw)
}

fn build_signed_token_tx(input: Vec<u8>) -> (Address, Bytes) {
    encode_signed_eip1559_tx(TxEip1559 {
        chain_id: Chain::EthereumMainnet.chain_id().0,
        nonce: 0,
        gas_limit: 200_000,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(TOKEN),
        value: U256::ZERO,
        access_list: alloy_eips::eip2930::AccessList::default(),
        input: Bytes::from(input),
    })
}

fn build_exex_layers() -> (ChainSimulator, SimBackendDb, CoWStateDelta, CoWStateDelta) {
    let header = mainnet_header();
    let (signer0, raw_tx0) = build_signed_token_tx(
        setBalanceCall {
            account: RECEIVER,
            amount: U256::from(1_000u64),
        }
        .abi_encode(),
    );
    let (signer1, raw_tx1) = build_signed_token_tx(
        transferWithTaxCall {
            from: RECEIVER,
            to: ALT_RECEIVER,
            amount: U256::from(250u64),
            taxBps: U256::ZERO,
        }
        .abi_encode(),
    );

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    for acct in [SENDER, signer0, signer1] {
        snap.insert_eoa(acct, U256::from(10u128.pow(19)), 0);
    }
    for acct in [RECEIVER, ALT_RECEIVER] {
        snap.insert_eoa(acct, U256::ZERO, 0);
    }
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &mock_erc20_bytecode(), U256::ZERO, 1);
    let l0 =
        SimBackendDb::OfflineWitness(OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed));

    let chain_sim = ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        COINBASE,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("chain_sim")
    .with_prevrandao(header.prevrandao.expect("prevrandao"));

    // Layer 1: fast uninspected subblock overlay derivation (OP Flashblocks / preconfirmations).
    let l1 = derive_subblock_overlay(
        &chain_sim,
        &l0,
        &[raw_tx0, raw_tx1],
        DEFAULT_SIM_MEMORY_LIMIT_BYTES,
    )
    .expect("derive_subblock_overlay succeeds");
    assert!(
        l1.storage_write_count() >= 2,
        "L1 delta records ERC-20 mint + transfer storage writes"
    );

    // Layer 2: pending mempool tx over L0 + L1 -> RECEIVER=650, ALT_RECEIVER=350.
    let mut l2_session = Evm2ReplaySession::with_layers(chain_sim.clone(), &l0, Some(&l1), None);
    let l2_out = l2_session
        .execute_tx(
            &ReplayTxRequest::eip1559_call(
                SENDER,
                TOKEN,
                U256::ZERO,
                Bytes::from(
                    transferWithTaxCall {
                        from: RECEIVER,
                        to: ALT_RECEIVER,
                        amount: U256::from(100u64),
                        taxBps: U256::ZERO,
                    }
                    .abi_encode(),
                ),
                0,
                200_000,
                5_000_000_000,
                1_000_000_000,
            ),
            ReplayOptions::candidate_screening(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
        )
        .expect("L2 tx succeeds");
    assert!(l2_out.is_success(), "L2 mempool tx must succeed");
    assert!(
        l2_out.access_list.0.is_empty(),
        "candidate_screening preset disables SparseTable access-list stepping"
    );
    let l2 = l2_session.into_delta();
    (chain_sim, l0, l1, l2)
}

#[test]
fn exex_multilayer_cow_replay_and_derive_subblock_overlay_preserve_layer_isolation() {
    let (chain_sim, l0, l1, l2) = build_exex_layers();

    // Open a 3-layer ExEx sentinel session (`L0 -> L1 -> L2`) and run TWO competing counterfactual
    // transactions (`ReplayCommitMode::Discard`) at nonce 1: neither may mutate L0/L1/L2 or each
    // other!
    let mut sentinel = Evm2ReplaySession::with_layers(chain_sim, &l0, Some(&l1), Some(&l2));
    let pre_recv = balanceOfCall::abi_decode_returns(
        &sentinel
            .static_view_bytes(TOKEN, &balanceOfCall { account: RECEIVER }.abi_encode())
            .expect("L0+L1+L2 RECEIVER balance"),
    )
    .expect("decode recv");
    let pre_alt = balanceOfCall::abi_decode_returns(
        &sentinel
            .static_view_bytes(
                TOKEN,
                &balanceOfCall {
                    account: ALT_RECEIVER,
                }
                .abi_encode(),
            )
            .expect("L0+L1+L2 ALT_RECEIVER balance"),
    )
    .expect("decode alt");
    assert_eq!(pre_recv, U256::from(650u64));
    assert_eq!(pre_alt, U256::from(350u64));

    let cf_opts = ReplayOptions::counterfactual(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
    let cf_a = sentinel
        .execute_tx(
            &ReplayTxRequest::eip1559_call(
                SENDER,
                RECEIVER,
                U256::from(11_111u64),
                Bytes::new(),
                1,
                21_000,
                5_000_000_000,
                1_000_000_000,
            ),
            cf_opts,
        )
        .expect("counterfactual A succeeds");
    let cf_b = sentinel
        .execute_tx(
            &ReplayTxRequest::eip1559_call(
                SENDER,
                ALT_RECEIVER,
                U256::from(22_222u64),
                Bytes::new(),
                1,
                21_000,
                5_000_000_000,
                1_000_000_000,
            ),
            cf_opts,
        )
        .expect("counterfactual B succeeds with same nonce 1");

    assert!(cf_a.is_success() && cf_b.is_success());
    assert!(
        cf_a.diff_summary.native_value_moved >= U256::from(11_111u64),
        "counterfactual A reports StateDiffSummary native inflow"
    );
    assert!(
        cf_b.diff_summary.native_value_moved >= U256::from(22_222u64),
        "counterfactual B reports StateDiffSummary native inflow"
    );
    assert!(
        sentinel.committed_delta().is_empty(),
        "counterfactual Discard mode MUST leave session committed_delta empty"
    );
    assert_eq!(
        sentinel
            .state_view()
            .basic_account(SENDER)
            .expect("sender")
            .expect("sender exists")
            .nonce,
        1,
        "L2 sender nonce=1 remains untouched after both counterfactuals"
    );
    assert_eq!(
        l0.basic_account(SENDER)
            .expect("l0 sender")
            .expect("l0 sender exists")
            .nonce,
        0,
        "L0 canonical base snapshot remains 100% immutable"
    );
}

#[test]
fn simulator_candidates_skip_access_list_by_default_while_bundle_collects_it() {
    let header = mainnet_header();
    let erc20_code = mock_erc20_bytecode();
    let erc20_hash = keccak256(&erc20_code);

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(SENDER, U256::from(10u128.pow(19)), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &erc20_code, U256::ZERO, 1);
    let backend =
        SimBackendDb::OfflineWitness(OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed));

    let mandate = test_mandate(Chain::EthereumMainnet);
    let mut bundle = build_raw_bundle(
        &header,
        &mandate,
        RawBundleSpec {
            to: TOKEN,
            value: U256::ZERO,
            call_data: bytes::Bytes::from(
                setBalanceCall {
                    account: RECEIVER,
                    amount: U256::from(500u64),
                }
                .abi_encode(),
            ),
            gas_limit: 200_000,
            max_fee_per_gas: 5_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
        },
    );
    bundle.verified_codehashes.insert(TOKEN, erc20_hash);
    let req = dry_run_request(header, mandate, BaseL1FeeConfig::LoadFromPredeploy, TOKEN);

    let sim = Simulator::new(backend);
    // Single-bundle certification collects EIP-2930 access list (storage slot touched by mint).
    let cert_out = sim.simulate_bundle(&bundle, &req).expect("bundle sim");
    assert!(cert_out.report.success);
    assert!(
        !cert_out.access_list.0.is_empty(),
        "simulate_bundle MUST collect non-empty EIP-2930 access list on SSTORE"
    );

    // Top-N candidate screening skips SparseTable access-list stepping by default for speed.
    let cand_outs = sim
        .simulate_candidates(&[(&bundle, &req)])
        .expect("candidate screening");
    let cand_out = cand_outs
        .into_iter()
        .next()
        .expect("1 result")
        .expect("candidate ok");
    assert!(cand_out.report.success);
    assert!(
        cand_out.access_list.0.is_empty(),
        "simulate_candidates defaults to AccessListMode::Disabled for max top-N throughput"
    );

    // Explicit opt-in via with_access_list_mode(Enabled) collects access list in candidates too.
    let opt_in_outs = sim
        .with_access_list_mode(AccessListMode::Enabled)
        .simulate_candidates(&[(&bundle, &req)])
        .expect("candidate opt-in");
    let opt_in_out = opt_in_outs
        .into_iter()
        .next()
        .expect("1 result")
        .expect("opt-in ok");
    assert_eq!(
        opt_in_out.access_list, cert_out.access_list,
        "explicit AccessListMode::Enabled matches simulate_bundle access list deterministically"
    );
}
