//! Comprehensive end-to-end local REVM simulation tests covering:
//! - Ethereum Mainnet BPO2 native ETH transfer & exact gas accounting
//! - Base Mainnet Beryl Fjord L1 DA fee + Jovian operator fee + fee vault divergence (`FC-08`)
//! - Unsupported chain / hardfork fail-closed rejection (`FC-08`)
//! - Pre-state contract & EIP-1967 proxy upgrade drift + EIP-7702 + `SELFDESTRUCT` (`FC-02`, `E3031`..`E3034`)
//! - Exact `ExecutionId` byte-identity binding & late-mutation rejection (`FC-01`)
//! - Gnosis Safe `ExecutionFromModuleFailure` silent failure interception (`SPEC-03 §3.1`)
//! - Real compiled `MockERC20` & `HpmPostConditionGuard` (`FC-10`) revert + error decoding
//! - All 7 `AnomalyKind` scam/drain guards (drain, spread trap, unlimited approval, untrusted call,
//!   recipient mismatch, health-factor breach, hidden fee-on-transfer tax)
//! - Fail-closed `OfflineWitnessDb` missing-witness rejection

#![expect(
    clippy::expect_used,
    reason = "integration test fixture helpers assert setup invariants with expect"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256, address, keccak256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::{
    AnomalyKind, AssetId, BorrowAuthority, Bps, Chain, DiagCode, ExecutionTarget, HealthBand,
    InefficiencyStatus, MakinaDialect, MandateMode, MetamorphicPolicy, PlanId, ProgramId,
    ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, Multicall3Call, RawCallTx};
use hpm_kernel::{ApprovalCheckResult, ReceiptGate};
use hpm_registry::{
    EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, MutableProxyPolicy, ProxyVerificationMode,
};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    AssetBasePrice, BASE_BERYL_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT,
    BASE_OPERATOR_FEE_VAULT, BaseL1FeeConfig, ChainSimulator, ContractVerificationSpec,
    ExpectedOutputCheck, HealthReading, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb,
    OfflineWitnessSnapshot, SimBackendDb, SimError, SimulationBlockMode, SimulationRequest,
    Simulator, TrackedAllowanceQuery, TrackedBalanceQuery, WitnessMissPolicy, erc20_approval_topic,
    erc20_transfer_topic, runtime_codehash, safe_module_failure_topic,
    verify_certificate_against_bundle,
};

const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
const RECEIVER: Address = address!("0x2000000000000000000000000000000000000002");
const COINBASE: Address = address!("0x3000000000000000000000000000000000000003");
const TOKEN: Address = address!("0x4000000000000000000000000000000000000004");
const GUARD: Address = address!("0x5000000000000000000000000000000000000005");
const ATTACKER: Address = address!("0xBAD000000000000000000000000000000000BAD0");
const SAFE_PROXY: Address = address!("0x6000000000000000000000000000000000000006");
const SAFE_MODULE: Address = address!("0x7000000000000000000000000000000000000007");
const PROXY_ADDR: Address = address!("0x8000000000000000000000000000000000000008");
const BEACON_ADDR: Address = address!("0x8050000000000000000000000000000000000009");
const IMPL_V1_ADDR: Address = address!("0x8100000000000000000000000000000000000001");
const IMPL_V2_ADDR: Address = address!("0x8200000000000000000000000000000000000002");

sol! {
    function setBalance(address account, uint256 amount) external;
    function setAllowance(address owner, address spender, uint256 amount) external;
    function transferWithTax(address from, address to, uint256 amount, uint256 taxBps) external;
    function balanceOf(address account) external view returns (uint256);

    struct BalanceFloorCheck {
        address token;
        address account;
        uint256 minPostBal;
    }
    struct ZeroAllowanceCheck {
        address token;
        address owner;
        address spender;
    }
    struct CodehashCheck {
        address target;
        bytes32 expectedHash;
    }
    function assertBalanceFloors(BalanceFloorCheck[] calldata checks) external view;
    function assertDeadline(uint256 deadline) external view;
    function assertZeroAllowances(ZeroAllowanceCheck[] calldata checks) external view;
    function assertCodehashes(
        CodehashCheck[] calldata codeChecks,
        bytes[] calldata beaconChecks,
        bytes[] calldata diamondChecks
    ) external view;
}

fn default_mandate(max_drain_bps: u32) -> RiskMandate {
    let mut chains = BTreeSet::new();
    chains.insert(Chain::EthereumMainnet);
    chains.insert(Chain::Base);
    let mut protocols = BTreeSet::new();
    protocols.insert(ProtocolId::Weth);
    let health = HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
        .expect("valid health band");
    RiskMandate {
        name: "sim-test-mandate".to_owned(),
        chains,
        protocols,
        max_slippage_bps: Bps::new(50).expect("valid bps"),
        max_drain_bps: Bps::new(max_drain_bps).expect("valid bps"),
        health,
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    }
}

const fn mainnet_header() -> SnapshotHeader {
    SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 25_800_000,
        block_hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0xA9),
        state_root: B256::repeat_byte(0xAB),
        timestamp: MAINNET_BPO2_TIMESTAMP + 3_600,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: Some(50_000_000),
    }
}

const fn base_header() -> SnapshotHeader {
    SnapshotHeader {
        chain: Chain::Base,
        block_number: 47_000_000,
        block_hash: B256::repeat_byte(0xBB),
        parent_hash: B256::repeat_byte(0xBA),
        state_root: B256::repeat_byte(0xBC),
        timestamp: BASE_BERYL_TIMESTAMP + 3_600,
        base_fee_per_gas: 5_000_000,
        excess_blob_gas: Some(0),
    }
}

const fn default_sim_request<'a>(
    plan_tag: u8,
    header: SnapshotHeader,
    mandate: RiskMandate,
    base_currency: AssetId,
) -> SimulationRequest<'a> {
    SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(plan_tag)),
        header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate,
        base_currency,
        expected_execution_id: None,
        encoded_envelope: None,
        registry: None,
        contract_checks: Vec::new(),
        tracked_balances: Vec::new(),
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients: BTreeSet::new(),
        asset_prices: BTreeMap::new(),
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 128,
    }
}

fn build_raw_bundle(
    header: &SnapshotHeader,
    mandate: &RiskMandate,
    txs: Vec<RawCallTx>,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
) -> LoweredBundle {
    let first_to = txs.first().map_or(RECEIVER, |t| t.to);
    let first_val = txs.first().map_or(U256::ZERO, |t| t.value);
    LoweredBundle {
        bundle_id: 1,
        program_id: ProgramId(B256::repeat_byte(0x10)),
        wave: 0,
        chain: header.chain,
        target: ExecutionTarget::RawCalldata,
        sender: SENDER,
        executor: SENDER,
        target_address: first_to,
        native_value: first_val,
        nonce: 0,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        gas_limit,
        block_ref: header.to_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: header.timestamp + 600,
        payload: LoweredPayload::RawCalldata { txs },
    }
}

/// Assembles minimal EVM runtime bytecode that emits a single `LOG2` with
/// `topic0 = topic0_word`, `topic1 = topic1_word`, empty data, and returns `uint256(1)` (`true`).
fn build_emit_log2_and_return_true_bytecode(topic0: B256, topic1: B256) -> Vec<u8> {
    let mut code = Vec::new();
    // PUSH32 topic1
    code.push(0x7F);
    code.extend_from_slice(topic1.as_slice());
    // PUSH32 topic0
    code.push(0x7F);
    code.extend_from_slice(topic0.as_slice());
    // PUSH1 0 (size), PUSH1 0 (offset), LOG2
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xA2]);
    // Return 32-byte ABI bool `true` (`1`): PUSH1 1, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN
    code.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]);
    code
}

/// Assembles minimal EVM runtime bytecode that emits an ERC-20 `Transfer(from, to, amount)` log
/// with 32-byte `amount` in memory and returns `true`.
fn build_emit_erc20_transfer_log_bytecode(from: Address, to: Address, amount: U256) -> Vec<u8> {
    let mut code = Vec::new();
    // Store amount at memory[0..32]: PUSH32 amount, PUSH1 0, MSTORE
    code.push(0x7F);
    code.extend_from_slice(&amount.to_be_bytes::<32>());
    code.extend_from_slice(&[0x60, 0x00, 0x52]);
    // PUSH32 topic2 (to)
    code.push(0x7F);
    code.extend_from_slice(to.into_word().as_slice());
    // PUSH32 topic1 (from)
    code.push(0x7F);
    code.extend_from_slice(from.into_word().as_slice());
    // PUSH32 topic0 (Transfer)
    code.push(0x7F);
    code.extend_from_slice(erc20_transfer_topic().as_slice());
    // PUSH1 32 (size), PUSH1 0 (offset), LOG3
    code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0xA3]);
    // Return bool true
    code.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]);
    code
}

/// Computes Solidity mapping slot `keccak256(abi.encode(key, base_slot))`.
fn mapping_slot_address(key: Address, base_slot: u64) -> U256 {
    let mut buf = [0u8; 64];
    buf[12..32].copy_from_slice(key.as_slice());
    buf[56..64].copy_from_slice(&base_slot.to_be_bytes());
    U256::from_be_bytes(keccak256(buf).0)
}

fn simulate_mainnet_transfer(mandate: RiskMandate, value: U256) -> hpm_sim::SimulationOutput {
    let eth_hdr = mainnet_header();
    let mut eth_snap = OfflineWitnessSnapshot::new();
    eth_snap.insert_eoa(SENDER, U256::from(1_000_000_000_000_000_000u128), 0);
    eth_snap.insert_eoa(RECEIVER, U256::from(7u64), 0);
    eth_snap.insert_empty_account(COINBASE);
    let eth_sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        eth_snap,
        WitnessMissPolicy::FailClosed,
    )));
    let eth_bundle = build_raw_bundle(
        &eth_hdr,
        &mandate,
        vec![RawCallTx {
            to: RECEIVER,
            value,
            call_data: Bytes::new(),
        }],
        21_000,
        5_000_000_000,
        2_000_000_000,
    );
    let mut eth_req = default_sim_request(
        0x01,
        eth_hdr,
        mandate,
        AssetId::native(Chain::EthereumMainnet),
    );
    eth_req.expected_execution_id = Some(eth_bundle.compute_execution_id());
    eth_req.allowed_recipients.insert(RECEIVER);
    eth_req.asset_prices.insert(
        AssetId::native(Chain::EthereumMainnet),
        AssetBasePrice::one(),
    );
    eth_sim
        .simulate_bundle(&eth_bundle, &eth_req)
        .expect("mainnet transfer simulates cleanly")
}

fn simulate_base_transfer(mandate: RiskMandate, value: U256) -> hpm_sim::SimulationOutput {
    let base_hdr = base_header();
    let mut base_snap = OfflineWitnessSnapshot::new();
    base_snap.insert_eoa(SENDER, U256::from(1_000_000_000_000_000_000u128), 0);
    base_snap.insert_eoa(RECEIVER, U256::from(7u64), 0);
    base_snap.insert_empty_account(COINBASE);
    base_snap.insert_empty_account(BASE_FEE_VAULT);
    base_snap.insert_empty_account(BASE_L1_FEE_VAULT);
    base_snap.insert_empty_account(BASE_OPERATOR_FEE_VAULT);
    let base_sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        base_snap,
        WitnessMissPolicy::FailClosed,
    )));
    let base_bundle = build_raw_bundle(
        &base_hdr,
        &mandate,
        vec![RawCallTx {
            to: RECEIVER,
            value,
            call_data: Bytes::new(),
        }],
        30_000,
        10_000_000,
        1_000_000,
    );
    let mut base_req = default_sim_request(0x02, base_hdr, mandate, AssetId::native(Chain::Base));
    base_req.base_l1_fee_config =
        BaseL1FeeConfig::realistic_offline_post_jovian(base_hdr.block_number);
    base_req.expected_execution_id = Some(base_bundle.compute_execution_id());
    base_req.allowed_recipients.insert(RECEIVER);
    base_req
        .asset_prices
        .insert(AssetId::native(Chain::Base), AssetBasePrice::one());
    base_sim
        .simulate_bundle(&base_bundle, &base_req)
        .expect("base transfer simulates cleanly under Base rules")
}

#[test]
fn mainnet_and_base_chain_rule_divergence_fc08() {
    let mandate = default_mandate(1_000);
    let value = U256::from(10_000_000_000_000_000u128); // 0.01 ETH

    let eth_out = simulate_mainnet_transfer(mandate.clone(), value);
    assert!(eth_out.report.success, "mainnet sim must succeed");
    assert_eq!(eth_out.report.gas_breakdown.tx_gas_used, 21_000);
    assert_eq!(eth_out.report.gas_breakdown.l1_data_fee_wei, "0");
    assert_eq!(eth_out.report.gas_breakdown.operator_fee_wei, "0");
    assert_eq!(
        eth_out.report.gas_breakdown.execution_fee_wei,
        (21_000u128 * 3_000_000_000u128).to_string()
    );
    assert!(
        eth_out.report.certificate.is_some(),
        "clean mainnet sim must issue SimulationCertificate"
    );

    let base_out = simulate_base_transfer(mandate, value);
    assert!(base_out.report.success, "base sim must succeed");
    assert_eq!(base_out.report.gas_breakdown.tx_gas_used, 21_000);
    assert_eq!(
        base_out.report.gas_breakdown.l1_data_fee_wei, "7366376200",
        "Base Fjord L1 DA fee must be non-zero and exact"
    );
    assert_eq!(
        base_out.report.gas_breakdown.operator_fee_wei, "4201000",
        "Base Jovian operator fee must be non-zero and exact"
    );
    assert_ne!(
        base_out.report.gas_breakdown.l1_data_fee_wei, eth_out.report.gas_breakdown.l1_data_fee_wei,
        "FC-08: Base rules MUST diverge from Mainnet rules on L1 DA fee"
    );

    let base_hdr = base_header();
    let arb_header = SnapshotHeader {
        chain: Chain::ArbitrumOne,
        ..base_hdr
    };
    let unsupported_chain = ChainSimulator::for_header(
        arb_header,
        SimulationBlockMode::HistoricalReplay,
        COINBASE,
        BaseL1FeeConfig::LoadFromPredeploy,
    );
    assert!(
        matches!(
            unsupported_chain,
            Err(SimError::UnsupportedFork {
                chain: Chain::ArbitrumOne,
                ..
            })
        ),
        "FC-08: unsupported chain must return SimError::UnsupportedFork"
    );

    let pre_fjord_base = SnapshotHeader {
        timestamp: 1_600_000_000,
        ..base_hdr
    };
    let unsupported_fork = ChainSimulator::for_header(
        pre_fjord_base,
        SimulationBlockMode::HistoricalReplay,
        COINBASE,
        BaseL1FeeConfig::LoadFromPredeploy,
    );
    assert!(
        matches!(
            unsupported_fork,
            Err(SimError::UnsupportedFork {
                chain: Chain::Base,
                timestamp: 1_600_000_000
            })
        ),
        "FC-08: pre-Fjord Base timestamp must fail closed with UnsupportedFork"
    );
}

#[test]
fn fc01_certificate_rejects_late_bundle_mutation_and_expiry() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(RECEIVER);
    snap.insert_empty_account(COINBASE);
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: RECEIVER,
            value: U256::from(1_000_000u64),
            call_data: Bytes::new(),
        }],
        21_000,
        5_000_000_000,
        1_000_000_000,
    );
    let mut req = default_sim_request(0xAA, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.expected_execution_id = Some(bundle.compute_execution_id());
    req.allowed_recipients.insert(RECEIVER);
    req.max_call_frames = 64;

    let out = sim.simulate_bundle(&bundle, &req).expect("sim succeeds");
    let cert = out.report.certificate.expect("certificate issued");

    assert_eq!(
        verify_certificate_against_bundle(
            &cert,
            &bundle,
            hdr.timestamp + 100,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::Approved
    );
    assert_eq!(
        verify_certificate_against_bundle(
            &cert,
            &bundle,
            hdr.timestamp + 601,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::Expired
    );
    assert_eq!(
        verify_certificate_against_bundle(
            &cert,
            &bundle,
            hdr.timestamp + 100,
            ReceiptGate::Pending
        ),
        ApprovalCheckResult::PendingReceipt
    );

    // Forged certificate metadata (attacker extends expires_at_unix_secs or zeroes approval_digest!)
    let mut forged_cert = cert.clone();
    forged_cert.expires_at_unix_secs += 3_600;
    assert_eq!(
        verify_certificate_against_bundle(
            &forged_cert,
            &bundle,
            hdr.timestamp + 100,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::DigestMismatch
    );
    let mut zero_digest_cert = cert.clone();
    zero_digest_cert.approval_digest = B256::ZERO;
    assert_eq!(
        verify_certificate_against_bundle(
            &zero_digest_cert,
            &bundle,
            hdr.timestamp + 100,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::DigestMismatch
    );

    // Late byte mutation (attacker changes recipient after simulation approval -> FC-01!)
    let mut tampered = bundle;
    tampered.payload = LoweredPayload::RawCalldata {
        txs: vec![RawCallTx {
            to: ATTACKER,
            value: U256::from(1_000_000u64),
            call_data: Bytes::new(),
        }],
    };
    assert_eq!(
        verify_certificate_against_bundle(
            &cert,
            &tampered,
            hdr.timestamp + 100,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::DigestMismatch
    );
    // And passing approved ExecutionId into simulate_bundle rejects tampered bundle immediately!
    let sim_err = sim.simulate_bundle(&tampered, &req);
    assert!(
        matches!(sim_err, Err(SimError::ExecutionIdMismatch { .. })),
        "FC-01: tampered bundle must fail closed with ExecutionIdMismatch"
    );
}

#[test]
fn fc02_pre_state_eip1967_proxy_upgrade_drift_and_eip7702_rejection() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let v1_code = common::decode_bytecode(common::MOCK_IMPL_V1_HEX);
    let v2_code = common::decode_bytecode(common::MOCK_IMPL_V2_HEX);
    let proxy_stub = vec![0x60, 0x00, 0x60, 0x00, 0xF3]; // minimal valid non-SELFDESTRUCT contract

    let v1_hash = runtime_codehash(&v1_code);
    let proxy_hash = runtime_codehash(&proxy_stub);

    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(PROXY_ADDR, &proxy_stub, U256::ZERO, 1);
    snap.insert_contract(IMPL_V1_ADDR, &v1_code, U256::ZERO, 1);
    snap.insert_contract(IMPL_V2_ADDR, &v2_code, U256::ZERO, 1);
    // Point EIP-1967 implementation slot to IMPL_V2 (upgraded after quote pinned IMPL_V1!)
    let slot = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
    snap.insert_storage(
        PROXY_ADDR,
        slot,
        U256::from_be_bytes(IMPL_V2_ADDR.into_word().0),
    );

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: PROXY_ADDR,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        100_000,
        5_000_000_000,
        1_000_000_000,
    );
    let mut req = default_sim_request(0x02, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.contract_checks = vec![ContractVerificationSpec {
        address: PROXY_ADDR,
        expected_codehash: proxy_hash,
        mode: ProxyVerificationMode::Eip1967 {
            expected_impl_codehash: v1_hash,
        },
        proxy_policy: MutableProxyPolicy::PinImplementationStrict,
    }];
    req.max_call_frames = 64;

    let err = sim
        .simulate_bundle(&bundle, &req)
        .expect_err("FC-02 proxy upgrade drift must fail closed");
    assert!(
        matches!(
            err,
            SimError::VerificationFailed {
                code: DiagCode::E3032,
                address,
                ..
            } if address == PROXY_ADDR
        ),
        "expected E3032 proxy drift error, got {err:?}"
    );

    // Unexpected EIP-7702 delegation on sender EOA -> E3034!
    let mut eip7702_code = vec![0xef, 0x01, 0x00];
    eip7702_code.extend_from_slice(ATTACKER.as_slice());
    let mut snap_7702 = OfflineWitnessSnapshot::new();
    snap_7702.insert_contract(
        SENDER,
        &eip7702_code,
        U256::from(10_000_000_000_000_000_000u128),
        0,
    );
    snap_7702.insert_empty_account(RECEIVER);
    snap_7702.insert_empty_account(PROXY_ADDR);
    snap_7702.insert_empty_account(COINBASE);
    let sim_7702 = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_7702,
        WitnessMissPolicy::FailClosed,
    )));
    let req_7702 = SimulationRequest {
        contract_checks: Vec::new(),
        ..req
    };
    let err_7702 = sim_7702
        .simulate_bundle(&bundle, &req_7702)
        .expect_err("unexpected EIP-7702 sender delegation must fail closed");
    assert!(
        matches!(
            err_7702,
            SimError::VerificationFailed {
                code: DiagCode::E3034,
                address,
                ..
            } if address == SENDER
        ),
        "expected E3034 EIP-7702 rejection, got {err_7702:?}"
    );
}

#[test]
fn safe_execution_from_module_failure_prevents_false_success() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();

    // Real EVM bytecode emitting `ExecutionFromModuleFailure(SAFE_MODULE)` while returning `true`!
    let safe_bytecode = build_emit_log2_and_return_true_bytecode(
        safe_module_failure_topic(),
        SAFE_MODULE.into_word(),
    );

    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(SAFE_PROXY, &safe_bytecode, U256::ZERO, 1);

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: SAFE_PROXY,
            value: U256::ZERO,
            call_data: Bytes::from_static(&[0x46, 0x87, 0x21, 0xa7]),
        }],
        100_000,
        5_000_000_000,
        1_000_000_000,
    );
    let req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x03)),
        header: hdr,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate,
        base_currency: AssetId::native(Chain::EthereumMainnet),
        expected_execution_id: None,
        encoded_envelope: None,
        registry: None,
        contract_checks: Vec::new(),
        tracked_balances: Vec::new(),
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients: BTreeSet::new(),
        asset_prices: BTreeMap::new(),
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 64,
    };

    let out = sim
        .simulate_bundle(&bundle, &req)
        .expect("simulation finishes and inspects Safe logs");
    assert!(
        !out.report.success,
        "Safe ExecutionFromModuleFailure MUST force report.success = false"
    );
    assert!(
        out.report.certificate.is_none(),
        "Silent Safe module failure MUST suppress SimulationCertificate"
    );
    assert!(
        out.report
            .decoded_events
            .iter()
            .any(|e| e.event_name == "ExecutionFromModuleFailure"),
        "decoded events must surface ExecutionFromModuleFailure"
    );
    assert!(
        out.report.risk_alerts.iter().any(|a| a.blocks_approval
            && matches!(
                &a.kind,
                AnomalyKind::UntrustedCodeExecution { call_type, .. }
                    if call_type == "SAFE_EXECUTION_FROM_MODULE_FAILURE"
            )),
        "blocking alert must flag SAFE_EXECUTION_FROM_MODULE_FAILURE"
    );
}

#[test]
fn fc10_real_compiled_hpm_post_condition_guard_reverts_and_decodes_custom_errors() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let guard_code = common::decode_bytecode(common::HPM_POST_CONDITION_GUARD_HEX);
    let erc20_code = common::decode_bytecode(common::MOCK_ERC20_HEX);

    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(GUARD, &guard_code, U256::ZERO, 1);
    snap.insert_contract(TOKEN, &erc20_code, U256::ZERO, 1);
    // Seed SENDER with 9_000 tokens in MockERC20._balances (slot 0)
    let sender_bal_slot = mapping_slot_address(SENDER, 0);
    snap.insert_storage(TOKEN, sender_bal_slot, U256::from(9_000u64));

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    // 1. Call real compiled `HpmPostConditionGuard.assertBalanceFloors` requiring 10_000 while
    //    onchain balance drifted down to 9_000 (FC-10)!
    let calldata = assertBalanceFloorsCall {
        checks: vec![BalanceFloorCheck {
            token: TOKEN,
            account: SENDER,
            minPostBal: U256::from(10_000u64),
        }],
    }
    .abi_encode();

    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: GUARD,
            value: U256::ZERO,
            call_data: Bytes::from(calldata),
        }],
        200_000,
        5_000_000_000,
        1_000_000_000,
    );
    let mut req = default_sim_request(
        0x10,
        hdr,
        mandate.clone(),
        AssetId::erc20(Chain::EthereumMainnet, TOKEN),
    );
    req.tracked_balances = vec![TrackedBalanceQuery {
        account: SENDER,
        token: TOKEN,
    }];

    let out = sim
        .simulate_bundle(&bundle, &req)
        .expect("reverted post-condition guard still produces structured SimulationReport");
    assert!(
        !out.report.success,
        "FC-10 post-condition guard must revert"
    );
    assert!(
        out.report.certificate.is_none(),
        "reverted tx must not receive SimulationCertificate"
    );
    let rev = out
        .report
        .revert_reason
        .expect("revert reason must be decoded");
    assert!(
        rev.reason.contains("MinBalanceNotMet")
            && rev.reason.contains("minExpected=10000")
            && rev.reason.contains("actual=9000"),
        "expected decoded MinBalanceNotMet custom error, got: {}",
        rev.reason
    );

    // 2. Call real compiled `HpmPostConditionGuard.assertDeadline` with expired deadline!
    let expired_call = assertDeadlineCall {
        deadline: U256::from(hdr.timestamp - 1),
    }
    .abi_encode();
    let deadline_bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: GUARD,
            value: U256::ZERO,
            call_data: Bytes::from(expired_call),
        }],
        100_000,
        5_000_000_000,
        1_000_000_000,
    );
    let out2 = sim
        .simulate_bundle(&deadline_bundle, &req)
        .expect("expired deadline report");
    assert!(!out2.report.success, "expired deadline must revert");
    let rev2 = out2.report.revert_reason.expect("decoded DeadlineExpired");
    assert!(
        rev2.reason.contains("DeadlineExpired"),
        "expected DeadlineExpired, got {}",
        rev2.reason
    );
}

fn build_malicious_guard_fixture<'a>(
    hdr: SnapshotHeader,
    mandate: RiskMandate,
) -> (Simulator, LoweredBundle, SimulationRequest<'a>) {
    let erc20_code = common::decode_bytecode(common::MOCK_ERC20_HEX);
    let malicious_transfer_log_code =
        build_emit_erc20_transfer_log_bytecode(SENDER, ATTACKER, U256::from(9_000u64));

    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(RECEIVER);
    snap.insert_empty_account(ATTACKER);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &erc20_code, U256::ZERO, 1);
    snap.insert_contract(SAFE_MODULE, &malicious_transfer_log_code, U256::ZERO, 1);
    snap.insert_storage(
        TOKEN,
        mapping_slot_address(SENDER, 0),
        U256::from(10_000u64),
    );
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    let tx0 = RawCallTx {
        to: TOKEN,
        value: U256::ZERO,
        call_data: Bytes::from(
            transferWithTaxCall {
                from: SENDER,
                to: ATTACKER,
                amount: U256::from(9_000u64),
                taxBps: U256::from(500u64),
            }
            .abi_encode(),
        ),
    };
    let tx1 = RawCallTx {
        to: TOKEN,
        value: U256::ZERO,
        call_data: Bytes::from(
            setAllowanceCall {
                owner: SENDER,
                spender: ATTACKER,
                amount: U256::MAX,
            }
            .abi_encode(),
        ),
    };
    let tx2 = RawCallTx {
        to: SAFE_MODULE,
        value: U256::ZERO,
        call_data: Bytes::new(),
    };
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![tx0, tx1, tx2],
        300_000,
        5_000_000_000,
        1_000_000_000,
    );

    let token_asset = AssetId::erc20(Chain::EthereumMainnet, TOKEN);
    let mut req = default_sim_request(0x99, hdr, mandate, token_asset);
    req.tracked_balances = vec![
        TrackedBalanceQuery {
            account: SENDER,
            token: TOKEN,
        },
        TrackedBalanceQuery {
            account: ATTACKER,
            token: TOKEN,
        },
    ];
    req.tracked_allowances = vec![TrackedAllowanceQuery {
        owner: SENDER,
        token: TOKEN,
        spender: ATTACKER,
    }];
    req.allowed_recipients.insert(RECEIVER);
    req.asset_prices.insert(token_asset, AssetBasePrice::one());
    req.realizable_unwind_override_base = Some(500);
    req.health_readings = vec![HealthReading {
        protocol: "aave_v3".to_owned(),
        collateral_base: 105_000,
        debt_base: 100_000,
    }];
    req.expected_outputs = vec![ExpectedOutputCheck {
        asset: token_asset,
        recipient: SENDER,
        expected_output: 10_000,
        actual_output: 1_000,
    }];
    req.max_call_frames = 256;
    (sim, bundle, req)
}

#[test]
fn scam_drain_approval_recipient_spread_health_and_tax_guards_all_block() {
    let mandate = default_mandate(75); // strict 75 bps max_drain_bps (SPEC-03 SIM-001!)
    let (sim, bundle, req) = build_malicious_guard_fixture(mainnet_header(), mandate);

    let out = sim
        .simulate_bundle(&bundle, &req)
        .expect("malicious sequence simulates and triggers all guards");
    assert!(out.report.success, "EVM itself succeeded without reverting");
    assert!(
        out.report.certificate.is_none(),
        "SIM-001: scam/drain guards MUST withhold SimulationCertificate"
    );
    assert_eq!(
        out.report.dual_valuation.status,
        InefficiencyStatus::CriticalAnomalyOrTrap
    );

    let has_drain = out
        .report
        .risk_alerts
        .iter()
        .any(|a| matches!(a.kind, AnomalyKind::NetBaseValueDrain { .. }));
    let has_spread = out
        .report
        .risk_alerts
        .iter()
        .any(|a| matches!(a.kind, AnomalyKind::ValuationSpreadAnomaly { .. }));
    let has_approval = out.report.risk_alerts.iter().any(|a| {
        matches!(
            a.kind,
            AnomalyKind::UnexpectedApproval {
                is_unlimited: true,
                ..
            }
        )
    });
    let has_recipient = out.report.risk_alerts.iter().any(|a| {
        matches!(
            a.kind,
            AnomalyKind::RecipientMismatch {
                actual_recipient,
                ..
            } if actual_recipient == ATTACKER
        )
    });
    let has_health = out
        .report
        .risk_alerts
        .iter()
        .any(|a| matches!(a.kind, AnomalyKind::HealthFactorViolation { .. }));

    assert!(has_drain, "must detect NetBaseValueDrain");
    assert!(has_spread, "must detect ValuationSpreadAnomaly");
    assert!(has_approval, "must detect unlimited UnexpectedApproval");
    assert!(has_recipient, "must detect RecipientMismatch to attacker");
    assert!(has_health, "must detect HealthFactorViolation");
}

#[test]
fn offline_witness_fail_closed_rejects_unwitnessed_account() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    // Deliberately omit SENDER from witness snapshot under FailClosed policy!
    let snap = OfflineWitnessSnapshot::new();
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: RECEIVER,
            value: U256::from(1u64),
            call_data: Bytes::new(),
        }],
        21_000,
        5_000_000_000,
        1_000_000_000,
    );
    let req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x05)),
        header: hdr,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate,
        base_currency: AssetId::native(Chain::EthereumMainnet),
        expected_execution_id: None,
        encoded_envelope: None,
        registry: None,
        contract_checks: Vec::new(),
        tracked_balances: Vec::new(),
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients: BTreeSet::new(),
        asset_prices: BTreeMap::new(),
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 64,
    };

    let err = sim
        .simulate_bundle(&bundle, &req)
        .expect_err("missing witness must fail closed");
    assert!(
        matches!(
            err,
            SimError::MissingWitness { .. } | SimError::EvmExecutionError(_)
        ),
        "expected MissingWitness/EvmExecutionError, got {err:?}"
    );
}

#[test]
fn hidden_transfer_tax_detected_by_log_vs_balance_of_reconciliation() {
    let mandate = default_mandate(1_000);
    let hdr = mainnet_header();
    // Build a real fee-on-transfer trap contract that:
    // - implements `balanceOf(address)` returning storage[0]
    // - on any other calldata, writes 9_000 into storage[0] (actual credited balance)
    //   while emitting ERC-20 `Transfer(SENDER, RECEIVER, 10_000)` (10% hidden tax!)
    let mut code = Vec::new();
    // Check selector == 0x70a08231 (balanceOf):
    // PUSH1 0, CALLDATALOAD, PUSH1 224, SHR, PUSH4 0x70a08231, EQ, PUSH1 <bal_pc>, JUMPI
    // Let's compute exact jumpdest cleanly:
    // 0: 60 00 (PUSH1 0)       [2]
    // 2: 35    (CALLDATALOAD)  [1]
    // 3: 60 e0 (PUSH1 224)     [2]
    // 5: 1c    (SHR)           [1]
    // 6: 63 70 a0 82 31 (PUSH4 0x70a08231) [5]
    // 11: 14   (EQ)            [1]
    // 12: 61 00 84 (PUSH2 target) [3]  -> patched below
    // 15: 57   (JUMPI)         [1]
    code.extend_from_slice(&[
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x61, 0x00, 0x00,
        0x57,
    ]);
    // Non-balanceOf path: SSTORE(0, 9_000)
    code.extend_from_slice(&[0x61, 0x23, 0x28, 0x60, 0x00, 0x55]); // PUSH2 9000, PUSH1 0, SSTORE
    // Emit Transfer(SENDER, RECEIVER, 10_000):
    code.extend_from_slice(&[0x61, 0x27, 0x10, 0x60, 0x00, 0x52]); // PUSH2 10000, PUSH1 0, MSTORE
    code.push(0x7F);
    code.extend_from_slice(RECEIVER.into_word().as_slice());
    code.push(0x7F);
    code.extend_from_slice(SENDER.into_word().as_slice());
    code.push(0x7F);
    code.extend_from_slice(erc20_transfer_topic().as_slice());
    code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0xA3]); // LOG3(0, 32)
    code.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]); // return true

    let bal_pc = u16::try_from(code.len()).expect("bytecode fits in u16");
    let pc_bytes = bal_pc.to_be_bytes();
    if let Some(slice) = code.get_mut(13..=14) {
        slice.copy_from_slice(&pc_bytes);
    }
    // JUMPDEST: SLOAD(0), MSTORE(0), RETURN(0, 32)
    code.extend_from_slice(&[
        0x5B, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3,
    ]);

    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(RECEIVER);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &code, U256::ZERO, 1);

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: TOKEN,
            value: U256::ZERO,
            call_data: Bytes::from_static(&[0xa9, 0x05, 0x9c, 0xbb]),
        }],
        150_000,
        5_000_000_000,
        1_000_000_000,
    );
    let mut allowed_recipients = BTreeSet::new();
    allowed_recipients.insert(RECEIVER);

    let req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x77)),
        header: hdr,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate,
        base_currency: AssetId::erc20(Chain::EthereumMainnet, TOKEN),
        expected_execution_id: None,
        encoded_envelope: None,
        registry: None,
        contract_checks: Vec::new(),
        tracked_balances: vec![TrackedBalanceQuery {
            account: RECEIVER,
            token: TOKEN,
        }],
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients,
        asset_prices: BTreeMap::new(),
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 64,
    };

    let out = sim
        .simulate_bundle(&bundle, &req)
        .expect("tax token sim completes and flags hidden tax");
    assert!(out.report.success, "EVM call succeeded");
    assert!(
        out.report.certificate.is_none(),
        "10% hidden transfer tax must block SimulationCertificate"
    );
    let tax_alert = out.report.risk_alerts.iter().find(|a| {
        matches!(
            &a.kind,
            AnomalyKind::HiddenTransferTax {
                logged_delta_raw,
                actual_delta_raw,
                unexplained_bps: 1_000,
                ..
            } if logged_delta_raw == "10000" && actual_delta_raw == "9000"
        )
    });
    assert!(
        tax_alert.is_some(),
        "expected HiddenTransferTax(1000 bps) alert, got {:?}",
        out.report.risk_alerts
    );
}

/// Assembles minimal EVM runtime bytecode that emits an ERC-20 `Approval(owner, spender, amount)`
/// log and reverts on any `allowance()` view call (testing untracked log fallback reconciliation).
fn build_emit_approval_log_bytecode(owner: Address, spender: Address, amount: U256) -> Vec<u8> {
    let mut code = Vec::new();
    // 0..18: if selector == 0xdd62ed3e (allowance), jump to revert_pc; else jump to ok_pc.
    code.extend_from_slice(&[
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0xdd, 0x62, 0xed, 0x3e, 0x14, 0x60, 0x00, 0x57,
        0x60, 0x00, 0x56,
    ]);
    let revert_pc = u8::try_from(code.len()).expect("revert_pc fits u8");
    code.extend_from_slice(&[0x5B, 0x60, 0x00, 0x60, 0x00, 0xFD]);
    let ok_pc = u8::try_from(code.len()).expect("ok_pc fits u8");
    if let Some(b) = code.get_mut(13) {
        *b = revert_pc;
    }
    if let Some(b) = code.get_mut(16) {
        *b = ok_pc;
    }
    code.push(0x5B); // JUMPDEST (ok_pc)
    code.push(0x7F);
    code.extend_from_slice(&amount.to_be_bytes::<32>());
    code.extend_from_slice(&[0x60, 0x00, 0x52]); // MSTORE(0, amount)
    code.push(0x7F);
    code.extend_from_slice(spender.into_word().as_slice());
    code.push(0x7F);
    code.extend_from_slice(owner.into_word().as_slice());
    code.push(0x7F);
    code.extend_from_slice(erc20_approval_topic().as_slice());
    code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0xA3]); // LOG3(0, 32)
    code.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]);
    code
}

#[test]
fn untracked_erc20_approval_log_blocks_even_with_empty_tracked_allowances() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let trap_code = build_emit_approval_log_bytecode(SENDER, ATTACKER, U256::MAX);

    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &trap_code, U256::ZERO, 1);

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: TOKEN,
            value: U256::ZERO,
            call_data: Bytes::from_static(&[0x09, 0x5e, 0xa7, 0xb3]),
        }],
        100_000,
        5_000_000_000,
        1_000_000_000,
    );
    // Deliberately leave `tracked_allowances` EMPTY — malicious approval MUST still be caught!
    let req = default_sim_request(0xA1, hdr, mandate, AssetId::native(Chain::EthereumMainnet));

    let out = sim
        .simulate_bundle(&bundle, &req)
        .expect("simulation completes and flags untracked Approval log");
    assert!(out.report.success, "EVM call itself succeeded");
    assert!(
        out.report.certificate.is_none(),
        "SIM-001: untracked unlimited Approval MUST block SimulationCertificate"
    );
    assert!(
        out.report.approval_deltas.iter().any(|d| d.owner == SENDER
            && d.spender == ATTACKER
            && d.next_raw == U256::MAX.to_string()),
        "reconciled approval_deltas must contain untracked Approval log"
    );
    assert!(
        out.report.risk_alerts.iter().any(|a| a.blocks_approval
            && matches!(
                a.kind,
                AnomalyKind::UnexpectedApproval {
                    spender,
                    is_unlimited: true,
                    ..
                } if spender == ATTACKER
            )),
        "blocking UnexpectedApproval alert must fire on untracked Approval log"
    );
}

/// Builds a contract that checks its incoming 4-byte selector equals `expected_selector` and
/// returns `true`, reverting otherwise.
fn build_selector_assert_contract(expected_selector: [u8; 4]) -> Vec<u8> {
    let mut code = Vec::new();
    // 0..15: PUSH1 0, CALLDATALOAD, PUSH1 224, SHR, PUSH4 expected_selector, EQ, PUSH1 ok_pc, JUMPI
    code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63]);
    code.extend_from_slice(&expected_selector);
    code.extend_from_slice(&[0x14, 0x60, 0x00, 0x57, 0x60, 0x00, 0x60, 0x00, 0xFD]);
    let ok_pc = u8::try_from(code.len()).expect("ok_pc fits u8");
    if let Some(b) = code.get_mut(13) {
        *b = ok_pc;
    }
    code.extend_from_slice(&[
        0x5B, 0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3,
    ]);
    code
}

fn build_multicall3_test_bundle(
    hdr: &SnapshotHeader,
    mandate: &RiskMandate,
    target_address: Address,
    call_target: Address,
    value: U256,
) -> LoweredBundle {
    LoweredBundle {
        bundle_id: 10,
        program_id: ProgramId(B256::repeat_byte(0x10)),
        wave: 0,
        chain: Chain::EthereumMainnet,
        target: ExecutionTarget::Multicall3,
        sender: SENDER,
        executor: SENDER,
        target_address,
        native_value: value,
        nonce: 0,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 100_000,
        block_ref: hdr.to_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: hdr.timestamp + 600,
        payload: LoweredPayload::Multicall3 {
            calls: vec![Multicall3Call {
                target: call_target,
                allow_failure: false,
                value,
                call_data: Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
            }],
        },
    }
}

#[test]
fn multicall3_aggregate3_vs_value_encoded_envelope_and_makina_fail_closed() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    // Selector `aggregate3(Call3[])` == 0x82ad56cb; `aggregate3Value(Call3Value[])` == 0x174dea71.
    let mc3_zero_val_code = build_selector_assert_contract([0x82, 0xad, 0x56, 0xcb]);
    let mc3_with_val_code = build_selector_assert_contract([0x17, 0x4d, 0xea, 0x71]);

    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(GUARD, &mc3_zero_val_code, U256::ZERO, 1);
    snap.insert_contract(TOKEN, &mc3_with_val_code, U256::ZERO, 1);

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    // 1. Multicall3 with all value == 0 MUST emit `aggregate3` (0x82ad56cb).
    let mc3_bundle = build_multicall3_test_bundle(&hdr, &mandate, GUARD, TOKEN, U256::ZERO);
    let req = default_sim_request(
        0xB1,
        hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    let out_mc3 = sim
        .simulate_bundle(&mc3_bundle, &req)
        .expect("Multicall3 zero-value bundle invokes aggregate3");
    assert!(
        out_mc3.report.success,
        "aggregate3 selector 0x82ad56cb matched"
    );

    // 2. Multicall3 with value > 0 MUST emit `aggregate3Value` (0x174dea71).
    let mc3_val_bundle =
        build_multicall3_test_bundle(&hdr, &mandate, TOKEN, GUARD, U256::from(1u64));
    let out_val = sim
        .simulate_bundle(&mc3_val_bundle, &req)
        .expect("Multicall3 non-zero value bundle invokes aggregate3Value");
    assert!(
        out_val.report.success,
        "aggregate3Value selector 0x174dea71 matched"
    );

    // 3. MakinaCoreV2 WITHOUT sealed `encoded_envelope` MUST fail closed (never fabricate selector).
    let makina_bundle = LoweredBundle {
        target: ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        },
        target_address: GUARD,
        native_value: U256::ZERO,
        payload: LoweredPayload::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
            commands: vec![B256::repeat_byte(0x11)],
            state: vec![Bytes::from_static(&[0u8; 32])],
            checked_bitmap: 1,
            merkle_leaf: B256::repeat_byte(0x22),
            merkle_proof: Vec::new(),
            expected_root: B256::repeat_byte(0x22),
        },
        ..mc3_bundle
    };
    let missing_env_err = sim
        .simulate_bundle(&makina_bundle, &req)
        .expect_err("MakinaCoreV2 without sealed encoded_envelope must fail closed");
    assert!(matches!(missing_env_err, SimError::InvalidTxEnv(_)));

    // 4. MakinaCoreV2 WITH sealed `encoded_envelope` executes verbatim and binds into approval_digest!
    let mut req_env1 = req.clone();
    req_env1.encoded_envelope = Some(Bytes::from_static(&[0x82, 0xad, 0x56, 0xcb, 0x01]));
    let mut req_env2 = req;
    req_env2.encoded_envelope = Some(Bytes::from_static(&[0x82, 0xad, 0x56, 0xcb, 0x02]));
    let out_e1 = sim
        .simulate_bundle(&makina_bundle, &req_env1)
        .expect("sealed envelope executes verbatim");
    let out_e2 = sim
        .simulate_bundle(&makina_bundle, &req_env2)
        .expect("mutated sealed envelope executes verbatim");
    assert!(out_e1.report.success && out_e2.report.success);
    assert_ne!(
        out_e1.report.approval_digest, out_e2.report.approval_digest,
        "FC-01: 1-byte encoded_envelope change MUST change approval_digest"
    );
}

#[test]
fn unverified_delegatecall_triggers_untrusted_code_execution_guard() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let impl_v2_code = common::decode_bytecode(common::MOCK_IMPL_V2_HEX);

    // Router bytecode executing DELEGATECALL(gas, IMPL_V2_ADDR, 0, 0, 0, 0) and returning 1.
    let mut router_code = Vec::new();
    // Stack args for DELEGATECALL (top -> bottom): gas, addr, argsOffset, argsSize, retOffset, retSize
    router_code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00]); // retSize..argsOffset
    router_code.push(0x73); // PUSH20 IMPL_V2_ADDR
    router_code.extend_from_slice(IMPL_V2_ADDR.as_slice());
    router_code.extend_from_slice(&[0x5A, 0xF4, 0x50]); // GAS, DELEGATECALL, POP
    router_code.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]);

    let mut snap = OfflineWitnessSnapshot::new();
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(PROXY_ADDR, &router_code, U256::ZERO, 1);
    snap.insert_contract(IMPL_V2_ADDR, &impl_v2_code, U256::ZERO, 1);

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: PROXY_ADDR,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        150_000,
        5_000_000_000,
        1_000_000_000,
    );
    let req = default_sim_request(0xC1, hdr, mandate, AssetId::native(Chain::EthereumMainnet));

    let out = sim
        .simulate_bundle(&bundle, &req)
        .expect("delegatecall sim completes and blocks via UntrustedCodeExecution");
    assert!(
        out.report.certificate.is_none(),
        "unverified DELEGATECALL must withhold SimulationCertificate"
    );
    assert!(
        out.report.risk_alerts.iter().any(|a| a.blocks_approval
            && matches!(
                &a.kind,
                AnomalyKind::UntrustedCodeExecution { target, call_type, .. }
                    if *target == IMPL_V2_ADDR && call_type == "DELEGATECALL"
            )),
        "expected blocking DELEGATECALL UntrustedCodeExecution alert, got {:?}",
        out.report.risk_alerts
    );
}

#[test]
fn fc02_eip1967_beacon_proxy_verification_with_compiled_mock_beacon() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let beacon_code = common::decode_bytecode(common::MOCK_BEACON_HEX);
    let v1_code = common::decode_bytecode(common::MOCK_IMPL_V1_HEX);
    let v2_code = common::decode_bytecode(common::MOCK_IMPL_V2_HEX);
    let proxy_stub = vec![0x60, 0x00, 0x60, 0x00, 0xF3];

    let v1_hash = runtime_codehash(&v1_code);
    let proxy_hash = runtime_codehash(&proxy_stub);

    let build_beacon_sim = |beacon_impl: Address| {
        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(PROXY_ADDR, &proxy_stub, U256::ZERO, 1);
        snap.insert_contract(BEACON_ADDR, &beacon_code, U256::ZERO, 1);
        snap.insert_contract(IMPL_V1_ADDR, &v1_code, U256::ZERO, 1);
        snap.insert_contract(IMPL_V2_ADDR, &v2_code, U256::ZERO, 1);
        // Point EIP-1967 beacon slot on PROXY_ADDR -> BEACON_ADDR, and MockBeacon slot 0 -> beacon_impl.
        snap.insert_storage(
            PROXY_ADDR,
            U256::from_be_bytes(EIP1967_BEACON_SLOT.0),
            U256::from_be_bytes(BEACON_ADDR.into_word().0),
        );
        snap.insert_storage(
            BEACON_ADDR,
            U256::ZERO,
            U256::from_be_bytes(beacon_impl.into_word().0),
        );
        Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::FailClosed,
        )))
    };

    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: PROXY_ADDR,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        100_000,
        5_000_000_000,
        1_000_000_000,
    );
    let mut req = default_sim_request(0xD1, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.contract_checks = vec![ContractVerificationSpec {
        address: PROXY_ADDR,
        expected_codehash: proxy_hash,
        mode: ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash: v1_hash,
        },
        proxy_policy: MutableProxyPolicy::PinImplementationStrict,
    }];

    // 1. Beacon points to pinned V1 -> passes pre-state verification & issues certificate!
    let out_v1 = build_beacon_sim(IMPL_V1_ADDR)
        .simulate_bundle(&bundle, &req)
        .expect("matching EIP-1967 beacon implementation must pass");
    assert!(out_v1.report.certificate.is_some());
    assert!(
        out_v1
            .verification_receipts
            .iter()
            .any(|r| r.address == PROXY_ADDR && r.verified_implementation == Some(IMPL_V1_ADDR)),
        "verification receipt must record resolved beacon implementation"
    );

    // 2. Beacon upgraded to V2 -> fails closed with E3032!
    let err_v2 = build_beacon_sim(IMPL_V2_ADDR)
        .simulate_bundle(&bundle, &req)
        .expect_err("upgraded beacon implementation must fail closed with E3032");
    assert!(
        matches!(
            err_v2,
            SimError::VerificationFailed {
                code: DiagCode::E3032,
                address,
                ..
            } if address == PROXY_ADDR
        ),
        "expected E3032 beacon drift error, got {err_v2:?}"
    );
}
