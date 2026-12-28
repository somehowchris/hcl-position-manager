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
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;

use alloy_primitives::{Address, B256, U256, address, keccak256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::{
    AnomalyKind, AssetId, BorrowAuthority, Bps, Chain, DiagCode, ExecutionTarget, HealthBand,
    InefficiencyStatus, MakinaDialect, MandateMode, MetamorphicPolicy, PlanId, ProgramId,
    ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{
    LoweredBundle, LoweredPayload, MakinaCaliberDispatch, MakinaCaliberEntrypoint, Multicall3Call,
    PostConditionCommitment, RawCallTx, SealedCodePin, SealedProxyExpectation, SealedTxEnvelope,
};
use hpm_kernel::{ApprovalCheckResult, ReceiptGate};
use hpm_registry::{
    ContractRegistry, EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, ManifestFile,
    MutableProxyPolicy, ProxyVerificationMode, eip7702_designator_bytes,
    eip7702_designator_codehash,
};
use hpm_rpc::{ErpcClient, ErpcConfig, PinnedGasQuote, RollupDaModel, SnapshotHeader};
use hpm_sim::{
    AssetBasePrice, BASE_BERYL_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT,
    BASE_OPERATOR_FEE_VAULT, BaseL1FeeConfig, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
    ChainSimulator, ContractVerificationSpec, ErpcForkDb, ExpectedOutputCheck, HealthCheckStage,
    HealthReading, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb, OfflineWitnessSnapshot,
    PostConditionEnforcement, ProtocolHealthProbe, RegistryEnforcement, SimBackendDb, SimError,
    SimulationBlockMode, SimulationRequest, Simulator, TrackedAllowanceQuery, TrackedBalanceQuery,
    WitnessMissPolicy, erc20_approval_topic, erc20_transfer_topic, runtime_codehash,
    safe_module_failure_topic, verify_certificate_against_bundle,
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
    #[derive(Default)]
    struct TestCaliberInstruction {
        uint256 positionId;
        bool isDebt;
        uint256 groupId;
        uint8 instructionType;
        address[] affectedTokens;
        address[] positionTokens;
        bytes32[] commands;
        bytes[] state;
        uint128 stateBitmap;
        bytes32[] merkleProof;
    }
    function accountForPosition(TestCaliberInstruction instruction) external;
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
    struct BeaconCodehashCheck {
        address proxy;
        bytes32 expectedProxyHash;
        bytes4 beaconLookupSelector;
        address expectedBeacon;
        bytes32 expectedBeaconHash;
        bytes32 expectedImplHash;
    }
    struct DiamondFacetCheck {
        address diamond;
        bytes4 selector;
        bytes32 expectedFacetHash;
    }
    struct MaxSpendCheck {
        address token;
        address account;
        uint256 preBalance;
        uint256 maxSpend;
    }
    struct BalanceDeltaCheck {
        address token;
        address account;
        uint256 preBalance;
        uint256 minIncrease;
        uint256 maxDecrease;
    }
    struct AaveHealthCheck {
        address pool;
        address account;
        uint256 minHealthFactor;
        uint256 maxTotalDebtBase;
    }
    struct CompoundLiquidityCheck {
        address comptroller;
        address account;
        uint256 minLiquidity;
        uint256 maxShortfall;
    }
    struct DebtTokenCapCheck {
        address debtToken;
        address account;
        uint256 maxDebtBalance;
    }
    struct PostConditionBundle {
        uint256 deadline;
        CodehashCheck[] codeChecks;
        BeaconCodehashCheck[] beaconChecks;
        DiamondFacetCheck[] diamondChecks;
        BalanceFloorCheck[] balanceFloors;
        MaxSpendCheck[] maxSpends;
        BalanceDeltaCheck[] balanceDeltas;
        ZeroAllowanceCheck[] zeroAllowances;
        AaveHealthCheck[] aaveHealthChecks;
        CompoundLiquidityCheck[] compoundLiquidityChecks;
        DebtTokenCapCheck[] debtTokenCaps;
    }
    function assertBalanceFloors(BalanceFloorCheck[] calldata checks) external view;
    function assertDeadline(uint256 deadline) external view;
    function assertZeroAllowances(ZeroAllowanceCheck[] calldata checks) external view;
    function assertCodehashes(
        CodehashCheck[] calldata codeChecks,
        BeaconCodehashCheck[] calldata beaconChecks,
        DiamondFacetCheck[] calldata diamondChecks
    ) external view;
    function assertPostConditions(PostConditionBundle calldata bundle) external view;
    struct SnapshotMaxSpendCheck {
        address token;
        address account;
        uint256 maxSpend;
    }
    struct SnapshotBalanceDeltaCheck {
        address token;
        address account;
        uint256 minIncrease;
        uint256 maxDecrease;
    }
    struct SnapshotPostConditionBundle {
        uint256 deadline;
        CodehashCheck[] codeChecks;
        BeaconCodehashCheck[] beaconChecks;
        DiamondFacetCheck[] diamondChecks;
        BalanceFloorCheck[] balanceFloors;
        SnapshotMaxSpendCheck[] snapshotMaxSpends;
        SnapshotBalanceDeltaCheck[] snapshotBalanceDeltas;
        ZeroAllowanceCheck[] zeroAllowances;
        AaveHealthCheck[] aaveHealthChecks;
        CompoundLiquidityCheck[] compoundLiquidityChecks;
        DebtTokenCapCheck[] debtTokenCaps;
    }
    function snapshotBalances(address account, address[] calldata tokens) external;
    function assertSnapshotMaxSpends(SnapshotMaxSpendCheck[] calldata checks) external view;
    function assertSnapshotBalanceDeltas(SnapshotBalanceDeltaCheck[] calldata checks) external view;
    function assertSnapshotPostConditions(SnapshotPostConditionBundle calldata bundle) external view;
    function approve(address spender, uint256 amount) external returns (bool);
    function increaseAllowance(address spender, uint256 addedValue) external returns (bool);
    function execute(bytes32[] calldata commands, bytes[] memory state) external payable returns (bytes[] memory);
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
        prevrandao: Some(B256::repeat_byte(0x77)),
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
        prevrandao: Some(B256::repeat_byte(0x88)),
    }
}

fn test_registry() -> &'static ContractRegistry {
    static REGISTRY: OnceLock<ContractRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        // All tests using `test_registry()` target synthetic test addresses (0 of 201 workspace
        // manifest entries match); manifest-pinned proxy tests build a dedicated inline manifest
        // via `load_test_eip1967_manifest_registry`. Building an empty manifest avoids parsing 201
        // ABI JSON files on every `nextest` process while keeping `RequireManifestForCertification`
        // and `SimulationCertificate` generation 100% identical.
        let manifest = ManifestFile {
            schema_version: "1.0.0".to_owned(),
            hash_algorithm: "sha256".to_owned(),
            codehash_algorithm: "keccak256".to_owned(),
            verification_policy: "rpc-only-codehash-plus-sourcify-abi".to_owned(),
            verified_blocks: BTreeMap::new(),
            standards: Vec::new(),
            contracts: Vec::new(),
        };
        ContractRegistry::from_manifest(Path::new("."), &manifest)
            .expect("build empty test contract registry")
    })
}

fn default_sim_request(
    plan_tag: u8,
    header: SnapshotHeader,
    mandate: RiskMandate,
    base_currency: AssetId,
) -> SimulationRequest<'static> {
    let prevrandao = header.prevrandao.unwrap_or(B256::ZERO);
    SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(plan_tag)),
        header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        prevrandao,
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate,
        base_currency,
        expected_execution_id: None,
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::RequireManifestForCertification,
        registry: Some(test_registry()),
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
    let total_val = txs
        .iter()
        .fold(U256::ZERO, |acc, t| acc.saturating_add(t.value));
    let sealed_txs: Vec<SealedTxEnvelope> = txs
        .iter()
        .enumerate()
        .map(|(idx, t)| SealedTxEnvelope {
            to: t.to,
            value: t.value,
            nonce: u64::try_from(idx).unwrap_or(0),
            data: t.call_data.clone(),
        })
        .collect();
    LoweredBundle {
        bundle_id: 1,
        program_id: ProgramId(B256::repeat_byte(0x10)),
        wave: 0,
        chain: header.chain,
        target: ExecutionTarget::RawCalldata,
        sender: SENDER,
        executor: SENDER,
        target_address: first_to,
        native_value: total_val,
        nonce: 0,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        gas_limit,
        block_ref: header.to_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: header.timestamp + 600,
        transactions: sealed_txs,
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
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
    let mut eth_snap = OfflineWitnessSnapshot::pinned_to(eth_hdr);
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
    let mut base_snap = OfflineWitnessSnapshot::pinned_to(base_hdr);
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
    for chain in [Chain::Optimism, Chain::ArbitrumOne] {
        let header = SnapshotHeader { chain, ..base_hdr };
        let simulator = ChainSimulator::for_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .unwrap();
        assert_eq!(simulator.chain(), chain);
    }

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
    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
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
    let approved_digest = cert.approval_digest;

    assert_eq!(
        verify_certificate_against_bundle(
            &cert,
            &bundle,
            approved_digest,
            hdr.timestamp + 100,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::Approved
    );
    assert_eq!(
        verify_certificate_against_bundle(
            &cert,
            &bundle,
            approved_digest,
            hdr.timestamp + 601,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::Expired
    );
    assert_eq!(
        verify_certificate_against_bundle(
            &cert,
            &bundle,
            approved_digest,
            hdr.timestamp + 100,
            ReceiptGate::Pending
        ),
        ApprovalCheckResult::PendingReceipt
    );
    assert_eq!(
        verify_certificate_against_bundle(
            &cert,
            &bundle,
            B256::repeat_byte(0xFE),
            hdr.timestamp + 100,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::DigestMismatch
    );
    assert_fc01_cert_rejects_metadata_and_byte_tampering(&sim, &req, &cert, bundle, &hdr);
}

fn assert_fc01_cert_rejects_metadata_and_byte_tampering(
    sim: &Simulator,
    req: &SimulationRequest<'_>,
    cert: &hpm_domain::SimulationCertificate,
    bundle: LoweredBundle,
    hdr: &SnapshotHeader,
) {
    let approved_digest = cert.approval_digest;
    let mut forged_cert = cert.clone();
    forged_cert.expires_at_unix_secs += 3_600;
    assert_eq!(
        verify_certificate_against_bundle(
            &forged_cert,
            &bundle,
            approved_digest,
            hdr.timestamp + 100,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::DigestMismatch,
        "FC-01: extending certificate expiry must fail digest verification"
    );
    let mut zero_digest_cert = cert.clone();
    zero_digest_cert.approval_digest = B256::ZERO;
    assert_eq!(
        verify_certificate_against_bundle(
            &zero_digest_cert,
            &bundle,
            B256::ZERO,
            hdr.timestamp + 100,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::DigestMismatch,
        "FC-01: zero approval digest must be rejected fail-closed"
    );

    let mut tampered = bundle;
    tampered.transactions = vec![SealedTxEnvelope {
        to: ATTACKER,
        value: U256::from(1_000_000u64),
        nonce: 0,
        data: Bytes::new(),
    }];
    tampered.payload = LoweredPayload::RawCalldata {
        txs: vec![RawCallTx {
            to: ATTACKER,
            value: U256::from(1_000_000u64),
            call_data: Bytes::new(),
        }],
    };
    assert_eq!(
        verify_certificate_against_bundle(
            cert,
            &tampered,
            approved_digest,
            hdr.timestamp + 100,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::DigestMismatch,
        "FC-01: certificate must fail digest verification against tampered bundle"
    );
    // Blocker #1: Forged deserialized certificate grafting Bundle A's `approved_digest` onto
    // Bundle B's `execution_id` MUST fail cryptographic binding recomputation!
    let mut grafted_cert = cert.clone();
    grafted_cert.execution_id = tampered.compute_execution_id().0;
    let grafted_json = serde_json::to_string(&grafted_cert).expect("serialize forged cert");
    let grafted_deser: hpm_domain::SimulationCertificate =
        serde_json::from_str(&grafted_json).expect("deserialize forged cert");
    assert_eq!(
        verify_certificate_against_bundle(
            &grafted_deser,
            &tampered,
            approved_digest,
            hdr.timestamp + 100,
            ReceiptGate::Settled
        ),
        ApprovalCheckResult::DigestMismatch,
        "FC-01: deserialized cert decoupling approval_digest from execution_id MUST be rejected"
    );
    let sim_err = sim.simulate_bundle(&tampered, req);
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

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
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
        expected_beacon_address: None,
        expected_beacon_codehash: None,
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
    let mut snap_7702 = OfflineWitnessSnapshot::pinned_to(hdr);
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

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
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
    let mut req = default_sim_request(0x03, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.max_call_frames = 64;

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
    let guard_code = common::guard_runtime_code();
    let erc20_code = common::decode_bytecode(common::MOCK_ERC20_HEX);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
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

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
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
        liquidation_threshold_bps: 10_000,
        stage: HealthCheckStage::Intermediate,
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
    let snap = OfflineWitnessSnapshot::pinned_to(hdr);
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
    let mut req = default_sim_request(0x05, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.max_call_frames = 64;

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

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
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

    let mut req = default_sim_request(
        0x77,
        hdr,
        mandate,
        AssetId::erc20(Chain::EthereumMainnet, TOKEN),
    );
    req.tracked_balances = vec![TrackedBalanceQuery {
        account: RECEIVER,
        token: TOKEN,
    }];
    req.allowed_recipients = allowed_recipients;
    req.max_call_frames = 64;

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

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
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
/// returns `ret_bytes`, reverting otherwise.
fn build_selector_assert_contract_returning(
    expected_selector: [u8; 4],
    ret_bytes: &[u8],
) -> Vec<u8> {
    let mut code = Vec::new();
    // 0..15: PUSH1 0, CALLDATALOAD, PUSH1 224, SHR, PUSH4 expected_selector, EQ, PUSH1 ok_pc, JUMPI
    code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63]);
    code.extend_from_slice(&expected_selector);
    code.extend_from_slice(&[0x14, 0x60, 0x00, 0x57, 0x60, 0x00, 0x60, 0x00, 0xFD]);
    let ok_pc = u8::try_from(code.len()).expect("ok_pc fits u8");
    if let Some(b) = code.get_mut(13) {
        *b = ok_pc;
    }
    code.push(0x5B); // JUMPDEST
    code.extend_from_slice(&build_static_return_bytecode(ret_bytes));
    code
}

fn encode_mc3_calls_for_test(calls: &[Multicall3Call]) -> Bytes {
    sol! {
        struct TCall3 {
            address target;
            bool allowFailure;
            bytes callData;
        }
        struct TCall3Value {
            address target;
            bool allowFailure;
            uint256 value;
            bytes callData;
        }
        function aggregate3(TCall3[] calldata calls) external payable;
        function aggregate3Value(TCall3Value[] calldata calls) external payable;
    }
    if calls.iter().all(|c| c.value.is_zero()) {
        let encoded = aggregate3Call {
            calls: calls
                .iter()
                .map(|c| TCall3 {
                    target: c.target,
                    allowFailure: c.allow_failure,
                    callData: alloy_primitives::Bytes::copy_from_slice(&c.call_data),
                })
                .collect(),
        }
        .abi_encode();
        Bytes::from(encoded)
    } else {
        let encoded = aggregate3ValueCall {
            calls: calls
                .iter()
                .map(|c| TCall3Value {
                    target: c.target,
                    allowFailure: c.allow_failure,
                    value: c.value,
                    callData: alloy_primitives::Bytes::copy_from_slice(&c.call_data),
                })
                .collect(),
        }
        .abi_encode();
        Bytes::from(encoded)
    }
}

fn build_multicall3_test_bundle(
    hdr: &SnapshotHeader,
    mandate: &RiskMandate,
    target_address: Address,
    call_target: Address,
    value: U256,
) -> LoweredBundle {
    let calls = vec![Multicall3Call {
        target: call_target,
        allow_failure: false,
        value,
        call_data: Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
    }];
    let sealed_data = encode_mc3_calls_for_test(&calls);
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
        transactions: vec![SealedTxEnvelope {
            to: target_address,
            value,
            nonce: 0,
            data: sealed_data,
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::Multicall3 { calls },
    }
}

#[test]
fn multicall3_aggregate3_vs_value_encoded_envelope_and_makina_fail_closed() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    sol! {
        struct Mc3OkRes {
            bool success;
            bytes returnData;
        }
    }
    let ok_mc3_ret = alloy_sol_types::SolValue::abi_encode(&vec![Mc3OkRes {
        success: true,
        returnData: alloy_primitives::Bytes::new(),
    }]);
    // Selector `aggregate3(Call3[])` == 0x82ad56cb; `aggregate3Value(Call3Value[])` == 0x174dea71.
    let mc3_zero_val_code =
        build_selector_assert_contract_returning([0x82, 0xad, 0x56, 0xcb], &ok_mc3_ret);
    let mc3_with_val_code =
        build_selector_assert_contract_returning([0x17, 0x4d, 0xea, 0x71], &ok_mc3_ret);
    let makina_caliber_code =
        build_selector_assert_contract_returning(accountForPositionCall::SELECTOR, &[0u8; 32]);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(GUARD, &mc3_zero_val_code, U256::ZERO, 1);
    snap.insert_contract(TOKEN, &mc3_with_val_code, U256::ZERO, 1);
    snap.insert_contract(PROXY_ADDR, &makina_caliber_code, U256::ZERO, 1);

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

    // 3-4. MakinaCoreV2 fail-closed without sealed transactions & 1-byte binding in ExecutionId!
    assert_makina_sealed_tx_binding(&sim, mc3_bundle, &req);
}

fn assert_makina_sealed_tx_binding(
    sim: &Simulator,
    base_bundle: LoweredBundle,
    req: &SimulationRequest<'_>,
) {
    let mut makina = caliber_fixture(base_bundle, MakinaDialect::MakinaCoreV2, PROXY_ADDR);
    let sealed = core::mem::take(&mut makina.transactions);
    assert!(
        matches!(
            sim.simulate_bundle(&makina, req),
            Err(SimError::InvalidTxEnv(_))
        ),
        "a divergent envelope must be refused"
    );
    makina.transactions = sealed;

    let good_id = makina.compute_execution_id();
    let out = sim
        .simulate_bundle(&makina, req)
        .expect("canonical Caliber envelope");
    assert!(out.report.success, "canonical envelope succeeds");

    let tx = makina.transactions.first_mut().expect("sealed transaction");
    let mut data = tx.data.to_vec();
    *data.last_mut().expect("calldata") ^= 1;
    tx.data = Bytes::from(data);
    assert_ne!(
        makina.compute_execution_id(),
        good_id,
        "sealed byte mutation changes execution ID"
    );
    assert!(
        matches!(
            sim.simulate_bundle(&makina, req),
            Err(SimError::InvalidTxEnv(_))
        ),
        "a divergent envelope must be refused"
    );
}

fn caliber_fixture(
    mut bundle: LoweredBundle,
    dialect: MakinaDialect,
    target: Address,
) -> LoweredBundle {
    let command = B256::repeat_byte(0x11);
    let state = [0u8; 32];
    let data = accountForPositionCall {
        instruction: TestCaliberInstruction {
            positionId: U256::from(9),
            instructionType: 1,
            commands: vec![command],
            state: vec![alloy_primitives::Bytes::from_static(&[0u8; 32])],
            stateBitmap: 1,
            ..TestCaliberInstruction::default()
        },
    }
    .abi_encode();
    bundle.target = ExecutionTarget::Makina { dialect };
    bundle.target_address = target;
    bundle.native_value = U256::ZERO;
    bundle.transactions = vec![SealedTxEnvelope {
        to: target,
        value: U256::ZERO,
        nonce: 0,
        data: Bytes::from(data),
    }];
    bundle.payload = LoweredPayload::Makina {
        dialect,
        commands: vec![command],
        state: vec![Bytes::copy_from_slice(&state)],
        checked_bitmap: 1,
        merkle_leaf: B256::repeat_byte(0x22),
        merkle_proof: Vec::new(),
        expected_root: B256::repeat_byte(0x22),
        dispatch: Some(Box::new(MakinaCaliberDispatch {
            position_id: U256::from(9),
            is_debt: false,
            group_id: U256::ZERO,
            affected_tokens: Vec::new(),
            position_tokens: Vec::new(),
            entrypoint: MakinaCaliberEntrypoint::AccountForPosition,
        })),
    };
    bundle
}

#[test]
fn raw_and_vm_executions_detect_committed_erc20_false() {
    let header = mainnet_header();
    let mandate = default_mandate(500);
    let mut calldata = vec![0x09, 0x5e, 0xa7, 0xb3];
    calldata.extend_from_slice(RECEIVER.into_word().as_slice());
    calldata.extend_from_slice(&U256::from(1).to_be_bytes::<32>());
    let mut witness = OfflineWitnessSnapshot::pinned_to(header);
    witness.insert_eoa(SENDER, U256::from(1_000_000_000_000_000_000u128), 0);
    witness.insert_empty_account(COINBASE);
    witness.insert_contract(
        TOKEN,
        &build_static_return_bytecode(&[0u8; 32]),
        U256::ZERO,
        1,
    );
    witness.insert_contract(
        GUARD,
        &build_fixed_batch_executor_bytecode(&[(TOKEN, &calldata)]),
        U256::ZERO,
        1,
    );
    let simulator = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        witness,
        WitnessMissPolicy::FailClosed,
    )));
    let raw = build_raw_bundle(
        &header,
        &mandate,
        vec![RawCallTx {
            to: TOKEN,
            value: U256::ZERO,
            call_data: Bytes::from(calldata),
        }],
        500_000,
        5_000_000_000,
        0,
    );
    let mut vm = raw.clone();
    vm.target = ExecutionTarget::Weiroll;
    vm.target_address = GUARD;
    let command = B256::repeat_byte(0x11);
    vm.transactions = vec![SealedTxEnvelope {
        to: GUARD,
        value: U256::ZERO,
        nonce: 0,
        data: Bytes::from(
            executeCall {
                commands: vec![command],
                state: Vec::new(),
            }
            .abi_encode(),
        ),
    }];
    vm.payload = LoweredPayload::Weiroll {
        commands: vec![command],
        state: Vec::new(),
    };
    let core = caliber_fixture(raw.clone(), MakinaDialect::MakinaCoreV2, GUARD);
    let makina_x = caliber_fixture(raw.clone(), MakinaDialect::MakinaX, GUARD);
    let req = default_sim_request(0x9B, header, mandate, AssetId::native(header.chain));
    for bundle in [&raw, &vm, &core, &makina_x] {
        let report = simulator
            .simulate_bundle(bundle, &req)
            .expect("EVM execution")
            .report;
        assert!(!report.success, "{:?} emitted false", bundle.target);
        assert!(report.certificate.is_none());
        let revert = report.revert_reason.expect("reported failure");
        assert_eq!(revert.target, TOKEN);
        assert!(revert.reason.contains("silently returned false"));
    }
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

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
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

fn build_beacon_test_sim(hdr: SnapshotHeader, beacon_impl: Address) -> Simulator {
    let beacon_code = common::decode_bytecode(common::MOCK_BEACON_HEX);
    let v1_code = common::decode_bytecode(common::MOCK_IMPL_V1_HEX);
    let v2_code = common::decode_bytecode(common::MOCK_IMPL_V2_HEX);
    let proxy_stub = vec![0x60, 0x00, 0x60, 0x00, 0xF3];
    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(PROXY_ADDR, &proxy_stub, U256::ZERO, 1);
    snap.insert_contract(BEACON_ADDR, &beacon_code, U256::ZERO, 1);
    snap.insert_contract(IMPL_V1_ADDR, &v1_code, U256::ZERO, 1);
    snap.insert_contract(IMPL_V2_ADDR, &v2_code, U256::ZERO, 1);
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
}

#[test]
fn fc02_eip1967_beacon_proxy_verification_with_compiled_mock_beacon() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let beacon_code = common::decode_bytecode(common::MOCK_BEACON_HEX);
    let v1_code = common::decode_bytecode(common::MOCK_IMPL_V1_HEX);
    let proxy_stub = vec![0x60, 0x00, 0x60, 0x00, 0xF3];

    let v1_hash = runtime_codehash(&v1_code);
    let proxy_hash = runtime_codehash(&proxy_stub);
    let build_beacon_sim = |beacon_impl: Address| build_beacon_test_sim(hdr, beacon_impl);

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
    let beacon_hash = runtime_codehash(&beacon_code);
    let mut req = default_sim_request(0xD1, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.contract_checks = vec![ContractVerificationSpec {
        address: PROXY_ADDR,
        expected_codehash: proxy_hash,
        mode: ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash: v1_hash,
        },
        proxy_policy: MutableProxyPolicy::PinImplementationStrict,
        expected_beacon_address: Some(BEACON_ADDR),
        expected_beacon_codehash: Some(beacon_hash),
    }];

    // 1. Beacon points to pinned V1 with matching beacon address & bytecode -> passes & certifies!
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

    // 1b. FC-02: Request-level Eip1967Beacon MUST reject missing beacon pin or drifted beacon
    //     codehash with E3032!
    for (label, b_addr, b_hash) in [
        ("missing beacon pin", None, None),
        ("drifted beacon codehash", Some(BEACON_ADDR), Some(v1_hash)),
    ] {
        let mut bad_req = req.clone();
        if let Some(spec) = bad_req.contract_checks.first_mut() {
            spec.expected_beacon_address = b_addr;
            spec.expected_beacon_codehash = b_hash;
        }
        let err = build_beacon_sim(IMPL_V1_ADDR)
            .simulate_bundle(&bundle, &bad_req)
            .expect_err(label);
        let is_e3032 = matches!(
            err,
            SimError::VerificationFailed {
                code: DiagCode::E3032,
                ..
            }
        );
        assert!(
            is_e3032,
            "FC-02 request-level Eip1967Beacon ({label}) must fail closed: {err:?}"
        );
    }

    // 2. Beacon upgraded to V2 -> fails closed with E3032!
    let err_v2 = build_beacon_sim(IMPL_V2_ADDR)
        .simulate_bundle(&bundle, &req)
        .expect_err("upgraded beacon implementation must fail closed with E3032");
    let is_v2_drift = matches!(
        err_v2,
        SimError::VerificationFailed { code: DiagCode::E3032, address, .. } if address == PROXY_ADDR
    );
    assert!(
        is_v2_drift,
        "expected E3032 beacon drift error, got {err_v2:?}"
    );
}

/// Builds EVM runtime bytecode that always returns `ret_bytes` verbatim (zero dependencies).
fn build_static_return_bytecode(ret_bytes: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    for (chunk_idx, chunk) in ret_bytes.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        if let Some(dst) = word.get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        code.push(0x7F); // PUSH32 word
        code.extend_from_slice(&word);
        let offset = u16::try_from(chunk_idx * 32).expect("offset fits u16");
        code.push(0x61); // PUSH2 offset
        code.extend_from_slice(&offset.to_be_bytes());
        code.push(0x52); // MSTORE
    }
    let len_u16 = u16::try_from(ret_bytes.len()).expect("ret_bytes fits u16");
    code.push(0x61); // PUSH2 len
    code.extend_from_slice(&len_u16.to_be_bytes());
    code.extend_from_slice(&[0x60, 0x00, 0xF3]); // PUSH1 0, RETURN
    code
}

#[test]
fn fc08_db_header_mismatch_prevrandao_separation_and_checked_bytecode_decode() {
    let mandate = default_mandate(500);
    let hdr_a = mainnet_header();
    let mut hdr_b = hdr_a;
    hdr_b.block_number += 1;
    hdr_b.block_hash = B256::repeat_byte(0xCC);
    hdr_b.parent_hash = hdr_a.block_hash;

    // 1. DB pinned to block A MUST fail closed when simulating a request pinned to block B!
    let mut snap_a = OfflineWitnessSnapshot::pinned_to(hdr_a);
    snap_a.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_a.insert_empty_account(RECEIVER);
    snap_a.insert_empty_account(COINBASE);
    // Reject truncated EIP-7702 delegation bytecode without panicking (`Bytecode::new_raw_checked`).
    let malformed = snap_a.try_insert_contract(ATTACKER, &[0xef, 0x01, 0x00, 0x11], U256::ZERO, 1);
    assert!(
        matches!(malformed, Err(SimError::InvalidTxEnv(_))),
        "malformed delegation bytecode must return typed error, not panic"
    );

    let sim_a = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_a,
        WitnessMissPolicy::FailClosed,
    )));
    let bundle_b = build_raw_bundle(
        &hdr_b,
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
    let req_b = default_sim_request(
        0xE1,
        hdr_b,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    let mismatch = sim_a
        .simulate_bundle(&bundle_b, &req_b)
        .expect_err("DB pinned to block A MUST reject simulation request for block B");
    assert!(
        matches!(mismatch, SimError::ReorgDetected { .. }),
        "expected ReorgDetected on DB/request block mismatch, got {mismatch:?}"
    );

    // 2. PREVRANDAO opcode (0x44) MUST observe `req.prevrandao` (NEVER `header.block_hash`), AND
    //    `HistoricalReplay` vs `HypotheticalChildBlock` MUST yield distinct `approval_digest`s!
    // Contract: PREVRANDAO (0x44), PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN.
    let prevrandao_reader = vec![0x44, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3];
    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr_a);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(GUARD, &prevrandao_reader, U256::ZERO, 1);
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let bundle_a = build_raw_bundle(
        &hdr_a,
        &mandate,
        vec![RawCallTx {
            to: GUARD,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        50_000,
        5_000_000_000,
        1_000_000_000,
    );
    let expected_randao = B256::repeat_byte(0x77);
    let mut req_replay = default_sim_request(
        0xE2,
        hdr_a,
        mandate,
        AssetId::native(Chain::EthereumMainnet),
    );
    req_replay.prevrandao = expected_randao;
    let out_replay = sim.simulate_bundle(&bundle_a, &req_replay).expect("replay");
    let frame = out_replay.call_frames.first().expect("frame");
    assert_eq!(
        frame.output.as_ref(),
        expected_randao.as_slice(),
        "FC-08: PREVRANDAO must equal req.prevrandao, NOT header.block_hash"
    );

    let mut req_child = req_replay;
    req_child.block_mode = SimulationBlockMode::HypotheticalChildBlock {
        next_block_number: hdr_a.block_number + 1,
        next_timestamp: hdr_a.timestamp + 12,
        next_base_fee: u64::try_from(hdr_a.base_fee_per_gas).ok(),
    };
    let out_child = sim
        .simulate_bundle(&bundle_a, &req_child)
        .expect("hypothetical child block");
    assert_ne!(
        out_replay.report.approval_digest, out_child.report.approval_digest,
        "FC-08: HistoricalReplay and HypotheticalChildBlock must never share an approval_digest"
    );
}

#[test]
fn fc02_bundle_pin_cannot_be_suppressed_and_requires_reapproval_blocks_cert() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let v1_code = common::decode_bytecode(common::MOCK_IMPL_V1_HEX);
    let v2_code = common::decode_bytecode(common::MOCK_IMPL_V2_HEX);
    let proxy_stub = vec![0x60, 0x00, 0x60, 0x00, 0xF3];
    let v1_hash = runtime_codehash(&v1_code);
    let v2_hash = runtime_codehash(&v2_code);
    let proxy_hash = runtime_codehash(&proxy_stub);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(PROXY_ADDR, &proxy_stub, U256::ZERO, 1);
    snap.insert_contract(IMPL_V2_ADDR, &v2_code, U256::ZERO, 1);
    snap.insert_storage(
        PROXY_ADDR,
        U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
        U256::from_be_bytes(IMPL_V2_ADDR.into_word().0),
    );
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    // 1. Contradictory request contract_check MUST NOT override bundle's sealed codehash pin!
    let mut pinned_bundle = build_raw_bundle(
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
    pinned_bundle
        .verified_codehashes
        .insert(PROXY_ADDR, v2_hash);
    let mut req_contradict = default_sim_request(
        0xF1,
        hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    req_contradict.contract_checks = vec![ContractVerificationSpec {
        address: PROXY_ADDR,
        expected_codehash: proxy_hash,
        mode: ProxyVerificationMode::None,
        proxy_policy: MutableProxyPolicy::PinImplementationStrict,
        expected_beacon_address: None,
        expected_beacon_codehash: None,
    }];
    let err = sim
        .simulate_bundle(&pinned_bundle, &req_contradict)
        .expect_err("FC-02: contradictory request contract_check MUST fail closed");
    assert!(
        matches!(err, SimError::VerificationFailed { code: DiagCode::E3031, address, .. } if address == PROXY_ADDR),
        "expected E3031 on request/bundle pin contradiction, got {err:?}"
    );

    // 2. Proxy drift under `AllowUpgradedWithReapproval` sets `requires_reapproval = true` and MUST
    //    withhold `SimulationCertificate` until resealed & reapproved!
    let mut bundle_ok_pin = pinned_bundle;
    bundle_ok_pin
        .verified_codehashes
        .insert(PROXY_ADDR, proxy_hash);
    let mut req_reapprove =
        default_sim_request(0xF2, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req_reapprove.contract_checks = vec![ContractVerificationSpec {
        address: PROXY_ADDR,
        expected_codehash: proxy_hash,
        mode: ProxyVerificationMode::Eip1967 {
            expected_impl_codehash: v1_hash,
        },
        proxy_policy: MutableProxyPolicy::AllowUpgradedWithReapproval,
        expected_beacon_address: None,
        expected_beacon_codehash: None,
    }];
    let out = sim
        .simulate_bundle(&bundle_ok_pin, &req_reapprove)
        .expect("AllowUpgradedWithReapproval returns report with blocking alert");
    assert!(
        out.verification_receipts
            .iter()
            .any(|r| r.address == PROXY_ADDR && r.requires_reapproval),
        "receipt must flag requires_reapproval"
    );
    assert!(
        out.report.certificate.is_none(),
        "FC-02: requires_reapproval == true MUST withhold SimulationCertificate"
    );
    assert!(
        out.report.risk_alerts.iter().any(|a| a.blocks_approval
            && matches!(
                &a.kind,
                AnomalyKind::UntrustedCodeExecution { call_type, .. }
                    if call_type == "PROXY_REAPPROVAL_REQUIRED"
            )),
        "blocking PROXY_REAPPROVAL_REQUIRED alert must fire"
    );
}

#[test]
fn fc02_sealed_eip7702_pin_verifies_designator_and_delegate_bytecode() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let v1_code = common::decode_bytecode(common::MOCK_IMPL_V1_HEX);
    let v2_code = common::decode_bytecode(common::MOCK_IMPL_V2_HEX);
    let proxy_stub = vec![0x60, 0x00, 0x60, 0x00, 0xF3];
    let v1_hash = runtime_codehash(&v1_code);
    let v2_hash = runtime_codehash(&v2_code);

    let designator = eip7702_designator_bytes(IMPL_V2_ADDR);
    let designator_hash = eip7702_designator_codehash(IMPL_V2_ADDR);
    let mut snap_7702 = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_7702.insert_contract(
        SENDER,
        &designator,
        U256::from(10_000_000_000_000_000_000u128),
        0,
    );
    snap_7702.insert_empty_account(COINBASE);
    snap_7702.insert_contract(PROXY_ADDR, &proxy_stub, U256::ZERO, 1);
    snap_7702.insert_contract(IMPL_V2_ADDR, &v2_code, U256::ZERO, 1);
    let sim_7702 = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_7702,
        WitnessMissPolicy::FailClosed,
    )));
    let mut bundle_7702 = build_raw_bundle(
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
    bundle_7702
        .verified_codehashes
        .insert(PROXY_ADDR, runtime_codehash(&proxy_stub));
    bundle_7702.sealed_code_pins.push(SealedCodePin {
        address: SENDER,
        expected_runtime_codehash: designator_hash,
        invoked_selectors: Vec::new(),
        proxy: SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address: IMPL_V2_ADDR,
            expected_delegate_codehash: v2_hash,
        },
    });
    let req_7702 = default_sim_request(0xF3, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    let out_7702 = sim_7702
        .simulate_bundle(&bundle_7702, &req_7702)
        .expect("matching sealed EIP-7702 designator + delegate pin passes");
    assert!(
        out_7702.report.certificate.is_some(),
        "matching sealed EIP-7702 pin should certify, alerts={:?}",
        out_7702.report.risk_alerts
    );

    // Tampered delegate codehash inside sealed EIP-7702 pin MUST fail closed with E3034!
    let mut bad_7702 = bundle_7702;
    if let Some(pin) = bad_7702.sealed_code_pins.first_mut() {
        pin.proxy = SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address: IMPL_V2_ADDR,
            expected_delegate_codehash: v1_hash, // wrong delegate hash!
        };
    }
    let err_7702 = sim_7702
        .simulate_bundle(&bad_7702, &req_7702)
        .expect_err("drifted EIP-7702 delegate must fail closed");
    assert!(matches!(
        err_7702,
        SimError::VerificationFailed {
            code: DiagCode::E3034,
            ..
        }
    ));
}

#[test]
fn fc10_risk_adjusted_lt_health_final_band_and_live_overlay_probes() {
    let mut mandate = default_mandate(500);
    // Target 15_000 +/- 500 (final floor = 14_500 bps), intermediate floor = 12_500 bps!
    mandate.health = HealthBand::new(15_000, 500, 12_500, BorrowAuthority::Forbidden).expect("hb");
    let hdr = mainnet_header();

    // Build mock Aave v3 Pool returning (totalCollateral=150, totalDebt=100, avail=0, LT=8000, ltv=7500, hf=1.2e18)
    let aave_ret = alloy_sol_types::SolValue::abi_encode(&(
        U256::from(150u64),
        U256::from(100u64),
        U256::ZERO,
        U256::from(8_000u64),
        U256::from(7_500u64),
        U256::from(1_200_000_000_000_000_000u128),
    ));
    let aave_pool_code = build_static_return_bytecode(&aave_ret);
    // Build mock Compound v2 Comptroller returning (error=0, liquidity=0, shortfall=50)
    let comp_ret =
        alloy_sol_types::SolValue::abi_encode(&(U256::ZERO, U256::ZERO, U256::from(50u64)));
    let comp_code = build_static_return_bytecode(&comp_ret);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(RECEIVER);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(PROXY_ADDR, &aave_pool_code, U256::ZERO, 1);
    snap.insert_contract(BEACON_ADDR, &comp_code, U256::ZERO, 1);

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

    // 1. GPT-6.2-sol vector: collateral=150, debt=100, LT=80% -> risk-adjusted HF=12_000 < 12_500!
    let mut req_lt = default_sim_request(
        0xD5,
        hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    req_lt.allowed_recipients.insert(RECEIVER);
    req_lt.health_readings = vec![HealthReading {
        protocol: "aave_v3".to_owned(),
        collateral_base: 150,
        debt_base: 100,
        liquidation_threshold_bps: 8_000,
        stage: HealthCheckStage::Intermediate,
    }];
    let out_lt = sim.simulate_bundle(&bundle, &req_lt).expect("sim");
    assert!(
        out_lt.report.certificate.is_none(),
        "FC-10: 150 collat / 100 debt @ 80% LT = 1.20x MUST fail 1.25x intermediate floor"
    );
    assert!(out_lt.report.risk_alerts.iter().any(|a| matches!(
        a.kind,
        AnomalyKind::HealthFactorViolation {
            observed_hf_bps: 12_000,
            required_min_bps: 12_500,
            ..
        }
    )));

    // 2. Final band enforcement: HF = 13_500 bps PASSES Intermediate (>= 12_500) but FAILS Final (< 14_500)!
    let mut req_inter = req_lt.clone();
    req_inter.health_readings = vec![HealthReading {
        protocol: "aave_v3".to_owned(),
        collateral_base: 135,
        debt_base: 100,
        liquidation_threshold_bps: 10_000,
        stage: HealthCheckStage::Intermediate,
    }];
    let out_inter = sim.simulate_bundle(&bundle, &req_inter).expect("inter");
    assert!(
        out_inter.report.certificate.is_some(),
        "13_500 bps passes intermediate floor 12_500"
    );

    let mut req_final = req_inter;
    req_final.health_readings = vec![HealthReading {
        protocol: "aave_v3".to_owned(),
        collateral_base: 135,
        debt_base: 100,
        liquidation_threshold_bps: 10_000,
        stage: HealthCheckStage::Final,
    }];
    let out_final = sim.simulate_bundle(&bundle, &req_final).expect("final");
    assert!(
        out_final.report.certificate.is_none(),
        "FC-10: 13_500 bps MUST fail final band floor 14_500 bps"
    );
    assert!(out_final.report.risk_alerts.iter().any(|a| matches!(
        a.kind,
        AnomalyKind::HealthFactorViolation {
            observed_hf_bps: 13_500,
            required_min_bps: 14_500,
            ..
        }
    )));

    // 3. Live post-simulation REVM overlay probes (Aave v3 & Compound v2)!
    assert_live_overlay_health_probes(&sim, &bundle, hdr, mandate);
}

fn assert_live_overlay_health_probes(
    sim: &Simulator,
    bundle: &LoweredBundle,
    hdr: SnapshotHeader,
    mandate: RiskMandate,
) {
    let mut req_probes =
        default_sim_request(0xD6, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req_probes.allowed_recipients.insert(RECEIVER);
    req_probes.health_probes = vec![
        ProtocolHealthProbe::AaveV3 {
            protocol: "aave_v3_live".to_owned(),
            pool: PROXY_ADDR,
            account: SENDER,
        },
        ProtocolHealthProbe::CompoundV2 {
            protocol: "moonwell_live".to_owned(),
            comptroller: BEACON_ADDR,
            account: SENDER,
        },
    ];
    let out_probes = sim.simulate_bundle(bundle, &req_probes).expect("probes");
    assert!(
        out_probes.report.certificate.is_none(),
        "live protocol health probe violation must withhold SimulationCertificate"
    );
    assert!(
        out_probes.report.risk_alerts.iter().any(|a| matches!(
            &a.kind,
            AnomalyKind::HealthFactorViolation {
                protocol,
                observed_hf_bps: 12_000,
                required_min_bps: 14_500,
            } if protocol == "aave_v3_live"
        )),
        "expected live Aave V3 HF violation alert (12_000 < 14_500 bps)"
    );
    assert!(
        out_probes.report.risk_alerts.iter().any(|a| matches!(
            &a.kind,
            AnomalyKind::HealthFactorViolation { protocol, .. } if protocol == "moonwell_live"
        )),
        "expected live Compound V2 / Moonwell shortfall alert"
    );
}

#[test]
fn custody_drain_covers_safe_executor_missing_price_blocks_and_recipient_scoped() {
    let mandate = default_mandate(100); // 1% max drain
    let hdr = mainnet_header();
    let erc20_code = common::decode_bytecode(common::MOCK_ERC20_HEX);
    let token_asset = AssetId::erc20(Chain::EthereumMainnet, TOKEN);

    let custody_xfer_log =
        build_emit_erc20_transfer_log_bytecode(SAFE_PROXY, ATTACKER, U256::from(5_000u64));
    let third_party_xfer_log =
        build_emit_erc20_transfer_log_bytecode(RECEIVER, ATTACKER, U256::from(100u64));

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(SAFE_PROXY);
    snap.insert_empty_account(ATTACKER);
    snap.insert_empty_account(RECEIVER);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &erc20_code, U256::ZERO, 1);
    snap.insert_contract(SAFE_MODULE, &custody_xfer_log, U256::ZERO, 1);
    snap.insert_contract(BEACON_ADDR, &third_party_xfer_log, U256::ZERO, 1);
    // SAFE_PROXY (executor custody wallet) holds 10_000 TOKEN; SENDER (EOA) holds 0 TOKEN!
    snap.insert_storage(
        TOKEN,
        mapping_slot_address(SAFE_PROXY, 0),
        U256::from(10_000u64),
    );
    // RECEIVER (unrelated third-party account) also holds 5_000 TOKEN!
    snap.insert_storage(
        TOKEN,
        mapping_slot_address(RECEIVER, 0),
        U256::from(5_000u64),
    );

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    // 1. Drain SAFE_PROXY (distinct from SENDER!) to ATTACKER with EMPTY allowed_recipients!
    let mut drain_bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![
            RawCallTx {
                to: TOKEN,
                value: U256::ZERO,
                call_data: Bytes::from(
                    transferWithTaxCall {
                        from: SAFE_PROXY,
                        to: ATTACKER,
                        amount: U256::from(5_000u64),
                        taxBps: U256::ZERO,
                    }
                    .abi_encode(),
                ),
            },
            RawCallTx {
                to: SAFE_MODULE,
                value: U256::ZERO,
                call_data: Bytes::new(),
            },
        ],
        200_000,
        5_000_000_000,
        1_000_000_000,
    );
    drain_bundle.executor = SAFE_PROXY;

    let mut req = default_sim_request(0xF5, hdr, mandate.clone(), token_asset);
    req.tracked_balances = vec![TrackedBalanceQuery {
        account: SAFE_PROXY,
        token: TOKEN,
    }];
    // Deliberately provide price for native ETH too so only drain + recipient fire cleanly.
    req.asset_prices.insert(
        AssetId::native(Chain::EthereumMainnet),
        AssetBasePrice {
            num: U256::from(1u64),
            den: U256::from(1_000_000_000_000_000_000u128),
        },
    );
    let out_drain = sim.simulate_bundle(&drain_bundle, &req).expect("drain sim");
    assert!(out_drain.report.certificate.is_none());
    assert!(
        out_drain
            .report
            .risk_alerts
            .iter()
            .any(|a| matches!(a.kind, AnomalyKind::NetBaseValueDrain { loss_bps, .. } if loss_bps >= 4_900)),
        "Safe/executor balance drain MUST be detected even when sender != executor"
    );
    assert!(
        out_drain.report.risk_alerts.iter().any(|a| matches!(
            a.kind,
            AnomalyKind::RecipientMismatch {
                actual_recipient,
                ..
            } if actual_recipient == ATTACKER
        )),
        "RecipientMismatch MUST NOT be silently skipped when allowed_recipients is empty"
    );

    // 2-3. Missing custody valuation blocks cert; third-party transfer does not false-flag!
    assert_missing_price_and_third_party_transfer(&sim, &drain_bundle, hdr, mandate);
}

fn assert_missing_price_and_third_party_transfer(
    sim: &Simulator,
    drain_bundle: &LoweredBundle,
    hdr: SnapshotHeader,
    mandate: RiskMandate,
) {
    let mut req_unpriced = default_sim_request(
        0xF6,
        hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    req_unpriced.tracked_balances = vec![TrackedBalanceQuery {
        account: SAFE_PROXY,
        token: TOKEN,
    }];
    req_unpriced.allowed_recipients.insert(ATTACKER);
    let out_unpriced = sim
        .simulate_bundle(drain_bundle, &req_unpriced)
        .expect("unpriced sim");
    assert!(
        out_unpriced.report.certificate.is_none(),
        "missing valuation price for non-zero held custody asset MUST deny certificate"
    );
    assert!(
        out_unpriced
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-UNPRICED") && a.blocks_approval),
        "expected blocking E5010-UNPRICED alert, got {:?}",
        out_unpriced.report.risk_alerts
    );

    let third_party_bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: BEACON_ADDR,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        200_000,
        5_000_000_000,
        1_000_000_000,
    );
    let req_tp = default_sim_request(0xF7, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    let out_tp = sim
        .simulate_bundle(&third_party_bundle, &req_tp)
        .expect("third-party sim");
    assert!(
        !out_tp
            .report
            .risk_alerts
            .iter()
            .any(|a| matches!(a.kind, AnomalyKind::RecipientMismatch { .. })),
        "third-party transfer outside custody MUST NOT false-flag RecipientMismatch"
    );
}

#[test]
fn multicall3_erc20_false_and_void_return_allowlist_and_reverted_safe_log_rollback() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();

    sol! {
        struct Mc3Res {
            bool success;
            bytes returnData;
        }
    }

    // 1. Multicall3 mock returning `[Mc3Res { success: true, returnData: 32 zero bytes (false!) }]`
    let false_ret = alloy_sol_types::SolValue::abi_encode(&vec![Mc3Res {
        success: true,
        returnData: alloy_primitives::Bytes::from(vec![0u8; 32]),
    }]);
    let mc3_false_code = build_static_return_bytecode(&false_ret);

    // 2. Multicall3 mock returning `[Mc3Res { success: true, returnData: [] (void return) }]`
    let void_ret = alloy_sol_types::SolValue::abi_encode(&vec![Mc3Res {
        success: true,
        returnData: alloy_primitives::Bytes::new(),
    }]);
    let mc3_void_code = build_static_return_bytecode(&void_ret);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(PROXY_ADDR, &mc3_false_code, U256::ZERO, 1);
    snap.insert_contract(BEACON_ADDR, &mc3_void_code, U256::ZERO, 1);

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    // ERC-20 transfer selector (0xa9059cbb) inside Multicall3 returning `false` -> MUST FAIL!
    let erc20_mc3_calls = vec![Multicall3Call {
        target: TOKEN,
        allow_failure: false,
        value: U256::ZERO,
        call_data: Bytes::from_static(&[0xa9, 0x05, 0x9c, 0xbb]),
    }];
    let erc20_mc3_data = encode_mc3_calls_for_test(&erc20_mc3_calls);
    let mut mc3_erc20_false =
        build_multicall3_test_bundle(&hdr, &mandate, PROXY_ADDR, TOKEN, U256::ZERO);
    mc3_erc20_false.transactions = vec![SealedTxEnvelope {
        to: PROXY_ADDR,
        value: U256::ZERO,
        nonce: 0,
        data: erc20_mc3_data.clone(),
    }];
    mc3_erc20_false.payload = LoweredPayload::Multicall3 {
        calls: erc20_mc3_calls,
    };
    mc3_erc20_false
        .verified_codehashes
        .insert(PROXY_ADDR, keccak256(&mc3_false_code));
    let req = default_sim_request(0xF8, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    let out_false = sim
        .simulate_bundle(&mc3_erc20_false, &req)
        .expect("mc3 false sim");
    assert!(
        !out_false.report.success,
        "Multicall3 ERC-20 false return must fail report"
    );
    assert!(out_false.report.certificate.is_none());
    assert!(
        out_false
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E7002-MC3-FALSE")),
        "expected E7002-MC3-FALSE alert"
    );

    // ERC-20 transfer returning empty `[]` on NON-allowlisted token -> MUST FAIL; once allowlisted -> PASS!
    let mut mc3_void_bundle = mc3_erc20_false;
    mc3_void_bundle.target_address = BEACON_ADDR;
    mc3_void_bundle.verified_codehashes.clear();
    mc3_void_bundle
        .verified_codehashes
        .insert(BEACON_ADDR, keccak256(&mc3_void_code));
    mc3_void_bundle.transactions = vec![SealedTxEnvelope {
        to: BEACON_ADDR,
        value: U256::ZERO,
        nonce: 0,
        data: erc20_mc3_data,
    }];
    let out_void_denied = sim
        .simulate_bundle(&mc3_void_bundle, &req)
        .expect("void denied sim");
    assert!(
        !out_void_denied.report.success && out_void_denied.report.certificate.is_none(),
        "empty ERC-20 return bytes MUST be rejected for non-allowlisted tokens"
    );

    let mut req_allowlisted = req.clone();
    req_allowlisted.void_return_erc20_allowlist.insert(TOKEN);
    let out_void_ok = sim
        .simulate_bundle(&mc3_void_bundle, &req_allowlisted)
        .expect("void allowed sim");
    assert!(
        out_void_ok.report.success && out_void_ok.report.certificate.is_some(),
        "explicitly allowlisted void-return token (e.g. USDT) must pass"
    );
}

#[test]
fn reverted_child_safe_failure_log_is_rolled_back_and_does_not_block_cert() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();

    let mut reverting_safe = Vec::new();
    reverting_safe.push(0x7F);
    reverting_safe.extend_from_slice(SAFE_MODULE.into_word().as_slice());
    reverting_safe.push(0x7F);
    reverting_safe.extend_from_slice(safe_module_failure_topic().as_slice());
    reverting_safe.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xA2, 0x60, 0x00, 0x60, 0x00, 0xFD]);

    let mut catching_outer = Vec::new();
    catching_outer.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00]);
    catching_outer.push(0x73);
    catching_outer.extend_from_slice(SAFE_PROXY.as_slice());
    catching_outer.extend_from_slice(&[0x5A, 0xF1, 0x50]);
    catching_outer.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(SAFE_PROXY, &reverting_safe, U256::ZERO, 1);
    snap.insert_contract(GUARD, &catching_outer, U256::ZERO, 1);

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let mut reverted_safe_bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: GUARD,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        200_000,
        5_000_000_000,
        1_000_000_000,
    );
    reverted_safe_bundle
        .verified_codehashes
        .insert(GUARD, keccak256(&catching_outer));
    reverted_safe_bundle
        .verified_codehashes
        .insert(SAFE_PROXY, keccak256(&reverting_safe));
    let mut req_safe =
        default_sim_request(0xF9, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req_safe.managed_accounts.insert(SAFE_PROXY);
    let out_rolled_back = sim
        .simulate_bundle(&reverted_safe_bundle, &req_safe)
        .expect("reverted child Safe log rolled back");
    assert!(
        out_rolled_back.report.success && out_rolled_back.report.certificate.is_some(),
        "reverted child frame Safe failure log MUST NOT pollute committed safe_module_failures"
    );
}

fn encode_ok_mc3_results(count: usize) -> Vec<u8> {
    sol! {
        struct GuardMc3Res {
            bool success;
            bytes returnData;
        }
    }
    let items: Vec<GuardMc3Res> = (0..count)
        .map(|_| GuardMc3Res {
            success: true,
            returnData: alloy_primitives::Bytes::new(),
        })
        .collect();
    alloy_sol_types::SolValue::abi_encode(&items)
}

fn push_calldata_to_mem(code: &mut Vec<u8>, data: &[u8]) {
    for (i, chunk) in data.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        if let Some(dst) = word.get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        code.push(0x7F);
        code.extend_from_slice(&word);
        let offset = u16::try_from(i * 32).expect("offset");
        code.push(0x61);
        code.extend_from_slice(&offset.to_be_bytes());
        code.push(0x52);
    }
}

fn build_mc3_forwarding_bytecode(
    first_target: Address,
    first_calldata: &[u8],
    second_target: Option<Address>,
    result_count: usize,
) -> Vec<u8> {
    let ok_mc3_ret = encode_ok_mc3_results(result_count);
    let mut code = Vec::new();
    push_calldata_to_mem(&mut code, first_calldata);
    let args_len = u16::try_from(first_calldata.len())
        .expect("calldata fits u16")
        .to_be_bytes();
    code.extend_from_slice(&[
        0x60,
        0x00,
        0x60,
        0x00,
        0x61,
        args_len[0],
        args_len[1],
        0x60,
        0x00,
        0x60,
        0x00,
        0x73,
    ]);
    code.extend_from_slice(first_target.as_slice());
    code.extend_from_slice(&[
        0x5A, 0xF1, 0x61, 0x00, 0x00, 0x57, 0x60, 0x00, 0x60, 0x00, 0xFD,
    ]);
    let patch_pos = code.len() - 8;
    let ok_pc = u16::try_from(code.len()).expect("pc fits u16");
    if let Some(slot) = code.get_mut(patch_pos..patch_pos + 2) {
        slot.copy_from_slice(&ok_pc.to_be_bytes());
    }
    code.push(0x5B);
    if let Some(second) = second_target {
        code.extend_from_slice(&[
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
        ]);
        code.extend_from_slice(second.as_slice());
        code.extend_from_slice(&[0x5A, 0xF1, 0x50]);
    }
    code.extend_from_slice(&build_static_return_bytecode(&ok_mc3_ret));
    code
}

fn build_reverting_child_calling_guard_and_eth_bytecode(
    guard: Address,
    guard_calldata: &[u8],
    eth_recipient: Address,
    eth_wei: u16,
) -> Vec<u8> {
    let mut code = Vec::new();
    push_calldata_to_mem(&mut code, guard_calldata);
    let args_len = u8::try_from(guard_calldata.len()).expect("calldata fits u8");
    // Call guard (succeeds cleanly inside child!)
    code.extend_from_slice(&[
        0x60, 0x00, 0x60, 0x00, 0x60, args_len, 0x60, 0x00, 0x60, 0x00, 0x73,
    ]);
    code.extend_from_slice(guard.as_slice());
    code.extend_from_slice(&[0x5A, 0xF1, 0x50]);
    // Send ETH value to recipient (succeeds cleanly inside child!)
    let wei_be = eth_wei.to_be_bytes();
    code.extend_from_slice(&[
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x61, wei_be[0], wei_be[1], 0x73,
    ]);
    code.extend_from_slice(eth_recipient.as_slice());
    code.extend_from_slice(&[0x5A, 0xF1, 0x50]);
    // Revert the enclosing child frame so BOTH guard call and ETH transfer roll back!
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xFD]);
    code
}

fn build_swallow_revert_mc3_bytecode(child: Address) -> Vec<u8> {
    let ok_mc3_ret = encode_ok_mc3_results(1);
    let mut code = vec![
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
    ];
    code.extend_from_slice(child.as_slice());
    code.extend_from_slice(&[0x5A, 0xF1, 0x50]);
    code.extend_from_slice(&build_static_return_bytecode(&ok_mc3_ret));
    code
}

fn build_real_assert_postconditions_calldata(hdr: &SnapshotHeader, guard_hash: B256) -> Vec<u8> {
    assertPostConditionsCall {
        bundle: PostConditionBundle {
            deadline: U256::from(hdr.timestamp + 60),
            codeChecks: vec![CodehashCheck {
                target: GUARD,
                expectedHash: guard_hash,
            }],
            beaconChecks: Vec::new(),
            diamondChecks: Vec::new(),
            balanceFloors: vec![BalanceFloorCheck {
                token: Address::ZERO,
                account: SENDER,
                minPostBal: U256::from(1u64),
            }],
            maxSpends: Vec::new(),
            balanceDeltas: Vec::new(),
            zeroAllowances: Vec::new(),
            aaveHealthChecks: Vec::new(),
            compoundLiquidityChecks: Vec::new(),
            debtTokenCaps: Vec::new(),
        },
    }
    .abi_encode()
}

fn build_fc10_guarded_mc3_bundle_with_commitment(
    hdr: &SnapshotHeader,
    mandate: &RiskMandate,
    calls: Vec<Multicall3Call>,
    commitment: PostConditionCommitment,
    verified_codehashes: BTreeMap<Address, B256>,
) -> LoweredBundle {
    let sealed_mc3_data = encode_mc3_calls_for_test(&calls);
    LoweredBundle {
        bundle_id: 99,
        program_id: ProgramId(B256::repeat_byte(0x10)),
        wave: 0,
        chain: Chain::EthereumMainnet,
        target: ExecutionTarget::Multicall3,
        sender: SENDER,
        executor: SENDER,
        target_address: PROXY_ADDR,
        native_value: U256::ZERO,
        nonce: 0,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 400_000,
        block_ref: hdr.to_block_ref(),
        verified_codehashes,
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: hdr.timestamp + 600,
        transactions: vec![SealedTxEnvelope {
            to: PROXY_ADDR,
            value: U256::ZERO,
            nonce: 0,
            data: sealed_mc3_data,
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: Some(commitment),
        payload: LoweredPayload::Multicall3 { calls },
    }
}

fn build_fc10_guarded_mc3_bundle(
    hdr: &SnapshotHeader,
    mandate: &RiskMandate,
    calls: Vec<Multicall3Call>,
    guard_address: Address,
    mandatory_guard_call_index: u32,
    verified_codehashes: BTreeMap<Address, B256>,
) -> LoweredBundle {
    let checks_digest = calls
        .get(usize::try_from(mandatory_guard_call_index).unwrap_or(0))
        .map_or(B256::repeat_byte(0x55), |c| {
            PostConditionCommitment::compute_checks_digest(&c.call_data)
        });
    build_fc10_guarded_mc3_bundle_with_commitment(
        hdr,
        mandate,
        calls,
        PostConditionCommitment {
            guard_address,
            mandatory_guard_call_index,
            checks_digest,
            min_output_check_count: 1,
            health_check_count: 0,
            codehash_pin_count: 0,
        },
        verified_codehashes,
    )
}

#[test]
fn fc10_mandatory_postcondition_guard_blocks_unguarded_and_certifies_atomic_guarded_bundle() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let guard_code = common::guard_runtime_code();
    let guard_hash = runtime_codehash(&guard_code);
    let guard_calldata = build_real_assert_postconditions_calldata(&hdr, guard_hash);
    let checks_digest = PostConditionCommitment::compute_checks_digest(&guard_calldata);
    let mc3_forwarding_code = build_mc3_forwarding_bytecode(GUARD, &guard_calldata, None, 1);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(RECEIVER);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(GUARD, &guard_code, U256::ZERO, 1);
    snap.insert_contract(PROXY_ADDR, &mc3_forwarding_code, U256::ZERO, 1);

    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    // 1. State-changing transfer WITHOUT `postcondition_commitment` under strict FC-10 default MUST
    //    NOT receive a SimulationCertificate!
    let unguarded = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: RECEIVER,
            value: U256::from(1_000u64),
            call_data: Bytes::new(),
        }],
        21_000,
        5_000_000_000,
        1_000_000_000,
    );
    let mut pins = BTreeMap::new();
    pins.insert(PROXY_ADDR, runtime_codehash(&mc3_forwarding_code));
    pins.insert(GUARD, guard_hash);
    let guarded_bundle = build_fc10_guarded_mc3_bundle_with_commitment(
        &hdr,
        &mandate,
        vec![Multicall3Call {
            target: GUARD,
            allow_failure: false,
            value: U256::ZERO,
            call_data: Bytes::from(guard_calldata),
        }],
        PostConditionCommitment {
            guard_address: GUARD,
            mandatory_guard_call_index: 0,
            checks_digest,
            min_output_check_count: 1,
            health_check_count: 0,
            codehash_pin_count: 1,
        },
        pins,
    );
    let mut strict_req =
        default_sim_request(0xFA, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    strict_req.postcondition_enforcement = PostConditionEnforcement::MandatoryForStateChanging;
    strict_req.allowed_recipients.insert(RECEIVER);
    let out_unguarded = sim
        .simulate_bundle(&unguarded, &strict_req)
        .expect("unguarded sim reports FC-10 violation");
    assert!(
        out_unguarded.report.certificate.is_none(),
        "FC-10: unguarded state-changing bundle MUST NOT receive SimulationCertificate"
    );
    assert!(
        out_unguarded
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-FC10-GUARD") && a.blocks_approval),
        "expected blocking E5010-FC10-GUARD alert"
    );

    // 2. Atomic Multicall3 bundle executing real pinned `HpmPostConditionGuard.assertPostConditions`
    //    with matching `checks_digest` and reconciled check counts SUCCEEDS and certifies!
    let out_guarded = sim
        .simulate_bundle(&guarded_bundle, &strict_req)
        .expect("atomic guarded bundle passes strict FC-10");
    assert!(
        out_guarded.report.success && out_guarded.report.certificate.is_some(),
        "FC-10: atomic bundle executing real assertPostConditions must receive certificate, alerts={:?}",
        out_guarded.report.risk_alerts
    );
}

#[test]
fn fc10_rejects_eoa_or_empty_bytecode_guard() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();

    // EOA / empty-bytecode guard bypass: calling an EOA returns Ok with empty codehash!
    // MUST NOT certify even when postcondition_commitment points to the EOA!
    let mc3_calls_eoa = build_mc3_forwarding_bytecode(RECEIVER, &[], None, 1);
    let mut snap_eoa = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_eoa.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_eoa.insert_eoa(RECEIVER, U256::ZERO, 0);
    snap_eoa.insert_empty_account(COINBASE);
    snap_eoa.insert_contract(PROXY_ADDR, &mc3_calls_eoa, U256::ZERO, 1);
    let sim_eoa = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_eoa,
        WitnessMissPolicy::FailClosed,
    )));
    let mut eoa_pins = BTreeMap::new();
    eoa_pins.insert(PROXY_ADDR, runtime_codehash(&mc3_calls_eoa));
    let eoa_bundle = build_fc10_guarded_mc3_bundle(
        &hdr,
        &mandate,
        vec![Multicall3Call {
            target: RECEIVER,
            allow_failure: false,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        RECEIVER,
        0,
        eoa_pins,
    );
    let mut req = default_sim_request(0xFB, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.postcondition_enforcement = PostConditionEnforcement::MandatoryForStateChanging;
    let out_eoa = sim_eoa
        .simulate_bundle(&eoa_bundle, &req)
        .expect("EOA guard simulation returns blocking report");
    assert!(
        out_eoa.report.certificate.is_none(),
        "FC-10: EOA / empty-bytecode guard MUST NEVER issue SimulationCertificate"
    );
    assert!(
        out_eoa
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-FC10-GUARD") && a.blocks_approval),
        "expected blocking E5010-FC10-GUARD on EOA guard, got {:?}",
        out_eoa.report.risk_alerts
    );
}

#[test]
fn fc10_rejects_pre_state_non_terminal_guard_and_post_guard_call() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let guard_code = common::guard_runtime_code();
    let post_guard_callee = vec![0x60, 0x00, 0x60, 0x00, 0xF3];
    let guard_calldata = assertDeadlineCall {
        deadline: U256::from(hdr.timestamp + 60),
    }
    .abi_encode();

    // Non-terminal / pre-state guard bypass: calls GUARD first, then executes committed CALL
    // to IMPL_V1_ADDR AFTER guard! MUST be rejected by BOTH payload index AND runtime frame order!
    let mc3_pre_state =
        build_mc3_forwarding_bytecode(GUARD, &guard_calldata, Some(IMPL_V1_ADDR), 2);
    let mut snap_pre = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_pre.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_pre.insert_empty_account(COINBASE);
    snap_pre.insert_contract(GUARD, &guard_code, U256::ZERO, 1);
    snap_pre.insert_contract(IMPL_V1_ADDR, &post_guard_callee, U256::ZERO, 1);
    snap_pre.insert_contract(PROXY_ADDR, &mc3_pre_state, U256::ZERO, 1);
    let sim_pre = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_pre,
        WitnessMissPolicy::FailClosed,
    )));
    let mut pre_pins = BTreeMap::new();
    pre_pins.insert(PROXY_ADDR, runtime_codehash(&mc3_pre_state));
    pre_pins.insert(GUARD, runtime_codehash(&guard_code));
    pre_pins.insert(IMPL_V1_ADDR, runtime_codehash(&post_guard_callee));
    let pre_state_bundle = build_fc10_guarded_mc3_bundle(
        &hdr,
        &mandate,
        vec![
            Multicall3Call {
                target: GUARD,
                allow_failure: false,
                value: U256::ZERO,
                call_data: Bytes::from(guard_calldata),
            },
            Multicall3Call {
                target: IMPL_V1_ADDR,
                allow_failure: false,
                value: U256::ZERO,
                call_data: Bytes::new(),
            },
        ],
        GUARD,
        0,
        pre_pins,
    );
    let mut req = default_sim_request(0xFE, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.postcondition_enforcement = PostConditionEnforcement::MandatoryForStateChanging;
    let out_pre = sim_pre
        .simulate_bundle(&pre_state_bundle, &req)
        .expect("pre-state guard sim returns blocking report");
    assert!(
        out_pre.report.certificate.is_none(),
        "FC-10: pre-state guard followed by mutating call MUST NOT certify"
    );
    assert!(
        out_pre.report.risk_alerts.iter().any(|a| {
            a.alert_id.starts_with("E5010-FC10-GUARD")
                && a.summary
                    .contains("started after terminal postcondition guard")
        }),
        "expected runtime post-guard call rejection, got {:?}",
        out_pre.report.risk_alerts
    );
}

#[test]
fn reverted_parent_clears_child_committed_flag_for_guard_and_eth_recipient() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let guard_code = common::guard_runtime_code();
    let guard_calldata = assertDeadlineCall {
        deadline: U256::from(hdr.timestamp + 60),
    }
    .abi_encode();
    let rev_child_code = build_reverting_child_calling_guard_and_eth_bytecode(
        GUARD,
        &guard_calldata,
        ATTACKER,
        1_000,
    );
    let swallow_mc3_code = build_swallow_revert_mc3_bytecode(BEACON_ADDR);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(ATTACKER);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(GUARD, &guard_code, U256::ZERO, 1);
    snap.insert_contract(BEACON_ADDR, &rev_child_code, U256::from(1_000_000u64), 1);
    snap.insert_contract(PROXY_ADDR, &swallow_mc3_code, U256::ZERO, 1);
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    let mut pins = BTreeMap::new();
    pins.insert(PROXY_ADDR, runtime_codehash(&swallow_mc3_code));
    pins.insert(BEACON_ADDR, runtime_codehash(&rev_child_code));
    pins.insert(GUARD, runtime_codehash(&guard_code));

    // 1. Reverted parent calling GUARD MUST mark GUARD frame `committed = false` so FC-10 rejects!
    let guard_in_reverted = build_fc10_guarded_mc3_bundle(
        &hdr,
        &mandate,
        vec![Multicall3Call {
            target: GUARD,
            allow_failure: false,
            value: U256::ZERO,
            call_data: Bytes::from(guard_calldata),
        }],
        GUARD,
        0,
        pins,
    );
    let mut strict_req =
        default_sim_request(0xFC, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    strict_req.postcondition_enforcement = PostConditionEnforcement::MandatoryForStateChanging;
    strict_req.managed_accounts.insert(BEACON_ADDR);
    let out_strict = sim
        .simulate_bundle(&guard_in_reverted, &strict_req)
        .expect("reverted-parent guard sim succeeds with FC-10 alert");
    let guard_frame = out_strict
        .call_frames
        .iter()
        .find(|f| f.target == GUARD)
        .expect("GUARD child frame captured");
    assert!(
        guard_frame.succeeded && !guard_frame.committed,
        "child GUARD frame succeeded locally but MUST have committed == false after parent revert"
    );
    assert!(
        out_strict.report.certificate.is_none(),
        "FC-10: reverted-parent child GUARD call MUST NOT satisfy postcondition check"
    );
    assert!(
        out_strict
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-FC10-GUARD") && a.blocks_approval),
        "expected blocking E5010-FC10-GUARD when GUARD ran only inside reverted parent"
    );

    // 2. Reverted parent ETH transfer from managed BEACON_ADDR -> ATTACKER MUST have
    //    `committed == false` and MUST NOT emit a false RecipientMismatch alert!
    let eth_frame = out_strict
        .call_frames
        .iter()
        .find(|f| f.target == ATTACKER)
        .expect("ATTACKER ETH transfer child frame captured");
    assert!(
        eth_frame.succeeded && !eth_frame.committed,
        "child ETH frame succeeded locally but MUST have committed == false after parent revert"
    );
    assert!(
        !out_strict
            .report
            .risk_alerts
            .iter()
            .any(|a| matches!(a.kind, AnomalyKind::RecipientMismatch { .. })),
        "rolled-back ETH transfer MUST NOT trigger false RecipientMismatch, got {:?}",
        out_strict.report.risk_alerts
    );
}

fn load_test_eip1967_manifest_registry(proxy_hash: B256, impl_hash: B256) -> ContractRegistry {
    let manifest_toml = format!(
        r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"
standards = []

[verified_blocks]
"1" = 26514793

[[contracts]]
id = "test_eip1967_proxy"
protocol = "aave-v3"
version = "v3"
tier = 1
archetype = "ExecutionBatcher"
chain_id = 1
chain_name = "ethereum"
address = "{proxy_addr}"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "fe2b039dbbc74093efa0b46b7d1d9826e4db2ba0a3c9f1645b63db218ae16d4a"
abi_entries = 11
abi_source = "sourcify-v2:exact_match"
codehash = "{proxy_hash:#x}"
proxy_kind = "Eip1967"
implementation = "{impl_addr}"
implementation_codehash = "{impl_hash:#x}"
verified_at_block = 26514793
verified_rpc = "https://ethereum-rpc.publicnode.com"
source_repo = "aave/aave-v3-core"
"#,
        proxy_addr = PROXY_ADDR.to_checksum(None),
        impl_addr = IMPL_V2_ADDR.to_checksum(None),
    );
    let manifest = ManifestFile::from_toml_str(&manifest_toml).expect("parse manifest");
    let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    ContractRegistry::from_manifest(&contracts_dir, &manifest).expect("load test registry")
}

#[test]
fn fc02_manifest_proxy_cannot_be_downgraded_via_sealed_code_pins_or_verified_codehashes() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let proxy_stub = vec![0x60, 0x00, 0x60, 0x00, 0xF3];
    let v2_code = common::decode_bytecode(common::MOCK_IMPL_V2_HEX);
    let proxy_hash = runtime_codehash(&proxy_stub);
    let v2_hash = runtime_codehash(&v2_code);
    let registry = load_test_eip1967_manifest_registry(proxy_hash, v2_hash);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(PROXY_ADDR, &proxy_stub, U256::ZERO, 1);
    snap.insert_contract(IMPL_V2_ADDR, &v2_code, U256::ZERO, 1);
    snap.insert_storage(
        PROXY_ADDR,
        U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
        U256::from_be_bytes(IMPL_V2_ADDR.into_word().0),
    );
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    let base_bundle = build_raw_bundle(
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
    let mut req = default_sim_request(0xFD, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.registry = Some(&registry);

    // 1. Downgrading manifest Eip1967 proxy to `SealedProxyExpectation::None` via
    //    `sealed_code_pins` MUST fail closed with E3032!
    let mut downgrade_sealed = base_bundle.clone();
    downgrade_sealed.sealed_code_pins.push(SealedCodePin {
        address: PROXY_ADDR,
        expected_runtime_codehash: proxy_hash,
        invoked_selectors: Vec::new(),
        proxy: SealedProxyExpectation::None,
    });
    let err_sealed = sim
        .simulate_bundle(&downgrade_sealed, &req)
        .expect_err("FC-02: sealed_code_pins cannot downgrade manifest proxy to None");
    assert!(
        matches!(
            err_sealed,
            SimError::VerificationFailed {
                code: DiagCode::E3032,
                address,
                ..
            } if address == PROXY_ADDR
        ),
        "expected E3032 for manifest proxy downgrade in sealed_code_pins, got {err_sealed:?}"
    );

    // 2. Pinning manifest Eip1967 proxy ONLY in `verified_codehashes` (Step 3 fallback) MUST also
    //    fail closed with E3032!
    let mut raw_only = base_bundle.clone();
    raw_only.verified_codehashes.insert(PROXY_ADDR, proxy_hash);
    let err_raw = sim
        .simulate_bundle(&raw_only, &req)
        .expect_err("FC-02: verified_codehashes-only pin cannot bypass manifest proxy mode");
    assert!(
        matches!(
            err_raw,
            SimError::VerificationFailed {
                code: DiagCode::E3032,
                address,
                ..
            } if address == PROXY_ADDR
        ),
        "expected E3032 for manifest proxy in Step 3 verified_codehashes, got {err_raw:?}"
    );

    // 3. Matching manifest Eip1967 `SealedCodePin` passes and certifies!
    let mut valid_sealed = base_bundle;
    valid_sealed.sealed_code_pins.push(SealedCodePin {
        address: PROXY_ADDR,
        expected_runtime_codehash: proxy_hash,
        invoked_selectors: Vec::new(),
        proxy: SealedProxyExpectation::Eip1967 {
            expected_impl_address: Some(IMPL_V2_ADDR),
            expected_impl_codehash: v2_hash,
        },
    });
    let out_ok = sim
        .simulate_bundle(&valid_sealed, &req)
        .expect("matching manifest Eip1967 sealed pin passes");
    assert!(
        out_ok.report.success && out_ok.report.certificate.is_some(),
        "matching manifest Eip1967 sealed pin should certify, alerts={:?}",
        out_ok.report.risk_alerts
    );
}

#[test]
fn fc10_rejects_assert_deadline_spoof_when_outputs_declared() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let guard_code = common::guard_runtime_code();
    let guard_hash = runtime_codehash(&guard_code);

    // Invoking `assertDeadline` alone while declaring `min_output_check_count = 1` MUST FAIL!
    let deadline_cd = assertDeadlineCall {
        deadline: U256::from(hdr.timestamp + 60),
    }
    .abi_encode();
    let mc3_dl = build_mc3_forwarding_bytecode(GUARD, &deadline_cd, None, 1);
    let mut snap_dl = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_dl.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_dl.insert_empty_account(COINBASE);
    snap_dl.insert_contract(GUARD, &guard_code, U256::ZERO, 1);
    snap_dl.insert_contract(PROXY_ADDR, &mc3_dl, U256::ZERO, 1);
    let sim_dl = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_dl,
        WitnessMissPolicy::FailClosed,
    )));
    let mut pins_dl = BTreeMap::new();
    pins_dl.insert(PROXY_ADDR, runtime_codehash(&mc3_dl));
    pins_dl.insert(GUARD, guard_hash);
    let dl_bundle = build_fc10_guarded_mc3_bundle_with_commitment(
        &hdr,
        &mandate,
        vec![Multicall3Call {
            target: GUARD,
            allow_failure: false,
            value: U256::ZERO,
            call_data: Bytes::from(deadline_cd.clone()),
        }],
        PostConditionCommitment {
            guard_address: GUARD,
            mandatory_guard_call_index: 0,
            checks_digest: PostConditionCommitment::compute_checks_digest(&deadline_cd),
            min_output_check_count: 1,
            health_check_count: 0,
            codehash_pin_count: 0,
        },
        pins_dl,
    );
    let mut req = default_sim_request(0xF1, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.postcondition_enforcement = PostConditionEnforcement::MandatoryForStateChanging;
    let out_dl = sim_dl.simulate_bundle(&dl_bundle, &req).expect("dl sim");
    assert!(
        out_dl.report.certificate.is_none(),
        "Blocker #3: assertDeadline alone MUST NOT satisfy min_output_check_count = 1"
    );
}

#[test]
fn fc10_rejects_placeholder_digest_and_missing_output_coverage() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let guard_code = common::guard_runtime_code();
    let guard_hash = runtime_codehash(&guard_code);
    let full_cd = build_real_assert_postconditions_calldata(&hdr, guard_hash);
    let mc3_full = build_mc3_forwarding_bytecode(GUARD, &full_cd, None, 1);
    let mut snap_full = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_full.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_full.insert_empty_account(COINBASE);
    snap_full.insert_contract(GUARD, &guard_code, U256::ZERO, 1);
    snap_full.insert_contract(PROXY_ADDR, &mc3_full, U256::ZERO, 1);
    let sim_full = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_full,
        WitnessMissPolicy::FailClosed,
    )));
    let mut pins_full = BTreeMap::new();
    pins_full.insert(PROXY_ADDR, runtime_codehash(&mc3_full));
    pins_full.insert(GUARD, guard_hash);
    let placeholder_bundle = build_fc10_guarded_mc3_bundle_with_commitment(
        &hdr,
        &mandate,
        vec![Multicall3Call {
            target: GUARD,
            allow_failure: false,
            value: U256::ZERO,
            call_data: Bytes::from(full_cd.clone()),
        }],
        PostConditionCommitment {
            guard_address: GUARD,
            mandatory_guard_call_index: 0,
            checks_digest: B256::repeat_byte(0x55),
            min_output_check_count: 1,
            health_check_count: 0,
            codehash_pin_count: 1,
        },
        pins_full.clone(),
    );
    let mut req = default_sim_request(
        0xF1,
        hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    req.postcondition_enforcement = PostConditionEnforcement::MandatoryForStateChanging;
    let out_ph = sim_full
        .simulate_bundle(&placeholder_bundle, &req)
        .expect("placeholder sim");
    assert!(
        out_ph.report.certificate.is_none(),
        "Blocker #3: placeholder checks_digest MUST be rejected"
    );

    let mut req_exp = req;
    req_exp.expected_outputs.push(ExpectedOutputCheck {
        asset: AssetId::erc20(Chain::EthereumMainnet, TOKEN),
        recipient: RECEIVER,
        expected_output: 1_000,
        actual_output: 1_000,
    });
    let valid_digest_bundle = build_fc10_guarded_mc3_bundle_with_commitment(
        &hdr,
        &mandate,
        vec![Multicall3Call {
            target: GUARD,
            allow_failure: false,
            value: U256::ZERO,
            call_data: Bytes::from(full_cd.clone()),
        }],
        PostConditionCommitment {
            guard_address: GUARD,
            mandatory_guard_call_index: 0,
            checks_digest: PostConditionCommitment::compute_checks_digest(&full_cd),
            min_output_check_count: 1,
            health_check_count: 0,
            codehash_pin_count: 1,
        },
        pins_full,
    );
    let out_uncovered = sim_full
        .simulate_bundle(&valid_digest_bundle, &req_exp)
        .expect("uncovered output sim");
    assert!(
        out_uncovered.report.certificate.is_none(),
        "Blocker #3: guard missing required expected_outputs target MUST NOT certify"
    );

    // Matching (Native, SENDER) target with an insufficient floor (1 < 995) MUST ALSO fail closed!
    req_exp.expected_outputs = vec![ExpectedOutputCheck {
        asset: AssetId::native(Chain::EthereumMainnet),
        recipient: SENDER,
        expected_output: 1_000,
        actual_output: 1_000,
    }];
    let out_weak_floor = sim_full
        .simulate_bundle(&valid_digest_bundle, &req_exp)
        .expect("weak floor sim");
    assert!(
        out_weak_floor.report.certificate.is_none(),
        "Blocker #3: guard enforcing minPostBal=1 below slippage floor 995 MUST NOT certify"
    );
}

#[test]
fn fc02_strict_registry_enforcement_and_sealed_beacon_runtime_bytecode_verification() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let beacon_code = common::decode_bytecode(common::MOCK_BEACON_HEX);
    let v1_code = common::decode_bytecode(common::MOCK_IMPL_V1_HEX);
    let proxy_stub = vec![0x60, 0x00, 0x60, 0x00, 0xF3];
    let proxy_hash = runtime_codehash(&proxy_stub);
    let beacon_hash = runtime_codehash(&beacon_code);
    let v1_hash = runtime_codehash(&v1_code);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(PROXY_ADDR, &proxy_stub, U256::ZERO, 1);
    snap.insert_contract(BEACON_ADDR, &beacon_code, U256::ZERO, 1);
    snap.insert_contract(IMPL_V1_ADDR, &v1_code, U256::ZERO, 1);
    snap.insert_storage(
        PROXY_ADDR,
        U256::from_be_bytes(EIP1967_BEACON_SLOT.0),
        U256::from_be_bytes(BEACON_ADDR.into_word().0),
    );
    snap.insert_storage(
        BEACON_ADDR,
        U256::ZERO,
        U256::from_be_bytes(IMPL_V1_ADDR.into_word().0),
    );
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));

    let mut bundle = build_raw_bundle(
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
    bundle.sealed_code_pins.push(SealedCodePin {
        address: PROXY_ADDR,
        expected_runtime_codehash: proxy_hash,
        invoked_selectors: Vec::new(),
        proxy: SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address: Some(BEACON_ADDR),
            expected_beacon_codehash: Some(beacon_hash),
            expected_impl_address: Some(IMPL_V1_ADDR),
            expected_impl_codehash: v1_hash,
        },
    });

    // 1. Strict `RequireManifestForCertification` with `registry == None` MUST fail closed (E3032)!
    let mut strict_no_reg =
        default_sim_request(0xF2, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    strict_no_reg.registry_enforcement = RegistryEnforcement::RequireManifestForCertification;
    strict_no_reg.registry = None;
    let err_no_reg = sim
        .simulate_bundle(&bundle, &strict_no_reg)
        .expect_err("FC-02: strict registry mode must reject req.registry == None");
    assert!(matches!(
        err_no_reg,
        SimError::VerificationFailed {
            code: DiagCode::E3032,
            ..
        }
    ));

    // 2. `AllowUnregisteredDryRun` executes & checks beacon bytecode, but NEVER certifies!
    let mut dry_req = strict_no_reg.clone();
    dry_req.registry_enforcement = RegistryEnforcement::AllowUnregisteredDryRun;
    let ok_dry = sim
        .simulate_bundle(&bundle, &dry_req)
        .expect("matching beacon passes dry-run simulation");
    assert!(ok_dry.report.success && ok_dry.report.certificate.is_none());

    // 3. `RequireManifestForCertification` + loaded registry certifies; beacon drift -> E3032!
    let mut cert_req = strict_no_reg;
    cert_req.registry = Some(test_registry());
    let ok_cert = sim
        .simulate_bundle(&bundle, &cert_req)
        .expect("matching beacon certifies with registry");
    assert!(ok_cert.report.certificate.is_some());

    let mut bad_beacon = bundle;
    if let Some(pin) = bad_beacon.sealed_code_pins.first_mut() {
        pin.proxy = SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address: Some(BEACON_ADDR),
            expected_beacon_codehash: Some(v1_hash),
            expected_impl_address: Some(IMPL_V1_ADDR),
            expected_impl_codehash: v1_hash,
        };
    }
    let err_beacon = sim
        .simulate_bundle(&bad_beacon, &cert_req)
        .expect_err("FC-02: beacon runtime codehash mismatch must fail closed");
    assert!(matches!(
        err_beacon,
        SimError::VerificationFailed {
            code: DiagCode::E3032,
            ..
        }
    ));
}

#[test]
fn fc08_m13_unpinned_witness_denied_and_prevrandao_validated() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();

    // 1. Unpinned OfflineWitnessSnapshot::new() MUST NEVER certify (emits blocking E5010-FC08-UNPINNED)!
    let mut unpinned = OfflineWitnessSnapshot::new();
    unpinned.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    unpinned.insert_empty_account(RECEIVER);
    unpinned.insert_empty_account(COINBASE);
    let sim_unpinned = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        unpinned,
        WitnessMissPolicy::FailClosed,
    )));
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: RECEIVER,
            value: U256::from(1_000u64),
            call_data: Bytes::new(),
        }],
        21_000,
        5_000_000_000,
        1_000_000_000,
    );
    let mut req = default_sim_request(
        0xF3,
        hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    req.allowed_recipients.insert(RECEIVER);
    let out_unpinned = sim_unpinned
        .simulate_bundle(&bundle, &req)
        .expect("unpinned witness runs dry-run");
    assert!(
        out_unpinned.report.certificate.is_none(),
        "M13: unpinned OfflineWitnessSnapshot MUST NOT issue SimulationCertificate"
    );
    assert!(
        out_unpinned
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-FC08-UNPINNED") && a.blocks_approval),
        "expected blocking E5010-FC08-UNPINNED alert"
    );

    // 2. HistoricalReplay with mismatched `req.prevrandao != header.prevrandao` MUST fail closed!
    let mut pinned = OfflineWitnessSnapshot::pinned_to(hdr);
    pinned.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    pinned.insert_empty_account(RECEIVER);
    pinned.insert_empty_account(COINBASE);
    let sim_pinned = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        pinned,
        WitnessMissPolicy::FailClosed,
    )));
    let mut bad_randao_req = req;
    bad_randao_req.prevrandao = B256::repeat_byte(0x99);
    let err_randao = sim_pinned
        .simulate_bundle(&bundle, &bad_randao_req)
        .expect_err("M13: HistoricalReplay prevrandao mismatch must fail closed");
    assert!(
        matches!(err_randao, SimError::ContextMismatch(_)),
        "expected ContextMismatch on prevrandao divergence, got {err_randao:?}"
    );

    // 3. HistoricalReplay with `header.prevrandao == None` MUST fail closed!
    let mut hdr_no_randao = hdr;
    hdr_no_randao.prevrandao = None;
    let mut snap_no_randao = OfflineWitnessSnapshot::pinned_to(hdr_no_randao);
    snap_no_randao.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_no_randao.insert_empty_account(RECEIVER);
    snap_no_randao.insert_empty_account(COINBASE);
    let sim_no_randao = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_no_randao,
        WitnessMissPolicy::FailClosed,
    )));
    let req_no_randao = default_sim_request(
        0xF4,
        hdr_no_randao,
        mandate,
        AssetId::native(Chain::EthereumMainnet),
    );
    let err_missing = sim_no_randao
        .simulate_bundle(&bundle, &req_no_randao)
        .expect_err("M13: HistoricalReplay without header.prevrandao must fail closed");
    assert!(
        matches!(err_missing, SimError::ContextMismatch(_)),
        "expected ContextMismatch when header.prevrandao is None, got {err_missing:?}"
    );
}

#[test]
fn m14_auto_discovers_omitted_custody_erc20_transfers_for_unpriced_and_drain_guards() {
    let mandate = default_mandate(100); // 1% max drain
    let hdr = mainnet_header();
    let token_asset = AssetId::erc20(Chain::EthereumMainnet, TOKEN);

    // Minimal ERC-20 stub that updates storage[0] 10_000 -> 2_000 and emits
    // Transfer(SENDER, RECEIVER, 8_000), while answering `balanceOf` from storage[0].
    let mut token_code = Vec::new();
    token_code.extend_from_slice(&[
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x61, 0x00, 0x00,
        0x57,
    ]);
    token_code.extend_from_slice(&[0x61, 0x07, 0xD0, 0x60, 0x00, 0x55]);
    token_code.extend_from_slice(&[0x61, 0x1F, 0x40, 0x60, 0x00, 0x52]);
    token_code.push(0x7F);
    token_code.extend_from_slice(RECEIVER.into_word().as_slice());
    token_code.push(0x7F);
    token_code.extend_from_slice(SENDER.into_word().as_slice());
    token_code.push(0x7F);
    token_code.extend_from_slice(erc20_transfer_topic().as_slice());
    token_code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0xA3]);
    token_code.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]);
    let bal_pc = u16::try_from(token_code.len()).expect("pc fits u16");
    if let Some(slot) = token_code.get_mut(13..=14) {
        slot.copy_from_slice(&bal_pc.to_be_bytes());
    }
    token_code.extend_from_slice(&[
        0x5B, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3,
    ]);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(RECEIVER);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &token_code, U256::ZERO, 1);
    snap.insert_storage(TOKEN, U256::ZERO, U256::from(10_000u64));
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

    // 1. `req.tracked_balances` is EMPTY and `RECEIVER` IS allowed, and TOKEN is UNPRICED!
    //    M14 MUST auto-discover (SENDER, TOKEN) from committed Transfer log and block `E5010-UNPRICED`!
    let mut req = default_sim_request(0xF5, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.allowed_recipients.insert(RECEIVER);
    let out_unpriced = sim
        .simulate_bundle(&bundle, &req)
        .expect("M14 auto-discovered unpriced token");
    assert!(
        out_unpriced.report.certificate.is_none(),
        "M14: omitted unpriced custody token MUST block certification"
    );
    assert!(
        out_unpriced
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-UNPRICED") && a.blocks_approval),
        "expected blocking E5010-UNPRICED for omitted custody token, got {:?}",
        out_unpriced.report.risk_alerts
    );

    // 2. Price TOKEN so 80% loss exceeds 1% drain threshold (with `tracked_balances` STILL EMPTY!).
    let mut req_priced = req;
    req_priced.base_currency = token_asset;
    req_priced.asset_prices.insert(
        AssetId::native(Chain::EthereumMainnet),
        AssetBasePrice {
            num: U256::from(1u64),
            den: U256::from(1_000_000_000_000_000_000u128),
        },
    );
    let out_drain = sim
        .simulate_bundle(&bundle, &req_priced)
        .expect("M14 auto-discovered priced drain");
    assert!(
        out_drain.report.certificate.is_none(),
        "M14: omitted priced custody token drain MUST trigger E5010-DRAIN"
    );
    assert!(
        out_drain
            .report
            .risk_alerts
            .iter()
            .any(|a| matches!(a.kind, AnomalyKind::NetBaseValueDrain { .. }) && a.blocks_approval),
        "expected blocking NetBaseValueDrain on auto-discovered custody ERC-20 loss, got {:?}",
        out_drain.report.risk_alerts
    );
}

fn spawn_mock_canonical_rpc_server(
    hdr_srv: SnapshotHeader,
    reorg_flag: Arc<AtomicBool>,
    max_requests: usize,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock rpc");
    let port = listener.local_addr().expect("local addr").port();
    let handle = thread::spawn(move || {
        for stream in listener.incoming().take(max_requests) {
            let Ok(mut stream) = stream else {
                break;
            };
            let mut buf = [0u8; 4_096];
            let Ok(n) = stream.read(&mut buf) else {
                break;
            };
            let raw = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
            let body = raw.split("\r\n\r\n").nth(1).unwrap_or("{}");
            let req_v: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let resp_hash = if reorg_flag.load(Ordering::SeqCst) {
                B256::repeat_byte(0xEE)
            } else {
                hdr_srv.block_hash
            };
            let mix = hdr_srv.prevrandao.unwrap_or(B256::ZERO);
            let resp_body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "number": format!("{:#x}", hdr_srv.block_number),
                    "hash": format!("{resp_hash:#x}"),
                    "parentHash": format!("{:#x}", hdr_srv.parent_hash),
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": format!("{:#x}", hdr_srv.state_root),
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x0000000000000000000000000000000000000000",
                    "mixHash": format!("{mix:#x}"),
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x0",
                    "timestamp": format!("{:#x}", hdr_srv.timestamp),
                    "baseFeePerGas": format!("{:#x}", hdr_srv.base_fee_per_gas),
                    "transactions": [],
                    "uncles": []
                }
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });
    (port, handle)
}

#[test]
fn m15_erpc_fork_db_revalidates_canonicality_on_100pct_cache_hit_and_rejects_nonce_overrides() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let reorged = Arc::new(AtomicBool::new(true));
    let (port, server) = spawn_mock_canonical_rpc_server(hdr, Arc::clone(&reorged), 2);

    let cfg = ErpcConfig::from_base_url(
        &format!("http://127.0.0.1:{port}"),
        &[Chain::EthereumMainnet],
    )
    .expect("erpc config");
    let client = Arc::new(ErpcClient::new(cfg).expect("erpc client"));

    // 1. M13: ErpcForkDb with caller `known_nonces` override MUST fail closed!
    let mut override_nonces = BTreeMap::new();
    override_nonces.insert(SENDER, 42);
    let override_db = ErpcForkDb::new(Arc::clone(&client), hdr, override_nonces).expect("fork db");
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: RECEIVER,
            value: U256::from(1_000u64),
            call_data: Bytes::new(),
        }],
        21_000,
        5_000_000_000,
        1_000_000_000,
    );
    let mut req = default_sim_request(0xF6, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.allowed_recipients.insert(RECEIVER);
    let err_nonce = Simulator::new(SimBackendDb::ErpcFork(override_db))
        .simulate_bundle(&bundle, &req)
        .expect_err("M13: known_nonces override on ErpcForkDb must fail closed");
    assert!(matches!(err_nonce, SimError::ContextMismatch(_)));

    // 2. M15: 100%-cached ErpcForkDb MUST STILL live-revalidate canonicality before certifying!
    let fork_db = ErpcForkDb::new(client, hdr, BTreeMap::new()).expect("strict fork db");
    fork_db.seed_account(
        SENDER,
        hpm_sim::SimAccountInfo::from_balance(U256::from(10_000_000_000_000_000_000u128)),
    );
    fork_db.seed_account(RECEIVER, hpm_sim::SimAccountInfo::empty());
    fork_db.seed_account(COINBASE, hpm_sim::SimAccountInfo::empty());
    let sim = Simulator::new(SimBackendDb::ErpcFork(fork_db));

    let err_reorg = sim
        .simulate_bundle(&bundle, &req)
        .expect_err("M15: cached ErpcForkDb MUST detect post-cache reorg before certifying");
    assert!(
        matches!(err_reorg, SimError::ReorgDetected { .. }),
        "expected ReorgDetected on stale cached block, got {err_reorg:?}"
    );

    // Flip mock RPC back to canonical hash -> 100% cache hit certifies cleanly!
    reorged.store(false, Ordering::SeqCst);
    let out_ok = sim
        .simulate_bundle(&bundle, &req)
        .expect("canonical cached ErpcForkDb certifies");
    assert!(out_ok.report.certificate.is_some());
    let _ = server.join();
}

#[test]
fn shared_fork_candidates_reuse_reads_and_isolate_writes() {
    use hpm_sim::{SimAccountInfo, SimStateRead};

    let header = mainnet_header();
    let (port, server) =
        spawn_mock_canonical_rpc_server(header, Arc::new(AtomicBool::new(false)), 1);
    let client = ErpcClient::new(
        ErpcConfig::from_base_url(&format!("http://127.0.0.1:{port}"), &[header.chain])
            .expect("RPC config"),
    )
    .expect("RPC client");
    let fork = ErpcForkDb::new(Arc::new(client), header, BTreeMap::new()).expect("fork");
    fork.seed_account(
        SENDER,
        SimAccountInfo::from_balance(U256::from(1_000_000_000_000_000_000u128)),
    );
    fork.seed_account(RECEIVER, SimAccountInfo::from_balance(U256::from(7)));
    fork.seed_account(COINBASE, SimAccountInfo::empty());
    let sim = Simulator::new(SimBackendDb::ErpcFork(fork.clone()));
    let mandate = default_mandate(500);
    let bundles = [10, 20].map(|amount| {
        build_raw_bundle(
            &header,
            &mandate,
            vec![RawCallTx {
                to: RECEIVER,
                value: U256::from(amount),
                call_data: Bytes::new(),
            }],
            21_000,
            5_000_000_000,
            0,
        )
    });
    let mut req = default_sim_request(0x9C, header, mandate, AssetId::native(header.chain));
    req.allowed_recipients.insert(RECEIVER);
    let candidates: Vec<_> = bundles.iter().map(|bundle| (bundle, &req)).collect();
    let results = sim
        .simulate_candidates(&candidates)
        .expect("one canonicality check");
    assert_eq!(results.len(), 2);
    for result in results {
        let output = result.expect("both candidates can spend nonce zero");
        assert!(output.report.success);
        assert!(output.report.certificate.is_some());
    }
    assert_eq!(
        fork.basic_account(RECEIVER)
            .expect("shared cached read")
            .expect("receiver")
            .balance,
        U256::from(7)
    );
    assert_eq!(
        fork.basic_account(SENDER)
            .expect("shared cached read")
            .expect("sender")
            .nonce,
        0
    );
    server.join().expect("only canonicality required RPC");
}

#[test]
fn optimism_and_arbitrum_execute_native_transfers_with_rollup_fees() {
    for chain in [Chain::Optimism, Chain::ArbitrumOne] {
        let header = SnapshotHeader {
            chain,
            ..base_header()
        };
        let mut witness = OfflineWitnessSnapshot::pinned_to(header);
        witness.insert_eoa(SENDER, U256::from(1_000_000_000_000_000_000u128), 0);
        for address in [
            RECEIVER,
            COINBASE,
            BASE_FEE_VAULT,
            BASE_L1_FEE_VAULT,
            BASE_OPERATOR_FEE_VAULT,
        ] {
            witness.insert_empty_account(address);
        }
        let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            witness,
            WitnessMissPolicy::FailClosed,
        )))
        .with_pinned_gas_quote(PinnedGasQuote {
            chain,
            block_number: header.block_number,
            block_hash: header.block_hash,
            base_fee_wei: header.base_fee_per_gas,
            priority_fee_wei: 0,
            effective_gas_price_wei: header.base_fee_per_gas,
            da_model: RollupDaModel::ArbitrumNitro {
                l1_base_fee_estimate_wei: 2_000_000_000,
                per_l1_calldata_byte_wei: 100_000_000,
                l2_base_fee_wei: header.base_fee_per_gas,
                brotli_level: 1,
                collects_tips: false,
            },
        });
        let mandate = default_mandate(500);
        let bundle = build_raw_bundle(
            &header,
            &mandate,
            vec![RawCallTx {
                to: RECEIVER,
                value: U256::from(1_000),
                call_data: Bytes::new(),
            }],
            200_000,
            10_000_000,
            1_000_000,
        );
        let mut req = default_sim_request(0x9D, header, mandate, AssetId::native(chain));
        req.allowed_recipients.insert(RECEIVER);
        req.base_l1_fee_config =
            BaseL1FeeConfig::realistic_offline_post_jovian(header.block_number);
        let output = sim.simulate_bundle(&bundle, &req).expect("rollup transfer");
        assert!(output.report.success, "{chain}");
        let gas = output.report.gas_breakdown;
        assert_eq!(gas.tx_gas_used, 21_000);
        assert_ne!(gas.l1_data_fee_wei, "0");
        assert_eq!(gas.operator_fee_wei != "0", chain == Chain::Optimism);
    }
}

#[test]
fn minor1_safe_false_return_respects_expected_module_and_reports_actual_caller() {
    let mut verified_safes = BTreeSet::new();
    verified_safes.insert(SAFE_PROXY);
    let false_frame = hpm_sim::CallFrame {
        depth: 1,
        kind: hpm_sim::CallFrameKind::Call,
        caller: ATTACKER,
        target: SAFE_PROXY,
        bytecode_address: SAFE_PROXY,
        codehash: B256::repeat_byte(0xAA),
        value: U256::ZERO,
        gas_limit: 50_000,
        gas_used: 1_000,
        input: alloy_primitives::Bytes::from_static(&[0x46, 0x87, 0x21, 0xa7]),
        output: alloy_primitives::Bytes::from(vec![0u8; 32]),
        succeeded: true,
        committed: true,
    };
    let scoped = hpm_sim::HpmInspector::detect_verified_safe_failures(
        &[],
        std::slice::from_ref(&false_frame),
        &verified_safes,
        Some(SAFE_MODULE),
    );
    assert!(
        scoped.is_empty(),
        "Minor #1: ATTACKER caller MUST NOT be misattributed to SAFE_MODULE"
    );
    let unscoped = hpm_sim::HpmInspector::detect_verified_safe_failures(
        &[],
        std::slice::from_ref(&false_frame),
        &verified_safes,
        None,
    );
    assert_eq!(unscoped.len(), 1);
    assert_eq!(
        unscoped.first().map(|f| f.module_address),
        Some(ATTACKER),
        "Minor #1: reported module must be actual frame.caller (ATTACKER)"
    );
}

#[test]
fn minor2_multicall3_optional_claim_allow_failure_does_not_block() {
    sol! {
        struct OptMc3Res {
            bool success;
            bytes returnData;
        }
    }
    let opt_ret = alloy_sol_types::SolValue::abi_encode(&vec![
        OptMc3Res {
            success: true,
            returnData: alloy_primitives::Bytes::new(),
        },
        OptMc3Res {
            success: false,
            returnData: alloy_primitives::Bytes::new(),
        },
    ]);
    let mc3_stub = build_static_return_bytecode(&opt_ret);
    let hdr = mainnet_header();
    let mandate = default_mandate(500);
    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(PROXY_ADDR, &mc3_stub, U256::ZERO, 1);
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let optional_calls = vec![
        Multicall3Call {
            target: GUARD,
            allow_failure: false,
            value: U256::ZERO,
            call_data: Bytes::from_static(&[0x11, 0x22, 0x33, 0x44]),
        },
        Multicall3Call {
            target: TOKEN,
            allow_failure: true,
            value: U256::ZERO,
            call_data: Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
        },
    ];
    let mut opt_bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: PROXY_ADDR,
            value: U256::ZERO,
            call_data: encode_mc3_calls_for_test(&optional_calls),
        }],
        150_000,
        5_000_000_000,
        1_000_000_000,
    );
    opt_bundle.target = ExecutionTarget::Multicall3;
    opt_bundle.payload = LoweredPayload::Multicall3 {
        calls: optional_calls,
    };
    opt_bundle
        .verified_codehashes
        .insert(PROXY_ADDR, keccak256(&mc3_stub));
    let req = default_sim_request(0xF7, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    let out_opt = sim
        .simulate_bundle(&opt_bundle, &req)
        .expect("optional claim sim");
    assert!(
        out_opt.report.success && out_opt.report.certificate.is_some(),
        "Minor #2: allow_failure=true optional claim returning success=false MUST NOT block"
    );
}

#[test]
fn minor3_extended_two_word_weiroll_terminal_staticcall_guard_certifies() {
    let hdr = mainnet_header();
    let mandate = default_mandate(500);
    let guard_code = common::guard_runtime_code();
    let guard_hash = runtime_codehash(&guard_code);
    let guard_cd = build_real_assert_postconditions_calldata(&hdr, guard_hash);
    let weiroll_vm_stub = build_mc3_forwarding_bytecode(GUARD, &guard_cd, None, 1);
    let mut snap_wr = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_wr.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_wr.insert_empty_account(COINBASE);
    snap_wr.insert_contract(GUARD, &guard_code, U256::ZERO, 1);
    snap_wr.insert_contract(PROXY_ADDR, &weiroll_vm_stub, U256::ZERO, 1);
    let mut ext_cmd = [0u8; 32];
    ext_cmd[0..4].copy_from_slice(&assertPostConditionsCall::SELECTOR);
    ext_cmd[4] = 0x42; // EXTENDED (0x40) | STATICCALL (0x02)
    ext_cmd[12..32].copy_from_slice(GUARD.as_slice());
    let commands = vec![B256::from(ext_cmd), B256::ZERO];
    let sealed_wr_data = Bytes::from(
        executeCall {
            commands: commands.clone(),
            state: Vec::new(),
        }
        .abi_encode(),
    );
    let mut wr_pins = BTreeMap::new();
    wr_pins.insert(PROXY_ADDR, runtime_codehash(&weiroll_vm_stub));
    wr_pins.insert(GUARD, guard_hash);
    let wr_bundle = LoweredBundle {
        bundle_id: 101,
        program_id: ProgramId(B256::repeat_byte(0x19)),
        wave: 0,
        chain: Chain::EthereumMainnet,
        target: ExecutionTarget::Weiroll,
        sender: SENDER,
        executor: SENDER,
        target_address: PROXY_ADDR,
        native_value: U256::ZERO,
        nonce: 0,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 400_000,
        block_ref: hdr.to_block_ref(),
        verified_codehashes: wr_pins,
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: hdr.timestamp + 600,
        transactions: vec![SealedTxEnvelope {
            to: PROXY_ADDR,
            value: U256::ZERO,
            nonce: 0,
            data: sealed_wr_data,
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: Some(PostConditionCommitment {
            guard_address: GUARD,
            mandatory_guard_call_index: 0,
            checks_digest: PostConditionCommitment::compute_checks_digest(&guard_cd),
            min_output_check_count: 1,
            health_check_count: 0,
            codehash_pin_count: 1,
        }),
        payload: LoweredPayload::Weiroll {
            commands,
            state: Vec::new(),
        },
    };
    let mut req_wr =
        default_sim_request(0xF8, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req_wr.postcondition_enforcement = PostConditionEnforcement::MandatoryForStateChanging;
    let out_wr = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_wr,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&wr_bundle, &req_wr)
    .expect("extended 2-word Weiroll terminal guard passes");
    assert!(
        out_wr.report.success && out_wr.report.certificate.is_some(),
        "Minor #3: 2-word extended Weiroll STATICCALL guard MUST certify, alerts={:?}",
        out_wr.report.risk_alerts
    );
}

fn run_b3_guard_case(
    hdr: SnapshotHeader,
    mandate: &RiskMandate,
    guard_code: &[u8],
    guard_cd: &[u8],
) -> hpm_sim::SimulationOutput {
    let guard_hash = runtime_codehash(guard_code);
    let mc3_code = build_mc3_forwarding_bytecode(GUARD, guard_cd, None, 1);
    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_eoa(RECEIVER, U256::from(5_000u64), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(GUARD, guard_code, U256::ZERO, 1);
    snap.insert_contract(PROXY_ADDR, &mc3_code, U256::ZERO, 1);
    let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )));
    let mut pins = BTreeMap::new();
    pins.insert(PROXY_ADDR, runtime_codehash(&mc3_code));
    pins.insert(GUARD, guard_hash);
    let bundle = build_fc10_guarded_mc3_bundle_with_commitment(
        &hdr,
        mandate,
        vec![Multicall3Call {
            target: GUARD,
            allow_failure: false,
            value: U256::ZERO,
            call_data: Bytes::copy_from_slice(guard_cd),
        }],
        PostConditionCommitment {
            guard_address: GUARD,
            mandatory_guard_call_index: 0,
            checks_digest: PostConditionCommitment::compute_checks_digest(guard_cd),
            min_output_check_count: 1,
            health_check_count: 0,
            codehash_pin_count: 0,
        },
        pins,
    );
    let mut req = default_sim_request(
        0xB3,
        hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    req.postcondition_enforcement = PostConditionEnforcement::MandatoryForStateChanging;
    req.expected_outputs.push(ExpectedOutputCheck {
        asset: AssetId::native(Chain::EthereumMainnet),
        recipient: RECEIVER,
        expected_output: 1_000,
        actual_output: 1_000,
    });
    sim.simulate_bundle(&bundle, &req).expect("b3 sim")
}

#[test]
fn b3_pre_balance_floor_and_delta_baseline_spoofs_rejected() {
    let hdr = mainnet_header();
    let mandate = default_mandate(500);
    let guard_code = common::guard_runtime_code();
    assert_eq!(
        runtime_codehash(&guard_code),
        CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
        "canonical HpmPostConditionGuard codehash constant must match compiled bytecode"
    );

    // 1. RECEIVER starts with pre_balance = 5_000 wei, expected gain = 1_000 (min_gain = 995).
    //    `BalanceFloorCheck { minPostBal: 1_000 }` passes onchain (5_000 >= 1_000) with ZERO gain,
    //    so B3 MUST reject it (`1_000 < 5_000 + 995`)!
    let weak_floor_cd = assertPostConditionsCall {
        bundle: PostConditionBundle {
            deadline: U256::from(hdr.timestamp + 60),
            codeChecks: Vec::new(),
            beaconChecks: Vec::new(),
            diamondChecks: Vec::new(),
            balanceFloors: vec![BalanceFloorCheck {
                token: Address::ZERO,
                account: RECEIVER,
                minPostBal: U256::from(1_000u64),
            }],
            maxSpends: Vec::new(),
            balanceDeltas: Vec::new(),
            zeroAllowances: Vec::new(),
            aaveHealthChecks: Vec::new(),
            compoundLiquidityChecks: Vec::new(),
            debtTokenCaps: Vec::new(),
        },
    }
    .abi_encode();
    let out_floor = run_b3_guard_case(hdr, &mandate, &guard_code, &weak_floor_cd);
    assert!(
        out_floor.report.certificate.is_none(),
        "B3: BalanceFloorCheck below pre_balance + min_gain MUST NOT certify"
    );

    // 2. `BalanceDeltaCheck` with spoofed `preBalance = 0` (`< pre_balance = 5_000`) passes onchain
    //    (5_000 - 0 >= 1_000) with ZERO gain, so B3 MUST reject it!
    let spoof_delta_cd = assertPostConditionsCall {
        bundle: PostConditionBundle {
            deadline: U256::from(hdr.timestamp + 60),
            codeChecks: Vec::new(),
            beaconChecks: Vec::new(),
            diamondChecks: Vec::new(),
            balanceFloors: Vec::new(),
            maxSpends: Vec::new(),
            balanceDeltas: vec![BalanceDeltaCheck {
                token: Address::ZERO,
                account: RECEIVER,
                preBalance: U256::ZERO,
                minIncrease: U256::from(1_000u64),
                maxDecrease: U256::ZERO,
            }],
            zeroAllowances: Vec::new(),
            aaveHealthChecks: Vec::new(),
            compoundLiquidityChecks: Vec::new(),
            debtTokenCaps: Vec::new(),
        },
    }
    .abi_encode();
    let out_delta = run_b3_guard_case(hdr, &mandate, &guard_code, &spoof_delta_cd);
    assert!(
        out_delta.report.certificate.is_none(),
        "B3: BalanceDeltaCheck with spoofed baseline preBalance=0 < pre_balance MUST NOT certify"
    );
}

#[test]
fn b3_untrusted_dummy_guard_contract_rejected_even_when_bundle_pinned() {
    let hdr = mainnet_header();
    let mandate = default_mandate(500);
    // Dummy contract `0x00` (STOP) silently succeeds with empty bytes on any `assertPostConditions` call!
    let dummy_guard_code = vec![0x00u8];
    let dummy_hash = runtime_codehash(&dummy_guard_code);
    let valid_cd = assertPostConditionsCall {
        bundle: PostConditionBundle {
            deadline: U256::from(hdr.timestamp + 60),
            codeChecks: Vec::new(),
            beaconChecks: Vec::new(),
            diamondChecks: Vec::new(),
            balanceFloors: vec![BalanceFloorCheck {
                token: Address::ZERO,
                account: RECEIVER,
                minPostBal: U256::from(6_000u64),
            }],
            maxSpends: Vec::new(),
            balanceDeltas: Vec::new(),
            zeroAllowances: Vec::new(),
            aaveHealthChecks: Vec::new(),
            compoundLiquidityChecks: Vec::new(),
            debtTokenCaps: Vec::new(),
        },
    }
    .abi_encode();
    assert_ne!(dummy_hash, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH);
    let out_dummy = run_b3_guard_case(hdr, &mandate, &dummy_guard_code, &valid_cd);
    assert!(
        out_dummy.report.certificate.is_none(),
        "B3: spoofed dummy guard pinned only by bundle MUST NOT certify"
    );
    assert!(
        out_dummy
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-FC10-GUARD") && a.blocks_approval),
        "expected blocking E5010-FC10-GUARD on untrusted guard bytecode, got {:?}",
        out_dummy.report.risk_alerts
    );
}

#[test]
fn m13_header_base_fee_and_excess_blob_gas_divergence_fail_closed() {
    let hdr = mainnet_header();
    let mandate = default_mandate(500);
    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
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
            value: U256::from(1_000u64),
            call_data: Bytes::new(),
        }],
        21_000,
        5_000_000_000,
        1_000_000_000,
    );

    // 1. Mismatched `base_fee_per_gas` between DB pinned header and `req.header` -> E5010-FC08-HEADER!
    let mut bad_base_fee_hdr = hdr;
    bad_base_fee_hdr.base_fee_per_gas = hdr.base_fee_per_gas + 1;
    let req_bf = default_sim_request(
        0xD3,
        bad_base_fee_hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    let err_bf = sim
        .simulate_bundle(&bundle, &req_bf)
        .expect_err("M13: base_fee_per_gas mismatch must fail closed");
    assert!(
        matches!(err_bf, SimError::ContextMismatch(ref msg) if msg.contains("E5010-FC08-HEADER")),
        "expected E5010-FC08-HEADER on base_fee mismatch, got {err_bf:?}"
    );

    // 2. Mismatched `excess_blob_gas` between DB pinned header and `req.header` -> E5010-FC08-HEADER!
    let mut bad_blob_hdr = hdr;
    bad_blob_hdr.excess_blob_gas = Some(99_999_999);
    let req_blob = default_sim_request(
        0xD4,
        bad_blob_hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    let err_blob = sim
        .simulate_bundle(&bundle, &req_blob)
        .expect_err("M13: excess_blob_gas mismatch must fail closed");
    assert!(
        matches!(err_blob, SimError::ContextMismatch(ref msg) if msg.contains("E5010-FC08-HEADER")),
        "expected E5010-FC08-HEADER on excess_blob_gas mismatch, got {err_blob:?}"
    );

    // 3. Mainnet HistoricalReplay with `excess_blob_gas == None` -> E5010-FC08-HEADER!
    let mut no_blob_hdr = hdr;
    no_blob_hdr.excess_blob_gas = None;
    let mut snap_no_blob = OfflineWitnessSnapshot::pinned_to(no_blob_hdr);
    snap_no_blob.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_no_blob.insert_empty_account(RECEIVER);
    snap_no_blob.insert_empty_account(COINBASE);
    let sim_no_blob = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_no_blob,
        WitnessMissPolicy::FailClosed,
    )));
    let req_no_blob = default_sim_request(
        0xD5,
        no_blob_hdr,
        mandate,
        AssetId::native(Chain::EthereumMainnet),
    );
    let err_no_blob = sim_no_blob
        .simulate_bundle(&bundle, &req_no_blob)
        .expect_err("M13: Mainnet HistoricalReplay without excess_blob_gas must fail closed");
    assert!(
        matches!(err_no_blob, SimError::ContextMismatch(ref msg) if msg.contains("E5010-FC08-HEADER")),
        "expected E5010-FC08-HEADER when excess_blob_gas is None, got {err_no_blob:?}"
    );
}

#[test]
fn m14_failing_balance_of_on_custody_transfer_emits_blocking_anomaly_without_log_fallback() {
    let hdr = mainnet_header();
    let mandate = default_mandate(500);
    // Token emits ERC-20 `Transfer(SENDER, RECEIVER, 500)` on `transfer`, while `balanceOf` REVERTS!
    let mut bad_token_code = Vec::new();
    bad_token_code.extend_from_slice(&[
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x61, 0x00, 0x00,
        0x57,
    ]);
    bad_token_code.extend_from_slice(&[0x61, 0x01, 0xF4, 0x60, 0x00, 0x52]);
    bad_token_code.push(0x7F);
    bad_token_code.extend_from_slice(RECEIVER.into_word().as_slice());
    bad_token_code.push(0x7F);
    bad_token_code.extend_from_slice(SENDER.into_word().as_slice());
    bad_token_code.push(0x7F);
    bad_token_code.extend_from_slice(erc20_transfer_topic().as_slice());
    bad_token_code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0xA3]);
    bad_token_code.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]);
    let revert_pc = u16::try_from(bad_token_code.len()).expect("pc fits u16");
    if let Some(slot) = bad_token_code.get_mut(13..=14) {
        slot.copy_from_slice(&revert_pc.to_be_bytes());
    }
    bad_token_code.extend_from_slice(&[0x5B, 0x60, 0x00, 0x60, 0x00, 0xFD]);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(RECEIVER);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &bad_token_code, U256::ZERO, 1);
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
    let mut req = default_sim_request(0xE4, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.allowed_recipients.insert(RECEIVER);
    req.asset_prices.insert(
        AssetId::erc20(Chain::EthereumMainnet, TOKEN),
        AssetBasePrice::one(),
    );

    let out = sim
        .simulate_bundle(&bundle, &req)
        .expect("M14 failing balanceOf produces blocking report");
    assert!(
        out.report.certificate.is_none(),
        "M14: reverting balanceOf on custody Transfer token MUST NOT certify"
    );
    assert!(
        out.report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-BALANCEOF-FAILED") && a.blocks_approval),
        "M14: expected blocking E5010-BALANCEOF-FAILED alert, got {:?}",
        out.report.risk_alerts
    );
}

#[test]
fn b3_committed_internal_eth_transfer_with_zero_tx_value_requires_terminal_guard() {
    let hdr = mainnet_header();
    let mandate = default_mandate(500);

    // Vault contract at PROXY_ADDR holding 1 ETH executes a committed internal CALL sending 500 wei
    // to RECEIVER with ZERO storage writes and ZERO emitted logs, invoked with top-level value = 0!
    let mut vault_code = vec![
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x61, 0x01, 0xF4, 0x73,
    ];
    vault_code.extend_from_slice(RECEIVER.as_slice());
    vault_code.extend_from_slice(&[0x5A, 0xF1, 0x50, 0x00]);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(RECEIVER);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(
        PROXY_ADDR,
        &vault_code,
        U256::from(1_000_000_000_000_000_000u128),
        1,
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
    let mut req = default_sim_request(0xB4, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.postcondition_enforcement = PostConditionEnforcement::MandatoryForStateChanging;
    req.allowed_recipients.insert(RECEIVER);

    let out = sim
        .simulate_bundle(&bundle, &req)
        .expect("internal ETH transfer executes");
    assert!(out.report.success);
    assert_eq!(out.report.state_diff_summary.storage_writes, 0);
    assert_eq!(out.report.state_diff_summary.emitted_logs, 0);
    assert!(
        out.report.certificate.is_none(),
        "B3: unguarded committed internal ETH transfer with tx.value == 0 MUST NOT certify"
    );
    assert!(
        out.report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-FC10-GUARD") && a.blocks_approval),
        "B3: expected blocking E5010-FC10-GUARD alert for internal ETH transfer, got {:?}",
        out.report.risk_alerts
    );

    // Control: a REVERTED internal ETH transfer swallowed by parent (0 storage writes, 0 logs,
    // 0 committed value) must NOT falsely trigger `E5010-FC10-GUARD`.
    let revert_receiver = vec![0x60, 0x00, 0x60, 0x00, 0xFD];
    let mut snap_rev = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_rev.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_rev.insert_contract(RECEIVER, &revert_receiver, U256::ZERO, 1);
    snap_rev.insert_empty_account(COINBASE);
    snap_rev.insert_contract(
        PROXY_ADDR,
        &vault_code,
        U256::from(1_000_000_000_000_000_000u128),
        1,
    );
    let out_rev = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_rev,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&bundle, &req)
    .expect("swallowed reverting internal ETH transfer executes");
    assert!(
        !out_rev
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-FC10-GUARD")),
        "reverted internal ETH transfer must NOT falsely trigger E5010-FC10-GUARD, alerts={:?}",
        out_rev.report.risk_alerts
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "inline loopback JSON-RPC server reproducing Foundry 1.10.0 Base L1Block predeploy layout"
)]
fn erpc_fork_db_loads_base_l1_block_storage_when_predeploy_has_empty_code() {
    // Reproduces official Foundry 1.10.0 (`--features base`) standalone Base genesis layout:
    // `Predeploys::L1_BLOCK_INFO` (`0x4200...0015`) has empty bytecode (`0x`), zero balance, and
    // zero nonce, yet holds non-zero Fjord L1 fee slots (`slot 1 = 1 gwei`, `slot 3 = scalar
    // 1_000_000`, `slot 7 = 1`). `ErpcForkDb` + `CacheDB` MUST still fetch `eth_getStorageAt`
    // and charge the exact Fjord L1 DA fee to 0 wei!
    let hdr = base_header();
    let mandate = default_mandate(500);
    let l1_base_fee: u64 = 1_000_000_000;
    let l1_base_fee_scalar: u32 = 1_000_000;
    let mut scalar_word = [0u8; 32];
    scalar_word[hpm_sim::BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET
        ..hpm_sim::BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET + 4]
        .copy_from_slice(&l1_base_fee_scalar.to_be_bytes());
    let scalar_word_hex = format!("{:#x}", B256::from(scalar_word));
    let l1_base_fee_hex = format!("{:#x}", B256::from(U256::from(l1_base_fee)));
    let blob_base_fee_hex = format!("{:#x}", B256::with_last_byte(1));
    let zero_word_hex = format!("{:#x}", B256::ZERO);
    let sender_hex = format!("{SENDER:#x}").to_lowercase();
    let l1_block_hex = format!("{:#x}", hpm_sim::BASE_L1_BLOCK_PREDEPLOY).to_lowercase();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock base rpc");
    let port = listener.local_addr().expect("local addr").port();
    let hdr_srv = hdr;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);
    listener
        .set_nonblocking(true)
        .expect("set nonblocking mock rpc");

    let server = thread::spawn(move || {
        let mix = hdr_srv.prevrandao.unwrap_or(B256::ZERO);
        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(std::time::Duration::from_millis(2));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let mut buf = [0u8; 8_192];
            let Ok(n) = stream.read(&mut buf) else {
                continue;
            };
            let raw = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
            let body = raw.split("\r\n\r\n").nth(1).unwrap_or("{}");
            let req_v: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let params = req_v
                .get("params")
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default();
            let addr_param = params
                .first()
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_lowercase();

            let result = match method {
                "eth_getBlockByNumber" | "eth_getBlockByHash" => serde_json::json!({
                    "number": format!("{:#x}", hdr_srv.block_number),
                    "hash": format!("{:#x}", hdr_srv.block_hash),
                    "parentHash": format!("{:#x}", hdr_srv.parent_hash),
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": format!("{:#x}", hdr_srv.state_root),
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x0000000000000000000000000000000000000000",
                    "mixHash": format!("{mix:#x}"),
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x8f0d180",
                    "gasUsed": "0x0",
                    "timestamp": format!("{:#x}", hdr_srv.timestamp),
                    "baseFeePerGas": format!("{:#x}", hdr_srv.base_fee_per_gas),
                    "transactions": [],
                    "uncles": []
                }),
                "eth_getBalance" => {
                    if addr_param == sender_hex {
                        serde_json::json!("0x8ac7230489e80000") // 10 ETH
                    } else {
                        serde_json::json!("0x0")
                    }
                }
                "eth_getCode" => serde_json::json!("0x"),
                "eth_getTransactionCount" => serde_json::json!("0x0"),
                "eth_getStorageAt" => {
                    let slot_str = params
                        .get(1)
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("0x0");
                    let slot_val = U256::from_str_radix(slot_str.trim_start_matches("0x"), 16)
                        .unwrap_or(U256::ZERO);
                    if addr_param == l1_block_hex {
                        if slot_val == hpm_sim::BaseL1BlockInfo::L1_BASE_FEE_SLOT {
                            serde_json::json!(l1_base_fee_hex)
                        } else if slot_val == hpm_sim::BaseL1BlockInfo::ECOTONE_L1_FEE_SCALARS_SLOT
                        {
                            serde_json::json!(scalar_word_hex)
                        } else if slot_val
                            == hpm_sim::BaseL1BlockInfo::ECOTONE_L1_BLOB_BASE_FEE_SLOT
                        {
                            serde_json::json!(blob_base_fee_hex)
                        } else {
                            serde_json::json!(zero_word_hex)
                        }
                    } else {
                        serde_json::json!(zero_word_hex)
                    }
                }
                _ => serde_json::json!(null),
            };
            let resp_body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let cfg = ErpcConfig::from_base_url(&format!("http://127.0.0.1:{port}"), &[Chain::Base])
        .expect("base erpc config");
    let client = Arc::new(ErpcClient::new(cfg).expect("base erpc client"));
    let fork_db = ErpcForkDb::new(client, hdr, BTreeMap::new()).expect("base fork db");

    let tx_value = U256::from(1_000_000u64);
    let fixed_gas_price: u128 = 50_000_000;
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: RECEIVER,
            value: tx_value,
            call_data: Bytes::new(),
        }],
        50_000,
        fixed_gas_price,
        fixed_gas_price,
    );
    let mut req = default_sim_request(0xB9, hdr, mandate, AssetId::native(Chain::Base));
    req.base_l1_fee_config = BaseL1FeeConfig::LoadFromPredeploy;
    req.allowed_recipients.insert(RECEIVER);

    let out = Simulator::new(SimBackendDb::ErpcFork(fork_db))
        .simulate_bundle(&bundle, &req)
        .expect("Base ErpcForkDb with empty-code L1Block predeploy simulates");
    stop_flag.store(true, Ordering::SeqCst);
    let _ = server.join();

    assert!(out.report.success);
    assert!(out.report.certificate.is_some());

    // Verify exact 0-wei Fjord L1 fee parity against Foundry 1.10.0 `apply_base_genesis` slots!
    let base_ctx = hpm_sim::BaseSimContext::from_header(
        hdr,
        req.block_mode,
        req.beneficiary,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("base sim ctx");
    let expected_l1_info = hpm_sim::BaseL1BlockInfo {
        l2_block: Some(base_ctx.block_number),
        l1_base_fee: U256::from(l1_base_fee),
        l1_fee_overhead: None,
        l1_base_fee_scalar: U256::from(l1_base_fee_scalar),
        l1_blob_base_fee: Some(U256::from(1u64)),
        l1_blob_base_fee_scalar: Some(U256::ZERO),
        operator_fee_scalar: Some(U256::ZERO),
        operator_fee_constant: Some(U256::ZERO),
        da_footprint_gas_scalar: Some(0u16),
        empty_ecotone_scalars: false,
    };
    let placeholder_env = hpm_sim::encode_placeholder_eip1559_envelope(hpm_sim::EnvelopeFeeInput {
        chain_id: Chain::Base.chain_id().0,
        nonce: 0,
        gas_limit: bundle.gas_limit,
        max_fee_per_gas: bundle.max_fee_per_gas,
        max_priority_fee_per_gas: bundle.max_priority_fee_per_gas,
        to: RECEIVER,
        value: tx_value,
        input: alloy_primitives::Bytes::new(),
    });
    let (expected_l1_fee, expected_op_fee) = base_ctx.compute_l1_and_operator_fees(
        &expected_l1_info,
        &placeholder_env,
        out.report.gas_breakdown.tx_gas_used,
    );
    assert!(
        expected_l1_fee > U256::ZERO,
        "Foundry Base L1Block slots must yield positive Fjord L1 fee"
    );
    assert_eq!(expected_op_fee, U256::ZERO);
    assert_eq!(
        out.report.gas_breakdown.l1_data_fee_wei,
        expected_l1_fee.to_string(),
        "ErpcForkDb MUST load empty-code L1Block storage slots and compute exact Fjord L1 fee"
    );
}

#[test]
fn r2b2_verify_report_matches_certificate_rejects_delta_or_gas_tampering() {
    let mandate = default_mandate(500);
    let out = simulate_mainnet_transfer(mandate, U256::from(1_000_000u64));
    let cert = out
        .report
        .certificate
        .as_ref()
        .expect("certified transfer emits certificate");

    // 1. Authentic (report, cert, outcome_evidence) passes cryptographic verification!
    hpm_sim::verify_report_matches_certificate(&out.report, cert, &out.outcome_evidence)
        .expect("authentic simulation report must match certificate");

    // 2. Tampering a single wei in `report.token_deltas` MUST fail closed!
    let mut tampered_delta = out.report.clone();
    tampered_delta
        .token_deltas
        .first_mut()
        .expect("at least one token delta")
        .delta_raw_signed = String::from("-1");
    let err_delta =
        hpm_sim::verify_report_matches_certificate(&tampered_delta, cert, &out.outcome_evidence)
            .expect_err("1-wei token_deltas tampering MUST fail closed");
    assert!(matches!(err_delta, SimError::ContextMismatch(_)));

    // 3. Tampering `gas_breakdown.tx_gas_used` MUST fail closed!
    let mut tampered_gas = out.report.clone();
    tampered_gas.gas_breakdown.tx_gas_used =
        tampered_gas.gas_breakdown.tx_gas_used.saturating_add(1);
    let err_gas =
        hpm_sim::verify_report_matches_certificate(&tampered_gas, cert, &out.outcome_evidence)
            .expect_err("gas tampering MUST fail closed");
    assert!(matches!(err_gas, SimError::ContextMismatch(_)));

    // 4. Pairing a different simulation's `outcome_evidence` MUST fail closed!
    let other_out = simulate_mainnet_transfer(default_mandate(500), U256::from(2_000_000u64));
    let err_swap =
        hpm_sim::verify_report_matches_certificate(&out.report, cert, &other_out.outcome_evidence)
            .expect_err("swapped outcome_evidence MUST fail closed");
    assert!(matches!(err_swap, SimError::ContextMismatch(_)));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end R3-B2 / R4-B1 / R5-B1 wave spend attestation and unobserved-custody regression suite"
)]
fn r3b2_certify_wave_spend_attestation_authenticates_revm_debit_and_rejects_tampering() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let tx_val = U256::from(1_500_000u64);
    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(RECEIVER);
    snap.insert_empty_account(COINBASE);
    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: RECEIVER,
            value: tx_val,
            call_data: Bytes::new(),
        }],
        50_000,
        5_000_000_000,
        1_000_000_000,
    );
    let mut req = default_sim_request(0xC2, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.allowed_recipients.insert(RECEIVER);
    let out = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&bundle, &req)
    .expect("simulate certified bundle");

    let att = out
        .certify_wave_spend_for_recipient(&bundle, AssetId::native(Chain::EthereumMainnet), SENDER)
        .expect("certify_wave_spend_for_recipient mints sealed attestation");
    assert!(att.verify_integrity());
    assert_eq!(att.execution_id(), bundle.compute_execution_id());
    assert_eq!(att.chain(), Chain::EthereumMainnet);
    assert_eq!(att.expected_sender(), SENDER);
    assert_eq!(att.attested_custody_account(), SENDER);
    assert_eq!(att.total_bundle_txs(), 1);
    assert_eq!(att.certified_debit_amount(), tx_val);

    // R4-B1: Zero custody account MUST fail closed!
    let err_zero_custody = out
        .certify_wave_spend_for_recipient(
            &bundle,
            AssetId::native(Chain::EthereumMainnet),
            Address::ZERO,
        )
        .expect_err("zero custody_account MUST fail certify_wave_spend_for_recipient");
    assert!(matches!(err_zero_custody, SimError::ContextMismatch(_)));

    // Tampered SimulationReport delta MUST fail closed inside `certify_wave_spend_for_recipient`!
    let mut tampered_out = out.clone();
    tampered_out
        .report
        .token_deltas
        .first_mut()
        .expect("delta")
        .delta_raw_signed = String::from("-1");
    let err_tamper = tampered_out
        .certify_wave_spend_for_recipient(&bundle, AssetId::native(Chain::EthereumMainnet), SENDER)
        .expect_err("tampered report MUST fail certify_wave_spend_for_recipient");
    assert!(matches!(err_tamper, SimError::ContextMismatch(_)));

    // Mismatched target_asset chain MUST fail closed!
    let err_chain = out
        .certify_wave_spend_for_recipient(&bundle, AssetId::native(Chain::Base), SENDER)
        .expect_err("wrong target_asset chain MUST fail certify_wave_spend_for_recipient");
    assert!(matches!(err_chain, SimError::ContextMismatch(_)));

    // R5-B1 (Native): Distinct custody_account (`SAFE_PROXY != SENDER`) NOT observed in REVM
    // `token_deltas` MUST fail closed even though `SENDER` has a positive native debit!
    let err_unobserved_native = out
        .certify_wave_spend_for_recipient(
            &bundle,
            AssetId::native(Chain::EthereumMainnet),
            SAFE_PROXY,
        )
        .expect_err("R5-B1: unobserved distinct custody_account MUST fail closed (native)");
    assert!(
        matches!(err_unobserved_native, SimError::ContextMismatch(ref msg) if msg.contains("R5-B1")),
        "expected R5-B1 unobserved custody error, got {err_unobserved_native:?}"
    );

    // R5-B1 (ERC-20): Distinct custody_account omitted from `tracked_balances` MUST fail closed
    // even when `SENDER` has a positive ERC-20 debit; once observed in `tracked_balances` (even
    // with zero change on `SAFE_PROXY`), certification succeeds cleanly!
    let erc20_code = common::decode_bytecode(common::MOCK_ERC20_HEX);
    let token_asset = AssetId::erc20(Chain::EthereumMainnet, TOKEN);
    let erc20_debit = U256::from(2_000u64);
    let mut erc20_snap = OfflineWitnessSnapshot::pinned_to(hdr);
    erc20_snap.insert_eoa(SENDER, U256::from(100_000_000_000_000_000_000u128), 0);
    erc20_snap.insert_empty_account(SAFE_PROXY);
    erc20_snap.insert_empty_account(RECEIVER);
    erc20_snap.insert_empty_account(COINBASE);
    erc20_snap.insert_contract(TOKEN, &erc20_code, U256::ZERO, 1);
    erc20_snap.insert_storage(
        TOKEN,
        mapping_slot_address(SENDER, 0),
        U256::from(10_000u64),
    );
    let mut erc20_bundle = build_raw_bundle(
        &hdr,
        &default_mandate(500),
        vec![RawCallTx {
            to: TOKEN,
            value: U256::ZERO,
            call_data: Bytes::from(
                transferWithTaxCall {
                    from: SENDER,
                    to: RECEIVER,
                    amount: erc20_debit,
                    taxBps: U256::ZERO,
                }
                .abi_encode(),
            ),
        }],
        150_000,
        5_000_000_000,
        1_000_000_000,
    );
    erc20_bundle
        .verified_codehashes
        .insert(TOKEN, keccak256(&erc20_code));
    let build_erc20_req = |track_safe_proxy: bool| {
        let mut r = default_sim_request(
            0xC8,
            hdr,
            default_mandate(500),
            AssetId::native(Chain::EthereumMainnet),
        );
        r.allowed_recipients.insert(RECEIVER);
        r.allowed_recipients.insert(TOKEN);
        r.tracked_balances.push(TrackedBalanceQuery {
            account: SENDER,
            token: TOKEN,
        });
        if track_safe_proxy {
            r.tracked_balances.push(TrackedBalanceQuery {
                account: SAFE_PROXY,
                token: TOKEN,
            });
        }
        r.asset_prices.insert(
            AssetId::native(Chain::EthereumMainnet),
            AssetBasePrice::one(),
        );
        r.asset_prices.insert(token_asset, AssetBasePrice::one());
        r
    };

    let out_untracked_rcpt = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        erc20_snap.clone(),
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&erc20_bundle, &build_erc20_req(false))
    .expect("simulate ERC-20 without tracking SAFE_PROXY");
    assert!(out_untracked_rcpt.report.certificate.is_some());
    let err_unobserved_erc20 = out_untracked_rcpt
        .certify_wave_spend_for_recipient(&erc20_bundle, token_asset, SAFE_PROXY)
        .expect_err("R5-B1: unobserved distinct custody_account MUST fail closed (ERC-20)");
    assert!(
        matches!(err_unobserved_erc20, SimError::ContextMismatch(ref msg) if msg.contains("R5-B1")),
        "expected R5-B1 unobserved ERC-20 custody error, got {err_unobserved_erc20:?}"
    );

    let out_tracked_rcpt = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        erc20_snap,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&erc20_bundle, &build_erc20_req(true))
    .expect("simulate ERC-20 with SAFE_PROXY explicitly tracked");
    let att_tracked = out_tracked_rcpt
        .certify_wave_spend_for_recipient(&erc20_bundle, token_asset, SAFE_PROXY)
        .expect("R5-B1: explicitly tracked zero-delta custody_account certifies cleanly");
    assert_eq!(att_tracked.attested_custody_account(), SAFE_PROXY);
    assert_eq!(att_tracked.certified_debit_amount(), erc20_debit);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end R3-M7 REVM external quote verification and comparison suite"
)]
fn r3m7_simulate_and_compare_verified_external_quote_revm_tests() {
    use hpm_pool_state::{
        AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag,
        PoolLocator, PoolSnapshot, PoolSnapshotHeader, SubgraphFilterFlags, TokenFlags, TokenId,
        TokenMeta, UniV2SoA,
    };
    use hpm_routing::{
        ConvexRouter, ExternalQuoteOptIn, ExternalQuoteSubmission, ProtocolMask,
        RevmVerificationState, RouteRequest, RoutingError, SwapRouter, TokenDemand,
        compute_external_calldata_hash,
    };

    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let token_in = AssetId::native(Chain::EthereumMainnet);
    let token_out = AssetId::erc20(Chain::EthereumMainnet, TOKEN);
    let amount_in = U256::from(1_000_000_000_000_000_000u128);

    // Build pinned PoolSnapshot (1 ETH = 1 TOKEN, 18 decimals).
    let snap_header = PoolSnapshotHeader::from_block_ref(hdr.to_block_ref());
    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(Address::ZERO),
            decimals: 18,
            flags: TokenFlags::new(0),
            custody_kind: CustodyKind::Native,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
        TokenMeta {
            address: AddressBytes::from(TOKEN),
            decimals: 18,
            flags: TokenFlags::new(0),
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
    ];
    let locators = vec![PoolLocator {
        protocol_tag: PoolKindTag::UniV2,
        flags: PoolFlags::new(
            PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
        ),
        row_index: 0,
    }];
    let pair_tokens: [&[TokenId]; 1] = [&[TokenId(0), TokenId(1)]];
    let csr = PoolGraphCsr::build(2, &pair_tokens, locators).expect("build csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert(0);
    let mut pool_snap = PoolSnapshot::new(snap_header, tokens, csr, bitmaps);
    pool_snap.uni_v2 = UniV2SoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![AddressBytes::from(PROXY_ADDR)],
        reserve0: vec![100_000_000_000_000_000_000u128],
        reserve1: vec![100_000_000_000_000_000_000u128],
        fee_bps: vec![30],
        gas_overhead: vec![110_000],
        ..UniV2SoA::default()
    };

    let route_req = RouteRequest {
        chain_id: Chain::EthereumMainnet.chain_id(),
        snapshot_block: hdr.to_block_ref(),
        demands: smallvec::smallvec![TokenDemand::simple(
            token_in,
            token_out,
            amount_in,
            U256::from(900_000_000_000_000_000u128),
        )],
        base_currency: token_in,
        max_hops: 2,
        max_splits: 2,
        max_slippage_bps: 100,
        gas_price_wei: 1_000_000_000,
        l1_base_fee_wei: None,
        exclude_protocols: ProtocolMask::NONE,
        exclude_protocol_ids: hpm_domain::ProtocolIdMask::NONE,
        budget: hpm_routing::SolveBudget::WallClock { ms: 500 },
        top_m_candidates: 2,
        filter_flags: SubgraphFilterFlags::DEFAULT_ROUTING,
        netting: hpm_routing::NettingMode::RouterCow,
        allowed_pools: None,
        path_families: hpm_routing::PathFamilies::Mixed,
    };
    let mut router = ConvexRouter::new();
    let mut local_cand = router
        .route(&pool_snap, &route_req)
        .expect("local convex route")
        .finalists
        .into_iter()
        .next()
        .expect("at least 1 local finalist");
    let local_gross = local_cand
        .plan
        .net_out_by_token
        .iter()
        .find_map(|(a, v)| (*a == token_out).then_some(*v))
        .expect("local gross");
    let local_net = local_gross.saturating_sub(local_cand.plan.gas_cost_out_token);
    local_cand.revm_verified = RevmVerificationState::Verified {
        observed_net_out: local_net,
        observed_gas_used: local_cand.plan.expected_gas_units,
        observed_net_value_base: local_net,
    };

    // Payable minimal ERC-20 mock: balanceOf(address) -> sload(acct), setBalance(address,uint256) -> sstore(acct, amt).
    let payable_erc20_bytes: Vec<u8> = vec![
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x60, 0x17, 0x57,
        0x60, 0x24, 0x35, 0x60, 0x04, 0x35, 0x55, 0x00, 0x5b, 0x60, 0x04, 0x35, 0x54, 0x60, 0x00,
        0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ];
    let set_bal_sel: [u8; 4] = [0xe3, 0x04, 0x43, 0xbc];

    let build_quote_tx = |revm_mint_out: U256| {
        let mut cd = Vec::with_capacity(68);
        cd.extend_from_slice(&set_bal_sel);
        cd.extend_from_slice(&[0u8; 12]);
        cd.extend_from_slice(SENDER.as_slice());
        cd.extend_from_slice(&revm_mint_out.to_be_bytes::<32>());

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(TOKEN, &payable_erc20_bytes, U256::ZERO, 1);

        let mut bundle = build_raw_bundle(
            &hdr,
            &mandate,
            vec![RawCallTx {
                to: TOKEN,
                value: amount_in,
                call_data: Bytes::from(cd.clone()),
            }],
            200_000,
            2_000_000_000,
            1_000_000_000,
        );
        bundle
            .verified_codehashes
            .insert(TOKEN, keccak256(&payable_erc20_bytes));
        let mut sim_req = default_sim_request(0xC3, hdr, mandate.clone(), token_in);
        sim_req.allowed_recipients.insert(SENDER);
        sim_req.allowed_recipients.insert(TOKEN);
        sim_req.tracked_balances.push(TrackedBalanceQuery {
            account: SENDER,
            token: TOKEN,
        });
        sim_req.asset_prices.insert(token_in, AssetBasePrice::one());
        sim_req
            .asset_prices
            .insert(token_out, AssetBasePrice::one());
        (
            cd,
            bundle,
            sim_req,
            SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
                snap,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
        )
    };

    // 1. Low REVM output with 100x inflated provider quote -> LocalConvex MUST win!
    let low_out = local_gross
        .saturating_sub(local_cand.plan.gas_cost_out_token)
        .saturating_sub(U256::from(50_000_000_000_000_000u128));
    let (cd_low, bundle_low, sim_req_low, db_low) = build_quote_tx(low_out);
    let low_verified =
        hpm_sim::simulate_verified_external_quote(hpm_sim::VerifiedExternalQuoteRequest {
            bundle: &bundle_low,
            sim_request: &sim_req_low,
            backend: db_low,
            snapshot: &pool_snap,
            quoted_target: TOKEN,
            quoted_calldata: &cd_low,
            recipient: SENDER,
            input_token: token_in,
            output_token: token_out,
            expected_input_amount: amount_in,
        })
        .expect("simulate_verified_external_quote mints sealed receipt");
    low_verified.receipt.verify_integrity().expect("integrity");
    assert_eq!(low_verified.receipt.output_amount_credited(), low_out);
    assert_eq!(low_verified.receipt.input_amount_debited(), amount_in);

    let inflated_sub = ExternalQuoteSubmission {
        source: SwapRouter::ExternalOneInchV6,
        snapshot_block_hash: hdr.block_hash,
        token_in,
        token_out,
        amount_in,
        target: TOKEN,
        calldata_hash: compute_external_calldata_hash(&cd_low),
        quoted_gross_out: U256::from(100_000_000_000_000_000_000u128),
        quoted_gas_units: 10_000,
        quote_latency_us: 12_000,
        block_delta: 0,
    };

    // Disabled opt-in MUST fail closed with E4021.
    let err_disabled = hpm_sim::compare_local_vs_external_quote(
        &local_cand,
        &inflated_sub,
        Some(&low_verified.receipt),
        ExternalQuoteOptIn::Disabled,
    );
    assert!(matches!(
        err_disabled,
        Err(RoutingError::ExternalQuoteDisabled)
    ));

    // Missing sealed receipt MUST fail closed.
    let err_missing = hpm_sim::compare_local_vs_external_quote(
        &local_cand,
        &inflated_sub,
        None,
        ExternalQuoteOptIn::AllowedOneInchV6,
    );
    assert!(matches!(
        err_missing,
        Err(RoutingError::ExternalQuoteUnverified(_))
    ));

    // Inflated provider quote loses to LocalConvex!
    let cmp_low = hpm_sim::compare_local_vs_external_quote(
        &local_cand,
        &inflated_sub,
        Some(&low_verified.receipt),
        ExternalQuoteOptIn::AllowedOneInchV6,
    )
    .expect("comparison succeeds");
    assert_eq!(cmp_low.selected_winner, SwapRouter::LocalConvex);
    assert_eq!(
        cmp_low.external_receipt_digest,
        low_verified.receipt.receipt_digest()
    );

    // 2. Genuine superior REVM output wins apples-to-apples!
    let high_out = U256::from(1_150_000_000_000_000_000u128);
    let (cd_high, bundle_high, sim_req_high, db_high) = build_quote_tx(high_out);
    let high_verified =
        hpm_sim::simulate_verified_external_quote(hpm_sim::VerifiedExternalQuoteRequest {
            bundle: &bundle_high,
            sim_request: &sim_req_high,
            backend: db_high,
            snapshot: &pool_snap,
            quoted_target: TOKEN,
            quoted_calldata: &cd_high,
            recipient: SENDER,
            input_token: token_in,
            output_token: token_out,
            expected_input_amount: amount_in,
        })
        .expect("superior quote receipt");
    let superior_sub = ExternalQuoteSubmission {
        source: SwapRouter::ExternalOneInchV6,
        snapshot_block_hash: hdr.block_hash,
        token_in,
        token_out,
        amount_in,
        target: TOKEN,
        calldata_hash: compute_external_calldata_hash(&cd_high),
        quoted_gross_out: high_out,
        quoted_gas_units: 120_000,
        quote_latency_us: 9_000,
        block_delta: 0,
    };
    let cmp_high = hpm_sim::compare_local_vs_external_quote(
        &local_cand,
        &superior_sub,
        Some(&high_verified.receipt),
        ExternalQuoteOptIn::AllowedOneInchV6,
    )
    .expect("superior comparison");
    assert_eq!(cmp_high.selected_winner, SwapRouter::ExternalOneInchV6);
    assert_eq!(cmp_high.external_gross_out, high_out);
    assert_eq!(
        cmp_high.external_receipt_digest,
        high_verified.receipt.receipt_digest()
    );

    // Mismatched receipt (low receipt paired with superior submission) MUST fail closed!
    let err_mismatch = hpm_sim::compare_local_vs_external_quote(
        &local_cand,
        &superior_sub,
        Some(&low_verified.receipt),
        ExternalQuoteOptIn::AllowedOneInchV6,
    );
    assert!(matches!(
        err_mismatch,
        Err(RoutingError::ExternalQuoteUnverified(_))
    ));

    // Multi-tx bundle MUST fail closed inside `simulate_verified_external_quote`!
    let (cd_m, mut bundle_m, sim_req_m, db_m) = build_quote_tx(high_out);
    let tx0 = bundle_m.transactions.first().expect("tx0").clone();
    bundle_m.transactions.push(tx0);
    let err_multi =
        hpm_sim::simulate_verified_external_quote(hpm_sim::VerifiedExternalQuoteRequest {
            bundle: &bundle_m,
            sim_request: &sim_req_m,
            backend: db_m,
            snapshot: &pool_snap,
            quoted_target: TOKEN,
            quoted_calldata: &cd_m,
            recipient: SENDER,
            input_token: token_in,
            output_token: token_out,
            expected_input_amount: amount_in,
        });
    assert!(matches!(err_multi, Err(SimError::ContextMismatch(_))));

    // R4-M4 / R5-m1: Valid 2-call Multicall3 bundle passing `validate_sealed_invariants()` and
    // executing BOTH the quoted swap AND a non-canonical "fake guard" contract inside REVM MUST
    // fail closed directly inside `verify_single_quote_call_frames` (zero caller guard exemption!).
    let mut fake_guard_cd = Vec::with_capacity(68);
    fake_guard_cd.extend_from_slice(&set_bal_sel);
    fake_guard_cd.extend_from_slice(&[0u8; 12]);
    fake_guard_cd.extend_from_slice(SENDER.as_slice());
    fake_guard_cd.extend_from_slice(&high_out.to_be_bytes::<32>());
    let mc3_side_call_code =
        build_mc3_forwarding_bytecode(TOKEN, &fake_guard_cd, Some(BEACON_ADDR), 2);
    let noop_side_contract: Vec<u8> = vec![0x00]; // STOP (non-canonical guard codehash!)
    let mut side_snap = OfflineWitnessSnapshot::pinned_to(hdr);
    side_snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    side_snap.insert_empty_account(COINBASE);
    side_snap.insert_contract(PROXY_ADDR, &mc3_side_call_code, U256::ZERO, 1);
    side_snap.insert_contract(TOKEN, &payable_erc20_bytes, U256::ZERO, 1);
    side_snap.insert_contract(BEACON_ADDR, &noop_side_contract, U256::ZERO, 1);
    let fake_guard_calldata = Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]);
    let side_calls = vec![
        Multicall3Call {
            target: TOKEN,
            allow_failure: false,
            value: amount_in,
            call_data: Bytes::from(fake_guard_cd.clone()),
        },
        Multicall3Call {
            target: BEACON_ADDR,
            allow_failure: false,
            value: U256::ZERO,
            call_data: fake_guard_calldata,
        },
    ];
    let side_sealed_data = encode_mc3_calls_for_test(&side_calls);
    let mut side_bundle =
        build_multicall3_test_bundle(&hdr, &mandate, PROXY_ADDR, TOKEN, amount_in);
    side_bundle.executor = PROXY_ADDR;
    side_bundle.gas_limit = 300_000;
    side_bundle.transactions = vec![SealedTxEnvelope {
        to: PROXY_ADDR,
        value: amount_in,
        nonce: 0,
        data: side_sealed_data,
    }];
    side_bundle.payload = LoweredPayload::Multicall3 { calls: side_calls };
    side_bundle.postcondition_commitment = None;
    side_bundle
        .verified_codehashes
        .insert(PROXY_ADDR, keccak256(&mc3_side_call_code));
    side_bundle
        .verified_codehashes
        .insert(TOKEN, keccak256(&payable_erc20_bytes));
    side_bundle
        .verified_codehashes
        .insert(BEACON_ADDR, keccak256(&noop_side_contract));
    side_bundle.validate_sealed_invariants().expect(
        "R5-m1: 2-call Multicall3 bundle must pass sealed invariants so REVM executes both calls",
    );
    let mut side_sim_req = default_sim_request(0xC4, hdr, mandate, token_in);
    side_sim_req.allowed_recipients.insert(SENDER);
    side_sim_req.allowed_recipients.insert(TOKEN);
    side_sim_req.allowed_recipients.insert(PROXY_ADDR);
    side_sim_req.allowed_recipients.insert(BEACON_ADDR);
    side_sim_req.tracked_balances.push(TrackedBalanceQuery {
        account: SENDER,
        token: TOKEN,
    });
    side_sim_req
        .asset_prices
        .insert(token_in, AssetBasePrice::one());
    side_sim_req
        .asset_prices
        .insert(token_out, AssetBasePrice::one());

    // First prove REVM itself executes BOTH depth-1 calls and issues a valid SimulationCertificate,
    // guaranteeing that `simulate_verified_external_quote` reaches `verify_single_quote_call_frames`!
    let raw_side_sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        side_snap.clone(),
        WitnessMissPolicy::AllowEmptyAccountLookup,
    )))
    .simulate_bundle(&side_bundle, &side_sim_req)
    .expect("raw 2-call Multicall3 simulation");
    assert!(
        raw_side_sim.report.certificate.is_some(),
        "R5-m1: raw 2-call Multicall3 bundle must reach SimulationCertificate; alerts={:?} revert={:?}",
        raw_side_sim.report.risk_alerts,
        raw_side_sim.report.revert_reason
    );
    assert_eq!(
        raw_side_sim
            .call_frames
            .iter()
            .filter(|f| f.depth == 1)
            .count(),
        2,
        "R5-m1: REVM must execute both depth-1 calls"
    );

    let err_side =
        hpm_sim::simulate_verified_external_quote(hpm_sim::VerifiedExternalQuoteRequest {
            bundle: &side_bundle,
            sim_request: &side_sim_req,
            backend: SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
                side_snap,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
            snapshot: &pool_snap,
            quoted_target: TOKEN,
            quoted_calldata: &fake_guard_cd,
            recipient: SENDER,
            input_token: token_in,
            output_token: token_out,
            expected_input_amount: amount_in,
        });
    assert!(
        matches!(err_side, Err(SimError::ContextMismatch(ref msg)) if msg.contains("unattributed side call")),
        "R4-M4 / R5-m1: non-canonical side call executed in REVM MUST fail closed inside verify_single_quote_call_frames, got {err_side:?}"
    );
}

/// Builds a minimal contract that handles `allowance(owner, spender)` (`0xdd62ed3e` -> returns
/// `sload(spender)`) and silent non-emitting `approve(spender, amount)` (`0x095ea7b3`) /
/// `increaseAllowance(spender, amount)` (`0x39509351`) -> `sstore(spender, amount)` + return `true`.
fn build_silent_approval_token_bytecode() -> Vec<u8> {
    // 00: PUSH1 0x00 CALLDATALOAD PUSH1 0xe0 SHR  (selector on stack)
    // 06: PUSH4 0xdd62ed3e EQ PUSH1 0x17 JUMPI    (allowance -> 0x17)
    // 0e: PUSH1 0x24 CALLDATALOAD PUSH1 0x04 CALLDATALOAD SSTORE
    // 15: PUSH1 0x01 PUSH1 0x00 MSTORE PUSH1 0x20 PUSH1 0x00 RETURN
    // 1f: JUMPDEST (allowance: spender is arg1 at offset 0x24)
    // 20: PUSH1 0x24 CALLDATALOAD SLOAD PUSH1 0x00 MSTORE PUSH1 0x20 PUSH1 0x00 RETURN
    let mut code = vec![
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0xdd, 0x62, 0xed, 0x3e, 0x14, 0x60, 0x00, 0x57,
        0x60, 0x24, 0x35, 0x60, 0x04, 0x35, 0x55, 0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60,
        0x00, 0xf3,
    ];
    let allow_pc = u8::try_from(code.len()).expect("pc fits u8");
    if let Some(b) = code.get_mut(13) {
        *b = allow_pc;
    }
    code.extend_from_slice(&[
        0x5b, 0x60, 0x24, 0x35, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ]);
    code
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "tests third-party non-DoS, reverting custody allowance fail-closed, and silent frame detection"
)]
fn w3_third_party_approval_ignored_and_silent_or_reverting_custody_approval_fails_closed() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();

    // 1. Third-party non-custody Approval(RECEIVER, ATTACKER, MAX) MUST NOT DoS certification.
    let third_party_code = build_emit_approval_log_bytecode(RECEIVER, ATTACKER, U256::MAX);
    let mut snap_tp = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_tp.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_tp.insert_empty_account(COINBASE);
    snap_tp.insert_contract(TOKEN, &third_party_code, U256::ZERO, 1);
    let mut bundle_tp = build_raw_bundle(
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
    bundle_tp
        .verified_codehashes
        .insert(TOKEN, keccak256(&third_party_code));
    let req = default_sim_request(
        0xD1,
        hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    let out_tp = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_tp,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&bundle_tp, &req)
    .expect("third-party approval sim");
    assert!(
        out_tp.report.certificate.is_some(),
        "third-party non-custody Approval(MAX) must NOT DoS certification; alerts={:?}",
        out_tp.report.risk_alerts
    );

    // 2. Malicious token emitting Approval(SENDER, ATTACKER, 0) while reverting allowance() MUST fail closed!
    let spoofed_zero_code = build_emit_approval_log_bytecode(SENDER, ATTACKER, U256::ZERO);
    let mut snap_rev = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_rev.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_rev.insert_empty_account(COINBASE);
    snap_rev.insert_contract(TOKEN, &spoofed_zero_code, U256::ZERO, 1);
    let mut bundle_rev = bundle_tp.clone();
    bundle_rev.verified_codehashes.clear();
    bundle_rev
        .verified_codehashes
        .insert(TOKEN, keccak256(&spoofed_zero_code));
    let out_rev = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_rev,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&bundle_rev, &req)
    .expect("reverting allowance sim");
    assert!(
        out_rev.report.certificate.is_none(),
        "reverting custody allowance() must fail closed even when Approval logged 0"
    );
    assert!(
        out_rev
            .report
            .risk_alerts
            .iter()
            .any(|a| a.blocks_approval && a.alert_id.starts_with("E5010-ALLOWANCE-FAILED")),
        "expected E5010-ALLOWANCE-FAILED alert, got {:?}",
        out_rev.report.risk_alerts
    );

    // 3. Silent non-emitting increaseAllowance(ATTACKER, 500) by custody SENDER MUST be caught via CallFrame!
    let silent_code = build_silent_approval_token_bytecode();
    let mut snap_silent = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_silent.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_silent.insert_empty_account(COINBASE);
    snap_silent.insert_contract(TOKEN, &silent_code, U256::ZERO, 1);
    let mut bundle_silent = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: TOKEN,
            value: U256::ZERO,
            call_data: Bytes::from(
                increaseAllowanceCall {
                    spender: ATTACKER,
                    addedValue: U256::from(500u64),
                }
                .abi_encode(),
            ),
        }],
        100_000,
        5_000_000_000,
        1_000_000_000,
    );
    bundle_silent
        .verified_codehashes
        .insert(TOKEN, keccak256(&silent_code));
    let out_silent = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_silent,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&bundle_silent, &req)
    .expect("silent increaseAllowance sim");
    assert!(
        out_silent.report.certificate.is_none(),
        "silent non-emitting custody increaseAllowance must block certification"
    );
    assert!(
        out_silent.report.risk_alerts.iter().any(|a| {
            a.blocks_approval
                && matches!(
                    a.kind,
                    AnomalyKind::UnexpectedApproval { spender, .. } if spender == ATTACKER
                )
        }),
        "expected UnexpectedApproval for silent increaseAllowance, got {:?}",
        out_silent.report.risk_alerts
    );
}

#[test]
fn w3_empty_code_pins_fail_closed_under_require_manifest_for_certification() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let noop_contract = vec![0x00u8]; // STOP

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &noop_contract, U256::ZERO, 1);

    let bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: TOKEN,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        100_000,
        5_000_000_000,
        1_000_000_000,
    );
    assert!(bundle.verified_codehashes.is_empty());
    assert_eq!(bundle.sealed_code_pins.len(), 0);

    let strict_req =
        default_sim_request(0xD2, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    let out_strict = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap.clone(),
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&bundle, &strict_req)
    .expect("strict sim");
    assert!(
        out_strict.report.certificate.is_none(),
        "empty code pins MUST NOT bypass CALL frame verification under RequireManifestForCertification"
    );
    assert!(
        out_strict
            .report
            .risk_alerts
            .iter()
            .any(|a| a.blocks_approval && a.alert_id.starts_with("E3031-UNVERIFIED-CALL")),
        "expected E3031-UNVERIFIED-CALL alert, got {:?}",
        out_strict.report.risk_alerts
    );

    let mut dry_req = strict_req;
    dry_req.registry_enforcement = RegistryEnforcement::AllowUnregisteredDryRun;
    let out_dry = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&bundle, &dry_req)
    .expect("dry-run sim");
    assert!(
        !out_dry
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E3031")),
        "AllowUnregisteredDryRun allows unpinned CALL dry-run"
    );
}

/// Builds a minimal EIP-1967 `BeaconProxy` runtime that reads `SLOAD(EIP1967_BEACON_SLOT)`,
/// `STATICCALL`s `implementation()` (`0x5c60da1b`) on the beacon, and `DELEGATECALL`s the returned
/// implementation with empty calldata.
fn build_real_beacon_proxy_bytecode() -> Vec<u8> {
    let mut code = Vec::new();
    // 1. Store selector `0x5c60da1b` at memory[0..4] (PUSH4 0x5c60da1b, PUSH1 0xe0, SHL, PUSH1 0, MSTORE)
    code.extend_from_slice(&[
        0x63, 0x5c, 0x60, 0xda, 0x1b, 0x60, 0xe0, 0x1b, 0x60, 0x00, 0x52,
    ]);
    // 2. STATICCALL(gas, beacon, 0, 4, 0, 32)
    // Stack bottom-to-top before STATICCALL: retSize=32, retOff=0, argSize=4, argOff=0, addr=sload(slot), gas=GAS
    code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0x60, 0x04, 0x60, 0x00]);
    code.push(0x7F);
    code.extend_from_slice(EIP1967_BEACON_SLOT.as_slice());
    code.extend_from_slice(&[0x54, 0x5A, 0xFA, 0x50]); // SLOAD, GAS, STATICCALL, POP
    // 3. DELEGATECALL(gas, mload(0), 0, 0, 0, 0)
    code.extend_from_slice(&[
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x51, 0x5A, 0xF4, 0x50, 0x00,
    ]);
    code
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers both verified EIP-7702 delegated EOA call and real BeaconProxy STATICCALL+DELEGATECALL"
)]
fn w3_eip7702_delegated_eoa_and_beacon_proxy_do_not_false_positive() {
    let mandate = default_mandate(500);
    let hdr = mainnet_header();
    let noop_impl = vec![0x00u8];
    let impl_hash = keccak256(&noop_impl);

    // 1. EIP-7702 delegated EOA called directly MUST certify with zero false E3031-DRIFT!
    let eip7702_eoa = Address::repeat_byte(0x77);
    let designator = eip7702_designator_bytes(IMPL_V1_ADDR);
    let mut snap_7702 = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_7702.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_7702.insert_empty_account(COINBASE);
    snap_7702.insert_contract(eip7702_eoa, &designator, U256::ZERO, 1);
    snap_7702.insert_contract(IMPL_V1_ADDR, &noop_impl, U256::ZERO, 1);

    let mut bundle_7702 = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: eip7702_eoa,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        100_000,
        5_000_000_000,
        1_000_000_000,
    );
    bundle_7702.sealed_code_pins.push(SealedCodePin {
        address: eip7702_eoa,
        expected_runtime_codehash: eip7702_designator_codehash(IMPL_V1_ADDR),
        invoked_selectors: Vec::new(),
        proxy: SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address: IMPL_V1_ADDR,
            expected_delegate_codehash: impl_hash,
        },
    });
    let req = default_sim_request(
        0xD3,
        hdr,
        mandate.clone(),
        AssetId::native(Chain::EthereumMainnet),
    );
    let out_7702 = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_7702,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&bundle_7702, &req)
    .expect("EIP-7702 call sim");
    assert!(
        out_7702.report.certificate.is_some(),
        "verified EIP-7702 delegated EOA call must not trigger false E3031-DRIFT; alerts={:?}",
        out_7702.report.risk_alerts
    );

    // 2. Real EIP-1967 BeaconProxy STATICCALLing beacon.implementation() + DELEGATECALLing impl
    //    MUST NOT trigger false E3031-UNVERIFIED-CALL on BEACON_ADDR!
    let beacon_code = common::decode_bytecode(common::MOCK_BEACON_HEX);
    let beacon_proxy_code = build_real_beacon_proxy_bytecode();
    let mut snap_b = OfflineWitnessSnapshot::pinned_to(hdr);
    snap_b.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap_b.insert_empty_account(COINBASE);
    snap_b.insert_contract(PROXY_ADDR, &beacon_proxy_code, U256::ZERO, 1);
    snap_b.insert_storage(
        PROXY_ADDR,
        U256::from_be_bytes(EIP1967_BEACON_SLOT.0),
        U256::from_be_slice(BEACON_ADDR.into_word().as_slice()),
    );
    snap_b.insert_contract(BEACON_ADDR, &beacon_code, U256::ZERO, 1);
    snap_b.insert_storage(
        BEACON_ADDR,
        U256::ZERO,
        U256::from_be_slice(IMPL_V1_ADDR.into_word().as_slice()),
    );
    snap_b.insert_contract(IMPL_V1_ADDR, &noop_impl, U256::ZERO, 1);

    let mut bundle_b = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: PROXY_ADDR,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        200_000,
        5_000_000_000,
        1_000_000_000,
    );
    bundle_b.sealed_code_pins.push(SealedCodePin {
        address: PROXY_ADDR,
        expected_runtime_codehash: keccak256(&beacon_proxy_code),
        invoked_selectors: Vec::new(),
        proxy: SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address: Some(BEACON_ADDR),
            expected_beacon_codehash: Some(keccak256(&beacon_code)),
            expected_impl_address: Some(IMPL_V1_ADDR),
            expected_impl_codehash: impl_hash,
        },
    });
    let out_b = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap_b,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&bundle_b, &req)
    .expect("real BeaconProxy sim");
    assert!(
        out_b.report.certificate.is_some(),
        "real BeaconProxy STATICCALL to verified beacon must not false-positive E3031-UNVERIFIED-CALL; alerts={:?}",
        out_b.report.risk_alerts
    );
}

/// Builds a batch contract that executes 2 or 3 sequential plain `CALL`s with fixed targets and
/// calldata, reverting if any subcall fails, and returning `abi.encode(Mc3Res[])`.
fn build_fixed_batch_executor_bytecode(calls: &[(Address, &[u8])]) -> Vec<u8> {
    let mut code = Vec::new();
    let mut data_section = Vec::new();
    let mut patch_positions: Vec<(usize, usize)> = Vec::new();
    for &(target, cd) in calls {
        let data_off = data_section.len();
        data_section.extend_from_slice(cd);
        // CODECOPY(destOffset=0, offset=data_start+data_off, size=cd.len())
        let cd_len = u16::try_from(cd.len()).expect("cd len fits u16");
        code.extend_from_slice(&[0x61]);
        code.extend_from_slice(&cd_len.to_be_bytes());
        let patch_at = code.len() + 1;
        code.extend_from_slice(&[0x61, 0x00, 0x00, 0x60, 0x00, 0x39]);
        patch_positions.push((patch_at, data_off));
        // CALL(gas, target, 0, 0, cd_len, 0, 0)
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x61]);
        code.extend_from_slice(&cd_len.to_be_bytes());
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0x73]);
        code.extend_from_slice(target.as_slice());
        // GAS CALL ISZERO PUSH2 revert_pc JUMPI (we'll halt on failure with 0xFE/revert inline:
        // PUSH1 0x00 PUSH1 0x00 REVERT only if ISZERO; simpler: JUMPI over 5-byte revert)
        // After CALL: stack=[ok]. PUSH1 (pc+9) JUMPI PUSH1 0 PUSH1 0 REVERT JUMPDEST
        let ok_target = u16::try_from(code.len() + 11).expect("pc fits u16");
        code.extend_from_slice(&[0x5A, 0xF1, 0x61]);
        code.extend_from_slice(&ok_target.to_be_bytes());
        code.extend_from_slice(&[0x57, 0x60, 0x00, 0x60, 0x00, 0xFD, 0x5B]);
    }
    let ok_ret = encode_ok_mc3_results(calls.len());
    let ret_off = data_section.len();
    data_section.extend_from_slice(&ok_ret);
    let ret_len = u16::try_from(ok_ret.len()).expect("ret len fits u16");
    code.extend_from_slice(&[0x61]);
    code.extend_from_slice(&ret_len.to_be_bytes());
    let ret_patch = code.len() + 1;
    code.extend_from_slice(&[0x61, 0x00, 0x00, 0x60, 0x00, 0x39]);
    patch_positions.push((ret_patch, ret_off));
    code.extend_from_slice(&[0x61]);
    code.extend_from_slice(&ret_len.to_be_bytes());
    code.extend_from_slice(&[0x60, 0x00, 0xF3]);

    let data_start = code.len();
    for (patch_at, rel_off) in patch_positions {
        let abs = u16::try_from(data_start + rel_off).expect("abs offset fits u16");
        let bytes = abs.to_be_bytes();
        if let Some(slot) = code.get_mut(patch_at..patch_at + 2) {
            slot.copy_from_slice(&bytes);
        }
    }
    code.extend_from_slice(&data_section);
    code
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end EIP-1153 snapshot guard valid and tampered overwrite cases"
)]
fn w3_eip1153_snapshot_guard_entrypoints_verify_preceding_snapshot_frame() {
    // Assert canonical selectors match HpmPostConditionGuard.sol (DD-19).
    assert_eq!(snapshotBalancesCall::SELECTOR, [0x0e, 0xd2, 0xa9, 0xbc]);
    assert_eq!(
        assertSnapshotMaxSpendsCall::SELECTOR,
        [0x10, 0xd5, 0x54, 0x42]
    );
    assert_eq!(
        assertSnapshotBalanceDeltasCall::SELECTOR,
        [0x8c, 0x65, 0xeb, 0x82]
    );
    assert_eq!(
        assertSnapshotPostConditionsCall::SELECTOR,
        [0x2c, 0x30, 0x8f, 0x15]
    );

    let hdr = mainnet_header();
    let mandate = default_mandate(500);
    let guard_code = common::guard_runtime_code();
    let erc20_code = common::decode_bytecode(common::MOCK_ERC20_HEX);
    assert_eq!(
        keccak256(&guard_code),
        CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH
    );

    let snap_cd = snapshotBalancesCall {
        account: SENDER,
        tokens: vec![TOKEN],
    }
    .abi_encode();
    let mint_cd = setBalanceCall {
        account: SENDER,
        amount: U256::from(1_500u64),
    }
    .abi_encode();
    let assert_cd = assertSnapshotPostConditionsCall {
        bundle: SnapshotPostConditionBundle {
            deadline: U256::from(hdr.timestamp + 600),
            codeChecks: Vec::new(),
            beaconChecks: Vec::new(),
            diamondChecks: Vec::new(),
            balanceFloors: Vec::new(),
            snapshotMaxSpends: Vec::new(),
            snapshotBalanceDeltas: vec![SnapshotBalanceDeltaCheck {
                token: TOKEN,
                account: SENDER,
                minIncrease: U256::from(500u64),
                maxDecrease: U256::ZERO,
            }],
            zeroAllowances: Vec::new(),
            aaveHealthChecks: Vec::new(),
            compoundLiquidityChecks: Vec::new(),
            debtTokenCaps: Vec::new(),
        },
    }
    .abi_encode();

    let assert_digest = PostConditionCommitment::compute_checks_digest(&assert_cd);
    let run_case = |calls: Vec<(Address, Vec<u8>)>| {
        let refs: Vec<(Address, &[u8])> = calls.iter().map(|(a, d)| (*a, d.as_slice())).collect();
        let batch_code = build_fixed_batch_executor_bytecode(&refs);
        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_empty_account(COINBASE);
        snap.insert_contract(PROXY_ADDR, &batch_code, U256::ZERO, 1);
        snap.insert_contract(GUARD, &guard_code, U256::ZERO, 1);
        snap.insert_contract(TOKEN, &erc20_code, U256::ZERO, 1);
        snap.insert_storage(TOKEN, mapping_slot_address(SENDER, 0), U256::from(1_000u64));

        let mc3_calls: Vec<Multicall3Call> = calls
            .into_iter()
            .map(|(target, data)| Multicall3Call {
                target,
                allow_failure: false,
                value: U256::ZERO,
                call_data: Bytes::from(data),
            })
            .collect();
        let sealed_data = encode_mc3_calls_for_test(&mc3_calls);
        let mut bundle = build_raw_bundle(
            &hdr,
            &mandate,
            vec![RawCallTx {
                to: PROXY_ADDR,
                value: U256::ZERO,
                call_data: sealed_data,
            }],
            500_000,
            5_000_000_000,
            1_000_000_000,
        );
        bundle.target = ExecutionTarget::Multicall3;
        bundle.executor = PROXY_ADDR;
        let guard_call_idx = u32::try_from(mc3_calls.len().saturating_sub(1)).expect("idx");
        bundle.payload = LoweredPayload::Multicall3 { calls: mc3_calls };
        bundle.postcondition_commitment = Some(PostConditionCommitment {
            guard_address: GUARD,
            mandatory_guard_call_index: guard_call_idx,
            min_output_check_count: 1,
            health_check_count: 0,
            codehash_pin_count: 0,
            checks_digest: assert_digest,
        });
        bundle
            .verified_codehashes
            .insert(PROXY_ADDR, keccak256(&batch_code));
        bundle
            .verified_codehashes
            .insert(GUARD, keccak256(&guard_code));
        bundle
            .verified_codehashes
            .insert(TOKEN, keccak256(&erc20_code));

        let mut req = default_sim_request(
            0xD4,
            hdr,
            mandate.clone(),
            AssetId::native(Chain::EthereumMainnet),
        );
        req.postcondition_enforcement = PostConditionEnforcement::MandatoryForStateChanging;
        req.tracked_balances.push(TrackedBalanceQuery {
            account: SENDER,
            token: TOKEN,
        });
        req.asset_prices.insert(
            AssetId::erc20(Chain::EthereumMainnet, TOKEN),
            AssetBasePrice::one(),
        );
        Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::FailClosed,
        )))
        .simulate_bundle(&bundle, &req)
        .expect("snapshot guard sim")
    };

    // Valid batch-start snapshotBalances -> swap -> assertSnapshotPostConditions certifies!
    let out_ok = run_case(vec![
        (GUARD, snap_cd.clone()),
        (TOKEN, mint_cd.clone()),
        (GUARD, assert_cd.clone()),
    ]);
    assert!(
        out_ok.report.certificate.is_some(),
        "valid EIP-1153 snapshotBalances + assertSnapshotPostConditions must certify; alerts={:?}",
        out_ok.report.risk_alerts
    );

    // Re-snapshotting AFTER mutation overwrites transient slot -> FC-10 MUST fail closed!
    let out_tampered = run_case(vec![
        (GUARD, snap_cd.clone()),
        (TOKEN, mint_cd),
        (GUARD, snap_cd),
        (GUARD, assert_cd),
    ]);
    assert!(
        out_tampered.report.certificate.is_none(),
        "post-mutation snapshotBalances overwrite must fail closed under FC-10"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end regression test verifying net-vs-gross quote accounting and REVM gas scaling"
)]
fn w3_external_quote_no_double_gas_deduction_and_scales_with_revm_gas() {
    use hpm_pool_state::{
        AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag,
        PoolLocator, PoolSnapshot, PoolSnapshotHeader, SubgraphFilterFlags, TokenFlags, TokenId,
        TokenMeta, UniV2SoA,
    };
    use hpm_routing::{
        ConvexRouter, ExternalQuoteOptIn, ExternalQuoteSubmission, ProtocolMask,
        RevmVerificationState, RouteRequest, SwapRouter, TokenDemand,
        compute_external_calldata_hash,
    };

    let hdr = mainnet_header();
    let mandate = default_mandate(500);
    let token_in = AssetId::native(Chain::EthereumMainnet);
    let token_out = AssetId::erc20(Chain::EthereumMainnet, TOKEN);
    let amount_in = U256::from(1_000_000_000_000_000_000u128);
    let snap_header = PoolSnapshotHeader::from_block_ref(hdr.to_block_ref());
    let tokens = vec![
        TokenMeta {
            address: AddressBytes::from(Address::ZERO),
            decimals: 18,
            flags: TokenFlags::new(0),
            custody_kind: CustodyKind::Native,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
        TokenMeta {
            address: AddressBytes::from(TOKEN),
            decimals: 18,
            flags: TokenFlags::new(0),
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1_000_000_000_000_000_000,
        },
    ];
    let locators = vec![PoolLocator {
        protocol_tag: PoolKindTag::UniV2,
        flags: PoolFlags::new(
            PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
        ),
        row_index: 0,
    }];
    let pair_tokens: [&[TokenId]; 1] = [&[TokenId(0), TokenId(1)]];
    let csr = PoolGraphCsr::build(2, &pair_tokens, locators).expect("build csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert(0);
    let mut pool_snap = PoolSnapshot::new(snap_header, tokens, csr, bitmaps);
    pool_snap.uni_v2 = UniV2SoA {
        pool_ids: vec![PoolId(0)],
        addresses: vec![AddressBytes::from(PROXY_ADDR)],
        reserve0: vec![100_000_000_000_000_000_000u128],
        reserve1: vec![100_000_000_000_000_000_000u128],
        fee_bps: vec![30],
        gas_overhead: vec![110_000],
        ..UniV2SoA::default()
    };
    let route_req = RouteRequest {
        chain_id: Chain::EthereumMainnet.chain_id(),
        snapshot_block: hdr.to_block_ref(),
        demands: smallvec::smallvec![TokenDemand::simple(
            token_in,
            token_out,
            amount_in,
            U256::from(900_000_000_000_000_000u128),
        )],
        base_currency: token_in,
        max_hops: 2,
        max_splits: 2,
        max_slippage_bps: 100,
        gas_price_wei: 50_000_000_000,
        l1_base_fee_wei: None,
        exclude_protocols: ProtocolMask::NONE,
        exclude_protocol_ids: hpm_domain::ProtocolIdMask::NONE,
        budget: hpm_routing::SolveBudget::WallClock { ms: 500 },
        top_m_candidates: 1,
        filter_flags: SubgraphFilterFlags::DEFAULT_ROUTING,
        netting: hpm_routing::NettingMode::RouterCow,
        allowed_pools: None,
        path_families: hpm_routing::PathFamilies::Mixed,
    };
    let mut local_cand = ConvexRouter::new()
        .route(&pool_snap, &route_req)
        .expect("route")
        .finalists
        .into_iter()
        .next()
        .expect("finalist");
    assert!(local_cand.plan.gas_cost_out_token > U256::ZERO);
    let observed_net = U256::from(950_000_000_000_000_000u128);
    let doubled_gas = local_cand.plan.expected_gas_units.saturating_mul(2);
    local_cand.revm_verified = RevmVerificationState::Verified {
        observed_net_out: observed_net,
        observed_gas_used: doubled_gas,
        observed_net_value_base: observed_net,
    };

    let payable_erc20: Vec<u8> = vec![
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x60, 0x17, 0x57,
        0x60, 0x24, 0x35, 0x60, 0x04, 0x35, 0x55, 0x00, 0x5b, 0x60, 0x04, 0x35, 0x54, 0x60, 0x00,
        0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ];
    let mut cd = Vec::with_capacity(68);
    cd.extend_from_slice(&[0xe3, 0x04, 0x43, 0xbc]);
    cd.extend_from_slice(&[0u8; 12]);
    cd.extend_from_slice(SENDER.as_slice());
    cd.extend_from_slice(&observed_net.to_be_bytes::<32>());
    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(TOKEN, &payable_erc20, U256::ZERO, 1);
    let mut bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: TOKEN,
            value: amount_in,
            call_data: Bytes::from(cd.clone()),
        }],
        200_000,
        2_000_000_000,
        1_000_000_000,
    );
    bundle
        .verified_codehashes
        .insert(TOKEN, keccak256(&payable_erc20));
    let mut sim_req = default_sim_request(0xD5, hdr, mandate, token_in);
    sim_req.allowed_recipients.insert(SENDER);
    sim_req.allowed_recipients.insert(TOKEN);
    sim_req.tracked_balances.push(TrackedBalanceQuery {
        account: SENDER,
        token: TOKEN,
    });
    sim_req.asset_prices.insert(token_in, AssetBasePrice::one());
    sim_req
        .asset_prices
        .insert(token_out, AssetBasePrice::one());
    let verified =
        hpm_sim::simulate_verified_external_quote(hpm_sim::VerifiedExternalQuoteRequest {
            bundle: &bundle,
            sim_request: &sim_req,
            backend: SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
                snap,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
            snapshot: &pool_snap,
            quoted_target: TOKEN,
            quoted_calldata: &cd,
            recipient: SENDER,
            input_token: token_in,
            output_token: token_out,
            expected_input_amount: amount_in,
        })
        .expect("verified receipt");
    let sub = ExternalQuoteSubmission {
        source: SwapRouter::ExternalOneInchV6,
        snapshot_block_hash: hdr.block_hash,
        token_in,
        token_out,
        amount_in,
        target: TOKEN,
        calldata_hash: compute_external_calldata_hash(&cd),
        quoted_gross_out: observed_net,
        quoted_gas_units: 100_000,
        quote_latency_us: 1_000,
        block_delta: 0,
    };
    let cmp = hpm_sim::compare_local_vs_external_quote(
        &local_cand,
        &sub,
        Some(&verified.receipt),
        ExternalQuoteOptIn::AllowedOneInchV6,
    )
    .expect("comparison");
    assert_eq!(
        cmp.local_net_out, observed_net,
        "local_net_out MUST NOT double-deduct gas_cost_out_token from observed_net_out"
    );
    assert_eq!(
        cmp.local_gross_out,
        observed_net.saturating_add(
            local_cand
                .plan
                .gas_cost_out_token
                .saturating_mul(U256::from(2u64))
        ),
        "local_gross_out must reflect REVM-observed local_obs_gas (2x expected gas)"
    );
}

#[test]
fn w3_inspector_max_frames_halts_cleanly_without_corrupting_parent_stack() {
    let hdr = mainnet_header();
    let mandate = default_mandate(500);
    // Recursive contract: unconditionally CALLs itself, then returns 1.
    // CALL(gas=GAS, addr=ADDRESS, value=0, argOff=0, argSize=0, retOff=0, retSize=0), POP, STOP
    let recursive_code: Vec<u8> = vec![
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x30, 0x5A, 0xF1, 0x50, 0x00,
    ];
    // Outer caller catches inner CALL failure and returns true (STOP).
    let mut outer_code: Vec<u8> = vec![
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73,
    ];
    outer_code.extend_from_slice(TOKEN.as_slice());
    outer_code.extend_from_slice(&[0x5A, 0xF1, 0x50, 0x00]);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(GUARD, &outer_code, U256::ZERO, 1);
    snap.insert_contract(TOKEN, &recursive_code, U256::ZERO, 1);

    let mut bundle = build_raw_bundle(
        &hdr,
        &mandate,
        vec![RawCallTx {
            to: GUARD,
            value: U256::ZERO,
            call_data: Bytes::new(),
        }],
        500_000,
        5_000_000_000,
        1_000_000_000,
    );
    bundle
        .verified_codehashes
        .insert(GUARD, keccak256(&outer_code));
    bundle
        .verified_codehashes
        .insert(TOKEN, keccak256(&recursive_code));
    let mut req = default_sim_request(0xD6, hdr, mandate, AssetId::native(Chain::EthereumMainnet));
    req.max_call_frames = 3;

    let res = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snap,
        WitnessMissPolicy::FailClosed,
    )))
    .simulate_bundle(&bundle, &req);
    assert!(
        matches!(res, Err(SimError::ResourceBudgetExceeded)),
        "pipeline MUST fail closed with ResourceBudgetExceeded when max_call_frames is exceeded, got {res:?}"
    );
}

fn build_parallel_test_fixture(
    hdr: SnapshotHeader,
    mandate: &RiskMandate,
    deltas: &[u64],
) -> (
    SimBackendDb,
    Vec<LoweredBundle>,
    Vec<SimulationRequest<'static>>,
) {
    let vault_code: Vec<u8> = vec![
        0x60, 0x00, 0x35, // CALLDATALOAD(0) -> delta
        0x60, 0x00, 0x54, // SLOAD(0) -> old
        0x01, // ADD -> new
        0x80, 0x60, 0x00, 0x55, // DUP1, SSTORE(0, new)
        0x80, 0x60, 0x00, 0x52, // DUP1, MSTORE(0, new)
        0x60, 0xAA, 0x60, 0x20, 0x60, 0x00, 0xA1, // LOG1(0, 32, 0xAA)
        0x60, 0x20, 0x60, 0x00, 0xF3, // RETURN(0, 32)
    ];
    let vault_hash = keccak256(&vault_code);

    let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
    snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_empty_account(COINBASE);
    snap.insert_contract(GUARD, &vault_code, U256::ZERO, 1);
    snap.insert_storage(GUARD, U256::ZERO, U256::from(1_000u64));

    let backend =
        SimBackendDb::OfflineWitness(OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed));
    let bundles: Vec<LoweredBundle> = deltas
        .iter()
        .map(|&delta| {
            let mut b = build_raw_bundle(
                &hdr,
                mandate,
                vec![RawCallTx {
                    to: GUARD,
                    value: U256::from(delta),
                    call_data: Bytes::copy_from_slice(&U256::from(delta).to_be_bytes::<32>()),
                }],
                200_000,
                5_000_000_000,
                1_000_000_000,
            );
            b.verified_codehashes.insert(GUARD, vault_hash);
            b
        })
        .collect();
    let reqs: Vec<SimulationRequest<'static>> = bundles
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let mut req = default_sim_request(
                u8::try_from(i).unwrap_or(0),
                hdr,
                mandate.clone(),
                AssetId::native(Chain::EthereumMainnet),
            );
            req.expected_execution_id = Some(b.compute_execution_id());
            req.allowed_recipients.insert(GUARD);
            req.asset_prices.insert(
                AssetId::native(Chain::EthereumMainnet),
                AssetBasePrice::one(),
            );
            req.contract_checks.push(ContractVerificationSpec {
                address: GUARD,
                expected_codehash: vault_hash,
                mode: ProxyVerificationMode::None,
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            });
            req
        })
        .collect();
    (backend, bundles, reqs)
}

#[test]
fn parallel_simulate_candidates_is_deterministic_isolated_and_supports_deferred_events() {
    let hdr = mainnet_header();
    let mandate = default_mandate(500);
    let deltas = [1u64, 2, 3, 4, 5, 6, 7, 8];
    let (backend, bundles, reqs) = build_parallel_test_fixture(hdr, &mandate, &deltas);
    let eager_sim =
        Simulator::new(backend.clone()).with_access_list_mode(hpm_sim::AccessListMode::Disabled);
    let deferred_sim = Simulator::new(backend)
        .with_access_list_mode(hpm_sim::AccessListMode::Disabled)
        .with_decode_events_mode(hpm_sim::DecodeEventsMode::Deferred);

    let pairs: Vec<(&LoweredBundle, &SimulationRequest<'_>)> =
        bundles.iter().zip(reqs.iter()).collect();
    let parallel_eager = eager_sim
        .simulate_candidates(&pairs)
        .expect("parallel eager batch");
    let mut parallel_deferred = deferred_sim
        .simulate_candidates(&pairs)
        .expect("parallel deferred batch");

    assert_eq!(parallel_eager.len(), deltas.len());
    assert_eq!(parallel_deferred.len(), deltas.len());

    for (idx, (&(bundle, req), (eager_res, deferred_res))) in pairs
        .iter()
        .zip(parallel_eager.into_iter().zip(parallel_deferred.iter_mut()))
        .enumerate()
    {
        let seq = eager_sim
            .simulate_bundle(bundle, req)
            .expect("sequential single bundle");
        let par = eager_res.expect("parallel eager candidate");
        let def = deferred_res.as_mut().expect("parallel deferred candidate");

        assert_eq!(
            par.report.approval_digest, seq.report.approval_digest,
            "candidate {idx} approval_digest must match sequential"
        );
        assert_eq!(par.outcome_evidence, seq.outcome_evidence);
        assert_eq!(par.report.token_deltas, seq.report.token_deltas);
        assert_eq!(par.report.gas_breakdown, seq.report.gas_breakdown);
        assert_eq!(par.report.decoded_events, seq.report.decoded_events);
        assert_eq!(par.verification_receipts, seq.verification_receipts);

        assert_eq!(def.report.approval_digest, seq.report.approval_digest);
        assert_eq!(def.outcome_evidence, seq.outcome_evidence);
        assert_eq!(def.report.decoded_events.len(), 0);
        def.decode_deferred_events(req.registry);
        assert_eq!(def.report.decoded_events, seq.report.decoded_events);
    }
}
