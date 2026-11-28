//! Reproducible Criterion benchmarks for `hpm-sim` local REVM execution, Base L1 fee rules, and
//! 7-step diff/guard pipelines.

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

use alloy_primitives::{Address, B256, U256, address};
use bytes::Bytes;
use criterion::{Criterion, criterion_group, criterion_main};
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
use hpm_rpc::SnapshotHeader;
use hpm_sim::{
    AssetBasePrice, BASE_BERYL_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT,
    BASE_OPERATOR_FEE_VAULT, BaseL1FeeConfig, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb,
    OfflineWitnessSnapshot, PostConditionEnforcement, RegistryEnforcement, SimBackendDb,
    SimulationBlockMode, SimulationRequest, Simulator, WitnessMissPolicy,
};

const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
const RECEIVER: Address = address!("0x2000000000000000000000000000000000000002");
const COINBASE: Address = address!("0x3000000000000000000000000000000000000003");

fn sample_mandate() -> RiskMandate {
    let mut chains = BTreeSet::new();
    chains.insert(Chain::EthereumMainnet);
    chains.insert(Chain::Base);
    let mut protocols = BTreeSet::new();
    protocols.insert(ProtocolId::Weth);
    let Ok(health) = HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden) else {
        std::process::abort();
    };
    RiskMandate {
        name: "bench-mandate".to_owned(),
        chains,
        protocols,
        max_slippage_bps: Bps::new(50).unwrap_or(Bps::ZERO),
        max_drain_bps: Bps::new(500).unwrap_or(Bps::ZERO),
        health,
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Allowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    }
}

fn build_mainnet_fixture<'a>(
    mandate: RiskMandate,
    mandate_hash: B256,
) -> (Simulator, LoweredBundle, SimulationRequest<'a>) {
    let eth_header = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 25_800_000,
        block_hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0xA9),
        state_root: B256::repeat_byte(0xAB),
        timestamp: MAINNET_BPO2_TIMESTAMP + 3_600,
        base_fee_per_gas: 1_000_000_000,
        excess_blob_gas: Some(50_000_000),
        prevrandao: Some(B256::repeat_byte(0x77)),
    };
    let mut eth_snap = OfflineWitnessSnapshot::pinned_to(eth_header);
    eth_snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    eth_snap.insert_eoa(RECEIVER, U256::from(100u64), 0);
    eth_snap.insert_empty_account(COINBASE);
    let eth_sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        eth_snap,
        WitnessMissPolicy::FailClosed,
    )));
    let eth_bundle = LoweredBundle {
        bundle_id: 1,
        program_id: ProgramId(B256::repeat_byte(0x11)),
        wave: 0,
        chain: Chain::EthereumMainnet,
        target: ExecutionTarget::RawCalldata,
        sender: SENDER,
        executor: SENDER,
        target_address: RECEIVER,
        native_value: U256::from(1_000_000_000_000_000u64),
        nonce: 0,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 2_000_000_000,
        gas_limit: 21_000,
        block_ref: eth_header.to_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash,
        expires_at_unix_secs: eth_header.timestamp + 600,
        transactions: vec![SealedTxEnvelope {
            to: RECEIVER,
            value: U256::from(1_000_000_000_000_000u64),
            nonce: 0,
            data: Bytes::new(),
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata {
            txs: vec![RawCallTx {
                to: RECEIVER,
                value: U256::from(1_000_000_000_000_000u64),
                call_data: Bytes::new(),
            }],
        },
    };
    let mut eth_prices = BTreeMap::new();
    eth_prices.insert(
        AssetId::native(Chain::EthereumMainnet),
        AssetBasePrice::one(),
    );
    let mut eth_recipients = BTreeSet::new();
    eth_recipients.insert(RECEIVER);
    let eth_req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x22)),
        header: eth_header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        prevrandao: B256::repeat_byte(0x77),
        base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
        mandate,
        base_currency: AssetId::native(Chain::EthereumMainnet),
        expected_execution_id: None,
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
        registry: None,
        contract_checks: Vec::new(),
        tracked_balances: Vec::new(),
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients: eth_recipients,
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices: eth_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 256,
    };
    (eth_sim, eth_bundle, eth_req)
}

fn build_base_fixture<'a>(
    mandate: RiskMandate,
    mandate_hash: B256,
) -> (Simulator, LoweredBundle, SimulationRequest<'a>) {
    let base_header = SnapshotHeader {
        chain: Chain::Base,
        block_number: 47_000_000,
        block_hash: B256::repeat_byte(0xBB),
        parent_hash: B256::repeat_byte(0xBA),
        state_root: B256::repeat_byte(0xBC),
        timestamp: BASE_BERYL_TIMESTAMP + 3_600,
        base_fee_per_gas: 5_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0x88)),
    };
    let mut base_snap = OfflineWitnessSnapshot::pinned_to(base_header);
    base_snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
    base_snap.insert_eoa(RECEIVER, U256::from(100u64), 0);
    base_snap.insert_empty_account(COINBASE);
    base_snap.insert_empty_account(BASE_FEE_VAULT);
    base_snap.insert_empty_account(BASE_L1_FEE_VAULT);
    base_snap.insert_empty_account(BASE_OPERATOR_FEE_VAULT);
    let base_sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        base_snap,
        WitnessMissPolicy::FailClosed,
    )));
    let base_bundle = LoweredBundle {
        bundle_id: 2,
        program_id: ProgramId(B256::repeat_byte(0x33)),
        wave: 0,
        chain: Chain::Base,
        target: ExecutionTarget::RawCalldata,
        sender: SENDER,
        executor: SENDER,
        target_address: RECEIVER,
        native_value: U256::from(1_000_000_000_000_000u64),
        nonce: 0,
        max_fee_per_gas: 10_000_000,
        max_priority_fee_per_gas: 1_000_000,
        gas_limit: 30_000,
        block_ref: base_header.to_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash,
        expires_at_unix_secs: base_header.timestamp + 600,
        transactions: vec![SealedTxEnvelope {
            to: RECEIVER,
            value: U256::from(1_000_000_000_000_000u64),
            nonce: 0,
            data: Bytes::new(),
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::RawCalldata {
            txs: vec![RawCallTx {
                to: RECEIVER,
                value: U256::from(1_000_000_000_000_000u64),
                call_data: Bytes::new(),
            }],
        },
    };
    let mut base_prices = BTreeMap::new();
    base_prices.insert(AssetId::native(Chain::Base), AssetBasePrice::one());
    let mut base_recipients = BTreeSet::new();
    base_recipients.insert(RECEIVER);
    let base_req = SimulationRequest {
        plan_id: PlanId(B256::repeat_byte(0x44)),
        header: base_header,
        block_mode: SimulationBlockMode::HistoricalReplay,
        beneficiary: COINBASE,
        prevrandao: B256::repeat_byte(0x88),
        base_l1_fee_config: BaseL1FeeConfig::realistic_offline_post_jovian(
            base_header.block_number,
        ),
        mandate,
        base_currency: AssetId::native(Chain::Base),
        expected_execution_id: None,
        postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
        registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
        registry: None,
        contract_checks: Vec::new(),
        tracked_balances: Vec::new(),
        tracked_allowances: Vec::new(),
        allowed_spenders: BTreeSet::new(),
        allowed_recipients: base_recipients,
        managed_accounts: BTreeSet::new(),
        void_return_erc20_allowlist: BTreeSet::new(),
        expected_safe_module: None,
        asset_prices: base_prices,
        realizable_unwind_override_base: None,
        health_readings: Vec::new(),
        health_probes: Vec::new(),
        expected_outputs: Vec::new(),
        max_call_frames: 256,
    };
    (base_sim, base_bundle, base_req)
}

fn bench_revm_local_simulation(c: &mut Criterion) {
    let mut group = c.benchmark_group("hpm_sim/local_revm");
    let mandate = sample_mandate();
    let mandate_hash = mandate.canonical_hash();

    let (eth_sim, eth_bundle, eth_req) = build_mainnet_fixture(mandate.clone(), mandate_hash);
    group.bench_function("mainnet_bpo2_transfer_pipeline", |b| {
        b.iter(|| eth_sim.simulate_bundle(black_box(&eth_bundle), black_box(&eth_req)));
    });

    let (base_sim, base_bundle, base_req) = build_base_fixture(mandate, mandate_hash);
    group.bench_function("base_beryl_transfer_l1_fee_pipeline", |b| {
        b.iter(|| base_sim.simulate_bundle(black_box(&base_bundle), black_box(&base_req)));
    });

    group.finish();
}

criterion_group!(benches, bench_revm_local_simulation);
criterion_main!(benches);
