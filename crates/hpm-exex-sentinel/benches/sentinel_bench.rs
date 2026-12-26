//! Reproducible Criterion benchmarks for `hpm-exex-sentinel` (`SPEC-14`, `ADR-030`, `Wave P7-E`).
//!
//! Benchmarks:
//! 1. `stage1_bloom_prefilter_fast_skip`, `stage1_bloom_prefilter_direct_hit`, and
//!    `stage1_bloom_prefilter_wrapper_escalation`: 64 KiB Blocked Bloom filter screening
//!    (`WatchlistRegistry::filter_tx`, SLO: `< 50 µs`).
//! 2. `critical_path_base_denim_e2e`: full Sentinel critical path on Base Denim (`200 ms` blocks):
//!    Stage-1 Blocked Bloom prefilter, Stage-2 counterfactual `evm2 1.0.0` replay, 7-trigger
//!    evaluation, zero-float `hpm-kernel::protection_math` optimizer (OP Stack Fjord/Denim L1 DA),
//!    `HpmPostConditionGuardV2::assertPreconditions` (`0xf04f06a7`) ABI encoding, and RFC-2104
//!    HMAC-SHA256 `ProtectionTriggerIntent` signing (SLO: `< 35 ms`).
//! 3. `critical_path_l1_mainnet_e2e`: same full Sentinel critical path on Ethereum Mainnet
//!    (Osaka/BPO2) with PBS `L1AtomicBackrun` conditioning (SLO: `< 43 ms`).

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]
#![expect(
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "Criterion benchmark harnesses fail loudly on fixture setup or SLO invariant violations"
)]

use std::hint::black_box;
use std::time::Duration;

use alloy_primitives::{Address, B256, U256, address, bytes};
use criterion::{Criterion, criterion_group, criterion_main};
use hashbrown::HashSet;
use hpm_domain::Chain;
use hpm_exex_core::{
    BundleConditioningMode, CanonicalStateReader, GuardianConfirmationTier, GuardianCustodyTier,
    OverlayPin, OverlayPinWire, ProtectionTriggerIntent, StateOverlayStack, sign_trigger_intent,
};
use hpm_exex_sentinel::{
    BidTierSpec, CandidateTxSummary, ChainFeeEnvironment, CounterfactualSimConfig,
    CounterfactualSimSession, CounterfactualTxInput, ExitOptimizationInput,
    ExitOptimizationOutcome, NativePriceQuote, PositionStateProbe, PrefilterDecision,
    ProtectPolicySpec, WatchlistRegistry, build_trigger_precondition_call,
    optimize_protection_exit, parse_protect_policies_hcl, simulate_counterfactual_tx,
};
use hpm_kernel::ConfirmationTier;
use hpm_pool_state::{AddressBytes, B256Bytes};
use hpm_rpc::{RollupDaModel, SnapshotHeader};
use hpm_sim::{
    BASE_DENIM_TIMESTAMP, BaseL1FeeConfig, BaseUpgradeId, ChainSimulator, MAINNET_BPO2_TIMESTAMP,
    OfflineWitnessDb, OfflineWitnessSnapshot, ReplayTxRequest, SimulationBlockMode,
    WitnessMissPolicy,
};

const CALLER_EOA: Address = address!("0x1000000000000000000000000000000000000001");
const HOLDER_EOA: Address = address!("0x1111111111111111111111111111111111111111");
const POOL_ADDR: Address = address!("0x2000000000000000000000000000000000000002");
const TOKEN0_ADDR: Address = address!("0x3000000000000000000000000000000000000003");
const UNRELATED_TARGET: Address = address!("0x9999999999999999999999999999999999999999");
const FRESH_WRAPPER: Address = address!("0x8888888888888888888888888888888888888888");
const HMAC_KEY: [u8; 32] = [0x5c; 32];

fn build_drain_token_bytecode() -> Vec<u8> {
    // 37-byte EVM runtime:
    // - `balanceOf(address)` (0x70a08231): returns `SLOAD(0)`
    // - any other call: drains slot 0 from 1_000_000_000_000 -> 250_000_000_000 (75% drain!)
    vec![
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x14, 0x60, 0x19, 0x57,
        0x64, 0x3a, 0x35, 0x29, 0x44, 0x00, 0x60, 0x00, 0x55, 0x00, 0x5b, 0x60, 0x00, 0x54, 0x60,
        0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ]
}

fn build_drain_overlay(header: SnapshotHeader) -> StateOverlayStack {
    let token_code = build_drain_token_bytecode();
    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(CALLER_EOA, U256::from(10_000_000_000_000_000_000u128), 0);
    snap.insert_eoa(HOLDER_EOA, U256::from(10_000_000_000_000_000_000u128), 0);
    let _ = snap.insert_contract(TOKEN0_ADDR, &token_code, U256::ZERO, 1);
    snap.insert_storage(TOKEN0_ADDR, U256::ZERO, U256::from(1_000_000_000_000u64));
    snap.insert_eoa(POOL_ADDR, U256::ZERO, 1);
    let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
    let pin = OverlayPin::from_block_ref(
        header.to_block_ref(),
        header.base_fee_per_gas,
        header.prevrandao.unwrap_or(B256::ZERO),
        0,
    );
    StateOverlayStack::new(pin, CanonicalStateReader::InMemoryFixture(db))
}

fn build_policy() -> ProtectPolicySpec {
    let hcl = r#"
policy "protect" "sentinel_bench_policy" {
  version = "1.0.0"
  risk_mandate = risk_mandate.guard
  custody {
    tier = "tier2_eoa_guardian"
  }
  scope {
    positions = [position.main_vault]
    base_currency = asset.usdc
    exit_sink_asset = asset.usdc
    exit_recipient = "holder"
  }
  triggers {
    pool_reserve_drain {
      max_reserve_drain_bps = bps(1500)
    }
  }
  economics {
    max_exit_cost_bps = bps(250)
    reentry_slippage_bps = bps(35)
    forgone_yield_horizon_secs = 86400
  }
  anti_griefing {
    cooldown_secs = 300
    hysteresis_reenter_margin_bps = bps(50)
    max_protection_cost_bps_per_24h = bps(300)
    require_atomic_l1_bundle_cond = true
    require_guard_v2_precondition = true
  }
}
"#;
    parse_protect_policies_hcl(hcl)
        .expect("parse HCL policy")
        .into_iter()
        .next()
        .expect("single policy")
}

fn build_populated_watchlist(chain: Chain) -> WatchlistRegistry {
    let mut wl = WatchlistRegistry::new(chain);
    wl.watch_pool(POOL_ADDR);
    wl.watch_pool(TOKEN0_ADDR);
    for i in 1u32..=256u32 {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x42;
        let be = i.to_be_bytes();
        bytes[16] = be[0];
        bytes[17] = be[1];
        bytes[18] = be[2];
        bytes[19] = be[3];
        let addr = Address::new(bytes);
        if i % 3 == 0 {
            wl.watch_protocol_or_proxy(addr);
        } else {
            wl.watch_pool(addr);
        }
    }
    wl
}

fn bench_stage1_bloom_prefilter(c: &mut Criterion) {
    let mut group = c.benchmark_group("hpm_exex_sentinel_stage1_bloom");
    group.sample_size(100);
    group.measurement_time(Duration::from_secs(3));

    let watchlist = build_populated_watchlist(Chain::Base);
    let skip_tx = CandidateTxSummary {
        tx_hash: B256::repeat_byte(0x01),
        from: CALLER_EOA,
        to: Some(UNRELATED_TARGET),
        input: &[0xa9, 0x05, 0x9c, 0xbb, 0x00, 0x01, 0x02, 0x03],
        gas_limit: 80_000,
        access_list_addresses: &[],
        access_list_slots: &[],
        target_code_len: 2_048,
        target_age_blocks: 500_000,
        is_eip7702_delegated: false,
    };
    let hit_tx = CandidateTxSummary {
        tx_hash: B256::repeat_byte(0x02),
        from: CALLER_EOA,
        to: Some(TOKEN0_ADDR),
        input: &[0xde, 0xad, 0xbe, 0xef],
        gas_limit: 200_000,
        access_list_addresses: &[],
        access_list_slots: &[],
        target_code_len: 37,
        target_age_blocks: 100_000,
        is_eip7702_delegated: false,
    };
    let wrapper_tx = CandidateTxSummary {
        tx_hash: B256::repeat_byte(0x03),
        from: CALLER_EOA,
        to: Some(FRESH_WRAPPER),
        input: &[],
        gas_limit: 500_000,
        access_list_addresses: &[],
        access_list_slots: &[],
        target_code_len: 512,
        target_age_blocks: 5,
        is_eip7702_delegated: false,
    };

    assert_eq!(
        watchlist.filter_tx(&skip_tx),
        PrefilterDecision::Skip,
        "unrelated tx must fast-skip Stage-1 Bloom prefilter"
    );
    assert!(
        matches!(
            watchlist.filter_tx(&hit_tx),
            PrefilterDecision::AdmitDirect { .. }
        ),
        "watched pool tx must admit directly in Stage-1 Bloom prefilter"
    );
    assert!(
        matches!(
            watchlist.filter_tx(&wrapper_tx),
            PrefilterDecision::ProbeOnnxTierA { .. }
        ),
        "fresh empty-calldata thin wrapper must escalate to Tier-A ONNX"
    );

    group.bench_function("stage1_bloom_prefilter_fast_skip", |b| {
        b.iter(|| black_box(watchlist.filter_tx(black_box(&skip_tx))));
    });

    group.bench_function("stage1_bloom_prefilter_direct_hit", |b| {
        b.iter(|| black_box(watchlist.filter_tx(black_box(&hit_tx))));
    });

    group.bench_function("stage1_bloom_prefilter_wrapper_escalation", |b| {
        b.iter(|| black_box(watchlist.filter_tx(black_box(&wrapper_tx))));
    });

    group.finish();
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared critical-path runner measures identical Sentinel pipeline on Base Denim and Ethereum L1"
)]
fn run_sentinel_critical_path_once(
    chain: Chain,
    watchlist: &WatchlistRegistry,
    policy: &ProtectPolicySpec,
    overlay: &StateOverlayStack,
    watched_addrs: &HashSet<Address>,
    empty_spenders: &HashSet<B256>,
    header: SnapshotHeader,
    l1_fee_cfg: BaseL1FeeConfig,
    fee_env: &ChainFeeEnvironment,
    bid_tiers: &[BidTierSpec],
    probes: &[PositionStateProbe],
    conditioning: BundleConditioningMode,
    tx_summary: &CandidateTxSummary<'_>,
    tx_input: &CounterfactualTxInput,
    seq: u64,
) -> (usize, B256) {
    // 1. Stage-1 Blocked Bloom prefilter (< 50 µs SLO)
    let decision = watchlist.filter_tx(tx_summary);
    debug_assert!(
        matches!(decision, PrefilterDecision::AdmitDirect { .. }),
        "critical path benchmark candidate must admit directly"
    );

    // 2. Stage-2 counterfactual evm2 1.0.0 replay + pre/post probes + 7-trigger eval
    let chain_sim = ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        Address::repeat_byte(0xfe),
        l1_fee_cfg,
    )
    .expect("chain sim");
    let sim = simulate_counterfactual_tx(
        overlay,
        chain_sim,
        tx_input,
        probes,
        &policy.triggers,
        empty_spenders,
        watched_addrs,
        CounterfactualSimConfig::default(),
    )
    .expect("counterfactual sim");
    let _first_trigger = sim
        .fired_triggers
        .first()
        .expect("counterfactual drain must fire PoolReserveDrain trigger");

    // 3. Zero-float hpm-kernel::protection_math cost & bid-tier optimization
    let l1_bundle_mode = matches!(chain, Chain::EthereumMainnet).then_some(conditioning);
    let opt = optimize_protection_exit(&ExitOptimizationInput {
        policy,
        confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
        fee_env,
        native_price: NativePriceQuote::per_eth(U256::from(3_000_000_000u64)),
        v_pre_base: sim.v_pre_base,
        v_post_unprotected_base: sim.v_post_unprotected_base,
        c_slippage_base: U256::from(1_500_000_000u64),
        forgone_yield_base: U256::from(100_000_000u64),
        exit_gas_limit: 120_000,
        reentry_gas_limit: 180_000,
        exit_tx_rlp: &[0x02, 0xf8, 0x01],
        p_material_bps: 10_000,
        l1_bundle_mode,
        bid_tiers,
    })
    .expect("optimize protection exit");
    let c_bribe_max_wei = match opt {
        ExitOptimizationOutcome::Fire(plan) => {
            plan.max_priority_fee_per_gas_wei.saturating_mul(120_000)
        }
        ExitOptimizationOutcome::SuppressAlertOnly { .. } => 0,
    };

    // 4. HpmPostConditionGuardV2::assertPreconditions(PreconditionBundle) ABI encoding
    let deadline = U256::from(header.timestamp.saturating_add(12));
    let guard = build_trigger_precondition_call(None, deadline, &sim.fired_triggers)
        .expect("GuardV2 precondition encoding");

    // 5. RFC-2104 HMAC-SHA256 signing of ProtectionTriggerIntent
    let pin = overlay.pin();
    let mut intent = ProtectionTriggerIntent {
        intent_seq: seq,
        chain_id: chain.chain_id().0,
        overlay_pin: OverlayPinWire::from(pin),
        policy_id: B256Bytes([0x11; 32]),
        holder: AddressBytes::from(HOLDER_EOA),
        position_key: B256Bytes([0x22; 32]),
        confirmation_tier: GuardianConfirmationTier::Tier2CanonicalBlock,
        custody_tier: GuardianCustodyTier::Tier2EoaGuardian,
        trigger_evidence_blake3: B256Bytes([0x44; 32]),
        threat_tx_hash: Some(B256Bytes::from(tx_summary.tx_hash)),
        exit_plan_digest: B256Bytes([0x33; 32]),
        unwind_pct_bps: 10_000,
        c_bribe_max_wei,
        expires_at_unix_secs: header.timestamp.saturating_add(10),
        bundle_conditioning: conditioning,
        replacement_uuid: None,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_trigger_intent(&HMAC_KEY, &mut intent).expect("sign trigger intent");

    (guard.total_checks, B256::from(intent.ipc_auth_hmac))
}

#[expect(
    clippy::too_many_arguments,
    reason = "warm-session critical-path runner measures steady-state Sentinel pipeline reusing CounterfactualSimSession"
)]
fn run_sentinel_critical_path_warm_session_once(
    chain: Chain,
    watchlist: &WatchlistRegistry,
    policy: &ProtectPolicySpec,
    overlay: &StateOverlayStack,
    sim_session: &mut CounterfactualSimSession<'_>,
    watched_addrs: &HashSet<Address>,
    empty_spenders: &HashSet<B256>,
    header: SnapshotHeader,
    fee_env: &ChainFeeEnvironment,
    bid_tiers: &[BidTierSpec],
    probes: &[PositionStateProbe],
    conditioning: BundleConditioningMode,
    tx_summary: &CandidateTxSummary<'_>,
    tx_input: &CounterfactualTxInput,
    seq: u64,
) -> (usize, B256) {
    let decision = watchlist.filter_tx(tx_summary);
    debug_assert!(
        matches!(decision, PrefilterDecision::AdmitDirect { .. }),
        "critical path benchmark candidate must admit directly"
    );

    let sim = sim_session
        .simulate_counterfactual_tx(
            tx_input,
            probes,
            &policy.triggers,
            empty_spenders,
            watched_addrs,
            CounterfactualSimConfig::default(),
        )
        .expect("warm counterfactual sim");
    let _first_trigger = sim
        .fired_triggers
        .first()
        .expect("counterfactual drain must fire PoolReserveDrain trigger");

    let l1_bundle_mode = matches!(chain, Chain::EthereumMainnet).then_some(conditioning);
    let opt = optimize_protection_exit(&ExitOptimizationInput {
        policy,
        confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
        fee_env,
        native_price: NativePriceQuote::per_eth(U256::from(3_000_000_000u64)),
        v_pre_base: sim.v_pre_base,
        v_post_unprotected_base: sim.v_post_unprotected_base,
        c_slippage_base: U256::from(1_500_000_000u64),
        forgone_yield_base: U256::from(100_000_000u64),
        exit_gas_limit: 120_000,
        reentry_gas_limit: 180_000,
        exit_tx_rlp: &[0x02, 0xf8, 0x01],
        p_material_bps: 10_000,
        l1_bundle_mode,
        bid_tiers,
    })
    .expect("optimize protection exit");
    let c_bribe_max_wei = match opt {
        ExitOptimizationOutcome::Fire(plan) => {
            plan.max_priority_fee_per_gas_wei.saturating_mul(120_000)
        }
        ExitOptimizationOutcome::SuppressAlertOnly { .. } => 0,
    };

    let deadline = U256::from(header.timestamp.saturating_add(12));
    let guard = build_trigger_precondition_call(None, deadline, &sim.fired_triggers)
        .expect("GuardV2 precondition encoding");

    let pin = overlay.pin();
    let mut intent = ProtectionTriggerIntent {
        intent_seq: seq,
        chain_id: chain.chain_id().0,
        overlay_pin: OverlayPinWire::from(pin),
        policy_id: B256Bytes([0x11; 32]),
        holder: AddressBytes::from(HOLDER_EOA),
        position_key: B256Bytes([0x22; 32]),
        confirmation_tier: GuardianConfirmationTier::Tier2CanonicalBlock,
        custody_tier: GuardianCustodyTier::Tier2EoaGuardian,
        trigger_evidence_blake3: B256Bytes([0x44; 32]),
        threat_tx_hash: Some(B256Bytes::from(tx_summary.tx_hash)),
        exit_plan_digest: B256Bytes([0x33; 32]),
        unwind_pct_bps: 10_000,
        c_bribe_max_wei,
        expires_at_unix_secs: header.timestamp.saturating_add(10),
        bundle_conditioning: conditioning,
        replacement_uuid: None,
        ipc_auth_hmac: [0u8; 32],
    };
    sign_trigger_intent(&HMAC_KEY, &mut intent).expect("sign trigger intent");

    (guard.total_checks, B256::from(intent.ipc_auth_hmac))
}

fn bench_sentinel_critical_path(c: &mut Criterion) {
    let mut group = c.benchmark_group("hpm_exex_sentinel_critical_path");
    group.sample_size(30);
    group.measurement_time(Duration::from_secs(5));

    let policy = build_policy();
    let probes = [PositionStateProbe::PoolTokenBalance {
        pool: POOL_ADDR,
        token: TOKEN0_ADDR,
        fallback_storage_slot: Some(U256::ZERO),
        position_share_bps: 5_000,
        unit_price_base_num: U256::from(1u64),
        unit_price_base_den: U256::from(1u64),
    }];
    let watched_addrs: HashSet<Address> = [POOL_ADDR, TOKEN0_ADDR].into_iter().collect();
    let empty_spenders: HashSet<B256> = HashSet::new();

    // ------------------------------------------------------------------------
    // Base Post-Denim (200 ms blocks, SLO < 35 ms)
    // ------------------------------------------------------------------------
    let base_ts = BASE_DENIM_TIMESTAMP.saturating_add(3_600);
    let base_header = SnapshotHeader {
        chain: Chain::Base,
        block_number: 64_000_100,
        block_hash: B256::repeat_byte(0x11),
        parent_hash: B256::repeat_byte(0x10),
        state_root: B256::repeat_byte(0x21),
        timestamp: base_ts,
        base_fee_per_gas: 10_000_000,
        excess_blob_gas: None,
        prevrandao: Some(B256::repeat_byte(0x33)),
    };
    let base_overlay = build_drain_overlay(base_header);
    let base_wl = build_populated_watchlist(Chain::Base);
    let base_fee_env = ChainFeeEnvironment::BasePostDenim {
        l2_base_fee_wei: 10_000_000,
        da_model: RollupDaModel::OpStack {
            l1_base_fee_wei: 10_000_000_000,
            blob_base_fee_wei: 1_000_000_000,
            base_fee_scalar: 1_368,
            blob_fee_scalar: 810_949,
            is_fjord: true,
            operator_fee_scalar: 100,
            operator_fee_constant: 100_000,
        },
        l1_block_info: None,
        upgrade: BaseUpgradeId::Denim,
        block_timestamp: base_ts,
    };
    let base_tiers = [
        BidTierSpec {
            label: "p50",
            priority_fee_per_gas_wei: 20_000_000,
            p_incl_bps: 8_000,
        },
        BidTierSpec {
            label: "p75",
            priority_fee_per_gas_wei: 50_000_000,
            p_incl_bps: 9_200,
        },
        BidTierSpec {
            label: "p95",
            priority_fee_per_gas_wei: 100_000_000,
            p_incl_bps: 9_800,
        },
    ];
    let base_tx_hash = B256::repeat_byte(0xd1);
    let base_summary = CandidateTxSummary {
        tx_hash: base_tx_hash,
        from: CALLER_EOA,
        to: Some(TOKEN0_ADDR),
        input: &[0xde, 0xad, 0xbe, 0xef],
        gas_limit: 200_000,
        access_list_addresses: &[],
        access_list_slots: &[],
        target_code_len: 37,
        target_age_blocks: 100_000,
        is_eip7702_delegated: false,
    };
    let base_tx_input = CounterfactualTxInput::Structured {
        tx_hash: base_tx_hash,
        request: Box::new(ReplayTxRequest::eip1559_call(
            CALLER_EOA,
            TOKEN0_ADDR,
            U256::ZERO,
            bytes!("deadbeef"),
            0,
            200_000,
            2_000_000_000,
            100_000_000,
        )),
    };
    let mut base_seq = 0u64;
    group.bench_function("critical_path_base_denim_e2e", |b| {
        b.iter(|| {
            base_seq = base_seq.saturating_add(1);
            black_box(run_sentinel_critical_path_once(
                Chain::Base,
                &base_wl,
                &policy,
                &base_overlay,
                &watched_addrs,
                &empty_spenders,
                base_header,
                BaseL1FeeConfig::zero(base_header.block_number),
                &base_fee_env,
                &base_tiers,
                &probes,
                BundleConditioningMode::L2SequencerPga,
                &base_summary,
                &base_tx_input,
                base_seq,
            ))
        });
    });

    let base_warm_sim = ChainSimulator::for_header(
        base_header,
        SimulationBlockMode::HistoricalReplay,
        Address::repeat_byte(0xfe),
        BaseL1FeeConfig::zero(base_header.block_number),
    )
    .expect("base warm chain sim");
    let mut base_warm_session = CounterfactualSimSession::new(&base_overlay, base_warm_sim);
    let mut base_warm_seq = 0u64;
    group.bench_function("critical_path_base_denim_warm_session_e2e", |b| {
        b.iter(|| {
            base_warm_seq = base_warm_seq.saturating_add(1);
            black_box(run_sentinel_critical_path_warm_session_once(
                Chain::Base,
                &base_wl,
                &policy,
                &base_overlay,
                &mut base_warm_session,
                &watched_addrs,
                &empty_spenders,
                base_header,
                &base_fee_env,
                &base_tiers,
                &probes,
                BundleConditioningMode::L2SequencerPga,
                &base_summary,
                &base_tx_input,
                base_warm_seq,
            ))
        });
    });

    // ------------------------------------------------------------------------
    // Ethereum Mainnet L1 (Osaka/BPO2, SLO < 43 ms)
    // ------------------------------------------------------------------------
    let l1_ts = MAINNET_BPO2_TIMESTAMP.saturating_add(700);
    let l1_header = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 24_000_100,
        block_hash: B256::repeat_byte(0x41),
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x51),
        timestamp: l1_ts,
        base_fee_per_gas: 10_000_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0x61)),
    };
    let l1_overlay = build_drain_overlay(l1_header);
    let l1_wl = build_populated_watchlist(Chain::EthereumMainnet);
    let l1_fee_env = ChainFeeEnvironment::EthereumMainnet {
        base_fee_wei: l1_header.base_fee_per_gas,
    };
    let l1_tiers = [
        BidTierSpec {
            label: "p50",
            priority_fee_per_gas_wei: 500_000_000,
            p_incl_bps: 8_200,
        },
        BidTierSpec {
            label: "p75",
            priority_fee_per_gas_wei: 1_000_000_000,
            p_incl_bps: 9_400,
        },
        BidTierSpec {
            label: "p95",
            priority_fee_per_gas_wei: 2_000_000_000,
            p_incl_bps: 9_900,
        },
    ];
    let l1_tx_hash = B256::repeat_byte(0xdd);
    let l1_summary = CandidateTxSummary {
        tx_hash: l1_tx_hash,
        from: CALLER_EOA,
        to: Some(TOKEN0_ADDR),
        input: &[0xde, 0xad, 0xbe, 0xef],
        gas_limit: 200_000,
        access_list_addresses: &[],
        access_list_slots: &[],
        target_code_len: 37,
        target_age_blocks: 100_000,
        is_eip7702_delegated: false,
    };
    let l1_tx_input = CounterfactualTxInput::Structured {
        tx_hash: l1_tx_hash,
        request: Box::new(ReplayTxRequest::eip1559_call(
            CALLER_EOA,
            TOKEN0_ADDR,
            U256::ZERO,
            bytes!("deadbeef"),
            0,
            200_000,
            15_000_000_000,
            1_000_000_000,
        )),
    };
    let mut l1_seq = 0u64;
    group.bench_function("critical_path_l1_mainnet_e2e", |b| {
        b.iter(|| {
            l1_seq = l1_seq.saturating_add(1);
            black_box(run_sentinel_critical_path_once(
                Chain::EthereumMainnet,
                &l1_wl,
                &policy,
                &l1_overlay,
                &watched_addrs,
                &empty_spenders,
                l1_header,
                BaseL1FeeConfig::LoadFromPredeploy,
                &l1_fee_env,
                &l1_tiers,
                &probes,
                BundleConditioningMode::L1AtomicBackrun,
                &l1_summary,
                &l1_tx_input,
                l1_seq,
            ))
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_stage1_bloom_prefilter,
    bench_sentinel_critical_path
);
criterion_main!(benches);
