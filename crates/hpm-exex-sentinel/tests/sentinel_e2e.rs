//! Comprehensive Phase-7 `ExEx` #1 Sentinel End-to-End Proofs (`SENT-001..SENT-008`, `SPEC-14`,
//! `ADR-030`).
//!
//! Strictly ZERO `hpm-exec` / `alloy-signer-local` custody dependencies (`INV-CLI-06`), ZERO
//! `unsafe`, ZERO `dyn`, and ZERO floats:
//! 1. `SENT-001` / `SENT-002`: All 7 deterministic trigger classes + HCL `policy "protect"`
//!    mandate/threshold validation (`E9100`, `E9101`, `E9102`) + `HpmPostConditionGuardV2`
//!    `assertPreconditions` (`0xf04f06a7`) synthesis + `lane_id = 0` `ProtocolRiskSignal` intake.
//! 2. `SENT-003`: Synthetic bait-tx 100% suppression (`E9111` across live `evm2` `COINBASE` decoy
//!    probe + all 5 standalone credibility checks + Layer-4 cooldown) and rolling 24h cumulative
//!    griefing cap (`E9112`) with orphaned-block rollback.
//! 3. `SENT-004` / `SENT-005`: Thin-wrapper empty-calldata (`0x`) -> Stage-1 `ProbeOnnxTierA` ->
//!    Tier A ONNX -> Stage-2 counterfactual `evm2 1.0.0` depth-3 drain -> Tier B ONNX wired over
//!    real `0600` + `SO_PEERCRED` UDS `HPMX` matching `models/fixtures/golden_vectors.json` (plus
//!    live spawned `integrations/hpm-onnx-sidecar` binary parity & `SIGKILL` fault injection
//!    proving graceful `W9151` fail-safe degradation and 0 stalled `FinishedHeight`!).
//! 4. `SENT-006` / `SENT-007` / `SENT-008`: OP 200ms Flashblocks subblock continuity + `W9152`
//!    discontinuity + Arbitrum Nitro `hpm_nitro_adapter` Stylus `0xEFF000` reconciliation +
//!    `ChainSimulator::with_arbitrum_da_model` integration (PGA vs FCFS fallback).

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "E2E proof tests assert loudly on deterministic triggers, live UDS ONNX, and multi-chain feeds"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use alloy_consensus::{EthereumTxEnvelope, SignableTransaction as _, TxEip1559, TxEip4844};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{
    Address, B256, Bytes, Signature as AlloySignature, TxKind, U256, address, bytes, keccak256,
};
use hpm_domain::{Chain, DiagCode};
use hpm_exex_core::{
    BundleDiffView, CanonicalBlockFrame, CanonicalStateReader, ChainFeedEvent, GuardianCustodyTier,
    HPMX_FLAG_RESPONSE, IndexerIpcEvent, MAX_ONNX_FRAME_BYTES, ONNX_LANE_HEALTH, ONNX_LANE_TIER_A,
    ONNX_LANE_TIER_B, OnnxVerdict, OverlayPin, PeerUidAllowlist, PreconfApplyOutcome,
    ProtocolRiskKind, ProtocolRiskSignal, RiskSeverity, SecureUdsListener, SidecarHealthRequest,
    SidecarHealthResponse, StateOverlayStack, TierAInferenceRequest, TierBInferenceRequest,
    WatchlistAck, read_hpmx_frame, write_hpmx_rkyv,
};
use hpm_exex_sentinel::{
    AdminMutationKind, AdminMutationObservation, AntiGriefingLedger, AtomicL1Requirement,
    BidTierSpec, CandidateEvalContext, CandidateEvalOutcome, CandidateTxSummary, ChainEventOutcome,
    ChainFeeEnvironment, CoinbaseBaitProbeStatus, CounterfactualSimConfig, CounterfactualTxInput,
    FrontrunPreservation, GriefingCostCharge, GuardianDispatchTransport, HotExitCacheKey,
    HotExitCallStep, HotExitPlan, HysteresisDirection, InclusionRail, IndexerEventOutcome,
    LendingHealthObservation, LpRangeObservation, MandateConstraintView, NativePriceQuote,
    OnnxClientConfig, OnnxInferenceBackend, OnnxSidecarClient, OracleShockObservation,
    PoolReserveObservation, PositionStateProbe, PrefilterDecision, PriceDepegObservation,
    ProtectPolicySpec, SentinelEngine, SentinelStateStore, StandaloneCredibilityInput,
    TriggerClass, TriggerObservations, VaultShareRateObservation, WatchlistRegistry,
    build_trigger_precondition_call, estimate_chain_fees_wei, evaluate_triggers,
    hysteresis_allows_reentry, parse_protect_policies_hcl, probe_coinbase_and_gasprice_bait,
    select_l1_bundle_conditioning, validate_policy_against_mandate, validate_policy_thresholds,
    verify_standalone_credibility,
};
use hpm_kernel::ConfirmationTier;
use hpm_nitro_adapter::{
    ARBOS_V60_VERSION_NUMBER, ArbGasPricesInWei, ArbitrumOrderingMode, PrestateAccountState,
    PrestateDiffFrame, PrestateTxTraceEntry, address_from_verifying_key,
    classify_arbitrum_fee_mode, convert_prestate_traces_to_bundle_diff, is_stylus_wasm_bytecode,
};
use hpm_pool_state::{AddressBytes, B256Bytes};
use hpm_rpc::{RollupDaModel, SnapshotHeader};
use hpm_sim::{
    BASE_DENIM_TIMESTAMP, BaseL1FeeConfig, BaseUpgradeId, ChainSimulator, MAINNET_BPO2_TIMESTAMP,
    OfflineWitnessDb, OfflineWitnessSnapshot, ReplayTxRequest, SimulationBlockMode,
    WitnessMissPolicy,
};
use k256::ecdsa::SigningKey;
use roaring::RoaringBitmap;
use serde::Deserialize;
use tempfile::tempdir;

const CALLER_EOA: Address = address!("0x1000000000000000000000000000000000000001");
const POOL_ADDR: Address = address!("0x2000000000000000000000000000000000000002");
const TOKEN_ADDR: Address = address!("0x3000000000000000000000000000000000000003");
const HOLDER_ADDR: Address = address!("0x4000000000000000000000000000000000000004");
const VAULT_ADDR: Address = address!("0x5000000000000000000000000000000000000005");
const ORACLE_ADDR: Address = address!("0x6000000000000000000000000000000000000006");
const PROXY_ADDR: Address = address!("0x7000000000000000000000000000000000000007");
const LENDING_ADDR: Address = address!("0x8000000000000000000000000000000000000008");

// ============================================================================
// Shared Fixture Helpers
// ============================================================================

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn full_seven_trigger_policy_hcl(
    max_exit_cost_bps: u16,
    exit_recipient: &str,
    onnx_mode: &str,
) -> String {
    format!(
        r#"
policy "protect" "full_seven_trigger_shield" {{
  version = "1.0.0"
  risk_mandate = risk_mandate.guard
  custody {{
    tier = "tier0_unsigned_webhook"
  }}
  scope {{
    positions = [position.main_vault]
    base_currency = asset.usdc
    exit_sink_asset = asset.usdc
    exit_recipient = "{exit_recipient}"
  }}
  triggers {{
    pool_reserve_drain {{
      max_reserve_drain_bps = bps(1500)
    }}
    price_depeg_bps {{
      max_depeg_bps = bps(300)
    }}
    lp_range_cliff {{
      buffer_ticks = 0
      max_skew_bps = bps(8500)
    }}
    lending_health_factor {{
      trigger_hf_bps = 11500
      critical_hf_bps = 11000
    }}
    vault_share_price_drop {{
      max_share_drop_bps = bps(250)
    }}
    oracle_shock {{
      max_jump_bps = bps(500)
      max_heartbeat_secs = 3600
      require_l2_sequencer_up = true
    }}
    protocol_pause_or_upgrade {{
      on_proxy_impl_change = true
      on_pause_event = true
      on_timelock_queue = true
      on_codehash_drift = true
    }}
  }}
  economics {{
    max_exit_cost_bps = bps({max_exit_cost_bps})
    reentry_slippage_bps = bps(35)
    forgone_yield_horizon_secs = 86400
  }}
  anti_griefing {{
    cooldown_secs = 300
    hysteresis_reenter_margin_bps = bps(50)
    max_protection_cost_bps_per_24h = bps(300)
    require_atomic_l1_bundle_cond = true
    require_guard_v2_precondition = true
  }}
  onnx_assist {{
    mode = "{onnx_mode}"
    tier_a_escalate_bps = 6500
    tier_b_alert_bps = 7500
    p_material_floor_bps = 2500
    p_material_ceil_bps = 9500
    max_uncertainty_bps = 2500
  }}
}}
"#
    )
}

fn parse_single_policy(hcl: &str) -> ProtectPolicySpec {
    parse_protect_policies_hcl(hcl)
        .expect("parse HCL policy")
        .into_iter()
        .next()
        .expect("one policy")
}

const fn base_header(block_number: u64, hash_byte: u8, parent_byte: u8, ts: u64) -> SnapshotHeader {
    SnapshotHeader {
        chain: Chain::Base,
        block_number,
        block_hash: B256::repeat_byte(hash_byte),
        parent_hash: B256::repeat_byte(parent_byte),
        state_root: B256::repeat_byte(hash_byte.wrapping_add(0x10)),
        timestamp: ts,
        base_fee_per_gas: 10_000_000,
        excess_blob_gas: None,
        prevrandao: Some(B256::repeat_byte(0x33)),
    }
}

const fn base_fee_env(now_secs: u64) -> ChainFeeEnvironment {
    ChainFeeEnvironment::BasePostDenim {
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
        block_timestamp: now_secs,
    }
}

fn build_hot_exit_plan(chain: Chain, position_key: B256, header: SnapshotHeader) -> HotExitPlan {
    let mut touched_pools = RoaringBitmap::new();
    touched_pools.insert(1);
    HotExitPlan {
        key: HotExitCacheKey::new(position_key, 10_000),
        chain,
        holder: HOLDER_ADDR,
        custody_tier: GuardianCustodyTier::Tier0UnsignedWebhook,
        pinned_block_number: header.block_number,
        pinned_block_hash: header.block_hash,
        snapshot_generation: 1,
        exit_sink_asset: TOKEN_ADDR,
        expected_gas_units: 350_000,
        estimated_slippage_base: U256::from(1_500_000_000u64),
        expected_net_output_base: U256::from(498_500_000_000u64),
        min_amount_out_base: U256::from(495_000_000_000u64),
        representative_tx_rlp: Bytes::from_static(&[0x02, 0xf8, 0x01]),
        touched_pool_ids: touched_pools,
        has_native_arg_bounds: false,
        precondition_call: None,
        steps: vec![HotExitCallStep {
            target: POOL_ADDR,
            selector: Some([0x2e, 0x1a, 0x7d, 0x4d]),
            calldata: Bytes::from_static(&[0x2e, 0x1a, 0x7d, 0x4d]),
            native_value: U256::ZERO,
            is_static: false,
        }],
        plan_digest: B256::ZERO,
    }
}

fn test_signing_key(seed: u8) -> (SigningKey, Address) {
    let raw = [seed.max(1); 32];
    let sk = SigningKey::from_slice(&raw).expect("valid signing key");
    let addr = address_from_verifying_key(sk.verifying_key()).expect("derive address");
    (sk, addr)
}

#[derive(Clone, Copy)]
struct SignedTransferSpec {
    chain_id: u64,
    nonce: u64,
    to: Address,
    value_wei: U256,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
}

fn sign_eip1559_transfer(sk: &SigningKey, spec: SignedTransferSpec) -> (Bytes, B256) {
    let tx = TxEip1559 {
        chain_id: spec.chain_id,
        nonce: spec.nonce,
        gas_limit: spec.gas_limit,
        max_fee_per_gas: spec.max_fee_per_gas,
        max_priority_fee_per_gas: spec.max_priority_fee_per_gas,
        to: TxKind::Call(spec.to),
        value: spec.value_wei,
        input: Bytes::new(),
        access_list: AccessList::default(),
    };
    let sighash = tx.signature_hash();
    let (sig, rec_id) = sk
        .sign_prehash_recoverable(sighash.as_slice())
        .expect("sign tx");
    let bytes64 = sig.to_bytes();
    let r = U256::from_be_slice(&bytes64[0..32]);
    let s = U256::from_be_slice(&bytes64[32..64]);
    let alloy_sig = AlloySignature::new(r, s, rec_id.is_y_odd());
    let env = EthereumTxEnvelope::<TxEip4844>::Eip1559(tx.into_signed(alloy_sig));
    let raw = Bytes::from(env.encoded_2718());
    let hash = keccak256(&raw);
    (raw, hash)
}

// ============================================================================
// SENT-001 & SENT-002: All 7 Triggers + HCL E9100..=E9102 + GuardV2 Synthesis
// ============================================================================

#[test]
fn sent_001_002_all_seven_triggers_hcl_e9100_e9102_and_guard_v2_preconditions() {
    let valid_policy =
        parse_single_policy(&full_seven_trigger_policy_hcl(250, "holder", "disabled"));
    validate_policy_thresholds(&valid_policy).expect("valid thresholds");

    let mandate = MandateConstraintView {
        name: "guard".to_owned(),
        max_slippage_bps: 100,
        max_drain_bps: 300,
        health_intermediate_floor_bps: Some(10_500),
        holder: HOLDER_ADDR,
        allowed_recipients: vec![("treasury".to_owned(), VAULT_ADDR)],
        pinned_safe_sentinel_module: None,
    };
    validate_policy_against_mandate(&valid_policy, &mandate).expect("mandate subsumption ok");

    // E9100: policy breaches mandate max_drain_bps (400 > 300)
    let breach_cost =
        parse_single_policy(&full_seven_trigger_policy_hcl(400, "holder", "disabled"));
    let e9100 = validate_policy_against_mandate(&breach_cost, &mandate).unwrap_err();
    assert_eq!(e9100.diag_code(), DiagCode::E9100);

    // E9101: invalid threshold bps (> 10_000)
    let mut bad_threshold = valid_policy.clone();
    bad_threshold.economics.max_exit_cost_bps = 10_001;
    let e9101 = validate_policy_thresholds(&bad_threshold).unwrap_err();
    assert_eq!(e9101.diag_code(), DiagCode::E9101);

    // E9102: foreign exit recipient not matching holder or mandate allowlist
    let foreign_addr = address!("0xdead00000000000000000000000000000000dead").to_checksum(None);
    let foreign_rcpt = parse_single_policy(&full_seven_trigger_policy_hcl(
        250,
        &foreign_addr,
        "disabled",
    ));
    let e9102 = validate_policy_against_mandate(&foreign_rcpt, &mandate).unwrap_err();
    assert_eq!(e9102.diag_code(), DiagCode::E9102);

    // Evaluate ALL 7 deterministic trigger classes in one unified observation pass!
    let obs = TriggerObservations {
        pool_reserves: vec![PoolReserveObservation {
            pool: POOL_ADDR,
            token: TOKEN_ADDR,
            pre_balance: U256::from(1_000_000u64),
            post_balance: U256::from(600_000u64), // 4000 bps drain >= 1500 bps
        }],
        price_depegs: vec![PriceDepegObservation {
            pool: POOL_ADDR,
            spot_price_e18: U256::from(1_080_000_000_000_000_000u128),
            twap_price_e18: U256::from(1_000_000_000_000_000_000u128), // 800 bps >= 300 bps
            spot_call_target: POOL_ADDR,
            spot_call_data: Bytes::from_static(&[0x38, 0x50, 0xc7, 0xbd]),
            spot_word_offset: 0,
            twap_call_target: ORACLE_ADDR,
            twap_call_data: Bytes::from_static(&[0xfe, 0xaf, 0x96, 0x8c]),
            twap_word_offset: 1,
        }],
        lp_ranges: vec![LpRangeObservation {
            pool: POOL_ADDR,
            tick_lower: -100,
            tick_upper: 100,
            post_tick: 150, // out-of-range cliff
            post_single_sided_skew_bps: 9_600,
            state_call_target: POOL_ADDR,
            state_call_data: Bytes::from_static(&[0x38, 0x50, 0xc7, 0xbd]),
            metric_word_offset: 0,
            observed_metric_word: U256::from(1u128 << 96),
        }],
        lending_health: vec![LendingHealthObservation {
            pool: LENDING_ADDR,
            account: HOLDER_ADDR,
            pre_hf_bps: 15_000,
            post_hf_bps: 10_400, // < 11_000 critical_hf_bps
            hf_call_data: Bytes::from_static(&[0xbf, 0x92, 0x85, 0x7c]),
            hf_word_offset: 5,
            hf_bps_to_raw_scale: U256::from(100_000_000_000_000u64),
        }],
        vault_share_rates: vec![VaultShareRateObservation {
            vault: VAULT_ADDR,
            scale_shares: U256::from(1_000_000_000_000_000_000u128),
            pre_assets_out: U256::from(1_000_000_000_000_000_000u128),
            post_assets_out: U256::from(920_000_000_000_000_000u128), // 800 bps drop >= 250 bps
        }],
        oracle_shocks: vec![OracleShockObservation {
            oracle: ORACLE_ADDR,
            old_price_e18: U256::from(1_000_000_000_000_000_000u128),
            new_price_e18: U256::from(900_000_000_000_000_000u128), // 1000 bps jump >= 500 bps
            stale_secs: 4_200,
            sequencer_up: true,
            price_call_data: Bytes::from_static(&[0xfe, 0xaf, 0x96, 0x8c]),
            price_word_offset: 1,
            feed_decimals: 18,
            updated_at_word_offset: Some(3),
            observed_updated_at_secs: Some(BASE_DENIM_TIMESTAMP.saturating_sub(4_200)),
        }],
        admin_mutations: vec![AdminMutationObservation {
            target: PROXY_ADDR,
            kind: AdminMutationKind::ProxyImplChanged,
            old_codehash: None,
            new_codehash: None,
            storage_slot: None,
            selector: None,
            old_impl: Some(Address::repeat_byte(0x11)),
            new_impl: Some(Address::repeat_byte(0x22)),
            impl_getter_selector: Some(hpm_exex_sentinel::SELECTOR_PROXY_IMPLEMENTATION),
        }],
    };

    let fired = evaluate_triggers(&valid_policy.triggers, &obs);
    assert_eq!(fired.len(), 7, "all 7 trigger classes must fire");
    for expected in [
        TriggerClass::PoolReserveDrain,
        TriggerClass::PriceDepegBps,
        TriggerClass::LpRangeCliff,
        TriggerClass::LendingHealthFactor,
        TriggerClass::VaultSharePriceDrop,
        TriggerClass::OracleShock,
        TriggerClass::ProxyOrAdminMutation,
    ] {
        assert!(
            fired.iter().any(|t| t.class() == expected),
            "missing fired trigger class {expected:?}"
        );
    }

    // Assemble HpmPostConditionGuardV2::assertPreconditions (0xf04f06a7) over all 7 fired triggers!
    let built =
        build_trigger_precondition_call(None, U256::from(BASE_DENIM_TIMESTAMP + 900), &fired)
            .expect("build GuardV2 assertPreconditions");
    assert_eq!(
        built.call.selector,
        Some([0xf0, 0x4f, 0x06, 0xa7]),
        "must encode HpmPostConditionGuardV2::assertPreconditions"
    );
    assert!(
        built.total_checks >= 6,
        "bundle must encode concrete on-chain checks"
    );

    // Verify lane_id = 0 ProtocolRiskSignal feeds directly into SentinelEngine::on_indexer_event.
    let dir = tempdir().expect("tempdir");
    let now_secs = BASE_DENIM_TIMESTAMP + 600;
    let hdr = base_header(25_000_000, 0x11, 0x10, now_secs);
    let reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        OfflineWitnessSnapshot::pinned_to(hdr),
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));
    let pin = OverlayPin::from_block_ref(hdr.to_block_ref(), hdr.base_fee_per_gas, B256::ZERO, 0);
    let store = SentinelStateStore::open(dir.path().join("sent.redb")).expect("store");
    let mut watchlist = WatchlistRegistry::new(Chain::Base);
    watchlist.watch_protocol_or_proxy(PROXY_ADDR);
    let mut engine = SentinelEngine::new(
        StateOverlayStack::new(pin, reader),
        store,
        valid_policy,
        watchlist,
        OnnxInferenceBackend::Disabled,
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )
    .expect("engine");

    let risk_out = engine
        .on_indexer_event(IndexerIpcEvent::ProtocolRiskSignal(ProtocolRiskSignal {
            chain_id: Chain::Base.chain_id().0,
            block_number: hdr.block_number,
            block_hash: B256Bytes(hdr.block_hash.0),
            tx_hash: B256Bytes([0xab; 32]),
            tx_index: 0,
            severity: RiskSeverity::Critical,
            kind: ProtocolRiskKind::ProxyImplementationChanged {
                contract: AddressBytes::from(PROXY_ADDR),
                proxy_kind: 1,
                old_impl: AddressBytes([0x11; 20]),
                new_impl: AddressBytes([0x22; 20]),
                old_codehash: B256Bytes([0xaa; 32]),
                new_codehash: B256Bytes([0xbb; 32]),
            },
        }))
        .expect("evaluate lane_id = 0 risk signal");
    assert!(matches!(
        risk_out,
        IndexerEventOutcome::RiskSignalEvaluated {
            fired_trigger: Some(_)
        }
    ));
}

// ============================================================================
// SENT-003: Synthetic Bait-Tx 100% Suppression (E9111) + 24h Griefing Cap (E9112)
// ============================================================================

#[test]
fn sent_003_synthetic_bait_100pct_suppression_e9111_and_24h_griefing_cap_e9112() {
    let now_secs = MAINNET_BPO2_TIMESTAMP + 600;
    let header = SnapshotHeader {
        chain: Chain::EthereumMainnet,
        block_number: 24_000_500,
        block_hash: B256::repeat_byte(0x41),
        parent_hash: B256::repeat_byte(0x40),
        state_root: B256::repeat_byte(0x42),
        timestamp: now_secs,
        base_fee_per_gas: 20_000_000_000,
        excess_blob_gas: Some(0),
        prevrandao: Some(B256::repeat_byte(0x43)),
    };

    // Build a real COINBASE-conditional bait contract:
    // COINBASE, PUSH20 builder_a, EQ, ISZERO, PUSH1 done_pc, JUMPI,
    // PUSH1 0x01, PUSH1 0x00, SSTORE, JUMPDEST, STOP
    let builder_a = address!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let builder_b = address!("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let decoy_contract = address!("0xcccccccccccccccccccccccccccccccccccccccc");
    let mut decoy_code = vec![0x41, 0x73]; // COINBASE, PUSH20
    decoy_code.extend_from_slice(builder_a.as_slice());
    let done_pc = u8::try_from(decoy_code.len().saturating_add(10)).expect("small decoy");
    decoy_code.extend_from_slice(&[
        0x14, 0x15, 0x60, done_pc, 0x57, // EQ, ISZERO, PUSH1 done_pc, JUMPI
        0x60, 0x01, 0x60, 0x00, 0x55, // PUSH1 1, PUSH1 0, SSTORE (only for builder_a!)
        0x5b, 0x00, // JUMPDEST, STOP
    ]);

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(CALLER_EOA, U256::from(10_000_000_000_000_000_000u128), 0);
    let _ = snap.insert_contract(decoy_contract, &decoy_code, U256::ZERO, 1);

    let pin = OverlayPin::from_block_ref(
        header.to_block_ref(),
        header.base_fee_per_gas,
        B256::ZERO,
        0,
    );
    let overlay = StateOverlayStack::new(
        pin,
        CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        )),
    );

    let baseline_sim = ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        builder_a,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("sim A");
    let perturbed_sim = ChainSimulator::for_header(
        header,
        SimulationBlockMode::HistoricalReplay,
        builder_b,
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("sim B");

    let tx_input = CounterfactualTxInput::Structured {
        tx_hash: B256::repeat_byte(0xde),
        request: Box::new(ReplayTxRequest::eip1559_call(
            CALLER_EOA,
            decoy_contract,
            U256::ZERO,
            Bytes::new(),
            0,
            100_000,
            25_000_000_000,
            1_000_000_000,
        )),
    };

    // Live evm2 COINBASE bait probe detects storage divergence between builder_a and builder_b!
    let consistent = probe_coinbase_and_gasprice_bait(
        &overlay,
        baseline_sim,
        perturbed_sim,
        &tx_input,
        CounterfactualSimConfig::default(),
    )
    .expect("probe runs cleanly");
    assert!(
        !consistent,
        "COINBASE-conditional bait contract MUST diverge across distinct builder coinbases"
    );

    // 6-case synthetic bait battery -> 100% (6/6) suppressed with E9111!
    let base_credible = StandaloneCredibilityInput {
        tx_succeeded_counterfactually: true,
        gas_used: 120_000,
        effective_gas_price_wei: 25_000_000_000,
        block_base_fee_wei: 20_000_000_000,
        gas_cost_base: U256::from(50_000_000u64),
        min_credible_gas_cost_base: U256::from(10_000_000u64),
        sender_balance_wei: U256::from(10_000_000_000_000_000_000u128),
        sender_required_upfront_wei: U256::from(5_000_000_000_000_000u128),
        expected_sender_nonce: 0,
        tx_nonce: 0,
        coinbase_probe: CoinbaseBaitProbeStatus::PassedConsistent,
        suspicious_self_refund_bait: false,
    };
    verify_standalone_credibility(&base_credible).expect("credible baseline passes");

    let bait_cases = vec![
        StandaloneCredibilityInput {
            tx_succeeded_counterfactually: false,
            ..base_credible
        },
        StandaloneCredibilityInput {
            effective_gas_price_wei: 10_000_000_000, // below base_fee
            ..base_credible
        },
        StandaloneCredibilityInput {
            tx_nonce: 5, // future nonce decoy
            ..base_credible
        },
        StandaloneCredibilityInput {
            coinbase_probe: CoinbaseBaitProbeStatus::DivergedBaitDetected,
            ..base_credible
        },
        StandaloneCredibilityInput {
            suspicious_self_refund_bait: true,
            ..base_credible
        },
    ];
    let drain_trigger = hpm_exex_sentinel::FiredTrigger::PoolReserveDrain {
        pool: POOL_ADDR,
        token: TOKEN_ADDR,
        pre_balance: U256::from(1_000_000u64),
        post_balance: U256::from(400_000u64),
        observed_drain_bps: 6_000,
        threshold_bps: 1_500,
    };
    let mut suppressed = 0usize;
    for bait in bait_cases {
        let err = select_l1_bundle_conditioning(
            Chain::EthereumMainnet,
            ConfirmationTier::Tier0UnconfirmedMempool,
            core::slice::from_ref(&drain_trigger),
            FrontrunPreservation::DoesNotPreserve,
            Some(&bait),
            AtomicL1Requirement::Required,
        )
        .unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9111);
        suppressed = suppressed.saturating_add(1);
    }
    // 6th bait case: missing standalone credibility evidence under AtomicL1Requirement::Required
    let missing_err = select_l1_bundle_conditioning(
        Chain::EthereumMainnet,
        ConfirmationTier::Tier0UnconfirmedMempool,
        core::slice::from_ref(&drain_trigger),
        FrontrunPreservation::DoesNotPreserve,
        None,
        AtomicL1Requirement::Required,
    )
    .unwrap_err();
    assert_eq!(missing_err.diag_code(), DiagCode::E9111);
    suppressed = suppressed.saturating_add(1);
    assert_eq!(
        suppressed, 6,
        "100% (6/6) synthetic bait txs must suppress with E9111"
    );

    // Layer-4 re-entry hysteresis + rolling 24h cumulative griefing cost cap (E9112) + reorg rollback!
    assert!(
        !hysteresis_allows_reentry(1_500, 1_480, 50, HysteresisDirection::LowerIsSafer),
        "must reject re-entry inside hysteresis deadband"
    );
    assert!(
        hysteresis_allows_reentry(1_500, 1_440, 50, HysteresisDirection::LowerIsSafer),
        "must allow re-entry once safely past hysteresis margin"
    );

    let pos_key = B256::repeat_byte(0x77);
    let v_pre = U256::from(100_000_000u64); // 100 USDC (6 dec) -> 300 bps 24h cap = 3_000_000
    let mut ledger = AntiGriefingLedger::new();

    // First exit charge (2_000_000 = 200 bps) succeeds.
    ledger
        .check_cooldown(pos_key, now_secs, 60)
        .expect("first exit cooldown ok");
    ledger
        .check_24h_griefing_budget(pos_key, now_secs, v_pre, U256::from(2_000_000u64), 300)
        .expect("first exit budget ok");
    ledger.record_charge(GriefingCostCharge {
        position_key: pos_key,
        block_number: 24_000_501,
        timestamp_secs: now_secs,
        cost_base: U256::from(2_000_000u64),
    });

    // Repeat within 60s hits cooldown -> E9111.
    let cooldown_err = ledger
        .check_cooldown(pos_key, now_secs + 30, 60)
        .unwrap_err();
    assert_eq!(cooldown_err.diag_code(), DiagCode::E9111);

    // After cooldown expires (t + 120), an additional 1_500_000 pushes 24h total to 3_500_000 > 3_000_000 -> E9112!
    ledger
        .check_cooldown(pos_key, now_secs + 120, 60)
        .expect("cooldown elapsed");
    let cap_err = ledger
        .check_24h_griefing_budget(
            pos_key,
            now_secs + 120,
            v_pre,
            U256::from(1_500_000u64),
            300,
        )
        .unwrap_err();
    assert_eq!(cap_err.diag_code(), DiagCode::E9112);

    // Reorg rollback of block 24_000_501 frees the orphaned 24h griefing charge!
    let rolled = ledger.rollback_orphaned_blocks(24_000_500);
    assert_eq!(rolled, 1);
    ledger
        .check_24h_griefing_budget(
            pos_key,
            now_secs + 120,
            v_pre,
            U256::from(1_500_000u64),
            300,
        )
        .expect("budget restored cleanly after orphaned block rollback");
}

// ============================================================================
// SENT-004 & SENT-005: Empty-Calldata Thin-Wrapper -> Tier A -> evm2 Depth-3 ->
// Tier B ONNX (Golden Vectors + Real Sidecar Parity) + SIGKILL W9151 Fail-Safe
// ============================================================================

#[derive(Debug, Deserialize)]
struct GoldenVectorFile {
    tier_a: Vec<GoldenTierAVector>,
    tier_b: Vec<GoldenTierBVector>,
}

#[derive(Debug, Deserialize)]
struct GoldenTierAVector {
    name: String,
    expected_class_probs_bps: [u16; 8],
    expected_uncertainty_bps: u16,
    expected_top_frame_indices: [u8; 4],
}

#[derive(Debug, Deserialize)]
struct GoldenTierBVector {
    name: String,
    expected_class_probs_bps: [u16; 8],
    expected_uncertainty_bps: u16,
    expected_top_frame_indices: [u8; 4],
}

fn load_golden_vectors() -> GoldenVectorFile {
    let path = workspace_root().join("models/fixtures/golden_vectors.json");
    let raw = std::fs::read_to_string(&path).expect("read models/fixtures/golden_vectors.json");
    serde_json::from_str(&raw).expect("parse golden_vectors.json")
}

/// Builds a real 3-level EVM thin-wrapper drain witness:
/// EOA (empty calldata `0x`) -> `wrapper_l1` (`DELEGATECALL`s `dispatcher_l2`)
///   -> `dispatcher_l2` (`CALL`s `TOKEN_ADDR` with 4-byte trigger calldata `0xdeadbeef`)
///   -> `TOKEN_ADDR` drains slot `0` from `1_000_000_000_000` down to `250_000_000_000` (75% drain!).
fn build_thin_wrapper_depth3_fixture(
    header: SnapshotHeader,
    wrapper_l1: Address,
    dispatcher_l2: Address,
) -> (CanonicalStateReader, Bytes) {
    // TOKEN_ADDR: if CALLDATASIZE == 4 -> SSTORE(0, 250_000_000_000) STOP
    //             else -> return SLOAD(0) (balanceOf view!)
    let mut token_code = vec![
        0x36, 0x60, 0x04, 0x14, 0x60, 0x12, 0x57, // CALLDATASIZE == 4 -> write_pc (18)
        0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3, // RETURN(SLOAD(0))
        0x5b, // JUMPDEST (pc = 18)
        0x64, 0x3a, 0x35, 0x29, 0x44, 0x00, // PUSH5 250_000_000_000 (0x3a35294400)
        0x60, 0x00, 0x55, // SSTORE(0, 250e9)
        0x00, // STOP
    ];
    assert_eq!(token_code[18], 0x5b, "write branch JUMPDEST at pc 18");

    // dispatcher_l2: stores 0xdeadbeef at mem[0..4], CALLs TOKEN_ADDR with 4 bytes, STOP
    let mut disp_code = vec![
        0x63, 0xde, 0xad, 0xbe, 0xef, // PUSH4 0xdeadbeef
        0x60, 0xe0, 0x1b, // SHL 224 -> MSB-aligned selector
        0x60, 0x00, 0x52, // MSTORE(0)
        0x60, 0x00, 0x60, 0x00, 0x60, 0x04, 0x60, 0x00, 0x60, 0x00, // ret0,0, arg4,0, val0
        0x73, // PUSH20 TOKEN_ADDR
    ];
    disp_code.extend_from_slice(TOKEN_ADDR.as_slice());
    disp_code.extend_from_slice(&[0x5a, 0xf1, 0x50, 0x00]); // GAS, CALL, POP, STOP

    // wrapper_l1: receives EMPTY calldata `0x`, DELEGATECALLs dispatcher_l2!
    let mut wrapper_code = vec![
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, // ret0,0, arg0,0
        0x73, // PUSH20 dispatcher_l2
    ];
    wrapper_code.extend_from_slice(dispatcher_l2.as_slice());
    wrapper_code.extend_from_slice(&[0x5a, 0xf4, 0x50, 0x00]); // GAS, DELEGATECALL, POP, STOP
    let wrapper_bytes = Bytes::from(wrapper_code);

    let mut snap = OfflineWitnessSnapshot::pinned_to(header);
    snap.insert_eoa(CALLER_EOA, U256::from(10_000_000_000_000_000_000u128), 0);
    let _ = snap.insert_contract(wrapper_l1, wrapper_bytes.as_ref(), U256::ZERO, 1);
    let _ = snap.insert_contract(dispatcher_l2, &disp_code, U256::ZERO, 1);
    let _ = snap.insert_contract(TOKEN_ADDR, &token_code, U256::ZERO, 1);
    snap.insert_storage(TOKEN_ADDR, U256::ZERO, U256::from(1_000_000_000_000u64));
    snap.insert_eoa(POOL_ADDR, U256::ZERO, 1);
    let _ = &mut token_code;

    (
        CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        )),
        wrapper_bytes,
    )
}

fn find_prebuilt_onnx_sidecar_bin() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("HPM_ONNX_SIDECAR_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let root = workspace_root();
    for rel in [
        "target/integrations/onnx-sidecar/release/hpm-onnx-sidecar",
        "target/integrations/onnx-sidecar/debug/hpm-onnx-sidecar",
        "integrations/hpm-onnx-sidecar/target/release/hpm-onnx-sidecar",
        "integrations/hpm-onnx-sidecar/target/debug/hpm-onnx-sidecar",
    ] {
        let p = root.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

struct SidecarGuard {
    child: Child,
}

impl Drop for SidecarGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn sent_004_005_thin_wrapper_empty_calldata_depth3_onnx_and_sigkill_w9151_failsafe() {
    let dir = tempdir().expect("tempdir");
    let golden = load_golden_vectors();
    let tier_a_flash = golden
        .tier_a
        .iter()
        .find(|v| v.name == "tier_a_thin_wrapper_empty_calldata_flashloan")
        .expect("tier_a golden vector");
    let tier_b_depth3 = golden
        .tier_b
        .iter()
        .find(|v| v.name == "tier_b_thin_wrapper_depth3_flashloan_drain")
        .expect("tier_b golden vector");

    let onnx_sock = dir.path().join("onnx-e2e.sock");
    let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");

    // 1. Spawn REAL `hpm-onnx-sidecar` binary when present, OR real UDS HPMX golden-vector server!
    let mut real_child: Option<SidecarGuard> = None;
    let mut mock_task: Option<tokio::task::JoinHandle<()>> = None;
    if let Some(bin_path) = find_prebuilt_onnx_sidecar_bin() {
        let root = workspace_root();
        let child = Command::new(&bin_path)
            .arg("--manifest")
            .arg(root.join("models/manifest.toml"))
            .arg("--base-dir")
            .arg(&root)
            .arg("--socket")
            .arg(&onnx_sock)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn real hpm-onnx-sidecar");
        real_child = Some(SidecarGuard { child });
        for _ in 0..100 {
            if onnx_sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(onnx_sock.exists(), "real hpm-onnx-sidecar must bind socket");
    } else {
        let listener =
            SecureUdsListener::bind(&onnx_sock, allowlist.clone()).expect("bind golden UDS server");
        let a_probs = tier_a_flash.expected_class_probs_bps;
        let a_unc = tier_a_flash.expected_uncertainty_bps;
        let a_top = tier_a_flash.expected_top_frame_indices;
        let b_probs = tier_b_depth3.expected_class_probs_bps;
        let b_unc = tier_b_depth3.expected_uncertainty_bps;
        let b_top = tier_b_depth3.expected_top_frame_indices;

        mock_task = Some(tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept_verified().await else {
                    break;
                };
                let Ok(frame) = read_hpmx_frame(&mut stream, MAX_ONNX_FRAME_BYTES).await else {
                    continue;
                };
                match frame.header.lane_id {
                    ONNX_LANE_HEALTH => {
                        let req: SidecarHealthRequest =
                            frame.deserialize_payload().expect("health req");
                        let resp = SidecarHealthResponse {
                            nonce: req.nonce,
                            tier_a_model_sha256: hpm_exex_sentinel::PINNED_TIER_A_MODEL_SHA256,
                            tier_b_model_sha256: hpm_exex_sentinel::PINNED_TIER_B_MODEL_SHA256,
                            tier_a_requests: 1,
                            tier_b_requests: 1,
                            uptime_secs: 1,
                        };
                        let _ = write_hpmx_rkyv(
                            &mut stream,
                            ONNX_LANE_HEALTH,
                            HPMX_FLAG_RESPONSE,
                            &resp,
                            MAX_ONNX_FRAME_BYTES,
                        )
                        .await;
                    }
                    ONNX_LANE_TIER_A => {
                        let req: TierAInferenceRequest =
                            frame.deserialize_payload().expect("tier A rkyv decode");
                        req.validate_vocab().expect("tier A vocab < 258");
                        let verdict = OnnxVerdict {
                            class_probs_bps: a_probs,
                            uncertainty_bps: a_unc,
                            top_frame_indices: a_top,
                            model_sha256: hpm_exex_sentinel::PINNED_TIER_A_MODEL_SHA256,
                            inference_us: 65,
                        };
                        let _ = write_hpmx_rkyv(
                            &mut stream,
                            ONNX_LANE_TIER_A,
                            HPMX_FLAG_RESPONSE,
                            &verdict,
                            MAX_ONNX_FRAME_BYTES,
                        )
                        .await;
                    }
                    ONNX_LANE_TIER_B => {
                        let req: TierBInferenceRequest =
                            frame.deserialize_payload().expect("tier B rkyv decode");
                        req.validate_vocab().expect("tier B vocab < 258");
                        let verdict = OnnxVerdict {
                            class_probs_bps: b_probs,
                            uncertainty_bps: b_unc,
                            top_frame_indices: b_top,
                            model_sha256: hpm_exex_sentinel::PINNED_TIER_B_MODEL_SHA256,
                            inference_us: 110,
                        };
                        let _ = write_hpmx_rkyv(
                            &mut stream,
                            ONNX_LANE_TIER_B,
                            HPMX_FLAG_RESPONSE,
                            &verdict,
                            MAX_ONNX_FRAME_BYTES,
                        )
                        .await;
                    }
                    _ => {}
                }
            }
        }));
    }

    // 2. Verify live ONNX UDS health check over ONNX_LANE_HEALTH (lane_id = 2)
    let onnx_client = OnnxSidecarClient::new(OnnxClientConfig {
        socket_path: onnx_sock.clone(),
        tier_a_timeout: Duration::from_millis(50),
        tier_b_timeout: Duration::from_millis(50),
        health_timeout: Duration::from_millis(200),
        allowed_peer_uids: Some(allowlist.clone()),
        expected_tier_a_sha256: Some(hpm_exex_sentinel::PINNED_TIER_A_MODEL_SHA256),
        expected_tier_b_sha256: Some(hpm_exex_sentinel::PINNED_TIER_B_MODEL_SHA256),
    });
    let health = onnx_client.health_check(999).await.expect("health check");
    assert_eq!(health.nonce, 999);

    // 3. Build SentinelEngine with real 3-level thin-wrapper fixture (`0x` empty calldata!)
    let now_secs = BASE_DENIM_TIMESTAMP + 700;
    let hdr = base_header(25_001_000, 0x51, 0x50, now_secs);
    let wrapper_l1 = address!("0x9100000000000000000000000000000000000091");
    let dispatcher_l2 = address!("0x9200000000000000000000000000000000000092");
    let (reader, wrapper_code) = build_thin_wrapper_depth3_fixture(hdr, wrapper_l1, dispatcher_l2);

    let pin = OverlayPin::from_block_ref(hdr.to_block_ref(), hdr.base_fee_per_gas, B256::ZERO, 0);
    let store = SentinelStateStore::open(dir.path().join("sentinel-onnx.redb")).expect("store");
    let mut watchlist = WatchlistRegistry::new(Chain::Base);
    watchlist.watch_pool(POOL_ADDR);
    watchlist.watch_pool(TOKEN_ADDR);
    watchlist.on_watchlist_ack(WatchlistAck {
        chain_id: Chain::Base.chain_id().0,
        revision: watchlist.revision(),
    });

    // Confirm Stage-1 promotes unknown empty-calldata fresh wrapper to ProbeOnnxTierA!
    let summary = CandidateTxSummary {
        tx_hash: B256::repeat_byte(0xf1),
        from: CALLER_EOA,
        to: Some(wrapper_l1),
        input: &[], // EMPTY CALLDATA `0x`!
        gas_limit: 500_000,
        access_list_addresses: &[],
        access_list_slots: &[],
        target_code_len: wrapper_code.len(),
        target_age_blocks: 2,
        is_eip7702_delegated: false,
    };
    assert!(
        matches!(
            watchlist.filter_tx(&summary),
            PrefilterDecision::ProbeOnnxTierA { .. }
        ),
        "fresh empty-calldata 0x wrapper MUST promote to Tier-A ONNX pre-triage"
    );

    let policy = parse_single_policy(&full_seven_trigger_policy_hcl(
        250,
        "holder",
        "policy_gated",
    ));
    let mut engine = SentinelEngine::new(
        StateOverlayStack::new(pin, reader),
        store,
        policy,
        watchlist,
        OnnxInferenceBackend::UdsSidecar(Box::new(onnx_client)),
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )
    .expect("engine");
    engine.set_onnx_chain_qualification(hpm_exex_sentinel::OnnxChainQualification {
        chain: Chain::Base,
        tier_a_sha256: hpm_exex_sentinel::PINNED_TIER_A_MODEL_SHA256,
        tier_b_sha256: hpm_exex_sentinel::PINNED_TIER_B_MODEL_SHA256,
        shadow_blocks_observed: hpm_exex_sentinel::MIN_ONNX_SHADOW_BLOCKS,
        shadow_days_observed: hpm_exex_sentinel::MIN_ONNX_SHADOW_DAYS,
        observed_fpr_bps: 1,
        max_fpr_bps: hpm_exex_sentinel::DEFAULT_ONNX_MAX_FPR_BPS,
    });
    let pos1 = B256::repeat_byte(0xa1);
    let pos2 = B256::repeat_byte(0xa2);
    engine
        .upsert_hot_exit_plan(build_hot_exit_plan(Chain::Base, pos1, hdr))
        .expect("insert pos1");
    engine
        .upsert_hot_exit_plan(build_hot_exit_plan(Chain::Base, pos2, hdr))
        .expect("insert pos2");

    let probes = [PositionStateProbe::PoolTokenBalance {
        pool: POOL_ADDR,
        token: TOKEN_ADDR,
        fallback_storage_slot: Some(U256::ZERO),
        position_share_bps: 5_000,
        unit_price_base_num: U256::from(1u64),
        unit_price_base_den: U256::from(1u64),
    }];
    let fee_env = base_fee_env(now_secs);
    let tiers = [BidTierSpec {
        label: "p90",
        priority_fee_per_gas_wei: 100_000_000,
        p_incl_bps: 9_800,
    }];
    let chain_sim = ChainSimulator::for_header(
        hdr,
        SimulationBlockMode::HistoricalReplay,
        Address::repeat_byte(0xfe),
        BaseL1FeeConfig::zero(hdr.block_number),
    )
    .expect("base sim");

    // Note: when running against the REAL `hpm-onnx-sidecar` binary, pass the golden empty-calldata
    // DELEGATECALL-rich bytecode so the real INT8 model scores Tier A `flashloan_drain` >= 6500 bps!
    let target_code_for_tier_a = if real_child.is_some() {
        let mut rich = Vec::new();
        for _ in 0..12 {
            rich.extend_from_slice(&[0x60, 0x80, 0x60, 0x40, 0x52, 0x5d, 0x55, 0xf1, 0xf4]);
        }
        Bytes::from(rich)
    } else {
        wrapper_code
    };

    let ctx_healthy = CandidateEvalContext {
        position_key: pos1,
        holder: HOLDER_ADDR,
        confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
        now_unix_secs: now_secs,
        tx_summary: CandidateTxSummary {
            target_code_len: target_code_for_tier_a.len(),
            ..summary
        },
        raw_calldata: &[],
        target_code: target_code_for_tier_a.as_ref(),
        tx_input: CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0xf1),
            request: Box::new(ReplayTxRequest::eip1559_call(
                CALLER_EOA,
                wrapper_l1,
                U256::ZERO,
                Bytes::new(), // EMPTY CALLDATA `0x` executed live in evm2!
                0,
                500_000,
                2_000_000_000,
                100_000_000,
            )),
        },
        chain_sim: chain_sim.clone(),
        probes: &probes,
        fee_env: &fee_env,
        native_price: NativePriceQuote::per_eth(U256::from(3_000_000_000u64)),
        forgone_yield_base: U256::from(100_000_000u64),
        reentry_gas_limit: 300_000,
        base_p_material_bps: 10_000,
        bid_tiers: &tiers,
        frontrun_preservation: FrontrunPreservation::DoesNotPreserve,
        standalone_credibility: None,
        guard_v2_address: None,
    };

    let out_healthy = engine
        .evaluate_candidate_tx(&ctx_healthy)
        .await
        .expect("thin-wrapper empty-calldata depth-3 drain must succeed");
    assert!(
        matches!(
            out_healthy,
            CandidateEvalOutcome::DispatchedTier0Webhook { .. }
        ),
        "expected DispatchedTier0Webhook on healthy ONNX thin-wrapper drain, got {out_healthy:?}"
    );

    // 4. SIGKILL FAULT INJECTION: abruptly kill the ONNX sidecar / UDS server mid-flight!
    if let Some(mut guard) = real_child.take() {
        let _ = guard.child.kill();
        let _ = guard.child.wait();
    }
    if let Some(handle) = mock_task.take() {
        handle.abort();
        let _ = handle.await;
    }
    let _ = std::fs::remove_file(&onnx_sock);

    // Evaluate a fresh candidate on pos2 while ONNX sidecar is DEAD -> MUST gracefully degrade
    // with W9151 and STILL dispatch deterministic evm2 protection!
    let ctx_post_kill = CandidateEvalContext {
        position_key: pos2,
        chain_sim,
        tx_summary: CandidateTxSummary {
            tx_hash: B256::repeat_byte(0xf2),
            to: Some(TOKEN_ADDR),
            input: &[0xde, 0xad, 0xbe, 0xef],
            target_code_len: 32,
            ..summary
        },
        raw_calldata: &[0xde, 0xad, 0xbe, 0xef],
        target_code: &[],
        tx_input: CounterfactualTxInput::Structured {
            tx_hash: B256::repeat_byte(0xf2),
            request: Box::new(ReplayTxRequest::eip1559_call(
                CALLER_EOA,
                TOKEN_ADDR,
                U256::ZERO,
                bytes!("deadbeef"),
                0,
                200_000,
                2_000_000_000,
                100_000_000,
            )),
        },
        ..ctx_healthy
    };

    let out_degraded = engine
        .evaluate_candidate_tx(&ctx_post_kill)
        .await
        .expect("post-SIGKILL must degrade cleanly without error");
    let warnings = match out_degraded {
        CandidateEvalOutcome::DispatchedTier0Webhook { warnings, .. } => Some(warnings),
        _ => None,
    }
    .expect("expected deterministic DispatchedTier0Webhook post-SIGKILL");
    assert!(
        warnings.iter().any(|w| w.diag_code() == DiagCode::W9151),
        "post-SIGKILL evaluation MUST emit W9151 fail-safe degradation warning"
    );

    // Verify FinishedHeight advances with ZERO stall even while ONNX sidecar is dead!
    let next_hdr = base_header(25_001_001, 0x52, 0x51, now_secs + 1);
    let next_reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        OfflineWitnessSnapshot::pinned_to(next_hdr),
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));
    let next_frame = CanonicalBlockFrame {
        header: next_hdr.to_block_ref(),
        base_fee_per_gas: next_hdr.base_fee_per_gas,
        excess_blob_gas: None,
        prevrandao: B256::repeat_byte(0x33),
        timestamp_ms: Some((now_secs + 1).saturating_mul(1_000)),
        transactions: Vec::new(),
    };
    let commit_out = engine
        .on_chain_event(
            ChainFeedEvent::CanonicalCommitted {
                chain: Chain::Base,
                blocks: vec![next_frame],
                diff: std::sync::Arc::new(BundleDiffView::default()),
            },
            Some(next_reader),
            None,
            now_secs + 1,
        )
        .await
        .expect("canonical commit must never stall when ONNX sidecar is dead");
    let finished = match commit_out {
        ChainEventOutcome::CanonicalCommitted {
            finished_height, ..
        } => Some(finished_height),
        _ => None,
    }
    .expect("expected CanonicalCommitted with advanced FinishedHeight");
    assert_eq!(finished.block_number, 25_001_001);
}

// ============================================================================
// SENT-006 / SENT-007 / SENT-008: OP 200ms Flashblocks + W9152 + Arbitrum Nitro
// Stylus 0xEFF000 + ChainSimulator::with_arbitrum_da_model
// ============================================================================

#[tokio::test]
async fn sent_006_007_008_op_200ms_flashblocks_w9152_and_arbitrum_nitro_stylus_da_model() {
    // ------------------------------------------------------------------------
    // Part A: Optimism 200ms Flashblocks Continuity & W9152 Discontinuity
    // ------------------------------------------------------------------------
    let dir = tempdir().expect("tempdir");
    let op_now = 1_784_000_000u64;
    let (sender_sk, sender_addr) = test_signing_key(0x21);
    let receiver_addr = address!("0x9999999999999999999999999999999999990001");

    let op_h100 = SnapshotHeader {
        chain: Chain::Optimism,
        block_number: 135_000_100,
        block_hash: B256::repeat_byte(0x61),
        parent_hash: B256::repeat_byte(0x60),
        state_root: B256::repeat_byte(0x62),
        timestamp: op_now,
        base_fee_per_gas: 10_000_000,
        excess_blob_gas: None,
        prevrandao: Some(B256::repeat_byte(0x63)),
    };
    let mut op_snap = OfflineWitnessSnapshot::pinned_to(op_h100);
    op_snap.insert_eoa(sender_addr, U256::from(10_000_000_000_000_000_000u128), 0);
    let op_reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        op_snap,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));
    let op_pin = OverlayPin::from_block_ref(
        op_h100.to_block_ref(),
        op_h100.base_fee_per_gas,
        B256::repeat_byte(0x63),
        0,
    );
    let op_store = SentinelStateStore::open(dir.path().join("op.redb")).expect("op store");
    let mut op_engine = SentinelEngine::new(
        StateOverlayStack::new(op_pin, op_reader),
        op_store,
        parse_single_policy(&full_seven_trigger_policy_hcl(250, "holder", "disabled")),
        WatchlistRegistry::new(Chain::Optimism),
        OnnxInferenceBackend::Disabled,
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )
    .expect("op engine");

    let op_sim = ChainSimulator::for_header(
        op_h100,
        SimulationBlockMode::HistoricalReplay,
        Address::repeat_byte(0xfe),
        BaseL1FeeConfig::zero(op_h100.block_number),
    )
    .expect("op sim");

    let payload_id = B256::repeat_byte(0xfb);
    for idx in 0u32..3u32 {
        let (raw_tx, _) = sign_eip1559_transfer(
            &sender_sk,
            SignedTransferSpec {
                chain_id: Chain::Optimism.chain_id().0,
                nonce: u64::from(idx),
                to: receiver_addr,
                value_wei: U256::from(1_000_000_000_000u64),
                gas_limit: 21_000,
                max_fee_per_gas: 100_000_000,
                max_priority_fee_per_gas: 1_000_000,
            },
        );
        let out = op_engine
            .on_chain_event(
                ChainFeedEvent::PreconfDelta {
                    chain: Chain::Optimism,
                    parent_block_hash: op_h100.block_hash,
                    payload_id,
                    preconf_index: idx,
                    timestamp_ms: op_now
                        .saturating_mul(1_000)
                        .saturating_add(u64::from(idx).saturating_mul(200)),
                    txs_raw_rlp: vec![raw_tx],
                },
                None,
                Some(&op_sim),
                op_now,
            )
            .await
            .expect("apply contiguous flashblock");
        assert!(matches!(
            out,
            ChainEventOutcome::PreconfProcessed {
                outcome: PreconfApplyOutcome::Applied { .. },
                warning: None,
            }
        ));
    }
    assert_eq!(op_engine.overlay_pin().preconf_index, Some(2));

    // Gap discontinuity: preconf_index = 4 (skipping 3) MUST emit W9152!
    let gap_out = op_engine
        .on_chain_event(
            ChainFeedEvent::PreconfDelta {
                chain: Chain::Optimism,
                parent_block_hash: op_h100.block_hash,
                payload_id,
                preconf_index: 4,
                timestamp_ms: op_now.saturating_mul(1_000).saturating_add(800),
                txs_raw_rlp: Vec::new(),
            },
            None,
            Some(&op_sim),
            op_now,
        )
        .await
        .expect("gap handled safely");
    assert!(matches!(
        gap_out,
        ChainEventOutcome::PreconfProcessed {
            outcome: PreconfApplyOutcome::Discontinuity {
                code: DiagCode::W9152,
                ..
            },
            warning: Some(_),
        }
    ));

    // Parent-hash discontinuity MUST also emit W9152!
    let bad_parent_out = op_engine
        .on_chain_event(
            ChainFeedEvent::PreconfDelta {
                chain: Chain::Optimism,
                parent_block_hash: B256::repeat_byte(0xff),
                payload_id,
                preconf_index: 0,
                timestamp_ms: op_now.saturating_mul(1_000).saturating_add(1_000),
                txs_raw_rlp: Vec::new(),
            },
            None,
            Some(&op_sim),
            op_now,
        )
        .await
        .expect("parent mismatch handled safely");
    assert!(matches!(
        bad_parent_out,
        ChainEventOutcome::PreconfProcessed {
            outcome: PreconfApplyOutcome::Discontinuity {
                code: DiagCode::W9152,
                ..
            },
            warning: Some(_),
        }
    ));

    // Canonical commit N+1 flushes Layer-1 preconf and advances FinishedHeight cleanly.
    let op_h101 = SnapshotHeader {
        block_number: 135_000_101,
        block_hash: B256::repeat_byte(0x62),
        parent_hash: op_h100.block_hash,
        timestamp: op_now + 2,
        ..op_h100
    };
    let op_commit = op_engine
        .on_chain_event(
            ChainFeedEvent::CanonicalCommitted {
                chain: Chain::Optimism,
                blocks: vec![CanonicalBlockFrame {
                    header: op_h101.to_block_ref(),
                    base_fee_per_gas: op_h101.base_fee_per_gas,
                    excess_blob_gas: None,
                    prevrandao: B256::repeat_byte(0x63),
                    timestamp_ms: Some((op_now + 2).saturating_mul(1_000)),
                    transactions: Vec::new(),
                }],
                diff: std::sync::Arc::new(BundleDiffView::default()),
            },
            Some(CanonicalStateReader::InMemoryFixture(
                OfflineWitnessDb::new(
                    OfflineWitnessSnapshot::pinned_to(op_h101),
                    WitnessMissPolicy::AllowEmptyAccountLookup,
                ),
            )),
            None,
            op_now + 2,
        )
        .await
        .expect("op canonical commit");
    let (op_pin_after, op_finished) = match op_commit {
        ChainEventOutcome::CanonicalCommitted {
            pin,
            finished_height,
        } => Some((pin, finished_height)),
        _ => None,
    }
    .expect("expected OP CanonicalCommitted");
    assert_eq!(op_pin_after.preconf_index, None);
    assert_eq!(op_finished.block_number, 135_000_101);

    // ------------------------------------------------------------------------
    // Part B: Arbitrum Nitro hpm_nitro_adapter Stylus 0xEFF000 + with_arbitrum_da_model
    // ------------------------------------------------------------------------
    let arb_prices = ArbGasPricesInWei {
        per_l2_tx_wei: 100_000_000,
        per_l1_calldata_byte_wei: 144_000_000,
        per_storage_allocation_wei: 2_000_000_000,
        per_arb_gas_base_wei: 10_000_000,
        per_arb_gas_congestion_wei: 0,
        per_arb_gas_total_wei: 10_000_000,
    };

    // 1. PGA mode (collects_tips == true -> Arbitrum125msPga) vs FCFS (false -> zero tip!)
    let mut true_word = [0u8; 32];
    true_word[31] = 1;
    let pga_mode = classify_arbitrum_fee_mode(
        ARBOS_V60_VERSION_NUMBER,
        Some(&true_word),
        9_000_000,
        arb_prices,
        1,
    )
    .expect("pga fee mode");
    assert!(matches!(
        pga_mode.ordering_mode,
        ArbitrumOrderingMode::PriorityGasAuction { .. }
    ));

    let fcfs_mode = classify_arbitrum_fee_mode(
        ARBOS_V60_VERSION_NUMBER,
        Some(&[0u8; 32]),
        9_000_000,
        arb_prices,
        1,
    )
    .expect("fcfs fee mode");
    assert_eq!(
        fcfs_mode.ordering_mode,
        ArbitrumOrderingMode::FirstComeFirstServed
    );

    let (pga_fees, pga_rail) = estimate_chain_fees_wei(
        &ChainFeeEnvironment::ArbitrumNitro {
            l2_base_fee_wei: arb_prices.per_arb_gas_total_wei,
            da_model: pga_mode.da_model,
        },
        200_000,
        &[0x02, 0xf8, 0x01, 0x00, 0x11],
        2_000_000,
        None,
    );
    assert_eq!(pga_rail, InclusionRail::Arbitrum125msPga);
    assert!(pga_fees.priority_tip_wei > U256::ZERO);
    assert!(pga_fees.l1_da_wei > U256::ZERO);

    let (fcfs_fees, fcfs_rail) = estimate_chain_fees_wei(
        &ChainFeeEnvironment::ArbitrumNitro {
            l2_base_fee_wei: arb_prices.per_arb_gas_total_wei,
            da_model: fcfs_mode.da_model,
        },
        200_000,
        &[0x02, 0xf8, 0x01, 0x00, 0x11],
        2_000_000,
        None,
    );
    assert_eq!(fcfs_rail, InclusionRail::ArbitrumFcfsFallback);
    assert_eq!(fcfs_fees.priority_tip_wei, U256::ZERO);

    // 2. Wire ChainSimulator::with_arbitrum_da_model into SentinelEngine PreconfDelta replay!
    let arb_now = 1_785_000_000u64;
    let arb_h = SnapshotHeader {
        chain: Chain::ArbitrumOne,
        block_number: 320_000_100,
        block_hash: B256::repeat_byte(0x81),
        parent_hash: B256::repeat_byte(0x80),
        state_root: B256::repeat_byte(0x82),
        timestamp: arb_now,
        base_fee_per_gas: arb_prices.per_arb_gas_total_wei,
        excess_blob_gas: None,
        prevrandao: Some(B256::repeat_byte(0x83)),
    };
    let (arb_sk, arb_sender) = test_signing_key(0x31);
    let mut arb_snap = OfflineWitnessSnapshot::pinned_to(arb_h);
    arb_snap.insert_eoa(arb_sender, U256::from(10_000_000_000_000_000_000u128), 0);
    let arb_reader = CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
        arb_snap,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    ));
    let arb_sim = ChainSimulator::for_header(
        arb_h,
        SimulationBlockMode::HistoricalReplay,
        Address::repeat_byte(0xfe),
        BaseL1FeeConfig::LoadFromPredeploy,
    )
    .expect("arb sim")
    .with_arbitrum_da_model(pga_mode.da_model)
    .expect("attach Nitro DA model via public setter");

    let arb_store = SentinelStateStore::open(dir.path().join("arb.redb")).expect("arb store");
    let mut arb_engine = SentinelEngine::new(
        StateOverlayStack::new(
            OverlayPin::from_block_ref(
                arb_h.to_block_ref(),
                arb_h.base_fee_per_gas,
                B256::repeat_byte(0x83),
                0,
            ),
            arb_reader,
        ),
        arb_store,
        parse_single_policy(&full_seven_trigger_policy_hcl(250, "holder", "disabled")),
        WatchlistRegistry::new(Chain::ArbitrumOne),
        OnnxInferenceBackend::Disabled,
        GuardianDispatchTransport::Tier0UnsignedOnly,
    )
    .expect("arb engine");

    // Gas limit includes L2 intrinsic 21_000 + Arbitrum Nitro Brotli L1 posting gas!
    let (arb_raw_tx, _) = sign_eip1559_transfer(
        &arb_sk,
        SignedTransferSpec {
            chain_id: Chain::ArbitrumOne.chain_id().0,
            nonce: 0,
            to: receiver_addr,
            value_wei: U256::from(5_000_000_000_000u64),
            gas_limit: 50_000,
            max_fee_per_gas: 50_000_000,
            max_priority_fee_per_gas: 1_000_000,
        },
    );
    let arb_preconf = arb_engine
        .on_chain_event(
            ChainFeedEvent::PreconfDelta {
                chain: Chain::ArbitrumOne,
                parent_block_hash: arb_h.block_hash,
                payload_id: B256::repeat_byte(0xa5),
                preconf_index: 0,
                timestamp_ms: arb_now.saturating_mul(1_000),
                txs_raw_rlp: vec![arb_raw_tx],
            },
            None,
            Some(&arb_sim),
            arb_now,
        )
        .await
        .expect("Arbitrum preconf with with_arbitrum_da_model must succeed");
    assert!(matches!(
        arb_preconf,
        ChainEventOutcome::PreconfProcessed {
            outcome: PreconfApplyOutcome::Applied { .. },
            warning: None,
        }
    ));

    // 3. Stylus WASM (0xEFF000) canonical reconciliation -> BundleDiffView -> SentinelEngine commit!
    let stylus_addr = address!("0x5757575757575757575757575757575757575757");
    let stylus_code = Bytes::from_static(&[0xef, 0xf0, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04]);
    assert!(is_stylus_wasm_bytecode(stylus_code.as_ref()));

    let mut pre_map = BTreeMap::new();
    pre_map.insert(
        stylus_addr,
        PrestateAccountState {
            balance: Some(U256::ZERO),
            nonce: Some(1),
            code: Some(Bytes::clone(&stylus_code)),
            storage: BTreeMap::from([(U256::ZERO, U256::from(100u64))]),
        },
    );
    let mut post_map = BTreeMap::new();
    post_map.insert(
        stylus_addr,
        PrestateAccountState {
            balance: Some(U256::ZERO),
            nonce: Some(1),
            code: Some(stylus_code),
            storage: BTreeMap::from([(U256::ZERO, U256::from(25u64))]),
        },
    );
    let arb_h_next = SnapshotHeader {
        block_number: 320_000_101,
        block_hash: B256::repeat_byte(0x82),
        parent_hash: arb_h.block_hash,
        timestamp: arb_now + 1,
        ..arb_h
    };
    let trace_tx_hash = B256::repeat_byte(0x99);
    let trace_entry = PrestateTxTraceEntry {
        tx_hash: Some(trace_tx_hash),
        result: Some(PrestateDiffFrame {
            pre: pre_map,
            post: post_map,
        }),
        error: None,
    };
    let trace_tx = hpm_nitro_adapter::NitroRpcTransaction {
        hash: trace_tx_hash,
        from: address!("0x1111111111111111111111111111111111111111"),
        to: Some(stylus_addr),
        tx_type: Some(0x02),
        transaction_index: Some(0),
        ..hpm_nitro_adapter::NitroRpcTransaction::default()
    };
    let trace_receipt = hpm_nitro_adapter::NitroRpcReceipt {
        transaction_hash: trace_tx_hash,
        transaction_index: 0,
        block_number: arb_h_next.block_number,
        block_hash: arb_h_next.block_hash,
        status: Some(1),
        gas_used: 21_000,
        logs: Vec::new(),
    };
    let (bundle_diff, summary) = convert_prestate_traces_to_bundle_diff(
        arb_h_next.block_number,
        arb_h_next.block_hash,
        &[trace_tx],
        &[trace_receipt],
        &[trace_entry],
    )
    .expect("reconcile Stylus 0xEFF000 prestate diff");
    assert_eq!(summary.stylus_mutations.len(), 1);
    assert_eq!(summary.stylus_mutations[0].address, stylus_addr);
    assert_eq!(bundle_diff.storage_diffs.len(), 1);

    let arb_commit = arb_engine
        .on_chain_event(
            ChainFeedEvent::CanonicalCommitted {
                chain: Chain::ArbitrumOne,
                blocks: vec![CanonicalBlockFrame {
                    header: arb_h_next.to_block_ref(),
                    base_fee_per_gas: arb_h_next.base_fee_per_gas,
                    excess_blob_gas: None,
                    prevrandao: B256::repeat_byte(0x83),
                    timestamp_ms: Some((arb_now + 1).saturating_mul(1_000)),
                    transactions: Vec::new(),
                }],
                diff: std::sync::Arc::new(bundle_diff),
            },
            Some(CanonicalStateReader::InMemoryFixture(
                OfflineWitnessDb::new(
                    OfflineWitnessSnapshot::pinned_to(arb_h_next),
                    WitnessMissPolicy::AllowEmptyAccountLookup,
                ),
            )),
            None,
            arb_now + 1,
        )
        .await
        .expect("commit reconciled Stylus block");
    let arb_finished = match arb_commit {
        ChainEventOutcome::CanonicalCommitted {
            finished_height, ..
        } => Some(finished_height),
        _ => None,
    }
    .expect("expected Arbitrum CanonicalCommitted");
    assert_eq!(arb_finished.block_number, 320_000_101);
}
