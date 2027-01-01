//! Deterministic offline Glacier Ledger fixture dataset loader (`ADR-010` compliant).
//!
//! Uses **exclusively** synthetic placeholder addresses (`0x1111…1111`, `0x2222…2222`,
//! `0x3333…3333`, `0x4444…4444`, `0x5555…5555`, `0x9999…9999`) — **ZERO** hardcoded held-out
//! benchmark addresses! Mirrors the realistic dual-valuation portfolio structure of
//! `fixtures/ui/manifest.json` (`frozen_clock = 2026-11-28T14:30:00Z`).

use crate::format::{
    AmountFormatSpec, SignDisplay, abbreviate_hex_id, format_amount_display_i128,
    format_amount_i128, format_bps, format_grouped_u128, format_health_factor_bps,
    format_ttl_clock, redact_if_needed,
};
use crate::intel::HclIntelCache;
use crate::model::{
    BaseCurrency, BlockPinView, ChainFeedHealthView, ConnectivityState, DemoScenario,
    ExportAuthInput, FleetRowView, FleetSlice, FleetSortBy, FrictionBreakdownView, GuardCheckView,
    HazardItem, HistoryPointView, HistoryQueryStatus, HistorySlice, JointValuationView, Locale,
    MAX_GATE_PIN_AGE_SECS, OnboardingStage, OperatingMode, PanelVisibility, PolicyPauseState,
    PolicyStatusView, PrivacyMode, RailBundleView, RailEdgeView, RailMapSlice, RailNodeView,
    ReviewOrigin, ReviewSlice, Route, SagaSlice, ScoreSlice, SentinelAlertView, SentinelSeverity,
    SentinelSlice, ShellSlice, SignGateInput, SignGateState, SigningHandoffSlice,
    SimulationCertificateMeta, SimulationStatus, SliceRevisions, StatusTone, StrataNodeView,
    StrataSlice, VerdictKind, ViewModelSnapshot, WhoMustAct, derive_verdict,
    derive_verdict_for_mode, evaluate_export_authorization, evaluate_sign_gate,
};
use crate::notify::{OvernightHandledEvent, OvernightSummary, evaluate_pipeline_heartbeat};
use crate::saga::{BridgeSagaRecord, BridgeSagaState, summarize_usdc_saga_balances};
use crate::signing_journal::VerifiedUnsignedExecution;
use crate::test_hooks::TestHarnessConfig;

/// Synthetic treasury holder Safe address (strictly RFC/test placeholder; zero held-out addresses).
pub const DEMO_HOLDER_ADDRESS: &str = "0x1111111111111111111111111111111111111111";

/// Synthetic operator submitter address.
pub const DEMO_SUBMITTER_ADDRESS: &str = "0x2222222222222222222222222222222222222222";

/// Synthetic `HpmPostConditionGuardV2` contract address used in fixture mode.
pub const DEMO_GUARD_ADDRESS: &str = "0x3333333333333333333333333333333333333333";

/// Synthetic clean certificate approval digest (tail `"bc8299"`).
pub const DEMO_CLEAN_APPROVAL_DIGEST: &str =
    "0x78356e47913b30eb81d6b1325d6dad916d2f83e1d0680c8be506998602bc8299";

/// Synthetic clean certificate `ExecutionId`.
pub const DEMO_CLEAN_EXECUTION_ID: &str =
    "0x1917025a220de90f538ec12d6e58ab49b1270fdb1505926e80c3c0fe5428fddc";

/// Synthetic clean pinned block hash (`Base #54,218,400`).
pub const DEMO_BASE_BLOCK_HASH: &str =
    "0x8f4c2a91e3b7d5064c8a1f9e2b7d40536a8e1c94f2b5703d6e1a84c9b2f057e3";

/// Synthetic clean plan ID (distinct from `approval_digest` and wallet hashes).
pub const DEMO_CLEAN_PLAN_ID: &str =
    "0x60c9c623bacaa55c6a5e0056cdeddfbd423462f1cdd800d70ab83616d374f09e";

/// Synthetic calldata keccak256 digest for demo unsigned execution artifact.
pub const DEMO_CALLDATA_KECCAK: &str =
    "0x4b9e2c118f0a7d6352e1b4c8a9d0f3e217654890abcdef1234567890fedcba98";

/// Synthetic EIP-712 `safeTxHash` for demo Safe multi-sig preview (strictly synthetic).
pub const DEMO_SAFE_TX_HASH: &str =
    "0x91d4a7c2e8b5f01362749a8c3d1e5f702468ace013579bdf2468ace013579bdf";

/// Builds the canonical synthetic [`VerifiedUnsignedExecution`] bound to the demo clean cert.
#[must_use]
pub fn demo_unsigned_execution() -> VerifiedUnsignedExecution {
    VerifiedUnsignedExecution {
        execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
        approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
        plan_id: String::from(DEMO_CLEAN_PLAN_ID),
        chain_id: 8453,
        holder: String::from(DEMO_HOLDER_ADDRESS),
        submitter: String::from(DEMO_SUBMITTER_ADDRESS),
        to: String::from(DEMO_GUARD_ADDRESS),
        nonce: 84,
        value_wei: String::from("0"),
        value_display: String::from("0.0000 ETH"),
        gas_ceiling: 340_000,
        max_fee_ceiling_wei: String::from("2400000000000000"),
        calldata_keccak: String::from(DEMO_CALLDATA_KECCAK),
        method_label: String::from("executeGuardedBatch"),
        operation_label: String::from("DelegateCall"),
        safe_tx_hash: Some(String::from(DEMO_SAFE_TX_HASH)),
        eip712_domain_hash: Some(String::from(
            "0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
        )),
        eip712_message_hash: Some(String::from(
            "0xffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211",
        )),
        passkey_rp_id: Some(String::from("glacier.local")),
        unsigned_payload_json: format!(
            "{{\"type\":\"eip1559\",\"chainId\":8453,\"from\":\"{DEMO_SUBMITTER_ADDRESS}\",\"to\":\"{DEMO_GUARD_ADDRESS}\",\"nonce\":84,\"value\":\"0x0\",\"gas\":\"0x53020\",\"maxFeePerGas\":\"0x886787e8000\",\"calldataKeccak\":\"{DEMO_CALLDATA_KECCAK}\"}}"
        ),
    }
}

/// Default certificate validity window in milliseconds (`120 s` matching fixture 01).
pub const DEMO_CERT_TTL_MS: u64 = 120_000;

/// Self-contained valid HCL strategy loaded into Strategy Score in fixture demo mode.
/// Uses synthetic placeholder addresses (`ADR-010`) and compiles offline in `< 5 ms` with zero errors.
pub const SAMPLE_HCL_STRATEGY: &str = r#"# Glacier Ledger — Base Treasury Dual-Valuation Strategy (Offline Demo)
workspace "glacier_base_treasury" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x4444444444444444444444444444444444444444"
  decimals = 6
  symbol   = "USDC"
}

asset "weth_base" {
  chain    = "base"
  address  = "0x5555555555555555555555555555555555555555"
  decimals = 18
  symbol   = "WETH"
}

risk_mandate "treasury_conservative" {
  chains             = ["base"]
  protocols          = ["aerodrome_slipstream", "aave_v3", "pendle_v4"]
  max_slippage_bps   = bps(50)
  max_drain_bps      = bps(50)
  allow_raw_calldata = false
  allow_metamorphic  = false
}

position "base_usdc_reserve" {
  chain         = "base"
  layer_kind    = "underlying"
  receipt_asset = asset.usdc_base
}
"#;

/// Raw USDC transit balance totals (`6` decimals) attached to `FleetSlice` & `SagaSlice` so
/// Net Realizable never visually drops mid-bridge (`SPEC-17 §2.4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SagaTransitTotals {
    pub in_transit_usdc_raw: u128,
    pub awaiting_wave1_usdc_raw: u128,
}

impl SagaTransitTotals {
    pub(crate) fn from_sagas(sagas: &[BridgeSagaRecord]) -> Self {
        let (in_transit_usdc_raw, awaiting_wave1_usdc_raw) = summarize_usdc_saga_balances(sagas);
        Self {
            in_transit_usdc_raw,
            awaiting_wave1_usdc_raw,
        }
    }

    pub(crate) fn format_displays(self, locale: Locale, privacy: PrivacyMode) -> (String, String) {
        let spec = AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy);
        let in_transit_i128 = i128::try_from(self.in_transit_usdc_raw).unwrap_or(i128::MAX);
        let awaiting_i128 = i128::try_from(self.awaiting_wave1_usdc_raw).unwrap_or(i128::MAX);
        (
            format_amount_display_i128(in_transit_i128, spec),
            format_amount_display_i128(awaiting_i128, spec),
        )
    }
}

/// Keep the original inputs so derived equality covers every field used for projection.
pub(crate) type RawFleetRow = crate::engine::LiveFleetRowInput;

/// Raw unformatted Strata claim-graph row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RawStrataRow {
    pub id: String,
    pub parent_id: Option<String>,
    pub depth: u8,
    pub label: String,
    pub protocol: String,
    pub chain: String,
    pub layer_kind: String,
    pub share_bps: u16,
    pub is_look_through_only: bool,
    pub firn_mark_raw: i128,
    pub ice_realizable_raw: i128,
    pub exit_gap_bps: u32,
    pub earned_yield_bps: u32,
    pub incentive_bps: u32,
    pub expanded: bool,
}

/// Raw unformatted History checkpoint row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RawHistoryPoint {
    pub timestamp_unix_ms: u64,
    pub date_label: String,
    pub mark_raw: Option<i128>,
    pub realizable_raw: Option<i128>,
    pub exit_gap_bps: Option<u32>,
}

/// Raw unformatted Review Desk dual-valuation amounts (`6`-decimal USDC smallest units).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RawReviewAmounts {
    pub firn_mark_raw: i128,
    pub ice_realizable_raw: i128,
    pub joint_realizable_raw: Option<i128>,
    pub gap_raw: i128,
    pub gap_bps: u32,
    pub gas_cost_raw: i128,
    pub protocol_exit_fees_raw: i128,
    pub slippage_raw: i128,
    pub unexplained_leak_raw: i128,
    pub cert_ttl_total_ms: u64,
}

impl RawReviewAmounts {
    pub(crate) const fn clean_demo() -> Self {
        Self {
            firn_mark_raw: 42_804_010_000,
            ice_realizable_raw: 42_630_500_000,
            joint_realizable_raw: Some(42_692_150_000),
            gap_raw: 173_510_000,
            gap_bps: 41,
            gas_cost_raw: 4_820_000,
            protocol_exit_fees_raw: 34_490_000,
            slippage_raw: 134_200_000,
            unexplained_leak_raw: 0,
            cert_ttl_total_ms: DEMO_CERT_TTL_MS,
        }
    }

    pub(crate) const fn hazard_demo() -> Self {
        Self {
            firn_mark_raw: 50_000_000_000,
            ice_realizable_raw: 48_440_000_000,
            joint_realizable_raw: None,
            gap_raw: 1_560_000_000,
            gap_bps: 312,
            gas_cost_raw: 5_000_000,
            protocol_exit_fees_raw: 20_000_000,
            slippage_raw: 140_000_000,
            unexplained_leak_raw: 1_395_000_000,
            cert_ttl_total_ms: DEMO_CERT_TTL_MS,
        }
    }

    pub(crate) const fn empty() -> Self {
        Self {
            firn_mark_raw: 0,
            ice_realizable_raw: 0,
            joint_realizable_raw: None,
            gap_raw: 0,
            gap_bps: 0,
            gas_cost_raw: 0,
            protocol_exit_fees_raw: 0,
            slippage_raw: 0,
            unexplained_leak_raw: 0,
            cert_ttl_total_ms: DEMO_CERT_TTL_MS,
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "initializes all 10 coarse ViewModelSnapshot slices with deterministic empty values"
)]
pub(crate) fn build_empty_snapshot(config: &TestHarnessConfig) -> ViewModelSnapshot {
    let now = config.initial_clock_ms();
    let locale = config.locale.unwrap_or_default();
    let privacy = PrivacyMode::Visible;
    let zero = format_amount_i128(
        0,
        AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
    );
    let gate = evaluate_sign_gate(&SignGateInput {
        now_unix_ms: now,
        operating_mode: OperatingMode::OfflineUnconfigured,
        connectivity: ConnectivityState::Offline503,
        simulation_status: SimulationStatus::Idle,
        certificate: None,
        hazards: &[],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex: None,
    });
    let export_authorization = evaluate_export_authorization(&ExportAuthInput {
        gate: &gate,
        operating_mode: OperatingMode::OfflineUnconfigured,
        hazards: &[],
        caution_digest_input: "",
        has_verified_unsigned_execution: false,
        has_blocking_active_intent: false,
        journal_committed_for_qr: false,
    });

    ViewModelSnapshot {
        revision: 0,
        slice_revs: SliceRevisions::default(),
        review: ReviewSlice {
            plan_title: String::from("No active execution plan"),
            plan_id: String::new(),
            review_origin: ReviewOrigin::default(),
            verdict: derive_verdict(&gate, &[]),
            verdict_headline: gate.primary_label(),
            verdict_detail: String::from(
                "Connect local hpm serve or author a strategy in Strategy Score before signing.",
            ),
            sign_gate: gate,
            export_authorization,
            caution_digest_input: String::new(),
            has_active_ttl: false,
            source_stale: false,
            ttl_clock_display: String::from("00:00"),
            ttl_progress_bps: 0,
            firn_mark: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            ),
            ice_realizable: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            ),
            joint_realizable: None,
            joint_valuation: None,
            gap_amount: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            ),
            gap_bps: 0,
            gap_bps_display: format_bps(0, locale, SignDisplay::Standard, privacy),
            friction: FrictionBreakdownView {
                gas_cost: format_amount_i128(
                    0,
                    AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
                ),
                protocol_exit_fees: format_amount_i128(
                    0,
                    AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
                ),
                slippage: format_amount_i128(
                    0,
                    AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
                ),
                unexplained_leak: zero,
            },
            guard_checks: Vec::new(),
            hazards: Vec::new(),
            certificate: None,
            unsigned_execution: None,
            simulation_status: SimulationStatus::Idle,
            active_scenario: DemoScenario::CleanReview,
        },
        rail_map: RailMapSlice {
            layout_hash: String::from("empty"),
            async_strategy: String::from("parallel_pre_async"),
            chains: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            bundles: Vec::new(),
            selected_node_id: None,
        },
        strata: StrataSlice {
            nodes: Vec::new(),
            owned_total_mark: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            ),
            owned_total_realizable: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            ),
            look_through_total_mark: None,
            is_partial_total: false,
            excluded_look_through_count: 0,
            selected_node_id: None,
        },
        fleet: FleetSlice {
            search_query: String::new(),
            chain_filter: None,
            sort_by: FleetSortBy::RealizableDesc,
            total_count: 0,
            needs_attention_count: 0,
            total_firn_mark: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            ),
            total_ice_realizable: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            ),
            delta_24h_display: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::ExplicitPlus, privacy),
            )
            .display,
            aggregate_exit_gap_bps: 0,
            min_health_factor_bps: None,
            in_transit_usdc_display: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            )
            .display,
            awaiting_wave1_usdc_display: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            )
            .display,
            pinned_ids: Vec::new(),
            rows: Vec::new(),
        },
        history: HistorySlice {
            queried_address: String::new(),
            completed_address: None,
            query_status: HistoryQueryStatus::Idle,
            is_fixture_data: false,
            window_days: 90,
            backfill_completed: 0,
            backfill_total: 0,
            twr_bps: 0,
            twr_display: format_bps(0, locale, SignDisplay::ExplicitPlus, privacy),
            mwr_bps: 0,
            mwr_display: format_bps(0, locale, SignDisplay::ExplicitPlus, privacy),
            snapshot_pin_label: String::from("unpinned"),
            points: Vec::new(),
            selected_point_index: None,
            export_ready: false,
        },
        score: ScoreSlice {
            file_path: String::from("strategy.hcl"),
            document_version: 0,
            buffer: String::new(),
            cursor_utf16: 0,
            analysis: crate::intel::HclAnalysis::default(),
            catalog_module_count: 40,
            catalog_contract_count: 197,
        },
        sentinel: SentinelSlice {
            overall_severity: SentinelSeverity::Nominal,
            summary: String::from("Awaiting ExEx feed connection"),
            feeds: Vec::new(),
            alerts: Vec::new(),
            policies: Vec::new(),
            griefing_budget_used_bps: 0,
            griefing_budget_cap_bps: 150,
            unacknowledged_count: 0,
            unresolved_count: 0,
            last_heartbeat_unix_ms: 0,
            heartbeat_status: None,
            overnight_summary: None,
            wake_on_handled_guardian: false,
            suppressed_over_cap_count: 0,
        },
        saga: SagaSlice {
            sagas: Vec::new(),
            selected_saga_id: None,
            active_count: 0,
            awaiting_wave1_count: 0,
            in_transit_usdc_display: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            )
            .display,
            awaiting_wave1_usdc_display: format_amount_i128(
                0,
                AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
            )
            .display,
        },
        signing_handoff: SigningHandoffSlice {
            active_intent: None,
            preferred_transport: crate::model::ExternalSignerTransport::WalletConnectV2,
            active_digest_short: None,
            plan_id: None,
            approval_digest: None,
            wallet_verification: None,
            co_signer_brief: None,
            signer_chips: Vec::new(),
            ttl_clock_display: String::from("00:00"),
            tone: StatusTone::Neutral,
            status_message: String::from("No active external signing handoff."),
            status: None,
            can_retry: false,
            can_replace: false,
            can_dismiss: true,
            retry_block_reason: None,
            journal_committed: false,
            pending_recovery_count: 0,
            sheet_visibility: PanelVisibility::Closed,
            link_session: None,
            history_count: 0,
        },
        shell: ShellSlice {
            route: Route::Review,
            now_unix_ms: now,
            connectivity: ConnectivityState::Offline503,
            theme: config.theme.unwrap_or_default(),
            cvd: config.cvd.unwrap_or_default(),
            contrast: config.contrast.unwrap_or_default(),
            dynamic_type: config.dynamic_type.unwrap_or_default(),
            locale,
            privacy,
            base_currency: BaseCurrency::Usdc,
            command_palette: PanelVisibility::Closed,
            command_palette_query: String::new(),
            inspector: PanelVisibility::Closed,
            block_pin: BlockPinView {
                chain_id: 8453,
                chain_label: String::from("Base"),
                block_number: 0,
                block_display: String::from("#0"),
                block_hash_short: String::from("unpinned"),
                observed_at_unix_ms: now,
                age_secs: 0,
                tone: StatusTone::Garnet,
            },
            motion_disabled: config.is_motion_disabled(),
            motion_phase_bps: config.motion_phase_bps,
            fixture_mode: false,
            operating_mode: OperatingMode::OfflineUnconfigured,
            api_base_url: None,
            clock_anchor_server_ms: None,
            clock_anchor_monotonic_ms: None,
            active_glow_target: None,
            unread_notifications: 0,
            last_event_id: None,
            status_banner: None,
            onboarding_stage: OnboardingStage::Welcome,
        },
    }
}

pub(crate) fn demo_fleet_rows() -> Vec<RawFleetRow> {
    vec![
        RawFleetRow {
            id: String::from("pos_base_aero_cl"),
            label: String::from("Aerodrome Slipstream WETH/USDC"),
            protocol: String::from("Aerodrome"),
            chain: String::from("base"),
            firn_mark_raw: 186_420_000_000,
            ice_realizable_raw: 185_712_000_000,
            delta_24h_raw: 1_120_500_000,
            exit_gap_bps: 38,
            health_factor_bps: None,
            needs_attention: false,
            attention_reason: None,
            tone: StatusTone::Lagoon,
        },
        RawFleetRow {
            id: String::from("pos_eth_aave_v3"),
            label: String::from("Aave v3 wstETH / USDC Carry"),
            protocol: String::from("Aave v3"),
            chain: String::from("ethereum"),
            firn_mark_raw: 124_900_000_000,
            ice_realizable_raw: 124_450_000_000,
            delta_24h_raw: 420_000_000,
            exit_gap_bps: 36,
            health_factor_bps: Some(21_400),
            needs_attention: false,
            attention_reason: None,
            tone: StatusTone::Lagoon,
        },
        RawFleetRow {
            id: String::from("pos_base_pendle_pt"),
            label: String::from("Pendle v4 PT-Beefy CLM (Base)"),
            protocol: String::from("Pendle v4"),
            chain: String::from("base"),
            firn_mark_raw: 42_804_010_000,
            ice_realizable_raw: 42_630_500_000,
            delta_24h_raw: -185_250_000,
            exit_gap_bps: 41,
            health_factor_bps: None,
            needs_attention: true,
            attention_reason: Some(String::from("Base CLMM pool imbalance alert")),
            tone: StatusTone::Saffron,
        },
        RawFleetRow {
            id: String::from("pos_arb_morpho"),
            label: String::from("Morpho Blue cbBTC Vault"),
            protocol: String::from("Morpho"),
            chain: String::from("arbitrum"),
            firn_mark_raw: 52_150_000_000,
            ice_realizable_raw: 51_880_000_000,
            delta_24h_raw: 312_000_000,
            exit_gap_bps: 52,
            health_factor_bps: Some(18_200),
            needs_attention: false,
            attention_reason: None,
            tone: StatusTone::Neutral,
        },
        RawFleetRow {
            id: String::from("pos_op_velodrome"),
            label: String::from("Velodrome v2 sUSDC/USDC"),
            protocol: String::from("Velodrome"),
            chain: String::from("optimism"),
            firn_mark_raw: 24_310_000_000,
            ice_realizable_raw: 24_237_900_000,
            delta_24h_raw: -27_250_000,
            exit_gap_bps: 30,
            health_factor_bps: None,
            needs_attention: false,
            attention_reason: None,
            tone: StatusTone::Neutral,
        },
    ]
}

pub(crate) fn demo_strata_rows() -> Vec<RawStrataRow> {
    vec![
        RawStrataRow {
            id: String::from("strata_pt_root"),
            parent_id: None,
            depth: 0,
            label: String::from("PT-mooAero-WETH-USDC (Dec 2026)"),
            protocol: String::from("Pendle v4"),
            chain: String::from("base"),
            layer_kind: String::from("yield_token"),
            share_bps: 10_000,
            is_look_through_only: false,
            firn_mark_raw: 42_804_010_000,
            ice_realizable_raw: 42_630_500_000,
            exit_gap_bps: 41,
            earned_yield_bps: 820,
            incentive_bps: 0,
            expanded: true,
        },
        RawStrataRow {
            id: String::from("strata_beefy_clm"),
            parent_id: Some(String::from("strata_pt_root")),
            depth: 1,
            label: String::from("Beefy CLM Vault (SY look-through)"),
            protocol: String::from("Beefy"),
            chain: String::from("base"),
            layer_kind: String::from("vault"),
            share_bps: 10_000,
            is_look_through_only: true,
            firn_mark_raw: 42_804_010_000,
            ice_realizable_raw: 42_680_000_000,
            exit_gap_bps: 29,
            earned_yield_bps: 610,
            incentive_bps: 180,
            expanded: true,
        },
        RawStrataRow {
            id: String::from("strata_aero_lp"),
            parent_id: Some(String::from("strata_beefy_clm")),
            depth: 2,
            label: String::from("Aerodrome Slipstream NFT Position"),
            protocol: String::from("Aerodrome"),
            chain: String::from("base"),
            layer_kind: String::from("receipt"),
            share_bps: 6_200,
            is_look_through_only: true,
            firn_mark_raw: 26_538_486_200,
            ice_realizable_raw: 26_461_600_000,
            exit_gap_bps: 29,
            earned_yield_bps: 480,
            incentive_bps: 310,
            expanded: true,
        },
        RawStrataRow {
            id: String::from("strata_weth_base"),
            parent_id: Some(String::from("strata_aero_lp")),
            depth: 3,
            label: String::from("WETH9 Underlying Reserve"),
            protocol: String::from("WETH"),
            chain: String::from("base"),
            layer_kind: String::from("underlying"),
            share_bps: 3_800,
            is_look_through_only: true,
            firn_mark_raw: 16_265_523_800,
            ice_realizable_raw: 16_218_400_000,
            exit_gap_bps: 29,
            earned_yield_bps: 0,
            incentive_bps: 0,
            expanded: false,
        },
    ]
}

pub(crate) fn demo_history_points(now_unix_ms: u64) -> Vec<RawHistoryPoint> {
    let day_ms: u64 = 86_400_000;
    vec![
        RawHistoryPoint {
            timestamp_unix_ms: now_unix_ms.saturating_sub(6 * day_ms),
            date_label: String::from("2026-11-22"),
            mark_raw: Some(418_200_000_000),
            realizable_raw: Some(416_610_000_000),
            exit_gap_bps: Some(38),
        },
        RawHistoryPoint {
            timestamp_unix_ms: now_unix_ms.saturating_sub(5 * day_ms),
            date_label: String::from("2026-11-23"),
            mark_raw: Some(421_450_000_000),
            realizable_raw: Some(419_880_000_000),
            exit_gap_bps: Some(37),
        },
        // Explicit honest `Unpriced` gap break (zero fabricated interpolation!).
        RawHistoryPoint {
            timestamp_unix_ms: now_unix_ms.saturating_sub(4 * day_ms),
            date_label: String::from("2026-11-24"),
            mark_raw: None,
            realizable_raw: None,
            exit_gap_bps: None,
        },
        RawHistoryPoint {
            timestamp_unix_ms: now_unix_ms.saturating_sub(3 * day_ms),
            date_label: String::from("2026-11-25"),
            mark_raw: Some(425_100_000_000),
            realizable_raw: Some(423_440_000_000),
            exit_gap_bps: Some(39),
        },
        RawHistoryPoint {
            timestamp_unix_ms: now_unix_ms.saturating_sub(2 * day_ms),
            date_label: String::from("2026-11-26"),
            mark_raw: Some(427_900_000_000),
            realizable_raw: Some(426_360_000_000),
            exit_gap_bps: Some(36),
        },
        RawHistoryPoint {
            timestamp_unix_ms: now_unix_ms.saturating_sub(day_ms),
            date_label: String::from("2026-11-27"),
            mark_raw: Some(428_944_010_000),
            realizable_raw: Some(427_270_400_000),
            exit_gap_bps: Some(39),
        },
        RawHistoryPoint {
            timestamp_unix_ms: now_unix_ms,
            date_label: String::from("2026-11-28"),
            mark_raw: Some(430_584_010_000),
            realizable_raw: Some(428_910_400_000),
            exit_gap_bps: Some(39),
        },
    ]
}

/// Signing-context flags bundled into [`project_review_slice`] without boolean parameter lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReviewProjectionFlags {
    pub has_blocking_active_intent: bool,
    pub journal_committed_for_qr: bool,
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "internal slice projector taking borrowed fixture/state inputs without extra wrapper cloning"
)]
pub(crate) fn project_review_slice(
    scenario: DemoScenario,
    review_origin: ReviewOrigin,
    raw: &RawReviewAmounts,
    hazards: Vec<HazardItem>,
    guard_checks: Vec<GuardCheckView>,
    certificate: Option<SimulationCertificateMeta>,
    simulation_status: SimulationStatus,
    operating_mode: OperatingMode,
    connectivity: ConnectivityState,
    current_source_blake3_hex: Option<&str>,
    caution_digest_input: &str,
    flags: ReviewProjectionFlags,
    now_unix_ms: u64,
    locale: Locale,
    privacy: PrivacyMode,
) -> ReviewSlice {
    let gate = evaluate_sign_gate(&SignGateInput {
        now_unix_ms,
        operating_mode,
        connectivity,
        simulation_status,
        certificate: certificate.as_ref(),
        hazards: &hazards,
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        current_source_blake3_hex,
    });
    let unsigned_execution = certificate
        .as_ref()
        .and_then(|c| c.unsigned_execution.as_ref())
        .map(VerifiedUnsignedExecution::duplicate);
    let has_valid_exec = unsigned_execution
        .as_ref()
        .is_some_and(VerifiedUnsignedExecution::is_complete_and_valid);
    let export_authorization = evaluate_export_authorization(&ExportAuthInput {
        gate: &gate,
        operating_mode,
        hazards: &hazards,
        caution_digest_input,
        has_verified_unsigned_execution: has_valid_exec,
        has_blocking_active_intent: flags.has_blocking_active_intent,
        journal_committed_for_qr: flags.journal_committed_for_qr,
    });
    let verdict = derive_verdict_for_mode(
        &gate,
        &hazards,
        operating_mode,
        certificate.as_ref(),
        now_unix_ms,
    );
    let has_active_ttl = matches!(
        gate,
        SignGateState::Ready { .. } | SignGateState::Expired { .. }
    );
    let (ttl_clock_display, ttl_progress_bps) = compute_ttl_display(&gate, raw.cert_ttl_total_ms);
    let source_stale = matches!(
        (&certificate, current_source_blake3_hex),
        (Some(cert), Some(cur))
            if cert
                .source_blake3_hex
                .as_deref()
                .is_some_and(|bound| !bound.is_empty() && !cur.is_empty() && !bound.eq_ignore_ascii_case(cur))
    );

    let (plan_title, plan_id) = match (&review_origin, scenario) {
        (
            ReviewOrigin::SentinelExit {
                event_id,
                policy_id,
                ..
            },
            _,
        ) => (
            format!("Sentinel Emergency Exit ({policy_id} \u{00b7} {event_id})"),
            unsigned_execution.as_ref().map_or_else(
                || format!("sentinel:{event_id}"),
                |u| String::from(u.plan_id.as_str()),
            ),
        ),
        (ReviewOrigin::SagaWave1 { saga_id, .. }, _) => (
            format!("Bridge Saga Wave 1 ({saga_id})"),
            unsigned_execution.as_ref().map_or_else(
                || format!("saga:{saga_id}"),
                |u| String::from(u.plan_id.as_str()),
            ),
        ),
        (ReviewOrigin::OpStackStep { saga_id, phase, .. }, _) => (
            format!("OP Stack {} ({saga_id})", phase.label()),
            unsigned_execution.as_ref().map_or_else(
                || format!("opstack:{saga_id}"),
                |u| String::from(u.plan_id.as_str()),
            ),
        ),
        (_, DemoScenario::GarnetHazard) => (
            String::from("Base CLMM Rebalance (Unverified Spender Blocked)"),
            String::from("0x7815695f2146eeb5e5de49c66912e1c1def4796dd95f42eef1c7f781f77c34b0"),
        ),
        _ => (
            String::from("ETH Aave v3 \u{2192} Base Aerodrome CLMM + Pendle PT"),
            unsigned_execution.as_ref().map_or_else(
                || String::from(DEMO_CLEAN_PLAN_ID),
                |u| String::from(u.plan_id.as_str()),
            ),
        ),
    };

    let verdict_detail = match verdict {
        VerdictKind::Clean => String::from(
            "Local evm2 simulation sealed. HpmPostConditionGuardV2 enforced 7 codehash pins and 2 min-output bounds.",
        ),
        VerdictKind::Caution => hazards.first().map_or_else(
            || {
                String::from(
                    "Advisory caution active \u{2014} confirm 6-hex digest tail before export.",
                )
            },
            |h| String::from(h.detail.as_str()),
        ),
        VerdictKind::HazardSlab => hazards.first().map_or_else(
            || String::from("Blocking guard hazard detected by HpmPostConditionGuardV2."),
            |h| String::from(h.detail.as_str()),
        ),
        VerdictKind::Expired => String::from(
            "Server-clock-anchored simulation certificate reached 00:00. Do not sign stale calldata; run a fresh simulation.",
        ),
        VerdictKind::Stale => String::from(
            gate.recovery_hint()
                .unwrap_or("Pinned block state is stale \u{2014} refresh and re-simulate."),
        ),
        VerdictKind::PendingSimulation => {
            String::from("Replaying lowered bundle locally in evm2 at pinned block hash.")
        }
        VerdictKind::MissingCertificate => match &gate {
            SignGateState::MissingCertificate { reason, .. } => String::from(reason.as_str()),
            _ => String::from(
                gate.recovery_hint()
                    .unwrap_or("Run local evm2 simulation to certify this plan."),
            ),
        },
    };

    let spec = AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy);
    let joint_valuation = raw.joint_realizable_raw.map(|joint_raw| {
        let joint_gap_raw = raw.firn_mark_raw.saturating_sub(joint_raw).max(0);
        let joint_gap_bps = if raw.firn_mark_raw > 0 {
            let num = joint_gap_raw.unsigned_abs().saturating_mul(10_000);
            let den = raw.firn_mark_raw.unsigned_abs();
            u32::try_from(num.div_ceil(den)).unwrap_or(0)
        } else {
            0
        };
        JointValuationView {
            label: String::from("Joint exit estimate (aggregate)"),
            realizable: format_amount_i128(joint_raw, spec),
            gap_amount: format_amount_i128(joint_gap_raw, spec),
            gap_bps: joint_gap_bps,
            gap_bps_display: format_bps(
                i64::from(joint_gap_bps),
                locale,
                SignDisplay::Standard,
                privacy,
            ),
            aggregate_friction_cost: format_amount_i128(joint_gap_raw, spec),
        }
    });

    ReviewSlice {
        plan_title,
        plan_id,
        review_origin,
        verdict,
        verdict_headline: gate.primary_label(),
        verdict_detail,
        sign_gate: gate,
        export_authorization,
        caution_digest_input: String::from(caution_digest_input),
        has_active_ttl,
        source_stale,
        ttl_clock_display,
        ttl_progress_bps,
        firn_mark: format_amount_i128(raw.firn_mark_raw, spec),
        ice_realizable: format_amount_i128(raw.ice_realizable_raw, spec),
        joint_realizable: raw
            .joint_realizable_raw
            .map(|v| format_amount_i128(v, spec)),
        joint_valuation,
        gap_amount: format_amount_i128(
            raw.gap_raw,
            AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
        ),
        gap_bps: raw.gap_bps,
        gap_bps_display: format_bps(
            i64::from(raw.gap_bps),
            locale,
            SignDisplay::Standard,
            privacy,
        ),
        friction: FrictionBreakdownView {
            gas_cost: format_amount_i128(raw.gas_cost_raw, spec),
            protocol_exit_fees: format_amount_i128(raw.protocol_exit_fees_raw, spec),
            slippage: format_amount_i128(raw.slippage_raw, spec),
            unexplained_leak: format_amount_i128(raw.unexplained_leak_raw, spec),
        },
        guard_checks,
        hazards,
        certificate,
        unsigned_execution,
        simulation_status,
        active_scenario: scenario,
    }
}

pub(crate) fn compute_ttl_display(gate: &SignGateState, total_ttl_ms: u64) -> (String, u16) {
    match gate {
        SignGateState::Ready { remaining_secs, .. } => {
            let total_secs = (total_ttl_ms / 1_000).max(1);
            let clamped = (*remaining_secs).min(total_secs);
            let bps_u64 = clamped.saturating_mul(10_000) / total_secs;
            let bps = u16::try_from(bps_u64).unwrap_or(10_000);
            (format_ttl_clock(*remaining_secs), bps)
        }
        SignGateState::Expired { .. }
        | SignGateState::BlockedByHazard { .. }
        | SignGateState::StaleBlockPin { .. }
        | SignGateState::MissingCertificate { .. }
        | SignGateState::SimulationPending { .. } => (String::from("00:00"), 0),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "enumerates all 6 deterministic DemoScenario presets"
)]
pub(crate) fn scenario_payload(
    scenario: DemoScenario,
    now_unix_ms: u64,
) -> (
    RawReviewAmounts,
    Vec<HazardItem>,
    Vec<GuardCheckView>,
    Option<SimulationCertificateMeta>,
    SimulationStatus,
    ConnectivityState,
) {
    match scenario {
        DemoScenario::CleanReview => (
            RawReviewAmounts::clean_demo(),
            Vec::new(),
            vec![clean_guard_check()],
            Some(SimulationCertificateMeta {
                execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
                approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
                expires_at_unix_ms: now_unix_ms.saturating_add(DEMO_CERT_TTL_MS),
                chain_id: 8453,
                block_number: 54_218_400,
                block_hash: String::from(DEMO_BASE_BLOCK_HASH),
                block_observed_at_unix_ms: now_unix_ms.saturating_sub(4_000),
                guard_verified: true,
                source_blake3_hex: None,
                unsigned_execution: Some(demo_unsigned_execution()),
            }),
            SimulationStatus::Certified,
            ConnectivityState::Online,
        ),
        DemoScenario::GarnetHazard => (
            RawReviewAmounts::hazard_demo(),
            vec![
                HazardItem {
                    diag_code: String::from("E5010"),
                    title: String::from("Scam/Drain Loss Guard Triggered (312 bps leak)"),
                    detail: String::from(
                        "Unexplained realizable unwind drain of 312 bps exceeds 50 bps risk_mandate ceiling.",
                    ),
                    blocks_approval: true,
                },
                HazardItem {
                    diag_code: String::from("E5012"),
                    title: String::from("Unlimited ERC-20 Approval to Unpinned Spender"),
                    detail: String::from(
                        "Simulated allowance grant of uint256::MAX to synthetic spender 0x9999\u{2026}9999.",
                    ),
                    blocks_approval: true,
                },
            ],
            vec![GuardCheckView {
                guard_address: String::from(DEMO_GUARD_ADDRESS),
                label: String::from("HpmPostConditionGuardV2"),
                status: String::from("failed_revert"),
                codehash_pin_count: 3,
                min_output_check_count: 1,
                health_check_count: 0,
                tone: StatusTone::Garnet,
            }],
            None,
            SimulationStatus::Failed,
            ConnectivityState::Online,
        ),
        DemoScenario::SaffronTtlWarning => (
            RawReviewAmounts::clean_demo(),
            vec![HazardItem {
                diag_code: String::from("W5004"),
                title: String::from("Elevated route impact (41 bps)"),
                detail: String::from(
                    "Exit friction exceeds 35 bps advisory threshold — confirm 6-hex tail before exporting.",
                ),
                blocks_approval: false,
            }],
            vec![clean_guard_check()],
            Some(SimulationCertificateMeta {
                execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
                approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
                expires_at_unix_ms: now_unix_ms.saturating_add(18_000),
                chain_id: 8453,
                block_number: 54_218_400,
                block_hash: String::from(DEMO_BASE_BLOCK_HASH),
                block_observed_at_unix_ms: now_unix_ms.saturating_sub(102_000),
                guard_verified: true,
                source_blake3_hex: None,
                unsigned_execution: Some(demo_unsigned_execution()),
            }),
            SimulationStatus::Certified,
            ConnectivityState::Online,
        ),
        DemoScenario::ExpiredCertificate => (
            RawReviewAmounts::clean_demo(),
            Vec::new(),
            vec![clean_guard_check()],
            Some(SimulationCertificateMeta {
                execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
                approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
                expires_at_unix_ms: now_unix_ms,
                chain_id: 8453,
                block_number: 54_218_400,
                block_hash: String::from(DEMO_BASE_BLOCK_HASH),
                block_observed_at_unix_ms: now_unix_ms.saturating_sub(124_000),
                guard_verified: true,
                source_blake3_hex: None,
                unsigned_execution: Some(demo_unsigned_execution()),
            }),
            SimulationStatus::Certified,
            ConnectivityState::Online,
        ),
        DemoScenario::StaleBlockPin => (
            RawReviewAmounts::clean_demo(),
            Vec::new(),
            vec![clean_guard_check()],
            Some(SimulationCertificateMeta {
                execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
                approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
                expires_at_unix_ms: now_unix_ms.saturating_add(600_000),
                chain_id: 8453,
                block_number: 54_218_310,
                block_hash: String::from(DEMO_BASE_BLOCK_HASH),
                block_observed_at_unix_ms: now_unix_ms.saturating_sub(185_000),
                guard_verified: true,
                source_blake3_hex: None,
                unsigned_execution: Some(demo_unsigned_execution()),
            }),
            SimulationStatus::Certified,
            ConnectivityState::Degraded,
        ),
        DemoScenario::OfflineReadOnly => (
            RawReviewAmounts::clean_demo(),
            Vec::new(),
            vec![clean_guard_check()],
            Some(SimulationCertificateMeta {
                execution_id: String::from(DEMO_CLEAN_EXECUTION_ID),
                approval_digest: String::from(DEMO_CLEAN_APPROVAL_DIGEST),
                expires_at_unix_ms: now_unix_ms.saturating_add(DEMO_CERT_TTL_MS),
                chain_id: 8453,
                block_number: 54_218_400,
                block_hash: String::from(DEMO_BASE_BLOCK_HASH),
                block_observed_at_unix_ms: now_unix_ms.saturating_sub(4_000),
                guard_verified: true,
                source_blake3_hex: None,
                unsigned_execution: Some(demo_unsigned_execution()),
            }),
            SimulationStatus::Certified,
            ConnectivityState::Offline503,
        ),
    }
}

fn clean_guard_check() -> GuardCheckView {
    GuardCheckView {
        guard_address: String::from(DEMO_GUARD_ADDRESS),
        label: String::from("HpmPostConditionGuardV2"),
        status: String::from("enforced_verified"),
        codehash_pin_count: 7,
        min_output_check_count: 2,
        health_check_count: 1,
        tone: StatusTone::Lagoon,
    }
}

pub(crate) fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle_bytes.len())
        .any(|window| window.eq_ignore_ascii_case(needle_bytes))
}

fn matches_fleet_needle(id: &str, label: &str, protocol: &str, chain: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    contains_ascii_case_insensitive(label, needle)
        || contains_ascii_case_insensitive(protocol, needle)
        || contains_ascii_case_insensitive(chain, needle)
        || contains_ascii_case_insensitive(id, needle)
}

fn matches_fleet_filter_view(row: &FleetRowView, needle: &str, chain_filter: Option<&str>) -> bool {
    if let Some(cf) = chain_filter
        && !row.chain.eq_ignore_ascii_case(cf)
    {
        return false;
    }
    matches_fleet_needle(&row.id, &row.label, &row.protocol, &row.chain, needle)
}

#[inline]
fn cmp_fleet_row(a: &FleetRowView, b: &FleetRowView, sort_by: FleetSortBy) -> core::cmp::Ordering {
    match sort_by {
        FleetSortBy::RealizableDesc => b
            .realizable_raw
            .cmp(&a.realizable_raw)
            .then_with(|| a.id.cmp(&b.id)),
        FleetSortBy::ExitGapDesc => b
            .exit_gap_bps
            .cmp(&a.exit_gap_bps)
            .then_with(|| a.id.cmp(&b.id)),
        FleetSortBy::HealthFactorAsc => {
            let lhs = a.health_factor_bps.unwrap_or(u32::MAX);
            let rhs = b.health_factor_bps.unwrap_or(u32::MAX);
            lhs.cmp(&rhs).then_with(|| a.id.cmp(&b.id))
        }
        FleetSortBy::LabelAsc => a.label.cmp(&b.label).then_with(|| a.id.cmp(&b.id)),
    }
}

fn sort_fleet_rows(rows: &mut [FleetRowView], sort_by: FleetSortBy) {
    match sort_by {
        FleetSortBy::RealizableDesc => rows.sort_unstable_by(|a, b| {
            b.realizable_raw
                .cmp(&a.realizable_raw)
                .then_with(|| a.id.cmp(&b.id))
        }),
        FleetSortBy::ExitGapDesc => rows.sort_unstable_by(|a, b| {
            b.exit_gap_bps
                .cmp(&a.exit_gap_bps)
                .then_with(|| a.id.cmp(&b.id))
        }),
        FleetSortBy::HealthFactorAsc => rows.sort_unstable_by(|a, b| {
            let lhs = a.health_factor_bps.unwrap_or(u32::MAX);
            let rhs = b.health_factor_bps.unwrap_or(u32::MAX);
            lhs.cmp(&rhs).then_with(|| a.id.cmp(&b.id))
        }),
        FleetSortBy::LabelAsc => {
            rows.sort_unstable_by(|a, b| a.label.cmp(&b.label).then_with(|| a.id.cmp(&b.id)));
        }
    }
}

/// Repositions a single updated element at `slot_idx` inside an otherwise sorted slice
/// in `O(1)` when neighbors remain ordered, or `O(log N)` search + single `rotate` otherwise.
fn reposition_sorted_fleet_row(rows: &mut [FleetRowView], slot_idx: usize, sort_by: FleetSortBy) {
    let len = rows.len();
    if len <= 1 || slot_idx >= len {
        return;
    }
    if slot_idx > 0
        && let (Some(prev), Some(cur)) = (rows.get(slot_idx - 1), rows.get(slot_idx))
        && cmp_fleet_row(cur, prev, sort_by) == core::cmp::Ordering::Less
    {
        let target = rows.get(..slot_idx).map_or(0, |prefix| {
            prefix.partition_point(|r| cmp_fleet_row(r, cur, sort_by) == core::cmp::Ordering::Less)
        });
        if let Some(window) = rows.get_mut(target..=slot_idx) {
            window.rotate_right(1);
        }
        return;
    }
    if slot_idx + 1 < len
        && let (Some(cur), Some(next)) = (rows.get(slot_idx), rows.get(slot_idx + 1))
        && cmp_fleet_row(next, cur, sort_by) == core::cmp::Ordering::Less
    {
        let offset = rows.get(slot_idx + 1..).map_or(0, |suffix| {
            suffix.partition_point(|r| cmp_fleet_row(r, cur, sort_by) == core::cmp::Ordering::Less)
        });
        let target = slot_idx.saturating_add(offset);
        if let Some(window) = rows.get_mut(slot_idx..=target) {
            window.rotate_left(1);
        }
    }
}

fn format_fleet_row_view(
    row: &RawFleetRow,
    spec: AmountFormatSpec<'_>,
    delta_spec: AmountFormatSpec<'_>,
    locale: Locale,
    previous: Option<RawFleetRow>,
) -> FleetRowView {
    // A row at the same source position can be unrelated. Match each string
    // independently and always format amounts from the incoming row.
    fn reuse_text(current: &str, previous: String) -> String {
        if previous == current {
            previous
        } else {
            String::from(current)
        }
    }
    let (id, label, protocol, chain, reason) = previous.map_or_default(|old| {
        (
            old.id,
            old.label,
            old.protocol,
            old.chain,
            old.attention_reason,
        )
    });
    FleetRowView {
        id: reuse_text(&row.id, id),
        label: reuse_text(&row.label, label),
        protocol: reuse_text(&row.protocol, protocol),
        chain: reuse_text(&row.chain, chain),
        firn_mark: format_amount_i128(row.firn_mark_raw, spec),
        ice_realizable: format_amount_i128(row.ice_realizable_raw, spec),
        realizable_raw: row.ice_realizable_raw,
        delta_24h_display: format_amount_display_i128(row.delta_24h_raw, delta_spec),
        exit_gap_bps: row.exit_gap_bps,
        health_factor_bps: row.health_factor_bps,
        health_factor_display: row.health_factor_bps.map_or_else(
            || String::from("\u{2014}"),
            |hf| format_health_factor_bps(hf, locale),
        ),
        needs_attention: row.needs_attention,
        attention_reason: row
            .attention_reason
            .as_deref()
            .map(|value| reuse_text(value, reason.unwrap_or_default())),
        tone: row.tone,
    }
}

fn restore_matching_hidden_rows(
    fleet_rows: &mut Vec<FleetRowView>,
    hidden_rows: &mut Vec<FleetRowView>,
    scan_start: usize,
    mut scan_end: usize,
    needle_str: &str,
    next_chain: Option<&str>,
) -> usize {
    let mut restored_count = 0usize;
    let mut j = scan_end;
    while j > scan_start {
        j = j.saturating_sub(1);
        let restore = hidden_rows
            .get(j)
            .is_some_and(|row| matches_fleet_filter_view(row, needle_str, next_chain));
        if restore {
            let last = scan_end.saturating_sub(1);
            if j != last {
                hidden_rows.swap(j, last);
            }
            let moved = if last.saturating_add(1) == hidden_rows.len() {
                hidden_rows.pop()
            } else {
                Some(hidden_rows.swap_remove(last))
            };
            if let Some(row) = moved {
                fleet_rows.push(row);
                restored_count = restored_count.saturating_add(1);
            }
            scan_end = last;
        }
    }
    restored_count
}

/// Filters and sorts pre-formatted [`FleetRowView`] rows in place by partitioning between
/// `fleet.rows` (visible) and `hidden_rows` (filtered out), preserving sorted order across
/// order-preserving compactions so narrowing skips redundant `O(M log M)` re-sorting.
pub(crate) fn apply_fleet_filter_in_place(
    fleet: &mut FleetSlice,
    hidden_rows: &mut Vec<FleetRowView>,
    hidden_prefix: &mut Option<(usize, usize)>,
    filter_only: &mut bool,
    search_query: String,
    chain_filter: Option<String>,
    sort_by: FleetSortBy,
) {
    let needle_str = search_query.trim();
    let previous = fleet.search_query.trim();
    let prev_chain = fleet.chain_filter.as_deref();
    let next_chain = chain_filter.as_deref();
    let chain_eq_ci = match (prev_chain, next_chain) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    let needle_changed = !needle_str.eq_ignore_ascii_case(previous);
    let filter_changed = !chain_eq_ci || needle_changed;
    let sort_changed = fleet.sort_by != sort_by;
    let mut rows_mutated = false;
    let mut restored_count = 0usize;

    if filter_changed {
        let unfiltered = needle_str.is_empty() && next_chain.is_none();
        if unfiltered {
            *hidden_prefix = None;
            // Clearing all filters unconditionally keeps every visible row and restores every
            // hidden row in a single bulk move.
            if !hidden_rows.is_empty() {
                restored_count = hidden_rows.len();
                fleet.rows.append(hidden_rows);
                rows_mutated = true;
            }
        } else {
            // A match for a longer needle also matched its prefix in the same field.
            // Any row hidden under `(prev_chain, previous)` cannot match if the chain filter stayed
            // equivalent or narrowed from `None` -> `Some(_)` AND `needle` still contains `previous`.
            let extends_query = chain_eq_ci
                && needle_str
                    .get(..previous.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(previous));
            let chain_narrowed_or_same = prev_chain.is_none() || chain_eq_ci;
            let strictly_narrowing = extends_query
                || (chain_narrowed_or_same
                    && contains_ascii_case_insensitive(needle_str, previous));
            let mut scan_start = 0;
            let mut scan_end = hidden_rows.len();
            if strictly_narrowing {
                if extends_query {
                    // Only new misses are appended. On a correction that retains this
                    // prefix, earlier misses can still be skipped without changing swap order.
                    *hidden_prefix = Some((previous.len(), scan_end));
                } else {
                    *hidden_prefix = None;
                }
                scan_end = 0;
            } else if let Some((bytes, count)) = hidden_prefix.take()
                && chain_eq_ci
                && previous
                    .get(..bytes)
                    .zip(needle_str.get(..bytes))
                    .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            {
                scan_start = count;
            }

            // Compact `fleet.rows` in-place via `Vec::extract_if` (single shift move per kept row,
            // zero extra allocation), preserving exact existing sorted order.
            // Skip checking unchanged chain filter or unchanged 4-field search needle on visible rows.
            let before_vis_len = fleet.rows.len();
            hidden_rows.extend(fleet.rows.extract_if(.., |row| {
                if !chain_eq_ci && !next_chain.is_none_or(|cf| row.chain.eq_ignore_ascii_case(cf)) {
                    return true;
                }
                needle_changed
                    && !matches_fleet_needle(
                        &row.id,
                        &row.label,
                        &row.protocol,
                        &row.chain,
                        needle_str,
                    )
            }));
            restored_count = restore_matching_hidden_rows(
                &mut fleet.rows,
                hidden_rows,
                scan_start,
                scan_end,
                needle_str,
                next_chain,
            );
            rows_mutated = fleet.rows.len() < before_vis_len || restored_count > 0;
        }
    }

    if sort_changed {
        sort_fleet_rows(&mut fleet.rows, sort_by);
    } else if rows_mutated {
        if restored_count == 1 {
            let last_idx = fleet.rows.len().saturating_sub(1);
            reposition_sorted_fleet_row(&mut fleet.rows, last_idx, sort_by);
        } else if restored_count > 1 {
            sort_fleet_rows(&mut fleet.rows, sort_by);
        }
    } else {
        // Equal-sized results can exchange rows. Only this branch guarantees
        // the visible vector was untouched, including the order of sort ties.
        *filter_only = true;
    }

    fleet.search_query = search_query;
    fleet.chain_filter = chain_filter;
    fleet.sort_by = sort_by;
}

pub(crate) enum FleetProjection {
    Reuse(Vec<FleetRowView>, Vec<FleetRowView>),
    Rebuild(Vec<RawFleetRow>),
}

/// Updates an existing [`FleetRowView`] in place from `after`, reusing unchanged text and
/// formatted numeric strings when `before`, `locale`, and `privacy` match.
fn update_fleet_row_view_in_place(
    slot: &mut FleetRowView,
    before: &RawFleetRow,
    after: &RawFleetRow,
    locale: Locale,
    privacy: PrivacyMode,
) {
    let spec = AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy);
    let delta_spec = AmountFormatSpec::usdc(locale, SignDisplay::ExplicitPlus, privacy);
    let same_locale = slot.firn_mark.locale == locale;
    let same_format = same_locale && slot.firn_mark.privacy == privacy;

    if slot.id != after.id {
        slot.id = String::from(after.id.as_str());
    }
    if slot.label != after.label {
        slot.label = String::from(after.label.as_str());
    }
    if slot.protocol != after.protocol {
        slot.protocol = String::from(after.protocol.as_str());
    }
    if slot.chain != after.chain {
        slot.chain = String::from(after.chain.as_str());
    }
    if !same_format || before.firn_mark_raw != after.firn_mark_raw {
        slot.firn_mark = format_amount_i128(after.firn_mark_raw, spec);
    }
    if !same_format || before.ice_realizable_raw != after.ice_realizable_raw {
        slot.ice_realizable = format_amount_i128(after.ice_realizable_raw, spec);
    }
    slot.realizable_raw = after.ice_realizable_raw;
    if !same_format || before.delta_24h_raw != after.delta_24h_raw {
        slot.delta_24h_display = format_amount_display_i128(after.delta_24h_raw, delta_spec);
    }
    slot.exit_gap_bps = after.exit_gap_bps;
    if !same_locale || before.health_factor_bps != after.health_factor_bps {
        slot.health_factor_bps = after.health_factor_bps;
        slot.health_factor_display = after.health_factor_bps.map_or_else(
            || String::from("\u{2014}"),
            |hf| format_health_factor_bps(hf, locale),
        );
    }
    slot.needs_attention = after.needs_attention;
    if slot.attention_reason != after.attention_reason {
        slot.attention_reason = after.attention_reason.as_deref().map(String::from);
    }
    slot.tone = after.tone;
}

/// Reuse the formatted partitions only when one replacement has an unambiguous slot.
pub(crate) fn replace_fleet_row(
    fleet: &mut FleetSlice,
    hidden: &mut Vec<FleetRowView>,
    before: &RawFleetRow,
    after: &RawFleetRow,
    locale: Locale,
    privacy: PrivacyMode,
) -> Option<FleetProjection> {
    let needle = fleet.search_query.trim();
    let chain_filter = fleet.chain_filter.as_deref();
    let visible = |row: &RawFleetRow| {
        if let Some(cf) = chain_filter
            && !row.chain.eq_ignore_ascii_case(cf)
        {
            return false;
        }
        matches_fleet_needle(&row.id, &row.label, &row.protocol, &row.chain, needle)
    };
    let was_visible = visible(before);
    if before.id != after.id || was_visible != visible(after) {
        return None;
    }
    let sort_by = fleet.sort_by;
    let rows = if was_visible {
        &mut fleet.rows
    } else {
        &mut *hidden
    };
    // Every sort ends with the ID. Tied rows must therefore be adjacent with
    // the same ID. Rebuild if a fresh unstable sort could permute any tie, or
    // if the changed ID does not identify a unique slot in this partition.
    let mut previous_id = None;
    let mut slot_idx = None;
    for (index, row) in rows.iter().enumerate() {
        if was_visible && previous_id == Some(&row.id) {
            return None;
        }
        previous_id = Some(&row.id);
        if row.id == before.id && slot_idx.replace(index).is_some() {
            return None;
        }
    }
    let slot_idx = slot_idx?;
    let slot = rows.get_mut(slot_idx)?;
    update_fleet_row_view_in_place(slot, before, after, locale, privacy);
    if was_visible {
        let sort_key_changed = match sort_by {
            FleetSortBy::RealizableDesc => before.ice_realizable_raw != after.ice_realizable_raw,
            FleetSortBy::ExitGapDesc => before.exit_gap_bps != after.exit_gap_bps,
            FleetSortBy::HealthFactorAsc => before.health_factor_bps != after.health_factor_bps,
            FleetSortBy::LabelAsc => before.label != after.label,
        };
        if sort_key_changed {
            reposition_sorted_fleet_row(rows, slot_idx, sort_by);
        }
    }
    Some(FleetProjection::Reuse(
        std::mem::take(&mut fleet.rows),
        std::mem::take(hidden),
    ))
}

/// Find the first match in the order used by `sort_fleet_rows`. A second match
/// makes the old slot ambiguous, even if the update would break the tie.
fn unique_fleet_slot(
    rows: &[FleetRowView],
    before: &RawFleetRow,
    sort_by: FleetSortBy,
) -> Option<usize> {
    let compare = |row: &FleetRowView| {
        match sort_by {
            FleetSortBy::RealizableDesc => before.ice_realizable_raw.cmp(&row.realizable_raw),
            FleetSortBy::ExitGapDesc => before.exit_gap_bps.cmp(&row.exit_gap_bps),
            FleetSortBy::HealthFactorAsc => row
                .health_factor_bps
                .unwrap_or(u32::MAX)
                .cmp(&before.health_factor_bps.unwrap_or(u32::MAX)),
            FleetSortBy::LabelAsc => row.label.cmp(&before.label),
        }
        .then_with(|| row.id.cmp(&before.id))
    };
    let index = rows.partition_point(|row| compare(row).is_lt());
    let (candidate, rest) = rows.get(index..)?.split_first()?;
    let unique = compare(candidate).is_eq() && rest.first().is_none_or(|r| !compare(r).is_eq());
    unique.then_some(index)
}

/// Consume the old unfiltered projection. On any ambiguity the caller rebuilds
/// from the incoming raw rows, so no partially updated view can escape.
pub(crate) fn replace_sparse_fleet_rows<'a>(
    mut rows: Vec<FleetRowView>,
    sort_by: FleetSortBy,
    changes: impl Iterator<Item = (&'a RawFleetRow, &'a RawFleetRow)>,
    locale: Locale,
    privacy: PrivacyMode,
) -> Option<FleetProjection> {
    // Reject dense batches before doing any lookups or formatting. Cap the
    // scratch space even for large fleets and stop at a quarter for small ones.
    let mut replacements = [None; 32];
    let mut slots = replacements.iter_mut().take(rows.len() / 4);
    for (before, after) in changes {
        let slot = slots.next()?;
        if before.id != after.id {
            return None;
        }
        *slot = Some((before, after, 0));
    }
    // Resolve all original slots before a replacement can move a sort key.
    for (before, _, index) in replacements.iter_mut().flatten() {
        *index = unique_fleet_slot(&rows, before, sort_by)?;
    }

    let spec = AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy);
    let delta_spec = AmountFormatSpec::usdc(locale, SignDisplay::ExplicitPlus, privacy);
    for (_, row, index) in replacements.into_iter().flatten() {
        *rows.get_mut(index)? = format_fleet_row_view(row, spec, delta_spec, locale, None);
    }
    sort_fleet_rows(&mut rows, sort_by);
    // A fresh unstable sort from source order could permute any tie, including
    // untouched rows. All sort keys end in ID, so tied IDs must be adjacent.
    if rows.array_windows().any(|[a, b]| a.id == b.id) {
        return None;
    }
    Some(FleetProjection::Reuse(rows, Vec::new()))
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal slice projector taking owned filter, pin, transit, and formatting inputs"
)]
pub(crate) fn project_fleet_slice_partitioned(
    raw_rows: &[RawFleetRow],
    search_query: String,
    chain_filter: Option<String>,
    sort_by: FleetSortBy,
    pinned_ids: Vec<String>,
    transit: SagaTransitTotals,
    locale: Locale,
    privacy: PrivacyMode,
    projection: FleetProjection,
) -> (FleetSlice, Vec<FleetRowView>) {
    // Recompute even after a single replacement. Saturating sums depend on source order.
    let mut total_mark: i128 = 0;
    let mut total_real: i128 = 0;
    let mut total_delta: i128 = 0;
    let mut needs_attention_count = 0usize;
    let mut min_hf: Option<u32> = None;

    for row in raw_rows {
        total_mark = total_mark.saturating_add(row.firn_mark_raw);
        total_real = total_real.saturating_add(row.ice_realizable_raw);
        total_delta = total_delta.saturating_add(row.delta_24h_raw);
        if row.needs_attention {
            needs_attention_count = needs_attention_count.saturating_add(1);
        }
        if let Some(hf) = row.health_factor_bps {
            min_hf = Some(min_hf.map_or(hf, |cur| cur.min(hf)));
        }
    }

    let aggregate_gap_bps = if total_mark > 0 && total_mark >= total_real {
        let diff = total_mark.saturating_sub(total_real).unsigned_abs();
        let denom = total_mark.unsigned_abs();
        let num = diff.saturating_mul(10_000).saturating_add(denom / 2);
        u32::try_from(num / denom).unwrap_or(0)
    } else {
        0
    };

    let spec = AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy);
    let delta_spec = AmountFormatSpec::usdc(locale, SignDisplay::ExplicitPlus, privacy);

    let (rows, hidden_rows) = match projection {
        FleetProjection::Reuse(rows, hidden) => (rows, hidden),
        FleetProjection::Rebuild(previous) => {
            let mut previous = previous.into_iter();
            let needle = search_query.trim();
            let chain = chain_filter.as_deref();
            let unfiltered = needle.is_empty() && chain.is_none();
            let mut rows = Vec::with_capacity(if unfiltered { raw_rows.len() } else { 0 });
            let mut hidden_rows = Vec::new();

            for row in raw_rows {
                let view = format_fleet_row_view(row, spec, delta_spec, locale, previous.next());
                if unfiltered || matches_fleet_filter_view(&view, needle, chain) {
                    rows.push(view);
                } else {
                    hidden_rows.push(view);
                }
            }

            sort_fleet_rows(&mut rows, sort_by);

            (rows, hidden_rows)
        }
    };

    let (in_transit_usdc_display, awaiting_wave1_usdc_display) =
        transit.format_displays(locale, privacy);

    let slice = FleetSlice {
        search_query,
        chain_filter,
        sort_by,
        total_count: raw_rows.len(),
        needs_attention_count,
        total_firn_mark: format_amount_i128(total_mark, spec),
        total_ice_realizable: format_amount_i128(total_real, spec),
        delta_24h_display: format_amount_display_i128(total_delta, delta_spec),
        aggregate_exit_gap_bps: aggregate_gap_bps,
        min_health_factor_bps: min_hf,
        in_transit_usdc_display,
        awaiting_wave1_usdc_display,
        pinned_ids,
        rows,
    };
    (slice, hidden_rows)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal slice projector taking borrowed filter, pin, transit, and formatting inputs"
)]
pub(crate) fn project_fleet_slice(
    raw_rows: &[RawFleetRow],
    search_query: &str,
    chain_filter: Option<&str>,
    sort_by: FleetSortBy,
    pinned_ids: &[String],
    transit: SagaTransitTotals,
    locale: Locale,
    privacy: PrivacyMode,
) -> FleetSlice {
    project_fleet_slice_partitioned(
        raw_rows,
        String::from(search_query),
        chain_filter.map(String::from),
        sort_by,
        pinned_ids
            .iter()
            .map(|s| String::from(s.as_str()))
            .collect(),
        transit,
        locale,
        privacy,
        FleetProjection::Rebuild(Vec::new()),
    )
    .0
}

pub(crate) fn project_strata_slice(
    raw_rows: &[RawStrataRow],
    selected_node_id: Option<&str>,
    locale: Locale,
    privacy: PrivacyMode,
) -> StrataSlice {
    let spec = AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy);
    let mut owned_mark: i128 = 0;
    let mut owned_real: i128 = 0;
    let mut look_through_mark: i128 = 0;
    let mut excluded_count = 0u32;

    let nodes = raw_rows
        .iter()
        .map(|row| {
            if row.is_look_through_only {
                excluded_count = excluded_count.saturating_add(1);
                if row.depth <= 1 {
                    look_through_mark = look_through_mark.saturating_add(row.firn_mark_raw);
                }
            } else {
                owned_mark = owned_mark.saturating_add(row.firn_mark_raw);
                owned_real = owned_real.saturating_add(row.ice_realizable_raw);
            }
            StrataNodeView {
                id: String::from(row.id.as_str()),
                parent_id: row.parent_id.as_deref().map(String::from),
                depth: row.depth,
                label: String::from(row.label.as_str()),
                protocol: String::from(row.protocol.as_str()),
                chain: String::from(row.chain.as_str()),
                layer_kind: String::from(row.layer_kind.as_str()),
                share_bps: row.share_bps,
                is_look_through_only: row.is_look_through_only,
                firn_mark: format_amount_i128(row.firn_mark_raw, spec),
                ice_realizable: format_amount_i128(row.ice_realizable_raw, spec),
                exit_gap_bps: row.exit_gap_bps,
                earned_yield_bps: row.earned_yield_bps,
                incentive_bps: row.incentive_bps,
                expanded: row.expanded,
            }
        })
        .collect();

    StrataSlice {
        nodes,
        owned_total_mark: format_amount_i128(owned_mark, spec),
        owned_total_realizable: format_amount_i128(owned_real, spec),
        look_through_total_mark: if excluded_count > 0 {
            Some(format_amount_i128(look_through_mark, spec))
        } else {
            None
        },
        is_partial_total: false,
        excluded_look_through_count: excluded_count,
        selected_node_id: selected_node_id.map(String::from),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HistoryDataOrigin {
    LiveRpc,
    OfflineFixture,
}

#[expect(
    clippy::too_many_arguments,
    reason = "history projector binds queried vs completed address and fixture provenance cleanly"
)]
pub(crate) fn project_history_slice(
    queried_address: &str,
    completed_address: Option<&str>,
    window_days: u16,
    data_origin: HistoryDataOrigin,
    twr_bps: i64,
    mwr_bps: i64,
    snapshot_pin_label: &str,
    selected_point_index: Option<usize>,
    raw_points: &[RawHistoryPoint],
    mut points: Vec<HistoryPointView>,
    locale: Locale,
    privacy: PrivacyMode,
) -> HistorySlice {
    let spec = AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy);
    let project = |pt: &RawHistoryPoint| HistoryPointView {
        timestamp_unix_ms: pt.timestamp_unix_ms,
        date_label: String::from(pt.date_label.as_str()),
        mark_raw: pt.mark_raw,
        realizable_raw: pt.realizable_raw,
        mark_display: pt.mark_raw.map_or_else(
            || String::from("Unpriced"),
            |v| format_amount_display_i128(v, spec),
        ),
        realizable_display: pt.realizable_raw.map_or_else(
            || String::from("Unpriced"),
            |v| format_amount_display_i128(v, spec),
        ),
        exit_gap_bps: pt.exit_gap_bps,
    };
    if points.len() == raw_points.len() {
        // A moving window can shift timestamps without changing daily valuations.
        // Only the raw amounts determine their displays under the same preferences.
        for (view, raw) in points.iter_mut().zip(raw_points) {
            if view.mark_raw == raw.mark_raw
                && view.realizable_raw == raw.realizable_raw
                && view.date_label == raw.date_label
            {
                view.timestamp_unix_ms = raw.timestamp_unix_ms;
                view.exit_gap_bps = raw.exit_gap_bps;
            } else {
                *view = project(raw);
            }
        }
    } else {
        points = raw_points.iter().map(project).collect();
    }

    let total = u32::try_from(raw_points.len()).unwrap_or(0);
    let has_completed = completed_address.is_some() && total > 0;
    HistorySlice {
        queried_address: String::from(queried_address),
        completed_address: completed_address.map(String::from),
        query_status: if has_completed {
            HistoryQueryStatus::Loaded
        } else {
            HistoryQueryStatus::Idle
        },
        is_fixture_data: data_origin == HistoryDataOrigin::OfflineFixture,
        window_days,
        backfill_completed: total,
        backfill_total: total,
        twr_bps,
        twr_display: format_bps(twr_bps, locale, SignDisplay::ExplicitPlus, privacy),
        mwr_bps,
        mwr_display: format_bps(mwr_bps, locale, SignDisplay::ExplicitPlus, privacy),
        snapshot_pin_label: String::from(snapshot_pin_label),
        points,
        selected_point_index,
        export_ready: has_completed,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "static deterministic demo RailMapSlice node/edge/bundle projection"
)]
pub(crate) fn build_demo_rail_map(locale: Locale, privacy: PrivacyMode) -> RailMapSlice {
    let spec = AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy);
    let amt_50k = format_amount_i128(50_000_000_000, spec).display;
    let amt_delivered = format_amount_i128(49_972_000_000, spec).display;
    let nodes = vec![
        RailNodeView {
            id: String::from("w0_aave_withdraw"),
            label: String::from("Withdraw USDC (Aave v3)"),
            chain: String::from("ethereum"),
            wave: 0,
            kind: String::from("call"),
            protocol: String::from("aave_v3"),
            bundle_id: Some(String::from("bundle_eth_w0")),
            status: String::from("ready"),
            abi_summary: String::from("Pool::withdraw(USDC, 50000e6, holder)"),
            is_async_boundary: false,
            tone: StatusTone::Lagoon,
        },
        RailNodeView {
            id: String::from("w0_across_bridge"),
            label: String::from("Across v3 Bridge (ETH \u{2192} Base)"),
            chain: String::from("ethereum"),
            wave: 0,
            kind: String::from("bridge"),
            protocol: String::from("across_v3"),
            bundle_id: Some(String::from("bundle_eth_w0")),
            status: String::from("async_boundary"),
            abi_summary: String::from("SpokePoolV3::depositV3(holder, holder, USDC, dst=8453)"),
            is_async_boundary: true,
            tone: StatusTone::Active,
        },
        RailNodeView {
            id: String::from("w1_aero_mint"),
            label: String::from("Mint Slipstream CLMM Position"),
            chain: String::from("base"),
            wave: 1,
            kind: String::from("position"),
            protocol: String::from("aerodrome"),
            bundle_id: Some(String::from("bundle_base_w1")),
            status: String::from("awaiting_resim"),
            abi_summary: String::from("NonfungiblePositionManager::mint(WETH, USDC, tick)"),
            is_async_boundary: false,
            tone: StatusTone::Saffron,
        },
        RailNodeView {
            id: String::from("w1_guard_v2"),
            label: String::from("Verify HpmPostConditionGuardV2"),
            chain: String::from("base"),
            wave: 1,
            kind: String::from("guard"),
            protocol: String::from("hpm_guard"),
            bundle_id: Some(String::from("bundle_base_w1")),
            status: String::from("enforced"),
            abi_summary: String::from("GuardV2::assertMinOutputAndCodehash(pins=7)"),
            is_async_boundary: false,
            tone: StatusTone::Lagoon,
        },
    ];
    let layout_hash = hex::encode(
        blake3::hash(b"w0_aave_withdraw>w0_across_bridge>w1_aero_mint>w1_guard_v2").as_bytes(),
    );
    RailMapSlice {
        layout_hash,
        async_strategy: String::from("parallel_pre_async"),
        chains: vec![String::from("ethereum"), String::from("base")],
        nodes,
        edges: vec![
            RailEdgeView {
                id: String::from("e0"),
                from_id: String::from("w0_aave_withdraw"),
                to_id: String::from("w0_across_bridge"),
                label: String::from("USDC"),
                amount_display: amt_50k,
            },
            RailEdgeView {
                id: String::from("e1"),
                from_id: String::from("w0_across_bridge"),
                to_id: String::from("w1_aero_mint"),
                label: String::from("USDC (bridged)"),
                amount_display: redact_if_needed(&amt_delivered, privacy),
            },
            RailEdgeView {
                id: String::from("e2"),
                from_id: String::from("w1_aero_mint"),
                to_id: String::from("w1_guard_v2"),
                label: String::from("post-condition"),
                amount_display: String::from("atomic"),
            },
        ],
        bundles: vec![
            RailBundleView {
                id: String::from("bundle_eth_w0"),
                label: String::from("ATOMIC \u{00b7} WEIROLL"),
                chain: String::from("ethereum"),
                wave: 0,
                node_ids: vec![
                    String::from("w0_aave_withdraw"),
                    String::from("w0_across_bridge"),
                ],
            },
            RailBundleView {
                id: String::from("bundle_base_w1"),
                label: String::from("ATOMIC \u{00b7} GUARDV2"),
                chain: String::from("base"),
                wave: 1,
                node_ids: vec![String::from("w1_aero_mint"), String::from("w1_guard_v2")],
            },
        ],
        selected_node_id: Some(String::from("w0_across_bridge")),
    }
}

pub(crate) fn format_sentinel_at_risk_usdc(
    raw_usdc: i128,
    locale: Locale,
    privacy: PrivacyMode,
) -> String {
    format_amount_display_i128(
        raw_usdc,
        AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "static deterministic demo SentinelSlice projection with 3:14 AM triage fields"
)]
pub(crate) fn build_demo_sentinel_slice(
    now_unix_ms: u64,
    locale: Locale,
    privacy: PrivacyMode,
) -> SentinelSlice {
    let alerts = vec![
        SentinelAlertView {
            event_id: String::from("sent_base_001"),
            chain_id: 8453,
            chain_label: String::from("Base"),
            block_number: 54_218_400,
            policy_id: String::from("base_clmm_shield"),
            trigger_kind: String::from("Pool Reserve Drain"),
            summary: String::from(
                "Depth-3 wrapper flashloan reserve drop (28%) verified in counterfactual evm2 replay.",
            ),
            severity: SentinelSeverity::High,
            avoided_loss_bps: 1_420,
            exit_cost_bps: 48,
            top_frame_indices: vec![3, 7],
            guard_selector: String::from("0xa439a450"),
            observed_at_unix_ms: now_unix_ms.saturating_sub(8_000),
            acknowledged: false,
            resolved: false,
            silenced_until_unix_ms: None,
            plain_verdict: String::from(
                "Base pool reserves fell 28%. Review and export the prepared exit plan.",
            ),
            at_risk_display: format_sentinel_at_risk_usdc(6_078_170_000, locale, privacy),
            who_must_act: WhoMustAct::UserActionRequired,
            outcome_label: String::from(WhoMustAct::UserActionRequired.default_outcome_label()),
        },
        SentinelAlertView {
            event_id: String::from("sent_op_002"),
            chain_id: 10,
            chain_label: String::from("Optimism"),
            block_number: 132_410_912,
            policy_id: String::from("op_stable_compound"),
            trigger_kind: String::from("Compound Threshold Optimal"),
            summary: String::from("Accrued yield crossed net-positive gas hurdle (+14 bps)."),
            severity: SentinelSeverity::Caution,
            avoided_loss_bps: 14,
            exit_cost_bps: 3,
            top_frame_indices: Vec::new(),
            guard_selector: String::from("0x00000000"),
            observed_at_unix_ms: now_unix_ms.saturating_sub(240_000),
            acknowledged: true,
            resolved: true,
            silenced_until_unix_ms: None,
            plain_verdict: String::from(
                "Your Optimism stablecoin yield was compounded automatically \u{2014} no action needed.",
            ),
            at_risk_display: format_sentinel_at_risk_usdc(0, locale, privacy),
            who_must_act: WhoMustAct::GuardianHandled,
            outcome_label: String::from(WhoMustAct::GuardianHandled.default_outcome_label()),
        },
    ];

    let overnight_summary = OvernightSummary::from_events(
        vec![OvernightHandledEvent {
            event_id: String::from("sent_op_002"),
            policy_id: String::from("op_stable_compound"),
            chain_label: String::from("Optimism"),
            summary: String::from("Auto-compounded stablecoin yield (+14 bps net)."),
            handled_at_unix_ms: now_unix_ms.saturating_sub(240_000),
        }],
        now_unix_ms,
    );

    SentinelSlice {
        overall_severity: SentinelSeverity::High,
        summary: String::from("Base CLMM drain warning \u{00b7} 1 action needed, 1 handled"),
        feeds: vec![
            ChainFeedHealthView {
                chain_id: 1,
                chain_label: String::from("Ethereum L1"),
                cadence_label: String::from("12s"),
                head_block: 21_402_881,
                lag_ms: 420,
                tone: StatusTone::Lagoon,
            },
            ChainFeedHealthView {
                chain_id: 8453,
                chain_label: String::from("Base Denim"),
                cadence_label: String::from("200ms"),
                head_block: 54_218_400,
                lag_ms: 68,
                tone: StatusTone::Lagoon,
            },
            ChainFeedHealthView {
                chain_id: 10,
                chain_label: String::from("OP Flashblocks"),
                cadence_label: String::from("200ms"),
                head_block: 132_410_912,
                lag_ms: 91,
                tone: StatusTone::Lagoon,
            },
            ChainFeedHealthView {
                chain_id: 42161,
                chain_label: String::from("Arbitrum Nitro"),
                cadence_label: String::from("125ms"),
                head_block: 311_804_220,
                lag_ms: 54,
                tone: StatusTone::Lagoon,
            },
        ],
        alerts,
        policies: vec![
            PolicyStatusView {
                policy_id: String::from("base_clmm_shield"),
                position_id: Some(String::from("pos_base_pendle_pt")),
                kind: String::from("protect"),
                paused: false,
                pause_state: PolicyPauseState::Active,
                paused_until_unix_ms: None,
            },
            PolicyStatusView {
                policy_id: String::from("op_stable_compound"),
                position_id: Some(String::from("pos_op_velodrome")),
                kind: String::from("compound"),
                paused: false,
                pause_state: PolicyPauseState::Active,
                paused_until_unix_ms: None,
            },
        ],
        griefing_budget_used_bps: 18,
        griefing_budget_cap_bps: 150,
        unacknowledged_count: 1,
        unresolved_count: 1,
        last_heartbeat_unix_ms: now_unix_ms,
        heartbeat_status: Some(evaluate_pipeline_heartbeat(now_unix_ms, now_unix_ms, None)),
        overnight_summary: Some(overnight_summary),
        wake_on_handled_guardian: false,
        suppressed_over_cap_count: 0,
    }
}

pub(crate) fn build_demo_saga_slice(
    now_unix_ms: u64,
    locale: Locale,
    privacy: PrivacyMode,
) -> SagaSlice {
    let sagas = vec![BridgeSagaRecord {
        saga_id: String::from("saga_9f3a8c"),
        saga_id_short: String::from("9f3a8c"),
        bridge_protocol: String::from("Across v3"),
        src_chain_id: 1,
        src_chain_label: String::from("ETH"),
        dst_chain_id: 8453,
        dst_chain_label: String::from("Base"),
        asset_symbol: String::from("USDC"),
        asset_decimals: 6,
        expected_amount_raw: 50_000_000_000,
        actual_delivered_amount_raw: Some(49_972_000_000),
        state: BridgeSagaState::DestObservedUnfinalized,
        src_tx_hash: String::from(
            "0xaaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
        ),
        src_confirmed_block: Some(21_402_880),
        dst_block_number: Some(54_218_396),
        dst_block_hash: Some(String::from(
            "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
        )),
        current_confirmations: 4,
        target_confirmations: 6,
        reorg_rollback_count: 0,
        wave1_resim: None,
        wave1_approved_digest: None,
        wave1_tx_hash: None,
        eta_p50_secs: 28,
        eta_p95_secs: 45,
        started_at_unix_ms: now_unix_ms.saturating_sub(180_000),
        updated_at_unix_ms: now_unix_ms.saturating_sub(4_000),
        status_note: String::from(
            "Confirming Base finality (4/6 blocks) via eRPC ArrivalVerifier.",
        ),
        op_stack_phase: None,
        op_stack_proven_at_unix_ms: None,
        op_stack_initiate_tx_hash: None,
        op_stack_prove_tx_hash: None,
        op_stack_finalize_tx_hash: None,
    }];

    let (in_transit_usdc_display, awaiting_wave1_usdc_display) =
        SagaTransitTotals::from_sagas(&sagas).format_displays(locale, privacy);

    SagaSlice {
        sagas,
        selected_saga_id: Some(String::from("saga_9f3a8c")),
        active_count: 1,
        awaiting_wave1_count: 0,
        in_transit_usdc_display,
        awaiting_wave1_usdc_display,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "assembles all 10 coarse slices for deterministic offline demo mode"
)]
pub(crate) fn build_demo_bundle(
    config: &TestHarnessConfig,
    intel_cache: &mut HclIntelCache,
) -> (
    ViewModelSnapshot,
    RawReviewAmounts,
    Vec<RawFleetRow>,
    Vec<RawStrataRow>,
    Vec<RawHistoryPoint>,
) {
    let now = config.initial_clock_ms();
    let locale = config.locale.unwrap_or_default();
    let privacy = PrivacyMode::Visible;
    let analysis = intel_cache.analyze("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 1, 0);
    let source_hash = String::from(analysis.source_blake3_hex.as_str());
    let (raw_review, hazards, guard_checks, mut cert, sim_status, connectivity) =
        scenario_payload(DemoScenario::CleanReview, now);
    if let Some(c) = cert.as_mut() {
        c.source_blake3_hex = Some(String::from(source_hash.as_str()));
    }

    let review = project_review_slice(
        DemoScenario::CleanReview,
        ReviewOrigin::Strategy {
            file_path: String::from("positions/rebalance.hcl"),
            source_blake3_hex: String::from(source_hash.as_str()),
        },
        &raw_review,
        hazards,
        guard_checks,
        cert,
        sim_status,
        OperatingMode::DemoLocked,
        connectivity,
        Some(&source_hash),
        "",
        ReviewProjectionFlags::default(),
        now,
        locale,
        privacy,
    );

    let sentinel = build_demo_sentinel_slice(now, locale, privacy);
    let saga = build_demo_saga_slice(now, locale, privacy);
    let transit = SagaTransitTotals::from_sagas(&saga.sagas);

    let raw_fleet = demo_fleet_rows();
    let fleet = project_fleet_slice(
        &raw_fleet,
        "",
        None,
        FleetSortBy::RealizableDesc,
        &[],
        transit,
        locale,
        privacy,
    );

    let raw_strata = demo_strata_rows();
    let strata = project_strata_slice(&raw_strata, Some("strata_pt_root"), locale, privacy);

    let raw_history = demo_history_points(now);
    let history = project_history_slice(
        DEMO_HOLDER_ADDRESS,
        Some(DEMO_HOLDER_ADDRESS),
        90,
        HistoryDataOrigin::OfflineFixture,
        296,
        281,
        "base#54218400",
        None,
        &raw_history,
        Vec::new(),
        locale,
        privacy,
    );

    let rail_map = build_demo_rail_map(locale, privacy);
    let score = ScoreSlice {
        file_path: String::from("positions/rebalance.hcl"),
        document_version: 1,
        buffer: String::from(SAMPLE_HCL_STRATEGY),
        cursor_utf16: 0,
        analysis,
        catalog_module_count: 40,
        catalog_contract_count: 197,
    };
    let block_pin = BlockPinView {
        chain_id: 8453,
        chain_label: String::from("Base"),
        block_number: 54_218_400,
        block_display: format!("#{}", format_grouped_u128(54_218_400, locale)),
        block_hash_short: abbreviate_hex_id(DEMO_BASE_BLOCK_HASH),
        observed_at_unix_ms: now.saturating_sub(4_000),
        age_secs: 4,
        tone: StatusTone::Neutral,
    };

    let active_glow = if review.sign_gate.is_ready() {
        Some(String::from("hpm.review.export-cta"))
    } else {
        None
    };

    let snapshot = ViewModelSnapshot {
        revision: 1,
        slice_revs: SliceRevisions {
            review_rev: 1,
            rail_map_rev: 1,
            strata_rev: 1,
            fleet_rev: 1,
            history_rev: 1,
            score_rev: 1,
            sentinel_rev: 1,
            saga_rev: 1,
            handoff_rev: 1,
            shell_rev: 1,
        },
        review,
        rail_map,
        strata,
        fleet,
        history,
        score,
        sentinel,
        saga,
        signing_handoff: SigningHandoffSlice {
            active_intent: None,
            preferred_transport: crate::model::ExternalSignerTransport::WalletConnectV2,
            active_digest_short: None,
            plan_id: None,
            approval_digest: None,
            wallet_verification: None,
            co_signer_brief: None,
            signer_chips: Vec::new(),
            ttl_clock_display: String::from("00:00"),
            tone: StatusTone::Neutral,
            status_message: String::from(
                "Demo mode \u{2014} external wallet handoff is permanently locked.",
            ),
            status: None,
            can_retry: false,
            can_replace: false,
            can_dismiss: true,
            retry_block_reason: Some(String::from(
                "Offline demo mode \u{2014} connect a live hpm serve backend to sign.",
            )),
            journal_committed: false,
            pending_recovery_count: 0,
            sheet_visibility: PanelVisibility::Closed,
            link_session: None,
            history_count: 0,
        },
        shell: ShellSlice {
            route: Route::Review,
            now_unix_ms: now,
            connectivity,
            theme: config.theme.unwrap_or_default(),
            cvd: config.cvd.unwrap_or_default(),
            contrast: config.contrast.unwrap_or_default(),
            dynamic_type: config.dynamic_type.unwrap_or_default(),
            locale,
            privacy,
            base_currency: BaseCurrency::Usdc,
            command_palette: PanelVisibility::Closed,
            command_palette_query: String::new(),
            inspector: PanelVisibility::Closed,
            block_pin,
            motion_disabled: config.is_motion_disabled(),
            motion_phase_bps: config.motion_phase_bps,
            fixture_mode: true,
            operating_mode: OperatingMode::DemoLocked,
            api_base_url: None,
            clock_anchor_server_ms: None,
            clock_anchor_monotonic_ms: None,
            active_glow_target: active_glow,
            unread_notifications: 1,
            last_event_id: Some(String::from("evt-0001")),
            status_banner: None,
            onboarding_stage: OnboardingStage::DemoPortfolio,
        },
    };

    (snapshot, raw_review, raw_fleet, raw_strata, raw_history)
}

#[cfg(test)]
mod fleet_filter_opt_tests {
    use super::*;
    use FleetSortBy::{ExitGapDesc, HealthFactorAsc, LabelAsc, RealizableDesc};

    fn make_raw_fleet(count: usize) -> Vec<RawFleetRow> {
        let protocols = [
            "aave_v3",
            "morpho_blue",
            "compound_v3",
            "pendle",
            "euler_v2",
        ];
        let chains = ["ethereum", "base", "arbitrum", "optimism"];
        (0..count)
            .map(|i| {
                let proto = protocols
                    .get(i % protocols.len())
                    .copied()
                    .unwrap_or("aave_v3");
                let chain = chains
                    .get((i / protocols.len()) % chains.len())
                    .copied()
                    .unwrap_or("ethereum");
                let mark = i128::try_from((count - i) * 500_000 + (i % 17) * 10_000).unwrap_or(0);
                let real = mark.saturating_sub(i128::try_from((i % 23) * 1_000).unwrap_or(0));
                let delta = if i % 2 == 0 {
                    i128::try_from((i % 9) * 2_500).unwrap_or(0)
                } else {
                    -i128::try_from((i % 9) * 2_500).unwrap_or(0)
                };
                let hf = if i % 5 == 0 {
                    None
                } else {
                    Some(12_000_u32.saturating_add(u32::try_from((i * 137) % 15_000).unwrap_or(0)))
                };
                let attention = i % 7 == 0;
                RawFleetRow {
                    id: format!("pos-{i:04}"),
                    label: format!("Vault {proto} #{i:04}"),
                    protocol: String::from(proto),
                    chain: String::from(chain),
                    firn_mark_raw: mark,
                    ice_realizable_raw: real,
                    delta_24h_raw: delta,
                    exit_gap_bps: u32::try_from((i * 19) % 450).unwrap_or(0),
                    health_factor_bps: hf,
                    needs_attention: attention,
                    attention_reason: attention.then(|| format!("HF low #{i}")),
                    tone: if attention {
                        StatusTone::Saffron
                    } else {
                        StatusTone::Lagoon
                    },
                }
            })
            .collect()
    }

    fn rebuild_slice(
        raw: &[RawFleetRow],
        query: &str,
        chain: Option<&str>,
        sort_by: FleetSortBy,
        locale: Locale,
        privacy: PrivacyMode,
    ) -> (FleetSlice, Vec<FleetRowView>) {
        project_fleet_slice_partitioned(
            raw,
            String::from(query),
            chain.map(String::from),
            sort_by,
            Vec::new(),
            SagaTransitTotals::default(),
            locale,
            privacy,
            FleetProjection::Rebuild(Vec::new()),
        )
    }

    #[test]
    fn fleet_filter_narrowing_widening_and_single_restore_match_rebuild() {
        let raw = make_raw_fleet(80);
        let sorts = [RealizableDesc, ExitGapDesc, HealthFactorAsc, LabelAsc];

        for sort_by in sorts {
            let (mut slice, mut hidden) =
                rebuild_slice(&raw, "", None, sort_by, Locale::EnUs, PrivacyMode::Visible);
            let mut hidden_prefix = None;
            let steps: [(&str, Option<&str>, FleetSortBy, bool); 15] = [
                // Strict chain-on-query narrowing (None -> Some)
                ("pendle", None, sort_by, false),
                ("pendle", Some("base"), sort_by, false),
                // Case-insensitive chain equivalence no-op
                ("pendle", Some("BASE"), sort_by, true),
                ("PENDLE", Some("base"), sort_by, true),
                // Substring/prepend query narrowing on active chain
                ("vault pendle", Some("base"), sort_by, true),
                ("pendle #000", Some("base"), sort_by, false),
                // Equivalent single-row match (unchanged visible row => filter_only) & single-row restore
                ("pos-0008", Some("base"), sort_by, true),
                ("pos-000", Some("base"), sort_by, false),
                // Switch to another chain while keeping query
                ("pos-000", Some("ethereum"), sort_by, false),
                // Narrow further by prepending token
                ("#000", None, sort_by, false),
                ("aave_v3 #000", None, sort_by, false),
                // Non-matching query
                ("no-such-position", Some("arbitrum"), sort_by, false),
                // Unconditional clear-all bulk restore
                ("", None, sort_by, false),
                // Already unfiltered clear-all no-op
                ("  ", None, sort_by, true),
                // Sort change on filtered subset
                ("v3", Some("optimism"), LabelAsc, false),
            ];

            for (step_idx, (query, chain, next_sort, expect_filter_only)) in
                steps.into_iter().enumerate()
            {
                let mut filter_only = false;
                apply_fleet_filter_in_place(
                    &mut slice,
                    &mut hidden,
                    &mut hidden_prefix,
                    &mut filter_only,
                    String::from(query),
                    chain.map(String::from),
                    next_sort,
                );
                assert_eq!(
                    filter_only, expect_filter_only,
                    "filter_only mismatch at step {step_idx} for {sort_by:?}"
                );
                let (expected, expected_hidden) = rebuild_slice(
                    &raw,
                    query,
                    chain,
                    next_sort,
                    Locale::EnUs,
                    PrivacyMode::Visible,
                );
                assert_eq!(
                    slice.rows, expected.rows,
                    "visible rows mismatch at step {step_idx} for {sort_by:?}"
                );
                assert_eq!(
                    hidden.len(),
                    expected_hidden.len(),
                    "hidden count mismatch at step {step_idx} for {sort_by:?}"
                );
            }
        }
    }

    #[test]
    fn fleet_filter_single_row_restore_preserves_exact_order() {
        let raw = make_raw_fleet(60);
        for sort_by in [RealizableDesc, ExitGapDesc, HealthFactorAsc, LabelAsc] {
            // Start with 19 visible rows (`pos-0000`..`pos-0019` except we narrow from `pos-001` -> `pos-0010` -> back to `pos-001`?
            // Better: pick two specific IDs so widening restores exactly 1 row at top, middle, and bottom.
            let (mut slice, mut hidden) = rebuild_slice(
                &raw,
                "pos-002",
                None,
                sort_by,
                Locale::EnUs,
                PrivacyMode::Visible,
            );
            // Remove one chain from the `pos-002x` subset (10 rows total across 4 chains), then clear chain
            // Also test restoring exactly 1 hidden row by clearing filter when only 1 row was hidden.
            let (one_hidden_slice, _) =
                rebuild_slice(&raw, "", None, sort_by, Locale::EnUs, PrivacyMode::Visible);
            // Manually move 1 row at various positions into hidden, then clear filter to trigger `restored_count == 1`.
            for remove_idx in [0usize, 29, 59] {
                let mut s = one_hidden_slice.clone();
                let removed = s.rows.remove(remove_idx);
                s.search_query = String::from("subset");
                let mut h = vec![removed];
                let mut hidden_prefix = None;
                let mut filter_only = false;
                apply_fleet_filter_in_place(
                    &mut s,
                    &mut h,
                    &mut hidden_prefix,
                    &mut filter_only,
                    String::new(),
                    None,
                    sort_by,
                );
                assert!(!filter_only);
                assert_eq!(h.len(), 0);
                assert_eq!(
                    s.rows, one_hidden_slice.rows,
                    "single restore from idx {remove_idx} for {sort_by:?}"
                );
            }
            // Verify chain narrowing then widening on `slice`
            let mut hidden_prefix = None;
            let mut filter_only = false;
            apply_fleet_filter_in_place(
                &mut slice,
                &mut hidden,
                &mut hidden_prefix,
                &mut filter_only,
                String::from("pos-002"),
                Some(String::from("base")),
                sort_by,
            );
            apply_fleet_filter_in_place(
                &mut slice,
                &mut hidden,
                &mut hidden_prefix,
                &mut filter_only,
                String::from("pos-002"),
                None,
                sort_by,
            );
            let (expected, _) = rebuild_slice(
                &raw,
                "pos-002",
                None,
                sort_by,
                Locale::EnUs,
                PrivacyMode::Visible,
            );
            assert_eq!(slice.rows, expected.rows);
        }
    }

    #[test]
    fn fleet_filter_randomized_sequences_match_full_rebuild() {
        let raw = make_raw_fleet(64);
        let queries = [
            "",
            "v3",
            "aave_v3",
            "morpho",
            "pendle",
            "#00",
            "#001",
            "aave_v3 #00",
            "Vault",
            "Vault pendle",
            "pos-00",
            "pos-003",
            "BASE",
            "base",
            "   ",
            "xyz-none",
        ];
        let chains: [Option<&str>; 6] = [
            None,
            Some("ethereum"),
            Some("base"),
            Some("BASE"),
            Some("arbitrum"),
            Some("optimism"),
        ];
        let sorts = [RealizableDesc, ExitGapDesc, HealthFactorAsc, LabelAsc];

        let (mut slice, mut hidden) = rebuild_slice(
            &raw,
            "",
            None,
            RealizableDesc,
            Locale::EnUs,
            PrivacyMode::Visible,
        );
        let mut hidden_prefix = None;
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_rand = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for step in 0..250 {
            let qi = usize::try_from(next_rand() % u64::try_from(queries.len()).unwrap_or(1))
                .unwrap_or(0);
            let ci = usize::try_from(next_rand() % u64::try_from(chains.len()).unwrap_or(1))
                .unwrap_or(0);
            let si =
                usize::try_from(next_rand() % u64::try_from(sorts.len()).unwrap_or(1)).unwrap_or(0);
            let q = queries.get(qi).copied().unwrap_or("");
            let c = chains.get(ci).copied().unwrap_or(None);
            let s = sorts.get(si).copied().unwrap_or(RealizableDesc);
            let mut filter_only = false;
            apply_fleet_filter_in_place(
                &mut slice,
                &mut hidden,
                &mut hidden_prefix,
                &mut filter_only,
                String::from(q),
                c.map(String::from),
                s,
            );
            let (expected, expected_hidden) =
                rebuild_slice(&raw, q, c, s, Locale::EnUs, PrivacyMode::Visible);
            assert_eq!(
                slice.rows, expected.rows,
                "fuzz step {step}: query={q:?} chain={c:?} sort={s:?}"
            );
            assert_eq!(
                hidden.len(),
                expected_hidden.len(),
                "fuzz hidden len step {step}"
            );
        }
    }

    #[test]
    fn replace_fleet_row_reposition_and_formatting_match_rebuild() {
        let base_raw = make_raw_fleet(48);
        let sorts = [RealizableDesc, ExitGapDesc, HealthFactorAsc, LabelAsc];

        for sort_by in sorts {
            // Test: (1) unchanged sort key (O(1) no move), (2) jump to top, (3) jump to bottom,
            // (4) jump to middle, (5) privacy/locale change, (6) hidden row update.
            let mutations: [fn(&mut RawFleetRow); 5] = [
                // Unchanged sort key (only firn_mark + delta + attention change)
                |row| {
                    row.firn_mark_raw = row.firn_mark_raw.saturating_add(777);
                    row.delta_24h_raw = row.delta_24h_raw.saturating_add(123);
                    row.needs_attention = !row.needs_attention;
                    row.attention_reason =
                        row.needs_attention.then(|| String::from("Updated alert"));
                },
                // Jump to top of every sort order
                |row| {
                    row.ice_realizable_raw = 999_999_999_000;
                    row.exit_gap_bps = 9_999;
                    row.health_factor_bps = Some(10_001);
                    row.label = String::from("AAA Top Vault");
                },
                // Jump to bottom of every sort order
                |row| {
                    row.ice_realizable_raw = 1;
                    row.exit_gap_bps = 0;
                    row.health_factor_bps = None;
                    row.label = String::from("ZZZ Bottom Vault");
                },
                // Move near middle of every sort order
                |row| {
                    row.ice_realizable_raw = 12_500_000;
                    row.exit_gap_bps = 210;
                    row.health_factor_bps = Some(18_500);
                    row.label = String::from("Vault compound_v3 #0024");
                },
                // Small tick keeping same neighbor rank
                |row| {
                    row.ice_realizable_raw = row.ice_realizable_raw.saturating_add(1);
                },
            ];

            for (mut_idx, mutate) in mutations.into_iter().enumerate() {
                for &(locale, privacy) in &[
                    (Locale::EnUs, PrivacyMode::Visible),
                    (Locale::DeCh, PrivacyMode::Visible),
                    (Locale::EnUs, PrivacyMode::Redacted),
                ] {
                    let mut raw = base_raw.clone();
                    let (mut slice, mut hidden) =
                        rebuild_slice(&raw, "", None, sort_by, Locale::EnUs, PrivacyMode::Visible);
                    let Some(target) = raw.get_mut(20) else {
                        continue;
                    };
                    let before = target.clone();
                    mutate(target);
                    let after = target.clone();

                    let projection = replace_fleet_row(
                        &mut slice,
                        &mut hidden,
                        &before,
                        &after,
                        locale,
                        privacy,
                    );
                    assert!(
                        matches!(projection, Some(FleetProjection::Reuse(..))),
                        "expected Reuse for sort={sort_by:?} mut={mut_idx}"
                    );
                    if let Some(FleetProjection::Reuse(rows, reused_hidden)) = projection {
                        let (expected, _) = rebuild_slice(&raw, "", None, sort_by, locale, privacy);
                        assert_eq!(reused_hidden.len(), 0);
                        // When locale/privacy matches initial projection, ALL rows match;
                        // when locale/privacy differs, the updated row itself matches expected.
                        if locale == Locale::EnUs && privacy == PrivacyMode::Visible {
                            assert_eq!(
                                rows, expected.rows,
                                "full rows mismatch sort={sort_by:?} mut={mut_idx}"
                            );
                        } else {
                            let got_row = rows.iter().find(|r| r.id == after.id);
                            let exp_row = expected.rows.iter().find(|r| r.id == after.id);
                            assert_eq!(
                                got_row, exp_row,
                                "updated row format mismatch sort={sort_by:?} mut={mut_idx} locale={locale:?} privacy={privacy:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn replace_fleet_row_hidden_partition_and_duplicate_id_guard() {
        let base_raw = make_raw_fleet(32);
        for sort_by in [RealizableDesc, ExitGapDesc, HealthFactorAsc, LabelAsc] {
            let mut raw = base_raw.clone();
            let (mut slice, mut hidden) = rebuild_slice(
                &raw,
                "",
                Some("ethereum"),
                sort_by,
                Locale::EnUs,
                PrivacyMode::Visible,
            );
            let hidden_idx = raw.iter().position(|r| r.chain == "base").unwrap_or(0);
            let Some(target) = raw.get_mut(hidden_idx) else {
                continue;
            };
            let before = target.clone();
            target.ice_realizable_raw = 555_555_555;
            let after = target.clone();
            let projection = replace_fleet_row(
                &mut slice,
                &mut hidden,
                &before,
                &after,
                Locale::EnUs,
                PrivacyMode::Visible,
            );
            assert!(
                matches!(projection, Some(FleetProjection::Reuse(..))),
                "expected Reuse for hidden row update"
            );
            if let Some(FleetProjection::Reuse(vis_rows, hid_rows)) = projection {
                let (expected, expected_hidden) = rebuild_slice(
                    &raw,
                    "",
                    Some("ethereum"),
                    sort_by,
                    Locale::EnUs,
                    PrivacyMode::Visible,
                );
                assert_eq!(vis_rows, expected.rows);
                let got_hid = hid_rows.iter().find(|r| r.id == after.id);
                let exp_hid = expected_hidden.iter().find(|r| r.id == after.id);
                assert_eq!(got_hid, exp_hid);
            }
        }

        let mut raw = make_raw_fleet(6);
        let first_id = raw.first().map_or_default(|r| r.id.clone());
        if let Some(second) = raw.get_mut(1) {
            second.id = first_id;
        }
        let (mut slice, mut hidden) = rebuild_slice(
            &raw,
            "",
            None,
            RealizableDesc,
            Locale::EnUs,
            PrivacyMode::Visible,
        );
        if let Some(before) = raw.get(2).cloned() {
            let mut after = before.clone();
            after.ice_realizable_raw = after.ice_realizable_raw.saturating_add(5);
            assert!(
                replace_fleet_row(
                    &mut slice,
                    &mut hidden,
                    &before,
                    &after,
                    Locale::EnUs,
                    PrivacyMode::Visible,
                )
                .is_none()
            );
        }
    }
}
