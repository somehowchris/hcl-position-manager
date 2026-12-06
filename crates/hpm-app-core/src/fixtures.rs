//! Deterministic offline Glacier Ledger fixture dataset loader (`ADR-010` compliant).
//!
//! Uses **exclusively** synthetic placeholder addresses (`0x1111…1111`, `0x2222…2222`,
//! `0x3333…3333`, `0x4444…4444`, `0x5555…5555`, `0x9999…9999`) — **ZERO** hardcoded held-out
//! benchmark addresses! Mirrors the realistic dual-valuation portfolio structure of
//! `fixtures/ui/manifest.json` (`frozen_clock = 2026-11-28T14:30:00Z`).

use crate::format::{
    AmountFormatSpec, SignDisplay, abbreviate_hex_id, format_amount_i128, format_bps,
    format_grouped_u128, format_health_factor_bps, format_ttl_clock, redact_if_needed,
};
use crate::intel::HclIntelCache;
use crate::model::{
    BaseCurrency, BlockPinView, ChainFeedHealthView, ConnectivityState, DemoScenario, FleetRowView,
    FleetSlice, FleetSortBy, FrictionBreakdownView, GuardCheckView, HazardItem, HistoryPointView,
    HistorySlice, Locale, MAX_GATE_PIN_AGE_SECS, OnboardingStage, PanelVisibility,
    PolicyStatusView, PrivacyMode, RailBundleView, RailEdgeView, RailMapSlice, RailNodeView,
    ReviewSlice, Route, SagaSlice, ScoreSlice, SentinelAlertView, SentinelSeverity, SentinelSlice,
    ShellSlice, SignGateInput, SignGateState, SigningHandoffSlice, SimulationCertificateMeta,
    SimulationStatus, SliceRevisions, StatusTone, StrataNodeView, StrataSlice, VerdictKind,
    ViewModelSnapshot, WhoMustAct, derive_verdict, evaluate_sign_gate,
};
use crate::saga::{BridgeSagaRecord, BridgeSagaState, summarize_usdc_saga_balances};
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
            format_amount_i128(in_transit_i128, spec).display,
            format_amount_i128(awaiting_i128, spec).display,
        )
    }
}

/// Raw unformatted fleet position data used to re-project `FleetSlice` cleanly on locale/privacy/sort changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RawFleetRow {
    pub id: String,
    pub label: String,
    pub protocol: String,
    pub chain: String,
    pub firn_mark_raw: i128,
    pub ice_realizable_raw: i128,
    pub delta_24h_raw: i128,
    pub exit_gap_bps: u32,
    pub health_factor_bps: Option<u32>,
    pub needs_attention: bool,
    pub attention_reason: Option<String>,
    pub tone: StatusTone,
}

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
        connectivity: ConnectivityState::Online,
        simulation_status: SimulationStatus::Idle,
        certificate: None,
        hazards: &[],
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
    });

    ViewModelSnapshot {
        revision: 0,
        slice_revs: SliceRevisions::default(),
        review: ReviewSlice {
            plan_title: String::from("No active execution plan"),
            plan_id: String::new(),
            verdict: derive_verdict(&gate, &[]),
            verdict_headline: gate.primary_label(),
            verdict_detail: String::from(
                "Author a strategy in Strategy Score or connect local eRPC (http://127.0.0.1:4000).",
            ),
            sign_gate: gate,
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
            rows: Vec::new(),
        },
        history: HistorySlice {
            queried_address: String::from("0x0000000000000000000000000000000000000000"),
            window_days: 90,
            backfill_completed: 0,
            backfill_total: 0,
            twr_bps: 0,
            twr_display: format_bps(0, locale, SignDisplay::ExplicitPlus, privacy),
            mwr_bps: 0,
            mwr_display: format_bps(0, locale, SignDisplay::ExplicitPlus, privacy),
            snapshot_pin_label: String::from("unpinned"),
            points: Vec::new(),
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
            summary: String::from("Shield nominal \u{2014} awaiting ExEx feed connection"),
            feeds: Vec::new(),
            alerts: Vec::new(),
            policies: Vec::new(),
            griefing_budget_used_bps: 0,
            griefing_budget_cap_bps: 150,
            unacknowledged_count: 0,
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
            wallet_verification: None,
            co_signer_brief: None,
            signer_chips: Vec::new(),
            ttl_clock_display: String::from("00:00"),
            tone: StatusTone::Neutral,
            status_message: String::from("No active external signing handoff."),
            status: None,
            sheet_visibility: PanelVisibility::Closed,
            link_session: None,
            history_count: 0,
        },
        shell: ShellSlice {
            route: Route::Review,
            now_unix_ms: now,
            connectivity: ConnectivityState::Online,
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
                tone: StatusTone::Neutral,
            },
            motion_disabled: config.is_motion_disabled(),
            motion_phase_bps: config.motion_phase_bps,
            fixture_mode: config.fixture_mode,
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

#[expect(
    clippy::too_many_arguments,
    reason = "internal slice projector taking borrowed fixture/state inputs without extra wrapper cloning"
)]
pub(crate) fn project_review_slice(
    scenario: DemoScenario,
    raw: &RawReviewAmounts,
    hazards: Vec<HazardItem>,
    guard_checks: Vec<GuardCheckView>,
    certificate: Option<SimulationCertificateMeta>,
    simulation_status: SimulationStatus,
    connectivity: ConnectivityState,
    now_unix_ms: u64,
    locale: Locale,
    privacy: PrivacyMode,
) -> ReviewSlice {
    let gate = evaluate_sign_gate(&SignGateInput {
        now_unix_ms,
        connectivity,
        simulation_status,
        certificate: certificate.as_ref(),
        hazards: &hazards,
        max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
    });
    let verdict = derive_verdict(&gate, &hazards);
    let (ttl_clock_display, ttl_progress_bps) = compute_ttl_display(&gate, raw.cert_ttl_total_ms);

    let (plan_title, plan_id) = match scenario {
        DemoScenario::GarnetHazard => (
            String::from("Base CLMM Rebalance (Unverified Spender Blocked)"),
            String::from("0x7815695f2146eeb5e5de49c66912e1c1def4796dd95f42eef1c7f781f77c34b0"),
        ),
        _ => (
            String::from("ETH Aave v3 \u{2192} Base Aerodrome CLMM + Pendle PT"),
            String::from("0x60c9c623bacaa55c6a5e0056cdeddfbd423462f1cdd800d70ab83616d374f09e"),
        ),
    };

    let verdict_detail = match verdict {
        VerdictKind::Clean => String::from(
            "Local evm2 simulation sealed. HpmPostConditionGuardV2 enforced 7 codehash pins and 2 min-output bounds.",
        ),
        VerdictKind::Caution => String::from(
            "Certificate TTL is within the 20s Saffron warning band \u{2014} sign promptly or re-simulate.",
        ),
        VerdictKind::HazardSlab => String::from(
            "Simulated realizable unwind drain of 312 bps and unlimited approval to 0x9999\u{2026}9999 blocked by HpmPostConditionGuardV2.",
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
        VerdictKind::MissingCertificate => String::from(
            gate.recovery_hint()
                .unwrap_or("Run local evm2 simulation to certify this plan."),
        ),
    };

    let spec = AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy);
    ReviewSlice {
        plan_title,
        plan_id,
        verdict,
        verdict_headline: gate.primary_label(),
        verdict_detail,
        sign_gate: gate,
        ttl_clock_display,
        ttl_progress_bps,
        firn_mark: format_amount_i128(raw.firn_mark_raw, spec),
        ice_realizable: format_amount_i128(raw.ice_realizable_raw, spec),
        joint_realizable: raw
            .joint_realizable_raw
            .map(|v| format_amount_i128(v, spec)),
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
            Vec::new(),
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

pub(crate) fn project_fleet_slice(
    raw_rows: &[RawFleetRow],
    search_query: &str,
    chain_filter: Option<&str>,
    sort_by: FleetSortBy,
    transit: SagaTransitTotals,
    locale: Locale,
    privacy: PrivacyMode,
) -> FleetSlice {
    let needle = search_query.trim().to_ascii_lowercase();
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

    let mut rows: Vec<FleetRowView> = raw_rows
        .iter()
        .filter(|row| {
            if let Some(chain) = chain_filter
                && !row.chain.eq_ignore_ascii_case(chain)
            {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            row.label.to_ascii_lowercase().contains(&needle)
                || row.protocol.to_ascii_lowercase().contains(&needle)
                || row.chain.to_ascii_lowercase().contains(&needle)
                || row.id.to_ascii_lowercase().contains(&needle)
        })
        .map(|row| FleetRowView {
            id: String::from(row.id.as_str()),
            label: String::from(row.label.as_str()),
            protocol: String::from(row.protocol.as_str()),
            chain: String::from(row.chain.as_str()),
            firn_mark: format_amount_i128(row.firn_mark_raw, spec),
            ice_realizable: format_amount_i128(row.ice_realizable_raw, spec),
            realizable_raw: row.ice_realizable_raw,
            delta_24h_display: format_amount_i128(row.delta_24h_raw, delta_spec).display,
            exit_gap_bps: row.exit_gap_bps,
            health_factor_bps: row.health_factor_bps,
            health_factor_display: row.health_factor_bps.map_or_else(
                || String::from("\u{2014}"),
                |hf| format_health_factor_bps(hf, locale),
            ),
            needs_attention: row.needs_attention,
            attention_reason: row.attention_reason.as_deref().map(String::from),
            tone: row.tone,
        })
        .collect();

    match sort_by {
        FleetSortBy::RealizableDesc => rows.sort_by(|a, b| {
            b.realizable_raw
                .cmp(&a.realizable_raw)
                .then_with(|| a.id.cmp(&b.id))
        }),
        FleetSortBy::ExitGapDesc => rows.sort_by(|a, b| {
            b.exit_gap_bps
                .cmp(&a.exit_gap_bps)
                .then_with(|| a.id.cmp(&b.id))
        }),
        FleetSortBy::HealthFactorAsc => rows.sort_by(|a, b| {
            let lhs = a.health_factor_bps.unwrap_or(u32::MAX);
            let rhs = b.health_factor_bps.unwrap_or(u32::MAX);
            lhs.cmp(&rhs).then_with(|| a.id.cmp(&b.id))
        }),
        FleetSortBy::LabelAsc => rows.sort_by(|a, b| a.label.cmp(&b.label)),
    }

    let (in_transit_usdc_display, awaiting_wave1_usdc_display) =
        transit.format_displays(locale, privacy);

    FleetSlice {
        search_query: String::from(search_query),
        chain_filter: chain_filter.map(String::from),
        sort_by,
        total_count: raw_rows.len(),
        needs_attention_count,
        total_firn_mark: format_amount_i128(total_mark, spec),
        total_ice_realizable: format_amount_i128(total_real, spec),
        delta_24h_display: format_amount_i128(total_delta, delta_spec).display,
        aggregate_exit_gap_bps: aggregate_gap_bps,
        min_health_factor_bps: min_hf,
        in_transit_usdc_display,
        awaiting_wave1_usdc_display,
        rows,
    }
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
    let mut excluded_count = 0u32;

    let nodes = raw_rows
        .iter()
        .map(|row| {
            if row.is_look_through_only {
                excluded_count = excluded_count.saturating_add(1);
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
        excluded_look_through_count: excluded_count,
        selected_node_id: selected_node_id.map(String::from),
    }
}

pub(crate) fn project_history_slice(
    address: &str,
    raw_points: &[RawHistoryPoint],
    locale: Locale,
    privacy: PrivacyMode,
) -> HistorySlice {
    let spec = AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy);
    let points = raw_points
        .iter()
        .map(|pt| HistoryPointView {
            timestamp_unix_ms: pt.timestamp_unix_ms,
            date_label: String::from(pt.date_label.as_str()),
            mark_raw: pt.mark_raw,
            realizable_raw: pt.realizable_raw,
            mark_display: pt.mark_raw.map_or_else(
                || String::from("Unpriced"),
                |v| format_amount_i128(v, spec).display,
            ),
            realizable_display: pt.realizable_raw.map_or_else(
                || String::from("Unpriced"),
                |v| format_amount_i128(v, spec).display,
            ),
            exit_gap_bps: pt.exit_gap_bps,
        })
        .collect();

    let total = u32::try_from(raw_points.len()).unwrap_or(0);
    let twr_bps: i64 = 296;
    let mwr_bps: i64 = 281;
    HistorySlice {
        queried_address: String::from(address),
        window_days: 90,
        backfill_completed: total,
        backfill_total: total,
        twr_bps,
        twr_display: format_bps(twr_bps, locale, SignDisplay::ExplicitPlus, privacy),
        mwr_bps,
        mwr_display: format_bps(mwr_bps, locale, SignDisplay::ExplicitPlus, privacy),
        snapshot_pin_label: String::from("base#54218400"),
        points,
        export_ready: total > 0,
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
    format_amount_i128(
        raw_usdc,
        AmountFormatSpec::usdc(locale, SignDisplay::Standard, privacy),
    )
    .display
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
            acknowledged: false,
            silenced_until_unix_ms: None,
            plain_verdict: String::from(
                "Your Optimism stablecoin yield was compounded automatically \u{2014} no action needed.",
            ),
            at_risk_display: format_sentinel_at_risk_usdc(0, locale, privacy),
            who_must_act: WhoMustAct::GuardianHandled,
            outcome_label: String::from(WhoMustAct::GuardianHandled.default_outcome_label()),
        },
    ];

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
                paused_until_unix_ms: None,
            },
            PolicyStatusView {
                policy_id: String::from("op_stable_compound"),
                position_id: Some(String::from("pos_op_velodrome")),
                kind: String::from("compound"),
                paused: false,
                paused_until_unix_ms: None,
            },
        ],
        griefing_budget_used_bps: 18,
        griefing_budget_cap_bps: 150,
        unacknowledged_count: 1,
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
        updated_at_unix_ms: now_unix_ms.saturating_sub(4_000),
        status_note: String::from(
            "Confirming Base finality (4/6 blocks) via eRPC ArrivalVerifier.",
        ),
        op_stack_phase: None,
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
    let (raw_review, hazards, guard_checks, cert, sim_status, connectivity) =
        scenario_payload(DemoScenario::CleanReview, now);

    let review = project_review_slice(
        DemoScenario::CleanReview,
        &raw_review,
        hazards,
        guard_checks,
        cert,
        sim_status,
        connectivity,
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
        transit,
        locale,
        privacy,
    );

    let raw_strata = demo_strata_rows();
    let strata = project_strata_slice(&raw_strata, Some("strata_pt_root"), locale, privacy);

    let raw_history = demo_history_points(now);
    let history = project_history_slice(DEMO_HOLDER_ADDRESS, &raw_history, locale, privacy);

    let rail_map = build_demo_rail_map(locale, privacy);
    let analysis = intel_cache.analyze("positions/rebalance.hcl", SAMPLE_HCL_STRATEGY, 1, 0);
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
            wallet_verification: None,
            co_signer_brief: None,
            signer_chips: Vec::new(),
            ttl_clock_display: String::from("00:00"),
            tone: StatusTone::Neutral,
            status_message: String::from("Ready for zero-custody external wallet handoff."),
            status: None,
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
            active_glow_target: active_glow,
            unread_notifications: 1,
            last_event_id: Some(String::from("evt-0001")),
            status_banner: None,
            onboarding_stage: OnboardingStage::DemoPortfolio,
        },
    };

    (snapshot, raw_review, raw_fleet, raw_strata, raw_history)
}
