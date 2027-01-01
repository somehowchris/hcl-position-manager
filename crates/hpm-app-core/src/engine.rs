//! Pure deterministic sans-IO Crux/Elm state machine ([`AppCore`]) (`ADR-031`, `SPEC-17`).
//!
//! Zero internal threads, zero `SystemTime::now()`, zero network/disk I/O inside `dispatch` —
//! every external side effect is returned as a typed [`AppEffect`] for the platform shell
//! (GPUI / `UniFFI` Tokio effect driver / `SwiftUI` / Compose) to execute!

use std::collections::HashMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::fixtures::{
    FleetProjection, HistoryDataOrigin, RawFleetRow, RawHistoryPoint, RawReviewAmounts,
    RawStrataRow, ReviewProjectionFlags, SagaTransitTotals, apply_fleet_filter_in_place,
    build_demo_bundle, build_demo_rail_map, build_empty_snapshot, compute_ttl_display,
    format_sentinel_at_risk_usdc, project_fleet_slice_partitioned, project_history_slice,
    project_review_slice, project_strata_slice, replace_fleet_row, replace_sparse_fleet_rows,
    scenario_payload,
};
use crate::format::{
    abbreviate_hex_id, format_grouped_u128, format_ttl_clock, is_valid_evm_address,
};
use crate::intel::{HclAnalysis, HclIntelCache};
use crate::link::{PairingQrPayload, PairingSession, PairingSessionState, PairingStartParams};
use crate::model::{
    BaseCurrency, ConnectivityState, ContrastMode, CvdMode, DemoScenario, DynamicTypeSize,
    ExportAuthInput, ExternalSignerTransport, FleetRowView, FleetSortBy, GuardCheckView,
    HazardItem, HistoryQueryStatus, Locale, MAX_GATE_PIN_AGE_SECS, OnboardingStage, OperatingMode,
    PairedDeviceView, PanelVisibility, PolicyPauseState, PrivacyMode, ReviewOrigin, Route,
    SentinelSeverity, SignGateInput, SignGateState, SimulationCertificateMeta, SimulationStatus,
    StatusTone, ThemeMode, TtlBand, ViewModelSnapshot, derive_verdict_for_mode,
    evaluate_export_authorization, evaluate_sign_gate,
};
use crate::notify::{HeartbeatSilenceStage, evaluate_pipeline_heartbeat};
use crate::saga::{
    BridgeSagaRecord, BridgeSagaState, OpStackWithdrawalPhase, Wave1Approval, Wave1ResimReceipt,
};
use crate::signing_journal::{
    CoSignerBrief, NonceObservation, ReconciliationOutcome, SignerSignatureChip,
    SigningIntentRecord, SigningIntentStatus, VerifiedUnsignedExecution,
    apply_reconciliation_outcome, reconcile_nonce_observation,
};
use crate::test_hooks::TestHarnessConfig;
use crate::watch::{
    CapabilityOperation, PolicyPauseVerifier, WatchActionIntent, WatchError, WatchSnapshotV1,
    project_watch_snapshot,
};

mod live_rows;
#[cfg(test)]
mod reset_tests;

// ============================================================================
// DirtySlices Bitmask (10 Coarse Slices)
// ============================================================================

/// Bit flags identifying which of the 10 coarse [`ViewModelSnapshot`] slices changed during a
/// single [`AppCore::dispatch`] call (zero `bool` fields; O(1) bitmask for `120 Hz` shells).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DirtySlices {
    /// Raw 10-bit dirty mask (`bit 0` = Review .. `bit 9` = Shell).
    pub mask: u16,
}

impl DirtySlices {
    /// Bit 0: `ReviewSlice`.
    pub const REVIEW: u16 = 1 << 0;
    /// Bit 1: `RailMapSlice`.
    pub const RAIL_MAP: u16 = 1 << 1;
    /// Bit 2: `StrataSlice`.
    pub const STRATA: u16 = 1 << 2;
    /// Bit 3: `FleetSlice`.
    pub const FLEET: u16 = 1 << 3;
    /// Bit 4: `HistorySlice`.
    pub const HISTORY: u16 = 1 << 4;
    /// Bit 5: `ScoreSlice`.
    pub const SCORE: u16 = 1 << 5;
    /// Bit 6: `SentinelSlice`.
    pub const SENTINEL: u16 = 1 << 6;
    /// Bit 7: `SagaSlice`.
    pub const SAGA: u16 = 1 << 7;
    /// Bit 8: `SigningHandoffSlice`.
    pub const SIGNING_HANDOFF: u16 = 1 << 8;
    /// Bit 9: `ShellSlice`.
    pub const SHELL: u16 = 1 << 9;
    /// All 10 slices dirty.
    pub const ALL: u16 = (1 << 10) - 1;

    /// Empty dirty mask (no slice modified).
    #[must_use]
    pub const fn empty() -> Self {
        Self { mask: 0 }
    }

    /// Marks bit(s) in `bits` dirty.
    pub const fn mark(&mut self, bits: u16) {
        self.mask |= bits & Self::ALL;
    }

    /// Returns `true` if no slice was modified.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.mask == 0
    }

    /// Returns `true` if every bit in `bits` is marked dirty.
    #[must_use]
    pub const fn contains(self, bits: u16) -> bool {
        (self.mask & bits) == bits
    }

    /// Lists canonical `snake_case` slice names for FFI / JSON inspection.
    #[must_use]
    pub fn slice_names(self) -> Vec<&'static str> {
        let pairs: [(u16, &'static str); 10] = [
            (Self::REVIEW, "review"),
            (Self::RAIL_MAP, "rail_map"),
            (Self::STRATA, "strata"),
            (Self::FLEET, "fleet"),
            (Self::HISTORY, "history"),
            (Self::SCORE, "score"),
            (Self::SENTINEL, "sentinel"),
            (Self::SAGA, "saga"),
            (Self::SIGNING_HANDOFF, "signing_handoff"),
            (Self::SHELL, "shell"),
        ];
        pairs
            .iter()
            .filter_map(|&(bit, name)| if self.contains(bit) { Some(name) } else { None })
            .collect()
    }
}

// ============================================================================
// Commands & Effects (Closed Static Enums — Zero `dyn`)
// ============================================================================

/// Payload completing a Tier-2 local `evm2` simulation request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationResultPayload {
    /// Echoed monotonic request sequence number (stale responses are dropped fail-closed!).
    pub request_seq: u64,
    /// Optional server-clock-anchored certificate (`None` if failed/blocked).
    pub certificate: Option<SimulationCertificateMeta>,
    /// Guard receipts returned by simulation.
    pub guard_checks: Vec<GuardCheckView>,
    /// Hazard items (any `blocks_approval == true` triggers Garnet `HazardSlab`).
    pub hazards: Vec<HazardItem>,
    /// Accounting Mark (`Firn`) raw smallest units.
    #[serde(with = "crate::serde_int128::i128_flex")]
    pub firn_mark_raw: i128,
    /// Realizable Exit (`Ice`) raw smallest units.
    #[serde(with = "crate::serde_int128::i128_flex")]
    pub ice_realizable_raw: i128,
    /// Optional joint realizable exit raw smallest units.
    #[serde(default, with = "crate::serde_int128::opt_i128_flex")]
    pub joint_realizable_raw: Option<i128>,
    /// Integer exit friction gap in bps.
    pub gap_bps: u32,
    /// Gas cost in base units.
    #[serde(with = "crate::serde_int128::i128_flex")]
    pub gas_cost_raw: i128,
    /// Protocol exit fee in base units.
    #[serde(with = "crate::serde_int128::i128_flex")]
    pub protocol_exit_fees_raw: i128,
    /// Slippage cost in base units.
    #[serde(with = "crate::serde_int128::i128_flex")]
    pub slippage_raw: i128,
    /// Unexplained leak in base units.
    #[serde(with = "crate::serde_int128::i128_flex")]
    pub unexplained_leak_raw: i128,
}

/// Raw history point returned by a completed `FetchHistoryAnalytics` request (`P1-10`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryPointInput {
    /// Checkpoint timestamp (Unix ms).
    pub timestamp_unix_ms: u64,
    /// Short UTC date label (e.g., `"2026-11-28"`).
    pub date_label: String,
    /// Accounting Mark (`Firn`) raw smallest units, or `None` for honest `Unpriced` break.
    #[serde(default, with = "crate::serde_int128::opt_i128_flex")]
    pub mark_raw: Option<i128>,
    /// Realizable Exit (`Ice`) raw smallest units, or `None` for honest `Unpriced` break.
    #[serde(default, with = "crate::serde_int128::opt_i128_flex")]
    pub realizable_raw: Option<i128>,
    /// Exit friction gap in bps, or `None` when unpriced.
    pub exit_gap_bps: Option<u32>,
}

/// Completed arbitrary-wallet history analytics response (`P1-10`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryQueryResultPayload {
    /// Echoed monotonic request sequence (stale responses dropped fail-closed).
    pub request_seq: u64,
    /// Exact EVM address that the returned points belong to.
    pub address: String,
    /// Lookback window in days.
    pub window_days: u16,
    /// Time-weighted return in integer bps.
    pub twr_bps: i64,
    /// Money-weighted return in integer bps.
    pub mwr_bps: i64,
    /// Pinned snapshot summary (e.g., `"base#54218400"`).
    pub snapshot_pin_label: String,
    /// Chronological checkpoints.
    pub points: Vec<HistoryPointInput>,
}

/// Raw live fleet position row hydrated from `hpm-api` `/v1/positions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveFleetRowInput {
    /// Stable position ID.
    pub id: String,
    /// Position display label.
    pub label: String,
    /// Protocol name.
    pub protocol: String,
    /// Chain slug.
    pub chain: String,
    /// Accounting Mark (`Firn`) raw smallest units.
    #[serde(with = "crate::serde_int128::i128_flex")]
    pub firn_mark_raw: i128,
    /// Realizable Exit (`Ice`) raw smallest units.
    #[serde(with = "crate::serde_int128::i128_flex")]
    pub ice_realizable_raw: i128,
    /// 24h delta raw smallest units.
    #[serde(with = "crate::serde_int128::i128_flex")]
    pub delta_24h_raw: i128,
    /// Integer exit friction gap in bps.
    pub exit_gap_bps: u32,
    /// Optional lending health factor in integer bps.
    pub health_factor_bps: Option<u32>,
    /// Whether row requires attention.
    pub needs_attention: bool,
    /// Optional exception reason.
    pub attention_reason: Option<String>,
    /// Semantic status tone.
    pub tone: StatusTone,
}

/// Live portfolio snapshot payload returned by `hpm-api` (`GET /v1/positions` + `/v1/sagas`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSnapshotPayload {
    /// Server-synchronized timestamp (Unix ms).
    pub server_now_unix_ms: u64,
    /// Pinned chain ID.
    pub chain_id: u64,
    /// Pinned chain short label.
    pub chain_label: String,
    /// Pinned block height.
    pub block_number: u64,
    /// Pinned block hash (`0x...`).
    pub block_hash: String,
    /// Live fleet rows.
    pub fleet_rows: Vec<LiveFleetRowInput>,
    /// Optional live tracked bridge sagas.
    #[serde(default)]
    pub sagas: Vec<BridgeSagaRecord>,
}

/// Journal-bound Safe multi-sig progress update (`P1-07`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigProgressParams {
    /// Target active signing intent ID.
    pub intent_id: String,
    /// Verified owner signature count observed on-chain / from Safe service.
    pub signed_count: u8,
    /// Required Safe signing threshold (`M` in `M-of-N`).
    pub threshold: u8,
    /// Proposal co-signing shelf-life deadline (Unix ms).
    pub shelf_life_unix_ms: u64,
    /// Verified signer chips (`●○` pips).
    #[serde(default)]
    pub signer_chips: Vec<SignerSignatureChip>,
    /// Optional shareable Safe co-signer brief.
    #[serde(default)]
    pub co_signer_brief: Option<CoSignerBrief>,
}

/// Responder-side `HPM-LINK/1` QR scan registration (`P1-19`, reconciles Android `RegisterHpmLinkPeer`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterLinkPeerParams {
    /// Canonical [`PairingQrPayload`] JSON scanned from the desktop workstation.
    pub qr_json: String,
    /// Local responder device ID.
    pub responder_device_id: String,
    /// Local responder label.
    pub responder_label: String,
    /// Local responder platform (`"ios"`, `"android"`).
    pub responder_platform: String,
    /// Responder ephemeral 32-byte transport public key (64 hex chars, optional `0x`).
    pub responder_pk_hex: String,
}

/// Request payload initiating a Tier-3 zero-custody external-wallet signing handoff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitiateHandoffParams {
    /// Target external zero-custody transport.
    pub transport: ExternalSignerTransport,
    /// Target wallet display name (e.g., `"Safe Mobile"`, `"Rabby"`, `"Keystone"`).
    pub wallet_name: String,
    /// Leased EOA or Safe nonce.
    pub nonce: u64,
    /// Optional Safe `safeTxHash` when signing for a Safe contract.
    pub safe_tx_hash: Option<String>,
    /// Expected `keccak256` digest of unsigned lowered calldata (`0x...`).
    pub expected_calldata_keccak: String,
    /// Approved maximum total fee ceiling in wei (decimal string).
    pub max_fee_ceiling_wei: String,
    /// Approved gas limit ceiling.
    pub gas_ceiling: u64,
}

/// Peer handshake payload advancing an `HPM-LINK/1` pairing session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkPeerHandshakeParams {
    /// Opaque peer device ID.
    pub peer_device_id: String,
    /// Human-readable peer device label.
    pub peer_label: String,
    /// Peer OS slug (`"ios"` / `"android"`).
    pub peer_platform: String,
    /// Peer 32-byte ephemeral transport public key.
    pub responder_pk: [u8; 32],
}

/// Closed command enum driving [`AppCore::dispatch`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Elm/Crux AppCommand union across all native shells"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum AppCommand {
    // --- Navigation & Shell Preferences (Tier 1) ---
    /// Switch active top-level route.
    Navigate {
        /// Destination route.
        route: Route,
    },
    /// Change appearance theme (`System` / `Light` / `Dark`).
    SetTheme {
        /// New theme mode.
        theme: ThemeMode,
    },
    /// Change color-vision-deficiency mode (`Off` / `Plus`).
    SetCvd {
        /// New CVD mode.
        cvd: CvdMode,
    },
    /// Change contrast mode (`Standard` / `More`).
    SetContrast {
        /// New contrast mode.
        contrast: ContrastMode,
    },
    /// Change Dynamic Type scale step.
    SetDynamicType {
        /// New scale step.
        dynamic_type: DynamicTypeSize,
    },
    /// Change display locale (`en-US` / `de-CH` / `pseudo`) and re-format monetary amounts.
    SetLocale {
        /// New locale.
        locale: Locale,
    },
    /// Set explicit privacy redaction mode (`Visible` / `Redacted`).
    SetPrivacyMode {
        /// New privacy mode.
        privacy: PrivacyMode,
    },
    /// Toggle between `PrivacyMode::Visible` and `PrivacyMode::Redacted`.
    TogglePrivacyMode,
    /// Set base valuation currency ticker (`USDC` / `ETH` / `cbBTC`).
    SetBaseCurrency {
        /// New currency.
        base_currency: BaseCurrency,
    },
    /// Open or close the global `Cmd/Ctrl+K` command palette.
    SetCommandPalette {
        /// Target visibility.
        visibility: PanelVisibility,
    },
    /// Update fuzzy search text inside the command palette.
    UpdateCommandPaletteQuery {
        /// Current search input.
        query: String,
    },
    /// Open or close the right forensic Inspector pane.
    SetInspector {
        /// Target visibility.
        visibility: PanelVisibility,
    },
    /// Switch deterministic demo scenario (fixture mode / snapshot CI).
    LoadDemoScenario {
        /// Scenario selector.
        scenario: DemoScenario,
    },
    /// Dismiss any non-blocking inline status banner.
    ClearStatusBanner,
    /// Transition the `< 60 s` first-run onboarding stage (`ShellSlice.onboarding_stage`).
    SetOnboardingStage {
        /// Destination onboarding stage.
        stage: OnboardingStage,
    },
    /// Connect to a live self-hosted `hpm serve` backend (`P0-01`), transitioning out of demo/unconfigured mode.
    ConnectLiveBackend {
        /// Base URL of the self-hosted `hpm-api` server (e.g., `"http://127.0.0.1:8787"`).
        api_base_url: String,
    },
    /// Disconnect from the backend, locking signing fail-closed (`Offline503`).
    DisconnectBackend {
        /// Plain-English disconnect reason.
        reason: String,
    },
    /// Explicitly enter read-only offline demo mode (`OperatingMode::DemoLocked`, signing permanently locked).
    EnterDemoMode,
    /// Exit offline demo mode back to clean [`OperatingMode::OfflineUnconfigured`].
    ExitDemoMode,
    /// Hydrate live portfolio, block pin, and saga state returned by `hpm-api`.
    HydrateLiveSnapshot(Box<LiveSnapshotPayload>),
    /// Enter read-only Watch-Only mode for an arbitrary public EVM address (`ADR-010`, `P1-01`).
    SetWatchOnlyAddress {
        /// Arbitrary `0x` + 40-hex public EVM address.
        address: String,
    },
    /// Explicitly request a fresh live portfolio/pin snapshot (`P1-01`), invalidating stale review binding.
    RefreshSnapshot,

    // --- Clock, Connectivity & Live Block Ticks ---
    /// Deterministic clock tick recomputing TTL countdowns, Saffron `<= 20s` warning, Garnet `0s`
    /// expiry, pause/silence expirations, and heartbeat silence (`P0-07`, `P2-12`).
    Tick {
        /// New monotonic Unix timestamp in milliseconds.
        now_unix_ms: u64,
    },
    /// Synchronize the authoritative server-time anchor with monotonic elapsed time (`P0-07`).
    SyncClock {
        /// Authoritative server Unix timestamp in milliseconds.
        server_now_unix_ms: u64,
        /// Current host monotonic clock reading in milliseconds.
        monotonic_elapsed_ms: u64,
    },
    /// Update backend connectivity status (`Offline503` unconditionally locks `SignGateState`).
    SetConnectivity {
        /// New connectivity state.
        connectivity: ConnectivityState,
    },
    /// Observe a new pinned canonical block head on a chain feed.
    BlockHeadObserved {
        /// Chain ID.
        chain_id: u64,
        /// Canonical block height.
        block_number: u64,
        /// Canonical block hash (`0x...`).
        block_hash: String,
        /// Observation timestamp (Unix ms).
        observed_at_unix_ms: u64,
        /// Observed feed lag (ms).
        lag_ms: u64,
    },
    /// Record an SSE `Last-Event-ID` cursor or trigger fail-closed resync invalidation.
    SseStreamResyncRequired {
        /// Reason reported by `hpm-api`.
        reason: String,
    },

    // --- Rail Map, Strata, Fleet & History Queries (Tier 1) ---
    /// Select a node in the Lonser Rail Map DAG.
    SelectRailNode {
        /// Selected node ID (or `None` to clear).
        node_id: Option<String>,
    },
    /// Toggle expansion of a nested node inside the Strata tree.
    ToggleStrataNode {
        /// Node ID.
        node_id: String,
    },
    /// Select a node in the Strata tree.
    SelectStrataNode {
        /// Selected node ID.
        node_id: Option<String>,
    },
    /// Update Fleet Ledger Wall search query, chain filter, or sort order (`< 5 ms` Tier 1).
    UpdateFleetFilter {
        /// Substring filter.
        search_query: String,
        /// Optional chain slug filter.
        chain_filter: Option<String>,
        /// Sort column.
        sort_by: FleetSortBy,
    },
    /// Toggle pinning a position row in the Fleet Ledger Wall (`P1-01`).
    ToggleFleetPin {
        /// Position identifier.
        position_id: String,
    },
    /// Query historical analytics for an arbitrary EVM wallet address (`ADR-010`).
    QueryHistoryAddress {
        /// Arbitrary `0x...` EVM address.
        address: String,
        /// Lookback window in days.
        window_days: u16,
    },
    /// Select or clear a scrubbed checkpoint index in History (`P1-01`).
    SelectHistoryPoint {
        /// Selected checkpoint index, or `None` to clear.
        index: Option<usize>,
    },
    /// Complete an in-flight `FetchHistoryAnalytics` query (drops stale `request_seq`, `P1-10`).
    HistoryQueryCompleted(Box<HistoryQueryResultPayload>),
    /// Record a failed `FetchHistoryAnalytics` query (`P1-10`).
    HistoryQueryFailed {
        /// Echoed request sequence.
        request_seq: u64,
        /// Human-readable error detail.
        detail: String,
    },

    // --- Strategy Score Live Offline HCL Editor (Tier 1 `< 5 ms`) ---
    /// Replace editor buffer and run synchronous offline `hpm-hcl` analysis (invalidates prior
    /// Review certification synchronously on any material buffer change, `P1-04`!).
    EditHclBuffer {
        /// Full updated UTF-8 HCL source text.
        buffer: String,
        /// Caret offset in UTF-16 code units.
        cursor_utf16: usize,
    },
    /// Move Strategy Score caret without changing buffer text.
    MoveHclCursor {
        /// New caret offset in UTF-16 code units.
        cursor_utf16: usize,
    },
    /// Focus the Strategy Score editor caret on a 1-based source line (`P1-01`).
    FocusScoreLine {
        /// 1-based line number.
        line: u32,
    },

    // --- Review / Local REVM Simulation (Tier 2) ---
    /// Update the 6-hex advisory caution confirmation input (`P1-01`, `P1-05`).
    UpdateDigestInput {
        /// Current operator confirmation text.
        input: String,
    },
    /// Request a fresh Tier-2 compile -> plan -> local `evm2` REVM simulation (cancels prior slot).
    RequestSimulation,
    /// Apply the result of a completed Tier-2 local `evm2` simulation (drops stale `request_seq`).
    SimulationCompleted(Box<SimulationResultPayload>),
    /// Fail an in-flight simulation request with a diagnostic reason.
    SimulationFailed {
        /// Echoed request sequence number.
        request_seq: u64,
        /// Human-readable error / RFC 9457 detail.
        detail: String,
    },

    // --- Tier-3 External-Wallet Signing Handoff (`NAT-004`, zero custody) ---
    /// Open or close the signing handoff sheet.
    SetSigningSheetVisibility {
        /// Target sheet visibility.
        visibility: PanelVisibility,
    },
    /// Select preferred external signer transport.
    SelectSignerTransport {
        /// Chosen zero-custody transport.
        transport: ExternalSignerTransport,
    },
    /// Initiate a Tier-3 external-wallet signing handoff (fails closed unless `ExportAuthorization`
    /// permits launch; emits ONLY `PersistSigningIntent` until durable commit is acknowledged!).
    InitiateSigningHandoff(Box<InitiateHandoffParams>),
    /// Acknowledge that `PersistSigningIntent` committed durably (`Durability::Immediate`) for
    /// `intent_id`, unlocking `LaunchExternalWalletHandoff` / QR / `HPM-LINK/1` dispatch (`P0-05`).
    SigningIntentPersisted {
        /// Newly committed intent ID.
        intent_id: String,
    },
    /// Report a durable journal write failure for `intent_id`, aborting launch fail-closed (`P0-05`).
    SigningIntentPersistFailed {
        /// Failed intent ID.
        intent_id: String,
        /// Storage failure detail.
        detail: String,
    },
    /// Report that launching the external wallet failed locally (prevents false pending state).
    WalletLaunchFailed {
        /// Target intent ID.
        intent_id: String,
        /// Failure detail.
        reason: String,
    },
    /// Hydrate unresolved pending intents recovered from durable `redb` journal on boot (`P0-05`).
    RestorePendingIntents {
        /// Unresolved intents ordered oldest first.
        intents: Vec<SigningIntentRecord>,
    },
    /// Production operator action ("Check transaction status"): emits `ReconcileNonceOnChain`
    /// without fabricating any on-chain evidence (`P0-04`).
    RequestSigningReconciliation {
        /// Target intent ID.
        intent_id: String,
    },
    /// Update verified multi-sig signature progress bound to the durable journal (`P1-01`, `P1-07`).
    RecordMultisigProgress(Box<MultisigProgressParams>),
    /// Request explicit same-nonce Safe replacement or cancellation (`P1-01`, `P1-07`).
    ReplaceAtSameNonce {
        /// Target active intent ID.
        intent_id: String,
        /// Operator explanation / reason.
        reason: String,
    },
    /// External wallet or user returned early / resumed from suspension — triggers `erpc` nonce check.
    SigningHandoffReturned {
        /// Active intent ID.
        intent_id: String,
        /// Optional transaction hash reported directly by the external wallet.
        reported_tx_hash: Option<String>,
    },
    /// External wallet rejected the signature request (e.g., `WC 4001`). Still requires on-chain
    /// reconciliation before permitting retry!
    SigningHandoffRejected {
        /// Active intent ID.
        intent_id: String,
        /// Wallet error code (e.g., `4001`).
        code: u32,
        /// Rejection message.
        reason: String,
    },
    /// Apply an `erpc` [`NonceObservation`] to reconcile the active signing intent (`NAT-004`).
    ReconcileSigningIntent {
        /// Target intent ID.
        intent_id: String,
        /// On-chain nonce & log observation.
        observation: Box<NonceObservation>,
    },
    /// Cancel/dismiss the active signing handoff sheet (strictly refuses clearing an unverified
    /// in-flight intent without reconciliation!).
    CancelSigningHandoff {
        /// Target intent ID.
        intent_id: String,
    },

    // --- Tier-4 Cross-Chain Bridge Saga (`NAT-006`) ---
    /// Register or track a new Bridge Saga.
    TrackBridgeSaga(Box<BridgeSagaRecord>),
    /// Transition `Wave0Pending -> SourceConfirmed`.
    SagaConfirmSource {
        /// Saga ID.
        saga_id: String,
        /// Confirmed source block height.
        src_confirmed_block: u64,
    },
    /// Transition `SourceConfirmed -> DestObservedUnfinalized` (or increment confirmations).
    SagaObserveDestUnfinalized {
        /// Saga ID.
        saga_id: String,
        /// Destination block height.
        dst_block_number: u64,
        /// Destination block hash (`0x...`).
        dst_block_hash: String,
        /// Observed delivered amount in raw smallest units.
        #[serde(with = "crate::serde_int128::u128_flex")]
        actual_delivered_amount_raw: u128,
        /// Observed confirmation count.
        confirmations: u32,
    },
    /// Roll back `DestObservedUnfinalized -> SourceConfirmed` on a destination chain reorg.
    SagaRollbackDestReorg {
        /// Saga ID.
        saga_id: String,
        /// Calm reason describing the reorg.
        reason: String,
    },
    /// Finalize `DestObservedUnfinalized -> SettledReserved` once finality depth is reached.
    SagaSettleReserved {
        /// Saga ID.
        saga_id: String,
        /// Finalized destination block hash (`0x...`).
        dst_block_hash: String,
        /// Exact delivered destination amount in raw smallest units.
        #[serde(with = "crate::serde_int128::u128_flex")]
        actual_delivered_amount_raw: u128,
        /// Verified confirmation count (`>= target_confirmations`).
        confirmations: u32,
    },
    /// Record a fresh local `evm2` Wave-1 re-simulation bound to `actual_delivered_amount`.
    SagaRecordWave1Resim {
        /// Saga ID.
        saga_id: String,
        /// Fresh destination re-simulation receipt.
        receipt: Box<Wave1ResimReceipt>,
    },
    /// Explicitly approve Wave 1 (fails closed without fresh matching re-simulation!).
    SagaApproveWave1 {
        /// Saga ID.
        saga_id: String,
        /// Confirmed approval digest.
        approval_digest: String,
    },
    /// Complete Wave 1 (`Wave1Approved -> Completed`).
    SagaComplete {
        /// Saga ID.
        saga_id: String,
        /// Canonical destination Wave-1 tx hash.
        wave1_tx_hash: String,
    },
    /// Request fresh Wave-1 destination re-simulation for `saga_id` (`P1-01`, `P1-13`).
    ResimulateSagaWave1 {
        /// Target saga ID.
        saga_id: String,
    },
    /// Bind the verified Wave-1 destination execution directly into Review Desk (`P0-06`).
    PrepareSagaWave1Review {
        /// Target saga ID.
        saga_id: String,
    },
    /// Advance an OP Stack 3-signature withdrawal phase with verified chain evidence (`P1-01`, `P1-15`).
    TransitionOpStackPhase {
        /// Target OP Stack withdrawal saga ID.
        saga_id: String,
        /// Next canonical OP Stack phase (`Initiate`, `Prove`, `Finalize`, `ProofInvalidated`).
        next_phase: OpStackWithdrawalPhase,
        /// Verified on-chain tx hash (`0x` + 64 hex) for `Initiate`/`Prove`/`Finalize`.
        #[serde(default)]
        tx_hash: Option<String>,
        /// Optional observed block height.
        #[serde(default)]
        evidence_block: Option<u64>,
    },
    /// Demo-only deterministic saga progression (`OperatingMode::DemoLocked` only, `P1-01`).
    AdvanceSagaDemo {
        /// Target demo saga ID.
        saga_id: String,
    },
    /// Select a saga in the `PearlChain` tracker.
    SelectSaga {
        /// Focused saga ID.
        saga_id: Option<String>,
    },

    // --- ExEx Sentinel Shield (`SPEC-14`) ---
    /// Prepare a transaction-bound emergency exit for a specific Sentinel alert (`P0-06`).
    PrepareSentinelExit {
        /// Target Sentinel alert event ID.
        event_id: String,
    },
    /// Acknowledge a Sentinel threat alert (stops repeat wrist haptics; NEVER clears unresolved risk!).
    AcknowledgeSentinelAlert {
        /// Target event ID.
        event_id: String,
    },
    /// Mark a Sentinel threat resolved after verified on-chain exit or Guardian settlement (`P1-16`).
    ResolveSentinelAlert {
        /// Target event ID.
        event_id: String,
        /// Optional verified settlement transaction hash.
        #[serde(default)]
        resolution_tx_hash: Option<String>,
        /// Resolution explanation.
        note: String,
    },
    /// Locally silence a non-critical Sentinel alert for `duration_secs` (refuses unresolved Critical!).
    SilenceSentinelAlert {
        /// Target event ID.
        event_id: String,
        /// Silence window in seconds.
        duration_secs: u64,
    },
    /// Pause an off-chain automation policy (`disarm-only`, scoped to `(policy_id, position_id)`,
    /// enters `PendingConfirmation` until confirmed!).
    PauseAutomationPolicy {
        /// Policy ID.
        policy_id: String,
        /// Optional concrete single position ID scope (`P1-18`).
        #[serde(default)]
        position_id: Option<String>,
        /// Pause duration in seconds.
        pause_ttl_secs: u64,
    },
    /// Confirm remote policy pause acknowledgment from companion / Guardian daemon (`P0-08`).
    PolicyPauseConfirmed {
        /// Policy ID.
        policy_id: String,
        /// Optional single position scope.
        #[serde(default)]
        position_id: Option<String>,
        /// Authoritative pause expiry timestamp (Unix ms).
        paused_until_unix_ms: u64,
    },
    /// Record failed remote policy pause acknowledgment (`P0-08`).
    PolicyPauseFailed {
        /// Policy ID.
        policy_id: String,
        /// Optional single position scope.
        #[serde(default)]
        position_id: Option<String>,
        /// Failure detail.
        reason: String,
    },
    /// Record an observed alert-pipeline heartbeat (`P1-17`).
    RecordHeartbeat {
        /// Observed heartbeat timestamp (Unix ms).
        observed_at_unix_ms: u64,
    },
    /// Toggle waking the operator on Guardian-handled saves (`P1-01`).
    ToggleWakeOnHandledGuardian,
    /// Demo-only helper simulating pipeline heartbeat silence (`DemoLocked` only, `P1-01`).
    SimulateHeartbeatSilence {
        /// Simulated elapsed silence seconds (`599`, `600`, `86400`, ...).
        elapsed_secs: u64,
    },

    // --- Watch Companion Intents (`NAT-007`, zero custody) ---
    /// Dispatch a narrow, zero-custody [`WatchActionIntent`] received from watchOS.
    DispatchWatchAction(Box<WatchActionIntent>),

    // --- Cross-Ecosystem `HPM-LINK/1` Continuity (`NAT-009`) ---
    /// Start an `HPM-LINK/1` initiator pairing session and emit a QR code payload.
    StartLinkPairing(Box<PairingStartParams>),
    /// Responder-side registration of a scanned desktop `HPM-LINK/1` QR payload (`P1-01`, `P1-19`).
    RegisterHpmLinkPeer(Box<RegisterLinkPeerParams>),
    /// Accept a peer's ephemeral public key and derive the 6-char visual BLAKE3 SAS.
    AcceptLinkPeerHandshake(Box<LinkPeerHandshakeParams>),
    /// Confirm the operator verified the 6-char visual SAS on both devices.
    ConfirmLinkSas {
        /// 6-hex SAS confirmed by the operator.
        sas_code: String,
    },
    /// Revoke the active `HPM-LINK/1` pairing session.
    RevokeLinkSession,
}

/// Closed typed side-effect enum emitted by [`AppCore::dispatch`] (strictly RPC-only `ADR-001`,
/// strictly zero custody `INV-CLI-06`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed sans-IO AppEffect union executed strictly by platform shells"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum AppEffect {
    /// Cancel a superseded in-flight Tier-2 async request.
    CancelRequest {
        /// Monotonic request sequence to cancel.
        request_seq: u64,
    },
    /// Execute local `POST /v1/simulate` against self-hosted `hpm-api`.
    SimulateStrategy {
        /// Monotonic request sequence number.
        request_seq: u64,
        /// Logical HCL source file path.
        file_path: String,
        /// BLAKE3 hex digest of the HCL source buffer.
        source_blake3_hex: String,
        /// Full HCL source text bound to `source_blake3_hex` for `/v1/compile` -> `/v1/plan` -> `/v1/simulate`.
        #[serde(default)]
        hcl_source: String,
    },
    /// Execute a Sentinel incident-bound emergency exit simulation (`P0-06`).
    SimulateSentinelExit {
        /// Monotonic request sequence number.
        request_seq: u64,
        /// Target Sentinel alert event ID.
        event_id: String,
        /// Target protected policy ID.
        policy_id: String,
        /// Chain ID where exit executes.
        chain_id: u64,
    },
    /// Refresh live portfolio positions, sagas, and pinned block head from `hpm-api`.
    RefreshPortfolioSnapshot {
        /// Monotonic request sequence number.
        request_seq: u64,
    },
    /// Request an explicit same-nonce Safe replacement/cancellation transaction (`P1-07`).
    RequestSameNonceReplacement {
        /// Superseded signing intent ID.
        intent_id: String,
        /// Chain ID.
        chain_id: u64,
        /// Submitter / Safe address.
        submitter: String,
        /// Exact nonce to replace.
        nonce: u64,
        /// Operator replacement reason.
        reason: String,
    },
    /// Query historical arbitrary-wallet analytics via self-hosted `erpc` / `hpm-api` (`ADR-010`).
    FetchHistoryAnalytics {
        /// Monotonic request sequence number.
        request_seq: u64,
        /// Queried EVM address.
        address: String,
        /// Lookback window in days.
        window_days: u16,
    },
    /// Re-open SSE `/v1/events` stream and reload snapshots after `stream.resync_required`.
    ResyncSseStream {
        /// Optional previous cursor.
        last_event_id: Option<String>,
    },
    /// Persist an unsigned [`SigningIntentRecord`] to durable `redb` (`Durability::Immediate`)
    /// **BEFORE** launching any external wallet!
    PersistSigningIntent(Box<SigningIntentRecord>),
    /// Launch the external zero-custody wallet app / WC v2 request / ERC-4527 QR / `HPM-LINK/1`.
    LaunchExternalWalletHandoff {
        /// Intent ID already persisted via `PersistSigningIntent`.
        intent_id: String,
        /// Selected zero-custody transport.
        transport: ExternalSignerTransport,
        /// Target wallet display label.
        wallet_name: String,
        /// Short 6-hex anti-phishing `approval_digest` tail.
        approval_digest_short: String,
        /// Certificate expiration timestamp (Unix ms).
        expires_at_unix_ms: u64,
    },
    /// Query `erpc` for EOA `eth_getTransactionCount(pending)` / `find_tx_by_nonce` or Safe
    /// `nonce()` + `ExecutionSuccess` logs (`NAT-004`).
    ReconcileNonceOnChain {
        /// Intent ID to reconcile.
        intent_id: String,
        /// Target chain ID.
        chain_id: u64,
        /// Submitter / Safe address.
        submitter: String,
        /// Leased nonce.
        nonce: u64,
        /// Optional Safe `safeTxHash`.
        safe_tx_hash: Option<String>,
    },
    /// Push updated Dynamic Island (`ActivityKit`) / Android 16 `ProgressStyle` live state.
    UpdateLiveActivity {
        /// Activity kind (`"signing_handoff"`, `"bridge_saga"`, `"sentinel_threat"`).
        kind: String,
        /// Entity identifier.
        entity_id: String,
        /// Concise status headline (zero PII / zero raw addresses).
        status_label: String,
        /// Semantic tone.
        tone: StatusTone,
        /// Optional 6-hex digest tail (signing handoff).
        digest_short: Option<String>,
    },
    /// Request fresh local `evm2` Wave-1 re-simulation sized to `actual_delivered_amount`.
    RequestWave1Resimulation {
        /// Target bridge saga ID.
        saga_id: String,
        /// Destination chain ID.
        dst_chain_id: u64,
        /// Finalized destination block hash.
        dst_block_hash: String,
        /// Exact delivered amount (decimal string for lossless JSON).
        actual_delivered_amount_raw: String,
    },
    /// Push bounded `<= 16 KiB` `WatchSnapshotV1` to paired watchOS companion (`NAT-007`).
    PushWatchSnapshot(Box<WatchSnapshotV1>),
    /// Forward an authenticated, disarm-only policy pause request to the local guardian daemon.
    PausePolicyRemote {
        /// Target off-chain policy ID.
        policy_id: String,
        /// Concrete single position ID scope, when bound (`P1-18`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        position_id: Option<String>,
        /// Pause duration in seconds.
        pause_ttl_secs: u64,
    },
    /// Emit an Apple `NSUserActivity` companion handoff event (zero PII / zero secrets).
    EmitCompanionHandoff {
        /// Canonical `NSUserActivity` type.
        activity_type: String,
        /// Opaque entity identifier.
        entity_id: String,
    },
    /// Present a freshly generated `HPM-LINK/1` pairing QR payload in the shell.
    DisplayLinkPairingQr(Box<PairingQrPayload>),
    /// Deliver an E2EE `HPM-LINK/1` signing handoff over local LAN mDNS or self-hosted relay.
    SendLinkHandoff {
        /// Active `HPM-LINK/1` session ID.
        session_id: String,
        /// Outbound monotonic sequence number.
        seq: u64,
        /// Associated unsigned signing intent ID.
        intent_id: String,
    },
}

/// Output returned by every [`AppCore::dispatch`] invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchOutput {
    /// Ordered typed side effects for the platform shell to execute asynchronously.
    pub effects: Vec<AppEffect>,
    /// Bitmask of the 10 coarse [`ViewModelSnapshot`] slices mutated by this dispatch.
    pub dirty: DirtySlices,
    /// Global monotonic revision after applying the command.
    pub revision: u64,
}

// ============================================================================
// AppCore Sans-IO Reducer
// ============================================================================

/// Per-saga incremental contribution to [`SagaSlice`] counts and USDC transit totals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SagaContribution {
    active: u32,
    awaiting_wave1: u32,
    in_transit_usdc_raw: u128,
    awaiting_wave1_usdc_raw: u128,
}

impl SagaContribution {
    fn of(saga: &BridgeSagaRecord) -> Self {
        let active = u32::from(saga.state.is_active());
        let awaiting_wave1 = u32::from(matches!(
            saga.state,
            BridgeSagaState::SettledReserved | BridgeSagaState::Wave1ResimRequired
        ));
        let (in_transit_usdc_raw, awaiting_wave1_usdc_raw) =
            if saga.asset_symbol.eq_ignore_ascii_case("USDC") && saga.asset_decimals == 6 {
                let amt = saga
                    .actual_delivered_amount_raw
                    .unwrap_or(saga.expected_amount_raw);
                match saga.state {
                    BridgeSagaState::Wave0Pending
                    | BridgeSagaState::SourceConfirmed
                    | BridgeSagaState::DestObservedUnfinalized => (amt, 0),
                    BridgeSagaState::SettledReserved
                    | BridgeSagaState::Wave1ResimRequired
                    | BridgeSagaState::Wave1Approved
                    | BridgeSagaState::RecoverableCustodyHold => (0, amt),
                    BridgeSagaState::Completed => (0, 0),
                }
            } else {
                (0, 0)
            };
        Self {
            active,
            awaiting_wave1,
            in_transit_usdc_raw,
            awaiting_wave1_usdc_raw,
        }
    }
}

/// Incremental O(1) saga aggregate counters synchronized with `snapshot.saga.sagas`.
///
/// Falls back automatically to a full recompute if any saturating `u32`/`u128` boundary is hit,
/// guaranteeing 100% mathematical parity with [`crate::saga::summarize_usdc_saga_balances`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SagaCounters {
    active_count: u32,
    awaiting_wave1_count: u32,
    in_transit_usdc_raw: u128,
    awaiting_wave1_usdc_raw: u128,
    saturated: bool,
}

impl SagaCounters {
    fn from_sagas(sagas: &[BridgeSagaRecord]) -> Self {
        let mut out = Self::default();
        for saga in sagas {
            out.add(SagaContribution::of(saga));
        }
        out
    }

    const fn transit_totals(self) -> SagaTransitTotals {
        SagaTransitTotals {
            in_transit_usdc_raw: self.in_transit_usdc_raw,
            awaiting_wave1_usdc_raw: self.awaiting_wave1_usdc_raw,
        }
    }

    const fn add(&mut self, contrib: SagaContribution) {
        if let Some(v) = self.active_count.checked_add(contrib.active) {
            self.active_count = v;
        } else {
            self.active_count = u32::MAX;
            self.saturated = true;
        }
        if let Some(v) = self
            .awaiting_wave1_count
            .checked_add(contrib.awaiting_wave1)
        {
            self.awaiting_wave1_count = v;
        } else {
            self.awaiting_wave1_count = u32::MAX;
            self.saturated = true;
        }
        if let Some(v) = self
            .in_transit_usdc_raw
            .checked_add(contrib.in_transit_usdc_raw)
        {
            self.in_transit_usdc_raw = v;
        } else {
            self.in_transit_usdc_raw = u128::MAX;
            self.saturated = true;
        }
        if let Some(v) = self
            .awaiting_wave1_usdc_raw
            .checked_add(contrib.awaiting_wave1_usdc_raw)
        {
            self.awaiting_wave1_usdc_raw = v;
        } else {
            self.awaiting_wave1_usdc_raw = u128::MAX;
            self.saturated = true;
        }
    }

    const fn try_replace(&mut self, old: SagaContribution, new: SagaContribution) -> bool {
        if self.saturated {
            return false;
        }
        let Some(sub_active) = self.active_count.checked_sub(old.active) else {
            return false;
        };
        let Some(next_active) = sub_active.checked_add(new.active) else {
            return false;
        };
        let Some(sub_awaiting) = self.awaiting_wave1_count.checked_sub(old.awaiting_wave1) else {
            return false;
        };
        let Some(next_awaiting) = sub_awaiting.checked_add(new.awaiting_wave1) else {
            return false;
        };
        let Some(sub_in_transit) = self
            .in_transit_usdc_raw
            .checked_sub(old.in_transit_usdc_raw)
        else {
            return false;
        };
        let Some(next_in_transit) = sub_in_transit.checked_add(new.in_transit_usdc_raw) else {
            return false;
        };
        let Some(sub_awaiting_raw) = self
            .awaiting_wave1_usdc_raw
            .checked_sub(old.awaiting_wave1_usdc_raw)
        else {
            return false;
        };
        let Some(next_awaiting_raw) = sub_awaiting_raw.checked_add(new.awaiting_wave1_usdc_raw)
        else {
            return false;
        };
        self.active_count = next_active;
        self.awaiting_wave1_count = next_awaiting;
        self.in_transit_usdc_raw = next_in_transit;
        self.awaiting_wave1_usdc_raw = next_awaiting_raw;
        true
    }
}

fn build_saga_index(sagas: &[BridgeSagaRecord]) -> HashMap<String, usize> {
    let mut index = HashMap::with_capacity(sagas.len());
    for (idx, saga) in sagas.iter().enumerate() {
        index
            .entry(String::from(saga.saga_id.as_str()))
            .or_insert(idx);
    }
    index
}

#[derive(Debug, PartialEq, Eq)]
enum FleetHydration {
    Supplied,
    Unchanged,
    Single { index: usize, row: Box<RawFleetRow> },
}

/// Shared headless sans-IO application engine (`ADR-031`, `SPEC-17`).
///
/// Construct via [`AppCore::new`] (clean empty state), [`AppCore::with_fixture_demo`] (realistic
/// offline Glacier Ledger dataset), or [`AppCore::from_env`] (dispatches to fixture demo when
/// `HPM_TEST_FIXTURE_MODE=1`).
#[derive(Debug)]
pub struct AppCore {
    snapshot: ViewModelSnapshot,
    raw_review: RawReviewAmounts,
    raw_fleet: Vec<RawFleetRow>,
    hidden_fleet_rows: Vec<FleetRowView>,
    // (query prefix bytes, rows already hidden before a prefix extension).
    fleet_filter_prefix: Option<(usize, usize)>,
    // Even an empty fleet needs a first live projection after bootstrap or a mode reset.
    live_fleet_projected: bool,
    raw_strata: Vec<RawStrataRow>,
    strata_index: HashMap<String, usize>,
    raw_history: Vec<RawHistoryPoint>,
    intel_cache: HclIntelCache,
    score_synced_cursor: Option<usize>,
    saga_index: HashMap<String, usize>,
    saga_counters: SagaCounters,
    saga_display_key: (Locale, PrivacyMode),
    link_session: Option<PairingSession>,
    pause_verifier: Option<PolicyPauseVerifier>,
    next_request_seq: u64,
    active_sim_seq: Option<u64>,
    active_sim_source_hash: Option<String>,
    pending_sim_origin: Option<ReviewOrigin>,
    active_history_seq: Option<u64>,
    heartbeat_warned_stage: Option<HeartbeatSilenceStage>,
    pending_recovery_intents: Vec<SigningIntentRecord>,
    next_intent_seq: u64,
    pause_capability_nonce: u64,
}

impl AppCore {
    /// Creates a clean, empty, deterministic [`AppCore`] in [`OperatingMode::OfflineUnconfigured`].
    #[must_use]
    pub fn new(config: TestHarnessConfig) -> Self {
        let snapshot = build_empty_snapshot(&config);
        let saga_display_key = (snapshot.shell.locale, snapshot.shell.privacy);
        Self {
            snapshot,
            raw_review: RawReviewAmounts::empty(),
            raw_fleet: Vec::new(),
            hidden_fleet_rows: Vec::new(),
            fleet_filter_prefix: None,
            live_fleet_projected: false,
            raw_strata: Vec::new(),
            strata_index: HashMap::new(),
            raw_history: Vec::new(),
            intel_cache: HclIntelCache::new(),
            score_synced_cursor: None,
            saga_index: HashMap::new(),
            saga_counters: SagaCounters::default(),
            saga_display_key,
            link_session: None,
            pause_verifier: None,
            next_request_seq: 1,
            active_sim_seq: None,
            active_sim_source_hash: None,
            pending_sim_origin: None,
            active_history_seq: None,
            heartbeat_warned_stage: None,
            pending_recovery_intents: Vec::new(),
            next_intent_seq: 1,
            pause_capability_nonce: 1,
        }
    }

    /// Creates a production [`AppCore`] bound to a live self-hosted `hpm-api` backend
    /// ([`OperatingMode::Live`], zero fixture data, `fixture_mode = false`).
    #[must_use]
    pub fn with_live_backend(config: TestHarnessConfig, api_base_url: String) -> Self {
        let mut core = Self::new(TestHarnessConfig {
            fixture_mode: false,
            ..config
        });
        core.snapshot.shell.operating_mode = OperatingMode::Live;
        core.snapshot.shell.fixture_mode = false;
        core.snapshot.shell.connectivity = ConnectivityState::Online;
        core.snapshot.shell.api_base_url = Some(api_base_url);
        core.snapshot.shell.onboarding_stage = OnboardingStage::PairedReady;
        let mut dirty = DirtySlices::empty();
        core.recompute_review_gate(&mut dirty);
        core
    }

    /// Installs a cryptographic [`PolicyPauseVerifier`] used to authenticate Watch pause
    /// capabilities before emitting `PausePolicyRemote` (`P0-08`).
    pub fn configure_pause_verifier(&mut self, verifier: PolicyPauseVerifier) {
        self.pause_verifier = Some(verifier);
    }

    /// Creates a deterministic [`AppCore`] preloaded with realistic Glacier Ledger demo fixtures
    /// ([`OperatingMode::DemoLocked`] — outbound signing permanently locked!).
    ///
    /// Strictly uses synthetic RFC/test addresses (`0x1111…`, `0x2222…`) — zero held-out addresses!
    #[must_use]
    pub fn with_fixture_demo(config: TestHarnessConfig) -> Self {
        let mut intel_cache = HclIntelCache::new();
        let (snapshot, raw_review, raw_fleet, raw_strata, raw_history) =
            build_demo_bundle(&config, &mut intel_cache);
        let score_synced_cursor = intel_cache.cached_clamped_cursor();
        let saga_index = build_saga_index(&snapshot.saga.sagas);
        let saga_counters = SagaCounters::from_sagas(&snapshot.saga.sagas);
        let saga_display_key = (snapshot.shell.locale, snapshot.shell.privacy);
        let strata_index = rebuild_strata_index(&raw_strata);
        Self {
            snapshot,
            raw_review,
            raw_fleet,
            hidden_fleet_rows: Vec::new(),
            fleet_filter_prefix: None,
            live_fleet_projected: false,
            raw_strata,
            strata_index,
            raw_history,
            intel_cache,
            score_synced_cursor,
            saga_index,
            saga_counters,
            saga_display_key,
            link_session: None,
            pause_verifier: None,
            next_request_seq: 1,
            active_sim_seq: None,
            active_sim_source_hash: None,
            pending_sim_origin: None,
            active_history_seq: None,
            heartbeat_warned_stage: None,
            pending_recovery_intents: Vec::new(),
            next_intent_seq: 1,
            pause_capability_nonce: 1,
        }
    }

    /// Reads all 9 `HPM_TEST_*` env vars via [`TestHarnessConfig::from_env`] and starts in fixture
    /// demo mode when `HPM_TEST_FIXTURE_MODE=1` (or clean mode otherwise).
    #[must_use]
    pub fn from_env() -> Self {
        let cfg = TestHarnessConfig::from_env();
        if cfg.fixture_mode {
            Self::with_fixture_demo(cfg)
        } else {
            Self::new(cfg)
        }
    }

    /// Borrows the current immutable [`ViewModelSnapshot`] with zero allocations or clones.
    #[must_use]
    pub const fn snapshot(&self) -> &ViewModelSnapshot {
        &self.snapshot
    }

    /// Returns the current global monotonic revision counter.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.snapshot.revision
    }

    /// Borrows the single authoritative fail-closed [`SignGateState`].
    #[must_use]
    pub const fn sign_gate(&self) -> &SignGateState {
        &self.snapshot.review.sign_gate
    }

    /// Returns the active snapshot serialized as compact JSON.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if serialization fails.
    pub fn snapshot_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(&self.snapshot)
    }

    /// Serializes a single named coarse slice (`"review"`, `"rail_map"`, `"strata"`, `"fleet"`,
    /// `"history"`, `"score"`, `"sentinel"`, `"saga"`, `"signing_handoff"`, `"shell"`) as compact JSON.
    /// Returns `None` if `slice_name` is unrecognized.
    #[must_use]
    pub fn slice_json(&self, slice_name: &str) -> Option<Result<String, serde_json::Error>> {
        match slice_name {
            "review" => Some(serde_json::to_string(&self.snapshot.review)),
            "rail_map" => Some(serde_json::to_string(&self.snapshot.rail_map)),
            "strata" => Some(serde_json::to_string(&self.snapshot.strata)),
            "fleet" => Some(serde_json::to_string(&self.snapshot.fleet)),
            "history" => Some(serde_json::to_string(&self.snapshot.history)),
            "score" => Some(serde_json::to_string(&self.snapshot.score)),
            "sentinel" => Some(serde_json::to_string(&self.snapshot.sentinel)),
            "saga" => Some(serde_json::to_string(&self.snapshot.saga)),
            "signing_handoff" => Some(serde_json::to_string(&self.snapshot.signing_handoff)),
            "shell" => Some(serde_json::to_string(&self.snapshot.shell)),
            _ => None,
        }
    }

    /// Runs instant synchronous `< 5 ms` offline HCL analysis on `source` using the internal cache
    /// without mutating `ScoreSlice`.
    pub fn analyze_hcl_ad_hoc(&mut self, source: &str) -> HclAnalysis {
        let path = String::from(self.snapshot.score.file_path.as_str());
        self.intel_cache
            .analyze(&path, source, self.snapshot.score.document_version, 0)
    }

    /// Projects and strictly encodes [`WatchSnapshotV1`] (`<= 16,384` bytes, pruned deterministically
    /// if needed) ready for `WatchConnectivity` / App Group sync (`NAT-007`).
    ///
    /// # Errors
    ///
    /// Returns [`WatchError::WatchSnapshotTooLarge`] if even a pruned payload exceeds `16,384` bytes.
    pub fn export_watch_snapshot_v1(&self) -> Result<Vec<u8>, WatchError> {
        let projected = project_watch_snapshot(&self.snapshot, Some(self.pause_capability_nonce));
        projected.encode_json_pruned()
    }

    /// Projects an in-memory [`WatchSnapshotV1`] struct.
    #[must_use]
    pub fn project_watch_snapshot_v1(&self) -> WatchSnapshotV1 {
        project_watch_snapshot(&self.snapshot, Some(self.pause_capability_nonce))
    }

    /// Drop the live portfolio's bridge records before switching sources. Ordinary
    /// partial snapshots must keep them, including when the saga endpoint is down.
    /// This also retires any open bridge review without touching unrelated plans.
    #[must_use]
    pub fn discard_portfolio_sagas(&mut self) -> DispatchOutput {
        let mut dirty = DirtySlices::empty();
        if self.snapshot.shell.operating_mode != OperatingMode::DemoLocked {
            // A rejected receipt can leave the old saga ID and amounts in the shell.
            if let Some(banner) = &self.snapshot.shell.status_banner
                && self
                    .saga_index
                    .keys()
                    .any(|id| !id.is_empty() && banner.contains(id))
            {
                self.snapshot.shell.status_banner = None;
                dirty.mark(DirtySlices::SHELL);
            }
            self.snapshot.saga.sagas.clear();
            self.snapshot.saga.selected_saga_id = None;
            self.saga_index.clear();
            if self.refresh_saga_counters() {
                dirty.mark(DirtySlices::FLEET);
            }
            dirty.mark(DirtySlices::SAGA);
            if matches!(
                self.snapshot.review.review_origin,
                ReviewOrigin::SagaWave1 { .. } | ReviewOrigin::OpStackStep { .. }
            ) {
                self.raw_review = RawReviewAmounts::empty();
                self.snapshot.review = build_empty_snapshot(&TestHarnessConfig {
                    frozen_clock_ms: Some(self.snapshot.shell.now_unix_ms),
                    locale: Some(self.snapshot.shell.locale),
                    ..TestHarnessConfig::default()
                })
                .review;
                self.recompute_review_gate(&mut dirty);
            }
            self.bump_revisions(dirty);
        }
        DispatchOutput {
            effects: Vec::new(),
            dirty,
            revision: self.snapshot.revision,
        }
    }

    /// Pure deterministic state transition entry point (`AppCommand -> DispatchOutput`).
    pub fn dispatch(&mut self, cmd: AppCommand) -> DispatchOutput {
        self.dispatch_with_fleet_filter_delta(cmd).0
    }

    /// Dispatch as usual and report the previous Fleet revision if only its filter
    /// controls were touched. A shell mirroring that revision can keep its rows,
    /// including their order, and copy just the search query and chain filter.
    /// Saturated revisions cannot establish continuity.
    pub fn dispatch_with_fleet_filter_delta(
        &mut self,
        cmd: AppCommand,
    ) -> (DispatchOutput, Option<u64>) {
        let previous = self.snapshot.slice_revs.fleet_rev;
        let mut filter_only = false;
        let out = self.dispatch_inner(cmd, &mut filter_only, FleetHydration::Supplied);
        (
            out,
            (filter_only && previous != u64::MAX).then_some(previous),
        )
    }

    /// Apply a compact refresh with at most one changed source row.
    /// Return `None` without mutation if the command needs a full decode.
    pub fn dispatch_compact_live_fleet(
        &mut self,
        header: Box<LiveSnapshotPayload>,
        rows_json: &str,
    ) -> Option<DispatchOutput> {
        if !self.live_fleet_projected || !header.fleet_rows.is_empty() || !header.sagas.is_empty() {
            return None;
        }
        let hydration = live_rows::check(&self.raw_fleet, rows_json)?;
        Some(self.dispatch_inner(
            AppCommand::HydrateLiveSnapshot(header),
            &mut false,
            hydration,
        ))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "authoritative single-point switch dispatching closed AppCommand variants"
    )]
    fn dispatch_inner(
        &mut self,
        cmd: AppCommand,
        filter_only: &mut bool,
        hydration: FleetHydration,
    ) -> DispatchOutput {
        let mut dirty = DirtySlices::empty();
        let mut effects = Vec::new();

        match cmd {
            AppCommand::Navigate { route } => {
                if self.snapshot.shell.route != route {
                    self.snapshot.shell.route = route;
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::SetTheme { theme } => {
                if self.snapshot.shell.theme != theme {
                    self.snapshot.shell.theme = theme;
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::SetCvd { cvd } => {
                if self.snapshot.shell.cvd != cvd {
                    self.snapshot.shell.cvd = cvd;
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::SetContrast { contrast } => {
                if self.snapshot.shell.contrast != contrast {
                    self.snapshot.shell.contrast = contrast;
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::SetDynamicType { dynamic_type } => {
                if self.snapshot.shell.dynamic_type != dynamic_type {
                    self.snapshot.shell.dynamic_type = dynamic_type;
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::SetLocale { locale } => {
                if self.snapshot.shell.locale != locale {
                    self.snapshot.shell.locale = locale;
                    self.reformat_monetary_slices(&mut dirty);
                    dirty.mark(DirtySlices::SHELL);
                    effects.push(AppEffect::PushWatchSnapshot(Box::new(
                        self.project_watch_snapshot_v1(),
                    )));
                }
            }
            AppCommand::SetPrivacyMode { privacy } => {
                if self.snapshot.shell.privacy != privacy {
                    self.snapshot.shell.privacy = privacy;
                    self.reformat_monetary_slices(&mut dirty);
                    dirty.mark(DirtySlices::SHELL);
                    effects.push(AppEffect::PushWatchSnapshot(Box::new(
                        self.project_watch_snapshot_v1(),
                    )));
                }
            }
            AppCommand::TogglePrivacyMode => {
                self.snapshot.shell.privacy = match self.snapshot.shell.privacy {
                    PrivacyMode::Visible => PrivacyMode::Redacted,
                    PrivacyMode::Redacted => PrivacyMode::Visible,
                };
                self.reformat_monetary_slices(&mut dirty);
                dirty.mark(DirtySlices::SHELL);
                effects.push(AppEffect::PushWatchSnapshot(Box::new(
                    self.project_watch_snapshot_v1(),
                )));
            }
            AppCommand::SetBaseCurrency { base_currency } => {
                if self.snapshot.shell.base_currency != base_currency {
                    self.snapshot.shell.base_currency = base_currency;
                    dirty.mark(DirtySlices::SHELL);
                    effects.push(AppEffect::PushWatchSnapshot(Box::new(
                        self.project_watch_snapshot_v1(),
                    )));
                }
            }
            AppCommand::SetCommandPalette { visibility } => {
                if self.snapshot.shell.command_palette != visibility {
                    self.snapshot.shell.command_palette = visibility;
                    if visibility == PanelVisibility::Closed {
                        self.snapshot.shell.command_palette_query.clear();
                    }
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::UpdateCommandPaletteQuery { query } => {
                if self.snapshot.shell.command_palette_query != query {
                    self.snapshot.shell.command_palette_query = query;
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::SetInspector { visibility } => {
                if self.snapshot.shell.inspector != visibility {
                    self.snapshot.shell.inspector = visibility;
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::LoadDemoScenario { scenario } => {
                if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                    self.apply_demo_scenario(scenario, &mut dirty);
                } else {
                    self.snapshot.shell.status_banner = Some(String::from(
                        "Demo scenarios are disabled outside Demo mode.",
                    ));
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::ClearStatusBanner => {
                if self.snapshot.shell.status_banner.take().is_some() {
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::SetOnboardingStage { stage } => {
                self.handle_set_onboarding_stage(stage, &mut dirty);
            }
            AppCommand::ConnectLiveBackend { api_base_url } => {
                self.handle_connect_live_backend(&api_base_url, &mut dirty, &mut effects);
            }
            AppCommand::DisconnectBackend { reason } => {
                self.snapshot.shell.connectivity = ConnectivityState::Offline503;
                self.snapshot.shell.status_banner = Some(reason);
                self.refresh_block_pin_age();
                self.recompute_review_gate(&mut dirty);
                dirty.mark(DirtySlices::SHELL);
            }
            AppCommand::EnterDemoMode => {
                self.handle_enter_demo_mode(&mut dirty);
            }
            AppCommand::ExitDemoMode => {
                self.handle_exit_demo_mode(&mut dirty);
            }
            AppCommand::HydrateLiveSnapshot(payload) => {
                self.handle_hydrate_live_snapshot(*payload, hydration, &mut dirty, &mut effects);
            }
            AppCommand::SetWatchOnlyAddress { address } => {
                self.handle_set_watch_only_address(&address, &mut dirty, &mut effects);
            }
            AppCommand::RefreshSnapshot => {
                self.handle_refresh_snapshot(&mut dirty, &mut effects);
            }

            // --- Clock, Connectivity & Live Blocks ---
            AppCommand::Tick { now_unix_ms } => {
                self.handle_tick(now_unix_ms, &mut dirty, &mut effects);
            }
            AppCommand::SyncClock {
                server_now_unix_ms,
                monotonic_elapsed_ms,
            } => {
                self.snapshot.shell.clock_anchor_server_ms = Some(server_now_unix_ms);
                self.snapshot.shell.clock_anchor_monotonic_ms = Some(monotonic_elapsed_ms);
                dirty.mark(DirtySlices::SHELL);
                self.handle_tick(server_now_unix_ms, &mut dirty, &mut effects);
            }
            AppCommand::SetConnectivity { connectivity } => {
                if self.snapshot.shell.connectivity != connectivity {
                    self.snapshot.shell.connectivity = connectivity;
                    self.refresh_block_pin_age();
                    self.recompute_review_gate(&mut dirty);
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::BlockHeadObserved {
                chain_id,
                block_number,
                block_hash,
                observed_at_unix_ms,
                lag_ms,
            } => {
                self.handle_block_head_observed(
                    chain_id,
                    block_number,
                    &block_hash,
                    observed_at_unix_ms,
                    lag_ms,
                    &mut dirty,
                );
            }
            AppCommand::SseStreamResyncRequired { reason } => {
                self.snapshot.shell.connectivity = ConnectivityState::Offline503;
                self.snapshot.shell.status_banner = Some(format!(
                    "Stream resync required ({reason}) \u{2014} signing locked until fresh snapshot."
                ));
                self.snapshot.review.certificate = None;
                self.snapshot.review.unsigned_execution = None;
                self.snapshot.review.caution_digest_input.clear();
                self.recompute_review_gate(&mut dirty);
                dirty.mark(DirtySlices::SHELL);
                effects.push(AppEffect::ResyncSseStream {
                    last_event_id: self
                        .snapshot
                        .shell
                        .last_event_id
                        .as_deref()
                        .map(String::from),
                });
            }

            // --- Rail Map, Strata, Fleet, History ---
            AppCommand::SelectRailNode { node_id } => {
                if self.snapshot.rail_map.selected_node_id != node_id {
                    self.snapshot.rail_map.selected_node_id = node_id;
                    dirty.mark(DirtySlices::RAIL_MAP);
                }
            }
            AppCommand::ToggleStrataNode { node_id } => {
                let found_idx = self
                    .strata_index
                    .get(node_id.as_str())
                    .copied()
                    .filter(|&idx| {
                        self.raw_strata
                            .get(idx)
                            .is_some_and(|row| row.id == node_id)
                    });
                let found_idx = found_idx.or_else(|| {
                    if self.strata_index.len() < self.raw_strata.len() {
                        self.raw_strata.iter().position(|row| row.id == node_id)
                    } else {
                        None
                    }
                });
                if let Some(idx) = found_idx
                    && let Some(raw) = self.raw_strata.get_mut(idx)
                {
                    let next_expanded = !raw.expanded;
                    raw.expanded = next_expanded;
                    if let Some(view) = self.snapshot.strata.nodes.get_mut(idx)
                        && view.id == raw.id
                    {
                        view.expanded = next_expanded;
                    } else {
                        let selected = self.snapshot.strata.selected_node_id.take();
                        self.snapshot.strata = project_strata_slice(
                            &self.raw_strata,
                            selected.as_deref(),
                            self.snapshot.shell.locale,
                            self.snapshot.shell.privacy,
                        );
                    }
                    dirty.mark(DirtySlices::STRATA);
                }
            }
            AppCommand::SelectStrataNode { node_id } => {
                if self.snapshot.strata.selected_node_id != node_id {
                    self.snapshot.strata.selected_node_id = node_id;
                    dirty.mark(DirtySlices::STRATA);
                }
            }
            AppCommand::UpdateFleetFilter {
                search_query,
                chain_filter,
                sort_by,
            } => {
                apply_fleet_filter_in_place(
                    &mut self.snapshot.fleet,
                    &mut self.hidden_fleet_rows,
                    &mut self.fleet_filter_prefix,
                    filter_only,
                    search_query,
                    chain_filter,
                    sort_by,
                );
                // In-place swaps can change the order of duplicate IDs with equal sort keys.
                // Restore the source-based partition on the next live snapshot.
                self.live_fleet_projected = false;
                dirty.mark(DirtySlices::FLEET);
            }
            AppCommand::ToggleFleetPin { position_id } => {
                if let Some(idx) = self
                    .snapshot
                    .fleet
                    .pinned_ids
                    .iter()
                    .position(|id| id == &position_id)
                {
                    let _ = self.snapshot.fleet.pinned_ids.remove(idx);
                } else {
                    self.snapshot.fleet.pinned_ids.push(position_id);
                }
                dirty.mark(DirtySlices::FLEET);
            }
            AppCommand::QueryHistoryAddress {
                address,
                window_days,
            } => {
                self.handle_query_history_address(&address, window_days, &mut dirty, &mut effects);
            }
            AppCommand::SelectHistoryPoint { index } => {
                let bounded = index.filter(|&idx| idx < self.snapshot.history.points.len());
                if self.snapshot.history.selected_point_index != bounded {
                    self.snapshot.history.selected_point_index = bounded;
                    dirty.mark(DirtySlices::HISTORY);
                }
            }
            AppCommand::HistoryQueryCompleted(payload) => {
                self.handle_history_query_completed(*payload, &mut dirty);
            }
            AppCommand::HistoryQueryFailed {
                request_seq,
                detail,
            } => {
                if self.active_history_seq == Some(request_seq) {
                    self.active_history_seq = None;
                    self.snapshot.history.query_status = HistoryQueryStatus::Error { detail };
                    self.snapshot.history.export_ready = false;
                    dirty.mark(DirtySlices::HISTORY);
                }
            }

            // --- Strategy Score HCL Editor (invalidates Review synchronously on material edit!) ---
            AppCommand::EditHclBuffer {
                buffer,
                cursor_utf16,
            } => {
                let text_changed = buffer != self.snapshot.score.buffer;
                let next_ver = self.snapshot.score.document_version.saturating_add(1);
                if !text_changed
                    && let Some(clamped) = self.intel_cache.try_update_analysis_in_place(
                        &self.snapshot.score.file_path,
                        &self.snapshot.score.buffer,
                        next_ver,
                        cursor_utf16,
                        self.score_synced_cursor,
                        &mut self.snapshot.score.analysis,
                    )
                {
                    self.score_synced_cursor = Some(clamped);
                    self.snapshot.score.document_version = next_ver;
                    self.snapshot.score.cursor_utf16 = cursor_utf16;
                } else {
                    let analysis = self.intel_cache.analyze(
                        &self.snapshot.score.file_path,
                        &buffer,
                        next_ver,
                        cursor_utf16,
                    );
                    self.score_synced_cursor = self.intel_cache.cached_clamped_cursor();
                    self.snapshot.score.document_version = next_ver;
                    self.snapshot.score.buffer = buffer;
                    self.snapshot.score.cursor_utf16 = cursor_utf16;
                    self.snapshot.score.analysis = analysis;
                }
                dirty.mark(DirtySlices::SCORE);

                if text_changed {
                    if let Some(prev_seq) = self.active_sim_seq.take() {
                        self.active_sim_source_hash = None;
                        self.pending_sim_origin = None;
                        effects.push(AppEffect::CancelRequest {
                            request_seq: prev_seq,
                        });
                    }
                    if self.snapshot.review.certificate.is_some()
                        || self.snapshot.review.simulation_status != SimulationStatus::Idle
                        || !self.snapshot.review.caution_digest_input.is_empty()
                    {
                        self.snapshot.review.certificate = None;
                        self.snapshot.review.unsigned_execution = None;
                        self.snapshot.review.simulation_status = SimulationStatus::Idle;
                        self.snapshot.review.caution_digest_input.clear();
                        self.snapshot.review.source_stale = true;
                        self.recompute_review_gate(&mut dirty);
                    } else if !self.snapshot.review.source_stale {
                        self.snapshot.review.source_stale = true;
                        dirty.mark(DirtySlices::REVIEW);
                    }
                }
            }
            AppCommand::MoveHclCursor { cursor_utf16 } => {
                if self.snapshot.score.cursor_utf16 != cursor_utf16 {
                    self.snapshot.score.cursor_utf16 = cursor_utf16;
                    let completions = self
                        .intel_cache
                        .score_completions(&self.snapshot.score.buffer, cursor_utf16);
                    if !completions.is_empty() {
                        self.score_synced_cursor = None;
                        self.snapshot.score.analysis.completions = completions;
                    }
                    dirty.mark(DirtySlices::SCORE);
                }
            }
            AppCommand::FocusScoreLine { line } => {
                let target_line = usize::try_from(line.saturating_sub(1)).unwrap_or(0);
                self.snapshot.score.cursor_utf16 = self
                    .intel_cache
                    .score_line_start_utf16(&self.snapshot.score, target_line);
                dirty.mark(DirtySlices::SCORE);
            }

            // --- Tier-2 Local REVM Simulation & Caution Confirmation ---
            AppCommand::UpdateDigestInput { input } => {
                let sanitized: String = input
                    .trim()
                    .chars()
                    .filter(char::is_ascii_hexdigit)
                    .take(6)
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                if self.snapshot.review.caution_digest_input != sanitized {
                    self.snapshot.review.caution_digest_input = sanitized;
                    self.recompute_review_gate(&mut dirty);
                }
            }
            AppCommand::RequestSimulation => {
                if let Some(prev) = self.active_sim_seq.take() {
                    effects.push(AppEffect::CancelRequest { request_seq: prev });
                }
                let seq = self.alloc_request_seq();
                let source_hash =
                    String::from(self.snapshot.score.analysis.source_blake3_hex.as_str());
                let file_path = String::from(self.snapshot.score.file_path.as_str());
                self.active_sim_seq = Some(seq);
                self.active_sim_source_hash = Some(String::from(source_hash.as_str()));
                self.pending_sim_origin = Some(ReviewOrigin::Strategy {
                    file_path: String::from(file_path.as_str()),
                    source_blake3_hex: String::from(source_hash.as_str()),
                });
                self.snapshot.review.simulation_status = SimulationStatus::Pending;
                self.snapshot.review.certificate = None;
                self.snapshot.review.unsigned_execution = None;
                self.snapshot.review.caution_digest_input.clear();
                self.snapshot.review.hazards.clear();
                self.recompute_review_gate(&mut dirty);
                effects.push(AppEffect::SimulateStrategy {
                    request_seq: seq,
                    file_path,
                    source_blake3_hex: source_hash,
                    hcl_source: String::from(self.snapshot.score.buffer.as_str()),
                });
            }
            AppCommand::SimulationCompleted(payload) => {
                if self.active_sim_seq != Some(payload.request_seq) {
                    // Drop unsolicited or superseded stale simulation response fail-closed!
                    return DispatchOutput {
                        effects,
                        dirty,
                        revision: self.snapshot.revision,
                    };
                }
                // Drop stale simulation if HCL buffer changed while request was in flight (`P1-04`).
                let current_src = self.snapshot.score.analysis.source_blake3_hex.as_str();
                if let Some(expected_src) = self.active_sim_source_hash.as_deref()
                    && !expected_src.is_empty()
                    && !current_src.is_empty()
                    && !expected_src.eq_ignore_ascii_case(current_src)
                {
                    self.active_sim_seq = None;
                    self.active_sim_source_hash = None;
                    self.pending_sim_origin = None;
                    self.snapshot.review.simulation_status = SimulationStatus::Idle;
                    self.snapshot.review.source_stale = true;
                    self.recompute_review_gate(&mut dirty);
                    self.bump_revisions(dirty);
                    return DispatchOutput {
                        effects,
                        dirty,
                        revision: self.snapshot.revision,
                    };
                }
                self.active_sim_seq = None;
                let bound_src = self.active_sim_source_hash.take();
                let origin = self
                    .pending_sim_origin
                    .take()
                    .unwrap_or_else(|| self.duplicate_review_origin());
                let mut certificate = payload.certificate;
                if let Some(cert) = certificate.as_mut()
                    && cert.source_blake3_hex.is_none()
                    && let Some(src) = bound_src
                    && !src.is_empty()
                {
                    cert.source_blake3_hex = Some(src);
                }
                let has_blocking = payload.hazards.iter().any(|h| h.blocks_approval)
                    || certificate.as_ref().is_some_and(|c| !c.guard_verified);
                let sim_status = if has_blocking || certificate.is_none() {
                    SimulationStatus::Failed
                } else {
                    SimulationStatus::Certified
                };
                self.raw_review = RawReviewAmounts {
                    firn_mark_raw: payload.firn_mark_raw,
                    ice_realizable_raw: payload.ice_realizable_raw,
                    joint_realizable_raw: payload.joint_realizable_raw,
                    gap_raw: payload
                        .firn_mark_raw
                        .saturating_sub(payload.ice_realizable_raw),
                    gap_bps: payload.gap_bps,
                    gas_cost_raw: payload.gas_cost_raw,
                    protocol_exit_fees_raw: payload.protocol_exit_fees_raw,
                    slippage_raw: payload.slippage_raw,
                    unexplained_leak_raw: payload.unexplained_leak_raw,
                    cert_ttl_total_ms: certificate.as_ref().map_or(
                        crate::fixtures::DEMO_CERT_TTL_MS,
                        |c| {
                            c.expires_at_unix_ms
                                .saturating_sub(self.snapshot.shell.now_unix_ms)
                                .max(1_000)
                        },
                    ),
                };
                let has_blocking_intent = self.has_blocking_active_intent();
                let journal_committed = self.snapshot.signing_handoff.journal_committed;
                let source_hash_opt = match &origin {
                    ReviewOrigin::Strategy { .. } => {
                        Some(self.snapshot.score.analysis.source_blake3_hex.as_str())
                    }
                    _ => None,
                };
                self.snapshot.review = project_review_slice(
                    self.snapshot.review.active_scenario,
                    origin,
                    &self.raw_review,
                    payload.hazards,
                    payload.guard_checks,
                    certificate,
                    sim_status,
                    self.snapshot.shell.operating_mode,
                    self.snapshot.shell.connectivity,
                    source_hash_opt,
                    "",
                    ReviewProjectionFlags {
                        has_blocking_active_intent: has_blocking_intent,
                        journal_committed_for_qr: journal_committed,
                    },
                    self.snapshot.shell.now_unix_ms,
                    self.snapshot.shell.locale,
                    self.snapshot.shell.privacy,
                );
                self.sync_single_glow_target(&mut dirty);
                dirty.mark(DirtySlices::REVIEW);
            }
            AppCommand::SimulationFailed {
                request_seq,
                detail,
            } => {
                if self.active_sim_seq != Some(request_seq) {
                    // Drop unsolicited or superseded stale simulation failure fail-closed!
                    return DispatchOutput {
                        effects,
                        dirty,
                        revision: self.snapshot.revision,
                    };
                }
                self.active_sim_seq = None;
                self.active_sim_source_hash = None;
                self.pending_sim_origin = None;
                self.snapshot.review.simulation_status = SimulationStatus::Failed;
                self.snapshot.review.certificate = None;
                self.snapshot.review.unsigned_execution = None;
                self.snapshot.review.caution_digest_input.clear();
                self.recompute_review_gate(&mut dirty);
                self.snapshot.review.verdict_detail = detail;
            }

            // --- Tier-3 External-Wallet Signing Handoff (`NAT-004`, two-phase durable) ---
            AppCommand::SetSigningSheetVisibility { visibility } => {
                if self.snapshot.signing_handoff.sheet_visibility != visibility {
                    self.snapshot.signing_handoff.sheet_visibility = visibility;
                    dirty.mark(DirtySlices::SIGNING_HANDOFF);
                }
            }
            AppCommand::SelectSignerTransport { transport } => {
                if self.snapshot.signing_handoff.preferred_transport != transport {
                    self.snapshot.signing_handoff.preferred_transport = transport;
                    if let Some(exec) = self.snapshot.review.unsigned_execution.as_ref() {
                        self.snapshot.signing_handoff.wallet_verification =
                            exec.derive_wallet_verification(transport);
                    }
                    dirty.mark(DirtySlices::SIGNING_HANDOFF);
                }
            }
            AppCommand::InitiateSigningHandoff(params) => {
                self.handle_initiate_handoff(&params, &mut dirty, &mut effects);
            }
            AppCommand::SigningIntentPersisted { intent_id } => {
                self.handle_signing_intent_persisted(&intent_id, &mut dirty, &mut effects);
            }
            AppCommand::SigningIntentPersistFailed { intent_id, detail } => {
                self.handle_signing_intent_persist_failed(&intent_id, &detail, &mut dirty);
            }
            AppCommand::WalletLaunchFailed { intent_id, reason } => {
                self.handle_wallet_launch_failed(&intent_id, &reason, &mut dirty, &mut effects);
            }
            AppCommand::RestorePendingIntents { intents } => {
                self.handle_restore_pending_intents(intents, &mut dirty, &mut effects);
            }
            AppCommand::RequestSigningReconciliation { intent_id } => {
                self.handle_request_reconciliation(&intent_id, &mut dirty, &mut effects);
            }
            AppCommand::RecordMultisigProgress(params) => {
                self.handle_record_multisig_progress(*params, &mut dirty, &mut effects);
            }
            AppCommand::ReplaceAtSameNonce { intent_id, reason } => {
                self.handle_replace_at_same_nonce(&intent_id, &reason, &mut dirty, &mut effects);
            }
            AppCommand::SigningHandoffReturned {
                intent_id,
                reported_tx_hash,
            } => {
                self.handle_handoff_returned(
                    &intent_id,
                    reported_tx_hash.as_deref(),
                    &mut dirty,
                    &mut effects,
                );
            }
            AppCommand::SigningHandoffRejected {
                intent_id,
                code,
                reason,
            } => {
                self.handle_handoff_rejected(&intent_id, code, &reason, &mut dirty, &mut effects);
            }
            AppCommand::ReconcileSigningIntent {
                intent_id,
                observation,
            } => {
                self.handle_reconcile_intent(&intent_id, &observation, &mut dirty, &mut effects);
            }
            AppCommand::CancelSigningHandoff { intent_id } => {
                self.handle_cancel_handoff(&intent_id, &mut dirty);
            }

            // --- Tier-4 Cross-Chain Bridge Saga (`NAT-006`) ---
            AppCommand::TrackBridgeSaga(mut record) => {
                if !self.saga_index.contains_key(record.saga_id.as_str()) {
                    let id = String::from(record.saga_id.as_str());
                    let index_key = String::from(record.saga_id.as_str());
                    if record.started_at_unix_ms == 0 {
                        record.started_at_unix_ms = record.updated_at_unix_ms;
                    }
                    let idx = self.snapshot.saga.sagas.len();
                    let contrib = SagaContribution::of(&record);
                    self.saga_index.insert(index_key, idx);
                    self.snapshot.saga.sagas.push(*record);
                    self.snapshot.saga.selected_saga_id = Some(id);
                    let fleet_changed = self.apply_saga_added(contrib);
                    dirty.mark(if fleet_changed {
                        DirtySlices::SAGA | DirtySlices::FLEET
                    } else {
                        DirtySlices::SAGA
                    });
                    effects.push(AppEffect::PushWatchSnapshot(Box::new(
                        self.project_watch_snapshot_v1(),
                    )));
                }
            }
            AppCommand::SagaConfirmSource {
                saga_id,
                src_confirmed_block,
            } => {
                let now = self.snapshot.shell.now_unix_ms;
                self.mutate_saga(
                    &saga_id,
                    |s| s.confirm_source(src_confirmed_block, now),
                    &mut dirty,
                    &mut effects,
                );
            }
            AppCommand::SagaObserveDestUnfinalized {
                saga_id,
                dst_block_number,
                dst_block_hash,
                actual_delivered_amount_raw,
                confirmations,
            } => {
                let now = self.snapshot.shell.now_unix_ms;
                self.mutate_saga(
                    &saga_id,
                    |s| {
                        s.observe_dest_unfinalized(
                            dst_block_number,
                            &dst_block_hash,
                            actual_delivered_amount_raw,
                            confirmations,
                            now,
                        )
                    },
                    &mut dirty,
                    &mut effects,
                );
            }
            AppCommand::SagaRollbackDestReorg { saga_id, reason } => {
                let now = self.snapshot.shell.now_unix_ms;
                let invalidated_review = matches!(
                    &self.snapshot.review.review_origin,
                    ReviewOrigin::SagaWave1 { saga_id: active_id, .. } if active_id == &saga_id
                );
                self.mutate_saga(
                    &saga_id,
                    |s| s.rollback_dest_reorg(&reason, now),
                    &mut dirty,
                    &mut effects,
                );
                if invalidated_review {
                    self.snapshot.review.certificate = None;
                    self.snapshot.review.unsigned_execution = None;
                    self.snapshot.review.simulation_status = SimulationStatus::Idle;
                    self.recompute_review_gate(&mut dirty);
                }
            }
            AppCommand::SagaSettleReserved {
                saga_id,
                dst_block_hash,
                actual_delivered_amount_raw,
                confirmations,
            } => {
                let now = self.snapshot.shell.now_unix_ms;
                let res = self.mutate_saga(
                    &saga_id,
                    |s| {
                        s.settle_and_reserve(
                            &dst_block_hash,
                            actual_delivered_amount_raw,
                            confirmations,
                            now,
                        )?;
                        s.require_wave1_resim(now)
                    },
                    &mut dirty,
                    &mut effects,
                );
                if let Some(dst_chain_id) = res {
                    effects.push(AppEffect::RequestWave1Resimulation {
                        saga_id,
                        dst_chain_id,
                        dst_block_hash,
                        actual_delivered_amount_raw: format!("{actual_delivered_amount_raw}"),
                    });
                }
            }
            AppCommand::SagaRecordWave1Resim { saga_id, receipt } => {
                let now = self.snapshot.shell.now_unix_ms;
                self.mutate_saga(
                    &saga_id,
                    |s| s.record_wave1_resim(*receipt, now),
                    &mut dirty,
                    &mut effects,
                );
            }
            AppCommand::SagaApproveWave1 {
                saga_id,
                approval_digest,
            } => {
                let approval = Wave1Approval {
                    approval_digest,
                    now_unix_ms: self.snapshot.shell.now_unix_ms,
                };
                self.mutate_saga(
                    &saga_id,
                    |s| s.approve_wave1(&approval),
                    &mut dirty,
                    &mut effects,
                );
            }
            AppCommand::SagaComplete {
                saga_id,
                wave1_tx_hash,
            } => {
                let now = self.snapshot.shell.now_unix_ms;
                self.mutate_saga(
                    &saga_id,
                    |s| s.complete(&wave1_tx_hash, now),
                    &mut dirty,
                    &mut effects,
                );
            }
            AppCommand::ResimulateSagaWave1 { saga_id } => {
                self.handle_resimulate_saga_wave1(&saga_id, &mut dirty, &mut effects);
            }
            AppCommand::PrepareSagaWave1Review { saga_id } => {
                self.handle_prepare_saga_wave1_review(&saga_id, &mut dirty);
            }
            AppCommand::TransitionOpStackPhase {
                saga_id,
                next_phase,
                tx_hash,
                evidence_block: _,
            } => {
                let now = self.snapshot.shell.now_unix_ms;
                let invalidated_review = next_phase == OpStackWithdrawalPhase::ProofInvalidated
                    && matches!(
                        &self.snapshot.review.review_origin,
                        ReviewOrigin::OpStackStep { saga_id: active_id, .. } if active_id == &saga_id
                    );
                self.mutate_saga(
                    &saga_id,
                    |s| s.advance_op_stack_phase_verified(next_phase, tx_hash.as_deref(), now),
                    &mut dirty,
                    &mut effects,
                );
                if invalidated_review {
                    self.snapshot.review.certificate = None;
                    self.snapshot.review.unsigned_execution = None;
                    self.snapshot.review.simulation_status = SimulationStatus::Idle;
                    self.recompute_review_gate(&mut dirty);
                }
            }
            AppCommand::AdvanceSagaDemo { saga_id } => {
                self.handle_advance_saga_demo(&saga_id, &mut dirty, &mut effects);
            }
            AppCommand::SelectSaga { saga_id } => {
                if self.snapshot.saga.selected_saga_id != saga_id {
                    self.snapshot.saga.selected_saga_id = saga_id;
                    dirty.mark(DirtySlices::SAGA);
                }
            }

            // --- Sentinel Shield (`SPEC-14`) ---
            AppCommand::PrepareSentinelExit { event_id } => {
                self.handle_prepare_sentinel_exit(&event_id, &mut dirty, &mut effects);
            }
            AppCommand::AcknowledgeSentinelAlert { event_id } => {
                self.acknowledge_sentinel_alert(&event_id, &mut dirty, &mut effects);
            }
            AppCommand::ResolveSentinelAlert {
                event_id,
                resolution_tx_hash,
                note,
            } => {
                self.resolve_sentinel_alert(
                    &event_id,
                    resolution_tx_hash.as_deref(),
                    &note,
                    &mut dirty,
                    &mut effects,
                );
            }
            AppCommand::SilenceSentinelAlert {
                event_id,
                duration_secs,
            } => {
                self.silence_sentinel_alert(&event_id, duration_secs, &mut dirty, &mut effects);
            }
            AppCommand::PauseAutomationPolicy {
                policy_id,
                position_id,
                pause_ttl_secs,
            } => {
                self.pause_policy(
                    &policy_id,
                    position_id.as_deref(),
                    pause_ttl_secs,
                    &mut dirty,
                    &mut effects,
                );
            }
            AppCommand::PolicyPauseConfirmed {
                policy_id,
                position_id,
                paused_until_unix_ms,
            } => {
                self.confirm_policy_pause(
                    &policy_id,
                    position_id.as_deref(),
                    paused_until_unix_ms,
                    &mut dirty,
                    &mut effects,
                );
            }
            AppCommand::PolicyPauseFailed {
                policy_id,
                position_id,
                reason,
            } => {
                self.fail_policy_pause(&policy_id, position_id.as_deref(), &reason, &mut dirty);
            }
            AppCommand::RecordHeartbeat {
                observed_at_unix_ms,
            } => {
                self.snapshot.sentinel.last_heartbeat_unix_ms = observed_at_unix_ms;
                self.heartbeat_warned_stage = None;
                self.snapshot.sentinel.heartbeat_status = Some(evaluate_pipeline_heartbeat(
                    observed_at_unix_ms,
                    self.snapshot.shell.now_unix_ms.max(observed_at_unix_ms),
                    None,
                ));
                dirty.mark(DirtySlices::SENTINEL);
            }
            AppCommand::ToggleWakeOnHandledGuardian => {
                self.snapshot.sentinel.wake_on_handled_guardian =
                    !self.snapshot.sentinel.wake_on_handled_guardian;
                dirty.mark(DirtySlices::SENTINEL);
            }
            AppCommand::SimulateHeartbeatSilence { elapsed_secs } => {
                if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                    let now = self.snapshot.shell.now_unix_ms;
                    let last = now.saturating_sub(elapsed_secs.saturating_mul(1_000));
                    if self.snapshot.sentinel.last_heartbeat_unix_ms != last {
                        self.snapshot.sentinel.last_heartbeat_unix_ms = last;
                        dirty.mark(DirtySlices::SENTINEL);
                    }
                    self.evaluate_and_store_heartbeat(now, &mut dirty);
                } else {
                    self.snapshot.shell.status_banner = Some(String::from(
                        "Heartbeat silence simulation is restricted to Demo mode.",
                    ));
                    dirty.mark(DirtySlices::SHELL);
                }
            }

            // --- Watch Companion Actions (`NAT-007`) ---
            AppCommand::DispatchWatchAction(intent) => {
                self.handle_watch_action(*intent, &mut dirty, &mut effects);
            }

            // --- `HPM-LINK/1` Continuity (`NAT-009`) ---
            AppCommand::StartLinkPairing(params) => {
                let (session, qr) = PairingSession::start_initiator(*params);
                self.snapshot.signing_handoff.link_session = Some(PairedDeviceView {
                    device_id: String::from(session.local_device_id.as_str()),
                    label: String::from("Awaiting companion scan\u{2026}"),
                    platform: String::from("pending"),
                    state: session.state,
                    sas_code: None,
                });
                self.link_session = Some(session);
                dirty.mark(DirtySlices::SIGNING_HANDOFF);
                effects.push(AppEffect::DisplayLinkPairingQr(Box::new(qr)));
            }
            AppCommand::RegisterHpmLinkPeer(params) => {
                self.handle_register_hpm_link_peer(&params, &mut dirty);
            }
            AppCommand::AcceptLinkPeerHandshake(params) => {
                self.handle_link_peer_handshake(*params, &mut dirty);
            }
            AppCommand::ConfirmLinkSas { sas_code } => {
                self.handle_confirm_link_sas(&sas_code, &mut dirty);
            }
            AppCommand::RevokeLinkSession => {
                if let Some(session) = self.link_session.as_mut() {
                    session.revoke();
                }
                if let Some(view) = self.snapshot.signing_handoff.link_session.as_mut() {
                    view.state = PairingSessionState::Revoked;
                    view.sas_code = None;
                }
                dirty.mark(DirtySlices::SIGNING_HANDOFF);
            }
        }

        if !dirty.is_empty() {
            self.bump_revisions(dirty);
        }

        DispatchOutput {
            effects,
            dirty,
            revision: self.snapshot.revision,
        }
    }

    const fn alloc_request_seq(&mut self) -> u64 {
        let seq = self.next_request_seq;
        self.next_request_seq = self.next_request_seq.saturating_add(1);
        seq
    }

    const fn bump_revisions(&mut self, dirty: DirtySlices) {
        self.snapshot.revision = self.snapshot.revision.saturating_add(1);
        let revs = &mut self.snapshot.slice_revs;
        if dirty.contains(DirtySlices::REVIEW) {
            revs.review_rev = revs.review_rev.saturating_add(1);
        }
        if dirty.contains(DirtySlices::RAIL_MAP) {
            revs.rail_map_rev = revs.rail_map_rev.saturating_add(1);
        }
        if dirty.contains(DirtySlices::STRATA) {
            revs.strata_rev = revs.strata_rev.saturating_add(1);
        }
        if dirty.contains(DirtySlices::FLEET) {
            revs.fleet_rev = revs.fleet_rev.saturating_add(1);
        }
        if dirty.contains(DirtySlices::HISTORY) {
            revs.history_rev = revs.history_rev.saturating_add(1);
        }
        if dirty.contains(DirtySlices::SCORE) {
            revs.score_rev = revs.score_rev.saturating_add(1);
        }
        if dirty.contains(DirtySlices::SENTINEL) {
            revs.sentinel_rev = revs.sentinel_rev.saturating_add(1);
        }
        if dirty.contains(DirtySlices::SAGA) {
            revs.saga_rev = revs.saga_rev.saturating_add(1);
        }
        if dirty.contains(DirtySlices::SIGNING_HANDOFF) {
            revs.handoff_rev = revs.handoff_rev.saturating_add(1);
        }
        if dirty.contains(DirtySlices::SHELL) {
            revs.shell_rev = revs.shell_rev.saturating_add(1);
        }
    }

    fn has_blocking_active_intent(&self) -> bool {
        self.snapshot
            .signing_handoff
            .active_intent
            .as_ref()
            .is_some_and(|i| i.status.blocks_retry())
            || self
                .pending_recovery_intents
                .iter()
                .any(|i| i.status.blocks_retry())
    }

    fn duplicate_review_origin(&self) -> ReviewOrigin {
        match &self.snapshot.review.review_origin {
            ReviewOrigin::Strategy {
                file_path,
                source_blake3_hex,
            } => ReviewOrigin::Strategy {
                file_path: String::from(file_path.as_str()),
                source_blake3_hex: String::from(source_blake3_hex.as_str()),
            },
            ReviewOrigin::SentinelExit {
                event_id,
                policy_id,
                chain_id,
            } => ReviewOrigin::SentinelExit {
                event_id: String::from(event_id.as_str()),
                policy_id: String::from(policy_id.as_str()),
                chain_id: *chain_id,
            },
            ReviewOrigin::SagaWave1 {
                saga_id,
                dst_chain_id,
                dst_block_hash,
                actual_delivered_amount_raw,
            } => ReviewOrigin::SagaWave1 {
                saga_id: String::from(saga_id.as_str()),
                dst_chain_id: *dst_chain_id,
                dst_block_hash: String::from(dst_block_hash.as_str()),
                actual_delivered_amount_raw: String::from(actual_delivered_amount_raw.as_str()),
            },
            ReviewOrigin::OpStackStep {
                saga_id,
                phase,
                chain_id,
            } => ReviewOrigin::OpStackStep {
                saga_id: String::from(saga_id.as_str()),
                phase: *phase,
                chain_id: *chain_id,
            },
        }
    }

    fn refresh_signing_permissions(&mut self) -> bool {
        let mode = self.snapshot.shell.operating_mode;
        let (can_retry, can_replace, can_dismiss, block_reason) = self
            .snapshot
            .signing_handoff
            .active_intent
            .as_ref()
            .map_or_else(
                || {
                    (
                        mode.allows_live_signing(),
                        false,
                        true,
                        mode.lock_reason().map(String::from),
                    )
                },
                |active| {
                    let status = active.status;
                    let can_retry = mode.allows_live_signing() && status.is_safe_to_retry();
                    let can_replace =
                        mode.allows_live_signing() && status.allows_same_nonce_replacement();
                    let can_dismiss =
                        !status.blocks_retry() || status == SigningIntentStatus::BroadcastConfirmed;
                    let block_reason = if can_retry {
                        None
                    } else if let Some(mode_lock) = mode.lock_reason() {
                        Some(String::from(mode_lock))
                    } else {
                        Some(format!(
                            "Intent `{}` (nonce #{}) is {} — reconcile on-chain before retrying.",
                            active.intent_id,
                            active.nonce,
                            status.plain_english_label()
                        ))
                    };
                    (can_retry, can_replace, can_dismiss, block_reason)
                },
            );
        let sh = &mut self.snapshot.signing_handoff;
        let changed = sh.can_retry != can_retry
            || sh.can_replace != can_replace
            || sh.can_dismiss != can_dismiss
            || sh.retry_block_reason != block_reason;
        if changed {
            sh.can_retry = can_retry;
            sh.can_replace = can_replace;
            sh.can_dismiss = can_dismiss;
            sh.retry_block_reason = block_reason;
        }
        changed
    }

    fn handle_set_onboarding_stage(&mut self, stage: OnboardingStage, dirty: &mut DirtySlices) {
        let prev_mode = self.snapshot.shell.operating_mode;
        let prev_fixture = self.snapshot.shell.fixture_mode;
        match stage {
            OnboardingStage::DemoPortfolio => {
                self.handle_enter_demo_mode(dirty);
                return;
            }
            OnboardingStage::WatchOnlyAddress => {
                if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                    self.clear_demo_data_for_mode(OperatingMode::WatchOnly, dirty);
                } else {
                    self.snapshot.shell.operating_mode = OperatingMode::WatchOnly;
                    self.snapshot.shell.fixture_mode = false;
                }
            }
            OnboardingStage::Welcome | OnboardingStage::DiscoveringLocalNode => {
                if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                    self.clear_demo_data_for_mode(OperatingMode::OfflineUnconfigured, dirty);
                }
            }
            OnboardingStage::PairedReady => {
                // PairedReady NEVER bypasses DemoLocked provenance!
                if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                    self.snapshot.shell.status_banner = Some(String::from(
                        "Exit demo mode and connect a live hpm serve backend before signing.",
                    ));
                    dirty.mark(DirtySlices::SHELL);
                    return;
                }
            }
        }
        let mode_changed = self.snapshot.shell.operating_mode != prev_mode
            || self.snapshot.shell.fixture_mode != prev_fixture;
        if self.snapshot.shell.onboarding_stage != stage || mode_changed {
            self.snapshot.shell.onboarding_stage = stage;
            if mode_changed {
                if self.refresh_signing_permissions() {
                    dirty.mark(DirtySlices::SIGNING_HANDOFF);
                }
                self.recompute_review_gate(dirty);
            }
            dirty.mark(DirtySlices::SHELL);
        }
    }

    fn handle_connect_live_backend(
        &mut self,
        api_base_url: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let trimmed = api_base_url.trim();
        if trimmed.is_empty() {
            self.snapshot.shell.status_banner = Some(String::from(
                "Backend URL cannot be empty — supply http://127.0.0.1:8787 or your local hpm serve URL.",
            ));
            dirty.mark(DirtySlices::SHELL);
            return;
        }
        let was_demo = self.snapshot.shell.operating_mode == OperatingMode::DemoLocked;
        if was_demo {
            self.clear_demo_data_for_mode(OperatingMode::Live, dirty);
        }
        self.snapshot.shell.operating_mode = OperatingMode::Live;
        self.snapshot.shell.fixture_mode = false;
        self.snapshot.shell.connectivity = ConnectivityState::Online;
        self.snapshot.shell.api_base_url = Some(String::from(trimmed));
        self.snapshot.shell.onboarding_stage = OnboardingStage::PairedReady;
        self.snapshot.shell.status_banner = None;
        self.refresh_block_pin_age();
        self.refresh_signing_permissions();
        self.recompute_review_gate(dirty);
        dirty.mark(DirtySlices::SHELL | DirtySlices::SIGNING_HANDOFF);
        let seq = self.alloc_request_seq();
        effects.push(AppEffect::RefreshPortfolioSnapshot { request_seq: seq });
    }

    fn handle_enter_demo_mode(&mut self, dirty: &mut DirtySlices) {
        let cfg = TestHarnessConfig {
            frozen_clock_ms: Some(self.snapshot.shell.now_unix_ms),
            theme: Some(self.snapshot.shell.theme),
            cvd: Some(self.snapshot.shell.cvd),
            contrast: Some(self.snapshot.shell.contrast),
            dynamic_type: Some(self.snapshot.shell.dynamic_type),
            locale: Some(self.snapshot.shell.locale),
            fixture_mode: true,
            ..TestHarnessConfig::default()
        };
        // Even a cache hit for the sample can leave a separate cursor parse of the old buffer.
        self.intel_cache = HclIntelCache::new();
        let (mut snap, raw_review, raw_fleet, raw_strata, raw_history) =
            build_demo_bundle(&cfg, &mut self.intel_cache);
        let initial_display_key = (snap.shell.locale, snap.shell.privacy);
        snap.revision = self.snapshot.revision;
        snap.slice_revs = self.snapshot.slice_revs;
        snap.shell.privacy = self.snapshot.shell.privacy;
        snap.shell.route = self.snapshot.shell.route;
        self.snapshot = snap;
        self.raw_review = raw_review;
        self.raw_fleet = raw_fleet;
        self.hidden_fleet_rows.clear();
        self.fleet_filter_prefix = None;
        self.live_fleet_projected = false;
        self.strata_index = rebuild_strata_index(&raw_strata);
        self.raw_strata = raw_strata;
        self.raw_history = raw_history;
        self.score_synced_cursor = self.intel_cache.cached_clamped_cursor();
        self.saga_index = build_saga_index(&self.snapshot.saga.sagas);
        self.saga_counters = SagaCounters::from_sagas(&self.snapshot.saga.sagas);
        self.saga_display_key = initial_display_key;
        self.active_sim_seq = None;
        self.active_sim_source_hash = None;
        self.pending_sim_origin = None;
        self.active_history_seq = None;
        self.heartbeat_warned_stage = None;
        if self.snapshot.shell.privacy == PrivacyMode::Redacted {
            self.reformat_monetary_slices(dirty);
        } else {
            // Redaction already replaces both fleet partitions.
            self.hidden_fleet_rows.shrink_to_fit();
        }
        dirty.mark(DirtySlices::ALL);
    }

    fn handle_exit_demo_mode(&mut self, dirty: &mut DirtySlices) {
        self.clear_demo_data_for_mode(OperatingMode::OfflineUnconfigured, dirty);
    }

    fn clear_demo_data_for_mode(&mut self, mode: OperatingMode, dirty: &mut DirtySlices) {
        let cfg = TestHarnessConfig {
            frozen_clock_ms: Some(self.snapshot.shell.now_unix_ms),
            theme: Some(self.snapshot.shell.theme),
            cvd: Some(self.snapshot.shell.cvd),
            contrast: Some(self.snapshot.shell.contrast),
            dynamic_type: Some(self.snapshot.shell.dynamic_type),
            locale: Some(self.snapshot.shell.locale),
            fixture_mode: false,
            ..TestHarnessConfig::default()
        };
        let mut empty = build_empty_snapshot(&cfg);
        let initial_display_key = (empty.shell.locale, empty.shell.privacy);
        empty.revision = self.snapshot.revision;
        empty.slice_revs = self.snapshot.slice_revs;
        empty.shell.route = self.snapshot.shell.route;
        empty.shell.privacy = self.snapshot.shell.privacy;
        empty.shell.operating_mode = mode;
        empty.shell.fixture_mode = false;
        empty.shell.onboarding_stage = match mode {
            OperatingMode::WatchOnly => OnboardingStage::WatchOnlyAddress,
            OperatingMode::Live => OnboardingStage::PairedReady,
            OperatingMode::OfflineUnconfigured | OperatingMode::DemoLocked => {
                OnboardingStage::Welcome
            }
        };
        self.snapshot = empty;
        self.raw_review = RawReviewAmounts::empty();
        // The next hydration builds fresh buffers. Don't retain the previous account's capacity.
        self.raw_fleet = Vec::new();
        self.hidden_fleet_rows.clear();
        self.fleet_filter_prefix = None;
        self.live_fleet_projected = false;
        self.raw_strata.clear();
        self.hidden_fleet_rows.shrink_to_fit();
        self.raw_strata.shrink_to_fit();
        self.strata_index = HashMap::new();
        self.raw_history = Vec::new();
        self.intel_cache = HclIntelCache::new();
        self.score_synced_cursor = None;
        self.saga_index = HashMap::new();
        self.saga_counters = SagaCounters::default();
        self.saga_display_key = initial_display_key;
        self.active_sim_seq = None;
        self.active_sim_source_hash = None;
        self.pending_sim_origin = None;
        self.active_history_seq = None;
        self.heartbeat_warned_stage = None;
        self.refresh_signing_permissions();
        dirty.mark(DirtySlices::ALL);
    }

    fn handle_hydrate_live_snapshot(
        &mut self,
        payload: LiveSnapshotPayload,
        hydration: FleetHydration,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
            return;
        }
        self.snapshot.shell.now_unix_ms = self
            .snapshot
            .shell
            .now_unix_ms
            .max(payload.server_now_unix_ms);
        self.snapshot.shell.connectivity = ConnectivityState::Online;
        self.snapshot.shell.block_pin.chain_id = payload.chain_id;
        self.snapshot.shell.block_pin.chain_label = payload.chain_label;
        self.snapshot.shell.block_pin.block_number = payload.block_number;
        self.snapshot.shell.block_pin.block_display = format!(
            "#{}",
            format_grouped_u128(u128::from(payload.block_number), self.snapshot.shell.locale)
        );
        self.snapshot.shell.block_pin.block_hash_short = abbreviate_hex_id(&payload.block_hash);
        self.snapshot.shell.block_pin.observed_at_unix_ms = payload.server_now_unix_ms;
        self.refresh_block_pin_age();

        if !payload.sagas.is_empty() {
            self.snapshot.saga.sagas = payload.sagas;
            self.saga_index = build_saga_index(&self.snapshot.saga.sagas);
            if self.refresh_saga_counters() {
                dirty.mark(DirtySlices::FLEET);
            }
            dirty.mark(DirtySlices::SAGA);
        }
        let fleet_changed = match hydration {
            FleetHydration::Supplied => self.refresh_live_fleet(payload.fleet_rows),
            FleetHydration::Unchanged => false,
            FleetHydration::Single { index, row } => {
                // The comparison used this same source under exclusive access.
                if let Some(before) = self.raw_fleet.get_mut(index) {
                    let projection = replace_fleet_row(
                        &mut self.snapshot.fleet,
                        &mut self.hidden_fleet_rows,
                        before,
                        &row,
                        self.snapshot.shell.locale,
                        self.snapshot.shell.privacy,
                    )
                    .or_else(|| {
                        crate::fixtures::move_only_fleet_match(
                            &mut self.snapshot.fleet,
                            &mut self.hidden_fleet_rows,
                            index,
                            before,
                            &row,
                            self.snapshot.shell.locale,
                            self.snapshot.shell.privacy,
                        )
                    })
                    .unwrap_or_else(|| {
                        // A compact update preserves the source count. Keep just
                        // the buffer a fresh unfiltered projection would allocate.
                        let fleet = &mut self.snapshot.fleet;
                        let mut rows = std::mem::take(&mut fleet.rows);
                        self.hidden_fleet_rows = Vec::new();
                        if fleet.search_query.trim().is_empty()
                            && fleet.chain_filter.is_none()
                            && rows.capacity() == rows.len()
                        {
                            rows.clear();
                            FleetProjection::Refill(rows)
                        } else {
                            FleetProjection::Rebuild(Vec::new())
                        }
                    });
                    *before = *row;
                    self.reproject_fleet(self.saga_counters.transit_totals(), projection);
                }
                true
            }
        };
        if fleet_changed {
            dirty.mark(DirtySlices::FLEET);
        }
        self.saga_display_key = (self.snapshot.shell.locale, self.snapshot.shell.privacy);
        self.recompute_review_gate(dirty);
        dirty.mark(DirtySlices::SHELL);
        effects.push(AppEffect::PushWatchSnapshot(Box::new(
            self.project_watch_snapshot_v1(),
        )));
    }

    fn refresh_live_fleet(&mut self, incoming: Vec<RawFleetRow>) -> bool {
        // Compare all fields in source order, including hidden rows.
        let mut partitions = None;
        if self.live_fleet_projected && self.raw_fleet.len() == incoming.len() {
            let mut changes = self.raw_fleet.iter().zip(&incoming).filter(|(a, b)| a != b);
            let Some((before, after)) = changes.next() else {
                return false;
            };
            if let Some(second) = changes.next() {
                let fleet = &mut self.snapshot.fleet;
                if self.hidden_fleet_rows.is_empty()
                    && fleet.search_query.trim().is_empty()
                    && fleet.chain_filter.is_none()
                {
                    partitions = replace_sparse_fleet_rows(
                        std::mem::take(&mut fleet.rows),
                        fleet.sort_by,
                        [(before, after), second].into_iter().chain(changes),
                        self.snapshot.shell.locale,
                        self.snapshot.shell.privacy,
                    );
                }
            } else {
                partitions = replace_fleet_row(
                    &mut self.snapshot.fleet,
                    &mut self.hidden_fleet_rows,
                    before,
                    after,
                    self.snapshot.shell.locale,
                    self.snapshot.shell.privacy,
                );
            }
        }
        // Filters can permute hidden rows and ties. If every row is visible and
        // adjacent IDs differ, the final ID tie-breaker guarantees a unique order.
        // Keep the first post-filter dirty notification even when rows are reusable.
        if !self.live_fleet_projected
            && !self.raw_fleet.is_empty()
            && self.hidden_fleet_rows.is_empty()
            && self.raw_fleet == incoming
            && self
                .snapshot
                .fleet
                .rows
                .array_windows()
                .all(|[a, b]| a.id != b.id)
        {
            self.hidden_fleet_rows = Vec::new();
            self.live_fleet_projected = true;
            return true;
        }

        let previous = std::mem::replace(&mut self.raw_fleet, incoming);
        let projection = partitions.unwrap_or_else(|| {
            // Release the old views first. Their raw inputs can supply matching strings.
            self.snapshot.fleet.rows = Vec::new();
            self.hidden_fleet_rows = Vec::new();
            FleetProjection::Rebuild(previous)
        });
        self.reproject_fleet(self.saga_counters.transit_totals(), projection);
        self.live_fleet_projected = true;
        true
    }

    fn reproject_fleet(&mut self, transit: SagaTransitTotals, projection: FleetProjection) {
        let query = std::mem::take(&mut self.snapshot.fleet.search_query);
        let chain_filter = self.snapshot.fleet.chain_filter.take();
        let sort_by = self.snapshot.fleet.sort_by;
        let pinned = std::mem::take(&mut self.snapshot.fleet.pinned_ids);
        let (fleet, hidden_rows) = project_fleet_slice_partitioned(
            &self.raw_fleet,
            query,
            chain_filter,
            sort_by,
            pinned,
            transit,
            self.snapshot.shell.locale,
            self.snapshot.shell.privacy,
            projection,
        );
        self.snapshot.fleet = fleet;
        self.hidden_fleet_rows = hidden_rows;
        self.fleet_filter_prefix = None;
    }

    fn handle_set_watch_only_address(
        &mut self,
        address: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let trimmed = address.trim();
        if !is_valid_evm_address(trimmed) {
            self.snapshot.history.query_status = HistoryQueryStatus::Error {
                detail: String::from(
                    "Invalid EVM address — enter a canonical 0x-prefixed 40-hex public address.",
                ),
            };
            self.snapshot.shell.status_banner = Some(String::from(
                "Invalid watch-only address — enter a 42-character 0x EVM address.",
            ));
            dirty.mark(DirtySlices::HISTORY | DirtySlices::SHELL);
            return;
        }
        // Entering Watch-Only NEVER relabels fixture positions/history as the entered wallet!
        self.clear_demo_data_for_mode(OperatingMode::WatchOnly, dirty);
        self.snapshot.shell.onboarding_stage = OnboardingStage::WatchOnlyAddress;
        self.handle_query_history_address(
            trimmed,
            self.snapshot.history.window_days,
            dirty,
            effects,
        );
    }

    fn handle_refresh_snapshot(&mut self, dirty: &mut DirtySlices, effects: &mut Vec<AppEffect>) {
        // Refreshing snapshot invalidates any prior pinned certification until re-simulated (`P0-03`).
        if self.snapshot.review.certificate.is_some() {
            self.snapshot.review.certificate = None;
            self.snapshot.review.unsigned_execution = None;
            self.snapshot.review.caution_digest_input.clear();
            self.snapshot.review.simulation_status = SimulationStatus::Idle;
            self.recompute_review_gate(dirty);
        }
        let seq = self.alloc_request_seq();
        effects.push(AppEffect::RefreshPortfolioSnapshot { request_seq: seq });
    }

    fn handle_query_history_address(
        &mut self,
        address: &str,
        window_days: u16,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let trimmed = address.trim();
        if !is_valid_evm_address(trimmed) {
            self.snapshot.history.query_status = HistoryQueryStatus::Error {
                detail: String::from(
                    "Invalid EVM address — enter a canonical 0x-prefixed 40-hex public address.",
                ),
            };
            self.snapshot.history.export_ready = false;
            dirty.mark(DirtySlices::HISTORY);
            return;
        }
        if let Some(prev) = self.active_history_seq.take() {
            effects.push(AppEffect::CancelRequest { request_seq: prev });
        }
        let seq = self.alloc_request_seq();
        self.active_history_seq = Some(seq);
        let addr_changed = !self
            .snapshot
            .history
            .completed_address
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case(trimmed));
        self.snapshot.history.queried_address = String::from(trimmed);
        self.snapshot.history.window_days = window_days.max(1);
        self.snapshot.history.query_status = HistoryQueryStatus::Loading;
        self.snapshot.history.export_ready = false;
        self.snapshot.history.selected_point_index = None;
        if addr_changed {
            // Strictly clear prior wallet/fixture history so it is NEVER attributed to a different address (`P1-10`)!
            self.raw_history = Vec::new();
            self.snapshot.history.completed_address = None;
            self.snapshot.history.is_fixture_data = false;
            self.snapshot.history.points = Vec::new();
            self.snapshot.history.backfill_completed = 0;
            self.snapshot.history.backfill_total = 0;
            self.snapshot.history.twr_bps = 0;
            self.snapshot.history.mwr_bps = 0;
            self.snapshot.history.snapshot_pin_label = String::from("loading");
        }
        dirty.mark(DirtySlices::HISTORY);
        effects.push(AppEffect::FetchHistoryAnalytics {
            request_seq: seq,
            address: String::from(trimmed),
            window_days: window_days.max(1),
        });
    }

    fn handle_history_query_completed(
        &mut self,
        payload: HistoryQueryResultPayload,
        dirty: &mut DirtySlices,
    ) {
        if self.active_history_seq != Some(payload.request_seq) {
            return;
        }
        self.active_history_seq = None;
        self.raw_history = payload
            .points
            .into_iter()
            .map(|p| RawHistoryPoint {
                timestamp_unix_ms: p.timestamp_unix_ms,
                date_label: p.date_label,
                mark_raw: p.mark_raw,
                realizable_raw: p.realizable_raw,
                exit_gap_bps: p.exit_gap_bps,
            })
            .collect();
        // Locale and privacy changes rebuild every display. Only reuse the current
        // wallet's live views, never a previous wallet or a demo projection.
        let history = &mut self.snapshot.history;
        let points = if !history.is_fixture_data
            && history
                .completed_address
                .as_deref()
                .is_some_and(|addr| addr.eq_ignore_ascii_case(&payload.address))
        {
            std::mem::take(&mut history.points)
        } else {
            Vec::new()
        };
        self.snapshot.history = project_history_slice(
            &payload.address,
            Some(&payload.address),
            payload.window_days,
            HistoryDataOrigin::LiveRpc,
            payload.twr_bps,
            payload.mwr_bps,
            &payload.snapshot_pin_label,
            None,
            &self.raw_history,
            points,
            self.snapshot.shell.locale,
            self.snapshot.shell.privacy,
        );
        dirty.mark(DirtySlices::HISTORY);
    }

    fn apply_demo_scenario(&mut self, scenario: DemoScenario, dirty: &mut DirtySlices) {
        let now = self.snapshot.shell.now_unix_ms;
        let (raw_review, hazards, guard_checks, mut cert, sim_status, connectivity) =
            scenario_payload(scenario, now);
        let source_hash = String::from(self.snapshot.score.analysis.source_blake3_hex.as_str());
        if let Some(c) = cert.as_mut()
            && !source_hash.is_empty()
        {
            c.source_blake3_hex = Some(String::from(source_hash.as_str()));
        }
        self.raw_review = raw_review;
        self.snapshot.shell.connectivity = connectivity;
        if let Some(c) = cert.as_ref() {
            self.snapshot.shell.block_pin.block_number = c.block_number;
            self.snapshot.shell.block_pin.block_display = format!(
                "#{}",
                format_grouped_u128(u128::from(c.block_number), self.snapshot.shell.locale)
            );
            self.snapshot.shell.block_pin.observed_at_unix_ms = c.block_observed_at_unix_ms;
        }
        self.refresh_block_pin_age();
        let origin = ReviewOrigin::Strategy {
            file_path: String::from(self.snapshot.score.file_path.as_str()),
            source_blake3_hex: String::from(source_hash.as_str()),
        };
        let has_blocking_intent = self.has_blocking_active_intent();
        let journal_committed = self.snapshot.signing_handoff.journal_committed;
        self.snapshot.review = project_review_slice(
            scenario,
            origin,
            &self.raw_review,
            hazards,
            guard_checks,
            cert,
            sim_status,
            self.snapshot.shell.operating_mode,
            connectivity,
            Some(&source_hash),
            "",
            ReviewProjectionFlags {
                has_blocking_active_intent: has_blocking_intent,
                journal_committed_for_qr: journal_committed,
            },
            now,
            self.snapshot.shell.locale,
            self.snapshot.shell.privacy,
        );
        self.sync_single_glow_target(dirty);
        dirty.mark(DirtySlices::REVIEW | DirtySlices::SHELL);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "re-projects all locale/privacy-sensitive slices atomically without extra allocations"
    )]
    fn reformat_monetary_slices(&mut self, dirty: &mut DirtySlices) {
        let locale = self.snapshot.shell.locale;
        let privacy = self.snapshot.shell.privacy;
        let hazards = std::mem::take(&mut self.snapshot.review.hazards);
        let guards = std::mem::take(&mut self.snapshot.review.guard_checks);
        let cert = self.snapshot.review.certificate.take();
        let origin = self.duplicate_review_origin();
        let caution_input = String::from(self.snapshot.review.caution_digest_input.as_str());
        let has_blocking_intent = self.has_blocking_active_intent();
        let journal_committed = self.snapshot.signing_handoff.journal_committed;
        let source_hash_opt = match &origin {
            ReviewOrigin::Strategy { .. } => {
                Some(self.snapshot.score.analysis.source_blake3_hex.as_str())
            }
            _ => None,
        };
        self.snapshot.review = project_review_slice(
            self.snapshot.review.active_scenario,
            origin,
            &self.raw_review,
            hazards,
            guards,
            cert,
            self.snapshot.review.simulation_status,
            self.snapshot.shell.operating_mode,
            self.snapshot.shell.connectivity,
            source_hash_opt,
            &caution_input,
            ReviewProjectionFlags {
                has_blocking_active_intent: has_blocking_intent,
                journal_committed_for_qr: journal_committed,
            },
            self.snapshot.shell.now_unix_ms,
            locale,
            privacy,
        );
        let transit = self.saga_counters.transit_totals();
        // Live partitions match a fresh projection (including tied keys) until a
        // filter edit. In redacted mode no amount needs a row-to-source lookup.
        if self.live_fleet_projected && privacy == PrivacyMode::Redacted {
            let projection = FleetProjection::Reuse(
                std::mem::take(&mut self.snapshot.fleet.rows),
                std::mem::take(&mut self.hidden_fleet_rows),
            );
            self.reproject_fleet(transit, projection);
            // Each total uses the same format spec as its column, including the
            // explicit sign on deltas. Redacted displays are independent of value.
            let fleet = &mut self.snapshot.fleet;
            let redact = |display: &mut String, mask: &str| {
                display.clear();
                display.reserve_exact(mask.len());
                display.push_str(mask);
            };
            for row in fleet.rows.iter_mut().chain(&mut self.hidden_fleet_rows) {
                if row.firn_mark.locale != locale
                    && let Some(hf) = row.health_factor_bps
                {
                    row.health_factor_display = crate::format::format_health_factor_bps(hf, locale);
                }
                redact(&mut row.firn_mark.display, &fleet.total_firn_mark.display);
                redact(
                    &mut row.ice_realizable.display,
                    &fleet.total_ice_realizable.display,
                );
                redact(&mut row.delta_24h_display, &fleet.delta_24h_display);
                row.firn_mark.locale = locale;
                row.ice_realizable.locale = locale;
                row.firn_mark.privacy = privacy;
                row.ice_realizable.privacy = privacy;
            }
        } else {
            // Release the old views before allocating the replacement partitions.
            self.snapshot.fleet.rows = Vec::new();
            self.hidden_fleet_rows = Vec::new();
            self.reproject_fleet(transit, FleetProjection::Rebuild(Vec::new()));
        }
        let (saga_in_transit, saga_awaiting) = transit.format_displays(locale, privacy);
        self.snapshot.saga.in_transit_usdc_display = saga_in_transit;
        self.snapshot.saga.awaiting_wave1_usdc_display = saga_awaiting;
        self.saga_display_key = (locale, privacy);
        for alert in &mut self.snapshot.sentinel.alerts {
            if alert.event_id == "sent_base_001" {
                alert.at_risk_display =
                    format_sentinel_at_risk_usdc(6_078_170_000, locale, privacy);
            } else if alert.event_id == "sent_op_002" {
                alert.at_risk_display = format_sentinel_at_risk_usdc(0, locale, privacy);
            } else if privacy == PrivacyMode::Redacted {
                alert.at_risk_display = format!("{} USDC", crate::format::REDACTED_MASK);
            }
        }
        let strata_sel = self
            .snapshot
            .strata
            .selected_node_id
            .as_deref()
            .map(String::from);
        self.snapshot.strata =
            project_strata_slice(&self.raw_strata, strata_sel.as_deref(), locale, privacy);
        let hist_addr = String::from(self.snapshot.history.queried_address.as_str());
        let completed_addr = self
            .snapshot
            .history
            .completed_address
            .as_deref()
            .map(String::from);
        let hist_window = self.snapshot.history.window_days;
        let hist_origin = if self.snapshot.history.is_fixture_data {
            HistoryDataOrigin::OfflineFixture
        } else {
            HistoryDataOrigin::LiveRpc
        };
        let hist_time_weighted = self.snapshot.history.twr_bps;
        let hist_money_weighted = self.snapshot.history.mwr_bps;
        let hist_pin = String::from(self.snapshot.history.snapshot_pin_label.as_str());
        let hist_sel = self.snapshot.history.selected_point_index;
        self.snapshot.history = project_history_slice(
            &hist_addr,
            completed_addr.as_deref(),
            hist_window,
            hist_origin,
            hist_time_weighted,
            hist_money_weighted,
            &hist_pin,
            hist_sel,
            &self.raw_history,
            Vec::new(),
            locale,
            privacy,
        );
        if !self.snapshot.rail_map.nodes.is_empty() {
            let sel = self
                .snapshot
                .rail_map
                .selected_node_id
                .as_deref()
                .map(String::from);
            let mut rebuilt = build_demo_rail_map(locale, privacy);
            rebuilt.selected_node_id = sel;
            self.snapshot.rail_map = rebuilt;
            dirty.mark(DirtySlices::RAIL_MAP);
        }
        self.snapshot.shell.block_pin.block_display = format!(
            "#{}",
            format_grouped_u128(
                u128::from(self.snapshot.shell.block_pin.block_number),
                locale
            )
        );
        dirty.mark(
            DirtySlices::REVIEW
                | DirtySlices::FLEET
                | DirtySlices::STRATA
                | DirtySlices::HISTORY
                | DirtySlices::SAGA
                | DirtySlices::SENTINEL,
        );
    }

    fn evaluate_and_store_heartbeat(&mut self, now_unix_ms: u64, dirty: &mut DirtySlices) {
        let last = self.snapshot.sentinel.last_heartbeat_unix_ms;
        if last == 0 {
            return;
        }
        let status = evaluate_pipeline_heartbeat(last, now_unix_ms, self.heartbeat_warned_stage);
        if let crate::notify::HeartbeatStatus::EmitAlert { stage, .. } = &status {
            self.heartbeat_warned_stage = Some(*stage);
        }
        if self.snapshot.sentinel.heartbeat_status.as_ref() != Some(&status) {
            self.snapshot.sentinel.heartbeat_status = Some(status);
            dirty.mark(DirtySlices::SENTINEL);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "authoritative clock tick updating shell, review gate, handoff TTL/multisig shelf-life, pause/silence expirations, and pipeline heartbeat"
    )]
    fn handle_tick(
        &mut self,
        now_unix_ms: u64,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        if now_unix_ms == self.snapshot.shell.now_unix_ms {
            return;
        }
        // Always advance shell_rev whenever now_unix_ms changes so shells never stall (`P0-07`).
        self.snapshot.shell.now_unix_ms = now_unix_ms;
        self.refresh_block_pin_age();
        dirty.mark(DirtySlices::SHELL);

        // Auto-resume expired policy pauses & clear expired alert silences (`P1-18`).
        let mut sentinel_changed = false;
        for policy in &mut self.snapshot.sentinel.policies {
            if policy.paused
                && let Some(until) = policy.paused_until_unix_ms
                && now_unix_ms >= until
            {
                policy.paused = false;
                policy.pause_state = PolicyPauseState::Active;
                policy.paused_until_unix_ms = None;
                sentinel_changed = true;
            }
        }
        for alert in &mut self.snapshot.sentinel.alerts {
            if let Some(until) = alert.silenced_until_unix_ms
                && now_unix_ms >= until
            {
                alert.silenced_until_unix_ms = None;
                sentinel_changed = true;
            }
        }
        if sentinel_changed {
            self.recompute_sentinel_summary(dirty);
            dirty.mark(DirtySlices::SENTINEL);
        }
        self.evaluate_and_store_heartbeat(now_unix_ms, dirty);

        // Recompute Review gate, export authorization & TTL clock.
        let source_hash_opt = match &self.snapshot.review.review_origin {
            ReviewOrigin::Strategy { .. } => {
                Some(self.snapshot.score.analysis.source_blake3_hex.as_str())
            }
            _ => None,
        };
        let next_gate = evaluate_sign_gate(&SignGateInput {
            now_unix_ms,
            operating_mode: self.snapshot.shell.operating_mode,
            connectivity: self.snapshot.shell.connectivity,
            simulation_status: self.snapshot.review.simulation_status,
            certificate: self.snapshot.review.certificate.as_ref(),
            hazards: &self.snapshot.review.hazards,
            max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
            current_source_blake3_hex: source_hash_opt,
        });
        let has_valid_exec = self
            .snapshot
            .review
            .unsigned_execution
            .as_ref()
            .is_some_and(VerifiedUnsignedExecution::is_complete_and_valid);
        let next_auth = evaluate_export_authorization(&ExportAuthInput {
            gate: &next_gate,
            operating_mode: self.snapshot.shell.operating_mode,
            hazards: &self.snapshot.review.hazards,
            caution_digest_input: &self.snapshot.review.caution_digest_input,
            has_verified_unsigned_execution: has_valid_exec,
            has_blocking_active_intent: self.has_blocking_active_intent(),
            journal_committed_for_qr: self.snapshot.signing_handoff.journal_committed,
        });
        if next_gate != self.snapshot.review.sign_gate
            || next_auth != self.snapshot.review.export_authorization
        {
            let next_verdict = derive_verdict_for_mode(
                &next_gate,
                &self.snapshot.review.hazards,
                self.snapshot.shell.operating_mode,
                self.snapshot.review.certificate.as_ref(),
                now_unix_ms,
            );
            let (clock, progress) =
                compute_ttl_display(&next_gate, self.raw_review.cert_ttl_total_ms);
            self.snapshot.review.has_active_ttl = matches!(
                next_gate,
                SignGateState::Ready { .. } | SignGateState::Expired { .. }
            );
            self.snapshot.review.verdict = next_verdict;
            self.snapshot.review.verdict_headline = next_gate.primary_label();
            self.snapshot.review.sign_gate = next_gate;
            self.snapshot.review.export_authorization = next_auth;
            self.snapshot.review.ttl_clock_display = clock;
            self.snapshot.review.ttl_progress_bps = progress;
            self.sync_single_glow_target(dirty);
            dirty.mark(DirtySlices::REVIEW);
        }

        // Update active external-wallet signing handoff countdown & multisig shelf-life expiry.
        let mut multisig_expired = false;
        if let Some(intent) = self.snapshot.signing_handoff.active_intent.as_mut()
            && intent.status.is_pending()
        {
            if let SigningIntentStatus::CollectingSignatures {
                shelf_life_unix_ms, ..
            } = intent.status
                && now_unix_ms >= shelf_life_unix_ms
            {
                intent.status = SigningIntentStatus::ShelfLifeExpired;
                intent.updated_at_unix_ms = now_unix_ms;
                intent.last_note =
                    Some(SigningIntentStatus::ShelfLifeExpired.plain_english_label());
                self.snapshot.signing_handoff.status = Some(SigningIntentStatus::ShelfLifeExpired);
                self.snapshot.signing_handoff.tone = StatusTone::Garnet;
                self.snapshot.signing_handoff.status_message =
                    SigningIntentStatus::ShelfLifeExpired.plain_english_label();
                self.snapshot.signing_handoff.ttl_clock_display = String::from("00:00");
                multisig_expired = true;
                dirty.mark(DirtySlices::SIGNING_HANDOFF);
            } else {
                let rem_ms = intent.expires_at_unix_ms.saturating_sub(now_unix_ms);
                let prev_tone = self.snapshot.signing_handoff.tone;
                if rem_ms == 0 {
                    let entering_garnet = prev_tone != StatusTone::Garnet;
                    // A wallet error can change the message while the clock and tone stay expired.
                    if entering_garnet
                        || self.snapshot.signing_handoff.ttl_clock_display != "00:00"
                        || self.snapshot.signing_handoff.status_message
                            != crate::model::EXPIRED_SIGN_LABEL
                    {
                        self.snapshot.signing_handoff.ttl_clock_display = String::from("00:00");
                        self.snapshot.signing_handoff.tone = StatusTone::Garnet;
                        self.snapshot.signing_handoff.status_message =
                            String::from(crate::model::EXPIRED_SIGN_LABEL);
                        dirty.mark(DirtySlices::SIGNING_HANDOFF);
                    }
                    if entering_garnet {
                        effects.push(AppEffect::UpdateLiveActivity {
                            kind: String::from("signing_handoff"),
                            entity_id: String::from(intent.intent_id.as_str()),
                            status_label: String::from(crate::model::EXPIRED_SIGN_LABEL),
                            tone: StatusTone::Garnet,
                            digest_short: Some(String::from(intent.approval_digest_short.as_str())),
                        });
                    }
                } else {
                    let rem_secs = rem_ms.div_ceil(1_000);
                    let new_clock = format_ttl_clock(rem_secs);
                    let new_tone = if rem_ms <= crate::model::SAFFRON_TTL_WARNING_MS {
                        StatusTone::Saffron
                    } else {
                        StatusTone::Active
                    };
                    if new_clock != self.snapshot.signing_handoff.ttl_clock_display
                        || new_tone != prev_tone
                    {
                        self.snapshot.signing_handoff.ttl_clock_display = new_clock;
                        self.snapshot.signing_handoff.tone = new_tone;
                        if new_tone == StatusTone::Saffron {
                            self.snapshot.signing_handoff.status_message = String::from(
                                "Expiring soon \u{2014} verify transaction in wallet.",
                            );
                        }
                        dirty.mark(DirtySlices::SIGNING_HANDOFF);
                        if new_tone == StatusTone::Saffron && prev_tone != StatusTone::Saffron {
                            effects.push(AppEffect::UpdateLiveActivity {
                                kind: String::from("signing_handoff"),
                                entity_id: String::from(intent.intent_id.as_str()),
                                status_label: String::from("Expiring soon"),
                                tone: StatusTone::Saffron,
                                digest_short: Some(String::from(
                                    intent.approval_digest_short.as_str(),
                                )),
                            });
                        }
                    }
                }
            }
        }
        if multisig_expired {
            self.refresh_signing_permissions();
            self.recompute_review_gate(dirty);
        }
    }

    fn handle_block_head_observed(
        &mut self,
        chain_id: u64,
        block_number: u64,
        block_hash: &str,
        observed_at_unix_ms: u64,
        lag_ms: u64,
        dirty: &mut DirtySlices,
    ) {
        let feed_tone = if lag_ms >= 5_000 {
            StatusTone::Garnet
        } else if lag_ms >= 1_500 {
            StatusTone::Saffron
        } else {
            StatusTone::Lagoon
        };
        for feed in &mut self.snapshot.sentinel.feeds {
            if feed.chain_id == chain_id {
                feed.head_block = block_number;
                feed.lag_ms = lag_ms;
                feed.tone = feed_tone;
                dirty.mark(DirtySlices::SENTINEL);
                break;
            }
        }
        if self.snapshot.shell.block_pin.chain_id == chain_id {
            self.snapshot.shell.block_pin.block_number = block_number;
            self.snapshot.shell.block_pin.block_display = format!(
                "#{}",
                format_grouped_u128(u128::from(block_number), self.snapshot.shell.locale)
            );
            self.snapshot.shell.block_pin.block_hash_short = abbreviate_hex_id(block_hash);
            self.snapshot.shell.block_pin.observed_at_unix_ms = observed_at_unix_ms;
            self.refresh_block_pin_age();
            dirty.mark(DirtySlices::SHELL);
        }
    }

    fn refresh_block_pin_age(&mut self) {
        let pin = &mut self.snapshot.shell.block_pin;
        pin.age_secs = self
            .snapshot
            .shell
            .now_unix_ms
            .saturating_sub(pin.observed_at_unix_ms)
            / 1_000;
        pin.tone = if self.snapshot.shell.connectivity == ConnectivityState::Offline503 {
            StatusTone::Garnet
        } else if pin.age_secs >= MAX_GATE_PIN_AGE_SECS {
            StatusTone::Saffron
        } else {
            StatusTone::Neutral
        };
    }

    fn recompute_review_gate(&mut self, dirty: &mut DirtySlices) {
        let source_hash_opt = match &self.snapshot.review.review_origin {
            ReviewOrigin::Strategy { .. } => {
                Some(self.snapshot.score.analysis.source_blake3_hex.as_str())
            }
            _ => None,
        };
        let gate = evaluate_sign_gate(&SignGateInput {
            now_unix_ms: self.snapshot.shell.now_unix_ms,
            operating_mode: self.snapshot.shell.operating_mode,
            connectivity: self.snapshot.shell.connectivity,
            simulation_status: self.snapshot.review.simulation_status,
            certificate: self.snapshot.review.certificate.as_ref(),
            hazards: &self.snapshot.review.hazards,
            max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
            current_source_blake3_hex: source_hash_opt,
        });
        let has_valid_exec = self
            .snapshot
            .review
            .unsigned_execution
            .as_ref()
            .is_some_and(VerifiedUnsignedExecution::is_complete_and_valid);
        let export_auth = evaluate_export_authorization(&ExportAuthInput {
            gate: &gate,
            operating_mode: self.snapshot.shell.operating_mode,
            hazards: &self.snapshot.review.hazards,
            caution_digest_input: &self.snapshot.review.caution_digest_input,
            has_verified_unsigned_execution: has_valid_exec,
            has_blocking_active_intent: self.has_blocking_active_intent(),
            journal_committed_for_qr: self.snapshot.signing_handoff.journal_committed,
        });
        let verdict = derive_verdict_for_mode(
            &gate,
            &self.snapshot.review.hazards,
            self.snapshot.shell.operating_mode,
            self.snapshot.review.certificate.as_ref(),
            self.snapshot.shell.now_unix_ms,
        );
        let (clock, progress) = compute_ttl_display(&gate, self.raw_review.cert_ttl_total_ms);
        self.snapshot.review.has_active_ttl = matches!(
            gate,
            SignGateState::Ready { .. } | SignGateState::Expired { .. }
        );
        self.snapshot.review.verdict = verdict;
        self.snapshot.review.verdict_headline = gate.primary_label();
        self.snapshot.review.sign_gate = gate;
        self.snapshot.review.export_authorization = export_auth;
        self.snapshot.review.ttl_clock_display = clock;
        self.snapshot.review.ttl_progress_bps = progress;
        self.sync_single_glow_target(dirty);
        dirty.mark(DirtySlices::REVIEW);
    }

    fn sync_single_glow_target(&mut self, dirty: &mut DirtySlices) {
        let next = if self.snapshot.review.export_authorization.can_launch_wallet {
            Some(String::from("hpm.review.export-cta"))
        } else {
            None
        };
        if self.snapshot.shell.active_glow_target != next {
            self.snapshot.shell.active_glow_target = next;
            dirty.mark(DirtySlices::SHELL);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "two-phase durable write-ahead signing preparation (P0-03, P0-05)"
    )]
    fn handle_initiate_handoff(
        &mut self,
        params: &InitiateHandoffParams,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        // Re-evaluate fail-closed immediately before preparing any outbound signing intent.
        self.recompute_review_gate(dirty);

        // Fail closed if an existing active/recovered intent still locks the nonce!
        if let Some(existing) = self.snapshot.signing_handoff.active_intent.as_ref()
            && existing.status.blocks_retry()
        {
            self.snapshot.signing_handoff.tone = StatusTone::Garnet;
            self.snapshot.signing_handoff.status_message = format!(
                "Double-broadcast blocked: reconcile intent `{}` (nonce #{}) on-chain first.",
                existing.intent_id, existing.nonce
            );
            self.refresh_signing_permissions();
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        }

        // Fail closed unless unified ExportAuthorization strictly permits wallet launch!
        if !self.snapshot.review.export_authorization.can_launch_wallet {
            let reason = self
                .snapshot
                .review
                .export_authorization
                .lock_reason
                .as_deref()
                .or_else(|| self.snapshot.review.sign_gate.recovery_hint())
                .unwrap_or("Signing gate is locked.");
            self.snapshot.signing_handoff.tone = self.snapshot.review.sign_gate.tone();
            self.snapshot.signing_handoff.status_message =
                format!("Handoff refused (fail-closed): {reason}");
            self.refresh_signing_permissions();
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        }

        let SignGateState::Ready {
            execution_id,
            approval_digest,
            approval_digest_short,
            expires_at_unix_ms,
            remaining_secs,
            ttl_band,
        } = &self.snapshot.review.sign_gate
        else {
            return;
        };

        // Derive every wallet-visible & journal field exclusively from VerifiedUnsignedExecution (`P0-03`).
        let Some(unsigned_exec) = self.snapshot.review.unsigned_execution.as_ref() else {
            self.snapshot.signing_handoff.tone = StatusTone::Garnet;
            self.snapshot.signing_handoff.status_message =
                String::from("Handoff refused: verified unsigned execution artifact is missing.");
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        };
        let Some(wallet_verification) = unsigned_exec.derive_wallet_verification(params.transport)
        else {
            self.snapshot.signing_handoff.tone = StatusTone::Garnet;
            self.snapshot.signing_handoff.status_message = format!(
                "Handoff refused: {} verification fields are unavailable for this execution.",
                params.transport.display_name()
            );
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        };

        let now = self.snapshot.shell.now_unix_ms;
        let chain_id = unsigned_exec.chain_id;
        let exported_block = self
            .snapshot
            .review
            .certificate
            .as_ref()
            .map_or(self.snapshot.shell.block_pin.block_number, |c| {
                c.block_number
            });

        let intent_num = self.next_intent_seq;
        self.next_intent_seq = self.next_intent_seq.saturating_add(1);
        let mut intent_id = String::new();
        let _ = write!(intent_id, "intent_{intent_num:04}_{approval_digest_short}");

        let short_for_slice = String::from(approval_digest_short.as_str());
        let plan_id_full = String::from(unsigned_exec.plan_id.as_str());
        let approval_digest_full = String::from(approval_digest.as_str());
        let expires = *expires_at_unix_ms;
        let tone = match ttl_band {
            TtlBand::Nominal => StatusTone::Active,
            TtlBand::Caution => StatusTone::Saffron,
            TtlBand::Expired => StatusTone::Garnet,
        };
        let ttl_clock = format_ttl_clock(*remaining_secs);

        // Two-phase durability (`P0-05`): create record in `Prepared` and emit ONLY
        // `PersistSigningIntent`. External wallet launch waits strictly for `SigningIntentPersisted`!
        let journal_record = SigningIntentRecord {
            intent_id: String::from(intent_id.as_str()),
            run_id: String::from(unsigned_exec.plan_id.as_str()),
            execution_id: String::from(execution_id.as_str()),
            approval_digest: String::from(approval_digest.as_str()),
            approval_digest_short: String::from(approval_digest_short.as_str()),
            chain_id,
            holder: String::from(unsigned_exec.holder.as_str()),
            submitter: String::from(unsigned_exec.submitter.as_str()),
            nonce: unsigned_exec.nonce,
            safe_tx_hash: unsigned_exec.safe_tx_hash.as_deref().map(String::from),
            expected_calldata_keccak: String::from(unsigned_exec.calldata_keccak.as_str()),
            max_fee_ceiling_wei: String::from(unsigned_exec.max_fee_ceiling_wei.as_str()),
            gas_ceiling: unsigned_exec.gas_ceiling,
            transport: params.transport,
            wallet_name: String::from(params.wallet_name.as_str()),
            exported_at_block: exported_block,
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
            expires_at_unix_ms: expires,
            status: SigningIntentStatus::Prepared,
            observed_tx_hash: None,
            last_note: Some(format!(
                "Committing durable signing intent `{intent_id}` before launching {}.",
                params.wallet_name
            )),
        };

        let slice_record = SigningIntentRecord {
            intent_id: String::from(intent_id.as_str()),
            run_id: String::from(unsigned_exec.plan_id.as_str()),
            execution_id: String::from(execution_id.as_str()),
            approval_digest: String::from(approval_digest.as_str()),
            approval_digest_short: String::from(approval_digest_short.as_str()),
            chain_id,
            holder: String::from(unsigned_exec.holder.as_str()),
            submitter: String::from(unsigned_exec.submitter.as_str()),
            nonce: unsigned_exec.nonce,
            safe_tx_hash: unsigned_exec.safe_tx_hash.as_deref().map(String::from),
            expected_calldata_keccak: String::from(unsigned_exec.calldata_keccak.as_str()),
            max_fee_ceiling_wei: String::from(unsigned_exec.max_fee_ceiling_wei.as_str()),
            gas_ceiling: unsigned_exec.gas_ceiling,
            transport: params.transport,
            wallet_name: String::from(params.wallet_name.as_str()),
            exported_at_block: exported_block,
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
            expires_at_unix_ms: expires,
            status: SigningIntentStatus::Prepared,
            observed_tx_hash: None,
            last_note: Some(format!(
                "Committing durable signing intent before launching {}.",
                params.wallet_name
            )),
        };

        self.snapshot.signing_handoff.active_intent = Some(slice_record);
        self.snapshot.signing_handoff.preferred_transport = params.transport;
        self.snapshot.signing_handoff.active_digest_short = Some(short_for_slice);
        self.snapshot.signing_handoff.plan_id = Some(plan_id_full);
        self.snapshot.signing_handoff.approval_digest = Some(approval_digest_full);
        self.snapshot.signing_handoff.wallet_verification = Some(wallet_verification);
        self.snapshot.signing_handoff.co_signer_brief = None;
        self.snapshot.signing_handoff.signer_chips.clear();
        self.snapshot.signing_handoff.ttl_clock_display = ttl_clock;
        self.snapshot.signing_handoff.tone = tone;
        self.snapshot.signing_handoff.status = Some(SigningIntentStatus::Prepared);
        self.snapshot.signing_handoff.journal_committed = false;
        self.snapshot.signing_handoff.sheet_visibility = PanelVisibility::Open;
        self.snapshot.signing_handoff.status_message = format!(
            "Saving durable signing record before launching {}...",
            params.wallet_name
        );
        self.refresh_signing_permissions();
        self.recompute_review_gate(dirty);
        dirty.mark(DirtySlices::SIGNING_HANDOFF);

        effects.push(AppEffect::PersistSigningIntent(Box::new(journal_record)));
    }

    fn handle_signing_intent_persisted(
        &mut self,
        intent_id: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let now = self.snapshot.shell.now_unix_ms;
        let Some(intent) = self.snapshot.signing_handoff.active_intent.as_mut() else {
            return;
        };
        if intent.intent_id != intent_id || intent.status != SigningIntentStatus::Prepared {
            return;
        }
        if now >= intent.expires_at_unix_ms {
            intent.status = SigningIntentStatus::Expired;
            intent.updated_at_unix_ms = now;
            intent.last_note = Some(String::from(crate::model::EXPIRED_SIGN_LABEL));
            self.snapshot.signing_handoff.status = Some(SigningIntentStatus::Expired);
            self.snapshot.signing_handoff.tone = StatusTone::Garnet;
            self.snapshot.signing_handoff.status_message =
                String::from(crate::model::EXPIRED_SIGN_LABEL);
            self.snapshot.signing_handoff.journal_committed = false;
            self.refresh_signing_permissions();
            self.recompute_review_gate(dirty);
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        }

        intent.status = SigningIntentStatus::HandedOffToExternalWallet;
        intent.updated_at_unix_ms = now;
        let transport = intent.transport;
        let wallet_name = String::from(intent.wallet_name.as_str());
        let short_digest = String::from(intent.approval_digest_short.as_str());
        let expires = intent.expires_at_unix_ms;
        let rem_ms = expires.saturating_sub(now);
        let tone = if rem_ms <= crate::model::SAFFRON_TTL_WARNING_MS {
            StatusTone::Saffron
        } else {
            StatusTone::Active
        };
        intent.last_note = Some(format!(
            "Verify transaction fields in {wallet_name} (Plan {short_digest})."
        ));

        self.snapshot.signing_handoff.status = Some(SigningIntentStatus::HandedOffToExternalWallet);
        self.snapshot.signing_handoff.journal_committed = true;
        self.snapshot.signing_handoff.tone = tone;
        self.snapshot.signing_handoff.status_message =
            format!("Verify transaction fields in {wallet_name} (Plan {short_digest})");
        self.refresh_signing_permissions();
        self.recompute_review_gate(dirty);
        dirty.mark(DirtySlices::SIGNING_HANDOFF);

        if transport == ExternalSignerTransport::CrossDeviceHpmLink
            && let Some(session) = self.link_session.as_mut()
            && let Ok(seq) = session.allocate_tx_seq()
        {
            effects.push(AppEffect::SendLinkHandoff {
                session_id: String::from(session.session_id.as_str()),
                seq,
                intent_id: String::from(intent_id),
            });
        }

        effects.push(AppEffect::LaunchExternalWalletHandoff {
            intent_id: String::from(intent_id),
            transport,
            wallet_name: String::from(wallet_name.as_str()),
            approval_digest_short: String::from(short_digest.as_str()),
            expires_at_unix_ms: expires,
        });
        effects.push(AppEffect::UpdateLiveActivity {
            kind: String::from("signing_handoff"),
            entity_id: String::from(intent_id),
            status_label: format!("Confirm tx in {wallet_name}"),
            tone,
            digest_short: Some(short_digest),
        });
        effects.push(AppEffect::PushWatchSnapshot(Box::new(
            self.project_watch_snapshot_v1(),
        )));
    }

    fn handle_signing_intent_persist_failed(
        &mut self,
        intent_id: &str,
        detail: &str,
        dirty: &mut DirtySlices,
    ) {
        if let Some(active) = self.snapshot.signing_handoff.active_intent.as_ref()
            && active.intent_id == intent_id
            && active.status == SigningIntentStatus::Prepared
        {
            self.snapshot.signing_handoff.active_intent = None;
            self.snapshot.signing_handoff.status = None;
            self.snapshot.signing_handoff.journal_committed = false;
            self.snapshot.signing_handoff.tone = StatusTone::Garnet;
            self.snapshot.signing_handoff.status_message = format!(
                "Durable journal write failed — wallet launch blocked fail-closed: {detail}"
            );
            self.refresh_signing_permissions();
            self.recompute_review_gate(dirty);
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
        }
    }

    fn handle_wallet_launch_failed(
        &mut self,
        intent_id: &str,
        reason: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let Some(intent) = self.snapshot.signing_handoff.active_intent.as_mut() else {
            return;
        };
        if intent.intent_id != intent_id {
            return;
        }
        intent.status = SigningIntentStatus::WalletRejected;
        intent.updated_at_unix_ms = self.snapshot.shell.now_unix_ms;
        intent.last_note = Some(format!(
            "External wallet failed to launch ({reason}) — checking nonce #{} on-chain before retry.",
            intent.nonce
        ));
        let chain_id = intent.chain_id;
        let submitter = String::from(intent.submitter.as_str());
        let nonce = intent.nonce;
        let safe_tx_hash = intent.safe_tx_hash.as_deref().map(String::from);
        self.snapshot.signing_handoff.status = Some(SigningIntentStatus::WalletRejected);
        self.snapshot.signing_handoff.tone = StatusTone::Garnet;
        self.snapshot.signing_handoff.status_message = format!(
            "Wallet launch failed ({reason}) — verifying nonce #{nonce} unused before retry."
        );
        self.refresh_signing_permissions();
        dirty.mark(DirtySlices::SIGNING_HANDOFF);
        effects.push(AppEffect::ReconcileNonceOnChain {
            intent_id: String::from(intent_id),
            chain_id,
            submitter,
            nonce,
            safe_tx_hash,
        });
    }

    fn handle_restore_pending_intents(
        &mut self,
        intents: Vec<SigningIntentRecord>,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let pending: Vec<SigningIntentRecord> = intents
            .into_iter()
            .filter(|i| i.status.is_pending())
            .collect();
        let prev_count = self.snapshot.signing_handoff.pending_recovery_count;
        self.snapshot.signing_handoff.pending_recovery_count = pending.len();
        if pending.is_empty() {
            self.pending_recovery_intents.clear();
            let perms_changed = self.refresh_signing_permissions();
            if prev_count != 0 || perms_changed {
                dirty.mark(DirtySlices::SIGNING_HANDOFF);
            }
            self.recompute_review_gate(dirty);
            return;
        }
        for rec in &pending {
            effects.push(AppEffect::ReconcileNonceOnChain {
                intent_id: String::from(rec.intent_id.as_str()),
                chain_id: rec.chain_id,
                submitter: String::from(rec.submitter.as_str()),
                nonce: rec.nonce,
                safe_tx_hash: rec.safe_tx_hash.as_deref().map(String::from),
            });
        }
        let mut iter = pending.into_iter();
        if let Some(first) = iter.next() {
            let short = String::from(first.approval_digest_short.as_str());
            let plan_id = String::from(first.run_id.as_str());
            let digest = String::from(first.approval_digest.as_str());
            let status = first.status;
            let nonce = first.nonce;
            self.snapshot.signing_handoff.active_intent = Some(first);
            self.snapshot.signing_handoff.active_digest_short = Some(short);
            self.snapshot.signing_handoff.plan_id = Some(plan_id);
            self.snapshot.signing_handoff.approval_digest = Some(digest);
            self.snapshot.signing_handoff.status = Some(status);
            self.snapshot.signing_handoff.journal_committed = true;
            self.snapshot.signing_handoff.tone = StatusTone::Saffron;
            self.snapshot.signing_handoff.sheet_visibility = PanelVisibility::Open;
            self.snapshot.signing_handoff.status_message = format!(
                "Recovered unresolved signing intent at nonce #{nonce} — verifying on-chain before allowing retry."
            );
        }
        self.pending_recovery_intents = iter.collect();
        self.refresh_signing_permissions();
        self.recompute_review_gate(dirty);
        dirty.mark(DirtySlices::SIGNING_HANDOFF);
    }

    fn handle_request_reconciliation(
        &mut self,
        intent_id: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let Some(intent) = self.snapshot.signing_handoff.active_intent.as_mut() else {
            return;
        };
        if intent.intent_id != intent_id {
            return;
        }
        if intent.status == SigningIntentStatus::BroadcastConfirmed {
            return;
        }
        intent.status = SigningIntentStatus::ReconcilingOnChain;
        intent.updated_at_unix_ms = self.snapshot.shell.now_unix_ms;
        let chain_id = intent.chain_id;
        let submitter = String::from(intent.submitter.as_str());
        let nonce = intent.nonce;
        let safe_tx_hash = intent.safe_tx_hash.as_deref().map(String::from);
        self.snapshot.signing_handoff.status = Some(SigningIntentStatus::ReconcilingOnChain);
        self.snapshot.signing_handoff.tone = StatusTone::Active;
        self.snapshot.signing_handoff.status_message =
            String::from("Checking transaction status on-chain via eRPC...");
        self.refresh_signing_permissions();
        dirty.mark(DirtySlices::SIGNING_HANDOFF);
        effects.push(AppEffect::ReconcileNonceOnChain {
            intent_id: String::from(intent_id),
            chain_id,
            submitter,
            nonce,
            safe_tx_hash,
        });
    }

    fn handle_record_multisig_progress(
        &mut self,
        params: MultisigProgressParams,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        if params.threshold == 0 {
            return;
        }
        let now = self.snapshot.shell.now_unix_ms;
        let Some(intent) = self.snapshot.signing_handoff.active_intent.as_mut() else {
            return;
        };
        if intent.intent_id != params.intent_id || !intent.status.is_pending() {
            return;
        }
        let target = if now >= params.shelf_life_unix_ms {
            SigningIntentStatus::ShelfLifeExpired
        } else if params.signed_count >= params.threshold {
            SigningIntentStatus::ThresholdMet {
                signed_count: params.signed_count,
                threshold: params.threshold,
            }
        } else {
            SigningIntentStatus::CollectingSignatures {
                signed_count: params.signed_count,
                threshold: params.threshold,
                shelf_life_unix_ms: params.shelf_life_unix_ms,
            }
        };
        intent.status = target;
        intent.updated_at_unix_ms = now;
        let note = target.plain_english_label();
        intent.last_note = Some(String::from(note.as_str()));
        let persist_copy = SigningIntentRecord {
            intent_id: String::from(intent.intent_id.as_str()),
            run_id: String::from(intent.run_id.as_str()),
            execution_id: String::from(intent.execution_id.as_str()),
            approval_digest: String::from(intent.approval_digest.as_str()),
            approval_digest_short: String::from(intent.approval_digest_short.as_str()),
            chain_id: intent.chain_id,
            holder: String::from(intent.holder.as_str()),
            submitter: String::from(intent.submitter.as_str()),
            nonce: intent.nonce,
            safe_tx_hash: intent.safe_tx_hash.as_deref().map(String::from),
            expected_calldata_keccak: String::from(intent.expected_calldata_keccak.as_str()),
            max_fee_ceiling_wei: String::from(intent.max_fee_ceiling_wei.as_str()),
            gas_ceiling: intent.gas_ceiling,
            transport: intent.transport,
            wallet_name: String::from(intent.wallet_name.as_str()),
            exported_at_block: intent.exported_at_block,
            created_at_unix_ms: intent.created_at_unix_ms,
            updated_at_unix_ms: intent.updated_at_unix_ms,
            expires_at_unix_ms: intent.expires_at_unix_ms,
            status: intent.status,
            observed_tx_hash: intent.observed_tx_hash.as_deref().map(String::from),
            last_note: intent.last_note.as_deref().map(String::from),
        };
        self.snapshot.signing_handoff.status = Some(target);
        self.snapshot.signing_handoff.status_message = note;
        self.snapshot.signing_handoff.tone = match target {
            SigningIntentStatus::ThresholdMet { .. } => StatusTone::Lagoon,
            SigningIntentStatus::ShelfLifeExpired => StatusTone::Garnet,
            _ => StatusTone::Active,
        };
        self.snapshot.signing_handoff.signer_chips = params.signer_chips;
        if params.co_signer_brief.is_some() {
            self.snapshot.signing_handoff.co_signer_brief = params.co_signer_brief;
        }
        self.refresh_signing_permissions();
        self.recompute_review_gate(dirty);
        dirty.mark(DirtySlices::SIGNING_HANDOFF);
        effects.push(AppEffect::PersistSigningIntent(Box::new(persist_copy)));
    }

    fn handle_replace_at_same_nonce(
        &mut self,
        intent_id: &str,
        reason: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        if !self.snapshot.shell.operating_mode.allows_live_signing() {
            self.snapshot.signing_handoff.status_message =
                String::from("Same-nonce replacement is disabled outside Live mode.");
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        }
        let Some(intent) = self.snapshot.signing_handoff.active_intent.as_ref() else {
            return;
        };
        if intent.intent_id != intent_id || !intent.status.allows_same_nonce_replacement() {
            self.snapshot.signing_handoff.tone = StatusTone::Saffron;
            self.snapshot.signing_handoff.status_message = format!(
                "Same-nonce replacement unavailable in state `{}`.",
                intent.status.plain_english_label()
            );
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        }
        effects.push(AppEffect::RequestSameNonceReplacement {
            intent_id: String::from(intent_id),
            chain_id: intent.chain_id,
            submitter: String::from(intent.submitter.as_str()),
            nonce: intent.nonce,
            reason: String::from(reason),
        });
        self.snapshot.signing_handoff.status_message = format!(
            "Requested replacement proposal at fixed nonce #{} ({reason}).",
            intent.nonce
        );
        dirty.mark(DirtySlices::SIGNING_HANDOFF);
    }

    fn handle_handoff_returned(
        &mut self,
        intent_id: &str,
        reported_tx_hash: Option<&str>,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let Some(intent) = self.snapshot.signing_handoff.active_intent.as_mut() else {
            return;
        };
        if intent.intent_id != intent_id {
            return;
        }
        intent.status = SigningIntentStatus::ReconcilingOnChain;
        intent.updated_at_unix_ms = self.snapshot.shell.now_unix_ms;
        if let Some(hash) = reported_tx_hash {
            intent.observed_tx_hash = Some(String::from(hash));
        }
        intent.last_note = Some(String::from(
            "Returned from wallet \u{2014} verifying nonce & bytes on-chain via eRPC.",
        ));
        self.snapshot.signing_handoff.status = Some(SigningIntentStatus::ReconcilingOnChain);
        self.snapshot.signing_handoff.tone = StatusTone::Active;
        self.snapshot.signing_handoff.status_message = String::from(
            "Reconciling on-chain nonce via eRPC (zero double-broadcast guard active).",
        );
        let chain_id = intent.chain_id;
        let submitter = String::from(intent.submitter.as_str());
        let nonce = intent.nonce;
        let safe_tx_hash = intent.safe_tx_hash.as_deref().map(String::from);
        dirty.mark(DirtySlices::SIGNING_HANDOFF);
        effects.push(AppEffect::ReconcileNonceOnChain {
            intent_id: String::from(intent_id),
            chain_id,
            submitter,
            nonce,
            safe_tx_hash,
        });
    }

    fn handle_handoff_rejected(
        &mut self,
        intent_id: &str,
        code: u32,
        reason: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let Some(intent) = self.snapshot.signing_handoff.active_intent.as_mut() else {
            return;
        };
        if intent.intent_id != intent_id {
            return;
        }
        intent.status = SigningIntentStatus::WalletRejected;
        intent.updated_at_unix_ms = self.snapshot.shell.now_unix_ms;
        intent.last_note = Some(format!(
            "Wallet rejected (code {code}: {reason}); reconciling nonce #{} before retry.",
            intent.nonce
        ));
        self.snapshot.signing_handoff.status = Some(SigningIntentStatus::WalletRejected);
        self.snapshot.signing_handoff.tone = StatusTone::Saffron;
        self.snapshot.signing_handoff.status_message = format!(
            "Signing rejected in {} (code {code}) \u{2014} verifying nonce #{} unused before retry.",
            intent.wallet_name, intent.nonce
        );
        let chain_id = intent.chain_id;
        let submitter = String::from(intent.submitter.as_str());
        let nonce = intent.nonce;
        let safe_tx_hash = intent.safe_tx_hash.as_deref().map(String::from);
        dirty.mark(DirtySlices::SIGNING_HANDOFF);
        effects.push(AppEffect::ReconcileNonceOnChain {
            intent_id: String::from(intent_id),
            chain_id,
            submitter,
            nonce,
            safe_tx_hash,
        });
    }

    fn handle_reconcile_intent(
        &mut self,
        intent_id: &str,
        observation: &NonceObservation,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let Some(intent) = self.snapshot.signing_handoff.active_intent.as_mut() else {
            return;
        };
        if intent.intent_id != intent_id {
            return;
        }
        let outcome = reconcile_nonce_observation(intent, observation);
        apply_reconciliation_outcome(intent, &outcome, observation.now_unix_ms);
        let new_status = intent.status;
        self.snapshot.signing_handoff.status = Some(new_status);

        match &outcome {
            ReconciliationOutcome::AttachedExistingBroadcast { tx_hash, note } => {
                self.snapshot.signing_handoff.tone = StatusTone::Lagoon;
                self.snapshot.signing_handoff.status_message = String::from(note.as_str());
                self.snapshot.signing_handoff.history_count = self
                    .snapshot
                    .signing_handoff
                    .history_count
                    .saturating_add(1);
                effects.push(AppEffect::UpdateLiveActivity {
                    kind: String::from("signing_handoff"),
                    entity_id: String::from(intent_id),
                    status_label: format!("Broadcast verified ({})", abbreviate_hex_id(tx_hash)),
                    tone: StatusTone::Lagoon,
                    digest_short: Some(String::from(intent.approval_digest_short.as_str())),
                });
            }
            ReconciliationOutcome::StillPendingReconciliation { reason } => {
                self.snapshot.signing_handoff.tone = StatusTone::Saffron;
                self.snapshot.signing_handoff.status_message = String::from(reason.as_str());
            }
            ReconciliationOutcome::SafeToRetry { note } => {
                self.snapshot.signing_handoff.tone = StatusTone::Neutral;
                self.snapshot.signing_handoff.status_message = String::from(note.as_str());
                self.snapshot.signing_handoff.history_count = self
                    .snapshot
                    .signing_handoff
                    .history_count
                    .saturating_add(1);
            }
            ReconciliationOutcome::ExpiredUnused { note }
            | ReconciliationOutcome::InvalidatedNonceConsumed { note, .. } => {
                self.snapshot.signing_handoff.tone = StatusTone::Garnet;
                self.snapshot.signing_handoff.status_message = String::from(note.as_str());
                self.snapshot.signing_handoff.history_count = self
                    .snapshot
                    .signing_handoff
                    .history_count
                    .saturating_add(1);
            }
        }

        dirty.mark(DirtySlices::SIGNING_HANDOFF);
        self.refresh_signing_permissions();
        self.recompute_review_gate(dirty);
        effects.push(AppEffect::PushWatchSnapshot(Box::new(
            self.project_watch_snapshot_v1(),
        )));
    }

    fn handle_cancel_handoff(&mut self, intent_id: &str, dirty: &mut DirtySlices) {
        let Some(intent) = self.snapshot.signing_handoff.active_intent.as_ref() else {
            return;
        };
        if intent.intent_id != intent_id {
            return;
        }
        if intent.status.blocks_retry() && intent.status != SigningIntentStatus::BroadcastConfirmed
        {
            self.snapshot.signing_handoff.tone = StatusTone::Saffron;
            self.snapshot.signing_handoff.status_message = format!(
                "Cannot dismiss intent `{intent_id}` while nonce #{} is unverified on-chain.",
                intent.nonce
            );
            self.refresh_signing_permissions();
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        }
        self.snapshot.signing_handoff.active_intent = None;
        self.snapshot.signing_handoff.active_digest_short = None;
        self.snapshot.signing_handoff.plan_id = None;
        self.snapshot.signing_handoff.approval_digest = None;
        self.snapshot.signing_handoff.wallet_verification = None;
        self.snapshot.signing_handoff.co_signer_brief = None;
        self.snapshot.signing_handoff.signer_chips.clear();
        self.snapshot.signing_handoff.status = None;
        self.snapshot.signing_handoff.journal_committed = false;
        self.snapshot.signing_handoff.ttl_clock_display = String::from("00:00");
        self.snapshot.signing_handoff.tone = StatusTone::Neutral;
        self.snapshot.signing_handoff.sheet_visibility = PanelVisibility::Closed;
        self.snapshot.signing_handoff.status_message =
            String::from("Ready for zero-custody external wallet handoff.");
        // Promote next pending recovered intent if any remain.
        if self.pending_recovery_intents.is_empty() {
            self.snapshot.signing_handoff.pending_recovery_count = 0;
        } else {
            let next = self.pending_recovery_intents.remove(0);
            self.snapshot.signing_handoff.pending_recovery_count =
                self.pending_recovery_intents.len().saturating_add(1);
            self.snapshot.signing_handoff.status = Some(next.status);
            self.snapshot.signing_handoff.active_digest_short =
                Some(String::from(next.approval_digest_short.as_str()));
            self.snapshot.signing_handoff.plan_id = Some(String::from(next.run_id.as_str()));
            self.snapshot.signing_handoff.approval_digest =
                Some(String::from(next.approval_digest.as_str()));
            self.snapshot.signing_handoff.active_intent = Some(next);
            self.snapshot.signing_handoff.journal_committed = true;
            self.snapshot.signing_handoff.sheet_visibility = PanelVisibility::Open;
        }
        self.refresh_signing_permissions();
        self.recompute_review_gate(dirty);
        dirty.mark(DirtySlices::SIGNING_HANDOFF);
    }

    fn find_saga(&self, saga_id: &str) -> Option<&BridgeSagaRecord> {
        let idx = *self.saga_index.get(saga_id)?;
        self.snapshot.saga.sagas.get(idx)
    }

    fn handle_resimulate_saga_wave1(
        &mut self,
        saga_id: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let Some(saga) = self.find_saga(saga_id) else {
            return;
        };
        if !matches!(
            saga.state,
            BridgeSagaState::SettledReserved | BridgeSagaState::Wave1ResimRequired
        ) {
            self.snapshot.shell.status_banner = Some(format!(
                "Saga `{saga_id}` is in `{}` — Wave-1 re-simulation requires finalized destination settlement.",
                saga.state.label()
            ));
            dirty.mark(DirtySlices::SHELL);
            return;
        }
        let Some(dst_block_hash) = saga.dst_block_hash.as_deref() else {
            return;
        };
        let Some(delivered) = saga.actual_delivered_amount_raw.filter(|&a| a > 0) else {
            return;
        };
        let dst_chain_id = saga.dst_chain_id;
        let hash_copy = String::from(dst_block_hash);
        effects.push(AppEffect::RequestWave1Resimulation {
            saga_id: String::from(saga_id),
            dst_chain_id,
            dst_block_hash: hash_copy,
            actual_delivered_amount_raw: format!("{delivered}"),
        });
    }

    fn handle_prepare_saga_wave1_review(&mut self, saga_id: &str, dirty: &mut DirtySlices) {
        let now = self.snapshot.shell.now_unix_ms;
        let Some(saga) = self.find_saga(saga_id) else {
            self.snapshot.shell.status_banner = Some(format!("Saga `{saga_id}` not found."));
            dirty.mark(DirtySlices::SHELL);
            return;
        };
        let elig = saga.wave1_approval_eligibility(now);
        if !elig.eligible {
            self.snapshot.shell.status_banner = elig.block_reason.or_else(|| {
                Some(String::from(
                    "Wave 1 cannot open Review until a fresh matching destination re-simulation exists.",
                ))
            });
            dirty.mark(DirtySlices::SHELL);
            return;
        }
        let Some(resim) = saga.wave1_resim.as_ref() else {
            return;
        };
        let dst_chain_id = saga.dst_chain_id;
        let dst_block_hash = String::from(resim.dst_block_hash.as_str());
        let delivered_str = format!("{}", resim.simulated_input_amount_raw);
        let cert = SimulationCertificateMeta {
            execution_id: String::from(resim.execution_id.as_str()),
            approval_digest: String::from(resim.approval_digest.as_str()),
            expires_at_unix_ms: resim.expires_at_unix_ms,
            chain_id: dst_chain_id,
            block_number: resim.dst_block_number,
            block_hash: String::from(resim.dst_block_hash.as_str()),
            block_observed_at_unix_ms: now,
            guard_verified: true,
            source_blake3_hex: None,
            unsigned_execution: None,
        };
        // Invalidate any unrelated previous Review plan and bind exact Saga Wave-1 origin (`P0-06`).
        self.snapshot.review.review_origin = ReviewOrigin::SagaWave1 {
            saga_id: String::from(saga_id),
            dst_chain_id,
            dst_block_hash,
            actual_delivered_amount_raw: delivered_str,
        };
        self.snapshot.review.plan_title = format!("Bridge Saga Wave 1 ({saga_id})");
        self.snapshot.review.plan_id = format!("saga:{saga_id}");
        self.snapshot.review.certificate = Some(cert);
        self.snapshot.review.unsigned_execution = None;
        self.snapshot.review.caution_digest_input.clear();
        self.snapshot.review.hazards.clear();
        self.snapshot.review.simulation_status = SimulationStatus::Certified;
        self.snapshot.shell.route = Route::Review;
        self.recompute_review_gate(dirty);
        dirty.mark(DirtySlices::REVIEW | DirtySlices::SHELL);
    }

    fn handle_advance_saga_demo(
        &mut self,
        saga_id: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        if self.snapshot.shell.operating_mode != OperatingMode::DemoLocked {
            self.snapshot.shell.status_banner = Some(String::from(
                "Demo saga stepping is disabled outside Demo mode.",
            ));
            dirty.mark(DirtySlices::SHELL);
            return;
        }
        let now = self.snapshot.shell.now_unix_ms;
        let Some(saga) = self.find_saga(saga_id) else {
            return;
        };
        let state = saga.state;
        let expected = saga.expected_amount_raw;
        let delivered = saga.actual_delivered_amount_raw.unwrap_or(expected);
        let dst_hash = saga.dst_block_hash.as_deref().map_or_else(
            || String::from("0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"),
            String::from,
        );
        let target_confs = saga.target_confirmations;
        match state {
            BridgeSagaState::Wave0Pending => {
                self.mutate_saga(
                    saga_id,
                    |s| s.confirm_source(21_402_880, now),
                    dirty,
                    effects,
                );
            }
            BridgeSagaState::SourceConfirmed => {
                self.mutate_saga(
                    saga_id,
                    |s| s.observe_dest_unfinalized(54_218_396, &dst_hash, delivered, 4, now),
                    dirty,
                    effects,
                );
            }
            BridgeSagaState::DestObservedUnfinalized => {
                let _ = self.mutate_saga(
                    saga_id,
                    |s| {
                        s.settle_and_reserve(&dst_hash, delivered, target_confs, now)?;
                        s.require_wave1_resim(now)
                    },
                    dirty,
                    effects,
                );
            }
            BridgeSagaState::SettledReserved | BridgeSagaState::Wave1ResimRequired => {
                let receipt = Wave1ResimReceipt {
                    dst_block_number: 54_218_402,
                    dst_block_hash: dst_hash,
                    simulated_input_amount_raw: delivered,
                    execution_id: String::from(crate::fixtures::DEMO_CLEAN_EXECUTION_ID),
                    approval_digest: String::from(crate::fixtures::DEMO_CLEAN_APPROVAL_DIGEST),
                    market_drift_bps: -4,
                    expires_at_unix_ms: now.saturating_add(120_000),
                };
                self.mutate_saga(
                    saga_id,
                    |s| s.record_wave1_resim(receipt, now),
                    dirty,
                    effects,
                );
            }
            _ => {}
        }
    }

    fn handle_prepare_sentinel_exit(
        &mut self,
        event_id: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let Some(alert) = self
            .snapshot
            .sentinel
            .alerts
            .iter()
            .find(|a| a.event_id == event_id)
        else {
            self.snapshot.shell.status_banner =
                Some(format!("Sentinel event `{event_id}` not found."));
            dirty.mark(DirtySlices::SHELL);
            return;
        };
        let policy_id = String::from(alert.policy_id.as_str());
        let chain_id = alert.chain_id;
        if let Some(prev) = self.active_sim_seq.take() {
            effects.push(AppEffect::CancelRequest { request_seq: prev });
        }
        let seq = self.alloc_request_seq();
        self.active_sim_seq = Some(seq);
        self.active_sim_source_hash = None;
        let origin = ReviewOrigin::SentinelExit {
            event_id: String::from(event_id),
            policy_id: String::from(policy_id.as_str()),
            chain_id,
        };
        self.pending_sim_origin = Some(ReviewOrigin::SentinelExit {
            event_id: String::from(event_id),
            policy_id: String::from(policy_id.as_str()),
            chain_id,
        });
        // Synchronously invalidate any unrelated previous Review certification (`P0-06`)!
        self.snapshot.review.review_origin = origin;
        self.snapshot.review.plan_title =
            format!("Sentinel Emergency Exit ({policy_id} \u{00b7} {event_id})");
        self.snapshot.review.plan_id = format!("sentinel:{event_id}");
        self.snapshot.review.certificate = None;
        self.snapshot.review.unsigned_execution = None;
        self.snapshot.review.caution_digest_input.clear();
        self.snapshot.review.hazards.clear();
        self.snapshot.review.simulation_status = SimulationStatus::Pending;
        self.snapshot.shell.route = Route::Review;
        self.recompute_review_gate(dirty);
        dirty.mark(DirtySlices::REVIEW | DirtySlices::SHELL);
        effects.push(AppEffect::SimulateSentinelExit {
            request_seq: seq,
            event_id: String::from(event_id),
            policy_id,
            chain_id,
        });
    }

    fn mutate_saga<F>(
        &mut self,
        saga_id: &str,
        op: F,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) -> Option<u64>
    where
        F: FnOnce(&mut BridgeSagaRecord) -> Result<(), crate::saga::SagaError>,
    {
        let idx = *self.saga_index.get(saga_id)?;
        let saga = self.snapshot.saga.sagas.get_mut(idx)?;
        let before = SagaContribution::of(saga);
        match op(saga) {
            Ok(()) => {
                let after = SagaContribution::of(saga);
                let dst_chain_id = saga.dst_chain_id;
                let label = String::from(saga.state.label());
                let tone = match saga.state {
                    BridgeSagaState::Completed => StatusTone::Lagoon,
                    BridgeSagaState::Wave1ResimRequired
                    | BridgeSagaState::SettledReserved
                    | BridgeSagaState::RecoverableCustodyHold => StatusTone::Saffron,
                    BridgeSagaState::SourceConfirmed if saga.reorg_rollback_count > 0 => {
                        StatusTone::Saffron
                    }
                    _ => StatusTone::Active,
                };
                let fleet_changed = self.apply_saga_delta(before, after);
                dirty.mark(if fleet_changed {
                    DirtySlices::SAGA | DirtySlices::FLEET
                } else {
                    DirtySlices::SAGA
                });
                effects.push(AppEffect::UpdateLiveActivity {
                    kind: String::from("bridge_saga"),
                    entity_id: String::from(saga_id),
                    status_label: label,
                    tone,
                    digest_short: None,
                });
                effects.push(AppEffect::PushWatchSnapshot(Box::new(
                    self.project_watch_snapshot_v1(),
                )));
                Some(dst_chain_id)
            }
            Err(err) => {
                self.snapshot.shell.status_banner = Some(format!("Saga `{saga_id}`: {err}"));
                dirty.mark(DirtySlices::SHELL);
                None
            }
        }
    }

    fn apply_saga_added(&mut self, contrib: SagaContribution) -> bool {
        let prev_totals = self.saga_counters.transit_totals();
        self.saga_counters.add(contrib);
        self.sync_saga_counter_views(prev_totals)
    }

    fn apply_saga_delta(&mut self, before: SagaContribution, after: SagaContribution) -> bool {
        let prev_totals = self.saga_counters.transit_totals();
        if !self.saga_counters.try_replace(before, after) {
            return self.refresh_saga_counters();
        }
        self.sync_saga_counter_views(prev_totals)
    }

    fn sync_saga_counter_views(&mut self, prev_totals: SagaTransitTotals) -> bool {
        self.snapshot.saga.active_count = self.saga_counters.active_count;
        self.snapshot.saga.awaiting_wave1_count = self.saga_counters.awaiting_wave1_count;
        let next_totals = self.saga_counters.transit_totals();
        let display_key = (self.snapshot.shell.locale, self.snapshot.shell.privacy);
        let key_changed = self.saga_display_key != display_key;
        let transit_changed = next_totals.in_transit_usdc_raw != prev_totals.in_transit_usdc_raw;
        let awaiting_changed =
            next_totals.awaiting_wave1_usdc_raw != prev_totals.awaiting_wave1_usdc_raw;
        if !key_changed && !transit_changed && !awaiting_changed {
            return false;
        }
        self.saga_display_key = display_key;
        let spec = crate::format::AmountFormatSpec::usdc(
            display_key.0,
            crate::format::SignDisplay::Standard,
            display_key.1,
        );
        let mut fleet_changed = false;
        if key_changed || transit_changed {
            let raw = i128::try_from(next_totals.in_transit_usdc_raw).unwrap_or(i128::MAX);
            let formatted = crate::format::format_amount_i128(raw, spec).display;
            if self.snapshot.fleet.in_transit_usdc_display != formatted {
                self.snapshot.fleet.in_transit_usdc_display = String::from(formatted.as_str());
                fleet_changed = true;
            }
            self.snapshot.saga.in_transit_usdc_display = formatted;
        }
        if key_changed || awaiting_changed {
            let raw = i128::try_from(next_totals.awaiting_wave1_usdc_raw).unwrap_or(i128::MAX);
            let formatted = crate::format::format_amount_i128(raw, spec).display;
            if self.snapshot.fleet.awaiting_wave1_usdc_display != formatted {
                self.snapshot.fleet.awaiting_wave1_usdc_display = String::from(formatted.as_str());
                fleet_changed = true;
            }
            self.snapshot.saga.awaiting_wave1_usdc_display = formatted;
        }
        fleet_changed
    }

    fn refresh_saga_counters(&mut self) -> bool {
        self.saga_counters = SagaCounters::from_sagas(&self.snapshot.saga.sagas);
        self.snapshot.saga.active_count = self.saga_counters.active_count;
        self.snapshot.saga.awaiting_wave1_count = self.saga_counters.awaiting_wave1_count;
        let display_key = (self.snapshot.shell.locale, self.snapshot.shell.privacy);
        let (in_transit, awaiting_wave1) = self
            .saga_counters
            .transit_totals()
            .format_displays(display_key.0, display_key.1);
        self.saga_display_key = display_key;
        let fleet_changed = self.snapshot.fleet.in_transit_usdc_display != in_transit
            || self.snapshot.fleet.awaiting_wave1_usdc_display != awaiting_wave1;
        if fleet_changed {
            self.snapshot.fleet.in_transit_usdc_display = String::from(in_transit.as_str());
            self.snapshot.fleet.awaiting_wave1_usdc_display = String::from(awaiting_wave1.as_str());
        }
        self.snapshot.saga.in_transit_usdc_display = in_transit;
        self.snapshot.saga.awaiting_wave1_usdc_display = awaiting_wave1;
        fleet_changed
    }

    fn acknowledge_sentinel_alert(
        &mut self,
        event_id: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let mut changed = false;
        for alert in &mut self.snapshot.sentinel.alerts {
            if alert.event_id == event_id && !alert.acknowledged {
                alert.acknowledged = true;
                changed = true;
            }
        }
        if changed {
            self.recompute_sentinel_summary(dirty);
            dirty.mark(DirtySlices::SENTINEL);
            effects.push(AppEffect::PushWatchSnapshot(Box::new(
                self.project_watch_snapshot_v1(),
            )));
        }
    }

    fn resolve_sentinel_alert(
        &mut self,
        event_id: &str,
        resolution_tx_hash: Option<&str>,
        note: &str,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let mut changed = false;
        for alert in &mut self.snapshot.sentinel.alerts {
            if alert.event_id == event_id && !alert.resolved {
                alert.resolved = true;
                alert.acknowledged = true;
                alert.outcome_label = resolution_tx_hash.map_or_else(
                    || String::from("Resolved"),
                    |tx| format!("Resolved ({})", abbreviate_hex_id(tx)),
                );
                if !note.trim().is_empty() {
                    alert.plain_verdict = String::from(note);
                }
                changed = true;
            }
        }
        if changed {
            self.recompute_sentinel_summary(dirty);
            dirty.mark(DirtySlices::SENTINEL);
            effects.push(AppEffect::PushWatchSnapshot(Box::new(
                self.project_watch_snapshot_v1(),
            )));
        }
    }

    fn silence_sentinel_alert(
        &mut self,
        event_id: &str,
        duration_secs: u64,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        // Refuse muting an unresolved Critical incident (`P1-16`, anti-nagging policy).
        if let Some(alert) = self
            .snapshot
            .sentinel
            .alerts
            .iter()
            .find(|a| a.event_id == event_id)
            && alert.severity == SentinelSeverity::Critical
            && !alert.resolved
        {
            self.snapshot.shell.status_banner = Some(String::from(
                "Critical unresolved threats cannot be silenced — acknowledge or prepare an exit.",
            ));
            dirty.mark(DirtySlices::SHELL);
            return;
        }
        let until = self
            .snapshot
            .shell
            .now_unix_ms
            .saturating_add(duration_secs.saturating_mul(1_000));
        let mut changed = false;
        for alert in &mut self.snapshot.sentinel.alerts {
            if alert.event_id == event_id {
                alert.silenced_until_unix_ms = Some(until);
                alert.acknowledged = true;
                changed = true;
            }
        }
        if changed {
            self.recompute_sentinel_summary(dirty);
            dirty.mark(DirtySlices::SENTINEL);
            effects.push(AppEffect::PushWatchSnapshot(Box::new(
                self.project_watch_snapshot_v1(),
            )));
        }
    }

    fn pause_policy(
        &mut self,
        policy_id: &str,
        position_id: Option<&str>,
        pause_ttl_secs: u64,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let clamped_ttl = pause_ttl_secs.clamp(
            crate::watch::MIN_PAUSE_TTL_SECS,
            crate::watch::MAX_PAUSE_TTL_SECS,
        );
        let mut matched_pos: Option<String> = None;
        let mut found = false;
        for policy in &mut self.snapshot.sentinel.policies {
            let pos_matches = match (position_id, policy.position_id.as_deref()) {
                (Some(req_pos), Some(pol_pos)) => req_pos == pol_pos,
                (Some(_), None) => false,
                (None, _) => true,
            };
            if policy.policy_id == policy_id && pos_matches {
                // Enter PendingConfirmation — NEVER report confirmed paused until remote ACK (`P0-08`, `P1-18`)!
                policy.paused = false;
                policy.pause_state = PolicyPauseState::PendingConfirmation;
                policy.paused_until_unix_ms = None;
                matched_pos = policy.position_id.as_deref().map(String::from);
                found = true;
                break;
            }
        }
        if found {
            self.pause_capability_nonce = self.pause_capability_nonce.saturating_add(1);
            dirty.mark(DirtySlices::SENTINEL);
            effects.push(AppEffect::PausePolicyRemote {
                policy_id: String::from(policy_id),
                position_id: position_id.map(String::from).or(matched_pos),
                pause_ttl_secs: clamped_ttl,
            });
            effects.push(AppEffect::PushWatchSnapshot(Box::new(
                self.project_watch_snapshot_v1(),
            )));
        }
    }

    fn confirm_policy_pause(
        &mut self,
        policy_id: &str,
        position_id: Option<&str>,
        paused_until_unix_ms: u64,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let now = self.snapshot.shell.now_unix_ms;
        let mut updated = false;
        for policy in &mut self.snapshot.sentinel.policies {
            let pos_matches = match (position_id, policy.position_id.as_deref()) {
                (Some(req_pos), Some(pol_pos)) => req_pos == pol_pos,
                (Some(_), None) => false,
                (None, _) => true,
            };
            if policy.policy_id == policy_id && pos_matches {
                if now < paused_until_unix_ms {
                    policy.paused = true;
                    policy.pause_state = PolicyPauseState::PausedConfirmed;
                    policy.paused_until_unix_ms = Some(paused_until_unix_ms);
                } else {
                    policy.paused = false;
                    policy.pause_state = PolicyPauseState::Active;
                    policy.paused_until_unix_ms = None;
                }
                updated = true;
                break;
            }
        }
        if updated {
            dirty.mark(DirtySlices::SENTINEL);
            effects.push(AppEffect::PushWatchSnapshot(Box::new(
                self.project_watch_snapshot_v1(),
            )));
        }
    }

    fn fail_policy_pause(
        &mut self,
        policy_id: &str,
        position_id: Option<&str>,
        reason: &str,
        dirty: &mut DirtySlices,
    ) {
        for policy in &mut self.snapshot.sentinel.policies {
            let pos_matches = match (position_id, policy.position_id.as_deref()) {
                (Some(req_pos), Some(pol_pos)) => req_pos == pol_pos,
                (Some(_), None) => false,
                (None, _) => true,
            };
            if policy.policy_id == policy_id && pos_matches {
                policy.paused = false;
                policy.pause_state = PolicyPauseState::Failed {
                    reason: String::from(reason),
                };
                policy.paused_until_unix_ms = None;
                dirty.mark(DirtySlices::SENTINEL);
                break;
            }
        }
    }

    fn recompute_sentinel_summary(&mut self, dirty: &mut DirtySlices) {
        // Compute risk strictly from UNRESOLVED action-required threats (`P1-16`):
        // acknowledging stops repeat haptics but NEVER turns unresolved risk into a nominal shield!
        let mut highest = SentinelSeverity::Nominal;
        let mut unack = 0u32;
        let mut unresolved = 0u32;
        for alert in &self.snapshot.sentinel.alerts {
            let needs_operator = matches!(
                alert.who_must_act,
                crate::WhoMustAct::UserActionRequired | crate::WhoMustAct::MultiSigCoSignNeeded
            );
            if needs_operator && !alert.resolved {
                unresolved = unresolved.saturating_add(1);
                if alert.severity > highest {
                    highest = alert.severity;
                }
                if !alert.acknowledged {
                    unack = unack.saturating_add(1);
                }
            }
        }
        self.snapshot.sentinel.overall_severity = highest;
        self.snapshot.sentinel.unacknowledged_count = unack;
        self.snapshot.sentinel.unresolved_count = unresolved;
        self.snapshot.sentinel.summary = if unresolved == 0 {
            String::from("Shield nominal \u{2014} all threats resolved")
        } else if unack == 0 {
            format!("{highest:?} threat unresolved ({unresolved} acknowledged)")
        } else {
            format!("{highest:?} threat triage ({unresolved} unresolved, {unack} unack)")
        };
        if self.snapshot.shell.unread_notifications != unack {
            self.snapshot.shell.unread_notifications = unack;
            dirty.mark(DirtySlices::SHELL);
        }
    }

    fn handle_watch_action(
        &mut self,
        intent: WatchActionIntent,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        match intent {
            WatchActionIntent::SilencePassiveAlert {
                alert_id,
                duration_secs,
            } => {
                self.silence_sentinel_alert(&alert_id, duration_secs, dirty, effects);
            }
            WatchActionIntent::AcknowledgeSentinelEvent { event_id } => {
                self.acknowledge_sentinel_alert(&event_id, dirty, effects);
            }
            WatchActionIntent::PauseAutomationPolicy {
                policy_id,
                pause_ttl_secs,
                capability,
            } => {
                let now = self.snapshot.shell.now_unix_ms;
                if capability.policy_id != policy_id
                    || !capability.has_valid_single_position_scope()
                    || now >= capability.expires_at_unix_ms
                {
                    self.snapshot.shell.status_banner = Some(String::from(
                        "Watch pause capability rejected (policy/position scope mismatch or expired).",
                    ));
                    dirty.mark(DirtySlices::SHELL);
                    return;
                }
                if let Some(verifier) = self.pause_verifier.as_ref()
                    && let Err(err) = verifier.verify_for_position(
                        &capability,
                        CapabilityOperation::PausePolicy,
                        &policy_id,
                        &capability.position_id,
                        pause_ttl_secs,
                        now,
                    )
                {
                    self.snapshot.shell.status_banner = Some(format!(
                        "Watch pause capability authentication failed: {err}"
                    ));
                    dirty.mark(DirtySlices::SHELL);
                    return;
                }
                let allowed_ttl = pause_ttl_secs.min(capability.max_pause_ttl_secs);
                let pos_id = String::from(capability.position_id.as_str());
                self.pause_policy(&policy_id, Some(&pos_id), allowed_ttl, dirty, effects);
            }
            WatchActionIntent::HandoffToCompanion {
                activity_type,
                entity_id,
            } => {
                if activity_type.contains("sentinel") {
                    self.snapshot.shell.route = Route::Sentinel;
                    dirty.mark(DirtySlices::SHELL);
                } else if activity_type.contains("saga") {
                    self.snapshot.shell.route = Route::Sagas;
                    dirty.mark(DirtySlices::SHELL);
                } else if activity_type.contains("review") || activity_type.contains("sign") {
                    self.snapshot.shell.route = Route::Review;
                    dirty.mark(DirtySlices::SHELL);
                }
                effects.push(AppEffect::EmitCompanionHandoff {
                    activity_type,
                    entity_id,
                });
            }
        }
    }

    fn handle_register_hpm_link_peer(
        &mut self,
        params: &RegisterLinkPeerParams,
        dirty: &mut DirtySlices,
    ) {
        let qr: PairingQrPayload = match serde_json::from_str(params.qr_json.trim()) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.snapshot.shell.status_banner = Some(format!(
                    "[E8100] Invalid HPM-LINK/1 pairing QR payload: {err}"
                ));
                dirty.mark(DirtySlices::SHELL);
                return;
            }
        };
        if qr.proto != crate::link::HPM_LINK_PROTOCOL {
            self.snapshot.shell.status_banner = Some(format!(
                "[E8100] Unsupported HPM-LINK protocol `{}` (expected `{}`).",
                qr.proto,
                crate::link::HPM_LINK_PROTOCOL
            ));
            dirty.mark(DirtySlices::SHELL);
            return;
        }
        let init_trimmed = qr.ephemeral_pk_hex.trim();
        let Ok(init_bytes) = hex::decode(init_trimmed.strip_prefix("0x").unwrap_or(init_trimmed))
        else {
            self.snapshot.shell.status_banner = Some(String::from(
                "[E8100] Invalid initiator ephemeral_pk_hex in QR.",
            ));
            dirty.mark(DirtySlices::SHELL);
            return;
        };
        let salt_trimmed = qr.sas_salt_hex.trim();
        let Ok(salt_bytes) = hex::decode(salt_trimmed.strip_prefix("0x").unwrap_or(salt_trimmed))
        else {
            self.snapshot.shell.status_banner =
                Some(String::from("[E8100] Invalid sas_salt_hex in QR."));
            dirty.mark(DirtySlices::SHELL);
            return;
        };
        let resp_trimmed = params.responder_pk_hex.trim();
        let Ok(resp_bytes) = hex::decode(resp_trimmed.strip_prefix("0x").unwrap_or(resp_trimmed))
        else {
            self.snapshot.shell.status_banner =
                Some(String::from("[E8100] Invalid responder_pk_hex."));
            dirty.mark(DirtySlices::SHELL);
            return;
        };
        let (Ok(init_pk), Ok(sas_salt), Ok(resp_pk)) = (
            <[u8; 32]>::try_from(init_bytes.as_slice()),
            <[u8; 16]>::try_from(salt_bytes.as_slice()),
            <[u8; 32]>::try_from(resp_bytes.as_slice()),
        ) else {
            self.snapshot.shell.status_banner = Some(String::from(
                "[E8100] Pairing key or salt byte length mismatch (expected 32B/16B/32B).",
            ));
            dirty.mark(DirtySlices::SHELL);
            return;
        };
        let now = self.snapshot.shell.now_unix_ms;
        let (mut session, _) = PairingSession::start_initiator(PairingStartParams {
            session_id: format!("link_{}", qr.device_id),
            local_device_id: String::from(qr.device_id.as_str()),
            local_label: String::from(qr.device_label.as_str()),
            local_platform: String::from(qr.platform.as_str()),
            initiator_pk: init_pk,
            sas_salt,
            self_hosted_relay_url: qr.self_hosted_relay_url,
            now_unix_ms: now,
            ttl_ms: 600_000,
        });
        match session.accept_peer_handshake(
            &params.responder_device_id,
            &params.responder_label,
            &params.responder_platform,
            resp_pk,
            now,
        ) {
            Ok(sas) => {
                self.snapshot.signing_handoff.link_session = Some(PairedDeviceView {
                    device_id: qr.device_id,
                    label: qr.device_label,
                    platform: qr.platform,
                    state: session.state,
                    sas_code: Some(sas),
                });
                self.link_session = Some(session);
                dirty.mark(DirtySlices::SIGNING_HANDOFF);
            }
            Err(err) => {
                self.snapshot.shell.status_banner = Some(format!("{err}"));
                dirty.mark(DirtySlices::SHELL | DirtySlices::SIGNING_HANDOFF);
            }
        }
    }

    fn handle_link_peer_handshake(
        &mut self,
        params: LinkPeerHandshakeParams,
        dirty: &mut DirtySlices,
    ) {
        let now = self.snapshot.shell.now_unix_ms;
        let Some(session) = self.link_session.as_mut() else {
            return;
        };
        match session.accept_peer_handshake(
            &params.peer_device_id,
            &params.peer_label,
            &params.peer_platform,
            params.responder_pk,
            now,
        ) {
            Ok(sas) => {
                self.snapshot.signing_handoff.link_session = Some(PairedDeviceView {
                    device_id: params.peer_device_id,
                    label: params.peer_label,
                    platform: params.peer_platform,
                    state: session.state,
                    sas_code: Some(sas),
                });
                dirty.mark(DirtySlices::SIGNING_HANDOFF);
            }
            Err(err) => {
                self.snapshot.shell.status_banner = Some(format!("{err}"));
                dirty.mark(DirtySlices::SHELL | DirtySlices::SIGNING_HANDOFF);
            }
        }
    }

    fn handle_confirm_link_sas(&mut self, sas_code: &str, dirty: &mut DirtySlices) {
        let now = self.snapshot.shell.now_unix_ms;
        let Some(session) = self.link_session.as_mut() else {
            return;
        };
        match session.confirm_sas(sas_code, now) {
            Ok(()) => {
                if let Some(view) = self.snapshot.signing_handoff.link_session.as_mut() {
                    view.state = PairingSessionState::Paired;
                }
                dirty.mark(DirtySlices::SIGNING_HANDOFF);
            }
            Err(err) => {
                if let Some(view) = self.snapshot.signing_handoff.link_session.as_mut() {
                    view.state = PairingSessionState::Revoked;
                    view.sas_code = None;
                }
                self.snapshot.shell.status_banner = Some(format!("{err}"));
                dirty.mark(DirtySlices::SIGNING_HANDOFF | DirtySlices::SHELL);
            }
        }
    }
}

fn rebuild_strata_index(raw_strata: &[RawStrataRow]) -> HashMap<String, usize> {
    let mut index = HashMap::with_capacity(raw_strata.len());
    for (idx, row) in raw_strata.iter().enumerate() {
        index.entry(String::from(row.id.as_str())).or_insert(idx);
    }
    index
}

#[cfg(test)]
mod fleet_filter_tests {
    use super::*;
    use crate::fixtures::{DEMO_BASE_BLOCK_HASH, DEMO_HOLDER_ADDRESS, demo_fleet_rows};
    use FleetSortBy::{ExitGapDesc, HealthFactorAsc, LabelAsc, RealizableDesc};

    fn hydrate(last_label: &str) -> AppCommand {
        AppCommand::HydrateLiveSnapshot(Box::new(fleet_payload(last_label)))
    }

    fn fleet_payload(last_label: &str) -> LiveSnapshotPayload {
        // Identical IDs and sort keys, with distinct amounts to expose any reordering.
        let fleet_rows = ["WETH", "WBTC", "WET", "WETH", "Éther", "éther", last_label]
            .into_iter()
            .zip(1_i128..)
            .map(|(label, index)| LiveFleetRowInput {
                id: String::from("shared"),
                label: String::from(label),
                protocol: String::from("Pool"),
                chain: String::from(if index % 2 == 0 { "base" } else { "ethereum" }),
                firn_mark_raw: index * 1_000_000,
                ice_realizable_raw: 900_000,
                delta_24h_raw: 0,
                exit_gap_bps: 3,
                health_factor_bps: None,
                needs_attention: false,
                attention_reason: None,
                tone: StatusTone::Lagoon,
            })
            .collect();
        LiveSnapshotPayload {
            server_now_unix_ms: 1_760_000_000_000,
            chain_id: 8453,
            chain_label: String::from("Base"),
            block_number: 1000,
            block_hash: format!("0x{:064x}", 1000),
            fleet_rows,
            sagas: Vec::new(),
        }
    }

    fn filter(query: &str, chain: Option<&str>, sort_by: FleetSortBy) -> AppCommand {
        AppCommand::UpdateFleetFilter {
            search_query: String::from(query),
            chain_filter: chain.map(String::from),
            sort_by,
        }
    }

    fn compare_full_scan(commands: impl IntoIterator<Item = AppCommand>) {
        let mut core = AppCore::new(TestHarnessConfig::default());
        let mut reference = AppCore::new(TestHarnessConfig::default());
        for (step, command) in commands.into_iter().enumerate() {
            if let AppCommand::UpdateFleetFilter { search_query, .. } = &command {
                // Force a full scan without disturbing either row partition.
                reference.fleet_filter_prefix = None;
                reference.snapshot.fleet.search_query = format!("{search_query}!");
            }
            let expected = reference.dispatch_with_fleet_filter_delta(command.clone());
            assert_eq!(
                core.dispatch_with_fleet_filter_delta(command),
                expected,
                "dispatch at {step}"
            );
            assert_eq!(core.snapshot(), reference.snapshot(), "snapshot at {step}");
            assert_eq!(
                core.hidden_fleet_rows, reference.hidden_fleet_rows,
                "hidden at {step}"
            );
        }
    }

    #[test]
    fn live_redaction_matches_full_projection_across_locale_and_filter_changes() {
        let mut payload = fleet_payload("USDC");
        for row in &mut payload.fleet_rows {
            row.health_factor_bps = match row.label.as_str() {
                "WETH" => Some(10_000_000),
                "WET" => Some(9_999_999),
                "WBTC" => Some(u32::MAX),
                _ => None,
            };
            row.delta_24h_raw = if row.chain == "base" {
                -1_200_000
            } else {
                500_000
            };
        }

        let mut core = AppCore::new(TestHarnessConfig::default());
        let mut reference = AppCore::new(TestHarnessConfig::default());
        // Filter before hydration so both partitions are eligible for reuse.
        for command in [
            filter("wet", None, RealizableDesc),
            AppCommand::HydrateLiveSnapshot(Box::new(payload)),
            AppCommand::ToggleFleetPin {
                position_id: String::from("shared"),
            },
        ] {
            reference.dispatch(command.clone());
            core.dispatch(command);
        }
        assert!(core.live_fleet_projected, "live partitions ready for reuse");
        assert_eq!(core.snapshot.fleet.rows.len(), 3);
        assert_eq!(core.hidden_fleet_rows.len(), 4);
        // Force display changes on the reference to rebuild both partitions from raw rows.
        reference.live_fleet_projected = false;
        for (step, command) in [
            AppCommand::TogglePrivacyMode,
            AppCommand::SetLocale {
                locale: Locale::DeCh,
            },
            AppCommand::SetLocale {
                locale: Locale::Pseudo,
            },
            AppCommand::TogglePrivacyMode,
            AppCommand::TogglePrivacyMode,
            filter("", None, RealizableDesc),
            AppCommand::SetLocale {
                locale: Locale::DeCh,
            },
            AppCommand::TogglePrivacyMode,
        ]
        .into_iter()
        .enumerate()
        {
            let expected = reference.dispatch(command.clone());
            assert_eq!(core.dispatch(command), expected, "dispatch at {step}");
            assert_eq!(core.snapshot(), reference.snapshot(), "snapshot at {step}");
            assert_eq!(
                core.hidden_fleet_rows, reference.hidden_fleet_rows,
                "hidden at {step}"
            );
        }
    }

    #[test]
    fn compact_first_and_last_match_preserve_hidden_source_order() {
        for order in [RealizableDesc, ExitGapDesc, HealthFactorAsc, LabelAsc] {
            for index in [0, 3, 6] {
                let mut compact = AppCore::new(TestHarnessConfig::default());
                let mut full = AppCore::new(TestHarnessConfig::default());
                // All seven source rows have the same ID and amount.
                let mut payload = fleet_payload("USDC");
                for core in [&mut compact, &mut full] {
                    core.dispatch(filter("marker", Some("BASE"), order));
                    core.dispatch(hydrate("USDC"));
                }
                let storage = compact.hidden_fleet_rows.as_ptr();
                let original = payload.fleet_rows.get(index).expect("source row").clone();
                let mut shown = original.clone();
                shown.chain = String::from("base");
                shown.label = String::from("Marker");
                shown.firn_mark_raw = i128::MAX;
                for row in [shown, original] {
                    *payload.fleet_rows.get_mut(index).expect("source row") = row;
                    let mut header = payload.clone();
                    let rows = std::mem::take(&mut header.fleet_rows);
                    let wire = serde_json::to_string(&rows).expect("encode rows");
                    let output = compact.dispatch_compact_live_fleet(Box::new(header), &wire);
                    full.live_fleet_projected = false;
                    let expected =
                        full.dispatch(AppCommand::HydrateLiveSnapshot(Box::new(payload.clone())));
                    assert_eq!(output, Some(expected));
                    assert_eq!(compact.raw_fleet, full.raw_fleet);
                    assert_eq!(compact.snapshot(), full.snapshot());
                    assert_eq!(compact.hidden_fleet_rows, full.hidden_fleet_rows);
                    assert_eq!(compact.hidden_fleet_rows.as_ptr(), storage);
                }
            }
        }
    }

    #[test]
    fn compact_only_match_resizes_hidden_storage_without_reformatting_peers() {
        let mut payload = fleet_payload("USDC");
        let extra = payload.fleet_rows.last().expect("fixture row").clone();
        payload.fleet_rows.resize(9, extra);
        let mut compact = AppCore::new(TestHarnessConfig::default());
        let mut full = AppCore::new(TestHarnessConfig::default());
        for core in [&mut compact, &mut full] {
            core.dispatch(filter("marker", None, RealizableDesc));
            core.dispatch(AppCommand::HydrateLiveSnapshot(Box::new(payload.clone())));
        }
        // Eight hidden rows fit in half the storage needed for nine. The
        // vector can move, but the first row's text should stay allocated.
        let first_label = |core: &AppCore| {
            core.hidden_fleet_rows
                .first()
                .expect("hidden peer")
                .label
                .as_ptr()
        };
        let label = first_label(&compact);
        for name in ["Marker", "WBTC", "Marker"] {
            payload.fleet_rows.get_mut(4).expect("middle row").label = String::from(name);
            let mut header = payload.clone();
            let rows = std::mem::take(&mut header.fleet_rows);
            let wire = serde_json::to_string(&rows).expect("encode rows");
            let actual = compact.dispatch_compact_live_fleet(Box::new(header), &wire);
            full.live_fleet_projected = false;
            let expected =
                full.dispatch(AppCommand::HydrateLiveSnapshot(Box::new(payload.clone())));
            assert_eq!(actual, Some(expected));
            assert_eq!(compact.snapshot(), full.snapshot());
            assert_eq!(compact.hidden_fleet_rows, full.hidden_fleet_rows);
            assert_eq!(
                compact.hidden_fleet_rows.capacity(),
                full.hidden_fleet_rows.capacity()
            );
            assert_eq!(first_label(&compact), label);
        }
    }

    #[test]
    fn compact_ties_rebuild_from_source_and_keep_only_exact_capacity() {
        for (order, query, spare) in [
            (RealizableDesc, "", 0),
            (LabelAsc, "", 0),
            (ExitGapDesc, "", 20),
            (HealthFactorAsc, "", 0),
            (RealizableDesc, "Pool", 0),
        ] {
            let mut compact = AppCore::new(TestHarnessConfig::default());
            let mut full = AppCore::new(TestHarnessConfig::default());
            for core in [&mut compact, &mut full] {
                core.dispatch(filter(query, None, order));
                core.dispatch(hydrate("USDC"));
            }
            let views = &mut compact.snapshot.fleet.rows;
            views.shrink_to_fit();
            views.reserve(spare);
            let buffer = views.as_ptr();

            // The IDs tie. Changing protocol also hides one row in the
            // filtered case even though the previous rows all matched.
            let mut header = fleet_payload("DAI");
            header.fleet_rows.last_mut().expect("last row").protocol = String::from("Vault");
            let expected = full.dispatch(AppCommand::HydrateLiveSnapshot(Box::new(header.clone())));
            let rows = std::mem::take(&mut header.fleet_rows);
            let wire = serde_json::to_string(&rows).expect("encode compact rows");
            let actual = compact.dispatch_compact_live_fleet(Box::new(header), &wire);
            assert_eq!(actual, Some(expected));
            assert_eq!(compact.snapshot(), full.snapshot());
            assert_eq!(compact.raw_fleet, rows);
            assert_eq!(compact.hidden_fleet_rows, full.hidden_fleet_rows);
            if query.is_empty() {
                let rebuilt = &compact.snapshot.fleet.rows;
                assert_eq!(rebuilt.capacity(), rows.len());
                if spare == 0 {
                    assert_eq!(rebuilt.as_ptr(), buffer);
                }
            }
        }
    }

    #[test]
    fn repeated_fleet_ids_require_distinct_exit_amounts() {
        let mut seed = AppCore::new(TestHarnessConfig::default());
        seed.dispatch(hydrate("USDC"));
        // All rows share an ID. Give each a distinct raw exit amount.
        let mut input = seed.raw_fleet;
        for (row, amount) in input.iter_mut().zip(1_i128..) {
            row.ice_realizable_raw = amount;
        }
        let before = input.last().expect("last row").clone();
        let replace = |source: &[RawFleetRow], amount| {
            let mut core = AppCore::new(TestHarnessConfig::default());
            core.refresh_live_fleet(source.to_vec());
            let after = LiveFleetRowInput {
                ice_realizable_raw: amount,
                ..before.clone()
            };
            replace_fleet_row(
                &mut core.snapshot.fleet,
                &mut core.hidden_fleet_rows,
                &before,
                &after,
                core.snapshot.shell.locale,
                core.snapshot.shell.privacy,
            )
        };
        // Moving the highest amount to the bottom must replace the right row.
        assert!(
            matches!(replace(&input, 0), Some(FleetProjection::Reuse(rows, _))
            if rows.last().is_some_and(|row| row.label == "USDC" && row.realizable_raw == 0))
        );
        assert!(replace(&input, 1).is_none(), "would introduce a tie");
        input.first_mut().expect("first row").ice_realizable_raw = 2;
        assert!(replace(&input, 0).is_none(), "untouched rows already tie");
    }

    #[test]
    fn moving_one_visible_row_matches_fresh_realizable_order() {
        let mut seed = AppCore::new(TestHarnessConfig::default());
        seed.dispatch(hydrate("USDC"));
        let mut source = seed.raw_fleet;
        for (index, row) in source.iter_mut().enumerate() {
            row.id = format!("p-{index}");
        }
        source.reverse();
        // The initial amounts tie. Exercise both ends, an interior ID boundary,
        // and a replacement whose sort key does not change.
        for (index, before) in source.iter().enumerate() {
            for (id, amount) in [
                ("p-2", i128::MAX),
                ("p-2", i128::MIN),
                ("p-2a", before.ice_realizable_raw),
                (before.id.as_str(), before.ice_realizable_raw),
            ] {
                let mut updated = source.clone();
                let after = updated.get_mut(index).expect("source row");
                after.id = String::from(id);
                after.ice_realizable_raw = amount;
                after.label = String::from("updated");
                let mut core = AppCore::new(TestHarnessConfig::default());
                core.refresh_live_fleet(source.clone());
                let projection = replace_fleet_row(
                    &mut core.snapshot.fleet,
                    &mut core.hidden_fleet_rows,
                    before,
                    after,
                    core.snapshot.shell.locale,
                    core.snapshot.shell.privacy,
                );
                let mut reference = AppCore::new(TestHarnessConfig::default());
                reference.refresh_live_fleet(updated);
                assert!(
                    matches!(projection, Some(FleetProjection::Reuse(rows, hidden))
                        if rows == reference.snapshot.fleet.rows && hidden.is_empty()),
                    "from {index} to ({amount}, {id})"
                );
            }
        }
    }

    #[test]
    fn changed_fleet_id_requires_distinct_keys_and_all_rows_visible() {
        let mut seed = AppCore::new(TestHarnessConfig::default());
        seed.dispatch(hydrate("USDC"));
        let mut input = seed.raw_fleet;
        for (index, row) in input.iter_mut().enumerate() {
            row.id = format!("p-{index}");
        }
        let before = input.last().expect("last row").clone();
        let replace = |source: &[RawFleetRow], id: &str, query: &str, order| {
            let mut core = AppCore::new(TestHarnessConfig::default());
            core.refresh_live_fleet(source.to_vec());
            core.dispatch(filter(query, None, order));
            let after = LiveFleetRowInput {
                id: String::from(id),
                ..before.clone()
            };
            replace_fleet_row(
                &mut core.snapshot.fleet,
                &mut core.hidden_fleet_rows,
                &before,
                &after,
                core.snapshot.shell.locale,
                core.snapshot.shell.privacy,
            )
        };
        // All amounts match. A new ID changes the secondary sort key.
        assert!(
            matches!(replace(&input, "a", "", RealizableDesc), Some(FleetProjection::Reuse(rows, _))
            if rows.first().is_some_and(|row| row.id == "a" && row.label == "USDC"))
        );
        assert!(replace(&input, "p-1", "", RealizableDesc).is_none());
        assert!(replace(&input, "a", "USDC", RealizableDesc).is_none());
        assert!(replace(&input, "a", "", LabelAsc).is_none());
        input.first_mut().expect("first row").id = String::from("p-1");
        assert!(replace(&input, "a", "", RealizableDesc).is_none());
    }

    #[test]
    fn hidden_id_change_keeps_its_source_slot_and_visible_ties() {
        let mut core = AppCore::new(TestHarnessConfig::default());
        core.dispatch(hydrate("USDC"));
        let mut input = core.raw_fleet.clone();
        let before = input.get_mut(1).expect("hidden WBTC");
        before.id = String::from("old");
        let before = before.clone();
        core.dispatch(filter("WETH", None, LabelAsc));
        core.refresh_live_fleet(input.clone());

        // The new ID may collide. Only the original ID must be unambiguous.
        let after = input.get_mut(1).expect("hidden WBTC");
        after.id = String::from("shared");
        after.firn_mark_raw = i128::MAX;
        let after = after.clone();
        let mut reference = AppCore::new(TestHarnessConfig::default());
        reference.dispatch(filter("WETH", None, LabelAsc));
        reference.refresh_live_fleet(input);
        let replace = |core: &mut AppCore, before: &RawFleetRow, after: &RawFleetRow| {
            replace_fleet_row(
                &mut core.snapshot.fleet,
                &mut core.hidden_fleet_rows,
                before,
                after,
                core.snapshot.shell.locale,
                core.snapshot.shell.privacy,
            )
        };
        let mut shown = after.clone();
        shown.id = String::from("WETH");
        assert!(replace(&mut core, &before, &shown).is_none());
        assert!(replace(&mut reference, &after, &before).is_none());
        assert!(
            matches!(replace(&mut core, &before, &after), Some(FleetProjection::Reuse(rows, hidden))
                if rows == reference.snapshot.fleet.rows && hidden == reference.hidden_fleet_rows)
        );
    }

    #[test]
    fn narrowing_and_restoring_tied_rows_matches_full_scan() {
        compare_full_scan([
            hydrate("USDC"),
            filter("w", None, RealizableDesc),
            filter(" WE\u{2003}", None, RealizableDesc),
            filter("wet", None, RealizableDesc),
            filter("weth", None, RealizableDesc),
            filter("weth ", None, LabelAsc),
            filter("we", Some("BASE"), LabelAsc),
            filter("wet", Some("ethereum"), HealthFactorAsc),
            filter("weth", None, ExitGapDesc),
            filter("w", None, RealizableDesc),
            filter("É", None, RealizableDesc),
            filter("Ét", None, RealizableDesc),
            filter("ét", None, RealizableDesc),
            filter("éth!", None, RealizableDesc),
            filter("éth!!", None, RealizableDesc),
            filter(" ", None, RealizableDesc),
        ]);
    }

    #[test]
    fn editing_a_recent_suffix_matches_full_scan() {
        compare_full_scan([
            hydrate("WETH"),
            filter("weth", None, RealizableDesc),
            filter("wethx", None, RealizableDesc),
            filter(" WETHX ", None, LabelAsc),
            filter("WEtH", None, LabelAsc),
            filter("we", None, RealizableDesc),
            filter(" WEt ", None, RealizableDesc),
            filter("we", None, RealizableDesc),
            filter("wex", None, RealizableDesc),
            filter("weth", None, ExitGapDesc),
            filter("w", None, LabelAsc),
            filter("we", None, LabelAsc),
            // The previous prefix length would split the first Unicode scalar.
            filter("É", None, LabelAsc),
            filter("Éth", None, LabelAsc),
            filter("É", None, LabelAsc),
            filter("Éth", None, LabelAsc),
            filter("éth", None, LabelAsc),
            filter("we", Some("base"), HealthFactorAsc),
            filter("wex", Some("base"), HealthFactorAsc),
            filter("we", None, HealthFactorAsc),
            filter("wex", None, RealizableDesc),
            hydrate("WET"),
            filter("we", None, RealizableDesc),
            filter("wex", None, RealizableDesc),
            AppCommand::TogglePrivacyMode,
            filter("we", None, RealizableDesc),
            filter("", None, RealizableDesc),
        ]);
    }

    #[test]
    fn replacing_fleet_partitions_discards_the_prefix() {
        let mut core = AppCore::new(TestHarnessConfig::default());
        core.dispatch(hydrate("USDC"));
        for reset in [
            hydrate("WETH"),
            AppCommand::SetLocale {
                locale: Locale::DeCh,
            },
            AppCommand::TogglePrivacyMode,
            AppCommand::EnterDemoMode,
            AppCommand::ExitDemoMode,
        ] {
            core.dispatch(filter("we", None, RealizableDesc));
            core.dispatch(filter("wex", None, RealizableDesc));
            assert!(
                core.fleet_filter_prefix.is_some(),
                "missing prefix before {reset:?}"
            );
            core.dispatch(reset);
            assert_eq!(core.fleet_filter_prefix, None, "stale prefix after reset");
        }
    }

    #[test]
    fn narrowing_across_refresh_and_display_changes_matches_full_scan() {
        compare_full_scan([
            hydrate("USDC"),
            filter("w", Some("ethereum"), RealizableDesc),
            AppCommand::TogglePrivacyMode,
            filter("we", Some("ethereum"), RealizableDesc),
            hydrate("WETH"),
            filter("wet", Some("ethereum"), ExitGapDesc),
            AppCommand::SetLocale {
                locale: Locale::DeCh,
            },
            filter("weth", Some("ethereum"), ExitGapDesc),
            filter("", None, RealizableDesc),
            AppCommand::TogglePrivacyMode,
        ]);
    }

    fn payload(size: u32) -> LiveSnapshotPayload {
        let template = demo_fleet_rows().pop().expect("demo position");
        LiveSnapshotPayload {
            server_now_unix_ms: crate::DEFAULT_FROZEN_CLOCK_MS,
            chain_id: 8453,
            chain_label: String::from("Base"),
            block_number: 100,
            block_hash: String::from(DEMO_BASE_BLOCK_HASH),
            fleet_rows: (0..size)
                .map(|i| LiveFleetRowInput {
                    id: format!("pos-{i}"),
                    label: format!("Vault {i}"),
                    chain: String::from("base"),
                    firn_mark_raw: i128::from(i),
                    ice_realizable_raw: i128::from(i),
                    delta_24h_raw: -i128::from(i),
                    exit_gap_bps: i,
                    health_factor_bps: Some(i),
                    ..template.clone()
                })
                .collect(),
            sagas: Vec::new(),
        }
    }

    fn compare_rebuild(core: &mut AppCore, reference: &mut AppCore, command: AppCommand) {
        // Force a fresh source-order projection only for changed inputs. An identical
        // refresh must still leave the fleet revision alone on both sides.
        if let AppCommand::HydrateLiveSnapshot(input) = &command
            && input.fleet_rows != reference.raw_fleet
        {
            reference.live_fleet_projected = false;
        }
        assert_eq!(core.dispatch(command.clone()), reference.dispatch(command));
        assert_eq!(core.snapshot(), reference.snapshot());
        assert_eq!(core.hidden_fleet_rows, reference.hidden_fleet_rows);
        assert_eq!(core.raw_fleet, reference.raw_fleet);
    }

    fn refresh(input: &LiveSnapshotPayload) -> AppCommand {
        AppCommand::HydrateLiveSnapshot(Box::new(input.clone()))
    }

    #[test]
    fn sparse_updates_reuse_untouched_views_and_match_full_dispatch() {
        for sort_by in [RealizableDesc, ExitGapDesc, HealthFactorAsc, LabelAsc] {
            let mut core = AppCore::new(TestHarnessConfig::default());
            let mut reference = AppCore::new(TestHarnessConfig::default());
            let mut input = payload(132);
            for command in [
                filter("", None, sort_by),
                refresh(&input),
                AppCommand::ToggleFleetPin {
                    position_id: String::from("pos-0"),
                },
            ] {
                compare_rebuild(&mut core, &mut reference, command);
            }
            for (count, locale) in [(2, Locale::DeCh), (32, Locale::Pseudo)] {
                compare_rebuild(&mut core, &mut reference, AppCommand::SetLocale { locale });
                let untouched = |app: &AppCore| {
                    app.snapshot
                        .fleet
                        .rows
                        .iter()
                        .find(|r| r.id == "pos-100")
                        .expect("unchanged row")
                        .id
                        .as_ptr()
                };
                let storage = untouched(&core);
                for (i, row) in input.fleet_rows.iter_mut().take(count).enumerate() {
                    row.label = format!("Ω-{count}-{i}");
                    row.firn_mark_raw = if i == 0 { i128::MAX } else { 1 };
                    row.ice_realizable_raw = if i == 0 { i128::MIN } else { i128::MAX };
                    row.delta_24h_raw = if i == 0 { i128::MIN } else { -1 };
                    row.health_factor_bps = if i == 0 { None } else { Some(u32::MAX) };
                    row.exit_gap_bps = u32::MAX;
                    row.needs_attention = true;
                    row.attention_reason = Some(String::from("Review"));
                }
                compare_rebuild(&mut core, &mut reference, refresh(&input));
                assert_eq!(untouched(&core), storage);
                compare_rebuild(&mut core, &mut reference, refresh(&input));
                compare_rebuild(&mut core, &mut reference, AppCommand::TogglePrivacyMode);
            }
        }
    }

    #[test]
    fn sparse_ties_identity_changes_and_dense_batches_match_rebuild() {
        let mut core = AppCore::new(TestHarnessConfig::default());
        let mut reference = AppCore::new(TestHarnessConfig::default());
        let mut input = payload(132);
        let first = input.fleet_rows.first_mut().expect("first");
        first.id = String::from("pos-90");
        first.ice_realizable_raw = 90;
        compare_rebuild(&mut core, &mut reference, refresh(&input));
        // An untouched tie, then breaking and reintroducing the tie. The two rows
        // differ in other fields and must appear exactly as in a fresh unstable sort.
        for (index, amount) in [(1, 500), (0, -1), (0, 90)] {
            input
                .fleet_rows
                .get_mut(index)
                .expect("changed")
                .ice_realizable_raw = amount;
            input.fleet_rows.last_mut().expect("last").delta_24h_raw += 1;
            compare_rebuild(&mut core, &mut reference, refresh(&input));
        }
        input.fleet_rows.swap(0, 1);
        compare_rebuild(&mut core, &mut reference, refresh(&input));
        for (size, count) in [(132, 33), (7, 2), (20, 20)] {
            let mut batch = payload(size);
            compare_rebuild(&mut core, &mut reference, refresh(&batch));
            for row in batch.fleet_rows.iter_mut().take(count) {
                row.label.push('!');
            }
            compare_rebuild(&mut core, &mut reference, refresh(&batch));
        }
    }

    #[test]
    fn sparse_refresh_across_filters_disconnect_and_source_changes_matches_rebuild() {
        let mut core = AppCore::new(TestHarnessConfig::default());
        let mut reference = AppCore::new(TestHarnessConfig::default());
        let mut original = payload(20);
        let mut changed = original.clone();
        // Empty saga lists leave the previous transit totals intact until reset.
        original.sagas = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default())
            .snapshot
            .saga
            .sagas;
        changed.fleet_rows.first_mut().expect("first").label = String::from("Hidden");
        changed.fleet_rows.last_mut().expect("last").chain = String::from("ethereum");
        for command in [
            filter("vault", Some("BASE"), LabelAsc),
            refresh(&original),
            refresh(&changed),
            refresh(&original),
            filter("", None, RealizableDesc),
            refresh(&original),
            refresh(&changed),
            AppCommand::DisconnectBackend {
                reason: String::from("offline"),
            },
            AppCommand::SetWatchOnlyAddress {
                address: String::from(DEMO_HOLDER_ADDRESS),
            },
            refresh(&changed),
            refresh(&original),
            AppCommand::EnterDemoMode,
            refresh(&changed),
            AppCommand::ConnectLiveBackend {
                api_base_url: String::from("http://127.0.0.1:8787"),
            },
            refresh(&changed),
        ] {
            compare_rebuild(&mut core, &mut reference, command);
        }
    }
}
