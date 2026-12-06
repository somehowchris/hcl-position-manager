//! Pure deterministic sans-IO Crux/Elm state machine ([`AppCore`]) (`ADR-031`, `SPEC-17`).
//!
//! Zero internal threads, zero `SystemTime::now()`, zero network/disk I/O inside `dispatch` —
//! every external side effect is returned as a typed [`AppEffect`] for the platform shell
//! (GPUI / `UniFFI` Tokio effect driver / `SwiftUI` / Compose) to execute!

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::fixtures::{
    DEMO_GUARD_ADDRESS, DEMO_HOLDER_ADDRESS, DEMO_SUBMITTER_ADDRESS, RawFleetRow, RawHistoryPoint,
    RawReviewAmounts, RawStrataRow, SagaTransitTotals, build_demo_bundle, build_demo_rail_map,
    build_empty_snapshot, compute_ttl_display, format_sentinel_at_risk_usdc, project_fleet_slice,
    project_history_slice, project_review_slice, project_strata_slice, scenario_payload,
};
use crate::format::{abbreviate_hex_id, format_grouped_u128, format_ttl_clock};
use crate::intel::{HclAnalysis, HclIntelCache};
use crate::link::{PairingQrPayload, PairingSession, PairingSessionState, PairingStartParams};
use crate::model::{
    BaseCurrency, ConnectivityState, ContrastMode, CvdMode, DemoScenario, DynamicTypeSize,
    ExternalSignerTransport, FleetSortBy, GuardCheckView, HazardItem, Locale,
    MAX_GATE_PIN_AGE_SECS, OnboardingStage, PairedDeviceView, PanelVisibility, PrivacyMode, Route,
    SentinelSeverity, SignGateInput, SignGateState, SimulationCertificateMeta, SimulationStatus,
    StatusTone, ThemeMode, TtlBand, ViewModelSnapshot, derive_verdict, evaluate_sign_gate,
};
use crate::saga::{BridgeSagaRecord, BridgeSagaState, Wave1Approval, Wave1ResimReceipt};
use crate::signing_journal::{
    NonceObservation, ReconciliationOutcome, SigningIntentRecord, SigningIntentStatus,
    WalletVerificationView, apply_reconciliation_outcome, reconcile_nonce_observation,
};
use crate::test_hooks::TestHarnessConfig;
use crate::watch::{WatchActionIntent, WatchError, WatchSnapshotV1, project_watch_snapshot};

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
    pub firn_mark_raw: i128,
    /// Realizable Exit (`Ice`) raw smallest units.
    pub ice_realizable_raw: i128,
    /// Optional joint realizable exit raw smallest units.
    pub joint_realizable_raw: Option<i128>,
    /// Integer exit friction gap in bps.
    pub gap_bps: u32,
    /// Gas cost in base units.
    pub gas_cost_raw: i128,
    /// Protocol exit fee in base units.
    pub protocol_exit_fees_raw: i128,
    /// Slippage cost in base units.
    pub slippage_raw: i128,
    /// Unexplained leak in base units.
    pub unexplained_leak_raw: i128,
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

    // --- Clock, Connectivity & Live Block Ticks ---
    /// Deterministic clock tick recomputing TTL countdowns, Saffron `<= 20s` warning, Garnet `0s`
    /// expiry, and block-pin age (dirties ONLY affected slices!).
    Tick {
        /// New monotonic Unix timestamp in milliseconds.
        now_unix_ms: u64,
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
    /// Query historical analytics for an arbitrary EVM wallet address (`ADR-010`).
    QueryHistoryAddress {
        /// Arbitrary `0x...` EVM address.
        address: String,
        /// Lookback window in days.
        window_days: u16,
    },

    // --- Strategy Score Live Offline HCL Editor (Tier 1 `< 5 ms`) ---
    /// Replace editor buffer and run synchronous offline `hpm-hcl` analysis (dirties ONLY `score_rev`).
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

    // --- Review / Local REVM Simulation (Tier 2) ---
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
    /// Initiate a Tier-3 external-wallet signing handoff (fails closed unless `SignGateState::Ready`
    /// and no unverified intent blocks the nonce!).
    InitiateSigningHandoff(Box<InitiateHandoffParams>),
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
    /// Select a saga in the `PearlChain` tracker.
    SelectSaga {
        /// Focused saga ID.
        saga_id: Option<String>,
    },

    // --- ExEx Sentinel Shield (`SPEC-14`) ---
    /// Acknowledge a Sentinel threat alert (stops repeat wrist haptics).
    AcknowledgeSentinelAlert {
        /// Target event ID.
        event_id: String,
    },
    /// Locally silence a Sentinel alert for `duration_secs`.
    SilenceSentinelAlert {
        /// Target event ID.
        event_id: String,
        /// Silence window in seconds.
        duration_secs: u64,
    },
    /// Pause an off-chain automation policy (`disarm-only`).
    PauseAutomationPolicy {
        /// Policy ID.
        policy_id: String,
        /// Pause duration in seconds.
        pause_ttl_secs: u64,
    },

    // --- Watch Companion Intents (`NAT-007`, zero custody) ---
    /// Dispatch a narrow, zero-custody [`WatchActionIntent`] received from watchOS.
    DispatchWatchAction(Box<WatchActionIntent>),

    // --- Cross-Ecosystem `HPM-LINK/1` Continuity (`NAT-009`) ---
    /// Start an `HPM-LINK/1` initiator pairing session and emit a QR code payload.
    StartLinkPairing(Box<PairingStartParams>),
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
    raw_strata: Vec<RawStrataRow>,
    raw_history: Vec<RawHistoryPoint>,
    intel_cache: HclIntelCache,
    link_session: Option<PairingSession>,
    next_request_seq: u64,
    active_sim_seq: Option<u64>,
    next_intent_seq: u64,
    pause_capability_nonce: u64,
}

impl AppCore {
    /// Creates a clean, empty, deterministic [`AppCore`] configured by `config`.
    #[must_use]
    pub fn new(config: TestHarnessConfig) -> Self {
        let snapshot = build_empty_snapshot(&config);
        Self {
            snapshot,
            raw_review: RawReviewAmounts::empty(),
            raw_fleet: Vec::new(),
            raw_strata: Vec::new(),
            raw_history: Vec::new(),
            intel_cache: HclIntelCache::new(),
            link_session: None,
            next_request_seq: 1,
            active_sim_seq: None,
            next_intent_seq: 1,
            pause_capability_nonce: 1,
        }
    }

    /// Creates a deterministic [`AppCore`] preloaded with realistic Glacier Ledger demo fixtures
    /// (clean dual-valuation review, 5-position multi-chain fleet, 4-layer Strata claim graph,
    /// 90-day history with honest `Unpriced` gap break, active Across v3 bridge saga, live Base
    /// Sentinel threat alert, and a self-contained Strategy Score HCL buffer).
    ///
    /// Strictly uses synthetic RFC/test addresses (`0x1111…`, `0x2222…`) — zero held-out addresses!
    #[must_use]
    pub fn with_fixture_demo(config: TestHarnessConfig) -> Self {
        let mut intel_cache = HclIntelCache::new();
        let (snapshot, raw_review, raw_fleet, raw_strata, raw_history) =
            build_demo_bundle(&config, &mut intel_cache);
        Self {
            snapshot,
            raw_review,
            raw_fleet,
            raw_strata,
            raw_history,
            intel_cache,
            link_session: None,
            next_request_seq: 1,
            active_sim_seq: None,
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

    /// Pure deterministic state transition entry point (`AppCommand -> DispatchOutput`).
    #[expect(
        clippy::too_many_lines,
        reason = "authoritative single-point switch dispatching closed AppCommand variants"
    )]
    pub fn dispatch(&mut self, cmd: AppCommand) -> DispatchOutput {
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
                self.apply_demo_scenario(scenario, &mut dirty);
            }
            AppCommand::ClearStatusBanner => {
                if self.snapshot.shell.status_banner.take().is_some() {
                    dirty.mark(DirtySlices::SHELL);
                }
            }
            AppCommand::SetOnboardingStage { stage } => {
                if self.snapshot.shell.onboarding_stage != stage {
                    self.snapshot.shell.onboarding_stage = stage;
                    dirty.mark(DirtySlices::SHELL);
                }
            }

            // --- Clock, Connectivity & Live Blocks ---
            AppCommand::Tick { now_unix_ms } => {
                self.handle_tick(now_unix_ms, &mut dirty, &mut effects);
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
                let mut toggled = false;
                for row in &mut self.raw_strata {
                    if row.id == node_id {
                        row.expanded = !row.expanded;
                        toggled = true;
                        break;
                    }
                }
                if toggled {
                    let selected = self
                        .snapshot
                        .strata
                        .selected_node_id
                        .as_deref()
                        .map(String::from);
                    self.snapshot.strata = project_strata_slice(
                        &self.raw_strata,
                        selected.as_deref(),
                        self.snapshot.shell.locale,
                        self.snapshot.shell.privacy,
                    );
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
                let transit = SagaTransitTotals::from_sagas(&self.snapshot.saga.sagas);
                self.snapshot.fleet = project_fleet_slice(
                    &self.raw_fleet,
                    &search_query,
                    chain_filter.as_deref(),
                    sort_by,
                    transit,
                    self.snapshot.shell.locale,
                    self.snapshot.shell.privacy,
                );
                dirty.mark(DirtySlices::FLEET);
            }
            AppCommand::QueryHistoryAddress {
                address,
                window_days,
            } => {
                let seq = self.alloc_request_seq();
                self.snapshot.history.queried_address = String::from(address.as_str());
                self.snapshot.history.window_days = window_days;
                dirty.mark(DirtySlices::HISTORY);
                effects.push(AppEffect::FetchHistoryAnalytics {
                    request_seq: seq,
                    address,
                    window_days,
                });
            }

            // --- Strategy Score HCL Editor (strictly isolates `score_rev`!) ---
            AppCommand::EditHclBuffer {
                buffer,
                cursor_utf16,
            } => {
                let next_ver = self.snapshot.score.document_version.saturating_add(1);
                let analysis = self.intel_cache.analyze(
                    &self.snapshot.score.file_path,
                    &buffer,
                    next_ver,
                    cursor_utf16,
                );
                self.snapshot.score.document_version = next_ver;
                self.snapshot.score.buffer = buffer;
                self.snapshot.score.cursor_utf16 = cursor_utf16;
                self.snapshot.score.analysis = analysis;
                dirty.mark(DirtySlices::SCORE);
            }
            AppCommand::MoveHclCursor { cursor_utf16 } => {
                if self.snapshot.score.cursor_utf16 != cursor_utf16 {
                    self.snapshot.score.cursor_utf16 = cursor_utf16;
                    let resp = self
                        .intel_cache
                        .complete(&self.snapshot.score.buffer, cursor_utf16);
                    if !resp.items.is_empty() {
                        self.snapshot.score.analysis.completions = resp
                            .items
                            .into_iter()
                            .take(32)
                            .map(|item| crate::intel::HclCompletionItem {
                                label: item.label,
                                insert_text: item.insert_text,
                                kind: format!("{:?}", item.kind).to_ascii_lowercase(),
                                detail: item.detail,
                            })
                            .collect();
                    }
                    dirty.mark(DirtySlices::SCORE);
                }
            }

            // --- Tier-2 Local REVM Simulation ---
            AppCommand::RequestSimulation => {
                if let Some(prev) = self.active_sim_seq.take() {
                    effects.push(AppEffect::CancelRequest { request_seq: prev });
                }
                let seq = self.alloc_request_seq();
                self.active_sim_seq = Some(seq);
                self.snapshot.review.simulation_status = SimulationStatus::Pending;
                self.snapshot.review.certificate = None;
                self.snapshot.review.hazards.clear();
                self.recompute_review_gate(&mut dirty);
                effects.push(AppEffect::SimulateStrategy {
                    request_seq: seq,
                    file_path: String::from(self.snapshot.score.file_path.as_str()),
                    source_blake3_hex: String::from(
                        self.snapshot.score.analysis.source_blake3_hex.as_str(),
                    ),
                });
            }
            AppCommand::SimulationCompleted(payload) => {
                if self
                    .active_sim_seq
                    .is_some_and(|expected| payload.request_seq < expected)
                {
                    // Drop superseded stale simulation response fail-closed!
                    return DispatchOutput {
                        effects,
                        dirty,
                        revision: self.snapshot.revision,
                    };
                }
                self.active_sim_seq = None;
                let has_blocking = payload.hazards.iter().any(|h| h.blocks_approval);
                let sim_status = if has_blocking || payload.certificate.is_none() {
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
                    cert_ttl_total_ms: payload.certificate.as_ref().map_or(
                        crate::fixtures::DEMO_CERT_TTL_MS,
                        |c| {
                            c.expires_at_unix_ms
                                .saturating_sub(self.snapshot.shell.now_unix_ms)
                                .max(1_000)
                        },
                    ),
                };
                self.snapshot.review = project_review_slice(
                    self.snapshot.review.active_scenario,
                    &self.raw_review,
                    payload.hazards,
                    payload.guard_checks,
                    payload.certificate,
                    sim_status,
                    self.snapshot.shell.connectivity,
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
                if self
                    .active_sim_seq
                    .is_some_and(|expected| request_seq < expected)
                {
                    return DispatchOutput {
                        effects,
                        dirty,
                        revision: self.snapshot.revision,
                    };
                }
                self.active_sim_seq = None;
                self.snapshot.review.simulation_status = SimulationStatus::Failed;
                self.snapshot.review.certificate = None;
                self.recompute_review_gate(&mut dirty);
                self.snapshot.review.verdict_detail = detail;
            }

            // --- Tier-3 External-Wallet Signing Handoff (`NAT-004`) ---
            AppCommand::SetSigningSheetVisibility { visibility } => {
                if self.snapshot.signing_handoff.sheet_visibility != visibility {
                    self.snapshot.signing_handoff.sheet_visibility = visibility;
                    dirty.mark(DirtySlices::SIGNING_HANDOFF);
                }
            }
            AppCommand::SelectSignerTransport { transport } => {
                if self.snapshot.signing_handoff.preferred_transport != transport {
                    self.snapshot.signing_handoff.preferred_transport = transport;
                    dirty.mark(DirtySlices::SIGNING_HANDOFF);
                }
            }
            AppCommand::InitiateSigningHandoff(params) => {
                self.handle_initiate_handoff(*params, &mut dirty, &mut effects);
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
            AppCommand::TrackBridgeSaga(record) => {
                let id = String::from(record.saga_id.as_str());
                if !self.snapshot.saga.sagas.iter().any(|s| s.saga_id == id) {
                    self.snapshot.saga.sagas.push(*record);
                    self.snapshot.saga.selected_saga_id = Some(id);
                    self.refresh_saga_counters();
                    dirty.mark(DirtySlices::SAGA);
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
                self.mutate_saga(
                    &saga_id,
                    |s| s.rollback_dest_reorg(&reason, now),
                    &mut dirty,
                    &mut effects,
                );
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
            AppCommand::SelectSaga { saga_id } => {
                if self.snapshot.saga.selected_saga_id != saga_id {
                    self.snapshot.saga.selected_saga_id = saga_id;
                    dirty.mark(DirtySlices::SAGA);
                }
            }

            // --- Sentinel Shield (`SPEC-14`) ---
            AppCommand::AcknowledgeSentinelAlert { event_id } => {
                self.acknowledge_sentinel_alert(&event_id, &mut dirty, &mut effects);
            }
            AppCommand::SilenceSentinelAlert {
                event_id,
                duration_secs,
            } => {
                self.silence_sentinel_alert(&event_id, duration_secs, &mut dirty, &mut effects);
            }
            AppCommand::PauseAutomationPolicy {
                policy_id,
                pause_ttl_secs,
            } => {
                self.pause_policy(&policy_id, pause_ttl_secs, &mut dirty, &mut effects);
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

    fn apply_demo_scenario(&mut self, scenario: DemoScenario, dirty: &mut DirtySlices) {
        let now = self.snapshot.shell.now_unix_ms;
        let (raw_review, hazards, guard_checks, cert, sim_status, connectivity) =
            scenario_payload(scenario, now);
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
        self.snapshot.review = project_review_slice(
            scenario,
            &self.raw_review,
            hazards,
            guard_checks,
            cert,
            sim_status,
            connectivity,
            now,
            self.snapshot.shell.locale,
            self.snapshot.shell.privacy,
        );
        self.sync_single_glow_target(dirty);
        dirty.mark(DirtySlices::REVIEW | DirtySlices::SHELL);
    }

    fn reformat_monetary_slices(&mut self, dirty: &mut DirtySlices) {
        let locale = self.snapshot.shell.locale;
        let privacy = self.snapshot.shell.privacy;
        let hazards = std::mem::take(&mut self.snapshot.review.hazards);
        let guards = std::mem::take(&mut self.snapshot.review.guard_checks);
        let cert = self.snapshot.review.certificate.take();
        self.snapshot.review = project_review_slice(
            self.snapshot.review.active_scenario,
            &self.raw_review,
            hazards,
            guards,
            cert,
            self.snapshot.review.simulation_status,
            self.snapshot.shell.connectivity,
            self.snapshot.shell.now_unix_ms,
            locale,
            privacy,
        );
        let query = String::from(self.snapshot.fleet.search_query.as_str());
        let chain_filter = self
            .snapshot
            .fleet
            .chain_filter
            .as_deref()
            .map(String::from);
        let sort_by = self.snapshot.fleet.sort_by;
        let transit = SagaTransitTotals::from_sagas(&self.snapshot.saga.sagas);
        self.snapshot.fleet = project_fleet_slice(
            &self.raw_fleet,
            &query,
            chain_filter.as_deref(),
            sort_by,
            transit,
            locale,
            privacy,
        );
        let (saga_in_transit, saga_awaiting) = transit.format_displays(locale, privacy);
        self.snapshot.saga.in_transit_usdc_display = saga_in_transit;
        self.snapshot.saga.awaiting_wave1_usdc_display = saga_awaiting;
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
        self.snapshot.history =
            project_history_slice(&hist_addr, &self.raw_history, locale, privacy);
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
            DirtySlices::REVIEW | DirtySlices::FLEET | DirtySlices::STRATA | DirtySlices::HISTORY,
        );
    }

    fn handle_tick(
        &mut self,
        now_unix_ms: u64,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        if now_unix_ms == self.snapshot.shell.now_unix_ms {
            return;
        }
        self.snapshot.shell.now_unix_ms = now_unix_ms;
        let prev_pin_age = self.snapshot.shell.block_pin.age_secs;
        let prev_pin_tone = self.snapshot.shell.block_pin.tone;
        self.refresh_block_pin_age();
        if self.snapshot.shell.block_pin.age_secs != prev_pin_age
            || self.snapshot.shell.block_pin.tone != prev_pin_tone
        {
            dirty.mark(DirtySlices::SHELL);
        }

        // Recompute Review gate & TTL clock (strictly only dirties `review_rev` if changed).
        let next_gate = evaluate_sign_gate(&SignGateInput {
            now_unix_ms,
            connectivity: self.snapshot.shell.connectivity,
            simulation_status: self.snapshot.review.simulation_status,
            certificate: self.snapshot.review.certificate.as_ref(),
            hazards: &self.snapshot.review.hazards,
            max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        });
        if next_gate != self.snapshot.review.sign_gate {
            let next_verdict = derive_verdict(&next_gate, &self.snapshot.review.hazards);
            let (clock, progress) =
                compute_ttl_display(&next_gate, self.raw_review.cert_ttl_total_ms);
            self.snapshot.review.verdict = next_verdict;
            self.snapshot.review.verdict_headline = next_gate.primary_label();
            self.snapshot.review.sign_gate = next_gate;
            self.snapshot.review.ttl_clock_display = clock;
            self.snapshot.review.ttl_progress_bps = progress;
            self.sync_single_glow_target(dirty);
            dirty.mark(DirtySlices::REVIEW);
        }

        // Update active external-wallet signing handoff countdown if pending.
        if let Some(intent) = self.snapshot.signing_handoff.active_intent.as_mut()
            && intent.status.is_pending()
        {
            let rem_ms = intent.expires_at_unix_ms.saturating_sub(now_unix_ms);
            let prev_tone = self.snapshot.signing_handoff.tone;
            if rem_ms == 0 {
                self.snapshot.signing_handoff.ttl_clock_display = String::from("00:00");
                self.snapshot.signing_handoff.tone = StatusTone::Garnet;
                self.snapshot.signing_handoff.status_message =
                    String::from(crate::model::EXPIRED_SIGN_LABEL);
                dirty.mark(DirtySlices::SIGNING_HANDOFF);
                if prev_tone != StatusTone::Garnet {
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
                        self.snapshot.signing_handoff.status_message =
                            String::from("Expiring soon \u{2014} verify digest in wallet.");
                    }
                    dirty.mark(DirtySlices::SIGNING_HANDOFF);
                    if new_tone == StatusTone::Saffron && prev_tone != StatusTone::Saffron {
                        effects.push(AppEffect::UpdateLiveActivity {
                            kind: String::from("signing_handoff"),
                            entity_id: String::from(intent.intent_id.as_str()),
                            status_label: String::from("Expiring soon"),
                            tone: StatusTone::Saffron,
                            digest_short: Some(String::from(intent.approval_digest_short.as_str())),
                        });
                    }
                }
            }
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
        let gate = evaluate_sign_gate(&SignGateInput {
            now_unix_ms: self.snapshot.shell.now_unix_ms,
            connectivity: self.snapshot.shell.connectivity,
            simulation_status: self.snapshot.review.simulation_status,
            certificate: self.snapshot.review.certificate.as_ref(),
            hazards: &self.snapshot.review.hazards,
            max_pin_age_secs: MAX_GATE_PIN_AGE_SECS,
        });
        let verdict = derive_verdict(&gate, &self.snapshot.review.hazards);
        let (clock, progress) = compute_ttl_display(&gate, self.raw_review.cert_ttl_total_ms);
        self.snapshot.review.verdict = verdict;
        self.snapshot.review.verdict_headline = gate.primary_label();
        self.snapshot.review.sign_gate = gate;
        self.snapshot.review.ttl_clock_display = clock;
        self.snapshot.review.ttl_progress_bps = progress;
        self.sync_single_glow_target(dirty);
        dirty.mark(DirtySlices::REVIEW);
    }

    fn sync_single_glow_target(&mut self, dirty: &mut DirtySlices) {
        let next = if self.snapshot.review.sign_gate.is_ready() {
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
        reason = "single atomic zero-double-broadcast handoff sequence writing journal effect before launch"
    )]
    fn handle_initiate_handoff(
        &mut self,
        params: InitiateHandoffParams,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        // Fail closed if an existing active intent still locks the nonce!
        if let Some(existing) = self.snapshot.signing_handoff.active_intent.as_ref()
            && existing.status.blocks_retry()
        {
            self.snapshot.signing_handoff.tone = StatusTone::Garnet;
            self.snapshot.signing_handoff.status_message = format!(
                "Double-broadcast blocked: reconcile intent `{}` (nonce #{}) on-chain first.",
                existing.intent_id, existing.nonce
            );
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        }

        // Fail closed unless the single authoritative SignGateState is strictly `Ready`!
        let SignGateState::Ready {
            execution_id,
            approval_digest,
            approval_digest_short,
            expires_at_unix_ms,
            remaining_secs,
            ttl_band,
        } = &self.snapshot.review.sign_gate
        else {
            let reason = self
                .snapshot
                .review
                .sign_gate
                .recovery_hint()
                .unwrap_or("Signing gate is locked.");
            self.snapshot.signing_handoff.tone = self.snapshot.review.sign_gate.tone();
            self.snapshot.signing_handoff.status_message =
                format!("Handoff refused (fail-closed): {reason}");
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        };

        let now = self.snapshot.shell.now_unix_ms;
        let chain_id = self
            .snapshot
            .review
            .certificate
            .as_ref()
            .map_or(8453, |c| c.chain_id);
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

        let wallet_name_for_effect = String::from(params.wallet_name.as_str());
        let short_for_slice = String::from(approval_digest_short.as_str());
        let short_for_effect = String::from(approval_digest_short.as_str());
        let short_for_island = String::from(approval_digest_short.as_str());
        let expires = *expires_at_unix_ms;
        let tone = match ttl_band {
            TtlBand::Nominal => StatusTone::Active,
            TtlBand::Caution => StatusTone::Saffron,
            TtlBand::Expired => StatusTone::Garnet,
        };
        let ttl_clock = format_ttl_clock(*remaining_secs);

        // Emit journal record FIRST (write-ahead durability law NAT-004!).
        let journal_record = SigningIntentRecord {
            intent_id: String::from(intent_id.as_str()),
            run_id: String::from(self.snapshot.review.plan_id.as_str()),
            execution_id: String::from(execution_id.as_str()),
            approval_digest: String::from(approval_digest.as_str()),
            approval_digest_short: String::from(approval_digest_short.as_str()),
            chain_id,
            holder: String::from(DEMO_HOLDER_ADDRESS),
            submitter: String::from(DEMO_SUBMITTER_ADDRESS),
            nonce: params.nonce,
            safe_tx_hash: params.safe_tx_hash.as_deref().map(String::from),
            expected_calldata_keccak: String::from(params.expected_calldata_keccak.as_str()),
            max_fee_ceiling_wei: String::from(params.max_fee_ceiling_wei.as_str()),
            gas_ceiling: params.gas_ceiling,
            transport: params.transport,
            wallet_name: String::from(params.wallet_name.as_str()),
            exported_at_block: exported_block,
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
            expires_at_unix_ms: expires,
            status: SigningIntentStatus::HandedOffToExternalWallet,
            observed_tx_hash: None,
            last_note: Some(format!(
                "Match digest {approval_digest_short} in {}.",
                params.wallet_name
            )),
        };

        let wallet_verification = if let Some(safe_hash) = params.safe_tx_hash.as_deref() {
            WalletVerificationView::Safe {
                safe_tx_hash: String::from(safe_hash),
                to_short: abbreviate_hex_id(DEMO_GUARD_ADDRESS),
                nonce: params.nonce,
                operation_label: String::from("DelegateCall"),
            }
        } else if params.transport == ExternalSignerTransport::PasskeySafeCosigner {
            WalletVerificationView::Passkey {
                rp_id: String::from("glacier.local"),
                challenge_short: abbreviate_hex_id(approval_digest),
            }
        } else {
            WalletVerificationView::Eoa {
                to_short: abbreviate_hex_id(DEMO_GUARD_ADDRESS),
                nonce: params.nonce,
                value_display: String::from("0.0000 ETH"),
                method_label: String::from("executeBatch"),
            }
        };
        let plan_id_full = String::from(approval_digest.as_str());

        let slice_record = SigningIntentRecord {
            intent_id: String::from(intent_id.as_str()),
            run_id: String::from(self.snapshot.review.plan_id.as_str()),
            execution_id: String::from(execution_id.as_str()),
            approval_digest: String::from(approval_digest.as_str()),
            approval_digest_short: String::from(approval_digest_short.as_str()),
            chain_id,
            holder: String::from(DEMO_HOLDER_ADDRESS),
            submitter: String::from(DEMO_SUBMITTER_ADDRESS),
            nonce: params.nonce,
            safe_tx_hash: params.safe_tx_hash,
            expected_calldata_keccak: params.expected_calldata_keccak,
            max_fee_ceiling_wei: params.max_fee_ceiling_wei,
            gas_ceiling: params.gas_ceiling,
            transport: params.transport,
            wallet_name: params.wallet_name,
            exported_at_block: exported_block,
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
            expires_at_unix_ms: expires,
            status: SigningIntentStatus::HandedOffToExternalWallet,
            observed_tx_hash: None,
            last_note: Some(format!(
                "Verify transaction fields in {wallet_name_for_effect} (Plan {short_for_slice})."
            )),
        };

        self.snapshot.signing_handoff.active_intent = Some(slice_record);
        self.snapshot.signing_handoff.preferred_transport = params.transport;
        self.snapshot.signing_handoff.active_digest_short =
            Some(String::from(short_for_slice.as_str()));
        self.snapshot.signing_handoff.plan_id = Some(plan_id_full);
        self.snapshot.signing_handoff.wallet_verification = Some(wallet_verification);
        self.snapshot.signing_handoff.co_signer_brief = None;
        self.snapshot.signing_handoff.signer_chips.clear();
        self.snapshot.signing_handoff.ttl_clock_display = ttl_clock;
        self.snapshot.signing_handoff.tone = tone;
        self.snapshot.signing_handoff.status = Some(SigningIntentStatus::HandedOffToExternalWallet);
        self.snapshot.signing_handoff.sheet_visibility = PanelVisibility::Open;
        self.snapshot.signing_handoff.status_message = format!(
            "Verify transaction fields in {wallet_name_for_effect} (Plan {short_for_slice})"
        );
        dirty.mark(DirtySlices::SIGNING_HANDOFF);

        effects.push(AppEffect::PersistSigningIntent(Box::new(journal_record)));

        if params.transport == ExternalSignerTransport::CrossDeviceHpmLink
            && let Some(session) = self.link_session.as_mut()
            && let Ok(seq) = session.allocate_tx_seq()
        {
            effects.push(AppEffect::SendLinkHandoff {
                session_id: String::from(session.session_id.as_str()),
                seq,
                intent_id: String::from(intent_id.as_str()),
            });
        }

        effects.push(AppEffect::LaunchExternalWalletHandoff {
            intent_id: String::from(intent_id.as_str()),
            transport: params.transport,
            wallet_name: String::from(wallet_name_for_effect.as_str()),
            approval_digest_short: short_for_effect,
            expires_at_unix_ms: expires,
        });
        effects.push(AppEffect::UpdateLiveActivity {
            kind: String::from("signing_handoff"),
            entity_id: intent_id,
            status_label: format!("Match digest in {wallet_name_for_effect}"),
            tone,
            digest_short: Some(short_for_island),
        });
        effects.push(AppEffect::PushWatchSnapshot(Box::new(
            self.project_watch_snapshot_v1(),
        )));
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
            dirty.mark(DirtySlices::SIGNING_HANDOFF);
            return;
        }
        self.snapshot.signing_handoff.active_intent = None;
        self.snapshot.signing_handoff.active_digest_short = None;
        self.snapshot.signing_handoff.plan_id = None;
        self.snapshot.signing_handoff.wallet_verification = None;
        self.snapshot.signing_handoff.co_signer_brief = None;
        self.snapshot.signing_handoff.signer_chips.clear();
        self.snapshot.signing_handoff.status = None;
        self.snapshot.signing_handoff.ttl_clock_display = String::from("00:00");
        self.snapshot.signing_handoff.tone = StatusTone::Neutral;
        self.snapshot.signing_handoff.sheet_visibility = PanelVisibility::Closed;
        self.snapshot.signing_handoff.status_message =
            String::from("Ready for zero-custody external wallet handoff.");
        dirty.mark(DirtySlices::SIGNING_HANDOFF);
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
        let saga = self
            .snapshot
            .saga
            .sagas
            .iter_mut()
            .find(|s| s.saga_id == saga_id)?;
        match op(saga) {
            Ok(()) => {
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
                self.refresh_saga_counters();
                dirty.mark(DirtySlices::SAGA);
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

    fn refresh_saga_counters(&mut self) {
        let mut active = 0u32;
        let mut awaiting = 0u32;
        for s in &self.snapshot.saga.sagas {
            if s.state.is_active() {
                active = active.saturating_add(1);
            }
            if matches!(
                s.state,
                BridgeSagaState::SettledReserved | BridgeSagaState::Wave1ResimRequired
            ) {
                awaiting = awaiting.saturating_add(1);
            }
        }
        self.snapshot.saga.active_count = active;
        self.snapshot.saga.awaiting_wave1_count = awaiting;
        let (in_transit, awaiting_wave1) = SagaTransitTotals::from_sagas(&self.snapshot.saga.sagas)
            .format_displays(self.snapshot.shell.locale, self.snapshot.shell.privacy);
        self.snapshot.fleet.in_transit_usdc_display = String::from(in_transit.as_str());
        self.snapshot.fleet.awaiting_wave1_usdc_display = String::from(awaiting_wave1.as_str());
        self.snapshot.saga.in_transit_usdc_display = in_transit;
        self.snapshot.saga.awaiting_wave1_usdc_display = awaiting_wave1;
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

    fn silence_sentinel_alert(
        &mut self,
        event_id: &str,
        duration_secs: u64,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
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
        pause_ttl_secs: u64,
        dirty: &mut DirtySlices,
        effects: &mut Vec<AppEffect>,
    ) {
        let clamped_ttl = pause_ttl_secs.clamp(
            crate::watch::MIN_PAUSE_TTL_SECS,
            crate::watch::MAX_PAUSE_TTL_SECS,
        );
        let until = self
            .snapshot
            .shell
            .now_unix_ms
            .saturating_add(clamped_ttl.saturating_mul(1_000));
        let mut found = false;
        for policy in &mut self.snapshot.sentinel.policies {
            if policy.policy_id == policy_id {
                policy.paused = true;
                policy.paused_until_unix_ms = Some(until);
                found = true;
            }
        }
        if found {
            self.pause_capability_nonce = self.pause_capability_nonce.saturating_add(1);
            dirty.mark(DirtySlices::SENTINEL);
            effects.push(AppEffect::PausePolicyRemote {
                policy_id: String::from(policy_id),
                pause_ttl_secs: clamped_ttl,
            });
            effects.push(AppEffect::PushWatchSnapshot(Box::new(
                self.project_watch_snapshot_v1(),
            )));
        }
    }

    fn recompute_sentinel_summary(&mut self, dirty: &mut DirtySlices) {
        let mut highest = SentinelSeverity::Nominal;
        let mut unack = 0u32;
        for alert in &self.snapshot.sentinel.alerts {
            if !alert.acknowledged
                && matches!(
                    alert.who_must_act,
                    crate::WhoMustAct::UserActionRequired | crate::WhoMustAct::MultiSigCoSignNeeded
                )
            {
                unack = unack.saturating_add(1);
                if alert.severity > highest {
                    highest = alert.severity;
                }
            }
        }
        self.snapshot.sentinel.overall_severity = highest;
        self.snapshot.sentinel.unacknowledged_count = unack;
        self.snapshot.sentinel.summary = if unack == 0 {
            String::from("Shield nominal \u{2014} all alerts acknowledged")
        } else {
            format!("{highest:?} threat triage ({unack} active)")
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
                // Note: cryptographic HMAC check requires the companion session key held in the
                // OS keychain/shell; here we enforce structural disarm-only scope, policy binding,
                // expiration, and TTL cap fail-closed before emitting `PausePolicyRemote`.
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
                let allowed_ttl = pause_ttl_secs.min(capability.max_pause_ttl_secs);
                self.pause_policy(&policy_id, allowed_ttl, dirty, effects);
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
