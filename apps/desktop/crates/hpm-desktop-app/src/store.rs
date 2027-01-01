//! Application store bridging in-process [`hpm_app_core::AppCore`] (zero FFI) with the
//! `hpm-desktop-ui` facade, real async `hpm serve` HTTP/SSE backend (`ADR-001`), durable `redb`
//! [`SigningIntentJournal`] (`NAT-004`), live AccessKit bridge (`P0-09`), and System Tray.
//!
//! Uses [`parking_lot::Mutex`] strictly (zero standard-library poisoning mutex). Zero key custody (`INV-CLI-06`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use accesskit::ActionRequest;
use accesskit::TreeUpdate;
#[cfg(test)]
use hpm_app_core::engine::LiveSnapshotPayload;
use hpm_app_core::engine::SimulationResultPayload;
use hpm_app_core::signing_journal::{
    SigningIntentRecord, SigningIntentStatus, VerifiedUnsignedExecution,
};
use hpm_app_core::{
    AppCommand, AppCore, AppEffect, ConnectivityState, ContrastMode, CvdMode, DemoScenario,
    DirtySlices, DynamicTypeSize, ExternalSignerTransport, FleetRowView, FleetSortBy,
    HistoryQueryStatus, InitiateHandoffParams, LinkPeerHandshakeParams, Locale, NonceObservation,
    OnboardingStage, OpStackWithdrawalPhase, OperatingMode, PairingStartParams, PanelVisibility,
    PrivacyMode, Route, SentinelSeverity, SignGateState, StatusTone, TestHarnessConfig, ThemeMode,
    VerdictKind, ViewModelSnapshot, Wave1ResimReceipt, abbreviate_hex_id, derive_visual_sas,
    is_valid_evm_address,
};
use hpm_desktop_theme::{
    ContrastPreference, CvdPreference, DesktopPlatform, DesktopTheme, GlacierAppearance,
    GlowArbitrator, GlowClaimant, HOLD_TO_ARM_MS, MotionPolicy, ThemeConfig,
    TransparencyPreference, TypeScalePreset,
};
#[cfg(test)]
use hpm_desktop_ui::ResolvedA11yAction;
use hpm_desktop_ui::charts::GAP_MAP_CALLOUT_LIMIT;
use hpm_desktop_ui::command_palette::{
    MAX_PALETTE_RESULTS, PALETTE_SCROLL_ID, PALETTE_SEARCH_INPUT_ID,
};
use hpm_desktop_ui::handoff_sheet::{
    format_visual_sas, humanize_intent_id, humanize_pairing_state, humanize_platform,
    humanize_signing_status,
};
use hpm_desktop_ui::{
    A11yNodeSpec, A11yRect, A11yTree, A11yTreeBuilder, AccessKitBridge, ContrastSample,
    DEFAULT_MANDATE_CAP_BPS, GapMapDot, HandoffSheetProps, LiveRegion, TrayAction,
    TrayIconSeverity, TrayStatusModel, current_platform_label, filter_palette_entries,
    is_valid_canonical_id, present_sign_gate_with_auth, redact_monetary_tokens,
};
use iced::widget::{Id, qr_code, text_editor};
use iced::{Task, clipboard};
use iced_runtime::widget::operation;
use parking_lot::Mutex;

use crate::backend::{
    self, BackendHealthInfo, FetchedHistoryBundle, FetchedLiveSnapshot, ParsedHttpUrl,
    SseParsedEvent, SseStreamSignal,
};
use crate::journal;

#[cfg(test)]
mod fleet_filter_tests;

/// Synthetic deterministic initiator transport key for offline `HPM-LINK/1` DEMO preview sessions
/// ONLY (never used in Live/Unconfigured/WatchOnly mode; strictly transport auth, 0 EVM keys!).
const DEMO_INITIATOR_PK: [u8; 32] = [0x2A; 32];
const DEMO_RESPONDER_PK: [u8; 32] = [0x5C; 32];
const DEMO_SAS_SALT: [u8; 16] = [0x7E; 16];

/// Default self-hosted `hpm serve` base URL (`ADR-001` local RPC-only plane).
pub const DEFAULT_API_BASE_URL: &str = "http://127.0.0.1:8787";

/// Default windowed virtual-table rows rendered per frame in Fleet Ledger Wall (`120 Hz` budget).
pub const DEFAULT_FLEET_WINDOW_ROWS: usize = 20;

/// A new portfolio source has yet to supply its first snapshot.
pub const FLEET_WAITING: &str = "Waiting for portfolio data…";

/// No usable bridge data is available for this portfolio.
pub const BRIDGE_UNAVAILABLE: &str = "Bridge data unavailable";

/// Maximum Strata / Rail Map nodes emitted in full before viewport A11y windowing engages.
/// Keeps small trees (`<= 64` nodes) 100% byte-identical while bounding large (`5k–20k`) trees.
pub const A11Y_FULL_EMISSION_LIMIT: usize = 64;

/// Default visible viewport row count emitted in windowed Strata / Rail Map A11y trees.
pub const DEFAULT_A11Y_WINDOW_ROWS: usize = 40;

/// Tables with `<= 80` visible rows render directly (preserving exact layout for small accounts
/// and deterministic headless snapshots); larger tables switch to scroll-windowed virtualization.
pub const VIRTUALIZE_TABLE_THRESHOLD: usize = 80;

/// Exact virtualized History row layout metrics `(row_button_height_px, total_stride_px)`
/// derived from the active [`DesktopTheme`] (dynamic type scale, `CVD+` glyph floor, and
/// hairline divider thickness) so virtual scroll spacers match rendered row heights 1:1.
#[must_use]
pub fn history_virtual_row_metrics(theme: &DesktopTheme) -> (f32, f32) {
    let glyph_px = if theme.palette.is_cvd_plus() {
        theme.palette.status_glyph_size_px()
    } else {
        15.0
    };
    let text_line_px = (theme.type_scale.label_px.max(theme.type_scale.hash_px) * 1.45).ceil();
    let border_px = theme.materials.tokens.control_border_px;
    let badge_h = glyph_px.max(text_line_px) + 8.0 + border_px * 2.0;
    // Row button uses `[6, 4]` vertical padding (12px) plus 2px breathing room so badge never clips.
    let row_slot_h = (badge_h + 14.0).ceil();
    let total_stride = row_slot_h + border_px;
    (row_slot_h, total_stride)
}

/// Exact virtualized Strata row layout metrics `(row_button_height_px, total_stride_px)`
/// derived from the active [`DesktopTheme`] so virtual scroll spacers match rendered row
/// heights 1:1 (`13px + 11px` stacked labels + `1px` spacing + `[8, 6]` padding + rule).
#[must_use]
pub fn strata_virtual_row_metrics(theme: &DesktopTheme) -> (f32, f32) {
    let border_px = theme.materials.tokens.control_border_px;
    let row_slot_h = 52.0;
    let total_stride = row_slot_h + border_px;
    (row_slot_h, total_stride)
}

/// Viewport height (`px`) for virtualized Strata and History tables when row count exceeds
/// [`VIRTUALIZE_TABLE_THRESHOLD`].
pub const VIRTUAL_TABLE_VIEWPORT_HEIGHT_PX: f32 = 520.0;

/// Overscan rows mounted above and below the visible scroll window for smooth scrolling.
pub const VIRTUAL_TABLE_OVERSCAN_ROWS: usize = 4;

/// Scrollable widget identifier for the virtualized Strata treegrid.
pub const STRATA_SCROLL_ID: &str = "hpm.strata.virtual-scroll";

/// Scrollable widget identifier for the virtualized History checkpoint table.
pub const HISTORY_SCROLL_ID: &str = "hpm.history.virtual-scroll";

/// Precomputed `O(N)` Strata visibility & parent index cached per `slice_revs.strata_rev`.
#[derive(Clone, Debug, Default)]
pub struct StrataIndexCache {
    /// Snapshot `slice_revs.strata_rev` at build time.
    pub strata_rev: u64,
    /// Number of nodes in `snapshot.strata.nodes` at build time.
    pub node_count: usize,
    /// First node ID (guards against direct test mutations without bumping `strata_rev`).
    pub first_id: String,
    /// Last node ID (guards against direct test mutations without bumping `strata_rev`).
    pub last_id: String,
    /// Ordered indices into `snapshot.strata.nodes` of all visible (non-collapsed) rows.
    pub visible_indices: Vec<usize>,
    /// Per-node boolean (`has_children[idx]`) indicating whether node `idx` has any child.
    pub has_children: Vec<bool>,
    /// Shared maximum basis points across all Strata layers for aligned microbars.
    pub shared_max_bps: u32,
}

/// Pre-counted Nominal / Caution / Critical totals for the Fleet scatter legend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FleetGapCounts {
    /// Count of nominal positions within mandate.
    pub nominal: usize,
    /// Count of caution positions needing attention.
    pub caution: usize,
    /// Count of critical positions (Garnet tone or `>= 250 bps` cap).
    pub critical: usize,
}

/// Borrowed cached Fleet Exit-Friction scatter projection (`O(1)`, zero allocations).
#[derive(Clone, Copy, Debug)]
pub struct FleetGapProjection<'a> {
    /// Pre-projected scatter dots for the active visible Fleet rows.
    pub dots: &'a [GapMapDot],
    /// Pre-counted Nominal / Caution / Critical legend totals.
    pub counts: FleetGapCounts,
    /// Effective selected row index inside `dots`.
    pub selected_idx: Option<usize>,
}

/// Owned Fleet Exit-Friction scatter projection computed once per `FLEET` mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedFleetGapProjection {
    /// Projected scatter dots.
    pub dots: Vec<GapMapDot>,
    /// Pre-counted Nominal / Caution / Critical legend totals.
    pub counts: FleetGapCounts,
    /// Effective selected row index inside `dots`.
    pub selected_idx: Option<usize>,
}

/// Still Water queues sorts even when the table starts empty. In that case the
/// original empty-row fallback keeps following the live snapshot.
enum FleetRowSource {
    Live,
    /// The shell has switched sources but the core still holds the previous Fleet.
    AwaitingSnapshot,
    FrozenInSnapshot,
    Retained {
        rev: u64,
        rows: Vec<FleetRowView>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct A11ySyncKey {
    route: Route,
    viewport_w_bits: u32,
    viewport_h_bits: u32,
    shell_rev: u64,
    active_route_rev: u64,
    handoff_rev: u64,
    handoff_review_rev: Option<u64>,
    overlay_extra_revs: Option<(u64, u64, u64, u64, u64, u64)>,
    glow_winner: Option<GlowClaimant>,
    sidebar_open: bool,
    view_menu_open: bool,
    tray_popover_open: bool,
    show_onboarding: bool,
    arming_revealed: bool,
    handoff_show_raw_payload: bool,
    co_signer_copied: bool,
    unsigned_json_copied: bool,
    fleet_still_water_frozen: bool,
    fleet_window_start: usize,
    strata_a11y_window_start: usize,
    rail_a11y_window_start: usize,
    active_item_count: usize,
    active_selected_id: Option<String>,
    digest_confirm_input: String,
    onboarding_watch_address: String,
    onboarding_api_url: String,
    link_sas_code: String,
}

struct A11yWindow {
    before: Option<usize>,
    range: std::ops::Range<usize>,
    after: Option<usize>,
}

impl A11yWindow {
    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.before
            .into_iter()
            .chain(self.range.clone())
            .chain(self.after)
    }
}

fn compute_a11y_window(
    total: usize,
    window_start: usize,
    focused_idx: Option<usize>,
) -> A11yWindow {
    if total <= A11Y_FULL_EMISSION_LIMIT {
        return A11yWindow {
            before: None,
            range: 0..total,
            after: None,
        };
    }
    let max_start = total.saturating_sub(DEFAULT_A11Y_WINDOW_ROWS);
    let start = window_start.min(max_start);
    let end = start.saturating_add(DEFAULT_A11Y_WINDOW_ROWS).min(total);
    let (before, after) = match focused_idx {
        Some(f) if f < start => (Some(f), None),
        Some(f) if f >= end && f < total => (None, Some(f)),
        _ => (None, None),
    };
    A11yWindow {
        before,
        range: start..end,
        after,
    }
}

fn ratio_to_bps(ratio: f32) -> u16 {
    let clamped = ratio.clamp(0.0, 1.0);
    let scaled = (clamped * 10_000.0).round();
    let mut lo = 0_u16;
    let mut hi = 10_000_u16;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if f32::from(mid) <= scaled {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Map a vertical scrollable viewport `(offset_y_px, content_height_px, viewport_height_px)`
/// onto a clamped accessible window start index (`0..=total.saturating_sub(DEFAULT_A11Y_WINDOW_ROWS)`).
#[must_use]
pub fn compute_scroll_window_start(
    total: usize,
    offset_y_px: f32,
    content_height_px: f32,
    viewport_height_px: f32,
) -> usize {
    if total <= A11Y_FULL_EMISSION_LIMIT {
        return 0;
    }
    let max_start = total.saturating_sub(DEFAULT_A11Y_WINDOW_ROWS);
    let max_scroll = (content_height_px - viewport_height_px).max(0.0);
    if max_start == 0 || max_scroll <= f32::EPSILON || !offset_y_px.is_finite() {
        return 0;
    }
    let bps = ratio_to_bps(offset_y_px / max_scroll);
    let scaled = u128::try_from(max_start)
        .unwrap_or(0)
        .saturating_mul(u128::from(bps))
        / 10_000;
    usize::try_from(scaled).unwrap_or(max_start).min(max_start)
}

/// Slide an accessible window so `target_idx` is centered inside `start..start+40` whenever it
/// falls outside the currently exposed window; leaves `current_start` unchanged when already inside.
#[must_use]
pub const fn slide_window_to_include(
    current_start: usize,
    target_idx: usize,
    total: usize,
) -> usize {
    if total <= A11Y_FULL_EMISSION_LIMIT {
        return 0;
    }
    let max_start = total.saturating_sub(DEFAULT_A11Y_WINDOW_ROWS);
    let start = if current_start < max_start {
        current_start
    } else {
        max_start
    };
    let end = start.saturating_add(DEFAULT_A11Y_WINDOW_ROWS);
    let clamped_end = if end < total { end } else { total };
    if target_idx >= start && target_idx < clamped_end {
        start
    } else {
        let centered = target_idx.saturating_sub(DEFAULT_A11Y_WINDOW_ROWS / 2);
        if centered < max_start {
            centered
        } else {
            max_start
        }
    }
}

const fn step_window_start(
    current_start: usize,
    delta: isize,
    total: usize,
    window_rows: usize,
) -> usize {
    let max_start = total.saturating_sub(window_rows);
    let step = delta.unsigned_abs();
    if delta < 0 {
        current_start.saturating_sub(step)
    } else {
        let next = current_start.saturating_add(step);
        if next < max_start { next } else { max_start }
    }
}

/// Responsive desktop width classes (`Fable 5.2 F4`, `13"` laptop friendly):
/// - `Wide` (`>= 1440px`): slim collapsible sidebar + inline inspector coexist
/// - `Compact13` (`1180..1440px`): auto-hide sidebar whenever inspector opens
/// - `Narrow` (`< 1180px`): overlay inspector (`Esc` dismisses)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WidthClass {
    /// `>= 1440px` desktop display: sidebar + inline inspector can sit side-by-side.
    Wide,
    /// `1180–1439px` 13" workstation: opening inspector auto-hides sidebar.
    Compact13,
    /// `< 1180px` split window: inspector floats as an `e3` overlay dismissed with `Esc`.
    Narrow,
}

impl WidthClass {
    /// Classify a logical window width in pixels into its F4 width class.
    #[must_use]
    pub fn from_width_px(width_px: f32) -> Self {
        if width_px >= 1_440.0 {
            Self::Wide
        } else if width_px >= 1_180.0 {
            Self::Compact13
        } else {
            Self::Narrow
        }
    }
}

/// Live local `hpm serve` `/healthz` discovery status surfaced during Onboarding (`P0-01`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum BackendProbeStatus {
    /// No local probe has run yet.
    #[default]
    Idle,
    /// Actively probing `GET /healthz`.
    Probing,
    /// Local `hpm serve` answered healthy.
    Healthy(BackendHealthInfo),
    /// Local `hpm serve` could not be reached or rejected the probe.
    Unreachable(String),
}

/// The backend and portfolio observed when both snapshot requests were launched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FleetSourceGeneration {
    backend: u64,
    owner: u64,
}

/// Closed static Elm message enum driving the desktop shell.
#[derive(Clone, Debug)]
pub enum DesktopMessage {
    /// Absorb pointer clicks inside modal surfaces without mutating state.
    Noop,
    /// Switch active top-level route.
    Navigate(Route),
    /// Toggle optional left navigation sidebar visibility.
    ToggleSidebar,
    /// Toggle right forensic Inspector pane (auto-hides sidebar on `1180–1439px`).
    ToggleInspector,
    /// Toggle the escaping `e3` `View ▾` preferences popover.
    ToggleViewMenu,
    /// Dismiss ONLY the topmost active escaping overlay (`Esc`: Handoff > Palette > Tray > View > Narrow Inspector).
    DismissOverlays,
    /// Track live window width for F4 responsive width classes.
    WindowResized(f32),
    /// Main desktop window lost OS focus — immediately cancels any active Hold-to-Arm gesture (`P0-09`).
    WindowUnfocused,
    /// Advance keyboard focus to the next focusable widget (`Tab`).
    FocusNextWidget,
    /// Move keyboard focus to the previous focusable widget (`Shift+Tab`).
    FocusPreviousWidget,
    /// Directional keyboard selection movement inside the active route (`Up`/`Down`/`Left`/`Right`).
    RouteStepSelection(i8),
    /// Main editorial canvas vertical scroll viewport update (advances windowed Strata/RailMap A11y).
    MainCanvasScrolled {
        /// Vertical scroll offset in logical px from the top of the scrollable content.
        offset_y_px: f32,
        /// Total scrollable content height in logical px.
        content_height_px: f32,
        /// Visible viewport height in logical px.
        viewport_height_px: f32,
    },
    /// Page or jump the active route's accessible viewport window (`PageUp`/`PageDown`/`Home`/`End` or AT scroll).
    A11yWindowStep(isize),
    /// Contextual `Enter` activation on the currently selected route row/node.
    RouteActivateSelection,

    // --- Onboarding & Operational Provenance (`P0-01`) ---
    /// Show or hide the `<60s` First-Run Onboarding screen.
    SetOnboardingVisible(bool),
    /// Advance or pick a stage in `<60s` First-Run Onboarding (`OnboardingStage`).
    SetOnboardingStage(OnboardingStage),
    /// Edit watch-only EVM address during onboarding (`ADR-010`).
    OnboardingAddressChanged(String),
    /// Submit watch-only EVM address (`AppCommand::SetWatchOnlyAddress`, read-only).
    SubmitOnboardingWatchAddress,
    /// Edit self-hosted `hpm serve` base URL in onboarding.
    OnboardingApiUrlChanged(String),
    /// Probe local `hpm serve` `/healthz` asynchronously.
    ProbeLocalBackend,
    /// Async result of `/healthz` discovery probe.
    BackendProbeFinished(Result<BackendHealthInfo, String>),
    /// Connect to the configured self-hosted `hpm serve` backend (`OperatingMode::Live`).
    ConnectLiveBackend,
    /// Explicitly enter read-only offline demo mode (`OperatingMode::DemoLocked`).
    EnterDemoMode,
    /// Exit offline demo mode back to clean [`OperatingMode::OfflineUnconfigured`] onboarding.
    ExitDemoMode,
    /// Trigger an explicit live portfolio snapshot refresh (`AppCommand::RefreshSnapshot`).
    RefreshLiveSnapshot,

    // --- Appearance & Preferences ---
    /// Set explicit Light / Dark theme mode from View menu.
    SetThemeMode(ThemeMode),
    /// Cycle Light / Dark theme.
    ToggleTheme,
    /// Toggle `CVD+` high-lightness-separation palette & mandatory patterns.
    ToggleCvd,
    /// Toggle Increase Contrast (`opaque` Layer A chrome collapse + `1.5px` strokes).
    ToggleContrast,
    /// Toggle `PrivacyMode` monetary redaction (`••••`).
    TogglePrivacy,
    /// Cycle display locale (`en-US` <-> `de-CH`).
    ToggleLocale,
    /// Switch active deterministic fixture demo scenario (demo mode only).
    LoadDemoScenario(DemoScenario),
    /// Open or close the `Ctrl/Cmd+K` Command Palette.
    SetCommandPalette(bool),
    /// Update search query inside the Command Palette.
    UpdatePaletteQuery(String),
    /// Move the highlighted row in the Command Palette (`-1` = Up, `+1` = Down).
    PaletteMoveSelection(i8),
    /// Activate the currently highlighted row inside the Command Palette (`Enter`).
    PaletteConfirmSelection,
    /// Activate a specific filtered result index inside the Command Palette (mouse click parity).
    PaletteActivateIndex(usize),
    /// Toggle the `340px` System Tray status popover.
    ToggleTrayPopover,
    /// Trigger a safe non-custodial System Tray action.
    RunTrayAction(TrayAction),
    /// Advance deterministic/live clock tick (`1s` interval).
    ClockTick,
    /// Persistent streaming `GET /v1/events` SSE lifecycle signal.
    SseSignal {
        /// Subscription that received this signal, including any queued frames.
        generation: u64,
        /// Event or connection state from the reader.
        signal: SseStreamSignal,
    },
    /// Clear inline non-blocking status banner.
    ClearBanner,

    // --- Async Effect Completion Messages (`P0-01`, `P0-02`, `P0-06`, `P0-07`, `P0-08`) ---
    /// Durable `redb` journal boot recovery completed (`AppCommand::RestorePendingIntents`).
    JournalBootLoaded(Result<Vec<SigningIntentRecord>, String>),
    /// Live portfolio snapshot (`GET /v1/positions` + `/v1/sagas`) completed.
    LiveSnapshotLoaded {
        /// Portfolio source that requested this snapshot.
        source_generation: FleetSourceGeneration,
        /// Monotonic request sequence.
        request_seq: u64,
        /// Hydrated snapshot payload or error detail.
        result: Result<FetchedLiveSnapshot, String>,
    },
    /// Local `POST /v1/simulate` (+ `/v1/execute`) completed.
    SimulationFinished {
        /// Monotonic request sequence.
        request_seq: u64,
        /// Certified simulation payload or error detail (boxed to keep `DesktopMessage` compact).
        result: Result<Box<SimulationResultPayload>, String>,
    },
    /// Arbitrary-wallet `POST /v1/analyze` history analytics completed.
    HistoryLoaded {
        /// Monotonic request sequence.
        request_seq: u64,
        /// Completed history bundle bound to `completed_address`, or error detail.
        result: Result<FetchedHistoryBundle, String>,
    },
    /// Durable `redb` write-ahead commit result for `PersistSigningIntent`.
    SigningIntentPersistedResult {
        /// Target signing intent ID.
        intent_id: String,
        /// `Ok(())` when fsynced to `redb`, or storage/conflict error detail.
        result: Result<(), String>,
    },
    /// Real RPC on-chain nonce reconciliation completed (`AppCommand::ReconcileSigningIntent`).
    NonceReconciled {
        /// Target signing intent ID.
        intent_id: String,
        /// Authentic on-chain observation (never fabricated!).
        observation: NonceObservation,
    },
    /// Remote disarm-only Sentinel policy pause confirmation or failure.
    PolicyPauseResult {
        /// Policy identifier.
        policy_id: String,
        /// Optional concrete single position scope.
        position_id: Option<String>,
        /// Confirmed pause expiry Unix ms or failure reason.
        result: Result<u64, String>,
    },
    /// Wave-1 destination re-simulation result from `hpm serve`.
    SagaWave1ResimCompleted {
        /// Bridge source at the time of the request.
        generation: u64,
        /// Target bridge saga ID.
        saga_id: String,
        /// Fresh destination re-simulation receipt or error detail.
        result: Result<Wave1ResimReceipt, String>,
    },

    // --- Review Desk & Signing (`P0-04`, `P0-05`, `P0-06`) ---
    /// Update 6-hex plan tail confirmation field (paste supported; synced with `AppCore`).
    UpdateDigestInput(String),
    /// Begin a `720 ms` **Hold-to-Arm** press (or advance reduced-motion accessible confirmation).
    HoldToArmPress,
    /// Release or exit a **Hold-to-Arm** gesture before completion (silently resets to `0`).
    HoldToArmRelease,
    /// Advance active **Hold-to-Arm** progress (`~16 ms` tick subscription while held).
    HoldToArmTick,
    /// Dismiss inline Hold-to-Arm confirmation panel on Clean verdict.
    CancelHoldToArm,
    /// Copy verified unsigned transaction JSON to OS clipboard (strictly gated on `can_export_unsigned_json`).
    CopyUnsignedJson,
    /// Copy shareable Safe `CoSignerBrief` to OS clipboard during `CollectingSignatures`.
    CopyCoSignerBrief,
    /// Initiate an explicit same-nonce replacement (`AppCommand::ReplaceAtSameNonce`).
    ReplaceMultisigAtNonce(u64),
    /// Request local Tier-2 `evm2` REVM simulation.
    RequestSimulation,
    /// Open the Certificate & Signing Preflight sheet in **read-only inspect mode** (NEVER auto-dispatches!).
    OpenCertificateInspect,
    /// Explicitly confirm & initiate durable signing handoff (`AppCommand::InitiateSigningHandoff`, gated on `can_launch_wallet`).
    ConfirmSigningExport,
    /// Close the signing handoff / certificate sheet (honors `signing_handoff.can_dismiss`).
    CloseHandoffSheet,
    /// Toggle the collapsible raw serialized payload drawer in the handoff sheet.
    ToggleHandoffRawPayload,
    /// Trigger honest on-chain status check (`AppCommand::RequestSigningReconciliation`, zero fabrication!).
    ReconcileHandoffNonce,
    /// Cancel active signing handoff (fail-closed if unverified on-chain!).
    CancelHandoff,

    // --- Rail Map ---
    /// Select a node in the Lonser Rail Map DAG.
    SelectRailNode(String),
    /// Adjust Rail Map zoom delta.
    ZoomRailMap(f32),
    /// Reset Rail Map zoom to `100%`.
    ResetRailZoom,

    // --- Strata ---
    /// Expand or collapse a nested Strata claim node.
    ToggleStrataNode(String),
    /// Select a Strata claim row for Inspector detail.
    SelectStrataNode(String),
    /// Update virtualized Strata viewport scroll offset.
    StrataScrolled {
        /// Vertical scroll offset in logical px.
        offset_y: f32,
        /// Visible viewport height in logical px.
        viewport_h: f32,
    },
    /// Step virtualized Strata table window by `delta` rows.
    StrataWindowStep(isize),

    // --- Fleet (Virtualized Table) ---
    /// Update Fleet search substring.
    FleetSearchChanged(String),
    /// Filter Fleet by chain (`None` = All).
    FleetChainFilter(Option<String>),
    /// Change Fleet sort order (queued when Still Water freeze is active!).
    FleetSort(FleetSortBy),
    /// Step Fleet virtualized table window page.
    FleetWindowStep(isize),
    /// Select a Fleet row for scatter highlight & Inspector linkage.
    SelectFleetRow(String),
    /// Toggle **Still Water** row-order freeze on hover/pointer-down.
    SetFleetStillWater(bool),
    /// Flush queued Still Water row sort/moves and unfreeze.
    FlushFleetPendingMoves,

    // --- History (`P0-02`) ---
    /// Update arbitrary EVM wallet query field (`ADR-010`).
    HistoryAddressChanged(String),
    /// Submit arbitrary EVM wallet history query.
    SubmitHistoryQuery(u16),
    /// Select/scrub a specific History checkpoint index.
    SelectHistoryPoint(Option<usize>),
    /// Update virtualized History table viewport scroll offset.
    HistoryScrolled {
        /// Vertical scroll offset in logical px.
        offset_y: f32,
        /// Visible viewport height in logical px.
        viewport_h: f32,
    },
    /// Step virtualized History table window by `delta` rows.
    HistoryWindowStep(isize),
    /// Copy deterministic RFC 4180 CSV export strictly bound to `history.completed_address`.
    ExportHistoryCsv,
    /// Copy canonical JSON export strictly bound to `history.completed_address`.
    ExportHistoryJson,

    // --- Strategy Score (Live HCL Editor, `P0-03`) ---
    /// Apply a `text_editor::Action` and run synchronous `<5ms` `hpm-app-core::intel` analysis!
    ScoreEditorAction(text_editor::Action),
    /// Insert a completion snippet at the current editor caret.
    InsertScoreSnippet(String),
    /// Jump Strategy Score caret & highlight to a 1-based line number.
    FocusScoreLine(u32),

    // --- Sentinel Shield (`P0-07`) ---
    /// Prepare an incident-bound emergency exit (`AppCommand::PrepareSentinelExit`).
    PrepareSentinelExit(String),
    /// Expand or collapse forensic detail panel for a Sentinel threat alert.
    ToggleSentinelDetails(String),
    /// Acknowledge a Sentinel threat alert (never clears unresolved risk!).
    AckSentinelAlert(String),
    /// Mark a Sentinel threat alert resolved (`AppCommand::ResolveSentinelAlert`).
    ResolveSentinelAlert(String),
    /// Silence a non-critical Sentinel alert locally for 1 hour (`3600s`; refuses Critical!).
    SilenceSentinelAlert(String),
    /// Scoped disarm-only pause of an automation policy (`(policy_id, position_id)`, `3600s`).
    PausePolicy {
        /// Target policy identifier.
        policy_id: String,
        /// Optional concrete single position scope.
        position_id: Option<String>,
    },
    /// Toggle waking operator on Guardian-handled saves.
    ToggleWakeOnHandledGuardian,

    // --- Cross-Chain Sagas (`P0-08`) ---
    /// Select a tracked Bridge Saga for Inspector detail.
    SelectSaga(Option<String>),
    /// Toggle visibility of the Cross-Chain Saga destination reorg drill controls.
    ToggleSagaReorgDrill,
    /// Advance source confirmation (`Wave0Pending -> SourceConfirmed`).
    SagaConfirmSource(String),
    /// Observe destination fill (`SourceConfirmed -> DestObservedUnfinalized`).
    SagaObserveFill(String),
    /// Exercise destination reorg rollback (`DestObservedUnfinalized -> SourceConfirmed`).
    SagaSimulateReorg(String),
    /// Finalize destination fill (`DestObservedUnfinalized -> SettledReserved`) using actual observed hash.
    SagaFinalizeDest(String),
    /// Request fresh destination-chain Wave-1 re-simulation (`SettledReserved` or `Wave1ResimRequired`).
    ResimulateSagaWave1(String),
    /// Bind verified Wave-1 execution directly into Review Desk (`AppCommand::PrepareSagaWave1Review`).
    PrepareSagaWave1Review(String),
    /// Explicitly approve Wave 1 after fresh re-sim.
    SagaApproveWave1(String),
    /// Advance an OP Stack 3-signature withdrawal phase (`AppCommand::TransitionOpStackPhase`).
    TransitionOpStackPhase {
        /// Target OP Stack withdrawal saga ID.
        saga_id: String,
        /// Target OP Stack phase.
        next_phase: OpStackWithdrawalPhase,
        /// Optional verified on-chain tx hash (`0x` + 64 hex).
        tx_hash: Option<String>,
        /// Optional observed block height.
        evidence_block: Option<u64>,
    },
}

struct InFlightRequest {
    handle: iced::task::Handle,
    /// Only portfolio refreshes can supply a transfer observation.
    refresh_source: Option<FleetSourceGeneration>,
}

/// Unpublished list at the latest status, and the last status that could contradict it.
struct PendingSagas {
    records: Vec<hpm_app_core::BridgeSagaRecord>,
    conflict_end: Instant,
}

impl PendingSagas {
    /// A large list can own thousands of separate string allocations. Keep at
    /// most one release queued, falling back to an immediate drop under load.
    fn retire(self, task: Task<DesktopMessage>) -> Task<DesktopMessage> {
        static CLEANUP: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        if self.records.len() < 1024 {
            return task;
        }
        let Ok(permit) = CLEANUP.try_acquire() else {
            return task;
        };
        let cleanup = Task::future(async move {
            let _ = tokio::task::spawn_blocking(move || {
                drop(self);
                drop(permit);
            })
            .await;
        });
        Task::batch([task, cleanup.discard()])
    }
}

fn same_sagas(
    unpublished: &mut [hpm_app_core::BridgeSagaRecord],
    current: &[hpm_app_core::BridgeSagaRecord],
) -> bool {
    unpublished.len() == current.len()
        && unpublished.iter_mut().zip(current).all(|(a, b)| {
            // The adapter assigns these timestamps at decode time. Only
            // normalize records that will never be published.
            a.started_at_unix_ms = b.started_at_unix_ms;
            a.updated_at_unix_ms = b.updated_at_unix_ms;
            a == b
        })
}

/// Root desktop application state wrapping [`AppCore`] directly in-process (zero FFI).
pub struct HpmDesktopApp {
    /// Shared sans-IO `AppCore` protected by `parking_lot::Mutex` (poison-free).
    pub core: Arc<Mutex<AppCore>>,
    /// Cached immutable snapshot matching `core.revision()`.
    pub snapshot: ViewModelSnapshot,
    /// Last dirty slice bitmask from `AppCore::dispatch`.
    pub last_dirty: DirtySlices,
    /// Pending typed effects emitted by the latest dispatch (audited / logged; zero third-party HTTP).
    pub recorded_effects: Vec<AppEffect>,
    /// Live AccessKit semantic tree synchronizer and AT action router (`P0-09`).
    pub accesskit_bridge: AccessKitBridge,
    /// Durable `redb` signing-intent journal file path (`NAT-004`).
    pub journal_path: PathBuf,
    /// Active abort handles for in-flight cancellable async requests keyed by `request_seq`.
    in_flight_requests: BTreeMap<u64, InFlightRequest>,
    /// Monotonic process start instant for server-anchored clock interpolation (`P1-06`).
    monotonic_boot: Instant,
    /// Live HCL code editor buffer synchronized with `snapshot.score.buffer`.
    pub hcl_editor: text_editor::Content,
    score_cursor_line: Option<ScoreCursorLine>,
    /// True when `snapshot.score.buffer` is byte-for-byte identical to `hcl_editor.text()`.
    score_buffer_mirrors_editor: bool,
    /// Measured synchronous offline HCL analysis time in microseconds (`< 5,000 µs` target).
    pub last_intel_micros: u128,
    /// Optional deep-linked 1-based line highlighted in `focus_line_wash` inside Strategy Score.
    pub score_focus_line: Option<u32>,
    /// User's explicit sidebar open preference (preserved independently of responsive auto-collapse).
    pub sidebar_preferred_open: bool,
    /// Effective sidebar open state for current width class.
    pub sidebar_open: bool,
    /// Legacy alias retained internally; matches `!sidebar_open`.
    pub sidebar_collapsed: bool,
    /// Whether the escaping `e3` `View ▾` preferences popover is open.
    pub view_menu_open: bool,
    /// Whether the `340px` System Tray status popover is open.
    pub tray_popover_open: bool,
    /// Current logical viewport width in px (drives F4 width classes).
    pub viewport_width_px: f32,
    /// Current logical viewport height in px (used for live AccessKit sync).
    pub viewport_height_px: f32,
    /// Whether `<60s` First-Run Onboarding screen is shown.
    pub show_onboarding: bool,
    /// Watch-only address input during onboarding (`ADR-010`).
    pub onboarding_watch_address: String,
    /// Configurable self-hosted `hpm serve` URL edited during onboarding.
    pub onboarding_api_url: String,
    /// Latest `/healthz` discovery probe result for local node onboarding.
    pub backend_probe_status: BackendProbeStatus,
    /// Whether **Hold-to-Arm (`720ms`)** 6-char reveal is currently open on Clean Review Desk.
    pub arming_revealed: bool,
    /// Whether a live `720 ms` press-and-hold gesture is actively ticking.
    pub hold_to_arm_active: bool,
    /// Monotonic start instant of the active `720 ms` Hold-to-Arm gesture.
    pub hold_to_arm_started_at: Option<Instant>,
    /// `(execution_id, approval_digest)` bound when Hold-to-Arm began (invalidates on plan change!).
    pub hold_to_arm_bound_key: Option<(String, String)>,
    /// Linear integer Hold-to-Arm progress in basis points (`0..=10_000`, `10_000` = `720 ms`).
    pub hold_to_arm_progress_bps: u16,
    /// Reduced-motion accessible two-step confirmation flag (`"Arm export"` -> `"Confirm handoff"`).
    pub hold_to_arm_confirm_step: bool,
    /// Set of Sentinel alert IDs with expanded forensic call-frame details.
    pub expanded_sentinel_details: BTreeSet<String>,
    /// Whether the Handoff Sheet raw JSON payload drawer is expanded (`false` default).
    pub handoff_show_raw_payload: bool,
    /// Whether the Cross-Chain Saga reorg drill section is expanded (`false` default).
    pub saga_show_reorg_drill: bool,
    /// Highlighted result row index inside the `Ctrl/Cmd+K` Command Palette.
    pub palette_selected_index: usize,
    /// Visual confirmation flag after copying a Safe `CoSignerBrief`.
    pub co_signer_copied: bool,
    /// Visual confirmation flag after copying verified unsigned transaction JSON.
    pub unsigned_json_copied: bool,
    /// **Still Water** freeze flag: freezes Fleet row reorders & hover washes while reading.
    pub fleet_still_water_frozen: bool,
    /// Count of buffered row moves accumulated while Still Water freeze is active.
    pub fleet_pending_moves: u32,
    /// Queued sort column accumulated while Still Water freeze is active (applied on flush!).
    pub fleet_pending_sort: Option<FleetSortBy>,
    /// The snapshot owns the visible rows until a Fleet update would replace them.
    fleet_row_source: FleetRowSource,
    /// Reject snapshot responses issued before a change of portfolio source.
    fleet_source_generation: FleetSourceGeneration,
    /// Latest completed positions request, including failures, on this connection.
    fleet_last_reply_seq: Option<u64>,
    /// Bounds on the latest complete transfer observation on this connection.
    last_saga_read: Option<std::ops::Range<Instant>>,
    pending_sagas: Option<PendingSagas>,
    /// Owner of the last successfully hydrated portfolio.
    fleet_owner: Option<[u8; 20]>,
    /// A backend can change portfolios without changing the connection generation.
    saga_source_generation: u64,
    /// The current source has no usable list of bridge transfers.
    pub bridge_unavailable: bool,
    /// Full set of known chains across unfiltered Fleet rows (so filter chips never vanish!).
    pub all_known_chains: Vec<String>,
    /// Selected Fleet row ID highlighted in the scatter plot and table.
    pub fleet_selected_row_id: Option<String>,
    /// Active Rail Map DAG zoom factor (`0.4..=1.8`).
    pub rail_zoom: f32,
    /// Windowed virtual-table start row offset for Fleet Ledger Wall.
    pub fleet_window_start: usize,
    /// Viewport scroll window start offset for windowed Strata A11y tree emission (`len > 64`).
    pub strata_a11y_window_start: usize,
    /// Viewport scroll window start offset for windowed Rail Map A11y tree emission (`len > 64`).
    pub rail_a11y_window_start: usize,
    /// Dirtiness fingerprint of the last synchronized live AccessKit tree (skips redundant rebuilds).
    last_a11y_sync_key: Option<A11ySyncKey>,
    /// Cached Sentinel expiry horizon & A11y counts enabling O(1) incremental sync on ticks and live block heads.
    sentinel_sync_cache: SentinelSyncCache,
    /// Cached Fleet Exit-Friction scatter dots invalidated only on `FLEET` dirty / Still Water changes.
    fleet_gap_dots: Vec<GapMapDot>,
    /// Cached `(nominal, caution, critical)` Fleet scatter legend counts matching `fleet_gap_dots`.
    fleet_gap_counts: FleetGapCounts,
    /// Index of the selected Fleet row inside `fleet_gap_dots` (for `O(1)` selection toggles).
    fleet_gap_selected_idx: Option<usize>,
    /// Revision of the visible rows, which can predate the live Fleet revision.
    fleet_gap_cached_rev: u64,
    /// Cached `O(N)` Strata visibility & `has_children` index (invalidated on `DirtySlices::STRATA`).
    pub strata_index_cache: StrataIndexCache,
    /// Current vertical scroll offset (`px`) for virtualized Strata tables (`> 80` rows).
    pub strata_scroll_y: f32,
    /// Last measured viewport height (`px`) for virtualized Strata tables.
    pub strata_viewport_height: f32,
    /// Rendered Strata visible row range `(start_idx, end_idx)` last synchronized to [`AccessKitBridge`].
    pub strata_a11y_window: (usize, usize),
    /// Current vertical scroll offset (`px`) for virtualized History tables (`> 80` rows).
    pub history_scroll_y: f32,
    /// Last measured viewport height (`px`) for virtualized History tables.
    pub history_viewport_height: f32,
    /// Arbitrary EVM address input buffer on History route (`ADR-010`).
    pub history_address_input: String,
    /// Canonical RFC 4180 CSV reconciliation export strictly bound to `(completed_address, csv)`.
    pub history_export_csv: Option<(String, String)>,
    /// Canonical JSON reconciliation export strictly bound to `(completed_address, json)`.
    pub history_export_json: Option<(String, String)>,
    /// Tier-2 6-hex `approval_digest` verification input (WCAG 3.3.8 paste enabled; max 6 hex chars).
    pub digest_confirm_input: String,
    /// True if operator entered non-hex characters in the 6-hex plan tail box.
    pub digest_input_warning: Option<String>,
    /// Current `HPM-LINK/1` serialized pairing QR payload string (empty when unpaired in Live mode).
    pub link_qr_payload: String,
    /// Pre-encoded scannable QR code matrix rendered natively by `iced::widget::qr_code`.
    pub link_qr_data: Option<qr_code::Data>,
    /// Verified 6-char BLAKE3 visual SAS (empty when unpaired in Live/Unconfigured mode!).
    pub link_sas_code: String,
    /// True when frozen clock (`HPM_TEST_FROZEN_CLOCK_MS`) was configured at startup.
    pub clock_is_frozen: bool,
    /// Whether the active host compositor allows Layer A translucency hints.
    pub compositor_blur: bool,
    /// Configured self-hosted `hpm serve` base URL (`ADR-001`).
    pub api_base_url: String,
    /// Monotonic generation key forcing the persistent SSE subscription to reconnect on URL/resync changes.
    pub sse_stream_generation: u64,
    /// Shared resumable SSE `Last-Event-ID` cursor persisted across reconnects and snapshot syncs.
    pub sse_last_event_id: Arc<Mutex<Option<String>>>,
}

impl std::fmt::Debug for HpmDesktopApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpmDesktopApp")
            .field("revision", &self.snapshot.revision)
            .field("route", &self.snapshot.shell.route)
            .field("operating_mode", &self.snapshot.shell.operating_mode)
            .field("fixture_mode", &self.snapshot.shell.fixture_mode)
            .field("api_base_url", &self.api_base_url)
            .finish_non_exhaustive()
    }
}

impl HpmDesktopApp {
    /// Construct a new desktop app from an explicit [`TestHarnessConfig`].
    ///
    /// Operational provenance law (`P0-01`):
    /// - If `config.fixture_mode` (`HPM_TEST_FIXTURE_MODE=1` or `--demo`): boots
    ///   [`OperatingMode::DemoLocked`] with deterministic offline Glacier Ledger fixtures.
    /// - Else if `explicit_api_url` is `Some(url)` (`--api-url` or `HPM_API_URL`): boots
    ///   [`OperatingMode::Live`] directly against that self-hosted `hpm serve` URL (zero fixtures!).
    /// - Else (default production boot): boots clean [`OperatingMode::OfflineUnconfigured`]
    ///   showing `<60s` Onboarding with zero fake demo portfolio or fake SAS!
    #[must_use]
    pub fn from_config(
        config: TestHarnessConfig,
        explicit_api_url: Option<String>,
        compositor_blur: bool,
    ) -> Self {
        let clock_is_frozen = config.frozen_clock_ms.is_some();
        let cleaned_url = explicit_api_url
            .map(|u| u.trim().trim_end_matches('/').to_owned())
            .filter(|u| !u.is_empty());

        let (mut core, show_onboarding, api_base_url) = if config.fixture_mode {
            let url = cleaned_url.unwrap_or_else(|| DEFAULT_API_BASE_URL.to_owned());
            (AppCore::with_fixture_demo(config), false, url)
        } else if let Some(url) = cleaned_url {
            let mut c = AppCore::with_live_backend(config, url.clone());
            if !clock_is_frozen {
                let _ = c.dispatch(AppCommand::Tick {
                    now_unix_ms: host_unix_ms(),
                });
            }
            (c, false, url)
        } else {
            let mut c = AppCore::new(config);
            if !clock_is_frozen {
                let _ = c.dispatch(AppCommand::Tick {
                    now_unix_ms: host_unix_ms(),
                });
            }
            (c, true, DEFAULT_API_BASE_URL.to_owned())
        };

        // ONLY prime synthetic `HPM-LINK/1` demo pairing in explicit `DemoLocked` mode (`P0-05`)!
        // Production Live / Unconfigured / WatchOnly startup MUST NEVER invent a fake peer or SAS!
        let (qr_payload, link_qr_data, sas_code) =
            if core.snapshot().shell.operating_mode == OperatingMode::DemoLocked {
                prime_demo_link_pairing(&mut core, &api_base_url)
            } else {
                (String::new(), None, String::new())
            };

        let snapshot = core.snapshot().clone();
        let hcl_editor = text_editor::Content::with_text(&snapshot.score.buffer);
        let score_buffer_mirrors_editor = !snapshot.score.buffer.as_bytes().contains(&b'\r');
        let history_address_input = snapshot.history.queried_address.clone();
        let initial_fleet_row_id = snapshot.fleet.rows.first().map(|r| r.id.clone());
        let all_known_chains = extract_sorted_chains(&snapshot.fleet.rows);
        let fleet_gap_cached_rev = snapshot.slice_revs.fleet_rev;
        let initial_gap_projection =
            project_fleet_gap_dots(&snapshot.fleet.rows, initial_fleet_row_id.as_deref());
        let fleet_gap_dots = initial_gap_projection.dots;
        let fleet_gap_counts = initial_gap_projection.counts;
        let fleet_gap_selected_idx = initial_gap_projection.selected_idx;
        let strata_index_cache =
            build_strata_index(&snapshot.strata.nodes, snapshot.slice_revs.strata_rev);
        let sentinel_sync_cache =
            SentinelSyncCache::from_slice(&snapshot.sentinel, snapshot.slice_revs.sentinel_rev);

        let initial_sse_cursor = snapshot.shell.last_event_id.clone();
        let mut app = Self {
            core: Arc::new(Mutex::new(core)),
            snapshot,
            last_dirty: DirtySlices::empty(),
            recorded_effects: Vec::new(),
            accesskit_bridge: AccessKitBridge::new(),
            journal_path: journal::default_journal_path(),
            in_flight_requests: BTreeMap::new(),
            monotonic_boot: Instant::now(),
            hcl_editor,
            score_cursor_line: None,
            score_buffer_mirrors_editor,
            last_intel_micros: 0,
            score_focus_line: None,
            sidebar_preferred_open: false,
            sidebar_open: false,
            sidebar_collapsed: true,
            view_menu_open: false,
            tray_popover_open: false,
            viewport_width_px: 1_440.0,
            viewport_height_px: 900.0,
            show_onboarding,
            onboarding_watch_address: String::new(),
            onboarding_api_url: api_base_url.clone(),
            backend_probe_status: BackendProbeStatus::Idle,
            arming_revealed: false,
            hold_to_arm_active: false,
            hold_to_arm_started_at: None,
            hold_to_arm_bound_key: None,
            hold_to_arm_progress_bps: 0,
            hold_to_arm_confirm_step: false,
            expanded_sentinel_details: BTreeSet::new(),
            handoff_show_raw_payload: false,
            saga_show_reorg_drill: false,
            palette_selected_index: 0,
            co_signer_copied: false,
            unsigned_json_copied: false,
            fleet_still_water_frozen: false,
            fleet_pending_moves: 0,
            fleet_pending_sort: None,
            fleet_row_source: FleetRowSource::Live,
            fleet_source_generation: FleetSourceGeneration::default(),
            fleet_last_reply_seq: None,
            last_saga_read: None,
            pending_sagas: None,
            fleet_owner: None,
            saga_source_generation: 0,
            bridge_unavailable: false,
            all_known_chains,
            fleet_selected_row_id: initial_fleet_row_id,
            rail_zoom: 1.0,
            fleet_window_start: 0,
            strata_a11y_window_start: 0,
            rail_a11y_window_start: 0,
            last_a11y_sync_key: None,
            sentinel_sync_cache,
            fleet_gap_dots,
            fleet_gap_counts,
            fleet_gap_selected_idx,
            fleet_gap_cached_rev,
            strata_index_cache,
            strata_scroll_y: 0.0,
            strata_viewport_height: VIRTUAL_TABLE_VIEWPORT_HEIGHT_PX,
            strata_a11y_window: (0, 0),
            history_scroll_y: 0.0,
            history_viewport_height: VIRTUAL_TABLE_VIEWPORT_HEIGHT_PX,
            history_address_input,
            history_export_csv: None,
            history_export_json: None,
            digest_confirm_input: String::new(),
            digest_input_warning: None,
            link_qr_payload: qr_payload,
            link_qr_data,
            link_sas_code: sas_code,
            clock_is_frozen,
            compositor_blur,
            api_base_url,
            sse_stream_generation: 0,
            sse_last_event_id: Arc::new(Mutex::new(initial_sse_cursor)),
        };
        app.sync_live_accesskit();
        app
    }

    /// Construct a production Live-mode desktop app bound explicitly to `api_base_url` (`P0-01`).
    #[must_use]
    pub fn with_live_backend(
        config: TestHarnessConfig,
        api_base_url: String,
        compositor_blur: bool,
    ) -> Self {
        Self::from_config(
            TestHarnessConfig {
                fixture_mode: false,
                ..config
            },
            Some(api_base_url),
            compositor_blur,
        )
    }

    /// Construct from all 9 canonical `HPM_TEST_*` environment variables (`SPEC-16 §7.1`) plus
    /// optional `--demo` / `--api-url` CLI flags.
    #[must_use]
    pub fn from_env(
        explicit_api_url: Option<String>,
        force_demo: bool,
        compositor_blur: bool,
    ) -> Self {
        let mut cfg = TestHarnessConfig::from_env();
        if force_demo {
            cfg.fixture_mode = true;
        }
        Self::from_config(cfg, explicit_api_url, compositor_blur)
    }

    /// Spawn asynchronous boot tasks: durable `redb` `SigningIntentJournal` pending-intent
    /// recovery (`AppCommand::RestorePendingIntents`) + initial live snapshot & SSE poll if Live.
    pub fn boot_tasks(&mut self) -> Task<DesktopMessage> {
        let mut tasks = Vec::new();
        let jpath = self.journal_path.clone();
        tasks.push(Task::perform(
            async move {
                match tokio::task::spawn_blocking(move || journal::load_pending_intents(&jpath))
                    .await
                {
                    Ok(Ok(intents)) => Ok(intents),
                    Ok(Err(err)) => Err(err.to_string()),
                    Err(join_err) => Err(format!("journal boot task failed: {join_err}")),
                }
            },
            DesktopMessage::JournalBootLoaded,
        ));

        if self.snapshot.shell.operating_mode == OperatingMode::Live {
            tasks.push(self.dispatch_core(AppCommand::RefreshSnapshot));
        }
        Task::batch(tasks)
    }

    /// Override the durable `redb` journal path (primarily for isolated tests & headless runs).
    pub fn set_journal_path(&mut self, path: PathBuf) {
        self.journal_path = path;
    }

    /// Compute the rendered Strata visible row window `(start_idx, end_idx)` for `theme`.
    fn strata_a11y_window_for(&self, theme: &DesktopTheme) -> (usize, usize) {
        let visible_total = self.strata_index().visible_indices.len();
        if visible_total > VIRTUALIZE_TABLE_THRESHOLD {
            let (_, row_stride) = strata_virtual_row_metrics(theme);
            let (start, end, _, _) = compute_virtual_window(
                visible_total,
                self.strata_scroll_y,
                self.strata_viewport_height,
                row_stride,
            );
            (start, end)
        } else {
            (0, visible_total)
        }
    }

    /// Compute the current Strata visible row range `(start_idx, end_idx)` shared by
    /// [`crate::views::strata::view`] and [`Self::build_a11y_snapshot`].
    #[must_use]
    pub fn current_strata_a11y_window(&self) -> (usize, usize) {
        let theme = self.desktop_theme();
        self.strata_a11y_window_for(&theme)
    }

    /// Synchronize the live [`AccessKitBridge`] with the current desktop semantic tree (`P0-09`).
    ///
    /// Skips rebuilding the `A11yTree` and `AccessKitBridge` indices when neither the active
    /// route's revision, viewport/scroll window, selection, focus, nor UI chrome changed.
    pub fn sync_live_accesskit(&mut self) {
        if self
            .last_a11y_sync_key
            .as_ref()
            .is_some_and(|key| self.a11y_sync_matches_current(key))
        {
            return;
        }
        let snap_id = format!("live{:08}", self.snapshot.revision);
        let w = f64::from(self.viewport_width_px.max(640.0));
        let h = f64::from(self.viewport_height_px.max(480.0));
        let (tree, update) = self.build_a11y_snapshot(&snap_id, w, h);
        self.accesskit_bridge.sync_tree(&tree, update);
        self.strata_a11y_window =
            if !self.show_onboarding && self.snapshot.shell.route == Route::Strata {
                self.current_strata_a11y_window()
            } else {
                (0, 0)
            };
        self.last_a11y_sync_key = Some(self.capture_a11y_sync_key());
    }

    const fn active_route_rev(&self) -> u64 {
        let revs = &self.snapshot.slice_revs;
        match self.snapshot.shell.route {
            Route::Review => revs.review_rev,
            Route::RailMap => revs.rail_map_rev,
            Route::Strata => revs.strata_rev,
            Route::Fleet => revs.fleet_rev,
            Route::History => revs.history_rev,
            Route::Score => revs.score_rev,
            Route::Sentinel => revs.sentinel_rev,
            Route::Sagas => revs.saga_rev,
        }
    }

    fn active_route_item_count(&self) -> usize {
        match self.snapshot.shell.route {
            Route::Review => 0,
            Route::RailMap => self.snapshot.rail_map.nodes.len(),
            Route::Strata => self.snapshot.strata.nodes.len(),
            Route::Fleet => self.visible_fleet_rows().len(),
            Route::History => self.snapshot.history.points.len(),
            Route::Score => self.snapshot.score.buffer.len(),
            Route::Sentinel => self.snapshot.sentinel.alerts.len(),
            Route::Sagas => self.snapshot.saga.sagas.len(),
        }
    }

    fn active_route_selected_id(&self) -> Option<&str> {
        match self.snapshot.shell.route {
            Route::RailMap => self.snapshot.rail_map.selected_node_id.as_deref(),
            Route::Strata => self.snapshot.strata.selected_node_id.as_deref(),
            Route::Fleet => self.fleet_selected_row_id.as_deref(),
            Route::Sagas => self.snapshot.saga.selected_saga_id.as_deref(),
            Route::Review | Route::History | Route::Score | Route::Sentinel => None,
        }
    }

    fn overlay_extra_revs(&self) -> Option<(u64, u64, u64, u64, u64, u64)> {
        if self.snapshot.shell.command_palette == PanelVisibility::Open || self.tray_popover_open {
            let r = &self.snapshot.slice_revs;
            Some((
                r.review_rev,
                r.fleet_rev,
                r.sentinel_rev,
                r.saga_rev,
                r.rail_map_rev,
                r.strata_rev,
            ))
        } else {
            None
        }
    }

    fn a11y_sync_matches_current(&self, key: &A11ySyncKey) -> bool {
        let revs = &self.snapshot.slice_revs;
        let handoff_review_rev = (self.snapshot.signing_handoff.sheet_visibility
            == PanelVisibility::Open)
            .then_some(revs.review_rev);
        key.route == self.snapshot.shell.route
            && key.viewport_w_bits == self.viewport_width_px.max(640.0).to_bits()
            && key.viewport_h_bits == self.viewport_height_px.max(480.0).to_bits()
            && key.shell_rev == revs.shell_rev
            && key.active_route_rev == self.active_route_rev()
            && key.handoff_rev == revs.handoff_rev
            && key.handoff_review_rev == handoff_review_rev
            && key.overlay_extra_revs == self.overlay_extra_revs()
            && key.glow_winner == self.glow_arbitrator().winner()
            && key.sidebar_open == self.sidebar_open
            && key.view_menu_open == self.view_menu_open
            && key.tray_popover_open == self.tray_popover_open
            && key.show_onboarding == self.show_onboarding
            && key.arming_revealed == self.arming_revealed
            && key.handoff_show_raw_payload == self.handoff_show_raw_payload
            && key.co_signer_copied == self.co_signer_copied
            && key.unsigned_json_copied == self.unsigned_json_copied
            && key.fleet_still_water_frozen == self.fleet_still_water_frozen
            && key.fleet_window_start == self.fleet_window_start
            && key.strata_a11y_window_start == self.strata_a11y_window_start
            && key.rail_a11y_window_start == self.rail_a11y_window_start
            && key.active_item_count == self.active_route_item_count()
            && key.active_selected_id.as_deref() == self.active_route_selected_id()
            && key.digest_confirm_input == self.digest_confirm_input
            && key.onboarding_watch_address == self.onboarding_watch_address
            && key.onboarding_api_url == self.onboarding_api_url
            && key.link_sas_code == self.link_sas_code
    }

    fn capture_a11y_sync_key(&self) -> A11ySyncKey {
        let revs = &self.snapshot.slice_revs;
        let handoff_review_rev = (self.snapshot.signing_handoff.sheet_visibility
            == PanelVisibility::Open)
            .then_some(revs.review_rev);
        A11ySyncKey {
            route: self.snapshot.shell.route,
            viewport_w_bits: self.viewport_width_px.max(640.0).to_bits(),
            viewport_h_bits: self.viewport_height_px.max(480.0).to_bits(),
            shell_rev: revs.shell_rev,
            active_route_rev: self.active_route_rev(),
            handoff_rev: revs.handoff_rev,
            handoff_review_rev,
            overlay_extra_revs: self.overlay_extra_revs(),
            glow_winner: self.glow_arbitrator().winner(),
            sidebar_open: self.sidebar_open,
            view_menu_open: self.view_menu_open,
            tray_popover_open: self.tray_popover_open,
            show_onboarding: self.show_onboarding,
            arming_revealed: self.arming_revealed,
            handoff_show_raw_payload: self.handoff_show_raw_payload,
            co_signer_copied: self.co_signer_copied,
            unsigned_json_copied: self.unsigned_json_copied,
            fleet_still_water_frozen: self.fleet_still_water_frozen,
            fleet_window_start: self.fleet_window_start,
            strata_a11y_window_start: self.strata_a11y_window_start,
            rail_a11y_window_start: self.rail_a11y_window_start,
            active_item_count: self.active_route_item_count(),
            active_selected_id: self.active_route_selected_id().map(ToOwned::to_owned),
            digest_confirm_input: self.digest_confirm_input.clone(),
            onboarding_watch_address: self.onboarding_watch_address.clone(),
            onboarding_api_url: self.onboarding_api_url.clone(),
            link_sas_code: self.link_sas_code.clone(),
        }
    }

    const fn visible_fleet_rev(&self) -> u64 {
        match self.fleet_row_source {
            FleetRowSource::Retained { rev, .. } => rev,
            FleetRowSource::Live
            | FleetRowSource::FrozenInSnapshot
            | FleetRowSource::AwaitingSnapshot => self.snapshot.slice_revs.fleet_rev,
        }
    }

    /// Recompute cached Fleet `GapMapDot` projection & legend counts from active visible Fleet rows.
    pub fn refresh_fleet_gap_dots_cache(&mut self) {
        let projected = project_fleet_gap_dots(
            self.visible_fleet_rows(),
            self.fleet_selected_row_id.as_deref(),
        );
        self.fleet_gap_dots = projected.dots;
        self.fleet_gap_counts = projected.counts;
        self.fleet_gap_selected_idx = projected.selected_idx;
        self.fleet_gap_cached_rev = self.visible_fleet_rev();
    }

    /// Update only the `is_selected` flag inside cached `fleet_gap_dots` in `O(1)` (`0` allocs).
    fn sync_fleet_gap_dots_selection(&mut self, new_selected_idx: Option<usize>) {
        if self.fleet_gap_selected_idx == new_selected_idx {
            return;
        }
        if let Some(old_idx) = self.fleet_gap_selected_idx
            && let Some(dot) = self.fleet_gap_dots.get_mut(old_idx)
        {
            dot.is_selected = false;
        }
        if let Some(new_idx) = new_selected_idx
            && let Some(dot) = self.fleet_gap_dots.get_mut(new_idx)
        {
            dot.is_selected = true;
        }
        self.fleet_gap_selected_idx = new_selected_idx;
    }

    /// Borrow cached Fleet `GapMapDot` slice, legend counts, and selected row index if
    /// synchronized with the current visible Fleet rows (`O(1)`, `0` allocs).
    #[must_use]
    pub fn cached_fleet_gap_projection(&self) -> Option<FleetGapProjection<'_>> {
        let rows = self.visible_fleet_rows();
        if self.fleet_gap_cached_rev == self.visible_fleet_rev()
            && self.fleet_gap_dots.len() == rows.len()
        {
            Some(FleetGapProjection {
                dots: &self.fleet_gap_dots,
                counts: self.fleet_gap_counts,
                selected_idx: self.fleet_gap_selected_idx,
            })
        } else {
            None
        }
    }

    /// Route an incoming [`accesskit::ActionRequest`] from Orca / NVDA / Narrator to the
    /// corresponding [`DesktopMessage`] (`P0-09`).
    #[cfg(test)]
    pub fn handle_accesskit_action(&mut self, req: &ActionRequest) -> Task<DesktopMessage> {
        let Some(resolved) = self.accesskit_bridge.resolve_action(req) else {
            return Task::none();
        };
        match resolved {
            ResolvedA11yAction::Click { author_id } => self.dispatch_a11y_click(&author_id),
            ResolvedA11yAction::Focus { author_id } => {
                if author_id == "hpm.shell.palette-search" {
                    operation::focus(Id::new(PALETTE_SEARCH_INPUT_ID))
                } else if let Some(slug) = author_id.strip_prefix("hpm.strata.row.")
                    && let Some(node_id) = self
                        .snapshot
                        .strata
                        .nodes
                        .iter()
                        .find(|n| sanitize_id_segment(&n.id) == slug)
                        .map(|n| n.id.clone())
                {
                    self.update(DesktopMessage::SelectStrataNode(node_id))
                } else if let Some(slug) = author_id.strip_prefix("hpm.railmap.node.")
                    && let Some(node_id) = self
                        .snapshot
                        .rail_map
                        .nodes
                        .iter()
                        .find(|n| sanitize_id_segment(&n.id) == slug)
                        .map(|n| n.id.clone())
                {
                    self.update(DesktopMessage::SelectRailNode(node_id))
                } else {
                    Task::none()
                }
            }
            ResolvedA11yAction::SetValue { author_id, value } => match author_id.as_str() {
                "hpm.review.digest-input" => self.update(DesktopMessage::UpdateDigestInput(value)),
                "hpm.history.address-bar" => {
                    self.update(DesktopMessage::HistoryAddressChanged(value))
                }
                "hpm.shell.palette-search" => {
                    self.update(DesktopMessage::UpdatePaletteQuery(value))
                }
                "hpm.shell.onboarding-watch-input" => {
                    self.update(DesktopMessage::OnboardingAddressChanged(value))
                }
                _ => Task::none(),
            },
            ResolvedA11yAction::Expand { author_id }
            | ResolvedA11yAction::Collapse { author_id } => {
                if let Some(slug) = author_id.strip_prefix("hpm.strata.row.")
                    && let Some(node_id) = self
                        .snapshot
                        .strata
                        .nodes
                        .iter()
                        .find(|n| sanitize_id_segment(&n.id) == slug)
                        .map(|n| n.id.clone())
                {
                    return self.update(DesktopMessage::ToggleStrataNode(node_id));
                }
                Task::none()
            }
            ResolvedA11yAction::ScrollUp { author_id } => {
                self.dispatch_a11y_scroll(&author_id, false)
            }
            ResolvedA11yAction::ScrollDown { author_id } => {
                self.dispatch_a11y_scroll(&author_id, true)
            }
            ResolvedA11yAction::ScrollIntoView { author_id } => {
                if let Some(slug) = author_id.strip_prefix("hpm.strata.row.") {
                    self.ensure_strata_index_fresh();
                    let visible = &self.strata_index_cache.visible_indices;
                    let nodes = &self.snapshot.strata.nodes;
                    if let Some(pos) = visible.iter().position(|&idx| {
                        nodes
                            .get(idx)
                            .is_some_and(|n| sanitize_id_segment(&n.id) == slug)
                    }) {
                        let next = slide_window_to_include(
                            self.strata_a11y_window_start,
                            pos,
                            visible.len(),
                        );
                        if next != self.strata_a11y_window_start {
                            self.strata_a11y_window_start = next;
                            self.sync_live_accesskit();
                        }
                    }
                } else if let Some(slug) = author_id.strip_prefix("hpm.railmap.node.")
                    && let Some(pos) = self
                        .snapshot
                        .rail_map
                        .nodes
                        .iter()
                        .position(|n| sanitize_id_segment(&n.id) == slug)
                {
                    let next = slide_window_to_include(
                        self.rail_a11y_window_start,
                        pos,
                        self.snapshot.rail_map.nodes.len(),
                    );
                    if next != self.rail_a11y_window_start {
                        self.rail_a11y_window_start = next;
                        self.sync_live_accesskit();
                    }
                }
                Task::none()
            }
        }
    }

    #[cfg(test)]
    fn dispatch_a11y_scroll(&mut self, author_id: &str, forward: bool) -> Task<DesktopMessage> {
        let a11y_step = isize::try_from(DEFAULT_A11Y_WINDOW_ROWS).unwrap_or(40);
        let fleet_step = isize::try_from(DEFAULT_FLEET_WINDOW_ROWS).unwrap_or(20);
        let dir_a11y = if forward { a11y_step } else { -a11y_step };
        let dir_fleet = if forward { fleet_step } else { -fleet_step };
        if author_id == "hpm.strata.treegrid" || author_id.starts_with("hpm.strata.row.") {
            self.step_strata_a11y_window(dir_a11y);
            Task::none()
        } else if author_id == "hpm.railmap.canvas"
            || author_id == "hpm.railmap.steps-grid"
            || author_id.starts_with("hpm.railmap.node.")
        {
            self.step_rail_a11y_window(dir_a11y);
            Task::none()
        } else if author_id == "hpm.fleet.table" || author_id.starts_with("hpm.fleet.row.") {
            self.update(DesktopMessage::FleetWindowStep(dir_fleet))
        } else {
            Task::none()
        }
    }

    #[cfg(test)]
    fn dispatch_a11y_click(&mut self, author_id: &str) -> Task<DesktopMessage> {
        match author_id {
            "hpm.shell.nav-review" => self.update(DesktopMessage::Navigate(Route::Review)),
            "hpm.shell.nav-fleet" => self.update(DesktopMessage::Navigate(Route::Fleet)),
            "hpm.shell.nav-score" => self.update(DesktopMessage::Navigate(Route::Score)),
            "hpm.shell.nav-sentinel" => self.update(DesktopMessage::Navigate(Route::Sentinel)),
            "hpm.shell.command-palette-trigger" => {
                self.update(DesktopMessage::SetCommandPalette(true))
            }
            "hpm.shell.view-menu-trigger" => self.update(DesktopMessage::ToggleViewMenu),
            "hpm.shell.inspector-toggle" => self.update(DesktopMessage::ToggleInspector),
            "hpm.shell.onboarding-demo" => self.update(DesktopMessage::EnterDemoMode),
            "hpm.shell.onboarding-connect" => self.update(DesktopMessage::ConnectLiveBackend),
            "hpm.review.export-cta" => self.update(DesktopMessage::HoldToArmPress),
            "hpm.score.simulate-btn" => self.update(DesktopMessage::RequestSimulation),
            "hpm.sentinel.pause-policy-btn" => {
                if let Some(pol) = self.snapshot.sentinel.policies.first() {
                    let pid = pol.policy_id.clone();
                    let pos = pol.position_id.clone();
                    self.update(DesktopMessage::PausePolicy {
                        policy_id: pid,
                        position_id: pos,
                    })
                } else {
                    Task::none()
                }
            }
            "hpm.signing.confirm-handoff-btn" => self.update(DesktopMessage::ConfirmSigningExport),
            "hpm.signing.check-status-btn" => self.update(DesktopMessage::ReconcileHandoffNonce),
            "hpm.signing.cancel-btn" => self.update(DesktopMessage::CancelHandoff),
            other => {
                if let Some(slug) = other.strip_prefix("hpm.strata.row.")
                    && let Some(node_id) = self
                        .snapshot
                        .strata
                        .nodes
                        .iter()
                        .find(|n| sanitize_id_segment(&n.id) == slug)
                        .map(|n| n.id.clone())
                {
                    return self.update(DesktopMessage::SelectStrataNode(node_id));
                }
                if let Some(slug) = other.strip_prefix("hpm.fleet.row.")
                    && let Some(row_id) = self
                        .live_fleet_rows()
                        .iter()
                        .find(|r| sanitize_id_segment(&r.id) == slug)
                        .map(|r| r.id.clone())
                {
                    return self.update(DesktopMessage::SelectFleetRow(row_id));
                }
                if let Some(slug) = other.strip_prefix("hpm.railmap.node.")
                    && let Some(node_id) = self
                        .snapshot
                        .rail_map
                        .nodes
                        .iter()
                        .find(|n| sanitize_id_segment(&n.id) == slug)
                        .map(|n| n.id.clone())
                {
                    return self.update(DesktopMessage::SelectRailNode(node_id));
                }
                Task::none()
            }
        }
    }

    /// Dispatch a single [`AppCommand`] into the in-process sans-IO [`AppCore`] AND execute all
    /// emitted [`AppEffect`]s asynchronously via Iced [`Task`]s (`P0-01`).
    pub fn dispatch_core(&mut self, cmd: AppCommand) -> Task<DesktopMessage> {
        let sync_hint = SyncHint::from_command(&cmd);
        let is_tick = matches!(sync_hint, SyncHint::Tick { .. });
        let prev_shell_sig = shell_a11y_signature(&self.snapshot.shell);
        let prev_tick_sigs = is_tick.then(|| {
            (
                review_a11y_signature(&self.snapshot.review),
                sentinel_a11y_signature_cached(
                    &self.snapshot.sentinel,
                    &self.sentinel_sync_cache,
                    self.snapshot.slice_revs.sentinel_rev,
                ),
            )
        });
        let watch_address = matches!(cmd, AppCommand::SetWatchOnlyAddress { .. });
        let connecting = matches!(cmd, AppCommand::ConnectLiveBackend { .. });
        let hydrating = matches!(cmd, AppCommand::HydrateLiveSnapshot(_));

        // While the freeze still borrows the live rows, the first edit must
        // retain them. Once retained, only the separate live list is edited.
        let (output, reused_fleet) = if matches!(cmd, AppCommand::UpdateFleetFilter { .. })
            && !matches!(self.fleet_row_source, FleetRowSource::FrozenInSnapshot)
            && !self.live_fleet_rows().is_empty()
            && self.cached_fleet_gap_projection().is_some()
        {
            self.sync_live_fleet_filter(cmd)
        } else {
            let mut guard = self.core.lock();
            let out = guard.dispatch(cmd);
            if out.dirty.contains(DirtySlices::FLEET)
                && matches!(self.fleet_row_source, FleetRowSource::FrozenInSnapshot)
            {
                self.fleet_row_source = FleetRowSource::Retained {
                    rev: self.snapshot.slice_revs.fleet_rev,
                    rows: std::mem::take(&mut self.snapshot.fleet.rows),
                };
            }
            if !out.dirty.is_empty() {
                sync_dirty_slices_with_hint(
                    &mut self.snapshot,
                    guard.snapshot(),
                    &out,
                    sync_hint,
                    &mut self.sentinel_sync_cache,
                );
            }
            (out, false)
        };
        self.last_dirty = output.dirty;
        if output.dirty.contains(DirtySlices::SCORE)
            && !matches!(
                sync_hint,
                SyncHint::MoveHclCursor | SyncHint::FocusScoreLine
            )
        {
            self.score_buffer_mirrors_editor = false;
        }
        // Invalidate Hold-to-Arm if bound `(execution_id, approval_digest)` changed or gate disarmed.
        if (self.hold_to_arm_active || self.hold_to_arm_confirm_step)
            && (!self.is_sign_gate_armed()
                || self.hold_to_arm_bound_key != self.current_ready_execution_key())
        {
            self.reset_hold_to_arm();
        }
        if reused_fleet {
            // Clearing a broad filter can reveal new chain choices after a live refresh,
            // even when every row was already visible.
            let fleet = &self.snapshot.fleet;
            if fleet.chain_filter.is_none() && fleet.search_query.trim().is_empty() {
                self.all_known_chains = extract_sorted_chains(&fleet.rows);
            }
            // The chart follows the displayed rows, which may still be frozen.
            self.fleet_gap_cached_rev = self.visible_fleet_rev();
            self.sync_live_accesskit();
            return Task::none();
        }
        if output.dirty.contains(DirtySlices::STRATA) {
            if matches!(sync_hint, SyncHint::SelectStrataNode)
                && self.strata_index_cache.has_children.len() == self.snapshot.strata.nodes.len()
            {
                self.strata_index_cache.strata_rev = self.snapshot.slice_revs.strata_rev;
            } else {
                self.strata_index_cache = build_strata_index(
                    &self.snapshot.strata.nodes,
                    self.snapshot.slice_revs.strata_rev,
                );
                let (_, strata_stride) = strata_virtual_row_metrics(&self.desktop_theme());
                let max_y =
                    usize_to_f32(self.strata_index_cache.visible_indices.len()) * strata_stride;
                if self.strata_scroll_y > max_y {
                    self.strata_scroll_y = 0.0;
                }
            }
        }
        if output.dirty.contains(DirtySlices::HISTORY)
            && !matches!(sync_hint, SyncHint::SelectHistoryPoint)
        {
            let (_, history_stride) = history_virtual_row_metrics(&self.desktop_theme());
            let max_y = usize_to_f32(self.snapshot.history.points.len()) * history_stride;
            if self.history_scroll_y > max_y {
                self.history_scroll_y = 0.0;
            }
        }
        let fleet_dirty = output.dirty.contains(DirtySlices::FLEET);
        // A valid watch address resets Fleet even when already in WatchOnly. A live
        // reconnect requests its snapshot asynchronously, without replacing Fleet.
        let source_changed = prev_shell_sig.operating_mode != self.snapshot.shell.operating_mode
            || (watch_address && fleet_dirty)
            || (connecting
                && output
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, AppEffect::RefreshPortfolioSnapshot { .. })));
        let resumed = hydrating && self.fleet_awaiting_snapshot();
        if hydrating && output.dirty.contains(DirtySlices::SAGA) {
            self.bridge_unavailable = false;
        }
        let privacy_changed = prev_shell_sig.privacy != self.snapshot.shell.privacy;
        if source_changed {
            if connecting && let Some(base) = &self.snapshot.shell.api_base_url {
                self.api_base_url.clone_from(base);
                self.restart_sse_stream(None);
            }
            self.reset_fleet_source(fleet_dirty);
            self.reset_saga_source(output.dirty.contains(DirtySlices::SAGA));
        } else if resumed {
            // An identical first snapshot can legitimately leave the Fleet revision alone.
            self.fleet_row_source = FleetRowSource::Live;
        } else if privacy_changed
            && matches!(self.fleet_row_source, FleetRowSource::Retained { .. })
        {
            // Rebind to the core's freshly formatted rows without applying queued moves.
            self.fleet_row_source = self.snapshot_row_source();
        }
        if !self.fleet_awaiting_snapshot()
            && (fleet_dirty || self.all_known_chains.is_empty())
            && self.snapshot.fleet.chain_filter.is_none()
            && self.snapshot.fleet.search_query.trim().is_empty()
            && !self.snapshot.fleet.rows.is_empty()
        {
            self.all_known_chains = extract_sorted_chains(&self.snapshot.fleet.rows);
        }
        if source_changed
            || resumed
            || privacy_changed
            || (fleet_dirty && !matches!(self.fleet_row_source, FleetRowSource::Retained { .. }))
        {
            self.refresh_fleet_gap_dots_cache();
        }
        if !output.dirty.is_empty() {
            let skip_a11y = if let Some((prev_review_sig, prev_sentinel_sig)) = prev_tick_sigs {
                let non_clock_dirty = output.dirty.mask
                    & !(DirtySlices::SHELL
                        | DirtySlices::REVIEW
                        | DirtySlices::SIGNING_HANDOFF
                        | DirtySlices::SENTINEL);
                let shell_struct_changed =
                    shell_a11y_signature(&self.snapshot.shell) != prev_shell_sig;
                let review_struct_changed = output.dirty.contains(DirtySlices::REVIEW)
                    && review_a11y_signature(&self.snapshot.review) != prev_review_sig;
                let sentinel_struct_changed = output.dirty.contains(DirtySlices::SENTINEL)
                    && sentinel_a11y_signature_cached(
                        &self.snapshot.sentinel,
                        &self.sentinel_sync_cache,
                        self.snapshot.slice_revs.sentinel_rev,
                    ) != prev_sentinel_sig;
                let handoff_open_dirty = output.dirty.contains(DirtySlices::SIGNING_HANDOFF)
                    && self.snapshot.signing_handoff.sheet_visibility == PanelVisibility::Open;
                non_clock_dirty == 0
                    && !shell_struct_changed
                    && !review_struct_changed
                    && !sentinel_struct_changed
                    && !handoff_open_dirty
            } else {
                false
            };

            if skip_a11y {
                if output.dirty.contains(DirtySlices::REVIEW)
                    && self.snapshot.shell.route == Route::Review
                    && self.snapshot.review.has_active_ttl
                {
                    let _ = self.accesskit_bridge.update_value_for_author(
                        "hpm.review.ttl-meter",
                        self.snapshot.review.ttl_clock_display.clone(),
                    );
                }
            } else {
                self.sync_live_accesskit();
            }
        }
        if output.effects.is_empty() {
            Task::none()
        } else {
            self.recorded_effects.clone_from(&output.effects);
            self.execute_effects(output.effects)
        }
    }

    /// Apply one live filter edit. Return whether the existing projection is current.
    fn sync_live_fleet_filter(&mut self, cmd: AppCommand) -> (hpm_app_core::DispatchOutput, bool) {
        let mut guard = self.core.lock();
        let (out, filter_only_from) = guard.dispatch_with_fleet_filter_delta(cmd);
        let src = guard.snapshot();
        // Keep the fast path exclusive to a single, effect-free Fleet update.
        // If the reducer ever changes other slices, take the full snapshot.
        if out.dirty.mask != DirtySlices::FLEET {
            self.snapshot.clone_from(src);
            if out.dirty.contains(DirtySlices::SENTINEL) {
                self.sentinel_sync_cache = SentinelSyncCache::from_slice(
                    &self.snapshot.sentinel,
                    self.snapshot.slice_revs.sentinel_rev,
                );
            }
            return (out, false);
        }
        let reuse =
            out.effects.is_empty() && filter_only_from == Some(self.snapshot.slice_revs.fleet_rev);
        let fleet = &mut self.snapshot.fleet;
        if reuse {
            fleet.search_query.clone_from(&src.fleet.search_query);
            fleet.chain_filter.clone_from(&src.fleet.chain_filter);
        } else {
            fleet.clone_from(&src.fleet);
        }
        self.snapshot.revision = src.revision;
        self.snapshot.slice_revs = src.slice_revs;
        (out, reuse)
    }

    fn execute_effects(&mut self, effects: Vec<AppEffect>) -> Task<DesktopMessage> {
        let mut tasks = Vec::new();
        for eff in effects {
            match eff {
                AppEffect::CancelRequest { request_seq } => {
                    if let Some(request) = self.in_flight_requests.remove(&request_seq) {
                        request.handle.abort();
                    }
                }
                AppEffect::RefreshPortfolioSnapshot { request_seq } => {
                    if self.snapshot.shell.operating_mode != OperatingMode::Live {
                        continue;
                    }
                    let base = self.api_base_url.clone();
                    let source_generation = self.fleet_source_generation;
                    let (task, handle) = Task::perform(
                        async move {
                            match tokio::task::spawn_blocking(move || {
                                backend::fetch_live_snapshot(&base)
                            })
                            .await
                            {
                                Ok(Ok(payload)) => Ok(payload),
                                Ok(Err(err)) => Err(err.to_string()),
                                Err(join_err) => Err(format!("snapshot task failed: {join_err}")),
                            }
                        },
                        move |result| DesktopMessage::LiveSnapshotLoaded {
                            source_generation,
                            request_seq,
                            result,
                        },
                    )
                    .abortable();
                    self.in_flight_requests.insert(
                        request_seq,
                        InFlightRequest {
                            handle,
                            refresh_source: Some(source_generation),
                        },
                    );
                    tasks.push(task);
                }
                AppEffect::SimulateStrategy {
                    request_seq,
                    file_path,
                    source_blake3_hex,
                    hcl_source,
                } => {
                    if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                        continue;
                    }
                    let base = self.api_base_url.clone();
                    let (task, handle) = Task::perform(
                        async move {
                            match tokio::task::spawn_blocking(move || {
                                backend::simulate_strategy(
                                    &base,
                                    request_seq,
                                    &file_path,
                                    &source_blake3_hex,
                                    &hcl_source,
                                )
                            })
                            .await
                            {
                                Ok(Ok(payload)) => Ok(Box::new(payload)),
                                Ok(Err(err)) => Err(err.to_string()),
                                Err(join_err) => Err(format!("simulation task failed: {join_err}")),
                            }
                        },
                        move |result| DesktopMessage::SimulationFinished {
                            request_seq,
                            result,
                        },
                    )
                    .abortable();
                    self.in_flight_requests.insert(
                        request_seq,
                        InFlightRequest {
                            handle,
                            refresh_source: None,
                        },
                    );
                    tasks.push(task);
                }
                AppEffect::SimulateSentinelExit {
                    request_seq,
                    event_id,
                    policy_id,
                    chain_id,
                } => {
                    if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                        continue;
                    }
                    let base = self.api_base_url.clone();
                    let (task, handle) = Task::perform(
                        async move {
                            match tokio::task::spawn_blocking(move || {
                                backend::simulate_sentinel_exit(
                                    &base,
                                    request_seq,
                                    &event_id,
                                    &policy_id,
                                    chain_id,
                                )
                            })
                            .await
                            {
                                Ok(Ok(payload)) => Ok(Box::new(payload)),
                                Ok(Err(err)) => Err(err.to_string()),
                                Err(join_err) => {
                                    Err(format!("sentinel exit simulation failed: {join_err}"))
                                }
                            }
                        },
                        move |result| DesktopMessage::SimulationFinished {
                            request_seq,
                            result,
                        },
                    )
                    .abortable();
                    self.in_flight_requests.insert(
                        request_seq,
                        InFlightRequest {
                            handle,
                            refresh_source: None,
                        },
                    );
                    tasks.push(task);
                }
                AppEffect::FetchHistoryAnalytics {
                    request_seq,
                    address,
                    window_days,
                } => {
                    let base = self.api_base_url.clone();
                    let now_ms = self.snapshot.shell.now_unix_ms;
                    let (task, handle) = Task::perform(
                        backend::query_history(base, request_seq, address, window_days, now_ms),
                        move |result| DesktopMessage::HistoryLoaded {
                            request_seq,
                            result,
                        },
                    )
                    .abortable();
                    self.in_flight_requests.insert(
                        request_seq,
                        InFlightRequest {
                            handle,
                            refresh_source: None,
                        },
                    );
                    tasks.push(task);
                }
                AppEffect::ResyncSseStream { last_event_id } => {
                    if self.snapshot.shell.operating_mode == OperatingMode::Live {
                        let cursor =
                            last_event_id.or_else(|| self.snapshot.shell.last_event_id.take());
                        self.restart_sse_stream(cursor);
                    }
                }
                AppEffect::PersistSigningIntent(record) => {
                    let intent_id = record.intent_id.clone();
                    let jpath = self.journal_path.clone();
                    tasks.push(Task::perform(
                        async move {
                            match tokio::task::spawn_blocking(move || {
                                journal::persist_prepared_intent(&jpath, *record).map(|_| ())
                            })
                            .await
                            {
                                Ok(Ok(())) => Ok(()),
                                Ok(Err(err)) => Err(err.to_string()),
                                Err(join_err) => {
                                    Err(format!("signing journal write failed: {join_err}"))
                                }
                            }
                        },
                        move |result| DesktopMessage::SigningIntentPersistedResult {
                            intent_id,
                            result,
                        },
                    ));
                }
                AppEffect::LaunchExternalWalletHandoff { intent_id, .. } => {
                    let jpath = self.journal_path.clone();
                    let now_ms = self.snapshot.shell.now_unix_ms;
                    if let Some(unsigned) = self.snapshot.review.unsigned_execution.as_ref()
                        && self.snapshot.review.export_authorization.can_display_qr
                    {
                        self.link_qr_payload = unsigned.unsigned_payload_json.clone();
                        self.link_qr_data =
                            qr_code::Data::new(self.link_qr_payload.as_bytes()).ok();
                    }
                    tasks.push(Task::perform(
                        async move {
                            let _ = tokio::task::spawn_blocking(move || {
                                journal::persist_handoff_launched(&jpath, &intent_id, now_ms)
                            })
                            .await;
                        },
                        |()| DesktopMessage::Noop,
                    ));
                }
                AppEffect::ReconcileNonceOnChain {
                    intent_id,
                    chain_id,
                    submitter,
                    nonce,
                    safe_tx_hash,
                } => {
                    let base = self.api_base_url.clone();
                    let jpath = self.journal_path.clone();
                    let now_ms = self.snapshot.shell.now_unix_ms;
                    tasks.push(Task::perform(
                        async move {
                            let intent_for_block = intent_id.clone();
                            let obs = match tokio::task::spawn_blocking(move || {
                                let obs = backend::reconcile_nonce_on_chain(
                                    &base,
                                    &intent_for_block,
                                    chain_id,
                                    &submitter,
                                    nonce,
                                    safe_tx_hash.as_deref(),
                                    now_ms,
                                );
                                let _ = journal::persist_reconciliation(
                                    &jpath,
                                    &intent_for_block,
                                    &obs,
                                );
                                obs
                            })
                            .await
                            {
                                Ok(obs) => obs,
                                Err(_) => NonceObservation {
                                    now_unix_ms: now_ms,
                                    account: hpm_app_core::AccountNonceObservation::Eoa {
                                        pending_nonce: nonce,
                                        tx_at_leased_nonce: None,
                                    },
                                    wallet_feedback: hpm_app_core::WalletFeedback::None,
                                },
                            };
                            DesktopMessage::NonceReconciled {
                                intent_id,
                                observation: obs,
                            }
                        },
                        |msg| msg,
                    ));
                }
                AppEffect::RequestWave1Resimulation {
                    saga_id,
                    dst_chain_id,
                    dst_block_hash,
                    actual_delivered_amount_raw,
                } => {
                    if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                        continue;
                    }
                    let base = self.api_base_url.clone();
                    let sid = saga_id.clone();
                    let generation = self.saga_source_generation;
                    tasks.push(Task::perform(
                        async move {
                            match tokio::task::spawn_blocking(move || {
                                backend::request_wave1_resimulation(
                                    &base,
                                    &sid,
                                    dst_chain_id,
                                    &dst_block_hash,
                                    &actual_delivered_amount_raw,
                                )
                            })
                            .await
                            {
                                Ok(Ok(receipt)) => Ok(receipt),
                                Ok(Err(err)) => Err(err.to_string()),
                                Err(join_err) => {
                                    Err(format!("Wave-1 re-sim task failed: {join_err}"))
                                }
                            }
                        },
                        move |result| DesktopMessage::SagaWave1ResimCompleted {
                            generation,
                            saga_id,
                            result,
                        },
                    ));
                }
                AppEffect::PausePolicyRemote {
                    policy_id,
                    position_id,
                    pause_ttl_secs,
                } => {
                    let base = self.api_base_url.clone();
                    let pid = policy_id.clone();
                    let pos = position_id.clone();
                    tasks.push(Task::perform(
                        async move {
                            match tokio::task::spawn_blocking(move || {
                                backend::pause_policy_remote(
                                    &base,
                                    &pid,
                                    pos.as_deref(),
                                    pause_ttl_secs,
                                )
                            })
                            .await
                            {
                                Ok(Ok(until_ms)) => Ok(until_ms),
                                Ok(Err(err)) => Err(err.to_string()),
                                Err(join_err) => {
                                    Err(format!("policy pause task failed: {join_err}"))
                                }
                            }
                        },
                        move |result| DesktopMessage::PolicyPauseResult {
                            policy_id,
                            position_id,
                            result,
                        },
                    ));
                }
                AppEffect::DisplayLinkPairingQr(qr) => {
                    if let Ok(json) = serde_json::to_string(&qr) {
                        self.link_qr_data = qr_code::Data::new(json.as_bytes()).ok();
                        self.link_qr_payload = json;
                    }
                }
                AppEffect::RequestSameNonceReplacement { .. }
                | AppEffect::SendLinkHandoff { .. }
                | AppEffect::UpdateLiveActivity { .. }
                | AppEffect::PushWatchSnapshot(_)
                | AppEffect::EmitCompanionHandoff { .. } => {}
            }
        }
        Task::batch(tasks)
    }

    /// Resolve the active [`DesktopTheme`] strictly from `snapshot.shell` and generated 66 tokens.
    #[must_use]
    pub fn desktop_theme(&self) -> DesktopTheme {
        let sh = &self.snapshot.shell;
        let appearance = match sh.theme {
            ThemeMode::Dark => GlacierAppearance::Dark,
            ThemeMode::Light | ThemeMode::System => GlacierAppearance::Light,
        };
        let contrast = match sh.contrast {
            ContrastMode::More => ContrastPreference::More,
            ContrastMode::Standard => ContrastPreference::Standard,
        };
        let cvd = match sh.cvd {
            CvdMode::Plus => CvdPreference::Plus,
            CvdMode::Off => CvdPreference::Off,
        };
        let transparency = if matches!(contrast, ContrastPreference::More)
            || matches!(cvd, CvdPreference::Plus)
            || !self.compositor_blur
        {
            TransparencyPreference::Reduce
        } else {
            TransparencyPreference::Allow
        };

        let type_preset = match sh.dynamic_type {
            DynamicTypeSize::XSmall | DynamicTypeSize::Small => TypeScalePreset::XSmall,
            DynamicTypeSize::Ax1 | DynamicTypeSize::Ax2 | DynamicTypeSize::Ax3 => {
                TypeScalePreset::Ax3
            }
            DynamicTypeSize::Ax4 | DynamicTypeSize::Ax5 => TypeScalePreset::Ax5,
            _ => TypeScalePreset::Default,
        };

        let forced_phase = sh
            .motion_phase_bps
            .map(|bps| f32::from(bps.min(10_000)) / 10_000.0);
        let motion = MotionPolicy {
            disable_motion: sh.motion_disabled,
            forced_phase,
        };

        DesktopTheme::resolve(
            ThemeConfig {
                appearance,
                contrast,
                cvd,
                transparency,
            },
            DesktopPlatform::current(),
            self.compositor_blur,
            type_preset,
            motion,
        )
    }

    /// Compute the deterministic Single-Glow Arbitrator for the current viewport (`<= 1` claimant).
    #[must_use]
    pub const fn glow_arbitrator(&self) -> GlowArbitrator {
        let mut arb = GlowArbitrator::new();
        if self.snapshot.review.export_authorization.can_launch_wallet {
            arb.register(GlowClaimant::ArmedSign);
        }
        if self.snapshot.saga.active_count > 0 {
            arb.register(GlowClaimant::LiveNode);
        }
        if self.snapshot.rail_map.selected_node_id.is_some()
            || self.snapshot.strata.selected_node_id.is_some()
        {
            arb.register(GlowClaimant::ActiveSelection);
        }
        arb
    }

    /// Project the live [`TrayStatusModel`] strictly from `self.snapshot` (respects `PrivacyMode`).
    #[must_use]
    pub fn tray_model(&self) -> TrayStatusModel {
        let sh = &self.snapshot.shell;
        let rev = &self.snapshot.review;
        let sent = &self.snapshot.sentinel;
        let saga = &self.snapshot.saga;
        let ho = &self.snapshot.signing_handoff;

        let severity = if sh.connectivity == ConnectivityState::Offline503 {
            TrayIconSeverity::Offline
        } else if matches!(rev.verdict, VerdictKind::HazardSlab | VerdictKind::Expired)
            || matches!(sent.overall_severity, SentinelSeverity::Critical)
            || (sent.unresolved_count > 0 && sent.overall_severity >= SentinelSeverity::High)
        {
            TrayIconSeverity::Critical
        } else if matches!(rev.verdict, VerdictKind::Caution | VerdictKind::Stale)
            || sent.unresolved_count > 0
            || matches!(
                sent.overall_severity,
                SentinelSeverity::Caution | SentinelSeverity::High
            )
            || saga.awaiting_wave1_count > 0
        {
            TrayIconSeverity::Caution
        } else {
            TrayIconSeverity::Nominal
        };

        let saga_summary = saga.sagas.first().map_or_else(
            || {
                if self.bridge_unavailable {
                    BRIDGE_UNAVAILABLE
                } else {
                    "No active cross-chain sagas"
                }
                .to_owned()
            },
            |s| {
                format!(
                    "{} · {} -> {} · {}/{}",
                    s.bridge_protocol,
                    s.src_chain_label,
                    s.dst_chain_label,
                    s.current_confirmations,
                    s.target_confirmations
                )
            },
        );

        let signing_summary = ho
            .active_intent
            .as_ref()
            .map(|rec| format!("…{} · {}", rec.approval_digest_short, ho.ttl_clock_display));

        let pin_line = format!(
            "{} · {} · {}s",
            sh.block_pin.block_display, sh.block_pin.chain_label, sh.block_pin.age_secs
        );

        let redacted = sh.privacy == PrivacyMode::Redacted;
        let net_real = if self.fleet_awaiting_snapshot() {
            FLEET_WAITING
        } else {
            self.snapshot.fleet.total_ice_realizable.display.trim()
        };

        TrayStatusModel::build(
            severity,
            sent.summary.clone(),
            saga_summary,
            net_real,
            redacted,
            signing_summary,
            rev.export_authorization.can_launch_wallet,
            pin_line,
        )
    }

    /// Return active F4 responsive width class for the current window width.
    #[must_use]
    pub fn width_class(&self) -> WidthClass {
        WidthClass::from_width_px(self.viewport_width_px)
    }

    /// Returns `true` strictly when [`hpm_app_core::ExportAuthorization::can_launch_wallet`]
    /// permits external wallet launch (`Live` mode + `SignGateState::Ready` + verified unsigned
    /// execution + exact caution digest confirmation if required + zero blocking active intent).
    #[must_use]
    pub const fn is_sign_gate_armed(&self) -> bool {
        self.snapshot.review.export_authorization.can_launch_wallet
    }

    /// Returns `true` when any advisory caution 6-hex confirmation is satisfied (`AppCore` authoritative).
    #[must_use]
    pub const fn is_caution_digest_matched(&self) -> bool {
        self.snapshot.review.export_authorization.caution_confirmed
    }

    /// Returns `true` if any modal overlay (Handoff, Palette, Tray, View menu, Narrow Inspector) is open.
    #[must_use]
    pub fn has_modal_overlay_open(&self) -> bool {
        self.snapshot.signing_handoff.sheet_visibility == PanelVisibility::Open
            || self.snapshot.shell.command_palette == PanelVisibility::Open
            || self.tray_popover_open
            || self.view_menu_open
            || (self.width_class() == WidthClass::Narrow
                && self.snapshot.shell.inspector == PanelVisibility::Open)
    }

    fn current_ready_execution_key(&self) -> Option<(String, String)> {
        match &self.snapshot.review.sign_gate {
            SignGateState::Ready {
                execution_id,
                approval_digest,
                ..
            } => Some((execution_id.clone(), approval_digest.clone())),
            _ => None,
        }
    }

    /// Reset all transient `720 ms` Hold-to-Arm timer and two-step fallback fields to idle.
    pub fn reset_hold_to_arm(&mut self) {
        self.hold_to_arm_active = false;
        self.hold_to_arm_started_at = None;
        self.hold_to_arm_bound_key = None;
        self.hold_to_arm_progress_bps = 0;
        self.hold_to_arm_confirm_step = false;
    }

    /// Deterministically advance an active `720 ms` Hold-to-Arm gesture to monotonic instant `now`.
    ///
    /// Never completes unless [`Self::is_sign_gate_armed`] holds and the bound `(execution_id,
    /// approval_digest)` matches (fail-closed across TTL expiry, hazards, HCL edits, offline state,
    /// and Demo/WatchOnly/Unconfigured modes).
    pub fn advance_hold_to_arm_at(&mut self, now: Instant) -> Task<DesktopMessage> {
        if !self.hold_to_arm_active {
            return Task::none();
        }
        if !self.is_sign_gate_armed()
            || self.hold_to_arm_bound_key != self.current_ready_execution_key()
        {
            self.reset_hold_to_arm();
            return Task::none();
        }
        let Some(started) = self.hold_to_arm_started_at else {
            self.reset_hold_to_arm();
            return Task::none();
        };
        let elapsed_ms = now.saturating_duration_since(started).as_millis();
        let hold_ms = u128::from(HOLD_TO_ARM_MS).max(1);
        let scaled = elapsed_ms.saturating_mul(10_000) / hold_ms;
        let clamped_bps = u16::try_from(scaled.min(10_000)).unwrap_or(10_000);
        self.hold_to_arm_progress_bps = clamped_bps;
        if elapsed_ms >= hold_ms {
            self.hold_to_arm_active = false;
            self.hold_to_arm_started_at = None;
            self.hold_to_arm_bound_key = None;
            self.hold_to_arm_progress_bps = 10_000;
            self.hold_to_arm_confirm_step = false;
            self.arming_revealed = true;
            return self.update(DesktopMessage::ConfirmSigningExport);
        }
        Task::none()
    }

    /// Build [`HandoffSheetProps`] for the Certificate Preflight / External Signing Handoff modal.
    ///
    /// Strictly zero hardcoded fake nonces (`84`), addresses (`0x1111...`), or fallback wallet fields (`P0-05`)!
    #[must_use]
    pub fn handoff_sheet_props(&self) -> HandoffSheetProps<&str> {
        let ho = &self.snapshot.signing_handoff;
        let rev = &self.snapshot.review;
        let sh = &self.snapshot.shell;
        let auth = &rev.export_authorization;
        let is_demo = sh.operating_mode == OperatingMode::DemoLocked;

        let (remaining_secs, digest_hex6) = match &rev.sign_gate {
            SignGateState::Ready {
                remaining_secs,
                approval_digest_short,
                ..
            } => (*remaining_secs, approval_digest_short.clone()),
            SignGateState::Expired { .. } => (0, "000000".to_owned()),
            _ => {
                let d = ho
                    .active_digest_short
                    .clone()
                    .or_else(|| {
                        rev.certificate.as_ref().and_then(|c| {
                            hpm_app_core::canonical_approval_digest_tail(&c.approval_digest)
                        })
                    })
                    .unwrap_or_else(|| "locked".to_owned());
                (0, d)
            }
        };

        let plan_id_raw = ho
            .plan_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(rev.plan_id.as_str());
        let plan_id_display = if plan_id_raw.trim().is_empty() {
            "\u{2014}".to_owned()
        } else {
            abbreviate_hex_id(plan_id_raw)
        };

        let unsigned_exec = rev.unsigned_execution.as_ref();
        let wallet_verification = ho.wallet_verification.clone().or_else(|| {
            unsigned_exec.and_then(|u| u.derive_wallet_verification(ho.preferred_transport))
        });

        let (intent_id, nonce, from_addr, to_addr, journal_status) =
            ho.active_intent.as_ref().map_or_else(
                || {
                    let status_text = if ho.status_message.trim().is_empty() {
                        "Preflight inspect only — not yet submitted to wallet".to_owned()
                    } else {
                        ho.status_message.clone()
                    };
                    (
                        humanize_intent_id("preview_unsigned"),
                        unsigned_exec.map(|u| u.nonce),
                        unsigned_exec.map(|u| abbreviate_hex_id(&u.submitter)),
                        unsigned_exec.map(|u| abbreviate_hex_id(&u.to)),
                        status_text,
                    )
                },
                |rec| {
                    let status_label = humanize_signing_status(rec.status);
                    let combined_status = if ho.status_message.trim().is_empty()
                        || ho.status_message.trim() == status_label
                    {
                        status_label
                    } else {
                        format!("{status_label} · {}", ho.status_message)
                    };
                    (
                        humanize_intent_id(&rec.intent_id),
                        Some(rec.nonce),
                        Some(abbreviate_hex_id(&rec.submitter)),
                        unsigned_exec.map(|u| abbreviate_hex_id(&u.to)),
                        combined_status,
                    )
                },
            );

        let paired_device = ho.link_session.as_ref().map_or_else(
            || "Not paired — scan HPM-LINK/1 pairing QR".to_owned(),
            |d| {
                format!(
                    "{} ({} · {})",
                    d.label,
                    humanize_platform(&d.platform),
                    humanize_pairing_state(d.state)
                )
            },
        );

        let sas_display = if self.link_sas_code.trim().is_empty() {
            String::new()
        } else {
            format_visual_sas(&self.link_sas_code)
        };

        let lock_notice = if is_demo {
            Some("Offline demo mode: signing and unsigned transaction export are permanently locked; QR shows non-custodial pairing preview only.".to_owned())
        } else {
            auth.lock_reason
                .clone()
                .or_else(|| rev.sign_gate.recovery_hint().map(ToOwned::to_owned))
        };

        let (multisig_progress, shelf_life_label) = match &ho.status {
            Some(SigningIntentStatus::CollectingSignatures {
                signed_count,
                threshold,
                shelf_life_unix_ms,
            }) => {
                let rem_mins = shelf_life_unix_ms.saturating_sub(sh.now_unix_ms) / 60_000;
                (
                    Some((*signed_count, *threshold)),
                    Some(format!("{rem_mins}m left")),
                )
            }
            Some(
                SigningIntentStatus::SignatureObserved {
                    signed_count,
                    threshold,
                }
                | SigningIntentStatus::ThresholdMet {
                    signed_count,
                    threshold,
                },
            ) => (Some((*signed_count, *threshold)), None),
            _ => (None, None),
        };

        let show_pairing_qr = is_demo || ho.link_session.is_some();

        HandoffSheetProps {
            intent_id_short: intent_id,
            sas_code: sas_display,
            qr_payload: self.link_qr_payload.as_str(),
            plan_id_display,
            approval_digest_hex6: digest_hex6,
            transport_label: ho.preferred_transport.display_name().to_owned(),
            chain_label: sh.block_pin.chain_label.clone(),
            paired_device,
            from_address: from_addr,
            to_address: to_addr,
            nonce,
            journal_status,
            remaining_secs,
            total_secs: 120,
            can_dispatch: auth.can_launch_wallet,
            can_export_unsigned_json: auth.can_export_unsigned_json,
            can_display_qr: auth.can_display_qr,
            show_pairing_qr,
            has_active_intent: ho.active_intent.is_some(),
            can_dismiss: ho.can_dismiss,
            retry_block_reason: ho.retry_block_reason.clone(),
            lock_notice,
            wallet_verification,
            co_signer_brief: ho.co_signer_brief.clone(),
            signer_chips: ho.signer_chips.clone(),
            multisig_progress,
            shelf_life_label,
            show_raw_payload: self.handoff_show_raw_payload,
            unsigned_payload_json: if auth.can_export_unsigned_json {
                unsigned_exec.map(|u| u.unsigned_payload_json.as_str())
            } else {
                None
            },
            privacy_redacted: sh.privacy == PrivacyMode::Redacted,
            unsigned_json_copied: self.unsigned_json_copied,
        }
    }

    /// Apply one [`DesktopMessage`] through [`AppCore`] and return any resulting async [`Task`]s.
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive single-dispatch Elm reducer covering all 8 routes, modals, and async effect completions"
    )]
    pub fn update(&mut self, msg: DesktopMessage) -> Task<DesktopMessage> {
        match msg {
            DesktopMessage::Noop => Task::none(),
            DesktopMessage::Navigate(route) => {
                self.tray_popover_open = false;
                self.view_menu_open = false;
                self.show_onboarding = false;
                self.palette_selected_index = 0;
                self.strata_a11y_window_start = 0;
                self.rail_a11y_window_start = 0;
                self.reset_hold_to_arm();
                let t1 = self.dispatch_core(AppCommand::SetCommandPalette {
                    visibility: PanelVisibility::Closed,
                });
                let t2 = self.dispatch_core(AppCommand::Navigate { route });
                Task::batch([t1, t2])
            }
            DesktopMessage::ToggleSidebar => {
                self.sidebar_preferred_open = !self.sidebar_open;
                self.sidebar_open = self.sidebar_preferred_open;
                self.sidebar_collapsed = !self.sidebar_open;
                self.view_menu_open = false;
                self.sync_live_accesskit();
                Task::none()
            }
            DesktopMessage::ToggleInspector => {
                self.view_menu_open = false;
                self.tray_popover_open = false;
                let next = match self.snapshot.shell.inspector {
                    PanelVisibility::Open => PanelVisibility::Closed,
                    PanelVisibility::Closed => PanelVisibility::Open,
                };
                // F4: 1180–1439px auto-hide sidebar whenever inspector opens
                if next == PanelVisibility::Open && self.width_class() == WidthClass::Compact13 {
                    self.sidebar_open = false;
                    self.sidebar_collapsed = true;
                } else if next == PanelVisibility::Closed
                    && self.width_class() != WidthClass::Narrow
                {
                    self.sidebar_open = self.sidebar_preferred_open;
                    self.sidebar_collapsed = !self.sidebar_open;
                }
                self.dispatch_core(AppCommand::SetInspector { visibility: next })
            }
            DesktopMessage::ToggleViewMenu => {
                self.tray_popover_open = false;
                self.reset_hold_to_arm();
                self.view_menu_open = !self.view_menu_open;
                self.sync_live_accesskit();
                Task::none()
            }
            DesktopMessage::DismissOverlays => {
                // Single-layer modal stack pop (`P1-15`): Esc dismisses ONLY the topmost active overlay!
                self.reset_hold_to_arm();
                if self.snapshot.signing_handoff.sheet_visibility == PanelVisibility::Open {
                    if !self.snapshot.signing_handoff.can_dismiss {
                        return Task::none();
                    }
                    self.handoff_show_raw_payload = false;
                    self.arming_revealed = false;
                    return self.dispatch_core(AppCommand::SetSigningSheetVisibility {
                        visibility: PanelVisibility::Closed,
                    });
                }
                if self.snapshot.shell.command_palette == PanelVisibility::Open {
                    self.palette_selected_index = 0;
                    return self.dispatch_core(AppCommand::SetCommandPalette {
                        visibility: PanelVisibility::Closed,
                    });
                }
                if self.tray_popover_open {
                    self.tray_popover_open = false;
                    self.sync_live_accesskit();
                    return Task::none();
                }
                if self.view_menu_open {
                    self.view_menu_open = false;
                    self.sync_live_accesskit();
                    return Task::none();
                }
                if self.width_class() == WidthClass::Narrow
                    && self.snapshot.shell.inspector == PanelVisibility::Open
                {
                    return self.dispatch_core(AppCommand::SetInspector {
                        visibility: PanelVisibility::Closed,
                    });
                }
                if self.arming_revealed {
                    self.arming_revealed = false;
                    self.sync_live_accesskit();
                }
                Task::none()
            }
            DesktopMessage::WindowResized(w) => {
                self.viewport_width_px = w.max(640.0);
                match self.width_class() {
                    WidthClass::Compact13
                        if self.snapshot.shell.inspector == PanelVisibility::Open =>
                    {
                        self.sidebar_open = false;
                        self.sidebar_collapsed = true;
                    }
                    WidthClass::Wide => {
                        self.sidebar_open = self.sidebar_preferred_open;
                        self.sidebar_collapsed = !self.sidebar_open;
                    }
                    _ => {}
                }
                self.sync_live_accesskit();
                Task::none()
            }
            DesktopMessage::WindowUnfocused => {
                // Cancel any active Hold-to-Arm gesture immediately on window blur (`P0-09`)!
                self.reset_hold_to_arm();
                Task::none()
            }
            DesktopMessage::FocusNextWidget => operation::focus_next(),
            DesktopMessage::FocusPreviousWidget => operation::focus_previous(),
            DesktopMessage::RouteStepSelection(delta) => self.handle_route_step_selection(delta),
            DesktopMessage::MainCanvasScrolled {
                offset_y_px,
                content_height_px,
                viewport_height_px,
            } => {
                if !self.show_onboarding {
                    match self.snapshot.shell.route {
                        Route::Strata
                            if self.snapshot.strata.nodes.len() > A11Y_FULL_EMISSION_LIMIT =>
                        {
                            let total = self.strata_index().visible_indices.len();
                            let next = compute_scroll_window_start(
                                total,
                                offset_y_px,
                                content_height_px,
                                viewport_height_px,
                            );
                            if next != self.strata_a11y_window_start {
                                self.strata_a11y_window_start = next;
                                self.sync_live_accesskit();
                            }
                        }
                        Route::RailMap
                            if self.snapshot.rail_map.nodes.len() > A11Y_FULL_EMISSION_LIMIT =>
                        {
                            let total = self.snapshot.rail_map.nodes.len();
                            let next = compute_scroll_window_start(
                                total,
                                offset_y_px,
                                content_height_px,
                                viewport_height_px,
                            );
                            if next != self.rail_a11y_window_start {
                                self.rail_a11y_window_start = next;
                                self.sync_live_accesskit();
                            }
                        }
                        _ => {}
                    }
                }
                Task::none()
            }
            DesktopMessage::A11yWindowStep(delta) => {
                if self.has_modal_overlay_open() || self.show_onboarding {
                    return Task::none();
                }
                match self.snapshot.shell.route {
                    Route::Strata => {
                        self.step_strata_a11y_window(delta);
                        Task::none()
                    }
                    Route::RailMap => {
                        self.step_rail_a11y_window(delta);
                        Task::none()
                    }
                    Route::Fleet => self.update(DesktopMessage::FleetWindowStep(delta)),
                    _ => Task::none(),
                }
            }
            DesktopMessage::RouteActivateSelection => self.handle_route_activate_selection(),

            // --- Onboarding & Operational Provenance (`P0-01`) ---
            DesktopMessage::SetOnboardingVisible(visible) => {
                self.view_menu_open = false;
                self.tray_popover_open = false;
                if visible {
                    self.reset_hold_to_arm();
                }
                self.show_onboarding = visible;
                self.sync_live_accesskit();
                Task::none()
            }
            DesktopMessage::SetOnboardingStage(stage) => {
                self.show_onboarding = true;
                let t1 = self.dispatch_core(AppCommand::SetOnboardingStage { stage });
                if stage == OnboardingStage::DiscoveringLocalNode {
                    let t2 = self.update(DesktopMessage::ProbeLocalBackend);
                    return Task::batch([t1, t2]);
                }
                t1
            }
            DesktopMessage::OnboardingAddressChanged(addr) => {
                self.onboarding_watch_address = addr;
                Task::none()
            }
            DesktopMessage::SubmitOnboardingWatchAddress => {
                let addr = self.onboarding_watch_address.trim().to_owned();
                if addr.is_empty() {
                    return Task::none();
                }
                self.history_address_input.clone_from(&addr);
                self.history_export_csv = None;
                self.history_export_json = None;
                let valid = is_valid_evm_address(&addr);
                let t1 = self.dispatch_core(AppCommand::SetWatchOnlyAddress { address: addr });
                if valid {
                    self.show_onboarding = false;
                    let t2 = self.dispatch_core(AppCommand::Navigate {
                        route: Route::History,
                    });
                    return Task::batch([t1, t2]);
                }
                t1
            }
            DesktopMessage::OnboardingApiUrlChanged(url) => {
                self.onboarding_api_url = url;
                self.backend_probe_status = BackendProbeStatus::Idle;
                Task::none()
            }
            DesktopMessage::ProbeLocalBackend => {
                let target = self.onboarding_api_url.trim().to_owned();
                if let Err(err) = ParsedHttpUrl::parse(&target) {
                    self.backend_probe_status = BackendProbeStatus::Unreachable(err.to_string());
                    return Task::none();
                }
                self.backend_probe_status = BackendProbeStatus::Probing;
                Task::perform(
                    async move {
                        match tokio::task::spawn_blocking(move || backend::probe_health(&target))
                            .await
                        {
                            Ok(Ok(info)) => Ok(info),
                            Ok(Err(err)) => Err(err.to_string()),
                            Err(join_err) => Err(format!("probe task failed: {join_err}")),
                        }
                    },
                    DesktopMessage::BackendProbeFinished,
                )
            }
            DesktopMessage::BackendProbeFinished(res) => {
                match res {
                    Ok(info) => {
                        self.backend_probe_status = BackendProbeStatus::Healthy(info);
                    }
                    Err(detail) => {
                        self.backend_probe_status = BackendProbeStatus::Unreachable(detail);
                    }
                }
                Task::none()
            }
            DesktopMessage::ConnectLiveBackend => {
                let target = self
                    .onboarding_api_url
                    .trim()
                    .trim_end_matches('/')
                    .to_owned();
                if let Err(err) = ParsedHttpUrl::parse(&target) {
                    self.backend_probe_status = BackendProbeStatus::Unreachable(err.to_string());
                    return Task::none();
                }
                self.show_onboarding = false;
                self.link_qr_payload.clear();
                self.link_qr_data = None;
                self.link_sas_code.clear();
                self.history_export_csv = None;
                self.history_export_json = None;
                let t1 = self.dispatch_core(AppCommand::ConnectLiveBackend {
                    api_base_url: target,
                });
                self.hcl_editor = text_editor::Content::with_text(&self.snapshot.score.buffer);
                self.score_cursor_line = None;
                self.score_buffer_mirrors_editor =
                    !self.snapshot.score.buffer.as_bytes().contains(&b'\r');
                t1
            }
            DesktopMessage::EnterDemoMode => {
                self.view_menu_open = false;
                self.tray_popover_open = false;
                self.show_onboarding = false;
                self.reset_hold_to_arm();
                self.history_export_csv = None;
                self.history_export_json = None;
                let t1 = self.dispatch_core(AppCommand::EnterDemoMode);
                let (qr, qr_data, sas) = {
                    let mut guard = self.core.lock();
                    let primed = prime_demo_link_pairing(&mut guard, &self.api_base_url);
                    self.snapshot = guard.snapshot().clone();
                    primed
                };
                self.link_qr_payload = qr;
                self.link_qr_data = qr_data;
                self.link_sas_code = sas;
                self.hcl_editor = text_editor::Content::with_text(&self.snapshot.score.buffer);
                self.score_cursor_line = None;
                self.score_buffer_mirrors_editor =
                    !self.snapshot.score.buffer.as_bytes().contains(&b'\r');
                self.sentinel_sync_cache = SentinelSyncCache::from_slice(
                    &self.snapshot.sentinel,
                    self.snapshot.slice_revs.sentinel_rev,
                );
                self.history_address_input = self.snapshot.history.queried_address.clone();
                self.all_known_chains = extract_sorted_chains(&self.snapshot.fleet.rows);
                self.strata_index_cache = build_strata_index(
                    &self.snapshot.strata.nodes,
                    self.snapshot.slice_revs.strata_rev,
                );
                self.strata_scroll_y = 0.0;
                self.history_scroll_y = 0.0;
                self.fleet_selected_row_id = self.snapshot.fleet.rows.first().map(|r| r.id.clone());
                self.refresh_fleet_gap_dots_cache();
                self.sync_live_accesskit();
                t1
            }
            DesktopMessage::ExitDemoMode => {
                self.view_menu_open = false;
                self.tray_popover_open = false;
                self.reset_hold_to_arm();
                self.link_qr_payload.clear();
                self.link_qr_data = None;
                self.link_sas_code.clear();
                self.history_export_csv = None;
                self.history_export_json = None;
                let t = self.dispatch_core(AppCommand::ExitDemoMode);
                self.hcl_editor = text_editor::Content::with_text(&self.snapshot.score.buffer);
                self.score_cursor_line = None;
                self.score_buffer_mirrors_editor =
                    !self.snapshot.score.buffer.as_bytes().contains(&b'\r');
                self.history_address_input.clear();
                self.all_known_chains.clear();
                self.fleet_selected_row_id = None;
                self.refresh_fleet_gap_dots_cache();
                self.show_onboarding = true;
                self.sync_live_accesskit();
                t
            }
            DesktopMessage::RefreshLiveSnapshot => self.dispatch_core(AppCommand::RefreshSnapshot),

            // --- Appearance & Preferences ---
            DesktopMessage::SetThemeMode(theme) => {
                self.dispatch_core(AppCommand::SetTheme { theme })
            }
            DesktopMessage::ToggleTheme => {
                let next = match self.snapshot.shell.theme {
                    ThemeMode::Dark => ThemeMode::Light,
                    ThemeMode::Light | ThemeMode::System => ThemeMode::Dark,
                };
                self.dispatch_core(AppCommand::SetTheme { theme: next })
            }
            DesktopMessage::ToggleCvd => {
                let next = match self.snapshot.shell.cvd {
                    CvdMode::Off => CvdMode::Plus,
                    CvdMode::Plus => CvdMode::Off,
                };
                self.dispatch_core(AppCommand::SetCvd { cvd: next })
            }
            DesktopMessage::ToggleContrast => {
                let next = match self.snapshot.shell.contrast {
                    ContrastMode::Standard => ContrastMode::More,
                    ContrastMode::More => ContrastMode::Standard,
                };
                self.dispatch_core(AppCommand::SetContrast { contrast: next })
            }
            DesktopMessage::TogglePrivacy => self.dispatch_core(AppCommand::TogglePrivacyMode),
            DesktopMessage::ToggleLocale => {
                let next = match self.snapshot.shell.locale {
                    Locale::EnUs => Locale::DeCh,
                    Locale::DeCh | Locale::Pseudo => Locale::EnUs,
                };
                self.dispatch_core(AppCommand::SetLocale { locale: next })
            }
            DesktopMessage::LoadDemoScenario(scenario) => {
                self.view_menu_open = false;
                self.arming_revealed = false;
                self.co_signer_copied = false;
                self.unsigned_json_copied = false;
                self.digest_confirm_input.clear();
                self.digest_input_warning = None;
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::LoadDemoScenario { scenario })
            }
            DesktopMessage::SetCommandPalette(open) => {
                self.tray_popover_open = false;
                self.view_menu_open = false;
                if open {
                    self.reset_hold_to_arm();
                }
                self.palette_selected_index = 0;
                let t1 = self.dispatch_core(AppCommand::SetCommandPalette {
                    visibility: if open {
                        PanelVisibility::Open
                    } else {
                        PanelVisibility::Closed
                    },
                });
                if open {
                    let t2 = operation::focus(Id::new(PALETTE_SEARCH_INPUT_ID));
                    return Task::batch([t1, t2]);
                }
                t1
            }
            DesktopMessage::UpdatePaletteQuery(query) => {
                self.palette_selected_index = 0;
                self.dispatch_core(AppCommand::UpdateCommandPaletteQuery { query })
            }
            DesktopMessage::PaletteMoveSelection(delta) => {
                let count = crate::shell::with_cached_palette_entries(self, |entries| {
                    filter_palette_entries(entries, &self.snapshot.shell.command_palette_query)
                        .len()
                        .min(MAX_PALETTE_RESULTS)
                });
                if count == 0 {
                    self.palette_selected_index = 0;
                    return Task::none();
                }
                let cur = self.palette_selected_index % count;
                let step = usize::from(delta.unsigned_abs()) % count;
                if delta < 0 {
                    self.palette_selected_index = (cur + count - step) % count;
                } else if delta > 0 {
                    self.palette_selected_index = (cur + step) % count;
                }
                let denom = count.saturating_sub(1).max(1);
                let rel_y = f32::from(u16::try_from(self.palette_selected_index).unwrap_or(0))
                    / f32::from(u16::try_from(denom).unwrap_or(1));
                operation::snap_to(
                    Id::new(PALETTE_SCROLL_ID),
                    operation::RelativeOffset {
                        x: None,
                        y: Some(rel_y),
                    },
                )
            }
            DesktopMessage::PaletteConfirmSelection => {
                let idx = self.palette_selected_index;
                self.update(DesktopMessage::PaletteActivateIndex(idx))
            }
            DesktopMessage::PaletteActivateIndex(idx) => {
                if self.snapshot.shell.command_palette != PanelVisibility::Open {
                    return Task::none();
                }
                let action = crate::shell::with_cached_palette_entries(self, |entries| {
                    let matches =
                        filter_palette_entries(entries, &self.snapshot.shell.command_palette_query);
                    let visible_len = matches.len().min(MAX_PALETTE_RESULTS);
                    if visible_len == 0 {
                        return None;
                    }
                    let safe_idx = idx.min(visible_len.saturating_sub(1));
                    matches.get(safe_idx).map(|entry| entry.action.clone())
                });
                if let Some(action) = action {
                    self.palette_selected_index = 0;
                    let t1 = self.dispatch_core(AppCommand::SetCommandPalette {
                        visibility: PanelVisibility::Closed,
                    });
                    let t2 = self.update(action);
                    return Task::batch([t1, t2]);
                }
                Task::none()
            }
            DesktopMessage::ToggleTrayPopover => {
                self.view_menu_open = false;
                self.reset_hold_to_arm();
                self.tray_popover_open = !self.tray_popover_open;
                self.sync_live_accesskit();
                Task::none()
            }
            DesktopMessage::RunTrayAction(action) => {
                self.tray_popover_open = false;
                match action {
                    TrayAction::OpenReviewDesk => {
                        self.update(DesktopMessage::Navigate(Route::Review))
                    }
                    TrayAction::OpenSentinel => {
                        self.update(DesktopMessage::Navigate(Route::Sentinel))
                    }
                    TrayAction::OpenSagas => self.update(DesktopMessage::Navigate(Route::Sagas)),
                    TrayAction::OpenPhoneHandoff => {
                        self.update(DesktopMessage::OpenCertificateInspect)
                    }
                    TrayAction::TogglePrivacyRedaction => {
                        self.dispatch_core(AppCommand::TogglePrivacyMode)
                    }
                }
            }
            DesktopMessage::ClockTick => {
                if self.clock_is_frozen {
                    return Task::none();
                }
                let now_ms = if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                    // Never jump from deterministic fixture epoch to host wall clock (`P1-06`)!
                    self.snapshot.shell.now_unix_ms.saturating_add(1_000)
                } else if let (Some(anchor_srv), Some(anchor_mono)) = (
                    self.snapshot.shell.clock_anchor_server_ms,
                    self.snapshot.shell.clock_anchor_monotonic_ms,
                ) {
                    let mono_now = u64::try_from(self.monotonic_boot.elapsed().as_millis())
                        .unwrap_or(u64::MAX);
                    anchor_srv.saturating_add(mono_now.saturating_sub(anchor_mono))
                } else {
                    host_unix_ms()
                };
                let t = self.dispatch_core(AppCommand::Tick {
                    now_unix_ms: now_ms,
                });
                if (self.hold_to_arm_active || self.hold_to_arm_confirm_step)
                    && !self.is_sign_gate_armed()
                {
                    self.reset_hold_to_arm();
                }
                t
            }
            DesktopMessage::SseSignal { generation, signal } => {
                if generation == self.sse_stream_generation
                    && self.snapshot.shell.operating_mode == OperatingMode::Live
                    && let SseStreamSignal::Event(ev) = signal
                {
                    return self.handle_sse_event(ev);
                }
                Task::none()
            }
            DesktopMessage::ClearBanner => self.dispatch_core(AppCommand::ClearStatusBanner),

            // --- Async Effect Completions ---
            DesktopMessage::JournalBootLoaded(res) => match res {
                Ok(intents) if !intents.is_empty() => {
                    self.dispatch_core(AppCommand::RestorePendingIntents { intents })
                }
                Ok(_) | Err(_) => Task::none(),
            },
            DesktopMessage::LiveSnapshotLoaded {
                source_generation,
                request_seq,
                result,
            } => {
                let tracked = self.in_flight_requests.remove(&request_seq).is_some();
                if self.snapshot.shell.operating_mode != OperatingMode::Live
                    || source_generation.backend != self.fleet_source_generation.backend
                    || self
                        .fleet_last_reply_seq
                        .is_some_and(|last| request_seq <= last)
                {
                    return Task::none();
                }
                // A higher sequence can still have started before an owner switch.
                // Only positions explicitly naming the current owner can cross it.
                let crossed_owner = source_generation.owner != self.fleet_source_generation.owner;
                if crossed_owner
                    && !result
                        .as_ref()
                        .is_ok_and(|reply| reply.owner.is_some() && reply.owner == self.fleet_owner)
                {
                    return Task::none();
                }
                // An older success must not undo a newer failure and mark stale data online.
                self.fleet_last_reply_seq = Some(request_seq);
                let task = match result {
                    Ok(FetchedLiveSnapshot {
                        owner,
                        saga_read,
                        mut payload,
                    }) => {
                        self.accept_fleet_owner(owner);
                        if crossed_owner {
                            payload.sagas.clear();
                        } else if let Some(read) = saga_read {
                            self.apply_saga_read(read, &mut payload.sagas);
                        } else if self.snapshot.saga.sagas.is_empty() && !self.bridge_unavailable {
                            // A partial reply must hide a confirmed empty list. All
                            // conflicts predate the last complete request start, so
                            // a later matching request can confirm it again.
                            self.bridge_unavailable = true;
                            self.pending_sagas =
                                self.last_saga_read.as_ref().map(|last| PendingSagas {
                                    records: Vec::new(),
                                    conflict_end: last.start,
                                });
                        }
                        let server_ms = payload.server_now_unix_ms;
                        let mono_ms =
                            u64::try_from(self.monotonic_boot.elapsed().as_millis()).unwrap_or(0);
                        let t1 = self.dispatch_core(AppCommand::SyncClock {
                            server_now_unix_ms: server_ms,
                            monotonic_elapsed_ms: mono_ms,
                        });
                        let t2 =
                            self.dispatch_core(AppCommand::HydrateLiveSnapshot(Box::new(payload)));
                        Task::batch([t1, t2])
                    }
                    Err(reason) => {
                        // Keep the last known portfolio offline, but retire pending requests.
                        self.saga_source_generation = self.saga_source_generation.wrapping_add(1);
                        self.dispatch_core(AppCommand::DisconnectBackend { reason })
                    }
                };
                // Only a newer refresh from the current backend and owner can
                // still compare transfers. Once the status time has passed,
                // future requests must be disjoint. Keep the ordering bounds.
                if tracked
                    && self.pending_sagas.is_some()
                    && !self
                        .in_flight_requests
                        .range(request_seq..)
                        .any(|(_, request)| {
                            request.refresh_source == Some(self.fleet_source_generation)
                        })
                    && self
                        .last_saga_read
                        .as_ref()
                        .is_some_and(|last| last.end < Instant::now())
                    && let Some(pending) = self.pending_sagas.take()
                {
                    return pending.retire(task);
                }
                task
            }
            DesktopMessage::SimulationFinished {
                request_seq,
                result,
            } => {
                self.in_flight_requests.remove(&request_seq);
                self.unsigned_json_copied = false;
                match result {
                    Ok(payload) => self.dispatch_core(AppCommand::SimulationCompleted(payload)),
                    Err(detail) => self.dispatch_core(AppCommand::SimulationFailed {
                        request_seq,
                        detail,
                    }),
                }
            }
            DesktopMessage::HistoryLoaded {
                request_seq,
                result,
            } => {
                self.in_flight_requests.remove(&request_seq);
                match result {
                    Ok(bundle) => {
                        let addr = bundle.payload.address.clone();
                        let csv = bundle.reconciliation_csv;
                        let json = bundle.reconciliation_json;
                        let t = self.dispatch_core(AppCommand::HistoryQueryCompleted(Box::new(
                            bundle.payload,
                        )));
                        if self.snapshot.history.query_status == HistoryQueryStatus::Loaded
                            && self
                                .snapshot
                                .history
                                .completed_address
                                .as_deref()
                                .is_some_and(|c| c.eq_ignore_ascii_case(&addr))
                        {
                            self.history_export_csv = Some((addr.clone(), csv));
                            self.history_export_json = Some((addr, json));
                        }
                        t
                    }
                    Err(detail) => {
                        self.history_export_csv = None;
                        self.history_export_json = None;
                        self.dispatch_core(AppCommand::HistoryQueryFailed {
                            request_seq,
                            detail,
                        })
                    }
                }
            }
            DesktopMessage::SigningIntentPersistedResult { intent_id, result } => match result {
                Ok(()) => self.dispatch_core(AppCommand::SigningIntentPersisted { intent_id }),
                Err(detail) => {
                    self.dispatch_core(AppCommand::SigningIntentPersistFailed { intent_id, detail })
                }
            },
            DesktopMessage::NonceReconciled {
                intent_id,
                observation,
            } => self.dispatch_core(AppCommand::ReconcileSigningIntent {
                intent_id,
                observation: Box::new(observation),
            }),
            DesktopMessage::PolicyPauseResult {
                policy_id,
                position_id,
                result,
            } => match result {
                Ok(paused_until_unix_ms) => self.dispatch_core(AppCommand::PolicyPauseConfirmed {
                    policy_id,
                    position_id,
                    paused_until_unix_ms,
                }),
                Err(reason) => self.dispatch_core(AppCommand::PolicyPauseFailed {
                    policy_id,
                    position_id,
                    reason,
                }),
            },
            DesktopMessage::SagaWave1ResimCompleted {
                generation,
                saga_id,
                result,
            } => match result {
                Ok(receipt)
                    if generation == self.saga_source_generation && !self.bridge_unavailable =>
                {
                    self.dispatch_core(AppCommand::SagaRecordWave1Resim {
                        saga_id,
                        receipt: Box::new(receipt),
                    })
                }
                _ => Task::none(),
            },

            // --- Review Desk & Signing (`P0-04`, `P0-05`, `P0-06`) ---
            DesktopMessage::UpdateDigestInput(val) => {
                let stripped = val.trim().trim_start_matches("0x").trim_start_matches("0X");
                let had_invalid = stripped.chars().any(|c| !c.is_ascii_hexdigit());
                let cleaned: String = stripped
                    .chars()
                    .filter(char::is_ascii_hexdigit)
                    .take(6)
                    .collect();
                self.digest_input_warning = if had_invalid {
                    Some("Enter hex characters 0–9, a–f only (6 characters).".to_owned())
                } else {
                    None
                };
                self.digest_confirm_input.clone_from(&cleaned);
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::UpdateDigestInput { input: cleaned })
            }
            DesktopMessage::HoldToArmPress => {
                if !self.is_sign_gate_armed() {
                    self.reset_hold_to_arm();
                    return Task::none();
                }
                let bound = self.current_ready_execution_key();
                if self.snapshot.shell.motion_disabled {
                    // Reduced-motion accessible single-press two-step confirmation
                    // ("Arm export" -> "Confirm handoff", zero timed hold needed!).
                    if self.hold_to_arm_confirm_step && self.hold_to_arm_bound_key == bound {
                        self.hold_to_arm_active = false;
                        self.hold_to_arm_started_at = None;
                        self.hold_to_arm_bound_key = None;
                        self.hold_to_arm_progress_bps = 10_000;
                        self.hold_to_arm_confirm_step = false;
                        self.arming_revealed = true;
                        return self.update(DesktopMessage::ConfirmSigningExport);
                    }
                    self.hold_to_arm_active = false;
                    self.hold_to_arm_started_at = None;
                    self.hold_to_arm_bound_key = bound;
                    self.hold_to_arm_progress_bps = 5_000;
                    self.hold_to_arm_confirm_step = true;
                    self.arming_revealed = true;
                    self.sync_live_accesskit();
                } else if !self.hold_to_arm_active {
                    self.hold_to_arm_active = true;
                    self.hold_to_arm_started_at = Some(Instant::now());
                    self.hold_to_arm_bound_key = bound;
                    self.hold_to_arm_progress_bps = 0;
                    self.hold_to_arm_confirm_step = false;
                }
                Task::none()
            }
            DesktopMessage::HoldToArmRelease => {
                if !(self.snapshot.shell.motion_disabled && self.hold_to_arm_confirm_step)
                    && self.hold_to_arm_active
                {
                    self.reset_hold_to_arm();
                }
                Task::none()
            }
            DesktopMessage::HoldToArmTick => self.advance_hold_to_arm_at(Instant::now()),
            DesktopMessage::CancelHoldToArm => {
                self.arming_revealed = false;
                self.reset_hold_to_arm();
                self.sync_live_accesskit();
                Task::none()
            }
            DesktopMessage::CopyUnsignedJson => {
                if !self
                    .snapshot
                    .review
                    .export_authorization
                    .can_export_unsigned_json
                {
                    return Task::none();
                }
                let Some(unsigned) = self.snapshot.review.unsigned_execution.as_ref() else {
                    return Task::none();
                };
                self.unsigned_json_copied = true;
                clipboard::write(unsigned.unsigned_payload_json.clone())
            }
            DesktopMessage::CopyCoSignerBrief => {
                let Some(brief) = self.snapshot.signing_handoff.co_signer_brief.as_ref() else {
                    return Task::none();
                };
                self.co_signer_copied = true;
                let text_payload = format!(
                    "HPM Safe Co-Signer Brief\nSummary: {}\nSafe URL: {}\nSafe Nonce: #{}\nsafeTxHash: {}\nDomain Hash: {}\nMessage Hash: {}",
                    brief.plain_summary,
                    brief.safe_url,
                    brief.fixed_nonce,
                    brief.safe_tx_hash,
                    brief.domain_hash,
                    brief.message_hash
                );
                clipboard::write(text_payload)
            }
            DesktopMessage::ReplaceMultisigAtNonce(nonce) => {
                self.co_signer_copied = false;
                self.reset_hold_to_arm();
                if let Some(intent) = self.snapshot.signing_handoff.active_intent.as_ref() {
                    let intent_id = intent.intent_id.clone();
                    return self.dispatch_core(AppCommand::ReplaceAtSameNonce {
                        intent_id,
                        reason: format!("Operator requested replacement at Safe nonce #{nonce}"),
                    });
                }
                Task::none()
            }
            DesktopMessage::RequestSimulation => {
                self.reset_hold_to_arm();
                self.unsigned_json_copied = false;
                let t1 = self.dispatch_core(AppCommand::RequestSimulation);
                if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                    let scen = self.snapshot.review.active_scenario;
                    let t2 = self.dispatch_core(AppCommand::LoadDemoScenario { scenario: scen });
                    return Task::batch([t1, t2]);
                }
                t1
            }
            DesktopMessage::OpenCertificateInspect => {
                // Strictly read-only preflight inspection (`P0-04`) — NEVER auto-dispatches `InitiateSigningHandoff`!
                self.tray_popover_open = false;
                self.view_menu_open = false;
                self.dispatch_core(AppCommand::SetSigningSheetVisibility {
                    visibility: PanelVisibility::Open,
                })
            }
            DesktopMessage::ConfirmSigningExport => {
                // Confirmed signing export (`P0-04`, `P0-05`): strictly gated on `ExportAuthorization::can_launch_wallet`
                // and derives EVERY parameter exclusively from `VerifiedUnsignedExecution`!
                if !self.snapshot.review.export_authorization.can_launch_wallet {
                    return Task::none();
                }
                let Some(unsigned) = self.snapshot.review.unsigned_execution.clone() else {
                    return Task::none();
                };
                if !unsigned.is_complete_and_valid() {
                    return Task::none();
                }
                let transport = self.snapshot.signing_handoff.preferred_transport;
                let wallet_name = match transport {
                    ExternalSignerTransport::WalletConnectV2 => "WalletConnect v2".to_owned(),
                    ExternalSignerTransport::DesktopEip6963Bridge => {
                        "Desktop Browser Wallet".to_owned()
                    }
                    ExternalSignerTransport::Erc4527AirGapQr => "Air-Gap Hardware QR".to_owned(),
                    ExternalSignerTransport::ExternalHardwareBridge => {
                        "Hardware Companion".to_owned()
                    }
                    ExternalSignerTransport::PasskeySafeCosigner => {
                        "Passkey Safe Co-Signer".to_owned()
                    }
                    ExternalSignerTransport::CrossDeviceHpmLink => {
                        "Paired Companion (HPM-LINK/1)".to_owned()
                    }
                };
                self.dispatch_core(AppCommand::InitiateSigningHandoff(Box::new(
                    InitiateHandoffParams {
                        transport,
                        wallet_name,
                        nonce: unsigned.nonce,
                        safe_tx_hash: unsigned.safe_tx_hash,
                        expected_calldata_keccak: unsigned.calldata_keccak,
                        max_fee_ceiling_wei: unsigned.max_fee_ceiling_wei,
                        gas_ceiling: unsigned.gas_ceiling,
                    },
                )))
            }
            DesktopMessage::CloseHandoffSheet => {
                if !self.snapshot.signing_handoff.can_dismiss {
                    return Task::none();
                }
                self.handoff_show_raw_payload = false;
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::SetSigningSheetVisibility {
                    visibility: PanelVisibility::Closed,
                })
            }
            DesktopMessage::ToggleHandoffRawPayload => {
                self.handoff_show_raw_payload = !self.handoff_show_raw_payload;
                Task::none()
            }
            DesktopMessage::ReconcileHandoffNonce => {
                // Honest on-chain reconciliation (`P0-06`) — NEVER fabricates WalletFeedback::Abandoned!
                if let Some(intent) = self.snapshot.signing_handoff.active_intent.as_ref() {
                    let intent_id = intent.intent_id.clone();
                    return self
                        .dispatch_core(AppCommand::RequestSigningReconciliation { intent_id });
                }
                Task::none()
            }
            DesktopMessage::CancelHandoff => {
                if !self.snapshot.signing_handoff.can_dismiss {
                    return Task::none();
                }
                if let Some(intent) = self.snapshot.signing_handoff.active_intent.clone() {
                    self.dispatch_core(AppCommand::CancelSigningHandoff {
                        intent_id: intent.intent_id,
                    })
                } else {
                    self.dispatch_core(AppCommand::SetSigningSheetVisibility {
                        visibility: PanelVisibility::Closed,
                    })
                }
            }

            // --- Rail Map ---
            DesktopMessage::SelectRailNode(node_id) => {
                if self.snapshot.rail_map.nodes.len() > A11Y_FULL_EMISSION_LIMIT
                    && let Some(pos) = self
                        .snapshot
                        .rail_map
                        .nodes
                        .iter()
                        .position(|n| n.id == node_id)
                {
                    self.rail_a11y_window_start = slide_window_to_include(
                        self.rail_a11y_window_start,
                        pos,
                        self.snapshot.rail_map.nodes.len(),
                    );
                }
                let t1 = self.dispatch_core(AppCommand::SelectRailNode {
                    node_id: Some(node_id),
                });
                let t2 = self.dispatch_core(AppCommand::SetInspector {
                    visibility: PanelVisibility::Open,
                });
                self.sync_live_accesskit();
                Task::batch([t1, t2])
            }
            DesktopMessage::ZoomRailMap(delta) => {
                self.rail_zoom = (self.rail_zoom + delta).clamp(0.4, 1.8);
                Task::none()
            }
            DesktopMessage::ResetRailZoom => {
                self.rail_zoom = 1.0;
                Task::none()
            }

            // --- Strata ---
            DesktopMessage::ToggleStrataNode(node_id) => {
                let task = self.dispatch_core(AppCommand::ToggleStrataNode { node_id });
                if self.strata_a11y_window_start > 0 {
                    let vis_len = self.strata_index().visible_indices.len();
                    let clamped = if vis_len <= A11Y_FULL_EMISSION_LIMIT {
                        0
                    } else {
                        self.strata_a11y_window_start
                            .min(vis_len.saturating_sub(DEFAULT_A11Y_WINDOW_ROWS))
                    };
                    if clamped != self.strata_a11y_window_start {
                        self.strata_a11y_window_start = clamped;
                        self.sync_live_accesskit();
                    }
                }
                task
            }
            DesktopMessage::SelectStrataNode(node_id) => {
                if self.snapshot.strata.nodes.len() > A11Y_FULL_EMISSION_LIMIT {
                    self.ensure_strata_index_fresh();
                    let visible = &self.strata_index_cache.visible_indices;
                    let nodes = &self.snapshot.strata.nodes;
                    if let Some(pos) = visible
                        .iter()
                        .position(|&idx| nodes.get(idx).is_some_and(|n| n.id == node_id))
                    {
                        self.strata_a11y_window_start = slide_window_to_include(
                            self.strata_a11y_window_start,
                            pos,
                            visible.len(),
                        );
                    }
                }
                let task = self.dispatch_core(AppCommand::SelectStrataNode {
                    node_id: Some(node_id),
                });
                self.sync_live_accesskit();
                task
            }
            DesktopMessage::StrataScrolled {
                offset_y,
                viewport_h,
            } => {
                self.strata_scroll_y = offset_y.max(0.0);
                if viewport_h > 0.0 {
                    self.strata_viewport_height = viewport_h;
                }
                if !self.show_onboarding && self.snapshot.shell.route == Route::Strata {
                    let next_window = self.current_strata_a11y_window();
                    if next_window != self.strata_a11y_window {
                        let visible_total = self.strata_index().visible_indices.len();
                        let max_start = visible_total.saturating_sub(DEFAULT_A11Y_WINDOW_ROWS);
                        let next_start = next_window.0.min(max_start);
                        self.strata_a11y_window = next_window;
                        if next_start != self.strata_a11y_window_start {
                            self.strata_a11y_window_start = next_start;
                            self.sync_live_accesskit();
                        }
                    }
                }
                Task::none()
            }
            DesktopMessage::StrataWindowStep(delta) => {
                let total = self.strata_index().visible_indices.len();
                let (_, row_stride) = strata_virtual_row_metrics(&self.desktop_theme());
                let max_y = usize_to_f32(total.saturating_sub(1)) * row_stride;
                let step_px = usize_to_f32(delta.unsigned_abs()) * row_stride;
                let next_y = if delta < 0 {
                    (self.strata_scroll_y - step_px).max(0.0)
                } else {
                    (self.strata_scroll_y + step_px).min(max_y)
                };
                self.strata_scroll_y = next_y;
                if !self.show_onboarding && self.snapshot.shell.route == Route::Strata {
                    let next_window = self.current_strata_a11y_window();
                    if next_window != self.strata_a11y_window {
                        let max_start = total.saturating_sub(DEFAULT_A11Y_WINDOW_ROWS);
                        let next_start = next_window.0.min(max_start);
                        self.strata_a11y_window = next_window;
                        if next_start != self.strata_a11y_window_start {
                            self.strata_a11y_window_start = next_start;
                            self.sync_live_accesskit();
                        }
                    }
                }
                operation::scroll_to(
                    Id::new(STRATA_SCROLL_ID),
                    operation::AbsoluteOffset {
                        x: None,
                        y: Some(next_y),
                    },
                )
            }

            // --- Fleet ---
            DesktopMessage::FleetSearchChanged(search_query) => {
                self.fleet_window_start = 0;
                let chain_filter = self.snapshot.fleet.chain_filter.clone();
                let sort_by = self.snapshot.fleet.sort_by;
                self.dispatch_core(AppCommand::UpdateFleetFilter {
                    search_query,
                    chain_filter,
                    sort_by,
                })
            }
            DesktopMessage::FleetChainFilter(chain_filter) => {
                self.fleet_window_start = 0;
                let search_query = self.snapshot.fleet.search_query.clone();
                let sort_by = self.snapshot.fleet.sort_by;
                self.dispatch_core(AppCommand::UpdateFleetFilter {
                    search_query,
                    chain_filter,
                    sort_by,
                })
            }
            DesktopMessage::FleetSort(sort_by) => {
                if self.fleet_still_water_frozen {
                    self.fleet_pending_moves = self.fleet_pending_moves.saturating_add(1);
                    self.fleet_pending_sort = Some(sort_by);
                    Task::none()
                } else {
                    self.fleet_window_start = 0;
                    let search_query = self.snapshot.fleet.search_query.clone();
                    let chain_filter = self.snapshot.fleet.chain_filter.clone();
                    self.dispatch_core(AppCommand::UpdateFleetFilter {
                        search_query,
                        chain_filter,
                        sort_by,
                    })
                }
            }
            DesktopMessage::FleetWindowStep(delta) => {
                let total = self.visible_fleet_rows().len();
                let max_start = total.saturating_sub(DEFAULT_FLEET_WINDOW_ROWS);
                let step = delta.unsigned_abs();
                if delta < 0 {
                    self.fleet_window_start =
                        self.fleet_table_window(total).start.saturating_sub(step);
                } else {
                    self.fleet_window_start =
                        self.fleet_window_start.saturating_add(step).min(max_start);
                }
                self.sync_live_accesskit();
                Task::none()
            }
            DesktopMessage::SelectFleetRow(id) => {
                // A click queued by the old backend must not select a new account's row.
                if self.fleet_awaiting_snapshot() {
                    return Task::none();
                }
                let matched_pos = self.visible_fleet_rows().iter().position(|r| r.id == id);
                if let Some(pos) = matched_pos
                    && (pos < self.fleet_window_start
                        || pos >= self.fleet_window_start + DEFAULT_FLEET_WINDOW_ROWS)
                {
                    self.fleet_window_start =
                        (pos / DEFAULT_FLEET_WINDOW_ROWS) * DEFAULT_FLEET_WINDOW_ROWS;
                }
                let effective_sel =
                    matched_pos.or_else(|| (!self.visible_fleet_rows().is_empty()).then_some(0));
                self.fleet_selected_row_id = Some(id);
                if self.cached_fleet_gap_projection().is_some() {
                    self.sync_fleet_gap_dots_selection(effective_sel);
                } else {
                    self.refresh_fleet_gap_dots_cache();
                }
                self.sync_live_accesskit();
                Task::none()
            }
            DesktopMessage::SetFleetStillWater(frozen) => self.set_fleet_still_water(frozen),
            DesktopMessage::FlushFleetPendingMoves => self.set_fleet_still_water(false),

            // --- History (`P0-02`) ---
            DesktopMessage::HistoryAddressChanged(addr) => {
                self.history_address_input = addr;
                Task::none()
            }
            DesktopMessage::SubmitHistoryQuery(window_days) => {
                let address = self.history_address_input.trim().to_owned();
                if address.is_empty() {
                    return Task::none();
                }
                if !self
                    .snapshot
                    .history
                    .completed_address
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(&address))
                {
                    self.history_export_csv = None;
                    self.history_export_json = None;
                }
                self.dispatch_core(AppCommand::QueryHistoryAddress {
                    address,
                    window_days,
                })
            }
            DesktopMessage::SelectHistoryPoint(index) => {
                self.dispatch_core(AppCommand::SelectHistoryPoint { index })
            }
            DesktopMessage::HistoryScrolled {
                offset_y,
                viewport_h,
            } => {
                self.history_scroll_y = offset_y.max(0.0);
                if viewport_h > 0.0 {
                    self.history_viewport_height = viewport_h;
                }
                Task::none()
            }
            DesktopMessage::HistoryWindowStep(delta) => {
                let total = self.snapshot.history.points.len();
                let (_, row_stride) = history_virtual_row_metrics(&self.desktop_theme());
                let max_y = usize_to_f32(total.saturating_sub(1)) * row_stride;
                let step_px = usize_to_f32(delta.unsigned_abs()) * row_stride;
                let next_y = if delta < 0 {
                    (self.history_scroll_y - step_px).max(0.0)
                } else {
                    (self.history_scroll_y + step_px).min(max_y)
                };
                self.history_scroll_y = next_y;
                operation::scroll_to(
                    Id::new(HISTORY_SCROLL_ID),
                    operation::AbsoluteOffset {
                        x: None,
                        y: Some(next_y),
                    },
                )
            }
            DesktopMessage::ExportHistoryCsv => {
                let hi = &self.snapshot.history;
                if hi.query_status != HistoryQueryStatus::Loaded || !hi.export_ready {
                    return Task::none();
                }
                let Some(completed) = hi.completed_address.as_deref() else {
                    return Task::none();
                };
                let csv = self
                    .history_export_csv
                    .as_ref()
                    .filter(|(addr, data)| addr.eq_ignore_ascii_case(completed) && !data.is_empty())
                    .map_or_else(
                        || synthesize_history_csv(completed, &hi.points),
                        |(_, data)| data.clone(),
                    );
                clipboard::write(csv)
            }
            DesktopMessage::ExportHistoryJson => {
                let hi = &self.snapshot.history;
                if hi.query_status != HistoryQueryStatus::Loaded || !hi.export_ready {
                    return Task::none();
                }
                let Some(completed) = hi.completed_address.as_deref() else {
                    return Task::none();
                };
                let json = self
                    .history_export_json
                    .as_ref()
                    .filter(|(addr, data)| addr.eq_ignore_ascii_case(completed) && !data.is_empty())
                    .map_or_else(
                        || synthesize_history_json(completed, hi),
                        |(_, data)| data.clone(),
                    );
                clipboard::write(json)
            }

            // --- Strategy Score (`P0-03`) ---
            DesktopMessage::ScoreEditorAction(action) => {
                let is_edit = action.is_edit();
                let pos_before = self.hcl_editor.cursor().position;
                self.hcl_editor.perform(action);
                let pos = self.hcl_editor.cursor().position;
                if is_edit {
                    let buffer = self.hcl_editor.text();
                    let cursor_utf16 = editor_offset(pos, &buffer, &mut self.score_cursor_line);
                    let t0 = Instant::now();
                    let t = self.dispatch_core(AppCommand::EditHclBuffer {
                        buffer,
                        cursor_utf16,
                    });
                    self.score_buffer_mirrors_editor = true;
                    self.last_intel_micros = t0.elapsed().as_micros();
                    return t;
                }
                if pos == pos_before {
                    return Task::none();
                }
                if let Some(line) = &self.score_cursor_line
                    && line.index == pos.line
                {
                    let cursor_utf16 = line.offset(pos.column);
                    return self.dispatch_core(AppCommand::MoveHclCursor { cursor_utf16 });
                }
                let cursor_utf16 = if self.score_buffer_mirrors_editor {
                    editor_offset(
                        pos,
                        &self.snapshot.score.buffer,
                        &mut self.score_cursor_line,
                    )
                } else {
                    let buffer = self.hcl_editor.text();
                    editor_offset(pos, &buffer, &mut self.score_cursor_line)
                };
                self.dispatch_core(AppCommand::MoveHclCursor { cursor_utf16 })
            }
            DesktopMessage::InsertScoreSnippet(snippet) => {
                let to_insert = if snippet.ends_with('\n') {
                    snippet
                } else {
                    format!("{snippet}\n")
                };
                self.hcl_editor
                    .perform(text_editor::Action::Edit(text_editor::Edit::Paste(
                        Arc::new(to_insert),
                    )));
                let buffer = self.hcl_editor.text();
                let cursor_utf16 = editor_offset(
                    self.hcl_editor.cursor().position,
                    &buffer,
                    &mut self.score_cursor_line,
                );
                let t0 = Instant::now();
                let t = self.dispatch_core(AppCommand::EditHclBuffer {
                    buffer,
                    cursor_utf16,
                });
                self.score_buffer_mirrors_editor = true;
                self.last_intel_micros = t0.elapsed().as_micros();
                t
            }
            DesktopMessage::FocusScoreLine(line) => {
                self.score_focus_line = Some(line);
                let zero_line = usize::try_from(line.saturating_sub(1)).unwrap_or(0);
                let clamped_line = zero_line.min(self.hcl_editor.line_count().saturating_sub(1));
                self.hcl_editor.move_to(text_editor::Cursor {
                    position: text_editor::Position {
                        line: clamped_line,
                        column: 0,
                    },
                    selection: None,
                });
                self.dispatch_core(AppCommand::FocusScoreLine { line })
            }

            // --- Sentinel Shield (`P0-07`) ---
            DesktopMessage::PrepareSentinelExit(event_id) => {
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::PrepareSentinelExit { event_id })
            }
            DesktopMessage::ToggleSentinelDetails(event_id) => {
                if !self.expanded_sentinel_details.remove(&event_id) {
                    self.expanded_sentinel_details.insert(event_id);
                }
                Task::none()
            }
            DesktopMessage::AckSentinelAlert(event_id) => {
                self.dispatch_core(AppCommand::AcknowledgeSentinelAlert { event_id })
            }
            DesktopMessage::ResolveSentinelAlert(event_id) => {
                self.dispatch_core(AppCommand::ResolveSentinelAlert {
                    event_id,
                    resolution_tx_hash: None,
                    note: "Resolved after operator on-chain verification.".to_owned(),
                })
            }
            DesktopMessage::SilenceSentinelAlert(event_id) => {
                self.dispatch_core(AppCommand::SilenceSentinelAlert {
                    event_id,
                    duration_secs: 3_600,
                })
            }
            DesktopMessage::PausePolicy {
                policy_id,
                position_id,
            } => self.dispatch_core(AppCommand::PauseAutomationPolicy {
                policy_id,
                position_id,
                pause_ttl_secs: 3_600,
            }),
            DesktopMessage::ToggleWakeOnHandledGuardian => {
                self.dispatch_core(AppCommand::ToggleWakeOnHandledGuardian)
            }

            // --- Cross-Chain Sagas (`P0-08`) ---
            DesktopMessage::SelectSaga(_)
            | DesktopMessage::ToggleSagaReorgDrill
            | DesktopMessage::SagaConfirmSource(_)
            | DesktopMessage::SagaObserveFill(_)
            | DesktopMessage::SagaSimulateReorg(_)
            | DesktopMessage::SagaFinalizeDest(_)
            | DesktopMessage::ResimulateSagaWave1(_)
            | DesktopMessage::PrepareSagaWave1Review(_)
            | DesktopMessage::SagaApproveWave1(_)
            | DesktopMessage::TransitionOpStackPhase { .. }
                if self.snapshot.saga.sagas.is_empty() =>
            {
                Task::none()
            }
            DesktopMessage::SelectSaga(saga_id) => {
                self.dispatch_core(AppCommand::SelectSaga { saga_id })
            }
            DesktopMessage::ToggleSagaReorgDrill => {
                self.saga_show_reorg_drill = !self.saga_show_reorg_drill;
                Task::none()
            }
            DesktopMessage::SagaConfirmSource(saga_id) => {
                self.dispatch_core(AppCommand::SagaConfirmSource {
                    saga_id,
                    src_confirmed_block: 21_402_882,
                })
            }
            DesktopMessage::SagaObserveFill(saga_id) => {
                let delivered = self
                    .snapshot
                    .saga
                    .sagas
                    .iter()
                    .find(|s| s.saga_id == saga_id)
                    .map_or(49_985_000_000_u128, |s| {
                        s.actual_delivered_amount_raw
                            .unwrap_or(s.expected_amount_raw)
                    });
                self.dispatch_core(AppCommand::SagaObserveDestUnfinalized {
                    saga_id,
                    dst_block_number: 54_218_408,
                    dst_block_hash:
                        "0x7b9e000000000000000000000000000000000000000000000000000000009a21"
                            .to_owned(),
                    actual_delivered_amount_raw: delivered,
                    confirmations: 3,
                })
            }
            DesktopMessage::SagaSimulateReorg(saga_id) => {
                self.dispatch_core(AppCommand::SagaRollbackDestReorg {
                    saga_id,
                    reason: "Destination reorg detected — awaiting canonical fill.".to_owned(),
                })
            }
            DesktopMessage::SagaFinalizeDest(saga_id) => {
                // Strictly use the saga's actual observed `dst_block_hash`, `actual_delivered_amount_raw`,
                // and `target_confirmations` (fixes P0-08 hardcoded `0x8c1f...` hash mismatch!).
                let Some(saga) = self
                    .snapshot
                    .saga
                    .sagas
                    .iter()
                    .find(|s| s.saga_id == saga_id)
                else {
                    return Task::none();
                };
                let Some(dst_block_hash) = saga.dst_block_hash.clone() else {
                    return Task::none();
                };
                let delivered = saga
                    .actual_delivered_amount_raw
                    .unwrap_or(saga.expected_amount_raw);
                let confirmations = saga.target_confirmations.max(saga.current_confirmations);
                self.dispatch_core(AppCommand::SagaSettleReserved {
                    saga_id,
                    dst_block_hash,
                    actual_delivered_amount_raw: delivered,
                    confirmations,
                })
            }
            DesktopMessage::ResimulateSagaWave1(saga_id) => {
                let t = self.dispatch_core(AppCommand::ResimulateSagaWave1 {
                    saga_id: saga_id.clone(),
                });
                if self.snapshot.shell.operating_mode == OperatingMode::DemoLocked {
                    let t2 = self.dispatch_core(AppCommand::AdvanceSagaDemo { saga_id });
                    return Task::batch([t, t2]);
                }
                t
            }
            DesktopMessage::PrepareSagaWave1Review(saga_id) => {
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::PrepareSagaWave1Review { saga_id })
            }
            DesktopMessage::SagaApproveWave1(saga_id) => {
                let digest = self
                    .snapshot
                    .saga
                    .sagas
                    .iter()
                    .find(|s| s.saga_id == saga_id)
                    .and_then(|s| s.wave1_resim.as_ref().map(|r| r.approval_digest.clone()))
                    .unwrap_or_default();
                self.dispatch_core(AppCommand::SagaApproveWave1 {
                    saga_id,
                    approval_digest: digest,
                })
            }
            DesktopMessage::TransitionOpStackPhase {
                saga_id,
                next_phase,
                tx_hash,
                evidence_block,
            } => self.dispatch_core(AppCommand::TransitionOpStackPhase {
                saga_id,
                next_phase,
                tx_hash,
                evidence_block,
            }),
        }
    }

    fn restart_sse_stream(&mut self, cursor: Option<String>) {
        // The retiring reader can write its cursor before its stop signal arrives.
        // Give the next subscription a separate cell, even for a same-URL reconnect.
        self.sse_last_event_id = Arc::new(Mutex::new(cursor.clone()));
        self.snapshot.shell.last_event_id = cursor;
        self.sse_stream_generation = self.sse_stream_generation.wrapping_add(1);
    }

    fn handle_sse_event(&mut self, ev: SseParsedEvent) -> Task<DesktopMessage> {
        if let Some(id) = ev.id {
            *self.sse_last_event_id.lock() = Some(id.clone());
            self.snapshot.shell.last_event_id = Some(id);
        }
        match ev.event.as_str() {
            "stream.resync_required" => {
                self.dispatch_core(AppCommand::SseStreamResyncRequired { reason: ev.data })
            }
            "heartbeat" => {
                let ts = serde_json::from_str::<serde_json::Value>(&ev.data)
                    .ok()
                    .and_then(|v| v.get("unix_ms").and_then(serde_json::Value::as_u64))
                    .unwrap_or_else(host_unix_ms);
                self.dispatch_core(AppCommand::RecordHeartbeat {
                    observed_at_unix_ms: ts,
                })
            }
            "block.head" => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev.data) {
                    let chain_id = v
                        .get("chain_id")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(self.snapshot.shell.block_pin.chain_id);
                    let block_number = v
                        .get("block_number")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    let block_hash = v
                        .get("block_hash")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let lag_ms = v
                        .get("lag_ms")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    if block_number > 0 {
                        return self.dispatch_core(AppCommand::BlockHeadObserved {
                            chain_id,
                            block_number,
                            block_hash,
                            observed_at_unix_ms: host_unix_ms(),
                            lag_ms,
                        });
                    }
                }
                Task::none()
            }
            "portfolio.updated"
            | "positions.updated"
            | "saga.updated"
            | "bridge.arrival_poll"
            | "boundary.resim_ready" => self.dispatch_core(AppCommand::RefreshSnapshot),
            _ => Task::none(),
        }
    }

    /// Return the cached `O(N)` Strata visibility & parent index, transparently recomputing if
    /// `snapshot.strata.nodes` was modified outside [`Self::dispatch_core`].
    #[must_use]
    pub fn strata_index(&self) -> Cow<'_, StrataIndexCache> {
        let nodes = &self.snapshot.strata.nodes;
        let rev = self.snapshot.slice_revs.strata_rev;
        let first_id = nodes.first().map_or("", |n| n.id.as_str());
        let last_id = nodes.last().map_or("", |n| n.id.as_str());
        if self.strata_index_cache.strata_rev == rev
            && self.strata_index_cache.node_count == nodes.len()
            && self.strata_index_cache.first_id == first_id
            && self.strata_index_cache.last_id == last_id
        {
            Cow::Borrowed(&self.strata_index_cache)
        } else {
            Cow::Owned(build_strata_index(nodes, rev))
        }
    }

    /// Refresh `strata_index_cache` in-place when stale (e.g. direct test snapshot mutation).
    fn ensure_strata_index_fresh(&mut self) {
        let nodes = &self.snapshot.strata.nodes;
        let rev = self.snapshot.slice_revs.strata_rev;
        let first_id = nodes.first().map_or("", |n| n.id.as_str());
        let last_id = nodes.last().map_or("", |n| n.id.as_str());
        if self.strata_index_cache.strata_rev != rev
            || self.strata_index_cache.node_count != nodes.len()
            || self.strata_index_cache.first_id != first_id
            || self.strata_index_cache.last_id != last_id
        {
            self.strata_index_cache = build_strata_index(nodes, rev);
        }
    }

    fn reset_fleet_source(&mut self, fleet_replaced: bool) {
        self.fleet_source_generation.backend = self.fleet_source_generation.backend.wrapping_add(1);
        self.fleet_last_reply_seq = None;
        self.last_saga_read = None;
        self.fleet_owner = None;
        // Even an empty live slice can have a previously selected row held by a freeze.
        self.reset_fleet_view(if fleet_replaced {
            FleetRowSource::Live
        } else {
            FleetRowSource::AwaitingSnapshot
        });
    }

    fn accept_fleet_owner(&mut self, owner: Option<[u8; 20]>) {
        // A single backend can serve a different portfolio without reconnecting.
        // Missing or masked addresses cannot establish continuity for frozen rows.
        let owner_changed = self.fleet_owner != owner
            && (self.fleet_owner.is_some()
                || self.snapshot.fleet.total_count != 0
                || !self.snapshot.saga.sagas.is_empty());
        // Filtering or a privacy change can leave a freeze following an empty
        // view. Preserve a first empty freeze only if there is no prior Fleet state.
        let unverified_freeze = self.fleet_owner.is_none()
            && self.fleet_still_water_frozen
            && (self.snapshot.fleet.total_count != 0
                || !self.visible_fleet_rows().is_empty()
                || self.fleet_selected_row_id.is_some()
                || !self.all_known_chains.is_empty());
        if owner_changed || unverified_freeze {
            // Resume through the existing hydration path even when the rows compare
            // equal. Keep newer requests on this connection eligible to complete.
            self.reset_fleet_view(FleetRowSource::AwaitingSnapshot);
        }
        if self.fleet_owner != owner || owner.is_none() {
            self.fleet_source_generation.owner = self.fleet_source_generation.owner.wrapping_add(1);
            self.reset_saga_source(false);
        }
        self.fleet_owner = owner;
    }

    fn reset_fleet_view(&mut self, source: FleetRowSource) {
        self.fleet_still_water_frozen = false;
        self.fleet_pending_moves = 0;
        self.fleet_pending_sort = None;
        self.fleet_selected_row_id = None;
        self.fleet_window_start = 0;
        self.all_known_chains.clear();
        self.fleet_row_source = source;
    }

    fn apply_saga_read(
        &mut self,
        read: std::ops::Range<Instant>,
        sagas: &mut Vec<hpm_app_core::BridgeSagaRecord>,
    ) {
        if let Some(last) = &mut self.last_saga_read {
            // Request sequence orders positions, but its transfer read can be older.
            if read.end < last.start {
                sagas.clear();
                return;
            }
            if read.start <= last.end {
                let previous_end = last.end;
                last.start = last.start.max(read.start);
                last.end = last.end.max(read.end);
                if let Some(pending) = &mut self.pending_sagas {
                    if same_sagas(&mut pending.records, sagas) {
                        // A run of matching reads can overlap indefinitely. Once
                        // every conflicting read is strictly older, all possible
                        // latest observations agree. Publish only the new reply.
                        if read.start > pending.conflict_end {
                            self.pending_sagas = None;
                            self.bridge_unavailable = false;
                        } else {
                            sagas.clear();
                        }
                        return;
                    }
                } else if !self.bridge_unavailable && same_sagas(sagas, &self.snapshot.saga.sagas) {
                    sagas.clear();
                    return;
                }
                // Only the list with the latest status can help a later overlap.
                // A nested disagreement extends its conflict window. A tie rules
                // out both lists until a read with a later status arrives.
                let previous = self.pending_sagas.take();
                self.reset_saga_source(false);
                if read.end > previous_end {
                    self.pending_sagas = Some(PendingSagas {
                        records: std::mem::take(sagas),
                        conflict_end: previous_end,
                    });
                } else {
                    sagas.clear();
                    if read.end < previous_end
                        && let Some(mut pending) = previous
                    {
                        pending.conflict_end = pending.conflict_end.max(read.end);
                        self.pending_sagas = Some(pending);
                    }
                }
                return;
            }
        }
        self.pending_sagas = None;
        self.last_saga_read = Some(read);
        if sagas.is_empty() {
            if !self.snapshot.saga.sagas.is_empty() {
                self.reset_saga_source(false);
            }
            self.bridge_unavailable = false;
        }
    }

    fn reset_saga_source(&mut self, replaced: bool) {
        self.pending_sagas = None;
        self.saga_source_generation = self.saga_source_generation.wrapping_add(1);
        self.saga_show_reorg_drill = false;
        // A backend switch also invalidates a previously confirmed empty list.
        self.bridge_unavailable = !replaced;
        if !replaced && !self.snapshot.saga.sagas.is_empty() {
            // Reset the source of the tray, inspector, Watch projection and
            // AccessKit together, before any new snapshot can retain old records.
            let mut core = self.core.lock();
            let mut out = core.discard_portfolio_sagas();
            self.last_dirty.mark(out.dirty.mask);
            // Only the two bridge totals can change in Fleet. Keep its rows and warm map.
            if out.dirty.contains(DirtySlices::FLEET) {
                let fleet = &core.snapshot().fleet;
                self.snapshot
                    .fleet
                    .in_transit_usdc_display
                    .clone_from(&fleet.in_transit_usdc_display);
                self.snapshot
                    .fleet
                    .awaiting_wave1_usdc_display
                    .clone_from(&fleet.awaiting_wave1_usdc_display);
                if self.fleet_gap_cached_rev == self.snapshot.slice_revs.fleet_rev {
                    self.fleet_gap_cached_rev = core.snapshot().slice_revs.fleet_rev;
                }
                out.dirty.mask &= !DirtySlices::FLEET;
            }
            sync_dirty_slices_with_hint(
                &mut self.snapshot,
                core.snapshot(),
                &out,
                SyncHint::Full,
                &mut self.sentinel_sync_cache,
            );
            drop(core);
            if out.dirty.contains(DirtySlices::REVIEW) {
                self.reset_hold_to_arm();
                self.digest_confirm_input.clear();
                self.arming_revealed = false;
                self.unsigned_json_copied = false;
            }
        }
    }

    /// A backend switch can precede the first snapshot from the new source.
    pub const fn fleet_awaiting_snapshot(&self) -> bool {
        matches!(self.fleet_row_source, FleetRowSource::AwaitingSnapshot)
    }

    /// Bridge amounts for the current Fleet header.
    #[must_use]
    pub fn fleet_transit_displays(&self) -> [&str; 2] {
        if self.bridge_unavailable {
            return ["—"; 2];
        }
        let fleet = &self.snapshot.fleet;
        [
            fleet.in_transit_usdc_display.as_str(),
            fleet.awaiting_wave1_usdc_display.as_str(),
        ]
        .map(|value| if value.is_empty() { "0.00 USDC" } else { value })
    }

    const fn snapshot_row_source(&self) -> FleetRowSource {
        if self.fleet_still_water_frozen && !self.snapshot.fleet.rows.is_empty() {
            FleetRowSource::FrozenInSnapshot
        } else {
            FleetRowSource::Live
        }
    }

    /// The table can end on a partial page after selection or a shorter live snapshot.
    /// Rendering, page navigation and AccessKit must agree on the first displayed row.
    pub(crate) fn fleet_table_window(&self, len: usize) -> std::ops::Range<usize> {
        let last_page =
            len.saturating_sub(1) / DEFAULT_FLEET_WINDOW_ROWS * DEFAULT_FLEET_WINDOW_ROWS;
        let start = self.fleet_window_start.min(last_page);
        start..start.saturating_add(DEFAULT_FLEET_WINDOW_ROWS).min(len)
    }

    fn set_fleet_still_water(&mut self, frozen: bool) -> Task<DesktopMessage> {
        if self.fleet_awaiting_snapshot() {
            return Task::none();
        }
        // Both thaw and a repeated freeze switch back to the latest snapshot.
        let rows_changed = matches!(self.fleet_row_source, FleetRowSource::Retained { .. });
        let sync_fleet = rows_changed
            && self.snapshot.shell.route == Route::Fleet
            && (frozen || self.fleet_pending_sort.is_none());
        if sync_fleet {
            // The summary already follows the live snapshot. Only the row count and
            // the clamped table window come from the retained rows. Still Water
            // itself has no node. Keep all other sync checks, including focus.
            let live = &self.snapshot.fleet.rows;
            let retained = self.visible_fleet_rows();
            let window = self.fleet_table_window(live.len());
            if retained.len() != live.len() || retained.get(window.clone()) != live.get(window) {
                self.last_a11y_sync_key = None;
            } else if let Some(key) = &mut self.last_a11y_sync_key {
                key.fleet_still_water_frozen = frozen;
            }
        }
        self.fleet_still_water_frozen = frozen;
        self.fleet_row_source = self.snapshot_row_source();
        if !frozen {
            self.fleet_pending_moves = 0;
            if let Some(sort_by) = self.fleet_pending_sort.take() {
                self.fleet_window_start = 0;
                return self.dispatch_core(AppCommand::UpdateFleetFilter {
                    search_query: self.snapshot.fleet.search_query.clone(),
                    chain_filter: self.snapshot.fleet.chain_filter.clone(),
                    sort_by,
                });
            }
        }
        if rows_changed || self.cached_fleet_gap_projection().is_none() {
            self.refresh_fleet_gap_dots_cache();
        }
        if sync_fleet {
            self.sync_live_accesskit();
        }
        Task::none()
    }

    /// Latest rows for live controls. Hide the old source during a backend switch.
    #[must_use]
    pub fn live_fleet_rows(&self) -> &[FleetRowView] {
        if self.fleet_awaiting_snapshot() {
            &[]
        } else {
            &self.snapshot.fleet.rows
        }
    }

    /// Borrow the active Fleet rows to render (stable frozen snapshot when Still Water is active).
    #[must_use]
    pub fn visible_fleet_rows(&self) -> &[FleetRowView] {
        match &self.fleet_row_source {
            FleetRowSource::Retained { rows, .. } => rows,
            _ => self.live_fleet_rows(),
        }
    }

    fn step_strata_a11y_window(&mut self, delta: isize) {
        if self.snapshot.strata.nodes.len() <= A11Y_FULL_EMISSION_LIMIT {
            if self.strata_a11y_window_start != 0 {
                self.strata_a11y_window_start = 0;
                self.sync_live_accesskit();
            }
            return;
        }
        let total = self.strata_index().visible_indices.len();
        let next = if total <= A11Y_FULL_EMISSION_LIMIT {
            0
        } else {
            step_window_start(
                self.strata_a11y_window_start,
                delta,
                total,
                DEFAULT_A11Y_WINDOW_ROWS,
            )
        };
        if next != self.strata_a11y_window_start {
            self.strata_a11y_window_start = next;
            self.sync_live_accesskit();
        }
    }

    fn step_rail_a11y_window(&mut self, delta: isize) {
        let total = self.snapshot.rail_map.nodes.len();
        let next = if total <= A11Y_FULL_EMISSION_LIMIT {
            0
        } else {
            step_window_start(
                self.rail_a11y_window_start,
                delta,
                total,
                DEFAULT_A11Y_WINDOW_ROWS,
            )
        };
        if next != self.rail_a11y_window_start {
            self.rail_a11y_window_start = next;
            self.sync_live_accesskit();
        }
    }

    fn handle_route_step_selection(&mut self, delta: i8) -> Task<DesktopMessage> {
        if self.has_modal_overlay_open() || self.show_onboarding {
            return Task::none();
        }
        match self.snapshot.shell.route {
            Route::Fleet => {
                let rows = self.visible_fleet_rows();
                if rows.is_empty() {
                    return Task::none();
                }
                let cur = self
                    .fleet_selected_row_id
                    .as_deref()
                    .and_then(|id| rows.iter().position(|r| r.id == id))
                    .unwrap_or(0);
                let next = step_index(cur, rows.len(), delta);
                if let Some(id) = rows.get(next).map(|r| r.id.clone()) {
                    return self.update(DesktopMessage::SelectFleetRow(id));
                }
                Task::none()
            }
            Route::Strata => {
                self.ensure_strata_index_fresh();
                let visible = &self.strata_index_cache.visible_indices;
                let nodes = &self.snapshot.strata.nodes;
                if visible.is_empty() {
                    return Task::none();
                }
                let cur = self
                    .snapshot
                    .strata
                    .selected_node_id
                    .as_deref()
                    .and_then(|id| {
                        visible
                            .iter()
                            .position(|&idx| nodes.get(idx).is_some_and(|n| n.id == id))
                    })
                    .unwrap_or(0);
                let next = step_index(cur, visible.len(), delta);
                if let Some(id) = visible
                    .get(next)
                    .and_then(|&idx| nodes.get(idx))
                    .map(|n| n.id.clone())
                {
                    return self.update(DesktopMessage::SelectStrataNode(id));
                }
                Task::none()
            }
            Route::RailMap => {
                let nodes = &self.snapshot.rail_map.nodes;
                if nodes.is_empty() {
                    return Task::none();
                }
                let cur = self
                    .snapshot
                    .rail_map
                    .selected_node_id
                    .as_deref()
                    .and_then(|id| nodes.iter().position(|n| n.id == id))
                    .unwrap_or(0);
                let next = step_index(cur, nodes.len(), delta);
                if let Some(id) = nodes.get(next).map(|n| n.id.clone()) {
                    return self.update(DesktopMessage::SelectRailNode(id));
                }
                Task::none()
            }
            Route::History => {
                let len = self.snapshot.history.points.len();
                if len == 0 {
                    return Task::none();
                }
                let cur = self.snapshot.history.selected_point_index.unwrap_or(0);
                let next = step_index(cur, len, delta);
                self.update(DesktopMessage::SelectHistoryPoint(Some(next)))
            }
            Route::Sagas => {
                let sagas = &self.snapshot.saga.sagas;
                if sagas.is_empty() {
                    return Task::none();
                }
                let cur = self
                    .snapshot
                    .saga
                    .selected_saga_id
                    .as_deref()
                    .and_then(|id| sagas.iter().position(|s| s.saga_id == id))
                    .unwrap_or(0);
                let next = step_index(cur, sagas.len(), delta);
                if let Some(id) = sagas.get(next).map(|s| s.saga_id.clone()) {
                    return self.update(DesktopMessage::SelectSaga(Some(id)));
                }
                Task::none()
            }
            _ => Task::none(),
        }
    }

    fn handle_route_activate_selection(&mut self) -> Task<DesktopMessage> {
        if self.has_modal_overlay_open() || self.show_onboarding {
            return Task::none();
        }
        match self.snapshot.shell.route {
            Route::Strata => {
                if let Some(id) = self.snapshot.strata.selected_node_id.clone() {
                    return self.update(DesktopMessage::ToggleStrataNode(id));
                }
                Task::none()
            }
            Route::Fleet | Route::Sagas | Route::History => {
                self.dispatch_core(AppCommand::SetInspector {
                    visibility: PanelVisibility::Open,
                })
            }
            _ => Task::none(),
        }
    }

    /// Build both the `hpm-native-harness` [`A11yTree`] and the native [`accesskit::TreeUpdate`]
    /// for the current desktop viewport (`width x height`), emitting canonical
    /// `hpm.<surface>.<element>` IDs (`SPEC-16 §7.2`), `>= 24px` touch targets, single focus,
    /// collapsed-subtree parity, and verified WCAG 2.2 `#RRGGBB` contrast pairs.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "authoritative 8-route + onboarding + modal accessibility tree projector matching rendered UI 1:1"
    )]
    pub fn build_a11y_snapshot(
        &self,
        snapshot_id: &str,
        width: f64,
        height: f64,
    ) -> (A11yTree, TreeUpdate) {
        let theme = self.desktop_theme();
        let p = &theme.palette;
        let sh = &self.snapshot.shell;
        let sidebar_w = if self.sidebar_open { 214.0 } else { 0.0 };
        let inspector_w = if sh.inspector == PanelVisibility::Open && width >= 1_180.0 {
            296.0
        } else {
            0.0
        };
        let main_w = (width - sidebar_w - inspector_w).max(320.0);
        let header_h = 58.0;

        let mut b = A11yTreeBuilder::new(
            snapshot_id,
            current_platform_label(),
            format!("Glacier Ledger — {}", sh.route.title()),
            width,
            height,
        );
        let root = b.root();

        // Unified dark top navigation landmark (`hpm.shell.nav-sidebar`)
        let nav = b.push(
            root,
            A11yNodeSpec {
                identifier: "hpm.shell.nav-sidebar".to_owned(),
                role: "navigation",
                label: "Primary Navigation".to_owned(),
                value: Some(sh.route.title().to_owned()),
                description: None,
                bounds: A11yRect::new(0.0, 0.0, width, header_h),
                enabled: true,
                focused: false,
                interactive: false,
                contrast: Some(ContrastSample {
                    foreground_hex: p.on_glacier_field.hex.to_owned(),
                    background_hex: p.glacier_field.hex.to_owned(),
                    is_large_or_non_text: false,
                }),
                live: LiveRegion::Off,
            },
        );
        let destinations = [
            (Route::Review, "Review"),
            (Route::Fleet, "Positions"),
            (Route::Score, "Score"),
            (Route::Sentinel, "Protection"),
        ];
        for (i, (r, label)) in destinations.iter().enumerate() {
            let x = (width * 0.5 - 190.0) + f64::from(u16::try_from(i).unwrap_or(0)) * 96.0;
            let active = !self.show_onboarding
                && matches!(
                    (*r, sh.route),
                    (Route::Review, Route::Review)
                        | (Route::Fleet, Route::Fleet | Route::Strata | Route::History)
                        | (Route::Score, Route::Score | Route::RailMap)
                        | (Route::Sentinel, Route::Sentinel | Route::Sagas)
                );
            b.push(
                nav,
                A11yNodeSpec {
                    identifier: format!("hpm.shell.nav-{}", r.a11y_surface()),
                    role: "button",
                    label: format!("Navigate to {label}"),
                    value: if active {
                        Some("current".to_owned())
                    } else {
                        None
                    },
                    description: None,
                    bounds: A11yRect::new(x.max(260.0), 12.0, 84.0, 34.0),
                    enabled: true,
                    focused: active,
                    interactive: true,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.on_glacier_field.hex.to_owned(),
                        background_hex: p.glacier_field.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Off,
                },
            );
        }

        if !self.show_onboarding {
            let pin_text = format!(
                "{}s ago · {} {}",
                sh.block_pin.age_secs, sh.block_pin.chain_label, sh.block_pin.block_display
            );
            b.push(
                root,
                A11yNodeSpec {
                    identifier: "hpm.shell.snapshot-pin".to_owned(),
                    role: "status",
                    label: "Pinned Block Freshness".to_owned(),
                    value: Some(pin_text),
                    description: None,
                    bounds: A11yRect::new(142.0, 12.0, 220.0, 34.0),
                    enabled: true,
                    focused: false,
                    interactive: false,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.on_glacier_field.hex.to_owned(),
                        background_hex: p.glacier_field.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Polite,
                },
            );
        }
        b.push(
            root,
            A11yNodeSpec {
                identifier: "hpm.shell.command-palette-trigger".to_owned(),
                role: "button",
                label: "Open Command Palette (Ctrl+K)".to_owned(),
                value: None,
                description: None,
                bounds: A11yRect::new(width - 246.0, 12.0, 74.0, 34.0),
                enabled: true,
                focused: false,
                interactive: true,
                contrast: Some(ContrastSample {
                    foreground_hex: p.on_glacier_field.hex.to_owned(),
                    background_hex: p.glacier_field.hex.to_owned(),
                    is_large_or_non_text: false,
                }),
                live: LiveRegion::Off,
            },
        );
        b.push(
            root,
            A11yNodeSpec {
                identifier: "hpm.shell.view-menu-trigger".to_owned(),
                role: "button",
                label: "Open View and Preferences Menu".to_owned(),
                value: Some(
                    if self.view_menu_open {
                        "open"
                    } else {
                        "closed"
                    }
                    .to_owned(),
                ),
                description: None,
                bounds: A11yRect::new(width - 160.0, 12.0, 68.0, 34.0),
                enabled: true,
                focused: false,
                interactive: true,
                contrast: Some(ContrastSample {
                    foreground_hex: p.on_glacier_field.hex.to_owned(),
                    background_hex: p.glacier_field.hex.to_owned(),
                    is_large_or_non_text: false,
                }),
                live: LiveRegion::Off,
            },
        );
        b.push(
            root,
            A11yNodeSpec {
                identifier: "hpm.shell.inspector-toggle".to_owned(),
                role: "button",
                label: "Toggle Inspector Pane".to_owned(),
                value: Some(
                    if sh.inspector == PanelVisibility::Open {
                        "open"
                    } else {
                        "closed"
                    }
                    .to_owned(),
                ),
                description: None,
                bounds: A11yRect::new(width - 80.0, 12.0, 36.0, 34.0),
                enabled: true,
                focused: false,
                interactive: true,
                contrast: Some(ContrastSample {
                    foreground_hex: p.on_glacier_field.hex.to_owned(),
                    background_hex: p.glacier_field.hex.to_owned(),
                    is_large_or_non_text: true,
                }),
                live: LiveRegion::Off,
            },
        );

        let main_x = sidebar_w + 24.0;
        let main_y = header_h + 20.0;
        let content_w = (main_w - 48.0).max(280.0);

        // Onboarding A11y parity (`P1-16`): emit onboarding controls ONLY when onboarding is active!
        if self.show_onboarding {
            let ob = b.push(
                root,
                A11yNodeSpec {
                    identifier: "hpm.shell.onboarding-stage".to_owned(),
                    role: "region",
                    label: "First-Run Onboarding".to_owned(),
                    value: Some(format!("{:?}", sh.onboarding_stage)),
                    description: Some("Zero private keys. Local RPC-only verification.".to_owned()),
                    bounds: A11yRect::new(main_x, main_y, content_w, 420.0),
                    enabled: true,
                    focused: false,
                    interactive: false,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.ink.hex.to_owned(),
                        background_hex: p.canvas.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Polite,
                },
            );
            b.push(
                ob,
                A11yNodeSpec {
                    identifier: "hpm.shell.onboarding-demo".to_owned(),
                    role: "button",
                    label: "Explore Demo Portfolio".to_owned(),
                    value: None,
                    description: Some(
                        "Read-only offline fixture dataset; signing stays locked.".to_owned(),
                    ),
                    bounds: A11yRect::new(main_x + 16.0, main_y + 120.0, 220.0, 38.0),
                    enabled: true,
                    focused: true,
                    interactive: true,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.on_action.hex.to_owned(),
                        background_hex: p.action.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Off,
                },
            );
            b.push(
                ob,
                A11yNodeSpec {
                    identifier: "hpm.shell.onboarding-watch-input".to_owned(),
                    role: "text_input",
                    label: "Watch-only public EVM address".to_owned(),
                    value: Some(self.onboarding_watch_address.clone()),
                    description: Some(
                        "Inspect any public 0x address read-only via local RPC.".to_owned(),
                    ),
                    bounds: A11yRect::new(main_x + 16.0, main_y + 180.0, 360.0, 36.0),
                    enabled: true,
                    focused: false,
                    interactive: true,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.ink.hex.to_owned(),
                        background_hex: p.raised.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Off,
                },
            );
            b.push(
                ob,
                A11yNodeSpec {
                    identifier: "hpm.shell.onboarding-connect".to_owned(),
                    role: "button",
                    label: "Connect Live Local Node".to_owned(),
                    value: Some(self.onboarding_api_url.clone()),
                    description: Some(
                        "Connect to self-hosted hpm serve over loopback/LAN.".to_owned(),
                    ),
                    bounds: A11yRect::new(main_x + 16.0, main_y + 236.0, 240.0, 38.0),
                    enabled: true,
                    focused: false,
                    interactive: true,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.on_action.hex.to_owned(),
                        background_hex: p.action.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Off,
                },
            );
        } else {
            self.emit_route_a11y_nodes(&mut b, root, main_x, main_y, content_w, &theme);
        }

        // Open overlays: Command Palette, Signing Handoff Sheet, Tray Popover
        if sh.command_palette == PanelVisibility::Open {
            let dlg = b.push(
                root,
                A11yNodeSpec {
                    identifier: "hpm.shell.command-palette".to_owned(),
                    role: "dialog",
                    label: "Command Palette".to_owned(),
                    value: Some(sh.command_palette_query.clone()),
                    description: Some(
                        "Read-only jump menu; never executes blind signing.".to_owned(),
                    ),
                    bounds: A11yRect::new((width - 560.0).max(20.0) * 0.5, 56.0, 560.0, 466.0),
                    enabled: true,
                    focused: false,
                    interactive: false,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.ink.hex.to_owned(),
                        background_hex: p.raised.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Off,
                },
            );
            b.push(
                dlg,
                A11yNodeSpec {
                    identifier: "hpm.shell.palette-search".to_owned(),
                    role: "text_input",
                    label: "Command Palette Search".to_owned(),
                    value: Some(sh.command_palette_query.clone()),
                    description: None,
                    bounds: A11yRect::new((width - 528.0).max(32.0) * 0.5, 72.0, 460.0, 38.0),
                    enabled: true,
                    focused: true,
                    interactive: true,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.ink.hex.to_owned(),
                        background_hex: p.raised.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Off,
                },
            );
            crate::shell::with_cached_palette_entries(self, |entries| {
                for (idx, entry) in filter_palette_entries(entries, &sh.command_palette_query)
                    .into_iter()
                    .take(MAX_PALETTE_RESULTS)
                    .enumerate()
                {
                    let slug = sanitize_id_segment(&entry.id);
                    b.push(
                        dlg,
                        A11yNodeSpec {
                            identifier: format!("hpm.shell.palette-item.{slug}"),
                            role: "button",
                            label: entry.title.clone(),
                            value: Some(entry.subtitle.clone()),
                            description: entry.shortcut.clone(),
                            bounds: A11yRect::new(
                                (width - 528.0).max(32.0) * 0.5,
                                120.0 + f64::from(u16::try_from(idx).unwrap_or(0)) * 56.0,
                                520.0,
                                52.0,
                            ),
                            enabled: true,
                            focused: false,
                            interactive: true,
                            contrast: None,
                            live: LiveRegion::Off,
                        },
                    );
                }
            });
        }

        if self.snapshot.signing_handoff.sheet_visibility == PanelVisibility::Open {
            let hp = self.handoff_sheet_props();
            let card_w = (width - 40.0).clamp(320.0, 790.0);
            let card_h = (height - 40.0).clamp(320.0, 560.0);
            let card_x = (width - card_w) * 0.5;
            let card_y = (height - card_h) * 0.5;
            let sheet = b.push(
                root,
                A11yNodeSpec {
                    identifier: "hpm.signing.handoff-sheet".to_owned(),
                    role: "dialog",
                    label: "HPM-LINK/1 External Signing Handoff".to_owned(),
                    value: Some(hp.sas_code.clone()),
                    description: Some(
                        "Zero-custody unsigned payload handoff (INV-CLI-06).".to_owned(),
                    ),
                    bounds: A11yRect::new(card_x, card_y, card_w, card_h),
                    enabled: true,
                    focused: true,
                    interactive: false,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.ink.hex.to_owned(),
                        background_hex: p.surface.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Polite,
                },
            );
            b.push(
                sheet,
                A11yNodeSpec {
                    identifier: "hpm.signing.digest-fingerprint".to_owned(),
                    role: "static_text",
                    label: "Approval Digest Anti-Phishing Fingerprint".to_owned(),
                    value: Some(hp.approval_digest_hex6.clone()),
                    description: Some(format!("Plan {}", hp.plan_id_display)),
                    bounds: A11yRect::new(
                        card_x + 250.0,
                        card_y + 90.0,
                        (card_w - 270.0).max(120.0),
                        40.0,
                    ),
                    enabled: true,
                    focused: false,
                    interactive: false,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.ink.hex.to_owned(),
                        background_hex: p.signal_wash.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Off,
                },
            );
            if hp.has_active_intent {
                b.push(
                    sheet,
                    A11yNodeSpec {
                        identifier: "hpm.signing.check-status-btn".to_owned(),
                        role: "button",
                        label: "Check transaction status".to_owned(),
                        value: Some(hp.journal_status.clone()),
                        description: None,
                        bounds: A11yRect::new(
                            card_x + card_w - 310.0,
                            card_y + card_h - 52.0,
                            170.0,
                            34.0,
                        ),
                        enabled: true,
                        focused: false,
                        interactive: true,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
            } else if hp.can_dispatch {
                b.push(
                    sheet,
                    A11yNodeSpec {
                        identifier: "hpm.signing.confirm-handoff-btn".to_owned(),
                        role: "button",
                        label: "Confirm and send to wallet".to_owned(),
                        value: None,
                        description: None,
                        bounds: A11yRect::new(
                            card_x + card_w - 310.0,
                            card_y + card_h - 52.0,
                            170.0,
                            34.0,
                        ),
                        enabled: true,
                        focused: false,
                        interactive: true,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
            }
            b.push(
                sheet,
                A11yNodeSpec {
                    identifier: "hpm.signing.cancel-btn".to_owned(),
                    role: "button",
                    label: if hp.has_active_intent {
                        "Cancel handoff".to_owned()
                    } else {
                        "Dismiss".to_owned()
                    },
                    value: None,
                    description: hp.retry_block_reason,
                    bounds: A11yRect::new(
                        card_x + card_w - 130.0,
                        card_y + card_h - 52.0,
                        110.0,
                        34.0,
                    ),
                    enabled: hp.can_dismiss,
                    focused: false,
                    interactive: true,
                    contrast: None,
                    live: LiveRegion::Off,
                },
            );
        }

        if self.tray_popover_open {
            let tm = self.tray_model();
            b.push(
                root,
                A11yNodeSpec {
                    identifier: TrayStatusModel::POPOVER_A11Y_ID.to_owned(),
                    role: "dialog",
                    label: "Glacier Ledger System Tray Status".to_owned(),
                    value: Some(tm.net_realizable_display),
                    description: Some(tm.tooltip),
                    bounds: A11yRect::new(
                        width - f64::from(TrayStatusModel::POPOVER_WIDTH_PX) - 16.0,
                        header_h + 6.0,
                        f64::from(TrayStatusModel::POPOVER_WIDTH_PX),
                        240.0,
                    ),
                    enabled: true,
                    focused: true,
                    interactive: false,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.ink.hex.to_owned(),
                        background_hex: p.raised.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Polite,
                },
            );
        }

        let (tree, ak) = b.finish();
        debug_assert!(
            tree.nodes
                .iter()
                .filter_map(|n| n.identifier.as_deref())
                .all(is_valid_canonical_id),
            "every emitted desktop A11y identifier must match hpm.<surface>.<element>"
        );
        (tree, ak)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "emits semantic subtrees for all 8 desktop routes with exact visibility parity"
    )]
    fn emit_route_a11y_nodes(
        &self,
        b: &mut A11yTreeBuilder,
        root: usize,
        main_x: f64,
        main_y: f64,
        content_w: f64,
        theme: &DesktopTheme,
    ) {
        let p = &theme.palette;
        let sh = &self.snapshot.shell;

        match sh.route {
            Route::Review => {
                let rev = &self.snapshot.review;
                let is_offline = sh.connectivity == ConnectivityState::Offline503;
                let is_hazard = !is_offline
                    && matches!(rev.verdict, VerdictKind::HazardSlab | VerdictKind::Expired);
                if is_hazard {
                    b.push(
                        root,
                        A11yNodeSpec {
                            identifier: "hpm.review.hazard-slab".to_owned(),
                            role: "alert",
                            label: rev.verdict_headline.clone(),
                            value: Some(rev.verdict_detail.clone()),
                            description: rev.sign_gate.recovery_hint().map(ToOwned::to_owned),
                            bounds: A11yRect::new(main_x, main_y, content_w, 188.0),
                            enabled: true,
                            focused: false,
                            interactive: false,
                            contrast: Some(ContrastSample {
                                foreground_hex: p.garnet_ink.hex.to_owned(),
                                background_hex: p.garnet_wash.hex.to_owned(),
                                is_large_or_non_text: false,
                            }),
                            live: LiveRegion::Assertive,
                        },
                    );
                } else {
                    let (fg, bg) = if rev.verdict == VerdictKind::Clean {
                        (p.on_glacier.hex, p.glacier_field.hex)
                    } else {
                        (p.ink.hex, p.surface.hex)
                    };
                    let (label, description) = if is_offline {
                        (
                            "Offline \u{2014} Cached snapshot (read-only)".to_owned(),
                            "Showing the last verified block snapshot; signing paused until local eRPC responds.".to_owned(),
                        )
                    } else {
                        (rev.verdict_headline.clone(), rev.verdict_detail.clone())
                    };
                    b.push(
                        root,
                        A11yNodeSpec {
                            identifier: "hpm.review.verdict-band".to_owned(),
                            role: "region",
                            label,
                            value: Some(rev.ice_realizable.display.clone()),
                            description: Some(description),
                            bounds: A11yRect::new(main_x, main_y, content_w, 148.0),
                            enabled: true,
                            focused: false,
                            interactive: false,
                            contrast: Some(ContrastSample {
                                foreground_hex: fg.to_owned(),
                                background_hex: bg.to_owned(),
                                is_large_or_non_text: false,
                            }),
                            live: LiveRegion::Polite,
                        },
                    );
                }

                let rail = b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.review.sign-rail".to_owned(),
                        role: "region",
                        label: "Sign Rail Export Sheet".to_owned(),
                        value: Some(rev.sign_gate.primary_label()),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 204.0, content_w, 140.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: Some(ContrastSample {
                            foreground_hex: p.ink.hex.to_owned(),
                            background_hex: p.surface.hex.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Off,
                    },
                );
                if rev.has_active_ttl && !is_offline {
                    b.push(
                        rail,
                        A11yNodeSpec {
                            identifier: "hpm.review.ttl-meter".to_owned(),
                            role: "progress_indicator",
                            label: "Simulation Certificate TTL".to_owned(),
                            value: Some(rev.ttl_clock_display.clone()),
                            description: None,
                            bounds: A11yRect::new(
                                main_x + 16.0,
                                main_y + 220.0,
                                content_w - 32.0,
                                28.0,
                            ),
                            enabled: true,
                            focused: false,
                            interactive: false,
                            contrast: Some(ContrastSample {
                                foreground_hex: p.ink.hex.to_owned(),
                                background_hex: p.surface.hex.to_owned(),
                                is_large_or_non_text: false,
                            }),
                            live: LiveRegion::Polite,
                        },
                    );
                }
                if !is_offline
                    && !is_hazard
                    && (rev.export_authorization.requires_caution_confirmation
                        || matches!(rev.verdict, VerdictKind::Caution | VerdictKind::Stale)
                        || self.arming_revealed)
                {
                    b.push(
                        rail,
                        A11yNodeSpec {
                            identifier: "hpm.review.digest-input".to_owned(),
                            role: "text_input",
                            label: "Enter or paste 6-character plan tail".to_owned(),
                            value: Some(self.digest_confirm_input.clone()),
                            description: Some("Clipboard paste supported.".to_owned()),
                            bounds: A11yRect::new(main_x + 16.0, main_y + 256.0, 260.0, 34.0),
                            enabled: true,
                            focused: false,
                            interactive: true,
                            contrast: Some(ContrastSample {
                                foreground_hex: p.ink.hex.to_owned(),
                                background_hex: p.raised.hex.to_owned(),
                                is_large_or_non_text: false,
                            }),
                            live: LiveRegion::Off,
                        },
                    );
                }
                let pres = present_sign_gate_with_auth(
                    &rev.sign_gate,
                    &rev.export_authorization,
                    "Export unsigned payload",
                    sh.operating_mode == OperatingMode::DemoLocked,
                    self.glow_arbitrator(),
                );
                let (cta_fg, cta_bg) = if pres.enabled || rev.verdict == VerdictKind::Clean {
                    (p.on_action.hex, p.action.hex)
                } else if pres.tone_tag == "garnet" {
                    (p.garnet_ink.hex, p.garnet_wash.hex)
                } else {
                    (p.ink_2.hex, p.well.hex)
                };
                b.push(
                    rail,
                    A11yNodeSpec {
                        identifier: "hpm.review.export-cta".to_owned(),
                        role: "button",
                        label: pres.a11y_label,
                        value: Some(pres.cta_label),
                        description: Some(pres.recovery_sentence),
                        bounds: A11yRect::new(main_x + 16.0, main_y + 298.0, 320.0, 40.0),
                        enabled: pres.enabled,
                        focused: false,
                        interactive: true,
                        contrast: Some(ContrastSample {
                            foreground_hex: cta_fg.to_owned(),
                            background_hex: cta_bg.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Off,
                    },
                );
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.review.firn-ice-comparator".to_owned(),
                        role: "region",
                        label: "Firn and Ice Dual Valuation Comparator".to_owned(),
                        value: Some(format!(
                            "Mark {} vs Realizable {} ({})",
                            rev.firn_mark.display, rev.ice_realizable.display, rev.gap_bps_display
                        )),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 364.0, content_w, 128.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: Some(ContrastSample {
                            foreground_hex: p.ink.hex.to_owned(),
                            background_hex: p.canvas.hex.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Off,
                    },
                );
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.review.gap-lens".to_owned(),
                        role: "region",
                        label: "Shared Log Exit-Gap Ruler (1 bps to 100%)".to_owned(),
                        value: Some(rev.gap_bps_display.clone()),
                        description: Some(
                            "Fixed logarithmic scale plotting gap dot against 250 bps mandate cap."
                                .to_owned(),
                        ),
                        bounds: A11yRect::new(main_x, main_y + 500.0, content_w, 56.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: Some(ContrastSample {
                            foreground_hex: p.ink.hex.to_owned(),
                            background_hex: p.canvas.hex.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Off,
                    },
                );
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.review.proceeds-bridge".to_owned(),
                        role: "region",
                        label: "Proceeds and Friction Bridge".to_owned(),
                        value: Some(rev.gap_amount.display.clone()),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 572.0, content_w, 130.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: Some(ContrastSample {
                            foreground_hex: p.ink.hex.to_owned(),
                            background_hex: p.canvas.hex.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Off,
                    },
                );
            }
            Route::RailMap => {
                let rm = &self.snapshot.rail_map;
                let redacted = sh.privacy == PrivacyMode::Redacted;
                let cv = b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.railmap.canvas".to_owned(),
                        role: "region",
                        label: "Lonser Rail Map Execution DAG".to_owned(),
                        value: Some(format!("{} steps · {}", rm.nodes.len(), rm.async_strategy)),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 44.0, content_w, 310.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
                let focused_idx = rm
                    .selected_node_id
                    .as_deref()
                    .and_then(|sel| rm.nodes.iter().position(|n| n.id == sel));
                let window =
                    compute_a11y_window(rm.nodes.len(), self.rail_a11y_window_start, focused_idx);
                for (slot_idx, orig_idx) in window.iter().enumerate() {
                    let Some(n) = rm.nodes.get(orig_idx) else {
                        continue;
                    };
                    let slug = sanitize_id_segment(&n.id);
                    let abi = if redacted {
                        redact_monetary_tokens(&n.abi_summary)
                    } else {
                        n.abi_summary.clone()
                    };
                    b.push(
                        cv,
                        A11yNodeSpec {
                            identifier: format!("hpm.railmap.node.{slug}"),
                            role: "button",
                            label: format!("Step {}: {} ({})", orig_idx + 1, n.label, n.chain),
                            value: Some(n.status.clone()),
                            description: Some(abi),
                            bounds: A11yRect::new(
                                main_x
                                    + 24.0
                                    + f64::from(u16::try_from(slot_idx).unwrap_or(0)) * 180.0,
                                main_y + 92.0,
                                160.0,
                                48.0,
                            ),
                            enabled: true,
                            focused: rm.selected_node_id.as_deref() == Some(n.id.as_str()),
                            interactive: true,
                            contrast: Some(ContrastSample {
                                foreground_hex: p.ink.hex.to_owned(),
                                background_hex: p.raised.hex.to_owned(),
                                is_large_or_non_text: false,
                            }),
                            live: LiveRegion::Off,
                        },
                    );
                }
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.railmap.steps-grid".to_owned(),
                        role: "grid",
                        label: "Synchronized Execution Steps Table".to_owned(),
                        value: Some(format!("{} rows", rm.nodes.len())),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 372.0, content_w, 240.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
            }
            Route::Strata => {
                let st = &self.snapshot.strata;
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.strata.owned-total".to_owned(),
                        role: "static_text",
                        label: "Owned Deduplicated Realizable Total".to_owned(),
                        value: Some(st.owned_total_realizable.display.clone()),
                        description: Some(format!(
                            "{} look-through rows excluded from sum.",
                            st.excluded_look_through_count
                        )),
                        bounds: A11yRect::new(main_x, main_y + 44.0, content_w, 52.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: Some(ContrastSample {
                            foreground_hex: p.ink.hex.to_owned(),
                            background_hex: p.canvas.hex.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Off,
                    },
                );
                let index = self.strata_index();
                let visible_total = index.visible_indices.len();
                let tg = b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.strata.treegrid".to_owned(),
                        role: "treegrid",
                        label: "Strata 4-Layer Claim Graph".to_owned(),
                        value: Some(format!("{visible_total} visible nodes")),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 112.0, content_w, 420.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
                // Collapsed subtree filtering parity (`P1-16`): emit ONLY visible non-collapsed nodes,
                // windowed to the active viewport slice for large trees (`> 64` nodes) while always
                // retaining any focused/selected node so AT focus is never dropped!
                let focused_idx = st.selected_node_id.as_deref().and_then(|sel| {
                    index
                        .visible_indices
                        .iter()
                        .position(|&ni| st.nodes.get(ni).is_some_and(|n| n.id == sel))
                });
                let window =
                    compute_a11y_window(visible_total, self.strata_a11y_window_start, focused_idx);
                for (slot_idx, orig_idx) in window.iter().enumerate() {
                    let Some(&node_idx) = index.visible_indices.get(orig_idx) else {
                        continue;
                    };
                    let Some(n) = st.nodes.get(node_idx) else {
                        continue;
                    };
                    let slug = sanitize_id_segment(&n.id);
                    b.push(
                        tg,
                        A11yNodeSpec {
                            identifier: format!("hpm.strata.row.{slug}"),
                            role: "row",
                            label: format!("{} ({})", n.label, n.layer_kind),
                            value: Some(n.ice_realizable.display.clone()),
                            description: if n.is_look_through_only {
                                Some(
                                    "Look-through exposure only; excluded from owned sum."
                                        .to_owned(),
                                )
                            } else {
                                None
                            },
                            bounds: A11yRect::new(
                                main_x,
                                main_y
                                    + 124.0
                                    + f64::from(u16::try_from(slot_idx).unwrap_or(0)) * 38.0,
                                content_w,
                                36.0,
                            ),
                            enabled: true,
                            focused: st.selected_node_id.as_deref() == Some(n.id.as_str()),
                            interactive: true,
                            contrast: None,
                            live: LiveRegion::Off,
                        },
                    );
                }
            }
            Route::Fleet => {
                let fl = &self.snapshot.fleet;
                let rows = self.visible_fleet_rows();
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.fleet.kpi-strip".to_owned(),
                        role: "region",
                        label: "Fleet Dual Valuation Summary".to_owned(),
                        value: Some(if self.fleet_awaiting_snapshot() {
                            FLEET_WAITING.to_owned()
                        } else {
                            format!(
                                "{} ({} bps gap)",
                                fl.total_ice_realizable.display, fl.aggregate_exit_gap_bps
                            )
                        }),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 44.0, content_w, 64.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: Some(ContrastSample {
                            foreground_hex: p.ink.hex.to_owned(),
                            background_hex: p.canvas.hex.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Off,
                    },
                );
                if self.fleet_awaiting_snapshot() {
                    return;
                }
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.fleet.needs-you-queue".to_owned(),
                        role: "region",
                        label: "Needs You Exception Queue".to_owned(),
                        value: Some(format!("{} flagged", fl.needs_attention_count)),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 120.0, content_w, 54.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.fleet.gap-map".to_owned(),
                        role: "image",
                        label: "Exit Friction Gap Map".to_owned(),
                        value: Some(format!("{} plotted positions", rows.len())),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 186.0, content_w, 112.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
                let tbl = b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.fleet.table".to_owned(),
                        role: "grid",
                        label: "Virtualized Ledger Wall Table".to_owned(),
                        value: Some(format!("{} of {} rows", rows.len(), fl.total_count)),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 318.0, content_w, 340.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
                let window = self.fleet_table_window(rows.len());
                for (offset, r) in rows.get(window).unwrap_or(&[]).iter().enumerate() {
                    let slug = sanitize_id_segment(&r.id);
                    b.push(
                        tbl,
                        A11yNodeSpec {
                            identifier: format!("hpm.fleet.row.{slug}"),
                            role: "row",
                            label: format!("{} ({} · {})", r.label, r.chain, r.protocol),
                            value: Some(format!(
                                "{} · {} bps",
                                r.ice_realizable.display, r.exit_gap_bps
                            )),
                            description: r.attention_reason.clone(),
                            bounds: A11yRect::new(
                                main_x,
                                main_y
                                    + 336.0
                                    + f64::from(u16::try_from(offset).unwrap_or(0)) * 34.0,
                                content_w,
                                32.0,
                            ),
                            enabled: true,
                            focused: self.fleet_selected_row_id.as_deref() == Some(r.id.as_str()),
                            interactive: true,
                            contrast: None,
                            live: LiveRegion::Off,
                        },
                    );
                }
            }
            Route::History => {
                let hi = &self.snapshot.history;
                let redacted = sh.privacy == PrivacyMode::Redacted;
                let addr_val = if redacted && !hi.queried_address.is_empty() {
                    "••••".to_owned()
                } else {
                    hi.queried_address.clone()
                };
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.history.address-bar".to_owned(),
                        role: "text_input",
                        label: "Arbitrary EVM Wallet Address Query".to_owned(),
                        value: Some(addr_val),
                        description: Some(
                            "RPC-only history reconstruction (ADR-001 / ADR-010).".to_owned(),
                        ),
                        bounds: A11yRect::new(main_x, main_y + 44.0, 420.0, 36.0),
                        enabled: true,
                        focused: false,
                        interactive: true,
                        contrast: Some(ContrastSample {
                            foreground_hex: p.ink.hex.to_owned(),
                            background_hex: p.raised.hex.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Off,
                    },
                );
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.history.fraction-progress".to_owned(),
                        role: "progress_indicator",
                        label: "History Backfill Progress".to_owned(),
                        value: Some(format!("{}/{}", hi.backfill_completed, hi.backfill_total)),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 94.0, content_w, 28.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Polite,
                    },
                );
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.history.equity-chart".to_owned(),
                        role: "image",
                        label: "Dual-Valuation Equity Curve".to_owned(),
                        value: Some(format!("TWR {} · MWR {}", hi.twr_display, hi.mwr_display)),
                        description: Some(
                            "Dashed mark vs solid realizable with honest unpriced gaps.".to_owned(),
                        ),
                        bounds: A11yRect::new(main_x, main_y + 136.0, content_w, 185.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.history.exit-gap-strip".to_owned(),
                        role: "image",
                        label: "Aligned Exit-Gap Basis Points Strip".to_owned(),
                        value: Some(hi.snapshot_pin_label.clone()),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 332.0, content_w, 72.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
            }
            Route::Score => {
                let sc = &self.snapshot.score;
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.score.editor".to_owned(),
                        role: "multiline_text_input",
                        label: format!("HCL Strategy Score Editor ({})", sc.file_path),
                        value: Some(format!(
                            "{} bytes · {} errors · {} warnings",
                            sc.buffer.len(),
                            sc.analysis.error_count,
                            sc.analysis.warning_count
                        )),
                        description: Some("Offline hpm-hcl::intel analysis under 5 ms.".to_owned()),
                        bounds: A11yRect::new(main_x, main_y + 52.0, content_w, 320.0),
                        enabled: true,
                        focused: true,
                        interactive: true,
                        contrast: Some(ContrastSample {
                            foreground_hex: p.ink.hex.to_owned(),
                            background_hex: p.surface.hex.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Off,
                    },
                );
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.score.diagnostics-list".to_owned(),
                        role: "list",
                        label: "HCL Compiler Diagnostics".to_owned(),
                        value: Some(format!("{} diagnostics", sc.analysis.diagnostics.len())),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 388.0, content_w, 160.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Polite,
                    },
                );
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.score.module-catalog".to_owned(),
                        role: "region",
                        label: "Verified ADR-025 Protocol Module Catalog".to_owned(),
                        value: Some(format!(
                            "{} modules · {} contracts",
                            sc.catalog_module_count, sc.catalog_contract_count
                        )),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 560.0, content_w, 96.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.score.simulate-btn".to_owned(),
                        role: "button",
                        label: "Simulate Strategy Locally on evm2".to_owned(),
                        value: None,
                        description: None,
                        bounds: A11yRect::new(main_x + content_w - 180.0, main_y, 180.0, 36.0),
                        enabled: true,
                        focused: false,
                        interactive: true,
                        contrast: Some(ContrastSample {
                            foreground_hex: p.cta_fg.hex.to_owned(),
                            background_hex: p.glacier.hex.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Off,
                    },
                );
            }
            Route::Sentinel => {
                let se = &self.snapshot.sentinel;
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.sentinel.shield-card".to_owned(),
                        role: "status",
                        label: "ExEx Sentinel Shield Overview".to_owned(),
                        value: Some(format!(
                            "{} ({} unresolved)",
                            se.summary, se.unresolved_count
                        )),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 44.0, content_w, 84.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: Some(ContrastSample {
                            foreground_hex: p.ink.hex.to_owned(),
                            background_hex: p.surface.hex.to_owned(),
                            is_large_or_non_text: false,
                        }),
                        live: LiveRegion::Polite,
                    },
                );
                if let Some(alert) = se.alerts.first() {
                    b.push(
                        root,
                        A11yNodeSpec {
                            identifier: "hpm.sentinel.threat-alert".to_owned(),
                            role: "alert",
                            label: format!("{} ({})", alert.trigger_kind, alert.chain_label),
                            value: Some(format!(
                                "avoided {} bps vs cost {} bps",
                                alert.avoided_loss_bps, alert.exit_cost_bps
                            )),
                            description: Some(alert.summary.clone()),
                            bounds: A11yRect::new(main_x, main_y + 144.0, content_w, 130.0),
                            enabled: true,
                            focused: false,
                            interactive: false,
                            contrast: None,
                            live: LiveRegion::Assertive,
                        },
                    );
                    b.push(
                        root,
                        A11yNodeSpec {
                            identifier: "hpm.sentinel.onnx-trace".to_owned(),
                            role: "region",
                            label: "ONNX Tier B Top Call Frames".to_owned(),
                            value: Some(format!("{:?}", alert.top_frame_indices)),
                            description: None,
                            bounds: A11yRect::new(main_x, main_y + 286.0, content_w, 60.0),
                            enabled: true,
                            focused: false,
                            interactive: false,
                            contrast: None,
                            live: LiveRegion::Off,
                        },
                    );
                }
                if let Some(pol) = se.policies.first() {
                    b.push(
                        root,
                        A11yNodeSpec {
                            identifier: "hpm.sentinel.pause-policy-btn".to_owned(),
                            role: "button",
                            label: format!("Pause Policy {} (1h disarm-only)", pol.policy_id),
                            value: Some(format!("{:?}", pol.pause_state)),
                            description: Some("Non-custodial disarm-only capability.".to_owned()),
                            bounds: A11yRect::new(main_x, main_y + 362.0, 260.0, 36.0),
                            enabled: !pol.paused,
                            focused: false,
                            interactive: true,
                            contrast: Some(ContrastSample {
                                foreground_hex: p.ink.hex.to_owned(),
                                background_hex: p.well.hex.to_owned(),
                                is_large_or_non_text: false,
                            }),
                            live: LiveRegion::Off,
                        },
                    );
                }
            }
            Route::Sagas => {
                let sg = &self.snapshot.saga;
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.saga.pearl-chain".to_owned(),
                        role: "region",
                        label: "Cross-Chain Saga PearlChain Timeline".to_owned(),
                        value: Some(if self.bridge_unavailable {
                            BRIDGE_UNAVAILABLE.to_owned()
                        } else {
                            format!("{} active sagas", sg.active_count)
                        }),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 44.0, content_w, 96.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Polite,
                    },
                );
                if let Some(s) = sg.sagas.first() {
                    b.push(
                        root,
                        A11yNodeSpec {
                            identifier: "hpm.saga.bridge-checkpoint".to_owned(),
                            role: "status",
                            label: format!(
                                "{} {} to {}",
                                s.bridge_protocol, s.src_chain_label, s.dst_chain_label
                            ),
                            value: Some(format!(
                                "{} ({}/{})",
                                s.state.label(),
                                s.current_confirmations,
                                s.target_confirmations
                            )),
                            description: Some(s.status_note.clone()),
                            bounds: A11yRect::new(main_x, main_y + 156.0, content_w, 120.0),
                            enabled: true,
                            focused: false,
                            interactive: false,
                            contrast: None,
                            live: LiveRegion::Polite,
                        },
                    );
                }
            }
        }
    }

    /// Remaining seconds for the active Review Desk certificate TTL meter.
    #[must_use]
    pub const fn review_remaining_secs(&self) -> u64 {
        match &self.snapshot.review.sign_gate {
            SignGateState::Ready { remaining_secs, .. } => *remaining_secs,
            SignGateState::Expired { .. } => 0,
            _ => {
                if let Some(c) = &self.snapshot.review.certificate {
                    c.expires_at_unix_ms
                        .saturating_sub(self.snapshot.shell.now_unix_ms)
                        / 1_000
                } else {
                    0
                }
            }
        }
    }

    /// Canonical [`GlacierSymbol`] for a [`StatusTone`].
    #[must_use]
    pub const fn symbol_for_tone(tone: StatusTone) -> hpm_desktop_theme::GlacierSymbol {
        match tone {
            StatusTone::Lagoon => hpm_desktop_theme::GlacierSymbol::Succeeded,
            StatusTone::Active => hpm_desktop_theme::GlacierSymbol::Live,
            StatusTone::Saffron => hpm_desktop_theme::GlacierSymbol::Caution,
            StatusTone::Garnet => hpm_desktop_theme::GlacierSymbol::Critical,
            StatusTone::Neutral => hpm_desktop_theme::GlacierSymbol::Queued,
        }
    }

    /// Build a realistic verified unsigned execution fixture for Live unit tests & headless armed captures.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "constructs explicit VerifiedUnsignedExecution fields without hidden fallbacks"
    )]
    pub fn build_verified_unsigned_execution(
        execution_id: &str,
        approval_digest: &str,
        plan_id: &str,
        chain_id: u64,
        holder: &str,
        submitter: &str,
        to: &str,
        nonce: u64,
    ) -> VerifiedUnsignedExecution {
        let payload_json = format!(
            r#"{{"chainId":{chain_id},"from":"{submitter}","to":"{to}","nonce":{nonce},"value":"0","gasLimit":380000,"maxFeePerGas":"4000000000","data":"0x12345678"}}"#
        );
        VerifiedUnsignedExecution {
            execution_id: execution_id.to_owned(),
            approval_digest: approval_digest.to_owned(),
            plan_id: plan_id.to_owned(),
            chain_id,
            holder: holder.to_owned(),
            submitter: submitter.to_owned(),
            to: to.to_owned(),
            nonce,
            value_wei: "0".to_owned(),
            value_display: "0.0000 ETH".to_owned(),
            gas_ceiling: 380_000,
            max_fee_ceiling_wei: "4000000000".to_owned(),
            calldata_keccak: "0x5555555555555555555555555555555555555555555555555555555555555555"
                .to_owned(),
            method_label: "executeBatch".to_owned(),
            operation_label: "Call".to_owned(),
            safe_tx_hash: None,
            eip712_domain_hash: None,
            eip712_message_hash: None,
            passkey_rp_id: None,
            unsigned_payload_json: payload_json,
        }
    }
}

fn prime_demo_link_pairing(
    core: &mut AppCore,
    api_base_url: &str,
) -> (String, Option<qr_code::Data>, String) {
    let now_ms = core.snapshot().shell.now_unix_ms;
    let out_start = core.dispatch(AppCommand::StartLinkPairing(Box::new(PairingStartParams {
        session_id: "link_demo_01".to_owned(),
        local_device_id: "hpm-desktop-demo".to_owned(),
        local_label: format!("Glacier Desktop Demo ({})", current_platform_label()),
        local_platform: if cfg!(target_os = "windows") {
            "windows".to_owned()
        } else {
            "linux".to_owned()
        },
        initiator_pk: DEMO_INITIATOR_PK,
        sas_salt: DEMO_SAS_SALT,
        self_hosted_relay_url: Some(format!("{api_base_url}/v1/link/relay")),
        now_unix_ms: now_ms,
        ttl_ms: 600_000,
    })));
    let qr_payload = out_start
        .effects
        .iter()
        .find_map(|eff| match eff {
            AppEffect::DisplayLinkPairingQr(qr) => serde_json::to_string(qr).ok(),
            _ => None,
        })
        .unwrap_or_else(|| {
            r#"{"proto":"hpm-link/1","lan_mdns_service":"_hpm-link._tcp.local"}"#.to_owned()
        });
    let _ = core.dispatch(AppCommand::AcceptLinkPeerHandshake(Box::new(
        LinkPeerHandshakeParams {
            peer_device_id: "demo-companion-01".to_owned(),
            peer_label: "Demo Mobile Companion".to_owned(),
            peer_platform: "ios".to_owned(),
            responder_pk: DEMO_RESPONDER_PK,
        },
    )));
    let sas = derive_visual_sas(&DEMO_INITIATOR_PK, &DEMO_RESPONDER_PK, &DEMO_SAS_SALT)
        .to_ascii_uppercase();
    let qr_data = qr_code::Data::new(qr_payload.as_bytes()).ok();
    (qr_payload, qr_data, sas)
}

fn host_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS)
}

/// Extract sorted unique lowercase chain slugs from Fleet rows without per-row allocations.
#[must_use]
pub fn extract_sorted_chains(rows: &[FleetRowView]) -> Vec<String> {
    let mut seen_small: Vec<&str> = Vec::with_capacity(8);
    let mut seen_large: Option<HashSet<&str>> = None;
    let mut chains = Vec::new();
    for r in rows {
        let trimmed = r.chain.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_new = if let Some(ref mut set) = seen_large {
            set.insert(trimmed)
        } else if seen_small.contains(&trimmed) {
            false
        } else {
            seen_small.push(trimmed);
            if seen_small.len() > 16 {
                seen_large = Some(seen_small.iter().copied().collect());
            }
            true
        };
        if !is_new {
            continue;
        }
        let slug = trimmed.to_ascii_lowercase();
        if !chains.contains(&slug) {
            chains.push(slug);
        }
    }
    chains.sort();
    chains
}

/// Project Fleet rows into cached `GapMapDot` points, Nominal/Caution/Critical legend counts,
/// and the effective selected row index (`O(N)` once per `FLEET` mutation).
/// Only callouts need a label here. Selection details and accessibility use the original rows.
#[must_use]
pub fn project_fleet_gap_dots(
    rows: &[FleetRowView],
    selected_row_id: Option<&str>,
) -> OwnedFleetGapProjection {
    let sel_idx = selected_row_id
        .and_then(|id| rows.iter().position(|r| r.id == id))
        .or_else(|| (!rows.is_empty()).then_some(0));

    let mut counts = FleetGapCounts::default();
    let mut dots = Vec::with_capacity(rows.len());

    for (idx, r) in rows.iter().enumerate() {
        let is_crit = r.tone == StatusTone::Garnet || r.exit_gap_bps >= DEFAULT_MANDATE_CAP_BPS;
        if is_crit {
            counts.critical += 1;
        } else if r.needs_attention {
            counts.caution += 1;
        } else {
            counts.nominal += 1;
        }
        let unit_div = 10_i128.saturating_pow(u32::from(r.ice_realizable.decimals));
        let whole_usd = if unit_div > 0 {
            u64::try_from((r.realizable_raw.max(0) / unit_div).max(1)).unwrap_or(u64::MAX)
        } else {
            u64::try_from(r.realizable_raw.max(1)).unwrap_or(u64::MAX)
        };
        dots.push(GapMapDot {
            label: if is_crit && counts.critical <= GAP_MAP_CALLOUT_LIMIT {
                r.label.clone()
            } else {
                String::new()
            },
            size_usd_whole: whole_usd,
            gap_bps: r.exit_gap_bps,
            needs_attention: r.needs_attention,
            is_critical: is_crit,
            is_selected: sel_idx == Some(idx),
        });
    }

    OwnedFleetGapProjection {
        dots,
        counts,
        selected_idx: sel_idx,
    }
}

/// Cached Sentinel expiry horizon & A11y summary counts for O(1) incremental tick/feed sync.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SentinelSyncCache {
    valid: bool,
    synced_rev: u64,
    next_expiry_unix_ms: Option<u64>,
    paused_policy_count: usize,
    silenced_alert_count: usize,
}

impl SentinelSyncCache {
    fn from_slice(se: &hpm_app_core::SentinelSlice, rev: u64) -> Self {
        let mut next_expiry: Option<u64> = None;
        let mut paused_policy_count = 0usize;
        for policy in &se.policies {
            if policy.paused {
                paused_policy_count = paused_policy_count.saturating_add(1);
                if let Some(until) = policy.paused_until_unix_ms {
                    next_expiry = Some(next_expiry.map_or(until, |cur| cur.min(until)));
                }
            }
        }
        let mut silenced_alert_count = 0usize;
        for alert in &se.alerts {
            if let Some(until) = alert.silenced_until_unix_ms {
                silenced_alert_count = silenced_alert_count.saturating_add(1);
                next_expiry = Some(next_expiry.map_or(until, |cur| cur.min(until)));
            }
        }
        Self {
            valid: true,
            synced_rev: rev,
            next_expiry_unix_ms: next_expiry,
            paused_policy_count,
            silenced_alert_count,
        }
    }
}

/// Narrow command classification enabling O(1) field-level snapshot synchronization without
/// deep-cloning 10k-50k-row slices on 1 Hz ticks, live block heads, or scalar selections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncHint {
    Full,
    Tick { now_unix_ms: u64 },
    BlockHeadObserved { chain_id: u64 },
    RecordHeartbeat,
    ToggleWakeOnHandledGuardian,
    SelectHistoryPoint,
    SelectStrataNode,
    ToggleStrataNode,
    SelectRailNode,
    SelectSaga,
    FocusScoreLine,
    MoveHclCursor,
    UpdateDigestInput,
}

impl SyncHint {
    const fn from_command(cmd: &AppCommand) -> Self {
        match cmd {
            AppCommand::Tick { now_unix_ms } => Self::Tick {
                now_unix_ms: *now_unix_ms,
            },
            AppCommand::BlockHeadObserved { chain_id, .. } => Self::BlockHeadObserved {
                chain_id: *chain_id,
            },
            AppCommand::RecordHeartbeat { .. } => Self::RecordHeartbeat,
            AppCommand::ToggleWakeOnHandledGuardian => Self::ToggleWakeOnHandledGuardian,
            AppCommand::SelectHistoryPoint { .. } => Self::SelectHistoryPoint,
            AppCommand::SelectStrataNode { .. } => Self::SelectStrataNode,
            AppCommand::ToggleStrataNode { .. } => Self::ToggleStrataNode,
            AppCommand::SelectRailNode { .. } => Self::SelectRailNode,
            AppCommand::SelectSaga { .. } => Self::SelectSaga,
            AppCommand::FocusScoreLine { .. } => Self::FocusScoreLine,
            AppCommand::MoveHclCursor { .. } => Self::MoveHclCursor,
            AppCommand::UpdateDigestInput { .. } => Self::UpdateDigestInput,
            _ => Self::Full,
        }
    }
}

fn sync_review_gate_fields(dst: &mut hpm_app_core::ReviewSlice, src: &hpm_app_core::ReviewSlice) {
    dst.has_active_ttl = src.has_active_ttl;
    dst.verdict = src.verdict;
    sync_string(&mut dst.verdict_headline, &src.verdict_headline);
    dst.sign_gate.clone_from(&src.sign_gate);
    dst.export_authorization
        .clone_from(&src.export_authorization);
    sync_string(&mut dst.ttl_clock_display, &src.ttl_clock_display);
    dst.ttl_progress_bps = src.ttl_progress_bps;
}

/// Test-only adapter preserving `navigation_sync_tests` coverage of `sync_dirty_slices_with_hint`.
#[cfg(test)]
fn sync_dirty_slices(
    dst: &mut ViewModelSnapshot,
    src: &ViewModelSnapshot,
    output: &hpm_app_core::DispatchOutput,
    navigation: bool,
) {
    let hint = if !navigation {
        SyncHint::Full
    } else if output.dirty.mask == DirtySlices::SCORE {
        SyncHint::MoveHclCursor
    } else if output.dirty.mask == DirtySlices::SAGA {
        SyncHint::SelectSaga
    } else {
        SyncHint::Full
    };
    let mut cache = SentinelSyncCache::default();
    sync_dirty_slices_with_hint(dst, src, output, hint, &mut cache);
}

/// Sync only the slices marked dirty by dispatch from `src` into `dst`, using narrow O(1)
/// field-level updates for ticks, live block heads, navigation, and scalar selections while
/// falling back to full `clone_from` whenever revisions, effects, slice shapes, or expiry
/// boundaries change.
fn sync_dirty_slices_with_hint(
    dst: &mut ViewModelSnapshot,
    src: &ViewModelSnapshot,
    output: &hpm_app_core::DispatchOutput,
    hint: SyncHint,
    sentinel_cache: &mut SentinelSyncCache,
) {
    let dirty = output.dirty;
    let prev_sentinel_rev = dst.slice_revs.sentinel_rev;
    let consecutive_rev =
        src.revision != u64::MAX && dst.revision.checked_add(1) == Some(src.revision);

    if dirty.contains(DirtySlices::REVIEW) {
        let can_fast_review = consecutive_rev
            && dst.slice_revs.review_rev.checked_add(1) == Some(src.slice_revs.review_rev)
            && matches!(hint, SyncHint::Tick { .. } | SyncHint::UpdateDigestInput)
            && dst.review.hazards.len() == src.review.hazards.len()
            && dst.review.guard_checks.len() == src.review.guard_checks.len()
            && dst.review.certificate.is_some() == src.review.certificate.is_some()
            && dst.review.unsigned_execution.is_some() == src.review.unsigned_execution.is_some();
        if can_fast_review {
            sync_review_gate_fields(&mut dst.review, &src.review);
            if matches!(hint, SyncHint::UpdateDigestInput) {
                sync_string(
                    &mut dst.review.caution_digest_input,
                    &src.review.caution_digest_input,
                );
            }
        } else {
            dst.review.clone_from(&src.review);
        }
    }

    if dirty.contains(DirtySlices::RAIL_MAP) {
        if consecutive_rev
            && dirty.mask == DirtySlices::RAIL_MAP
            && output.effects.is_empty()
            && src.slice_revs.rail_map_rev != u64::MAX
            && dst.slice_revs.rail_map_rev.checked_add(1) == Some(src.slice_revs.rail_map_rev)
            && matches!(hint, SyncHint::SelectRailNode)
            && dst.rail_map.nodes.len() == src.rail_map.nodes.len()
            && dst.rail_map.edges.len() == src.rail_map.edges.len()
        {
            sync_opt_string(
                &mut dst.rail_map.selected_node_id,
                src.rail_map.selected_node_id.as_deref(),
            );
        } else {
            dst.rail_map.clone_from(&src.rail_map);
        }
    }

    if dirty.contains(DirtySlices::STRATA) {
        let strata_consecutive = consecutive_rev
            && dirty.mask == DirtySlices::STRATA
            && output.effects.is_empty()
            && src.slice_revs.strata_rev != u64::MAX
            && dst.slice_revs.strata_rev.checked_add(1) == Some(src.slice_revs.strata_rev);
        if strata_consecutive
            && matches!(hint, SyncHint::SelectStrataNode)
            && dst.strata.nodes.len() == src.strata.nodes.len()
        {
            sync_opt_string(
                &mut dst.strata.selected_node_id,
                src.strata.selected_node_id.as_deref(),
            );
        } else if strata_consecutive
            && matches!(hint, SyncHint::ToggleStrataNode)
            && dst.strata.nodes.len() == src.strata.nodes.len()
            && dst
                .strata
                .nodes
                .iter()
                .zip(src.strata.nodes.iter())
                .all(|(d, s)| d.id == s.id)
        {
            for (d, s) in dst.strata.nodes.iter_mut().zip(src.strata.nodes.iter()) {
                d.expanded = s.expanded;
            }
            sync_opt_string(
                &mut dst.strata.selected_node_id,
                src.strata.selected_node_id.as_deref(),
            );
        } else {
            dst.strata.clone_from(&src.strata);
        }
    }

    if dirty.contains(DirtySlices::FLEET) {
        dst.fleet.clone_from(&src.fleet);
    }

    if dirty.contains(DirtySlices::HISTORY) {
        if consecutive_rev
            && dirty.mask == DirtySlices::HISTORY
            && output.effects.is_empty()
            && src.slice_revs.history_rev != u64::MAX
            && dst.slice_revs.history_rev.checked_add(1) == Some(src.slice_revs.history_rev)
            && matches!(hint, SyncHint::SelectHistoryPoint)
            && dst.history.points.len() == src.history.points.len()
        {
            dst.history.selected_point_index = src.history.selected_point_index;
        } else {
            dst.history.clone_from(&src.history);
        }
    }

    // Score navigation changes only the caret and (on a move) possibly completions.
    // A skipped dispatch or a saturated revision makes the previous state ambiguous.
    if matches!(hint, SyncHint::FocusScoreLine | SyncHint::MoveHclCursor)
        && dirty.mask == DirtySlices::SCORE
        && output.effects.is_empty()
        && consecutive_rev
        && src.slice_revs.score_rev != u64::MAX
        && dst.slice_revs.score_rev.checked_add(1) == Some(src.slice_revs.score_rev)
        && dst.score.document_version == src.score.document_version
        && dst.score.file_path == src.score.file_path
        && dst.score.analysis.source_blake3_hex == src.score.analysis.source_blake3_hex
    {
        dst.score.cursor_utf16 = src.score.cursor_utf16;
        if dst.score.analysis.completions != src.score.analysis.completions {
            dst.score
                .analysis
                .completions
                .clone_from(&src.score.analysis.completions);
        }
    } else if dirty.contains(DirtySlices::SCORE) {
        dst.score.clone_from(&src.score);
    }

    if dirty.contains(DirtySlices::SENTINEL) {
        let same_shape = consecutive_rev
            && dst.slice_revs.sentinel_rev.checked_add(1) == Some(src.slice_revs.sentinel_rev)
            && sentinel_cache.valid
            && sentinel_cache.synced_rev == prev_sentinel_rev
            && dst.sentinel.alerts.len() == src.sentinel.alerts.len()
            && dst.sentinel.policies.len() == src.sentinel.policies.len()
            && dst.sentinel.feeds.len() == src.sentinel.feeds.len();
        let synced_incrementally = match hint {
            SyncHint::Tick { now_unix_ms }
                if same_shape
                    && sentinel_cache
                        .next_expiry_unix_ms
                        .is_none_or(|exp| now_unix_ms < exp) =>
            {
                dst.sentinel
                    .heartbeat_status
                    .clone_from(&src.sentinel.heartbeat_status);
                true
            }
            SyncHint::BlockHeadObserved { chain_id } if same_shape => {
                if let (Some(dst_feed), Some(src_feed)) = (
                    dst.sentinel
                        .feeds
                        .iter_mut()
                        .find(|f| f.chain_id == chain_id),
                    src.sentinel.feeds.iter().find(|f| f.chain_id == chain_id),
                ) {
                    dst_feed.head_block = src_feed.head_block;
                    dst_feed.lag_ms = src_feed.lag_ms;
                    dst_feed.tone = src_feed.tone;
                    true
                } else {
                    false
                }
            }
            SyncHint::RecordHeartbeat if same_shape => {
                dst.sentinel.last_heartbeat_unix_ms = src.sentinel.last_heartbeat_unix_ms;
                dst.sentinel
                    .heartbeat_status
                    .clone_from(&src.sentinel.heartbeat_status);
                true
            }
            SyncHint::ToggleWakeOnHandledGuardian if same_shape => {
                dst.sentinel.wake_on_handled_guardian = src.sentinel.wake_on_handled_guardian;
                true
            }
            _ => false,
        };
        if synced_incrementally {
            sentinel_cache.synced_rev = src.slice_revs.sentinel_rev;
        } else {
            dst.sentinel.clone_from(&src.sentinel);
            *sentinel_cache =
                SentinelSyncCache::from_slice(&dst.sentinel, src.slice_revs.sentinel_rev);
        }
    }

    // SelectSaga changes only the focused ID. Keep the records and their totals
    // together. Every other command, including hydration, copies the full slice.
    if dirty.contains(DirtySlices::SAGA) {
        if consecutive_rev
            && dirty.mask == DirtySlices::SAGA
            && output.effects.is_empty()
            && src.slice_revs.saga_rev != u64::MAX
            && dst.slice_revs.saga_rev.checked_add(1) == Some(src.slice_revs.saga_rev)
            && matches!(hint, SyncHint::SelectSaga)
            && dst.saga.sagas.len() == src.saga.sagas.len()
        {
            sync_opt_string(
                &mut dst.saga.selected_saga_id,
                src.saga.selected_saga_id.as_deref(),
            );
        } else {
            dst.saga.clone_from(&src.saga);
        }
    }

    if dirty.contains(DirtySlices::SIGNING_HANDOFF) {
        dst.signing_handoff.clone_from(&src.signing_handoff);
    }

    if dirty.contains(DirtySlices::SHELL) {
        sync_shell_slice(&mut dst.shell, &src.shell);
    }
    dst.revision = src.revision;
    dst.slice_revs = src.slice_revs;
}

/// Zero-allocation in-place sync for [`hpm_app_core::ShellSlice`]: copies scalar fields directly
/// and only reallocates strings when their contents actually changed.
fn sync_shell_slice(dst: &mut hpm_app_core::ShellSlice, src: &hpm_app_core::ShellSlice) {
    dst.route = src.route;
    dst.now_unix_ms = src.now_unix_ms;
    dst.connectivity = src.connectivity;
    dst.theme = src.theme;
    dst.cvd = src.cvd;
    dst.contrast = src.contrast;
    dst.dynamic_type = src.dynamic_type;
    dst.locale = src.locale;
    dst.privacy = src.privacy;
    dst.base_currency = src.base_currency;
    dst.command_palette = src.command_palette;
    sync_string(&mut dst.command_palette_query, &src.command_palette_query);
    dst.inspector = src.inspector;
    dst.block_pin.chain_id = src.block_pin.chain_id;
    sync_string(&mut dst.block_pin.chain_label, &src.block_pin.chain_label);
    dst.block_pin.block_number = src.block_pin.block_number;
    sync_string(
        &mut dst.block_pin.block_display,
        &src.block_pin.block_display,
    );
    sync_string(
        &mut dst.block_pin.block_hash_short,
        &src.block_pin.block_hash_short,
    );
    dst.block_pin.observed_at_unix_ms = src.block_pin.observed_at_unix_ms;
    dst.block_pin.age_secs = src.block_pin.age_secs;
    dst.block_pin.tone = src.block_pin.tone;
    dst.motion_disabled = src.motion_disabled;
    dst.motion_phase_bps = src.motion_phase_bps;
    dst.fixture_mode = src.fixture_mode;
    dst.operating_mode = src.operating_mode;
    sync_opt_string(&mut dst.api_base_url, src.api_base_url.as_deref());
    dst.clock_anchor_server_ms = src.clock_anchor_server_ms;
    dst.clock_anchor_monotonic_ms = src.clock_anchor_monotonic_ms;
    sync_opt_string(
        &mut dst.active_glow_target,
        src.active_glow_target.as_deref(),
    );
    dst.unread_notifications = src.unread_notifications;
    if src.last_event_id.is_some() {
        sync_opt_string(&mut dst.last_event_id, src.last_event_id.as_deref());
    }
    sync_opt_string(&mut dst.status_banner, src.status_banner.as_deref());
    dst.onboarding_stage = src.onboarding_stage;
}

fn sync_string(dst: &mut String, src: &str) {
    if dst != src {
        dst.clear();
        dst.push_str(src);
    }
}

fn sync_opt_string(dst: &mut Option<String>, src: Option<&str>) {
    match (dst.as_mut(), src) {
        (Some(d), Some(s)) => sync_string(d, s),
        (None, Some(s)) => *dst = Some(s.to_owned()),
        (Some(_), None) => *dst = None,
        (None, None) => {}
    }
}

/// Structural signature of [`hpm_app_core::ShellSlice`] fields that affect A11y tree structure or
/// live-region tone (intentionally excludes 1 Hz `now_unix_ms` and `block_pin.age_secs`).
#[derive(PartialEq, Eq)]
struct ShellA11ySignature {
    route: Route,
    connectivity: ConnectivityState,
    theme: ThemeMode,
    cvd: CvdMode,
    contrast: ContrastMode,
    dynamic_type: DynamicTypeSize,
    locale: Locale,
    privacy: PrivacyMode,
    command_palette: PanelVisibility,
    inspector: PanelVisibility,
    onboarding_stage: OnboardingStage,
    operating_mode: OperatingMode,
    block_number: u64,
    block_tone: StatusTone,
    has_banner: bool,
}

const fn shell_a11y_signature(sh: &hpm_app_core::ShellSlice) -> ShellA11ySignature {
    ShellA11ySignature {
        route: sh.route,
        connectivity: sh.connectivity,
        theme: sh.theme,
        cvd: sh.cvd,
        contrast: sh.contrast,
        dynamic_type: sh.dynamic_type,
        locale: sh.locale,
        privacy: sh.privacy,
        command_palette: sh.command_palette,
        inspector: sh.inspector,
        onboarding_stage: sh.onboarding_stage,
        operating_mode: sh.operating_mode,
        block_number: sh.block_pin.block_number,
        block_tone: sh.block_pin.tone,
        has_banner: sh.status_banner.is_some(),
    }
}

/// Structural signature of [`hpm_app_core::ReviewSlice`] fields that change Review A11y nodes
/// (excludes 1 Hz countdown seconds while TTL remains in the same state).
#[derive(PartialEq, Eq)]
struct ReviewA11ySignature {
    verdict: VerdictKind,
    has_active_ttl: bool,
    sign_gate_ready: bool,
    can_launch_wallet: bool,
    requires_caution: bool,
}

const fn review_a11y_signature(rev: &hpm_app_core::ReviewSlice) -> ReviewA11ySignature {
    ReviewA11ySignature {
        verdict: rev.verdict,
        has_active_ttl: rev.has_active_ttl,
        sign_gate_ready: rev.sign_gate.is_ready(),
        can_launch_wallet: rev.export_authorization.can_launch_wallet,
        requires_caution: rev.export_authorization.requires_caution_confirmation,
    }
}

/// Structural signature of [`hpm_app_core::SentinelSlice`] fields that change Sentinel A11y nodes
/// (excludes 1 Hz `HeartbeatStatus::Healthy { silence_secs }` ticking while heartbeat remains
/// in the same healthy/alert stage).
#[derive(PartialEq, Eq)]
struct SentinelA11ySignature {
    unresolved_count: u32,
    alerts_len: usize,
    paused_policy_count: usize,
    silenced_alert_count: usize,
    heartbeat_stage: u8,
}

fn sentinel_a11y_signature_cached(
    se: &hpm_app_core::SentinelSlice,
    cache: &SentinelSyncCache,
    sentinel_rev: u64,
) -> SentinelA11ySignature {
    use hpm_app_core::notify::{HeartbeatSilenceStage, HeartbeatStatus};

    let heartbeat_stage = match &se.heartbeat_status {
        None => 0,
        Some(HeartbeatStatus::Healthy { .. }) => 1,
        Some(HeartbeatStatus::EmitAlert { stage, .. }) => match stage {
            HeartbeatSilenceStage::TenMinutes => 2,
            HeartbeatSilenceStage::TwentyFourHours => 3,
        },
        Some(HeartbeatStatus::SilentUnwatched { stage, .. }) => match stage {
            HeartbeatSilenceStage::TenMinutes => 4,
            HeartbeatSilenceStage::TwentyFourHours => 5,
        },
    };
    let (paused_policy_count, silenced_alert_count) =
        if cache.valid && cache.synced_rev == sentinel_rev {
            (cache.paused_policy_count, cache.silenced_alert_count)
        } else {
            (
                se.policies.iter().filter(|p| p.paused).count(),
                se.alerts
                    .iter()
                    .filter(|a| a.silenced_until_unix_ms.is_some())
                    .count(),
            )
        };
    SentinelA11ySignature {
        unresolved_count: se.unresolved_count,
        alerts_len: se.alerts.len(),
        paused_policy_count,
        silenced_alert_count,
        heartbeat_stage,
    }
}

/// Build the `O(N)` Strata visibility, parent-child, and shared microbar scale index.
#[must_use]
pub fn build_strata_index(
    nodes: &[hpm_app_core::StrataNodeView],
    strata_rev: u64,
) -> StrataIndexCache {
    let mut parent_ids: HashSet<&str> = HashSet::with_capacity(nodes.len() / 2);
    let mut shared_max_bps: u32 = 100;
    for node in nodes {
        if let Some(pid) = node.parent_id.as_deref() {
            parent_ids.insert(pid);
        }
        let row_max = node
            .exit_gap_bps
            .max(node.earned_yield_bps.saturating_add(node.incentive_bps));
        if row_max > shared_max_bps {
            shared_max_bps = row_max;
        }
    }

    let mut visible_indices = Vec::with_capacity(nodes.len());
    let mut has_children = Vec::with_capacity(nodes.len());
    let mut collapsed_ids: HashSet<&str> = HashSet::new();
    for (idx, node) in nodes.iter().enumerate() {
        has_children.push(parent_ids.contains(node.id.as_str()));
        if !collapsed_ids.is_empty()
            && let Some(pid) = node.parent_id.as_deref()
            && collapsed_ids.contains(pid)
        {
            collapsed_ids.insert(node.id.as_str());
            continue;
        }
        if !node.expanded {
            collapsed_ids.insert(node.id.as_str());
        }
        visible_indices.push(idx);
    }

    StrataIndexCache {
        strata_rev,
        node_count: nodes.len(),
        first_id: nodes.first().map_or_default(|n| n.id.clone()),
        last_id: nodes.last().map_or_default(|n| n.id.clone()),
        visible_indices,
        has_children,
        shared_max_bps,
    }
}

/// Compute `(start_idx, end_idx, top_spacer_px, bottom_spacer_px)` for scroll-windowed table
/// virtualization with zero `as` casts.
#[must_use]
pub fn compute_virtual_window(
    total: usize,
    scroll_y: f32,
    viewport_h: f32,
    row_h: f32,
) -> (usize, usize, f32, f32) {
    if total == 0 {
        return (0, 0, 0.0, 0.0);
    }
    let safe_row_h = row_h.max(16.0);
    let safe_vp_h = viewport_h.max(safe_row_h);
    let first_visible =
        non_negative_f32_to_usize_floor(scroll_y / safe_row_h).min(total.saturating_sub(1));
    let visible_count = non_negative_f32_to_usize_floor(safe_vp_h / safe_row_h).saturating_add(2);
    let start = first_visible.saturating_sub(VIRTUAL_TABLE_OVERSCAN_ROWS);
    let end = first_visible
        .saturating_add(visible_count)
        .saturating_add(VIRTUAL_TABLE_OVERSCAN_ROWS)
        .min(total);
    let top_spacer = usize_to_f32(start) * safe_row_h;
    let bottom_spacer = usize_to_f32(total.saturating_sub(end)) * safe_row_h;
    (start, end, top_spacer, bottom_spacer)
}

/// Exact zero-`as` IEEE-754 floor conversion of a non-negative `f32` into `usize`.
#[must_use]
pub fn non_negative_f32_to_usize_floor(val: f32) -> usize {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let bits = val.to_bits();
    let exp_raw = (bits >> 23) & 0xFF;
    let Some(unbiased) = exp_raw.checked_sub(127) else {
        return 0;
    };
    let mantissa = (bits & 0x007F_FFFF) | 0x0080_0000;
    let raw_u32 = if unbiased <= 23 {
        mantissa >> (23 - unbiased)
    } else if unbiased < 31 {
        mantissa << (unbiased - 23)
    } else {
        u32::MAX
    };
    usize::try_from(raw_u32).unwrap_or(usize::MAX)
}

/// Exact zero-`as` conversion from `usize` to `f32` for layout heights/offsets.
#[must_use]
pub fn usize_to_f32(n: usize) -> f32 {
    let clamped = u32::try_from(n).unwrap_or(u32::MAX);
    let hi = u16::try_from(clamped >> 16).unwrap_or(u16::MAX);
    let lo = u16::try_from(clamped & 0xFFFF).unwrap_or(u16::MAX);
    f32::from(hi) * 65_536.0 + f32::from(lo)
}

/// Filter out descendants of collapsed Strata nodes in `O(N)` time (shared between UI and A11y tree for 1:1 parity!).
#[must_use]
#[cfg(test)]
pub fn visible_strata_nodes(
    nodes: &[hpm_app_core::StrataNodeView],
) -> Vec<&hpm_app_core::StrataNodeView> {
    let mut out = Vec::with_capacity(nodes.len());
    let mut collapsed_ids: HashSet<&str> = HashSet::new();
    for node in nodes {
        if !collapsed_ids.is_empty()
            && let Some(pid) = node.parent_id.as_deref()
            && collapsed_ids.contains(pid)
        {
            collapsed_ids.insert(node.id.as_str());
            continue;
        }
        if !node.expanded {
            collapsed_ids.insert(node.id.as_str());
        }
        out.push(node);
    }
    out
}

// Keep at most one short line of the actual editor text. The core may have reset its
// Score buffer independently. An edit, snippet insertion or editor replacement must
// refresh or discard this line before subsequent navigation.
struct ScoreCursorLine {
    index: usize,
    start: usize,
    text: String,
}

impl ScoreCursorLine {
    fn offset(&self, column: usize) -> usize {
        let col_utf16 = if self.text.is_ascii() {
            column.min(self.text.len())
        } else {
            self.text.chars().take(column).map(char::len_utf16).sum()
        };
        self.start.saturating_add(col_utf16)
    }
}

fn editor_offset(
    pos: text_editor::Position,
    full_text: &str,
    cached: &mut Option<ScoreCursorLine>,
) -> usize {
    *cached = None;
    let mut utf16 = 0_usize;
    for (idx, line) in full_text.split('\n').enumerate() {
        if idx == pos.line {
            if line.len() <= 4096 {
                *cached = Some(ScoreCursorLine {
                    index: idx,
                    start: utf16,
                    text: line.to_owned(),
                });
            }
            let col_utf16 = if line.is_ascii() {
                pos.column.min(line.len())
            } else {
                line.chars().take(pos.column).map(char::len_utf16).sum()
            };
            return utf16.saturating_add(col_utf16);
        }
        let line_utf16 = if line.is_ascii() {
            line.len()
        } else {
            line.encode_utf16().count()
        };
        utf16 = utf16.saturating_add(line_utf16).saturating_add(1);
    }
    utf16
}

fn step_index(current: usize, len: usize, delta: i8) -> usize {
    if len == 0 {
        return 0;
    }
    let step = usize::from(delta.unsigned_abs());
    if delta < 0 {
        current.saturating_sub(step)
    } else {
        current.saturating_add(step).min(len.saturating_sub(1))
    }
}

fn synthesize_history_csv(address: &str, points: &[hpm_app_core::HistoryPointView]) -> String {
    const CSV_HEADER: &str = "address,date_utc,mark_raw,realizable_raw,exit_gap_bps\r\n";
    let per_row_est = address.len().saturating_add(48);
    let mut csv = String::with_capacity(
        CSV_HEADER
            .len()
            .saturating_add(points.len().saturating_mul(per_row_est)),
    );
    csv.push_str(CSV_HEADER);
    for pt in points {
        csv.push_str(address);
        csv.push(',');
        csv.push_str(&pt.date_label);
        csv.push(',');
        if let Some(v) = pt.mark_raw {
            let _ = write!(csv, "{v}");
        }
        csv.push(',');
        if let Some(v) = pt.realizable_raw {
            let _ = write!(csv, "{v}");
        }
        csv.push(',');
        if let Some(v) = pt.exit_gap_bps {
            let _ = write!(csv, "{v}");
        }
        csv.push_str("\r\n");
    }
    csv
}

/// Borrowed point view with fields in exact alphabetical order so direct streaming serialization
/// matches `serde_json::json!` (`BTreeMap` key order) byte-for-byte with zero intermediate DOM.
#[derive(serde::Serialize)]
struct HistoryPointExport<'a> {
    date_label: &'a str,
    exit_gap_bps: Option<u32>,
    mark_display: &'a str,
    mark_raw: Option<i128>,
    realizable_display: &'a str,
    realizable_raw: Option<i128>,
    timestamp_unix_ms: u64,
}

struct HistoryPointsExport<'a>(&'a [hpm_app_core::HistoryPointView]);

impl serde::Serialize for HistoryPointsExport<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq as _;

        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for pt in self.0 {
            let view = HistoryPointExport {
                date_label: pt.date_label.as_str(),
                exit_gap_bps: pt.exit_gap_bps,
                mark_display: pt.mark_display.as_str(),
                mark_raw: pt.mark_raw,
                realizable_display: pt.realizable_display.as_str(),
                realizable_raw: pt.realizable_raw,
                timestamp_unix_ms: pt.timestamp_unix_ms,
            };
            seq.serialize_element(&view)?;
        }
        seq.end()
    }
}

/// Borrowed export payload with keys in exact alphabetical order matching `serde_json::json!`.
#[derive(serde::Serialize)]
struct HistoryExportPayload<'a> {
    address: &'a str,
    mwr_bps: i64,
    points: HistoryPointsExport<'a>,
    snapshot_pin: &'a str,
    twr_bps: i64,
    window_days: u16,
}

fn synthesize_history_json(address: &str, hi: &hpm_app_core::HistorySlice) -> String {
    let payload = HistoryExportPayload {
        address,
        mwr_bps: hi.mwr_bps,
        points: HistoryPointsExport(&hi.points),
        snapshot_pin: hi.snapshot_pin_label.as_str(),
        twr_bps: hi.twr_bps,
        window_days: hi.window_days,
    };
    serde_json::to_string_pretty(&payload).unwrap_or_default()
}

fn sanitize_id_segment(raw: &str) -> String {
    if raw.is_empty() {
        return "item".to_owned();
    }
    let mut s = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            s.push(c.to_ascii_lowercase());
        } else {
            s.push('-');
        }
    }
    s
}

#[cfg(test)]
mod navigation_sync_tests {
    use hpm_app_core::{DispatchOutput, ViewModelSnapshot};

    use super::{
        AppCommand, AppCore, AppEffect, DirtySlices, HpmDesktopApp, TestHarnessConfig,
        sync_dirty_slices,
    };

    fn dispatch_and_compare(app: &mut HpmDesktopApp, cmd: AppCommand) {
        let mut full = app.snapshot.clone();
        let _ = app.dispatch_core(cmd);
        let core = app.core.lock();
        let src = core.snapshot();
        let out = DispatchOutput {
            dirty: app.last_dirty,
            effects: Vec::new(),
            revision: src.revision,
        };
        sync_dirty_slices(&mut full, src, &out, false);
        assert_eq!(app.snapshot, full);
        assert_eq!(app.snapshot.score, src.score);
    }

    #[test]
    fn navigation_and_edits_match_full_snapshots() {
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        let source = "position \"p\" {\n  \n}\n# 🧊 notes\n";
        let edit = AppCommand::EditHclBuffer {
            buffer: source.to_owned(),
            cursor_utf16: 0,
        };
        dispatch_and_compare(&mut app, edit.clone());
        assert_ne!(app.snapshot.score.analysis.diagnostics, []);
        let diagnostics = app.snapshot.score.analysis.diagnostics.as_ptr();
        let top_level = app.snapshot.score.analysis.completions.clone();
        let in_block = AppCommand::MoveHclCursor {
            cursor_utf16: "position \"p\" {\n  ".len(),
        };
        dispatch_and_compare(&mut app, in_block.clone());
        assert_ne!(app.snapshot.score.analysis.completions, top_level);
        for cmd in [
            in_block, // no-op
            AppCommand::MoveHclCursor {
                cursor_utf16: source.encode_utf16().count() - 1,
            },
            AppCommand::SelectHistoryPoint { index: Some(1) },
            AppCommand::FocusScoreLine { line: 2 },
            AppCommand::FocusScoreLine { line: u32::MAX },
            AppCommand::FocusScoreLine { line: 0 },
        ] {
            dispatch_and_compare(&mut app, cmd);
            assert_eq!(
                app.snapshot.score.analysis.diagnostics.as_ptr(),
                diagnostics
            );
        }
        dispatch_and_compare(&mut app, edit); // Same text still advances the document version.
        dispatch_and_compare(
            &mut app,
            AppCommand::EditHclBuffer {
                buffer: hpm_app_core::fixtures::SAMPLE_HCL_STRATEGY.to_owned(),
                cursor_utf16: 0,
            },
        );
        assert_eq!(app.snapshot.score.analysis.diagnostics, []);
        dispatch_and_compare(&mut app, AppCommand::FocusScoreLine { line: 3 });
        dispatch_and_compare(&mut app, AppCommand::ExitDemoMode);
    }

    #[test]
    fn selecting_a_saga_preserves_records_and_matches_full_snapshots() {
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        let records = app.snapshot.saga.sagas.as_ptr();
        let first = app.snapshot.saga.sagas.first().map(|s| s.saga_id.clone());
        assert!(first.is_some());
        for saga_id in [None, first.clone(), first, Some("missing".to_owned()), None] {
            dispatch_and_compare(&mut app, AppCommand::SelectSaga { saga_id });
            assert_eq!(app.snapshot.saga.sagas.as_ptr(), records);
            assert_eq!(app.snapshot.saga, app.core.lock().snapshot().saga);
        }
    }

    #[test]
    fn a_stale_or_unexpected_selection_restores_the_full_saga_slice() {
        let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
        let mut before = core.snapshot().clone();
        let out = core.dispatch(AppCommand::SelectSaga {
            saga_id: Some("missing".to_owned()),
        });
        let src = core.snapshot();
        assert_eq!(out.dirty.mask, DirtySlices::SAGA);
        before.saga.in_transit_usdc_display.push_str(" stale");
        let check = |invalidate: fn(&mut ViewModelSnapshot, &mut DispatchOutput)| {
            let mut dst = before.clone();
            let mut output = out.clone();
            invalidate(&mut dst, &mut output);
            sync_dirty_slices(&mut dst, src, &output, true);
            assert_eq!(&dst, src);
        };
        check(|dst, _| dst.revision = u64::MAX);
        check(|dst, _| dst.slice_revs.saga_rev = u64::MAX);
        check(|dst, _| dst.saga.sagas.clear());
        check(|_, out| {
            out.effects
                .push(AppEffect::CancelRequest { request_seq: 1 });
        });
        check(|_, out| out.dirty.mark(DirtySlices::SHELL));
        sync_dirty_slices(&mut before, src, &out, false);
        assert_eq!(&before, src);
    }

    #[test]
    fn stale_or_unexpected_dispatch_restores_the_full_score() {
        let mut core = AppCore::new(TestHarnessConfig::default());
        let _ = core.dispatch(AppCommand::EditHclBuffer {
            buffer: "position \"p\" {}".to_owned(),
            cursor_utf16: 0,
        });
        let mut before = core.snapshot().clone();
        let out = core.dispatch(AppCommand::FocusScoreLine { line: 2 });
        let src = core.snapshot();
        assert_ne!(src.score.analysis.diagnostics, []);
        // Only a full copy can repair the missing diagnostics.
        before.score.analysis.diagnostics.clear();
        let check = |invalidate: fn(&mut ViewModelSnapshot, &mut DispatchOutput)| {
            let mut dst = before.clone();
            let mut output = out.clone();
            invalidate(&mut dst, &mut output);
            sync_dirty_slices(&mut dst, src, &output, true);
            assert_eq!(&dst, src);
        };
        check(|dst, _| dst.revision = 0);
        check(|dst, _| dst.slice_revs.score_rev = 0);
        check(|dst, _| dst.score.document_version = 0);
        check(|dst, _| dst.score.file_path.clear());
        check(|dst, _| dst.score.analysis.source_blake3_hex.clear());
        check(|_, out| {
            out.effects
                .push(AppEffect::CancelRequest { request_seq: 1 });
        });
        check(|_, out| out.dirty.mark(DirtySlices::HISTORY));

        let mut saturated = src.clone();
        saturated.revision = u64::MAX;
        before.revision = u64::MAX - 1;
        let out = DispatchOutput {
            revision: u64::MAX,
            ..out
        };
        sync_dirty_slices(&mut before, &saturated, &out, true);
        assert_eq!(before, saturated);
    }
}

#[cfg(test)]
mod history_export_parity_tests {
    use std::fmt::Write as _;

    use hpm_app_core::{HistoryPointView, HistoryQueryStatus, HistorySlice};

    use super::{sanitize_id_segment, synthesize_history_csv, synthesize_history_json};

    fn reference_csv(address: &str, points: &[HistoryPointView]) -> String {
        let mut csv = String::from("address,date_utc,mark_raw,realizable_raw,exit_gap_bps\r\n");
        for pt in points {
            let mark = pt.mark_raw.map_or_else(String::new, |v| v.to_string());
            let real = pt
                .realizable_raw
                .map_or_else(String::new, |v| v.to_string());
            let gap = pt.exit_gap_bps.map_or_else(String::new, |v| v.to_string());
            let _ = write!(csv, "{address},{},{mark},{real},{gap}\r\n", pt.date_label);
        }
        csv
    }

    fn reference_json(address: &str, hi: &HistorySlice) -> String {
        serde_json::to_string_pretty(&serde_json::json!({
            "address": address,
            "window_days": hi.window_days,
            "snapshot_pin": hi.snapshot_pin_label,
            "twr_bps": hi.twr_bps,
            "mwr_bps": hi.mwr_bps,
            "points": hi.points,
        }))
        .unwrap_or_default()
    }

    fn make_history_slice(points: Vec<HistoryPointView>) -> HistorySlice {
        HistorySlice {
            queried_address: "0x0000000000000000000000000000000000000001".to_owned(),
            completed_address: Some("0x0000000000000000000000000000000000000001".to_owned()),
            query_status: HistoryQueryStatus::Loaded,
            is_fixture_data: true,
            window_days: 90,
            backfill_completed: 3,
            backfill_total: 3,
            twr_bps: -412,
            twr_display: "\u{2212}4.12%".to_owned(),
            mwr_bps: 1285,
            mwr_display: "+12.85%".to_owned(),
            snapshot_pin_label: "base#54218400 \"pin\" \\ \n €".to_owned(),
            points,
            selected_point_index: None,
            export_ready: true,
        }
    }

    #[test]
    fn history_csv_and_json_match_reference_byte_for_byte_with_special_chars_and_gaps() {
        let mut points = vec![
            HistoryPointView {
                timestamp_unix_ms: 1_700_000_000_000,
                date_label: "2026-11-28, \"quoted\"\n\\line".to_owned(),
                mark_raw: Some(-123_456_789_012_345_i128),
                realizable_raw: Some(0),
                mark_display: "\u{2212}1,234.56 USDC \"mark\" \\ \n 日本語".to_owned(),
                realizable_display: "0.00 €".to_owned(),
                exit_gap_bps: Some(0),
            },
            HistoryPointView {
                timestamp_unix_ms: 1_700_086_400_000,
                date_label: "2026-11-29".to_owned(),
                mark_raw: None,
                realizable_raw: None,
                mark_display: "Unpriced".to_owned(),
                realizable_display: "Unpriced".to_owned(),
                exit_gap_bps: None,
            },
        ];
        for idx in 0..1_024_u64 {
            let signed = i128::from(idx) * 1_000_000 - 500_000_000;
            points.push(HistoryPointView {
                timestamp_unix_ms: 1_700_100_000_000 + idx * 3_600_000,
                date_label: format!("2026-12-{idx:04}"),
                mark_raw: Some(signed),
                realizable_raw: Some(signed - 4_200),
                mark_display: format!("{signed} USDC"),
                realizable_display: format!("{} USDC", signed - 4_200),
                exit_gap_bps: u32::try_from(idx % 250).ok(),
            });
        }

        let hi = make_history_slice(points);
        let addr = "0xAbC,\"quote\"\\\n日本語";

        assert_eq!(
            synthesize_history_csv(addr, &hi.points),
            reference_csv(addr, &hi.points)
        );
        assert_eq!(
            synthesize_history_json(addr, &hi),
            reference_json(addr, &hi)
        );

        let empty = make_history_slice(Vec::new());
        assert_eq!(
            synthesize_history_csv("0x01", &empty.points),
            reference_csv("0x01", &empty.points)
        );
        assert_eq!(
            synthesize_history_json("0x01", &empty),
            reference_json("0x01", &empty)
        );

        // Full 128-bit wei values beyond i64 range serialize cleanly without Value DOM panic.
        let wide_i128 = make_history_slice(vec![HistoryPointView {
            timestamp_unix_ms: 1_700_000_000_000,
            date_label: "2026-11-30".to_owned(),
            mark_raw: Some(-123_456_789_012_345_678_901_234_567_890_i128),
            realizable_raw: Some(987_654_321_098_765_432_109_876_543_210_i128),
            mark_display: "wide".to_owned(),
            realizable_display: "wide".to_owned(),
            exit_gap_bps: Some(12),
        }]);
        let wide_json = synthesize_history_json("0x01", &wide_i128);
        assert!(wide_json.contains("-123456789012345678901234567890"));
        assert!(wide_json.contains("987654321098765432109876543210"));
        assert_eq!(
            synthesize_history_csv("0x01", &wide_i128.points),
            reference_csv("0x01", &wide_i128.points)
        );
    }

    #[test]
    fn sanitize_id_segment_matches_reference() {
        for raw in ["", "A_b-9", "Hello World!", "0xDEAD/beef:1", "日本語_OK"] {
            let expected_raw: String = raw
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect();
            let expected = if expected_raw.is_empty() {
                "item".to_owned()
            } else {
                expected_raw
            };
            assert_eq!(sanitize_id_segment(raw), expected);
        }
    }

    #[test]
    fn incremental_sync_matches_core_snapshot_bit_exact_across_all_hot_commands() {
        use hpm_app_core::{AppCommand, PanelVisibility, TestHarnessConfig};
        use hpm_desktop_ui::filter_palette_entries;
        use iced::widget::text_editor;

        use super::{DesktopMessage, HpmDesktopApp, MAX_PALETTE_RESULTS};

        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        let assert_snapshot_exact = |app: &HpmDesktopApp, label: &str| {
            let core_snap = app.core.lock().snapshot().clone();
            assert_eq!(
                app.snapshot, core_snap,
                "incremental snapshot diverged from authoritative AppCore after {label}"
            );
        };

        assert_snapshot_exact(&app, "initial boot");

        // 1. Steady-state 1 Hz ticks (TTL countdown + healthy heartbeat).
        let base_ms = app.snapshot.shell.now_unix_ms;
        for step in 1_u64..=5 {
            let _ = app.dispatch_core(AppCommand::Tick {
                now_unix_ms: base_ms.saturating_add(step.saturating_mul(1_000)),
            });
            assert_snapshot_exact(&app, "steady-state Tick");
        }

        // 2. Policy pause & alert silence expiry boundary ticks (1ms before AND exact expiry!).
        if let Some(policy_id) = app
            .snapshot
            .sentinel
            .policies
            .first()
            .map(|p| p.policy_id.clone())
        {
            let _ = app.dispatch_core(AppCommand::PauseAutomationPolicy {
                policy_id: policy_id.clone(),
                position_id: None,
                pause_ttl_secs: 60,
            });
            assert_snapshot_exact(&app, "PauseAutomationPolicy");
            let pause_until = app.snapshot.shell.now_unix_ms.saturating_add(10_000);
            let _ = app.dispatch_core(AppCommand::PolicyPauseConfirmed {
                policy_id,
                position_id: None,
                paused_until_unix_ms: pause_until,
            });
            assert_snapshot_exact(&app, "PolicyPauseConfirmed");
            let _ = app.dispatch_core(AppCommand::Tick {
                now_unix_ms: pause_until.saturating_sub(1),
            });
            assert_snapshot_exact(&app, "Tick 1ms before policy pause expiry");
            let _ = app.dispatch_core(AppCommand::Tick {
                now_unix_ms: pause_until,
            });
            assert_snapshot_exact(&app, "Tick at exact policy pause expiry");
        }
        if let Some(alert_id) = app
            .snapshot
            .sentinel
            .alerts
            .iter()
            .find(|a| !a.resolved)
            .map(|a| a.event_id.clone())
        {
            let _ = app.dispatch_core(AppCommand::SilenceSentinelAlert {
                event_id: alert_id,
                duration_secs: 30,
            });
            assert_snapshot_exact(&app, "SilenceSentinelAlert");
            let silence_exp = app
                .snapshot
                .sentinel
                .alerts
                .iter()
                .filter_map(|a| a.silenced_until_unix_ms)
                .min();
            if let Some(exp) = silence_exp {
                let _ = app.dispatch_core(AppCommand::Tick {
                    now_unix_ms: exp.saturating_sub(1),
                });
                assert_snapshot_exact(&app, "Tick 1ms before alert silence expiry");
                let _ = app.dispatch_core(AppCommand::Tick { now_unix_ms: exp });
                assert_snapshot_exact(&app, "Tick at exact alert silence expiry");
            }
        }

        // 3. BlockHeadObserved, RecordHeartbeat, ToggleWakeOnHandledGuardian.
        let now = app.snapshot.shell.now_unix_ms.saturating_add(1_000);
        let feed_chain = app
            .snapshot
            .sentinel
            .feeds
            .first()
            .map_or(8453, |f| f.chain_id);
        let _ = app.dispatch_core(AppCommand::BlockHeadObserved {
            chain_id: feed_chain,
            block_number: 55_000_001,
            block_hash: format!("0x{:064x}", 1_u64),
            observed_at_unix_ms: now,
            lag_ms: 1_800,
        });
        assert_snapshot_exact(&app, "BlockHeadObserved matching feed");
        let _ = app.dispatch_core(AppCommand::RecordHeartbeat {
            observed_at_unix_ms: now,
        });
        assert_snapshot_exact(&app, "RecordHeartbeat");
        let _ = app.dispatch_core(AppCommand::ToggleWakeOnHandledGuardian);
        assert_snapshot_exact(&app, "ToggleWakeOnHandledGuardian");

        // 4. Scalar selection & toggle commands across History, Strata, RailMap, Sagas.
        let _ = app.update(DesktopMessage::SelectHistoryPoint(Some(0)));
        assert_snapshot_exact(&app, "SelectHistoryPoint(Some(0))");
        let _ = app.update(DesktopMessage::SelectHistoryPoint(None));
        assert_snapshot_exact(&app, "SelectHistoryPoint(None)");

        if let Some(node_id) = app.snapshot.strata.nodes.first().map(|n| n.id.clone()) {
            let _ = app.update(DesktopMessage::SelectStrataNode(node_id.clone()));
            assert_snapshot_exact(&app, "SelectStrataNode");
            let _ = app.update(DesktopMessage::ToggleStrataNode(node_id.clone()));
            assert_snapshot_exact(&app, "ToggleStrataNode collapse");
            let _ = app.update(DesktopMessage::ToggleStrataNode(node_id));
            assert_snapshot_exact(&app, "ToggleStrataNode expand");
        }

        if let Some(rail_id) = app.snapshot.rail_map.nodes.first().map(|n| n.id.clone()) {
            let _ = app.update(DesktopMessage::SelectRailNode(rail_id));
            assert_snapshot_exact(&app, "SelectRailNode");
        }

        if let Some(saga_id) = app.snapshot.saga.sagas.first().map(|s| s.saga_id.clone()) {
            let _ = app.update(DesktopMessage::SelectSaga(Some(saga_id)));
            assert_snapshot_exact(&app, "SelectSaga(Some)");
            let _ = app.update(DesktopMessage::SelectSaga(None));
            assert_snapshot_exact(&app, "SelectSaga(None)");
        }

        // 5. Strategy Score zero-copy Scroll, Move, FocusScoreLine & UpdateDigestInput.
        let _ = app.update(DesktopMessage::ScoreEditorAction(
            text_editor::Action::Scroll { lines: 4 },
        ));
        assert_snapshot_exact(&app, "ScoreEditorAction::Scroll");
        let _ = app.update(DesktopMessage::ScoreEditorAction(
            text_editor::Action::Move(text_editor::Motion::Down),
        ));
        assert_snapshot_exact(&app, "ScoreEditorAction::Move(Down)");
        let _ = app.update(DesktopMessage::FocusScoreLine(2));
        assert_snapshot_exact(&app, "FocusScoreLine(2)");
        let _ = app.dispatch_core(AppCommand::UpdateDigestInput {
            input: "Ab12!#9f".to_owned(),
        });
        assert_snapshot_exact(&app, "UpdateDigestInput");

        // 6. Command Palette cached navigation matches uncached catalog count.
        let _ = app.dispatch_core(AppCommand::SetCommandPalette {
            visibility: PanelVisibility::Open,
        });
        let uncached_count = filter_palette_entries(
            &crate::shell::build_palette_entries(&app),
            &app.snapshot.shell.command_palette_query,
        )
        .len()
        .min(MAX_PALETTE_RESULTS);
        let _ = app.update(DesktopMessage::PaletteMoveSelection(1));
        assert_eq!(
            app.palette_selected_index,
            usize::from(uncached_count > 1),
            "cached palette navigation must match uncached entry count"
        );
    }
}

#[cfg(test)]
mod fleet_freeze_tests {
    use super::{
        AppCommand, DEFAULT_API_BASE_URL, DesktopMessage, FetchedLiveSnapshot, FleetSortBy,
        HpmDesktopApp, LiveSnapshotPayload, PrivacyMode, Route, TestHarnessConfig,
        project_fleet_gap_dots,
    };

    fn demo() -> HpmDesktopApp {
        HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false)
    }

    fn assert_projection(app: &HpmDesktopApp) {
        let expected = project_fleet_gap_dots(
            app.visible_fleet_rows(),
            app.fleet_selected_row_id.as_deref(),
        );
        assert_eq!(
            app.cached_fleet_gap_projection()
                .map(|p| (p.dots, p.counts, p.selected_idx)),
            Some((
                expected.dots.as_slice(),
                expected.counts,
                expected.selected_idx
            ))
        );
    }

    fn numbered_snapshot(count: u32) -> LiveSnapshotPayload {
        let mut next = snapshot("Original", 30);
        let template = next.fleet_rows.pop().expect("one row");
        next.fleet_rows = (0..count)
            .map(|i| {
                let mut row = template.clone();
                row.id = format!("row{i}");
                row.ice_realizable_raw -= i128::from(i) * 1_000_000;
                row
            })
            .collect();
        next
    }

    #[test]
    fn thaw_and_refreeze_publish_the_partial_page_and_step_back_from_it() {
        for frozen in [false, true] {
            let mut app = live();
            complete(&mut app, 2, Some([1; 20]), numbered_snapshot(101));
            let _ = app.update(DesktopMessage::SelectFleetRow("row100".into()));
            let _ = app.update(DesktopMessage::SetFleetStillWater(true));
            complete(&mut app, 3, Some([1; 20]), numbered_snapshot(21));
            assert!(accessible_value(&app, "hpm.fleet.row.row100").is_some());
            let _ = app.update(DesktopMessage::SetFleetStillWater(frozen));
            assert!(accessible_value(&app, "hpm.fleet.row.row100").is_none());
            assert!(accessible_value(&app, "hpm.fleet.row.row20").is_some());
            assert!(accessible_value(&app, "hpm.fleet.row.row19").is_none());
            let _ = app.update(DesktopMessage::FleetWindowStep(-20));
            assert_eq!(app.fleet_window_start, 0);
            assert!(accessible_value(&app, "hpm.fleet.row.row0").is_some());
            assert!(accessible_value(&app, "hpm.fleet.row.row20").is_none());
            assert_projection(&app);
        }
    }

    #[test]
    fn reuse_the_published_window_only_for_offscreen_changes() {
        for frozen in [false, true] {
            let mut app = live();
            complete(&mut app, 2, Some([1; 20]), numbered_snapshot(21));
            let _ = app.update(DesktopMessage::SetFleetStillWater(true));
            let mut next = numbered_snapshot(21);
            next.fleet_rows.last_mut().expect("last row").exit_gap_bps = 300;
            complete(&mut app, 3, Some([1; 20]), next.clone());
            let rev = app.accesskit_bridge.revision();
            let _ = app.update(DesktopMessage::SetFleetStillWater(frozen));
            app.sync_live_accesskit();
            assert_eq!(app.accesskit_bridge.revision(), rev);
            assert_eq!(app.fleet_gap_counts.critical, 1);
            assert_projection(&app);

            let _ = app.update(DesktopMessage::SetFleetStillWater(true));
            next.fleet_rows.first_mut().expect("first row").exit_gap_bps = 310;
            complete(&mut app, 4, Some([1; 20]), next);
            let rev = app.accesskit_bridge.revision();
            let _ = app.update(DesktopMessage::SetFleetStillWater(frozen));
            assert_eq!(app.accesskit_bridge.revision(), rev + 1);
            assert!(
                accessible_value(&app, "hpm.fleet.row.row0")
                    .expect("updated row")
                    .ends_with("310 bps")
            );
            assert_projection(&app);
        }
    }

    #[test]
    fn freeze_borrows_then_moves_the_original_rows_only_once() {
        let mut app = demo();
        let original = app.snapshot.fleet.rows.clone();
        let rows = app.snapshot.fleet.rows.as_ptr();
        let dots = app.fleet_gap_dots.as_ptr();
        let second = original.get(1).expect("fixture needs two rows");
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.update(DesktopMessage::ToggleTheme);
        assert_eq!(app.visible_fleet_rows().as_ptr(), rows);
        assert_eq!(app.snapshot.fleet.rows.as_ptr(), rows);
        assert_eq!(app.fleet_gap_dots.as_ptr(), dots);
        let _ = app.update(DesktopMessage::SetFleetStillWater(false));
        assert_eq!(app.fleet_gap_dots.as_ptr(), dots);

        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.update(DesktopMessage::FleetSearchChanged("absent-position".into()));
        assert_eq!(app.snapshot.fleet.rows.as_slice(), []);
        let _ = app.update(DesktopMessage::SelectFleetRow(second.id.clone()));
        assert_eq!(app.fleet_gap_selected_idx, Some(1));
        assert_projection(&app);
        let _ = app.update(DesktopMessage::FleetSearchChanged(String::new()));
        let _ = app.update(DesktopMessage::FleetChainFilter(Some(second.chain.clone())));
        let _ = app.update(DesktopMessage::FleetSort(FleetSortBy::ExitGapDesc));
        let _ = app.update(DesktopMessage::FleetSort(FleetSortBy::LabelAsc));
        assert_eq!(app.fleet_pending_moves, 2);
        assert_eq!(app.visible_fleet_rows(), original);
        assert_eq!(app.visible_fleet_rows().as_ptr(), rows);
        assert_eq!(app.fleet_gap_dots.as_ptr(), dots);
        assert_projection(&app);

        let _ = app.update(DesktopMessage::FlushFleetPendingMoves);
        let mut reference = demo();
        let _ = reference.update(DesktopMessage::FleetChainFilter(Some(second.chain.clone())));
        let _ = reference.update(DesktopMessage::FleetSort(FleetSortBy::LabelAsc));
        assert_eq!(app.visible_fleet_rows(), reference.visible_fleet_rows());
        assert_eq!(app.fleet_pending_moves, 0);
        assert_eq!(app.fleet_pending_sort, None);
        assert_projection(&app);
    }

    #[test]
    fn refreeze_uses_the_latest_snapshot_and_repairs_stale_projections() {
        let mut app = demo();
        app.fleet_gap_cached_rev = app.fleet_gap_cached_rev.wrapping_sub(1);
        assert!(app.cached_fleet_gap_projection().is_none());
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        assert_projection(&app);
        let _ = app.update(DesktopMessage::ToggleLocale);
        assert_ne!(app.visible_fleet_rows(), app.snapshot.fleet.rows);
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        assert_eq!(app.visible_fleet_rows(), app.snapshot.fleet.rows);
        let _ = app.update(DesktopMessage::SelectFleetRow("missing".into()));
        assert_eq!(app.fleet_gap_selected_idx, Some(0));
        assert_projection(&app);
        app.fleet_gap_dots.clear();
        let _ = app.update(DesktopMessage::FlushFleetPendingMoves);
        assert_projection(&app);
    }

    fn snapshot(label: &str, gap: u32) -> LiveSnapshotPayload {
        LiveSnapshotPayload {
            server_now_unix_ms: hpm_app_core::DEFAULT_FROZEN_CLOCK_MS,
            chain_id: 8453,
            chain_label: "Base".into(),
            block_number: 1,
            block_hash: format!("0x{:064x}", 1),
            sagas: Vec::new(),
            fleet_rows: vec![hpm_app_core::LiveFleetRowInput {
                id: "position".into(),
                label: label.into(),
                protocol: "aave-v3".into(),
                chain: "base".into(),
                firn_mark_raw: 50_000_000_000,
                ice_realizable_raw: 49_500_000_000,
                delta_24h_raw: 1_500_000,
                exit_gap_bps: gap,
                health_factor_bps: None,
                needs_attention: false,
                attention_reason: None,
                tone: hpm_app_core::StatusTone::Lagoon,
            }],
        }
    }

    fn saga_read() -> std::ops::Range<super::Instant> {
        let now = super::Instant::now();
        now..now
    }

    fn complete(
        app: &mut HpmDesktopApp,
        request_seq: u64,
        owner: Option<[u8; 20]>,
        payload: LiveSnapshotPayload,
    ) {
        let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
            source_generation: app.fleet_source_generation,
            request_seq,
            result: Ok(FetchedLiveSnapshot {
                owner,
                // Empty synthetic payloads model a positions-only refresh.
                saga_read: (!payload.sagas.is_empty()).then(saga_read),
                payload,
            }),
        });
    }

    fn live() -> HpmDesktopApp {
        let mut app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig::fixture_default(),
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        let _ = app.update(DesktopMessage::Navigate(Route::Fleet));
        complete(&mut app, 1, Some([1; 20]), snapshot("Original", 30));
        app
    }

    fn replacement() -> LiveSnapshotPayload {
        let mut next = snapshot("Replacement", 310);
        let row = next.fleet_rows.first_mut().expect("one position");
        row.id = "fresh".into();
        row.firn_mark_raw = 10_000_000_000;
        row.ice_realizable_raw = 9_690_000_000;
        next
    }

    // Check the actual published tree. Building a fresh one would hide a missed sync.
    fn accessible_value<'a>(app: &'a HpmDesktopApp, author: &str) -> Option<&'a str> {
        let bridge = &app.accesskit_bridge;
        let id = bridge.node_id_for_author(author)?;
        let (_, node) = bridge
            .latest_update()?
            .nodes
            .iter()
            .find(|(node_id, _)| *node_id == id)?;
        node.value()
    }

    fn assert_replacement(app: &HpmDesktopApp) {
        let row = app.visible_fleet_rows().first().expect("replacement");
        assert_eq!(row.id, "fresh");
        assert_eq!(row.realizable_raw, 9_690_000_000);
        assert_eq!(
            app.visible_fleet_rows(),
            app.core.lock().snapshot().fleet.rows
        );
        assert_eq!(accessible_value(app, "hpm.fleet.row.position"), None);
        assert_eq!(
            accessible_value(app, "hpm.fleet.row.fresh").expect("accessible replacement"),
            format!("{} · 310 bps", row.ice_realizable.display)
        );
        assert_eq!(
            app.tray_model().net_realizable_display,
            row.ice_realizable.display
        );
        assert_eq!(app.fleet_gap_selected_idx, Some(0));
        assert_projection(app);
    }

    #[test]
    fn owner_change_at_one_endpoint_releases_frozen_rows_even_if_live_rows_match() {
        let mut app = live();
        let generation = app.fleet_source_generation;
        let _ = app.update(DesktopMessage::FleetSearchChanged("Ori".into()));
        let _ = app.update(DesktopMessage::FleetSearchChanged("Original".into()));
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.update(DesktopMessage::SelectFleetRow("position".into()));
        let _ = app.update(DesktopMessage::FleetSearchChanged("Repl".into()));
        assert_eq!(app.live_fleet_rows(), []);
        let _ = app.update(DesktopMessage::FleetSort(FleetSortBy::LabelAsc));
        let next = replacement();
        complete(&mut app, 2, Some([1; 20]), next.clone());
        assert!(app.fleet_still_water_frozen);
        assert!(accessible_value(&app, "hpm.fleet.row.position").is_some());
        assert_eq!(app.fleet_gap_counts.nominal, 1);
        assert_eq!(app.fleet_pending_moves, 1);

        // Only the owner changes. The live revision can remain stable.
        complete(&mut app, 4, Some([2; 20]), next);
        assert!(!app.fleet_still_water_frozen);
        assert_eq!(app.fleet_pending_sort, None);
        assert_eq!(app.fleet_selected_row_id, None);
        assert_eq!(app.fleet_gap_counts.critical, 1);
        assert_replacement(&app);

        // An older success or failure cannot roll the account or connectivity back.
        let revision = app.snapshot.revision;
        complete(&mut app, 3, Some([1; 20]), snapshot("Old", 30));
        let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
            source_generation: generation,
            request_seq: 3,
            result: Err("late".into()),
        });
        assert_eq!(app.snapshot.revision, revision);
        assert_eq!(app.fleet_owner, Some([2; 20]));
        let _ = app.update(DesktopMessage::FleetSearchChanged(String::new()));
        assert_replacement(&app);
        let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
            source_generation: generation,
            request_seq: 5,
            result: Ok(FetchedLiveSnapshot {
                saga_read: Some(saga_read()),
                owner: Some([2; 20]),
                payload: snapshot("Latest", 20),
            }),
        });
        assert_eq!(
            app.visible_fleet_rows().first().expect("latest row").label,
            "Latest"
        );
        assert_projection(&app);
    }

    #[test]
    fn reconnect_after_the_selected_position_disappears_rejects_old_input() {
        let mut app = live();
        let previous = app.fleet_source_generation;
        let _ = app.update(DesktopMessage::SelectFleetRow("position".into()));
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let mut empty = snapshot("Original", 30);
        empty.fleet_rows.clear();
        complete(&mut app, 2, Some([1; 20]), empty);
        assert_eq!(app.live_fleet_rows(), []);
        assert!(accessible_value(&app, "hpm.fleet.row.position").is_some());

        let _ = app.dispatch_core(AppCommand::ConnectLiveBackend {
            api_base_url: "http://127.0.0.1:9123".into(),
        });
        assert!(app.fleet_awaiting_snapshot());
        assert_eq!(accessible_value(&app, "hpm.fleet.row.position"), None);
        assert_eq!(
            accessible_value(&app, "hpm.fleet.kpi-strip"),
            Some(super::FLEET_WAITING)
        );
        let _ = app.update(DesktopMessage::SelectFleetRow("position".into()));
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        assert_eq!(app.fleet_selected_row_id, None);
        assert!(!app.fleet_still_water_frozen);
        complete(&mut app, 1, None, replacement());
        assert_eq!(app.fleet_selected_row_id, None);
        assert!(!app.fleet_still_water_frozen);
        assert_replacement(&app);

        let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
            source_generation: previous,
            request_seq: 99,
            result: Ok(FetchedLiveSnapshot {
                saga_read: Some(saga_read()),
                owner: Some([1; 20]),
                payload: snapshot("Original", 30),
            }),
        });
        assert_eq!(app.fleet_owner, None);
        assert_replacement(&app);
    }

    fn assert_bridge_unavailable(app: &HpmDesktopApp) {
        assert_eq!(
            app.tray_model().active_saga_summary,
            super::BRIDGE_UNAVAILABLE
        );
        assert_eq!(
            accessible_value(app, "hpm.saga.pearl-chain"),
            Some(super::BRIDGE_UNAVAILABLE)
        );
        assert_eq!(
            app.accesskit_bridge
                .node_id_for_author("hpm.saga.bridge-checkpoint"),
            None
        );
        assert_eq!(app.fleet_transit_displays(), ["—", "—"]);
    }

    #[test]
    fn fleet_hides_unreplaced_bridge_amounts_across_accounts() {
        let mut old = snapshot("Original", 30);
        let mut saga = demo().snapshot.saga.sagas.pop().expect("fixture saga");
        saga.bridge_protocol = "Previous bridge".into();
        saga.state = hpm_app_core::BridgeSagaState::SourceConfirmed;
        saga.expected_amount_raw = 123_000_000;
        saga.actual_delivered_amount_raw = None;
        old.sagas.push(saga.clone());
        for reconnect in [false, true] {
            let mut app = live();
            let previous = app.fleet_source_generation;
            complete(&mut app, 2, Some([1; 20]), old.clone());
            let _ = app.update(DesktopMessage::SelectFleetRow("position".into()));
            let _ = app.update(DesktopMessage::SetFleetStillWater(true));
            complete(&mut app, 3, Some([1; 20]), replacement());
            assert_eq!(app.fleet_transit_displays(), ["123.00 USDC", "0.00 USDC"]);
            let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
            assert!(accessible_value(&app, "hpm.saga.bridge-checkpoint").is_some());
            assert!(
                app.tray_model()
                    .active_saga_summary
                    .contains("Previous bridge")
            );
            if reconnect {
                let _ = app.dispatch_core(AppCommand::ConnectLiveBackend {
                    api_base_url: "http://127.0.0.1:9123".into(),
                });
                assert_bridge_unavailable(&app);
                let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
                    source_generation: app.fleet_source_generation,
                    request_seq: 2,
                    result: Err("offline".into()),
                });
                complete(&mut app, 1, Some([1; 20]), old.clone());
                assert_eq!(
                    app.snapshot.shell.connectivity,
                    super::ConnectivityState::Offline503
                );
                assert_bridge_unavailable(&app);
            }
            complete(&mut app, 4, Some([2; 20]), replacement());
            assert_bridge_unavailable(&app);
            let _ = app.update(DesktopMessage::Navigate(Route::Fleet));
            assert_replacement(&app);
            let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
            let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
                source_generation: previous,
                request_seq: if reconnect { 99 } else { 3 },
                result: Ok(FetchedLiveSnapshot {
                    saga_read: Some(saga_read()),
                    owner: Some([1; 20]),
                    payload: old.clone(),
                }),
            });
            assert_bridge_unavailable(&app);
            let mut fresh = replacement();
            let mut current = saga.clone();
            current.bridge_protocol = "New bridge".into();
            current.state = hpm_app_core::BridgeSagaState::SettledReserved;
            current.actual_delivered_amount_raw = Some(110_000_000);
            fresh.sagas.push(current);
            complete(&mut app, 5, Some([2; 20]), fresh);
            assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
            assert!(app.tray_model().active_saga_summary.contains("New bridge"));
            assert!(accessible_value(&app, "hpm.saga.bridge-checkpoint").is_some());
        }
    }

    #[test]
    fn ownerless_refresh_cannot_keep_an_earlier_unidentified_bridge() {
        let mut app = live();
        let mut first = snapshot("Unidentified", 30);
        let mut saga = demo().snapshot.saga.sagas.pop().expect("fixture saga");
        saga.bridge_protocol = "Previous bridge".into();
        saga.state = hpm_app_core::BridgeSagaState::SettledReserved;
        saga.actual_delivered_amount_raw = Some(123_000_000);
        let id = saga.saga_id.clone();
        first.sagas.push(saga);
        complete(&mut app, 2, None, first);
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "123.00 USDC"]);
        // A mismatched amount leaves a diagnostic for this transfer.
        let _ = app.update(receipt(&id, app.saga_source_generation));
        assert!(
            app.snapshot
                .shell
                .status_banner
                .as_deref()
                .is_some_and(|s| s.contains(&id))
        );
        complete(&mut app, 3, None, replacement());
        assert_replacement(&app);
        assert_eq!(app.snapshot.shell.status_banner, None);
        assert_eq!(app.fleet_transit_displays(), ["—", "—"]);
        let _ = app.update(DesktopMessage::TogglePrivacy);
        let _ = app.update(DesktopMessage::ToggleLocale);
        let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
        assert_bridge_unavailable(&app);
    }

    fn settled_bridge() -> (LiveSnapshotPayload, String) {
        let mut payload = replacement();
        let mut saga = demo().snapshot.saga.sagas.pop().expect("fixture saga");
        let id = saga.saga_id.clone();
        saga.state = hpm_app_core::BridgeSagaState::SettledReserved;
        saga.actual_delivered_amount_raw = Some(110_000_000);
        saga.dst_block_hash = Some("block".into());
        saga.wave1_resim = None;
        payload.sagas.push(saga);
        (payload, id)
    }

    fn receipt(id: &str, generation: u64) -> DesktopMessage {
        DesktopMessage::SagaWave1ResimCompleted {
            generation,
            saga_id: id.to_owned(),
            result: Ok(super::Wave1ResimReceipt {
                dst_block_number: 4,
                dst_block_hash: "block".into(),
                simulated_input_amount_raw: 110_000_000,
                execution_id: "execution".into(),
                approval_digest: "digest".into(),
                market_drift_bps: 1,
                expires_at_unix_ms: u64::MAX,
            }),
        }
    }

    #[test]
    fn delayed_positions_must_not_republish_an_earlier_transfer_read() {
        use std::time::{Duration, Instant};

        let old = Instant::now();
        let current = old + Duration::from_secs(1);
        let fresh = current + Duration::from_secs(1);
        let sender = Some([1; 20]);
        let recipient = Some([2; 20]);
        let (reserved, _) = settled_bridge();
        for owner in [sender, recipient] {
            for empty in [false, true] {
                let mut app = live();
                let source_generation = app.fleet_source_generation;
                let reply =
                    |request_seq, owner, payload, saga_read| DesktopMessage::LiveSnapshotLoaded {
                        source_generation,
                        request_seq,
                        result: Ok(FetchedLiveSnapshot {
                            owner,
                            saga_read: Some(saga_read),
                            payload,
                        }),
                    };
                // Worker 3 reads transfers first but waits for positions. Both
                // addresses participate, so the wallet filter alone cannot help.
                let mut delayed = snapshot("Latest position", 50);
                if !empty {
                    let mut transfer = reserved.sagas.first().expect("reserved").clone();
                    transfer.state = hpm_app_core::BridgeSagaState::SourceConfirmed;
                    transfer.expected_amount_raw = 112_000_000;
                    transfer.actual_delivered_amount_raw = None;
                    delayed.sagas.push(transfer);
                }
                let _ = app.update(reply(2, sender, reserved.clone(), current..current));
                let _ = app.update(reply(3, owner, delayed, old..old));
                assert_eq!(
                    app.visible_fleet_rows().first().expect("position").label,
                    "Latest position"
                );
                assert_eq!(app.fleet_owner, owner);
                if owner == sender {
                    assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
                } else {
                    assert_eq!(app.fleet_transit_displays(), ["—"; 2]);
                    assert_eq!(app.snapshot.saga.sagas, []);
                }

                // An intersecting empty read cannot prove settlement.
                let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
                    source_generation: app.fleet_source_generation,
                    request_seq: 4,
                    result: Ok(FetchedLiveSnapshot {
                        owner,
                        saga_read: Some(old..fresh),
                        payload: replacement(),
                    }),
                });
                assert_eq!(app.fleet_transit_displays(), ["—"; 2]);
                let later = fresh + Duration::from_secs(1);
                let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
                    source_generation: app.fleet_source_generation,
                    request_seq: 5,
                    result: Ok(FetchedLiveSnapshot {
                        owner,
                        saga_read: Some(later..later),
                        payload: replacement(),
                    }),
                });
                assert_eq!(app.fleet_transit_displays(), ["0.00 USDC"; 2]);
            }
        }
    }

    #[test]
    fn conflicting_transfer_reads_wait_for_a_disjoint_read_to_restore_amounts() {
        use std::time::{Duration, Instant};

        let (reserved, id) = settled_bridge();
        let owner = Some([1; 20]);
        let mut app = live();
        let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
        let source_generation = app.fleet_source_generation;
        let base = Instant::now();
        let at = |offset| base + Duration::from_millis(offset);
        let reply = |request_seq, payload, start, end| DesktopMessage::LiveSnapshotLoaded {
            source_generation,
            request_seq,
            result: Ok(FetchedLiveSnapshot {
                owner,
                saga_read: Some(at(start)..at(end)),
                payload,
            }),
        };

        let _ = app.update(reply(2, reserved.clone(), 2, 4));
        let generation = app.saga_source_generation;
        // Equal data can be decoded at different times.
        let mut same = reserved.clone();
        let transfer = same.sagas.first_mut().expect("transfer");
        transfer.started_at_unix_ms += 1;
        transfer.updated_at_unix_ms += 1;
        let _ = app.update(reply(3, same, 1, 6));
        assert_eq!(app.saga_source_generation, generation);
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);

        let mut other = reserved.clone();
        other
            .sagas
            .first_mut()
            .expect("transfer")
            .actual_delivered_amount_raw = Some(99_000_000);
        let _ = app.update(reply(4, other, 5, 7));
        assert_bridge_unavailable(&app);
        // Neither a partial result nor another overlap restores disputed data.
        complete(&mut app, 5, owner, replacement());
        let _ = app.update(reply(6, reserved.clone(), 7, 8));
        assert_bridge_unavailable(&app);
        let _ = app.update(reply(7, reserved, 9, 10));
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
        let revision = app.snapshot.revision;
        let _ = app.update(receipt(&id, generation));
        assert_eq!(app.snapshot.revision, revision);
    }

    #[test]
    fn matching_reads_restore_totals_once_the_conflict_is_older() {
        use std::time::{Duration, Instant};

        let (reserved, id) = settled_bridge();
        let mut app = live();
        let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
        let base = Instant::now();
        let at = |offset| base + Duration::from_millis(offset);
        let source_generation = app.fleet_source_generation;
        let reply = |request_seq, payload, start, end| DesktopMessage::LiveSnapshotLoaded {
            source_generation,
            request_seq,
            result: Ok(FetchedLiveSnapshot {
                owner: Some([1; 20]),
                saga_read: Some(at(start)..at(end)),
                payload,
            }),
        };

        let _ = app.update(reply(2, reserved.clone(), 1, 4));
        let generation = app.saga_source_generation;
        let _ = app.update(reply(3, replacement(), 3, 6));
        assert_bridge_unavailable(&app);
        // A tie still admits the earlier transfer. A partial read proves nothing.
        let _ = app.update(reply(4, replacement(), 4, 7));
        complete(&mut app, 5, Some([1; 20]), replacement());
        assert_bridge_unavailable(&app);
        // Every read that could still be newest is empty.
        let _ = app.update(reply(6, replacement(), 5, 8));
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC"; 2]);

        let _ = app.update(reply(7, reserved.clone(), 6, 10));
        assert_bridge_unavailable(&app);
        let mut latest = reserved;
        let transfer = latest.sagas.first_mut().expect("transfer");
        transfer.started_at_unix_ms += 1;
        transfer.updated_at_unix_ms += 1;
        let _ = app.update(reply(8, latest.clone(), 9, 12));
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
        assert_eq!(app.snapshot.saga.sagas, latest.sagas);
        let revision = app.snapshot.revision;
        let _ = app.update(receipt(&id, generation));
        assert_eq!(app.snapshot.revision, revision);
    }

    #[test]
    fn nested_disagreement_cannot_replace_the_candidate_with_the_latest_status() {
        use std::time::{Duration, Instant};

        let (reserved, id) = settled_bridge();
        for conflict_end in [6, 10] {
            let mut app = live();
            let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
            let base = Instant::now();
            let at = |offset| base + Duration::from_millis(offset);
            let source_generation = app.fleet_source_generation;
            let reply = |request_seq, payload, start, end| DesktopMessage::LiveSnapshotLoaded {
                source_generation,
                request_seq,
                result: Ok(FetchedLiveSnapshot {
                    owner: Some([1; 20]),
                    saga_read: Some(at(start)..at(end)),
                    payload,
                }),
            };

            let _ = app.update(reply(2, replacement(), 1, 5));
            let generation = app.saga_source_generation;
            let _ = app.update(reply(3, reserved.clone(), 3, 10));
            assert_bridge_unavailable(&app);
            // Delayed positions can deliver a transfer read out of status order.
            let _ = app.update(reply(4, replacement(), 4, conflict_end));
            assert_bridge_unavailable(&app);
            let _ = app.update(reply(5, reserved.clone(), 6, 7));
            assert_bridge_unavailable(&app);
            let _ = app.update(reply(6, reserved.clone(), 7, 8));
            assert!(app.pending_sagas.is_none());
            if conflict_end == 10 {
                // Both conflicting statuses tie. Only a later read can resolve it.
                assert_bridge_unavailable(&app);
                let _ = app.update(reply(7, reserved.clone(), 11, 12));
            }
            assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
            let revision = app.snapshot.revision;
            let _ = app.update(receipt(&id, generation));
            assert_eq!(app.snapshot.revision, revision);
        }
    }

    #[test]
    fn partial_refresh_hides_empty_until_a_later_matching_read() {
        use std::time::{Duration, Instant};

        let mut app = live();
        let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
        let base = Instant::now();
        let at = |offset| base + Duration::from_millis(offset);
        let owner = Some([1; 20]);
        let source_generation = app.fleet_source_generation;
        let empty = |request_seq, start, end| DesktopMessage::LiveSnapshotLoaded {
            source_generation,
            request_seq,
            result: Ok(FetchedLiveSnapshot {
                owner,
                saga_read: Some(at(start)..at(end)),
                payload: replacement(),
            }),
        };
        let _ = app.update(empty(2, 3, 8));
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC"; 2]);
        complete(&mut app, 3, owner, replacement());
        assert_bridge_unavailable(&app);
        let _ = app.update(empty(4, 3, 9));
        assert_bridge_unavailable(&app);
        let _ = app.update(empty(5, 4, 10));
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC"; 2]);

        complete(&mut app, 6, owner, replacement());
        complete(&mut app, 7, Some([2; 20]), replacement());
        assert_bridge_unavailable(&app);
        assert!(app.pending_sagas.is_none());
    }

    #[test]
    fn only_a_newer_outstanding_refresh_can_use_the_pending_transfer_list() {
        use std::time::{Duration, Instant};

        let (reserved, _) = settled_bridge();
        for last in [4, 5] {
            let newer = last == 5;
            let mut app = live();
            let owner = Some([1; 20]);
            let source_generation = app.fleet_source_generation;
            let base = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .expect("earlier read");
            let at = |offset| base + Duration::from_millis(offset);
            let reply = |request_seq, payload, start, end| DesktopMessage::LiveSnapshotLoaded {
                source_generation,
                request_seq,
                result: Ok(FetchedLiveSnapshot {
                    owner,
                    saga_read: Some(at(start)..at(end)),
                    payload,
                }),
            };
            // Keep request 2 outstanding. It is already too old to be accepted.
            let tasks = app.execute_effects(
                (2..=last)
                    .map(|request_seq| super::AppEffect::RefreshPortfolioSnapshot { request_seq })
                    .collect(),
            );
            let _ = app.update(reply(3, replacement(), 1, 4));
            let _ = app.update(reply(4, reserved.clone(), 3, 7));
            assert_eq!(app.fleet_transit_displays(), ["—"; 2]);
            assert_eq!(app.pending_sagas.is_some(), newer);
            let _ = app.update(reply(2, replacement(), 3, 8));
            assert_eq!(app.fleet_transit_displays(), ["—"; 2]);
            if newer {
                let _ = app.update(reply(5, reserved.clone(), 5, 9));
            } else {
                let _ = app.update(reply(5, reserved.clone(), 10, 11));
            }
            assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
            assert!(app.pending_sagas.is_none());
            drop(tasks);
        }
    }

    #[test]
    fn unrelated_work_cannot_keep_an_unpublished_transfer_list_alive() {
        use std::time::{Duration, Instant};

        let (reserved, _) = settled_bridge();
        for (newer, switched) in [(false, false), (true, false), (true, true)] {
            let mut app = live();
            let source_generation = app.fleet_source_generation;
            let base = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .expect("earlier read");
            let at = |offset| base + Duration::from_millis(offset);
            let reply =
                |request_seq, owner, payload, start, end| DesktopMessage::LiveSnapshotLoaded {
                    source_generation,
                    request_seq,
                    result: Ok(FetchedLiveSnapshot {
                        owner: Some(owner),
                        saga_read: Some(at(start)..at(end)),
                        payload,
                    }),
                };
            let mut work = vec![super::AppEffect::RefreshPortfolioSnapshot { request_seq: 3 }];
            if newer {
                work.push(super::AppEffect::RefreshPortfolioSnapshot { request_seq: 4 });
            }
            work.push(super::AppEffect::FetchHistoryAnalytics {
                request_seq: 5,
                address: format!("0x{}", "01".repeat(20)),
                window_days: 30,
            });
            let tasks = app.execute_effects(work);
            let owner = if switched { [2; 20] } else { [1; 20] };
            let _ = app.update(reply(2, [1; 20], replacement(), 1, 4));
            let _ = app.update(reply(3, owner, reserved.clone(), 3, 7));
            assert_eq!(app.fleet_transit_displays(), ["—"; 2]);
            assert!(app.in_flight_requests.contains_key(&5));
            assert_eq!(app.pending_sagas.is_some(), newer && !switched);
            if newer {
                let _ = app.update(reply(4, owner, reserved.clone(), 5, 9));
                if switched {
                    assert_eq!(app.fleet_transit_displays(), ["—"; 2]);
                } else {
                    assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
                }
            }
            assert!(app.pending_sagas.is_none());
            drop(tasks);
        }
    }

    #[test]
    fn large_transfer_cleanup_is_bounded_and_emits_no_message() {
        use iced::futures::StreamExt;

        let (snapshot, _) = settled_bridge();
        let record = snapshot.sagas.first().expect("reserved transfer");
        let retire = |count| {
            super::PendingSagas {
                records: vec![record.clone(); count],
                conflict_end: super::Instant::now(),
            }
            .retire(iced::Task::none())
        };
        assert_eq!(retire(64).units(), 0);
        let busy = retire(1024);
        assert_eq!(busy.units(), 1);
        assert_eq!(retire(1024).units(), 0);
        drop(busy);

        let mut cleanup = iced_runtime::task::into_stream(retire(1024)).expect("cleanup");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        assert!(runtime.block_on(cleanup.next()).is_none());
        assert_eq!(retire(1024).units(), 1);
    }

    #[test]
    fn confirmed_empty_retires_transfers_and_recovers_after_a_source_change() {
        let (old, id) = settled_bridge();
        let original = Some([1; 20]);
        for (reconnect, owner) in [
            (false, original),
            (false, Some([2; 20])),
            (true, original),
            (false, None),
        ] {
            let mut app = live();
            complete(&mut app, 2, original, old.clone());
            let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
            let previous = app.saga_source_generation;
            let _ = app.update(DesktopMessage::ResimulateSagaWave1(id.clone()));
            if reconnect {
                let _ = app.dispatch_core(AppCommand::ConnectLiveBackend {
                    api_base_url: "http://127.0.0.1:9123".into(),
                });
            }

            let source_generation = app.fleet_source_generation;
            let empty = |source_generation, request_seq| DesktopMessage::LiveSnapshotLoaded {
                source_generation,
                request_seq,
                result: Ok(FetchedLiveSnapshot {
                    owner,
                    saga_read: Some(saga_read()),
                    payload: replacement(),
                }),
            };
            // A partial refresh is not evidence of settlement. An older empty list
            // cannot override it, even if it arrives on the current connection.
            complete(&mut app, 4, owner, replacement());
            let _ = app.update(empty(source_generation, 3));
            if reconnect || owner != original {
                assert_bridge_unavailable(&app);
            } else {
                assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
            }

            // Request 5 starts after the switch, unlike the stale request above.
            let _ = app.update(empty(app.fleet_source_generation, 5));
            assert_eq!(app.fleet_transit_displays(), ["0.00 USDC"; 2]);
            assert_eq!(
                app.tray_model().active_saga_summary,
                "No active cross-chain sagas"
            );
            assert_eq!(
                accessible_value(&app, "hpm.saga.pearl-chain"),
                Some("0 active sagas")
            );
            assert_eq!(accessible_value(&app, "hpm.saga.bridge-checkpoint"), None);
            let rev = app.snapshot.revision;
            let _ = app.update(DesktopMessage::PrepareSagaWave1Review(id.clone()));
            assert_eq!(app.snapshot.revision, rev);

            complete(&mut app, 6, owner, old.clone());
            let rev = app.snapshot.revision;
            let _ = app.update(receipt(&id, previous));
            assert_eq!(app.snapshot.revision, rev);
            assert!(accessible_value(&app, "hpm.saga.bridge-checkpoint").is_some());
        }
    }

    #[test]
    fn overlapping_pair_cannot_roll_back_an_owner_or_clear_new_bridge_data() {
        let (current, id) = settled_bridge();
        for result in [
            Err("late failure".into()),
            Ok(FetchedLiveSnapshot {
                owner: Some([1; 20]),
                saga_read: Some(saga_read()),
                payload: snapshot("Retired", 20),
            }),
            Ok(FetchedLiveSnapshot {
                owner: None,
                saga_read: Some(saga_read()),
                payload: snapshot("Unknown", 20),
            }),
        ] {
            let mut app = live();
            // Requests 2 and 3 started together. The positions half of 3 observed
            // the old owner but its slower saga half finished after 2 switched owners.
            let source_generation = app.fleet_source_generation;
            complete(&mut app, 2, Some([2; 20]), current.clone());
            let revision = app.snapshot.revision;
            let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
                source_generation,
                request_seq: 3,
                result,
            });
            assert_eq!(app.snapshot.revision, revision);
            assert_replacement(&app);
            assert_eq!(app.fleet_owner, Some([2; 20]));
            assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
            let _ = app.update(receipt(&id, app.saga_source_generation));
            assert!(
                app.snapshot
                    .saga
                    .sagas
                    .first()
                    .expect("active")
                    .wave1_resim
                    .is_some()
            );
        }
    }

    #[test]
    fn overlapping_pair_refreshes_matching_positions_and_preserves_current_sagas() {
        let (current, _) = settled_bridge();
        let mut app = live();
        let source_generation = app.fleet_source_generation;
        let owner = Some([2; 20]);
        complete(&mut app, 2, owner, current);
        let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
        let empty = |source_generation, request_seq| DesktopMessage::LiveSnapshotLoaded {
            source_generation,
            request_seq,
            result: Ok(FetchedLiveSnapshot {
                owner,
                saga_read: Some(saga_read()),
                payload: snapshot("Current position", 50),
            }),
        };
        let _ = app.update(empty(source_generation, 3));
        assert_eq!(
            app.visible_fleet_rows().first().expect("position").label,
            "Current position"
        );
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
        assert!(accessible_value(&app, "hpm.saga.bridge-checkpoint").is_some());
        let _ = app.update(empty(app.fleet_source_generation, 4));
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC"; 2]);
        assert_eq!(accessible_value(&app, "hpm.saga.bridge-checkpoint"), None);
    }

    #[test]
    fn overlapping_pair_cannot_restore_a_transfer_after_an_owner_round_trip() {
        let mut app = live();
        let source_generation = app.fleet_source_generation;
        let owner = Some([1; 20]);
        complete(&mut app, 2, Some([2; 20]), replacement());
        complete(&mut app, 3, owner, replacement());
        let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
        let (old, _) = settled_bridge();
        let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
            source_generation,
            request_seq: 4,
            result: Ok(FetchedLiveSnapshot {
                owner,
                saga_read: Some(saga_read()),
                payload: old.clone(),
            }),
        });
        assert_bridge_unavailable(&app);
        complete(&mut app, 5, owner, old);
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
        assert!(accessible_value(&app, "hpm.saga.bridge-checkpoint").is_some());
    }

    #[test]
    fn late_resimulation_cannot_attach_to_a_reused_saga_id() {
        let (payload, id) = settled_bridge();
        for reconnect in [false, true] {
            let mut app = live();
            complete(&mut app, 2, Some([1; 20]), payload.clone());
            let previous = app.saga_source_generation;
            let _ = app.update(DesktopMessage::ResimulateSagaWave1(id.clone()));
            assert!(matches!(
                app.recorded_effects.as_slice(),
                [super::AppEffect::RequestWave1Resimulation { .. }]
            ));
            if reconnect {
                let _ = app.dispatch_core(AppCommand::ConnectLiveBackend {
                    api_base_url: "http://127.0.0.1:9123".into(),
                });
            } else {
                complete(&mut app, 3, Some([2; 20]), payload.clone());
            }
            // Even a round trip back to the same owner cannot revive the old request.
            complete(&mut app, 4, Some([1; 20]), payload.clone());
            let rev = app.snapshot.revision;
            app.recorded_effects.clear();
            let _ = app.update(receipt(&id, previous));
            let _ = app.update(DesktopMessage::SagaWave1ResimCompleted {
                generation: previous,
                saga_id: id.clone(),
                result: Err("late".into()),
            });
            assert_eq!(app.snapshot.revision, rev);
            assert_eq!(app.recorded_effects, []);
            let current = app.saga_source_generation;
            let _ = app.update(DesktopMessage::ResimulateSagaWave1(id.clone()));
            complete(&mut app, 5, Some([1; 20]), replacement());
            let _ = app.update(receipt(&id, current));
            assert!(
                app.snapshot
                    .saga
                    .sagas
                    .first()
                    .expect("current saga")
                    .wave1_resim
                    .is_some()
            );
        }
    }

    #[test]
    fn switching_portfolios_retires_prepared_bridge_review_and_keyboard_actions() {
        let mut app = live();
        let (old, id) = settled_bridge();
        complete(&mut app, 2, Some([1; 20]), old);
        let _ = app.update(DesktopMessage::SelectSaga(Some(id.clone())));
        let _ = app.update(receipt(&id, app.saga_source_generation));
        let _ = app.update(DesktopMessage::PrepareSagaWave1Review(id.clone()));
        assert_eq!(app.snapshot.shell.route, Route::Review);
        assert!(app.snapshot.review.certificate.is_some());
        let _ = app.update(DesktopMessage::UpdateDigestInput("abcdef".into()));
        complete(&mut app, 3, Some([2; 20]), replacement());
        assert_eq!(app.digest_confirm_input, "");
        assert_eq!(accessible_value(&app, "hpm.review.ttl-meter"), None);
        assert!(app.snapshot.review.certificate.is_none());
        assert!(!app.snapshot.review.plan_title.contains(&id));
        assert_eq!(app.core.lock().project_watch_snapshot_v1().active_sagas, []);
        assert_eq!(app.snapshot.saga.selected_saga_id, None);
        let _ = app.update(DesktopMessage::Navigate(Route::Sagas));
        let rev = app.snapshot.revision;
        app.recorded_effects.clear();
        let _ = app.update(DesktopMessage::RouteStepSelection(1));
        let _ = app.update(DesktopMessage::SelectSaga(Some(id.clone())));
        let _ = app.update(DesktopMessage::ResimulateSagaWave1(id.clone()));
        let _ = app.update(DesktopMessage::PrepareSagaWave1Review(id));
        assert_eq!(app.snapshot.revision, rev);
        assert_eq!(app.recorded_effects, []);
        assert_eq!(app.snapshot.shell.route, Route::Sagas);
    }

    #[test]
    fn failed_refresh_retires_pending_resimulation_and_ignores_older_success() {
        let mut app = live();
        let (old, id) = settled_bridge();
        complete(&mut app, 2, Some([1; 20]), old.clone());
        let previous = app.saga_source_generation;
        let _ = app.update(DesktopMessage::ResimulateSagaWave1(id.clone()));
        let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
            source_generation: app.fleet_source_generation,
            request_seq: 4,
            result: Err("offline".into()),
        });
        complete(&mut app, 3, Some([2; 20]), old);
        assert_eq!(
            app.snapshot.shell.connectivity,
            super::ConnectivityState::Offline503
        );
        complete(&mut app, 5, Some([1; 20]), replacement());
        assert_eq!(app.fleet_transit_displays(), ["0.00 USDC", "110.00 USDC"]);
        let rev = app.snapshot.revision;
        let _ = app.update(receipt(&id, previous));
        assert_eq!(app.snapshot.revision, rev);
    }

    #[test]
    fn thaw_and_refreeze_publish_the_new_accessible_row_when_selection_disappears() {
        for frozen in [false, true] {
            let mut app = live();
            let _ = app.update(DesktopMessage::SelectFleetRow("position".into()));
            let _ = app.update(DesktopMessage::SetFleetStillWater(true));
            complete(&mut app, 2, Some([1; 20]), replacement());
            assert!(accessible_value(&app, "hpm.fleet.row.position").is_some());
            let _ = app.update(DesktopMessage::SetFleetStillWater(frozen));
            assert_replacement(&app);
        }
    }

    #[test]
    fn an_empty_view_cannot_carry_frozen_selection_between_unverified_portfolios() {
        for (drained, rebind) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut app = live();
            complete(&mut app, 2, None, snapshot("Original", 30));
            let _ = app.update(DesktopMessage::SelectFleetRow("position".into()));
            if drained {
                let mut empty = replacement();
                empty.fleet_rows.clear();
                complete(&mut app, 3, None, empty);
            }
            if rebind {
                let _ = app.update(DesktopMessage::SetFleetStillWater(true));
            }
            let _ = app.update(DesktopMessage::FleetSearchChanged("next".into()));
            if rebind {
                // Rebind the frozen projection to the now-empty masked rows.
                let _ = app.update(DesktopMessage::TogglePrivacy);
            } else {
                let _ = app.update(DesktopMessage::SetFleetStillWater(true));
            }
            let _ = app.update(DesktopMessage::FleetSort(FleetSortBy::LabelAsc));
            assert_eq!(app.visible_fleet_rows(), []);
            assert!(app.fleet_still_water_frozen);

            // The new portfolio uses the same ID for its second position.
            let mut next = snapshot("Next position", 30);
            let mut other = next.fleet_rows.first().expect("position").clone();
            other.id = "first".into();
            next.fleet_rows.push(other);
            for row in &mut next.fleet_rows {
                row.chain = "optimism".into();
            }
            complete(&mut app, 4, None, next);
            assert_eq!(app.visible_fleet_rows().len(), 2);
            assert_eq!(app.snapshot.fleet.search_query, "next");
            assert_eq!(app.fleet_selected_row_id, None);
            assert_eq!(app.fleet_gap_selected_idx, Some(0));
            assert!(!app.fleet_still_water_frozen);
            assert_eq!(app.fleet_pending_moves, 0);
            assert_eq!(app.fleet_pending_sort, None);
            assert!(!app.all_known_chains.iter().any(|chain| chain == "base"));
            assert_projection(&app);
        }
    }

    #[test]
    fn an_initial_empty_freeze_can_follow_its_first_snapshot() {
        let mut app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig::fixture_default(),
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.update(DesktopMessage::FleetSort(FleetSortBy::LabelAsc));
        complete(&mut app, 1, None, replacement());
        assert!(app.fleet_still_water_frozen);
        assert_eq!(app.fleet_pending_sort, Some(FleetSortBy::LabelAsc));
        assert_eq!(app.visible_fleet_rows(), app.snapshot.fleet.rows);
        assert_projection(&app);
    }

    #[test]
    fn unverified_owner_cannot_carry_a_freeze_across_redacted_snapshots() {
        let mut app = live();
        let _ = app.update(DesktopMessage::TogglePrivacy);
        for (seq, owner, label) in [
            (2, None, "Masked"),
            (3, None, "Unknown"),
            (4, Some([2; 20]), "Known"),
        ] {
            let _ = app.update(DesktopMessage::SetFleetStillWater(true));
            complete(&mut app, seq, owner, snapshot(label, 40));
            assert!(!app.fleet_still_water_frozen);
            let row = app.visible_fleet_rows().first().expect("one position");
            assert_eq!(row.label, label);
            assert_eq!(row.ice_realizable.display, "•••• USDC");
            assert_projection(&app);
        }
    }

    #[test]
    fn older_or_duplicate_success_cannot_undo_a_failed_refresh() {
        let mut app = live();
        let _ = app.update(DesktopMessage::TogglePrivacy);
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.update(DesktopMessage::FleetSort(FleetSortBy::LabelAsc));
        complete(&mut app, 2, Some([1; 20]), snapshot("Pending", 310));
        let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
            source_generation: app.fleet_source_generation,
            request_seq: 4,
            result: Err("offline".into()),
        });
        let revision = app.snapshot.revision;
        complete(&mut app, 3, None, snapshot("Late", 60));
        complete(&mut app, 4, Some([2; 20]), snapshot("Duplicate", 50));
        assert_eq!(app.snapshot.revision, revision);
        assert_eq!(
            app.snapshot.shell.connectivity,
            super::ConnectivityState::Offline503
        );
        assert_eq!(app.fleet_pending_moves, 1);
        assert_eq!(
            app.visible_fleet_rows().first().expect("frozen").label,
            "Original"
        );
        assert_projection(&app);

        complete(&mut app, 5, None, snapshot("Fresh", 40));
        assert_eq!(
            app.snapshot.shell.connectivity,
            super::ConnectivityState::Online
        );
        assert!(!app.fleet_still_water_frozen);
        assert_eq!(app.fleet_pending_sort, None);
        let row = app.visible_fleet_rows().first().expect("fresh");
        assert_eq!(row.label, "Fresh");
        assert_eq!(row.ice_realizable.display, "•••• USDC");
        assert_projection(&app);
    }

    #[test]
    fn thaw_replaces_the_map_even_when_the_row_count_and_id_match() {
        let mut app = live();
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.dispatch_core(AppCommand::HydrateLiveSnapshot(Box::new(snapshot(
            "Changed", 310,
        ))));
        assert_eq!(app.fleet_gap_counts.nominal, 1);
        assert_projection(&app);
        let _ = app.update(DesktopMessage::FlushFleetPendingMoves);
        assert_eq!(app.fleet_gap_counts.critical, 1);
        assert_eq!(
            app.visible_fleet_rows(),
            app.core.lock().snapshot().fleet.rows
        );
        assert_projection(&app);
    }

    #[test]
    fn privacy_rebinds_both_borrowed_and_retained_rows_without_losing_the_sort() {
        for retained in [false, true] {
            let mut app = live();
            let _ = app.update(DesktopMessage::SetFleetStillWater(true));
            let _ = app.update(DesktopMessage::FleetSort(FleetSortBy::LabelAsc));
            if retained {
                let _ = app.dispatch_core(AppCommand::HydrateLiveSnapshot(Box::new(snapshot(
                    "Changed", 310,
                ))));
                assert_eq!(app.fleet_gap_counts.nominal, 1);
            }
            let _ = app.update(DesktopMessage::TogglePrivacy);
            assert!(app.fleet_still_water_frozen);
            assert_eq!(app.fleet_pending_moves, 1);
            assert_eq!(app.visible_fleet_rows(), app.snapshot.fleet.rows);
            let row = app.visible_fleet_rows().first().expect("one position");
            assert_eq!(row.ice_realizable.display, "•••• USDC");
            assert_eq!(row.firn_mark.display, "•••• USDC");
            assert_eq!(row.delta_24h_display, "•••• USDC");
            assert_eq!(app.fleet_gap_counts.critical, usize::from(retained));
            assert_projection(&app);
            let (tree, _) = app.build_a11y_snapshot("masked", 1280.0, 800.0);
            let node = tree
                .nodes
                .iter()
                .find(|node| node.identifier.as_deref() == Some("hpm.fleet.row.position"))
                .expect("accessible position");
            assert!(
                node.value
                    .as_deref()
                    .is_some_and(|value| value.starts_with("•••• USDC"))
            );
            let _ = app.dispatch_core(AppCommand::SetPrivacyMode {
                privacy: PrivacyMode::Visible,
            });
            assert_eq!(app.visible_fleet_rows(), app.snapshot.fleet.rows);
            assert_projection(&app);
            let _ = app.update(DesktopMessage::FlushFleetPendingMoves);
            assert_eq!(app.snapshot.fleet.sort_by, FleetSortBy::LabelAsc);
        }
    }

    #[test]
    fn switching_watch_addresses_discards_the_frozen_account_and_queued_moves() {
        let mut app = demo();
        for n in 1..=2 {
            let _ = app.update(DesktopMessage::SetFleetStillWater(true));
            let _ = app.update(DesktopMessage::FleetSort(FleetSortBy::LabelAsc));
            let _ = app.update(DesktopMessage::ToggleLocale);
            let _ = app.dispatch_core(AppCommand::SetWatchOnlyAddress {
                address: "invalid".into(),
            });
            assert!(app.fleet_still_water_frozen);
            assert_ne!(app.visible_fleet_rows().len(), 0);
            let _ = app.dispatch_core(AppCommand::SetWatchOnlyAddress {
                address: format!("0x{n:040x}"),
            });
            assert!(!app.fleet_still_water_frozen);
            assert_eq!(app.fleet_pending_moves, 0);
            assert_eq!(app.fleet_pending_sort, None);
            assert_eq!(app.fleet_selected_row_id, None);
            assert_eq!(app.visible_fleet_rows(), []);
            assert_projection(&app);
            let _ = app.dispatch_core(AppCommand::HydrateLiveSnapshot(Box::new(snapshot(
                "Watch", 40,
            ))));
        }
    }

    #[test]
    fn backend_switch_hides_previous_rows_until_the_new_snapshot_even_with_equal_counts() {
        let mut app = live();
        let has_position = |app: &HpmDesktopApp| {
            crate::shell::build_palette_entries(app)
                .iter()
                .any(|entry| entry.category == "Position")
        };
        assert!(has_position(&app));
        let previous = app.fleet_source_generation;
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.update(DesktopMessage::OnboardingApiUrlChanged(
            "http://127.0.0.1:9123".into(),
        ));
        let _ = app.update(DesktopMessage::ConnectLiveBackend);
        assert!(!app.fleet_still_water_frozen);
        assert!(app.fleet_awaiting_snapshot());
        assert!(!has_position(&app));
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.update(DesktopMessage::LiveSnapshotLoaded {
            source_generation: previous,
            request_seq: 0,
            result: Ok(FetchedLiveSnapshot {
                saga_read: Some(saga_read()),
                owner: Some([1; 20]),
                payload: snapshot("Late", 50),
            }),
        });
        assert_eq!(app.visible_fleet_rows(), []);
        assert_projection(&app);
        let (tree, _) = app.build_a11y_snapshot("switch", 1280.0, 800.0);
        assert!(!tree.nodes.iter().any(|node| node.role == "row"));
        assert_eq!(
            app.tray_model().net_realizable_display,
            super::FLEET_WAITING
        );
        complete(&mut app, 1, Some([2; 20]), snapshot("Replacement", 310));
        assert!(has_position(&app));
        assert_eq!(app.visible_fleet_rows(), app.snapshot.fleet.rows);
        assert_eq!(app.fleet_gap_counts.critical, 1);
        assert_eq!(
            app.fleet_gap_dots.first().expect("new dot").label,
            "Replacement"
        );
        assert_projection(&app);
    }

    fn stream_event(generation: u64, id: &str, event: &str) -> DesktopMessage {
        DesktopMessage::SseSignal {
            generation,
            signal: super::SseStreamSignal::Event(super::SseParsedEvent {
                id: Some(id.to_owned()),
                event: event.to_owned(),
                data: String::new(),
            }),
        }
    }

    #[test]
    fn backend_switch_and_resync_isolate_retired_streams_and_their_cursors() {
        let mut app = live();
        let previous = app.sse_stream_generation;
        let previous_cursor = super::Arc::clone(&app.sse_last_event_id);
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let url = "http://127.0.0.1:9123";
        let _ = app.dispatch_core(AppCommand::ConnectLiveBackend {
            api_base_url: url.into(),
        });
        assert_eq!(app.api_base_url, url);
        assert!(app.fleet_awaiting_snapshot());
        app.recorded_effects.clear();

        // The old worker can write before its queued frame reaches the reducer.
        *previous_cursor.lock() = Some("old".into());
        let _ = app.update(stream_event(previous, "old", "portfolio.updated"));
        assert_eq!(app.recorded_effects.len(), 0);
        assert_eq!(app.snapshot.shell.last_event_id, None);
        assert_eq!(*app.sse_last_event_id.lock(), None);
        assert_eq!(app.visible_fleet_rows(), []);

        let active = app.sse_stream_generation;
        let active_cursor = super::Arc::clone(&app.sse_last_event_id);
        let _ = app.update(stream_event(active, "resume", "stream.resync_required"));
        assert_ne!(app.sse_stream_generation, active);
        *active_cursor.lock() = Some("retired".into());
        let _ = app.update(stream_event(active, "retired", "portfolio.updated"));
        assert_eq!(app.sse_last_event_id.lock().as_deref(), Some("resume"));
        assert_eq!(app.snapshot.shell.last_event_id.as_deref(), Some("resume"));
        let _ = app.update(stream_event(
            app.sse_stream_generation,
            "new",
            "portfolio.updated",
        ));
        assert_eq!(app.sse_last_event_id.lock().as_deref(), Some("new"));
        assert!(matches!(
            app.recorded_effects.as_slice(),
            [super::AppEffect::RefreshPortfolioSnapshot { .. }]
        ));
    }

    #[test]
    fn delayed_live_event_cannot_refresh_the_previous_portfolio_in_watch_mode() {
        let mut app = live();
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.dispatch_core(AppCommand::SetWatchOnlyAddress {
            address: format!("0x{:040x}", 9),
        });
        app.recorded_effects.clear();
        let _ = app.update(stream_event(
            app.sse_stream_generation,
            "stale",
            "portfolio.updated",
        ));
        assert_eq!(app.recorded_effects.len(), 0);
        assert_eq!(app.snapshot.shell.last_event_id, None);
        assert_eq!(app.visible_fleet_rows(), []);
    }

    #[test]
    fn empty_freeze_follows_updates_and_mode_changes_cancel_it() {
        let mut app = demo();
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.update(DesktopMessage::ExitDemoMode);
        assert!(!app.fleet_still_water_frozen);
        assert_eq!(app.visible_fleet_rows(), []);
        assert_projection(&app);
        let _ = app.update(DesktopMessage::SetFleetStillWater(true));
        let _ = app.dispatch_core(AppCommand::HydrateLiveSnapshot(Box::new(snapshot(
            "New", 30,
        ))));
        assert_eq!(app.visible_fleet_rows(), app.snapshot.fleet.rows);
        let _ = app.update(DesktopMessage::TogglePrivacy);
        let _ = app.update(DesktopMessage::FleetSearchChanged("absent-position".into()));
        assert_eq!(app.visible_fleet_rows(), []);
        assert_projection(&app);
        let _ = app.update(DesktopMessage::EnterDemoMode);
        assert!(!app.fleet_still_water_frozen);
        assert_eq!(app.visible_fleet_rows(), app.snapshot.fleet.rows);
        assert_projection(&app);
    }
}

#[cfg(test)]
mod editor_cursor_tests {
    use super::{DesktopMessage, HpmDesktopApp, TestHarnessConfig, text_editor};
    use text_editor::{Action, Edit, Motion};

    // Independent reference for the shell's previous split-on-LF and take(column) convention.
    fn compare(app: &mut HpmDesktopApp, action: Action) {
        let _ = app.update(DesktopMessage::ScoreEditorAction(action));
        let text = app.hcl_editor.text();
        let pos = app.hcl_editor.cursor().position;
        let expected = text
            .split('\n')
            .enumerate()
            .take(pos.line + 1)
            .map(|(index, line)| {
                if index == pos.line {
                    line.chars().take(pos.column).map(char::len_utf16).sum()
                } else {
                    line.encode_utf16().count() + 1
                }
            })
            .sum::<usize>();
        assert_eq!(app.snapshot.score.cursor_utf16, expected);
        assert_eq!(app.snapshot.score, app.core.lock().snapshot().score);
    }

    #[test]
    fn navigation_uses_editor_offsets_after_edits_pastes_and_resets() {
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::default(), None, false);
        for sep in ["\n", "\r\n", "\r", "\n\r"] {
            let _ = app.update(DesktopMessage::InsertScoreSnippet(format!(
                "# 🧊é{sep}# नमस्ते{sep}# final"
            )));
            for action in [
                Action::Move(Motion::DocumentStart),
                Action::Move(Motion::Right),
                Action::Move(Motion::Right),
                Action::Select(Motion::Right),
                Action::Move(Motion::End),
                Action::Scroll { lines: 1 },
                Action::Edit(Edit::Insert('♧')),
                Action::Move(Motion::Left),
                Action::Edit(Edit::Enter),
                Action::Move(Motion::Home),
                Action::Edit(Edit::Backspace),
                Action::Move(Motion::Right),
                Action::Move(Motion::DocumentEnd),
                Action::Move(Motion::Left),
            ] {
                compare(&mut app, action);
            }
        }
        let _ = app.update(DesktopMessage::EnterDemoMode);
        assert!(app.score_cursor_line.is_none());
        compare(&mut app, Action::Move(Motion::Right));
        let _ = app.update(DesktopMessage::ExitDemoMode);
        assert!(app.score_cursor_line.is_none());
        compare(&mut app, Action::Move(Motion::DocumentStart));
        let _ = app.update(DesktopMessage::ConnectLiveBackend);
        assert!(app.score_cursor_line.is_none());
    }

    #[test]
    fn a_long_line_does_not_leave_a_copy_in_the_cache() {
        let mut cached = None;
        let pos = text_editor::Position { line: 1, column: 3 };
        assert_eq!(super::editor_offset(pos, "abc\nxyz", &mut cached), 7);
        assert!(cached.is_some());
        let long = format!("abc\n{}", "🧊".repeat(8192));
        assert_eq!(super::editor_offset(pos, &long, &mut cached), 10);
        assert!(cached.is_none());
    }
}
