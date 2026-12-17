//! Application store bridging in-process [`hpm_app_core::AppCore`] (zero FFI) with the
//! `hpm-desktop-ui` facade, AccessKit / `hpm-native-harness` A11y snapshots, and System Tray.
//!
//! Uses [`parking_lot::Mutex`] strictly (zero standard-library poisoning mutex). Zero key custody (`INV-CLI-06`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use accesskit::TreeUpdate;
use hpm_app_core::signing_journal::SigningIntentStatus;
use hpm_app_core::{
    AccountNonceObservation, AppCommand, AppCore, AppEffect, ConnectivityState, ContrastMode,
    CvdMode, DemoScenario, DirtySlices, DynamicTypeSize, ExternalSignerTransport, FleetSortBy,
    InitiateHandoffParams, LinkPeerHandshakeParams, Locale, NonceObservation, OnboardingStage,
    PairingStartParams, PanelVisibility, PrivacyMode, Route, SentinelSeverity, SignGateState,
    SimulationStatus, StatusTone, TestHarnessConfig, ThemeMode, VerdictKind, ViewModelSnapshot,
    WalletFeedback, Wave1ResimReceipt, derive_visual_sas,
};
use hpm_desktop_theme::{
    ContrastPreference, CvdPreference, DesktopPlatform, DesktopTheme, GlacierAppearance,
    GlowArbitrator, GlowClaimant, HOLD_TO_ARM_MS, MotionPolicy, ThemeConfig,
    TransparencyPreference, TypeScalePreset,
};
use hpm_desktop_ui::command_palette::MAX_PALETTE_RESULTS;
use hpm_desktop_ui::handoff_sheet::{
    format_visual_sas, humanize_intent_id, humanize_pairing_state, humanize_platform,
    humanize_signing_status,
};
use hpm_desktop_ui::{
    A11yNodeSpec, A11yRect, A11yTree, A11yTreeBuilder, ContrastSample, HandoffSheetProps,
    LiveRegion, TrayAction, TrayIconSeverity, TrayStatusModel, current_platform_label,
    filter_palette_entries, is_valid_canonical_id, present_sign_gate,
};
use iced::widget::{qr_code, text_editor};
use parking_lot::Mutex;

/// Synthetic deterministic initiator transport key for offline `HPM-LINK/1` preview sessions
/// (strictly transport auth, NEVER an EVM signing key!).
const DEMO_INITIATOR_PK: [u8; 32] = [0x2A; 32];
const DEMO_RESPONDER_PK: [u8; 32] = [0x5C; 32];
const DEMO_SAS_SALT: [u8; 16] = [0x7E; 16];

/// Synthetic default self-hosted `hpm-api` base URL (`ADR-001` local RPC-only plane).
pub const DEFAULT_API_BASE_URL: &str = "http://127.0.0.1:8080";

/// Default windowed virtual-table rows rendered per frame in Fleet Ledger Wall (`120 Hz` budget).
pub const DEFAULT_FLEET_WINDOW_ROWS: usize = 20;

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

/// Closed static Elm message enum driving the desktop shell.
#[derive(Clone, Debug)]
pub enum DesktopMessage {
    /// Switch active top-level route.
    Navigate(Route),
    /// Toggle optional left navigation sidebar visibility.
    ToggleSidebar,
    /// Toggle right forensic Inspector pane (auto-hides sidebar on `1180–1439px`).
    ToggleInspector,
    /// Toggle the escaping `e3` `View ▾` preferences popover.
    ToggleViewMenu,
    /// Dismiss active escaping overlays (`Esc`: View menu, Tray, Palette, Handoff, narrow Inspector).
    DismissOverlays,
    /// Track live window width for F4 responsive width classes.
    WindowResized(f32),
    /// Show or hide the `<60s` First-Run Onboarding screen.
    SetOnboardingVisible(bool),
    /// Advance or pick a stage in `<60s` First-Run Onboarding (`OnboardingStage`).
    SetOnboardingStage(OnboardingStage),
    /// Edit watch-only EVM address during onboarding (`ADR-010`).
    OnboardingAddressChanged(String),
    /// Submit watch-only EVM address and navigate to History reconstruction.
    SubmitOnboardingWatchAddress,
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
    /// Switch active deterministic fixture demo scenario.
    LoadDemoScenario(DemoScenario),
    /// Open or close the `Ctrl/Cmd+K` Command Palette.
    SetCommandPalette(bool),
    /// Update search query inside the Command Palette.
    UpdatePaletteQuery(String),
    /// Move the highlighted row in the Command Palette (`-1` = Up, `+1` = Down).
    PaletteMoveSelection(i8),
    /// Activate the currently highlighted row inside the Command Palette (`Enter`).
    PaletteConfirmSelection,
    /// Toggle the `340px` System Tray status popover.
    ToggleTrayPopover,
    /// Trigger a safe non-custodial System Tray action.
    RunTrayAction(TrayAction),
    /// Advance deterministic/live clock tick.
    ClockTick,
    /// Clear inline non-blocking status banner.
    ClearBanner,

    // --- Review Desk & Signing ---
    /// Update 6-hex plan tail confirmation field (paste supported).
    UpdateDigestInput(String),
    /// Begin a `720 ms` **Hold-to-Arm** press (or advance the reduced-motion two-step gate).
    HoldToArmPress,
    /// Release or exit a **Hold-to-Arm** gesture before completion (silently resets to `0`).
    HoldToArmRelease,
    /// Advance active **Hold-to-Arm** progress (`~16 ms` tick subscription while held).
    HoldToArmTick,
    /// Dismiss inline Hold-to-Arm confirmation panel on Clean verdict.
    CancelHoldToArm,
    /// Record sharing/copying the active Safe `CoSignerBrief` during `CollectingSignatures`.
    CopyCoSignerBrief,
    /// Initiate a same-nonce replacement simulation for a stalled multi-sig intent.
    ReplaceMultisigAtNonce(u64),
    /// Request local Tier-2 `evm2` REVM simulation.
    RequestSimulation,
    /// Open the `HPM-LINK/1` Desktop-to-Mobile Signing Handoff sheet (preview or live handoff).
    OpenHandoffSheet,
    /// Close the `HPM-LINK/1` handoff sheet.
    CloseHandoffSheet,
    /// Toggle the collapsible raw serialized `HPM-LINK/1` JSON payload drawer in the handoff sheet.
    ToggleHandoffRawPayload,
    /// Reconcile active signing intent nonce via local `erpc`.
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

    // --- Fleet (Virtualized Table) ---
    /// Update Fleet search substring.
    FleetSearchChanged(String),
    /// Filter Fleet by chain (`None` = All).
    FleetChainFilter(Option<String>),
    /// Change Fleet sort order.
    FleetSort(FleetSortBy),
    /// Step Fleet virtualized table window page.
    FleetWindowStep(isize),
    /// Select a Fleet row for scatter highlight & Inspector linkage.
    SelectFleetRow(String),
    /// Toggle **Still Water** row-order freeze on hover/pointer-down.
    SetFleetStillWater(bool),
    /// Flush queued Still Water row moves and unfreeze.
    FlushFleetPendingMoves,

    // --- History ---
    /// Update arbitrary EVM wallet query field (`ADR-010`).
    HistoryAddressChanged(String),
    /// Submit arbitrary EVM wallet history query.
    SubmitHistoryQuery(u16),

    // --- Strategy Score (Live HCL Editor) ---
    /// Apply a `text_editor::Action` and run synchronous `<5ms` `hpm-app-core::intel` analysis!
    ScoreEditorAction(text_editor::Action),
    /// Insert a completion snippet into the Strategy Score editor.
    InsertScoreSnippet(String),

    // --- Sentinel Shield ---
    /// Expand or collapse forensic detail panel for a Sentinel threat alert.
    ToggleSentinelDetails(String),
    /// Acknowledge a Sentinel threat alert.
    AckSentinelAlert(String),
    /// Silence a Sentinel alert locally for 1 hour (`3600s`).
    SilenceSentinelAlert(String),
    /// Disarm-only pause of an automation policy (`3600s`).
    PausePolicy(String),

    // --- Cross-Chain Sagas ---
    /// Toggle visibility of the Cross-Chain Saga destination reorg drill controls.
    ToggleSagaReorgDrill,
    /// Advance source confirmation (`Wave0Pending -> SourceConfirmed`).
    SagaConfirmSource(String),
    /// Observe destination fill (`SourceConfirmed -> DestObservedUnfinalized`).
    SagaObserveFill(String),
    /// Exercise destination reorg rollback (`DestObservedUnfinalized -> SourceConfirmed`).
    SagaSimulateReorg(String),
    /// Finalize destination fill (`DestObservedUnfinalized -> SettledReserved`).
    SagaFinalizeDest(String),
    /// Record fresh Wave-1 re-simulation bound to `actual_delivered_amount`.
    SagaRecordWave1Resim(String),
    /// Explicitly approve Wave 1 after fresh re-sim.
    SagaApproveWave1(String),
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
    /// Live HCL code editor buffer synchronized with `snapshot.score.buffer`.
    pub hcl_editor: text_editor::Content,
    /// Measured synchronous offline HCL analysis time in microseconds (`< 5,000 µs` target).
    pub last_intel_micros: u128,
    /// Optional deep-linked 1-based line highlighted in `focus_line_wash` inside Strategy Score.
    pub score_focus_line: Option<u32>,
    /// Whether the optional slim left navigation sidebar is open (`false` by default for full-bleed `ui-v3` vista).
    pub sidebar_open: bool,
    /// Legacy alias retained internally; matches `!sidebar_open`.
    pub sidebar_collapsed: bool,
    /// Whether the escaping `e3` `View ▾` preferences popover is open.
    pub view_menu_open: bool,
    /// Whether the `340px` System Tray status popover is open.
    pub tray_popover_open: bool,
    /// Current logical viewport width in px (drives F4 width classes).
    pub viewport_width_px: f32,
    /// Whether `<60s` First-Run Onboarding screen is shown.
    pub show_onboarding: bool,
    /// Watch-only address input during onboarding (`ADR-010`).
    pub onboarding_watch_address: String,
    /// Whether **Hold-to-Arm (`720ms`)** 6-char reveal is currently open on Clean Review Desk.
    pub arming_revealed: bool,
    /// Whether a live `720 ms` press-and-hold gesture is actively ticking.
    pub hold_to_arm_active: bool,
    /// Monotonic start instant of the active `720 ms` Hold-to-Arm gesture.
    pub hold_to_arm_started_at: Option<Instant>,
    /// Linear integer Hold-to-Arm progress in basis points (`0..=10_000`, `10_000` = `720 ms`).
    pub hold_to_arm_progress_bps: u16,
    /// Reduced-motion two-step confirmation flag (`"Arm export"` -> `"Confirm handoff"`).
    pub hold_to_arm_confirm_step: bool,
    /// Set of Sentinel alert IDs with expanded forensic call-frame details.
    pub expanded_sentinel_details: BTreeSet<String>,
    /// Whether the `HPM-LINK/1` Handoff Sheet raw JSON payload drawer is expanded (`false` default).
    pub handoff_show_raw_payload: bool,
    /// Whether the Cross-Chain Saga reorg drill section is expanded (`false` default).
    pub saga_show_reorg_drill: bool,
    /// Highlighted result row index inside the `Ctrl/Cmd+K` Command Palette.
    pub palette_selected_index: usize,
    /// Visual confirmation flag after copying a Safe `CoSignerBrief`.
    pub co_signer_copied: bool,
    /// **Still Water** freeze flag: freezes Fleet row reorders & hover washes while reading.
    pub fleet_still_water_frozen: bool,
    /// Count of buffered row moves accumulated while Still Water freeze is active.
    pub fleet_pending_moves: u32,
    /// Selected Fleet row ID highlighted in the scatter plot and table.
    pub fleet_selected_row_id: Option<String>,
    /// Active Rail Map DAG zoom factor (`0.4..=1.8`).
    pub rail_zoom: f32,
    /// Windowed virtual-table start row offset for Fleet Ledger Wall.
    pub fleet_window_start: usize,
    /// Arbitrary EVM address input buffer on History route (`ADR-010`).
    pub history_address_input: String,
    /// Tier-2 6-hex `approval_digest` verification input (WCAG 3.3.8 paste enabled).
    pub digest_confirm_input: String,
    /// Current `HPM-LINK/1` serialized QR payload string.
    pub link_qr_payload: String,
    /// Pre-encoded scannable QR code matrix rendered natively by `iced::widget::qr_code`.
    pub link_qr_data: Option<qr_code::Data>,
    /// Deterministic 6-char BLAKE3 visual SAS (`"A7F39C"`).
    pub link_sas_code: String,
    /// True when frozen clock (`HPM_TEST_FROZEN_CLOCK_MS`) was configured at startup.
    pub clock_is_frozen: bool,
    /// Whether the active host compositor allows Layer A translucency hints.
    pub compositor_blur: bool,
    /// Self-hosted `hpm-api` base URL (`ADR-001`).
    pub api_base_url: String,
}

impl std::fmt::Debug for HpmDesktopApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpmDesktopApp")
            .field("revision", &self.snapshot.revision)
            .field("route", &self.snapshot.shell.route)
            .field("fixture_mode", &self.snapshot.shell.fixture_mode)
            .field("api_base_url", &self.api_base_url)
            .finish_non_exhaustive()
    }
}

impl HpmDesktopApp {
    /// Construct a new desktop app from an explicit [`TestHarnessConfig`].
    #[must_use]
    pub fn from_config(
        config: TestHarnessConfig,
        api_base_url: String,
        compositor_blur: bool,
    ) -> Self {
        let clock_is_frozen = config.frozen_clock_ms.is_some();
        let mut core = if config.fixture_mode {
            AppCore::with_fixture_demo(config)
        } else {
            // Preload clean fixture scaffold when no live hpm-api is attached yet only if requested;
            // non-fixture startup uses clean deterministic empty state unless fixture demo is loaded.
            AppCore::with_fixture_demo(TestHarnessConfig {
                fixture_mode: false,
                ..config
            })
        };

        // Prime deterministic `HPM-LINK/1` pairing metadata (strictly transport auth, 0 EVM keys!).
        let now_ms = core.snapshot().shell.now_unix_ms;
        let out_start = core.dispatch(AppCommand::StartLinkPairing(Box::new(PairingStartParams {
            session_id: "link_desktop_01".to_owned(),
            local_device_id: "hpm-desktop-workstation".to_owned(),
            local_label: format!("Glacier Desktop ({})", current_platform_label()),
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
                peer_device_id: "companion-mobile-01".to_owned(),
                peer_label: "Paired Mobile Companion".to_owned(),
                peer_platform: "ios".to_owned(),
                responder_pk: DEMO_RESPONDER_PK,
            },
        )));

        let sas_raw = derive_visual_sas(&DEMO_INITIATOR_PK, &DEMO_RESPONDER_PK, &DEMO_SAS_SALT);
        let sas_code = sas_raw.to_ascii_uppercase();
        let link_qr_data = qr_code::Data::new(qr_payload.as_bytes()).ok();

        let snapshot = core.snapshot().clone();
        let hcl_editor = text_editor::Content::with_text(&snapshot.score.buffer);
        let history_address_input = snapshot.history.queried_address.clone();
        let initial_fleet_row_id = snapshot.fleet.rows.first().map(|r| r.id.clone());

        Self {
            core: Arc::new(Mutex::new(core)),
            snapshot,
            last_dirty: DirtySlices::empty(),
            recorded_effects: Vec::new(),
            hcl_editor,
            last_intel_micros: 420,
            score_focus_line: None,
            sidebar_open: false,
            sidebar_collapsed: true,
            view_menu_open: false,
            tray_popover_open: false,
            viewport_width_px: 1_440.0,
            show_onboarding: false,
            onboarding_watch_address: String::new(),
            arming_revealed: false,
            hold_to_arm_active: false,
            hold_to_arm_started_at: None,
            hold_to_arm_progress_bps: 0,
            hold_to_arm_confirm_step: false,
            expanded_sentinel_details: BTreeSet::new(),
            handoff_show_raw_payload: false,
            saga_show_reorg_drill: false,
            palette_selected_index: 0,
            co_signer_copied: false,
            fleet_still_water_frozen: false,
            fleet_pending_moves: 0,
            fleet_selected_row_id: initial_fleet_row_id,
            rail_zoom: 1.0,
            fleet_window_start: 0,
            history_address_input,
            digest_confirm_input: String::new(),
            link_qr_payload: qr_payload,
            link_qr_data,
            link_sas_code: sas_code,
            clock_is_frozen,
            compositor_blur,
            api_base_url,
        }
    }

    /// Construct from all 9 canonical `HPM_TEST_*` environment variables (`SPEC-16 §7.1`).
    #[must_use]
    pub fn from_env(api_base_url: String, compositor_blur: bool) -> Self {
        Self::from_config(TestHarnessConfig::from_env(), api_base_url, compositor_blur)
    }

    /// Dispatch a single [`AppCommand`] into the in-process sans-IO [`AppCore`].
    pub fn dispatch_core(&mut self, cmd: AppCommand) {
        let output = {
            let mut guard = self.core.lock();
            let out = guard.dispatch(cmd);
            if !out.dirty.is_empty() {
                self.snapshot = guard.snapshot().clone();
            }
            out
        };
        self.last_dirty = output.dirty;
        if !output.effects.is_empty() {
            self.recorded_effects = output.effects;
        }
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
        if self.snapshot.review.sign_gate.is_ready() && !self.snapshot.shell.fixture_mode {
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
        {
            TrayIconSeverity::Critical
        } else if matches!(rev.verdict, VerdictKind::Caution | VerdictKind::Stale)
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
            || "No active cross-chain sagas".to_owned(),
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
            .active_digest_short
            .as_ref()
            .map(|d| format!("…{d} · {}", ho.ttl_clock_display));

        let pin_line = format!(
            "{} · {} · {}s",
            sh.block_pin.block_display, sh.block_pin.chain_label, sh.block_pin.age_secs
        );

        let redacted = sh.privacy == PrivacyMode::Redacted;
        let net_real = self.snapshot.fleet.total_ice_realizable.display.clone();

        TrayStatusModel::build(
            severity,
            sent.summary.clone(),
            saga_summary,
            net_real.trim(),
            redacted,
            signing_summary,
            rev.sign_gate.is_ready() && !sh.fixture_mode,
            pin_line,
        )
    }

    /// Return active F4 responsive width class for the current window width.
    #[must_use]
    pub fn width_class(&self) -> WidthClass {
        WidthClass::from_width_px(self.viewport_width_px)
    }

    /// Returns `true` strictly when the authoritative [`SignGateState`] is `Ready` and not
    /// locked by deterministic fixture preview mode (`INV-NAT-05`).
    #[must_use]
    pub const fn is_sign_gate_armed(&self) -> bool {
        self.snapshot.review.sign_gate.is_ready() && !self.snapshot.shell.fixture_mode
    }

    /// Returns `true` when the operator's 6-character plan tail input matches the active
    /// certified `approval_digest` tail (case-insensitive ASCII hex).
    #[must_use]
    pub fn is_caution_digest_matched(&self) -> bool {
        match &self.snapshot.review.sign_gate {
            SignGateState::Ready {
                approval_digest_short,
                ..
            } => self
                .digest_confirm_input
                .eq_ignore_ascii_case(approval_digest_short),
            _ => false,
        }
    }

    /// Reset all transient `720 ms` Hold-to-Arm timer and two-step fallback fields to idle.
    pub const fn reset_hold_to_arm(&mut self) {
        self.hold_to_arm_active = false;
        self.hold_to_arm_started_at = None;
        self.hold_to_arm_progress_bps = 0;
        self.hold_to_arm_confirm_step = false;
    }

    /// Deterministically advance an active `720 ms` Hold-to-Arm gesture to monotonic instant `now`.
    ///
    /// Never completes unless [`Self::is_sign_gate_armed`] holds (fail-closed across TTL expiry,
    /// hazards, offline state, and deterministic fixture preview mode).
    pub fn advance_hold_to_arm_at(&mut self, now: Instant) {
        if !self.hold_to_arm_active {
            return;
        }
        if !self.is_sign_gate_armed() {
            self.reset_hold_to_arm();
            return;
        }
        let Some(started) = self.hold_to_arm_started_at else {
            self.reset_hold_to_arm();
            return;
        };
        let elapsed_ms = now.saturating_duration_since(started).as_millis();
        let hold_ms = u128::from(HOLD_TO_ARM_MS).max(1);
        let scaled = elapsed_ms.saturating_mul(10_000) / hold_ms;
        let clamped_bps = u16::try_from(scaled.min(10_000)).unwrap_or(10_000);
        self.hold_to_arm_progress_bps = clamped_bps;
        if elapsed_ms >= hold_ms {
            self.hold_to_arm_active = false;
            self.hold_to_arm_started_at = None;
            self.hold_to_arm_progress_bps = 10_000;
            self.hold_to_arm_confirm_step = false;
            self.arming_revealed = true;
            self.update(DesktopMessage::OpenHandoffSheet);
        }
    }

    /// Build [`HandoffSheetProps`] for the `HPM-LINK/1` Desktop-to-Mobile Signing Handoff modal.
    #[must_use]
    pub fn handoff_sheet_props(&self) -> HandoffSheetProps {
        let ho = &self.snapshot.signing_handoff;
        let rev = &self.snapshot.review;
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
                    .unwrap_or_else(|| "locked".to_owned());
                (0, d)
            }
        };

        let (intent_id, nonce, from_addr, journal_status) = ho.active_intent.as_ref().map_or_else(
            || {
                (
                    humanize_intent_id("preview_unsigned"),
                    84_u64,
                    "0x1111000000000000000000000000000000001111".to_owned(),
                    ho.status_message.clone(),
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
                    rec.nonce,
                    rec.submitter.clone(),
                    combined_status,
                )
            },
        );

        let paired_device = ho.link_session.as_ref().map_or_else(
            || "Awaiting companion QR scan".to_owned(),
            |d| {
                format!(
                    "{} ({} · {})",
                    d.label,
                    humanize_platform(&d.platform),
                    humanize_pairing_state(d.state)
                )
            },
        );

        let sas_display = format_visual_sas(&self.link_sas_code);

        let lock_notice = if self.snapshot.shell.fixture_mode {
            Some("Fixture preview mode (HPM_TEST_FIXTURE_MODE=1): signing dispatch is locked; QR carries non-custodial HPM-LINK/1 pairing data only.".to_owned())
        } else {
            rev.sign_gate.recovery_hint().map(ToOwned::to_owned)
        };

        let (multisig_progress, shelf_life_label) = match &ho.status {
            Some(SigningIntentStatus::CollectingSignatures {
                signed_count,
                threshold,
                shelf_life_unix_ms,
            }) => {
                let rem_mins =
                    shelf_life_unix_ms.saturating_sub(self.snapshot.shell.now_unix_ms) / 60_000;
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

        HandoffSheetProps {
            intent_id_short: intent_id,
            sas_code: sas_display,
            qr_payload: self.link_qr_payload.clone(),
            approval_digest_hex6: digest_hex6,
            transport_label: ho.preferred_transport.display_name().to_owned(),
            chain_label: self.snapshot.shell.block_pin.chain_label.clone(),
            paired_device,
            from_address: from_addr,
            to_address: rev.guard_checks.first().map_or_else(
                || "0x2222000000000000000000000000000000002222".to_owned(),
                |g| g.guard_address.clone(),
            ),
            nonce,
            journal_status,
            remaining_secs,
            total_secs: 120,
            can_dispatch: rev.sign_gate.is_ready() && !self.snapshot.shell.fixture_mode,
            lock_notice,
            wallet_verification: ho.wallet_verification.clone(),
            co_signer_brief: ho.co_signer_brief.clone(),
            signer_chips: ho.signer_chips.clone(),
            multisig_progress,
            shelf_life_label,
            show_raw_payload: self.handoff_show_raw_payload,
        }
    }

    /// Apply one [`DesktopMessage`] synchronously through [`AppCore`] (Tier-1 `<16ms`).
    pub fn update(&mut self, msg: DesktopMessage) {
        match msg {
            DesktopMessage::Navigate(route) => {
                self.tray_popover_open = false;
                self.view_menu_open = false;
                self.show_onboarding = false;
                self.palette_selected_index = 0;
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::SetCommandPalette {
                    visibility: PanelVisibility::Closed,
                });
                self.dispatch_core(AppCommand::Navigate { route });
            }
            DesktopMessage::ToggleSidebar => {
                self.sidebar_open = !self.sidebar_open;
                self.sidebar_collapsed = !self.sidebar_open;
                self.view_menu_open = false;
            }
            DesktopMessage::ToggleInspector => {
                self.view_menu_open = false;
                let next = match self.snapshot.shell.inspector {
                    PanelVisibility::Open => PanelVisibility::Closed,
                    PanelVisibility::Closed => PanelVisibility::Open,
                };
                // F4: 1180–1439px auto-hide sidebar whenever inspector opens
                if next == PanelVisibility::Open && self.width_class() == WidthClass::Compact13 {
                    self.sidebar_open = false;
                    self.sidebar_collapsed = true;
                }
                self.dispatch_core(AppCommand::SetInspector { visibility: next });
            }
            DesktopMessage::ToggleViewMenu => {
                self.tray_popover_open = false;
                self.view_menu_open = !self.view_menu_open;
            }
            DesktopMessage::DismissOverlays => {
                self.view_menu_open = false;
                self.tray_popover_open = false;
                self.arming_revealed = false;
                self.palette_selected_index = 0;
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::SetCommandPalette {
                    visibility: PanelVisibility::Closed,
                });
                if self.snapshot.signing_handoff.sheet_visibility == PanelVisibility::Open {
                    self.handoff_show_raw_payload = false;
                    self.dispatch_core(AppCommand::SetSigningSheetVisibility {
                        visibility: PanelVisibility::Closed,
                    });
                }
                // F4: `<1180px` Esc dismisses overlay inspector
                if self.width_class() == WidthClass::Narrow
                    && self.snapshot.shell.inspector == PanelVisibility::Open
                {
                    self.dispatch_core(AppCommand::SetInspector {
                        visibility: PanelVisibility::Closed,
                    });
                }
            }
            DesktopMessage::WindowResized(w) => {
                self.viewport_width_px = w.max(640.0);
                if self.width_class() == WidthClass::Compact13
                    && self.snapshot.shell.inspector == PanelVisibility::Open
                {
                    self.sidebar_open = false;
                    self.sidebar_collapsed = true;
                }
            }
            DesktopMessage::SetOnboardingVisible(visible) => {
                self.view_menu_open = false;
                self.show_onboarding = visible;
            }
            DesktopMessage::SetOnboardingStage(stage) => {
                self.dispatch_core(AppCommand::SetOnboardingStage { stage });
                self.show_onboarding = true;
            }
            DesktopMessage::OnboardingAddressChanged(addr) => {
                self.onboarding_watch_address = addr;
            }
            DesktopMessage::SubmitOnboardingWatchAddress => {
                let addr = self.onboarding_watch_address.trim().to_owned();
                if !addr.is_empty() {
                    self.history_address_input.clone_from(&addr);
                    self.dispatch_core(AppCommand::QueryHistoryAddress {
                        address: addr,
                        window_days: 90,
                    });
                    self.show_onboarding = false;
                    self.dispatch_core(AppCommand::Navigate {
                        route: Route::History,
                    });
                }
            }
            DesktopMessage::SetThemeMode(theme) => {
                self.dispatch_core(AppCommand::SetTheme { theme });
            }
            DesktopMessage::ToggleTheme => {
                let next = match self.snapshot.shell.theme {
                    ThemeMode::Dark => ThemeMode::Light,
                    ThemeMode::Light | ThemeMode::System => ThemeMode::Dark,
                };
                self.dispatch_core(AppCommand::SetTheme { theme: next });
            }
            DesktopMessage::ToggleCvd => {
                let next = match self.snapshot.shell.cvd {
                    CvdMode::Off => CvdMode::Plus,
                    CvdMode::Plus => CvdMode::Off,
                };
                self.dispatch_core(AppCommand::SetCvd { cvd: next });
            }
            DesktopMessage::ToggleContrast => {
                let next = match self.snapshot.shell.contrast {
                    ContrastMode::Standard => ContrastMode::More,
                    ContrastMode::More => ContrastMode::Standard,
                };
                self.dispatch_core(AppCommand::SetContrast { contrast: next });
            }
            DesktopMessage::TogglePrivacy => {
                self.dispatch_core(AppCommand::TogglePrivacyMode);
            }
            DesktopMessage::ToggleLocale => {
                let next = match self.snapshot.shell.locale {
                    Locale::EnUs => Locale::DeCh,
                    Locale::DeCh | Locale::Pseudo => Locale::EnUs,
                };
                self.dispatch_core(AppCommand::SetLocale { locale: next });
            }
            DesktopMessage::LoadDemoScenario(scenario) => {
                self.view_menu_open = false;
                self.arming_revealed = false;
                self.co_signer_copied = false;
                self.digest_confirm_input.clear();
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::LoadDemoScenario { scenario });
            }
            DesktopMessage::SetCommandPalette(open) => {
                self.tray_popover_open = false;
                self.view_menu_open = false;
                self.palette_selected_index = 0;
                self.dispatch_core(AppCommand::SetCommandPalette {
                    visibility: if open {
                        PanelVisibility::Open
                    } else {
                        PanelVisibility::Closed
                    },
                });
            }
            DesktopMessage::UpdatePaletteQuery(query) => {
                self.palette_selected_index = 0;
                self.dispatch_core(AppCommand::UpdateCommandPaletteQuery { query });
            }
            DesktopMessage::PaletteMoveSelection(delta) => {
                let entries = crate::shell::build_palette_entries(self);
                let count =
                    filter_palette_entries(&entries, &self.snapshot.shell.command_palette_query)
                        .len()
                        .min(MAX_PALETTE_RESULTS);
                if count == 0 {
                    self.palette_selected_index = 0;
                } else {
                    let cur = self.palette_selected_index % count;
                    let step = usize::from(delta.unsigned_abs()) % count;
                    if delta < 0 {
                        self.palette_selected_index = (cur + count - step) % count;
                    } else if delta > 0 {
                        self.palette_selected_index = (cur + step) % count;
                    }
                }
            }
            DesktopMessage::PaletteConfirmSelection => {
                if self.snapshot.shell.command_palette != PanelVisibility::Open {
                    return;
                }
                let entries = crate::shell::build_palette_entries(self);
                let matches =
                    filter_palette_entries(&entries, &self.snapshot.shell.command_palette_query);
                let visible_len = matches.len().min(MAX_PALETTE_RESULTS);
                if visible_len == 0 {
                    return;
                }
                let idx = self
                    .palette_selected_index
                    .min(visible_len.saturating_sub(1));
                if let Some(action) = matches.get(idx).map(|entry| entry.action.clone()) {
                    self.palette_selected_index = 0;
                    self.dispatch_core(AppCommand::SetCommandPalette {
                        visibility: PanelVisibility::Closed,
                    });
                    self.update(action);
                }
            }
            DesktopMessage::ToggleTrayPopover => {
                self.view_menu_open = false;
                self.tray_popover_open = !self.tray_popover_open;
            }
            DesktopMessage::RunTrayAction(action) => {
                self.tray_popover_open = false;
                match action {
                    TrayAction::OpenReviewDesk => {
                        self.dispatch_core(AppCommand::Navigate {
                            route: Route::Review,
                        });
                    }
                    TrayAction::OpenSentinel => {
                        self.dispatch_core(AppCommand::Navigate {
                            route: Route::Sentinel,
                        });
                    }
                    TrayAction::OpenSagas => {
                        self.dispatch_core(AppCommand::Navigate {
                            route: Route::Sagas,
                        });
                    }
                    TrayAction::OpenPhoneHandoff => {
                        self.update(DesktopMessage::OpenHandoffSheet);
                    }
                    TrayAction::TogglePrivacyRedaction => {
                        self.dispatch_core(AppCommand::TogglePrivacyMode);
                    }
                }
            }
            DesktopMessage::ClockTick => {
                if !self.clock_is_frozen {
                    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or_else(
                        |_| self.snapshot.shell.now_unix_ms.saturating_add(1_000),
                        |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
                    );
                    self.dispatch_core(AppCommand::Tick {
                        now_unix_ms: now_ms,
                    });
                    if (self.hold_to_arm_active || self.hold_to_arm_confirm_step)
                        && !self.is_sign_gate_armed()
                    {
                        self.reset_hold_to_arm();
                    }
                }
            }
            DesktopMessage::ClearBanner => {
                self.dispatch_core(AppCommand::ClearStatusBanner);
            }
            DesktopMessage::UpdateDigestInput(val) => {
                let cleaned: String = val
                    .trim()
                    .trim_start_matches("0x")
                    .chars()
                    .filter(char::is_ascii_hexdigit)
                    .take(16)
                    .collect();
                self.digest_confirm_input = cleaned;
            }
            DesktopMessage::HoldToArmPress => {
                if !self.is_sign_gate_armed() {
                    self.reset_hold_to_arm();
                } else if self.snapshot.shell.motion_disabled {
                    // Reduced-motion deterministic two-step confirmation ("Arm export" -> "Confirm handoff").
                    if self.hold_to_arm_confirm_step {
                        self.hold_to_arm_active = false;
                        self.hold_to_arm_started_at = None;
                        self.hold_to_arm_progress_bps = 10_000;
                        self.hold_to_arm_confirm_step = false;
                        self.arming_revealed = true;
                        self.update(DesktopMessage::OpenHandoffSheet);
                    } else {
                        self.hold_to_arm_active = false;
                        self.hold_to_arm_started_at = None;
                        self.hold_to_arm_progress_bps = 5_000;
                        self.hold_to_arm_confirm_step = true;
                        self.arming_revealed = true;
                    }
                } else if !self.hold_to_arm_active {
                    self.hold_to_arm_active = true;
                    self.hold_to_arm_started_at = Some(Instant::now());
                    self.hold_to_arm_progress_bps = 0;
                    self.hold_to_arm_confirm_step = false;
                }
            }
            DesktopMessage::HoldToArmRelease => {
                // Keep reduced-motion step 2 armed after releasing the step 1 click;
                // otherwise an early release before 720 ms silently resets to 0.
                if !(self.snapshot.shell.motion_disabled && self.hold_to_arm_confirm_step)
                    && self.hold_to_arm_active
                {
                    self.hold_to_arm_active = false;
                    self.hold_to_arm_started_at = None;
                    self.hold_to_arm_progress_bps = 0;
                }
            }
            DesktopMessage::HoldToArmTick => {
                self.advance_hold_to_arm_at(Instant::now());
            }
            DesktopMessage::CancelHoldToArm => {
                self.arming_revealed = false;
                self.reset_hold_to_arm();
            }
            DesktopMessage::CopyCoSignerBrief => {
                self.co_signer_copied = true;
            }
            DesktopMessage::ReplaceMultisigAtNonce(_nonce) => {
                self.co_signer_copied = false;
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::RequestSimulation);
            }
            DesktopMessage::RequestSimulation => {
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::RequestSimulation);
                if self.snapshot.shell.fixture_mode {
                    // In offline fixture mode immediately re-seal current demo scenario deterministically
                    let scen = self.snapshot.review.active_scenario;
                    self.dispatch_core(AppCommand::LoadDemoScenario { scenario: scen });
                }
            }
            DesktopMessage::OpenHandoffSheet => {
                if self.snapshot.review.sign_gate.is_ready()
                    && !self.snapshot.shell.fixture_mode
                    && self.snapshot.signing_handoff.active_intent.is_none()
                {
                    let sas = self.link_sas_code.to_ascii_lowercase();
                    self.dispatch_core(AppCommand::ConfirmLinkSas { sas_code: sas });
                    self.dispatch_core(AppCommand::SelectSignerTransport {
                        transport: ExternalSignerTransport::CrossDeviceHpmLink,
                    });
                    self.dispatch_core(AppCommand::InitiateSigningHandoff(Box::new(
                        InitiateHandoffParams {
                            transport: ExternalSignerTransport::CrossDeviceHpmLink,
                            wallet_name: "Safe Mobile (HPM-LINK/1)".to_owned(),
                            nonce: 84,
                            safe_tx_hash: None,
                            expected_calldata_keccak:
                                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                    .to_owned(),
                            max_fee_ceiling_wei: "5000000000000000".to_owned(),
                            gas_ceiling: 650_000,
                        },
                    )));
                }
                self.dispatch_core(AppCommand::SetSigningSheetVisibility {
                    visibility: PanelVisibility::Open,
                });
            }
            DesktopMessage::CloseHandoffSheet => {
                self.handoff_show_raw_payload = false;
                self.reset_hold_to_arm();
                self.dispatch_core(AppCommand::SetSigningSheetVisibility {
                    visibility: PanelVisibility::Closed,
                });
            }
            DesktopMessage::ToggleHandoffRawPayload => {
                self.handoff_show_raw_payload = !self.handoff_show_raw_payload;
            }
            DesktopMessage::ReconcileHandoffNonce => {
                if let Some(intent) = self.snapshot.signing_handoff.active_intent.clone() {
                    let now_ms = self.snapshot.shell.now_unix_ms;
                    self.dispatch_core(AppCommand::ReconcileSigningIntent {
                        intent_id: intent.intent_id,
                        observation: Box::new(NonceObservation {
                            now_unix_ms: now_ms,
                            account: AccountNonceObservation::Eoa {
                                pending_nonce: intent.nonce,
                                tx_at_leased_nonce: None,
                            },
                            wallet_feedback: WalletFeedback::Abandoned,
                        }),
                    });
                }
            }
            DesktopMessage::CancelHandoff => {
                if let Some(intent) = self.snapshot.signing_handoff.active_intent.clone() {
                    self.dispatch_core(AppCommand::CancelSigningHandoff {
                        intent_id: intent.intent_id,
                    });
                } else {
                    self.dispatch_core(AppCommand::SetSigningSheetVisibility {
                        visibility: PanelVisibility::Closed,
                    });
                }
            }
            DesktopMessage::SelectRailNode(node_id) => {
                self.dispatch_core(AppCommand::SelectRailNode {
                    node_id: Some(node_id),
                });
                self.dispatch_core(AppCommand::SetInspector {
                    visibility: PanelVisibility::Open,
                });
            }
            DesktopMessage::ZoomRailMap(delta) => {
                self.rail_zoom = (self.rail_zoom + delta).clamp(0.4, 1.8);
            }
            DesktopMessage::ResetRailZoom => {
                self.rail_zoom = 1.0;
            }
            DesktopMessage::ToggleStrataNode(node_id) => {
                self.dispatch_core(AppCommand::ToggleStrataNode { node_id });
            }
            DesktopMessage::SelectStrataNode(node_id) => {
                self.dispatch_core(AppCommand::SelectStrataNode {
                    node_id: Some(node_id),
                });
            }
            DesktopMessage::FleetSearchChanged(search_query) => {
                self.fleet_window_start = 0;
                let chain_filter = self.snapshot.fleet.chain_filter.clone();
                let sort_by = self.snapshot.fleet.sort_by;
                self.dispatch_core(AppCommand::UpdateFleetFilter {
                    search_query,
                    chain_filter,
                    sort_by,
                });
            }
            DesktopMessage::FleetChainFilter(chain_filter) => {
                self.fleet_window_start = 0;
                let search_query = self.snapshot.fleet.search_query.clone();
                let sort_by = self.snapshot.fleet.sort_by;
                self.dispatch_core(AppCommand::UpdateFleetFilter {
                    search_query,
                    chain_filter,
                    sort_by,
                });
            }
            DesktopMessage::FleetSort(sort_by) => {
                if self.fleet_still_water_frozen {
                    self.fleet_pending_moves = self.fleet_pending_moves.saturating_add(1);
                } else {
                    self.fleet_window_start = 0;
                    let search_query = self.snapshot.fleet.search_query.clone();
                    let chain_filter = self.snapshot.fleet.chain_filter.clone();
                    self.dispatch_core(AppCommand::UpdateFleetFilter {
                        search_query,
                        chain_filter,
                        sort_by,
                    });
                }
            }
            DesktopMessage::FleetWindowStep(delta) => {
                let total = self.snapshot.fleet.rows.len();
                let max_start = total.saturating_sub(DEFAULT_FLEET_WINDOW_ROWS);
                let step = delta.unsigned_abs();
                if delta < 0 {
                    self.fleet_window_start = self.fleet_window_start.saturating_sub(step);
                } else {
                    self.fleet_window_start =
                        self.fleet_window_start.saturating_add(step).min(max_start);
                }
            }
            DesktopMessage::SelectFleetRow(id) => {
                if let Some(pos) = self.snapshot.fleet.rows.iter().position(|r| r.id == id)
                    && (pos < self.fleet_window_start
                        || pos >= self.fleet_window_start + DEFAULT_FLEET_WINDOW_ROWS)
                {
                    self.fleet_window_start = pos;
                }
                self.fleet_selected_row_id = Some(id);
            }
            DesktopMessage::SetFleetStillWater(frozen) => {
                self.fleet_still_water_frozen = frozen;
                if !frozen {
                    self.fleet_pending_moves = 0;
                }
            }
            DesktopMessage::FlushFleetPendingMoves => {
                self.fleet_still_water_frozen = false;
                self.fleet_pending_moves = 0;
            }
            DesktopMessage::HistoryAddressChanged(addr) => {
                self.history_address_input = addr;
            }
            DesktopMessage::SubmitHistoryQuery(window_days) => {
                let address = self.history_address_input.trim().to_owned();
                if !address.is_empty() {
                    self.dispatch_core(AppCommand::QueryHistoryAddress {
                        address,
                        window_days,
                    });
                }
            }
            DesktopMessage::ScoreEditorAction(action) => {
                let is_edit = action.is_edit();
                self.hcl_editor.perform(action);
                if is_edit {
                    let buffer = self.hcl_editor.text();
                    let t0 = Instant::now();
                    self.dispatch_core(AppCommand::EditHclBuffer {
                        buffer,
                        cursor_utf16: 0,
                    });
                    self.last_intel_micros = t0.elapsed().as_micros();
                }
            }
            DesktopMessage::InsertScoreSnippet(snippet) => {
                let mut buf = self.hcl_editor.text();
                if !buf.ends_with('\n') {
                    buf.push('\n');
                }
                buf.push_str(&snippet);
                buf.push('\n');
                self.hcl_editor = text_editor::Content::with_text(&buf);
                let t0 = Instant::now();
                self.dispatch_core(AppCommand::EditHclBuffer {
                    buffer: buf,
                    cursor_utf16: 0,
                });
                self.last_intel_micros = t0.elapsed().as_micros();
            }
            DesktopMessage::ToggleSentinelDetails(event_id) => {
                if !self.expanded_sentinel_details.remove(&event_id) {
                    self.expanded_sentinel_details.insert(event_id);
                }
            }
            DesktopMessage::AckSentinelAlert(event_id) => {
                self.dispatch_core(AppCommand::AcknowledgeSentinelAlert { event_id });
            }
            DesktopMessage::SilenceSentinelAlert(event_id) => {
                self.dispatch_core(AppCommand::SilenceSentinelAlert {
                    event_id,
                    duration_secs: 3_600,
                });
            }
            DesktopMessage::PausePolicy(policy_id) => {
                self.dispatch_core(AppCommand::PauseAutomationPolicy {
                    policy_id,
                    position_id: None,
                    pause_ttl_secs: 3_600,
                });
            }
            DesktopMessage::ToggleSagaReorgDrill => {
                self.saga_show_reorg_drill = !self.saga_show_reorg_drill;
            }
            DesktopMessage::SagaConfirmSource(saga_id) => {
                self.dispatch_core(AppCommand::SagaConfirmSource {
                    saga_id,
                    src_confirmed_block: 21_402_882,
                });
            }
            DesktopMessage::SagaObserveFill(saga_id) => {
                self.dispatch_core(AppCommand::SagaObserveDestUnfinalized {
                    saga_id,
                    dst_block_number: 54_218_408,
                    dst_block_hash:
                        "0x7b9e000000000000000000000000000000000000000000000000000000009a21"
                            .to_owned(),
                    actual_delivered_amount_raw: 49_985_000_000,
                    confirmations: 3,
                });
            }
            DesktopMessage::SagaSimulateReorg(saga_id) => {
                self.dispatch_core(AppCommand::SagaRollbackDestReorg {
                    saga_id,
                    reason: "Destination reorg detected — awaiting canonical fill.".to_owned(),
                });
            }
            DesktopMessage::SagaFinalizeDest(saga_id) => {
                self.dispatch_core(AppCommand::SagaSettleReserved {
                    saga_id,
                    dst_block_hash:
                        "0x8c1f000000000000000000000000000000000000000000000000000000004d10"
                            .to_owned(),
                    actual_delivered_amount_raw: 49_985_000_000,
                    confirmations: 6,
                });
            }
            DesktopMessage::SagaRecordWave1Resim(saga_id) => {
                let now_ms = self.snapshot.shell.now_unix_ms;
                let (dst_hash, delivered) = self
                    .snapshot
                    .saga
                    .sagas
                    .iter()
                    .find(|s| s.saga_id == saga_id)
                    .map_or_else(
                        || {
                            (
                                "0x8c1f000000000000000000000000000000000000000000000000000000004d10"
                                    .to_owned(),
                                49_985_000_000_u128,
                            )
                        },
                        |s| {
                            (
                                s.dst_block_hash.clone().unwrap_or_else(|| {
                                    "0x8c1f000000000000000000000000000000000000000000000000000000004d10"
                                        .to_owned()
                                }),
                                s.actual_delivered_amount_raw.unwrap_or(s.expected_amount_raw),
                            )
                        },
                    );
                self.dispatch_core(AppCommand::SagaRecordWave1Resim {
                    saga_id,
                    receipt: Box::new(Wave1ResimReceipt {
                        dst_block_number: 54_218_414,
                        dst_block_hash: dst_hash,
                        simulated_input_amount_raw: delivered,
                        execution_id: "0xexec_wave1_4d10".to_owned(),
                        approval_digest:
                            "0x9988776655443322110099887766554433221100998877665544332211a7c910"
                                .to_owned(),
                        market_drift_bps: 4,
                        expires_at_unix_ms: now_ms.saturating_add(120_000),
                    }),
                });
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
                });
            }
        }
    }

    /// Build both the `hpm-native-harness` [`A11yTree`] and the native [`accesskit::TreeUpdate`]
    /// for the current desktop viewport (`width x height`), emitting canonical
    /// `hpm.<surface>.<element>` IDs (`SPEC-16 §7.2`), `>= 24px` touch targets, and verified
    /// WCAG 2.2 `#RRGGBB` contrast pairs.
    #[must_use]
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
            let active = matches!(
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

        // 4 calm top-bar items: Snapshot Pin (hidden on first-run onboarding), Ctrl+K, View menu, Inspector toggle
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

        // Active route semantic subtree
        let main_x = sidebar_w + 24.0;
        let main_y = header_h + 20.0;
        let content_w = (main_w - 48.0).max(280.0);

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

                // Single elevated Sign Rail card (`hpm.review.sign-rail`)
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
                if !is_offline
                    && (matches!(rev.verdict, VerdictKind::Caution | VerdictKind::Stale)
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
                let pres = present_sign_gate(
                    &rev.sign_gate,
                    "Export unsigned payload",
                    sh.fixture_mode,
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
                for (i, n) in rm.nodes.iter().enumerate() {
                    let slug = sanitize_id_segment(&n.id);
                    b.push(
                        cv,
                        A11yNodeSpec {
                            identifier: format!("hpm.railmap.node.{slug}"),
                            role: "button",
                            label: format!("Step {}: {} ({})", i + 1, n.label, n.chain),
                            value: Some(n.status.clone()),
                            description: Some(n.abi_summary.clone()),
                            bounds: A11yRect::new(
                                main_x + 24.0 + f64::from(u16::try_from(i).unwrap_or(0)) * 180.0,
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
                let tg = b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.strata.treegrid".to_owned(),
                        role: "treegrid",
                        label: "Strata 4-Layer Claim Graph".to_owned(),
                        value: Some(format!("{} nodes", st.nodes.len())),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 112.0, content_w, 420.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
                for (i, n) in st.nodes.iter().enumerate() {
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
                                main_y + 124.0 + f64::from(u16::try_from(i).unwrap_or(0)) * 38.0,
                                content_w,
                                36.0,
                            ),
                            enabled: true,
                            focused: false,
                            interactive: true,
                            contrast: None,
                            live: LiveRegion::Off,
                        },
                    );
                }
            }
            Route::Fleet => {
                let fl = &self.snapshot.fleet;
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.fleet.kpi-strip".to_owned(),
                        role: "region",
                        label: "Fleet Dual Valuation Summary".to_owned(),
                        value: Some(format!(
                            "{} ({} bps gap)",
                            fl.total_ice_realizable.display, fl.aggregate_exit_gap_bps
                        )),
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
                        value: Some(format!("{} plotted positions", fl.rows.len())),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 186.0, content_w, 112.0),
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
                        identifier: "hpm.fleet.table".to_owned(),
                        role: "grid",
                        label: "Virtualized Ledger Wall Table".to_owned(),
                        value: Some(format!("{} of {} rows", fl.rows.len(), fl.total_count)),
                        description: None,
                        bounds: A11yRect::new(main_x, main_y + 318.0, content_w, 340.0),
                        enabled: true,
                        focused: false,
                        interactive: false,
                        contrast: None,
                        live: LiveRegion::Off,
                    },
                );
            }
            Route::History => {
                let hi = &self.snapshot.history;
                b.push(
                    root,
                    A11yNodeSpec {
                        identifier: "hpm.history.address-bar".to_owned(),
                        role: "text_input",
                        label: "Arbitrary EVM Wallet Address Query".to_owned(),
                        value: Some(hi.queried_address.clone()),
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
                        value: Some(se.summary.clone()),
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
                            value: Some(if pol.paused { "paused" } else { "active" }.to_owned()),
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
                        value: Some(format!("{} active sagas", sg.active_count)),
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

        // Open overlays: Command Palette, Signing Handoff Sheet, Tray Popover
        if sh.command_palette == PanelVisibility::Open {
            b.push(
                root,
                A11yNodeSpec {
                    identifier: "hpm.shell.command-palette".to_owned(),
                    role: "dialog",
                    label: "Command Palette".to_owned(),
                    value: Some(sh.command_palette_query.clone()),
                    description: Some(
                        "Read-only jump menu; never executes blind signing.".to_owned(),
                    ),
                    bounds: A11yRect::new((width - 560.0) * 0.5, 56.0, 560.0, 466.0),
                    enabled: true,
                    focused: true,
                    interactive: false,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.ink.hex.to_owned(),
                        background_hex: p.raised.hex.to_owned(),
                        is_large_or_non_text: false,
                    }),
                    live: LiveRegion::Off,
                },
            );
        }

        if self.snapshot.signing_handoff.sheet_visibility == PanelVisibility::Open {
            let hp = self.handoff_sheet_props();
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
                    bounds: A11yRect::new(
                        (width - 740.0) * 0.5,
                        (height - 480.0) * 0.5,
                        740.0,
                        480.0,
                    ),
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
                    value: Some(hp.approval_digest_hex6),
                    description: None,
                    bounds: A11yRect::new(
                        (width - 740.0) * 0.5 + 260.0,
                        (height - 480.0) * 0.5 + 90.0,
                        440.0,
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
            b.push(
                sheet,
                A11yNodeSpec {
                    identifier: "hpm.signing.qr-code".to_owned(),
                    role: "image",
                    label: "HPM-LINK/1 Pairing QR Code".to_owned(),
                    value: Some(hp.sas_code),
                    description: Some(
                        "Scan with paired Glacier iOS or Android app over LAN mDNS.".to_owned(),
                    ),
                    bounds: A11yRect::new(
                        (width - 740.0) * 0.5 + 24.0,
                        (height - 480.0) * 0.5 + 90.0,
                        196.0,
                        196.0,
                    ),
                    enabled: true,
                    focused: false,
                    interactive: false,
                    contrast: Some(ContrastSample {
                        foreground_hex: p.ink.hex.to_owned(),
                        background_hex: p.raised.hex.to_owned(),
                        is_large_or_non_text: true,
                    }),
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
                    label: "Glacier System Tray Status Popover".to_owned(),
                    value: Some(tm.tooltip),
                    description: None,
                    bounds: A11yRect::new(width - 360.0, 56.0, 340.0, 260.0),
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
        }

        let (tree, update) = b.finish();
        debug_assert!(
            tree.nodes
                .iter()
                .filter_map(|n| n.identifier.as_deref())
                .all(is_valid_canonical_id),
            "every emitted desktop accessibility ID must match hpm.<surface>.<element>[.<id>]"
        );
        (tree, update)
    }

    /// Return remaining seconds for `ReviewSlice`'s `TtlMeter`.
    #[must_use]
    pub fn review_remaining_secs(&self) -> u64 {
        match &self.snapshot.review.sign_gate {
            SignGateState::Ready { remaining_secs, .. } => *remaining_secs,
            SignGateState::Expired { .. } => 0,
            _ => {
                if matches!(
                    self.snapshot.review.simulation_status,
                    SimulationStatus::Certified
                ) {
                    u64::from(self.snapshot.review.ttl_progress_bps) * 120 / 10_000
                } else {
                    0
                }
            }
        }
    }

    /// Map a [`StatusTone`] to a canonical [`hpm_desktop_theme::GlacierSymbol`].
    #[must_use]
    pub const fn symbol_for_tone(tone: StatusTone) -> hpm_desktop_theme::GlacierSymbol {
        match tone {
            StatusTone::Neutral => hpm_desktop_theme::GlacierSymbol::Simulated,
            StatusTone::Active => hpm_desktop_theme::GlacierSymbol::Live,
            StatusTone::Lagoon => hpm_desktop_theme::GlacierSymbol::Succeeded,
            StatusTone::Saffron => hpm_desktop_theme::GlacierSymbol::Caution,
            StatusTone::Garnet => hpm_desktop_theme::GlacierSymbol::Critical,
        }
    }
}

fn sanitize_id_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "item".to_owned()
    } else {
        out
    }
}
