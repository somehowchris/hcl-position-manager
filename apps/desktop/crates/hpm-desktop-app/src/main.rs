//! `hpm-desktop` — Native Linux & Windows Glacier Ledger ("Firn & Ice") Desktop Binary
//! (`ADR-031`, `SPEC-16`, `SPEC-17`, `SPEC-18`).
//!
//! Zero Electron · Zero React Native · Zero Tauri · Zero `WebViews` · Zero Key Custody (`INV-CLI-06`).

#![forbid(unsafe_code)]
#![expect(
    unreachable_pub,
    reason = "binary crate internal modules use pub for clarity across views"
)]

mod backend;
mod headless;
mod journal;
mod shell;
mod store;
mod views;

use std::hash::{Hash, Hasher};
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use hpm_app_core::{DemoScenario, OperatingMode, PanelVisibility, Route, VerdictKind};
use hpm_desktop_ui::{font_sans, to_iced_theme};
use iced::{Size, Subscription, Task, keyboard, time, window};
use parking_lot::Mutex;

use crate::headless::{SnapshotOptions, ensure_bundled_fonts_loaded, run_headless_snapshots};
use crate::store::{DesktopMessage, HpmDesktopApp};

/// CLI route selector for `--route`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliRoute {
    Review,
    Railmap,
    Strata,
    Fleet,
    History,
    Score,
    Sentinel,
    Saga,
}

impl CliRoute {
    const fn to_core(self) -> Route {
        match self {
            Self::Review => Route::Review,
            Self::Railmap => Route::RailMap,
            Self::Strata => Route::Strata,
            Self::Fleet => Route::Fleet,
            Self::History => Route::History,
            Self::Score => Route::Score,
            Self::Sentinel => Route::Sentinel,
            Self::Saga => Route::Sagas,
        }
    }
}

/// CLI demo scenario selector for `--scenario`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliScenario {
    Clean,
    Hazard,
    Caution,
    Expired,
    Stale,
    Offline,
}

impl CliScenario {
    const fn to_core(self) -> DemoScenario {
        match self {
            Self::Clean => DemoScenario::CleanReview,
            Self::Hazard => DemoScenario::GarnetHazard,
            Self::Caution => DemoScenario::SaffronTtlWarning,
            Self::Expired => DemoScenario::ExpiredCertificate,
            Self::Stale => DemoScenario::StaleBlockPin,
            Self::Offline => DemoScenario::OfflineReadOnly,
        }
    }
}

/// Glacier Ledger native Linux & Windows workstation binary (zero `WebView`, zero custody).
#[derive(Debug, Parser)]
#[command(name = "hpm-desktop", version, about)]
struct Cli {
    /// Render deterministic software PNG screenshots + AccessKit / hpm-native-harness A11y JSON
    /// into `<OUT_DIR>` and exit without requiring a display server.
    #[arg(long, value_name = "OUT_DIR")]
    headless_snapshot: Option<PathBuf>,

    /// Capture all 8 routes plus Dark, CVD+, High-Contrast, Hazard, Expired, Handoff, and Palette.
    #[arg(long, default_value_t = false)]
    all_routes: bool,

    /// Focus a single route on startup or inside `--headless-snapshot`.
    #[arg(long, value_enum)]
    route: Option<CliRoute>,

    /// Load a deterministic fixture scenario (`clean`, `hazard`, `caution`, `expired`, `stale`, `offline`).
    #[arg(long, value_enum)]
    scenario: Option<CliScenario>,

    /// Launch directly on the `<60s` First-Run Onboarding screen.
    #[arg(long, default_value_t = false)]
    onboarding: bool,

    /// Logical viewport width in pixels (`1440` default — panoramic editorial fit; supports `1280` 13").
    #[arg(long, default_value_t = 1440)]
    width: u32,

    /// Logical viewport height in pixels (`900` default).
    #[arg(long, default_value_t = 900)]
    height: u32,

    /// `HiDPI` raster scale factor (`1` or `2`) used by `--headless-snapshot`.
    #[arg(long, default_value_t = 1)]
    scale: u32,

    /// Explicitly opt into offline simulated demo mode (`OperatingMode::DemoLocked`).
    #[arg(long, default_value_t = false)]
    demo: bool,

    /// Self-hosted local `hpm-api` base URL (`ADR-001` RPC-only, zero third-party indexers).
    /// When omitted (and `--demo` / `HPM_TEST_FIXTURE_MODE` are unset), starts in clean
    /// `OperatingMode::OfflineUnconfigured` onboarding with zero demo fixtures.
    #[arg(long, env = "HPM_API_URL")]
    api_url: Option<String>,
}

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .try_init();

    let cli = Cli::parse();

    if let Some(out_dir) = cli.headless_snapshot {
        let opts = SnapshotOptions {
            out_dir,
            width: cli.width,
            height: cli.height,
            scale: cli.scale,
            all_routes: cli.all_routes,
            route: cli.route.map(CliRoute::to_core),
            scenario: cli.scenario.map(CliScenario::to_core),
            onboarding: cli.onboarding,
        };
        return match run_headless_snapshots(&opts) {
            Ok(manifest) => {
                let mut stdout = std::io::stdout().lock();
                let _ = writeln!(
                    stdout,
                    "hpm-desktop headless snapshot OK: {} captures written to {} (fixture_mode={}, clock_ms={})",
                    manifest.captures.len(),
                    opts.out_dir.display(),
                    manifest.fixture_mode,
                    manifest.clock_unix_ms
                );
                for cap in &manifest.captures {
                    let _ = writeln!(
                        stdout,
                        "  - {} ({}x{}, {} bytes, sha256={}…, {} a11y nodes)",
                        cap.png_file,
                        cap.png_width,
                        cap.png_height,
                        cap.png_bytes,
                        cap.png_sha256.get(..12).unwrap_or(""),
                        cap.a11y_node_count
                    );
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                let mut stderr = std::io::stderr().lock();
                let _ = writeln!(stderr, "hpm-desktop headless snapshot error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let api_url = cli.api_url;
    let force_demo = cli.demo;
    let initial_route = cli.route.map(CliRoute::to_core);
    let initial_scenario = cli.scenario.map(CliScenario::to_core);
    let start_onboarding = cli.onboarding;
    let win_w = f32::from(u16::try_from(cli.width.clamp(800, 3840)).unwrap_or(1440));
    let win_h = f32::from(u16::try_from(cli.height.clamp(600, 2160)).unwrap_or(900));

    ensure_bundled_fonts_loaded();

    let res = iced::application(
        move || {
            let mut app = HpmDesktopApp::from_env(api_url.clone(), force_demo, true);
            app.viewport_width_px = win_w;
            app.viewport_height_px = win_h;
            let mut tasks = vec![app.boot_tasks()];
            if let Some(sc) = initial_scenario {
                tasks.push(app.update(DesktopMessage::LoadDemoScenario(sc)));
            }
            if let Some(r) = initial_route {
                tasks.push(app.update(DesktopMessage::Navigate(r)));
            }
            if start_onboarding {
                tasks.push(app.update(DesktopMessage::SetOnboardingVisible(true)));
            }
            (app, Task::batch(tasks))
        },
        HpmDesktopApp::update,
        shell::view,
    )
    .title(|app: &HpmDesktopApp| format!("Glacier Ledger — {}", app.snapshot.shell.route.title()))
    .theme(|app: &HpmDesktopApp| to_iced_theme(&app.desktop_theme()))
    .subscription(app_subscription)
    .default_font(font_sans())
    .window(window::Settings {
        size: Size::new(win_w, win_h),
        min_size: Some(Size::new(960.0, 620.0)),
        ..window::Settings::default()
    })
    .run();

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "hpm-desktop GUI runtime error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn app_subscription(app: &HpmDesktopApp) -> Subscription<DesktopMessage> {
    let key_ctx = (
        app.has_modal_overlay_open(),
        app.show_onboarding,
        app.snapshot.shell.route,
        app.snapshot
            .review
            .export_authorization
            .can_export_unsigned_json,
    );
    let mut subs: Vec<Subscription<DesktopMessage>> = vec![
        keyboard::listen()
            .with(key_ctx)
            .filter_map(|((modal, onb, route, can_export), event)| match event {
                keyboard::Event::KeyPressed { key, modifiers, .. } => {
                    shell::map_key_event(&key, modifiers, modal, onb, route, can_export)
                }
                _ => None,
            }),
        window::events().filter_map(|(_id, event)| match event {
            window::Event::Resized(sz) => Some(DesktopMessage::WindowResized(sz.width)),
            window::Event::Unfocused => Some(DesktopMessage::WindowUnfocused),
            _ => None,
        }),
    ];

    if app.snapshot.shell.command_palette == PanelVisibility::Open {
        subs.push(keyboard::listen().filter_map(|event| shell::map_palette_key_event(&event)));
    } else if app.hold_to_arm_active
        || (!app.show_onboarding
            && !app.has_modal_overlay_open()
            && app.snapshot.shell.route == Route::Review
            && app.is_sign_gate_armed()
            && (app.snapshot.review.verdict == VerdictKind::Clean
                || app.is_caution_digest_matched()))
    {
        subs.push(keyboard::listen().filter_map(|event| shell::map_hold_key_event(&event)));
    }

    if app.hold_to_arm_active {
        // ~16 ms Hold-to-Arm timer subscription ONLY while actively holding toward 720 ms!
        subs.push(time::every(Duration::from_millis(16)).map(|_| DesktopMessage::HoldToArmTick));
    }

    if !app.clock_is_frozen {
        // Strictly >= 1,000ms cadence: never roll digits faster than 1s (#947)
        subs.push(time::every(Duration::from_secs(1)).map(|_| DesktopMessage::ClockTick));
        if app.snapshot.shell.operating_mode == OperatingMode::Live {
            subs.push(Subscription::run_with(
                SseSubscriptionKey {
                    api_base_url: app.api_base_url.clone(),
                    generation: app.sse_stream_generation,
                    last_event_id: Arc::clone(&app.sse_last_event_id),
                },
                sse_subscription_stream,
            ));
        }
    }

    Subscription::batch(subs)
}

/// Subscription identity key for the persistent `GET /v1/events` SSE stream.
///
/// Intentionally hashes ONLY `(api_base_url, generation)` so advancing `last_event_id` never
/// tears down the active streaming TCP connection. Reconnects share the cursor within a
/// generation. An explicit resync gets a new cursor seeded with the last processed ID.
struct SseSubscriptionKey {
    api_base_url: String,
    generation: u64,
    last_event_id: Arc<Mutex<Option<String>>>,
}

impl Hash for SseSubscriptionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.api_base_url.hash(state);
        self.generation.hash(state);
    }
}

fn sse_subscription_stream(
    key: &SseSubscriptionKey,
) -> impl iced_runtime::futures::futures::Stream<Item = DesktopMessage> + use<> {
    let base_url = key.api_base_url.clone();
    let generation = key.generation;
    let cursor = Arc::clone(&key.last_event_id);
    iced_runtime::futures::stream::channel(64, async move |mut sender| {
        let (mut rx, _stop_guard) = backend::spawn_sse_stream_channel(
            base_url,
            cursor,
            backend::SSE_RECONNECT_INITIAL_BACKOFF_MS,
            backend::SSE_RECONNECT_MAX_BACKOFF_MS,
        );
        while let Some(signal) = rx.recv().await {
            if iced_runtime::futures::futures::SinkExt::send(
                &mut sender,
                DesktopMessage::SseSignal { generation, signal },
            )
            .await
            .is_err()
            {
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::DEFAULT_API_BASE_URL;
    use hpm_app_core::engine::SimulationResultPayload;
    use hpm_app_core::fixtures::{
        DEMO_BASE_BLOCK_HASH, DEMO_CLEAN_APPROVAL_DIGEST, DEMO_CLEAN_EXECUTION_ID,
        DEMO_HOLDER_ADDRESS, DEMO_SUBMITTER_ADDRESS,
    };
    use hpm_app_core::{
        AppCommand, AppEffect, ContrastMode, CvdMode, DemoScenario, DynamicTypeSize,
        GuardCheckView, HistoryQueryStatus, Locale, MotionMode, OpStackWithdrawalPhase,
        OperatingMode, PolicyPauseState, PrivacyMode, ReviewOrigin, SimulationCertificateMeta,
        StatusTone, TestHarnessConfig, ThemeMode, VerdictKind,
    };
    use hpm_desktop_ui::{DESKTOP_MIN_HIT_TARGET_PX, is_valid_canonical_id};

    fn send(app: &mut HpmDesktopApp, msg: DesktopMessage) {
        let _ = app.update(msg);
    }

    fn certify_live_app(app: &mut HpmDesktopApp, ttl_ms: u64, blocking_hazard: bool) {
        let now_ms = app.snapshot.shell.now_unix_ms;
        send(app, DesktopMessage::RequestSimulation);
        let req_seq = app
            .recorded_effects
            .iter()
            .find_map(|e| match e {
                AppEffect::SimulateStrategy { request_seq, .. } => Some(*request_seq),
                _ => None,
            })
            .unwrap_or(1);
        let source_hash = app.snapshot.score.analysis.source_blake3_hex.clone();
        let exec = HpmDesktopApp::build_verified_unsigned_execution(
            DEMO_CLEAN_EXECUTION_ID,
            DEMO_CLEAN_APPROVAL_DIGEST,
            DEMO_CLEAN_APPROVAL_DIGEST,
            8453,
            DEMO_HOLDER_ADDRESS,
            DEMO_SUBMITTER_ADDRESS,
            "0x3333333333333333333333333333333333333333",
            7,
        );
        let cert = SimulationCertificateMeta {
            execution_id: DEMO_CLEAN_EXECUTION_ID.to_owned(),
            approval_digest: DEMO_CLEAN_APPROVAL_DIGEST.to_owned(),
            chain_id: 8453,
            block_number: 54_218_400,
            block_hash: DEMO_BASE_BLOCK_HASH.to_owned(),
            block_observed_at_unix_ms: now_ms.saturating_sub(4_000),
            expires_at_unix_ms: now_ms.saturating_add(ttl_ms),
            guard_verified: !blocking_hazard,
            source_blake3_hex: if source_hash.is_empty() {
                None
            } else {
                Some(source_hash)
            },
            unsigned_execution: Some(exec),
        };
        let hazards = if blocking_hazard {
            vec![hpm_app_core::HazardItem {
                diag_code: "HPM-HAZ-001".to_owned(),
                title: "Guard post-condition mismatch".to_owned(),
                detail: "Unexplained value leak above mandate cap".to_owned(),
                blocks_approval: true,
            }]
        } else {
            Vec::new()
        };
        let _ = app.dispatch_core(AppCommand::SimulationCompleted(Box::new(
            SimulationResultPayload {
                request_seq: req_seq,
                certificate: Some(cert),
                guard_checks: vec![GuardCheckView {
                    label: "HpmPostConditionGuardV2 (Base)".to_owned(),
                    guard_address: "0x4444…4444".to_owned(),
                    status: "Verified".to_owned(),
                    tone: StatusTone::Lagoon,
                    codehash_pin_count: 3,
                    min_output_check_count: 2,
                    health_check_count: 1,
                }],
                hazards,
                firn_mark_raw: 42_806_000_000,
                ice_realizable_raw: 42_630_500_000,
                joint_realizable_raw: None,
                gap_bps: 41,
                gas_cost_raw: 28_500_000,
                protocol_exit_fees_raw: 64_000_000,
                slippage_raw: 83_000_000,
                unexplained_leak_raw: 0,
            },
        )));
    }

    #[test]
    fn reads_all_nine_hpm_test_env_hooks_without_mutation() {
        let cfg = TestHarnessConfig::from_lookup(|k| match k {
            "HPM_TEST_FROZEN_CLOCK_MS" => Some("1795876200000".to_owned()),
            "HPM_TEST_DISABLE_MOTION" | "HPM_TEST_FIXTURE_MODE" => Some("1".to_owned()),
            "HPM_TEST_MOTION_PHASE" => Some("0.5".to_owned()),
            "HPM_TEST_THEME" => Some("dark".to_owned()),
            "HPM_TEST_CVD" => Some("plus".to_owned()),
            "HPM_TEST_CONTRAST" => Some("more".to_owned()),
            "HPM_TEST_DYNAMIC_TYPE" => Some("AX3".to_owned()),
            "HPM_TEST_LOCALE" => Some("de-CH".to_owned()),
            _ => None,
        });
        assert_eq!(cfg.frozen_clock_ms, Some(1_795_876_200_000));
        assert_eq!(cfg.motion, MotionMode::Disabled);
        assert_eq!(cfg.motion_phase_bps, Some(5_000));
        assert_eq!(cfg.theme, Some(ThemeMode::Dark));
        assert_eq!(cfg.cvd, Some(CvdMode::Plus));
        assert_eq!(cfg.contrast, Some(ContrastMode::More));
        assert_eq!(cfg.dynamic_type, Some(DynamicTypeSize::Ax3));
        assert_eq!(cfg.locale, Some(Locale::DeCh));
        assert!(cfg.fixture_mode);

        let app = HpmDesktopApp::from_config(cfg, None, true);
        let dt = app.desktop_theme();
        assert!(dt.is_dark());
        assert!(dt.palette.is_cvd_plus());
        assert!(dt.palette.is_high_contrast());
        assert!(dt.materials.opaque_chrome, "HC + CVD+ must collapse blur");
        assert!(dt.type_scale.preset.requires_vertical_reflow());
        assert!((dt.motion.seal_phase(0.1) - 0.5).abs() < 1e-4);
    }

    #[test]
    fn default_production_boot_is_unconfigured_with_zero_demo_fixtures_or_fake_sas() {
        let app = HpmDesktopApp::from_config(TestHarnessConfig::default(), None, false);
        assert_eq!(
            app.snapshot.shell.operating_mode,
            OperatingMode::OfflineUnconfigured
        );
        assert!(app.show_onboarding);
        assert_eq!(app.link_sas_code, "");
        assert!(app.link_qr_data.is_none());
        assert_eq!(app.snapshot.fleet.rows.len(), 0);
        assert!(!app.snapshot.review.export_authorization.can_launch_wallet);
        assert!(
            !app.snapshot
                .review
                .export_authorization
                .can_export_unsigned_json
        );

        let props = app.handoff_sheet_props();
        assert_eq!(props.sas_code, "");
        assert!(props.paired_device.starts_with("Not paired"));
        assert!(props.from_address.is_none());
        assert!(props.nonce.is_none());
        assert!(props.unsigned_payload_json.is_none());
    }

    #[test]
    fn all_eight_routes_emit_valid_canonical_a11y_trees_and_24px_targets() {
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        let routes = [
            (Route::Review, "hpm.review.export-cta"),
            (Route::RailMap, "hpm.railmap.canvas"),
            (Route::Strata, "hpm.strata.treegrid"),
            (Route::Fleet, "hpm.fleet.table"),
            (Route::History, "hpm.history.equity-chart"),
            (Route::Score, "hpm.score.editor"),
            (Route::Sentinel, "hpm.sentinel.shield-card"),
            (Route::Sagas, "hpm.saga.pearl-chain"),
        ];
        for (route, expected_id) in routes {
            send(&mut app, DesktopMessage::Navigate(route));
            let (tree, ak) = app.build_a11y_snapshot("s00000001", 1280.0, 800.0);
            assert_eq!(tree.nodes.len(), ak.nodes.len());
            assert!(
                tree.nodes
                    .iter()
                    .any(|n| n.identifier.as_deref() == Some(expected_id)),
                "route {route:?} missing canonical id {expected_id}"
            );
            for node in &tree.nodes {
                if let Some(id) = &node.identifier {
                    assert!(is_valid_canonical_id(id), "invalid a11y id: {id}");
                }
                if node.state.interactive && node.state.enabled {
                    assert!(
                        node.bounds.width >= DESKTOP_MIN_HIT_TARGET_PX
                            && node.bounds.height >= DESKTOP_MIN_HIT_TARGET_PX,
                        "interactive node {:?} below 24px WCAG 2.5.8 floor: {:?}",
                        node.identifier,
                        node.bounds
                    );
                }
            }
        }
    }

    #[test]
    fn hazard_scenario_replaces_verdict_band_with_garnet_hazard_slab() {
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        send(
            &mut app,
            DesktopMessage::LoadDemoScenario(DemoScenario::GarnetHazard),
        );
        assert_eq!(app.snapshot.review.verdict, VerdictKind::HazardSlab);
        assert!(!app.snapshot.review.sign_gate.is_ready());
        let (tree, _) = app.build_a11y_snapshot("s00000002", 1280.0, 800.0);
        assert!(
            tree.nodes
                .iter()
                .any(|n| n.identifier.as_deref() == Some("hpm.review.hazard-slab"))
        );
        assert!(
            !tree
                .nodes
                .iter()
                .any(|n| n.identifier.as_deref() == Some("hpm.review.verdict-band"))
        );
        let cta = tree
            .nodes
            .iter()
            .find(|n| n.identifier.as_deref() == Some("hpm.review.export-cta"))
            .expect("export CTA present");
        assert!(!cta.state.enabled, "CTA must be disabled on hazard");
    }

    #[test]
    fn privacy_toggle_redacts_tray_model_and_live_hcl_edit_updates_diagnostics_and_locks_signing() {
        let mut app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig {
                frozen_clock_ms: Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS),
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        certify_live_app(&mut app, 116_000, false);
        assert!(app.snapshot.review.export_authorization.can_launch_wallet);
        assert!(!app.snapshot.review.source_stale);

        send(&mut app, DesktopMessage::TogglePrivacy);
        assert_eq!(app.snapshot.shell.privacy, PrivacyMode::Redacted);
        assert_eq!(app.tray_model().net_realizable_display, "••••");

        // Trigger real synchronous offline hpm-app-core::intel analysis via invalid HCL edit (P0-03)
        let prev_rev = app.snapshot.slice_revs.score_rev;
        send(
            &mut app,
            DesktopMessage::InsertScoreSnippet("broken_block {{{".to_owned()),
        );
        assert!(app.snapshot.slice_revs.score_rev > prev_rev);
        assert!(
            !app.snapshot.score.analysis.ok,
            "invalid HCL must emit compiler error diagnostic"
        );
        assert!(
            app.snapshot.review.source_stale,
            "HCL edit must immediately mark Review certificate stale"
        );
        assert!(
            !app.snapshot.review.export_authorization.can_launch_wallet,
            "stale HCL edit must immediately lock signing export"
        );
    }

    #[test]
    fn headless_snapshot_renders_real_non_empty_png_and_a11y_json() {
        let out_dir = std::env::temp_dir().join("hpm-desktop-unit-snap");
        let _ = std::fs::remove_dir_all(&out_dir);
        let opts = SnapshotOptions {
            out_dir: out_dir.clone(),
            width: 1280,
            height: 800,
            scale: 1,
            all_routes: false,
            route: Some(Route::Review),
            scenario: None,
            onboarding: false,
        };
        let manifest = run_headless_snapshots(&opts).expect("headless render must succeed");
        assert_eq!(manifest.captures.len(), 1);
        let cap = manifest.captures.first().expect("1 capture");
        assert!(cap.png_bytes > 4_000, "PNG should contain real rendered UI");
        let png_data = std::fs::read(out_dir.join(&cap.png_file)).expect("read png");
        assert_eq!(
            png_data.get(0..8),
            Some(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A][..]),
            "valid PNG signature"
        );
        let a11y_raw = std::fs::read_to_string(out_dir.join(&cap.a11y_file)).expect("read a11y");
        assert!(a11y_raw.contains("hpm.review.verdict-band"));
        assert!(a11y_raw.contains("hpm.review.export-cta"));
        // Clean verdict must NOT display the 6-hex digest input box by default!
        assert!(!a11y_raw.contains("hpm.review.digest-input"));
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn responsive_width_classes_still_water_and_hold_to_arm() {
        use crate::store::WidthClass;
        use hpm_app_core::{FleetSortBy, OnboardingStage, PanelVisibility};

        // 1. DemoLocked remains permanently locked for signing, while Still Water & responsive classes work.
        let mut demo_app =
            HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        assert_eq!(
            demo_app.snapshot.shell.operating_mode,
            OperatingMode::DemoLocked
        );
        assert!(
            !demo_app
                .snapshot
                .review
                .export_authorization
                .can_launch_wallet
        );
        assert!(!demo_app.is_sign_gate_armed());

        // Wide (>= 1440): sidebar and inline inspector coexist
        send(&mut demo_app, DesktopMessage::WindowResized(1440.0));
        assert_eq!(demo_app.width_class(), WidthClass::Wide);
        send(&mut demo_app, DesktopMessage::ToggleSidebar);
        assert!(demo_app.sidebar_open);
        send(&mut demo_app, DesktopMessage::ToggleInspector);
        assert_eq!(demo_app.snapshot.shell.inspector, PanelVisibility::Open);
        assert!(demo_app.sidebar_open);

        // Compact13 (1180–1439): auto-hide sidebar when inspector opens
        send(&mut demo_app, DesktopMessage::WindowResized(1280.0));
        assert_eq!(demo_app.width_class(), WidthClass::Compact13);
        assert!(!demo_app.sidebar_open);

        // Narrow (< 1180): Esc dismisses overlay inspector
        send(&mut demo_app, DesktopMessage::WindowResized(1080.0));
        assert_eq!(demo_app.width_class(), WidthClass::Narrow);
        send(&mut demo_app, DesktopMessage::DismissOverlays);
        assert_eq!(demo_app.snapshot.shell.inspector, PanelVisibility::Closed);

        // Still Water buffers sort moves while frozen and applies queued sort upon flush!
        send(&mut demo_app, DesktopMessage::SetFleetStillWater(true));
        send(
            &mut demo_app,
            DesktopMessage::FleetSort(FleetSortBy::ExitGapDesc),
        );
        assert_eq!(demo_app.fleet_pending_moves, 1);
        assert_eq!(demo_app.fleet_pending_sort, Some(FleetSortBy::ExitGapDesc));
        send(&mut demo_app, DesktopMessage::FlushFleetPendingMoves);
        assert!(!demo_app.fleet_still_water_frozen);
        assert_eq!(demo_app.fleet_pending_moves, 0);
        assert_eq!(demo_app.snapshot.fleet.sort_by, FleetSortBy::ExitGapDesc);

        // DemoLocked refuses bypassing provenance via PairedReady!
        send(
            &mut demo_app,
            DesktopMessage::SetOnboardingStage(OnboardingStage::PairedReady),
        );
        assert!(demo_app.show_onboarding);
        assert_eq!(
            demo_app.snapshot.shell.onboarding_stage,
            OnboardingStage::DemoPortfolio,
            "DemoLocked must refuse transitioning directly to PairedReady"
        );

        // 2. Real Live mode with certified SimulationCompleted arms Clean Review Desk cleanly
        //    and allows onboarding stage transitions cleanly!
        let mut live_app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig {
                frozen_clock_ms: Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS),
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        send(
            &mut live_app,
            DesktopMessage::SetOnboardingStage(OnboardingStage::PairedReady),
        );
        assert_eq!(
            live_app.snapshot.shell.onboarding_stage,
            OnboardingStage::PairedReady
        );
        send(&mut live_app, DesktopMessage::SetOnboardingVisible(false));
        certify_live_app(&mut live_app, 116_000, false);
        assert!(live_app.is_sign_gate_armed());
        assert!(!live_app.arming_revealed);
        live_app.arming_revealed = true;
        let (tree, _) = live_app.build_a11y_snapshot("s00000009", 1440.0, 900.0);
        assert!(
            tree.nodes
                .iter()
                .any(|n| n.identifier.as_deref() == Some("hpm.review.digest-input"))
        );
    }

    #[test]
    fn hold_to_arm_720ms_timer_completes_only_when_armed_and_resets_on_early_release() {
        use hpm_desktop_theme::HOLD_TO_ARM_MS;
        use hpm_desktop_ui::sign_gate_button::illuminated_fingerprint_chars;

        // 1. Locked in DemoLocked: HoldToArmPress must never activate or open handoff.
        let mut demo_app = HpmDesktopApp::from_config(
            TestHarnessConfig {
                fixture_mode: true,
                motion: MotionMode::Enabled,
                ..TestHarnessConfig::default()
            },
            None,
            false,
        );
        assert_eq!(
            demo_app.snapshot.shell.operating_mode,
            OperatingMode::DemoLocked
        );
        assert!(!demo_app.is_sign_gate_armed());
        send(&mut demo_app, DesktopMessage::HoldToArmPress);
        assert!(!demo_app.hold_to_arm_active);
        assert_eq!(demo_app.hold_to_arm_progress_bps, 0);
        assert_eq!(
            demo_app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Closed
        );

        // 2. Armed real Live backend + certified SimulationCompleted: 720 ms real timer progression.
        let mut live_app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig {
                frozen_clock_ms: Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS),
                motion: MotionMode::Enabled,
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        certify_live_app(&mut live_app, 116_000, false);
        assert!(live_app.is_sign_gate_armed());

        send(&mut live_app, DesktopMessage::HoldToArmPress);
        assert!(live_app.hold_to_arm_active);
        let started = live_app
            .hold_to_arm_started_at
            .expect("hold start instant recorded");

        // Halfway tick (< 720 ms): illuminates 3/6 chars, does NOT open handoff!
        let _ = live_app
            .advance_hold_to_arm_at(started + Duration::from_millis(u64::from(HOLD_TO_ARM_MS) / 2));
        assert!(live_app.hold_to_arm_active);
        assert_eq!(live_app.hold_to_arm_progress_bps, 5_000);
        assert_eq!(
            illuminated_fingerprint_chars(live_app.hold_to_arm_progress_bps),
            3
        );
        assert_eq!(
            live_app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Closed
        );

        // Window blur / focus loss immediately cancels Hold-to-Arm (P0-09)!
        send(&mut live_app, DesktopMessage::WindowUnfocused);
        assert!(!live_app.hold_to_arm_active);
        assert_eq!(live_app.hold_to_arm_progress_bps, 0);

        // Early release also resets silently to 0 and keeps handoff closed.
        send(&mut live_app, DesktopMessage::HoldToArmPress);
        assert!(live_app.hold_to_arm_active);
        send(&mut live_app, DesktopMessage::HoldToArmRelease);
        assert!(!live_app.hold_to_arm_active);
        assert_eq!(live_app.hold_to_arm_progress_bps, 0);
        assert_eq!(
            live_app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Closed
        );

        // Full >= 720 ms hold initiates signing handoff cleanly and emits PersistSigningIntent!
        send(&mut live_app, DesktopMessage::HoldToArmPress);
        let started2 = live_app
            .hold_to_arm_started_at
            .expect("second hold start instant recorded");
        let _ = live_app
            .advance_hold_to_arm_at(started2 + Duration::from_millis(u64::from(HOLD_TO_ARM_MS)));
        assert!(!live_app.hold_to_arm_active);
        assert_eq!(live_app.hold_to_arm_progress_bps, 10_000);
        assert_eq!(
            illuminated_fingerprint_chars(live_app.hold_to_arm_progress_bps),
            6
        );
        assert_eq!(
            live_app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Open
        );
        assert!(
            live_app
                .recorded_effects
                .iter()
                .any(|e| matches!(e, AppEffect::PersistSigningIntent { .. })),
            "confirmed signing export must emit durable PersistSigningIntent before launching wallet"
        );

        // 3. Stays blocked under Hazard & Expired in Live mode.
        let mut hazard_app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig {
                frozen_clock_ms: Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS),
                motion: MotionMode::Enabled,
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        certify_live_app(&mut hazard_app, 116_000, true);
        assert!(!hazard_app.is_sign_gate_armed());
        send(&mut hazard_app, DesktopMessage::HoldToArmPress);
        assert!(!hazard_app.hold_to_arm_active);
        assert_eq!(hazard_app.hold_to_arm_progress_bps, 0);

        let mut expired_app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig {
                frozen_clock_ms: Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS),
                motion: MotionMode::Enabled,
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        certify_live_app(&mut expired_app, 0, false);
        assert!(!expired_app.is_sign_gate_armed());
        send(&mut expired_app, DesktopMessage::HoldToArmPress);
        assert!(!expired_app.hold_to_arm_active);

        // 4. Reduced-motion two-step confirmation ("Arm export" -> "Confirm handoff").
        let mut rm_app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig {
                frozen_clock_ms: Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS),
                motion: MotionMode::Disabled,
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        certify_live_app(&mut rm_app, 116_000, false);
        send(&mut rm_app, DesktopMessage::HoldToArmPress);
        assert!(!rm_app.hold_to_arm_active);
        assert!(rm_app.hold_to_arm_confirm_step);
        assert_eq!(rm_app.hold_to_arm_progress_bps, 5_000);
        assert_eq!(
            rm_app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Closed
        );
        // Releasing click 1 preserves step 2.
        send(&mut rm_app, DesktopMessage::HoldToArmRelease);
        assert!(rm_app.hold_to_arm_confirm_step);
        // Click 2 opens handoff cleanly.
        send(&mut rm_app, DesktopMessage::HoldToArmPress);
        assert!(!rm_app.hold_to_arm_confirm_step);
        assert_eq!(
            rm_app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Open
        );
    }

    #[test]
    fn handoff_borrows_verified_json_and_rechecks_export_permission() {
        let mut app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig {
                frozen_clock_ms: Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS),
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        certify_live_app(&mut app, 116_000, false);
        send(&mut app, DesktopMessage::OpenCertificateInspect);
        for expanded in [false, true] {
            app.handoff_show_raw_payload = expanded;
            let props = app.handoff_sheet_props();
            assert_eq!(props.show_raw_payload, expanded);
            let verified = app
                .snapshot
                .review
                .unsigned_execution
                .as_ref()
                .expect("certified simulation");
            assert!(std::ptr::eq(
                props.unsigned_payload_json.expect("authorized preview"),
                verified.unsigned_payload_json.as_str(),
            ));
        }

        // A retained execution alone must never authorize the drawer or clipboard.
        app.snapshot
            .review
            .export_authorization
            .can_export_unsigned_json = false;
        assert!(app.handoff_sheet_props().unsigned_payload_json.is_none());
        let copy = app.update(DesktopMessage::CopyUnsignedJson);
        assert!(iced_runtime::task::into_stream(copy).is_none());
        assert!(!app.unsigned_json_copied);
    }

    #[test]
    fn palette_keyboard_navigation_offline_a11y_and_handoff_humanization() {
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);

        // Command palette Arrow Up/Down wrap + Enter confirms highlighted entry (SPEC-17 order: 0=Review, 1=RailMap).
        send(&mut app, DesktopMessage::SetCommandPalette(true));
        assert_eq!(app.palette_selected_index, 0);
        send(&mut app, DesktopMessage::PaletteMoveSelection(1));
        assert_eq!(app.palette_selected_index, 1); // Rail Map (Ctrl+2 per SPEC-17)
        send(&mut app, DesktopMessage::PaletteConfirmSelection);
        assert_eq!(app.snapshot.shell.command_palette, PanelVisibility::Closed);
        assert_eq!(app.snapshot.shell.route, Route::RailMap);

        // Read-only inspect NEVER auto-dispatches InitiateSigningHandoff (P0-04)!
        send(&mut app, DesktopMessage::OpenCertificateInspect);
        assert_eq!(
            app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Open
        );
        assert!(
            app.snapshot.signing_handoff.active_intent.is_none(),
            "inspecting certificate must NEVER create a signing intent"
        );
        let props = app.handoff_sheet_props();
        assert_eq!(props.intent_id_short, "Unsigned preview");
        assert!(props.paired_device.contains("iOS · Awaiting SAS match"));
        assert_eq!(props.sas_code.len(), 7);
        assert_eq!(props.sas_code.get(3..4), Some("-"));
        assert!(!props.show_raw_payload);
        assert!(props.show_pairing_qr && !props.qr_payload.is_empty());
        assert!(std::ptr::eq(props.qr_payload, app.link_qr_payload.as_str()));
        assert!(
            props.unsigned_payload_json.is_none(),
            "DemoLocked must NEVER expose unsigned JSON"
        );
        send(&mut app, DesktopMessage::ToggleHandoffRawPayload);
        assert!(app.handoff_show_raw_payload);
        assert!(app.handoff_sheet_props().show_raw_payload);

        // Cross-agent toggles work deterministically.
        send(
            &mut app,
            DesktopMessage::ToggleSentinelDetails("evt-1".to_owned()),
        );
        assert!(app.expanded_sentinel_details.contains("evt-1"));
        send(
            &mut app,
            DesktopMessage::ToggleSentinelDetails("evt-1".to_owned()),
        );
        assert!(!app.expanded_sentinel_details.contains("evt-1"));
        assert!(!app.saga_show_reorg_drill);
        send(&mut app, DesktopMessage::ToggleSagaReorgDrill);
        assert!(app.saga_show_reorg_drill);

        // Offline review band hides 6-hex digest input in A11y tree.
        send(&mut app, DesktopMessage::Navigate(Route::Review));
        send(
            &mut app,
            DesktopMessage::LoadDemoScenario(DemoScenario::OfflineReadOnly),
        );
        let (tree, _) = app.build_a11y_snapshot("s00000010", 1440.0, 900.0);
        assert!(
            !tree
                .nodes
                .iter()
                .any(|n| n.identifier.as_deref() == Some("hpm.review.digest-input")),
            "offline snapshot must not expose an active 6-hex digest input"
        );
    }

    #[test]
    fn p0_operational_invariants_history_sentinel_sagas_and_reconciliation() {
        // 1. History invalid address fails closed & clears stale points (P0-02).
        let mut live_app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig {
                frozen_clock_ms: Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS),
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        send(
            &mut live_app,
            DesktopMessage::HistoryAddressChanged("not-an-evm-address".to_owned()),
        );
        send(&mut live_app, DesktopMessage::SubmitHistoryQuery(30));
        assert!(matches!(
            live_app.snapshot.history.query_status,
            HistoryQueryStatus::Error { .. }
        ));
        assert_eq!(live_app.snapshot.history.points.len(), 0);
        assert!(!live_app.snapshot.history.export_ready);

        // 2. Sentinel PrepareSentinelExit binds ReviewOrigin::SentinelExit, Critical cannot be snoozed,
        //    Ack does not clear unresolved_count, and PausePolicy enters PendingConfirmation (P0-07).
        let mut demo_app =
            HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        let lead = demo_app
            .snapshot
            .sentinel
            .alerts
            .first()
            .expect("demo alert")
            .clone();
        let initial_unresolved = demo_app.snapshot.sentinel.unresolved_count;
        assert!(initial_unresolved > 0);
        send(
            &mut demo_app,
            DesktopMessage::AckSentinelAlert(lead.event_id.clone()),
        );
        assert_eq!(
            demo_app.snapshot.sentinel.unresolved_count, initial_unresolved,
            "acknowledging alert must NEVER clear unresolved_count"
        );
        // Resolving alert clears unresolved_count cleanly (`P0-07`).
        send(
            &mut demo_app,
            DesktopMessage::ResolveSentinelAlert(lead.event_id.clone()),
        );
        assert!(
            demo_app.snapshot.sentinel.unresolved_count < initial_unresolved,
            "ResolveSentinelAlert must decrement unresolved_count"
        );
        send(
            &mut demo_app,
            DesktopMessage::PrepareSentinelExit(lead.event_id),
        );
        assert_eq!(demo_app.snapshot.shell.route, Route::Review);
        assert!(matches!(
            demo_app.snapshot.review.review_origin,
            ReviewOrigin::SentinelExit { .. }
        ));

        if let Some(pol) = demo_app.snapshot.sentinel.policies.first().cloned() {
            send(
                &mut demo_app,
                DesktopMessage::PausePolicy {
                    policy_id: pol.policy_id.clone(),
                    position_id: pol.position_id.clone(),
                },
            );
            let updated_pol = demo_app
                .snapshot
                .sentinel
                .policies
                .iter()
                .find(|p| p.policy_id == pol.policy_id)
                .expect("policy exists");
            assert_eq!(
                updated_pol.pause_state,
                PolicyPauseState::PendingConfirmation
            );
            assert!(
                !updated_pol.paused,
                "pause must not claim PausedConfirmed optimistically"
            );
        }

        // 3. Bridge Saga: FinalizeDest uses observed hash (no mismatch) & Resimulate works cleanly (P0-08).
        let saga_id = demo_app
            .snapshot
            .saga
            .sagas
            .first()
            .expect("demo saga")
            .saga_id
            .clone();
        send(
            &mut demo_app,
            DesktopMessage::SagaFinalizeDest(saga_id.clone()),
        );
        let finalized_saga = demo_app
            .snapshot
            .saga
            .sagas
            .iter()
            .find(|s| s.saga_id == saga_id)
            .expect("saga exists")
            .clone();
        assert_eq!(
            finalized_saga.state,
            hpm_app_core::BridgeSagaState::Wave1ResimRequired,
            "FinalizeDest must match observed destination block hash and enter Wave1ResimRequired without rollback"
        );
        assert_eq!(finalized_saga.reorg_rollback_count, 0);
        send(
            &mut demo_app,
            DesktopMessage::ResimulateSagaWave1(saga_id.clone()),
        );
        let now_demo = demo_app.snapshot.shell.now_unix_ms;
        let resim_saga = demo_app
            .snapshot
            .saga
            .sagas
            .iter()
            .find(|s| s.saga_id == saga_id)
            .expect("saga exists after resim");
        assert!(
            resim_saga.wave1_approval_eligibility(now_demo).eligible,
            "Demo ResimulateSagaWave1 in Wave1ResimRequired must produce an eligible Wave-1 receipt"
        );
        send(
            &mut demo_app,
            DesktopMessage::PrepareSagaWave1Review(saga_id.clone()),
        );
        assert_eq!(demo_app.snapshot.shell.route, Route::Review);
        assert!(matches!(
            demo_app.snapshot.review.review_origin,
            ReviewOrigin::SagaWave1 { .. }
        ));

        // Live mode ResimulateSagaWave1 emits RequestWave1Resimulation without synthetic AdvanceSagaDemo.
        let _ = live_app.dispatch_core(AppCommand::TrackBridgeSaga(Box::new(finalized_saga)));
        send(&mut live_app, DesktopMessage::ResimulateSagaWave1(saga_id));
        assert!(
            live_app
                .recorded_effects
                .iter()
                .any(|e| matches!(e, AppEffect::RequestWave1Resimulation { .. })),
            "Live ResimulateSagaWave1 must emit RequestWave1Resimulation"
        );

        // 4. Honest non-fabricated reconciliation on active handoff (P0-06) + modal isolation (P1-15).
        certify_live_app(&mut live_app, 116_000, false);
        send(&mut live_app, DesktopMessage::ConfirmSigningExport);
        let intent_id = live_app
            .snapshot
            .signing_handoff
            .active_intent
            .as_ref()
            .expect("active intent created")
            .intent_id
            .clone();
        send(
            &mut live_app,
            DesktopMessage::SigningIntentPersistedResult {
                intent_id,
                result: Ok(()),
            },
        );
        send(&mut live_app, DesktopMessage::ReconcileHandoffNonce);
        assert!(
            live_app
                .recorded_effects
                .iter()
                .any(|e| matches!(e, AppEffect::ReconcileNonceOnChain { .. })),
            "Check transaction status must emit ReconcileNonceOnChain, never fabricate Abandoned"
        );
        // Modal isolation blocks global Ctrl+4 navigation while Handoff Sheet is open.
        assert!(live_app.has_modal_overlay_open());
        let blocked_shortcut = shell::map_key_event(
            &keyboard::Key::Character("4".into()),
            keyboard::Modifiers::CTRL,
            true,
            false,
            Route::Review,
            false,
        );
        assert!(
            blocked_shortcut.is_none(),
            "global Ctrl+4 must be blocked while modal overlay is open"
        );

        // 5. OP Stack phase transition refuses premature finalize before 7-day challenge window,
        //    and recovers from ProofInvalidated back to Prove (`P0-08`).
        let now_live = live_app.snapshot.shell.now_unix_ms;
        let op_tx = "0xbbbb1111cccc2222dddd3333eeee4444ffff555500006666777788889999aaaa";
        let op_saga = hpm_app_core::BridgeSagaRecord {
            saga_id: "saga_op_test".to_owned(),
            saga_id_short: "optest".to_owned(),
            bridge_protocol: "OP Stack Canonical".to_owned(),
            src_chain_id: 10,
            src_chain_label: "OP".to_owned(),
            dst_chain_id: 1,
            dst_chain_label: "ETH".to_owned(),
            asset_symbol: "USDC".to_owned(),
            asset_decimals: 6,
            expected_amount_raw: 10_000_000_000,
            actual_delivered_amount_raw: None,
            state: hpm_app_core::BridgeSagaState::SourceConfirmed,
            src_tx_hash: op_tx.to_owned(),
            src_confirmed_block: Some(132_409_120),
            dst_block_number: None,
            dst_block_hash: None,
            current_confirmations: 12,
            target_confirmations: 64,
            reorg_rollback_count: 0,
            wave1_resim: None,
            wave1_approved_digest: None,
            wave1_tx_hash: None,
            eta_p50_secs: hpm_app_core::OP_STACK_CHALLENGE_WINDOW_SECS,
            eta_p95_secs: hpm_app_core::OP_STACK_CHALLENGE_WINDOW_SECS,
            started_at_unix_ms: now_live.saturating_sub(3_600_000),
            updated_at_unix_ms: now_live.saturating_sub(3_600_000),
            status_note: "Proven".to_owned(),
            op_stack_phase: Some(OpStackWithdrawalPhase::Prove),
            op_stack_proven_at_unix_ms: Some(now_live.saturating_sub(3_600_000)),
            op_stack_initiate_tx_hash: Some(op_tx.to_owned()),
            op_stack_prove_tx_hash: Some(op_tx.to_owned()),
            op_stack_finalize_tx_hash: None,
        };
        let _ = live_app.dispatch_core(AppCommand::TrackBridgeSaga(Box::new(op_saga)));
        // Premature Finalize (< 7 days) must be refused!
        send(
            &mut live_app,
            DesktopMessage::TransitionOpStackPhase {
                saga_id: "saga_op_test".to_owned(),
                next_phase: OpStackWithdrawalPhase::Finalize,
                tx_hash: Some(op_tx.to_owned()),
                evidence_block: Some(132_409_200),
            },
        );
        let still_prove = live_app
            .snapshot
            .saga
            .sagas
            .iter()
            .find(|s| s.saga_id == "saga_op_test")
            .expect("op saga present");
        assert_eq!(
            still_prove.op_stack_phase,
            Some(OpStackWithdrawalPhase::Prove),
            "OP Stack finalize must stay blocked during 7-day challenge window"
        );
        // ProofInvalidated -> Prove recovery works cleanly!
        send(
            &mut live_app,
            DesktopMessage::TransitionOpStackPhase {
                saga_id: "saga_op_test".to_owned(),
                next_phase: OpStackWithdrawalPhase::ProofInvalidated,
                tx_hash: None,
                evidence_block: Some(132_409_205),
            },
        );
        assert_eq!(
            live_app
                .snapshot
                .saga
                .sagas
                .iter()
                .find(|s| s.saga_id == "saga_op_test")
                .and_then(|s| s.op_stack_phase),
            Some(OpStackWithdrawalPhase::ProofInvalidated)
        );
        send(
            &mut live_app,
            DesktopMessage::TransitionOpStackPhase {
                saga_id: "saga_op_test".to_owned(),
                next_phase: OpStackWithdrawalPhase::Prove,
                tx_hash: Some(op_tx.to_owned()),
                evidence_block: Some(132_409_210),
            },
        );
        assert_eq!(
            live_app
                .snapshot
                .saga
                .sagas
                .iter()
                .find(|s| s.saga_id == "saga_op_test")
                .and_then(|s| s.op_stack_phase),
            Some(OpStackWithdrawalPhase::Prove)
        );
    }

    #[test]
    fn accesskit_live_action_routing_strata_collapse_and_topmost_overlay_dismissal() {
        use accesskit::{Action, ActionData, ActionRequest, TreeId};

        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);

        // 1. Live AccessKit bridge resolves Click on nav-fleet & Expand/Collapse on Strata row!
        let nav_fleet_id = app
            .accesskit_bridge
            .node_id_for_author("hpm.shell.nav-fleet")
            .expect("nav-fleet node present in live accesskit bridge");
        let _ = app.handle_accesskit_action(&ActionRequest {
            action: Action::Click,
            target_tree: TreeId::ROOT,
            target_node: nav_fleet_id,
            data: None,
        });
        assert_eq!(app.snapshot.shell.route, Route::Fleet);

        // Navigate to Strata and verify collapsed subtree hides descendants in A11y tree.
        send(&mut app, DesktopMessage::Navigate(Route::Strata));
        let expanded_count = crate::store::visible_strata_nodes(&app.snapshot.strata.nodes).len();
        if let Some(parent) = app
            .snapshot
            .strata
            .nodes
            .iter()
            .find(|n| {
                app.snapshot
                    .strata
                    .nodes
                    .iter()
                    .any(|c| c.parent_id.as_deref() == Some(n.id.as_str()))
            })
            .cloned()
        {
            let row_author = format!(
                "hpm.strata.row.{}",
                parent
                    .id
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    })
                    .collect::<String>()
            );
            let row_node_id = app
                .accesskit_bridge
                .node_id_for_author(&row_author)
                .expect("strata parent row present in live accesskit bridge");
            let _ = app.handle_accesskit_action(&ActionRequest {
                action: Action::Collapse,
                target_tree: TreeId::ROOT,
                target_node: row_node_id,
                data: None,
            });
            let collapsed_count =
                crate::store::visible_strata_nodes(&app.snapshot.strata.nodes).len();
            assert!(
                collapsed_count < expanded_count,
                "collapsing Strata parent must hide descendants from both UI and A11y tree"
            );
        }

        // 2. AccessKit SetValue on palette search input updates query cleanly.
        send(&mut app, DesktopMessage::SetCommandPalette(true));
        let search_node = app
            .accesskit_bridge
            .node_id_for_author("hpm.shell.palette-search")
            .expect("palette search present when palette is open");
        let _ = app.handle_accesskit_action(&ActionRequest {
            action: Action::SetValue,
            target_tree: TreeId::ROOT,
            target_node: search_node,
            data: Some(ActionData::Value("sentinel".into())),
        });
        assert_eq!(app.snapshot.shell.command_palette_query, "sentinel");

        // 3. DismissOverlays pops ONLY the single topmost overlay layer (Palette before View menu).
        app.view_menu_open = true;
        send(&mut app, DesktopMessage::DismissOverlays);
        assert_eq!(app.snapshot.shell.command_palette, PanelVisibility::Closed);
        assert!(
            app.view_menu_open,
            "second overlay must stay open after single Esc"
        );
        send(&mut app, DesktopMessage::DismissOverlays);
        assert!(!app.view_menu_open);

        // 4. Caution 6-hex digest input strips non-hex chars, caps at 6, and notifies AppCore.
        send(&mut app, DesktopMessage::Navigate(Route::Review));
        send(
            &mut app,
            DesktopMessage::UpdateDigestInput("zzBC8299ff".to_owned()),
        );
        assert_eq!(app.digest_confirm_input, "BC8299");
        assert!(app.digest_confirm_input.eq_ignore_ascii_case("bc8299"));
        assert!(app.digest_input_warning.is_some());
    }

    fn test_formatted_amount(raw: &str, display: &str) -> hpm_app_core::FormattedAmount {
        hpm_app_core::FormattedAmount {
            raw_signed: raw.to_owned(),
            display: display.to_owned(),
            unit: "USDC".to_owned(),
            decimals: 6,
            locale: Locale::EnUs,
            privacy: PrivacyMode::Visible,
        }
    }

    fn make_synthetic_strata(count: usize) -> Vec<hpm_app_core::StrataNodeView> {
        let mut nodes = Vec::with_capacity(count);
        for i in 0..count {
            let depth = u8::try_from(i % 4).unwrap_or(0);
            let group = i / 4;
            let parent_id = (depth > 0).then(|| format!("st_{}", i - 1));
            let expanded = match depth {
                0 | 2 => true,
                1 => group % 3 != 0,
                _ => false,
            };
            nodes.push(hpm_app_core::StrataNodeView {
                id: format!("st_{i}"),
                parent_id,
                depth,
                label: format!("Layer {i}"),
                protocol: "aave-v3".to_owned(),
                chain: "base".to_owned(),
                layer_kind: "vault".to_owned(),
                share_bps: 10_000,
                is_look_through_only: depth > 0,
                firn_mark: test_formatted_amount("1000000000", "1,000.00 USDC"),
                ice_realizable: test_formatted_amount("995000000", "995.00 USDC"),
                exit_gap_bps: 50,
                earned_yield_bps: 350,
                incentive_bps: 40,
                expanded,
            });
        }
        nodes
    }

    #[test]
    fn windowed_a11y_preserves_out_of_window_focus_and_gates_clean_syncs() {
        use crate::store::{A11Y_FULL_EMISSION_LIMIT, DEFAULT_A11Y_WINDOW_ROWS};
        use hpm_app_core::RailNodeView;

        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        send(&mut app, DesktopMessage::Navigate(Route::Strata));

        // 1. Small tree (<= 64 visible nodes) emits EVERY node verbatim.
        app.snapshot.strata.nodes = make_synthetic_strata(40);
        app.snapshot.strata.selected_node_id = Some("st_0".to_owned());
        app.sync_live_accesskit();
        let expected_small = crate::store::visible_strata_nodes(&app.snapshot.strata.nodes).len();
        assert!(expected_small <= A11Y_FULL_EMISSION_LIMIT);
        let (small_tree, _) = app.build_a11y_snapshot("small", 1280.0, 800.0);
        let small_rows = small_tree
            .nodes
            .iter()
            .filter(|n| {
                n.identifier
                    .as_deref()
                    .is_some_and(|id| id.starts_with("hpm.strata.row."))
            })
            .count();
        assert_eq!(small_rows, expected_small);

        // 2. Dirtiness gate: redundant sync_live_accesskit with unchanged state is a no-op!
        let rev_before = app.accesskit_bridge.revision();
        app.sync_live_accesskit();
        assert_eq!(
            app.accesskit_bridge.revision(),
            rev_before,
            "clean sync_live_accesskit must skip rebuild"
        );

        // Mutating chrome state (view_menu_open) immediately triggers a live sync.
        send(&mut app, DesktopMessage::ToggleViewMenu);
        assert_eq!(app.accesskit_bridge.revision(), rev_before + 1);
        send(&mut app, DesktopMessage::ToggleViewMenu);
        assert_eq!(app.accesskit_bridge.revision(), rev_before + 2);

        // 3. Large Strata tree (> 64 visible nodes) windows to 40 rows AND retains focused node
        //    even when scrolled well beyond the viewport window (both before and after).
        app.snapshot.strata.nodes = make_synthetic_strata(600);
        let vis_ids: Vec<String> = crate::store::visible_strata_nodes(&app.snapshot.strata.nodes)
            .into_iter()
            .map(|n| n.id.clone())
            .collect();
        assert!(vis_ids.len() > A11Y_FULL_EMISSION_LIMIT);

        // Focused node AFTER window (offset=100..140, focused=last visible)
        app.strata_a11y_window_start = 100;
        let far_after = vis_ids.last().cloned().expect("last visible node");
        app.snapshot.strata.selected_node_id = Some(far_after.clone());
        app.sync_live_accesskit();
        let (after_tree, _) = app.build_a11y_snapshot("after", 1280.0, 800.0);
        let after_rows: Vec<&str> = after_tree
            .nodes
            .iter()
            .filter_map(|n| n.identifier.as_deref())
            .filter(|id| id.starts_with("hpm.strata.row."))
            .collect();
        assert_eq!(after_rows.len(), DEFAULT_A11Y_WINDOW_ROWS + 1);
        let far_after_author = format!("hpm.strata.row.{far_after}");
        assert!(after_rows.contains(&far_after_author.as_str()));
        assert_eq!(
            app.accesskit_bridge.focused_author_id(),
            Some(far_after_author.as_str())
        );

        // Focused node BEFORE window (offset=100..140, focused=index 0)
        let far_before = vis_ids.first().cloned().expect("first visible node");
        app.snapshot.strata.selected_node_id = Some(far_before.clone());
        app.sync_live_accesskit();
        let far_before_author = format!("hpm.strata.row.{far_before}");
        assert_eq!(
            app.accesskit_bridge.focused_author_id(),
            Some(far_before_author.as_str())
        );

        // Focused node INSIDE window emits strictly DEFAULT_A11Y_WINDOW_ROWS (40)
        let in_win = vis_ids.get(110).cloned().expect("in-window node");
        app.snapshot.strata.selected_node_id = Some(in_win);
        let (in_tree, _) = app.build_a11y_snapshot("inwin", 1280.0, 800.0);
        let in_rows = in_tree
            .nodes
            .iter()
            .filter(|n| {
                n.identifier
                    .as_deref()
                    .is_some_and(|id| id.starts_with("hpm.strata.row."))
            })
            .count();
        assert_eq!(in_rows, DEFAULT_A11Y_WINDOW_ROWS);

        // 4. Large RailMap (> 64 nodes) windows to 40 + focused node with exact Step numbering.
        send(&mut app, DesktopMessage::Navigate(Route::RailMap));
        app.snapshot.rail_map.nodes = (0..300_usize)
            .map(|i| RailNodeView {
                id: format!("step_{i}"),
                label: format!("Leg {i}"),
                chain: "base".to_owned(),
                wave: u16::try_from(i / 4).unwrap_or(0),
                kind: "swap".to_owned(),
                protocol: "uniswap-v4".to_owned(),
                bundle_id: None,
                status: "ready".to_owned(),
                abi_summary: "swap()".to_owned(),
                is_async_boundary: i % 10 == 0,
                tone: StatusTone::Lagoon,
            })
            .collect();
        app.rail_a11y_window_start = 20;
        app.snapshot.rail_map.selected_node_id = Some("step_250".to_owned());
        app.sync_live_accesskit();
        let (rm_tree, _) = app.build_a11y_snapshot("rm", 1280.0, 800.0);
        let rm_nodes: Vec<_> = rm_tree
            .nodes
            .iter()
            .filter(|n| {
                n.identifier
                    .as_deref()
                    .is_some_and(|id| id.starts_with("hpm.railmap.node."))
            })
            .collect();
        assert_eq!(rm_nodes.len(), DEFAULT_A11Y_WINDOW_ROWS + 1);
        let focused_step = rm_nodes
            .iter()
            .find(|n| n.identifier.as_deref() == Some("hpm.railmap.node.step_250"))
            .expect("focused railmap step preserved");
        assert!(focused_step.state.focused);
        assert!(focused_step.label.starts_with("Step 251:"));
        assert_eq!(
            app.accesskit_bridge.focused_author_id(),
            Some("hpm.railmap.node.step_250")
        );
    }

    #[test]
    fn bundled_only_font_db_loads_all_four_glacier_voices_without_os_scan() {
        use iced::advanced::graphics::text::cosmic_text::fontdb::{Family, Query, Weight};

        let fs = hpm_desktop_ui::build_bundled_font_system();
        assert_eq!(
            fs.db().len(),
            4,
            "bundled-only font DB must contain strictly the 4 embedded TTF faces"
        );
        for (family, weight) in [
            (hpm_desktop_theme::FONT_FAMILY_SANS, Weight::NORMAL),
            (hpm_desktop_theme::FONT_FAMILY_SANS, Weight::MEDIUM),
            (hpm_desktop_theme::FONT_FAMILY_MONO, Weight::NORMAL),
            (hpm_desktop_theme::FONT_FAMILY_BRAND_SERIF, Weight::NORMAL),
        ] {
            let found = fs.db().query(&Query {
                families: &[Family::Name(family)],
                weight,
                ..Query::default()
            });
            assert!(
                found.is_some(),
                "bundled font DB must resolve {family} weight={weight:?}"
            );
        }
        // Generic family queries resolve directly to our bundled voices.
        for generic in [Family::SansSerif, Family::Serif, Family::Monospace] {
            assert!(
                fs.db()
                    .query(&Query {
                        families: &[generic],
                        ..Query::default()
                    })
                    .is_some()
            );
        }
    }

    #[test]
    fn visible_strata_nodes_matches_naive_reference_on_nested_collapsed_and_leaf_trees() {
        fn naive_visible(
            nodes: &[hpm_app_core::StrataNodeView],
        ) -> Vec<&hpm_app_core::StrataNodeView> {
            let mut out = Vec::new();
            let mut collapsed: Vec<&str> = Vec::new();
            for n in nodes {
                if let Some(pid) = n.parent_id.as_deref()
                    && collapsed.contains(&pid)
                {
                    collapsed.push(n.id.as_str());
                    continue;
                }
                if !n.expanded {
                    collapsed.push(n.id.as_str());
                }
                out.push(n);
            }
            out
        }

        // 1. Mixed nested 4-layer DFS tree with collapsed parents and expanded=false leaves
        let dfs_tree = make_synthetic_strata(400);
        let fast_ids: Vec<&str> = crate::store::visible_strata_nodes(&dfs_tree)
            .into_iter()
            .map(|n| n.id.as_str())
            .collect();
        let ref_ids: Vec<&str> = naive_visible(&dfs_tree)
            .into_iter()
            .map(|n| n.id.as_str())
            .collect();
        assert_eq!(fast_ids, ref_ids);

        // 2. Transitive hiding: collapsed root hides grandchild even when child is expanded=true!
        let mut transitive = make_synthetic_strata(4);
        if let Some(root) = transitive.get_mut(0) {
            root.expanded = false;
        }
        if let Some(mid) = transitive.get_mut(1) {
            mid.expanded = true;
        }
        let vis_t: Vec<&str> = crate::store::visible_strata_nodes(&transitive)
            .into_iter()
            .map(|n| n.id.as_str())
            .collect();
        assert_eq!(vis_t, vec!["st_0"]);

        // 3. BFS level-order topological tree parity
        let mut bfs = make_synthetic_strata(12);
        bfs.sort_by_key(|n| n.depth);
        let fast_bfs: Vec<&str> = crate::store::visible_strata_nodes(&bfs)
            .into_iter()
            .map(|n| n.id.as_str())
            .collect();
        let ref_bfs: Vec<&str> = naive_visible(&bfs)
            .into_iter()
            .map(|n| n.id.as_str())
            .collect();
        assert_eq!(fast_bfs, ref_bfs);
    }

    #[test]
    fn fleet_chain_extraction_and_gap_dot_cache_stay_consistent_across_mutations() {
        use hpm_app_core::{FleetRowView, FleetSortBy};

        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        assert_ne!(app.all_known_chains.len(), 0);
        assert!(app.cached_fleet_gap_projection().is_some());

        // 1. Mixed-case & >16 distinct chain extraction matches reference and sorts deterministically
        let synthetic_rows: Vec<FleetRowView> = (0..40_usize)
            .map(|i| FleetRowView {
                id: format!("p{i}"),
                label: format!("Pos {i}"),
                protocol: "aave-v3".to_owned(),
                chain: if i % 2 == 0 {
                    format!("  Chain_{:02} ", i % 24)
                } else {
                    format!("chain_{:02}", i % 24)
                },
                firn_mark: test_formatted_amount("50000000000", "50,000 USDC"),
                ice_realizable: test_formatted_amount("49500000000", "49,500 USDC"),
                realizable_raw: 49_500_000_000,
                delta_24h_display: "+0.1%".to_owned(),
                exit_gap_bps: 100,
                health_factor_bps: None,
                health_factor_display: "—".to_owned(),
                needs_attention: false,
                attention_reason: None,
                tone: StatusTone::Lagoon,
            })
            .collect();
        let extracted = crate::store::extract_sorted_chains(&synthetic_rows);
        assert_eq!(extracted.len(), 24);
        assert_eq!(extracted.first().map(String::as_str), Some("chain_00"));
        assert_eq!(extracted.last().map(String::as_str), Some("chain_23"));

        // 2. Clean dispatch does NOT disturb cached GapMapDot projection or all_known_chains
        let initial_chains = app.all_known_chains.clone();
        let _ = app.dispatch_core(AppCommand::SetInspector {
            visibility: PanelVisibility::Closed,
        });
        assert_eq!(app.all_known_chains, initial_chains);
        assert!(app.cached_fleet_gap_projection().is_some());

        // 3. SelectFleetRow updates is_selected in O(1) inside cached GapMapDot slice
        if let Some(second_id) = app.snapshot.fleet.rows.get(1).map(|r| r.id.clone()) {
            send(&mut app, DesktopMessage::SelectFleetRow(second_id));
            let proj = app
                .cached_fleet_gap_projection()
                .expect("cache remains valid on SelectFleetRow");
            assert_eq!(proj.selected_idx, Some(1));
            assert!(proj.dots.get(1).is_some_and(|d| d.is_selected));
            assert!(proj.dots.first().is_some_and(|d| !d.is_selected));
        }

        // 4. FLEET filter/sort mutation refreshes cached GapMapDot projection with exact parity
        send(
            &mut app,
            DesktopMessage::FleetSort(FleetSortBy::ExitGapDesc),
        );
        let proj = app
            .cached_fleet_gap_projection()
            .expect("cache refreshed after FLEET mutation");
        let expected = crate::store::project_fleet_gap_dots(
            app.visible_fleet_rows(),
            app.fleet_selected_row_id.as_deref(),
        );
        assert_eq!(proj.dots, expected.dots.as_slice());
        assert_eq!(proj.counts, expected.counts);
        assert_eq!(proj.selected_idx, expected.selected_idx);

        // 5. Still Water freeze & flush preserve cache parity
        send(&mut app, DesktopMessage::SetFleetStillWater(true));
        assert!(app.cached_fleet_gap_projection().is_some());
        send(&mut app, DesktopMessage::FlushFleetPendingMoves);
        assert!(app.cached_fleet_gap_projection().is_some());
    }

    #[test]
    fn fleet_gap_labels_follow_critical_order_without_losing_selection_or_accessibility() {
        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        send(&mut app, DesktopMessage::Navigate(Route::Fleet));
        let template = app.visible_fleet_rows().first().expect("demo row").clone();
        app.snapshot.fleet.rows = (0..1_024)
            .map(|i| hpm_app_core::FleetRowView {
                id: format!("p{i}"),
                label: format!("Position {i}"),
                exit_gap_bps: match i {
                    501 => 250,
                    1_023 => 900,
                    _ => 249,
                },
                tone: if i == 300 {
                    StatusTone::Garnet
                } else {
                    StatusTone::Lagoon
                },
                needs_attention: matches!(i, 1 | 300 | 501 | 1_023),
                ..template.clone()
            })
            .collect();
        app.refresh_fleet_gap_dots_cache();
        send(&mut app, DesktopMessage::SelectFleetRow("p1023".to_owned()));
        let proj = app.cached_fleet_gap_projection().expect("cached dots");
        assert_eq!(proj.dots.len(), 1_024);
        assert_eq!(proj.counts.critical, 3);
        assert_eq!(proj.counts.caution, 1);
        assert_eq!(proj.counts.nominal, 1_020);
        assert_eq!(proj.selected_idx, Some(1_023));
        assert!(
            proj.dots
                .last()
                .is_some_and(|d| d.is_selected && d.is_critical)
        );
        for (i, dot) in proj.dots.iter().enumerate() {
            assert_eq!(
                dot.label,
                match i {
                    300 => "Position 300",
                    501 => "Position 501",
                    _ => "",
                }
            );
        }
        let (tree, _) = app.build_a11y_snapshot("fleet", 1280.0, 800.0);
        assert!(tree.nodes.iter().any(|node| {
            node.role == "row" && node.state.focused && node.label.starts_with("Position 1023 (")
        }));

        // A formerly unlabeled critical dot becomes the first callout after a reorder.
        app.snapshot.fleet.rows.reverse();
        app.refresh_fleet_gap_dots_cache();
        let proj = app.cached_fleet_gap_projection().expect("refreshed dots");
        assert_eq!(proj.selected_idx, Some(0));
        assert_eq!(
            proj.dots
                .iter()
                .filter(|d| !d.label.is_empty())
                .map(|d| d.label.as_str())
                .collect::<Vec<_>>(),
            ["Position 1023", "Position 501"]
        );
    }

    #[test]
    fn production_scroll_keyboard_selection_and_accesskit_actions_advance_a11y_windows() {
        use crate::store::{
            DEFAULT_A11Y_WINDOW_ROWS, compute_scroll_window_start, slide_window_to_include,
        };
        use accesskit::{Action, ActionRequest, TreeId};
        use hpm_app_core::RailNodeView;

        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);

        // --- A. Strata: MainCanvasScrolled, keyboard PageDown/PageUp/Home/End, AccessKit ScrollDown/ScrollUp/ScrollIntoView ---
        send(&mut app, DesktopMessage::Navigate(Route::Strata));
        app.snapshot.strata.nodes = make_synthetic_strata(600);
        let vis_ids: Vec<String> = crate::store::visible_strata_nodes(&app.snapshot.strata.nodes)
            .into_iter()
            .map(|n| n.id.clone())
            .collect();
        let vis_len = vis_ids.len();
        let max_strata_start = vis_len.saturating_sub(DEFAULT_A11Y_WINDOW_ROWS);
        app.strata_a11y_window_start = 0;
        app.sync_live_accesskit();

        // Initially row 0 is in AccessKit bridge; a mid-window row at 50% scroll is NOT yet in 0..40.
        let expected_mid = compute_scroll_window_start(vis_len, 5_000.0, 10_800.0, 800.0);
        let mid_idx = expected_mid + 10;
        let mid_id = vis_ids.get(mid_idx).cloned().expect("mid visible row");
        let mid_author = format!("hpm.strata.row.{mid_id}");
        let tail_id = vis_ids.last().cloned().expect("last visible row");
        let tail_author = format!("hpm.strata.row.{tail_id}");
        assert!(
            app.accesskit_bridge
                .node_id_for_author(&mid_author)
                .is_none()
        );

        // 1. MainCanvasScrolled at 50% scroll advances strata_a11y_window_start and exposes unselected mid rows!
        let rev_before_scroll = app.accesskit_bridge.revision();
        send(
            &mut app,
            DesktopMessage::MainCanvasScrolled {
                offset_y_px: 5_000.0,
                content_height_px: 10_800.0,
                viewport_height_px: 800.0,
            },
        );
        assert_eq!(app.strata_a11y_window_start, expected_mid);
        assert!(app.strata_a11y_window_start > 100);
        assert_eq!(app.accesskit_bridge.revision(), rev_before_scroll + 1);
        assert!(
            app.accesskit_bridge
                .node_id_for_author(&mid_author)
                .is_some(),
            "scrolling main canvas must expose unselected middle Strata rows to AccessKit"
        );

        // Tiny sub-row scroll that keeps the same window_start is a zero-cost no-op (no AccessKit rebuild).
        let rev_steady = app.accesskit_bridge.revision();
        send(
            &mut app,
            DesktopMessage::MainCanvasScrolled {
                offset_y_px: 5_001.0,
                content_height_px: 10_800.0,
                viewport_height_px: 800.0,
            },
        );
        assert_eq!(app.strata_a11y_window_start, expected_mid);
        assert_eq!(
            app.accesskit_bridge.revision(),
            rev_steady,
            "scroll jitter within same window start must not rebuild A11yTree"
        );

        // Scrolling to 100% exposes the final unselected tail rows.
        send(
            &mut app,
            DesktopMessage::MainCanvasScrolled {
                offset_y_px: 10_000.0,
                content_height_px: 10_800.0,
                viewport_height_px: 800.0,
            },
        );
        assert_eq!(app.strata_a11y_window_start, max_strata_start);
        assert!(
            app.accesskit_bridge
                .node_id_for_author(&tail_author)
                .is_some(),
            "scrolling to bottom must expose unselected tail Strata rows to AccessKit"
        );

        // 2. Keyboard Home / PageDown / PageUp / End via shell::map_key_event drive strata_a11y_window_start!
        let home_msg = shell::map_key_event(
            &keyboard::Key::Named(keyboard::key::Named::Home),
            keyboard::Modifiers::empty(),
            false,
            false,
            Route::Strata,
            false,
        )
        .expect("Home maps to A11yWindowStep");
        send(&mut app, home_msg);
        assert_eq!(app.strata_a11y_window_start, 0);

        let pgdn_msg = shell::map_key_event(
            &keyboard::Key::Named(keyboard::key::Named::PageDown),
            keyboard::Modifiers::empty(),
            false,
            false,
            Route::Strata,
            false,
        )
        .expect("PageDown maps to A11yWindowStep");
        send(&mut app, pgdn_msg);
        assert_eq!(app.strata_a11y_window_start, DEFAULT_A11Y_WINDOW_ROWS);

        let pgup_msg = shell::map_key_event(
            &keyboard::Key::Named(keyboard::key::Named::PageUp),
            keyboard::Modifiers::empty(),
            false,
            false,
            Route::Strata,
            false,
        )
        .expect("PageUp maps to A11yWindowStep");
        send(&mut app, pgup_msg);
        assert_eq!(app.strata_a11y_window_start, 0);

        // 3. AccessKit ScrollDown / ScrollUp on hpm.strata.treegrid & ScrollIntoView on out-of-window focused row!
        let treegrid_id = app
            .accesskit_bridge
            .node_id_for_author("hpm.strata.treegrid")
            .expect("treegrid present");
        let _ = app.handle_accesskit_action(&ActionRequest {
            action: Action::ScrollDown,
            target_tree: TreeId::ROOT,
            target_node: treegrid_id,
            data: None,
        });
        assert_eq!(app.strata_a11y_window_start, DEFAULT_A11Y_WINDOW_ROWS);

        let _ = app.handle_accesskit_action(&ActionRequest {
            action: Action::ScrollUp,
            target_tree: TreeId::ROOT,
            target_node: treegrid_id,
            data: None,
        });
        assert_eq!(app.strata_a11y_window_start, 0);

        // Focus a far row while at window 0: ScrollIntoView centers the window around it!
        app.snapshot.strata.selected_node_id = Some(mid_id.clone());
        app.sync_live_accesskit();
        let mid_node = app
            .accesskit_bridge
            .node_id_for_author(&mid_author)
            .expect("focused far row retained in AccessKit tree");
        let _ = app.handle_accesskit_action(&ActionRequest {
            action: Action::ScrollIntoView,
            target_tree: TreeId::ROOT,
            target_node: mid_node,
            data: None,
        });
        assert_eq!(
            app.strata_a11y_window_start,
            slide_window_to_include(0, mid_idx, vis_len)
        );

        // Selecting a row outside the current window via DesktopMessage::SelectStrataNode slides the window!
        app.strata_a11y_window_start = 0;
        send(&mut app, DesktopMessage::SelectStrataNode(mid_id));
        assert_eq!(
            app.strata_a11y_window_start,
            slide_window_to_include(0, mid_idx, vis_len)
        );

        // --- B. Rail Map: MainCanvasScrolled, keyboard PageDown/End, AccessKit ScrollDown, SelectRailNode ---
        send(&mut app, DesktopMessage::Navigate(Route::RailMap));
        assert_eq!(app.rail_a11y_window_start, 0);
        app.snapshot.rail_map.nodes = (0..300_usize)
            .map(|i| RailNodeView {
                id: format!("step_{i}"),
                label: format!("Leg {i}"),
                chain: "base".to_owned(),
                wave: u16::try_from(i / 4).unwrap_or(0),
                kind: "swap".to_owned(),
                protocol: "uniswap-v4".to_owned(),
                bundle_id: None,
                status: "ready".to_owned(),
                abi_summary: "swap()".to_owned(),
                is_async_boundary: i % 10 == 0,
                tone: StatusTone::Lagoon,
            })
            .collect();
        app.sync_live_accesskit();
        assert!(
            app.accesskit_bridge
                .node_id_for_author("hpm.railmap.node.step_150")
                .is_none()
        );

        // MainCanvasScrolled at 50% exposes unselected middle Rail Map steps to AccessKit.
        send(
            &mut app,
            DesktopMessage::MainCanvasScrolled {
                offset_y_px: 4_000.0,
                content_height_px: 8_800.0,
                viewport_height_px: 800.0,
            },
        );
        assert_eq!(app.rail_a11y_window_start, 130);
        assert!(
            app.accesskit_bridge
                .node_id_for_author("hpm.railmap.node.step_150")
                .is_some(),
            "scrolling Rail Map must expose unselected middle steps to AccessKit"
        );

        // Keyboard End jumps to the tail window exposing step_299.
        let end_msg = shell::map_key_event(
            &keyboard::Key::Named(keyboard::key::Named::End),
            keyboard::Modifiers::empty(),
            false,
            false,
            Route::RailMap,
            false,
        )
        .expect("End maps to A11yWindowStep");
        send(&mut app, end_msg);
        assert_eq!(app.rail_a11y_window_start, 300 - DEFAULT_A11Y_WINDOW_ROWS);
        assert!(
            app.accesskit_bridge
                .node_id_for_author("hpm.railmap.node.step_299")
                .is_some()
        );

        // AccessKit ScrollUp on hpm.railmap.steps-grid moves the window back by 40.
        let steps_grid_id = app
            .accesskit_bridge
            .node_id_for_author("hpm.railmap.steps-grid")
            .expect("steps-grid present");
        let _ = app.handle_accesskit_action(&ActionRequest {
            action: Action::ScrollUp,
            target_tree: TreeId::ROOT,
            target_node: steps_grid_id,
            data: None,
        });
        assert_eq!(
            app.rail_a11y_window_start,
            300 - DEFAULT_A11Y_WINDOW_ROWS * 2
        );

        // Selecting a far step via DesktopMessage::SelectRailNode slides rail_a11y_window_start!
        app.rail_a11y_window_start = 0;
        send(
            &mut app,
            DesktopMessage::SelectRailNode("step_180".to_owned()),
        );
        assert_eq!(
            app.rail_a11y_window_start,
            slide_window_to_include(0, 180, 300)
        );
    }

    #[test]
    fn review_countdown_keeps_the_report_and_follows_core_through_expiry() {
        let mut app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig {
                frozen_clock_ms: Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS),
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        certify_live_app(&mut app, 3_000, false);
        assert!(app.is_sign_gate_armed());
        let start = app.snapshot.shell.now_unix_ms;
        assert_ne!(app.snapshot.review.guard_checks, []);
        let checks = app.snapshot.review.guard_checks.as_ptr();
        for elapsed in [1_000, 2_000, 3_000, 4_000] {
            let _ = app.dispatch_core(AppCommand::Tick {
                now_unix_ms: start + elapsed,
            });
            assert_eq!(app.snapshot.review, app.core.lock().snapshot().review);
            assert_eq!(app.snapshot.review.guard_checks.as_ptr(), checks);
            assert_eq!(app.is_sign_gate_armed(), elapsed < 3_000);
        }
    }

    #[test]
    fn clock_tick_skips_full_a11y_rebuild_on_shell_only_tick_and_sse_matches_portfolio_updated() {
        let mut live_app = HpmDesktopApp::with_live_backend(
            TestHarnessConfig::default(),
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        send(&mut live_app, DesktopMessage::Navigate(Route::Fleet));
        let rev_before = live_app.accesskit_bridge.revision();
        let now_before = live_app.snapshot.shell.now_unix_ms;
        // 1 Hz ClockTick on Fleet route only advances clock & block pin age -> skips full A11y rebuild!
        let _ = live_app.dispatch_core(AppCommand::Tick {
            now_unix_ms: now_before.saturating_add(1_000),
        });
        assert_eq!(
            live_app.snapshot.shell.now_unix_ms,
            now_before.saturating_add(1_000)
        );
        assert_eq!(
            live_app.accesskit_bridge.revision(),
            rev_before,
            "pure 1 Hz shell clock tick must skip full A11yTree rebuild"
        );

        // Persistent SSE signal persists Last-Event-ID and triggers RefreshPortfolioSnapshot on `portfolio.updated`!
        live_app.recorded_effects.clear();
        let generation = live_app.sse_stream_generation;
        send(
            &mut live_app,
            DesktopMessage::SseSignal {
                generation,
                signal: backend::SseStreamSignal::Event(backend::SseParsedEvent {
                    id: Some("evt-9001".to_owned()),
                    event: "portfolio.updated".to_owned(),
                    data: r#"{"chain_id":8453}"#.to_owned(),
                }),
            },
        );
        assert_eq!(
            live_app.snapshot.shell.last_event_id.as_deref(),
            Some("evt-9001")
        );
        assert_eq!(
            live_app.sse_last_event_id.lock().as_deref(),
            Some("evt-9001")
        );
        assert!(
            live_app
                .recorded_effects
                .iter()
                .any(|e| matches!(e, AppEffect::RefreshPortfolioSnapshot { .. })),
            "portfolio.updated SSE event must trigger RefreshPortfolioSnapshot"
        );

        // Subsequent ClockTick must preserve persisted last_event_id!
        let _ = live_app.dispatch_core(AppCommand::Tick {
            now_unix_ms: now_before.saturating_add(2_000),
        });
        assert_eq!(
            live_app.snapshot.shell.last_event_id.as_deref(),
            Some("evt-9001")
        );
    }

    #[test]
    fn virtual_window_math_and_strata_index_are_exact_without_as_casts() {
        use crate::store::{
            compute_virtual_window, non_negative_f32_to_usize_floor, strata_virtual_row_metrics,
            usize_to_f32,
        };
        use hpm_desktop_theme::{
            DesktopPlatform, DesktopTheme, MotionPolicy, ThemeConfig, TypeScalePreset,
        };

        assert_eq!(non_negative_f32_to_usize_floor(-10.0), 0);
        assert_eq!(non_negative_f32_to_usize_floor(0.0), 0);
        assert_eq!(non_negative_f32_to_usize_floor(0.99), 0);
        assert_eq!(non_negative_f32_to_usize_floor(1.0), 1);
        assert_eq!(non_negative_f32_to_usize_floor(46.9), 46);
        assert_eq!(non_negative_f32_to_usize_floor(91_218.7), 91_218);
        assert_eq!(non_negative_f32_to_usize_floor(f32::NAN), 0);
        assert!((usize_to_f32(100_000) - 100_000.0).abs() < 1.0);

        let default_theme = DesktopTheme::resolve(
            ThemeConfig::LIGHT,
            DesktopPlatform::Linux,
            false,
            TypeScalePreset::Default,
            MotionPolicy::default(),
        );
        let (_, strata_stride) = strata_virtual_row_metrics(&default_theme);

        let (s0, e0, top0, bot0) = compute_virtual_window(2_000, 0.0, 520.0, strata_stride);
        assert_eq!(s0, 0);
        assert!(
            e0 < 30,
            "virtualized window should mount < 30 rows, got {e0}"
        );
        assert!((top0 - 0.0).abs() < f32::EPSILON);
        assert!(bot0 > 80_000.0);

        let (sm, em, topm, botm) =
            compute_virtual_window(2_000, 500.0 * strata_stride, 520.0, strata_stride);
        assert!((490..=500).contains(&sm));
        assert!(em > sm && em - sm <= 30);
        assert!(topm > 20_000.0 && botm > 60_000.0);
    }

    #[test]
    fn history_and_strata_virtual_row_metrics_scale_with_dynamic_type_and_cvd() {
        use crate::store::{history_virtual_row_metrics, strata_virtual_row_metrics};
        use hpm_desktop_theme::{
            ContrastPreference, CvdPreference, DesktopPlatform, DesktopTheme, GlacierAppearance,
            MotionPolicy, ThemeConfig, TypeScalePreset,
        };

        let resolve = |preset: TypeScalePreset,
                       contrast: ContrastPreference,
                       cvd: CvdPreference|
         -> DesktopTheme {
            DesktopTheme::resolve(
                ThemeConfig {
                    appearance: GlacierAppearance::Light,
                    contrast,
                    cvd,
                    ..ThemeConfig::LIGHT
                },
                DesktopPlatform::Linux,
                false,
                preset,
                MotionPolicy::default(),
            )
        };

        let t_xs = resolve(
            TypeScalePreset::XSmall,
            ContrastPreference::Standard,
            CvdPreference::Off,
        );
        let t_def = resolve(
            TypeScalePreset::Default,
            ContrastPreference::Standard,
            CvdPreference::Off,
        );
        let t_hc = resolve(
            TypeScalePreset::Default,
            ContrastPreference::More,
            CvdPreference::Off,
        );
        let t_cvd = resolve(
            TypeScalePreset::Default,
            ContrastPreference::Standard,
            CvdPreference::Plus,
        );
        let t_ax3 = resolve(
            TypeScalePreset::Ax3,
            ContrastPreference::Standard,
            CvdPreference::Off,
        );
        let t_ax5 = resolve(
            TypeScalePreset::Ax5,
            ContrastPreference::Standard,
            CvdPreference::Off,
        );
        let t_ax5_cvd = resolve(
            TypeScalePreset::Ax5,
            ContrastPreference::Standard,
            CvdPreference::Plus,
        );

        let all_themes = vec![t_xs, t_def, t_hc, t_cvd, t_ax3, t_ax5, t_ax5_cvd];
        for theme in &all_themes {
            let (slot_h, stride) = history_virtual_row_metrics(theme);
            let border = theme.materials.tokens.control_border_px;
            assert!(
                (stride - (slot_h + border)).abs() < f32::EPSILON,
                "virtual History stride must equal pinned row height + section_rule border"
            );
            // Must comfortably exceed status_badge height (glyph/text + 8px pad + 2*border) + 12px button pad
            let glyph_px = if theme.palette.is_cvd_plus() {
                theme.palette.status_glyph_size_px()
            } else {
                15.0
            };
            let min_rendered_h = glyph_px
                .max(theme.type_scale.label_px * 1.3)
                .max(theme.type_scale.hash_px * 1.3)
                + 8.0
                + border * 2.0
                + 12.0;
            assert!(
                slot_h >= min_rendered_h,
                "pinned History row height {slot_h} must comfortably fit rendered contents ({min_rendered_h})"
            );
            assert!(
                slot_h > 34.0,
                "History row height must exceed the old 34px underestimate (got {slot_h})"
            );

            let (strata_slot, strata_stride) = strata_virtual_row_metrics(theme);
            assert!((strata_stride - (strata_slot + border)).abs() < f32::EPSILON);
            assert!(strata_slot >= 52.0);
        }

        let t_ax5_hc = resolve(
            TypeScalePreset::Ax5,
            ContrastPreference::More,
            CvdPreference::Off,
        );

        // Strictly monotonic stride scaling across the Dynamic Type ladder (`XSmall < Default < Ax3 < Ax5`)
        let type_ladder_strides = [
            history_virtual_row_metrics(&t_xs).1,
            history_virtual_row_metrics(&t_def).1,
            history_virtual_row_metrics(&t_ax3).1,
            history_virtual_row_metrics(&t_ax5).1,
        ];
        for pair in type_ladder_strides.windows(2) {
            if let [prev, next] = *pair {
                assert!(
                    prev < next,
                    "History virtual row stride must grow monotonically across Dynamic Type presets: {type_ladder_strides:?}"
                );
            }
        }

        // CVD+ expands default row stride to fit the 20px CVD+ status glyph floor;
        // High Contrast (`2px` borders + dividers) strictly expands stride at every scale.
        assert!(
            history_virtual_row_metrics(&t_cvd).1 > history_virtual_row_metrics(&t_def).1,
            "CVD+ 20px status glyph must expand default History row stride"
        );
        assert!(
            history_virtual_row_metrics(&t_hc).1 > history_virtual_row_metrics(&t_def).1,
            "ContrastPreference::More borders must expand default History row stride"
        );
        assert!(
            history_virtual_row_metrics(&t_ax5_hc).1 > history_virtual_row_metrics(&t_ax5).1,
            "ContrastPreference::More borders must expand Ax5 History row stride"
        );
        assert!(
            history_virtual_row_metrics(&t_ax5_cvd).1 >= history_virtual_row_metrics(&t_ax5).1,
            "Ax5 + CVD+ stride must remain >= Ax5 baseline"
        );
    }

    #[test]
    fn strata_scroll_syncs_accesskit_only_when_visible_window_changes() {
        use crate::store::strata_virtual_row_metrics;

        let mut app = HpmDesktopApp::from_config(TestHarnessConfig::fixture_default(), None, false);
        send(&mut app, DesktopMessage::Navigate(Route::Strata));
        let template = app
            .snapshot
            .strata
            .nodes
            .first()
            .cloned()
            .expect("demo strata has at least one template node");
        let large_nodes: Vec<_> = (0_usize..200)
            .map(|idx| {
                let mut node = template.clone();
                node.id = format!("node-{idx:03}");
                node.parent_id = None;
                node.depth = 0;
                node.expanded = true;
                node.label = format!("Position Layer {idx}");
                node
            })
            .collect();
        app.snapshot.strata.nodes = large_nodes;
        app.snapshot.slice_revs.strata_rev = app.snapshot.slice_revs.strata_rev.saturating_add(1);
        app.strata_scroll_y = 0.0;
        app.strata_viewport_height = 520.0;
        app.sync_live_accesskit();

        let initial_window = app.strata_a11y_window;
        assert_eq!(initial_window.0, 0);
        assert!(initial_window.1 > 0 && initial_window.1 < 40);
        assert!(
            app.accesskit_bridge
                .node_id_for_author("hpm.strata.row.node-000")
                .is_some(),
            "row 0 must be exposed in AccessKit at scroll top"
        );
        assert!(
            app.accesskit_bridge
                .node_id_for_author("hpm.strata.row.node-100")
                .is_none(),
            "row 100 must not yet be mounted at scroll top"
        );

        let rev_after_initial = app.accesskit_bridge.revision();

        // 1. Sub-row scroll staying within the exact same visible window MUST NOT rebuild AccessKit.
        send(
            &mut app,
            DesktopMessage::StrataScrolled {
                offset_y: 12.0,
                viewport_h: 520.0,
            },
        );
        assert_eq!(app.strata_a11y_window, initial_window);
        assert_eq!(
            app.accesskit_bridge.revision(),
            rev_after_initial,
            "sub-row scroll within the same virtual window must skip AccessKit rebuild"
        );

        // 2. Pure 1 Hz ClockTick MUST NOT rebuild AccessKit.
        let now_before = app.snapshot.shell.now_unix_ms;
        let _ = app.dispatch_core(AppCommand::Tick {
            now_unix_ms: now_before.saturating_add(1_000),
        });
        assert_eq!(
            app.accesskit_bridge.revision(),
            rev_after_initial,
            "pure 1 Hz ClockTick must skip AccessKit rebuild on Strata route"
        );

        // 3. Scrolling down past the current window (to row 100) MUST refresh AccessKitBridge!
        let (_, row_stride) = strata_virtual_row_metrics(&app.desktop_theme());
        let scroll_to_100 = 100.0 * row_stride;
        send(
            &mut app,
            DesktopMessage::StrataScrolled {
                offset_y: scroll_to_100,
                viewport_h: 520.0,
            },
        );
        let rev_after_scroll = app.accesskit_bridge.revision();
        assert!(
            rev_after_scroll > rev_after_initial,
            "scrolling past the current virtual window must refresh AccessKitBridge"
        );
        assert!(
            app.strata_a11y_window.0 <= 100 && 100 < app.strata_a11y_window.1,
            "updated strata_a11y_window {:?} must include row 100",
            app.strata_a11y_window
        );
        assert!(
            app.accesskit_bridge
                .node_id_for_author("hpm.strata.row.node-000")
                .is_none(),
            "stale row 0 must be removed from AccessKitBridge after scrolling to row 100"
        );
        assert!(
            app.accesskit_bridge
                .node_id_for_author("hpm.strata.row.node-100")
                .is_some(),
            "newly visible row 100 must be exposed in AccessKitBridge after scrolling"
        );

        // 4. Subsequent sub-row scroll (+8px) inside the new window MUST NOT rebuild AccessKit again!
        send(
            &mut app,
            DesktopMessage::StrataScrolled {
                offset_y: scroll_to_100 + 8.0,
                viewport_h: 520.0,
            },
        );
        assert_eq!(
            app.accesskit_bridge.revision(),
            rev_after_scroll,
            "sub-row scroll inside scrolled window must not trigger redundant AccessKit rebuild"
        );
    }
}
