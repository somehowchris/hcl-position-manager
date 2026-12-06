//! `hpm-desktop` — Native Linux & Windows Glacier Ledger ("Firn & Ice") Desktop Binary
//! (`ADR-031`, `SPEC-16`, `SPEC-17`, `SPEC-18`).
//!
//! Zero Electron · Zero React Native · Zero Tauri · Zero `WebViews` · Zero Key Custody (`INV-CLI-06`).

#![forbid(unsafe_code)]
#![expect(
    unreachable_pub,
    reason = "binary crate internal modules use pub for clarity across views"
)]

mod headless;
mod shell;
mod store;
mod views;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use hpm_app_core::{DemoScenario, PanelVisibility, Route, VerdictKind};
use hpm_desktop_theme::{
    GEIST_MONO_REGULAR_BYTES, GEIST_SANS_MEDIUM_BYTES, GEIST_SANS_REGULAR_BYTES,
    INSTRUMENT_SERIF_REGULAR_BYTES,
};
use hpm_desktop_ui::{font_sans, to_iced_theme};
use iced::{Size, Subscription, keyboard, time, window};

use crate::headless::{SnapshotOptions, run_headless_snapshots};
use crate::store::{DEFAULT_API_BASE_URL, DesktopMessage, HpmDesktopApp};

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

    /// Self-hosted local `hpm-api` base URL (`ADR-001` RPC-only, zero third-party indexers).
    #[arg(long, env = "HPM_API_URL", default_value = DEFAULT_API_BASE_URL)]
    api_url: String,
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
    let initial_route = cli.route.map(CliRoute::to_core);
    let initial_scenario = cli.scenario.map(CliScenario::to_core);
    let start_onboarding = cli.onboarding;
    let win_w = f32::from(u16::try_from(cli.width.clamp(800, 3840)).unwrap_or(1440));
    let win_h = f32::from(u16::try_from(cli.height.clamp(600, 2160)).unwrap_or(900));

    let res = iced::application(
        move || {
            let mut app = HpmDesktopApp::from_env(api_url.clone(), true);
            app.viewport_width_px = win_w;
            if let Some(sc) = initial_scenario {
                app.update(DesktopMessage::LoadDemoScenario(sc));
            }
            if let Some(r) = initial_route {
                app.update(DesktopMessage::Navigate(r));
            }
            if start_onboarding {
                app.update(DesktopMessage::SetOnboardingVisible(true));
            }
            app
        },
        HpmDesktopApp::update,
        shell::view,
    )
    .title(|app: &HpmDesktopApp| format!("Glacier Ledger — {}", app.snapshot.shell.route.title()))
    .theme(|app: &HpmDesktopApp| to_iced_theme(&app.desktop_theme()))
    .subscription(app_subscription)
    .default_font(font_sans())
    .font(INSTRUMENT_SERIF_REGULAR_BYTES)
    .font(GEIST_SANS_REGULAR_BYTES)
    .font(GEIST_SANS_MEDIUM_BYTES)
    .font(GEIST_MONO_REGULAR_BYTES)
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
    let mut subs: Vec<Subscription<DesktopMessage>> = vec![
        keyboard::listen().filter_map(|event| match event {
            keyboard::Event::KeyPressed { key, modifiers, .. } => {
                shell::map_key_event(&key, modifiers)
            }
            _ => None,
        }),
        window::resize_events().map(|(_id, sz)| DesktopMessage::WindowResized(sz.width)),
    ];

    if app.snapshot.shell.command_palette == PanelVisibility::Open {
        subs.push(keyboard::listen().filter_map(|event| shell::map_palette_key_event(&event)));
    } else if app.hold_to_arm_active
        || (!app.show_onboarding
            && !app.view_menu_open
            && !app.tray_popover_open
            && app.snapshot.shell.route == Route::Review
            && app.snapshot.signing_handoff.sheet_visibility == PanelVisibility::Closed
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
    }

    Subscription::batch(subs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_app_core::{
        ContrastMode, CvdMode, DemoScenario, DynamicTypeSize, Locale, MotionMode, PrivacyMode,
        TestHarnessConfig, ThemeMode, VerdictKind,
    };
    use hpm_desktop_ui::{DESKTOP_MIN_HIT_TARGET_PX, is_valid_canonical_id};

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

        let app = HpmDesktopApp::from_config(cfg, DEFAULT_API_BASE_URL.to_owned(), true);
        let dt = app.desktop_theme();
        assert!(dt.is_dark());
        assert!(dt.palette.is_cvd_plus());
        assert!(dt.palette.is_high_contrast());
        assert!(dt.materials.opaque_chrome, "HC + CVD+ must collapse blur");
        assert!(dt.type_scale.preset.requires_vertical_reflow());
        assert!((dt.motion.seal_phase(0.1) - 0.5).abs() < 1e-4);
    }

    #[test]
    fn all_eight_routes_emit_valid_canonical_a11y_trees_and_24px_targets() {
        let mut app = HpmDesktopApp::from_config(
            TestHarnessConfig::fixture_default(),
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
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
            app.update(DesktopMessage::Navigate(route));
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
        let mut app = HpmDesktopApp::from_config(
            TestHarnessConfig::fixture_default(),
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        app.update(DesktopMessage::LoadDemoScenario(DemoScenario::GarnetHazard));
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
    fn privacy_toggle_redacts_tray_model_and_live_hcl_edit_updates_diagnostics() {
        let mut app = HpmDesktopApp::from_config(
            TestHarnessConfig::fixture_default(),
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        app.update(DesktopMessage::TogglePrivacy);
        assert_eq!(app.snapshot.shell.privacy, PrivacyMode::Redacted);
        assert_eq!(app.tray_model().net_realizable_display, "••••");

        // Trigger real synchronous offline hpm-app-core::intel analysis via invalid HCL
        let prev_rev = app.snapshot.slice_revs.score_rev;
        app.update(DesktopMessage::InsertScoreSnippet(
            "broken_block {{{".to_owned(),
        ));
        assert!(app.snapshot.slice_revs.score_rev > prev_rev);
        assert!(
            !app.snapshot.score.analysis.ok,
            "invalid HCL must emit compiler error diagnostic"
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

        let mut app = HpmDesktopApp::from_config(
            TestHarnessConfig::fixture_default(),
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        // Wide (>= 1440): sidebar and inline inspector coexist
        app.update(DesktopMessage::WindowResized(1440.0));
        assert_eq!(app.width_class(), WidthClass::Wide);
        app.update(DesktopMessage::ToggleSidebar);
        assert!(app.sidebar_open);
        app.update(DesktopMessage::ToggleInspector);
        assert_eq!(app.snapshot.shell.inspector, PanelVisibility::Open);
        assert!(app.sidebar_open);

        // Compact13 (1180–1439): auto-hide sidebar when inspector opens
        app.update(DesktopMessage::WindowResized(1280.0));
        assert_eq!(app.width_class(), WidthClass::Compact13);
        assert!(!app.sidebar_open);

        // Narrow (< 1180): Esc dismisses overlay inspector
        app.update(DesktopMessage::WindowResized(1080.0));
        assert_eq!(app.width_class(), WidthClass::Narrow);
        app.update(DesktopMessage::DismissOverlays);
        assert_eq!(app.snapshot.shell.inspector, PanelVisibility::Closed);

        // Clean verdict hides digest input until Hold-to-Arm panel is revealed
        assert!(!app.arming_revealed);
        app.arming_revealed = true;
        assert!(app.arming_revealed);
        let (tree, _) = app.build_a11y_snapshot("s00000009", 1440.0, 900.0);
        assert!(
            tree.nodes
                .iter()
                .any(|n| n.identifier.as_deref() == Some("hpm.review.digest-input"))
        );

        // Still Water buffers sort moves while frozen
        app.update(DesktopMessage::SetFleetStillWater(true));
        app.update(DesktopMessage::FleetSort(FleetSortBy::ExitGapDesc));
        assert_eq!(app.fleet_pending_moves, 1);
        app.update(DesktopMessage::FlushFleetPendingMoves);
        assert!(!app.fleet_still_water_frozen);
        assert_eq!(app.fleet_pending_moves, 0);

        // Onboarding stage transitions cleanly
        app.update(DesktopMessage::SetOnboardingStage(
            OnboardingStage::PairedReady,
        ));
        assert!(app.show_onboarding);
        assert_eq!(
            app.snapshot.shell.onboarding_stage,
            OnboardingStage::PairedReady
        );
    }

    #[test]
    fn hold_to_arm_720ms_timer_completes_only_when_armed_and_resets_on_early_release() {
        use hpm_desktop_theme::HOLD_TO_ARM_MS;
        use hpm_desktop_ui::sign_gate_button::illuminated_fingerprint_chars;

        // 1. Locked in fixture_mode: HoldToArmPress must never activate or open handoff.
        let mut demo_app = HpmDesktopApp::from_config(
            TestHarnessConfig {
                fixture_mode: true,
                motion: MotionMode::Enabled,
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        demo_app.update(DesktopMessage::HoldToArmPress);
        assert!(!demo_app.hold_to_arm_active);
        assert_eq!(demo_app.hold_to_arm_progress_bps, 0);
        assert_eq!(
            demo_app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Closed
        );

        // 2. Armed live Clean review with motion enabled: 720 ms real timer progression.
        let mut live_app = HpmDesktopApp::from_config(
            TestHarnessConfig {
                fixture_mode: false,
                motion: MotionMode::Enabled,
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        // Simulate a live eRPC-backed snapshot (`with_fixture_demo` always stamps `fixture_mode = true` per NAT-002).
        live_app.snapshot.shell.fixture_mode = false;
        assert!(live_app.is_sign_gate_armed());
        live_app.update(DesktopMessage::HoldToArmPress);
        assert!(live_app.hold_to_arm_active);
        let started = live_app
            .hold_to_arm_started_at
            .expect("hold start instant recorded");

        // Halfway tick (< 720 ms): illuminates 3/6 chars, does NOT open handoff!
        live_app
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

        // Early release resets silently to 0 and keeps handoff closed.
        live_app.update(DesktopMessage::HoldToArmRelease);
        assert!(!live_app.hold_to_arm_active);
        assert_eq!(live_app.hold_to_arm_progress_bps, 0);
        assert_eq!(
            live_app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Closed
        );

        // Full >= 720 ms hold opens handoff sheet cleanly.
        live_app.update(DesktopMessage::HoldToArmPress);
        let started2 = live_app
            .hold_to_arm_started_at
            .expect("second hold start instant recorded");
        live_app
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
        live_app.update(DesktopMessage::CloseHandoffSheet);
        assert_eq!(live_app.hold_to_arm_progress_bps, 0);

        // 3. Stays blocked under Hazard, Expired, and Offline even with fixture_mode=false.
        for blocked_scenario in [
            DemoScenario::GarnetHazard,
            DemoScenario::ExpiredCertificate,
            DemoScenario::OfflineReadOnly,
        ] {
            live_app.update(DesktopMessage::LoadDemoScenario(blocked_scenario));
            live_app.snapshot.shell.fixture_mode = false;
            assert!(!live_app.is_sign_gate_armed());
            live_app.update(DesktopMessage::HoldToArmPress);
            assert!(!live_app.hold_to_arm_active);
            assert_eq!(live_app.hold_to_arm_progress_bps, 0);
            assert_eq!(
                live_app.snapshot.signing_handoff.sheet_visibility,
                PanelVisibility::Closed
            );
        }

        // 4. Reduced-motion two-step confirmation ("Arm export" -> "Confirm handoff").
        let mut rm_app = HpmDesktopApp::from_config(
            TestHarnessConfig {
                fixture_mode: false,
                motion: MotionMode::Disabled,
                ..TestHarnessConfig::default()
            },
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );
        rm_app.snapshot.shell.fixture_mode = false;
        rm_app.update(DesktopMessage::HoldToArmPress);
        assert!(!rm_app.hold_to_arm_active);
        assert!(rm_app.hold_to_arm_confirm_step);
        assert_eq!(rm_app.hold_to_arm_progress_bps, 5_000);
        assert_eq!(
            rm_app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Closed
        );
        // Releasing click 1 preserves step 2.
        rm_app.update(DesktopMessage::HoldToArmRelease);
        assert!(rm_app.hold_to_arm_confirm_step);
        // Click 2 opens handoff cleanly.
        rm_app.update(DesktopMessage::HoldToArmPress);
        assert!(!rm_app.hold_to_arm_confirm_step);
        assert_eq!(
            rm_app.snapshot.signing_handoff.sheet_visibility,
            PanelVisibility::Open
        );
    }

    #[test]
    fn palette_keyboard_navigation_offline_a11y_and_handoff_humanization() {
        let mut app = HpmDesktopApp::from_config(
            TestHarnessConfig::fixture_default(),
            DEFAULT_API_BASE_URL.to_owned(),
            false,
        );

        // Command palette Arrow Up/Down wrap + Enter confirms highlighted entry.
        app.update(DesktopMessage::SetCommandPalette(true));
        assert_eq!(app.palette_selected_index, 0);
        app.update(DesktopMessage::PaletteMoveSelection(1));
        assert_eq!(app.palette_selected_index, 1); // Portfolio Fleet
        app.update(DesktopMessage::PaletteConfirmSelection);
        assert_eq!(app.snapshot.shell.command_palette, PanelVisibility::Closed);
        assert_eq!(app.snapshot.shell.route, Route::Fleet);

        // Handoff sheet humanizes preview ID, platform/state, SAS hyphenation, and hides raw JSON.
        let props = app.handoff_sheet_props();
        assert_eq!(props.intent_id_short, "Unsigned preview");
        assert!(props.paired_device.contains("iOS · Awaiting SAS match"));
        assert_eq!(props.sas_code.len(), 7);
        assert_eq!(props.sas_code.get(3..4), Some("-"));
        assert!(!props.show_raw_payload);
        app.update(DesktopMessage::ToggleHandoffRawPayload);
        assert!(app.handoff_show_raw_payload);
        assert!(app.handoff_sheet_props().show_raw_payload);

        // Cross-agent toggles work deterministically.
        app.update(DesktopMessage::ToggleSentinelDetails("evt-1".to_owned()));
        assert!(app.expanded_sentinel_details.contains("evt-1"));
        app.update(DesktopMessage::ToggleSentinelDetails("evt-1".to_owned()));
        assert!(!app.expanded_sentinel_details.contains("evt-1"));
        assert!(!app.saga_show_reorg_drill);
        app.update(DesktopMessage::ToggleSagaReorgDrill);
        assert!(app.saga_show_reorg_drill);

        // Offline review band hides 6-hex digest input in A11y tree.
        app.update(DesktopMessage::Navigate(Route::Review));
        app.update(DesktopMessage::LoadDemoScenario(
            DemoScenario::OfflineReadOnly,
        ));
        let (tree, _) = app.build_a11y_snapshot("s00000010", 1440.0, 900.0);
        assert!(
            !tree
                .nodes
                .iter()
                .any(|n| n.identifier.as_deref() == Some("hpm.review.digest-input")),
            "offline snapshot must not expose an active 6-hex digest input"
        );
    }
}
