//! Deterministic headless PNG + accessibility-tree JSON snapshot engine
//! (`--headless-snapshot <OUT_DIR>`).
//!
//! Renders the **REAL `iced` Glacier Ledger UI widget tree** via `iced_tiny_skia::Renderer`
//! (pure-CPU Skia-compatible software rasterizer with offline bundled Geist Sans/Mono fonts —
//! zero display server, zero Vulkan driver, zero browser/WebView needed!) and writes:
//! - `<scenario>.png` (8-bit RGBA PNG, verified non-empty with SHA-256)
//! - `<scenario>.a11y.json` (`tools/native-harness` 1:1 compatible `A11yTree` with canonical `hpm.*` IDs)
//! - `<scenario>.accesskit.json` (native `accesskit::TreeUpdate` matching AT-SPI2 / UIA schema)
//! - `manifest.json` (machine-readable index of all captures + SHA-256 digests + test hook config).

use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::Once;

use hpm_app_core::engine::SimulationResultPayload;
use hpm_app_core::fixtures::{
    DEMO_BASE_BLOCK_HASH, DEMO_CLEAN_APPROVAL_DIGEST, DEMO_CLEAN_EXECUTION_ID, DEMO_HOLDER_ADDRESS,
    DEMO_SUBMITTER_ADDRESS,
};
use hpm_app_core::{
    AppCommand, AppEffect, BridgeSagaRecord, BridgeSagaState, CoSignerBrief, ContrastMode, CvdMode,
    DemoScenario, ExternalSignerTransport, GuardCheckView, OP_STACK_CHALLENGE_WINDOW_SECS,
    OpStackWithdrawalPhase, PanelVisibility, Route, SignerSignatureChip, SigningIntentRecord,
    SigningIntentStatus, SimulationCertificateMeta, StatusTone, TestHarnessConfig, ThemeMode,
    WalletVerificationView,
};
use hpm_desktop_ui::{
    A11yTree, LiveRegion, current_platform_label, font_sans, is_valid_canonical_id,
    register_bundled_fonts_zero_copy, to_iced, to_iced_theme,
};
use iced::advanced::graphics::text::font_system;
use iced::advanced::renderer::Headless as _;
use iced::{Pixels, Size, mouse};
use iced_runtime::user_interface::{self, UserInterface};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::shell;
use crate::store::{DEFAULT_API_BASE_URL, HpmDesktopApp};

static REGISTER_FONTS: Once = Once::new();

/// Synthetic EIP-712 `safeTxHash` used exclusively by the deterministic `review-multisig` capture.
const DEMO_SAFE_TX_HASH: &str =
    "0x4a2f8c91d0e3b7654c8a1f9e2b7d40536a8e1c94f2b5703d6e1a84c9b2f08401";

/// Synthetic `keccak256` calldata fingerprint used by the deterministic `review-multisig` capture.
const DEMO_CALLDATA_KECCAK: &str =
    "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Synthetic L2 withdrawal tx hash used by the deterministic `saga-opstack` capture.
const DEMO_OP_WITHDRAWAL_TX_HASH: &str =
    "0xbbbb1111cccc2222dddd3333eeee4444ffff555500006666777788889999aaaa";

/// Ensure bundled offline Instrument Serif, Geist Sans, and Geist Mono TTFs are registered once
/// in `iced`'s global `cosmic-text` font system without copying the static font blobs.
///
/// Upstream `iced_graphics 0.14` initializes its private `FONT_SYSTEM` `OnceLock` via
/// `cosmic_text::FontSystem::new_with_fonts` with no `iced::Settings` or feature toggle to skip
/// `load_system_fonts()` without patching `iced_graphics` (which would mutate `Cargo.lock`).
/// Preserving the host DB also keeps `Iced-Icons.ttf` and fallback glyphs (`▾`, `◆`, `Δ`, emoji)
/// absent from the 4 bundled TTF cmaps; for zero-scan standalone shaping call
/// [`hpm_desktop_ui::build_bundled_font_system`].
pub fn ensure_bundled_fonts_loaded() {
    REGISTER_FONTS.call_once(|| {
        let mut sys = font_system()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        register_bundled_fonts_zero_copy(sys.raw().db_mut());
    });
}

/// Typed failure returned by [`run_headless_snapshots`].
#[derive(Debug, Error)]
pub enum SnapshotError {
    /// Filesystem I/O failure.
    #[error("snapshot I/O error at {path}: {source}")]
    Io {
        /// Failing path.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// PNG encoding failure.
    #[error("PNG encode error for {path}: {source}")]
    Png {
        /// Destination PNG path.
        path: PathBuf,
        /// Underlying PNG encoder error.
        source: png::EncodingError,
    },
    /// JSON serialization failure.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    /// Invalid accessibility identifier detected fail-closed.
    #[error("non-canonical accessibility identifier emitted: {0}")]
    InvalidA11yId(String),
}

/// Options controlling headless snapshot output.
#[derive(Clone, Debug)]
pub struct SnapshotOptions {
    /// Destination directory where PNG, `.a11y.json`, `.accesskit.json`, and `manifest.json` land.
    pub out_dir: PathBuf,
    /// Logical viewport width in pixels (`1280` default — 13"-laptop friendly).
    pub width: u32,
    /// Logical viewport height in pixels (`800` default).
    pub height: u32,
    /// `HiDPI` raster scale factor (`1` default for fast deterministic CI; `2` for Retina).
    pub scale: u32,
    /// Capture all 8 routes + Light/Dark/CVD+/HC/Hazard/Expired/Offline/Armed/Multi-sig/OP-Stack matrix.
    pub all_routes: bool,
    /// Optional single route filter.
    pub route: Option<Route>,
    /// Optional demo scenario override for single-route captures (`--scenario`).
    pub scenario: Option<DemoScenario>,
    /// When true, capture the `<60s` First-Run Onboarding screen.
    pub onboarding: bool,
}

/// Single captured frame entry inside `manifest.json`.
#[derive(Clone, Debug, Serialize)]
pub struct SnapshotEntry {
    /// Stable capture slug (e.g. `"review"`, `"review-hazard"`).
    pub name: String,
    /// Active Glacier route slug.
    pub route: String,
    /// Active theme description (`"light"`, `"dark"`, `"dark-hc"`, `"light-cvd-plus"`).
    pub appearance: String,
    /// Relative PNG filename.
    pub png_file: String,
    /// Physical PNG width in pixels.
    pub png_width: u32,
    /// Physical PNG height in pixels.
    pub png_height: u32,
    /// PNG file size in bytes.
    pub png_bytes: usize,
    /// Lowercase SHA-256 hex digest of the written PNG file.
    pub png_sha256: String,
    /// Relative `hpm-native-harness` A11y JSON filename.
    pub a11y_file: String,
    /// Relative `accesskit::TreeUpdate` JSON filename.
    pub accesskit_file: String,
    /// Total semantic accessibility nodes exported.
    pub a11y_node_count: usize,
    /// Canonical `hpm.<surface>.<element>` IDs present in this capture.
    pub canonical_ids: Vec<String>,
}

/// Top-level `manifest.json` written into `<OUT_DIR>`.
#[derive(Clone, Debug, Serialize)]
pub struct SnapshotManifest {
    /// Manifest schema version (`"1.0.0"`).
    pub schema_version: &'static str,
    /// Target platform label (`"linux-desktop"` or `"windows-desktop"`).
    pub platform: &'static str,
    /// Renderer identifier (`"iced-0.14-tiny-skia"`).
    pub renderer: &'static str,
    /// Active `HPM_TEST_FIXTURE_MODE` flag.
    pub fixture_mode: bool,
    /// Active frozen clock Unix ms (from `HPM_TEST_FROZEN_CLOCK_MS` or default).
    pub clock_unix_ms: u64,
    /// Ordered list of generated snapshot entries.
    pub captures: Vec<SnapshotEntry>,
}

/// Execute headless deterministic rendering and write all PNG + A11y JSON + `manifest.json` files.
pub fn run_headless_snapshots(opts: &SnapshotOptions) -> Result<SnapshotManifest, SnapshotError> {
    ensure_bundled_fonts_loaded();
    fs::create_dir_all(&opts.out_dir).map_err(|source| SnapshotError::Io {
        path: opts.out_dir.clone(),
        source,
    })?;

    let mut base_cfg = TestHarnessConfig::from_env();
    // Deterministic headless rendering always pins clock & disables motion if not specified.
    if base_cfg.frozen_clock_ms.is_none() {
        base_cfg.frozen_clock_ms = Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS);
    }
    base_cfg.motion = hpm_app_core::MotionMode::Disabled;
    if base_cfg.motion_phase_bps.is_none() {
        base_cfg.motion_phase_bps = Some(10_000);
    }

    let mut plan: Vec<CaptureSpec> = Vec::new();
    if opts.onboarding {
        plan.push(CaptureSpec {
            scenario: opts.scenario.unwrap_or(DemoScenario::CleanReview),
            show_onboarding: true,
            ..CaptureSpec::route("onboarding", Route::Review)
        });
    } else if let Some(single) = opts.route {
        let name = single.a11y_surface();
        plan.push(CaptureSpec {
            scenario: opts.scenario.unwrap_or(DemoScenario::CleanReview),
            ..CaptureSpec::route(name, single)
        });
    } else if opts.all_routes {
        plan.extend([
            CaptureSpec::route("review-light", Route::Review),
            CaptureSpec {
                theme_override: Some(ThemeMode::Dark),
                cvd_override: Some(CvdMode::Off),
                contrast_override: Some(ContrastMode::Standard),
                ..CaptureSpec::route("review-dark", Route::Review)
            },
            CaptureSpec {
                scenario: DemoScenario::SaffronTtlWarning,
                theme_override: Some(ThemeMode::Light),
                cvd_override: Some(CvdMode::Plus),
                contrast_override: Some(ContrastMode::Standard),
                ..CaptureSpec::route("review-cvd-plus", Route::Review)
            },
            CaptureSpec {
                theme_override: Some(ThemeMode::Dark),
                cvd_override: Some(CvdMode::Off),
                contrast_override: Some(ContrastMode::More),
                ..CaptureSpec::route("review-dark-hc", Route::Review)
            },
            CaptureSpec {
                scenario: DemoScenario::GarnetHazard,
                ..CaptureSpec::route("review-hazard", Route::Review)
            },
            CaptureSpec {
                scenario: DemoScenario::ExpiredCertificate,
                ..CaptureSpec::route("review-expired", Route::Review)
            },
            CaptureSpec {
                scenario: DemoScenario::OfflineReadOnly,
                ..CaptureSpec::route("review-offline", Route::Review)
            },
            CaptureSpec {
                preset: CapturePreset::LiveArmed,
                min_height: Some(980),
                ..CaptureSpec::route("review-armed", Route::Review)
            },
            CaptureSpec {
                preset: CapturePreset::MultisigCollecting,
                min_height: Some(1_200),
                ..CaptureSpec::route("review-multisig", Route::Review)
            },
            CaptureSpec::route("railmap", Route::RailMap),
            CaptureSpec::route("strata", Route::Strata),
            CaptureSpec::route("fleet", Route::Fleet),
            CaptureSpec::route("history", Route::History),
            CaptureSpec::route("score", Route::Score),
            CaptureSpec::route("sentinel", Route::Sentinel),
            CaptureSpec::route("saga", Route::Sagas),
            CaptureSpec {
                preset: CapturePreset::OpStackProve,
                ..CaptureSpec::route("saga-opstack", Route::Sagas)
            },
            CaptureSpec {
                open_handoff: true,
                ..CaptureSpec::route("handoff-sheet", Route::Review)
            },
            CaptureSpec {
                open_palette: true,
                ..CaptureSpec::route("command-palette", Route::Review)
            },
            CaptureSpec {
                show_onboarding: true,
                ..CaptureSpec::route("onboarding", Route::Review)
            },
        ]);
    } else {
        // Default smoke bundle matching `ui-v3` + Fable 5.2 verification checklist:
        // review, review-dark, review-hazard, fleet, handoff, sentinel, score, onboarding!
        plan.extend([
            CaptureSpec::route("review", Route::Review),
            CaptureSpec {
                theme_override: Some(ThemeMode::Dark),
                cvd_override: Some(CvdMode::Off),
                contrast_override: Some(ContrastMode::Standard),
                ..CaptureSpec::route("review-dark", Route::Review)
            },
            CaptureSpec {
                scenario: DemoScenario::GarnetHazard,
                ..CaptureSpec::route("review-hazard", Route::Review)
            },
            CaptureSpec::route("fleet", Route::Fleet),
            CaptureSpec {
                open_handoff: true,
                ..CaptureSpec::route("handoff", Route::Review)
            },
            CaptureSpec::route("sentinel", Route::Sentinel),
            CaptureSpec::route("score", Route::Score),
            CaptureSpec {
                show_onboarding: true,
                ..CaptureSpec::route("onboarding", Route::Review)
            },
        ]);
    }

    let prepared = prepare_captures_stage1(&plan, base_cfg, opts)?;
    let captures = rasterize_and_encode_stage2(prepared, opts)?;

    let manifest = SnapshotManifest {
        schema_version: "1.0.0",
        platform: current_platform_label(),
        renderer: "iced-0.14-tiny-skia",
        fixture_mode: base_cfg.fixture_mode,
        clock_unix_ms: base_cfg.initial_clock_ms(),
        captures,
    };

    let manifest_path = opts.out_dir.join("manifest.json");
    let manifest_bytes = encode_snapshot_manifest_pretty(&manifest);
    fs::write(&manifest_path, manifest_bytes).map_err(|source| SnapshotError::Io {
        path: manifest_path,
        source,
    })?;

    Ok(manifest)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CapturePreset {
    #[default]
    Standard,
    LiveArmed,
    MultisigCollecting,
    OpStackProve,
}

struct CaptureSpec {
    name: String,
    route: Route,
    scenario: DemoScenario,
    theme_override: Option<ThemeMode>,
    cvd_override: Option<CvdMode>,
    contrast_override: Option<ContrastMode>,
    open_handoff: bool,
    open_palette: bool,
    show_onboarding: bool,
    preset: CapturePreset,
    min_height: Option<u32>,
}

impl CaptureSpec {
    fn route(name: &str, route: Route) -> Self {
        Self {
            name: name.to_owned(),
            route,
            scenario: DemoScenario::CleanReview,
            theme_override: None,
            cvd_override: None,
            contrast_override: None,
            open_handoff: false,
            open_palette: false,
            show_onboarding: false,
            preset: CapturePreset::Standard,
            min_height: None,
        }
    }
}

fn certify_live_review_for_capture(app: &mut HpmDesktopApp, nonce: u64) {
    let now_ms = app.snapshot.shell.now_unix_ms;
    let _ = app.dispatch_core(AppCommand::RequestSimulation);
    let req_seq = app
        .recorded_effects
        .iter()
        .find_map(|eff| match eff {
            AppEffect::SimulateStrategy { request_seq, .. } => Some(*request_seq),
            _ => None,
        })
        .unwrap_or(1);
    let source_hash = app.snapshot.score.analysis.source_blake3_hex.clone();
    let unsigned_exec = HpmDesktopApp::build_verified_unsigned_execution(
        DEMO_CLEAN_EXECUTION_ID,
        DEMO_CLEAN_APPROVAL_DIGEST,
        DEMO_CLEAN_APPROVAL_DIGEST,
        8453,
        DEMO_HOLDER_ADDRESS,
        DEMO_SUBMITTER_ADDRESS,
        "0x3333333333333333333333333333333333333333",
        nonce,
    );
    let cert = SimulationCertificateMeta {
        execution_id: DEMO_CLEAN_EXECUTION_ID.to_owned(),
        approval_digest: DEMO_CLEAN_APPROVAL_DIGEST.to_owned(),
        chain_id: 8453,
        block_number: 54_218_400,
        block_hash: DEMO_BASE_BLOCK_HASH.to_owned(),
        block_observed_at_unix_ms: now_ms.saturating_sub(4_000),
        expires_at_unix_ms: now_ms.saturating_add(116_000),
        guard_verified: true,
        source_blake3_hex: if source_hash.is_empty() {
            None
        } else {
            Some(source_hash)
        },
        unsigned_execution: Some(unsigned_exec),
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
            hazards: Vec::new(),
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

fn apply_capture_preset(app: &mut HpmDesktopApp, preset: CapturePreset) {
    let now_ms = app.snapshot.shell.now_unix_ms;
    match preset {
        CapturePreset::Standard => {}
        CapturePreset::LiveArmed => {
            // Genuine Live mode + certified SimulationCompleted activates `GlowClaimant::ArmedSign`
            // and `export_authorization.can_launch_wallet == true` legitimately (zero fixture hacks!).
            certify_live_review_for_capture(app, 7);
            app.arming_revealed = true;
        }
        CapturePreset::MultisigCollecting => {
            certify_live_review_for_capture(app, 84);
            // 3h remaining inside the 4h shelf-life progress bar (`75%` filled).
            let shelf_life_unix_ms = now_ms.saturating_add(10_800_000);
            let status = SigningIntentStatus::CollectingSignatures {
                signed_count: 1,
                threshold: 2,
                shelf_life_unix_ms,
            };
            let ho = &mut app.snapshot.signing_handoff;
            ho.preferred_transport = ExternalSignerTransport::WalletConnectV2;
            ho.active_digest_short = Some("bc8299".to_owned());
            ho.plan_id = Some(DEMO_CLEAN_APPROVAL_DIGEST.to_owned());
            ho.wallet_verification = Some(WalletVerificationView::Safe {
                safe_tx_hash: DEMO_SAFE_TX_HASH.to_owned(),
                to_short: "0x3333\u{2026}3333".to_owned(),
                nonce: 84,
                operation_label: "Call".to_owned(),
            });
            ho.co_signer_brief = Some(CoSignerBrief {
                safe_url: "https://app.safe.global/transactions/tx?id=multisig_0x1111_84".to_owned(),
                plain_summary: "Safe 2-of-3: ETH Aave v3 \u{2192} Base Aerodrome CLMM + Pendle PT (42,630.50 USDC realizable; 1 signed, 2 owners awaiting)".to_owned(),
                safe_tx_hash: DEMO_SAFE_TX_HASH.to_owned(),
                domain_hash: DEMO_BASE_BLOCK_HASH.to_owned(),
                message_hash: DEMO_CLEAN_APPROVAL_DIGEST.to_owned(),
                fixed_nonce: 84,
                shelf_life_unix_ms,
            });
            // `SignerSignatureChip` stores collected owner signatures only (`signed_at_unix_ms: u64`);
            // `views::review` renders remaining threshold slots as hollow `○ Awaiting signer`.
            ho.signer_chips = vec![SignerSignatureChip {
                label: "Treasury Key A".to_owned(),
                signer_short: "0x1111\u{2026}1111".to_owned(),
                signed_at_unix_ms: now_ms.saturating_sub(180_000),
            }];
            ho.active_intent = Some(SigningIntentRecord {
                intent_id: "intent_safe_84".to_owned(),
                run_id: "run_demo_0084".to_owned(),
                execution_id: DEMO_CLEAN_EXECUTION_ID.to_owned(),
                approval_digest: DEMO_CLEAN_APPROVAL_DIGEST.to_owned(),
                approval_digest_short: "bc8299".to_owned(),
                chain_id: 8453,
                holder: DEMO_HOLDER_ADDRESS.to_owned(),
                submitter: DEMO_SUBMITTER_ADDRESS.to_owned(),
                nonce: 84,
                safe_tx_hash: Some(DEMO_SAFE_TX_HASH.to_owned()),
                expected_calldata_keccak: DEMO_CALLDATA_KECCAK.to_owned(),
                max_fee_ceiling_wei: "5000000000000000".to_owned(),
                gas_ceiling: 650_000,
                transport: ExternalSignerTransport::WalletConnectV2,
                wallet_name: "Safe Mobile (2-of-3)".to_owned(),
                exported_at_block: 54_218_400,
                created_at_unix_ms: now_ms.saturating_sub(240_000),
                updated_at_unix_ms: now_ms.saturating_sub(180_000),
                expires_at_unix_ms: shelf_life_unix_ms,
                status,
                observed_tx_hash: None,
                last_note: Some(
                    "1 of 2 threshold signatures collected (2 owners awaiting).".to_owned(),
                ),
            });
            "02:00".clone_into(&mut ho.ttl_clock_display);
            ho.tone = StatusTone::Active;
            ho.status_message = status.plain_english_label();
            ho.status = Some(status);
        }
        CapturePreset::OpStackProve => {
            let op_saga = BridgeSagaRecord {
                saga_id: "saga_op_7d02".to_owned(),
                saga_id_short: "op7d02".to_owned(),
                bridge_protocol: "OP Stack Canonical".to_owned(),
                src_chain_id: 10,
                src_chain_label: "OP".to_owned(),
                dst_chain_id: 1,
                dst_chain_label: "ETH".to_owned(),
                asset_symbol: "USDC".to_owned(),
                asset_decimals: 6,
                expected_amount_raw: 25_000_000_000,
                actual_delivered_amount_raw: None,
                state: BridgeSagaState::SourceConfirmed,
                src_tx_hash: DEMO_OP_WITHDRAWAL_TX_HASH.to_owned(),
                src_confirmed_block: Some(132_409_120),
                dst_block_number: None,
                dst_block_hash: None,
                current_confirmations: 12,
                target_confirmations: 64,
                reorg_rollback_count: 0,
                wave1_resim: None,
                wave1_approved_digest: None,
                wave1_tx_hash: None,
                eta_p50_secs: OP_STACK_CHALLENGE_WINDOW_SECS,
                eta_p95_secs: OP_STACK_CHALLENGE_WINDOW_SECS,
                started_at_unix_ms: now_ms.saturating_sub(3_600_000),
                updated_at_unix_ms: now_ms.saturating_sub(3_600_000),
                status_note: "Step 2 of 3 \u{00b7} Prove withdrawal (L1) \u{2014} OptimismPortal2 output root proposed; 604,800s (7-day) fault-dispute challenge window before Finalize.".to_owned(),
                op_stack_phase: Some(OpStackWithdrawalPhase::Prove),
                op_stack_proven_at_unix_ms: Some(now_ms.saturating_sub(3_600_000)),
                op_stack_initiate_tx_hash: Some(DEMO_OP_WITHDRAWAL_TX_HASH.to_owned()),
                op_stack_prove_tx_hash: None,
                op_stack_finalize_tx_hash: None,
            };
            let _ = app.dispatch_core(AppCommand::TrackBridgeSaga(Box::new(op_saga)));
            // Keep the OP Stack 7-day withdrawal first so it sits above the fold and feeds
            // `hpm.saga.bridge-checkpoint` in `saga-opstack.a11y.json`.
            if app.snapshot.saga.sagas.len() > 1 {
                app.snapshot.saga.sagas.rotate_right(1);
            }
        }
    }
}

struct PreparedCapture {
    index: usize,
    name: String,
    route: String,
    appearance: &'static str,
    app: HpmDesktopApp,
    logical_w: f32,
    logical_h: f32,
    scale_f: f32,
    phys_w: u32,
    phys_h: u32,
    a11y_file: String,
    accesskit_file: String,
    a11y_node_count: usize,
    canonical_ids: Vec<String>,
}

struct PngEncodeJob {
    index: usize,
    name: String,
    route: String,
    appearance: &'static str,
    png_file: String,
    png_path: PathBuf,
    phys_w: u32,
    phys_h: u32,
    rgba: Vec<u8>,
    a11y_file: String,
    accesskit_file: String,
    a11y_node_count: usize,
    canonical_ids: Vec<String>,
}

fn validate_canonical_ids(nodes: &[hpm_desktop_ui::A11yNode]) -> Result<(), SnapshotError> {
    for node in nodes {
        if let Some(id) = node.identifier.as_deref()
            && !is_valid_canonical_id(id)
        {
            return Err(SnapshotError::InvalidA11yId(id.to_owned()));
        }
    }
    Ok(())
}

fn prepare_one_capture(
    index: usize,
    spec: &CaptureSpec,
    base_cfg: TestHarnessConfig,
    opts: &SnapshotOptions,
) -> Result<PreparedCapture, SnapshotError> {
    let mut cfg = base_cfg;
    if let Some(t) = spec.theme_override {
        cfg.theme = Some(t);
    }
    if let Some(c) = spec.cvd_override {
        cfg.cvd = Some(c);
    }
    if let Some(ct) = spec.contrast_override {
        cfg.contrast = Some(ct);
    }

    let mut app = match spec.preset {
        CapturePreset::LiveArmed | CapturePreset::MultisigCollecting => {
            cfg.fixture_mode = false;
            HpmDesktopApp::with_live_backend(cfg, DEFAULT_API_BASE_URL.to_owned(), false)
        }
        CapturePreset::Standard | CapturePreset::OpStackProve => {
            cfg.fixture_mode = true;
            HpmDesktopApp::from_config(cfg, None, false)
        }
    };
    app.set_journal_path(opts.out_dir.join(".headless-signing-intents.redb"));
    let clamped_w = opts.width.clamp(640, 3840);
    let clamped_h = opts.height.clamp(480, 2160);
    app.viewport_width_px = f32::from(u16::try_from(clamped_w).unwrap_or(1280));
    app.viewport_height_px = f32::from(u16::try_from(clamped_h).unwrap_or(800));
    if matches!(
        spec.preset,
        CapturePreset::Standard | CapturePreset::OpStackProve
    ) {
        let _ = app.dispatch_core(AppCommand::LoadDemoScenario {
            scenario: spec.scenario,
        });
    }
    let _ = app.dispatch_core(AppCommand::Navigate { route: spec.route });
    app.show_onboarding = spec.show_onboarding;
    if spec.open_handoff {
        let _ = app.dispatch_core(AppCommand::SetSigningSheetVisibility {
            visibility: PanelVisibility::Open,
        });
    }
    if spec.open_palette {
        let _ = app.dispatch_core(AppCommand::SetCommandPalette {
            visibility: PanelVisibility::Open,
        });
    }
    apply_capture_preset(&mut app, spec.preset);

    let dt = app.desktop_theme();
    let effective_h = spec
        .min_height
        .map_or(opts.height, |min_h| opts.height.max(min_h));
    let clamped_effective_h = effective_h.clamp(480, 2160);
    let logical_w = f32::from(u16::try_from(clamped_w).unwrap_or(1280));
    let logical_h = f32::from(u16::try_from(clamped_effective_h).unwrap_or(800));
    let scale_u32 = opts.scale.clamp(1, 2);
    let scale_f = f32::from(u8::try_from(scale_u32).unwrap_or(1));
    let phys_w = clamped_w.saturating_mul(scale_u32);
    let phys_h = clamped_effective_h.saturating_mul(scale_u32);

    // Build synchronized canonical A11yTree (`tools/native-harness`) + AccessKit `TreeUpdate`
    let snap_id = format!("s{:08}", index + 1);
    let (a11y_tree, ak_update) =
        app.build_a11y_snapshot(&snap_id, f64::from(logical_w), f64::from(logical_h));
    validate_canonical_ids(&a11y_tree.nodes)?;

    let a11y_file = format!("{}.a11y.json", spec.name);
    let a11y_path = opts.out_dir.join(&a11y_file);
    let a11y_bytes = encode_a11y_tree_pretty(&a11y_tree)?;
    fs::write(&a11y_path, a11y_bytes).map_err(|source| SnapshotError::Io {
        path: a11y_path,
        source,
    })?;

    let accesskit_file = format!("{}.accesskit.json", spec.name);
    let ak_path = opts.out_dir.join(&accesskit_file);
    let ak_bytes = encode_accesskit_update_pretty(&ak_update)?;
    fs::write(&ak_path, ak_bytes).map_err(|source| SnapshotError::Io {
        path: ak_path,
        source,
    })?;

    let a11y_node_count = a11y_tree.nodes.len();
    let mut canonical_ids = Vec::with_capacity(a11y_node_count);
    for node in a11y_tree.nodes {
        if let Some(id) = node.identifier {
            canonical_ids.push(id);
        }
    }

    let appearance = match (
        dt.is_dark(),
        dt.palette.is_high_contrast(),
        dt.palette.is_cvd_plus(),
    ) {
        (false, false, false) => "light",
        (true, false, false) => "dark",
        (false, true, false) => "light-hc",
        (true, true, false) => "dark-hc",
        (false, false, true) => "light-cvd-plus",
        (true, false, true) => "dark-cvd-plus",
        (false, true, true) => "light-hc-cvd-plus",
        (true, true, true) => "dark-hc-cvd-plus",
    };

    let route = app.snapshot.shell.route.a11y_surface().to_owned();
    Ok(PreparedCapture {
        index,
        name: spec.name.as_str().to_owned(),
        route,
        appearance,
        app,
        logical_w,
        logical_h,
        scale_f,
        phys_w,
        phys_h,
        a11y_file,
        accesskit_file,
        a11y_node_count,
        canonical_ids,
    })
}

/// Stage 1: build all `HpmDesktopApp` instances, validate canonical accessibility trees, and
/// serialize A11y + AccessKit JSON files concurrently without touching `font_system`.
fn prepare_captures_stage1(
    plan: &[CaptureSpec],
    base_cfg: TestHarnessConfig,
    opts: &SnapshotOptions,
) -> Result<Vec<PreparedCapture>, SnapshotError> {
    if plan.len() <= 1 {
        let mut prepared = Vec::with_capacity(plan.len());
        if let Some(spec) = plan.first() {
            prepared.push(prepare_one_capture(0, spec, base_cfg, opts)?);
        }
        return Ok(prepared);
    }

    let worker_count = std::thread::available_parallelism()
        .map_or(2, std::num::NonZeroUsize::get)
        .clamp(2, 6)
        .min(plan.len());
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let aborted = std::sync::atomic::AtomicBool::new(false);

    let mut prepared = Vec::with_capacity(plan.len());
    let mut first_error: Option<SnapshotError> = None;

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let next_idx_ref = &next_idx;
            let aborted_ref = &aborted;
            handles.push(scope.spawn(move || {
                let mut local = Vec::new();
                loop {
                    if aborted_ref.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let idx = next_idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(spec) = plan.get(idx) else {
                        break;
                    };
                    match prepare_one_capture(idx, spec, base_cfg, opts) {
                        Ok(item) => local.push(item),
                        Err(err) => {
                            aborted_ref.store(true, std::sync::atomic::Ordering::Release);
                            return Err(err);
                        }
                    }
                }
                Ok(local)
            }));
        }

        for handle in handles {
            match handle.join() {
                Ok(Ok(mut chunk)) => prepared.append(&mut chunk),
                Ok(Err(err)) => {
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
                Err(_) => {
                    if first_error.is_none() {
                        first_error = Some(SnapshotError::Io {
                            path: PathBuf::from(&opts.out_dir),
                            source: std::io::Error::other(
                                "headless snapshot stage-1 prep worker panicked",
                            ),
                        });
                    }
                }
            }
        }
    });

    if let Some(err) = first_error {
        return Err(err);
    }

    prepared.sort_unstable_by_key(|item| item.index);
    Ok(prepared)
}

fn rasterize_capture(renderer: &mut iced::Renderer, item: &PreparedCapture) -> Vec<u8> {
    let dt = item.app.desktop_theme();
    let iced_theme = to_iced_theme(&dt);
    let element = shell::view(&item.app);
    let mut ui = UserInterface::build(
        element,
        Size::new(item.logical_w, item.logical_h),
        user_interface::Cache::default(),
        renderer,
    );
    ui.draw(
        renderer,
        &iced_theme,
        &iced::advanced::renderer::Style {
            text_color: to_iced(dt.palette.ink),
        },
        mouse::Cursor::Unavailable,
    );
    renderer.screenshot(
        Size::new(item.phys_w, item.phys_h),
        item.scale_f,
        to_iced(dt.palette.canvas),
    )
}

/// Stage 2: rasterize all prepared views through one persistent `iced_tiny_skia::Renderer`
/// (reusing decoded contour horizon images & glyph caches) while streaming raw RGBA frames
/// over a bounded `sync_channel` to parallel PNG-encode + SHA-256 + disk-writer threads.
fn rasterize_and_encode_stage2(
    prepared: Vec<PreparedCapture>,
    opts: &SnapshotOptions,
) -> Result<Vec<SnapshotEntry>, SnapshotError> {
    let mut renderer =
        iced::Renderer::Secondary(iced_tiny_skia::Renderer::new(font_sans(), Pixels(14.0)));

    if prepared.len() <= 1 {
        let mut captures = Vec::with_capacity(prepared.len());
        for item in prepared {
            let rgba = rasterize_capture(&mut renderer, &item);
            let png_file = format!("{}.png", item.name);
            let png_path = opts.out_dir.join(&png_file);
            let (png_bytes, png_sha256) =
                write_rgba_png(&png_path, item.phys_w, item.phys_h, rgba)?;
            captures.push(SnapshotEntry {
                name: item.name,
                route: item.route,
                appearance: item.appearance.to_owned(),
                png_file,
                png_width: item.phys_w,
                png_height: item.phys_h,
                png_bytes,
                png_sha256,
                a11y_file: item.a11y_file,
                accesskit_file: item.accesskit_file,
                a11y_node_count: item.a11y_node_count,
                canonical_ids: item.canonical_ids,
            });
        }
        return Ok(captures);
    }

    let expected_len = prepared.len();
    let encode_workers = std::thread::available_parallelism()
        .map_or(2, std::num::NonZeroUsize::get)
        .clamp(2, 6)
        .min(expected_len);
    let (tx, rx) = std::sync::mpsc::sync_channel::<PngEncodeJob>(encode_workers);
    let shared_rx = parking_lot::Mutex::new(Some(rx));
    let aborted = std::sync::atomic::AtomicBool::new(false);

    let mut indexed_entries: Vec<(usize, SnapshotEntry)> = Vec::with_capacity(expected_len);
    let mut first_error: Option<SnapshotError> = None;

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(encode_workers);
        for _ in 0..encode_workers {
            let shared_rx_ref = &shared_rx;
            let aborted_ref = &aborted;
            handles.push(scope.spawn(move || {
                let mut completed = Vec::new();
                loop {
                    if aborted_ref.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let next_job = {
                        let guard = shared_rx_ref.lock();
                        let Some(rx_ref) = guard.as_ref() else {
                            break;
                        };
                        rx_ref.recv()
                    };
                    let Ok(job) = next_job else {
                        break;
                    };
                    match write_rgba_png(&job.png_path, job.phys_w, job.phys_h, job.rgba) {
                        Ok((png_bytes, png_sha256)) => {
                            completed.push((
                                job.index,
                                SnapshotEntry {
                                    name: job.name,
                                    route: job.route,
                                    appearance: job.appearance.to_owned(),
                                    png_file: job.png_file,
                                    png_width: job.phys_w,
                                    png_height: job.phys_h,
                                    png_bytes,
                                    png_sha256,
                                    a11y_file: job.a11y_file,
                                    accesskit_file: job.accesskit_file,
                                    a11y_node_count: job.a11y_node_count,
                                    canonical_ids: job.canonical_ids,
                                },
                            ));
                        }
                        Err(err) => {
                            aborted_ref.store(true, std::sync::atomic::Ordering::Release);
                            // Drop the receiver so a producer blocked on a full bounded
                            // `sync_channel` wakes immediately with `SendError` instead of
                            // deadlocking.
                            let _ = shared_rx_ref.lock().take();
                            return Err(err);
                        }
                    }
                }
                Ok(completed)
            }));
        }

        for item in prepared {
            if aborted.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            let rgba = rasterize_capture(&mut renderer, &item);
            let PreparedCapture {
                index,
                name,
                route,
                appearance,
                app: _,
                logical_w: _,
                logical_h: _,
                scale_f: _,
                phys_w,
                phys_h,
                a11y_file,
                accesskit_file,
                a11y_node_count,
                canonical_ids,
            } = item;
            let png_file = format!("{name}.png");
            let png_path = opts.out_dir.join(&png_file);
            let job = PngEncodeJob {
                index,
                name,
                route,
                appearance,
                png_file,
                png_path,
                phys_w,
                phys_h,
                rgba,
                a11y_file,
                accesskit_file,
                a11y_node_count,
                canonical_ids,
            };
            if tx.send(job).is_err() {
                break;
            }
        }
        drop(tx);

        for handle in handles {
            match handle.join() {
                Ok(Ok(mut chunk)) => indexed_entries.append(&mut chunk),
                Ok(Err(err)) => {
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
                Err(_) => {
                    if first_error.is_none() {
                        first_error = Some(SnapshotError::Io {
                            path: PathBuf::from(&opts.out_dir),
                            source: std::io::Error::other(
                                "headless snapshot stage-2 encoder worker panicked",
                            ),
                        });
                    }
                }
            }
        }
    });

    if let Some(err) = first_error {
        return Err(err);
    }

    if indexed_entries.len() != expected_len {
        return Err(SnapshotError::Io {
            path: PathBuf::from(&opts.out_dir),
            source: std::io::Error::other(format!(
                "headless snapshot stage-2 completed {} of {} captures",
                indexed_entries.len(),
                expected_len
            )),
        });
    }

    indexed_entries.sort_unstable_by_key(|(idx, _)| *idx);
    Ok(indexed_entries
        .into_iter()
        .map(|(_, entry)| entry)
        .collect())
}

fn write_rgba_png(
    path: &Path,
    width: u32,
    height: u32,
    rgba: Vec<u8>,
) -> Result<(usize, String), SnapshotError> {
    let mut encoded = Vec::with_capacity((rgba.len() / 4).max(65_536));
    {
        let mut encoder = png::Encoder::new(&mut encoded, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|source| SnapshotError::Png {
                path: path.to_path_buf(),
                source,
            })?;
        writer
            .write_image_data(&rgba)
            .map_err(|source| SnapshotError::Png {
                path: path.to_path_buf(),
                source,
            })?;
    }
    drop(rgba);
    let sha = hex::encode(Sha256::digest(&encoded));
    let len = encoded.len();
    let file = File::create(path).map_err(|source| SnapshotError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut bw = BufWriter::new(file);
    std::io::Write::write_all(&mut bw, &encoded).map_err(|source| SnapshotError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    std::io::Write::flush(&mut bw).map_err(|source| SnapshotError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok((len, sha))
}

const JSON_HEX_LOWER: [u8; 16] = *b"0123456789abcdef";
const JSON_DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
const fn swar_json_escape_mask(w: u64) -> u64 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let has_ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & !w & HI;
    let xq = w ^ 0x2222_2222_2222_2222;
    let xb = w ^ 0x5C5C_5C5C_5C5C_5C5C;
    has_ctrl | (xq.wrapping_sub(LO) & !xq & HI) | (xb.wrapping_sub(LO) & !xb & HI)
}

#[inline]
fn first_marked_json_lane(mask: u64) -> usize {
    #[cfg(target_endian = "little")]
    let bits = mask.trailing_zeros();
    #[cfg(target_endian = "big")]
    let bits = mask.leading_zeros();
    usize::try_from(bits >> 3).unwrap_or(0)
}

fn push_json_str_body(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        while let Some(Ok(arr)) = bytes.get(i..i.saturating_add(8)).map(<[u8; 8]>::try_from) {
            let mask = swar_json_escape_mask(u64::from_ne_bytes(arr));
            if mask != 0 {
                i = i.saturating_add(first_marked_json_lane(mask));
                break;
            }
            i = i.saturating_add(8);
        }
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b >= 0x20 && b != b'"' && b != b'\\' {
            i = i.saturating_add(1);
            continue;
        }
        if start < i
            && let Some(clean) = bytes.get(start..i)
        {
            out.extend_from_slice(clean);
        }
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            ctrl => {
                let hi = JSON_HEX_LOWER
                    .get(usize::from(ctrl >> 4))
                    .copied()
                    .unwrap_or(b'0');
                let lo = JSON_HEX_LOWER
                    .get(usize::from(ctrl & 0x0F))
                    .copied()
                    .unwrap_or(b'0');
                out.extend_from_slice(&[b'\\', b'u', b'0', b'0', hi, lo]);
            }
        }
        i = i.saturating_add(1);
        start = i;
    }
    if start < bytes.len()
        && let Some(tail) = bytes.get(start..)
    {
        out.extend_from_slice(tail);
    }
}

#[inline]
fn push_json_quoted(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    push_json_str_body(out, s);
    out.push(b'"');
}

#[inline]
fn push_json_opt_str(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => push_json_quoted(out, s),
        None => out.extend_from_slice(b"null"),
    }
}

#[inline]
fn push_json_bool(out: &mut Vec<u8>, v: bool) {
    out.extend_from_slice(if v { b"true" } else { b"false" });
}

fn push_u64_dec(out: &mut Vec<u8>, mut n: u64) {
    if n < 10 {
        out.push(b'0'.wrapping_add(u8::try_from(n).unwrap_or(0)));
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while n >= 100 {
        let pair = usize::try_from(n % 100).unwrap_or(0).saturating_mul(2);
        n /= 100;
        if let (Some(&hi), Some(&lo)) = (
            JSON_DEC_DIGITS_LUT.get(pair),
            JSON_DEC_DIGITS_LUT.get(pair + 1),
        ) {
            pos = pos.saturating_sub(2);
            if let Some(dst) = buf.get_mut(pos..pos.saturating_add(2)) {
                dst.copy_from_slice(&[hi, lo]);
            }
        }
    }
    if n >= 10 {
        let pair = usize::try_from(n).unwrap_or(0).saturating_mul(2);
        if let (Some(&hi), Some(&lo)) = (
            JSON_DEC_DIGITS_LUT.get(pair),
            JSON_DEC_DIGITS_LUT.get(pair + 1),
        ) {
            pos = pos.saturating_sub(2);
            if let Some(dst) = buf.get_mut(pos..pos.saturating_add(2)) {
                dst.copy_from_slice(&[hi, lo]);
            }
        }
    } else {
        pos = pos.saturating_sub(1);
        if let Some(dst) = buf.get_mut(pos) {
            *dst = b'0'.wrapping_add(u8::try_from(n).unwrap_or(0));
        }
    }
    if let Some(slice) = buf.get(pos..) {
        out.extend_from_slice(slice);
    }
}

#[inline]
fn exact_small_nonneg_int_f64(v: f64) -> Option<u32> {
    let bits = v.to_bits();
    if bits == 0 {
        return Some(0);
    }
    if (bits >> 63) != 0 {
        return None;
    }
    let exp = (bits >> 52) & 0x7FF;
    if !(1023..=1042).contains(&exp) {
        return None;
    }
    let shift = 52u64.saturating_sub(exp.saturating_sub(1023));
    let frac_mask = (1u64 << shift).saturating_sub(1);
    if (bits & frac_mask) != 0 {
        return None;
    }
    let mantissa = (1u64 << 52) | (bits & ((1u64 << 52) - 1));
    let val = u32::try_from(mantissa >> shift).ok()?;
    (val <= 999_999).then_some(val)
}

#[inline]
fn push_json_f64(out: &mut Vec<u8>, v: f64) -> Result<(), SnapshotError> {
    if let Some(int_val) = exact_small_nonneg_int_f64(v) {
        push_u64_dec(out, u64::from(int_val));
        out.extend_from_slice(b".0");
        return Ok(());
    }
    serde_json::to_writer(&mut *out, &v)?;
    Ok(())
}

/// Direct single-buffer SWAR pretty-JSON encoder for [`A11yTree`], matching
/// `serde_json::to_vec_pretty(&a11y_tree)` byte-for-byte with zero intermediate allocations.
fn encode_a11y_tree_pretty(tree: &A11yTree) -> Result<Vec<u8>, SnapshotError> {
    let nodes_cap: usize = tree
        .nodes
        .iter()
        .map(|n| {
            n.element_token
                .len()
                .saturating_add(n.identifier.as_ref().map_or(4, String::len))
                .saturating_add(n.role.len())
                .saturating_add(n.label.len())
                .saturating_add(n.value.as_ref().map_or(4, String::len))
                .saturating_add(n.parent_token.as_ref().map_or(4, String::len))
                .saturating_add(n.description.as_ref().map_or(0, |d| d.len() + 28))
                .saturating_add(if n.contrast.is_some() { 130 } else { 4 })
                .saturating_add(360)
        })
        .sum();
    let cap = nodes_cap
        .saturating_add(tree.snapshot_id.len())
        .saturating_add(tree.platform.len())
        .saturating_add(160);
    let mut out = Vec::with_capacity(cap);

    out.extend_from_slice(b"{\n  \"snapshot_id\": ");
    push_json_quoted(&mut out, &tree.snapshot_id);
    out.extend_from_slice(b",\n  \"platform\": ");
    push_json_quoted(&mut out, &tree.platform);
    out.extend_from_slice(b",\n  \"viewport_width\": ");
    push_json_f64(&mut out, tree.viewport_width)?;
    out.extend_from_slice(b",\n  \"viewport_height\": ");
    push_json_f64(&mut out, tree.viewport_height)?;

    if tree.nodes.is_empty() {
        out.extend_from_slice(b",\n  \"nodes\": []\n}");
        return Ok(out);
    }

    out.extend_from_slice(b",\n  \"nodes\": [\n");
    for (idx, n) in tree.nodes.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b",\n");
        }
        out.extend_from_slice(b"    {\n      \"element_token\": ");
        push_json_quoted(&mut out, &n.element_token);
        out.extend_from_slice(b",\n      \"identifier\": ");
        push_json_opt_str(&mut out, n.identifier.as_deref());
        out.extend_from_slice(b",\n      \"role\": ");
        push_json_quoted(&mut out, &n.role);
        out.extend_from_slice(b",\n      \"label\": ");
        push_json_quoted(&mut out, &n.label);
        out.extend_from_slice(b",\n      \"value\": ");
        push_json_opt_str(&mut out, n.value.as_deref());
        out.extend_from_slice(b",\n      \"parent_token\": ");
        push_json_opt_str(&mut out, n.parent_token.as_deref());
        out.extend_from_slice(b",\n      \"depth\": ");
        push_u64_dec(&mut out, u64::from(n.depth));
        out.extend_from_slice(b",\n      \"bounds\": {\n        \"x\": ");
        push_json_f64(&mut out, n.bounds.x)?;
        out.extend_from_slice(b",\n        \"y\": ");
        push_json_f64(&mut out, n.bounds.y)?;
        out.extend_from_slice(b",\n        \"width\": ");
        push_json_f64(&mut out, n.bounds.width)?;
        out.extend_from_slice(b",\n        \"height\": ");
        push_json_f64(&mut out, n.bounds.height)?;
        out.extend_from_slice(b"\n      },\n      \"state\": {\n        \"enabled\": ");
        push_json_bool(&mut out, n.state.enabled);
        out.extend_from_slice(b",\n        \"focused\": ");
        push_json_bool(&mut out, n.state.focused);
        out.extend_from_slice(b",\n        \"interactive\": ");
        push_json_bool(&mut out, n.state.interactive);
        out.extend_from_slice(b"\n      },\n      \"contrast\": ");
        if let Some(contrast) = &n.contrast {
            out.extend_from_slice(b"{\n        \"foreground_hex\": ");
            push_json_quoted(&mut out, &contrast.foreground_hex);
            out.extend_from_slice(b",\n        \"background_hex\": ");
            push_json_quoted(&mut out, &contrast.background_hex);
            out.extend_from_slice(b",\n        \"is_large_or_non_text\": ");
            push_json_bool(&mut out, contrast.is_large_or_non_text);
            out.extend_from_slice(b"\n      }");
        } else {
            out.extend_from_slice(b"null");
        }
        if let Some(desc) = &n.description {
            out.extend_from_slice(b",\n      \"description\": ");
            push_json_quoted(&mut out, desc);
        }
        match n.live {
            LiveRegion::Off => {}
            LiveRegion::Polite => out.extend_from_slice(b",\n      \"live\": \"polite\""),
            LiveRegion::Assertive => out.extend_from_slice(b",\n      \"live\": \"assertive\""),
        }
        out.extend_from_slice(b"\n    }");
    }
    out.extend_from_slice(b"\n  ]\n}");
    Ok(out)
}

/// Direct single-buffer SWAR pretty-JSON encoder for [`SnapshotManifest`], matching
/// `serde_json::to_vec_pretty(&manifest)` byte-for-byte with zero intermediate allocations.
fn encode_snapshot_manifest_pretty(manifest: &SnapshotManifest) -> Vec<u8> {
    let captures_cap: usize = manifest
        .captures
        .iter()
        .map(|c| {
            let ids_len: usize = c
                .canonical_ids
                .iter()
                .map(|id| id.len().saturating_add(14))
                .sum();
            c.name
                .len()
                .saturating_add(c.route.len())
                .saturating_add(c.appearance.len())
                .saturating_add(c.png_file.len())
                .saturating_add(c.png_sha256.len())
                .saturating_add(c.a11y_file.len())
                .saturating_add(c.accesskit_file.len())
                .saturating_add(ids_len)
                .saturating_add(340)
        })
        .sum();
    let cap = captures_cap
        .saturating_add(manifest.schema_version.len())
        .saturating_add(manifest.platform.len())
        .saturating_add(manifest.renderer.len())
        .saturating_add(192);
    let mut out = Vec::with_capacity(cap);

    out.extend_from_slice(b"{\n  \"schema_version\": ");
    push_json_quoted(&mut out, manifest.schema_version);
    out.extend_from_slice(b",\n  \"platform\": ");
    push_json_quoted(&mut out, manifest.platform);
    out.extend_from_slice(b",\n  \"renderer\": ");
    push_json_quoted(&mut out, manifest.renderer);
    out.extend_from_slice(b",\n  \"fixture_mode\": ");
    push_json_bool(&mut out, manifest.fixture_mode);
    out.extend_from_slice(b",\n  \"clock_unix_ms\": ");
    push_u64_dec(&mut out, manifest.clock_unix_ms);

    if manifest.captures.is_empty() {
        out.extend_from_slice(b",\n  \"captures\": []\n}");
        return out;
    }

    out.extend_from_slice(b",\n  \"captures\": [\n");
    for (idx, c) in manifest.captures.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b",\n");
        }
        out.extend_from_slice(b"    {\n      \"name\": ");
        push_json_quoted(&mut out, &c.name);
        out.extend_from_slice(b",\n      \"route\": ");
        push_json_quoted(&mut out, &c.route);
        out.extend_from_slice(b",\n      \"appearance\": ");
        push_json_quoted(&mut out, &c.appearance);
        out.extend_from_slice(b",\n      \"png_file\": ");
        push_json_quoted(&mut out, &c.png_file);
        out.extend_from_slice(b",\n      \"png_width\": ");
        push_u64_dec(&mut out, u64::from(c.png_width));
        out.extend_from_slice(b",\n      \"png_height\": ");
        push_u64_dec(&mut out, u64::from(c.png_height));
        out.extend_from_slice(b",\n      \"png_bytes\": ");
        push_u64_dec(&mut out, u64::try_from(c.png_bytes).unwrap_or(0));
        out.extend_from_slice(b",\n      \"png_sha256\": ");
        push_json_quoted(&mut out, &c.png_sha256);
        out.extend_from_slice(b",\n      \"a11y_file\": ");
        push_json_quoted(&mut out, &c.a11y_file);
        out.extend_from_slice(b",\n      \"accesskit_file\": ");
        push_json_quoted(&mut out, &c.accesskit_file);
        out.extend_from_slice(b",\n      \"a11y_node_count\": ");
        push_u64_dec(&mut out, u64::try_from(c.a11y_node_count).unwrap_or(0));
        if c.canonical_ids.is_empty() {
            out.extend_from_slice(b",\n      \"canonical_ids\": []\n    }");
        } else {
            out.extend_from_slice(b",\n      \"canonical_ids\": [\n");
            for (id_idx, id) in c.canonical_ids.iter().enumerate() {
                if id_idx > 0 {
                    out.extend_from_slice(b",\n");
                }
                out.extend_from_slice(b"        ");
                push_json_quoted(&mut out, id);
            }
            out.extend_from_slice(b"\n      ]\n    }");
        }
    }
    out.extend_from_slice(b"\n  ]\n}");
    out
}

const fn accesskit_role_wire_name(role: accesskit::Role) -> Option<&'static str> {
    match role {
        accesskit::Role::Unknown => Some("unknown"),
        accesskit::Role::Window => Some("window"),
        accesskit::Role::Navigation => Some("navigation"),
        accesskit::Role::Toolbar => Some("toolbar"),
        accesskit::Role::Alert => Some("alert"),
        accesskit::Role::Heading => Some("heading"),
        accesskit::Role::Button => Some("button"),
        accesskit::Role::TextInput => Some("textInput"),
        accesskit::Role::MultilineTextInput => Some("multilineTextInput"),
        accesskit::Role::ProgressIndicator => Some("progressIndicator"),
        accesskit::Role::Grid => Some("grid"),
        accesskit::Role::TreeGrid => Some("treeGrid"),
        accesskit::Role::Row => Some("row"),
        accesskit::Role::Label => Some("label"),
        accesskit::Role::Dialog => Some("dialog"),
        accesskit::Role::Status => Some("status"),
        accesskit::Role::List => Some("list"),
        accesskit::Role::Image => Some("image"),
        accesskit::Role::Tab => Some("tab"),
        accesskit::Role::TabList => Some("tabList"),
        accesskit::Role::Region => Some("region"),
        _ => None,
    }
}

#[inline]
fn accesskit_actions_bitmask(node: &accesskit::Node) -> u64 {
    let mut mask = 0u64;
    if node.supports_action(accesskit::Action::Click) {
        mask |= 1u64 << 0;
    }
    if node.supports_action(accesskit::Action::Focus) {
        mask |= 1u64 << 1;
    }
    if node.supports_action(accesskit::Action::Collapse) {
        mask |= 1u64 << 3;
    }
    if node.supports_action(accesskit::Action::Expand) {
        mask |= 1u64 << 4;
    }
    if node.supports_action(accesskit::Action::ScrollDown) {
        mask |= 1u64 << 11;
    }
    if node.supports_action(accesskit::Action::ScrollUp) {
        mask |= 1u64 << 14;
    }
    if node.supports_action(accesskit::Action::ScrollIntoView) {
        mask |= 1u64 << 15;
    }
    if node.supports_action(accesskit::Action::SetValue) {
        mask |= 1u64 << 20;
    }
    mask
}

fn push_accesskit_node_properties_pretty(
    out: &mut Vec<u8>,
    node: &accesskit::Node,
) -> Result<(), SnapshotError> {
    let children = node.children();
    let label = node.label();
    let description = node.description();
    let value = node.value();
    let author_id = node.author_id();
    let live = node.live();
    let bounds = node.bounds();

    if children.is_empty()
        && label.is_none()
        && description.is_none()
        && value.is_none()
        && author_id.is_none()
        && live.is_none()
        && bounds.is_none()
    {
        out.extend_from_slice(b"{}");
        return Ok(());
    }

    out.extend_from_slice(b"{\n");
    let mut first = true;

    if !children.is_empty() {
        first = false;
        out.extend_from_slice(b"          \"children\": [\n");
        for (cidx, child_id) in children.iter().enumerate() {
            out.extend_from_slice(if cidx == 0 {
                b"            "
            } else {
                b",\n            "
            });
            push_u64_dec(out, child_id.0);
        }
        out.extend_from_slice(b"\n          ]");
    }
    if let Some(s) = label {
        out.extend_from_slice(if first {
            first = false;
            b"          \"label\": "
        } else {
            b",\n          \"label\": "
        });
        push_json_quoted(out, s);
    }
    if let Some(s) = description {
        out.extend_from_slice(if first {
            first = false;
            b"          \"description\": "
        } else {
            b",\n          \"description\": "
        });
        push_json_quoted(out, s);
    }
    if let Some(s) = value {
        out.extend_from_slice(if first {
            first = false;
            b"          \"value\": "
        } else {
            b",\n          \"value\": "
        });
        push_json_quoted(out, s);
    }
    if let Some(s) = author_id {
        out.extend_from_slice(if first {
            first = false;
            b"          \"authorId\": "
        } else {
            b",\n          \"authorId\": "
        });
        push_json_quoted(out, s);
    }
    if let Some(lv) = live {
        let live_bytes: &[u8] = match (first, lv) {
            (true, accesskit::Live::Off) => b"          \"live\": \"off\"",
            (false, accesskit::Live::Off) => b",\n          \"live\": \"off\"",
            (true, accesskit::Live::Polite) => b"          \"live\": \"polite\"",
            (false, accesskit::Live::Polite) => b",\n          \"live\": \"polite\"",
            (true, accesskit::Live::Assertive) => b"          \"live\": \"assertive\"",
            (false, accesskit::Live::Assertive) => b",\n          \"live\": \"assertive\"",
        };
        first = false;
        out.extend_from_slice(live_bytes);
    }
    if let Some(rect) = bounds {
        out.extend_from_slice(if first {
            b"          \"bounds\": {\n            \"x0\": "
        } else {
            b",\n          \"bounds\": {\n            \"x0\": "
        });
        push_json_f64(out, rect.x0)?;
        out.extend_from_slice(b",\n            \"y0\": ");
        push_json_f64(out, rect.y0)?;
        out.extend_from_slice(b",\n            \"x1\": ");
        push_json_f64(out, rect.x1)?;
        out.extend_from_slice(b",\n            \"y1\": ");
        push_json_f64(out, rect.y1)?;
        out.extend_from_slice(b"\n          }");
    }
    out.extend_from_slice(b"\n        }");
    Ok(())
}

/// Direct single-buffer SWAR pretty-JSON encoder for [`accesskit::TreeUpdate`] produced by
/// `build_a11y_snapshot`, eliminating `accesskit::Properties`'s per-node 96-slot `PropertyId` scan
/// and `serde_json` dynamic pretty-formatting while matching `serde_json::to_vec_pretty(update)`
/// byte-for-byte.
fn encode_accesskit_update_pretty(
    update: &accesskit::TreeUpdate,
) -> Result<Vec<u8>, SnapshotError> {
    if update.tree_id != accesskit::TreeId::ROOT {
        return Ok(serde_json::to_vec_pretty(update)?);
    }

    let mut out = Vec::with_capacity(update.nodes.len().saturating_mul(480).saturating_add(220));

    if update.nodes.is_empty() {
        out.extend_from_slice(b"{\n  \"nodes\": []");
    } else {
        out.extend_from_slice(b"{\n  \"nodes\": [\n");
        for (idx, (node_id, node)) in update.nodes.iter().enumerate() {
            let Some(role_wire) = accesskit_role_wire_name(node.role()) else {
                return Ok(serde_json::to_vec_pretty(update)?);
            };
            out.extend_from_slice(if idx == 0 {
                b"    [\n      "
            } else {
                b",\n    [\n      "
            });
            push_u64_dec(&mut out, node_id.0);
            out.extend_from_slice(b",\n      {\n        \"role\": \"");
            out.extend_from_slice(role_wire.as_bytes());
            out.extend_from_slice(b"\",\n        \"actions\": ");
            push_u64_dec(&mut out, accesskit_actions_bitmask(node));
            out.extend_from_slice(if node.is_disabled() {
                b",\n        \"childActions\": 0,\n        \"flags\": 512,\n        \"properties\": "
            } else {
                b",\n        \"childActions\": 0,\n        \"flags\": 0,\n        \"properties\": "
            });
            push_accesskit_node_properties_pretty(&mut out, node)?;
            out.extend_from_slice(b"\n      }\n    ]");
        }
        out.extend_from_slice(b"\n  ]");
    }

    if let Some(tree) = &update.tree {
        out.extend_from_slice(b",\n  \"tree\": {\n    \"root\": ");
        push_u64_dec(&mut out, tree.root.0);
        out.extend_from_slice(b",\n    \"toolkitName\": ");
        push_json_opt_str(&mut out, tree.toolkit_name.as_deref());
        out.extend_from_slice(b",\n    \"toolkitVersion\": ");
        push_json_opt_str(&mut out, tree.toolkit_version.as_deref());
        out.extend_from_slice(b"\n  }");
    } else {
        out.extend_from_slice(b",\n  \"tree\": null");
    }
    out.extend_from_slice(
        b",\n  \"treeId\": \"00000000-0000-0000-0000-000000000000\",\n  \"focus\": ",
    );
    push_u64_dec(&mut out, update.focus.0);
    out.extend_from_slice(b"\n}");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(tag: &str) -> PathBuf {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "hpm-desktop-headless-{tag}-{}-{seq}",
            std::process::id()
        ))
    }

    #[test]
    fn headless_pipeline_is_deterministic_and_preserves_canonical_order() {
        let dir_a = unique_test_dir("det-a");
        let dir_b = unique_test_dir("det-b");
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);

        let opts_a = SnapshotOptions {
            out_dir: dir_a.clone(),
            width: 1280,
            height: 800,
            scale: 1,
            all_routes: false,
            route: None,
            scenario: None,
            onboarding: false,
        };
        let opts_b = SnapshotOptions {
            out_dir: dir_b.clone(),
            width: 1280,
            height: 800,
            scale: 1,
            all_routes: false,
            route: None,
            scenario: None,
            onboarding: false,
        };

        let res_a = run_headless_snapshots(&opts_a);
        let res_b = run_headless_snapshots(&opts_b);
        assert!(res_a.is_ok(), "first run failed: {res_a:?}");
        assert!(res_b.is_ok(), "second run failed: {res_b:?}");

        if let (Ok(man_a), Ok(man_b)) = (res_a, res_b) {
            let names_a: Vec<&str> = man_a.captures.iter().map(|c| c.name.as_str()).collect();
            let names_b: Vec<&str> = man_b.captures.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(
                names_a,
                vec![
                    "review",
                    "review-dark",
                    "review-hazard",
                    "fleet",
                    "handoff",
                    "sentinel",
                    "score",
                    "onboarding",
                ],
                "manifest capture order must stay strictly canonical"
            );
            assert_eq!(names_a, names_b);

            let raw_man_a = fs::read(dir_a.join("manifest.json"));
            let raw_man_b = fs::read(dir_b.join("manifest.json"));
            assert!(raw_man_a.is_ok() && raw_man_b.is_ok());
            assert_eq!(raw_man_a.ok(), raw_man_b.ok());

            for (cap_a, cap_b) in man_a.captures.iter().zip(man_b.captures.iter()) {
                assert_eq!(cap_a.png_sha256, cap_b.png_sha256);
                assert_eq!(cap_a.png_bytes, cap_b.png_bytes);
                assert_eq!(
                    fs::read(dir_a.join(&cap_a.png_file)).ok(),
                    fs::read(dir_b.join(&cap_b.png_file)).ok()
                );
                assert_eq!(
                    fs::read(dir_a.join(&cap_a.a11y_file)).ok(),
                    fs::read(dir_b.join(&cap_b.a11y_file)).ok()
                );
                assert_eq!(
                    fs::read(dir_a.join(&cap_a.accesskit_file)).ok(),
                    fs::read(dir_b.join(&cap_b.accesskit_file)).ok()
                );
            }
        }

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn headless_pipeline_propagates_stage2_write_error_without_deadlock() {
        let dir = unique_test_dir("err-stage2");
        let _ = fs::remove_dir_all(&dir);
        let blocker_a = dir.join("review.png");
        let blocker_b = dir.join("fleet.png");
        assert!(fs::create_dir_all(&blocker_a).is_ok());
        assert!(fs::create_dir_all(&blocker_b).is_ok());

        let opts = SnapshotOptions {
            out_dir: dir.clone(),
            width: 1280,
            height: 800,
            scale: 1,
            all_routes: false,
            route: None,
            scenario: None,
            onboarding: false,
        };

        let result = run_headless_snapshots(&opts);
        assert!(
            matches!(result, Err(SnapshotError::Io { .. })),
            "Stage-2 PNG write failure must propagate cleanly without deadlock: {result:?}"
        );
        assert!(
            !dir.join("manifest.json").exists(),
            "manifest.json must not be emitted when any capture fails"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn headless_pipeline_propagates_stage1_write_error() {
        let dir = unique_test_dir("err-stage1");
        let _ = fs::remove_dir_all(&dir);
        let blocker = dir.join("review.a11y.json");
        assert!(fs::create_dir_all(&blocker).is_ok());

        let opts = SnapshotOptions {
            out_dir: dir.clone(),
            width: 1280,
            height: 800,
            scale: 1,
            all_routes: false,
            route: None,
            scenario: None,
            onboarding: false,
        };

        let result = run_headless_snapshots(&opts);
        assert!(
            matches!(result, Err(SnapshotError::Io { .. })),
            "Stage-1 A11y JSON write failure must propagate cleanly: {result:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_canonical_ids_rejects_invalid_identifier_fail_closed() {
        let bad = hpm_desktop_ui::A11yNode {
            element_token: "s00000001:1".to_owned(),
            identifier: Some("not-canonical".to_owned()),
            role: "button".to_owned(),
            label: "Bad".to_owned(),
            value: None,
            parent_token: None,
            depth: 1,
            bounds: hpm_desktop_ui::A11yRect::new(0.0, 0.0, 44.0, 44.0),
            state: hpm_desktop_ui::A11yState {
                enabled: true,
                focused: false,
                interactive: true,
            },
            contrast: None,
            description: None,
            live: hpm_desktop_ui::LiveRegion::Off,
        };
        let err = validate_canonical_ids(&[bad]);
        assert!(
            matches!(err, Err(SnapshotError::InvalidA11yId(ref id)) if id == "not-canonical"),
            "invalid canonical ID must fail closed: {err:?}"
        );
    }

    #[test]
    fn swar_direct_a11y_and_manifest_encoders_match_serde_json_byte_for_byte() {
        let mut all_ascii = String::with_capacity(130);
        for b in 0u8..=127u8 {
            all_ascii.push(char::from(b));
        }

        // Empty tree and empty manifest
        let empty_tree = hpm_desktop_ui::A11yTree {
            snapshot_id: "s00000000".to_owned(),
            platform: "linux-desktop".to_owned(),
            viewport_width: 0.0,
            viewport_height: 800.5,
            nodes: Vec::new(),
        };
        assert_eq!(
            encode_a11y_tree_pretty(&empty_tree).ok(),
            serde_json::to_vec_pretty(&empty_tree).ok(),
            "empty A11yTree must match serde_json byte-for-byte"
        );

        let empty_manifest = SnapshotManifest {
            schema_version: "1.0.0",
            platform: "linux-desktop",
            renderer: "iced-0.14-tiny-skia",
            fixture_mode: false,
            clock_unix_ms: 0,
            captures: Vec::new(),
        };
        assert_eq!(
            encode_snapshot_manifest_pretty(&empty_manifest),
            serde_json::to_vec_pretty(&empty_manifest).unwrap_or_default(),
            "empty SnapshotManifest must match serde_json byte-for-byte"
        );

        // Adversarial tree covering all optional fields, LiveRegion variants, floats, and escapes
        let rich_tree = hpm_desktop_ui::A11yTree {
            snapshot_id: "s00000001".to_owned(),
            platform: "linux-desktop".to_owned(),
            viewport_width: 1280.0,
            viewport_height: -0.0,
            nodes: vec![
                hpm_desktop_ui::A11yNode {
                    element_token: "s00000001:0".to_owned(),
                    identifier: Some("hpm.shell.window".to_owned()),
                    role: "window".to_owned(),
                    label: all_ascii,
                    value: Some("100.50 USDC".to_owned()),
                    parent_token: None,
                    depth: 0,
                    bounds: hpm_desktop_ui::A11yRect::new(-12.5, 0.25, 1_000_005.0, 999_999.0),
                    state: hpm_desktop_ui::A11yState {
                        enabled: true,
                        focused: true,
                        interactive: false,
                    },
                    contrast: Some(hpm_desktop_ui::ContrastSample {
                        foreground_hex: "#0F172A".to_owned(),
                        background_hex: "#F8FAFC".to_owned(),
                        is_large_or_non_text: true,
                    }),
                    description: Some("hint \"quoted\" \\path\nline2".to_owned()),
                    live: hpm_desktop_ui::LiveRegion::Assertive,
                },
                hpm_desktop_ui::A11yNode {
                    element_token: "s00000001:1".to_owned(),
                    identifier: None,
                    role: "status".to_owned(),
                    label: "Freshness pin".to_owned(),
                    value: None,
                    parent_token: Some("s00000001:0".to_owned()),
                    depth: 1,
                    bounds: hpm_desktop_ui::A11yRect::new(0.0, 24.0, 44.0, 44.0),
                    state: hpm_desktop_ui::A11yState {
                        enabled: false,
                        focused: false,
                        interactive: true,
                    },
                    contrast: None,
                    description: None,
                    live: hpm_desktop_ui::LiveRegion::Polite,
                },
            ],
        };
        assert_eq!(
            encode_a11y_tree_pretty(&rich_tree).ok(),
            serde_json::to_vec_pretty(&rich_tree).ok(),
            "rich A11yTree must match serde_json byte-for-byte"
        );

        let rich_manifest = SnapshotManifest {
            schema_version: "1.0.0",
            platform: "linux-desktop",
            renderer: "iced-0.14-tiny-skia",
            fixture_mode: true,
            clock_unix_ms: 1_735_689_600_000,
            captures: vec![
                SnapshotEntry {
                    name: "review".to_owned(),
                    route: "review".to_owned(),
                    appearance: "light".to_owned(),
                    png_file: "review.png".to_owned(),
                    png_width: 1280,
                    png_height: 800,
                    png_bytes: 98_765,
                    png_sha256: "0".repeat(64),
                    a11y_file: "review.a11y.json".to_owned(),
                    accesskit_file: "review.accesskit.json".to_owned(),
                    a11y_node_count: 2,
                    canonical_ids: vec![
                        "hpm.shell.window".to_owned(),
                        "hpm.review.approve-btn".to_owned(),
                    ],
                },
                SnapshotEntry {
                    name: "empty-ids".to_owned(),
                    route: "fleet".to_owned(),
                    appearance: "dark".to_owned(),
                    png_file: "empty-ids.png".to_owned(),
                    png_width: 640,
                    png_height: 480,
                    png_bytes: 0,
                    png_sha256: "f".repeat(64),
                    a11y_file: "empty-ids.a11y.json".to_owned(),
                    accesskit_file: "empty-ids.accesskit.json".to_owned(),
                    a11y_node_count: 0,
                    canonical_ids: Vec::new(),
                },
            ],
        };
        assert_eq!(
            encode_snapshot_manifest_pretty(&rich_manifest),
            serde_json::to_vec_pretty(&rich_manifest).unwrap_or_default(),
            "rich SnapshotManifest must match serde_json byte-for-byte"
        );
    }

    #[test]
    fn swar_direct_accesskit_encoder_matches_serde_json_byte_for_byte_across_all_routes_and_edge_cases()
     {
        // 1. Empty TreeUpdate (`nodes: []`, `tree: None`)
        let empty_update = accesskit::TreeUpdate {
            nodes: Vec::new(),
            tree: None,
            tree_id: accesskit::TreeId::ROOT,
            focus: accesskit::NodeId(1),
        };
        assert_eq!(
            encode_accesskit_update_pretty(&empty_update).ok(),
            serde_json::to_vec_pretty(&empty_update).ok(),
            "empty TreeUpdate must match serde_json byte-for-byte"
        );

        // 2. TreeInfo with toolkit metadata + empty-property node + all roles/actions/flags/live/escapes/floats
        let mut all_ascii = String::with_capacity(130);
        for b in 0u8..=127u8 {
            all_ascii.push(char::from(b));
        }
        let roles = [
            accesskit::Role::Unknown,
            accesskit::Role::Window,
            accesskit::Role::Navigation,
            accesskit::Role::Toolbar,
            accesskit::Role::Alert,
            accesskit::Role::Heading,
            accesskit::Role::Button,
            accesskit::Role::TextInput,
            accesskit::Role::MultilineTextInput,
            accesskit::Role::ProgressIndicator,
            accesskit::Role::Grid,
            accesskit::Role::TreeGrid,
            accesskit::Role::Row,
            accesskit::Role::Label,
            accesskit::Role::Dialog,
            accesskit::Role::Status,
            accesskit::Role::List,
            accesskit::Role::Image,
            accesskit::Role::Tab,
            accesskit::Role::TabList,
            accesskit::Role::Region,
        ];
        let mut nodes = Vec::new();
        // Empty-property node
        nodes.push((
            accesskit::NodeId(1),
            accesskit::Node::new(accesskit::Role::Window),
        ));
        for (idx, &role) in roles.iter().enumerate() {
            let mut n = accesskit::Node::new(role);
            let nid = accesskit::NodeId(u64::try_from(idx + 2).unwrap_or(2));
            if idx % 2 == 0 {
                n.set_label(all_ascii.as_str());
                n.set_description("desc \"quoted\" \\slash\n\t\r");
                n.set_value("1,234.56 USDC \u{2014} net");
                n.set_author_id("hpm.test.node");
                n.set_children(vec![accesskit::NodeId(100), accesskit::NodeId(101)]);
                n.set_bounds(accesskit::Rect::new(-12.5, -0.0, 1_000_005.0, 999_999.0));
            } else {
                n.set_label("Simple label");
                n.set_bounds(accesskit::Rect::new(0.0, 24.0, 1280.0, 800.0));
            }
            if idx % 3 == 0 {
                n.set_disabled();
            } else {
                n.add_action(accesskit::Action::Click);
                n.add_action(accesskit::Action::Focus);
                n.add_action(accesskit::Action::Collapse);
                n.add_action(accesskit::Action::Expand);
                n.add_action(accesskit::Action::ScrollDown);
                n.add_action(accesskit::Action::ScrollUp);
                n.add_action(accesskit::Action::ScrollIntoView);
                n.add_action(accesskit::Action::SetValue);
            }
            match idx % 4 {
                1 => n.set_live(accesskit::Live::Off),
                2 => n.set_live(accesskit::Live::Polite),
                3 => n.set_live(accesskit::Live::Assertive),
                _ => {}
            }
            nodes.push((nid, n));
        }
        let mut tree_info = accesskit::TreeInfo::new(accesskit::NodeId(1));
        tree_info.toolkit_name = Some("iced \"glacier\"".to_owned());
        tree_info.toolkit_version = Some("0.14.0".to_owned());
        let rich_update = accesskit::TreeUpdate {
            nodes,
            tree: Some(tree_info),
            tree_id: accesskit::TreeId::ROOT,
            focus: accesskit::NodeId(5),
        };
        assert_eq!(
            encode_accesskit_update_pretty(&rich_update).ok(),
            serde_json::to_vec_pretty(&rich_update).ok(),
            "rich TreeUpdate covering all roles/actions/flags/live/escapes/floats must match byte-for-byte"
        );

        // 3. Fallback path: unmapped Role (`Role::CheckBox`) matches serde_json byte-for-byte
        let fallback_update = accesskit::TreeUpdate {
            nodes: vec![(
                accesskit::NodeId(1),
                accesskit::Node::new(accesskit::Role::CheckBox),
            )],
            tree: Some(accesskit::TreeInfo::new(accesskit::NodeId(1))),
            tree_id: accesskit::TreeId::ROOT,
            focus: accesskit::NodeId(1),
        };
        assert_eq!(
            encode_accesskit_update_pretty(&fallback_update).ok(),
            serde_json::to_vec_pretty(&fallback_update).ok(),
            "fallback unmapped Role TreeUpdate must match byte-for-byte"
        );

        // 4. Exhaustive real-app parity across all routes, scenarios, presets, and overlays
        let base_cfg = TestHarnessConfig {
            fixture_mode: true,
            frozen_clock_ms: Some(hpm_app_core::DEFAULT_FROZEN_CLOCK_MS),
            motion: hpm_app_core::MotionMode::Disabled,
            motion_phase_bps: Some(10_000),
            ..TestHarnessConfig::default()
        };
        let specs = [
            CaptureSpec::route("review", Route::Review),
            CaptureSpec {
                scenario: DemoScenario::GarnetHazard,
                ..CaptureSpec::route("review-hazard", Route::Review)
            },
            CaptureSpec {
                scenario: DemoScenario::SaffronTtlWarning,
                ..CaptureSpec::route("review-caution", Route::Review)
            },
            CaptureSpec {
                scenario: DemoScenario::ExpiredCertificate,
                ..CaptureSpec::route("review-expired", Route::Review)
            },
            CaptureSpec {
                scenario: DemoScenario::OfflineReadOnly,
                ..CaptureSpec::route("review-offline", Route::Review)
            },
            CaptureSpec {
                preset: CapturePreset::LiveArmed,
                ..CaptureSpec::route("review-armed", Route::Review)
            },
            CaptureSpec {
                preset: CapturePreset::MultisigCollecting,
                ..CaptureSpec::route("review-multisig", Route::Review)
            },
            CaptureSpec::route("railmap", Route::RailMap),
            CaptureSpec::route("strata", Route::Strata),
            CaptureSpec::route("fleet", Route::Fleet),
            CaptureSpec::route("history", Route::History),
            CaptureSpec::route("score", Route::Score),
            CaptureSpec::route("sentinel", Route::Sentinel),
            CaptureSpec::route("saga", Route::Sagas),
            CaptureSpec {
                preset: CapturePreset::OpStackProve,
                ..CaptureSpec::route("saga-opstack", Route::Sagas)
            },
            CaptureSpec {
                open_handoff: true,
                ..CaptureSpec::route("handoff", Route::Review)
            },
            CaptureSpec {
                open_palette: true,
                ..CaptureSpec::route("palette", Route::Review)
            },
            CaptureSpec {
                show_onboarding: true,
                ..CaptureSpec::route("onboarding", Route::Review)
            },
        ];
        for (idx, spec) in specs.iter().enumerate() {
            let mut cfg = base_cfg;
            let mut app = match spec.preset {
                CapturePreset::LiveArmed | CapturePreset::MultisigCollecting => {
                    cfg.fixture_mode = false;
                    HpmDesktopApp::with_live_backend(cfg, DEFAULT_API_BASE_URL.to_owned(), false)
                }
                CapturePreset::Standard | CapturePreset::OpStackProve => {
                    cfg.fixture_mode = true;
                    HpmDesktopApp::from_config(cfg, None, false)
                }
            };
            if matches!(
                spec.preset,
                CapturePreset::Standard | CapturePreset::OpStackProve
            ) {
                let _ = app.dispatch_core(AppCommand::LoadDemoScenario {
                    scenario: spec.scenario,
                });
            }
            let _ = app.dispatch_core(AppCommand::Navigate { route: spec.route });
            app.show_onboarding = spec.show_onboarding;
            if spec.open_handoff {
                let _ = app.dispatch_core(AppCommand::SetSigningSheetVisibility {
                    visibility: PanelVisibility::Open,
                });
            }
            if spec.open_palette {
                let _ = app.dispatch_core(AppCommand::SetCommandPalette {
                    visibility: PanelVisibility::Open,
                });
            }
            apply_capture_preset(&mut app, spec.preset);
            let snap_id = format!("s{:08}", idx + 1);
            let (_, ak_update) = app.build_a11y_snapshot(&snap_id, 1280.0, 800.0);
            let got = encode_accesskit_update_pretty(&ak_update).ok();
            let expected = serde_json::to_vec_pretty(&ak_update).ok();
            assert_eq!(
                got, expected,
                "accesskit pretty-JSON parity mismatch on route `{}`",
                spec.name
            );
        }
    }
}
