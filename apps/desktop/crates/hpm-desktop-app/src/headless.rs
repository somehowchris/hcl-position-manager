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
    current_platform_label, font_sans, is_valid_canonical_id, register_bundled_fonts_zero_copy,
    to_iced, to_iced_theme,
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
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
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
    fs::write(&a11y_path, serde_json::to_vec_pretty(&a11y_tree)?).map_err(|source| {
        SnapshotError::Io {
            path: a11y_path,
            source,
        }
    })?;

    let accesskit_file = format!("{}.accesskit.json", spec.name);
    let ak_path = opts.out_dir.join(&accesskit_file);
    fs::write(&ak_path, serde_json::to_vec_pretty(&ak_update)?).map_err(|source| {
        SnapshotError::Io {
            path: ak_path,
            source,
        }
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
}
