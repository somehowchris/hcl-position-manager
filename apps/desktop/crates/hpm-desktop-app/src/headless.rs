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

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::Once;

use hpm_app_core::{
    AppCommand, ContrastMode, CvdMode, DemoScenario, PanelVisibility, Route, TestHarnessConfig,
    ThemeMode,
};
use hpm_desktop_theme::bundled_font_blobs;
use hpm_desktop_ui::{
    current_platform_label, font_sans, is_valid_canonical_id, to_iced, to_iced_theme,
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

/// Ensure bundled offline Geist Sans & Geist Mono TTFs are registered once in `cosmic-text`.
pub fn ensure_bundled_fonts_loaded() {
    REGISTER_FONTS.call_once(|| {
        let mut sys = font_system()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for blob in bundled_font_blobs() {
            sys.load_font(Cow::Borrowed(blob));
        }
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
    /// Capture all 8 routes + Light/Dark/CVD+/HC/Hazard/Handoff matrix.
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
            name: "onboarding".to_owned(),
            route: Route::Review,
            scenario: opts.scenario.unwrap_or(DemoScenario::CleanReview),
            theme_override: None,
            cvd_override: None,
            contrast_override: None,
            open_handoff: false,
            open_palette: false,
            show_onboarding: true,
        });
    } else if let Some(single) = opts.route {
        plan.push(CaptureSpec {
            name: single.a11y_surface().to_owned(),
            route: single,
            scenario: opts.scenario.unwrap_or(DemoScenario::CleanReview),
            theme_override: None,
            cvd_override: None,
            contrast_override: None,
            open_handoff: false,
            open_palette: false,
            show_onboarding: false,
        });
    } else if opts.all_routes {
        plan.extend([
            CaptureSpec::route("review-light", Route::Review),
            CaptureSpec {
                name: "review-dark".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::CleanReview,
                theme_override: Some(ThemeMode::Dark),
                cvd_override: Some(CvdMode::Off),
                contrast_override: Some(ContrastMode::Standard),
                open_handoff: false,
                open_palette: false,
                show_onboarding: false,
            },
            CaptureSpec {
                name: "review-cvd-plus".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::SaffronTtlWarning,
                theme_override: Some(ThemeMode::Light),
                cvd_override: Some(CvdMode::Plus),
                contrast_override: Some(ContrastMode::Standard),
                open_handoff: false,
                open_palette: false,
                show_onboarding: false,
            },
            CaptureSpec {
                name: "review-dark-hc".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::CleanReview,
                theme_override: Some(ThemeMode::Dark),
                cvd_override: Some(CvdMode::Off),
                contrast_override: Some(ContrastMode::More),
                open_handoff: false,
                open_palette: false,
                show_onboarding: false,
            },
            CaptureSpec {
                name: "review-hazard".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::GarnetHazard,
                theme_override: None,
                cvd_override: None,
                contrast_override: None,
                open_handoff: false,
                open_palette: false,
                show_onboarding: false,
            },
            CaptureSpec {
                name: "review-expired".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::ExpiredCertificate,
                theme_override: None,
                cvd_override: None,
                contrast_override: None,
                open_handoff: false,
                open_palette: false,
                show_onboarding: false,
            },
            CaptureSpec::route("railmap", Route::RailMap),
            CaptureSpec::route("strata", Route::Strata),
            CaptureSpec::route("fleet", Route::Fleet),
            CaptureSpec::route("history", Route::History),
            CaptureSpec::route("score", Route::Score),
            CaptureSpec::route("sentinel", Route::Sentinel),
            CaptureSpec::route("saga", Route::Sagas),
            CaptureSpec {
                name: "handoff-sheet".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::CleanReview,
                theme_override: None,
                cvd_override: None,
                contrast_override: None,
                open_handoff: true,
                open_palette: false,
                show_onboarding: false,
            },
            CaptureSpec {
                name: "command-palette".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::CleanReview,
                theme_override: None,
                cvd_override: None,
                contrast_override: None,
                open_handoff: false,
                open_palette: true,
                show_onboarding: false,
            },
            CaptureSpec {
                name: "onboarding".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::CleanReview,
                theme_override: None,
                cvd_override: None,
                contrast_override: None,
                open_handoff: false,
                open_palette: false,
                show_onboarding: true,
            },
        ]);
    } else {
        // Default smoke bundle matching `ui-v3` + Fable 5.2 verification checklist:
        // review, review-dark, review-hazard, fleet, handoff, sentinel, score, onboarding!
        plan.extend([
            CaptureSpec::route("review", Route::Review),
            CaptureSpec {
                name: "review-dark".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::CleanReview,
                theme_override: Some(ThemeMode::Dark),
                cvd_override: Some(CvdMode::Off),
                contrast_override: Some(ContrastMode::Standard),
                open_handoff: false,
                open_palette: false,
                show_onboarding: false,
            },
            CaptureSpec {
                name: "review-hazard".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::GarnetHazard,
                theme_override: None,
                cvd_override: None,
                contrast_override: None,
                open_handoff: false,
                open_palette: false,
                show_onboarding: false,
            },
            CaptureSpec::route("fleet", Route::Fleet),
            CaptureSpec {
                name: "handoff".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::CleanReview,
                theme_override: None,
                cvd_override: None,
                contrast_override: None,
                open_handoff: true,
                open_palette: false,
                show_onboarding: false,
            },
            CaptureSpec::route("sentinel", Route::Sentinel),
            CaptureSpec::route("score", Route::Score),
            CaptureSpec {
                name: "onboarding".to_owned(),
                route: Route::Review,
                scenario: DemoScenario::CleanReview,
                theme_override: None,
                cvd_override: None,
                contrast_override: None,
                open_handoff: false,
                open_palette: false,
                show_onboarding: true,
            },
        ]);
    }

    let mut captures = Vec::with_capacity(plan.len());
    for (idx, spec) in plan.iter().enumerate() {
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

        let mut app = HpmDesktopApp::from_config(cfg, DEFAULT_API_BASE_URL.to_owned(), false);
        app.viewport_width_px =
            f32::from(u16::try_from(opts.width.clamp(640, 3840)).unwrap_or(1280));
        app.dispatch_core(AppCommand::LoadDemoScenario {
            scenario: spec.scenario,
        });
        app.dispatch_core(AppCommand::Navigate { route: spec.route });
        app.show_onboarding = spec.show_onboarding;
        if spec.open_handoff {
            app.dispatch_core(AppCommand::SetSigningSheetVisibility {
                visibility: PanelVisibility::Open,
            });
        }
        if spec.open_palette {
            app.dispatch_core(AppCommand::SetCommandPalette {
                visibility: PanelVisibility::Open,
            });
        }

        let snap_id = format!("s{:08}", idx + 1);
        let entry = render_one_capture(&app, &spec.name, &snap_id, opts)?;
        captures.push(entry);
    }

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
        }
    }
}

fn render_one_capture(
    app: &HpmDesktopApp,
    name: &str,
    snapshot_id: &str,
    opts: &SnapshotOptions,
) -> Result<SnapshotEntry, SnapshotError> {
    let dt = app.desktop_theme();
    let iced_theme = to_iced_theme(&dt);
    let logical_w = f32::from(u16::try_from(opts.width.clamp(640, 3840)).unwrap_or(1280));
    let logical_h = f32::from(u16::try_from(opts.height.clamp(480, 2160)).unwrap_or(800));
    let scale_u32 = opts.scale.clamp(1, 2);
    let scale_f = f32::from(u8::try_from(scale_u32).unwrap_or(1));
    let phys_w = opts.width.clamp(640, 3840).saturating_mul(scale_u32);
    let phys_h = opts.height.clamp(480, 2160).saturating_mul(scale_u32);

    // Build and render the REAL live iced widget tree via tiny-skia software backend!
    let mut renderer =
        iced::Renderer::Secondary(iced_tiny_skia::Renderer::new(font_sans(), Pixels(14.0)));
    let element = shell::view(app);
    let mut ui = UserInterface::build(
        element,
        Size::new(logical_w, logical_h),
        user_interface::Cache::default(),
        &mut renderer,
    );
    ui.draw(
        &mut renderer,
        &iced_theme,
        &iced::advanced::renderer::Style {
            text_color: to_iced(dt.palette.ink),
        },
        mouse::Cursor::Unavailable,
    );

    let rgba = renderer.screenshot(
        Size::new(phys_w, phys_h),
        scale_f,
        to_iced(dt.palette.canvas),
    );

    let png_file = format!("{name}.png");
    let png_path = opts.out_dir.join(&png_file);
    let (png_bytes, png_sha256) = write_rgba_png(&png_path, phys_w, phys_h, &rgba)?;

    // Build synchronized canonical A11yTree (`tools/native-harness`) + AccessKit `TreeUpdate`
    let (a11y_tree, ak_update) =
        app.build_a11y_snapshot(snapshot_id, f64::from(logical_w), f64::from(logical_h));
    let mut canonical_ids = Vec::with_capacity(a11y_tree.nodes.len());
    for node in &a11y_tree.nodes {
        if let Some(id) = &node.identifier {
            if !is_valid_canonical_id(id) {
                return Err(SnapshotError::InvalidA11yId(id.clone()));
            }
            canonical_ids.push(id.clone());
        }
    }

    let a11y_file = format!("{name}.a11y.json");
    let a11y_path = opts.out_dir.join(&a11y_file);
    fs::write(&a11y_path, serde_json::to_vec_pretty(&a11y_tree)?).map_err(|source| {
        SnapshotError::Io {
            path: a11y_path,
            source,
        }
    })?;

    let accesskit_file = format!("{name}.accesskit.json");
    let ak_path = opts.out_dir.join(&accesskit_file);
    fs::write(&ak_path, serde_json::to_vec_pretty(&ak_update)?).map_err(|source| {
        SnapshotError::Io {
            path: ak_path,
            source,
        }
    })?;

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

    Ok(SnapshotEntry {
        name: name.to_owned(),
        route: app.snapshot.shell.route.a11y_surface().to_owned(),
        appearance: appearance.to_owned(),
        png_file,
        png_width: phys_w,
        png_height: phys_h,
        png_bytes,
        png_sha256,
        a11y_file,
        accesskit_file,
        a11y_node_count: a11y_tree.nodes.len(),
        canonical_ids,
    })
}

fn write_rgba_png(
    path: &Path,
    width: u32,
    height: u32,
    rgba: &[u8],
) -> Result<(usize, String), SnapshotError> {
    let mut encoded = Vec::new();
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
            .write_image_data(rgba)
            .map_err(|source| SnapshotError::Png {
                path: path.to_path_buf(),
                source,
            })?;
    }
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
    Ok((len, sha))
}
