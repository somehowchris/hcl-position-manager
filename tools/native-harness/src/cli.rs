//! Command-line argument schema for `hpm-native-harness`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

/// Top-level CLI entrypoint.
#[derive(Debug, Parser)]
#[command(
    name = "hpm-native-harness",
    version,
    about = "Cross-platform native UI test, perceptual visual diff, semantic a11y diff, and trace harness for HPM"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Output presentation format for stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutputFormat {
    /// Human-readable terminal summary.
    Human,
    /// Structured JSON output.
    Json,
}

/// Target platform driver selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DriverKind {
    /// Deterministic pure-Rust in-process UI & accessibility renderer (headless CI self-test).
    Synthetic,
    /// Linux desktop (Wayland/X11/Xvfb + `cua-driver` + AT-SPI2 + `grim`/`import`).
    Linux,
    /// macOS desktop (`cua-driver` + `AXUIElement` + `screencapture` + Appearance).
    Macos,
    /// Windows desktop (`cua-driver` + UIA + Windows Graphics Capture).
    Windows,
    /// iOS / iPadOS simulator (`xcrun simctl` + `status_bar` override + `XCUITest` bridge).
    Ios,
    /// watchOS companion simulator (`xcrun simctl` companion capture + Digital Crown).
    Watchos,
    /// Android emulator (`adb` demo mode + `uiautomator dump` + `screencap`).
    Android,
}

impl DriverKind {
    /// Canonical kebab-case identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Synthetic => "synthetic",
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
            Self::Ios => "ios",
            Self::Watchos => "watchos",
            Self::Android => "android",
        }
    }

    /// Default platform label when `--platform-label` is omitted.
    #[must_use]
    pub const fn default_platform_label(self) -> &'static str {
        match self {
            Self::Synthetic => "synthetic",
            Self::Linux => "linux-desktop",
            Self::Macos => "macos-desktop",
            Self::Windows => "windows-desktop",
            Self::Ios => "ios-simulator",
            Self::Watchos => "watchos-simulator",
            Self::Android => "android-emulator",
        }
    }

    /// Minimum required interactive touch-target size in logical points/dp/px.
    ///
    /// - iOS / watchOS: `44.0` pt (Apple HIG)
    /// - Android: `48.0` dp (Material 3 / Android Accessibility Scanner)
    /// - Desktop / Synthetic default: `24.0` px (WCAG 2.2 SC 2.5.8)
    #[must_use]
    pub const fn min_touch_target_px(self) -> f64 {
        match self {
            Self::Ios | Self::Watchos => 44.0,
            Self::Android => 48.0,
            Self::Linux | Self::Macos | Self::Windows | Self::Synthetic => 24.0,
        }
    }
}

/// Platform selector for `doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DoctorPlatform {
    /// Probe all supported platforms and report host readiness.
    Auto,
    /// Focus readiness validation on Linux desktop.
    Linux,
    /// Focus readiness validation on macOS desktop.
    Macos,
    /// Focus readiness validation on Windows desktop.
    Windows,
    /// Focus readiness validation on iOS simulator.
    Ios,
    /// Focus readiness validation on watchOS companion simulator.
    Watchos,
    /// Focus readiness validation on Android emulator.
    Android,
    /// Focus readiness validation on deterministic synthetic driver.
    Synthetic,
}

/// Controlled fault injection mode for live regression testing on the `synthetic` driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FaultInjection {
    /// No faults injected; renders canonical baseline state.
    #[default]
    None,
    /// Inject a layout position shift (`+14px` button/panel displacement).
    VisualShift,
    /// Inject a brand/surface color regression (wrong accent fill hue).
    ColorDrift,
    /// Inject a semantic accessibility label mutation and missing focusable control.
    A11yLabel,
    /// Inject a touch-target size violation (shrinking primary CTA below platform floor).
    A11yTargetSize,
    /// Inject frame-pacing jank (spiking frame duration beyond budget).
    FrameJank,
    /// Inject visual, accessibility, and motion regressions simultaneously.
    All,
}

/// CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Probe local host capabilities across Linux, macOS, Windows, iOS, watchOS, Android, and `cua-driver`.
    Doctor(DoctorArgs),
    /// Execute a scenario suite, diff against goldens, and emit `report.json`, diff PNGs, and `trace.html`.
    Run(RunArgs),
    /// Run standalone perceptual visual + optional semantic accessibility diff on two captures.
    Diff(DiffArgs),
    /// Approve actual captures from a `report.json` run into golden baselines and update `manifest.json` SHA-256.
    Approve(ApproveArgs),
    /// Aggregate one or more platform `report.json` files into a unified PR comment Markdown and attachment manifest.
    PrSummary(PrSummaryArgs),
}

/// Arguments for `hpm-native-harness doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Stdout formatting (`human` or `json`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,
    /// Target platform to focus strict validation on.
    #[arg(long, value_enum, default_value_t = DoctorPlatform::Auto)]
    pub platform: DoctorPlatform,
    /// Exit non-zero if required tools for `--platform` are missing.
    #[arg(long)]
    pub strict: bool,
}

/// Arguments for `hpm-native-harness run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Path to a TOML/JSON scenario suite file or directory of scenario files.
    #[arg(long)]
    pub suite: PathBuf,
    /// Driver implementation used to execute scenarios.
    #[arg(long, value_enum, default_value_t = DriverKind::Synthetic)]
    pub driver: DriverKind,
    /// Override platform identifier recorded in `report.json` (e.g. `linux-desktop`, `ios-simulator`).
    #[arg(long)]
    pub platform_label: Option<String>,
    /// Directory containing golden baselines and `manifest.json`.
    #[arg(long, default_value = "tools/native-harness/fixtures/goldens")]
    pub goldens: PathBuf,
    /// Output directory for `report.json`, `trace.html`, and step artifacts.
    #[arg(long, default_value = "target/native-harness-report")]
    pub out: PathBuf,
    /// Write/update golden baselines and SHA-256 manifest instead of failing on mismatch.
    #[arg(long)]
    pub update_goldens: bool,
    /// Controlled fault injection mode (supported on `synthetic` driver for CI self-test).
    #[arg(long, value_enum, default_value_t = FaultInjection::None)]
    pub inject_fault: FaultInjection,
    /// Commit SHA recorded in report provenance.
    #[arg(long, env = "GITHUB_SHA")]
    pub git_sha: Option<String>,
    /// Abort suite execution after the first failing scenario.
    #[arg(long)]
    pub fail_fast: bool,
    /// Stdout summary format (`report.json` is always written to `--out`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,
}

/// Arguments for `hpm-native-harness diff`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Baseline PNG path.
    #[arg(long)]
    pub baseline: PathBuf,
    /// Actual PNG path.
    #[arg(long)]
    pub actual: PathBuf,
    /// Output directory for `baseline.png`, `actual.png`, `diff-heatmap.png`, `side-by-side.png`, `diff.json`, and `trace.html`.
    #[arg(long)]
    pub out: PathBuf,
    /// Optional baseline accessibility tree JSON path.
    #[arg(long)]
    pub baseline_a11y: Option<PathBuf>,
    /// Optional actual accessibility tree JSON path.
    #[arg(long)]
    pub actual_a11y: Option<PathBuf>,
    /// Target platform policy for minimum touch-target audit.
    #[arg(long, value_enum, default_value_t = DriverKind::Synthetic)]
    pub platform: DriverKind,
    /// Maximum allowed differing pixel ratio (`[0.0, 1.0]`).
    #[arg(long, default_value_t = 0.001)]
    pub max_diff_ratio: f64,
    /// Minimum allowed windowed SSIM (`[0.0, 1.0]`).
    #[arg(long, default_value_t = 0.995)]
    pub min_ssim: f64,
    /// Perceptual YIQ normalized threshold (`[0.0, 1.0]`) above which a non-AA pixel counts as differing.
    #[arg(long, default_value_t = 0.08)]
    pub yiq_threshold: f64,
    /// Repeatable ignore-mask rectangles formatted as `X,Y,W,H`.
    #[arg(long = "ignore-rect")]
    pub ignore_rects: Vec<String>,
    /// Maximum allowed layout shift in pixels before flagging a bounding-box regression.
    #[arg(long, default_value_t = 2.0)]
    pub max_layout_shift_px: f64,
    /// Stdout summary format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,
}

/// Arguments for `hpm-native-harness approve`.
#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// Path to `report.json` produced by `hpm-native-harness run`.
    #[arg(long)]
    pub report: PathBuf,
    /// Golden baseline root directory to update.
    #[arg(long)]
    pub goldens: PathBuf,
    /// Optional scenario ID filter (repeatable).
    #[arg(long = "scenario")]
    pub scenarios: Vec<String>,
    /// Optional step ID filter (repeatable).
    #[arg(long = "step")]
    pub steps: Vec<String>,
    /// Preview updates without writing golden files.
    #[arg(long)]
    pub dry_run: bool,
    /// Stdout output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,
}

/// Arguments for `hpm-native-harness pr-summary`.
#[derive(Debug, Args)]
pub struct PrSummaryArgs {
    /// One or more platform `report.json` paths.
    #[arg(long = "reports", num_args = 1.., required = true)]
    pub reports: Vec<PathBuf>,
    /// Output path for unified GitHub PR comment Markdown.
    #[arg(long)]
    pub out_md: PathBuf,
    /// Output path for `attachments-manifest.json`.
    #[arg(long)]
    pub out_manifest: PathBuf,
    /// Optional published image base URL (omit on fork PRs to gracefully degrade to artifact links).
    #[arg(long)]
    pub image_base_url: Option<String>,
    /// Optional CI workflow run URL linked from the PR summary.
    #[arg(long)]
    pub run_url: Option<String>,
    /// Hidden HTML marker prepended to the Markdown for deterministic sticky-comment upsertion.
    #[arg(long, default_value = "<!-- hpm-native-visual-diff -->")]
    pub comment_marker: String,
    /// Maximum number of inline visual diffs expanded before collapsing the rest under `<details>`.
    #[arg(long, default_value_t = 12)]
    pub max_inline_diffs: usize,
    /// Exit with code `2` if any visual, accessibility, or motion regression is detected.
    #[arg(long)]
    pub fail_on_diff: bool,
}
