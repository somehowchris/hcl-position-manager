//! TOML / JSON scenario suite schema and loader for native UI tests.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cli::DriverKind;
use crate::error::{HarnessError, HarnessResult};
use crate::image_io::PixelRect;
use crate::motion::MotionBudget;

/// Appearance & accessibility environment setup requested before a scenario executes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeMode {
    /// Sunlit Firn parchment light mode.
    #[default]
    Light,
    /// Velvet obsidian-plum night dark mode.
    Dark,
}

/// Deterministic environment configuration applied by platform drivers before launching/capturing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeterministicEnv {
    /// Color scheme (`light` or `dark`).
    #[serde(default)]
    pub theme: ThemeMode,
    /// Reduce Motion OS accessibility preference.
    #[serde(default)]
    pub reduce_motion: bool,
    /// Dynamic Type / font scale multiplier (default `1.0`).
    #[serde(default = "default_scale")]
    pub font_scale: f64,
    /// Fixed status-bar clock text (`09:41` Apple/Android canonical default).
    #[serde(default = "default_clock")]
    pub frozen_clock: String,
    /// Display scale factor (`1.0`, `2.0`, `3.0`).
    #[serde(default = "default_scale")]
    pub scale_factor: f64,
}

const fn default_scale() -> f64 {
    1.0
}

fn default_clock() -> String {
    "09:41".to_owned()
}

impl Default for DeterministicEnv {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Light,
            reduce_motion: false,
            font_scale: 1.0,
            frozen_clock: default_clock(),
            scale_factor: 1.0,
        }
    }
}

/// Viewport geometry for a scenario.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ViewportSpec {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Logical-to-physical scale factor (`1.0`, `2.0`, `3.0`).
    #[serde(default = "default_scale")]
    pub scale_factor: f64,
}

impl Default for ViewportSpec {
    fn default() -> Self {
        Self {
            width: 640,
            height: 420,
            scale_factor: 1.0,
        }
    }
}

/// Action performed by a platform driver during a scenario step.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StepAction {
    /// Capture current visual surface and accessibility tree without mutating state.
    Snapshot,
    /// Click/tap an interactive element resolved by `identifier` or semantic query.
    Click {
        /// Accessibility identifier or semantic query (`cua-driver` element token lookup).
        target: String,
    },
    /// Set text/value on an input control.
    SetValue {
        /// Accessibility identifier or semantic query.
        target: String,
        /// Value to enter.
        value: String,
    },
    /// Send a deep link / Universal Link / App Link URL to the native app.
    DeepLink {
        /// Deep-link URI (e.g. `hpm://review/plan-clean` or `hpm://saga/wave-0`).
        url: String,
    },
    /// Inject a synthetic push notification payload (iOS `simctl push` / Android broadcast / synthetic).
    PushNotification {
        /// Target bundle or package identifier.
        bundle_id: String,
        /// Title shown in alert or Dynamic Island.
        title: String,
        /// Body text (zero PII / zero secrets).
        body: String,
    },
    /// Trigger an animation or transition and capture a multi-frame motion timeline.
    CaptureMotion {
        /// Named transition trigger (e.g. `advance-bridge-saga`, `seal-certificate`).
        trigger: String,
        /// Number of frames to capture (`>= 2`).
        #[serde(default = "default_motion_frames")]
        frames: u32,
        /// Motion pacing budget thresholds.
        #[serde(default)]
        budget: MotionBudget,
    },
    /// Switch active OS theme or Reduce Motion mid-scenario to verify live adaptation.
    SetEnvironment {
        /// Updated deterministic environment configuration.
        env: DeterministicEnv,
    },
}

const fn default_motion_frames() -> u32 {
    6
}

/// Visual and semantic assertions attached to a scenario step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepAssertions {
    /// Maximum allowed differing pixel ratio against golden (`default: 0.001`).
    #[serde(default = "default_max_diff_ratio")]
    pub max_diff_ratio: f64,
    /// Minimum allowed windowed SSIM against golden (`default: 0.995`).
    #[serde(default = "default_min_ssim")]
    pub min_ssim: f64,
    /// Normalized perceptual YIQ delta threshold (`default: 0.08`).
    #[serde(default = "default_yiq_threshold")]
    pub yiq_threshold: f64,
    /// Maximum allowed layout shift in logical px/pt (`default: 2.0`).
    #[serde(default = "default_max_layout_shift")]
    pub max_layout_shift_px: f64,
    /// Ignore-mask rectangles excluded from visual diffing.
    #[serde(default)]
    pub ignore_rects: Vec<PixelRect>,
    /// Required accessibility node queries that must exist in the captured tree.
    #[serde(default)]
    pub expect_present: Vec<String>,
    /// Accessibility node queries asserting a specific enabled/disabled state (`target -> enabled`).
    #[serde(default)]
    pub expect_enabled: Vec<ExpectedEnabledState>,
    /// Override target platform policy for touch-target audit (e.g., verify iOS `44pt` on synthetic CI!).
    #[serde(default)]
    pub audit_platform: Option<DriverKind>,
}

/// Declarative assertion that a control matches expected enabled state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpectedEnabledState {
    /// Element identifier or semantic query.
    pub target: String,
    /// Required enabled flag (`true` = enabled, `false` = disabled).
    pub enabled: bool,
}

const fn default_max_diff_ratio() -> f64 {
    0.001
}

const fn default_min_ssim() -> f64 {
    0.995
}

const fn default_yiq_threshold() -> f64 {
    0.08
}

const fn default_max_layout_shift() -> f64 {
    2.0
}

impl Default for StepAssertions {
    fn default() -> Self {
        Self {
            max_diff_ratio: default_max_diff_ratio(),
            min_ssim: default_min_ssim(),
            yiq_threshold: default_yiq_threshold(),
            max_layout_shift_px: default_max_layout_shift(),
            ignore_rects: Vec::new(),
            expect_present: Vec::new(),
            expect_enabled: Vec::new(),
            audit_platform: None,
        }
    }
}

/// Single step in a native UI scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioStep {
    /// Stable step identifier (used for golden paths and PR summaries).
    pub id: String,
    /// Human description shown in trace viewer.
    #[serde(default)]
    pub description: String,
    /// Driver action to perform.
    pub action: StepAction,
    /// Visual, semantic, and motion assertions.
    #[serde(default)]
    pub assertions: StepAssertions,
}

/// End-to-end test scenario targeting a native app surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioSpec {
    /// Unique kebab-case scenario identifier.
    pub id: String,
    /// Human-readable scenario name.
    pub name: String,
    /// Logical surface key (e.g. `review-desk`, `dynamic-island-saga`, `watchos-sentinel`).
    pub surface: String,
    /// Optional app binary path, bundle ID, or Android package name for real OS drivers.
    #[serde(default)]
    pub app_target: Option<String>,
    /// Viewport dimensions.
    #[serde(default)]
    pub viewport: ViewportSpec,
    /// Deterministic OS environment applied before scenario starts.
    #[serde(default)]
    pub env: DeterministicEnv,
    /// Ordered sequence of steps.
    pub steps: Vec<ScenarioStep>,
}

/// Suite of scenarios loaded from TOML or JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioSuite {
    /// Suite display identifier.
    pub suite_name: String,
    /// Suite schema version (`"1.0.0"`).
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    /// Scenarios included in this suite.
    pub scenarios: Vec<ScenarioSpec>,
}

fn default_schema_version() -> String {
    "1.0.0".to_owned()
}

/// Load a [`ScenarioSuite`] from a single `.toml`/`.json` file or merge all `.toml`/`.json` files in a directory.
pub fn load_suite(path: &Path) -> HarnessResult<ScenarioSuite> {
    if path.is_dir() {
        let mut files = Vec::new();
        for entry_res in fs::read_dir(path).map_err(|err| HarnessError::io(path, err))? {
            let entry = entry_res.map_err(|err| HarnessError::io(path, err))?;
            let p = entry.path();
            if p.is_file()
                && let Some(ext) = p.extension().and_then(|e| e.to_str())
                && (ext.eq_ignore_ascii_case("toml") || ext.eq_ignore_ascii_case("json"))
            {
                files.push(p);
            }
        }
        files.sort();
        if files.is_empty() {
            return Err(HarnessError::InvalidInput(format!(
                "no .toml or .json scenario files found in '{}'",
                path.display()
            )));
        }
        let mut combined_scenarios = Vec::new();
        for file_path in &files {
            let sub = load_single_suite(file_path)?;
            combined_scenarios.extend(sub.scenarios);
        }
        let dir_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("native-suite")
            .to_owned();
        return Ok(ScenarioSuite {
            suite_name: dir_name,
            schema_version: default_schema_version(),
            scenarios: combined_scenarios,
        });
    }

    load_single_suite(path)
}

fn load_single_suite(path: &Path) -> HarnessResult<ScenarioSuite> {
    let raw = fs::read_to_string(path).map_err(|err| HarnessError::io(path, err))?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let suite: ScenarioSuite = if ext == "json" {
        serde_json::from_str(&raw).map_err(|err| {
            HarnessError::json(format!("parsing scenario '{}'", path.display()), err)
        })?
    } else {
        toml::from_str(&raw).map_err(|err| HarnessError::Toml {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?
    };

    if suite.scenarios.is_empty() {
        return Err(HarnessError::InvalidInput(format!(
            "scenario suite '{}' contains zero scenarios",
            path.display()
        )));
    }
    Ok(suite)
}
