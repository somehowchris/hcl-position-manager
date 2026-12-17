//! Deterministic `report.json` (schema v1.0.0), golden baseline SHA-256 manifest, and `approve` logic.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::a11y::A11yDiffReport;
use crate::error::{HarnessError, HarnessResult};
use crate::image_io::file_sha256;
use crate::motion::MotionReport;
use crate::scenario::ViewportSpec;
use crate::time::now_utc_rfc3339;
use crate::visual_diff::VisualDiffMetrics;

/// Schema version locked across `report.json`, `manifest.json`, and CI aggregators.
pub const REPORT_SCHEMA_VERSION: &str = "1.0.0";

/// Top-level `report.json` emitted by `hpm-native-harness run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessReport {
    /// Report schema version (`"1.0.0"`).
    pub schema_version: String,
    /// `hpm-native-harness` crate version.
    pub harness_version: String,
    /// Platform label (e.g. `linux-desktop`, `macos-desktop`, `ios-simulator`, `synthetic`).
    pub platform: String,
    /// Concrete driver kind string.
    pub driver: String,
    /// Git commit SHA associated with this run.
    pub git_sha: String,
    /// RFC 3339 UTC timestamp when this report was generated.
    pub generated_at_utc: String,
    /// Executed suite display name.
    pub suite_name: String,
    /// Overall pass verdict across all scenarios and steps.
    pub passed: bool,
    /// `true` if any step had an unapproved visual difference or missing golden baseline.
    pub visual_changes_detected: bool,
    /// `true` if any step failed semantic accessibility, layout-shift, touch-target, or contrast checks.
    pub a11y_regressions_detected: bool,
    /// `true` if any motion step failed frame-pacing, settle latency, or progress checks.
    pub motion_regressions_detected: bool,
    /// Rollup metrics across all scenarios and steps.
    pub summary: ReportSummary,
    /// Relative path to the self-contained offline HTML trace report (`"trace.html"`).
    pub html_report_path: String,
    /// Detailed scenario execution records.
    pub scenarios: Vec<ScenarioReport>,
}

/// Aggregate numeric rollup embedded in `report.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSummary {
    /// Total scenarios executed.
    pub scenarios_total: usize,
    /// Count of scenarios that passed.
    pub scenarios_passed: usize,
    /// Count of scenarios that failed.
    pub scenarios_failed: usize,
    /// Total steps executed.
    pub steps_total: usize,
    /// Count of steps that passed.
    pub steps_passed: usize,
    /// Count of steps that failed.
    pub steps_failed: usize,
    /// Count of steps with visual regressions or missing baselines.
    pub visual_diffs_count: usize,
    /// Count of steps with semantic accessibility/layout failures.
    pub a11y_issues_count: usize,
    /// Count of steps with motion/frame-pacing failures.
    pub motion_issues_count: usize,
    /// Minimum SSIM observed across all steps (`1.0` when all identical).
    pub min_ssim: f64,
    /// Maximum differing pixel ratio observed across all steps.
    pub max_diff_ratio: f64,
}

/// Execution report for one scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioReport {
    /// Stable scenario identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Logical surface key.
    pub surface: String,
    /// Theme applied (`"light"` or `"dark"`).
    pub theme: String,
    /// Viewport geometry.
    pub viewport: ViewportSpec,
    /// Overall scenario pass status.
    pub passed: bool,
    /// Whether any step in this scenario changed visually.
    pub visual_changes_detected: bool,
    /// Whether any step in this scenario failed accessibility/layout assertions.
    pub a11y_regressions_detected: bool,
    /// Whether any step in this scenario failed motion pacing assertions.
    pub motion_regressions_detected: bool,
    /// Ordered step reports.
    pub steps: Vec<StepReport>,
}

/// Relative paths & SHA-256 digests of the generated step artifacts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepArtifacts {
    /// Relative path to `baseline.png` from `report.json`'s parent directory.
    pub baseline_png: String,
    /// Relative path to `actual.png`.
    pub actual_png: String,
    /// Relative path to `diff-heatmap.png`.
    pub diff_heatmap_png: String,
    /// Relative path to `side-by-side.png`.
    pub side_by_side_png: String,
    /// Relative path to `a11y-baseline.json` (if present).
    pub baseline_a11y_json: Option<String>,
    /// Relative path to `a11y-actual.json`.
    pub actual_a11y_json: String,
    /// SHA-256 hex digest of `actual.png`.
    pub actual_sha256: String,
    /// SHA-256 hex digest of `baseline.png` (or empty if missing golden).
    pub baseline_sha256: Option<String>,
}

/// Detailed report for a single executed step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepReport {
    /// Stable step identifier.
    pub id: String,
    /// Zero-based step index inside the scenario.
    pub index: usize,
    /// Action label (`snapshot`, `click`, `capture-motion`, etc.).
    pub action: String,
    /// Step outcome (`"passed"`, `"failed"`, `"missing-golden"`).
    pub status: String,
    /// Whether a visual difference or missing baseline occurred.
    pub visual_changed: bool,
    /// Whether an accessibility, layout-shift, touch-target, or contrast regression occurred.
    pub a11y_regressed: bool,
    /// Whether a motion frame-pacing regression occurred.
    pub motion_regressed: bool,
    /// Perceptual visual diff metrics.
    pub visual: VisualDiffMetrics,
    /// Accessibility tree diff & audit metrics.
    pub a11y: A11yDiffReport,
    /// Optional multi-frame motion report.
    pub motion: Option<MotionReport>,
    /// Relative paths and SHA-256 digests of generated step artifacts.
    pub artifacts: StepArtifacts,
    /// Human-readable assertion failure explanations (empty when passed).
    pub failure_reasons: Vec<String>,
}

/// Cryptographic golden baseline manifest persisted at `<goldens>/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenManifest {
    /// Manifest schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Timestamp of last approval update.
    pub updated_at_utc: String,
    /// Map of `<scenario_id>/<step_id>` to golden SHA-256 provenance entries.
    pub entries: BTreeMap<String, GoldenEntry>,
}

/// Single entry in `<goldens>/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenEntry {
    /// Relative path to golden PNG under `<goldens>`.
    pub png_path: String,
    /// SHA-256 hex digest of the committed golden PNG.
    pub png_sha256: String,
    /// Relative path to golden accessibility tree JSON under `<goldens>`.
    pub a11y_path: String,
    /// SHA-256 hex digest of the committed golden accessibility JSON.
    pub a11y_sha256: String,
}

impl GoldenManifest {
    /// Load `<goldens>/manifest.json`, returning an empty manifest if none exists yet.
    pub fn load_or_empty(goldens_dir: &Path) -> HarnessResult<Self> {
        let path = goldens_dir.join("manifest.json");
        if !path.exists() {
            return Ok(Self {
                schema_version: REPORT_SCHEMA_VERSION.to_owned(),
                updated_at_utc: now_utc_rfc3339(),
                entries: BTreeMap::new(),
            });
        }
        let raw = fs::read_to_string(&path).map_err(|err| HarnessError::io(&path, err))?;
        serde_json::from_str(&raw)
            .map_err(|err| HarnessError::json(format!("parsing '{}'", path.display()), err))
    }

    /// Persist `<goldens>/manifest.json` deterministically.
    pub fn save(&mut self, goldens_dir: &Path) -> HarnessResult<()> {
        self.updated_at_utc = now_utc_rfc3339();
        fs::create_dir_all(goldens_dir).map_err(|err| HarnessError::io(goldens_dir, err))?;
        let path = goldens_dir.join("manifest.json");
        let body = serde_json::to_string_pretty(self)
            .map_err(|err| HarnessError::json("serializing golden manifest", err))?;
        fs::write(&path, format!("{body}\n")).map_err(|err| HarnessError::io(&path, err))?;
        Ok(())
    }
}

/// Outcome returned by `hpm-native-harness approve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveOutcome {
    /// Number of golden entries updated (or planned when `dry_run == true`).
    pub updated_count: usize,
    /// Whether files were modified (`false` when `--dry-run`).
    pub dry_run: bool,
    /// List of `<scenario>/<step>` keys approved.
    pub approved_keys: Vec<String>,
    /// Path to the updated `manifest.json`.
    pub manifest_path: String,
}

/// Approve actual captures from `report_path` into `goldens_dir` and refresh `manifest.json` SHA-256s.
pub fn approve_from_report(
    report_path: &Path,
    goldens_dir: &Path,
    scenario_filter: &[String],
    step_filter: &[String],
    dry_run: bool,
) -> HarnessResult<ApproveOutcome> {
    let raw = fs::read_to_string(report_path).map_err(|err| HarnessError::io(report_path, err))?;
    let report: HarnessReport = serde_json::from_str(&raw)
        .map_err(|err| HarnessError::json(format!("parsing '{}'", report_path.display()), err))?;
    let report_dir = report_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

    let mut manifest = GoldenManifest::load_or_empty(goldens_dir)?;
    let mut approved_keys = Vec::new();

    for scenario in &report.scenarios {
        if !scenario_filter.is_empty() && !scenario_filter.iter().any(|s| s == &scenario.id) {
            continue;
        }
        for step in &scenario.steps {
            if !step_filter.is_empty() && !step_filter.iter().any(|s| s == &step.id) {
                continue;
            }
            let src_png = report_dir.join(&step.artifacts.actual_png);
            let src_a11y = report_dir.join(&step.artifacts.actual_a11y_json);
            if !src_png.exists() {
                return Err(HarnessError::InvalidInput(format!(
                    "actual PNG missing for approval: '{}'",
                    src_png.display()
                )));
            }

            let rel_dir = format!("{}/{}", scenario.id, step.id);
            let png_rel = format!("{rel_dir}/baseline.png");
            let a11y_rel = format!("{rel_dir}/a11y.json");
            let dst_png = goldens_dir.join(&png_rel);
            let dst_a11y = goldens_dir.join(&a11y_rel);

            if !dry_run {
                if let Some(parent) = dst_png.parent() {
                    fs::create_dir_all(parent).map_err(|err| HarnessError::io(parent, err))?;
                }
                fs::copy(&src_png, &dst_png).map_err(|err| HarnessError::io(&dst_png, err))?;
                if src_a11y.exists() {
                    fs::copy(&src_a11y, &dst_a11y)
                        .map_err(|err| HarnessError::io(&dst_a11y, err))?;
                }
                let png_sha256 = file_sha256(&dst_png)?;
                let a11y_sha256 = if dst_a11y.exists() {
                    file_sha256(&dst_a11y)?
                } else {
                    String::new()
                };
                manifest.entries.insert(
                    rel_dir.clone(),
                    GoldenEntry {
                        png_path: png_rel,
                        png_sha256,
                        a11y_path: a11y_rel,
                        a11y_sha256,
                    },
                );
            }
            approved_keys.push(rel_dir);
        }
    }

    if !dry_run {
        manifest.save(goldens_dir)?;
    }

    Ok(ApproveOutcome {
        updated_count: approved_keys.len(),
        dry_run,
        approved_keys,
        manifest_path: goldens_dir.join("manifest.json").display().to_string(),
    })
}
