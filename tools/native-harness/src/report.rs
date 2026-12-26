//! Deterministic `report.json` (schema v1.0.0), golden baseline SHA-256 manifest, and `approve` logic.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::a11y::A11yDiffReport;
use crate::error::{HarnessError, HarnessResult};
use crate::motion::MotionReport;
use crate::scenario::ViewportSpec;
use crate::time::now_utc_rfc3339;
use crate::visual_diff::VisualDiffMetrics;

/// Stack buffer size used by single-pass copy+hash streaming (zero heap read buffer).
const COPY_HASH_BUF_LEN: usize = 16 * 1024;
/// Minimum task count before spawning scoped worker threads for golden approval.
const PARALLEL_APPROVE_THRESHOLD: usize = 8;
/// Upper bound on concurrent scoped worker threads during golden approval.
const MAX_APPROVE_WORKERS: usize = 8;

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

struct ApprovalTask {
    rel_dir: String,
    png_rel: String,
    a11y_rel: String,
    src_png: PathBuf,
    src_a11y: PathBuf,
    dst_png: PathBuf,
    dst_a11y: PathBuf,
}

/// Copy `src` to `dst` while computing its SHA-256 hex digest in a single read pass
/// using a stack-allocated buffer (zero heap read buffer).
fn copy_and_sha256(src: &Path, dst: &Path) -> HarnessResult<String> {
    let mut reader = File::open(src).map_err(|err| HarnessError::io(src, err))?;
    let mut writer = File::create(dst).map_err(|err| HarnessError::io(dst, err))?;
    let mut buf = [0_u8; COPY_HASH_BUF_LEN];
    let mut hasher = Sha256::new();

    loop {
        let bytes_read = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(HarnessError::io(src, err)),
        };
        let Some(chunk) = buf.get(..bytes_read) else {
            return Err(HarnessError::io(
                src,
                std::io::Error::other("read length exceeded stack buffer capacity"),
            ));
        };
        writer
            .write_all(chunk)
            .map_err(|err| HarnessError::io(dst, err))?;
        hasher.update(chunk);
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Compute the SHA-256 hex digest of an existing file using a stack-allocated buffer.
fn sha256_file_streaming(path: &Path) -> HarnessResult<String> {
    let mut reader = File::open(path).map_err(|err| HarnessError::io(path, err))?;
    let mut buf = [0_u8; COPY_HASH_BUF_LEN];
    let mut hasher = Sha256::new();

    loop {
        let bytes_read = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(HarnessError::io(path, err)),
        };
        let Some(chunk) = buf.get(..bytes_read) else {
            return Err(HarnessError::io(
                path,
                std::io::Error::other("read length exceeded stack buffer capacity"),
            ));
        };
        hasher.update(chunk);
    }

    Ok(hex::encode(hasher.finalize()))
}

fn execute_approval_task(task: &ApprovalTask) -> HarnessResult<GoldenEntry> {
    if let Some(parent) = task.dst_png.parent() {
        fs::create_dir_all(parent).map_err(|err| HarnessError::io(parent, err))?;
    }
    let png_sha256 = copy_and_sha256(&task.src_png, &task.dst_png)?;
    let a11y_sha256 = if task.src_a11y.exists() {
        copy_and_sha256(&task.src_a11y, &task.dst_a11y)?
    } else if task.dst_a11y.exists() {
        sha256_file_streaming(&task.dst_a11y)?
    } else {
        String::new()
    };
    Ok(GoldenEntry {
        png_path: task.png_rel.clone(),
        png_sha256,
        a11y_path: task.a11y_rel.clone(),
        a11y_sha256,
    })
}

fn has_duplicate_keys(tasks: &[ApprovalTask]) -> bool {
    let mut seen = HashSet::with_capacity(tasks.len());
    tasks.iter().any(|task| !seen.insert(task.rel_dir.as_str()))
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
    let mut tasks = Vec::new();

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

            tasks.push(ApprovalTask {
                rel_dir,
                png_rel,
                a11y_rel,
                src_png,
                src_a11y,
                dst_png,
                dst_a11y,
            });
        }
    }

    let mut approved_keys = Vec::with_capacity(tasks.len());
    if dry_run {
        for task in tasks {
            approved_keys.push(task.rel_dir);
        }
    } else {
        let worker_count =
            if tasks.len() >= PARALLEL_APPROVE_THRESHOLD && !has_duplicate_keys(&tasks) {
                std::thread::available_parallelism()
                    .map_or(1, usize::from)
                    .min(MAX_APPROVE_WORKERS)
                    .min(tasks.len())
            } else {
                1
            };

        if worker_count <= 1 {
            for task in tasks {
                let entry = execute_approval_task(&task)?;
                manifest.entries.insert(task.rel_dir.clone(), entry);
                approved_keys.push(task.rel_dir);
            }
        } else {
            fs::create_dir_all(goldens_dir).map_err(|err| HarnessError::io(goldens_dir, err))?;
            let next_idx = AtomicUsize::new(0);
            let task_slice = tasks.as_slice();
            let mut ordered: Vec<Option<HarnessResult<GoldenEntry>>> =
                std::iter::repeat_with(|| None).take(tasks.len()).collect();

            let batches = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(worker_count);
                let estimated_per_worker = tasks.len().div_ceil(worker_count);
                for _ in 0..worker_count {
                    let next_ref = &next_idx;
                    handles.push(scope.spawn(move || {
                        let mut local = Vec::with_capacity(estimated_per_worker);
                        loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            let Some(task) = task_slice.get(idx) else {
                                break;
                            };
                            local.push((idx, execute_approval_task(task)));
                        }
                        local
                    }));
                }

                let mut worker_results = Vec::with_capacity(handles.len());
                for handle in handles {
                    if let Ok(local) = handle.join() {
                        worker_results.push(local);
                    }
                }
                worker_results
            });

            for batch in batches {
                for (idx, res) in batch {
                    if let Some(slot) = ordered.get_mut(idx) {
                        *slot = Some(res);
                    }
                }
            }

            for (task, slot) in tasks.into_iter().zip(ordered) {
                let entry = match slot {
                    Some(res) => res?,
                    None => {
                        return Err(HarnessError::InvalidInput(format!(
                            "approval worker did not complete task '{}'",
                            task.rel_dir
                        )));
                    }
                };
                manifest.entries.insert(task.rel_dir.clone(), entry);
                approved_keys.push(task.rel_dir);
            }
        }

        manifest.save(goldens_dir)?;
    }

    Ok(ApproveOutcome {
        updated_count: approved_keys.len(),
        dry_run,
        approved_keys,
        manifest_path: goldens_dir.join("manifest.json").display().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use crate::a11y::A11yDiffReport;
    use crate::image_io::file_sha256;
    use crate::scenario::ViewportSpec;
    use crate::visual_diff::VisualDiffMetrics;

    use super::{
        COPY_HASH_BUF_LEN, GoldenManifest, HarnessReport, REPORT_SCHEMA_VERSION, ReportSummary,
        ScenarioReport, StepArtifacts, StepReport, approve_from_report, copy_and_sha256,
    };

    fn make_synthetic_report(run_dir: &Path, count: usize) -> std::path::PathBuf {
        let mut steps = Vec::with_capacity(count);
        for idx in 0..count {
            let rel_dir = format!("scen-00/step-{idx:02}");
            let step_dir = run_dir.join(&rel_dir);
            fs::create_dir_all(&step_dir).expect("create step dir");

            let png_rel = format!("{rel_dir}/actual.png");
            let a11y_rel = format!("{rel_dir}/a11y-actual.json");

            // Vary file sizes across empty, <16 KiB, and >16 KiB payloads
            let payload_len = match idx % 3 {
                0 => 0,
                1 => 2_048 + idx * 17,
                _ => COPY_HASH_BUF_LEN * 2 + 123 + idx,
            };
            let mut png_bytes = Vec::with_capacity(payload_len);
            for byte_idx in 0..payload_len {
                let val =
                    u8::try_from((byte_idx.wrapping_mul(31).wrapping_add(idx)) & 0xFF).unwrap_or(0);
                png_bytes.push(val);
            }
            fs::write(run_dir.join(&png_rel), &png_bytes).expect("write png");
            fs::write(
                run_dir.join(&a11y_rel),
                format!(r#"{{"step":{idx},"ok":true}}"#),
            )
            .expect("write a11y");

            steps.push(StepReport {
                id: format!("step-{idx:02}"),
                index: idx,
                action: "snapshot".to_owned(),
                status: "passed".to_owned(),
                visual_changed: false,
                a11y_regressed: false,
                motion_regressed: false,
                visual: VisualDiffMetrics {
                    baseline_exists: true,
                    width: 64,
                    height: 64,
                    diff_pixels: 0,
                    compared_pixels: 4096,
                    ignored_pixels: 0,
                    diff_ratio: 0.0,
                    ssim: 1.0,
                    max_yiq_delta: 0.0,
                    anti_aliased_skipped: 0,
                    change_clusters: Vec::new(),
                    passed: true,
                    max_diff_ratio_threshold: 0.001,
                    min_ssim_threshold: 0.995,
                },
                a11y: A11yDiffReport {
                    snapshot_id: format!("s{idx:04}"),
                    node_count: 1,
                    added_nodes: 0,
                    removed_nodes: 0,
                    changed_nodes: 0,
                    added_keys: Vec::new(),
                    removed_keys: Vec::new(),
                    node_changes: Vec::new(),
                    layout_shifts: Vec::new(),
                    jitter_shifts_tolerated: 0,
                    touch_target_violations: Vec::new(),
                    contrast_violations: Vec::new(),
                    duplicate_label_violations: Vec::new(),
                    passed: true,
                },
                motion: None,
                artifacts: StepArtifacts {
                    baseline_png: png_rel.clone(),
                    actual_png: png_rel,
                    diff_heatmap_png: String::new(),
                    side_by_side_png: String::new(),
                    baseline_a11y_json: None,
                    actual_a11y_json: a11y_rel,
                    actual_sha256: String::new(),
                    baseline_sha256: None,
                },
                failure_reasons: Vec::new(),
            });
        }

        let report = HarnessReport {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            harness_version: "0.1.0".to_owned(),
            platform: "linux-desktop".to_owned(),
            driver: "synthetic".to_owned(),
            git_sha: "unit-test".to_owned(),
            generated_at_utc: "2026-12-26T00:00:00Z".to_owned(),
            suite_name: "approve-unit".to_owned(),
            passed: true,
            visual_changes_detected: false,
            a11y_regressions_detected: false,
            motion_regressions_detected: false,
            summary: ReportSummary {
                scenarios_total: 1,
                scenarios_passed: 1,
                scenarios_failed: 0,
                steps_total: count,
                steps_passed: count,
                steps_failed: 0,
                visual_diffs_count: 0,
                a11y_issues_count: 0,
                motion_issues_count: 0,
                min_ssim: 1.0,
                max_diff_ratio: 0.0,
            },
            html_report_path: "trace.html".to_owned(),
            scenarios: vec![ScenarioReport {
                id: "scen-00".to_owned(),
                name: "Scenario 0".to_owned(),
                surface: "desk".to_owned(),
                theme: "dark".to_owned(),
                viewport: ViewportSpec::default(),
                passed: true,
                visual_changes_detected: false,
                a11y_regressions_detected: false,
                motion_regressions_detected: false,
                steps,
            }],
        };

        let report_path = run_dir.join("report.json");
        fs::write(
            &report_path,
            serde_json::to_string_pretty(&report).expect("serialize report"),
        )
        .expect("write report");
        report_path
    }

    #[test]
    fn copy_and_sha256_matches_file_sha256_across_sizes_and_missing_source() {
        let tmp = tempfile::TempDir::new().expect("tempdir");

        for (label, len) in [
            ("empty", 0_usize),
            ("small", 4_096),
            ("exact_buf", COPY_HASH_BUF_LEN),
            ("multi_buf", COPY_HASH_BUF_LEN * 3 + 777),
        ] {
            let src = tmp.path().join(format!("{label}.src"));
            let dst = tmp.path().join(format!("{label}.dst"));
            let data: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i.wrapping_mul(17).wrapping_add(3)) & 0xFF).unwrap_or(0))
                .collect();
            fs::write(&src, &data).expect("write src");

            let streamed = copy_and_sha256(&src, &dst).expect("copy_and_sha256");
            let expected = file_sha256(&src).expect("file_sha256 src");
            let copied_digest = file_sha256(&dst).expect("file_sha256 dst");
            assert_eq!(streamed, expected, "digest mismatch for {label}");
            assert_eq!(
                streamed, copied_digest,
                "copied file digest mismatch for {label}"
            );
            assert_eq!(fs::read(&dst).expect("read dst"), data);
        }

        let missing_src = tmp.path().join("does-not-exist.png");
        let untouched_dst = tmp.path().join("must-not-be-created.png");
        let err = copy_and_sha256(&missing_src, &untouched_dst);
        assert!(err.is_err());
        assert!(!untouched_dst.exists());
    }

    #[test]
    fn approve_from_report_parallel_batch_produces_deterministic_manifest_and_errors_on_missing() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let run_dir = tmp.path().join("run");
        let goldens_dir = tmp.path().join("goldens");
        let report_path = make_synthetic_report(&run_dir, 12);

        let outcome =
            approve_from_report(&report_path, &goldens_dir, &[], &[], false).expect("approve 12");
        assert_eq!(outcome.updated_count, 12);

        let expected_keys: Vec<String> = (0..12).map(|i| format!("scen-00/step-{i:02}")).collect();
        assert_eq!(outcome.approved_keys, expected_keys);

        let manifest = GoldenManifest::load_or_empty(&goldens_dir).expect("load manifest");
        assert_eq!(manifest.entries.len(), 12);
        for idx in 0..12 {
            let key = format!("scen-00/step-{idx:02}");
            let entry = manifest.entries.get(&key).expect("manifest entry");
            let src_png = run_dir.join(format!("{key}/actual.png"));
            let dst_png = goldens_dir.join(&entry.png_path);
            let src_a11y = run_dir.join(format!("{key}/a11y-actual.json"));
            let dst_a11y = goldens_dir.join(&entry.a11y_path);
            assert_eq!(
                entry.png_sha256,
                file_sha256(&src_png).expect("src png hash")
            );
            assert_eq!(
                entry.png_sha256,
                file_sha256(&dst_png).expect("dst png hash")
            );
            assert_eq!(
                entry.a11y_sha256,
                file_sha256(&src_a11y).expect("src a11y hash")
            );
            assert_eq!(
                entry.a11y_sha256,
                file_sha256(&dst_a11y).expect("dst a11y hash")
            );
        }

        // Removing one actual PNG must fail cleanly before writing manifest
        fs::remove_file(run_dir.join("scen-00/step-05/actual.png")).expect("remove actual png");
        let bad_goldens = tmp.path().join("goldens-missing");
        let err = approve_from_report(&report_path, &bad_goldens, &[], &[], false);
        assert!(err.is_err());
        assert!(!bad_goldens.join("manifest.json").exists());
    }
}
