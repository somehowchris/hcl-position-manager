//! Deterministic `report.json` (schema v1.0.0), golden baseline SHA-256 manifest, and `approve` logic.

use std::borrow::Cow;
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
        parse_golden_manifest_str(&raw, &path)
    }

    /// Persist `<goldens>/manifest.json` deterministically.
    pub fn save(&mut self, goldens_dir: &Path) -> HarnessResult<()> {
        self.updated_at_utc = now_utc_rfc3339();
        fs::create_dir_all(goldens_dir).map_err(|err| HarnessError::io(goldens_dir, err))?;
        let path = goldens_dir.join("manifest.json");
        let body = encode_golden_manifest_pretty_bytes(self);
        fs::write(&path, body).map_err(|err| HarnessError::io(&path, err))?;
        Ok(())
    }
}

fn parse_golden_manifest_str(raw: &str, path: &Path) -> HarnessResult<GoldenManifest> {
    if let Some(parsed) = report_fast_json::try_parse_golden_manifest_fast(raw) {
        return Ok(parsed);
    }
    serde_json::from_str(raw)
        .map_err(|err| HarnessError::json(format!("parsing '{}'", path.display()), err))
}

fn encode_golden_manifest_pretty_bytes(manifest: &GoldenManifest) -> Vec<u8> {
    report_fast_json::encode_golden_manifest_pretty(manifest)
}

struct ApprovalSourceStep<'a> {
    rel_dir: String,
    actual_png: Cow<'a, str>,
    actual_a11y_json: Cow<'a, str>,
}

enum FilterSet<'a> {
    All,
    Small(&'a [String]),
    Hashed(HashSet<&'a str>),
}

impl<'a> FilterSet<'a> {
    fn new(items: &'a [String]) -> Self {
        if items.is_empty() {
            Self::All
        } else if items.len() <= 8 {
            Self::Small(items)
        } else {
            let mut set = HashSet::with_capacity(items.len());
            for item in items {
                set.insert(item.as_str());
            }
            Self::Hashed(set)
        }
    }

    const fn is_all(&self) -> bool {
        matches!(self, Self::All)
    }

    fn matches(&self, candidate: &str) -> bool {
        match self {
            Self::All => true,
            Self::Small(items) => items.iter().any(|s| s == candidate),
            Self::Hashed(set) => set.contains(candidate),
        }
    }
}

fn extract_approval_sources_bytes<'a>(
    raw_bytes: &'a [u8],
    report_path: &Path,
    scenario_filter: &[String],
    step_filter: &[String],
) -> HarnessResult<Vec<ApprovalSourceStep<'a>>> {
    let scen_filter = FilterSet::new(scenario_filter);
    let step_filter_set = FilterSet::new(step_filter);
    if let Some(sources) = report_fast_json::try_extract_approval_sources_fast_bytes(
        raw_bytes,
        &scen_filter,
        &step_filter_set,
    ) {
        return Ok(sources);
    }
    let raw = std::str::from_utf8(raw_bytes).map_err(|_| {
        HarnessError::io(
            report_path,
            std::io::Error::new(ErrorKind::InvalidData, "stream did not contain valid UTF-8"),
        )
    })?;
    let report: HarnessReport = serde_json::from_str(raw)
        .map_err(|err| HarnessError::json(format!("parsing '{}'", report_path.display()), err))?;
    let mut out = Vec::new();
    for scenario in report.scenarios {
        if !scen_filter.matches(&scenario.id) {
            continue;
        }
        for step in scenario.steps {
            if !step_filter_set.matches(&step.id) {
                continue;
            }
            let mut rel_dir = String::with_capacity(
                scenario
                    .id
                    .len()
                    .saturating_add(1)
                    .saturating_add(step.id.len()),
            );
            rel_dir.push_str(&scenario.id);
            rel_dir.push('/');
            rel_dir.push_str(&step.id);
            out.push(ApprovalSourceStep {
                rel_dir,
                actual_png: Cow::Owned(step.artifacts.actual_png),
                actual_a11y_json: Cow::Owned(step.artifacts.actual_a11y_json),
            });
        }
    }
    Ok(out)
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
    let raw_bytes = fs::read(report_path).map_err(|err| HarnessError::io(report_path, err))?;
    let sources =
        extract_approval_sources_bytes(&raw_bytes, report_path, scenario_filter, step_filter)?;
    let report_dir = report_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

    let mut manifest = GoldenManifest::load_or_empty(goldens_dir)?;

    if dry_run {
        let mut approved_keys = Vec::with_capacity(sources.len());
        let mut src_png_buf = PathBuf::new();
        for src in sources {
            src_png_buf.clear();
            src_png_buf.push(&report_dir);
            src_png_buf.push(src.actual_png.as_ref());
            if !src_png_buf.exists() {
                return Err(HarnessError::InvalidInput(format!(
                    "actual PNG missing for approval: '{}'",
                    src_png_buf.display()
                )));
            }
            approved_keys.push(src.rel_dir);
        }
        return Ok(ApproveOutcome {
            updated_count: approved_keys.len(),
            dry_run: true,
            approved_keys,
            manifest_path: goldens_dir.join("manifest.json").display().to_string(),
        });
    }

    let mut tasks = Vec::with_capacity(sources.len());

    for src in sources {
        let src_png = report_dir.join(src.actual_png.as_ref());
        let src_a11y = report_dir.join(src.actual_a11y_json.as_ref());
        if !src_png.exists() {
            return Err(HarnessError::InvalidInput(format!(
                "actual PNG missing for approval: '{}'",
                src_png.display()
            )));
        }

        let rel_dir = src.rel_dir;
        let mut png_rel = String::with_capacity(rel_dir.len().saturating_add(13));
        png_rel.push_str(&rel_dir);
        png_rel.push_str("/baseline.png");
        let mut a11y_rel = String::with_capacity(rel_dir.len().saturating_add(10));
        a11y_rel.push_str(&rel_dir);
        a11y_rel.push_str("/a11y.json");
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

    let mut approved_keys = Vec::with_capacity(tasks.len());
    {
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

/// Zero-DOM SWAR JSON codecs for `GoldenManifest` load/save and `approve_from_report`.
/// Any JSON escape, non-canonical key order, duplicate/unknown key, scientific-notation float,
/// or schema violation returns `None` so callers fall back seamlessly to `serde_json` with
/// identical validation errors and output.
mod report_fast_json {
    use std::borrow::Cow;
    use std::collections::BTreeMap;

    use super::{ApprovalSourceStep, FilterSet, GoldenEntry, GoldenManifest};

    const HI: u64 = 0x8080_8080_8080_8080;

    /// Returns a byte-aligned MSB mask for any byte in `w` that requires JSON escaping (`< 0x20`,
    /// `'"'`, `'\\'`). Valid UTF-8 bytes (`>= 0x80`) have MSB set so `!w & HI` is 0 and no borrow
    /// occurs across lanes, allowing raw UTF-8 strings (e.g. em-dashes) to stay on the SWAR path.
    #[inline]
    const fn swar_unescaped_str_mask(w: u64) -> u64 {
        let ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & !w & HI;
        let q = w ^ 0x2222_2222_2222_2222;
        let quote = q.wrapping_sub(0x0101_0101_0101_0101) & !q & HI;
        let s = w ^ 0x5c5c_5c5c_5c5c_5c5c;
        let slash = s.wrapping_sub(0x0101_0101_0101_0101) & !s & HI;
        ctrl | quote | slash
    }

    #[inline]
    fn is_plain_json_str(bytes: &[u8]) -> bool {
        let (chunks, rem) = bytes.as_chunks::<8>();
        chunks
            .iter()
            .all(|&c| swar_unescaped_str_mask(u64::from_ne_bytes(c)) == 0)
            && rem.iter().all(|&b| b >= 0x20 && b != b'"' && b != b'\\')
    }

    #[cold]
    #[inline(never)]
    fn push_json_str_escaped(out: &mut Vec<u8>, s: &str) {
        // Writing a `&str` to `Vec<u8>` via `serde_json::to_writer` is infallible.
        let _ = serde_json::to_writer(out, s);
    }

    #[inline]
    fn push_json_str(out: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        if is_plain_json_str(bytes) {
            out.push(b'"');
            out.extend_from_slice(bytes);
            out.push(b'"');
        } else {
            push_json_str_escaped(out, s);
        }
    }

    pub(super) fn encode_golden_manifest_pretty(manifest: &GoldenManifest) -> Vec<u8> {
        let mut cap = 96usize
            .saturating_add(manifest.schema_version.len())
            .saturating_add(manifest.updated_at_utc.len());
        for (k, e) in &manifest.entries {
            cap = cap
                .saturating_add(128)
                .saturating_add(k.len())
                .saturating_add(e.png_path.len())
                .saturating_add(e.png_sha256.len())
                .saturating_add(e.a11y_path.len())
                .saturating_add(e.a11y_sha256.len());
        }
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(b"{\n  \"schema_version\": ");
        push_json_str(&mut out, &manifest.schema_version);
        out.extend_from_slice(b",\n  \"updated_at_utc\": ");
        push_json_str(&mut out, &manifest.updated_at_utc);
        if manifest.entries.is_empty() {
            out.extend_from_slice(b",\n  \"entries\": {}\n}\n");
            return out;
        }
        out.extend_from_slice(b",\n  \"entries\": {\n");
        for (idx, (k, e)) in manifest.entries.iter().enumerate() {
            if idx > 0 {
                out.extend_from_slice(b",\n");
            }
            out.extend_from_slice(b"    ");
            push_json_str(&mut out, k);
            out.extend_from_slice(b": {\n      \"png_path\": ");
            push_json_str(&mut out, &e.png_path);
            out.extend_from_slice(b",\n      \"png_sha256\": ");
            push_json_str(&mut out, &e.png_sha256);
            out.extend_from_slice(b",\n      \"a11y_path\": ");
            push_json_str(&mut out, &e.a11y_path);
            out.extend_from_slice(b",\n      \"a11y_sha256\": ");
            push_json_str(&mut out, &e.a11y_sha256);
            out.extend_from_slice(b"\n    }");
        }
        out.extend_from_slice(b"\n  }\n}\n");
        out
    }

    macro_rules! p {
        (nf $c:expr, $ind:literal, $k:literal) => {
            if !$c.eat(concat!(",\n", $ind, "\"", $k, "\": ").as_bytes()) {
                $c.nf(concat!("\"", $k, "\": ").as_bytes())?;
            }
        };
        (chk $c:expr, $ind:literal, $($k:literal => $m:ident),+ $(,)?) => {{
            $(
                p!(nf $c, $ind, $k);
                $c.$m()?;
            )+
        }};
    }

    enum StepSlice<'a> {
        Skipped,
        Kept {
            step_id: &'a str,
            actual_png: &'a str,
            actual_a11y: &'a str,
        },
    }

    struct Cursor<'a> {
        text: Option<&'a str>,
        bytes: &'a [u8],
    }

    impl<'a> Cursor<'a> {
        const fn from_str(text: &'a str) -> Self {
            Self {
                text: Some(text),
                bytes: text.as_bytes(),
            }
        }

        const fn from_bytes(bytes: &'a [u8]) -> Self {
            Self { text: None, bytes }
        }

        #[inline]
        fn eat(&mut self, lit: &[u8]) -> bool {
            self.bytes.strip_prefix(lit).is_some_and(|rest| {
                self.bytes = rest;
                true
            })
        }

        #[inline]
        const fn skip_ws(&mut self) {
            if let Some((&b'\n', rest)) = self.bytes.split_first() {
                self.bytes = rest;
            }
            while let Some((chunk, rest)) = self.bytes.split_first_chunk::<8>() {
                if u64::from_ne_bytes(*chunk) != 0x2020_2020_2020_2020 {
                    break;
                }
                self.bytes = rest;
            }
            if let Some((chunk, rest)) = self.bytes.split_first_chunk::<4>()
                && u32::from_ne_bytes(*chunk) == 0x2020_2020
            {
                self.bytes = rest;
            }
            if let Some((chunk, rest)) = self.bytes.split_first_chunk::<2>()
                && u16::from_ne_bytes(*chunk) == 0x2020
            {
                self.bytes = rest;
            }
            while let Some((&b, rest)) = self.bytes.split_first() {
                if !matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    break;
                }
                self.bytes = rest;
            }
        }

        #[inline]
        fn eat_comma(&mut self) -> bool {
            if !self.eat(b",") {
                self.skip_ws();
                if !self.eat(b",") {
                    return false;
                }
            }
            self.skip_ws();
            true
        }

        #[inline]
        fn field(&mut self, key_colon_space: &[u8]) -> Option<()> {
            if self.eat(key_colon_space) {
                return Some(());
            }
            let key_only = key_colon_space.strip_suffix(b": ")?;
            self.eat(key_only).then_some(())?;
            self.skip_ws();
            self.eat(b":").then_some(())?;
            self.skip_ws();
            Some(())
        }

        #[inline]
        fn nf(&mut self, key_colon_space: &[u8]) -> Option<()> {
            self.eat_comma().then_some(())?;
            self.field(key_colon_space)
        }

        #[inline]
        fn open_obj(&mut self) -> Option<()> {
            self.eat(b"{").then_some(())?;
            self.skip_ws();
            Some(())
        }

        #[inline]
        fn open_field(&mut self, pretty: &[u8], key: &[u8]) -> Option<()> {
            if self.eat(pretty) {
                return Some(());
            }
            self.open_obj()?;
            self.field(key)
        }

        #[inline]
        fn close_obj(&mut self) -> Option<()> {
            self.skip_ws();
            self.eat(b"}").then_some(())
        }

        #[inline]
        fn close_obj_fast(&mut self, pretty: &[u8]) -> Option<()> {
            if self.eat(pretty) {
                return Some(());
            }
            self.close_obj()
        }

        /// Scans a JSON string literal with zero escapes, returning `(content_bytes, has_non_ascii)`.
        #[inline]
        fn advance_unescaped_str_bytes(&mut self) -> Option<(&'a [u8], bool)> {
            self.eat(b"\"").then_some(())?;
            let mut off = 0usize;
            let mut hi_acc = 0u64;
            let end = 'find: {
                for &c in self.bytes.as_chunks::<8>().0 {
                    let w = u64::from_le_bytes(c);
                    let mask = swar_unescaped_str_mask(w);
                    if mask != 0 {
                        let lane = usize::try_from(mask.trailing_zeros() >> 3).ok()?;
                        let pos = off.checked_add(lane)?;
                        (*self.bytes.get(pos)? == b'"').then_some(())?;
                        if lane > 0 {
                            let prefix_mask = (1u64 << (lane << 3)).saturating_sub(1);
                            hi_acc |= w & prefix_mask;
                        }
                        break 'find pos;
                    }
                    hi_acc |= w;
                    off = off.checked_add(8)?;
                }
                for &b in self.bytes.get(off..)? {
                    if b == b'"' {
                        break 'find off;
                    }
                    if b < 0x20 || b == b'\\' {
                        return None;
                    }
                    hi_acc |= u64::from(b);
                    off = off.checked_add(1)?;
                }
                return None;
            };
            let slice = self.bytes.get(..end)?;
            self.bytes = self.bytes.get(end.checked_add(1)?..)?;
            Some((slice, (hi_acc & HI) != 0))
        }

        #[inline]
        fn read_unescaped_str(&mut self) -> Option<&'a str> {
            if let Some(text) = self.text {
                let start = text.len().saturating_sub(self.bytes.len()).checked_add(1)?;
                let (slice, _) = self.advance_unescaped_str_bytes()?;
                return text.get(start..start.checked_add(slice.len())?);
            }
            let (slice, _) = self.advance_unescaped_str_bytes()?;
            std::str::from_utf8(slice).ok()
        }

        #[inline]
        fn skip_str(&mut self) -> Option<()> {
            let (slice, has_non_ascii) = self.advance_unescaped_str_bytes()?;
            if has_non_ascii && self.text.is_none() {
                std::str::from_utf8(slice).ok()?;
            }
            Some(())
        }

        #[inline]
        fn skip_opt_str(&mut self) -> Option<()> {
            if self.eat(b"null") {
                Some(())
            } else {
                self.skip_str()
            }
        }

        #[inline]
        fn skip_bool(&mut self) -> Option<()> {
            (self.eat(b"true") || self.eat(b"false")).then_some(())
        }

        #[inline]
        fn read_u64_max(&mut self, max_val: u64) -> Option<u64> {
            let first = *self.bytes.first()?;
            first.is_ascii_digit().then_some(())?;
            let (mut val, mut idx) = (u64::from(first.saturating_sub(b'0')), 1usize);
            if first == b'0' {
                let bad = self
                    .bytes
                    .get(1)
                    .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'));
                (!bad).then_some(())?;
            } else {
                while let Some(&b) = self.bytes.get(idx) {
                    if !b.is_ascii_digit() {
                        (!matches!(b, b'.' | b'e' | b'E')).then_some(())?;
                        break;
                    }
                    val = val
                        .checked_mul(10)?
                        .checked_add(u64::from(b.saturating_sub(b'0')))?;
                    idx = idx.checked_add(1)?;
                }
            }
            (val <= max_val).then_some(())?;
            self.bytes = self.bytes.get(idx..)?;
            Some(val)
        }

        #[inline]
        fn read_usize(&mut self) -> Option<usize> {
            usize::try_from(self.read_u64_max(u64::try_from(usize::MAX).unwrap_or(u64::MAX))?).ok()
        }

        #[inline]
        fn skip_usize(&mut self) -> Option<()> {
            let first = *self.bytes.first()?;
            first.is_ascii_digit().then_some(())?;
            if first == b'0' {
                let bad = self
                    .bytes
                    .get(1)
                    .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'));
                (!bad).then_some(())?;
                self.bytes = self.bytes.get(1..)?;
                return Some(());
            }
            let mut idx = 1usize;
            while let Some(&b) = self.bytes.get(idx) {
                if !b.is_ascii_digit() {
                    if matches!(b, b'.' | b'e' | b'E') {
                        return None;
                    }
                    break;
                }
                idx = idx.saturating_add(1);
                if idx > 9 {
                    return self
                        .read_u64_max(u64::try_from(usize::MAX).unwrap_or(u64::MAX))
                        .map(|_| ());
                }
            }
            self.bytes = self.bytes.get(idx..)?;
            Some(())
        }

        #[inline]
        fn skip_u32(&mut self) -> Option<()> {
            let first = *self.bytes.first()?;
            first.is_ascii_digit().then_some(())?;
            if first == b'0' {
                let bad = self
                    .bytes
                    .get(1)
                    .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'));
                (!bad).then_some(())?;
                self.bytes = self.bytes.get(1..)?;
                return Some(());
            }
            let mut idx = 1usize;
            while let Some(&b) = self.bytes.get(idx) {
                if !b.is_ascii_digit() {
                    if matches!(b, b'.' | b'e' | b'E') {
                        return None;
                    }
                    break;
                }
                idx = idx.saturating_add(1);
                if idx > 9 {
                    return self.read_u64_max(u64::from(u32::MAX)).map(|_| ());
                }
            }
            self.bytes = self.bytes.get(idx..)?;
            Some(())
        }

        #[inline]
        fn skip_f64(&mut self) -> Option<()> {
            let _ = self.eat(b"-");
            let first = *self.bytes.first()?;
            first.is_ascii_digit().then_some(())?;
            let mut idx = 1usize;
            if first == b'0' {
                if self.bytes.get(1).is_some_and(u8::is_ascii_digit) {
                    return None;
                }
            } else {
                while self.bytes.get(idx).is_some_and(u8::is_ascii_digit) {
                    idx = idx.checked_add(1)?;
                }
            }
            if self.bytes.get(idx) == Some(&b'.') {
                idx = idx.checked_add(1)?;
                let frac_start = idx;
                while let Some(chunk) = self.bytes.get(idx..idx.saturating_add(8)) {
                    let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
                        break;
                    };
                    let w = u64::from_ne_bytes(arr);
                    let not_digit = (w
                        | w.wrapping_sub(0x3030_3030_3030_3030)
                        | w.wrapping_add(0x4646_4646_4646_4646))
                        & HI;
                    if not_digit != 0 {
                        break;
                    }
                    idx = idx.checked_add(8)?;
                }
                while self.bytes.get(idx).is_some_and(u8::is_ascii_digit) {
                    idx = idx.checked_add(1)?;
                }
                (idx > frac_start).then_some(())?;
            }
            let next_exp = self
                .bytes
                .get(idx)
                .is_some_and(|&b| matches!(b, b'e' | b'E'));
            (!next_exp && idx <= 30).then_some(())?;
            self.bytes = self.bytes.get(idx..)?;
            Some(())
        }

        #[inline]
        fn skip_arr(&mut self, mut elem: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
            if self.eat(b"[]") {
                return Some(());
            }
            self.eat(b"[").then_some(())?;
            self.skip_ws();
            if self.eat(b"]") {
                return Some(());
            }
            loop {
                elem(self)?;
                if !self.eat_comma() {
                    return self.eat(b"]").then_some(());
                }
            }
        }

        #[inline]
        fn skip_str_arr(&mut self) -> Option<()> {
            self.skip_arr(Self::skip_str)
        }

        fn validate_a11y_rect(&mut self) -> Option<()> {
            self.open_field(b"{\n                  \"x\": ", b"\"x\": ")?;
            self.skip_f64()?;
            p!(chk self, "                  ",
                "y" => skip_f64, "width" => skip_f64, "height" => skip_f64,
            );
            self.close_obj_fast(b"\n                }")
        }

        fn skip_change_clusters(&mut self) -> Option<()> {
            self.skip_arr(|c| {
                c.open_field(b"{\n                \"x\": ", b"\"x\": ")?;
                c.skip_u32()?;
                p!(chk c, "                ",
                    "y" => skip_u32, "width" => skip_u32, "height" => skip_u32,
                    "pixel_count" => skip_u32, "max_yiq_delta" => skip_f64,
                );
                c.close_obj_fast(b"\n              }")
            })
        }

        fn skip_node_changes(&mut self) -> Option<()> {
            self.skip_arr(|c| {
                c.open_field(b"{\n                \"stable_key\": ", b"\"stable_key\": ")?;
                c.skip_str()?;
                p!(chk c, "                ",
                    "field" => skip_str, "before" => skip_str, "after" => skip_str,
                );
                c.close_obj_fast(b"\n              }")
            })
        }

        fn skip_layout_shifts(&mut self) -> Option<()> {
            self.skip_arr(|c| {
                c.open_field(b"{\n                \"stable_key\": ", b"\"stable_key\": ")?;
                c.skip_str()?;
                p!(chk c, "                ",
                    "label" => skip_str,
                    "before" => validate_a11y_rect,
                    "after" => validate_a11y_rect,
                    "max_delta_px" => skip_f64,
                );
                c.close_obj_fast(b"\n              }")
            })
        }

        fn skip_touch_target_violations(&mut self) -> Option<()> {
            self.skip_arr(|c| {
                c.open_field(b"{\n                \"stable_key\": ", b"\"stable_key\": ")?;
                c.skip_str()?;
                p!(chk c, "                ",
                    "role" => skip_str, "label" => skip_str,
                    "width" => skip_f64, "height" => skip_f64, "required_min_px" => skip_f64,
                );
                c.close_obj_fast(b"\n              }")
            })
        }

        fn skip_contrast_violations(&mut self) -> Option<()> {
            self.skip_arr(|c| {
                c.open_field(b"{\n                \"stable_key\": ", b"\"stable_key\": ")?;
                c.skip_str()?;
                p!(chk c, "                ",
                    "label" => skip_str, "foreground_hex" => skip_str,
                    "background_hex" => skip_str, "contrast_ratio" => skip_f64,
                    "required_ratio" => skip_f64,
                );
                c.close_obj_fast(b"\n              }")
            })
        }

        fn skip_duplicate_label_violations(&mut self) -> Option<()> {
            self.skip_arr(|c| {
                c.open_field(b"{\n                \"role\": ", b"\"role\": ")?;
                c.skip_str()?;
                p!(chk c, "                ", "label" => skip_str, "occurrences" => skip_usize);
                c.close_obj_fast(b"\n              }")
            })
        }

        fn skip_motion_frames(&mut self) -> Option<()> {
            self.skip_arr(|c| {
                c.open_field(
                    b"{\n                \"frame_index\": ",
                    b"\"frame_index\": ",
                )?;
                c.skip_u32()?;
                p!(chk c, "                ",
                    "timestamp_ms" => skip_f64, "frame_duration_ms" => skip_f64,
                    "progress" => skip_f64, "inter_frame_diff_ratio" => skip_f64,
                );
                c.close_obj_fast(b"\n              }")
            })
        }

        fn validate_opt_motion(&mut self) -> Option<()> {
            if self.eat(b"null") {
                return Some(());
            }
            self.open_field(b"{\n            \"frame_count\": ", b"\"frame_count\": ")?;
            self.skip_usize()?;
            p!(chk self, "            ",
                "settle_latency_ms" => skip_f64,
                "max_frame_time_ms" => skip_f64,
                "p95_frame_time_ms" => skip_f64,
                "dropped_frames" => skip_u32,
                "start_progress" => skip_f64,
                "end_progress" => skip_f64,
                "monotonic_progress" => skip_bool,
                "peak_inter_frame_diff_ratio" => skip_f64,
                "frames" => skip_motion_frames,
                "violations" => skip_str_arr,
                "passed" => skip_bool,
            );
            self.close_obj_fast(b"\n          }")
        }

        fn validate_summary(&mut self) -> Option<usize> {
            self.open_field(b"{\n    \"scenarios_total\": ", b"\"scenarios_total\": ")?;
            self.skip_usize()?;
            p!(chk self, "    ",
                "scenarios_passed" => skip_usize, "scenarios_failed" => skip_usize,
            );
            p!(nf self, "    ", "steps_total");
            let steps_total = self.read_usize()?;
            p!(chk self, "    ",
                "steps_passed" => skip_usize, "steps_failed" => skip_usize,
                "visual_diffs_count" => skip_usize, "a11y_issues_count" => skip_usize,
                "motion_issues_count" => skip_usize, "min_ssim" => skip_f64,
                "max_diff_ratio" => skip_f64,
            );
            self.close_obj_fast(b"\n  }")?;
            Some(steps_total)
        }

        fn validate_viewport(&mut self) -> Option<()> {
            self.open_field(b"{\n        \"width\": ", b"\"width\": ")?;
            self.skip_u32()?;
            p!(chk self, "        ", "height" => skip_u32);
            if self.eat(b",\n        \"scale_factor\": ") {
                self.skip_f64()?;
            } else if self.eat_comma() {
                self.field(b"\"scale_factor\": ")?;
                self.skip_f64()?;
            }
            self.close_obj_fast(b"\n      }")
        }

        fn validate_visual(&mut self) -> Option<()> {
            self.open_field(
                b"{\n            \"baseline_exists\": ",
                b"\"baseline_exists\": ",
            )?;
            self.skip_bool()?;
            p!(chk self, "            ",
                "width" => skip_u32, "height" => skip_u32, "diff_pixels" => skip_u32,
                "compared_pixels" => skip_u32, "ignored_pixels" => skip_u32,
                "diff_ratio" => skip_f64, "ssim" => skip_f64, "max_yiq_delta" => skip_f64,
                "anti_aliased_skipped" => skip_u32, "change_clusters" => skip_change_clusters,
                "passed" => skip_bool, "max_diff_ratio_threshold" => skip_f64,
                "min_ssim_threshold" => skip_f64,
            );
            self.close_obj_fast(b"\n          }")
        }

        fn validate_a11y(&mut self) -> Option<()> {
            self.open_field(b"{\n            \"snapshot_id\": ", b"\"snapshot_id\": ")?;
            self.skip_str()?;
            p!(chk self, "            ",
                "node_count" => skip_usize, "added_nodes" => skip_usize,
                "removed_nodes" => skip_usize, "changed_nodes" => skip_usize,
                "added_keys" => skip_str_arr, "removed_keys" => skip_str_arr,
                "node_changes" => skip_node_changes, "layout_shifts" => skip_layout_shifts,
                "jitter_shifts_tolerated" => skip_usize,
                "touch_target_violations" => skip_touch_target_violations,
                "contrast_violations" => skip_contrast_violations,
                "duplicate_label_violations" => skip_duplicate_label_violations,
                "passed" => skip_bool,
            );
            self.close_obj_fast(b"\n          }")
        }

        fn read_step(&mut self, keep_scen: bool) -> Option<StepSlice<'a>> {
            self.open_field(b"{\n          \"id\": ", b"\"id\": ")?;
            let step_id = if keep_scen {
                Some(self.read_unescaped_str()?)
            } else {
                self.skip_str()?;
                None
            };
            p!(chk self, "          ",
                "index" => skip_usize, "action" => skip_str, "status" => skip_str,
                "visual_changed" => skip_bool, "a11y_regressed" => skip_bool,
                "motion_regressed" => skip_bool, "visual" => validate_visual,
                "a11y" => validate_a11y, "motion" => validate_opt_motion,
            );
            p!(nf self, "          ", "artifacts");
            self.open_field(b"{\n            \"baseline_png\": ", b"\"baseline_png\": ")?;
            self.skip_str()?;
            p!(nf self, "            ", "actual_png");
            let actual_png = if keep_scen {
                Some(self.read_unescaped_str()?)
            } else {
                self.skip_str()?;
                None
            };
            p!(chk self, "            ",
                "diff_heatmap_png" => skip_str, "side_by_side_png" => skip_str,
                "baseline_a11y_json" => skip_opt_str,
            );
            p!(nf self, "            ", "actual_a11y_json");
            let actual_a11y = if keep_scen {
                Some(self.read_unescaped_str()?)
            } else {
                self.skip_str()?;
                None
            };
            p!(chk self, "            ",
                "actual_sha256" => skip_str, "baseline_sha256" => skip_opt_str,
            );
            self.close_obj_fast(b"\n          }")?;
            p!(chk self, "          ", "failure_reasons" => skip_str_arr);
            self.close_obj_fast(b"\n        }")?;
            match (step_id, actual_png, actual_a11y) {
                (Some(step_id), Some(actual_png), Some(actual_a11y)) => Some(StepSlice::Kept {
                    step_id,
                    actual_png,
                    actual_a11y,
                }),
                _ => Some(StepSlice::Skipped),
            }
        }
    }

    pub(super) fn try_parse_golden_manifest_fast(raw: &str) -> Option<GoldenManifest> {
        let mut c = Cursor::from_str(raw);
        c.skip_ws();
        c.open_field(b"{\n  \"schema_version\": ", b"\"schema_version\": ")?;
        let schema_version = c.read_unescaped_str()?.to_owned();
        p!(nf c, "  ", "updated_at_utc");
        let updated_at_utc = c.read_unescaped_str()?.to_owned();
        p!(nf c, "  ", "entries");
        c.open_obj()?;
        let mut entries = BTreeMap::new();
        if !c.eat(b"}") {
            loop {
                let k = c.read_unescaped_str()?;
                if !c.eat(b": ") {
                    c.skip_ws();
                    c.eat(b":").then_some(())?;
                    c.skip_ws();
                }
                c.open_field(b"{\n      \"png_path\": ", b"\"png_path\": ")?;
                let png_path = c.read_unescaped_str()?.to_owned();
                p!(nf c, "      ", "png_sha256");
                let png_sha256 = c.read_unescaped_str()?.to_owned();
                p!(nf c, "      ", "a11y_path");
                let a11y_path = c.read_unescaped_str()?.to_owned();
                p!(nf c, "      ", "a11y_sha256");
                let a11y_sha256 = c.read_unescaped_str()?.to_owned();
                c.close_obj_fast(b"\n    }")?;
                entries
                    .insert(
                        k.to_owned(),
                        GoldenEntry {
                            png_path,
                            png_sha256,
                            a11y_path,
                            a11y_sha256,
                        },
                    )
                    .is_none()
                    .then_some(())?;
                if !c.eat_comma() {
                    c.eat(b"}").then_some(())?;
                    break;
                }
            }
        }
        c.close_obj()?;
        c.skip_ws();
        c.bytes.is_empty().then_some(GoldenManifest {
            schema_version,
            updated_at_utc,
            entries,
        })
    }

    pub(super) fn try_extract_approval_sources_fast_bytes<'a>(
        raw_bytes: &'a [u8],
        scenario_filter: &FilterSet<'_>,
        step_filter: &FilterSet<'_>,
    ) -> Option<Vec<ApprovalSourceStep<'a>>> {
        let mut c = Cursor::from_bytes(raw_bytes);
        c.skip_ws();
        c.open_field(b"{\n  \"schema_version\": ", b"\"schema_version\": ")?;
        c.skip_str()?;
        p!(chk c, "  ",
            "harness_version" => skip_str, "platform" => skip_str, "driver" => skip_str,
            "git_sha" => skip_str, "generated_at_utc" => skip_str, "suite_name" => skip_str,
            "passed" => skip_bool, "visual_changes_detected" => skip_bool,
            "a11y_regressions_detected" => skip_bool, "motion_regressions_detected" => skip_bool,
        );
        p!(nf c, "  ", "summary");
        let steps_total = c.validate_summary()?;
        p!(chk c, "  ", "html_report_path" => skip_str);
        p!(nf c, "  ", "scenarios");
        let initial_cap = if scenario_filter.is_all() && step_filter.is_all() {
            steps_total.min(65_536)
        } else {
            0
        };
        let mut out = Vec::with_capacity(initial_cap);
        c.skip_arr(|c| {
            c.open_field(b"{\n      \"id\": ", b"\"id\": ")?;
            let scen_id = c.read_unescaped_str()?;
            let keep_scen = scenario_filter.matches(scen_id);
            p!(chk c, "      ",
                "name" => skip_str, "surface" => skip_str, "theme" => skip_str,
                "viewport" => validate_viewport, "passed" => skip_bool,
                "visual_changes_detected" => skip_bool,
                "a11y_regressions_detected" => skip_bool,
                "motion_regressions_detected" => skip_bool,
            );
            p!(nf c, "      ", "steps");
            c.skip_arr(|c| {
                if let StepSlice::Kept {
                    step_id,
                    actual_png: png,
                    actual_a11y: a11y,
                } = c.read_step(keep_scen)?
                    && step_filter.matches(step_id)
                {
                    let mut rel_dir = String::with_capacity(
                        scen_id
                            .len()
                            .saturating_add(1)
                            .saturating_add(step_id.len()),
                    );
                    rel_dir.push_str(scen_id);
                    rel_dir.push('/');
                    rel_dir.push_str(step_id);
                    out.push(ApprovalSourceStep {
                        rel_dir,
                        actual_png: Cow::Borrowed(png),
                        actual_a11y_json: Cow::Borrowed(a11y),
                    });
                }
                Some(())
            })?;
            c.close_obj_fast(b"\n    }")
        })?;
        c.close_obj()?;
        c.skip_ws();
        c.bytes.is_empty().then_some(out)
    }
}
#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use crate::a11y::A11yDiffReport;
    use crate::error::HarnessResult;
    use crate::image_io::file_sha256;
    use crate::scenario::ViewportSpec;
    use crate::visual_diff::VisualDiffMetrics;

    use super::{
        ApprovalSourceStep, COPY_HASH_BUF_LEN, FilterSet, GoldenManifest, HarnessReport,
        REPORT_SCHEMA_VERSION, ReportSummary, ScenarioReport, StepArtifacts, StepReport,
        approve_from_report, copy_and_sha256,
    };

    fn extract_approval_sources<'a>(
        raw: &'a str,
        report_path: &Path,
        scenario_filter: &[String],
        step_filter: &[String],
    ) -> HarnessResult<Vec<ApprovalSourceStep<'a>>> {
        super::extract_approval_sources_bytes(
            raw.as_bytes(),
            report_path,
            scenario_filter,
            step_filter,
        )
    }

    fn try_extract_approval_sources_fast<'a>(
        raw: &'a str,
        scenario_filter: &FilterSet<'_>,
        step_filter: &FilterSet<'_>,
    ) -> Option<Vec<ApprovalSourceStep<'a>>> {
        super::report_fast_json::try_extract_approval_sources_fast_bytes(
            raw.as_bytes(),
            scenario_filter,
            step_filter,
        )
    }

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

    #[test]
    fn golden_manifest_fast_encode_and_parse_match_serde_json_across_edge_cases() {
        use std::collections::BTreeMap;

        let path = Path::new("manifest.json");

        // 1. Empty manifest parity
        let empty = GoldenManifest {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            updated_at_utc: "2026-12-29T17:00:00Z".to_owned(),
            entries: BTreeMap::new(),
        };
        let expected_empty = format!(
            "{}\n",
            serde_json::to_string_pretty(&empty).expect("serde pretty empty")
        );
        let fast_empty = super::encode_golden_manifest_pretty_bytes(&empty);
        assert_eq!(fast_empty, expected_empty.as_bytes());
        let parsed_empty = super::report_fast_json::try_parse_golden_manifest_fast(&expected_empty)
            .expect("fast parse empty");
        assert_eq!(parsed_empty.schema_version, empty.schema_version);
        assert_eq!(parsed_empty.updated_at_utc, empty.updated_at_utc);
        assert!(parsed_empty.entries.is_empty());

        // 2. Multi-entry plain ASCII + compact JSON parity
        let mut entries = BTreeMap::new();
        for i in 0..8usize {
            let key = format!("scen-{i:02}/step-00");
            entries.insert(
                key.clone(),
                super::GoldenEntry {
                    png_path: format!("{key}/baseline.png"),
                    png_sha256: format!("{i:064x}"),
                    a11y_path: format!("{key}/a11y.json"),
                    a11y_sha256: format!("{:064x}", i.saturating_add(42)),
                },
            );
        }
        let multi = GoldenManifest {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            updated_at_utc: "2026-12-29T17:00:00Z".to_owned(),
            entries,
        };
        let expected_multi = format!(
            "{}\n",
            serde_json::to_string_pretty(&multi).expect("serde pretty multi")
        );
        assert_eq!(
            super::encode_golden_manifest_pretty_bytes(&multi),
            expected_multi.as_bytes()
        );
        let fast_multi = super::report_fast_json::try_parse_golden_manifest_fast(&expected_multi)
            .expect("fast parse multi");
        assert_eq!(fast_multi.entries.len(), 8);
        let compact_multi = serde_json::to_string(&multi).expect("serde compact multi");
        let fast_compact = super::report_fast_json::try_parse_golden_manifest_fast(&compact_multi)
            .expect("fast parse compact");
        assert_eq!(fast_compact.entries.len(), 8);

        // 3. All ASCII bytes 0..=127 plus multibyte UTF-8 encode parity & fallback parse parity
        let mut tricky = String::new();
        for code in 0u8..=127u8 {
            tricky.push(char::from(code));
        }
        if let Some(ch) = char::from_u32(0x00E9) {
            tricky.push(ch);
        }
        if let Some(ch) = char::from_u32(0x20AC) {
            tricky.push(ch);
        }
        if let Some(ch) = char::from_u32(0x1F980) {
            tricky.push(ch);
        }
        let mut tricky_entries = BTreeMap::new();
        tricky_entries.insert(
            tricky.clone(),
            super::GoldenEntry {
                png_path: tricky.clone(),
                png_sha256: "quote\"slash\\nl\ntab\t".to_owned(),
                a11y_path: "a/b.json".to_owned(),
                a11y_sha256: "0".repeat(64),
            },
        );
        let escaped_manifest = GoldenManifest {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            updated_at_utc: tricky,
            entries: tricky_entries,
        };
        let expected_escaped = format!(
            "{}\n",
            serde_json::to_string_pretty(&escaped_manifest).expect("serde pretty escaped")
        );
        assert_eq!(
            super::encode_golden_manifest_pretty_bytes(&escaped_manifest),
            expected_escaped.as_bytes()
        );
        assert!(
            super::report_fast_json::try_parse_golden_manifest_fast(&expected_escaped).is_none()
        );
        let fallback_parsed =
            super::parse_golden_manifest_str(&expected_escaped, path).expect("fallback parse");
        assert_eq!(
            fallback_parsed.updated_at_utc,
            escaped_manifest.updated_at_utc
        );
        assert_eq!(fallback_parsed.entries.len(), 1);

        // 4. Reordered keys, duplicate entry keys, trailing garbage, and malformed JSON
        let reordered =
            r#"{"entries":{},"updated_at_utc":"2026-12-29T00:00:00Z","schema_version":"1"}"#;
        assert!(super::report_fast_json::try_parse_golden_manifest_fast(reordered).is_none());
        let parsed_reordered =
            super::parse_golden_manifest_str(reordered, path).expect("reordered fallback");
        assert_eq!(parsed_reordered.schema_version, "1");

        let dup_keys = r#"{"schema_version":"1","updated_at_utc":"t","entries":{"k":{"png_path":"a","png_sha256":"1","a11y_path":"b","a11y_sha256":"2"},"k":{"png_path":"c","png_sha256":"3","a11y_path":"d","a11y_sha256":"4"}}}"#;
        assert!(super::report_fast_json::try_parse_golden_manifest_fast(dup_keys).is_none());
        let parsed_dup = super::parse_golden_manifest_str(dup_keys, path).expect("dup fallback");
        assert_eq!(
            parsed_dup.entries.get("k").map(|e| e.png_path.as_str()),
            Some("c")
        );

        let trailing = format!("{expected_empty} trailing");
        assert!(super::parse_golden_manifest_str(&trailing, path).is_err());
        assert!(super::parse_golden_manifest_str("{bad", path).is_err());
    }

    #[test]
    fn extract_approval_sources_fast_matches_serde_and_validates_strictly() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let report_path = make_synthetic_report(tmp.path(), 4);
        let raw = fs::read_to_string(&report_path).expect("read report");
        let report: HarnessReport = serde_json::from_str(&raw).expect("parse report");
        let compact = serde_json::to_string(&report).expect("compact report");

        let all_filter = FilterSet::All;
        for payload in [raw.as_str(), compact.as_str()] {
            let fast_all = try_extract_approval_sources_fast(payload, &all_filter, &all_filter)
                .expect("fast extract all");
            assert_eq!(fast_all.len(), 4);
            assert_eq!(
                fast_all.first().map(|s| s.rel_dir.as_str()),
                Some("scen-00/step-00")
            );

            let scen_filter = vec!["scen-00".to_owned()];
            let step_filter = vec!["step-02".to_owned()];
            let sf = FilterSet::new(&scen_filter);
            let stf = FilterSet::new(&step_filter);
            let fast_filtered = try_extract_approval_sources_fast(payload, &sf, &stf)
                .expect("fast extract filtered");
            assert_eq!(fast_filtered.len(), 1);
            assert_eq!(
                fast_filtered.first().map(|s| s.rel_dir.as_str()),
                Some("scen-00/step-02")
            );
        }

        // Omitted optional ViewportSpec.scale_factor stays on fast path.
        let omitted_scale = raw.replace(",\n        \"scale_factor\": 1.0", "");
        assert_eq!(
            try_extract_approval_sources_fast(&omitted_scale, &all_filter, &all_filter)
                .map(|v| v.len()),
            Some(4)
        );

        // Scientific notation falls back cleanly to serde_json.
        let sci = raw.replace("\"min_ssim\": 1.0", "\"min_ssim\": 1e0");
        assert!(try_extract_approval_sources_fast(&sci, &all_filter, &all_filter).is_none());
        assert_eq!(
            extract_approval_sources(&sci, &report_path, &[], &[])
                .expect("sci fallback")
                .len(),
            4
        );

        // Malformed fields inside a filtered-out scenario MUST still fail closed like serde_json.
        let other_scen = vec!["nonexistent-scen".to_owned()];
        for broken in [
            raw.replace("\"width\": 64", "\"width\": 99999999999"),
            raw.replace("\"ssim\": 1.0", "\"ssim\": 1."),
            raw.replace("\"passed\": true", "\"passed\": 1"),
            format!("{raw} garbage"),
        ] {
            assert!(extract_approval_sources(&broken, &report_path, &other_scen, &[]).is_err());
        }
    }

    #[test]
    fn fast_extract_handles_utf8_change_clusters_a11y_violations_motion_and_large_filters() {
        use crate::a11y::{
            A11yNodeChange, A11yRect, ContrastViolation, DuplicateLabelViolation, LayoutShift,
            TouchTargetViolation,
        };
        use crate::motion::{MotionFrameSample, MotionReport};
        use crate::visual_diff::ChangeCluster;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let report_path = make_synthetic_report(tmp.path(), 2);
        let raw = fs::read_to_string(&report_path).expect("read report");
        let mut report: HarnessReport = serde_json::from_str(&raw).expect("parse report");

        // Populate every real-world regression field + raw UTF-8 em-dash across 16 scenarios.
        let template_scen = report.scenarios.remove(0);
        for s_idx in 0..16usize {
            let mut scen = template_scen.clone();
            scen.id = format!("scen-{s_idx:02}");
            scen.name = format!("Review Desk — Scenario {s_idx:02} · Glacier");
            if let Some(step0) = scen.steps.first_mut() {
                step0.visual_changed = true;
                step0.a11y_regressed = true;
                step0.motion_regressed = true;
                step0.visual.change_clusters.push(ChangeCluster {
                    x: 20,
                    y: 60,
                    width: 300,
                    height: 92,
                    pixel_count: 12_345,
                    max_yiq_delta: 0.42,
                });
                step0.a11y.node_changes.push(A11yNodeChange {
                    stable_key: "id:hpm.verdict".to_owned(),
                    field: "label".to_owned(),
                    before: "VERIFIED — OK".to_owned(),
                    after: "MUTATED — FAIL".to_owned(),
                });
                step0.a11y.layout_shifts.push(LayoutShift {
                    stable_key: "id:hpm.cta".to_owned(),
                    label: "Hand Off".to_owned(),
                    before: A11yRect::new(20.0, 316.0, 290.0, 44.0),
                    after: A11yRect::new(34.0, 316.0, 290.0, 16.0),
                    max_delta_px: 28.0,
                });
                step0
                    .a11y
                    .touch_target_violations
                    .push(TouchTargetViolation {
                        stable_key: "id:hpm.cta".to_owned(),
                        role: "button".to_owned(),
                        label: "Hand Off".to_owned(),
                        width: 290.0,
                        height: 16.0,
                        required_min_px: 44.0,
                    });
                step0.a11y.contrast_violations.push(ContrastViolation {
                    stable_key: "id:hpm.cta".to_owned(),
                    label: "Hand Off".to_owned(),
                    foreground_hex: "#FCF8F2".to_owned(),
                    background_hex: "#2AE060".to_owned(),
                    contrast_ratio: 1.66,
                    required_ratio: 4.5,
                });
                step0
                    .a11y
                    .duplicate_label_violations
                    .push(DuplicateLabelViolation {
                        role: "button".to_owned(),
                        label: "Approve".to_owned(),
                        occurrences: 2,
                    });
                step0.motion = Some(MotionReport {
                    frame_count: 2,
                    settle_latency_ms: 25.0,
                    max_frame_time_ms: 38.4,
                    p95_frame_time_ms: 38.4,
                    dropped_frames: 1,
                    start_progress: 0.0,
                    end_progress: 1.0,
                    monotonic_progress: true,
                    peak_inter_frame_diff_ratio: 0.025,
                    frames: vec![
                        MotionFrameSample {
                            frame_index: 0,
                            timestamp_ms: 0.0,
                            frame_duration_ms: 8.1,
                            progress: 0.0,
                            inter_frame_diff_ratio: 0.0,
                        },
                        MotionFrameSample {
                            frame_index: 1,
                            timestamp_ms: 12.5,
                            frame_duration_ms: 38.4,
                            progress: 1.0,
                            inter_frame_diff_ratio: 0.025,
                        },
                    ],
                    violations: vec!["dropped 1 frame — exceeds 16.7ms".to_owned()],
                    passed: false,
                });
            }
            report.scenarios.push(scen);
        }
        report.summary.scenarios_total = report.scenarios.len();
        report.summary.steps_total = report.scenarios.len() * 2;

        let pretty = serde_json::to_string_pretty(&report).expect("pretty rich report");
        let compact = serde_json::to_string(&report).expect("compact rich report");
        let all_filter = FilterSet::All;
        let large_scen_filter: Vec<String> = (0..12usize).map(|i| format!("scen-{i:02}")).collect();
        let sf_large = FilterSet::new(&large_scen_filter);
        let step_filter = vec!["step-00".to_owned()];
        let stf = FilterSet::new(&step_filter);

        for payload in [pretty.as_str(), compact.as_str()] {
            let all = try_extract_approval_sources_fast(payload, &all_filter, &all_filter)
                .expect("rich report must stay on SWAR fast path");
            assert_eq!(all.len(), 32);

            let filtered = try_extract_approval_sources_fast(payload, &sf_large, &stf)
                .expect("large hashed filter must stay on SWAR fast path");
            assert_eq!(filtered.len(), 12);
            for (idx, item) in filtered.iter().enumerate() {
                assert_eq!(item.rel_dir, format!("scen-{idx:02}/step-00"));
            }
        }

        // Strict validation: malformed field inside change_clusters, a11y, or motion must fail closed.
        for broken in [
            pretty.replace("\"pixel_count\": 12345", "\"pixel_count\": \"bad\""),
            pretty.replace("\"max_delta_px\": 28.0", "\"max_delta_px\": true"),
            pretty.replace("\"required_min_px\": 44.0", "\"required_min_px\": null"),
            pretty.replace("\"contrast_ratio\": 1.66", "\"contrast_ratio\": []"),
            pretty.replace("\"occurrences\": 2", "\"occurrences\": -1"),
            pretty.replace("\"dropped_frames\": 1", "\"dropped_frames\": 99999999999"),
            pretty.replace("\"frame_index\": 1", "\"frame_index\": \"x\""),
        ] {
            assert!(extract_approval_sources(&broken, &report_path, &[], &[]).is_err());
        }

        // Invalid UTF-8 bytes inside a skipped string MUST fail closed with InvalidData.
        let mut bad_utf8 = pretty.into_bytes();
        if let Some(pos) = bad_utf8.windows(8).position(|w| w == b"Scenario")
            && let Some(slot) = bad_utf8.get_mut(pos)
        {
            *slot = 0xFF;
        }
        assert!(
            super::report_fast_json::try_extract_approval_sources_fast_bytes(
                &bad_utf8,
                &all_filter,
                &all_filter
            )
            .is_none()
        );
        assert!(super::extract_approval_sources_bytes(&bad_utf8, &report_path, &[], &[]).is_err());
    }
}
