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

struct ApprovalSourceStep {
    rel_dir: String,
    actual_png: String,
    actual_a11y_json: String,
}

fn extract_approval_sources(
    raw: &str,
    report_path: &Path,
    scenario_filter: &[String],
    step_filter: &[String],
) -> HarnessResult<Vec<ApprovalSourceStep>> {
    if let Some(sources) =
        report_fast_json::try_extract_approval_sources_fast(raw, scenario_filter, step_filter)
    {
        return Ok(sources);
    }
    let report: HarnessReport = serde_json::from_str(raw)
        .map_err(|err| HarnessError::json(format!("parsing '{}'", report_path.display()), err))?;
    let mut out = Vec::new();
    for scenario in report.scenarios {
        if !scenario_filter.is_empty() && !scenario_filter.iter().any(|s| s == &scenario.id) {
            continue;
        }
        for step in scenario.steps {
            if !step_filter.is_empty() && !step_filter.iter().any(|s| s == &step.id) {
                continue;
            }
            out.push(ApprovalSourceStep {
                rel_dir: format!("{}/{}", scenario.id, step.id),
                actual_png: step.artifacts.actual_png,
                actual_a11y_json: step.artifacts.actual_a11y_json,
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
    let raw = fs::read_to_string(report_path).map_err(|err| HarnessError::io(report_path, err))?;
    let sources = extract_approval_sources(&raw, report_path, scenario_filter, step_filter)?;
    let report_dir = report_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

    let mut manifest = GoldenManifest::load_or_empty(goldens_dir)?;
    let mut tasks = Vec::with_capacity(sources.len());

    for src in sources {
        let src_png = report_dir.join(&src.actual_png);
        let src_a11y = report_dir.join(&src.actual_a11y_json);
        if !src_png.exists() {
            return Err(HarnessError::InvalidInput(format!(
                "actual PNG missing for approval: '{}'",
                src_png.display()
            )));
        }

        let rel_dir = src.rel_dir;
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

/// Zero-DOM SWAR JSON codecs for `GoldenManifest` load/save and `approve_from_report`.
/// Any escape, non-canonical syntax, duplicate/unknown key, non-empty nested violation list, or
/// schema violation returns `None` so callers fall back seamlessly to `serde_json` with identical
/// validation errors and output.
mod report_fast_json {
    use std::collections::BTreeMap;

    use super::{ApprovalSourceStep, GoldenEntry, GoldenManifest};

    const HI: u64 = 0x8080_8080_8080_8080;

    /// Returns a byte-aligned MSB mask for any byte in `w` that requires JSON escaping (`< 0x20`,
    /// `'"'`, `'\\'`), or is non-ASCII (`>= 0x80`). With `from_le_bytes`, `trailing_zeros() >> 3`
    /// identifies the exact lane of the first stop byte because no earlier lane can borrow.
    #[inline]
    const fn swar_ascii_str_mask(w: u64) -> u64 {
        let ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & !w & HI;
        let q = w ^ 0x2222_2222_2222_2222;
        let quote = q.wrapping_sub(0x0101_0101_0101_0101) & !q & HI;
        let s = w ^ 0x5c5c_5c5c_5c5c_5c5c;
        let slash = s.wrapping_sub(0x0101_0101_0101_0101) & !s & HI;
        (w & HI) | ctrl | quote | slash
    }

    #[inline]
    fn is_plain_ascii_json_str(bytes: &[u8]) -> bool {
        let (chunks, rem) = bytes.as_chunks::<8>();
        chunks
            .iter()
            .all(|&c| swar_ascii_str_mask(u64::from_ne_bytes(c)) == 0)
            && rem
                .iter()
                .all(|&b| (0x20..0x80).contains(&b) && b != b'"' && b != b'\\')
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
        if is_plain_ascii_json_str(bytes) {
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

    macro_rules! check_nf {
        ($c:expr, $($k:literal => $m:ident),+ $(,)?) => {{
            $(
                $c.nf(concat!("\"", $k, "\": ").as_bytes())?;
                $c.$m()?;
            )+
        }};
    }

    struct Cursor<'a> {
        text: &'a str,
        bytes: &'a [u8],
    }

    impl<'a> Cursor<'a> {
        const fn new(text: &'a str) -> Self {
            Self {
                text,
                bytes: text.as_bytes(),
            }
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
        fn close_obj(&mut self) -> Option<()> {
            self.skip_ws();
            self.eat(b"}").then_some(())
        }

        #[inline]
        fn advance_ascii_str(&mut self) -> Option<usize> {
            self.eat(b"\"").then_some(())?;
            let mut off = 0usize;
            let end = 'find: {
                for &c in self.bytes.as_chunks::<8>().0 {
                    let mask = swar_ascii_str_mask(u64::from_le_bytes(c));
                    if mask != 0 {
                        let lane = usize::try_from(mask.trailing_zeros() >> 3).ok()?;
                        let pos = off.checked_add(lane)?;
                        (*self.bytes.get(pos)? == b'"').then_some(())?;
                        break 'find pos;
                    }
                    off = off.checked_add(8)?;
                }
                for &b in self.bytes.get(off..)? {
                    if b == b'"' {
                        break 'find off;
                    }
                    if !(0x20..0x80).contains(&b) || b == b'\\' {
                        return None;
                    }
                    off = off.checked_add(1)?;
                }
                return None;
            };
            self.bytes = self.bytes.get(end.checked_add(1)?..)?;
            Some(end)
        }

        #[inline]
        fn read_ascii_str(&mut self) -> Option<&'a str> {
            let content_start = self
                .text
                .len()
                .saturating_sub(self.bytes.len())
                .checked_add(1)?;
            let len = self.advance_ascii_str()?;
            self.text
                .get(content_start..content_start.checked_add(len)?)
        }

        #[inline]
        fn skip_str(&mut self) -> Option<()> {
            self.advance_ascii_str().map(|_| ())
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
        fn skip_u64_max(&mut self, max_val: u64) -> Option<()> {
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
            Some(())
        }

        #[inline]
        fn skip_usize(&mut self) -> Option<()> {
            self.skip_u64_max(u64::try_from(usize::MAX).unwrap_or(u64::MAX))
        }

        #[inline]
        fn skip_u32(&mut self) -> Option<()> {
            self.skip_u64_max(u64::from(u32::MAX))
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
        fn skip_empty_arr(&mut self) -> Option<()> {
            if self.eat(b"[]") {
                return Some(());
            }
            self.eat(b"[").then_some(())?;
            self.skip_ws();
            self.eat(b"]").then_some(())
        }

        #[inline]
        fn skip_str_arr(&mut self) -> Option<()> {
            if self.eat(b"[]") {
                return Some(());
            }
            self.eat(b"[").then_some(())?;
            self.skip_ws();
            if self.eat(b"]") {
                return Some(());
            }
            loop {
                self.skip_str()?;
                if !self.eat_comma() {
                    return self.eat(b"]").then_some(());
                }
            }
        }

        fn validate_summary(&mut self) -> Option<()> {
            self.open_obj()?;
            self.field(b"\"scenarios_total\": ")?;
            self.skip_usize()?;
            check_nf!(self,
                "scenarios_passed" => skip_usize, "scenarios_failed" => skip_usize,
                "steps_total" => skip_usize, "steps_passed" => skip_usize,
                "steps_failed" => skip_usize, "visual_diffs_count" => skip_usize,
                "a11y_issues_count" => skip_usize, "motion_issues_count" => skip_usize,
                "min_ssim" => skip_f64, "max_diff_ratio" => skip_f64,
            );
            self.close_obj()
        }

        fn validate_viewport(&mut self) -> Option<()> {
            self.open_obj()?;
            self.field(b"\"width\": ")?;
            self.skip_u32()?;
            check_nf!(self, "height" => skip_u32);
            if self.eat_comma() {
                self.field(b"\"scale_factor\": ")?;
                self.skip_f64()?;
            }
            self.close_obj()
        }

        fn validate_visual(&mut self) -> Option<()> {
            self.open_obj()?;
            self.field(b"\"baseline_exists\": ")?;
            self.skip_bool()?;
            check_nf!(self,
                "width" => skip_u32, "height" => skip_u32, "diff_pixels" => skip_u32,
                "compared_pixels" => skip_u32, "ignored_pixels" => skip_u32,
                "diff_ratio" => skip_f64, "ssim" => skip_f64, "max_yiq_delta" => skip_f64,
                "anti_aliased_skipped" => skip_u32, "change_clusters" => skip_empty_arr,
                "passed" => skip_bool, "max_diff_ratio_threshold" => skip_f64,
                "min_ssim_threshold" => skip_f64,
            );
            self.close_obj()
        }

        fn validate_a11y(&mut self) -> Option<()> {
            self.open_obj()?;
            self.field(b"\"snapshot_id\": ")?;
            self.skip_str()?;
            check_nf!(self,
                "node_count" => skip_usize, "added_nodes" => skip_usize,
                "removed_nodes" => skip_usize, "changed_nodes" => skip_usize,
                "added_keys" => skip_str_arr, "removed_keys" => skip_str_arr,
                "node_changes" => skip_empty_arr, "layout_shifts" => skip_empty_arr,
                "jitter_shifts_tolerated" => skip_usize,
                "touch_target_violations" => skip_empty_arr,
                "contrast_violations" => skip_empty_arr,
                "duplicate_label_violations" => skip_empty_arr, "passed" => skip_bool,
            );
            self.close_obj()
        }

        fn read_step(&mut self) -> Option<(&'a str, &'a str, &'a str)> {
            self.open_obj()?;
            self.field(b"\"id\": ")?;
            let step_id = self.read_ascii_str()?;
            check_nf!(self,
                "index" => skip_usize, "action" => skip_str, "status" => skip_str,
                "visual_changed" => skip_bool, "a11y_regressed" => skip_bool,
                "motion_regressed" => skip_bool, "visual" => validate_visual,
                "a11y" => validate_a11y,
            );
            self.nf(b"\"motion\": ")?;
            self.eat(b"null").then_some(())?;
            self.nf(b"\"artifacts\": ")?;
            self.open_obj()?;
            self.field(b"\"baseline_png\": ")?;
            self.skip_str()?;
            self.nf(b"\"actual_png\": ")?;
            let actual_png = self.read_ascii_str()?;
            check_nf!(self,
                "diff_heatmap_png" => skip_str, "side_by_side_png" => skip_str,
                "baseline_a11y_json" => skip_opt_str,
            );
            self.nf(b"\"actual_a11y_json\": ")?;
            let actual_a11y = self.read_ascii_str()?;
            check_nf!(self, "actual_sha256" => skip_str, "baseline_sha256" => skip_opt_str);
            self.close_obj()?;
            check_nf!(self, "failure_reasons" => skip_str_arr);
            self.close_obj()?;
            Some((step_id, actual_png, actual_a11y))
        }
    }

    pub(super) fn try_parse_golden_manifest_fast(raw: &str) -> Option<GoldenManifest> {
        let mut c = Cursor::new(raw);
        c.skip_ws();
        c.open_obj()?;
        c.field(b"\"schema_version\": ")?;
        let schema_version = c.read_ascii_str()?.to_owned();
        c.nf(b"\"updated_at_utc\": ")?;
        let updated_at_utc = c.read_ascii_str()?.to_owned();
        c.nf(b"\"entries\": ")?;
        c.open_obj()?;
        let mut entries = BTreeMap::new();
        if !c.eat(b"}") {
            loop {
                let k = c.read_ascii_str()?;
                if !c.eat(b": ") {
                    c.skip_ws();
                    c.eat(b":").then_some(())?;
                    c.skip_ws();
                }
                c.open_obj()?;
                c.field(b"\"png_path\": ")?;
                let png_path = c.read_ascii_str()?.to_owned();
                c.nf(b"\"png_sha256\": ")?;
                let png_sha256 = c.read_ascii_str()?.to_owned();
                c.nf(b"\"a11y_path\": ")?;
                let a11y_path = c.read_ascii_str()?.to_owned();
                c.nf(b"\"a11y_sha256\": ")?;
                let a11y_sha256 = c.read_ascii_str()?.to_owned();
                c.close_obj()?;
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

    pub(super) fn try_extract_approval_sources_fast(
        raw: &str,
        scenario_filter: &[String],
        step_filter: &[String],
    ) -> Option<Vec<ApprovalSourceStep>> {
        let mut c = Cursor::new(raw);
        c.skip_ws();
        c.open_obj()?;
        c.field(b"\"schema_version\": ")?;
        c.skip_str()?;
        check_nf!(c,
            "harness_version" => skip_str, "platform" => skip_str, "driver" => skip_str,
            "git_sha" => skip_str, "generated_at_utc" => skip_str, "suite_name" => skip_str,
            "passed" => skip_bool, "visual_changes_detected" => skip_bool,
            "a11y_regressions_detected" => skip_bool, "motion_regressions_detected" => skip_bool,
            "summary" => validate_summary, "html_report_path" => skip_str,
        );
        c.nf(b"\"scenarios\": ")?;
        c.eat(b"[").then_some(())?;
        c.skip_ws();
        let mut out = Vec::new();
        if !c.eat(b"]") {
            loop {
                c.open_obj()?;
                c.field(b"\"id\": ")?;
                let scen_id = c.read_ascii_str()?;
                let keep_scen =
                    scenario_filter.is_empty() || scenario_filter.iter().any(|s| s == scen_id);
                check_nf!(c,
                    "name" => skip_str, "surface" => skip_str, "theme" => skip_str,
                    "viewport" => validate_viewport, "passed" => skip_bool,
                    "visual_changes_detected" => skip_bool,
                    "a11y_regressions_detected" => skip_bool,
                    "motion_regressions_detected" => skip_bool,
                );
                c.nf(b"\"steps\": ")?;
                c.eat(b"[").then_some(())?;
                c.skip_ws();
                if !c.eat(b"]") {
                    loop {
                        let (step_id, png, a11y) = c.read_step()?;
                        if keep_scen
                            && (step_filter.is_empty() || step_filter.iter().any(|s| s == step_id))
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
                                actual_png: png.to_owned(),
                                actual_a11y_json: a11y.to_owned(),
                            });
                        }
                        if !c.eat_comma() {
                            c.eat(b"]").then_some(())?;
                            break;
                        }
                    }
                }
                c.close_obj()?;
                if !c.eat_comma() {
                    c.eat(b"]").then_some(())?;
                    break;
                }
            }
        }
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

        for payload in [raw.as_str(), compact.as_str()] {
            let fast_all =
                super::report_fast_json::try_extract_approval_sources_fast(payload, &[], &[])
                    .expect("fast extract all");
            assert_eq!(fast_all.len(), 4);
            assert_eq!(
                fast_all.first().map(|s| s.rel_dir.as_str()),
                Some("scen-00/step-00")
            );

            let scen_filter = vec!["scen-00".to_owned()];
            let step_filter = vec!["step-02".to_owned()];
            let fast_filtered = super::report_fast_json::try_extract_approval_sources_fast(
                payload,
                &scen_filter,
                &step_filter,
            )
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
            super::report_fast_json::try_extract_approval_sources_fast(&omitted_scale, &[], &[])
                .map(|v| v.len()),
            Some(4)
        );

        // Non-null motion / scientific notation fall back cleanly to serde_json.
        let sci = raw.replace("\"min_ssim\": 1.0", "\"min_ssim\": 1e0");
        assert!(
            super::report_fast_json::try_extract_approval_sources_fast(&sci, &[], &[]).is_none()
        );
        assert_eq!(
            super::extract_approval_sources(&sci, &report_path, &[], &[])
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
            assert!(
                super::extract_approval_sources(&broken, &report_path, &other_scen, &[]).is_err()
            );
        }
    }
}
