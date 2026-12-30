//! Cross-platform PR summary Markdown generator and `attachments-manifest.json` builder.
//!
//! Produces concise, zero-noise GitHub PR visual-diff comments:
//! - When zero visual/a11y/motion regressions occur: outputs a single clean verification table
//!   with the sticky marker and zero noisy image embeds.
//! - When visual changes occur: emits a structured diff table + inline `<img>` previews
//!   (when `--image-base-url` is provided) OR graceful fork-safe artifact-link fallback when
//!   `--image-base-url` is omitted, plus exact `hpm-native-harness approve` instructions.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::thread;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{HarnessError, HarnessResult};
use crate::report::{HarnessReport, REPORT_SCHEMA_VERSION};
use crate::time::now_utc_rfc3339;

/// Stack buffer size for streaming SHA-256 hashing without per-file heap allocations.
const STREAM_HASH_BUF_LEN: usize = 16 * 1024;
/// Minimum aggregate attachment volume before spawning parallel hashing workers.
const PARALLEL_HASH_MIN_BYTES: u64 = 512 * 1024;
/// Minimum attachment file count before spawning parallel hashing workers.
const PARALLEL_HASH_MIN_FILES: usize = 8;

/// Single PNG attachment planned for PR preview publishing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentEntry {
    /// Platform label (e.g. `linux-desktop`, `macos-desktop`, `ios-simulator`).
    pub platform: String,
    /// Scenario ID.
    pub scenario_id: String,
    /// Step ID.
    pub step_id: String,
    /// Image kind: `"baseline"`, `"actual"`, `"diff-heatmap"`, or `"side-by-side"`.
    pub kind: String,
    /// Local path to source PNG resolved relative to the input `report.json`.
    pub source_path: String,
    /// Deterministic publish path (`<platform>/<scenario_id>/<step_id>/<kind>.png`).
    pub publish_rel_path: String,
    /// SHA-256 hex digest of the source PNG.
    pub sha256: String,
    /// Step diff pixel ratio.
    pub diff_ratio: f64,
    /// Step windowed SSIM score.
    pub ssim: f64,
}

/// Platform rollup inside `attachments-manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformSummaryEntry {
    /// Platform label.
    pub platform: String,
    /// Driver identifier.
    pub driver: String,
    /// Overall pass status.
    pub passed: bool,
    /// Whether visual changes occurred on this platform.
    pub visual_changes_detected: bool,
    /// Visual diff step count.
    pub visual_diffs_count: usize,
    /// Accessibility regression step count.
    pub a11y_issues_count: usize,
    /// Motion regression step count.
    pub motion_issues_count: usize,
    /// Input `report.json` path.
    pub report_path: String,
    /// Path to the platform's offline `trace.html`.
    pub html_report_path: String,
}

/// Top-level `attachments-manifest.json` emitted by `hpm-native-harness pr-summary --out-manifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentsManifest {
    /// Schema version (`"1.0.0"`).
    pub schema_version: String,
    /// RFC 3339 UTC timestamp.
    pub generated_at_utc: String,
    /// `true` iff any input platform detected visual differences.
    pub visual_changes_detected: bool,
    /// `true` iff any input platform detected accessibility or layout regressions.
    pub a11y_regressions_detected: bool,
    /// `true` iff any input platform detected motion pacing regressions.
    pub motion_regressions_detected: bool,
    /// `true` iff any platform failed (`!passed`).
    pub any_failure: bool,
    /// Per-platform rollup summaries.
    pub platforms: Vec<PlatformSummaryEntry>,
    /// Flat list of changed-screen PNG attachments to publish for inline PR previews.
    pub attachments: Vec<AttachmentEntry>,
}

/// Parameters controlling PR summary generation.
#[derive(Debug, Clone)]
pub struct PrSummaryOptions {
    /// Optional base URL where CI publishes PNG attachments (omit on fork PRs).
    pub image_base_url: Option<String>,
    /// Optional GitHub Actions workflow run URL.
    pub run_url: Option<String>,
    /// Sticky HTML comment marker prepended to the Markdown body.
    pub comment_marker: String,
    /// Maximum inline diff sections expanded before collapsing remaining items.
    pub max_inline_diffs: usize,
}

struct ChangedStepView {
    platform: String,
    scenario_id: String,
    scenario_name: String,
    step_id: String,
    status: String,
    diff_ratio: f64,
    ssim: f64,
    clusters: usize,
    a11y_regressed: bool,
    motion_regressed: bool,
    failure_reasons: Vec<String>,
    side_by_side_rel: String,
    heatmap_rel: String,
    baseline_rel: String,
    actual_rel: String,
}

struct PendingAttachment {
    source_path: PathBuf,
    platform: String,
    scenario_id: String,
    step_id: String,
    kind: &'static str,
    publish_rel_path: String,
    diff_ratio: f64,
    ssim: f64,
}

/// Read one or more platform `report.json` files and generate unified PR Markdown + manifest JSON.
pub fn build_pr_summary(
    report_paths: &[PathBuf],
    options: &PrSummaryOptions,
) -> HarnessResult<(String, AttachmentsManifest)> {
    let mut platforms = Vec::with_capacity(report_paths.len());
    let mut pending_attachments = Vec::new();
    let mut total_attachment_bytes: u64 = 0;
    let mut changed_views = Vec::new();

    let mut visual_changes_detected = false;
    let mut a11y_regressions_detected = false;
    let mut motion_regressions_detected = false;
    let mut any_failure = false;

    for rpath in report_paths {
        let raw = fs::read_to_string(rpath).map_err(|err| HarnessError::io(rpath, err))?;
        let report = parse_pr_report_summary(&raw, rpath)?;
        let base_dir = rpath
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

        let [rep_passed, rep_vis, rep_a11y, rep_mot] = report.flags;
        let [vis_cnt, a11y_cnt, mot_cnt] = report.counts;
        visual_changes_detected |= rep_vis;
        a11y_regressions_detected |= rep_a11y;
        motion_regressions_detected |= rep_mot;
        any_failure |= !rep_passed;

        let platform_name = report.platform;
        platforms.push(PlatformSummaryEntry {
            platform: platform_name.clone(),
            driver: report.driver,
            passed: rep_passed,
            visual_changes_detected: rep_vis,
            visual_diffs_count: vis_cnt,
            a11y_issues_count: a11y_cnt,
            motion_issues_count: mot_cnt,
            report_path: rpath.display().to_string(),
            html_report_path: base_dir
                .join(&report.html_report_path)
                .display()
                .to_string(),
        });

        let mut plat_slug: Option<String> = None;
        let mut last_scen_id = String::new();
        let mut last_scen_slug = String::new();
        for step in report.changed_steps {
            let plat_slug_ref = plat_slug.get_or_insert_with(|| sanitize_slug(&platform_name));
            if last_scen_id != step.scenario_id {
                last_scen_id.clear();
                last_scen_id.push_str(&step.scenario_id);
                last_scen_slug = sanitize_slug(&step.scenario_id);
            }
            let step_slug = sanitize_slug(&step.step_id);

            let side_rel = format!("{plat_slug_ref}/{last_scen_slug}/{step_slug}/side-by-side.png");
            let heat_rel = format!("{plat_slug_ref}/{last_scen_slug}/{step_slug}/diff-heatmap.png");
            let base_rel = format!("{plat_slug_ref}/{last_scen_slug}/{step_slug}/baseline.png");
            let act_rel = format!("{plat_slug_ref}/{last_scen_slug}/{step_slug}/actual.png");

            if step.visual_changed {
                let [ref b_png, ref a_png, ref h_png, ref s_png] = step.artifact_pngs;
                let kinds = [
                    ("baseline", b_png, &base_rel),
                    ("actual", a_png, &act_rel),
                    ("diff-heatmap", h_png, &heat_rel),
                    ("side-by-side", s_png, &side_rel),
                ];
                for (kind, rel_src, publish_rel) in kinds {
                    let full_src = base_dir.join(rel_src);
                    if let Ok(meta) = fs::metadata(&full_src) {
                        total_attachment_bytes = total_attachment_bytes.saturating_add(meta.len());
                        pending_attachments.push(PendingAttachment {
                            source_path: full_src,
                            platform: platform_name.clone(),
                            scenario_id: step.scenario_id.clone(),
                            step_id: step.step_id.clone(),
                            kind,
                            publish_rel_path: publish_rel.clone(),
                            diff_ratio: step.diff_ratio,
                            ssim: step.ssim,
                        });
                    }
                }
            }

            changed_views.push(ChangedStepView {
                platform: platform_name.clone(),
                scenario_id: step.scenario_id,
                scenario_name: step.scenario_name,
                step_id: step.step_id,
                status: step.status,
                diff_ratio: step.diff_ratio,
                ssim: step.ssim,
                clusters: step.clusters,
                a11y_regressed: step.a11y_regressed,
                motion_regressed: step.motion_regressed,
                failure_reasons: step.failure_reasons,
                side_by_side_rel: side_rel,
                heatmap_rel: heat_rel,
                baseline_rel: base_rel,
                actual_rel: act_rel,
            });
        }
    }

    let digests = hash_pending_attachments(&pending_attachments, total_attachment_bytes)?;
    let mut attachments = Vec::with_capacity(pending_attachments.len());
    for (item, sha256) in pending_attachments.into_iter().zip(digests) {
        attachments.push(AttachmentEntry {
            platform: item.platform,
            scenario_id: item.scenario_id,
            step_id: item.step_id,
            kind: item.kind.to_owned(),
            source_path: item.source_path.display().to_string(),
            publish_rel_path: item.publish_rel_path,
            sha256,
            diff_ratio: item.diff_ratio,
            ssim: item.ssim,
        });
    }

    let manifest = AttachmentsManifest {
        schema_version: REPORT_SCHEMA_VERSION.to_owned(),
        generated_at_utc: now_utc_rfc3339(),
        visual_changes_detected,
        a11y_regressions_detected,
        motion_regressions_detected,
        any_failure,
        platforms,
        attachments,
    };

    let markdown = render_pr_markdown(&manifest.platforms, &changed_views, &manifest, options);
    Ok((markdown, manifest))
}

fn streaming_file_sha256(path: &Path) -> HarnessResult<String> {
    let mut file = File::open(path).map_err(|err| HarnessError::io(path, err))?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; STREAM_HASH_BUF_LEN];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(chunk) = buf.get(..n) {
                    hasher.update(chunk);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(HarnessError::io(path, err)),
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

fn hash_pending_attachments(
    pending: &[PendingAttachment],
    total_bytes: u64,
) -> HarnessResult<Vec<String>> {
    let use_parallel =
        total_bytes >= PARALLEL_HASH_MIN_BYTES && pending.len() >= PARALLEL_HASH_MIN_FILES;
    let workers = if use_parallel {
        thread::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(pending.len())
    } else {
        1
    };

    if workers <= 1 {
        let mut digests = Vec::with_capacity(pending.len());
        for item in pending {
            digests.push(streaming_file_sha256(&item.source_path)?);
        }
        return Ok(digests);
    }

    let chunk_size = pending.len().div_ceil(workers);
    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for chunk in pending.chunks(chunk_size) {
            handles.push(scope.spawn(move || -> HarnessResult<Vec<String>> {
                let mut local = Vec::with_capacity(chunk.len());
                for item in chunk {
                    local.push(streaming_file_sha256(&item.source_path)?);
                }
                Ok(local)
            }));
        }

        let mut digests = Vec::with_capacity(pending.len());
        for handle in handles {
            let chunk_digests = handle.join().map_err(|_| {
                HarnessError::StreamIo(io::Error::other(
                    "attachment SHA-256 worker thread panicked",
                ))
            })??;
            digests.extend(chunk_digests);
        }
        Ok(digests)
    })
}

fn render_pr_markdown(
    platforms: &[PlatformSummaryEntry],
    changed: &[ChangedStepView],
    manifest: &AttachmentsManifest,
    options: &PrSummaryOptions,
) -> String {
    let md_cap = if !manifest.any_failure && changed.is_empty() {
        256_usize.saturating_add(platforms.len().saturating_mul(96))
    } else {
        1024_usize
            .saturating_add(platforms.len().saturating_mul(96))
            .saturating_add(changed.len().saturating_mul(384))
    };
    let mut md = String::with_capacity(md_cap);
    md.push_str(&options.comment_marker);
    md.push('\n');

    if !manifest.any_failure && changed.is_empty() {
        md.push_str("### Native UI Verification: All Checks Clean (0 visual diffs)\n\n");
        md.push_str(
            "| Platform | Driver | Status | Visual Diffs | A11y Issues | Motion Issues |\n",
        );
        md.push_str("| :--- | :--- | :--- | ---: | ---: | ---: |\n");
        for p in platforms {
            let _ = writeln!(
                md,
                "| `{}` | `{}` | PASS | {} | {} | {} |",
                p.platform,
                p.driver,
                p.visual_diffs_count,
                p.a11y_issues_count,
                p.motion_issues_count
            );
        }
        if let Some(run_url) = &options.run_url {
            let _ = writeln!(
                md,
                "\nInteractive offline `trace.html` bundles: [Workflow Run]({run_url})"
            );
        }
        return md;
    }

    md.push_str("### Native UI Visual & Accessibility Diff Report\n\n");
    md.push_str("| Platform | Driver | Status | Visual Diffs | A11y Issues | Motion Issues |\n");
    md.push_str("| :--- | :--- | :--- | ---: | ---: | ---: |\n");
    for p in platforms {
        let state = if p.passed { "PASS" } else { "FAIL" };
        let _ = writeln!(
            md,
            "| `{}` | `{}` | **{}** | {} | {} | {} |",
            p.platform,
            p.driver,
            state,
            p.visual_diffs_count,
            p.a11y_issues_count,
            p.motion_issues_count
        );
    }
    md.push('\n');

    md.push_str("#### Changed / Regressed Screens\n\n");
    md.push_str(
        "| Platform | Scenario / Step | Status | Diff % | SSIM | Clusters | A11y | Motion |\n",
    );
    md.push_str("| :--- | :--- | :--- | ---: | ---: | ---: | :---: | :---: |\n");
    for c in changed {
        let diff_pct = c.diff_ratio * 100.0;
        let a11y_str = if c.a11y_regressed { "FAIL" } else { "OK" };
        let mot_str = if c.motion_regressed { "FAIL" } else { "OK" };
        let _ = writeln!(
            md,
            "| `{}` | `{}` / `{}` | `{}` | {:.3}% | {:.4} | {} | {} | {} |",
            c.platform,
            c.scenario_id,
            c.step_id,
            c.status,
            diff_pct,
            c.ssim,
            c.clusters,
            a11y_str,
            mot_str
        );
    }
    md.push('\n');

    let trimmed_base = options
        .image_base_url
        .as_deref()
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty());

    if let Some(base_url) = trimmed_base {
        md.push_str("#### Visual Diff Previews (Baseline | Actual | Heatmap)\n\n");
        for (idx, c) in changed.iter().enumerate() {
            if idx == options.max_inline_diffs {
                md.push_str("<details>\n<summary>Additional visual diffs</summary>\n\n");
            }
            let _ = writeln!(
                md,
                "**`{}` — {} (`{}`)**",
                c.platform, c.scenario_name, c.step_id
            );
            for reason in &c.failure_reasons {
                let _ = writeln!(md, "- {reason}");
            }
            let _ = writeln!(
                md,
                "\n<img src=\"{base_url}/{}\" alt=\"{} {} side-by-side diff\" width=\"960\" />\n",
                c.side_by_side_rel, c.scenario_id, c.step_id
            );
            let _ = writeln!(
                md,
                "[Baseline]({base_url}/{}) · [Actual]({base_url}/{}) · [Heatmap]({base_url}/{}) · [Side-by-Side]({base_url}/{})\n",
                c.baseline_rel, c.actual_rel, c.heatmap_rel, c.side_by_side_rel
            );
        }
        if changed.len() > options.max_inline_diffs {
            md.push_str("</details>\n\n");
        }
    } else {
        md.push_str("> **Fork-safe preview mode:** Inline preview publishing is disabled without a write token. Download the per-platform workflow artifacts to inspect `side-by-side.png`, `diff-heatmap.png`, and the interactive offline `trace.html` time-travel viewer.\n\n");
        for c in changed {
            if !c.failure_reasons.is_empty() {
                let _ = writeln!(
                    md,
                    "- **`{}` / `{}` / `{}`:** {}",
                    c.platform,
                    c.scenario_id,
                    c.step_id,
                    c.failure_reasons.join("; ")
                );
            }
        }
        md.push('\n');
    }

    if let Some(run_url) = &options.run_url {
        let _ = writeln!(
            md,
            "Interactive offline `trace.html` artifacts: [Open Workflow Run]({run_url})\n"
        );
    }

    md.push_str("<details>\n<summary>How to inspect locally or approve intentional visual updates</summary>\n\n");
    md.push_str("```bash\n");
    md.push_str("cargo run --manifest-path tools/native-harness/Cargo.toml -- \\\n");
    md.push_str("  approve --report target/native-harness-report/report.json \\\n");
    md.push_str("  --goldens tools/native-harness/fixtures/goldens\n");
    md.push_str("```\n");
    md.push_str("</details>\n");
    md
}

fn sanitize_slug(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Helper to write both Markdown and manifest JSON to disk.
pub fn write_pr_summary_files(
    out_md: &Path,
    out_manifest: &Path,
    markdown: &str,
    manifest: &AttachmentsManifest,
) -> HarnessResult<()> {
    if let Some(parent) = out_md.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| HarnessError::io(parent, err))?;
    }
    if let Some(parent) = out_manifest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| HarnessError::io(parent, err))?;
    }
    fs::write(out_md, markdown).map_err(|err| HarnessError::io(out_md, err))?;
    let json = pr_summary_fast_json::encode_attachments_manifest_pretty(manifest);
    fs::write(out_manifest, json).map_err(|err| HarnessError::io(out_manifest, err))?;
    Ok(())
}

struct PrReportSummary {
    platform: String,
    driver: String,
    flags: [bool; 4],
    counts: [usize; 3],
    html_report_path: String,
    changed_steps: Vec<PrChangedStep>,
}

struct PrChangedStep {
    scenario_id: String,
    scenario_name: String,
    step_id: String,
    status: String,
    visual_changed: bool,
    a11y_regressed: bool,
    motion_regressed: bool,
    diff_ratio: f64,
    ssim: f64,
    clusters: usize,
    artifact_pngs: [String; 4],
    failure_reasons: Vec<String>,
}

fn parse_pr_report_summary(raw: &str, rpath: &Path) -> HarnessResult<PrReportSummary> {
    if let Some(parsed) = pr_summary_fast_json::try_parse_pr_report_fast(raw) {
        return Ok(parsed);
    }
    let r: HarnessReport = serde_json::from_str(raw)
        .map_err(|err| HarnessError::json(format!("parsing '{}'", rpath.display()), err))?;
    let mut changed_steps = Vec::new();
    for sc in r.scenarios {
        for st in sc.steps {
            if st.visual_changed || st.a11y_regressed || st.motion_regressed {
                changed_steps.push(PrChangedStep {
                    scenario_id: sc.id.clone(),
                    scenario_name: sc.name.clone(),
                    step_id: st.id,
                    status: st.status,
                    visual_changed: st.visual_changed,
                    a11y_regressed: st.a11y_regressed,
                    motion_regressed: st.motion_regressed,
                    diff_ratio: st.visual.diff_ratio,
                    ssim: st.visual.ssim,
                    clusters: st.visual.change_clusters.len(),
                    artifact_pngs: [
                        st.artifacts.baseline_png,
                        st.artifacts.actual_png,
                        st.artifacts.diff_heatmap_png,
                        st.artifacts.side_by_side_png,
                    ],
                    failure_reasons: st.failure_reasons,
                });
            }
        }
    }
    Ok(PrReportSummary {
        platform: r.platform,
        driver: r.driver,
        flags: [
            r.passed,
            r.visual_changes_detected,
            r.a11y_regressions_detected,
            r.motion_regressions_detected,
        ],
        counts: [
            r.summary.visual_diffs_count,
            r.summary.a11y_issues_count,
            r.summary.motion_issues_count,
        ],
        html_report_path: r.html_report_path,
        changed_steps,
    })
}

/// Zero-DOM SWAR JSON codecs for `build_pr_summary` report ingestion and `AttachmentsManifest`
/// pretty serialization. Any escape, non-ASCII text, reordered key, non-null `motion`, non-empty
/// a11y violation array, or syntax error returns `None` on parse so callers fall back seamlessly
/// to `serde_json` with identical validation errors and output.
mod pr_summary_fast_json {
    use std::io::Write as _;

    use super::{AttachmentsManifest, PrChangedStep, PrReportSummary};

    const HI: u64 = 0x8080_8080_8080_8080;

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

    #[inline]
    fn push_json_str(out: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        if is_plain_ascii_json_str(bytes) {
            out.push(b'"');
            out.extend_from_slice(bytes);
            out.push(b'"');
        } else {
            let _ = serde_json::to_writer(out, s);
        }
    }

    fn push_bool(out: &mut Vec<u8>, val: bool) {
        out.extend_from_slice(if val { b"true" } else { b"false" });
    }

    fn push_usize(out: &mut Vec<u8>, n: usize) {
        if n < 10 {
            out.push(b'0'.saturating_add(u8::try_from(n).unwrap_or(0)));
        } else {
            let _ = write!(out, "{n}");
        }
    }

    fn push_f64(out: &mut Vec<u8>, v: f64) {
        match v.to_bits() {
            0x0000_0000_0000_0000 => out.extend_from_slice(b"0.0"),
            0x3ff0_0000_0000_0000 => out.extend_from_slice(b"1.0"),
            _ => {
                let _ = serde_json::to_writer(out, &v);
            }
        }
    }

    macro_rules! emit_kv {
        ($out:expr, $pre:literal, $($f:ident($v:expr) => $k:literal),+ $(,)?) => {{
            $(
                $out.extend_from_slice(concat!($pre, "\"", $k, "\": ").as_bytes());
                $f($out, $v);
            )+
        }};
    }

    pub(super) fn encode_attachments_manifest_pretty(manifest: &AttachmentsManifest) -> Vec<u8> {
        let cap = 256usize
            .saturating_add(manifest.platforms.len().saturating_mul(384))
            .saturating_add(manifest.attachments.len().saturating_mul(544));
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(b"{\n  \"schema_version\": ");
        push_json_str(&mut out, &manifest.schema_version);
        emit_kv!(&mut out, ",\n  ",
            push_json_str(&manifest.generated_at_utc) => "generated_at_utc",
            push_bool(manifest.visual_changes_detected) => "visual_changes_detected",
            push_bool(manifest.a11y_regressions_detected) => "a11y_regressions_detected",
            push_bool(manifest.motion_regressions_detected) => "motion_regressions_detected",
            push_bool(manifest.any_failure) => "any_failure",
        );
        out.extend_from_slice(if manifest.platforms.is_empty() {
            b",\n  \"platforms\": []"
        } else {
            b",\n  \"platforms\": [\n"
        });
        for (idx, p) in manifest.platforms.iter().enumerate() {
            if idx > 0 {
                out.extend_from_slice(b",\n");
            }
            out.extend_from_slice(b"    {\n      \"platform\": ");
            push_json_str(&mut out, &p.platform);
            emit_kv!(&mut out, ",\n      ",
                push_json_str(&p.driver) => "driver", push_bool(p.passed) => "passed",
                push_bool(p.visual_changes_detected) => "visual_changes_detected",
                push_usize(p.visual_diffs_count) => "visual_diffs_count",
                push_usize(p.a11y_issues_count) => "a11y_issues_count",
                push_usize(p.motion_issues_count) => "motion_issues_count",
                push_json_str(&p.report_path) => "report_path",
                push_json_str(&p.html_report_path) => "html_report_path",
            );
            out.extend_from_slice(b"\n    }");
        }
        if !manifest.platforms.is_empty() {
            out.extend_from_slice(b"\n  ]");
        }
        out.extend_from_slice(if manifest.attachments.is_empty() {
            b",\n  \"attachments\": []\n}\n"
        } else {
            b",\n  \"attachments\": [\n"
        });
        for (idx, a) in manifest.attachments.iter().enumerate() {
            if idx > 0 {
                out.extend_from_slice(b",\n");
            }
            out.extend_from_slice(b"    {\n      \"platform\": ");
            push_json_str(&mut out, &a.platform);
            emit_kv!(&mut out, ",\n      ",
                push_json_str(&a.scenario_id) => "scenario_id", push_json_str(&a.step_id) => "step_id",
                push_json_str(&a.kind) => "kind", push_json_str(&a.source_path) => "source_path",
                push_json_str(&a.publish_rel_path) => "publish_rel_path",
                push_json_str(&a.sha256) => "sha256", push_f64(a.diff_ratio) => "diff_ratio",
                push_f64(a.ssim) => "ssim",
            );
            out.extend_from_slice(b"\n    }");
        }
        if !manifest.attachments.is_empty() {
            out.extend_from_slice(b"\n  ]\n}\n");
        }
        out
    }

    macro_rules! p {
        (nf $c:expr, $ind:literal, $k:literal) => {
            if !$c.eat(concat!(",\n", $ind, "\"", $k, "\": ").as_bytes()) {
                $c.nf(concat!("\"", $k, "\": ").as_bytes())?;
            }
        };
        (rd $c:expr, $ind:literal, $k:literal, $m:ident) => {{
            p!(nf $c, $ind, $k);
            $c.$m()?
        }};
        (sk $c:expr, str) => { $c.advance_ascii_str()?; };
        (sk $c:expr, opt) => { if !$c.eat(b"null") { $c.advance_ascii_str()?; } };
        (sk $c:expr, bool) => { $c.read_bool()?; };
        (sk $c:expr, usize) => { $c.read_usize()?; };
        (sk $c:expr, u32) => { $c.read_u64_max(u64::from(u32::MAX))?; };
        (sk $c:expr, f64) => { $c.read_f64(false)?; };
        (sk $c:expr, empty) => { $c.skip_empty_arr()?; };
        (sk $c:expr, sarr) => { $c.read_arr(|c| c.advance_ascii_str().map(|_| ()))?; };
        (chk $c:expr, $ind:literal, $($k:literal => $t:tt),+ $(,)?) => {{
            $( p!(nf $c, $ind, $k); p!(sk $c, $t); )+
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

        fn nf(&mut self, key_colon_space: &[u8]) -> Option<()> {
            self.eat_comma().then_some(())?;
            self.field(key_colon_space)
        }

        fn open_field(&mut self, pretty: &[u8], key: &[u8]) -> Option<()> {
            if self.eat(pretty) {
                return Some(());
            }
            self.eat(b"{").then_some(())?;
            self.skip_ws();
            self.field(key)
        }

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
                        let pos =
                            off.checked_add(usize::try_from(mask.trailing_zeros() >> 3).ok()?)?;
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
            let start = self
                .text
                .len()
                .saturating_sub(self.bytes.len())
                .checked_add(1)?;
            let len = self.advance_ascii_str()?;
            self.text.get(start..start.checked_add(len)?)
        }

        fn read_bool(&mut self) -> Option<bool> {
            if self.eat(b"true") {
                Some(true)
            } else if self.eat(b"false") {
                Some(false)
            } else {
                None
            }
        }

        #[inline]
        fn read_u64_max(&mut self, max_val: u64) -> Option<u64> {
            let first = *self.bytes.first()?;
            first.is_ascii_digit().then_some(())?;
            let (mut val, mut idx) = (u64::from(first.saturating_sub(b'0')), 1usize);
            if first == b'0' {
                if self
                    .bytes
                    .get(1)
                    .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'))
                {
                    return None;
                }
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

        fn read_usize(&mut self) -> Option<usize> {
            usize::try_from(self.read_u64_max(u64::try_from(usize::MAX).unwrap_or(u64::MAX))?).ok()
        }

        #[inline]
        fn read_f64(&mut self, parse: bool) -> Option<f64> {
            let mut idx = usize::from(self.bytes.first() == Some(&b'-'));
            let first = *self.bytes.get(idx)?;
            first.is_ascii_digit().then_some(())?;
            idx = idx.checked_add(1)?;
            if first == b'0' {
                if self.bytes.get(idx).is_some_and(u8::is_ascii_digit) {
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
            let val = if parse {
                let start = self.text.len().saturating_sub(self.bytes.len());
                let v: f64 = self
                    .text
                    .get(start..start.checked_add(idx)?)?
                    .parse()
                    .ok()?;
                v.is_finite().then_some(v)?
            } else {
                0.0
            };
            self.bytes = self.bytes.get(idx..)?;
            Some(val)
        }

        fn skip_empty_arr(&mut self) -> Option<()> {
            if self.eat(b"[]") {
                return Some(());
            }
            self.eat(b"[").then_some(())?;
            self.skip_ws();
            self.eat(b"]").then_some(())
        }

        #[inline]
        fn read_arr(&mut self, mut elem: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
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

        fn read_step(
            &mut self,
            scen_id: &'a str,
            scen_name: &'a str,
            out: &mut Vec<PrChangedStep>,
        ) -> Option<()> {
            self.open_field(b"{\n          \"id\": ", b"\"id\": ")?;
            let step_id = self.read_ascii_str()?;
            p!(chk self, "          ", "index" => usize, "action" => str);
            let status = p!(rd self, "          ", "status", read_ascii_str);
            let visual_changed = p!(rd self, "          ", "visual_changed", read_bool);
            let a11y_regressed = p!(rd self, "          ", "a11y_regressed", read_bool);
            let motion_regressed = p!(rd self, "          ", "motion_regressed", read_bool);
            let keep = visual_changed || a11y_regressed || motion_regressed;
            p!(nf self, "          ", "visual");
            self.open_field(
                b"{\n            \"baseline_exists\": ",
                b"\"baseline_exists\": ",
            )?;
            p!(sk self, bool);
            p!(chk self, "            ",
                "width" => u32, "height" => u32, "diff_pixels" => u32,
                "compared_pixels" => u32, "ignored_pixels" => u32,
            );
            p!(nf self, "            ", "diff_ratio");
            let diff_ratio = self.read_f64(keep)?;
            p!(nf self, "            ", "ssim");
            let ssim = self.read_f64(keep)?;
            p!(chk self, "            ", "max_yiq_delta" => f64, "anti_aliased_skipped" => u32);
            p!(nf self, "            ", "change_clusters");
            let mut clusters = 0usize;
            self.read_arr(|c| {
                c.open_field(b"{\n                \"x\": ", b"\"x\": ")?;
                p!(sk c, u32);
                p!(chk c, "                ",
                    "y" => u32, "width" => u32, "height" => u32,
                    "pixel_count" => u32, "max_yiq_delta" => f64,
                );
                c.close_obj()?;
                clusters = clusters.checked_add(1)?;
                Some(())
            })?;
            p!(chk self, "            ",
                "passed" => bool, "max_diff_ratio_threshold" => f64, "min_ssim_threshold" => f64,
            );
            self.close_obj()?;
            p!(nf self, "          ", "a11y");
            self.open_field(b"{\n            \"snapshot_id\": ", b"\"snapshot_id\": ")?;
            p!(sk self, str);
            p!(chk self, "            ",
                "node_count" => usize, "added_nodes" => usize, "removed_nodes" => usize,
                "changed_nodes" => usize, "added_keys" => sarr, "removed_keys" => sarr,
                "node_changes" => empty, "layout_shifts" => empty,
                "jitter_shifts_tolerated" => usize, "touch_target_violations" => empty,
                "contrast_violations" => empty, "duplicate_label_violations" => empty,
                "passed" => bool,
            );
            self.close_obj()?;
            p!(nf self, "          ", "motion");
            self.eat(b"null").then_some(())?;
            p!(nf self, "          ", "artifacts");
            self.open_field(b"{\n            \"baseline_png\": ", b"\"baseline_png\": ")?;
            let pngs = [
                self.read_ascii_str()?,
                p!(rd self, "            ", "actual_png", read_ascii_str),
                p!(rd self, "            ", "diff_heatmap_png", read_ascii_str),
                p!(rd self, "            ", "side_by_side_png", read_ascii_str),
            ];
            p!(chk self, "            ",
                "baseline_a11y_json" => opt, "actual_a11y_json" => str,
                "actual_sha256" => str, "baseline_sha256" => opt,
            );
            self.close_obj()?;
            p!(nf self, "          ", "failure_reasons");
            if keep {
                let mut failure_reasons = Vec::new();
                self.read_arr(|c| {
                    failure_reasons.push(c.read_ascii_str()?.to_owned());
                    Some(())
                })?;
                out.push(PrChangedStep {
                    scenario_id: scen_id.to_owned(),
                    scenario_name: scen_name.to_owned(),
                    step_id: step_id.to_owned(),
                    status: status.to_owned(),
                    visual_changed,
                    a11y_regressed,
                    motion_regressed,
                    diff_ratio,
                    ssim,
                    clusters,
                    artifact_pngs: pngs.map(str::to_owned),
                    failure_reasons,
                });
            } else {
                p!(sk self, sarr);
            }
            self.close_obj()
        }
    }

    pub(super) fn try_parse_pr_report_fast(raw: &str) -> Option<PrReportSummary> {
        let mut c = Cursor::new(raw);
        c.skip_ws();
        c.open_field(b"{\n  \"schema_version\": ", b"\"schema_version\": ")?;
        p!(sk c, str);
        p!(chk c, "  ", "harness_version" => str);
        let platform = p!(rd c, "  ", "platform", read_ascii_str).to_owned();
        let driver = p!(rd c, "  ", "driver", read_ascii_str).to_owned();
        p!(chk c, "  ", "git_sha" => str, "generated_at_utc" => str, "suite_name" => str);
        let flags = [
            p!(rd c, "  ", "passed", read_bool),
            p!(rd c, "  ", "visual_changes_detected", read_bool),
            p!(rd c, "  ", "a11y_regressions_detected", read_bool),
            p!(rd c, "  ", "motion_regressions_detected", read_bool),
        ];
        p!(nf c, "  ", "summary");
        c.open_field(b"{\n    \"scenarios_total\": ", b"\"scenarios_total\": ")?;
        p!(sk c, usize);
        p!(chk c, "    ",
            "scenarios_passed" => usize, "scenarios_failed" => usize,
            "steps_total" => usize, "steps_passed" => usize, "steps_failed" => usize,
        );
        let counts = [
            p!(rd c, "    ", "visual_diffs_count", read_usize),
            p!(rd c, "    ", "a11y_issues_count", read_usize),
            p!(rd c, "    ", "motion_issues_count", read_usize),
        ];
        p!(chk c, "    ", "min_ssim" => f64, "max_diff_ratio" => f64);
        c.close_obj()?;
        let html_report_path = p!(rd c, "  ", "html_report_path", read_ascii_str).to_owned();
        p!(nf c, "  ", "scenarios");
        let mut changed_steps = Vec::new();
        c.read_arr(|c| {
            c.open_field(b"{\n      \"id\": ", b"\"id\": ")?;
            let scen_id = c.read_ascii_str()?;
            let scen_name = p!(rd c, "      ", "name", read_ascii_str);
            p!(chk c, "      ", "surface" => str, "theme" => str);
            p!(nf c, "      ", "viewport");
            c.open_field(b"{\n        \"width\": ", b"\"width\": ")?;
            p!(sk c, u32);
            p!(chk c, "        ", "height" => u32);
            if c.eat_comma() {
                c.field(b"\"scale_factor\": ")?;
                p!(sk c, f64);
            }
            c.close_obj()?;
            p!(chk c, "      ",
                "passed" => bool, "visual_changes_detected" => bool,
                "a11y_regressions_detected" => bool, "motion_regressions_detected" => bool,
            );
            p!(nf c, "      ", "steps");
            c.read_arr(|c| c.read_step(scen_id, scen_name, &mut changed_steps))?;
            c.close_obj()
        })?;
        c.close_obj()?;
        c.skip_ws();
        c.bytes.is_empty().then_some(PrReportSummary {
            platform,
            driver,
            flags,
            counts,
            html_report_path,
            changed_steps,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_io::file_sha256;
    use tempfile::TempDir;

    #[test]
    fn streaming_sha256_matches_whole_file_digest_across_buffer_boundaries() {
        let tmp = TempDir::new().expect("tempdir");
        for (idx, size) in [
            0_usize,
            17,
            STREAM_HASH_BUF_LEN - 1,
            STREAM_HASH_BUF_LEN,
            STREAM_HASH_BUF_LEN + 1,
            STREAM_HASH_BUF_LEN * 4 + 313,
        ]
        .into_iter()
        .enumerate()
        {
            let path = tmp.path().join(format!("blob-{idx}.bin"));
            let data: Vec<u8> = (0..size)
                .map(|b| u8::try_from((b.wrapping_mul(31).wrapping_add(idx)) & 0xFF).unwrap_or(0))
                .collect();
            fs::write(&path, &data).expect("write fixture");

            let expected = file_sha256(&path).expect("reference sha256");
            let actual = streaming_file_sha256(&path).expect("streaming sha256");
            assert_eq!(actual, expected, "digest mismatch for size={size}");
        }
    }

    #[test]
    fn parallel_hashing_matches_sequential_order_and_digests() {
        let tmp = TempDir::new().expect("tempdir");
        let file_count = 12_usize;
        let file_size = 64_usize * 1024;
        let mut pending = Vec::with_capacity(file_count);
        let mut expected = Vec::with_capacity(file_count);

        for idx in 0..file_count {
            let path = tmp.path().join(format!("img-{idx:02}.png"));
            let fill = u8::try_from(idx.wrapping_mul(19) & 0xFF).unwrap_or(0);
            let mut payload = vec![fill; file_size];
            if let Some(first) = payload.first_mut() {
                *first = u8::try_from(idx).unwrap_or(0);
            }
            fs::write(&path, &payload).expect("write attachment");
            expected.push(file_sha256(&path).expect("reference digest"));
            pending.push(PendingAttachment {
                source_path: path,
                platform: "linux-desktop".to_owned(),
                scenario_id: "scen".to_owned(),
                step_id: format!("step-{idx:02}"),
                kind: "actual",
                publish_rel_path: format!("linux-desktop/scen/step-{idx:02}/actual.png"),
                diff_ratio: 0.05,
                ssim: 0.95,
            });
        }

        let total_bytes = u64::try_from(file_count.saturating_mul(file_size)).unwrap_or(u64::MAX);
        assert!(total_bytes >= PARALLEL_HASH_MIN_BYTES);
        assert!(pending.len() >= PARALLEL_HASH_MIN_FILES);

        let parallel_digests =
            hash_pending_attachments(&pending, total_bytes).expect("parallel digests");
        let sequential_digests = hash_pending_attachments(&pending, 0).expect("sequential digests");

        assert_eq!(parallel_digests, expected);
        assert_eq!(sequential_digests, expected);
    }

    #[test]
    fn attachments_manifest_fast_encode_matches_serde_across_empty_rich_and_escaped() {
        let empty = AttachmentsManifest {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            generated_at_utc: "2026-12-29T17:45:00Z".to_owned(),
            visual_changes_detected: false,
            a11y_regressions_detected: false,
            motion_regressions_detected: false,
            any_failure: false,
            platforms: Vec::new(),
            attachments: Vec::new(),
        };
        let expected_empty = format!(
            "{}\n",
            serde_json::to_string_pretty(&empty).expect("serde empty")
        );
        assert_eq!(
            pr_summary_fast_json::encode_attachments_manifest_pretty(&empty),
            expected_empty.as_bytes()
        );

        let mut tricky = String::new();
        for code in 0u8..=127u8 {
            tricky.push(char::from(code));
        }
        if let Some(ch) = char::from_u32(0x00E9) {
            tricky.push(ch);
        }
        if let Some(ch) = char::from_u32(0x1F980) {
            tricky.push(ch);
        }

        let rich = AttachmentsManifest {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            generated_at_utc: tricky.clone(),
            visual_changes_detected: true,
            a11y_regressions_detected: true,
            motion_regressions_detected: false,
            any_failure: true,
            platforms: vec![
                PlatformSummaryEntry {
                    platform: "linux-desktop".to_owned(),
                    driver: "synthetic".to_owned(),
                    passed: false,
                    visual_changes_detected: true,
                    visual_diffs_count: 12_345,
                    a11y_issues_count: 9,
                    motion_issues_count: 0,
                    report_path: "a/report.json".to_owned(),
                    html_report_path: "a/trace.html".to_owned(),
                },
                PlatformSummaryEntry {
                    platform: tricky.clone(),
                    driver: "quote\"slash\\nl\n".to_owned(),
                    passed: true,
                    visual_changes_detected: false,
                    visual_diffs_count: 0,
                    a11y_issues_count: 10,
                    motion_issues_count: 1,
                    report_path: tricky.clone(),
                    html_report_path: "b/trace.html".to_owned(),
                },
            ],
            attachments: vec![
                AttachmentEntry {
                    platform: "linux-desktop".to_owned(),
                    scenario_id: "scen-00".to_owned(),
                    step_id: "step-01".to_owned(),
                    kind: "actual".to_owned(),
                    source_path: "a/actual.png".to_owned(),
                    publish_rel_path: "linux/scen-00/step-01/actual.png".to_owned(),
                    sha256: "a".repeat(64),
                    diff_ratio: 0.0,
                    ssim: 1.0,
                },
                AttachmentEntry {
                    platform: tricky,
                    scenario_id: "scen-01".to_owned(),
                    step_id: "step-02".to_owned(),
                    kind: "diff-heatmap".to_owned(),
                    source_path: "b/heatmap.png".to_owned(),
                    publish_rel_path: "linux/scen-01/step-02/diff-heatmap.png".to_owned(),
                    sha256: "b".repeat(64),
                    diff_ratio: -0.0,
                    ssim: 0.9912,
                },
            ],
        };
        let expected_rich = format!(
            "{}\n",
            serde_json::to_string_pretty(&rich).expect("serde rich")
        );
        assert_eq!(
            pr_summary_fast_json::encode_attachments_manifest_pretty(&rich),
            expected_rich.as_bytes()
        );
    }

    #[test]
    fn pr_report_summary_fast_parser_matches_serde_across_clean_changed_and_fallbacks() {
        use crate::a11y::A11yDiffReport;
        use crate::report::{ReportSummary, ScenarioReport, StepArtifacts, StepReport};
        use crate::scenario::ViewportSpec;
        use crate::visual_diff::{ChangeCluster, VisualDiffMetrics};

        let make_step = |idx: usize, changed: bool| StepReport {
            id: format!("step-{idx:02}"),
            index: idx,
            action: "snapshot".to_owned(),
            status: if changed { "failed" } else { "passed" }.to_owned(),
            visual_changed: changed,
            a11y_regressed: false,
            motion_regressed: false,
            visual: VisualDiffMetrics {
                baseline_exists: true,
                width: 1440,
                height: 900,
                diff_pixels: if changed { 250 } else { 0 },
                compared_pixels: 1_296_000,
                ignored_pixels: 0,
                diff_ratio: if changed { 0.0025 } else { 0.0 },
                ssim: if changed { 0.9912 } else { 1.0 },
                max_yiq_delta: if changed { 0.145 } else { 0.0 },
                anti_aliased_skipped: 0,
                change_clusters: if changed {
                    vec![ChangeCluster {
                        x: 10,
                        y: 20,
                        width: 30,
                        height: 40,
                        pixel_count: 250,
                        max_yiq_delta: 0.145,
                    }]
                } else {
                    Vec::new()
                },
                passed: !changed,
                max_diff_ratio_threshold: 0.001,
                min_ssim_threshold: 0.995,
            },
            a11y: A11yDiffReport {
                snapshot_id: format!("s{idx:02}"),
                node_count: 10,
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
                baseline_png: format!("s/step-{idx:02}/baseline.png"),
                actual_png: format!("s/step-{idx:02}/actual.png"),
                diff_heatmap_png: format!("s/step-{idx:02}/heatmap.png"),
                side_by_side_png: format!("s/step-{idx:02}/side.png"),
                baseline_a11y_json: None,
                actual_a11y_json: format!("s/step-{idx:02}/a11y.json"),
                actual_sha256: "0".repeat(64),
                baseline_sha256: None,
            },
            failure_reasons: if changed {
                vec!["visual diff".to_owned()]
            } else {
                Vec::new()
            },
        };

        let report = HarnessReport {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            harness_version: "0.1.0".to_owned(),
            platform: "linux-desktop".to_owned(),
            driver: "synthetic".to_owned(),
            git_sha: "abc".to_owned(),
            generated_at_utc: "2026-12-29T17:45:00Z".to_owned(),
            suite_name: "unit".to_owned(),
            passed: false,
            visual_changes_detected: true,
            a11y_regressions_detected: false,
            motion_regressions_detected: false,
            summary: ReportSummary {
                scenarios_total: 1,
                scenarios_passed: 0,
                scenarios_failed: 1,
                steps_total: 2,
                steps_passed: 1,
                steps_failed: 1,
                visual_diffs_count: 1,
                a11y_issues_count: 0,
                motion_issues_count: 0,
                min_ssim: 0.9912,
                max_diff_ratio: 0.0025,
            },
            html_report_path: "trace.html".to_owned(),
            scenarios: vec![ScenarioReport {
                id: "scen-00".to_owned(),
                name: "Scenario Zero".to_owned(),
                surface: "review-desk".to_owned(),
                theme: "dark".to_owned(),
                viewport: ViewportSpec::default(),
                passed: false,
                visual_changes_detected: true,
                a11y_regressions_detected: false,
                motion_regressions_detected: false,
                steps: vec![make_step(0, false), make_step(1, true)],
            }],
        };
        let pretty = serde_json::to_string_pretty(&report).expect("pretty report");
        let compact = serde_json::to_string(&report).expect("compact report");
        let dummy = Path::new("report.json");

        for payload in [pretty.as_str(), compact.as_str()] {
            let parsed =
                pr_summary_fast_json::try_parse_pr_report_fast(payload).expect("fast parse");
            assert_eq!(parsed.platform, "linux-desktop");
            assert_eq!(parsed.flags, [false, true, false, false]);
            assert_eq!(parsed.counts, [1, 0, 0]);
            assert_eq!(parsed.changed_steps.len(), 1);
            let st = parsed.changed_steps.first().expect("changed step");
            assert_eq!(st.step_id, "step-01");
            assert_eq!(st.clusters, 1);
            assert_eq!(st.diff_ratio.to_bits(), 0.0025_f64.to_bits());
            assert_eq!(st.ssim.to_bits(), 0.9912_f64.to_bits());
            assert_eq!(st.failure_reasons, vec!["visual diff".to_owned()]);
        }

        // Omitted optional ViewportSpec.scale_factor stays on fast path.
        let omitted_scale = pretty.replace(",\n        \"scale_factor\": 1.0", "");
        assert!(pr_summary_fast_json::try_parse_pr_report_fast(&omitted_scale).is_some());

        // Scientific notation falls back seamlessly to serde_json.
        let sci = pretty.replace("\"diff_ratio\": 0.0025", "\"diff_ratio\": 2.5e-3");
        assert!(pr_summary_fast_json::try_parse_pr_report_fast(&sci).is_none());
        let fb = parse_pr_report_summary(&sci, dummy).expect("sci fallback");
        assert_eq!(fb.changed_steps.len(), 1);

        // Malformed fields inside clean steps MUST fail closed identically to serde_json.
        for broken in [
            pretty.replace("\"width\": 1440", "\"width\": 99999999999"),
            pretty.replace("\"ssim\": 1.0", "\"ssim\": 1."),
            pretty.replace("\"passed\": true", "\"passed\": 1"),
            format!("{pretty} trailing"),
        ] {
            assert!(parse_pr_report_summary(&broken, dummy).is_err());
        }
    }
}
