//! Cross-platform PR summary Markdown generator and `attachments-manifest.json` builder.
//!
//! Produces concise, zero-noise GitHub PR visual-diff comments:
//! - When zero visual/a11y/motion regressions occur: outputs a single clean verification table
//!   with the sticky marker and zero noisy image embeds.
//! - When visual changes occur: emits a structured diff table + inline `<img>` previews
//!   (when `--image-base-url` is provided) OR graceful fork-safe artifact-link fallback when
//!   `--image-base-url` is omitted, plus exact `hpm-native-harness approve` instructions.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{HarnessError, HarnessResult};
use crate::image_io::file_sha256;
use crate::report::{HarnessReport, REPORT_SCHEMA_VERSION};
use crate::time::now_utc_rfc3339;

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

/// Read one or more platform `report.json` files and generate unified PR Markdown + manifest JSON.
pub fn build_pr_summary(
    report_paths: &[PathBuf],
    options: &PrSummaryOptions,
) -> HarnessResult<(String, AttachmentsManifest)> {
    let mut platforms = Vec::new();
    let mut attachments = Vec::new();
    let mut changed_views = Vec::new();

    let mut visual_changes_detected = false;
    let mut a11y_regressions_detected = false;
    let mut motion_regressions_detected = false;
    let mut any_failure = false;

    for rpath in report_paths {
        let raw = fs::read_to_string(rpath).map_err(|err| HarnessError::io(rpath, err))?;
        let report: HarnessReport = serde_json::from_str(&raw)
            .map_err(|err| HarnessError::json(format!("parsing '{}'", rpath.display()), err))?;
        let base_dir = rpath
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

        if report.visual_changes_detected {
            visual_changes_detected = true;
        }
        if report.a11y_regressions_detected {
            a11y_regressions_detected = true;
        }
        if report.motion_regressions_detected {
            motion_regressions_detected = true;
        }
        if !report.passed {
            any_failure = true;
        }

        platforms.push(PlatformSummaryEntry {
            platform: report.platform.clone(),
            driver: report.driver.clone(),
            passed: report.passed,
            visual_changes_detected: report.visual_changes_detected,
            visual_diffs_count: report.summary.visual_diffs_count,
            a11y_issues_count: report.summary.a11y_issues_count,
            motion_issues_count: report.summary.motion_issues_count,
            report_path: rpath.display().to_string(),
            html_report_path: base_dir
                .join(&report.html_report_path)
                .display()
                .to_string(),
        });

        for scenario in &report.scenarios {
            for step in &scenario.steps {
                if !(step.visual_changed || step.a11y_regressed || step.motion_regressed) {
                    continue;
                }

                let plat_slug = sanitize_slug(&report.platform);
                let scen_slug = sanitize_slug(&scenario.id);
                let step_slug = sanitize_slug(&step.id);

                let side_rel = format!("{plat_slug}/{scen_slug}/{step_slug}/side-by-side.png");
                let heat_rel = format!("{plat_slug}/{scen_slug}/{step_slug}/diff-heatmap.png");
                let base_rel = format!("{plat_slug}/{scen_slug}/{step_slug}/baseline.png");
                let act_rel = format!("{plat_slug}/{scen_slug}/{step_slug}/actual.png");

                if step.visual_changed {
                    let kinds = [
                        ("baseline", &step.artifacts.baseline_png, &base_rel),
                        ("actual", &step.artifacts.actual_png, &act_rel),
                        ("diff-heatmap", &step.artifacts.diff_heatmap_png, &heat_rel),
                        ("side-by-side", &step.artifacts.side_by_side_png, &side_rel),
                    ];
                    for (kind, rel_src, publish_rel) in kinds {
                        let full_src = base_dir.join(rel_src);
                        if full_src.exists() {
                            let sha256 = file_sha256(&full_src)?;
                            attachments.push(AttachmentEntry {
                                platform: report.platform.clone(),
                                scenario_id: scenario.id.clone(),
                                step_id: step.id.clone(),
                                kind: kind.to_owned(),
                                source_path: full_src.display().to_string(),
                                publish_rel_path: publish_rel.clone(),
                                sha256,
                                diff_ratio: step.visual.diff_ratio,
                                ssim: step.visual.ssim,
                            });
                        }
                    }
                }

                changed_views.push(ChangedStepView {
                    platform: report.platform.clone(),
                    scenario_id: scenario.id.clone(),
                    scenario_name: scenario.name.clone(),
                    step_id: step.id.clone(),
                    status: step.status.clone(),
                    diff_ratio: step.visual.diff_ratio,
                    ssim: step.visual.ssim,
                    clusters: step.visual.change_clusters.len(),
                    a11y_regressed: step.a11y_regressed,
                    motion_regressed: step.motion_regressed,
                    failure_reasons: step.failure_reasons.clone(),
                    side_by_side_rel: side_rel,
                    heatmap_rel: heat_rel,
                    baseline_rel: base_rel,
                    actual_rel: act_rel,
                });
            }
        }
    }

    let manifest = AttachmentsManifest {
        schema_version: REPORT_SCHEMA_VERSION.to_owned(),
        generated_at_utc: now_utc_rfc3339(),
        visual_changes_detected,
        a11y_regressions_detected,
        motion_regressions_detected,
        any_failure,
        platforms: platforms.clone(),
        attachments,
    };

    let markdown = render_pr_markdown(&platforms, &changed_views, &manifest, options);
    Ok((markdown, manifest))
}

fn render_pr_markdown(
    platforms: &[PlatformSummaryEntry],
    changed: &[ChangedStepView],
    manifest: &AttachmentsManifest,
    options: &PrSummaryOptions,
) -> String {
    use std::fmt::Write as _;

    let mut md = String::new();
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
            let sbs_url = format!("{base_url}/{}", c.side_by_side_rel);
            let heat_url = format!("{base_url}/{}", c.heatmap_rel);
            let base_url_img = format!("{base_url}/{}", c.baseline_rel);
            let act_url_img = format!("{base_url}/{}", c.actual_rel);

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
                "\n<img src=\"{sbs_url}\" alt=\"{} {} side-by-side diff\" width=\"960\" />\n",
                c.scenario_id, c.step_id
            );
            let _ = writeln!(
                md,
                "[Baseline]({base_url_img}) · [Actual]({act_url_img}) · [Heatmap]({heat_url}) · [Side-by-Side]({sbs_url})\n"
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
    let json = serde_json::to_string_pretty(manifest)
        .map_err(|err| HarnessError::json("serializing attachments manifest", err))?;
    fs::write(out_manifest, format!("{json}\n"))
        .map_err(|err| HarnessError::io(out_manifest, err))?;
    Ok(())
}
