//! End-to-end execution orchestrator for `doctor`, `run`, `diff`, `approve`, and `pr-summary`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::Path;

use crate::a11y::{A11yAuditConfig, A11yTree, diff_and_audit_a11y};
use crate::cli::{ApproveArgs, DiffArgs, DoctorArgs, OutputFormat, PrSummaryArgs, RunArgs};
use crate::doctor::{format_doctor_human, run_doctor};
use crate::driver::PlatformDriver;
use crate::error::{HarnessError, HarnessExitCode, HarnessResult};
use crate::html_report::{EmbeddedStepImages, write_offline_html_report_with_images};
use crate::image_io::{PixelRect, RgbaImage, bytes_sha256};
use crate::motion::evaluate_motion;
use crate::pr_summary::{PrSummaryOptions, build_pr_summary, write_pr_summary_files};
use crate::report::{
    GoldenEntry, GoldenManifest, HarnessReport, REPORT_SCHEMA_VERSION, ReportSummary,
    ScenarioReport, StepArtifacts, StepReport, approve_from_report,
};
use crate::scenario::{StepAction, ThemeMode, ViewportSpec, load_suite};
use crate::time::now_utc_rfc3339;
use crate::visual_diff::{VisualDiffConfig, compare_images};

/// Execute `hpm-native-harness doctor`.
pub fn execute_doctor(args: &DoctorArgs) -> HarnessResult<HarnessExitCode> {
    let report = run_doctor(args.platform);
    match args.format {
        OutputFormat::Human => write_stdout(&format_doctor_human(&report))?,
        OutputFormat::Json => {
            let json = serde_json::to_string_pretty(&report)
                .map_err(|err| HarnessError::json("serializing doctor report", err))?;
            write_stdout(&format!("{json}\n"))?;
        }
    }
    if args.strict && !report.requested_platform_ready {
        Ok(HarnessExitCode::RuntimeError)
    } else {
        Ok(HarnessExitCode::Pass)
    }
}

/// Execute `hpm-native-harness run`.
pub fn execute_run(args: &RunArgs) -> HarnessResult<HarnessExitCode> {
    let suite = load_suite(&args.suite)?;
    fs::create_dir_all(&args.out).map_err(|err| HarnessError::io(&args.out, err))?;

    let platform_label = args
        .platform_label
        .clone()
        .unwrap_or_else(|| args.driver.default_platform_label().to_owned());
    let git_sha = args
        .git_sha
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "local".to_owned());

    let mut driver = PlatformDriver::for_kind(args.driver, args.inject_fault);
    let mut golden_manifest = GoldenManifest::load_or_empty(&args.goldens)?;

    let mut scenario_reports = Vec::new();
    let mut embedded_images: BTreeMap<String, EmbeddedStepImages> = BTreeMap::new();
    let mut missing_golden_seen = false;
    let mut regression_seen = false;

    let mut steps_total = 0_usize;
    let mut steps_passed = 0_usize;
    let mut steps_failed = 0_usize;
    let mut visual_diffs_count = 0_usize;
    let mut a11y_issues_count = 0_usize;
    let mut motion_issues_count = 0_usize;
    let mut min_ssim = 1.0_f64;
    let mut max_diff_ratio = 0.0_f64;

    for scenario in &suite.scenarios {
        let scenario_work = args.out.join("work").join(&scenario.id);
        fs::create_dir_all(&scenario_work).map_err(|err| HarnessError::io(&scenario_work, err))?;

        let _prep_trace = driver.prepare_scenario(scenario, &scenario_work)?;
        let mut step_reports = Vec::new();
        let mut scen_visual_changed = false;
        let mut scen_a11y_regressed = false;
        let mut scen_motion_regressed = false;
        let mut scen_passed = true;

        for (step_idx, step) in scenario.steps.iter().enumerate() {
            steps_total = steps_total.saturating_add(1);
            let step_dir_rel = format!("artifacts/{}/{step_idx:02}-{}", scenario.id, step.id);
            let step_dir = args.out.join(&step_dir_rel);
            fs::create_dir_all(&step_dir).map_err(|err| HarnessError::io(&step_dir, err))?;

            let obs = driver.execute_step(scenario, &step.action, &step_dir)?;

            // Golden baseline lookup or live update
            let golden_rel_dir = format!("{}/{}", scenario.id, step.id);
            let golden_png_rel = format!("{golden_rel_dir}/baseline.png");
            let golden_a11y_rel = format!("{golden_rel_dir}/a11y.json");
            let golden_png_path = args.goldens.join(&golden_png_rel);
            let golden_a11y_path = args.goldens.join(&golden_a11y_rel);
            let golden_loc = GoldenLocation {
                rel_dir: &golden_rel_dir,
                png_rel: &golden_png_rel,
                a11y_rel: &golden_a11y_rel,
                png_path: &golden_png_path,
                a11y_path: &golden_a11y_path,
            };

            let (baseline_img, baseline_sha256, baseline_a11y) = load_or_update_golden(
                args.update_goldens,
                &obs.screenshot,
                &obs.a11y,
                golden_loc,
                &mut golden_manifest,
            )?;

            let vcfg = VisualDiffConfig {
                max_diff_ratio: step.assertions.max_diff_ratio,
                min_ssim: step.assertions.min_ssim,
                yiq_threshold: step.assertions.yiq_threshold,
                ignore_rects: step.assertions.ignore_rects.clone(),
                detect_anti_aliasing: true,
            };
            let vdiff = compare_images(baseline_img.as_ref(), &obs.screenshot, &vcfg)?;
            let encoded_pngs = vdiff.write_artifacts_encoded(&step_dir)?;
            let actual_sha256 = bytes_sha256(&encoded_pngs.actual_png);
            embedded_images.insert(
                format!("{}/{}", scenario.id, step.id),
                EmbeddedStepImages::from_encoded_artifacts(&encoded_pngs),
            );

            // Persist a11y JSONs
            let actual_a11y_path = step_dir.join("a11y-actual.json");
            let actual_a11y_json = serde_json::to_string_pretty(&obs.a11y)
                .map_err(|err| HarnessError::json("serializing actual a11y", err))?;
            fs::write(&actual_a11y_path, format!("{actual_a11y_json}\n"))
                .map_err(|err| HarnessError::io(&actual_a11y_path, err))?;

            let baseline_a11y_rel_artifact = if let Some(ref ba) = baseline_a11y {
                let bp = step_dir.join("a11y-baseline.json");
                let bjson = serde_json::to_string_pretty(ba)
                    .map_err(|err| HarnessError::json("serializing baseline a11y", err))?;
                fs::write(&bp, format!("{bjson}\n")).map_err(|err| HarnessError::io(&bp, err))?;
                Some(format!("{step_dir_rel}/a11y-baseline.json"))
            } else {
                None
            };

            let audit_platform = step.assertions.audit_platform.unwrap_or(args.driver);
            let mut audit_cfg = A11yAuditConfig::for_platform(audit_platform);
            audit_cfg.max_layout_shift_px = step.assertions.max_layout_shift_px;
            let a11y_report = diff_and_audit_a11y(baseline_a11y.as_ref(), &obs.a11y, &audit_cfg);

            let motion_report = match (&step.action, &obs.motion_frames) {
                (StepAction::CaptureMotion { budget, .. }, Some(frames)) => {
                    Some(evaluate_motion(frames, budget))
                }
                _ => None,
            };

            // Evaluate step-level declarative & quantitative assertions
            let mut failure_reasons = Vec::new();
            let mut missing_golden_step = false;
            if !vdiff.metrics.baseline_exists {
                missing_golden_step = true;
                missing_golden_seen = true;
                failure_reasons.push(format!(
                    "missing golden baseline '{}'",
                    golden_png_path.display()
                ));
            } else if !vdiff.metrics.passed {
                failure_reasons.push(format!(
                    "visual regression: diff_ratio={:.4}% (max {:.4}%), ssim={:.4} (min {:.4}), clusters={}",
                    vdiff.metrics.diff_ratio * 100.0,
                    vdiff.metrics.max_diff_ratio_threshold * 100.0,
                    vdiff.metrics.ssim,
                    vdiff.metrics.min_ssim_threshold,
                    vdiff.metrics.change_clusters.len()
                ));
            }

            if !a11y_report.passed {
                if !a11y_report.added_keys.is_empty() || !a11y_report.removed_keys.is_empty() {
                    failure_reasons.push(format!(
                        "a11y tree structure changed: +{} added, -{} removed",
                        a11y_report.added_nodes, a11y_report.removed_nodes
                    ));
                }
                for ch in &a11y_report.node_changes {
                    failure_reasons.push(format!(
                        "a11y '{}' {} mutated: '{}' -> '{}'",
                        ch.stable_key, ch.field, ch.before, ch.after
                    ));
                }
                for sh in &a11y_report.layout_shifts {
                    failure_reasons.push(format!(
                        "layout shift on '{}' ({}): {:.1}px > {:.1}px",
                        sh.stable_key,
                        sh.label,
                        sh.max_delta_px,
                        step.assertions.max_layout_shift_px
                    ));
                }
                for tv in &a11y_report.touch_target_violations {
                    failure_reasons.push(format!(
                        "touch target '{}' ({}) is {:.0}x{:.0} < min {:.0}",
                        tv.stable_key, tv.label, tv.width, tv.height, tv.required_min_px
                    ));
                }
                for cv in &a11y_report.contrast_violations {
                    failure_reasons.push(format!(
                        "contrast violation on '{}': {:.2}:1 < {:.1}:1 ({} on {})",
                        cv.stable_key,
                        cv.contrast_ratio,
                        cv.required_ratio,
                        cv.foreground_hex,
                        cv.background_hex
                    ));
                }
                for dv in &a11y_report.duplicate_label_violations {
                    failure_reasons.push(format!(
                        "duplicate interactive {} label '{}' ({}x)",
                        dv.role, dv.label, dv.occurrences
                    ));
                }
            }

            // Declarative presence & enabled state assertions
            let mut semantic_assert_failed = false;
            for query in &step.assertions.expect_present {
                if obs.a11y.find_by_query(query).is_empty() {
                    semantic_assert_failed = true;
                    failure_reasons.push(format!(
                        "expected accessibility element matching '{query}' not found"
                    ));
                }
            }
            for exp in &step.assertions.expect_enabled {
                let found = obs.a11y.find_by_query(&exp.target);
                match found.first() {
                    None => {
                        semantic_assert_failed = true;
                        failure_reasons.push(format!(
                            "expected element '{}' for enabled={} check not found",
                            exp.target, exp.enabled
                        ));
                    }
                    Some(node) if node.state.enabled != exp.enabled => {
                        semantic_assert_failed = true;
                        failure_reasons.push(format!(
                            "element '{}' expected enabled={}, observed enabled={}",
                            exp.target, exp.enabled, node.state.enabled
                        ));
                    }
                    Some(_) => {}
                }
            }

            let motion_regressed = motion_report.as_ref().is_some_and(|m| !m.passed);
            if let Some(ref mr) = motion_report {
                for v in &mr.violations {
                    failure_reasons.push(format!("motion: {v}"));
                }
            }

            let visual_changed = !vdiff.metrics.passed;
            let a11y_regressed = !a11y_report.passed || semantic_assert_failed;
            let current_step_ok = failure_reasons.is_empty();

            if visual_changed {
                visual_diffs_count = visual_diffs_count.saturating_add(1);
                scen_visual_changed = true;
            }
            if a11y_regressed {
                a11y_issues_count = a11y_issues_count.saturating_add(1);
                scen_a11y_regressed = true;
            }
            if motion_regressed {
                motion_issues_count = motion_issues_count.saturating_add(1);
                scen_motion_regressed = true;
            }
            if vdiff.metrics.ssim < min_ssim {
                min_ssim = vdiff.metrics.ssim;
            }
            if vdiff.metrics.diff_ratio > max_diff_ratio {
                max_diff_ratio = vdiff.metrics.diff_ratio;
            }

            let status = if current_step_ok {
                steps_passed = steps_passed.saturating_add(1);
                "passed"
            } else if missing_golden_step && !a11y_regressed && !motion_regressed {
                steps_failed = steps_failed.saturating_add(1);
                scen_passed = false;
                "missing-golden"
            } else {
                steps_failed = steps_failed.saturating_add(1);
                scen_passed = false;
                regression_seen = true;
                "failed"
            };

            step_reports.push(StepReport {
                id: step.id.clone(),
                index: step_idx,
                action: action_label(&step.action).to_owned(),
                status: status.to_owned(),
                visual_changed,
                a11y_regressed,
                motion_regressed,
                visual: vdiff.metrics,
                a11y: a11y_report,
                motion: motion_report,
                artifacts: StepArtifacts {
                    baseline_png: format!("{step_dir_rel}/baseline.png"),
                    actual_png: format!("{step_dir_rel}/actual.png"),
                    diff_heatmap_png: format!("{step_dir_rel}/diff-heatmap.png"),
                    side_by_side_png: format!("{step_dir_rel}/side-by-side.png"),
                    baseline_a11y_json: baseline_a11y_rel_artifact,
                    actual_a11y_json: format!("{step_dir_rel}/a11y-actual.json"),
                    actual_sha256,
                    baseline_sha256,
                },
                failure_reasons,
            });
        }

        driver.teardown_scenario(scenario)?;
        let theme_str = match scenario.env.theme {
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
        };
        scenario_reports.push(ScenarioReport {
            id: scenario.id.clone(),
            name: scenario.name.clone(),
            surface: scenario.surface.clone(),
            theme: theme_str.to_owned(),
            viewport: scenario.viewport,
            passed: scen_passed,
            visual_changes_detected: scen_visual_changed,
            a11y_regressions_detected: scen_a11y_regressed,
            motion_regressions_detected: scen_motion_regressed,
            steps: step_reports,
        });

        if args.fail_fast && !scen_passed {
            break;
        }
    }

    if args.update_goldens {
        golden_manifest.save(&args.goldens)?;
    }

    let scenarios_total = scenario_reports.len();
    let scenarios_passed = scenario_reports.iter().filter(|s| s.passed).count();
    let scenarios_failed = scenarios_total.saturating_sub(scenarios_passed);
    let passed = scenarios_failed == 0;

    let report = HarnessReport {
        schema_version: REPORT_SCHEMA_VERSION.to_owned(),
        harness_version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: platform_label,
        driver: args.driver.as_str().to_owned(),
        git_sha,
        generated_at_utc: now_utc_rfc3339(),
        suite_name: suite.suite_name,
        passed,
        visual_changes_detected: visual_diffs_count > 0,
        a11y_regressions_detected: a11y_issues_count > 0,
        motion_regressions_detected: motion_issues_count > 0,
        summary: ReportSummary {
            scenarios_total,
            scenarios_passed,
            scenarios_failed,
            steps_total,
            steps_passed,
            steps_failed,
            visual_diffs_count,
            a11y_issues_count,
            motion_issues_count,
            min_ssim,
            max_diff_ratio,
        },
        html_report_path: "trace.html".to_owned(),
        scenarios: scenario_reports,
    };

    let report_path = args.out.join("report.json");
    let report_json = serde_json::to_string_pretty(&report)
        .map_err(|err| HarnessError::json("serializing report.json", err))?;
    fs::write(&report_path, format!("{report_json}\n"))
        .map_err(|err| HarnessError::io(&report_path, err))?;

    let trace_path = args.out.join("trace.html");
    write_offline_html_report_with_images(&report, &args.out, &trace_path, embedded_images)?;

    match args.format {
        OutputFormat::Human => {
            write_stdout(&format_run_human(&report, &report_path, &trace_path))?;
        }
        OutputFormat::Json => {
            write_stdout(&format!("{report_json}\n"))?;
        }
    }

    if passed {
        Ok(HarnessExitCode::Pass)
    } else if regression_seen {
        Ok(HarnessExitCode::Regression)
    } else if missing_golden_seen {
        Ok(HarnessExitCode::MissingGolden)
    } else {
        Ok(HarnessExitCode::Regression)
    }
}

/// Execute `hpm-native-harness diff`.
pub fn execute_diff(args: &DiffArgs) -> HarnessResult<HarnessExitCode> {
    fs::create_dir_all(&args.out).map_err(|err| HarnessError::io(&args.out, err))?;
    let base_img = RgbaImage::load_png(&args.baseline)?;
    let act_img = RgbaImage::load_png(&args.actual)?;

    let mut ignore_rects = Vec::with_capacity(args.ignore_rects.len());
    for raw in &args.ignore_rects {
        ignore_rects.push(PixelRect::parse_csv(raw)?);
    }

    let vcfg = VisualDiffConfig {
        max_diff_ratio: args.max_diff_ratio,
        min_ssim: args.min_ssim,
        yiq_threshold: args.yiq_threshold,
        ignore_rects,
        detect_anti_aliasing: true,
    };
    let vdiff = compare_images(Some(&base_img), &act_img, &vcfg)?;
    let encoded_pngs = vdiff.write_artifacts_encoded(&args.out)?;
    let actual_sha256 = bytes_sha256(&encoded_pngs.actual_png);
    let baseline_sha256 = Some(bytes_sha256(&encoded_pngs.baseline_png));
    let mut embedded_images = BTreeMap::new();
    embedded_images.insert(
        "standalone-diff/compare".to_owned(),
        EmbeddedStepImages::from_encoded_artifacts(&encoded_pngs),
    );

    let base_a11y = load_optional_a11y(args.baseline_a11y.as_deref())?;
    let act_a11y = load_optional_a11y(args.actual_a11y.as_deref())?.unwrap_or_else(|| A11yTree {
        snapshot_id: "s00000001".to_owned(),
        platform: args.platform.as_str().to_owned(),
        viewport_width: f64::from(act_img.width()),
        viewport_height: f64::from(act_img.height()),
        nodes: Vec::new(),
    });
    let mut audit_cfg = A11yAuditConfig::for_platform(args.platform);
    audit_cfg.max_layout_shift_px = args.max_layout_shift_px;
    let a11y_rep = diff_and_audit_a11y(base_a11y.as_ref(), &act_a11y, &audit_cfg);

    let actual_a11y_path = args.out.join("a11y-actual.json");
    let a11y_str = serde_json::to_string_pretty(&act_a11y)
        .map_err(|err| HarnessError::json("serializing actual a11y", err))?;
    fs::write(&actual_a11y_path, format!("{a11y_str}\n"))
        .map_err(|err| HarnessError::io(&actual_a11y_path, err))?;

    let passed = vdiff.metrics.passed && a11y_rep.passed;
    let mut reasons = Vec::new();
    if !vdiff.metrics.passed {
        reasons.push(format!(
            "visual diff exceeded threshold: {:.4}% (max {:.4}%), ssim {:.4} (min {:.4})",
            vdiff.metrics.diff_ratio * 100.0,
            args.max_diff_ratio * 100.0,
            vdiff.metrics.ssim,
            args.min_ssim
        ));
    }
    if !a11y_rep.passed {
        reasons.push(format!(
            "a11y/layout regression: +{} -{} ~{}, shifts={}, targets={}, contrast={}",
            a11y_rep.added_nodes,
            a11y_rep.removed_nodes,
            a11y_rep.changed_nodes,
            a11y_rep.layout_shifts.len(),
            a11y_rep.touch_target_violations.len(),
            a11y_rep.contrast_violations.len()
        ));
    }

    let report = HarnessReport {
        schema_version: REPORT_SCHEMA_VERSION.to_owned(),
        harness_version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: args.platform.default_platform_label().to_owned(),
        driver: args.platform.as_str().to_owned(),
        git_sha: "standalone-diff".to_owned(),
        generated_at_utc: now_utc_rfc3339(),
        suite_name: "standalone-diff".to_owned(),
        passed,
        visual_changes_detected: !vdiff.metrics.passed,
        a11y_regressions_detected: !a11y_rep.passed,
        motion_regressions_detected: false,
        summary: ReportSummary {
            scenarios_total: 1,
            scenarios_passed: usize::from(passed),
            scenarios_failed: usize::from(!passed),
            steps_total: 1,
            steps_passed: usize::from(passed),
            steps_failed: usize::from(!passed),
            visual_diffs_count: usize::from(!vdiff.metrics.passed),
            a11y_issues_count: usize::from(!a11y_rep.passed),
            motion_issues_count: 0,
            min_ssim: vdiff.metrics.ssim,
            max_diff_ratio: vdiff.metrics.diff_ratio,
        },
        html_report_path: "trace.html".to_owned(),
        scenarios: vec![ScenarioReport {
            id: "standalone-diff".to_owned(),
            name: "Standalone Perceptual & Semantic Diff".to_owned(),
            surface: "standalone".to_owned(),
            theme: "unknown".to_owned(),
            viewport: ViewportSpec {
                width: vdiff.metrics.width,
                height: vdiff.metrics.height,
                scale_factor: 1.0,
            },
            passed,
            visual_changes_detected: !vdiff.metrics.passed,
            a11y_regressions_detected: !a11y_rep.passed,
            motion_regressions_detected: false,
            steps: vec![StepReport {
                id: "compare".to_owned(),
                index: 0,
                action: "diff".to_owned(),
                status: if passed { "passed" } else { "failed" }.to_owned(),
                visual_changed: !vdiff.metrics.passed,
                a11y_regressed: !a11y_rep.passed,
                motion_regressed: false,
                visual: vdiff.metrics,
                a11y: a11y_rep,
                motion: None,
                artifacts: StepArtifacts {
                    baseline_png: "baseline.png".to_owned(),
                    actual_png: "actual.png".to_owned(),
                    diff_heatmap_png: "diff-heatmap.png".to_owned(),
                    side_by_side_png: "side-by-side.png".to_owned(),
                    baseline_a11y_json: None,
                    actual_a11y_json: "a11y-actual.json".to_owned(),
                    actual_sha256,
                    baseline_sha256,
                },
                failure_reasons: reasons,
            }],
        }],
    };

    let diff_json_path = args.out.join("diff.json");
    let json = serde_json::to_string_pretty(&report)
        .map_err(|err| HarnessError::json("serializing diff.json", err))?;
    fs::write(&diff_json_path, format!("{json}\n"))
        .map_err(|err| HarnessError::io(&diff_json_path, err))?;

    let trace_path = args.out.join("trace.html");
    write_offline_html_report_with_images(&report, &args.out, &trace_path, embedded_images)?;

    match args.format {
        OutputFormat::Human => {
            write_stdout(&format_run_human(&report, &diff_json_path, &trace_path))?;
        }
        OutputFormat::Json => write_stdout(&format!("{json}\n"))?,
    }

    Ok(if passed {
        HarnessExitCode::Pass
    } else {
        HarnessExitCode::Regression
    })
}

/// Execute `hpm-native-harness approve`.
pub fn execute_approve(args: &ApproveArgs) -> HarnessResult<HarnessExitCode> {
    let outcome = approve_from_report(
        &args.report,
        &args.goldens,
        &args.scenarios,
        &args.steps,
        args.dry_run,
    )?;
    match args.format {
        OutputFormat::Human => {
            use std::fmt::Write as _;

            let mode = if outcome.dry_run {
                "DRY-RUN"
            } else {
                "APPROVED"
            };
            let mut out = format!(
                "[{mode}] {} golden(s) -> {}\n",
                outcome.updated_count, outcome.manifest_path
            );
            for k in &outcome.approved_keys {
                let _ = writeln!(out, "  - {k}");
            }
            write_stdout(&out)?;
        }
        OutputFormat::Json => {
            let json = serde_json::to_string_pretty(&outcome)
                .map_err(|err| HarnessError::json("serializing approve outcome", err))?;
            write_stdout(&format!("{json}\n"))?;
        }
    }
    Ok(HarnessExitCode::Pass)
}

/// Execute `hpm-native-harness pr-summary`.
pub fn execute_pr_summary(args: &PrSummaryArgs) -> HarnessResult<HarnessExitCode> {
    let opts = PrSummaryOptions {
        image_base_url: args.image_base_url.clone(),
        run_url: args.run_url.clone(),
        comment_marker: args.comment_marker.clone(),
        max_inline_diffs: args.max_inline_diffs,
    };
    let (markdown, manifest) = build_pr_summary(&args.reports, &opts)?;
    write_pr_summary_files(&args.out_md, &args.out_manifest, &markdown, &manifest)?;

    write_stdout(&format!(
        "pr-summary written: md='{}', manifest='{}', visual_changes={}, attachments={}\n",
        args.out_md.display(),
        args.out_manifest.display(),
        manifest.visual_changes_detected,
        manifest.attachments.len()
    ))?;

    if args.fail_on_diff && manifest.any_failure {
        Ok(HarnessExitCode::Regression)
    } else {
        Ok(HarnessExitCode::Pass)
    }
}

#[derive(Clone, Copy)]
struct GoldenLocation<'a> {
    rel_dir: &'a str,
    png_rel: &'a str,
    a11y_rel: &'a str,
    png_path: &'a Path,
    a11y_path: &'a Path,
}

fn load_or_update_golden(
    update_goldens: bool,
    screenshot: &RgbaImage,
    a11y: &A11yTree,
    loc: GoldenLocation<'_>,
    golden_manifest: &mut GoldenManifest,
) -> HarnessResult<(Option<RgbaImage>, Option<String>, Option<A11yTree>)> {
    if update_goldens {
        if let Some(parent) = loc.png_path.parent() {
            fs::create_dir_all(parent).map_err(|err| HarnessError::io(parent, err))?;
        }
        let golden_png_bytes = screenshot.encode_png_bytes()?;
        fs::write(loc.png_path, &golden_png_bytes)
            .map_err(|err| HarnessError::io(loc.png_path, err))?;
        let a11y_str = serde_json::to_string_pretty(a11y)
            .map_err(|err| HarnessError::json("serializing golden a11y", err))?;
        let golden_a11y_payload = format!("{a11y_str}\n");
        fs::write(loc.a11y_path, &golden_a11y_payload)
            .map_err(|err| HarnessError::io(loc.a11y_path, err))?;

        let png_sha256 = bytes_sha256(&golden_png_bytes);
        let a11y_sha256 = bytes_sha256(golden_a11y_payload.as_bytes());
        golden_manifest.entries.insert(
            loc.rel_dir.to_owned(),
            GoldenEntry {
                png_path: loc.png_rel.to_owned(),
                png_sha256: png_sha256.clone(),
                a11y_path: loc.a11y_rel.to_owned(),
                a11y_sha256,
            },
        );
        return Ok((
            Some(screenshot.clone()),
            Some(png_sha256),
            Some(a11y.clone()),
        ));
    }

    let (baseline_img, baseline_sha256) = match fs::read(loc.png_path) {
        Ok(bytes) => {
            let decoded = RgbaImage::decode_png_bytes(&bytes, loc.png_path)?;
            let sha = bytes_sha256(&bytes);
            (Some(decoded), Some(sha))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(err) => return Err(HarnessError::io(loc.png_path, err)),
    };

    let baseline_a11y = match fs::read_to_string(loc.a11y_path) {
        Ok(raw) => Some(serde_json::from_str(&raw).map_err(|err| {
            HarnessError::json(
                format!("parsing golden a11y '{}'", loc.a11y_path.display()),
                err,
            )
        })?),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(HarnessError::io(loc.a11y_path, err)),
    };

    Ok((baseline_img, baseline_sha256, baseline_a11y))
}

fn load_optional_a11y(path: Option<&Path>) -> HarnessResult<Option<A11yTree>> {
    let Some(p) = path else {
        return Ok(None);
    };
    let raw = fs::read_to_string(p).map_err(|err| HarnessError::io(p, err))?;
    let tree: A11yTree = serde_json::from_str(&raw)
        .map_err(|err| HarnessError::json(format!("parsing '{}'", p.display()), err))?;
    Ok(Some(tree))
}

const fn action_label(action: &StepAction) -> &'static str {
    match action {
        StepAction::Snapshot => "snapshot",
        StepAction::Click { .. } => "click",
        StepAction::SetValue { .. } => "set-value",
        StepAction::DeepLink { .. } => "deep-link",
        StepAction::PushNotification { .. } => "push-notification",
        StepAction::CaptureMotion { .. } => "capture-motion",
        StepAction::SetEnvironment { .. } => "set-environment",
    }
}

fn format_run_human(report: &HarnessReport, report_path: &Path, trace_path: &Path) -> String {
    use std::fmt::Write as _;

    let status = if report.passed { "PASS" } else { "FAIL" };
    let mut out = format!(
        "[{status}] suite='{}' platform='{}' driver='{}' steps={}/{} visual_diffs={} a11y_issues={} motion_issues={} min_ssim={:.4}\n",
        report.suite_name,
        report.platform,
        report.driver,
        report.summary.steps_passed,
        report.summary.steps_total,
        report.summary.visual_diffs_count,
        report.summary.a11y_issues_count,
        report.summary.motion_issues_count,
        report.summary.min_ssim
    );
    for scen in &report.scenarios {
        for step in &scen.steps {
            if !step.failure_reasons.is_empty() {
                let _ = writeln!(out, "  FAIL {}/{}:", scen.id, step.id);
                for reason in &step.failure_reasons {
                    let _ = writeln!(out, "    - {reason}");
                }
            }
        }
    }
    let _ = writeln!(
        out,
        "  report: {}\n  trace:  {}",
        report_path.display(),
        trace_path.display()
    );
    out
}

fn write_stdout(text: &str) -> HarnessResult<()> {
    let mut handle = std::io::stdout().lock();
    handle.write_all(text.as_bytes())?;
    handle.flush()?;
    Ok(())
}
