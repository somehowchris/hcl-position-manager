//! End-to-end integration tests for `hpm-native-harness`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use hpm_native_harness::cli::{
    ApproveArgs, Cli, Command, DiffArgs, DoctorArgs, DoctorPlatform, DriverKind, FaultInjection,
    OutputFormat, PrSummaryArgs, RunArgs,
};
use hpm_native_harness::error::HarnessExitCode;
use hpm_native_harness::image_io::{PixelRect, Rgba, RgbaImage};
use hpm_native_harness::pr_summary::AttachmentsManifest;
use hpm_native_harness::report::{GoldenManifest, HarnessReport};
use hpm_native_harness::run_cli;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn default_suite() -> PathBuf {
    manifest_dir().join("fixtures/suites/glacier-core.toml")
}

fn committed_goldens() -> PathBuf {
    manifest_dir().join("fixtures/goldens")
}

fn make_run_args(
    goldens: PathBuf,
    out: PathBuf,
    platform_label: &str,
    fault: FaultInjection,
    update_goldens: bool,
) -> RunArgs {
    RunArgs {
        suite: default_suite(),
        driver: DriverKind::Synthetic,
        platform_label: Some(platform_label.to_owned()),
        goldens,
        out,
        update_goldens,
        inject_fault: fault,
        git_sha: Some("test-sha-123456".to_owned()),
        fail_fast: false,
        format: OutputFormat::Json,
    }
}

fn read_report(dir: &Path) -> HarnessReport {
    let raw = fs::read_to_string(dir.join("report.json")).expect("report.json exists");
    serde_json::from_str(&raw).expect("valid report.json")
}

#[test]
fn clean_run_against_committed_goldens_passes_and_emits_offline_trace() {
    let tmp = TempDir::new().expect("tempdir");
    let out = tmp.path().join("clean-run");

    let code = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            out.clone(),
            "linux-desktop",
            FaultInjection::None,
            false,
        )),
    })
    .expect("run executes");

    assert_eq!(code, HarnessExitCode::Pass);
    let report = read_report(&out);
    assert_eq!(report.schema_version, "1.0.0");
    assert!(report.passed);
    assert!(!report.visual_changes_detected);
    assert!(!report.a11y_regressions_detected);
    assert!(!report.motion_regressions_detected);
    assert_eq!(report.summary.scenarios_total, 3);
    assert_eq!(report.summary.steps_total, 6);
    assert_eq!(report.summary.steps_passed, 6);

    // Verify all 4 PNGs exist per step and offline trace.html has zero CDN links
    for scen in &report.scenarios {
        for step in &scen.steps {
            for rel in [
                &step.artifacts.baseline_png,
                &step.artifacts.actual_png,
                &step.artifacts.diff_heatmap_png,
                &step.artifacts.side_by_side_png,
            ] {
                let p = out.join(rel);
                assert!(p.is_file(), "missing PNG artifact {}", p.display());
                let loaded = RgbaImage::load_png(&p).expect("valid PNG decode");
                assert!(loaded.width() > 0 && loaded.height() > 0);
            }
        }
    }

    let html = fs::read_to_string(out.join("trace.html")).expect("trace.html exists");
    assert!(html.contains("data:image/png;base64,"));
    assert!(!html.contains("https://cdn."));
    assert!(!html.contains("http://"));
}

#[test]
fn injected_faults_catch_visual_a11y_target_and_motion_regressions() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Visual shift catches both perceptual pixel diff and layout shift
    let shift_out = tmp.path().join("fault-shift");
    let shift_code = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            shift_out.clone(),
            "linux-desktop",
            FaultInjection::VisualShift,
            false,
        )),
    })
    .expect("run executes");
    assert_eq!(shift_code, HarnessExitCode::Regression);
    let shift_rep = read_report(&shift_out);
    assert!(shift_rep.visual_changes_detected);
    assert!(shift_rep.a11y_regressions_detected);

    // 2. Color drift catches perceptual YIQ/SSIM degradation
    let color_out = tmp.path().join("fault-color");
    let color_code = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            color_out.clone(),
            "macos-desktop",
            FaultInjection::ColorDrift,
            false,
        )),
    })
    .expect("run executes");
    assert_eq!(color_code, HarnessExitCode::Regression);
    let color_rep = read_report(&color_out);
    assert!(color_rep.visual_changes_detected);

    // 3. A11y label mutation catches semantic delta
    let a11y_out = tmp.path().join("fault-a11y-label");
    let a11y_code = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            a11y_out.clone(),
            "linux-desktop",
            FaultInjection::A11yLabel,
            false,
        )),
    })
    .expect("run executes");
    assert_eq!(a11y_code, HarnessExitCode::Regression);
    let a11y_rep = read_report(&a11y_out);
    assert!(a11y_rep.a11y_regressions_detected);

    // 4. Touch-target regression catches 44pt iOS/watchOS & 24px desktop violations
    let target_out = tmp.path().join("fault-target");
    let target_code = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            target_out.clone(),
            "ios-simulator",
            FaultInjection::A11yTargetSize,
            false,
        )),
    })
    .expect("run executes");
    assert_eq!(target_code, HarnessExitCode::Regression);
    let target_rep = read_report(&target_out);
    assert!(target_rep.a11y_regressions_detected);

    // 5. Frame jank catches dropped animation frames
    let jank_out = tmp.path().join("fault-jank");
    let jank_code = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            jank_out.clone(),
            "ios-simulator",
            FaultInjection::FrameJank,
            false,
        )),
    })
    .expect("run executes");
    assert_eq!(jank_code, HarnessExitCode::Regression);
    let jank_rep = read_report(&jank_out);
    assert!(jank_rep.motion_regressions_detected);

    // 6. Combined fault mode triggers visual + a11y + motion simultaneously
    let all_out = tmp.path().join("fault-all");
    let all_code = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            all_out.clone(),
            "windows-desktop",
            FaultInjection::All,
            false,
        )),
    })
    .expect("run executes");
    assert_eq!(all_code, HarnessExitCode::Regression);
    let all_rep = read_report(&all_out);
    assert!(all_rep.visual_changes_detected);
    assert!(all_rep.a11y_regressions_detected);
    assert!(all_rep.motion_regressions_detected);
}

#[test]
fn missing_golden_exits_3_and_approve_restores_green_manifest() {
    let tmp = TempDir::new().expect("tempdir");
    let fresh_goldens = tmp.path().join("goldens");
    let first_out = tmp.path().join("run-missing");

    // Missing goldens -> Exit code 3
    let missing_code = run_cli(&Cli {
        command: Command::Run(make_run_args(
            fresh_goldens.clone(),
            first_out.clone(),
            "linux-desktop",
            FaultInjection::None,
            false,
        )),
    })
    .expect("run executes");
    assert_eq!(missing_code, HarnessExitCode::MissingGolden);

    // Dry-run approve does not write manifest.json
    let dry_code = run_cli(&Cli {
        command: Command::Approve(ApproveArgs {
            report: first_out.join("report.json"),
            goldens: fresh_goldens.clone(),
            scenarios: Vec::new(),
            steps: Vec::new(),
            dry_run: true,
            format: OutputFormat::Json,
        }),
    })
    .expect("dry approve");
    assert_eq!(dry_code, HarnessExitCode::Pass);
    assert!(!fresh_goldens.join("manifest.json").exists());

    // Real approve writes goldens and SHA-256 manifest.json
    let approve_code = run_cli(&Cli {
        command: Command::Approve(ApproveArgs {
            report: first_out.join("report.json"),
            goldens: fresh_goldens.clone(),
            scenarios: Vec::new(),
            steps: Vec::new(),
            dry_run: false,
            format: OutputFormat::Json,
        }),
    })
    .expect("real approve");
    assert_eq!(approve_code, HarnessExitCode::Pass);

    let manifest = GoldenManifest::load_or_empty(&fresh_goldens).expect("load manifest");
    assert_eq!(manifest.entries.len(), 6);
    for entry in manifest.entries.values() {
        assert_eq!(entry.png_sha256.len(), 64);
        assert_eq!(entry.a11y_sha256.len(), 64);
    }

    // Re-running against freshly approved goldens passes cleanly
    let second_out = tmp.path().join("run-pass");
    let pass_code = run_cli(&Cli {
        command: Command::Run(make_run_args(
            fresh_goldens,
            second_out,
            "linux-desktop",
            FaultInjection::None,
            false,
        )),
    })
    .expect("second run");
    assert_eq!(pass_code, HarnessExitCode::Pass);
}

#[test]
fn pr_summary_supports_clean_inline_and_fork_safe_modes() {
    let tmp = TempDir::new().expect("tempdir");

    // Clean multi-platform summary
    let clean_linux = tmp.path().join("clean-linux");
    let clean_macos = tmp.path().join("clean-macos");
    let _ = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            clean_linux.clone(),
            "linux-desktop",
            FaultInjection::None,
            false,
        )),
    })
    .expect("clean linux");
    let _ = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            clean_macos.clone(),
            "macos-desktop",
            FaultInjection::None,
            false,
        )),
    })
    .expect("clean macos");

    let clean_md_path = tmp.path().join("clean.md");
    let clean_manifest_path = tmp.path().join("clean-manifest.json");
    let clean_code = run_cli(&Cli {
        command: Command::PrSummary(PrSummaryArgs {
            reports: vec![
                clean_linux.join("report.json"),
                clean_macos.join("report.json"),
            ],
            out_md: clean_md_path.clone(),
            out_manifest: clean_manifest_path.clone(),
            image_base_url: Some(
                "https://raw.githubusercontent.com/org/repo/hpm-visual-diffs/pr-1".to_owned(),
            ),
            run_url: Some("https://github.com/org/repo/actions/runs/42".to_owned()),
            comment_marker: "<!-- hpm-native-visual-diff -->".to_owned(),
            max_inline_diffs: 12,
            fail_on_diff: true,
        }),
    })
    .expect("clean pr-summary");
    assert_eq!(clean_code, HarnessExitCode::Pass);

    let clean_md = fs::read_to_string(&clean_md_path).expect("read clean md");
    assert!(clean_md.starts_with("<!-- hpm-native-visual-diff -->"));
    assert!(clean_md.contains("All Checks Clean (0 visual diffs)"));
    assert!(!clean_md.contains("<img "));

    let clean_manifest: AttachmentsManifest = serde_json::from_str(
        &fs::read_to_string(&clean_manifest_path).expect("read clean manifest"),
    )
    .expect("parse clean manifest");
    assert!(!clean_manifest.visual_changes_detected);
    assert_eq!(clean_manifest.attachments.len(), 0);

    // Dirty run -> inline mode AND fork-safe mode
    let dirty_linux = tmp.path().join("dirty-linux");
    let _ = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            dirty_linux.clone(),
            "linux-desktop",
            FaultInjection::ColorDrift,
            false,
        )),
    })
    .expect("dirty linux");

    let inline_md_path = tmp.path().join("inline.md");
    let inline_manifest_path = tmp.path().join("inline-manifest.json");
    let inline_code = run_cli(&Cli {
        command: Command::PrSummary(PrSummaryArgs {
            reports: vec![dirty_linux.join("report.json")],
            out_md: inline_md_path.clone(),
            out_manifest: inline_manifest_path.clone(),
            image_base_url: Some(
                "https://raw.githubusercontent.com/org/repo/hpm-visual-diffs/pr-9".to_owned(),
            ),
            run_url: None,
            comment_marker: "<!-- hpm-native-visual-diff -->".to_owned(),
            max_inline_diffs: 12,
            fail_on_diff: true,
        }),
    })
    .expect("inline pr-summary");
    assert_eq!(inline_code, HarnessExitCode::Regression);

    let inline_md = fs::read_to_string(&inline_md_path).expect("read inline md");
    assert!(inline_md.contains(
        "<img src=\"https://raw.githubusercontent.com/org/repo/hpm-visual-diffs/pr-9/linux-desktop/"
    ));
    let inline_manifest: AttachmentsManifest = serde_json::from_str(
        &fs::read_to_string(&inline_manifest_path).expect("read inline manifest"),
    )
    .expect("parse inline manifest");
    assert!(inline_manifest.visual_changes_detected);
    assert!(!inline_manifest.attachments.is_empty());

    // Fork-safe mode omits --image-base-url and emits zero <img> tags
    let fork_md_path = tmp.path().join("fork.md");
    let fork_manifest_path = tmp.path().join("fork-manifest.json");
    let fork_code = run_cli(&Cli {
        command: Command::PrSummary(PrSummaryArgs {
            reports: vec![dirty_linux.join("report.json")],
            out_md: fork_md_path.clone(),
            out_manifest: fork_manifest_path,
            image_base_url: None,
            run_url: Some("https://github.com/org/repo/actions/runs/99".to_owned()),
            comment_marker: "<!-- hpm-native-visual-diff -->".to_owned(),
            max_inline_diffs: 12,
            fail_on_diff: false,
        }),
    })
    .expect("fork pr-summary");
    assert_eq!(fork_code, HarnessExitCode::Pass);
    let fork_md = fs::read_to_string(&fork_md_path).expect("read fork md");
    assert!(fork_md.contains("Fork-safe preview mode"));
    assert!(!fork_md.contains("<img "));
}

#[test]
fn standalone_diff_and_doctor_commands_work_end_to_end() {
    let tmp = TempDir::new().expect("tempdir");

    // Doctor command always succeeds on synthetic platform
    let doc_code = run_cli(&Cli {
        command: Command::Doctor(DoctorArgs {
            format: OutputFormat::Json,
            platform: DoctorPlatform::Synthetic,
            strict: true,
        }),
    })
    .expect("doctor executes");
    assert_eq!(doc_code, HarnessExitCode::Pass);

    // Standalone diff with ignore-rect
    let mut base = RgbaImage::new_filled(100, 60, Rgba::rgb(245, 238, 228)).expect("alloc base");
    let mut actual = base.clone();
    base.fill_rect(PixelRect::new(70, 4, 24, 14), Rgba::rgb(33, 17, 32));
    actual.fill_rect(PixelRect::new(70, 4, 24, 14), Rgba::rgb(220, 40, 60));

    let base_p = tmp.path().join("b.png");
    let act_p = tmp.path().join("a.png");
    base.save_png(&base_p).expect("save base");
    actual.save_png(&act_p).expect("save actual");

    let diff_out = tmp.path().join("diff-out");
    let diff_pass = run_cli(&Cli {
        command: Command::Diff(DiffArgs {
            baseline: base_p,
            actual: act_p,
            out: diff_out.clone(),
            baseline_a11y: None,
            actual_a11y: None,
            platform: DriverKind::Linux,
            max_diff_ratio: 0.001,
            min_ssim: 0.995,
            yiq_threshold: 0.08,
            ignore_rects: vec!["68,2,28,18".to_owned()],
            max_layout_shift_px: 2.0,
            format: OutputFormat::Json,
        }),
    })
    .expect("diff executes");
    assert_eq!(diff_pass, HarnessExitCode::Pass);
    assert!(diff_out.join("side-by-side.png").is_file());
    assert!(diff_out.join("diff-heatmap.png").is_file());
    assert!(diff_out.join("trace.html").is_file());
}
