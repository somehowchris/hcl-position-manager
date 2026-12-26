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

fn run_injected_fault(platform_label: &str, fault: FaultInjection) -> HarnessReport {
    let tmp = TempDir::new().expect("tempdir");
    let out = tmp.path().join("fault-run");
    let code = run_cli(&Cli {
        command: Command::Run(make_run_args(
            committed_goldens(),
            out.clone(),
            platform_label,
            fault,
            false,
        )),
    })
    .expect("run executes");
    assert_eq!(code, HarnessExitCode::Regression);
    read_report(&out)
}

#[test]
fn injected_fault_visual_shift_catches_pixel_and_layout_regressions() {
    let shift_rep = run_injected_fault("linux-desktop", FaultInjection::VisualShift);
    assert!(shift_rep.visual_changes_detected);
    assert!(shift_rep.a11y_regressions_detected);
}

#[test]
fn injected_fault_color_drift_catches_perceptual_degradation() {
    let color_rep = run_injected_fault("macos-desktop", FaultInjection::ColorDrift);
    assert!(color_rep.visual_changes_detected);
}

#[test]
fn injected_fault_a11y_label_catches_semantic_delta() {
    let a11y_rep = run_injected_fault("linux-desktop", FaultInjection::A11yLabel);
    assert!(a11y_rep.a11y_regressions_detected);
}

#[test]
fn injected_fault_a11y_target_size_catches_touch_target_violations() {
    let target_rep = run_injected_fault("ios-simulator", FaultInjection::A11yTargetSize);
    assert!(target_rep.a11y_regressions_detected);
}

#[test]
fn injected_fault_frame_jank_catches_dropped_animation_frames() {
    let jank_rep = run_injected_fault("ios-simulator", FaultInjection::FrameJank);
    assert!(jank_rep.motion_regressions_detected);
}

#[test]
fn injected_fault_all_triggers_visual_a11y_and_motion_simultaneously() {
    let all_rep = run_injected_fault("windows-desktop", FaultInjection::All);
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

    // Generate all three independent fixture runs concurrently in isolated directories.
    let clean_linux = tmp.path().join("clean-linux");
    let clean_macos = tmp.path().join("clean-macos");
    let dirty_linux = tmp.path().join("dirty-linux");

    std::thread::scope(|scope| {
        let h_clean_linux = scope.spawn(|| {
            run_cli(&Cli {
                command: Command::Run(make_run_args(
                    committed_goldens(),
                    clean_linux.clone(),
                    "linux-desktop",
                    FaultInjection::None,
                    false,
                )),
            })
            .expect("clean linux")
        });
        let h_clean_macos = scope.spawn(|| {
            run_cli(&Cli {
                command: Command::Run(make_run_args(
                    committed_goldens(),
                    clean_macos.clone(),
                    "macos-desktop",
                    FaultInjection::None,
                    false,
                )),
            })
            .expect("clean macos")
        });
        let h_dirty_linux = scope.spawn(|| {
            run_cli(&Cli {
                command: Command::Run(make_run_args(
                    committed_goldens(),
                    dirty_linux.clone(),
                    "linux-desktop",
                    FaultInjection::ColorDrift,
                    false,
                )),
            })
            .expect("dirty linux")
        });

        assert_eq!(
            h_clean_linux.join().expect("clean linux thread"),
            HarnessExitCode::Pass
        );
        assert_eq!(
            h_clean_macos.join().expect("clean macos thread"),
            HarnessExitCode::Pass
        );
        assert_eq!(
            h_dirty_linux.join().expect("dirty linux thread"),
            HarnessExitCode::Regression
        );
    });

    // Clean multi-platform summary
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
