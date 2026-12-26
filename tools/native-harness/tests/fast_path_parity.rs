//! Permanent bit-exact parity tests for the fast motion, visual diff, image I/O, and
//! parallel artifact/HTML embedding paths in `hpm-native-harness`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fs;

use tempfile::TempDir;

use hpm_native_harness::a11y::A11yDiffReport;
use hpm_native_harness::html_report::{
    EmbeddedStepImages, write_offline_html_report, write_offline_html_report_with_images,
};
use hpm_native_harness::image_io::{
    PixelRect, Rgba, RgbaImage, bytes_sha256, file_sha256, unit_f64_to_u8,
};
use hpm_native_harness::motion::{
    CapturedMotionFrame, MotionBudget, MotionFrameSample, evaluate_motion,
};
use hpm_native_harness::report::{
    HarnessReport, REPORT_SCHEMA_VERSION, ReportSummary, ScenarioReport, StepArtifacts, StepReport,
};
use hpm_native_harness::scenario::ViewportSpec;
use hpm_native_harness::visual_diff::{
    ChangeCluster, VisualDiffConfig, compare_images, compute_diff_ratio_fast,
    compute_windowed_ssim, yiq_delta_squared,
};

fn reference_unit_f64_to_u8(val: f64) -> u8 {
    let scaled = val.clamp(0.0, 1.0) * 255.0;
    let mut lo: u16 = 0;
    let mut hi: u16 = 255;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if f64::from(mid) <= scaled + 0.5 {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    u8::try_from(lo).unwrap_or(255)
}

#[test]
fn unit_f64_to_u8_matches_reference_binary_search_exhaustively() {
    let special = [
        f64::NAN,
        f64::NEG_INFINITY,
        f64::INFINITY,
        -10.0,
        -1.0,
        -0.0,
        0.0,
        1.0,
        2.0,
        10.0,
    ];
    for v in special {
        assert_eq!(
            unit_f64_to_u8(v),
            reference_unit_f64_to_u8(v),
            "mismatch on special value {v:?}"
        );
    }

    for k in 0_u16..=255_u16 {
        let exact = f64::from(k) / 255.0;
        let half = (f64::from(k) + 0.5) / 255.0;
        for v in [
            exact,
            half - 1e-12,
            half,
            half + 1e-12,
            f64::from_bits(half.to_bits().saturating_sub(1)),
            f64::from_bits(half.to_bits().saturating_add(1)),
        ] {
            assert_eq!(
                unit_f64_to_u8(v),
                reference_unit_f64_to_u8(v),
                "mismatch around boundary k={k}, v={v:.17}"
            );
        }
    }

    for i in 0_u32..=10_000_u32 {
        let v = f64::from(i) / 10_000.0;
        assert_eq!(unit_f64_to_u8(v), reference_unit_f64_to_u8(v));
    }
}

#[test]
fn image_io_fast_primitives_match_pixel_by_pixel_reference() {
    // 1. new_filled uniform vs non-uniform colors
    let uniform = RgbaImage::new_filled(37, 19, Rgba::new(42, 42, 42, 42)).expect("uniform");
    let non_uniform = RgbaImage::new_filled(37, 19, Rgba::new(26, 20, 30, 255)).expect("non-uni");
    for y in 0..19 {
        for x in 0..37 {
            assert_eq!(uniform.get_pixel(x, y), Some(Rgba::new(42, 42, 42, 42)));
            assert_eq!(non_uniform.get_pixel(x, y), Some(Rgba::rgb(26, 20, 30)));
        }
    }

    // 2. fill_rect (opaque, translucent, zero-alpha, clipped, out-of-bounds)
    let mut fast = RgbaImage::new_filled(64, 48, Rgba::rgb(240, 232, 224)).expect("fast");
    let mut ref_img = fast.clone();
    let rects = [
        (PixelRect::new(4, 6, 30, 18), Rgba::rgb(68, 178, 152)),
        (PixelRect::new(20, 14, 50, 20), Rgba::new(220, 56, 74, 140)),
        (PixelRect::new(10, 10, 20, 20), Rgba::new(10, 20, 30, 0)),
        (PixelRect::new(60, 44, 12, 12), Rgba::rgb(232, 184, 72)),
        (PixelRect::new(100, 100, 10, 10), Rgba::rgb(1, 2, 3)),
    ];
    for (rect, color) in rects {
        fast.fill_rect(rect, color);
        let x_end = rect.x.saturating_add(rect.width).min(ref_img.width());
        let y_end = rect.y.saturating_add(rect.height).min(ref_img.height());
        for y in rect.y..y_end {
            for x in rect.x..x_end {
                ref_img.blend_pixel(x, y, color);
            }
        }
    }
    assert_eq!(fast.as_bytes(), ref_img.as_bytes());

    // 3. blit (in-bounds, edge-clipped, out-of-bounds)
    let mut src = RgbaImage::new_filled(25, 17, Rgba::rgb(12, 34, 56)).expect("src");
    src.fill_rect(PixelRect::new(3, 4, 11, 7), Rgba::new(200, 100, 50, 180));
    let mut dst_fast = RgbaImage::new_filled(64, 48, Rgba::rgb(20, 20, 24)).expect("dst fast");
    let mut dst_ref = dst_fast.clone();
    for (dx, dy) in [(0, 0), (19, 13), (50, 38), (64, 10), (10, 48)] {
        dst_fast.blit(&src, dx, dy);
        for sy in 0..src.height() {
            let ty = dy.saturating_add(sy);
            if ty >= dst_ref.height() {
                break;
            }
            for sx in 0..src.width() {
                let tx = dx.saturating_add(sx);
                if tx >= dst_ref.width() {
                    break;
                }
                if let Some(px) = src.get_pixel(sx, sy) {
                    dst_ref.set_pixel(tx, ty, px);
                }
            }
        }
    }
    assert_eq!(dst_fast.as_bytes(), dst_ref.as_bytes());
}

#[test]
fn compute_diff_ratio_fast_matches_compare_images_across_regimes() {
    let base = make_test_surface(96, 64, 0, Rgba::rgb(68, 178, 152));
    // Identical
    let identical = base.clone();
    // Subtle shift below default threshold 0.08
    let mut subtle = base.clone();
    subtle.fill_rect(PixelRect::new(10, 10, 40, 20), Rgba::rgb(245, 240, 232));
    // Partial strong diff
    let partial = make_test_surface(96, 64, 10, Rgba::rgb(220, 56, 74));
    // Full diff with semi-transparent pixels
    let full_diff = RgbaImage::new_filled(96, 64, Rgba::new(10, 20, 30, 128)).expect("full");
    // Mismatched dimensions (larger and smaller)
    let larger = make_test_surface(112, 76, 6, Rgba::rgb(232, 184, 72));
    let smaller = make_test_surface(72, 48, 0, Rgba::rgb(68, 178, 152));

    let pairs: &[(&str, &RgbaImage, &RgbaImage)] = &[
        ("identical", &base, &identical),
        ("subtle", &base, &subtle),
        ("partial", &base, &partial),
        ("full_alpha", &base, &full_diff),
        ("larger", &base, &larger),
        ("smaller", &base, &smaller),
    ];

    for &(label, left, right) in pairs {
        for thresh in [0.0, 0.02, 0.08, 0.25, 0.85] {
            let cfg = VisualDiffConfig {
                yiq_threshold: thresh,
                detect_anti_aliasing: false,
                ignore_rects: Vec::new(),
                ..VisualDiffConfig::default()
            };
            let full = compare_images(Some(left), right, &cfg).expect("compare succeeds");
            let fast = compute_diff_ratio_fast(left, right, thresh);
            assert_eq!(
                fast.to_bits(),
                full.metrics.diff_ratio.to_bits(),
                "diff_ratio mismatch for case={label}, thresh={thresh}: fast={fast} full={}",
                full.metrics.diff_ratio
            );
        }
    }
}

#[test]
fn compare_images_clusters_and_ssim_match_naive_reference() {
    let mut base = RgbaImage::new_filled(128, 96, Rgba::rgb(244, 239, 231)).expect("base");
    base.fill_rect(PixelRect::new(0, 0, 128, 20), Rgba::rgb(26, 20, 30));
    base.draw_text(8, 6, "GLACIER", 1, Rgba::rgb(248, 244, 238));

    let mut actual = base.clone();
    // Cluster 1: two 8-connected diagonal patches at (8..20, 24..34) and (20..28, 34..42)
    actual.fill_rect(PixelRect::new(8, 24, 12, 10), Rgba::rgb(220, 56, 74));
    actual.fill_rect(PixelRect::new(20, 34, 8, 8), Rgba::rgb(232, 184, 72));
    // Cluster 2: separated block on the right
    actual.fill_rect(PixelRect::new(84, 52, 22, 18), Rgba::rgb(68, 178, 152));
    // Region covered by ignore_rects (partially and fully overlapping 8x8 windows)
    actual.fill_rect(PixelRect::new(96, 4, 24, 14), Rgba::rgb(255, 0, 128));
    // Subtle below-threshold pixel change (not a failure, still contributes to max_yiq_delta / SSIM)
    actual.set_pixel(50, 70, Rgba::rgb(242, 237, 229));

    let ignore_rects = vec![PixelRect::new(94, 2, 28, 18)];
    let cfg = VisualDiffConfig {
        ignore_rects: ignore_rects.clone(),
        detect_anti_aliasing: false,
        ..VisualDiffConfig::default()
    };

    let out = compare_images(Some(&base), &actual, &cfg).expect("compare succeeds");
    let (ref_diff_px, ref_compared, ref_ignored, ref_max_yiq, ref_clusters) =
        naive_diff_and_clusters(&base, &actual, cfg.yiq_threshold, &ignore_rects);
    let ref_ssim = naive_windowed_ssim(&base, &actual, &ignore_rects);

    assert_eq!(out.metrics.diff_pixels, ref_diff_px);
    assert_eq!(out.metrics.compared_pixels, ref_compared);
    assert_eq!(out.metrics.ignored_pixels, ref_ignored);
    assert_eq!(
        out.metrics.max_yiq_delta.to_bits(),
        ref_max_yiq.to_bits(),
        "max_yiq_delta must match bit-for-bit"
    );
    assert_eq!(out.metrics.change_clusters.len(), ref_clusters.len());
    for (got, exp) in out.metrics.change_clusters.iter().zip(ref_clusters.iter()) {
        assert_eq!(got.x, exp.x);
        assert_eq!(got.y, exp.y);
        assert_eq!(got.width, exp.width);
        assert_eq!(got.height, exp.height);
        assert_eq!(got.pixel_count, exp.pixel_count);
        assert_eq!(got.max_yiq_delta.to_bits(), exp.max_yiq_delta.to_bits());
    }
    assert!(
        (out.metrics.ssim - ref_ssim).abs() < 1e-11,
        "ssim parity failed: got={} ref={ref_ssim}",
        out.metrics.ssim
    );
    assert!(
        (compute_windowed_ssim(&base, &actual, &ignore_rects) - ref_ssim).abs() < 1e-11,
        "direct compute_windowed_ssim parity failed"
    );

    // Identical image SSIM must be exact 1.0 (no variance cancellation drift)
    let ident = compare_images(Some(&base), &base, &cfg).expect("ident compare");
    assert_eq!(ident.metrics.ssim.to_bits(), 1.0_f64.to_bits());
    assert_eq!(
        compute_windowed_ssim(&base, &base, &ignore_rects).to_bits(),
        1.0_f64.to_bits()
    );
}

#[test]
fn parallel_artifacts_and_in_memory_html_match_sequential_disk_output() {
    let tmp = TempDir::new().expect("tempdir");
    let base = make_test_surface(120, 80, 0, Rgba::rgb(68, 178, 152));
    let diff_act = make_test_surface(120, 80, 12, Rgba::rgb(220, 56, 74));

    for (label, act) in [("identical", &base), ("diff", &diff_act)] {
        let out = compare_images(Some(&base), act, &VisualDiffConfig::default()).expect("diff");
        let seq_dir = tmp.path().join(format!("{label}-seq"));
        let par_dir = tmp.path().join(format!("{label}-par"));
        let enc_dir = tmp.path().join(format!("{label}-enc"));
        fs::create_dir_all(&seq_dir).expect("mkdir seq");

        out.baseline_img
            .save_png(&seq_dir.join("baseline.png"))
            .expect("save base");
        out.actual_img
            .save_png(&seq_dir.join("actual.png"))
            .expect("save act");
        out.heatmap_img
            .save_png(&seq_dir.join("diff-heatmap.png"))
            .expect("save heat");
        out.side_by_side_img
            .save_png(&seq_dir.join("side-by-side.png"))
            .expect("save sbs");

        out.write_artifacts(&par_dir).expect("parallel write");
        let encoded = out
            .write_artifacts_encoded(&enc_dir)
            .expect("parallel encoded write");

        for (file_name, mem_bytes) in [
            ("baseline.png", &encoded.baseline_png),
            ("actual.png", &encoded.actual_png),
            ("diff-heatmap.png", &encoded.heatmap_png),
            ("side-by-side.png", &encoded.side_by_side_png),
        ] {
            let seq_sha = file_sha256(&seq_dir.join(file_name)).expect("seq sha");
            let par_sha = file_sha256(&par_dir.join(file_name)).expect("par sha");
            let enc_disk_sha = file_sha256(&enc_dir.join(file_name)).expect("enc disk sha");
            let enc_mem_sha = bytes_sha256(mem_bytes);
            assert_eq!(
                seq_sha, par_sha,
                "{label}/{file_name}: parallel write differs"
            );
            assert_eq!(
                seq_sha, enc_disk_sha,
                "{label}/{file_name}: encoded write differs"
            );
            assert_eq!(
                seq_sha, enc_mem_sha,
                "{label}/{file_name}: in-memory bytes differ"
            );
        }

        // Verify offline HTML trace with in-memory EmbeddedStepImages is byte-identical
        // to the disk-reading write_offline_html_report path.
        let report = HarnessReport {
            schema_version: REPORT_SCHEMA_VERSION.to_owned(),
            harness_version: "0.1.0".to_owned(),
            platform: "linux-desktop".to_owned(),
            driver: "synthetic".to_owned(),
            git_sha: "parity-test".to_owned(),
            generated_at_utc: "2026-01-01T00:00:00Z".to_owned(),
            suite_name: "parity".to_owned(),
            passed: out.metrics.passed,
            visual_changes_detected: !out.metrics.passed,
            a11y_regressions_detected: false,
            motion_regressions_detected: false,
            summary: ReportSummary {
                scenarios_total: 1,
                scenarios_passed: usize::from(out.metrics.passed),
                scenarios_failed: usize::from(!out.metrics.passed),
                steps_total: 1,
                steps_passed: usize::from(out.metrics.passed),
                steps_failed: usize::from(!out.metrics.passed),
                visual_diffs_count: usize::from(!out.metrics.passed),
                a11y_issues_count: 0,
                motion_issues_count: 0,
                min_ssim: out.metrics.ssim,
                max_diff_ratio: out.metrics.diff_ratio,
            },
            html_report_path: "trace.html".to_owned(),
            scenarios: vec![ScenarioReport {
                id: "scen".to_owned(),
                name: "Scenario".to_owned(),
                surface: "test".to_owned(),
                theme: "dark".to_owned(),
                viewport: ViewportSpec {
                    width: out.metrics.width,
                    height: out.metrics.height,
                    scale_factor: 1.0,
                },
                passed: out.metrics.passed,
                visual_changes_detected: !out.metrics.passed,
                a11y_regressions_detected: false,
                motion_regressions_detected: false,
                steps: vec![StepReport {
                    id: "step0".to_owned(),
                    index: 0,
                    action: "snapshot".to_owned(),
                    status: if out.metrics.passed {
                        "passed"
                    } else {
                        "failed"
                    }
                    .to_owned(),
                    visual_changed: !out.metrics.passed,
                    a11y_regressed: false,
                    motion_regressed: false,
                    visual: out.metrics,
                    a11y: A11yDiffReport {
                        snapshot_id: "s00000001".to_owned(),
                        node_count: 0,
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
                        baseline_png: "baseline.png".to_owned(),
                        actual_png: "actual.png".to_owned(),
                        diff_heatmap_png: "diff-heatmap.png".to_owned(),
                        side_by_side_png: "side-by-side.png".to_owned(),
                        baseline_a11y_json: None,
                        actual_a11y_json: "a11y-actual.json".to_owned(),
                        actual_sha256: bytes_sha256(&encoded.actual_png),
                        baseline_sha256: Some(bytes_sha256(&encoded.baseline_png)),
                    },
                    failure_reasons: Vec::new(),
                }],
            }],
        };

        let disk_html_path = tmp.path().join(format!("{label}-disk.html"));
        let mem_html_path = tmp.path().join(format!("{label}-mem.html"));
        write_offline_html_report(&report, &enc_dir, &disk_html_path).expect("disk html");
        let mut preloaded = BTreeMap::new();
        preloaded.insert(
            "scen/step0".to_owned(),
            EmbeddedStepImages::from_encoded_artifacts(&encoded),
        );
        write_offline_html_report_with_images(&report, &enc_dir, &mem_html_path, preloaded)
            .expect("mem html");
        assert_eq!(
            fs::read(&disk_html_path).expect("read disk html"),
            fs::read(&mem_html_path).expect("read mem html"),
            "{label}: trace.html from in-memory bytes must match disk-read version byte-for-byte"
        );
    }
}

#[test]
fn evaluate_motion_fast_path_matches_full_compare_images_parity() {
    let mut frames = Vec::new();
    for i in 0_u32..8_u32 {
        let shift = if i == 2 { 1 } else { i };
        let img = make_test_surface(160, 96, shift.saturating_mul(6), Rgba::rgb(68, 178, 152));
        frames.push(CapturedMotionFrame {
            sample: MotionFrameSample {
                frame_index: i,
                timestamp_ms: f64::from(i) * 8.33,
                frame_duration_ms: 8.1,
                progress: f64::from(i) / 7.0,
                inter_frame_diff_ratio: 0.0,
            },
            image: img,
        });
    }

    let budget = MotionBudget {
        min_frames: 6,
        max_frame_time_ms: 16.7,
        p95_frame_time_ms: 16.7,
        max_settle_ms: 200.0,
        ..MotionBudget::default()
    };
    let report = evaluate_motion(&frames, &budget);
    assert!(
        report.passed,
        "unexpected violations: {:?}",
        report.violations
    );

    let cfg = VisualDiffConfig {
        detect_anti_aliasing: false,
        ..VisualDiffConfig::default()
    };
    let mut expected_peak = 0.0_f64;
    for (idx, sample) in report.frames.iter().enumerate() {
        let expected_ratio = if idx == 0 {
            0.0
        } else if let (Some(prev), Some(curr)) =
            (frames.get(idx.saturating_sub(1)), frames.get(idx))
        {
            compare_images(Some(&prev.image), &curr.image, &cfg)
                .expect("reference compare")
                .metrics
                .diff_ratio
        } else {
            0.0
        };
        if expected_ratio > expected_peak {
            expected_peak = expected_ratio;
        }
        assert_eq!(
            sample.inter_frame_diff_ratio.to_bits(),
            expected_ratio.to_bits(),
            "frame {idx} inter_frame_diff_ratio mismatch"
        );
    }
    assert_eq!(
        report.peak_inter_frame_diff_ratio.to_bits(),
        expected_peak.to_bits()
    );

    // Frozen render (all identical frames) must still fail require_visual_change
    let frozen_img = make_test_surface(120, 60, 0, Rgba::rgb(68, 178, 152));
    let frozen_frames: Vec<CapturedMotionFrame> = (0_u32..5_u32)
        .map(|i| CapturedMotionFrame {
            sample: MotionFrameSample {
                frame_index: i,
                timestamp_ms: f64::from(i) * 8.33,
                frame_duration_ms: 8.0,
                progress: f64::from(i) / 4.0,
                inter_frame_diff_ratio: 0.0,
            },
            image: frozen_img.clone(),
        })
        .collect();
    let frozen_report = evaluate_motion(&frozen_frames, &MotionBudget::default());
    assert!(!frozen_report.passed);
    assert_eq!(
        frozen_report.peak_inter_frame_diff_ratio.to_bits(),
        0.0_f64.to_bits()
    );
}

fn make_test_surface(w: u32, h: u32, shift: u32, accent: Rgba) -> RgbaImage {
    let mut img = RgbaImage::new_filled(w, h, Rgba::rgb(244, 239, 231)).expect("alloc surface");
    img.fill_rect(PixelRect::new(0, 0, w, 20), Rgba::rgb(26, 20, 30));
    img.fill_rect(
        PixelRect::new(8_u32.saturating_add(shift), 28, 36, 18),
        accent,
    );
    img.draw_text(6, 6, "HPM", 1, Rgba::rgb(248, 244, 238));
    img
}

fn naive_diff_and_clusters(
    base: &RgbaImage,
    actual: &RgbaImage,
    yiq_threshold: f64,
    ignore_rects: &[PixelRect],
) -> (u32, u32, u32, f64, Vec<ChangeCluster>) {
    const MAX_YIQ: f64 = 35_215.0;
    const CELL: u32 = 8;

    let width = base.width();
    let height = base.height();
    let total = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .unwrap_or(0);
    let mut diff_mask = vec![false; total];
    let mut delta_map = vec![0.0_f64; total];

    let limit = MAX_YIQ * yiq_threshold * yiq_threshold;
    let mut diff_px = 0_u32;
    let mut compared = 0_u32;
    let mut ignored = 0_u32;
    let mut max_yiq = 0.0_f64;

    for y in 0..height {
        for x in 0..width {
            if ignore_rects.iter().any(|r| r.contains(x, y)) {
                ignored = ignored.saturating_add(1);
                continue;
            }
            compared = compared.saturating_add(1);
            let bp = base.get_pixel(x, y).unwrap_or(Rgba::rgb(0, 0, 0));
            let ap = actual.get_pixel(x, y).unwrap_or(Rgba::rgb(0, 0, 0));
            let sq = yiq_delta_squared(bp, ap);
            let norm = (sq / MAX_YIQ).sqrt().clamp(0.0, 1.0);
            if norm > max_yiq {
                max_yiq = norm;
            }
            if sq > limit {
                diff_px = diff_px.saturating_add(1);
                let idx = usize::try_from(y)
                    .ok()
                    .and_then(|ry| {
                        usize::try_from(width)
                            .ok()
                            .and_then(|rw| ry.checked_mul(rw))
                    })
                    .and_then(|row| usize::try_from(x).ok().and_then(|rx| row.checked_add(rx)));
                if let Some(i) = idx {
                    if let Some(m) = diff_mask.get_mut(i) {
                        *m = true;
                    }
                    if let Some(d) = delta_map.get_mut(i) {
                        *d = norm;
                    }
                }
            }
        }
    }

    let gw = width.div_ceil(CELL);
    let gh = height.div_ceil(CELL);
    let grid_len = usize::try_from(gw)
        .ok()
        .and_then(|w| usize::try_from(gh).ok().and_then(|h| w.checked_mul(h)))
        .unwrap_or(0);
    let mut active = vec![false; grid_len];
    for y in 0..height {
        for x in 0..width {
            let idx = usize::try_from(y.saturating_mul(width).saturating_add(x)).unwrap_or(0);
            if diff_mask.get(idx).copied().unwrap_or(false) {
                let gidx = usize::try_from((y / CELL).saturating_mul(gw).saturating_add(x / CELL))
                    .unwrap_or(0);
                if let Some(a) = active.get_mut(gidx) {
                    *a = true;
                }
            }
        }
    }

    let mut visited = vec![false; grid_len];
    let mut clusters = Vec::new();
    let mut queue = VecDeque::new();
    for gy in 0..gh {
        for gx in 0..gw {
            let sidx = usize::try_from(gy.saturating_mul(gw).saturating_add(gx)).unwrap_or(0);
            if !active.get(sidx).copied().unwrap_or(false)
                || visited.get(sidx).copied().unwrap_or(false)
            {
                continue;
            }
            if let Some(v) = visited.get_mut(sidx) {
                *v = true;
            }
            queue.push_back((gx, gy));
            let mut min_x = width;
            let mut min_y = height;
            let mut max_x = 0_u32;
            let mut max_y = 0_u32;
            let mut count = 0_u32;
            let mut c_max_yiq = 0.0_f64;

            while let Some((cx, cy)) = queue.pop_front() {
                let px0 = cx.saturating_mul(CELL);
                let py0 = cy.saturating_mul(CELL);
                for py in py0..py0.saturating_add(CELL).min(height) {
                    for px in px0..px0.saturating_add(CELL).min(width) {
                        let idx = usize::try_from(py.saturating_mul(width).saturating_add(px))
                            .unwrap_or(0);
                        if diff_mask.get(idx).copied().unwrap_or(false) {
                            min_x = min_x.min(px);
                            min_y = min_y.min(py);
                            max_x = max_x.max(px);
                            max_y = max_y.max(py);
                            count = count.saturating_add(1);
                            let d = delta_map.get(idx).copied().unwrap_or(0.0);
                            if d > c_max_yiq {
                                c_max_yiq = d;
                            }
                        }
                    }
                }
                for ny in cy.saturating_sub(1)..=cy.saturating_add(1).min(gh.saturating_sub(1)) {
                    for nx in cx.saturating_sub(1)..=cx.saturating_add(1).min(gw.saturating_sub(1))
                    {
                        if nx == cx && ny == cy {
                            continue;
                        }
                        let nidx =
                            usize::try_from(ny.saturating_mul(gw).saturating_add(nx)).unwrap_or(0);
                        if active.get(nidx).copied().unwrap_or(false)
                            && !visited.get(nidx).copied().unwrap_or(false)
                        {
                            if let Some(v) = visited.get_mut(nidx) {
                                *v = true;
                            }
                            queue.push_back((nx, ny));
                        }
                    }
                }
            }
            if count > 0 {
                clusters.push(ChangeCluster {
                    x: min_x,
                    y: min_y,
                    width: max_x.saturating_sub(min_x).saturating_add(1),
                    height: max_y.saturating_sub(min_y).saturating_add(1),
                    pixel_count: count,
                    max_yiq_delta: c_max_yiq,
                });
            }
        }
    }
    clusters.sort_by_key(|c| std::cmp::Reverse(c.pixel_count));
    (diff_px, compared, ignored, max_yiq, clusters)
}

fn naive_windowed_ssim(a: &RgbaImage, b: &RgbaImage, ignore_rects: &[PixelRect]) -> f64 {
    const WIN: u32 = 8;
    const C1: f64 = 6.5025;
    const C2: f64 = 58.5225;

    let width = a.width().min(b.width());
    let height = a.height().min(b.height());
    let mut sum = 0.0_f64;
    let mut windows = 0_u32;
    let mut wy = 0_u32;
    while wy < height {
        let mut wx = 0_u32;
        while wx < width {
            let mut n = 0_u32;
            let mut sx = 0.0_f64;
            let mut sy = 0.0_f64;
            let mut sxx = 0.0_f64;
            let mut syy = 0.0_f64;
            let mut sxy = 0.0_f64;
            for y in wy..wy.saturating_add(WIN).min(height) {
                for x in wx..wx.saturating_add(WIN).min(width) {
                    if ignore_rects.iter().any(|r| r.contains(x, y)) {
                        continue;
                    }
                    let lx = luma(a.get_pixel(x, y).unwrap_or(Rgba::rgb(0, 0, 0)));
                    let ly = luma(b.get_pixel(x, y).unwrap_or(Rgba::rgb(0, 0, 0)));
                    sx += lx;
                    sy += ly;
                    sxx += lx * lx;
                    syy += ly * ly;
                    sxy += lx * ly;
                    n = n.saturating_add(1);
                }
            }
            if n > 0 {
                let nf = f64::from(n);
                let mx = sx / nf;
                let my = sy / nf;
                let vx = (sxx / nf - mx.powi(2)).max(0.0);
                let vy = (syy / nf - my.powi(2)).max(0.0);
                let cov = sxy / nf - mx * my;
                let num = (2.0 * mx * my + C1) * (2.0 * cov + C2);
                let den = (mx * mx + my * my + C1) * (vx + vy + C2);
                sum += if den.abs() < 1e-12 {
                    1.0
                } else {
                    (num / den).clamp(0.0, 1.0)
                };
                windows = windows.saturating_add(1);
            }
            wx = wx.saturating_add(WIN);
        }
        wy = wy.saturating_add(WIN);
    }
    if windows == 0 {
        1.0
    } else {
        (sum / f64::from(windows)).clamp(0.0, 1.0)
    }
}

fn luma(c: Rgba) -> f64 {
    let (r, g, b) = if c.a == 255 {
        (f64::from(c.r), f64::from(c.g), f64::from(c.b))
    } else {
        let a = f64::from(c.a) / 255.0;
        let inv = 1.0 - a;
        (
            f64::from(c.r) * a + 255.0 * inv,
            f64::from(c.g) * a + 255.0 * inv,
            f64::from(c.b) * a + 255.0 * inv,
        )
    };
    0.298_895_31 * r + 0.586_622_47 * g + 0.114_482_23 * b
}
