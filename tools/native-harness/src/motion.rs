//! Multi-frame animation pacing, settle latency, and frame-time budget assertions.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde::{Deserialize, Serialize};

use crate::image_io::RgbaImage;
use crate::visual_diff::{VisualDiffConfig, compute_diff_ratio_fast};

/// Minimum adjacent frame pairs before spawning parallel motion diff workers.
const PARALLEL_MOTION_MIN_PAIRS: usize = 3;

/// Minimum aggregate compared pixels across adjacent pairs before spawning worker threads.
const PARALLEL_MOTION_MIN_PIXELS: u64 = 262_144;

/// Upper bound on concurrent scoped worker threads for motion frame diffing.
const MAX_MOTION_WORKERS: usize = 24;

/// Single captured frame sample within a motion sequence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MotionFrameSample {
    /// Zero-based frame index.
    pub frame_index: u32,
    /// Elapsed timestamp from motion start in milliseconds.
    pub timestamp_ms: f64,
    /// Measured render/present duration of this frame in milliseconds.
    pub frame_duration_ms: f64,
    /// Normalized animation progress (`0.0..=1.0`).
    pub progress: f64,
    /// Pixel diff ratio relative to the immediately preceding frame (`0.0` for frame 0).
    pub inter_frame_diff_ratio: f64,
}

/// In-memory captured frame including its rendered RGBA pixels.
#[derive(Debug, Clone)]
pub struct CapturedMotionFrame {
    /// Frame metadata & timing sample.
    pub sample: MotionFrameSample,
    /// Rendered RGBA frame surface.
    pub image: RgbaImage,
}

/// Motion pacing assertion thresholds for a multi-frame animation step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MotionBudget {
    /// Minimum number of captured frames required.
    pub min_frames: usize,
    /// Maximum allowed single-frame render duration in milliseconds (e.g. `16.7` for 60Hz, `8.33` for 120Hz).
    pub max_frame_time_ms: f64,
    /// Maximum allowed p95 frame duration in milliseconds.
    pub p95_frame_time_ms: f64,
    /// Maximum allowed settle latency from trigger to final settled frame in milliseconds.
    pub max_settle_ms: f64,
    /// Maximum number of frames permitted to exceed `max_frame_time_ms`.
    pub max_dropped_frames: u32,
    /// Minimum expected final progress (`0.0..=1.0`, typically `0.95` or `1.0`).
    pub min_end_progress: f64,
    /// Require animation progress to be monotonically non-decreasing.
    pub require_monotonic_progress: bool,
    /// Require at least one pair of adjacent frames to exhibit visible pixel movement (unless Reduce Motion).
    pub require_visual_change: bool,
}

impl Default for MotionBudget {
    fn default() -> Self {
        Self {
            min_frames: 4,
            max_frame_time_ms: 16.7,
            p95_frame_time_ms: 16.7,
            max_settle_ms: 480.0,
            max_dropped_frames: 0,
            min_end_progress: 0.99,
            require_monotonic_progress: true,
            require_visual_change: true,
        }
    }
}

/// Evaluation report for a multi-frame motion capture sequence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MotionReport {
    /// Number of frames evaluated.
    pub frame_count: usize,
    /// Total settle latency from frame 0 to the final frame in milliseconds.
    pub settle_latency_ms: f64,
    /// Peak frame duration across the capture.
    pub max_frame_time_ms: f64,
    /// 95th-percentile frame duration across the capture.
    pub p95_frame_time_ms: f64,
    /// Count of frames exceeding `budget.max_frame_time_ms`.
    pub dropped_frames: u32,
    /// Initial frame progress.
    pub start_progress: f64,
    /// Final frame progress.
    pub end_progress: f64,
    /// Whether progress remained monotonically non-decreasing.
    pub monotonic_progress: bool,
    /// Peak inter-frame pixel diff ratio proving visible motion occurred.
    pub peak_inter_frame_diff_ratio: f64,
    /// Per-frame timeline samples (used by HTML report SVG frame-pacing chart).
    pub frames: Vec<MotionFrameSample>,
    /// Failure diagnostics (empty when `passed == true`).
    pub violations: Vec<String>,
    /// Overall pass verdict.
    pub passed: bool,
}

/// Evaluate a sequence of captured animation frames against [`MotionBudget`].
#[must_use]
pub fn evaluate_motion(frames: &[CapturedMotionFrame], budget: &MotionBudget) -> MotionReport {
    let mut samples = Vec::with_capacity(frames.len());
    let mut durations = Vec::with_capacity(frames.len());
    let mut dropped_frames: u32 = 0;
    let mut max_frame_time: f64 = 0.0;
    let mut peak_inter_frame_diff: f64 = 0.0;
    let mut monotonic = true;

    let yiq_threshold = VisualDiffConfig::default().yiq_threshold;
    let inter_diffs = compute_inter_frame_diffs(frames, yiq_threshold);

    for (idx, frame) in frames.iter().enumerate() {
        let inter_diff = if idx == 0 {
            0.0
        } else {
            inter_diffs
                .get(idx.saturating_sub(1))
                .copied()
                .unwrap_or(0.0)
        };
        if inter_diff > peak_inter_frame_diff {
            peak_inter_frame_diff = inter_diff;
        }

        if idx > 0
            && let Some(prev) = frames.get(idx.saturating_sub(1))
            && frame.sample.progress + 1e-6 < prev.sample.progress
        {
            monotonic = false;
        }

        let dur = frame.sample.frame_duration_ms;
        if dur > max_frame_time {
            max_frame_time = dur;
        }
        if dur > budget.max_frame_time_ms {
            dropped_frames = dropped_frames.saturating_add(1);
        }
        durations.push(dur);

        let mut sample = frame.sample.clone();
        sample.inter_frame_diff_ratio = inter_diff;
        samples.push(sample);
    }

    durations.sort_by(f64::total_cmp);
    let p95_frame_time = percentile_95(&durations);

    let start_ts = frames.first().map_or(0.0, |f| f.sample.timestamp_ms);
    let end_ts = frames.last().map_or(0.0, |f| f.sample.timestamp_ms);
    let settle_latency_ms = (end_ts - start_ts).max(0.0);
    let start_progress = frames.first().map_or(0.0, |f| f.sample.progress);
    let end_progress = frames.last().map_or(0.0, |f| f.sample.progress);

    let mut violations = Vec::new();
    if frames.len() < budget.min_frames {
        violations.push(format!(
            "captured {} frames, minimum required is {}",
            frames.len(),
            budget.min_frames
        ));
    }
    if dropped_frames > budget.max_dropped_frames {
        violations.push(format!(
            "dropped {dropped_frames} frame(s) exceeding {:.2}ms budget (max allowed {})",
            budget.max_frame_time_ms, budget.max_dropped_frames
        ));
    }
    if p95_frame_time > budget.p95_frame_time_ms {
        violations.push(format!(
            "p95 frame time {p95_frame_time:.2}ms exceeds budget {:.2}ms",
            budget.p95_frame_time_ms
        ));
    }
    if settle_latency_ms > budget.max_settle_ms {
        violations.push(format!(
            "settle latency {settle_latency_ms:.1}ms exceeds max {:.1}ms",
            budget.max_settle_ms
        ));
    }
    if end_progress < budget.min_end_progress {
        violations.push(format!(
            "final animation progress {end_progress:.3} below target {:.3}",
            budget.min_end_progress
        ));
    }
    if budget.require_monotonic_progress && !monotonic {
        violations.push("animation progress regressed non-monotonically".to_owned());
    }
    if budget.require_visual_change && peak_inter_frame_diff <= 1e-6 {
        violations.push(
            "zero visual pixel delta observed across animation frames (frozen render)".to_owned(),
        );
    }

    let passed = violations.is_empty();
    MotionReport {
        frame_count: frames.len(),
        settle_latency_ms,
        max_frame_time_ms: max_frame_time,
        p95_frame_time_ms: p95_frame_time,
        dropped_frames,
        start_progress,
        end_progress,
        monotonic_progress: monotonic,
        peak_inter_frame_diff_ratio: peak_inter_frame_diff,
        frames: samples,
        violations,
        passed,
    }
}

fn motion_worker_count(frames: &[CapturedMotionFrame]) -> usize {
    let pair_count = frames.len().saturating_sub(1);
    if pair_count < PARALLEL_MOTION_MIN_PAIRS {
        return 1;
    }
    let mut total_pixels = 0_u64;
    for pair in frames.windows(2) {
        if let [prev, curr] = pair {
            let w = u64::from(prev.image.width().max(curr.image.width()));
            let h = u64::from(prev.image.height().max(curr.image.height()));
            total_pixels = total_pixels.saturating_add(w.saturating_mul(h));
            if total_pixels >= PARALLEL_MOTION_MIN_PIXELS {
                break;
            }
        }
    }
    if total_pixels < PARALLEL_MOTION_MIN_PIXELS {
        return 1;
    }
    thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_MOTION_WORKERS)
        .min(pair_count)
}

fn compute_inter_frame_diffs_sequential(
    frames: &[CapturedMotionFrame],
    yiq_threshold: f64,
) -> Vec<f64> {
    let pair_count = frames.len().saturating_sub(1);
    let mut out = Vec::with_capacity(pair_count);
    for pair in frames.windows(2) {
        if let [prev, curr] = pair {
            out.push(compute_diff_ratio_fast(
                &prev.image,
                &curr.image,
                yiq_threshold,
            ));
        }
    }
    out
}

fn compute_inter_frame_diffs(frames: &[CapturedMotionFrame], yiq_threshold: f64) -> Vec<f64> {
    let workers = motion_worker_count(frames);
    if workers <= 1 {
        return compute_inter_frame_diffs_sequential(frames, yiq_threshold);
    }

    let pair_count = frames.len().saturating_sub(1);
    let next_pair = AtomicUsize::new(0);
    let batches = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        let est = pair_count.div_ceil(workers);
        for _ in 0..workers {
            let next_ref = &next_pair;
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(est);
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= pair_count {
                        break;
                    }
                    if let (Some(prev), Some(curr)) =
                        (frames.get(idx), frames.get(idx.saturating_add(1)))
                    {
                        let ratio =
                            compute_diff_ratio_fast(&prev.image, &curr.image, yiq_threshold);
                        local.push((idx, ratio));
                    }
                }
                local
            }));
        }

        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            if let Ok(local) = handle.join() {
                results.push(local);
            }
        }
        results
    });

    let mut out = vec![0.0_f64; pair_count];
    for batch in batches {
        for (idx, ratio) in batch {
            if let Some(slot) = out.get_mut(idx) {
                *slot = ratio;
            }
        }
    }
    out
}

fn percentile_95(sorted: &[f64]) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    // Nearest-rank p95 index using integer ceiling: ceil(0.95 * N) - 1
    let len = sorted.len();
    let rank = (len.saturating_mul(95)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(len.saturating_sub(1));
    sorted.get(idx).copied().unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::{CapturedMotionFrame, MotionBudget, MotionFrameSample, evaluate_motion};
    use crate::image_io::{PixelRect, Rgba, RgbaImage};

    #[test]
    fn passes_smooth_120hz_animation_and_catches_jank() {
        let mut frames = Vec::new();
        for i in 0_u32..6_u32 {
            let mut img =
                RgbaImage::new_filled(120, 40, Rgba::rgb(26, 20, 30)).expect("alloc image");
            let bar_w = 10_u32.saturating_add(i.saturating_mul(18));
            img.fill_rect(PixelRect::new(10, 14, bar_w, 12), Rgba::rgb(68, 178, 152));
            frames.push(CapturedMotionFrame {
                sample: MotionFrameSample {
                    frame_index: i,
                    timestamp_ms: f64::from(i) * 8.3,
                    frame_duration_ms: 8.1,
                    progress: f64::from(i) / 5.0,
                    inter_frame_diff_ratio: 0.0,
                },
                image: img,
            });
        }

        let budget = MotionBudget {
            max_frame_time_ms: 12.0,
            p95_frame_time_ms: 12.0,
            max_settle_ms: 100.0,
            ..MotionBudget::default()
        };
        let ok = evaluate_motion(&frames, &budget);
        assert!(
            ok.passed,
            "expected smooth motion pass: {:?}",
            ok.violations
        );

        if let Some(spike) = frames.get_mut(3) {
            spike.sample.frame_duration_ms = 42.5;
        }
        let jank = evaluate_motion(&frames, &budget);
        assert!(!jank.passed);
        assert_eq!(jank.dropped_frames, 1);
    }

    #[test]
    fn parallel_motion_diffs_match_sequential_zero_ulp() {
        let mut frames = Vec::with_capacity(12);
        for i in 0_u32..12_u32 {
            // 320x240 x 11 pairs = 844,800 pixels > PARALLEL_MOTION_MIN_PIXELS
            let mut img =
                RgbaImage::new_filled(320, 240, Rgba::rgb(26, 20, 30)).expect("alloc frame");
            // Keep frames 4 and 5 identical to exercise mixed identical + changing pairs.
            let step = if i == 5 { 4 } else { i };
            img.fill_rect(
                PixelRect::new(16 + step * 18, 40, 64, 120),
                Rgba::rgb(68, 178, 152),
            );
            frames.push(CapturedMotionFrame {
                sample: MotionFrameSample {
                    frame_index: i,
                    timestamp_ms: f64::from(i) * 8.33,
                    frame_duration_ms: 8.1,
                    progress: f64::from(i) / 11.0,
                    inter_frame_diff_ratio: 0.0,
                },
                image: img,
            });
        }

        let thresh = crate::visual_diff::VisualDiffConfig::default().yiq_threshold;
        let par = super::compute_inter_frame_diffs(&frames, thresh);
        let seq = super::compute_inter_frame_diffs_sequential(&frames, thresh);
        assert_eq!(par.len(), seq.len());
        for (idx, (p, s)) in par.iter().zip(seq.iter()).enumerate() {
            assert_eq!(p.to_bits(), s.to_bits(), "0-ULP mismatch at pair {idx}");
        }
        assert_eq!(
            par.get(4).copied().map(f64::to_bits),
            Some(0.0_f64.to_bits())
        );

        let report = evaluate_motion(
            &frames,
            &MotionBudget {
                max_frame_time_ms: 12.0,
                p95_frame_time_ms: 12.0,
                max_settle_ms: 120.0,
                ..MotionBudget::default()
            },
        );
        assert!(report.passed);
        assert_eq!(report.frame_count, 12);
        assert!(report.peak_inter_frame_diff_ratio > 0.0);
    }

    #[test]
    fn motion_edge_counts_and_odd_resolutions_match_sequential_zero_ulp() {
        let thresh = crate::visual_diff::VisualDiffConfig::default().yiq_threshold;
        let mk_frame = |idx: u32, w: u32, h: u32, denom: f64| -> CapturedMotionFrame {
            let mut img = RgbaImage::new_filled(w, h, Rgba::rgb(26, 20, 30)).expect("alloc frame");
            let rx = (idx.saturating_mul(11)) % w.max(1);
            let rw = (w / 3).max(1);
            let rh = (h / 3).max(1);
            img.fill_rect(PixelRect::new(rx, 0, rw, rh), Rgba::rgb(68, 178, 152));
            CapturedMotionFrame {
                sample: MotionFrameSample {
                    frame_index: idx,
                    timestamp_ms: f64::from(idx) * 8.33,
                    frame_duration_ms: 8.0,
                    progress: f64::from(idx) / denom,
                    inter_frame_diff_ratio: 0.0,
                },
                image: img,
            }
        };

        // 0, 1 (< 2), 2, and 3 frames across tiny and odd dimensions.
        for (count, w, h) in [
            (0_u32, 1_u32, 1_u32),
            (1, 1, 1),
            (1, 333, 271),
            (2, 1, 1),
            (2, 17, 13),
            (3, 333, 271),
            // 4 frames (3 pairs = PARALLEL_MOTION_MIN_PAIRS) at 333x271 => 270,729 px >= 262,144
            (4, 333, 271),
            (7, 515, 177),
        ] {
            let denom = f64::from(count.saturating_sub(1).max(1));
            let frames: Vec<CapturedMotionFrame> =
                (0..count).map(|i| mk_frame(i, w, h, denom)).collect();
            let par = super::compute_inter_frame_diffs(&frames, thresh);
            let seq = super::compute_inter_frame_diffs_sequential(&frames, thresh);
            assert_eq!(
                par.len(),
                usize::try_from(count.saturating_sub(1)).unwrap_or(0)
            );
            assert_eq!(par.len(), seq.len());
            for (pair_idx, (p, s)) in par.iter().zip(seq.iter()).enumerate() {
                assert_eq!(
                    p.to_bits(),
                    s.to_bits(),
                    "0-ULP mismatch for count={count} {w}x{h} pair={pair_idx}"
                );
            }

            let report = evaluate_motion(&frames, &MotionBudget::default());
            assert_eq!(report.frame_count, usize::try_from(count).unwrap_or(0));
            if count < 2 {
                assert_eq!(
                    report.peak_inter_frame_diff_ratio.to_bits(),
                    0.0_f64.to_bits()
                );
            }
        }

        // Mixed odd resolutions across adjacent frames above parallel threshold.
        let mixed_dims = [
            (333_u32, 271_u32),
            (335, 269),
            (331, 273),
            (337, 267),
            (333, 271),
        ];
        let mixed_frames: Vec<CapturedMotionFrame> = mixed_dims
            .iter()
            .enumerate()
            .map(|(i, &(w, h))| {
                let idx = u32::try_from(i).unwrap_or(0);
                mk_frame(idx, w, h, 4.0)
            })
            .collect();
        let par = super::compute_inter_frame_diffs(&mixed_frames, thresh);
        let seq = super::compute_inter_frame_diffs_sequential(&mixed_frames, thresh);
        assert_eq!(par.len(), seq.len());
        for (pair_idx, (p, s)) in par.iter().zip(seq.iter()).enumerate() {
            assert_eq!(
                p.to_bits(),
                s.to_bits(),
                "0-ULP mismatch on mixed odd dims pair={pair_idx}"
            );
        }
    }
}
