//! Multi-frame animation pacing, settle latency, and frame-time budget assertions.

use serde::{Deserialize, Serialize};

use crate::image_io::RgbaImage;
use crate::visual_diff::{VisualDiffConfig, compare_images};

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

    let diff_cfg = VisualDiffConfig {
        detect_anti_aliasing: false,
        ..VisualDiffConfig::default()
    };

    for (idx, frame) in frames.iter().enumerate() {
        let inter_diff = if idx == 0 {
            0.0
        } else if let Some(prev) = frames.get(idx.saturating_sub(1)) {
            compare_images(Some(&prev.image), &frame.image, &diff_cfg)
                .map_or(0.0, |d| d.metrics.diff_ratio)
        } else {
            0.0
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
}
