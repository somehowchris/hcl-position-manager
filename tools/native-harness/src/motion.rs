//! Multi-frame animation pacing, settle latency, and frame-time budget assertions.

use std::num::NonZeroUsize;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;

use serde::{Deserialize, Serialize};

use crate::image_io::{Rgba, RgbaImage};
use crate::visual_diff::{VisualDiffConfig, compute_diff_ratio_fast};

/// Minimum adjacent frame pairs before spawning parallel motion diff workers.
const PARALLEL_MOTION_MIN_PAIRS: usize = 3;

/// Minimum aggregate compared pixels across adjacent pairs before spawning worker threads.
const PARALLEL_MOTION_MIN_PIXELS: u64 = 262_144;

/// Target pixel workload per spawned motion worker to avoid oversubscribing tiny captures.
const PARALLEL_MOTION_PIXELS_PER_WORKER: u64 = 262_144;

/// Upper bound on concurrent scoped worker threads for motion frame diffing.
/// Eight workers saturate DRAM bandwidth on multi-megabyte frame sequences without
/// incurring 24-thread spawn/join overhead.
const MAX_MOTION_WORKERS: usize = 8;

/// Consecutive pairs claimed per work-stealing step so adjacent frames stay warm in L2/L3 cache.
const MOTION_PAIR_CHUNK: usize = 3;

/// Stack-allocated atomic slot capacity for parallel inter-frame diff ratios.
const STACK_PAIR_SLOTS: usize = 64;

/// Maximum theoretical YIQ squared perceptual distance (Kotsarenko & Ramos, 2010).
const MAX_YIQ_DELTA: f64 = 35_215.0;

/// Certified `f32` quadratic YIQ coefficients (`A..F`) matching `visual_diff` 0-ULP.
const YIQ_F32_A: f32 = 0.160_096_07;
const YIQ_F32_B: f32 = 0.249_814_7;
const YIQ_F32_C: f32 = 0.056_532_124;
const YIQ_F32_D: f32 = 0.036_225_63;
const YIQ_F32_E: f32 = -0.054_354_165;
const YIQ_F32_F: f32 = 0.056_985_66;
const YIQ_F32_MARGIN: f32 = 0.5;
const ALPHA_MASK_128: u128 = 0xff00_0000_ff00_0000_ff00_0000_ff00_0000;
const PAD_BG: Rgba = Rgba::rgb(24, 18, 28);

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

        samples.push(MotionFrameSample {
            frame_index: frame.sample.frame_index,
            timestamp_ms: frame.sample.timestamp_ms,
            frame_duration_ms: frame.sample.frame_duration_ms,
            progress: frame.sample.progress,
            inter_frame_diff_ratio: inter_diff,
        });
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

fn cached_available_parallelism() -> usize {
    static PARALLELISM: OnceLock<usize> = OnceLock::new();
    *PARALLELISM.get_or_init(|| thread::available_parallelism().map_or(1, NonZeroUsize::get))
}

fn motion_worker_count(frames: &[CapturedMotionFrame]) -> usize {
    let pair_count = frames.len().saturating_sub(1);
    if pair_count < PARALLEL_MOTION_MIN_PAIRS {
        return 1;
    }
    let max_workers = cached_available_parallelism()
        .min(MAX_MOTION_WORKERS)
        .min(pair_count);
    if max_workers <= 1 {
        return 1;
    }
    let saturation_pixels = u64::try_from(max_workers).map_or(u64::MAX, |w| {
        w.saturating_mul(PARALLEL_MOTION_PIXELS_PER_WORKER)
    });
    let mut total_pixels = 0_u64;
    for pair in frames.windows(2) {
        if let [prev, curr] = pair {
            let w = u64::from(prev.image.width().max(curr.image.width()));
            let h = u64::from(prev.image.height().max(curr.image.height()));
            total_pixels = total_pixels.saturating_add(w.saturating_mul(h));
            if total_pixels >= saturation_pixels {
                break;
            }
        }
    }
    if total_pixels < PARALLEL_MOTION_MIN_PIXELS {
        return 1;
    }
    let pixel_workers = usize::try_from((total_pixels / PARALLEL_MOTION_PIXELS_PER_WORKER).max(1))
        .unwrap_or(max_workers);
    max_workers.min(pixel_workers)
}

#[derive(Clone, Copy)]
struct YiqFastBounds {
    lo: f32,
    hi: f32,
}

impl YiqFastBounds {
    fn from_sq_limit(yiq_sq_limit: f64) -> Option<Self> {
        let approx = yiq_f64_to_f32_approx(yiq_sq_limit)?;
        Some(Self {
            lo: approx - YIQ_F32_MARGIN,
            hi: approx + YIQ_F32_MARGIN,
        })
    }
}

fn yiq_f64_to_f32_approx(v: f64) -> Option<f32> {
    if !v.is_finite() || !(0.0..=MAX_YIQ_DELTA).contains(&v) {
        return None;
    }
    let bits = (v * 16.0).floor().to_bits();
    if bits == 0 {
        return Some(0.0);
    }
    let exp = i32::try_from((bits >> 52) & 0x7ff)
        .ok()?
        .checked_sub(1023)?;
    if exp < 0 {
        return Some(0.0);
    }
    let shift = u32::try_from(52_i32.checked_sub(exp)?).ok()?;
    let mantissa = (bits & 0x000f_ffff_ffff_ffff) | 0x0010_0000_0000_0000;
    let q = u32::try_from(mantissa >> shift).ok()?;
    let hi = f32::from(u16::try_from(q >> 16).ok()?);
    let lo = f32::from(u16::try_from(q & 0xffff).ok()?);
    Some((hi * 65_536.0_f32 + lo) * 0.0625_f32)
}

#[inline]
fn blend_white_raw(c: [u8; 4]) -> (f64, f64, f64) {
    if c[3] == 255 {
        return (f64::from(c[0]), f64::from(c[1]), f64::from(c[2]));
    }
    let alpha = f64::from(c[3]) / 255.0;
    let inv = 1.0 - alpha;
    (
        f64::from(c[0]) * alpha + 255.0 * inv,
        f64::from(c[1]) * alpha + 255.0 * inv,
        f64::from(c[2]) * alpha + 255.0 * inv,
    )
}

#[inline]
fn yiq_delta_squared_raw(left: [u8; 4], right: [u8; 4]) -> f64 {
    if left == right {
        return 0.0;
    }
    let (dr, dg, db) = if left[3] == 255 && right[3] == 255 {
        (
            f64::from(left[0]) - f64::from(right[0]),
            f64::from(left[1]) - f64::from(right[1]),
            f64::from(left[2]) - f64::from(right[2]),
        )
    } else {
        let (ar, ag, ab) = blend_white_raw(left);
        let (br, bg, bb) = blend_white_raw(right);
        (ar - br, ag - bg, ab - bb)
    };
    let luma = 0.298_895_31 * dr + 0.586_622_47 * dg + 0.114_482_23 * db;
    let in_phase = 0.595_977_99 * dr - 0.274_176_10 * dg - 0.321_801_89 * db;
    let quad = 0.211_470_17 * dr - 0.522_617_11 * dg + 0.311_146_94 * db;
    0.5053 * luma * luma + 0.299 * in_phase * in_phase + 0.1957 * quad * quad
}

#[inline]
fn yiq_opaque_f32(left: [u8; 4], right: [u8; 4]) -> f32 {
    let dr = f32::from(i16::from(left[0]) - i16::from(right[0]));
    let dg = f32::from(i16::from(left[1]) - i16::from(right[1]));
    let db = f32::from(i16::from(left[2]) - i16::from(right[2]));
    (YIQ_F32_A * dr * dr + YIQ_F32_B * dg * dg + YIQ_F32_C * db * db)
        + (YIQ_F32_D * dr * dg + YIQ_F32_E * dr * db + YIQ_F32_F * dg * db)
}

#[inline]
fn yiq_opaque_4x_f32(lb: &[u8; 16], rb: &[u8; 16]) -> [f32; 4] {
    let &[
        lr0,
        lg0,
        lb0,
        _,
        lr1,
        lg1,
        lb1,
        _,
        lr2,
        lg2,
        lb2,
        _,
        lr3,
        lg3,
        lb3,
        _,
    ] = lb;
    let &[
        rr0,
        rg0,
        rb0,
        _,
        rr1,
        rg1,
        rb1,
        _,
        rr2,
        rg2,
        rb2,
        _,
        rr3,
        rg3,
        rb3,
        _,
    ] = rb;
    let dr = [
        f32::from(i16::from(lr0) - i16::from(rr0)),
        f32::from(i16::from(lr1) - i16::from(rr1)),
        f32::from(i16::from(lr2) - i16::from(rr2)),
        f32::from(i16::from(lr3) - i16::from(rr3)),
    ];
    let dg = [
        f32::from(i16::from(lg0) - i16::from(rg0)),
        f32::from(i16::from(lg1) - i16::from(rg1)),
        f32::from(i16::from(lg2) - i16::from(rg2)),
        f32::from(i16::from(lg3) - i16::from(rg3)),
    ];
    let db = [
        f32::from(i16::from(lb0) - i16::from(rb0)),
        f32::from(i16::from(lb1) - i16::from(rb1)),
        f32::from(i16::from(lb2) - i16::from(rb2)),
        f32::from(i16::from(lb3) - i16::from(rb3)),
    ];
    let mut out = [0.0_f32; 4];
    for (((&r, &g), &b), dst) in dr.iter().zip(dg.iter()).zip(db.iter()).zip(out.iter_mut()) {
        *dst = (YIQ_F32_A * r * r + YIQ_F32_B * g * g + YIQ_F32_C * b * b)
            + (YIQ_F32_D * r * g + YIQ_F32_E * r * b + YIQ_F32_F * g * b);
    }
    out
}

#[inline]
fn fast_is_diff(
    lp: [u8; 4],
    rp: [u8; 4],
    yiq_sq_limit: f64,
    bounds: Option<YiqFastBounds>,
) -> bool {
    if lp == rp {
        return false;
    }
    if let Some(b) = bounds
        && lp[3] == 255
        && rp[3] == 255
    {
        let q = yiq_opaque_f32(lp, rp);
        if q > b.hi {
            return true;
        }
        if q < b.lo {
            return false;
        }
    }
    yiq_delta_squared_raw(lp, rp) > yiq_sq_limit
}

#[inline]
fn count_diff_row_fast(
    l_row: &[u8],
    r_row: &[u8],
    yiq_sq_limit: f64,
    fast_bounds: Option<YiqFastBounds>,
) -> u32 {
    if l_row == r_row {
        return 0;
    }
    let mut diff_pixels: u32 = 0;
    let (l_blocks, l_tail) = l_row.as_chunks::<16>();
    let (r_blocks, r_tail) = r_row.as_chunks::<16>();

    for (lb, rb) in l_blocks.iter().zip(r_blocks.iter()) {
        let (lv, rv) = (u128::from_ne_bytes(*lb), u128::from_ne_bytes(*rb));
        if lv == rv {
            continue;
        }
        if let Some(bounds) = fast_bounds
            && (lv & rv & ALPHA_MASK_128) == ALPHA_MASK_128
        {
            let qs = yiq_opaque_4x_f32(lb, rb);
            let mut hits: u32 = 0;
            let mut boundary = false;
            for &q in &qs {
                hits = hits.wrapping_add(u32::from(q > bounds.hi));
                boundary |= q >= bounds.lo && q <= bounds.hi;
            }
            if !boundary {
                diff_pixels = diff_pixels.wrapping_add(hits);
                continue;
            }
            for ((&lp, &rp), &q) in lb
                .as_chunks::<4>()
                .0
                .iter()
                .zip(rb.as_chunks::<4>().0.iter())
                .zip(qs.iter())
            {
                if q > bounds.hi
                    || (q >= bounds.lo && lp != rp && yiq_delta_squared_raw(lp, rp) > yiq_sq_limit)
                {
                    diff_pixels = diff_pixels.wrapping_add(1);
                }
            }
            continue;
        }
        for (&lp, &rp) in lb
            .as_chunks::<4>()
            .0
            .iter()
            .zip(rb.as_chunks::<4>().0.iter())
        {
            diff_pixels = diff_pixels.wrapping_add(u32::from(fast_is_diff(
                lp,
                rp,
                yiq_sq_limit,
                fast_bounds,
            )));
        }
    }
    for (&lp, &rp) in l_tail
        .as_chunks::<4>()
        .0
        .iter()
        .zip(r_tail.as_chunks::<4>().0.iter())
    {
        diff_pixels =
            diff_pixels.wrapping_add(u32::from(fast_is_diff(lp, rp, yiq_sq_limit, fast_bounds)));
    }
    diff_pixels
}

/// Single-threaded 0-ULP certified YIQ diff ratio used inside flat motion workers so adjacent-pair
/// parallelism never nests inner `visual_diff` thread pools.
fn compute_diff_ratio_single_thread(
    left: &RgbaImage,
    right: &RgbaImage,
    yiq_sq_limit: f64,
    fast_bounds: Option<YiqFastBounds>,
) -> f64 {
    let (lw, lh, rw, rh) = (left.width(), left.height(), right.width(), right.height());
    let (width, height) = (lw.max(rw), lh.max(rh));
    let compared_pixels = width.saturating_mul(height);
    if compared_pixels == 0 {
        return 0.0;
    }

    if lw == rw && lh == rh {
        let (l_bytes, r_bytes) = (left.as_bytes(), right.as_bytes());
        if l_bytes == r_bytes {
            return 0.0;
        }
        let Some(row_bytes) = usize::try_from(width).ok().and_then(|w| w.checked_mul(4)) else {
            return 0.0;
        };
        let mut diff_pixels: u32 = 0;
        for (l_row, r_row) in l_bytes
            .chunks_exact(row_bytes)
            .zip(r_bytes.chunks_exact(row_bytes))
        {
            diff_pixels = diff_pixels.saturating_add(count_diff_row_fast(
                l_row,
                r_row,
                yiq_sq_limit,
                fast_bounds,
            ));
        }
        return f64::from(diff_pixels) / f64::from(compared_pixels);
    }

    let (Some(l_stride), Some(r_stride), Some(min_w_bytes)) = (
        usize::try_from(lw).ok().and_then(|w| w.checked_mul(4)),
        usize::try_from(rw).ok().and_then(|w| w.checked_mul(4)),
        usize::try_from(lw.min(rw))
            .ok()
            .and_then(|w| w.checked_mul(4)),
    ) else {
        return 0.0;
    };
    let (l_bytes, r_bytes) = (left.as_bytes(), right.as_bytes());
    let pad_px = [PAD_BG.r, PAD_BG.g, PAD_BG.b, PAD_BG.a];
    let count_pad = |row: &[u8]| -> u32 {
        let mut hits: u32 = 0;
        for &px in row.as_chunks::<4>().0 {
            hits = hits.wrapping_add(u32::from(fast_is_diff(
                px,
                pad_px,
                yiq_sq_limit,
                fast_bounds,
            )));
        }
        hits
    };
    let mut diff_pixels: u32 = 0;
    for y in 0..height {
        let Ok(y_us) = usize::try_from(y) else {
            break;
        };
        let l_row = (y < lh)
            .then(|| {
                y_us.checked_mul(l_stride)
                    .and_then(|o| o.checked_add(l_stride).and_then(|e| l_bytes.get(o..e)))
            })
            .flatten();
        let r_row = (y < rh)
            .then(|| {
                y_us.checked_mul(r_stride)
                    .and_then(|o| o.checked_add(r_stride).and_then(|e| r_bytes.get(o..e)))
            })
            .flatten();
        match (l_row, r_row) {
            (Some(lr), Some(rr)) => {
                if let (Some(lo), Some(ro)) = (lr.get(..min_w_bytes), rr.get(..min_w_bytes)) {
                    diff_pixels = diff_pixels.saturating_add(count_diff_row_fast(
                        lo,
                        ro,
                        yiq_sq_limit,
                        fast_bounds,
                    ));
                }
                if let Some(tail) = lr.get(min_w_bytes..) {
                    diff_pixels = diff_pixels.saturating_add(count_pad(tail));
                }
                if let Some(tail) = rr.get(min_w_bytes..) {
                    diff_pixels = diff_pixels.saturating_add(count_pad(tail));
                }
            }
            (Some(row), None) | (None, Some(row)) => {
                diff_pixels = diff_pixels.saturating_add(count_pad(row));
            }
            (None, None) => {}
        }
    }
    f64::from(diff_pixels) / f64::from(compared_pixels)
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

fn run_flat_motion_pool(
    frames: &[CapturedMotionFrame],
    slots: &[AtomicU64],
    workers: usize,
    yiq_sq_limit: f64,
    fast_bounds: Option<YiqFastBounds>,
) {
    let pair_count = slots.len();
    let chunk = (pair_count / workers).clamp(1, MOTION_PAIR_CHUNK);
    let next_pair = AtomicUsize::new(0);
    let drain = || loop {
        let start = next_pair.fetch_add(chunk, Ordering::Relaxed);
        if start >= pair_count {
            break;
        }
        let end = start.saturating_add(chunk).min(pair_count);
        for idx in start..end {
            if let (Some(prev), Some(curr), Some(slot)) = (
                frames.get(idx),
                frames.get(idx.saturating_add(1)),
                slots.get(idx),
            ) {
                let ratio = compute_diff_ratio_single_thread(
                    &prev.image,
                    &curr.image,
                    yiq_sq_limit,
                    fast_bounds,
                );
                slot.store(ratio.to_bits(), Ordering::Relaxed);
            }
        }
    };

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        for _ in 1..workers {
            if let Ok(handle) = thread::Builder::new().spawn_scoped(scope, drain) {
                handles.push(handle);
            }
        }
        drain();
        for handle in handles {
            let _ = handle.join();
        }
    });
}

fn compute_inter_frame_diffs(frames: &[CapturedMotionFrame], yiq_threshold: f64) -> Vec<f64> {
    let workers = motion_worker_count(frames);
    if workers <= 1 {
        return compute_inter_frame_diffs_sequential(frames, yiq_threshold);
    }

    let pair_count = frames.len().saturating_sub(1);
    let yiq_sq_limit = MAX_YIQ_DELTA * yiq_threshold * yiq_threshold;
    let fast_bounds = YiqFastBounds::from_sq_limit(yiq_sq_limit);
    let mut out = Vec::with_capacity(pair_count);

    if pair_count <= STACK_PAIR_SLOTS {
        let stack_slots: [AtomicU64; STACK_PAIR_SLOTS] = std::array::from_fn(|_| AtomicU64::new(0));
        if let Some(slots) = stack_slots.get(..pair_count) {
            run_flat_motion_pool(frames, slots, workers, yiq_sq_limit, fast_bounds);
            for slot in slots {
                out.push(f64::from_bits(slot.load(Ordering::Relaxed)));
            }
        }
    } else {
        let mut heap_slots = Vec::with_capacity(pair_count);
        for _ in 0..pair_count {
            heap_slots.push(AtomicU64::new(0));
        }
        run_flat_motion_pool(frames, &heap_slots, workers, yiq_sq_limit, fast_bounds);
        for slot in &heap_slots {
            out.push(f64::from_bits(slot.load(Ordering::Relaxed)));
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

    #[test]
    fn flat_pool_alpha_boundary_thresholds_and_over_64_pairs_match_zero_ulp() {
        // Exercises heap-slot path (> STACK_PAIR_SLOTS = 64 pairs) plus alpha blending,
        // boundary YIQ deltas, and edge thresholds (0.0, 0.1, 1.0, NaN).
        let mut frames = Vec::with_capacity(68);
        for i in 0_u32..68_u32 {
            let mut img = RgbaImage::new_filled(128, 96, Rgba::rgb(26, 20, 30)).expect("alloc");
            let step = if i % 9 == 0 { i.saturating_sub(1) } else { i };
            // Subtle near-threshold opaque stripe + translucent alpha stripe.
            let dr = u8::try_from((step * 3) % 40).unwrap_or(0);
            img.fill_rect(
                PixelRect::new(8 + (step % 64), 10, 32, 48),
                Rgba::rgb(26_u8.saturating_add(dr), 20_u8.saturating_add(dr / 2), 30),
            );
            img.fill_rect(
                PixelRect::new(4, 64, 120, 20),
                Rgba::new(
                    180,
                    140,
                    220,
                    u8::try_from(100 + (step * 7) % 150).unwrap_or(200),
                ),
            );
            frames.push(CapturedMotionFrame {
                sample: MotionFrameSample {
                    frame_index: i,
                    timestamp_ms: f64::from(i) * 8.33,
                    frame_duration_ms: 8.0,
                    progress: f64::from(i) / 67.0,
                    inter_frame_diff_ratio: 0.0,
                },
                image: img,
            });
        }

        for thresh in [0.0_f64, 0.05, 0.1, 0.25, 1.0, f64::NAN] {
            let par = super::compute_inter_frame_diffs(&frames, thresh);
            let seq = super::compute_inter_frame_diffs_sequential(&frames, thresh);
            assert_eq!(par.len(), 67);
            assert_eq!(par.len(), seq.len());
            for (idx, (p, s)) in par.iter().zip(seq.iter()).enumerate() {
                assert_eq!(
                    p.to_bits(),
                    s.to_bits(),
                    "0-ULP mismatch at pair={idx} thresh={thresh:?}"
                );
            }
        }
    }
}
