//! Perceptual visual diffing engine: YIQ color delta, anti-aliasing neighbor tolerance,
//! ignore-mask rectangles, windowed SSIM, bounding-box change clustering, and 4-PNG artifact output.

use std::collections::VecDeque;
use std::fs;
use std::num::NonZeroUsize;
use std::path::Path;
use std::thread;

use serde::{Deserialize, Serialize};

use crate::error::{HarnessError, HarnessResult};
use crate::image_io::{PixelRect, Rgba, RgbaImage, unit_f64_to_u8};

/// Maximum theoretical YIQ squared perceptual distance (Kotsarenko & Ramos, 2010).
const MAX_YIQ_DELTA: f64 = 35_215.0;

/// Certified `f32` quadratic YIQ coefficients (`A..F`) with proven worst-case error
/// `< 0.025` against `f64` [`yiq_delta_squared_raw`] across all `256^6` opaque RGB pairs.
const YIQ_F32_A: f32 = 0.160_096_07;
const YIQ_F32_B: f32 = 0.249_814_7;
const YIQ_F32_C: f32 = 0.056_532_124;
const YIQ_F32_D: f32 = 0.036_225_63;
const YIQ_F32_E: f32 = -0.054_354_165;
const YIQ_F32_F: f32 = 0.056_985_66;
/// Conservative safety margin (`0.5` YIQ^2 >> `0.0625 + 0.025` quantization + rounding bound).
const YIQ_F32_MARGIN: f32 = 0.5;
const ALPHA_MASK_128: u128 = 0xff00_0000_ff00_0000_ff00_0000_ff00_0000;

#[expect(
    clippy::indexing_slicing,
    reason = "compile-time LUT construction with loop index strictly bounded by 256"
)]
const fn make_luma_lut(coeff: f64) -> [f64; 256] {
    let mut table = [0.0_f64; 256];
    let (mut i, mut f) = (0_usize, 0.0_f64);
    while i < 256 {
        table[i] = coeff * f;
        f += 1.0;
        i += 1;
    }
    table
}

const LUMA_R: [f64; 256] = make_luma_lut(0.298_895_31);
const LUMA_G: [f64; 256] = make_luma_lut(0.586_622_47);
const LUMA_B: [f64; 256] = make_luma_lut(0.114_482_23);

const fn u8_to_u32_const(v: u8) -> u32 {
    u32::from_le_bytes([v, 0, 0, 0])
}

const fn u32_to_u8_clamped_const(v: u32) -> u8 {
    let clamped = if v > 255 { 255 } else { v };
    let [lo, _, _, _] = clamped.to_le_bytes();
    lo
}

#[expect(
    clippy::indexing_slicing,
    reason = "compile-time LUT construction with loop index strictly bounded by 256"
)]
const fn make_dim_lut_rgba() -> [[u8; 4]; 256] {
    let mut table = [[0_u8; 4]; 256];
    let mut i: usize = 0;
    let mut lum: u32 = 0;
    while i < 256 {
        let dimmed = u32_to_u8_clamped_const((lum * 35) / 100 + 18);
        table[i] = [dimmed, dimmed, dimmed.saturating_add(4), 255];
        lum += 1;
        i += 1;
    }
    table
}

#[expect(
    clippy::indexing_slicing,
    reason = "compile-time LUT construction with loop index strictly bounded by 256"
)]
const fn make_aa_tint_lut_rgba() -> [[u8; 4]; 256] {
    let mut table = [[0_u8; 4]; 256];
    let mut i: usize = 0;
    while i < 256 {
        let [dr, dg, db, _] = DIM_LUT_RGBA[i];
        let r = u32_to_u8_clamped_const((224 * 150 + u8_to_u32_const(dr) * 105 + 127) / 255);
        let g = u32_to_u8_clamped_const((176 * 150 + u8_to_u32_const(dg) * 105 + 127) / 255);
        let b = u32_to_u8_clamped_const((64 * 150 + u8_to_u32_const(db) * 105 + 127) / 255);
        table[i] = [r, g, b, 255];
        i += 1;
    }
    table
}

const DIM_LUT_RGBA: [[u8; 4]; 256] = make_dim_lut_rgba();
const AA_TINT_LUT_RGBA: [[u8; 4]; 256] = make_aa_tint_lut_rgba();

const ROW_SELECTOR_PREFIX: [u64; 9] = [
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0001,
    0x0000_0000_0000_0101,
    0x0000_0000_0001_0101,
    0x0000_0000_0101_0101,
    0x0000_0001_0101_0101,
    0x0000_0101_0101_0101,
    0x0001_0101_0101_0101,
    0x0101_0101_0101_0101,
];

const COL_MASK_PREFIX: [u64; 9] = [0x00, 0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff];

/// Pre-indexed horizontal ignore spans partitioned into disjoint sorted Y-bands.
///
/// Eliminates `O(W * H * R)` per-pixel ignore-rect scans in both [`compare_images`]
/// and [`compute_windowed_ssim`].
struct IgnoreBand {
    y0: u32,
    y1: u32,
    span_start: usize,
    span_end: usize,
}

struct IgnoreYBandIndex {
    bands: Vec<IgnoreBand>,
    spans: Vec<(u32, u32)>,
}

impl IgnoreYBandIndex {
    fn new(rects: &[PixelRect], width: u32, height: u32) -> Self {
        if rects.is_empty() || width == 0 || height == 0 {
            return Self {
                bands: Vec::new(),
                spans: Vec::new(),
            };
        }

        let mut clamped: Vec<(u32, u32, u32, u32)> = Vec::with_capacity(rects.len());
        let mut ys: Vec<u32> = Vec::with_capacity(rects.len().saturating_mul(2));
        for r in rects {
            let x0 = r.x.min(width);
            let x1 = r.x.saturating_add(r.width).min(width);
            let y0 = r.y.min(height);
            let y1 = r.y.saturating_add(r.height).min(height);
            if x0 < x1 && y0 < y1 {
                clamped.push((y0, y1, x0, x1));
                ys.push(y0);
                ys.push(y1);
            }
        }
        if clamped.is_empty() {
            return Self {
                bands: Vec::new(),
                spans: Vec::new(),
            };
        }

        ys.sort_unstable();
        ys.dedup();
        clamped.sort_unstable_by_key(|&(y0, _, x0, x1)| (y0, x0, x1));

        let mut bands = Vec::with_capacity(ys.len().saturating_sub(1));
        let mut spans = Vec::with_capacity(clamped.len());
        let mut active: Vec<(u32, u32, u32)> = Vec::new();
        let mut next_rect: usize = 0;

        for pair in ys.windows(2) {
            let &[by0, by1] = pair else {
                continue;
            };
            while let Some(&(ry0, ry1, rx0, rx1)) = clamped.get(next_rect)
                && ry0 <= by0
            {
                if ry1 > by0 {
                    active.push((rx0, rx1, ry1));
                }
                next_rect = next_rect.saturating_add(1);
            }
            active.retain(|&(_, _, ry1)| ry1 > by0);
            if active.is_empty() {
                continue;
            }

            active.sort_unstable_by_key(|&(rx0, rx1, _)| (rx0, rx1));
            let span_start = spans.len();
            let mut cur: Option<(u32, u32)> = None;
            for &(rx0, rx1, _) in &active {
                if let Some((cx0, cx1)) = cur {
                    if rx0 <= cx1 {
                        cur = Some((cx0, cx1.max(rx1)));
                    } else {
                        spans.push((cx0, cx1));
                        cur = Some((rx0, rx1));
                    }
                } else {
                    cur = Some((rx0, rx1));
                }
            }
            if let Some(last) = cur {
                spans.push(last);
            }
            let span_end = spans.len();
            if span_end > span_start {
                bands.push(IgnoreBand {
                    y0: by0,
                    y1: by1,
                    span_start,
                    span_end,
                });
            }
        }

        Self { bands, spans }
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.bands.is_empty()
    }

    #[inline]
    fn first_band_for_y(&self, y: u32) -> usize {
        self.bands.partition_point(|b| b.y1 <= y)
    }

    #[inline]
    fn row_spans(&self, y: u32, cursor: &mut usize) -> &[(u32, u32)] {
        while let Some(b) = self.bands.get(*cursor)
            && b.y1 <= y
        {
            *cursor = cursor.saturating_add(1);
        }
        let Some(b) = self.bands.get(*cursor) else {
            return &[];
        };
        if y < b.y0 {
            return &[];
        }
        self.spans.get(b.span_start..b.span_end).unwrap_or(&[])
    }

    fn ignored_pixels_in_y_range(&self, y_start: u32, y_end: u32) -> u32 {
        if self.bands.is_empty() || y_start >= y_end {
            return 0;
        }
        let mut total: u32 = 0;
        let mut idx = self.first_band_for_y(y_start);
        while let Some(b) = self.bands.get(idx)
            && b.y0 < y_end
        {
            let ov_y0 = b.y0.max(y_start);
            let ov_y1 = b.y1.min(y_end);
            let bh = ov_y1.saturating_sub(ov_y0);
            if bh > 0 {
                let mut row_w: u32 = 0;
                for &(x0, x1) in self.spans.get(b.span_start..b.span_end).unwrap_or(&[]) {
                    row_w = row_w.saturating_add(x1.saturating_sub(x0));
                }
                total = total.saturating_add(bh.saturating_mul(row_w));
            }
            idx = idx.saturating_add(1);
        }
        total
    }
}

enum ScopedTask<'scope, T> {
    Spawned(thread::ScopedJoinHandle<'scope, T>),
    Inline(T),
}

impl<T> ScopedTask<'_, T> {
    fn join_ok(self) -> Option<T> {
        match self {
            Self::Spawned(handle) => handle.join().ok(),
            Self::Inline(value) => Some(value),
        }
    }
}

fn spawn_scoped_copy<'scope, 'env, F, T>(
    scope: &'scope thread::Scope<'scope, 'env>,
    job: F,
) -> ScopedTask<'scope, T>
where
    F: FnOnce() -> T + Copy + Send + 'scope,
    T: Send + 'scope,
{
    thread::Builder::new()
        .spawn_scoped(scope, job)
        .map_or_else(|_| ScopedTask::Inline(job()), ScopedTask::Spawned)
}

/// Converts a non-negative `f64` in `[0.0, MAX_YIQ_DELTA]` into an exact `f32` within `1/16`
/// without `as` casts.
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

/// Certified `f32` interval `[lo, hi]` around `yiq_sq_limit`:
/// `q < lo` guarantees `<= yiq_sq_limit`; `q > hi` guarantees `> yiq_sq_limit`;
/// interior `[lo..=hi]` delegates to exact `f64` [`yiq_delta_squared_raw`].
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

#[inline]
fn yiq_opaque_f32(left: [u8; 4], right: [u8; 4]) -> f32 {
    let dr = f32::from(i16::from(left[0]) - i16::from(right[0]));
    let dg = f32::from(i16::from(left[1]) - i16::from(right[1]));
    let db = f32::from(i16::from(left[2]) - i16::from(right[2]));
    (YIQ_F32_A * dr * dr + YIQ_F32_B * dg * dg + YIQ_F32_C * db * db)
        + (YIQ_F32_D * dr * dg + YIQ_F32_E * dr * db + YIQ_F32_F * dg * db)
}

/// 4-wide `SoA` opaque YIQ quadratic form designed to auto-vectorize cleanly to SSE2 `mulps`/`addps`.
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

/// Padding fill color used when baseline and actual dimensions differ.
const PAD_BG: Rgba = Rgba::rgb(24, 18, 28);

/// Coarse grid cell side length (in pixels) for spatial change clustering.
const CLUSTER_CELL_SIZE: u32 = 8;

/// Minimum total pixel count before spawning parallel worker threads for diffing/blitting.
const PARALLEL_PIXEL_THRESHOLD: u64 = 131_072;

/// Upper bound on concurrent scoped worker threads for visual diff passes.
const MAX_DIFF_WORKERS: usize = 24;

fn diff_worker_count(width: u32, height: u32, work_units: usize) -> usize {
    let pixels = u64::from(width).saturating_mul(u64::from(height));
    if pixels < PARALLEL_PIXEL_THRESHOLD || work_units <= 1 {
        return 1;
    }
    thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_DIFF_WORKERS)
        .min(work_units)
}

/// Configuration for perceptual image comparison.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualDiffConfig {
    /// Maximum allowed ratio of differing pixels (`[0.0, 1.0]`).
    pub max_diff_ratio: f64,
    /// Minimum allowed windowed SSIM (`[0.0, 1.0]`).
    pub min_ssim: f64,
    /// Normalized perceptual YIQ threshold (`[0.0, 1.0]`; default `0.08`).
    pub yiq_threshold: f64,
    /// Ignore-mask rectangles excluded from diff accounting (e.g. live clocks).
    pub ignore_rects: Vec<PixelRect>,
    /// When enabled, edge anti-aliasing pixels detected in a 3x3 neighborhood are tolerated.
    pub detect_anti_aliasing: bool,
}

impl Default for VisualDiffConfig {
    fn default() -> Self {
        Self {
            max_diff_ratio: 0.001,
            min_ssim: 0.995,
            yiq_threshold: 0.08,
            ignore_rects: Vec::new(),
            detect_anti_aliasing: true,
        }
    }
}

/// Clustered bounding box of spatially contiguous visual regressions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeCluster {
    /// Bounding-box left X in pixels.
    pub x: u32,
    /// Bounding-box top Y in pixels.
    pub y: u32,
    /// Bounding-box width in pixels.
    pub width: u32,
    /// Bounding-box height in pixels.
    pub height: u32,
    /// Number of differing pixels inside this cluster.
    pub pixel_count: u32,
    /// Peak normalized perceptual YIQ delta inside this cluster.
    pub max_yiq_delta: f64,
}

/// Quantitative metrics from perceptual visual diffing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualDiffMetrics {
    /// Whether a baseline golden existed for comparison.
    pub baseline_exists: bool,
    /// Compared surface width in pixels.
    pub width: u32,
    /// Compared surface height in pixels.
    pub height: u32,
    /// Count of non-ignored, non-AA pixels exceeding the perceptual threshold.
    pub diff_pixels: u32,
    /// Total count of non-ignored pixels compared.
    pub compared_pixels: u32,
    /// Total count of pixels covered by `ignore_rects`.
    pub ignored_pixels: u32,
    /// `diff_pixels / compared_pixels`.
    pub diff_ratio: f64,
    /// Windowed Structural Similarity Index (`8x8` luminance blocks) in `[0.0, 1.0]`.
    pub ssim: f64,
    /// Peak normalized YIQ delta observed across non-ignored pixels.
    pub max_yiq_delta: f64,
    /// Count of pixels classified as edge anti-aliasing jitter and excluded from failures.
    pub anti_aliased_skipped: u32,
    /// Spatially clustered bounding boxes of differing pixels.
    pub change_clusters: Vec<ChangeCluster>,
    /// `true` iff `baseline_exists`, `diff_ratio <= max_diff_ratio`, and `ssim >= min_ssim`.
    pub passed: bool,
    /// Configured `max_diff_ratio` threshold echoed for provenance.
    pub max_diff_ratio_threshold: f64,
    /// Configured `min_ssim` threshold echoed for provenance.
    pub min_ssim_threshold: f64,
}

/// Complete visual diff output containing metrics plus the 4 rendered PNG images.
#[derive(Debug, Clone)]
pub struct VisualDiffOutput {
    /// Quantitative diff metrics and change clusters.
    pub metrics: VisualDiffMetrics,
    /// Normalized baseline image (or explicit placeholder when baseline was missing).
    pub baseline_img: RgbaImage,
    /// Normalized actual capture image.
    pub actual_img: RgbaImage,
    /// Perceptual diff heatmap with cluster outlines and hatched ignore masks.
    pub heatmap_img: RgbaImage,
    /// Annotated tri-panel composite (`BASELINE | ACTUAL | DIFF HEATMAP`).
    pub side_by_side_img: RgbaImage,
}

/// In-memory encoded PNG bytes written by [`VisualDiffOutput::write_artifacts_encoded`].
#[derive(Debug, Clone)]
pub struct EncodedVisualArtifacts {
    /// Encoded PNG bytes of `baseline.png`.
    pub baseline_png: Vec<u8>,
    /// Encoded PNG bytes of `actual.png`.
    pub actual_png: Vec<u8>,
    /// Encoded PNG bytes of `diff-heatmap.png`.
    pub heatmap_png: Vec<u8>,
    /// Encoded PNG bytes of `side-by-side.png`.
    pub side_by_side_png: Vec<u8>,
}

impl VisualDiffOutput {
    /// Persist all 4 canonical PNG artifacts into `dir` in parallel.
    pub fn write_artifacts(&self, dir: &Path) -> HarnessResult<()> {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir).map_err(|err| HarnessError::io(dir, err))?;
        }
        let baseline_path = dir.join("baseline.png");
        let actual_path = dir.join("actual.png");
        let heatmap_path = dir.join("diff-heatmap.png");
        let sbs_path = dir.join("side-by-side.png");

        if self.baseline_img == self.actual_img {
            return thread::scope(|s| -> HarnessResult<()> {
                let h_pair = s.spawn(|| -> HarnessResult<()> {
                    let bytes = self.actual_img.encode_png_bytes()?;
                    fs::write(&baseline_path, &bytes)
                        .map_err(|err| HarnessError::io(&baseline_path, err))?;
                    fs::write(&actual_path, &bytes)
                        .map_err(|err| HarnessError::io(&actual_path, err))?;
                    Ok(())
                });
                let h_heat = s.spawn(|| self.heatmap_img.save_png(&heatmap_path));
                let r_sbs = self.side_by_side_img.save_png(&sbs_path);
                let r_pair = join_png_thread(h_pair, &baseline_path);
                let r_heat = join_png_thread(h_heat, &heatmap_path);
                r_pair?;
                r_heat?;
                r_sbs
            });
        }

        thread::scope(|s| -> HarnessResult<()> {
            let h_base = s.spawn(|| self.baseline_img.save_png(&baseline_path));
            let h_act = s.spawn(|| self.actual_img.save_png(&actual_path));
            let h_heat = s.spawn(|| self.heatmap_img.save_png(&heatmap_path));
            let r_sbs = self.side_by_side_img.save_png(&sbs_path);
            let r_base = join_png_thread(h_base, &baseline_path);
            let r_act = join_png_thread(h_act, &actual_path);
            let r_heat = join_png_thread(h_heat, &heatmap_path);
            r_base?;
            r_act?;
            r_heat?;
            r_sbs
        })
    }

    /// Persist all 4 canonical PNG artifacts into `dir` in parallel and return their encoded bytes.
    pub fn write_artifacts_encoded(&self, dir: &Path) -> HarnessResult<EncodedVisualArtifacts> {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir).map_err(|err| HarnessError::io(dir, err))?;
        }
        let baseline_path = dir.join("baseline.png");
        let actual_path = dir.join("actual.png");
        let heatmap_path = dir.join("diff-heatmap.png");
        let sbs_path = dir.join("side-by-side.png");

        if self.baseline_img == self.actual_img {
            return thread::scope(|s| -> HarnessResult<EncodedVisualArtifacts> {
                let h_pair = s.spawn(|| -> HarnessResult<Vec<u8>> {
                    let bytes = self.actual_img.encode_png_bytes()?;
                    fs::write(&baseline_path, &bytes)
                        .map_err(|err| HarnessError::io(&baseline_path, err))?;
                    fs::write(&actual_path, &bytes)
                        .map_err(|err| HarnessError::io(&actual_path, err))?;
                    Ok(bytes)
                });
                let h_heat = s.spawn(|| encode_and_write_png(&self.heatmap_img, &heatmap_path));
                let r_sbs = encode_and_write_png(&self.side_by_side_img, &sbs_path);
                let r_pair = join_png_thread(h_pair, &baseline_path);
                let r_heat = join_png_thread(h_heat, &heatmap_path);
                let actual_png = r_pair?;
                let heatmap_png = r_heat?;
                let side_by_side_png = r_sbs?;
                Ok(EncodedVisualArtifacts {
                    baseline_png: actual_png.clone(),
                    actual_png,
                    heatmap_png,
                    side_by_side_png,
                })
            });
        }

        thread::scope(|s| -> HarnessResult<EncodedVisualArtifacts> {
            let h_base = s.spawn(|| encode_and_write_png(&self.baseline_img, &baseline_path));
            let h_act = s.spawn(|| encode_and_write_png(&self.actual_img, &actual_path));
            let h_heat = s.spawn(|| encode_and_write_png(&self.heatmap_img, &heatmap_path));
            let r_sbs = encode_and_write_png(&self.side_by_side_img, &sbs_path);
            let r_base = join_png_thread(h_base, &baseline_path);
            let r_act = join_png_thread(h_act, &actual_path);
            let r_heat = join_png_thread(h_heat, &heatmap_path);
            Ok(EncodedVisualArtifacts {
                baseline_png: r_base?,
                actual_png: r_act?,
                heatmap_png: r_heat?,
                side_by_side_png: r_sbs?,
            })
        })
    }
}

fn encode_and_write_png(img: &RgbaImage, path: &Path) -> HarnessResult<Vec<u8>> {
    let bytes = img.encode_png_bytes()?;
    fs::write(path, &bytes).map_err(|err| HarnessError::io(path, err))?;
    Ok(bytes)
}

fn join_png_thread<T>(
    handle: thread::ScopedJoinHandle<'_, HarnessResult<T>>,
    path: &Path,
) -> HarnessResult<T> {
    handle.join().map_err(|_| HarnessError::PngEncode {
        path: path.to_path_buf(),
        message: "PNG encoder worker thread panicked".to_owned(),
    })?
}

/// Zero-allocation perceptual YIQ diff ratio for motion frame-to-frame checks.
///
/// Computes the exact same `diff_ratio` as [`compare_images`] with `detect_anti_aliasing = false`
/// and empty `ignore_rects`, without allocating image clones, heatmaps, SSIM buffers, clusters,
/// or side-by-side composites.
#[must_use]
pub fn compute_diff_ratio_fast(left: &RgbaImage, right: &RgbaImage, yiq_threshold: f64) -> f64 {
    let (lw, lh, rw, rh) = (left.width(), left.height(), right.width(), right.height());
    let (width, height) = (lw.max(rw), lh.max(rh));
    let compared_pixels = width.saturating_mul(height);
    if compared_pixels == 0 {
        return 0.0;
    }

    let yiq_sq_limit = MAX_YIQ_DELTA * yiq_threshold * yiq_threshold;
    let fast_bounds = YiqFastBounds::from_sq_limit(yiq_sq_limit);

    if lw == rw && lh == rh {
        let (l_bytes, r_bytes) = (left.as_bytes(), right.as_bytes());
        if l_bytes == r_bytes {
            return 0.0;
        }
        let Some(row_bytes) = usize::try_from(width).ok().and_then(|w| w.checked_mul(4)) else {
            return 0.0;
        };
        let total_rows = usize::try_from(height).unwrap_or(0);
        let workers = diff_worker_count(width, height, total_rows);
        let strip_bytes = total_rows
            .div_ceil(workers.max(1))
            .saturating_mul(row_bytes);
        let diff_pixels = if workers <= 1 || strip_bytes == 0 {
            count_diff_bytes_strip(l_bytes, r_bytes, row_bytes, yiq_sq_limit, fast_bounds)
        } else {
            thread::scope(|scope| {
                let mut tasks = Vec::with_capacity(workers);
                let mut pending: Option<(&[u8], &[u8])> = None;
                for pair in l_bytes.chunks(strip_bytes).zip(r_bytes.chunks(strip_bytes)) {
                    if let Some((ls, rs)) = pending.replace(pair) {
                        tasks.push(spawn_scoped_copy(scope, move || {
                            count_diff_bytes_strip(ls, rs, row_bytes, yiq_sq_limit, fast_bounds)
                        }));
                    }
                }
                let mut total = pending.map_or(0_u32, |(ls, rs)| {
                    count_diff_bytes_strip(ls, rs, row_bytes, yiq_sq_limit, fast_bounds)
                });
                for task in tasks {
                    total = total.saturating_add(task.join_ok().unwrap_or(0));
                }
                total
            })
        };
        return f64::from(diff_pixels) / f64::from(compared_pixels);
    }

    compute_diff_ratio_mismatched(left, right, yiq_sq_limit, fast_bounds, compared_pixels)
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

fn count_diff_bytes_strip(
    l_strip: &[u8],
    r_strip: &[u8],
    row_bytes: usize,
    yiq_sq_limit: f64,
    fast_bounds: Option<YiqFastBounds>,
) -> u32 {
    if l_strip == r_strip {
        return 0;
    }
    let mut diff_pixels: u32 = 0;
    for (l_row, r_row) in l_strip
        .chunks_exact(row_bytes)
        .zip(r_strip.chunks_exact(row_bytes))
    {
        diff_pixels = diff_pixels.saturating_add(count_diff_row_fast(
            l_row,
            r_row,
            yiq_sq_limit,
            fast_bounds,
        ));
    }
    diff_pixels
}

#[allow(clippy::too_many_arguments)]
fn count_diff_mismatched_rows(
    l_bytes: &[u8],
    r_bytes: &[u8],
    l_stride: usize,
    r_stride: usize,
    lh: u32,
    rh: u32,
    min_w_bytes: usize,
    y_start: u32,
    y_end: u32,
    yiq_sq_limit: f64,
    fast_bounds: Option<YiqFastBounds>,
) -> u32 {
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
    for y in y_start..y_end {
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
    diff_pixels
}

fn compute_diff_ratio_mismatched(
    left: &RgbaImage,
    right: &RgbaImage,
    yiq_sq_limit: f64,
    fast_bounds: Option<YiqFastBounds>,
    compared_pixels: u32,
) -> f64 {
    let (lw, lh, rw, rh) = (left.width(), left.height(), right.width(), right.height());
    let (width, height) = (lw.max(rw), lh.max(rh));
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
    let workers = diff_worker_count(width, height, usize::try_from(height).unwrap_or(0));
    let run_range = |y0: u32, y1: u32| {
        count_diff_mismatched_rows(
            l_bytes,
            r_bytes,
            l_stride,
            r_stride,
            lh,
            rh,
            min_w_bytes,
            y0,
            y1,
            yiq_sq_limit,
            fast_bounds,
        )
    };
    let diff_pixels = if workers <= 1 {
        run_range(0, height)
    } else {
        let rows_per_worker = height.div_ceil(u32::try_from(workers).unwrap_or(1)).max(1);
        thread::scope(|scope| {
            let mut tasks = Vec::with_capacity(workers);
            let mut y = 0_u32;
            while y < height {
                let y_end = y.saturating_add(rows_per_worker).min(height);
                if y_end == height {
                    tasks.push(ScopedTask::Inline(run_range(y, y_end)));
                    break;
                }
                tasks.push(spawn_scoped_copy(scope, move || run_range(y, y_end)));
                y = y_end;
            }
            let mut total: u32 = 0;
            for task in tasks {
                total = total.saturating_add(task.join_ok().unwrap_or(0));
            }
            total
        })
    };
    f64::from(diff_pixels) / f64::from(compared_pixels)
}

#[derive(Debug, Clone, Copy)]
struct ClusterCell {
    min_x: u32,
    min_y: u32,
    max_x: u32,
    max_y: u32,
    pixel_count: u32,
    max_yiq_sq: f64,
}

impl ClusterCell {
    const EMPTY: Self = Self {
        min_x: u32::MAX,
        min_y: u32::MAX,
        max_x: 0,
        max_y: 0,
        pixel_count: 0,
        max_yiq_sq: 0.0,
    };

    #[inline]
    fn record(&mut self, x: u32, y: u32, sq_delta: f64) {
        if self.pixel_count == 0 {
            self.min_x = x;
            self.min_y = y;
            self.max_x = x;
            self.max_y = y;
            self.pixel_count = 1;
            self.max_yiq_sq = sq_delta;
        } else {
            self.min_x = self.min_x.min(x);
            self.min_y = self.min_y.min(y);
            self.max_x = self.max_x.max(x);
            self.max_y = self.max_y.max(y);
            self.pixel_count = self.pixel_count.saturating_add(1);
            if sq_delta > self.max_yiq_sq {
                self.max_yiq_sq = sq_delta;
            }
        }
    }
}

type RowNeighborhood<'a> = ([&'a [[u8; 4]]; 3], [&'a [[u8; 4]]; 3]);

struct DiffStripState {
    diff_pixels: u32,
    compared_pixels: u32,
    ignored_pixels: u32,
    anti_aliased_skipped: u32,
    max_yiq_sq: f64,
    any_non_ignored_diff: bool,
    grid_w: u32,
    grid_h: u32,
    band_start: u32,
    strip_grid_len: usize,
    cluster_grid: Option<Vec<ClusterCell>>,
}

impl DiffStripState {
    fn new_full(width: u32, height: u32) -> Self {
        let grid_w = width.div_ceil(CLUSTER_CELL_SIZE);
        let grid_h = height.div_ceil(CLUSTER_CELL_SIZE);
        Self::new(grid_w, 0, grid_h)
    }

    fn new(grid_w: u32, band_start: u32, band_end: u32) -> Self {
        let strip_gh = band_end.saturating_sub(band_start);
        let strip_grid_len = usize::try_from(grid_w)
            .ok()
            .and_then(|w| {
                usize::try_from(strip_gh)
                    .ok()
                    .and_then(|h| w.checked_mul(h))
            })
            .unwrap_or(0);
        Self {
            diff_pixels: 0,
            compared_pixels: 0,
            ignored_pixels: 0,
            anti_aliased_skipped: 0,
            max_yiq_sq: 0.0,
            any_non_ignored_diff: false,
            grid_w,
            grid_h: strip_gh,
            band_start,
            strip_grid_len,
            cluster_grid: None,
        }
    }

    #[inline]
    fn record_diff_in_row(
        &mut self,
        row_cell_base: usize,
        x: u32,
        y: u32,
        x_idx: usize,
        sq_delta: f64,
    ) {
        self.diff_pixels = self.diff_pixels.saturating_add(1);
        let gidx = row_cell_base.saturating_add(x_idx >> 3);
        if let Some(cell) = self
            .cluster_grid
            .get_or_insert_with(|| vec![ClusterCell::EMPTY; self.strip_grid_len])
            .get_mut(gidx)
        {
            cell.record(x, y, sq_delta);
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn evaluate_differing_pixel(
        &mut self,
        base_bytes: &[u8],
        act_bytes: &[u8],
        base_rows: [&[[u8; 4]]; 3],
        act_rows: [&[[u8; 4]]; 3],
        width: u32,
        height: u32,
        row_bytes: usize,
        row_cell_base: usize,
        x: u32,
        y: u32,
        x_idx: usize,
        bp_raw: [u8; 4],
        ap_raw: [u8; 4],
        yiq_sq_limit: f64,
        detect_anti_aliasing: bool,
    ) -> [u8; 4] {
        self.any_non_ignored_diff = true;
        let sq_delta = yiq_delta_squared_raw(bp_raw, ap_raw);
        if sq_delta > self.max_yiq_sq {
            self.max_yiq_sq = sq_delta;
        }
        if sq_delta > yiq_sq_limit {
            let is_aa = detect_anti_aliasing
                && (is_antialiased_3rows(
                    base_bytes, act_bytes, base_rows, width, height, row_bytes, x, y, x_idx, bp_raw,
                ) || is_antialiased_3rows(
                    act_bytes, base_bytes, act_rows, width, height, row_bytes, x, y, x_idx, ap_raw,
                ));
            if is_aa {
                self.anti_aliased_skipped = self.anti_aliased_skipped.saturating_add(1);
                aa_tint_bytes(ap_raw[0], ap_raw[1], ap_raw[2])
            } else {
                self.record_diff_in_row(row_cell_base, x, y, x_idx, sq_delta);
                let norm_delta = (sq_delta / MAX_YIQ_DELTA).sqrt().clamp(0.0, 1.0);
                let hc = heat_color(norm_delta);
                [hc.r, hc.g, hc.b, hc.a]
            }
        } else {
            dim_desaturate_bytes(ap_raw[0], ap_raw[1], ap_raw[2])
        }
    }
}

/// Compare an optional baseline image against an actual image using perceptual YIQ + SSIM diffing.
///
/// When `baseline` is `None` (missing golden), generates a clean `"NEW BASELINE"` placeholder
/// so `baseline.png`, `actual.png`, `diff-heatmap.png`, and `side-by-side.png` are always emitted.
pub fn compare_images(
    baseline: Option<&RgbaImage>,
    actual: &RgbaImage,
    config: &VisualDiffConfig,
) -> HarnessResult<VisualDiffOutput> {
    let (baseline_exists, dimensions_match, width, height, base_owned, act_owned) =
        if let Some(img) = baseline {
            let dims_match = img.width() == actual.width() && img.height() == actual.height();
            let w = img.width().max(actual.width());
            let h = img.height().max(actual.height());
            if dims_match {
                (true, true, w, h, None, None)
            } else {
                let padded_base = pad_to_size(img, w, h, PAD_BG)?;
                let padded_act = pad_to_size(actual, w, h, PAD_BG)?;
                (true, false, w, h, Some(padded_base), Some(padded_act))
            }
        } else {
            let w = actual.width();
            let h = actual.height();
            let placeholder = render_missing_baseline_placeholder(w, h)?;
            (false, true, w, h, Some(placeholder), None)
        };

    let base_ref = match (&base_owned, baseline) {
        (Some(owned), _) => owned,
        (None, Some(img)) => img,
        (None, None) => actual,
    };
    let act_ref = act_owned.as_ref().unwrap_or(actual);

    let mut heatmap = RgbaImage::new_zeroed(width, height)?;
    let yiq_sq_limit = MAX_YIQ_DELTA * config.yiq_threshold * config.yiq_threshold;
    let ignore_idx = IgnoreYBandIndex::new(&config.ignore_rects, width, height);
    let mut scan = DiffStripState::new_full(width, height);

    if let Some(row_bytes) = usize::try_from(width).ok().and_then(|w| w.checked_mul(4)) {
        scan_image_rows(
            base_ref,
            act_ref,
            heatmap.as_bytes_mut(),
            row_bytes,
            width,
            height,
            yiq_sq_limit,
            config,
            &ignore_idx,
            &mut scan,
        );
    }

    let diff_ratio = if scan.compared_pixels == 0 {
        0.0
    } else {
        f64::from(scan.diff_pixels) / f64::from(scan.compared_pixels)
    };
    let max_yiq_delta = (scan.max_yiq_sq / MAX_YIQ_DELTA).sqrt().clamp(0.0, 1.0);

    let ssim = if !baseline_exists {
        0.0
    } else if !scan.any_non_ignored_diff {
        1.0
    } else {
        compute_windowed_ssim_indexed(base_ref, act_ref, &ignore_idx)
    };

    let clusters = match scan.cluster_grid {
        Some(mut grid) => extract_change_clusters_from_grid(&mut grid, scan.grid_w, scan.grid_h),
        None => Vec::new(),
    };

    // Draw ignore-mask hatched overlays and cluster bounding boxes on the heatmap.
    for rect in &config.ignore_rects {
        heatmap.draw_hatched_rect(
            *rect,
            Rgba::new(82, 198, 224, 110),
            Rgba::new(82, 198, 224, 220),
        );
    }
    for cluster in &clusters {
        let padded_rect = PixelRect::new(
            cluster.x.saturating_sub(2),
            cluster.y.saturating_sub(2),
            cluster.width.saturating_add(4).min(width),
            cluster.height.saturating_add(4).min(height),
        );
        heatmap.stroke_rect(padded_rect, 2, Rgba::rgb(255, 64, 88));
    }

    let passed = baseline_exists
        && dimensions_match
        && diff_ratio <= config.max_diff_ratio
        && ssim >= config.min_ssim;

    let metrics = VisualDiffMetrics {
        baseline_exists,
        width,
        height,
        diff_pixels: scan.diff_pixels,
        compared_pixels: scan.compared_pixels,
        ignored_pixels: scan.ignored_pixels,
        diff_ratio,
        ssim,
        max_yiq_delta,
        anti_aliased_skipped: scan.anti_aliased_skipped,
        change_clusters: clusters,
        passed,
        max_diff_ratio_threshold: config.max_diff_ratio,
        min_ssim_threshold: config.min_ssim,
    };

    let mut baseline_clone = if base_owned.is_none() {
        Some(RgbaImage::new_zeroed(width, height)?)
    } else {
        None
    };
    let mut actual_clone = if act_owned.is_none() {
        Some(RgbaImage::new_zeroed(width, height)?)
    } else {
        None
    };

    let side_by_side = build_side_by_side_and_clones(
        base_ref,
        act_ref,
        &heatmap,
        &metrics,
        baseline_clone.as_mut(),
        actual_clone.as_mut(),
    )?;

    let baseline_img = match (base_owned, baseline_clone) {
        (Some(owned), _) | (None, Some(owned)) => owned,
        (None, None) => baseline.unwrap_or(actual).clone(),
    };
    let actual_img = match (act_owned, actual_clone) {
        (Some(owned), _) | (None, Some(owned)) => owned,
        (None, None) => actual.clone(),
    };

    Ok(VisualDiffOutput {
        metrics,
        baseline_img,
        actual_img,
        heatmap_img: heatmap,
        side_by_side_img: side_by_side,
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_image_rows(
    base_padded: &RgbaImage,
    act_padded: &RgbaImage,
    heat_bytes: &mut [u8],
    row_bytes: usize,
    width: u32,
    height: u32,
    yiq_sq_limit: f64,
    config: &VisualDiffConfig,
    ignore_idx: &IgnoreYBandIndex,
    scan: &mut DiffStripState,
) {
    let base_bytes = base_padded.as_bytes();
    let act_bytes = act_padded.as_bytes();
    let total_bands = usize::try_from(scan.grid_h).unwrap_or(0);
    let workers = diff_worker_count(width, height, total_bands);

    if workers <= 1 {
        scan_row_strip(
            base_bytes,
            act_bytes,
            heat_bytes,
            row_bytes,
            width,
            height,
            0,
            height,
            yiq_sq_limit,
            config.detect_anti_aliasing,
            ignore_idx,
            scan,
        );
        return;
    }

    let bands_per_worker = scan
        .grid_h
        .div_ceil(u32::try_from(workers).unwrap_or(1))
        .max(1);
    let rows_per_worker = bands_per_worker.saturating_mul(CLUSTER_CELL_SIZE);
    let Some(strip_bytes_cap) = usize::try_from(rows_per_worker)
        .ok()
        .and_then(|r| r.checked_mul(row_bytes))
    else {
        scan_row_strip(
            base_bytes,
            act_bytes,
            heat_bytes,
            row_bytes,
            width,
            height,
            0,
            height,
            yiq_sq_limit,
            config.detect_anti_aliasing,
            ignore_idx,
            scan,
        );
        return;
    };

    let grid_w = scan.grid_w;
    let detect_aa = config.detect_anti_aliasing;
    let mut failed_strips: Vec<(usize, usize, u32, u32)> = Vec::new();
    let mut strip_results: Vec<DiffStripState> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        let mut inline_last: Option<DiffStripState> = None;
        let mut rem_heat = &mut *heat_bytes;
        let mut byte_off: usize = 0;
        let mut y_start: u32 = 0;

        while y_start < height && !rem_heat.is_empty() {
            let y_end = y_start.saturating_add(rows_per_worker).min(height);
            let strip_rows = y_end.saturating_sub(y_start);
            let strip_len = usize::try_from(strip_rows)
                .ok()
                .and_then(|r| r.checked_mul(row_bytes))
                .unwrap_or(strip_bytes_cap)
                .min(rem_heat.len());
            let (heat_strip, rest) = rem_heat.split_at_mut(strip_len);
            rem_heat = rest;
            let strip_start = byte_off;
            let strip_end = byte_off.saturating_add(strip_len);
            byte_off = strip_end;

            let band_start = y_start / CLUSTER_CELL_SIZE;
            let band_end = y_end.div_ceil(CLUSTER_CELL_SIZE);
            if y_end == height || rem_heat.is_empty() {
                let mut strip_state = DiffStripState::new(grid_w, band_start, band_end);
                scan_row_strip(
                    base_bytes,
                    act_bytes,
                    heat_strip,
                    row_bytes,
                    width,
                    height,
                    y_start,
                    y_end,
                    yiq_sq_limit,
                    detect_aa,
                    ignore_idx,
                    &mut strip_state,
                );
                inline_last = Some(strip_state);
                break;
            }
            match thread::Builder::new().spawn_scoped(scope, move || {
                let mut strip_state = DiffStripState::new(grid_w, band_start, band_end);
                scan_row_strip(
                    base_bytes,
                    act_bytes,
                    heat_strip,
                    row_bytes,
                    width,
                    height,
                    y_start,
                    y_end,
                    yiq_sq_limit,
                    detect_aa,
                    ignore_idx,
                    &mut strip_state,
                );
                strip_state
            }) {
                Ok(h) => handles.push(h),
                Err(_) => failed_strips.push((strip_start, strip_end, y_start, y_end)),
            }

            y_start = y_end;
        }

        let mut out = Vec::with_capacity(handles.len().saturating_add(1));
        for handle in handles {
            if let Ok(st) = handle.join() {
                out.push(st);
            }
        }
        if let Some(last) = inline_last {
            out.push(last);
        }
        out
    });

    for (strip_start, strip_end, ys, ye) in failed_strips {
        if let Some(heat_strip) = heat_bytes.get_mut(strip_start..strip_end) {
            let mut strip_state = DiffStripState::new(
                grid_w,
                ys / CLUSTER_CELL_SIZE,
                ye.div_ceil(CLUSTER_CELL_SIZE),
            );
            scan_row_strip(
                base_bytes,
                act_bytes,
                heat_strip,
                row_bytes,
                width,
                height,
                ys,
                ye,
                yiq_sq_limit,
                detect_aa,
                ignore_idx,
                &mut strip_state,
            );
            strip_results.push(strip_state);
        }
    }

    let mut any_cluster = false;
    for st in &strip_results {
        scan.diff_pixels = scan.diff_pixels.saturating_add(st.diff_pixels);
        scan.compared_pixels = scan.compared_pixels.saturating_add(st.compared_pixels);
        scan.ignored_pixels = scan.ignored_pixels.saturating_add(st.ignored_pixels);
        scan.anti_aliased_skipped = scan
            .anti_aliased_skipped
            .saturating_add(st.anti_aliased_skipped);
        if st.max_yiq_sq > scan.max_yiq_sq {
            scan.max_yiq_sq = st.max_yiq_sq;
        }
        if st.any_non_ignored_diff {
            scan.any_non_ignored_diff = true;
        }
        if st.cluster_grid.is_some() {
            any_cluster = true;
        }
    }

    if any_cluster {
        let mut full_grid = vec![ClusterCell::EMPTY; scan.strip_grid_len];
        let gw_us = usize::try_from(scan.grid_w).unwrap_or(0);
        for st in strip_results {
            if let Some(strip_grid) = st.cluster_grid {
                let start_off = usize::try_from(st.band_start)
                    .ok()
                    .and_then(|b| b.checked_mul(gw_us));
                if let Some(off) = start_off
                    && let Some(end) = off.checked_add(strip_grid.len())
                    && let Some(dst_slice) = full_grid.get_mut(off..end)
                {
                    dst_slice.copy_from_slice(&strip_grid);
                }
            }
        }
        scan.cluster_grid = Some(full_grid);
    }
}

#[inline]
fn row_pixels(bytes: &[u8], row_bytes: usize, y: u32) -> &[[u8; 4]] {
    usize::try_from(y)
        .ok()
        .and_then(|ry| ry.checked_mul(row_bytes))
        .and_then(|off| {
            off.checked_add(row_bytes)
                .and_then(|end| bytes.get(off..end))
        })
        .map_or(&[], |row| row.as_chunks::<4>().0)
}

#[inline]
fn load_three_rows<'a>(
    bytes: &'a [u8],
    cur_row: &'a [u8],
    row_bytes: usize,
    y: u32,
    last_y: u32,
) -> [&'a [[u8; 4]]; 3] {
    let prev_y = y.saturating_sub(1);
    let next_y = y.saturating_add(1).min(last_y);
    let cur = cur_row.as_chunks::<4>().0;
    [
        if prev_y == y {
            cur
        } else {
            row_pixels(bytes, row_bytes, prev_y)
        },
        cur,
        if next_y == y {
            cur
        } else {
            row_pixels(bytes, row_bytes, next_y)
        },
    ]
}

#[allow(clippy::too_many_arguments)]
fn scan_row_strip(
    base_bytes: &[u8],
    act_bytes: &[u8],
    heat_strip: &mut [u8],
    row_bytes: usize,
    width: u32,
    height: u32,
    y_start: u32,
    y_end: u32,
    yiq_sq_limit: f64,
    detect_anti_aliasing: bool,
    ignore_idx: &IgnoreYBandIndex,
    scan: &mut DiffStripState,
) {
    let Some(byte_start) = usize::try_from(y_start)
        .ok()
        .and_then(|y| y.checked_mul(row_bytes))
    else {
        return;
    };
    let Some(byte_end) = usize::try_from(y_end)
        .ok()
        .and_then(|y| y.checked_mul(row_bytes))
    else {
        return;
    };
    let (Some(base_strip), Some(act_strip)) = (
        base_bytes.get(byte_start..byte_end),
        act_bytes.get(byte_start..byte_end),
    ) else {
        return;
    };

    // Per-strip identical fast path: stays parallel and L2-cache resident on clean strips,
    // and accounts for all ignore masks in [y_start, y_end) in O(spans) with zero per-pixel checks.
    if base_strip == act_strip {
        let strip_pixels = y_end.saturating_sub(y_start).saturating_mul(width);
        let ignored = ignore_idx
            .ignored_pixels_in_y_range(y_start, y_end)
            .min(strip_pixels);
        scan.ignored_pixels = scan.ignored_pixels.saturating_add(ignored);
        scan.compared_pixels = scan
            .compared_pixels
            .saturating_add(strip_pixels.saturating_sub(ignored));
        fill_dim_desaturate_row(act_strip, heat_strip);
        return;
    }

    let last_y = height.saturating_sub(1);
    let gw_us = usize::try_from(scan.grid_w).unwrap_or(0);
    let mut band_cursor = if ignore_idx.is_empty() {
        0
    } else {
        ignore_idx.first_band_for_y(y_start)
    };

    for (rel_y, ((base_row, act_row), heat_row)) in base_strip
        .chunks_exact(row_bytes)
        .zip(act_strip.chunks_exact(row_bytes))
        .zip(heat_strip.chunks_exact_mut(row_bytes))
        .enumerate()
    {
        let Ok(rel_y_u32) = u32::try_from(rel_y) else {
            break;
        };
        let y = y_start.saturating_add(rel_y_u32);
        let row_spans = if ignore_idx.is_empty() {
            &[][..]
        } else {
            ignore_idx.row_spans(y, &mut band_cursor)
        };

        if row_spans.is_empty() {
            scan.compared_pixels = scan.compared_pixels.saturating_add(width);
            if base_row == act_row {
                fill_dim_desaturate_row(act_row, heat_row);
                continue;
            }
            let base_rows = load_three_rows(base_bytes, base_row, row_bytes, y, last_y);
            let act_rows = load_three_rows(act_bytes, act_row, row_bytes, y, last_y);
            let local_gy = usize::try_from((y / CLUSTER_CELL_SIZE).saturating_sub(scan.band_start))
                .unwrap_or(0);
            let row_cell_base = local_gy.saturating_mul(gw_us);
            for (x_idx, ((&bp_raw, &ap_raw), hp)) in base_rows[1]
                .iter()
                .zip(act_rows[1].iter())
                .zip(heat_row.as_chunks_mut::<4>().0.iter_mut())
                .enumerate()
            {
                if bp_raw == ap_raw {
                    *hp = dim_desaturate_bytes(ap_raw[0], ap_raw[1], ap_raw[2]);
                    continue;
                }
                let Ok(x) = u32::try_from(x_idx) else {
                    break;
                };
                *hp = scan.evaluate_differing_pixel(
                    base_bytes,
                    act_bytes,
                    base_rows,
                    act_rows,
                    width,
                    height,
                    row_bytes,
                    row_cell_base,
                    x,
                    y,
                    x_idx,
                    bp_raw,
                    ap_raw,
                    yiq_sq_limit,
                    detect_anti_aliasing,
                );
            }
            continue;
        }

        let local_gy =
            usize::try_from((y / CLUSTER_CELL_SIZE).saturating_sub(scan.band_start)).unwrap_or(0);
        let row_cell_base = local_gy.saturating_mul(gw_us);
        let mut cached_rows: Option<RowNeighborhood<'_>> = None;
        let mut cursor: u32 = 0;
        for &(ix0, ix1) in row_spans {
            if cursor < ix0 {
                scan_non_ignored_gap_strip(
                    base_bytes,
                    act_bytes,
                    base_row,
                    act_row,
                    heat_row,
                    row_bytes,
                    width,
                    height,
                    y,
                    last_y,
                    row_cell_base,
                    cursor,
                    ix0,
                    yiq_sq_limit,
                    detect_anti_aliasing,
                    &mut cached_rows,
                    scan,
                );
            }
            scan.ignored_pixels = scan.ignored_pixels.saturating_add(ix1.saturating_sub(ix0));
            if let (Some(b0), Some(b1)) = (
                usize::try_from(ix0).ok().and_then(|v| v.checked_mul(4)),
                usize::try_from(ix1).ok().and_then(|v| v.checked_mul(4)),
            ) && let (Some(a_ig), Some(h_ig)) = (act_row.get(b0..b1), heat_row.get_mut(b0..b1))
            {
                fill_dim_desaturate_row(a_ig, h_ig);
            }
            cursor = ix1;
        }
        if cursor < width {
            scan_non_ignored_gap_strip(
                base_bytes,
                act_bytes,
                base_row,
                act_row,
                heat_row,
                row_bytes,
                width,
                height,
                y,
                last_y,
                row_cell_base,
                cursor,
                width,
                yiq_sq_limit,
                detect_anti_aliasing,
                &mut cached_rows,
                scan,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_non_ignored_gap_strip<'a>(
    base_bytes: &'a [u8],
    act_bytes: &'a [u8],
    base_row: &'a [u8],
    act_row: &'a [u8],
    heat_row: &mut [u8],
    row_bytes: usize,
    width: u32,
    height: u32,
    y: u32,
    last_y: u32,
    row_cell_base: usize,
    x0: u32,
    x1: u32,
    yiq_sq_limit: f64,
    detect_anti_aliasing: bool,
    cached_rows: &mut Option<RowNeighborhood<'a>>,
    scan: &mut DiffStripState,
) {
    scan.compared_pixels = scan.compared_pixels.saturating_add(x1.saturating_sub(x0));
    let (Some(b0), Some(b1), Ok(x0_us)) = (
        usize::try_from(x0).ok().and_then(|v| v.checked_mul(4)),
        usize::try_from(x1).ok().and_then(|v| v.checked_mul(4)),
        usize::try_from(x0),
    ) else {
        return;
    };
    let (Some(b_gap), Some(a_gap), Some(h_gap)) = (
        base_row.get(b0..b1),
        act_row.get(b0..b1),
        heat_row.get_mut(b0..b1),
    ) else {
        return;
    };
    if b_gap == a_gap {
        fill_dim_desaturate_row(a_gap, h_gap);
        return;
    }
    let &mut (base_rows, act_rows) = cached_rows.get_or_insert_with(|| {
        (
            load_three_rows(base_bytes, base_row, row_bytes, y, last_y),
            load_three_rows(act_bytes, act_row, row_bytes, y, last_y),
        )
    });
    for (rel, ((&bp_raw, &ap_raw), hp)) in b_gap
        .as_chunks::<4>()
        .0
        .iter()
        .zip(a_gap.as_chunks::<4>().0.iter())
        .zip(h_gap.as_chunks_mut::<4>().0.iter_mut())
        .enumerate()
    {
        if bp_raw == ap_raw {
            *hp = dim_desaturate_bytes(ap_raw[0], ap_raw[1], ap_raw[2]);
            continue;
        }
        let x_idx = x0_us.saturating_add(rel);
        let Ok(x) = u32::try_from(x_idx) else {
            break;
        };
        *hp = scan.evaluate_differing_pixel(
            base_bytes,
            act_bytes,
            base_rows,
            act_rows,
            width,
            height,
            row_bytes,
            row_cell_base,
            x,
            y,
            x_idx,
            bp_raw,
            ap_raw,
            yiq_sq_limit,
            detect_anti_aliasing,
        );
    }
}

#[inline]
fn fill_dim_desaturate_row(act_row: &[u8], heat_row: &mut [u8]) {
    for (&[r, g, b, _], hp) in act_row
        .as_chunks::<4>()
        .0
        .iter()
        .zip(heat_row.as_chunks_mut::<4>().0.iter_mut())
    {
        *hp = dim_desaturate_bytes(r, g, b);
    }
}

/// Build an annotated `BASELINE | ACTUAL | DIFF HEATMAP` composite PNG, optionally populating
/// owned `baseline_clone` / `actual_clone` buffers in the exact same parallel row-strip pass so
/// each source row is read from memory once.
fn build_side_by_side_and_clones(
    baseline: &RgbaImage,
    actual: &RgbaImage,
    heatmap: &RgbaImage,
    metrics: &VisualDiffMetrics,
    mut baseline_clone: Option<&mut RgbaImage>,
    mut actual_clone: Option<&mut RgbaImage>,
) -> HarnessResult<RgbaImage> {
    let header_h: u32 = 34;
    let gap: u32 = 8;
    let panel_w = baseline.width();
    let panel_h = baseline.height();
    let total_w = panel_w
        .saturating_mul(3)
        .saturating_add(gap.saturating_mul(4));
    let total_h = panel_h.saturating_add(header_h).saturating_add(gap);

    let bg = Rgba::rgb(26, 20, 30);
    let mut canvas = RgbaImage::new_zeroed(total_w, total_h)?;

    let status_accent = if metrics.passed {
        Rgba::rgb(68, 178, 152) // Lagoon
    } else if !metrics.baseline_exists {
        Rgba::rgb(232, 184, 72) // Saffron
    } else {
        Rgba::rgb(220, 56, 74) // Garnet
    };

    let x0 = gap;
    let x1 = x0.saturating_add(panel_w).saturating_add(gap);
    let x2 = x1.saturating_add(panel_w).saturating_add(gap);

    // Fill header and bottom margin; panel rows + vertical gutters are filled in parallel below.
    canvas.fill_rect(PixelRect::new(0, 0, total_w, header_h), bg);
    canvas.fill_rect(
        PixelRect::new(0, header_h.saturating_add(panel_h), total_w, gap),
        bg,
    );

    // Accent hairline across top edge
    canvas.fill_rect(PixelRect::new(0, 0, total_w, 3), status_accent);

    let text_y: u32 = 12;
    let ink = Rgba::rgb(248, 244, 238);

    let base_label = if metrics.baseline_exists {
        "BASELINE"
    } else {
        "BASELINE (NEW)"
    };
    canvas.draw_text(x0.saturating_add(4), text_y, base_label, 2, ink);
    canvas.draw_text(x1.saturating_add(4), text_y, "ACTUAL", 2, ink);

    let diff_pct = metrics.diff_ratio * 100.0;
    let heat_label = format!("DIFF {diff_pct:.2}% SSIM {:.3}", metrics.ssim);
    canvas.draw_text(x2.saturating_add(4), text_y, &heat_label, 2, status_accent);

    let panel_rows_us = usize::try_from(panel_h).unwrap_or(0);
    let workers = diff_worker_count(total_w, panel_h, panel_rows_us);
    if workers > 1
        && let (
            Some(dst_stride),
            Some(src_stride),
            Some(mid_off),
            Some(mid_bytes),
            Some(x0_b),
            Some(x1_b),
            Some(x2_b),
            Some(gap_b),
        ) = (
            usize::try_from(total_w).ok().and_then(|w| w.checked_mul(4)),
            usize::try_from(panel_w).ok().and_then(|w| w.checked_mul(4)),
            usize::try_from(header_h)
                .ok()
                .and_then(|h| usize::try_from(total_w).ok().and_then(|w| h.checked_mul(w)))
                .and_then(|n| n.checked_mul(4)),
            usize::try_from(panel_h)
                .ok()
                .and_then(|h| usize::try_from(total_w).ok().and_then(|w| h.checked_mul(w)))
                .and_then(|n| n.checked_mul(4)),
            usize::try_from(x0).ok().and_then(|x| x.checked_mul(4)),
            usize::try_from(x1).ok().and_then(|x| x.checked_mul(4)),
            usize::try_from(x2).ok().and_then(|x| x.checked_mul(4)),
            usize::try_from(gap).ok().and_then(|g| g.checked_mul(4)),
        )
        && let Some(mid_end) = mid_off.checked_add(mid_bytes)
        && let Some(dst_mid) = canvas.as_bytes_mut().get_mut(mid_off..mid_end)
    {
        let bg_rgba = [bg.r, bg.g, bg.b, bg.a];
        let base_bytes = baseline.as_bytes();
        let act_bytes = actual.as_bytes();
        let heat_bytes = heatmap.as_bytes();
        let rows_per_worker = panel_rows_us.div_ceil(workers);
        let dst_chunk = rows_per_worker.saturating_mul(dst_stride);
        let src_chunk = rows_per_worker.saturating_mul(src_stride);
        if dst_chunk > 0 && src_chunk > 0 {
            let mut rem_base_clone = baseline_clone.as_deref_mut().map(RgbaImage::as_bytes_mut);
            let mut rem_act_clone = actual_clone.as_deref_mut().map(RgbaImage::as_bytes_mut);
            thread::scope(|scope| {
                for (((dst_strip, b_strip), a_strip), h_strip) in dst_mid
                    .chunks_mut(dst_chunk)
                    .zip(base_bytes.chunks(src_chunk))
                    .zip(act_bytes.chunks(src_chunk))
                    .zip(heat_bytes.chunks(src_chunk))
                {
                    let b_clone_strip = rem_base_clone.take().map(|slice| {
                        let split = b_strip.len().min(slice.len());
                        let (head, tail) = slice.split_at_mut(split);
                        rem_base_clone = Some(tail);
                        head
                    });
                    let a_clone_strip = rem_act_clone.take().map(|slice| {
                        let split = a_strip.len().min(slice.len());
                        let (head, tail) = slice.split_at_mut(split);
                        rem_act_clone = Some(tail);
                        head
                    });
                    scope.spawn(move || {
                        if let Some(bc) = b_clone_strip
                            && bc.len() == b_strip.len()
                        {
                            bc.copy_from_slice(b_strip);
                        }
                        if let Some(ac) = a_clone_strip
                            && ac.len() == a_strip.len()
                        {
                            ac.copy_from_slice(a_strip);
                        }
                        let x0_end = x0_b.saturating_add(src_stride);
                        let x1_end = x1_b.saturating_add(src_stride);
                        let x2_end = x2_b.saturating_add(src_stride);
                        let g3_end = x2_end.saturating_add(gap_b);
                        for (((d_row, b_row), a_row), h_row) in dst_strip
                            .chunks_exact_mut(dst_stride)
                            .zip(b_strip.chunks_exact(src_stride))
                            .zip(a_strip.chunks_exact(src_stride))
                            .zip(h_strip.chunks_exact(src_stride))
                        {
                            if let Some(s) = d_row.get_mut(..x0_b) {
                                s.as_chunks_mut::<4>().0.fill(bg_rgba);
                            }
                            if let Some(s) = d_row.get_mut(x0_b..x0_end) {
                                s.copy_from_slice(b_row);
                            }
                            if let Some(s) = d_row.get_mut(x0_end..x1_b) {
                                s.as_chunks_mut::<4>().0.fill(bg_rgba);
                            }
                            if let Some(s) = d_row.get_mut(x1_b..x1_end) {
                                s.copy_from_slice(a_row);
                            }
                            if let Some(s) = d_row.get_mut(x1_end..x2_b) {
                                s.as_chunks_mut::<4>().0.fill(bg_rgba);
                            }
                            if let Some(s) = d_row.get_mut(x2_b..x2_end) {
                                s.copy_from_slice(h_row);
                            }
                            if let Some(s) = d_row.get_mut(x2_end..g3_end) {
                                s.as_chunks_mut::<4>().0.fill(bg_rgba);
                            }
                        }
                    });
                }
            });
        }
    } else {
        if let Some(bc) = baseline_clone {
            bc.as_bytes_mut().copy_from_slice(baseline.as_bytes());
        }
        if let Some(ac) = actual_clone {
            ac.as_bytes_mut().copy_from_slice(actual.as_bytes());
        }
        canvas.fill_rect(PixelRect::new(0, header_h, gap, panel_h), bg);
        canvas.fill_rect(
            PixelRect::new(x0.saturating_add(panel_w), header_h, gap, panel_h),
            bg,
        );
        canvas.fill_rect(
            PixelRect::new(x1.saturating_add(panel_w), header_h, gap, panel_h),
            bg,
        );
        canvas.fill_rect(
            PixelRect::new(x2.saturating_add(panel_w), header_h, gap, panel_h),
            bg,
        );
        canvas.blit(baseline, x0, header_h);
        canvas.blit(actual, x1, header_h);
        canvas.blit(heatmap, x2, header_h);
    }

    // Subtle hairline borders around each panel
    let rule = Rgba::rgb(78, 66, 84);
    canvas.stroke_rect(PixelRect::new(x0, header_h, panel_w, panel_h), 1, rule);
    canvas.stroke_rect(PixelRect::new(x1, header_h, panel_w, panel_h), 1, rule);
    canvas.stroke_rect(
        PixelRect::new(x2, header_h, panel_w, panel_h),
        1,
        status_accent,
    );

    Ok(canvas)
}

/// Render a clean placeholder when a baseline PNG does not yet exist.
fn render_missing_baseline_placeholder(width: u32, height: u32) -> HarnessResult<RgbaImage> {
    let mut img = RgbaImage::new_filled(width, height, Rgba::rgb(32, 26, 36))?;
    img.draw_hatched_rect(
        PixelRect::new(8, 8, width.saturating_sub(16), height.saturating_sub(16)),
        Rgba::new(232, 184, 72, 34),
        Rgba::rgb(232, 184, 72),
    );
    let cx = width / 6;
    let cy = height / 2;
    img.draw_text(
        cx,
        cy.saturating_sub(12),
        "NEW SURFACE",
        2,
        Rgba::rgb(248, 242, 232),
    );
    img.draw_text(
        cx,
        cy.saturating_add(12),
        "NO GOLDEN YET",
        1,
        Rgba::rgb(232, 184, 72),
    );
    Ok(img)
}

/// Pad an image into a target `(width, height)` canvas when dimensions differ.
fn pad_to_size(src: &RgbaImage, width: u32, height: u32, bg: Rgba) -> HarnessResult<RgbaImage> {
    if src.width() == width && src.height() == height {
        return Ok(src.clone());
    }
    let mut out = RgbaImage::new_filled(width, height, bg)?;
    out.blit(src, 0, 0);
    Ok(out)
}

/// Blend RGBA onto neutral white backdrop and compute Kotsarenko-Ramos YIQ squared distance.
#[must_use]
pub fn yiq_delta_squared(left: Rgba, right: Rgba) -> f64 {
    yiq_delta_squared_raw(
        [left.r, left.g, left.b, left.a],
        [right.r, right.g, right.b, right.a],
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

/// Anti-aliasing pixel classifier adapted from Vysniauskas (2009) / pixelmatch.
///
/// Uses pre-sliced `(prev, cur, next)` rows and an instant 4-byte neighbor equality check so
/// flat interior pixels return `false` in 3 integer compares with zero floating-point math.
#[allow(clippy::too_many_arguments)]
fn is_antialiased_3rows(
    img_bytes: &[u8],
    other_bytes: &[u8],
    rows: [&[[u8; 4]]; 3],
    width: u32,
    height: u32,
    row_bytes: usize,
    x: u32,
    y: u32,
    x_idx: usize,
    center_raw: [u8; 4],
) -> bool {
    let x0 = x.saturating_sub(1);
    let y0 = y.saturating_sub(1);
    let x1 = x.saturating_add(1).min(width.saturating_sub(1));
    let y1 = y.saturating_add(1).min(height.saturating_sub(1));

    // Fast path for interior pixels (almost every pixel in a multi-megapixel frame):
    // check the 3 previous-row neighbors first (1 cache line), then short-circuit on >= 3
    // identical neighbors across the full 3x3 window in pure integer before any float math.
    if x > 0
        && x < width.saturating_sub(1)
        && y > 0
        && y < height.saturating_sub(1)
        && let Some(&[p00, p01, p02]) =
            rows[0].get(x_idx.saturating_sub(1)..=x_idx.saturating_add(1))
    {
        if p00 == center_raw && p01 == center_raw && p02 == center_raw {
            return false;
        }
        if let (Some(&[p10, _, p12]), Some(&[p20, p21, p22])) = (
            rows[1].get(x_idx.saturating_sub(1)..=x_idx.saturating_add(1)),
            rows[2].get(x_idx.saturating_sub(1)..=x_idx.saturating_add(1)),
        ) {
            let eq = u32::from(p00 == center_raw)
                .wrapping_add(u32::from(p01 == center_raw))
                .wrapping_add(u32::from(p02 == center_raw))
                .wrapping_add(u32::from(p10 == center_raw))
                .wrapping_add(u32::from(p12 == center_raw))
                .wrapping_add(u32::from(p20 == center_raw))
                .wrapping_add(u32::from(p21 == center_raw))
                .wrapping_add(u32::from(p22 == center_raw));
            if eq > 2 {
                return false;
            }

            let neighbors = [
                (x0, y0, p00),
                (x, y0, p01),
                (x1, y0, p02),
                (x0, y, p10),
                (x1, y, p12),
                (x0, y1, p20),
                (x, y1, p21),
                (x1, y1, p22),
            ];
            let mut zeroes = eq;
            let mut min_delta: f64 = 0.0;
            let mut max_delta: f64 = 0.0;
            let mut min_pos = (x, y);
            let mut max_pos = (x, y);

            let all_opaque = (center_raw[3]
                & p00[3]
                & p01[3]
                & p02[3]
                & p10[3]
                & p12[3]
                & p20[3]
                & p21[3]
                & p22[3])
                == 255;

            if all_opaque {
                let cr = i16::from(center_raw[0]);
                let cg = i16::from(center_raw[1]);
                let cb = i16::from(center_raw[2]);
                for (nx, ny, nb_raw) in neighbors {
                    if nb_raw == center_raw {
                        continue;
                    }
                    let dr = f64::from(cr - i16::from(nb_raw[0]));
                    let dg = f64::from(cg - i16::from(nb_raw[1]));
                    let db = f64::from(cb - i16::from(nb_raw[2]));
                    let delta = 0.298_895_31 * dr + 0.586_622_47 * dg + 0.114_482_23 * db;
                    if delta.abs() < 1e-6 {
                        zeroes = zeroes.saturating_add(1);
                        if zeroes > 2 {
                            return false;
                        }
                    } else if delta < min_delta {
                        min_delta = delta;
                        min_pos = (nx, ny);
                    } else if delta > max_delta {
                        max_delta = delta;
                        max_pos = (nx, ny);
                    }
                }
            } else {
                let (cr, cg, cb) = blend_white_raw(center_raw);
                for (nx, ny, nb_raw) in neighbors {
                    if nb_raw == center_raw {
                        continue;
                    }
                    let (nr, ng, nb) = blend_white_raw(nb_raw);
                    let delta = 0.298_895_31 * (cr - nr)
                        + 0.586_622_47 * (cg - ng)
                        + 0.114_482_23 * (cb - nb);
                    if delta.abs() < 1e-6 {
                        zeroes = zeroes.saturating_add(1);
                        if zeroes > 2 {
                            return false;
                        }
                    } else if delta < min_delta {
                        min_delta = delta;
                        min_pos = (nx, ny);
                    } else if delta > max_delta {
                        max_delta = delta;
                        max_pos = (nx, ny);
                    }
                }
            }

            if min_delta >= 0.0 || max_delta <= 0.0 {
                return false;
            }
            return (has_many_siblings_bytes(
                img_bytes, width, height, row_bytes, min_pos.0, min_pos.1,
            ) && has_many_siblings_bytes(
                other_bytes,
                width,
                height,
                row_bytes,
                min_pos.0,
                min_pos.1,
            )) || (has_many_siblings_bytes(
                img_bytes, width, height, row_bytes, max_pos.0, max_pos.1,
            ) && has_many_siblings_bytes(
                other_bytes,
                width,
                height,
                row_bytes,
                max_pos.0,
                max_pos.1,
            ));
        }
    }

    let mut zeroes = u32::from(x == x0 || x == x1 || y == y0 || y == y1);
    let mut min_delta: f64 = 0.0;
    let mut max_delta: f64 = 0.0;
    let mut min_pos = (x, y);
    let mut max_pos = (x, y);
    let mut center_rgb: Option<(f64, f64, f64)> = None;

    let col_lo = x_idx.saturating_sub(1);
    let col_hi = usize::try_from(x1).unwrap_or(x_idx);
    for ny in y0..=y1 {
        let row_px = match ny.cmp(&y) {
            std::cmp::Ordering::Less => rows[0],
            std::cmp::Ordering::Equal => rows[1],
            std::cmp::Ordering::Greater => rows[2],
        };
        let Some(span) = row_px.get(col_lo..=col_hi) else {
            continue;
        };
        for (offset, &nb_raw) in span.iter().enumerate() {
            let nx = x0.saturating_add(u32::try_from(offset).unwrap_or(0));
            if nx == x && ny == y {
                continue;
            }
            if nb_raw == center_raw {
                zeroes = zeroes.saturating_add(1);
                if zeroes > 2 {
                    return false;
                }
                continue;
            }
            let (cr, cg, cb) = *center_rgb.get_or_insert_with(|| blend_white_raw(center_raw));
            let (nr, ng, nb) = blend_white_raw(nb_raw);
            let delta =
                0.298_895_31 * (cr - nr) + 0.586_622_47 * (cg - ng) + 0.114_482_23 * (cb - nb);
            if delta.abs() < 1e-6 {
                zeroes = zeroes.saturating_add(1);
                if zeroes > 2 {
                    return false;
                }
            } else if delta < min_delta {
                min_delta = delta;
                min_pos = (nx, ny);
            } else if delta > max_delta {
                max_delta = delta;
                max_pos = (nx, ny);
            }
        }
    }

    if min_delta >= 0.0 || max_delta <= 0.0 {
        return false;
    }

    (has_many_siblings_bytes(img_bytes, width, height, row_bytes, min_pos.0, min_pos.1)
        && has_many_siblings_bytes(other_bytes, width, height, row_bytes, min_pos.0, min_pos.1))
        || (has_many_siblings_bytes(img_bytes, width, height, row_bytes, max_pos.0, max_pos.1)
            && has_many_siblings_bytes(other_bytes, width, height, row_bytes, max_pos.0, max_pos.1))
}

fn has_many_siblings_bytes(
    bytes: &[u8],
    width: u32,
    height: u32,
    row_bytes: usize,
    x: u32,
    y: u32,
) -> bool {
    let (Ok(x_us), Ok(y_us)) = (usize::try_from(x), usize::try_from(y)) else {
        return false;
    };
    let Some(row_off) = y_us.checked_mul(row_bytes) else {
        return false;
    };
    let Some(x_off) = x_us.checked_mul(4) else {
        return false;
    };

    // Fast path for interior pixels: 3 fixed 12-byte slice loads and 8 branchless comparisons.
    if x > 0
        && x < width.saturating_sub(1)
        && y > 0
        && y < height.saturating_sub(1)
        && let (Some(prev_row), Some(next_row), Some(col_lo), Some(col_hi)) = (
            row_off.checked_sub(row_bytes),
            row_off.checked_add(row_bytes),
            x_off.checked_sub(4),
            x_off.checked_add(8),
        )
        && let (Some(r0), Some(r1), Some(r2)) = (
            bytes.get(prev_row.saturating_add(col_lo)..prev_row.saturating_add(col_hi)),
            bytes.get(row_off.saturating_add(col_lo)..row_off.saturating_add(col_hi)),
            bytes.get(next_row.saturating_add(col_lo)..next_row.saturating_add(col_hi)),
        )
        && let (&[p00, p01, p02], &[p10, c, p12], &[p20, p21, p22]) = (
            r0.as_chunks::<4>().0,
            r1.as_chunks::<4>().0,
            r2.as_chunks::<4>().0,
        )
    {
        let same = u32::from(p00 == c)
            .wrapping_add(u32::from(p01 == c))
            .wrapping_add(u32::from(p02 == c))
            .wrapping_add(u32::from(p10 == c))
            .wrapping_add(u32::from(p12 == c))
            .wrapping_add(u32::from(p20 == c))
            .wrapping_add(u32::from(p21 == c))
            .wrapping_add(u32::from(p22 == c));
        return same > 2;
    }

    let x0 = x.saturating_sub(1);
    let y0 = y.saturating_sub(1);
    let x1 = x.saturating_add(1).min(width.saturating_sub(1));
    let y1 = y.saturating_add(1).min(height.saturating_sub(1));

    let Some(c_off) = row_off.checked_add(x_off) else {
        return false;
    };
    let Some(c_end) = c_off.checked_add(4) else {
        return false;
    };
    let Some(&[cr, cg, cb, ca]) = bytes.get(c_off..c_end) else {
        return false;
    };
    let center_raw = [cr, cg, cb, ca];

    let mut same = u32::from(x == x0 || x == x1 || y == y0 || y == y1);
    let col_lo = usize::try_from(x0).unwrap_or(0);
    let col_hi = usize::try_from(x1).unwrap_or(col_lo);
    for ny in y0..=y1 {
        let Ok(row_idx) = usize::try_from(ny) else {
            continue;
        };
        let Some(ny_off) = row_idx.checked_mul(row_bytes) else {
            continue;
        };
        let Some(ny_end) = ny_off.checked_add(row_bytes) else {
            continue;
        };
        let Some(row) = bytes.get(ny_off..ny_end) else {
            continue;
        };
        let Some(span) = row.as_chunks::<4>().0.get(col_lo..=col_hi) else {
            continue;
        };
        for (offset, &px) in span.iter().enumerate() {
            let nx = x0.saturating_add(u32::try_from(offset).unwrap_or(0));
            if nx == x && ny == y {
                continue;
            }
            if px == center_raw {
                same = same.saturating_add(1);
                if same > 2 {
                    return true;
                }
            }
        }
    }
    false
}

enum SsimRun {
    AllIdentical(u32),
    Scores(usize),
}

struct SsimBatch {
    runs: Vec<SsimRun>,
    scores: Vec<f64>,
}

enum SsimSink<'a> {
    Direct {
        sum: &'a mut f64,
        windows: &'a mut u32,
    },
    Batch {
        batch: &'a mut SsimBatch,
        remaining_scores_cap: usize,
    },
}

impl SsimSink<'_> {
    #[inline]
    fn push_all_identical(&mut self, count: u32) {
        match self {
            Self::Direct { sum, windows } => {
                **sum += f64::from(count);
                **windows = windows.saturating_add(count);
            }
            Self::Batch { batch, .. } => {
                batch.runs.push(SsimRun::AllIdentical(count));
            }
        }
    }

    #[inline]
    fn begin_scores(&mut self, max_for_band: usize) -> usize {
        match self {
            Self::Direct { .. } => 0,
            Self::Batch {
                batch,
                remaining_scores_cap,
            } => {
                if batch.scores.is_empty() && *remaining_scores_cap > 0 {
                    batch
                        .scores
                        .reserve((*remaining_scores_cap).max(max_for_band));
                }
                batch.scores.len()
            }
        }
    }

    #[inline]
    fn push_score(&mut self, score: f64) {
        match self {
            Self::Direct { sum, windows } => {
                **sum += score;
                **windows = windows.saturating_add(1);
            }
            Self::Batch { batch, .. } => {
                batch.scores.push(score);
            }
        }
    }

    #[inline]
    fn end_scores(&mut self, before: usize) {
        if let Self::Batch { batch, .. } = self {
            let added = batch.scores.len().saturating_sub(before);
            if added > 0 {
                batch.runs.push(SsimRun::Scores(added));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_ssim_band_into(
    a_bytes: &[u8],
    b_bytes: &[u8],
    a_stride: usize,
    b_stride: usize,
    cmp_row_bytes: usize,
    width: u32,
    height: u32,
    wy: u32,
    ignore_idx: &IgnoreYBandIndex,
    band_cursor: &mut usize,
    stack_masks: &mut [u64; 512],
    heap_masks: &mut Vec<u64>,
    sink: &mut SsimSink<'_>,
) {
    const WIN: u32 = 8;
    let y_end = wy.saturating_add(WIN).min(height);
    let band_h = usize::try_from(y_end.saturating_sub(wy)).unwrap_or(0);
    if band_h == 0 {
        return;
    }
    let row_windows = width.div_ceil(WIN);
    let row_windows_us = usize::try_from(row_windows).unwrap_or(0);

    // Advance cursor past ignore bands strictly above this 8-row SSIM band.
    while let Some(b) = ignore_idx.bands.get(*band_cursor)
        && b.y1 <= wy
    {
        *band_cursor = band_cursor.saturating_add(1);
    }
    let band_has_ignore = ignore_idx
        .bands
        .get(*band_cursor)
        .is_some_and(|b| b.y0 < y_end);

    if !band_has_ignore
        && band_rows_equal(
            a_bytes,
            b_bytes,
            a_stride,
            b_stride,
            wy,
            y_end,
            cmp_row_bytes,
        )
    {
        sink.push_all_identical(row_windows);
        return;
    }

    // Pre-slice the <= 8 rows in this band once so every 8x8 window avoids row stride math.
    let mut a_rows: [&[[u8; 4]]; 8] = [&[]; 8];
    let mut b_rows: [&[[u8; 4]]; 8] = [&[]; 8];
    for (r, (a_slot, b_slot)) in a_rows
        .iter_mut()
        .zip(b_rows.iter_mut())
        .take(band_h)
        .enumerate()
    {
        let y_us = usize::try_from(wy).unwrap_or(0).saturating_add(r);
        let a_off = y_us.saturating_mul(a_stride);
        let b_off = y_us.saturating_mul(b_stride);
        *a_slot = a_bytes
            .get(a_off..a_off.saturating_add(cmp_row_bytes))
            .map_or(&[], |s| s.as_chunks::<4>().0);
        *b_slot = b_bytes
            .get(b_off..b_off.saturating_add(cmp_row_bytes))
            .map_or(&[], |s| s.as_chunks::<4>().0);
    }
    let a_band = a_rows.get(..band_h).unwrap_or(&[]);
    let b_band = b_rows.get(..band_h).unwrap_or(&[]);
    let scores_before = sink.begin_scores(row_windows_us);

    if !band_has_ignore {
        let mut wx: u32 = 0;
        while wx < width {
            let x_end = wx.saturating_add(WIN).min(width);
            let wx_us = usize::try_from(wx).unwrap_or(0);
            let x_end_us = usize::try_from(x_end).unwrap_or(wx_us);
            sink.push_score(window_ssim_unignored_rows(a_band, b_band, wx_us, x_end_us));
            wx = wx.saturating_add(WIN);
        }
        sink.end_scores(scores_before);
        return;
    }

    // Stamp all ignore spans intersecting [wy, y_end) into per-window 8x8 bitmasks in O(spans).
    let active_masks_opt = if row_windows_us <= stack_masks.len() {
        stack_masks.get_mut(..row_windows_us)
    } else {
        if heap_masks.len() < row_windows_us {
            heap_masks.resize(row_windows_us, 0);
        }
        heap_masks.get_mut(..row_windows_us)
    };
    if let Some(active_masks) = active_masks_opt {
        active_masks.fill(0);
        let mut b_idx = *band_cursor;
        while let Some(band) = ignore_idx.bands.get(b_idx)
            && band.y0 < y_end
        {
            let ry0 = band.y0.max(wy).saturating_sub(wy);
            let ry1 = band.y1.min(y_end).saturating_sub(wy);
            let r_count = usize::try_from(ry1.saturating_sub(ry0)).unwrap_or(0);
            let row_sel =
                ROW_SELECTOR_PREFIX.get(r_count).copied().unwrap_or(0) << ry0.saturating_mul(8);
            for &(sx0, sx1) in ignore_idx
                .spans
                .get(band.span_start..band.span_end)
                .unwrap_or(&[])
            {
                if sx0 >= sx1 || sx0 >= width {
                    continue;
                }
                let cx_end = sx1.min(width);
                let w0 = usize::try_from(sx0 / WIN).unwrap_or(0);
                let w1 = usize::try_from(cx_end.saturating_sub(1) / WIN).unwrap_or(w0);
                for (w_off, mask_slot) in active_masks
                    .get_mut(w0..=w1.min(row_windows_us.saturating_sub(1)))
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    let w = w0.saturating_add(w_off);
                    let win_x0 = u32::try_from(w).unwrap_or(0).saturating_mul(WIN);
                    let lx0 = sx0.saturating_sub(win_x0);
                    let lx1 = cx_end.saturating_sub(win_x0).min(WIN);
                    let c_count = usize::try_from(lx1.saturating_sub(lx0)).unwrap_or(0);
                    let col_bits = COL_MASK_PREFIX.get(c_count).copied().unwrap_or(0) << lx0;
                    *mask_slot |= col_bits.wrapping_mul(row_sel);
                }
            }
            b_idx = b_idx.saturating_add(1);
        }

        let band_row_sel = ROW_SELECTOR_PREFIX.get(band_h).copied().unwrap_or(0);
        for (w, &raw_mask) in active_masks.iter().enumerate() {
            let wx = u32::try_from(w).unwrap_or(0).saturating_mul(WIN);
            let x_end = wx.saturating_add(WIN).min(width);
            let win_w = usize::try_from(x_end.saturating_sub(wx)).unwrap_or(0);
            let row_valid_bits = COL_MASK_PREFIX.get(win_w).copied().unwrap_or(0);
            let valid_mask = row_valid_bits.wrapping_mul(band_row_sel);
            let ig_mask = raw_mask & valid_mask;
            if ig_mask == valid_mask {
                continue;
            }
            let wx_us = usize::try_from(wx).unwrap_or(0);
            let x_end_us = usize::try_from(x_end).unwrap_or(wx_us);
            let score = if ig_mask == 0 {
                window_ssim_unignored_rows(a_band, b_band, wx_us, x_end_us)
            } else {
                window_ssim_masked_rows(a_band, b_band, wx_us, row_valid_bits, ig_mask)
            };
            sink.push_score(score);
        }
    }

    sink.end_scores(scores_before);
}

/// Compute windowed Structural Similarity Index (SSIM, `8x8` blocks) over non-ignored regions.
#[must_use]
pub fn compute_windowed_ssim(a: &RgbaImage, b: &RgbaImage, ignore_rects: &[PixelRect]) -> f64 {
    let width = a.width().min(b.width());
    let height = a.height().min(b.height());
    if width == 0 || height == 0 {
        return 1.0;
    }
    if a.width() == b.width() && a.height() == b.height() && a.as_bytes() == b.as_bytes() {
        return 1.0;
    }
    let ignore_idx = IgnoreYBandIndex::new(ignore_rects, width, height);
    compute_windowed_ssim_indexed(a, b, &ignore_idx)
}

fn compute_windowed_ssim_indexed(
    a: &RgbaImage,
    b: &RgbaImage,
    ignore_idx: &IgnoreYBandIndex,
) -> f64 {
    const WIN: u32 = 8;

    let width = a.width().min(b.width());
    let height = a.height().min(b.height());
    if width == 0 || height == 0 {
        return 1.0;
    }
    if a.width() == b.width() && a.height() == b.height() && a.as_bytes() == b.as_bytes() {
        return 1.0;
    }

    let (Some(a_stride), Some(b_stride), Some(cmp_row_bytes)) = (
        usize::try_from(a.width())
            .ok()
            .and_then(|w| w.checked_mul(4)),
        usize::try_from(b.width())
            .ok()
            .and_then(|w| w.checked_mul(4)),
        usize::try_from(width).ok().and_then(|w| w.checked_mul(4)),
    ) else {
        return 1.0;
    };

    let (a_bytes, b_bytes) = (a.as_bytes(), b.as_bytes());
    let total_bands = height.div_ceil(WIN);
    let row_windows_us = usize::try_from(width.div_ceil(WIN)).unwrap_or(0);
    let workers = diff_worker_count(width, height, usize::try_from(total_bands).unwrap_or(0));

    let mut ssim_sum = 0.0_f64;
    let mut windows: u32 = 0;

    if workers <= 1 {
        let mut stack_masks = [0_u64; 512];
        let mut heap_masks = Vec::new();
        let mut band_cursor: usize = 0;
        let mut sink = SsimSink::Direct {
            sum: &mut ssim_sum,
            windows: &mut windows,
        };
        for band_idx in 0..total_bands {
            compute_ssim_band_into(
                a_bytes,
                b_bytes,
                a_stride,
                b_stride,
                cmp_row_bytes,
                width,
                height,
                band_idx.saturating_mul(WIN),
                ignore_idx,
                &mut band_cursor,
                &mut stack_masks,
                &mut heap_masks,
                &mut sink,
            );
        }
    } else {
        let run_range = |band_start: u32, band_end: u32| -> SsimBatch {
            let band_count = usize::try_from(band_end.saturating_sub(band_start)).unwrap_or(0);
            let mut batch = SsimBatch {
                runs: Vec::with_capacity(band_count),
                scores: Vec::new(),
            };
            let mut stack_masks = [0_u64; 512];
            let mut heap_masks = Vec::new();
            let mut band_cursor = if ignore_idx.is_empty() {
                0
            } else {
                ignore_idx.first_band_for_y(band_start.saturating_mul(WIN))
            };
            for band_idx in band_start..band_end {
                let remaining_bands =
                    usize::try_from(band_end.saturating_sub(band_idx)).unwrap_or(1);
                let mut sink = SsimSink::Batch {
                    batch: &mut batch,
                    remaining_scores_cap: remaining_bands.saturating_mul(row_windows_us),
                };
                compute_ssim_band_into(
                    a_bytes,
                    b_bytes,
                    a_stride,
                    b_stride,
                    cmp_row_bytes,
                    width,
                    height,
                    band_idx.saturating_mul(WIN),
                    ignore_idx,
                    &mut band_cursor,
                    &mut stack_masks,
                    &mut heap_masks,
                    &mut sink,
                );
            }
            batch
        };

        let bands_per_worker = total_bands
            .div_ceil(u32::try_from(workers).unwrap_or(1))
            .max(1);
        let worker_batches: Vec<SsimBatch> = thread::scope(|scope| {
            let mut tasks = Vec::with_capacity(workers);
            let mut band_start: u32 = 0;
            while band_start < total_bands {
                let band_end = band_start.saturating_add(bands_per_worker).min(total_bands);
                if band_end == total_bands {
                    tasks.push(ScopedTask::Inline(run_range(band_start, band_end)));
                    break;
                }
                tasks.push(spawn_scoped_copy(scope, move || {
                    run_range(band_start, band_end)
                }));
                band_start = band_end;
            }
            let mut collected = Vec::with_capacity(tasks.len());
            for task in tasks {
                if let Some(batch) = task.join_ok() {
                    collected.push(batch);
                }
            }
            collected
        });

        // Sum window scores in exact row-major `(wy, wx)` order for 0-ULP IEEE-754 parity.
        for batch in &worker_batches {
            let mut score_pos: usize = 0;
            for run in &batch.runs {
                match *run {
                    SsimRun::AllIdentical(n) => {
                        ssim_sum += f64::from(n);
                        windows = windows.saturating_add(n);
                    }
                    SsimRun::Scores(count) => {
                        let end = score_pos.saturating_add(count);
                        for &s in batch.scores.get(score_pos..end).unwrap_or(&[]) {
                            ssim_sum += s;
                            windows = windows.saturating_add(1);
                        }
                        score_pos = end;
                    }
                }
            }
        }
    }

    if windows == 0 {
        1.0
    } else {
        (ssim_sum / f64::from(windows)).clamp(0.0, 1.0)
    }
}

fn band_rows_equal(
    a_bytes: &[u8],
    b_bytes: &[u8],
    a_stride: usize,
    b_stride: usize,
    y0: u32,
    y1: u32,
    cmp_row_bytes: usize,
) -> bool {
    for y in y0..y1 {
        let Ok(y_us) = usize::try_from(y) else {
            return false;
        };
        let (Some(a_off), Some(b_off)) = (y_us.checked_mul(a_stride), y_us.checked_mul(b_stride))
        else {
            return false;
        };
        let (Some(a_end), Some(b_end)) = (
            a_off.checked_add(cmp_row_bytes),
            b_off.checked_add(cmp_row_bytes),
        ) else {
            return false;
        };
        if a_bytes.get(a_off..a_end) != b_bytes.get(b_off..b_end) {
            return false;
        }
    }
    true
}

#[inline]
fn window_ssim_unignored_rows(
    a_rows: &[&[[u8; 4]]],
    b_rows: &[&[[u8; 4]]],
    wx: usize,
    x_end: usize,
) -> f64 {
    let mut all_equal = true;
    for (a_row, b_row) in a_rows.iter().zip(b_rows.iter()) {
        if a_row.get(wx..x_end) != b_row.get(wx..x_end) {
            all_equal = false;
            break;
        }
    }
    if all_equal {
        return 1.0;
    }

    let mut n: u32 = 0;
    let mut sum_x = 0.0_f64;
    let mut sum_y = 0.0_f64;
    let mut sum_sq_x = 0.0_f64;
    let mut sum_sq_y = 0.0_f64;
    let mut sum_prod = 0.0_f64;

    for (a_row, b_row) in a_rows.iter().zip(b_rows.iter()) {
        let (Some(a_slice), Some(b_slice)) = (a_row.get(wx..x_end), b_row.get(wx..x_end)) else {
            break;
        };
        for (&ap, &bp) in a_slice.iter().zip(b_slice.iter()) {
            let lx = luma_255_raw(ap);
            let ly = luma_255_raw(bp);
            sum_x += lx;
            sum_y += ly;
            sum_sq_x += lx * lx;
            sum_sq_y += ly * ly;
            sum_prod += lx * ly;
            n = n.saturating_add(1);
        }
    }

    finalize_window_ssim(n, sum_x, sum_y, sum_sq_x, sum_sq_y, sum_prod)
}

#[inline]
fn window_ssim_masked_rows(
    a_rows: &[&[[u8; 4]]],
    b_rows: &[&[[u8; 4]]],
    wx: usize,
    row_valid_bits: u64,
    ig_mask: u64,
) -> f64 {
    let mut all_equal = true;
    'eq_check: for (r, (a_row, b_row)) in a_rows.iter().zip(b_rows.iter()).enumerate() {
        let shift = u32::try_from(r).unwrap_or(0).saturating_mul(8);
        let mut keep = ((!ig_mask) >> shift) & row_valid_bits;
        while keep != 0 {
            let col = usize::try_from(keep.trailing_zeros()).unwrap_or(0);
            keep &= keep.wrapping_sub(1);
            let idx = wx.saturating_add(col);
            if a_row.get(idx) != b_row.get(idx) {
                all_equal = false;
                break 'eq_check;
            }
        }
    }
    if all_equal {
        return 1.0;
    }

    let mut n: u32 = 0;
    let mut sum_x = 0.0_f64;
    let mut sum_y = 0.0_f64;
    let mut sum_sq_x = 0.0_f64;
    let mut sum_sq_y = 0.0_f64;
    let mut sum_prod = 0.0_f64;

    for (r, (a_row, b_row)) in a_rows.iter().zip(b_rows.iter()).enumerate() {
        let shift = u32::try_from(r).unwrap_or(0).saturating_mul(8);
        let mut keep = ((!ig_mask) >> shift) & row_valid_bits;
        while keep != 0 {
            let col = usize::try_from(keep.trailing_zeros()).unwrap_or(0);
            keep &= keep.wrapping_sub(1);
            let idx = wx.saturating_add(col);
            let (Some(&ap), Some(&bp)) = (a_row.get(idx), b_row.get(idx)) else {
                continue;
            };
            let lx = luma_255_raw(ap);
            let ly = luma_255_raw(bp);
            sum_x += lx;
            sum_y += ly;
            sum_sq_x += lx * lx;
            sum_sq_y += ly * ly;
            sum_prod += lx * ly;
            n = n.saturating_add(1);
        }
    }

    finalize_window_ssim(n, sum_x, sum_y, sum_sq_x, sum_sq_y, sum_prod)
}

#[inline]
fn finalize_window_ssim(
    n: u32,
    sum_x: f64,
    sum_y: f64,
    sum_sq_x: f64,
    sum_sq_y: f64,
    sum_prod: f64,
) -> f64 {
    const C1: f64 = 6.5025; // (0.01 * 255)^2
    const C2: f64 = 58.5225; // (0.03 * 255)^2

    if n == 0 {
        return 1.0;
    }
    let nf = f64::from(n);
    let mu_x = sum_x / nf;
    let mu_y = sum_y / nf;
    let mean_sq_x = sum_sq_x / nf;
    let mean_sq_y = sum_sq_y / nf;
    let var_x = (mean_sq_x - mu_x.powi(2)).max(0.0);
    let var_y = (mean_sq_y - mu_y.powi(2)).max(0.0);
    let cov_xy = sum_prod / nf - mu_x * mu_y;

    let num = (2.0 * mu_x * mu_y + C1) * (2.0 * cov_xy + C2);
    let den = (mu_x * mu_x + mu_y * mu_y + C1) * (var_x + var_y + C2);
    if den.abs() < 1e-12 {
        1.0
    } else {
        (num / den).clamp(0.0, 1.0)
    }
}

#[inline]
fn luma_255_raw(c: [u8; 4]) -> f64 {
    if c[3] == 255 {
        (LUMA_R.get(usize::from(c[0])).copied().unwrap_or(0.0)
            + LUMA_G.get(usize::from(c[1])).copied().unwrap_or(0.0))
            + LUMA_B.get(usize::from(c[2])).copied().unwrap_or(0.0)
    } else {
        let (r, g, b) = blend_white_raw(c);
        0.298_895_31 * r + 0.586_622_47 * g + 0.114_482_23 * b
    }
}

/// Extract spatially clustered change bounding boxes via 8-connected BFS over coarse 8x8 cells.
fn extract_change_clusters_from_grid(
    grid: &mut [ClusterCell],
    gw: u32,
    gh: u32,
) -> Vec<ChangeCluster> {
    if grid.is_empty() || gw == 0 || gh == 0 {
        return Vec::new();
    }

    let mut clusters = Vec::new();
    let mut queue: VecDeque<(u32, u32)> = VecDeque::new();
    let last_col = gw.saturating_sub(1);
    let last_row = gh.saturating_sub(1);

    for gy in 0..gh {
        for gx in 0..gw {
            let Some(start_idx) = pixel_index(gx, gy, gw) else {
                continue;
            };
            let Some(start_cell) = grid.get_mut(start_idx) else {
                continue;
            };
            if start_cell.pixel_count == 0 {
                continue;
            }

            let mut min_x = start_cell.min_x;
            let mut min_y = start_cell.min_y;
            let mut max_x = start_cell.max_x;
            let mut max_y = start_cell.max_y;
            let mut pixel_count = start_cell.pixel_count;
            let mut max_yiq_sq = start_cell.max_yiq_sq;
            start_cell.pixel_count = 0;

            queue.push_back((gx, gy));
            while let Some((cx, cy)) = queue.pop_front() {
                let row_lo = cy.saturating_sub(1);
                let row_hi = cy.saturating_add(1).min(last_row);
                let col_lo = cx.saturating_sub(1);
                let col_hi = cx.saturating_add(1).min(last_col);

                for ny in row_lo..=row_hi {
                    for nx in col_lo..=col_hi {
                        if nx == cx && ny == cy {
                            continue;
                        }
                        if let Some(nidx) = pixel_index(nx, ny, gw)
                            && let Some(cell) = grid.get_mut(nidx)
                            && cell.pixel_count > 0
                        {
                            min_x = min_x.min(cell.min_x);
                            min_y = min_y.min(cell.min_y);
                            max_x = max_x.max(cell.max_x);
                            max_y = max_y.max(cell.max_y);
                            pixel_count = pixel_count.saturating_add(cell.pixel_count);
                            if cell.max_yiq_sq > max_yiq_sq {
                                max_yiq_sq = cell.max_yiq_sq;
                            }
                            cell.pixel_count = 0;
                            queue.push_back((nx, ny));
                        }
                    }
                }
            }

            clusters.push(ChangeCluster {
                x: min_x,
                y: min_y,
                width: max_x.saturating_sub(min_x).saturating_add(1),
                height: max_y.saturating_sub(min_y).saturating_add(1),
                pixel_count,
                max_yiq_delta: (max_yiq_sq / MAX_YIQ_DELTA).sqrt().clamp(0.0, 1.0),
            });
        }
    }

    clusters.sort_by_key(|c| std::cmp::Reverse(c.pixel_count));
    clusters
}

fn pixel_index(x: u32, y: u32, width: u32) -> Option<usize> {
    let row = usize::try_from(y)
        .ok()?
        .checked_mul(usize::try_from(width).ok()?)?;
    row.checked_add(usize::try_from(x).ok()?)
}

#[inline]
fn dim_desaturate_bytes(r: u8, g: u8, b: u8) -> [u8; 4] {
    let lum = (usize::from(r) * 77 + usize::from(g) * 150 + usize::from(b) * 29) >> 8;
    DIM_LUT_RGBA.get(lum).copied().unwrap_or([40, 40, 44, 255])
}

#[inline]
fn aa_tint_bytes(r: u8, g: u8, b: u8) -> [u8; 4] {
    let lum = (usize::from(r) * 77 + usize::from(g) * 150 + usize::from(b) * 29) >> 8;
    AA_TINT_LUT_RGBA
        .get(lum)
        .copied()
        .unwrap_or([148, 120, 56, 255])
}

fn heat_color(norm_delta: f64) -> Rgba {
    let t = norm_delta.clamp(0.0, 1.0);
    // Low diff -> warm saffron/amber; high diff -> intense crimson-magenta
    let r = 255;
    let g = unit_f64_to_u8((1.0 - t) * 0.78);
    let b = unit_f64_to_u8(0.18 + t * 0.25);
    Rgba::rgb(r, g, b)
}

#[cfg(test)]
mod tests {
    use super::{VisualDiffConfig, compare_images};
    use crate::image_io::{PixelRect, Rgba, RgbaImage};

    fn ref_is_ignored(x: u32, y: u32, rects: &[PixelRect]) -> bool {
        rects.iter().any(|r| r.contains(x, y))
    }

    #[allow(clippy::too_many_arguments)]
    fn ref_window_ssim(
        a_bytes: &[u8],
        b_bytes: &[u8],
        a_stride: usize,
        b_stride: usize,
        x0: u32,
        x1: u32,
        y0: u32,
        y1: u32,
        ignore_rects: &[PixelRect],
    ) -> Option<f64> {
        let x0_b = usize::try_from(x0).ok()?.checked_mul(4)?;
        let x1_b = usize::try_from(x1).ok()?.checked_mul(4)?;
        let mut n: u32 = 0;
        let mut all_equal = true;
        for y in y0..y1 {
            let y_us = usize::try_from(y).ok()?;
            let a_off = y_us.checked_mul(a_stride)?;
            let b_off = y_us.checked_mul(b_stride)?;
            let a_slice = a_bytes.get(a_off + x0_b..a_off + x1_b)?;
            let b_slice = b_bytes.get(b_off + x0_b..b_off + x1_b)?;
            for (dx, (&ap, &bp)) in a_slice
                .as_chunks::<4>()
                .0
                .iter()
                .zip(b_slice.as_chunks::<4>().0.iter())
                .enumerate()
            {
                let dx_u32 = u32::try_from(dx).ok()?;
                if ref_is_ignored(x0 + dx_u32, y, ignore_rects) {
                    continue;
                }
                n += 1;
                if ap != bp {
                    all_equal = false;
                }
            }
        }
        if n == 0 {
            return None;
        }
        if all_equal {
            return Some(1.0);
        }
        let (mut sx, mut sy, mut sxx, mut syy, mut sxy) = (0.0, 0.0, 0.0, 0.0, 0.0);
        for y in y0..y1 {
            let y_us = usize::try_from(y).ok()?;
            let a_off = y_us.checked_mul(a_stride)?;
            let b_off = y_us.checked_mul(b_stride)?;
            let a_slice = a_bytes.get(a_off + x0_b..a_off + x1_b)?;
            let b_slice = b_bytes.get(b_off + x0_b..b_off + x1_b)?;
            for (dx, (&ap, &bp)) in a_slice
                .as_chunks::<4>()
                .0
                .iter()
                .zip(b_slice.as_chunks::<4>().0.iter())
                .enumerate()
            {
                let dx_u32 = u32::try_from(dx).ok()?;
                if ref_is_ignored(x0 + dx_u32, y, ignore_rects) {
                    continue;
                }
                let lx = super::luma_255_raw(ap);
                let ly = super::luma_255_raw(bp);
                sx += lx;
                sy += ly;
                sxx += lx * lx;
                syy += ly * ly;
                sxy += lx * ly;
            }
        }
        Some(super::finalize_window_ssim(n, sx, sy, sxx, syy, sxy))
    }

    fn ref_windowed_ssim(a: &RgbaImage, b: &RgbaImage, ignore_rects: &[PixelRect]) -> f64 {
        let w = a.width().min(b.width());
        let h = a.height().min(b.height());
        if w == 0 || h == 0 {
            return 1.0;
        }
        let a_stride = usize::try_from(a.width()).expect("w") * 4;
        let b_stride = usize::try_from(b.width()).expect("w") * 4;
        let cmp_row = usize::try_from(w).expect("w") * 4;
        let mut sum = 0.0_f64;
        let mut wins: u32 = 0;
        let mut wy: u32 = 0;
        while wy < h {
            let y_end = wy.saturating_add(8).min(h);
            let band_has_ig = ignore_rects.iter().any(|r| {
                r.width > 0
                    && r.height > 0
                    && r.x < w
                    && r.x.saturating_add(r.width) > 0
                    && r.y < y_end
                    && r.y.saturating_add(r.height) > wy
            });
            if !band_has_ig
                && super::band_rows_equal(
                    a.as_bytes(),
                    b.as_bytes(),
                    a_stride,
                    b_stride,
                    wy,
                    y_end,
                    cmp_row,
                )
            {
                let rw = w.div_ceil(8);
                sum += f64::from(rw);
                wins = wins.saturating_add(rw);
            } else {
                let mut wx: u32 = 0;
                while wx < w {
                    let x_end = wx.saturating_add(8).min(w);
                    if let Some(s) = ref_window_ssim(
                        a.as_bytes(),
                        b.as_bytes(),
                        a_stride,
                        b_stride,
                        wx,
                        x_end,
                        wy,
                        y_end,
                        ignore_rects,
                    ) {
                        sum += s;
                        wins = wins.saturating_add(1);
                    }
                    wx = wx.saturating_add(8);
                }
            }
            wy = wy.saturating_add(8);
        }
        if wins == 0 {
            1.0
        } else {
            (sum / f64::from(wins)).clamp(0.0, 1.0)
        }
    }

    #[test]
    fn identical_images_produce_perfect_ssim_and_zero_diffs() {
        let mut img =
            RgbaImage::new_filled(128, 96, Rgba::rgb(244, 239, 231)).expect("alloc image");
        img.fill_rect(PixelRect::new(16, 16, 60, 24), Rgba::rgb(42, 31, 45));
        let out =
            compare_images(Some(&img), &img, &VisualDiffConfig::default()).expect("diff succeeds");
        assert!(out.metrics.passed);
        assert_eq!(out.metrics.diff_pixels, 0);
        assert!(out.metrics.ssim > 0.9999);
        assert_eq!(out.metrics.change_clusters, []);
        assert_eq!(out.side_by_side_img.width(), 128 * 3 + 32);
    }

    #[test]
    fn ignore_mask_excludes_dynamic_clock_region() {
        let mut base =
            RgbaImage::new_filled(120, 80, Rgba::rgb(244, 239, 231)).expect("alloc base");
        let mut actual = base.clone();
        base.fill_rect(PixelRect::new(80, 4, 36, 16), Rgba::rgb(40, 40, 40));
        actual.fill_rect(PixelRect::new(80, 4, 36, 16), Rgba::rgb(220, 40, 60));

        let unmasked = compare_images(Some(&base), &actual, &VisualDiffConfig::default())
            .expect("unmasked diff");
        assert!(!unmasked.metrics.passed);
        assert!(unmasked.metrics.diff_pixels > 400);
        assert_ne!(unmasked.metrics.change_clusters, []);

        let masked_cfg = VisualDiffConfig {
            ignore_rects: vec![PixelRect::new(78, 2, 40, 20)],
            ..VisualDiffConfig::default()
        };
        let masked = compare_images(Some(&base), &actual, &masked_cfg).expect("masked diff");
        assert!(masked.metrics.passed);
        assert_eq!(masked.metrics.diff_pixels, 0);
        assert_eq!(masked.metrics.ignored_pixels, 800);
    }

    #[test]
    fn parallel_retina_strip_scan_matches_single_threaded_semantics() {
        let mut base =
            RgbaImage::new_filled(640, 320, Rgba::rgb(245, 240, 232)).expect("alloc base");
        let mut act = base.clone();
        // Inject two separated regressions spanning strip boundaries and an ignore zone.
        base.fill_rect(PixelRect::new(24, 24, 120, 40), Rgba::rgb(30, 34, 48));
        act.fill_rect(PixelRect::new(28, 24, 120, 40), Rgba::rgb(190, 42, 64));
        act.fill_rect(PixelRect::new(400, 200, 96, 60), Rgba::rgb(20, 120, 210));
        // Ignored clock mutation
        act.fill_rect(PixelRect::new(560, 8, 64, 24), Rgba::rgb(250, 10, 10));

        let cfg = VisualDiffConfig {
            ignore_rects: vec![PixelRect::new(556, 4, 72, 32)],
            detect_anti_aliasing: true,
            ..VisualDiffConfig::default()
        };
        let out = compare_images(Some(&base), &act, &cfg).expect("parallel diff succeeds");
        assert!(!out.metrics.passed);
        assert_eq!(out.metrics.ignored_pixels, 72 * 32);
        assert_eq!(out.metrics.change_clusters.len(), 2);
        assert!(out.metrics.diff_pixels > 8000);
        assert!(out.metrics.ssim < 0.99);
        assert_eq!(out.baseline_img.as_bytes(), base.as_bytes());
        assert_eq!(out.actual_img.as_bytes(), act.as_bytes());
        assert_eq!(out.side_by_side_img.width(), 640 * 3 + 32);
    }

    #[test]
    fn odd_small_and_height_below_strip_count_match_single_threaded_bit_for_bit() {
        // 1) Small and odd dimensions (including 1x1, 7x13, 15x9, mismatched, and missing baseline).
        for &(w, h) in &[(1_u32, 1_u32), (2, 1), (1, 2), (7, 13), (15, 9)] {
            let mut base = RgbaImage::new_filled(w, h, Rgba::rgb(240, 236, 228)).expect("alloc");
            let mut act = base.clone();
            act.set_pixel(
                w.saturating_sub(1),
                h.saturating_sub(1),
                Rgba::rgb(200, 40, 70),
            );
            if w > 2 && h > 2 {
                base.set_pixel(1, 1, Rgba::new(40, 80, 120, 180));
                act.set_pixel(1, 1, Rgba::new(190, 110, 30, 140));
            }
            let cfg = VisualDiffConfig {
                ignore_rects: if w > 4 && h > 4 {
                    vec![PixelRect::new(2, 2, 2, 3)]
                } else {
                    Vec::new()
                },
                detect_anti_aliasing: true,
                ..VisualDiffConfig::default()
            };
            let out = compare_images(Some(&base), &act, &cfg).expect("small compare");
            assert_eq!(out.metrics.width, w);
            assert_eq!(out.metrics.height, h);
            assert_eq!(out.baseline_img.as_bytes(), base.as_bytes());
            assert_eq!(out.actual_img.as_bytes(), act.as_bytes());
            assert_eq!(out.side_by_side_img.width(), w * 3 + 32);
            assert_eq!(out.side_by_side_img.height(), h + 42);

            let no_base = compare_images(None, &act, &cfg).expect("missing baseline compare");
            assert!(!no_base.metrics.baseline_exists);
            assert_eq!(no_base.actual_img.as_bytes(), act.as_bytes());
        }

        // Mismatched odd dimensions (7x13 vs 15x9).
        let base_mm = RgbaImage::new_filled(7, 13, Rgba::rgb(30, 40, 50)).expect("alloc");
        let act_mm = RgbaImage::new_filled(15, 9, Rgba::rgb(60, 70, 80)).expect("alloc");
        let mm_out = compare_images(Some(&base_mm), &act_mm, &VisualDiffConfig::default())
            .expect("mismatched compare");
        assert!(!mm_out.metrics.passed);
        assert_eq!(mm_out.metrics.width, 15);
        assert_eq!(mm_out.metrics.height, 13);

        // 2) Parallel-threshold shapes with height < strip count (24) and odd non-8-aligned dims.
        for &(w, h) in &[(50_000_u32, 3_u32), (16_384, 9), (16_384, 17), (515, 277)] {
            let mut base = RgbaImage::new_filled(w, h, Rgba::rgb(245, 240, 232)).expect("alloc");
            let mut act = base.clone();
            // Place diffs across edges, strip boundaries, and alpha-blended regions.
            base.fill_rect(PixelRect::new(0, 0, 12, h.min(11)), Rgba::rgb(30, 34, 48));
            act.fill_rect(
                PixelRect::new(1, 0, 12, h.min(11)),
                Rgba::new(190, 42, 64, 200),
            );
            act.fill_rect(
                PixelRect::new(w.saturating_sub(15), h.saturating_sub(2), 15, 2),
                Rgba::rgb(25, 110, 215),
            );
            let ignore_rect = PixelRect::new(w / 2, 0, 23, h.min(10));
            act.fill_rect(ignore_rect, Rgba::rgb(250, 15, 15));

            let cfg = VisualDiffConfig {
                ignore_rects: vec![ignore_rect],
                detect_anti_aliasing: true,
                ..VisualDiffConfig::default()
            };
            let parallel = compare_images(Some(&base), &act, &cfg).expect("parallel compare");

            // Reference single-threaded scan + single-threaded SSIM in exact row-major order.
            let mut ref_heat = RgbaImage::new_zeroed(w, h).expect("alloc ref heat");
            let row_bytes = usize::try_from(w).expect("w").checked_mul(4).expect("row");
            let yiq_sq_limit = super::MAX_YIQ_DELTA * cfg.yiq_threshold * cfg.yiq_threshold;
            let ignore_idx = super::IgnoreYBandIndex::new(&cfg.ignore_rects, w, h);
            let mut ref_scan = super::DiffStripState::new_full(w, h);
            super::scan_row_strip(
                base.as_bytes(),
                act.as_bytes(),
                ref_heat.as_bytes_mut(),
                row_bytes,
                w,
                h,
                0,
                h,
                yiq_sq_limit,
                cfg.detect_anti_aliasing,
                &ignore_idx,
                &mut ref_scan,
            );
            let ref_clusters = match ref_scan.cluster_grid {
                Some(mut grid) => super::extract_change_clusters_from_grid(
                    &mut grid,
                    ref_scan.grid_w,
                    ref_scan.grid_h,
                ),
                None => Vec::new(),
            };
            for rect in &cfg.ignore_rects {
                ref_heat.draw_hatched_rect(
                    *rect,
                    Rgba::new(82, 198, 224, 110),
                    Rgba::new(82, 198, 224, 220),
                );
            }
            for cluster in &ref_clusters {
                let padded_rect = PixelRect::new(
                    cluster.x.saturating_sub(2),
                    cluster.y.saturating_sub(2),
                    cluster.width.saturating_add(4).min(w),
                    cluster.height.saturating_add(4).min(h),
                );
                ref_heat.stroke_rect(padded_rect, 2, Rgba::rgb(255, 64, 88));
            }
            assert_eq!(
                parallel.heatmap_img.as_bytes(),
                ref_heat.as_bytes(),
                "heatmap byte mismatch on {w}x{h}"
            );
            let ref_ssim = ref_windowed_ssim(&base, &act, &cfg.ignore_rects);

            assert_eq!(
                parallel.metrics.diff_pixels, ref_scan.diff_pixels,
                "{w}x{h}"
            );
            assert_eq!(
                parallel.metrics.compared_pixels, ref_scan.compared_pixels,
                "{w}x{h}"
            );
            assert_eq!(
                parallel.metrics.ignored_pixels, ref_scan.ignored_pixels,
                "{w}x{h}"
            );
            assert_eq!(
                parallel.metrics.anti_aliased_skipped, ref_scan.anti_aliased_skipped,
                "{w}x{h}"
            );
            assert_eq!(
                parallel.metrics.ssim.to_bits(),
                ref_ssim.to_bits(),
                "0-ULP SSIM mismatch on {w}x{h}"
            );
            assert_eq!(
                parallel.metrics.change_clusters, ref_clusters,
                "cluster mismatch on {w}x{h}"
            );
            assert_eq!(parallel.baseline_img.as_bytes(), base.as_bytes(), "{w}x{h}");
            assert_eq!(parallel.actual_img.as_bytes(), act.as_bytes(), "{w}x{h}");
        }
    }

    #[test]
    fn luma_lut_and_certified_f32_yiq_match_scalar_reference_at_boundaries() {
        // 1) 0-ULP exact luma LUT across every channel byte 0..=255.
        for v in 0_u8..=255 {
            assert_eq!(
                super::LUMA_R
                    .get(usize::from(v))
                    .copied()
                    .expect("r")
                    .to_bits(),
                (0.298_895_31 * f64::from(v)).to_bits()
            );
            assert_eq!(
                super::LUMA_G
                    .get(usize::from(v))
                    .copied()
                    .expect("g")
                    .to_bits(),
                (0.586_622_47 * f64::from(v)).to_bits()
            );
            assert_eq!(
                super::LUMA_B
                    .get(usize::from(v))
                    .copied()
                    .expect("b")
                    .to_bits(),
                (0.114_482_23 * f64::from(v)).to_bits()
            );
        }

        // 2) Verify YiqFastBounds margin holds across corners and randomized boundary pairs.
        let mut seed: u64 = 0x517c_c1b7_2722_0a95;
        let mut next_u8 = || -> u8 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u8::try_from((seed >> 32) & 0xff).expect("byte")
        };
        for threshold in [0.0_f64, 0.001, 0.01, 0.08, 0.25, 0.5, 1.0, 1.5, f64::NAN] {
            let sq_limit = super::MAX_YIQ_DELTA * threshold * threshold;
            let bounds = super::YiqFastBounds::from_sq_limit(sq_limit);
            for _ in 0..2_000 {
                let lp = [next_u8(), next_u8(), next_u8(), 255];
                let rp = [next_u8(), next_u8(), next_u8(), 255];
                let exact = super::yiq_delta_squared_raw(lp, rp) > sq_limit;
                let fast = super::fast_is_diff(lp, rp, sq_limit, bounds);
                assert_eq!(fast, exact, "threshold={threshold} lp={lp:?} rp={rp:?}");
            }
        }

        // 3) Differential parity for compute_diff_ratio_fast across parallel/serial, odd widths,
        //    alpha pixels, boundary diffs, and mismatched dimensions.
        let ref_diff_ratio = |left: &RgbaImage, right: &RgbaImage, threshold: f64| -> f64 {
            let w = left.width().max(right.width());
            let h = left.height().max(right.height());
            let compared = w.saturating_mul(h);
            if compared == 0 {
                return 0.0;
            }
            let limit = super::MAX_YIQ_DELTA * threshold * threshold;
            let mut diffs: u32 = 0;
            for y in 0..h {
                for x in 0..w {
                    let lp = left.get_pixel(x, y).unwrap_or(super::PAD_BG);
                    let rp = right.get_pixel(x, y).unwrap_or(super::PAD_BG);
                    if lp != rp && super::yiq_delta_squared(lp, rp) > limit {
                        diffs = diffs.saturating_add(1);
                    }
                }
            }
            f64::from(diffs) / f64::from(compared)
        };

        for &(lw, lh, rw, rh) in &[
            (1_u32, 1_u32, 1_u32, 1_u32),
            (17, 9, 17, 9),
            (515, 277, 515, 277),
            (515, 277, 501, 265),
            (400, 350, 412, 340),
        ] {
            let left = RgbaImage::new_filled(lw, lh, Rgba::rgb(90, 120, 150)).expect("alloc");
            let mut right = RgbaImage::new_filled(rw, rh, Rgba::rgb(90, 120, 150)).expect("alloc");
            for y in 0..lh.min(rh) {
                for x in 0..lw.min(rw) {
                    if (x.wrapping_mul(7) ^ y.wrapping_mul(13)) % 5 == 0 {
                        let dr = u8::try_from((x.wrapping_add(y)) & 0x3f).expect("byte");
                        let alpha = if (x ^ y).is_multiple_of(19) { 180 } else { 255 };
                        right.set_pixel(
                            x,
                            y,
                            Rgba::new(
                                90_u8.wrapping_add(dr),
                                120_u8.wrapping_add(dr / 2),
                                150_u8.wrapping_sub(dr / 3),
                                alpha,
                            ),
                        );
                    }
                }
            }
            for threshold in [0.0_f64, 0.04, 0.08, 0.25, 1.0, f64::NAN] {
                let got = super::compute_diff_ratio_fast(&left, &right, threshold);
                let exp = ref_diff_ratio(&left, &right, threshold);
                assert_eq!(
                    got.to_bits(),
                    exp.to_bits(),
                    "diff_ratio parity mismatch on {lw}x{lh} vs {rw}x{rh} threshold={threshold}"
                );
            }
            // Also verify 0-ULP SSIM parity against direct per-window reference.
            let got_ssim = super::compute_windowed_ssim(&left, &right, &[]);
            let exp_ssim = ref_windowed_ssim(&left, &right, &[]);
            assert_eq!(
                got_ssim.to_bits(),
                exp_ssim.to_bits(),
                "0-ULP SSIM parity mismatch on {lw}x{lh} vs {rw}x{rh}"
            );
        }
    }

    #[test]
    fn dim_and_aa_tint_luts_match_reference_bit_for_bit() {
        for lum in 0_u32..=255 {
            let idx = usize::try_from(lum).expect("lum");
            let dimmed_val = u8::try_from((lum * 35) / 100 + 18).expect("dimmed");
            let exp_dim = [dimmed_val, dimmed_val, dimmed_val.saturating_add(4), 255];
            assert_eq!(
                super::DIM_LUT_RGBA.get(idx).copied(),
                Some(exp_dim),
                "DIM_LUT_RGBA mismatch at lum={lum}"
            );

            let dimmed_rgba = Rgba::new(exp_dim[0], exp_dim[1], exp_dim[2], exp_dim[3]);
            let tinted = Rgba::new(224, 176, 64, 150).blend_over(dimmed_rgba);
            let exp_aa = [tinted.r, tinted.g, tinted.b, tinted.a];
            assert_eq!(
                super::AA_TINT_LUT_RGBA.get(idx).copied(),
                Some(exp_aa),
                "AA_TINT_LUT_RGBA mismatch at lum={lum}"
            );
        }
    }

    #[test]
    fn ignore_band_index_and_fast_aa_match_brute_force_oracle_bit_for_bit() {
        // Independent brute-force pixel-by-pixel AA oracle (matching Vysniauskas / pixelmatch).
        let ref_has_many_siblings = |img: &RgbaImage, x: u32, y: u32| -> bool {
            let Some(center) = img.get_pixel(x, y) else {
                return false;
            };
            let x0 = x.saturating_sub(1);
            let y0 = y.saturating_sub(1);
            let x1 = x.saturating_add(1).min(img.width().saturating_sub(1));
            let y1 = y.saturating_add(1).min(img.height().saturating_sub(1));
            let mut same = u32::from(x == x0 || x == x1 || y == y0 || y == y1);
            for ny in y0..=y1 {
                for nx in x0..=x1 {
                    if nx == x && ny == y {
                        continue;
                    }
                    if img.get_pixel(nx, ny) == Some(center) {
                        same += 1;
                        if same > 2 {
                            return true;
                        }
                    }
                }
            }
            false
        };
        let ref_is_aa = |img: &RgbaImage, other: &RgbaImage, x: u32, y: u32| -> bool {
            let Some(center) = img.get_pixel(x, y) else {
                return false;
            };
            let x0 = x.saturating_sub(1);
            let y0 = y.saturating_sub(1);
            let x1 = x.saturating_add(1).min(img.width().saturating_sub(1));
            let y1 = y.saturating_add(1).min(img.height().saturating_sub(1));
            let mut zeroes = u32::from(x == x0 || x == x1 || y == y0 || y == y1);
            let mut min_d = 0.0_f64;
            let mut max_d = 0.0_f64;
            let mut min_pos = (x, y);
            let mut max_pos = (x, y);
            let (cr, cg, cb) = super::blend_white_raw([center.r, center.g, center.b, center.a]);
            for ny in y0..=y1 {
                for nx in x0..=x1 {
                    if nx == x && ny == y {
                        continue;
                    }
                    let Some(nb) = img.get_pixel(nx, ny) else {
                        continue;
                    };
                    if nb == center {
                        zeroes += 1;
                        if zeroes > 2 {
                            return false;
                        }
                        continue;
                    }
                    let (nr, ng, nbl) = super::blend_white_raw([nb.r, nb.g, nb.b, nb.a]);
                    let d = 0.298_895_31 * (cr - nr)
                        + 0.586_622_47 * (cg - ng)
                        + 0.114_482_23 * (cb - nbl);
                    if d.abs() < 1e-6 {
                        zeroes += 1;
                        if zeroes > 2 {
                            return false;
                        }
                    } else if d < min_d {
                        min_d = d;
                        min_pos = (nx, ny);
                    } else if d > max_d {
                        max_d = d;
                        max_pos = (nx, ny);
                    }
                }
            }
            if min_d >= 0.0 || max_d <= 0.0 {
                return false;
            }
            (ref_has_many_siblings(img, min_pos.0, min_pos.1)
                && ref_has_many_siblings(other, min_pos.0, min_pos.1))
                || (ref_has_many_siblings(img, max_pos.0, max_pos.1)
                    && ref_has_many_siblings(other, max_pos.0, max_pos.1))
        };

        for &(w, h) in &[(7_u32, 13_u32), (65, 49), (129, 73), (515, 277)] {
            let mut base = RgbaImage::new_filled(w, h, Rgba::rgb(240, 236, 228)).expect("alloc");
            let mut act = base.clone();
            // Inject crisp vertical/horizontal/diagonal edges, semi-transparent pixels, and diffs.
            base.fill_rect(PixelRect::new(2, 2, w / 3, h / 3), Rgba::rgb(35, 25, 42));
            act.fill_rect(PixelRect::new(3, 2, w / 3, h / 3), Rgba::rgb(35, 25, 42));
            for y in 0..h {
                for x in 0..w {
                    if (x.wrapping_mul(11) ^ y.wrapping_mul(23)) % 7 == 0 {
                        let a = if (x + y).is_multiple_of(13) { 180 } else { 255 };
                        let r = u8::try_from((x.wrapping_mul(19) + y) & 0xff).expect("r");
                        let g = u8::try_from((y.wrapping_mul(29) + x) & 0xff).expect("g");
                        let b = u8::try_from((x ^ y).wrapping_mul(37) & 0xff).expect("b");
                        act.set_pixel(x, y, Rgba::new(r, g, b, a));
                    }
                }
            }

            // Edge-case ignore masks: zero-sized, out-of-bounds, saturating u32::MAX, overlapping,
            // adjacent, 1x1, plus a dense multi-row grid.
            let mut rects = vec![
                PixelRect::new(0, 0, 0, 5),
                PixelRect::new(2, 2, 5, 0),
                PixelRect::new(w + 10, 0, 4, 4),
                PixelRect::new(w.saturating_sub(2), h.saturating_sub(2), u32::MAX, u32::MAX),
                PixelRect::new(1, 1, 1, 1),
                PixelRect::new(4, 3, 12, 9),
                PixelRect::new(10, 6, 15, 11),
                PixelRect::new(25, 6, 5, 11),
            ];
            for i in 0_u32..64 {
                rects.push(PixelRect::new(
                    (i % 8).saturating_mul(w / 8 + 1),
                    (i / 8).saturating_mul(h / 8 + 1),
                    (w / 16).max(2),
                    (h / 16).max(2),
                ));
            }

            let idx = super::IgnoreYBandIndex::new(&rects, w, h);
            let mut brute_ignored = 0_u32;
            for y in 0..h {
                for x in 0..w {
                    if ref_is_ignored(x, y, &rects) {
                        brute_ignored += 1;
                    }
                }
            }
            assert_eq!(
                idx.ignored_pixels_in_y_range(0, h),
                brute_ignored,
                "total ignored mismatch on {w}x{h}"
            );
            assert_eq!(
                idx.ignored_pixels_in_y_range(0, h / 2)
                    .saturating_add(idx.ignored_pixels_in_y_range(h / 2, h)),
                brute_ignored,
                "split ignored mismatch on {w}x{h}"
            );

            // 0-ULP SSIM parity with overlapping/boundary/grid ignore masks.
            let got_ssim = super::compute_windowed_ssim(&base, &act, &rects);
            let exp_ssim = ref_windowed_ssim(&base, &act, &rects);
            assert_eq!(
                got_ssim.to_bits(),
                exp_ssim.to_bits(),
                "0-ULP masked SSIM mismatch on {w}x{h}"
            );

            // Full compare_images parity (both identical + dirty with AA=on).
            let cfg = VisualDiffConfig {
                ignore_rects: rects.clone(),
                detect_anti_aliasing: true,
                ..VisualDiffConfig::default()
            };
            let clean_out = compare_images(Some(&base), &base, &cfg).expect("clean masked diff");
            assert_eq!(clean_out.metrics.ignored_pixels, brute_ignored);
            assert_eq!(clean_out.metrics.compared_pixels, w * h - brute_ignored);
            assert_eq!(clean_out.metrics.diff_pixels, 0);
            assert_eq!(clean_out.metrics.ssim.to_bits(), 1.0_f64.to_bits());

            if w <= 129 {
                let dirty_out = compare_images(Some(&base), &act, &cfg).expect("dirty masked diff");
                let limit = super::MAX_YIQ_DELTA * cfg.yiq_threshold * cfg.yiq_threshold;
                let (mut ref_diff, mut ref_cmp, mut ref_ig, mut ref_aa) =
                    (0_u32, 0_u32, 0_u32, 0_u32);
                let mut ref_max_sq = 0.0_f64;
                for y in 0..h {
                    for x in 0..w {
                        if ref_is_ignored(x, y, &rects) {
                            ref_ig += 1;
                            continue;
                        }
                        ref_cmp += 1;
                        let bp = base.get_pixel(x, y).expect("bp");
                        let ap = act.get_pixel(x, y).expect("ap");
                        if bp == ap {
                            continue;
                        }
                        let sq = super::yiq_delta_squared(bp, ap);
                        if sq > ref_max_sq {
                            ref_max_sq = sq;
                        }
                        if sq > limit {
                            if ref_is_aa(&base, &act, x, y) || ref_is_aa(&act, &base, x, y) {
                                ref_aa += 1;
                            } else {
                                ref_diff += 1;
                            }
                        }
                    }
                }
                assert_eq!(dirty_out.metrics.ignored_pixels, ref_ig, "{w}x{h}");
                assert_eq!(dirty_out.metrics.compared_pixels, ref_cmp, "{w}x{h}");
                assert_eq!(dirty_out.metrics.diff_pixels, ref_diff, "{w}x{h}");
                assert_eq!(dirty_out.metrics.anti_aliased_skipped, ref_aa, "{w}x{h}");
                let exp_max = (ref_max_sq / super::MAX_YIQ_DELTA).sqrt().clamp(0.0, 1.0);
                assert_eq!(
                    dirty_out.metrics.max_yiq_delta.to_bits(),
                    exp_max.to_bits(),
                    "{w}x{h}"
                );
                assert_eq!(
                    dirty_out.metrics.ssim.to_bits(),
                    exp_ssim.to_bits(),
                    "{w}x{h}"
                );
            }
        }
    }
}
