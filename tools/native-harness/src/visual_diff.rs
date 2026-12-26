//! Perceptual visual diffing engine: YIQ color delta, anti-aliasing neighbor tolerance,
//! ignore-mask rectangles, windowed SSIM, bounding-box change clustering, and 4-PNG artifact output.

use std::collections::VecDeque;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{HarnessError, HarnessResult};
use crate::image_io::{PixelRect, Rgba, RgbaImage, unit_f64_to_u8};

/// Maximum theoretical YIQ squared perceptual distance (Kotsarenko & Ramos, 2010).
const MAX_YIQ_DELTA: f64 = 35_215.0;

/// Padding fill color used when baseline and actual dimensions differ.
const PAD_BG: Rgba = Rgba::rgb(24, 18, 28);

/// Coarse grid cell side length (in pixels) for spatial change clustering.
const CLUSTER_CELL_SIZE: u32 = 8;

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
            return std::thread::scope(|s| -> HarnessResult<()> {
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

        std::thread::scope(|s| -> HarnessResult<()> {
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
            return std::thread::scope(|s| -> HarnessResult<EncodedVisualArtifacts> {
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

        std::thread::scope(|s| -> HarnessResult<EncodedVisualArtifacts> {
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
    handle: std::thread::ScopedJoinHandle<'_, HarnessResult<T>>,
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
    let lw = left.width();
    let lh = left.height();
    let rw = right.width();
    let rh = right.height();
    let width = lw.max(rw);
    let height = lh.max(rh);
    let compared_pixels = width.saturating_mul(height);
    if compared_pixels == 0 {
        return 0.0;
    }

    let yiq_sq_limit = MAX_YIQ_DELTA * yiq_threshold * yiq_threshold;

    if lw == rw && lh == rh {
        if left.as_bytes() == right.as_bytes() {
            return 0.0;
        }
        let Some(row_bytes) = usize::try_from(width).ok().and_then(|w| w.checked_mul(4)) else {
            return 0.0;
        };
        let mut diff_pixels: u32 = 0;
        for (l_row, r_row) in left
            .as_bytes()
            .chunks_exact(row_bytes)
            .zip(right.as_bytes().chunks_exact(row_bytes))
        {
            if l_row == r_row {
                continue;
            }
            for (&lp, &rp) in l_row
                .as_chunks::<4>()
                .0
                .iter()
                .zip(r_row.as_chunks::<4>().0.iter())
            {
                if lp == rp {
                    continue;
                }
                let [lr, lg, lb, la] = lp;
                let [rr, rg, rb, ra] = rp;
                if yiq_delta_squared(Rgba::new(lr, lg, lb, la), Rgba::new(rr, rg, rb, ra))
                    > yiq_sq_limit
                {
                    diff_pixels = diff_pixels.saturating_add(1);
                }
            }
        }
        return f64::from(diff_pixels) / f64::from(compared_pixels);
    }

    compute_diff_ratio_mismatched(left, right, yiq_sq_limit, compared_pixels)
}

fn compute_diff_ratio_mismatched(
    left: &RgbaImage,
    right: &RgbaImage,
    yiq_sq_limit: f64,
    compared_pixels: u32,
) -> f64 {
    let width = left.width().max(right.width());
    let height = left.height().max(right.height());
    let mut diff_pixels: u32 = 0;
    for y in 0..height {
        for x in 0..width {
            let lp = left.get_pixel(x, y).unwrap_or(PAD_BG);
            let rp = right.get_pixel(x, y).unwrap_or(PAD_BG);
            if lp != rp && yiq_delta_squared(lp, rp) > yiq_sq_limit {
                diff_pixels = diff_pixels.saturating_add(1);
            }
        }
    }
    f64::from(diff_pixels) / f64::from(compared_pixels)
}

#[derive(Debug, Clone, Copy)]
struct ClusterCell {
    min_x: u32,
    min_y: u32,
    max_x: u32,
    max_y: u32,
    pixel_count: u32,
    max_yiq_delta: f64,
}

impl ClusterCell {
    const EMPTY: Self = Self {
        min_x: u32::MAX,
        min_y: u32::MAX,
        max_x: 0,
        max_y: 0,
        pixel_count: 0,
        max_yiq_delta: 0.0,
    };

    #[inline]
    fn record(&mut self, x: u32, y: u32, norm_delta: f64) {
        if self.pixel_count == 0 {
            self.min_x = x;
            self.min_y = y;
            self.max_x = x;
            self.max_y = y;
            self.pixel_count = 1;
            self.max_yiq_delta = norm_delta;
        } else {
            self.min_x = self.min_x.min(x);
            self.min_y = self.min_y.min(y);
            self.max_x = self.max_x.max(x);
            self.max_y = self.max_y.max(y);
            self.pixel_count = self.pixel_count.saturating_add(1);
            if norm_delta > self.max_yiq_delta {
                self.max_yiq_delta = norm_delta;
            }
        }
    }
}

struct DiffScanState {
    diff_pixels: u32,
    compared_pixels: u32,
    ignored_pixels: u32,
    anti_aliased_skipped: u32,
    max_yiq_sq: f64,
    any_non_ignored_diff: bool,
    grid_w: u32,
    grid_h: u32,
    grid_len: usize,
    cluster_grid: Option<Vec<ClusterCell>>,
}

impl DiffScanState {
    fn new(width: u32, height: u32) -> Self {
        let grid_w = width.div_ceil(CLUSTER_CELL_SIZE);
        let grid_h = height.div_ceil(CLUSTER_CELL_SIZE);
        let grid_len = usize::try_from(grid_w)
            .ok()
            .and_then(|w| usize::try_from(grid_h).ok().and_then(|h| w.checked_mul(h)))
            .unwrap_or(0);
        Self {
            diff_pixels: 0,
            compared_pixels: 0,
            ignored_pixels: 0,
            anti_aliased_skipped: 0,
            max_yiq_sq: 0.0,
            any_non_ignored_diff: false,
            grid_w,
            grid_h,
            grid_len,
            cluster_grid: None,
        }
    }

    #[inline]
    fn record_diff(&mut self, x: u32, y: u32, norm_delta: f64) {
        self.diff_pixels = self.diff_pixels.saturating_add(1);
        if let Some(gidx) = pixel_index(x / CLUSTER_CELL_SIZE, y / CLUSTER_CELL_SIZE, self.grid_w)
            && let Some(cell) = self
                .cluster_grid
                .get_or_insert_with(|| vec![ClusterCell::EMPTY; self.grid_len])
                .get_mut(gidx)
        {
            cell.record(x, y, norm_delta);
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn evaluate_differing_pixel(
        &mut self,
        base_padded: &RgbaImage,
        act_padded: &RgbaImage,
        x: u32,
        y: u32,
        bp: Rgba,
        ap: Rgba,
        yiq_sq_limit: f64,
        detect_anti_aliasing: bool,
    ) -> [u8; 4] {
        self.any_non_ignored_diff = true;
        let sq_delta = yiq_delta_squared(bp, ap);
        if sq_delta > self.max_yiq_sq {
            self.max_yiq_sq = sq_delta;
        }
        if sq_delta > yiq_sq_limit {
            let is_aa = detect_anti_aliasing
                && (is_antialiased(base_padded, x, y, Some(act_padded))
                    || is_antialiased(act_padded, x, y, Some(base_padded)));
            if is_aa {
                self.anti_aliased_skipped = self.anti_aliased_skipped.saturating_add(1);
                let dimmed = dim_desaturate(ap);
                let tinted = Rgba::new(224, 176, 64, 150).blend_over(dimmed);
                [tinted.r, tinted.g, tinted.b, tinted.a]
            } else {
                let norm_delta = (sq_delta / MAX_YIQ_DELTA).sqrt().clamp(0.0, 1.0);
                self.record_diff(x, y, norm_delta);
                let hc = heat_color(norm_delta);
                [hc.r, hc.g, hc.b, hc.a]
            }
        } else {
            dim_desaturate_bytes(ap.r, ap.g, ap.b)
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
    let (baseline_exists, dimensions_match, width, height, base_padded) =
        if let Some(img) = baseline {
            let dims_match = img.width() == actual.width() && img.height() == actual.height();
            let w = img.width().max(actual.width());
            let h = img.height().max(actual.height());
            let padded = pad_to_size(img, w, h, PAD_BG)?;
            (true, dims_match, w, h, padded)
        } else {
            let w = actual.width();
            let h = actual.height();
            let placeholder = render_missing_baseline_placeholder(w, h)?;
            (false, true, w, h, placeholder)
        };
    let act_padded = pad_to_size(actual, width, height, PAD_BG)?;

    let mut heatmap = RgbaImage::new_zeroed(width, height)?;
    let yiq_sq_limit = MAX_YIQ_DELTA * config.yiq_threshold * config.yiq_threshold;
    let mut scan = DiffScanState::new(width, height);

    if let Some(row_bytes) = usize::try_from(width).ok().and_then(|w| w.checked_mul(4)) {
        scan_image_rows(
            &base_padded,
            &act_padded,
            heatmap.as_bytes_mut(),
            row_bytes,
            width,
            yiq_sq_limit,
            config,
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
        compute_windowed_ssim(&base_padded, &act_padded, &config.ignore_rects)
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

    let side_by_side = build_side_by_side_composite(&base_padded, &act_padded, &heatmap, &metrics)?;

    Ok(VisualDiffOutput {
        metrics,
        baseline_img: base_padded,
        actual_img: act_padded,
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
    yiq_sq_limit: f64,
    config: &VisualDiffConfig,
    scan: &mut DiffScanState,
) {
    let has_ignore_rects = !config.ignore_rects.is_empty();
    for (y_idx, ((base_row, act_row), heat_row)) in base_padded
        .as_bytes()
        .chunks_exact(row_bytes)
        .zip(act_padded.as_bytes().chunks_exact(row_bytes))
        .zip(heat_bytes.chunks_exact_mut(row_bytes))
        .enumerate()
    {
        let Ok(y) = u32::try_from(y_idx) else {
            break;
        };
        let row_has_ignore = has_ignore_rects
            && config.ignore_rects.iter().any(|r| {
                r.width > 0 && r.x < width && y >= r.y && y < r.y.saturating_add(r.height)
            });

        if !row_has_ignore && base_row == act_row {
            scan.compared_pixels = scan.compared_pixels.saturating_add(width);
            fill_dim_desaturate_row(act_row, heat_row);
            continue;
        }

        if !row_has_ignore {
            scan.compared_pixels = scan.compared_pixels.saturating_add(width);
            for (x_idx, ((&bp_raw, &ap_raw), hp)) in base_row
                .as_chunks::<4>()
                .0
                .iter()
                .zip(act_row.as_chunks::<4>().0.iter())
                .zip(heat_row.as_chunks_mut::<4>().0.iter_mut())
                .enumerate()
            {
                let [ar, ag, ab, aa] = ap_raw;
                if bp_raw == ap_raw {
                    *hp = dim_desaturate_bytes(ar, ag, ab);
                    continue;
                }
                let Ok(x) = u32::try_from(x_idx) else {
                    break;
                };
                let [br, bg, bb, ba] = bp_raw;
                *hp = scan.evaluate_differing_pixel(
                    base_padded,
                    act_padded,
                    x,
                    y,
                    Rgba::new(br, bg, bb, ba),
                    Rgba::new(ar, ag, ab, aa),
                    yiq_sq_limit,
                    config.detect_anti_aliasing,
                );
            }
            continue;
        }

        for (x_idx, ((&bp_raw, &ap_raw), hp)) in base_row
            .as_chunks::<4>()
            .0
            .iter()
            .zip(act_row.as_chunks::<4>().0.iter())
            .zip(heat_row.as_chunks_mut::<4>().0.iter_mut())
            .enumerate()
        {
            let Ok(x) = u32::try_from(x_idx) else {
                break;
            };
            let [ar, ag, ab, aa] = ap_raw;
            if is_ignored(x, y, &config.ignore_rects) {
                scan.ignored_pixels = scan.ignored_pixels.saturating_add(1);
                *hp = dim_desaturate_bytes(ar, ag, ab);
                continue;
            }
            scan.compared_pixels = scan.compared_pixels.saturating_add(1);
            if bp_raw == ap_raw {
                *hp = dim_desaturate_bytes(ar, ag, ab);
                continue;
            }
            let [br, bg, bb, ba] = bp_raw;
            *hp = scan.evaluate_differing_pixel(
                base_padded,
                act_padded,
                x,
                y,
                Rgba::new(br, bg, bb, ba),
                Rgba::new(ar, ag, ab, aa),
                yiq_sq_limit,
                config.detect_anti_aliasing,
            );
        }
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

/// Build an annotated `BASELINE | ACTUAL | DIFF HEATMAP` composite PNG.
fn build_side_by_side_composite(
    baseline: &RgbaImage,
    actual: &RgbaImage,
    heatmap: &RgbaImage,
    metrics: &VisualDiffMetrics,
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

    // Fill only header, bottom margin, and the 4 narrow panel gutters (panels are blitted directly).
    canvas.fill_rect(PixelRect::new(0, 0, total_w, header_h), bg);
    canvas.fill_rect(
        PixelRect::new(0, header_h.saturating_add(panel_h), total_w, gap),
        bg,
    );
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

    canvas.blit(baseline, x0, header_h);
    canvas.blit(actual, x1, header_h);
    canvas.blit(heatmap, x2, header_h);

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
    if left == right {
        return 0.0;
    }
    let (ar, ag, ab) = blend_white(left);
    let (br, bg, bb) = blend_white(right);
    let dr = ar - br;
    let dg = ag - bg;
    let db = ab - bb;
    let luma = 0.298_895_31 * dr + 0.586_622_47 * dg + 0.114_482_23 * db;
    let in_phase = 0.595_977_99 * dr - 0.274_176_10 * dg - 0.321_801_89 * db;
    let quad = 0.211_470_17 * dr - 0.522_617_11 * dg + 0.311_146_94 * db;
    0.5053 * luma * luma + 0.299 * in_phase * in_phase + 0.1957 * quad * quad
}

/// Signed luminance difference `Y(a) - Y(b)` for anti-aliasing gradient checks.
fn y_only_delta(a: Rgba, b: Rgba) -> f64 {
    let (ar, ag, ab) = blend_white(a);
    let (br, bg, bb) = blend_white(b);
    0.298_895_31 * (ar - br) + 0.586_622_47 * (ag - bg) + 0.114_482_23 * (ab - bb)
}

fn blend_white(c: Rgba) -> (f64, f64, f64) {
    if c.a == 255 {
        return (f64::from(c.r), f64::from(c.g), f64::from(c.b));
    }
    let alpha = f64::from(c.a) / 255.0;
    let inv = 1.0 - alpha;
    (
        f64::from(c.r) * alpha + 255.0 * inv,
        f64::from(c.g) * alpha + 255.0 * inv,
        f64::from(c.b) * alpha + 255.0 * inv,
    )
}

/// Anti-aliasing pixel classifier adapted from Vysniauskas (2009) / pixelmatch.
fn is_antialiased(img: &RgbaImage, x: u32, y: u32, counterpart: Option<&RgbaImage>) -> bool {
    let x0 = x.saturating_sub(1);
    let y0 = y.saturating_sub(1);
    let x1 = x.saturating_add(1).min(img.width().saturating_sub(1));
    let y1 = y.saturating_add(1).min(img.height().saturating_sub(1));
    let Some(center) = img.get_pixel(x, y) else {
        return false;
    };

    let mut zeroes = u32::from(x == x0 || x == x1 || y == y0 || y == y1);
    let mut min_delta: f64 = 0.0;
    let mut max_delta: f64 = 0.0;
    let mut min_pos = (x, y);
    let mut max_pos = (x, y);

    for ny in y0..=y1 {
        for nx in x0..=x1 {
            if nx == x && ny == y {
                continue;
            }
            let Some(neighbor) = img.get_pixel(nx, ny) else {
                continue;
            };
            let delta = y_only_delta(center, neighbor);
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

    let Some(other) = counterpart else {
        return false;
    };
    (has_many_siblings(img, min_pos.0, min_pos.1) && has_many_siblings(other, min_pos.0, min_pos.1))
        || (has_many_siblings(img, max_pos.0, max_pos.1)
            && has_many_siblings(other, max_pos.0, max_pos.1))
}

fn has_many_siblings(img: &RgbaImage, x: u32, y: u32) -> bool {
    let x0 = x.saturating_sub(1);
    let y0 = y.saturating_sub(1);
    let x1 = x.saturating_add(1).min(img.width().saturating_sub(1));
    let y1 = y.saturating_add(1).min(img.height().saturating_sub(1));
    let Some(center) = img.get_pixel(x, y) else {
        return false;
    };
    let mut same = u32::from(x == x0 || x == x1 || y == y0 || y == y1);
    for ny in y0..=y1 {
        for nx in x0..=x1 {
            if nx == x && ny == y {
                continue;
            }
            if img.get_pixel(nx, ny) == Some(center) {
                same = same.saturating_add(1);
                if same > 2 {
                    return true;
                }
            }
        }
    }
    false
}

/// Compute windowed Structural Similarity Index (SSIM, `8x8` blocks) over non-ignored regions.
#[must_use]
pub fn compute_windowed_ssim(a: &RgbaImage, b: &RgbaImage, ignore_rects: &[PixelRect]) -> f64 {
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

    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    let row_windows = width.div_ceil(WIN);
    let mut ssim_sum = 0.0_f64;
    let mut windows: u32 = 0;

    let mut wy: u32 = 0;
    while wy < height {
        let y_end = wy.saturating_add(WIN).min(height);
        let band_has_ignore = !ignore_rects.is_empty()
            && ignore_rects
                .iter()
                .any(|r| rect_intersects(r, 0, wy, width, y_end));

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
            ssim_sum += f64::from(row_windows);
            windows = windows.saturating_add(row_windows);
            wy = wy.saturating_add(WIN);
            continue;
        }

        let mut wx: u32 = 0;
        while wx < width {
            let x_end = wx.saturating_add(WIN).min(width);
            let score = if !band_has_ignore
                || !ignore_rects
                    .iter()
                    .any(|r| rect_intersects(r, wx, wy, x_end, y_end))
            {
                Some(window_ssim_unignored(
                    a_bytes, b_bytes, a_stride, b_stride, wx, x_end, wy, y_end,
                ))
            } else if ignore_rects
                .iter()
                .any(|r| rect_covers(r, wx, wy, x_end, y_end))
            {
                None
            } else {
                window_ssim_with_ignore(
                    a_bytes,
                    b_bytes,
                    a_stride,
                    b_stride,
                    wx,
                    x_end,
                    wy,
                    y_end,
                    ignore_rects,
                )
            };

            if let Some(s) = score {
                ssim_sum += s;
                windows = windows.saturating_add(1);
            }
            wx = wx.saturating_add(WIN);
        }
        wy = wy.saturating_add(WIN);
    }

    if windows == 0 {
        1.0
    } else {
        (ssim_sum / f64::from(windows)).clamp(0.0, 1.0)
    }
}

#[inline]
const fn rect_intersects(r: &PixelRect, x0: u32, y0: u32, x1: u32, y1: u32) -> bool {
    r.width > 0
        && r.height > 0
        && r.x < x1
        && r.x.saturating_add(r.width) > x0
        && r.y < y1
        && r.y.saturating_add(r.height) > y0
}

#[inline]
const fn rect_covers(r: &PixelRect, x0: u32, y0: u32, x1: u32, y1: u32) -> bool {
    r.x <= x0
        && r.y <= y0
        && r.x.saturating_add(r.width) >= x1
        && r.y.saturating_add(r.height) >= y1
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

#[allow(clippy::too_many_arguments)]
fn window_ssim_unignored(
    a_bytes: &[u8],
    b_bytes: &[u8],
    a_stride: usize,
    b_stride: usize,
    x0: u32,
    x1: u32,
    y0: u32,
    y1: u32,
) -> f64 {
    let (Some(x0_b), Some(x1_b)) = (
        usize::try_from(x0).ok().and_then(|v| v.checked_mul(4)),
        usize::try_from(x1).ok().and_then(|v| v.checked_mul(4)),
    ) else {
        return 1.0;
    };

    // Identical-window fast path: exact 1.0 without floating-point variance cancellation.
    let mut all_equal = true;
    for y in y0..y1 {
        let Ok(y_us) = usize::try_from(y) else {
            return 1.0;
        };
        let (Some(a_row_off), Some(b_row_off)) =
            (y_us.checked_mul(a_stride), y_us.checked_mul(b_stride))
        else {
            return 1.0;
        };
        if a_bytes.get(a_row_off.saturating_add(x0_b)..a_row_off.saturating_add(x1_b))
            != b_bytes.get(b_row_off.saturating_add(x0_b)..b_row_off.saturating_add(x1_b))
        {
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

    for y in y0..y1 {
        let Ok(y_us) = usize::try_from(y) else {
            break;
        };
        let (Some(a_row_off), Some(b_row_off)) =
            (y_us.checked_mul(a_stride), y_us.checked_mul(b_stride))
        else {
            break;
        };
        let (Some(a_slice), Some(b_slice)) = (
            a_bytes.get(a_row_off.saturating_add(x0_b)..a_row_off.saturating_add(x1_b)),
            b_bytes.get(b_row_off.saturating_add(x0_b)..b_row_off.saturating_add(x1_b)),
        ) else {
            break;
        };
        for (&[ar, ag, ab, aa], &[br, bg, bb, ba]) in a_slice
            .as_chunks::<4>()
            .0
            .iter()
            .zip(b_slice.as_chunks::<4>().0.iter())
        {
            let lx = luma_255(Rgba::new(ar, ag, ab, aa));
            let ly = luma_255(Rgba::new(br, bg, bb, ba));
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

#[allow(clippy::too_many_arguments)]
fn window_ssim_with_ignore(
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
    let (Some(x0_b), Some(x1_b)) = (
        usize::try_from(x0).ok().and_then(|v| v.checked_mul(4)),
        usize::try_from(x1).ok().and_then(|v| v.checked_mul(4)),
    ) else {
        return None;
    };

    let mut n: u32 = 0;
    let mut all_equal = true;
    for y in y0..y1 {
        let Ok(y_us) = usize::try_from(y) else {
            break;
        };
        let (Some(a_row_off), Some(b_row_off)) =
            (y_us.checked_mul(a_stride), y_us.checked_mul(b_stride))
        else {
            break;
        };
        let (Some(a_slice), Some(b_slice)) = (
            a_bytes.get(a_row_off.saturating_add(x0_b)..a_row_off.saturating_add(x1_b)),
            b_bytes.get(b_row_off.saturating_add(x0_b)..b_row_off.saturating_add(x1_b)),
        ) else {
            break;
        };
        for (dx, (&ap, &bp)) in a_slice
            .as_chunks::<4>()
            .0
            .iter()
            .zip(b_slice.as_chunks::<4>().0.iter())
            .enumerate()
        {
            let Ok(dx_u32) = u32::try_from(dx) else {
                break;
            };
            if is_ignored(x0.saturating_add(dx_u32), y, ignore_rects) {
                continue;
            }
            n = n.saturating_add(1);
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

    let mut sum_x = 0.0_f64;
    let mut sum_y = 0.0_f64;
    let mut sum_sq_x = 0.0_f64;
    let mut sum_sq_y = 0.0_f64;
    let mut sum_prod = 0.0_f64;

    for y in y0..y1 {
        let Ok(y_us) = usize::try_from(y) else {
            break;
        };
        let (Some(a_row_off), Some(b_row_off)) =
            (y_us.checked_mul(a_stride), y_us.checked_mul(b_stride))
        else {
            break;
        };
        let (Some(a_slice), Some(b_slice)) = (
            a_bytes.get(a_row_off.saturating_add(x0_b)..a_row_off.saturating_add(x1_b)),
            b_bytes.get(b_row_off.saturating_add(x0_b)..b_row_off.saturating_add(x1_b)),
        ) else {
            break;
        };
        for (dx, (&[ar, ag, ab, aa], &[br, bg, bb, ba])) in a_slice
            .as_chunks::<4>()
            .0
            .iter()
            .zip(b_slice.as_chunks::<4>().0.iter())
            .enumerate()
        {
            let Ok(dx_u32) = u32::try_from(dx) else {
                break;
            };
            if is_ignored(x0.saturating_add(dx_u32), y, ignore_rects) {
                continue;
            }
            let lx = luma_255(Rgba::new(ar, ag, ab, aa));
            let ly = luma_255(Rgba::new(br, bg, bb, ba));
            sum_x += lx;
            sum_y += ly;
            sum_sq_x += lx * lx;
            sum_sq_y += ly * ly;
            sum_prod += lx * ly;
        }
    }

    Some(finalize_window_ssim(
        n, sum_x, sum_y, sum_sq_x, sum_sq_y, sum_prod,
    ))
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
fn luma_255(c: Rgba) -> f64 {
    let (r, g, b) = blend_white(c);
    0.298_895_31 * r + 0.586_622_47 * g + 0.114_482_23 * b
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
            let mut max_yiq = start_cell.max_yiq_delta;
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
                            if cell.max_yiq_delta > max_yiq {
                                max_yiq = cell.max_yiq_delta;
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
                max_yiq_delta: max_yiq,
            });
        }
    }

    clusters.sort_by_key(|c| std::cmp::Reverse(c.pixel_count));
    clusters
}

fn is_ignored(x: u32, y: u32, rects: &[PixelRect]) -> bool {
    rects.iter().any(|r| r.contains(x, y))
}

fn pixel_index(x: u32, y: u32, width: u32) -> Option<usize> {
    let row = usize::try_from(y)
        .ok()?
        .checked_mul(usize::try_from(width).ok()?)?;
    row.checked_add(usize::try_from(x).ok()?)
}

#[inline]
fn dim_desaturate_bytes(r: u8, g: u8, b: u8) -> [u8; 4] {
    let lum = (u32::from(r) * 77 + u32::from(g) * 150 + u32::from(b) * 29) >> 8;
    let dimmed = u8::try_from((lum * 35) / 100 + 18).unwrap_or(40);
    [dimmed, dimmed, dimmed.saturating_add(4), 255]
}

fn dim_desaturate(color: Rgba) -> Rgba {
    let [red, green, blue, alpha] = dim_desaturate_bytes(color.r, color.g, color.b);
    Rgba::new(red, green, blue, alpha)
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
}
