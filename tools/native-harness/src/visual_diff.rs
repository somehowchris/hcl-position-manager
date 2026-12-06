//! Perceptual visual diffing engine: YIQ color delta, anti-aliasing neighbor tolerance,
//! ignore-mask rectangles, windowed SSIM, bounding-box change clustering, and 4-PNG artifact output.

use std::collections::VecDeque;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::HarnessResult;
use crate::image_io::{PixelRect, Rgba, RgbaImage, unit_f64_to_u8};

/// Maximum theoretical YIQ squared perceptual distance (Kotsarenko & Ramos, 2010).
const MAX_YIQ_DELTA: f64 = 35_215.0;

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

impl VisualDiffOutput {
    /// Persist all 4 canonical PNG artifacts into `dir`.
    pub fn write_artifacts(&self, dir: &Path) -> HarnessResult<()> {
        self.baseline_img.save_png(&dir.join("baseline.png"))?;
        self.actual_img.save_png(&dir.join("actual.png"))?;
        self.heatmap_img.save_png(&dir.join("diff-heatmap.png"))?;
        self.side_by_side_img
            .save_png(&dir.join("side-by-side.png"))?;
        Ok(())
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
    let (baseline_exists, raw_base) = match baseline {
        Some(img) => (true, img.clone()),
        None => (
            false,
            render_missing_baseline_placeholder(actual.width(), actual.height())?,
        ),
    };

    let width = raw_base.width().max(actual.width());
    let height = raw_base.height().max(actual.height());
    let base_padded = pad_to_size(&raw_base, width, height, Rgba::rgb(24, 18, 28))?;
    let act_padded = pad_to_size(actual, width, height, Rgba::rgb(24, 18, 28))?;

    let total_px = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .unwrap_or(0);
    let mut diff_mask = vec![false; total_px];
    let mut delta_map = vec![0.0_f64; total_px];
    let mut heatmap = RgbaImage::new_filled(width, height, Rgba::rgb(22, 18, 24))?;

    let yiq_sq_limit = MAX_YIQ_DELTA * config.yiq_threshold * config.yiq_threshold;
    let mut diff_pixels: u32 = 0;
    let mut compared_pixels: u32 = 0;
    let mut ignored_pixels: u32 = 0;
    let mut anti_aliased_skipped: u32 = 0;
    let mut max_yiq_delta: f64 = 0.0;

    for y in 0..height {
        for x in 0..width {
            let bp = base_padded.get_pixel(x, y).unwrap_or(Rgba::rgb(0, 0, 0));
            let ap = act_padded.get_pixel(x, y).unwrap_or(Rgba::rgb(0, 0, 0));
            let dimmed = dim_desaturate(ap);

            if is_ignored(x, y, &config.ignore_rects) {
                ignored_pixels = ignored_pixels.saturating_add(1);
                heatmap.set_pixel(x, y, dimmed);
                continue;
            }

            compared_pixels = compared_pixels.saturating_add(1);
            let sq_delta = yiq_delta_squared(bp, ap);
            let norm_delta = (sq_delta / MAX_YIQ_DELTA).sqrt().clamp(0.0, 1.0);
            if norm_delta > max_yiq_delta {
                max_yiq_delta = norm_delta;
            }

            if sq_delta > yiq_sq_limit {
                let is_aa = config.detect_anti_aliasing
                    && (is_antialiased(&base_padded, x, y, Some(&act_padded))
                        || is_antialiased(&act_padded, x, y, Some(&base_padded)));
                if is_aa {
                    anti_aliased_skipped = anti_aliased_skipped.saturating_add(1);
                    // Tint tolerated AA edges subtle amber-gold on heatmap for transparency.
                    heatmap.set_pixel(x, y, Rgba::new(224, 176, 64, 150).blend_over(dimmed));
                } else {
                    diff_pixels = diff_pixels.saturating_add(1);
                    if let Some(idx) = pixel_index(x, y, width) {
                        if let Some(slot) = diff_mask.get_mut(idx) {
                            *slot = true;
                        }
                        if let Some(d_slot) = delta_map.get_mut(idx) {
                            *d_slot = norm_delta;
                        }
                    }
                    heatmap.set_pixel(x, y, heat_color(norm_delta));
                }
            } else {
                heatmap.set_pixel(x, y, dimmed);
            }
        }
    }

    let diff_ratio = if compared_pixels == 0 {
        0.0
    } else {
        f64::from(diff_pixels) / f64::from(compared_pixels)
    };

    let ssim = if baseline_exists {
        compute_windowed_ssim(&base_padded, &act_padded, &config.ignore_rects)
    } else {
        0.0
    };

    let clusters = extract_change_clusters(&diff_mask, &delta_map, width, height);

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

    let dimensions_match =
        raw_base.width() == actual.width() && raw_base.height() == actual.height();
    let passed = baseline_exists
        && dimensions_match
        && diff_ratio <= config.max_diff_ratio
        && ssim >= config.min_ssim;

    let metrics = VisualDiffMetrics {
        baseline_exists,
        width,
        height,
        diff_pixels,
        compared_pixels,
        ignored_pixels,
        diff_ratio,
        ssim,
        max_yiq_delta,
        anti_aliased_skipped,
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

    let mut canvas = RgbaImage::new_filled(total_w, total_h, Rgba::rgb(26, 20, 30))?;

    let status_accent = if metrics.passed {
        Rgba::rgb(68, 178, 152) // Lagoon
    } else if !metrics.baseline_exists {
        Rgba::rgb(232, 184, 72) // Saffron
    } else {
        Rgba::rgb(220, 56, 74) // Garnet
    };

    // Accent hairline across top edge
    canvas.fill_rect(PixelRect::new(0, 0, total_w, 3), status_accent);

    let x0 = gap;
    let x1 = x0.saturating_add(panel_w).saturating_add(gap);
    let x2 = x1.saturating_add(panel_w).saturating_add(gap);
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
    const C1: f64 = 6.5025; // (0.01 * 255)^2
    const C2: f64 = 58.5225; // (0.03 * 255)^2

    let width = a.width().min(b.width());
    let height = a.height().min(b.height());
    if width == 0 || height == 0 {
        return 1.0;
    }

    let mut ssim_sum = 0.0_f64;
    let mut windows: u32 = 0;

    let mut wy: u32 = 0;
    while wy < height {
        let mut wx: u32 = 0;
        while wx < width {
            let y_end = wy.saturating_add(WIN).min(height);
            let x_end = wx.saturating_add(WIN).min(width);
            let mut n: u32 = 0;
            let mut sum_x = 0.0_f64;
            let mut sum_y = 0.0_f64;
            let mut sum_sq_x = 0.0_f64;
            let mut sum_sq_y = 0.0_f64;
            let mut sum_prod = 0.0_f64;

            for y in wy..y_end {
                for x in wx..x_end {
                    if is_ignored(x, y, ignore_rects) {
                        continue;
                    }
                    let lx = luma_255(a.get_pixel(x, y).unwrap_or(Rgba::rgb(0, 0, 0)));
                    let ly = luma_255(b.get_pixel(x, y).unwrap_or(Rgba::rgb(0, 0, 0)));
                    sum_x += lx;
                    sum_y += ly;
                    sum_sq_x += lx * lx;
                    sum_sq_y += ly * ly;
                    sum_prod += lx * ly;
                    n = n.saturating_add(1);
                }
            }

            if n > 0 {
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
                let score = if den.abs() < 1e-12 {
                    1.0
                } else {
                    (num / den).clamp(0.0, 1.0)
                };
                ssim_sum += score;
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

fn luma_255(c: Rgba) -> f64 {
    let (r, g, b) = blend_white(c);
    0.298_895_31 * r + 0.586_622_47 * g + 0.114_482_23 * b
}

/// Extract spatially clustered change bounding boxes using 4x4 coarse grid connected components.
fn extract_change_clusters(
    diff_mask: &[bool],
    delta_map: &[f64],
    width: u32,
    height: u32,
) -> Vec<ChangeCluster> {
    const CELL: u32 = 8;
    let gw = width.div_ceil(CELL);
    let gh = height.div_ceil(CELL);
    let grid_len = usize::try_from(gw)
        .ok()
        .and_then(|w| usize::try_from(gh).ok().and_then(|h| w.checked_mul(h)))
        .unwrap_or(0);
    if grid_len == 0 {
        return Vec::new();
    }

    let mut active = vec![false; grid_len];
    for y in 0..height {
        for x in 0..width {
            if let Some(idx) = pixel_index(x, y, width)
                && diff_mask.get(idx).copied().unwrap_or(false)
                && let Some(gidx) = pixel_index(x / CELL, y / CELL, gw)
                && let Some(slot) = active.get_mut(gidx)
            {
                *slot = true;
            }
        }
    }

    let mut visited = vec![false; grid_len];
    let mut clusters = Vec::new();
    let mut queue: VecDeque<(u32, u32)> = VecDeque::new();

    for gy in 0..gh {
        for gx in 0..gw {
            let Some(start_idx) = pixel_index(gx, gy, gw) else {
                continue;
            };
            if !active.get(start_idx).copied().unwrap_or(false)
                || visited.get(start_idx).copied().unwrap_or(false)
            {
                continue;
            }
            if let Some(v) = visited.get_mut(start_idx) {
                *v = true;
            }
            queue.push_back((gx, gy));

            let mut min_x = width;
            let mut min_y = height;
            let mut max_x: u32 = 0;
            let mut max_y: u32 = 0;
            let mut pixel_count: u32 = 0;
            let mut max_yiq = 0.0_f64;

            while let Some((cx, cy)) = queue.pop_front() {
                let px0 = cx.saturating_mul(CELL);
                let py0 = cy.saturating_mul(CELL);
                let px1 = px0.saturating_add(CELL).min(width);
                let py1 = py0.saturating_add(CELL).min(height);

                for py in py0..py1 {
                    for px in px0..px1 {
                        if let Some(idx) = pixel_index(px, py, width)
                            && diff_mask.get(idx).copied().unwrap_or(false)
                        {
                            min_x = min_x.min(px);
                            min_y = min_y.min(py);
                            max_x = max_x.max(px);
                            max_y = max_y.max(py);
                            pixel_count = pixel_count.saturating_add(1);
                            let d = delta_map.get(idx).copied().unwrap_or(0.0);
                            if d > max_yiq {
                                max_yiq = d;
                            }
                        }
                    }
                }

                // 8-connected cell neighbors so adjacent letter/control diffs merge cleanly.
                for dy in -1_i32..=1_i32 {
                    for dx in -1_i32..=1_i32 {
                        if dx == 0 && dy == 0 {
                            continue;
                        }
                        let cand_x = i64::from(cx) + i64::from(dx);
                        let cand_y = i64::from(cy) + i64::from(dy);
                        if cand_x < 0 || cand_y < 0 {
                            continue;
                        }
                        let (Ok(nx), Ok(ny)) = (u32::try_from(cand_x), u32::try_from(cand_y))
                        else {
                            continue;
                        };
                        if nx >= gw || ny >= gh {
                            continue;
                        }
                        if let Some(nidx) = pixel_index(nx, ny, gw)
                            && active.get(nidx).copied().unwrap_or(false)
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

            if pixel_count > 0 {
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

fn dim_desaturate(c: Rgba) -> Rgba {
    let lum = (u32::from(c.r) * 77 + u32::from(c.g) * 150 + u32::from(c.b) * 29) >> 8;
    let dimmed = u8::try_from((lum * 35) / 100 + 18).unwrap_or(40);
    Rgba::rgb(dimmed, dimmed, dimmed.saturating_add(4))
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
