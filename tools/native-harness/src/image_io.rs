//! RGBA image buffer, PNG I/O (`png` crate), cryptographic hashing, and pure-Rust 2D drawing primitives.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Cursor, Seek};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use png::{BitDepth, ColorType, Decoder, Encoder, Transformations};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{HarnessError, HarnessResult};

/// 8-bit RGBA color value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rgba {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
    /// Alpha channel (`0..=255`).
    pub a: u8,
}

impl Rgba {
    /// Construct an opaque RGBA color.
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Construct an RGBA color with explicit alpha.
    #[must_use]
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Parse a `#RRGGBB` or `#RRGGBBAA` hex string.
    #[must_use]
    pub fn from_hex(hex_str: &str) -> Option<Self> {
        let trimmed = hex_str.trim();
        let trimmed = trimmed.strip_prefix('#').unwrap_or(trimmed);
        let bytes = hex::decode(trimmed).ok()?;
        match bytes.as_slice() {
            [r, g, b] => Some(Self::rgb(*r, *g, *b)),
            [r, g, b, a] => Some(Self::new(*r, *g, *b, *a)),
            _ => None,
        }
    }

    /// Format as `#RRGGBB` uppercase hex string.
    #[must_use]
    pub fn to_hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    /// Alpha-composite `self` (source) over `dst` using integer rounding.
    #[must_use]
    pub fn blend_over(self, dst: Self) -> Self {
        if self.a == 255 {
            return self;
        }
        if self.a == 0 {
            return dst;
        }
        let sa = u32::from(self.a);
        let inv = 255_u32.saturating_sub(sa);
        let mix = |s: u8, d: u8| -> u8 {
            let v = (u32::from(s) * sa + u32::from(d) * inv + 127) / 255;
            u8::try_from(v).unwrap_or(255)
        };
        Self {
            r: mix(self.r, dst.r),
            g: mix(self.g, dst.g),
            b: mix(self.b, dst.b),
            a: 255,
        }
    }

    /// Compute WCAG 2.2 relative luminance in `[0.0, 1.0]`.
    #[must_use]
    pub fn relative_luminance(self) -> f64 {
        let lin = |c: u8| -> f64 {
            let s = f64::from(c) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(self.r) + 0.7152 * lin(self.g) + 0.0722 * lin(self.b)
    }

    /// Compute WCAG 2.2 contrast ratio (`[1.0, 21.0]`) between two opaque colors.
    #[must_use]
    pub fn contrast_ratio(self, other: Self) -> f64 {
        let l1 = self.relative_luminance();
        let l2 = other.relative_luminance();
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }
}

/// Axis-aligned integer pixel rectangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelRect {
    /// Left X coordinate in pixels.
    pub x: u32,
    /// Top Y coordinate in pixels.
    pub y: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

impl PixelRect {
    /// Construct a rectangle.
    #[must_use]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Parse `X,Y,W,H` string format used on CLI flags.
    pub fn parse_csv(raw: &str) -> HarnessResult<Self> {
        let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
        if parts.len() != 4 {
            return Err(HarnessError::InvalidInput(format!(
                "expected ignore rectangle 'X,Y,W,H', got '{raw}'"
            )));
        }
        let parse_u32 = |idx: usize, label: &str| -> HarnessResult<u32> {
            let s = parts.get(idx).copied().unwrap_or("");
            s.parse::<u32>().map_err(|err| {
                HarnessError::InvalidInput(format!(
                    "invalid {label} in ignore rectangle '{raw}': {err}"
                ))
            })
        };
        Ok(Self {
            x: parse_u32(0, "x")?,
            y: parse_u32(1, "y")?,
            width: parse_u32(2, "width")?,
            height: parse_u32(3, "height")?,
        })
    }

    /// Returns `true` if `(px, py)` lies inside this rectangle.
    #[must_use]
    pub const fn contains(self, px: u32, py: u32) -> bool {
        px >= self.x
            && py >= self.y
            && px < self.x.saturating_add(self.width)
            && py < self.y.saturating_add(self.height)
    }
}

/// Owned 8-bit RGBA image buffer (`width * height * 4` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbaImage {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl RgbaImage {
    /// Allocate a new solid-filled RGBA image.
    pub fn new_filled(width: u32, height: u32, fill: Rgba) -> HarnessResult<Self> {
        let byte_len = Self::checked_byte_len(width, height)?;
        let rgba = [fill.r, fill.g, fill.b, fill.a];
        let pixels = if fill.r == fill.g && fill.g == fill.b && fill.b == fill.a {
            vec![fill.r; byte_len]
        } else {
            let mut buf = vec![0_u8; byte_len];
            buf.as_chunks_mut::<4>().0.fill(rgba);
            buf
        };
        Ok(Self {
            width,
            height,
            pixels,
        })
    }

    /// Allocate a zero-initialized RGBA image (for callers that overwrite every pixel).
    pub(crate) fn new_zeroed(width: u32, height: u32) -> HarnessResult<Self> {
        let byte_len = Self::checked_byte_len(width, height)?;
        Ok(Self {
            width,
            height,
            pixels: vec![0_u8; byte_len],
        })
    }

    fn checked_byte_len(width: u32, height: u32) -> HarnessResult<usize> {
        if width == 0 || height == 0 {
            return Err(HarnessError::InvalidImage(
                "image dimensions must be non-zero".to_owned(),
            ));
        }
        usize::try_from(width)
            .ok()
            .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| HarnessError::InvalidImage("image dimensions overflow".to_owned()))
    }

    /// Construct from an existing raw RGBA byte buffer.
    pub fn from_raw(width: u32, height: u32, pixels: Vec<u8>) -> HarnessResult<Self> {
        let expected = usize::try_from(width)
            .ok()
            .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| HarnessError::InvalidImage("image dimensions overflow".to_owned()))?;
        if pixels.len() != expected || width == 0 || height == 0 {
            return Err(HarnessError::InvalidImage(format!(
                "buffer size mismatch for {width}x{height}: expected {expected} bytes, got {}",
                pixels.len()
            )));
        }
        Ok(Self {
            width,
            height,
            pixels,
        })
    }

    /// Image width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Image height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Raw RGBA byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.pixels
    }

    /// Mutable raw RGBA byte slice.
    pub(crate) fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.pixels
    }

    /// Read pixel at `(px, py)`, or `None` if out of bounds.
    #[must_use]
    pub fn get_pixel(&self, px: u32, py: u32) -> Option<Rgba> {
        if px >= self.width || py >= self.height {
            return None;
        }
        let idx = self.byte_offset(px, py)?;
        let slice = self.pixels.get(idx..idx.checked_add(4)?)?;
        match slice {
            [red, green, blue, alpha] => Some(Rgba::new(*red, *green, *blue, *alpha)),
            _ => None,
        }
    }

    /// Write pixel at `(x, y)` with alpha blending. Out-of-bounds coordinates are ignored.
    pub fn blend_pixel(&mut self, x: u32, y: u32, color: Rgba) {
        if x >= self.width || y >= self.height {
            return;
        }
        let Some(idx) = self.byte_offset(x, y) else {
            return;
        };
        let Some(end) = idx.checked_add(4) else {
            return;
        };
        if let Some([r, g, b, a]) = self.pixels.get_mut(idx..end) {
            let blended = color.blend_over(Rgba::new(*r, *g, *b, *a));
            *r = blended.r;
            *g = blended.g;
            *b = blended.b;
            *a = blended.a;
        }
    }

    /// Overwrite raw pixel at `(x, y)` without blending.
    pub fn set_pixel(&mut self, x: u32, y: u32, color: Rgba) {
        if x >= self.width || y >= self.height {
            return;
        }
        let Some(idx) = self.byte_offset(x, y) else {
            return;
        };
        let Some(end) = idx.checked_add(4) else {
            return;
        };
        if let Some([r, g, b, a]) = self.pixels.get_mut(idx..end) {
            *r = color.r;
            *g = color.g;
            *b = color.b;
            *a = color.a;
        }
    }

    /// Fill an axis-aligned rectangle with alpha blending.
    pub fn fill_rect(&mut self, rect: PixelRect, color: Rgba) {
        if color.a == 0 {
            return;
        }
        let x_end = rect.x.saturating_add(rect.width).min(self.width);
        let y_end = rect.y.saturating_add(rect.height).min(self.height);
        if rect.x >= x_end || rect.y >= y_end {
            return;
        }
        let (Some(row_stride), Some(x0_bytes), Some(x1_bytes), Ok(y0), Ok(y1)) = (
            usize::try_from(self.width)
                .ok()
                .and_then(|w| w.checked_mul(4)),
            usize::try_from(rect.x).ok().and_then(|x| x.checked_mul(4)),
            usize::try_from(x_end).ok().and_then(|x| x.checked_mul(4)),
            usize::try_from(rect.y),
            usize::try_from(y_end),
        ) else {
            return;
        };
        let row_count = y1.saturating_sub(y0);
        if color.a == 255 {
            let rgba = [color.r, color.g, color.b, 255];
            for row in self
                .pixels
                .chunks_exact_mut(row_stride)
                .skip(y0)
                .take(row_count)
            {
                if let Some(span) = row.get_mut(x0_bytes..x1_bytes) {
                    span.as_chunks_mut::<4>().0.fill(rgba);
                }
            }
        } else {
            let blender = AlphaBlender::new(color);
            for row in self
                .pixels
                .chunks_exact_mut(row_stride)
                .skip(y0)
                .take(row_count)
            {
                if let Some(span) = row.get_mut(x0_bytes..x1_bytes) {
                    blender.blend_span(span.as_chunks_mut::<4>().0);
                }
            }
        }
    }

    /// Fill a rounded rectangle with crisp corner clipping.
    pub fn fill_rounded_rect(&mut self, rect: PixelRect, radius: u32, color: Rgba) {
        if color.a == 0 || rect.width == 0 || rect.height == 0 {
            return;
        }
        let x_end = rect.x.saturating_add(rect.width).min(self.width);
        let y_end = rect.y.saturating_add(rect.height).min(self.height);
        if rect.x >= x_end || rect.y >= y_end {
            return;
        }
        let r = radius.min(rect.width / 2).min(rect.height / 2);
        if r == 0 {
            self.fill_rect(rect, color);
            return;
        }

        // Fill the full-width middle body between the top and bottom corner bands in one pass.
        let mid_y_start = rect.y.saturating_add(r);
        let bot_y_start = rect.y.saturating_add(rect.height.saturating_sub(r));
        if mid_y_start < bot_y_start && mid_y_start < y_end {
            let mid_h = bot_y_start.min(y_end).saturating_sub(mid_y_start);
            self.fill_rect(
                PixelRect::new(rect.x, mid_y_start, rect.width, mid_h),
                color,
            );
        }

        let Some(row_stride) = usize::try_from(self.width)
            .ok()
            .and_then(|w| w.checked_mul(4))
        else {
            return;
        };
        let r_sq = u64::from(r) * u64::from(r);
        let right_base = rect.width.saturating_sub(r);
        let bottom_origin = rect.height.saturating_sub(r).saturating_sub(1);
        let blender = AlphaBlender::new(color);
        let opaque_rgba = [color.r, color.g, color.b, 255];

        // Top rounded band: `ly in 0..r` -> `dy = r - ly`.
        let top_end = mid_y_start.min(y_end);
        if rect.y < top_end
            && let (Ok(ty0), Ok(ty1)) = (usize::try_from(rect.y), usize::try_from(top_end))
        {
            for (rel_y, row) in self
                .pixels
                .chunks_exact_mut(row_stride)
                .skip(ty0)
                .take(ty1.saturating_sub(ty0))
                .enumerate()
            {
                let Ok(ly) = u32::try_from(rel_y) else {
                    break;
                };
                let dy = u64::from(r.saturating_sub(ly));
                let max_dx = u32::try_from(r_sq.saturating_sub(dy * dy).isqrt()).unwrap_or(r);
                let span_x0 = rect.x.saturating_add(r.saturating_sub(max_dx));
                let span_x1 = rect
                    .x
                    .saturating_add(right_base.saturating_add(max_dx))
                    .min(x_end);
                paint_row_span(row, span_x0, span_x1, color.a == 255, opaque_rgba, blender);
            }
        }

        // Bottom rounded band: `ly in (rect.height - r)..rect.height` -> `dy = ly - (height - r - 1)`.
        if bot_y_start < y_end
            && let (Ok(by0), Ok(by1)) = (usize::try_from(bot_y_start), usize::try_from(y_end))
        {
            let base_ly = rect.height.saturating_sub(r);
            for (rel_y, row) in self
                .pixels
                .chunks_exact_mut(row_stride)
                .skip(by0)
                .take(by1.saturating_sub(by0))
                .enumerate()
            {
                let Ok(rel_u32) = u32::try_from(rel_y) else {
                    break;
                };
                let ly = base_ly.saturating_add(rel_u32);
                let dy = u64::from(ly.saturating_sub(bottom_origin));
                let max_dx = u32::try_from(r_sq.saturating_sub(dy * dy).isqrt()).unwrap_or(r);
                let span_x0 = rect.x.saturating_add(r.saturating_sub(max_dx));
                let span_x1 = rect
                    .x
                    .saturating_add(right_base.saturating_add(max_dx))
                    .min(x_end);
                paint_row_span(row, span_x0, span_x1, color.a == 255, opaque_rgba, blender);
            }
        }
    }

    /// Stroke a rectangular border of given thickness.
    pub fn stroke_rect(&mut self, rect: PixelRect, thickness: u32, color: Rgba) {
        if rect.width == 0 || rect.height == 0 || thickness == 0 {
            return;
        }
        let t = thickness.min(rect.width).min(rect.height);
        self.fill_rect(PixelRect::new(rect.x, rect.y, rect.width, t), color);
        self.fill_rect(
            PixelRect::new(
                rect.x,
                rect.y.saturating_add(rect.height.saturating_sub(t)),
                rect.width,
                t,
            ),
            color,
        );
        self.fill_rect(PixelRect::new(rect.x, rect.y, t, rect.height), color);
        self.fill_rect(
            PixelRect::new(
                rect.x.saturating_add(rect.width.saturating_sub(t)),
                rect.y,
                t,
                rect.height,
            ),
            color,
        );
    }

    /// Draw a diagonal hatched overlay inside `rect` (used to visualize ignore-mask zones).
    pub fn draw_hatched_rect(&mut self, rect: PixelRect, stripe_color: Rgba, border_color: Rgba) {
        let x_end = rect.x.saturating_add(rect.width).min(self.width);
        let y_end = rect.y.saturating_add(rect.height).min(self.height);
        if stripe_color.a > 0
            && rect.x < x_end
            && rect.y < y_end
            && let (Some(row_stride), Some(x0_bytes), Some(x1_bytes), Ok(y0), Ok(y1)) = (
                usize::try_from(self.width)
                    .ok()
                    .and_then(|w| w.checked_mul(4)),
                usize::try_from(rect.x).ok().and_then(|x| x.checked_mul(4)),
                usize::try_from(x_end).ok().and_then(|x| x.checked_mul(4)),
                usize::try_from(rect.y),
                usize::try_from(y_end),
            )
        {
            let opaque = stripe_color.a == 255;
            let opaque_rgba = [stripe_color.r, stripe_color.g, stripe_color.b, 255];
            let blender = AlphaBlender::new(stripe_color);
            for (rel_y, row) in self
                .pixels
                .chunks_exact_mut(row_stride)
                .skip(y0)
                .take(y1.saturating_sub(y0))
                .enumerate()
            {
                let Ok(rel_u32) = u32::try_from(rel_y) else {
                    break;
                };
                let y = rect.y.saturating_add(rel_u32);
                let Some(span) = row.get_mut(x0_bytes..x1_bytes) else {
                    continue;
                };
                let px = span.as_chunks_mut::<4>().0;
                let phase = rect.x.saturating_add(y) % 8;
                let mut lx = if phase == 0 {
                    0
                } else if phase == 1 {
                    if let Some(first) = px.first_mut() {
                        if opaque {
                            *first = opaque_rgba;
                        } else {
                            blender.blend_one(first);
                        }
                    }
                    7
                } else {
                    usize::try_from(8_u32.saturating_sub(phase)).unwrap_or(0)
                };
                while lx < px.len() {
                    if let Some(p0) = px.get_mut(lx) {
                        if opaque {
                            *p0 = opaque_rgba;
                        } else {
                            blender.blend_one(p0);
                        }
                    }
                    let next = lx.saturating_add(1);
                    if let Some(p1) = px.get_mut(next) {
                        if opaque {
                            *p1 = opaque_rgba;
                        } else {
                            blender.blend_one(p1);
                        }
                    }
                    lx = lx.saturating_add(8);
                }
            }
        }
        self.stroke_rect(rect, 1, border_color);
    }

    /// Draw a filled circle centered at `(cx, cy)`.
    pub fn fill_circle(&mut self, cx: u32, cy: u32, radius: u32, color: Rgba) {
        if color.a == 0 || self.width == 0 || self.height == 0 {
            return;
        }
        let x0 = cx.saturating_sub(radius);
        let y0 = cy.saturating_sub(radius);
        let x1 = cx.saturating_add(radius).min(self.width.saturating_sub(1));
        let y1 = cy.saturating_add(radius).min(self.height.saturating_sub(1));
        if x0 > x1 || y0 > y1 {
            return;
        }
        let (Some(row_stride), Ok(y0_us), Ok(y1_us)) = (
            usize::try_from(self.width)
                .ok()
                .and_then(|w| w.checked_mul(4)),
            usize::try_from(y0),
            usize::try_from(y1),
        ) else {
            return;
        };
        let r_sq = u64::from(radius) * u64::from(radius);
        let opaque = color.a == 255;
        let opaque_rgba = [color.r, color.g, color.b, 255];
        let blender = AlphaBlender::new(color);
        let row_count = y1_us.saturating_sub(y0_us).saturating_add(1);

        for (rel_y, row) in self
            .pixels
            .chunks_exact_mut(row_stride)
            .skip(y0_us)
            .take(row_count)
            .enumerate()
        {
            let Ok(rel_u32) = u32::try_from(rel_y) else {
                break;
            };
            let y = y0.saturating_add(rel_u32);
            let dy = u64::from(y.abs_diff(cy));
            let Some(rem_sq) = r_sq.checked_sub(dy * dy) else {
                continue;
            };
            let max_dx = u32::try_from(rem_sq.isqrt()).unwrap_or(radius);
            let span_x0 = cx.saturating_sub(max_dx).max(x0);
            let span_x1_incl = cx.saturating_add(max_dx).min(x1);
            if span_x0 > span_x1_incl {
                continue;
            }
            paint_row_span(
                row,
                span_x0,
                span_x1_incl.saturating_add(1),
                opaque,
                opaque_rgba,
                blender,
            );
        }
    }

    /// Blit `src` onto `self` at offset `(dst_x, dst_y)`.
    pub fn blit(&mut self, src: &Self, dst_x: u32, dst_y: u32) {
        if dst_x >= self.width || dst_y >= self.height || src.width == 0 || src.height == 0 {
            return;
        }
        let copy_w = src.width.min(self.width.saturating_sub(dst_x));
        let copy_h = src.height.min(self.height.saturating_sub(dst_y));
        let (
            Some(copy_bytes),
            Some(src_stride),
            Some(dst_stride),
            Some(dst_x_off),
            Ok(dst_y_us),
            Ok(copy_h_us),
        ) = (
            usize::try_from(copy_w).ok().and_then(|v| v.checked_mul(4)),
            usize::try_from(src.width)
                .ok()
                .and_then(|v| v.checked_mul(4)),
            usize::try_from(self.width)
                .ok()
                .and_then(|v| v.checked_mul(4)),
            usize::try_from(dst_x).ok().and_then(|v| v.checked_mul(4)),
            usize::try_from(dst_y),
            usize::try_from(copy_h),
        )
        else {
            return;
        };
        let Some(dst_x_end) = dst_x_off.checked_add(copy_bytes) else {
            return;
        };
        for (src_row, dst_row) in src
            .pixels
            .chunks_exact(src_stride)
            .take(copy_h_us)
            .zip(self.pixels.chunks_exact_mut(dst_stride).skip(dst_y_us))
        {
            if let (Some(s), Some(d)) = (
                src_row.get(..copy_bytes),
                dst_row.get_mut(dst_x_off..dst_x_end),
            ) {
                d.copy_from_slice(s);
            }
        }
    }

    /// Render legible crisp ASCII text using the built-in 5x7 bitmap font.
    pub fn draw_text(&mut self, x: u32, y: u32, text: &str, scale: u32, color: Rgba) {
        let s = scale.max(1);
        let mut cursor_x = x;
        for ch in text.chars() {
            let glyph = glyph_5x7(ch);
            for (row_idx, row_bits) in glyph.iter().enumerate() {
                let Ok(ry) = u32::try_from(row_idx) else {
                    continue;
                };
                for col in 0_u32..5_u32 {
                    let mask = 1_u8 << (4_u32.saturating_sub(col));
                    if (row_bits & mask) != 0 {
                        self.fill_rect(
                            PixelRect::new(
                                cursor_x.saturating_add(col.saturating_mul(s)),
                                y.saturating_add(ry.saturating_mul(s)),
                                s,
                                s,
                            ),
                            color,
                        );
                    }
                }
            }
            cursor_x = cursor_x.saturating_add(6_u32.saturating_mul(s));
        }
    }

    /// Load a PNG file from disk, normalizing color space and bit depth to 8-bit RGBA.
    pub fn load_png(path: &Path) -> HarnessResult<Self> {
        let file = File::open(path).map_err(|err| HarnessError::io(path, err))?;
        Self::decode_png_reader(BufReader::new(file), path)
    }

    /// Decode PNG bytes already loaded in memory, normalizing to 8-bit RGBA.
    pub(crate) fn decode_png_bytes(bytes: &[u8], path: &Path) -> HarnessResult<Self> {
        Self::decode_png_reader(Cursor::new(bytes), path)
    }

    fn decode_png_reader<R: BufRead + Seek>(reader: R, path: &Path) -> HarnessResult<Self> {
        let mut decoder = Decoder::new(reader);
        decoder.set_transformations(
            Transformations::EXPAND | Transformations::STRIP_16 | Transformations::ALPHA,
        );
        let mut png_reader = decoder.read_info().map_err(|err| HarnessError::PngDecode {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        let buf_len = png_reader
            .output_buffer_size()
            .ok_or_else(|| HarnessError::PngDecode {
                path: path.to_path_buf(),
                message: "PNG output buffer size overflow".to_owned(),
            })?;
        let mut buf = vec![0_u8; buf_len];
        let info = png_reader
            .next_frame(&mut buf)
            .map_err(|err| HarnessError::PngDecode {
                path: path.to_path_buf(),
                message: err.to_string(),
            })?;
        let frame_bytes = buf
            .get(..info.buffer_size())
            .ok_or_else(|| HarnessError::PngDecode {
                path: path.to_path_buf(),
                message: "truncated PNG frame buffer".to_owned(),
            })?;

        let pixels = match info.color_type {
            ColorType::Rgba => frame_bytes.to_vec(),
            ColorType::Rgb => {
                let mut out = Vec::with_capacity((frame_bytes.len() / 3) * 4);
                for &[r, g, b] in frame_bytes.as_chunks::<3>().0 {
                    out.extend_from_slice(&[r, g, b, 255]);
                }
                out
            }
            ColorType::GrayscaleAlpha => {
                let mut out = Vec::with_capacity((frame_bytes.len() / 2) * 4);
                for &[l, a] in frame_bytes.as_chunks::<2>().0 {
                    out.extend_from_slice(&[l, l, l, a]);
                }
                out
            }
            ColorType::Grayscale => {
                let mut out = Vec::with_capacity(frame_bytes.len() * 4);
                for &l in frame_bytes {
                    out.extend_from_slice(&[l, l, l, 255]);
                }
                out
            }
            ColorType::Indexed => {
                return Err(HarnessError::PngDecode {
                    path: path.to_path_buf(),
                    message: "unexpanded indexed PNG color type".to_owned(),
                });
            }
        };

        Self::from_raw(info.width, info.height, pixels)
    }

    /// Encode this image to a deterministic 8-bit RGBA PNG file on disk.
    pub fn save_png(&self, path: &Path) -> HarnessResult<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| HarnessError::io(parent, err))?;
        }
        let file = File::create(path).map_err(|err| HarnessError::io(path, err))?;
        let writer = BufWriter::new(file);
        let mut encoder = Encoder::new(writer, self.width, self.height);
        encoder.set_color(ColorType::Rgba);
        encoder.set_depth(BitDepth::Eight);
        let mut png_writer = encoder
            .write_header()
            .map_err(|err| HarnessError::PngEncode {
                path: path.to_path_buf(),
                message: err.to_string(),
            })?;
        png_writer
            .write_image_data(&self.pixels)
            .map_err(|err| HarnessError::PngEncode {
                path: path.to_path_buf(),
                message: err.to_string(),
            })?;
        Ok(())
    }

    /// Encode this image as in-memory PNG bytes.
    pub fn encode_png_bytes(&self) -> HarnessResult<Vec<u8>> {
        let mut out = Vec::with_capacity((self.pixels.len() / 32).max(4096));
        {
            let mut encoder = Encoder::new(&mut out, self.width, self.height);
            encoder.set_color(ColorType::Rgba);
            encoder.set_depth(BitDepth::Eight);
            let mut png_writer = encoder
                .write_header()
                .map_err(|err| HarnessError::PngEncode {
                    path: Path::new("<memory>").to_path_buf(),
                    message: err.to_string(),
                })?;
            png_writer
                .write_image_data(&self.pixels)
                .map_err(|err| HarnessError::PngEncode {
                    path: Path::new("<memory>").to_path_buf(),
                    message: err.to_string(),
                })?;
        }
        Ok(out)
    }

    /// Encode this image as a `data:image/png;base64,...` URI for offline HTML embedding.
    pub fn to_data_uri(&self) -> HarnessResult<String> {
        let png_bytes = self.encode_png_bytes()?;
        Ok(bytes_to_png_data_uri(&png_bytes))
    }

    /// Compute SHA-256 hex digest of raw RGBA pixel data plus dimensions.
    #[must_use]
    pub fn pixel_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.width.to_be_bytes());
        hasher.update(self.height.to_be_bytes());
        hasher.update(&self.pixels);
        hex::encode(hasher.finalize())
    }

    fn byte_offset(&self, x: u32, y: u32) -> Option<usize> {
        let row = usize::try_from(y)
            .ok()?
            .checked_mul(usize::try_from(self.width).ok()?)?;
        let px = row.checked_add(usize::try_from(x).ok()?)?;
        px.checked_mul(4)
    }
}

/// Precomputed constant-source alpha blender matching [`Rgba::blend_over`] bit-for-bit.
#[derive(Clone, Copy)]
struct AlphaBlender {
    sr_sa: u32,
    sg_sa: u32,
    sb_sa: u32,
    inv: u32,
}

impl AlphaBlender {
    #[inline]
    fn new(color: Rgba) -> Self {
        let sa = u32::from(color.a);
        Self {
            sr_sa: u32::from(color.r) * sa + 127,
            sg_sa: u32::from(color.g) * sa + 127,
            sb_sa: u32::from(color.b) * sa + 127,
            inv: 255_u32.saturating_sub(sa),
        }
    }

    #[inline]
    const fn div255_exact(v: u32) -> u8 {
        // Exact for all `0 <= v <= 65_279` (`255 * 255 + 254`; max blend numerator is `65_152`).
        let q = (v + 1 + (v >> 8)) >> 8;
        let [lo, ..] = q.to_le_bytes();
        lo
    }

    #[inline]
    fn blend_one(self, dst: &mut [u8; 4]) {
        dst[0] = Self::div255_exact(self.sr_sa + u32::from(dst[0]) * self.inv);
        dst[1] = Self::div255_exact(self.sg_sa + u32::from(dst[1]) * self.inv);
        dst[2] = Self::div255_exact(self.sb_sa + u32::from(dst[2]) * self.inv);
        dst[3] = 255;
    }

    #[inline]
    fn blend_span(self, pixels: &mut [[u8; 4]]) {
        for px in pixels {
            self.blend_one(px);
        }
    }
}

#[inline]
fn paint_row_span(
    row: &mut [u8],
    x0: u32,
    x1: u32,
    opaque: bool,
    opaque_rgba: [u8; 4],
    blender: AlphaBlender,
) {
    if x0 >= x1 {
        return;
    }
    let (Some(b0), Some(b1)) = (
        usize::try_from(x0).ok().and_then(|x| x.checked_mul(4)),
        usize::try_from(x1).ok().and_then(|x| x.checked_mul(4)),
    ) else {
        return;
    };
    if let Some(span) = row.get_mut(b0..b1) {
        let px = span.as_chunks_mut::<4>().0;
        if opaque {
            px.fill(opaque_rgba);
        } else {
            blender.blend_span(px);
        }
    }
}

/// Compute SHA-256 hex digest of a file on disk.
pub fn file_sha256(path: &Path) -> HarnessResult<String> {
    let bytes = fs::read(path).map_err(|err| HarnessError::io(path, err))?;
    Ok(bytes_sha256(&bytes))
}

/// Compute SHA-256 hex digest of an arbitrary byte slice.
#[must_use]
pub fn bytes_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Encode raw PNG bytes as a `data:image/png;base64,...` URI.
#[must_use]
pub fn bytes_to_png_data_uri(bytes: &[u8]) -> String {
    const PREFIX: &str = "data:image/png;base64,";
    let b64_len = bytes.len().div_ceil(3).saturating_mul(4);
    let mut out = String::with_capacity(PREFIX.len().saturating_add(b64_len));
    out.push_str(PREFIX);
    BASE64_STANDARD.encode_string(bytes, &mut out);
    out
}

/// Encode a PNG file on disk as a `data:image/png;base64,...` URI.
pub fn file_to_png_data_uri(path: &Path) -> HarnessResult<String> {
    let bytes = fs::read(path).map_err(|err| HarnessError::io(path, err))?;
    Ok(bytes_to_png_data_uri(&bytes))
}

/// Quantize a normalized `[0.0, 1.0]` floating value into `[0, 255]` with zero `as` casts.
#[must_use]
pub fn unit_f64_to_u8(val: f64) -> u8 {
    // Adding 2^52 to an exact integer in [0, 255] places that integer directly into the
    // lowest 8 mantissa bits of the IEEE-754 representation (O(1), zero `as` casts).
    const TWO_POW_52: f64 = 4_503_599_627_370_496.0;
    if val.is_nan() {
        return 0;
    }
    let scaled = val.clamp(0.0, 1.0) * 255.0;
    let rounded = (scaled + 0.5).floor();
    let [lo, ..] = (rounded + TWO_POW_52).to_bits().to_le_bytes();
    lo
}

/// Minimal crisp 5x7 monochrome pixel font for uppercase/lowercase/digits/punctuation.
const fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '-' | '\u{2212}' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '/' => [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10],
        '%' => [0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13],
        '$' => [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '?' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04],
        '&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        '>' => [0x10, 0x08, 0x04, 0x02, 0x04, 0x08, 0x10],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x00, 0x0E, 0x0A, 0x0A, 0x0A, 0x0E, 0x00],
    }
}

#[cfg(test)]
mod tests {
    use super::{AlphaBlender, PixelRect, Rgba, RgbaImage};

    #[test]
    fn div255_exact_matches_integer_division_across_full_blend_range() {
        // Covers every numerator with quotient <= 255 (`0..=255*255 + 254`), strictly
        // containing the maximum possible alpha-blend numerator `255 * 255 + 127 = 65_152`.
        for v in 0_u32..=65_279_u32 {
            let expected = u8::try_from(v / 255).unwrap_or(255);
            assert_eq!(AlphaBlender::div255_exact(v), expected, "mismatch at v={v}");
        }
    }

    #[test]
    fn span_rasterizers_match_pixel_by_pixel_reference_exactly() {
        // Rounded rect parity across odd/even sizes, clipping, opaque & alpha
        let mut fast = RgbaImage::new_filled(97, 73, Rgba::rgb(245, 240, 232)).expect("alloc");
        let mut slow = fast.clone();
        for (rect, radius, color) in [
            (PixelRect::new(5, 7, 43, 31), 11, Rgba::rgb(42, 31, 45)),
            (
                PixelRect::new(20, 18, 40, 28),
                20,
                Rgba::new(210, 60, 80, 137),
            ),
            (
                PixelRect::new(72, 50, 40, 35),
                12,
                Rgba::new(40, 160, 200, 200),
            ),
        ] {
            fast.fill_rounded_rect(rect, radius, color);
            let r = radius.min(rect.width / 2).min(rect.height / 2);
            let r_sq = u64::from(r) * u64::from(r);
            let x_end = rect.x.saturating_add(rect.width).min(slow.width());
            let y_end = rect.y.saturating_add(rect.height).min(slow.height());
            for y in rect.y..y_end {
                for x in rect.x..x_end {
                    let lx = x.saturating_sub(rect.x);
                    let ly = y.saturating_sub(rect.y);
                    let in_corner = |dx: u32, dy: u32| -> bool {
                        u64::from(dx) * u64::from(dx) + u64::from(dy) * u64::from(dy) <= r_sq
                    };
                    let inside = if lx < r && ly < r {
                        in_corner(r.saturating_sub(lx), r.saturating_sub(ly))
                    } else if lx >= rect.width.saturating_sub(r) && ly < r {
                        let dx = lx.saturating_sub(rect.width.saturating_sub(r).saturating_sub(1));
                        in_corner(dx, r.saturating_sub(ly))
                    } else if lx < r && ly >= rect.height.saturating_sub(r) {
                        let dy = ly.saturating_sub(rect.height.saturating_sub(r).saturating_sub(1));
                        in_corner(r.saturating_sub(lx), dy)
                    } else if lx >= rect.width.saturating_sub(r)
                        && ly >= rect.height.saturating_sub(r)
                    {
                        let dx = lx.saturating_sub(rect.width.saturating_sub(r).saturating_sub(1));
                        let dy = ly.saturating_sub(rect.height.saturating_sub(r).saturating_sub(1));
                        in_corner(dx, dy)
                    } else {
                        true
                    };
                    if inside {
                        slow.blend_pixel(x, y, color);
                    }
                }
            }
            assert_eq!(fast.as_bytes(), slow.as_bytes());
        }

        // Circle parity across clipped edges, out-of-bounds centers, opaque & alpha
        for (cx, cy, radius, color) in [
            (48_u32, 36_u32, 23_u32, Rgba::rgb(68, 178, 152)),
            (0, 0, 17, Rgba::new(232, 184, 72, 145)),
            (102, 36, 15, Rgba::new(82, 198, 224, 180)),
        ] {
            fast.fill_circle(cx, cy, radius, color);
            let r_sq = u64::from(radius) * u64::from(radius);
            let x0 = cx.saturating_sub(radius);
            let y0 = cy.saturating_sub(radius);
            let x1 = cx
                .saturating_add(radius)
                .min(slow.width().saturating_sub(1));
            let y1 = cy
                .saturating_add(radius)
                .min(slow.height().saturating_sub(1));
            for y in y0..=y1 {
                for x in x0..=x1 {
                    let dx = u64::from(x.abs_diff(cx));
                    let dy = u64::from(y.abs_diff(cy));
                    if dx * dx + dy * dy <= r_sq {
                        slow.blend_pixel(x, y, color);
                    }
                }
            }
            assert_eq!(fast.as_bytes(), slow.as_bytes());
        }

        // Hatched rect parity across all 8 phase alignments
        for phase in 0_u32..8_u32 {
            let rect = PixelRect::new(3 + phase, 5 + (phase * 5) % 8, 37, 29);
            let stripe = Rgba::new(82, 198, 224, 110);
            let border = Rgba::new(82, 198, 224, 220);
            fast.draw_hatched_rect(rect, stripe, border);
            let x_end = rect.x.saturating_add(rect.width).min(slow.width());
            let y_end = rect.y.saturating_add(rect.height).min(slow.height());
            for y in rect.y..y_end {
                for x in rect.x..x_end {
                    if (x.saturating_add(y)) % 8 < 2 {
                        slow.blend_pixel(x, y, stripe);
                    }
                }
            }
            slow.stroke_rect(rect, 1, border);
            assert_eq!(fast.as_bytes(), slow.as_bytes());
        }
    }

    fn reference_fill_rounded_rect(img: &mut RgbaImage, rect: PixelRect, radius: u32, color: Rgba) {
        let r = radius.min(rect.width / 2).min(rect.height / 2);
        let r_sq = u64::from(r) * u64::from(r);
        let x_end = rect.x.saturating_add(rect.width).min(img.width());
        let y_end = rect.y.saturating_add(rect.height).min(img.height());
        for y in rect.y..y_end {
            for x in rect.x..x_end {
                let lx = x.saturating_sub(rect.x);
                let ly = y.saturating_sub(rect.y);
                let in_corner = |dx: u32, dy: u32| -> bool {
                    u64::from(dx) * u64::from(dx) + u64::from(dy) * u64::from(dy) <= r_sq
                };
                let inside = if lx < r && ly < r {
                    in_corner(r.saturating_sub(lx), r.saturating_sub(ly))
                } else if lx >= rect.width.saturating_sub(r) && ly < r {
                    let dx = lx.saturating_sub(rect.width.saturating_sub(r).saturating_sub(1));
                    in_corner(dx, r.saturating_sub(ly))
                } else if lx < r && ly >= rect.height.saturating_sub(r) {
                    let dy = ly.saturating_sub(rect.height.saturating_sub(r).saturating_sub(1));
                    in_corner(r.saturating_sub(lx), dy)
                } else if lx >= rect.width.saturating_sub(r) && ly >= rect.height.saturating_sub(r)
                {
                    let dx = lx.saturating_sub(rect.width.saturating_sub(r).saturating_sub(1));
                    let dy = ly.saturating_sub(rect.height.saturating_sub(r).saturating_sub(1));
                    in_corner(dx, dy)
                } else {
                    true
                };
                if inside {
                    img.blend_pixel(x, y, color);
                }
            }
        }
    }

    fn reference_fill_circle(img: &mut RgbaImage, cx: u32, cy: u32, radius: u32, color: Rgba) {
        let r_sq = u128::from(radius) * u128::from(radius);
        let x0 = cx.saturating_sub(radius);
        let y0 = cy.saturating_sub(radius);
        let x1 = cx.saturating_add(radius).min(img.width().saturating_sub(1));
        let y1 = cy
            .saturating_add(radius)
            .min(img.height().saturating_sub(1));
        for y in y0..=y1 {
            for x in x0..=x1 {
                let dx = u128::from(x.abs_diff(cx));
                let dy = u128::from(y.abs_diff(cy));
                if dx * dx + dy * dy <= r_sq {
                    img.blend_pixel(x, y, color);
                }
            }
        }
    }

    #[test]
    fn span_rasterizers_handle_clipping_tiny_and_overflow_bounds_exactly() {
        // 1x1 canvas and non-opaque dst preserve exact pixel parity across all edge cases.
        for &(w, h) in &[(1_u32, 1_u32), (2, 2), (3, 3), (17, 13)] {
            let mut fast = RgbaImage::new_filled(w, h, Rgba::new(11, 22, 33, 123)).expect("alloc");
            let mut slow = fast.clone();

            let rrect_cases = [
                (PixelRect::new(0, 0, 0, 0), 0, Rgba::rgb(200, 10, 20)),
                (PixelRect::new(0, 0, 0, 5), 3, Rgba::rgb(200, 10, 20)),
                (PixelRect::new(0, 0, 5, 0), 3, Rgba::rgb(200, 10, 20)),
                (PixelRect::new(0, 0, 1, 1), 10, Rgba::new(90, 80, 70, 0)),
                (PixelRect::new(0, 0, 1, 1), 10, Rgba::new(90, 80, 70, 140)),
                (PixelRect::new(0, 0, 2, 2), 99, Rgba::rgb(12, 34, 56)),
                (PixelRect::new(1, 1, 3, 3), 99, Rgba::new(77, 88, 99, 180)),
                (PixelRect::new(1, 2, 4, 5), 50, Rgba::new(150, 20, 40, 111)),
                (PixelRect::new(2, 1, 5, 4), 50, Rgba::rgb(40, 150, 20)),
                (PixelRect::new(3, 2, 10, 11), 20, Rgba::new(10, 90, 210, 95)),
                (PixelRect::new(2, 3, 11, 10), 20, Rgba::rgb(210, 90, 10)),
                (
                    PixelRect::new(u32::MAX, u32::MAX, 10, 10),
                    4,
                    Rgba::rgb(255, 0, 0),
                ),
                (
                    PixelRect::new(2, 2, u32::MAX, 9),
                    4,
                    Rgba::new(33, 144, 222, 175),
                ),
                (
                    PixelRect::new(2, 2, 9, u32::MAX),
                    4,
                    Rgba::rgb(222, 144, 33),
                ),
                (
                    PixelRect::new(0, 0, u32::MAX, u32::MAX),
                    u32::MAX,
                    Rgba::rgb(120, 130, 140),
                ),
            ];
            for (rect, radius, color) in rrect_cases {
                fast.fill_rounded_rect(rect, radius, color);
                reference_fill_rounded_rect(&mut slow, rect, radius, color);
                assert_eq!(
                    fast.as_bytes(),
                    slow.as_bytes(),
                    "rrect mismatch on {w}x{h} rect={rect:?} radius={radius} color={color:?}"
                );
            }

            let circle_cases = [
                (0_u32, 0_u32, 0_u32, Rgba::new(10, 20, 30, 0)),
                (0, 0, 0, Rgba::new(10, 20, 30, 128)),
                (0, 0, 1, Rgba::rgb(200, 100, 50)),
                (0, 0, u32::MAX, Rgba::new(50, 100, 200, 90)),
                (w, h, 0, Rgba::rgb(255, 255, 0)),
                (
                    w.saturating_add(5),
                    h.saturating_add(5),
                    2,
                    Rgba::rgb(255, 0, 255),
                ),
                (
                    w.saturating_add(3),
                    h.saturating_add(2),
                    10,
                    Rgba::new(12, 200, 150, 200),
                ),
                (u32::MAX, u32::MAX, 100, Rgba::rgb(9, 8, 7)),
                (u32::MAX, u32::MAX, u32::MAX, Rgba::new(180, 90, 45, 160)),
            ];
            for (cx, cy, radius, color) in circle_cases {
                fast.fill_circle(cx, cy, radius, color);
                reference_fill_circle(&mut slow, cx, cy, radius, color);
                assert_eq!(
                    fast.as_bytes(),
                    slow.as_bytes(),
                    "circle mismatch on {w}x{h} center=({cx},{cy}) radius={radius} color={color:?}"
                );
            }

            // Hatched rect with zero-alpha stripe, zero-sized rect, and clipped overflow rect.
            for (rect, stripe, border) in [
                (
                    PixelRect::new(0, 0, 0, 0),
                    Rgba::rgb(10, 20, 30),
                    Rgba::rgb(40, 50, 60),
                ),
                (
                    PixelRect::new(0, 0, w, h),
                    Rgba::new(10, 20, 30, 0),
                    Rgba::new(40, 50, 60, 0),
                ),
                (
                    PixelRect::new(u32::MAX, 0, 10, 10),
                    Rgba::rgb(10, 20, 30),
                    Rgba::rgb(40, 50, 60),
                ),
                (
                    PixelRect::new(0, 0, u32::MAX, u32::MAX),
                    Rgba::new(82, 198, 224, 110),
                    Rgba::rgb(82, 198, 224),
                ),
            ] {
                fast.draw_hatched_rect(rect, stripe, border);
                let x_end = rect.x.saturating_add(rect.width).min(slow.width());
                let y_end = rect.y.saturating_add(rect.height).min(slow.height());
                for y in rect.y..y_end {
                    for x in rect.x..x_end {
                        if (x.saturating_add(y)) % 8 < 2 {
                            slow.blend_pixel(x, y, stripe);
                        }
                    }
                }
                slow.stroke_rect(rect, 1, border);
                assert_eq!(
                    fast.as_bytes(),
                    slow.as_bytes(),
                    "hatched mismatch on {w}x{h} rect={rect:?}"
                );
            }
        }
    }
}
