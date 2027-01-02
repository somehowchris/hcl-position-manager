//! RGBA image buffer, PNG I/O (`png` crate), cryptographic hashing, and pure-Rust 2D drawing primitives.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Cursor, Seek};
use std::path::Path;
use std::sync::OnceLock;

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
        match trimmed.as_bytes() {
            [r0, r1, g0, g1, b0, b1] => Some(Self::rgb(
                decode_hex_pair(*r0, *r1)?,
                decode_hex_pair(*g0, *g1)?,
                decode_hex_pair(*b0, *b1)?,
            )),
            [r0, r1, g0, g1, b0, b1, a0, a1] => Some(Self::new(
                decode_hex_pair(*r0, *r1)?,
                decode_hex_pair(*g0, *g1)?,
                decode_hex_pair(*b0, *b1)?,
                decode_hex_pair(*a0, *a1)?,
            )),
            _ => None,
        }
    }

    /// Format as `#RRGGBB` uppercase hex string.
    #[must_use]
    pub fn to_hex(self) -> String {
        let bytes = [
            b'#',
            hex_upper_digit(self.r >> 4),
            hex_upper_digit(self.r),
            hex_upper_digit(self.g >> 4),
            hex_upper_digit(self.g),
            hex_upper_digit(self.b >> 4),
            hex_upper_digit(self.b),
        ];
        String::from_utf8(bytes.to_vec()).unwrap_or_default()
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
        let lut = srgb_linear_lut();
        let lin = |c: u8| -> f64 { lut.get(usize::from(c)).copied().unwrap_or(0.0) };
        0.2126 * lin(self.r) + 0.7152 * lin(self.g) + 0.0722 * lin(self.b)
    }

    /// Compute WCAG 2.2 contrast ratio (`[1.0, 21.0]`) between two opaque colors.
    #[must_use]
    pub fn contrast_ratio(self, other: Self) -> f64 {
        let lut = srgb_linear_lut();
        let lum = |c: Self| -> f64 {
            let lin = |v: u8| -> f64 { lut.get(usize::from(v)).copied().unwrap_or(0.0) };
            0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b)
        };
        let l1 = lum(self);
        let l2 = lum(other);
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
        let mut parts = raw.split(',');
        let (Some(sx), Some(sy), Some(sw), Some(sh), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(HarnessError::InvalidInput(format!(
                "expected ignore rectangle 'X,Y,W,H', got '{raw}'"
            )));
        };
        let parse_u32 = |part: &str, label: &str| -> HarnessResult<u32> {
            part.trim().parse::<u32>().map_err(|err| {
                HarnessError::InvalidInput(format!(
                    "invalid {label} in ignore rectangle '{raw}': {err}"
                ))
            })
        };
        Ok(Self {
            x: parse_u32(sx, "x")?,
            y: parse_u32(sy, "y")?,
            width: parse_u32(sw, "width")?,
            height: parse_u32(sh, "height")?,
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
                paint_row_span(row, span_x0, span_x1, color.a == 255, opaque_rgba, &blender);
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
                paint_row_span(row, span_x0, span_x1, color.a == 255, opaque_rgba, &blender);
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
                let phase = rect.x.saturating_add(y) % 8;
                let start_px = if phase == 0 {
                    0
                } else if phase == 1 {
                    if let Some(first) = span.as_chunks_mut::<4>().0.first_mut() {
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
                let Some(tail) = span.get_mut(start_px.saturating_mul(4)..) else {
                    continue;
                };
                let (chunks, rem) = tail.as_chunks_mut::<32>();
                if opaque {
                    for chunk in chunks {
                        if let Some([p0, p1]) = chunk.as_chunks_mut::<4>().0.get_mut(..2) {
                            *p0 = opaque_rgba;
                            *p1 = opaque_rgba;
                        }
                    }
                    for px in rem.as_chunks_mut::<4>().0.iter_mut().take(2) {
                        *px = opaque_rgba;
                    }
                } else {
                    for chunk in chunks {
                        if let Some(pair) = chunk.as_chunks_mut::<8>().0.first_mut() {
                            blender.blend_pair(pair);
                        }
                    }
                    for px in rem.as_chunks_mut::<4>().0.iter_mut().take(2) {
                        blender.blend_one(px);
                    }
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
                &blender,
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
        if color.a == 0 || x >= self.width || y >= self.height || text.is_empty() {
            return;
        }
        let s = scale.max(1);
        let (Some(char_step), Some(glyph_h), Some(row_stride), Ok(width_us), Ok(s_us)) = (
            6_u32.checked_mul(s),
            7_u32.checked_mul(s),
            usize::try_from(self.width)
                .ok()
                .and_then(|w| w.checked_mul(4)),
            usize::try_from(self.width),
            usize::try_from(s),
        ) else {
            self.draw_text_saturating_fallback(x, y, text, s, color);
            return;
        };
        let (Some(y_limit), true, Ok(char_step_us), Ok(cursor_x_us)) = (
            y.checked_add(glyph_h),
            self.width.checked_add(char_step).is_some(),
            usize::try_from(char_step),
            usize::try_from(x),
        ) else {
            self.draw_text_saturating_fallback(x, y, text, s, color);
            return;
        };

        let y_end = y_limit.min(self.height);
        let (Ok(y0_us), Ok(y1_us)) = (usize::try_from(y), usize::try_from(y_end)) else {
            return;
        };
        let (Some(band_start), Some(band_end)) =
            (y0_us.checked_mul(row_stride), y1_us.checked_mul(row_stride))
        else {
            return;
        };
        let Some(band) = self.pixels.get_mut(band_start..band_end) else {
            return;
        };
        let layout = BandLayout {
            row_stride,
            width: width_us,
            visible_rows: y1_us.saturating_sub(y0_us),
        };
        let opaque_rgba = [color.r, color.g, color.b, 255];

        if color.a == 255 {
            if s_us == 1 {
                draw_text_opaque_scale1(band, layout, cursor_x_us, text, opaque_rgba);
            } else {
                draw_text_opaque_scaled(
                    band,
                    layout,
                    cursor_x_us,
                    s_us,
                    char_step_us,
                    text,
                    opaque_rgba,
                );
            }
        } else {
            let blender = AlphaBlender::new(color);
            if s_us == 1 {
                draw_text_alpha_scale1(band, layout, cursor_x_us, text, &blender);
            } else {
                draw_text_alpha_scaled(
                    band,
                    layout,
                    cursor_x_us,
                    s_us,
                    char_step_us,
                    text,
                    &blender,
                );
            }
        }
    }

    fn draw_text_saturating_fallback(
        &mut self,
        x: u32,
        y: u32,
        text: &str,
        scale: u32,
        color: Rgba,
    ) {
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
                                cursor_x.saturating_add(col.saturating_mul(scale)),
                                y.saturating_add(ry.saturating_mul(scale)),
                                scale,
                                scale,
                            ),
                            color,
                        );
                    }
                }
            }
            cursor_x = cursor_x.saturating_add(6_u32.saturating_mul(scale));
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
        let frame_len = info.buffer_size();
        if frame_len > buf.len() {
            return Err(HarnessError::PngDecode {
                path: path.to_path_buf(),
                message: "truncated PNG frame buffer".to_owned(),
            });
        }

        let pixels = match info.color_type {
            ColorType::Rgba => {
                buf.truncate(frame_len);
                buf
            }
            ColorType::Rgb => {
                let frame_bytes = buf.get(..frame_len).unwrap_or(&[]);
                let chunks = frame_bytes.as_chunks::<3>().0;
                let mut out = vec![0_u8; chunks.len().saturating_mul(4)];
                for (dst, &[r, g, b]) in out.as_chunks_mut::<4>().0.iter_mut().zip(chunks) {
                    *dst = [r, g, b, 255];
                }
                out
            }
            ColorType::GrayscaleAlpha => {
                let frame_bytes = buf.get(..frame_len).unwrap_or(&[]);
                let chunks = frame_bytes.as_chunks::<2>().0;
                let mut out = vec![0_u8; chunks.len().saturating_mul(4)];
                for (dst, &[l, a]) in out.as_chunks_mut::<4>().0.iter_mut().zip(chunks) {
                    *dst = [l, l, l, a];
                }
                out
            }
            ColorType::Grayscale => {
                let frame_bytes = buf.get(..frame_len).unwrap_or(&[]);
                let mut out = vec![0_u8; frame_bytes.len().saturating_mul(4)];
                for (dst, &l) in out.as_chunks_mut::<4>().0.iter_mut().zip(frame_bytes) {
                    *dst = [l, l, l, 255];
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

static SRGB_LINEAR_LUT: OnceLock<[f64; 256]> = OnceLock::new();

#[inline]
fn srgb_linear_lut() -> &'static [f64; 256] {
    SRGB_LINEAR_LUT.get_or_init(|| {
        std::array::from_fn(|i| {
            let c = u8::try_from(i).unwrap_or(255);
            let s = f64::from(c) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        })
    })
}

#[inline]
const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0xFF,
    }
}

#[inline]
const fn decode_hex_pair(hi: u8, lo: u8) -> Option<u8> {
    let h = hex_nibble(hi);
    let l = hex_nibble(lo);
    if ((h | l) & 0xF0) != 0 {
        None
    } else {
        Some((h << 4) | l)
    }
}

#[inline]
const fn hex_upper_digit(nibble: u8) -> u8 {
    let d = nibble & 0x0F;
    if d < 10 { b'0' + d } else { b'A' + (d - 10) }
}

#[derive(Clone, Copy)]
struct BandLayout {
    row_stride: usize,
    width: usize,
    visible_rows: usize,
}

#[derive(Clone, Copy)]
struct RowRuns {
    count: u8,
    runs: [(u8, u8); 3],
}

const fn slice_set<T: Copy>(slice: &mut [T], idx: usize, val: T) {
    if idx < slice.len() {
        let (_, tail) = slice.split_at_mut(idx);
        if let Some(slot) = tail.first_mut() {
            *slot = val;
        }
    }
}

const fn compute_row_runs(mask: u8) -> RowRuns {
    let mut runs = [(0_u8, 0_u8); 3];
    let mut count = 0_usize;
    let mut col = 0_u8;
    while col < 5 {
        let bit = 1_u8 << (4 - col);
        if (mask & bit) != 0 {
            let start = col;
            while col < 5 && (mask & (1_u8 << (4 - col))) != 0 {
                col += 1;
            }
            slice_set(&mut runs, count, (start, col));
            count += 1;
        } else {
            col += 1;
        }
    }
    let [count_u8, ..] = count.to_le_bytes();
    RowRuns {
        count: count_u8,
        runs,
    }
}

const fn build_glyph_row_runs() -> [RowRuns; 32] {
    let mut table = [RowRuns {
        count: 0,
        runs: [(0, 0); 3],
    }; 32];
    let mut idx = 0_usize;
    while idx < 32 {
        let [mask, ..] = idx.to_le_bytes();
        slice_set(&mut table, idx, compute_row_runs(mask));
        idx += 1;
    }
    table
}

static GLYPH_ROW_RUNS: [RowRuns; 32] = build_glyph_row_runs();

fn draw_text_opaque_scale1(
    band: &mut [u8],
    layout: BandLayout,
    start_x: usize,
    text: &str,
    rgba: [u8; 4],
) {
    let rows_to_draw = layout.visible_rows.min(7);
    let mut gx = start_x;
    for ch in text.chars() {
        if gx >= layout.width {
            break;
        }
        let glyph = glyph_5x7(ch);
        let gx_end = gx.saturating_add(5);
        for (glyph_row, row_bytes) in band
            .chunks_exact_mut(layout.row_stride)
            .take(rows_to_draw)
            .enumerate()
        {
            let bits = glyph.get(glyph_row).copied().unwrap_or(0) & 0x1F;
            if bits == 0 {
                continue;
            }
            let row_px = row_bytes.as_chunks_mut::<4>().0;
            if let Some([p0, p1, p2, p3, p4]) = row_px.get_mut(gx..gx_end) {
                if (bits & 0x10) != 0 {
                    *p0 = rgba;
                }
                if (bits & 0x08) != 0 {
                    *p1 = rgba;
                }
                if (bits & 0x04) != 0 {
                    *p2 = rgba;
                }
                if (bits & 0x02) != 0 {
                    *p3 = rgba;
                }
                if (bits & 0x01) != 0 {
                    *p4 = rgba;
                }
            } else if let Some(dst) = row_px.get_mut(gx..) {
                for (col, px) in dst.iter_mut().take(5).enumerate() {
                    if (bits & (0x10_u8 >> col)) != 0 {
                        *px = rgba;
                    }
                }
            }
        }
        gx = gx.saturating_add(6);
    }
}

fn draw_text_alpha_scale1(
    band: &mut [u8],
    layout: BandLayout,
    start_x: usize,
    text: &str,
    blender: &AlphaBlender,
) {
    let rows_to_draw = layout.visible_rows.min(7);
    let mut gx = start_x;
    for ch in text.chars() {
        if gx >= layout.width {
            break;
        }
        let glyph = glyph_5x7(ch);
        let gx_end = gx.saturating_add(5);
        for (glyph_row, row_bytes) in band
            .chunks_exact_mut(layout.row_stride)
            .take(rows_to_draw)
            .enumerate()
        {
            let bits = glyph.get(glyph_row).copied().unwrap_or(0) & 0x1F;
            if bits == 0 {
                continue;
            }
            let row_px = row_bytes.as_chunks_mut::<4>().0;
            if let Some([p0, p1, p2, p3, p4]) = row_px.get_mut(gx..gx_end) {
                if (bits & 0x10) != 0 {
                    blender.blend_one(p0);
                }
                if (bits & 0x08) != 0 {
                    blender.blend_one(p1);
                }
                if (bits & 0x04) != 0 {
                    blender.blend_one(p2);
                }
                if (bits & 0x02) != 0 {
                    blender.blend_one(p3);
                }
                if (bits & 0x01) != 0 {
                    blender.blend_one(p4);
                }
            } else if let Some(dst) = row_px.get_mut(gx..) {
                for (col, px) in dst.iter_mut().take(5).enumerate() {
                    if (bits & (0x10_u8 >> col)) != 0 {
                        blender.blend_one(px);
                    }
                }
            }
        }
        gx = gx.saturating_add(6);
    }
}

fn draw_text_opaque_scaled(
    band: &mut [u8],
    layout: BandLayout,
    start_x: usize,
    scale: usize,
    char_step: usize,
    text: &str,
    rgba: [u8; 4],
) {
    let mut gx = start_x;
    for ch in text.chars() {
        if gx >= layout.width {
            break;
        }
        let glyph = glyph_5x7(ch);
        for (glyph_row, &raw_bits) in glyph.iter().enumerate() {
            let bits = raw_bits & 0x1F;
            if bits == 0 {
                continue;
            }
            let rel_y0 = glyph_row.saturating_mul(scale);
            if rel_y0 >= layout.visible_rows {
                break;
            }
            let rel_y1 = rel_y0.saturating_add(scale).min(layout.visible_rows);
            let Some(sub_band) = band.get_mut(
                rel_y0.saturating_mul(layout.row_stride)..rel_y1.saturating_mul(layout.row_stride),
            ) else {
                break;
            };
            let Some(row_runs) = GLYPH_ROW_RUNS.get(usize::from(bits)) else {
                continue;
            };
            if let Some(runs) = row_runs.runs.get(..usize::from(row_runs.count)) {
                for row_bytes in sub_band.chunks_exact_mut(layout.row_stride) {
                    let row_px = row_bytes.as_chunks_mut::<4>().0;
                    for &(c0, c1) in runs {
                        let px0 = gx.saturating_add(usize::from(c0).saturating_mul(scale));
                        let px1 = gx
                            .saturating_add(usize::from(c1).saturating_mul(scale))
                            .min(layout.width);
                        if px0 < px1
                            && let Some(span) = row_px.get_mut(px0..px1)
                        {
                            span.fill(rgba);
                        }
                    }
                }
            }
        }
        gx = gx.saturating_add(char_step);
    }
}

fn draw_text_alpha_scaled(
    band: &mut [u8],
    layout: BandLayout,
    start_x: usize,
    scale: usize,
    char_step: usize,
    text: &str,
    blender: &AlphaBlender,
) {
    let mut gx = start_x;
    for ch in text.chars() {
        if gx >= layout.width {
            break;
        }
        let glyph = glyph_5x7(ch);
        for (glyph_row, &raw_bits) in glyph.iter().enumerate() {
            let bits = raw_bits & 0x1F;
            if bits == 0 {
                continue;
            }
            let rel_y0 = glyph_row.saturating_mul(scale);
            if rel_y0 >= layout.visible_rows {
                break;
            }
            let rel_y1 = rel_y0.saturating_add(scale).min(layout.visible_rows);
            let Some(sub_band) = band.get_mut(
                rel_y0.saturating_mul(layout.row_stride)..rel_y1.saturating_mul(layout.row_stride),
            ) else {
                break;
            };
            let Some(row_runs) = GLYPH_ROW_RUNS.get(usize::from(bits)) else {
                continue;
            };
            if let Some(runs) = row_runs.runs.get(..usize::from(row_runs.count)) {
                for row_bytes in sub_band.chunks_exact_mut(layout.row_stride) {
                    let row_px = row_bytes.as_chunks_mut::<4>().0;
                    for &(c0, c1) in runs {
                        let px0 = gx.saturating_add(usize::from(c0).saturating_mul(scale));
                        let px1 = gx
                            .saturating_add(usize::from(c1).saturating_mul(scale))
                            .min(layout.width);
                        if px0 < px1
                            && let Some(span) = row_px.get_mut(px0..px1)
                        {
                            blender.blend_span(span);
                        }
                    }
                }
            }
        }
        gx = gx.saturating_add(char_step);
    }
}

/// Precomputed constant-source alpha blender matching [`Rgba::blend_over`] bit-for-bit across
/// all `256^3` `(src, dst, alpha)` combinations.
///
/// For every `0 <= s, d, sa <= 255` with `inv = 255 - sa`, the blend numerator
/// `v = s * sa + d * inv + 127 <= 255 * 255 + 127 = 65_152`, and the exact reciprocal sum
/// `v + 1 + (v >> 8) <= 65_407 <= u16::MAX`, so all four RGBA channels run in uniform 16-bit
/// lanes (`pmullw` + `paddw` + `psrlw` + `packuswb`) with alpha forced to `255` via `(65_025, 0)`.
#[derive(Clone, Copy)]
struct AlphaBlender {
    sr_sa: u16,
    sg_sa: u16,
    sb_sa: u16,
    inv: u16,
    sr_rb_pair: u64,
    sg_pair: u64,
    inv_u64: u64,
    s_tile: [u16; 32],
    i_tile: [u16; 32],
}

impl AlphaBlender {
    #[inline]
    fn new(color: Rgba) -> Self {
        let sa = u16::from(color.a);
        let red_term = u16::from(color.r).wrapping_mul(sa).wrapping_add(127);
        let green_term = u16::from(color.g).wrapping_mul(sa).wrapping_add(127);
        let blue_term = u16::from(color.b).wrapping_mul(sa).wrapping_add(127);
        let inv = 255_u16.saturating_sub(sa);
        let sr_rb_pair = u64::from(red_term)
            | (u64::from(blue_term) << 16)
            | (u64::from(red_term) << 32)
            | (u64::from(blue_term) << 48);
        let sg_pair = u64::from(green_term) | (u64::from(green_term) << 32);
        let mut s_tile = [0_u16; 32];
        let mut i_tile = [0_u16; 32];
        s_tile
            .as_chunks_mut::<4>()
            .0
            .fill([red_term, green_term, blue_term, 65_025]);
        i_tile.as_chunks_mut::<4>().0.fill([inv, inv, inv, 0]);
        Self {
            sr_sa: red_term,
            sg_sa: green_term,
            sb_sa: blue_term,
            inv,
            sr_rb_pair,
            sg_pair,
            inv_u64: u64::from(inv),
            s_tile,
            i_tile,
        }
    }

    #[inline]
    const fn div255_exact(v: u16) -> u8 {
        // Exact for all `0 <= v <= 65_279` (`max v = 65_152`, `v + 1 + (v >> 8) <= 65_407`).
        let q = v.wrapping_add(1).wrapping_add(v >> 8) >> 8;
        let [lo, ..] = q.to_le_bytes();
        lo
    }

    #[inline]
    fn blend_one(&self, dst: &mut [u8; 4]) {
        dst[0] = Self::div255_exact(
            self.sr_sa
                .wrapping_add(u16::from(dst[0]).wrapping_mul(self.inv)),
        );
        dst[1] = Self::div255_exact(
            self.sg_sa
                .wrapping_add(u16::from(dst[1]).wrapping_mul(self.inv)),
        );
        dst[2] = Self::div255_exact(
            self.sb_sa
                .wrapping_add(u16::from(dst[2]).wrapping_mul(self.inv)),
        );
        dst[3] = 255;
    }

    /// Blends two adjacent RGBA pixels (`8` bytes) in parallel via carry-free 16-bit SWAR lanes.
    #[inline]
    const fn blend_pair(&self, pair: &mut [u8; 8]) {
        const MASK_RB: u64 = 0x00FF_00FF_00FF_00FF;
        const MASK_G: u64 = 0x0000_00FF_0000_00FF;
        const MASK_G_HI: u64 = 0x0000_FF00_0000_FF00;
        const ONE_RB: u64 = 0x0001_0001_0001_0001;
        const ONE_G: u64 = 0x0000_0001_0000_0001;
        const ALPHA_PAIR: u64 = 0xFF00_0000_FF00_0000;

        let p = u64::from_le_bytes(*pair);
        let v_rb = self
            .sr_rb_pair
            .wrapping_add((p & MASK_RB).wrapping_mul(self.inv_u64));
        let q_rb = v_rb
            .wrapping_add(ONE_RB)
            .wrapping_add((v_rb >> 8) & MASK_RB);
        let v_g = self
            .sg_pair
            .wrapping_add(((p >> 8) & MASK_G).wrapping_mul(self.inv_u64));
        let q_g = v_g.wrapping_add(ONE_G).wrapping_add(v_g >> 8);
        let out = ((q_rb >> 8) & MASK_RB) | (q_g & MASK_G_HI) | ALPHA_PAIR;
        *pair = out.to_le_bytes();
    }

    /// Blends a contiguous RGBA pixel span in auto-vectorized 8-pixel (`32`-byte) `u16` tiles.
    #[inline]
    fn blend_span(&self, pixels: &mut [[u8; 4]]) {
        let (chunks, rem) = pixels.as_flattened_mut().as_chunks_mut::<32>();
        for chunk in chunks {
            for ((b, &s), &ic) in chunk.iter_mut().zip(&self.s_tile).zip(&self.i_tile) {
                let v = s.wrapping_add(u16::from(*b).wrapping_mul(ic));
                *b = Self::div255_exact(v);
            }
        }
        for ((b, &s), &ic) in rem.iter_mut().zip(&self.s_tile).zip(&self.i_tile) {
            let v = s.wrapping_add(u16::from(*b).wrapping_mul(ic));
            *b = Self::div255_exact(v);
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
    blender: &AlphaBlender,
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

const GLYPH_MINUS: [u8; 7] = [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00];
const GLYPH_FALLBACK: [u8; 7] = [0x00, 0x0E, 0x0A, 0x0A, 0x0A, 0x0E, 0x00];

const fn glyph_5x7_ascii(byte: u8) -> [u8; 7] {
    match byte.to_ascii_uppercase() {
        b'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        b'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        b'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        b'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        b'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        b'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        b'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        b'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        b'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        b'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        b'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        b'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        b'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        b'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        b'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        b'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        b'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        b'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        b'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        b'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        b'0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        b'1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        b'3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        b'4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        b'5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        b'6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        b'7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        b'8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        b'9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        b',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        b':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        b'-' => GLYPH_MINUS,
        b'+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        b'/' => [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10],
        b'%' => [0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13],
        b'$' => [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
        b'(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        b')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        b'|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        b'!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        b'?' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04],
        b'&' => [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D],
        b'>' => [0x10, 0x08, 0x04, 0x02, 0x04, 0x08, 0x10],
        b'<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => GLYPH_FALLBACK,
    }
}

const fn build_ascii_glyphs() -> [[u8; 7]; 128] {
    let mut table = [GLYPH_FALLBACK; 128];
    let mut idx = 0_usize;
    while idx < 128 {
        let [byte, ..] = idx.to_le_bytes();
        slice_set(&mut table, idx, glyph_5x7_ascii(byte));
        idx += 1;
    }
    table
}

static ASCII_GLYPHS: [[u8; 7]; 128] = build_ascii_glyphs();

/// Minimal crisp 5x7 monochrome pixel font for uppercase/lowercase/digits/punctuation.
#[inline]
fn glyph_5x7(ch: char) -> [u8; 7] {
    let code = u32::from(ch);
    if let Ok(idx) = usize::try_from(code)
        && let Some(glyph) = ASCII_GLYPHS.get(idx)
    {
        *glyph
    } else if code == 0x2212 {
        GLYPH_MINUS
    } else {
        GLYPH_FALLBACK
    }
}

#[cfg(test)]
mod tests {
    use super::{AlphaBlender, PixelRect, Rgba, RgbaImage};

    #[test]
    fn div255_exact_matches_integer_division_across_full_blend_range() {
        // Covers every numerator with quotient <= 255 (`0..=255*255 + 254`), strictly
        // containing the maximum possible alpha-blend numerator `255 * 255 + 127 = 65_152`.
        for v in 0_u16..=65_279_u16 {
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

    #[test]
    fn srgb_luminance_lut_is_bit_exact_and_contrast_symmetric() {
        for c in 0_u8..=255_u8 {
            let s = f64::from(c) / 255.0;
            let expected_lin = if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            };
            let rgb = Rgba::rgb(c, c.wrapping_mul(3), c.wrapping_add(73));
            let s_g = f64::from(rgb.g) / 255.0;
            let lin_g = if s_g <= 0.04045 {
                s_g / 12.92
            } else {
                ((s_g + 0.055) / 1.055).powf(2.4)
            };
            let s_b = f64::from(rgb.b) / 255.0;
            let lin_b = if s_b <= 0.04045 {
                s_b / 12.92
            } else {
                ((s_b + 0.055) / 1.055).powf(2.4)
            };
            let expected = 0.2126 * expected_lin + 0.7152 * lin_g + 0.0722 * lin_b;
            assert_eq!(
                rgb.relative_luminance().to_bits(),
                expected.to_bits(),
                "bit mismatch at channel={c}"
            );
        }
        let a = Rgba::rgb(24, 32, 46);
        let b = Rgba::rgb(245, 240, 232);
        assert_eq!(
            a.contrast_ratio(b).to_bits(),
            b.contrast_ratio(a).to_bits(),
            "contrast ratio must be symmetric"
        );
    }

    #[test]
    fn hex_and_csv_parsers_match_reference_behavior() {
        assert_eq!(Rgba::from_hex("#1a2B3c"), Some(Rgba::rgb(0x1A, 0x2B, 0x3C)));
        assert_eq!(
            Rgba::from_hex("  #00ff7f80  "),
            Some(Rgba::new(0x00, 0xFF, 0x7F, 0x80))
        );
        assert_eq!(
            Rgba::from_hex("deadbeef"),
            Some(Rgba::new(0xDE, 0xAD, 0xBE, 0xEF))
        );
        assert_eq!(Rgba::from_hex("12345"), None);
        assert_eq!(Rgba::from_hex("#1234567890"), None);
        assert_eq!(Rgba::from_hex("#GGGGGG"), None);
        assert_eq!(Rgba::rgb(0x0A, 0xBC, 0x05).to_hex(), "#0ABC05");

        let rect = PixelRect::parse_csv(" 12 , 34 , 56 , 78 ").expect("valid csv");
        assert_eq!(rect, PixelRect::new(12, 34, 56, 78));
        assert!(PixelRect::parse_csv("1,2,3").is_err());
        assert!(PixelRect::parse_csv("1,2,3,4,5").is_err());
        assert!(PixelRect::parse_csv("1,bad,3,4").is_err());
    }

    #[test]
    fn draw_text_matches_fill_rect_reference_across_scales_alpha_and_clipping() {
        let mut fast = RgbaImage::new_filled(97, 61, Rgba::new(240, 236, 228, 190)).expect("alloc");
        let mut slow = fast.clone();
        let minus = char::from_u32(0x2212).unwrap_or('-');
        let sample = format!("Abc 0123456789 {minus}+/%$()|=!?&><_@");
        let cases = [
            (2_u32, 3_u32, sample.as_str(), 0_u32, Rgba::rgb(24, 32, 46)),
            (4, 12, "Scale 1 Alpha", 1, Rgba::new(190, 48, 56, 155)),
            (5, 22, "Scale 2 Opaque", 2, Rgba::rgb(18, 92, 74)),
            (72, 24, "RIGHT CLIP!", 2, Rgba::new(32, 72, 140, 170)),
            (6, 52, "BOTTOM CLIP", 3, Rgba::rgb(90, 40, 120)),
            (0, 0, "ZERO ALPHA", 2, Rgba::new(255, 0, 0, 0)),
            (100, 10, "OFFSCREEN X", 2, Rgba::rgb(255, 0, 0)),
            (10, 61, "OFFSCREEN Y", 2, Rgba::rgb(255, 0, 0)),
            (2, 2, "O", u32::MAX, Rgba::new(50, 90, 130, 110)),
        ];
        for (x, y, text, scale, color) in cases {
            fast.draw_text(x, y, text, scale, color);
            slow.draw_text_saturating_fallback(x, y, text, scale.max(1), color);
            assert_eq!(
                fast.as_bytes(),
                slow.as_bytes(),
                "draw_text mismatch for ({x},{y}) scale={scale} color={color:?}"
            );
        }
    }

    #[test]
    fn png_decode_roundtrip_preserves_rgba_and_rgb_pixels() {
        use png::{BitDepth, ColorType, Encoder};

        let mut img = RgbaImage::new_filled(19, 13, Rgba::new(17, 42, 99, 200)).expect("alloc");
        img.draw_text(2, 2, "HI!", 1, Rgba::rgb(250, 240, 230));
        let encoded = img.encode_png_bytes().expect("encode rgba");
        let decoded = RgbaImage::decode_png_bytes(&encoded, std::path::Path::new("roundtrip.png"))
            .expect("decode rgba");
        assert_eq!(decoded, img);

        // Also exercise ColorType::Rgb expansion path.
        let mut rgb_png = Vec::new();
        {
            let mut enc = Encoder::new(&mut rgb_png, 2, 1);
            enc.set_color(ColorType::Rgb);
            enc.set_depth(BitDepth::Eight);
            let mut writer = enc.write_header().expect("header");
            writer
                .write_image_data(&[10, 20, 30, 40, 50, 60])
                .expect("data");
        }
        let dec_rgb = RgbaImage::decode_png_bytes(&rgb_png, std::path::Path::new("rgb.png"))
            .expect("decode rgb");
        assert_eq!(
            dec_rgb.as_bytes(),
            &[10, 20, 30, 255, 40, 50, 60, 255],
            "RGB PNG expansion must preserve channels and set alpha=255"
        );
    }

    #[test]
    fn u16_simd_and_swar_alpha_blender_matches_blend_over_bit_exact() {
        // Verify u16 exact division across every alpha/dst and key boundary/interior source values.
        for sa in 0_u8..=255_u8 {
            for s in [0_u8, 1, 63, 127, 128, 191, 254, 255] {
                let src = Rgba::new(s, 255 - s, s.wrapping_mul(3), sa);
                let blender = AlphaBlender::new(src);
                for d in 0_u8..=255_u8 {
                    let dst = Rgba::new(d, d.wrapping_add(73), 255 - d, d ^ 0x5A);
                    let expected = if sa == 0 {
                        Rgba::new(dst.r, dst.g, dst.b, 255)
                    } else {
                        src.blend_over(dst)
                    };
                    let mut one = [dst.r, dst.g, dst.b, dst.a];
                    blender.blend_one(&mut one);
                    assert_eq!(
                        one,
                        [expected.r, expected.g, expected.b, 255],
                        "blend_one mismatch sa={sa} s={s} d={d}"
                    );
                }
            }
        }

        // Verify blend_span and blend_pair across all span lengths 0..=35 (full tiles + every tail).
        let src = Rgba::new(82, 198, 224, 110);
        let blender = AlphaBlender::new(src);
        for len in 0_usize..=35_usize {
            let mut actual: Vec<[u8; 4]> = (0..len)
                .map(|i| {
                    let b = u8::try_from((i * 37) & 0xFF).unwrap_or(0);
                    [b, b.wrapping_add(51), b.wrapping_mul(7), b ^ 0xAA]
                })
                .collect();
            let expected: Vec<[u8; 4]> = actual
                .iter()
                .map(|&[r, g, b, a]| {
                    let o = src.blend_over(Rgba::new(r, g, b, a));
                    [o.r, o.g, o.b, o.a]
                })
                .collect();
            blender.blend_span(&mut actual);
            assert_eq!(actual, expected, "blend_span parity mismatch for len={len}");
        }

        // Verify draw_hatched_rect parity across all 8 starting phases and clipping widths.
        for phase_x in 0_u32..8_u32 {
            for w in [1_u32, 2, 7, 8, 9, 15, 16, 17, 25] {
                let mut fast =
                    RgbaImage::new_filled(40, 20, Rgba::new(41, 83, 129, 200)).expect("alloc");
                let mut ref_img = fast.clone();
                let rect = PixelRect::new(phase_x, 3, w, 11);
                let border = Rgba::new(82, 198, 224, 220);
                fast.draw_hatched_rect(rect, src, border);
                for py in rect.y..rect.y + rect.height {
                    for px in rect.x..rect.x + rect.width {
                        if (px + py) % 8 < 2 {
                            ref_img.blend_pixel(px, py, src);
                        }
                    }
                }
                ref_img.stroke_rect(rect, 1, border);
                assert_eq!(
                    fast.as_bytes(),
                    ref_img.as_bytes(),
                    "draw_hatched_rect mismatch at phase_x={phase_x} w={w}"
                );
            }
        }
    }
}
