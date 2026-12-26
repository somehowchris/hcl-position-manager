//! UTF-8 safe source files, byte spans, and line/column resolution.
//!
//! Guarantees panic-free line/column resolution even when a byte offset lands inside a multibyte
//! UTF-8 character or past end-of-file.

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

/// Broadcast `0x7F` mask for cross-lane-borrow-free SWAR zero-byte detection.
const REPEAT_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;
/// Broadcast `0x80` high-bit mask for zero-extra-load ASCII detection.
const REPEAT_HI: u64 = 0x8080_8080_8080_8080;
/// Broadcast `b'\n'` (`0x0A`) mask for 8-byte SWAR newline detection.
const REPEAT_NL: u64 = 0x0A0A_0A0A_0A0A_0A0A;

/// Compact 4-byte source file handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FileId(pub u32);

/// Half-open UTF-8 byte range `[start, end)` inside a [`SourceFile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
    /// Owning source file ID.
    pub file_id: FileId,
    /// Inclusive starting byte offset.
    pub start: u32,
    /// Exclusive ending byte offset.
    pub end: u32,
}

impl SourceSpan {
    /// Creates a normalized span ensuring `start <= end`.
    #[must_use]
    pub const fn new(file_id: FileId, start: u32, end: u32) -> Self {
        if start <= end {
            Self {
                file_id,
                start,
                end,
            }
        } else {
            Self {
                file_id,
                start: end,
                end: start,
            }
        }
    }

    /// Byte length of the span.
    #[must_use]
    pub const fn len(self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` iff `start == end`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }
}

/// 1-based human-readable line and UTF-8 scalar column coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LineCol {
    /// 1-based line number.
    pub line: u32,
    /// 1-based UTF-8 character column number.
    pub col: u32,
}

/// Exact per-lane SWAR mask setting bit 7 (`0x80`) in every byte lane equal to `b'\n'`.
///
/// Because `(y & 0x7F) + 0x7F <= 0xFE < 0x100`, no carry can cross from one byte lane to the
/// next, avoiding the classic Mycroft borrow false-positive on adjacent `0x0A 0x0B` bytes.
#[inline]
const fn swar_newline_mask(word: u64) -> u64 {
    let x = word ^ REPEAT_NL;
    !(((x & REPEAT_7F).wrapping_add(REPEAT_7F)) | x | REPEAT_7F)
}

#[inline]
fn push_word_newlines(line_starts: &mut Vec<u32>, mut mask: u64, base: u32) {
    while mask != 0 {
        let byte_off = mask.trailing_zeros() >> 3;
        line_starts.push(base.wrapping_add(byte_off).wrapping_add(1));
        mask &= mask.wrapping_sub(1);
    }
}

#[inline(never)]
fn push_quad_newlines(line_starts: &mut Vec<u32>, m0: u64, m1: u64, m2: u64, m3: u64, base: u32) {
    if m0 != 0 {
        push_word_newlines(line_starts, m0, base);
    }
    if m1 != 0 {
        push_word_newlines(line_starts, m1, base.wrapping_add(8));
    }
    if m2 != 0 {
        push_word_newlines(line_starts, m2, base.wrapping_add(16));
    }
    if m3 != 0 {
        push_word_newlines(line_starts, m3, base.wrapping_add(24));
    }
}

/// Immutable UTF-8 source buffer with precomputed line-start table and zero-panic indexing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFile {
    id: FileId,
    path: String,
    text: String,
    line_starts: Vec<u32>,
    is_ascii: bool,
}

impl SourceFile {
    /// Builds a [`SourceFile`] and indexes newline boundaries.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if `text.len()` exceeds `u32::MAX`.
    pub fn new(
        id: FileId,
        path: impl Into<String>,
        text: impl Into<String>,
    ) -> Result<Self, DomainError> {
        Self::from_owned(id, path.into(), text.into())
    }

    fn from_owned(id: FileId, path: String, text: String) -> Result<Self, DomainError> {
        let bytes = text.as_bytes();
        // Every newline at `idx < bytes.len()` produces `next = idx + 1 <= bytes.len()`.
        // Validating `bytes.len() <= u32::MAX` up-front guarantees every line start fits in `u32`.
        let _len_u32 = u32::try_from(bytes.len()).map_err(|_| DomainError::CapacityExceeded)?;

        let estimated_lines = (bytes.len() / 28)
            .clamp(16, 65_536)
            .min(bytes.len().saturating_add(1));
        let mut line_starts = Vec::with_capacity(estimated_lines);
        line_starts.push(0);

        let mut ascii_or: u64 = 0;
        let mut base: u32 = 0;

        let (words, tail) = bytes.as_chunks::<8>();
        let (quad_words, rem_words) = words.as_chunks::<4>();

        for &[c0, c1, c2, c3] in quad_words {
            let w0 = u64::from_le_bytes(c0);
            let w1 = u64::from_le_bytes(c1);
            let w2 = u64::from_le_bytes(c2);
            let w3 = u64::from_le_bytes(c3);
            ascii_or |= w0 | w1 | w2 | w3;

            let m0 = swar_newline_mask(w0);
            let m1 = swar_newline_mask(w1);
            let m2 = swar_newline_mask(w2);
            let m3 = swar_newline_mask(w3);
            if (m0 | m1 | m2 | m3) != 0 {
                push_quad_newlines(&mut line_starts, m0, m1, m2, m3, base);
            }
            base = base.wrapping_add(32);
        }

        for &chunk in rem_words {
            let w = u64::from_le_bytes(chunk);
            ascii_or |= w;
            let m = swar_newline_mask(w);
            if m != 0 {
                push_word_newlines(&mut line_starts, m, base);
            }
            base = base.wrapping_add(8);
        }

        for &b in tail {
            ascii_or |= u64::from(b);
            if b == b'\n' {
                line_starts.push(base.wrapping_add(1));
            }
            base = base.wrapping_add(1);
        }

        let is_ascii = (ascii_or & REPEAT_HI) == 0;
        Ok(Self {
            id,
            path,
            text,
            line_starts,
            is_ascii,
        })
    }

    /// Returns the file handle.
    #[must_use]
    pub const fn id(&self) -> FileId {
        self.id
    }

    /// Borrows the display path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Borrows the full UTF-8 source text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Computes 1-based [`LineCol`] for any byte `offset` without EVER panicking.
    ///
    /// Clamps offsets past EOF to `self.text.len()`, snaps mid-multibyte offsets down via
    /// `str::floor_char_boundary`, and uses checked `.get(..)` slicing.
    #[must_use]
    pub fn line_col(&self, offset: u32) -> LineCol {
        let raw_usize = usize::try_from(offset).unwrap_or(self.text.len());
        let clamped = raw_usize.min(self.text.len());
        let safe_offset = if self.is_ascii {
            clamped
        } else {
            self.text.floor_char_boundary(clamped)
        };
        let safe_u32 = u32::try_from(safe_offset).unwrap_or(u32::MAX);

        let line_idx = self
            .line_starts
            .partition_point(|&start| start <= safe_u32)
            .saturating_sub(1);
        let line_start = self
            .line_starts
            .get(line_idx)
            .copied()
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);

        let col_usize = if self.is_ascii {
            safe_offset.saturating_sub(line_start)
        } else {
            let prefix = self.text.get(line_start..safe_offset).unwrap_or("");
            if prefix.is_ascii() {
                prefix.len()
            } else {
                prefix.chars().count()
            }
        };
        let col_zero = u32::try_from(col_usize).unwrap_or(u32::MAX);
        let line_zero = u32::try_from(line_idx).unwrap_or(u32::MAX);

        LineCol {
            line: line_zero.saturating_add(1),
            col: col_zero.saturating_add(1),
        }
    }

    /// Returns the borrowed source text covered by `span`, or `None` if `span` belongs to another
    /// file, lies out of bounds, or lands off a UTF-8 character boundary.
    #[must_use]
    pub fn slice(&self, span: SourceSpan) -> Option<&str> {
        if span.file_id != self.id {
            return None;
        }
        let start = usize::try_from(span.start).ok()?;
        let end = usize::try_from(span.end).ok()?;
        self.text.get(start..end)
    }
}

#[cfg(test)]
mod tests {
    use super::{FileId, LineCol, SourceFile, SourceSpan, swar_newline_mask};

    fn ensure_eq<T: PartialEq + core::fmt::Debug>(
        got: &T,
        want: &T,
        msg: &str,
    ) -> Result<(), String> {
        if got == want {
            Ok(())
        } else {
            Err(format!("{msg}: got {got:?}, want {want:?}"))
        }
    }

    macro_rules! check_cond {
        ($cond:expr, $msg:expr $(,)?) => {
            if !($cond) {
                return Err(($msg).to_owned());
            }
        };
    }

    fn naive_line_starts(text: &str) -> Result<Vec<u32>, String> {
        let mut out = vec![0u32];
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                let next = u32::try_from(idx.saturating_add(1)).map_err(|e| e.to_string())?;
                out.push(next);
            }
        }
        Ok(out)
    }

    fn naive_line_col(text: &str, line_starts: &[u32], offset: u32) -> LineCol {
        let clamped = usize::try_from(offset)
            .unwrap_or(text.len())
            .min(text.len());
        let safe = text.floor_char_boundary(clamped);
        let safe_u32 = u32::try_from(safe).unwrap_or(u32::MAX);
        let line_idx = match line_starts.binary_search(&safe_u32) {
            Ok(i) => i,
            Err(ins) => ins.saturating_sub(1),
        };
        let line_start = line_starts
            .get(line_idx)
            .copied()
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        let prefix = text.get(line_start..safe).unwrap_or("");
        let col = u32::try_from(prefix.chars().count())
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        let line = u32::try_from(line_idx)
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        LineCol { line, col }
    }

    fn verify_against_naive(text: &str) -> Result<(), String> {
        let sf = SourceFile::new(FileId(7), "diff.hcl", text).map_err(|e| e.to_string())?;
        let expected_starts = naive_line_starts(text)?;
        ensure_eq(&sf.line_starts, &expected_starts, "line_starts parity")?;
        ensure_eq(&sf.is_ascii, &text.is_ascii(), "is_ascii parity")?;

        let len_u32 = u32::try_from(text.len()).map_err(|e| e.to_string())?;
        for off in 0..=len_u32.saturating_add(4) {
            let got = sf.line_col(off);
            let want = naive_line_col(text, &expected_starts, off);
            ensure_eq(&got, &want, &format!("line_col parity at offset {off}"))?;
        }
        ensure_eq(
            &sf.line_col(u32::MAX),
            &naive_line_col(text, &expected_starts, u32::MAX),
            "line_col parity at u32::MAX",
        )?;
        Ok(())
    }

    #[test]
    fn swar_newline_mask_has_zero_cross_lane_borrow_on_adjacent_0x0b() -> Result<(), String> {
        // Test every lane pair (k, k+1) with b'\n' (0x0A) followed by 0x0B (vertical tab).
        for lane in 0..7usize {
            let mut bytes = [b'x'; 8];
            if let Some(slot) = bytes.get_mut(lane) {
                *slot = b'\n';
            }
            if let Some(slot) = bytes.get_mut(lane.saturating_add(1)) {
                *slot = 0x0B;
            }
            let mask = swar_newline_mask(u64::from_le_bytes(bytes));
            let expected = 0x80u64 << (lane.saturating_mul(8));
            ensure_eq(
                &mask,
                &expected,
                "swar_newline_mask must not bleed into 0x0B",
            )?;
        }
        // Verify full-file differential parity when 0x0A 0x0B crosses all chunk positions 0..=64.
        let mut buf = Vec::new();
        for pad in 0..=40usize {
            buf.clear();
            buf.resize(pad, b'a');
            buf.push(b'\n');
            buf.push(0x0B);
            buf.push(b'\n');
            buf.push(0x0B);
            buf.extend_from_slice(b"tail");
            let text = String::from_utf8(buf.clone()).map_err(|e| e.to_string())?;
            verify_against_naive(&text)?;
        }
        Ok(())
    }

    #[test]
    fn chunk_boundary_newlines_empty_crlf_trailing_and_consecutive() -> Result<(), String> {
        // Empty, single newline, consecutive newlines spanning > 32 bytes, CRLF, trailing newline.
        let cases = [
            String::new(),
            "\n".to_owned(),
            "\r\n".to_owned(),
            "\n".repeat(72),
            "abc\r\ndef\r\n".to_owned(),
            "no_newline_at_all_spanning_past_thirty_two_bytes_1234567890".to_owned(),
        ];
        for case in &cases {
            verify_against_naive(case)?;
        }

        // Exact chunk-boundary newline offsets: 0, 7, 8, 15, 16, 23, 24, 31, 32, 33, 63, 64, 65.
        for pos in [0usize, 7, 8, 15, 16, 23, 24, 31, 32, 33, 63, 64, 65] {
            let mut bytes = vec![b'x'; pos.saturating_add(16)];
            if let Some(slot) = bytes.get_mut(pos) {
                *slot = b'\n';
            }
            let text = String::from_utf8(bytes).map_err(|e| e.to_string())?;
            verify_against_naive(&text)?;

            // Trailing newline right at boundary position `pos`.
            let mut trailing = vec![b'y'; pos.saturating_add(1)];
            if let Some(slot) = trailing.get_mut(pos) {
                *slot = b'\n';
            }
            let trailing_text = String::from_utf8(trailing).map_err(|e| e.to_string())?;
            verify_against_naive(&trailing_text)?;
        }
        Ok(())
    }

    #[test]
    fn multibyte_utf8_across_chunk_boundaries_mid_char_and_mixed_lines() -> Result<(), String> {
        // Place 2-byte ('é'), 3-byte ('€'), and 4-byte ('🦀') sequences across 8/32/64 boundaries,
        // interleaved with pure-ASCII lines to exercise both ASCII and UTF-8 line_col paths.
        for pad in [5usize, 6, 7, 8, 29, 30, 31, 32, 61, 62, 63, 64] {
            let prefix = "a".repeat(pad);
            let text = format!(
                "{prefix}é€🦀\npure_ascii_line_longer_than_thirty_two_bytes_0123456789\n{prefix}🦀end\n"
            );
            verify_against_naive(&text)?;
        }

        // Mixed file with non-ASCII byte only in the tail (< 8 remaining bytes).
        let tail_utf8 = format!("{}é", "a".repeat(64));
        let sf = SourceFile::new(FileId(9), "tail.hcl", &tail_utf8).map_err(|e| e.to_string())?;
        check_cond!(!sf.is_ascii, "non-ASCII tail byte must clear is_ascii");
        verify_against_naive(&tail_utf8)?;
        Ok(())
    }

    #[test]
    fn partial_eq_slice_and_deterministic_differential_corpus() -> Result<(), String> {
        let a = SourceFile::new(FileId(1), "a.hcl", "line1\nline2\n").map_err(|e| e.to_string())?;
        let b = SourceFile::new(FileId(1), "a.hcl", "line1\nline2\n").map_err(|e| e.to_string())?;
        let c = SourceFile::new(FileId(2), "a.hcl", "line1\nline2\n").map_err(|e| e.to_string())?;
        ensure_eq(&a, &b, "identical SourceFiles must compare equal")?;
        check_cond!(a != c, "different FileId must not compare equal");
        ensure_eq(
            &a.slice(SourceSpan::new(FileId(1), 0, 5)),
            &Some("line1"),
            "valid span slice",
        )?;
        ensure_eq(
            &a.slice(SourceSpan::new(FileId(2), 0, 5)),
            &None,
            "mismatched file_id slice must return None",
        )?;

        // Deterministic PRNG differential fuzz over mixed ASCII/UTF-8 corpora.
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let palette = [
            "a", "z", " ", "\t", "\n", "\r\n", "é", "€", "🦀", "01234567",
        ];
        for case_idx in 0..40usize {
            let mut s = String::new();
            let tokens = 12usize.saturating_add(case_idx.saturating_mul(3));
            for _ in 0..tokens {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let pick = usize::try_from((seed >> 32) % 10).map_err(|e| e.to_string())?;
                if let Some(tok) = palette.get(pick) {
                    s.push_str(tok);
                }
            }
            verify_against_naive(&s)?;
        }

        // Verify single-allocation pre-sizing on a ~60 KB HCL buffer (zero Vec growth).
        let sample_line = "  amount = \"1000000000000000000\" # position leg\n";
        let hcl_60k = sample_line.repeat(1_280);
        let expected_cap = (hcl_60k.len() / 28)
            .clamp(16, 65_536)
            .min(hcl_60k.len().saturating_add(1));
        let sf = SourceFile::new(FileId(10), "60k.hcl", hcl_60k).map_err(|e| e.to_string())?;
        ensure_eq(
            &sf.line_starts.capacity(),
            &expected_cap,
            "60 KB HCL source must fit in the initial single allocation without Vec reallocation",
        )?;
        Ok(())
    }
}
