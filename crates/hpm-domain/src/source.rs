//! UTF-8 safe source files, byte spans, and line/column resolution.
//!
//! Permanently fixes the legacy `.reference/hcl-parser-inline/crates/domain/src/evidence.rs:344`
//! panic when `offset` lands inside a multibyte UTF-8 character or past end-of-file.

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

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

/// Immutable UTF-8 source buffer with precomputed line-start table and zero-panic indexing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFile {
    id: FileId,
    path: String,
    text: String,
    line_starts: Vec<u32>,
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
        let text = text.into();
        let _len = u32::try_from(text.len()).map_err(|_| DomainError::CapacityExceeded)?;
        let mut line_starts = Vec::new();
        line_starts.push(0);
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                let next = idx.checked_add(1).ok_or(DomainError::CapacityExceeded)?;
                let next_u32 = u32::try_from(next).map_err(|_| DomainError::CapacityExceeded)?;
                line_starts.push(next_u32);
            }
        }
        Ok(Self {
            id,
            path: path.into(),
            text,
            line_starts,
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
        let safe_offset = self.text.floor_char_boundary(clamped);
        let safe_u32 = u32::try_from(safe_offset).unwrap_or(u32::MAX);

        let line_idx = match self.line_starts.binary_search(&safe_u32) {
            Ok(i) => i,
            Err(insert_pos) => insert_pos.saturating_sub(1),
        };
        let line_start = self
            .line_starts
            .get(line_idx)
            .copied()
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);

        let prefix = self.text.get(line_start..safe_offset).unwrap_or("");
        let col_zero = u32::try_from(prefix.chars().count()).unwrap_or(u32::MAX);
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
