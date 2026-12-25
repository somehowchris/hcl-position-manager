//! Span-preserving `hcl-edit` CST parser with multi-block error recovery and raw numeric
//! lexeme preservation (`SPEC-01 §2.2`, `HCL-001`).

use hcl_edit::Span as HclSpan;
use hcl_edit::expr::{BinaryOperator, Expression, ObjectKey, TraversalOperator, UnaryOperator};
use hcl_edit::structure::{Attribute, Block, BlockLabel, Body, Structure};
use hcl_edit::template::Element as TemplateElement;
use hpm_domain::{
    DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel, FileId, FixApplicability,
    Remediation, SourceFile, SourceSpan, TextEdit,
};
use smallvec::SmallVec;

use crate::ast::{
    AstArena, AttrId, AttrNode, BinaryOpKind, BlockId, BlockKind, BlockNode, ExprId, ExprKind,
    ExprNode, LabelKind, LabelNode, ObjectEntry, ObjectKeyKind, TraversalOpKind, TraversalOpNode,
    UnaryOpKind,
};

/// Result of Pass 1 + Pass 2: a flat-arena AST plus any syntax/lexeme diagnostics accumulated
/// across all top-level blocks.
#[derive(Debug)]
pub struct ParseOutput {
    /// Arena-backed parsed AST for all successfully parsed blocks.
    pub arena: AstArena,
    /// Accumulated syntax (`E0001`) and oversized-literal (`E0102`) diagnostics.
    pub diagnostics: DiagnosticEnvelope,
}

/// Validates raw input bytes as UTF-8 and constructs a [`SourceFile`], emitting `E8003` on
/// invalid UTF-8 (`SPEC-01 §2`).
///
/// # Errors
///
/// Returns a structured [`Diagnostic`] (`E8003` or `E8001` on capacity overflow) when `bytes`
/// cannot be decoded as valid UTF-8.
pub fn source_file_from_bytes(
    file_id: FileId,
    path: impl Into<String>,
    bytes: &[u8],
) -> Result<SourceFile, Diagnostic> {
    let path_str = path.into();
    let text = core::str::from_utf8(bytes).map_err(|err| {
        Diagnostic::new(
            DiagCode::E8003,
            format!(
                "file `{path_str}` contains invalid UTF-8 starting at byte {}",
                err.valid_up_to()
            ),
        )
        .with_help("re-encode the HCL source file as valid UTF-8")
    })?;
    SourceFile::new(file_id, path_str, text).map_err(|err| {
        Diagnostic::new(
            DiagCode::E8003,
            format!("failed indexing source file: {err}"),
        )
    })
}

/// Parses an entire [`SourceFile`] using `hcl-edit` with top-level block error recovery.
///
/// A syntax error or oversized unquoted integer (`E0102`) inside one block NEVER aborts parsing
/// of sibling blocks: every top-level block is parsed independently, exact UTF-8-safe byte spans
/// are preserved relative to `source`, and all diagnostics are accumulated in canonical order.
#[must_use]
pub fn parse_source(source: &SourceFile) -> ParseOutput {
    let text = source.text();
    let mut arena = AstArena::with_source_len(text.len());
    let mut diagnostics = DiagnosticEnvelope::new();

    let (chunks, can_parse_chunked) = split_top_level_chunks_checked(text);
    if can_parse_chunked {
        for chunk in chunks {
            let Some(slice) = text.get(chunk.start..chunk.end) else {
                continue;
            };
            if slice.trim().is_empty() {
                continue;
            }
            parse_chunk_with_recovery(source, chunk, &mut arena, &mut diagnostics);
        }
        diagnostics.sort_canonical();
        return ParseOutput { arena, diagnostics };
    }

    match hcl_edit::parser::parse_body(text) {
        Ok(body) => {
            lower_top_body(source, &body, 0, &mut arena, &mut diagnostics);
        }
        Err(full_err) => {
            let full_err_offset = full_err.location().offset();
            let full_diag = make_syntax_error_diag(source, 0, &full_err);
            let mut full_err_covered = false;

            for chunk in chunks {
                let Some(slice) = text.get(chunk.start..chunk.end) else {
                    continue;
                };
                if slice.trim().is_empty() {
                    continue;
                }
                let before = diagnostics.diagnostics.len();
                parse_chunk_with_recovery(source, chunk, &mut arena, &mut diagnostics);
                let emitted = diagnostics.diagnostics.len() > before;
                if emitted && chunk.start <= full_err_offset && full_err_offset <= chunk.end {
                    full_err_covered = true;
                }
            }

            if !full_err_covered {
                diagnostics.push(full_diag);
            }
        }
    }

    diagnostics.sort_canonical();
    ParseOutput { arena, diagnostics }
}

/// Half-open byte range of a single top-level block or statement chunk inside the source buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Chunk {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) unclosed_brace: bool,
}

/// Splits `src` into top-level chunks for incremental error recovery.
pub(crate) fn split_top_level_chunks_for_recovery(src: &str) -> Vec<Chunk> {
    split_top_level_chunks_checked(src).0
}

/// Controls whether fragment recovery may split merged unclosed top-level blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecoverySplitMode {
    SingleChunk,
    SplitUnclosedTopBlocks,
}

/// Parses a single patched recovery fragment (falling back to `split_unclosed_top_blocks` when
/// `split_mode == RecoverySplitMode::SplitUnclosedTopBlocks`) and returns `(rel_offset, Body)`.
pub(crate) fn parse_recovery_fragment(
    fragment: &str,
    split_mode: RecoverySplitMode,
) -> Vec<(usize, Body)> {
    if let Ok(body) = hcl_edit::parser::parse_body(fragment) {
        return vec![(0, body)];
    }
    if split_mode != RecoverySplitMode::SplitUnclosedTopBlocks {
        return Vec::new();
    }
    let sub_splits = split_unclosed_top_blocks(fragment);
    if sub_splits.len() <= 1 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (rel_s, rel_e) in sub_splits {
        if let Some(sub) = fragment.get(rel_s..rel_e)
            && let Ok(body) = hcl_edit::parser::parse_body(sub)
        {
            out.push((rel_s, body));
        }
    }
    out
}

/// Counts top-level blocks across parsed recovery fragment bodies.
pub(crate) fn count_body_top_blocks(bodies: &[(usize, Body)]) -> usize {
    let mut total = 0usize;
    for (_, body) in bodies {
        for structure in body {
            if matches!(structure, Structure::Block(_)) {
                total = total.saturating_add(1);
            }
        }
    }
    total
}

/// Lowers parsed recovery fragment bodies into `arena` preserving exact `FileId` byte spans.
pub(crate) fn lower_recovery_fragments(
    file_id: FileId,
    bodies: &[(usize, Body)],
    chunk_start: usize,
    arena: &mut AstArena,
) {
    let Ok(dummy_sf) = SourceFile::new(file_id, "", "") else {
        return;
    };
    let mut ignored_diags = DiagnosticEnvelope::new();
    for (rel_off, body) in bodies {
        let base_offset = chunk_start.saturating_add(*rel_off);
        lower_top_body(&dummy_sf, body, base_offset, arena, &mut ignored_diags);
    }
}

#[derive(Default)]
struct DelimDepth {
    brace: u32,
    bracket: u32,
    paren: u32,
}

impl DelimDepth {
    const fn is_zero(&self) -> bool {
        self.brace == 0 && self.bracket == 0 && self.paren == 0
    }

    const fn step(&mut self, b: u8) -> (bool, bool) {
        match b {
            b'{' => self.brace = self.brace.saturating_add(1),
            b'}' => {
                if self.brace == 0 {
                    return (true, true);
                }
                self.brace = self.brace.saturating_sub(1);
                return (self.is_zero(), false);
            }
            b'[' => self.bracket = self.bracket.saturating_add(1),
            b']' => {
                if self.bracket == 0 {
                    return (false, true);
                }
                self.bracket = self.bracket.saturating_sub(1);
            }
            b'(' => self.paren = self.paren.saturating_add(1),
            b')' => {
                if self.paren == 0 {
                    return (false, true);
                }
                self.paren = self.paren.saturating_sub(1);
            }
            _ => {}
        }
        (false, false)
    }
}

/// Splits `src` into top-level block/statement chunks while accurately respecting comments,
/// quoted strings, `${...}` interpolations, heredocs, and nested braces/brackets/parens.
///
/// Also returns `can_parse_chunked`: `true` iff `src` is a clean multi-block sequence with no
/// top-level attributes, no unclosed block comments/heredocs, no unmatched closing delimiters,
/// and no same-line consecutive blocks (so chunked parsing is semantically identical to a
/// full-file `parse_body` while avoiding a wasted full-file parse on mid-typing syntax errors).
fn split_top_level_chunks_checked(src: &str) -> (Vec<Chunk>, bool) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut chunks = Vec::new();

    let mut pos = 0usize;
    let mut chunk_start: Option<usize> = None;
    let mut depth = DelimDepth::default();
    let mut saw_equals_at_zero = false;
    let mut can_parse_chunked = true;

    while pos < len {
        let Some(&b) = bytes.get(pos) else {
            break;
        };

        if b == b'#' || (b == b'/' && bytes.get(pos.saturating_add(1)) == Some(&b'/')) {
            pos = advance_to_newline(bytes, pos);
            continue;
        }
        if b == b'/' && bytes.get(pos.saturating_add(1)) == Some(&b'*') {
            if let Some(next) = advance_past_block_comment_checked(bytes, pos) {
                pos = next;
            } else {
                can_parse_chunked = false;
                pos = len;
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            if b == b'\n'
                && depth.is_zero()
                && saw_equals_at_zero
                && let Some(start) = chunk_start.take()
            {
                chunks.push(Chunk {
                    start,
                    end: pos,
                    unclosed_brace: false,
                });
                saw_equals_at_zero = false;
            }
            pos = pos.saturating_add(1);
            continue;
        }
        if chunk_start.is_none() {
            chunk_start = Some(pos);
        }
        if b == b'"' {
            let (next, closed) = advance_past_string_checked(bytes, pos);
            if !closed {
                can_parse_chunked = false;
            }
            pos = next;
            continue;
        }
        if b == b'<'
            && bytes.get(pos.saturating_add(1)) == Some(&b'<')
            && let Some((after_heredoc, closed)) = try_advance_heredoc_checked(bytes, pos)
        {
            if !closed {
                can_parse_chunked = false;
            }
            pos = after_heredoc;
            continue;
        }

        if b == b'=' && depth.is_zero() {
            saw_equals_at_zero = true;
            can_parse_chunked = false;
        }
        let (closed_block, unmatched) = depth.step(b);
        if unmatched {
            can_parse_chunked = false;
        }
        pos = pos.saturating_add(1);
        if closed_block
            && !saw_equals_at_zero
            && let Some(start) = chunk_start.take()
        {
            if has_same_line_trailing_token(bytes, pos) {
                can_parse_chunked = false;
            }
            chunks.push(Chunk {
                start,
                end: pos,
                unclosed_brace: false,
            });
        }
    }

    if let Some(start) = chunk_start {
        chunks.push(Chunk {
            start,
            end: len,
            unclosed_brace: depth.brace > 0,
        });
    }
    let chunked_ok = can_parse_chunked && chunks.len() > 1;
    (chunks, chunked_ok)
}

fn has_same_line_trailing_token(bytes: &[u8], mut pos: usize) -> bool {
    while let Some(&b) = bytes.get(pos) {
        if b == b'\n' {
            return false;
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            pos = pos.saturating_add(1);
            continue;
        }
        if b == b'#' || (b == b'/' && bytes.get(pos.saturating_add(1)) == Some(&b'/')) {
            return false;
        }
        if b == b'/' && bytes.get(pos.saturating_add(1)) == Some(&b'*') {
            let Some(after) = advance_past_block_comment_checked(bytes, pos) else {
                return true;
            };
            if bytes.get(pos..after).is_some_and(|s| s.contains(&b'\n')) {
                return false;
            }
            pos = after;
            continue;
        }
        return true;
    }
    false
}

fn advance_to_newline(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if b == b'\n' {
            break;
        }
        pos = pos.saturating_add(1);
    }
    pos
}

fn advance_past_block_comment(bytes: &[u8], start: usize) -> usize {
    advance_past_block_comment_checked(bytes, start).unwrap_or(bytes.len())
}

fn advance_past_block_comment_checked(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start.saturating_add(2);
    while let Some(&b) = bytes.get(pos) {
        if b == b'*' && bytes.get(pos.saturating_add(1)) == Some(&b'/') {
            return Some(pos.saturating_add(2));
        }
        pos = pos.saturating_add(1);
    }
    None
}

/// Maximum nested `"${...}"` string-template stack depth in the recovery scanner before failing
/// safely to EOF without stack recursion.
const MAX_STRING_RECOVERY_DEPTH: usize = 256;

fn advance_past_string(bytes: &[u8], start: usize) -> usize {
    advance_past_string_checked(bytes, start).0
}

fn advance_past_string_checked(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut pos = start.saturating_add(1);
    let mut depths: SmallVec<[u32; 8]> = SmallVec::new();
    depths.push(0);

    while let Some(&b) = bytes.get(pos) {
        let Some(depth) = depths.last_mut() else {
            return (pos, true);
        };
        if *depth == 0 {
            if b == b'\\' {
                pos = pos.saturating_add(2);
                continue;
            }
            if b == b'"' {
                depths.pop();
                pos = pos.saturating_add(1);
                if depths.is_empty() {
                    return (pos, true);
                }
                continue;
            }
            let next = bytes.get(pos.saturating_add(1)).copied();
            // Escaped template introducers `$$` and `%%` consume both characters as literals.
            if (b == b'$' && next == Some(b'$')) || (b == b'%' && next == Some(b'%')) {
                pos = pos.saturating_add(2);
                continue;
            }
            // Template interpolation `${...}` or directive `%{...}`.
            if (b == b'$' || b == b'%') && next == Some(b'{') {
                *depth = depth.saturating_add(1);
                pos = pos.saturating_add(2);
                continue;
            }
        } else if b == b'{' {
            *depth = depth.saturating_add(1);
        } else if b == b'}' {
            *depth = depth.saturating_sub(1);
        } else if b == b'"' {
            if depths.len() >= MAX_STRING_RECOVERY_DEPTH {
                return (bytes.len(), false);
            }
            depths.push(0);
        }
        pos = pos.saturating_add(1);
    }
    (bytes.len(), false)
}

fn try_advance_heredoc(bytes: &[u8], start: usize) -> Option<usize> {
    try_advance_heredoc_checked(bytes, start).map(|(next, _)| next)
}

fn try_advance_heredoc_checked(bytes: &[u8], start: usize) -> Option<(usize, bool)> {
    let mut pos = start.saturating_add(2);
    if bytes.get(pos) == Some(&b'-') {
        pos = pos.saturating_add(1);
    }
    let marker_start = pos;
    while let Some(&b) = bytes.get(pos) {
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
            pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    if pos == marker_start {
        return None;
    }
    let marker = bytes.get(marker_start..pos)?;
    // Must be followed by optional spaces/CR then newline.
    while let Some(&b) = bytes.get(pos) {
        if b == b' ' || b == b'\t' || b == b'\r' {
            pos = pos.saturating_add(1);
        } else if b == b'\n' {
            pos = pos.saturating_add(1);
            break;
        } else {
            return None;
        }
    }
    // Scan line-by-line until a line whose trimmed content equals `marker`.
    while pos < bytes.len() {
        let line_start = pos;
        let line_end = advance_to_newline(bytes, pos);
        let line = bytes.get(line_start..line_end)?;
        let trimmed = trim_ascii_bytes(line);
        let next = if line_end < bytes.len() {
            line_end.saturating_add(1)
        } else {
            line_end
        };
        if trimmed == marker {
            return Some((next, true));
        }
        pos = next;
    }
    Some((bytes.len(), false))
}

const fn trim_ascii_bytes(mut slice: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = slice.split_first() {
        if first.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = slice.split_last() {
        if last.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

fn parse_chunk_with_recovery(
    source: &SourceFile,
    chunk: Chunk,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) {
    let text = source.text();
    let Some(chunk_text) = text.get(chunk.start..chunk.end) else {
        return;
    };

    match hcl_edit::parser::parse_body(chunk_text) {
        Ok(body) => {
            lower_top_body(source, &body, chunk.start, arena, diagnostics);
        }
        Err(err) => {
            // If a missing closing brace caused two or more top-level blocks to merge into one
            // chunk, recover by splitting on column-0 top-level block keywords.
            if chunk.unclosed_brace {
                let sub_splits = split_unclosed_top_blocks(chunk_text);
                if sub_splits.len() > 1 {
                    for (rel_s, rel_e) in sub_splits {
                        let sub = Chunk {
                            start: chunk.start.saturating_add(rel_s),
                            end: chunk.start.saturating_add(rel_e),
                            unclosed_brace: false,
                        };
                        parse_chunk_with_recovery(source, sub, arena, diagnostics);
                    }
                    return;
                }
            }

            // First scan for oversized unquoted integers (> u64::MAX) which `hcl-edit` rejects at
            // parse time; report each with `E0102` + machine-applicable fix-it!
            let oversized = find_oversized_unquoted_integers(chunk_text);
            if !oversized.is_empty() {
                for (rel_s, rel_e) in oversized {
                    let abs_s = chunk.start.saturating_add(rel_s);
                    let abs_e = chunk.start.saturating_add(rel_e);
                    let span = make_span(source.id(), abs_s, abs_e);
                    let raw_digits = text.get(abs_s..abs_e).unwrap_or("");
                    let lc = source.line_col(span.start);
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E0102,
                            format!(
                                "unquoted integer literal `{raw_digits}` exceeds u64::MAX at {}:{}",
                                lc.line, lc.col
                            ),
                        )
                        .with_span(span)
                        .with_label(DiagnosticLabel {
                            span,
                            message: "exceeds u64::MAX (18446744073709551615)".to_owned(),
                            is_primary: true,
                        })
                        .with_help(
                            "quote large 256-bit amounts via `raw(\"<digits>\", asset.<name>)` or `units(\"<decimal>\", asset.<name>)`",
                        )
                        .with_remediation(Remediation {
                            message: "wrap oversized integer literal in `raw(...)`".to_owned(),
                            edits: vec![TextEdit {
                                span,
                                replacement: format!("raw(\"{raw_digits}\", asset.<asset_name>)"),
                            }],
                            applicability: FixApplicability::MaybeIncorrect,
                        }),
                    );
                }
                return;
            }

            // Otherwise emit exact E0001 syntax error span mapped into `SourceFile`.
            diagnostics.push(make_syntax_error_diag(source, chunk.start, &err));
        }
    }
}

fn make_syntax_error_diag(
    source: &SourceFile,
    base_offset: usize,
    err: &hcl_edit::parser::Error,
) -> Diagnostic {
    let text = source.text();
    let rel_offset = err.location().offset();
    let abs_start = base_offset.saturating_add(rel_offset).min(text.len());
    let safe_start = text.floor_char_boundary(abs_start);
    let safe_end = next_char_boundary(text, safe_start);
    let span = make_span(source.id(), safe_start, safe_end);
    let lc = source.line_col(span.start);
    Diagnostic::new(
        DiagCode::E0001,
        format!(
            "HCL syntax error at line {}, column {}: {}",
            lc.line,
            lc.col,
            err.message()
        ),
    )
    .with_span(span)
    .with_label(DiagnosticLabel {
        span,
        message: err.message().to_owned(),
        is_primary: true,
    })
    .with_help("check block braces, attribute `=` assignments, and expression syntax")
}

/// Splits a chunk that had an unclosed `{` along column-0 top-level block headers so subsequent
/// blocks still parse cleanly.
fn split_unclosed_top_blocks(chunk_text: &str) -> Vec<(usize, usize)> {
    const TOP_KEYWORDS: [&str; 33] = [
        "workspace ",
        "portfolio ",
        "module ",
        "input ",
        "var ",
        "locals ",
        "locals{",
        "asset ",
        "contract ",
        "protocol ",
        "risk_mandate ",
        "account ",
        "recipient ",
        "policy ",
        "interface ",
        "deployment ",
        "object ",
        "resource ",
        "venue ",
        "read ",
        "position ",
        "template ",
        "use ",
        "output ",
        "deposit ",
        "update ",
        "withdraw ",
        "swap ",
        "claim ",
        "borrow ",
        "repay ",
        "bridge ",
        "call ",
    ];

    let mut cut_points = vec![0usize];
    let bytes = chunk_text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'\n') {
            let line_start = i.saturating_add(1);
            if let Some(rest) = chunk_text.get(line_start..) {
                let starts_top = TOP_KEYWORDS.iter().any(|kw| rest.starts_with(kw));
                if starts_top {
                    cut_points.push(line_start);
                }
            }
        }
        i = i.saturating_add(1);
    }
    cut_points.push(chunk_text.len());

    let mut ranges = Vec::new();
    for pair in cut_points.windows(2) {
        if let [s, e] = *pair
            && s < e
        {
            ranges.push((s, e));
        }
    }
    ranges
}

/// Scans `chunk_text` outside comments and string literals for unquoted integer tokens exceeding
/// `u64::MAX`, returning their relative `(start, end)` byte ranges.
fn find_oversized_unquoted_integers(chunk_text: &str) -> Vec<(usize, usize)> {
    let bytes = chunk_text.as_bytes();
    let len = bytes.len();
    let mut found = Vec::new();
    let mut pos = 0usize;

    while pos < len {
        let Some(&b) = bytes.get(pos) else {
            break;
        };
        if b == b'#' || (b == b'/' && bytes.get(pos.saturating_add(1)) == Some(&b'/')) {
            pos = advance_to_newline(bytes, pos);
            continue;
        }
        if b == b'/' && bytes.get(pos.saturating_add(1)) == Some(&b'*') {
            pos = advance_past_block_comment(bytes, pos);
            continue;
        }
        if b == b'"' {
            pos = advance_past_string(bytes, pos);
            continue;
        }
        if b == b'<'
            && bytes.get(pos.saturating_add(1)) == Some(&b'<')
            && let Some(next) = try_advance_heredoc(bytes, pos)
        {
            pos = next;
            continue;
        }
        if b.is_ascii_digit() {
            // Ensure not immediately preceded by identifier char, hex `0x`, or decimal `.`.
            let prev = pos.checked_sub(1).and_then(|p| bytes.get(p).copied());
            let part_of_ident_or_float =
                prev.is_some_and(|p| p.is_ascii_alphanumeric() || p == b'_' || p == b'.');
            let start = pos;
            while let Some(&d) = bytes.get(pos) {
                if d.is_ascii_digit() {
                    pos = pos.saturating_add(1);
                } else {
                    break;
                }
            }
            let next = bytes.get(pos).copied();
            let is_float_or_hex =
                next.is_some_and(|n| n == b'.' || n == b'e' || n == b'E' || n == b'x' || n == b'X');
            if !part_of_ident_or_float
                && !is_float_or_hex
                && let Some(tok) = chunk_text.get(start..pos)
                && tok.parse::<u64>().is_err()
            {
                found.push((start, pos));
            }
            continue;
        }
        pos = pos.saturating_add(1);
    }

    found
}

/// Hard recursion limit for HCL AST lowering (prevents stack overflow on `wasm32`).
const MAX_AST_DEPTH: usize = 128;

fn lower_top_body(
    source: &SourceFile,
    body: &Body,
    base_offset: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) {
    for structure in body {
        match structure {
            Structure::Block(block) => {
                if let Some(block_id) =
                    lower_block(source, block, None, base_offset, 0, arena, diagnostics)
                {
                    arena.top_blocks.push(block_id);
                }
            }
            Structure::Attribute(attr) => {
                if let Some(attr_id) = lower_attr(source, attr, base_offset, 0, arena, diagnostics)
                {
                    arena.top_attrs.push(attr_id);
                }
            }
        }
    }
}

/// Lowers one block; its kind is resolved by its keyword and `parent` (`None` at the top level).
fn lower_block(
    source: &SourceFile,
    block: &Block,
    parent: Option<BlockKind>,
    base_offset: usize,
    depth: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<BlockId> {
    if depth >= MAX_AST_DEPTH {
        let block_span = translate_span(source.id(), block.span(), base_offset);
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E0001,
                "HCL block nesting exceeds maximum depth (128)",
            )
            .with_span(block_span),
        );
        return None;
    }
    let next_depth = depth.saturating_add(1);
    let ident_str = block.ident.as_str();
    let ident_sym = match arena.intern(ident_str) {
        Ok(s) => s,
        Err(err) => {
            diagnostics.push(Diagnostic::new(DiagCode::E0001, err.to_string()));
            return None;
        }
    };
    let kind = BlockKind::resolve(ident_str, ident_sym, parent);
    let block_span = translate_span(source.id(), block.span(), base_offset);
    let ident_span = translate_span(source.id(), block.ident.span(), base_offset);

    let mut label_buf: SmallVec<[LabelNode; 2]> = SmallVec::new();
    for label in &block.labels {
        let (label_kind, raw_str) = match label {
            BlockLabel::String(s) => (LabelKind::String, s.as_str()),
            BlockLabel::Ident(i) => (LabelKind::Ident, i.as_str()),
        };
        let Ok(sym) = arena.intern(raw_str) else {
            diagnostics.push(Diagnostic::new(
                DiagCode::E0001,
                "string pool capacity exceeded while interning block label",
            ));
            return None;
        };
        label_buf.push(LabelNode {
            value: sym,
            kind: label_kind,
            span: translate_span(source.id(), label.span(), base_offset),
        });
    }
    let labels = arena.push_labels(&label_buf).ok()?;

    let mut attr_buf: SmallVec<[AttrId; 8]> = SmallVec::new();
    let mut child_block_buf: SmallVec<[BlockId; 4]> = SmallVec::new();
    for structure in &block.body {
        match structure {
            Structure::Attribute(attr) => {
                if let Some(id) =
                    lower_attr(source, attr, base_offset, next_depth, arena, diagnostics)
                {
                    attr_buf.push(id);
                }
            }
            Structure::Block(nested) => {
                if let Some(id) = lower_block(
                    source,
                    nested,
                    Some(kind),
                    base_offset,
                    next_depth,
                    arena,
                    diagnostics,
                ) {
                    child_block_buf.push(id);
                }
            }
        }
    }

    let attrs = arena.push_child_attrs(&attr_buf).ok()?;
    let blocks = arena.push_child_blocks(&child_block_buf).ok()?;

    arena
        .push_block(BlockNode {
            kind,
            ident: ident_sym,
            ident_span,
            labels,
            attrs,
            blocks,
            span: block_span,
        })
        .ok()
}

fn lower_attr(
    source: &SourceFile,
    attr: &Attribute,
    base_offset: usize,
    depth: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<AttrId> {
    let key_sym = arena.intern(attr.key.as_str()).ok()?;
    let key_span = translate_span(source.id(), attr.key.span(), base_offset);
    let attr_span = translate_span(source.id(), attr.span(), base_offset);
    let value = lower_expr(source, &attr.value, base_offset, depth, arena, diagnostics)?;
    arena
        .push_attr(AttrNode {
            key: key_sym,
            key_span,
            value,
            span: attr_span,
        })
        .ok()
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive match over every hcl-edit Expression variant with bounded recursion depth"
)]
fn lower_expr(
    source: &SourceFile,
    expr: &Expression,
    base_offset: usize,
    depth: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ExprId> {
    let span = translate_span(source.id(), expr.span(), base_offset);
    if depth >= MAX_AST_DEPTH {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E0001,
                "HCL expression nesting exceeds maximum depth (128)",
            )
            .with_span(span),
        );
        return None;
    }
    let next_depth = depth.saturating_add(1);
    let kind = match expr {
        Expression::Null(_) => ExprKind::Null,
        Expression::Bool(b) => ExprKind::Bool(*b.value()),
        Expression::Number(num) => lower_number_expr(source, num, span, arena)?,
        Expression::String(s) => ExprKind::String(arena.intern(s.value()).ok()?),
        Expression::StringTemplate(t) => {
            lower_template_expr(source, t, base_offset, next_depth, arena, diagnostics)?
        }
        Expression::HeredocTemplate(h) => lower_template_expr(
            source,
            &h.template,
            base_offset,
            next_depth,
            arena,
            diagnostics,
        )?,
        Expression::Parenthesis(p) => {
            return lower_expr(
                source,
                p.inner(),
                base_offset,
                next_depth,
                arena,
                diagnostics,
            );
        }
        Expression::Variable(v) => ExprKind::Var(arena.intern(v.as_str()).ok()?),
        Expression::Array(arr) => {
            lower_array_expr(source, arr, base_offset, next_depth, arena, diagnostics)?
        }
        Expression::Object(obj) => {
            lower_object_expr(source, obj, base_offset, next_depth, arena, diagnostics)?
        }
        Expression::Traversal(trav) => {
            lower_traversal_expr(source, trav, base_offset, next_depth, arena, diagnostics)?
        }
        Expression::FuncCall(fc) => {
            lower_func_call(source, fc, base_offset, next_depth, arena, diagnostics)?
        }
        Expression::Conditional(cond) => {
            let c = lower_expr(
                source,
                &cond.cond_expr,
                base_offset,
                next_depth,
                arena,
                diagnostics,
            )?;
            let t = lower_expr(
                source,
                &cond.true_expr,
                base_offset,
                next_depth,
                arena,
                diagnostics,
            )?;
            let f = lower_expr(
                source,
                &cond.false_expr,
                base_offset,
                next_depth,
                arena,
                diagnostics,
            )?;
            ExprKind::Conditional {
                cond: c,
                then_expr: t,
                else_expr: f,
            }
        }
        Expression::UnaryOp(u) => {
            let inner = lower_expr(source, &u.expr, base_offset, next_depth, arena, diagnostics)?;
            let op = match *u.operator.value() {
                UnaryOperator::Neg => UnaryOpKind::Neg,
                UnaryOperator::Not => UnaryOpKind::Not,
            };
            ExprKind::Unary { op, expr: inner }
        }
        Expression::BinaryOp(b) => {
            let lhs = lower_expr(
                source,
                &b.lhs_expr,
                base_offset,
                next_depth,
                arena,
                diagnostics,
            )?;
            let rhs = lower_expr(
                source,
                &b.rhs_expr,
                base_offset,
                next_depth,
                arena,
                diagnostics,
            )?;
            ExprKind::Binary {
                op: map_binary_op(*b.operator.value()),
                lhs,
                rhs,
            }
        }
        Expression::ForExpr(fe) => {
            lower_for_expr(source, fe, base_offset, next_depth, arena, diagnostics)?
        }
    };

    arena.push_expr(ExprNode { kind, span }).ok()
}

const fn map_binary_op(op: BinaryOperator) -> BinaryOpKind {
    match op {
        BinaryOperator::Eq => BinaryOpKind::Eq,
        BinaryOperator::NotEq => BinaryOpKind::NotEq,
        BinaryOperator::Less => BinaryOpKind::Less,
        BinaryOperator::LessEq => BinaryOpKind::LessEq,
        BinaryOperator::Greater => BinaryOpKind::Greater,
        BinaryOperator::GreaterEq => BinaryOpKind::GreaterEq,
        BinaryOperator::Plus => BinaryOpKind::Plus,
        BinaryOperator::Minus => BinaryOpKind::Minus,
        BinaryOperator::Mul => BinaryOpKind::Mul,
        BinaryOperator::Div => BinaryOpKind::Div,
        BinaryOperator::Mod => BinaryOpKind::Mod,
        BinaryOperator::And => BinaryOpKind::And,
        BinaryOperator::Or => BinaryOpKind::Or,
    }
}

fn lower_array_expr(
    source: &SourceFile,
    arr: &hcl_edit::expr::Array,
    base_offset: usize,
    depth: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ExprKind> {
    let mut ids: SmallVec<[ExprId; 8]> = SmallVec::new();
    for item in arr {
        ids.push(lower_expr(
            source,
            item,
            base_offset,
            depth,
            arena,
            diagnostics,
        )?);
    }
    Some(ExprKind::Array(arena.push_expr_list(&ids).ok()?))
}

fn lower_object_expr(
    source: &SourceFile,
    obj: &hcl_edit::expr::Object,
    base_offset: usize,
    depth: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ExprKind> {
    let mut entries: SmallVec<[ObjectEntry; 8]> = SmallVec::new();
    for (k, v) in obj {
        let key_span = translate_span(source.id(), k.span(), base_offset);
        let key = match k {
            ObjectKey::Ident(id) => ObjectKeyKind::Ident(arena.intern(id.as_str()).ok()?),
            ObjectKey::Expression(ke) => ObjectKeyKind::Expr(lower_expr(
                source,
                ke,
                base_offset,
                depth,
                arena,
                diagnostics,
            )?),
        };
        let value = lower_expr(source, v.expr(), base_offset, depth, arena, diagnostics)?;
        entries.push(ObjectEntry {
            key,
            key_span,
            value,
        });
    }
    Some(ExprKind::Object(arena.push_object_entries(&entries).ok()?))
}

fn lower_traversal_expr(
    source: &SourceFile,
    trav: &hcl_edit::expr::Traversal,
    base_offset: usize,
    depth: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ExprKind> {
    let root = lower_expr(source, &trav.expr, base_offset, depth, arena, diagnostics)?;
    let mut ops: SmallVec<[TraversalOpNode; 4]> = SmallVec::new();
    for op in &trav.operators {
        let op_span = translate_span(source.id(), op.span(), base_offset);
        let op_kind = match op.value() {
            TraversalOperator::GetAttr(ident) => {
                TraversalOpKind::GetAttr(arena.intern(ident.as_str()).ok()?)
            }
            TraversalOperator::Index(idx_expr) => TraversalOpKind::Index(lower_expr(
                source,
                idx_expr,
                base_offset,
                depth,
                arena,
                diagnostics,
            )?),
            TraversalOperator::LegacyIndex(idx) => TraversalOpKind::LegacyIndex(*idx.value()),
            TraversalOperator::AttrSplat(_) | TraversalOperator::FullSplat(_) => {
                TraversalOpKind::Splat
            }
        };
        ops.push(TraversalOpNode {
            kind: op_kind,
            span: op_span,
        });
    }
    Some(ExprKind::Traversal {
        root,
        ops: arena.push_traversal_ops(&ops).ok()?,
    })
}

fn lower_number_expr(
    source: &SourceFile,
    num: &hcl_edit::Formatted<hcl_edit::Number>,
    span: SourceSpan,
    arena: &mut AstArena,
) -> Option<ExprKind> {
    let raw_slice = source.slice(span).map(str::trim).filter(|s| !s.is_empty());
    let raw_sym = if let Some(raw) = raw_slice {
        arena.intern(raw).ok()?
    } else {
        arena.intern(&num.value().to_string()).ok()?
    };

    // hcl-edit reports an integral float (`1.0`, `1e3`, `9007199254740993.0`) as an integer via
    // `f64::from_str`; inspect the raw source lexeme first so every float hits `E0104` and exact
    // integers are never rounded through IEEE-754.
    if raw_slice.is_some_and(is_float_lexeme) {
        return Some(ExprKind::Float { raw: raw_sym });
    }
    if let Some(raw) = raw_slice {
        if let Some(mag_str) = raw.strip_prefix('-') {
            if let Ok(mag) = mag_str.parse::<u64>() {
                let inner = arena
                    .push_expr(ExprNode {
                        kind: ExprKind::Int {
                            value: mag,
                            raw: raw_sym,
                        },
                        span,
                    })
                    .ok()?;
                return Some(ExprKind::Unary {
                    op: UnaryOpKind::Neg,
                    expr: inner,
                });
            }
        } else if let Ok(exact) = raw.parse::<u64>() {
            return Some(ExprKind::Int {
                value: exact,
                raw: raw_sym,
            });
        }
    }
    if let Some(value) = num.value().as_u64() {
        return Some(ExprKind::Int {
            value,
            raw: raw_sym,
        });
    }
    if let Some(signed) = num.value().as_i64() {
        if let Ok(value) = u64::try_from(signed) {
            return Some(ExprKind::Int {
                value,
                raw: raw_sym,
            });
        }
        let mag = signed.unsigned_abs();
        let inner = arena
            .push_expr(ExprNode {
                kind: ExprKind::Int {
                    value: mag,
                    raw: raw_sym,
                },
                span,
            })
            .ok()?;
        return Some(ExprKind::Unary {
            op: UnaryOpKind::Neg,
            expr: inner,
        });
    }
    Some(ExprKind::Float { raw: raw_sym })
}

/// Whether a number lexeme is written as a float: with a fraction or an exponent.
fn is_float_lexeme(raw: &str) -> bool {
    raw.contains(['.', 'e', 'E'])
}

fn lower_func_call(
    source: &SourceFile,
    fc: &hcl_edit::expr::FuncCall,
    base_offset: usize,
    depth: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ExprKind> {
    let ns = match fc.name.namespace.as_slice() {
        [] => None,
        [single] => Some(arena.intern(single.as_str()).ok()?),
        segments => {
            // `E1210`. The namespace keeps the full path instead of being truncated to its first
            // segment, so any later diagnostic names the call as written.
            let path = segments
                .iter()
                .map(|segment| segment.as_str())
                .collect::<Vec<_>>()
                .join("::");
            let call_span = translate_span(source.id(), fc.span(), base_offset);
            diagnostics.push(multi_segment_namespace_diag(
                &path,
                fc.name.name.as_str(),
                call_span,
            ));
            Some(arena.intern(&path).ok()?)
        }
    };
    let name = arena.intern(fc.name.name.as_str()).ok()?;
    let name_span = translate_span(source.id(), fc.name.name.span(), base_offset);
    if fc.args.expand_final() {
        let call_span = translate_span(source.id(), fc.span(), base_offset);
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "variadic argument expansion (`...`) in call `{}(...)` is not supported",
                    fc.name.name.as_str()
                ),
            )
            .with_span(call_span),
        );
    }
    let mut arg_ids: SmallVec<[ExprId; 4]> = SmallVec::new();
    for arg in &fc.args {
        arg_ids.push(lower_expr(
            source,
            arg,
            base_offset,
            depth,
            arena,
            diagnostics,
        )?);
    }
    let args = arena.push_expr_list(&arg_ids).ok()?;
    Some(ExprKind::FuncCall {
        ns,
        name,
        name_span,
        args,
    })
}

/// Whether `namespace` is the multi-segment path of a call the parser already refused with
/// `E1210`; later passes skip such a call instead of reporting it again.
pub(crate) fn is_refused_namespace(namespace: &str) -> bool {
    namespace.contains("::")
}

/// `E1210`: `a::b::f()` names a function through more than one namespace segment, which no HCL
/// namespace (`contract`, `deployment` or `interface` label) can resolve.
fn multi_segment_namespace_diag(path: &str, name: &str, span: SourceSpan) -> Diagnostic {
    Diagnostic::new(
        DiagCode::E1210,
        format!("call `{path}::{name}(...)` has more than one namespace segment"),
    )
    .with_span(span)
    .with_label(DiagnosticLabel {
        span,
        message: format!("`{path}` is not a single namespace"),
        is_primary: true,
    })
    .with_help(
        "call through one `contract`, `deployment` or `interface` label: `<namespace>::<function>(...)`",
    )
}

fn lower_template_expr(
    source: &SourceFile,
    template: &hcl_edit::template::Template,
    base_offset: usize,
    depth: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ExprKind> {
    if template.iter().all(TemplateElement::is_literal) {
        let mut plain = String::new();
        for elem in template {
            if let Some(lit) = elem.as_literal() {
                plain.push_str(lit.as_str());
            }
        }
        return Some(ExprKind::TemplateString(arena.intern(&plain).ok()?));
    }
    let mut parts: SmallVec<[ExprId; 4]> = SmallVec::new();
    for elem in template {
        match elem {
            TemplateElement::Literal(lit) => {
                let sym = arena.intern(lit.as_str()).ok()?;
                let lit_span = translate_span(source.id(), lit.span(), base_offset);
                let id = arena
                    .push_expr(ExprNode {
                        kind: ExprKind::String(sym),
                        span: lit_span,
                    })
                    .ok()?;
                parts.push(id);
            }
            TemplateElement::Interpolation(interp) => {
                let expr_id =
                    lower_expr(source, &interp.expr, base_offset, depth, arena, diagnostics)?;
                parts.push(expr_id);
            }
            TemplateElement::Directive(dir) => {
                let dir_span = translate_span(source.id(), dir.span(), base_offset);
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        "HCL template directives (`%{if ...}` / `%{for ...}`) are not supported",
                    )
                    .with_span(dir_span),
                );
                return Some(ExprKind::TemplateString(arena.intern("").ok()?));
            }
        }
    }
    Some(ExprKind::TemplateParts(arena.push_expr_list(&parts).ok()?))
}

fn lower_for_expr(
    source: &SourceFile,
    fe: &hcl_edit::expr::ForExpr,
    base_offset: usize,
    depth: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ExprKind> {
    if fe.grouping {
        let fe_span = translate_span(source.id(), fe.span(), base_offset);
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`for` comprehension grouping mode (`...`) is not supported",
            )
            .with_span(fe_span),
        );
    }
    let key_var = match &fe.intro.key_var {
        Some(k) => Some(arena.intern(k.as_str()).ok()?),
        None => None,
    };
    let value_var = arena.intern(fe.intro.value_var.as_str()).ok()?;
    let collection = lower_expr(
        source,
        &fe.intro.collection_expr,
        base_offset,
        depth,
        arena,
        diagnostics,
    )?;
    let key_expr = match &fe.key_expr {
        Some(ke) => Some(lower_expr(
            source,
            ke,
            base_offset,
            depth,
            arena,
            diagnostics,
        )?),
        None => None,
    };
    let value_expr = lower_expr(
        source,
        &fe.value_expr,
        base_offset,
        depth,
        arena,
        diagnostics,
    )?;
    let cond = match &fe.cond {
        Some(c) => Some(lower_expr(
            source,
            &c.expr,
            base_offset,
            depth,
            arena,
            diagnostics,
        )?),
        None => None,
    };
    Some(ExprKind::ForExpr {
        key_var,
        value_var,
        collection,
        key_expr,
        value_expr,
        cond,
    })
}

fn translate_span(
    file_id: FileId,
    span: Option<core::ops::Range<usize>>,
    base_offset: usize,
) -> SourceSpan {
    let Some(range) = span else {
        return make_span(file_id, base_offset, base_offset);
    };
    let start = base_offset.saturating_add(range.start);
    let end = base_offset.saturating_add(range.end);
    make_span(file_id, start, end)
}

fn make_span(file_id: FileId, start: usize, end: usize) -> SourceSpan {
    let s = u32::try_from(start).unwrap_or(u32::MAX);
    let e = u32::try_from(end).unwrap_or(u32::MAX);
    SourceSpan::new(file_id, s, e)
}

fn next_char_boundary(text: &str, start: usize) -> usize {
    if start >= text.len() {
        return text.len();
    }
    let candidate = start.saturating_add(1).min(text.len());
    text.ceil_char_boundary(candidate)
}
