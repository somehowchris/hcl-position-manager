//! Zero-CST, span-preserving single-pass HCL2 parser emitting directly into [`AstArena`] with
//! multi-block error recovery and raw numeric lexeme preservation (`SPEC-01 §2.2`, `HCL-001`).

use std::borrow::Cow;
use std::collections::HashSet;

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

/// Parses an entire [`SourceFile`] directly into [`AstArena`] with top-level block error recovery.
///
/// A syntax error or oversized unquoted integer (`E0102`) inside one block NEVER aborts parsing
/// of sibling blocks: every top-level block is parsed independently, exact UTF-8-safe byte spans
/// are preserved relative to `source`, and all diagnostics are accumulated in canonical order.
#[must_use]
pub fn parse_source(source: &SourceFile) -> ParseOutput {
    let text = source.text();
    let mut arena = AstArena::with_source_len(text.len());
    let mut diagnostics = DiagnosticEnvelope::new();

    if let Err(full_err) = parse_body_direct(source, text, 0, &mut arena, &mut diagnostics) {
        arena = AstArena::with_source_len(text.len());
        diagnostics = DiagnosticEnvelope::new();

        let full_err_offset = full_err.offset;
        let full_diag = make_syntax_error_diag(source, 0, full_err);
        let chunks = split_top_level_chunks(text);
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

    diagnostics.sort_canonical();
    ParseOutput { arena, diagnostics }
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

// ============================================================================
// Multi-Block Recovery Scanner
// ============================================================================

/// Half-open byte range of a single top-level block or statement chunk inside the source buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Chunk {
    start: usize,
    end: usize,
    unclosed_brace: bool,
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

    const fn step(&mut self, b: u8) -> bool {
        match b {
            b'{' => self.brace = self.brace.saturating_add(1),
            b'}' => {
                self.brace = self.brace.saturating_sub(1);
                return self.is_zero();
            }
            b'[' => self.bracket = self.bracket.saturating_add(1),
            b']' => self.bracket = self.bracket.saturating_sub(1),
            b'(' => self.paren = self.paren.saturating_add(1),
            b')' => self.paren = self.paren.saturating_sub(1),
            _ => {}
        }
        false
    }
}

/// Splits `src` into top-level block/statement chunks while accurately respecting comments,
/// quoted strings, `${...}` interpolations, heredocs, and nested braces/brackets/parens.
fn split_top_level_chunks(src: &str) -> Vec<Chunk> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut chunks = Vec::new();

    let mut pos = 0usize;
    let mut chunk_start: Option<usize> = None;
    let mut depth = DelimDepth::default();
    let mut saw_equals_at_zero = false;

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
            pos = advance_past_string(bytes, pos);
            continue;
        }
        if b == b'<'
            && bytes.get(pos.saturating_add(1)) == Some(&b'<')
            && let Some(after_heredoc) = try_advance_heredoc(bytes, pos)
        {
            pos = after_heredoc;
            continue;
        }

        if b == b'=' && depth.is_zero() {
            saw_equals_at_zero = true;
        }
        let closed_block = depth.step(b);
        pos = pos.saturating_add(1);
        if closed_block && let Some(start) = chunk_start.take() {
            chunks.push(Chunk {
                start,
                end: pos,
                unclosed_brace: false,
            });
            saw_equals_at_zero = false;
        }
    }

    if let Some(start) = chunk_start {
        chunks.push(Chunk {
            start,
            end: len,
            unclosed_brace: depth.brace > 0,
        });
    }
    chunks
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
    let mut pos = start.saturating_add(2);
    while let Some(&b) = bytes.get(pos) {
        if b == b'*' && bytes.get(pos.saturating_add(1)) == Some(&b'/') {
            return pos.saturating_add(2);
        }
        pos = pos.saturating_add(1);
    }
    bytes.len()
}

/// Maximum nested `"${...}"` string-template stack depth in the recovery scanner before failing
/// safely to EOF without stack recursion.
const MAX_STRING_RECOVERY_DEPTH: usize = 256;

fn advance_past_string(bytes: &[u8], start: usize) -> usize {
    let mut pos = start.saturating_add(1);
    let mut depths: SmallVec<[u32; 8]> = SmallVec::new();
    depths.push(0);

    while let Some(&b) = bytes.get(pos) {
        let Some(depth) = depths.last_mut() else {
            return pos;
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
                    return pos;
                }
                continue;
            }
            let next = bytes.get(pos.saturating_add(1)).copied();
            if (b == b'$' && next == Some(b'$')) || (b == b'%' && next == Some(b'%')) {
                pos = pos.saturating_add(2);
                continue;
            }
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
                return bytes.len();
            }
            depths.push(0);
        }
        pos = pos.saturating_add(1);
    }
    bytes.len()
}

fn try_advance_heredoc(bytes: &[u8], start: usize) -> Option<usize> {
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
            return Some(next);
        }
        pos = next;
    }
    Some(bytes.len())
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

    let saved_top_blocks = arena.top_blocks.len();
    let saved_top_attrs = arena.top_attrs.len();
    let saved_diags = diagnostics.diagnostics.len();

    match parse_body_direct(source, chunk_text, chunk.start, arena, diagnostics) {
        Ok(()) => {}
        Err(err) => {
            arena.top_blocks.truncate(saved_top_blocks);
            arena.top_attrs.truncate(saved_top_attrs);
            diagnostics.diagnostics.truncate(saved_diags);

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

            // Scan for oversized unquoted integers (> u64::MAX); report each with `E0102` + fix-it.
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

            diagnostics.push(make_syntax_error_diag(source, chunk.start, err));
        }
    }
}

fn make_syntax_error_diag(source: &SourceFile, base_offset: usize, err: ParseErr) -> Diagnostic {
    let text = source.text();
    let abs_start = base_offset.saturating_add(err.offset).min(text.len());
    let safe_start = text.floor_char_boundary(abs_start);
    let safe_end = next_char_boundary(text, safe_start);
    let span = make_span(source.id(), safe_start, safe_end);
    let lc = source.line_col(span.start);
    Diagnostic::new(
        DiagCode::E0001,
        format!(
            "HCL syntax error at line {}, column {}: {}",
            lc.line, lc.col, err.message
        ),
    )
    .with_span(span)
    .with_label(DiagnosticLabel {
        span,
        message: err.message.to_owned(),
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

// ============================================================================
// Direct Zero-CST HCL2 Recursive-Descent + Pratt Parser
// ============================================================================

/// Maximum nesting depth of nested blocks, expressions, and templates (matches HCL2 / `hcl-edit`
/// safety cap and prevents stack overflow on `wasm32`).
const MAX_NESTING_DEPTH: usize = 64;

/// Maximum chained binary operators on any path through an expression tree.
const MAX_OPERATOR_DEPTH: usize = 128;

/// Zero-allocation syntax error produced by the direct HCL2 parser.
#[derive(Clone, Copy, Debug)]
struct ParseErr {
    offset: usize,
    message: &'static str,
}

impl ParseErr {
    const fn new(offset: usize, message: &'static str) -> Self {
        Self { offset, message }
    }
}

/// Controls whether newlines and line comments are allowed between tokens inside an expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Newlines {
    Forbid,
    Allow,
}

/// Controls whether a body ends at EOF or at a closing `}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyScope {
    TopLevel,
    MultilineBlock,
}

/// Whether a heredoc strips common leading whitespace (`<<-EOF`) or keeps literal indentation
/// (`<<EOF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeredocIndent {
    Plain,
    Indented,
}

/// Whether the first line of a heredoc literal fragment continues an earlier line (after an
/// interpolation or directive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SkipFirstLine {
    No,
    Yes,
}

/// Whether a parsed expression came from a bare, unparenthesized identifier variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VarForm {
    BareVar,
    General,
}

/// Whether a number token had a fractional part or exponent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumberKind {
    Int(u64),
    Float,
}

/// Result of parsing an expression, tracking both the arena handle and the outer syntactic span
/// (including any wrapping parentheses for `Traversal`, `Binary`, and `ObjectKey` span parity).
#[derive(Clone, Copy, Debug)]
struct ParsedExpr {
    id: ExprId,
    outer_start: usize,
    outer_end: usize,
    var_form: VarForm,
}

/// Inline small-set for per-body duplicate attribute key detection (zero heap allocation up to
/// 16 attributes per body).
struct AttrKeySet<'src> {
    inline: SmallVec<[&'src str; 16]>,
    overflow: Option<HashSet<&'src str>>,
}

impl<'src> AttrKeySet<'src> {
    fn new() -> Self {
        Self {
            inline: SmallVec::new(),
            overflow: None,
        }
    }

    fn insert(&mut self, key: &'src str) -> bool {
        if let Some(set) = &mut self.overflow {
            return set.insert(key);
        }
        if self.inline.contains(&key) {
            return false;
        }
        if self.inline.len() < 16 {
            self.inline.push(key);
            return true;
        }
        let mut set = HashSet::with_capacity(32);
        for existing in self.inline.drain(..) {
            set.insert(existing);
        }
        let inserted = set.insert(key);
        self.overflow = Some(set);
        inserted
    }
}

/// Deferred heredoc template element so `<<-` dedenting runs before interning into [`AstArena`].
enum HeredocElem<'src> {
    Literal {
        text: Cow<'src, str>,
        start: usize,
        end: usize,
    },
    Interp(ExprId),
    Directive {
        start: usize,
        end: usize,
    },
}

/// Parses `src` directly into `arena` as a top-level HCL2 body.
fn parse_body_direct(
    source: &SourceFile,
    src: &str,
    base_offset: usize,
    arena: &mut AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> Result<(), ParseErr> {
    let mut parser = DirectParser {
        source,
        src,
        bytes: src.as_bytes(),
        base_offset,
        pos: 0,
        depth: 0,
        operator_depth: 0,
        arena,
        diagnostics,
    };
    parser.parse_top_body()
}

struct DirectParser<'src, 'arena> {
    source: &'src SourceFile,
    src: &'src str,
    bytes: &'src [u8],
    base_offset: usize,
    pos: usize,
    depth: usize,
    operator_depth: usize,
    arena: &'arena mut AstArena,
    diagnostics: &'arena mut DiagnosticEnvelope,
}

impl<'src> DirectParser<'src, '_> {
    #[inline]
    fn span(&self, start: usize, end: usize) -> SourceSpan {
        make_span(
            self.source.id(),
            self.base_offset.saturating_add(start),
            self.base_offset.saturating_add(end),
        )
    }

    #[inline]
    fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn peek_byte_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos.saturating_add(offset)).copied()
    }

    #[inline]
    fn starts_with_bytes(&self, pat: &[u8]) -> bool {
        self.bytes
            .get(self.pos..)
            .is_some_and(|rest| rest.starts_with(pat))
    }

    #[inline]
    fn peek_char(&self) -> Option<char> {
        self.src.get(self.pos..)?.chars().next()
    }

    fn intern(&mut self, s: &str, err_offset: usize) -> Result<hpm_domain::Sym, ParseErr> {
        self.arena
            .intern(s)
            .map_err(|_| ParseErr::new(err_offset, "string pool capacity exceeded"))
    }

    fn push_expr(&mut self, node: ExprNode, err_offset: usize) -> Result<ExprId, ParseErr> {
        self.arena
            .push_expr(node)
            .map_err(|_| ParseErr::new(err_offset, "expression arena capacity exceeded"))
    }

    fn push_attr(&mut self, node: AttrNode, err_offset: usize) -> Result<AttrId, ParseErr> {
        self.arena
            .push_attr(node)
            .map_err(|_| ParseErr::new(err_offset, "attribute arena capacity exceeded"))
    }

    fn push_block(&mut self, node: BlockNode, err_offset: usize) -> Result<BlockId, ParseErr> {
        self.arena
            .push_block(node)
            .map_err(|_| ParseErr::new(err_offset, "block arena capacity exceeded"))
    }

    fn enter_nested<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ParseErr>,
    ) -> Result<T, ParseErr> {
        if self.depth >= MAX_NESTING_DEPTH {
            return Err(ParseErr::new(
                self.pos,
                "invalid nesting depth; expected at most 64 nested levels",
            ));
        }
        let saved_depth = self.depth;
        let saved_op_depth = self.operator_depth;
        self.depth = saved_depth.saturating_add(1);
        self.operator_depth = 0;
        let result = f(self);
        self.depth = saved_depth;
        self.operator_depth = saved_op_depth.max(self.operator_depth);
        result
    }

    fn with_operator_scope<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ParseErr>,
    ) -> Result<T, ParseErr> {
        let saved_op_depth = self.operator_depth;
        self.operator_depth = 0;
        let result = f(self);
        self.operator_depth = saved_op_depth.max(self.operator_depth);
        result
    }

    // ------------------------------------------------------------------------
    // Trivia: `ws` (multiline + comments), `sp` (inline + `/* */`), line ends
    // ------------------------------------------------------------------------

    fn skip_ws(&mut self) -> Result<(), ParseErr> {
        let len = self.bytes.len();
        while self.pos < len {
            let Some(&b) = self.bytes.get(self.pos) else {
                break;
            };
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => {
                    self.pos = self.pos.saturating_add(1);
                }
                b'#' => {
                    self.skip_line_comment_body();
                }
                b'/' => match self.peek_byte_at(1) {
                    Some(b'/') => {
                        self.pos = self.pos.saturating_add(2);
                        self.skip_line_comment_body();
                    }
                    Some(b'*') => {
                        self.skip_block_comment()?;
                    }
                    _ => break,
                },
                _ => break,
            }
        }
        Ok(())
    }

    fn skip_sp(&mut self) -> Result<(), ParseErr> {
        let len = self.bytes.len();
        while self.pos < len {
            let Some(&b) = self.bytes.get(self.pos) else {
                break;
            };
            match b {
                b' ' | b'\t' => {
                    self.pos = self.pos.saturating_add(1);
                }
                b'/' if self.peek_byte_at(1) == Some(b'*') => {
                    self.skip_block_comment()?;
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn skip_ws_or_sp(&mut self, newlines: Newlines) -> Result<(), ParseErr> {
        match newlines {
            Newlines::Allow => self.skip_ws(),
            Newlines::Forbid => self.skip_sp(),
        }
    }

    fn skip_space0(&mut self) {
        while let Some(b' ' | b'\t') = self.peek_byte() {
            self.pos = self.pos.saturating_add(1);
        }
    }

    fn skip_line_comment_body(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'\n' {
                break;
            }
            if b == b'\r' && self.peek_byte_at(1) == Some(b'\n') {
                break;
            }
            self.pos = self.pos.saturating_add(1);
        }
    }

    fn try_skip_line_comment(&mut self) -> bool {
        match self.peek_byte() {
            Some(b'#') => {
                self.pos = self.pos.saturating_add(1);
                self.skip_line_comment_body();
                true
            }
            Some(b'/') if self.peek_byte_at(1) == Some(b'/') => {
                self.pos = self.pos.saturating_add(2);
                self.skip_line_comment_body();
                true
            }
            _ => false,
        }
    }

    fn skip_block_comment(&mut self) -> Result<(), ParseErr> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(2);
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'*' && self.peek_byte_at(1) == Some(b'/') {
                self.pos = self.pos.saturating_add(2);
                return Ok(());
            }
            self.pos = self.pos.saturating_add(1);
        }
        Err(ParseErr::new(start, "unterminated block comment"))
    }

    fn try_consume_line_ending(&mut self) -> bool {
        match self.peek_byte() {
            Some(b'\n') => {
                self.pos = self.pos.saturating_add(1);
                true
            }
            Some(b'\r') if self.peek_byte_at(1) == Some(b'\n') => {
                self.pos = self.pos.saturating_add(2);
                true
            }
            _ => false,
        }
    }

    // ------------------------------------------------------------------------
    // Identifiers (exact UAX #31 XID_Start / XID_Continue + `_` / `-` parity)
    // ------------------------------------------------------------------------

    fn parse_ident_str(&mut self) -> Result<(&'src str, usize, usize), ParseErr> {
        let start = self.pos;
        let Some(&first_byte) = self.bytes.get(self.pos) else {
            return Err(ParseErr::new(start, "expected identifier"));
        };
        if first_byte < 0x80 {
            if !(first_byte.is_ascii_alphabetic() || first_byte == b'_') {
                return Err(ParseErr::new(start, "expected identifier"));
            }
            self.pos = self.pos.saturating_add(1);
        } else {
            let Some(ch) = self.peek_char() else {
                return Err(ParseErr::new(start, "expected identifier"));
            };
            if !is_hcl_id_start(ch) {
                return Err(ParseErr::new(start, "expected identifier"));
            }
            self.pos = self.pos.saturating_add(ch.len_utf8());
        }

        while let Some(&b) = self.bytes.get(self.pos) {
            if b < 0x80 {
                if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                    self.pos = self.pos.saturating_add(1);
                } else {
                    break;
                }
            } else {
                let Some(ch) = self.peek_char() else {
                    break;
                };
                if is_hcl_id_continue(ch) {
                    self.pos = self.pos.saturating_add(ch.len_utf8());
                } else {
                    break;
                }
            }
        }

        let end = self.pos;
        let ident = self
            .src
            .get(start..end)
            .ok_or_else(|| ParseErr::new(start, "expected identifier"))?;
        Ok((ident, start, end))
    }

    fn peek_is_id_start(&self) -> bool {
        match self.peek_byte() {
            Some(b) if b < 0x80 => b.is_ascii_alphabetic() || b == b'_',
            Some(_) => self.peek_char().is_some_and(is_hcl_id_start),
            None => false,
        }
    }

    fn peek_is_id_continue_at(&self, pos: usize) -> bool {
        match self.bytes.get(pos).copied() {
            Some(b) if b < 0x80 => b.is_ascii_alphanumeric() || b == b'_' || b == b'-',
            Some(_) => self
                .src
                .get(pos..)
                .and_then(|s| s.chars().next())
                .is_some_and(is_hcl_id_continue),
            None => false,
        }
    }

    // ------------------------------------------------------------------------
    // Bodies, Attributes, and Blocks
    // ------------------------------------------------------------------------

    fn parse_top_body(&mut self) -> Result<(), ParseErr> {
        let mut seen_attrs = AttrKeySet::new();
        loop {
            self.skip_ws()?;
            if self.pos >= self.bytes.len() {
                return Ok(());
            }
            match self.parse_structure(None, &mut seen_attrs)? {
                ParsedStructure::Block(id) => self.arena.top_blocks.push(id),
                ParsedStructure::Attr(id) => self.arena.top_attrs.push(id),
            }
            self.expect_structure_terminator(BodyScope::TopLevel)?;
        }
    }

    fn parse_multiline_block_body(
        &mut self,
        parent: BlockKind,
        attr_buf: &mut SmallVec<[AttrId; 16]>,
        child_block_buf: &mut SmallVec<[BlockId; 4]>,
    ) -> Result<(), ParseErr> {
        let mut seen_attrs = AttrKeySet::new();
        loop {
            self.skip_ws()?;
            if self.peek_byte() == Some(b'}') {
                return Ok(());
            }
            if self.pos >= self.bytes.len() {
                return Err(ParseErr::new(self.pos, "expected `}` to close block body"));
            }
            match self.parse_structure(Some(parent), &mut seen_attrs)? {
                ParsedStructure::Block(id) => child_block_buf.push(id),
                ParsedStructure::Attr(id) => attr_buf.push(id),
            }
            self.expect_structure_terminator(BodyScope::MultilineBlock)?;
        }
    }

    fn expect_structure_terminator(&mut self, scope: BodyScope) -> Result<(), ParseErr> {
        self.skip_sp()?;
        let _ = self.try_skip_line_comment();
        if self.try_consume_line_ending() {
            return Ok(());
        }
        if self.pos >= self.bytes.len() {
            return match scope {
                BodyScope::TopLevel => Ok(()),
                BodyScope::MultilineBlock => {
                    Err(ParseErr::new(self.pos, "expected `}` to close block body"))
                }
            };
        }
        Err(ParseErr::new(
            self.pos,
            "expected newline or end of input after statement",
        ))
    }

    fn parse_structure(
        &mut self,
        parent: Option<BlockKind>,
        seen_attrs: &mut AttrKeySet<'src>,
    ) -> Result<ParsedStructure, ParseErr> {
        let (ident, ident_start, ident_end) = self.parse_ident_str()?;
        self.skip_sp()?;
        match self.peek_byte() {
            Some(b'=') => {
                if !seen_attrs.insert(ident) {
                    return Err(ParseErr::new(
                        ident_start,
                        "invalid attribute; expected unique attribute key; found redefined attribute",
                    ));
                }
                let attr_id = self.parse_attribute_after_key(ident, ident_start, ident_end)?;
                Ok(ParsedStructure::Attr(attr_id))
            }
            Some(b'{' | b'"') => {
                let block_id =
                    self.parse_block_after_ident(ident, ident_start, ident_end, parent)?;
                Ok(ParsedStructure::Block(block_id))
            }
            Some(_) if self.peek_is_id_start() => {
                let block_id =
                    self.parse_block_after_ident(ident, ident_start, ident_end, parent)?;
                Ok(ParsedStructure::Block(block_id))
            }
            _ => Err(ParseErr::new(
                self.pos,
                "invalid structure; expected `{`, `=`, `\"`, or identifier",
            )),
        }
    }

    fn parse_attribute_after_key(
        &mut self,
        key: &'src str,
        key_start: usize,
        key_end: usize,
    ) -> Result<AttrId, ParseErr> {
        if self.peek_byte() != Some(b'=') {
            return Err(ParseErr::new(self.pos, "expected `=` in attribute"));
        }
        self.pos = self.pos.saturating_add(1);
        self.skip_sp()?;
        let value = self.parse_root_expr()?;
        let key_sym = self.intern(key, key_start)?;
        let key_span = self.span(key_start, key_end);
        let attr_span = self.span(key_start, value.outer_end);
        self.push_attr(
            AttrNode {
                key: key_sym,
                key_span,
                value: value.id,
                span: attr_span,
            },
            key_start,
        )
    }

    fn parse_block_after_ident(
        &mut self,
        ident: &'src str,
        ident_start: usize,
        ident_end: usize,
        parent: Option<BlockKind>,
    ) -> Result<BlockId, ParseErr> {
        let ident_sym = self.intern(ident, ident_start)?;
        let kind = BlockKind::resolve(ident, ident_sym, parent);
        let ident_span = self.span(ident_start, ident_end);

        let mut label_buf: SmallVec<[LabelNode; 2]> = SmallVec::new();
        while let Some(b) = self.peek_byte() {
            if b == b'{' {
                break;
            }
            if b == b'"' {
                let (val, ls, le) = self.parse_plain_quoted_string()?;
                let sym = self.intern(val.as_ref(), ls)?;
                label_buf.push(LabelNode {
                    value: sym,
                    kind: LabelKind::String,
                    span: self.span(ls, le),
                });
                self.skip_sp()?;
            } else if self.peek_is_id_start() {
                let (val, ls, le) = self.parse_ident_str()?;
                let sym = self.intern(val, ls)?;
                label_buf.push(LabelNode {
                    value: sym,
                    kind: LabelKind::Ident,
                    span: self.span(ls, le),
                });
                self.skip_sp()?;
            } else {
                return Err(ParseErr::new(
                    self.pos,
                    "expected `{` or block label after block identifier",
                ));
            }
        }

        if self.peek_byte() != Some(b'{') {
            return Err(ParseErr::new(self.pos, "expected `{` to open block body"));
        }
        let labels = self
            .arena
            .push_labels(&label_buf)
            .map_err(|_| ParseErr::new(ident_start, "label table capacity exceeded"))?;

        let mut attr_buf: SmallVec<[AttrId; 16]> = SmallVec::new();
        let mut child_block_buf: SmallVec<[BlockId; 4]> = SmallVec::new();

        self.enter_nested(|p| p.parse_block_body(kind, &mut attr_buf, &mut child_block_buf))?;

        let block_end = self.pos;
        let attrs = self
            .arena
            .push_child_attrs(&attr_buf)
            .map_err(|_| ParseErr::new(ident_start, "child attribute table capacity exceeded"))?;
        let blocks = self
            .arena
            .push_child_blocks(&child_block_buf)
            .map_err(|_| ParseErr::new(ident_start, "child block table capacity exceeded"))?;

        self.push_block(
            BlockNode {
                kind,
                ident: ident_sym,
                ident_span,
                labels,
                attrs,
                blocks,
                span: self.span(ident_start, block_end),
            },
            ident_start,
        )
    }

    fn parse_block_body(
        &mut self,
        kind: BlockKind,
        attr_buf: &mut SmallVec<[AttrId; 16]>,
        child_block_buf: &mut SmallVec<[BlockId; 4]>,
    ) -> Result<(), ParseErr> {
        // Consume `{`.
        self.pos = self.pos.saturating_add(1);
        let after_brace = self.pos;

        // Multiline block starts with `(sp, opt(line_comment), line_ending)`.
        self.skip_sp()?;
        let saw_line_comment = self.try_skip_line_comment();
        if self.try_consume_line_ending() {
            self.parse_multiline_block_body(kind, attr_buf, child_block_buf)?;
            if self.peek_byte() != Some(b'}') {
                return Err(ParseErr::new(self.pos, "expected `}` to close block body"));
            }
            self.pos = self.pos.saturating_add(1);
            return Ok(());
        }
        if saw_line_comment {
            return Err(ParseErr::new(
                self.pos,
                "expected newline after comment inside block header",
            ));
        }

        // One-line block: optional single `key = expr`, then `}`.
        self.pos = after_brace;
        self.skip_sp()?;
        if self.peek_byte() != Some(b'}') {
            if !self.peek_is_id_start() {
                return Err(ParseErr::new(
                    self.pos,
                    "invalid block body; expected newline, identifier, or `}`",
                ));
            }
            let (key, ks, ke) = self.parse_ident_str()?;
            self.skip_sp()?;
            let attr_id = self.parse_attribute_after_key(key, ks, ke)?;
            attr_buf.push(attr_id);
            self.skip_sp()?;
        }
        if self.peek_byte() != Some(b'}') {
            return Err(ParseErr::new(
                self.pos,
                "invalid block body; expected `}` to close one-line block",
            ));
        }
        self.pos = self.pos.saturating_add(1);
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Expressions & Pratt Precedence Climbing
    // ------------------------------------------------------------------------

    fn parse_root_expr(&mut self) -> Result<ParsedExpr, ParseErr> {
        self.with_operator_scope(|p| p.parse_expr_inner(Newlines::Forbid))
    }

    fn parse_expr_nested(&mut self, newlines: Newlines) -> Result<ParsedExpr, ParseErr> {
        self.enter_nested(|p| p.parse_expr_inner(newlines))
    }

    fn parse_expr_inner(&mut self, initial_newlines: Newlines) -> Result<ParsedExpr, ParseErr> {
        let mut nl = initial_newlines;
        let term = self.parse_expr_term(&mut nl)?;
        let lhs = self.parse_binary_rhs(term, 1, &mut nl)?;

        // Check for trailing ternary conditional `cond ? then_expr : else_expr`.
        let cp = self.pos;
        self.skip_ws_or_sp(nl)?;
        if self.peek_byte() == Some(b'?') {
            self.pos = self.pos.saturating_add(1);
            self.skip_ws_or_sp(nl)?;
            let then_expr = self.parse_expr_nested(nl)?;
            self.skip_ws_or_sp(nl)?;
            if self.peek_byte() != Some(b':') {
                return Err(ParseErr::new(
                    self.pos,
                    "expected `:` in conditional expression",
                ));
            }
            self.pos = self.pos.saturating_add(1);
            self.skip_ws_or_sp(nl)?;
            let else_expr = self.parse_expr_nested(nl)?;
            let span_start = lhs.outer_start;
            let span_end = else_expr.outer_end;
            let id = self.push_expr(
                ExprNode {
                    kind: ExprKind::Conditional {
                        cond: lhs.id,
                        then_expr: then_expr.id,
                        else_expr: else_expr.id,
                    },
                    span: self.span(span_start, span_end),
                },
                span_start,
            )?;
            return Ok(ParsedExpr {
                id,
                outer_start: span_start,
                outer_end: span_end,
                var_form: VarForm::General,
            });
        }
        self.pos = cp;
        Ok(lhs)
    }

    fn parse_binary_rhs(
        &mut self,
        mut lhs: ParsedExpr,
        min_prec: u8,
        nl: &mut Newlines,
    ) -> Result<ParsedExpr, ParseErr> {
        let mut chain_ops: usize = 0;
        let result = self.parse_binary_climb(&mut lhs, min_prec, nl, &mut chain_ops);
        self.operator_depth = self.operator_depth.saturating_add(chain_ops);
        result?;
        Ok(lhs)
    }

    fn parse_binary_climb(
        &mut self,
        lhs: &mut ParsedExpr,
        min_prec: u8,
        nl: &mut Newlines,
        chain_ops: &mut usize,
    ) -> Result<(), ParseErr> {
        loop {
            let cp = self.pos;
            self.skip_ws_or_sp(*nl)?;
            let Some((op, op_len)) = self.peek_binary_op() else {
                self.pos = cp;
                break;
            };
            let prec = binary_op_precedence(op);
            if prec < min_prec {
                self.pos = cp;
                break;
            }
            let op_pos = self.pos;
            *chain_ops = chain_ops.saturating_add(1);
            if self.operator_depth.saturating_add(*chain_ops) > MAX_OPERATOR_DEPTH {
                return Err(ParseErr::new(
                    op_pos,
                    "invalid binary operation; expected at most 128 chained binary operators",
                ));
            }
            self.pos = self.pos.saturating_add(op_len);
            self.skip_ws_or_sp(*nl)?;
            let mut rhs_nl = *nl;
            let mut rhs = self.parse_expr_term(&mut rhs_nl)?;

            loop {
                let saved_pos = self.pos;
                self.skip_ws_or_sp(*nl)?;
                let Some((next_op, _)) = self.peek_binary_op() else {
                    self.pos = saved_pos;
                    break;
                };
                let next_prec = binary_op_precedence(next_op);
                self.pos = saved_pos;
                if next_prec > prec {
                    self.parse_binary_climb(&mut rhs, next_prec, nl, chain_ops)?;
                } else {
                    break;
                }
            }

            let span_start = lhs.outer_start;
            let span_end = rhs.outer_end;
            let id = self.push_expr(
                ExprNode {
                    kind: ExprKind::Binary {
                        op,
                        lhs: lhs.id,
                        rhs: rhs.id,
                    },
                    span: self.span(span_start, span_end),
                },
                span_start,
            )?;
            *lhs = ParsedExpr {
                id,
                outer_start: span_start,
                outer_end: span_end,
                var_form: VarForm::General,
            };
        }
        Ok(())
    }

    fn peek_binary_op(&self) -> Option<(BinaryOpKind, usize)> {
        let b0 = self.peek_byte()?;
        let b1 = self.peek_byte_at(1);
        match (b0, b1) {
            (b'=', Some(b'=')) => Some((BinaryOpKind::Eq, 2)),
            (b'!', Some(b'=')) => Some((BinaryOpKind::NotEq, 2)),
            (b'<', Some(b'=')) => Some((BinaryOpKind::LessEq, 2)),
            (b'<', _) => Some((BinaryOpKind::Less, 1)),
            (b'>', Some(b'=')) => Some((BinaryOpKind::GreaterEq, 2)),
            (b'>', _) => Some((BinaryOpKind::Greater, 1)),
            (b'+', _) => Some((BinaryOpKind::Plus, 1)),
            (b'-', _) => Some((BinaryOpKind::Minus, 1)),
            (b'*', _) => Some((BinaryOpKind::Mul, 1)),
            (b'/', Some(b'/' | b'*')) => None,
            (b'/', _) => Some((BinaryOpKind::Div, 1)),
            (b'%', _) => Some((BinaryOpKind::Mod, 1)),
            (b'&', Some(b'&')) => Some((BinaryOpKind::And, 2)),
            (b'|', Some(b'|')) => Some((BinaryOpKind::Or, 2)),
            _ => None,
        }
    }

    fn parse_expr_term(&mut self, nl: &mut Newlines) -> Result<ParsedExpr, ParseErr> {
        let term = match self.peek_byte() {
            Some(b'"') => self.parse_string_or_template()?,
            Some(b'[') => {
                *nl = Newlines::Allow;
                self.parse_array_or_for_list()?
            }
            Some(b'{') => self.parse_object_or_for_object(nl)?,
            Some(b'0'..=b'9') => self.parse_positive_number()?,
            Some(b'<') => self.parse_heredoc()?,
            Some(b'-') => self.parse_neg_number_or_unary(*nl)?,
            Some(b'!') => self.parse_unary_not(*nl)?,
            Some(b'(') => self.parse_parenthesis()?,
            Some(_) if self.peek_is_id_start() => self.parse_ident_or_func_call(nl)?,
            _ => {
                return Err(ParseErr::new(
                    self.pos,
                    "invalid expression; expected literal, identifier, `(`, `[`, or `{`",
                ));
            }
        };

        // Check for postfix traversal operators (`.attr`, `.0`, `.*`, `[idx]`, `[*]`).
        let cp = self.pos;
        self.skip_ws_or_sp(*nl)?;
        let starts_traversal = match self.peek_byte() {
            Some(b'.') => self.peek_byte_at(1) != Some(b'.'),
            Some(b'[') => true,
            _ => false,
        };
        if !starts_traversal {
            self.pos = cp;
            return Ok(term);
        }

        let mut ops: SmallVec<[TraversalOpNode; 4]> = SmallVec::new();
        loop {
            let op = self.parse_traversal_op()?;
            ops.push(op);

            let next_cp = self.pos;
            self.skip_ws_or_sp(*nl)?;
            let more = match self.peek_byte() {
                Some(b'.') => self.peek_byte_at(1) != Some(b'.'),
                Some(b'[') => true,
                _ => false,
            };
            if !more {
                self.pos = next_cp;
                break;
            }
        }

        let end = self.pos;
        let ops_range = self
            .arena
            .push_traversal_ops(&ops)
            .map_err(|_| ParseErr::new(term.outer_start, "traversal op table capacity exceeded"))?;
        let id = self.push_expr(
            ExprNode {
                kind: ExprKind::Traversal {
                    root: term.id,
                    ops: ops_range,
                },
                span: self.span(term.outer_start, end),
            },
            term.outer_start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: term.outer_start,
            outer_end: end,
            var_form: VarForm::General,
        })
    }

    fn parse_traversal_op(&mut self) -> Result<TraversalOpNode, ParseErr> {
        let op_start = self.pos;
        match self.peek_byte() {
            Some(b'.') => {
                self.pos = self.pos.saturating_add(1);
                self.skip_ws()?;
                let kind = match self.peek_byte() {
                    Some(b'*') => {
                        self.pos = self.pos.saturating_add(1);
                        TraversalOpKind::Splat
                    }
                    Some(b'0'..=b'9') => {
                        let d_start = self.pos;
                        while let Some(b'0'..=b'9') = self.peek_byte() {
                            self.pos = self.pos.saturating_add(1);
                        }
                        let raw = self.src.get(d_start..self.pos).unwrap_or("");
                        let idx = raw.parse::<u64>().map_err(|_| {
                            ParseErr::new(d_start, "legacy tuple index exceeds u64::MAX")
                        })?;
                        TraversalOpKind::LegacyIndex(idx)
                    }
                    Some(_) if self.peek_is_id_start() => {
                        let (ident, is, _) = self.parse_ident_str()?;
                        TraversalOpKind::GetAttr(self.intern(ident, is)?)
                    }
                    _ => {
                        return Err(ParseErr::new(
                            self.pos,
                            "invalid traversal operator; expected `*`, identifier, or unsigned integer",
                        ));
                    }
                };
                Ok(TraversalOpNode {
                    kind,
                    span: self.span(op_start, self.pos),
                })
            }
            Some(b'[') => {
                self.pos = self.pos.saturating_add(1);
                self.skip_ws()?;
                let kind = if self.peek_byte() == Some(b'*') {
                    self.pos = self.pos.saturating_add(1);
                    TraversalOpKind::Splat
                } else {
                    let idx_expr = self.parse_expr_nested(Newlines::Allow)?;
                    TraversalOpKind::Index(idx_expr.id)
                };
                self.skip_ws()?;
                if self.peek_byte() != Some(b']') {
                    return Err(ParseErr::new(self.pos, "expected `]` in index traversal"));
                }
                self.pos = self.pos.saturating_add(1);
                Ok(TraversalOpNode {
                    kind,
                    span: self.span(op_start, self.pos),
                })
            }
            _ => Err(ParseErr::new(self.pos, "expected traversal operator")),
        }
    }

    // ------------------------------------------------------------------------
    // Numbers & Unary Operators (ZERO IEEE-754 floats!)
    // ------------------------------------------------------------------------

    fn scan_unsigned_number(&mut self) -> Result<(NumberKind, usize, usize), ParseErr> {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek_byte() {
            self.pos = self.pos.saturating_add(1);
        }
        if self.pos == start {
            return Err(ParseErr::new(start, "expected digit"));
        }

        let mut is_float = false;
        if self.peek_byte() == Some(b'.')
            && self.peek_byte_at(1).is_some_and(|b| b.is_ascii_digit())
        {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            while let Some(b'0'..=b'9') = self.peek_byte() {
                self.pos = self.pos.saturating_add(1);
            }
        }
        if matches!(self.peek_byte(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if matches!(self.peek_byte(), Some(b'+' | b'-')) {
                self.pos = self.pos.saturating_add(1);
            }
            let exp_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek_byte() {
                self.pos = self.pos.saturating_add(1);
            }
            if self.pos == exp_start {
                return Err(ParseErr::new(self.pos, "expected digit in exponent"));
            }
        }

        let end = self.pos;
        let raw = self.src.get(start..end).unwrap_or("");
        if is_float {
            if !decimal_float_fits_f64_without_floats(raw) {
                return Err(ParseErr::new(start, "float literal overflows finite range"));
            }
            Ok((NumberKind::Float, start, end))
        } else {
            let value = raw
                .parse::<u64>()
                .map_err(|_| ParseErr::new(start, "integer literal exceeds u64::MAX"))?;
            Ok((NumberKind::Int(value), start, end))
        }
    }

    fn parse_positive_number(&mut self) -> Result<ParsedExpr, ParseErr> {
        let (kind, start, end) = self.scan_unsigned_number()?;
        let raw_str = self.src.get(start..end).unwrap_or("");
        let raw = self.intern(raw_str, start)?;
        let span = self.span(start, end);
        let expr_kind = match kind {
            NumberKind::Int(value) => ExprKind::Int { value, raw },
            NumberKind::Float => ExprKind::Float { raw },
        };
        let id = self.push_expr(
            ExprNode {
                kind: expr_kind,
                span,
            },
            start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: start,
            outer_end: end,
            var_form: VarForm::General,
        })
    }

    fn parse_neg_number_or_unary(&mut self, nl: Newlines) -> Result<ParsedExpr, ParseErr> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume `-`
        self.skip_sp()?;

        if self.peek_byte().is_some_and(|b| b.is_ascii_digit()) {
            let num_start = self.pos;
            let (kind, _, end) = self.scan_unsigned_number()?;
            let raw_str = self.src.get(start..end).unwrap_or("");
            let raw = self.intern(raw_str, start)?;
            let span = self.span(start, end);
            let expr_kind = match kind {
                NumberKind::Float => ExprKind::Float { raw },
                NumberKind::Int(mag) => {
                    let adjacent = num_start == start.saturating_add(1);
                    if adjacent {
                        let inner = self.push_expr(
                            ExprNode {
                                kind: ExprKind::Int { value: mag, raw },
                                span,
                            },
                            start,
                        )?;
                        ExprKind::Unary {
                            op: UnaryOpKind::Neg,
                            expr: inner,
                        }
                    } else if mag == 0 {
                        ExprKind::Int { value: 0, raw }
                    } else if mag <= i64::MIN.unsigned_abs() {
                        let inner = self.push_expr(
                            ExprNode {
                                kind: ExprKind::Int { value: mag, raw },
                                span,
                            },
                            start,
                        )?;
                        ExprKind::Unary {
                            op: UnaryOpKind::Neg,
                            expr: inner,
                        }
                    } else {
                        ExprKind::Float { raw }
                    }
                }
            };
            let id = self.push_expr(
                ExprNode {
                    kind: expr_kind,
                    span,
                },
                start,
            )?;
            return Ok(ParsedExpr {
                id,
                outer_start: start,
                outer_end: end,
                var_form: VarForm::General,
            });
        }

        // General unary `-` operator.
        let operand = self.enter_nested(|p| {
            let mut inner_nl = nl;
            p.parse_expr_term(&mut inner_nl)
        })?;
        let end = operand.outer_end;
        let id = self.push_expr(
            ExprNode {
                kind: ExprKind::Unary {
                    op: UnaryOpKind::Neg,
                    expr: operand.id,
                },
                span: self.span(start, end),
            },
            start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: start,
            outer_end: end,
            var_form: VarForm::General,
        })
    }

    fn parse_unary_not(&mut self, nl: Newlines) -> Result<ParsedExpr, ParseErr> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume `!`
        self.skip_sp()?;
        let operand = self.enter_nested(|p| {
            let mut inner_nl = nl;
            p.parse_expr_term(&mut inner_nl)
        })?;
        let end = operand.outer_end;
        let id = self.push_expr(
            ExprNode {
                kind: ExprKind::Unary {
                    op: UnaryOpKind::Not,
                    expr: operand.id,
                },
                span: self.span(start, end),
            },
            start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: start,
            outer_end: end,
            var_form: VarForm::General,
        })
    }

    fn parse_parenthesis(&mut self) -> Result<ParsedExpr, ParseErr> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume `(`
        self.skip_ws()?;
        let inner = self.parse_expr_nested(Newlines::Allow)?;
        self.skip_ws()?;
        if self.peek_byte() != Some(b')') {
            return Err(ParseErr::new(
                self.pos,
                "expected `)` to close parenthesized expression",
            ));
        }
        self.pos = self.pos.saturating_add(1);
        // Unwrap `Parenthesis` node while preserving outer `( ... )` span for enclosing
        // `Traversal`, `Binary`, and `ObjectKey` nodes!
        Ok(ParsedExpr {
            id: inner.id,
            outer_start: start,
            outer_end: self.pos,
            var_form: VarForm::General,
        })
    }

    // ------------------------------------------------------------------------
    // Identifiers, Keywords, and Function Calls (`ns::fn(args...)`)
    // ------------------------------------------------------------------------

    #[expect(
        clippy::too_many_lines,
        reason = "handles keywords, variables, multi-segment namespaces, and argument calls in one pass"
    )]
    fn parse_ident_or_func_call(&mut self, nl: &mut Newlines) -> Result<ParsedExpr, ParseErr> {
        let (first_ident, first_start, first_end) = self.parse_ident_str()?;
        let after_ident = self.pos;
        self.skip_ws_or_sp(*nl)?;

        let is_namespace = self.starts_with_bytes(b"::");
        let is_call = self.peek_byte() == Some(b'(');
        if !is_namespace && !is_call {
            self.pos = after_ident;
            let kind = match first_ident {
                "null" => ExprKind::Null,
                "true" => ExprKind::Bool(true),
                "false" => ExprKind::Bool(false),
                var => ExprKind::Var(self.intern(var, first_start)?),
            };
            let var_form = if matches!(kind, ExprKind::Var(_)) {
                VarForm::BareVar
            } else {
                VarForm::General
            };
            let id = self.push_expr(
                ExprNode {
                    kind,
                    span: self.span(first_start, first_end),
                },
                first_start,
            )?;
            return Ok(ParsedExpr {
                id,
                outer_start: first_start,
                outer_end: first_end,
                var_form,
            });
        }

        // Track namespace segments explicitly via consumed `::` tokens (never by scanning trivia!).
        let mut segments: SmallVec<[(&'src str, usize, usize); 2]> = SmallVec::new();
        while self.starts_with_bytes(b"::") {
            self.pos = self.pos.saturating_add(2);
            self.skip_ws_or_sp(*nl)?;
            let seg = self.parse_ident_str()?;
            segments.push(seg);
            self.skip_ws_or_sp(*nl)?;
        }

        if self.peek_byte() != Some(b'(') {
            return Err(ParseErr::new(
                self.pos,
                "expected `(` for function call arguments",
            ));
        }
        *nl = Newlines::Allow;

        // Parse argument list `(arg0, arg1, ...)` before building the `FuncCall` node so we have
        // the exact full `call_span` for any `E1210` / `E3004` diagnostics.
        let (arg_ids, expand_final) = self.parse_func_args()?;
        let call_end = self.pos;
        let call_span = self.span(first_start, call_end);

        let (ns, name_str, name_start, name_end) =
            if let Some(&(last_str, ls, le)) = segments.last() {
                let extra_ns_count = segments.len().saturating_sub(1);
                if extra_ns_count == 0 {
                    (
                        Some(self.intern(first_ident, first_start)?),
                        last_str,
                        ls,
                        le,
                    )
                } else {
                    let mut path = String::from(first_ident);
                    for &(seg, _, _) in segments.get(..extra_ns_count).unwrap_or(&[]) {
                        path.push_str("::");
                        path.push_str(seg);
                    }
                    self.diagnostics
                        .push(multi_segment_namespace_diag(&path, last_str, call_span));
                    (Some(self.intern(&path, first_start)?), last_str, ls, le)
                }
            } else {
                (None, first_ident, first_start, first_end)
            };

        let name = self.intern(name_str, name_start)?;
        let name_span = self.span(name_start, name_end);
        if expand_final {
            self.diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "variadic argument expansion (`...`) in call `{name_str}(...)` is not supported"
                    ),
                )
                .with_span(call_span),
            );
        }
        let args = self
            .arena
            .push_expr_list(&arg_ids)
            .map_err(|_| ParseErr::new(first_start, "expression list capacity exceeded"))?;
        let id = self.push_expr(
            ExprNode {
                kind: ExprKind::FuncCall {
                    ns,
                    name,
                    name_span,
                    args,
                },
                span: call_span,
            },
            first_start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: first_start,
            outer_end: call_end,
            var_form: VarForm::General,
        })
    }

    fn parse_func_args(&mut self) -> Result<(SmallVec<[ExprId; 4]>, bool), ParseErr> {
        self.pos = self.pos.saturating_add(1); // consume `(`
        self.skip_ws()?;
        let mut arg_ids: SmallVec<[ExprId; 4]> = SmallVec::new();
        let mut expand_final = false;

        if self.peek_byte() == Some(b')') {
            self.pos = self.pos.saturating_add(1);
            return Ok((arg_ids, false));
        }

        loop {
            if matches!(self.peek_byte(), Some(b',' | b'.' | b')')) {
                return Err(ParseErr::new(
                    self.pos,
                    "expected argument expression in function call",
                ));
            }
            let arg = self.parse_expr_nested(Newlines::Allow)?;
            arg_ids.push(arg.id);
            self.skip_ws()?;
            match self.peek_byte() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                    self.skip_ws()?;
                    if self.peek_byte() == Some(b')') {
                        self.pos = self.pos.saturating_add(1);
                        break;
                    }
                }
                Some(b'.') => {
                    if !self.starts_with_bytes(b"...") {
                        return Err(ParseErr::new(
                            self.pos,
                            "expected `...` expansion or `)` in function call",
                        ));
                    }
                    self.pos = self.pos.saturating_add(3);
                    expand_final = true;
                    self.skip_ws()?;
                    if self.peek_byte() != Some(b')') {
                        return Err(ParseErr::new(
                            self.pos,
                            "expected `)` after `...` expansion in function call",
                        ));
                    }
                    self.pos = self.pos.saturating_add(1);
                    break;
                }
                Some(b')') => {
                    self.pos = self.pos.saturating_add(1);
                    break;
                }
                _ => {
                    return Err(ParseErr::new(
                        self.pos,
                        "expected `,` or `)` in function call",
                    ));
                }
            }
        }

        Ok((arg_ids, expand_final))
    }

    // ------------------------------------------------------------------------
    // Arrays, Objects, and `for` Comprehensions
    // ------------------------------------------------------------------------

    fn peek_starts_for_expr(&mut self) -> Result<bool, ParseErr> {
        let cp = self.pos;
        self.skip_ws()?;
        let is_for = self.starts_with_bytes(b"for")
            && matches!(
                self.peek_byte_at(3),
                Some(b' ' | b'\t' | b'#' | b'/' | b'\n')
            );
        self.pos = cp;
        Ok(is_for)
    }

    fn parse_array_or_for_list(&mut self) -> Result<ParsedExpr, ParseErr> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume `[`
        if self.peek_starts_for_expr()? {
            return self.parse_for_list_body(start);
        }

        self.skip_ws()?;
        let mut ids: SmallVec<[ExprId; 8]> = SmallVec::new();
        if self.peek_byte() != Some(b']') {
            loop {
                let item = self.parse_expr_nested(Newlines::Allow)?;
                ids.push(item.id);
                self.skip_ws()?;
                if self.peek_byte() == Some(b',') {
                    self.pos = self.pos.saturating_add(1);
                    self.skip_ws()?;
                    if self.peek_byte() == Some(b']') {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        if self.peek_byte() != Some(b']') {
            return Err(ParseErr::new(self.pos, "expected `]` to close array"));
        }
        self.pos = self.pos.saturating_add(1);
        let end = self.pos;
        let range = self
            .arena
            .push_expr_list(&ids)
            .map_err(|_| ParseErr::new(start, "array arena capacity exceeded"))?;
        let id = self.push_expr(
            ExprNode {
                kind: ExprKind::Array(range),
                span: self.span(start, end),
            },
            start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: start,
            outer_end: end,
            var_form: VarForm::General,
        })
    }

    fn parse_for_intro(
        &mut self,
    ) -> Result<(Option<hpm_domain::Sym>, hpm_domain::Sym, ExprId), ParseErr> {
        self.skip_ws()?;
        if !self.starts_with_bytes(b"for") {
            return Err(ParseErr::new(self.pos, "expected `for`"));
        }
        self.pos = self.pos.saturating_add(3);
        self.skip_ws()?;
        let (first, fs, _) = self.parse_ident_str()?;
        self.skip_ws()?;
        let (key_var, value_var) = if self.peek_byte() == Some(b',') {
            self.pos = self.pos.saturating_add(1);
            self.skip_ws()?;
            let (second, ss, _) = self.parse_ident_str()?;
            self.skip_ws()?;
            (Some(self.intern(first, fs)?), self.intern(second, ss)?)
        } else {
            (None, self.intern(first, fs)?)
        };
        if !self.starts_with_bytes(b"in") {
            return Err(ParseErr::new(self.pos, "expected `in` in `for` expression"));
        }
        self.pos = self.pos.saturating_add(2);
        self.skip_ws()?;
        let collection = self.parse_expr_nested(Newlines::Forbid)?;
        self.skip_ws()?;
        if self.peek_byte() != Some(b':') {
            return Err(ParseErr::new(self.pos, "expected `:` in `for` expression"));
        }
        self.pos = self.pos.saturating_add(1);
        Ok((key_var, value_var, collection.id))
    }

    fn parse_optional_for_cond(&mut self) -> Result<Option<ExprId>, ParseErr> {
        let cp = self.pos;
        self.skip_ws()?;
        if self.starts_with_bytes(b"if") {
            self.pos = self.pos.saturating_add(2);
            self.skip_ws()?;
            let cond = self.parse_expr_nested(Newlines::Allow)?;
            self.skip_ws()?;
            Ok(Some(cond.id))
        } else {
            self.pos = cp;
            Ok(None)
        }
    }

    fn parse_for_list_body(&mut self, start: usize) -> Result<ParsedExpr, ParseErr> {
        let (key_var, value_var, collection) = self.parse_for_intro()?;
        self.skip_ws()?;
        let value_expr = self.parse_expr_nested(Newlines::Allow)?;
        self.skip_ws()?;
        let cond = self.parse_optional_for_cond()?;
        if self.peek_byte() != Some(b']') {
            return Err(ParseErr::new(
                self.pos,
                "expected `]` to close `for` list expression",
            ));
        }
        self.pos = self.pos.saturating_add(1);
        let end = self.pos;
        let id = self.push_expr(
            ExprNode {
                kind: ExprKind::ForExpr {
                    key_var,
                    value_var,
                    collection,
                    key_expr: None,
                    value_expr: value_expr.id,
                    cond,
                },
                span: self.span(start, end),
            },
            start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: start,
            outer_end: end,
            var_form: VarForm::General,
        })
    }

    fn parse_object_or_for_object(&mut self, nl: &mut Newlines) -> Result<ParsedExpr, ParseErr> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume `{`
        if self.peek_starts_for_expr()? {
            *nl = Newlines::Allow;
            return self.parse_for_object_body(start);
        }

        let mut entries: SmallVec<[ObjectEntry; 8]> = SmallVec::new();
        loop {
            self.skip_ws()?;
            if self.peek_byte() == Some(b'}') {
                self.pos = self.pos.saturating_add(1);
                break;
            }
            let key_start = self.pos;
            let (key, key_span) = self.parse_object_key()?;
            if entries
                .iter()
                .any(|existing| object_keys_eq(self.arena, existing.key, key))
            {
                return Err(ParseErr::new(
                    key_start,
                    "invalid object item; expected unique object key; found redefined object key",
                ));
            }

            if !matches!(self.peek_byte(), Some(b'=' | b':')) {
                return Err(ParseErr::new(
                    self.pos,
                    "invalid object value assignment; expected `=` or `:`",
                ));
            }
            self.pos = self.pos.saturating_add(1);
            self.skip_sp()?;
            let value = self.parse_expr_nested(Newlines::Forbid)?;
            self.skip_sp()?;

            entries.push(ObjectEntry {
                key,
                key_span,
                value: value.id,
            });

            match self.peek_byte() {
                Some(b'}') => {
                    self.pos = self.pos.saturating_add(1);
                    break;
                }
                Some(b',' | b'\n') => {
                    self.pos = self.pos.saturating_add(1);
                }
                Some(b'\r') if self.peek_byte_at(1) == Some(b'\n') => {
                    self.pos = self.pos.saturating_add(2);
                }
                Some(b'#' | b'/') if self.try_skip_line_comment() => {
                    if !self.try_consume_line_ending() {
                        return Err(ParseErr::new(
                            self.pos,
                            "expected newline after comment inside object",
                        ));
                    }
                }
                _ => {
                    return Err(ParseErr::new(
                        self.pos,
                        "invalid object item; expected `}`, `,`, or newline",
                    ));
                }
            }
        }

        let end = self.pos;
        let range = self
            .arena
            .push_object_entries(&entries)
            .map_err(|_| ParseErr::new(start, "object entry arena capacity exceeded"))?;
        let id = self.push_expr(
            ExprNode {
                kind: ExprKind::Object(range),
                span: self.span(start, end),
            },
            start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: start,
            outer_end: end,
            var_form: VarForm::General,
        })
    }

    fn parse_object_key(&mut self) -> Result<(ObjectKeyKind, SourceSpan), ParseErr> {
        // Fast path for bare identifier keys (`foo = ...` / `foo : ...`): avoids allocating a
        // temporary `ExprKind::Var` node in the expression arena.
        if self.peek_is_id_start() {
            let cp = self.pos;
            if let Ok((ident, ks, ke)) = self.parse_ident_str()
                && !matches!(ident, "null" | "true" | "false")
            {
                self.skip_sp()?;
                let is_single_eq =
                    self.peek_byte() == Some(b'=') && self.peek_byte_at(1) != Some(b'=');
                let is_single_colon =
                    self.peek_byte() == Some(b':') && self.peek_byte_at(1) != Some(b':');
                if is_single_eq || is_single_colon {
                    let sym = self.intern(ident, ks)?;
                    return Ok((ObjectKeyKind::Ident(sym), self.span(ks, ke)));
                }
            }
            self.pos = cp;
        }

        let key_expr = self.parse_expr_nested(Newlines::Forbid)?;
        self.skip_sp()?;
        let key_span = self.span(key_expr.outer_start, key_expr.outer_end);
        let key = if key_expr.var_form == VarForm::BareVar
            && let Some(ExprNode {
                kind: ExprKind::Var(sym),
                ..
            }) = self.arena.get_expr(key_expr.id)
        {
            ObjectKeyKind::Ident(*sym)
        } else {
            ObjectKeyKind::Expr(key_expr.id)
        };
        Ok((key, key_span))
    }

    fn parse_for_object_body(&mut self, start: usize) -> Result<ParsedExpr, ParseErr> {
        let (key_var, value_var, collection) = self.parse_for_intro()?;
        self.skip_ws()?;
        let key_expr = self.parse_expr_nested(Newlines::Forbid)?;
        self.skip_ws()?;
        if !self.starts_with_bytes(b"=>") {
            return Err(ParseErr::new(
                self.pos,
                "expected `=>` in `for` object expression",
            ));
        }
        self.pos = self.pos.saturating_add(2);
        self.skip_ws()?;
        let value_expr = self.parse_expr_nested(Newlines::Forbid)?;
        self.skip_ws()?;
        let grouping = if self.starts_with_bytes(b"...") {
            self.pos = self.pos.saturating_add(3);
            self.skip_ws()?;
            true
        } else {
            false
        };
        let cond = self.parse_optional_for_cond()?;
        if self.peek_byte() != Some(b'}') {
            return Err(ParseErr::new(
                self.pos,
                "expected `}` to close `for` object expression",
            ));
        }
        self.pos = self.pos.saturating_add(1);
        let end = self.pos;
        let span = self.span(start, end);
        if grouping {
            self.diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`for` comprehension grouping mode (`...`) is not supported",
                )
                .with_span(span),
            );
        }
        let id = self.push_expr(
            ExprNode {
                kind: ExprKind::ForExpr {
                    key_var,
                    value_var,
                    collection,
                    key_expr: Some(key_expr.id),
                    value_expr: value_expr.id,
                    cond,
                },
                span,
            },
            start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: start,
            outer_end: end,
            var_form: VarForm::General,
        })
    }

    // ------------------------------------------------------------------------
    // Quoted Strings, String Templates, Directives, and Heredocs
    // ------------------------------------------------------------------------

    /// Parses a plain quoted string (used for block labels — rejects `${` and `%{` templates).
    fn parse_plain_quoted_string(&mut self) -> Result<(Cow<'src, str>, usize, usize), ParseErr> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume `"`
        let inner_start = self.pos;

        // Zero-alloc fast path: no escapes and no `$` / `%` template markers.
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                let slice = self.src.get(inner_start..self.pos).unwrap_or("");
                self.pos = self.pos.saturating_add(1);
                return Ok((Cow::Borrowed(slice), start, self.pos));
            }
            if matches!(b, b'\\' | b'$' | b'%') {
                break;
            }
            self.pos = self.pos.saturating_add(1);
        }

        // Slow path: escapes or `$`/`%` present.
        self.pos = inner_start;
        let text = self.scan_quoted_literal_fragment()?;
        if self.peek_byte() != Some(b'"') {
            return Err(ParseErr::new(
                self.pos,
                "expected closing `\"` in string literal",
            ));
        }
        self.pos = self.pos.saturating_add(1);
        Ok((text, start, self.pos))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "combines zero-alloc plain-string fast path with full string-template parsing"
    )]
    fn parse_string_or_template(&mut self) -> Result<ParsedExpr, ParseErr> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume `"`
        let inner_start = self.pos;

        // Zero-alloc fast path for plain strings without escapes or template markers.
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                let slice = self.src.get(inner_start..self.pos).unwrap_or("");
                self.pos = self.pos.saturating_add(1);
                let sym = self.intern(slice, start)?;
                let end = self.pos;
                let id = self.push_expr(
                    ExprNode {
                        kind: ExprKind::String(sym),
                        span: self.span(start, end),
                    },
                    start,
                )?;
                return Ok(ParsedExpr {
                    id,
                    outer_start: start,
                    outer_end: end,
                    var_form: VarForm::General,
                });
            }
            if matches!(b, b'\\' | b'$' | b'%') {
                break;
            }
            self.pos = self.pos.saturating_add(1);
        }

        // General path: scan first literal fragment (may be empty if string starts with `${`/`%{`).
        self.pos = inner_start;
        let first_lit = self.scan_quoted_literal_fragment()?;
        let first_end = self.pos;

        if self.peek_byte() == Some(b'"') {
            self.pos = self.pos.saturating_add(1);
            let sym = self.intern(first_lit.as_ref(), start)?;
            let end = self.pos;
            let id = self.push_expr(
                ExprNode {
                    kind: ExprKind::String(sym),
                    span: self.span(start, end),
                },
                start,
            )?;
            return Ok(ParsedExpr {
                id,
                outer_start: start,
                outer_end: end,
                var_form: VarForm::General,
            });
        }

        // String template (`${...}` and/or `%{...}`).
        let mut parts: SmallVec<[ExprId; 4]> = SmallVec::new();
        let mut first_directive: Option<(usize, usize)> = None;

        if first_end > inner_start {
            let sym = self.intern(first_lit.as_ref(), inner_start)?;
            let lit_id = self.push_expr(
                ExprNode {
                    kind: ExprKind::String(sym),
                    span: self.span(inner_start, first_end),
                },
                inner_start,
            )?;
            parts.push(lit_id);
        }

        loop {
            if self.peek_byte() == Some(b'"') {
                self.pos = self.pos.saturating_add(1);
                break;
            }
            if self.pos >= self.bytes.len() {
                return Err(ParseErr::new(start, "unterminated string template"));
            }
            if self.starts_with_bytes(b"${") {
                let expr = self.parse_interpolation()?;
                if first_directive.is_none() {
                    parts.push(expr.id);
                }
            } else if self.starts_with_bytes(b"%{") {
                let dir_start = self.pos;
                self.parse_directive()?;
                let dir_end = self.pos;
                if first_directive.is_none() {
                    first_directive = Some((dir_start, dir_end));
                }
            } else {
                let frag_start = self.pos;
                let frag = self.scan_quoted_literal_fragment()?;
                let frag_end = self.pos;
                if frag_end == frag_start {
                    return Err(ParseErr::new(self.pos, "unterminated string template"));
                }
                if first_directive.is_none() {
                    let sym = self.intern(frag.as_ref(), frag_start)?;
                    let lit_id = self.push_expr(
                        ExprNode {
                            kind: ExprKind::String(sym),
                            span: self.span(frag_start, frag_end),
                        },
                        frag_start,
                    )?;
                    parts.push(lit_id);
                }
            }
        }

        let end = self.pos;
        let kind = if let Some((ds, de)) = first_directive {
            self.diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "HCL template directives (`%{if ...}` / `%{for ...}`) are not supported",
                )
                .with_span(self.span(ds, de)),
            );
            ExprKind::TemplateString(self.intern("", start)?)
        } else {
            let range = self
                .arena
                .push_expr_list(&parts)
                .map_err(|_| ParseErr::new(start, "template parts arena capacity exceeded"))?;
            ExprKind::TemplateParts(range)
        };
        let id = self.push_expr(
            ExprNode {
                kind,
                span: self.span(start, end),
            },
            start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: start,
            outer_end: end,
            var_form: VarForm::General,
        })
    }

    /// Scans a contiguous literal fragment inside a quoted string, stopping before `"`, `${`, or
    /// `%{`, unescaping `\` escapes and `$${`/`%%{` markers with a zero-alloc `Cow::Borrowed`
    /// fast path when no unescaping is needed.
    fn scan_quoted_literal_fragment(&mut self) -> Result<Cow<'src, str>, ParseErr> {
        let frag_start = self.pos;
        let mut owned: Option<String> = None;
        let mut chunk_start = self.pos;

        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                break;
            }
            if b == b'$' {
                if self.starts_with_bytes(b"$${") {
                    let buf = owned.get_or_insert_with(|| {
                        String::from(self.src.get(frag_start..chunk_start).unwrap_or(""))
                    });
                    if let Some(s) = self.src.get(chunk_start..self.pos) {
                        buf.push_str(s);
                    }
                    buf.push_str("${");
                    self.pos = self.pos.saturating_add(3);
                    chunk_start = self.pos;
                    continue;
                }
                if self.peek_byte_at(1) == Some(b'{') {
                    break;
                }
                self.pos = self.pos.saturating_add(1);
                continue;
            }
            if b == b'%' {
                if self.starts_with_bytes(b"%%{") {
                    let buf = owned.get_or_insert_with(|| {
                        String::from(self.src.get(frag_start..chunk_start).unwrap_or(""))
                    });
                    if let Some(s) = self.src.get(chunk_start..self.pos) {
                        buf.push_str(s);
                    }
                    buf.push_str("%{");
                    self.pos = self.pos.saturating_add(3);
                    chunk_start = self.pos;
                    continue;
                }
                if self.peek_byte_at(1) == Some(b'{') {
                    break;
                }
                self.pos = self.pos.saturating_add(1);
                continue;
            }
            if b == b'\\' {
                let buf = owned.get_or_insert_with(|| {
                    String::from(self.src.get(frag_start..chunk_start).unwrap_or(""))
                });
                if let Some(s) = self.src.get(chunk_start..self.pos) {
                    buf.push_str(s);
                }
                let ch = self.parse_escape_char()?;
                buf.push(ch);
                chunk_start = self.pos;
                continue;
            }
            self.pos = self.pos.saturating_add(1);
        }

        if let Some(mut buf) = owned {
            if let Some(s) = self.src.get(chunk_start..self.pos) {
                buf.push_str(s);
            }
            Ok(Cow::Owned(buf))
        } else {
            Ok(Cow::Borrowed(
                self.src.get(frag_start..self.pos).unwrap_or(""),
            ))
        }
    }

    fn parse_escape_char(&mut self) -> Result<char, ParseErr> {
        let esc_start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume `\`
        let Some(&code) = self.bytes.get(self.pos) else {
            return Err(ParseErr::new(esc_start, "unterminated escape sequence"));
        };
        self.pos = self.pos.saturating_add(1);
        match code {
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'\\' => Ok('\\'),
            b'"' => Ok('"'),
            b'/' => Ok('/'),
            b'b' => Ok(char::from(8u8)),
            b'f' => Ok(char::from(12u8)),
            b'u' => self.parse_unicode_hex_escape(4),
            b'U' => self.parse_unicode_hex_escape(8),
            _ => Err(ParseErr::new(esc_start, "invalid escape sequence")),
        }
    }

    fn parse_unicode_hex_escape(&mut self, digits: usize) -> Result<char, ParseErr> {
        let hex_start = self.pos;
        let hex_end = hex_start.saturating_add(digits);
        let Some(hex) = self.src.get(hex_start..hex_end) else {
            return Err(ParseErr::new(hex_start, "invalid unicode hex escape"));
        };
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ParseErr::new(hex_start, "invalid unicode hex escape"));
        }
        let code = u32::from_str_radix(hex, 16)
            .map_err(|_| ParseErr::new(hex_start, "invalid unicode hex escape"))?;
        let ch = char::from_u32(code)
            .ok_or_else(|| ParseErr::new(hex_start, "invalid unicode scalar in escape"))?;
        self.pos = hex_end;
        Ok(ch)
    }

    fn parse_interpolation(&mut self) -> Result<ParsedExpr, ParseErr> {
        self.pos = self.pos.saturating_add(2); // consume `${`
        if self.peek_byte() == Some(b'~') {
            self.pos = self.pos.saturating_add(1);
        }
        self.skip_ws()?;
        let expr = self.parse_expr_nested(Newlines::Allow)?;
        self.skip_ws()?;
        if self.peek_byte() == Some(b'~') {
            self.pos = self.pos.saturating_add(1);
        }
        if self.peek_byte() != Some(b'}') {
            return Err(ParseErr::new(
                self.pos,
                "expected `}` to close template interpolation",
            ));
        }
        self.pos = self.pos.saturating_add(1);
        Ok(expr)
    }

    fn parse_directive(&mut self) -> Result<(), ParseErr> {
        let cp = self.pos;
        self.pos = self.pos.saturating_add(2); // consume `%{`
        if self.peek_byte() == Some(b'~') {
            self.pos = self.pos.saturating_add(1);
        }
        self.skip_ws()?;
        if self.starts_with_bytes(b"if") {
            self.pos = self.pos.saturating_add(2);
            self.skip_ws()?;
            let _cond = self.parse_expr_nested(Newlines::Forbid)?;
            self.skip_ws()?;
            self.consume_control_close()?;
            self.enter_nested(Self::parse_directive_template_body)?;
            if self.try_consume_directive_keyword(b"else")? {
                self.enter_nested(Self::parse_directive_template_body)?;
            }
            if !self.try_consume_directive_keyword(b"endif")? {
                return Err(ParseErr::new(
                    self.pos,
                    "expected `%{endif}` to close `%{if}` directive",
                ));
            }
            Ok(())
        } else if self.starts_with_bytes(b"for") {
            self.pos = self.pos.saturating_add(3);
            self.skip_ws()?;
            let _first = self.parse_ident_str()?;
            self.skip_ws()?;
            if self.peek_byte() == Some(b',') {
                self.pos = self.pos.saturating_add(1);
                self.skip_ws()?;
                let _second = self.parse_ident_str()?;
                self.skip_ws()?;
            }
            if !self.starts_with_bytes(b"in") {
                return Err(ParseErr::new(
                    self.pos,
                    "expected `in` in `%{for}` directive",
                ));
            }
            self.pos = self.pos.saturating_add(2);
            self.skip_ws()?;
            let _coll = self.parse_expr_nested(Newlines::Forbid)?;
            self.skip_ws()?;
            self.consume_control_close()?;
            self.enter_nested(Self::parse_directive_template_body)?;
            if !self.try_consume_directive_keyword(b"endfor")? {
                return Err(ParseErr::new(
                    self.pos,
                    "expected `%{endfor}` to close `%{for}` directive",
                ));
            }
            Ok(())
        } else {
            self.pos = cp;
            Err(ParseErr::new(
                cp,
                "invalid template directive; expected `if` or `for`",
            ))
        }
    }

    fn consume_control_close(&mut self) -> Result<(), ParseErr> {
        if self.peek_byte() == Some(b'~') {
            self.pos = self.pos.saturating_add(1);
        }
        if self.peek_byte() != Some(b'}') {
            return Err(ParseErr::new(
                self.pos,
                "expected `}` to close template directive",
            ));
        }
        self.pos = self.pos.saturating_add(1);
        Ok(())
    }

    fn try_consume_directive_keyword(&mut self, kw: &[u8]) -> Result<bool, ParseErr> {
        let cp = self.pos;
        if !self.starts_with_bytes(b"%{") {
            return Ok(false);
        }
        self.pos = self.pos.saturating_add(2);
        if self.peek_byte() == Some(b'~') {
            self.pos = self.pos.saturating_add(1);
        }
        self.skip_ws()?;
        if !self.starts_with_bytes(kw) {
            self.pos = cp;
            return Ok(false);
        }
        self.pos = self.pos.saturating_add(kw.len());
        self.skip_ws()?;
        self.consume_control_close()?;
        Ok(true)
    }

    fn peek_directive_closer(&mut self) -> bool {
        let cp = self.pos;
        if !self.starts_with_bytes(b"%{") {
            return false;
        }
        self.pos = self.pos.saturating_add(2);
        if self.peek_byte() == Some(b'~') {
            self.pos = self.pos.saturating_add(1);
        }
        let ws_ok = self.skip_ws().is_ok();
        let is_closer = ws_ok
            && (self.starts_with_bytes(b"else")
                || self.starts_with_bytes(b"endif")
                || self.starts_with_bytes(b"endfor"));
        self.pos = cp;
        is_closer
    }

    fn parse_directive_template_body(&mut self) -> Result<(), ParseErr> {
        while self.pos < self.bytes.len() {
            if self.starts_with_bytes(b"${") {
                let _ = self.parse_interpolation()?;
            } else if self.starts_with_bytes(b"%{") {
                if self.peek_directive_closer() {
                    break;
                }
                self.parse_directive()?;
            } else if self.starts_with_bytes(b"$${") || self.starts_with_bytes(b"%%{") {
                self.pos = self.pos.saturating_add(3);
            } else {
                self.pos = self.pos.saturating_add(1);
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Heredoc Templates (`<<EOF` and `<<-EOF`)
    // ------------------------------------------------------------------------

    fn parse_heredoc(&mut self) -> Result<ParsedExpr, ParseErr> {
        let start = self.pos;
        if !self.starts_with_bytes(b"<<") {
            return Err(ParseErr::new(start, "expected `<<` to start heredoc"));
        }
        self.pos = self.pos.saturating_add(2);
        let indent = if self.peek_byte() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
            HeredocIndent::Indented
        } else {
            HeredocIndent::Plain
        };
        let (delim, _, _) = self.parse_ident_str()?;
        if !self.try_consume_line_ending() {
            return Err(ParseErr::new(
                self.pos,
                "expected newline after heredoc start delimiter",
            ));
        }

        let mut elems: SmallVec<[HeredocElem<'src>; 4]> = SmallVec::new();

        // Check empty heredoc immediately followed by `[space0] delim`.
        let cp = self.pos;
        self.skip_space0();
        if self.matches_heredoc_delim_at(self.pos, delim) {
            self.pos = self.pos.saturating_add(delim.len());
            let end = self.pos;
            let sym = self.intern("", start)?;
            let id = self.push_expr(
                ExprNode {
                    kind: ExprKind::TemplateString(sym),
                    span: self.span(start, end),
                },
                start,
            )?;
            return Ok(ParsedExpr {
                id,
                outer_start: start,
                outer_end: end,
                var_form: VarForm::General,
            });
        }
        self.pos = cp;

        // Non-empty heredoc: parse elements until `(line_ending, space0, delim, !is_id_continue)`.
        loop {
            if let Some((le_end, after_delim)) = self.match_heredoc_closing_at(self.pos, delim) {
                let le_start = self.pos;
                let le_str = self.src.get(le_start..le_end).unwrap_or("\n");
                if let Some(HeredocElem::Literal { text, end, .. }) = elems.last_mut() {
                    text.to_mut().push_str(le_str);
                    *end = le_end;
                } else {
                    elems.push(HeredocElem::Literal {
                        text: Cow::Borrowed(le_str),
                        start: le_start,
                        end: le_end,
                    });
                }
                self.pos = after_delim;
                break;
            }
            if self.pos >= self.bytes.len() {
                return Err(ParseErr::new(self.pos, "expected heredoc end delimiter"));
            }
            if self.starts_with_bytes(b"${") {
                let expr = self.parse_interpolation()?;
                elems.push(HeredocElem::Interp(expr.id));
            } else if self.starts_with_bytes(b"%{") {
                let ds = self.pos;
                self.parse_directive()?;
                let de = self.pos;
                elems.push(HeredocElem::Directive { start: ds, end: de });
            } else {
                let frag_start = self.pos;
                let text = self.scan_heredoc_literal_fragment(delim);
                let frag_end = self.pos;
                elems.push(HeredocElem::Literal {
                    text,
                    start: frag_start,
                    end: frag_end,
                });
            }
        }

        if indent == HeredocIndent::Indented {
            dedent_heredoc_elems(&mut elems);
        }

        let end = self.pos;
        let kind = self.lower_heredoc_elems(start, &elems)?;
        let id = self.push_expr(
            ExprNode {
                kind,
                span: self.span(start, end),
            },
            start,
        )?;
        Ok(ParsedExpr {
            id,
            outer_start: start,
            outer_end: end,
            var_form: VarForm::General,
        })
    }

    fn matches_heredoc_delim_at(&self, pos: usize, delim: &str) -> bool {
        let delim_bytes = delim.as_bytes();
        let Some(rest) = self.bytes.get(pos..) else {
            return false;
        };
        if !rest.starts_with(delim_bytes) {
            return false;
        }
        !self.peek_is_id_continue_at(pos.saturating_add(delim_bytes.len()))
    }

    /// If `pos` starts with `(line_ending, space0, delim, !is_id_continue)`, returns
    /// `Some((line_ending_end, after_delim))`.
    fn match_heredoc_closing_at(&self, pos: usize, delim: &str) -> Option<(usize, usize)> {
        let le_end = match self.bytes.get(pos).copied() {
            Some(b'\n') => pos.saturating_add(1),
            Some(b'\r') if self.bytes.get(pos.saturating_add(1)) == Some(&b'\n') => {
                pos.saturating_add(2)
            }
            _ => return None,
        };
        let mut p = le_end;
        while let Some(b' ' | b'\t') = self.bytes.get(p).copied() {
            p = p.saturating_add(1);
        }
        if self.matches_heredoc_delim_at(p, delim) {
            Some((le_end, p.saturating_add(delim.len())))
        } else {
            None
        }
    }

    fn scan_heredoc_literal_fragment(&mut self, delim: &str) -> Cow<'src, str> {
        let frag_start = self.pos;
        let mut owned: Option<String> = None;
        let mut chunk_start = self.pos;

        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'$' {
                if self.starts_with_bytes(b"$${") {
                    let buf = owned.get_or_insert_with(|| {
                        String::from(self.src.get(frag_start..chunk_start).unwrap_or(""))
                    });
                    if let Some(s) = self.src.get(chunk_start..self.pos) {
                        buf.push_str(s);
                    }
                    buf.push_str("${");
                    self.pos = self.pos.saturating_add(3);
                    chunk_start = self.pos;
                    continue;
                }
                if self.peek_byte_at(1) == Some(b'{') {
                    break;
                }
                self.pos = self.pos.saturating_add(1);
                continue;
            }
            if b == b'%' {
                if self.starts_with_bytes(b"%%{") {
                    let buf = owned.get_or_insert_with(|| {
                        String::from(self.src.get(frag_start..chunk_start).unwrap_or(""))
                    });
                    if let Some(s) = self.src.get(chunk_start..self.pos) {
                        buf.push_str(s);
                    }
                    buf.push_str("%{");
                    self.pos = self.pos.saturating_add(3);
                    chunk_start = self.pos;
                    continue;
                }
                if self.peek_byte_at(1) == Some(b'{') {
                    break;
                }
                self.pos = self.pos.saturating_add(1);
                continue;
            }
            if (b == b'\n' || b == b'\r')
                && self.match_heredoc_closing_at(self.pos, delim).is_some()
            {
                break;
            }
            self.pos = self.pos.saturating_add(1);
        }

        if let Some(mut buf) = owned {
            if let Some(s) = self.src.get(chunk_start..self.pos) {
                buf.push_str(s);
            }
            Cow::Owned(buf)
        } else {
            Cow::Borrowed(self.src.get(frag_start..self.pos).unwrap_or(""))
        }
    }

    fn lower_heredoc_elems(
        &mut self,
        start: usize,
        elems: &[HeredocElem<'src>],
    ) -> Result<ExprKind, ParseErr> {
        let all_literals = elems
            .iter()
            .all(|e| matches!(e, HeredocElem::Literal { .. }));
        if all_literals {
            if let [HeredocElem::Literal { text, .. }] = elems {
                return Ok(ExprKind::TemplateString(self.intern(text.as_ref(), start)?));
            }
            let mut plain = String::new();
            for elem in elems {
                if let HeredocElem::Literal { text, .. } = elem {
                    plain.push_str(text.as_ref());
                }
            }
            return Ok(ExprKind::TemplateString(self.intern(&plain, start)?));
        }

        let mut parts: SmallVec<[ExprId; 4]> = SmallVec::new();
        for elem in elems {
            match elem {
                HeredocElem::Literal {
                    text,
                    start: ls,
                    end: le,
                } => {
                    let sym = self.intern(text.as_ref(), *ls)?;
                    let id = self.push_expr(
                        ExprNode {
                            kind: ExprKind::String(sym),
                            span: self.span(*ls, *le),
                        },
                        *ls,
                    )?;
                    parts.push(id);
                }
                HeredocElem::Interp(id) => parts.push(*id),
                HeredocElem::Directive { start: ds, end: de } => {
                    self.diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3004,
                            "HCL template directives (`%{if ...}` / `%{for ...}`) are not supported",
                        )
                        .with_span(self.span(*ds, *de)),
                    );
                    return Ok(ExprKind::TemplateString(self.intern("", start)?));
                }
            }
        }
        let range = self
            .arena
            .push_expr_list(&parts)
            .map_err(|_| ParseErr::new(start, "heredoc parts arena capacity exceeded"))?;
        Ok(ExprKind::TemplateParts(range))
    }
}

enum ParsedStructure {
    Block(BlockId),
    Attr(AttrId),
}

const fn binary_op_precedence(op: BinaryOpKind) -> u8 {
    match op {
        BinaryOpKind::Mul | BinaryOpKind::Div | BinaryOpKind::Mod => 6,
        BinaryOpKind::Plus | BinaryOpKind::Minus => 5,
        BinaryOpKind::LessEq
        | BinaryOpKind::GreaterEq
        | BinaryOpKind::Less
        | BinaryOpKind::Greater => 4,
        BinaryOpKind::Eq | BinaryOpKind::NotEq => 3,
        BinaryOpKind::And => 2,
        BinaryOpKind::Or => 1,
    }
}

/// Checks whether a positive decimal float lexeme (`1.0`, `1e308`, etc.) fits in finite IEEE-754
/// binary64 range using purely integer arithmetic (zero floating-point operations).
fn decimal_float_fits_f64_without_floats(raw: &str) -> bool {
    // IEEE-754 binary64 max ≈ 1.7976931348623157e308 (halfway to inf at 1.7976931348623158079e308).
    const MAX_SIG_18: &[u8; 18] = b"179769313486231580";

    let (mantissa, exp_part) = raw.find(['e', 'E']).map_or((raw, "0"), |idx| {
        (
            raw.get(..idx).unwrap_or(""),
            raw.get(idx.saturating_add(1)..).unwrap_or("0"),
        )
    });

    let (int_part, frac_part) = mantissa.find('.').map_or((mantissa, ""), |dot| {
        (
            mantissa.get(..dot).unwrap_or(""),
            mantissa.get(dot.saturating_add(1)..).unwrap_or(""),
        )
    });

    // Locate the first non-zero significant digit and its decimal place relative to the dot.
    let mut sig_digits: [u8; 18] = [b'0'; 18];
    let mut sig_len: usize = 0;
    let mut first_place: Option<i64> = None;

    for (idx, b) in int_part.bytes().enumerate() {
        if first_place.is_none() {
            if b == b'0' {
                continue;
            }
            let rem = int_part.len().saturating_sub(idx).saturating_sub(1);
            first_place = i64::try_from(rem).ok();
        }
        if let Some(slot) = sig_digits.get_mut(sig_len) {
            *slot = b;
            sig_len = sig_len.saturating_add(1);
        }
    }

    for (idx, b) in frac_part.bytes().enumerate() {
        if first_place.is_none() {
            if b == b'0' {
                continue;
            }
            let neg_place = i64::try_from(idx.saturating_add(1)).ok().map(|v| -v);
            first_place = neg_place;
        }
        if let Some(slot) = sig_digits.get_mut(sig_len) {
            *slot = b;
            sig_len = sig_len.saturating_add(1);
        }
    }

    let Some(place) = first_place else {
        // All mantissa digits are zero (`0.0`, `0e9999`) -> always finite zero.
        return true;
    };

    let exp_val = parse_clamped_i64_exp(exp_part);
    let norm_exp = place.saturating_add(exp_val);
    if norm_exp < 308 {
        return true;
    }
    if norm_exp > 308 {
        return false;
    }
    sig_digits <= *MAX_SIG_18
}

fn parse_clamped_i64_exp(exp_str: &str) -> i64 {
    let (neg, digits) = exp_str.strip_prefix('-').map_or_else(
        || (false, exp_str.strip_prefix('+').unwrap_or(exp_str)),
        |rest| (true, rest),
    );
    let mut acc: i64 = 0;
    for b in digits.bytes() {
        if b.is_ascii_digit() {
            let d = i64::from(b.saturating_sub(b'0'));
            acc = acc.saturating_mul(10).saturating_add(d).min(1_000_000);
        }
    }
    if neg { -acc } else { acc }
}

/// Dedents `<<-` heredoc template literal elements per the HCL2 indented-heredoc spec.
///
/// Unlike `hcl-edit` 0.9.9 (which returns `None` when a literal fragment contains an unindented
/// nonempty line, causing earlier fragments' indentation to be applied and chop leading bytes off
/// later fragments), encountering a zero-indented nonempty line immediately cancels dedenting for
/// the entire heredoc.
fn dedent_heredoc_elems(elems: &mut [HeredocElem<'_>]) {
    let mut indent: Option<usize> = None;
    let mut skip_first = SkipFirstLine::No;

    for elem in elems.iter() {
        match elem {
            HeredocElem::Literal { text, .. } => {
                if let Some(ws) = min_leading_whitespace(text.as_ref(), skip_first) {
                    if ws == 0 {
                        return;
                    }
                    indent = Some(indent.map_or(ws, |cur| cur.min(ws)));
                }
                skip_first = if text.ends_with('\n') {
                    SkipFirstLine::No
                } else {
                    SkipFirstLine::Yes
                };
            }
            HeredocElem::Interp(_) | HeredocElem::Directive { .. } => {
                if skip_first == SkipFirstLine::No {
                    return;
                }
            }
        }
    }

    let Some(n) = indent.filter(|&n| n > 0) else {
        return;
    };

    skip_first = SkipFirstLine::No;
    for elem in elems.iter_mut() {
        match elem {
            HeredocElem::Literal { text, .. } => {
                let dedented = dedent_by(text.as_ref(), n, skip_first);
                skip_first = if dedented.ends_with('\n') {
                    SkipFirstLine::No
                } else {
                    SkipFirstLine::Yes
                };
                *text = Cow::Owned(dedented);
            }
            HeredocElem::Interp(_) | HeredocElem::Directive { .. } => {
                if skip_first == SkipFirstLine::No {
                    skip_first = SkipFirstLine::Yes;
                }
            }
        }
    }
}

fn min_leading_whitespace(s: &str, skip_first: SkipFirstLine) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut leading_ws: Option<usize> = None;
    for (i, line) in s.lines().enumerate() {
        if (i == 0 && skip_first == SkipFirstLine::Yes) || line.is_empty() {
            continue;
        }
        let line_ws = line.chars().take_while(|ch| ch.is_whitespace()).count();
        if line_ws == 0 {
            return Some(0);
        }
        leading_ws = Some(leading_ws.map_or(line_ws, |cur| cur.min(line_ws)));
    }
    leading_ws
}

fn dedent_by(s: &str, n: usize, skip_first: SkipFirstLine) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, line) in s.lines().enumerate() {
        if i == 0 && skip_first == SkipFirstLine::Yes {
            out.push_str(line);
        } else if !line.is_empty() {
            out.extend(line.chars().skip(n));
        }
        out.push('\n');
    }
    if out.ends_with('\n') && !s.ends_with('\n') {
        out.pop();
    }
    out
}

/// Structural equality for object keys (ignoring spans), matching `hcl-edit`'s duplicate object
/// key rejection semantics.
fn object_keys_eq(arena: &AstArena, a: ObjectKeyKind, b: ObjectKeyKind) -> bool {
    match (a, b) {
        (ObjectKeyKind::Ident(sa), ObjectKeyKind::Ident(sb)) => sa == sb,
        (ObjectKeyKind::Expr(ea), ObjectKeyKind::Expr(eb)) => {
            exprs_structurally_eq(arena, ea, eb, 0)
        }
        _ => false,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive structural AST equality over every ExprKind variant"
)]
fn exprs_structurally_eq(arena: &AstArena, a: ExprId, b: ExprId, depth: usize) -> bool {
    if a == b {
        return true;
    }
    if depth >= MAX_NESTING_DEPTH {
        return false;
    }
    let (Some(na), Some(nb)) = (arena.get_expr(a), arena.get_expr(b)) else {
        return false;
    };
    let next = depth.saturating_add(1);
    match (na.kind, nb.kind) {
        (ExprKind::Null, ExprKind::Null) => true,
        (ExprKind::Bool(x), ExprKind::Bool(y)) => x == y,
        (ExprKind::Int { value: vx, .. }, ExprKind::Int { value: vy, .. }) => vx == vy,
        (ExprKind::Float { raw: rx }, ExprKind::Float { raw: ry })
        | (ExprKind::String(rx), ExprKind::String(ry))
        | (ExprKind::TemplateString(rx), ExprKind::TemplateString(ry))
        | (ExprKind::Var(rx), ExprKind::Var(ry)) => rx == ry,
        (ExprKind::TemplateParts(ra), ExprKind::TemplateParts(rb))
        | (ExprKind::Array(ra), ExprKind::Array(rb)) => {
            let la = arena.expr_list(ra);
            let lb = arena.expr_list(rb);
            la.len() == lb.len()
                && la
                    .iter()
                    .zip(lb.iter())
                    .all(|(&x, &y)| exprs_structurally_eq(arena, x, y, next))
        }
        (ExprKind::Object(ra), ExprKind::Object(rb)) => {
            let ea = arena.object_entries(ra);
            let eb = arena.object_entries(rb);
            ea.len() == eb.len()
                && ea.iter().zip(eb.iter()).all(|(x, y)| {
                    object_keys_eq(arena, x.key, y.key)
                        && exprs_structurally_eq(arena, x.value, y.value, next)
                })
        }
        (
            ExprKind::Traversal {
                root: ra,
                ops: ops_a,
            },
            ExprKind::Traversal {
                root: rb,
                ops: ops_b,
            },
        ) => {
            let oa = arena.traversal_ops(ops_a);
            let ob = arena.traversal_ops(ops_b);
            exprs_structurally_eq(arena, ra, rb, next)
                && oa.len() == ob.len()
                && oa
                    .iter()
                    .zip(ob.iter())
                    .all(|(x, y)| match (x.kind, y.kind) {
                        (TraversalOpKind::GetAttr(sa), TraversalOpKind::GetAttr(sb)) => sa == sb,
                        (TraversalOpKind::LegacyIndex(ia), TraversalOpKind::LegacyIndex(ib)) => {
                            ia == ib
                        }
                        (TraversalOpKind::Index(ia), TraversalOpKind::Index(ib)) => {
                            exprs_structurally_eq(arena, ia, ib, next)
                        }
                        (TraversalOpKind::Splat, TraversalOpKind::Splat) => true,
                        _ => false,
                    })
        }
        (
            ExprKind::FuncCall {
                ns: ns_lhs,
                name: name_lhs,
                args: args_lhs,
                ..
            },
            ExprKind::FuncCall {
                ns: ns_rhs,
                name: name_rhs,
                args: args_rhs,
                ..
            },
        ) => {
            let la = arena.expr_list(args_lhs);
            let lb = arena.expr_list(args_rhs);
            ns_lhs == ns_rhs
                && name_lhs == name_rhs
                && la.len() == lb.len()
                && la
                    .iter()
                    .zip(lb.iter())
                    .all(|(&x, &y)| exprs_structurally_eq(arena, x, y, next))
        }
        (
            ExprKind::Conditional {
                cond: ca,
                then_expr: ta,
                else_expr: ea,
            },
            ExprKind::Conditional {
                cond: cb,
                then_expr: tb,
                else_expr: eb,
            },
        ) => {
            exprs_structurally_eq(arena, ca, cb, next)
                && exprs_structurally_eq(arena, ta, tb, next)
                && exprs_structurally_eq(arena, ea, eb, next)
        }
        (ExprKind::Unary { op: oa, expr: ea }, ExprKind::Unary { op: ob, expr: eb }) => {
            oa == ob && exprs_structurally_eq(arena, ea, eb, next)
        }
        (
            ExprKind::Binary {
                op: oa,
                lhs: la,
                rhs: ra,
            },
            ExprKind::Binary {
                op: ob,
                lhs: lb,
                rhs: rb,
            },
        ) => {
            oa == ob
                && exprs_structurally_eq(arena, la, lb, next)
                && exprs_structurally_eq(arena, ra, rb, next)
        }
        (
            ExprKind::ForExpr {
                key_var: kva,
                value_var: vva,
                collection: ca,
                key_expr: kea,
                value_expr: vea,
                cond: cda,
            },
            ExprKind::ForExpr {
                key_var: kvb,
                value_var: vvb,
                collection: cb,
                key_expr: keb,
                value_expr: veb,
                cond: cdb,
            },
        ) => {
            kva == kvb
                && vva == vvb
                && exprs_structurally_eq(arena, ca, cb, next)
                && opt_exprs_eq(arena, kea, keb, next)
                && exprs_structurally_eq(arena, vea, veb, next)
                && opt_exprs_eq(arena, cda, cdb, next)
        }
        _ => false,
    }
}

fn opt_exprs_eq(arena: &AstArena, a: Option<ExprId>, b: Option<ExprId>, depth: usize) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => exprs_structurally_eq(arena, x, y, depth),
        _ => false,
    }
}

// ============================================================================
// Exact HCL2 / Unicode UAX #31 Identifier Predicates (Zero External Crates)
// ============================================================================

#[inline]
fn is_hcl_id_start(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphabetic() || ch == '_'
    } else {
        in_codepoint_ranges(XID_START_NON_ASCII, u32::from(ch))
    }
}

#[inline]
fn is_hcl_id_continue(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'
    } else {
        let cp = u32::from(ch);
        in_codepoint_ranges(XID_START_NON_ASCII, cp)
            || in_codepoint_ranges(XID_CONTINUE_EXTRA_NON_ASCII, cp)
    }
}

#[inline]
fn in_codepoint_ranges(ranges: &[(u32, u32)], cp: u32) -> bool {
    ranges
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                core::cmp::Ordering::Greater
            } else if cp > hi {
                core::cmp::Ordering::Less
            } else {
                core::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

#[rustfmt::skip]
const XID_START_NON_ASCII: &[(u32, u32)] = &[
    (0x00AA, 0x00AA), (0x00B5, 0x00B5), (0x00BA, 0x00BA), (0x00C0, 0x00D6), (0x00D8, 0x00F6),
    (0x00F8, 0x02C1), (0x02C6, 0x02D1), (0x02E0, 0x02E4), (0x02EC, 0x02EC), (0x02EE, 0x02EE),
    (0x0370, 0x0374), (0x0376, 0x0377), (0x037B, 0x037D), (0x037F, 0x037F), (0x0386, 0x0386),
    (0x0388, 0x038A), (0x038C, 0x038C), (0x038E, 0x03A1), (0x03A3, 0x03F5), (0x03F7, 0x0481),
    (0x048A, 0x052F), (0x0531, 0x0556), (0x0558, 0x0559), (0x0560, 0x0588), (0x058B, 0x058C),
    (0x05D0, 0x05EA), (0x05EF, 0x05F2), (0x0620, 0x064A), (0x066E, 0x066F), (0x0671, 0x06D3),
    (0x06D5, 0x06D5), (0x06E5, 0x06E6), (0x06EE, 0x06EF), (0x06FA, 0x06FC), (0x06FF, 0x06FF),
    (0x0710, 0x0710), (0x0712, 0x072F), (0x074D, 0x07A5), (0x07B1, 0x07B1), (0x07CA, 0x07EA),
    (0x07F4, 0x07F5), (0x07FA, 0x07FA), (0x0800, 0x0815), (0x081A, 0x081A), (0x0824, 0x0824),
    (0x0828, 0x0828), (0x0840, 0x0858), (0x0860, 0x086A), (0x0870, 0x0887), (0x0889, 0x088F),
    (0x08A0, 0x08C9), (0x0904, 0x0939), (0x093D, 0x093D), (0x0950, 0x0950), (0x0958, 0x0961),
    (0x0971, 0x0980), (0x0985, 0x098C), (0x098F, 0x0990), (0x0993, 0x09A8), (0x09AA, 0x09B0),
    (0x09B2, 0x09B2), (0x09B6, 0x09B9), (0x09BD, 0x09BD), (0x09CE, 0x09CE), (0x09DC, 0x09DD),
    (0x09DF, 0x09E1), (0x09F0, 0x09F1), (0x09FC, 0x09FC), (0x0A05, 0x0A0A), (0x0A0F, 0x0A10),
    (0x0A13, 0x0A28), (0x0A2A, 0x0A30), (0x0A32, 0x0A33), (0x0A35, 0x0A36), (0x0A38, 0x0A39),
    (0x0A59, 0x0A5C), (0x0A5E, 0x0A5E), (0x0A72, 0x0A74), (0x0A85, 0x0A8D), (0x0A8F, 0x0A91),
    (0x0A93, 0x0AA8), (0x0AAA, 0x0AB0), (0x0AB2, 0x0AB3), (0x0AB5, 0x0AB9), (0x0ABD, 0x0ABD),
    (0x0AD0, 0x0AD0), (0x0AE0, 0x0AE1), (0x0AF9, 0x0AF9), (0x0B05, 0x0B0C), (0x0B0F, 0x0B10),
    (0x0B13, 0x0B28), (0x0B2A, 0x0B30), (0x0B32, 0x0B33), (0x0B35, 0x0B39), (0x0B3D, 0x0B3D),
    (0x0B5C, 0x0B5D), (0x0B5F, 0x0B61), (0x0B71, 0x0B71), (0x0B83, 0x0B83), (0x0B85, 0x0B8A),
    (0x0B8E, 0x0B90), (0x0B92, 0x0B95), (0x0B99, 0x0B9A), (0x0B9C, 0x0B9C), (0x0B9E, 0x0B9F),
    (0x0BA3, 0x0BA4), (0x0BA8, 0x0BAA), (0x0BAE, 0x0BB9), (0x0BD0, 0x0BD0), (0x0C05, 0x0C0C),
    (0x0C0E, 0x0C10), (0x0C12, 0x0C28), (0x0C2A, 0x0C39), (0x0C3D, 0x0C3D), (0x0C58, 0x0C5A),
    (0x0C5C, 0x0C5D), (0x0C60, 0x0C61), (0x0C80, 0x0C80), (0x0C85, 0x0C8C), (0x0C8E, 0x0C90),
    (0x0C92, 0x0CA8), (0x0CAA, 0x0CB3), (0x0CB5, 0x0CB9), (0x0CBD, 0x0CBD), (0x0CDC, 0x0CDE),
    (0x0CE0, 0x0CE1), (0x0CF1, 0x0CF2), (0x0D04, 0x0D0C), (0x0D0E, 0x0D10), (0x0D12, 0x0D3A),
    (0x0D3D, 0x0D3D), (0x0D4E, 0x0D4E), (0x0D54, 0x0D56), (0x0D5F, 0x0D61), (0x0D7A, 0x0D7F),
    (0x0D85, 0x0D96), (0x0D9A, 0x0DB1), (0x0DB3, 0x0DBB), (0x0DBD, 0x0DBD), (0x0DC0, 0x0DC6),
    (0x0E01, 0x0E30), (0x0E32, 0x0E32), (0x0E40, 0x0E46), (0x0E81, 0x0E82), (0x0E84, 0x0E84),
    (0x0E86, 0x0E8A), (0x0E8C, 0x0EA3), (0x0EA5, 0x0EA5), (0x0EA7, 0x0EB0), (0x0EB2, 0x0EB2),
    (0x0EBD, 0x0EBD), (0x0EC0, 0x0EC4), (0x0EC6, 0x0EC6), (0x0EDC, 0x0EDF), (0x0F00, 0x0F00),
    (0x0F40, 0x0F47), (0x0F49, 0x0F6C), (0x0F88, 0x0F8C), (0x1000, 0x102A), (0x103F, 0x103F),
    (0x1050, 0x1055), (0x105A, 0x105D), (0x1061, 0x1061), (0x1065, 0x1066), (0x106E, 0x1070),
    (0x1075, 0x1081), (0x108E, 0x108E), (0x10A0, 0x10C5), (0x10C7, 0x10C7), (0x10CD, 0x10CD),
    (0x10D0, 0x10FA), (0x10FC, 0x1248), (0x124A, 0x124D), (0x1250, 0x1256), (0x1258, 0x1258),
    (0x125A, 0x125D), (0x1260, 0x1288), (0x128A, 0x128D), (0x1290, 0x12B0), (0x12B2, 0x12B5),
    (0x12B8, 0x12BE), (0x12C0, 0x12C0), (0x12C2, 0x12C5), (0x12C8, 0x12D6), (0x12D8, 0x1310),
    (0x1312, 0x1315), (0x1318, 0x135A), (0x1380, 0x138F), (0x13A0, 0x13F5), (0x13F8, 0x13FD),
    (0x1401, 0x166C), (0x166F, 0x167F), (0x1681, 0x169A), (0x16A0, 0x16EA), (0x16EE, 0x16F8),
    (0x1700, 0x1711), (0x171F, 0x1731), (0x1740, 0x1751), (0x1760, 0x176C), (0x176E, 0x1770),
    (0x1780, 0x17B3), (0x17D7, 0x17D7), (0x17DC, 0x17DC), (0x1820, 0x1878), (0x1880, 0x18A8),
    (0x18AA, 0x18AA), (0x18B0, 0x18F5), (0x1900, 0x191E), (0x1950, 0x196D), (0x1970, 0x1974),
    (0x1980, 0x19AB), (0x19B0, 0x19C9), (0x1A00, 0x1A16), (0x1A20, 0x1A54), (0x1AA7, 0x1AA7),
    (0x1B05, 0x1B33), (0x1B45, 0x1B4C), (0x1B83, 0x1BA0), (0x1BAE, 0x1BAF), (0x1BBA, 0x1BE5),
    (0x1C00, 0x1C23), (0x1C4D, 0x1C4F), (0x1C5A, 0x1C7D), (0x1C80, 0x1C8A), (0x1C90, 0x1CBA),
    (0x1CBD, 0x1CBF), (0x1CE9, 0x1CEC), (0x1CEE, 0x1CF3), (0x1CF5, 0x1CF6), (0x1CFA, 0x1CFA),
    (0x1D00, 0x1DBF), (0x1E00, 0x1F15), (0x1F18, 0x1F1D), (0x1F20, 0x1F45), (0x1F48, 0x1F4D),
    (0x1F50, 0x1F57), (0x1F59, 0x1F59), (0x1F5B, 0x1F5B), (0x1F5D, 0x1F5D), (0x1F5F, 0x1F7D),
    (0x1F80, 0x1FB4), (0x1FB6, 0x1FBC), (0x1FBE, 0x1FBE), (0x1FC2, 0x1FC4), (0x1FC6, 0x1FCC),
    (0x1FD0, 0x1FD3), (0x1FD6, 0x1FDB), (0x1FE0, 0x1FEC), (0x1FF2, 0x1FF4), (0x1FF6, 0x1FFC),
    (0x2071, 0x2071), (0x207F, 0x207F), (0x208F, 0x209F), (0x2102, 0x2102), (0x2107, 0x2107),
    (0x210A, 0x2113), (0x2115, 0x2115), (0x2118, 0x211D), (0x2124, 0x2124), (0x2126, 0x2126),
    (0x2128, 0x2128), (0x212A, 0x2139), (0x213C, 0x213F), (0x2145, 0x2149), (0x214E, 0x214E),
    (0x2160, 0x2188), (0x2C00, 0x2CE4), (0x2CEB, 0x2CEE), (0x2CF2, 0x2CF3), (0x2D00, 0x2D25),
    (0x2D27, 0x2D27), (0x2D2D, 0x2D2D), (0x2D30, 0x2D67), (0x2D6F, 0x2D6F), (0x2D80, 0x2D96),
    (0x2DA0, 0x2DA6), (0x2DA8, 0x2DAE), (0x2DB0, 0x2DB6), (0x2DB8, 0x2DBE), (0x2DC0, 0x2DC6),
    (0x2DC8, 0x2DCE), (0x2DD0, 0x2DD6), (0x2DD8, 0x2DDE), (0x3005, 0x3007), (0x3021, 0x3029),
    (0x3031, 0x3035), (0x3038, 0x303C), (0x3041, 0x3096), (0x309D, 0x309F), (0x30A1, 0x30FA),
    (0x30FC, 0x30FF), (0x3105, 0x312F), (0x3131, 0x318E), (0x31A0, 0x31BF), (0x31F0, 0x31FF),
    (0x3400, 0x4DBF), (0x4E00, 0xA48C), (0xA4D0, 0xA4FD), (0xA500, 0xA60C), (0xA610, 0xA61F),
    (0xA62A, 0xA62B), (0xA640, 0xA66E), (0xA67F, 0xA69D), (0xA6A0, 0xA6EF), (0xA717, 0xA71F),
    (0xA722, 0xA788), (0xA78B, 0xA7DD), (0xA7E2, 0xA7E2), (0xA7F1, 0xA801), (0xA803, 0xA805),
    (0xA807, 0xA80A), (0xA80C, 0xA822), (0xA840, 0xA873), (0xA882, 0xA8B3), (0xA8F2, 0xA8F7),
    (0xA8FB, 0xA8FB), (0xA8FD, 0xA8FE), (0xA90A, 0xA925), (0xA930, 0xA946), (0xA960, 0xA97C),
    (0xA984, 0xA9B2), (0xA9CF, 0xA9CF), (0xA9E0, 0xA9E4), (0xA9E6, 0xA9EF), (0xA9FA, 0xA9FE),
    (0xAA00, 0xAA28), (0xAA40, 0xAA42), (0xAA44, 0xAA4B), (0xAA60, 0xAA76), (0xAA7A, 0xAA7A),
    (0xAA7E, 0xAAAF), (0xAAB1, 0xAAB1), (0xAAB5, 0xAAB6), (0xAAB9, 0xAABD), (0xAAC0, 0xAAC0),
    (0xAAC2, 0xAAC2), (0xAADB, 0xAADD), (0xAAE0, 0xAAEA), (0xAAF2, 0xAAF4), (0xAB01, 0xAB06),
    (0xAB09, 0xAB0E), (0xAB11, 0xAB16), (0xAB20, 0xAB26), (0xAB28, 0xAB2E), (0xAB30, 0xAB5A),
    (0xAB5C, 0xAB69), (0xAB6C, 0xAB6D), (0xAB70, 0xABE2), (0xAC00, 0xD7A3), (0xD7B0, 0xD7C6),
    (0xD7CB, 0xD7FB), (0xF900, 0xFA6D), (0xFA70, 0xFAD9), (0xFB00, 0xFB06), (0xFB13, 0xFB17),
    (0xFB1D, 0xFB1D), (0xFB1F, 0xFB28), (0xFB2A, 0xFB36), (0xFB38, 0xFB3C), (0xFB3E, 0xFB3E),
    (0xFB40, 0xFB41), (0xFB43, 0xFB44), (0xFB46, 0xFBB1), (0xFBD3, 0xFC5D), (0xFC64, 0xFD3D),
    (0xFD50, 0xFD8F), (0xFD92, 0xFDC7), (0xFDF0, 0xFDF9), (0xFE71, 0xFE71), (0xFE73, 0xFE73),
    (0xFE77, 0xFE77), (0xFE79, 0xFE79), (0xFE7B, 0xFE7B), (0xFE7D, 0xFE7D), (0xFE7F, 0xFEFC),
    (0xFF21, 0xFF3A), (0xFF41, 0xFF5A), (0xFF66, 0xFF9D), (0xFFA0, 0xFFBE), (0xFFC2, 0xFFC7),
    (0xFFCA, 0xFFCF), (0xFFD2, 0xFFD7), (0xFFDA, 0xFFDC), (0x01_0000, 0x01_000B), (0x01_000D, 0x01_0026),
    (0x01_0028, 0x01_003A), (0x01_003C, 0x01_003D), (0x01_003F, 0x01_004D), (0x01_0050, 0x01_005D), (0x01_0080, 0x01_00FA),
    (0x01_0140, 0x01_0174), (0x01_0280, 0x01_029C), (0x01_02A0, 0x01_02D0), (0x01_0300, 0x01_031F), (0x01_032D, 0x01_034A),
    (0x01_0350, 0x01_0375), (0x01_0380, 0x01_039D), (0x01_03A0, 0x01_03C3), (0x01_03C8, 0x01_03CF), (0x01_03D1, 0x01_03D5),
    (0x01_0400, 0x01_049D), (0x01_04B0, 0x01_04D3), (0x01_04D8, 0x01_04FB), (0x01_0500, 0x01_0527), (0x01_0530, 0x01_0563),
    (0x01_0570, 0x01_057A), (0x01_057C, 0x01_058A), (0x01_058C, 0x01_0592), (0x01_0594, 0x01_0595), (0x01_0597, 0x01_05A1),
    (0x01_05A3, 0x01_05B1), (0x01_05B3, 0x01_05B9), (0x01_05BB, 0x01_05BC), (0x01_05C0, 0x01_05F3), (0x01_0600, 0x01_0736),
    (0x01_0740, 0x01_0755), (0x01_0760, 0x01_0767), (0x01_0780, 0x01_0785), (0x01_0787, 0x01_07B0), (0x01_07B2, 0x01_07BF),
    (0x01_0800, 0x01_0805), (0x01_0808, 0x01_0808), (0x01_080A, 0x01_0835), (0x01_0837, 0x01_0838), (0x01_083C, 0x01_083C),
    (0x01_083F, 0x01_0855), (0x01_0860, 0x01_0876), (0x01_0880, 0x01_089E), (0x01_08E0, 0x01_08F2), (0x01_08F4, 0x01_08F5),
    (0x01_0900, 0x01_0915), (0x01_0920, 0x01_0939), (0x01_0940, 0x01_0959), (0x01_0980, 0x01_09B7), (0x01_09BE, 0x01_09BF),
    (0x01_0A00, 0x01_0A00), (0x01_0A10, 0x01_0A13), (0x01_0A15, 0x01_0A17), (0x01_0A19, 0x01_0A35), (0x01_0A60, 0x01_0A7C),
    (0x01_0A80, 0x01_0A9C), (0x01_0AC0, 0x01_0AC7), (0x01_0AC9, 0x01_0AE4), (0x01_0B00, 0x01_0B35), (0x01_0B40, 0x01_0B55),
    (0x01_0B60, 0x01_0B72), (0x01_0B80, 0x01_0B91), (0x01_0C00, 0x01_0C48), (0x01_0C80, 0x01_0CB2), (0x01_0CC0, 0x01_0CF2),
    (0x01_0D00, 0x01_0D23), (0x01_0D4A, 0x01_0D65), (0x01_0D6F, 0x01_0D85), (0x01_0E80, 0x01_0EA9), (0x01_0EB0, 0x01_0EB1),
    (0x01_0EC2, 0x01_0EC7), (0x01_0ED9, 0x01_0EEE), (0x01_0F00, 0x01_0F1C), (0x01_0F27, 0x01_0F27), (0x01_0F30, 0x01_0F45),
    (0x01_0F70, 0x01_0F81), (0x01_0FB0, 0x01_0FC4), (0x01_0FE0, 0x01_0FF6), (0x01_1003, 0x01_1037), (0x01_1071, 0x01_1072),
    (0x01_1075, 0x01_1075), (0x01_1083, 0x01_10AF), (0x01_10D0, 0x01_10E8), (0x01_1103, 0x01_1126), (0x01_1144, 0x01_1144),
    (0x01_1147, 0x01_1147), (0x01_1150, 0x01_1172), (0x01_1176, 0x01_1176), (0x01_1183, 0x01_11B2), (0x01_11C1, 0x01_11C4),
    (0x01_11DA, 0x01_11DA), (0x01_11DC, 0x01_11DC), (0x01_1200, 0x01_1211), (0x01_1213, 0x01_122B), (0x01_123F, 0x01_1240),
    (0x01_1280, 0x01_1286), (0x01_1288, 0x01_1288), (0x01_128A, 0x01_128D), (0x01_128F, 0x01_129D), (0x01_129F, 0x01_12A8),
    (0x01_12B0, 0x01_12DE), (0x01_1305, 0x01_130C), (0x01_130F, 0x01_1310), (0x01_1313, 0x01_1328), (0x01_132A, 0x01_1330),
    (0x01_1332, 0x01_1333), (0x01_1335, 0x01_1339), (0x01_133D, 0x01_133D), (0x01_1350, 0x01_1350), (0x01_135D, 0x01_1361),
    (0x01_1380, 0x01_1389), (0x01_138B, 0x01_138B), (0x01_138E, 0x01_138E), (0x01_1390, 0x01_13B5), (0x01_13B7, 0x01_13B7),
    (0x01_13D1, 0x01_13D1), (0x01_13D3, 0x01_13D3), (0x01_1400, 0x01_1434), (0x01_1447, 0x01_144A), (0x01_145F, 0x01_1461),
    (0x01_1480, 0x01_14AF), (0x01_14C4, 0x01_14C5), (0x01_14C7, 0x01_14C7), (0x01_1580, 0x01_15AE), (0x01_15D8, 0x01_15DB),
    (0x01_1600, 0x01_162F), (0x01_1644, 0x01_1644), (0x01_1680, 0x01_16AA), (0x01_16B8, 0x01_16B8), (0x01_1700, 0x01_171A),
    (0x01_1740, 0x01_1746), (0x01_1800, 0x01_182B), (0x01_18A0, 0x01_18DF), (0x01_18FF, 0x01_1906), (0x01_1909, 0x01_1909),
    (0x01_190C, 0x01_1913), (0x01_1915, 0x01_1916), (0x01_1918, 0x01_192F), (0x01_193F, 0x01_193F), (0x01_1941, 0x01_1941),
    (0x01_19A0, 0x01_19A7), (0x01_19AA, 0x01_19D0), (0x01_19E1, 0x01_19E1), (0x01_19E3, 0x01_19E3), (0x01_1A00, 0x01_1A00),
    (0x01_1A0B, 0x01_1A32), (0x01_1A3A, 0x01_1A3A), (0x01_1A50, 0x01_1A50), (0x01_1A5C, 0x01_1A89), (0x01_1A9D, 0x01_1A9D),
    (0x01_1AB0, 0x01_1AF8), (0x01_1B0A, 0x01_1B0A), (0x01_1BC0, 0x01_1BE0), (0x01_1C00, 0x01_1C08), (0x01_1C0A, 0x01_1C2E),
    (0x01_1C40, 0x01_1C40), (0x01_1C72, 0x01_1C8F), (0x01_1D00, 0x01_1D06), (0x01_1D08, 0x01_1D09), (0x01_1D0B, 0x01_1D30),
    (0x01_1D46, 0x01_1D46), (0x01_1D60, 0x01_1D65), (0x01_1D67, 0x01_1D68), (0x01_1D6A, 0x01_1D89), (0x01_1D98, 0x01_1D98),
    (0x01_1DB0, 0x01_1DDB), (0x01_1DF1, 0x01_1DF1), (0x01_1EE0, 0x01_1EF2), (0x01_1F02, 0x01_1F02), (0x01_1F04, 0x01_1F10),
    (0x01_1F12, 0x01_1F33), (0x01_1FB0, 0x01_1FB0), (0x01_2000, 0x01_2399), (0x01_2400, 0x01_246F), (0x01_2475, 0x01_2543),
    (0x01_2550, 0x01_2686), (0x01_2F90, 0x01_2FF0), (0x01_3000, 0x01_342F), (0x01_3441, 0x01_3446), (0x01_3460, 0x01_43FA),
    (0x01_4400, 0x01_4646), (0x01_6100, 0x01_611D), (0x01_6800, 0x01_6A38), (0x01_6A40, 0x01_6A5E), (0x01_6A70, 0x01_6ABE),
    (0x01_6AD0, 0x01_6AED), (0x01_6B00, 0x01_6B2F), (0x01_6B40, 0x01_6B43), (0x01_6B63, 0x01_6B77), (0x01_6B7D, 0x01_6B8F),
    (0x01_6D40, 0x01_6D6C), (0x01_6E40, 0x01_6E7F), (0x01_6EA0, 0x01_6EB8), (0x01_6EBB, 0x01_6ED3), (0x01_6F00, 0x01_6F4A),
    (0x01_6F50, 0x01_6F50), (0x01_6F93, 0x01_6F9F), (0x01_6FE0, 0x01_6FE1), (0x01_6FE3, 0x01_6FE3), (0x01_6FF2, 0x01_6FF6),
    (0x01_7000, 0x01_8CDA), (0x01_8CFF, 0x01_8D20), (0x01_8D80, 0x01_8DF2), (0x01_8E00, 0x01_9191), (0x01_91A0, 0x01_91D2),
    (0x01_AFF0, 0x01_AFF3), (0x01_AFF5, 0x01_AFFB), (0x01_AFFD, 0x01_AFFE), (0x01_B000, 0x01_B128), (0x01_B132, 0x01_B132),
    (0x01_B150, 0x01_B152), (0x01_B155, 0x01_B155), (0x01_B164, 0x01_B168), (0x01_B170, 0x01_B2FB), (0x01_BC00, 0x01_BC6A),
    (0x01_BC70, 0x01_BC7C), (0x01_BC80, 0x01_BC88), (0x01_BC90, 0x01_BC99), (0x01_D400, 0x01_D454), (0x01_D456, 0x01_D49C),
    (0x01_D49E, 0x01_D49F), (0x01_D4A2, 0x01_D4A2), (0x01_D4A5, 0x01_D4A6), (0x01_D4A9, 0x01_D4AC), (0x01_D4AE, 0x01_D4B9),
    (0x01_D4BB, 0x01_D4BB), (0x01_D4BD, 0x01_D4C3), (0x01_D4C5, 0x01_D505), (0x01_D507, 0x01_D50A), (0x01_D50D, 0x01_D514),
    (0x01_D516, 0x01_D51C), (0x01_D51E, 0x01_D539), (0x01_D53B, 0x01_D53E), (0x01_D540, 0x01_D544), (0x01_D546, 0x01_D546),
    (0x01_D54A, 0x01_D550), (0x01_D552, 0x01_D6A6), (0x01_D6A8, 0x01_D6C0), (0x01_D6C2, 0x01_D6DA), (0x01_D6DC, 0x01_D6FA),
    (0x01_D6FC, 0x01_D714), (0x01_D716, 0x01_D734), (0x01_D736, 0x01_D74E), (0x01_D750, 0x01_D76E), (0x01_D770, 0x01_D788),
    (0x01_D78A, 0x01_D7A8), (0x01_D7AA, 0x01_D7C2), (0x01_D7C4, 0x01_D7CB), (0x01_DF00, 0x01_DF81), (0x01_DF90, 0x01_DF96),
    (0x01_DFCD, 0x01_DFFF), (0x01_E030, 0x01_E06D), (0x01_E100, 0x01_E12C), (0x01_E137, 0x01_E13D), (0x01_E14E, 0x01_E14E),
    (0x01_E290, 0x01_E2AD), (0x01_E2C0, 0x01_E2EB), (0x01_E4D0, 0x01_E4EB), (0x01_E5D0, 0x01_E5ED), (0x01_E5F0, 0x01_E5F0),
    (0x01_E6C0, 0x01_E6DE), (0x01_E6E0, 0x01_E6E2), (0x01_E6E4, 0x01_E6E5), (0x01_E6E7, 0x01_E6ED), (0x01_E6F0, 0x01_E6F4),
    (0x01_E6FE, 0x01_E6FF), (0x01_E7E0, 0x01_E7E6), (0x01_E7E8, 0x01_E7EB), (0x01_E7ED, 0x01_E7EE), (0x01_E7F0, 0x01_E7FE),
    (0x01_E800, 0x01_E8C4), (0x01_E900, 0x01_E943), (0x01_E94B, 0x01_E94B), (0x01_EE00, 0x01_EE03), (0x01_EE05, 0x01_EE1F),
    (0x01_EE21, 0x01_EE22), (0x01_EE24, 0x01_EE24), (0x01_EE27, 0x01_EE27), (0x01_EE29, 0x01_EE32), (0x01_EE34, 0x01_EE37),
    (0x01_EE39, 0x01_EE39), (0x01_EE3B, 0x01_EE3B), (0x01_EE42, 0x01_EE42), (0x01_EE47, 0x01_EE47), (0x01_EE49, 0x01_EE49),
    (0x01_EE4B, 0x01_EE4B), (0x01_EE4D, 0x01_EE4F), (0x01_EE51, 0x01_EE52), (0x01_EE54, 0x01_EE54), (0x01_EE57, 0x01_EE57),
    (0x01_EE59, 0x01_EE59), (0x01_EE5B, 0x01_EE5B), (0x01_EE5D, 0x01_EE5D), (0x01_EE5F, 0x01_EE5F), (0x01_EE61, 0x01_EE62),
    (0x01_EE64, 0x01_EE64), (0x01_EE67, 0x01_EE6A), (0x01_EE6C, 0x01_EE72), (0x01_EE74, 0x01_EE77), (0x01_EE79, 0x01_EE7C),
    (0x01_EE7E, 0x01_EE7E), (0x01_EE80, 0x01_EE89), (0x01_EE8B, 0x01_EE9B), (0x01_EEA1, 0x01_EEA3), (0x01_EEA5, 0x01_EEA9),
    (0x01_EEAB, 0x01_EEBB), (0x02_0000, 0x02_A6DF), (0x02_A700, 0x02_B81E), (0x02_B820, 0x02_CEAD), (0x02_CEB0, 0x02_EBE0),
    (0x02_EBF0, 0x02_EE5D), (0x02_F800, 0x02_FA1D), (0x03_0000, 0x03_134A), (0x03_1350, 0x03_3479), (0x03_D000, 0x03_FC3F),
];

#[rustfmt::skip]
const XID_CONTINUE_EXTRA_NON_ASCII: &[(u32, u32)] = &[
    (0x00B7, 0x00B7), (0x0300, 0x036F), (0x0387, 0x0387), (0x0483, 0x0487), (0x0591, 0x05BD),
    (0x05BF, 0x05BF), (0x05C1, 0x05C2), (0x05C4, 0x05C5), (0x05C7, 0x05C9), (0x0610, 0x061A),
    (0x064B, 0x0669), (0x0670, 0x0670), (0x06D6, 0x06DC), (0x06DF, 0x06E4), (0x06E7, 0x06E8),
    (0x06EA, 0x06ED), (0x06F0, 0x06F9), (0x0711, 0x0711), (0x0730, 0x074A), (0x07A6, 0x07B0),
    (0x07C0, 0x07C9), (0x07EB, 0x07F3), (0x07FD, 0x07FD), (0x0816, 0x0819), (0x081B, 0x0823),
    (0x0825, 0x0827), (0x0829, 0x082D), (0x0859, 0x085B), (0x0897, 0x089F), (0x08CA, 0x08E1),
    (0x08E3, 0x0903), (0x093A, 0x093C), (0x093E, 0x094F), (0x0951, 0x0957), (0x0962, 0x0963),
    (0x0966, 0x096F), (0x0981, 0x0983), (0x09BC, 0x09BC), (0x09BE, 0x09C4), (0x09C7, 0x09C8),
    (0x09CB, 0x09CD), (0x09D7, 0x09D7), (0x09E2, 0x09E3), (0x09E6, 0x09EF), (0x09FE, 0x09FE),
    (0x0A01, 0x0A03), (0x0A3C, 0x0A3C), (0x0A3E, 0x0A42), (0x0A47, 0x0A48), (0x0A4B, 0x0A4D),
    (0x0A51, 0x0A51), (0x0A66, 0x0A71), (0x0A75, 0x0A75), (0x0A81, 0x0A83), (0x0ABC, 0x0ABC),
    (0x0ABE, 0x0AC5), (0x0AC7, 0x0AC9), (0x0ACB, 0x0ACD), (0x0AE2, 0x0AE3), (0x0AE6, 0x0AEF),
    (0x0AFA, 0x0AFF), (0x0B01, 0x0B03), (0x0B3C, 0x0B3C), (0x0B3E, 0x0B44), (0x0B47, 0x0B48),
    (0x0B4B, 0x0B4D), (0x0B53, 0x0B57), (0x0B62, 0x0B63), (0x0B66, 0x0B6F), (0x0B82, 0x0B82),
    (0x0BBE, 0x0BC2), (0x0BC6, 0x0BC8), (0x0BCA, 0x0BCD), (0x0BD7, 0x0BD7), (0x0BE6, 0x0BEF),
    (0x0C00, 0x0C04), (0x0C3C, 0x0C3C), (0x0C3E, 0x0C44), (0x0C46, 0x0C48), (0x0C4A, 0x0C4D),
    (0x0C55, 0x0C56), (0x0C62, 0x0C63), (0x0C66, 0x0C6F), (0x0C81, 0x0C83), (0x0CBC, 0x0CBC),
    (0x0CBE, 0x0CC4), (0x0CC6, 0x0CC8), (0x0CCA, 0x0CCD), (0x0CD5, 0x0CD6), (0x0CE2, 0x0CE3),
    (0x0CE6, 0x0CEF), (0x0CF3, 0x0CF3), (0x0D00, 0x0D03), (0x0D3B, 0x0D3C), (0x0D3E, 0x0D44),
    (0x0D46, 0x0D48), (0x0D4A, 0x0D4D), (0x0D57, 0x0D57), (0x0D62, 0x0D63), (0x0D66, 0x0D6F),
    (0x0D81, 0x0D83), (0x0DCA, 0x0DCA), (0x0DCF, 0x0DD4), (0x0DD6, 0x0DD6), (0x0DD8, 0x0DDF),
    (0x0DE6, 0x0DEF), (0x0DF2, 0x0DF3), (0x0E31, 0x0E31), (0x0E33, 0x0E3A), (0x0E47, 0x0E4E),
    (0x0E50, 0x0E59), (0x0EB1, 0x0EB1), (0x0EB3, 0x0EBC), (0x0EC8, 0x0ECE), (0x0ED0, 0x0ED9),
    (0x0F18, 0x0F19), (0x0F20, 0x0F29), (0x0F35, 0x0F35), (0x0F37, 0x0F37), (0x0F39, 0x0F39),
    (0x0F3E, 0x0F3F), (0x0F71, 0x0F84), (0x0F86, 0x0F87), (0x0F8D, 0x0F97), (0x0F99, 0x0FBC),
    (0x0FC6, 0x0FC6), (0x102B, 0x103E), (0x1040, 0x1049), (0x1056, 0x1059), (0x105E, 0x1060),
    (0x1062, 0x1064), (0x1067, 0x106D), (0x1071, 0x1074), (0x1082, 0x108D), (0x108F, 0x109D),
    (0x135D, 0x135F), (0x1369, 0x1371), (0x1712, 0x1715), (0x1732, 0x1734), (0x1752, 0x1753),
    (0x1772, 0x1773), (0x17B4, 0x17D3), (0x17DD, 0x17DD), (0x17E0, 0x17E9), (0x180B, 0x180D),
    (0x180F, 0x1819), (0x18A9, 0x18A9), (0x1920, 0x192B), (0x1930, 0x193B), (0x1946, 0x194F),
    (0x19D0, 0x19DA), (0x1A17, 0x1A1B), (0x1A55, 0x1A5E), (0x1A60, 0x1A7C), (0x1A7F, 0x1A89),
    (0x1A90, 0x1A99), (0x1AB0, 0x1ABD), (0x1ABF, 0x1AF0), (0x1B00, 0x1B04), (0x1B34, 0x1B44),
    (0x1B50, 0x1B59), (0x1B6B, 0x1B73), (0x1B80, 0x1B82), (0x1BA1, 0x1BAD), (0x1BB0, 0x1BB9),
    (0x1BE6, 0x1BF3), (0x1C24, 0x1C37), (0x1C40, 0x1C49), (0x1C50, 0x1C59), (0x1CD0, 0x1CD2),
    (0x1CD4, 0x1CE8), (0x1CED, 0x1CED), (0x1CF4, 0x1CF4), (0x1CF7, 0x1CF9), (0x1DC0, 0x1DFF),
    (0x200C, 0x200D), (0x203F, 0x2040), (0x2054, 0x2054), (0x20D0, 0x20DC), (0x20E1, 0x20E1),
    (0x20E5, 0x20F0), (0x2CEF, 0x2CF1), (0x2D7F, 0x2D7F), (0x2DE0, 0x2DFF), (0x302A, 0x302F),
    (0x3099, 0x309A), (0x30FB, 0x30FB), (0xA620, 0xA629), (0xA66F, 0xA66F), (0xA674, 0xA67D),
    (0xA69E, 0xA69F), (0xA6F0, 0xA6F1), (0xA802, 0xA802), (0xA806, 0xA806), (0xA80B, 0xA80B),
    (0xA823, 0xA827), (0xA82C, 0xA82C), (0xA880, 0xA881), (0xA8B4, 0xA8C5), (0xA8D0, 0xA8D9),
    (0xA8E0, 0xA8F1), (0xA8FF, 0xA909), (0xA926, 0xA92D), (0xA947, 0xA953), (0xA980, 0xA983),
    (0xA9B3, 0xA9C0), (0xA9D0, 0xA9D9), (0xA9E5, 0xA9E5), (0xA9F0, 0xA9F9), (0xAA29, 0xAA36),
    (0xAA43, 0xAA43), (0xAA4C, 0xAA4D), (0xAA50, 0xAA59), (0xAA7B, 0xAA7D), (0xAAB0, 0xAAB0),
    (0xAAB2, 0xAAB4), (0xAAB7, 0xAAB8), (0xAABE, 0xAABF), (0xAAC1, 0xAAC1), (0xAAEB, 0xAAEF),
    (0xAAF5, 0xAAF6), (0xABE3, 0xABEA), (0xABEC, 0xABED), (0xABF0, 0xABF9), (0xFB1E, 0xFB1E),
    (0xFE00, 0xFE0F), (0xFE20, 0xFE2F), (0xFE33, 0xFE34), (0xFE4D, 0xFE4F), (0xFF10, 0xFF19),
    (0xFF3F, 0xFF3F), (0xFF65, 0xFF65), (0xFF9E, 0xFF9F), (0x01_01FD, 0x01_01FD), (0x01_02E0, 0x01_02E0),
    (0x01_0376, 0x01_037A), (0x01_04A0, 0x01_04A9), (0x01_0A01, 0x01_0A03), (0x01_0A05, 0x01_0A06), (0x01_0A0C, 0x01_0A0F),
    (0x01_0A38, 0x01_0A3A), (0x01_0A3F, 0x01_0A3F), (0x01_0AE5, 0x01_0AE6), (0x01_0D24, 0x01_0D27), (0x01_0D30, 0x01_0D39),
    (0x01_0D40, 0x01_0D49), (0x01_0D69, 0x01_0D6D), (0x01_0EAB, 0x01_0EAC), (0x01_0ECB, 0x01_0ECF), (0x01_0EF0, 0x01_0EFF),
    (0x01_0F46, 0x01_0F50), (0x01_0F82, 0x01_0F85), (0x01_1000, 0x01_1002), (0x01_1038, 0x01_1046), (0x01_1066, 0x01_1070),
    (0x01_1073, 0x01_1074), (0x01_107F, 0x01_1082), (0x01_10B0, 0x01_10BA), (0x01_10C2, 0x01_10C2), (0x01_10F0, 0x01_10F9),
    (0x01_1100, 0x01_1102), (0x01_1127, 0x01_1134), (0x01_1136, 0x01_113F), (0x01_1145, 0x01_1146), (0x01_1173, 0x01_1173),
    (0x01_1180, 0x01_1182), (0x01_11B3, 0x01_11C0), (0x01_11C9, 0x01_11CC), (0x01_11CE, 0x01_11D9), (0x01_122C, 0x01_1237),
    (0x01_123E, 0x01_123E), (0x01_1241, 0x01_1241), (0x01_12DF, 0x01_12EA), (0x01_12F0, 0x01_12F9), (0x01_1300, 0x01_1303),
    (0x01_133B, 0x01_133C), (0x01_133E, 0x01_1344), (0x01_1347, 0x01_1348), (0x01_134B, 0x01_134D), (0x01_1357, 0x01_1357),
    (0x01_1362, 0x01_1363), (0x01_1366, 0x01_136C), (0x01_1370, 0x01_1374), (0x01_13B8, 0x01_13C0), (0x01_13C2, 0x01_13C2),
    (0x01_13C5, 0x01_13C5), (0x01_13C7, 0x01_13CA), (0x01_13CC, 0x01_13D0), (0x01_13D2, 0x01_13D2), (0x01_13E1, 0x01_13E2),
    (0x01_1435, 0x01_1446), (0x01_1450, 0x01_1459), (0x01_145E, 0x01_145E), (0x01_14B0, 0x01_14C3), (0x01_14D0, 0x01_14D9),
    (0x01_15AF, 0x01_15B5), (0x01_15B8, 0x01_15C0), (0x01_15DC, 0x01_15DD), (0x01_1630, 0x01_1640), (0x01_1650, 0x01_1659),
    (0x01_16AB, 0x01_16B7), (0x01_16C0, 0x01_16C9), (0x01_16D0, 0x01_16E3), (0x01_171D, 0x01_172B), (0x01_1730, 0x01_1739),
    (0x01_182C, 0x01_183A), (0x01_18E0, 0x01_18E9), (0x01_1930, 0x01_1935), (0x01_1937, 0x01_1938), (0x01_193B, 0x01_193E),
    (0x01_1940, 0x01_1940), (0x01_1942, 0x01_1943), (0x01_1950, 0x01_1959), (0x01_19D1, 0x01_19D7), (0x01_19DA, 0x01_19E0),
    (0x01_19E4, 0x01_19E4), (0x01_1A01, 0x01_1A0A), (0x01_1A33, 0x01_1A39), (0x01_1A3B, 0x01_1A3E), (0x01_1A47, 0x01_1A47),
    (0x01_1A51, 0x01_1A5B), (0x01_1A8A, 0x01_1A99), (0x01_1B60, 0x01_1B67), (0x01_1BF0, 0x01_1BF9), (0x01_1C2F, 0x01_1C36),
    (0x01_1C38, 0x01_1C3F), (0x01_1C50, 0x01_1C59), (0x01_1C92, 0x01_1CA7), (0x01_1CA9, 0x01_1CB6), (0x01_1D31, 0x01_1D36),
    (0x01_1D3A, 0x01_1D3A), (0x01_1D3C, 0x01_1D3D), (0x01_1D3F, 0x01_1D45), (0x01_1D47, 0x01_1D47), (0x01_1D50, 0x01_1D59),
    (0x01_1D8A, 0x01_1D8E), (0x01_1D90, 0x01_1D91), (0x01_1D93, 0x01_1D97), (0x01_1DA0, 0x01_1DA9), (0x01_1DE0, 0x01_1DE9),
    (0x01_1DF0, 0x01_1DF0), (0x01_1EF3, 0x01_1EF6), (0x01_1F00, 0x01_1F01), (0x01_1F03, 0x01_1F03), (0x01_1F34, 0x01_1F3A),
    (0x01_1F3E, 0x01_1F42), (0x01_1F50, 0x01_1F5A), (0x01_3440, 0x01_3440), (0x01_3447, 0x01_3455), (0x01_611E, 0x01_6139),
    (0x01_6A60, 0x01_6A69), (0x01_6AC0, 0x01_6AC9), (0x01_6AF0, 0x01_6AF4), (0x01_6B30, 0x01_6B36), (0x01_6B50, 0x01_6B59),
    (0x01_6D70, 0x01_6D79), (0x01_6F4F, 0x01_6F4F), (0x01_6F51, 0x01_6F87), (0x01_6F8F, 0x01_6F92), (0x01_6FE4, 0x01_6FE4),
    (0x01_6FF0, 0x01_6FF1), (0x01_BC9D, 0x01_BC9E), (0x01_CCF0, 0x01_CCF9), (0x01_CF00, 0x01_CF2D), (0x01_CF30, 0x01_CF46),
    (0x01_D127, 0x01_D128), (0x01_D165, 0x01_D169), (0x01_D16D, 0x01_D172), (0x01_D17B, 0x01_D182), (0x01_D185, 0x01_D18B),
    (0x01_D1AA, 0x01_D1AD), (0x01_D242, 0x01_D244), (0x01_D250, 0x01_D252), (0x01_D25B, 0x01_D25C), (0x01_D25F, 0x01_D25F),
    (0x01_D280, 0x01_D281), (0x01_D7CE, 0x01_D7FF), (0x01_DA00, 0x01_DA36), (0x01_DA3B, 0x01_DA6C), (0x01_DA75, 0x01_DA75),
    (0x01_DA84, 0x01_DA84), (0x01_DA9B, 0x01_DA9F), (0x01_DAA1, 0x01_DAAF), (0x01_E000, 0x01_E006), (0x01_E008, 0x01_E018),
    (0x01_E01B, 0x01_E021), (0x01_E023, 0x01_E024), (0x01_E026, 0x01_E02A), (0x01_E08F, 0x01_E08F), (0x01_E130, 0x01_E136),
    (0x01_E140, 0x01_E149), (0x01_E2AE, 0x01_E2AE), (0x01_E2EC, 0x01_E2F9), (0x01_E4EC, 0x01_E4F9), (0x01_E5EE, 0x01_E5EF),
    (0x01_E5F1, 0x01_E5FA), (0x01_E6E3, 0x01_E6E3), (0x01_E6E6, 0x01_E6E6), (0x01_E6EE, 0x01_E6EF), (0x01_E6F5, 0x01_E6F5),
    (0x01_E8D0, 0x01_E8D6), (0x01_E944, 0x01_E94A), (0x01_E950, 0x01_E959), (0x01_FBF0, 0x01_FBF9), (0x0E_0100, 0x0E_01EF),
];

// ============================================================================
// Permanent Differential Parity & Edge-Case Tests (`hcl-edit` dev-dep oracle)
// ============================================================================

#[cfg(test)]
mod tests {
    use core::fmt::Write as _;
    use std::fs;
    use std::path::{Path, PathBuf};

    use hcl_edit::Span as HclSpan;
    use hcl_edit::expr::{BinaryOperator, Expression, ObjectKey, TraversalOperator, UnaryOperator};
    use hcl_edit::structure::{Attribute, Block, BlockLabel, Structure};
    use hcl_edit::template::Element as TemplateElement;
    use hpm_domain::{DiagCode, Diagnostic, DiagnosticEnvelope, FileId, SourceFile, SourceSpan};
    use smallvec::SmallVec;

    use super::{
        AstArena, AttrId, AttrNode, BinaryOpKind, BlockId, BlockKind, BlockNode, ExprId, ExprKind,
        ExprNode, LabelKind, LabelNode, ObjectEntry, ObjectKeyKind, ParseOutput, TraversalOpKind,
        TraversalOpNode, UnaryOpKind, is_hcl_id_continue, is_hcl_id_start, make_span,
        multi_segment_namespace_diag, parse_source,
    };

    // ------------------------------------------------------------------------
    // Reference `hcl-edit` Oracle (test-only dev-dependency)
    // ------------------------------------------------------------------------

    fn oracle_parse_body(source: &SourceFile) -> Result<ParseOutput, String> {
        let body = hcl_edit::parser::parse_body(source.text()).map_err(|e| e.to_string())?;
        let mut arena = AstArena::with_source_len(source.text().len());
        let mut diagnostics = DiagnosticEnvelope::new();
        for structure in &body {
            match structure {
                Structure::Block(block) => {
                    if let Some(id) =
                        oracle_lower_block(source, block, None, &mut arena, &mut diagnostics)
                    {
                        arena.top_blocks.push(id);
                    }
                }
                Structure::Attribute(attr) => {
                    if let Some(id) = oracle_lower_attr(source, attr, &mut arena, &mut diagnostics)
                    {
                        arena.top_attrs.push(id);
                    }
                }
            }
        }
        diagnostics.sort_canonical();
        Ok(ParseOutput { arena, diagnostics })
    }

    fn oracle_span(file_id: FileId, span: Option<core::ops::Range<usize>>) -> SourceSpan {
        let Some(r) = span else {
            return make_span(file_id, 0, 0);
        };
        make_span(file_id, r.start, r.end)
    }

    fn oracle_lower_block(
        source: &SourceFile,
        block: &Block,
        parent: Option<BlockKind>,
        arena: &mut AstArena,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<BlockId> {
        let ident_str = block.ident.as_str();
        let ident_sym = arena.intern(ident_str).ok()?;
        let kind = BlockKind::resolve(ident_str, ident_sym, parent);
        let mut labels_buf: SmallVec<[LabelNode; 2]> = SmallVec::new();
        for label in &block.labels {
            let (lk, raw) = match label {
                BlockLabel::String(s) => (LabelKind::String, s.as_str()),
                BlockLabel::Ident(i) => (LabelKind::Ident, i.as_str()),
            };
            labels_buf.push(LabelNode {
                value: arena.intern(raw).ok()?,
                kind: lk,
                span: oracle_span(source.id(), label.span()),
            });
        }
        let labels = arena.push_labels(&labels_buf).ok()?;
        let mut attr_buf: SmallVec<[AttrId; 8]> = SmallVec::new();
        let mut child_buf: SmallVec<[BlockId; 4]> = SmallVec::new();
        for structure in &block.body {
            match structure {
                Structure::Attribute(attr) => {
                    if let Some(id) = oracle_lower_attr(source, attr, arena, diagnostics) {
                        attr_buf.push(id);
                    }
                }
                Structure::Block(nested) => {
                    if let Some(id) =
                        oracle_lower_block(source, nested, Some(kind), arena, diagnostics)
                    {
                        child_buf.push(id);
                    }
                }
            }
        }
        let attrs = arena.push_child_attrs(&attr_buf).ok()?;
        let blocks = arena.push_child_blocks(&child_buf).ok()?;
        arena
            .push_block(BlockNode {
                kind,
                ident: ident_sym,
                ident_span: oracle_span(source.id(), block.ident.span()),
                labels,
                attrs,
                blocks,
                span: oracle_span(source.id(), block.span()),
            })
            .ok()
    }

    fn oracle_lower_attr(
        source: &SourceFile,
        attr: &Attribute,
        arena: &mut AstArena,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<AttrId> {
        let key = arena.intern(attr.key.as_str()).ok()?;
        let value = oracle_lower_expr(source, &attr.value, arena, diagnostics)?;
        arena
            .push_attr(AttrNode {
                key,
                key_span: oracle_span(source.id(), attr.key.span()),
                value,
                span: oracle_span(source.id(), attr.span()),
            })
            .ok()
    }

    #[expect(
        clippy::too_many_lines,
        reason = "test-only hcl-edit reference oracle mirrors all Expression variants"
    )]
    fn oracle_lower_expr(
        source: &SourceFile,
        expr: &Expression,
        arena: &mut AstArena,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<ExprId> {
        let span = oracle_span(source.id(), expr.span());
        let kind = match expr {
            Expression::Null(_) => ExprKind::Null,
            Expression::Bool(b) => ExprKind::Bool(*b.value()),
            Expression::Number(num) => {
                let raw_slice = source.slice(span).map(str::trim).filter(|s| !s.is_empty());
                let raw_sym = if let Some(raw) = raw_slice {
                    arena.intern(raw).ok()?
                } else {
                    arena.intern(&num.value().to_string()).ok()?
                };
                if raw_slice.is_some_and(|r| r.contains(['.', 'e', 'E'])) {
                    ExprKind::Float { raw: raw_sym }
                } else if let Some(raw) = raw_slice
                    && let Some(mag_str) = raw.strip_prefix('-')
                    && let Ok(mag) = mag_str.parse::<u64>()
                {
                    let inner = arena
                        .push_expr(ExprNode {
                            kind: ExprKind::Int {
                                value: mag,
                                raw: raw_sym,
                            },
                            span,
                        })
                        .ok()?;
                    ExprKind::Unary {
                        op: UnaryOpKind::Neg,
                        expr: inner,
                    }
                } else if let Some(raw) = raw_slice
                    && let Ok(exact) = raw.parse::<u64>()
                {
                    ExprKind::Int {
                        value: exact,
                        raw: raw_sym,
                    }
                } else if let Some(v) = num.value().as_u64() {
                    ExprKind::Int {
                        value: v,
                        raw: raw_sym,
                    }
                } else if let Some(s) = num.value().as_i64() {
                    if let Ok(v) = u64::try_from(s) {
                        ExprKind::Int {
                            value: v,
                            raw: raw_sym,
                        }
                    } else {
                        let inner = arena
                            .push_expr(ExprNode {
                                kind: ExprKind::Int {
                                    value: s.unsigned_abs(),
                                    raw: raw_sym,
                                },
                                span,
                            })
                            .ok()?;
                        ExprKind::Unary {
                            op: UnaryOpKind::Neg,
                            expr: inner,
                        }
                    }
                } else {
                    ExprKind::Float { raw: raw_sym }
                }
            }
            Expression::String(s) => ExprKind::String(arena.intern(s.value()).ok()?),
            Expression::StringTemplate(t) => oracle_lower_template(source, t, arena, diagnostics)?,
            Expression::HeredocTemplate(h) => {
                oracle_lower_template(source, &h.template, arena, diagnostics)?
            }
            Expression::Parenthesis(p) => {
                return oracle_lower_expr(source, p.inner(), arena, diagnostics);
            }
            Expression::Variable(v) => ExprKind::Var(arena.intern(v.as_str()).ok()?),
            Expression::Array(arr) => {
                let mut ids: SmallVec<[ExprId; 8]> = SmallVec::new();
                for item in arr {
                    ids.push(oracle_lower_expr(source, item, arena, diagnostics)?);
                }
                ExprKind::Array(arena.push_expr_list(&ids).ok()?)
            }
            Expression::Object(obj) => {
                let mut entries: SmallVec<[ObjectEntry; 8]> = SmallVec::new();
                for (k, v) in obj {
                    let key_span = oracle_span(source.id(), k.span());
                    let key = match k {
                        ObjectKey::Ident(id) => {
                            ObjectKeyKind::Ident(arena.intern(id.as_str()).ok()?)
                        }
                        ObjectKey::Expression(ke) => {
                            ObjectKeyKind::Expr(oracle_lower_expr(source, ke, arena, diagnostics)?)
                        }
                    };
                    let value = oracle_lower_expr(source, v.expr(), arena, diagnostics)?;
                    entries.push(ObjectEntry {
                        key,
                        key_span,
                        value,
                    });
                }
                ExprKind::Object(arena.push_object_entries(&entries).ok()?)
            }
            Expression::Traversal(trav) => {
                let root = oracle_lower_expr(source, &trav.expr, arena, diagnostics)?;
                let mut ops: SmallVec<[TraversalOpNode; 4]> = SmallVec::new();
                for op in &trav.operators {
                    let op_span = oracle_span(source.id(), op.span());
                    let op_kind =
                        match op.value() {
                            TraversalOperator::GetAttr(i) => {
                                TraversalOpKind::GetAttr(arena.intern(i.as_str()).ok()?)
                            }
                            TraversalOperator::Index(ix) => TraversalOpKind::Index(
                                oracle_lower_expr(source, ix, arena, diagnostics)?,
                            ),
                            TraversalOperator::LegacyIndex(idx) => {
                                TraversalOpKind::LegacyIndex(*idx.value())
                            }
                            TraversalOperator::AttrSplat(_) | TraversalOperator::FullSplat(_) => {
                                TraversalOpKind::Splat
                            }
                        };
                    ops.push(TraversalOpNode {
                        kind: op_kind,
                        span: op_span,
                    });
                }
                ExprKind::Traversal {
                    root,
                    ops: arena.push_traversal_ops(&ops).ok()?,
                }
            }
            Expression::FuncCall(fc) => {
                let ns = match fc.name.namespace.as_slice() {
                    [] => None,
                    [single] => Some(arena.intern(single.as_str()).ok()?),
                    segments => {
                        let path = segments
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join("::");
                        diagnostics.push(multi_segment_namespace_diag(
                            &path,
                            fc.name.name.as_str(),
                            span,
                        ));
                        Some(arena.intern(&path).ok()?)
                    }
                };
                let name = arena.intern(fc.name.name.as_str()).ok()?;
                let name_span = oracle_span(source.id(), fc.name.name.span());
                if fc.args.expand_final() {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3004,
                            format!(
                                "variadic argument expansion (`...`) in call `{}(...)` is not supported",
                                fc.name.name.as_str()
                            ),
                        )
                        .with_span(span),
                    );
                }
                let mut args: SmallVec<[ExprId; 4]> = SmallVec::new();
                for a in &fc.args {
                    args.push(oracle_lower_expr(source, a, arena, diagnostics)?);
                }
                ExprKind::FuncCall {
                    ns,
                    name,
                    name_span,
                    args: arena.push_expr_list(&args).ok()?,
                }
            }
            Expression::Conditional(cond) => ExprKind::Conditional {
                cond: oracle_lower_expr(source, &cond.cond_expr, arena, diagnostics)?,
                then_expr: oracle_lower_expr(source, &cond.true_expr, arena, diagnostics)?,
                else_expr: oracle_lower_expr(source, &cond.false_expr, arena, diagnostics)?,
            },
            Expression::UnaryOp(u) => ExprKind::Unary {
                op: match *u.operator.value() {
                    UnaryOperator::Neg => UnaryOpKind::Neg,
                    UnaryOperator::Not => UnaryOpKind::Not,
                },
                expr: oracle_lower_expr(source, &u.expr, arena, diagnostics)?,
            },
            Expression::BinaryOp(b) => ExprKind::Binary {
                op: match *b.operator.value() {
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
                },
                lhs: oracle_lower_expr(source, &b.lhs_expr, arena, diagnostics)?,
                rhs: oracle_lower_expr(source, &b.rhs_expr, arena, diagnostics)?,
            },
            Expression::ForExpr(fe) => {
                if fe.grouping {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3004,
                            "`for` comprehension grouping mode (`...`) is not supported",
                        )
                        .with_span(span),
                    );
                }
                let key_var = match &fe.intro.key_var {
                    Some(k) => Some(arena.intern(k.as_str()).ok()?),
                    None => None,
                };
                let value_var = arena.intern(fe.intro.value_var.as_str()).ok()?;
                let collection =
                    oracle_lower_expr(source, &fe.intro.collection_expr, arena, diagnostics)?;
                let key_expr = match &fe.key_expr {
                    Some(ke) => Some(oracle_lower_expr(source, ke, arena, diagnostics)?),
                    None => None,
                };
                let value_expr = oracle_lower_expr(source, &fe.value_expr, arena, diagnostics)?;
                let cond = match &fe.cond {
                    Some(c) => Some(oracle_lower_expr(source, &c.expr, arena, diagnostics)?),
                    None => None,
                };
                ExprKind::ForExpr {
                    key_var,
                    value_var,
                    collection,
                    key_expr,
                    value_expr,
                    cond,
                }
            }
        };
        arena.push_expr(ExprNode { kind, span }).ok()
    }

    fn oracle_lower_template(
        source: &SourceFile,
        template: &hcl_edit::template::Template,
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
                    let id = arena
                        .push_expr(ExprNode {
                            kind: ExprKind::String(sym),
                            span: oracle_span(source.id(), lit.span()),
                        })
                        .ok()?;
                    parts.push(id);
                }
                TemplateElement::Interpolation(interp) => {
                    parts.push(oracle_lower_expr(source, &interp.expr, arena, diagnostics)?);
                }
                TemplateElement::Directive(dir) => {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3004,
                            "HCL template directives (`%{if ...}` / `%{for ...}`) are not supported",
                        )
                        .with_span(oracle_span(source.id(), dir.span())),
                    );
                    return Some(ExprKind::TemplateString(arena.intern("").ok()?));
                }
            }
        }
        Some(ExprKind::TemplateParts(arena.push_expr_list(&parts).ok()?))
    }

    // ------------------------------------------------------------------------
    // Canonical AST & Diagnostic Tree Serializer for Exact Parity Comparisons
    // ------------------------------------------------------------------------

    fn dump_arena(arena: &AstArena) -> String {
        let mut out = String::new();
        out.push_str("TOP_BLOCKS:\n");
        for &b in &arena.top_blocks {
            dump_block(arena, b, 1, &mut out);
        }
        out.push_str("TOP_ATTRS:\n");
        for &a in &arena.top_attrs {
            dump_attr(arena, a, 1, &mut out);
        }
        out
    }

    fn dump_indent(out: &mut String, depth: usize) {
        for _ in 0..depth {
            out.push_str("  ");
        }
    }

    fn dump_block(arena: &AstArena, id: BlockId, depth: usize, out: &mut String) {
        let Some(b) = arena.get_block(id) else {
            return;
        };
        dump_indent(out, depth);
        let ident = arena.resolve(b.ident).unwrap_or("<missing>");
        let _ = write!(
            out,
            "BLOCK {:?} {:?} ident_span={}..{} span={}..{}",
            b.kind, ident, b.ident_span.start, b.ident_span.end, b.span.start, b.span.end
        );
        for l in arena.labels(b.labels) {
            let lv = arena.resolve(l.value).unwrap_or("<missing>");
            let _ = write!(
                out,
                " LABEL({:?},{:?},{}..{})",
                l.kind, lv, l.span.start, l.span.end
            );
        }
        out.push('\n');
        for &a in arena.child_attrs(b.attrs) {
            dump_attr(arena, a, depth.saturating_add(1), out);
        }
        for &c in arena.child_blocks(b.blocks) {
            dump_block(arena, c, depth.saturating_add(1), out);
        }
    }

    fn dump_attr(arena: &AstArena, id: AttrId, depth: usize, out: &mut String) {
        let Some(a) = arena.get_attr(id) else {
            return;
        };
        dump_indent(out, depth);
        let key = arena.resolve(a.key).unwrap_or("<missing>");
        let _ = write!(
            out,
            "ATTR {:?} key_span={}..{} span={}..{} = ",
            key, a.key_span.start, a.key_span.end, a.span.start, a.span.end
        );
        dump_expr(arena, a.value, out);
        out.push('\n');
    }

    #[expect(
        clippy::too_many_lines,
        reason = "test-only canonical AST dumper formats every ExprKind variant"
    )]
    fn dump_expr(arena: &AstArena, id: ExprId, out: &mut String) {
        let Some(e) = arena.get_expr(id) else {
            out.push_str("<missing>");
            return;
        };
        let _ = write!(out, "@{}..{}:", e.span.start, e.span.end);
        match e.kind {
            ExprKind::Null => out.push_str("Null"),
            ExprKind::Bool(b) => {
                let _ = write!(out, "Bool({b})");
            }
            ExprKind::Int { value, raw } => {
                let r = arena.resolve(raw).unwrap_or("");
                let _ = write!(out, "Int({value},{r:?})");
            }
            ExprKind::Float { raw } => {
                let r = arena.resolve(raw).unwrap_or("");
                let _ = write!(out, "Float({r:?})");
            }
            ExprKind::String(s) => {
                let r = arena.resolve(s).unwrap_or("");
                let _ = write!(out, "Str({r:?})");
            }
            ExprKind::TemplateString(s) => {
                let r = arena.resolve(s).unwrap_or("");
                let _ = write!(out, "TplStr({r:?})");
            }
            ExprKind::TemplateParts(r) => {
                out.push_str("TplParts[");
                for (i, &p) in arena.expr_list(r).iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    dump_expr(arena, p, out);
                }
                out.push(']');
            }
            ExprKind::Array(r) => {
                out.push_str("Arr[");
                for (i, &p) in arena.expr_list(r).iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    dump_expr(arena, p, out);
                }
                out.push(']');
            }
            ExprKind::Object(r) => {
                out.push_str("Obj{");
                for (i, entry) in arena.object_entries(r).iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(out, "k@{}..{}:", entry.key_span.start, entry.key_span.end);
                    match entry.key {
                        ObjectKeyKind::Ident(s) => {
                            let _ = write!(out, "Id({:?})", arena.resolve(s).unwrap_or(""));
                        }
                        ObjectKeyKind::Expr(ke) => {
                            out.push_str("Ex(");
                            dump_expr(arena, ke, out);
                            out.push(')');
                        }
                    }
                    out.push('=');
                    dump_expr(arena, entry.value, out);
                }
                out.push('}');
            }
            ExprKind::Var(s) => {
                let _ = write!(out, "Var({:?})", arena.resolve(s).unwrap_or(""));
            }
            ExprKind::Traversal { root, ops } => {
                out.push_str("Trav(");
                dump_expr(arena, root, out);
                for op in arena.traversal_ops(ops) {
                    let _ = write!(out, "@{}..{}:", op.span.start, op.span.end);
                    match op.kind {
                        TraversalOpKind::GetAttr(s) => {
                            let _ = write!(out, ".{:?}", arena.resolve(s).unwrap_or(""));
                        }
                        TraversalOpKind::Index(ix) => {
                            out.push('[');
                            dump_expr(arena, ix, out);
                            out.push(']');
                        }
                        TraversalOpKind::LegacyIndex(idx) => {
                            let _ = write!(out, ".{idx}");
                        }
                        TraversalOpKind::Splat => out.push_str(".*"),
                    }
                }
                out.push(')');
            }
            ExprKind::FuncCall {
                ns,
                name,
                name_span,
                args,
            } => {
                out.push_str("Call(");
                if let Some(n) = ns {
                    let _ = write!(out, "{:?}::", arena.resolve(n).unwrap_or(""));
                }
                let _ = write!(
                    out,
                    "{:?}@{}..{}(",
                    arena.resolve(name).unwrap_or(""),
                    name_span.start,
                    name_span.end
                );
                for (i, &a) in arena.expr_list(args).iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    dump_expr(arena, a, out);
                }
                out.push_str("))");
            }
            ExprKind::Conditional {
                cond,
                then_expr,
                else_expr,
            } => {
                out.push_str("Cond(");
                dump_expr(arena, cond, out);
                out.push('?');
                dump_expr(arena, then_expr, out);
                out.push(':');
                dump_expr(arena, else_expr, out);
                out.push(')');
            }
            ExprKind::Unary { op, expr } => {
                let _ = write!(out, "Un({op:?},");
                dump_expr(arena, expr, out);
                out.push(')');
            }
            ExprKind::Binary { op, lhs, rhs } => {
                let _ = write!(out, "Bin({op:?},");
                dump_expr(arena, lhs, out);
                out.push(',');
                dump_expr(arena, rhs, out);
                out.push(')');
            }
            ExprKind::ForExpr {
                key_var,
                value_var,
                collection,
                key_expr,
                value_expr,
                cond,
            } => {
                out.push_str("For(");
                if let Some(kv) = key_var {
                    let _ = write!(out, "{:?},", arena.resolve(kv).unwrap_or(""));
                }
                let _ = write!(out, "{:?} in ", arena.resolve(value_var).unwrap_or(""));
                dump_expr(arena, collection, out);
                out.push_str(" : ");
                if let Some(ke) = key_expr {
                    dump_expr(arena, ke, out);
                    out.push_str(" => ");
                }
                dump_expr(arena, value_expr, out);
                if let Some(cd) = cond {
                    out.push_str(" if ");
                    dump_expr(arena, cd, out);
                }
                out.push(')');
            }
        }
    }

    type DiagSummary = Vec<(DiagCode, Option<(u32, u32)>, String)>;

    fn diag_summary(env: &DiagnosticEnvelope) -> DiagSummary {
        env.diagnostics
            .iter()
            .map(|d| {
                (
                    d.code,
                    d.primary_span.map(|s| (s.start, s.end)),
                    d.message.clone(),
                )
            })
            .collect()
    }

    fn assert_matches_oracle(label: &str, hcl: &str) {
        let sf = SourceFile::new(FileId(0), label, hcl).expect("source file");
        let oracle = oracle_parse_body(&sf).expect("oracle must accept valid HCL");
        let direct = parse_source(&sf);
        assert_eq!(
            dump_arena(&direct.arena),
            dump_arena(&oracle.arena),
            "AST/span mismatch against hcl-edit oracle for `{label}`"
        );
        assert_eq!(
            diag_summary(&direct.diagnostics),
            diag_summary(&oracle.diagnostics),
            "diagnostic mismatch against hcl-edit oracle for `{label}`"
        );
    }

    fn collect_hcl_files(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    collect_hcl_files(&p, out);
                } else if p.extension().and_then(|e| e.to_str()) == Some("hcl") {
                    out.push(p);
                }
            }
        }
    }

    #[test]
    fn differential_parity_across_all_repo_hcl_files() {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo_root = crate_dir
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");

        let mut files = Vec::new();
        collect_hcl_files(&repo_root.join("examples"), &mut files);
        collect_hcl_files(&repo_root.join("protocols"), &mut files);
        collect_hcl_files(&crate_dir.join("tests/fixtures"), &mut files);
        files.sort();

        assert!(
            files.len() >= 45,
            "expected >= 45 repo .hcl files, found {}",
            files.len()
        );

        for path in &files {
            let text = fs::read_to_string(path).expect("read repo hcl file");
            let label = path
                .strip_prefix(repo_root)
                .unwrap_or(path)
                .display()
                .to_string();
            let sf = SourceFile::new(FileId(0), label.as_str(), text.as_str()).expect("sf");
            if let Ok(oracle) = oracle_parse_body(&sf) {
                let direct = parse_source(&sf);
                assert_eq!(
                    dump_arena(&direct.arena),
                    dump_arena(&oracle.arena),
                    "AST mismatch on repo file `{label}`"
                );
                assert_eq!(
                    diag_summary(&direct.diagnostics),
                    diag_summary(&oracle.diagnostics),
                    "diagnostic mismatch on repo file `{label}`"
                );
            } else {
                // If a fixture is intentionally invalid HCL, direct parser must also report
                // diagnostics.
                let direct = parse_source(&sf);
                assert!(
                    !direct.diagnostics.diagnostics.is_empty(),
                    "expected diagnostics on invalid fixture `{label}`"
                );
            }
        }
    }

    #[test]
    fn unicode_ident_predicates_match_hcl_edit_across_all_1112064_scalars() {
        let mut checked = 0usize;
        let mut buf = String::with_capacity(8);
        for cp in 0u32..=0x10_FFFF {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            checked = checked.saturating_add(1);

            buf.clear();
            buf.push(ch);
            let hcl_start = hcl_edit::Ident::try_new(buf.as_str()).is_ok();
            assert_eq!(
                is_hcl_id_start(ch),
                hcl_start,
                "is_hcl_id_start mismatch at U+{cp:04X}"
            );

            buf.clear();
            buf.push('a');
            buf.push(ch);
            let hcl_cont = hcl_edit::Ident::try_new(buf.as_str()).is_ok();
            assert_eq!(
                is_hcl_id_continue(ch),
                hcl_cont,
                "is_hcl_id_continue mismatch at U+{cp:04X}"
            );
        }
        assert_eq!(
            checked, 1_112_064,
            "must exhaustively verify all 1,112,064 Unicode scalar values"
        );
    }

    #[test]
    fn differential_parity_comments_with_namespace_operator_and_unicode_idents() {
        let combining_acute = char::from_u32(0x0301).expect("U+0301");
        let greek_alpha = char::from_u32(0x03B1).expect("U+03B1");
        let decomposed = format!("cafe{combining_acute}");
        let greek_ident = format!("{greek_alpha}_beta{combining_acute}");

        let cases = [
            ("block_comment_double_colon", "a = foo /* provider::fn */\n"),
            ("slash_comment_double_colon", "a = foo // provider::fn\n"),
            ("hash_comment_double_colon", "a = foo # provider::fn\n"),
            (
                "block_comment_between_ns_and_call",
                "a = ns /* c1 */ :: /* c2 */ fn(1, 2)\n",
            ),
            ("div_then_block_comment", "a = 10 / /* divisor */ 2\n"),
            ("expr_then_slash_comment", "a = 10 / 2 // trailing\n"),
            (
                "decomposed_unicode_ident",
                &format!(
                    "locals {{\n  {decomposed} = 42\n  {greek_ident} = local.{decomposed}\n}}\n"
                ),
            ),
            (
                "unicode_block_and_label",
                &format!("position \"{decomposed}\" {{\n  ref = {greek_ident}\n}}\n"),
            ),
        ];

        for (name, src) in cases {
            assert_matches_oracle(name, src);
        }
    }

    #[expect(
        clippy::literal_string_with_formatting_args,
        reason = "HCL2 template interpolation syntax `${...}` is intentionally tested as raw HCL source"
    )]
    #[test]
    fn differential_parity_templates_heredocs_and_escapes() {
        let cases = [
            (
                "nested_templates",
                "a = \"prefix ${outer(\"inner ${x}\")} suffix\"\n",
            ),
            (
                "escaped_markers_plain_string",
                "a = \"literal $${not_interp} and %%{not_dir} and $$plain %%plain\"\n",
            ),
            (
                "escaped_markers_in_template",
                "a = \"${x} $${escaped} %%{escaped} ${~ y ~}\"\n",
            ),
            (
                "string_escapes",
                r#"a = "line1\nline2\r\t\"\\\/\b\f\u2665\U0001F600""#,
            ),
            (
                "empty_heredoc_and_prefix_delim",
                "a = <<EOF\nEOF\nb = <<EOFTF\nhello\nEOFTF\n",
            ),
            (
                "heredoc_prefix_substring_in_body",
                "c = <<EOF\nline1\nEOF_NOT\nline2\nEOF\n",
            ),
            (
                "indented_heredoc_plain",
                "a = <<-EOT\n    line one\n      line two\n\n    line four\n  EOT\n",
            ),
            (
                "indented_heredoc_with_interp",
                "a = <<-EOT\n    hello ${name}!\n      world $${lit}\n  EOT\n",
            ),
            (
                "indented_heredoc_smaller_later_indent",
                "a = <<-EOF\n    hello ${x}\n  world\nEOF\n",
            ),
            (
                "indented_heredoc_empty_line_between_fragments",
                "a = <<-EOF\n  hello ${x}\n\n  world\nEOF\n",
            ),
            (
                "indented_heredoc_same_line_tail_after_interp",
                "a = <<-EOF\n  ${x}tail\n    world\nEOF\n",
            ),
            (
                "indented_heredoc_interp_at_col0",
                "a = <<-EOT\n${x}\n  indented\n  EOT\n",
            ),
            (
                "heredoc_ending_with_interp_before_newline",
                "a = <<EOF\n${x}\nEOF\n",
            ),
            (
                "heredoc_crlf",
                "a = <<-EOF\r\n  hello\r\n  world\r\n  EOF\r\n",
            ),
            (
                "template_if_directive_e3004",
                "a = \"pre %{if cond}yes%{else}no%{endif} post\"\n",
            ),
            (
                "template_for_directive_e3004",
                "a = <<EOF\n%{for k, v in items~}\n${k}=${v}\n%{~endfor}\nEOF\n",
            ),
        ];

        for (name, src) in cases {
            assert_matches_oracle(name, src);
        }
    }

    #[test]
    fn differential_parity_expressions_precedence_comprehensions_objects_and_calls() {
        let cases = [
            (
                "precedence_and_associativity",
                "a = 1 + 2 * 3 / 4 % 5 - 6\nb = 1 < 2 <= 3 > 4 >= 5 == true != false && true || false\nc = 1 == 1 == true\nd = (1 + 2) * (3 - 4)\n",
            ),
            (
                "ternary_right_associative",
                "a = c1 ? t1 : c2 ? t2 : f2\nb = c1 ? c2 ? t : m : f\nc = 1 + 2 == 3 ? 10 + 1 : 20 + 2\n",
            ),
            (
                "negative_numbers_and_unary",
                "a = -42\nb = - 42\nc = -0\nd = - 0\ne = -1.5\nf = -1e3\ng = -18446744073709551615\nh = -x\ni = -(1 + 2)\nj = !flag\nk = !!a.b\nl = --1\n",
            ),
            (
                "traversals_and_splats",
                "a = x.y.0[1].*.z[*].w\nb = (var.amount)[0]\nc = foo . bar [ 1 + 2 ]\n",
            ),
            (
                "for_comprehensions",
                "a = [for v in list : v * 2]\nb = [for k, v in map : k if v > 0]\nc = {for k, v in map : k => v}\nd = {for v in list : v.k => v.v... if v.ok}\ne = [format(\"%s\", x)]\nf = { format = 1 }\n",
            ),
            (
                "objects_and_keys",
                "o = {\n  bare = 1,\n  \"quoted\" : 2\n  (asset.weth_base) = 3 # comment\n  (bare) = 4,\n  true = 5,\n}\nempty = {}\n",
            ),
            (
                "objects_namespaced_call_keys_and_bare_keys",
                "a = { ns::key() = 1 }\nb = { ns::key() : 1 }\nc = { a::b::key(1) = 2 }\nd = { foo: 1 }\ne = { foo = 1 }\nf = { ns /* c */ :: key() = 3 }\n",
            ),
            (
                "func_calls_and_namespaces",
                "a = f()\nb = f(1, 2,)\nc = ns::fn(1, 2)\nd = a::b::fn(1)\ne = f(xs...)\nf = true()\n",
            ),
            (
                "one_line_and_multiline_blocks",
                "empty {}\noneline { x = 1 }\nlabelled \"s\" bare {\n  nested {\n    v = [1, 2,]\n  }\n}\n",
            ),
            (
                "multiline_inside_delimiters",
                "a = (\n  1 +\n  2 *\n  3\n)\nb = [\n  1,\n  2,\n]\nc = fn(\n  1,\n  2\n)\n",
            ),
            (
                "nested_quoted_ternary_in_template",
                "a = \"${var.l ? \"us-east-1.\" : \"\"}\"\n",
            ),
            (
                "traversal_on_call_and_number",
                "a = fn(1, 2).out[0]\nb = 123.foo\nc = foo :: bar ()\n",
            ),
            (
                "boundary_floats_and_empty_literals",
                "a = 0.0\nb = 1e0\nc = 1.7976931348623157e308\nd = \"\"\ne = []\nf = {}\n",
            ),
            (
                "escaped_block_label_and_multiline_after_array",
                "block \"a\\\"b\" bare-label {\n  x = [1, 2]\n  + [3]\n}\n",
            ),
        ];

        for (name, src) in cases {
            assert_matches_oracle(name, src);
        }

        // HCL2 spec check: empty `<<EOF\nEOF` closes immediately even when another `<<EOF` appears
        // later in the same document.
        let sf = SourceFile::new(
            FileId(0),
            "consecutive_same_heredoc.hcl",
            "a = <<EOF\nEOF\nb = <<EOF\nhi\nEOF\n",
        )
        .expect("sf");
        let parsed = parse_source(&sf);
        assert!(
            parsed.diagnostics.diagnostics.is_empty(),
            "consecutive same-delim heredocs must parse cleanly: {:?}",
            parsed.diagnostics.diagnostics
        );
        assert_eq!(
            parsed.arena.top_attrs.len(),
            2,
            "expected two separate top-level attributes"
        );
    }

    #[test]
    fn indented_heredoc_preserves_zero_indentation_across_interpolated_fragments() {
        // HCL2 indented-heredoc spec: any nonempty line starting at column 0 in ANY literal
        // fragment sets common indentation to 0 (no characters chopped off). Note that
        // `hcl-edit 0.9.9` has an upstream bug where `min_leading_whitespace` returns `None` on
        // column-0 lines, causing earlier fragments' indent to chop leading characters off later
        // fragments; verify exact HCL2-spec preservation directly here.
        let extract_template_parts = |src: &str| -> Vec<String> {
            let sf = SourceFile::new(FileId(0), "heredoc.hcl", src).expect("sf");
            let parsed = parse_source(&sf);
            assert!(
                parsed.diagnostics.diagnostics.is_empty(),
                "unexpected diagnostics for `{src}`: {:?}",
                parsed.diagnostics.diagnostics
            );
            let &attr_id = parsed.arena.top_attrs.first().expect("top attr");
            let attr = parsed.arena.get_attr(attr_id).expect("attr node");
            let expr = parsed.arena.get_expr(attr.value).expect("expr");
            let ExprKind::TemplateParts(range) = expr.kind else {
                return vec![format!("unexpected:{:?}", expr.kind)];
            };
            parsed
                .arena
                .expr_list(range)
                .iter()
                .map(|&part_id| {
                    let part = parsed.arena.get_expr(part_id).expect("part");
                    match part.kind {
                        ExprKind::String(sym) => {
                            format!("lit:{:?}", parsed.arena.resolve(sym).expect("lit sym"))
                        }
                        ExprKind::Var(sym) => {
                            format!("var:{}", parsed.arena.resolve(sym).expect("var sym"))
                        }
                        other => format!("other:{other:?}"),
                    }
                })
                .collect()
        };

        assert_eq!(
            extract_template_parts("a = <<-EOF\n  hello ${x}\nworld\nEOF\n"),
            vec![
                "lit:\"  hello \"".to_string(),
                "var:x".to_string(),
                "lit:\"\\nworld\\n\"".to_string(),
            ]
        );
        assert_eq!(
            extract_template_parts("a = <<-EOF\nhello ${x}\n  world\nEOF\n"),
            vec![
                "lit:\"hello \"".to_string(),
                "var:x".to_string(),
                "lit:\"\\n  world\\n\"".to_string(),
            ]
        );
        assert_eq!(
            extract_template_parts("a = <<-EOF\n  ${x}tail\n    world\nEOF\n"),
            vec![
                "lit:\"\"".to_string(),
                "var:x".to_string(),
                "lit:\"tail\\n  world\\n\"".to_string(),
            ]
        );
        assert_eq!(
            extract_template_parts("a = <<-EOF\n  hello ${x}\n\n  world\nEOF\n"),
            vec![
                "lit:\"hello \"".to_string(),
                "var:x".to_string(),
                "lit:\"\\n\\nworld\\n\"".to_string(),
            ]
        );
        assert_eq!(
            extract_template_parts("a = <<-EOF\n    hello ${x}\n  world\nEOF\n"),
            vec![
                "lit:\"  hello \"".to_string(),
                "var:x".to_string(),
                "lit:\"\\nworld\\n\"".to_string(),
            ]
        );
    }

    #[test]
    fn error_and_recovery_parity_for_malformed_and_adversarial_inputs() {
        let invalid_cases = [
            ("duplicate_attr", "a = 1\na = 2\n"),
            ("duplicate_obj_ident_key", "o = { a = 1, a = 2 }\n"),
            ("duplicate_obj_expr_key", "o = { \"a\" = 1, \"a\" = 2 }\n"),
            ("missing_newline_between_blocks", "a {} b {}\n"),
            ("missing_newline_before_closing_brace", "a {\n  x = 1 }\n"),
            ("oneline_two_attrs", "a { x = 1 y = 2 }\n"),
            ("oneline_nested_block", "a { b {} }\n"),
            ("unterminated_string", "a = \"hello\n"),
            ("unterminated_block_comment", "a = 1 /* oops\n"),
            ("unterminated_heredoc", "a = <<EOF\nhello\n"),
            ("invalid_escape_q", r#"a = "\q""#),
            ("invalid_surrogate_escape", r#"a = "\uD800""#),
            ("invalid_array_leading_comma", "a = [, 1]\n"),
            ("invalid_func_ellipsis_only", "a = f(...)\n"),
            ("invalid_func_comma_only", "a = f(,)\n"),
            ("invalid_obj_missing_sep", "a = { x = 1 y = 2 }\n"),
            ("invalid_obj_comment_no_newline", "a = { x = 1 # c }"),
            ("invalid_for_as_object_key", "a = { for = 1 }\n"),
            ("invalid_float_overflow", "a = 1e999\n"),
            ("invalid_float_missing_exp", "a = 1e+\n"),
            ("invalid_binary_newline_top", "a = 1\n+ 2\n"),
        ];

        for (name, src) in invalid_cases {
            let sf = SourceFile::new(FileId(0), name, src).expect("sf");
            assert!(
                oracle_parse_body(&sf).is_err(),
                "oracle unexpectedly accepted invalid case `{name}`"
            );
            let direct = parse_source(&sf);
            assert!(
                direct
                    .diagnostics
                    .diagnostics
                    .iter()
                    .any(|d| d.code == DiagCode::E0001),
                "direct parser must emit E0001 for `{name}`, got {:?}",
                direct.diagnostics.diagnostics
            );
        }

        // Oversized unquoted integer must still trigger E0102 with remediation!
        let oversized = SourceFile::new(
            FileId(0),
            "oversized.hcl",
            "deposit \"d\" {\n  amount = 18446744073709551616\n}\n",
        )
        .expect("sf");
        let parsed = parse_source(&oversized);
        assert!(
            parsed
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E0102),
            "expected E0102 for oversized integer, got {:?}",
            parsed.diagnostics.diagnostics
        );

        // Deeply nested / long binary chains must fail closed cleanly with E0001 (zero stack
        // overflow!).
        let deep_parens = format!("a = {}1{}\n", "(".repeat(2_000), ")".repeat(2_000));
        let deep_blocks = format!("{}{}\n", "b {\n".repeat(500), "}\n".repeat(500));
        let deep_binary = format!("a = 1{}\n", " + 1".repeat(2_000));
        for (name, src) in [
            ("deep_parens", deep_parens.as_str()),
            ("deep_blocks", deep_blocks.as_str()),
            ("deep_binary", deep_binary.as_str()),
        ] {
            let sf = SourceFile::new(FileId(0), name, src).expect("sf");
            let parsed = parse_source(&sf);
            assert!(
                parsed
                    .diagnostics
                    .diagnostics
                    .iter()
                    .any(|d| d.code == DiagCode::E0001),
                "deep adversarial input `{name}` must fail closed with E0001"
            );
        }
    }
}
