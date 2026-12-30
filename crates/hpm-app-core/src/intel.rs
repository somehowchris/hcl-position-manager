//! Instant `< 5 ms` offline HCL language intelligence engine wrapping `hpm-hcl` directly
//! (`ADR-031 §2.2`, `SPEC-17` `NAT-003`).
//!
//! Provides pure synchronous, zero-I/O, zero-WASM analysis for Strategy Score IDE surfaces across
//! macOS, iPadOS, Linux/Windows desktop, and mobile diff viewers:
//! - Structured diagnostics (`line`, `col`, `severity`, `code`, `message`, `help`, `quick_fixes`)
//! - Hierarchical semantic symbol outline (`workspace`, `asset`, `position`, `risk_mandate`, `action`, `module`, ...)
//! - Context-aware cursor completions & top-level block keyword catalog (`BLOCK_SCHEMAS`)
//! - Flow graph summary (mode, nodes, edges, positions, actions, waves, chains)
//! - Cached document for cursor motion and a bounded restore point for undoing a typo.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use hpm_domain::{FileId, SourceFile};
use hpm_hcl::intel::{
    CompletionItemDto, DiagnosticSeverityDto, DocumentSymbols, HclCompletionsResponse,
    HclHoverResponse, IntelDiagnosticDto, Utf16LineIndex, Utf16Mapper, build_diagnostics,
    complete_at_cursor, complete_local_at_cursor_with_limit, cursor_recovery_patch_key,
    extract_ast_fallback_summary_from_arena, hover_at_cursor, hover_at_cursor_with_arena,
    recover_parsed_arena,
};
use hpm_hcl::{
    AstArena, BLOCK_SCHEMAS, BlockId, BlockKind, CompileMode, CompileOptions, CompiledFile,
    ModuleResolutionPolicy, blake3_hash_bytes, compile_any_parsed, parse_source,
};
use serde::{Deserialize, Serialize};

/// Defensive upper cap on HCL editor source bytes analyzed synchronously (`2 MiB`).
pub const MAX_HCL_SOURCE_BYTES: usize = 2 * 1024 * 1024;

const SCORE_COMPLETION_LIMIT: usize = 32;

// A restore point also owns its parsed arena and symbol index. Restrict this extra
// retention to small documents and drop it on the very next different analysis.
const MAX_UNDO_SOURCE_BYTES: usize = 128 * 1024;
const MAX_UNDO_EDIT_BYTES: usize = 4; // One UTF-8 scalar can occupy four bytes.

/// Compact diagnostic severity tag for native shells.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-level HCL diagnostic severity matching hpm-hcl::intel"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HclDiagSeverity {
    /// Blocks compilation or planning.
    Error,
    /// Non-blocking warning.
    Warning,
    /// Informational hint.
    Info,
}

impl From<DiagnosticSeverityDto> for HclDiagSeverity {
    fn from(sev: DiagnosticSeverityDto) -> Self {
        match sev {
            DiagnosticSeverityDto::Error => Self::Error,
            DiagnosticSeverityDto::Warning => Self::Warning,
            DiagnosticSeverityDto::Info => Self::Info,
        }
    }
}

/// Flattened editor diagnostic with 1-based line/column coordinates, stable `code`, and optional
/// remediation guidance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HclDiagnostic {
    /// Deterministic diagnostic ID (`"${code}:${line}:${col}:${idx}"`).
    pub id: String,
    /// Short canonical diagnostic code (e.g., `"E0001"`, `"E1002"`).
    pub code: String,
    /// Prefixed HPM code (e.g., `"HPM-E1002"`).
    pub hpm_code: String,
    /// Diagnostic severity (`error` / `warning` / `info`).
    pub severity: HclDiagSeverity,
    /// 1-based start line.
    pub line: u32,
    /// 1-based start UTF-16 column.
    pub col: u32,
    /// 1-based end line.
    pub end_line: u32,
    /// 1-based end UTF-16 column.
    pub end_col: u32,
    /// Primary human-readable message.
    pub message: String,
    /// Optional remediation help guidance.
    pub help: Option<String>,
    /// Number of structured quick-fixes available for this diagnostic.
    pub quick_fix_count: usize,
}

/// Semantic outline symbol extracted directly from the parsed `hpm-hcl` [`AstArena`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HclSymbolOutline {
    /// HCL block keyword (e.g., `"workspace"`, `"asset"`, `"position"`, `"risk_mandate"`, `"action"`).
    pub kind: String,
    /// Primary block label (or block keyword when unlabeled).
    pub name: String,
    /// Optional secondary label (e.g., resource instance name in Schema 2.0.0).
    pub secondary_label: Option<String>,
    /// Nesting depth (`0` for top-level blocks).
    pub depth: u8,
    /// 1-based start line.
    pub line: u32,
    /// 1-based start UTF-16 column.
    pub col: u32,
    /// 1-based end line.
    pub end_line: u32,
}

/// Concise block keyword or context completion entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HclCompletionItem {
    /// Displayed completion label.
    pub label: String,
    /// Snippet / text inserted upon acceptance.
    pub insert_text: String,
    /// Semantic kind tag (e.g., `"block"`, `"attribute"`, `"function"`, `"asset"`).
    pub kind: String,
    /// Concise detail / signature badge.
    pub detail: String,
}

/// Concise flow / DAG summary derived from offline compilation (or AST fallback while typing).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HclFlowSummary {
    /// `"solved"` when full Stage-1 compilation succeeded, `"ast_fallback"` on partial/erroneous
    /// buffers, or `"empty"`.
    pub mode: String,
    /// Detected HCL schema generation (`"v1"` or `"v2"`).
    pub schema_generation: String,
    /// Canonical `0x...` `ProgramId` / digest when compilation succeeded.
    pub program_id: Option<String>,
    /// Total graph nodes extracted.
    pub node_count: usize,
    /// Total dependency/flow edges extracted.
    pub edge_count: usize,
    /// Count of declared position blocks.
    pub position_count: usize,
    /// Count of declared action/call nodes.
    pub action_count: usize,
    /// Distinct execution chains referenced.
    pub chains: Vec<String>,
}

/// Complete offline Strategy Score intelligence payload stored in [`crate::model::ScoreSlice`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HclAnalysis {
    /// Monotonic document version analyzed.
    pub version: u64,
    /// `true` iff zero `Error`-severity diagnostics were emitted.
    pub ok: bool,
    /// Hex-encoded 32-byte BLAKE3 digest of the analyzed UTF-8 source buffer.
    pub source_blake3_hex: String,
    /// Total error diagnostics count.
    pub error_count: usize,
    /// Total warning diagnostics count.
    pub warning_count: usize,
    /// Structured line/col diagnostics from `hpm-hcl`.
    pub diagnostics: Vec<HclDiagnostic>,
    /// Hierarchical semantic symbol outline (`workspace`, `asset`, `position`, ...).
    pub symbols: Vec<HclSymbolOutline>,
    /// Context-aware completions at the current caret (or top-level block keywords when empty).
    pub completions: Vec<HclCompletionItem>,
    /// Compiled or AST-fallback flow summary.
    pub flow_summary: HclFlowSummary,
}

/// Parsed document cache with one restore point for undoing a typo.
///
/// A small edit that introduces errors can retain a clean draft if both sources
/// are at most 128 KiB. The next distinct analysis can reuse that draft only
/// when its normalized path and source bytes match.
#[derive(Debug, Default)]
pub struct HclIntelCache {
    slot: Option<CachedHclDoc>,
    undo: Option<Box<CachedHclDoc>>,
    cursor_slot: Option<ParsedCursorCache>,
    fallback_analysis: Option<HclAnalysis>,
}

#[derive(Debug)]
struct CachedRecoveredDoc {
    patch_key: Option<(usize, usize)>,
    arena: Option<AstArena>,
    syms: DocumentSymbols,
}

#[derive(Debug)]
struct ParsedCursorCache {
    source: Box<str>,
    has_syntax_errors: bool,
    arena: AstArena,
    line_index: Utf16LineIndex,
    syms: Option<DocumentSymbols>,
    recovered: Option<CachedRecoveredDoc>,
}

impl ParsedCursorCache {
    fn parse(source: &str) -> Option<Self> {
        let source_file = SourceFile::new(FileId(0), "strategy.hcl", source).ok()?;
        let parsed = parse_source(&source_file);
        let has_syntax_errors = parsed.diagnostics.has_errors();
        let line_index = Utf16LineIndex::new(source);
        Some(Self {
            source: Box::from(source),
            has_syntax_errors,
            arena: parsed.arena,
            line_index,
            syms: None,
            recovered: None,
        })
    }

    #[inline]
    fn matches_source(&self, source: &str) -> bool {
        self.source.len() == source.len() && self.source.as_ref() == source
    }

    fn ensure_cursor_view(
        &mut self,
        source: &str,
        cursor_byte: usize,
    ) -> (&AstArena, &DocumentSymbols, &Utf16LineIndex) {
        if !self.has_syntax_errors {
            let syms = self
                .syms
                .get_or_insert_with(|| DocumentSymbols::from_arena(&self.arena));
            return (&self.arena, syms, &self.line_index);
        }
        let patch_key = cursor_recovery_patch_key(source, cursor_byte);
        let needs_rebuild = self
            .recovered
            .as_ref()
            .is_none_or(|rec| rec.patch_key != patch_key);
        if needs_rebuild {
            let arena_opt = recover_parsed_arena(source, Some(cursor_byte), &self.arena);
            let syms = arena_opt.as_ref().map_or_else(
                || DocumentSymbols::from_arena(&self.arena),
                DocumentSymbols::from_arena,
            );
            self.recovered = Some(CachedRecoveredDoc {
                patch_key,
                arena: arena_opt,
                syms,
            });
        }
        if let Some(rec) = self.recovered.as_ref() {
            let arena = rec.arena.as_ref().unwrap_or(&self.arena);
            (arena, &rec.syms, &self.line_index)
        } else {
            let syms = self
                .syms
                .get_or_insert_with(|| DocumentSymbols::from_arena(&self.arena));
            (&self.arena, syms, &self.line_index)
        }
    }
}

#[derive(Debug)]
struct CachedHclDoc {
    logical_path: String,
    parsed: ParsedCursorCache,
    cached_clamped_cursor: Option<usize>,
    cached_analysis: HclAnalysis,
}

impl CachedHclDoc {
    fn can_undo_to(&self, previous: &Self) -> bool {
        let before = &previous.parsed.source;
        let after = &self.parsed.source;
        let longer = before.len().max(after.len());
        if self.cached_analysis.ok
            || !previous.cached_analysis.ok
            || longer > MAX_UNDO_SOURCE_BYTES
            || before.len().abs_diff(after.len()) > MAX_UNDO_EDIT_BYTES
            || self.logical_path != previous.logical_path
        {
            return false;
        }

        // A paste can replace the whole document without changing its length.
        // Keep only edits confined to a small range between unchanged bytes.
        let prefix = before
            .bytes()
            .zip(after.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = before
            .bytes()
            .rev()
            .zip(after.bytes().rev())
            .take_while(|(a, b)| a == b)
            .count();
        longer <= prefix + suffix + MAX_UNDO_EDIT_BYTES
    }

    fn matches_analysis(&self, path: &str, source: &str, analysis: &HclAnalysis) -> bool {
        source.len() <= MAX_HCL_SOURCE_BYTES
            && self.parsed.source.len() == source.len()
            && self.logical_path == normalize_logical_path(path)
            && !analysis.source_blake3_hex.is_empty()
            && self.cached_analysis.source_blake3_hex == analysis.source_blake3_hex
    }

    fn clamped_cursor(&self, source: &str, cursor_utf16: usize) -> usize {
        let mapper = Utf16Mapper::from_index(source, &self.parsed.line_index);
        cursor_utf16.min(mapper.total_utf16())
    }

    fn refresh_completions_for_cursor(&mut self, source: &str, clamped_cursor: usize) {
        if self.cached_clamped_cursor == Some(clamped_cursor) {
            return;
        }
        let cursor_byte = {
            let mapper = Utf16Mapper::from_index(source, &self.parsed.line_index);
            mapper.utf16_to_byte(clamped_cursor)
        };
        let (arena, syms, line_index) = self.parsed.ensure_cursor_view(source, cursor_byte);
        let mapper = Utf16Mapper::from_index(source, line_index);
        let cursor_completions = complete_local_at_cursor_with_limit(
            clamped_cursor,
            &mapper,
            arena,
            syms,
            SCORE_COMPLETION_LIMIT,
        );
        self.cached_analysis.completions = project_completions_or_keywords(cursor_completions);
        self.cached_clamped_cursor = Some(clamped_cursor);
    }
}

impl HclIntelCache {
    /// Creates an empty document cache.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slot: None,
            undo: None,
            cursor_slot: None,
            fallback_analysis: None,
        }
    }

    /// Analyzes `source` synchronously (`< 5 ms` target), reusing the internal
    /// document cache when `(path, source)` match (recomputing only cursor completions on
    /// cursor-only motions).
    pub fn analyze(
        &mut self,
        path: &str,
        source: &str,
        version: u64,
        cursor_utf16: usize,
    ) -> HclAnalysis {
        let analysis = self.analyze_ref(path, source, version, cursor_utf16);
        duplicate_hcl_analysis(analysis)
    }

    /// Borrows the cached [`HclAnalysis`] for `(path, source, cursor_utf16)` with zero allocations
    /// on exact cache hit (same path, source bytes, and clamped cursor) and cursor-only completion
    /// recomputation on cursor-only motions.
    pub fn analyze_ref(
        &mut self,
        path: &str,
        source: &str,
        version: u64,
        cursor_utf16: usize,
    ) -> &HclAnalysis {
        let logical_path = normalize_logical_path(path);
        if self.select_cached_document(logical_path, source) {
            if let Some(doc) = self.slot.as_mut() {
                let clamped_cursor = doc.clamped_cursor(source, cursor_utf16);
                doc.refresh_completions_for_cursor(source, clamped_cursor);
                doc.cached_analysis.version = version;
            }
        } else {
            let (analysis, doc_opt) = analyze_internal(path, source, version, cursor_utf16);
            if let Some(doc) = doc_opt {
                self.fallback_analysis = None;
                if self
                    .slot
                    .as_ref()
                    .is_some_and(|previous| doc.can_undo_to(previous))
                {
                    self.undo = self.slot.take().map(Box::new);
                }
                self.slot = Some(doc);
            } else {
                self.slot = None;
                return self.fallback_analysis.insert(analysis);
            }
        }
        if let Some(doc) = self.slot.as_ref() {
            &doc.cached_analysis
        } else {
            self.fallback_analysis
                .get_or_insert_with(HclAnalysis::default)
        }
    }

    fn select_cached_document(&mut self, logical_path: &str, source: &str) -> bool {
        let matches = |doc: &CachedHclDoc| {
            source.len() <= MAX_HCL_SOURCE_BYTES
                && doc.logical_path == logical_path
                && doc.parsed.matches_source(source)
        };
        if self.slot.as_ref().is_some_and(matches) {
            return true;
        }

        // Cursor changes keep the restore point. Any other analysis consumes it,
        // including a different file, a second error or an oversized buffer.
        self.cursor_slot = None;
        let Some(previous) = self.undo.take().filter(|doc| matches(doc)) else {
            return false;
        };
        self.slot = Some(*previous);
        true
    }

    /// Returns the currently cached clamped cursor offset if a parsed document is resident.
    pub(crate) fn cached_clamped_cursor(&self) -> Option<usize> {
        self.slot.as_ref().and_then(|doc| doc.cached_clamped_cursor)
    }

    /// The editor updates its buffer and analysis together. Ad hoc analysis can replace the
    /// cache slot at the same version, so check the stored source digest before using its index.
    pub(crate) fn score_line_start_utf16(
        &self,
        score: &crate::model::ScoreSlice,
        line_idx: usize,
    ) -> usize {
        if let Some(doc) = &self.slot
            && doc.matches_analysis(&score.file_path, &score.buffer, &score.analysis)
        {
            return doc.parsed.line_index.line_start_utf16(line_idx);
        }
        score
            .buffer
            .split_inclusive('\n')
            .take(line_idx)
            .map(|seg| seg.encode_utf16().count())
            .sum()
    }

    /// Updates an existing `target` [`HclAnalysis`] in place when `source` is known byte-equal to
    /// the previously analyzed buffer (`!text_changed` in `AppCore::dispatch(EditHclBuffer)`),
    /// skipping BLAKE3 re-hashing, parsing, compilation, diagnostics, outline, flow summary, and
    /// deep-copying.
    ///
    /// Returns `Some(clamped_cursor)` on cache hit, or `None` when a full `analyze` is required.
    pub(crate) fn try_update_analysis_in_place(
        &mut self,
        path: &str,
        source: &str,
        version: u64,
        cursor_utf16: usize,
        target_synced_cursor: Option<usize>,
        target: &mut HclAnalysis,
    ) -> Option<usize> {
        let doc = self.slot.as_mut()?;
        if !doc.matches_analysis(path, source, target) {
            return None;
        }
        let clamped_cursor = doc.clamped_cursor(source, cursor_utf16);
        target.version = version;
        doc.cached_analysis.version = version;
        if target_synced_cursor != Some(clamped_cursor) {
            doc.refresh_completions_for_cursor(source, clamped_cursor);
            target.completions = duplicate_completions(&doc.cached_analysis.completions);
        }
        Some(clamped_cursor)
    }

    fn ensure_parsed_for_cursor(&mut self, source: &str) -> Option<&mut ParsedCursorCache> {
        if self
            .slot
            .as_ref()
            .is_some_and(|doc| doc.parsed.matches_source(source))
        {
            return self.slot.as_mut().map(|doc| &mut doc.parsed);
        }
        let cursor_hit = self
            .cursor_slot
            .as_ref()
            .is_some_and(|doc| doc.matches_source(source));
        if !cursor_hit {
            let parsed = ParsedCursorCache::parse(source)?;
            self.cursor_slot = Some(parsed);
        }
        self.cursor_slot.as_mut()
    }

    /// Computes context-aware completions reusing the cached [`AstArena`] when `source` matches.
    #[must_use]
    pub fn complete(&mut self, source: &str, cursor_utf16: usize) -> HclCompletionsResponse {
        self.complete_with_limit(source, cursor_utf16, usize::MAX)
    }

    pub(crate) fn score_completions(
        &mut self,
        source: &str,
        cursor_utf16: usize,
    ) -> Vec<HclCompletionItem> {
        let response = self.complete_with_limit(source, cursor_utf16, SCORE_COMPLETION_LIMIT);
        response
            .items
            .into_iter()
            .map(project_completion_owned)
            .collect()
    }

    fn complete_with_limit(
        &mut self,
        source: &str,
        cursor_utf16: usize,
        limit: usize,
    ) -> HclCompletionsResponse {
        if source.len() > MAX_HCL_SOURCE_BYTES {
            return HclCompletionsResponse {
                items: Vec::new(),
                replace_from_utf16: 0,
            };
        }
        if let Some(parsed) = self.ensure_parsed_for_cursor(source) {
            let cursor_byte = {
                let mapper = Utf16Mapper::from_index(source, &parsed.line_index);
                mapper.utf16_to_byte(cursor_utf16)
            };
            let (arena, syms, line_index) = parsed.ensure_cursor_view(source, cursor_byte);
            let mapper = Utf16Mapper::from_index(source, line_index);
            return complete_local_at_cursor_with_limit(cursor_utf16, &mapper, arena, syms, limit);
        }
        let mut response = complete_at_cursor(source, cursor_utf16, None, None);
        response.items.truncate(limit);
        response
    }

    /// Computes hover card metadata reusing the cached [`AstArena`] when `source` matches.
    #[must_use]
    pub fn hover(&mut self, source: &str, cursor_utf16: usize) -> HclHoverResponse {
        if source.len() > MAX_HCL_SOURCE_BYTES {
            return HclHoverResponse { hover: None };
        }
        if let Some(parsed) = self.ensure_parsed_for_cursor(source) {
            let cursor_byte = {
                let mapper = Utf16Mapper::from_index(source, &parsed.line_index);
                mapper.utf16_to_byte(cursor_utf16)
            };
            let (arena, syms, line_index) = parsed.ensure_cursor_view(source, cursor_byte);
            let mapper = Utf16Mapper::from_index(source, line_index);
            return hover_at_cursor_with_arena(
                source,
                cursor_utf16,
                &mapper,
                arena,
                syms,
                None,
                None,
            );
        }
        hover_at_cursor(source, cursor_utf16, None, None)
    }
}

#[inline]
fn normalize_logical_path(path: &str) -> &str {
    if path.trim().is_empty() {
        "strategy.hcl"
    } else {
        path
    }
}

fn project_completions_or_keywords(resp: HclCompletionsResponse) -> Vec<HclCompletionItem> {
    if resp.items.is_empty() {
        block_keyword_completions()
    } else {
        resp.items
            .into_iter()
            .take(SCORE_COMPLETION_LIMIT)
            .map(project_completion_owned)
            .collect()
    }
}

fn duplicate_completions(items: &[HclCompletionItem]) -> Vec<HclCompletionItem> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(HclCompletionItem {
            label: String::from(item.label.as_str()),
            insert_text: String::from(item.insert_text.as_str()),
            kind: String::from(item.kind.as_str()),
            detail: String::from(item.detail.as_str()),
        });
    }
    out
}

fn duplicate_hcl_analysis(src: &HclAnalysis) -> HclAnalysis {
    let mut diagnostics = Vec::with_capacity(src.diagnostics.len());
    for d in &src.diagnostics {
        diagnostics.push(HclDiagnostic {
            id: String::from(d.id.as_str()),
            code: String::from(d.code.as_str()),
            hpm_code: String::from(d.hpm_code.as_str()),
            severity: d.severity,
            line: d.line,
            col: d.col,
            end_line: d.end_line,
            end_col: d.end_col,
            message: String::from(d.message.as_str()),
            help: d.help.as_deref().map(String::from),
            quick_fix_count: d.quick_fix_count,
        });
    }
    let mut symbols = Vec::with_capacity(src.symbols.len());
    for s in &src.symbols {
        symbols.push(HclSymbolOutline {
            kind: String::from(s.kind.as_str()),
            name: String::from(s.name.as_str()),
            secondary_label: s.secondary_label.as_deref().map(String::from),
            depth: s.depth,
            line: s.line,
            col: s.col,
            end_line: s.end_line,
        });
    }
    let mut chains = Vec::with_capacity(src.flow_summary.chains.len());
    for c in &src.flow_summary.chains {
        chains.push(String::from(c.as_str()));
    }
    HclAnalysis {
        version: src.version,
        ok: src.ok,
        source_blake3_hex: String::from(src.source_blake3_hex.as_str()),
        error_count: src.error_count,
        warning_count: src.warning_count,
        diagnostics,
        symbols,
        completions: duplicate_completions(&src.completions),
        flow_summary: HclFlowSummary {
            mode: String::from(src.flow_summary.mode.as_str()),
            schema_generation: String::from(src.flow_summary.schema_generation.as_str()),
            program_id: src.flow_summary.program_id.as_deref().map(String::from),
            node_count: src.flow_summary.node_count,
            edge_count: src.flow_summary.edge_count,
            position_count: src.flow_summary.position_count,
            action_count: src.flow_summary.action_count,
            chains,
        },
    }
}

/// Stateless one-shot offline HCL analysis helper wrapping `hpm-hcl` directly.
#[must_use]
pub fn analyze_hcl_offline(
    path: &str,
    source: &str,
    version: u64,
    cursor_utf16: usize,
) -> HclAnalysis {
    let (analysis, doc_opt) = analyze_internal(path, source, version, cursor_utf16);
    doc_opt.map_or(analysis, |doc| doc.cached_analysis)
}

/// Returns the canonical top-level HCL block keyword completions from `hpm_hcl::BLOCK_SCHEMAS`.
#[must_use]
pub fn block_keyword_completions() -> Vec<HclCompletionItem> {
    static CACHED: OnceLock<Vec<HclCompletionItem>> = OnceLock::new();
    let items = CACHED.get_or_init(|| {
        let mut out = Vec::with_capacity(BLOCK_SCHEMAS.len());
        for spec in BLOCK_SCHEMAS {
            if spec.category != "top_level" && spec.category != "desired_state" {
                continue;
            }
            let kw = spec.kind;
            if kw.contains('.')
                || out
                    .iter()
                    .any(|existing: &HclCompletionItem| existing.label == kw)
            {
                continue;
            }
            out.push(HclCompletionItem {
                label: String::from(kw),
                insert_text: format!("{kw} \"\" {{\n  \n}}"),
                kind: String::from("block"),
                detail: String::from(spec.summary),
            });
        }
        out.sort_by(|a, b| a.label.cmp(&b.label));
        out
    });
    duplicate_completions(items)
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass offline parse, compile, diagnostics, outline, flow summary, and completion pipeline"
)]
fn analyze_internal(
    path: &str,
    source: &str,
    version: u64,
    cursor_utf16: usize,
) -> (HclAnalysis, Option<CachedHclDoc>) {
    let source_hash = blake3_hash_bytes(source.as_bytes());
    let source_blake3_hex = hex::encode(source_hash);

    if source.len() > MAX_HCL_SOURCE_BYTES {
        let diag = HclDiagnostic {
            id: String::from("E8003:1:1:0"),
            code: String::from("E8003"),
            hpm_code: String::from("HPM-E8003"),
            severity: HclDiagSeverity::Error,
            line: 1,
            col: 1,
            end_line: 1,
            end_col: 1,
            message: format!(
                "HCL source length ({} bytes) exceeds {MAX_HCL_SOURCE_BYTES}-byte offline limit",
                source.len()
            ),
            help: Some(String::from(
                "Split large strategies into protocol modules.",
            )),
            quick_fix_count: 0,
        };
        return (
            HclAnalysis {
                version,
                ok: false,
                source_blake3_hex,
                error_count: 1,
                warning_count: 0,
                diagnostics: vec![diag],
                symbols: Vec::new(),
                completions: block_keyword_completions(),
                flow_summary: HclFlowSummary {
                    mode: String::from("empty"),
                    schema_generation: String::from("v1"),
                    ..HclFlowSummary::default()
                },
            },
            None,
        );
    }

    let logical_path = normalize_logical_path(path);
    let Ok(source_file) = SourceFile::new(FileId(0), logical_path, source) else {
        return (
            HclAnalysis {
                version,
                ok: false,
                source_blake3_hex,
                completions: block_keyword_completions(),
                flow_summary: HclFlowSummary {
                    mode: String::from("empty"),
                    schema_generation: String::from("v1"),
                    ..HclFlowSummary::default()
                },
                ..HclAnalysis::default()
            },
            None,
        );
    };

    let parsed = parse_source(&source_file);
    let has_syntax_errors = parsed.diagnostics.has_errors();
    let line_index = Utf16LineIndex::new(source);
    let mapper = Utf16Mapper::from_index(source, &line_index);
    let options = CompileOptions {
        mode: CompileMode::Check,
        module_resolution: ModuleResolutionPolicy::RegistryOnly,
        input_bindings: BTreeMap::new(),
        shared_virtual_modules: None,
        ..CompileOptions::default()
    };

    let (outcome, root_arena) = compile_any_parsed(parsed, None, &options);
    let raw_diags = build_diagnostics(
        source,
        &mapper,
        &root_arena,
        &outcome.diagnostics,
        None,
        None,
    );

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let diagnostics: Vec<HclDiagnostic> = raw_diags
        .into_iter()
        .map(|d| {
            let sev = HclDiagSeverity::from(d.severity);
            match sev {
                HclDiagSeverity::Error => error_count = error_count.saturating_add(1),
                HclDiagSeverity::Warning => warning_count = warning_count.saturating_add(1),
                HclDiagSeverity::Info => {}
            }
            project_diagnostic_owned(d, sev)
        })
        .collect();
    let ok = error_count == 0;

    let clamped_cursor = cursor_utf16.min(mapper.total_utf16());
    let cursor_byte = mapper.utf16_to_byte(clamped_cursor);
    let cursor_patch_key = if has_syntax_errors {
        cursor_recovery_patch_key(source, cursor_byte)
    } else {
        None
    };

    // Recover at most once when cursor line is complete (reused for BOTH outline/summary and
    // cursor completions); when cursor line is incomplete, keep outline/summary parity and cache
    // the cursor-patched recovery for follow-up completions/hover.
    let outline_recovered = if has_syntax_errors {
        recover_parsed_arena(source, None, &root_arena)
    } else {
        None
    };
    let outline_arena = outline_recovered.as_ref().unwrap_or(&root_arena);
    let mut symbols = Vec::new();
    collect_symbol_outline(
        outline_arena,
        &outline_arena.top_blocks,
        0,
        &mapper,
        &mut symbols,
    );

    let fallback_summary = extract_ast_fallback_summary_from_arena(outline_arena);
    let flow_summary = match outcome.file {
        Some(CompiledFile::V1(program)) => {
            let mut chains = fallback_summary.chains;
            if chains.is_empty() {
                for pos in &program.positions {
                    let slug = String::from(pos.chain.slug());
                    if !chains.contains(&slug) {
                        chains.push(slug);
                    }
                }
            }
            HclFlowSummary {
                mode: String::from("solved"),
                schema_generation: String::from("v1"),
                program_id: Some(format!("{}", program.program_id)),
                node_count: fallback_summary.node_count.max(program.positions.len()),
                edge_count: fallback_summary.edge_count,
                position_count: program.positions.len(),
                action_count: fallback_summary.action_count,
                chains,
            }
        }
        Some(CompiledFile::V2(strategy)) => HclFlowSummary {
            mode: String::from("solved"),
            schema_generation: String::from("v2"),
            program_id: Some(format!("{}", strategy.program_digest)),
            node_count: fallback_summary.node_count,
            edge_count: fallback_summary.edge_count,
            position_count: fallback_summary.position_count,
            action_count: fallback_summary.action_count,
            chains: fallback_summary.chains,
        },
        None => {
            let schema_gen = if detect_v2_schema(outline_arena) {
                "v2"
            } else {
                "v1"
            };
            let mode = if fallback_summary.node_count == 0 {
                "empty"
            } else {
                "ast_fallback"
            };
            HclFlowSummary {
                mode: String::from(mode),
                schema_generation: String::from(schema_gen),
                program_id: None,
                node_count: fallback_summary.node_count,
                edge_count: fallback_summary.edge_count,
                position_count: fallback_summary.position_count,
                action_count: fallback_summary.action_count,
                chains: fallback_summary.chains,
            }
        }
    };

    let (doc_syms, cached_recovered, cursor_completions) = if has_syntax_errors {
        let comp_arena_opt = if cursor_patch_key.is_none() {
            outline_recovered
        } else {
            recover_parsed_arena(source, Some(cursor_byte), &root_arena)
        };
        let comp_arena = comp_arena_opt.as_ref().unwrap_or(&root_arena);
        let syms = DocumentSymbols::from_arena(comp_arena);
        let resp = complete_local_at_cursor_with_limit(
            clamped_cursor,
            &mapper,
            comp_arena,
            &syms,
            SCORE_COMPLETION_LIMIT,
        );
        (
            None,
            Some(CachedRecoveredDoc {
                patch_key: cursor_patch_key,
                arena: comp_arena_opt,
                syms,
            }),
            resp,
        )
    } else {
        let syms = DocumentSymbols::from_arena(&root_arena);
        let resp = complete_local_at_cursor_with_limit(
            clamped_cursor,
            &mapper,
            &root_arena,
            &syms,
            SCORE_COMPLETION_LIMIT,
        );
        (Some(syms), None, resp)
    };
    let completions = project_completions_or_keywords(cursor_completions);

    let analysis = HclAnalysis {
        version,
        ok,
        source_blake3_hex,
        error_count,
        warning_count,
        diagnostics,
        symbols,
        completions,
        flow_summary,
    };

    let cached = CachedHclDoc {
        logical_path: String::from(logical_path),
        parsed: ParsedCursorCache {
            source: Box::from(source),
            has_syntax_errors,
            arena: root_arena,
            line_index,
            syms: doc_syms,
            recovered: cached_recovered,
        },
        cached_clamped_cursor: Some(clamped_cursor),
        cached_analysis: analysis,
    };

    (HclAnalysis::default(), Some(cached))
}

fn project_diagnostic_owned(d: IntelDiagnosticDto, severity: HclDiagSeverity) -> HclDiagnostic {
    HclDiagnostic {
        id: d.id,
        code: d.code,
        hpm_code: d.hpm_code,
        severity,
        line: d.span.line,
        col: d.span.col,
        end_line: d.span.end_line,
        end_col: d.span.end_col,
        message: d.message,
        help: d.help,
        quick_fix_count: d.quick_fixes.len(),
    }
}

fn project_completion_owned(item: CompletionItemDto) -> HclCompletionItem {
    let kind_str = match item.kind {
        hpm_hcl::intel::CompletionKindDto::Block => "block",
        hpm_hcl::intel::CompletionKindDto::Attribute => "attribute",
        hpm_hcl::intel::CompletionKindDto::Value => "value",
        hpm_hcl::intel::CompletionKindDto::Function => "function",
        hpm_hcl::intel::CompletionKindDto::Asset => "asset",
        hpm_hcl::intel::CompletionKindDto::Position => "position",
        hpm_hcl::intel::CompletionKindDto::Module => "module",
        hpm_hcl::intel::CompletionKindDto::Contract => "contract",
        hpm_hcl::intel::CompletionKindDto::Method => "method",
        hpm_hcl::intel::CompletionKindDto::Template => "template",
        hpm_hcl::intel::CompletionKindDto::Param => "param",
        hpm_hcl::intel::CompletionKindDto::Variable => "variable",
        hpm_hcl::intel::CompletionKindDto::Local => "local",
        hpm_hcl::intel::CompletionKindDto::Action => "action",
    };
    HclCompletionItem {
        label: item.label,
        insert_text: item.insert_text,
        kind: String::from(kind_str),
        detail: item.detail,
    }
}

fn collect_symbol_outline(
    arena: &AstArena,
    block_ids: &[BlockId],
    depth: u8,
    mapper: &Utf16Mapper<'_>,
    out: &mut Vec<HclSymbolOutline>,
) {
    if depth > 4 {
        return;
    }
    for &id in block_ids {
        let Some(block) = arena.get_block(id) else {
            continue;
        };
        let kind_str = arena.resolve(block.ident).unwrap_or("block");
        let labels = arena.labels(block.labels);
        let primary = labels
            .first()
            .and_then(|l| arena.resolve(l.value))
            .unwrap_or(kind_str);
        let secondary = labels
            .get(1)
            .and_then(|l| arena.resolve(l.value))
            .map(String::from);
        let span = mapper.span_to_dto(block.span);
        out.push(HclSymbolOutline {
            kind: String::from(kind_str),
            name: String::from(primary),
            secondary_label: secondary,
            depth,
            line: span.line,
            col: span.col,
            end_line: span.end_line,
        });
        let children = arena.child_blocks(block.blocks);
        if !children.is_empty() {
            collect_symbol_outline(arena, children, depth.saturating_add(1), mapper, out);
        }
    }
}

fn detect_v2_schema(arena: &AstArena) -> bool {
    for &id in &arena.top_blocks {
        let Some(block) = arena.get_block(id) else {
            continue;
        };
        if matches!(
            block.kind,
            BlockKind::Account | BlockKind::Resource | BlockKind::Policy | BlockKind::Venue
        ) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod cursor_cache_parity_tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::{
        AppCommand, AppCore, DirtySlices, TestHarnessConfig, fixtures::SAMPLE_HCL_STRATEGY,
    };

    #[test]
    fn undo_restores_the_clean_document_and_refreshes_cursor_and_version() {
        let source = format!("# 🚀\n{SAMPLE_HCL_STRATEGY}");
        let broken = format!("{source}a");
        let mut cache = HclIntelCache::new();
        assert!(cache.analyze_ref("", &source, 1, 0).ok);
        // Verify that the same allocation survives both transitions without timing the test.
        let original = cache.slot.as_ref().unwrap().parsed.source.as_ptr();
        assert!(!cache.analyze_ref("strategy.hcl", &broken, 2, 0).ok);
        assert_eq!(
            cache.undo.as_ref().unwrap().parsed.source.as_ptr(),
            original
        );
        let _ = cache.analyze_ref("", &broken, 3, usize::MAX);
        let _ = cache.complete("unrelated", 0);
        assert!(cache.cursor_slot.is_some());
        let cursor = source
            .split_once("asset.usdc_base")
            .unwrap()
            .0
            .encode_utf16()
            .count()
            + "asset.".len();
        let restored = cache.analyze("strategy.hcl", &source, 4, cursor);
        assert_eq!(restored, analyze_hcl_offline("", &source, 4, cursor));
        assert_eq!(
            cache.slot.as_ref().unwrap().parsed.source.as_ptr(),
            original
        );
        assert!(cache.undo.is_none());
        assert!(cache.cursor_slot.is_none());
        assert_eq!(cache.cached_clamped_cursor(), Some(cursor));
        assert_eq!(
            cache.complete(&source, cursor),
            complete_at_cursor(&source, cursor, None, None)
        );
        assert_eq!(
            cache.hover(&source, cursor),
            hover_at_cursor(&source, cursor, None, None)
        );
    }

    #[test]
    fn undo_is_consumed_on_the_next_distinct_analysis_even_on_a_miss() {
        let mut cache = HclIntelCache::new();
        let source = SAMPLE_HCL_STRATEGY;
        let broken = format!("{source}a");
        let other = source.replace("base_usdc_reserve", "base_usdc_reserv2");
        assert_eq!(source.len(), other.len());
        assert_ne!(source, other);
        assert!(cache.analyze_ref("a.hcl", &other, 0, 0).ok);
        let oversized = "x".repeat(MAX_HCL_SOURCE_BYTES + 1);
        for (path, next) in [
            ("other.hcl", source),
            ("a.hcl", other.as_str()),
            ("a.hcl", format!("{source}b").as_str()),
            ("a.hcl", oversized.as_str()),
        ] {
            assert!(cache.analyze_ref("a.hcl", source, 1, 0).ok);
            assert!(cache.undo.is_none());
            assert!(!cache.analyze_ref("a.hcl", &broken, 2, 0).ok);
            assert!(cache.undo.is_some());
            assert_eq!(
                cache.analyze(path, next, 3, 1),
                analyze_hcl_offline(path, next, 3, 1)
            );
            assert!(cache.undo.is_none());
            assert_eq!(
                cache.slot.as_ref().map(|doc| doc.logical_path.as_str()),
                (next.len() <= MAX_HCL_SOURCE_BYTES).then_some(path)
            );
        }
    }

    #[test]
    fn undo_requires_a_local_edit_in_the_same_file_and_caps_both_sources() {
        let source = SAMPLE_HCL_STRATEGY;
        let padded = |size| format!("{source}#{}\n", "x".repeat(size - source.len() - 2));
        let limit = MAX_UNDO_SOURCE_BYTES;
        let check = |clean: &str, path: &str, broken: &str, eligible: bool| {
            let mut cache = HclIntelCache::new();
            assert!(cache.analyze_ref("a.hcl", clean, 1, 0).ok);
            assert!(!cache.analyze_ref(path, broken, 2, 0).ok);
            assert_eq!(cache.undo.is_some(), eligible);
        };
        check(source, "other.hcl", &format!("{source}a"), false);
        let paste = source.replacen("asset.", "x y z!", 1);
        let typo = source.replacen("asset.", "assxt.", 1);
        check(source, "a.hcl", &paste, false);
        check(source, "a.hcl", &typo, true);
        check(source, "a.hcl", &format!("{source}🚀a"), false);
        let clean = padded(limit - 4);
        check(&clean, "a.hcl", &format!("{clean}🚀"), true);
        let full = padded(limit);
        check(&full, "a.hcl", &format!("{full}a"), false);
        let over = padded(limit + 1);
        check(&over, "a.hcl", &over.replacen('}', "", 1), false);
    }

    #[test]
    fn undo_restores_score_without_reinstating_review() {
        let mut core = AppCore::with_fixture_demo(TestHarnessConfig::fixture_default());
        assert!(core.snapshot().review.certificate.is_some());
        let mut expected = core.snapshot().score.analysis.clone();
        expected.version += 2;
        for buffer in [
            format!("{SAMPLE_HCL_STRATEGY}a"),
            String::from(SAMPLE_HCL_STRATEGY),
        ] {
            let out = core.dispatch(AppCommand::EditHclBuffer {
                buffer,
                cursor_utf16: 0,
            });
            assert!(out.dirty.contains(DirtySlices::SCORE));
            assert!(core.snapshot().review.source_stale);
            assert!(core.snapshot().review.certificate.is_none());
            assert!(!core.sign_gate().is_ready());
        }
        assert_eq!(core.snapshot().score.analysis, expected);
        assert_eq!(core.snapshot().score.document_version, expected.version);
    }

    #[test]
    fn score_cursor_moves_show_the_first_32_matches_and_keep_the_last_nonempty_list() {
        for count in [3, 30, 31, 64] {
            let mut source = String::from(SAMPLE_HCL_STRATEGY);
            for i in (0..count).rev() {
                writeln!(
                    source,
                    "position \"reserve_{i:05}\" {{\n chain = \"base\"\n layer_kind = \"underlying\"\n receipt_asset = asset.usdc_base\n}}"
                )
                .unwrap();
            }
            source.push_str("# 🚀 treasury\nposition \"wrapped\" {\n parent = ");
            let start = source.encode_utf16().count();
            let member = start + "position.".len();
            source.push_str("position.reserve_00001");
            let end = source.encode_utf16().count();
            source.push_str(" # parent\n chain = \"base\"\n layer_kind = \"underlying\"\n receipt_asset = asset.usdc_base\n}\n");

            let mut core = AppCore::new(TestHarnessConfig::default());
            let _ = core.dispatch(AppCommand::EditHclBuffer {
                buffer: source,
                cursor_utf16: 0,
            });
            let analysis = &core.snapshot().score.analysis;
            assert!(
                analysis.ok && analysis.diagnostics.is_empty(),
                "valid strategy"
            );
            let mut expected = analysis.completions.clone();
            let mut reference = HclIntelCache::new();
            for cursor_utf16 in (start..=end).chain([member, end + 3, usize::MAX]) {
                let full = reference.complete(&core.snapshot().score.buffer, cursor_utf16);
                if cursor_utf16 == member {
                    assert_eq!(full.items.len(), count + 2, "public response is unlimited");
                }
                if !full.items.is_empty() {
                    expected = full
                        .items
                        .into_iter()
                        .take(32)
                        .map(|item| HclCompletionItem {
                            label: item.label,
                            insert_text: item.insert_text,
                            kind: format!("{:?}", item.kind).to_ascii_lowercase(),
                            detail: item.detail,
                        })
                        .collect();
                }
                let move_cursor = AppCommand::MoveHclCursor { cursor_utf16 };
                let out = core.dispatch(move_cursor);
                assert_eq!(out.dirty.mask, DirtySlices::SCORE);
                assert_eq!(
                    core.snapshot().score.analysis.completions,
                    expected,
                    "count={count}, cursor={cursor_utf16}"
                );
                let repeat = core.dispatch(AppCommand::MoveHclCursor { cursor_utf16 });
                assert_eq!(repeat.dirty.mask, 0, "same cursor is a no-op");
            }
        }
    }

    #[test]
    fn cursor_slot_matches_stateless_complete_and_hover_across_valid_and_broken_buffers() {
        let valid = "workspace \"desk\" {\n  schema_version = \"1.0.0\"\n  base_currency = asset.usdc\n}\nasset \"usdc\" {\n  chain = \"base\"\n  decimals = 6\n}\nposition \"p1\" {\n  chain = \"base\"\n  collateral = asset.usdc\n}\n";
        let broken = "workspace \"desk\" {\n  schema_version = \"1.0.0\"\n}\nasset \"usdc\" {\n  chain = \"base\"\n}\nposition \"p1\" {\n  collateral = asset.\n";

        let mut cache = HclIntelCache::new();
        for src in [valid, broken, valid] {
            for cursor in (0..=src.len()).step_by(7) {
                let got_c = cache.complete(src, cursor);
                let ref_c = complete_at_cursor(src, cursor, None, None);
                assert_eq!(got_c, ref_c, "complete parity mismatch at cursor={cursor}");
                let mut expected = ref_c;
                expected.items.truncate(1);
                assert_eq!(cache.complete_with_limit(src, cursor, 1), expected);

                let got_h = cache.hover(src, cursor);
                let ref_h = hover_at_cursor(src, cursor, None, None);
                assert_eq!(got_h, ref_h, "hover parity mismatch at cursor={cursor}");
            }
        }

        // Calling analyze afterwards must clear cursor_slot and keep complete/hover exact.
        let _ = cache.analyze("strategy.hcl", valid, 1, 20);
        assert!(cache.cursor_slot.is_none());
        assert_eq!(
            cache.complete(valid, 40),
            complete_at_cursor(valid, 40, None, None)
        );
        assert_eq!(
            cache.hover(valid, 40),
            hover_at_cursor(valid, 40, None, None)
        );
    }

    #[test]
    fn memcmp_cache_detects_same_length_mutations_and_analyze_caps_completions_to_32() {
        let mut src_a = String::from("workspace \"desk\" {\n  schema_version = \"1.0.0\"\n}\n");
        for i in 0..80u32 {
            let _ = std::fmt::Write::write_fmt(
                &mut src_a,
                format_args!("asset \"tok_{i:03}\" {{\n  chain = \"base\"\n  decimals = 6\n}}\n"),
            );
        }
        let cursor_line =
            "position \"p1\" {\n  chain = \"base\"\n  collateral = asset.tok_000\n}\n";
        let member_offset =
            src_a.len() + "position \"p1\" {\n  chain = \"base\"\n  collateral = asset.".len();
        src_a.push_str(cursor_line);
        // Same exact byte length as `src_a`, differing only in one symbol name (`tok_000` -> `tok_999`).
        let src_b = src_a.replacen("asset \"tok_000\"", "asset \"tok_999\"", 1);
        assert_eq!(src_a.len(), src_b.len());

        let mut cache = HclIntelCache::new();
        let a1 = cache.analyze("strategy.hcl", &src_a, 1, 0);
        let a2 = cache.analyze("strategy.hcl", &src_a, 2, member_offset);
        assert_eq!(a2.completions.len(), SCORE_COMPLETION_LIMIT);
        assert_eq!(a2.source_blake3_hex, a1.source_blake3_hex);

        // Same-length mutation MUST invalidate the memcmp cache and produce updated digest & completions.
        let b1 = cache.analyze("strategy.hcl", &src_b, 3, member_offset);
        assert_ne!(b1.source_blake3_hex, a1.source_blake3_hex);
        assert_eq!(b1.completions.len(), SCORE_COMPLETION_LIMIT);
        assert!(
            !b1.completions.iter().any(|c| c.label == "tok_000"),
            "mutated same-length buffer must not return stale cached symbol tok_000"
        );
        // Public `complete` must remain unlimited and reflect `src_b`.
        let full_b = cache.complete(&src_b, member_offset);
        assert_eq!(full_b.items.len(), 80);
        assert_eq!(
            full_b,
            complete_at_cursor(&src_b, member_offset, None, None)
        );
        assert_eq!(
            cache.hover(&src_b, member_offset + 2),
            hover_at_cursor(&src_b, member_offset + 2, None, None)
        );
    }
}
