//! Sans-IO HCL Language Intelligence engine for editor tooling and `wasm32` (`SPEC-01`).
//!
//! Provides clone-free, zero-`unsafe`, zero-`dyn` primitives shared by `hpm-wasm` and native
//! tooling:
//! - UTF-8 <-> UTF-16 offset & 1-based line/column mapping ([`Utf16Mapper`])
//! - Pre-parsed in-memory protocol module & template catalog ([`ProtocolCatalogIndex`])
//! - Structured diagnostics with machine-applicable quick-fixes ([`build_diagnostics`])
//! - Mid-keystroke-resilient context-aware completions ([`complete_at_cursor`])
//! - Hover cards with asset/position/ABI metadata and exact U256 wei scaling ([`hover_at_cursor`])
//! - Go-to-definition for local declarations and imported module templates ([`definition_at_cursor`])
//! - AST fallback dependency graph for invalid/partial documents ([`extract_ast_fallback_graph`])

use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::sync::Arc;

use alloy_json_abi::Function;
use alloy_primitives::{B256, U256};
use hpm_domain::{
    DiagCode, Diagnostic, DiagnosticEnvelope, FileId, FixApplicability, Severity, SourceFile,
    SourceSpan,
};
use hpm_registry::ContractRegistry;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::ast::{
    ActionKind, AstArena, BlockKind, BlockNode, ExprId, ExprKind, ObjectKeyKind, TraversalOpKind,
};
use crate::eval::BUILTIN_SPECS;
use crate::module_cache::{CachedParsedModule, CompiledModuleCache};
use crate::parser::{
    Chunk, RecoverySplitMode, count_body_top_blocks, lower_recovery_fragments,
    parse_recovery_fragment, parse_source, split_top_level_chunks_for_recovery,
};
use crate::schema::{BLOCK_SCHEMAS, allowed_attrs_for_block};

// ============================================================================
// Wire DTOs (1:1 Frozen Contract with apps/web/src/features/score/lsp/types.ts)
// ============================================================================

/// Exact UTF-16 and UTF-8 byte source span with 1-based line and UTF-16 column coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanDto {
    /// Inclusive `CodeMirror` 6 UTF-16 document offset.
    pub start_utf16: usize,
    /// Exclusive `CodeMirror` 6 UTF-16 document offset.
    pub end_utf16: usize,
    /// Inclusive UTF-8 byte offset.
    pub start_byte: usize,
    /// Exclusive UTF-8 byte offset.
    pub end_byte: usize,
    /// 1-based start line number.
    pub line: u32,
    /// 1-based start UTF-16 column number.
    pub col: u32,
    /// 1-based end line number.
    pub end_line: u32,
    /// 1-based end UTF-16 column number.
    pub end_col: u32,
    /// UTF-16 code unit length (`max(1, end_utf16 - start_utf16)`).
    pub length: usize,
}

/// Single UTF-16/UTF-8 text replacement edit inside a [`QuickFixDto`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickFixEditDto {
    /// Span to replace.
    pub span: SpanDto,
    /// Replacement UTF-8 text.
    pub replacement: String,
}

/// Confidence level of an LSP quick-fix remediation.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed quick-fix applicability classification matching wire contract"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickFixApplicability {
    /// Safe to auto-apply without altering author intent.
    MachineApplicable,
    /// Heuristic fix requiring operator confirmation.
    MaybeIncorrect,
}

/// Structured editor quick-fix attached to an [`IntelDiagnosticDto`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickFixDto {
    /// Human-readable quick-fix button title.
    pub title: String,
    /// Applicability classification.
    pub applicability: QuickFixApplicability,
    /// Non-overlapping text edits implementing the fix.
    pub edits: Vec<QuickFixEditDto>,
}

/// Diagnostic severity level on the wire.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-level diagnostic severity matching CodeMirror lint"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverityDto {
    /// Blocks compilation or planning.
    Error,
    /// Non-blocking warning.
    Warning,
    /// Supplemental informational hint.
    Info,
}

/// Structured live HCL diagnostic emitted to the editor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelDiagnosticDto {
    /// Deterministic identifier (`${code}:${line}:${col}:${idx}`).
    pub id: String,
    /// Short canonical code (e.g. `"E1002"`, `"E3013"`).
    pub code: String,
    /// Prefixed HPM code (e.g. `"HPM-E1002"`).
    pub hpm_code: String,
    /// Diagnostic severity.
    pub severity: DiagnosticSeverityDto,
    /// Remapped `FileId(0)` editor span.
    pub span: SpanDto,
    /// Primary human-readable diagnostic message.
    pub message: String,
    /// Optional remediation help guidance.
    pub help: Option<String>,
    /// Optional structured one-click quick fixes.
    pub quick_fixes: Vec<QuickFixDto>,
}

/// Completion item kind tag aligned with `CodeMirror` 6 kind badges.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed completion kind taxonomy matching wire contract"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletionKindDto {
    /// Top-level or nested HCL block keyword.
    Block,
    /// Block attribute key.
    Attribute,
    /// Enum or literal value.
    Value,
    /// Pure Stage-0 builtin function.
    Function,
    /// Declared `asset.*` identifier.
    Asset,
    /// Declared `position.*` identifier.
    Position,
    /// Imported `module.*` alias or module path.
    Module,
    /// Declared or registry `contract` identifier.
    Contract,
    /// Verified ABI contract method (`contract::method`).
    Method,
    /// Local or module-exported `template` name.
    Template,
    /// Template parameter key inside `params = { ... }`.
    Param,
    /// Declared `input`/`var` parameter.
    Variable,
    /// Declared `locals.*` binding.
    Local,
    /// Declared action or `use` instance.
    Action,
}

/// Single autocomplete suggestion returned by [`complete_at_cursor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionItemDto {
    /// Displayed completion label.
    pub label: String,
    /// Text inserted upon acceptance.
    pub insert_text: String,
    /// Semantic kind tag.
    pub kind: CompletionKindDto,
    /// Concise badge/type/signature detail.
    pub detail: String,
    /// Longer human-readable prose documentation.
    pub documentation: Option<String>,
    /// Optional exact span replaced by this completion.
    pub replace_span: Option<SpanDto>,
    /// `CodeMirror` 6 ranking priority (`-99..=99`).
    pub boost: i32,
}

/// Response envelope returned by `complete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HclCompletionsResponse {
    /// Context-aware completion candidates.
    pub items: Vec<CompletionItemDto>,
    /// Fallback UTF-16 token start offset for `CodeMirror` `CompletionResult.from`.
    pub replace_from_utf16: usize,
}

/// Key-value fact row rendered inside a hover card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoverFactDto {
    /// Fact label (e.g. `"Chain"`, `"Decimals"`).
    pub key: String,
    /// Fact value.
    pub value: String,
}

/// Hover tooltip payload returned at a cursor position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoverInfoDto {
    /// Card heading title.
    pub title: String,
    /// Symbol kind tag.
    pub kind: String,
    /// Optional function or ABI signature.
    pub signature: Option<String>,
    /// Concise summary prose.
    pub summary: String,
    /// Structured metadata key-value rows.
    pub facts: Vec<HoverFactDto>,
    /// Highlighted token span.
    pub span: SpanDto,
}

/// Response envelope returned by `hover`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HclHoverResponse {
    /// Hover card payload, or `None` when nothing inspectable is under cursor.
    pub hover: Option<HoverInfoDto>,
}

/// Go-to-definition target returned by [`definition_at_cursor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefinitionLocationDto {
    /// In-document `FileId(0)` declaration span, when local.
    pub target_span: Option<SpanDto>,
    /// External catalog module path (e.g. `"protocols/weth/protocol.hcl"`).
    pub external_module_path: Option<String>,
    /// 1-based line inside `external_module_path`.
    pub external_line: Option<u32>,
    /// Resolved symbol name.
    pub symbol_name: String,
    /// Resolved symbol kind (e.g. `"asset"`, `"position"`, `"template"`, `"module"`).
    pub symbol_kind: String,
}

/// Response envelope returned by `definition`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HclDefinitionResponse {
    /// Definition target, or `None` when cursor is not on a resolvable reference.
    pub definition: Option<DefinitionLocationDto>,
}

/// Visual category of a live dependency graph node.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed live graph node category taxonomy matching wire contract"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphNodeCategoryDto {
    /// Declarative position layer node.
    Position,
    /// Onchain action or contract call node.
    Action,
    /// Offchain RPC snapshot read node.
    Read,
    /// Invariant or post-condition guard assertion node.
    Assert,
    /// Cross-chain bridge action node.
    Bridge,
}

/// Execution stage badge rendered on a live graph node.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 4-stage execution badge taxonomy matching wire contract"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum GraphStageDto {
    /// Compile-time constant.
    Const,
    /// Offchain pinned snapshot read.
    Snap,
    /// Onchain atomic transaction execution.
    Tx,
    /// Post-receipt / async settlement checkpoint.
    Rcpt,
}

/// Node evaluation status inside the live dependency graph.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed live graph node state taxonomy matching wire contract"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphNodeStateDto {
    /// Ready and planned cleanly.
    Ready,
    /// Pooled or eliminated by optimization pass.
    OptimizedAway,
    /// Blocked due to an upstream node failure.
    Blocked,
    /// Failed directly during compilation or planning.
    Failed,
    /// Partially extracted from AST fallback while source contains errors.
    Partial,
}

/// Single vertex inside [`LiveGraphDto`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveGraphNodeDto {
    /// Stable node identifier (e.g. `"pos:eth_root"`, `"dag:0"`, `"ast:wrap_eth"`).
    pub id: String,
    /// Human-readable block or action label.
    pub label: String,
    /// Specific node kind (`"position"`, `"deposit"`, `"swap"`, `"call"`, `"bridge"`, `"use"`, etc.).
    pub kind: String,
    /// Coarse visual category.
    pub category: GraphNodeCategoryDto,
    /// Chain slug (`"mainnet"`, `"base"`, `"optimism"`, `"arbitrum"`, or `"unknown"`).
    pub chain: String,
    /// Optional protocol tag.
    pub protocol: Option<String>,
    /// Execution wave (`0` = pre-async, `1+` = post-async).
    pub wave: u16,
    /// Optional owning atomic bundle ID.
    pub bundle_id: Option<u32>,
    /// Coarse execution stage badge.
    pub stage: GraphStageDto,
    /// Node state.
    pub state: GraphNodeStateDto,
    /// Optional logical position ID.
    pub position_id: Option<String>,
    /// Formatted input assets/amounts.
    pub inputs: Vec<String>,
    /// Formatted output assets/amounts.
    pub outputs: Vec<String>,
    /// Source span strictly mapped to root editor `FileId(0)`.
    pub span: Option<SpanDto>,
    /// Highest severity diagnostic overlapping this node, if any.
    pub diagnostic_severity: Option<DiagnosticSeverityDto>,
    /// Count of diagnostics overlapping this node.
    pub diagnostic_count: usize,
}

/// Directed edge semantics inside [`LiveGraphDto`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed live graph edge kind taxonomy matching wire contract"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphEdgeKindDto {
    /// Runtime SSA or data dependency.
    DataFlow,
    /// Token or share flow between nodes.
    AssetFlow,
    /// Nested position parent -> child hierarchy.
    PositionParent,
    /// Cross-chain async bridge arrival dependency.
    AsyncBridge,
    /// Snapshot or post-condition guard edge.
    Guard,
    /// Resource or health-factor serialization order edge.
    Order,
}

/// Single directed edge inside [`LiveGraphDto`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveGraphEdgeDto {
    /// Deterministic edge identifier.
    pub id: String,
    /// Source [`LiveGraphNodeDto::id`].
    pub from: String,
    /// Target [`LiveGraphNodeDto::id`].
    pub to: String,
    /// Edge visual and semantic classification.
    pub kind: GraphEdgeKindDto,
    /// Optional short edge label.
    pub label: Option<String>,
    /// Optional transferred asset identifier.
    pub asset: Option<String>,
    /// Optional formatted amount display string.
    pub amount_display: Option<String>,
}

/// Atomic bundle bracket grouping nodes inside [`LiveGraphDto`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveGraphBundleDto {
    /// Bundle ID.
    pub bundle_id: u32,
    /// Execution wave (`0` = pre-async, `1+` = post-async).
    pub wave: u16,
    /// Target chain slug.
    pub chain: String,
    /// Lowering backend slug (`"weiroll"`, `"makina"`, `"multicall3"`, `"raw_calldata"`).
    pub target: String,
    /// Member [`LiveGraphNodeDto::id`] list.
    pub node_ids: Vec<String>,
    /// Upstream async boundary IDs required before this bundle runs.
    pub required_boundaries: Vec<u32>,
}

/// Cross-chain asynchronous settlement checkpoint inside [`LiveGraphDto`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveGraphBoundaryDto {
    /// Unique boundary ID.
    pub boundary_id: u32,
    /// Preceding wave.
    pub from_wave: u16,
    /// Dependent wave.
    pub to_wave: u16,
    /// Source chain slug.
    pub source_chain: String,
    /// Destination chain slug.
    pub dest_chain: String,
    /// Bridge protocol tag.
    pub bridge_protocol: String,
    /// Source bundle ID producing the bridge transfer.
    pub source_bundle_id: u32,
    /// Dependent destination bundle IDs gated by this boundary.
    pub dependent_bundle_ids: Vec<u32>,
    /// Median settlement ETA in seconds.
    pub eta_p50_secs: u64,
    /// 95th-percentile settlement ETA in seconds.
    pub eta_p95_secs: u64,
}

/// Summary metrics for [`LiveGraphDto`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveGraphSummaryDto {
    /// Total graph node count.
    pub node_count: usize,
    /// Total graph edge count.
    pub edge_count: usize,
    /// Count of position nodes.
    pub position_count: usize,
    /// Count of non-position action/read/bridge/assert nodes.
    pub action_count: usize,
    /// Distinct wave count.
    pub wave_count: usize,
    /// Atomic bundle count.
    pub bundle_count: usize,
    /// Async cross-chain boundary count.
    pub async_boundary_count: usize,
    /// Distinct chains in canonical display order.
    pub chains: Vec<String>,
    /// Deduplicated snapshot reads (Pass 1).
    pub pooled_reads: u32,
    /// Coalesced ERC-20 approvals (Pass 1).
    pub coalesced_approvals: u32,
    /// Internally netted opposing flows (Pass 2).
    pub netted_flows: usize,
    /// Consolidated swap groups (Pass 3).
    pub merged_swaps: u32,
    /// Eliminated bidirectional/round-trip bridges (Pass 5).
    pub eliminated_bridges: u32,
}

/// Graph provenance mode indicating solved DAG vs AST fallback vs empty.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed live graph mode taxonomy matching wire contract"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphModeDto {
    /// Full 5-pass solved `FlowPlanner` execution DAG.
    Solved,
    /// Structural fallback graph extracted from partial AST during edits.
    AstFallback,
    /// No graphable positions or actions declared yet.
    Empty,
}

/// Cross-chain async orchestration strategy string matching wire contract.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed async execution strategy wire enum"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncStrategyDto {
    /// Execute independent pre-async source & destination bundles in Wave 0.
    ParallelPreAsync,
    /// Execute source chain first, deferring all destination work behind boundaries.
    SequentialSourceFirst,
}

/// Complete live dependency graph payload emitted by `analyze`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveGraphDto {
    /// Solved vs AST fallback vs empty mode.
    pub mode: GraphModeDto,
    /// Content-addressed `PlanId` hex string when solved.
    pub plan_id: Option<String>,
    /// Active cross-chain async execution strategy.
    pub async_strategy: AsyncStrategyDto,
    /// Distinct chains present in this graph.
    pub chains: Vec<String>,
    /// Graph vertices.
    pub nodes: Vec<LiveGraphNodeDto>,
    /// Directed dependency and hierarchy edges.
    pub edges: Vec<LiveGraphEdgeDto>,
    /// Atomic execution bundles.
    pub bundles: Vec<LiveGraphBundleDto>,
    /// Cross-chain async boundaries.
    pub boundaries: Vec<LiveGraphBoundaryDto>,
    /// Aggregate summary counts & optimization telemetry.
    pub summary: LiveGraphSummaryDto,
}

// ============================================================================
// UTF-8 <-> UTF-16 Offset & Line/Column Mapper (Zero Panics, Zero Clones)
// ============================================================================

/// Sparse byte-stride between intra-line UTF-8 -> UTF-16 checkpoints on non-ASCII documents.
const UTF16_CHECKPOINT_STRIDE: usize = 256;

/// Owned precomputed UTF-8 <-> UTF-16 line-boundary index table suitable for caching across
/// repeated cursor queries (`hover` / `complete` / `definition`) without re-scanning the source.
#[derive(Debug)]
pub struct Utf16LineIndex {
    /// Byte offset of the start of each 0-based line.
    line_byte_starts: Vec<usize>,
    /// Cumulative UTF-16 code unit offset of the start of each 0-based line.
    line_utf16_starts: Vec<usize>,
    /// Sparse `(byte_offset, utf16_offset)` char-boundary checkpoints every `>= 256` bytes for
    /// non-ASCII documents (strictly empty for pure-ASCII documents so ASCII incurs zero cost).
    non_ascii_checkpoints: Vec<(usize, usize)>,
    /// Total UTF-16 code units in the indexed document.
    total_utf16: usize,
}

impl Utf16LineIndex {
    /// Indexes newline boundaries and cumulative UTF-16 offsets in a single linear pass, using a
    /// direct byte scan when `text` is pure ASCII.
    #[must_use]
    pub fn new(text: &str) -> Self {
        let est_lines = (text.len() / 32).clamp(16, 4_096);
        let mut line_byte_starts = Vec::with_capacity(est_lines);
        let mut line_utf16_starts = Vec::with_capacity(est_lines);
        line_byte_starts.push(0);
        line_utf16_starts.push(0);

        let mut non_ascii_checkpoints = Vec::new();
        let total_utf16 = if text.is_ascii() {
            for (idx, &b) in text.as_bytes().iter().enumerate() {
                if b == b'\n' {
                    let next = idx.saturating_add(1);
                    line_byte_starts.push(next);
                    line_utf16_starts.push(next);
                }
            }
            text.len()
        } else {
            if text.len() >= UTF16_CHECKPOINT_STRIDE {
                non_ascii_checkpoints.reserve(text.len() / UTF16_CHECKPOINT_STRIDE);
            }
            let mut utf16_acc = 0usize;
            let mut last_cp_byte = 0usize;
            for (byte_idx, ch) in text.char_indices() {
                if byte_idx.saturating_sub(last_cp_byte) >= UTF16_CHECKPOINT_STRIDE {
                    non_ascii_checkpoints.push((byte_idx, utf16_acc));
                    last_cp_byte = byte_idx;
                }
                utf16_acc = utf16_acc.saturating_add(ch.len_utf16());
                if ch == '\n' {
                    let next_byte = byte_idx.saturating_add(1);
                    line_byte_starts.push(next_byte);
                    line_utf16_starts.push(utf16_acc);
                    last_cp_byte = next_byte;
                }
            }
            utf16_acc
        };

        Self {
            line_byte_starts,
            line_utf16_starts,
            non_ascii_checkpoints,
            total_utf16,
        }
    }

    /// Total UTF-16 code unit length of the indexed document.
    #[must_use]
    pub const fn total_utf16(&self) -> usize {
        self.total_utf16
    }

    /// UTF-16 offset of a zero-based line start, or the end of the document past the last line.
    #[must_use]
    pub fn line_start_utf16(&self, line_idx: usize) -> usize {
        self.line_utf16_starts
            .get(line_idx)
            .copied()
            .unwrap_or(self.total_utf16)
    }
}

#[derive(Debug)]
enum Utf16LineTable<'a> {
    Owned(Utf16LineIndex),
    Borrowed(&'a Utf16LineIndex),
}

impl Utf16LineTable<'_> {
    const fn as_index(&self) -> &Utf16LineIndex {
        match self {
            Self::Owned(idx) => idx,
            Self::Borrowed(idx) => idx,
        }
    }
}

/// Precomputed UTF-8 <-> UTF-16 line-index table guaranteeing exact `CodeMirror` 6 offsets across
/// multi-byte UTF-8 characters (such as `…` U+2026) and surrogate pairs.
#[derive(Debug)]
pub struct Utf16Mapper<'a> {
    text: &'a str,
    table: Utf16LineTable<'a>,
}

impl<'a> Utf16Mapper<'a> {
    /// Indexes newline boundaries and cumulative UTF-16 offsets in a single linear pass.
    #[must_use]
    pub fn new(text: &'a str) -> Self {
        Self {
            text,
            table: Utf16LineTable::Owned(Utf16LineIndex::new(text)),
        }
    }

    /// Creates a zero-allocation mapper borrowing a previously computed [`Utf16LineIndex`] for
    /// `text`.
    #[must_use]
    pub const fn from_index(text: &'a str, index: &'a Utf16LineIndex) -> Self {
        Self {
            text,
            table: Utf16LineTable::Borrowed(index),
        }
    }

    /// Borrows the underlying UTF-8 source text.
    #[must_use]
    pub const fn text(&self) -> &'a str {
        self.text
    }

    /// Total UTF-16 code unit length of the document.
    #[must_use]
    pub const fn total_utf16(&self) -> usize {
        self.table.as_index().total_utf16
    }

    /// Computes `(utf16_offset, line_1_based, col_1_based)` in a single binary search with an
    /// `O(1)` pure-ASCII line fast path (`line_byte_len == line_utf16_len`).
    #[must_use]
    pub fn byte_to_pos(&self, byte_offset: usize) -> (usize, u32, u32) {
        let index = self.table.as_index();
        let safe = self.snap_byte(byte_offset);
        let line_idx = self.line_index_for_byte(safe);
        let line_byte_start = index.line_byte_starts.get(line_idx).copied().unwrap_or(0);
        let line_utf16_start = index.line_utf16_starts.get(line_idx).copied().unwrap_or(0);
        let next_idx = line_idx.saturating_add(1);
        let line_byte_end = index
            .line_byte_starts
            .get(next_idx)
            .copied()
            .unwrap_or(self.text.len());
        let line_utf16_end = index
            .line_utf16_starts
            .get(next_idx)
            .copied()
            .unwrap_or(index.total_utf16);

        // A valid UTF-8 line is pure ASCII iff its UTF-8 byte length equals its UTF-16 unit length.
        let col_utf16 = if line_byte_end.saturating_sub(line_byte_start)
            == line_utf16_end.saturating_sub(line_utf16_start)
        {
            safe.saturating_sub(line_byte_start)
        } else {
            let (scan_start, base_col) = if !index.non_ascii_checkpoints.is_empty()
                && safe.saturating_sub(line_byte_start) >= UTF16_CHECKPOINT_STRIDE
            {
                let pos = index
                    .non_ascii_checkpoints
                    .partition_point(|&(b, _)| b <= safe);
                if let Some(&(cp_byte, cp_utf16)) = pos
                    .checked_sub(1)
                    .and_then(|i| index.non_ascii_checkpoints.get(i))
                    && cp_byte >= line_byte_start
                {
                    (cp_byte, cp_utf16.saturating_sub(line_utf16_start))
                } else {
                    (line_byte_start, 0)
                }
            } else {
                (line_byte_start, 0)
            };
            let tail = self.text.get(scan_start..safe).unwrap_or("");
            base_col.saturating_add(tail.chars().map(char::len_utf16).sum::<usize>())
        };

        let utf16_offset = line_utf16_start.saturating_add(col_utf16);
        let line_1 = u32::try_from(line_idx)
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        let col_1 = u32::try_from(col_utf16)
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        (utf16_offset, line_1, col_1)
    }

    /// Converts a UTF-8 byte offset to its exact UTF-16 code unit offset (clamping safely).
    #[must_use]
    pub fn byte_to_utf16(&self, byte_offset: usize) -> usize {
        self.byte_to_pos(byte_offset).0
    }

    /// Converts a UTF-16 code unit offset to its exact UTF-8 byte offset (clamping safely).
    #[must_use]
    pub fn utf16_to_byte(&self, utf16_offset: usize) -> usize {
        let index = self.table.as_index();
        if utf16_offset >= index.total_utf16 {
            return self.text.len();
        }
        let line_idx = match index.line_utf16_starts.binary_search(&utf16_offset) {
            Ok(i) => i,
            Err(insert_pos) => insert_pos.saturating_sub(1),
        };
        let line_byte_start = index.line_byte_starts.get(line_idx).copied().unwrap_or(0);
        let line_utf16_start = index.line_utf16_starts.get(line_idx).copied().unwrap_or(0);
        let next_idx = line_idx.saturating_add(1);
        let line_byte_end = index
            .line_byte_starts
            .get(next_idx)
            .copied()
            .unwrap_or(self.text.len());
        let line_utf16_end = index
            .line_utf16_starts
            .get(next_idx)
            .copied()
            .unwrap_or(index.total_utf16);
        let target_col = utf16_offset.saturating_sub(line_utf16_start);

        if line_byte_end.saturating_sub(line_byte_start)
            == line_utf16_end.saturating_sub(line_utf16_start)
        {
            return line_byte_start
                .saturating_add(target_col)
                .min(line_byte_end);
        }

        let (scan_byte, mut acc) =
            if !index.non_ascii_checkpoints.is_empty() && target_col >= UTF16_CHECKPOINT_STRIDE {
                let pos = index
                    .non_ascii_checkpoints
                    .partition_point(|&(_, u)| u <= utf16_offset);
                if let Some(&(cp_byte, cp_utf16)) = pos
                    .checked_sub(1)
                    .and_then(|i| index.non_ascii_checkpoints.get(i))
                    && cp_byte >= line_byte_start
                    && cp_utf16 >= line_utf16_start
                {
                    (cp_byte, cp_utf16.saturating_sub(line_utf16_start))
                } else {
                    (line_byte_start, 0)
                }
            } else {
                (line_byte_start, 0)
            };

        let line_slice = self.text.get(scan_byte..line_byte_end).unwrap_or("");
        for (rel_byte, ch) in line_slice.char_indices() {
            if acc >= target_col {
                return scan_byte.saturating_add(rel_byte);
            }
            acc = acc.saturating_add(ch.len_utf16());
        }
        line_byte_end
    }

    /// Returns 1-based `(line, utf16_col)` for a UTF-8 byte offset.
    #[must_use]
    pub fn line_col_utf16(&self, byte_offset: usize) -> (u32, u32) {
        let (_, line_1, col_1) = self.byte_to_pos(byte_offset);
        (line_1, col_1)
    }

    /// Converts a byte range `[start_byte, end_byte)` into a canonical [`SpanDto`].
    #[must_use]
    pub fn byte_range_to_dto(&self, start_byte: usize, end_byte: usize) -> SpanDto {
        let s = self.snap_byte(start_byte);
        let e = self.snap_byte(end_byte.max(s));
        let (start_utf16, line, col) = self.byte_to_pos(s);
        let (end_utf16, end_line, end_col) = if e == s {
            (start_utf16, line, col)
        } else {
            self.byte_to_pos(e)
        };
        SpanDto {
            start_utf16,
            end_utf16,
            start_byte: s,
            end_byte: e,
            line,
            col,
            end_line,
            end_col,
            length: end_utf16.saturating_sub(start_utf16).max(1),
        }
    }

    /// Converts a `FileId(0)` [`SourceSpan`] into a canonical [`SpanDto`].
    #[must_use]
    pub fn span_to_dto(&self, span: SourceSpan) -> SpanDto {
        let s = usize::try_from(span.start).unwrap_or(self.text.len());
        let e = usize::try_from(span.end).unwrap_or(self.text.len());
        self.byte_range_to_dto(s, e)
    }

    fn snap_byte(&self, raw: usize) -> usize {
        self.text.floor_char_boundary(raw.min(self.text.len()))
    }

    fn line_index_for_byte(&self, safe_byte: usize) -> usize {
        match self
            .table
            .as_index()
            .line_byte_starts
            .binary_search(&safe_byte)
        {
            Ok(i) => i,
            Err(insert_pos) => insert_pos.saturating_sub(1),
        }
    }
}

// ============================================================================
// Pre-Parsed In-Memory Protocol Module & Template Catalog Index
// ============================================================================

/// Indexed metadata for a single `template "<name>"` inside a protocol module.
#[derive(Debug)]
pub struct CatalogTemplateInfo {
    /// Unqualified template name (e.g. `"wrap_base"`).
    pub name: String,
    /// Defining module path (e.g. `"protocols/weth/protocol.hcl"`).
    pub module_path: String,
    /// 1-based line number of `template "<name>"` inside `module_path`.
    pub line: u32,
    /// Parameter names referenced as `param.<key>` inside this template (sorted).
    pub params: BTreeSet<String>,
    /// Summary of emitted block kinds (e.g. `["call"]`, `["position"]`).
    pub emitted_blocks: Vec<String>,
}

/// Indexed metadata for a `contract` block declared inside a protocol module.
#[derive(Debug)]
pub struct CatalogModuleContract {
    /// Contract alias inside the module (e.g. `"weth_base"`).
    pub alias: String,
    /// Optional `registry_ref` / `registry_id`.
    pub registry_ref: Option<String>,
    /// Optional chain slug.
    pub chain: Option<String>,
    /// 1-based line number inside the module file.
    pub line: u32,
}

/// Indexed metadata for a single `protocols/**/*.hcl` module file.
#[derive(Debug)]
pub struct CatalogModuleInfo {
    /// Canonical relative path (e.g. `"protocols/weth/protocol.hcl"`).
    pub path: String,
    /// Lowercase 64-hex SHA-256 digest of the raw module bytes (without `"sha256:"`).
    pub sha256_hex: String,
    /// Semantic version declared by the module's primary `protocol` block (default `"1.0.0"`).
    pub version: String,
    /// Protocol slugs declared in this module.
    pub protocols: Vec<String>,
    /// Direct child `module` imports as `(alias, source_path)`.
    pub imports: Vec<(String, String)>,
    /// Direct `contract` blocks declared in this module.
    pub contracts: Vec<CatalogModuleContract>,
    /// Direct `template` declarations keyed by template name.
    pub templates: BTreeMap<String, CatalogTemplateInfo>,
}

/// Pre-parsed index over all in-memory protocol `.hcl` modules for sub-millisecond LSP queries.
#[derive(Debug, Default)]
pub struct ProtocolCatalogIndex {
    modules: BTreeMap<String, CatalogModuleInfo>,
    total_templates: usize,
}

impl ProtocolCatalogIndex {
    /// Builds a [`ProtocolCatalogIndex`] by hashing and parsing every module in `modules_map`.
    #[must_use]
    pub fn build(modules_map: &BTreeMap<String, String>) -> Self {
        Self::build_with_module_cache(modules_map, None).0
    }

    /// Builds a [`ProtocolCatalogIndex`] alongside a content-addressed [`CompiledModuleCache`]
    /// reusing the single SHA-256 hash and AST parse per catalog module.
    #[must_use]
    pub fn build_with_module_cache(
        modules_map: &BTreeMap<String, String>,
        registry: Option<&ContractRegistry>,
    ) -> (Self, CompiledModuleCache) {
        let mut modules = BTreeMap::new();
        let mut cached_parsed = BTreeMap::new();
        let mut total_templates = 0usize;

        for (idx, (path, text)) in modules_map.iter().enumerate() {
            let sha_bytes = Sha256::digest(text.as_bytes());
            let sha256 = B256::from_slice(sha_bytes.as_slice());
            let sha256_hex = hex::encode(sha_bytes.as_slice());

            let mut info = CatalogModuleInfo {
                path: String::from(path.as_str()),
                sha256_hex,
                version: String::from("1.0.0"),
                protocols: Vec::new(),
                imports: Vec::new(),
                contracts: Vec::new(),
                templates: BTreeMap::new(),
            };

            let file_id = FileId(u32::try_from(idx.saturating_add(1)).unwrap_or(1));
            if let Ok(sf) = SourceFile::new(file_id, path.as_str(), text.as_str()) {
                let parsed = parse_source(&sf);
                let mapper = Utf16Mapper::new(text.as_str());
                index_module_ast(&parsed.arena, &mapper, path.as_str(), &mut info);
                if !parsed.diagnostics.has_errors() {
                    cached_parsed.insert(
                        String::from(path.as_str()),
                        CachedParsedModule::new(sha256, Arc::new(parsed.arena)),
                    );
                }
            }

            total_templates = total_templates.saturating_add(info.templates.len());
            modules.insert(String::from(path.as_str()), info);
        }

        let registry_digest = registry.map(CompiledModuleCache::registry_fingerprint);
        let cache = CompiledModuleCache::from_parsed_entries(cached_parsed, registry_digest);

        (
            Self {
                modules,
                total_templates,
            },
            cache,
        )
    }

    /// Number of indexed `.hcl` protocol modules.
    #[must_use]
    pub fn module_count(&self) -> usize {
        self.modules.len()
    }

    /// Total number of indexed `template` definitions across all modules.
    #[must_use]
    pub const fn template_count(&self) -> usize {
        self.total_templates
    }

    /// Looks up an indexed module by its canonical source path.
    #[must_use]
    pub fn get_module(&self, source_path: &str) -> Option<&CatalogModuleInfo> {
        self.modules.get(source_path)
    }

    /// Iterates over all indexed modules in deterministic path order.
    pub fn iter_modules(&self) -> impl Iterator<Item = &CatalogModuleInfo> {
        self.modules.values()
    }

    /// Collects all transitively imported module source paths starting from `direct_sources`.
    #[must_use]
    pub fn transitive_closure(&self, direct_sources: &[String]) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut stack: Vec<String> = direct_sources
            .iter()
            .map(|s| String::from(s.as_str()))
            .collect();
        while let Some(path) = stack.pop() {
            if !visited.insert(String::from(path.as_str())) {
                continue;
            }
            if let Some(info) = self.modules.get(path.as_str()) {
                for (_, child_path) in &info.imports {
                    if !visited.contains(child_path.as_str()) {
                        stack.push(String::from(child_path.as_str()));
                    }
                }
            }
        }
        visited
    }

    /// Resolves a qualified template reference (e.g. `("weth", "position")` where `weth` maps to
    /// `"protocols/weth/protocol.hcl"`) across direct and transitive module exports.
    #[must_use]
    pub fn resolve_template<'a>(
        &'a self,
        root_source_path: &str,
        template_subpath: &str,
    ) -> Option<&'a CatalogTemplateInfo> {
        let mut current_path = root_source_path;
        let mut remaining = template_subpath;
        for _ in 0..8 {
            let mod_info = self.modules.get(current_path)?;
            if let Some(tpl) = mod_info.templates.get(remaining) {
                return Some(tpl);
            }
            let (head, tail) = remaining.split_once('.')?;
            let (_, next_path) = mod_info.imports.iter().find(|(alias, _)| alias == head)?;
            current_path = next_path.as_str();
            remaining = tail;
        }
        None
    }

    /// Lists all exported templates reachable from `module_source_path` under `alias_prefix`.
    #[must_use]
    pub fn exported_templates_for_alias(
        &self,
        alias_prefix: &str,
        module_source_path: &str,
    ) -> Vec<(String, &CatalogTemplateInfo)> {
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        self.collect_exported_templates(
            alias_prefix,
            module_source_path,
            0,
            &mut visited,
            &mut out,
        );
        out
    }

    fn collect_exported_templates<'a>(
        &'a self,
        prefix: &str,
        source_path: &str,
        depth: usize,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<(String, &'a CatalogTemplateInfo)>,
    ) {
        if depth > 4 || !visited.insert(String::from(source_path)) {
            return;
        }
        let Some(info) = self.modules.get(source_path) else {
            return;
        };
        for (name, tpl) in &info.templates {
            out.push((format!("{prefix}.{name}"), tpl));
        }
        for (child_alias, child_path) in &info.imports {
            let child_prefix = format!("{prefix}.{child_alias}");
            self.collect_exported_templates(
                &child_prefix,
                child_path.as_str(),
                depth.saturating_add(1),
                visited,
                out,
            );
        }
    }
}

fn index_module_ast(
    arena: &AstArena,
    mapper: &Utf16Mapper<'_>,
    module_path: &str,
    out: &mut CatalogModuleInfo,
) {
    let mut version_set = false;
    for block in arena.blocks(&arena.top_blocks) {
        match block.kind {
            BlockKind::Protocol => {
                if let Some(lbl) = first_block_label(arena, block) {
                    out.protocols.push(String::from(lbl));
                }
                if !version_set && let Some(v) = find_string_attr(arena, block, "version") {
                    out.version = String::from(v);
                    version_set = true;
                }
            }
            BlockKind::Module => {
                if let Some(alias) = first_block_label(arena, block)
                    && let Some(src) = find_string_attr(arena, block, "source")
                {
                    out.imports.push((String::from(alias), String::from(src)));
                }
            }
            BlockKind::Contract => {
                if let Some(alias) = first_block_label(arena, block) {
                    let (line, _) =
                        mapper.line_col_utf16(usize::try_from(block.ident_span.start).unwrap_or(0));
                    let registry_ref = find_string_attr(arena, block, "registry_ref")
                        .or_else(|| find_string_attr(arena, block, "registry_id"))
                        .map(String::from);
                    let chain = find_string_attr(arena, block, "chain").map(String::from);
                    out.contracts.push(CatalogModuleContract {
                        alias: String::from(alias),
                        registry_ref,
                        chain,
                        line,
                    });
                }
            }
            BlockKind::Template => {
                if let Some(name) = first_block_label(arena, block) {
                    let (line, _) =
                        mapper.line_col_utf16(usize::try_from(block.ident_span.start).unwrap_or(0));
                    let mut params = BTreeSet::new();
                    let mut emitted_blocks = Vec::new();
                    collect_template_params_and_blocks(
                        arena,
                        block,
                        &mut params,
                        &mut emitted_blocks,
                    );
                    out.templates.insert(
                        String::from(name),
                        CatalogTemplateInfo {
                            name: String::from(name),
                            module_path: String::from(module_path),
                            line,
                            params,
                            emitted_blocks,
                        },
                    );
                }
            }
            _ => {}
        }
    }
}

/// Hard recursion limit for AST traversals in language intelligence (prevents `wasm32` stack overflow).
const MAX_INTEL_AST_DEPTH: usize = 128;

fn collect_template_params_and_blocks(
    arena: &AstArena,
    block: &BlockNode,
    params: &mut BTreeSet<String>,
    emitted_blocks: &mut Vec<String>,
) {
    collect_template_params_and_blocks_bounded(arena, block, params, emitted_blocks, 0);
}

fn collect_template_params_and_blocks_bounded(
    arena: &AstArena,
    block: &BlockNode,
    params: &mut BTreeSet<String>,
    emitted_blocks: &mut Vec<String>,
    depth: usize,
) {
    if depth >= MAX_INTEL_AST_DEPTH {
        return;
    }
    let next_depth = depth.saturating_add(1);
    for &attr_id in arena.child_attrs(block.attrs) {
        if let Some(attr) = arena.get_attr(attr_id) {
            collect_param_refs_in_expr(arena, attr.value, params, next_depth);
        }
    }
    for child in arena.blocks(arena.child_blocks(block.blocks)) {
        if child.kind == BlockKind::Params {
            for &attr_id in arena.child_attrs(child.attrs) {
                if let Some(attr) = arena.get_attr(attr_id) {
                    if let Some(key) = arena.resolve(attr.key) {
                        params.insert(String::from(key));
                    }
                    collect_param_refs_in_expr(arena, attr.value, params, next_depth);
                }
            }
        } else {
            if let Some(kw) = child.kind.keyword()
                && !emitted_blocks.iter().any(|b| b == kw)
            {
                emitted_blocks.push(String::from(kw));
            }
            collect_template_params_and_blocks_bounded(
                arena,
                child,
                params,
                emitted_blocks,
                next_depth,
            );
        }
    }
}

fn collect_param_refs_in_expr(
    arena: &AstArena,
    expr_id: ExprId,
    params: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= MAX_INTEL_AST_DEPTH {
        return;
    }
    let next_depth = depth.saturating_add(1);
    let Some(expr) = arena.get_expr(expr_id) else {
        return;
    };
    match expr.kind {
        ExprKind::Traversal { root, ops } => {
            if let Some(root_node) = arena.get_expr(root)
                && let ExprKind::Var(root_sym) = root_node.kind
                && arena.resolve(root_sym) == Some("param")
                && let Some(first_op) = arena.traversal_ops(ops).first()
                && let TraversalOpKind::GetAttr(field_sym) = first_op.kind
                && let Some(field) = arena.resolve(field_sym)
            {
                params.insert(String::from(field));
            }
            collect_param_refs_in_expr(arena, root, params, next_depth);
            for op in arena.traversal_ops(ops) {
                if let TraversalOpKind::Index(idx_expr) = op.kind {
                    collect_param_refs_in_expr(arena, idx_expr, params, next_depth);
                }
            }
        }
        ExprKind::Array(slice) | ExprKind::TemplateParts(slice) => {
            for &id in arena.expr_list(slice) {
                collect_param_refs_in_expr(arena, id, params, next_depth);
            }
        }
        ExprKind::Object(slice) => {
            for entry in arena.object_entries(slice) {
                if let ObjectKeyKind::Expr(k) = entry.key {
                    collect_param_refs_in_expr(arena, k, params, next_depth);
                }
                collect_param_refs_in_expr(arena, entry.value, params, next_depth);
            }
        }
        ExprKind::FuncCall { args, .. } => {
            for &id in arena.expr_list(args) {
                collect_param_refs_in_expr(arena, id, params, next_depth);
            }
        }
        ExprKind::Conditional {
            cond,
            then_expr,
            else_expr,
        } => {
            collect_param_refs_in_expr(arena, cond, params, next_depth);
            collect_param_refs_in_expr(arena, then_expr, params, next_depth);
            collect_param_refs_in_expr(arena, else_expr, params, next_depth);
        }
        ExprKind::Unary { expr: inner, .. } => {
            collect_param_refs_in_expr(arena, inner, params, next_depth);
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            collect_param_refs_in_expr(arena, lhs, params, next_depth);
            collect_param_refs_in_expr(arena, rhs, params, next_depth);
        }
        ExprKind::ForExpr {
            collection,
            key_expr,
            value_expr,
            cond,
            ..
        } => {
            collect_param_refs_in_expr(arena, collection, params, next_depth);
            if let Some(k) = key_expr {
                collect_param_refs_in_expr(arena, k, params, next_depth);
            }
            collect_param_refs_in_expr(arena, value_expr, params, next_depth);
            if let Some(c) = cond {
                collect_param_refs_in_expr(arena, c, params, next_depth);
            }
        }
        ExprKind::Null
        | ExprKind::Bool(_)
        | ExprKind::Int { .. }
        | ExprKind::Float { .. }
        | ExprKind::String(_)
        | ExprKind::TemplateString(_)
        | ExprKind::Var(_) => {}
    }
}

// ============================================================================
// Local Document Symbol Index (Mid-Keystroke Tolerant)
// ============================================================================

/// Local `asset` declaration metadata extracted from the active editor buffer.
#[derive(Debug)]
struct LocalAssetInfo {
    name: String,
    chain: Option<String>,
    address: Option<String>,
    native: bool,
    decimals: Option<u8>,
    symbol: Option<String>,
    span: SourceSpan,
}

/// Local `position` declaration metadata extracted from the active editor buffer.
#[derive(Debug)]
struct LocalPositionInfo {
    name: String,
    chain: Option<String>,
    parent: Option<String>,
    protocol: Option<String>,
    receipt_standard: Option<String>,
    receipt_asset: Option<String>,
    layer_kind: Option<String>,
    span: SourceSpan,
}

/// Local `module` declaration metadata extracted from the active editor buffer.
#[derive(Debug)]
struct LocalModuleInfo {
    alias: String,
    source: Option<String>,
    version: Option<String>,
    sha256_span: Option<SourceSpan>,
    span: SourceSpan,
}

/// Local `contract` declaration metadata extracted from the active editor buffer.
#[derive(Debug)]
struct LocalContractInfo {
    alias: String,
    chain: Option<String>,
    registry_ref: Option<String>,
    span: SourceSpan,
}

/// Local `use` block metadata extracted from the active editor buffer.
#[derive(Debug)]
struct LocalUseInfo {
    name: String,
    template: Option<String>,
    span: SourceSpan,
}

/// Local `input` / `var` metadata.
#[derive(Debug)]
struct LocalInputInfo {
    name: String,
    ty: Option<String>,
    description: Option<String>,
    span: SourceSpan,
}

/// Local `locals` attribute metadata.
#[derive(Debug)]
struct LocalBindingInfo {
    name: String,
    span: SourceSpan,
}

/// Local `template` block metadata.
#[derive(Debug)]
struct LocalTemplateInfo {
    name: String,
    params: BTreeSet<String>,
    span: SourceSpan,
}

/// Local `read` or action block metadata.
#[derive(Debug)]
struct LocalActionInfo {
    name: String,
    kind: &'static str,
    chain: Option<String>,
    span: SourceSpan,
}

/// Lightweight symbol table extracted from a best-effort AST parse of the root editor buffer.
#[derive(Debug, Default)]
pub struct DocumentSymbols {
    assets: BTreeMap<String, LocalAssetInfo>,
    positions: BTreeMap<String, LocalPositionInfo>,
    modules: BTreeMap<String, LocalModuleInfo>,
    contracts: BTreeMap<String, LocalContractInfo>,
    uses: BTreeMap<String, LocalUseInfo>,
    inputs: BTreeMap<String, LocalInputInfo>,
    locals: BTreeMap<String, LocalBindingInfo>,
    templates: BTreeMap<String, LocalTemplateInfo>,
    reads: BTreeMap<String, LocalActionInfo>,
    actions: BTreeMap<String, LocalActionInfo>,
}

impl DocumentSymbols {
    /// Extracts top-level document declarations from `arena` in a single pass.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "single-pass AST walk indexing all top-level HCL declaration kinds"
    )]
    pub fn from_arena(arena: &AstArena) -> Self {
        let mut syms = Self::default();
        for block in arena.blocks(&arena.top_blocks) {
            match block.kind {
                BlockKind::Asset => {
                    if let Some(name) = first_block_label(arena, block) {
                        syms.assets.insert(
                            String::from(name),
                            LocalAssetInfo {
                                name: String::from(name),
                                chain: find_string_attr(arena, block, "chain").map(String::from),
                                address: find_string_attr(arena, block, "address")
                                    .map(String::from),
                                native: find_bool_attr(arena, block, "native").unwrap_or(false),
                                decimals: find_u8_attr(arena, block, "decimals"),
                                symbol: find_string_attr(arena, block, "symbol").map(String::from),
                                span: block.span,
                            },
                        );
                    }
                }
                BlockKind::Position => {
                    if let Some(name) = first_block_label(arena, block) {
                        syms.positions.insert(
                            String::from(name),
                            LocalPositionInfo {
                                name: String::from(name),
                                chain: find_string_attr(arena, block, "chain").map(String::from),
                                parent: find_traversal_leaf_attr(arena, block, "parent"),
                                protocol: find_string_attr(arena, block, "protocol")
                                    .map(String::from),
                                receipt_standard: find_string_attr(
                                    arena,
                                    block,
                                    "receipt_standard",
                                )
                                .map(String::from),
                                receipt_asset: find_traversal_full_attr(
                                    arena,
                                    block,
                                    "receipt_asset",
                                ),
                                layer_kind: find_string_attr(arena, block, "layer_kind")
                                    .map(String::from),
                                span: block.span,
                            },
                        );
                    }
                }
                BlockKind::Module => {
                    if let Some(alias) = first_block_label(arena, block) {
                        let sha_attr = arena.find_attr(block, "sha256");
                        let sha_span = sha_attr
                            .and_then(|a| arena.get_expr(a.value))
                            .map(|e| e.span);
                        syms.modules.insert(
                            String::from(alias),
                            LocalModuleInfo {
                                alias: String::from(alias),
                                source: find_string_attr(arena, block, "source").map(String::from),
                                version: find_string_attr(arena, block, "version")
                                    .map(String::from),
                                sha256_span: sha_span,
                                span: block.span,
                            },
                        );
                    }
                }
                BlockKind::Contract => {
                    if let Some(alias) = first_block_label(arena, block) {
                        syms.contracts.insert(
                            String::from(alias),
                            LocalContractInfo {
                                alias: String::from(alias),
                                chain: find_string_attr(arena, block, "chain").map(String::from),
                                registry_ref: find_string_attr(arena, block, "registry_ref")
                                    .or_else(|| find_string_attr(arena, block, "registry_id"))
                                    .map(String::from),
                                span: block.span,
                            },
                        );
                    }
                }
                BlockKind::Use => {
                    if let Some(name) = first_block_label(arena, block) {
                        syms.uses.insert(
                            String::from(name),
                            LocalUseInfo {
                                name: String::from(name),
                                template: find_string_attr(arena, block, "template")
                                    .map(String::from),
                                span: block.span,
                            },
                        );
                    }
                }
                BlockKind::Input | BlockKind::Var => {
                    if let Some(name) = first_block_label(arena, block) {
                        syms.inputs.insert(
                            String::from(name),
                            LocalInputInfo {
                                name: String::from(name),
                                ty: find_string_attr(arena, block, "type").map(String::from),
                                description: find_string_attr(arena, block, "description")
                                    .map(String::from),
                                span: block.span,
                            },
                        );
                    }
                }
                BlockKind::Locals => {
                    for &attr_id in arena.child_attrs(block.attrs) {
                        if let Some(attr) = arena.get_attr(attr_id)
                            && let Some(key) = arena.resolve(attr.key)
                        {
                            syms.locals.insert(
                                String::from(key),
                                LocalBindingInfo {
                                    name: String::from(key),
                                    span: attr.span,
                                },
                            );
                        }
                    }
                }
                BlockKind::Template => {
                    if let Some(name) = first_block_label(arena, block) {
                        let mut params = BTreeSet::new();
                        let mut emitted = Vec::new();
                        collect_template_params_and_blocks(arena, block, &mut params, &mut emitted);
                        syms.templates.insert(
                            String::from(name),
                            LocalTemplateInfo {
                                name: String::from(name),
                                params,
                                span: block.span,
                            },
                        );
                    }
                }
                BlockKind::Read => {
                    if let Some(name) = first_block_label(arena, block) {
                        syms.reads.insert(
                            String::from(name),
                            LocalActionInfo {
                                name: String::from(name),
                                kind: "read",
                                chain: find_string_attr(arena, block, "chain").map(String::from),
                                span: block.span,
                            },
                        );
                    }
                }
                BlockKind::Action(action) => {
                    if let Some(name) = first_block_label(arena, block) {
                        let chain = find_string_attr(arena, block, "chain")
                            .or_else(|| find_string_attr(arena, block, "source_chain"))
                            .map(String::from);
                        syms.actions.insert(
                            String::from(name),
                            LocalActionInfo {
                                name: String::from(name),
                                kind: action.keyword(),
                                chain,
                                span: block.span,
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        syms
    }
}

/// Parses `source` directly, falling back to an offset-preserving patched parse when the line
/// around `cursor_byte` contains an incomplete expression or unclosed braces mid-keystroke.
#[must_use]
pub fn parse_best_effort(source: &str, cursor_byte: Option<usize>) -> AstArena {
    let Ok(sf) = SourceFile::new(FileId(0), "strategy.hcl", source) else {
        return AstArena::new();
    };
    let raw = parse_source(&sf);
    if !raw.diagnostics.has_errors() {
        return raw.arena;
    }

    recover_parsed_arena(source, cursor_byte, &raw.arena).unwrap_or(raw.arena)
}

/// Result of scanning `source` for unclosed trailing delimiters after applying `cursor_patch`.
#[derive(Clone, Copy, Debug)]
struct UnclosedDelimSummary {
    brace_depth: usize,
    in_string: bool,
}

/// Outcome of attempting incremental single-chunk recovery.
enum IncrementalRecovery {
    /// Patching recovered additional top-level blocks merged into a fresh arena.
    Recovered(Box<AstArena>),
    /// Patching the affected chunk(s) proved no additional blocks can be recovered.
    Unchanged,
    /// Affected region is too broad or crosses string boundaries; run full-buffer recovery.
    FallbackFull,
}

/// Attempts offset-preserving patched recovery from an already-parsed [`AstArena`].
///
/// Skips the redundant raw re-parse performed by [`parse_best_effort`]; callers should invoke
/// this only when the initial parse reported syntax errors. Uses incremental single-chunk
/// recovery so undamaged top-level blocks in `raw_arena` are never re-parsed by `hcl-edit`,
/// returning `Some(recovered)` only when patching actually recovers additional top-level blocks.
#[must_use]
pub fn recover_parsed_arena(
    source: &str,
    cursor_byte: Option<usize>,
    raw_arena: &AstArena,
) -> Option<AstArena> {
    let cursor_patch = cursor_byte.and_then(|cursor| cursor_recovery_patch_key(source, cursor));
    let summary = scan_unclosed_delims(source, cursor_patch);

    // Fast path 1: if patching makes zero edits to `source`, re-parsing cannot recover any
    // additional blocks beyond `raw_arena`.
    if cursor_patch.is_none() && summary.brace_depth == 0 && !summary.in_string {
        return None;
    }

    // Incremental path: patch and parse ONLY the top-level chunk(s) touched by `cursor_patch`
    // and/or EOF brace closing, merging newly recovered blocks into a structural copy of
    // `raw_arena` without re-parsing undamaged sibling blocks.
    match try_recover_affected_chunks(source, cursor_patch, summary, raw_arena) {
        IncrementalRecovery::Recovered(arena) => return Some(*arena),
        IncrementalRecovery::Unchanged => return None,
        IncrementalRecovery::FallbackFull => {}
    }

    // Fallback for malformed inputs spanning >50% of the buffer (e.g. an unclosed string quote
    // early in the file): full patched parse.
    let patched = patch_incomplete_hcl(source, cursor_byte);
    let Ok(sf_patched) = SourceFile::new(FileId(0), "strategy.hcl", patched.as_str()) else {
        return None;
    };
    let recovered = parse_source(&sf_patched);
    if recovered.arena.top_blocks.len() > raw_arena.top_blocks.len() {
        Some(recovered.arena)
    } else {
        None
    }
}

/// Scans `source` (treating `cursor_patch` bytes as whitespace) for unclosed `{` depth and
/// unclosed string quotes at EOF, matching [`patch_incomplete_hcl`] byte-for-byte.
fn scan_unclosed_delims(
    source: &str,
    cursor_patch: Option<(usize, usize)>,
) -> UnclosedDelimSummary {
    let bytes = source.as_bytes();
    let mut brace_depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_comment = false;

    for (idx, &raw_b) in bytes.iter().enumerate() {
        let b = if let Some((ps, pe)) = cursor_patch
            && idx >= ps
            && idx < pe
            && raw_b != b'\r'
            && raw_b != b'\n'
        {
            b' '
        } else {
            raw_b
        };
        if in_comment {
            if b == b'\n' {
                in_comment = false;
            }
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'#' => in_comment = true,
            b'"' => in_string = true,
            b'{' => brace_depth = brace_depth.saturating_add(1),
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            _ => {}
        }
    }
    UnclosedDelimSummary {
        brace_depth,
        in_string,
    }
}

fn build_patched_chunk_fragment(
    chunk_slice: &str,
    chunk_start: usize,
    chunk_end: usize,
    cursor_patch: Option<(usize, usize)>,
    trailing_braces: usize,
) -> String {
    let mut patched_frag = String::with_capacity(
        chunk_slice
            .len()
            .saturating_add(trailing_braces.saturating_mul(2)),
    );
    if let Some((ps, pe)) = cursor_patch
        && ps < chunk_end
        && pe > chunk_start
    {
        let rel_s = ps.saturating_sub(chunk_start);
        let rel_e = pe.min(chunk_end).saturating_sub(chunk_start);
        if let Some(prefix) = chunk_slice.get(..rel_s) {
            patched_frag.push_str(prefix);
        }
        if let Some(mid) = chunk_slice.as_bytes().get(rel_s..rel_e) {
            for &b in mid {
                if b == b'\r' {
                    patched_frag.push('\r');
                } else if b == b'\n' {
                    patched_frag.push('\n');
                } else {
                    patched_frag.push(' ');
                }
            }
        }
        if let Some(suffix) = chunk_slice.get(rel_e..) {
            patched_frag.push_str(suffix);
        }
    } else {
        patched_frag.push_str(chunk_slice);
    }

    for _ in 0..trailing_braces {
        patched_frag.push_str("\n}");
    }
    patched_frag
}

fn select_affected_chunk_indices(
    chunks: &[Chunk],
    cursor_patch: Option<(usize, usize)>,
    brace_depth: usize,
) -> smallvec::SmallVec<[usize; 2]> {
    let mut affected: smallvec::SmallVec<[usize; 2]> = smallvec::SmallVec::new();
    if let Some((ps, pe)) = cursor_patch {
        for (idx, chunk) in chunks.iter().enumerate() {
            if ps < chunk.end && pe >= chunk.start {
                affected.push(idx);
            }
        }
    }
    if brace_depth > 0 {
        let last_idx = chunks.len().saturating_sub(1);
        if !affected.contains(&last_idx) {
            affected.push(last_idx);
        }
    }
    affected
}

fn try_recover_affected_chunks(
    source: &str,
    cursor_patch: Option<(usize, usize)>,
    summary: UnclosedDelimSummary,
    raw_arena: &AstArena,
) -> IncrementalRecovery {
    if summary.in_string || raw_arena.top_blocks.is_empty() {
        return IncrementalRecovery::FallbackFull;
    }
    let chunks = split_top_level_chunks_for_recovery(source);
    if chunks.len() <= 1 {
        return IncrementalRecovery::FallbackFull;
    }

    let affected_indices =
        select_affected_chunk_indices(&chunks, cursor_patch, summary.brace_depth);
    if affected_indices.is_empty() {
        return IncrementalRecovery::Unchanged;
    }
    if affected_indices.len() > 2 {
        return IncrementalRecovery::FallbackFull;
    }

    let total_affected_bytes: usize = affected_indices
        .iter()
        .filter_map(|&idx| chunks.get(idx))
        .map(|c| c.end.saturating_sub(c.start))
        .sum();
    if total_affected_bytes > source.len() / 2 {
        return IncrementalRecovery::FallbackFull;
    }

    let last_chunk_idx = chunks.len().saturating_sub(1);
    let mut parsed_patches = Vec::with_capacity(affected_indices.len());
    let mut total_existing = 0usize;
    let mut total_recovered = 0usize;

    for &chunk_idx in &affected_indices {
        let Some(&chunk) = chunks.get(chunk_idx) else {
            return IncrementalRecovery::FallbackFull;
        };
        let Some(chunk_slice) = source.get(chunk.start..chunk.end) else {
            return IncrementalRecovery::FallbackFull;
        };
        let chunk_start_u32 = u32::try_from(chunk.start).unwrap_or(u32::MAX);
        let chunk_end_u32 = u32::try_from(chunk.end).unwrap_or(u32::MAX);

        let existing_in_chunk = raw_arena
            .top_blocks
            .iter()
            .filter_map(|&bid| raw_arena.get_block(bid))
            .filter(|b| b.span.start >= chunk_start_u32 && b.span.start < chunk_end_u32)
            .count();
        total_existing = total_existing.saturating_add(existing_in_chunk);

        let trailing_braces = if chunk_idx == last_chunk_idx {
            summary.brace_depth
        } else {
            0
        };
        let patched_frag = build_patched_chunk_fragment(
            chunk_slice,
            chunk.start,
            chunk.end,
            cursor_patch,
            trailing_braces,
        );
        let split_mode = if chunk.unclosed_brace {
            RecoverySplitMode::SplitUnclosedTopBlocks
        } else {
            RecoverySplitMode::SingleChunk
        };
        let bodies = parse_recovery_fragment(patched_frag.as_str(), split_mode);
        let rec_count = count_body_top_blocks(&bodies);
        total_recovered = total_recovered.saturating_add(rec_count);
        parsed_patches.push((chunk, bodies));
    }

    if total_recovered <= total_existing {
        return IncrementalRecovery::Unchanged;
    }

    let mut merged = raw_arena.duplicate_structural();
    let excluded_ranges: smallvec::SmallVec<[(u32, u32); 2]> = parsed_patches
        .iter()
        .map(|(chunk, _)| {
            (
                u32::try_from(chunk.start).unwrap_or(u32::MAX),
                u32::try_from(chunk.end).unwrap_or(u32::MAX),
            )
        })
        .collect();
    merged.remove_top_blocks_in_ranges(&excluded_ranges);

    for (chunk, bodies) in &parsed_patches {
        lower_recovery_fragments(FileId(0), bodies, chunk.start, &mut merged);
    }

    merged.sort_top_blocks_by_start();
    IncrementalRecovery::Recovered(Box::new(merged))
}

/// Returns the byte range `(line_start, line_end)` that patched recovery blanks for `cursor_byte`.
///
/// Returns `None` when the cursor line is complete (meaning cursor-aware patching produces the
/// exact same buffer as cursor-less patching).
#[must_use]
pub fn cursor_recovery_patch_key(source: &str, cursor_byte: usize) -> Option<(usize, usize)> {
    let safe_cursor = source.floor_char_boundary(cursor_byte.min(source.len()));
    let line_start = source
        .get(..safe_cursor)
        .and_then(|s| s.rfind('\n').map(|i| i.saturating_add(1)))
        .unwrap_or(0);
    let line_end = source
        .get(safe_cursor..)
        .and_then(|s| s.find('\n').map(|rel| safe_cursor.saturating_add(rel)))
        .unwrap_or(source.len());

    let line_str = source.get(line_start..line_end).unwrap_or("");
    let trimmed = line_str.trim();
    let looks_incomplete = trimmed.ends_with('.')
        || trimmed.ends_with("::")
        || trimmed.ends_with('=')
        || trimmed.ends_with('(')
        || count_unescaped_quotes(line_str) % 2 == 1;
    looks_incomplete.then_some((line_start, line_end))
}

/// Replaces an incomplete cursor line with equal-byte spaces/comment and balances trailing braces
/// so earlier and later declarations retain their exact UTF-8 byte offsets.
fn patch_incomplete_hcl(source: &str, cursor_byte: Option<usize>) -> String {
    let mut out = String::with_capacity(source.len().saturating_add(16));
    if let Some((line_start, line_end)) =
        cursor_byte.and_then(|cursor| cursor_recovery_patch_key(source, cursor))
    {
        if let Some(prefix) = source.get(..line_start) {
            out.push_str(prefix);
        }
        if let Some(line_bytes) = source.as_bytes().get(line_start..line_end) {
            for &b in line_bytes {
                if b == b'\r' {
                    out.push('\r');
                } else if b == b'\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
        }
        if let Some(suffix) = source.get(line_end..) {
            out.push_str(suffix);
        }
    } else {
        out.push_str(source);
    }

    // Balance any unclosed `{` braces at EOF. All syntax delimiters are ASCII (< 0x80) and never
    // appear inside multi-byte UTF-8 continuation sequences, so a raw byte scan is exact.
    let mut brace_depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_comment = false;
    for &b in out.as_bytes() {
        if in_comment {
            if b == b'\n' {
                in_comment = false;
            }
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'#' => in_comment = true,
            b'"' => in_string = true,
            b'{' => brace_depth = brace_depth.saturating_add(1),
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            _ => {}
        }
    }
    if in_string {
        out.push('"');
    }
    for _ in 0..brace_depth {
        out.push_str("\n}");
    }
    out
}

fn count_unescaped_quotes(line: &str) -> usize {
    let mut count = 0usize;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            count = count.saturating_add(1);
        } else if ch == '#' && count.is_multiple_of(2) {
            break;
        }
    }
    count
}

// ============================================================================
// Diagnostics & Structured Quick-Fixes
// ============================================================================

/// Converts a compiler [`DiagnosticEnvelope`] into wire [`IntelDiagnosticDto`]s with `FileId(0)`
/// span remapping, UTF-16 offsets, and structured one-click quick-fixes.
#[must_use]
pub fn build_diagnostics(
    source: &str,
    mapper: &Utf16Mapper<'_>,
    arena: &AstArena,
    envelope: &DiagnosticEnvelope,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
) -> Vec<IntelDiagnosticDto> {
    if envelope.diagnostics.is_empty() {
        return Vec::new();
    }
    let syms = LazyCell::new(|| DocumentSymbols::from_arena(arena));
    let mut cache = QuickFixCache::default();
    let mut out = Vec::with_capacity(envelope.diagnostics.len());

    // Repeated calls to an imported template can report the same error
    // at the same source location. Reuse only its root span. Severity,
    // identity, remediations and quick fixes belong to each diagnostic.
    let mut previous_import = None;
    for (idx, diag) in envelope.diagnostics.iter().enumerate() {
        let raw_span = diag
            .primary_span
            .or_else(|| diag.labels.first().map(|l| l.span))
            .unwrap_or(SourceSpan::new(FileId(0), 0, 0));

        let remapped_span = if raw_span.file_id == FileId(0) {
            raw_span
        } else if let Some((span, message, mapped)) = previous_import
            && span == raw_span
            && message == diag.message.as_str()
        {
            mapped
        } else {
            remap_diagnostic_span(raw_span, &diag.message, &syms)
        };
        let span_dto = mapper.span_to_dto(remapped_span);
        if raw_span.file_id != FileId(0) {
            previous_import = Some((raw_span, diag.message.as_str(), remapped_span));
        }

        let severity = match diag.severity {
            Severity::Error => DiagnosticSeverityDto::Error,
            Severity::Warning => DiagnosticSeverityDto::Warning,
            Severity::Note => DiagnosticSeverityDto::Info,
        };
        let code_str = diag.code.as_str();
        let id = format!("{code_str}:{}:{}:{idx}", span_dto.line, span_dto.col);

        let mut quick_fixes = Vec::new();
        for rem in &diag.remediations {
            let mut edits = Vec::new();
            for edit in &rem.edits {
                if edit.span.file_id == FileId(0) {
                    edits.push(QuickFixEditDto {
                        span: mapper.span_to_dto(edit.span),
                        replacement: String::from(edit.replacement.as_str()),
                    });
                }
            }
            if !edits.is_empty() {
                quick_fixes.push(QuickFixDto {
                    title: String::from(rem.message.as_str()),
                    applicability: match rem.applicability {
                        FixApplicability::MachineApplicable => {
                            QuickFixApplicability::MachineApplicable
                        }
                        FixApplicability::MaybeIncorrect => QuickFixApplicability::MaybeIncorrect,
                    },
                    edits,
                });
            }
        }

        if quick_fixes.is_empty() && remapped_span.file_id == FileId(0) {
            append_smart_quick_fixes(
                source,
                mapper,
                arena,
                || &syms,
                &mut cache,
                diag,
                remapped_span,
                catalog,
                registry,
                &mut quick_fixes,
            );
        }

        out.push(IntelDiagnosticDto {
            id,
            code: String::from(code_str),
            hpm_code: format!("HPM-{code_str}"),
            severity,
            span: span_dto,
            message: String::from(diag.message.as_str()),
            help: diag.help.as_deref().map(String::from),
            quick_fixes,
        });
    }

    if out.len() > 1 && !out.is_sorted_by_key(|d| d.span.start_byte) {
        out.sort_by_key(|d| d.span.start_byte);
    }

    out
}

fn remap_diagnostic_span(span: SourceSpan, message: &str, syms: &DocumentSymbols) -> SourceSpan {
    if span.file_id == FileId(0) {
        return span;
    }
    // Remap module/template-expanded diagnostics back to the matching root `use` or `module` block.
    for (name, u) in &syms.uses {
        if message.contains(name.as_str()) {
            return u.span;
        }
    }
    for (alias, m) in &syms.modules {
        if message.contains(alias.as_str())
            || m.source.as_deref().is_some_and(|src| message.contains(src))
        {
            return m.span;
        }
    }
    syms.uses
        .values()
        .next()
        .map(|u| u.span)
        .or_else(|| syms.modules.values().next().map(|m| m.span))
        .unwrap_or(SourceSpan::new(FileId(0), 0, 0))
}

#[derive(Default)]
struct QuickFixCache<'a> {
    top_blocks_order: Option<TopBlocksOrder>,
    assets: RecentMatches<'a>,
    positions: RecentMatches<'a>,
}

/// Borrow only the leaf and its best match (including misses) for this analysis.
/// The prefix and edit span belong to the individual diagnostic.
#[derive(Default)]
struct RecentMatches<'a>(VecDeque<(&'a str, Option<&'a str>)>);

impl<'a> RecentMatches<'a> {
    const CAPACITY: usize = 16;

    fn closest(
        &mut self,
        leaf: &'a str,
        candidates: impl Iterator<Item = &'a str>,
    ) -> Option<&'a str> {
        if !matchable_needle(leaf) {
            return None;
        }
        if let Some((_, best)) = self.0.iter().find(|(key, _)| *key == leaf) {
            return *best;
        }
        let best = closest_match_iter(leaf, candidates, 3).map(|(name, _)| name);
        if self.0.len() == Self::CAPACITY {
            self.0.pop_front();
        }
        self.0.push_back((leaf, best));
        best
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "quick-fix synthesis inspects source, AST, symbols, catalog, and registry without cloning"
)]
#[expect(
    clippy::too_many_lines,
    reason = "single dispatch across diagnostic codes E1001/E1002/E1003/E2002/E2011/E3004"
)]
fn append_smart_quick_fixes<'a>(
    source: &'a str,
    mapper: &Utf16Mapper<'_>,
    arena: &AstArena,
    symbols: impl Fn() -> &'a DocumentSymbols,
    cache: &mut QuickFixCache<'a>,
    diag: &Diagnostic,
    span: SourceSpan,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
    out: &mut Vec<QuickFixDto>,
) {
    let start = usize::try_from(span.start).unwrap_or(0);
    let end = usize::try_from(span.end).unwrap_or(start);
    let bad_token = source.get(start..end).unwrap_or("").trim();
    let bad_unquoted = bad_token.trim_matches('"');

    match diag.code {
        DiagCode::E1001 => {
            // Unknown block keyword -> Levenshtein match against valid top-level/nested block names.
            let candidates: Vec<&str> = BLOCK_SCHEMAS
                .iter()
                .filter(|s| matches!(s.category, "top_level" | "action" | "nested"))
                .map(|s| s.kind)
                .collect();
            if let Some((best, dist)) = closest_match(bad_unquoted, &candidates, 2) {
                out.push(QuickFixDto {
                    title: format!("Replace with `{best}`"),
                    applicability: if dist <= 1 {
                        QuickFixApplicability::MachineApplicable
                    } else {
                        QuickFixApplicability::MaybeIncorrect
                    },
                    edits: vec![QuickFixEditDto {
                        span: mapper.span_to_dto(span),
                        replacement: String::from(best),
                    }],
                });
            }
        }
        DiagCode::E1002 => {
            // Unknown attribute key inside a block -> match against enclosing block's allowed attrs.
            let order = *cache
                .top_blocks_order
                .get_or_insert_with(|| TopBlocksOrder::classify(arena));
            if let Some(enclosing) = find_enclosing_block_with_order(arena, start, order) {
                let allowed = allowed_attrs_for_block(enclosing.kind);
                if let Some((best, dist)) = closest_match(bad_unquoted, allowed, 2) {
                    out.push(QuickFixDto {
                        title: format!("Replace with `{best}`"),
                        applicability: if dist <= 1 {
                            QuickFixApplicability::MachineApplicable
                        } else {
                            QuickFixApplicability::MaybeIncorrect
                        },
                        edits: vec![QuickFixEditDto {
                            span: mapper.span_to_dto(span),
                            replacement: String::from(best),
                        }],
                    });
                }
            }
        }
        DiagCode::E1003 => {
            // Missing required attribute -> insert scaffold inside enclosing block before `}`.
            let order = *cache
                .top_blocks_order
                .get_or_insert_with(|| TopBlocksOrder::classify(arena));
            if let Some(enclosing) = find_enclosing_block_with_order(arena, start, order)
                && let Some(missing_attr) = extract_backticked_after(&diag.message, "requires")
                    .or_else(|| extract_backticked_after(&diag.message, "missing"))
            {
                let insert_pos = usize::try_from(enclosing.span.end)
                    .unwrap_or(source.len())
                    .saturating_sub(1);
                let scaffold = default_attr_scaffold(missing_attr, enclosing, arena, catalog);
                let insert_span = mapper.byte_range_to_dto(insert_pos, insert_pos);
                out.push(QuickFixDto {
                    title: format!("Add `{missing_attr}` attribute"),
                    applicability: QuickFixApplicability::MaybeIncorrect,
                    edits: vec![QuickFixEditDto {
                        span: insert_span,
                        replacement: format!("  {scaffold}\n"),
                    }],
                });
            }
        }
        DiagCode::E2011 => {
            // Module SHA-256 mismatch -> exact catalog SHA-256 pin replacement!
            if let Some(cat) = catalog {
                let syms = symbols();
                for m in syms.modules.values() {
                    let Some(src_path) = m.source.as_deref() else {
                        continue;
                    };
                    let Some(mod_info) = cat.get_module(src_path) else {
                        continue;
                    };
                    let matches_module = diag.message.contains(src_path)
                        || diag.message.contains(m.alias.as_str())
                        || (span.start >= m.span.start && span.end <= m.span.end);
                    if matches_module {
                        let edit_span = m.sha256_span.unwrap_or(span);
                        out.push(QuickFixDto {
                            title: format!(
                                "Update sha256 pin for `{}` to verified catalog digest",
                                m.alias
                            ),
                            applicability: QuickFixApplicability::MachineApplicable,
                            edits: vec![QuickFixEditDto {
                                span: mapper.span_to_dto(edit_span),
                                replacement: format!("\"sha256:{}\"", mod_info.sha256_hex),
                            }],
                        });
                        break;
                    }
                }
            }
        }
        DiagCode::E3004 => {
            // Enum literal typos: chain, backend, receipt_standard, async_strategy.
            let candidates: &[&str] = if diag.message.contains("chain") {
                &["mainnet", "base", "optimism", "arbitrum"]
            } else if diag.message.contains("backend") {
                &["weiroll", "multicall3", "makina", "raw_calldata"]
            } else if diag.message.contains("receipt_standard") {
                &[
                    "native",
                    "erc20",
                    "erc4626",
                    "erc721",
                    "erc6909",
                    "rebasing",
                    "debt",
                    "bridge_intent",
                ]
            } else if diag.message.contains("async_strategy") {
                &["parallel_pre_async", "sequential_source_first"]
            } else {
                &[]
            };
            if !candidates.is_empty()
                && let Some((best, _)) = closest_match(bad_unquoted, candidates, 3)
            {
                let replacement = if bad_token.starts_with('"') {
                    format!("\"{best}\"")
                } else {
                    String::from(best)
                };
                out.push(QuickFixDto {
                    title: format!("Replace with `{best}`"),
                    applicability: QuickFixApplicability::MachineApplicable,
                    edits: vec![QuickFixEditDto {
                        span: mapper.span_to_dto(span),
                        replacement,
                    }],
                });
            }
        }
        DiagCode::E2002 => {
            // Unresolved template, asset, position, or registry_ref -> closest match.
            if diag.message.contains("template")
                && let Some(cat) = catalog
            {
                let syms = symbols();
                let mut candidates: Vec<String> = syms
                    .templates
                    .keys()
                    .map(|k| String::from(k.as_str()))
                    .collect();
                for m in syms.modules.values() {
                    if let Some(src) = m.source.as_deref() {
                        for (full_name, _) in cat.exported_templates_for_alias(&m.alias, src) {
                            candidates.push(full_name);
                        }
                    }
                }
                let refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
                if let Some((best, _)) = closest_match(bad_unquoted, &refs, 4) {
                    let replacement = if bad_token.starts_with('"') {
                        format!("\"{best}\"")
                    } else {
                        String::from(best)
                    };
                    out.push(QuickFixDto {
                        title: format!("Use template `{best}`"),
                        applicability: QuickFixApplicability::MaybeIncorrect,
                        edits: vec![QuickFixEditDto {
                            span: mapper.span_to_dto(span),
                            replacement,
                        }],
                    });
                }
            } else if diag.message.contains("asset") {
                let leaf = bad_unquoted.strip_prefix("asset.").unwrap_or(bad_unquoted);
                if let Some(best) = cache
                    .assets
                    .closest(leaf, symbols().assets.keys().map(String::as_str))
                {
                    let replacement = if bad_unquoted.starts_with("asset.") {
                        format!("asset.{best}")
                    } else {
                        String::from(best)
                    };
                    out.push(QuickFixDto {
                        title: format!("Replace with `asset.{best}`"),
                        applicability: QuickFixApplicability::MaybeIncorrect,
                        edits: vec![QuickFixEditDto {
                            span: mapper.span_to_dto(span),
                            replacement,
                        }],
                    });
                }
            } else if diag.message.contains("position") {
                let leaf = bad_unquoted
                    .strip_prefix("position.")
                    .unwrap_or(bad_unquoted);
                if let Some(best) = cache
                    .positions
                    .closest(leaf, symbols().positions.keys().map(String::as_str))
                {
                    let replacement = if bad_unquoted.starts_with("position.") {
                        format!("position.{best}")
                    } else {
                        String::from(best)
                    };
                    out.push(QuickFixDto {
                        title: format!("Replace with `position.{best}`"),
                        applicability: QuickFixApplicability::MaybeIncorrect,
                        edits: vec![QuickFixEditDto {
                            span: mapper.span_to_dto(span),
                            replacement,
                        }],
                    });
                }
            } else if diag.message.contains("registry")
                && let Some(reg) = registry
                && let Some((best, _)) =
                    closest_match_iter(bad_unquoted, reg.iter_contracts().map(|c| c.id.as_str()), 3)
            {
                out.push(QuickFixDto {
                    title: format!("Replace with `{best}`"),
                    applicability: QuickFixApplicability::MaybeIncorrect,
                    edits: vec![QuickFixEditDto {
                        span: mapper.span_to_dto(span),
                        replacement: format!("\"{best}\""),
                    }],
                });
            }
        }
        _ => {}
    }
}

fn default_attr_scaffold(
    attr_name: &str,
    enclosing: &BlockNode,
    arena: &AstArena,
    catalog: Option<&ProtocolCatalogIndex>,
) -> String {
    match attr_name {
        "chain" | "source_chain" => String::from("chain = \"base\""),
        "dest_chain" => String::from("dest_chain = \"mainnet\""),
        "decimals" => String::from("decimals = 18"),
        "sha256" => {
            if enclosing.kind == BlockKind::Module
                && let Some(src) = find_string_attr(arena, enclosing, "source")
                && let Some(info) = catalog.and_then(|c| c.get_module(src))
            {
                return format!("sha256 = \"sha256:{}\"", info.sha256_hex);
            }
            String::from("sha256 = \"sha256:\"")
        }
        "source" => String::from("source = \"protocols/weth/protocol.hcl\""),
        "template" => String::from("template = \"\""),
        "receipt_standard" => String::from("receipt_standard = \"erc20\""),
        "layer_kind" => String::from("layer_kind = \"base_asset\""),
        _ => format!("{attr_name} = \"\""),
    }
}

fn extract_backticked_after<'a>(msg: &'a str, marker: &str) -> Option<&'a str> {
    let idx = msg.find(marker)?;
    let rest = msg.get(idx.saturating_add(marker.len())..)?;
    let open = rest.find('`')?;
    let after_open = rest.get(open.saturating_add(1)..)?;
    let close = after_open.find('`')?;
    after_open.get(..close)
}

// ============================================================================
// Context-Aware Cursor Completions
// ============================================================================

/// Computes context-aware HCL completions at `cursor_utf16` with sub-millisecond latency.
#[must_use]
pub fn complete_at_cursor(
    source: &str,
    cursor_utf16: usize,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
) -> HclCompletionsResponse {
    let mapper = Utf16Mapper::new(source);
    complete_at_cursor_with_mapper(source, cursor_utf16, &mapper, catalog, registry)
}

/// Computes context-aware HCL completions reusing a precomputed [`Utf16Mapper`] and running
/// `O(1)` comment and top-level fast paths before parsing.
#[must_use]
pub fn complete_at_cursor_with_mapper(
    source: &str,
    cursor_utf16: usize,
    mapper: &Utf16Mapper<'_>,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
) -> HclCompletionsResponse {
    let cursor_byte = mapper.utf16_to_byte(cursor_utf16);
    let prefix_text = source.get(..cursor_byte).unwrap_or("");
    let line_start = prefix_text.rfind('\n').map_or(0, |i| i.saturating_add(1));
    let line_before = source.get(line_start..cursor_byte).unwrap_or("");

    // O(1) fast path: skip parsing & symbol indexing inside `#` comments.
    if is_inside_comment(line_before) {
        return HclCompletionsResponse {
            items: Vec::new(),
            replace_from_utf16: cursor_utf16,
        };
    }

    // O(1) fast path: top-level HCL block keywords require no AST or symbol table.
    if detect_namespace_call_prefix(line_start, line_before).is_none()
        && detect_string_attr_context(line_start, line_before).is_none()
        && detect_member_access_prefix(line_start, line_before).is_none()
        && line_before.rfind('=').is_none()
        && compute_brace_depth(prefix_text) == 0
    {
        let (word_prefix, word_start_byte) = trailing_ident_prefix(line_start, line_before);
        return HclCompletionsResponse {
            items: complete_top_level_blocks(word_prefix),
            replace_from_utf16: mapper.byte_to_utf16(word_start_byte),
        };
    }

    let arena = parse_best_effort(source, Some(cursor_byte));
    let syms = DocumentSymbols::from_arena(&arena);
    complete_at_cursor_with_arena(
        source,
        cursor_utf16,
        mapper,
        &arena,
        &syms,
        catalog,
        registry,
    )
}

/// Computes context-aware HCL completions reusing a cached [`Utf16Mapper`], [`AstArena`], and
/// [`DocumentSymbols`] with zero re-parsing.
#[must_use]
pub fn complete_at_cursor_with_arena(
    source: &str,
    cursor_utf16: usize,
    mapper: &Utf16Mapper<'_>,
    arena: &AstArena,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
) -> HclCompletionsResponse {
    complete_with_arena(
        source,
        cursor_utf16,
        mapper,
        arena,
        syms,
        CompletionOptions {
            catalog,
            registry,
            limit: usize::MAX,
        },
    )
}

/// Native editor bridge for the first `limit` local completions, in the same order as
/// [`complete_at_cursor_with_arena`] with no catalog or registry.
#[doc(hidden)]
#[must_use]
pub fn complete_local_at_cursor_with_limit(
    cursor_utf16: usize,
    mapper: &Utf16Mapper<'_>,
    arena: &AstArena,
    syms: &DocumentSymbols,
    limit: usize,
) -> HclCompletionsResponse {
    let mut response = complete_with_arena(
        mapper.text(),
        cursor_utf16,
        mapper,
        arena,
        syms,
        CompletionOptions {
            catalog: None,
            registry: None,
            limit,
        },
    );
    // Also bound fixed lists and any context that must finish ranking before truncation.
    response.items.truncate(limit);
    response
}

#[derive(Clone, Copy)]
struct CompletionOptions<'a> {
    catalog: Option<&'a ProtocolCatalogIndex>,
    registry: Option<&'a ContractRegistry>,
    limit: usize,
}

fn complete_with_arena(
    source: &str,
    cursor_utf16: usize,
    mapper: &Utf16Mapper<'_>,
    arena: &AstArena,
    syms: &DocumentSymbols,
    options: CompletionOptions<'_>,
) -> HclCompletionsResponse {
    let CompletionOptions {
        catalog,
        registry,
        limit,
    } = options;
    let cursor_byte = mapper.utf16_to_byte(cursor_utf16);
    let prefix_text = source.get(..cursor_byte).unwrap_or("");
    let line_start = prefix_text.rfind('\n').map_or(0, |i| i.saturating_add(1));
    let line_before = source.get(line_start..cursor_byte).unwrap_or("");

    // Skip completions inside `#` comments.
    if is_inside_comment(line_before) {
        return HclCompletionsResponse {
            items: Vec::new(),
            replace_from_utf16: cursor_utf16,
        };
    }

    // 1. Contract method completion after `alias::prefix`
    if let Some((contract_alias, method_prefix, replace_from_byte)) =
        detect_namespace_call_prefix(line_start, line_before)
    {
        let items =
            complete_contract_methods(contract_alias, method_prefix, syms, catalog, registry);
        return HclCompletionsResponse {
            items,
            replace_from_utf16: mapper.byte_to_utf16(replace_from_byte),
        };
    }

    // 2. Inside a quoted string literal (e.g. `template = "weth.`, `chain = "`, `source = "`)
    if let Some((quote_content, content_start_byte, attr_name)) =
        detect_string_attr_context(line_start, line_before)
    {
        let enclosing_block = find_enclosing_block(arena, cursor_byte)
            .or_else(|| find_enclosing_block_lexical(prefix_text));
        let items = complete_string_attr_value(
            attr_name,
            quote_content,
            enclosing_block,
            arena,
            syms,
            options,
        );
        return HclCompletionsResponse {
            items,
            replace_from_utf16: mapper.byte_to_utf16(content_start_byte),
        };
    }

    // 3. Member access after `root.prefix` (e.g. `asset.`, `position.`, `module.`, `var.`, `locals.`, `read.`, `action.`, `use.`)
    if let Some((root_ident, member_prefix, replace_from_byte)) =
        detect_member_access_prefix(line_start, line_before)
    {
        let items = complete_member_access(root_ident, member_prefix, syms, catalog, limit);
        return HclCompletionsResponse {
            items,
            replace_from_utf16: mapper.byte_to_utf16(replace_from_byte),
        };
    }

    // Current word prefix being typed.
    let (word_prefix, word_start_byte) = trailing_ident_prefix(line_start, line_before);
    let replace_from_utf16 = mapper.byte_to_utf16(word_start_byte);

    // 4. Inside `params = { ... }` or `params { ... }` of a `use` block!
    if let Some(use_block) = find_enclosing_use_params(source, cursor_byte, arena) {
        let items =
            complete_use_param_keys(use_block, word_prefix, line_before, arena, syms, options);
        if !items.is_empty() {
            return HclCompletionsResponse {
                items,
                replace_from_utf16,
            };
        }
    }

    // 5. Expression value position after `key = ...`
    if let Some(eq_idx) = line_before.rfind('=') {
        if !rhs_expects_expr_completion(line_before, eq_idx, word_prefix) {
            return HclCompletionsResponse {
                items: Vec::new(),
                replace_from_utf16,
            };
        }
        let attr_key = extract_lhs_attr_key(line_before);
        let items = complete_expr_values(attr_key, word_prefix, syms, catalog, limit);
        return HclCompletionsResponse {
            items,
            replace_from_utf16,
        };
    }

    // 6. Inside a block body -> remaining allowed attributes + nested block keywords.
    let brace_depth = compute_brace_depth(prefix_text);
    if brace_depth > 0
        && let Some(enclosing_kind) = find_enclosing_block_kind(arena, prefix_text, cursor_byte)
    {
        let existing_attrs = find_enclosing_block(arena, cursor_byte)
            .map_or_default(|b| existing_attr_keys(arena, b));
        let items = complete_block_body(enclosing_kind, word_prefix, &existing_attrs);
        return HclCompletionsResponse {
            items,
            replace_from_utf16,
        };
    }

    // 7. Top-level HCL block keywords.
    let items = complete_top_level_blocks(word_prefix);
    HclCompletionsResponse {
        items,
        replace_from_utf16,
    }
}

const INTEL_EIP55_CACHE_SLOTS: usize = 512;

type IntelEip55Slot = Option<(alloy_primitives::Address, [u8; 42])>;

std::thread_local! {
    static INTEL_EIP55_CACHE: std::cell::RefCell<Box<[IntelEip55Slot]>> =
        std::cell::RefCell::new(vec![None; INTEL_EIP55_CACHE_SLOTS].into_boxed_slice());
}

#[inline]
fn starts_with_ascii_ci(candidate: &str, prefix: &str) -> bool {
    candidate
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[inline]
fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let n = needle.as_bytes();
    let Some((&first, rest)) = n.split_first() else {
        return true;
    };
    let h = haystack.as_bytes();
    let Some(max_start) = h.len().checked_sub(n.len()) else {
        return false;
    };
    let first_lo = first.to_ascii_lowercase();
    let first_hi = first.to_ascii_uppercase();
    for (idx, &b) in h.iter().enumerate() {
        if idx > max_start {
            break;
        }
        if (b == first_lo || b == first_hi)
            && h.get(idx.saturating_add(1)..idx.saturating_add(n.len()))
                .is_some_and(|tail| tail.eq_ignore_ascii_case(rest))
        {
            return true;
        }
    }
    false
}

#[inline]
fn starts_with_dotted_ascii_ci(ns: &str, name: &str, prefix: &str) -> bool {
    let p = prefix.as_bytes();
    let ns_b = ns.as_bytes();
    if let Some(head) = ns_b.get(..p.len()) {
        return head.eq_ignore_ascii_case(p);
    }
    let Some((p_ns, p_rest)) = p.split_at_checked(ns_b.len()) else {
        return false;
    };
    if !ns_b.eq_ignore_ascii_case(p_ns) {
        return false;
    }
    let Some((&dot, p_name)) = p_rest.split_first() else {
        return false;
    };
    dot == b'.'
        && name
            .as_bytes()
            .get(..p_name.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p_name))
}

#[inline]
fn intel_eip55_slot(addr: alloy_primitives::Address) -> usize {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
    ] = addr.0.0;
    let w0 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let w1 = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let w2 = u64::from(u32::from_le_bytes([b16, b17, b18, b19]));
    let mixed = (w0 ^ w1.rotate_left(17) ^ w2.rotate_left(35)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    usize::try_from(mixed >> 55).unwrap_or(0)
}

#[inline]
fn format_intel_eip55_cached(addr: alloy_primitives::Address) -> [u8; 42] {
    let slot = intel_eip55_slot(addr);
    INTEL_EIP55_CACHE.with(|cell| {
        if let Ok(mut table) = cell.try_borrow_mut()
            && let Some(entry) = table.get_mut(slot)
        {
            if let Some((cached_addr, cached_buf)) = *entry
                && cached_addr == addr
            {
                return cached_buf;
            }
            let checksum = addr.to_checksum(None);
            let buf = <[u8; 42]>::try_from(checksum.as_bytes()).unwrap_or([b'0'; 42]);
            *entry = Some((addr, buf));
            return buf;
        }
        let checksum = addr.to_checksum(None);
        <[u8; 42]>::try_from(checksum.as_bytes()).unwrap_or([b'0'; 42])
    })
}

fn complete_contract_methods(
    contract_alias: &str,
    prefix: &str,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
) -> Vec<CompletionItemDto> {
    let Some(reg) = registry else {
        return Vec::new();
    };
    let Some(abi) = resolve_contract_abi(contract_alias, syms, catalog, reg) else {
        return Vec::new();
    };

    let mut items = Vec::new();
    for funcs in abi.functions.values() {
        for func in funcs {
            if !prefix.is_empty() && !starts_with_ascii_ci(func.name.as_str(), prefix) {
                continue;
            }
            let sig = format_abi_signature(func);
            let mutability = format_state_mutability(func.state_mutability);
            let insert_text = if func.inputs.is_empty() {
                format!("{}()", func.name)
            } else {
                let args: Vec<&str> = func
                    .inputs
                    .iter()
                    .map(|p| {
                        if p.name.is_empty() {
                            p.ty.as_str()
                        } else {
                            p.name.as_str()
                        }
                    })
                    .collect();
                format!("{}({})", func.name, args.join(", "))
            };
            items.push(CompletionItemDto {
                label: String::from(func.name.as_str()),
                insert_text,
                kind: CompletionKindDto::Method,
                detail: format!("{mutability} · {sig}"),
                documentation: Some(format!("Verified ABI method `{contract_alias}::{sig}`")),
                replace_span: None,
                boost: 40,
            });
        }
    }
    items.sort_by(|a, b| a.label.cmp(&b.label));
    items
}

#[expect(
    clippy::too_many_lines,
    reason = "single dispatch across all HCL string-valued attributes"
)]
fn complete_string_attr_value(
    attr_name: &str,
    prefix: &str,
    enclosing: Option<&BlockNode>,
    arena: &AstArena,
    syms: &DocumentSymbols,
    options: CompletionOptions<'_>,
) -> Vec<CompletionItemDto> {
    let CompletionOptions {
        catalog,
        registry,
        limit,
    } = options;
    let mut items = Vec::new();

    match attr_name {
        "chain" | "source_chain" | "dest_chain" => {
            for (slug, desc) in [
                ("base", "Base Mainnet (chain_id 8453)"),
                ("mainnet", "Ethereum Mainnet (chain_id 1)"),
                ("arbitrum", "Arbitrum One (chain_id 42161)"),
                ("optimism", "OP Mainnet (chain_id 10)"),
            ] {
                if starts_with_ascii_ci(slug, prefix) {
                    items.push(value_item(slug, desc, 50));
                }
            }
        }
        "default_backend" | "backend" => {
            for (slug, desc) in [
                ("multicall3", "Canonical Multicall3 atomic batcher"),
                ("weiroll", "Stateful Weiroll command-chaining VM"),
                ("makina", "Merkle-guarded MakinaCore v2 execution"),
                (
                    "raw_calldata",
                    "Sequential EIP-1559 EOA calldata transactions",
                ),
            ] {
                if starts_with_ascii_ci(slug, prefix) {
                    items.push(value_item(slug, desc, 50));
                }
            }
        }
        "async_strategy" => {
            for (slug, desc) in [
                (
                    "parallel_pre_async",
                    "Run independent source & destination bundles in Wave 0",
                ),
                (
                    "sequential_source_first",
                    "Run source chain first; defer all destination waves",
                ),
            ] {
                if starts_with_ascii_ci(slug, prefix) {
                    items.push(value_item(slug, desc, 50));
                }
            }
        }
        "receipt_standard" => {
            for (slug, desc) in [
                ("native", "Native gas currency (ETH)"),
                ("erc20", "Fungible ERC-20 token or LP share"),
                ("erc4626", "ERC-4626 tokenized vault share"),
                ("erc721", "Non-fungible ERC-721 position NFT"),
                (
                    "erc6909",
                    "ERC-6909 singleton multi-token claim (Uniswap v4)",
                ),
                ("rebasing", "Rebasing balance token (aToken / stETH)"),
                ("debt", "Protocol debt liability token"),
                ("bridge_intent", "Cross-chain bridge settlement receipt"),
            ] {
                if starts_with_ascii_ci(slug, prefix) {
                    items.push(value_item(slug, desc, 45));
                }
            }
        }
        "layer_kind" => {
            for (slug, desc) in [
                ("funding_root", "Root wallet capital funding layer"),
                ("base_asset", "Base portfolio denominator asset"),
                ("wrapped_native", "Wrapped native ETH (WETH9)"),
                ("lst_lrt", "Liquid staking / restaking receipt"),
                ("clmm_vault_wrapper", "Automated CLMM vault wrapper"),
                ("lending_supply", "Lending market collateral supply"),
                ("yield_tokenization", "Principal/yield token split layer"),
            ] {
                if starts_with_ascii_ci(slug, prefix) {
                    items.push(value_item(slug, desc, 40));
                }
            }
        }
        "schema_version" => {
            for (slug, desc) in [
                ("1.0.0", "Imperative Stage-1 HCL strategy schema"),
                ("2.0.0", "Declarative desired-state strategy schema"),
            ] {
                if starts_with_ascii_ci(slug, prefix) {
                    items.push(value_item(slug, desc, 50));
                }
            }
        }
        "mode" => {
            for (slug, desc) in [
                (
                    "allowlist_only",
                    "Fail-closed: only allowlisted chains & protocols",
                ),
                (
                    "permissive",
                    "Allow all supported chains & verified protocols",
                ),
            ] {
                if starts_with_ascii_ci(slug, prefix) {
                    items.push(value_item(slug, desc, 40));
                }
            }
        }
        "source" => {
            if let Some(cat) = catalog {
                for info in cat.iter_modules() {
                    if !prefix.is_empty() && !contains_ascii_ci(info.path.as_str(), prefix) {
                        continue;
                    }
                    let protos = if info.protocols.is_empty() {
                        String::from("archetype")
                    } else {
                        info.protocols.join(", ")
                    };
                    items.push(CompletionItemDto {
                        label: String::from(info.path.as_str()),
                        insert_text: String::from(info.path.as_str()),
                        kind: CompletionKindDto::Module,
                        detail: format!("v{} · {protos}", info.version),
                        documentation: Some(format!(
                            "SHA-256: `sha256:{}` ({} templates)",
                            info.sha256_hex,
                            info.templates.len()
                        )),
                        replace_span: None,
                        boost: 45,
                    });
                }
            }
        }
        "template" => {
            // Local templates + imported module templates
            for (name, tpl) in &syms.templates {
                if items.len() == limit {
                    return items;
                }
                if contains_ascii_ci(name.as_str(), prefix) {
                    let params_doc = format_param_list(&tpl.params);
                    items.push(CompletionItemDto {
                        label: String::from(name.as_str()),
                        insert_text: String::from(name.as_str()),
                        kind: CompletionKindDto::Template,
                        detail: format!("local template ({params_doc})"),
                        documentation: Some(format!("Local template `{name}`")),
                        replace_span: None,
                        boost: 60,
                    });
                }
            }
            if let Some(cat) = catalog {
                for m in syms.modules.values() {
                    let Some(src) = m.source.as_deref() else {
                        continue;
                    };
                    for (full_name, tpl) in cat.exported_templates_for_alias(&m.alias, src) {
                        if !prefix.is_empty() && !contains_ascii_ci(full_name.as_str(), prefix) {
                            continue;
                        }
                        let params_doc = format_param_list(&tpl.params);
                        let blocks_doc = if tpl.emitted_blocks.is_empty() {
                            String::from("template")
                        } else {
                            tpl.emitted_blocks.join(", ")
                        };
                        items.push(CompletionItemDto {
                            label: String::from(full_name.as_str()),
                            insert_text: full_name,
                            kind: CompletionKindDto::Template,
                            detail: format!("{blocks_doc} ({params_doc})"),
                            documentation: Some(format!(
                                "Exported from `{}` (line {}). Parameters: {params_doc}.",
                                tpl.module_path, tpl.line
                            )),
                            replace_span: None,
                            boost: 55,
                        });
                    }
                }
            }
        }
        "registry_ref" | "registry_id" => {
            if let Some(reg) = registry {
                let block_chain = enclosing.and_then(|b| find_string_attr(arena, b, "chain"));
                for contract in reg.iter_contracts() {
                    let chain_slug = hpm_domain::Chain::from_chain_id(contract.chain_id.0)
                        .map_or("unknown", hpm_domain::Chain::slug);
                    if let Some(wanted) = block_chain
                        && chain_slug != wanted
                    {
                        continue;
                    }
                    if !prefix.is_empty() && !contains_ascii_ci(contract.id.as_str(), prefix) {
                        continue;
                    }
                    let checksum_buf = format_intel_eip55_cached(contract.address);
                    let checksum = std::str::from_utf8(&checksum_buf).unwrap_or("");
                    let proto = contract.protocol.as_str();
                    let mut detail = String::with_capacity(
                        proto
                            .len()
                            .saturating_add(chain_slug.len())
                            .saturating_add(4),
                    );
                    detail.push_str(proto);
                    detail.push_str(" · ");
                    detail.push_str(chain_slug);
                    let mut doc = String::with_capacity(
                        proto
                            .len()
                            .saturating_add(chain_slug.len())
                            .saturating_add(checksum.len())
                            .saturating_add(9),
                    );
                    doc.push_str(proto);
                    doc.push_str(" on ");
                    doc.push_str(chain_slug);
                    doc.push_str(" (`");
                    doc.push_str(checksum);
                    doc.push_str("`)");
                    items.push(CompletionItemDto {
                        label: String::from(contract.id.as_str()),
                        insert_text: String::from(contract.id.as_str()),
                        kind: CompletionKindDto::Contract,
                        detail,
                        documentation: Some(doc),
                        replace_span: None,
                        boost: 45,
                    });
                }
            }
        }
        "protocol" => {
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            if let Some(cat) = catalog {
                for info in cat.iter_modules() {
                    for proto in &info.protocols {
                        if contains_ascii_ci(proto.as_str(), prefix) && seen.insert(proto.as_str())
                        {
                            items.push(value_item(proto.as_str(), info.path.as_str(), 40));
                        }
                    }
                }
            }
            for fallback_proto in [
                "weth",
                "aave_v3",
                "aerodrome_slipstream",
                "beefy_clm",
                "pendle_v4",
                "morpho_blue",
                "uniswap_v3",
                "across_v3",
            ] {
                if starts_with_ascii_ci(fallback_proto, prefix) && seen.insert(fallback_proto) {
                    items.push(value_item(fallback_proto, "Built-in protocol", 35));
                }
            }
        }
        _ => {}
    }

    items
}

// Each document symbol is keyed by its declared name (or module alias). Count
// matches, not declarations, so even a narrow prefix can reach the last symbol.
fn matching_members<'a, T>(
    symbols: &'a BTreeMap<String, T>,
    prefix: &'a str,
    limit: usize,
) -> impl Iterator<Item = &'a T> {
    symbols
        .iter()
        .filter(move |(name, _)| starts_with_ascii_ci(name, prefix))
        .take(limit)
        .map(|(_, symbol)| symbol)
}

#[expect(
    clippy::too_many_lines,
    reason = "single dispatch across all HCL member namespaces (asset, position, module, var, locals, read, action, use)"
)]
fn complete_member_access(
    root: &str,
    prefix: &str,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
    limit: usize,
) -> Vec<CompletionItemDto> {
    let mut items = Vec::new();

    match root {
        "asset" => {
            for asset in matching_members(&syms.assets, prefix, limit) {
                let chain = asset.chain.as_deref().unwrap_or("unknown");
                let dec = asset
                    .decimals
                    .map_or_else(|| String::from("?"), |d| format!("{d} dec"));
                let addr_desc = if asset.native {
                    String::from("native")
                } else {
                    asset
                        .address
                        .as_deref()
                        .map_or_else(|| String::from("ERC-20"), String::from)
                };
                items.push(CompletionItemDto {
                    label: String::from(asset.name.as_str()),
                    insert_text: String::from(asset.name.as_str()),
                    kind: CompletionKindDto::Asset,
                    detail: format!("{chain} · {dec}"),
                    documentation: Some(format!("Asset `{}` ({addr_desc})", asset.name)),
                    replace_span: None,
                    boost: 70,
                });
            }
        }
        "position" => {
            for pos in matching_members(&syms.positions, prefix, limit) {
                let chain = pos.chain.as_deref().unwrap_or("unknown");
                let layer = pos.layer_kind.as_deref().unwrap_or("position");
                items.push(CompletionItemDto {
                    label: String::from(pos.name.as_str()),
                    insert_text: String::from(pos.name.as_str()),
                    kind: CompletionKindDto::Position,
                    detail: format!("{chain} · {layer}"),
                    documentation: Some(format!(
                        "Position `{}` (receipt: {})",
                        pos.name,
                        pos.receipt_standard.as_deref().unwrap_or("erc20")
                    )),
                    replace_span: None,
                    boost: 70,
                });
            }
        }
        "module" => {
            for m in matching_members(&syms.modules, prefix, limit) {
                let src = m.source.as_deref().unwrap_or("");
                let tpl_count = catalog
                    .and_then(|c| c.get_module(src))
                    .map_or(0, |info| info.templates.len());
                items.push(CompletionItemDto {
                    label: String::from(m.alias.as_str()),
                    insert_text: String::from(m.alias.as_str()),
                    kind: CompletionKindDto::Module,
                    detail: format!("{src} ({tpl_count} templates)"),
                    documentation: Some(format!("Imported module `{}`", m.alias)),
                    replace_span: None,
                    boost: 60,
                });
            }
        }
        "var" | "input" | "variable" => {
            for inp in matching_members(&syms.inputs, prefix, limit) {
                items.push(CompletionItemDto {
                    label: String::from(inp.name.as_str()),
                    insert_text: String::from(inp.name.as_str()),
                    kind: CompletionKindDto::Variable,
                    detail: inp
                        .ty
                        .as_deref()
                        .map_or_else(|| String::from("input"), String::from),
                    documentation: inp.description.as_deref().map(String::from),
                    replace_span: None,
                    boost: 65,
                });
            }
        }
        "locals" | "local" => {
            for loc in matching_members(&syms.locals, prefix, limit) {
                items.push(CompletionItemDto {
                    label: String::from(loc.name.as_str()),
                    insert_text: String::from(loc.name.as_str()),
                    kind: CompletionKindDto::Local,
                    detail: String::from("Stage 0 local"),
                    documentation: Some(format!("Local constant binding `locals.{}`", loc.name)),
                    replace_span: None,
                    boost: 65,
                });
            }
        }
        "read" => {
            for r in matching_members(&syms.reads, prefix, limit) {
                items.push(CompletionItemDto {
                    label: String::from(r.name.as_str()),
                    insert_text: String::from(r.name.as_str()),
                    kind: CompletionKindDto::Action,
                    detail: format!("read · {}", r.chain.as_deref().unwrap_or("unknown")),
                    documentation: Some(format!("Offchain snapshot read `read.{}`", r.name)),
                    replace_span: None,
                    boost: 60,
                });
            }
        }
        "action" => {
            for act in matching_members(&syms.actions, prefix, limit) {
                items.push(CompletionItemDto {
                    label: String::from(act.name.as_str()),
                    insert_text: String::from(act.name.as_str()),
                    kind: CompletionKindDto::Action,
                    detail: format!(
                        "{} · {}",
                        act.kind,
                        act.chain.as_deref().unwrap_or("unknown")
                    ),
                    documentation: Some(format!("Action `{}` ({})", act.name, act.kind)),
                    replace_span: None,
                    boost: 60,
                });
            }
        }
        "use" => {
            for u in matching_members(&syms.uses, prefix, limit) {
                items.push(CompletionItemDto {
                    label: String::from(u.name.as_str()),
                    insert_text: String::from(u.name.as_str()),
                    kind: CompletionKindDto::Action,
                    detail: u
                        .template
                        .as_deref()
                        .map_or_else(|| String::from("use"), String::from),
                    documentation: Some(format!("Template instantiation `use \"{}\"`", u.name)),
                    replace_span: None,
                    boost: 60,
                });
            }
        }
        other => {
            // Check if `other` is an imported module alias (e.g. `weth.` -> templates)
            if let Some(m) = syms.modules.get(other)
                && let Some(src) = m.source.as_deref()
                && let Some(cat) = catalog
            {
                for (full_name, tpl) in cat.exported_templates_for_alias(&m.alias, src) {
                    let suffix = full_name
                        .strip_prefix(other)
                        .and_then(|rest| rest.strip_prefix('.'))
                        .unwrap_or(full_name.as_str());
                    if starts_with_ascii_ci(suffix, prefix) {
                        items.push(CompletionItemDto {
                            label: String::from(suffix),
                            insert_text: String::from(suffix),
                            kind: CompletionKindDto::Template,
                            detail: format_param_list(&tpl.params),
                            documentation: Some(format!(
                                "Template from `{}` (line {})",
                                tpl.module_path, tpl.line
                            )),
                            replace_span: None,
                            boost: 55,
                        });
                    }
                }
            }
        }
    }

    items
}

fn complete_use_param_keys(
    use_block: &BlockNode,
    prefix: &str,
    line_before: &str,
    arena: &AstArena,
    syms: &DocumentSymbols,
    options: CompletionOptions<'_>,
) -> Vec<CompletionItemDto> {
    if line_before.contains('=') {
        return Vec::new();
    }
    let Some(tpl_ref) = find_string_attr(arena, use_block, "template") else {
        return Vec::new();
    };
    let Some(expected) =
        resolve_template_params(tpl_ref, syms, options.catalog).filter(|params| !params.is_empty())
    else {
        return Vec::new();
    };

    // Collect already-specified keys in `params = { ... }` or `params { ... }`.
    let mut existing: BTreeSet<&str> = BTreeSet::new();
    if let Some(params_attr) = arena.find_attr(use_block, "params")
        && let Some(expr) = arena.get_expr(params_attr.value)
        && let ExprKind::Object(entries) = expr.kind
    {
        for entry in arena.object_entries(entries) {
            if let ObjectKeyKind::Ident(sym) = entry.key
                && let Some(k) = arena.resolve(sym)
            {
                existing.insert(k);
            }
        }
    }
    for child in arena.blocks(arena.child_blocks(use_block.blocks)) {
        if child.kind == BlockKind::Params {
            for &aid in arena.child_attrs(child.attrs) {
                if let Some(a) = arena.get_attr(aid)
                    && let Some(k) = arena.resolve(a.key)
                {
                    existing.insert(k);
                }
            }
        }
    }

    let mut items = Vec::new();
    for key in expected {
        if items.len() == options.limit {
            break;
        }
        if existing.contains(key.as_str()) {
            continue;
        }
        if !prefix.is_empty() && !starts_with_ascii_ci(key.as_str(), prefix) {
            continue;
        }
        items.push(CompletionItemDto {
            label: String::from(key.as_str()),
            insert_text: format!("{key} = "),
            kind: CompletionKindDto::Param,
            detail: format!("param of `{tpl_ref}`"),
            documentation: Some(format!(
                "Template parameter `{key}` required by `{tpl_ref}`."
            )),
            replace_span: None,
            boost: 80,
        });
    }
    items
}

#[expect(
    clippy::too_many_lines,
    reason = "ranks local symbols, 19 Stage-0 builtins, and contract namespaces in one pass"
)]
fn complete_expr_values(
    attr_key: Option<&str>,
    prefix: &str,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
    limit: usize,
) -> Vec<CompletionItemDto> {
    let mut items = Vec::new();

    // Prioritize contextually relevant namespaces based on attribute key!
    let wants_asset = matches!(
        attr_key,
        Some(
            "base_currency"
                | "receipt_asset"
                | "asset"
                | "asset_in"
                | "asset_out"
                | "wrapped_asset"
                | "native_asset"
                | "reward_asset"
        )
    );
    let wants_position = matches!(attr_key, Some("parent" | "position"));
    let wants_bool = matches!(
        attr_key,
        Some(
            "native"
                | "gas_aware"
                | "full"
                | "compound"
                | "collect_fees"
                | "unwind_to_base"
                | "claim_rewards"
                | "auto_swap_to_base"
                | "use_collateral"
                | "allow_raw_calldata"
                | "allow_metamorphic"
                | "requires_fungible_input"
        )
    );

    if wants_bool {
        for b in ["true", "false"] {
            if items.len() == limit {
                return items;
            }
            if starts_with_ascii_ci(b, prefix) {
                items.push(value_item(b, "Boolean literal", 75));
            }
        }
    }

    for asset in syms.assets.values() {
        if items.len() == limit {
            return items;
        }
        if starts_with_dotted_ascii_ci("asset", asset.name.as_str(), prefix)
            || starts_with_ascii_ci(asset.name.as_str(), prefix)
        {
            let full = format!("asset.{}", asset.name);
            items.push(CompletionItemDto {
                label: String::from(full.as_str()),
                insert_text: full,
                kind: CompletionKindDto::Asset,
                detail: format!(
                    "{} · {} dec",
                    asset.chain.as_deref().unwrap_or("unknown"),
                    asset.decimals.unwrap_or(18)
                ),
                documentation: None,
                replace_span: None,
                boost: if wants_asset { 85 } else { 40 },
            });
        }
    }

    for pos in syms.positions.values() {
        if items.len() == limit {
            return items;
        }
        if starts_with_dotted_ascii_ci("position", pos.name.as_str(), prefix)
            || starts_with_ascii_ci(pos.name.as_str(), prefix)
        {
            let full = format!("position.{}", pos.name);
            items.push(CompletionItemDto {
                label: String::from(full.as_str()),
                insert_text: full,
                kind: CompletionKindDto::Position,
                detail: String::from(pos.chain.as_deref().unwrap_or("position")),
                documentation: None,
                replace_span: None,
                boost: if wants_position { 85 } else { 35 },
            });
        }
    }

    for inp in syms.inputs.values() {
        if items.len() == limit {
            return items;
        }
        if starts_with_dotted_ascii_ci("var", inp.name.as_str(), prefix) {
            let full = format!("var.{}", inp.name);
            items.push(CompletionItemDto {
                label: String::from(full.as_str()),
                insert_text: full,
                kind: CompletionKindDto::Variable,
                detail: String::from(inp.ty.as_deref().unwrap_or("input")),
                documentation: inp.description.as_deref().map(String::from),
                replace_span: None,
                boost: 35,
            });
        }
    }

    for loc in syms.locals.values() {
        if items.len() == limit {
            return items;
        }
        if starts_with_dotted_ascii_ci("locals", loc.name.as_str(), prefix) {
            let full = format!("locals.{}", loc.name);
            items.push(CompletionItemDto {
                label: String::from(full.as_str()),
                insert_text: full,
                kind: CompletionKindDto::Local,
                detail: String::from("local"),
                documentation: None,
                replace_span: None,
                boost: 35,
            });
        }
    }

    // All 19 Stage-0 pure builtins.
    for spec in BUILTIN_SPECS {
        if items.len() == limit {
            return items;
        }
        if starts_with_ascii_ci(spec.name, prefix) {
            items.push(CompletionItemDto {
                label: String::from(spec.name),
                insert_text: format!("{}()", spec.name),
                kind: CompletionKindDto::Function,
                detail: format!("{} -> {}", spec.signature, spec.return_type),
                documentation: Some(String::from(spec.summary)),
                replace_span: None,
                boost: 25,
            });
        }
    }

    // Contract namespaces for `call = ...`
    if attr_key == Some("call") {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for c in syms.contracts.values() {
            if items.len() == limit {
                return items;
            }
            if starts_with_ascii_ci(c.alias.as_str(), prefix) && seen.insert(c.alias.as_str()) {
                items.push(CompletionItemDto {
                    label: format!("{}::", c.alias),
                    insert_text: format!("{}::", c.alias),
                    kind: CompletionKindDto::Contract,
                    detail: String::from(c.chain.as_deref().unwrap_or("contract")),
                    documentation: None,
                    replace_span: None,
                    boost: 70,
                });
            }
        }
        if let Some(cat) = catalog {
            for m in syms.modules.values() {
                if let Some(src) = m.source.as_deref()
                    && let Some(info) = cat.get_module(src)
                {
                    for c in &info.contracts {
                        if starts_with_ascii_ci(c.alias.as_str(), prefix)
                            && seen.insert(c.alias.as_str())
                        {
                            items.push(CompletionItemDto {
                                label: format!("{}::", c.alias),
                                insert_text: format!("{}::", c.alias),
                                kind: CompletionKindDto::Contract,
                                detail: format!(
                                    "{} (from {})",
                                    c.chain.as_deref().unwrap_or("contract"),
                                    m.alias
                                ),
                                documentation: None,
                                replace_span: None,
                                boost: 65,
                            });
                        }
                    }
                }
            }
        }
    }

    items
}

fn complete_block_body(
    kind: BlockKind,
    prefix: &str,
    existing_attrs: &BTreeSet<String>,
) -> Vec<CompletionItemDto> {
    let mut items = Vec::new();

    let allowed = if kind == BlockKind::Use {
        &["template", "params"][..]
    } else {
        allowed_attrs_for_block(kind)
    };

    for &attr in allowed {
        if existing_attrs.contains(attr) {
            continue;
        }
        if !prefix.is_empty() && !starts_with_ascii_ci(attr, prefix) {
            continue;
        }
        let insert_text = if attr == "params" {
            String::from("params = {\n    \n  }")
        } else {
            format!("{attr} = ")
        };
        items.push(CompletionItemDto {
            label: String::from(attr),
            insert_text,
            kind: CompletionKindDto::Attribute,
            detail: format!("{} attribute", kind.keyword().unwrap_or("block")),
            documentation: None,
            replace_span: None,
            boost: 60,
        });
    }

    for &nested in kind.nested_kinds() {
        let Some(kw) = nested.keyword() else {
            continue;
        };
        if !prefix.is_empty() && !starts_with_ascii_ci(kw, prefix) {
            continue;
        }
        let summary = block_schema_summary(kw);
        items.push(CompletionItemDto {
            label: String::from(kw),
            insert_text: format!("{kw} {{\n    \n  }}"),
            kind: CompletionKindDto::Block,
            detail: String::from("nested block"),
            documentation: summary.map(String::from),
            replace_span: None,
            boost: 45,
        });
    }

    items
}

fn complete_top_level_blocks(prefix: &str) -> Vec<CompletionItemDto> {
    let mut items = Vec::new();
    for spec in BLOCK_SCHEMAS {
        if !matches!(spec.category, "top_level" | "action") {
            continue;
        }
        if !prefix.is_empty() && !starts_with_ascii_ci(spec.kind, prefix) {
            continue;
        }
        let insert_text = if spec.kind == "locals" {
            String::from("locals {\n  \n}")
        } else {
            format!("{} \"\" {{\n  \n}}", spec.kind)
        };
        items.push(CompletionItemDto {
            label: String::from(spec.kind),
            insert_text,
            kind: CompletionKindDto::Block,
            detail: String::from(spec.category),
            documentation: Some(String::from(spec.summary)),
            replace_span: None,
            boost: if spec.category == "top_level" { 50 } else { 40 },
        });
    }
    items
}

fn value_item(val: &str, detail: &str, boost: i32) -> CompletionItemDto {
    CompletionItemDto {
        label: String::from(val),
        insert_text: String::from(val),
        kind: CompletionKindDto::Value,
        detail: String::from(detail),
        documentation: None,
        replace_span: None,
        boost,
    }
}

// ============================================================================
// Hover Documentation, Types, ABI Signatures & Exact U256 Wei Scaling
// ============================================================================

/// Returns structured hover metadata for the symbol or literal under `cursor_utf16`.
#[must_use]
pub fn hover_at_cursor(
    source: &str,
    cursor_utf16: usize,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
) -> HclHoverResponse {
    let mapper = Utf16Mapper::new(source);
    hover_at_cursor_with_mapper(source, cursor_utf16, &mapper, catalog, registry)
}

/// Returns structured hover metadata reusing a precomputed [`Utf16Mapper`] and handling comments,
/// whitespace, static keywords/builtins, and catalog module paths before ever parsing.
#[must_use]
pub fn hover_at_cursor_with_mapper(
    source: &str,
    cursor_utf16: usize,
    mapper: &Utf16Mapper<'_>,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
) -> HclHoverResponse {
    let cursor_byte = mapper.utf16_to_byte(cursor_utf16);
    if is_offset_in_comment(source, cursor_byte) {
        return HclHoverResponse { hover: None };
    }
    let Some((token, start_byte, end_byte)) = token_under_cursor(source, cursor_byte) else {
        return HclHoverResponse { hover: None };
    };
    let quoted = quoted_string_under_cursor(source, cursor_byte);

    // O(1) fast path: quoted catalog module path needs neither AST nor DocumentSymbols.
    if let Some((q, q_start, q_end)) = quoted
        && let Some(info) =
            hover_catalog_module(q, mapper.byte_range_to_dto(q_start, q_end), catalog)
    {
        return HclHoverResponse { hover: Some(info) };
    }

    // O(1) fast path: bare builtin or block keyword outside quotes needs neither AST nor symbols.
    if quoted.is_none()
        && !token.contains('.')
        && !token.contains("::")
        && !is_large_wei_literal(token)
        && let Some(info) =
            hover_static_keyword(token, mapper.byte_range_to_dto(start_byte, end_byte))
    {
        return HclHoverResponse { hover: Some(info) };
    }

    let arena = parse_best_effort(source, Some(cursor_byte));
    let syms = DocumentSymbols::from_arena(&arena);
    hover_at_cursor_with_arena(
        source,
        cursor_utf16,
        mapper,
        &arena,
        &syms,
        catalog,
        registry,
    )
}

/// Returns structured hover metadata reusing a cached [`Utf16Mapper`], [`AstArena`], and
/// [`DocumentSymbols`] with zero re-parsing.
#[must_use]
pub fn hover_at_cursor_with_arena(
    source: &str,
    cursor_utf16: usize,
    mapper: &Utf16Mapper<'_>,
    arena: &AstArena,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
) -> HclHoverResponse {
    let cursor_byte = mapper.utf16_to_byte(cursor_utf16);
    if is_offset_in_comment(source, cursor_byte) {
        return HclHoverResponse { hover: None };
    }
    let Some((token, start_byte, end_byte)) = token_under_cursor(source, cursor_byte) else {
        return HclHoverResponse { hover: None };
    };
    let span = mapper.byte_range_to_dto(start_byte, end_byte);

    // 1. Check quoted string literal under cursor (e.g. `template = "weth.wrap_base"`, `registry_ref`, `source`).
    if let Some((quoted, q_start, q_end)) = quoted_string_under_cursor(source, cursor_byte) {
        let q_span = mapper.byte_range_to_dto(q_start, q_end);
        if let Some(info) = hover_quoted_literal(quoted, q_span, syms, catalog, registry) {
            return HclHoverResponse { hover: Some(info) };
        }
    }

    // 2. Qualified member reference: `asset.X`, `position.X`, `module.X`, `var.X`, `locals.X`, `read.X`.
    if let Some((ns, leaf)) = token.split_once('.')
        && let Some(info) = hover_member_ref(ns, leaf, span, syms, catalog)
    {
        return HclHoverResponse { hover: Some(info) };
    }

    // 3. Namespaced contract call: `contract::method`.
    if let Some((alias, method)) = token.split_once("::")
        && let Some(info) = hover_contract_call(alias, method, span, syms, catalog, registry)
    {
        return HclHoverResponse { hover: Some(info) };
    }

    // 4. Exact U256 wei integer literal scaling (zero floats!).
    if !token.is_empty()
        && token.bytes().all(|b| b.is_ascii_digit())
        && let Ok(val) = U256::from_str_radix(token, 10)
        && val >= U256::from(1_000_000u64)
    {
        return HclHoverResponse {
            hover: Some(hover_wei_literal(
                token,
                val,
                span,
                cursor_byte,
                arena,
                syms,
            )),
        };
    }

    // 5-6. Static builtin function specs & block keywords in BLOCK_SCHEMAS.
    if let Some(info) = hover_static_keyword(token, span) {
        return HclHoverResponse { hover: Some(info) };
    }

    // 7. Declared asset/position/module/contract name (e.g. hovering the block label itself).
    if let Some(info) = hover_local_decl(token, span, syms, catalog) {
        return HclHoverResponse { hover: Some(info) };
    }

    HclHoverResponse { hover: None }
}

fn is_large_wei_literal(token: &str) -> bool {
    !token.is_empty()
        && token.bytes().all(|b| b.is_ascii_digit())
        && U256::from_str_radix(token, 10).is_ok_and(|val| val >= U256::from(1_000_000u64))
}

fn hover_static_keyword(token: &str, span: SpanDto) -> Option<HoverInfoDto> {
    if let Some(spec) = BUILTIN_SPECS.iter().find(|s| s.name == token) {
        return Some(HoverInfoDto {
            title: String::from(spec.name),
            kind: String::from("function"),
            signature: Some(String::from(spec.signature)),
            summary: String::from(spec.summary),
            facts: vec![
                HoverFactDto {
                    key: String::from("Return"),
                    value: String::from(spec.return_type),
                },
                HoverFactDto {
                    key: String::from("Stage"),
                    value: String::from(spec.stage),
                },
            ],
            span,
        });
    }

    if let Some(spec) = BLOCK_SCHEMAS.iter().find(|s| s.kind == token) {
        let mut facts = vec![HoverFactDto {
            key: String::from("Category"),
            value: String::from(spec.category),
        }];
        if !spec.allowed_attrs.is_empty() {
            let preview: Vec<&str> = spec.allowed_attrs.iter().copied().take(8).collect();
            let suffix = if spec.allowed_attrs.len() > 8 {
                ", ..."
            } else {
                ""
            };
            facts.push(HoverFactDto {
                key: String::from("Attributes"),
                value: format!("{}{suffix}", preview.join(", ")),
            });
        }
        return Some(HoverInfoDto {
            title: String::from(spec.kind),
            kind: String::from("block"),
            signature: None,
            summary: String::from(spec.summary),
            facts,
            span,
        });
    }

    None
}

fn hover_catalog_module(
    text: &str,
    span: SpanDto,
    catalog: Option<&ProtocolCatalogIndex>,
) -> Option<HoverInfoDto> {
    let info = catalog?.get_module(text)?;
    let templates: Vec<&str> = info.templates.keys().map(String::as_str).collect();
    Some(HoverInfoDto {
        title: String::from(info.path.as_str()),
        kind: String::from("module"),
        signature: None,
        summary: format!(
            "Verified content-addressed protocol module (v{}).",
            info.version
        ),
        facts: vec![
            HoverFactDto {
                key: String::from("SHA-256"),
                value: format!("sha256:{}", info.sha256_hex),
            },
            HoverFactDto {
                key: String::from("Protocols"),
                value: if info.protocols.is_empty() {
                    String::from("archetype")
                } else {
                    info.protocols.join(", ")
                },
            },
            HoverFactDto {
                key: String::from("Templates"),
                value: if templates.is_empty() {
                    String::from("none")
                } else {
                    templates.join(", ")
                },
            },
        ],
        span,
    })
}

fn hover_quoted_literal(
    text: &str,
    span: SpanDto,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
) -> Option<HoverInfoDto> {
    // Module source path
    if let Some(info) = hover_catalog_module(text, span, catalog) {
        return Some(info);
    }

    // Template reference `"alias.template"` or local `"template"`
    if let Some((alias, rest)) = text.split_once('.')
        && let Some(m) = syms.modules.get(alias)
        && let Some(src) = m.source.as_deref()
        && let Some(tpl) = catalog.and_then(|c| c.resolve_template(src, rest))
    {
        return Some(HoverInfoDto {
            title: String::from(text),
            kind: String::from("template"),
            signature: Some(format!("use \"{alias}\" {{ template = \"{text}\" }}")),
            summary: format!(
                "Template `{}` exported from `{}`.",
                tpl.name, tpl.module_path
            ),
            facts: vec![
                HoverFactDto {
                    key: String::from("Module"),
                    value: format!("{}:{}", tpl.module_path, tpl.line),
                },
                HoverFactDto {
                    key: String::from("Parameters"),
                    value: format_param_list(&tpl.params),
                },
                HoverFactDto {
                    key: String::from("Emits"),
                    value: if tpl.emitted_blocks.is_empty() {
                        String::from("blocks")
                    } else {
                        tpl.emitted_blocks.join(", ")
                    },
                },
            ],
            span,
        });
    }

    if let Some(local_tpl) = syms.templates.get(text) {
        return Some(HoverInfoDto {
            title: String::from(local_tpl.name.as_str()),
            kind: String::from("template"),
            signature: None,
            summary: String::from("Local reusable HCL strategy template."),
            facts: vec![HoverFactDto {
                key: String::from("Parameters"),
                value: format_param_list(&local_tpl.params),
            }],
            span,
        });
    }

    // Registry contract ID
    if let Some(reg) = registry
        && let Ok(cid) = hpm_domain::ContractId::new(text)
        && let Some(contract) = reg.get_by_id(&cid)
    {
        let chain_slug = hpm_domain::Chain::from_chain_id(contract.chain_id.0)
            .map_or("unknown", hpm_domain::Chain::slug);
        return Some(HoverInfoDto {
            title: String::from(contract.id.as_str()),
            kind: String::from("contract"),
            signature: None,
            summary: format!(
                "Verified manifest contract for `{}` v{}.",
                contract.protocol, contract.version
            ),
            facts: vec![
                HoverFactDto {
                    key: String::from("Chain"),
                    value: format!("{chain_slug} ({})", contract.chain_id.0),
                },
                HoverFactDto {
                    key: String::from("Address"),
                    value: contract.address.to_checksum(None),
                },
                HoverFactDto {
                    key: String::from("ABI"),
                    value: format!(
                        "{} ({} functions)",
                        contract.abi_path,
                        reg.contract_abi_ref(&cid)
                            .map_or(0, |abi| abi.functions.len())
                    ),
                },
                HoverFactDto {
                    key: String::from("Proxy"),
                    value: format!("{:?}", contract.proxy_kind),
                },
            ],
            span,
        });
    }

    // Local declaration label inside quotes (e.g. `asset "weth_base"`, `position "eth_root"`)
    hover_local_decl(text, span, syms, catalog)
}

#[expect(
    clippy::too_many_lines,
    reason = "single dispatch formatting hover facts for every HCL reference namespace"
)]
fn hover_member_ref(
    ns: &str,
    leaf: &str,
    span: SpanDto,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
) -> Option<HoverInfoDto> {
    match ns {
        "asset" => {
            let asset = syms.assets.get(leaf)?;
            let mut facts = vec![HoverFactDto {
                key: String::from("Chain"),
                value: String::from(asset.chain.as_deref().unwrap_or("unknown")),
            }];
            if let Some(d) = asset.decimals {
                facts.push(HoverFactDto {
                    key: String::from("Decimals"),
                    value: format!("{d}"),
                });
            }
            if asset.native {
                facts.push(HoverFactDto {
                    key: String::from("Kind"),
                    value: String::from("Native gas currency"),
                });
            } else if let Some(addr) = asset.address.as_deref() {
                facts.push(HoverFactDto {
                    key: String::from("Address"),
                    value: String::from(addr),
                });
            }
            if let Some(sym) = asset.symbol.as_deref() {
                facts.push(HoverFactDto {
                    key: String::from("Symbol"),
                    value: String::from(sym),
                });
            }
            Some(HoverInfoDto {
                title: format!("asset.{leaf}"),
                kind: String::from("asset"),
                signature: None,
                summary: String::from("Typed chain-qualified asset reference."),
                facts,
                span,
            })
        }
        "position" => {
            let pos = syms.positions.get(leaf)?;
            let mut facts = vec![HoverFactDto {
                key: String::from("Chain"),
                value: String::from(pos.chain.as_deref().unwrap_or("unknown")),
            }];
            if let Some(layer) = pos.layer_kind.as_deref() {
                facts.push(HoverFactDto {
                    key: String::from("Layer"),
                    value: String::from(layer),
                });
            }
            if let Some(std) = pos.receipt_standard.as_deref() {
                facts.push(HoverFactDto {
                    key: String::from("Receipt Standard"),
                    value: String::from(std),
                });
            }
            if let Some(ra) = pos.receipt_asset.as_deref() {
                facts.push(HoverFactDto {
                    key: String::from("Receipt Asset"),
                    value: String::from(ra),
                });
            }
            if let Some(parent) = pos.parent.as_deref() {
                facts.push(HoverFactDto {
                    key: String::from("Parent"),
                    value: format!("position.{parent}"),
                });
            }
            if let Some(proto) = pos.protocol.as_deref() {
                facts.push(HoverFactDto {
                    key: String::from("Protocol"),
                    value: String::from(proto),
                });
            }
            Some(HoverInfoDto {
                title: format!("position.{leaf}"),
                kind: String::from("position"),
                signature: None,
                summary: String::from("Declarative DeFi position node."),
                facts,
                span,
            })
        }
        "module" => {
            let m = syms.modules.get(leaf)?;
            let src = m.source.as_deref().unwrap_or("");
            let tpl_names = catalog
                .and_then(|c| c.get_module(src))
                .map_or_default(|info| {
                    info.templates
                        .keys()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                });
            Some(HoverInfoDto {
                title: format!("module.{leaf}"),
                kind: String::from("module"),
                signature: None,
                summary: String::from("Content-addressed SHA-256 pinned module import."),
                facts: vec![
                    HoverFactDto {
                        key: String::from("Source"),
                        value: String::from(src),
                    },
                    HoverFactDto {
                        key: String::from("Version"),
                        value: String::from(m.version.as_deref().unwrap_or("1.0.0")),
                    },
                    HoverFactDto {
                        key: String::from("Templates"),
                        value: if tpl_names.is_empty() {
                            String::from("none")
                        } else {
                            tpl_names
                        },
                    },
                ],
                span,
            })
        }
        "var" | "input" | "variable" => {
            let inp = syms.inputs.get(leaf)?;
            Some(HoverInfoDto {
                title: format!("var.{leaf}"),
                kind: String::from("variable"),
                signature: None,
                summary: String::from(
                    inp.description
                        .as_deref()
                        .unwrap_or("Typed strategy input parameter."),
                ),
                facts: vec![HoverFactDto {
                    key: String::from("Type"),
                    value: String::from(inp.ty.as_deref().unwrap_or("string")),
                }],
                span,
            })
        }
        "locals" | "local" => {
            let _loc = syms.locals.get(leaf)?;
            Some(HoverInfoDto {
                title: format!("locals.{leaf}"),
                kind: String::from("local"),
                signature: None,
                summary: String::from("Stage-0 compile-time constant local binding."),
                facts: Vec::new(),
                span,
            })
        }
        "read" => {
            let r = syms.reads.get(leaf)?;
            Some(HoverInfoDto {
                title: format!("read.{leaf}"),
                kind: String::from("read"),
                signature: None,
                summary: String::from("Stage-1 offchain snapshot RPC view read."),
                facts: vec![HoverFactDto {
                    key: String::from("Chain"),
                    value: String::from(r.chain.as_deref().unwrap_or("unknown")),
                }],
                span,
            })
        }
        _ => None,
    }
}

fn hover_local_decl(
    name: &str,
    span: SpanDto,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
) -> Option<HoverInfoDto> {
    if syms.assets.contains_key(name) {
        return hover_member_ref("asset", name, span, syms, catalog);
    }
    if syms.positions.contains_key(name) {
        return hover_member_ref("position", name, span, syms, catalog);
    }
    if syms.modules.contains_key(name) {
        return hover_member_ref("module", name, span, syms, catalog);
    }
    if let Some(u) = syms.uses.get(name) {
        return Some(HoverInfoDto {
            title: format!("use \"{name}\""),
            kind: String::from("action"),
            signature: u.template.as_deref().map(|t| format!("template = \"{t}\"")),
            summary: String::from(
                "Template instantiation expanding into compiled strategy blocks.",
            ),
            facts: vec![HoverFactDto {
                key: String::from("Template"),
                value: String::from(u.template.as_deref().unwrap_or("unresolved")),
            }],
            span,
        });
    }
    None
}

fn hover_contract_call(
    alias: &str,
    method: &str,
    span: SpanDto,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: Option<&ContractRegistry>,
) -> Option<HoverInfoDto> {
    let reg = registry?;
    let abi = resolve_contract_abi(alias, syms, catalog, reg)?;
    let func = abi.functions.get(method)?.first()?;
    let sig = format_abi_signature(func);
    let selector = hex::encode(func.selector());
    Some(HoverInfoDto {
        title: format!("{alias}::{method}"),
        kind: String::from("method"),
        signature: Some(sig),
        summary: format!(
            "Verified Solidity ABI function on contract `{alias}` (selector `0x{selector}`)."
        ),
        facts: vec![
            HoverFactDto {
                key: String::from("Selector"),
                value: format!("0x{selector}"),
            },
            HoverFactDto {
                key: String::from("Mutability"),
                value: String::from(format_state_mutability(func.state_mutability)),
            },
        ],
        span,
    })
}

fn hover_wei_literal(
    raw: &str,
    val: U256,
    span: SpanDto,
    cursor_byte: usize,
    arena: &AstArena,
    syms: &DocumentSymbols,
) -> HoverInfoDto {
    let inferred = infer_context_asset_for_wei(cursor_byte, arena, syms);
    let mut facts = Vec::new();

    let (summary, primary_dec) = if let Some((sym_label, dec)) = inferred {
        let scaled = format_scaled_u256(val, dec);
        facts.push(HoverFactDto {
            key: format!("Scaled ({dec} dec)"),
            value: format!("{scaled} {sym_label}"),
        });
        (
            format!("Exact integer literal `{raw}` = **{scaled} {sym_label}**."),
            dec,
        )
    } else {
        let scaled18 = format_scaled_u256(val, 18);
        facts.push(HoverFactDto {
            key: String::from("18 decimals (ETH/WETH)"),
            value: format!("{scaled18} WETH"),
        });
        (
            format!("Exact integer literal `{raw}` = **{scaled18}** (at 18 decimals)."),
            18,
        )
    };

    if primary_dec != 6 {
        facts.push(HoverFactDto {
            key: String::from("6 decimals (USDC/USDT)"),
            value: format_scaled_u256(val, 6),
        });
    }
    if primary_dec != 18 {
        facts.push(HoverFactDto {
            key: String::from("18 decimals (ETH/WETH)"),
            value: format_scaled_u256(val, 18),
        });
    }
    facts.push(HoverFactDto {
        key: String::from("Raw U256"),
        value: String::from(raw),
    });

    HoverInfoDto {
        title: String::from(raw),
        kind: String::from("wei_amount"),
        signature: None,
        summary,
        facts,
        span,
    }
}

fn infer_context_asset_for_wei(
    cursor_byte: usize,
    arena: &AstArena,
    syms: &DocumentSymbols,
) -> Option<(String, u8)> {
    let block = find_enclosing_block(arena, cursor_byte)?;
    // Check explicit `asset` or `asset_in` attribute on the enclosing block.
    for attr_name in ["asset", "asset_in", "receipt_asset"] {
        if let Some(leaf) = find_traversal_leaf_attr(arena, block, attr_name)
            && let Some(a) = syms.assets.get(leaf.as_str())
        {
            let label = a
                .symbol
                .as_deref()
                .map_or_else(|| leaf.to_ascii_uppercase(), String::from);
            return Some((label, a.decimals.unwrap_or(18)));
        }
    }
    // Check `use` template name (e.g. `weth.wrap_base` -> WETH, 18 decimals).
    if block.kind == BlockKind::Use
        && let Some(tpl) = find_string_attr(arena, block, "template")
        && tpl.to_ascii_lowercase().contains("weth")
    {
        return Some((String::from("WETH"), 18));
    }
    None
}

/// Formats an exact `U256` integer divided by `10^decimals` with zero floating-point math.
#[must_use]
pub fn format_scaled_u256(value: U256, decimals: u8) -> String {
    if decimals == 0 {
        return format!("{value}");
    }
    let Some(denom) = U256::from(10u64).checked_pow(U256::from(decimals)) else {
        return format!("{value}");
    };
    if denom.is_zero() {
        return format!("{value}");
    }
    let whole = value / denom;
    let rem = value % denom;
    if rem.is_zero() {
        return format!("{whole}.0");
    }
    let width = usize::from(decimals);
    let frac_padded = format!("{rem:0width$}");
    let frac_trimmed = frac_padded.trim_end_matches('0');
    format!("{whole}.{frac_trimmed}")
}

// ============================================================================
// Go-to-Definition (Local FileId(0) + External Module File & Line)
// ============================================================================

/// Resolves the declaration target of the symbol under `cursor_utf16`.
#[must_use]
pub fn definition_at_cursor(
    source: &str,
    cursor_utf16: usize,
    catalog: Option<&ProtocolCatalogIndex>,
) -> HclDefinitionResponse {
    let mapper = Utf16Mapper::new(source);
    definition_at_cursor_with_mapper(source, cursor_utf16, &mapper, catalog)
}

/// Resolves the declaration target reusing a precomputed [`Utf16Mapper`] and running `O(1)`
/// comment, whitespace, non-reference token, and direct catalog module fast paths before parsing.
#[must_use]
pub fn definition_at_cursor_with_mapper(
    source: &str,
    cursor_utf16: usize,
    mapper: &Utf16Mapper<'_>,
    catalog: Option<&ProtocolCatalogIndex>,
) -> HclDefinitionResponse {
    let cursor_byte = mapper.utf16_to_byte(cursor_utf16);
    if is_offset_in_comment(source, cursor_byte) {
        return HclDefinitionResponse { definition: None };
    }
    let quoted = quoted_string_under_cursor(source, cursor_byte);
    if let Some((q, _, _)) = quoted
        && catalog.is_some_and(|cat| cat.get_module(q).is_some())
    {
        return HclDefinitionResponse {
            definition: Some(DefinitionLocationDto {
                target_span: None,
                external_module_path: Some(String::from(q)),
                external_line: Some(1),
                symbol_name: String::from(q),
                symbol_kind: String::from("module"),
            }),
        };
    }
    if quoted.is_none() {
        let Some((token, _, _)) = token_under_cursor(source, cursor_byte) else {
            return HclDefinitionResponse { definition: None };
        };
        if !token.contains('.') && !token.contains("::") {
            return HclDefinitionResponse { definition: None };
        }
    }

    let arena = parse_best_effort(source, Some(cursor_byte));
    let syms = DocumentSymbols::from_arena(&arena);
    definition_at_cursor_with_symbols(source, cursor_utf16, mapper, &syms, catalog)
}

/// Resolves the declaration target reusing a cached [`Utf16Mapper`] and [`DocumentSymbols`] with
/// zero re-parsing.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "resolves quoted module/template definitions alongside qualified local and contract references"
)]
pub fn definition_at_cursor_with_symbols(
    source: &str,
    cursor_utf16: usize,
    mapper: &Utf16Mapper<'_>,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
) -> HclDefinitionResponse {
    let cursor_byte = mapper.utf16_to_byte(cursor_utf16);
    if is_offset_in_comment(source, cursor_byte) {
        return HclDefinitionResponse { definition: None };
    }

    // 1. Quoted string references: `template = "weth.wrap_base"`, `source = "protocols/..."`
    if let Some((quoted, q_start, _q_end)) = quoted_string_under_cursor(source, cursor_byte) {
        if let Some(cat) = catalog
            && cat.get_module(quoted).is_some()
        {
            return HclDefinitionResponse {
                definition: Some(DefinitionLocationDto {
                    target_span: None,
                    external_module_path: Some(String::from(quoted)),
                    external_line: Some(1),
                    symbol_name: String::from(quoted),
                    symbol_kind: String::from("module"),
                }),
            };
        }

        if let Some((alias, rest)) = quoted.split_once('.') {
            // Check whether caret is specifically on the `<alias>` prefix before `.`!
            let alias_end_byte = q_start.saturating_add(1).saturating_add(alias.len());
            if cursor_byte <= alias_end_byte
                && let Some(m) = syms.modules.get(alias)
            {
                return HclDefinitionResponse {
                    definition: Some(DefinitionLocationDto {
                        target_span: Some(mapper.span_to_dto(m.span)),
                        external_module_path: None,
                        external_line: None,
                        symbol_name: String::from(alias),
                        symbol_kind: String::from("module"),
                    }),
                };
            }
            if let Some(m) = syms.modules.get(alias)
                && let Some(src) = m.source.as_deref()
                && let Some(tpl) = catalog.and_then(|c| c.resolve_template(src, rest))
            {
                return HclDefinitionResponse {
                    definition: Some(DefinitionLocationDto {
                        target_span: None,
                        external_module_path: Some(String::from(tpl.module_path.as_str())),
                        external_line: Some(tpl.line),
                        symbol_name: String::from(quoted),
                        symbol_kind: String::from("template"),
                    }),
                };
            }
        }

        if let Some(local_tpl) = syms.templates.get(quoted) {
            return HclDefinitionResponse {
                definition: Some(DefinitionLocationDto {
                    target_span: Some(mapper.span_to_dto(local_tpl.span)),
                    external_module_path: None,
                    external_line: None,
                    symbol_name: String::from(quoted),
                    symbol_kind: String::from("template"),
                }),
            };
        }
    }

    // 2. Qualified token under cursor (`asset.X`, `position.X`, `module.X`, `var.X`, `locals.X`, `action.X`, `use.X`, `read.X`, `contract::method`).
    let Some((token, _, _)) = token_under_cursor(source, cursor_byte) else {
        return HclDefinitionResponse { definition: None };
    };

    if let Some((ns, leaf)) = token.split_once('.') {
        let local_target: Option<(SourceSpan, &str)> = match ns {
            "asset" => syms.assets.get(leaf).map(|a| (a.span, "asset")),
            "position" => syms.positions.get(leaf).map(|p| (p.span, "position")),
            "module" => syms.modules.get(leaf).map(|m| (m.span, "module")),
            "var" | "input" | "variable" => syms.inputs.get(leaf).map(|v| (v.span, "variable")),
            "locals" | "local" => syms.locals.get(leaf).map(|l| (l.span, "local")),
            "read" => syms.reads.get(leaf).map(|r| (r.span, "read")),
            "action" => syms.actions.get(leaf).map(|a| (a.span, "action")),
            "use" => syms.uses.get(leaf).map(|u| (u.span, "use")),
            _ => None,
        };
        if let Some((target_span, sym_kind)) = local_target {
            return HclDefinitionResponse {
                definition: Some(DefinitionLocationDto {
                    target_span: Some(mapper.span_to_dto(target_span)),
                    external_module_path: None,
                    external_line: None,
                    symbol_name: String::from(token),
                    symbol_kind: String::from(sym_kind),
                }),
            };
        }
    }

    if let Some((alias, _method)) = token.split_once("::") {
        if let Some(c) = syms.contracts.get(alias) {
            return HclDefinitionResponse {
                definition: Some(DefinitionLocationDto {
                    target_span: Some(mapper.span_to_dto(c.span)),
                    external_module_path: None,
                    external_line: None,
                    symbol_name: String::from(alias),
                    symbol_kind: String::from("contract"),
                }),
            };
        }
        if let Some(cat) = catalog {
            for m in syms.modules.values() {
                if let Some(src) = m.source.as_deref()
                    && let Some(info) = cat.get_module(src)
                    && let Some(c) = info.contracts.iter().find(|c| c.alias == alias)
                {
                    return HclDefinitionResponse {
                        definition: Some(DefinitionLocationDto {
                            target_span: None,
                            external_module_path: Some(String::from(info.path.as_str())),
                            external_line: Some(c.line),
                            symbol_name: String::from(alias),
                            symbol_kind: String::from("contract"),
                        }),
                    };
                }
            }
        }
    }

    HclDefinitionResponse { definition: None }
}

// ============================================================================
// AST Fallback Live Graph (Partial / Mid-Keystroke Syntax Errors)
// ============================================================================

/// Extracts a structural [`LiveGraphDto`] directly from a best-effort parsed AST whenever full
/// compilation cannot produce a solved execution DAG.
#[must_use]
pub fn extract_ast_fallback_graph(
    source: &str,
    mapper: &Utf16Mapper<'_>,
    diagnostics: &[IntelDiagnosticDto],
) -> LiveGraphDto {
    let arena = parse_best_effort(source, None);
    extract_ast_fallback_graph_from_arena(&arena, mapper, diagnostics)
}

#[inline]
fn summary_expr_string(arena: &AstArena, expr_id: ExprId) -> Option<&str> {
    let expr = arena.get_expr(expr_id)?;
    if let ExprKind::String(sym) = expr.kind {
        arena.resolve(sym)
    } else {
        None
    }
}

#[inline]
fn summary_traversal_leaf_sym(arena: &AstArena, expr_id: ExprId) -> Option<hpm_domain::Sym> {
    let expr = arena.get_expr(expr_id)?;
    match expr.kind {
        ExprKind::Traversal { ops, .. } => {
            let last = arena.traversal_ops(ops).last()?;
            if let TraversalOpKind::GetAttr(sym) = last.kind {
                Some(sym)
            } else {
                None
            }
        }
        ExprKind::String(sym) | ExprKind::Var(sym) => Some(sym),
        _ => None,
    }
}

struct UniqueChains<'a> {
    items: smallvec::SmallVec<[&'a str; 8]>,
    overflow: Option<std::collections::HashSet<&'a str>>,
}

impl<'a> UniqueChains<'a> {
    const LINEAR_CAP: usize = 32;

    fn new() -> Self {
        Self {
            items: smallvec::SmallVec::new(),
            overflow: None,
        }
    }

    #[inline]
    fn insert(&mut self, chain: &'a str) {
        if let Some(set) = self.overflow.as_mut() {
            if set.insert(chain) {
                self.items.push(chain);
            }
            return;
        }
        if self.items.contains(&chain) {
            return;
        }
        self.items.push(chain);
        if self.items.len() >= Self::LINEAR_CAP {
            let mut set =
                std::collections::HashSet::with_capacity(self.items.len().saturating_mul(2));
            for &existing in &self.items {
                set.insert(existing);
            }
            self.overflow = Some(set);
        }
    }

    fn into_sorted_vec(mut self) -> Vec<String> {
        self.items.sort_unstable();
        self.items.into_iter().map(String::from).collect()
    }
}

fn scan_use_summary_attrs<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
) -> (Option<&'a str>, Option<hpm_domain::Sym>) {
    let mut chain: Option<&'a str> = None;
    let mut parent: Option<hpm_domain::Sym> = None;
    let mut template_expr: Option<ExprId> = None;
    let mut seen_params = false;
    let mut seen_template = false;

    for &attr_id in arena.child_attrs(block.attrs) {
        let Some(attr) = arena.get_attr(attr_id) else {
            continue;
        };
        let Some(key) = arena.resolve(attr.key) else {
            continue;
        };
        if !seen_params && key == "params" {
            seen_params = true;
            if let Some(expr) = arena.get_expr(attr.value)
                && let ExprKind::Object(entries) = expr.kind
            {
                for entry in arena.object_entries(entries) {
                    if let ObjectKeyKind::Ident(sym) = entry.key
                        && let Some(k) = arena.resolve(sym)
                    {
                        if k == "chain"
                            && let Some(c) = summary_expr_string(arena, entry.value)
                        {
                            chain = Some(c);
                        } else if k == "parent" {
                            parent = summary_traversal_leaf_sym(arena, entry.value);
                        }
                    }
                }
            }
            if seen_template {
                break;
            }
        } else if !seen_template && key == "template" {
            seen_template = true;
            template_expr = Some(attr.value);
            if seen_params {
                break;
            }
        }
    }

    if chain.is_none()
        && let Some(expr_id) = template_expr
        && let Some(tpl) = summary_expr_string(arena, expr_id)
    {
        if tpl.contains("_base") {
            chain = Some("base");
        } else if tpl.contains("_mainnet") {
            chain = Some("mainnet");
        } else if tpl.contains("_arbitrum") {
            chain = Some("arbitrum");
        } else if tpl.contains("_optimism") {
            chain = Some("optimism");
        }
    }
    (chain, parent)
}

#[inline]
fn sym_bitset_insert(words: &mut [u64], sym: hpm_domain::Sym) {
    if let Ok(idx) = usize::try_from(sym.0)
        && let Some(slot) = words.get_mut(idx >> 6)
    {
        *slot |= 1u64 << (sym.0 & 63);
    }
}

#[inline]
fn sym_bitset_contains(words: &[u64], sym: hpm_domain::Sym) -> bool {
    usize::try_from(sym.0).is_ok_and(|idx| {
        words
            .get(idx >> 6)
            .is_some_and(|&w| (w & (1u64 << (sym.0 & 63))) != 0)
    })
}

fn position_sym_word_len(arena: &AstArena) -> usize {
    let mut max_sym: u32 = 0;
    let mut has_pos = false;
    for block in arena.blocks(&arena.top_blocks) {
        if block.kind == BlockKind::Position
            && let Some(label) = arena.labels(block.labels).first()
            && arena.resolve(label.value).is_some()
        {
            max_sym = max_sym.max(label.value.0);
            has_pos = true;
        }
    }
    if has_pos {
        usize::try_from(max_sym)
            .map_or(0, |m| m.saturating_add(1))
            .saturating_add(63)
            >> 6
    } else {
        0
    }
}

fn populate_position_sym_bitset(arena: &AstArena, words: &mut [u64]) {
    for block in arena.blocks(&arena.top_blocks) {
        if block.kind == BlockKind::Position
            && let Some(label) = arena.labels(block.labels).first()
            && arena.resolve(label.value).is_some()
        {
            sym_bitset_insert(words, label.value);
        }
    }
}

fn scan_position_summary_attrs<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
) -> (&'a str, Option<hpm_domain::Sym>) {
    let mut chain_expr: Option<ExprId> = None;
    let mut parent_expr: Option<ExprId> = None;
    for &attr_id in arena.child_attrs(block.attrs) {
        let Some(attr) = arena.get_attr(attr_id) else {
            continue;
        };
        let Some(key) = arena.resolve(attr.key) else {
            continue;
        };
        if chain_expr.is_none() && key == "chain" {
            chain_expr = Some(attr.value);
            if parent_expr.is_some() {
                break;
            }
        } else if parent_expr.is_none() && key == "parent" {
            parent_expr = Some(attr.value);
            if chain_expr.is_some() {
                break;
            }
        }
    }
    let chain = chain_expr
        .and_then(|e| summary_expr_string(arena, e))
        .unwrap_or("unknown");
    let parent = parent_expr.and_then(|e| summary_traversal_leaf_sym(arena, e));
    (chain, parent)
}

fn scan_action_summary_attrs<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
) -> (&'a str, Option<&'a str>, Option<hpm_domain::Sym>) {
    let mut chain_expr: Option<ExprId> = None;
    let mut src_expr: Option<ExprId> = None;
    let mut dst_expr: Option<ExprId> = None;
    let mut pos_expr: Option<ExprId> = None;
    for &attr_id in arena.child_attrs(block.attrs) {
        let Some(attr) = arena.get_attr(attr_id) else {
            continue;
        };
        let Some(key) = arena.resolve(attr.key) else {
            continue;
        };
        match key {
            "chain" if chain_expr.is_none() => chain_expr = Some(attr.value),
            "source_chain" if src_expr.is_none() => src_expr = Some(attr.value),
            "dest_chain" if dst_expr.is_none() => dst_expr = Some(attr.value),
            "position" if pos_expr.is_none() => pos_expr = Some(attr.value),
            _ => {}
        }
    }
    let chain = chain_expr
        .and_then(|e| summary_expr_string(arena, e))
        .or_else(|| src_expr.and_then(|e| summary_expr_string(arena, e)))
        .unwrap_or("unknown");
    let dest = dst_expr.and_then(|e| summary_expr_string(arena, e));
    let pos = pos_expr.and_then(|e| summary_traversal_leaf_sym(arena, e));
    (chain, dest, pos)
}

fn collect_overflow_position_names(arena: &AstArena) -> BTreeSet<&str> {
    let mut set = BTreeSet::new();
    for block in arena.blocks(&arena.top_blocks) {
        if block.kind == BlockKind::Position
            && let Some(name) = first_block_label(arena, block)
        {
            set.insert(name);
        }
    }
    set
}

/// Extracts [`LiveGraphSummaryDto`] metrics directly from an already-parsed [`AstArena`].
///
/// Matches [`extract_ast_fallback_graph_from_arena`]'s `.summary` without allocating per-block
/// [`LiveGraphNodeDto`], [`LiveGraphEdgeDto`], or UTF-16 spans.
#[must_use]
pub fn extract_ast_fallback_summary_from_arena(arena: &AstArena) -> LiveGraphSummaryDto {
    const STACK_WORDS: usize = 256;
    const MAX_BITSET_WORDS: usize = 1usize << 20;

    let word_len = position_sym_word_len(arena);
    let mut stack_words = [0u64; STACK_WORDS];
    let mut heap_words = Vec::new();
    let mut overflow_positions: Option<BTreeSet<&str>> = None;
    let pos_words: &mut [u64] = if word_len <= STACK_WORDS {
        stack_words.get_mut(..word_len).unwrap_or(&mut [])
    } else if word_len <= MAX_BITSET_WORDS {
        heap_words.resize(word_len, 0u64);
        heap_words.as_mut_slice()
    } else {
        overflow_positions = Some(collect_overflow_position_names(arena));
        &mut []
    };
    if overflow_positions.is_none() && word_len > 0 {
        populate_position_sym_bitset(arena, pos_words);
    }
    let has_position_sym = |sym: hpm_domain::Sym| -> bool {
        overflow_positions.as_ref().map_or_else(
            || sym_bitset_contains(pos_words, sym),
            |set| arena.resolve(sym).is_some_and(|name| set.contains(name)),
        )
    };

    let mut chains_acc = UniqueChains::new();
    let mut node_count = 0usize;
    let mut edge_count = 0usize;
    let mut position_count = 0usize;
    let mut action_count = 0usize;

    for block in arena.blocks(&arena.top_blocks) {
        if arena
            .labels(block.labels)
            .first()
            .and_then(|l| arena.resolve(l.value))
            .is_none()
        {
            continue;
        }
        match block.kind {
            BlockKind::Position => {
                node_count = node_count.saturating_add(1);
                position_count = position_count.saturating_add(1);
                let (chain, parent_opt) = scan_position_summary_attrs(arena, block);
                chains_acc.insert(chain);
                if let Some(parent_sym) = parent_opt
                    && has_position_sym(parent_sym)
                {
                    edge_count = edge_count.saturating_add(1);
                }
            }
            BlockKind::Use => {
                node_count = node_count.saturating_add(1);
                action_count = action_count.saturating_add(1);
                let (chain_opt, parent_opt) = scan_use_summary_attrs(arena, block);
                chains_acc.insert(chain_opt.unwrap_or("unknown"));
                if let Some(parent_sym) = parent_opt
                    && has_position_sym(parent_sym)
                {
                    edge_count = edge_count.saturating_add(1);
                }
            }
            BlockKind::Read => {
                node_count = node_count.saturating_add(1);
                action_count = action_count.saturating_add(1);
                let chain = find_string_attr(arena, block, "chain").unwrap_or("unknown");
                chains_acc.insert(chain);
            }
            BlockKind::Action(_) => {
                node_count = node_count.saturating_add(1);
                action_count = action_count.saturating_add(1);
                let (chain, dest_opt, pos_opt) = scan_action_summary_attrs(arena, block);
                chains_acc.insert(chain);
                if let Some(dest) = dest_opt {
                    chains_acc.insert(dest);
                }
                if let Some(pos_sym) = pos_opt
                    && has_position_sym(pos_sym)
                {
                    edge_count = edge_count.saturating_add(1);
                }
            }
            _ => {}
        }
    }

    let chains = chains_acc.into_sorted_vec();
    LiveGraphSummaryDto {
        node_count,
        edge_count,
        position_count,
        action_count,
        wave_count: usize::from(node_count > 0),
        bundle_count: 0,
        async_boundary_count: 0,
        chains,
        pooled_reads: 0,
        coalesced_approvals: 0,
        netted_flows: 0,
        merged_swaps: 0,
        eliminated_bridges: 0,
    }
}

#[cfg(test)]
mod fallback_summary_bitset_tests {
    use super::*;

    fn assert_summary_matches_full_graph(source: &str) -> AstArena {
        let arena = parse_best_effort(source, None);
        let mapper = Utf16Mapper::new(source);
        let summary = extract_ast_fallback_summary_from_arena(&arena);
        let full = extract_ast_fallback_graph_from_arena(&arena, &mapper, &[]);
        assert_eq!(summary, full.summary);
        arena
    }

    #[test]
    fn fallback_summary_matches_full_graph_on_normal_unknown_and_duplicate_blocks() {
        let source = r#"
workspace "demo" {
  async_strategy = "sequential_source_first"
}
position "root_vault" {
  chain = "base"
}
position "root_vault" {
  chain = "base"
  parent = position.root_vault
}
position "child_vault" {
  chain = "ethereum"
  parent = position.root_vault
}
position "orphan_vault" {
  parent = position.does_not_exist
}
use "tpl_base_hint" {
  template = "aave_v3_supply_base"
  params = {
    parent = position.root_vault
  }
}
use "tpl_explicit_chain" {
  template = "ignored_mainnet"
  params = {
    chain = "optimism",
    parent = position.child_vault
  }
}
read "spot_price" {
  chain = "base"
}
read "untyped_read" {
}
swap "leg_a" {
  chain = "base"
  position = position.child_vault
}
bridge "cross_leg" {
  source_chain = "ethereum"
  dest_chain = "arbitrum"
  position = position.does_not_exist
}
"#;
        let arena = assert_summary_matches_full_graph(source);
        let summary = extract_ast_fallback_summary_from_arena(&arena);
        assert_eq!(summary.position_count, 4);
        assert_eq!(summary.action_count, 6);
        assert_eq!(summary.edge_count, 5);
        assert_eq!(
            summary.chains,
            vec!["arbitrum", "base", "ethereum", "optimism", "unknown"]
        );

        // Also verify parity under best-effort recovery of duplicate/malformed blocks.
        let malformed = r#"
position "ok_pos" {
  chain = "base"
}
swap "dup_attr_block" {
  chain = "base"
  chain = "ignored"
  position = position.ok_pos
}
use "broken_obj" {
  template = "vault_arbitrum"
  params = {
    chain = "optimism",
    parent = position.ok_pos
  }
}
"#;
        let _ = assert_summary_matches_full_graph(malformed);
    }

    #[test]
    fn fallback_summary_matches_full_graph_at_6000_blocks_with_heap_bitset_promotion() {
        let mut src = String::with_capacity(512 * 1024);
        // 3,000 positions + 3,000 actions with unique string attributes so interned symbols > 16,384,
        // forcing `position_sym_word_len(&arena) > STACK_WORDS (256)` heap bitset promotion.
        for i in 0..3_000usize {
            let chain = match i % 4 {
                0 => "base",
                1 => "ethereum",
                2 => "arbitrum",
                _ => "optimism",
            };
            let _ = writeln!(
                src,
                "position \"pos_{i}\" {{\n  chain = \"{chain}\"\n  note_a = \"sym_a_{i}\"\n  note_b = \"sym_b_{i}\"\n  note_c = \"sym_c_{i}\"\n  note_d = \"sym_d_{i}\"\n  note_e = \"sym_e_{i}\"\n}}"
            );
        }
        for i in 0..3_000usize {
            if i % 3 == 0 {
                let _ = writeln!(
                    src,
                    "use \"use_{i}\" {{\n  template = \"vault_base\"\n  params = {{ parent = position.pos_{i} }}\n}}"
                );
            } else if i % 3 == 1 {
                let _ = writeln!(
                    src,
                    "swap \"swap_{i}\" {{\n  chain = \"base\"\n  position = position.pos_{i}\n}}"
                );
            } else {
                let _ = writeln!(
                    src,
                    "bridge \"br_{i}\" {{\n  source_chain = \"ethereum\"\n  dest_chain = \"base\"\n  position = position.missing_{i}\n}}"
                );
            }
        }

        let arena = assert_summary_matches_full_graph(&src);
        assert!(
            position_sym_word_len(&arena) > 256,
            "expected > 16,384 interned symbols to exercise heap bitset fallback"
        );
        let summary = extract_ast_fallback_summary_from_arena(&arena);
        assert_eq!(summary.position_count, 3_000);
        assert_eq!(summary.action_count, 3_000);
        assert_eq!(summary.edge_count, 2_000);
    }

    #[test]
    fn fallback_summary_promotes_unique_chains_above_linear_cap_with_exact_sorted_parity() {
        let mut src = String::new();
        for i in 0..64usize {
            let _ = writeln!(src, "position \"p_{i}\" {{\n  chain = \"chain_{i:02}\"\n}}");
            // Duplicate chain on every second block.
            let _ = writeln!(
                src,
                "read \"r_{i}\" {{\n  chain = \"chain_{:02}\"\n}}",
                i % 32
            );
        }
        let arena = assert_summary_matches_full_graph(&src);
        let summary = extract_ast_fallback_summary_from_arena(&arena);
        assert_eq!(summary.chains.len(), 64);
    }
}

/// Extracts a structural [`LiveGraphDto`] from an already-parsed [`AstArena`] without re-parsing.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "extracts positions, uses, reads, actions, edges, and diagnostic badges in one pass"
)]
pub fn extract_ast_fallback_graph_from_arena(
    arena: &AstArena,
    mapper: &Utf16Mapper<'_>,
    diagnostics: &[IntelDiagnosticDto],
) -> LiveGraphDto {
    let mut nodes: Vec<LiveGraphNodeDto> = Vec::new();
    let mut edges: Vec<LiveGraphEdgeDto> = Vec::new();
    let mut chains_set: BTreeSet<String> = BTreeSet::new();
    let mut position_ids: BTreeSet<String> = BTreeSet::new();
    let mut async_strategy = AsyncStrategyDto::ParallelPreAsync;

    // First pass: detect workspace async_strategy and declared position IDs.
    for block in arena.blocks(&arena.top_blocks) {
        if matches!(block.kind, BlockKind::Workspace | BlockKind::Portfolio)
            && find_string_attr(arena, block, "async_strategy") == Some("sequential_source_first")
        {
            async_strategy = AsyncStrategyDto::SequentialSourceFirst;
        }
        if block.kind == BlockKind::Position
            && let Some(name) = first_block_label(arena, block)
        {
            position_ids.insert(String::from(name));
        }
    }

    let diag_index = DiagnosticSpanIndex::new(diagnostics);
    let mut edge_seq = 0usize;
    let mut position_count = 0usize;
    let mut action_count = 0usize;

    for block in arena.blocks(&arena.top_blocks) {
        let Some(label_raw) = first_block_label(arena, block) else {
            continue;
        };
        let span_dto = mapper.span_to_dto(block.span);
        let (diag_sev, diag_count) = diag_index.query(span_dto);
        let state = if diag_sev == Some(DiagnosticSeverityDto::Error) {
            GraphNodeStateDto::Failed
        } else {
            GraphNodeStateDto::Partial
        };

        match block.kind {
            BlockKind::Position => {
                position_count = position_count.saturating_add(1);
                let chain =
                    String::from(find_string_attr(arena, block, "chain").unwrap_or("unknown"));
                chains_set.insert(String::from(chain.as_str()));
                let protocol = find_string_attr(arena, block, "protocol").map(String::from);
                let receipt_asset = find_traversal_full_attr(arena, block, "receipt_asset");
                let node_id = format!("pos:{label_raw}");

                if let Some(parent_name) = find_traversal_leaf_attr(arena, block, "parent")
                    && position_ids.contains(parent_name.as_str())
                {
                    edges.push(LiveGraphEdgeDto {
                        id: format!("e:{edge_seq}"),
                        from: format!("pos:{parent_name}"),
                        to: String::from(node_id.as_str()),
                        kind: GraphEdgeKindDto::PositionParent,
                        label: Some(String::from("parent")),
                        asset: None,
                        amount_display: None,
                    });
                    edge_seq = edge_seq.saturating_add(1);
                }

                nodes.push(LiveGraphNodeDto {
                    id: node_id,
                    label: String::from(label_raw),
                    kind: String::from("position"),
                    category: GraphNodeCategoryDto::Position,
                    chain,
                    protocol,
                    wave: 0,
                    bundle_id: None,
                    stage: GraphStageDto::Const,
                    state,
                    position_id: Some(String::from(label_raw)),
                    inputs: Vec::new(),
                    outputs: receipt_asset.into_iter().collect(),
                    span: Some(span_dto),
                    diagnostic_severity: diag_sev,
                    diagnostic_count: diag_count,
                });
            }
            BlockKind::Use => {
                action_count = action_count.saturating_add(1);
                let tpl = find_string_attr(arena, block, "template");
                let (chain_opt, parent_opt) = extract_use_params_hints(arena, block);
                let chain = chain_opt.unwrap_or_else(|| String::from("unknown"));
                chains_set.insert(String::from(chain.as_str()));
                let node_id = format!("ast:{label_raw}");
                let is_pos_tpl =
                    tpl.is_some_and(|t| t.ends_with(".position") || t.contains("position"));

                if let Some(parent_name) = parent_opt
                    && position_ids.contains(parent_name.as_str())
                {
                    edges.push(LiveGraphEdgeDto {
                        id: format!("e:{edge_seq}"),
                        from: format!("pos:{parent_name}"),
                        to: String::from(node_id.as_str()),
                        kind: if is_pos_tpl {
                            GraphEdgeKindDto::PositionParent
                        } else {
                            GraphEdgeKindDto::AssetFlow
                        },
                        label: tpl.map(String::from),
                        asset: None,
                        amount_display: None,
                    });
                    edge_seq = edge_seq.saturating_add(1);
                }

                nodes.push(LiveGraphNodeDto {
                    id: node_id,
                    label: String::from(label_raw),
                    kind: String::from("use"),
                    category: if is_pos_tpl {
                        GraphNodeCategoryDto::Position
                    } else {
                        GraphNodeCategoryDto::Action
                    },
                    chain,
                    protocol: tpl.and_then(|t| t.split('.').next()).map(String::from),
                    wave: 0,
                    bundle_id: None,
                    stage: if is_pos_tpl {
                        GraphStageDto::Const
                    } else {
                        GraphStageDto::Tx
                    },
                    state,
                    position_id: None,
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                    span: Some(span_dto),
                    diagnostic_severity: diag_sev,
                    diagnostic_count: diag_count,
                });
            }
            BlockKind::Read => {
                action_count = action_count.saturating_add(1);
                let chain =
                    String::from(find_string_attr(arena, block, "chain").unwrap_or("unknown"));
                chains_set.insert(String::from(chain.as_str()));
                nodes.push(LiveGraphNodeDto {
                    id: format!("ast:read:{label_raw}"),
                    label: String::from(label_raw),
                    kind: String::from("offchain_read"),
                    category: GraphNodeCategoryDto::Read,
                    chain,
                    protocol: None,
                    wave: 0,
                    bundle_id: None,
                    stage: GraphStageDto::Snap,
                    state,
                    position_id: None,
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                    span: Some(span_dto),
                    diagnostic_severity: diag_sev,
                    diagnostic_count: diag_count,
                });
            }
            BlockKind::Action(action) => {
                action_count = action_count.saturating_add(1);
                let chain = String::from(
                    find_string_attr(arena, block, "chain")
                        .or_else(|| find_string_attr(arena, block, "source_chain"))
                        .unwrap_or("unknown"),
                );
                chains_set.insert(String::from(chain.as_str()));
                if let Some(dest) = find_string_attr(arena, block, "dest_chain") {
                    chains_set.insert(String::from(dest));
                }
                let node_id = format!("ast:{label_raw}");
                let pos_target = find_traversal_leaf_attr(arena, block, "position");
                if let Some(ref p) = pos_target
                    && position_ids.contains(p.as_str())
                {
                    edges.push(LiveGraphEdgeDto {
                        id: format!("e:{edge_seq}"),
                        from: format!("pos:{p}"),
                        to: String::from(node_id.as_str()),
                        kind: GraphEdgeKindDto::AssetFlow,
                        label: Some(String::from(action.keyword())),
                        asset: None,
                        amount_display: None,
                    });
                    edge_seq = edge_seq.saturating_add(1);
                }

                let category = match action {
                    ActionKind::Bridge => GraphNodeCategoryDto::Bridge,
                    _ => GraphNodeCategoryDto::Action,
                };
                let exec_stage = match action {
                    ActionKind::Bridge => GraphStageDto::Rcpt,
                    _ => GraphStageDto::Tx,
                };
                nodes.push(LiveGraphNodeDto {
                    id: node_id,
                    label: String::from(label_raw),
                    kind: String::from(action.keyword()),
                    category,
                    chain,
                    protocol: find_string_attr(arena, block, "protocol").map(String::from),
                    wave: 0,
                    bundle_id: None,
                    stage: exec_stage,
                    state,
                    position_id: pos_target,
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                    span: Some(span_dto),
                    diagnostic_severity: diag_sev,
                    diagnostic_count: diag_count,
                });
            }
            _ => {}
        }
    }

    let chains: Vec<String> = chains_set.into_iter().collect();
    let mode = if nodes.is_empty() {
        GraphModeDto::Empty
    } else {
        GraphModeDto::AstFallback
    };

    LiveGraphDto {
        mode,
        plan_id: None,
        async_strategy,
        chains: chains.iter().map(|c| String::from(c.as_str())).collect(),
        summary: LiveGraphSummaryDto {
            node_count: nodes.len(),
            edge_count: edges.len(),
            position_count,
            action_count,
            wave_count: usize::from(!nodes.is_empty()),
            bundle_count: 0,
            async_boundary_count: 0,
            chains,
            pooled_reads: 0,
            coalesced_approvals: 0,
            netted_flows: 0,
            merged_swaps: 0,
            eliminated_bridges: 0,
        },
        nodes,
        edges,
        bundles: Vec::new(),
        boundaries: Vec::new(),
    }
}

/// Leaf bucket size for [`DiagnosticSpanIndex`]'s max-end segment tree.
const DIAG_SPAN_BUCKET: usize = 16;

fn diag_end_eff(span: SpanDto) -> usize {
    span.end_byte.max(span.start_byte.saturating_add(1))
}

fn is_diags_start_sorted(diagnostics: &[IntelDiagnosticDto]) -> bool {
    diagnostics.windows(2).all(|w| match (w.first(), w.get(1)) {
        (Some(a), Some(b)) => a.span.start_byte <= b.span.start_byte,
        _ => true,
    })
}

fn scan_diagnostics_slice(
    slice: &[IntelDiagnosticDto],
    start_byte: usize,
    span_end_eff: usize,
    acc: &mut (Option<DiagnosticSeverityDto>, usize),
) {
    for d in slice {
        let overlaps = d.span.start_byte < span_end_eff && diag_end_eff(d.span) > start_byte;
        if overlaps {
            acc.1 = acc.1.saturating_add(1);
            acc.0 = Some(match acc.0 {
                Some(prev) if prev <= d.severity => prev,
                _ => d.severity,
            });
        }
    }
}

#[derive(Clone, Copy)]
struct SpanOverlapQuery {
    start_byte: usize,
    end_eff: usize,
    upper: usize,
    max_buckets: usize,
}

/// Precomputed `O(D)` bucketed max-end tree over start-sorted diagnostics enabling `O(log D + k)`
/// overlap queries even in the presence of wide file-spanning (`0..file_len`) diagnostics.
struct DiagnosticSpanIndex<'a> {
    diagnostics: &'a [IntelDiagnosticDto],
    max_end_tree: Vec<usize>,
    leaf_cap: usize,
    is_start_sorted: bool,
}

impl<'a> DiagnosticSpanIndex<'a> {
    fn new(diagnostics: &'a [IntelDiagnosticDto]) -> Self {
        let is_start_sorted = is_diags_start_sorted(diagnostics);
        if !is_start_sorted || diagnostics.len() <= DIAG_SPAN_BUCKET {
            return Self {
                diagnostics,
                max_end_tree: Vec::new(),
                leaf_cap: 0,
                is_start_sorted,
            };
        }
        let num_buckets = diagnostics.len().div_ceil(DIAG_SPAN_BUCKET);
        let Some(leaf_cap) = num_buckets.checked_next_power_of_two() else {
            return Self {
                diagnostics,
                max_end_tree: Vec::new(),
                leaf_cap: 0,
                is_start_sorted,
            };
        };
        let Some(tree_len) = leaf_cap.checked_mul(2) else {
            return Self {
                diagnostics,
                max_end_tree: Vec::new(),
                leaf_cap: 0,
                is_start_sorted,
            };
        };
        let mut max_end_tree = vec![0usize; tree_len];
        for b in 0..num_buckets {
            let start = b.saturating_mul(DIAG_SPAN_BUCKET);
            let end = start
                .saturating_add(DIAG_SPAN_BUCKET)
                .min(diagnostics.len());
            let bucket_max = diagnostics
                .get(start..end)
                .unwrap_or(&[])
                .iter()
                .map(|d| diag_end_eff(d.span))
                .max()
                .unwrap_or(0);
            if let Some(slot) = max_end_tree.get_mut(leaf_cap.saturating_add(b)) {
                *slot = bucket_max;
            }
        }
        for i in (1..leaf_cap).rev() {
            let left = max_end_tree.get(i.saturating_mul(2)).copied().unwrap_or(0);
            let right = max_end_tree
                .get(i.saturating_mul(2).saturating_add(1))
                .copied()
                .unwrap_or(0);
            if let Some(slot) = max_end_tree.get_mut(i) {
                *slot = left.max(right);
            }
        }
        Self {
            diagnostics,
            max_end_tree,
            leaf_cap,
            is_start_sorted,
        }
    }

    fn query(&self, span: SpanDto) -> (Option<DiagnosticSeverityDto>, usize) {
        if self.diagnostics.is_empty() {
            return (None, 0);
        }
        let span_end_eff = diag_end_eff(span);
        let mut acc = (None, 0usize);
        if !self.is_start_sorted {
            scan_diagnostics_slice(self.diagnostics, span.start_byte, span_end_eff, &mut acc);
            return acc;
        }
        let upper = self
            .diagnostics
            .partition_point(|d| d.span.start_byte < span_end_eff);
        if upper == 0 {
            return (None, 0);
        }
        if self.max_end_tree.is_empty() {
            scan_diagnostics_slice(
                self.diagnostics.get(..upper).unwrap_or(&[]),
                span.start_byte,
                span_end_eff,
                &mut acc,
            );
            return acc;
        }
        let query = SpanOverlapQuery {
            start_byte: span.start_byte,
            end_eff: span_end_eff,
            upper,
            max_buckets: upper.div_ceil(DIAG_SPAN_BUCKET),
        };
        self.query_node(1, 0, self.leaf_cap, query, &mut acc);
        acc
    }

    fn query_node(
        &self,
        node: usize,
        lo: usize,
        hi: usize,
        q: SpanOverlapQuery,
        acc: &mut (Option<DiagnosticSeverityDto>, usize),
    ) {
        if lo >= q.max_buckets {
            return;
        }
        if self.max_end_tree.get(node).copied().unwrap_or(0) <= q.start_byte {
            return;
        }
        if hi.saturating_sub(lo) <= 1 {
            let start_idx = lo.saturating_mul(DIAG_SPAN_BUCKET);
            let end_idx = start_idx.saturating_add(DIAG_SPAN_BUCKET).min(q.upper);
            scan_diagnostics_slice(
                self.diagnostics.get(start_idx..end_idx).unwrap_or(&[]),
                q.start_byte,
                q.end_eff,
                acc,
            );
            return;
        }
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        let left = node.saturating_mul(2);
        self.query_node(left, lo, mid, q, acc);
        if mid < q.max_buckets {
            self.query_node(left.saturating_add(1), mid, hi, q, acc);
        }
    }
}

/// Counts diagnostics overlapping `span` and returns the most severe level (`Error > Warning > Info`).
///
/// Uses `partition_point` on canonically start-sorted diagnostics so diagnostics starting at or
/// after `span.end_byte` are skipped in `O(log D)` while preserving exact overlap semantics for
/// wide enclosing diagnostics.
#[must_use]
pub fn diagnostics_for_span(
    span: SpanDto,
    diagnostics: &[IntelDiagnosticDto],
) -> (Option<DiagnosticSeverityDto>, usize) {
    if diagnostics.is_empty() {
        return (None, 0);
    }
    let span_end_eff = diag_end_eff(span);
    let upper = diagnostics.partition_point(|d| d.span.start_byte < span_end_eff);
    let mut acc = (None, 0usize);
    scan_diagnostics_slice(
        diagnostics.get(..upper).unwrap_or(&[]),
        span.start_byte,
        span_end_eff,
        &mut acc,
    );
    acc
}

// ============================================================================
// Private AST, Lexical & Levenshtein Helpers (Zero Clones, Zero Panics)
// ============================================================================

fn first_block_label<'a>(arena: &'a AstArena, block: &BlockNode) -> Option<&'a str> {
    arena
        .labels(block.labels)
        .first()
        .and_then(|l| arena.resolve(l.value))
}

fn find_string_attr<'a>(arena: &'a AstArena, block: &BlockNode, key: &str) -> Option<&'a str> {
    let attr = arena.find_attr(block, key)?;
    let expr = arena.get_expr(attr.value)?;
    if let ExprKind::String(sym) = expr.kind {
        arena.resolve(sym)
    } else {
        None
    }
}

fn find_bool_attr(arena: &AstArena, block: &BlockNode, key: &str) -> Option<bool> {
    let attr = arena.find_attr(block, key)?;
    let expr = arena.get_expr(attr.value)?;
    if let ExprKind::Bool(b) = expr.kind {
        Some(b)
    } else {
        None
    }
}

fn find_u8_attr(arena: &AstArena, block: &BlockNode, key: &str) -> Option<u8> {
    let attr = arena.find_attr(block, key)?;
    let expr = arena.get_expr(attr.value)?;
    if let ExprKind::Int { value, .. } = expr.kind {
        u8::try_from(value).ok()
    } else {
        None
    }
}

fn find_traversal_leaf_attr_str<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    key: &str,
) -> Option<&'a str> {
    let attr = arena.find_attr(block, key)?;
    traversal_leaf_str(arena, attr.value)
}

fn find_traversal_leaf_attr(arena: &AstArena, block: &BlockNode, key: &str) -> Option<String> {
    find_traversal_leaf_attr_str(arena, block, key).map(String::from)
}

fn find_traversal_full_attr(arena: &AstArena, block: &BlockNode, key: &str) -> Option<String> {
    let attr = arena.find_attr(block, key)?;
    traversal_full(arena, attr.value)
}

fn traversal_leaf_str(arena: &AstArena, expr_id: ExprId) -> Option<&str> {
    let expr = arena.get_expr(expr_id)?;
    match expr.kind {
        ExprKind::Traversal { ops, .. } => {
            let last = arena.traversal_ops(ops).last()?;
            if let TraversalOpKind::GetAttr(sym) = last.kind {
                arena.resolve(sym)
            } else {
                None
            }
        }
        ExprKind::String(sym) | ExprKind::Var(sym) => arena.resolve(sym),
        _ => None,
    }
}

fn traversal_full(arena: &AstArena, expr_id: ExprId) -> Option<String> {
    let expr = arena.get_expr(expr_id)?;
    match expr.kind {
        ExprKind::Traversal { root, ops } => {
            let root_expr = arena.get_expr(root)?;
            let ExprKind::Var(root_sym) = root_expr.kind else {
                return None;
            };
            let mut out = String::from(arena.resolve(root_sym)?);
            for op in arena.traversal_ops(ops) {
                if let TraversalOpKind::GetAttr(sym) = op.kind
                    && let Some(part) = arena.resolve(sym)
                {
                    out.push('.');
                    out.push_str(part);
                }
            }
            Some(out)
        }
        ExprKind::String(sym) | ExprKind::Var(sym) => arena.resolve(sym).map(String::from),
        _ => None,
    }
}

fn extract_use_params_hints_str<'a>(
    arena: &'a AstArena,
    use_block: &BlockNode,
) -> (Option<&'a str>, Option<&'a str>) {
    let mut chain: Option<&'a str> = None;
    let mut parent: Option<&'a str> = None;

    if let Some(params_attr) = arena.find_attr(use_block, "params")
        && let Some(expr) = arena.get_expr(params_attr.value)
        && let ExprKind::Object(entries) = expr.kind
    {
        for entry in arena.object_entries(entries) {
            if let ObjectKeyKind::Ident(sym) = entry.key
                && let Some(k) = arena.resolve(sym)
            {
                if k == "chain"
                    && let Some(v) = arena.get_expr(entry.value)
                    && let ExprKind::String(s) = v.kind
                {
                    chain = arena.resolve(s);
                } else if k == "parent" {
                    parent = traversal_leaf_str(arena, entry.value);
                }
            }
        }
    }

    if chain.is_none()
        && let Some(tpl) = find_string_attr(arena, use_block, "template")
    {
        if tpl.contains("_base") {
            chain = Some("base");
        } else if tpl.contains("_mainnet") {
            chain = Some("mainnet");
        } else if tpl.contains("_arbitrum") {
            chain = Some("arbitrum");
        } else if tpl.contains("_optimism") {
            chain = Some("optimism");
        }
    }

    (chain, parent)
}

fn extract_use_params_hints(
    arena: &AstArena,
    use_block: &BlockNode,
) -> (Option<String>, Option<String>) {
    let (chain, parent) = extract_use_params_hints_str(arena, use_block);
    (chain.map(String::from), parent.map(String::from))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TopBlocksOrder {
    SortedDisjoint,
    UnsortedOrOverlapping,
}

impl TopBlocksOrder {
    fn classify(arena: &AstArena) -> Self {
        let mut prev_end: Option<u32> = None;
        for &id in &arena.top_blocks {
            let Some(block) = arena.get_block(id) else {
                return Self::UnsortedOrOverlapping;
            };
            if block.span.start > block.span.end {
                return Self::UnsortedOrOverlapping;
            }
            if let Some(pe) = prev_end
                && pe > block.span.start
            {
                return Self::UnsortedOrOverlapping;
            }
            prev_end = Some(block.span.end);
        }
        Self::SortedDisjoint
    }
}

fn find_enclosing_block(arena: &AstArena, byte_offset: usize) -> Option<&BlockNode> {
    find_enclosing_block_with_order(arena, byte_offset, TopBlocksOrder::classify(arena))
}

fn find_enclosing_block_with_order(
    arena: &AstArena,
    byte_offset: usize,
    order: TopBlocksOrder,
) -> Option<&BlockNode> {
    let off = u32::try_from(byte_offset).unwrap_or(u32::MAX);
    match order {
        TopBlocksOrder::SortedDisjoint => {
            let idx = arena
                .top_blocks
                .partition_point(|&id| arena.get_block(id).is_some_and(|b| b.span.start <= off));
            let candidate_id = *arena.top_blocks.get(idx.checked_sub(1)?)?;
            let block = arena.get_block(candidate_id)?;
            if block.span.start <= off && off <= block.span.end {
                return Some(find_enclosing_child(arena, block, off).unwrap_or(block));
            }
            None
        }
        TopBlocksOrder::UnsortedOrOverlapping => find_enclosing_block_linear(arena, off),
    }
}

fn find_enclosing_block_linear(arena: &AstArena, off: u32) -> Option<&BlockNode> {
    let mut best: Option<&BlockNode> = None;
    for block in arena.blocks(&arena.top_blocks) {
        if block.span.start <= off && off <= block.span.end {
            best = Some(block);
            if let Some(inner) = find_enclosing_child(arena, block, off) {
                best = Some(inner);
            }
        }
    }
    best
}

fn find_enclosing_child<'a>(
    arena: &'a AstArena,
    parent: &BlockNode,
    off: u32,
) -> Option<&'a BlockNode> {
    find_enclosing_child_bounded(arena, parent, off, 0)
}

fn find_enclosing_child_bounded<'a>(
    arena: &'a AstArena,
    parent: &BlockNode,
    off: u32,
    depth: usize,
) -> Option<&'a BlockNode> {
    if depth >= MAX_INTEL_AST_DEPTH {
        return None;
    }
    let next_depth = depth.saturating_add(1);
    for child in arena.blocks(arena.child_blocks(parent.blocks)) {
        if child.span.start <= off && off <= child.span.end {
            return Some(
                find_enclosing_child_bounded(arena, child, off, next_depth).unwrap_or(child),
            );
        }
    }
    None
}

const fn find_enclosing_block_lexical(_prefix: &str) -> Option<&BlockNode> {
    None
}

fn find_enclosing_block_kind(
    arena: &AstArena,
    prefix: &str,
    cursor_byte: usize,
) -> Option<BlockKind> {
    if let Some(block) = find_enclosing_block(arena, cursor_byte) {
        return Some(block.kind);
    }
    // Lexical fallback: scan backwards for the nearest unclosed block header keyword.
    let mut depth = 0isize;
    for line in prefix.lines().rev() {
        let trimmed = line.trim();
        for ch in trimmed.chars().rev() {
            if ch == '}' {
                depth = depth.saturating_add(1);
            } else if ch == '{' {
                depth = depth.saturating_sub(1);
            }
        }
        if depth < 0 {
            let first_word = trimmed.split_whitespace().next()?;
            if let Some(kind) = BlockKind::resolve_known(first_word, None) {
                return Some(kind);
            }
        }
    }
    None
}

fn find_enclosing_use_params<'a>(
    source: &str,
    cursor_byte: usize,
    arena: &'a AstArena,
) -> Option<&'a BlockNode> {
    let off = u32::try_from(cursor_byte).unwrap_or(u32::MAX);
    for block in arena.blocks(&arena.top_blocks) {
        if block.kind != BlockKind::Use {
            continue;
        }
        if block.span.start <= off && off <= block.span.end {
            if let Some(params_attr) = arena.find_attr(block, "params")
                && let Some(expr) = arena.get_expr(params_attr.value)
                && expr.span.start <= off
                && off <= expr.span.end
            {
                return Some(block);
            }
            for child in arena.blocks(arena.child_blocks(block.blocks)) {
                if child.kind == BlockKind::Params
                    && child.span.start <= off
                    && off <= child.span.end
                {
                    return Some(block);
                }
            }
            // Also check lexically if `params = {` is unclosed right before cursor.
            let slice = source
                .get(usize::try_from(block.span.start).unwrap_or(0)..cursor_byte)
                .unwrap_or("");
            if slice.contains("params") && compute_brace_depth(slice) >= 2 {
                return Some(block);
            }
        }
    }
    None
}

fn existing_attr_keys(arena: &AstArena, block: &BlockNode) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for &aid in arena.child_attrs(block.attrs) {
        if let Some(attr) = arena.get_attr(aid)
            && let Some(k) = arena.resolve(attr.key)
        {
            keys.insert(String::from(k));
        }
    }
    keys
}

fn resolve_template_params<'a>(
    tpl_ref: &str,
    syms: &'a DocumentSymbols,
    catalog: Option<&'a ProtocolCatalogIndex>,
) -> Option<&'a BTreeSet<String>> {
    if let Some(local) = syms.templates.get(tpl_ref) {
        return Some(&local.params);
    }
    let (alias, rest) = tpl_ref.split_once('.')?;
    let src = syms.modules.get(alias)?.source.as_deref()?;
    Some(&catalog?.resolve_template(src, rest)?.params)
}

fn resolve_contract_abi<'a>(
    alias: &str,
    syms: &DocumentSymbols,
    catalog: Option<&ProtocolCatalogIndex>,
    registry: &'a ContractRegistry,
) -> Option<&'a alloy_json_abi::JsonAbi> {
    if let Some(local) = syms.contracts.get(alias)
        && let Some(rref) = local.registry_ref.as_deref()
        && let Ok(cid) = hpm_domain::ContractId::new(rref)
        && let Some(abi) = registry.contract_abi_ref(&cid)
    {
        return Some(abi);
    }
    if let Some(cat) = catalog {
        for m in syms.modules.values() {
            if let Some(src) = m.source.as_deref()
                && let Some(info) = cat.get_module(src)
                && let Some(c) = info.contracts.iter().find(|c| c.alias == alias)
                && let Some(rref) = c.registry_ref.as_deref()
                && let Ok(cid) = hpm_domain::ContractId::new(rref)
                && let Some(abi) = registry.contract_abi_ref(&cid)
            {
                return Some(abi);
            }
        }
    }
    if let Ok(cid) = hpm_domain::ContractId::new(alias)
        && let Some(abi) = registry.contract_abi_ref(&cid)
    {
        return Some(abi);
    }
    None
}

fn format_abi_signature(func: &Function) -> String {
    let mut out = String::from(func.name.as_str());
    out.push('(');
    for (idx, param) in func.inputs.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(param.ty.as_str());
        if !param.name.is_empty() {
            out.push(' ');
            out.push_str(param.name.as_str());
        }
    }
    out.push(')');
    if !func.outputs.is_empty() {
        out.push_str(" -> ");
        if func.outputs.len() > 1 {
            out.push('(');
        }
        for (idx, param) in func.outputs.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            out.push_str(param.ty.as_str());
        }
        if func.outputs.len() > 1 {
            out.push(')');
        }
    }
    out
}

const fn format_state_mutability(sm: alloy_json_abi::StateMutability) -> &'static str {
    match sm {
        alloy_json_abi::StateMutability::Pure => "pure",
        alloy_json_abi::StateMutability::View => "view",
        alloy_json_abi::StateMutability::NonPayable => "nonpayable",
        alloy_json_abi::StateMutability::Payable => "payable",
    }
}

fn format_param_list(params: &BTreeSet<String>) -> String {
    if params.is_empty() {
        return String::from("no params");
    }
    let mut out = String::new();
    for (idx, p) in params.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{p}");
    }
    out
}

fn block_schema_summary(keyword: &str) -> Option<&'static str> {
    BLOCK_SCHEMAS
        .iter()
        .find(|s| s.kind == keyword)
        .map(|s| s.summary)
}

fn is_offset_in_comment(source: &str, byte_offset: usize) -> bool {
    let safe = source.floor_char_boundary(byte_offset.min(source.len()));
    let line_start = source
        .get(..safe)
        .and_then(|s| s.rfind('\n').map(|i| i.saturating_add(1)))
        .unwrap_or(0);
    let line_before = source.get(line_start..safe).unwrap_or("");
    is_inside_comment(line_before)
}

fn is_inside_comment(line_before: &str) -> bool {
    let mut in_string = false;
    let mut escaped = false;
    for ch in line_before.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        } else if ch == '#' {
            return true;
        }
    }
    false
}

fn detect_namespace_call_prefix(
    line_start: usize,
    line_before: &str,
) -> Option<(&str, &str, usize)> {
    let (method_prefix, method_start_rel) = trailing_ident_rel(line_before);
    let before_method = line_before.get(..method_start_rel)?;
    let before_colons = before_method.strip_suffix("::")?;
    let (alias, _) = trailing_ident_rel(before_colons);
    if alias.is_empty() {
        return None;
    }
    Some((
        alias,
        method_prefix,
        line_start.saturating_add(method_start_rel),
    ))
}

fn detect_member_access_prefix(
    line_start: usize,
    line_before: &str,
) -> Option<(&str, &str, usize)> {
    let (member_prefix, member_start_rel) = trailing_ident_rel(line_before);
    let before_member = line_before.get(..member_start_rel)?;
    let before_dot = before_member.strip_suffix('.')?;
    let (root, _) = trailing_ident_rel(before_dot);
    if root.is_empty() {
        return None;
    }
    Some((
        root,
        member_prefix,
        line_start.saturating_add(member_start_rel),
    ))
}

fn detect_string_attr_context(line_start: usize, line_before: &str) -> Option<(&str, usize, &str)> {
    // Check if an unclosed double quote is active on `line_before`.
    let mut open_quote_rel: Option<usize> = None;
    let mut escaped = false;
    for (idx, ch) in line_before.char_indices() {
        if open_quote_rel.is_some() {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                open_quote_rel = None;
            }
        } else if ch == '"' {
            open_quote_rel = Some(idx);
        }
    }
    let q_rel = open_quote_rel?;
    let content_start_rel = q_rel.saturating_add(1);
    let content = line_before.get(content_start_rel..)?;
    let before_quote = line_before.get(..q_rel)?;
    let attr_key = extract_lhs_attr_key(before_quote)?;
    Some((
        content,
        line_start.saturating_add(content_start_rel),
        attr_key,
    ))
}

fn rhs_expects_expr_completion(line_before: &str, eq_idx: usize, word_prefix: &str) -> bool {
    if !word_prefix.is_empty() {
        // Do not suggest identifiers/builtins while typing a numeric literal (e.g. `1000000`).
        return !word_prefix
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_digit());
    }
    let rhs_trimmed = line_before
        .get(eq_idx.saturating_add(1)..)
        .unwrap_or("")
        .trim_end();
    if rhs_trimmed.is_empty() {
        return true;
    }
    // Only suggest a new expression after an open delimiter, separator, or operator —
    // never after a completed literal/expression ending in `"`, `)`, `]`, `}`, or an ident.
    rhs_trimmed.chars().last().is_some_and(|ch| {
        matches!(
            ch,
            '(' | '['
                | '{'
                | ','
                | '+'
                | '-'
                | '*'
                | '/'
                | '%'
                | '&'
                | '|'
                | '!'
                | '?'
                | ':'
                | '<'
                | '>'
        )
    })
}

fn extract_lhs_attr_key(slice: &str) -> Option<&str> {
    let eq_idx = slice.rfind('=')?;
    let lhs = slice.get(..eq_idx)?.trim();
    let key = lhs
        .rsplit(|c: char| !is_ident_char(c))
        .next()
        .filter(|s| !s.is_empty())?;
    Some(key)
}

fn trailing_ident_rel(slice: &str) -> (&str, usize) {
    let mut start = slice.len();
    for (idx, ch) in slice.char_indices().rev() {
        if is_ident_char(ch) {
            start = idx;
        } else {
            break;
        }
    }
    (slice.get(start..).unwrap_or(""), start)
}

fn trailing_ident_prefix(line_start: usize, line_before: &str) -> (&str, usize) {
    let (word, rel) = trailing_ident_rel(line_before);
    (word, line_start.saturating_add(rel))
}

fn compute_brace_depth(text: &str) -> usize {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_comment = false;
    for ch in text.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '#' => in_comment = true,
            '"' => in_string = true,
            '{' => depth = depth.saturating_add(1),
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth
}

const fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

const fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == ':'
}

fn token_under_cursor(source: &str, cursor_byte: usize) -> Option<(&str, usize, usize)> {
    if source.is_empty() {
        return None;
    }
    let safe = source.floor_char_boundary(cursor_byte.min(source.len()));
    let probe = if safe == source.len() && safe > 0 {
        source.floor_char_boundary(safe.saturating_sub(1))
    } else if source
        .get(safe..)
        .and_then(|s| s.chars().next())
        .is_some_and(is_token_char)
    {
        safe
    } else if safe > 0 {
        let prev = source.floor_char_boundary(safe.saturating_sub(1));
        if source
            .get(prev..)
            .and_then(|s| s.chars().next())
            .is_some_and(is_token_char)
        {
            prev
        } else {
            return None;
        }
    } else {
        return None;
    };

    let mut start = probe;
    for (idx, ch) in source.get(..probe).unwrap_or("").char_indices().rev() {
        if is_token_char(ch) {
            start = idx;
        } else {
            break;
        }
    }
    let mut end = probe;
    for (rel, ch) in source.get(probe..).unwrap_or("").char_indices() {
        if is_token_char(ch) {
            end = probe.saturating_add(rel).saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    let tok = source.get(start..end)?;
    if tok.is_empty() {
        None
    } else {
        Some((tok, start, end))
    }
}

fn quoted_string_under_cursor(source: &str, cursor_byte: usize) -> Option<(&str, usize, usize)> {
    let safe = source.floor_char_boundary(cursor_byte.min(source.len()));
    let line_start = source
        .get(..safe)
        .and_then(|s| s.rfind('\n').map(|i| i.saturating_add(1)))
        .unwrap_or(0);
    let line_end = source
        .get(safe..)
        .and_then(|s| s.find('\n').map(|rel| safe.saturating_add(rel)))
        .unwrap_or(source.len());
    let line = source.get(line_start..line_end)?;
    let rel_cursor = safe.saturating_sub(line_start);

    let mut open: Option<usize> = None;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if let Some(q_start) = open {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                if rel_cursor >= q_start && rel_cursor <= idx {
                    let inner = line.get(q_start.saturating_add(1)..idx)?;
                    return Some((
                        inner,
                        line_start.saturating_add(q_start),
                        line_start.saturating_add(idx).saturating_add(1),
                    ));
                }
                open = None;
            }
        } else if ch == '"' {
            open = Some(idx);
        } else if ch == '#' {
            break;
        }
    }
    None
}

fn closest_match<'a>(
    needle: &str,
    candidates: &[&'a str],
    max_dist: usize,
) -> Option<(&'a str, usize)> {
    closest_match_iter(needle, candidates.iter().copied(), max_dist)
}

const fn matchable_needle(needle: &str) -> bool {
    !needle.is_empty() && needle.len() <= 64
}

fn closest_match_iter<'a, I>(
    needle: &str,
    candidates: I,
    max_dist: usize,
) -> Option<(&'a str, usize)>
where
    I: IntoIterator<Item = &'a str>,
{
    if !matchable_needle(needle) || max_dist == 0 {
        return None;
    }
    if needle.is_ascii() {
        closest_match_ascii_iter(needle, candidates, max_dist)
    } else {
        closest_match_unicode_iter(needle, candidates, max_dist)
    }
}

/// Fast ASCII candidate matcher using an `O(L)` edit-distance-1 check when `current_limit == 1`
/// and Myers' 1999 64-bit bit-parallel Levenshtein algorithm for `1 <= len <= 64`.
fn closest_match_ascii_iter<'a, I>(
    needle: &str,
    candidates: I,
    max_dist: usize,
) -> Option<(&'a str, usize)>
where
    I: IntoIterator<Item = &'a str>,
{
    let needle_bytes = needle.as_bytes();
    let m = needle_bytes.len();
    let mut peq = [0u64; 128];
    if max_dist > 1 {
        for (i, &b) in needle_bytes.iter().enumerate() {
            if let Some(slot) = peq.get_mut(usize::from(b)) {
                *slot |= 1u64 << i;
            }
        }
    }

    let mut best: Option<(&'a str, usize)> = None;
    let mut current_limit = max_dist;

    for cand in candidates {
        if cand == needle || cand.len() > 64 {
            continue;
        }
        let dist = if cand.is_ascii() {
            let cand_bytes = cand.as_bytes();
            let n = cand_bytes.len();
            if m.abs_diff(n) > current_limit {
                continue;
            }
            if current_limit == 1 {
                is_edit_dist_one_bytes(needle_bytes, cand_bytes).then_some(1)
            } else {
                myers_64_ascii(&peq, m, cand_bytes, current_limit)
            }
        } else {
            levenshtein_utf8_str_bounded(needle, cand, current_limit)
        };

        if let Some(d) = dist {
            best = Some((cand, d));
            if d <= 1 {
                // `cand != needle` implies `d >= 1`, so distance 1 is optimal and preserves
                // first-candidate tie-breaking.
                break;
            }
            current_limit = d.saturating_sub(1);
        }
    }
    best
}

fn closest_match_unicode_iter<'a, I>(
    needle: &str,
    candidates: I,
    max_dist: usize,
) -> Option<(&'a str, usize)>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut a_buf = ['\0'; 64];
    let mut m = 0usize;
    for ch in needle.chars() {
        let slot = a_buf.get_mut(m)?;
        *slot = ch;
        m = m.saturating_add(1);
    }
    let a_chars = a_buf.get(..m)?;

    let mut b_buf = ['\0'; 64];
    let mut prev = [0usize; 65];
    let mut curr = [0usize; 65];
    let mut best: Option<(&'a str, usize)> = None;
    let mut current_limit = max_dist;

    for cand in candidates {
        if cand == needle || cand.len() > 64 {
            continue;
        }
        let mut n = 0usize;
        let mut fits = true;
        for ch in cand.chars() {
            if let Some(slot) = b_buf.get_mut(n) {
                *slot = ch;
                n = n.saturating_add(1);
            } else {
                fits = false;
                break;
            }
        }
        if !fits || m.abs_diff(n) > current_limit {
            continue;
        }
        let Some(b_chars) = b_buf.get(..n) else {
            continue;
        };
        if let Some(d) = levenshtein_bounded(a_chars, b_chars, current_limit, &mut prev, &mut curr)
        {
            best = Some((cand, d));
            if d <= 1 {
                break;
            }
            current_limit = d.saturating_sub(1);
        }
    }
    best
}

/// Cold fallback for comparing an ASCII needle (`len <= 64`) against a non-ASCII UTF-8 candidate.
#[cold]
fn levenshtein_utf8_str_bounded(needle: &str, cand: &str, limit: usize) -> Option<usize> {
    let mut a_buf = ['\0'; 64];
    let mut m = 0usize;
    for ch in needle.chars() {
        let slot = a_buf.get_mut(m)?;
        *slot = ch;
        m = m.saturating_add(1);
    }
    let mut b_buf = ['\0'; 64];
    let mut n = 0usize;
    for ch in cand.chars() {
        let slot = b_buf.get_mut(n)?;
        *slot = ch;
        n = n.saturating_add(1);
    }
    if m.abs_diff(n) > limit {
        return None;
    }
    let mut prev = [0usize; 65];
    let mut curr = [0usize; 65];
    levenshtein_bounded(
        a_buf.get(..m)?,
        b_buf.get(..n)?,
        limit,
        &mut prev,
        &mut curr,
    )
}

/// Returns `true` iff the exact Levenshtein edit distance between ASCII slices `a` and `b` is `1`.
#[inline]
fn is_edit_dist_one_bytes(a: &[u8], b: &[u8]) -> bool {
    let m = a.len();
    let n = b.len();
    if m.abs_diff(n) > 1 {
        return false;
    }
    let common = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    if common == m && common == n {
        return false;
    }
    match m.cmp(&n) {
        core::cmp::Ordering::Equal => {
            let next = common.saturating_add(1);
            a.get(next..) == b.get(next..)
        }
        core::cmp::Ordering::Less => a.get(common..) == b.get(common.saturating_add(1)..),
        core::cmp::Ordering::Greater => a.get(common.saturating_add(1)..) == b.get(common..),
    }
}

/// Branchless Myers 64-bit bit-parallel Levenshtein distance for ASCII strings (`1 <= m <= 64`).
///
/// Returns `Some(d)` iff `d <= limit`.
#[inline]
fn myers_64_ascii(peq: &[u64; 128], m: usize, cand: &[u8], limit: usize) -> Option<usize> {
    let high_bit = 1u64 << m.saturating_sub(1);
    let mut pv = u64::MAX;
    let mut mv = 0u64;
    let mut score = m;

    for &b in cand {
        let eq = peq.get(usize::from(b)).copied().unwrap_or(0);
        let xv = eq | mv;
        let xh = ((eq & pv).wrapping_add(pv) ^ pv) | eq;
        let mut ph = mv | !(xh | pv);
        let mut mh = pv & xh;
        score = score
            .saturating_add(usize::from((ph & high_bit) != 0))
            .saturating_sub(usize::from((mh & high_bit) != 0));
        ph = (ph << 1) | 1;
        mh <<= 1;
        pv = mh | !(xv | ph);
        mv = ph & xv;
    }

    (score <= limit).then_some(score)
}

/// Stack-allocated banded Levenshtein edit distance returning `Some(d)` iff `d <= limit`.
fn levenshtein_bounded(
    a_chars: &[char],
    b_chars: &[char],
    limit: usize,
    prev: &mut [usize; 65],
    curr: &mut [usize; 65],
) -> Option<usize> {
    let m = a_chars.len();
    let n = b_chars.len();
    if m.abs_diff(n) > limit {
        return None;
    }
    if m == 0 {
        return (n <= limit).then_some(n);
    }
    if n == 0 {
        return (m <= limit).then_some(m);
    }
    let inf = limit.saturating_add(1);
    let mut prev_row: &mut [usize; 65] = prev;
    let mut curr_row: &mut [usize; 65] = curr;
    for (j, slot) in prev_row.iter_mut().take(n.saturating_add(1)).enumerate() {
        *slot = j;
    }

    for (i, &ac) in a_chars.iter().enumerate() {
        let row = i.saturating_add(1);
        let j_lo = i.saturating_sub(limit);
        let j_hi = i.saturating_add(limit).saturating_add(1).min(n);

        if j_lo == 0 {
            if let Some(c0) = curr_row.first_mut() {
                *c0 = row;
            }
        } else if let Some(slot) = curr_row.get_mut(j_lo) {
            *slot = inf;
        }
        if j_hi < n
            && let Some(slot) = curr_row.get_mut(j_hi.saturating_add(1))
        {
            *slot = inf;
        }

        let mut row_min = if j_lo == 0 { row } else { inf };
        for (offset, &bc) in b_chars.get(j_lo..j_hi).unwrap_or(&[]).iter().enumerate() {
            let j = j_lo.saturating_add(offset);
            let j_next = j.saturating_add(1);
            let cost = usize::from(ac != bc);
            let del = prev_row
                .get(j_next)
                .copied()
                .unwrap_or(inf)
                .saturating_add(1);
            let ins = curr_row.get(j).copied().unwrap_or(inf).saturating_add(1);
            let sub = prev_row.get(j).copied().unwrap_or(inf).saturating_add(cost);
            let cell = del.min(ins).min(sub);
            if let Some(slot) = curr_row.get_mut(j_next) {
                *slot = cell;
            }
            if cell < row_min {
                row_min = cell;
            }
        }
        if row_min > limit {
            return None;
        }
        (prev_row, curr_row) = (curr_row, prev_row);
    }

    let dist = prev_row.get(n).copied().unwrap_or(inf);
    (dist <= limit).then_some(dist)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{CompileMode, CompileOptions, ModuleResolutionPolicy, compile_str};

    #[test]
    fn ascii_ci_matchers_match_naive_to_ascii_lowercase_across_boundaries() {
        let candidates = [
            "",
            "a",
            "A",
            "asset",
            "Asset_USDC",
            "AAVE_v3_Pool",
            "héllo",
            "HÉLLO",
            "🚀usdc",
            "a.b",
            "position.long_name_123",
        ];
        let prefixes = [
            "",
            "a",
            "A",
            "ass",
            "ASS",
            "asset",
            "ASSET.",
            "asset.",
            "asset_",
            "asset.usdc",
            "ASSET.USDC",
            "aave",
            "V3",
            "pool",
            "h",
            "H",
            "hé",
            "HÉ",
            "hÉ",
            "🚀",
            "🚀US",
            "too_long_prefix_exceeding_everything_here",
        ];

        for &cand in &candidates {
            let cand_lower = cand.to_ascii_lowercase();
            for &pref in &prefixes {
                let pref_lower = pref.to_ascii_lowercase();
                assert_eq!(
                    starts_with_ascii_ci(cand, pref),
                    cand_lower.starts_with(pref_lower.as_str()),
                    "starts_with_ascii_ci mismatch for cand={cand:?}, pref={pref:?}"
                );
                assert_eq!(
                    contains_ascii_ci(cand, pref),
                    cand_lower.contains(pref_lower.as_str()),
                    "contains_ascii_ci mismatch for cand={cand:?}, pref={pref:?}"
                );
            }
        }

        let namespaces = ["", "asset", "position", "var", "locals", "Éx"];
        let names = ["", "usdc", "WETH_Base", "é_tok", "🚀x", "a.b"];
        let dotted_prefixes = [
            "",
            "a",
            "AS",
            "asset",
            "ASSET",
            "asset.",
            "ASSET.",
            "asset_",
            "asset.u",
            "ASSET.USDC",
            "asset.usdc_extra",
            "position.weth",
            "POSITION.WETH_BASE",
            "var.",
            "locals.é",
            "ÉX.🚀X",
            "éx.🚀x",
            ".",
            ".usdc",
            ".a.b",
        ];
        for &ns in &namespaces {
            for &name in &names {
                let full_lower = format!("{ns}.{name}").to_ascii_lowercase();
                for &pref in &dotted_prefixes {
                    let pref_lower = pref.to_ascii_lowercase();
                    assert_eq!(
                        starts_with_dotted_ascii_ci(ns, name, pref),
                        full_lower.starts_with(pref_lower.as_str()),
                        "starts_with_dotted_ascii_ci mismatch for ns={ns:?}, name={name:?}, pref={pref:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn intel_eip55_cache_matches_to_checksum_across_hits_evictions_and_collisions() {
        // Exercise > 2x cache capacity (1,200 distinct addresses) to force hits, slot collisions,
        // and evictions across every byte of the 20-byte address.
        let mut addrs = Vec::with_capacity(1_200);
        let mut state: u64 = 0x517c_c1b7_2722_0a95;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        for i in 0u32..1_200 {
            let mut raw = [0u8; 20];
            if i == 0 {
                // Zero address
            } else if i == 1 {
                raw = [0xff; 20];
            } else if i < 600 {
                // Sequential addresses differing only in trailing bytes
                let bytes = i.to_be_bytes();
                if let Some(tail) = raw.get_mut(16..20) {
                    tail.copy_from_slice(&bytes);
                }
            } else {
                let a = next_u64().to_le_bytes();
                let b = next_u64().to_le_bytes();
                let c = next_u64().to_le_bytes();
                if let Some(p0) = raw.get_mut(0..8) {
                    p0.copy_from_slice(&a);
                }
                if let Some(p1) = raw.get_mut(8..16) {
                    p1.copy_from_slice(&b);
                }
                if let Some(p2) = raw.get_mut(16..20)
                    && let Some(c4) = c.get(0..4)
                {
                    p2.copy_from_slice(c4);
                }
            }
            addrs.push(alloy_primitives::Address::from(raw));
        }

        // First pass: cold misses + evictions.
        for &addr in &addrs {
            let cached = format_intel_eip55_cached(addr);
            let expected = addr.to_checksum(None);
            assert_eq!(
                std::str::from_utf8(&cached).unwrap(),
                expected,
                "EIP-55 cache cold/eviction mismatch for {addr:?}"
            );
        }
        // Second pass in reverse + immediate re-reads to test warm hits and re-evictions.
        for &addr in addrs.iter().rev() {
            let first = format_intel_eip55_cached(addr);
            let second = format_intel_eip55_cached(addr);
            let expected = addr.to_checksum(None);
            assert_eq!(first, second, "repeated EIP-55 cache hit must be identical");
            assert_eq!(
                std::str::from_utf8(&second).unwrap(),
                expected,
                "EIP-55 cache warm-hit mismatch for {addr:?}"
            );
        }
    }

    #[test]
    fn completion_blake3_parity_on_registry_workload() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let reg = ContractRegistry::load_from_dir(&dir).unwrap();

        let reg_src = "contract \"c\" {\n  registry_ref = \"AAVE\"\n}\n";
        let reg_mapper = Utf16Mapper::new(reg_src);
        let reg_pos = reg_src.find("AAVE").unwrap() + 4;
        let reg_u16 = reg_mapper.byte_to_utf16(reg_pos);
        let reg_arena = parse_best_effort(reg_src, Some(reg_pos));
        let reg_syms = DocumentSymbols::from_arena(&reg_arena);
        let cold = complete_at_cursor_with_arena(
            reg_src,
            reg_u16,
            &reg_mapper,
            &reg_arena,
            &reg_syms,
            None,
            Some(&reg),
        );
        let warm = complete_at_cursor_with_arena(
            reg_src,
            reg_u16,
            &reg_mapper,
            &reg_arena,
            &reg_syms,
            None,
            Some(&reg),
        );
        assert!(!cold.items.is_empty(), "expected AAVE registry matches");
        assert_eq!(
            blake3::hash(&serde_json::to_vec(&cold).unwrap()),
            blake3::hash(&serde_json::to_vec(&warm).unwrap()),
            "cold and warm registry completion responses must have identical BLAKE3 digests"
        );
        for item in &warm.items {
            assert!(
                item.label.to_ascii_lowercase().contains("aave"),
                "unexpected non-matching registry label {}",
                item.label
            );
        }
    }

    #[test]
    fn local_completion_limits_preserve_order_metadata_and_utf16_replacement() {
        let mut source = String::from("# café 🚀\n");
        for i in (0..36).rev() {
            for kind in [
                "asset", "position", "input", "module", "read", "call", "use", "template",
            ] {
                writeln!(source, "{kind} \"Entry_{i:02}\" {{}}").unwrap();
            }
            writeln!(source, "contract \"Vault_{i:02}\" {{}}").unwrap();
        }
        source.push_str("locals {\n");
        for i in 0..36 {
            writeln!(source, "  Entry_{i:02} = {i}").unwrap();
        }
        source.push_str("}\ntemplate \"example\" {\n  params {\n");
        for i in 0..36 {
            writeln!(source, "    arg_{i:02} = {i}").unwrap();
        }
        source.push_str("  }\n}\nuse \"example\" {\n  template = \"example\"\n  params = {\n    arg_00 = 0\n    \n  }\n}\n");
        let mut cursors = vec![(source.find("    \n").unwrap() + 4, 35)];
        source.push_str("call \"test\" {\n");
        for root in [
            "asset", "position", "module", "var", "locals", "read", "action", "use",
        ] {
            write!(source, "  value_{root} = {root}.eNtRy_").unwrap();
            cursors.push((source.len(), 36));
            source.push('3');
            cursors.push((source.len(), 6));
            source.push_str("5\n");
        }
        for (line, matches) in [
            ("  call = VAULT_", 36),
            ("  template = \"entry_", 36),
            ("  parent = Entry_", 72),
            ("  native = tr", 1),
            ("  chain = \"", 4),
            ("  # no suggestions", 0),
        ] {
            source.push_str(line);
            cursors.push((source.len(), matches));
            if line.contains('"') {
                source.push('"');
            }
            source.push('\n');
        }
        source.push_str("}\n");
        let mapper = Utf16Mapper::new(&source);
        let arena = parse_best_effort(&source, None);
        let syms = DocumentSymbols::from_arena(&arena);
        for (byte, matches) in cursors {
            let cursor = mapper.byte_to_utf16(byte);
            let mut full =
                complete_at_cursor_with_arena(&source, cursor, &mapper, &arena, &syms, None, None);
            assert_eq!(full.items.len(), matches, "fixture at byte {byte}");
            for limit in [33, 32, 31, 1, 0] {
                full.items.truncate(limit);
                let bounded =
                    complete_local_at_cursor_with_limit(cursor, &mapper, &arena, &syms, limit);
                assert_eq!(bounded, full, "byte={byte}, limit={limit}");
            }
        }
    }

    #[test]
    fn completion_parity_on_large_symbol_workload() {
        let mut big = String::new();
        for i in 0..250 {
            let _ = writeln!(big, "asset \"Tok_{i:03}\" {{\n  chain = \"base\"\n}}");
        }
        for i in 0..250 {
            let _ = writeln!(big, "position \"Pos_{i:03}\" {{\n  chain = \"base\"\n}}");
        }
        for i in 0..100 {
            let _ = writeln!(big, "input \"Inp_{i:03}\" {{\n  type = \"amount\"\n}}");
        }
        big.push_str("locals {\n");
        for i in 0..100 {
            let _ = writeln!(big, "  Loc_{i:03} = 1");
        }
        big.push_str("}\nportfolio \"p\" {\n  base_currency = asset.TOK_04\n}\n");
        let big_mapper = Utf16Mapper::new(&big);
        let big_pos = big.find("asset.TOK_04").unwrap() + "asset.TOK_04".len();
        let big_u16 = big_mapper.byte_to_utf16(big_pos);
        let big_arena = parse_best_effort(&big, Some(big_pos));
        let big_syms = DocumentSymbols::from_arena(&big_arena);
        let resp = complete_at_cursor_with_arena(
            &big,
            big_u16,
            &big_mapper,
            &big_arena,
            &big_syms,
            None,
            None,
        );
        assert_eq!(
            resp.items.len(),
            10,
            "expected exactly Tok_040..=Tok_049 via case-insensitive member prefix, got {}",
            resp.items.len()
        );
        assert_eq!(
            resp.items.first().map(|i| i.label.as_str()),
            Some("Tok_040"),
            "member access completion should preserve original symbol casing"
        );

        let big_expr = big.replace("asset.TOK_04", "TOK_04");
        let expr_mapper = Utf16Mapper::new(&big_expr);
        let expr_pos = big_expr.find("TOK_04").unwrap() + "TOK_04".len();
        let expr_u16 = expr_mapper.byte_to_utf16(expr_pos);
        let expr_arena = parse_best_effort(&big_expr, Some(expr_pos));
        let expr_syms = DocumentSymbols::from_arena(&expr_arena);
        let expr_resp = complete_at_cursor_with_arena(
            &big_expr,
            expr_u16,
            &expr_mapper,
            &expr_arena,
            &expr_syms,
            None,
            None,
        );
        assert_eq!(
            expr_resp.items.len(),
            10,
            "expected exactly asset.Tok_040..=asset.Tok_049 in expr completion, got {}",
            expr_resp.items.len()
        );
        assert_eq!(
            expr_resp.items.first().map(|i| i.label.as_str()),
            Some("asset.Tok_040"),
            "expr completion should preserve dotted label"
        );
    }

    #[test]
    fn utf16_mapper_handles_ellipsis_emoji_and_crlf() {
        // U+2026 `…` is 3 UTF-8 bytes, 1 UTF-16 code unit; U+1F600 is 4 UTF-8 bytes, 2 UTF-16 units.
        let src = "a\r\n# owner = \"0x…\"\r\n# 😀x";
        let mapper = Utf16Mapper::new(src);

        let ellipsis_byte = src.find('…').unwrap();
        let after_ellipsis_byte = ellipsis_byte + '…'.len_utf8();
        let start_u16 = mapper.byte_to_utf16(ellipsis_byte);
        let end_u16 = mapper.byte_to_utf16(after_ellipsis_byte);
        assert_eq!(end_u16 - start_u16, 1, "U+2026 must be 1 UTF-16 unit");
        assert_eq!(mapper.utf16_to_byte(start_u16), ellipsis_byte);
        assert_eq!(mapper.utf16_to_byte(end_u16), after_ellipsis_byte);

        let emoji_byte = src.find('😀').unwrap();
        let after_emoji_byte = emoji_byte + '😀'.len_utf8();
        let e_start = mapper.byte_to_utf16(emoji_byte);
        let e_end = mapper.byte_to_utf16(after_emoji_byte);
        assert_eq!(e_end - e_start, 2, "surrogate pair must be 2 UTF-16 units");
        assert_eq!(mapper.utf16_to_byte(e_end), after_emoji_byte);

        let (line, col) = mapper.line_col_utf16(after_emoji_byte);
        assert_eq!((line, col), (3, 5));
    }

    #[test]
    fn format_scaled_u256_is_exact_without_floats() {
        assert_eq!(
            format_scaled_u256(U256::from(1_000_000_000_000_000_000u128), 18),
            "1.0"
        );
        assert_eq!(
            format_scaled_u256(U256::from(1_500_000_000_000_000_000u128), 18),
            "1.5"
        );
        assert_eq!(format_scaled_u256(U256::from(1_250_000u64), 6), "1.25");
        assert_eq!(format_scaled_u256(U256::from(1u64), 6), "0.000001");
    }

    #[test]
    fn catalog_index_indexes_weth_and_archetype_templates_and_params() {
        let mut mods = BTreeMap::new();
        mods.insert(
            "protocols/archetypes/erc20_wrap.hcl".to_owned(),
            std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../protocols/archetypes/erc20_wrap.hcl"),
            )
            .unwrap(),
        );
        mods.insert(
            "protocols/weth/protocol.hcl".to_owned(),
            std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../protocols/weth/protocol.hcl"),
            )
            .unwrap(),
        );
        let idx = ProtocolCatalogIndex::build(&mods);
        assert_eq!(idx.module_count(), 2);
        let wrap_base = idx
            .resolve_template("protocols/weth/protocol.hcl", "wrap_base")
            .expect("weth.wrap_base indexed");
        assert!(wrap_base.params.contains("amount"));
        assert!(wrap_base.emitted_blocks.iter().any(|b| b == "call"));

        let pos = idx
            .resolve_template("protocols/weth/protocol.hcl", "position")
            .expect("weth.position indexed");
        assert!(pos.params.contains("parent"));
        assert!(pos.params.contains("chain"));
        assert!(pos.params.contains("wrapped_asset"));
        assert!(pos.params.contains("base_currency"));
    }

    #[test]
    fn completions_hover_and_definition_work_on_strategy_with_ellipsis() {
        let mut mods = BTreeMap::new();
        let weth_src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../protocols/weth/protocol.hcl"),
        )
        .unwrap();
        let weth_sha = hex::encode(Sha256::digest(weth_src.as_bytes()));
        mods.insert("protocols/weth/protocol.hcl".to_owned(), weth_src);
        let catalog = ProtocolCatalogIndex::build(&mods);

        let src = format!(
            r#"workspace "test" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.usdc_base
  # owner         = "0x…"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "9.0.0"
  sha256  = "sha256:{weth_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

use "wrap_eth" {{
  template = "weth.wrap_base"
  params = {{
    amount = 1000000000000000000
  }}
}}
"#
        );

        let mapper = Utf16Mapper::new(&src);

        // Hover on `asset.usdc_base`
        let asset_ref_byte = src.find("asset.usdc_base").unwrap() + 7;
        let hover_asset = hover_at_cursor(
            &src,
            mapper.byte_to_utf16(asset_ref_byte),
            Some(&catalog),
            None,
        );
        let info = hover_asset.hover.expect("asset hover present");
        assert_eq!(info.title, "asset.usdc_base");
        assert!(
            info.facts
                .iter()
                .any(|f| f.key == "Decimals" && f.value == "6")
        );

        // Hover on wei literal `1000000000000000000`
        let wei_byte = src.find("1000000000000000000").unwrap() + 3;
        let hover_wei = hover_at_cursor(&src, mapper.byte_to_utf16(wei_byte), Some(&catalog), None);
        let wei_info = hover_wei.hover.expect("wei hover present");
        assert!(wei_info.summary.contains("1.0 WETH"));

        // Go-to-definition on `asset.usdc_base` -> jumps to `asset "usdc_base"`
        let def_asset =
            definition_at_cursor(&src, mapper.byte_to_utf16(asset_ref_byte), Some(&catalog));
        let target = def_asset.definition.expect("asset definition found");
        assert!(target.target_span.is_some());
        assert_eq!(target.symbol_kind, "asset");

        // Go-to-definition on `"weth.wrap_base"` -> jumps to external module file & line
        let tpl_byte = src.find("weth.wrap_base").unwrap() + 7;
        let def_tpl = definition_at_cursor(&src, mapper.byte_to_utf16(tpl_byte), Some(&catalog));
        let tpl_target = def_tpl.definition.expect("template definition found");
        assert_eq!(
            tpl_target.external_module_path.as_deref(),
            Some("protocols/weth/protocol.hcl")
        );
        assert!(tpl_target.external_line.unwrap() > 1);

        // Mid-keystroke completion after `asset.`
        let editing = format!("{src}\nposition \"p\" {{\n  receipt_asset = asset.\n}}\n");
        let edit_mapper = Utf16Mapper::new(&editing);
        let dot_end = editing.find("asset.\n").unwrap() + "asset.".len();
        let comp = complete_at_cursor(
            &editing,
            edit_mapper.byte_to_utf16(dot_end),
            Some(&catalog),
            None,
        );
        assert!(
            comp.items.iter().any(|i| i.label == "usdc_base"),
            "expected usdc_base completion after `asset.`, got {:?}",
            comp.items
        );
    }

    #[test]
    fn repeated_e2002_fixes_keep_namespace_prefix_and_individual_spans() {
        let mut source = String::from(
            "asset \"cab\" {}\nasset \"caa\" {}\nposition \"cat\" {}\nasset \"café\" {}\n# 📈",
        );
        // Supply explicit E2002 spans to exercise both bare and qualified forms of each leaf.
        let cases = [
            ("asset", "asset.cax", Some("asset.caa")),
            ("position", "cax", Some("cat")),
            ("asset", "asset.unknown", None),
            ("asset", "cafe", Some("café")),
            ("asset", "\"cax\"", Some("caa")),
            ("position", "position.cax", Some("position.cat")),
            ("asset", "unknown", None),
            ("asset", "asset.cafe", Some("asset.café")),
            ("position", "position.cafè", Some("position.cat")),
        ];
        let mut envelope = DiagnosticEnvelope::new();
        for (kind, token, _) in cases {
            source.push(' ');
            let start = u32::try_from(source.len()).unwrap();
            source.push_str(token);
            let end = u32::try_from(source.len()).unwrap();
            envelope.push(
                Diagnostic::new(DiagCode::E2002, format!("unresolved {kind}"))
                    .with_span(SourceSpan::new(FileId(0), start, end)),
            );
        }
        let mapper = Utf16Mapper::new(&source);
        let arena = parse_best_effort(&source, None);
        let diagnostics = build_diagnostics(&source, &mapper, &arena, &envelope, None, None);
        assert_eq!(diagnostics.len(), cases.len());
        for ((kind, _, expected), (raw, diag)) in cases
            .into_iter()
            .zip(envelope.diagnostics.iter().zip(diagnostics))
        {
            let span = mapper.span_to_dto(raw.primary_span.unwrap());
            assert_eq!(diag.span, span);
            assert_eq!(diag.message, raw.message);
            assert_eq!(diag.severity, DiagnosticSeverityDto::Error);
            let Some(replacement) = expected else {
                assert!(diag.quick_fixes.is_empty(), "no nearby symbol");
                continue;
            };
            let best = replacement.rsplit('.').next().unwrap();
            assert_eq!(
                diag.quick_fixes,
                [QuickFixDto {
                    title: format!("Replace with `{kind}.{best}`"),
                    applicability: QuickFixApplicability::MaybeIncorrect,
                    edits: vec![QuickFixEditDto {
                        span,
                        replacement: replacement.to_owned()
                    }],
                }]
            );
        }
    }

    #[test]
    fn recent_matches_reuse_misses_and_hits_until_eviction() {
        let mut recent = RecentMatches::default();
        let visits = std::cell::Cell::new(0);
        let candidates = || std::iter::once("vault").inspect(|_| visits.set(visits.get() + 1));
        for _ in 0..3 {
            assert_eq!(recent.closest("valt", candidates()), Some("vault"));
            assert_eq!(recent.closest("unrelated", candidates()), None);
        }
        assert_eq!(visits.get(), 2);

        let distinct: Vec<_> = (0..RecentMatches::CAPACITY)
            .map(|i| format!("unrelated_{i}"))
            .collect();
        for leaf in &distinct {
            assert_eq!(recent.closest(leaf, candidates()), None);
        }
        assert_eq!(recent.closest("valt", candidates()), Some("vault"));
        assert_eq!(recent.closest("unrelated", candidates()), None);
        assert_eq!(visits.get(), RecentMatches::CAPACITY + 4);
    }

    #[test]
    fn quick_fixes_cover_e1002_typos_e3013_checksum_and_e2011_sha() {
        let mut mods = BTreeMap::new();
        let weth_src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../protocols/weth/protocol.hcl"),
        )
        .unwrap();
        let real_sha = hex::encode(Sha256::digest(weth_src.as_bytes()));
        mods.insert("protocols/weth/protocol.hcl".to_owned(), weth_src);
        let catalog = ProtocolCatalogIndex::build(&mods);

        let bad_hcl = r#"workspace "bad" {
  schema_version = "1.0.0"
  default_backnd = "multicall3"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "9.0.0"
  sha256  = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
  decimals = 6
}
"#;
        let opts = CompileOptions {
            mode: CompileMode::Check,
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            modules: mods,
            ..CompileOptions::default()
        };
        let outcome = compile_str("strategy.hcl", bad_hcl, None, &opts);
        let mapper = Utf16Mapper::new(bad_hcl);
        let arena = parse_best_effort(bad_hcl, None);
        let diags = build_diagnostics(
            bad_hcl,
            &mapper,
            &arena,
            &outcome.diagnostics,
            Some(&catalog),
            None,
        );

        let e1002 = diags
            .iter()
            .find(|d| d.code == "E1002")
            .expect("E1002 present");
        assert!(
            e1002
                .quick_fixes
                .iter()
                .any(|f| f.edits.iter().any(|e| e.replacement == "default_backend")),
            "expected E1002 typo quick-fix, got {:?}",
            e1002.quick_fixes
        );

        let e3013 = diags
            .iter()
            .find(|d| d.code == "E3013")
            .expect("E3013 present");
        assert!(
            e3013.quick_fixes.iter().any(|f| {
                f.edits.iter().any(|e| {
                    e.replacement
                        .contains("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
                })
            }),
            "expected EIP-55 quick-fix on E3013"
        );

        let e2011 = diags
            .iter()
            .find(|d| d.code == "E2011")
            .expect("E2011 present");
        assert!(
            e2011
                .quick_fixes
                .iter()
                .any(|f| f.edits.iter().any(|e| e.replacement.contains(&real_sha))),
            "expected catalog sha256 pin fix on E2011, got {:?}",
            e2011.quick_fixes
        );
    }

    #[test]
    fn completions_cover_params_enums_and_verified_contract_abi_methods() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let reg = ContractRegistry::load_from_dir(&dir).unwrap();
        let mut mods = BTreeMap::new();
        let weth_src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../protocols/weth/protocol.hcl"),
        )
        .unwrap();
        mods.insert("protocols/weth/protocol.hcl".to_owned(), weth_src);
        let catalog = ProtocolCatalogIndex::build(&mods);

        // 1. Inside `params = { ` of `use` -> suggests missing param `amount`
        let use_src = r#"module "weth" {
  source = "protocols/weth/protocol.hcl"
}
use "wrap_eth" {
  template = "weth.wrap_base"
  params = {
    
  }
}
"#;
        let mapper = Utf16Mapper::new(use_src);
        let pos = use_src.find("    \n").unwrap() + 4;
        let comp = complete_at_cursor(
            use_src,
            mapper.byte_to_utf16(pos),
            Some(&catalog),
            Some(&reg),
        );
        assert!(
            comp.items
                .iter()
                .any(|i| i.label == "amount" && i.kind == CompletionKindDto::Param),
            "expected `amount` param completion, got {:?}",
            comp.items
        );

        // 2. Contract ABI method completion after `weth_base::`
        let call_src = r#"module "weth" {
  source = "protocols/weth/protocol.hcl"
}
call "wrap" {
  chain = "base"
  call  = weth_base::
}
"#;
        let call_mapper = Utf16Mapper::new(call_src);
        let call_pos = call_src.find("weth_base::").unwrap() + "weth_base::".len();
        let abi_comp = complete_at_cursor(
            call_src,
            call_mapper.byte_to_utf16(call_pos),
            Some(&catalog),
            Some(&reg),
        );
        assert!(
            abi_comp
                .items
                .iter()
                .any(|i| i.label == "deposit" && i.kind == CompletionKindDto::Method),
            "expected ABI `deposit` method completion, got {:?}",
            abi_comp.items
        );

        // 3. String enum value completion for `async_strategy = "`
        let enum_src = "workspace \"s\" {\n  async_strategy = \"\n}\n";
        let enum_mapper = Utf16Mapper::new(enum_src);
        let enum_pos = enum_src.find("async_strategy = \"").unwrap() + "async_strategy = \"".len();
        let enum_comp = complete_at_cursor(
            enum_src,
            enum_mapper.byte_to_utf16(enum_pos),
            Some(&catalog),
            Some(&reg),
        );
        assert!(
            enum_comp
                .items
                .iter()
                .any(|i| i.label == "parallel_pre_async"),
            "expected async_strategy completion, got {:?}",
            enum_comp.items
        );

        // 4. Hover inside `#` comment returns None
        let comment_src = "# 1000000000000000000\n";
        let comment_hover = hover_at_cursor(comment_src, 5, Some(&catalog), Some(&reg));
        assert!(comment_hover.hover.is_none());
    }

    #[test]
    fn completions_do_not_trigger_after_completed_exprs_or_closing_quotes() {
        // No spurious completions after closing `"`, closing `)`, or numeric literals (P1)
        for completed_line in [
            "workspace \"s\" {\n  default_backned = \"multicall3\"",
            "workspace \"s\" {\n  default_backned = \"multicall3\" ",
            "use \"u\" {\n  params = {\n    amount = units(\"10\", asset.usdc_base)",
            "use \"u\" {\n  params = {\n    amount = 1000000",
        ] {
            let m = Utf16Mapper::new(completed_line);
            let c = complete_at_cursor(completed_line, m.total_utf16(), None, None);
            assert_eq!(
                c.items.len(),
                0,
                "expected 0 completions after completed expr `{completed_line}`, got {:?}",
                c.items
            );
        }

        // Still suggests expressions right after `= ` and after `, ` inside function calls
        let after_eq = "asset \"usdc_base\" {\n  chain = \"base\"\n  decimals = 6\n}\nworkspace \"s\" {\n  base_currency = ";
        let eq_mapper = Utf16Mapper::new(after_eq);
        let eq_comp = complete_at_cursor(after_eq, eq_mapper.total_utf16(), None, None);
        assert!(
            eq_comp.items.iter().any(|i| i.label == "asset.usdc_base"),
            "expected asset completion right after `= `"
        );

        let after_comma = "asset \"usdc_base\" {\n  chain = \"base\"\n  decimals = 6\n}\nlocals {\n  x = units(\"10\", ";
        let comma_mapper = Utf16Mapper::new(after_comma);
        let comma_comp = complete_at_cursor(after_comma, comma_mapper.total_utf16(), None, None);
        assert!(
            comma_comp
                .items
                .iter()
                .any(|i| i.label == "asset.usdc_base"),
            "expected asset completion right after `, `"
        );
    }

    #[test]
    fn levenshtein_bounded_and_closest_match_match_naive_reference() {
        fn naive_levenshtein(a: &str, b: &str) -> usize {
            let ac: Vec<char> = a.chars().collect();
            let bc: Vec<char> = b.chars().collect();
            let mut prev: Vec<usize> = (0..=bc.len()).collect();
            let mut curr = vec![0usize; bc.len().saturating_add(1)];
            for (i, &ca) in ac.iter().enumerate() {
                if let Some(c0) = curr.first_mut() {
                    *c0 = i.saturating_add(1);
                }
                for (j, &cb) in bc.iter().enumerate() {
                    let cost = usize::from(ca != cb);
                    let del = prev.get(j.saturating_add(1)).copied().unwrap_or(usize::MAX);
                    let ins = curr.get(j).copied().unwrap_or(usize::MAX);
                    let sub = prev.get(j).copied().unwrap_or(usize::MAX);
                    if let Some(slot) = curr.get_mut(j.saturating_add(1)) {
                        *slot = del
                            .saturating_add(1)
                            .min(ins.saturating_add(1))
                            .min(sub.saturating_add(cost));
                    }
                }
                core::mem::swap(&mut prev, &mut curr);
            }
            prev.get(bc.len()).copied().unwrap_or(usize::MAX)
        }

        let pairs = [
            ("position", "positon"),
            ("default_backend", "default_backned"),
            ("receipt_standard", "reciept_standrad"),
            ("a", "b"),
            ("abc", "defgh"),
            ("café…", "cafe…"),
            ("😀a", "😀b"),
            ("aaaa", "aaaa"),
        ];
        let mut prev = [0usize; 65];
        let mut curr = [0usize; 65];
        for (a, b) in pairs {
            let ac: Vec<char> = a.chars().collect();
            let bc: Vec<char> = b.chars().collect();
            let exact = naive_levenshtein(a, b);
            for limit in 0..=6 {
                let got = levenshtein_bounded(&ac, &bc, limit, &mut prev, &mut curr);
                let expected = (exact <= limit).then_some(exact);
                assert_eq!(
                    got, expected,
                    "bounded levenshtein mismatch for ({a:?}, {b:?}, limit={limit})"
                );
            }
        }

        let candidates = ["deposit", "withdraw", "position", "protocol", "positiom"];
        let got = closest_match("positon", &candidates, 2);
        assert_eq!(
            got,
            Some(("position", 1)),
            "closest_match must preserve optimal distance and first-match tie-breaking"
        );
    }

    fn naive_levenshtein_ref(a: &str, b: &str) -> usize {
        let ac: Vec<char> = a.chars().collect();
        let bc: Vec<char> = b.chars().collect();
        let mut prev: Vec<usize> = (0..=bc.len()).collect();
        let mut curr = vec![0usize; bc.len().saturating_add(1)];
        for (i, &ca) in ac.iter().enumerate() {
            if let Some(c0) = curr.first_mut() {
                *c0 = i.saturating_add(1);
            }
            for (j, &cb) in bc.iter().enumerate() {
                let cost = usize::from(ca != cb);
                let del = prev.get(j.saturating_add(1)).copied().unwrap_or(usize::MAX);
                let ins = curr.get(j).copied().unwrap_or(usize::MAX);
                let sub = prev.get(j).copied().unwrap_or(usize::MAX);
                if let Some(slot) = curr.get_mut(j.saturating_add(1)) {
                    *slot = del
                        .saturating_add(1)
                        .min(ins.saturating_add(1))
                        .min(sub.saturating_add(cost));
                }
            }
            core::mem::swap(&mut prev, &mut curr);
        }
        prev.get(bc.len()).copied().unwrap_or(usize::MAX)
    }

    #[test]
    fn myers_64_and_edit_dist_one_match_naive_across_lengths_and_utf8() {
        let s63 = "a".repeat(63);
        let s64 = "a".repeat(64);
        let s64_end_diff = format!("{}b", "a".repeat(63));
        let s64_mid_diff = format!("{}x{}", "a".repeat(31), "a".repeat(32));
        let s64_two_diff = format!("b{}b", "a".repeat(62));
        let s65 = "a".repeat(65);
        let pool: Vec<&str> = vec![
            "",
            "a",
            "A",
            "b",
            "ab",
            "ba",
            "abc",
            "abcd",
            "Position",
            "position",
            "positiom",
            "positio",
            "pozition",
            "caf",
            "café",
            "cafe",
            "café…",
            "😀a",
            "😀b",
            &s63,
            &s64,
            &s64_end_diff,
            &s64_mid_diff,
            &s64_two_diff,
            &s65,
        ];

        let mut prev = [0usize; 65];
        let mut curr = [0usize; 65];
        for &a in &pool {
            let ac: Vec<char> = a.chars().collect();
            let mut peq = [0u64; 128];
            if a.is_ascii() && !a.is_empty() && a.len() <= 64 {
                for (i, &byte) in a.as_bytes().iter().enumerate() {
                    if let Some(slot) = peq.get_mut(usize::from(byte)) {
                        *slot |= 1u64 << i;
                    }
                }
            }
            for &b in &pool {
                let bc: Vec<char> = b.chars().collect();
                let exact = naive_levenshtein_ref(a, b);
                if a.is_ascii() && b.is_ascii() {
                    assert_eq!(
                        is_edit_dist_one_bytes(a.as_bytes(), b.as_bytes()),
                        exact == 1,
                        "is_edit_dist_one_bytes mismatch for ({a:?}, {b:?})"
                    );
                }
                for limit in 0..=4 {
                    let expected = (exact <= limit).then_some(exact);
                    if a.len() <= 64 && b.len() <= 64 {
                        assert_eq!(
                            levenshtein_bounded(&ac, &bc, limit, &mut prev, &mut curr),
                            expected,
                            "levenshtein_bounded mismatch for ({a:?}, {b:?}, limit={limit})"
                        );
                    }
                    if a.is_ascii() && b.is_ascii() && !a.is_empty() && a.len() <= 64 {
                        assert_eq!(
                            myers_64_ascii(&peq, a.len(), b.as_bytes(), limit),
                            expected,
                            "myers_64_ascii mismatch for ({a:?}, {b:?}, limit={limit})"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn closest_match_iter_matches_naive_and_preserves_tie_breaking() {
        let s63 = "a".repeat(63);
        let s64 = "a".repeat(64);
        let s64_end_diff = format!("{}b", "a".repeat(63));
        let s64_mid_diff = format!("{}x{}", "a".repeat(31), "a".repeat(32));
        let s64_two_diff = format!("b{}b", "a".repeat(62));
        let s65 = "a".repeat(65);
        let pool: Vec<&str> = vec![
            "",
            "a",
            "A",
            "b",
            "ab",
            "ba",
            "abc",
            "abcd",
            "Position",
            "position",
            "positiom",
            "positio",
            "pozition",
            "caf",
            "café",
            "cafe",
            "café…",
            "😀a",
            "😀b",
            &s63,
            &s64,
            &s64_end_diff,
            &s64_mid_diff,
            &s64_two_diff,
            &s65,
        ];

        for &needle in &pool {
            for max_dist in 0..=4 {
                let expected = if needle.is_empty() || needle.len() > 64 {
                    None
                } else {
                    let mut best: Option<(&str, usize)> = None;
                    for &cand in &pool {
                        if cand == needle || cand.len() > 64 {
                            continue;
                        }
                        let d = naive_levenshtein_ref(needle, cand);
                        if d <= max_dist && best.is_none_or(|(_, bd)| d < bd) {
                            best = Some((cand, d));
                        }
                    }
                    best
                };
                assert_eq!(
                    closest_match(needle, &pool, max_dist),
                    expected,
                    "closest_match mismatch for needle={needle:?} max_dist={max_dist}"
                );
                assert_eq!(
                    closest_match_iter(needle, pool.iter().copied(), max_dist),
                    expected,
                    "closest_match_iter mismatch for needle={needle:?} max_dist={max_dist}"
                );
            }
        }

        let tie_cands = ["abxx", "xbyy", "axby", "abx", "aby", "abz"];
        assert_eq!(
            closest_match_iter("abc", tie_cands.iter().copied(), 3),
            Some(("abx", 1)),
            "first d=1 winner must beat later d=1 and earlier d=2"
        );
        let tie_d2 = ["abxx", "axbx", "xxbc"];
        assert_eq!(
            closest_match_iter("abcd", tie_d2.iter().copied(), 3),
            Some(("abxx", 2)),
            "equal-distance d=2 must preserve first-winner tie-breaking"
        );
    }

    #[test]
    fn repeated_import_errors_reuse_only_the_matching_root_span() {
        let source = r#"use "east" { template = "vault.allocate" } # 📈
use "west" { template = "vault.allocate" }"#;
        let mapper = Utf16Mapper::new(source);
        let arena = parse_best_effort(source, None);
        let remote = SourceSpan::new(FileId(1), 3, 12);
        let local = SourceSpan::new(FileId(0), 5, 9);
        let mut envelope = DiagnosticEnvelope::new();
        envelope.push(Diagnostic::new(DiagCode::E2002, "missing west").with_span(remote));
        envelope.push(
            Diagnostic::new(DiagCode::W2005, "missing west")
                .with_span(remote)
                .with_help("second report")
                .with_remediation(hpm_domain::Remediation {
                    message: String::from("Rename"),
                    edits: vec![hpm_domain::TextEdit {
                        span: local,
                        replacement: String::from("west"),
                    }],
                    applicability: FixApplicability::MaybeIncorrect,
                }),
        );
        envelope.push(Diagnostic::new(DiagCode::E2002, "missing west").with_span(local));
        envelope.push(Diagnostic::new(DiagCode::E2002, "missing east").with_span(remote));

        let results = build_diagnostics(source, &mapper, &arena, &envelope, None, None);
        let [east, root, first, second]: [_; 4] = results
            .try_into()
            .expect("each diagnostic must be preserved");
        assert_eq!(east.span.line, 1);
        assert_eq!(root.span, mapper.span_to_dto(local));
        let west_start = source.find("use \"west\"").unwrap();
        assert_eq!(
            first.span,
            mapper.byte_range_to_dto(west_start, source.len())
        );
        assert_eq!(second.span, first.span);
        assert_eq!(first.id, "E2002:2:1:0");
        assert_eq!(second.id, "W2005:2:1:1");
        assert_eq!(second.severity, DiagnosticSeverityDto::Warning);
        assert_eq!(second.help.as_deref(), Some("second report"));
        assert_eq!(first.quick_fixes, []);
        let fix = second.quick_fixes.first().expect("second report's fix");
        assert_eq!(fix.edits.first().unwrap().span, root.span);
    }

    #[test]
    fn utf16_line_starts_count_cr_and_surrogate_pairs_and_clamp_to_eof() {
        let index = Utf16LineIndex::new("a\r\n📈\n\né\rX");
        assert_eq!(
            [0, 1, 2, 3, 4, usize::MAX].map(|line| index.line_start_utf16(line)),
            [0, 3, 6, 7, 10, 10]
        );
        let trailing = Utf16LineIndex::new("ab\n");
        assert_eq!(trailing.line_start_utf16(1), 3);
        assert_eq!(Utf16LineIndex::new("").line_start_utf16(1), 0);
    }

    #[test]
    fn utf16_line_index_and_diagnostics_for_span_preserve_exact_semantics() {
        let src = "line0\n# 0x…\n# 😀ok\nplain_ascii_line\n";
        let index = Utf16LineIndex::new(src);
        let owned = Utf16Mapper::new(src);
        let borrowed = Utf16Mapper::from_index(src, &index);
        assert_eq!(
            owned.total_utf16(),
            borrowed.total_utf16(),
            "owned and borrowed mappers must agree on total_utf16"
        );
        for (byte_idx, _) in src.char_indices() {
            assert_eq!(
                owned.byte_to_pos(byte_idx),
                borrowed.byte_to_pos(byte_idx),
                "byte_to_pos mismatch at byte {byte_idx}"
            );
            let u16_off = borrowed.byte_to_utf16(byte_idx);
            assert_eq!(
                borrowed.utf16_to_byte(u16_off),
                byte_idx,
                "utf16_to_byte round-trip failed at byte {byte_idx}"
            );
        }

        let mk_diag = |s: usize, e: usize, sev: DiagnosticSeverityDto| IntelDiagnosticDto {
            id: format!("d:{s}:{e}"),
            code: String::from("E1001"),
            hpm_code: String::from("HPM-E1001"),
            severity: sev,
            span: owned.byte_range_to_dto(s, e),
            message: String::from("m"),
            help: None,
            quick_fixes: Vec::new(),
        };
        let diags = vec![
            mk_diag(0, 20, DiagnosticSeverityDto::Warning),
            mk_diag(10, 12, DiagnosticSeverityDto::Error),
            mk_diag(25, 30, DiagnosticSeverityDto::Error),
        ];
        let query = owned.byte_range_to_dto(8, 15);
        assert_eq!(
            diagnostics_for_span(query, &diags),
            (Some(DiagnosticSeverityDto::Error), 2),
            "partition_point must include enclosing earlier diagnostic and exclude trailing ones"
        );
    }

    #[test]
    fn cursor_fast_paths_work_on_comments_whitespace_and_static_keywords() {
        let src = "# comment line\n\nposition \"p\" {\n  chain = \"base\"\n}\n";
        let mapper = Utf16Mapper::new(src);
        assert_eq!(
            complete_at_cursor(src, 4, None, None).items.len(),
            0,
            "comment completion must return empty"
        );
        assert!(
            hover_at_cursor(src, 4, None, None).hover.is_none(),
            "comment hover must return None"
        );
        assert!(
            hover_at_cursor(src, mapper.byte_to_utf16(15), None, None)
                .hover
                .is_none(),
            "whitespace hover must return None"
        );
        let kw_pos = src.find("position").expect("position keyword");
        let kw_hover = hover_at_cursor(src, mapper.byte_to_utf16(kw_pos + 2), None, None);
        assert_eq!(
            kw_hover.hover.as_ref().map(|h| h.title.as_str()),
            Some("position"),
            "static block keyword hover must succeed via fast path"
        );
        assert!(
            definition_at_cursor(src, mapper.byte_to_utf16(kw_pos + 2), None)
                .definition
                .is_none(),
            "bare keyword definition must return None via fast path"
        );
    }

    #[test]
    fn utf16_checkpoints_match_linear_scan_across_multibyte_and_surrogate_pairs() {
        let mut long_line = String::from("# ");
        for idx in 0..40 {
            long_line.push_str("héllo…−’🚀🦀");
            if idx % 3 == 0 {
                long_line.push_str("abcdefghijklmnop");
            }
        }
        let doc = format!("{long_line}\nsecond_line_ascii\n# tail🚀é…end");
        let mapper = Utf16Mapper::new(&doc);

        // Build naive per-char reference table for every byte boundary and UTF-16 offset.
        let mut expected_line = 1u32;
        let mut expected_col = 1u32;
        let mut expected_utf16 = 0usize;
        for (byte_idx, ch) in doc.char_indices() {
            assert_eq!(
                mapper.byte_to_pos(byte_idx),
                (expected_utf16, expected_line, expected_col),
                "byte_to_pos mismatch at byte {byte_idx}"
            );
            assert_eq!(
                mapper.utf16_to_byte(expected_utf16),
                byte_idx,
                "utf16_to_byte mismatch at utf16 {expected_utf16}"
            );
            if ch.len_utf16() == 2 {
                // Mid-surrogate offset must snap forward to the next char boundary.
                let next_byte = byte_idx + ch.len_utf8();
                assert_eq!(
                    mapper.utf16_to_byte(expected_utf16 + 1),
                    next_byte,
                    "mid-surrogate utf16_to_byte mismatch at utf16 {}",
                    expected_utf16 + 1
                );
            }
            expected_utf16 += ch.len_utf16();
            if ch == '\n' {
                expected_line += 1;
                expected_col = 1;
            } else {
                expected_col += u32::try_from(ch.len_utf16()).expect("len_utf16 fits u32");
            }
        }
        assert_eq!(mapper.total_utf16(), expected_utf16);
        assert_eq!(mapper.utf16_to_byte(expected_utf16), doc.len());
    }

    #[test]
    fn ast_fallback_summary_matches_full_fallback_graph_summary() {
        let src = r#"
position "root_eth" {
  chain = "mainnet"
  protocol = "weth"
}
position "child_wst" {
  parent = position.root_eth
  chain = "mainnet"
  protocol = "lido"
}
use "wrap_base" {
  template = "weth.wrap_base"
  params = {
    parent = position.child_wst
  }
}
read "spot" {
  chain = "base"
}
bridge "to_arb" {
  source_chain = "base"
  dest_chain = "arbitrum"
  position = position.child_wst
}
"#;
        let arena = parse_best_effort(src, None);
        let mapper = Utf16Mapper::new(src);
        let full = extract_ast_fallback_graph_from_arena(&arena, &mapper, &[]);
        let summary = extract_ast_fallback_summary_from_arena(&arena);
        assert_eq!(summary, full.summary);
    }

    #[test]
    fn incremental_recover_parsed_arena_skips_noops_and_recovers_midtyping_block() {
        let base = r#"workspace "demo" {
  schema_version = "1.0.0"
}
asset "weth_base" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}
position "p0" {
  chain         = "base"
  receipt_asset = asset.weth_base
}
"#;
        // Case 1: unclosed brace + incomplete cursor line `receipt_asset = asset.`
        let unclosed =
            format!("{base}position \"typing\" {{\n  chain = \"base\"\n  receipt_asset = asset.");
        let sf = SourceFile::new(FileId(0), "strategy.hcl", unclosed.as_str()).unwrap();
        let raw = parse_source(&sf);
        assert!(raw.diagnostics.has_errors());
        assert_eq!(raw.arena.top_blocks.len(), 3);
        // Without cursor blanking, closing `}` alone cannot make `receipt_asset = asset.` valid.
        assert!(
            recover_parsed_arena(&unclosed, None, &raw.arena).is_none(),
            "cursor-less recovery must skip redundant full-file parse when no new blocks recover"
        );
        // With cursor blanking on the incomplete line, incremental recovery recovers `typing`!
        let rec = recover_parsed_arena(&unclosed, Some(unclosed.len()), &raw.arena)
            .expect("cursor-aware incremental recovery must recover typing block");
        assert_eq!(rec.top_blocks.len(), 4);
        let syms = DocumentSymbols::from_arena(&rec);
        assert!(syms.positions.contains_key("typing"));
        assert!(syms.assets.contains_key("weth_base"));

        // Case 2: balanced braces + incomplete cursor line `receipt_asset = asset.`
        let closed = format!(
            "{base}position \"typing_closed\" {{\n  chain = \"base\"\n  receipt_asset = asset.\n}}\n"
        );
        let cursor_byte = closed.find("asset.\n").unwrap() + "asset.".len();
        let sf_c = SourceFile::new(FileId(0), "strategy.hcl", closed.as_str()).unwrap();
        let raw_c = parse_source(&sf_c);
        assert!(raw_c.diagnostics.has_errors());
        assert_eq!(raw_c.arena.top_blocks.len(), 3);
        assert!(recover_parsed_arena(&closed, None, &raw_c.arena).is_none());
        let rec_c = recover_parsed_arena(&closed, Some(cursor_byte), &raw_c.arena)
            .expect("closed-brace incremental recovery must recover typing_closed");
        assert_eq!(rec_c.top_blocks.len(), 4);
        let syms_c = DocumentSymbols::from_arena(&rec_c);
        assert!(syms_c.positions.contains_key("typing_closed"));
    }

    #[test]
    fn find_enclosing_block_matches_linear_reference_across_nested_boundary_and_unsorted_arenas() {
        let src = r#"
# leading comment
workspace "w" {
  schema_version = "1.0.0"
}

risk_mandate "desk" {
  chains = ["base"]
  health {
    target_bps = 15000
  }
}

use "u0" {
  template = "weth.wrap_base"
  params {
    amount = 1
  }
}

position "p0" {
  chain = "base"
}

position "p1" {
  chain = "mainnet"
}
"#;
        let arena = parse_best_effort(src, None);
        assert_eq!(
            TopBlocksOrder::classify(&arena),
            TopBlocksOrder::SortedDisjoint,
            "parsed arena top_blocks must classify as SortedDisjoint"
        );

        for off in 0..=src.len().saturating_add(4) {
            let off_u32 = u32::try_from(off).unwrap_or(u32::MAX);
            let fast = find_enclosing_block(&arena, off).map(|b| (b.kind, b.span));
            let expected = find_enclosing_block_linear(&arena, off_u32).map(|b| (b.kind, b.span));
            assert_eq!(
                fast, expected,
                "find_enclosing_block mismatch at byte offset {off}"
            );
        }

        // Reversing `top_blocks` must be detected as UnsortedOrOverlapping and fall back cleanly
        // with 100% parity against linear scan.
        let mut unsorted = parse_best_effort(src, None);
        unsorted.top_blocks.reverse();
        assert_eq!(
            TopBlocksOrder::classify(&unsorted),
            TopBlocksOrder::UnsortedOrOverlapping,
            "reversed top_blocks must classify as UnsortedOrOverlapping"
        );
        for off in 0..=src.len().saturating_add(4) {
            let off_u32 = u32::try_from(off).unwrap_or(u32::MAX);
            let got = find_enclosing_block(&unsorted, off).map(|b| (b.kind, b.span));
            let expected =
                find_enclosing_block_linear(&unsorted, off_u32).map(|b| (b.kind, b.span));
            assert_eq!(
                got, expected,
                "unsorted fallback mismatch at byte offset {off}"
            );
        }
    }

    fn brute_force_span_diags(
        span: SpanDto,
        diags: &[IntelDiagnosticDto],
    ) -> (Option<DiagnosticSeverityDto>, usize) {
        let span_end_eff = span.end_byte.max(span.start_byte.saturating_add(1));
        let mut best: Option<DiagnosticSeverityDto> = None;
        let mut count = 0usize;
        for d in diags {
            let d_end_eff = d.span.end_byte.max(d.span.start_byte.saturating_add(1));
            if d.span.start_byte < span_end_eff && d_end_eff > span.start_byte {
                count = count.saturating_add(1);
                best = Some(match best {
                    Some(prev) if prev <= d.severity => prev,
                    _ => d.severity,
                });
            }
        }
        (best, count)
    }

    #[test]
    fn diagnostic_span_index_matches_brute_force_across_boundaries_and_wide_file_spans() {
        let mut src = String::new();
        for i in 0..80 {
            let _ = core::fmt::Write::write_fmt(
                &mut src,
                format_args!("position \"p_{i}\" {{\n  chain = \"base\"\n}}\n"),
            );
        }
        let mapper = Utf16Mapper::new(&src);
        let mk_diag = |s: usize, e: usize, sev: DiagnosticSeverityDto| IntelDiagnosticDto {
            id: format!("d:{s}:{e}"),
            code: String::from("E1002"),
            hpm_code: String::from("HPM-E1002"),
            severity: sev,
            span: mapper.byte_range_to_dto(s, e),
            message: String::from("m"),
            help: None,
            quick_fixes: Vec::new(),
        };

        // Mix of wide file-spanning diagnostics, mid-file wide diagnostics, zero-length point
        // diagnostics, touching boundary diagnostics, and per-block diagnostics (> 200 total).
        let mut diags = vec![
            mk_diag(0, src.len(), DiagnosticSeverityDto::Info),
            mk_diag(0, 0, DiagnosticSeverityDto::Warning),
            mk_diag(src.len() / 3, src.len(), DiagnosticSeverityDto::Warning),
        ];
        let arena = parse_best_effort(&src, None);
        for (idx, block) in arena.blocks(&arena.top_blocks).enumerate() {
            let s = usize::try_from(block.span.start).unwrap_or(0);
            let e = usize::try_from(block.span.end).unwrap_or(s);
            let sev = match idx % 3 {
                0 => DiagnosticSeverityDto::Error,
                1 => DiagnosticSeverityDto::Warning,
                _ => DiagnosticSeverityDto::Info,
            };
            diags.push(mk_diag(s, s.saturating_add(4).min(e), sev));
            diags.push(mk_diag(
                s.saturating_add(5).min(e),
                s.saturating_add(5).min(e),
                DiagnosticSeverityDto::Info,
            ));
            diags.push(mk_diag(
                e.saturating_sub(2).max(s),
                e,
                DiagnosticSeverityDto::Warning,
            ));
        }
        diags.sort_by_key(|d| d.span.start_byte);

        let index = DiagnosticSpanIndex::new(&diags);
        for block in arena.blocks(&arena.top_blocks) {
            let span = mapper.span_to_dto(block.span);
            let expected = brute_force_span_diags(span, &diags);
            assert_eq!(
                index.query(span),
                expected,
                "DiagnosticSpanIndex mismatch for block span {span:?}"
            );
            assert_eq!(
                diagnostics_for_span(span, &diags),
                expected,
                "diagnostics_for_span mismatch for block span {span:?}"
            );
        }

        for &(s, e) in &[
            (0, 0),
            (0, 1),
            (10, 10),
            (src.len() / 2, src.len() / 2),
            (src.len(), src.len()),
            (0, src.len()),
        ] {
            let query = mapper.byte_range_to_dto(s, e);
            assert_eq!(
                index.query(query),
                brute_force_span_diags(query, &diags),
                "DiagnosticSpanIndex boundary mismatch for ({s}, {e})"
            );
        }

        let graph = extract_ast_fallback_graph_from_arena(&arena, &mapper, &diags);
        assert_eq!(graph.nodes.len(), 80, "expected all 80 position nodes");
        for (node, block) in graph.nodes.iter().zip(arena.blocks(&arena.top_blocks)) {
            let expected = brute_force_span_diags(mapper.span_to_dto(block.span), &diags);
            assert_eq!(
                (node.diagnostic_severity, node.diagnostic_count),
                expected,
                "fallback graph node diagnostic mismatch for {}",
                node.id
            );
        }

        let mut reversed_diags = diags;
        reversed_diags.reverse();
        let unsorted_index = DiagnosticSpanIndex::new(&reversed_diags);
        for block in arena.blocks(&arena.top_blocks) {
            let span = mapper.span_to_dto(block.span);
            assert_eq!(
                unsorted_index.query(span),
                brute_force_span_diags(span, &reversed_diags),
                "unsorted DiagnosticSpanIndex fallback mismatch"
            );
        }
    }
}
