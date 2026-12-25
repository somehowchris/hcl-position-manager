//! Canonical `OpenAPI 3.1` (`utoipa::ToSchema`) request and response DTOs aligned 1:1 with
//! `hpm-domain` (`schema_version = "1.0.0"`), `SPEC-09`, `SPEC-10`, and `SPEC-11`.
//!
//! Every monetary quantity serializes as an exact base-10 integer string (zero IEEE-754 floats),
//! and every struct enforces strict `INV-CLI-06` zero-custody isolation (zero private-key,
//! mnemonic, or passphrase fields anywhere in the schema!).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use alloy_primitives::{Address, B256, U256};
use bytes::Bytes;
use hpm_bridge::SagaRecord;
use hpm_domain::{
    AlertSeverity, AnomalyAlert, AnomalyKind, ApprovalDeltaDto, AssetId, AsyncBoundary,
    AsyncBoundaryStatus, AsyncExecutionStrategy, AtomicBundle, BlockRef, BundleSimulationRef,
    Chain, CostBasisMethod, DecodedEventDto, DecodedRevert, DependencyKind, Diagnostic,
    DiagnosticEnvelope, DiagnosticLabel, DualValuation, ExecutionDag, ExecutionTarget,
    FixApplicability, FlowEdge, FlowNode, FlowNodeKind, FrictionBreakdown, GasBreakdown,
    HistoricalAnalyticsExport, HistoricalCheckpointRow, HistoricalPerformanceSummary,
    InefficiencyStatus, MakinaDialect, NettedFlowRecord, NodeStateDto, OptimizationSummary,
    PlanResponse, PortfolioSnapshot, PositionNode, Remediation, SCHEMA_VERSION, Severity,
    SignedBaseAmountDto, SimulationCertificate, SimulationReport, SourceSpan, StateDiffSummary,
    TextEdit, TokenAmountDto, TokenDeltaDto, ValuationCompleteness, ValuationOutcome,
    YieldBreakdownItem, YieldComponentKind,
};
use hpm_hcl::{CompiledContractCall, CompiledPosition, CompiledProgram, WorkspaceMetadata};
use hpm_protocols::{ProtocolModuleEntry, ProtocolModuleKind};
use serde::ser::SerializeSeq as _;
use serde::{Deserialize, Serialize, Serializer};
use utoipa::ToSchema;

// ============================================================================
// System Probes (/healthz, /readyz)
// ============================================================================

/// Liveness probe response (`GET /healthz`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LivenessResponse {
    /// Service health status (`"alive"`).
    pub status: String,
    /// Service name (`"hpm-api"`).
    pub service: String,
    /// Canonical API schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Process uptime in whole seconds.
    pub uptime_secs: u64,
}

/// Readiness state of an individual backend component.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ComponentReadiness {
    /// Component name (`"contract_registry"`, `"protocol_modules"`, `"erpc"`, `"indexer_store"`, `"saga_store"`).
    pub component: String,
    /// Status (`"ready"`, `"degraded"`, `"unconfigured"`, `"unavailable"`).
    pub status: String,
    /// Human-readable operational detail.
    pub detail: String,
}

/// Deep readiness probe response (`GET /readyz`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ReadinessResponse {
    /// Canonical schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Overall readiness (`"ready"`, `"degraded"`, `"not_ready"`).
    pub status: String,
    /// Per-component readiness diagnostics.
    pub components: Vec<ComponentReadiness>,
    /// Loaded verified contract count from `contracts/manifest.toml`.
    pub verified_contracts: usize,
    /// Loaded SHA-256 `.hcl` protocol module count from `protocols/manifest.toml`.
    pub protocol_modules: usize,
    /// Unix timestamp in seconds when readiness was evaluated.
    pub checked_at_unix_secs: u64,
}

// ============================================================================
// Structured Diagnostics (`miette`-compatible spans & quick fixes)
// ============================================================================

/// Byte span inside an HCL source file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SourceSpanDto {
    /// Numeric file identifier.
    pub file_id: u32,
    /// Inclusive starting byte offset.
    pub start: u32,
    /// Exclusive ending byte offset.
    pub end: u32,
    /// Optional 1-based starting line computed from source text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    /// Optional 1-based starting column computed from source text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_col: Option<u32>,
}

impl SourceSpanDto {
    /// Converts a domain [`SourceSpan`] without line/col resolution.
    #[must_use]
    pub const fn from_domain(span: SourceSpan) -> Self {
        Self {
            file_id: span.file_id.0,
            start: span.start,
            end: span.end,
            start_line: None,
            start_col: None,
        }
    }

    /// Converts a domain [`SourceSpan`] and resolves 1-based `(line, col)` from `source`.
    #[must_use]
    pub fn from_domain_with_source(span: SourceSpan, source: &str) -> Self {
        let (line, col) = byte_offset_to_line_col(source, usize::try_from(span.start).unwrap_or(0));
        Self {
            file_id: span.file_id.0,
            start: span.start,
            end: span.end,
            start_line: Some(line),
            start_col: Some(col),
        }
    }

    fn from_domain_with_index(span: SourceSpan, index: &LineIndex<'_>) -> Self {
        let (line, col) = index.line_col(usize::try_from(span.start).unwrap_or(0));
        Self {
            file_id: span.file_id.0,
            start: span.start,
            end: span.end,
            start_line: Some(line),
            start_col: Some(col),
        }
    }
}

/// Precomputed `O(N)` line-start byte index enabling `O(log L)` `(line, col)` lookup across all
/// diagnostic, label, and remediation spans in a single source document.
struct LineIndex<'a> {
    source: &'a str,
    line_starts: Vec<usize>,
    is_ascii: bool,
    /// Last UTF-8 boundary visited and its zero-based character column.
    last_column: std::cell::Cell<(usize, usize)>,
}

impl<'a> LineIndex<'a> {
    fn new(source: &'a str) -> Self {
        let bytes = source.as_bytes();
        let mut line_starts = Vec::with_capacity(bytes.len().saturating_div(32).saturating_add(1));
        line_starts.push(0);
        for (idx, &byte) in bytes.iter().enumerate() {
            if byte == b'\n' {
                line_starts.push(idx.saturating_add(1));
            }
        }
        Self {
            source,
            line_starts,
            is_ascii: source.is_ascii(),
            last_column: std::cell::Cell::new((0, 0)),
        }
    }

    /// Computes 1-based `(line, col)` matching [`byte_offset_to_line_col`] on every byte offset,
    /// including out-of-bounds offsets and interior bytes of multibyte UTF-8 characters.
    fn line_col(&self, offset: usize) -> (u32, u32) {
        let clamped = offset.min(self.source.len());
        let line_idx = match self.line_starts.binary_search(&clamped) {
            Ok(idx) => idx,
            Err(insert_pos) => insert_pos.saturating_sub(1),
        };
        let line_start = self.line_starts.get(line_idx).copied().unwrap_or(0);
        let col_zero = if self.is_ascii {
            clamped.saturating_sub(line_start)
        } else {
            let safe_end = self.source.ceil_char_boundary(clamped);
            // Sorted diagnostics commonly point forward along the same line. Labels and
            // edits can be out of order, so only continue from a known prefix of this line.
            let (previous, column) = self.last_column.get();
            let (start, prefix) = if (line_start..=safe_end).contains(&previous) {
                (previous, column)
            } else {
                (line_start, 0)
            };
            let extra = self
                .source
                .get(start..safe_end)
                .map_or(0, |slice| slice.chars().count());
            let count = prefix.saturating_add(extra);
            self.last_column.set((safe_end, count));
            count
        };
        let line = u32::try_from(line_idx)
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        let col = u32::try_from(col_zero)
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        (line, col)
    }
}

/// Computes 1-based `(line, col)` safely on UTF-8 boundaries (zero panics, zero slicing panics).
#[must_use]
pub fn byte_offset_to_line_col(source: &str, offset: usize) -> (u32, u32) {
    let clamped = offset.min(source.len());
    let mut line: u32 = 1;
    let mut col: u32 = 1;
    for (idx, ch) in source.char_indices() {
        if idx >= clamped {
            break;
        }
        if ch == '\n' {
            line = line.saturating_add(1);
            col = 1;
        } else {
            col = col.saturating_add(1);
        }
    }
    (line, col)
}

/// Labeled source range attached to a [`DiagnosticDto`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DiagnosticLabelDto {
    /// Highlighted source span.
    pub span: SourceSpanDto,
    /// Human-readable label explanation.
    pub message: String,
    /// Whether this is the primary diagnostic locus.
    pub is_primary: bool,
}

impl DiagnosticLabelDto {
    /// Converts a domain [`DiagnosticLabel`].
    #[must_use]
    pub fn from_domain(label: &DiagnosticLabel, source: Option<&str>) -> Self {
        let span = source.map_or_else(
            || SourceSpanDto::from_domain(label.span),
            |src| SourceSpanDto::from_domain_with_source(label.span, src),
        );
        Self {
            span,
            message: String::from(label.message.as_str()),
            is_primary: label.is_primary,
        }
    }

    fn from_domain_with_index(label: &DiagnosticLabel, index: Option<&LineIndex<'_>>) -> Self {
        let span = index.map_or_else(
            || SourceSpanDto::from_domain(label.span),
            |idx| SourceSpanDto::from_domain_with_index(label.span, idx),
        );
        Self {
            span,
            message: String::from(label.message.as_str()),
            is_primary: label.is_primary,
        }
    }
}

/// Machine-applicable text replacement edit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TextEditDto {
    /// Byte span to replace.
    pub span: SourceSpanDto,
    /// Replacement UTF-8 string.
    pub replacement: String,
}

impl TextEditDto {
    /// Converts a domain [`TextEdit`].
    #[must_use]
    pub fn from_domain(edit: &TextEdit, source: Option<&str>) -> Self {
        let span = source.map_or_else(
            || SourceSpanDto::from_domain(edit.span),
            |src| SourceSpanDto::from_domain_with_source(edit.span, src),
        );
        Self {
            span,
            replacement: String::from(edit.replacement.as_str()),
        }
    }

    fn from_domain_with_index(edit: &TextEdit, index: Option<&LineIndex<'_>>) -> Self {
        let span = index.map_or_else(
            || SourceSpanDto::from_domain(edit.span),
            |idx| SourceSpanDto::from_domain_with_index(edit.span, idx),
        );
        Self {
            span,
            replacement: String::from(edit.replacement.as_str()),
        }
    }
}

/// Structured quick-fix remediation attached to a diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RemediationDto {
    /// Description of the fix.
    pub message: String,
    /// Non-overlapping text edits implementing the fix.
    pub edits: Vec<TextEditDto>,
    /// Applicability (`"machine_applicable"` or `"maybe_incorrect"`).
    pub applicability: String,
}

impl RemediationDto {
    /// Converts a domain [`Remediation`].
    #[must_use]
    pub fn from_domain(rem: &Remediation, source: Option<&str>) -> Self {
        let index = if rem.edits.len() > 1 {
            source.map(LineIndex::new)
        } else {
            None
        };
        if let Some(ref idx) = index {
            return Self::from_domain_with_index(rem, Some(idx));
        }
        let applicability = match rem.applicability {
            FixApplicability::MachineApplicable => "machine_applicable",
            FixApplicability::MaybeIncorrect => "maybe_incorrect",
        };
        Self {
            message: String::from(rem.message.as_str()),
            edits: rem
                .edits
                .iter()
                .map(|e| TextEditDto::from_domain(e, source))
                .collect(),
            applicability: String::from(applicability),
        }
    }

    fn from_domain_with_index(rem: &Remediation, index: Option<&LineIndex<'_>>) -> Self {
        let applicability = match rem.applicability {
            FixApplicability::MachineApplicable => "machine_applicable",
            FixApplicability::MaybeIncorrect => "maybe_incorrect",
        };
        Self {
            message: String::from(rem.message.as_str()),
            edits: rem
                .edits
                .iter()
                .map(|e| TextEditDto::from_domain_with_index(e, index))
                .collect(),
            applicability: String::from(applicability),
        }
    }
}

/// Concrete `miette`-compatible structured diagnostic DTO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DiagnosticDto {
    /// Stable diagnostic code (`E0xxx..E8xxx`, `W2xxx`, `W3xxx`).
    pub code: String,
    /// Prefixed HPM diagnostic code (`HPM-E0xxx..`).
    pub hpm_code: String,
    /// Severity (`"error"`, `"warning"`, `"note"`).
    pub severity: String,
    /// Primary error/warning summary.
    pub message: String,
    /// Optional primary source span.
    pub primary_span: Option<SourceSpanDto>,
    /// Contextual labeled source spans.
    pub labels: Vec<DiagnosticLabelDto>,
    /// Optional operator help text.
    pub help: Option<String>,
    /// Machine-applicable quick-fix remediations.
    pub remediations: Vec<RemediationDto>,
}

impl DiagnosticDto {
    /// Converts a domain [`Diagnostic`] without source line/col lookup.
    #[must_use]
    pub fn from_domain(diag: &Diagnostic) -> Self {
        Self::from_domain_with_source(diag, None)
    }

    /// Converts a domain [`Diagnostic`] with optional source text for line/column numbers.
    #[must_use]
    pub fn from_domain_with_source(diag: &Diagnostic, source: Option<&str>) -> Self {
        let span_count = usize::from(diag.primary_span.is_some())
            .saturating_add(diag.labels.len())
            .saturating_add(
                diag.remediations
                    .iter()
                    .fold(0usize, |acc, r| acc.saturating_add(r.edits.len())),
            );
        if span_count > 1
            && let Some(src) = source
        {
            let index = LineIndex::new(src);
            return Self::from_domain_with_index(diag, Some(&index));
        }
        let code_str = diag.code.as_str();
        let sev_str = match diag.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
        };
        let primary_span = diag.primary_span.map(|s| {
            source.map_or_else(
                || SourceSpanDto::from_domain(s),
                |src| SourceSpanDto::from_domain_with_source(s, src),
            )
        });
        crate::error::sanitize_diagnostic_dto(Self {
            code: String::from(code_str),
            hpm_code: format!("HPM-{code_str}"),
            severity: String::from(sev_str),
            message: String::from(diag.message.as_str()),
            primary_span,
            labels: diag
                .labels
                .iter()
                .map(|l| DiagnosticLabelDto::from_domain(l, source))
                .collect(),
            help: diag.help.as_deref().map(String::from),
            remediations: diag
                .remediations
                .iter()
                .map(|r| RemediationDto::from_domain(r, source))
                .collect(),
        })
    }

    fn from_domain_with_index(diag: &Diagnostic, index: Option<&LineIndex<'_>>) -> Self {
        let code_str = diag.code.as_str();
        let sev_str = match diag.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
        };
        let primary_span = diag.primary_span.map(|s| {
            index.map_or_else(
                || SourceSpanDto::from_domain(s),
                |idx| SourceSpanDto::from_domain_with_index(s, idx),
            )
        });
        crate::error::sanitize_diagnostic_dto(Self {
            code: String::from(code_str),
            hpm_code: format!("HPM-{code_str}"),
            severity: String::from(sev_str),
            message: String::from(diag.message.as_str()),
            primary_span,
            labels: diag
                .labels
                .iter()
                .map(|l| DiagnosticLabelDto::from_domain_with_index(l, index))
                .collect(),
            help: diag.help.as_deref().map(String::from),
            remediations: diag
                .remediations
                .iter()
                .map(|r| RemediationDto::from_domain_with_index(r, index))
                .collect(),
        })
    }
}

/// Canonical diagnostic collection envelope (`schema_version = "1.0.0"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DiagnosticEnvelopeDto {
    /// Canonical schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Sorted diagnostics.
    pub diagnostics: Vec<DiagnosticDto>,
    /// Count of `error`-severity diagnostics.
    pub error_count: usize,
    /// Count of `warning`-severity diagnostics.
    pub warning_count: usize,
}

impl DiagnosticEnvelopeDto {
    /// Converts a domain [`DiagnosticEnvelope`].
    #[must_use]
    pub fn from_domain(env: &DiagnosticEnvelope, source: Option<&str>) -> Self {
        let index = if env.diagnostics.is_empty() {
            None
        } else {
            source.map(LineIndex::new)
        };
        let mut error_count = 0usize;
        let mut warning_count = 0usize;
        let mut diagnostics = Vec::with_capacity(env.diagnostics.len());
        for d in &env.diagnostics {
            match d.severity {
                Severity::Error => error_count = error_count.saturating_add(1),
                Severity::Warning => warning_count = warning_count.saturating_add(1),
                Severity::Note => {}
            }
            diagnostics.push(DiagnosticDto::from_domain_with_index(d, index.as_ref()));
        }
        Self {
            schema_version: String::from(env.schema_version.as_str()),
            diagnostics,
            error_count,
            warning_count,
        }
    }
}

// ============================================================================
// Dual Valuation, Claim Graph & Portfolio DTOs (SPEC-04 / SPEC-09 / SPEC-10)
// ============================================================================

/// Pinned block reference DTO (`EIP-1898`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BlockRefDto {
    /// Canonical chain slug (`"mainnet"`, `"base"`, `"optimism"`, `"arbitrum"`).
    pub chain: String,
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block height.
    pub number: u64,
    /// Canonical 32-byte block hash (`0x`-prefixed hex).
    pub hash: String,
    /// Parent block hash (`0x`-prefixed hex).
    pub parent_hash: String,
    /// State root hash (`0x`-prefixed hex).
    pub state_root: String,
    /// Block Unix timestamp in seconds.
    pub timestamp: u64,
}

impl BlockRefDto {
    /// Converts a domain [`BlockRef`].
    #[must_use]
    pub fn from_domain(block: BlockRef) -> Self {
        Self {
            chain: String::from(block.chain.slug()),
            chain_id: block.chain.chain_id().0,
            number: block.number,
            hash: format!("{:#x}", block.hash),
            parent_hash: format!("{:#x}", block.parent_hash),
            state_root: format!("{:#x}", block.state_root),
            timestamp: block.timestamp,
        }
    }
}

/// Signed base-currency amount DTO (zero floats; `raw_signed` is exact base-10 integer string).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SignedBaseAmountWire {
    /// Denominator asset identifier (`"<chain_id>:<EIP-55>"` or `"<chain_id>:native"`).
    pub denom: String,
    /// Signed exact smallest base-unit integer string (canonical input for `Intl.NumberFormat`).
    pub raw_signed: String,
    /// Preformatted display string reserved for CLI/CSV exports.
    pub display: String,
}

impl SignedBaseAmountWire {
    /// Converts a domain [`SignedBaseAmountDto`].
    #[must_use]
    pub fn from_domain(amt: &SignedBaseAmountDto) -> Self {
        Self {
            denom: format!("{}", amt.denom),
            raw_signed: String::from(amt.raw_signed.as_str()),
            display: String::from(amt.display.as_str()),
        }
    }

    fn from_domain_cached(amt: &SignedBaseAmountDto, cached_base: &CachedAssetId) -> Self {
        Self {
            denom: cached_base.format_owned(amt.denom),
            raw_signed: String::from(amt.raw_signed.as_str()),
            display: String::from(amt.display.as_str()),
        }
    }
}

/// Exact decomposition of the dual-valuation spread (`onchain_mark - swap_realizable`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FrictionBreakdownDto {
    /// AMM price impact and slippage in smallest units of `base_currency`.
    pub slippage_base: String,
    /// Protocol entry/exit/withdrawal fees in smallest units of `base_currency`.
    pub protocol_exit_fees_base: String,
    /// L1/L2 execution gas + Base L1 DA + operator fees in smallest units of `base_currency`.
    pub gas_cost_base: String,
    /// Unexplained depeg, hidden transfer tax, or trap leak in smallest units of `base_currency`.
    pub unexplained_leak_base: String,
}

impl FrictionBreakdownDto {
    /// Converts a domain [`FrictionBreakdown`].
    #[must_use]
    pub fn from_domain(fb: &FrictionBreakdown) -> Self {
        Self {
            slippage_base: String::from(fb.slippage_base.as_str()),
            protocol_exit_fees_base: String::from(fb.protocol_exit_fees_base.as_str()),
            gas_cost_base: String::from(fb.gas_cost_base.as_str()),
            unexplained_leak_base: String::from(fb.unexplained_leak_base.as_str()),
        }
    }
}

/// Canonical Dual Valuation DTO aligned 1:1 with `SPEC-03`, `SPEC-04`, `SPEC-09`, and `SPEC-10`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DualValuationDto {
    /// Denominator currency asset identifier.
    pub base_currency: String,
    /// Mark-to-model valuation outcome (`"valued"`, `"locked"`, `"unpriced"`, `"no_executable_route"`, `"incomplete"`).
    pub mark_outcome: String,
    /// Realizable unwind valuation outcome.
    pub unwind_outcome: String,
    /// Mark-to-model / onchain accounting worth (exact integer string, or null if `unpriced`).
    pub onchain_mark_base: Option<String>,
    /// REVM-verified realizable full unwind worth net of friction (or null if locked/no route).
    pub swap_realizable_base: Option<String>,
    /// Joint portfolio unwind share capturing shared liquidity depth & netting.
    pub joint_realizable_base: Option<String>,
    /// Signed decimal string `onchain_mark_base - swap_realizable_base`.
    pub inefficiency_gap_base: Option<String>,
    /// Conservative ceiling-rounded spread in basis points.
    pub inefficiency_gap_bps: Option<u32>,
    /// Explicit decomposition of exit friction.
    pub friction_breakdown: FrictionBreakdownDto,
    /// Classification (`"nominal"`, `"elevated_friction"`, `"high_illiquidity"`, `"critical_anomaly_or_trap"`, `"incomplete"`).
    pub status: String,
    /// Completeness (`"complete"`, `"partial"`, `"unavailable"`).
    pub completeness: String,
}

impl DualValuationDto {
    /// Converts a domain [`DualValuation`].
    #[must_use]
    pub fn from_domain(dv: &DualValuation) -> Self {
        let cached_base = CachedAssetId::new(dv.base_currency);
        Self::from_domain_cached(dv, &cached_base)
    }

    fn from_domain_cached(dv: &DualValuation, cached_base: &CachedAssetId) -> Self {
        Self {
            base_currency: cached_base.format_owned(dv.base_currency),
            mark_outcome: String::from(valuation_outcome_str(dv.mark_outcome)),
            unwind_outcome: String::from(valuation_outcome_str(dv.unwind_outcome)),
            onchain_mark_base: dv.onchain_mark_base.as_deref().map(String::from),
            swap_realizable_base: dv.swap_realizable_base.as_deref().map(String::from),
            joint_realizable_base: dv.joint_realizable_base.as_deref().map(String::from),
            inefficiency_gap_base: dv.inefficiency_gap_base.as_deref().map(String::from),
            inefficiency_gap_bps: dv.inefficiency_gap_bps,
            friction_breakdown: FrictionBreakdownDto::from_domain(&dv.friction_breakdown),
            status: String::from(inefficiency_status_str(dv.status)),
            completeness: String::from(completeness_str(dv.completeness)),
        }
    }
}

/// Single yield/cost attribution item inside a position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct YieldBreakdownItemDto {
    /// Attribution category (`"principal"`, `"native_yield"`, `"swap_fees"`, `"incentive_emissions"`, `"borrow_interest_paid"`, `"protocol_fees_paid"`, `"gas_fees_paid"`, `"price_move_and_il"`).
    pub kind: String,
    /// Optional underlying token asset identifier.
    pub source_asset: Option<String>,
    /// Signed base-currency contribution.
    pub amount_base: SignedBaseAmountWire,
}

impl YieldBreakdownItemDto {
    /// Converts a domain [`YieldBreakdownItem`].
    #[must_use]
    pub fn from_domain(item: &YieldBreakdownItem) -> Self {
        Self {
            kind: String::from(yield_component_str(item.kind)),
            source_asset: item.source_asset.map(|a| format!("{a}")),
            amount_base: SignedBaseAmountWire::from_domain(&item.amount_base),
        }
    }

    fn from_domain_cached(item: &YieldBreakdownItem, cached_base: &CachedAssetId) -> Self {
        Self {
            kind: String::from(yield_component_str(item.kind)),
            source_asset: item.source_asset.map(|a| cached_base.format_owned(a)),
            amount_base: SignedBaseAmountWire::from_domain_cached(&item.amount_base, cached_base),
        }
    }
}

/// Recursive nested position tree node aligned 1:1 with `SPEC-04 §2.2` and `SPEC-09 §4.4`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PositionNodeDto {
    /// Logical position identifier.
    pub position_id: String,
    /// Display label.
    pub label: String,
    /// Chain slug (`"mainnet"`, `"base"`, etc.).
    pub chain: String,
    /// Protocol slug.
    pub protocol: String,
    /// Zero-based nesting depth (`0` = root).
    pub layer_depth: u8,
    /// Semantic layer kind (`"funding_root"`, `"lst_lrt"`, `"clmm_vault_wrapper"`, `"yield_tokenization"`).
    pub layer_kind: String,
    /// `true` for look-through inner layers (NEVER double-counted in parent or portfolio NAV!).
    pub is_look_through_only: bool,
    /// Receipt asset identifier.
    pub receipt_asset: String,
    /// Exact unsigned integer string of receipt balance.
    pub receipt_quantity_raw: String,
    /// Base denominator currency.
    pub base_currency: String,
    /// Principal cost basis.
    pub principal_base: SignedBaseAmountWire,
    /// Accrued organic yield.
    pub accrued_yield_base: SignedBaseAmountWire,
    /// Protocol incentive emissions.
    pub incentives_base: SignedBaseAmountWire,
    /// Protocol and gas fees paid.
    pub fees_base: SignedBaseAmountWire,
    /// Realized `PnL`.
    pub realized_pnl_base: SignedBaseAmountWire,
    /// Unrealized `PnL`.
    pub unrealized_pnl_base: SignedBaseAmountWire,
    /// Granular component breakdown.
    pub yield_breakdown: Vec<YieldBreakdownItemDto>,
    /// Dual valuation (onchain mark vs. realizable unwind).
    pub dual_valuation: DualValuationDto,
    /// Optional lending health factor in bps (`None` when no debt).
    pub health_factor_bps: Option<u32>,
    /// Propagated risk warnings (preserved even when parent is collapsed in UI).
    pub risk_flags: Vec<String>,
    /// Nested child layers.
    #[schema(no_recursion)]
    pub children: Vec<Self>,
}

impl PositionNodeDto {
    /// Converts a domain [`PositionNode`] recursively.
    #[must_use]
    pub fn from_domain(node: &PositionNode) -> Self {
        let cached_base = CachedAssetId::new(node.base_currency);
        Self::from_domain_cached(node, &cached_base)
    }

    fn from_domain_cached(node: &PositionNode, cached_base: &CachedAssetId) -> Self {
        Self {
            position_id: String::from(node.position_id.as_str()),
            label: String::from(node.label.as_str()),
            chain: String::from(node.chain.slug()),
            protocol: String::from(node.protocol.as_str()),
            layer_depth: node.layer_depth,
            layer_kind: String::from(node.layer_kind.as_str()),
            is_look_through_only: node.is_look_through_only,
            receipt_asset: cached_base.format_owned(node.receipt_asset),
            receipt_quantity_raw: String::from(node.receipt_quantity_raw.as_str()),
            base_currency: cached_base.format_owned(node.base_currency),
            principal_base: SignedBaseAmountWire::from_domain_cached(
                &node.principal_base,
                cached_base,
            ),
            accrued_yield_base: SignedBaseAmountWire::from_domain_cached(
                &node.accrued_yield_base,
                cached_base,
            ),
            incentives_base: SignedBaseAmountWire::from_domain_cached(
                &node.incentives_base,
                cached_base,
            ),
            fees_base: SignedBaseAmountWire::from_domain_cached(&node.fees_base, cached_base),
            realized_pnl_base: SignedBaseAmountWire::from_domain_cached(
                &node.realized_pnl_base,
                cached_base,
            ),
            unrealized_pnl_base: SignedBaseAmountWire::from_domain_cached(
                &node.unrealized_pnl_base,
                cached_base,
            ),
            yield_breakdown: node
                .yield_breakdown
                .iter()
                .map(|item| YieldBreakdownItemDto::from_domain_cached(item, cached_base))
                .collect(),
            dual_valuation: DualValuationDto::from_domain_cached(&node.dual_valuation, cached_base),
            health_factor_bps: node.health_factor_bps,
            risk_flags: node
                .risk_flags
                .iter()
                .map(|f| String::from(f.as_str()))
                .collect(),
            children: node
                .children
                .iter()
                .map(|child| Self::from_domain_cached(child, cached_base))
                .collect(),
        }
    }
}

/// Deduplicated `FC-09` Claim Graph summary returned alongside positions & simulations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ClaimGraphSummaryDto {
    /// Base denominator currency.
    pub base_currency: String,
    /// Count of owned (`Held`) custody roots summed into portfolio NAV.
    pub held_root_count: usize,
    /// Count of look-through (`LookThroughOnly` / pledged) inner layers excluded from double-counting.
    pub excluded_look_through_count: usize,
    /// Gross mark NAV before liabilities (exact integer string).
    pub gross_mark_base: String,
    /// Gross realizable unwind NAV bounded by exit capacity (exact integer string).
    pub gross_realizable_base: String,
    /// Total debt liabilities in base units (exact integer string).
    pub total_liabilities_base: String,
    /// Net deduplicated mark NAV (exact integer string).
    pub net_mark_base: String,
    /// Net deduplicated realizable unwind NAV (exact integer string).
    pub net_realizable_base: String,
    /// Haircut applied by finite exit liquidity capacity (`FC-09`).
    pub capacity_haircut_base: String,
}

impl ClaimGraphSummaryDto {
    /// Converts a `hpm_accounting::DeduplicatedNavSummary`.
    #[must_use]
    pub fn from_accounting(
        base_currency: AssetId,
        nav: &hpm_accounting::DeduplicatedNavSummary,
    ) -> Self {
        Self {
            base_currency: format!("{base_currency}"),
            held_root_count: nav.held_root_count,
            excluded_look_through_count: nav.excluded_look_through_count,
            gross_mark_base: format!("{}", nav.gross_mark_base),
            gross_realizable_base: format!("{}", nav.gross_realizable_base),
            total_liabilities_base: format!("{}", nav.deducted_liabilities_base),
            net_mark_base: format!("{}", nav.net_mark_base),
            net_realizable_base: format!("{}", nav.net_realizable_base),
            capacity_haircut_base: format!("{}", nav.capacity_haircut_base),
        }
    }

    /// Converts a lightweight `hpm_accounting::DeduplicatedNavTotals` (zero per-root hashing).
    #[must_use]
    pub fn from_accounting_totals(
        base_currency: AssetId,
        nav: &hpm_accounting::DeduplicatedNavTotals,
    ) -> Self {
        Self {
            base_currency: format!("{base_currency}"),
            held_root_count: nav.held_root_count,
            excluded_look_through_count: nav.excluded_look_through_count,
            gross_mark_base: format!("{}", nav.gross_mark_base),
            gross_realizable_base: format!("{}", nav.gross_realizable_base),
            total_liabilities_base: format!("{}", nav.deducted_liabilities_base),
            net_mark_base: format!("{}", nav.net_mark_base),
            net_realizable_base: format!("{}", nav.net_realizable_base),
            capacity_haircut_base: format!("{}", nav.capacity_haircut_base),
        }
    }
}

/// Top-level portfolio snapshot response (`GET /v1/positions`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PortfolioSnapshotDto {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Portfolio owner EIP-55 EVM address.
    pub owner: String,
    /// Portfolio accounting denominator currency.
    pub base_currency: String,
    /// Pinned block references across all observed chains.
    pub block_refs: Vec<BlockRefDto>,
    /// Observation timestamp in Unix milliseconds.
    pub observed_unix_ms: u64,
    /// Deduplicated portfolio-level dual valuation.
    pub total_dual_valuation: DualValuationDto,
    /// Total principal cost basis.
    pub total_principal_base: SignedBaseAmountWire,
    /// Total accrued organic yield.
    pub total_accrued_yield_base: SignedBaseAmountWire,
    /// Total incentive emissions.
    pub total_incentives_base: SignedBaseAmountWire,
    /// Total protocol and gas fees paid.
    pub total_fees_base: SignedBaseAmountWire,
    /// Total realized `PnL`.
    pub total_realized_pnl_base: SignedBaseAmountWire,
    /// Total unrealized `PnL`.
    pub total_unrealized_pnl_base: SignedBaseAmountWire,
    /// Top-level recursive position trees.
    pub positions: Vec<PositionNodeDto>,
    /// Overall completeness status (`"complete"`, `"partial"`, `"unavailable"`).
    pub completeness: String,
    /// Optional deduplicated `FC-09` claim-graph summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_graph: Option<ClaimGraphSummaryDto>,
}

type DtoEip55CacheSlot = Option<(alloy_primitives::Address, [u8; 42])>;

std::thread_local! {
    static DTO_EIP55_CACHE: std::cell::RefCell<[DtoEip55CacheSlot; 512]> =
        const { std::cell::RefCell::new([None; 512]) };
}

#[inline]
fn dto_eip55_cache_slot(addr: alloy_primitives::Address) -> usize {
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
    ] = addr.into_array();
    let w0 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let w1 = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let w2 = u64::from(u32::from_le_bytes([b16, b17, b18, b19]));
    let mixed =
        (w0 ^ w1.rotate_left(17) ^ w2.rotate_left(35)).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 55;
    usize::try_from(mixed).unwrap_or(0)
}

#[inline]
fn format_dto_eip55_cached(addr: alloy_primitives::Address) -> String {
    DTO_EIP55_CACHE.with(|cell| {
        let Ok(mut cache) = cell.try_borrow_mut() else {
            return addr.to_checksum(None);
        };
        let idx = dto_eip55_cache_slot(addr);
        let Some(slot) = cache.get_mut(idx) else {
            return addr.to_checksum(None);
        };
        if let Some((cached_addr, bytes)) = *slot
            && cached_addr == addr
            && let Ok(s) = std::str::from_utf8(&bytes)
        {
            return String::from(s);
        }
        let checksum = addr.to_checksum(None);
        if let Ok(bytes) = <[u8; 42]>::try_from(checksum.as_bytes()) {
            *slot = Some((addr, bytes));
        }
        checksum
    })
}

#[inline]
fn format_dto_selector_0x(selector: [u8; 4]) -> String {
    let mut buf = [b'0', b'x', 0, 0, 0, 0, 0, 0, 0, 0];
    if let Some(hex_dst) = buf.get_mut(2..)
        && alloy_primitives::hex::encode_to_slice(selector, hex_dst).is_ok()
        && let Ok(s) = std::str::from_utf8(&buf)
    {
        return String::from(s);
    }
    format!("0x{}", hex::encode(selector))
}

#[inline]
fn format_dto_b256_0x(hash: alloy_primitives::B256) -> String {
    let mut buf = [0u8; 66];
    if let Some((prefix, hex_dst)) = buf.split_at_mut_checked(2) {
        prefix.copy_from_slice(b"0x");
        if alloy_primitives::hex::encode_to_slice(hash.as_slice(), hex_dst).is_ok()
            && let Ok(s) = std::str::from_utf8(&buf)
        {
            return String::from(s);
        }
    }
    format!("{hash:#x}")
}

#[inline]
fn format_dto_bytes_0x(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::from("0x");
    }
    let Some(hex_len) = bytes.len().checked_mul(2) else {
        return format!("0x{}", hex::encode(bytes));
    };
    let Some(total_len) = hex_len.checked_add(2) else {
        return format!("0x{}", hex::encode(bytes));
    };
    let mut buf = vec![0u8; total_len];
    if let Some((prefix, hex_dst)) = buf.split_at_mut_checked(2) {
        prefix.copy_from_slice(b"0x");
        if alloy_primitives::hex::encode_to_slice(bytes, hex_dst).is_ok()
            && let Ok(s) = String::from_utf8(buf)
        {
            return s;
        }
    }
    format!("0x{}", hex::encode(bytes))
}

#[inline]
fn format_dto_u256_dec(val: alloy_primitives::U256) -> String {
    if val.is_zero() {
        String::from("0")
    } else {
        format!("{val}")
    }
}

impl PortfolioSnapshotDto {
    /// Converts a domain [`PortfolioSnapshot`].
    #[must_use]
    pub fn from_domain(
        snapshot: &PortfolioSnapshot,
        claim_graph: Option<ClaimGraphSummaryDto>,
    ) -> Self {
        let cached_base = CachedAssetId::new(snapshot.base_currency);
        Self {
            schema_version: String::from(snapshot.schema_version.as_str()),
            owner: format_dto_eip55_cached(snapshot.owner),
            base_currency: String::from(cached_base.as_str()),
            block_refs: snapshot
                .block_refs
                .iter()
                .copied()
                .map(BlockRefDto::from_domain)
                .collect(),
            observed_unix_ms: snapshot.observed_unix_ms,
            total_dual_valuation: DualValuationDto::from_domain_cached(
                &snapshot.total_dual_valuation,
                &cached_base,
            ),
            total_principal_base: SignedBaseAmountWire::from_domain_cached(
                &snapshot.total_principal_base,
                &cached_base,
            ),
            total_accrued_yield_base: SignedBaseAmountWire::from_domain_cached(
                &snapshot.total_accrued_yield_base,
                &cached_base,
            ),
            total_incentives_base: SignedBaseAmountWire::from_domain_cached(
                &snapshot.total_incentives_base,
                &cached_base,
            ),
            total_fees_base: SignedBaseAmountWire::from_domain_cached(
                &snapshot.total_fees_base,
                &cached_base,
            ),
            total_realized_pnl_base: SignedBaseAmountWire::from_domain_cached(
                &snapshot.total_realized_pnl_base,
                &cached_base,
            ),
            total_unrealized_pnl_base: SignedBaseAmountWire::from_domain_cached(
                &snapshot.total_unrealized_pnl_base,
                &cached_base,
            ),
            positions: snapshot
                .positions
                .iter()
                .map(|node| PositionNodeDto::from_domain_cached(node, &cached_base))
                .collect(),
            completeness: String::from(completeness_str(snapshot.completeness)),
            claim_graph,
        }
    }
}

// ============================================================================
// POST /v1/compile DTOs
// ============================================================================

/// Request payload for `POST /v1/compile`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CompileRequest {
    /// Logical HCL filename shown in diagnostics (defaults to `"strategy.hcl"`).
    #[serde(default)]
    pub path: Option<String>,
    /// UTF-8 strategy HCL source text.
    pub source: String,
    /// Compilation mode (`"check"` default, or `"plan"` failing closed on unbound vars).
    #[serde(default)]
    pub mode: Option<String>,
    /// Optional input variable bindings (`input.<k>` / `var.<k>`).
    #[serde(default)]
    pub input_bindings: BTreeMap<String, String>,
    /// Include plain-text `miette` formatted report in response.
    #[serde(default)]
    pub render_miette: bool,
}

/// Workspace metadata compiled from HCL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct WorkspaceMetadataDto {
    /// Workspace or portfolio name.
    pub name: String,
    /// Schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Default onchain execution backend (`"weiroll"`, `"makina:..."`, `"multicall3"`, `"raw_calldata"`).
    pub default_backend: String,
    /// Default cross-chain async execution strategy (`"parallel_pre_async"` or `"sequential_source_first"`).
    pub async_strategy: String,
    /// Optional portfolio denominator currency.
    pub base_currency: Option<String>,
    /// Optional default beneficial owner EIP-55 address.
    pub default_owner: Option<String>,
}

impl WorkspaceMetadataDto {
    /// Converts `hpm_hcl::WorkspaceMetadata`.
    #[must_use]
    pub fn from_hcl(ws: &WorkspaceMetadata) -> Self {
        Self {
            name: String::from(ws.name.as_str()),
            schema_version: String::from(ws.schema_version.as_str()),
            default_backend: execution_target_label(ws.default_backend),
            async_strategy: String::from(async_strategy_str(ws.async_strategy)),
            base_currency: ws.base_currency.map(|a| format!("{a}")),
            default_owner: ws.default_owner.map(format_dto_eip55_cached),
        }
    }
}

/// Compiled HCL position summary DTO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompiledPositionDto {
    /// Logical position ID.
    pub id: String,
    /// Optional parent position ID.
    pub parent: Option<String>,
    /// Zero-based layer depth.
    pub layer_depth: u8,
    /// Chain slug.
    pub chain: String,
    /// Beneficial owner EIP-55 address.
    pub owner: String,
    /// Protocol slug (built-in or custom `.hcl`).
    pub protocol: Option<String>,
    /// Optional underlying protocol slug wrapped by a vault wrapper.
    pub underlying_protocol: Option<String>,
    /// Accounting denominator currency.
    pub base_currency: String,
    /// Layer kind label.
    pub layer_kind: String,
    /// Receipt standard (`"native"`, `"erc20"`, `"erc4626"`, `"erc721"`, etc.).
    pub receipt_standard: String,
    /// Receipt asset identifier.
    pub receipt_asset: String,
    /// Optional pool/vault contract EIP-55 address.
    pub pool_address: Option<String>,
    /// Unique custody root BLAKE3 commitment (`FC-09`).
    pub custody_root: String,
}

impl CompiledPositionDto {
    /// Converts a `hpm_hcl::CompiledPosition`.
    #[must_use]
    pub fn from_hcl(pos: &CompiledPosition) -> Self {
        let protocol = pos
            .protocol_slug
            .as_deref()
            .map(String::from)
            .or_else(|| pos.protocol.map(|p| format!("{p}")));
        Self {
            id: String::from(pos.id.as_str()),
            parent: pos.parent.as_ref().map(|p| String::from(p.as_str())),
            layer_depth: pos.layer_depth,
            chain: String::from(pos.chain.slug()),
            owner: format_dto_eip55_cached(pos.owner),
            protocol,
            underlying_protocol: pos.underlying_protocol.map(|p| format!("{p}")),
            base_currency: format!("{}", pos.base_currency),
            layer_kind: String::from(pos.layer_kind.as_str()),
            receipt_standard: format!("{:?}", pos.receipt_standard),
            receipt_asset: format!("{}", pos.receipt_asset),
            pool_address: pos.pool_address.map(format_dto_eip55_cached),
            custody_root: format_dto_b256_0x(pos.custody_root),
        }
    }
}

/// Summary of a compiled typed SSA IR action node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompiledActionDto {
    /// Dense SSA node ID.
    pub node_id: u32,
    /// Semantic action label from HCL.
    pub label: String,
    /// Action operation label.
    pub op: String,
    /// Chain slug.
    pub chain: String,
    /// Execution stage (`"compile_pure"`, `"snapshot"`, `"transaction"`, `"post_receipt"`).
    pub stage: String,
}

/// Executable onchain call extracted directly from Stage-1 HCL compilation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompiledContractCallDto {
    /// Corresponding SSA node ID.
    pub node_id: u32,
    /// Action label (`call.<name>`).
    pub label: String,
    /// Target EVM chain slug.
    pub chain: String,
    /// Verified target contract EIP-55 address.
    pub target: String,
    /// Scoped HCL contract alias.
    pub contract_alias: String,
    /// ABI function name (if typed ABI call).
    pub method_name: Option<String>,
    /// 4-byte Solidity function selector (`0x`-prefixed hex).
    pub selector_hex: Option<String>,
    /// Payable native ETH value in wei (exact decimal string).
    pub native_value_wei: String,
    /// Complete ABI-encoded static calldata (`0x`-prefixed hex) when all args are compile-time constants.
    pub encoded_calldata_hex: Option<String>,
    /// Number of ABI call arguments.
    pub arg_count: usize,
}

impl CompiledContractCallDto {
    /// Converts a `hpm_hcl::CompiledContractCall`.
    #[must_use]
    pub fn from_hcl(call: &CompiledContractCall) -> Self {
        Self {
            node_id: call.node_id.0,
            label: String::from(call.label.as_str()),
            chain: String::from(call.chain.slug()),
            target: format_dto_eip55_cached(call.target),
            contract_alias: String::from(call.contract_alias.as_str()),
            method_name: call.method_name.as_deref().map(String::from),
            selector_hex: call.selector.map(format_dto_selector_0x),
            native_value_wei: format_dto_u256_dec(call.native_value),
            encoded_calldata_hex: call.encoded_calldata.as_deref().map(format_dto_bytes_0x),
            arg_count: call.args.len(),
        }
    }
}

/// Response payload for `POST /v1/compile`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompileResponse {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// `true` iff compilation succeeded with zero error diagnostics.
    pub success: bool,
    /// Canonical BLAKE3 `ProgramId` (`0x`-prefixed hex) when `success == true` (distinct from `ExecutionId`!).
    pub program_id: Option<String>,
    /// Structured `miette`-compatible diagnostics (errors, warnings, notes).
    pub diagnostics: DiagnosticEnvelopeDto,
    /// Optional rendered plain-text `miette` report when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rendered_diagnostics: Option<String>,
    /// Compiled workspace metadata.
    pub workspace: Option<WorkspaceMetadataDto>,
    /// Compiled nested positions in declaration order.
    pub positions: Vec<CompiledPositionDto>,
    /// Compiled SSA IR action nodes.
    pub actions: Vec<CompiledActionDto>,
    /// Compiled concrete onchain contract calls.
    pub contract_calls: Vec<CompiledContractCallDto>,
    /// Protocol slugs declared or imported by the compiled strategy.
    pub protocols_used: Vec<String>,
}

impl CompileResponse {
    /// Builds a [`CompileResponse`] from a [`hpm_hcl::CompileOutcome`].
    #[must_use]
    pub fn from_outcome(
        outcome: &hpm_hcl::CompileOutcome,
        source: &str,
        rendered_diagnostics: Option<String>,
    ) -> Self {
        Self::from_compile_parts(
            outcome.program.as_ref(),
            &outcome.diagnostics,
            source,
            rendered_diagnostics,
        )
    }

    /// Use the same serialization and redaction for fresh and cached diagnostics.
    pub(crate) fn from_compile_parts(
        program: Option<&CompiledProgram>,
        diagnostics: &DiagnosticEnvelope,
        source: &str,
        rendered_diagnostics: Option<String>,
    ) -> Self {
        let diagnostics = DiagnosticEnvelopeDto::from_domain(diagnostics, Some(source));
        let rendered_diagnostics =
            rendered_diagnostics.map(|s| crate::error::redact_secrets(s.as_str()));
        if let Some(program) = program {
            Self::from_program(program, diagnostics, rendered_diagnostics)
        } else {
            Self {
                schema_version: String::from(SCHEMA_VERSION),
                success: false,
                program_id: None,
                diagnostics,
                rendered_diagnostics,
                workspace: None,
                positions: Vec::new(),
                actions: Vec::new(),
                contract_calls: Vec::new(),
                protocols_used: Vec::new(),
            }
        }
    }

    /// Builds a successful [`CompileResponse`] from a [`CompiledProgram`].
    #[must_use]
    pub fn from_program(
        program: &CompiledProgram,
        diagnostics: DiagnosticEnvelopeDto,
        rendered_diagnostics: Option<String>,
    ) -> Self {
        let rendered_diagnostics =
            rendered_diagnostics.map(|s| crate::error::redact_secrets(s.as_str()));
        let actions: Vec<CompiledActionDto> = program
            .ir
            .graph
            .nodes()
            .iter()
            .map(|n| CompiledActionDto {
                node_id: n.id.0,
                label: String::from(n.label.as_str()),
                op: format!("{:?}", n.op),
                chain: String::from(n.chain.slug()),
                stage: format!("{:?}", n.stage),
            })
            .collect();
        let protocols_used: Vec<String> = program
            .protocols
            .keys()
            .map(|k| String::from(k.as_str()))
            .collect();
        Self {
            schema_version: String::from(SCHEMA_VERSION),
            success: !diagnostics
                .diagnostics
                .iter()
                .any(|d| d.severity == "error"),
            program_id: Some(format_dto_b256_0x(program.program_id.0)),
            diagnostics,
            rendered_diagnostics,
            workspace: Some(WorkspaceMetadataDto::from_hcl(&program.workspace)),
            positions: program
                .positions
                .iter()
                .map(CompiledPositionDto::from_hcl)
                .collect(),
            actions,
            contract_calls: program
                .contract_calls
                .iter()
                .map(CompiledContractCallDto::from_hcl)
                .collect(),
            protocols_used,
        }
    }
}

// ============================================================================
// Flow DAG, Plan & Simulation DTOs (POST /v1/plan, POST /v1/simulate)
// ============================================================================

/// Token quantity DTO inside Flow DAG nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TokenAmountWire {
    /// Asset identifier.
    pub asset: String,
    /// Exact unsigned integer string in smallest units.
    pub amount_raw: String,
    /// Human-readable formatted string.
    pub display: String,
}

impl TokenAmountWire {
    /// Converts a domain [`TokenAmountDto`].
    #[must_use]
    pub fn from_domain(t: &TokenAmountDto) -> Self {
        Self {
            asset: format!("{}", t.asset),
            amount_raw: String::from(t.amount_raw.as_str()),
            display: String::from(t.display.as_str()),
        }
    }
}

/// Flow DAG vertex DTO (`SPEC-02 §5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FlowNodeDto {
    /// Dense arena index.
    pub idx: u32,
    /// Display label.
    pub label: String,
    /// Node action kind (`"deposit"`, `"convex_swap"`, `"bridge"`, `"assert"`, etc.).
    pub kind: String,
    /// Execution chain slug.
    pub chain: String,
    /// Optional logical position ID.
    pub position_id: Option<String>,
    /// Optional protocol-specific 32-byte pool/market identifier (`0x`-prefixed hex, e.g., Uniswap v4 `PoolId`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_id: Option<String>,
    /// Execution wave (`0` = pre-async, `1+` = post-async).
    pub wave: u16,
    /// Optional owning atomic bundle ID.
    pub bundle_id: Option<u32>,
    /// Coarse stage.
    pub stage: String,
    /// Evaluation state (`"ready"`, `"optimized_away"`, `"blocked"`, `"failed"`).
    pub state: String,
    /// Input tokens.
    pub token_in: Vec<TokenAmountWire>,
    /// Output tokens.
    pub token_out: Vec<TokenAmountWire>,
    /// Optional exact full-width minimum acceptable output floor for a swap leg.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_amount_out: Option<TokenAmountWire>,
    /// Optional HCL source span.
    pub source_span: Option<SourceSpanDto>,
    /// Optional lowered ABI call expression (e.g., `WETH9.deposit{value: 12.5 ETH}()`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi_call: Option<String>,
}

impl FlowNodeDto {
    /// Converts a domain [`FlowNode`].
    #[must_use]
    pub fn from_domain(node: &FlowNode) -> Self {
        Self {
            idx: node.idx.0,
            label: String::from(node.label.as_str()),
            kind: String::from(flow_node_kind_str(node.kind)),
            chain: String::from(node.chain.slug()),
            position_id: node.position_id.as_ref().map(|p| String::from(p.as_str())),
            pool_id: node.pool_id.map(format_dto_b256_0x),
            wave: node.wave,
            bundle_id: node.bundle_id,
            stage: format!("{:?}", node.stage),
            state: String::from(node_state_str(node.state)),
            token_in: node
                .token_in
                .iter()
                .map(TokenAmountWire::from_domain)
                .collect(),
            token_out: node
                .token_out
                .iter()
                .map(TokenAmountWire::from_domain)
                .collect(),
            min_amount_out: node
                .min_amount_out
                .as_ref()
                .map(TokenAmountWire::from_domain),
            source_span: node.source_span.map(SourceSpanDto::from_domain),
            abi_call: None,
        }
    }
}

/// Flow DAG edge DTO (`SPEC-02 §5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FlowEdgeDto {
    /// Source node index.
    pub from: u32,
    /// Destination node index.
    pub to: u32,
    /// Dependency kind (`"token_flow"`, `"runtime_binding"`, `"resource_order"`, `"async_bridge_arrival"`, `"snapshot_guard"`).
    pub kind: String,
    /// Optional transferred asset identifier.
    pub asset: Option<String>,
    /// Optional raw integer amount.
    pub amount_raw: Option<String>,
    /// Optional base-currency valuation raw string.
    pub base_value_raw: Option<String>,
}

impl FlowEdgeDto {
    /// Converts a domain [`FlowEdge`].
    #[must_use]
    pub fn from_domain(edge: &FlowEdge) -> Self {
        Self {
            from: edge.from.0,
            to: edge.to.0,
            kind: String::from(dependency_kind_str(edge.kind)),
            asset: edge.asset.map(|a| format!("{a}")),
            amount_raw: edge.amount_raw.as_deref().map(String::from),
            base_value_raw: edge.base_value_raw.as_deref().map(String::from),
        }
    }
}

/// Cross-chain asynchronous settlement boundary DTO (`FC-07`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AsyncBoundaryDto {
    /// Unique boundary ID.
    pub boundary_id: u32,
    /// Source execution wave.
    pub from_wave: u16,
    /// Destination execution wave.
    pub to_wave: u16,
    /// Source chain slug.
    pub source_chain: String,
    /// Destination chain slug.
    pub dest_chain: String,
    /// Selected bridge protocol tag.
    pub bridge_protocol: String,
    /// Source atomic bundle ID.
    pub source_bundle_id: u32,
    /// Dependent destination bundle IDs gated behind this boundary.
    pub dependent_bundle_ids: Vec<u32>,
    /// Median expected settlement latency in seconds.
    pub expected_arrival_p50_secs: u64,
    /// 95th-percentile expected settlement latency in seconds.
    pub expected_arrival_p95_secs: u64,
    /// Always `true`: fresh local REVM re-simulation is mandatory upon arrival.
    pub requires_fresh_resimulation: bool,
    /// Always `true`: explicit operator re-approval is mandatory upon arrival.
    pub requires_explicit_approval: bool,
    /// Lifecycle status (`"pending"`, `"in_flight"`, `"awaiting_resimulation"`, `"approved"`, `"settled"`, `"refund_recovery"`).
    pub status: String,
}

impl AsyncBoundaryDto {
    /// Converts a domain [`AsyncBoundary`].
    #[must_use]
    pub fn from_domain(b: &AsyncBoundary) -> Self {
        Self {
            boundary_id: b.boundary_id,
            from_wave: b.from_wave,
            to_wave: b.to_wave,
            source_chain: String::from(b.source_chain.slug()),
            dest_chain: String::from(b.dest_chain.slug()),
            bridge_protocol: String::from(b.bridge_protocol.as_str()),
            source_bundle_id: b.source_bundle_id,
            dependent_bundle_ids: {
                let mut ids = Vec::with_capacity(b.dependent_bundle_ids.len());
                ids.extend_from_slice(&b.dependent_bundle_ids);
                ids
            },
            expected_arrival_p50_secs: b.expected_arrival_p50_secs,
            expected_arrival_p95_secs: b.expected_arrival_p95_secs,
            requires_fresh_resimulation: b.requires_fresh_resimulation,
            requires_explicit_approval: b.requires_explicit_approval,
            status: String::from(async_boundary_status_str(b.status)),
        }
    }
}

/// Netted opposing token flow record DTO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NettedFlowRecordDto {
    /// Chain slug.
    pub chain: String,
    /// Netted asset identifier.
    pub asset: String,
    /// Raw amount cancelled internally at 0 bps DEX fee.
    pub netted_amount_raw: String,
    /// Supplying position ID.
    pub supplier_position: String,
    /// Demanding position ID.
    pub consumer_position: String,
}

impl NettedFlowRecordDto {
    /// Converts a domain [`NettedFlowRecord`].
    #[must_use]
    pub fn from_domain(rec: &NettedFlowRecord) -> Self {
        Self {
            chain: String::from(rec.chain.slug()),
            asset: format!("{}", rec.asset),
            netted_amount_raw: String::from(rec.netted_amount_raw.as_str()),
            supplier_position: String::from(rec.supplier_position.as_str()),
            consumer_position: String::from(rec.consumer_position.as_str()),
        }
    }
}

/// 5-pass DAG optimization summary DTO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OptimizationSummaryDto {
    /// Count of deduplicated offchain RPC reads.
    pub pooled_reads_count: u32,
    /// Count of coalesced ERC-20 approvals.
    pub coalesced_approvals_count: u32,
    /// Internally netted opposing flows.
    pub netted_flows: Vec<NettedFlowRecordDto>,
    /// Count of merged multi-position swap groups.
    pub merged_swap_groups: u32,
    /// Count of eliminated bidirectional/round-trip bridges.
    pub eliminated_bridges_count: u32,
    /// Estimated EVM gas units saved.
    pub estimated_gas_saved_units: u64,
    /// Estimated slippage saved in smallest units of `base_currency`.
    pub estimated_slippage_saved_base_raw: String,
}

impl OptimizationSummaryDto {
    /// Converts a domain [`OptimizationSummary`].
    #[must_use]
    pub fn from_domain(opt: &OptimizationSummary) -> Self {
        Self {
            pooled_reads_count: opt.pooled_reads_count,
            coalesced_approvals_count: opt.coalesced_approvals_count,
            netted_flows: opt
                .netted_flows
                .iter()
                .map(NettedFlowRecordDto::from_domain)
                .collect(),
            merged_swap_groups: opt.merged_swap_groups,
            eliminated_bridges_count: opt.eliminated_bridges_count,
            estimated_gas_saved_units: opt.estimated_gas_saved_units,
            estimated_slippage_saved_base_raw: String::from(
                opt.estimated_slippage_saved_base_raw.as_str(),
            ),
        }
    }
}

/// Decoded EVM revert DTO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DecodedRevertDto {
    /// Reverting contract EIP-55 address.
    pub target: String,
    /// Optional 4-byte error selector.
    pub selector: Option<String>,
    /// Human-readable decoded revert reason.
    pub reason: String,
    /// Raw hex revert bytes.
    pub raw_data_hex: String,
    /// Optional originating HCL source span.
    pub source_span: Option<SourceSpanDto>,
}

impl DecodedRevertDto {
    /// Converts a domain [`DecodedRevert`].
    #[must_use]
    pub fn from_domain(rev: &DecodedRevert) -> Self {
        Self {
            target: format_dto_eip55_cached(rev.target),
            selector: rev.selector.as_deref().map(String::from),
            reason: String::from(rev.reason.as_str()),
            raw_data_hex: String::from(rev.raw_data_hex.as_str()),
            source_span: rev.source_span.map(SourceSpanDto::from_domain),
        }
    }
}

/// Simulated token balance delta DTO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TokenDeltaWire {
    /// Account EIP-55 address.
    pub account: String,
    /// Asset identifier.
    pub asset: String,
    /// Signed raw delta integer string.
    pub delta_raw_signed: String,
    /// Formatted display string.
    pub display: String,
}

impl TokenDeltaWire {
    /// Converts a domain [`TokenDeltaDto`].
    #[must_use]
    pub fn from_domain(td: &TokenDeltaDto) -> Self {
        Self {
            account: format_dto_eip55_cached(td.account),
            asset: format!("{}", td.asset),
            delta_raw_signed: String::from(td.delta_raw_signed.as_str()),
            display: String::from(td.display.as_str()),
        }
    }
}

/// Simulated ERC-20 allowance mutation DTO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApprovalDeltaWire {
    /// Token asset identifier.
    pub token: String,
    /// Owner EIP-55 address.
    pub owner: String,
    /// Spender EIP-55 address.
    pub spender: String,
    /// Previous allowance raw string.
    pub previous_raw: String,
    /// Post-simulation allowance raw string.
    pub next_raw: String,
}

impl ApprovalDeltaWire {
    /// Converts a domain [`ApprovalDeltaDto`].
    #[must_use]
    pub fn from_domain(ad: &ApprovalDeltaDto) -> Self {
        Self {
            token: format!("{}", ad.token),
            owner: format_dto_eip55_cached(ad.owner),
            spender: format_dto_eip55_cached(ad.spender),
            previous_raw: String::from(ad.previous_raw.as_str()),
            next_raw: String::from(ad.next_raw.as_str()),
        }
    }
}

/// Chain-accurate EIP-1559 + Base Fjord/Jovian gas breakdown DTO (`SPEC-03 §3.3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GasBreakdownDto {
    /// Network slug.
    pub chain: String,
    /// Exact `tx_gas_used()` from REVM 43.
    pub tx_gas_used: u64,
    /// Transaction gas limit.
    pub gas_limit: u64,
    /// Block base fee in wei.
    pub base_fee_wei: String,
    /// Effective priority fee in wei.
    pub priority_fee_wei: String,
    /// Effective gas price in wei.
    pub effective_gas_price_wei: String,
    /// L2/L1 execution fee in wei.
    pub execution_fee_wei: String,
    /// Base Fjord/Ecotone L1 data availability fee in wei (`"0"` on Mainnet).
    pub l1_data_fee_wei: String,
    /// Base Jovian operator fee in wei (`"0"` on Mainnet).
    pub operator_fee_wei: String,
    /// Total native fee in wei (`execution + l1_data + operator`).
    pub total_native_fee_wei: String,
    /// Total gas fee converted to smallest units of `base_currency`.
    pub total_fee_base_raw: String,
}

impl GasBreakdownDto {
    /// Converts a domain [`GasBreakdown`].
    #[must_use]
    pub fn from_domain(g: &GasBreakdown) -> Self {
        Self {
            chain: String::from(g.chain.slug()),
            tx_gas_used: g.tx_gas_used,
            gas_limit: g.gas_limit,
            base_fee_wei: String::from(g.base_fee_wei.as_str()),
            priority_fee_wei: String::from(g.priority_fee_wei.as_str()),
            effective_gas_price_wei: String::from(g.effective_gas_price_wei.as_str()),
            execution_fee_wei: String::from(g.execution_fee_wei.as_str()),
            l1_data_fee_wei: String::from(g.l1_data_fee_wei.as_str()),
            operator_fee_wei: String::from(g.operator_fee_wei.as_str()),
            total_native_fee_wei: String::from(g.total_native_fee_wei.as_str()),
            total_fee_base_raw: String::from(g.total_fee_base_raw.as_str()),
        }
    }
}

/// Decoded EVM log event DTO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DecodedEventWire {
    /// Emitting contract EIP-55 address.
    pub emitter: String,
    /// Event name or topic0 hex.
    pub event_name: String,
    /// Decoded parameter summary.
    pub summary: String,
}

impl DecodedEventWire {
    /// Converts a domain [`DecodedEventDto`].
    #[must_use]
    pub fn from_domain(ev: &DecodedEventDto) -> Self {
        Self {
            emitter: format_dto_eip55_cached(ev.emitter),
            event_name: String::from(ev.event_name.as_str()),
            summary: String::from(ev.summary.as_str()),
        }
    }
}

/// Compact touched-state summary DTO.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct StateDiffSummaryDto {
    /// Distinct touched account count.
    pub touched_accounts: u32,
    /// Mutated storage slot count.
    pub storage_writes: u32,
    /// Emitted log count.
    pub emitted_logs: u32,
}

impl StateDiffSummaryDto {
    /// Converts a domain [`StateDiffSummary`].
    #[must_use]
    pub const fn from_domain(s: &StateDiffSummary) -> Self {
        Self {
            touched_accounts: s.touched_accounts,
            storage_writes: s.storage_writes,
            emitted_logs: s.emitted_logs,
        }
    }
}

/// Scam/drain or invariant anomaly alert DTO (`SPEC-03 §3.2`, drives Glacier Hazard Slab!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AnomalyAlertDto {
    /// Stable unique alert ID.
    pub alert_id: String,
    /// Severity (`"info"`, `"warning"`, `"critical"`).
    pub severity: String,
    /// Structured anomaly variant kind tag (`"net_base_value_drain"`, `"unexpected_approval"`, etc.).
    pub kind: String,
    /// Structured anomaly fields matching `hpm_domain::AnomalyKind`.
    pub details: serde_json::Value,
    /// Human-readable alert explanation.
    pub summary: String,
    /// `true` iff this alert hard-blocks signing & triggers the Garnet Hazard Slab (`"Do not sign."`).
    pub blocks_approval: bool,
}

impl AnomalyAlertDto {
    /// Converts a domain [`AnomalyAlert`].
    #[must_use]
    pub fn from_domain(alert: &AnomalyAlert) -> Self {
        let sev = match alert.severity {
            AlertSeverity::Info => "info",
            AlertSeverity::Warning => "warning",
            AlertSeverity::Critical => "critical",
        };
        let kind = match &alert.kind {
            AnomalyKind::NetBaseValueDrain { .. } => "net_base_value_drain",
            AnomalyKind::ValuationSpreadAnomaly { .. } => "valuation_spread_anomaly",
            AnomalyKind::UnexpectedApproval { .. } => "unexpected_approval",
            AnomalyKind::UntrustedCodeExecution { .. } => "untrusted_code_execution",
            AnomalyKind::RecipientMismatch { .. } => "recipient_mismatch",
            AnomalyKind::HealthFactorViolation { .. } => "health_factor_violation",
            AnomalyKind::HiddenTransferTax { .. } => "hidden_transfer_tax",
            _ => "unknown_anomaly",
        };
        let details = serde_json::to_value(&alert.kind).unwrap_or(serde_json::Value::Null);
        Self {
            alert_id: String::from(alert.alert_id.as_str()),
            severity: String::from(sev),
            kind: String::from(kind),
            details,
            summary: String::from(alert.summary.as_str()),
            blocks_approval: alert.blocks_approval,
        }
    }
}

/// Immutable cryptographically bound [`SimulationCertificate`] DTO (`FC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SimulationCertificateDto {
    /// Lowered canonical `ExecutionId` (`0x`-prefixed 32-byte hex).
    pub execution_id: String,
    /// Authenticated BLAKE3 `approval_digest` (`0x`-prefixed 32-byte hex).
    pub approval_digest: String,
    /// Pinned block reference against which REVM ran.
    pub block_ref: BlockRefDto,
    /// Canonical hash of the governing `RiskMandate`.
    pub mandate_hash: String,
    /// Certificate expiration Unix timestamp in seconds.
    pub expires_at_unix_secs: u64,
    /// Domain-separated BLAKE3 digest of the REVM execution outcome.
    pub simulation_outcome_digest: String,
}

impl SimulationCertificateDto {
    /// Converts a domain [`SimulationCertificate`].
    #[must_use]
    pub fn from_domain(cert: &SimulationCertificate) -> Self {
        Self {
            execution_id: format_dto_b256_0x(cert.execution_id),
            approval_digest: format_dto_b256_0x(cert.approval_digest),
            block_ref: BlockRefDto::from_domain(cert.block_ref),
            mandate_hash: format_dto_b256_0x(cert.mandate_hash),
            expires_at_unix_secs: cert.expires_at_unix_secs,
            simulation_outcome_digest: format_dto_b256_0x(cert.simulation_outcome_digest),
        }
    }
}

/// Complete local REVM 43 [`SimulationReport`] DTO (`SPEC-03 §3.3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SimulationReportDto {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Owning plan ID (`0x`-prefixed hex).
    pub plan_id: String,
    /// Simulated atomic bundle ID.
    pub bundle_id: u32,
    /// Pinned EIP-1898 block reference.
    pub block_ref: BlockRefDto,
    /// `true` iff top-level execution succeeded AND no Safe `ExecutionFromModuleFailure` fired.
    pub success: bool,
    /// Decoded revert reason when `success == false`.
    pub revert_reason: Option<DecodedRevertDto>,
    /// Observed account token balance deltas.
    pub token_deltas: Vec<TokenDeltaWire>,
    /// Observed ERC-20 allowance mutations.
    pub approval_deltas: Vec<ApprovalDeltaWire>,
    /// Post-simulation dual valuation (`onchain_mark` vs `swap_realizable`).
    pub dual_valuation: DualValuationDto,
    /// Exact gas and Base L1 DA / operator fee breakdown.
    pub gas_breakdown: GasBreakdownDto,
    /// Decoded emitted events.
    pub decoded_events: Vec<DecodedEventWire>,
    /// Touched state summary.
    pub state_diff_summary: StateDiffSummaryDto,
    /// Scam/drain and invariant anomaly alerts.
    pub risk_alerts: Vec<AnomalyAlertDto>,
    /// Approval digest bound to lowered executable bytes.
    pub approval_digest: String,
    /// Present ONLY when simulation succeeded with zero blocking alerts.
    pub certificate: Option<SimulationCertificateDto>,
}

impl SimulationReportDto {
    /// Converts a domain [`SimulationReport`].
    #[must_use]
    pub fn from_domain(rep: &SimulationReport) -> Self {
        Self {
            schema_version: String::from(rep.schema_version.as_str()),
            plan_id: format_dto_b256_0x(rep.plan_id.0),
            bundle_id: rep.bundle_id,
            block_ref: BlockRefDto::from_domain(rep.block_ref),
            success: rep.success,
            revert_reason: rep
                .revert_reason
                .as_ref()
                .map(DecodedRevertDto::from_domain),
            token_deltas: rep
                .token_deltas
                .iter()
                .map(TokenDeltaWire::from_domain)
                .collect(),
            approval_deltas: rep
                .approval_deltas
                .iter()
                .map(ApprovalDeltaWire::from_domain)
                .collect(),
            dual_valuation: DualValuationDto::from_domain(&rep.dual_valuation),
            gas_breakdown: GasBreakdownDto::from_domain(&rep.gas_breakdown),
            decoded_events: rep
                .decoded_events
                .iter()
                .map(DecodedEventWire::from_domain)
                .collect(),
            state_diff_summary: StateDiffSummaryDto::from_domain(&rep.state_diff_summary),
            risk_alerts: rep
                .risk_alerts
                .iter()
                .map(AnomalyAlertDto::from_domain)
                .collect(),
            approval_digest: format_dto_b256_0x(rep.approval_digest),
            certificate: rep
                .certificate
                .as_ref()
                .map(SimulationCertificateDto::from_domain),
        }
    }
}

/// Summary pointer linking an atomic bundle to its simulation status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BundleSimulationRefDto {
    /// Bundle identifier.
    pub bundle_id: u32,
    /// Lowered `ExecutionId` digest (`0x`-prefixed hex).
    pub execution_id: String,
    /// `true` iff simulation succeeded with zero blocking alerts.
    pub passed: bool,
}

impl BundleSimulationRefDto {
    /// Converts a domain [`BundleSimulationRef`].
    #[must_use]
    pub fn from_domain(r: &BundleSimulationRef) -> Self {
        Self {
            bundle_id: r.bundle_id,
            execution_id: format_dto_b256_0x(r.execution_id),
            passed: r.passed,
        }
    }
}

/// Concrete atomic onchain bundle inside [`ExecutionDagDto`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AtomicBundleDto {
    /// Bundle ID.
    pub bundle_id: u32,
    /// Immutable lowered `ExecutionId` (`0x`-prefixed hex).
    pub execution_id: String,
    /// Execution wave (`0` = pre-async, `1+` = post-async).
    pub wave: u16,
    /// Target chain slug.
    pub chain: String,
    /// Concrete lowering backend (`"weiroll"`, `"makina:..."`, `"multicall3"`, `"raw_calldata"`).
    pub target: String,
    /// Originating sender EIP-55 address.
    pub sender: String,
    /// Target executor contract (or EOA) EIP-55 address.
    pub executor: String,
    /// Ordered member DAG node indices.
    pub node_indices: Vec<u32>,
    /// Upstream async boundary IDs required before this bundle may execute (`FC-07`).
    pub required_boundaries: Vec<u32>,
    /// BLAKE3 hash of exact lowered calldata bytes (`0x`-prefixed hex).
    pub calldata_hash: String,
    /// Approval digest presented to operator (`0x`-prefixed hex).
    pub approval_digest: String,
    /// Attached local REVM simulation report (when simulated).
    pub simulation: Option<SimulationReportDto>,
}

impl AtomicBundleDto {
    /// Converts a domain [`AtomicBundle`].
    #[must_use]
    pub fn from_domain(b: &AtomicBundle) -> Self {
        Self {
            bundle_id: b.bundle_id,
            execution_id: format_dto_b256_0x(b.execution_id),
            wave: b.wave,
            chain: String::from(b.chain.slug()),
            target: execution_target_label(b.target),
            sender: format_dto_eip55_cached(b.sender),
            executor: format_dto_eip55_cached(b.executor),
            node_indices: b.node_indices.iter().map(|i| i.0).collect(),
            required_boundaries: b.required_boundaries.iter().map(|i| i.0).collect(),
            calldata_hash: format_dto_b256_0x(b.calldata_hash),
            approval_digest: format_dto_b256_0x(b.approval_digest),
            simulation: b.simulation.as_ref().map(SimulationReportDto::from_domain),
        }
    }
}

/// Complete multi-position execution DAG DTO (`SPEC-02 §5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExecutionDagDto {
    /// Ordered flow nodes.
    pub nodes: Vec<FlowNodeDto>,
    /// Dependency and token-flow edges.
    pub edges: Vec<FlowEdgeDto>,
    /// Atomic execution bundles grouped by wave & chain.
    pub atomic_bundles: Vec<AtomicBundleDto>,
    /// Cross-chain async settlement boundaries (`FC-07`).
    pub async_boundaries: Vec<AsyncBoundaryDto>,
}

impl ExecutionDagDto {
    /// Converts a domain [`ExecutionDag`].
    #[must_use]
    pub fn from_domain(dag: &ExecutionDag) -> Self {
        Self {
            nodes: dag.nodes.iter().map(FlowNodeDto::from_domain).collect(),
            edges: dag.edges.iter().map(FlowEdgeDto::from_domain).collect(),
            atomic_bundles: dag
                .atomic_bundles
                .iter()
                .map(AtomicBundleDto::from_domain)
                .collect(),
            async_boundaries: dag
                .async_boundaries
                .iter()
                .map(AsyncBoundaryDto::from_domain)
                .collect(),
        }
    }
}

/// Request payload for `POST /v1/plan`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlanRequest {
    /// Logical HCL filename (defaults to `"strategy.hcl"`).
    #[serde(default)]
    pub path: Option<String>,
    /// UTF-8 strategy HCL source text.
    pub source: String,
    /// Optional input variable bindings.
    #[serde(default)]
    pub input_bindings: BTreeMap<String, String>,
    /// Optional execution backend override (`"weiroll"`, `"multicall3"`, `"raw_calldata"`, `"makina:core_v2"`).
    #[serde(default)]
    pub backend: Option<String>,
    /// Optional cross-chain async execution strategy (`"parallel_pre_async"` default or `"sequential_source_first"`).
    #[serde(default)]
    pub async_strategy: Option<String>,
    /// Optional originating sender EIP-55 address override.
    #[serde(default)]
    pub sender: Option<String>,
    /// Optional target executor EIP-55 address override.
    #[serde(default)]
    pub executor: Option<String>,
}

/// Complete response payload for `POST /v1/plan`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PlanApiResponse {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Content-addressed `PlanId` (`0x`-prefixed hex).
    pub plan_id: String,
    /// Canonical Stage-1 `ProgramId` (`0x`-prefixed hex).
    pub program_id: String,
    /// Active cross-chain async execution strategy (`"parallel_pre_async"` or `"sequential_source_first"`).
    pub async_strategy: String,
    /// Portfolio accounting denominator currency.
    pub base_currency: String,
    /// Total execution waves (`1` for single-chain, `>= 2` for cross-chain `FC-07`).
    pub wave_count: u16,
    /// Multi-position execution DAG with atomic bundles & async boundaries.
    pub dag: ExecutionDagDto,
    /// 5-pass optimization telemetry summary.
    pub optimization_summary: OptimizationSummaryDto,
    /// Per-bundle simulation references.
    pub simulations: Vec<BundleSimulationRefDto>,
    /// Compiler & planner diagnostics.
    pub diagnostics: DiagnosticEnvelopeDto,
    /// Dual-valuation preview prior to local REVM certification.
    pub dual_valuation_preview: DualValuationDto,
    /// `false` until local REVM simulation certifies every bundle and explicit operator approval is bound.
    pub can_approve: bool,
}

impl PlanApiResponse {
    /// Converts a domain [`PlanResponse`] + `program_id` + preview dual valuation.
    #[must_use]
    pub fn from_domain(
        plan: &PlanResponse,
        program_id: hpm_domain::ProgramId,
        dual_valuation_preview: DualValuationDto,
        source: Option<&str>,
    ) -> Self {
        let max_wave = plan
            .dag
            .atomic_bundles
            .iter()
            .map(|b| b.wave)
            .max()
            .unwrap_or(0);
        let wave_count = if plan.dag.atomic_bundles.is_empty() {
            0
        } else {
            max_wave.saturating_add(1)
        };
        Self {
            schema_version: String::from(plan.schema_version.as_str()),
            plan_id: format_dto_b256_0x(plan.plan_id.0),
            program_id: format_dto_b256_0x(program_id.0),
            async_strategy: String::from(async_strategy_str(plan.async_strategy)),
            base_currency: format!("{}", plan.base_currency),
            wave_count,
            dag: ExecutionDagDto::from_domain(&plan.dag),
            optimization_summary: OptimizationSummaryDto::from_domain(&plan.optimization_summary),
            simulations: plan
                .simulations
                .iter()
                .map(BundleSimulationRefDto::from_domain)
                .collect(),
            diagnostics: DiagnosticEnvelopeDto::from_domain(&plan.diagnostics, source),
            dual_valuation_preview,
            can_approve: plan.can_approve,
        }
    }
}

/// Terminal `HpmPostConditionGuard` commitment & pin receipt (`FC-10`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GuardPinReceiptDto {
    /// Guard contract EIP-55 address.
    pub guard_address: String,
    /// Terminal call index enforced inside the atomic bundle.
    pub mandatory_guard_call_index: u32,
    /// Canonical BLAKE3 digest over guard calldata checks.
    pub checks_digest: String,
    /// Number of minimum output / balance floor checks pinned.
    pub min_output_check_count: u32,
    /// Number of lending health-factor checks pinned.
    pub health_check_count: u32,
    /// Number of contract runtime codehash checks pinned.
    pub codehash_pin_count: u32,
    /// Guard enforcement status (`"enforced_verified"`, `"failed_revert"`, `"not_applicable_readonly"`).
    pub status: String,
}

/// Request payload for `POST /v1/simulate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SimulateRequest {
    /// Optional cached `plan_id` from a prior `POST /v1/plan` call.
    #[serde(default)]
    pub plan_id: Option<String>,
    /// Optional HCL strategy source text to compile, lower, and simulate directly.
    #[serde(default)]
    pub source: Option<String>,
    /// Logical HCL path for diagnostics.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional HCL `input` variable bindings (`key -> value` string overrides).
    ///
    /// When simulating by `plan_id`, omitting `input_bindings` reuses the bindings cached
    /// by `POST /v1/plan`; supplying conflicting bindings fails closed with `400 HPM-E1003`.
    #[serde(default)]
    pub input_bindings: BTreeMap<String, String>,
    /// Target chain override (`mainnet`, `base`, `optimism`, or `arbitrum`).
    #[serde(default)]
    pub chain: Option<String>,
    /// Optional originating sender EIP-55 address.
    #[serde(default)]
    pub sender: Option<String>,
    /// Optional sender nonce (defaults to `0`).
    #[serde(default)]
    pub nonce: Option<u64>,
    /// Optional certificate validity window in seconds (defaults to `120`, max `600`).
    #[serde(default)]
    pub validity_secs: Option<u64>,
    /// Optional max slippage cap in basis points (may tighten, never loosen, the governing
    /// runtime and HCL `risk_mandate` limit).
    #[serde(default)]
    pub max_slippage_bps: Option<u16>,
    /// Optional max drain loss block cap in basis points (may tighten, never loosen, the
    /// governing runtime and HCL `risk_mandate` limit).
    #[serde(default)]
    pub max_drain_bps: Option<u16>,
    /// Optional explicit lowering backend.
    #[serde(default)]
    pub backend: Option<String>,
    /// Deployed execution contract for atomic backends.
    #[serde(default)]
    pub executor: Option<String>,
    /// Makina instruction metadata, active root and Merkle proof.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub makina_context: Option<serde_json::Value>,
    /// Verified subtraction contract for VM swap balance deltas.
    #[serde(default)]
    pub delta_math: Option<String>,
    /// Optional explicit onchain `HpmPostConditionGuard` contract address (`0x...`) verified
    /// against `CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH` on live fork simulations (`FC-10`).
    #[serde(default)]
    pub guard_address: Option<String>,
    /// Optional loopback JSON-RPC URL override (strictly gated by `RpcOverridePolicy` + loopback-only SSRF check).
    #[serde(default)]
    pub rpc_url: Option<String>,
}

/// Complete response payload for `POST /v1/simulate`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "wire-schema DTO exposes explicit guard_verified_onchain, can_approve, and signable booleans per SPEC-09 & Blocker 1"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SimulateResponse {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Content-addressed `PlanId` (`0x`-prefixed hex).
    pub plan_id: String,
    /// Immutable lowered `ExecutionId` (`0x`-prefixed hex, distinct from `ProgramId`!).
    pub execution_id: String,
    /// Cryptographically bound `approval_digest` (`0x`-prefixed hex).
    pub approval_digest: String,
    /// Last 6 hex characters of `approval_digest` for Tier-2 confirmation verification (`SPEC-09 §3.3`).
    pub approval_digest_suffix: String,
    /// Confirmation tier (`"tier_1_clean"`, `"tier_2_caution_digest"`, `"blocked_hazard"`).
    pub confirmation_tier: String,
    /// Execution environment mode (`"live_fork"` or `"offline_witness"`).
    pub simulation_mode: String,
    /// `true` ONLY when `HpmPostConditionGuard` bytecode was verified onchain at the pinned live
    /// fork block against `CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH` (`FC-10`).
    pub guard_verified_onchain: bool,
    /// `true` iff simulation succeeded with zero blocking alerts and a valid certificate was minted.
    pub can_approve: bool,
    /// Strictly fail-closed signing eligibility (`true` ONLY when `simulation_mode == "live_fork"`,
    /// `guard_verified_onchain == true`, AND `can_approve == true`!).
    pub signable: bool,
    /// Full local REVM 43 simulation report.
    pub report: SimulationReportDto,
    /// Cryptographically bound simulation certificate (`None` if simulation reverted or blocked).
    pub certificate: Option<SimulationCertificateDto>,
    /// Authoritative dual valuation (`onchain_mark` vs `swap_realizable`).
    pub dual_valuation: DualValuationDto,
    /// Deduplicated `FC-09` Claim Graph NAV summary.
    pub claim_graph: ClaimGraphSummaryDto,
    /// Terminal `HpmPostConditionGuard` pin receipts (`FC-10`).
    pub guard_pin_receipts: Vec<GuardPinReceiptDto>,
    /// Unsigned EIP-1559 transaction preview bound to `execution_id`.
    pub unsigned_tx_count: usize,
}

// ============================================================================
// GET /v1/review/latest DTOs
// ============================================================================

/// Read-only live review snapshot returned by `GET /v1/review/latest`.
///
/// Scoped strictly to the authenticated `X-HPM-Session` slot (`Major 1`). Returns
/// `{ "status": "empty", "passed": false, "signable": false, "plan": null, "simulation": null, ... }`
/// with HTTP `200` when no strategy has been simulated yet in this session. Updated atomically
/// whenever `POST /v1/simulate` finishes, strictly fail-closed:
/// - Offline-witness simulations ALWAYS report `signable = false` and `guard_verified_onchain = false`.
/// - Blocked or reverted simulations ALWAYS report `status = "blocked"`, `passed = false`,
///   `signable = false`, and are NEVER cached as executable.
/// - Expired `SimulationCertificate`s report `status = "expired"`, `signable = false` against the
///   authoritative server clock (`server_unix_secs`).
#[expect(
    clippy::struct_excessive_bools,
    reason = "wire-schema DTO exposes explicit passed, signable, and guard_verified_onchain booleans per SPEC-09 & Blocker 1"
)]
#[derive(Debug, Serialize, ToSchema)]
pub struct LatestReviewResponse {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Review lifecycle status: `"empty"`, `"ready"`, `"preview_offline"`, `"blocked"`, or `"expired"`.
    pub status: String,
    /// Strictly fail-closed simulation pass flag (`true` ONLY when REVM succeeded with zero
    /// blocking alerts and minted an authenticated `SimulationCertificate`).
    pub passed: bool,
    /// Strictly fail-closed signing eligibility (`true` ONLY when `passed == true`,
    /// `simulation_mode == Some("live_fork")`, `guard_verified_onchain == true`, AND the
    /// `SimulationCertificate` is unexpired against `server_unix_secs`).
    pub signable: bool,
    /// Execution environment mode (`Some("live_fork")` or `Some("offline_witness")`, `None` when empty).
    pub simulation_mode: Option<String>,
    /// `true` ONLY when `HpmPostConditionGuard` was verified onchain at the live fork block.
    pub guard_verified_onchain: bool,
    /// Authoritative server Unix timestamp (seconds) at read time for live certificate countdowns.
    pub server_unix_secs: u64,
    /// Latest simulated Flow DAG plan (`None` when `status == "empty"`).
    #[schema(value_type = Option<PlanApiResponse>)]
    pub plan: Option<Arc<PlanApiResponse>>,
    /// Latest local REVM simulation result with `SimulationCertificate`, `DualValuation`,
    /// `ClaimGraphSummaryDto`, `GuardPinReceiptDto`, and `simulation_mode` (`None` when
    /// `status == "empty"`).
    #[schema(value_type = Option<SimulateResponse>)]
    pub simulation: Option<Arc<SimulateResponse>>,
    /// Unix epoch milliseconds when this review snapshot was recorded (`None` when `"empty"`).
    pub recorded_at_unix_ms: Option<u64>,
}

// ============================================================================
// POST /v1/diff DTOs
// ============================================================================

/// Single observed onchain position supplied to `POST /v1/diff` (or loaded from live snapshot).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ObservedPositionInput {
    /// Logical position identifier.
    pub position_id: String,
    /// Chain slug.
    pub chain: String,
    /// Protocol slug.
    pub protocol: String,
    /// Receipt asset identifier (`"<chain_id>:<address>"` or `"<chain_id>:native"`).
    pub receipt_asset: String,
    /// Observed exact smallest-unit receipt balance string.
    pub receipt_amount_raw: String,
    /// Optional base-currency valuation raw integer string.
    #[serde(default)]
    pub base_value_raw: Option<String>,
}

/// Request payload for `POST /v1/diff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiffRequest {
    /// Logical HCL filename.
    #[serde(default)]
    pub path: Option<String>,
    /// Target desired-state HCL source.
    pub source: String,
    /// Optional input variable bindings.
    #[serde(default)]
    pub input_bindings: BTreeMap<String, String>,
    /// Optional explicit observed live positions (defaults to server's active portfolio snapshot).
    #[serde(default)]
    pub observed_positions: Option<Vec<ObservedPositionInput>>,
}

/// Single Terraform-style position diff entry (`+ deposit`, `~ update`, `- withdraw`, `= unchanged`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PositionDiffEntryDto {
    /// Logical position identifier.
    pub position_id: String,
    /// Change symbol (`"+"`, `"~"`, `"-"`, `"="`).
    pub symbol: String,
    /// Change classification (`"create"`, `"increase"`, `"decrease"`, `"destroy"`, `"unchanged"`).
    pub change_kind: String,
    /// Chain slug.
    pub chain: String,
    /// Protocol slug.
    pub protocol: String,
    /// Receipt asset identifier.
    pub receipt_asset: String,
    /// Observed onchain amount raw integer string.
    pub observed_raw: String,
    /// Target desired amount raw integer string.
    pub desired_raw: String,
    /// Signed delta raw integer string (`desired - observed`).
    pub delta_raw_signed: String,
}

/// Response payload for `POST /v1/diff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DiffResponse {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Compiled target `ProgramId` (`0x`-prefixed hex).
    pub program_id: String,
    /// Count of positions to create (`+`).
    pub to_create: usize,
    /// Count of positions to update (`~`).
    pub to_update: usize,
    /// Count of positions to destroy/withdraw (`-`).
    pub to_destroy: usize,
    /// Count of unchanged positions (`=`).
    pub unchanged: usize,
    /// Ordered Terraform-style position deltas.
    pub entries: Vec<PositionDiffEntryDto>,
    /// Compiler diagnostics.
    pub diagnostics: DiagnosticEnvelopeDto,
}

// ============================================================================
// POST /v1/execute DTOs (STRICT ZERO KEY CUSTODY — INV-CLI-06)
// ============================================================================

/// Strictly zero-custody execution payload assembly request (`POST /v1/execute`).
///
/// **INV-CLI-06:** This endpoint NEVER accepts private keys, mnemonics, seeds, or keystore
/// passphrases. Any request containing secret material fields is rejected fail-closed with HTTP
/// `400` (`HPM-E5005`). Returns strictly unsigned EIP-1559 transaction payloads for offline /
/// hardware / EIP-1193 / CLI `hpm-exec` signing!
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecuteRequest {
    /// Lowered bundle `ExecutionId` (`0x`-prefixed 32-byte hex).
    pub execution_id: String,
    /// Operator-confirmed `approval_digest` (`0x`-prefixed 32-byte hex).
    pub approval_digest: String,
    /// Cryptographically bound, unexpired `SimulationCertificate` from `POST /v1/simulate`.
    pub certificate: SimulationCertificateDto,
    /// Mandatory 6-hex-character `approval_digest` suffix confirmation when the execution is
    /// classified as `tier_2_caution_digest` (`N-B1` / `SPEC-09 §3.3`).
    #[serde(default)]
    pub digest_confirmation_suffix: Option<String>,
}

/// Unsigned EIP-1559 transaction payload ready for offline, hardware, EIP-1193, or CLI signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UnsignedEip1559TxDto {
    /// Zero-based transaction index inside the atomic bundle.
    pub tx_index: u32,
    /// Numeric EVM chain ID (`1` = Mainnet, `8453` = Base, etc.).
    pub chain_id: u64,
    /// Canonical chain slug.
    pub chain: String,
    /// Originating sender EIP-55 address.
    pub from: String,
    /// Target contract/EOA EIP-55 address.
    pub to: String,
    /// Sender nonce.
    pub nonce: u64,
    /// Native ETH value in wei (base-10 string).
    pub value_wei: String,
    /// EIP-1559 max fee per gas in wei (base-10 string).
    pub max_fee_per_gas_wei: String,
    /// EIP-1559 max priority fee per gas in wei (base-10 string).
    pub max_priority_fee_per_gas_wei: String,
    /// Gas limit.
    pub gas_limit: u64,
    /// Exact lowered calldata bytes (`0x`-prefixed hex).
    pub data_hex: String,
    /// BLAKE3 hash of `data_hex` matching the simulated bundle (`FC-01`).
    pub calldata_blake3: String,
}

/// Cryptographic binding verification metadata returned by `POST /v1/execute`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApprovalVerificationMetadataDto {
    /// Always `true` on `200 OK`: `SimulationCertificate::verify_authenticated_binding` passed.
    pub verified_binding: bool,
    /// Custody enforcement mode (`"unsigned_client_side_only"`).
    pub custody_mode: String,
    /// Verified `ExecutionId` (`0x`-prefixed hex).
    pub execution_id: String,
    /// Verified `approval_digest` (`0x`-prefixed hex).
    pub approval_digest: String,
    /// Certificate expiration Unix timestamp in seconds.
    pub certificate_expires_at_unix_secs: u64,
    /// Remaining validity window in seconds at verification time.
    pub remaining_validity_secs: u64,
    /// Pinned block height from the verified certificate.
    pub pinned_block_number: u64,
    /// Pinned block hash (`0x`-prefixed hex).
    pub pinned_block_hash: String,
}

/// Strictly unsigned EIP-1559 payload response for `POST /v1/execute` (`INV-CLI-06`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExecuteUnsignedResponse {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Approval & certificate verification proof metadata.
    pub verification: ApprovalVerificationMetadataDto,
    /// Ordered strictly unsigned EIP-1559 transaction payloads (NEVER signed server-side!).
    pub unsigned_transactions: Vec<UnsignedEip1559TxDto>,
    /// Operator signing guidance for hardware wallet / EIP-1193 / CLI `hpm execute`.
    pub signing_instructions: String,
}

// ============================================================================
// GET /v1/protocols DTOs (ADR-025 HCL Protocol & Provider Registry)
// ============================================================================

/// Closed `OpenAPI` schema enumeration for [`ProtocolModuleDto::kind`] (`ADR-025`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed ADR-025 protocol module kind taxonomy matching hpm_protocols::ProtocolModuleKind"
)]
pub enum ProtocolModuleKindDto {
    /// Reusable protocol archetype module.
    Archetype,
    /// Protocol-specific schema v1 binding module.
    Protocol,
    /// Root catalog aggregator module.
    Catalog,
    /// Schema v2 declarative desired-state provider module.
    Provider,
}

/// Single content-addressed `.hcl` module entry in `GET /v1/protocols` (`ADR-025`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProtocolModuleDto {
    /// Unique stable module identifier (e.g., `"protocol_pendle_v4"`).
    pub id: String,
    /// Module classification (`"archetype"`, `"protocol"`, `"catalog"`, `"provider"`).
    #[schema(value_type = ProtocolModuleKindDto)]
    pub kind: String,
    /// Canonical forward-slash workspace-relative path (e.g., `"protocols/pendle_v4/protocol.hcl"`).
    pub path: String,
    /// Semantic version string (`"1.0.0"`).
    pub version: String,
    /// Lowercase 64-hex SHA-256 content digest.
    pub sha256: String,
    /// Upstream module paths this module imports (`depends_on` DAG edges).
    pub depends_on: Vec<String>,
    /// Protocol slugs declared inside this module.
    pub protocols: Vec<String>,
    /// Copyable HCL `module "..." { ... }` import snippet pinned to exact `sha256`.
    pub import_snippet: String,
}

impl ProtocolModuleDto {
    /// Converts a `hpm_protocols::ProtocolModuleEntry`.
    #[must_use]
    pub fn from_entry(entry: &ProtocolModuleEntry) -> Self {
        let kind_str = match entry.kind {
            ProtocolModuleKind::Archetype => "archetype",
            ProtocolModuleKind::Protocol => "protocol",
            ProtocolModuleKind::Catalog => "catalog",
            ProtocolModuleKind::Provider => "provider",
        };
        let label = entry
            .protocols
            .first()
            .map_or(entry.id.as_str(), String::as_str);
        let import_snippet = format!(
            "module \"{label}\" {{\n  source  = \"{}\"\n  version = \"{}\"\n  sha256  = \"sha256:{}\"\n}}",
            entry.path, entry.version, entry.sha256
        );
        Self {
            id: String::from(entry.id.as_str()),
            kind: String::from(kind_str),
            path: String::from(entry.path.as_str()),
            version: String::from(entry.version.as_str()),
            sha256: String::from(entry.sha256.as_str()),
            depends_on: entry
                .depends_on
                .iter()
                .map(|d| String::from(d.as_str()))
                .collect(),
            protocols: entry
                .protocols
                .iter()
                .map(|p| String::from(p.as_str()))
                .collect(),
            import_snippet,
        }
    }
}

/// Directed edge in the `ADR-025` module dependency DAG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ModuleDagEdgeDto {
    /// Dependent module path.
    pub from_path: String,
    /// Upstream dependency module path.
    pub to_path: String,
}

/// Verified contract binding entry exposed in `GET /v1/protocols`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct VerifiedContractBindingDto {
    /// Manifest contract ID (e.g., `"pendle_market_factory_v6_base"`).
    pub id: String,
    /// Protocol family slug.
    pub protocol: String,
    /// Protocol version.
    pub version: String,
    /// Integration tier (`1..=3`).
    pub tier: u8,
    /// Chain ID (`1`, `8453`, `10`, `42161`).
    pub chain_id: u64,
    /// EIP-55 checksummed contract address.
    pub address: String,
    /// Pinned runtime bytecode `keccak256` (`0x`-prefixed hex).
    pub codehash: String,
    /// Proxy delegation kind.
    pub proxy_kind: String,
    /// Relative verified JSON ABI path.
    pub abi_path: String,
}

/// Complete `ADR-025` protocol catalog response (`GET /v1/protocols`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProtocolCatalogResponse {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Total verified `.hcl` modules (archetypes, protocols, catalog, and schema-v2 providers).
    pub module_count: usize,
    /// Archetype module count (`13`).
    pub archetype_count: usize,
    /// Concrete protocol module count (`21`).
    pub protocol_module_count: usize,
    /// Aggregate catalog module count (`1`).
    pub catalog_module_count: usize,
    /// Total distinct declared protocol slugs (`58+`).
    pub protocol_count: usize,
    /// Total verified contract bindings compiled across all `.hcl` modules (`130+`).
    pub verified_contract_bindings_count: usize,
    /// Manifest contract count loaded in `ContractRegistry` (`118`).
    pub manifest_contracts_count: usize,
    /// All content-addressed `.hcl` modules in deterministic path order.
    pub modules: Vec<ProtocolModuleDto>,
    /// Sorted list of all declared protocol slugs.
    pub protocols: Vec<String>,
    /// Acyclic `depends_on` module dependency DAG edges.
    pub depends_on_dag: Vec<ModuleDagEdgeDto>,
    /// Verified contract bindings loaded from `contracts/manifest.toml`.
    pub contract_bindings: Vec<VerifiedContractBindingDto>,
}

// ============================================================================
// GET /v1/sagas & GET /v1/sagas/{saga_id} DTOs (CrossChainSagaStore)
// ============================================================================

/// Cross-chain saga inspection record DTO (`CrossChainSagaStore`, `FC-07`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SagaRecordDto {
    /// Durable record schema version.
    pub schema_version: u32,
    /// Unique 32-byte saga identifier (`0x`-prefixed hex).
    pub saga_id: String,
    /// Associated execution DAG async boundary ID.
    pub boundary_id: u32,
    /// Bridge protocol slug.
    pub protocol: String,
    /// Cross-chain async execution strategy (`"parallel_pre_async"` or `"sequential_source_first"`).
    pub async_strategy: String,
    /// Current durable saga state (`"created"`, `"source_confirmed"`, `"credit_reserved"`, `"post_async_approved"`, `"settled"`, etc.).
    pub state: String,
    /// Source chain slug.
    pub src_chain: String,
    /// Destination chain slug.
    pub dst_chain: String,
    /// Source sender EIP-55 address.
    pub sender: String,
    /// Destination recipient EIP-55 address.
    pub recipient: String,
    /// Expected destination asset identifier.
    pub expected_dst_asset: String,
    /// Input amount raw integer string.
    pub amount_in_raw: String,
    /// Minimum acceptable destination output raw integer string.
    pub min_amount_out_raw: String,
    /// Verified finalized delivered amount raw integer string (once reserved).
    pub verified_delivered_amount_raw: Option<String>,
    /// Source transaction hash (`0x`-prefixed hex) when broadcast.
    pub source_tx_hash: Option<String>,
    /// Finalized destination block number when credit reserved.
    pub dst_block_number: Option<u64>,
    /// Finalized destination block hash (`0x`-prefixed hex) when credit reserved.
    pub dst_block_hash: Option<String>,
    /// Fill deadline Unix timestamp in seconds.
    pub fill_deadline_unix_secs: u64,
    /// Relayer SLA timeout Unix timestamp in seconds.
    pub sla_timeout_unix_secs: u64,
    /// Active post-async approval version (`None` until `FC-07` fresh re-sim + approval).
    pub post_async_approval_version: Option<u32>,
    /// `true` iff saga is in a terminal or custody-safe state.
    pub is_terminal_or_custody_safe: bool,
}

impl SagaRecordDto {
    /// Converts a `hpm_bridge::SagaRecord`.
    #[must_use]
    pub fn from_bridge(rec: &SagaRecord) -> Self {
        Self {
            schema_version: rec.schema_version,
            saga_id: format_dto_b256_0x(rec.saga_id),
            boundary_id: rec.boundary_id.0,
            protocol: format!("{:?}", rec.protocol),
            async_strategy: String::from(async_strategy_str(rec.strategy)),
            state: saga_state_snake(rec.state),
            src_chain: String::from(rec.src_chain.slug()),
            dst_chain: String::from(rec.dst_chain.slug()),
            sender: format_dto_eip55_cached(rec.sender),
            recipient: format_dto_eip55_cached(rec.recipient),
            expected_dst_asset: format!("{}", rec.expected_dst_asset),
            amount_in_raw: format_dto_u256_dec(rec.amount_in),
            min_amount_out_raw: format_dto_u256_dec(rec.min_amount_out),
            verified_delivered_amount_raw: (!rec.verified_delivered_amount.is_zero())
                .then(|| format_dto_u256_dec(rec.verified_delivered_amount)),
            source_tx_hash: rec.source_tx_hash.map(format_dto_b256_0x),
            dst_block_number: rec.dst_block_number,
            dst_block_hash: rec.dst_block_hash.map(format_dto_b256_0x),
            fill_deadline_unix_secs: rec.fill_deadline_unix_secs,
            sla_timeout_unix_secs: rec.sla_timeout_unix_secs,
            post_async_approval_version: rec.post_async_approval.map(|a| a.version),
            is_terminal_or_custody_safe: rec.state.is_terminal_or_custody_safe(),
        }
    }
}

/// Response payload for `GET /v1/sagas`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SagaListResponse {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Whether a durable `redb` `CrossChainSagaStore` is attached.
    pub store_configured: bool,
    /// Active/recorded cross-chain sagas.
    pub sagas: Vec<SagaRecordDto>,
}

// ============================================================================
// POST /v1/analyze DTOs (100% General RPC-Only Historical Analytics, ADR-010)
// ============================================================================

/// Request payload for `POST /v1/analyze` (100% general for ANY arbitrary EVM address — ZERO
/// hardcoded held-out addresses per `ADR-010`!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AnalyzeRequest {
    /// Arbitrary EVM wallet address (`0x`-prefixed EIP-55 or hex).
    pub address: String,
    /// Target EVM chain slug (`"mainnet"`, `"base"`, `"optimism"`, `"arbitrum"`).
    pub chain: String,
    /// Inclusive window start Unix timestamp in seconds.
    pub from_unix_secs: u64,
    /// Inclusive window end Unix timestamp in seconds.
    pub to_unix_secs: u64,
    /// Lower block bound for monotonic timestamp binary search.
    #[serde(default)]
    pub search_low_block: Option<u64>,
    /// Upper block bound for monotonic timestamp binary search.
    #[serde(default)]
    pub search_high_block: Option<u64>,
    /// Sampling cadence (`"hourly"`, `"daily"`, `"weekly"`, or `"interval:<secs>"`; default `"daily"`).
    #[serde(default)]
    pub interval: Option<String>,
    /// Cost-basis lot relief method (`"fifo"`, `"weighted_average"`, `"specific_id"`; default `"fifo"`).
    #[serde(default)]
    pub cost_basis_method: Option<String>,
    /// Optional base denominator asset (`"<chain_id>:<address>"` or `"USDC"` / `"ETH"`).
    #[serde(default)]
    pub base_currency: Option<String>,
    /// Optional loopback-only RPC URL override when permitted by server `RpcOverridePolicy`.
    #[serde(default)]
    pub rpc_url: Option<String>,
    /// Optional maximum staleness threshold in blocks (default `0`).
    #[serde(default)]
    pub max_stale_blocks: Option<u64>,
}

/// Summary metrics over a historical analytics window (`SPEC-04 §4.4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HistoricalPerformanceSummaryDto {
    /// Starting portfolio NAV in smallest units of `base_currency` (`None` when unpriced).
    pub start_nav_base_raw: Option<String>,
    /// Ending portfolio NAV in smallest units of `base_currency` (`None` when unpriced).
    pub end_nav_base_raw: Option<String>,
    /// Sum of external capital inflows minus outflows.
    pub net_external_cashflow_base_raw: String,
    /// Cashflow-adjusted total `PnL` (`end_nav - start_nav - net_cf`).
    pub total_pnl_base_raw: Option<String>,
    /// Cumulative Time-Weighted Return in basis points.
    pub cumulative_twr_bps: Option<i64>,
    /// Cumulative Money-Weighted Return / XIRR in basis points.
    pub cumulative_mwr_bps: Option<i64>,
    /// Peak-to-trough max drawdown in basis points.
    pub max_drawdown_bps: u32,
}

impl HistoricalPerformanceSummaryDto {
    /// Converts a domain [`HistoricalPerformanceSummary`].
    #[must_use]
    pub fn from_domain(s: &HistoricalPerformanceSummary) -> Self {
        Self {
            start_nav_base_raw: s.start_nav_base_raw.as_deref().map(String::from),
            end_nav_base_raw: s.end_nav_base_raw.as_deref().map(String::from),
            net_external_cashflow_base_raw: String::from(s.net_external_cashflow_base_raw.as_str()),
            total_pnl_base_raw: s.total_pnl_base_raw.as_deref().map(String::from),
            cumulative_twr_bps: s.cumulative_twr_bps,
            cumulative_mwr_bps: s.cumulative_mwr_bps,
            max_drawdown_bps: s.max_drawdown_bps,
        }
    }
}

/// Single historical checkpoint row aligned 1:1 with `SPEC-04 §4.4` and RFC 4180 CSV export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HistoricalCheckpointRowDto {
    /// Block Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Chain slug.
    pub chain: String,
    /// Block height.
    pub block_number: u64,
    /// Canonical block hash (`0x`-prefixed hex).
    pub block_hash: String,
    /// Optional logical position ID (`None` for portfolio aggregate row).
    pub position_id: Option<String>,
    /// Optional protocol slug.
    pub protocol: Option<String>,
    /// Optional nesting depth.
    pub layer_depth: Option<u8>,
    /// Onchain mark value raw integer string (`None` when unpriced — NEVER interpolated!).
    pub onchain_mark_base_raw: Option<String>,
    /// Realizable unwind value raw integer string.
    pub swap_realizable_base_raw: Option<String>,
    /// Exit friction spread in bps.
    pub inefficiency_gap_bps: Option<u32>,
    /// External cashflow occurring at this checkpoint.
    pub external_cashflow_base_raw: String,
    /// Principal cost basis.
    pub principal_base_raw: String,
    /// Native yield attribution.
    pub native_yield_base_raw: String,
    /// Swap fee attribution.
    pub swap_fees_base_raw: String,
    /// Incentive emissions attribution.
    pub incentives_base_raw: String,
    /// Protocol fee attribution.
    pub protocol_fees_base_raw: String,
    /// Gas fee attribution.
    pub gas_fees_base_raw: String,
    /// Realized `PnL`.
    pub realized_pnl_base_raw: String,
    /// Unrealized `PnL`.
    pub unrealized_pnl_base_raw: String,
    /// Cumulative TWR in bps.
    pub cumulative_twr_bps: Option<i64>,
    /// Cumulative MWR in bps.
    pub cumulative_mwr_bps: Option<i64>,
    /// Completeness (`"complete"`, `"partial"`, `"unavailable"`).
    pub completeness: String,
}

impl HistoricalCheckpointRowDto {
    /// Converts a domain [`HistoricalCheckpointRow`].
    #[must_use]
    pub fn from_domain(row: &HistoricalCheckpointRow) -> Self {
        Self {
            timestamp_unix_secs: row.timestamp_unix_secs,
            chain: String::from(row.chain.slug()),
            block_number: row.block_number,
            block_hash: format_dto_b256_0x(row.block_hash),
            position_id: row.position_id.as_ref().map(|p| String::from(p.as_str())),
            protocol: row.protocol.as_deref().map(String::from),
            layer_depth: row.layer_depth,
            onchain_mark_base_raw: row.onchain_mark_base_raw.as_deref().map(String::from),
            swap_realizable_base_raw: row.swap_realizable_base_raw.as_deref().map(String::from),
            inefficiency_gap_bps: row.inefficiency_gap_bps,
            external_cashflow_base_raw: String::from(row.external_cashflow_base_raw.as_str()),
            principal_base_raw: String::from(row.principal_base_raw.as_str()),
            native_yield_base_raw: String::from(row.native_yield_base_raw.as_str()),
            swap_fees_base_raw: String::from(row.swap_fees_base_raw.as_str()),
            incentives_base_raw: String::from(row.incentives_base_raw.as_str()),
            protocol_fees_base_raw: String::from(row.protocol_fees_base_raw.as_str()),
            gas_fees_base_raw: String::from(row.gas_fees_base_raw.as_str()),
            realized_pnl_base_raw: String::from(row.realized_pnl_base_raw.as_str()),
            unrealized_pnl_base_raw: String::from(row.unrealized_pnl_base_raw.as_str()),
            cumulative_twr_bps: row.cumulative_twr_bps,
            cumulative_mwr_bps: row.cumulative_mwr_bps,
            completeness: String::from(completeness_str(row.completeness)),
        }
    }
}

/// Canonical `HistoricalAnalyticsExport` DTO (`SPEC-04 §4.4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HistoricalAnalyticsExportDto {
    /// Canonical schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Analyzed EIP-55 EVM wallet address.
    pub address: String,
    /// Base denominator currency.
    pub base_currency: String,
    /// Cost-basis method (`"fifo"`, `"weighted_average"`, `"specific_id"`).
    pub cost_basis_method: String,
    /// Inclusive window start Unix timestamp in seconds.
    pub from_unix_secs: u64,
    /// Inclusive window end Unix timestamp in seconds.
    pub to_unix_secs: u64,
    /// Window performance summary (TWR, MWR, max drawdown, cashflow-adjusted `PnL`).
    pub summary: HistoricalPerformanceSummaryDto,
    /// Ordered checkpoint series.
    pub series: Vec<HistoricalCheckpointRowDto>,
}

impl HistoricalAnalyticsExportDto {
    /// Converts a domain [`HistoricalAnalyticsExport`].
    #[must_use]
    pub fn from_domain(exp: &HistoricalAnalyticsExport) -> Self {
        Self {
            schema_version: String::from(exp.schema_version.as_str()),
            address: format_dto_eip55_cached(exp.address),
            base_currency: format!("{}", exp.base_currency),
            cost_basis_method: String::from(cost_basis_str(exp.cost_basis_method)),
            from_unix_secs: exp.from_unix_secs,
            to_unix_secs: exp.to_unix_secs,
            summary: HistoricalPerformanceSummaryDto::from_domain(&exp.summary),
            series: exp
                .series
                .iter()
                .map(HistoricalCheckpointRowDto::from_domain)
                .collect(),
        }
    }
}

/// Tax-lot reconciliation row exposed in `POST /v1/analyze` and historical fixtures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TaxLotDto {
    /// Deterministic lot identifier.
    pub lot_id: u64,
    /// Asset identifier.
    pub asset: String,
    /// Acquisition Unix timestamp in seconds.
    pub acquired_unix_secs: u64,
    /// Original acquired quantity raw string.
    pub original_quantity_raw: String,
    /// Remaining open quantity raw string.
    pub remaining_quantity_raw: String,
    /// Cost basis in smallest units of `base_currency`.
    pub cost_basis_base_raw: String,
}

/// Response payload for `POST /v1/analyze`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AnalyzeResponse {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Analyzed EIP-55 wallet address.
    pub address: String,
    /// Target chain slug.
    pub chain: String,
    /// Total active/historical positions discovered strictly via RPC.
    pub discovered_positions_count: usize,
    /// Total wallet interaction logs reconstructed strictly via RPC.
    pub discovered_interactions_count: usize,
    /// Canonical historical analytics export (TWR, MWR, max drawdown, series).
    pub export: HistoricalAnalyticsExportDto,
    /// Open/reconciled tax lots under the active cost-basis method.
    pub lots: Vec<TaxLotDto>,
    /// Honest incomplete cost-basis accounting warnings (unpriced holdings/cashflows or
    /// insufficient inventory — NEVER silently swallowed!).
    #[serde(default)]
    pub lot_accounting_warnings: Vec<String>,
    /// Deterministic RFC 4180 CSV reconciliation export string.
    pub reconciliation_csv: String,
    /// Canonical JSON reconciliation export string.
    pub reconciliation_json: String,
}

// ============================================================================
// Enum -> Canonical Snake-Case Helpers
// ============================================================================

/// Formats an [`ExecutionTarget`] as a canonical label.
#[must_use]
pub fn execution_target_label(target: ExecutionTarget) -> String {
    match target {
        ExecutionTarget::Weiroll => String::from("weiroll"),
        ExecutionTarget::Makina { dialect } => match dialect {
            MakinaDialect::MediciV1 => String::from("makina:medici_v1"),
            MakinaDialect::MakinaCoreV2 => String::from("makina:makina_core_v2"),
            MakinaDialect::MakinaX => String::from("makina:makina_x"),
        },
        ExecutionTarget::Multicall3 => String::from("multicall3"),
        ExecutionTarget::RawCalldata => String::from("raw_calldata"),
    }
}

/// Parses an [`ExecutionTarget`] label string.
#[must_use]
pub fn parse_execution_target_label(raw: &str) -> Option<ExecutionTarget> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "weiroll" => Some(ExecutionTarget::Weiroll),
        "multicall3" => Some(ExecutionTarget::Multicall3),
        "raw_calldata" | "raw" => Some(ExecutionTarget::RawCalldata),
        "makina" | "makina:makina_core_v2" | "makina:core_v2" => Some(ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        }),
        "makina:medici_v1" => Some(ExecutionTarget::Makina {
            dialect: MakinaDialect::MediciV1,
        }),
        "makina:makina_x" => Some(ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaX,
        }),
        _ => None,
    }
}

/// Maps [`AsyncExecutionStrategy`] to canonical snake-case string.
#[must_use]
pub const fn async_strategy_str(s: AsyncExecutionStrategy) -> &'static str {
    match s {
        AsyncExecutionStrategy::ParallelPreAsync => "parallel_pre_async",
        AsyncExecutionStrategy::SequentialSourceFirst => "sequential_source_first",
    }
}

/// Maps [`ValuationOutcome`] to canonical snake-case string.
#[must_use]
pub const fn valuation_outcome_str(o: ValuationOutcome) -> &'static str {
    match o {
        ValuationOutcome::Valued => "valued",
        ValuationOutcome::Locked => "locked",
        ValuationOutcome::Unpriced => "unpriced",
        ValuationOutcome::NoExecutableRoute => "no_executable_route",
        ValuationOutcome::Incomplete => "incomplete",
    }
}

/// Maps [`InefficiencyStatus`] to canonical snake-case string.
#[must_use]
pub const fn inefficiency_status_str(s: InefficiencyStatus) -> &'static str {
    match s {
        InefficiencyStatus::Nominal => "nominal",
        InefficiencyStatus::ElevatedFriction => "elevated_friction",
        InefficiencyStatus::HighIlliquidity => "high_illiquidity",
        InefficiencyStatus::CriticalAnomalyOrTrap => "critical_anomaly_or_trap",
        InefficiencyStatus::Incomplete => "incomplete",
    }
}

/// Maps [`ValuationCompleteness`] to canonical snake-case string.
#[must_use]
pub const fn completeness_str(c: ValuationCompleteness) -> &'static str {
    match c {
        ValuationCompleteness::Complete => "complete",
        ValuationCompleteness::Partial => "partial",
        ValuationCompleteness::Unavailable => "unavailable",
    }
}

/// Maps [`YieldComponentKind`] to canonical snake-case string.
#[must_use]
pub const fn yield_component_str(k: YieldComponentKind) -> &'static str {
    match k {
        YieldComponentKind::Principal => "principal",
        YieldComponentKind::NativeYield => "native_yield",
        YieldComponentKind::SwapFees => "swap_fees",
        YieldComponentKind::IncentiveEmissions => "incentive_emissions",
        YieldComponentKind::BorrowInterestPaid => "borrow_interest_paid",
        YieldComponentKind::ProtocolFeesPaid => "protocol_fees_paid",
        YieldComponentKind::GasFeesPaid => "gas_fees_paid",
        YieldComponentKind::PriceMoveAndIl => "price_move_and_il",
    }
}

/// Maps [`FlowNodeKind`] to canonical snake-case string.
#[must_use]
pub const fn flow_node_kind_str(k: FlowNodeKind) -> &'static str {
    match k {
        FlowNodeKind::CompilePure => "compile_pure",
        FlowNodeKind::OffchainRead => "offchain_read",
        FlowNodeKind::ConvexSwap => "convex_swap",
        FlowNodeKind::ExternalQuote => "external_quote",
        FlowNodeKind::Deposit => "deposit",
        FlowNodeKind::Update => "update",
        FlowNodeKind::Withdraw => "withdraw",
        FlowNodeKind::Claim => "claim",
        FlowNodeKind::Borrow => "borrow",
        FlowNodeKind::Repay => "repay",
        FlowNodeKind::Bridge => "bridge",
        FlowNodeKind::Assert => "assert",
    }
}

/// Maps [`DependencyKind`] to canonical snake-case string.
#[must_use]
pub const fn dependency_kind_str(k: DependencyKind) -> &'static str {
    match k {
        DependencyKind::TokenFlow => "token_flow",
        DependencyKind::RuntimeBinding => "runtime_binding",
        DependencyKind::ResourceOrder => "resource_order",
        DependencyKind::AsyncBridgeArrival => "async_bridge_arrival",
        DependencyKind::SnapshotGuard => "snapshot_guard",
    }
}

/// Maps [`NodeStateDto`] to canonical snake-case string.
#[must_use]
pub const fn node_state_str(s: NodeStateDto) -> &'static str {
    match s {
        NodeStateDto::Ready => "ready",
        NodeStateDto::OptimizedAway => "optimized_away",
        NodeStateDto::Blocked => "blocked",
        NodeStateDto::Failed => "failed",
    }
}

/// Maps [`AsyncBoundaryStatus`] to canonical snake-case string.
#[must_use]
pub const fn async_boundary_status_str(s: AsyncBoundaryStatus) -> &'static str {
    match s {
        AsyncBoundaryStatus::Pending => "pending",
        AsyncBoundaryStatus::InFlight => "in_flight",
        AsyncBoundaryStatus::AwaitingResimulation => "awaiting_resimulation",
        AsyncBoundaryStatus::Approved => "approved",
        AsyncBoundaryStatus::Settled => "settled",
        AsyncBoundaryStatus::RefundRecovery => "refund_recovery",
    }
}

/// Maps [`CostBasisMethod`] to canonical snake-case string.
#[must_use]
pub const fn cost_basis_str(c: CostBasisMethod) -> &'static str {
    match c {
        CostBasisMethod::Fifo => "fifo",
        CostBasisMethod::WeightedAverage => "weighted_average",
        CostBasisMethod::SpecificId => "specific_id",
    }
}

/// Maps [`hpm_bridge::SagaState`] to canonical snake-case string.
#[must_use]
pub fn saga_state_snake(s: hpm_bridge::SagaState) -> String {
    use hpm_bridge::SagaState;
    let label = match s {
        SagaState::Created => "created",
        SagaState::SourceBroadcasted => "source_broadcasted",
        SagaState::SourceConfirmed => "source_confirmed",
        SagaState::SourceReorged => "source_reorged",
        SagaState::SourceFailed => "source_failed",
        SagaState::TimeoutReconcile => "timeout_reconcile",
        SagaState::DestFillObserved => "dest_fill_observed",
        SagaState::DestReorged => "dest_reorged",
        SagaState::CreditReserved => "credit_reserved",
        SagaState::PostAsyncApproved => "post_async_approved",
        SagaState::Settled => "settled",
        SagaState::Refunded => "refunded",
        SagaState::DuplicateSuperseded => "duplicate_superseded",
        SagaState::NeedsManualRelay => "needs_manual_relay",
        SagaState::RecoverableCustodyHold => "recoverable_custody_hold",
    };
    String::from(label)
}

/// Parses a chain slug or numeric chain ID string into a [`Chain`].
#[must_use]
pub fn parse_chain_param(raw: &str) -> Option<Chain> {
    let trimmed = raw.trim();
    if let Ok(id) = trimmed.parse::<u64>() {
        return Chain::from_chain_id(id).ok();
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "mainnet" | "ethereum" | "eth" => Some(Chain::EthereumMainnet),
        "base" => Some(Chain::Base),
        "optimism" | "op" => Some(Chain::Optimism),
        "arbitrum" | "arb" => Some(Chain::ArbitrumOne),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use core::fmt::Write as _;

    use hpm_domain::{
        DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel, FileId, FixApplicability,
        Remediation, Severity, SourceSpan, TextEdit,
    };

    use super::{
        DiagnosticDto, DiagnosticEnvelopeDto, DiagnosticLabelDto, LineIndex, RemediationDto,
        SourceSpanDto, TextEditDto, byte_offset_to_line_col,
    };

    fn reference_envelope_bruteforce(
        env: &DiagnosticEnvelope,
        source: Option<&str>,
    ) -> DiagnosticEnvelopeDto {
        let mut error_count = 0usize;
        let mut warning_count = 0usize;
        let mut diagnostics = Vec::with_capacity(env.diagnostics.len());
        for diag in &env.diagnostics {
            match diag.severity {
                Severity::Error => error_count = error_count.saturating_add(1),
                Severity::Warning => warning_count = warning_count.saturating_add(1),
                Severity::Note => {}
            }
            let code_str = diag.code.as_str();
            let sev_str = match diag.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Note => "note",
            };
            let primary_span = diag.primary_span.map(|s| {
                source.map_or_else(
                    || SourceSpanDto::from_domain(s),
                    |src| SourceSpanDto::from_domain_with_source(s, src),
                )
            });
            let labels = diag
                .labels
                .iter()
                .map(|l| DiagnosticLabelDto::from_domain(l, source))
                .collect();
            let remediations = diag
                .remediations
                .iter()
                .map(|r| RemediationDto {
                    message: String::from(r.message.as_str()),
                    edits: r
                        .edits
                        .iter()
                        .map(|e| TextEditDto::from_domain(e, source))
                        .collect(),
                    applicability: String::from(match r.applicability {
                        FixApplicability::MachineApplicable => "machine_applicable",
                        FixApplicability::MaybeIncorrect => "maybe_incorrect",
                    }),
                })
                .collect();
            diagnostics.push(crate::error::sanitize_diagnostic_dto(DiagnosticDto {
                code: String::from(code_str),
                hpm_code: format!("HPM-{code_str}"),
                severity: String::from(sev_str),
                message: String::from(diag.message.as_str()),
                primary_span,
                labels,
                help: diag.help.as_deref().map(String::from),
                remediations,
            }));
        }
        DiagnosticEnvelopeDto {
            schema_version: String::from(env.schema_version.as_str()),
            diagnostics,
            error_count,
            warning_count,
        }
    }

    #[test]
    fn line_index_matches_byte_offset_to_line_col_exhaustively_across_ascii_crlf_empty_and_utf8() {
        let samples = [
            "",
            "\n",
            "\r\n",
            "single line without newline",
            "first\nsecond\nthird\n",
            "first\r\nsecond\r\nthird\r\n",
            "a\né€🦀b\nc",
            "🦀é\n€a\r\n🚀end",
            "αβγδε\n日本語\n🦀🚀✨\n",
        ];

        for sample in samples {
            let index = LineIndex::new(sample);
            for offset in 0usize..=sample.len().saturating_add(4) {
                // Earlier labels and edits can visit any other byte, including one on
                // another line or inside a multibyte character.
                for previous in 0..=sample.len().saturating_add(1) {
                    let _ = index.line_col(previous);
                    assert_eq!(
                        index.line_col(offset),
                        byte_offset_to_line_col(sample, offset),
                        "offset {offset} after {previous} for sample {sample:?}"
                    );
                }
            }
            assert_eq!(
                index.line_col(usize::MAX),
                byte_offset_to_line_col(sample, usize::MAX),
                "LineIndex mismatch at usize::MAX for sample {sample:?}"
            );
        }
    }

    fn mk_dto_test_addr(seed: u32) -> alloy_primitives::Address {
        let hash = blake3::hash(&seed.to_le_bytes());
        let Some(slice) = hash.as_bytes().get(..20) else {
            return alloy_primitives::Address::ZERO;
        };
        alloy_primitives::Address::from_slice(slice)
    }

    fn mk_sim_valuation_and_gas(
        chain: hpm_domain::Chain,
        base_asset: hpm_domain::AssetId,
    ) -> (hpm_domain::DualValuation, hpm_domain::GasBreakdown) {
        use hpm_domain::{
            DualValuation, FrictionBreakdown, GasBreakdown, InefficiencyStatus,
            ValuationCompleteness, ValuationOutcome,
        };
        let dual_valuation = DualValuation {
            base_currency: base_asset,
            mark_outcome: ValuationOutcome::Valued,
            unwind_outcome: ValuationOutcome::Valued,
            onchain_mark_base: Some(String::from("100000000")),
            swap_realizable_base: Some(String::from("99900000")),
            joint_realizable_base: Some(String::from("99900000")),
            inefficiency_gap_base: Some(String::from("100000")),
            inefficiency_gap_bps: Some(10),
            friction_breakdown: FrictionBreakdown {
                slippage_base: String::from("50000"),
                protocol_exit_fees_base: String::from("30000"),
                gas_cost_base: String::from("20000"),
                unexplained_leak_base: String::from("0"),
            },
            status: InefficiencyStatus::Nominal,
            completeness: ValuationCompleteness::Complete,
        };
        let gas_breakdown = GasBreakdown {
            chain,
            tx_gas_used: 210_000,
            gas_limit: 300_000,
            base_fee_wei: String::from("1000000000"),
            priority_fee_wei: String::from("1000000"),
            effective_gas_price_wei: String::from("1001000000"),
            execution_fee_wei: String::from("210210000000000"),
            l1_data_fee_wei: String::from("500000000000"),
            operator_fee_wei: String::from("0"),
            total_native_fee_wei: String::from("210710000000000"),
            total_fee_base_raw: String::from("20000"),
        };
        (dual_valuation, gas_breakdown)
    }

    fn mk_sim_report_fixture(
        n_deltas: usize,
        n_approvals: usize,
        n_events: usize,
        n_distinct_addrs: usize,
    ) -> hpm_domain::SimulationReport {
        use alloy_primitives::B256;
        use hpm_domain::{
            ApprovalDeltaDto, AssetId, BlockRef, Chain, DecodedEventDto, PlanId, SCHEMA_VERSION,
            SimulationCertificate, SimulationReport, StateDiffSummary, TokenDeltaDto,
        };
        let addrs: Vec<alloy_primitives::Address> = (0..n_distinct_addrs)
            .map(|i| mk_dto_test_addr(u32::try_from(i).unwrap_or(0)))
            .collect();
        let pick_addr = |idx: usize| -> alloy_primitives::Address {
            addrs
                .get(idx % addrs.len().max(1))
                .copied()
                .unwrap_or(alloy_primitives::Address::ZERO)
        };
        let chain = Chain::Base;
        let base_asset = AssetId::native(chain);
        let block_ref = BlockRef {
            chain,
            number: 25_000_000,
            hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0x99),
            state_root: B256::repeat_byte(0x88),
            timestamp: 1_750_000_000,
        };
        let token_deltas = (0..n_deltas)
            .map(|i| TokenDeltaDto {
                account: pick_addr(i),
                asset: base_asset,
                delta_raw_signed: format!("{}", i.saturating_mul(1_000)),
                display: String::from("+1.0"),
            })
            .collect();
        let approval_deltas = (0..n_approvals)
            .map(|i| ApprovalDeltaDto {
                token: base_asset,
                owner: pick_addr(i),
                spender: pick_addr(i.saturating_add(1)),
                previous_raw: String::from("0"),
                next_raw: String::from("1000000"),
            })
            .collect();
        let decoded_events = (0..n_events)
            .map(|i| DecodedEventDto {
                emitter: pick_addr(i),
                event_name: String::from("Swap"),
                summary: String::from("swap exact in"),
            })
            .collect();
        let cert = SimulationCertificate::new_authenticated(
            B256::repeat_byte(0x11),
            block_ref,
            B256::repeat_byte(0x22),
            1_750_000_600,
            B256::repeat_byte(0x33),
        );
        let (dual_valuation, gas_breakdown) = mk_sim_valuation_and_gas(chain, base_asset);
        SimulationReport {
            schema_version: String::from(SCHEMA_VERSION),
            plan_id: PlanId(B256::repeat_byte(0x44)),
            bundle_id: 0,
            block_ref,
            success: true,
            revert_reason: None,
            token_deltas,
            approval_deltas,
            dual_valuation,
            gas_breakdown,
            decoded_events,
            state_diff_summary: StateDiffSummary {
                touched_accounts: 12,
                storage_writes: 24,
                emitted_logs: u32::try_from(n_events).unwrap_or(0),
            },
            risk_alerts: Vec::new(),
            approval_digest: cert.approval_digest,
            certificate: Some(cert),
        }
    }

    fn mk_compiled_calls_fixture(
        n_calls: usize,
        calldata_len: usize,
    ) -> Vec<hpm_hcl::CompiledContractCall> {
        let addrs: Vec<alloy_primitives::Address> = (0..16u32).map(mk_dto_test_addr).collect();
        let mut calls = Vec::with_capacity(n_calls);
        for i in 0..n_calls {
            let mut calldata = Vec::with_capacity(calldata_len);
            for j in 0..calldata_len {
                calldata
                    .push(u8::try_from((i.wrapping_mul(31).wrapping_add(j)) & 0xFF).unwrap_or(0));
            }
            calls.push(hpm_hcl::CompiledContractCall {
                node_id: hpm_execution_ir::NodeId(u32::try_from(i).unwrap_or(0)),
                label: format!("call_{i}"),
                chain: hpm_domain::Chain::Base,
                target: addrs
                    .get(i % addrs.len())
                    .copied()
                    .unwrap_or(alloy_primitives::Address::ZERO),
                contract_alias: String::from("router"),
                method_name: Some(String::from("exactInputSingle")),
                selector: Some([0x41, 0x4b, 0xf3, u8::try_from(i & 0xFF).unwrap_or(0)]),
                native_value: if i % 8 == 0 {
                    alloy_primitives::U256::from(1_000_000_000_000_000u64)
                } else {
                    alloy_primitives::U256::ZERO
                },
                native_value_input: None,
                args: Vec::new(),
                encoded_calldata: Some(calldata),
            });
        }
        calls
    }

    #[test]
    fn eip55_cache_matches_to_checksum_across_hits_collisions_and_evictions() {
        use alloy_primitives::{Address, keccak256};
        let mut corpus: Vec<Address> = Vec::with_capacity(700);
        corpus.push(Address::ZERO);
        corpus.push(Address::repeat_byte(0xFF));

        // 256 sequential addresses
        for i in 1u32..=256u32 {
            let mut raw = [0u8; 20];
            let be = i.to_be_bytes();
            if let Some(tail) = raw.get_mut(16..20) {
                tail.copy_from_slice(&be);
            }
            corpus.push(Address::new(raw));
        }

        // 400 CREATE2-derived addresses (`keccak256(0xff || deployer || salt || init_code_hash)[12..]`)
        let deployer = mk_dto_test_addr(0xC2);
        let init_hash = keccak256(b"hpm_create2_init_code");
        for salt_idx in 0u32..400u32 {
            let mut preimage = [0u8; 85];
            if let Some(first) = preimage.first_mut() {
                *first = 0xff;
            }
            if let Some(dst) = preimage.get_mut(1..21) {
                dst.copy_from_slice(deployer.as_slice());
            }
            if let Some(dst) = preimage.get_mut(49..53) {
                dst.copy_from_slice(&salt_idx.to_be_bytes());
            }
            if let Some(dst) = preimage.get_mut(53..85) {
                dst.copy_from_slice(init_hash.as_slice());
            }
            let digest = keccak256(preimage);
            if let Some(tail) = digest.as_slice().get(12..32) {
                corpus.push(Address::from_slice(tail));
            }
        }
        assert!(corpus.len() >= 650, "corpus must exceed 512 cache slots");

        // Find an explicit direct-mapped slot collision pair across the corpus
        let mut by_slot: [Option<Address>; 512] = [None; 512];
        let mut collision_pair: Option<(Address, Address)> = None;
        for &addr in &corpus {
            let slot = super::dto_eip55_cache_slot(addr);
            if let Some(entry) = by_slot.get_mut(slot) {
                if let Some(prev) = *entry
                    && prev != addr
                {
                    collision_pair = Some((prev, addr));
                    break;
                }
                *entry = Some(addr);
            }
        }
        let (coll_a, coll_b) = collision_pair.expect("pigeonhole guarantees a slot collision");
        assert_eq!(
            super::dto_eip55_cache_slot(coll_a),
            super::dto_eip55_cache_slot(coll_b)
        );

        // Explicit ping-pong collision/eviction parity
        assert_eq!(
            super::format_dto_eip55_cached(coll_a),
            coll_a.to_checksum(None)
        );
        assert_eq!(
            super::format_dto_eip55_cached(coll_a),
            coll_a.to_checksum(None)
        );
        assert_eq!(
            super::format_dto_eip55_cached(coll_b),
            coll_b.to_checksum(None)
        );
        assert_eq!(
            super::format_dto_eip55_cached(coll_b),
            coll_b.to_checksum(None)
        );
        assert_eq!(
            super::format_dto_eip55_cached(coll_a),
            coll_a.to_checksum(None)
        );

        // Full sweep twice (miss -> hit -> eviction -> refill) over >= 650 distinct addresses
        for pass in 0u8..2u8 {
            for &addr in &corpus {
                let expected = addr.to_checksum(None);
                assert_eq!(
                    super::format_dto_eip55_cached(addr),
                    expected,
                    "EIP-55 cache parity mismatch on pass {pass} for {expected}"
                );
                // Immediate second call exercises warm cache hit
                assert_eq!(
                    super::format_dto_eip55_cached(addr),
                    expected,
                    "EIP-55 warm hit mismatch on pass {pass} for {expected}"
                );
            }
        }
    }

    #[test]
    fn dto_hex_and_u256_format_helpers_match_reference_formatting() {
        use alloy_primitives::{B256, U256};

        for selector in [
            [0x00, 0x00, 0x00, 0x00],
            [0x09, 0x5e, 0xa7, 0xb3],
            [0xa9, 0x05, 0x9c, 0xbb],
            [0xff, 0xff, 0xff, 0xff],
        ] {
            assert_eq!(
                super::format_dto_selector_0x(selector),
                format!("0x{}", hex::encode(selector))
            );
        }

        for hash in [
            B256::ZERO,
            B256::repeat_byte(0xFF),
            B256::from_slice(blake3::hash(b"dto_b256_parity").as_bytes()),
        ] {
            assert_eq!(super::format_dto_b256_0x(hash), format!("{hash:#x}"));
        }

        let payload_512: Vec<u8> = (0u16..512u16)
            .map(|i| u8::try_from((i.wrapping_mul(37).wrapping_add(11)) & 0xFF).unwrap_or(0))
            .collect();
        for sample in [
            &[][..],
            &[0x00][..],
            &[0x0a][..],
            &[0xff][..],
            &[0xde, 0xad, 0xbe, 0xef][..],
            payload_512.as_slice(),
        ] {
            assert_eq!(
                super::format_dto_bytes_0x(sample),
                format!("0x{}", hex::encode(sample))
            );
        }

        for val in [
            U256::ZERO,
            U256::from(1u64),
            U256::from(1_000_000_000_000_000_000u64),
            U256::from(u64::MAX),
            U256::MAX,
        ] {
            assert_eq!(super::format_dto_u256_dec(val), format!("{val}"));
        }
    }

    #[test]
    fn simulation_report_and_compiled_call_dtos_match_naive_json_blake3() {
        let report = mk_sim_report_fixture(64, 16, 64, 12);
        let actual_report = super::SimulationReportDto::from_domain(&report);
        let expected_report = super::SimulationReportDto {
            schema_version: String::from(report.schema_version.as_str()),
            plan_id: format!("{:#x}", report.plan_id.0),
            bundle_id: report.bundle_id,
            block_ref: super::BlockRefDto::from_domain(report.block_ref),
            success: report.success,
            revert_reason: None,
            token_deltas: report
                .token_deltas
                .iter()
                .map(|td| super::TokenDeltaWire {
                    account: td.account.to_checksum(None),
                    asset: format!("{}", td.asset),
                    delta_raw_signed: String::from(td.delta_raw_signed.as_str()),
                    display: String::from(td.display.as_str()),
                })
                .collect(),
            approval_deltas: report
                .approval_deltas
                .iter()
                .map(|ad| super::ApprovalDeltaWire {
                    token: format!("{}", ad.token),
                    owner: ad.owner.to_checksum(None),
                    spender: ad.spender.to_checksum(None),
                    previous_raw: String::from(ad.previous_raw.as_str()),
                    next_raw: String::from(ad.next_raw.as_str()),
                })
                .collect(),
            dual_valuation: super::DualValuationDto::from_domain(&report.dual_valuation),
            gas_breakdown: super::GasBreakdownDto::from_domain(&report.gas_breakdown),
            decoded_events: report
                .decoded_events
                .iter()
                .map(|ev| super::DecodedEventWire {
                    emitter: ev.emitter.to_checksum(None),
                    event_name: String::from(ev.event_name.as_str()),
                    summary: String::from(ev.summary.as_str()),
                })
                .collect(),
            state_diff_summary: super::StateDiffSummaryDto::from_domain(&report.state_diff_summary),
            risk_alerts: Vec::new(),
            approval_digest: format!("{:#x}", report.approval_digest),
            certificate: report
                .certificate
                .as_ref()
                .map(|c| super::SimulationCertificateDto {
                    execution_id: format!("{:#x}", c.execution_id),
                    approval_digest: format!("{:#x}", c.approval_digest),
                    block_ref: super::BlockRefDto::from_domain(c.block_ref),
                    mandate_hash: format!("{:#x}", c.mandate_hash),
                    expires_at_unix_secs: c.expires_at_unix_secs,
                    simulation_outcome_digest: format!("{:#x}", c.simulation_outcome_digest),
                }),
        };
        let actual_rep_json = serde_json::to_vec(&actual_report).expect("serialize actual report");
        let expected_rep_json =
            serde_json::to_vec(&expected_report).expect("serialize expected report");
        assert_eq!(
            blake3::hash(&actual_rep_json),
            blake3::hash(&expected_rep_json),
            "SimulationReportDto serialized JSON BLAKE3 mismatch"
        );
        assert_eq!(actual_report, expected_report);

        let calls = mk_compiled_calls_fixture(64, 512);
        let actual_calls: Vec<super::CompiledContractCallDto> = calls
            .iter()
            .map(super::CompiledContractCallDto::from_hcl)
            .collect();
        let expected_calls: Vec<super::CompiledContractCallDto> = calls
            .iter()
            .map(|call| super::CompiledContractCallDto {
                node_id: call.node_id.0,
                label: String::from(call.label.as_str()),
                chain: String::from(call.chain.slug()),
                target: call.target.to_checksum(None),
                contract_alias: String::from(call.contract_alias.as_str()),
                method_name: call.method_name.as_deref().map(String::from),
                selector_hex: call.selector.map(|s| format!("0x{}", hex::encode(s))),
                native_value_wei: format!("{}", call.native_value),
                encoded_calldata_hex: call
                    .encoded_calldata
                    .as_ref()
                    .map(|b| format!("0x{}", hex::encode(b))),
                arg_count: call.args.len(),
            })
            .collect();
        let actual_calls_json = serde_json::to_vec(&actual_calls).expect("serialize actual calls");
        let expected_calls_json =
            serde_json::to_vec(&expected_calls).expect("serialize expected calls");
        assert_eq!(
            blake3::hash(&actual_calls_json),
            blake3::hash(&expected_calls_json),
            "CompiledContractCallDto serialized JSON BLAKE3 mismatch"
        );
        assert_eq!(actual_calls, expected_calls);
    }

    #[test]
    fn diagnostic_envelope_dto_500_diags_matches_bruteforce_blake3_bit_exact() {
        let mut src = String::with_capacity(512 * 1024);
        let mut env = DiagnosticEnvelope::default();
        for i in 0usize..500usize {
            let start = src.len();
            let _ = write!(
                src,
                "position \"pos_{i}\" {{\n  chain = \"base\"\n  protocol = \"aave_v3\"\n  # note {i} café € 🚀\n  base_currency = asset.usdc\n}}\n"
            );
            let span_a = SourceSpan::new(
                FileId(0),
                u32::try_from(start).expect("u32"),
                u32::try_from(start + 8).expect("u32"),
            );
            let span_b = SourceSpan::new(
                FileId(0),
                u32::try_from(start + 24).expect("u32"),
                u32::try_from(start + 30).expect("u32"),
            );
            let span_c = SourceSpan::new(
                FileId(0),
                u32::try_from(start + 52).expect("u32"),
                u32::try_from(start + 58).expect("u32"),
            );
            let mut diag = Diagnostic::new(DiagCode::E1001, format!("invalid attr {i}"))
                .with_span(span_a)
                .with_label(DiagnosticLabel {
                    span: span_a,
                    message: String::from("primary label"),
                    is_primary: true,
                })
                .with_label(DiagnosticLabel {
                    span: span_b,
                    message: String::from("secondary label"),
                    is_primary: false,
                })
                .with_help("fix block")
                .with_remediation(Remediation {
                    message: String::from("rewrite"),
                    applicability: FixApplicability::MachineApplicable,
                    edits: vec![
                        TextEdit {
                            span: span_a,
                            replacement: String::from("ok_a"),
                        },
                        TextEdit {
                            span: span_c,
                            replacement: String::from("ok_c"),
                        },
                    ],
                });
            if i % 3 == 1 {
                diag.severity = Severity::Warning;
            } else if i % 3 == 2 {
                diag.severity = Severity::Note;
            }
            env.push(diag);
        }

        let actual = DiagnosticEnvelopeDto::from_domain(&env, Some(src.as_str()));
        let expected = reference_envelope_bruteforce(&env, Some(src.as_str()));
        let actual_json = serde_json::to_vec(&actual).expect("serialize actual");
        let expected_json = serde_json::to_vec(&expected).expect("serialize expected");
        assert_eq!(
            blake3::hash(&actual_json),
            blake3::hash(&expected_json),
            "500-diagnostic DiagnosticEnvelopeDto JSON BLAKE3 mismatch"
        );
        assert_eq!(actual, expected);

        // Also confirm `source = None` and single `DiagnosticDto::from_domain_with_source` parity.
        let no_src_actual = DiagnosticEnvelopeDto::from_domain(&env, None);
        let no_src_expected = reference_envelope_bruteforce(&env, None);
        assert_eq!(no_src_actual, no_src_expected);
        let first_diag = env.diagnostics.first().expect("first diagnostic");
        let first_actual = actual.diagnostics.first().expect("first actual dto");
        assert_eq!(
            &DiagnosticDto::from_domain_with_source(first_diag, Some(src.as_str())),
            first_actual
        );
    }
}

// ============================================================================
// Zero-Intermediate-Allocation Borrowed JSON Serializers & Pre-Sized Writers
// ============================================================================

/// Fixed-capacity stack UTF-8 formatter avoiding heap `String` allocation for bounded wire tokens
/// (`AssetId`, `U256`, `B256`).
#[derive(Clone, Copy, Debug)]
struct StackStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackStr<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        self.buf
            .get(..self.len)
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .unwrap_or("")
    }
}

impl<const N: usize> core::fmt::Write for StackStr<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let end = self.len.checked_add(bytes.len()).ok_or(core::fmt::Error)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(core::fmt::Error)?;
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// Stack-cached EIP-55 formatted [`AssetId`] reused across all repeated `base_currency` / `denom`
/// fields of a snapshot (eliminates tens of thousands of identical EIP-55 format calls).
#[derive(Clone, Copy, Debug)]
struct CachedAssetId {
    asset: AssetId,
    formatted: StackStr<64>,
}

impl CachedAssetId {
    fn new(asset: AssetId) -> Self {
        let mut formatted = StackStr::<64>::new();
        let _ = write!(&mut formatted, "{asset}");
        Self { asset, formatted }
    }

    fn as_str(&self) -> &str {
        self.formatted.as_str()
    }

    fn format_owned(&self, asset: AssetId) -> String {
        if asset == self.asset {
            return String::from(self.as_str());
        }
        let mut stack = StackStr::<64>::new();
        if write!(&mut stack, "{asset}").is_ok() {
            return String::from(stack.as_str());
        }
        format!("{asset}")
    }
}

/// Zero-allocation serializer for an [`AssetId`] reusing `cached_base` on the hot denominator path.
#[derive(Clone, Copy, Debug)]
struct AssetIdRef<'a> {
    asset: AssetId,
    cached_base: &'a CachedAssetId,
}

impl Serialize for AssetIdRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.asset == self.cached_base.asset {
            return serializer.serialize_str(self.cached_base.as_str());
        }
        self.asset.serialize(serializer)
    }
}

/// Zero-allocation EIP-55 checksummed [`Address`] serializer writing onto a 42-byte stack buffer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Eip55AddressRef(pub(crate) Address);

impl Serialize for Eip55AddressRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 42];
        let text = self.0.to_checksum_raw(&mut buf, None);
        serializer.serialize_str(text)
    }
}

/// Zero-allocation lowercase `0x`-prefixed [`B256`] serializer matching `format!("{h:#x}")`.
#[derive(Clone, Copy, Debug)]
struct B256HexRef(B256);

impl Serialize for B256HexRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 66];
        if let Some(prefix) = buf.get_mut(0..2) {
            prefix.copy_from_slice(b"0x");
        }
        if let Some(hex_dst) = buf.get_mut(2..66)
            && hex::encode_to_slice(self.0.as_slice(), hex_dst).is_ok()
            && let Ok(text) = core::str::from_utf8(&buf)
        {
            return serializer.serialize_str(text);
        }
        Err(serde::ser::Error::custom("failed formatting B256 hex"))
    }
}

/// Zero-allocation base-10 decimal [`U256`] serializer writing onto an 80-byte stack buffer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct U256DecRef(pub(crate) U256);

impl Serialize for U256DecRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut stack = StackStr::<80>::new();
        if write!(&mut stack, "{}", self.0).is_ok() {
            return serializer.serialize_str(stack.as_str());
        }
        Err(serde::ser::Error::custom("failed formatting U256 decimal"))
    }
}

#[derive(Serialize)]
struct BlockRefWireRef {
    chain: &'static str,
    chain_id: u64,
    number: u64,
    hash: B256HexRef,
    parent_hash: B256HexRef,
    state_root: B256HexRef,
    timestamp: u64,
}

impl BlockRefWireRef {
    const fn new(block: BlockRef) -> Self {
        Self {
            chain: block.chain.slug(),
            chain_id: block.chain.chain_id().0,
            number: block.number,
            hash: B256HexRef(block.hash),
            parent_hash: B256HexRef(block.parent_hash),
            state_root: B256HexRef(block.state_root),
            timestamp: block.timestamp,
        }
    }
}

struct BlockRefSliceRef<'a>(&'a [BlockRef]);

impl Serialize for BlockRefSliceRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for &block in self.0 {
            seq.serialize_element(&BlockRefWireRef::new(block))?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct SignedBaseAmountRef<'a> {
    denom: AssetIdRef<'a>,
    raw_signed: &'a str,
    display: &'a str,
}

impl<'a> SignedBaseAmountRef<'a> {
    const fn new(amt: &'a SignedBaseAmountDto, cached_base: &'a CachedAssetId) -> Self {
        Self {
            denom: AssetIdRef {
                asset: amt.denom,
                cached_base,
            },
            raw_signed: amt.raw_signed.as_str(),
            display: amt.display.as_str(),
        }
    }
}

#[derive(Serialize)]
struct FrictionBreakdownRef<'a> {
    #[serde(rename = "slippage_base")]
    slippage: &'a str,
    #[serde(rename = "protocol_exit_fees_base")]
    protocol_exit_fees: &'a str,
    #[serde(rename = "gas_cost_base")]
    gas_cost: &'a str,
    #[serde(rename = "unexplained_leak_base")]
    unexplained_leak: &'a str,
}

impl<'a> FrictionBreakdownRef<'a> {
    const fn new(fb: &'a FrictionBreakdown) -> Self {
        Self {
            slippage: fb.slippage_base.as_str(),
            protocol_exit_fees: fb.protocol_exit_fees_base.as_str(),
            gas_cost: fb.gas_cost_base.as_str(),
            unexplained_leak: fb.unexplained_leak_base.as_str(),
        }
    }
}

#[derive(Serialize)]
struct DualValuationRef<'a> {
    base_currency: AssetIdRef<'a>,
    mark_outcome: &'static str,
    unwind_outcome: &'static str,
    onchain_mark_base: Option<&'a str>,
    swap_realizable_base: Option<&'a str>,
    joint_realizable_base: Option<&'a str>,
    inefficiency_gap_base: Option<&'a str>,
    inefficiency_gap_bps: Option<u32>,
    friction_breakdown: FrictionBreakdownRef<'a>,
    status: &'static str,
    completeness: &'static str,
}

impl<'a> DualValuationRef<'a> {
    fn new(dv: &'a DualValuation, cached_base: &'a CachedAssetId) -> Self {
        Self {
            base_currency: AssetIdRef {
                asset: dv.base_currency,
                cached_base,
            },
            mark_outcome: valuation_outcome_str(dv.mark_outcome),
            unwind_outcome: valuation_outcome_str(dv.unwind_outcome),
            onchain_mark_base: dv.onchain_mark_base.as_deref(),
            swap_realizable_base: dv.swap_realizable_base.as_deref(),
            joint_realizable_base: dv.joint_realizable_base.as_deref(),
            inefficiency_gap_base: dv.inefficiency_gap_base.as_deref(),
            inefficiency_gap_bps: dv.inefficiency_gap_bps,
            friction_breakdown: FrictionBreakdownRef::new(&dv.friction_breakdown),
            status: inefficiency_status_str(dv.status),
            completeness: completeness_str(dv.completeness),
        }
    }
}

#[derive(Serialize)]
struct YieldBreakdownItemRef<'a> {
    kind: &'static str,
    source_asset: Option<AssetIdRef<'a>>,
    amount_base: SignedBaseAmountRef<'a>,
}

struct YieldBreakdownSliceRef<'a> {
    items: &'a [YieldBreakdownItem],
    cached_base: &'a CachedAssetId,
}

impl Serialize for YieldBreakdownSliceRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.items.len()))?;
        for item in self.items {
            seq.serialize_element(&YieldBreakdownItemRef {
                kind: yield_component_str(item.kind),
                source_asset: item.source_asset.map(|asset| AssetIdRef {
                    asset,
                    cached_base: self.cached_base,
                }),
                amount_base: SignedBaseAmountRef::new(&item.amount_base, self.cached_base),
            })?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct PositionNodeRef<'a> {
    position_id: &'a str,
    label: &'a str,
    chain: &'static str,
    protocol: &'a str,
    layer_depth: u8,
    layer_kind: &'a str,
    is_look_through_only: bool,
    receipt_asset: AssetIdRef<'a>,
    receipt_quantity_raw: &'a str,
    base_currency: AssetIdRef<'a>,
    principal_base: SignedBaseAmountRef<'a>,
    accrued_yield_base: SignedBaseAmountRef<'a>,
    incentives_base: SignedBaseAmountRef<'a>,
    fees_base: SignedBaseAmountRef<'a>,
    realized_pnl_base: SignedBaseAmountRef<'a>,
    unrealized_pnl_base: SignedBaseAmountRef<'a>,
    yield_breakdown: YieldBreakdownSliceRef<'a>,
    dual_valuation: DualValuationRef<'a>,
    health_factor_bps: Option<u32>,
    risk_flags: &'a [String],
    children: PositionNodeSliceRef<'a>,
}

impl<'a> PositionNodeRef<'a> {
    fn new(node: &'a PositionNode, cached_base: &'a CachedAssetId) -> Self {
        Self {
            position_id: node.position_id.as_str(),
            label: node.label.as_str(),
            chain: node.chain.slug(),
            protocol: node.protocol.as_str(),
            layer_depth: node.layer_depth,
            layer_kind: node.layer_kind.as_str(),
            is_look_through_only: node.is_look_through_only,
            receipt_asset: AssetIdRef {
                asset: node.receipt_asset,
                cached_base,
            },
            receipt_quantity_raw: node.receipt_quantity_raw.as_str(),
            base_currency: AssetIdRef {
                asset: node.base_currency,
                cached_base,
            },
            principal_base: SignedBaseAmountRef::new(&node.principal_base, cached_base),
            accrued_yield_base: SignedBaseAmountRef::new(&node.accrued_yield_base, cached_base),
            incentives_base: SignedBaseAmountRef::new(&node.incentives_base, cached_base),
            fees_base: SignedBaseAmountRef::new(&node.fees_base, cached_base),
            realized_pnl_base: SignedBaseAmountRef::new(&node.realized_pnl_base, cached_base),
            unrealized_pnl_base: SignedBaseAmountRef::new(&node.unrealized_pnl_base, cached_base),
            yield_breakdown: YieldBreakdownSliceRef {
                items: node.yield_breakdown.as_slice(),
                cached_base,
            },
            dual_valuation: DualValuationRef::new(&node.dual_valuation, cached_base),
            health_factor_bps: node.health_factor_bps,
            risk_flags: node.risk_flags.as_slice(),
            children: PositionNodeSliceRef {
                nodes: node.children.as_slice(),
                cached_base,
            },
        }
    }
}

struct PositionNodeSliceRef<'a> {
    nodes: &'a [PositionNode],
    cached_base: &'a CachedAssetId,
}

impl Serialize for PositionNodeSliceRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.nodes.len()))?;
        for node in self.nodes {
            seq.serialize_element(&PositionNodeRef::new(node, self.cached_base))?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct PortfolioSnapshotWireRef<'a> {
    schema_version: &'a str,
    owner: Eip55AddressRef,
    base_currency: &'a str,
    block_refs: BlockRefSliceRef<'a>,
    observed_unix_ms: u64,
    total_dual_valuation: DualValuationRef<'a>,
    total_principal_base: SignedBaseAmountRef<'a>,
    total_accrued_yield_base: SignedBaseAmountRef<'a>,
    total_incentives_base: SignedBaseAmountRef<'a>,
    total_fees_base: SignedBaseAmountRef<'a>,
    total_realized_pnl_base: SignedBaseAmountRef<'a>,
    total_unrealized_pnl_base: SignedBaseAmountRef<'a>,
    positions: PositionNodeSliceRef<'a>,
    completeness: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    claim_graph: Option<&'a ClaimGraphSummaryDto>,
}

/// Zero-intermediate-allocation borrowed serializer over a domain [`PortfolioSnapshot`] producing
/// wire JSON byte-for-byte identical to [`PortfolioSnapshotDto`].
#[derive(Debug)]
pub struct PortfolioSnapshotRef<'a> {
    snapshot: &'a PortfolioSnapshot,
    claim_graph: Option<&'a ClaimGraphSummaryDto>,
    cached_base: CachedAssetId,
}

impl<'a> PortfolioSnapshotRef<'a> {
    /// Borrows `snapshot` and optional `claim_graph` for zero-intermediate-allocation serialization.
    #[must_use]
    pub fn new(
        snapshot: &'a PortfolioSnapshot,
        claim_graph: Option<&'a ClaimGraphSummaryDto>,
    ) -> Self {
        Self {
            snapshot,
            claim_graph,
            cached_base: CachedAssetId::new(snapshot.base_currency),
        }
    }
}

impl Serialize for PortfolioSnapshotRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = self.snapshot;
        let wire = PortfolioSnapshotWireRef {
            schema_version: s.schema_version.as_str(),
            owner: Eip55AddressRef(s.owner),
            base_currency: self.cached_base.as_str(),
            block_refs: BlockRefSliceRef(s.block_refs.as_slice()),
            observed_unix_ms: s.observed_unix_ms,
            total_dual_valuation: DualValuationRef::new(&s.total_dual_valuation, &self.cached_base),
            total_principal_base: SignedBaseAmountRef::new(
                &s.total_principal_base,
                &self.cached_base,
            ),
            total_accrued_yield_base: SignedBaseAmountRef::new(
                &s.total_accrued_yield_base,
                &self.cached_base,
            ),
            total_incentives_base: SignedBaseAmountRef::new(
                &s.total_incentives_base,
                &self.cached_base,
            ),
            total_fees_base: SignedBaseAmountRef::new(&s.total_fees_base, &self.cached_base),
            total_realized_pnl_base: SignedBaseAmountRef::new(
                &s.total_realized_pnl_base,
                &self.cached_base,
            ),
            total_unrealized_pnl_base: SignedBaseAmountRef::new(
                &s.total_unrealized_pnl_base,
                &self.cached_base,
            ),
            positions: PositionNodeSliceRef {
                nodes: s.positions.as_slice(),
                cached_base: &self.cached_base,
            },
            completeness: completeness_str(s.completeness),
            claim_graph: self.claim_graph,
        };
        wire.serialize(serializer)
    }
}

const fn estimate_signed_domain_bytes(amt: &SignedBaseAmountDto, base_len: usize) -> usize {
    44usize
        .saturating_add(base_len)
        .saturating_add(amt.raw_signed.len())
        .saturating_add(amt.display.len())
}

fn estimate_dual_domain_bytes(dv: &DualValuation, base_len: usize) -> usize {
    340usize
        .saturating_add(base_len)
        .saturating_add(dv.onchain_mark_base.as_ref().map_or(4, String::len))
        .saturating_add(dv.swap_realizable_base.as_ref().map_or(4, String::len))
        .saturating_add(dv.joint_realizable_base.as_ref().map_or(4, String::len))
        .saturating_add(dv.inefficiency_gap_base.as_ref().map_or(4, String::len))
        .saturating_add(dv.friction_breakdown.slippage_base.len())
        .saturating_add(dv.friction_breakdown.protocol_exit_fees_base.len())
        .saturating_add(dv.friction_breakdown.gas_cost_base.len())
        .saturating_add(dv.friction_breakdown.unexplained_leak_base.len())
}

fn estimate_position_domain_bytes(node: &PositionNode, base_len: usize) -> usize {
    let mut total = 440usize
        .saturating_add(node.position_id.as_str().len())
        .saturating_add(node.label.len())
        .saturating_add(node.protocol.len())
        .saturating_add(node.layer_kind.len())
        .saturating_add(node.receipt_quantity_raw.len())
        .saturating_add(base_len.saturating_mul(2))
        .saturating_add(estimate_signed_domain_bytes(&node.principal_base, base_len))
        .saturating_add(estimate_signed_domain_bytes(
            &node.accrued_yield_base,
            base_len,
        ))
        .saturating_add(estimate_signed_domain_bytes(
            &node.incentives_base,
            base_len,
        ))
        .saturating_add(estimate_signed_domain_bytes(&node.fees_base, base_len))
        .saturating_add(estimate_signed_domain_bytes(
            &node.realized_pnl_base,
            base_len,
        ))
        .saturating_add(estimate_signed_domain_bytes(
            &node.unrealized_pnl_base,
            base_len,
        ))
        .saturating_add(estimate_dual_domain_bytes(&node.dual_valuation, base_len));
    for item in &node.yield_breakdown {
        total = total
            .saturating_add(64)
            .saturating_add(base_len)
            .saturating_add(estimate_signed_domain_bytes(&item.amount_base, base_len));
    }
    for flag in &node.risk_flags {
        total = total.saturating_add(flag.len()).saturating_add(3);
    }
    for child in &node.children {
        total = total.saturating_add(estimate_position_domain_bytes(child, base_len));
    }
    total
}

/// Estimates tight JSON output byte capacity for a domain [`PortfolioSnapshot`] so
/// `Vec::with_capacity` performs a single allocation with zero reallocations.
#[must_use]
pub fn estimate_portfolio_snapshot_json_bytes(
    snapshot: &PortfolioSnapshot,
    claim_graph: Option<&ClaimGraphSummaryDto>,
) -> usize {
    let base_len = 52usize;
    let mut est = 512usize
        .saturating_add(snapshot.block_refs.len().saturating_mul(320))
        .saturating_add(estimate_dual_domain_bytes(
            &snapshot.total_dual_valuation,
            base_len,
        ))
        .saturating_add(estimate_signed_domain_bytes(
            &snapshot.total_principal_base,
            base_len,
        ))
        .saturating_add(estimate_signed_domain_bytes(
            &snapshot.total_accrued_yield_base,
            base_len,
        ))
        .saturating_add(estimate_signed_domain_bytes(
            &snapshot.total_incentives_base,
            base_len,
        ))
        .saturating_add(estimate_signed_domain_bytes(
            &snapshot.total_fees_base,
            base_len,
        ))
        .saturating_add(estimate_signed_domain_bytes(
            &snapshot.total_realized_pnl_base,
            base_len,
        ))
        .saturating_add(estimate_signed_domain_bytes(
            &snapshot.total_unrealized_pnl_base,
            base_len,
        ));
    if claim_graph.is_some() {
        est = est.saturating_add(448);
    }
    for pos in &snapshot.positions {
        est = est.saturating_add(estimate_position_domain_bytes(pos, base_len));
    }
    // ~12.5% headroom absorbs JSON escaping and integer length variance without reallocating.
    est.saturating_add(est / 8).saturating_add(256)
}

/// Serializes a domain [`PortfolioSnapshot`] directly into a pre-sized [`Bytes`] buffer.
///
/// Avoids materializing intermediate [`PortfolioSnapshotDto`] strings while producing JSON
/// byte-for-byte identical to [`PortfolioSnapshotDto`].
///
/// # Errors
///
/// Returns `serde_json::Error` if JSON serialization fails.
pub fn serialize_portfolio_snapshot_to_bytes(
    snapshot: &PortfolioSnapshot,
    claim_graph: Option<&ClaimGraphSummaryDto>,
) -> Result<Bytes, serde_json::Error> {
    let capacity = estimate_portfolio_snapshot_json_bytes(snapshot, claim_graph);
    let mut buf = Vec::with_capacity(capacity);
    let view = PortfolioSnapshotRef::new(snapshot, claim_graph);
    serde_json::to_writer(&mut buf, &view)?;
    Ok(Bytes::from(buf))
}

const fn estimate_signed_dto_bytes(amt: &SignedBaseAmountWire) -> usize {
    44usize
        .saturating_add(amt.denom.len())
        .saturating_add(amt.raw_signed.len())
        .saturating_add(amt.display.len())
}

fn estimate_dual_dto_bytes(dv: &DualValuationDto) -> usize {
    340usize
        .saturating_add(dv.base_currency.len())
        .saturating_add(dv.onchain_mark_base.as_ref().map_or(4, String::len))
        .saturating_add(dv.swap_realizable_base.as_ref().map_or(4, String::len))
        .saturating_add(dv.joint_realizable_base.as_ref().map_or(4, String::len))
        .saturating_add(dv.inefficiency_gap_base.as_ref().map_or(4, String::len))
        .saturating_add(dv.friction_breakdown.slippage_base.len())
        .saturating_add(dv.friction_breakdown.protocol_exit_fees_base.len())
        .saturating_add(dv.friction_breakdown.gas_cost_base.len())
        .saturating_add(dv.friction_breakdown.unexplained_leak_base.len())
}

pub(crate) fn estimate_position_dto_bytes(node: &PositionNodeDto) -> usize {
    let mut total = 440usize
        .saturating_add(node.position_id.len())
        .saturating_add(node.label.len())
        .saturating_add(node.chain.len())
        .saturating_add(node.protocol.len())
        .saturating_add(node.layer_kind.len())
        .saturating_add(node.receipt_asset.len())
        .saturating_add(node.receipt_quantity_raw.len())
        .saturating_add(node.base_currency.len())
        .saturating_add(estimate_signed_dto_bytes(&node.principal_base))
        .saturating_add(estimate_signed_dto_bytes(&node.accrued_yield_base))
        .saturating_add(estimate_signed_dto_bytes(&node.incentives_base))
        .saturating_add(estimate_signed_dto_bytes(&node.fees_base))
        .saturating_add(estimate_signed_dto_bytes(&node.realized_pnl_base))
        .saturating_add(estimate_signed_dto_bytes(&node.unrealized_pnl_base))
        .saturating_add(estimate_dual_dto_bytes(&node.dual_valuation));
    for item in &node.yield_breakdown {
        total = total
            .saturating_add(56)
            .saturating_add(item.kind.len())
            .saturating_add(item.source_asset.as_ref().map_or(4, String::len))
            .saturating_add(estimate_signed_dto_bytes(&item.amount_base));
    }
    for flag in &node.risk_flags {
        total = total.saturating_add(flag.len()).saturating_add(3);
    }
    for child in &node.children {
        total = total.saturating_add(estimate_position_dto_bytes(child));
    }
    total
}

/// Estimates tight JSON output byte capacity for a [`PortfolioSnapshotDto`].
#[must_use]
pub fn estimate_portfolio_dto_json_bytes(dto: &PortfolioSnapshotDto) -> usize {
    let mut est = 512usize
        .saturating_add(dto.block_refs.len().saturating_mul(320))
        .saturating_add(estimate_dual_dto_bytes(&dto.total_dual_valuation))
        .saturating_add(estimate_signed_dto_bytes(&dto.total_principal_base))
        .saturating_add(estimate_signed_dto_bytes(&dto.total_accrued_yield_base))
        .saturating_add(estimate_signed_dto_bytes(&dto.total_incentives_base))
        .saturating_add(estimate_signed_dto_bytes(&dto.total_fees_base))
        .saturating_add(estimate_signed_dto_bytes(&dto.total_realized_pnl_base))
        .saturating_add(estimate_signed_dto_bytes(&dto.total_unrealized_pnl_base));
    if dto.claim_graph.is_some() {
        est = est.saturating_add(448);
    }
    for pos in &dto.positions {
        est = est.saturating_add(estimate_position_dto_bytes(pos));
    }
    est.saturating_add(est / 8).saturating_add(256)
}

/// Serializes an owned [`PortfolioSnapshotDto`] into a single pre-sized [`Bytes`] buffer without
/// buffer reallocations.
///
/// # Errors
///
/// Returns `serde_json::Error` if JSON serialization fails.
pub fn serialize_portfolio_dto_to_bytes(
    dto: &PortfolioSnapshotDto,
) -> Result<Bytes, serde_json::Error> {
    let capacity = estimate_portfolio_dto_json_bytes(dto);
    let mut buf = Vec::with_capacity(capacity);
    serde_json::to_writer(&mut buf, dto)?;
    Ok(Bytes::from(buf))
}

#[derive(Serialize)]
struct HistoricalPerformanceSummaryRef<'a> {
    start_nav_base_raw: Option<&'a str>,
    end_nav_base_raw: Option<&'a str>,
    net_external_cashflow_base_raw: &'a str,
    total_pnl_base_raw: Option<&'a str>,
    cumulative_twr_bps: Option<i64>,
    cumulative_mwr_bps: Option<i64>,
    max_drawdown_bps: u32,
}

impl<'a> HistoricalPerformanceSummaryRef<'a> {
    fn new(s: &'a HistoricalPerformanceSummary) -> Self {
        Self {
            start_nav_base_raw: s.start_nav_base_raw.as_deref(),
            end_nav_base_raw: s.end_nav_base_raw.as_deref(),
            net_external_cashflow_base_raw: s.net_external_cashflow_base_raw.as_str(),
            total_pnl_base_raw: s.total_pnl_base_raw.as_deref(),
            cumulative_twr_bps: s.cumulative_twr_bps,
            cumulative_mwr_bps: s.cumulative_mwr_bps,
            max_drawdown_bps: s.max_drawdown_bps,
        }
    }
}

#[derive(Serialize)]
struct HistoricalCheckpointRowRef<'a> {
    timestamp_unix_secs: u64,
    chain: &'static str,
    block_number: u64,
    block_hash: B256HexRef,
    position_id: Option<&'a str>,
    protocol: Option<&'a str>,
    layer_depth: Option<u8>,
    onchain_mark_base_raw: Option<&'a str>,
    swap_realizable_base_raw: Option<&'a str>,
    inefficiency_gap_bps: Option<u32>,
    external_cashflow_base_raw: &'a str,
    principal_base_raw: &'a str,
    native_yield_base_raw: &'a str,
    swap_fees_base_raw: &'a str,
    incentives_base_raw: &'a str,
    protocol_fees_base_raw: &'a str,
    gas_fees_base_raw: &'a str,
    realized_pnl_base_raw: &'a str,
    unrealized_pnl_base_raw: &'a str,
    cumulative_twr_bps: Option<i64>,
    cumulative_mwr_bps: Option<i64>,
    completeness: &'static str,
}

impl<'a> HistoricalCheckpointRowRef<'a> {
    fn new(row: &'a HistoricalCheckpointRow) -> Self {
        Self {
            timestamp_unix_secs: row.timestamp_unix_secs,
            chain: row.chain.slug(),
            block_number: row.block_number,
            block_hash: B256HexRef(row.block_hash),
            position_id: row.position_id.as_ref().map(hpm_domain::PositionId::as_str),
            protocol: row.protocol.as_deref(),
            layer_depth: row.layer_depth,
            onchain_mark_base_raw: row.onchain_mark_base_raw.as_deref(),
            swap_realizable_base_raw: row.swap_realizable_base_raw.as_deref(),
            inefficiency_gap_bps: row.inefficiency_gap_bps,
            external_cashflow_base_raw: row.external_cashflow_base_raw.as_str(),
            principal_base_raw: row.principal_base_raw.as_str(),
            native_yield_base_raw: row.native_yield_base_raw.as_str(),
            swap_fees_base_raw: row.swap_fees_base_raw.as_str(),
            incentives_base_raw: row.incentives_base_raw.as_str(),
            protocol_fees_base_raw: row.protocol_fees_base_raw.as_str(),
            gas_fees_base_raw: row.gas_fees_base_raw.as_str(),
            realized_pnl_base_raw: row.realized_pnl_base_raw.as_str(),
            unrealized_pnl_base_raw: row.unrealized_pnl_base_raw.as_str(),
            cumulative_twr_bps: row.cumulative_twr_bps,
            cumulative_mwr_bps: row.cumulative_mwr_bps,
            completeness: completeness_str(row.completeness),
        }
    }
}

struct HistoricalCheckpointSliceRef<'a>(&'a [HistoricalCheckpointRow]);

impl Serialize for HistoricalCheckpointSliceRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for row in self.0 {
            seq.serialize_element(&HistoricalCheckpointRowRef::new(row))?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct HistoricalAnalyticsExportWireRef<'a> {
    schema_version: &'a str,
    address: Eip55AddressRef,
    base_currency: AssetId,
    cost_basis_method: &'static str,
    from_unix_secs: u64,
    to_unix_secs: u64,
    summary: HistoricalPerformanceSummaryRef<'a>,
    series: HistoricalCheckpointSliceRef<'a>,
}

/// Zero-intermediate-allocation borrowed serializer over a domain [`HistoricalAnalyticsExport`]
/// producing wire JSON byte-for-byte identical to [`HistoricalAnalyticsExportDto`].
#[derive(Debug)]
pub struct HistoricalAnalyticsExportRef<'a> {
    export: &'a HistoricalAnalyticsExport,
}

impl<'a> HistoricalAnalyticsExportRef<'a> {
    /// Borrows `export` for zero-intermediate-allocation serialization.
    #[must_use]
    pub const fn new(export: &'a HistoricalAnalyticsExport) -> Self {
        Self { export }
    }
}

impl Serialize for HistoricalAnalyticsExportRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let exp = self.export;
        let wire = HistoricalAnalyticsExportWireRef {
            schema_version: exp.schema_version.as_str(),
            address: Eip55AddressRef(exp.address),
            base_currency: exp.base_currency,
            cost_basis_method: cost_basis_str(exp.cost_basis_method),
            from_unix_secs: exp.from_unix_secs,
            to_unix_secs: exp.to_unix_secs,
            summary: HistoricalPerformanceSummaryRef::new(&exp.summary),
            series: HistoricalCheckpointSliceRef(exp.series.as_slice()),
        };
        wire.serialize(serializer)
    }
}

/// Estimates tight JSON output byte capacity for a [`HistoricalAnalyticsExport`].
#[must_use]
pub fn estimate_historical_export_json_bytes(export: &HistoricalAnalyticsExport) -> usize {
    let mut est = 512usize;
    for row in &export.series {
        est = est
            .saturating_add(580)
            .saturating_add(row.position_id.as_ref().map_or(4, |p| p.as_str().len()))
            .saturating_add(row.protocol.as_ref().map_or(4, String::len))
            .saturating_add(row.onchain_mark_base_raw.as_ref().map_or(4, String::len))
            .saturating_add(row.swap_realizable_base_raw.as_ref().map_or(4, String::len))
            .saturating_add(row.external_cashflow_base_raw.len())
            .saturating_add(row.principal_base_raw.len())
            .saturating_add(row.native_yield_base_raw.len())
            .saturating_add(row.swap_fees_base_raw.len())
            .saturating_add(row.incentives_base_raw.len())
            .saturating_add(row.protocol_fees_base_raw.len())
            .saturating_add(row.gas_fees_base_raw.len())
            .saturating_add(row.realized_pnl_base_raw.len())
            .saturating_add(row.unrealized_pnl_base_raw.len());
    }
    est.saturating_add(est / 8).saturating_add(256)
}

/// Serializes a domain [`HistoricalAnalyticsExport`] directly into a single pre-sized [`Bytes`]
/// buffer without materializing intermediate [`HistoricalAnalyticsExportDto`] strings.
///
/// # Errors
///
/// Returns `serde_json::Error` if JSON serialization fails.
pub fn serialize_historical_export_to_bytes(
    export: &HistoricalAnalyticsExport,
) -> Result<Bytes, serde_json::Error> {
    let capacity = estimate_historical_export_json_bytes(export);
    let mut buf = Vec::with_capacity(capacity);
    let view = HistoricalAnalyticsExportRef::new(export);
    serde_json::to_writer(&mut buf, &view)?;
    Ok(Bytes::from(buf))
}

/// Serializes a [`ProtocolCatalogResponse`] into a single pre-sized [`Bytes`] buffer without
/// buffer reallocations.
///
/// # Errors
///
/// Returns `serde_json::Error` if JSON serialization fails.
pub fn serialize_protocol_catalog_to_bytes(
    catalog: &ProtocolCatalogResponse,
) -> Result<Bytes, serde_json::Error> {
    let mut est = 512usize
        .saturating_add(catalog.protocols.len().saturating_mul(24))
        .saturating_add(catalog.depends_on_dag.len().saturating_mul(110));
    for m in &catalog.modules {
        est = est
            .saturating_add(256)
            .saturating_add(m.id.len())
            .saturating_add(m.path.len())
            .saturating_add(m.sha256.len())
            .saturating_add(m.import_snippet.len())
            .saturating_add(m.depends_on.len().saturating_mul(48))
            .saturating_add(m.protocols.len().saturating_mul(20));
    }
    for c in &catalog.contract_bindings {
        est = est
            .saturating_add(260)
            .saturating_add(c.id.len())
            .saturating_add(c.protocol.len())
            .saturating_add(c.abi_path.len())
            .saturating_add(c.codehash.len());
    }
    let capacity = est.saturating_add(est / 8).saturating_add(512);
    let mut buf = Vec::with_capacity(capacity);
    serde_json::to_writer(&mut buf, catalog)?;
    Ok(Bytes::from(buf))
}

#[cfg(test)]
mod borrowed_serializer_tests {
    use alloy_primitives::{Address, B256, address};
    use hpm_domain::{
        AssetId, BlockRef, Chain, CostBasisMethod, DualValuation, FrictionBreakdown,
        HistoricalAnalyticsExport, HistoricalCheckpointRow, HistoricalPerformanceSummary,
        InefficiencyStatus, PortfolioSnapshot, PositionId, PositionNode, SCHEMA_VERSION,
        SignedBaseAmountDto, ValuationCompleteness, ValuationOutcome, YieldBreakdownItem,
        YieldComponentKind,
    };

    use super::{
        ClaimGraphSummaryDto, HistoricalAnalyticsExportDto, PortfolioSnapshotDto,
        serialize_historical_export_to_bytes, serialize_portfolio_snapshot_to_bytes,
    };

    fn sample_inner_child(base_currency: AssetId) -> Result<PositionNode, hpm_domain::DomainError> {
        let signed = |raw: &str, disp: &str| SignedBaseAmountDto {
            denom: base_currency,
            raw_signed: String::from(raw),
            display: String::from(disp),
        };
        Ok(PositionNode {
            position_id: PositionId::new("child_inner_0")?,
            label: String::from("Inner Look-Through Layer"),
            chain: Chain::Base,
            protocol: String::from("aave_v3"),
            layer_depth: 1,
            layer_kind: String::from("lst_lrt"),
            is_look_through_only: true,
            receipt_asset: AssetId::native(Chain::Base),
            receipt_quantity_raw: String::from("1000000000000000000"),
            base_currency,
            principal_base: signed("3000000000", "3000.00"),
            accrued_yield_base: signed("120000000", "120.00"),
            incentives_base: signed("0", "0.00"),
            fees_base: signed("-5000000", "-5.00"),
            realized_pnl_base: signed("0", "0.00"),
            unrealized_pnl_base: signed("115000000", "115.00"),
            yield_breakdown: Vec::new(),
            dual_valuation: DualValuation {
                base_currency,
                mark_outcome: ValuationOutcome::Valued,
                unwind_outcome: ValuationOutcome::Valued,
                onchain_mark_base: Some(String::from("3115000000")),
                swap_realizable_base: Some(String::from("3100000000")),
                joint_realizable_base: None,
                inefficiency_gap_base: Some(String::from("15000000")),
                inefficiency_gap_bps: Some(48),
                friction_breakdown: FrictionBreakdown {
                    slippage_base: String::from("10000000"),
                    protocol_exit_fees_base: String::from("4000000"),
                    gas_cost_base: String::from("1000000"),
                    unexplained_leak_base: String::from("0"),
                },
                status: InefficiencyStatus::Nominal,
                completeness: ValuationCompleteness::Complete,
            },
            health_factor_bps: None,
            risk_flags: Vec::new(),
            children: Vec::new(),
        })
    }

    fn sample_position(
        i: usize,
        base_currency: AssetId,
        weth_base: AssetId,
    ) -> Result<PositionNode, hpm_domain::DomainError> {
        let signed = |raw: &str, disp: &str| SignedBaseAmountDto {
            denom: base_currency,
            raw_signed: String::from(raw),
            display: String::from(disp),
        };
        let mut addr_bytes = [0u8; 20];
        addr_bytes[0] = 0x33;
        addr_bytes[19] = u8::try_from(i % 251).unwrap_or(0);
        let children = if i == 0 {
            vec![sample_inner_child(base_currency)?]
        } else {
            Vec::new()
        };
        Ok(PositionNode {
            position_id: PositionId::new(format!("pos_{i}"))?,
            label: format!("Position #{i} \"quoted\" \\path"),
            chain: if i.is_multiple_of(2) {
                Chain::Base
            } else {
                Chain::EthereumMainnet
            },
            protocol: String::from("aerodrome_v2"),
            layer_depth: 0,
            layer_kind: String::from("clmm_vault_wrapper"),
            is_look_through_only: false,
            receipt_asset: AssetId::erc20(Chain::Base, Address::from(addr_bytes)),
            receipt_quantity_raw: String::from("5000000000000000000"),
            base_currency,
            principal_base: signed("9500000000", "9500.00"),
            accrued_yield_base: signed("420000000", "420.00"),
            incentives_base: signed("125000000", "125.00"),
            fees_base: signed("-45000000", "-45.00"),
            realized_pnl_base: signed("150000000", "150.00"),
            unrealized_pnl_base: signed("350000000", "350.00"),
            yield_breakdown: vec![
                YieldBreakdownItem {
                    kind: YieldComponentKind::Principal,
                    source_asset: Some(weth_base),
                    amount_base: signed("9500000000", "9500.00"),
                },
                YieldBreakdownItem {
                    kind: YieldComponentKind::GasFeesPaid,
                    source_asset: None,
                    amount_base: signed("-45000000", "-45.00"),
                },
            ],
            dual_valuation: DualValuation {
                base_currency,
                mark_outcome: ValuationOutcome::Valued,
                unwind_outcome: ValuationOutcome::Locked,
                onchain_mark_base: Some(String::from("10000000000")),
                swap_realizable_base: None,
                joint_realizable_base: None,
                inefficiency_gap_base: None,
                inefficiency_gap_bps: None,
                friction_breakdown: FrictionBreakdown {
                    slippage_base: String::from("25000000"),
                    protocol_exit_fees_base: String::from("15000000"),
                    gas_cost_base: String::from("5000000"),
                    unexplained_leak_base: String::from("0"),
                },
                status: InefficiencyStatus::Incomplete,
                completeness: ValuationCompleteness::Partial,
            },
            health_factor_bps: Some(18_500),
            risk_flags: vec![String::from("lockup_active")],
            children,
        })
    }

    fn sample_portfolio_snapshot(
        count: usize,
    ) -> Result<PortfolioSnapshot, hpm_domain::DomainError> {
        let base_currency = AssetId::erc20(
            Chain::Base,
            address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        );
        let weth_base = AssetId::erc20(
            Chain::Base,
            address!("0x4200000000000000000000000000000000000006"),
        );
        let signed = |raw: &str, disp: &str| SignedBaseAmountDto {
            denom: base_currency,
            raw_signed: String::from(raw),
            display: String::from(disp),
        };
        let mut positions = Vec::with_capacity(count);
        for i in 0..count {
            positions.push(sample_position(i, base_currency, weth_base)?);
        }
        Ok(PortfolioSnapshot {
            schema_version: String::from(SCHEMA_VERSION),
            owner: address!("0x1111111111111111111111111111111111111111"),
            base_currency,
            block_refs: vec![BlockRef {
                chain: Chain::Base,
                number: 25_000_000,
                hash: B256::repeat_byte(0xab),
                parent_hash: B256::repeat_byte(0xaa),
                state_root: B256::repeat_byte(0xac),
                timestamp: 1_795_876_200,
            }],
            observed_unix_ms: 1_795_876_200_000,
            total_dual_valuation: DualValuation {
                base_currency,
                mark_outcome: ValuationOutcome::Valued,
                unwind_outcome: ValuationOutcome::Valued,
                onchain_mark_base: Some(String::from("100000000000")),
                swap_realizable_base: Some(String::from("99500000000")),
                joint_realizable_base: Some(String::from("99400000000")),
                inefficiency_gap_base: Some(String::from("500000000")),
                inefficiency_gap_bps: Some(50),
                friction_breakdown: FrictionBreakdown {
                    slippage_base: String::from("300000000"),
                    protocol_exit_fees_base: String::from("150000000"),
                    gas_cost_base: String::from("50000000"),
                    unexplained_leak_base: String::from("0"),
                },
                status: InefficiencyStatus::Nominal,
                completeness: ValuationCompleteness::Complete,
            },
            total_principal_base: signed("95000000000", "95000.00"),
            total_accrued_yield_base: signed("4200000000", "4200.00"),
            total_incentives_base: signed("1250000000", "1250.00"),
            total_fees_base: signed("-450000000", "-450.00"),
            total_realized_pnl_base: signed("1500000000", "1500.00"),
            total_unrealized_pnl_base: signed("3500000000", "3500.00"),
            positions,
            completeness: ValuationCompleteness::Complete,
        })
    }

    #[test]
    fn portfolio_snapshot_ref_matches_dto_byte_for_byte_with_and_without_claim_graph()
    -> Result<(), String> {
        let snap = sample_portfolio_snapshot(8).map_err(|e| format!("{e}"))?;
        let expected_no_cg = serde_json::to_vec(&PortfolioSnapshotDto::from_domain(&snap, None))
            .map_err(|e| format!("{e}"))?;
        let actual_no_cg =
            serialize_portfolio_snapshot_to_bytes(&snap, None).map_err(|e| format!("{e}"))?;
        if actual_no_cg.as_ref() != expected_no_cg.as_slice() {
            return Err(String::from(
                "PortfolioSnapshotRef (without claim_graph) differed from PortfolioSnapshotDto",
            ));
        }

        let cg = ClaimGraphSummaryDto {
            base_currency: format!("{}", snap.base_currency),
            held_root_count: 8,
            excluded_look_through_count: 1,
            gross_mark_base: String::from("100000000000"),
            gross_realizable_base: String::from("99500000000"),
            total_liabilities_base: String::from("5000000000"),
            net_mark_base: String::from("95000000000"),
            net_realizable_base: String::from("94500000000"),
            capacity_haircut_base: String::from("100000000"),
        };
        let expected_with_cg =
            serde_json::to_vec(&PortfolioSnapshotDto::from_domain(&snap, Some(cg.clone())))
                .map_err(|e| format!("{e}"))?;
        let actual_with_cg =
            serialize_portfolio_snapshot_to_bytes(&snap, Some(&cg)).map_err(|e| format!("{e}"))?;
        if actual_with_cg.as_ref() != expected_with_cg.as_slice() {
            return Err(String::from(
                "PortfolioSnapshotRef (with claim_graph) differed from PortfolioSnapshotDto",
            ));
        }
        Ok(())
    }

    #[test]
    fn historical_export_ref_matches_dto_byte_for_byte() -> Result<(), String> {
        let base_currency = AssetId::erc20(
            Chain::Base,
            address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        );
        let export = HistoricalAnalyticsExport {
            schema_version: String::from(SCHEMA_VERSION),
            address: address!("0x1111111111111111111111111111111111111111"),
            base_currency,
            cost_basis_method: CostBasisMethod::WeightedAverage,
            from_unix_secs: 1_760_000_000,
            to_unix_secs: 1_760_086_400,
            summary: HistoricalPerformanceSummary {
                start_nav_base_raw: Some(String::from("50000000000")),
                end_nav_base_raw: Some(String::from("51200000000")),
                net_external_cashflow_base_raw: String::from("0"),
                total_pnl_base_raw: Some(String::from("1200000000")),
                cumulative_twr_bps: Some(240),
                cumulative_mwr_bps: Some(238),
                max_drawdown_bps: 15,
            },
            series: vec![
                HistoricalCheckpointRow {
                    timestamp_unix_secs: 1_760_000_000,
                    chain: Chain::Base,
                    block_number: 20_000_000,
                    block_hash: B256::repeat_byte(0x42),
                    position_id: None,
                    protocol: None,
                    layer_depth: None,
                    onchain_mark_base_raw: Some(String::from("50000000000")),
                    swap_realizable_base_raw: Some(String::from("49950000000")),
                    inefficiency_gap_bps: Some(10),
                    external_cashflow_base_raw: String::from("0"),
                    principal_base_raw: String::from("50000000000"),
                    native_yield_base_raw: String::from("0"),
                    swap_fees_base_raw: String::from("0"),
                    incentives_base_raw: String::from("0"),
                    protocol_fees_base_raw: String::from("0"),
                    gas_fees_base_raw: String::from("0"),
                    realized_pnl_base_raw: String::from("0"),
                    unrealized_pnl_base_raw: String::from("0"),
                    cumulative_twr_bps: Some(0),
                    cumulative_mwr_bps: Some(0),
                    completeness: ValuationCompleteness::Complete,
                },
                HistoricalCheckpointRow {
                    timestamp_unix_secs: 1_760_086_400,
                    chain: Chain::EthereumMainnet,
                    block_number: 20_007_200,
                    block_hash: B256::repeat_byte(0x43),
                    position_id: Some(PositionId::new("pos_eth_0").map_err(|e| format!("{e}"))?),
                    protocol: Some(String::from("aave_v3")),
                    layer_depth: Some(0),
                    onchain_mark_base_raw: None,
                    swap_realizable_base_raw: None,
                    inefficiency_gap_bps: None,
                    external_cashflow_base_raw: String::from("-1000000000"),
                    principal_base_raw: String::from("49000000000"),
                    native_yield_base_raw: String::from("1200000000"),
                    swap_fees_base_raw: String::from("0"),
                    incentives_base_raw: String::from("0"),
                    protocol_fees_base_raw: String::from("-5000000"),
                    gas_fees_base_raw: String::from("-2000000"),
                    realized_pnl_base_raw: String::from("50000000"),
                    unrealized_pnl_base_raw: String::from("1143000000"),
                    cumulative_twr_bps: Some(240),
                    cumulative_mwr_bps: Some(238),
                    completeness: ValuationCompleteness::Partial,
                },
            ],
        };

        let expected = serde_json::to_vec(&HistoricalAnalyticsExportDto::from_domain(&export))
            .map_err(|e| format!("{e}"))?;
        let actual = serialize_historical_export_to_bytes(&export).map_err(|e| format!("{e}"))?;
        if actual.as_ref() != expected.as_slice() {
            return Err(String::from(
                "HistoricalAnalyticsExportRef differed from HistoricalAnalyticsExportDto",
            ));
        }
        Ok(())
    }
}
