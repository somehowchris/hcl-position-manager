//! Stable diagnostic code registry (`E0xxx..E8xxx`, `W2xxx`, `W3xxx`), structured diagnostics,
//! and machine-applicable text remediations (`SPEC-01 §8.3`).

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::dto::SCHEMA_VERSION;
use crate::source::SourceSpan;

/// Diagnostic severity level.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-level diagnostic severity ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Blocks compilation, planning, or execution.
    Error,
    /// Non-blocking warning (promoted to failure under `--strict`).
    Warning,
    /// Supplemental informational note.
    Note,
}

/// Stable append-only diagnostic codes across all compiler, runtime, simulation, and CLI stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DiagCode {
    // === E0xxx: Parse & Lex ===
    /// HCL2 syntax error.
    E0001,
    /// Unquoted integer literal exceeds `u64::MAX`; requires quoted decimal/hex or `units()`/`raw()`.
    E0102,
    /// Non-integer monetary amount where integer smallest units are required.
    E0103,
    /// Forbidden IEEE-754 floating-point literal in monetary expression.
    E0104,

    // === E1xxx: Schema ===
    /// Unknown top-level or nested block type.
    E1001,
    /// Unknown attribute name inside block.
    E1002,
    /// Missing required attribute.
    E1003,
    /// Conflicting or missing mutually exclusive contract verification mode.
    E1004,
    /// Legacy string `call = "contract.method"` syntax; use `contract::method(...)`.
    E1104,
    /// Non-canonical contract call syntax fixable automatically.
    E1105,

    // === E2xxx / W2xxx: Resolution & Templates ===
    /// Duplicate declaration in the same scope.
    E2001,
    /// Unresolved identifier or reference.
    E2002,
    /// Dependency, template, or nested position cycle detected.
    E2003,
    /// Unbound input parameter (warning during `hpm check`).
    W2005,
    /// Unbound input parameter required during `hpm plan`.
    E2006,
    /// Module or template SHA-256 content digest mismatch.
    E2011,
    /// Template expansion depth or node-count limit exceeded.
    E2012,
    /// Comprehension iteration limit (`4_096`) exceeded.
    E2013,

    // === E3xxx / W3xxx: Types, ABI & Contracts ===
    /// Invalid JSON ABI payload.
    E3001,
    /// Unknown ABI function or event selector.
    E3002,
    /// ABI argument or return type mismatch.
    E3004,
    /// Non-`view`/`pure` function invoked inside a `read` block.
    E3006,
    /// Invalid EIP-55 address checksum.
    E3013,
    /// Non-canonical EIP-55 address casing warning (machine-fixable).
    W3014,
    /// Incompatible `AssetId` across arithmetic or composition boundary.
    E3020,
    /// Child position funding asset does not match parent receipt or declared residual.
    E3022,
    /// Incompatible receipt standard (e.g., ERC-721 CLMM NFT passed into ERC-20 Pendle SY).
    E3023,
    /// Live runtime bytecode `keccak256` mismatch against pinned manifest/source.
    E3031,
    /// Proxy, beacon, clone, Diamond facet, or Unitroller implementation codehash drift.
    E3032,
    /// CREATE2 metamorphic / `SELFDESTRUCT` bytecode rejected fail-closed.
    E3033,
    /// Unexpected EIP-7702 (`0xef0100`) delegated EOA bytecode detected.
    E3034,

    // === E4xxx: Stage, Availability & Effects ===
    /// Pure host math applied to `Stage::Transaction` operand.
    E4002,
    /// Offchain `Stage::Snapshot` read depends on `Stage::Transaction` value.
    E4003,
    /// `Transaction<T>` runtime wiring unsupported by selected execution backend.
    E4005,
    /// Illegal consumption of `AfterReceipt` value inside an atomic batch or cross-batch `InTx`.
    E4007,
    /// Weiroll 127-slot state capacity exceeded.
    E4008,
    /// Forbidden effect invoked in restricted context.
    E4020,
    /// External swap quote provider requires explicit `--allow-external-quote` opt-in.
    E4021,

    // === E5xxx: Risk Mandate & Policy ===
    /// Invalid health-factor band configuration.
    E5001,
    /// Borrow action disallowed under `BorrowAuthority::Forbidden` mandate.
    E5002,
    /// Raw calldata disallowed under current `RiskMandate`.
    E5005,
    /// Scam/drain basis-point guard exceeded.
    E5010,
    /// Makina Merkle leaf proof failed verification against active onchain root.
    E5015,

    // === E6xxx: Offchain Runtime & Routing ===
    /// Required observation is `Unknown`, `Unavailable`, or unaccepted `Stale`.
    E6001,
    /// eRPC transport timeout or RPC endpoint error.
    E6002,
    /// Insufficient wallet balance for reserved parallel branch spend.
    E6005,
    /// Local convex multi-hop router found no feasible executable route.
    E6010,
    /// No bridge route available matching policy.
    E6020,

    // === E7xxx: Simulation & Fork Proofs ===
    /// Local REVM simulation reverted.
    E7001,
    /// Missing state witness in local REVM database.
    E7002,
    /// Simulation certificate expired or invalidated by reorg/drift.
    E7003,
    /// Simulated net base-value drain or valuation-spread anomaly blocked approval.
    E7004,

    // === E8xxx: I/O, CLI & Execution ===
    /// Source or manifest file not found.
    E8001,
    /// Input file is not valid UTF-8.
    E8003,
    /// Execution or async-boundary approval rejected or expired.
    E8010,
    /// Nonce lease conflict on sender domain.
    E8020,
}

impl DiagCode {
    /// Complete ordered list of all 56 stable diagnostic codes (`E0xxx..E8xxx`, `W2xxx`, `W3xxx`).
    pub const ALL: &[Self] = &[
        Self::E0001,
        Self::E0102,
        Self::E0103,
        Self::E0104,
        Self::E1001,
        Self::E1002,
        Self::E1003,
        Self::E1004,
        Self::E1104,
        Self::E1105,
        Self::E2001,
        Self::E2002,
        Self::E2003,
        Self::W2005,
        Self::E2006,
        Self::E2011,
        Self::E2012,
        Self::E2013,
        Self::E3001,
        Self::E3002,
        Self::E3004,
        Self::E3006,
        Self::E3013,
        Self::W3014,
        Self::E3020,
        Self::E3022,
        Self::E3023,
        Self::E3031,
        Self::E3032,
        Self::E3033,
        Self::E3034,
        Self::E4002,
        Self::E4003,
        Self::E4005,
        Self::E4007,
        Self::E4008,
        Self::E4020,
        Self::E4021,
        Self::E5001,
        Self::E5002,
        Self::E5005,
        Self::E5010,
        Self::E5015,
        Self::E6001,
        Self::E6002,
        Self::E6005,
        Self::E6010,
        Self::E6020,
        Self::E7001,
        Self::E7002,
        Self::E7003,
        Self::E7004,
        Self::E8001,
        Self::E8003,
        Self::E8010,
        Self::E8020,
    ];

    /// Returns the canonical diagnostic code string (e.g., `"E3032"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::E0001 => "E0001",
            Self::E0102 => "E0102",
            Self::E0103 => "E0103",
            Self::E0104 => "E0104",
            Self::E1001 => "E1001",
            Self::E1002 => "E1002",
            Self::E1003 => "E1003",
            Self::E1004 => "E1004",
            Self::E1104 => "E1104",
            Self::E1105 => "E1105",
            Self::E2001 => "E2001",
            Self::E2002 => "E2002",
            Self::E2003 => "E2003",
            Self::W2005 => "W2005",
            Self::E2006 => "E2006",
            Self::E2011 => "E2011",
            Self::E2012 => "E2012",
            Self::E2013 => "E2013",
            Self::E3001 => "E3001",
            Self::E3002 => "E3002",
            Self::E3004 => "E3004",
            Self::E3006 => "E3006",
            Self::E3013 => "E3013",
            Self::W3014 => "W3014",
            Self::E3020 => "E3020",
            Self::E3022 => "E3022",
            Self::E3023 => "E3023",
            Self::E3031 => "E3031",
            Self::E3032 => "E3032",
            Self::E3033 => "E3033",
            Self::E3034 => "E3034",
            Self::E4002 => "E4002",
            Self::E4003 => "E4003",
            Self::E4005 => "E4005",
            Self::E4007 => "E4007",
            Self::E4008 => "E4008",
            Self::E4020 => "E4020",
            Self::E4021 => "E4021",
            Self::E5001 => "E5001",
            Self::E5002 => "E5002",
            Self::E5005 => "E5005",
            Self::E5010 => "E5010",
            Self::E5015 => "E5015",
            Self::E6001 => "E6001",
            Self::E6002 => "E6002",
            Self::E6005 => "E6005",
            Self::E6010 => "E6010",
            Self::E6020 => "E6020",
            Self::E7001 => "E7001",
            Self::E7002 => "E7002",
            Self::E7003 => "E7003",
            Self::E7004 => "E7004",
            Self::E8001 => "E8001",
            Self::E8003 => "E8003",
            Self::E8010 => "E8010",
            Self::E8020 => "E8020",
        }
    }

    /// Returns the default severity associated with this diagnostic code.
    #[must_use]
    pub const fn default_severity(self) -> Severity {
        match self {
            Self::W2005 | Self::W3014 => Severity::Warning,
            _ => Severity::Error,
        }
    }

    /// Returns the concise canonical summary for this diagnostic code.
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::E0001 => "HCL2 syntax error.",
            Self::E0102 => {
                "Unquoted integer literal exceeds u64::MAX; requires quoted decimal/hex or units()/raw()."
            }
            Self::E0103 => "Non-integer monetary amount where integer smallest units are required.",
            Self::E0104 => "Forbidden IEEE-754 floating-point literal in monetary expression.",
            Self::E1001 => "Unknown top-level or nested block type.",
            Self::E1002 => "Unknown attribute name inside block.",
            Self::E1003 => "Missing required attribute.",
            Self::E1004 => "Conflicting or missing mutually exclusive contract verification mode.",
            Self::E1104 => {
                "Legacy string `call = \"contract.method\"` syntax; use `contract::method(...)`."
            }
            Self::E1105 => "Non-canonical contract call syntax fixable automatically.",
            Self::E2001 => "Duplicate declaration in the same scope.",
            Self::E2002 => "Unresolved identifier or reference.",
            Self::E2003 => "Dependency, template, or nested position cycle detected.",
            Self::W2005 => "Unbound input parameter (warning during `hpm check`).",
            Self::E2006 => "Unbound input parameter required during `hpm plan`.",
            Self::E2011 => "Module or template SHA-256 content digest mismatch.",
            Self::E2012 => "Template expansion depth or node-count limit exceeded.",
            Self::E2013 => "Comprehension iteration limit (4,096) exceeded.",
            Self::E3001 => "Invalid JSON ABI payload.",
            Self::E3002 => "Unknown ABI function or event selector.",
            Self::E3004 => "ABI argument or return type mismatch.",
            Self::E3006 => "Non-view/pure function invoked inside a `read` block.",
            Self::E3013 => "Invalid EIP-55 address checksum.",
            Self::W3014 => "Non-canonical EIP-55 address casing warning (machine-fixable).",
            Self::E3020 => "Incompatible AssetId across arithmetic or composition boundary.",
            Self::E3022 => {
                "Child position funding asset does not match parent receipt or declared residual."
            }
            Self::E3023 => {
                "Incompatible receipt standard (e.g., ERC-721 CLMM NFT passed into ERC-20 Pendle SY)."
            }
            Self::E3031 => {
                "Live runtime bytecode keccak256 mismatch against pinned manifest/source."
            }
            Self::E3032 => {
                "Proxy, beacon, clone, Diamond facet, or Unitroller implementation codehash drift."
            }
            Self::E3033 => "CREATE2 metamorphic / SELFDESTRUCT bytecode rejected fail-closed.",
            Self::E3034 => "Unexpected EIP-7702 (0xef0100) delegated EOA bytecode detected.",
            Self::E4002 => "Pure host math applied to Stage::Transaction operand.",
            Self::E4003 => "Offchain Stage::Snapshot read depends on Stage::Transaction value.",
            Self::E4005 => {
                "Transaction<T> runtime wiring unsupported by selected execution backend."
            }
            Self::E4007 => {
                "Illegal consumption of AfterReceipt value inside an atomic batch or cross-batch InTx."
            }
            Self::E4008 => "Weiroll 127-slot state capacity exceeded.",
            Self::E4020 => "Forbidden effect invoked in restricted context.",
            Self::E4021 => {
                "External swap quote provider requires explicit --allow-external-quote opt-in."
            }
            Self::E5001 => "Invalid health-factor band configuration.",
            Self::E5002 => "Borrow action disallowed under BorrowAuthority::Forbidden mandate.",
            Self::E5005 => "Raw calldata disallowed under current RiskMandate.",
            Self::E5010 => "Scam/drain basis-point guard exceeded.",
            Self::E5015 => {
                "Makina Merkle leaf proof failed verification against active onchain root."
            }
            Self::E6001 => "Required observation is Unknown, Unavailable, or unaccepted Stale.",
            Self::E6002 => "eRPC transport timeout or RPC endpoint error.",
            Self::E6005 => "Insufficient wallet balance for reserved parallel branch spend.",
            Self::E6010 => "Local convex multi-hop router found no feasible executable route.",
            Self::E6020 => "No bridge route available matching policy.",
            Self::E7001 => "Local REVM simulation reverted.",
            Self::E7002 => "Missing state witness in local REVM database.",
            Self::E7003 => "Simulation certificate expired or invalidated by reorg/drift.",
            Self::E7004 => {
                "Simulated net base-value drain or valuation-spread anomaly blocked approval."
            }
            Self::E8001 => "Source or manifest file not found (or invalid relative module path).",
            Self::E8003 => "Input file is not valid UTF-8.",
            Self::E8010 => "Execution or async-boundary approval rejected or expired.",
            Self::E8020 => "Nonce lease conflict on sender domain.",
        }
    }

    /// Returns the diagnostic domain category label for grouping in docs and schemas.
    #[must_use]
    pub const fn category(self) -> &'static str {
        match self {
            Self::E0001 | Self::E0102 | Self::E0103 | Self::E0104 => "Parse & Lex",
            Self::E1001 | Self::E1002 | Self::E1003 | Self::E1004 | Self::E1104 | Self::E1105 => {
                "Schema"
            }
            Self::E2001
            | Self::E2002
            | Self::E2003
            | Self::W2005
            | Self::E2006
            | Self::E2011
            | Self::E2012
            | Self::E2013 => "Resolution & Templates",
            Self::E3001
            | Self::E3002
            | Self::E3004
            | Self::E3006
            | Self::E3013
            | Self::W3014
            | Self::E3020
            | Self::E3022
            | Self::E3023
            | Self::E3031
            | Self::E3032
            | Self::E3033
            | Self::E3034 => "Types, ABI & Contracts",
            Self::E4002
            | Self::E4003
            | Self::E4005
            | Self::E4007
            | Self::E4008
            | Self::E4020
            | Self::E4021 => "Stage, Availability & Effects",
            Self::E5001 | Self::E5002 | Self::E5005 | Self::E5010 | Self::E5015 => {
                "Risk Mandate & Policy"
            }
            Self::E6001 | Self::E6002 | Self::E6005 | Self::E6010 | Self::E6020 => {
                "Offchain Runtime & Routing"
            }
            Self::E7001 | Self::E7002 | Self::E7003 | Self::E7004 => "Simulation & Fork Proofs",
            Self::E8001 | Self::E8003 | Self::E8010 | Self::E8020 => "I/O, CLI & Execution",
        }
    }
}

impl fmt::Display for DiagCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Source-attached label rendered by `miette` or serialized into API diagnostics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticLabel {
    /// Highlighted source span.
    pub span: SourceSpan,
    /// Human-readable label explanation.
    pub message: String,
    /// Whether this label is the primary locus of the diagnostic.
    pub is_primary: bool,
}

/// Exact byte-range replacement edit for `--fix` / `/api/v1/hcl/quickfix`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    /// Byte span to replace.
    pub span: SourceSpan,
    /// Replacement UTF-8 text.
    pub replacement: String,
}

/// Confidence level of an automated quick-fix remediation.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed quick-fix applicability classification"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixApplicability {
    /// Safe to apply automatically without changing author intent.
    MachineApplicable,
    /// Heuristic suggestion requiring human review.
    MaybeIncorrect,
}

/// Structured fix-it remediation attached to a [`Diagnostic`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    /// Explanation of the fix.
    pub message: String,
    /// Non-overlapping text edits implementing the fix.
    pub edits: Vec<TextEdit>,
    /// Whether the fix is safe to auto-apply.
    pub applicability: FixApplicability,
}

/// Concrete structured diagnostic (zero `miette` dependency in `hpm-domain`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Stable diagnostic code (`E0xxx..E8xxx`, `W2xxx`, `W3xxx`).
    pub code: DiagCode,
    /// Severity level.
    pub severity: Severity,
    /// Primary error or warning summary.
    pub message: String,
    /// Optional primary source span.
    pub primary_span: Option<SourceSpan>,
    /// Additional contextual labels.
    pub labels: Vec<DiagnosticLabel>,
    /// Optional operator remediation guidance.
    pub help: Option<String>,
    /// Optional machine-applicable quick fixes.
    pub remediations: Vec<Remediation>,
}

impl Diagnostic {
    /// Constructs a new diagnostic with default severity for `code`.
    #[must_use]
    pub fn new(code: DiagCode, message: impl Into<String>) -> Self {
        Self {
            code,
            severity: code.default_severity(),
            message: message.into(),
            primary_span: None,
            labels: Vec::new(),
            help: None,
            remediations: Vec::new(),
        }
    }

    /// Attaches a primary source span.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.primary_span = Some(span);
        self
    }

    /// Attaches a human-readable help hint.
    #[must_use]
    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    /// Appends a contextual label.
    #[must_use]
    pub fn with_label(mut self, label: DiagnosticLabel) -> Self {
        self.labels.push(label);
        self
    }

    /// Appends a structured quick-fix remediation.
    #[must_use]
    pub fn with_remediation(mut self, remediation: Remediation) -> Self {
        self.remediations.push(remediation);
        self
    }
}

/// Canonical diagnostic collection shared across CLI, API, and compiler stages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticEnvelope {
    /// Canonical JSON schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Diagnostics sorted canonically by `(file_id, start, end, code)`.
    pub diagnostics: Vec<Diagnostic>,
}

impl Default for DiagnosticEnvelope {
    fn default() -> Self {
        Self::new()
    }
}

impl DiagnosticEnvelope {
    /// Creates an empty [`DiagnosticEnvelope`] pinned to [`SCHEMA_VERSION`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_owned(),
            diagnostics: Vec::new(),
        }
    }

    /// Appends a diagnostic.
    pub fn push(&mut self, diag: Diagnostic) {
        self.diagnostics.push(diag);
    }

    /// Sorts diagnostics canonically by `(file_id, start, end, code, message)` for deterministic
    /// output across runs.
    pub fn sort_canonical(&mut self) {
        self.diagnostics.sort_by(|a, b| {
            let key_a = a.primary_span.map(|s| (s.file_id.0, s.start, s.end));
            let key_b = b.primary_span.map(|s| (s.file_id.0, s.start, s.end));
            key_a
                .cmp(&key_b)
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.message.cmp(&b.message))
        });
    }

    /// Returns `true` iff at least one [`Severity::Error`] diagnostic is present.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    }
}
