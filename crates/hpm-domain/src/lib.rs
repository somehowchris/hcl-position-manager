#![doc = include_str!("../README.md")]

//! Core domain ontology, closed availability/stage types, diagnostics, risk mandates, and
//! canonical `schema_version = "1.0.0"` JSON DTOs for HCL Position Manager.
//!
//! Strictly obeys the Rust Engineering Constitution:
//! - Zero first-party `dyn` trait objects
//! - Zero panics, unwraps, expects, `as` casts, or unchecked slice indexing
//! - Checked financial arithmetic (`#![deny(clippy::arithmetic_side_effects)]`)
//! - Enforces first-principles domain invariants: monotonic `Known::and_then`, UTF-8 safe
//!   `SourceFile::line_col`, normalized `Ratio` (`Eq`/`Hash`/`Ord` parity + `den != 0` serde),
//!   order-independent `AvailabilityProvenance` joins, and duplicate-rejecting `RiskMandate`
//!   deserialization.

#![deny(clippy::arithmetic_side_effects)]

pub mod account;
pub mod amount;
pub mod canonical;
pub mod chain;
pub mod desired_ids;
pub mod diag;
pub mod dto;
pub mod error;
pub mod ids;
pub mod merkle;
pub mod policy;
pub mod source;
pub mod stage;

pub use account::{
    AccountCode, AccountError, AccountStack, Atomicity, EnvelopeKind, EoaAccount, EoaCode,
    SafeAccount, SafePin, SafeVersion,
};
pub use amount::{BaseValue, Bps, Debt, Health, Quantity, Ratio, Shares, Sign, SignedBaseValue};
pub use canonical::CanonicalWriter;
pub use chain::{BlockRef, Chain, ChainId, UnixMs};
pub use desired_ids::{
    EarmarkKey, ExecutableId, IdError, IntentId, MAX_INSTANCE_KEY_LEN, PolicyId, ResourceAddress,
    ResourceTypeRef, RunId,
};
pub use diag::{
    DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel, FixApplicability, Remediation,
    Severity, TextEdit,
};
pub use dto::{
    AlertSeverity, AnomalyAlert, AnomalyKind, ApprovalDeltaDto, AsyncBoundary, AsyncBoundaryStatus,
    AsyncExecutionStrategy, AtomicBundle, BundleSimulationRef, CostBasisMethod, DecodedEventDto,
    DecodedRevert, DependencyKind, DualValuation, ExecutionDag, ExecutionTarget, FlowEdge,
    FlowNode, FlowNodeKind, FrictionBreakdown, GasBreakdown, HistoricalAnalyticsExport,
    HistoricalCheckpointRow, HistoricalPerformanceSummary, InefficiencyStatus, MakinaDialect,
    NettedFlowRecord, NodeStateDto, OptimizationSummary, PlanResponse, PortfolioSnapshot,
    PositionNode, ProblemDetails, SCHEMA_VERSION, SignedBaseAmountDto, SimulationCertificate,
    SimulationReport, StateDiffSummary, TokenAmountDto, TokenDeltaDto, ValuationCompleteness,
    ValuationOutcome, YieldBreakdownItem, YieldComponentKind,
};
pub use error::DomainError;
pub use ids::{
    AbiId, AssetId, AssetKind, BatchId, BoundaryId, ContractId, ExecutionId, GraphIdx, PlanId,
    PositionId, ProgramId, ProtocolArchetype, ProtocolId, ProtocolIdMask, ProtocolVersion,
    ReceiptStandard, SnapshotId, StringPool, SwapWireAbi, Sym, parse_eip55_address,
};
pub use policy::{
    BorrowAuthority, HealthBand, MandateMode, MetamorphicPolicy, RawCalldataPolicy, RiskMandate,
};
pub use policy::{MandateError, MandateV2, MandateV2Parts, OutflowCap, RecipientDecl};
pub use source::{FileId, LineCol, SourceFile, SourceSpan};
pub use stage::{
    AfterReceipt, Availability, AvailabilityJoinError, AvailabilityProvenance, Const, EffectSet,
    InTx, Known, RuntimeBinding, Snapshot, Stage, StaleRejectError, UnavailableReason,
    UnknownReason, UnsupportedReason,
};
