#![doc = include_str!("../README.md")]

//! Unique Custody-Root Claim-Graph Nested Position Accounting, Dual Valuation, Cash-Flow / Lot
//! Ledger, and Generalized Historical Time-Series Engine (`SPEC-04`).
//!
//! Strictly enforces:
//! - `#![deny(clippy::arithmetic_side_effects)]` (zero unchecked monetary math, zero floats)
//! - Zero first-party `dyn`, minimal `Box`, zero `unsafe`, zero panics
//! - Unique custody-root deduplication (`FC-09`) verified via `hpm-kernel`
//! - 100% general historical analytics with zero hardcoded wallet addresses (`ACCT-003`).

#![deny(clippy::arithmetic_side_effects)]

use blake3 as _;
use hpm_execution_ir as _;
use hpm_protocols as _;
use smallvec as _;
use tracing as _;

pub mod claim_graph;
pub mod dual_valuation;
pub mod error;
pub mod ledger;
pub mod portfolio;
pub mod signed_math;
pub mod timeseries;

pub use claim_graph::{
    ClaimAttribution, ClaimGraph, ClaimNodeId, CustodyRootKey, DebtRepaymentMode,
    DeduplicatedNavSummary, DeduplicatedNavTotals, LiabilityClaim, OwnershipClaim,
    ValidatedClaimGraph, VerifiedRootAttribution,
};
pub use dual_valuation::{
    DualValuationPolicy, PriceEvidence, UnwindValuationInput, aggregate_held_dual_valuations,
    aggregate_held_dual_valuations_with_portfolio_joint, classify_spread_status,
    compute_dual_valuation, compute_gap_bps_u256,
};
pub use error::AccountingError;
pub use ledger::{
    AcquisitionRequest, AcquisitionSeq, CashFlowEvent, CashFlowKind, ConsumedLot, DisposalRequest,
    DisposalResult, DistributionRequest, LedgerOperation, LotLedger, TaxLot, TransferRequest,
    TransferResult,
};
pub use portfolio::{
    DenomDisplaySpec, LayerAttribution, PortfolioBuildInput, PositionLayerSpec,
    build_portfolio_snapshot, is_snapshot_complete, receipt_standard_requires_wrapper_for_erc20_sy,
    sum_u256_checked,
};
pub use signed_math::{
    SignedU256, checked_mul_div_u256_val, format_signed_decimal, format_unsigned_decimal,
    write_signed_decimal_into, write_unsigned_decimal_into,
};
pub use timeseries::{
    HISTORICAL_CSV_HEADER, HistoricalCheckpointInput, HistoricalPositionCheckpoint, MwrHorizon,
    MwrOutcome, TimedCashFlow, WideTimedCashFlow, build_historical_analytics_export,
    compute_mwr_bps, compute_mwr_outcome, compute_mwr_outcome_wide, compute_prefix_mwr_series,
    export_historical_csv, export_historical_json, format_unix_secs_utc,
};

/// Canonical schema version for portfolio snapshots and historical exports.
pub const ACCOUNTING_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
