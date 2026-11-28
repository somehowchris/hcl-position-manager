//! Claim-graph deduplicated nested position accounting, dual valuation, and historical analytics.
//!
//! Full implementation lands in Phase 2 Wave 2B.

#![deny(clippy::arithmetic_side_effects)]

use hpm_execution_ir as _;
use hpm_kernel as _;
use hpm_protocols as _;

/// Canonical schema version for portfolio snapshots and historical exports.
pub const ACCOUNTING_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
