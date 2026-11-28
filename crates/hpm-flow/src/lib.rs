//! Terraform-style multi-position Flow DAG planner and 5-pass optimizer.
//!
//! Full implementation lands in Phase 2 Wave 2B.

use hpm_execution_ir as _;
use hpm_kernel as _;

/// Canonical schema version emitted by the flow planner.
pub const FLOW_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
