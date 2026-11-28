//! Concrete backend lowering (Weiroll, Makina Caliber, Multicall3, `RawCalldata`).
//!
//! Executes strictly BEFORE local REVM simulation and user approval.
//! Full implementation lands in Phase 2 Wave 2B.

use hpm_execution_ir as _;
use hpm_registry as _;

/// Canonical schema version for lowered execution envelopes.
pub const LOWERING_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
