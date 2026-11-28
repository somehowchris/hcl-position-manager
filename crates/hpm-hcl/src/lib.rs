//! Stage 1 HCL2 compiler, static typechecker, and typed SSA IR emitter.
//!
//! Full implementation lands in Phase 2 Wave 2B.

use alloy_dyn_abi as _;
use hcl_edit as _;
use hpm_execution_ir as _;
use hpm_registry as _;

/// Canonical schema version supported by the HCL compiler frontend.
pub const COMPILER_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
