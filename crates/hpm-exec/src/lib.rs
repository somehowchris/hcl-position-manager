//! Isolated transaction signer, nonce lease manager, and `ExecutionId`-gated broadcaster.
//!
//! This is the ONLY production crate in the workspace permitted to depend on signing primitives.
//! Full implementation lands in Phase 3.

use alloy_signer_local as _;
use hpm_execution_ir as _;
use hpm_rpc as _;

/// Canonical schema version for execution receipts.
pub const EXEC_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
