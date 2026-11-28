//! Closed-enum cross-chain bridge adapters, RPC-only arrival verification, and durable sagas.
//!
//! Full implementation lands in Phase 3.

use hpm_execution_ir as _;
use hpm_protocols as _;
use hpm_rpc as _;

/// Canonical schema version for cross-chain saga records.
pub const BRIDGE_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
