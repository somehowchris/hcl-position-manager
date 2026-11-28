//! Top-level orchestration runtime gluing compile -> index -> route -> lower -> simulate -> execute.
//!
//! Full implementation lands in Phase 3.

use hpm_accounting as _;
use hpm_bridge as _;
use hpm_exec as _;
use hpm_execution_ir as _;
use hpm_flow as _;
use hpm_hcl as _;
use hpm_indexer as _;
use hpm_lowering as _;
use hpm_registry as _;
use hpm_routing as _;
use hpm_rpc as _;
use hpm_sim as _;
use parking_lot as _;

/// Canonical schema version exposed by the runtime orchestrator.
pub const RUNTIME_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
