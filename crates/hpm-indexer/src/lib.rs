//! Local-eRPC log and multicall indexer maintaining `hpm-pool-state` snapshots and `redb` journals.
//!
//! Full implementation lands in Phase 3.

use hpm_pool_state as _;
use hpm_protocols as _;
use hpm_rpc as _;

/// Canonical schema version for indexer checkpoints.
pub const INDEXER_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
