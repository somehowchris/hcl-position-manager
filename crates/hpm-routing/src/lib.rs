//! Pure deterministic convex CFMM multi-hop router over `hpm-pool-state` (zero RPC dependency).
//!
//! Full implementation lands in Phase 3.

#![deny(clippy::arithmetic_side_effects)]

use hpm_kernel as _;
use hpm_pool_state as _;
use hpm_protocols as _;

/// Canonical schema version for routing plans.
pub const ROUTING_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
