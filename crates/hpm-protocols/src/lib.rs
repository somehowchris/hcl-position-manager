//! Closed-enum `DeFi` protocol adapter suite (zero dynamic dispatch).
//!
//! Full implementation lands in Phase 3.

use hpm_kernel as _;
use hpm_pool_state as _;
use hpm_registry as _;

/// Canonical schema version for protocol adapter metadata.
pub const PROTOCOLS_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
