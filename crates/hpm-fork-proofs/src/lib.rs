//! Ephemeral Foundry Anvil Mainnet and Base real-EOA signed settlement fork proofs.
//!
//! Strictly forbids `vm.prank` and `anvil_impersonateAccount`. Full harness lands in Phase 3.

use hpm_runtime as _;

/// Canonical schema version for fork proof attestations.
pub const FORK_PROOFS_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
