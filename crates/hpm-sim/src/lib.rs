//! 100% local REVM (=42.0.1) + Alloy EVM (=0.38.0) + Base EVM (1.4.2) transaction simulator.
//!
//! Full implementation lands in Phase 2 Wave 2B.

use alloy_consensus as _;
use alloy_dyn_abi as _;
use alloy_eip7928 as _;
use alloy_evm as _;
use alloy_hardforks as _;
use alloy_rlp as _;
use alloy_trie as _;
use base_common_chains as _;
use base_common_evm as _;
use hpm_execution_ir as _;
use hpm_rpc as _;
use revm as _;
use revm_inspectors as _;

/// Canonical schema version for simulation reports.
pub const SIM_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
