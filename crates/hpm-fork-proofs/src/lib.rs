#![doc = include_str!("../README.md")]

//! Ephemeral Foundry Anvil Ethereum Mainnet and Base real-EOA signed settlement fork proofs
//! (`SPEC-03`, `ADR-003`, `SIM-002`, `FC-01`, `FC-10`).
//!
//! Strictly enforces:
//! - ZERO account impersonation or cheatcodes anywhere in this crate.
//! - ZERO `alloy-signer-local` imports (all transaction signing delegates strictly to `hpm-exec`).
//! - Real ECDSA-signed EIP-1559 funding transfers, contract deployments, competing transactions, and
//!   `ExecutionId`-gated `DeFi` settlement bundles executed against live ephemeral `anvil` nodes.

#![deny(clippy::arithmetic_side_effects)]

pub mod error;
pub mod fixtures;
pub mod harness;

pub use error::ForkProofError;
pub use fixtures::{
    ERC4626_VAULT_CREATION_HEX, HPM_POST_CONDITION_GUARD_CREATION_HEX,
    HPM_POST_CONDITION_GUARD_RUNTIME_HEX, MULTICALL3_CREATION_HEX, MULTICALL3_RUNTIME_HEX,
    WETH9_CREATION_HEX, WETH9_RUNTIME_HEX, build_erc4626_vault_initcode, decode_hex_bytecode,
    load_guard_creation_bytecode, runtime_codehash_from_hex,
};
pub use harness::{
    AnvilLaunchConfig, CANONICAL_BASE_WETH9, CANONICAL_MAINNET_WETH9, CANONICAL_MULTICALL3,
    DeployedProofSuite, EphemeralAnvilHarness, LiveForkProofReport, build_authorised_proof_mandate,
    run_live_rpc_fork_proof, workspace_root_dir, zero_l1_fee_base_config,
};

/// Canonical schema version for fork proof attestations.
pub const FORK_PROOFS_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
