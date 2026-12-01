#![doc = include_str!("../README.md")]

//! Ephemeral Foundry Anvil Ethereum Mainnet and Base real-EOA signed settlement fork proofs
//! (`SPEC-03`, `ADR-003`, `SIM-002`, `FC-01`, `FC-10`).
//!
//! Strictly enforces:
//! - ZERO account impersonation or state cheats anywhere in this crate, and no `anvil_*`,
//!   `hardhat_*` or `evm_*` RPC method but `evm_increaseTime` and `evm_mine` (closed allowlist,
//!   `ADR-003` C8); the fork clock moves only through [`ChainClock`], forward and tied to a named
//!   gate shown from both sides (`ADR-003` amendment 1).
//! - Anvil dev account #0 only funds fresh keys; no dev account signs, deploys or is called by
//!   any other transaction the harness submits ([`admit_account`]).
//! - ZERO `alloy-signer-local` imports (all transaction signing delegates strictly to `hpm-exec`).
//! - Real ECDSA-signed EIP-1559 funding transfers, contract deployments, competing transactions, and
//!   `ExecutionId`-gated `DeFi` settlement bundles executed against live ephemeral `anvil` nodes.
//! - Every request reaches the node the harness started, and only it ([`NodeLink`]), with a
//!   method of the closed [`NodeMethod`] set; every chain write takes its turn at one gate
//!   ([`writes`]) and stays unsettled until its receipt is seen. The threat model above says what
//!   this holds against, and what it does not.

#![deny(clippy::arithmetic_side_effects)]

pub mod abi;
pub mod accounts;
pub mod accrual;
pub mod clock;
pub mod error;
pub mod fixtures;
pub mod funding;
pub mod gateway;
pub mod guard;
pub mod harness;
pub mod link;
pub mod node;
pub mod pins;
pub mod writes;

pub use accounts::{ANVIL_DEV_ACCOUNTS, AccountRefusal, ProofRole, admit_account};
pub use accrual::{
    AccrualReport, FeeYield, GaugeFees, QuoteToken, TradeRoute, fee_yield, quote_value, trade,
};
pub use clock::{
    BlockReads, BlockStamp, CallProbe, ChainClock, ChainTime, ClockAdvance, ClockRefusal,
    GateDirection, GateEvidence, GateExpectation, GateMismatch, GateObservation, GateProbe,
    GateReading, GateSide, HeadMove, MAX_ADVANCE_SECS, MAX_MINED_BLOCKS, ObservedElsewhere,
    OffHead, PlanExpectation, RevertExpectation,
};
pub use error::ForkProofError;
pub use fixtures::{
    ERC4626_VAULT_CREATION_HEX, MULTICALL3_CREATION_HEX, MULTICALL3_RUNTIME_HEX,
    WETH9_CREATION_HEX, WETH9_RUNTIME_HEX, build_erc4626_vault_initcode, decode_hex_bytecode,
    runtime_codehash_from_hex,
};
pub use funding::{
    FUNDING_GAS_LIMIT, FreshKey, FundedAccount, FundingLeg, LegReceipt, Spend, fund,
};
pub use guard::{
    EnsuredGuard, GuardPin, GuardPinRefusal, GuardProvenance, ensure_guard, guard_create2_recipe,
    guard_deployment_calldata, guard_pin,
};
pub use harness::CallOutcome;
pub use harness::{
    CANONICAL_BASE_WETH9, CANONICAL_MAINNET_WETH9, CANONICAL_MULTICALL3, DeployedProofSuite,
    EphemeralAnvilHarness, LiveForkProofReport, build_authorised_proof_mandate,
    run_live_rpc_fork_proof, workspace_root_dir, zero_l1_fee_base_config,
};
pub use link::{LinkError, NodeLink, NodeMethod, Retirement};
pub use node::{
    AnvilLaunchConfig, AnvilNode, BaseUpgradeName, ForkSource, LaunchRefusal, PinnedForkBlock,
    launch_args,
};
pub use pins::PinnedContract;
pub use pins::{
    BASE_ANVIL_BUILD, BASE_DENIM_PIN, BinaryRefusal, CHECKED_COPY_ENV, DEFAULT_BASE_FORK_URL,
    ForkScenario, NodeBuildPin, NodeExecutable, PlatformDigest, RootProblem, base_anvil_bin_dir,
    base_fork_url,
};

pub use writes::{SETTLE_TIMEOUT, WritePermit, WriteRefusal};

/// Canonical schema version for fork proof attestations.
pub const FORK_PROOFS_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
