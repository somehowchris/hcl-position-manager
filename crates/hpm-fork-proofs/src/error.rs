//! Typed error ontology for ephemeral real-EOA Foundry Anvil fork proofs (`hpm-fork-proofs`).

use std::path::PathBuf;

use alloy_primitives::Address;
use hpm_domain::DomainError;
use hpm_exec::ExecError;
use hpm_registry::RegistryError;
use hpm_rpc::RpcError;
use hpm_runtime::RuntimeError;
use hpm_sim::SimError;

use crate::accounts::{AccountRefusal, ProofRole};
use crate::clock::ClockRefusal;
use crate::link::LinkError;
use crate::node::{LaunchRefusal, PinnedForkBlock};
use crate::pins::BinaryRefusal;
use crate::writes::WriteRefusal;

/// Concrete typed error returned by the ephemeral real-EOA Anvil fork proof harness.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ForkProofError {
    /// Failed spawning or managing the ephemeral local `anvil` child process.
    #[error("ephemeral anvil process error: {detail}")]
    AnvilProcess {
        /// Human-readable diagnostic detail.
        detail: String,
    },
    /// Timed out waiting for ephemeral `anvil` JSON-RPC readiness or transaction receipt.
    #[error("anvil readiness or receipt timeout: {detail}")]
    Timeout {
        /// Human-readable timeout description.
        detail: String,
    },
    /// Failed loading or decoding compiled Solidity bytecode artifacts.
    #[error("contract bytecode artifact error: {detail}")]
    ArtifactLoad {
        /// Human-readable artifact error detail.
        detail: String,
    },
    /// Contract deployment transaction reverted or returned no contract address.
    #[error("contract deployment failed for {contract}: {detail}")]
    DeployFailed {
        /// Human-readable contract name.
        contract: &'static str,
        /// Failure detail.
        detail: String,
    },
    /// On-chain verification or REVM-vs-Anvil parity assertion failed.
    #[error("fork proof assertion failed: {detail}")]
    AssertionFailed {
        /// Exact mismatch description.
        detail: String,
    },
    /// The node binary is missing, cannot run, or is not the pinned build (design §11.1).
    #[error("anvil node binary {}: {reason}", path.display())]
    NodeBinary {
        /// The executable the harness tried to run.
        path: PathBuf,
        /// What is wrong with it.
        reason: BinaryRefusal,
    },
    /// The node's head after spawn is not the pinned fork block (design §11.1).
    #[error("fork pin mismatch: expected {expected}, the node serves {found}")]
    ForkPin {
        /// The pinned block.
        expected: PinnedForkBlock,
        /// The head the node reported.
        found: PinnedForkBlock,
    },
    /// The launch configuration cannot run: a node paired with a chain or source it cannot
    /// serve, or an environment that names no build, cache directory or usable fork URL.
    #[error("invalid anvil launch configuration: {reason}")]
    LaunchConfig {
        /// What is wrong with it.
        reason: LaunchRefusal,
    },
    /// A JSON-RPC call to the harness's own loopback node failed (not a revert, which a gate
    /// probe records as an observation).
    #[error("{method} on the loopback node failed: {detail}")]
    NodeRpc {
        /// The method called.
        method: &'static str,
        /// The transport or node error.
        detail: String,
    },
    /// An account was refused a role in a proof (ADR-003, design §11.3).
    #[error("account {address} refused as {role}: {reason}")]
    AccountRefused {
        /// The refused account.
        address: Address,
        /// The role it was refused.
        role: ProofRole,
        /// Why.
        reason: AccountRefusal,
    },
    /// The chain clock refused a move or a gate was not shown from both sides (ADR-003
    /// amendment 1, design §11.4).
    #[error("chain clock: {0}")]
    Clock(#[from] ClockRefusal),
    /// The write gate refused a write: a write permit is held, a handed-out client sent without
    /// one, or a submitted transaction never settled (design §11.4).
    #[error("chain writes: {0}")]
    Write(#[from] WriteRefusal),
    /// A request through the harness's transport to its node failed or was refused: the node
    /// exited, the harness retired it, the connection failed, or the node answered with an
    /// error.
    #[error("node link: {0}")]
    Link(#[from] LinkError),
    /// `hpm-runtime` orchestration error.
    #[error("runtime orchestration failed: {0}")]
    Runtime(#[from] Box<RuntimeError>),
    /// `hpm-exec` signing, safety gate, journaling, or broadcast error.
    #[error("execution error: {0}")]
    Exec(#[from] ExecError),
    /// `hpm-rpc` endpoint or JSON-RPC transport error.
    #[error("RPC error: {0}")]
    Rpc(#[from] RpcError),
    /// `hpm-sim` local REVM simulation error.
    #[error("simulation error: {0}")]
    Sim(#[from] SimError),
    /// `hpm-registry` manifest loading error.
    #[error("registry error: {0}")]
    Registry(#[from] RegistryError),
    /// `hpm-domain` validation error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
}

impl From<RuntimeError> for ForkProofError {
    fn from(err: RuntimeError) -> Self {
        Self::Runtime(Box::new(err))
    }
}
