//! Typed error ontology for ephemeral real-EOA Foundry Anvil fork proofs (`hpm-fork-proofs`).

use hpm_domain::DomainError;
use hpm_exec::ExecError;
use hpm_registry::RegistryError;
use hpm_rpc::RpcError;
use hpm_runtime::RuntimeError;
use hpm_sim::SimError;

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
