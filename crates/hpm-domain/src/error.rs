//! Concrete error enum for `hpm-domain` validation and arithmetic invariants.

use hpm_kernel::KernelMathError;

use crate::chain::ChainId;

/// Typed domain error covering parsing, validation, checked math, and invariant enforcement.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DomainError {
    /// Underlying checked kernel math failure.
    #[error("math error: {0}")]
    Math(KernelMathError),
    /// Unknown or unsupported chain identifier.
    #[error("unsupported chain id: {0}")]
    UnsupportedChainId(u64),
    /// Unknown chain slug string.
    #[error("unsupported chain name: {0}")]
    UnsupportedChainName(String),
    /// Invalid or non-EIP-55 checksummed EVM address.
    #[error("invalid EIP-55 address: {0}")]
    InvalidAddress(String),
    /// Malformed canonical `AssetId` string.
    #[error("invalid asset id: {0}")]
    InvalidAssetId(String),
    /// Attempted arithmetic or comparison across incompatible assets.
    #[error("asset mismatch: expected {expected}, got {actual}")]
    AssetMismatch {
        /// Expected canonical asset identifier.
        expected: String,
        /// Conflicting canonical asset identifier.
        actual: String,
    },
    /// Unknown protocol identifier tag.
    #[error("unknown protocol id: {0}")]
    UnknownProtocol(String),
    /// Unknown protocol archetype string.
    #[error("unknown protocol archetype: {0}")]
    UnknownArchetype(String),
    /// Basis-point fraction exceeded `10_000`.
    #[error("basis points {0} exceeds maximum 10000")]
    InvalidBps(u32),
    /// Zero denominator supplied to `Ratio`.
    #[error("ratio denominator cannot be zero")]
    ZeroDenominator,
    /// Empty or invalid domain identifier string.
    #[error("invalid identifier ({kind}): {value}")]
    InvalidIdentifier {
        /// Kind of identifier being validated.
        kind: &'static str,
        /// Rejected value.
        value: String,
    },
    /// Interner or arena capacity exceeded `u32::MAX`.
    #[error("arena or string-pool capacity exceeded u32::MAX")]
    CapacityExceeded,
    /// Invalid risk-mandate health band invariant.
    #[error("invalid health band: {0}")]
    InvalidHealthBand(&'static str),
    /// Chain ID mismatch inside a typed structure.
    #[error("chain mismatch: expected {expected}, got {actual}")]
    ChainMismatch {
        /// Expected chain ID.
        expected: ChainId,
        /// Actual chain ID.
        actual: ChainId,
    },
}

impl From<KernelMathError> for DomainError {
    fn from(value: KernelMathError) -> Self {
        Self::Math(value)
    }
}
