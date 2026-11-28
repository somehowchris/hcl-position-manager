//! Closed supported EVM chain ontology, block references, and millisecond timestamps.

use core::fmt;

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

use crate::error::DomainError;

/// Numeric EVM chain identifier (8 bytes, `Copy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ChainId(pub u64);

impl fmt::Display for ChainId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Closed enum of first-class supported EVM networks.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed supported chain ontology; exhaustive dispatch required across EVM/RPC/bridge layers"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Chain {
    /// Ethereum Mainnet (`chain_id = 1`).
    #[serde(rename = "mainnet")]
    EthereumMainnet,
    /// Base Mainnet (`chain_id = 8453`).
    #[serde(rename = "base")]
    Base,
    /// Optimism Mainnet (`chain_id = 10`).
    #[serde(rename = "optimism")]
    Optimism,
    /// Arbitrum One (`chain_id = 42161`).
    #[serde(rename = "arbitrum")]
    ArbitrumOne,
}

impl Chain {
    /// All supported chains in canonical numeric-ID ascending order.
    pub const ALL: [Self; 4] = [
        Self::EthereumMainnet,
        Self::Optimism,
        Self::Base,
        Self::ArbitrumOne,
    ];

    /// Returns the canonical numeric [`ChainId`].
    #[must_use]
    pub const fn chain_id(self) -> ChainId {
        match self {
            Self::EthereumMainnet => ChainId(1),
            Self::Base => ChainId(8453),
            Self::Optimism => ChainId(10),
            Self::ArbitrumOne => ChainId(42_161),
        }
    }

    /// Resolves a numeric chain ID into a [`Chain`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::UnsupportedChainId`] if `id` is not a supported chain.
    pub const fn from_chain_id(id: u64) -> Result<Self, DomainError> {
        match id {
            1 => Ok(Self::EthereumMainnet),
            10 => Ok(Self::Optimism),
            8453 => Ok(Self::Base),
            42_161 => Ok(Self::ArbitrumOne),
            other => Err(DomainError::UnsupportedChainId(other)),
        }
    }

    /// Returns the canonical HCL/JSON slug for this chain.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::EthereumMainnet => "mainnet",
            Self::Base => "base",
            Self::Optimism => "optimism",
            Self::ArbitrumOne => "arbitrum",
        }
    }

    /// Resolves a canonical chain slug string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::UnsupportedChainName`] if `slug` is unrecognized.
    pub fn from_slug(slug: &str) -> Result<Self, DomainError> {
        match slug {
            "mainnet" => Ok(Self::EthereumMainnet),
            "base" => Ok(Self::Base),
            "optimism" => Ok(Self::Optimism),
            "arbitrum" => Ok(Self::ArbitrumOne),
            other => Err(DomainError::UnsupportedChainName(other.to_owned())),
        }
    }
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// Cryptographically pinned block reference preventing torn reads across RPC calls and REVM runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlockRef {
    /// Network on which this block lives.
    pub chain: Chain,
    /// Block height.
    pub number: u64,
    /// Canonical block hash (`EIP-1898` pin target).
    pub hash: B256,
    /// Parent block hash used for reorg detection.
    pub parent_hash: B256,
    /// State root hash.
    pub state_root: B256,
    /// Block Unix timestamp in seconds.
    pub timestamp: u64,
}

/// Milliseconds since Unix epoch (`1970-01-01T00:00:00Z`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixMs(pub u64);
