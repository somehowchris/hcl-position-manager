//! Serde schema for `contracts/manifest.toml` and `contracts/manifest.json` parity verification.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::verify::ProxyKind;

/// Standard ABI entry in `[[standards]]` (e.g., `erc20`, `erc4626`, `erc721`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardEntry {
    /// Standard identifier (e.g. `"erc20"`).
    pub id: String,
    /// Relative path beneath `contracts/` (e.g. `"abis/standards/ERC20.json"`).
    pub abi_path: String,
    /// Lowercase hex SHA-256 digest of the ABI JSON file on disk (64 hex chars, no `0x`).
    pub abi_sha256: String,
    /// Exact number of top-level entries in the JSON ABI array.
    pub abi_entries: usize,
}

/// Live-verified contract entry in `[[contracts]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractEntry {
    /// Unique contract identifier (e.g., `"weth_eth"`).
    pub id: String,
    /// Protocol family slug (e.g., `"aerodrome"`, `"aave-v4"`, `"pendle"`).
    pub protocol: String,
    /// Protocol version string (e.g., `"v2"`, `"v4"`, `"9"`).
    pub version: String,
    /// Integration priority tier (`1`, `2`, `3`).
    pub tier: u8,
    /// Archetype name matching `hpm_domain::ProtocolArchetype`.
    pub archetype: String,
    /// Numeric EVM chain ID (`1`, `10`, `8453`, `42161`).
    pub chain_id: u64,
    /// Human-readable chain name (`"ethereum"`, `"base"`, `"optimism"`, `"arbitrum"`).
    pub chain_name: String,
    /// Strictly EIP-55 checksummed contract address.
    pub address: String,
    /// Relative path beneath `contracts/` to the verified JSON ABI file.
    pub abi_path: String,
    /// Lowercase hex SHA-256 digest of the ABI JSON file on disk.
    pub abi_sha256: String,
    /// Exact number of top-level entries in the JSON ABI array.
    pub abi_entries: usize,
    /// Provenance tag describing ABI acquisition (e.g., `"sourcify-v2:exact_match"`).
    pub abi_source: String,
    /// `0x`-prefixed `keccak256` hash of live runtime bytecode at `address`.
    pub codehash: String,
    /// Proxy delegation classification.
    pub proxy_kind: ProxyKind,
    /// Optional EIP-55 checksummed implementation address (when `proxy_kind` != None/Diamond).
    #[serde(default)]
    pub implementation: Option<String>,
    /// Optional `0x`-prefixed `keccak256` hash of runtime bytecode at `implementation`.
    #[serde(default)]
    pub implementation_codehash: Option<String>,
    /// Optional EIP-55 checksummed EIP-1967 beacon contract address (when `proxy_kind == Eip1967Beacon`).
    #[serde(default)]
    pub beacon_address: Option<String>,
    /// Optional `0x`-prefixed `keccak256` hash of runtime bytecode at `beacon_address`.
    #[serde(default)]
    pub beacon_codehash: Option<String>,
    /// Block number at which bytecode and proxy slots were live-verified.
    pub verified_at_block: u64,
    /// RPC endpoint used during development-time manifest verification.
    pub verified_rpc: String,
    /// Upstream source repository identifier.
    pub source_repo: String,
}

/// Root manifest document shared verbatim by `contracts/manifest.toml` and `contracts/manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    /// Manifest schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Hash algorithm for ABI digests (`"sha256"`).
    pub hash_algorithm: String,
    /// Hash algorithm for EVM runtime codehashes (`"keccak256"`).
    pub codehash_algorithm: String,
    /// Verification policy identifier.
    pub verification_policy: String,
    /// Per-chain pinned verification block numbers keyed by decimal chain ID string.
    pub verified_blocks: BTreeMap<String, u64>,
    /// Canonical standard ABIs (`erc20`, `erc4626`, `erc721`).
    pub standards: Vec<StandardEntry>,
    /// All live-verified contracts (`118` entries).
    pub contracts: Vec<ContractEntry>,
}

impl ManifestFile {
    /// Parses a `manifest.toml` document.
    ///
    /// # Errors
    ///
    /// Returns a `toml::de::Error` if the TOML syntax or schema is invalid.
    pub fn from_toml_str(src: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(src)
    }

    /// Parses a `manifest.json` document.
    ///
    /// # Errors
    ///
    /// Returns a `serde_json::Error` if the JSON syntax or schema is invalid.
    pub fn from_json_str(src: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(src)
    }
}
