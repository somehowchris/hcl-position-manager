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
    /// Block number at which bytecode and proxy slots were live-verified; for a
    /// [`DeploymentStatus::Predicted`] entry, the block at which its address was seen without code.
    pub verified_at_block: u64,
    /// RPC endpoint used during development-time manifest verification.
    pub verified_rpc: String,
    /// Upstream source repository identifier.
    pub source_repo: String,
    /// Whether the contract is on chain (`"deployed"`, the default) or only predicted
    /// (`"predicted"`, design §5.11).
    #[serde(default, skip_serializing_if = "DeploymentStatus::is_deployed")]
    pub status: DeploymentStatus,
    /// How anyone can deploy the contract at `address` (the guard's CREATE2 recipe, design §11.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<DeploymentRecipe>,
    /// First block of an ERC-721 collection that holds bound resources: where the operator scan
    /// starts (DD-45).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_block: Option<u64>,
}

/// Whether a manifest contract exists on chain yet (design §5.11).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed lifecycle of a manifest pin: on chain, or predicted until someone deploys it"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentStatus {
    /// Live-verified on chain at `verified_at_block`.
    #[default]
    Deployed,
    /// The address follows from `deployment`, but no code is there yet: every use verifies the
    /// address live first and fails closed without code.
    Predicted,
}

impl DeploymentStatus {
    /// `true` for [`Self::Deployed`] (the manifest leaves it unstated).
    #[must_use]
    pub const fn is_deployed(&self) -> bool {
        matches!(self, Self::Deployed)
    }
}

/// A recipe that deploys a manifest contract at its address on every chain where the factory
/// exists (`deployment = { kind = "create2", ... }`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed deployment kinds of the manifest; CREATE2 through a factory is the only one"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeploymentRecipe {
    /// `CREATE2` by `factory` with `salt` over an init code whose `keccak256` is
    /// `initcode_keccak`: the address is `keccak256(0xff ‖ factory ‖ salt ‖ initcode_keccak)[12:]`.
    Create2 {
        /// EIP-55 checksummed factory address (the deterministic deployment proxy).
        factory: String,
        /// `0x`-prefixed 32-byte CREATE2 salt.
        salt: String,
        /// `0x`-prefixed `keccak256` of the init code.
        initcode_keccak: String,
    },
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
    /// Every pinned contract, live-verified or predicted.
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
