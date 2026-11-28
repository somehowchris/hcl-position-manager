//! Content-addressed [`ContractRegistry`] resolving [`ContractRef`] -> [`VerifiedContract`].

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use alloy_json_abi::JsonAbi;
use alloy_primitives::{Address, B256};
use bytes::Bytes;
use hpm_domain::{
    AbiId, Chain, ChainId, ContractId, DiagCode, DomainError, ProtocolArchetype,
    parse_eip55_address,
};
use sha2::{Digest, Sha256};

use crate::manifest::{ContractEntry, ManifestFile};
use crate::verify::{DiamondFacetPin, ProxyKind, ProxyVerificationMode, is_empty_or_zero_codehash};

/// Typed error returned by [`ContractRegistry`] loading and verification operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RegistryError {
    /// Underlying domain validation error.
    #[error("domain validation error: {0}")]
    Domain(#[from] DomainError),
    /// Filesystem I/O failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// Rejected symlink or path-traversal escape attempt.
    #[error("unsafe relative path rejected: {0}")]
    UnsafePath(String),
    /// Manifest TOML parse failure.
    #[error("manifest.toml parse error: {0}")]
    TomlParse(#[from] toml::de::Error),
    /// Manifest JSON parse failure.
    #[error("manifest.json parse error: {0}")]
    JsonParse(#[from] serde_json::Error),
    /// Invalid hex digest in manifest.
    #[error("invalid 32-byte hex digest for {field}: {value}")]
    InvalidDigest {
        /// Field name.
        field: &'static str,
        /// Raw string value.
        value: String,
    },
    /// SHA-256 digest mismatch between manifest and ABI JSON file on disk.
    #[error("ABI SHA-256 mismatch for {path}: expected {expected}, actual {actual}")]
    AbiHashMismatch {
        /// Relative ABI file path.
        path: String,
        /// Expected hex digest from manifest.
        expected: String,
        /// Computed hex digest from disk bytes.
        actual: String,
    },
    /// ABI JSON entry count mismatch against manifest `abi_entries`.
    #[error("ABI entry count mismatch for {path}: expected {expected}, actual {actual}")]
    AbiEntryCountMismatch {
        /// Relative ABI file path.
        path: String,
        /// Expected count in manifest.
        expected: usize,
        /// Actual JSON array length on disk.
        actual: usize,
    },
    /// Duplicate contract ID or `(chain_id, address)` entry in manifest.
    #[error("duplicate manifest entry: {0}")]
    DuplicateEntry(String),
    /// Referenced contract ID or ABI ID was not found in registry.
    #[error("unknown registry reference: {0}")]
    NotFound(String),
    /// Live bytecode, proxy, metamorphic (`E3033`), or EIP-7702 (`E3034`) verification failure.
    #[error("[{code}] verification failed for {address}: {detail}")]
    VerificationFailed {
        /// Canonical HPM diagnostic code (`E3031`..`E3034`).
        code: DiagCode,
        /// Target contract or EOA address.
        address: Address,
        /// Human-readable reason.
        detail: String,
    },
}

/// HCL contract reference variants (`SPEC-01` & `SPEC-05 §2.1`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-mode contract reference ontology matching SPEC-01 §3"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContractRef {
    /// Named entry in `contracts/manifest.toml` (e.g., `weth_eth`).
    Id(ContractId),
    /// Inline JSON ABI bytes paired with explicit `(chain_id, address)`.
    AbiJson {
        /// Target chain ID.
        chain_id: ChainId,
        /// Target contract address.
        address: Address,
        /// Raw JSON ABI bytes.
        abi_json: Bytes,
    },
    /// Raw runtime bytecode hash commitment paired with an explicit verified ABI ID.
    BytecodeHash {
        /// Target chain ID.
        chain_id: ChainId,
        /// Target contract address.
        address: Address,
        /// Pinned runtime bytecode `keccak256`.
        codehash: B256,
        /// Standard or manifest ABI identifier (e.g. `"erc20"` or `"abis/weth/WETH9.json"`).
        abi_id: AbiId,
    },
}

/// Verified contract record with strictly separated ABI, runtime codehash, and proxy
/// implementation commitments (`SPEC-05 §2.1`).
#[derive(Clone, Debug)]
pub struct VerifiedContract {
    /// Unique contract identifier.
    pub id: ContractId,
    /// Protocol family slug from manifest (e.g. `"aerodrome"`, `"aave-v4"`).
    pub protocol: String,
    /// Protocol version tag.
    pub version: String,
    /// Integration tier (`1`..`3`).
    pub tier: u8,
    /// Protocol archetype.
    pub archetype: ProtocolArchetype,
    /// EVM chain ID.
    pub chain_id: ChainId,
    /// Checksummed deployment address.
    pub address: Address,
    /// Relative path to verified ABI JSON (empty for inline `AbiJson`).
    pub abi_path: String,
    /// SHA-256 digest of the canonical JSON ABI bytes.
    pub abi_sha256: B256,
    /// Pinned `keccak256` of live runtime bytecode at `address` (`B256::ZERO` until pinned for
    /// inline `AbiJson`).
    pub codehash: B256,
    /// Proxy delegation classification.
    pub proxy_kind: ProxyKind,
    /// Resolved implementation address (if proxy).
    pub implementation: Option<Address>,
    /// Pinned `keccak256` of runtime bytecode at `implementation` (if single-impl proxy).
    pub implementation_codehash: Option<B256>,
    /// Block height at which the manifest entry was verified (`0` for ad-hoc refs).
    pub verified_at_block: u64,
    /// Parsed `alloy_json_abi::JsonAbi`.
    pub abi: JsonAbi,
}

impl VerifiedContract {
    /// Derives the mandatory fail-closed [`ProxyVerificationMode`] required by this manifest
    /// contract record (never silently substituting `B256::ZERO` for missing implementation hashes).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::VerificationFailed`] with [`DiagCode::E3032`] if a proxy entry
    /// lacks its pinned implementation codehash or if a Diamond contract has empty `selector_facets`.
    pub fn default_proxy_verification_mode(
        &self,
        selector_facets: Vec<DiamondFacetPin>,
    ) -> Result<ProxyVerificationMode, RegistryError> {
        let require_impl_hash = || -> Result<B256, RegistryError> {
            let hash =
                self.implementation_codehash
                    .ok_or_else(|| RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: self.address,
                        detail: format!(
                            "manifest proxy {} ({:?}) is missing pinned implementation_codehash",
                            self.id, self.proxy_kind
                        ),
                    })?;
            if is_empty_or_zero_codehash(hash) {
                return Err(RegistryError::VerificationFailed {
                    code: DiagCode::E3032,
                    address: self.address,
                    detail: format!(
                        "manifest proxy {} has zero or empty implementation_codehash",
                        self.id
                    ),
                });
            }
            Ok(hash)
        };

        match self.proxy_kind {
            ProxyKind::None => Ok(ProxyVerificationMode::None),
            ProxyKind::Eip1967 => Ok(ProxyVerificationMode::Eip1967 {
                expected_impl_codehash: require_impl_hash()?,
            }),
            ProxyKind::Eip1967Beacon => Ok(ProxyVerificationMode::Eip1967Beacon {
                expected_impl_codehash: require_impl_hash()?,
            }),
            ProxyKind::Eip1167Clone => Ok(ProxyVerificationMode::Eip1167Clone {
                expected_impl_codehash: require_impl_hash()?,
            }),
            ProxyKind::CompoundMTokenDelegator => {
                Ok(ProxyVerificationMode::CompoundMTokenDelegator {
                    expected_impl_codehash: require_impl_hash()?,
                })
            }
            ProxyKind::CompoundUnitroller => Ok(ProxyVerificationMode::CompoundUnitroller {
                expected_impl_codehash: require_impl_hash()?,
            }),
            ProxyKind::Eip2535Diamond => {
                if selector_facets.is_empty() {
                    return Err(RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: self.address,
                        detail: format!(
                            "manifest EIP-2535 Diamond {} requires explicit pinned selector_facets",
                            self.id
                        ),
                    });
                }
                Ok(ProxyVerificationMode::Eip2535Diamond { selector_facets })
            }
        }
    }

    /// Validates that a caller-supplied [`ProxyVerificationMode`] strictly preserves this
    /// manifest contract's proxy architecture and pinned implementation codehash (`FC-02`).
    ///
    /// Prevents downgrading a manifest proxy to [`ProxyVerificationMode::None`] or overriding it
    /// with a contradictory proxy architecture or mismatched implementation hash.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::VerificationFailed`] with [`DiagCode::E3032`] on any downgrade or
    /// contradiction against the manifest entry.
    pub fn validate_proxy_mode(
        &self,
        requested: &ProxyVerificationMode,
    ) -> Result<(), RegistryError> {
        let check_impl = |requested_hash: B256| -> Result<(), RegistryError> {
            if is_empty_or_zero_codehash(requested_hash) {
                return Err(RegistryError::VerificationFailed {
                    code: DiagCode::E3032,
                    address: self.address,
                    detail: format!(
                        "proxy mode for {} specifies zero or empty implementation codehash",
                        self.id
                    ),
                });
            }
            if let Some(manifest_hash) = self.implementation_codehash
                && requested_hash != manifest_hash
            {
                return Err(RegistryError::VerificationFailed {
                    code: DiagCode::E3032,
                    address: self.address,
                    detail: format!(
                        "proxy mode for {} disagrees with manifest implementation_codehash: manifest={manifest_hash}, requested={requested_hash}",
                        self.id
                    ),
                });
            }
            Ok(())
        };

        match (self.proxy_kind, requested) {
            (ProxyKind::None, _) => Ok(()),
            (
                ProxyKind::Eip1967,
                ProxyVerificationMode::Eip1967 {
                    expected_impl_codehash,
                },
            )
            | (
                ProxyKind::Eip1967Beacon,
                ProxyVerificationMode::Eip1967Beacon {
                    expected_impl_codehash,
                },
            )
            | (
                ProxyKind::Eip1167Clone,
                ProxyVerificationMode::Eip1167Clone {
                    expected_impl_codehash,
                },
            )
            | (
                ProxyKind::CompoundMTokenDelegator,
                ProxyVerificationMode::CompoundMTokenDelegator {
                    expected_impl_codehash,
                },
            )
            | (
                ProxyKind::CompoundUnitroller,
                ProxyVerificationMode::CompoundUnitroller {
                    expected_impl_codehash,
                },
            ) => check_impl(*expected_impl_codehash),
            (
                ProxyKind::Eip2535Diamond,
                ProxyVerificationMode::Eip2535Diamond { selector_facets },
            ) => {
                if selector_facets.is_empty() {
                    return Err(RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: self.address,
                        detail: format!(
                            "manifest EIP-2535 Diamond {} requires at least one pinned selector facet",
                            self.id
                        ),
                    });
                }
                Ok(())
            }
            (manifest_kind, other) => Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: self.address,
                detail: format!(
                    "cannot override manifest proxy {} ({manifest_kind:?}) with incompatible proxy mode {other:?}",
                    self.id
                ),
            }),
        }
    }
}

/// In-memory content-addressed contract & ABI registry loaded from `contracts/manifest.toml`.
#[derive(Clone, Debug)]
pub struct ContractRegistry {
    schema_version: String,
    verified_blocks: BTreeMap<ChainId, u64>,
    contracts_by_id: BTreeMap<ContractId, VerifiedContract>,
    contracts_by_addr: BTreeMap<(ChainId, Address), ContractId>,
    abis_by_id: BTreeMap<String, (B256, JsonAbi)>,
}

impl ContractRegistry {
    /// Loads `manifest.toml` from `contracts_dir`, verifies SHA-256 hashes and `JsonAbi` parsing
    /// for EVERY referenced standard and contract ABI on disk, and validates all EIP-55 addresses.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] on missing files, path-traversal/symlink attempts, SHA-256
    /// mismatch, invalid ABI JSON, invalid EIP-55 address, or duplicate entries.
    pub fn load_from_dir(contracts_dir: &Path) -> Result<Self, RegistryError> {
        let manifest_path = contracts_dir.join("manifest.toml");
        let raw_toml = fs::read_to_string(&manifest_path).map_err(|source| RegistryError::Io {
            path: manifest_path,
            source,
        })?;
        let manifest = ManifestFile::from_toml_str(&raw_toml)?;
        Self::from_manifest(contracts_dir, &manifest)
    }

    /// Hydrates and cryptographically verifies a [`ContractRegistry`] from an already-parsed
    /// [`ManifestFile`] against ABI files under `contracts_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if any ABI file fails SHA-256 verification, entry count check,
    /// or `JsonAbi` parsing.
    pub fn from_manifest(
        contracts_dir: &Path,
        manifest: &ManifestFile,
    ) -> Result<Self, RegistryError> {
        let mut verified_blocks = BTreeMap::new();
        for (chain_str, &block_num) in &manifest.verified_blocks {
            let id = chain_str
                .parse::<u64>()
                .map_err(|_| DomainError::InvalidIdentifier {
                    kind: "verified_blocks_chain_id",
                    value: chain_str.clone(),
                })?;
            let _chain = Chain::from_chain_id(id)?;
            verified_blocks.insert(ChainId(id), block_num);
        }

        let mut abis_by_id: BTreeMap<String, (B256, JsonAbi)> = BTreeMap::new();
        let mut abi_cache_by_path: BTreeMap<String, (B256, JsonAbi, usize)> = BTreeMap::new();

        for std_entry in &manifest.standards {
            let (sha, abi, count) = load_and_verify_abi(
                contracts_dir,
                &std_entry.abi_path,
                &std_entry.abi_sha256,
                std_entry.abi_entries,
                &mut abi_cache_by_path,
            )?;
            let _ = count;
            abis_by_id.insert(std_entry.id.clone(), (sha, abi.clone()));
            abis_by_id.insert(std_entry.abi_path.clone(), (sha, abi));
        }

        let mut contracts_by_id = BTreeMap::new();
        let mut contracts_by_addr = BTreeMap::new();

        for entry in &manifest.contracts {
            let verified = verify_contract_entry(contracts_dir, entry, &mut abi_cache_by_path)?;
            abis_by_id
                .entry(entry.abi_path.clone())
                .or_insert_with(|| (verified.abi_sha256, verified.abi.clone()));

            let key = (verified.chain_id, verified.address);
            if contracts_by_addr.insert(key, verified.id.clone()).is_some() {
                return Err(RegistryError::DuplicateEntry(format!(
                    "{}:{}",
                    verified.chain_id, verified.address
                )));
            }
            if contracts_by_id
                .insert(verified.id.clone(), verified)
                .is_some()
            {
                return Err(RegistryError::DuplicateEntry(entry.id.clone()));
            }
        }

        Ok(Self {
            schema_version: manifest.schema_version.clone(),
            verified_blocks,
            contracts_by_id,
            contracts_by_addr,
            abis_by_id,
        })
    }

    /// Manifest schema version string (`"1.0.0"`).
    #[must_use]
    pub fn schema_version(&self) -> &str {
        &self.schema_version
    }

    /// Number of loaded verified contracts.
    #[must_use]
    pub fn contract_count(&self) -> usize {
        self.contracts_by_id.len()
    }

    /// Number of distinct loaded ABI keys (standard IDs + relative ABI paths).
    #[must_use]
    pub fn abi_count(&self) -> usize {
        self.abis_by_id.len()
    }

    /// Pinned verification block numbers by [`ChainId`].
    #[must_use]
    pub const fn verified_blocks(&self) -> &BTreeMap<ChainId, u64> {
        &self.verified_blocks
    }

    /// Looks up a verified contract by its manifest [`ContractId`].
    #[must_use]
    pub fn get_by_id(&self, id: &ContractId) -> Option<&VerifiedContract> {
        self.contracts_by_id.get(id)
    }

    /// Looks up a verified contract by `(ChainId, Address)`.
    #[must_use]
    pub fn get_by_address(&self, chain_id: ChainId, address: Address) -> Option<&VerifiedContract> {
        let id = self.contracts_by_addr.get(&(chain_id, address))?;
        self.contracts_by_id.get(id)
    }

    /// Iterates over all loaded verified contracts in deterministic `ContractId` order.
    pub fn iter_contracts(&self) -> impl Iterator<Item = &VerifiedContract> {
        self.contracts_by_id.values()
    }

    /// Validates that `requested` preserves manifest proxy constraints whenever `(chain_id, address)`
    /// is a manifest-registered contract (`FC-02`).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::VerificationFailed`] with [`DiagCode::E3032`] if a manifest proxy
    /// is downgraded to `None` or overridden with a contradictory proxy mode / implementation hash.
    pub fn validate_proxy_mode_for_address(
        &self,
        chain_id: ChainId,
        address: Address,
        requested: &ProxyVerificationMode,
    ) -> Result<(), RegistryError> {
        if let Some(entry) = self.get_by_address(chain_id, address) {
            entry.validate_proxy_mode(requested)?;
        }
        Ok(())
    }

    /// Resolves any [`ContractRef`] (`Id`, `AbiJson`, or `BytecodeHash`) into a [`VerifiedContract`].
    ///
    /// When `AbiJson` or `BytecodeHash` targets a `(chain_id, address)` that is already pinned in
    /// the manifest, manifest proxy constraints (`proxy_kind`, `implementation`,
    /// `implementation_codehash`) are strictly preserved fail-closed and contradictory codehashes
    /// are rejected (`FC-02`).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::NotFound`] if an ID/ABI is missing,
    /// [`RegistryError::JsonParse`] if inline ABI JSON fails to parse, or
    /// [`RegistryError::VerificationFailed`] if a `BytecodeHash` ref is zero/empty or contradicts
    /// the manifest codehash for `(chain_id, address)`.
    pub fn resolve(&self, reference: &ContractRef) -> Result<VerifiedContract, RegistryError> {
        match reference {
            ContractRef::Id(id) => self
                .contracts_by_id
                .get(id)
                .cloned()
                .ok_or_else(|| RegistryError::NotFound(id.as_str().to_owned())),
            ContractRef::AbiJson {
                chain_id,
                address,
                abi_json,
            } => {
                let _chain = Chain::from_chain_id(chain_id.0)?;
                let abi: JsonAbi = serde_json::from_slice(abi_json)?;
                let sha = B256::from_slice(&Sha256::digest(abi_json));
                let synthetic_id = ContractId::new(format!(
                    "inline_{}_{}",
                    chain_id.0,
                    hex::encode(address.as_slice())
                ))?;
                let manifest_entry = self.get_by_address(*chain_id, *address);
                Ok(VerifiedContract {
                    id: synthetic_id,
                    protocol: manifest_entry
                        .map_or_else(|| "custom".to_owned(), |m| m.protocol.clone()),
                    version: "inline".to_owned(),
                    tier: manifest_entry.map_or(3, |m| m.tier),
                    archetype: manifest_entry
                        .map_or(ProtocolArchetype::ExecutionBatcher, |m| m.archetype),
                    chain_id: *chain_id,
                    address: *address,
                    abi_path: String::new(),
                    abi_sha256: sha,
                    codehash: manifest_entry.map_or(B256::ZERO, |m| m.codehash),
                    proxy_kind: manifest_entry.map_or(ProxyKind::None, |m| m.proxy_kind),
                    implementation: manifest_entry.and_then(|m| m.implementation),
                    implementation_codehash: manifest_entry.and_then(|m| m.implementation_codehash),
                    verified_at_block: manifest_entry.map_or(0, |m| m.verified_at_block),
                    abi,
                })
            }
            ContractRef::BytecodeHash {
                chain_id,
                address,
                codehash,
                abi_id,
            } => {
                let _chain = Chain::from_chain_id(chain_id.0)?;
                if is_empty_or_zero_codehash(*codehash) {
                    return Err(RegistryError::VerificationFailed {
                        code: DiagCode::E3031,
                        address: *address,
                        detail: format!(
                            "ContractRef::BytecodeHash codehash {codehash} is zero or empty-bytecode hash"
                        ),
                    });
                }
                let manifest_entry = self.get_by_address(*chain_id, *address);
                if let Some(m) = manifest_entry
                    && *codehash != m.codehash
                {
                    return Err(RegistryError::VerificationFailed {
                        code: DiagCode::E3031,
                        address: *address,
                        detail: format!(
                            "ContractRef::BytecodeHash codehash {codehash} disagrees with manifest {} codehash {}",
                            m.id, m.codehash
                        ),
                    });
                }
                let (sha, abi) = self
                    .abis_by_id
                    .get(abi_id.as_str())
                    .ok_or_else(|| RegistryError::NotFound(abi_id.as_str().to_owned()))?;
                let synthetic_id = ContractId::new(format!(
                    "bytecode_{}_{}",
                    chain_id.0,
                    hex::encode(address.as_slice())
                ))?;
                Ok(VerifiedContract {
                    id: synthetic_id,
                    protocol: manifest_entry
                        .map_or_else(|| "custom".to_owned(), |m| m.protocol.clone()),
                    version: "bytecode".to_owned(),
                    tier: manifest_entry.map_or(3, |m| m.tier),
                    archetype: manifest_entry
                        .map_or(ProtocolArchetype::ExecutionBatcher, |m| m.archetype),
                    chain_id: *chain_id,
                    address: *address,
                    abi_path: abi_id.as_str().to_owned(),
                    abi_sha256: *sha,
                    codehash: *codehash,
                    proxy_kind: manifest_entry.map_or(ProxyKind::None, |m| m.proxy_kind),
                    implementation: manifest_entry.and_then(|m| m.implementation),
                    implementation_codehash: manifest_entry.and_then(|m| m.implementation_codehash),
                    verified_at_block: manifest_entry.map_or(0, |m| m.verified_at_block),
                    abi: abi.clone(),
                })
            }
        }
    }
}

fn verify_contract_entry(
    contracts_dir: &Path,
    entry: &ContractEntry,
    abi_cache: &mut BTreeMap<String, (B256, JsonAbi, usize)>,
) -> Result<VerifiedContract, RegistryError> {
    let _chain = Chain::from_chain_id(entry.chain_id)?;
    let id = ContractId::new(entry.id.as_str())?;
    let address = parse_eip55_address(&entry.address)?;
    let codehash = parse_b256_hex("codehash", &entry.codehash)?;
    if is_empty_or_zero_codehash(codehash) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3031,
            address,
            detail: format!(
                "manifest contract {} has zero or empty runtime codehash",
                entry.id
            ),
        });
    }
    let archetype = parse_archetype(&entry.archetype)?;

    let implementation = match &entry.implementation {
        Some(raw) => Some(parse_eip55_address(raw)?),
        None => None,
    };
    let implementation_codehash = match &entry.implementation_codehash {
        Some(raw) => Some(parse_b256_hex("implementation_codehash", raw)?),
        None => None,
    };

    if matches!(
        entry.proxy_kind,
        ProxyKind::Eip1967
            | ProxyKind::Eip1967Beacon
            | ProxyKind::Eip1167Clone
            | ProxyKind::CompoundUnitroller
            | ProxyKind::CompoundMTokenDelegator
    ) {
        let Some(impl_addr) = implementation else {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address,
                detail: format!(
                    "manifest proxy {} ({:?}) missing implementation address",
                    entry.id, entry.proxy_kind
                ),
            });
        };
        if impl_addr.is_zero() {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address,
                detail: format!(
                    "manifest proxy {} ({:?}) has zero implementation address",
                    entry.id, entry.proxy_kind
                ),
            });
        }
        let Some(impl_hash) = implementation_codehash else {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address,
                detail: format!(
                    "manifest proxy {} ({:?}) missing implementation_codehash",
                    entry.id, entry.proxy_kind
                ),
            });
        };
        if is_empty_or_zero_codehash(impl_hash) {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address,
                detail: format!(
                    "manifest proxy {} ({:?}) has zero or empty implementation_codehash",
                    entry.id, entry.proxy_kind
                ),
            });
        }
    }

    let (abi_sha256, abi, _count) = load_and_verify_abi(
        contracts_dir,
        &entry.abi_path,
        &entry.abi_sha256,
        entry.abi_entries,
        abi_cache,
    )?;

    Ok(VerifiedContract {
        id,
        protocol: entry.protocol.clone(),
        version: entry.version.clone(),
        tier: entry.tier,
        archetype,
        chain_id: ChainId(entry.chain_id),
        address,
        abi_path: entry.abi_path.clone(),
        abi_sha256,
        codehash,
        proxy_kind: entry.proxy_kind,
        implementation,
        implementation_codehash,
        verified_at_block: entry.verified_at_block,
        abi,
    })
}

fn load_and_verify_abi(
    contracts_dir: &Path,
    rel_path: &str,
    expected_sha256_hex: &str,
    expected_entries: usize,
    cache: &mut BTreeMap<String, (B256, JsonAbi, usize)>,
) -> Result<(B256, JsonAbi, usize), RegistryError> {
    let expected_sha = parse_b256_hex("abi_sha256", expected_sha256_hex)?;

    if let Some((cached_sha, cached_abi, cached_count)) = cache.get(rel_path) {
        if *cached_sha != expected_sha {
            return Err(RegistryError::AbiHashMismatch {
                path: rel_path.to_owned(),
                expected: hex::encode(expected_sha.as_slice()),
                actual: hex::encode(cached_sha.as_slice()),
            });
        }
        if *cached_count != expected_entries {
            return Err(RegistryError::AbiEntryCountMismatch {
                path: rel_path.to_owned(),
                expected: expected_entries,
                actual: *cached_count,
            });
        }
        return Ok((*cached_sha, cached_abi.clone(), *cached_count));
    }

    let safe_path = safe_join_relative(contracts_dir, rel_path)?;
    let meta = fs::symlink_metadata(&safe_path).map_err(|source| RegistryError::Io {
        path: safe_path.clone(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(RegistryError::UnsafePath(rel_path.to_owned()));
    }
    let raw_bytes = fs::read(&safe_path).map_err(|source| RegistryError::Io {
        path: safe_path,
        source,
    })?;
    let actual_sha = B256::from_slice(&Sha256::digest(&raw_bytes));
    if actual_sha != expected_sha {
        return Err(RegistryError::AbiHashMismatch {
            path: rel_path.to_owned(),
            expected: hex::encode(expected_sha.as_slice()),
            actual: hex::encode(actual_sha.as_slice()),
        });
    }

    let raw_json_arr: Vec<serde_json::Value> = serde_json::from_slice(&raw_bytes)?;
    let actual_count = raw_json_arr.len();
    if actual_count != expected_entries {
        return Err(RegistryError::AbiEntryCountMismatch {
            path: rel_path.to_owned(),
            expected: expected_entries,
            actual: actual_count,
        });
    }
    let abi: JsonAbi = serde_json::from_slice(&raw_bytes)?;

    cache.insert(rel_path.to_owned(), (actual_sha, abi.clone(), actual_count));
    Ok((actual_sha, abi, actual_count))
}

fn safe_join_relative(base: &Path, rel: &str) -> Result<PathBuf, RegistryError> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(RegistryError::UnsafePath(rel.to_owned()));
    }
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(RegistryError::UnsafePath(rel.to_owned()));
            }
        }
    }
    Ok(base.join(rel_path))
}

fn parse_b256_hex(field: &'static str, raw: &str) -> Result<B256, RegistryError> {
    let stripped = raw.strip_prefix("0x").unwrap_or(raw);
    let mut out = [0u8; 32];
    hex::decode_to_slice(stripped, &mut out).map_err(|_| RegistryError::InvalidDigest {
        field,
        value: raw.to_owned(),
    })?;
    Ok(B256::from(out))
}

fn parse_archetype(raw: &str) -> Result<ProtocolArchetype, RegistryError> {
    let quoted = format!("\"{raw}\"");
    serde_json::from_str::<ProtocolArchetype>(&quoted)
        .map_err(|_| RegistryError::Domain(DomainError::UnknownArchetype(raw.to_owned())))
}
