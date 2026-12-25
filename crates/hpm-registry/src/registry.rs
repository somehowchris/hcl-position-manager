//! Content-addressed [`ContractRegistry`] resolving [`ContractRef`] -> [`VerifiedContract`].

use std::collections::hash_map::Entry as HashMapEntry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};

use alloy_json_abi::{AbiItem, Error as AbiError, Event as AbiEvent, JsonAbi};
use alloy_primitives::{Address, B256};
use bytes::Bytes;
use hpm_domain::{
    AbiId, Chain, ChainId, ContractId, DiagCode, DomainError, MetamorphicPolicy, ProtocolArchetype,
    parse_eip55_address,
};
use serde::de::{IntoDeserializer, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer as _};
use sha2::{Digest, Sha256};

use crate::manifest::{ContractEntry, DeploymentRecipe, DeploymentStatus, ManifestFile};
use crate::verify::{
    DiamondFacetPin, LiveContractObservation, LiveVerificationReceipt, MutableProxyPolicy,
    ProxyKind, ProxyVerificationMode, is_empty_or_zero_codehash, verify_live_contract,
};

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
    /// A manifest entry whose deployment fields contradict each other (design §5.11).
    #[error("manifest entry {id}: {reason}")]
    InconsistentDeployment {
        /// Contract id.
        id: ContractId,
        /// The contradiction.
        reason: DeploymentInconsistency,
    },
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

/// How a manifest entry's `status`, `deployment` and `first_block` contradict each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of contradictions between the deployment fields of design §5.11"
)]
pub enum DeploymentInconsistency {
    /// The CREATE2 recipe deploys to another address than the entry names.
    #[error("its CREATE2 recipe deploys to {predicted}, not {address}")]
    Create2Address {
        /// Where the recipe deploys.
        predicted: Address,
        /// The entry's address.
        address: Address,
    },
    /// A predicted entry must say how its address comes about.
    #[error("it is predicted but names no deployment recipe")]
    PredictedWithoutRecipe,
    /// A predicted entry is a plain contract: its codehash pins everything it runs.
    #[error("it is predicted but is a {0:?} proxy")]
    PredictedProxy(ProxyKind),
    /// A predicted entry has no history yet, so it has no first block to scan from.
    #[error("it is predicted but names a first block")]
    PredictedWithFirstBlock,
    /// A collection cannot start after the block its pin was verified at.
    #[error("its first block {first_block} is after its verification block {verified_at_block}")]
    FirstBlockAfterVerification {
        /// The entry's `first_block`.
        first_block: u64,
        /// The entry's `verified_at_block`.
        verified_at_block: u64,
    },
}

/// A manifest contract's checked CREATE2 recipe (`deployment = { kind = "create2", ... }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Create2Deployment {
    /// The CREATE2 factory (the deterministic deployment proxy).
    pub factory: Address,
    /// The CREATE2 salt.
    pub salt: B256,
    /// `keccak256` of the init code.
    pub initcode_keccak: B256,
}

impl Create2Deployment {
    /// The address the recipe deploys to: `keccak256(0xff ‖ factory ‖ salt ‖ initcode_keccak)[12:]`.
    #[must_use]
    pub fn address(&self) -> Address {
        self.factory.create2(self.salt, self.initcode_keccak)
    }
}

impl fmt::Display for Create2Deployment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "factory {}, salt {}, init code {}",
            self.factory, self.salt, self.initcode_keccak
        )
    }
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

/// Pre-indexed event topic0 (`B256`) and custom error 4-byte selector (`[u8; 4]`) lookup table
/// built once per unique ABI file and shared via [`Arc`] across all [`VerifiedContract`] instances
/// referencing that ABI.
#[derive(Clone, Debug, Default)]
pub struct AbiSelectorIndex {
    events: Vec<AbiEvent>,
    event_ranges: HashMap<B256, Range<usize>>,
    errors: Vec<AbiError>,
    error_by_selector: HashMap<[u8; 4], usize>,
}

impl AbiSelectorIndex {
    /// Builds a pre-indexed selector lookup table from `abi` in a single pass over its events and
    /// errors.
    #[must_use]
    pub fn from_abi(abi: &JsonAbi) -> Self {
        let mut keyed_events: Vec<(B256, AbiEvent)> = abi
            .events()
            .map(|event| (event.selector(), event.clone()))
            .collect();
        keyed_events.sort_by_key(|(topic0, _)| *topic0);

        let mut events = Vec::with_capacity(keyed_events.len());
        let mut event_ranges: HashMap<B256, Range<usize>> = HashMap::new();
        for (topic0, event) in keyed_events {
            let idx = events.len();
            events.push(event);
            let next = events.len();
            event_ranges
                .entry(topic0)
                .and_modify(|r| r.end = next)
                .or_insert(idx..next);
        }

        let mut errors = Vec::new();
        let mut error_by_selector: HashMap<[u8; 4], usize> = HashMap::new();
        for err in abi.errors() {
            let selector = err.selector().0;
            if let HashMapEntry::Vacant(slot) = error_by_selector.entry(selector) {
                let idx = errors.len();
                errors.push(err.clone());
                slot.insert(idx);
            }
        }

        Self {
            events,
            event_ranges,
            errors,
            error_by_selector,
        }
    }

    /// Returns all ABI events whose `keccak256` signature hash matches `topic0` in O(1) time.
    #[must_use]
    pub fn events_for_topic0(&self, topic0: B256) -> &[AbiEvent] {
        let Some(range) = self.event_ranges.get(&topic0) else {
            return &[];
        };
        self.events.get(range.start..range.end).unwrap_or(&[])
    }

    /// Returns the first ABI custom error whose 4-byte selector matches `selector` in O(1) time.
    #[must_use]
    pub fn error_for_selector(&self, selector: [u8; 4]) -> Option<&AbiError> {
        let &idx = self.error_by_selector.get(&selector)?;
        self.errors.get(idx)
    }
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
    /// Optional EIP-1967 beacon contract address (when `proxy_kind == ProxyKind::Eip1967Beacon`).
    pub beacon_address: Option<Address>,
    /// Optional pinned `keccak256` of runtime bytecode at `beacon_address`.
    pub beacon_codehash: Option<B256>,
    /// Block height at which the manifest entry was verified (`0` for ad-hoc refs).
    pub verified_at_block: u64,
    /// Whether the contract is on chain or only predicted (design §5.11).
    pub status: DeploymentStatus,
    /// The CREATE2 recipe that deploys the contract at `address`, when the manifest records one.
    pub deployment: Option<Create2Deployment>,
    /// First block of an ERC-721 collection that holds bound resources (DD-45).
    pub first_block: Option<u64>,
    /// Shared parsed `alloy_json_abi::JsonAbi`.
    pub abi: Arc<JsonAbi>,
    /// Shared pre-indexed event topic0 and custom error selector lookup table for [`Self::abi`].
    pub abi_index: Arc<AbiSelectorIndex>,
}

impl VerifiedContract {
    /// Zero-clone reference to the parsed [`JsonAbi`].
    #[must_use]
    pub fn abi_ref(&self) -> &JsonAbi {
        self.abi.as_ref()
    }

    /// O(1) refcount-bumped handle to the parsed [`JsonAbi`].
    #[must_use]
    pub fn abi_arc(&self) -> Arc<JsonAbi> {
        Arc::clone(&self.abi)
    }

    /// Zero-clone reference to the pre-indexed [`AbiSelectorIndex`].
    #[must_use]
    pub fn abi_index_ref(&self) -> &AbiSelectorIndex {
        self.abi_index.as_ref()
    }

    /// Returns all ABI events matching `topic0` in O(1) time without runtime signature hashing.
    #[must_use]
    pub fn events_for_topic0(&self, topic0: B256) -> &[AbiEvent] {
        self.abi_index.events_for_topic0(topic0)
    }

    /// Returns the first ABI custom error matching 4-byte `selector` in O(1) time.
    #[must_use]
    pub fn error_for_selector(&self, selector: [u8; 4]) -> Option<&AbiError> {
        self.abi_index.error_for_selector(selector)
    }

    /// Verifies the runtime code observed at this plain (non-proxy) contract's address against
    /// its pinned codehash (`FC-02`).
    ///
    /// A [`DeploymentStatus::Predicted`] entry fails closed until its code is there: an empty
    /// account means "not deployed" (`E6101`, design §11.5), and any code must be exactly the
    /// pinned code.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::VerificationFailed`] with [`DiagCode::E6101`] for a predicted
    /// entry without code, [`DiagCode::E3032`] for a proxy entry (whose implementation needs its
    /// own observation), and otherwise the codes of [`verify_live_contract`] (`E3031` for empty
    /// or other code, `E3033`, `E3034`).
    pub fn verify_live_code(
        &self,
        runtime_bytecode: &[u8],
        metamorphic_policy: MetamorphicPolicy,
    ) -> Result<LiveVerificationReceipt, RegistryError> {
        if self.proxy_kind != ProxyKind::None {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: self.address,
                detail: format!(
                    "{} is a {:?} proxy; verify it with its implementation observation",
                    self.id, self.proxy_kind
                ),
            });
        }
        if runtime_bytecode.is_empty() && self.status == DeploymentStatus::Predicted {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E6101,
                address: self.address,
                detail: format!(
                    "{} is predicted and not deployed: no code at its address",
                    self.id
                ),
            });
        }
        verify_live_contract(
            &ProxyVerificationMode::None,
            &LiveContractObservation {
                address: self.address,
                expected_codehash: self.codehash,
                runtime_bytecode,
                observed_implementation: None,
                implementation_runtime_bytecode: None,
                unitroller_slot2_address: None,
                diamond_facets: &[],
            },
            metamorphic_policy,
            MutableProxyPolicy::PinImplementationStrict,
        )
    }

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
            ProxyKind::NativePrecompile => ProxyVerificationMode::native_precompile_at(
                self.address,
            )
            .ok_or_else(|| RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: self.address,
                detail: format!(
                    "manifest native precompile {} is at an address where the node runs no precompile",
                    self.id
                ),
            }),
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
            (ProxyKind::NativePrecompile, ProxyVerificationMode::NativePrecompile { class })
                if class.contains(self.address) =>
            {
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

    /// Validates intermediate EIP-1967 Beacon identity pins against this manifest record (`FC-02`).
    ///
    /// For [`ProxyKind::Eip1967Beacon`], requires BOTH non-zero `expected_beacon_address` and
    /// non-empty `expected_beacon_codehash`, and verifies they agree with `self.beacon_address` /
    /// `self.beacon_codehash` whenever pinned in the manifest.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::VerificationFailed`] with [`DiagCode::E3032`] if required beacon
    /// pins are missing, zero/empty, or contradict manifest metadata.
    pub fn validate_beacon_pin(
        &self,
        expected_beacon_address: Option<Address>,
        expected_beacon_codehash: Option<B256>,
    ) -> Result<(), RegistryError> {
        if self.proxy_kind != ProxyKind::Eip1967Beacon {
            return Ok(());
        }
        let Some(beacon_addr) = expected_beacon_address else {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: self.address,
                detail: format!(
                    "Beacon proxy {} requires pinned beacon_address (FC-02)",
                    self.id
                ),
            });
        };
        if beacon_addr.is_zero() {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: self.address,
                detail: format!("Beacon proxy {} has zero beacon_address", self.id),
            });
        }
        let Some(beacon_hash) = expected_beacon_codehash else {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: self.address,
                detail: format!(
                    "Beacon proxy {} requires pinned beacon_codehash (FC-02)",
                    self.id
                ),
            });
        };
        if is_empty_or_zero_codehash(beacon_hash) {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: self.address,
                detail: format!("Beacon proxy {} has zero or empty beacon_codehash", self.id),
            });
        }
        if let Some(manifest_beacon) = self.beacon_address
            && beacon_addr != manifest_beacon
        {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: self.address,
                detail: format!(
                    "Beacon proxy {} beacon_address {beacon_addr} != manifest {manifest_beacon}",
                    self.id
                ),
            });
        }
        if let Some(manifest_hash) = self.beacon_codehash
            && beacon_hash != manifest_hash
        {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: self.address,
                detail: format!(
                    "Beacon proxy {} beacon_codehash {beacon_hash} != manifest {manifest_hash}",
                    self.id
                ),
            });
        }
        Ok(())
    }
}

/// Maximum number of top-level items accepted in a single JSON ABI array.
const MAX_ABI_ITEMS: usize = 16_384;

type CachedAbiEntry = (B256, Arc<JsonAbi>, Arc<AbiSelectorIndex>, usize);

/// Lazily SHA-256-verified and lazily parsed JSON ABI backing [`ContractRegistry::from_in_memory_lazy`].
///
/// Defers pure-Rust SHA-256 hashing, `serde_json` ABI parsing, and Keccak-256 event/error selector
/// indexing until an ABI is actually requested by compilation, completion, or hover, while still
/// enforcing exact SHA-256, `MAX_ABI_ITEMS`, and `abi_entries` verification fail-closed on first
/// access.
#[derive(Debug)]
struct LazyAbiEntry {
    path: String,
    expected_sha: B256,
    expected_entries: usize,
    raw_json: String,
    abi: OnceLock<Option<Arc<JsonAbi>>>,
    abi_index: OnceLock<Option<Arc<AbiSelectorIndex>>>,
}

impl LazyAbiEntry {
    const fn new(
        path: String,
        expected_sha: B256,
        expected_entries: usize,
        raw_json: String,
    ) -> Self {
        Self {
            path,
            expected_sha,
            expected_entries,
            raw_json,
            abi: OnceLock::new(),
            abi_index: OnceLock::new(),
        }
    }

    fn verify_and_parse_raw(&self) -> Result<JsonAbi, RegistryError> {
        let raw_bytes = self.raw_json.as_bytes();
        let actual_sha = B256::from_slice(&Sha256::digest(raw_bytes));
        if actual_sha != self.expected_sha {
            return Err(RegistryError::AbiHashMismatch {
                path: String::from(self.path.as_str()),
                expected: hex::encode(self.expected_sha.as_slice()),
                actual: hex::encode(actual_sha.as_slice()),
            });
        }
        let (abi_raw, actual_count) = parse_abi_single_pass(raw_bytes)?;
        if actual_count != self.expected_entries {
            return Err(RegistryError::AbiEntryCountMismatch {
                path: String::from(self.path.as_str()),
                expected: self.expected_entries,
                actual: actual_count,
            });
        }
        Ok(abi_raw)
    }

    fn get_abi(&self) -> Option<&Arc<JsonAbi>> {
        self.abi
            .get_or_init(|| self.verify_and_parse_raw().ok().map(Arc::new))
            .as_ref()
    }

    fn verify_abi_arc(&self) -> Result<Arc<JsonAbi>, RegistryError> {
        if let Some(cached) = self.abi.get() {
            return cached.as_ref().map_or_else(
                || self.verify_and_parse_raw().map(Arc::new),
                |abi| Ok(Arc::clone(abi)),
            );
        }
        let parsed = self.verify_and_parse_raw()?;
        let arc = Arc::new(parsed);
        let _ = self.abi.set(Some(Arc::clone(&arc)));
        Ok(arc)
    }

    fn verify_abi_index_arc(&self) -> Result<Arc<AbiSelectorIndex>, RegistryError> {
        if let Some(Some(idx)) = self.abi_index.get() {
            return Ok(Arc::clone(idx));
        }
        let abi = self.verify_abi_arc()?;
        let built = Arc::new(AbiSelectorIndex::from_abi(abi.as_ref()));
        let _ = self.abi_index.set(Some(Arc::clone(&built)));
        Ok(built)
    }
}

#[derive(Clone, Debug)]
enum AbiEntry {
    Eager {
        sha: B256,
        abi: Arc<JsonAbi>,
        abi_index: Arc<AbiSelectorIndex>,
    },
    Lazy(Arc<LazyAbiEntry>),
}

impl AbiEntry {
    fn abi_ref(&self) -> Option<(B256, &JsonAbi)> {
        match self {
            Self::Eager { sha, abi, .. } => Some((*sha, abi.as_ref())),
            Self::Lazy(entry) => entry
                .get_abi()
                .map(|abi| (entry.expected_sha, abi.as_ref())),
        }
    }

    fn abi_arc(&self) -> Option<(B256, Arc<JsonAbi>)> {
        match self {
            Self::Eager { sha, abi, .. } => Some((*sha, Arc::clone(abi))),
            Self::Lazy(entry) => entry
                .get_abi()
                .map(|abi| (entry.expected_sha, Arc::clone(abi))),
        }
    }

    fn resolve_verified(
        &self,
    ) -> Result<(B256, Arc<JsonAbi>, Arc<AbiSelectorIndex>), RegistryError> {
        match self {
            Self::Eager {
                sha,
                abi,
                abi_index,
            } => Ok((*sha, Arc::clone(abi), Arc::clone(abi_index))),
            Self::Lazy(entry) => {
                let abi = entry.verify_abi_arc()?;
                let abi_index = entry.verify_abi_index_arc()?;
                Ok((entry.expected_sha, abi, abi_index))
            }
        }
    }
}

/// In-memory content-addressed contract & ABI registry loaded from `contracts/manifest.toml`.
#[derive(Clone, Debug)]
pub struct ContractRegistry {
    schema_version: String,
    verified_blocks: BTreeMap<ChainId, u64>,
    contracts: Vec<VerifiedContract>,
    contracts_by_id: HashMap<Box<str>, usize>,
    contracts_by_addr: HashMap<(ChainId, Address), usize>,
    contracts_by_abi_path: HashMap<ChainId, HashMap<Box<str>, usize>>,
    abis_by_id: HashMap<String, AbiEntry>,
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
        Self::from_manifest_with_source(manifest, AbiSource::Dir(contracts_dir))
    }

    /// Hydrates and cryptographically verifies a [`ContractRegistry`] completely in memory (sans-IO)
    /// from a `contracts/manifest.json` string and a map of relative ABI paths to raw JSON strings.
    ///
    /// Performs the exact same EIP-55, deployment-recipe, SHA-256, ABI entry-count, and `JsonAbi`
    /// verification as [`Self::load_from_dir`] with zero filesystem access (suitable for `wasm32`).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] on invalid manifest JSON, unsafe relative paths, missing ABI
    /// entries, SHA-256 mismatch, entry-count mismatch, invalid ABI JSON, invalid EIP-55 address,
    /// inconsistent deployment metadata, or duplicate entries.
    pub fn from_in_memory(
        manifest_json: &str,
        abis: &BTreeMap<String, String>,
    ) -> Result<Self, RegistryError> {
        let manifest = ManifestFile::from_json_str(manifest_json)?;
        Self::from_manifest_with_source(&manifest, AbiSource::InMemory(abis))
    }

    /// Hydrates a [`ContractRegistry`] completely in memory (sans-IO) with lazy on-demand ABI
    /// SHA-256 verification and JSON parsing (ideal for browser `wasm32` cold boot).
    ///
    /// Eagerly validates the full manifest (verified blocks, EIP-55 addresses, runtime codehashes,
    /// proxy/beacon pins, CREATE2 deployment recipes, duplicate IDs/addresses, safe relative ABI
    /// paths, expected SHA-256 hex digests, cross-entry ABI pin consistency, and presence of every
    /// referenced ABI key). Individual ABI SHA-256 hashing, `JsonAbi` parsing, `MAX_ABI_ITEMS`,
    /// and `abi_entries` checks run fail-closed on first access via [`Self::abi_ref`],
    /// [`Self::abi_arc`], [`Self::contract_abi_ref`], [`Self::contract_abi_arc`],
    /// [`Self::resolve`], or [`Self::verify_all_abis`].
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] on invalid manifest JSON, unsafe relative paths, missing ABI
    /// entries, conflicting ABI pins for the same path, invalid EIP-55 address, inconsistent
    /// deployment metadata, or duplicate entries.
    pub fn from_in_memory_lazy(
        manifest_json: &str,
        mut abis: BTreeMap<String, String>,
    ) -> Result<Self, RegistryError> {
        let manifest = ManifestFile::from_json_str(manifest_json)?;
        let verified_blocks = parse_verified_blocks(&manifest)?;

        let mut lazy_by_path: HashMap<String, Arc<LazyAbiEntry>> = HashMap::new();
        let mut abis_by_id: HashMap<String, AbiEntry> = HashMap::new();

        for std_entry in &manifest.standards {
            let entry = register_lazy_abi(
                &mut abis,
                &std_entry.abi_path,
                &std_entry.abi_sha256,
                std_entry.abi_entries,
                &mut lazy_by_path,
            )?;
            abis_by_id.insert(
                String::from(std_entry.id.as_str()),
                AbiEntry::Lazy(Arc::clone(&entry)),
            );
            abis_by_id.insert(
                String::from(std_entry.abi_path.as_str()),
                AbiEntry::Lazy(entry),
            );
        }

        let empty_abi = Arc::new(JsonAbi::new());
        let empty_index = Arc::new(AbiSelectorIndex::default());

        let mut contracts = Vec::with_capacity(manifest.contracts.len());
        let mut seen_addrs: HashSet<(ChainId, Address)> =
            HashSet::with_capacity(manifest.contracts.len());
        let mut seen_ids: HashSet<&str> = HashSet::with_capacity(manifest.contracts.len());

        for entry in &manifest.contracts {
            let lazy = register_lazy_abi(
                &mut abis,
                &entry.abi_path,
                &entry.abi_sha256,
                entry.abi_entries,
                &mut lazy_by_path,
            )?;
            let verified = verify_contract_entry_with_abi(
                entry,
                lazy.expected_sha,
                Arc::clone(&empty_abi),
                Arc::clone(&empty_index),
            )?;
            if !abis_by_id.contains_key(entry.abi_path.as_str()) {
                abis_by_id.insert(String::from(entry.abi_path.as_str()), AbiEntry::Lazy(lazy));
            }
            let addr_key = (verified.chain_id, verified.address);
            if !seen_addrs.insert(addr_key) {
                return Err(RegistryError::DuplicateEntry(format!(
                    "{}:{}",
                    verified.chain_id, verified.address
                )));
            }
            if !seen_ids.insert(entry.id.as_str()) {
                return Err(RegistryError::DuplicateEntry(String::from(
                    verified.id.as_str(),
                )));
            }
            contracts.push(verified);
        }

        Ok(Self::finalize_index(
            String::from(manifest.schema_version.as_str()),
            verified_blocks,
            contracts,
            abis_by_id,
        ))
    }

    fn from_manifest_with_source(
        manifest: &ManifestFile,
        source: AbiSource<'_>,
    ) -> Result<Self, RegistryError> {
        let verified_blocks = parse_verified_blocks(manifest)?;

        let mut abis_by_id: HashMap<String, AbiEntry> = HashMap::new();
        let mut abi_cache_by_path: HashMap<String, CachedAbiEntry> = HashMap::new();

        for std_entry in &manifest.standards {
            let (sha, abi, abi_index, _count) = load_and_verify_abi(
                source,
                &std_entry.abi_path,
                &std_entry.abi_sha256,
                std_entry.abi_entries,
                &mut abi_cache_by_path,
            )?;
            abis_by_id.insert(
                String::from(std_entry.id.as_str()),
                AbiEntry::Eager {
                    sha,
                    abi: Arc::clone(&abi),
                    abi_index: Arc::clone(&abi_index),
                },
            );
            abis_by_id.insert(
                String::from(std_entry.abi_path.as_str()),
                AbiEntry::Eager {
                    sha,
                    abi,
                    abi_index,
                },
            );
        }

        let mut contracts = Vec::with_capacity(manifest.contracts.len());
        let mut seen_addrs: HashSet<(ChainId, Address)> =
            HashSet::with_capacity(manifest.contracts.len());
        let mut seen_ids: HashSet<&str> = HashSet::with_capacity(manifest.contracts.len());

        for entry in &manifest.contracts {
            let verified = verify_contract_entry(source, entry, &mut abi_cache_by_path)?;
            if !abis_by_id.contains_key(&entry.abi_path) {
                abis_by_id.insert(
                    String::from(entry.abi_path.as_str()),
                    AbiEntry::Eager {
                        sha: verified.abi_sha256,
                        abi: Arc::clone(&verified.abi),
                        abi_index: Arc::clone(&verified.abi_index),
                    },
                );
            }

            let addr_key = (verified.chain_id, verified.address);
            if !seen_addrs.insert(addr_key) {
                return Err(RegistryError::DuplicateEntry(format!(
                    "{}:{}",
                    verified.chain_id, verified.address
                )));
            }
            if !seen_ids.insert(entry.id.as_str()) {
                return Err(RegistryError::DuplicateEntry(String::from(
                    verified.id.as_str(),
                )));
            }
            contracts.push(verified);
        }

        Ok(Self::finalize_index(
            String::from(manifest.schema_version.as_str()),
            verified_blocks,
            contracts,
            abis_by_id,
        ))
    }

    fn finalize_index(
        schema_version: String,
        verified_blocks: BTreeMap<ChainId, u64>,
        mut contracts: Vec<VerifiedContract>,
        abis_by_id: HashMap<String, AbiEntry>,
    ) -> Self {
        // Preserve exact deterministic ascending `ContractId` order across `iter_contracts()` and
        // `get_by_abi_path()`.
        contracts.sort_by(|a, b| a.id.cmp(&b.id));

        let mut contracts_by_id: HashMap<Box<str>, usize> = HashMap::with_capacity(contracts.len());
        let mut contracts_by_addr: HashMap<(ChainId, Address), usize> =
            HashMap::with_capacity(contracts.len());
        let mut contracts_by_abi_path: HashMap<ChainId, HashMap<Box<str>, usize>> = HashMap::new();

        for (idx, contract) in contracts.iter().enumerate() {
            contracts_by_id.insert(Box::from(contract.id.as_str()), idx);
            contracts_by_addr.insert((contract.chain_id, contract.address), idx);
            let chain_abis = contracts_by_abi_path.entry(contract.chain_id).or_default();
            if !chain_abis.contains_key(contract.abi_path.as_str()) {
                chain_abis.insert(Box::from(contract.abi_path.as_str()), idx);
            }
        }

        Self {
            schema_version,
            verified_blocks,
            contracts,
            contracts_by_id,
            contracts_by_addr,
            contracts_by_abi_path,
            abis_by_id,
        }
    }

    /// Explicitly verifies SHA-256 digests, JSON syntax, and `abi_entries` counts for every ABI
    /// held in this registry (including any lazily loaded ABIs from [`Self::from_in_memory_lazy`]).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if any ABI fails cryptographic SHA-256 or JSON ABI verification.
    pub fn verify_all_abis(&self) -> Result<(), RegistryError> {
        for entry in self.abis_by_id.values() {
            if let AbiEntry::Lazy(lazy) = entry {
                let _ = lazy.verify_abi_arc()?;
            }
        }
        Ok(())
    }

    /// Manifest schema version string (`"1.0.0"`).
    #[must_use]
    pub fn schema_version(&self) -> &str {
        &self.schema_version
    }

    /// Number of loaded verified contracts.
    #[must_use]
    pub const fn contract_count(&self) -> usize {
        self.contracts.len()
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

    /// Looks up a verified contract by its manifest [`ContractId`] in O(1) time.
    #[must_use]
    pub fn get_by_id(&self, id: &ContractId) -> Option<&VerifiedContract> {
        let &idx = self.contracts_by_id.get(id.as_str())?;
        self.contracts.get(idx)
    }

    /// Looks up a verified contract by `(ChainId, Address)` in O(1) time.
    #[must_use]
    pub fn get_by_address(&self, chain_id: ChainId, address: Address) -> Option<&VerifiedContract> {
        let &idx = self.contracts_by_addr.get(&(chain_id, address))?;
        self.contracts.get(idx)
    }

    /// Looks up the first manifest-verified contract (in deterministic `ContractId` order)
    /// matching `(chain_id, abi_path)` in O(1) time without heap allocation.
    #[must_use]
    pub fn get_by_abi_path(&self, chain_id: ChainId, abi_path: &str) -> Option<&VerifiedContract> {
        let &idx = self.contracts_by_abi_path.get(&chain_id)?.get(abi_path)?;
        self.contracts.get(idx)
    }

    /// Borrows a cached verified [`JsonAbi`] by standard ID or relative ABI path without cloning.
    #[must_use]
    pub fn abi_ref(&self, abi_id: &str) -> Option<(B256, &JsonAbi)> {
        self.abis_by_id.get(abi_id).and_then(AbiEntry::abi_ref)
    }

    /// Returns a shared `Arc<JsonAbi>` handle by standard ID or relative ABI path (O(1) refcount
    /// bump, zero deep ABI clone).
    #[must_use]
    pub fn abi_arc(&self, abi_id: &str) -> Option<(B256, Arc<JsonAbi>)> {
        self.abis_by_id.get(abi_id).and_then(AbiEntry::abi_arc)
    }

    /// Borrows the verified [`JsonAbi`] for a manifest-registered contract by [`ContractId`],
    /// transparently hydrating and SHA-256-verifying lazily loaded ABIs on first access.
    #[must_use]
    pub fn contract_abi_ref(&self, id: &ContractId) -> Option<&JsonAbi> {
        let vc = self.get_by_id(id)?;
        self.abis_by_id
            .get(vc.abi_path.as_str())
            .and_then(AbiEntry::abi_ref)
            .map(|(_, abi)| abi)
    }

    /// Returns a shared `Arc<JsonAbi>` handle for a manifest-registered contract by [`ContractId`]
    /// (O(1) refcount bump, zero deep ABI clone), transparently hydrating lazily loaded ABIs.
    #[must_use]
    pub fn contract_abi_arc(&self, id: &ContractId) -> Option<Arc<JsonAbi>> {
        let vc = self.get_by_id(id)?;
        self.abis_by_id
            .get(vc.abi_path.as_str())
            .and_then(AbiEntry::abi_arc)
            .map(|(_, abi)| abi)
    }

    /// Iterates over all loaded verified contracts in deterministic `ContractId` order.
    pub fn iter_contracts(&self) -> impl Iterator<Item = &VerifiedContract> {
        self.contracts.iter()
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
            ContractRef::Id(id) => {
                let mut verified = self
                    .get_by_id(id)
                    .cloned()
                    .ok_or_else(|| RegistryError::NotFound(id.as_str().to_owned()))?;
                if let Some(entry @ AbiEntry::Lazy(_)) =
                    self.abis_by_id.get(verified.abi_path.as_str())
                {
                    let (_, abi, abi_index) = entry.resolve_verified()?;
                    verified.abi = abi;
                    verified.abi_index = abi_index;
                }
                Ok(verified)
            }
            ContractRef::AbiJson {
                chain_id,
                address,
                abi_json,
            } => {
                let _chain = Chain::from_chain_id(chain_id.0)?;
                let (abi, _count) = parse_abi_single_pass(abi_json)?;
                let abi_index = Arc::new(AbiSelectorIndex::from_abi(&abi));
                let abi = Arc::new(abi);
                let sha = B256::from_slice(&Sha256::digest(abi_json));
                let synthetic_id = ContractId::new(format!(
                    "inline_{}_{}",
                    chain_id.0,
                    hex::encode(address.as_slice())
                ))?;
                let manifest_entry = self.get_by_address(*chain_id, *address);
                Ok(build_synthetic_verified(
                    synthetic_id,
                    "inline",
                    *chain_id,
                    *address,
                    String::new(),
                    sha,
                    manifest_entry.map_or(B256::ZERO, |m| m.codehash),
                    abi,
                    abi_index,
                    manifest_entry,
                ))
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
                let (sha, abi, abi_index) = self
                    .abis_by_id
                    .get(abi_id.as_str())
                    .ok_or_else(|| RegistryError::NotFound(abi_id.as_str().to_owned()))?
                    .resolve_verified()?;
                let synthetic_id = ContractId::new(format!(
                    "bytecode_{}_{}",
                    chain_id.0,
                    hex::encode(address.as_slice())
                ))?;
                Ok(build_synthetic_verified(
                    synthetic_id,
                    "bytecode",
                    *chain_id,
                    *address,
                    abi_id.as_str().to_owned(),
                    sha,
                    *codehash,
                    abi,
                    abi_index,
                    manifest_entry,
                ))
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal constructor deduplicating inline/bytecode contract synthesis while preserving manifest proxy constraints"
)]
fn build_synthetic_verified(
    id: ContractId,
    version: &str,
    chain_id: ChainId,
    address: Address,
    abi_path: String,
    abi_sha256: B256,
    codehash: B256,
    abi: Arc<JsonAbi>,
    abi_index: Arc<AbiSelectorIndex>,
    manifest_entry: Option<&VerifiedContract>,
) -> VerifiedContract {
    VerifiedContract {
        id,
        protocol: manifest_entry.map_or_else(|| "custom".to_owned(), |m| m.protocol.clone()),
        version: version.to_owned(),
        tier: manifest_entry.map_or(3, |m| m.tier),
        archetype: manifest_entry.map_or(ProtocolArchetype::ExecutionBatcher, |m| m.archetype),
        chain_id,
        address,
        abi_path,
        abi_sha256,
        codehash,
        proxy_kind: manifest_entry.map_or(ProxyKind::None, |m| m.proxy_kind),
        implementation: manifest_entry.and_then(|m| m.implementation),
        implementation_codehash: manifest_entry.and_then(|m| m.implementation_codehash),
        beacon_address: manifest_entry.and_then(|m| m.beacon_address),
        beacon_codehash: manifest_entry.and_then(|m| m.beacon_codehash),
        verified_at_block: manifest_entry.map_or(0, |m| m.verified_at_block),
        status: manifest_entry.map_or(DeploymentStatus::Deployed, |m| m.status),
        deployment: manifest_entry.and_then(|m| m.deployment),
        first_block: manifest_entry.and_then(|m| m.first_block),
        abi,
        abi_index,
    }
}

struct ParsedManifestProxyPins {
    implementation: Option<Address>,
    implementation_codehash: Option<B256>,
    beacon_address: Option<Address>,
    beacon_codehash: Option<B256>,
}

fn validate_single_impl_manifest_proxy(
    entry: &ContractEntry,
    address: Address,
    implementation: Option<Address>,
    implementation_codehash: Option<B256>,
) -> Result<(), RegistryError> {
    if !matches!(
        entry.proxy_kind,
        ProxyKind::Eip1967
            | ProxyKind::Eip1967Beacon
            | ProxyKind::Eip1167Clone
            | ProxyKind::CompoundUnitroller
            | ProxyKind::CompoundMTokenDelegator
    ) {
        return Ok(());
    }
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
    Ok(())
}

fn parse_manifest_proxy_pins(
    entry: &ContractEntry,
    address: Address,
) -> Result<ParsedManifestProxyPins, RegistryError> {
    let implementation = match &entry.implementation {
        Some(raw) => Some(parse_eip55_address(raw)?),
        None => None,
    };
    let implementation_codehash = match &entry.implementation_codehash {
        Some(raw) => Some(parse_b256_hex("implementation_codehash", raw)?),
        None => None,
    };
    let beacon_address = match &entry.beacon_address {
        Some(raw) => {
            let parsed = parse_eip55_address(raw)?;
            if parsed.is_zero() {
                return Err(RegistryError::VerificationFailed {
                    code: DiagCode::E3032,
                    address,
                    detail: format!("manifest contract {} has zero beacon_address", entry.id),
                });
            }
            Some(parsed)
        }
        None => None,
    };
    let beacon_codehash = match &entry.beacon_codehash {
        Some(raw) => {
            let parsed = parse_b256_hex("beacon_codehash", raw)?;
            if is_empty_or_zero_codehash(parsed) {
                return Err(RegistryError::VerificationFailed {
                    code: DiagCode::E3032,
                    address,
                    detail: format!(
                        "manifest contract {} has zero or empty beacon_codehash",
                        entry.id
                    ),
                });
            }
            Some(parsed)
        }
        None => None,
    };
    if beacon_address.is_some() != beacon_codehash.is_some() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address,
            detail: format!(
                "manifest contract {} must specify BOTH beacon_address and beacon_codehash together",
                entry.id
            ),
        });
    }

    validate_single_impl_manifest_proxy(entry, address, implementation, implementation_codehash)?;

    Ok(ParsedManifestProxyPins {
        implementation,
        implementation_codehash,
        beacon_address,
        beacon_codehash,
    })
}

fn parse_verified_blocks(manifest: &ManifestFile) -> Result<BTreeMap<ChainId, u64>, RegistryError> {
    let mut verified_blocks = BTreeMap::new();
    for (chain_str, &block_num) in &manifest.verified_blocks {
        let id = chain_str
            .parse::<u64>()
            .map_err(|_| DomainError::InvalidIdentifier {
                kind: "verified_blocks_chain_id",
                value: String::from(chain_str.as_str()),
            })?;
        let _chain = Chain::from_chain_id(id)?;
        verified_blocks.insert(ChainId(id), block_num);
    }
    Ok(verified_blocks)
}

fn register_lazy_abi(
    abis: &mut BTreeMap<String, String>,
    rel_path: &str,
    expected_sha256_hex: &str,
    expected_entries: usize,
    cache: &mut HashMap<String, Arc<LazyAbiEntry>>,
) -> Result<Arc<LazyAbiEntry>, RegistryError> {
    validate_relative_abi_path(rel_path)?;
    let expected_sha = parse_b256_hex("abi_sha256", expected_sha256_hex)?;

    if let Some(existing) = cache.get(rel_path) {
        if existing.expected_sha != expected_sha {
            return Err(RegistryError::AbiHashMismatch {
                path: String::from(rel_path),
                expected: hex::encode(expected_sha.as_slice()),
                actual: hex::encode(existing.expected_sha.as_slice()),
            });
        }
        if existing.expected_entries != expected_entries {
            return Err(RegistryError::AbiEntryCountMismatch {
                path: String::from(rel_path),
                expected: expected_entries,
                actual: existing.expected_entries,
            });
        }
        return Ok(Arc::clone(existing));
    }

    let raw_json = abis
        .remove(rel_path)
        .ok_or_else(|| RegistryError::NotFound(String::from(rel_path)))?;
    let entry = Arc::new(LazyAbiEntry::new(
        String::from(rel_path),
        expected_sha,
        expected_entries,
        raw_json,
    ));
    cache.insert(String::from(rel_path), Arc::clone(&entry));
    Ok(entry)
}

#[derive(Clone, Copy)]
enum AbiSource<'a> {
    Dir(&'a Path),
    InMemory(&'a BTreeMap<String, String>),
}

fn verify_contract_entry(
    source: AbiSource<'_>,
    entry: &ContractEntry,
    abi_cache: &mut HashMap<String, CachedAbiEntry>,
) -> Result<VerifiedContract, RegistryError> {
    let (abi_sha256, abi_arc, abi_index, _count) = load_and_verify_abi(
        source,
        &entry.abi_path,
        &entry.abi_sha256,
        entry.abi_entries,
        abi_cache,
    )?;
    verify_contract_entry_with_abi(entry, abi_sha256, abi_arc, abi_index)
}

fn verify_contract_entry_with_abi(
    entry: &ContractEntry,
    abi_sha256: B256,
    abi_arc: Arc<JsonAbi>,
    abi_index: Arc<AbiSelectorIndex>,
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
    let pins = parse_manifest_proxy_pins(entry, address)?;
    let deployment = entry
        .deployment
        .as_ref()
        .map(parse_deployment_recipe)
        .transpose()?;
    if let Err(reason) = deployment_consistency(entry, address, deployment) {
        return Err(RegistryError::InconsistentDeployment { id, reason });
    }

    Ok(VerifiedContract {
        id,
        protocol: String::from(entry.protocol.as_str()),
        version: String::from(entry.version.as_str()),
        tier: entry.tier,
        archetype,
        chain_id: ChainId(entry.chain_id),
        address,
        abi_path: String::from(entry.abi_path.as_str()),
        abi_sha256,
        codehash,
        proxy_kind: entry.proxy_kind,
        implementation: pins.implementation,
        implementation_codehash: pins.implementation_codehash,
        beacon_address: pins.beacon_address,
        beacon_codehash: pins.beacon_codehash,
        verified_at_block: entry.verified_at_block,
        status: entry.status,
        deployment,
        first_block: entry.first_block,
        abi: abi_arc,
        abi_index,
    })
}

/// Checks an entry's parsed CREATE2 recipe against its address, status, proxy kind and first
/// block (design §5.11).
fn deployment_consistency(
    entry: &ContractEntry,
    address: Address,
    deployment: Option<Create2Deployment>,
) -> Result<(), DeploymentInconsistency> {
    if let Some(recipe) = deployment {
        let predicted = recipe.address();
        if predicted != address {
            return Err(DeploymentInconsistency::Create2Address { predicted, address });
        }
    }
    match entry.status {
        DeploymentStatus::Predicted => predicted_consistency(entry, deployment),
        DeploymentStatus::Deployed => match entry.first_block {
            Some(first_block) if first_block > entry.verified_at_block => {
                Err(DeploymentInconsistency::FirstBlockAfterVerification {
                    first_block,
                    verified_at_block: entry.verified_at_block,
                })
            }
            _ => Ok(()),
        },
    }
}

/// A predicted entry says how its address comes about, is a plain contract and has no history.
fn predicted_consistency(
    entry: &ContractEntry,
    deployment: Option<Create2Deployment>,
) -> Result<(), DeploymentInconsistency> {
    if deployment.is_none() {
        return Err(DeploymentInconsistency::PredictedWithoutRecipe);
    }
    if entry.proxy_kind != ProxyKind::None {
        return Err(DeploymentInconsistency::PredictedProxy(entry.proxy_kind));
    }
    if entry.first_block.is_some() {
        return Err(DeploymentInconsistency::PredictedWithFirstBlock);
    }
    Ok(())
}

fn parse_deployment_recipe(recipe: &DeploymentRecipe) -> Result<Create2Deployment, RegistryError> {
    match recipe {
        DeploymentRecipe::Create2 {
            factory,
            salt,
            initcode_keccak,
        } => Ok(Create2Deployment {
            factory: parse_eip55_address(factory)?,
            salt: parse_b256_hex("deployment.salt", salt)?,
            initcode_keccak: parse_nonzero_b256_hex("deployment.initcode_keccak", initcode_keccak)?,
        }),
    }
}

struct CountingAbiVisitor;

impl<'de> Visitor<'de> for CountingAbiVisitor {
    type Value = (JsonAbi, usize);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a valid JSON ABI sequence")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut abi = JsonAbi::new();
        let mut count: usize = 0;
        while let Some(item) = seq.next_element::<AbiItem<'static>>()? {
            count = count
                .checked_add(1)
                .ok_or_else(|| serde::de::Error::custom("JSON ABI item count overflow"))?;
            if count > MAX_ABI_ITEMS {
                return Err(serde::de::Error::custom(format!(
                    "JSON ABI exceeds maximum allowed item count ({MAX_ABI_ITEMS})"
                )));
            }
            match item {
                AbiItem::Constructor(c) => {
                    if abi.constructor.is_some() {
                        return Err(serde::de::Error::duplicate_field("constructor"));
                    }
                    abi.constructor = Some(c.into_owned());
                }
                AbiItem::Fallback(f) => {
                    if abi.fallback.is_some() {
                        return Err(serde::de::Error::duplicate_field("fallback"));
                    }
                    abi.fallback = Some(f.into_owned());
                }
                AbiItem::Receive(r) => {
                    if abi.receive.is_some() {
                        return Err(serde::de::Error::duplicate_field("receive"));
                    }
                    abi.receive = Some(r.into_owned());
                }
                AbiItem::Function(f) => {
                    let f = f.into_owned();
                    if let Some(bucket) = abi.functions.get_mut(f.name.as_str()) {
                        bucket.push(f);
                    } else {
                        let key = String::from(f.name.as_str());
                        abi.functions.insert(key, vec![f]);
                    }
                }
                AbiItem::Event(e) => {
                    let e = e.into_owned();
                    if let Some(bucket) = abi.events.get_mut(e.name.as_str()) {
                        bucket.push(e);
                    } else {
                        let key = String::from(e.name.as_str());
                        abi.events.insert(key, vec![e]);
                    }
                }
                AbiItem::Error(e) => {
                    let e = e.into_owned();
                    if let Some(bucket) = abi.errors.get_mut(e.name.as_str()) {
                        bucket.push(e);
                    } else {
                        let key = String::from(e.name.as_str());
                        abi.errors.insert(key, vec![e]);
                    }
                }
            }
        }
        Ok((abi, count))
    }
}

fn parse_abi_single_pass(raw_bytes: &[u8]) -> Result<(JsonAbi, usize), serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(raw_bytes);
    let parsed = de.deserialize_seq(CountingAbiVisitor)?;
    de.end()?;
    Ok(parsed)
}

fn load_and_verify_abi(
    source: AbiSource<'_>,
    rel_path: &str,
    expected_sha256_hex: &str,
    expected_entries: usize,
    cache: &mut HashMap<String, CachedAbiEntry>,
) -> Result<CachedAbiEntry, RegistryError> {
    let expected_sha = parse_b256_hex("abi_sha256", expected_sha256_hex)?;

    if let Some((cached_sha, cached_abi, cached_index, cached_count)) = cache.get(rel_path) {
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
        return Ok((
            *cached_sha,
            Arc::clone(cached_abi),
            Arc::clone(cached_index),
            *cached_count,
        ));
    }

    let raw_bytes_owned: Vec<u8>;
    let raw_bytes: &[u8] = match source {
        AbiSource::Dir(contracts_dir) => {
            let safe_path = safe_join_relative(contracts_dir, rel_path)?;
            let meta = match fs::symlink_metadata(&safe_path) {
                Ok(m) => m,
                Err(err) => {
                    return Err(RegistryError::Io {
                        path: safe_path,
                        source: err,
                    });
                }
            };
            if meta.file_type().is_symlink() {
                return Err(RegistryError::UnsafePath(rel_path.to_owned()));
            }
            raw_bytes_owned = fs::read(&safe_path).map_err(|err| RegistryError::Io {
                path: safe_path,
                source: err,
            })?;
            &raw_bytes_owned
        }
        AbiSource::InMemory(abis) => {
            validate_relative_abi_path(rel_path)?;
            let raw_str = abis
                .get(rel_path)
                .ok_or_else(|| RegistryError::NotFound(String::from(rel_path)))?;
            raw_str.as_bytes()
        }
    };
    let actual_sha = B256::from_slice(&Sha256::digest(raw_bytes));
    if actual_sha != expected_sha {
        return Err(RegistryError::AbiHashMismatch {
            path: rel_path.to_owned(),
            expected: hex::encode(expected_sha.as_slice()),
            actual: hex::encode(actual_sha.as_slice()),
        });
    }

    // Parse and count top-level JSON ABI entries in a single streaming `serde_json` pass while
    // enforcing `MAX_ABI_ITEMS`.
    let (abi_raw, actual_count) = parse_abi_single_pass(raw_bytes)?;
    if actual_count != expected_entries {
        return Err(RegistryError::AbiEntryCountMismatch {
            path: rel_path.to_owned(),
            expected: expected_entries,
            actual: actual_count,
        });
    }
    let abi_index = Arc::new(AbiSelectorIndex::from_abi(&abi_raw));
    let abi = Arc::new(abi_raw);

    cache.insert(
        rel_path.to_owned(),
        (
            actual_sha,
            Arc::clone(&abi),
            Arc::clone(&abi_index),
            actual_count,
        ),
    );
    Ok((actual_sha, abi, abi_index, actual_count))
}

fn validate_relative_abi_path(rel: &str) -> Result<&Path, RegistryError> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() || rel.is_empty() {
        return Err(RegistryError::UnsafePath(String::from(rel)));
    }
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(RegistryError::UnsafePath(String::from(rel)));
            }
        }
    }
    Ok(rel_path)
}

fn safe_join_relative(base: &Path, rel: &str) -> Result<PathBuf, RegistryError> {
    let rel_path = validate_relative_abi_path(rel)?;
    Ok(base.join(rel_path))
}

fn parse_b256_hex(field: &'static str, raw: &str) -> Result<B256, RegistryError> {
    decode_b256_hex(raw).ok_or_else(|| invalid_digest(field, raw))
}

/// A digest that is neither zero nor the hash of empty input (an init-code hash).
fn parse_nonzero_b256_hex(field: &'static str, raw: &str) -> Result<B256, RegistryError> {
    decode_b256_hex(raw)
        .filter(|digest| !is_empty_or_zero_codehash(*digest))
        .ok_or_else(|| invalid_digest(field, raw))
}

fn decode_b256_hex(raw: &str) -> Option<B256> {
    let stripped = raw.strip_prefix("0x").unwrap_or(raw);
    let mut out = [0u8; 32];
    hex::decode_to_slice(stripped, &mut out).ok()?;
    Some(B256::from(out))
}

fn invalid_digest(field: &'static str, raw: &str) -> RegistryError {
    RegistryError::InvalidDigest {
        field,
        value: raw.to_owned(),
    }
}

fn parse_archetype(raw: &str) -> Result<ProtocolArchetype, RegistryError> {
    let deserializer: serde::de::value::StrDeserializer<'_, serde::de::value::Error> =
        raw.into_deserializer();
    ProtocolArchetype::deserialize(deserializer)
        .map_err(|_| RegistryError::Domain(DomainError::UnknownArchetype(raw.to_owned())))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{address, b256, keccak256};

    use super::*;

    const FACTORY: Address = address!("4e59b44847b379578588920cA78FbF26c0B4956C");
    const SALT: B256 = b256!("1c9fbe69ebaa879b701c4d9cd74f2a14784e251ef8d9e642849a91e44faa3b0e");

    /// Runtime code of a synthetic first-party contract, and its creation code: a copy-and-return
    /// stub (`PUSH1 6 DUP1 PUSH1 12 PUSH0 CODECOPY PUSH0 RETURN`, padded) in front of it.
    const RUNTIME: [u8; 6] = [0x60, 0x2a, 0x60, 0x00, 0x52, 0x00];
    const INITCODE: [u8; 18] = [
        0x60, 0x06, 0x80, 0x60, 0x0c, 0x5f, 0x39, 0x5f, 0xf3, 0xfe, 0xfe, 0xfe, 0x60, 0x2a, 0x60,
        0x00, 0x52, 0x00,
    ];

    fn contracts_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts")
    }

    fn predicted_address() -> Address {
        FACTORY.create2(SALT, keccak256(INITCODE))
    }

    /// A manifest holding one predicted CREATE2 entry for the synthetic contract, with `extra`
    /// lines appended to the entry.
    fn manifest_toml(address: Address, extra: &str) -> String {
        format!(
            r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"
standards = []

[verified_blocks]
"8453" = 64184800

[[contracts]]
id = "synthetic_guard_base"
protocol = "hpm"
version = "1"
tier = 1
archetype = "PostConditionGuard"
chain_id = 8453
chain_name = "base"
address = "{address}"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "fe2b039dbbc74093efa0b46b7d1d9826e4db2ba0a3c9f1645b63db218ae16d4a"
abi_entries = 11
abi_source = "first-party:test"
codehash = "{codehash}"
proxy_kind = "None"
verified_at_block = 64184800
verified_rpc = "https://mainnet.base.org"
source_repo = "test/test"
{extra}
"#,
            address = address.to_checksum(None),
            codehash = keccak256(RUNTIME),
        )
    }

    fn create2_recipe() -> String {
        format!(
            r#"deployment = {{ kind = "create2", factory = "{FACTORY}", salt = "{SALT}", initcode_keccak = "{initcode}" }}"#,
            initcode = keccak256(INITCODE),
        )
    }

    fn predicted_entry() -> String {
        format!("status = \"predicted\"\n{}", create2_recipe())
    }

    fn load(toml_src: &str) -> Result<ContractRegistry, RegistryError> {
        let manifest = ManifestFile::from_toml_str(toml_src)?;
        ContractRegistry::from_manifest(&contracts_dir(), &manifest)
    }

    fn synthetic(registry: &ContractRegistry) -> &VerifiedContract {
        registry
            .get_by_id(&ContractId::new("synthetic_guard_base").unwrap())
            .unwrap()
    }

    fn inconsistency(err: &RegistryError) -> Option<DeploymentInconsistency> {
        match err {
            RegistryError::InconsistentDeployment { reason, .. } => Some(*reason),
            _ => None,
        }
    }

    #[test]
    fn deployment_parses_into_a_checked_create2_recipe() {
        let registry = load(&manifest_toml(predicted_address(), &predicted_entry())).unwrap();
        let entry = synthetic(&registry);
        assert_eq!(entry.status, DeploymentStatus::Predicted);
        let recipe = entry.deployment.unwrap();
        assert_eq!(recipe.factory, FACTORY);
        assert_eq!(recipe.salt, SALT);
        assert_eq!(recipe.initcode_keccak, keccak256(INITCODE));
        assert_eq!(
            recipe.address(),
            entry.address,
            "the recipe deploys to the entry"
        );
        assert_eq!(entry.first_block, None);
    }

    #[test]
    fn deployment_status_defaults_to_deployed_and_round_trips() {
        let manifest =
            ManifestFile::from_toml_str(&manifest_toml(predicted_address(), "")).unwrap();
        let entry = manifest.contracts.first().unwrap();
        assert_eq!(entry.status, DeploymentStatus::Deployed);
        assert_eq!(entry.deployment, None);
        let json = serde_json::to_string(entry).unwrap();
        assert!(
            !json.contains("status")
                && !json.contains("deployment")
                && !json.contains("first_block"),
            "unstated fields stay unstated: {json}"
        );

        let predicted =
            ManifestFile::from_toml_str(&manifest_toml(predicted_address(), &predicted_entry()))
                .unwrap();
        let json = serde_json::to_string(&predicted).unwrap();
        assert!(json.contains(r#""status":"predicted""#), "{json}");
        assert!(
            json.contains(r#""deployment":{"kind":"create2","#),
            "{json}"
        );
        assert_eq!(ManifestFile::from_json_str(&json).unwrap(), predicted);
    }

    #[test]
    fn deployment_refuses_unknown_kinds_fields_and_statuses() {
        let unknown_kind = manifest_toml(
            predicted_address(),
            &create2_recipe().replace("\"create2\"", "\"create3\""),
        );
        assert!(ManifestFile::from_toml_str(&unknown_kind).is_err());
        let unknown_field = manifest_toml(
            predicted_address(),
            &create2_recipe().replace(" }", ", nonce = 1 }"),
        );
        assert!(ManifestFile::from_toml_str(&unknown_field).is_err());
        let unknown_status = manifest_toml(predicted_address(), "status = \"pending\"");
        assert!(ManifestFile::from_toml_str(&unknown_status).is_err());
    }

    #[test]
    fn deployment_recipe_must_deploy_to_the_entry_address() {
        let elsewhere = address!("1111111111111111111111111111111111111111");
        let reason =
            inconsistency(&load(&manifest_toml(elsewhere, &predicted_entry())).unwrap_err());
        assert_eq!(
            reason,
            Some(DeploymentInconsistency::Create2Address {
                predicted: predicted_address(),
                address: elsewhere,
            })
        );
    }

    #[test]
    fn deployment_refuses_an_empty_init_code_hash() {
        let empty = create2_recipe().replace(
            &keccak256(INITCODE).to_string(),
            &alloy_primitives::KECCAK256_EMPTY.to_string(),
        );
        assert!(matches!(
            load(&manifest_toml(predicted_address(), &empty)),
            Err(RegistryError::InvalidDigest {
                field: "deployment.initcode_keccak",
                ..
            })
        ));
    }

    #[test]
    fn deployment_predicted_entries_need_a_recipe_and_no_proxy() {
        let bare = manifest_toml(predicted_address(), "status = \"predicted\"");
        assert_eq!(
            inconsistency(&load(&bare).unwrap_err()),
            Some(DeploymentInconsistency::PredictedWithoutRecipe)
        );

        let proxied = manifest_toml(predicted_address(), &predicted_entry()).replace(
            "proxy_kind = \"None\"",
            &format!(
                "proxy_kind = \"Eip1967\"\nimplementation = \"{}\"\nimplementation_codehash = \"{}\"",
                FACTORY,
                keccak256(RUNTIME)
            ),
        );
        assert_eq!(
            inconsistency(&load(&proxied).unwrap_err()),
            Some(DeploymentInconsistency::PredictedProxy(ProxyKind::Eip1967))
        );
    }

    #[test]
    fn deployment_first_block_cannot_follow_the_verification_block() {
        let first_block = |block: u64| {
            load(&manifest_toml(
                predicted_address(),
                &format!("first_block = {block}"),
            ))
        };
        assert_eq!(
            synthetic(&first_block(64_184_800).unwrap()).first_block,
            Some(64_184_800)
        );
        assert_eq!(
            inconsistency(&first_block(64_184_801).unwrap_err()),
            Some(DeploymentInconsistency::FirstBlockAfterVerification {
                first_block: 64_184_801,
                verified_at_block: 64_184_800,
            })
        );
        let predicted = manifest_toml(
            predicted_address(),
            &format!("{}\nfirst_block = 64184800", predicted_entry()),
        );
        assert_eq!(
            inconsistency(&load(&predicted).unwrap_err()),
            Some(DeploymentInconsistency::PredictedWithFirstBlock),
            "a predicted entry has no first block, not even one before its verification block"
        );
    }

    #[test]
    fn deployment_inconsistency_names_the_entry_and_the_recipe() {
        let elsewhere = Address::repeat_byte(0x11);
        let err = load(&manifest_toml(elsewhere, &predicted_entry())).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "manifest entry synthetic_guard_base: its CREATE2 recipe deploys to {}, not {elsewhere}",
                predicted_address()
            )
        );
        let recipe = Create2Deployment {
            factory: FACTORY,
            salt: SALT,
            initcode_keccak: keccak256(INITCODE),
        };
        assert_eq!(
            recipe.to_string(),
            format!(
                "factory {FACTORY}, salt {SALT}, init code {}",
                keccak256(INITCODE)
            )
        );
    }

    #[test]
    fn predicted_entry_fails_closed_without_code() {
        let registry = load(&manifest_toml(predicted_address(), &predicted_entry())).unwrap();
        let err = synthetic(&registry)
            .verify_live_code(&[], MetamorphicPolicy::RejectSelfDestruct)
            .unwrap_err();
        assert!(
            matches!(
                err,
                RegistryError::VerificationFailed {
                    code: DiagCode::E6101,
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn predicted_entry_passes_with_the_pinned_code_only() {
        let registry = load(&manifest_toml(predicted_address(), &predicted_entry())).unwrap();
        let entry = synthetic(&registry);
        let receipt = entry
            .verify_live_code(&RUNTIME, MetamorphicPolicy::RejectSelfDestruct)
            .unwrap();
        assert_eq!(receipt.verified_codehash, keccak256(RUNTIME));
        assert!(matches!(
            entry.verify_live_code(&[0x60, 0x00, 0x00], MetamorphicPolicy::RejectSelfDestruct),
            Err(RegistryError::VerificationFailed {
                code: DiagCode::E3031,
                ..
            })
        ));
    }

    #[test]
    fn deployed_entry_without_code_is_a_codehash_failure() {
        let registry = load(&manifest_toml(predicted_address(), "")).unwrap();
        assert!(matches!(
            synthetic(&registry).verify_live_code(&[], MetamorphicPolicy::RejectSelfDestruct),
            Err(RegistryError::VerificationFailed {
                code: DiagCode::E3031,
                ..
            })
        ));
    }

    #[test]
    fn workspace_guard_entries_are_predicted_create2_pins() {
        let registry = ContractRegistry::load_from_dir(&contracts_dir()).unwrap();
        let guards: Vec<&VerifiedContract> = registry
            .iter_contracts()
            .filter(|c| c.archetype == ProtocolArchetype::PostConditionGuard)
            .collect();
        let chains: Vec<ChainId> = guards.iter().map(|c| c.chain_id).collect();
        assert_eq!(
            chains,
            vec![ChainId(8453), ChainId(1)],
            "one guard on Base and Ethereum"
        );
        for guard in guards {
            assert_eq!(guard.status, DeploymentStatus::Predicted, "{}", guard.id);
            let recipe = guard.deployment.unwrap();
            assert_eq!(recipe.address(), guard.address, "{}", guard.id);
            let factory = registry
                .get_by_address(guard.chain_id, recipe.factory)
                .unwrap();
            assert_eq!(factory.archetype, ProtocolArchetype::DeterministicDeployer);
            assert_eq!(factory.status, DeploymentStatus::Deployed);
        }
    }

    #[test]
    fn from_in_memory_matches_load_from_dir_on_full_workspace_manifest() {
        let dir = contracts_dir();
        let disk_registry = ContractRegistry::load_from_dir(&dir).unwrap();
        let manifest_json = fs::read_to_string(dir.join("manifest.json")).unwrap();
        let manifest = ManifestFile::from_json_str(&manifest_json).unwrap();

        let mut abis: BTreeMap<String, String> = BTreeMap::new();
        for std_entry in &manifest.standards {
            let raw = fs::read_to_string(dir.join(&std_entry.abi_path)).unwrap();
            abis.insert(std_entry.abi_path.clone(), raw);
        }
        for contract in &manifest.contracts {
            abis.entry(contract.abi_path.clone())
                .or_insert_with(|| fs::read_to_string(dir.join(&contract.abi_path)).unwrap());
        }

        let mem_registry = ContractRegistry::from_in_memory(&manifest_json, &abis).unwrap();
        assert_eq!(
            mem_registry.contract_count(),
            disk_registry.contract_count(),
            "in-memory contract count must match disk loader"
        );
        assert_eq!(
            mem_registry.abi_count(),
            disk_registry.abi_count(),
            "in-memory ABI count must match disk loader"
        );
        assert_eq!(
            mem_registry.schema_version(),
            disk_registry.schema_version()
        );
        assert_eq!(
            mem_registry.verified_blocks(),
            disk_registry.verified_blocks()
        );

        let weth_base = mem_registry
            .get_by_id(&ContractId::new("weth_base").unwrap())
            .expect("weth_base present");
        let weth_disk = disk_registry
            .get_by_id(&ContractId::new("weth_base").unwrap())
            .expect("weth_base present on disk");
        assert_eq!(weth_base.address, weth_disk.address);
        assert_eq!(weth_base.abi_sha256, weth_disk.abi_sha256);
        assert_eq!(weth_base.abi.functions.len(), weth_disk.abi.functions.len());
    }

    #[test]
    fn from_in_memory_rejects_tampered_sha256_missing_abi_and_unsafe_paths() {
        let dir = contracts_dir();
        let manifest =
            ManifestFile::from_toml_str(&manifest_toml(predicted_address(), "")).unwrap();
        let manifest_json = serde_json::to_string(&manifest).unwrap();
        let erc20_path = "abis/standards/ERC20.json";
        let erc20_raw = fs::read_to_string(dir.join(erc20_path)).unwrap();

        // Missing ABI -> NotFound
        let empty: BTreeMap<String, String> = BTreeMap::new();
        assert!(matches!(
            ContractRegistry::from_in_memory(&manifest_json, &empty),
            Err(RegistryError::NotFound(p)) if p == erc20_path
        ));

        // Tampered ABI -> AbiHashMismatch
        let mut tampered: BTreeMap<String, String> = BTreeMap::new();
        tampered.insert(erc20_path.to_owned(), format!("{erc20_raw} "));
        assert!(matches!(
            ContractRegistry::from_in_memory(&manifest_json, &tampered),
            Err(RegistryError::AbiHashMismatch { .. })
        ));

        // Path traversal in manifest -> UnsafePath
        let bad_manifest_json = manifest_json.replace(erc20_path, "../abis/standards/ERC20.json");
        let mut bad_abis: BTreeMap<String, String> = BTreeMap::new();
        bad_abis.insert("../abis/standards/ERC20.json".to_owned(), erc20_raw);
        assert!(matches!(
            ContractRegistry::from_in_memory(&bad_manifest_json, &bad_abis),
            Err(RegistryError::UnsafePath(_))
        ));
    }

    #[test]
    fn abi_selector_index_resolves_colliding_events_and_custom_errors() {
        let raw_abi = br#"[
            {"type":"event","name":"Transfer","anonymous":false,"inputs":[
                {"name":"from","type":"address","indexed":true},
                {"name":"to","type":"address","indexed":true},
                {"name":"value","type":"uint256","indexed":false}
            ]},
            {"type":"event","name":"Transfer","anonymous":false,"inputs":[
                {"name":"from","type":"address","indexed":true},
                {"name":"to","type":"address","indexed":true},
                {"name":"tokenId","type":"uint256","indexed":true}
            ]},
            {"type":"event","name":"Approval","anonymous":false,"inputs":[
                {"name":"owner","type":"address","indexed":true},
                {"name":"spender","type":"address","indexed":true},
                {"name":"value","type":"uint256","indexed":false}
            ]},
            {"type":"error","name":"InsufficientBalance","inputs":[
                {"name":"available","type":"uint256"},
                {"name":"required","type":"uint256"}
            ]},
            {"type":"error","name":"Unauthorized","inputs":[]}
        ]"#;

        let (abi, count) = parse_abi_single_pass(raw_abi).expect("valid ABI");
        assert_eq!(count, 5);
        assert_eq!(abi.len(), 5);

        let index = AbiSelectorIndex::from_abi(&abi);
        let transfer_topic = keccak256(b"Transfer(address,address,uint256)");
        let approval_topic = keccak256(b"Approval(address,address,uint256)");

        let transfers = index.events_for_topic0(transfer_topic);
        assert_eq!(
            transfers.len(),
            2,
            "both ERC-20 and ERC-721 Transfer events indexed"
        );
        assert!(
            transfers
                .first()
                .and_then(|e| e.inputs.get(2))
                .is_some_and(|p| !p.indexed)
        );
        assert!(
            transfers
                .get(1)
                .and_then(|e| e.inputs.get(2))
                .is_some_and(|p| p.indexed)
        );

        let approvals = index.events_for_topic0(approval_topic);
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals.first().map(|e| e.name.as_str()), Some("Approval"));
        assert_eq!(index.events_for_topic0(B256::ZERO), []);

        let insuff_hash = keccak256(b"InsufficientBalance(uint256,uint256)");
        let insuff_sel: [u8; 4] = insuff_hash
            .as_slice()
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .expect("4-byte selector");
        assert_eq!(
            index
                .error_for_selector(insuff_sel)
                .map(|e| e.name.as_str()),
            Some("InsufficientBalance")
        );
        assert!(index.error_for_selector([0xde, 0xad, 0xbe, 0xef]).is_none());
    }

    #[test]
    fn registry_get_by_abi_path_matches_first_contract_id_and_shares_abi_arcs() {
        let registry = ContractRegistry::load_from_dir(&contracts_dir()).unwrap();

        // Check O(1) `get_by_abi_path` parity against linear scan in `iter_contracts()` order.
        for contract in registry.iter_contracts() {
            let expected = registry
                .iter_contracts()
                .find(|c| c.chain_id == contract.chain_id && c.abi_path == contract.abi_path)
                .expect("contract exists");
            let actual = registry
                .get_by_abi_path(contract.chain_id, &contract.abi_path)
                .expect("abi_path indexed");
            assert_eq!(actual.id, expected.id);
            assert_eq!(actual.address, expected.address);
        }
        assert!(
            registry
                .get_by_abi_path(ChainId(1), "abis/does/not/exist.json")
                .is_none()
        );

        // Two contracts sharing the same ABI file share identical Arc<JsonAbi> and Arc<AbiSelectorIndex>.
        let erc20_contracts: Vec<&VerifiedContract> = registry
            .iter_contracts()
            .filter(|c| c.abi_path == "abis/standards/ERC20.json")
            .collect();
        assert!(
            erc20_contracts.len() >= 2,
            "expected multiple ERC20 contracts"
        );
        let first = erc20_contracts.first().expect("first");
        let second = erc20_contracts.get(1).expect("second");
        assert!(Arc::ptr_eq(&first.abi, &second.abi));
        assert!(Arc::ptr_eq(&first.abi_index, &second.abi_index));
    }

    #[test]
    fn single_pass_abi_parser_rejects_duplicate_constructor_trailing_garbage_and_count_mismatch() {
        let dup_ctor = br#"[{"type":"constructor","inputs":[],"stateMutability":"nonpayable"},{"type":"constructor","inputs":[],"stateMutability":"nonpayable"}]"#;
        assert!(parse_abi_single_pass(dup_ctor).is_err());

        let trailing = b"[] trailing";
        assert!(parse_abi_single_pass(trailing).is_err());

        // Entry count mismatch in manifest fails closed with AbiEntryCountMismatch.
        let wrong_count =
            manifest_toml(predicted_address(), "").replace("abi_entries = 11", "abi_entries = 10");
        assert!(matches!(
            load(&wrong_count),
            Err(RegistryError::AbiEntryCountMismatch {
                expected: 10,
                actual: 11,
                ..
            })
        ));
    }

    #[test]
    fn from_in_memory_lazy_matches_load_from_dir_and_verifies_every_abi() {
        let dir = contracts_dir();
        let disk_registry = ContractRegistry::load_from_dir(&dir).unwrap();
        let manifest_json = fs::read_to_string(dir.join("manifest.json")).unwrap();
        let manifest = ManifestFile::from_json_str(&manifest_json).unwrap();

        let mut abis: BTreeMap<String, String> = BTreeMap::new();
        for std_entry in &manifest.standards {
            let raw = fs::read_to_string(dir.join(&std_entry.abi_path)).unwrap();
            abis.insert(std_entry.abi_path.clone(), raw);
        }
        for contract in &manifest.contracts {
            abis.entry(contract.abi_path.clone())
                .or_insert_with(|| fs::read_to_string(dir.join(&contract.abi_path)).unwrap());
        }

        let lazy_registry = ContractRegistry::from_in_memory_lazy(&manifest_json, abis).unwrap();
        assert_eq!(
            lazy_registry.contract_count(),
            disk_registry.contract_count()
        );
        assert_eq!(lazy_registry.abi_count(), disk_registry.abi_count());
        assert_eq!(
            lazy_registry.schema_version(),
            disk_registry.schema_version()
        );
        assert_eq!(
            lazy_registry.verified_blocks(),
            disk_registry.verified_blocks()
        );

        let weth_id = ContractId::new("weth_base").unwrap();
        let lazy_weth_abi = lazy_registry
            .contract_abi_ref(&weth_id)
            .expect("lazy weth_base ABI hydrates on demand");
        let disk_weth_abi = disk_registry.contract_abi_ref(&weth_id).unwrap();
        assert_eq!(lazy_weth_abi, disk_weth_abi);

        let lazy_arc = lazy_registry.contract_abi_arc(&weth_id).unwrap();
        let (_, by_path_arc) = lazy_registry
            .abi_arc(lazy_registry.get_by_id(&weth_id).unwrap().abi_path.as_str())
            .unwrap();
        assert!(
            Arc::ptr_eq(&lazy_arc, &by_path_arc),
            "lazy ABI OnceLock must share a single Arc<JsonAbi> per path"
        );

        let resolved = lazy_registry
            .resolve(&ContractRef::Id(weth_id.clone()))
            .expect("resolve hydrates lazy VerifiedContract");
        assert_eq!(resolved.abi.as_ref(), disk_weth_abi);

        let (erc20_sha_disk, erc20_abi_disk) = disk_registry.abi_ref("erc20").unwrap();
        let (erc20_sha_lazy, erc20_abi_lazy) = lazy_registry.abi_ref("erc20").unwrap();
        assert_eq!(erc20_sha_lazy, erc20_sha_disk);
        assert_eq!(erc20_abi_lazy, erc20_abi_disk);

        // Explicitly verify all remaining lazily held ABIs in the workspace manifest.
        lazy_registry
            .verify_all_abis()
            .expect("every workspace ABI verifies cleanly in lazy mode");
    }

    #[test]
    fn from_in_memory_lazy_rejects_tampered_sha256_wrong_entry_count_missing_abi_and_unsafe_paths()
    {
        let dir = contracts_dir();
        let manifest =
            ManifestFile::from_toml_str(&manifest_toml(predicted_address(), "")).unwrap();
        let manifest_json = serde_json::to_string(&manifest).unwrap();
        let erc20_path = "abis/standards/ERC20.json";
        let erc20_raw = fs::read_to_string(dir.join(erc20_path)).unwrap();
        let guard_id = ContractId::new("synthetic_guard_base").unwrap();

        // Missing ABI -> eager NotFound
        assert!(matches!(
            ContractRegistry::from_in_memory_lazy(&manifest_json, BTreeMap::new()),
            Err(RegistryError::NotFound(p)) if p == erc20_path
        ));

        // Path traversal -> eager UnsafePath
        let bad_manifest_json = manifest_json.replace(erc20_path, "../abis/standards/ERC20.json");
        let mut bad_abis: BTreeMap<String, String> = BTreeMap::new();
        bad_abis.insert("../abis/standards/ERC20.json".to_owned(), erc20_raw.clone());
        assert!(matches!(
            ContractRegistry::from_in_memory_lazy(&bad_manifest_json, bad_abis),
            Err(RegistryError::UnsafePath(_))
        ));

        // Tampered ABI bytes -> fail closed on first access AND verify_all_abis
        let mut tampered: BTreeMap<String, String> = BTreeMap::new();
        tampered.insert(erc20_path.to_owned(), format!("{erc20_raw} "));
        let lazy_tampered =
            ContractRegistry::from_in_memory_lazy(&manifest_json, tampered).unwrap();
        assert!(lazy_tampered.contract_abi_ref(&guard_id).is_none());
        assert!(lazy_tampered.contract_abi_arc(&guard_id).is_none());
        assert!(lazy_tampered.abi_ref(erc20_path).is_none());
        assert!(matches!(
            lazy_tampered.resolve(&ContractRef::Id(guard_id.clone())),
            Err(RegistryError::AbiHashMismatch { .. })
        ));
        assert!(matches!(
            lazy_tampered.verify_all_abis(),
            Err(RegistryError::AbiHashMismatch { .. })
        ));

        // Wrong abi_entries count -> fail closed on demand
        let wrong_count_manifest = ManifestFile::from_toml_str(
            &manifest_toml(predicted_address(), "").replace("abi_entries = 11", "abi_entries = 10"),
        )
        .unwrap();
        let wrong_count_json = serde_json::to_string(&wrong_count_manifest).unwrap();
        let mut valid_abis: BTreeMap<String, String> = BTreeMap::new();
        valid_abis.insert(erc20_path.to_owned(), erc20_raw);
        let lazy_wrong_count =
            ContractRegistry::from_in_memory_lazy(&wrong_count_json, valid_abis).unwrap();
        assert!(lazy_wrong_count.contract_abi_ref(&guard_id).is_none());
        assert!(matches!(
            lazy_wrong_count.verify_all_abis(),
            Err(RegistryError::AbiEntryCountMismatch {
                expected: 10,
                actual: 11,
                ..
            })
        ));
    }
}
