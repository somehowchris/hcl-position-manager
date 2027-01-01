//! Content-addressed [`ContractRegistry`] resolving [`ContractRef`] -> [`VerifiedContract`].

use std::collections::hash_map::Entry as HashMapEntry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::Read as _;
use std::ops::{Deref, Range};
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

/// Backing storage for lazy, fail-closed ABI verification.
#[derive(Debug)]
enum AbiBacking {
    /// Relative ABI path under `contracts_dir`, read and SHA-256 verified on first access.
    Disk {
        contracts_dir: Arc<Path>,
        rel_path: Box<str>,
    },
    /// Raw JSON ABI bytes held in memory (sans-IO for `wasm32` or buffered from
    /// `manifest.toml`-only directories), hashed and parsed on first access.
    InMemory {
        rel_path: Box<str>,
        raw_bytes: Box<[u8]>,
    },
    /// Already parsed in memory (inline `ContractRef::AbiJson` or synthetic test entries).
    Preloaded,
}

/// Cached, clone-free representation of a [`RegistryError`] produced during lazy ABI loading.
#[derive(Debug)]
enum CachedAbiError {
    UnsafePath(Box<str>),
    Io {
        path: PathBuf,
        kind: std::io::ErrorKind,
        message: Box<str>,
    },
    AbiHashMismatch {
        path: Box<str>,
        expected: Box<str>,
        actual: Box<str>,
    },
    AbiEntryCountMismatch {
        path: Box<str>,
        expected: usize,
        actual: usize,
    },
    JsonParse(Box<str>),
}

impl CachedAbiError {
    fn duplicate(&self) -> Self {
        match self {
            Self::UnsafePath(path) => Self::UnsafePath(Box::from(path.as_ref())),
            Self::Io {
                path,
                kind,
                message,
            } => Self::Io {
                path: PathBuf::from(path.as_path()),
                kind: *kind,
                message: Box::from(message.as_ref()),
            },
            Self::AbiHashMismatch {
                path,
                expected,
                actual,
            } => Self::AbiHashMismatch {
                path: Box::from(path.as_ref()),
                expected: Box::from(expected.as_ref()),
                actual: Box::from(actual.as_ref()),
            },
            Self::AbiEntryCountMismatch {
                path,
                expected,
                actual,
            } => Self::AbiEntryCountMismatch {
                path: Box::from(path.as_ref()),
                expected: *expected,
                actual: *actual,
            },
            Self::JsonParse(msg) => Self::JsonParse(Box::from(msg.as_ref())),
        }
    }

    fn to_registry_error(&self) -> RegistryError {
        match self {
            Self::UnsafePath(path) => RegistryError::UnsafePath(String::from(path.as_ref())),
            Self::Io {
                path,
                kind,
                message,
            } => RegistryError::Io {
                path: PathBuf::from(path.as_path()),
                source: std::io::Error::new(*kind, message.as_ref()),
            },
            Self::AbiHashMismatch {
                path,
                expected,
                actual,
            } => RegistryError::AbiHashMismatch {
                path: String::from(path.as_ref()),
                expected: String::from(expected.as_ref()),
                actual: String::from(actual.as_ref()),
            },
            Self::AbiEntryCountMismatch {
                path,
                expected,
                actual,
            } => RegistryError::AbiEntryCountMismatch {
                path: String::from(path.as_ref()),
                expected: *expected,
                actual: *actual,
            },
            Self::JsonParse(msg) => {
                RegistryError::JsonParse(serde::de::Error::custom(msg.as_ref()))
            }
        }
    }
}

/// Per-ABI lazy cell shared via [`Arc`] across every contract and standard entry referencing the
/// same canonical `abi_path`.
///
/// Both the parsed [`JsonAbi`] (SHA-256 + single-pass parse + entry-count verified) and the
/// derived [`AbiSelectorIndex`] (event topic0 & custom-error 4-byte selector table) are populated
/// lazily via lock-free [`OnceLock`] cells on first access.
#[derive(Debug)]
pub(crate) struct LazyAbiCell {
    expected_sha: B256,
    expected_entries: usize,
    backing: AbiBacking,
    abi: OnceLock<Result<Arc<JsonAbi>, CachedAbiError>>,
    selector_index: OnceLock<Result<Arc<AbiSelectorIndex>, CachedAbiError>>,
}

/// A single eager verification pass can encounter identical ABI files under
/// different deployment paths. Never reuse a parse on a digest match alone.
struct VerifiedAbi {
    bytes: Box<[u8]>,
    entries: usize,
    abi: Arc<JsonAbi>,
}

impl LazyAbiCell {
    fn from_disk(
        contracts_dir: Arc<Path>,
        rel_path: &str,
        expected_sha: B256,
        expected_entries: usize,
    ) -> Self {
        Self {
            expected_sha,
            expected_entries,
            backing: AbiBacking::Disk {
                contracts_dir,
                rel_path: Box::from(rel_path),
            },
            abi: OnceLock::new(),
            selector_index: OnceLock::new(),
        }
    }

    fn from_in_memory_bytes(
        rel_path: &str,
        raw_bytes: Box<[u8]>,
        expected_sha: B256,
        expected_entries: usize,
    ) -> Self {
        Self {
            expected_sha,
            expected_entries,
            backing: AbiBacking::InMemory {
                rel_path: Box::from(rel_path),
                raw_bytes,
            },
            abi: OnceLock::new(),
            selector_index: OnceLock::new(),
        }
    }

    fn preloaded(expected_sha: B256, expected_entries: usize, abi_arc: Arc<JsonAbi>) -> Self {
        let abi = OnceLock::new();
        let _ = abi.set(Ok(abi_arc));
        Self {
            expected_sha,
            expected_entries,
            backing: AbiBacking::Preloaded,
            abi,
            selector_index: OnceLock::new(),
        }
    }

    fn verify_and_parse(
        &self,
        reuse: Option<&mut Option<VerifiedAbi>>,
    ) -> Result<Arc<JsonAbi>, CachedAbiError> {
        let raw_bytes_owned: Vec<u8>;
        let (rel_path, raw_bytes): (&str, &[u8]) = match &self.backing {
            AbiBacking::Disk {
                contracts_dir,
                rel_path,
            } => {
                raw_bytes_owned = read_confined_abi_bytes(contracts_dir.as_ref(), rel_path)?;
                (rel_path.as_ref(), raw_bytes_owned.as_slice())
            }
            AbiBacking::InMemory {
                rel_path,
                raw_bytes,
            } => (rel_path.as_ref(), raw_bytes.as_ref()),
            AbiBacking::Preloaded => {
                return Ok(Arc::clone(empty_abi_arc()));
            }
        };

        let actual_sha = B256::from_slice(&Sha256::digest(raw_bytes));
        if actual_sha != self.expected_sha {
            return Err(CachedAbiError::AbiHashMismatch {
                path: Box::from(rel_path),
                expected: Box::from(hex::encode(self.expected_sha.as_slice()).as_str()),
                actual: Box::from(hex::encode(actual_sha.as_slice()).as_str()),
            });
        }

        if let Some(Some(previous)) = reuse.as_deref()
            && previous.entries == self.expected_entries
            && previous.bytes.as_ref() == raw_bytes
        {
            return Ok(Arc::clone(&previous.abi));
        }
        let (abi_raw, actual_count) = parse_abi_single_pass(raw_bytes)
            .map_err(|err| CachedAbiError::JsonParse(Box::from(format!("{err}").as_str())))?;
        if actual_count != self.expected_entries {
            return Err(CachedAbiError::AbiEntryCountMismatch {
                path: Box::from(rel_path),
                expected: self.expected_entries,
                actual: actual_count,
            });
        }
        let abi = Arc::new(abi_raw);
        if let Some(slot) = reuse
            && raw_bytes.len() <= 256 * 1024
        {
            *slot = Some(VerifiedAbi {
                bytes: Box::from(raw_bytes),
                entries: actual_count,
                abi: Arc::clone(&abi),
            });
        }
        Ok(abi)
    }

    fn get_or_verify_abi(&self) -> Result<&Arc<JsonAbi>, RegistryError> {
        match self.abi.get_or_init(|| self.verify_and_parse(None)) {
            Ok(abi) => Ok(abi),
            Err(err) => Err(err.to_registry_error()),
        }
    }

    fn get_or_build_index(&self) -> Result<&Arc<AbiSelectorIndex>, RegistryError> {
        match self.selector_index.get_or_init(|| {
            match self.abi.get_or_init(|| self.verify_and_parse(None)) {
                Ok(abi) => Ok(Arc::new(AbiSelectorIndex::from_abi(abi.as_ref()))),
                Err(err) => Err(err.duplicate()),
            }
        }) {
            Ok(idx) => Ok(idx),
            Err(err) => Err(err.to_registry_error()),
        }
    }
}

fn empty_abi_arc() -> &'static Arc<JsonAbi> {
    static EMPTY: OnceLock<Arc<JsonAbi>> = OnceLock::new();
    EMPTY.get_or_init(|| Arc::new(JsonAbi::default()))
}

fn empty_abi_index_arc() -> &'static Arc<AbiSelectorIndex> {
    static EMPTY: OnceLock<Arc<AbiSelectorIndex>> = OnceLock::new();
    EMPTY.get_or_init(|| Arc::new(AbiSelectorIndex::default()))
}

#[cfg(test)]
pub(crate) fn empty_abi_handle_for_test() -> LazyAbiHandle {
    LazyAbiHandle::new(Arc::new(LazyAbiCell::preloaded(
        B256::ZERO,
        0,
        Arc::clone(empty_abi_arc()),
    )))
}

/// Shared lazy-verified handle to a contract's [`JsonAbi`] and [`AbiSelectorIndex`].
///
/// Dereferencing (`&*handle` or field access such as `contract.abi.functions`) triggers
/// fail-closed lazy verification on first access and caches the parsed [`JsonAbi`] behind an
/// [`Arc`].
#[derive(Debug)]
pub struct LazyAbiHandle {
    cell: Arc<LazyAbiCell>,
}

impl Clone for LazyAbiHandle {
    fn clone(&self) -> Self {
        Self {
            cell: Arc::clone(&self.cell),
        }
    }
}

impl LazyAbiHandle {
    pub(crate) const fn new(cell: Arc<LazyAbiCell>) -> Self {
        Self { cell }
    }

    /// Verifies (on first access) and borrows the parsed [`JsonAbi`].
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if lazy ABI verification fails.
    pub fn try_as_ref(&self) -> Result<&JsonAbi, RegistryError> {
        self.cell.get_or_verify_abi().map(Arc::as_ref)
    }

    /// Verifies (on first access) and returns an O(1) `Arc<JsonAbi>` handle.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if lazy ABI verification fails.
    pub fn try_to_arc(&self) -> Result<Arc<JsonAbi>, RegistryError> {
        self.cell.get_or_verify_abi().map(Arc::clone)
    }

    /// Verifies the ABI and lazily builds (on first access) the [`AbiSelectorIndex`].
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if lazy ABI verification fails.
    pub fn try_selector_index(&self) -> Result<&AbiSelectorIndex, RegistryError> {
        self.cell.get_or_build_index().map(Arc::as_ref)
    }

    /// Returns `true` if `self` and `other` share the exact same underlying lazy ABI cell.
    #[must_use]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cell, &other.cell)
    }
}

impl Deref for LazyAbiHandle {
    type Target = JsonAbi;

    fn deref(&self) -> &Self::Target {
        self.cell
            .get_or_verify_abi()
            .map_or_else(|_| empty_abi_arc().as_ref(), Arc::as_ref)
    }
}

impl AsRef<JsonAbi> for LazyAbiHandle {
    fn as_ref(&self) -> &JsonAbi {
        self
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
    /// Shared lazy-verified `JsonAbi` + `AbiSelectorIndex` handle keyed by canonical `abi_path`.
    pub abi: LazyAbiHandle,
}

impl VerifiedContract {
    /// Verifies (on first access) and borrows the parsed [`JsonAbi`] without cloning.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if lazy ABI verification fails (missing file, symlink escape,
    /// SHA-256 mismatch, entry-count mismatch, or invalid ABI JSON).
    pub fn try_abi_ref(&self) -> Result<&JsonAbi, RegistryError> {
        self.abi.try_as_ref()
    }

    /// Verifies (on first access) and returns an O(1) refcount-bumped `Arc<JsonAbi>` handle.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if lazy ABI verification fails.
    pub fn try_abi_arc(&self) -> Result<Arc<JsonAbi>, RegistryError> {
        self.abi.try_to_arc()
    }

    /// Verifies the ABI and lazily builds (on first access) the [`AbiSelectorIndex`].
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if lazy ABI verification fails.
    pub fn try_abi_index_ref(&self) -> Result<&AbiSelectorIndex, RegistryError> {
        self.abi.try_selector_index()
    }

    /// Zero-clone reference to the verified [`JsonAbi`].
    ///
    /// Fails closed to an empty ABI if lazy ABI verification failed (prefer [`Self::try_abi_ref`]
    /// or [`ContractRegistry::contract_abi_arc`] when callers need explicit error propagation).
    #[must_use]
    pub fn abi_ref(&self) -> &JsonAbi {
        &self.abi
    }

    /// O(1) refcount-bumped handle to the verified [`JsonAbi`].
    ///
    /// Fails closed to an empty ABI if lazy ABI verification failed.
    #[must_use]
    pub fn abi_arc(&self) -> Arc<JsonAbi> {
        self.abi
            .cell
            .get_or_verify_abi()
            .map_or_else(|_| Arc::clone(empty_abi_arc()), Arc::clone)
    }

    /// Zero-clone reference to the lazily built [`AbiSelectorIndex`].
    ///
    /// Fails closed to an empty index if lazy ABI verification failed.
    #[must_use]
    pub fn abi_index_ref(&self) -> &AbiSelectorIndex {
        self.abi
            .cell
            .get_or_build_index()
            .map_or_else(|_| empty_abi_index_arc().as_ref(), Arc::as_ref)
    }

    /// O(1) refcount-bumped handle to the lazily built [`AbiSelectorIndex`].
    ///
    /// Fails closed to an empty index if lazy ABI verification failed.
    #[must_use]
    pub fn abi_index_arc(&self) -> Arc<AbiSelectorIndex> {
        self.abi
            .cell
            .get_or_build_index()
            .map_or_else(|_| Arc::clone(empty_abi_index_arc()), Arc::clone)
    }

    /// Returns all ABI events matching `topic0` in O(1) time once the selector index is built.
    #[must_use]
    pub fn events_for_topic0(&self, topic0: B256) -> &[AbiEvent] {
        self.abi_index_ref().events_for_topic0(topic0)
    }

    /// Returns the first ABI custom error matching 4-byte `selector` in O(1) time once the
    /// selector index is built.
    #[must_use]
    pub fn error_for_selector(&self, selector: [u8; 4]) -> Option<&AbiError> {
        self.abi_index_ref().error_for_selector(selector)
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

#[derive(Debug)]
struct ContractRegistryInner {
    schema_version: String,
    verified_blocks: BTreeMap<ChainId, u64>,
    contracts: Vec<VerifiedContract>,
    contracts_by_id: HashMap<Box<str>, usize>,
    contracts_by_addr: HashMap<(ChainId, Address), usize>,
    contracts_by_abi_path: HashMap<ChainId, HashMap<Box<str>, usize>>,
    abis_by_id: HashMap<String, (B256, Arc<LazyAbiCell>)>,
    unique_abi_cells: Vec<Arc<LazyAbiCell>>,
}

/// In-memory content-addressed contract & ABI registry loaded from `contracts/manifest.json` or
/// `contracts/manifest.toml`.
///
/// Backed by an immutable `Arc` inner table so [`Self::share`] and [`Clone`] perform an O(1)
/// reference-count increment with zero heap allocations.
#[derive(Debug)]
pub struct ContractRegistry {
    inner: Arc<ContractRegistryInner>,
}

impl Clone for ContractRegistry {
    #[inline]
    fn clone(&self) -> Self {
        self.share()
    }
}

impl ContractRegistry {
    /// Returns an O(1) shared handle to this immutable registry without copying any tables or ABIs.
    #[must_use]
    #[inline]
    pub fn share(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Returns `true` if `self` and `other` share the exact same underlying registry allocation.
    #[must_use]
    #[inline]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Loads `manifest.json` (when present and at least as fresh as `manifest.toml`) or
    /// `manifest.toml` from `contracts_dir`, eagerly validates all EIP-55 addresses, proxy pins,
    /// CREATE2 deployment recipes, relative ABI path safety, and uniqueness constraints, and
    /// prepares lazy per-ABI verification cells.
    ///
    /// Each referenced ABI file is read (rejecting symlinks), SHA-256 verified, single-pass
    /// JSON-parsed, and entry-count checked fail-closed on first access (or all at once via
    /// [`Self::verify_all`] / [`Self::load_from_dir_verified`]).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] on missing manifest files, path-traversal/symlink attempts,
    /// malformed manifest syntax, invalid EIP-55 addresses, inconsistent deployment metadata,
    /// conflicting ABI pins, or duplicate entries.
    pub fn load_from_dir(contracts_dir: &Path) -> Result<Self, RegistryError> {
        let (manifest, backing_mode) = load_manifest_from_dir(contracts_dir)?;
        let mut source = match backing_mode {
            DiskAbiBackingMode::LazyDisk => AbiSource::LazyDisk(Arc::from(contracts_dir)),
            DiskAbiBackingMode::BufferedEphemeralTemp => AbiSource::BufferedDisk(contracts_dir),
        };
        Self::from_manifest_lazy(&manifest, &mut source)
    }

    /// Loads [`ContractRegistry`] from `contracts_dir` and eagerly verifies EVERY referenced ABI
    /// file's symlink safety, SHA-256 digest, `JsonAbi` validity, and entry count fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] on any manifest or ABI verification failure.
    pub fn load_from_dir_verified(contracts_dir: &Path) -> Result<Self, RegistryError> {
        let registry = Self::load_from_dir(contracts_dir)?;
        registry.verify_all()?;
        Ok(registry)
    }

    /// Hydrates and eagerly verifies EVERY ABI in a [`ContractRegistry`] from an already-parsed
    /// [`ManifestFile`] against ABI files under `contracts_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if any ABI file fails symlink safety, SHA-256 verification,
    /// entry count check, or `JsonAbi` parsing.
    pub fn from_manifest(
        contracts_dir: &Path,
        manifest: &ManifestFile,
    ) -> Result<Self, RegistryError> {
        let mut source = AbiSource::LazyDisk(Arc::from(contracts_dir));
        let registry = Self::from_manifest_lazy(manifest, &mut source)?;
        registry.verify_all()?;
        Ok(registry)
    }

    /// Hydrates a [`ContractRegistry`] completely in memory (sans-IO, suitable for `wasm32`) from
    /// a `contracts/manifest.json` string and a map of relative ABI paths to raw JSON strings.
    ///
    /// Eagerly validates manifest JSON, EIP-55 addresses, deployment recipes, path confinement,
    /// ABI presence, pin consistency, and duplicate entries; defers per-ABI SHA-256 hashing,
    /// `JsonAbi` parsing, entry-count checking, and `AbiSelectorIndex` construction to first
    /// access (or eager [`Self::verify_all`] / [`Self::from_in_memory_verified`]).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] on invalid manifest JSON, unsafe relative paths, missing ABI
    /// entries, invalid digests, invalid EIP-55 addresses, inconsistent deployment metadata, or
    /// duplicate entries.
    pub fn from_in_memory(
        manifest_json: &str,
        abis: &BTreeMap<String, String>,
    ) -> Result<Self, RegistryError> {
        let manifest = ManifestFile::from_json_str(manifest_json)?;
        let mut source = AbiSource::InMemory(abis);
        Self::from_manifest_lazy(&manifest, &mut source)
    }

    /// Hydrates a [`ContractRegistry`] completely in memory (sans-IO) with lazy on-demand ABI
    /// SHA-256 verification and JSON parsing, taking ownership of `abis` without copying ABI
    /// payloads (ideal for browser `wasm32` cold boot).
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
        let mut source = AbiSource::OwnedInMemory(&mut abis);
        Self::from_manifest_lazy(&manifest, &mut source)
    }

    /// Hydrates a [`ContractRegistry`] completely in memory and eagerly verifies EVERY referenced
    /// ABI's SHA-256 digest, `JsonAbi` parse, and entry count fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] on any manifest or ABI verification failure.
    pub fn from_in_memory_verified(
        manifest_json: &str,
        abis: &BTreeMap<String, String>,
    ) -> Result<Self, RegistryError> {
        let registry = Self::from_in_memory(manifest_json, abis)?;
        registry.verify_all()?;
        Ok(registry)
    }

    /// Eagerly verifies EVERY unique standard and contract ABI in this registry fail-closed
    /// (symlink confinement, SHA-256 digest, single-pass `JsonAbi` parse, and `abi_entries`
    /// count).
    ///
    /// # Errors
    ///
    /// Returns the first [`RegistryError`] encountered across all registered ABIs.
    pub fn verify_all(&self) -> Result<(), RegistryError> {
        // Keep at most 16 repeated pins (4 MiB of file contents) for this call.
        // Each path still goes through its own confined read and SHA-256 check.
        let mut seen = HashSet::new();
        let mut repeated = HashMap::new();
        for cell in &self.inner.unique_abi_cells {
            if cell.abi.get().is_none() && !seen.insert(cell.expected_sha) {
                repeated.insert(cell.expected_sha, None);
                if repeated.len() == 16 {
                    break;
                }
            }
        }
        for cell in &self.inner.unique_abi_cells {
            if let Err(err) = cell
                .abi
                .get_or_init(|| cell.verify_and_parse(repeated.get_mut(&cell.expected_sha)))
            {
                return Err(err.to_registry_error());
            }
        }
        Ok(())
    }

    /// Explicitly verifies SHA-256 digests, JSON syntax, and `abi_entries` counts for every ABI
    /// held in this registry (including any lazily loaded ABIs from [`Self::from_in_memory_lazy`]).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if any ABI fails cryptographic SHA-256 or JSON ABI verification.
    pub fn verify_all_abis(&self) -> Result<(), RegistryError> {
        self.verify_all()
    }

    fn from_manifest_lazy(
        manifest: &ManifestFile,
        source: &mut AbiSource<'_>,
    ) -> Result<Self, RegistryError> {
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

        let est_abis = manifest
            .standards
            .len()
            .saturating_add(manifest.contracts.len());
        let mut abis_by_id: HashMap<String, (B256, Arc<LazyAbiCell>)> =
            HashMap::with_capacity(est_abis.saturating_add(manifest.standards.len()));
        let mut cells_by_path: HashMap<Box<str>, Arc<LazyAbiCell>> =
            HashMap::with_capacity(est_abis);
        let mut unique_abi_cells: Vec<Arc<LazyAbiCell>> = Vec::with_capacity(est_abis);

        for std_entry in &manifest.standards {
            let (sha, cell) = register_lazy_abi_cell(
                source,
                &std_entry.abi_path,
                &std_entry.abi_sha256,
                std_entry.abi_entries,
                &mut cells_by_path,
                &mut unique_abi_cells,
            )?;
            abis_by_id.insert(
                String::from(std_entry.id.as_str()),
                (sha, Arc::clone(&cell)),
            );
            abis_by_id.insert(String::from(std_entry.abi_path.as_str()), (sha, cell));
        }

        let mut contracts = Vec::with_capacity(manifest.contracts.len());
        let mut seen_addrs: HashSet<(ChainId, Address)> =
            HashSet::with_capacity(manifest.contracts.len());
        let mut seen_ids: HashSet<&str> = HashSet::with_capacity(manifest.contracts.len());

        for entry in &manifest.contracts {
            let verified = verify_contract_entry_lazy(
                source,
                entry,
                &mut cells_by_path,
                &mut unique_abi_cells,
            )?;
            if !abis_by_id.contains_key(&entry.abi_path) {
                abis_by_id.insert(
                    String::from(entry.abi_path.as_str()),
                    (verified.abi_sha256, Arc::clone(&verified.abi.cell)),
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

        Ok(Self {
            inner: Arc::new(ContractRegistryInner {
                schema_version: String::from(manifest.schema_version.as_str()),
                verified_blocks,
                contracts,
                contracts_by_id,
                contracts_by_addr,
                contracts_by_abi_path,
                abis_by_id,
                unique_abi_cells,
            }),
        })
    }

    /// Manifest schema version string (`"1.0.0"`).
    #[must_use]
    pub fn schema_version(&self) -> &str {
        &self.inner.schema_version
    }

    /// Number of loaded verified contracts.
    #[must_use]
    pub fn contract_count(&self) -> usize {
        self.inner.contracts.len()
    }

    /// Number of distinct loaded ABI keys (standard IDs + relative ABI paths).
    #[must_use]
    pub fn abi_count(&self) -> usize {
        self.inner.abis_by_id.len()
    }

    /// Pinned verification block numbers by [`ChainId`].
    #[must_use]
    pub fn verified_blocks(&self) -> &BTreeMap<ChainId, u64> {
        &self.inner.verified_blocks
    }

    /// Looks up a verified contract by its manifest [`ContractId`] in O(1) time.
    #[must_use]
    pub fn get_by_id(&self, id: &ContractId) -> Option<&VerifiedContract> {
        let &idx = self.inner.contracts_by_id.get(id.as_str())?;
        self.inner.contracts.get(idx)
    }

    /// Looks up a verified contract by `(ChainId, Address)` in O(1) time.
    #[must_use]
    pub fn get_by_address(&self, chain_id: ChainId, address: Address) -> Option<&VerifiedContract> {
        let &idx = self.inner.contracts_by_addr.get(&(chain_id, address))?;
        self.inner.contracts.get(idx)
    }

    /// Looks up the first manifest-verified contract (in deterministic `ContractId` order)
    /// matching `(chain_id, abi_path)` in O(1) time without heap allocation.
    #[must_use]
    pub fn get_by_abi_path(&self, chain_id: ChainId, abi_path: &str) -> Option<&VerifiedContract> {
        let &idx = self
            .inner
            .contracts_by_abi_path
            .get(&chain_id)?
            .get(abi_path)?;
        self.inner.contracts.get(idx)
    }

    /// Verifies (on first access) and borrows a cached [`JsonAbi`] by standard ID or relative ABI
    /// path, returning the exact [`RegistryError`] if verification fails.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::NotFound`] if `abi_id` is absent, or the exact ABI verification
    /// error (`AbiHashMismatch`, `AbiEntryCountMismatch`, `UnsafePath`, `Io`, `JsonParse`) on
    /// tamper/corruption.
    pub fn try_abi_ref(&self, abi_id: &str) -> Result<(B256, &JsonAbi), RegistryError> {
        let (sha, cell) = self
            .inner
            .abis_by_id
            .get(abi_id)
            .ok_or_else(|| RegistryError::NotFound(String::from(abi_id)))?;
        let abi = cell.get_or_verify_abi()?;
        Ok((*sha, abi.as_ref()))
    }

    /// Verifies (on first access) and returns an O(1) `Arc<JsonAbi>` handle by standard ID or
    /// relative ABI path, returning the exact [`RegistryError`] if verification fails.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::NotFound`] if `abi_id` is absent, or the exact ABI verification
    /// error on tamper/corruption.
    pub fn try_abi_arc(&self, abi_id: &str) -> Result<(B256, Arc<JsonAbi>), RegistryError> {
        let (sha, cell) = self
            .inner
            .abis_by_id
            .get(abi_id)
            .ok_or_else(|| RegistryError::NotFound(String::from(abi_id)))?;
        let abi = cell.get_or_verify_abi()?;
        Ok((*sha, Arc::clone(abi)))
    }

    /// Verifies (on first access) and returns an O(1) `Arc<JsonAbi>` handle for a manifest
    /// contract by [`ContractId`], returning the exact [`RegistryError`] if verification fails.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::NotFound`] if `id` is absent, or the exact ABI verification error
    /// on tamper/corruption.
    pub fn try_contract_abi_arc(&self, id: &ContractId) -> Result<Arc<JsonAbi>, RegistryError> {
        let contract = self
            .get_by_id(id)
            .ok_or_else(|| RegistryError::NotFound(String::from(id.as_str())))?;
        contract.try_abi_arc()
    }

    /// Borrows a verified [`JsonAbi`] by standard ID or relative ABI path without cloning.
    ///
    /// Returns `None` if `abi_id` is missing OR if lazy ABI verification fails (fail-closed).
    #[must_use]
    pub fn abi_ref(&self, abi_id: &str) -> Option<(B256, &JsonAbi)> {
        self.try_abi_ref(abi_id).ok()
    }

    /// Returns a shared `Arc<JsonAbi>` handle by standard ID or relative ABI path (O(1) refcount
    /// bump, zero deep ABI clone).
    ///
    /// Returns `None` if `abi_id` is missing OR if lazy ABI verification fails (fail-closed).
    #[must_use]
    pub fn abi_arc(&self, abi_id: &str) -> Option<(B256, Arc<JsonAbi>)> {
        self.try_abi_arc(abi_id).ok()
    }

    /// Borrows the verified [`JsonAbi`] for a manifest-registered contract by [`ContractId`],
    /// transparently hydrating and SHA-256-verifying lazily loaded ABIs on first access.
    ///
    /// Returns `None` if `id` is missing OR if lazy ABI verification fails (fail-closed).
    #[must_use]
    pub fn contract_abi_ref(&self, id: &ContractId) -> Option<&JsonAbi> {
        self.get_by_id(id).and_then(|c| c.try_abi_ref().ok())
    }

    /// Returns a shared `Arc<JsonAbi>` handle for a manifest-registered contract by [`ContractId`]
    /// (O(1) refcount bump, zero deep ABI clone).
    ///
    /// Returns `None` if `id` is missing OR if lazy ABI verification fails (fail-closed).
    #[must_use]
    pub fn contract_abi_arc(&self, id: &ContractId) -> Option<Arc<JsonAbi>> {
        self.try_contract_abi_arc(id).ok()
    }

    /// Iterates over all loaded verified contracts in deterministic `ContractId` order.
    pub fn iter_contracts(&self) -> impl Iterator<Item = &VerifiedContract> {
        self.inner.contracts.iter()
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
    /// Eagerly verifies the resolved contract's ABI fail-closed before returning. When `AbiJson`
    /// or `BytecodeHash` targets a `(chain_id, address)` that is already pinned in the manifest,
    /// manifest proxy constraints (`proxy_kind`, `implementation`, `implementation_codehash`) are
    /// strictly preserved fail-closed and contradictory codehashes are rejected (`FC-02`).
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::NotFound`] if an ID/ABI is missing,
    /// [`RegistryError::AbiHashMismatch`] / [`RegistryError::AbiEntryCountMismatch`] /
    /// [`RegistryError::UnsafePath`] / [`RegistryError::Io`] if lazy ABI verification fails,
    /// [`RegistryError::JsonParse`] if ABI JSON fails to parse, or
    /// [`RegistryError::VerificationFailed`] if a `BytecodeHash` ref is zero/empty or contradicts
    /// the manifest codehash for `(chain_id, address)`.
    pub fn resolve(&self, reference: &ContractRef) -> Result<VerifiedContract, RegistryError> {
        match reference {
            ContractRef::Id(id) => {
                let verified = self
                    .get_by_id(id)
                    .ok_or_else(|| RegistryError::NotFound(String::from(id.as_str())))?;
                let _ = verified.try_abi_ref()?;
                Ok(verified.clone())
            }
            ContractRef::AbiJson {
                chain_id,
                address,
                abi_json,
            } => {
                let _chain = Chain::from_chain_id(chain_id.0)?;
                let (abi, count) = parse_abi_single_pass(abi_json)?;
                let sha = B256::from_slice(&Sha256::digest(abi_json));
                let abi_cell = Arc::new(LazyAbiCell::preloaded(sha, count, Arc::new(abi)));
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
                    abi_cell,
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
                let (sha, cell) = self
                    .inner
                    .abis_by_id
                    .get(abi_id.as_str())
                    .ok_or_else(|| RegistryError::NotFound(String::from(abi_id.as_str())))?;
                let _ = cell.get_or_verify_abi()?;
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
                    String::from(abi_id.as_str()),
                    *sha,
                    *codehash,
                    Arc::clone(cell),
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
    abi_cell: Arc<LazyAbiCell>,
    manifest_entry: Option<&VerifiedContract>,
) -> VerifiedContract {
    VerifiedContract {
        id,
        protocol: manifest_entry.map_or_else(
            || String::from("custom"),
            |m| String::from(m.protocol.as_str()),
        ),
        version: String::from(version),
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
        abi: LazyAbiHandle::new(abi_cell),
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

enum AbiSource<'a> {
    LazyDisk(Arc<Path>),
    BufferedDisk(&'a Path),
    InMemory(&'a BTreeMap<String, String>),
    OwnedInMemory(&'a mut BTreeMap<String, String>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiskAbiBackingMode {
    /// Defer all ABI disk reads, SHA-256 checks, JSON parsing, and selector indexing until first
    /// access (used on both the `manifest.json` fast path and the `manifest.toml` fallback on
    /// persistent directories or whenever `manifest.json` is present, such as fresh git checkouts).
    LazyDisk,
    /// Ephemeral `manifest.toml`-only directory under `std::env::temp_dir()`: buffer raw ABI bytes
    /// so registries survive `TempDir` drops while still deferring SHA-256, JSON parse, and
    /// selector indexing until first access.
    BufferedEphemeralTemp,
}

fn is_ephemeral_temp_dir(path: &Path) -> bool {
    let temp_root = std::env::temp_dir();
    if path.starts_with(&temp_root) {
        return true;
    }
    if let (Ok(canon_path), Ok(canon_temp)) = (fs::canonicalize(path), fs::canonicalize(&temp_root))
    {
        return canon_path.starts_with(canon_temp);
    }
    false
}

fn load_manifest_from_dir(
    contracts_dir: &Path,
) -> Result<(ManifestFile, DiskAbiBackingMode), RegistryError> {
    let json_path = contracts_dir.join("manifest.json");
    let toml_path = contracts_dir.join("manifest.toml");

    let json_meta = match fs::symlink_metadata(&json_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RegistryError::UnsafePath(String::from("manifest.json")));
            }
            Some(meta)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(RegistryError::Io {
                path: json_path,
                source,
            });
        }
    };

    let toml_meta = match fs::symlink_metadata(&toml_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RegistryError::UnsafePath(String::from("manifest.toml")));
            }
            Some(meta)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(RegistryError::Io {
                path: toml_path,
                source,
            });
        }
    };

    let has_manifest_json = json_meta
        .as_ref()
        .is_some_and(|jm| jm.file_type().is_file());
    let prefer_json = match (&json_meta, &toml_meta) {
        (Some(jm), None) => jm.file_type().is_file(),
        (Some(jm), Some(tm)) if jm.file_type().is_file() => match (jm.modified(), tm.modified()) {
            (Ok(j_mod), Ok(t_mod)) => j_mod >= t_mod,
            _ => false,
        },
        _ => false,
    };

    if prefer_json && let Some(jm) = json_meta.as_ref() {
        let raw_json = read_verified_manifest_string(&json_path, jm, "manifest.json")?;
        return Ok((
            ManifestFile::from_json_str(&raw_json)?,
            DiskAbiBackingMode::LazyDisk,
        ));
    }

    let Some(tm) = toml_meta.as_ref() else {
        return Err(RegistryError::Io {
            path: toml_path,
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "neither manifest.json nor manifest.toml found",
            ),
        });
    };
    if !tm.file_type().is_file() {
        return Err(RegistryError::UnsafePath(String::from("manifest.toml")));
    }
    let raw_toml = read_verified_manifest_string(&toml_path, tm, "manifest.toml")?;
    let backing_mode = if has_manifest_json || !is_ephemeral_temp_dir(contracts_dir) {
        DiskAbiBackingMode::LazyDisk
    } else {
        DiskAbiBackingMode::BufferedEphemeralTemp
    };
    Ok((ManifestFile::from_toml_str(&raw_toml)?, backing_mode))
}

fn metadata_matches_lstat(lstat: &fs::Metadata, opened: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        lstat.dev() == opened.dev() && lstat.ino() == opened.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (lstat, opened);
        true
    }
}

fn read_verified_manifest_string(
    path: &Path,
    lstat_meta: &fs::Metadata,
    label: &str,
) -> Result<String, RegistryError> {
    let mut file = fs::File::open(path).map_err(|source| RegistryError::Io {
        path: PathBuf::from(path),
        source,
    })?;
    let fd_meta = file.metadata().map_err(|source| RegistryError::Io {
        path: PathBuf::from(path),
        source,
    })?;
    if !fd_meta.file_type().is_file() || !metadata_matches_lstat(lstat_meta, &fd_meta) {
        return Err(RegistryError::UnsafePath(String::from(label)));
    }
    let cap = usize::try_from(fd_meta.len()).unwrap_or(0);
    let mut text = String::with_capacity(cap);
    file.read_to_string(&mut text)
        .map_err(|source| RegistryError::Io {
            path: PathBuf::from(path),
            source,
        })?;
    Ok(text)
}

fn verify_contract_entry_lazy(
    source: &mut AbiSource<'_>,
    entry: &ContractEntry,
    cells_by_path: &mut HashMap<Box<str>, Arc<LazyAbiCell>>,
    unique_cells: &mut Vec<Arc<LazyAbiCell>>,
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

    let (abi_sha256, abi_cell) = register_lazy_abi_cell(
        source,
        &entry.abi_path,
        &entry.abi_sha256,
        entry.abi_entries,
        cells_by_path,
        unique_cells,
    )?;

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
        abi: LazyAbiHandle::new(abi_cell),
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

fn register_lazy_abi_cell(
    source: &mut AbiSource<'_>,
    rel_path: &str,
    expected_sha256_hex: &str,
    expected_entries: usize,
    cells_by_path: &mut HashMap<Box<str>, Arc<LazyAbiCell>>,
    unique_cells: &mut Vec<Arc<LazyAbiCell>>,
) -> Result<(B256, Arc<LazyAbiCell>), RegistryError> {
    let expected_sha = parse_b256_hex("abi_sha256", expected_sha256_hex)?;

    if let Some(existing) = cells_by_path.get(rel_path) {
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
        return Ok((expected_sha, Arc::clone(existing)));
    }

    let _ = validate_relative_abi_path(rel_path)?;
    let cell = match source {
        AbiSource::LazyDisk(contracts_dir) => Arc::new(LazyAbiCell::from_disk(
            Arc::clone(contracts_dir),
            rel_path,
            expected_sha,
            expected_entries,
        )),
        AbiSource::BufferedDisk(contracts_dir) => {
            let raw_bytes = read_confined_abi_bytes(contracts_dir, rel_path)
                .map_err(|err| err.to_registry_error())?;
            Arc::new(LazyAbiCell::from_in_memory_bytes(
                rel_path,
                raw_bytes.into_boxed_slice(),
                expected_sha,
                expected_entries,
            ))
        }
        AbiSource::InMemory(abis) => {
            let raw_str = abis
                .get(rel_path)
                .ok_or_else(|| RegistryError::NotFound(String::from(rel_path)))?;
            Arc::new(LazyAbiCell::from_in_memory_bytes(
                rel_path,
                Box::from(raw_str.as_bytes()),
                expected_sha,
                expected_entries,
            ))
        }
        AbiSource::OwnedInMemory(abis) => {
            let raw_str = abis
                .remove(rel_path)
                .ok_or_else(|| RegistryError::NotFound(String::from(rel_path)))?;
            Arc::new(LazyAbiCell::from_in_memory_bytes(
                rel_path,
                raw_str.into_bytes().into_boxed_slice(),
                expected_sha,
                expected_entries,
            ))
        }
    };

    cells_by_path.insert(Box::from(rel_path), Arc::clone(&cell));
    unique_cells.push(Arc::clone(&cell));
    Ok((expected_sha, cell))
}

fn read_confined_abi_bytes(
    contracts_dir: &Path,
    rel_path: &str,
) -> Result<Vec<u8>, CachedAbiError> {
    let validated = validate_relative_abi_path(rel_path)
        .map_err(|_| CachedAbiError::UnsafePath(Box::from(rel_path)))?;
    let root_meta = fs::symlink_metadata(contracts_dir).map_err(|err| CachedAbiError::Io {
        path: PathBuf::from(contracts_dir),
        kind: err.kind(),
        message: Box::from(format!("{err}").as_str()),
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(CachedAbiError::UnsafePath(Box::from(rel_path)));
    }

    let components: Vec<&std::ffi::OsStr> = validated
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => Some(seg),
            _ => None,
        })
        .collect();
    let Some((leaf, parents)) = components.split_last() else {
        return Err(CachedAbiError::UnsafePath(Box::from(rel_path)));
    };

    let mut cursor = PathBuf::from(contracts_dir);
    for parent in parents {
        cursor.push(parent);
        let parent_meta = fs::symlink_metadata(&cursor).map_err(|err| CachedAbiError::Io {
            path: PathBuf::from(cursor.as_path()),
            kind: err.kind(),
            message: Box::from(format!("{err}").as_str()),
        })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err(CachedAbiError::UnsafePath(Box::from(rel_path)));
        }
    }

    cursor.push(leaf);
    let leaf_meta = fs::symlink_metadata(&cursor).map_err(|err| CachedAbiError::Io {
        path: PathBuf::from(cursor.as_path()),
        kind: err.kind(),
        message: Box::from(format!("{err}").as_str()),
    })?;
    if leaf_meta.file_type().is_symlink() || !leaf_meta.file_type().is_file() {
        return Err(CachedAbiError::UnsafePath(Box::from(rel_path)));
    }

    let mut file = fs::File::open(&cursor).map_err(|err| CachedAbiError::Io {
        path: PathBuf::from(cursor.as_path()),
        kind: err.kind(),
        message: Box::from(format!("{err}").as_str()),
    })?;
    let fd_meta = file.metadata().map_err(|err| CachedAbiError::Io {
        path: PathBuf::from(cursor.as_path()),
        kind: err.kind(),
        message: Box::from(format!("{err}").as_str()),
    })?;
    if !fd_meta.file_type().is_file() || !metadata_matches_lstat(&leaf_meta, &fd_meta) {
        return Err(CachedAbiError::UnsafePath(Box::from(rel_path)));
    }

    let cap = usize::try_from(fd_meta.len()).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    file.read_to_end(&mut bytes)
        .map_err(|err| CachedAbiError::Io {
            path: cursor,
            kind: err.kind(),
            message: Box::from(format!("{err}").as_str()),
        })?;
    Ok(bytes)
}

fn validate_relative_abi_path(rel: &str) -> Result<&Path, RegistryError> {
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return Err(RegistryError::UnsafePath(String::from(rel)));
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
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
    fn verify_all_shares_identical_abi_parses_but_checks_every_path() {
        let mut manifest =
            ManifestFile::from_toml_str(&manifest_toml(predicted_address(), "")).unwrap();
        let contract = manifest.contracts.first().unwrap();
        let first_path = "abis/first.json";
        let second_path = contract.abi_path.clone();
        manifest.standards.push(crate::StandardEntry {
            id: "first".to_owned(),
            abi_path: first_path.to_owned(),
            abi_sha256: contract.abi_sha256.clone(),
            abi_entries: contract.abi_entries,
        });
        let json = serde_json::to_string(&manifest).unwrap();
        let raw = fs::read_to_string(contracts_dir().join(&second_path)).unwrap();
        let mut files = BTreeMap::from([
            (first_path.to_owned(), raw.clone()),
            (second_path.clone(), raw.clone()),
        ]);
        let registry = ContractRegistry::from_in_memory_verified(&json, &files).unwrap();
        let (_, first) = registry.try_abi_arc(first_path).unwrap();
        let (_, second) = registry.try_abi_arc(&second_path).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        registry.verify_all().unwrap();

        manifest.contracts.first_mut().unwrap().abi_entries = 10;
        let wrong_count = serde_json::to_string(&manifest).unwrap();
        assert!(matches!(
            ContractRegistry::from_in_memory_verified(&wrong_count, &files),
            Err(RegistryError::AbiEntryCountMismatch { path, expected: 10, actual: 11 })
                if path == second_path
        ));

        files.insert(second_path.clone(), format!("{raw} "));
        let tampered = ContractRegistry::from_in_memory_lazy(&json, files).unwrap();
        for _ in 0..2 {
            assert!(matches!(
                tampered.verify_all(),
                Err(RegistryError::AbiHashMismatch { path, .. }) if path == second_path
            ));
            assert!(tampered.try_abi_ref(first_path).is_ok());
            assert!(tampered.abi_ref(&second_path).is_none());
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
        assert_eq!(
            weth_base.abi_ref().functions.len(),
            weth_disk.abi_ref().functions.len()
        );
        mem_registry.verify_all().unwrap();
        disk_registry.verify_all().unwrap();
    }

    #[test]
    fn from_in_memory_rejects_tampered_sha256_missing_abi_and_unsafe_paths() {
        let dir = contracts_dir();
        let manifest =
            ManifestFile::from_toml_str(&manifest_toml(predicted_address(), "")).unwrap();
        let manifest_json = serde_json::to_string(&manifest).unwrap();
        let erc20_path = "abis/standards/ERC20.json";
        let erc20_raw = fs::read_to_string(dir.join(erc20_path)).unwrap();
        let cid = ContractId::new("synthetic_guard_base").unwrap();

        // Missing ABI -> NotFound eagerly
        let empty: BTreeMap<String, String> = BTreeMap::new();
        assert!(matches!(
            ContractRegistry::from_in_memory(&manifest_json, &empty),
            Err(RegistryError::NotFound(p)) if p == erc20_path
        ));

        // Tampered ABI -> fails closed on first access, resolve, verify_all, AND eager loader
        let mut tampered: BTreeMap<String, String> = BTreeMap::new();
        tampered.insert(erc20_path.to_owned(), format!("{erc20_raw} "));
        let lazy_tampered = ContractRegistry::from_in_memory(&manifest_json, &tampered).unwrap();
        assert!(matches!(
            lazy_tampered.try_abi_arc(erc20_path),
            Err(RegistryError::AbiHashMismatch { .. })
        ));
        assert!(matches!(
            lazy_tampered.resolve(&ContractRef::Id(cid.clone())),
            Err(RegistryError::AbiHashMismatch { .. })
        ));
        assert!(lazy_tampered.contract_abi_arc(&cid).is_none());
        assert!(lazy_tampered.abi_arc(erc20_path).is_none());
        assert!(matches!(
            lazy_tampered.verify_all(),
            Err(RegistryError::AbiHashMismatch { .. })
        ));
        assert!(matches!(
            ContractRegistry::from_in_memory_verified(&manifest_json, &tampered),
            Err(RegistryError::AbiHashMismatch { .. })
        ));

        // Path traversal in manifest -> UnsafePath eagerly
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
        assert!(Arc::ptr_eq(&first.abi_arc(), &second.abi_arc()));
        assert!(Arc::ptr_eq(&first.abi_index_arc(), &second.abi_index_arc()));
    }

    #[test]
    fn lazy_disk_loader_defers_unaccessed_abis_and_fails_closed_on_tampered_disk_abi() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let dir = contracts_dir();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("hpm_reg_lazy_{nonce}"));
        let abis_dir = tmp.join("abis/standards");
        fs::create_dir_all(&abis_dir).unwrap();

        let erc20_raw = fs::read_to_string(dir.join("abis/standards/ERC20.json")).unwrap();
        // Tamper the ABI bytes on disk!
        fs::write(abis_dir.join("ERC20.json"), format!("{erc20_raw} ")).unwrap();
        let toml_src = manifest_toml(predicted_address(), "");
        fs::write(tmp.join("manifest.toml"), &toml_src).unwrap();

        // Lazy load succeeds on manifest metadata without reading the unaccessed ABI yet.
        let reg = ContractRegistry::load_from_dir(&tmp).unwrap();
        let cid = ContractId::new("synthetic_guard_base").unwrap();

        // First access MUST fail closed with exact AbiHashMismatch!
        assert!(matches!(
            reg.try_contract_abi_arc(&cid),
            Err(RegistryError::AbiHashMismatch { .. })
        ));
        assert!(matches!(
            reg.resolve(&ContractRef::Id(cid.clone())),
            Err(RegistryError::AbiHashMismatch { .. })
        ));
        assert!(reg.contract_abi_arc(&cid).is_none());
        assert!(matches!(
            reg.verify_all(),
            Err(RegistryError::AbiHashMismatch { .. })
        ));
        assert!(matches!(
            ContractRegistry::load_from_dir_verified(&tmp),
            Err(RegistryError::AbiHashMismatch { .. })
        ));

        // Restore valid ABI and write manifest.json newer/equal -> fast path succeeds!
        fs::write(abis_dir.join("ERC20.json"), &erc20_raw).unwrap();
        let parsed = ManifestFile::from_toml_str(&toml_src).unwrap();
        fs::write(
            tmp.join("manifest.json"),
            serde_json::to_string(&parsed).unwrap(),
        )
        .unwrap();
        let ok_reg = ContractRegistry::load_from_dir(&tmp).unwrap();
        assert!(
            ok_reg
                .try_contract_abi_arc(&cid)
                .unwrap()
                .function("balanceOf")
                .is_some()
        );
        ok_reg.verify_all().unwrap();

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end fresh-checkout TOML fallback test covering valid, missing, and tampered ABIs"
    )]
    fn toml_fallback_with_newer_mtime_preserves_lazy_disk_loading_and_rejects_tampered_abis() {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let dir = contracts_dir();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("hpm_reg_fresh_checkout_{nonce}"));
        let abis_dir = tmp.join("abis/standards");
        fs::create_dir_all(&abis_dir).unwrap();

        let erc20_raw = fs::read_to_string(dir.join("abis/standards/ERC20.json")).unwrap();
        let erc20_sha = hex::encode(Sha256::digest(erc20_raw.as_bytes()));
        fs::write(abis_dir.join("ERC20.json"), &erc20_raw).unwrap();
        // Write a tampered ABI on disk whose bytes disagree with the manifest SHA-256.
        fs::write(abis_dir.join("TamperedERC20.json"), format!("{erc20_raw} ")).unwrap();
        // Intentionally DO NOT create `abis/standards/NeverAccessedMissing.json` on disk:
        // if TOML fallback eagerly read ABIs, `load_from_dir` would fail immediately.

        let addr_valid = address!("1000000000000000000000000000000000000001");
        let addr_missing = address!("2000000000000000000000000000000000000002");
        let addr_tampered = address!("3000000000000000000000000000000000000003");
        let codehash = keccak256(RUNTIME);

        let build_manifest_toml = |verified_block: u64| -> String {
            format!(
                r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"
standards = []

[verified_blocks]
"8453" = {verified_block}

[[contracts]]
id = "valid_erc20_base"
protocol = "hpm"
version = "1"
tier = 1
archetype = "PostConditionGuard"
chain_id = 8453
chain_name = "base"
address = "{addr_valid}"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{erc20_sha}"
abi_entries = 11
abi_source = "first-party:test"
codehash = "{codehash}"
proxy_kind = "None"
verified_at_block = {verified_block}
verified_rpc = "https://mainnet.base.org"
source_repo = "test/test"

[[contracts]]
id = "unaccessed_missing_base"
protocol = "hpm"
version = "1"
tier = 1
archetype = "PostConditionGuard"
chain_id = 8453
chain_name = "base"
address = "{addr_missing}"
abi_path = "abis/standards/NeverAccessedMissing.json"
abi_sha256 = "{erc20_sha}"
abi_entries = 11
abi_source = "first-party:test"
codehash = "{codehash}"
proxy_kind = "None"
verified_at_block = {verified_block}
verified_rpc = "https://mainnet.base.org"
source_repo = "test/test"

[[contracts]]
id = "tampered_abi_base"
protocol = "hpm"
version = "1"
tier = 1
archetype = "PostConditionGuard"
chain_id = 8453
chain_name = "base"
address = "{addr_tampered}"
abi_path = "abis/standards/TamperedERC20.json"
abi_sha256 = "{erc20_sha}"
abi_entries = 11
abi_source = "first-party:test"
codehash = "{codehash}"
proxy_kind = "None"
verified_at_block = {verified_block}
verified_rpc = "https://mainnet.base.org"
source_repo = "test/test"
"#,
                addr_valid = addr_valid.to_checksum(None),
                addr_missing = addr_missing.to_checksum(None),
                addr_tampered = addr_tampered.to_checksum(None),
            )
        };

        // Write stale manifest.json (older verified_block & older mtime) and newer manifest.toml
        // simulating a fresh git checkout where manifest.toml is written after manifest.json.
        let stale_json_manifest =
            ManifestFile::from_toml_str(&build_manifest_toml(64_000_000)).unwrap();
        let json_path = tmp.join("manifest.json");
        fs::write(
            &json_path,
            serde_json::to_string(&stale_json_manifest).unwrap(),
        )
        .unwrap();

        let toml_path = tmp.join("manifest.toml");
        fs::write(&toml_path, build_manifest_toml(64_184_800)).unwrap();

        let now = SystemTime::now();
        let older = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        let newer = now + Duration::from_secs(60);
        fs::OpenOptions::new()
            .write(true)
            .open(&json_path)
            .unwrap()
            .set_modified(older)
            .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&toml_path)
            .unwrap()
            .set_modified(newer)
            .unwrap();

        // 1. Load MUST succeed using newer manifest.toml WITHOUT reading unaccessed ABIs from disk!
        let reg = ContractRegistry::load_from_dir(&tmp).unwrap();
        assert_eq!(
            reg.verified_blocks().get(&ChainId(8453)),
            Some(&64_184_800),
            "newer manifest.toml must take precedence over stale manifest.json"
        );

        let valid_id = ContractId::new("valid_erc20_base").unwrap();
        let missing_id = ContractId::new("unaccessed_missing_base").unwrap();
        let tampered_id = ContractId::new("tampered_abi_base").unwrap();

        // 2. Accessing the valid ABI reads from disk, verifies SHA-256, and parses cleanly.
        assert!(
            reg.try_contract_abi_arc(&valid_id)
                .unwrap()
                .function("balanceOf")
                .is_some()
        );

        // 3. Accessing the tampered ABI fails closed with exact AbiHashMismatch!
        assert!(matches!(
            reg.try_contract_abi_arc(&tampered_id),
            Err(RegistryError::AbiHashMismatch { .. })
        ));
        assert!(matches!(
            reg.resolve(&ContractRef::Id(tampered_id.clone())),
            Err(RegistryError::AbiHashMismatch { .. })
        ));
        assert!(reg.contract_abi_arc(&tampered_id).is_none());

        // 4. Accessing the missing ABI fails closed with Io(NotFound) only upon access!
        assert!(matches!(
            reg.try_contract_abi_arc(&missing_id),
            Err(RegistryError::Io { .. })
        ));
        assert!(reg.contract_abi_arc(&missing_id).is_none());

        // 5. Eager verification gates fail closed across all registered ABIs.
        assert!(reg.verify_all().is_err());
        assert!(ContractRegistry::load_from_dir_verified(&tmp).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "fresh-checkout matching manifest lazy load + manifest.toml edit pickup test"
    )]
    fn fresh_checkout_matching_manifest_stays_lazy_and_picks_up_toml_edits() {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let dir = contracts_dir();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("hpm_reg_fresh_matching_edit_{nonce}"));
        let abis_dir = tmp.join("abis/standards");
        fs::create_dir_all(&abis_dir).unwrap();

        let erc20_raw = fs::read_to_string(dir.join("abis/standards/ERC20.json")).unwrap();
        let erc20_sha = hex::encode(Sha256::digest(erc20_raw.as_bytes()));
        fs::write(abis_dir.join("ERC20.json"), &erc20_raw).unwrap();
        let codehash = keccak256(RUNTIME);
        let addr_valid = address!("1000000000000000000000000000000000000011");
        let addr_unaccessed = address!("2000000000000000000000000000000000000022");

        let build_toml = |verified_block: u64, contract_id: &str| {
            format!(
                r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"
standards = []

[verified_blocks]
"8453" = {verified_block}

[[contracts]]
id = "{contract_id}"
protocol = "hpm"
version = "1"
tier = 1
archetype = "PostConditionGuard"
chain_id = 8453
chain_name = "base"
address = "{addr_valid}"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "{erc20_sha}"
abi_entries = 11
abi_source = "first-party:test"
codehash = "{codehash}"
proxy_kind = "None"
verified_at_block = {verified_block}
verified_rpc = "https://mainnet.base.org"
source_repo = "test/test"

[[contracts]]
id = "unaccessed_lazy_sentinel"
protocol = "hpm"
version = "1"
tier = 1
archetype = "PostConditionGuard"
chain_id = 8453
chain_name = "base"
address = "{addr_unaccessed}"
abi_path = "abis/standards/NeverTouchedOnCheckout.json"
abi_sha256 = "{erc20_sha}"
abi_entries = 11
abi_source = "first-party:test"
codehash = "{codehash}"
proxy_kind = "None"
verified_at_block = {verified_block}
verified_rpc = "https://mainnet.base.org"
source_repo = "test/test"
"#,
                addr_valid = addr_valid.to_checksum(None),
                addr_unaccessed = addr_unaccessed.to_checksum(None),
            )
        };

        // 1. Fresh checkout simulation: matching manifest.json and manifest.toml where
        //    manifest.toml has a 2 ms newer mtime (git alphabetical checkout order).
        let initial_toml = build_toml(64_100_000, "checkout_erc20_v1");
        let matching_manifest = ManifestFile::from_toml_str(&initial_toml).unwrap();
        let json_path = tmp.join("manifest.json");
        let toml_path = tmp.join("manifest.toml");
        fs::write(
            &json_path,
            serde_json::to_string(&matching_manifest).unwrap(),
        )
        .unwrap();
        fs::write(&toml_path, &initial_toml).unwrap();

        let base_time = SystemTime::now();
        let two_ms_later = base_time + Duration::from_millis(2);
        fs::OpenOptions::new()
            .write(true)
            .open(&json_path)
            .unwrap()
            .set_modified(base_time)
            .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&toml_path)
            .unwrap()
            .set_modified(two_ms_later)
            .unwrap();

        // Must stay lazy (missing NeverTouchedOnCheckout.json is NOT eagerly read).
        let checkout_reg = ContractRegistry::load_from_dir(&tmp).unwrap();
        assert_eq!(
            checkout_reg.verified_blocks().get(&ChainId(8453)),
            Some(&64_100_000)
        );
        let v1_id = ContractId::new("checkout_erc20_v1").unwrap();
        assert!(
            checkout_reg
                .try_contract_abi_arc(&v1_id)
                .unwrap()
                .function("balanceOf")
                .is_some()
        );

        // 2. Edit manifest.toml with different content (updated verified_block & contract id):
        //    load_from_dir MUST pick up the edit immediately while preserving lazy disk loading.
        let edited_toml = build_toml(64_200_000, "edited_erc20_v2");
        fs::write(&toml_path, &edited_toml).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&toml_path)
            .unwrap()
            .set_modified(base_time + Duration::from_secs(5))
            .unwrap();

        let edited_reg = ContractRegistry::load_from_dir(&tmp).unwrap();
        assert_eq!(
            edited_reg.verified_blocks().get(&ChainId(8453)),
            Some(&64_200_000),
            "edited manifest.toml must supersede older manifest.json"
        );
        let v2_id = ContractId::new("edited_erc20_v2").unwrap();
        assert!(edited_reg.get_by_id(&v1_id).is_none());
        assert!(edited_reg.get_by_id(&v2_id).is_some());
        assert!(
            edited_reg
                .try_contract_abi_arc(&v2_id)
                .unwrap()
                .function("transfer")
                .is_some()
        );

        let _ = fs::remove_dir_all(&tmp);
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

    #[cfg(unix)]
    #[test]
    fn lazy_abi_loader_rejects_intermediate_directory_and_leaf_symlinks_fail_closed() {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let dir = contracts_dir();
        let erc20_raw = fs::read_to_string(dir.join("abis/standards/ERC20.json")).unwrap();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("hpm_reg_symlink_escape_{nonce}"));
        let outside = std::env::temp_dir().join(format!("hpm_reg_symlink_outside_{nonce}"));
        fs::create_dir_all(base.join("abis")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("ERC20.json"), &erc20_raw).unwrap();

        // 1. Intermediate directory symlink (`abis/standards -> outside`) with valid leaf bytes:
        // MUST fail closed with `RegistryError::UnsafePath` even when SHA-256 matches!
        symlink(&outside, base.join("abis/standards")).unwrap();
        let manifest =
            ManifestFile::from_toml_str(&manifest_toml(predicted_address(), "")).unwrap();
        fs::write(
            base.join("manifest.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();

        let reg = ContractRegistry::load_from_dir(&base).unwrap();
        let cid = ContractId::new("synthetic_guard_base").unwrap();
        assert!(matches!(
            reg.try_contract_abi_arc(&cid),
            Err(RegistryError::UnsafePath(_))
        ));
        assert!(matches!(
            reg.resolve(&ContractRef::Id(cid.clone())),
            Err(RegistryError::UnsafePath(_))
        ));
        assert!(reg.contract_abi_arc(&cid).is_none());
        assert!(matches!(
            reg.verify_all(),
            Err(RegistryError::UnsafePath(_))
        ));
        assert!(matches!(
            ContractRegistry::load_from_dir_verified(&base),
            Err(RegistryError::UnsafePath(_))
        ));

        // 2. Real intermediate directory + symlinked leaf file (`abis/standards/ERC20.json -> outside/ERC20.json`):
        // MUST also fail closed with `RegistryError::UnsafePath`.
        fs::remove_file(base.join("abis/standards")).unwrap();
        fs::create_dir_all(base.join("abis/standards")).unwrap();
        symlink(
            outside.join("ERC20.json"),
            base.join("abis/standards/ERC20.json"),
        )
        .unwrap();

        let reg_leaf = ContractRegistry::load_from_dir(&base).unwrap();
        assert!(matches!(
            reg_leaf.try_contract_abi_arc(&cid),
            Err(RegistryError::UnsafePath(_))
        ));
        assert!(matches!(
            reg_leaf.verify_all(),
            Err(RegistryError::UnsafePath(_))
        ));

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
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

    #[test]
    fn share_and_clone_reuse_underlying_arc_without_deep_copy() {
        let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("contracts");
        let reg = ContractRegistry::load_from_dir(&contracts_dir).unwrap();
        let shared = reg.share();
        let cloned = reg.clone();
        assert!(reg.ptr_eq(&shared));
        assert!(reg.ptr_eq(&cloned));
        assert_eq!(reg.contract_count(), shared.contract_count());
        assert_eq!(reg.schema_version(), cloned.schema_version());
    }
}
