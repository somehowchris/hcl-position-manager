//! Engine-agnostic static-dispatch simulation state backends and zero-clone `CoW` overlays (zero
//! `dyn`, zero `revm` or `evm2` types in public signatures):
//!
//! 1. [`SimBytecode`] and [`SimAccountInfo`]: `Arc`-backed bytecode and code-stripped account info
//!    (`TMPO19-13`, `TMPO19-19`, `TMPO19-29`).
//! 2. [`SimStateRead`]: static-dispatch `&self` state read trait bridged into `evm2` through
//!    [`LayeredOverlayDb`] (zero `dyn`).
//! 3. [`CoWStateDelta`] and [`LayeredOverlayDb`]: zero-clone L0 -> L1 -> L2 -> active overlay stack
//!    with explicit `None` deletion and storage-wipe shadowing.
//! 4. [`OfflineWitnessDb`], [`ErpcForkDb`], and [`SimBackendDb`]: deterministic witness DB and
//!    EIP-1898 block-hash-pinned RPC-only DB with parallelized account fetches and explicit cache
//!    invalidation (`TMPO19-24`).

use core::cell::RefCell;
use core::cmp::Ordering;
use core::convert::Infallible;
use core::fmt;
use core::hash::{BuildHasher, Hash, Hasher};
use core::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread;

use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use alloy_rpc_types_eth::TransactionRequest;
use evm2::bytecode::Bytecode as Evm2Bytecode;
use evm2::evm::{
    AccountChangeRef, AccountInfo as Evm2AccountInfo, DatabaseRef as Evm2DatabaseRef,
    StateChangeSink, StorageChange,
};
use hashbrown::hash_map::Entry as HashMapEntry;
use hashbrown::hash_table::Entry as HashTableEntry;
use hashbrown::{DefaultHashBuilder, HashMap, HashTable};
use hpm_execution_ir::LoweredBundle;
use hpm_rpc::{ErpcClient, PinnedGasQuote, PrefetchedStateBatch, SnapshotHeader};
use parking_lot::{Mutex, RwLock};
use tokio::sync::{Semaphore, mpsc as tokio_mpsc};

use crate::error::SimError;
use crate::pipeline::{SimulationRequest, collect_bundle_prefetch_plan};

const CACHE_SHARDS: usize = 16;
const CACHE_SHARD_MASK: u64 = 0x0f;

type ShardTable<K, V> = RwLock<HashTable<(K, V)>>;

/// Cache-line aligned shard wrapper eliminating false sharing across adjacent `ShardedMap` locks.
#[repr(align(64))]
struct CachePaddedShard<K, V>(ShardTable<K, V>);

/// 16-way sharded concurrent hash table backed by independent cache-line padded
/// `parking_lot::RwLock`s and a single `foldhash` computation per lookup/insert so parallel
/// candidate simulations read and populate shared L0 caches without convoying or double-hashing.
pub(crate) struct ShardedMap<K, V> {
    hasher: DefaultHashBuilder,
    shards: [CachePaddedShard<K, V>; CACHE_SHARDS],
}

impl<K, V> fmt::Debug for ShardedMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedMap")
            .field("shards", &CACHE_SHARDS)
            .finish_non_exhaustive()
    }
}

impl<K, V> Default for ShardedMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> ShardedMap<K, V> {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            hasher: DefaultHashBuilder::default(),
            shards: core::array::from_fn(|_| CachePaddedShard(RwLock::new(HashTable::new()))),
        }
    }

    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            shard.0.write().clear();
        }
    }
}

impl<K: Eq + Hash, V> ShardedMap<K, V> {
    #[inline]
    fn hash_and_shard(&self, key: &K) -> Option<(u64, &ShardTable<K, V>)> {
        let hash = self.hasher.hash_one(key);
        // Bits 32..36 are disjoint from both hashbrown's low bucket bits and top 7 H2 tag bits.
        let idx = usize::try_from((hash >> 32) & CACHE_SHARD_MASK).unwrap_or(0);
        self.shards.get(idx).map(|shard| (hash, &shard.0))
    }

    #[inline]
    pub(crate) fn get_with<R>(&self, key: &K, f: impl FnOnce(&V) -> R) -> Option<R> {
        let (hash, shard) = self.hash_and_shard(key)?;
        let guard = shard.read();
        guard.find(hash, |(k, _)| k == key).map(|(_, v)| f(v))
    }

    #[inline]
    pub(crate) fn insert(&self, key: K, value: V) {
        if let Some((hash, shard)) = self.hash_and_shard(&key) {
            let mut guard = shard.write();
            match guard.entry(hash, |(k, _)| k == &key, |(k, _)| self.hasher.hash_one(k)) {
                HashTableEntry::Occupied(mut occ) => {
                    occ.get_mut().1 = value;
                }
                HashTableEntry::Vacant(vac) => {
                    vac.insert((key, value));
                }
            }
        }
    }
}

impl<K: Eq + Hash, V: Copy> ShardedMap<K, V> {
    #[inline]
    pub(crate) fn get_copied(&self, key: &K) -> Option<V> {
        let (hash, shard) = self.hash_and_shard(key)?;
        shard.read().find(hash, |(k, _)| k == key).map(|(_, v)| *v)
    }
}

/// Policy controlling how [`OfflineWitnessDb`] responds when simulation requests an account that
/// was not explicitly registered in the witness snapshot.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed witness miss handling policy ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WitnessMissPolicy {
    /// Strict fail-closed (`SPEC-03 §1` default): any unwitnessed account, codehash, or block hash
    /// returns `Err(SimError::MissingWitness)` — NEVER a silent empty account.
    FailClosed,
    /// Treats unwitnessed non-contract accounts (e.g., fresh recipient EOAs or block fee vaults in
    /// unit tests) as empty accounts (`Ok(None)`), while still failing closed on missing codehashes.
    AllowEmptyAccountLookup,
}

/// Engine-agnostic, `Arc`-shared runtime bytecode container backed by `evm2`'s lazily analyzed
/// jump-table representation.
///
/// Cloning and sharing are `O(1)` reference-count increments (`Arc::clone`).
pub struct SimBytecode {
    inner: Arc<Evm2Bytecode>,
}

impl Clone for SimBytecode {
    #[inline]
    fn clone(&self) -> Self {
        self.share()
    }
}

impl Default for SimBytecode {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for SimBytecode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimBytecode")
            .field("len", &self.len())
            .field("is_eip7702", &self.is_eip7702())
            .finish()
    }
}

impl PartialEq for SimBytecode {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.original_byte_slice() == other.original_byte_slice()
    }
}

impl Eq for SimBytecode {}

impl PartialOrd for SimBytecode {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SimBytecode {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.original_byte_slice().cmp(other.original_byte_slice())
    }
}

impl Hash for SimBytecode {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.original_byte_slice().hash(state);
    }
}

impl SimBytecode {
    /// Returns a shared empty bytecode (`len == 0`, hash == `KECCAK256_EMPTY`).
    #[must_use]
    pub fn empty() -> Self {
        static EMPTY: OnceLock<Arc<Evm2Bytecode>> = OnceLock::new();
        let inner = EMPTY.get_or_init(|| Arc::new(Evm2Bytecode::new()));
        Self {
            inner: Arc::clone(inner),
        }
    }

    /// Decodes `bytes` strictly, rejecting malformed EIP-7702 delegation designators fail-closed
    /// with [`SimError::InvalidTxEnv`] (`FC-08`).
    ///
    /// # Errors
    ///
    /// Returns [`SimError::InvalidTxEnv`] when `bytes` begins with the EIP-7702 magic (`0xEF01`)
    /// but is not a valid 23-byte delegation designator.
    pub fn from_raw_checked(bytes: Bytes) -> Result<Self, SimError> {
        let code = Evm2Bytecode::new_raw_checked(bytes).map_err(|err| {
            SimError::InvalidTxEnv(format!("malformed contract/delegation bytecode: {err}"))
        })?;
        Ok(Self::from_evm2(code))
    }

    /// Decodes runtime bytecode already stored on chain (live RPC state).
    ///
    /// Valid EIP-7702 delegation designators decode as EIP-7702 bytecode; any other byte sequence
    /// (including pre-EIP-3541 legacy contracts starting with `0xEF`) is preserved as legacy code.
    #[must_use]
    pub fn from_stored(bytes: Bytes) -> Self {
        Self::from_evm2(Evm2Bytecode::from_stored(bytes))
    }

    /// Decodes stored runtime bytecode and cryptographically verifies that
    /// `keccak256(bytes) == expected_hash` once, caching the verified digest inside the internal
    /// `OnceLock<B256>`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::VerificationFailed`] (`E3031`) when the true `keccak256` digest of
    /// `bytes` differs from `expected_hash`.
    pub fn from_stored_verified(bytes: Bytes, expected_hash: B256) -> Result<Self, SimError> {
        let code = Self::from_stored(bytes);
        code.verify_code_hash(expected_hash)?;
        Ok(code)
    }

    /// Wraps raw bytes unconditionally as legacy bytecode (for negative security tests that seed
    /// malformed delegation prefixes directly).
    #[must_use]
    pub fn from_legacy_unchecked(bytes: Bytes) -> Self {
        Self::from_evm2(Evm2Bytecode::new_legacy(bytes))
    }

    /// Constructs a valid 23-byte EIP-7702 delegation designator pointing at `delegate`.
    #[must_use]
    pub fn from_eip7702(delegate: Address) -> Self {
        Self::from_evm2(Evm2Bytecode::new_eip7702(delegate))
    }

    /// Cheap `O(1)` shared handle (`Arc::clone`).
    #[must_use]
    #[inline]
    pub fn share(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Pre-seeds the cached keccak256 hash using the true digest of [`Self::original_byte_slice`].
    ///
    /// Computes `keccak256` at most once and caches it inside `Evm2Bytecode`'s internal
    /// `OnceLock<B256>`, so subsequent calls are an `O(1)` atomic load and a mismatched
    /// caller-supplied hash can never poison cached verification hashes.
    #[inline]
    pub fn seed_hash(&self, _hash: B256) {
        let _ = self.inner.hash_slow();
    }

    /// Cryptographically verifies that this bytecode's true `keccak256` digest equals
    /// `expected_hash`, computing and caching `keccak256` at most once via `OnceLock<B256>`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::VerificationFailed`] (`E3031`) when the true digest differs from
    /// `expected_hash`.
    #[inline]
    pub fn verify_code_hash(&self, expected_hash: B256) -> Result<(), SimError> {
        let actual = self.code_hash();
        if actual != expected_hash {
            return Err(SimError::VerificationFailed {
                code: hpm_domain::DiagCode::E3031,
                address: Address::ZERO,
                detail: format!(
                    "bytecode keccak256 {actual:#x} disagrees with expected code_hash {expected_hash:#x}"
                ),
            });
        }
        Ok(())
    }

    /// Internal fast-path hash seed used only immediately after computing `keccak256` over the
    /// exact same bytecode bytes.
    #[inline]
    pub(crate) fn seed_verified_hash(&self, hash: B256) {
        self.inner.seed_hash(hash);
    }

    /// Returns the keccak256 hash of [`Self::original_byte_slice`], computing and caching it on
    /// first access.
    #[must_use]
    #[inline]
    pub fn code_hash(&self) -> B256 {
        self.inner.hash_slow()
    }

    /// Returns the unpadded runtime bytecode bytes as a slice.
    #[must_use]
    #[inline]
    pub fn original_byte_slice(&self) -> &[u8] {
        self.inner.original_byte_slice()
    }

    /// Returns the unpadded runtime bytecode bytes as an owned [`Bytes`] slice.
    #[must_use]
    #[inline]
    pub fn original_bytes(&self) -> Bytes {
        self.inner.original_bytes()
    }

    /// Returns `true` iff the original runtime bytecode has zero length.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns the length of the original unpadded runtime bytecode in bytes.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` iff this bytecode is a valid EIP-7702 delegation designator.
    #[must_use]
    #[inline]
    pub fn is_eip7702(&self) -> bool {
        self.inner.is_eip7702()
    }

    /// Returns the delegated target address iff this bytecode is an EIP-7702 designator.
    #[must_use]
    #[inline]
    pub fn eip7702_address(&self) -> Option<Address> {
        self.inner.eip7702_address()
    }

    #[inline]
    pub(crate) fn from_evm2(bytecode: Evm2Bytecode) -> Self {
        if bytecode.is_empty() {
            Self::empty()
        } else {
            Self {
                inner: Arc::new(bytecode),
            }
        }
    }

    #[inline]
    pub(crate) fn to_evm2(&self) -> Evm2Bytecode {
        clone_evm2_bytecode(&self.inner)
    }
}

#[inline]
fn clone_evm2_bytecode(code: &Evm2Bytecode) -> Evm2Bytecode {
    code.clone()
}

/// Engine-agnostic Ethereum account header (`balance`, `nonce`, `code_hash`, optional cached
/// [`SimBytecode`]).
///
/// Equality compares `(balance, nonce, normalized_code_hash)` and ignores `code` so code-stripped
/// cache entries (`TMPO19-29`) compare equal to populated entries.
#[derive(Clone, Debug)]
pub struct SimAccountInfo {
    /// Native balance in wei.
    pub balance: U256,
    /// Account transaction / contract creation nonce.
    pub nonce: u64,
    /// Keccak256 hash of the account's runtime bytecode (or [`KECCAK256_EMPTY`] for EOAs).
    pub code_hash: B256,
    /// Optional inline bytecode cache. State caches strip this to `None` (`TMPO19-29`) and resolve
    /// runtime code on demand through [`SimStateRead::code_by_hash`].
    pub code: Option<SimBytecode>,
}

impl Default for SimAccountInfo {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl PartialEq for SimAccountInfo {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.balance == other.balance
            && self.nonce == other.nonce
            && self.normalized_code_hash() == other.normalized_code_hash()
    }
}

impl Eq for SimAccountInfo {}

impl SimAccountInfo {
    /// Creates an empty account header (`balance = 0`, `nonce = 0`, `code_hash = KECCAK256_EMPTY`,
    /// `code = None`).
    #[must_use]
    #[inline]
    pub const fn empty() -> Self {
        Self {
            balance: U256::ZERO,
            nonce: 0,
            code_hash: KECCAK256_EMPTY,
            code: None,
        }
    }

    /// Creates a [`SimAccountInfo`] with explicit fields.
    #[must_use]
    #[inline]
    pub const fn new(
        balance: U256,
        nonce: u64,
        code_hash: B256,
        code: Option<SimBytecode>,
    ) -> Self {
        Self {
            balance,
            nonce,
            code_hash,
            code,
        }
    }

    /// Creates an EOA header with `balance`, zero nonce, and empty codehash.
    #[must_use]
    #[inline]
    pub const fn from_balance(balance: U256) -> Self {
        Self {
            balance,
            nonce: 0,
            code_hash: KECCAK256_EMPTY,
            code: None,
        }
    }

    /// Returns `self.code_hash`, normalizing `B256::ZERO` to [`KECCAK256_EMPTY`].
    #[must_use]
    #[inline]
    pub fn normalized_code_hash(&self) -> B256 {
        if self.code_hash.is_zero() {
            KECCAK256_EMPTY
        } else {
            self.code_hash
        }
    }

    /// Returns `true` iff this account has no deployed code (`KECCAK256_EMPTY` or `B256::ZERO`).
    #[must_use]
    #[inline]
    pub fn is_empty_code_hash(&self) -> bool {
        self.code_hash == KECCAK256_EMPTY || self.code_hash.is_zero()
    }

    /// Returns `true` iff this account is empty under EIP-161 (`balance == 0 && nonce == 0 &&
    /// empty code`).
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.balance.is_zero() && self.nonce == 0 && self.is_empty_code_hash()
    }

    /// Copies account metadata with `code` stripped to `None` (`TMPO19-29`, zero heap allocation).
    #[must_use]
    #[inline]
    pub const fn without_code(&self) -> Self {
        Self {
            balance: self.balance,
            nonce: self.nonce,
            code_hash: self.code_hash,
            code: None,
        }
    }

    /// Cheap `O(1)` copy sharing any attached [`SimBytecode`] via `Arc::clone`.
    #[must_use]
    #[inline]
    pub fn share(&self) -> Self {
        Self {
            balance: self.balance,
            nonce: self.nonce,
            code_hash: self.code_hash,
            code: self.code.as_ref().map(SimBytecode::share),
        }
    }

    #[inline]
    pub(crate) fn to_evm2_no_code(&self) -> Evm2AccountInfo {
        Evm2AccountInfo::new(self.balance, self.nonce, self.normalized_code_hash(), None)
    }

    #[inline]
    pub(crate) fn from_evm2_no_code(info: &Evm2AccountInfo) -> Self {
        let code_hash = if info.code_hash.is_zero() {
            KECCAK256_EMPTY
        } else {
            info.code_hash
        };
        Self {
            balance: info.balance,
            nonce: info.nonce,
            code_hash,
            code: None,
        }
    }
}

/// Static-dispatch read-only state database trait (zero `dyn`, zero `evm2`/`revm` types in public
/// signatures).
///
/// Implementors MUST uphold:
/// - `TMPO19-13` / `TMPO19-19`: non-existent accounts return `Ok(None)`, never `Ok(Some(empty))`.
/// - `TMPO19-29`: returned [`SimAccountInfo`] has `code: None`; runtime bytecode is fetched via
///   [`Self::code_by_hash`].
pub trait SimStateRead {
    /// Reads basic account metadata (`balance`, `nonce`, `code_hash`) for `address`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::MissingWitness`], [`SimError::RpcUnavailable`], or
    /// [`SimError::ReorgDetected`] when the underlying backend cannot serve the read.
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError>;

    /// Reads runtime bytecode indexed by `code_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::MissingWitness`] when a non-empty `code_hash` is absent.
    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError>;

    /// Reads a 256-bit persistent storage slot for `(address, slot)`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::MissingWitness`] or [`SimError::RpcUnavailable`] on state fetch failure.
    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError>;

    /// Reads the canonical historical block hash for `BLOCKHASH(number)`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::MissingWitness`], [`SimError::RpcUnavailable`], or
    /// [`SimError::ReorgDetected`] if the block hash cannot be verified.
    fn block_hash(&self, number: u64) -> Result<B256, SimError>;
}

impl<T: SimStateRead + ?Sized> SimStateRead for &T {
    #[inline]
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        (**self).basic_account(address)
    }

    #[inline]
    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        (**self).code_by_hash(code_hash)
    }

    #[inline]
    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        (**self).storage_at(address, slot)
    }

    #[inline]
    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        (**self).block_hash(number)
    }
}

impl<T: SimStateRead + ?Sized> SimStateRead for Arc<T> {
    #[inline]
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        (**self).basic_account(address)
    }

    #[inline]
    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        (**self).code_by_hash(code_hash)
    }

    #[inline]
    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        (**self).storage_at(address, slot)
    }

    #[inline]
    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        (**self).block_hash(number)
    }
}

/// Static-dispatch bridge adapting any [`SimStateRead`] into `evm2::evm::DatabaseRef<Error = SimError>`.
///
/// Optionally captures the first typed [`SimError`] into a caller-supplied mutex slot so callers
/// recover exact error variants (`MissingWitness`, `RpcUnavailable`, `ReorgDetected`) from
/// `evm2::registry::HandlerError::Database` with ZERO `dyn` / `downcast_ref`.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct SimDbAdapter<'a, D: SimStateRead> {
    inner: &'a D,
    last_error: Option<&'a Mutex<Option<SimError>>>,
}

#[cfg(test)]
impl<'a, D: SimStateRead> SimDbAdapter<'a, D> {
    /// Wraps `inner` with an external slot capturing the first database [`SimError`].
    #[must_use]
    #[inline]
    pub(crate) const fn with_error_slot(
        inner: &'a D,
        last_error: &'a Mutex<Option<SimError>>,
    ) -> Self {
        Self {
            inner,
            last_error: Some(last_error),
        }
    }

    fn record_error(&self, err: SimError) -> SimError {
        if let Some(slot) = self.last_error {
            let mut guard = slot.lock();
            if guard.is_none() {
                *guard = Some(err.clone());
            }
        }
        err
    }
}

#[cfg(test)]
impl<D: SimStateRead> Evm2DatabaseRef for SimDbAdapter<'_, D> {
    type Error = SimError;

    #[inline]
    fn is_fatal(error: &Self::Error) -> bool {
        error.is_fatal()
    }

    #[inline]
    fn get_account(&self, address: &Address) -> Result<Option<Evm2AccountInfo>, Self::Error> {
        match self.inner.basic_account(*address) {
            Ok(info) => Ok(info.map(|acc| acc.to_evm2_no_code())),
            Err(err) => Err(self.record_error(err)),
        }
    }

    #[inline]
    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Evm2Bytecode, Self::Error> {
        if *code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(Evm2Bytecode::new());
        }
        match self.inner.code_by_hash(*code_hash) {
            Ok(code) => Ok(code.to_evm2()),
            Err(err) => Err(self.record_error(err)),
        }
    }

    #[inline]
    fn get_storage(&self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        self.inner
            .storage_at(*address, *key)
            .map_err(|err| self.record_error(err))
    }

    #[inline]
    fn get_block_hash(&self, number: &U256) -> Result<B256, Self::Error> {
        let Ok(block_num) = u64::try_from(*number) else {
            return Ok(B256::ZERO);
        };
        self.inner
            .block_hash(block_num)
            .map_err(|err| self.record_error(err))
    }
}

/// Per-account persistent storage overlay inside a [`CoWStateDelta`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountStorageOverlay {
    /// When `true`, all pre-existing storage slots in lower overlay layers are wiped to zero;
    /// only slots explicitly inserted in [`Self::slots`] remain non-zero.
    pub wiped: bool,
    /// Written storage slots `(slot -> value)`.
    pub slots: HashMap<U256, U256>,
}

impl AccountStorageOverlay {
    /// Creates an empty, non-wiped storage overlay.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a wiped storage overlay shadowing all lower-layer slots to zero.
    #[must_use]
    pub fn wiped() -> Self {
        Self {
            wiped: true,
            slots: HashMap::new(),
        }
    }

    /// Returns `true` iff this overlay neither wiped storage nor wrote any slots.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.wiped && self.slots.is_empty()
    }

    /// Clears all recorded slots and marks this account's lower-layer storage as wiped.
    pub fn clear_and_wipe(&mut self) {
        self.slots.clear();
        self.wiped = true;
    }
}

/// Aggregated state-change summary computed from a [`CoWStateDelta`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateDiffSummary {
    /// Number of distinct accounts touched or modified.
    pub touched_accounts: usize,
    /// Total persistent storage slot writes recorded.
    pub storage_writes: usize,
    /// Newly created contracts `(address, code_hash)`.
    pub created_contracts: Vec<(Address, B256)>,
    /// Number of committed account self-destruct transitions.
    pub selfdestructs: usize,
    /// Total positive native-balance inflow (in wei) credited across accounts.
    pub native_value_moved: U256,
}

/// Lifecycle classification of a single account transition recorded into [`CoWStateDelta`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum AccountTransitionLifecycle {
    /// Existing account modified without creation or self-destruct.
    Existing,
    /// Account created in this transaction.
    Created,
    /// Account self-destructed in this transaction.
    SelfDestructed,
    /// Account both created and self-destructed in the same transaction (EIP-6780).
    CreatedAndSelfDestructed,
}

impl AccountTransitionLifecycle {
    #[inline]
    pub(crate) const fn is_created(self) -> bool {
        matches!(self, Self::Created | Self::CreatedAndSelfDestructed)
    }

    #[inline]
    pub(crate) const fn is_selfdestructed(self) -> bool {
        matches!(self, Self::SelfDestructed | Self::CreatedAndSelfDestructed)
    }
}

/// Copy-on-write state delta capturing account transitions, wiped/updated storage slots, newly
/// deployed contracts, and optional block-hash overrides without mutating the shared base state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoWStateDelta {
    /// Account overrides (`Some(info)` with `code: None` per `TMPO19-29`, or `None` for explicit
    /// deletion shadowing lower layers per `TMPO19-13`/`19`).
    pub accounts: HashMap<Address, Option<SimAccountInfo>>,
    /// Per-account storage overrides and wipe flags.
    pub storage: HashMap<Address, AccountStorageOverlay>,
    /// Newly deployed or seeded bytecodes indexed by `keccak256(bytecode)`.
    pub contracts: HashMap<B256, SimBytecode>,
    /// Optional block-hash overrides for `BLOCKHASH(number)`.
    pub block_hashes: HashMap<u64, B256>,
    /// Exact count of `None` (explicitly deleted) entries currently in [`Self::accounts`], so
    /// [`LayeredOverlayDb::storage_at`] skips its secondary `accounts` probe when zero.
    deleted_accounts: u32,
    /// Cumulative storage writes observed across applied transitions.
    storage_writes: usize,
    /// Contracts created across applied transitions `(address, code_hash)`.
    created_contracts: Vec<(Address, B256)>,
    /// Number of committed self-destructs observed.
    selfdestructs: usize,
    /// Cumulative positive native ETH balance increases across applied transitions.
    native_value_moved: U256,
}

impl CoWStateDelta {
    /// Creates an empty [`CoWStateDelta`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no accounts, storage overlays, contracts, or block hashes are recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
            && self.storage.is_empty()
            && self.contracts.is_empty()
            && self.block_hashes.is_empty()
    }

    /// Clears all state overrides and summary counters while retaining allocated map capacity.
    pub fn clear(&mut self) {
        self.accounts.clear();
        self.storage.clear();
        self.contracts.clear();
        self.block_hashes.clear();
        self.deleted_accounts = 0;
        self.storage_writes = 0;
        self.created_contracts.clear();
        self.selfdestructs = 0;
        self.native_value_moved = U256::ZERO;
    }

    #[inline]
    fn set_account_entry(&mut self, address: Address, entry: Option<SimAccountInfo>) {
        let new_is_deleted = entry.is_none();
        let prev_was_deleted = matches!(self.accounts.insert(address, entry), Some(None));
        match (prev_was_deleted, new_is_deleted) {
            (false, true) => {
                self.deleted_accounts = self.deleted_accounts.saturating_add(1);
            }
            (true, false) => {
                self.deleted_accounts = self.deleted_accounts.saturating_sub(1);
            }
            _ => {}
        }
    }

    /// Inserts or replaces an account header override, stripping inline `code` into
    /// [`Self::contracts`] (`TMPO19-29`).
    ///
    /// Rejects mismatched `(code_hash, bytecode)` pairs fail-closed without mutating the delta.
    pub fn insert_account(&mut self, address: Address, info: SimAccountInfo) {
        let stripped = info.without_code();
        if let Some(code) = info.code {
            let expected_hash = stripped.normalized_code_hash();
            let actual_hash = code.code_hash();
            if actual_hash != expected_hash {
                return;
            }
            if actual_hash != KECCAK256_EMPTY {
                self.contracts.insert(actual_hash, code);
            }
        }
        self.set_account_entry(address, Some(stripped));
    }

    /// Records an explicit account deletion (`None`) and wipes its storage overlay so lower layers
    /// are completely shadowed (`TMPO19-13`/`19`).
    pub fn delete_account(&mut self, address: Address) {
        self.set_account_entry(address, None);
        self.storage.entry(address).or_default().clear_and_wipe();
    }

    /// Inserts runtime bytecode keyed by `code_hash` after verifying `keccak256(bytecode)`.
    pub fn insert_contract(&mut self, code_hash: B256, bytecode: SimBytecode) {
        if code_hash != KECCAK256_EMPTY && !code_hash.is_zero() {
            let actual_hash = bytecode.code_hash();
            if actual_hash != code_hash {
                return;
            }
            self.contracts.insert(actual_hash, bytecode);
        }
    }

    /// Inserts a storage slot override for `(address, slot)`.
    pub fn insert_storage(&mut self, address: Address, slot: U256, value: U256) {
        self.storage
            .entry(address)
            .or_default()
            .slots
            .insert(slot, value);
        self.storage_writes = self.storage_writes.saturating_add(1);
    }

    /// Marks all lower-layer storage for `address` as wiped to zero.
    pub fn wipe_storage(&mut self, address: Address) {
        self.storage.entry(address).or_default().clear_and_wipe();
    }

    /// Inserts a block-hash override for `BLOCKHASH(number)`.
    pub fn insert_block_hash(&mut self, number: u64, hash: B256) {
        self.block_hashes.insert(number, hash);
    }

    /// Returns a deduplicated zero-allocation iterator over all touched/modified account addresses.
    pub fn touched_addresses(&self) -> impl Iterator<Item = &Address> {
        self.accounts.keys().chain(
            self.storage
                .keys()
                .filter(|addr| !self.accounts.contains_key(*addr)),
        )
    }

    /// Returns the cumulative number of persistent storage slot writes recorded in this delta.
    #[must_use]
    pub const fn storage_write_count(&self) -> usize {
        self.storage_writes
    }

    /// Returns an aggregated [`StateDiffSummary`] for this delta.
    #[must_use]
    pub fn diff_summary(&self) -> StateDiffSummary {
        let storage_only = self
            .storage
            .keys()
            .filter(|addr| !self.accounts.contains_key(*addr))
            .count();
        StateDiffSummary {
            touched_accounts: self.accounts.len().saturating_add(storage_only),
            storage_writes: self.storage_writes,
            created_contracts: self.created_contracts.clone(),
            selfdestructs: self.selfdestructs,
            native_value_moved: self.native_value_moved,
        }
    }

    /// Records a single pre-normalized account transition (used by the quarantined Base B20
    /// fallback bridge to convert `revm` state transitions without leaking `revm` types).
    pub(crate) fn record_account_transition(
        &mut self,
        address: Address,
        original_balance: U256,
        current: Option<SimAccountInfo>,
        lifecycle: AccountTransitionLifecycle,
    ) {
        let current_balance = current.as_ref().map_or(U256::ZERO, |acc| acc.balance);
        if current_balance > original_balance {
            self.native_value_moved = self
                .native_value_moved
                .saturating_add(current_balance.saturating_sub(original_balance));
        }
        if lifecycle.is_created()
            && let Some(ref acc) = current
            && !acc.is_empty_code_hash()
        {
            self.created_contracts
                .push((address, acc.normalized_code_hash()));
        }
        if lifecycle.is_selfdestructed() {
            self.selfdestructs = self.selfdestructs.saturating_add(1);
        }
        let stripped = current.map(|acc| {
            if let Some(ref code) = acc.code {
                let hash = acc.normalized_code_hash();
                let actual_hash = code.code_hash();
                if actual_hash == hash && actual_hash != KECCAK256_EMPTY {
                    self.contracts.insert(actual_hash, code.share());
                }
            }
            acc.without_code()
        });
        self.set_account_entry(address, stripped);
    }

    #[inline]
    fn has_no_mutations_or_counters(&self) -> bool {
        self.is_empty()
            && self.storage_writes == 0
            && self.created_contracts.is_empty()
            && self.selfdestructs == 0
            && self.native_value_moved.is_zero()
    }

    /// Merges `other` on top of `self` (`other` takes precedence over `self`), sharing bytecodes
    /// via `Arc::clone`, stripping `code` from account headers (`TMPO19-29`), and pre-reserving
    /// destination tables to avoid inner-map rehashes.
    pub fn merge(&mut self, other: &Self) {
        if other.has_no_mutations_or_counters() {
            return;
        }
        if !other.contracts.is_empty() {
            self.contracts.reserve(other.contracts.len());
            for (&hash, code) in &other.contracts {
                self.contracts.insert(hash, code.share());
            }
        }
        if !other.accounts.is_empty() {
            self.accounts.reserve(other.accounts.len());
            for (&addr, info) in &other.accounts {
                self.set_account_entry(addr, info.as_ref().map(SimAccountInfo::without_code));
            }
        }
        if !other.storage.is_empty() {
            self.storage.reserve(other.storage.len());
            for (&addr, overlay) in &other.storage {
                match self.storage.entry(addr) {
                    HashMapEntry::Vacant(vac) => {
                        let mut slots = HashMap::with_capacity(overlay.slots.len());
                        for (&slot, &value) in &overlay.slots {
                            slots.insert(slot, value);
                        }
                        vac.insert(AccountStorageOverlay {
                            wiped: overlay.wiped,
                            slots,
                        });
                    }
                    HashMapEntry::Occupied(mut occ) => {
                        let entry = occ.get_mut();
                        if overlay.wiped {
                            entry.clear_and_wipe();
                        }
                        if !overlay.slots.is_empty() {
                            entry.slots.reserve(overlay.slots.len());
                            for (&slot, &value) in &overlay.slots {
                                entry.slots.insert(slot, value);
                            }
                        }
                    }
                }
            }
        }
        if !other.block_hashes.is_empty() {
            self.block_hashes.reserve(other.block_hashes.len());
            for (&number, &hash) in &other.block_hashes {
                self.block_hashes.insert(number, hash);
            }
        }
        self.storage_writes = self.storage_writes.saturating_add(other.storage_writes);
        if !other.created_contracts.is_empty() {
            self.created_contracts
                .reserve(other.created_contracts.len());
            self.created_contracts
                .extend(other.created_contracts.iter().copied());
        }
        self.selfdestructs = self.selfdestructs.saturating_add(other.selfdestructs);
        self.native_value_moved = self
            .native_value_moved
            .saturating_add(other.native_value_moved);
    }

    /// Consumes and merges `other` on top of `self` with `O(1)` swap when `self` is empty,
    /// zero-copy vacant-account storage moves, and pre-reserved occupied merges.
    pub fn merge_owned(&mut self, mut other: Self) {
        if other.has_no_mutations_or_counters() {
            return;
        }
        if self.is_empty() {
            other.storage_writes = self.storage_writes.saturating_add(other.storage_writes);
            if !self.created_contracts.is_empty() {
                self.created_contracts
                    .reserve(other.created_contracts.len());
                self.created_contracts.extend(other.created_contracts);
                other.created_contracts = core::mem::take(&mut self.created_contracts);
            }
            other.selfdestructs = self.selfdestructs.saturating_add(other.selfdestructs);
            other.native_value_moved = self
                .native_value_moved
                .saturating_add(other.native_value_moved);
            core::mem::swap(self, &mut other);
            return;
        }
        if !other.contracts.is_empty() {
            if self.contracts.is_empty() {
                self.contracts = other.contracts;
            } else {
                self.contracts.reserve(other.contracts.len());
                self.contracts.extend(other.contracts);
            }
        }
        if !other.accounts.is_empty() {
            if self.accounts.is_empty() {
                self.accounts = other.accounts;
                self.deleted_accounts = other.deleted_accounts;
            } else {
                self.accounts.reserve(other.accounts.len());
                for (addr, info) in other.accounts {
                    self.set_account_entry(addr, info);
                }
            }
        }
        if !other.storage.is_empty() {
            if self.storage.is_empty() {
                self.storage = other.storage;
            } else {
                self.storage.reserve(other.storage.len());
                for (addr, overlay) in other.storage {
                    match self.storage.entry(addr) {
                        HashMapEntry::Vacant(vac) => {
                            vac.insert(overlay);
                        }
                        HashMapEntry::Occupied(mut occ) => {
                            let entry = occ.get_mut();
                            if overlay.wiped {
                                *entry = overlay;
                            } else if !overlay.slots.is_empty() {
                                if entry.slots.is_empty() {
                                    entry.slots = overlay.slots;
                                } else {
                                    entry.slots.reserve(overlay.slots.len());
                                    entry.slots.extend(overlay.slots);
                                }
                            }
                        }
                    }
                }
            }
        }
        if !other.block_hashes.is_empty() {
            if self.block_hashes.is_empty() {
                self.block_hashes = other.block_hashes;
            } else {
                self.block_hashes.reserve(other.block_hashes.len());
                self.block_hashes.extend(other.block_hashes);
            }
        }
        self.storage_writes = self.storage_writes.saturating_add(other.storage_writes);
        if !other.created_contracts.is_empty() {
            if self.created_contracts.is_empty() {
                self.created_contracts = other.created_contracts;
            } else {
                self.created_contracts
                    .reserve(other.created_contracts.len());
                self.created_contracts.extend(other.created_contracts);
            }
        }
        self.selfdestructs = self.selfdestructs.saturating_add(other.selfdestructs);
        self.native_value_moved = self
            .native_value_moved
            .saturating_add(other.native_value_moved);
    }
}

impl StateChangeSink for CoWStateDelta {
    type Error = Infallible;

    #[inline]
    fn bytecode(&mut self, code_hash: B256, code: &Evm2Bytecode) -> Result<(), Self::Error> {
        if code_hash != KECCAK256_EMPTY && !code_hash.is_zero() {
            let sim_code = SimBytecode::from_evm2(clone_evm2_bytecode(code));
            sim_code.seed_verified_hash(code_hash);
            self.contracts.insert(code_hash, sim_code);
        }
        Ok(())
    }

    #[inline]
    fn account(&mut self, change: AccountChangeRef<'_>) -> Result<(), Self::Error> {
        let original_balance = change.original.map_or(U256::ZERO, |orig| orig.balance);
        let current_balance = change.current.map_or(U256::ZERO, |curr| curr.balance);
        if current_balance > original_balance {
            self.native_value_moved = self
                .native_value_moved
                .saturating_add(current_balance.saturating_sub(original_balance));
        }
        if change.created
            && let Some(curr) = change.current
            && !curr.is_empty_code_hash()
        {
            self.created_contracts
                .push((change.address, curr.code_hash));
        }
        if change.selfdestructed {
            self.selfdestructs = self.selfdestructs.saturating_add(1);
        }
        self.set_account_entry(
            change.address,
            change.current.map(SimAccountInfo::from_evm2_no_code),
        );
        Ok(())
    }

    #[inline]
    fn storage_wipe(&mut self, address: Address) -> Result<(), Self::Error> {
        self.storage.entry(address).or_default().clear_and_wipe();
        Ok(())
    }

    #[inline]
    fn storage(&mut self, change: StorageChange) -> Result<(), Self::Error> {
        self.storage
            .entry(change.address)
            .or_default()
            .slots
            .insert(change.key, change.current);
        self.storage_writes = self.storage_writes.saturating_add(1);
        Ok(())
    }
}

/// Zero-clone layered read view stacking up to three [`CoWStateDelta`] overlays (`l1`, `l2`,
/// `active`) over an immutable base [`SimStateRead`] (`L0`).
///
/// Lookup precedence is strictly top-down: `active -> l2 -> l1 -> base`. Explicit `None` account
/// entries and `wiped` storage overlays stop traversal immediately (`TMPO19-13`/`19`).
#[derive(Debug)]
pub struct LayeredOverlayDb<'a, B: SimStateRead> {
    base: &'a B,
    l1: Option<&'a CoWStateDelta>,
    l2: Option<&'a CoWStateDelta>,
    active: Option<&'a CoWStateDelta>,
}

impl<B: SimStateRead> Copy for LayeredOverlayDb<'_, B> {}

impl<B: SimStateRead> Clone for LayeredOverlayDb<'_, B> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<'a, B: SimStateRead> LayeredOverlayDb<'a, B> {
    /// Wraps `base` with no overlay layers.
    #[must_use]
    #[inline]
    pub const fn new(base: &'a B) -> Self {
        Self {
            base,
            l1: None,
            l2: None,
            active: None,
        }
    }

    /// Wraps `base` with a single active overlay layer.
    #[must_use]
    #[inline]
    pub const fn with_active(base: &'a B, active: &'a CoWStateDelta) -> Self {
        Self {
            base,
            l1: None,
            l2: None,
            active: Some(active),
        }
    }

    /// Wraps `base` (`L0`) with explicit `l1`, `l2`, and `active` layers (top-down precedence:
    /// `active -> l2 -> l1 -> base`).
    #[must_use]
    #[inline]
    pub const fn with_layers(
        base: &'a B,
        l1: Option<&'a CoWStateDelta>,
        l2: Option<&'a CoWStateDelta>,
        active: Option<&'a CoWStateDelta>,
    ) -> Self {
        Self {
            base,
            l1,
            l2,
            active,
        }
    }

    /// Returns the underlying `L0` base database reference.
    #[must_use]
    #[inline]
    pub const fn base(&self) -> &'a B {
        self.base
    }

    /// Returns the optional `L1` overlay reference.
    #[must_use]
    #[inline]
    pub const fn l1(&self) -> Option<&'a CoWStateDelta> {
        self.l1
    }

    /// Returns the optional `L2` overlay reference.
    #[must_use]
    #[inline]
    pub const fn l2(&self) -> Option<&'a CoWStateDelta> {
        self.l2
    }

    /// Returns the optional top (`active`) overlay reference.
    #[must_use]
    #[inline]
    pub const fn active(&self) -> Option<&'a CoWStateDelta> {
        self.active
    }

    #[inline]
    const fn layers_top_down(&self) -> [Option<&'a CoWStateDelta>; 3] {
        [self.active, self.l2, self.l1]
    }
}

impl<B: SimStateRead> SimStateRead for LayeredOverlayDb<'_, B> {
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        for layer in self.layers_top_down().into_iter().flatten() {
            if let Some(entry) = layer.accounts.get(&address) {
                return Ok(entry.as_ref().map(SimAccountInfo::without_code));
            }
        }
        self.base.basic_account(address)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(SimBytecode::empty());
        }
        for layer in self.layers_top_down().into_iter().flatten() {
            if let Some(code) = layer.contracts.get(&code_hash) {
                return Ok(code.share());
            }
        }
        self.base.code_by_hash(code_hash)
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        for layer in self.layers_top_down().into_iter().flatten() {
            if let Some(acct_storage) = layer.storage.get(&address) {
                if let Some(&value) = acct_storage.slots.get(&slot) {
                    return Ok(value);
                }
                if acct_storage.wiped {
                    return Ok(U256::ZERO);
                }
            }
            if !layer.accounts.is_empty() && matches!(layer.accounts.get(&address), Some(None)) {
                return Ok(U256::ZERO);
            }
        }
        self.base.storage_at(address, slot)
    }

    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        for layer in self.layers_top_down().into_iter().flatten() {
            if let Some(&hash) = layer.block_hashes.get(&number) {
                return Ok(hash);
            }
        }
        self.base.block_hash(number)
    }
}

impl<B: SimStateRead> Evm2DatabaseRef for LayeredOverlayDb<'_, B> {
    type Error = SimError;

    #[inline]
    fn is_fatal(error: &Self::Error) -> bool {
        error.is_fatal()
    }

    #[inline]
    fn get_account(&self, address: &Address) -> Result<Option<Evm2AccountInfo>, Self::Error> {
        Ok(self
            .basic_account(*address)?
            .map(|info| info.to_evm2_no_code()))
    }

    #[inline]
    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Evm2Bytecode, Self::Error> {
        if *code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(Evm2Bytecode::new());
        }
        Ok(self.code_by_hash(*code_hash)?.to_evm2())
    }

    #[inline]
    fn get_storage(&self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        self.storage_at(*address, *key)
    }

    #[inline]
    fn get_block_hash(&self, number: &U256) -> Result<B256, Self::Error> {
        let Ok(block_num) = u64::try_from(*number) else {
            return Ok(B256::ZERO);
        };
        self.block_hash(block_num)
    }
}

/// Immutable base state snapshot shared across concurrent candidate simulations via `Arc`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OfflineWitnessSnapshot {
    /// Optional pinned block header this offline witness state was captured at (`FC-08`).
    /// When `Some(hdr)`, `Simulator::simulate_bundle` enforces exact header equality against
    /// `req.header` and `bundle.block_ref` (rejecting mismatched block A DB vs block B header!).
    pub pinned_header: Option<SnapshotHeader>,
    /// Pinned account states (`balance`, `nonce`, `code_hash`; `code` stripped per `TMPO19-29`).
    pub accounts: BTreeMap<Address, SimAccountInfo>,
    /// Runtime bytecodes indexed by `keccak256(bytecode)`.
    pub code_by_hash: BTreeMap<B256, SimBytecode>,
    /// Contract storage slots `(address, slot) -> value`.
    pub storage: BTreeMap<(Address, U256), U256>,
    /// Historical block hashes indexed by block number (for `BLOCKHASH` opcode).
    pub block_hashes: BTreeMap<u64, B256>,
}

impl OfflineWitnessSnapshot {
    /// Creates an empty witness snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty witness snapshot pinned explicitly to `header` (`FC-08`).
    #[must_use]
    pub fn pinned_to(header: SnapshotHeader) -> Self {
        let mut snap = Self {
            pinned_header: Some(header),
            ..Self::default()
        };
        if header.block_number > 0 {
            snap.block_hashes
                .insert(header.block_number.saturating_sub(1), header.parent_hash);
        }
        snap.block_hashes
            .insert(header.block_number, header.block_hash);
        snap
    }

    /// Pins this snapshot to `header` (`FC-08`) and seeds `header.block_hash` / `parent_hash`.
    pub fn set_pinned_header(&mut self, header: SnapshotHeader) -> &mut Self {
        self.pinned_header = Some(header);
        if header.block_number > 0 {
            self.block_hashes
                .insert(header.block_number.saturating_sub(1), header.parent_hash);
        }
        self.block_hashes
            .insert(header.block_number, header.block_hash);
        self
    }

    /// Registers an EOA with `balance` and `nonce`.
    pub fn insert_eoa(&mut self, address: Address, balance: U256, nonce: u64) -> &mut Self {
        let info = SimAccountInfo::new(balance, nonce, KECCAK256_EMPTY, None);
        self.accounts.insert(address, info);
        self
    }

    /// Registers an explicitly witnessed empty account (balance 0, nonce 0, empty code).
    pub fn insert_empty_account(&mut self, address: Address) -> &mut Self {
        self.insert_eoa(address, U256::ZERO, 0)
    }

    /// Registers a deployed contract using checked bytecode decoding
    /// ([`SimBytecode::from_raw_checked`]), returning a typed [`SimError::InvalidTxEnv`] instead of
    /// panicking on malformed EIP-7702 delegation bytecode (`FC-08`).
    ///
    /// # Errors
    ///
    /// Returns [`SimError::InvalidTxEnv`] if `runtime_bytecode` fails bytecode validation.
    pub fn try_insert_contract(
        &mut self,
        address: Address,
        runtime_bytecode: &[u8],
        balance: U256,
        nonce: u64,
    ) -> Result<B256, SimError> {
        let code_hash = keccak256(runtime_bytecode);
        let bytecode = SimBytecode::from_raw_checked(Bytes::copy_from_slice(runtime_bytecode))
            .map_err(|err| {
                SimError::InvalidTxEnv(format!(
                    "malformed contract/delegation bytecode at {address}: {err}"
                ))
            })?;
        bytecode.seed_verified_hash(code_hash);
        self.code_by_hash.insert(code_hash, bytecode);
        let info = SimAccountInfo::new(balance, nonce, code_hash, None);
        self.accounts.insert(address, info);
        Ok(code_hash)
    }

    /// Registers a deployed contract with exact runtime bytecode, balance, and nonce.
    ///
    /// Automatically computes `keccak256(runtime_bytecode)` and indexes the bytecode in
    /// `code_by_hash`. Falls back to raw legacy bytecode storage if `runtime_bytecode` is an
    /// intentionally malformed delegation byte sequence in negative security tests (use
    /// [`Self::try_insert_contract`] when strict decode rejection is desired).
    pub fn insert_contract(
        &mut self,
        address: Address,
        runtime_bytecode: &[u8],
        balance: U256,
        nonce: u64,
    ) -> B256 {
        let code_hash = keccak256(runtime_bytecode);
        let raw = Bytes::copy_from_slice(runtime_bytecode);
        let bytecode = SimBytecode::from_raw_checked(Bytes::clone(&raw))
            .unwrap_or_else(|_| SimBytecode::from_legacy_unchecked(raw));
        bytecode.seed_verified_hash(code_hash);
        self.code_by_hash.insert(code_hash, bytecode);
        let info = SimAccountInfo::new(balance, nonce, code_hash, None);
        self.accounts.insert(address, info);
        code_hash
    }

    /// Registers a raw storage slot value for `address`.
    pub fn insert_storage(&mut self, address: Address, slot: U256, value: U256) -> &mut Self {
        self.storage.insert((address, slot), value);
        self
    }

    /// Registers a historical block hash for `BLOCKHASH(number)`.
    pub fn insert_block_hash(&mut self, block_number: u64, hash: B256) -> &mut Self {
        self.block_hashes.insert(block_number, hash);
        self
    }
}

#[derive(Debug)]
struct OfflineAccountIndex {
    info: SimAccountInfo,
    storage: OnceLock<HashMap<U256, U256>>,
}

impl OfflineAccountIndex {
    #[inline]
    fn storage_at(&self, snapshot: &OfflineWitnessSnapshot, address: Address, slot: U256) -> U256 {
        let slots = self.storage.get_or_init(|| {
            snapshot
                .storage
                .range((address, U256::ZERO)..=(address, U256::MAX))
                .map(|(&(_, key), &value)| (key, value))
                .collect()
        });
        slots.get(&slot).copied().unwrap_or(U256::ZERO)
    }
}

/// Read index shared by all handles to an immutable [`OfflineWitnessSnapshot`]. Large storage
/// tables are indexed one account at a time, only on first use.
#[derive(Debug)]
struct OfflineWitnessIndex {
    accounts: HashMap<Address, OfflineAccountIndex>,
    code_by_hash: HashMap<B256, SimBytecode>,
    block_hashes: HashMap<u64, B256>,
}

impl OfflineWitnessIndex {
    fn from_snapshot(snapshot: &OfflineWitnessSnapshot) -> Self {
        let mut accounts: HashMap<Address, OfflineAccountIndex> =
            HashMap::with_capacity(snapshot.accounts.len());
        // When there are only a few slots per account, a single linear pass is cheaper
        // than seeking to each account's range on a full read.
        let eager = !snapshot.storage.is_empty()
            && snapshot.storage.len() <= snapshot.accounts.len().saturating_mul(8);
        for (&addr, info) in &snapshot.accounts {
            accounts.insert(
                addr,
                OfflineAccountIndex {
                    info: info.without_code(),
                    storage: if eager {
                        OnceLock::from(HashMap::new())
                    } else {
                        OnceLock::new()
                    },
                },
            );
        }

        if eager {
            for (&(addr, slot), &value) in &snapshot.storage {
                if let Some(acct) = accounts.get_mut(&addr)
                    && let Some(slots) = acct.storage.get_mut()
                {
                    slots.insert(slot, value);
                }
            }
        }

        let mut code_by_hash: HashMap<B256, SimBytecode> =
            HashMap::with_capacity(snapshot.code_by_hash.len());
        for (&hash, code) in &snapshot.code_by_hash {
            code_by_hash.insert(hash, code.share());
        }

        let mut block_hashes: HashMap<u64, B256> =
            HashMap::with_capacity(snapshot.block_hashes.len());
        for (&num, &hash) in &snapshot.block_hashes {
            block_hashes.insert(num, hash);
        }

        Self {
            accounts,
            code_by_hash,
            block_hashes,
        }
    }
}

/// Deterministic, air-gapped in-memory state database backed by an immutable
/// `Arc<OfflineWitnessSnapshot>` and a shared read index with lazy per-account storage.
///
/// Cloning is `O(1)` (`Arc::clone`), allowing parallel candidate simulations to share a single
/// base snapshot while isolating mutations in per-candidate [`CoWStateDelta`] overlays.
#[derive(Debug)]
pub struct OfflineWitnessDb {
    snapshot: Arc<OfflineWitnessSnapshot>,
    index: Arc<OfflineWitnessIndex>,
    miss_policy: WitnessMissPolicy,
}

impl Clone for OfflineWitnessDb {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            snapshot: Arc::clone(&self.snapshot),
            index: Arc::clone(&self.index),
            miss_policy: self.miss_policy,
        }
    }
}

impl OfflineWitnessDb {
    /// Cheap `O(1)` shared handle (`Arc::clone`).
    #[must_use]
    #[inline]
    pub fn share(&self) -> Self {
        Self {
            snapshot: Arc::clone(&self.snapshot),
            index: Arc::clone(&self.index),
            miss_policy: self.miss_policy,
        }
    }

    /// Returns `true` iff `self` and `other` share the exact same underlying witness snapshot,
    /// index, and miss policy (`Arc::ptr_eq`, O(1)).
    #[must_use]
    #[inline]
    pub fn same_backing(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.snapshot, &other.snapshot)
            && Arc::ptr_eq(&self.index, &other.index)
            && self.miss_policy == other.miss_policy
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn snapshot_strong_count(&self) -> usize {
        Arc::strong_count(&self.snapshot)
    }

    /// Creates an [`OfflineWitnessDb`] wrapping `snapshot` with explicit [`WitnessMissPolicy`].
    #[must_use]
    pub fn new(snapshot: OfflineWitnessSnapshot, miss_policy: WitnessMissPolicy) -> Self {
        let index = Arc::new(OfflineWitnessIndex::from_snapshot(&snapshot));
        Self {
            snapshot: Arc::new(snapshot),
            index,
            miss_policy,
        }
    }

    /// Creates an [`OfflineWitnessDb`] from a pre-shared `Arc<OfflineWitnessSnapshot>`.
    #[must_use]
    pub fn from_shared(
        snapshot: Arc<OfflineWitnessSnapshot>,
        miss_policy: WitnessMissPolicy,
    ) -> Self {
        let index = Arc::new(OfflineWitnessIndex::from_snapshot(&snapshot));
        Self {
            snapshot,
            index,
            miss_policy,
        }
    }

    /// Borrows the underlying immutable witness snapshot.
    #[must_use]
    pub fn snapshot(&self) -> &OfflineWitnessSnapshot {
        &self.snapshot
    }

    /// Returns the configured miss policy.
    #[must_use]
    pub const fn miss_policy(&self) -> WitnessMissPolicy {
        self.miss_policy
    }
}

impl SimStateRead for OfflineWitnessDb {
    #[inline]
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        if let Some(acct) = self.index.accounts.get(&address) {
            return Ok(Some(acct.info.without_code()));
        }
        match self.miss_policy {
            WitnessMissPolicy::FailClosed => Err(SimError::MissingWitness {
                key: format!("account:{address}"),
            }),
            WitnessMissPolicy::AllowEmptyAccountLookup => Ok(None),
        }
    }

    #[inline]
    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(SimBytecode::empty());
        }
        self.index
            .code_by_hash
            .get(&code_hash)
            .map(SimBytecode::share)
            .ok_or_else(|| SimError::MissingWitness {
                key: format!("code_hash:{code_hash}"),
            })
    }

    #[inline]
    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        if let Some(acct) = self.index.accounts.get(&address) {
            return Ok(acct.storage_at(&self.snapshot, address, slot));
        }
        // A snapshot may witness a specific slot without an account header. Such a slot is
        // readable, but it cannot vouch for any other slot under the fail-closed policy.
        if let Some(&value) = self.snapshot.storage.get(&(address, slot)) {
            return Ok(value);
        }
        if self.miss_policy == WitnessMissPolicy::AllowEmptyAccountLookup {
            return Ok(U256::ZERO);
        }
        Err(SimError::MissingWitness {
            key: format!("storage:{address}:{slot}"),
        })
    }

    #[inline]
    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        self.index
            .block_hashes
            .get(&number)
            .copied()
            .ok_or_else(|| SimError::MissingWitness {
                key: format!("block_hash:{number}"),
            })
    }
}

impl Evm2DatabaseRef for OfflineWitnessDb {
    type Error = SimError;

    #[inline]
    fn is_fatal(error: &Self::Error) -> bool {
        error.is_fatal()
    }

    #[inline]
    fn get_account(&self, address: &Address) -> Result<Option<Evm2AccountInfo>, Self::Error> {
        Ok(self
            .basic_account(*address)?
            .map(|info| info.to_evm2_no_code()))
    }

    #[inline]
    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Evm2Bytecode, Self::Error> {
        if *code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(Evm2Bytecode::new());
        }
        Ok(self.code_by_hash(*code_hash)?.to_evm2())
    }

    #[inline]
    fn get_storage(&self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        self.storage_at(*address, *key)
    }

    #[inline]
    fn get_block_hash(&self, number: &U256) -> Result<B256, Self::Error> {
        let Ok(block_num) = u64::try_from(*number) else {
            return Ok(B256::ZERO);
        };
        self.block_hash(block_num)
    }
}

static NEXT_FORK_DB_ID: AtomicU64 = AtomicU64::new(1);

const FORK_L1_MAX_ACCOUNTS: usize = 1_024;
const FORK_L1_MAX_STORAGE: usize = 4_096;
const FORK_L1_MAX_CODES: usize = 256;
const FORK_L1_MAX_BLOCK_HASHES: usize = 256;

/// Odd epoch sentinel indicating mutable L1 tables have not yet synchronized with an even epoch.
const UNSYNCED_L1_EPOCH: u64 = u64::MAX;

const FX_L1_SEED_MUL: u64 = 0x517c_c1b7_2722_0a95;

/// Lightweight Fx-style hasher for the bounded per-worker thread-local L1 cache.
#[derive(Default)]
struct FastL1Hasher(u64);

impl FastL1Hasher {
    #[inline]
    const fn add_word(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(FX_L1_SEED_MUL);
    }
}

impl Hasher for FastL1Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &arr in chunks {
            self.add_word(u64::from_ne_bytes(arr));
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            if let Some(dst) = tail.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            self.add_word(u64::from_ne_bytes(tail));
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_word(i);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_word(u64::from(i));
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_word(u64::try_from(i).unwrap_or(0));
    }
}

#[derive(Clone, Copy, Default)]
struct FastL1BuildHasher;

impl BuildHasher for FastL1BuildHasher {
    type Hasher = FastL1Hasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastL1Hasher(0)
    }
}

type FastL1Map<K, V> = HashMap<K, V, FastL1BuildHasher>;

/// Cache-line padded `AtomicU64` epoch preventing false sharing between concurrent L1 readers and
/// surrounding `ForkStateCache` fields.
#[repr(align(64))]
#[derive(Debug)]
struct AlignedEpoch(AtomicU64);

/// Bounded per-DB thread-local L1 read cache slot storing immutable pinned block state for one
/// `(db_id, epoch)` pair (`TMPO19-24` sound via `AtomicU64` epoch validation on every read).
struct ForkDbL1Slot {
    db_id: u64,
    epoch: u64,
    accounts: FastL1Map<Address, Option<SimAccountInfo>>,
    storage: FastL1Map<(Address, U256), U256>,
    code_by_hash: FastL1Map<B256, SimBytecode>,
    block_hashes: FastL1Map<u64, B256>,
}

impl ForkDbL1Slot {
    const fn new() -> Self {
        Self {
            db_id: 0,
            epoch: UNSYNCED_L1_EPOCH,
            accounts: FastL1Map::with_hasher(FastL1BuildHasher),
            storage: FastL1Map::with_hasher(FastL1BuildHasher),
            code_by_hash: FastL1Map::with_hasher(FastL1BuildHasher),
            block_hashes: FastL1Map::with_hasher(FastL1BuildHasher),
        }
    }

    #[inline]
    fn sync_epoch(&mut self, epoch: u64) {
        if self.epoch != epoch {
            self.accounts.clear();
            self.storage.clear();
            self.block_hashes.clear();
            // Retain verified content-addressed `code_by_hash` across `clear_cache()` epochs for
            // the same `db_id`, matching `ForkStateCache::clear`.
            self.epoch = epoch;
        }
    }

    fn reset_for_db(&mut self, db_id: u64, epoch: u64) {
        self.accounts.clear();
        self.storage.clear();
        self.code_by_hash.clear();
        self.block_hashes.clear();
        self.db_id = db_id;
        self.epoch = epoch;
    }
}

/// 2-way MRU/LRU thread-local L1 cache avoiding thrashing when a worker alternates between two
/// pinned [`ErpcForkDb`] instances while keeping zero allocation on unused secondary slots.
struct ThreadLocalForkL1 {
    primary: ForkDbL1Slot,
    secondary: ForkDbL1Slot,
}

impl ThreadLocalForkL1 {
    const fn new() -> Self {
        Self {
            primary: ForkDbL1Slot::new(),
            secondary: ForkDbL1Slot::new(),
        }
    }

    fn slot_for_mut(&mut self, db_id: u64, epoch: u64) -> &mut ForkDbL1Slot {
        if self.primary.db_id == db_id {
            self.primary.sync_epoch(epoch);
            return &mut self.primary;
        }
        if self.secondary.db_id == db_id {
            core::mem::swap(&mut self.primary, &mut self.secondary);
            self.primary.sync_epoch(epoch);
            return &mut self.primary;
        }
        core::mem::swap(&mut self.primary, &mut self.secondary);
        self.primary.reset_for_db(db_id, epoch);
        &mut self.primary
    }

    fn slot_for_code_mut(&mut self, db_id: u64) -> &mut ForkDbL1Slot {
        if self.primary.db_id == db_id {
            return &mut self.primary;
        }
        if self.secondary.db_id == db_id {
            core::mem::swap(&mut self.primary, &mut self.secondary);
            return &mut self.primary;
        }
        core::mem::swap(&mut self.primary, &mut self.secondary);
        self.primary.reset_for_db(db_id, UNSYNCED_L1_EPOCH);
        &mut self.primary
    }
}

thread_local! {
    static FORK_DB_L1: RefCell<ThreadLocalForkL1> = const { RefCell::new(ThreadLocalForkL1::new()) };
}

enum L1AccountLookup {
    Hit(Option<SimAccountInfo>),
    Miss,
}

#[inline]
fn l1_get_account(db_id: u64, epoch: u64, address: Address) -> L1AccountLookup {
    FORK_DB_L1.with(|cell| {
        let Ok(l1) = cell.try_borrow() else {
            return L1AccountLookup::Miss;
        };
        if l1.primary.db_id == db_id && l1.primary.epoch == epoch {
            return l1
                .primary
                .accounts
                .get(&address)
                .map_or(L1AccountLookup::Miss, |entry| {
                    L1AccountLookup::Hit(entry.as_ref().map(SimAccountInfo::without_code))
                });
        }
        if l1.secondary.db_id == db_id && l1.secondary.epoch == epoch {
            return l1
                .secondary
                .accounts
                .get(&address)
                .map_or(L1AccountLookup::Miss, |entry| {
                    L1AccountLookup::Hit(entry.as_ref().map(SimAccountInfo::without_code))
                });
        }
        L1AccountLookup::Miss
    })
}

#[cold]
#[inline(never)]
fn l1_insert_account(db_id: u64, epoch: u64, address: Address, info: Option<SimAccountInfo>) {
    FORK_DB_L1.with(|cell| {
        if let Ok(mut l1) = cell.try_borrow_mut() {
            let slot = l1.slot_for_mut(db_id, epoch);
            if slot.accounts.len() >= FORK_L1_MAX_ACCOUNTS {
                slot.accounts.clear();
            }
            slot.accounts.insert(address, info);
        }
    });
}

#[inline]
fn l1_get_storage(db_id: u64, epoch: u64, address: Address, key: U256) -> Option<U256> {
    FORK_DB_L1.with(|cell| {
        let l1 = cell.try_borrow().ok()?;
        if l1.primary.db_id == db_id && l1.primary.epoch == epoch {
            return l1.primary.storage.get(&(address, key)).copied();
        }
        if l1.secondary.db_id == db_id && l1.secondary.epoch == epoch {
            return l1.secondary.storage.get(&(address, key)).copied();
        }
        None
    })
}

#[cold]
#[inline(never)]
fn l1_insert_storage(db_id: u64, epoch: u64, address: Address, key: U256, val: U256) {
    FORK_DB_L1.with(|cell| {
        if let Ok(mut l1) = cell.try_borrow_mut() {
            let slot = l1.slot_for_mut(db_id, epoch);
            if slot.storage.len() >= FORK_L1_MAX_STORAGE {
                slot.storage.clear();
            }
            slot.storage.insert((address, key), val);
        }
    });
}

#[inline]
fn l1_get_code(db_id: u64, code_hash: B256) -> Option<SimBytecode> {
    FORK_DB_L1.with(|cell| {
        let l1 = cell.try_borrow().ok()?;
        if l1.primary.db_id == db_id {
            return l1
                .primary
                .code_by_hash
                .get(&code_hash)
                .map(SimBytecode::share);
        }
        if l1.secondary.db_id == db_id {
            return l1
                .secondary
                .code_by_hash
                .get(&code_hash)
                .map(SimBytecode::share);
        }
        None
    })
}

#[cold]
#[inline(never)]
fn l1_insert_code(db_id: u64, code_hash: B256, code: SimBytecode) {
    FORK_DB_L1.with(|cell| {
        if let Ok(mut l1) = cell.try_borrow_mut() {
            let slot = l1.slot_for_code_mut(db_id);
            if slot.code_by_hash.len() >= FORK_L1_MAX_CODES {
                slot.code_by_hash.clear();
            }
            slot.code_by_hash.insert(code_hash, code);
        }
    });
}

#[inline]
fn l1_get_block_hash(db_id: u64, epoch: u64, number: u64) -> Option<B256> {
    FORK_DB_L1.with(|cell| {
        let l1 = cell.try_borrow().ok()?;
        if l1.primary.db_id == db_id && l1.primary.epoch == epoch {
            return l1.primary.block_hashes.get(&number).copied();
        }
        if l1.secondary.db_id == db_id && l1.secondary.epoch == epoch {
            return l1.secondary.block_hashes.get(&number).copied();
        }
        None
    })
}

#[cold]
#[inline(never)]
fn l1_insert_block_hash(db_id: u64, epoch: u64, number: u64, hash: B256) {
    FORK_DB_L1.with(|cell| {
        if let Ok(mut l1) = cell.try_borrow_mut() {
            let slot = l1.slot_for_mut(db_id, epoch);
            if slot.block_hashes.len() >= FORK_L1_MAX_BLOCK_HASHES {
                slot.block_hashes.clear();
            }
            slot.block_hashes.insert(number, hash);
        }
    });
}

/// Snapshot-keyed sharded concurrent cache for [`ErpcForkDb`].
///
/// Uses four independent 16-way sharded maps (`accounts`, `code_by_hash`, `storage`,
/// `block_hashes`) backed by an epoch-tagged (`AtomicU64`) per-worker thread-local L1 read cache
/// so parallel finalists never bounce shared `RwLock` cache lines on hot reads while preserving
/// exact `TMPO19-24` invalidation on [`Self::clear`] and seed updates.
///
/// Obeys `TMPO19-13`/`19` (negative lookups cached as `None`, never `Some(empty)`) and
/// `TMPO19-29` (`accounts` entries carry `code: None`, bytecode lives solely in `code_by_hash`).
#[derive(Debug)]
struct ForkStateCache {
    id: u64,
    /// Seqlock-style monotonic epoch: even = stable readable epoch, odd = clear/seed in progress.
    epoch: AlignedEpoch,
    clear_lock: Mutex<()>,
    accounts: ShardedMap<Address, Option<SimAccountInfo>>,
    code_by_hash: ShardedMap<B256, SimBytecode>,
    storage: ShardedMap<(Address, U256), U256>,
    block_hashes: ShardedMap<u64, B256>,
    /// Read-ahead hint only. Concurrent misses can affect batch width, never verification.
    ancestor_window: AtomicU64,
    prefetched_probes: ShardedMap<B256, ()>,
    /// Separate from the L1 epoch, which also changes on every prefetched seed.
    prefetch_generation: AtomicU64,
    gas_quote: Mutex<(u64, Option<PinnedGasQuote>)>,
}

impl Default for ForkStateCache {
    fn default() -> Self {
        Self {
            id: NEXT_FORK_DB_ID.fetch_add(1, AtomicOrdering::Relaxed),
            epoch: AlignedEpoch(AtomicU64::new(0)),
            clear_lock: Mutex::new(()),
            accounts: ShardedMap::new(),
            code_by_hash: ShardedMap::new(),
            storage: ShardedMap::new(),
            block_hashes: ShardedMap::new(),
            ancestor_window: AtomicU64::new(1),
            prefetched_probes: ShardedMap::new(),
            prefetch_generation: AtomicU64::new(0),
            gas_quote: Mutex::new((0, None)),
        }
    }
}

impl ForkStateCache {
    #[inline]
    fn load_epoch(&self) -> u64 {
        self.epoch.0.load(AtomicOrdering::Acquire)
    }

    /// Reset on a jump or an incomplete batch. Only a successful adjacent
    /// extension can grow the window for the next miss.
    fn take_ancestor_window(
        &self,
        client: &ErpcClient,
        header: &SnapshotHeader,
        current: u64,
        target: u64,
    ) -> u64 {
        let window = self.ancestor_window.swap(1, AtomicOrdering::Relaxed);
        if current.saturating_sub(target) == 1 && client.is_json_rpc_batch_supported(header.chain) {
            window
        } else {
            0
        }
    }

    fn clear(&self) {
        let _guard = self.clear_lock.lock();
        self.epoch.0.fetch_add(1, AtomicOrdering::SeqCst);
        self.accounts.clear();
        // Retain verified content-addressed `code_by_hash` across cache clears: bytecode keyed
        // by `keccak256(bytes)` is immutable, so keeping it guarantees a concurrent fetch or
        // `basic_account` -> `code_by_hash` sequence never observes missing code after a clear.
        self.storage.clear();
        self.block_hashes.clear();
        self.ancestor_window.store(1, AtomicOrdering::Relaxed);
        self.prefetched_probes.clear();
        self.prefetch_generation
            .fetch_add(1, AtomicOrdering::Release);
        let mut quote = self.gas_quote.lock();
        quote.0 = quote.0.wrapping_add(1);
        quote.1 = None;
        self.epoch.0.fetch_add(1, AtomicOrdering::SeqCst);
    }
}

/// Account metadata plus optional fetched bytecode returned by `fetch_basic_pinned`.
type FetchedAccount = Option<(SimAccountInfo, Option<SimBytecode>)>;

/// Bounded concurrency ceiling for simultaneous upstream EIP-1898 RPC requests on one bridge.
const ERPC_BRIDGE_MAX_CONCURRENCY: usize = 24;
/// Maximum queued bridge requests waiting for dispatch before applying synchronous backpressure.
const ERPC_BRIDGE_MAX_PENDING_REQUESTS: usize = 256;

/// Request sent to the dedicated OS-thread Tokio runtime bridging sync DB reads to async
/// [`ErpcClient`] calls without ever calling `block_on` on a caller's Tokio reactor worker.
type ReplyTx<T> = mpsc::SyncSender<Result<T, SimError>>;
type KeyedWaiters<K, V> = Mutex<HashMap<K, Vec<ReplyTx<V>>>>;
type SingletonWaiters<V> = Mutex<Vec<ReplyTx<V>>>;

fn uncached_probes(
    probes: Vec<(B256, TransactionRequest)>,
    prefetched: &ShardedMap<B256, ()>,
) -> (Vec<B256>, Vec<TransactionRequest>) {
    let count = probes.len();
    let mut hashes = Vec::new();
    let mut requests = Vec::new();
    for (index, (hash, request)) in probes.into_iter().enumerate() {
        if prefetched.get_copied(&hash).is_some() {
            continue;
        }
        // A fully cached plan needs neither output buffer. On the first miss,
        // reserve room for the remaining probes without a second cache lookup.
        if hashes.is_empty() {
            let remaining = count.saturating_sub(index);
            hashes.reserve_exact(remaining);
            requests.reserve_exact(remaining);
        }
        hashes.push(hash);
        requests.push(request);
    }
    (hashes, requests)
}

// A bridge owns one pinned header. Match the complete round, including the order
// and calldata of advisory requests, so each caller can pair hints with its probes.
#[derive(PartialEq, Eq, Hash)]
struct PrefetchRound {
    generation: u64,
    accounts: Vec<Address>,
    storage: Vec<(Address, U256)>,
    access_list_txs: Vec<TransactionRequest>,
}

struct PrefetchRoundOutput {
    state: Result<PrefetchedStateBatch, SimError>,
    access_lists: Result<Vec<Option<AccessList>>, SimError>,
}

impl PrefetchRound {
    async fn fetch(&self, client: &ErpcClient, header: &SnapshotHeader) -> PrefetchRoundOutput {
        let Self {
            accounts,
            storage,
            access_list_txs,
            ..
        } = self;
        let state_fut = async {
            if accounts.is_empty() && storage.is_empty() {
                return Ok(PrefetchedStateBatch::default());
            }
            client
                .prefetch_accounts_and_storage_pinned(header, accounts, storage)
                .await
                .map_err(|err| map_erpc_error(header, err))
        };
        let access_list_fut = async {
            if access_list_txs.is_empty() {
                return Ok(Vec::new());
            }
            client
                .create_access_lists_pinned_batch(header, access_list_txs)
                .await
                .map_err(|err| map_erpc_error(header, err))
        };
        let (state, access_lists) = tokio::join!(state_fut, access_list_fut);
        PrefetchRoundOutput {
            state,
            access_lists,
        }
    }
}

impl PrefetchRoundOutput {
    // Only a complete result or a terminal reorg can be shared. The advisory API
    // also reports a lost HTTP response as a missing hint.
    fn can_share(&self) -> bool {
        matches!(self.state, Err(SimError::ReorgDetected { .. }))
            || matches!(self.access_lists, Err(SimError::ReorgDetected { .. }))
            || (self.state.is_ok()
                && self
                    .access_lists
                    .as_ref()
                    .is_ok_and(|lists| lists.iter().all(Option::is_some)))
    }
}

enum BridgeRequest {
    Basic {
        address: Address,
        reply: ReplyTx<Option<SimAccountInfo>>,
    },
    Storage {
        address: Address,
        slot: U256,
        reply: ReplyTx<U256>,
    },
    BlockHash {
        number: u64,
        reply: ReplyTx<B256>,
    },
    PinnedGasQuote {
        reply: ReplyTx<PinnedGasQuote>,
    },
    VerifyHeaderCanonical {
        reply: ReplyTx<()>,
    },
    PrefetchRound {
        round: Arc<PrefetchRound>,
        reply: ReplyTx<Arc<PrefetchRoundOutput>>,
    },
}

fn duplicate_bridge_error(err: &SimError) -> SimError {
    match err {
        SimError::RpcUnavailable {
            chain,
            block_hash,
            reason,
        } => SimError::RpcUnavailable {
            chain: *chain,
            block_hash: *block_hash,
            reason: String::from(reason.as_str()),
        },
        SimError::ReorgDetected { expected, observed } => SimError::ReorgDetected {
            expected: *expected,
            observed: *observed,
        },
        SimError::MissingWitness { key } => SimError::MissingWitness {
            key: String::from(key.as_str()),
        },
        other => SimError::EvmExecutionError(other.to_string()),
    }
}

fn notify_waiters<T>(
    mut waiters: Vec<mpsc::SyncSender<Result<T, SimError>>>,
    res: Result<T, SimError>,
    share_ok: impl Fn(&T) -> T,
) {
    let Some(last) = waiters.pop() else {
        return;
    };
    for waiter in waiters {
        let copy = match &res {
            Ok(val) => Ok(share_ok(val)),
            Err(err) => Err(duplicate_bridge_error(err)),
        };
        let _ = waiter.send(copy);
    }
    let _ = last.send(res);
}

#[derive(Default)]
struct InFlightRequests {
    basic: KeyedWaiters<Address, Option<SimAccountInfo>>,
    storage: KeyedWaiters<(Address, U256), U256>,
    block_hash: KeyedWaiters<u64, B256>,
    gas_quote: SingletonWaiters<PinnedGasQuote>,
    verify_canonical: SingletonWaiters<()>,
    prefetch: KeyedWaiters<Arc<PrefetchRound>, Arc<PrefetchRoundOutput>>,
}

// Own the registration for the lifetime of the task. If it unwinds or is
// cancelled, dropping the senders wakes all synchronous callers with a closed
// channel and a later request can try again.
struct PendingPrefetch {
    round: Arc<PrefetchRound>,
    in_flight: Option<Arc<InFlightRequests>>,
}

impl PendingPrefetch {
    fn register(
        in_flight: Arc<InFlightRequests>,
        round: Arc<PrefetchRound>,
        reply: ReplyTx<Arc<PrefetchRoundOutput>>,
    ) -> Option<Self> {
        if !enqueue_keyed_waiter_or_cached(&in_flight.prefetch, Arc::clone(&round), reply, || None)
        {
            return None;
        }
        Some(Self {
            round,
            in_flight: Some(in_flight),
        })
    }

    fn detach(&mut self) -> Vec<ReplyTx<Arc<PrefetchRoundOutput>>> {
        self.in_flight
            .take()
            .and_then(|requests| requests.prefetch.lock().remove(&self.round))
            .unwrap_or_default()
    }

    /// Return the followers that still need their own original request.
    fn complete(mut self, output: PrefetchRoundOutput) -> Vec<ReplyTx<Arc<PrefetchRoundOutput>>> {
        let mut waiters = self.detach();
        let followers = if waiters.len() > 1 && !output.can_share() {
            waiters.split_off(1)
        } else {
            Vec::new()
        };
        notify_waiters(waiters, Ok(Arc::new(output)), Arc::clone);
        followers
    }
}

impl Drop for PendingPrefetch {
    fn drop(&mut self) {
        drop(self.detach());
    }
}

fn enqueue_keyed_waiter_or_cached<K: Eq + Hash, V>(
    map: &KeyedWaiters<K, V>,
    key: K,
    reply: ReplyTx<V>,
    check_cache: impl FnOnce() -> Option<V>,
) -> bool {
    let mut guard = map.lock();
    if let Some(cached) = check_cache() {
        drop(guard);
        let _ = reply.send(Ok(cached));
        return false;
    }
    if let Some(waiters) = guard.get_mut(&key) {
        waiters.push(reply);
        false
    } else {
        guard.insert(key, vec![reply]);
        true
    }
}

fn enqueue_singleton_waiter<V>(slot: &SingletonWaiters<V>, reply: ReplyTx<V>) -> bool {
    let mut waiters = slot.lock();
    let first = waiters.is_empty();
    waiters.push(reply);
    first
}

fn semaphore_closed_err(header: &SnapshotHeader) -> SimError {
    SimError::RpcUnavailable {
        chain: header.chain,
        block_hash: header.block_hash,
        reason: "eRPC bridge semaphore closed".to_owned(),
    }
}

/// Dedicated background bridge runtime for deadlock-free, bounded-concurrency, request-coalescing
/// sync-to-async RPC fetches (`SPEC-03 §2.2`, `ADR-001`, `FC-08`).
struct ErpcDbBridge {
    tx: mpsc::SyncSender<BridgeRequest>,
}

impl fmt::Debug for ErpcDbBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErpcDbBridge").finish_non_exhaustive()
    }
}

impl ErpcDbBridge {
    fn spawn(
        client: Arc<ErpcClient>,
        header: SnapshotHeader,
        cache: Arc<ForkStateCache>,
    ) -> Result<Self, SimError> {
        let (tx, rx) = mpsc::sync_channel::<BridgeRequest>(ERPC_BRIDGE_MAX_PENDING_REQUESTS);
        thread::Builder::new()
            .name(format!("hpm-erpc-db-{}", header.chain.chain_id().0))
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    let (async_tx, mut async_rx) =
                        tokio_mpsc::channel::<BridgeRequest>(ERPC_BRIDGE_MAX_PENDING_REQUESTS);
                    let forwarder = tokio::task::spawn_blocking(move || {
                        while let Ok(req) = rx.recv() {
                            if async_tx.blocking_send(req).is_err() {
                                break;
                            }
                        }
                    });
                    let semaphore = Arc::new(Semaphore::new(ERPC_BRIDGE_MAX_CONCURRENCY));
                    let in_flight = Arc::new(InFlightRequests::default());
                    while let Some(req) = async_rx.recv().await {
                        dispatch_bridge_request(
                            req,
                            Arc::clone(&client),
                            header,
                            Arc::clone(&cache),
                            Arc::clone(&semaphore),
                            Arc::clone(&in_flight),
                        );
                    }
                    let _ = forwarder.await;
                });
            })
            .map_err(|e| {
                SimError::EvmExecutionError(format!("failed spawning eRPC bridge: {e}"))
            })?;
        Ok(Self { tx })
    }
}

fn publish_fetched_account(
    cache: &ForkStateCache,
    address: Address,
    fetched: FetchedAccount,
) -> Option<SimAccountInfo> {
    if let Some((info, bytecode)) = fetched {
        if let Some(code) = bytecode {
            let hash = info.normalized_code_hash();
            if hash != KECCAK256_EMPTY {
                // Publish bytecode BEFORE account header so concurrent readers never observe
                // a non-empty `code_hash` without `code_by_hash`.
                cache.code_by_hash.insert(hash, code);
            }
        }
        let stripped = info.without_code();
        cache
            .accounts
            .insert(address, Some(stripped.without_code()));
        Some(stripped)
    } else {
        // TMPO19-13/19: cache negative lookup as `None`, never `Some(empty)`.
        cache.accounts.insert(address, None);
        None
    }
}

fn publish_ancestor_block_hashes(
    cache: &ForkStateCache,
    target_number: u64,
    links: Vec<(u64, B256)>,
) -> B256 {
    let mut target_hash = B256::ZERO;
    for (blk_num, blk_hash) in links {
        cache.block_hashes.insert(blk_num, blk_hash);
        if blk_num == target_number {
            target_hash = blk_hash;
        }
    }
    target_hash
}

#[expect(
    clippy::too_many_lines,
    reason = "dispatches all four coalesced EVM DB bridge request variants with uniform semaphore accounting"
)]
fn dispatch_bridge_request(
    req: BridgeRequest,
    client: Arc<ErpcClient>,
    header: SnapshotHeader,
    cache: Arc<ForkStateCache>,
    semaphore: Arc<Semaphore>,
    in_flight: Arc<InFlightRequests>,
) {
    match req {
        BridgeRequest::Basic { address, reply } => {
            if enqueue_keyed_waiter_or_cached(&in_flight.basic, address, reply, || {
                cache.accounts.get_with(&address, |entry| {
                    entry.as_ref().map(SimAccountInfo::without_code)
                })
            }) {
                tokio::spawn(async move {
                    // Count actual wire HTTP requests: 1 when JSON-RPC batching is active, 3 when
                    // falling back to three separate pinned RPC calls.
                    let permits = if client.is_json_rpc_batch_supported(header.chain) {
                        1u32
                    } else {
                        3u32
                    };
                    let res = if let Ok(_permit) = semaphore.acquire_many_owned(permits).await {
                        fetch_basic_pinned(&client, &header, address).await
                    } else {
                        Err(semaphore_closed_err(&header))
                    };
                    // Publish into `cache` BEFORE removing from `in_flight` so late-arriving
                    // requests serialized behind `in_flight.basic.lock()` observe the cached entry
                    // and never fire a duplicate upstream RPC.
                    let published =
                        res.map(|fetched| publish_fetched_account(&cache, address, fetched));
                    let waiters = in_flight.basic.lock().remove(&address).unwrap_or_default();
                    notify_waiters(waiters, published, |opt| {
                        opt.as_ref().map(SimAccountInfo::without_code)
                    });
                });
            }
        }
        BridgeRequest::Storage {
            address,
            slot,
            reply,
        } => {
            let key = (address, slot);
            if enqueue_keyed_waiter_or_cached(&in_flight.storage, key, reply, || {
                cache.storage.get_copied(&key)
            }) {
                tokio::spawn(async move {
                    let res = if let Ok(_permit) = semaphore.acquire_owned().await {
                        fetch_storage_pinned(&client, &header, address, slot).await
                    } else {
                        Err(semaphore_closed_err(&header))
                    };
                    if let Ok(val) = res {
                        cache.storage.insert(key, val);
                    }
                    let waiters = in_flight.storage.lock().remove(&key).unwrap_or_default();
                    notify_waiters(waiters, res, |v| *v);
                });
            }
        }
        BridgeRequest::BlockHash { number, reply } => {
            if enqueue_keyed_waiter_or_cached(&in_flight.block_hash, number, reply, || {
                cache.block_hashes.get_copied(&number)
            }) {
                tokio::spawn(async move {
                    let res = if let Ok(_permit) = semaphore.acquire_owned().await {
                        fetch_ancestor_block_hashes(&client, &header, &cache, number).await
                    } else {
                        Err(semaphore_closed_err(&header))
                    };
                    let published =
                        res.map(|links| publish_ancestor_block_hashes(&cache, number, links));
                    let waiters = in_flight
                        .block_hash
                        .lock()
                        .remove(&number)
                        .unwrap_or_default();
                    notify_waiters(waiters, published, |h| *h);
                });
            }
        }
        BridgeRequest::PinnedGasQuote { reply } => {
            let start_gen = {
                let mut waiters = in_flight.gas_quote.lock();
                let cached_quote = cache.gas_quote.lock().1;
                if let Some(cached) = cached_quote {
                    drop(waiters);
                    let _ = reply.send(Ok(cached));
                    return;
                }
                let first = waiters.is_empty();
                waiters.push(reply);
                if !first {
                    return;
                }
                cache.gas_quote.lock().0
            };
            tokio::spawn(async move {
                let res = if let Ok(_permit) = semaphore.acquire_owned().await {
                    client
                        .fetch_pinned_gas_quote(&header)
                        .await
                        .map_err(|error| map_erpc_error(&header, error))
                } else {
                    Err(semaphore_closed_err(&header))
                };
                if let Ok(quote) = res {
                    let mut cached = cache.gas_quote.lock();
                    if cached.0 == start_gen {
                        cached.1 = Some(quote);
                    }
                }
                let waiters = core::mem::take(&mut *in_flight.gas_quote.lock());
                notify_waiters(waiters, res, |q| *q);
            });
        }
        BridgeRequest::VerifyHeaderCanonical { reply } => {
            if enqueue_singleton_waiter(&in_flight.verify_canonical, reply) {
                tokio::spawn(async move {
                    let res = if let Ok(_permit) = semaphore.acquire_owned().await {
                        verify_header_canonical_pinned(&client, &header).await
                    } else {
                        Err(semaphore_closed_err(&header))
                    };
                    let waiters = core::mem::take(&mut *in_flight.verify_canonical.lock());
                    notify_waiters(waiters, res, |()| ());
                });
            }
        }
        BridgeRequest::PrefetchRound { round, reply } => {
            let Some(pending) = PendingPrefetch::register(in_flight, round, reply) else {
                return;
            };
            tokio::spawn(async move {
                let round = Arc::clone(&pending.round);
                let result = round.fetch(&client, &header).await;
                for reply in pending.complete(result) {
                    // This caller has not yet issued a request. Use its original round
                    // directly, so even consecutive failures cannot regroup waiters.
                    let round = Arc::clone(&round);
                    let client = Arc::clone(&client);
                    tokio::spawn(async move {
                        let result = round.fetch(&client, &header).await;
                        let _ = reply.send(Ok(Arc::new(result)));
                    });
                }
            });
        }
    }
}

fn map_erpc_error(header: &SnapshotHeader, err: hpm_rpc::RpcError) -> SimError {
    match err {
        hpm_rpc::RpcError::ReorgDetected {
            expected, observed, ..
        } => SimError::ReorgDetected { expected, observed },
        other => SimError::RpcUnavailable {
            chain: header.chain,
            block_hash: header.block_hash,
            reason: other.to_string(),
        },
    }
}

async fn verify_header_canonical_pinned(
    client: &ErpcClient,
    header: &SnapshotHeader,
) -> Result<(), SimError> {
    client
        .verify_header_canonical(header)
        .await
        .map_err(|e| map_erpc_error(header, e))
}

async fn fetch_basic_pinned(
    client: &ErpcClient,
    header: &SnapshotHeader,
    address: Address,
) -> Result<FetchedAccount, SimError> {
    let map_rpc_err = |err: hpm_rpc::RpcError| SimError::RpcUnavailable {
        chain: header.chain,
        block_hash: header.block_hash,
        reason: err.to_string(),
    };
    // Fetch all three EIP-1898 block-hash-pinned account fields in ONE JSON-RPC batch roundtrip
    // (auto-falling back to 3 parallel pinned calls on single-request upstreams/mocks).
    // FC-08 (M13): ALWAYS fetch exact EIP-1898 `eth_getTransactionCount` rather than accepting
    // caller-supplied nonce overrides.
    let (balance, code_bytes, nonce) = client
        .get_account_state_pinned(header, address)
        .await
        .map_err(map_rpc_err)?;

    if !code_bytes.is_empty() {
        let code_hash = keccak256(&code_bytes);
        // Live RPC state may hold pre-EIP-3541 legacy contracts starting with `0xEF` as well as
        // valid EIP-7702 delegation designators (`SimBytecode::from_stored`).
        let bytecode = SimBytecode::from_stored(Bytes(code_bytes));
        bytecode.seed_verified_hash(code_hash);
        let info = SimAccountInfo::new(balance, nonce, code_hash, None);
        Ok(Some((info, Some(bytecode))))
    } else if balance.is_zero() && nonce == 0 {
        // On standalone Base nodes (such as official Foundry `anvil --chain-id 8453` built with
        // `--features base`), `apply_base_genesis` seeds `Predeploys::L1_BLOCK_INFO`
        // (`0x4200...0015`) with an empty account plus non-zero Fjord/Ecotone L1 fee storage slots
        // (`1`, `3`, `7`). Returning `Ok(None)` would cause overlay state loaders to treat the
        // account as non-existent and skip `eth_getStorageAt`, silently dropping Base L1 DA fees.
        if header.chain == hpm_domain::Chain::Base
            && address == crate::chain_rules::BASE_L1_BLOCK_PREDEPLOY
        {
            Ok(Some((SimAccountInfo::empty(), None)))
        } else {
            Ok(None)
        }
    } else {
        Ok(Some((
            SimAccountInfo::new(balance, nonce, KECCAK256_EMPTY, None),
            None,
        )))
    }
}

async fn fetch_storage_pinned(
    client: &ErpcClient,
    header: &SnapshotHeader,
    address: Address,
    slot: U256,
) -> Result<U256, SimError> {
    let word = client
        .get_storage_at_pinned(header, address, slot)
        .await
        .map_err(|e| SimError::RpcUnavailable {
            chain: header.chain,
            block_hash: header.block_hash,
            reason: e.to_string(),
        })?;
    Ok(U256::from_be_bytes(word.0))
}

/// Resolves ancestor block hashes with 100% `FC-08` reorg immunity via a speculative
/// `eth_getBlockByNumber(target+1..=highest_missing, false)` JSON-RPC batch followed by strict
/// local cryptographic `parent_hash` chain verification anchored at `header.parent_hash`.
///
/// Only if a block header is absent or any `parent_hash` link mismatches (e.g. a reorg occurred
/// after pinning) does resolution fall back to exact `ErpcClient::fetch_block_by_hash` parent
/// walking. Every verified intermediate ancestor hash is returned for O(1) cache population.
async fn fetch_ancestor_block_hashes(
    client: &ErpcClient,
    header: &SnapshotHeader,
    cache: &ForkStateCache,
    target_number: u64,
) -> Result<Vec<(u64, B256)>, SimError> {
    // EVM `BLOCKHASH(n)` is only defined for the last 256 ancestor blocks (`[H - 256, H - 1]`).
    if target_number == header.block_number {
        return Ok(vec![(header.block_number, header.block_hash)]);
    }
    if target_number > header.block_number
        || header.block_number.saturating_sub(target_number) > 256
    {
        return Ok(vec![(target_number, B256::ZERO)]);
    }

    let mut chain_links = Vec::new();
    let mut cur_number = header.block_number.saturating_sub(1);
    let mut cur_hash = header.parent_hash;
    chain_links.push((cur_number, cur_hash));

    // Reuse any already-verified contiguous ancestor suffix in the cache.
    while cur_number > target_number {
        let prev_num = cur_number.saturating_sub(1);
        if let Some(prev_hash) = cache.block_hashes.get_copied(&prev_num) {
            cur_number = prev_num;
            cur_hash = prev_hash;
            chain_links.push((cur_number, cur_hash));
        } else {
            break;
        }
    }
    if cur_number == target_number {
        return Ok(chain_links);
    }

    // Loops over successively older `BLOCKHASH` values would otherwise need
    // a two-header batch per step. Reset on a jump or any unverified link.
    let mut window = cache.take_ancestor_window(client, header, cur_number, target_number);
    let floor = target_number
        .saturating_sub(window.saturating_sub(1))
        .max(header.block_number.saturating_sub(256));
    // Speculatively batch-fetch `floor..=cur_number` in 1 JSON-RPC array batch
    // (at most 256 headers) so every `parent_hash` link including the terminal link to
    // `target_number` is cross-checked locally against the next header in the batch.
    let speculative = client
        .fetch_headers_by_range_batch(header.chain, floor..=cur_number)
        .await
        .unwrap_or_default();

    while cur_number > floor {
        let prev_num = cur_number.saturating_sub(1);
        let speculative_claimed_parent = if let Some(blk) = speculative.get(&cur_number)
            && blk.block_number == cur_number
            && blk.block_hash == cur_hash
        {
            if blk.parent_hash == cur_hash || (prev_num > 0 && blk.parent_hash.is_zero()) {
                if cur_number <= target_number {
                    break;
                }
                return Err(SimError::ReorgDetected {
                    expected: cur_hash,
                    observed: blk.parent_hash,
                });
            }
            if let Some(prev_blk) = speculative.get(&prev_num)
                && prev_blk.block_number == prev_num
                && prev_blk.block_hash == blk.parent_hash
            {
                cur_number = prev_num;
                cur_hash = blk.parent_hash;
                chain_links.push((cur_number, cur_hash));
                continue;
            }
            // The speculative header matched `cur_hash` but its `parent_hash` could not be
            // corroborated by `speculative[prev_num]`. Verify `cur_hash` via `eth_getBlockByHash`
            // and hard-reject if `parent_hash` was tampered.
            Some(blk.parent_hash)
        } else {
            None
        };

        // Cache extra ancestors only along the same corroborated chain. Never
        // walk by hash or fail the requested lookup for an optional older link.
        if cur_number <= target_number {
            break;
        }
        window = 0;
        let blk = client
            .fetch_block_by_hash(header.chain, cur_hash)
            .await
            .map_err(|e| map_erpc_error(header, e))?;
        if blk.block_number != cur_number
            || blk.block_hash != cur_hash
            || blk.parent_hash == cur_hash
            || (prev_num > 0 && blk.parent_hash.is_zero())
        {
            return Err(SimError::ReorgDetected {
                expected: cur_hash,
                observed: blk.block_hash,
            });
        }
        if let Some(claimed_parent) = speculative_claimed_parent
            && claimed_parent != blk.parent_hash
        {
            return Err(SimError::ReorgDetected {
                expected: blk.parent_hash,
                observed: claimed_parent,
            });
        }
        cur_number = prev_num;
        cur_hash = blk.parent_hash;
        chain_links.push((cur_number, cur_hash));
    }

    if window > 0 && cur_number == floor {
        // Double only after verifying the entire contiguous batch.
        cache
            .ancestor_window
            .store(window.saturating_mul(2).min(32), AtomicOrdering::Relaxed);
    }
    Ok(chain_links)
}

#[derive(Debug)]
struct ErpcForkInner {
    header: SnapshotHeader,
    bridge: ErpcDbBridge,
    cache: Arc<ForkStateCache>,
    known_nonces: BTreeMap<Address, u64>,
}

/// EIP-1898 block-hash-pinned RPC-only state database wrapping [`ErpcClient`].
///
/// Uses a single shared `Arc` over a sharded snapshot-keyed cache and a dedicated OS-thread
/// bounded-concurrency request-coalescing Tokio bridge so cloning is O(1) (8 bytes), parallel
/// finalists share reads without lock convoying, and synchronous DB callbacks NEVER call
/// `block_on` on a Tokio reactor worker.
#[derive(Debug)]
pub struct ErpcForkDb {
    inner: Arc<ErpcForkInner>,
}

impl Clone for ErpcForkDb {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl ErpcForkDb {
    /// Cheap `O(1)` shared handle (`Arc::clone`).
    #[must_use]
    #[inline]
    pub fn share(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Returns `true` iff `self` and `other` share the exact same underlying fork DB cache and
    /// RPC bridge (`Arc::ptr_eq`, O(1)).
    #[must_use]
    #[inline]
    pub fn same_backing(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Creates a new EIP-1898 block-hash-pinned [`ErpcForkDb`].
    ///
    /// `known_nonces` optionally records caller-supplied nonce hints (flagged by
    /// [`Self::has_nonce_overrides`] so live certification enforces exact RPC nonces per
    /// `FC-08`/`M13`).
    ///
    /// # Errors
    ///
    /// Returns [`SimError::EvmExecutionError`] if spawning the dedicated RPC bridge thread fails.
    pub fn new(
        client: Arc<ErpcClient>,
        header: SnapshotHeader,
        known_nonces: BTreeMap<Address, u64>,
    ) -> Result<Self, SimError> {
        let cache = Arc::new(ForkStateCache::default());
        let bridge = ErpcDbBridge::spawn(client, header, Arc::clone(&cache))?;
        Ok(Self {
            inner: Arc::new(ErpcForkInner {
                header,
                bridge,
                cache,
                known_nonces,
            }),
        })
    }

    /// Returns the pinned [`SnapshotHeader`].
    #[must_use]
    pub fn header(&self) -> &SnapshotHeader {
        &self.inner.header
    }

    /// Returns `true` if caller supplied non-empty `known_nonces` overrides (forbidden for strict
    /// live-fork certification per `FC-08` / `M13`).
    #[must_use]
    pub fn has_nonce_overrides(&self) -> bool {
        !self.inner.known_nonces.is_empty()
    }

    /// Clears mutable cached accounts, storage slots, ancestor block hashes, and pinned gas quotes
    /// while retaining immutable content-addressed bytecodes (`TMPO19-24`).
    pub fn clear_cache(&self) {
        self.inner.cache.clear();
    }

    /// Live-revalidates via `ErpcClient::verify_header_canonical` that this fork DB's pinned block
    /// header is STILL canonical on upstream RPC (`M15`), preventing stale 100%-cached fork runs
    /// from issuing a [`hpm_domain::SimulationCertificate`] after a chain reorg!
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ReorgDetected`] if the pinned block was reorged out, or
    /// [`SimError::RpcUnavailable`] on transport/channel failure.
    pub fn verify_header_canonical(&self) -> Result<(), SimError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::VerifyHeaderCanonical { reply: reply_tx })
            .map_err(|e| SimError::RpcUnavailable {
                chain: self.inner.header.chain,
                block_hash: self.inner.header.block_hash,
                reason: format!("eRPC bridge channel closed: {e}"),
            })?;
        reply_rx.recv().map_err(|e| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason: format!("eRPC bridge reply dropped: {e}"),
        })?
    }

    pub(crate) fn pinned_gas_quote(&self) -> Result<PinnedGasQuote, SimError> {
        let cached = self.inner.cache.gas_quote.lock().1;
        if let Some(quote) = cached {
            return Ok(quote);
        }
        let rpc_error = |reason| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason,
        };
        let (reply, result) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::PinnedGasQuote { reply })
            .map_err(|error| rpc_error(error.to_string()))?;
        result
            .recv()
            .map_err(|error| rpc_error(error.to_string()))?
    }

    /// Pre-warms this pinned fork cache for `bundle` and `req` before Step 1/2 execution by
    /// batch-fetching all statically known addresses and proxy/system storage slots in parallel
    /// with best-effort advisory `eth_createAccessList` hints, then batch-fetching every newly
    /// discovered `(address, slots)` pinned to `self.header().eip1898_block_id()` and seeding via
    /// [`Self::try_seed_account`] and [`Self::seed_storage`].
    ///
    /// Advisory `eth_createAccessList` failures or unsupported nodes degrade cleanly; any
    /// unpredicted cold slot falls back seamlessly to on-demand EIP-1898 reads.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ReorgDetected`] if upstream reports the pinned block non-canonical, or
    /// [`SimError::RpcUnavailable`] if pinned batch state retrieval or bridge IPC fails.
    pub fn prefetch_for_bundle(
        &self,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
    ) -> Result<(), SimError> {
        self.prefetch_for_bundles(&[(bundle, req)])
    }

    /// Pre-warms this pinned fork cache across one or more candidate `(bundle, req)` pairs in a
    /// single deduplicated two-round batch prefetch pass.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ReorgDetected`] if upstream reports the pinned block non-canonical, or
    /// [`SimError::RpcUnavailable`] if pinned batch state retrieval or bridge IPC fails.
    pub fn prefetch_for_bundles(
        &self,
        candidates: &[(&LoweredBundle, &SimulationRequest<'_>)],
    ) -> Result<(), SimError> {
        if candidates.is_empty() || self.has_nonce_overrides() {
            return Ok(());
        }

        let plan = collect_bundle_prefetch_plan(candidates, &self.inner.header);

        let uncached_accounts: Vec<Address> = plan
            .accounts
            .into_iter()
            .filter(|addr| self.inner.cache.accounts.get_with(addr, |_| ()).is_none())
            .collect();
        let uncached_storage: Vec<(Address, U256)> = plan
            .storage
            .into_iter()
            .filter(|key| self.inner.cache.storage.get_copied(key).is_none())
            .collect();

        let (probe_hashes, probe_txs) =
            uncached_probes(plan.access_list_probes, &self.inner.cache.prefetched_probes);

        if uncached_accounts.is_empty() && uncached_storage.is_empty() && probe_txs.is_empty() {
            return Ok(());
        }

        let round1 = self.send_prefetch_round(uncached_accounts, uncached_storage, probe_txs)?;
        let mut discovered_accounts: BTreeSet<Address> = BTreeSet::new();
        let mut discovered_storage: BTreeSet<(Address, U256)> = BTreeSet::new();
        let mut first_non_reorg_err: Option<SimError> = None;

        match &round1.state {
            Ok(batch) => self.seed_prefetched_batch(batch, &mut discovered_accounts),
            Err(err @ SimError::ReorgDetected { .. }) => return Err(duplicate_bridge_error(err)),
            Err(err) => first_non_reorg_err = Some(duplicate_bridge_error(err)),
        }

        match &round1.access_lists {
            Ok(lists) => {
                for hash in probe_hashes {
                    self.inner.cache.prefetched_probes.insert(hash, ());
                }
                for list in lists.iter().flatten() {
                    for item in &list.0 {
                        discovered_accounts.insert(item.address);
                        for key in &item.storage_keys {
                            discovered_storage.insert((item.address, U256::from_be_bytes(key.0)));
                        }
                    }
                }
            }
            Err(err @ SimError::ReorgDetected { .. }) => return Err(duplicate_bridge_error(err)),
            Err(_) => {}
        }

        drop(round1);

        for key in plan.proxy_address_slots {
            if let Some(word) = self.inner.cache.storage.get_copied(&key) {
                let target = Address::from_word(B256::from(word.to_be_bytes::<32>()));
                if !target.is_zero() {
                    discovered_accounts.insert(target);
                }
            }
        }

        let round2_accounts: Vec<Address> = discovered_accounts
            .into_iter()
            .filter(|addr| self.inner.cache.accounts.get_with(addr, |_| ()).is_none())
            .collect();
        let round2_storage: Vec<(Address, U256)> = discovered_storage
            .into_iter()
            .filter(|key| self.inner.cache.storage.get_copied(key).is_none())
            .collect();

        if !round2_accounts.is_empty() || !round2_storage.is_empty() {
            let round2 = self.send_prefetch_round(round2_accounts, round2_storage, Vec::new())?;
            match &round2.state {
                Ok(batch) => self.seed_prefetched_batch(batch, &mut BTreeSet::new()),
                Err(err @ SimError::ReorgDetected { .. }) => {
                    return Err(duplicate_bridge_error(err));
                }
                Err(err) => {
                    if first_non_reorg_err.is_none() {
                        first_non_reorg_err = Some(duplicate_bridge_error(err));
                    }
                }
            }
        }

        if let Some(err) = first_non_reorg_err {
            return Err(err);
        }
        Ok(())
    }

    fn send_prefetch_round(
        &self,
        accounts: Vec<Address>,
        storage: Vec<(Address, U256)>,
        access_list_txs: Vec<TransactionRequest>,
    ) -> Result<Arc<PrefetchRoundOutput>, SimError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::PrefetchRound {
                round: Arc::new(PrefetchRound {
                    generation: self
                        .inner
                        .cache
                        .prefetch_generation
                        .load(AtomicOrdering::Acquire),
                    accounts,
                    storage,
                    access_list_txs,
                }),
                reply: reply_tx,
            })
            .map_err(|e| SimError::RpcUnavailable {
                chain: self.inner.header.chain,
                block_hash: self.inner.header.block_hash,
                reason: format!("eRPC bridge channel closed: {e}"),
            })?;
        reply_rx.recv().map_err(|e| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason: format!("eRPC bridge reply dropped: {e}"),
        })?
    }

    fn seed_prefetched_batch(
        &self,
        batch: &PrefetchedStateBatch,
        discovered_accounts: &mut BTreeSet<Address>,
    ) {
        for (&addr, (balance, code_bytes, nonce)) in &batch.accounts {
            if !code_bytes.is_empty() {
                if let Some(target) = hpm_registry::extract_eip1167_clone_target(code_bytes)
                    && !target.is_zero()
                {
                    discovered_accounts.insert(target);
                }
                if code_bytes.len() == 23
                    && let Some(delegate) = hpm_registry::extract_eip7702_delegate(code_bytes)
                    && !delegate.is_zero()
                {
                    discovered_accounts.insert(delegate);
                }
                let code_hash = keccak256(code_bytes);
                let bytecode = SimBytecode::from_stored(Bytes(bytes::Bytes::clone(code_bytes)));
                bytecode.seed_verified_hash(code_hash);
                let info = SimAccountInfo::new(*balance, *nonce, code_hash, Some(bytecode));
                let _ = self.try_seed_account(addr, info);
            } else if balance.is_zero() && *nonce == 0 {
                if self.inner.header.chain == hpm_domain::Chain::Base
                    && addr == crate::chain_rules::BASE_L1_BLOCK_PREDEPLOY
                {
                    let _ = self.try_seed_account(addr, SimAccountInfo::empty());
                } else {
                    // TMPO19-13/19: non-existent account cached as `None`, never `Some(empty)`.
                    self.inner.cache.accounts.insert(addr, None);
                }
            } else {
                let info = SimAccountInfo::new(*balance, *nonce, KECCAK256_EMPTY, None);
                let _ = self.try_seed_account(addr, info);
            }
        }
        for (&(addr, slot), &word) in &batch.storage {
            self.seed_storage(addr, slot, U256::from_be_bytes(word.0));
        }
    }

    /// Pre-warms the snapshot cache with a known account state (e.g., prefetched via `Multicall3`),
    /// verifying any attached bytecode against `info.normalized_code_hash()` before stripping
    /// inline `code` into `code_by_hash` per `TMPO19-29`.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::VerificationFailed`] (`E3031`) if `info.code` is present and
    /// `keccak256(bytecode)` disagrees with `info.normalized_code_hash()`, failing closed before
    /// publishing anything to the shared cache.
    pub fn try_seed_account(&self, address: Address, info: SimAccountInfo) -> Result<(), SimError> {
        let stripped = info.without_code();
        let verified_code = if let Some(code) = info.code {
            let expected_hash = stripped.normalized_code_hash();
            let actual_hash = code.code_hash();
            if actual_hash != expected_hash {
                return Err(SimError::VerificationFailed {
                    code: hpm_domain::DiagCode::E3031,
                    address,
                    detail: format!(
                        "seeded bytecode keccak256 {actual_hash:#x} disagrees with account code_hash {expected_hash:#x}"
                    ),
                });
            }
            if actual_hash == KECCAK256_EMPTY {
                None
            } else {
                Some((actual_hash, code))
            }
        } else {
            None
        };
        let _guard = self.inner.cache.clear_lock.lock();
        self.inner
            .cache
            .epoch
            .0
            .fetch_add(1, AtomicOrdering::SeqCst);
        if let Some((actual_hash, code)) = verified_code {
            // Publish bytecode BEFORE the account entry so concurrent readers never observe
            // a non-empty `code_hash` before `code_by_hash` is populated.
            self.inner.cache.code_by_hash.insert(actual_hash, code);
        }
        self.inner.cache.accounts.insert(address, Some(stripped));
        self.inner
            .cache
            .epoch
            .0
            .fetch_add(1, AtomicOrdering::SeqCst);
        Ok(())
    }

    /// Pre-warms the snapshot cache with a known account state (e.g., prefetched via `Multicall3`),
    /// stripping inline `code` into `code_by_hash` per `TMPO19-29`.
    ///
    /// Rejects mismatched `(code_hash, bytecode)` pairs fail-closed before publishing to the
    /// shared cache; call [`Self::try_seed_account`] to inspect the verification error.
    pub fn seed_account(&self, address: Address, info: SimAccountInfo) {
        let _ = self.try_seed_account(address, info);
    }

    /// Pre-warms a pinned storage slot into the snapshot cache.
    pub fn seed_storage(&self, address: Address, slot: U256, value: U256) {
        let _guard = self.inner.cache.clear_lock.lock();
        self.inner
            .cache
            .epoch
            .0
            .fetch_add(1, AtomicOrdering::SeqCst);
        self.inner.cache.storage.insert((address, slot), value);
        self.inner
            .cache
            .epoch
            .0
            .fetch_add(1, AtomicOrdering::SeqCst);
    }
}

impl SimStateRead for ErpcForkDb {
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        let db_id = self.inner.cache.id;
        let epoch = self.inner.cache.load_epoch();
        if (epoch & 1) == 0
            && let L1AccountLookup::Hit(cached) = l1_get_account(db_id, epoch, address)
        {
            return Ok(cached);
        }

        if let Some(cached) = self.inner.cache.accounts.get_with(&address, |entry| {
            entry.as_ref().map(SimAccountInfo::without_code)
        }) {
            if (epoch & 1) == 0 && self.inner.cache.load_epoch() == epoch {
                l1_insert_account(
                    db_id,
                    epoch,
                    address,
                    cached.as_ref().map(SimAccountInfo::without_code),
                );
            }
            return Ok(cached);
        }

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::Basic {
                address,
                reply: reply_tx,
            })
            .map_err(|e| SimError::RpcUnavailable {
                chain: self.inner.header.chain,
                block_hash: self.inner.header.block_hash,
                reason: format!("eRPC bridge channel closed: {e}"),
            })?;

        let fetched = reply_rx.recv().map_err(|e| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason: format!("eRPC bridge reply dropped: {e}"),
        })??;
        if (epoch & 1) == 0 && self.inner.cache.load_epoch() == epoch {
            l1_insert_account(
                db_id,
                epoch,
                address,
                fetched.as_ref().map(SimAccountInfo::without_code),
            );
        }
        Ok(fetched)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(SimBytecode::empty());
        }
        let db_id = self.inner.cache.id;
        if let Some(cached) = l1_get_code(db_id, code_hash) {
            return Ok(cached);
        }
        let cached = self
            .inner
            .cache
            .code_by_hash
            .get_with(&code_hash, SimBytecode::share);
        cached.map_or_else(
            || {
                Err(SimError::MissingWitness {
                    key: format!("erpc_code_hash:{code_hash}"),
                })
            },
            |code| {
                l1_insert_code(db_id, code_hash, code.share());
                Ok(code)
            },
        )
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        let db_id = self.inner.cache.id;
        let epoch = self.inner.cache.load_epoch();
        if (epoch & 1) == 0
            && let Some(val) = l1_get_storage(db_id, epoch, address, slot)
        {
            return Ok(val);
        }

        if let Some(val) = self.inner.cache.storage.get_copied(&(address, slot)) {
            if (epoch & 1) == 0 && self.inner.cache.load_epoch() == epoch {
                l1_insert_storage(db_id, epoch, address, slot, val);
            }
            return Ok(val);
        }

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::Storage {
                address,
                slot,
                reply: reply_tx,
            })
            .map_err(|e| SimError::RpcUnavailable {
                chain: self.inner.header.chain,
                block_hash: self.inner.header.block_hash,
                reason: format!("eRPC bridge channel closed: {e}"),
            })?;

        let val = reply_rx.recv().map_err(|e| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason: format!("eRPC bridge reply dropped: {e}"),
        })??;
        if (epoch & 1) == 0 && self.inner.cache.load_epoch() == epoch {
            l1_insert_storage(db_id, epoch, address, slot, val);
        }
        Ok(val)
    }

    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        if number == self.inner.header.block_number {
            return Ok(self.inner.header.block_hash);
        }
        if number == self.inner.header.block_number.saturating_sub(1)
            && self.inner.header.block_number > 0
        {
            return Ok(self.inner.header.parent_hash);
        }
        if number > self.inner.header.block_number
            || self.inner.header.block_number.saturating_sub(number) > 256
        {
            return Ok(B256::ZERO);
        }
        let db_id = self.inner.cache.id;
        let epoch = self.inner.cache.load_epoch();
        if (epoch & 1) == 0
            && let Some(hash) = l1_get_block_hash(db_id, epoch, number)
        {
            return Ok(hash);
        }
        if let Some(hash) = self.inner.cache.block_hashes.get_copied(&number) {
            if (epoch & 1) == 0 && self.inner.cache.load_epoch() == epoch {
                l1_insert_block_hash(db_id, epoch, number, hash);
            }
            return Ok(hash);
        }

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.inner
            .bridge
            .tx
            .send(BridgeRequest::BlockHash {
                number,
                reply: reply_tx,
            })
            .map_err(|e| SimError::RpcUnavailable {
                chain: self.inner.header.chain,
                block_hash: self.inner.header.block_hash,
                reason: format!("eRPC bridge channel closed: {e}"),
            })?;

        let hash = reply_rx.recv().map_err(|e| SimError::RpcUnavailable {
            chain: self.inner.header.chain,
            block_hash: self.inner.header.block_hash,
            reason: format!("eRPC bridge reply dropped: {e}"),
        })??;
        if (epoch & 1) == 0 && self.inner.cache.load_epoch() == epoch {
            l1_insert_block_hash(db_id, epoch, number, hash);
        }
        Ok(hash)
    }
}

impl Evm2DatabaseRef for ErpcForkDb {
    type Error = SimError;

    #[inline]
    fn is_fatal(error: &Self::Error) -> bool {
        error.is_fatal()
    }

    #[inline]
    fn get_account(&self, address: &Address) -> Result<Option<Evm2AccountInfo>, Self::Error> {
        Ok(self
            .basic_account(*address)?
            .map(|info| info.to_evm2_no_code()))
    }

    #[inline]
    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Evm2Bytecode, Self::Error> {
        if *code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(Evm2Bytecode::new());
        }
        Ok(self.code_by_hash(*code_hash)?.to_evm2())
    }

    #[inline]
    fn get_storage(&self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        self.storage_at(*address, *key)
    }

    #[inline]
    fn get_block_hash(&self, number: &U256) -> Result<B256, Self::Error> {
        let Ok(block_num) = u64::try_from(*number) else {
            return Ok(B256::ZERO);
        };
        self.block_hash(block_num)
    }
}

/// Closed enum selecting the local simulation database backend (static enum dispatch, zero `dyn`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed dual simulation state-backend ontology per SPEC-03 §2.1"
)]
#[derive(Clone, Debug)]
pub enum SimBackendDb {
    /// 100% offline air-gapped witness database.
    OfflineWitness(OfflineWitnessDb),
    /// EIP-1898 block-hash-pinned RPC-only fork database backed strictly by `ErpcClient`.
    ErpcFork(ErpcForkDb),
}

impl SimBackendDb {
    /// Cheap `O(1)` shared handle (`Arc::clone` over the underlying witness or fork storage).
    #[must_use]
    #[inline]
    pub fn share(&self) -> Self {
        match self {
            Self::OfflineWitness(db) => Self::OfflineWitness(db.share()),
            Self::ErpcFork(db) => Self::ErpcFork(db.share()),
        }
    }

    /// Returns `true` iff `self` and `other` point to the exact same underlying backing store.
    #[must_use]
    #[inline]
    pub fn same_backing(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::OfflineWitness(a), Self::OfflineWitness(b)) => a.same_backing(b),
            (Self::ErpcFork(a), Self::ErpcFork(b)) => a.same_backing(b),
            _ => false,
        }
    }

    /// Returns the pinned [`SnapshotHeader`] bound to this state backend, if set (`FC-08`).
    ///
    /// Always `Some` for [`Self::ErpcFork`] and `Some` for [`Self::OfflineWitness`] whenever the
    /// witness snapshot was created with [`OfflineWitnessSnapshot::pinned_to`] or
    /// [`OfflineWitnessSnapshot::set_pinned_header`].
    #[must_use]
    pub fn pinned_header(&self) -> Option<&SnapshotHeader> {
        match self {
            Self::OfflineWitness(db) => db.snapshot().pinned_header.as_ref(),
            Self::ErpcFork(db) => Some(db.header()),
        }
    }

    /// Reads a contract's runtime codehash from the pinned backend's shared account cache.
    ///
    /// # Errors
    ///
    /// Returns an error if the backend cannot read the account.
    pub fn runtime_codehash(&self, address: Address) -> Result<Option<B256>, SimError> {
        Ok(self
            .basic_account(address)?
            .map(|info| info.code_hash)
            .filter(|hash| !hash.is_zero() && *hash != KECCAK256_EMPTY))
    }

    /// Returns `true` if a live fork DB was constructed with non-empty caller `known_nonces`
    /// overrides (`FC-08` / `M13`).
    #[must_use]
    pub fn has_nonce_overrides(&self) -> bool {
        match self {
            Self::OfflineWitness(_) => false,
            Self::ErpcFork(db) => db.has_nonce_overrides(),
        }
    }

    /// Revalidates live canonicality before issuing a [`hpm_domain::SimulationCertificate`]
    /// (`M15`): no-op for air-gapped offline witnesses, live `eth_getBlockByNumber` canonicality
    /// check for [`Self::ErpcFork`] even on 100% cache hits!
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ReorgDetected`] or [`SimError::RpcUnavailable`] on canonicality failure.
    pub fn verify_canonical_before_certification(&self) -> Result<(), SimError> {
        match self {
            Self::OfflineWitness(_) => Ok(()),
            Self::ErpcFork(db) => db.verify_header_canonical(),
        }
    }

    /// Clears mutable RPC caches (`TMPO19-24`). No-op for immutable offline witness snapshots.
    pub fn clear_cache(&self) {
        if let Self::ErpcFork(db) = self {
            db.clear_cache();
        }
    }

    /// Creates a zero-clone [`LayeredOverlayDb`] stacking `active` over this shared backend.
    #[must_use]
    #[inline]
    pub const fn overlay<'a>(&'a self, active: &'a CoWStateDelta) -> LayeredOverlayDb<'a, Self> {
        LayeredOverlayDb::with_active(self, active)
    }

    /// Creates a zero-clone [`LayeredOverlayDb`] stacking optional `l1`, `l2`, and `active` deltas
    /// over this shared backend.
    #[must_use]
    #[inline]
    pub const fn layered_overlay<'a>(
        &'a self,
        l1: Option<&'a CoWStateDelta>,
        l2: Option<&'a CoWStateDelta>,
        active: Option<&'a CoWStateDelta>,
    ) -> LayeredOverlayDb<'a, Self> {
        LayeredOverlayDb::with_layers(self, l1, l2, active)
    }
}

impl SimStateRead for SimBackendDb {
    #[inline]
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        match self {
            Self::OfflineWitness(db) => db.basic_account(address),
            Self::ErpcFork(db) => db.basic_account(address),
        }
    }

    #[inline]
    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        match self {
            Self::OfflineWitness(db) => db.code_by_hash(code_hash),
            Self::ErpcFork(db) => db.code_by_hash(code_hash),
        }
    }

    #[inline]
    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        match self {
            Self::OfflineWitness(db) => db.storage_at(address, slot),
            Self::ErpcFork(db) => db.storage_at(address, slot),
        }
    }

    #[inline]
    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        match self {
            Self::OfflineWitness(db) => db.block_hash(number),
            Self::ErpcFork(db) => db.block_hash(number),
        }
    }
}

impl Evm2DatabaseRef for SimBackendDb {
    type Error = SimError;

    #[inline]
    fn is_fatal(error: &Self::Error) -> bool {
        error.is_fatal()
    }

    #[inline]
    fn get_account(&self, address: &Address) -> Result<Option<Evm2AccountInfo>, Self::Error> {
        match self {
            Self::OfflineWitness(db) => db.get_account(address),
            Self::ErpcFork(db) => db.get_account(address),
        }
    }

    #[inline]
    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Evm2Bytecode, Self::Error> {
        match self {
            Self::OfflineWitness(db) => db.get_code_by_hash(code_hash),
            Self::ErpcFork(db) => db.get_code_by_hash(code_hash),
        }
    }

    #[inline]
    fn get_storage(&self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        match self {
            Self::OfflineWitness(db) => db.get_storage(address, key),
            Self::ErpcFork(db) => db.get_storage(address, key),
        }
    }

    #[inline]
    fn get_block_hash(&self, number: &U256) -> Result<B256, Self::Error> {
        match self {
            Self::OfflineWitness(db) => db.get_block_hash(number),
            Self::ErpcFork(db) => db.get_block_hash(number),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_bytecode_checked_rejects_malformed_eip7702_while_from_stored_accepts_legacy() {
        let malformed = Bytes::from_static(&[0xef, 0x01, 0x00, 0x11]);
        assert!(matches!(
            SimBytecode::from_raw_checked(Bytes::clone(&malformed)),
            Err(SimError::InvalidTxEnv(_))
        ));

        let stored = SimBytecode::from_stored(Bytes::clone(&malformed));
        assert!(!stored.is_eip7702());
        assert_eq!(stored.original_byte_slice(), malformed.as_ref());

        let delegate = Address::repeat_byte(0x42);
        let valid_7702 = SimBytecode::from_eip7702(delegate);
        assert!(valid_7702.is_eip7702());
        assert_eq!(valid_7702.eip7702_address(), Some(delegate));
        assert_eq!(valid_7702.len(), 23);

        // Single-byte 0xef native Base precompile stub is NOT malformed EIP-7702.
        let b20_stub = SimBytecode::from_raw_checked(Bytes::from_static(&[0xef]))
            .expect("single-byte 0xef stub is accepted");
        assert_eq!(b20_stub.original_byte_slice(), &[0xef]);
    }

    #[test]
    fn layered_overlay_enforces_precedence_deletion_and_storage_wipe() {
        let addr_a = Address::repeat_byte(0x01);
        let addr_b = Address::repeat_byte(0x02);
        let slot_1 = U256::from(1u64);
        let slot_2 = U256::from(2u64);

        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(addr_a, U256::from(100u64), 1);
        snap.insert_contract(
            addr_b,
            &[0x60, 0x00, 0x60, 0x00, 0xf3],
            U256::from(50u64),
            2,
        );
        snap.insert_storage(addr_b, slot_1, U256::from(11u64));
        snap.insert_storage(addr_b, slot_2, U256::from(22u64));
        let base = OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed);

        let mut l1 = CoWStateDelta::new();
        l1.insert_storage(addr_b, slot_1, U256::from(111u64));

        let mut l2 = CoWStateDelta::new();
        l2.wipe_storage(addr_b);
        l2.insert_storage(addr_b, slot_2, U256::from(222u64));
        l2.delete_account(addr_a);

        let layered = LayeredOverlayDb::with_layers(&base, Some(&l1), Some(&l2), None);

        // Explicit None deletion in L2 shadows L0 account without returning Some(empty).
        assert_eq!(layered.basic_account(addr_a).expect("overlay read"), None);

        // Wiped storage in L2 shadows L1 slot_1 to zero while exposing L2 slot_2.
        assert_eq!(
            layered.storage_at(addr_b, slot_1).expect("wiped slot"),
            U256::ZERO
        );
        assert_eq!(
            layered.storage_at(addr_b, slot_2).expect("written slot"),
            U256::from(222u64)
        );
    }

    #[test]
    fn sim_db_adapter_captures_typed_missing_witness_without_downcast() {
        let snap = OfflineWitnessSnapshot::new();
        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed);
        let slot = Mutex::new(None);
        let adapter = SimDbAdapter::with_error_slot(&db, &slot);

        let missing_addr = Address::repeat_byte(0xAA);
        let err = Evm2DatabaseRef::get_account(&adapter, &missing_addr)
            .expect_err("unwitnessed account must fail closed");
        assert!(err.is_fatal());
        assert_eq!(slot.lock().clone(), Some(err));
    }

    #[test]
    fn backend_types_are_send_and_sync_for_scoped_parallel_finalists() {
        const fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<OfflineWitnessDb>();
        assert_send_sync::<ErpcForkDb>();
        assert_send_sync::<SimBackendDb>();
    }

    #[test]
    fn offline_storage_index_is_lazy_shared_and_isolated_by_account() {
        let first = Address::repeat_byte(0x31);
        let next = Address::repeat_byte(0x32);
        let orphan = Address::repeat_byte(0x33);
        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_empty_account(first);
        snap.insert_empty_account(next);
        for i in 1u64..=16 {
            snap.insert_storage(first, U256::from(i), U256::from(i));
        }
        snap.insert_storage(first, U256::ZERO, U256::from(11));
        snap.insert_storage(first, U256::MAX, U256::from(12));
        snap.insert_storage(next, U256::ZERO, U256::from(21));
        snap.insert_storage(orphan, U256::ZERO, U256::from(31));

        let shared = Arc::new(snap);
        let db = OfflineWitnessDb::from_shared(Arc::clone(&shared), WitnessMissPolicy::FailClosed);
        let indexed = |addr| {
            db.index
                .accounts
                .get(&addr)
                .is_some_and(|acct| acct.storage.get().is_some())
        };
        assert!(!indexed(first));
        assert!(!indexed(next));
        let other = db.share();
        thread::scope(|scope| {
            scope.spawn(|| {
                assert_eq!(other.storage_at(first, U256::ZERO), Ok(U256::from(11)));
            });
            assert_eq!(db.storage_at(first, U256::MAX), Ok(U256::from(12)));
        });
        assert!(indexed(first));
        assert!(!indexed(next));
        assert_eq!(other.storage_at(next, U256::ZERO), Ok(U256::from(21)));
        assert!(indexed(next));
        assert_eq!(db.storage_at(next, U256::MAX), Ok(U256::ZERO));

        let lenient =
            OfflineWitnessDb::from_shared(shared, WitnessMissPolicy::AllowEmptyAccountLookup);
        for handle in [&db, &lenient] {
            assert_eq!(handle.storage_at(orphan, U256::ZERO), Ok(U256::from(31)));
        }
        assert!(matches!(
            db.storage_at(orphan, U256::MAX),
            Err(SimError::MissingWitness { .. })
        ));
        assert_eq!(lenient.storage_at(orphan, U256::MAX), Ok(U256::ZERO));
        assert_eq!(lenient.basic_account(orphan), Ok(None));
    }

    #[test]
    fn offline_witness_hash_index_and_cow_deleted_accounts_preserve_tmpo19_invariants() {
        let acct = Address::repeat_byte(0x11);
        let orphan = Address::repeat_byte(0x22);
        let missing = Address::repeat_byte(0x33);

        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(acct, U256::from(5u64), 1);
        snap.insert_storage(acct, U256::from(7u64), U256::from(99u64));
        snap.insert_storage(orphan, U256::from(1u64), U256::from(42u64));

        let db = OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed);
        assert_eq!(
            db.storage_at(acct, U256::from(7u64)).expect("seeded slot"),
            U256::from(99u64)
        );
        assert_eq!(
            db.storage_at(acct, U256::from(8u64))
                .expect("unseeded slot on witnessed account returns zero"),
            U256::ZERO
        );
        assert_eq!(
            db.storage_at(orphan, U256::from(1u64))
                .expect("explicit orphan storage slot"),
            U256::from(42u64)
        );
        assert!(
            matches!(
                db.storage_at(orphan, U256::from(2u64)),
                Err(SimError::MissingWitness { .. })
            ),
            "unwitnessed slot on orphan address must fail closed"
        );
        assert!(
            matches!(
                db.storage_at(missing, U256::ZERO),
                Err(SimError::MissingWitness { .. })
            ),
            "unwitnessed address must fail closed"
        );

        let mut delta = CoWStateDelta::new();
        delta.insert_storage(acct, U256::from(9u64), U256::from(123u64));
        assert_eq!(delta.deleted_accounts, 0);
        assert_eq!(delta.diff_summary().touched_accounts, 1);

        delta.delete_account(acct);
        assert_eq!(delta.deleted_accounts, 1);
        let overlay = LayeredOverlayDb::with_active(&db, &delta);
        assert_eq!(
            overlay.storage_at(acct, U256::from(7u64)).expect("deleted"),
            U256::ZERO
        );

        delta.insert_account(acct, SimAccountInfo::from_balance(U256::from(1u64)));
        assert_eq!(delta.deleted_accounts, 0);
        let touched: Vec<Address> = delta.touched_addresses().copied().collect();
        assert_eq!(touched, vec![acct]);
    }

    fn dummy_erpc_fork_db() -> ErpcForkDb {
        let header = SnapshotHeader {
            chain: hpm_domain::Chain::EthereumMainnet,
            block_number: 24_000_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xBB),
            state_root: B256::repeat_byte(0xCC),
            timestamp: 1_800_000_000,
            base_fee_per_gas: 10,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x11)),
        };
        let cfg = hpm_rpc::ErpcConfig::from_base_url("http://127.0.0.1:1", &[header.chain])
            .expect("dummy erpc config");
        let client = Arc::new(ErpcClient::new(cfg).expect("dummy erpc client"));
        ErpcForkDb::new(client, header, BTreeMap::new()).expect("fork db")
    }

    #[test]
    fn seed_account_verifies_bytecode_hash_and_rejects_mismatched_seed() {
        let addr = Address::repeat_byte(0x55);
        let trusted_bytes = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
        let trusted_hash = keccak256(&trusted_bytes);
        let malicious_bytes = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0xf3]);
        let malicious_hash = keccak256(&malicious_bytes);
        assert_ne!(trusted_hash, malicious_hash);

        // SimBytecode::seed_hash must never poison the cached hash with a forged digest.
        let malicious_code = SimBytecode::from_stored(Bytes::clone(&malicious_bytes));
        malicious_code.seed_hash(trusted_hash);
        assert_eq!(malicious_code.code_hash(), malicious_hash);

        let fork_db = dummy_erpc_fork_db();
        let forged_info = SimAccountInfo::new(
            U256::ZERO,
            1,
            trusted_hash,
            Some(SimBytecode::from_stored(Bytes::clone(&malicious_bytes))),
        );
        let err = fork_db
            .try_seed_account(addr, forged_info.share())
            .expect_err("mismatched (code_hash, bytecode) must fail closed");
        assert!(matches!(
            err,
            SimError::VerificationFailed {
                code: hpm_domain::DiagCode::E3031,
                ..
            }
        ));

        // Legacy infallible wrapper also rejects mismatched seeds without publishing to cache.
        fork_db.seed_account(addr, forged_info);
        assert!(
            matches!(
                fork_db.code_by_hash(trusted_hash),
                Err(SimError::MissingWitness { .. })
            ),
            "mismatched bytecode must never be published under forged hash"
        );

        // CoWStateDelta::insert_account and insert_contract also reject mismatches.
        let mut delta = CoWStateDelta::new();
        delta.insert_contract(
            trusted_hash,
            SimBytecode::from_stored(Bytes::clone(&malicious_bytes)),
        );
        assert!(!delta.contracts.contains_key(&trusted_hash));
        delta.insert_account(
            addr,
            SimAccountInfo::new(
                U256::ZERO,
                1,
                trusted_hash,
                Some(SimBytecode::from_stored(Bytes::clone(&malicious_bytes))),
            ),
        );
        assert!(!delta.contracts.contains_key(&trusted_hash));
        assert!(!delta.accounts.contains_key(&addr));

        // Contract verification against the real code_hash fails when bytes disagree.
        let obs = hpm_registry::LiveContractObservation {
            address: addr,
            expected_codehash: trusted_hash,
            runtime_bytecode: malicious_code.original_byte_slice(),
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &[],
        };
        let verify_res = hpm_registry::verify_live_contract_with_hash(
            &hpm_registry::ProxyVerificationMode::None,
            &obs,
            malicious_code.code_hash(),
            hpm_domain::MetamorphicPolicy::RejectSelfDestruct,
            hpm_registry::MutableProxyPolicy::PinImplementationStrict,
        );
        assert!(
            verify_res.is_err(),
            "verification must fail when bytecode hash disagrees with expected pin"
        );

        // Valid matching (code_hash, bytecode) still seeds cleanly.
        let valid_code = SimBytecode::from_stored(Bytes::clone(&trusted_bytes));
        fork_db
            .try_seed_account(
                addr,
                SimAccountInfo::new(U256::from(1u64), 1, trusted_hash, Some(valid_code)),
            )
            .expect("matching seed succeeds");
        assert_eq!(
            fork_db
                .code_by_hash(trusted_hash)
                .expect("published bytecode")
                .original_byte_slice(),
            trusted_bytes.as_ref()
        );
    }

    #[test]
    fn direct_cow_accounts_none_insertion_shadows_lower_storage() {
        let acct = Address::repeat_byte(0x44);
        let slot = U256::from(7u64);

        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(acct, U256::from(10u64), 1);
        snap.insert_storage(acct, slot, U256::from(999u64));
        let base = OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed);

        let mut l1 = CoWStateDelta::new();
        l1.insert_storage(acct, slot, U256::from(888u64));

        // Directly mutate public `accounts` map without going through `delete_account`.
        let mut active = CoWStateDelta::new();
        active.accounts.insert(acct, None);
        assert_eq!(active.deleted_accounts, 0);

        let overlay = LayeredOverlayDb::with_layers(&base, Some(&l1), None, Some(&active));
        assert_eq!(
            overlay.basic_account(acct).expect("deleted account read"),
            None
        );
        assert_eq!(
            overlay
                .storage_at(acct, slot)
                .expect("deleted account storage must read zero"),
            U256::ZERO
        );
    }

    #[test]
    fn fork_cache_clear_retains_content_addressed_code_under_concurrency() {
        const RAW_CODE: &[u8] = &[0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let addr = Address::repeat_byte(0x66);
        let code_bytes = Bytes::from_static(RAW_CODE);
        let code_hash = keccak256(&code_bytes);
        let fork_db = dummy_erpc_fork_db();
        fork_db
            .try_seed_account(
                addr,
                SimAccountInfo::new(
                    U256::from(5u64),
                    1,
                    code_hash,
                    Some(SimBytecode::from_stored(code_bytes)),
                ),
            )
            .expect("seed contract");
        fork_db.seed_storage(addr, U256::from(1u64), U256::from(42u64));

        let barrier = Arc::new(std::sync::Barrier::new(5));
        thread::scope(|scope| {
            for _ in 0..4 {
                let db = fork_db.clone();
                let b = Arc::clone(&barrier);
                scope.spawn(move || {
                    b.wait();
                    for _ in 0..2_000 {
                        let fetched = db
                            .code_by_hash(code_hash)
                            .expect("content-addressed bytecode must stay available across clears");
                        assert_eq!(fetched.original_byte_slice(), RAW_CODE);
                    }
                });
            }
            let db = fork_db.clone();
            let b = Arc::clone(&barrier);
            scope.spawn(move || {
                b.wait();
                for _ in 0..2_000 {
                    db.clear_cache();
                    db.seed_account(
                        addr,
                        SimAccountInfo::new(
                            U256::from(5u64),
                            1,
                            code_hash,
                            Some(SimBytecode::from_stored(Bytes::from_static(RAW_CODE))),
                        ),
                    );
                }
            });
        });

        // Final clear wipes mutable caches (accounts, storage) while retaining immutable bytecode.
        fork_db.clear_cache();
        assert_eq!(
            fork_db
                .code_by_hash(code_hash)
                .expect("code retained after clear")
                .original_byte_slice(),
            RAW_CODE
        );
        assert!(
            fork_db
                .inner
                .cache
                .accounts
                .get_with(&addr, |_| ())
                .is_none(),
            "accounts cache must be cleared"
        );
        assert!(
            fork_db
                .inner
                .cache
                .storage
                .get_copied(&(addr, U256::from(1u64)))
                .is_none(),
            "storage cache must be cleared"
        );
    }

    #[test]
    fn sim_bytecode_from_stored_verified_accepts_valid_and_rejects_forged_digest() {
        const RAW: &[u8] = &[0x60, 0x42, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let raw = Bytes::from_static(RAW);
        let real_hash = keccak256(&raw);
        let forged_hash = B256::repeat_byte(0xfe);

        let verified = SimBytecode::from_stored_verified(Bytes::clone(&raw), real_hash)
            .expect("matching digest must verify cleanly");
        assert_eq!(verified.original_byte_slice(), RAW);
        assert_eq!(verified.code_hash(), real_hash);
        verified
            .verify_code_hash(real_hash)
            .expect("cached OnceLock digest re-verifies in O(1)");
        verified.seed_hash(forged_hash);
        assert_eq!(
            verified.code_hash(),
            real_hash,
            "seed_hash must never poison the true keccak256 digest"
        );

        let err = SimBytecode::from_stored_verified(raw, forged_hash)
            .expect_err("mismatched digest must fail closed with E3031");
        assert!(
            matches!(
                err,
                SimError::VerificationFailed {
                    code: hpm_domain::DiagCode::E3031,
                    ..
                }
            ),
            "expected E3031 verification failure, got {err:?}"
        );
    }

    #[test]
    fn cached_probes_need_no_buffers_and_misses_keep_their_pairing() {
        let cache = ShardedMap::new();
        let probe = |id: u8| {
            (
                B256::repeat_byte(id),
                TransactionRequest {
                    gas: Some(u64::from(id)),
                    ..TransactionRequest::default()
                },
            )
        };
        for id in [1, 3] {
            cache.insert(B256::repeat_byte(id), ());
        }
        let (hashes, requests) = uncached_probes(vec![probe(1), probe(3)], &cache);
        assert_eq!((hashes.capacity(), requests.capacity()), (0, 0));

        let (hashes, requests) =
            uncached_probes(vec![probe(1), probe(4), probe(3), probe(2)], &cache);
        assert_eq!(hashes, [B256::repeat_byte(4), B256::repeat_byte(2)]);
        assert_eq!(requests, [probe(4).1, probe(2).1]);
    }

    #[test]
    fn incomplete_prefetch_replies_go_only_to_the_first_caller() {
        let requests = Arc::new(InFlightRequests::default());
        let round = Arc::new(PrefetchRound {
            generation: 0,
            accounts: vec![Address::ZERO],
            storage: Vec::new(),
            access_list_txs: vec![TransactionRequest::default()],
        });
        let register = || {
            let (tx, rx) = mpsc::sync_channel(1);
            (
                PendingPrefetch::register(Arc::clone(&requests), Arc::clone(&round), tx),
                rx,
            )
        };
        let unavailable = || SimError::RpcUnavailable {
            chain: hpm_domain::Chain::EthereumMainnet,
            block_hash: B256::ZERO,
            reason: "reply dropped".to_owned(),
        };
        for output in [
            PrefetchRoundOutput {
                state: Err(unavailable()),
                access_lists: Ok(vec![Some(AccessList::default())]),
            },
            PrefetchRoundOutput {
                state: Ok(PrefetchedStateBatch::default()),
                access_lists: Ok(vec![None]),
            },
            PrefetchRoundOutput {
                state: Ok(PrefetchedStateBatch::default()),
                access_lists: Err(unavailable()),
            },
        ] {
            let (owner, first) = register();
            let (_, second) = register();
            let (_, third) = register();
            let followers = owner.expect("first caller").complete(output);
            assert!(requests.prefetch.lock().is_empty());
            assert!(
                !first
                    .try_recv()
                    .expect("reply")
                    .expect("bridge")
                    .can_share()
            );
            assert_eq!(followers.len(), 2);
            for (reply, receiver) in followers.into_iter().zip([second, third]) {
                assert!(matches!(
                    receiver.try_recv(),
                    Err(mpsc::TryRecvError::Empty)
                ));
                let own = Arc::new(PrefetchRoundOutput {
                    state: Ok(PrefetchedStateBatch::default()),
                    access_lists: Ok(vec![Some(AccessList::default())]),
                });
                assert!(own.can_share());
                assert!(reply.send(Ok(Arc::clone(&own))).is_ok());
                let actual = receiver
                    .try_recv()
                    .expect("independent reply")
                    .expect("bridge");
                assert!(Arc::ptr_eq(&own, &actual));
            }
        }

        // A reorg on either side is terminal even when the other side failed.
        let reorg = || SimError::ReorgDetected {
            expected: B256::ZERO,
            observed: B256::repeat_byte(1),
        };
        for output in [
            PrefetchRoundOutput {
                state: Err(reorg()),
                access_lists: Ok(vec![None]),
            },
            PrefetchRoundOutput {
                state: Err(unavailable()),
                access_lists: Err(reorg()),
            },
        ] {
            let (owner, first) = register();
            let (_, second) = register();
            assert!(owner.expect("first caller").complete(output).is_empty());
            let a = first.try_recv().expect("first reply").expect("bridge");
            let b = second.try_recv().expect("second reply").expect("bridge");
            assert!(Arc::ptr_eq(&a, &b));
        }
    }

    #[test]
    fn prefetch_waiters_share_exact_rounds_and_release_on_error_or_cancellation() {
        let requests = Arc::new(InFlightRequests::default());
        let register = |generation, account, slot, gas| {
            let (tx, rx) = mpsc::sync_channel(1);
            let round = Arc::new(PrefetchRound {
                generation,
                accounts: vec![Address::repeat_byte(account)],
                storage: vec![(Address::ZERO, U256::from(slot))],
                access_list_txs: vec![TransactionRequest {
                    gas: Some(gas),
                    ..TransactionRequest::default()
                }],
            });
            (
                PendingPrefetch::register(Arc::clone(&requests), round, tx),
                rx,
            )
        };
        let first = || register(0, 1, 2_u64, 3);
        let (owner, a) = first();
        let (other, b) = first();
        assert!(other.is_none());
        let (_, abandoned) = first();
        drop(abandoned);

        // A clear, account, slot or advisory input change must start independent work.
        for (pending, receiver) in [
            register(1, 1, 2, 3),
            register(0, 2, 2, 3),
            register(0, 1, 3, 3),
            register(0, 1, 2, 4),
        ] {
            drop(pending.expect("distinct round"));
            assert!(matches!(
                receiver.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
        }

        let reorg = SimError::ReorgDetected {
            expected: B256::repeat_byte(1),
            observed: B256::repeat_byte(2),
        };
        let followers = owner.expect("owner").complete(PrefetchRoundOutput {
            state: Ok(PrefetchedStateBatch::default()),
            access_lists: Err(reorg.clone()),
        });
        assert!(followers.is_empty());
        let a = a.try_recv().expect("first reply").expect("bridge");
        let b = b.try_recv().expect("second reply").expect("bridge");
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(a.access_lists, Err(reorg));

        let (retry, c) = first();
        let (follower, d) = first();
        assert!(follower.is_none());
        drop(retry.expect("completed round is not retained"));
        for receiver in [c, d] {
            assert!(matches!(
                receiver.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
        }
        assert!(requests.prefetch.lock().is_empty());
        assert!(first().0.is_some());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "concurrency test spawns a delayed loopback RPC server and verifies lock-free recv, coalescing, and clear_cache generation safety"
    )]
    fn pinned_gas_quote_does_not_hold_lock_across_recv_and_coalesces_concurrent_workers() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        let header = SnapshotHeader {
            chain: hpm_domain::Chain::EthereumMainnet,
            block_number: 24_000_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xBB),
            state_root: B256::repeat_byte(0xCC),
            timestamp: 1_800_000_000,
            base_fee_per_gas: 2_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x11)),
        };

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock rpc");
        let port = listener.local_addr().expect("local addr").port();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let quote_requests = Arc::new(AtomicUsize::new(0));
        let quote_requests_srv = Arc::clone(&quote_requests);
        let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);

        let server = thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                if stop_srv.load(Ordering::Acquire) {
                    break;
                }
                let _ = stream.set_nodelay(true);
                let mut buf = [0u8; 4_096];
                let Ok(n) = stream.read(&mut buf) else {
                    continue;
                };
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let body = raw.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let req_v: serde_json::Value =
                    serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
                let id = req_v
                    .get("id")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!(1));
                let method = req_v
                    .get("method")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if method == "eth_maxPriorityFeePerGas" {
                    let req_idx = quote_requests_srv.fetch_add(1, Ordering::AcqRel);
                    if req_idx == 0 {
                        let _ = entered_tx.try_send(());
                        // Hold the first response open until concurrent callers have coalesced and
                        // `clear_cache()` has executed across the in-flight `recv()`.
                        let _ = release_rx.recv_timeout(Duration::from_secs(5));
                    }
                }
                let resp_body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": "0x3b9aca00"
                })
                .to_string();
                let frame = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(frame.as_bytes());
            }
        });

        let cfg = hpm_rpc::ErpcConfig::from_base_url(
            &format!("http://127.0.0.1:{port}"),
            &[header.chain],
        )
        .expect("erpc config");
        let client = Arc::new(ErpcClient::new(cfg).expect("erpc client"));
        let fork_db = ErpcForkDb::new(client, header, BTreeMap::new()).expect("fork db");

        // 1. Launch 8 concurrent `pinned_gas_quote()` callers; while their RPC is held open on
        //    the server inside `recv()`, `clear_cache()` MUST acquire `gas_quote` lock immediately
        //    (proving the lock is NOT held across `recv()`), and all 8 workers MUST coalesce into
        //    exactly ONE upstream RPC request!
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut clear_elapsed = Duration::MAX;
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(8);
            for _ in 0..8 {
                let db = fork_db.share();
                let b = Arc::clone(&barrier);
                handles.push(scope.spawn(move || {
                    b.wait();
                    db.pinned_gas_quote().expect("coalesced gas quote")
                }));
            }

            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("first gas_quote RPC entered server");
            // Give all 8 post-barrier workers a brief scheduling window to enqueue on `in_flight`
            // while request #1 is deterministically held open on the server.
            thread::sleep(Duration::from_millis(10));
            let t0 = Instant::now();
            fork_db.clear_cache();
            clear_elapsed = t0.elapsed();
            let _ = release_tx.send(());

            for handle in handles {
                let quote = handle.join().expect("worker joined");
                assert_eq!(
                    quote.priority_fee_wei, 1_000_000_000,
                    "all coalesced workers must receive exact priority fee"
                );
                assert_eq!(
                    quote.base_fee_wei, header.base_fee_per_gas,
                    "all coalesced workers must receive pinned base fee"
                );
            }
        });

        assert!(
            clear_elapsed < Duration::from_millis(80),
            "clear_cache() took {clear_elapsed:?}; gas_quote lock must NOT be held across recv()"
        );
        assert_eq!(
            quote_requests.load(Ordering::Acquire),
            1,
            "8 concurrent gas_quote workers must coalesce into exactly 1 upstream RPC call"
        );
        assert!(
            fork_db.inner.cache.gas_quote.lock().1.is_none(),
            "in-flight fetch started before clear_cache() must not overwrite post-clear empty cache"
        );

        // 2. Subsequent fetch populates the cache cleanly, and repeated reads hit cache with 0 RPCs.
        let q1 = fork_db.pinned_gas_quote().expect("second fetch");
        assert_eq!(
            quote_requests.load(Ordering::Acquire),
            2,
            "post-clear fetch issues one fresh upstream request"
        );
        let q2 = fork_db.pinned_gas_quote().expect("cached hit");
        assert_eq!(q1, q2, "cached gas quote must match");
        assert_eq!(
            quote_requests.load(Ordering::Acquire),
            2,
            "cached gas quote read must issue zero additional RPC requests"
        );

        stop.store(true, Ordering::Release);
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        let _ = server.join();
    }

    #[test]
    fn cow_state_delta_merge_and_merge_owned_preserve_semantics_across_all_cases() {
        let a1 = Address::repeat_byte(0x01);
        let a2 = Address::repeat_byte(0x02);
        let a3 = Address::repeat_byte(0x03);
        let s0 = U256::ZERO;
        let s1 = U256::from(1u64);
        let s2 = U256::from(2u64);
        let code_bytes = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
        let code = SimBytecode::from_stored(code_bytes);
        let code_hash = code.code_hash();

        let mut base = CoWStateDelta::new();
        base.insert_account(
            a1,
            SimAccountInfo::new(U256::from(100u64), 1, code_hash, Some(code.share())),
        );
        base.insert_storage(a1, s0, U256::from(10u64));
        base.insert_storage(a1, s1, U256::from(20u64));
        base.insert_block_hash(50, B256::repeat_byte(0x50));
        base.delete_account(a2);

        // 1. Empty-target merge & merge_owned must match identically.
        let mut from_ref = CoWStateDelta::new();
        from_ref.merge(&base);
        let mut from_owned = CoWStateDelta::new();
        from_owned.merge_owned(base.clone());
        assert_eq!(from_ref, base);
        assert_eq!(from_owned, base);
        assert_eq!(from_ref.deleted_accounts, 1);
        assert_eq!(from_owned.deleted_accounts, 1);

        // 2. Overlapping + disjoint + wipe merge & merge_owned must match identically.
        let mut patch = CoWStateDelta::new();
        patch.insert_account(a2, SimAccountInfo::from_balance(U256::from(250u64)));
        patch.wipe_storage(a1);
        patch.insert_storage(a1, s2, U256::from(30u64));
        patch.insert_account(a3, SimAccountInfo::from_balance(U256::from(300u64)));
        patch.insert_storage(a3, s0, U256::from(99u64));
        patch.insert_block_hash(51, B256::repeat_byte(0x51));

        from_ref.merge(&patch);
        from_owned.merge_owned(patch);
        assert_eq!(from_ref, from_owned);
        assert_eq!(from_owned.deleted_accounts, 0);
        let a1_overlay = from_owned.storage.get(&a1).expect("a1 storage");
        assert!(a1_overlay.wiped, "wiped flag must survive merge_owned");
        assert!(!a1_overlay.slots.contains_key(&s0));
        assert_eq!(a1_overlay.slots.get(&s2), Some(&U256::from(30u64)));
        assert_eq!(
            from_owned
                .storage
                .get(&a3)
                .and_then(|s| s.slots.get(&s0))
                .copied(),
            Some(U256::from(99u64))
        );

        // 3. Non-wiped patch merged onto wiped-empty account preserves `wiped = true`.
        let mut wiped_only = CoWStateDelta::new();
        wiped_only.wipe_storage(a1);
        let mut add_slot = CoWStateDelta::new();
        add_slot.insert_storage(a1, s1, U256::from(77u64));
        wiped_only.merge_owned(add_slot);
        let merged_a1 = wiped_only.storage.get(&a1).expect("wiped a1");
        assert!(merged_a1.wiped);
        assert_eq!(merged_a1.slots.get(&s1), Some(&U256::from(77u64)));
    }

    #[test]
    fn erpc_fork_db_l1_cache_enforces_epoch_invalidation_and_instance_isolation() {
        let db_a = dummy_erpc_fork_db();
        let db_b = dummy_erpc_fork_db();
        let addr = Address::repeat_byte(0x77);
        let slot = U256::from(3u64);
        let raw_code = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0xf3]);
        let code = SimBytecode::from_stored(raw_code);
        let code_hash = code.code_hash();

        db_a.try_seed_account(
            addr,
            SimAccountInfo::new(U256::from(100u64), 1, code_hash, Some(code)),
        )
        .expect("seed db_a");
        db_a.seed_storage(addr, slot, U256::from(42u64));

        db_b.seed_account(addr, SimAccountInfo::from_balance(U256::from(200u64)));
        db_b.seed_storage(addr, slot, U256::from(84u64));

        // Cross-instance isolation on the same thread (both accounts, storage, and code_by_hash).
        assert_eq!(
            db_a.basic_account(addr)
                .expect("a acct")
                .expect("a")
                .balance,
            U256::from(100u64)
        );
        assert_eq!(
            db_b.basic_account(addr)
                .expect("b acct")
                .expect("b")
                .balance,
            U256::from(200u64)
        );
        assert_eq!(
            db_a.storage_at(addr, slot).expect("a slot"),
            U256::from(42u64)
        );
        assert_eq!(
            db_b.storage_at(addr, slot).expect("b slot"),
            U256::from(84u64)
        );
        assert_eq!(
            db_a.code_by_hash(code_hash).expect("a code").code_hash(),
            code_hash
        );
        assert!(
            matches!(
                db_b.code_by_hash(code_hash),
                Err(SimError::MissingWitness { .. })
            ),
            "L1 code_by_hash must stay isolated per ErpcForkDb instance"
        );

        // Seed overwrite invalidates L1 on the same thread immediately.
        db_a.seed_storage(addr, slot, U256::from(777u64));
        assert_eq!(
            db_a.storage_at(addr, slot).expect("updated slot"),
            U256::from(777u64)
        );

        // Multi-thread TMPO19-24 clear_cache() epoch invalidation.
        let b1 = Arc::new(std::sync::Barrier::new(5));
        let b2 = Arc::new(std::sync::Barrier::new(5));
        thread::scope(|scope| {
            for _ in 0..4 {
                let db = db_a.share();
                let b1 = Arc::clone(&b1);
                let b2 = Arc::clone(&b2);
                scope.spawn(move || {
                    assert_eq!(
                        db.storage_at(addr, slot).expect("pre-clear"),
                        U256::from(777u64)
                    );
                    assert_eq!(
                        db.basic_account(addr)
                            .expect("pre-clear acct")
                            .expect("acct")
                            .balance,
                        U256::from(100u64)
                    );
                    b1.wait();
                    b2.wait();
                    assert_eq!(
                        db.storage_at(addr, slot).expect("post-clear"),
                        U256::from(999u64)
                    );
                    assert_eq!(
                        db.basic_account(addr)
                            .expect("post-clear acct")
                            .expect("acct")
                            .balance,
                        U256::from(555u64)
                    );
                });
            }
            b1.wait();
            db_a.clear_cache();
            db_a.seed_account(addr, SimAccountInfo::from_balance(U256::from(555u64)));
            db_a.seed_storage(addr, slot, U256::from(999u64));
            b2.wait();
        });
    }
}
