//! Closed zero-`dyn` [`CanonicalStateReader`] and 3-layer Copy-on-Write [`StateOverlayStack`]
//! (`L0` canonical <- `L1` preconf <- `L2` pending mempool) backed directly by `hpm-sim`
//! (`SPEC-14 §2.2 & §2.4`, `SPEC-15 §5.2`).
//!
//! Enforces:
//! - **Zero first-party `dyn`:** Reth's upstream `Box<dyn StateProvider + Send>` stays confined
//!   inside isolated `integrations/hpm-reth-*` workspaces behind [`MdbxSnapshotHandle`]'s bounded
//!   synchronous request/reply channel.
//! - **`TMPO19-13` / `TMPO19-19`:** Absent accounts are represented as `None` (never
//!   `Some(empty)`), and deleted accounts shadow lower layers cleanly.
//! - **`TMPO19-24`:** Cached reads reset atomically on every [`OverlayPin`] advance or reorg.
//! - **`TMPO19-29`:** Account headers returned from [`SimStateRead::basic_account`] strip inline
//!   `code` to `None`; runtime bytecode is always loaded through [`SimStateRead::code_by_hash`].

use core::array;
use core::cell::RefCell;
use core::hash::{BuildHasherDefault, Hash, Hasher};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak, mpsc};

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use hpm_domain::{BlockRef, Chain, DiagCode};
use hpm_sim::{
    BlockStartSystemContext, ChainSimulator, CoWStateDelta, ErpcForkDb, Evm2ReplaySession,
    LayeredOverlayDb, OfflineWitnessDb, ReplayCommitMode, ReplayOptions, ReplayTxOutcome,
    SimAccountInfo, SimBytecode, SimError, SimStateRead,
};
use parking_lot::{Mutex, RwLock};

use crate::error::ExExCoreError;
use crate::feed::{CanonicalBlockFrame, OverlayPin};

/// Default bounded request queue depth for [`MdbxSnapshotHandle`] and [`NitroStateHandle`].
pub const DEFAULT_STATE_CHANNEL_CAPACITY: usize = 256;

/// Default bounded capacity for the cross-block immutable [`SharedCodeCache`] (`B256 ->
/// SimBytecode`, ~64–96 MiB ceiling at typical 16–24 KiB contracts).
pub const DEFAULT_IMMUTABLE_CODE_CACHE_CAPACITY: usize = 4_096;

/// Maximum number of contiguous Optimism 200 ms Flashblocks subblocks per 2-second canonical
/// block (`index 0..10`, i.e., `0..=9`; `SPEC-14 §2.2`).
pub const MAX_PRECONF_SUBBLOCK_COUNT: u32 = 10;

/// Request dispatched synchronously from [`MdbxSnapshotHandle`] or [`NitroStateHandle`] to an
/// isolated state-provider worker (`integrations/hpm-reth-*` MDBX or `crates/hpm-nitro-adapter`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed four-operation SimStateRead channel bridge matching TMPO19-13/19/29"
)]
#[derive(Debug)]
pub enum StateReadRequest {
    /// Read basic account metadata (`TMPO19-13`/`19`: absent accounts return `Ok(None)`;
    /// `TMPO19-29`: `code` is stripped to `None`).
    BasicAccount {
        /// Target EVM address.
        address: Address,
        /// One-shot synchronous reply channel.
        reply: mpsc::SyncSender<Result<Option<SimAccountInfo>, SimError>>,
    },
    /// Read runtime bytecode by keccak256 `code_hash` (`TMPO19-29`).
    CodeByHash {
        /// Runtime bytecode keccak256 hash.
        code_hash: B256,
        /// One-shot synchronous reply channel.
        reply: mpsc::SyncSender<Result<SimBytecode, SimError>>,
    },
    /// Read persistent storage slot for `(address, slot)`.
    StorageAt {
        /// Target contract address.
        address: Address,
        /// 256-bit storage slot key.
        slot: U256,
        /// One-shot synchronous reply channel.
        reply: mpsc::SyncSender<Result<U256, SimError>>,
    },
    /// Read canonical ancestor block hash for `BLOCKHASH(number)`.
    BlockHash {
        /// Historical block number.
        number: u64,
        /// One-shot synchronous reply channel.
        reply: mpsc::SyncSender<Result<B256, SimError>>,
    },
}

/// Shared head-generation pin synchronized between a persistent MDBX bridge owner
/// (`integrations/hpm-reth-*`) and every [`MdbxSnapshotHandle`] it issues.
///
/// Checking [`Self::generation`] on the hot read path is a single lock-free `AtomicU64::load`;
/// the observed block hash is only read on the cold error path when failing closed with
/// [`SimError::ReorgDetected`].
#[derive(Debug)]
pub struct PersistentHeadPin {
    active_generation: Arc<AtomicU64>,
    active_block_hash: Arc<RwLock<B256>>,
}

impl PersistentHeadPin {
    /// Creates a new head pin initialized to `(initial_generation, initial_block_hash)`.
    #[must_use]
    pub fn new(initial_generation: u64, initial_block_hash: B256) -> Self {
        Self {
            active_generation: Arc::new(AtomicU64::new(initial_generation)),
            active_block_hash: Arc::new(RwLock::new(initial_block_hash)),
        }
    }

    /// Cheap `O(1)` shared handle (`Arc::clone`).
    #[must_use]
    #[inline]
    pub fn share(&self) -> Self {
        Self {
            active_generation: Arc::clone(&self.active_generation),
            active_block_hash: Arc::clone(&self.active_block_hash),
        }
    }

    /// Advances the active generation monotonically, publishes `new_block_hash`, and returns the
    /// newly assigned generation (immediately invalidating all older snapshot handles).
    pub fn advance(&self, new_block_hash: B256) -> u64 {
        *self.active_block_hash.write() = new_block_hash;
        self.active_generation
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Returns the currently active head generation.
    #[must_use]
    #[inline]
    pub fn generation(&self) -> u64 {
        self.active_generation.load(Ordering::Acquire)
    }

    /// Returns the currently active canonical block hash (or `B256::ZERO` when released).
    #[must_use]
    #[inline]
    pub fn block_hash(&self) -> B256 {
        *self.active_block_hash.read()
    }
}

impl Clone for PersistentHeadPin {
    #[inline]
    fn clone(&self) -> Self {
        self.share()
    }
}

/// Message dispatched from [`MdbxSnapshotHandle`] or a persistent MDBX bridge owner to a single
/// long-lived Reth MDBX worker thread (`integrations/hpm-reth-*`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-variant persistent MDBX bridge protocol (zero dyn)"
)]
#[derive(Debug)]
pub enum PersistentBridgeMessage {
    /// Serve a head-generation-pinned [`StateReadRequest`] against the currently pinned provider.
    Read {
        /// Monotonic head generation this snapshot handle was pinned to.
        head_generation: u64,
        /// Canonical block hash this snapshot handle was pinned to (for fail-closed diagnostics).
        expected_block_hash: B256,
        /// Concrete state read operation.
        request: StateReadRequest,
    },
    /// Wake the persistent worker to apply a queued head switch, head release, or shutdown
    /// transition in-place and acknowledge once the prior provider has been dropped.
    SwitchHead {
        /// One-shot acknowledgment sent after the worker swaps or drops the pinned provider.
        ack: mpsc::SyncSender<()>,
    },
}

const FX_HASH_K: u64 = 0x517c_c1b7_2722_0a95;
const ACCOUNT_CACHE_SHARDS: usize = 16;
const STORAGE_CACHE_SHARDS: usize = 32;

/// Fast deterministic non-cryptographic hasher for internal fixed-width EVM keys (`B256`,
/// `Address`, `(Address, U256)`, `u64`), avoiding `SipHash` overhead on hot state-cache reads.
#[derive(Default)]
struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    const fn add_to_hash(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_HASH_K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks8, rem) = bytes.as_chunks::<8>();
        for &chunk in chunks8 {
            self.add_to_hash(u64::from_ne_bytes(chunk));
        }
        let (chunks4, tail) = rem.as_chunks::<4>();
        for &chunk in chunks4 {
            self.add_to_hash(u64::from(u32::from_ne_bytes(chunk)));
        }
        for &byte in tail {
            self.add_to_hash(u64::from(byte));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_to_hash(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_to_hash(u64::try_from(i).unwrap_or(u64::MAX));
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

type FxBuildHasher = BuildHasherDefault<FxHasher>;
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

/// 64-byte cache-line-aligned wrapper preventing false sharing across concurrent shard locks.
#[repr(align(64))]
#[derive(Debug, Default)]
struct CachePadded<T>(T);

#[inline]
fn account_shard_index(address: Address) -> usize {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        a8,
        a9,
        a10,
        a11,
        a12,
        a13,
        a14,
        a15,
        a16,
        a17,
        a18,
        a19,
    ] = address.0.0;
    let lo = u64::from_ne_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
    let hi = u64::from_ne_bytes([a8, a9, a10, a11, a12, a13, a14, a15]);
    let tail = u64::from(u32::from_ne_bytes([a16, a17, a18, a19]));
    let mixed = (lo.rotate_left(5) ^ hi ^ tail.rotate_left(13)).wrapping_mul(FX_HASH_K);
    let [top, ..] = mixed.to_be_bytes();
    usize::from(top & 0x0F)
}

#[inline]
fn storage_shard_index(address: Address, slot: U256) -> usize {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        a8,
        a9,
        a10,
        a11,
        a12,
        a13,
        a14,
        a15,
        a16,
        a17,
        a18,
        a19,
    ] = address.0.0;
    let lo = u64::from_ne_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
    let hi = u64::from_ne_bytes([a8, a9, a10, a11, a12, a13, a14, a15]);
    let tail = u64::from(u32::from_ne_bytes([a16, a17, a18, a19]));
    let &[l0, l1, l2, l3] = slot.as_limbs();
    let mixed = (lo.rotate_left(5)
        ^ hi
        ^ tail.rotate_left(13)
        ^ l0
        ^ l1.rotate_left(7)
        ^ l2.rotate_left(17)
        ^ l3.rotate_left(29))
    .wrapping_mul(FX_HASH_K);
    let [top, ..] = mixed.to_be_bytes();
    usize::from(top & 0x1F)
}

#[derive(Debug)]
struct ClockSlot {
    key: B256,
    value: SimBytecode,
    referenced: AtomicBool,
}

/// Zero-`unsafe`, O(1) bounded CLOCK second-chance map storing cryptographically verified
/// `B256 -> SimBytecode` with strictly read-only lock hits (no write-lock promotion on hits).
#[derive(Debug)]
struct ClockCodeShard {
    capacity: usize,
    index: FxHashMap<B256, usize>,
    slots: Vec<ClockSlot>,
    hand: usize,
}

impl ClockCodeShard {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            index: FxHashMap::default(),
            slots: Vec::new(),
            hand: 0,
        }
    }

    #[inline]
    fn get(&self, key: &B256) -> Option<SimBytecode> {
        let &idx = self.index.get(key)?;
        let slot = self.slots.get(idx)?;
        if !slot.referenced.load(Ordering::Relaxed) {
            slot.referenced.store(true, Ordering::Relaxed);
        }
        Some(slot.value.share())
    }

    /// Inserts `(key, value)` into this shard and returns `true` iff total entry count increased.
    fn insert(&mut self, key: B256, value: SimBytecode) -> bool {
        if let Some(&existing_idx) = self.index.get(&key) {
            if let Some(slot) = self.slots.get_mut(existing_idx) {
                slot.value = value;
                *slot.referenced.get_mut() = true;
            }
            return false;
        }
        if self.slots.len() < self.capacity {
            let idx = self.slots.len();
            self.slots.push(ClockSlot {
                key,
                value,
                referenced: AtomicBool::new(false),
            });
            self.index.insert(key, idx);
            return true;
        }
        let len = self.slots.len();
        if len == 0 {
            return false;
        }
        for _ in 0..=len {
            let idx = if self.hand >= len { 0 } else { self.hand };
            let next_hand = idx.saturating_add(1);
            self.hand = if next_hand >= len { 0 } else { next_hand };
            let Some(slot) = self.slots.get_mut(idx) else {
                return false;
            };
            if *slot.referenced.get_mut() {
                *slot.referenced.get_mut() = false;
                continue;
            }
            let evicted_key = slot.key;
            self.index.remove(&evicted_key);
            slot.key = key;
            slot.value = value;
            *slot.referenced.get_mut() = false;
            self.index.insert(key, idx);
            return false;
        }
        false
    }
}

#[derive(Debug)]
struct SharedCodeCacheInner {
    capacity: usize,
    shard_mask: u8,
    len: AtomicUsize,
    shards: Box<[CachePadded<RwLock<ClockCodeShard>>]>,
}

impl SharedCodeCacheInner {
    #[inline]
    fn shard_for(&self, code_hash: &B256) -> Option<&RwLock<ClockCodeShard>> {
        let [b0, ..] = code_hash.0;
        let idx = usize::from(b0 & self.shard_mask);
        self.shards.get(idx).map(|padded| &padded.0)
    }
}

/// Bounded cross-block immutable bytecode cache (`B256 -> SimBytecode`) shared across sequential
/// canonical blocks and chain reorgs (`SPEC-14`, `SPEC-15`).
///
/// Keyed strictly by cryptographic `keccak256(bytecode)`: entries are verified via
/// [`SimBytecode::verify_code_hash`] before publication, checked on the caller side BEFORE
/// crossing the MDBX worker channel, and returned via O(1) [`SimBytecode::share`]. Mutable
/// account, storage, and block-hash state NEVER lives here.
#[derive(Debug)]
pub struct SharedCodeCache {
    inner: Arc<SharedCodeCacheInner>,
}

impl Default for SharedCodeCache {
    fn default() -> Self {
        Self::new(DEFAULT_IMMUTABLE_CODE_CACHE_CAPACITY)
    }
}

impl SharedCodeCache {
    /// Creates an empty bounded cross-block immutable bytecode cache holding up to `capacity`
    /// distinct verified `B256 -> SimBytecode` entries (minimum `1`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let (shard_count, shard_mask) = if cap >= 1_024 {
            (32usize, 31u8)
        } else if cap >= 256 {
            (16usize, 15u8)
        } else {
            (1usize, 0u8)
        };
        let base = cap.checked_div(shard_count).unwrap_or(1);
        let rem = cap.checked_rem(shard_count).unwrap_or(0);
        let mut shards = Vec::with_capacity(shard_count);
        for i in 0..shard_count {
            let shard_cap = base.saturating_add(usize::from(i < rem));
            shards.push(CachePadded(RwLock::new(ClockCodeShard::new(shard_cap))));
        }
        Self {
            inner: Arc::new(SharedCodeCacheInner {
                capacity: cap,
                shard_mask,
                len: AtomicUsize::new(0),
                shards: shards.into_boxed_slice(),
            }),
        }
    }

    /// Cheap `O(1)` shared handle (`Arc::clone`).
    #[must_use]
    #[inline]
    pub fn share(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Looks up a verified bytecode by `code_hash` under a shared shard read lock, returning an
    /// `O(1)` [`SimBytecode::share`] handle on hit without taking a write lock.
    #[must_use]
    #[inline]
    pub fn get(&self, code_hash: &B256) -> Option<SimBytecode> {
        let shard = self.inner.shard_for(code_hash)?;
        shard.read().get(code_hash)
    }

    fn insert_preverified(&self, code_hash: B256, code: SimBytecode) {
        if let Some(shard) = self.inner.shard_for(&code_hash)
            && shard.write().insert(code_hash, code)
        {
            self.inner.len.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Cryptographically verifies `keccak256(code) == code_hash` once and inserts `(code_hash,
    /// code)` into the bounded cache.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::VerificationFailed`] (`E3031`) if `code` disagrees with `code_hash`.
    pub fn insert_verified(&self, code_hash: B256, code: SimBytecode) -> Result<(), SimError> {
        if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(());
        }
        code.verify_code_hash(code_hash)?;
        self.insert_preverified(code_hash, code);
        Ok(())
    }

    /// Returns the number of cached verified bytecodes.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len.load(Ordering::Relaxed)
    }

    /// Returns `true` iff no verified bytecodes are currently cached.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the maximum number of entries retained by this cache.
    #[must_use]
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }
}

impl Clone for SharedCodeCache {
    #[inline]
    fn clone(&self) -> Self {
        self.share()
    }
}

type WaiterMap<K, T> = Mutex<FxHashMap<K, Vec<mpsc::SyncSender<Result<T, SimError>>>>>;
type AccountShard = CachePadded<RwLock<FxHashMap<Address, Option<SimAccountInfo>>>>;
type StorageShard = CachePadded<RwLock<FxHashMap<(Address, U256), U256>>>;

const _: () = assert!(
    ACCOUNT_CACHE_SHARDS == 16 && STORAGE_CACHE_SHARDS == 32,
    "dirty shard bitmask widths must match ACCOUNT_CACHE_SHARDS and STORAGE_CACHE_SHARDS"
);

/// Lock-free dirty-shard bitmasks paired with [`PinnedReadCache`] so `clear()` skips untouched
/// shards on empty or sparse block handles instead of taking 49 write locks per block transition.
#[derive(Debug, Default)]
struct DirtyShardMask {
    accounts: AtomicU16,
    storage: AtomicU32,
    block_hashes: AtomicBool,
}

/// Block-scoped snapshot-pinned read-through cache for mutable state (`accounts`, `storage`,
/// `block_hashes`) with cache-line-padded sharded `RwLock`s honoring `TMPO19-13`/`19`,
/// `TMPO19-24`, and `TMPO19-29`.
///
/// Immutable verified contract bytecodes live separately in [`SharedCodeCache`] so they survive
/// across blocks and reorgs without redundant MDBX fetches or `keccak256` hashing.
#[derive(Debug)]
struct PinnedReadCache {
    accounts: [AccountShard; ACCOUNT_CACHE_SHARDS],
    storage: [StorageShard; STORAGE_CACHE_SHARDS],
    block_hashes: CachePadded<RwLock<FxHashMap<u64, B256>>>,
    dirty: CachePadded<DirtyShardMask>,
}

impl Default for PinnedReadCache {
    fn default() -> Self {
        Self {
            accounts: array::from_fn(|_| CachePadded(RwLock::new(FxHashMap::default()))),
            storage: array::from_fn(|_| CachePadded(RwLock::new(FxHashMap::default()))),
            block_hashes: CachePadded(RwLock::new(FxHashMap::default())),
            dirty: CachePadded(DirtyShardMask::default()),
        }
    }
}

impl PinnedReadCache {
    #[inline]
    fn account_shard_by_index(
        &self,
        shard_idx: usize,
    ) -> &RwLock<FxHashMap<Address, Option<SimAccountInfo>>> {
        let [first, ..] = &self.accounts;
        &self.accounts.get(shard_idx).unwrap_or(first).0
    }

    #[inline]
    fn storage_shard_by_index(
        &self,
        shard_idx: usize,
    ) -> &RwLock<FxHashMap<(Address, U256), U256>> {
        let [first, ..] = &self.storage;
        &self.storage.get(shard_idx).unwrap_or(first).0
    }

    #[inline]
    fn insert_account(&self, shard_idx: usize, address: Address, val: Option<SimAccountInfo>) {
        let mut guard = self.account_shard_by_index(shard_idx).write();
        let bit = 1_u16.wrapping_shl(u32::try_from(shard_idx & 0x0F).unwrap_or(0));
        self.dirty.0.accounts.fetch_or(bit, Ordering::Release);
        guard.insert(address, val);
    }

    #[inline]
    fn insert_storage(&self, shard_idx: usize, key: (Address, U256), val: U256) {
        let mut guard = self.storage_shard_by_index(shard_idx).write();
        let bit = 1_u32.wrapping_shl(u32::try_from(shard_idx & 0x1F).unwrap_or(0));
        self.dirty.0.storage.fetch_or(bit, Ordering::Release);
        guard.insert(key, val);
    }

    #[inline]
    fn insert_block_hash(&self, number: u64, hash: B256) {
        let mut guard = self.block_hashes.0.write();
        self.dirty.0.block_hashes.store(true, Ordering::Release);
        guard.insert(number, hash);
    }

    fn clear(&self) {
        if self.dirty.0.accounts.load(Ordering::Acquire) != 0 {
            let mut mask = self.dirty.0.accounts.swap(0, Ordering::AcqRel);
            while mask != 0 {
                let bit_idx = mask.trailing_zeros();
                mask &= mask.wrapping_sub(1);
                if let Ok(idx) = usize::try_from(bit_idx)
                    && let Some(shard) = self.accounts.get(idx)
                {
                    shard.0.write().clear();
                }
            }
        }
        if self.dirty.0.storage.load(Ordering::Acquire) != 0 {
            let mut mask = self.dirty.0.storage.swap(0, Ordering::AcqRel);
            while mask != 0 {
                let bit_idx = mask.trailing_zeros();
                mask &= mask.wrapping_sub(1);
                if let Ok(idx) = usize::try_from(bit_idx)
                    && let Some(shard) = self.storage.get(idx)
                {
                    shard.0.write().clear();
                }
            }
        }
        if self.dirty.0.block_hashes.load(Ordering::Acquire)
            && self.dirty.0.block_hashes.swap(false, Ordering::AcqRel)
        {
            self.block_hashes.0.write().clear();
        }
    }
}

/// Keyed in-flight miss coalescing maps preventing concurrent candidate workers from dispatching
/// duplicate worker-channel requests for the same cold key.
#[derive(Debug, Default)]
struct InFlightCoalescer {
    basic: WaiterMap<Address, Option<SimAccountInfo>>,
    code: WaiterMap<B256, SimBytecode>,
    storage: WaiterMap<(Address, U256), U256>,
    block_hash: WaiterMap<u64, B256>,
}

enum CoalesceStep<T> {
    Hit(T),
    Follower(mpsc::Receiver<Result<T, SimError>>),
    Leader,
}

fn duplicate_sim_error(err: &SimError) -> SimError {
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
        SimError::VerificationFailed {
            code,
            address,
            detail,
        } => SimError::VerificationFailed {
            code: *code,
            address: *address,
            detail: String::from(detail.as_str()),
        },
        other => SimError::EvmExecutionError(other.to_string()),
    }
}

fn begin_coalesced_lookup<K: Eq + Hash, T>(
    in_flight: &WaiterMap<K, T>,
    key: K,
    recheck_cache: impl FnOnce() -> Option<T>,
) -> CoalesceStep<T> {
    let mut guard = in_flight.lock();
    if let Some(hit) = recheck_cache() {
        return CoalesceStep::Hit(hit);
    }
    if let Some(waiters) = guard.get_mut(&key) {
        let (tx, rx) = mpsc::sync_channel(1);
        waiters.push(tx);
        return CoalesceStep::Follower(rx);
    }
    guard.insert(key, Vec::new());
    CoalesceStep::Leader
}

fn finish_coalesced_lookup<K: Eq + Hash, T>(
    in_flight: &WaiterMap<K, T>,
    key: &K,
    result: &Result<T, SimError>,
    share_ok: impl Fn(&T) -> T,
) {
    let waiters = in_flight.lock().remove(key).unwrap_or_default();
    for waiter in waiters {
        let msg = match result {
            Ok(val) => Ok(share_ok(val)),
            Err(err) => Err(duplicate_sim_error(err)),
        };
        let _ = waiter.send(msg);
    }
}

#[derive(Debug)]
enum StateWorkerSender {
    Direct(mpsc::SyncSender<StateReadRequest>),
    Persistent {
        tx: mpsc::SyncSender<PersistentBridgeMessage>,
        head_generation: u64,
        head_pin: PersistentHeadPin,
    },
}

/// Shared interior for channel-backed canonical state handles ([`MdbxSnapshotHandle`] and
/// [`NitroStateHandle`]).
#[derive(Debug)]
struct ChannelStateInner {
    backend_label: &'static str,
    chain: Chain,
    block_number: u64,
    block_hash: B256,
    sender: StateWorkerSender,
    nitro_cache: Weak<NitroStateCache>,
    cache: PinnedReadCache,
    code_cache: SharedCodeCache,
    in_flight: InFlightCoalescer,
    cache_epoch: AtomicU64,
}

impl ChannelStateInner {
    fn new(
        backend_label: &'static str,
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        tx: mpsc::SyncSender<StateReadRequest>,
        code_cache: SharedCodeCache,
    ) -> Self {
        Self {
            backend_label,
            chain,
            block_number,
            block_hash,
            nitro_cache: Weak::new(),
            sender: StateWorkerSender::Direct(tx),
            cache: PinnedReadCache::default(),
            code_cache,
            in_flight: InFlightCoalescer::default(),
            cache_epoch: AtomicU64::new(0),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "constructs head-generation-pinned persistent worker handle sharing immutable code cache"
    )]
    fn new_persistent(
        backend_label: &'static str,
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        head_generation: u64,
        head_pin: PersistentHeadPin,
        tx: mpsc::SyncSender<PersistentBridgeMessage>,
        code_cache: SharedCodeCache,
    ) -> Self {
        Self {
            backend_label,
            chain,
            block_number,
            block_hash,
            nitro_cache: Weak::new(),
            sender: StateWorkerSender::Persistent {
                tx,
                head_generation,
                head_pin,
            },
            cache: PinnedReadCache::default(),
            code_cache,
            in_flight: InFlightCoalescer::default(),
            cache_epoch: AtomicU64::new(0),
        }
    }

    #[inline]
    fn ensure_head_current(&self) -> Result<(), SimError> {
        if let StateWorkerSender::Persistent {
            head_generation,
            head_pin,
            ..
        } = &self.sender
            && head_pin.generation() != *head_generation
        {
            return Err(SimError::ReorgDetected {
                expected: self.block_hash,
                observed: head_pin.block_hash(),
            });
        }
        Ok(())
    }

    fn send_request(&self, op: &'static str, request: StateReadRequest) -> Result<(), SimError> {
        match &self.sender {
            StateWorkerSender::Direct(tx) => {
                tx.send(request).map_err(|_| self.disconnected_error(op))
            }
            StateWorkerSender::Persistent {
                tx,
                head_generation,
                head_pin,
            } => {
                if head_pin.generation() != *head_generation {
                    return Err(SimError::ReorgDetected {
                        expected: self.block_hash,
                        observed: head_pin.block_hash(),
                    });
                }
                tx.send(PersistentBridgeMessage::Read {
                    head_generation: *head_generation,
                    expected_block_hash: self.block_hash,
                    request,
                })
                .map_err(|_| self.disconnected_error(op))
            }
        }
    }

    fn disconnected_error(&self, op: &'static str) -> SimError {
        SimError::RpcUnavailable {
            chain: self.chain,
            block_hash: self.block_hash,
            reason: format!(
                "{} state worker disconnected during {op} at block {}",
                self.backend_label, self.block_number
            ),
        }
    }

    fn clear_cache(&self) {
        self.cache_epoch.fetch_add(1, Ordering::AcqRel);
        self.cache.clear();
    }

    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        self.ensure_head_current()?;
        let shard_idx = account_shard_index(address);
        let acct_shard = self.cache.account_shard_by_index(shard_idx);
        if let Some(cached) = acct_shard.read().get(&address) {
            return Ok(cached.as_ref().map(SimAccountInfo::without_code));
        }

        let epoch = self.cache_epoch.load(Ordering::Acquire);
        match begin_coalesced_lookup(&self.in_flight.basic, address, || {
            acct_shard
                .read()
                .get(&address)
                .map(|cached| cached.as_ref().map(SimAccountInfo::without_code))
        }) {
            CoalesceStep::Hit(hit) => return Ok(hit),
            CoalesceStep::Follower(rx) => {
                return rx
                    .recv()
                    .map_err(|_| self.disconnected_error("basic_account"))?;
            }
            CoalesceStep::Leader => {}
        }

        let outcome = (|| -> Result<Option<SimAccountInfo>, SimError> {
            let fetched = if let Some(hit) = self.nitro_cache.upgrade().and_then(|cache| {
                cache
                    .accounts
                    .try_read()
                    .ok()?
                    .get(&address)
                    .map(|account| account.as_ref().map(SimAccountInfo::share))
            }) {
                hit
            } else {
                let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                self.send_request(
                    "basic_account",
                    StateReadRequest::BasicAccount {
                        address,
                        reply: reply_tx,
                    },
                )?;
                reply_rx
                    .recv()
                    .map_err(|_| self.disconnected_error("basic_account"))??
            };

            let mut extracted_code: Option<(B256, SimBytecode)> = None;
            let normalized = match fetched {
                Some(info) => {
                    let stripped = info.without_code();
                    if let Some(code) = info.code {
                        let hash = stripped.normalized_code_hash();
                        if hash != KECCAK256_EMPTY {
                            code.verify_code_hash(hash)?;
                            extracted_code = Some((hash, code));
                        }
                    }
                    Some(stripped)
                }
                None => None,
            };

            let result = normalized.as_ref().map(SimAccountInfo::without_code);
            if self.cache_epoch.load(Ordering::Acquire) == epoch
                && self.ensure_head_current().is_ok()
            {
                // Publish verified bytecode BEFORE account metadata so readers observing a
                // code_hash never miss an already-fetched contract (`TMPO19-29`).
                if let Some((hash, code)) = extracted_code {
                    self.code_cache.insert_preverified(hash, code);
                }
                self.cache.insert_account(shard_idx, address, normalized);
            }
            Ok(result)
        })();

        finish_coalesced_lookup(&self.in_flight.basic, &address, &outcome, |opt| {
            opt.as_ref().map(SimAccountInfo::without_code)
        });
        outcome
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(SimBytecode::empty());
        }
        // Fast caller-side immutable cache hit BEFORE touching the worker thread channel.
        if let Some(code) = self.code_cache.get(&code_hash) {
            return Ok(code);
        }

        self.ensure_head_current()?;
        match begin_coalesced_lookup(&self.in_flight.code, code_hash, || {
            self.code_cache.get(&code_hash)
        }) {
            CoalesceStep::Hit(hit) => return Ok(hit),
            CoalesceStep::Follower(rx) => {
                return rx
                    .recv()
                    .map_err(|_| self.disconnected_error("code_by_hash"))?;
            }
            CoalesceStep::Leader => {}
        }

        let outcome = (|| -> Result<SimBytecode, SimError> {
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            self.send_request(
                "code_by_hash",
                StateReadRequest::CodeByHash {
                    code_hash,
                    reply: reply_tx,
                },
            )?;
            let fetched = reply_rx
                .recv()
                .map_err(|_| self.disconnected_error("code_by_hash"))??;
            // Cryptographically verify keccak256(raw) == code_hash once (O(1) OnceLock load if
            // the bridge worker already verified via `SimBytecode::from_stored_verified`).
            fetched.verify_code_hash(code_hash)?;
            let shared = fetched.share();
            self.code_cache.insert_preverified(code_hash, fetched);
            Ok(shared)
        })();

        finish_coalesced_lookup(
            &self.in_flight.code,
            &code_hash,
            &outcome,
            SimBytecode::share,
        );
        outcome
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        self.ensure_head_current()?;
        let key = (address, slot);
        let shard_idx = storage_shard_index(address, slot);
        let slot_shard = self.cache.storage_shard_by_index(shard_idx);
        if let Some(&val) = slot_shard.read().get(&key) {
            return Ok(val);
        }

        let epoch = self.cache_epoch.load(Ordering::Acquire);
        match begin_coalesced_lookup(&self.in_flight.storage, key, || {
            slot_shard.read().get(&key).copied()
        }) {
            CoalesceStep::Hit(hit) => return Ok(hit),
            CoalesceStep::Follower(rx) => {
                return rx
                    .recv()
                    .map_err(|_| self.disconnected_error("storage_at"))?;
            }
            CoalesceStep::Leader => {}
        }

        let outcome = (|| -> Result<U256, SimError> {
            let val = if let Some(hit) = self
                .nitro_cache
                .upgrade()
                .and_then(|cache| cache.storage.try_read().ok()?.get(&key).copied())
            {
                hit
            } else {
                let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                self.send_request(
                    "storage_at",
                    StateReadRequest::StorageAt {
                        address,
                        slot,
                        reply: reply_tx,
                    },
                )?;
                reply_rx
                    .recv()
                    .map_err(|_| self.disconnected_error("storage_at"))??
            };
            if self.cache_epoch.load(Ordering::Acquire) == epoch
                && self.ensure_head_current().is_ok()
            {
                self.cache.insert_storage(shard_idx, key, val);
            }
            Ok(val)
        })();

        finish_coalesced_lookup(&self.in_flight.storage, &key, &outcome, |v| *v);
        outcome
    }

    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        self.ensure_head_current()?;
        if let Some(&hash) = self.cache.block_hashes.0.read().get(&number) {
            return Ok(hash);
        }

        let epoch = self.cache_epoch.load(Ordering::Acquire);
        match begin_coalesced_lookup(&self.in_flight.block_hash, number, || {
            self.cache.block_hashes.0.read().get(&number).copied()
        }) {
            CoalesceStep::Hit(hit) => return Ok(hit),
            CoalesceStep::Follower(rx) => {
                return rx
                    .recv()
                    .map_err(|_| self.disconnected_error("block_hash"))?;
            }
            CoalesceStep::Leader => {}
        }

        let outcome = (|| -> Result<B256, SimError> {
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            self.send_request(
                "block_hash",
                StateReadRequest::BlockHash {
                    number,
                    reply: reply_tx,
                },
            )?;
            let hash = reply_rx
                .recv()
                .map_err(|_| self.disconnected_error("block_hash"))??;
            if self.cache_epoch.load(Ordering::Acquire) == epoch
                && self.ensure_head_current().is_ok()
            {
                self.cache.insert_block_hash(number, hash);
            }
            Ok(hash)
        })();

        finish_coalesced_lookup(&self.in_flight.block_hash, &number, &outcome, |h| *h);
        outcome
    }
}

/// Concrete zero-`dyn` handle to a block-hash-pinned Reth local MDBX state snapshot running inside
/// an isolated `integrations/hpm-reth-*` host worker.
#[derive(Debug)]
pub struct MdbxSnapshotHandle {
    inner: Arc<ChannelStateInner>,
}

impl MdbxSnapshotHandle {
    /// Creates a bounded synchronous request/reply channel pair for a Reth MDBX host worker.
    #[must_use]
    pub fn channel_pair(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        capacity: usize,
    ) -> (Self, mpsc::Receiver<StateReadRequest>) {
        Self::channel_pair_with_code_cache(
            chain,
            block_number,
            block_hash,
            capacity,
            SharedCodeCache::default(),
        )
    }

    /// Creates a bounded synchronous request/reply channel pair sharing a cross-block immutable
    /// [`SharedCodeCache`].
    #[must_use]
    pub fn channel_pair_with_code_cache(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        capacity: usize,
        code_cache: SharedCodeCache,
    ) -> (Self, mpsc::Receiver<StateReadRequest>) {
        let (tx, rx) = mpsc::sync_channel(capacity.max(1));
        (
            Self::with_code_cache(chain, block_number, block_hash, tx, code_cache),
            rx,
        )
    }

    /// Wraps an existing bounded request sender pinned to `(chain, block_number, block_hash)`.
    #[must_use]
    pub fn new(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        tx: mpsc::SyncSender<StateReadRequest>,
    ) -> Self {
        Self::with_code_cache(
            chain,
            block_number,
            block_hash,
            tx,
            SharedCodeCache::default(),
        )
    }

    /// Wraps an existing bounded request sender pinned to `(chain, block_number, block_hash)`
    /// while sharing a cross-block immutable [`SharedCodeCache`].
    #[must_use]
    pub fn with_code_cache(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        tx: mpsc::SyncSender<StateReadRequest>,
        code_cache: SharedCodeCache,
    ) -> Self {
        Self {
            inner: Arc::new(ChannelStateInner::new(
                "mdbx-local",
                chain,
                block_number,
                block_hash,
                tx,
                code_cache,
            )),
        }
    }

    /// Wraps a long-lived persistent MDBX worker channel pinned to `(chain, block_number,
    /// block_hash, head_generation)` with a fresh block-scoped mutable cache and a shared
    /// cross-block immutable [`SharedCodeCache`].
    #[must_use]
    pub fn from_persistent(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        head_generation: u64,
        head_pin: PersistentHeadPin,
        tx: mpsc::SyncSender<PersistentBridgeMessage>,
        code_cache: SharedCodeCache,
    ) -> Self {
        Self {
            inner: Arc::new(ChannelStateInner::new_persistent(
                "mdbx-local",
                chain,
                block_number,
                block_hash,
                head_generation,
                head_pin,
                tx,
                code_cache,
            )),
        }
    }

    /// Cheap `O(1)` shared handle (`Arc::clone`).
    #[must_use]
    pub fn share(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Returns a shared handle to this snapshot's cross-block immutable [`SharedCodeCache`].
    #[must_use]
    pub fn code_cache(&self) -> SharedCodeCache {
        self.inner.code_cache.share()
    }

    /// Returns the pinned network [`Chain`].
    #[must_use]
    pub fn chain(&self) -> Chain {
        self.inner.chain
    }

    /// Returns the pinned canonical block number.
    #[must_use]
    pub fn pinned_block_number(&self) -> u64 {
        self.inner.block_number
    }

    /// Returns the pinned canonical block hash.
    #[must_use]
    pub fn pinned_block_hash(&self) -> B256 {
        self.inner.block_hash
    }

    /// Clears all block-scoped cached reads (`accounts`, `storage`, `block_hashes`; `TMPO19-24`)
    /// while preserving cryptographically immutable verified bytecodes in [`SharedCodeCache`].
    pub fn clear_cache(&self) {
        self.inner.clear_cache();
    }
}

impl Clone for MdbxSnapshotHandle {
    #[inline]
    fn clone(&self) -> Self {
        self.share()
    }
}

impl SimStateRead for MdbxSnapshotHandle {
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        self.inner.basic_account(address)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        self.inner.code_by_hash(code_hash)
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        self.inner.storage_at(address, slot)
    }

    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        self.inner.block_hash(number)
    }
}

/// Worker-side state for a single pinned Nitro bridge.
///
/// The worker holds the owning reference. Readers can borrow a ready
/// value without a channel round trip. They fall back to the worker
/// on a miss or a contended lock.
#[derive(Debug)]
pub struct NitroStateCache {
    /// Pinned account results, including absent accounts and inline code.
    pub accounts: tokio::sync::RwLock<HashMap<Address, Option<SimAccountInfo>>>,
    /// Pinned storage results, including zero values.
    pub storage: tokio::sync::RwLock<HashMap<(Address, U256), U256>>,
}

/// Concrete zero-`dyn` handle to a block-hash-pinned local Arbitrum Nitro node IPC/RPC worker
/// (`crates/hpm-nitro-adapter`).
#[derive(Debug)]
pub struct NitroStateHandle {
    inner: Arc<ChannelStateInner>,
}

impl NitroStateHandle {
    /// Creates a bounded synchronous request/reply channel pair for a local Nitro state worker.
    #[must_use]
    pub fn channel_pair(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        capacity: usize,
    ) -> (Self, mpsc::Receiver<StateReadRequest>) {
        let (tx, rx) = mpsc::sync_channel(capacity.max(1));
        (Self::new(chain, block_number, block_hash, tx), rx)
    }

    /// Creates a channel pair and a fresh worker cache for this pin. Prefetched
    /// results must belong to the same block as the worker. Account hits still
    /// verify inline code before publishing metadata to the local read cache.
    #[must_use]
    pub fn channel_pair_with_cache(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        capacity: usize,
        accounts: HashMap<Address, Option<SimAccountInfo>>,
        storage: HashMap<(Address, U256), U256>,
    ) -> (Self, mpsc::Receiver<StateReadRequest>, Arc<NitroStateCache>) {
        let (tx, rx) = mpsc::sync_channel(capacity.max(1));
        let cache = Arc::new(NitroStateCache {
            accounts: tokio::sync::RwLock::new(accounts),
            storage: tokio::sync::RwLock::new(storage),
        });
        let mut inner = ChannelStateInner::new(
            "nitro-local-ipc",
            chain,
            block_number,
            block_hash,
            tx,
            SharedCodeCache::default(),
        );
        inner.nitro_cache = Arc::downgrade(&cache);
        (
            Self {
                inner: Arc::new(inner),
            },
            rx,
            cache,
        )
    }

    /// Wraps an existing bounded request sender pinned to `(chain, block_number, block_hash)`.
    #[must_use]
    pub fn new(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        tx: mpsc::SyncSender<StateReadRequest>,
    ) -> Self {
        Self {
            inner: Arc::new(ChannelStateInner::new(
                "nitro-local-ipc",
                chain,
                block_number,
                block_hash,
                tx,
                SharedCodeCache::default(),
            )),
        }
    }

    /// Cheap `O(1)` shared handle (`Arc::clone`).
    #[must_use]
    pub fn share(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Returns the pinned network [`Chain`].
    #[must_use]
    pub fn chain(&self) -> Chain {
        self.inner.chain
    }

    /// Returns the pinned canonical block number.
    #[must_use]
    pub fn pinned_block_number(&self) -> u64 {
        self.inner.block_number
    }

    /// Returns the pinned canonical block hash.
    #[must_use]
    pub fn pinned_block_hash(&self) -> B256 {
        self.inner.block_hash
    }

    /// Clears all locally cached reads (`TMPO19-24`).
    pub fn clear_cache(&self) {
        self.inner.clear_cache();
    }
}

impl Clone for NitroStateHandle {
    #[inline]
    fn clone(&self) -> Self {
        self.share()
    }
}

impl SimStateRead for NitroStateHandle {
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        self.inner.basic_account(address)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        self.inner.code_by_hash(code_hash)
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        self.inner.storage_at(address, slot)
    }

    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        self.inner.block_hash(number)
    }
}

/// Closed zero-`dyn` Layer-0 canonical state reader backing [`StateOverlayStack`]
/// (`SPEC-14 §5.2`, `SPEC-15 §5.2`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed four-backend canonical state reader ontology (zero dyn)"
)]
#[derive(Debug)]
pub enum CanonicalStateReader {
    /// Local zero-network-RPC Reth MDBX state snapshot bridged from `integrations/hpm-reth-*`.
    MdbxLocal(MdbxSnapshotHandle),
    /// Local self-hosted Arbitrum Nitro node IPC/RPC reader (`crates/hpm-nitro-adapter`).
    NitroLocalIpc(NitroStateHandle),
    /// EIP-1898 block-hash-pinned fallback via `hpm_rpc::ErpcClient` (`SPEC-08`).
    ErpcPinned(ErpcForkDb),
    /// Air-gapped deterministic witness for offline tests and replay (`SPEC-03`).
    InMemoryFixture(OfflineWitnessDb),
}

impl CanonicalStateReader {
    /// Cheap `O(1)` shared handle (`Arc::clone` across all four concrete backends).
    #[must_use]
    pub fn share(&self) -> Self {
        match self {
            Self::MdbxLocal(handle) => Self::MdbxLocal(handle.share()),
            Self::NitroLocalIpc(handle) => Self::NitroLocalIpc(handle.share()),
            Self::ErpcPinned(fork_db) => Self::ErpcPinned(fork_db.share()),
            Self::InMemoryFixture(witness) => Self::InMemoryFixture(witness.share()),
        }
    }

    /// Flushes any cached reads held by the active canonical backend (`TMPO19-24`).
    pub fn clear_cache(&self) {
        match self {
            Self::MdbxLocal(handle) => handle.clear_cache(),
            Self::NitroLocalIpc(handle) => handle.clear_cache(),
            Self::ErpcPinned(fork_db) => fork_db.clear_cache(),
            Self::InMemoryFixture(_) => {}
        }
    }
}

impl SimStateRead for CanonicalStateReader {
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        match self {
            Self::MdbxLocal(db) => db.basic_account(address),
            Self::NitroLocalIpc(db) => db.basic_account(address),
            Self::ErpcPinned(db) => db.basic_account(address),
            Self::InMemoryFixture(db) => db.basic_account(address),
        }
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        match self {
            Self::MdbxLocal(db) => db.code_by_hash(code_hash),
            Self::NitroLocalIpc(db) => db.code_by_hash(code_hash),
            Self::ErpcPinned(db) => db.code_by_hash(code_hash),
            Self::InMemoryFixture(db) => db.code_by_hash(code_hash),
        }
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        match self {
            Self::MdbxLocal(db) => db.storage_at(address, slot),
            Self::NitroLocalIpc(db) => db.storage_at(address, slot),
            Self::ErpcPinned(db) => db.storage_at(address, slot),
            Self::InMemoryFixture(db) => db.storage_at(address, slot),
        }
    }

    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        match self {
            Self::MdbxLocal(db) => db.block_hash(number),
            Self::NitroLocalIpc(db) => db.block_hash(number),
            Self::ErpcPinned(db) => db.block_hash(number),
            Self::InMemoryFixture(db) => db.block_hash(number),
        }
    }
}

/// Borrowed input describing one Optimism 200 ms Flashblock or Arbitrum Fast Feed subblock delta
/// for [`StateOverlayStack::apply_preconf_subblock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreconfSubblock<'a> {
    /// Canonical Layer-0 parent block hash that this preconfirmation builds upon.
    pub parent_block_hash: B256,
    /// Sequencer payload identifier shared across contiguous subblocks `0..10`.
    pub payload_id: B256,
    /// Zero-based contiguous subblock index (`0..10`).
    pub preconf_index: u32,
    /// Subblock Unix timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Ordered raw EIP-2718 (or OP `0x7e` deposit) transactions in this subblock delta.
    pub txs_raw_rlp: &'a [Bytes],
}

/// Structured outcome of [`StateOverlayStack::apply_preconf_subblock`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-outcome preconfirmation subblock ingestion result"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreconfApplyOutcome {
    /// Subblock executed cleanly via `derive_subblock_overlay` and advanced Layer 1.
    Applied {
        /// Applied subblock index (`0..10`).
        preconf_index: u32,
        /// Active payload identifier.
        payload_id: B256,
        /// Number of raw transactions executed into Layer 1.
        tx_count: usize,
    },
    /// Parent hash mismatch, payload ID change, out-of-range index, or sequence gap (`W9152`).
    /// Layer 0 canonical state remains completely intact.
    Discontinuity {
        /// Structured warning code ([`DiagCode::W9152`]).
        code: DiagCode,
        /// Human-readable discontinuity diagnostic detail.
        reason: String,
    },
}

static NEXT_OVERLAY_STACK_ID: AtomicU64 = AtomicU64::new(1);

/// Globally monotonic non-zero revision counter (`>= 2`; `0` is reserved as a poisoned
/// must-resync sentinel and `1` is the initial `const fn StateOverlayStack::new` revision)
/// advanced on every successful Layer-1 preconf or Layer-2 pending overlay mutation so
/// cross-thread warm TLS sessions reliably resynchronize even when repeated native transfers
/// leave map lengths and storage-write counts unchanged.
static NEXT_OVERLAY_REV: AtomicU64 = AtomicU64::new(2);

#[inline]
fn next_overlay_rev() -> u64 {
    NEXT_OVERLAY_REV.fetch_add(1, Ordering::Relaxed)
}

/// Mutable canonical reader slot owned by [`StateOverlayStack`] behind
/// `Arc<RwLock<CanonicalReaderSlot>>`.
///
/// Updating this slot in place on [`StateOverlayStack::commit_canonical_block`] and
/// [`StateOverlayStack::handle_reorg`] immediately drops the superseded canonical reader handle
/// (closing prior MDBX/Nitro worker channels without hang) while preserving the anchor pointer
/// identity so thread-local warm [`Evm2ReplaySession`] instances keep `InterpreterPool`,
/// `StoragePool`, `TxRegistry`, `Precompiles`, and content-addressed `cache.contracts` warm
/// across block and reorg boundaries (`TMPO19-24`).
#[derive(Debug)]
struct CanonicalReaderSlot {
    chain: Chain,
    block_hash: B256,
    reader: CanonicalStateReader,
}

/// Non-owning [`SimStateRead`] adapter backed by `Weak<RwLock<CanonicalReaderSlot>>` so
/// thread-local warm [`Evm2ReplaySession`] instances never keep canonical channel senders
/// (`MdbxSnapshotHandle` / `NitroStateHandle`) alive after the owning [`StateOverlayStack`] is
/// dropped or advances its canonical block on any thread.
struct WeakCanonicalStateReader {
    inner: Weak<RwLock<CanonicalReaderSlot>>,
    chain: Chain,
}

impl WeakCanonicalStateReader {
    #[inline]
    fn with_reader<T>(
        &self,
        op: impl FnOnce(&CanonicalStateReader) -> Result<T, SimError>,
    ) -> Result<T, SimError> {
        let Some(arc) = self.inner.upgrade() else {
            return Err(SimError::RpcUnavailable {
                chain: self.chain,
                block_hash: B256::ZERO,
                reason: "canonical state reader anchor dropped".to_owned(),
            });
        };
        let guard = arc.read();
        op(&guard.reader)
    }
}

impl SimStateRead for WeakCanonicalStateReader {
    #[inline]
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        self.with_reader(|reader| reader.basic_account(address))
    }

    #[inline]
    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        self.with_reader(|reader| reader.code_by_hash(code_hash))
    }

    #[inline]
    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        self.with_reader(|reader| reader.storage_at(address, slot))
    }

    #[inline]
    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        self.with_reader(|reader| reader.block_hash(number))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DeltaFingerprint {
    accounts: usize,
    storage: usize,
    contracts: usize,
    block_hashes: usize,
    storage_writes: usize,
}

impl DeltaFingerprint {
    #[inline]
    fn of(delta: &CoWStateDelta) -> Self {
        Self {
            accounts: delta.accounts.len(),
            storage: delta.storage.len(),
            contracts: delta.contracts.len(),
            block_hashes: delta.block_hashes.len(),
            storage_writes: delta.storage_write_count(),
        }
    }
}

struct WarmPreconfSession {
    stack_id: u64,
    anchor: Weak<RwLock<CanonicalReaderSlot>>,
    chain: Chain,
    canonical_block_number: u64,
    canonical_block_hash: B256,
    reorg_epoch: u64,
    needs_canonical_reset: bool,
    preconf_gen: u64,
    payload_id: Option<B256>,
    preconf_fp: Option<DeltaFingerprint>,
    session: Evm2ReplaySession<'static, WeakCanonicalStateReader>,
}

struct WarmPendingSession {
    stack_id: u64,
    anchor: Weak<RwLock<CanonicalReaderSlot>>,
    chain: Chain,
    canonical_block_number: u64,
    canonical_block_hash: B256,
    reorg_epoch: u64,
    needs_canonical_reset: bool,
    preconf_gen: u64,
    pending_gen: u64,
    preconf_fp: Option<DeltaFingerprint>,
    mempool_fp: Option<DeltaFingerprint>,
    session: Evm2ReplaySession<'static, WeakCanonicalStateReader>,
}

thread_local! {
    static WARM_PRECONF_SESSION: RefCell<Option<WarmPreconfSession>> = const { RefCell::new(None) };
    static WARM_PENDING_SESSION: RefCell<Option<WarmPendingSession>> = const { RefCell::new(None) };
}

/// Shared 3-layer Copy-on-Write state overlay stack (`SPEC-14 §2.2 & §5.2`, `SPEC-15 §5.2`), read
/// zero-clone through [`LayeredOverlayDb`] (`L2 mempool -> L1 preconf -> L0 canonical`).
#[derive(Debug)]
pub struct StateOverlayStack {
    /// Exact `FC-08` execution pin for the current stack head.
    pub pin: OverlayPin,
    /// Layer 0: Canonical block-hash-pinned state reader (`hpm_sim::SimStateRead`).
    pub canonical: CanonicalStateReader,
    /// Layer 1: Ephemeral subblock overlay derived via [`hpm_sim::derive_subblock_overlay`]
    /// (Optimism 200 ms Flashblocks `index 0..10` or Arbitrum Fast Feed; `None` / pass-through on
    /// Base post-Denim 200 ms canonical blocks and Ethereum L1).
    pub preconf: Option<CoWStateDelta>,
    /// Layer 2: Pending mempool speculative overlay (Ethereum L1 mempool candidates).
    pub mempool: Option<CoWStateDelta>,
    active_preconf_payload_id: Option<B256>,
    pending_tx_hashes: Vec<B256>,
    stack_id: u64,
    preconf_gen: u64,
    pending_gen: u64,
    warm_canonical_anchor: Option<Arc<RwLock<CanonicalReaderSlot>>>,
}

impl Drop for StateOverlayStack {
    fn drop(&mut self) {
        if self.stack_id == 0 {
            return;
        }
        let id = self.stack_id;
        let _ = WARM_PRECONF_SESSION.try_with(|cell| {
            if let Ok(mut slot) = cell.try_borrow_mut()
                && slot.as_ref().is_some_and(|w| w.stack_id == id)
            {
                *slot = None;
            }
        });
        let _ = WARM_PENDING_SESSION.try_with(|cell| {
            if let Ok(mut slot) = cell.try_borrow_mut()
                && slot.as_ref().is_some_and(|w| w.stack_id == id)
            {
                *slot = None;
            }
        });
    }
}

impl StateOverlayStack {
    /// Creates a new [`StateOverlayStack`] initialized at canonical Layer 0 with empty Layer 1
    /// and Layer 2 overlays.
    #[must_use]
    pub const fn new(pin: OverlayPin, canonical: CanonicalStateReader) -> Self {
        Self {
            pin,
            canonical,
            preconf: None,
            mempool: None,
            active_preconf_payload_id: None,
            pending_tx_hashes: Vec::new(),
            stack_id: 0,
            preconf_gen: 1,
            pending_gen: 1,
            warm_canonical_anchor: None,
        }
    }

    fn sync_warm_canonical_anchor(&self) {
        if let Some(anchor) = &self.warm_canonical_anchor {
            let mut slot = anchor.write();
            slot.chain = self.pin.chain;
            slot.block_hash = self.pin.canonical_block_hash;
            slot.reader = self.canonical.share();
        }
    }

    fn ensure_stack_id_and_anchor(&mut self) -> u64 {
        if self.stack_id == 0 {
            self.stack_id = NEXT_OVERLAY_STACK_ID.fetch_add(1, Ordering::Relaxed);
        }
        let pin_chain = self.pin.chain;
        let pin_hash = self.pin.canonical_block_hash;
        if let Some(existing) = &self.warm_canonical_anchor {
            let needs_sync = {
                let slot = existing.read();
                slot.chain != pin_chain || slot.block_hash != pin_hash
            };
            if needs_sync {
                let mut slot = existing.write();
                slot.chain = pin_chain;
                slot.block_hash = pin_hash;
                slot.reader = self.canonical.share();
            }
        } else {
            self.warm_canonical_anchor = Some(Arc::new(RwLock::new(CanonicalReaderSlot {
                chain: pin_chain,
                block_hash: pin_hash,
                reader: self.canonical.share(),
            })));
        }
        self.stack_id
    }

    /// Returns the active `FC-08` [`OverlayPin`].
    #[must_use]
    pub const fn pin(&self) -> OverlayPin {
        self.pin
    }

    /// Returns the current monotonic reorg epoch.
    #[must_use]
    pub const fn reorg_epoch(&self) -> u64 {
        self.pin.reorg_epoch
    }

    /// Returns the active preconfirmation `payload_id`, if Layer 1 holds subblock state.
    #[must_use]
    pub const fn active_preconf_payload_id(&self) -> Option<B256> {
        self.active_preconf_payload_id
    }

    /// Returns the pending transaction hashes currently incorporated into Layer 2.
    #[must_use]
    pub fn pending_tx_hashes(&self) -> &[B256] {
        &self.pending_tx_hashes
    }

    /// Returns a zero-clone [`LayeredOverlayDb`] view resolving `L2 -> L1 -> L0`.
    #[must_use]
    pub const fn layered_view(&self) -> LayeredOverlayDb<'_, CanonicalStateReader> {
        LayeredOverlayDb::with_layers(
            &self.canonical,
            self.preconf.as_ref(),
            self.mempool.as_ref(),
            None,
        )
    }

    /// Returns a zero-clone [`LayeredOverlayDb`] view resolving `active -> L2 -> L1 -> L0`.
    #[must_use]
    pub const fn layered_view_with_active<'a>(
        &'a self,
        active: &'a CoWStateDelta,
    ) -> LayeredOverlayDb<'a, CanonicalStateReader> {
        LayeredOverlayDb::with_layers(
            &self.canonical,
            self.preconf.as_ref(),
            self.mempool.as_ref(),
            Some(active),
        )
    }

    /// Constructs a zero-clone warm [`Evm2ReplaySession`] bound to the active 3-layer
    /// `L0 -> L1 -> L2` [`LayeredOverlayDb`] stack (`SPEC-14 §2.2`).
    #[must_use]
    pub fn replay_session(
        &self,
        chain_sim: ChainSimulator,
    ) -> Evm2ReplaySession<'_, CanonicalStateReader> {
        Evm2ReplaySession::with_layers(
            chain_sim,
            &self.canonical,
            self.preconf.as_ref(),
            self.mempool.as_ref(),
        )
    }

    /// Atomically advances canonical Layer 0 to `frame` with `new_canonical`, flushes cached
    /// reads (`TMPO19-24`), clears superseded Layer 1 preconfirmation and Layer 2 mempool
    /// overlays, and advances [`Self::pin`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::OverlayPinContinuityMismatch`] (`E9003`) if `frame` does not
    /// continue the active chain, height (`prev + 1`), and `parent_hash == canonical_block_hash`.
    pub fn commit_canonical_block(
        &mut self,
        frame: &CanonicalBlockFrame,
        new_canonical: CanonicalStateReader,
    ) -> Result<OverlayPin, ExExCoreError> {
        let expected_block = self.pin.canonical_block_number.saturating_add(1);
        if frame.header.chain != self.pin.chain
            || frame.header.number != expected_block
            || frame.header.parent_hash != self.pin.canonical_block_hash
        {
            return Err(ExExCoreError::OverlayPinContinuityMismatch {
                chain: self.pin.chain,
                expected_block,
                observed_block: frame.header.number,
                expected_parent: self.pin.canonical_block_hash,
                observed_parent: frame.header.parent_hash,
            });
        }

        // TMPO19-24: flush cached reads across OverlayPin transition.
        self.canonical.clear_cache();
        new_canonical.clear_cache();

        let reorg_epoch = self.pin.reorg_epoch;
        self.canonical = new_canonical;
        self.preconf = None;
        self.active_preconf_payload_id = None;
        self.mempool = None;
        self.pending_tx_hashes.clear();
        self.preconf_gen = next_overlay_rev();
        self.pending_gen = next_overlay_rev();
        self.pin = OverlayPin::from_block_frame(frame, reorg_epoch);
        self.sync_warm_canonical_anchor();
        Ok(self.pin)
    }

    /// Ingests an Optimism 200 ms Flashblock or Arbitrum Fast Feed subblock delta into Layer 1,
    /// reusing a warm [`Evm2ReplaySession`] across contiguous subblocks `0..10` while validating
    /// canonical parent hash continuity and `(payload_id, index 0..10)` sequencing
    /// (`SPEC-14 §2.2 & §2.4`).
    ///
    /// On parent-hash mismatch, out-of-range index (`>= 10`), payload switch mid-block, or
    /// non-contiguous index gap, returns [`PreconfApplyOutcome::Discontinuity`] carrying
    /// [`DiagCode::W9152`] (`SentinelPreconfBaseMismatch`) and preserves Layer 0 uncorrupted.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Simulation`] if local `evm2` derivation fails on transaction
    /// execution or missing canonical state witnesses.
    pub fn apply_preconf_subblock(
        &mut self,
        chain_sim: &ChainSimulator,
        subblock: PreconfSubblock<'_>,
        memory_limit_bytes: u64,
    ) -> Result<PreconfApplyOutcome, ExExCoreError> {
        self.apply_preconf_subblock_with_senders(chain_sim, subblock, None, memory_limit_bytes)
    }

    /// Variant of [`Self::apply_preconf_subblock`] accepting optional pre-recovered transaction
    /// sender addresses to bypass `k256` ECDSA recovery when senders are already known upstream.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Simulation`] if `pre_recovered_senders` length mismatches
    /// `subblock.txs_raw_rlp`, or if local `evm2` derivation fails on transaction execution or
    /// missing canonical state witnesses.
    #[expect(
        clippy::too_many_lines,
        reason = "validates Flashblock continuity and drives thread-local warm Evm2ReplaySession reuse across index 0 and 1..10"
    )]
    pub fn apply_preconf_subblock_with_senders(
        &mut self,
        chain_sim: &ChainSimulator,
        subblock: PreconfSubblock<'_>,
        pre_recovered_senders: Option<&[Address]>,
        memory_limit_bytes: u64,
    ) -> Result<PreconfApplyOutcome, ExExCoreError> {
        if subblock.parent_block_hash != self.pin.canonical_block_hash {
            tracing::warn!(
                chain = %self.pin.chain,
                expected_parent = %self.pin.canonical_block_hash,
                observed_parent = %subblock.parent_block_hash,
                preconf_index = subblock.preconf_index,
                "[W9152] preconfirmation subblock parent hash mismatched Layer-0 canonical tip"
            );
            return Ok(PreconfApplyOutcome::Discontinuity {
                code: DiagCode::W9152,
                reason: format!(
                    "preconf parent hash {} != Layer-0 canonical block hash {}",
                    subblock.parent_block_hash, self.pin.canonical_block_hash
                ),
            });
        }

        if subblock.preconf_index >= MAX_PRECONF_SUBBLOCK_COUNT {
            self.clear_preconf();
            self.evict_pending_mempool();
            return Ok(PreconfApplyOutcome::Discontinuity {
                code: DiagCode::W9152,
                reason: format!(
                    "preconf_index {} exceeds max contiguous window 0..{MAX_PRECONF_SUBBLOCK_COUNT}",
                    subblock.preconf_index
                ),
            });
        }

        let effective_limit = if memory_limit_bytes == 0 {
            chain_sim.memory_limit_bytes()
        } else {
            memory_limit_bytes
        };
        let sim = chain_sim.share().with_memory_limit_bytes(effective_limit);

        if subblock.preconf_index == 0 {
            let stack_id = self.ensure_stack_id_and_anchor();
            let pin_number = self.pin.canonical_block_number;
            let pin_hash = self.pin.canonical_block_hash;
            let pin_chain = self.pin.chain;
            let reorg_epoch = self.pin.reorg_epoch;
            let next_preconf_gen = next_overlay_rev();

            let derived = WARM_PRECONF_SESSION.with(|cell| -> Result<CoWStateDelta, SimError> {
                let (Ok(mut guard), Some(anchor)) =
                    (cell.try_borrow_mut(), self.warm_canonical_anchor.as_ref())
                else {
                    let mut fallback = Evm2ReplaySession::new(sim.share(), &self.canonical);
                    return fallback.replay_subblock_delta(
                        None,
                        subblock.txs_raw_rlp,
                        pre_recovered_senders,
                        effective_limit,
                        Some(BlockStartSystemContext::default()),
                    );
                };
                let anchor_ptr = Arc::as_ptr(anchor);
                let can_reuse = guard.as_ref().is_some_and(|w| {
                    w.stack_id == stack_id
                        && w.chain == pin_chain
                        && core::ptr::eq(w.anchor.as_ptr(), anchor_ptr)
                });
                if can_reuse && let Some(warm) = guard.as_mut() {
                    if warm.session.chain_sim().same_execution_env(&sim) {
                        warm.session.reset_candidate_overlay();
                        warm.session.invalidate_cached_reads();
                    } else {
                        warm.session.reset_for_chain_sim(sim);
                    }
                    warm.needs_canonical_reset = true;
                    warm.payload_id = None;
                    warm.preconf_fp = None;
                    warm.preconf_gen = 0;
                    let delta = warm.session.replay_subblock_delta(
                        None,
                        subblock.txs_raw_rlp,
                        pre_recovered_senders,
                        effective_limit,
                        Some(BlockStartSystemContext::default()),
                    )?;
                    warm.canonical_block_number = pin_number;
                    warm.canonical_block_hash = pin_hash;
                    warm.reorg_epoch = reorg_epoch;
                    warm.needs_canonical_reset = false;
                    warm.preconf_gen = next_preconf_gen;
                    warm.payload_id = Some(subblock.payload_id);
                    warm.preconf_fp = Some(DeltaFingerprint::of(&delta));
                    Ok(delta)
                } else {
                    let weak_reader = WeakCanonicalStateReader {
                        inner: Arc::downgrade(anchor),
                        chain: pin_chain,
                    };
                    let mut session = Evm2ReplaySession::new_owned(sim, Arc::new(weak_reader));
                    let delta = session.replay_subblock_delta(
                        None,
                        subblock.txs_raw_rlp,
                        pre_recovered_senders,
                        effective_limit,
                        Some(BlockStartSystemContext::default()),
                    )?;
                    let fp = DeltaFingerprint::of(&delta);
                    *guard = Some(WarmPreconfSession {
                        stack_id,
                        anchor: Arc::downgrade(anchor),
                        chain: pin_chain,
                        canonical_block_number: pin_number,
                        canonical_block_hash: pin_hash,
                        reorg_epoch,
                        needs_canonical_reset: false,
                        preconf_gen: next_preconf_gen,
                        payload_id: Some(subblock.payload_id),
                        preconf_fp: Some(fp),
                        session,
                    });
                    Ok(delta)
                }
            })?;

            self.preconf = Some(derived);
            self.preconf_gen = next_preconf_gen;
            self.pending_gen = next_overlay_rev();
            self.active_preconf_payload_id = Some(subblock.payload_id);
            self.pin.preconf_index = Some(0);
            self.pin.effective_timestamp_ms = Some(subblock.timestamp_ms);
            self.pin.effective_timestamp = subblock.timestamp_ms / 1_000;
            self.evict_pending_mempool();
            return Ok(PreconfApplyOutcome::Applied {
                preconf_index: 0,
                payload_id: subblock.payload_id,
                tx_count: subblock.txs_raw_rlp.len(),
            });
        }

        let expected_index = self.pin.preconf_index.and_then(|idx| idx.checked_add(1));
        let payload_matches = self.active_preconf_payload_id == Some(subblock.payload_id);
        if !payload_matches || expected_index != Some(subblock.preconf_index) {
            let reason = format!(
                "non-contiguous preconf subblock: expected payload {:?} index {:?}, got payload {} index {}",
                self.active_preconf_payload_id,
                expected_index,
                subblock.payload_id,
                subblock.preconf_index
            );
            tracing::warn!(
                chain = %self.pin.chain,
                reason = %reason,
                "[W9152] invalidating Layer-1 preconf overlay on discontinuity"
            );
            self.clear_preconf();
            self.evict_pending_mempool();
            return Ok(PreconfApplyOutcome::Discontinuity {
                code: DiagCode::W9152,
                reason,
            });
        }

        if !subblock.txs_raw_rlp.is_empty() {
            let stack_id = self.ensure_stack_id_and_anchor();
            let pin_number = self.pin.canonical_block_number;
            let pin_hash = self.pin.canonical_block_hash;
            let pin_chain = self.pin.chain;
            let reorg_epoch = self.pin.reorg_epoch;
            let preconf_gen = self.preconf_gen;
            let next_preconf_gen = next_overlay_rev();
            let cur_fp = self.preconf.as_ref().map(DeltaFingerprint::of);

            let (derived, used_warm) =
                WARM_PRECONF_SESSION.with(|cell| -> Result<(CoWStateDelta, bool), SimError> {
                    let (Ok(mut guard), Some(anchor)) =
                        (cell.try_borrow_mut(), self.warm_canonical_anchor.as_ref())
                    else {
                        let base = LayeredOverlayDb::with_layers(
                            &self.canonical,
                            self.preconf.as_ref(),
                            None,
                            None,
                        );
                        let mut fallback = Evm2ReplaySession::new(sim.share(), &base);
                        return fallback
                            .replay_subblock_delta(
                                None,
                                subblock.txs_raw_rlp,
                                pre_recovered_senders,
                                effective_limit,
                                None,
                            )
                            .map(|delta| (delta, false));
                    };
                    let anchor_ptr = Arc::as_ptr(anchor);
                    let can_reuse = guard.as_ref().is_some_and(|w| {
                        w.stack_id == stack_id
                            && w.chain == pin_chain
                            && core::ptr::eq(w.anchor.as_ptr(), anchor_ptr)
                    });
                    let warm = if can_reuse && let Some(warm) = guard.as_mut() {
                        let canonical_changed = warm.needs_canonical_reset
                            || warm.canonical_block_number != pin_number
                            || warm.canonical_block_hash != pin_hash
                            || warm.reorg_epoch != reorg_epoch;
                        let same_env = warm.session.chain_sim().same_execution_env(&sim);
                        let need_resync = if canonical_changed {
                            if same_env {
                                warm.session.reset_candidate_overlay();
                                warm.session.invalidate_cached_reads();
                            } else {
                                warm.session.reset_for_chain_sim(sim);
                            }
                            true
                        } else if same_env {
                            warm.preconf_gen != preconf_gen
                                || warm.payload_id != Some(subblock.payload_id)
                                || warm.preconf_fp != cur_fp
                        } else {
                            warm.session.reset_for_chain_sim(sim);
                            true
                        };
                        if need_resync {
                            if !canonical_changed && same_env {
                                warm.session.invalidate_cached_reads();
                            }
                            if let Some(ref existing) = self.preconf {
                                warm.session.sync_warm_cache_with_overlay(existing);
                            }
                            warm.canonical_block_number = pin_number;
                            warm.canonical_block_hash = pin_hash;
                            warm.reorg_epoch = reorg_epoch;
                            warm.needs_canonical_reset = false;
                            warm.preconf_gen = preconf_gen;
                            warm.payload_id = Some(subblock.payload_id);
                            warm.preconf_fp = cur_fp;
                        }
                        warm
                    } else {
                        let weak_reader = WeakCanonicalStateReader {
                            inner: Arc::downgrade(anchor),
                            chain: pin_chain,
                        };
                        let mut session = Evm2ReplaySession::new_owned(sim, Arc::new(weak_reader));
                        if let Some(ref existing) = self.preconf {
                            session.sync_warm_cache_with_overlay(existing);
                        }
                        guard.insert(WarmPreconfSession {
                            stack_id,
                            anchor: Arc::downgrade(anchor),
                            chain: pin_chain,
                            canonical_block_number: pin_number,
                            canonical_block_hash: pin_hash,
                            reorg_epoch,
                            needs_canonical_reset: false,
                            preconf_gen,
                            payload_id: Some(subblock.payload_id),
                            preconf_fp: cur_fp,
                            session,
                        })
                    };
                    // Poison revision across replay so any early error or panic forces a full
                    // resync on the next call rather than reusing partially mutated session state.
                    warm.needs_canonical_reset = true;
                    warm.preconf_gen = 0;
                    warm.preconf_fp = None;
                    let delta = warm.session.replay_subblock_delta(
                        self.preconf.as_ref(),
                        subblock.txs_raw_rlp,
                        pre_recovered_senders,
                        effective_limit,
                        None,
                    )?;
                    warm.needs_canonical_reset = false;
                    warm.preconf_gen = next_preconf_gen;
                    Ok((delta, true))
                })?;

            if let Some(existing) = self.preconf.as_mut() {
                existing.merge_owned(derived);
            } else {
                self.preconf = Some(derived);
            }
            self.preconf_gen = next_preconf_gen;
            self.pending_gen = next_overlay_rev();
            if used_warm {
                let updated_fp = self.preconf.as_ref().map(DeltaFingerprint::of);
                WARM_PRECONF_SESSION.with(|cell| {
                    if let Ok(mut guard) = cell.try_borrow_mut()
                        && let Some(warm) = guard.as_mut()
                        && warm.stack_id == stack_id
                        && warm.preconf_gen == next_preconf_gen
                    {
                        warm.preconf_fp = updated_fp;
                    }
                });
            }
        }
        self.pin.preconf_index = Some(subblock.preconf_index);
        self.pin.effective_timestamp_ms = Some(subblock.timestamp_ms);
        self.pin.effective_timestamp = subblock.timestamp_ms / 1_000;
        self.evict_pending_mempool();

        Ok(PreconfApplyOutcome::Applied {
            preconf_index: subblock.preconf_index,
            payload_id: subblock.payload_id,
            tx_count: subblock.txs_raw_rlp.len(),
        })
    }

    /// Executes a pending mempool EIP-2718 transaction against the active 3-layer stack (`L2 -> L1
    /// -> L0`), reusing a thread-local warm [`Evm2ReplaySession`] across sequential pending
    /// transactions to preserve `InterpreterPool`, `StoragePool`, and analyzed `cache.contracts`
    /// while keeping [`StateOverlayStack`] `Send + Sync`.
    ///
    /// When `opts.commit_mode == ReplayCommitMode::Commit`, moves the resulting [`CoWStateDelta`]
    /// into Layer 2 via [`CoWStateDelta::merge_owned`] (preserving `outcome.diff_summary`) and
    /// records `tx_hash` in [`Self::pending_tx_hashes`]; when `ReplayCommitMode::Discard`, runs
    /// strictly counterfactually without mutating Layer 2 and returns `outcome.state_delta`
    /// intact.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::Simulation`] on transaction decode, validation, resource budget,
    /// or canonical state read failures.
    #[expect(
        clippy::too_many_lines,
        reason = "drives thread-local warm Evm2ReplaySession reuse with monotonic generation sync and fail-safe revision poisoning"
    )]
    pub fn apply_pending_tx(
        &mut self,
        chain_sim: ChainSimulator,
        tx_hash: B256,
        raw_eip2718: &[u8],
        sender_override: Option<Address>,
        opts: ReplayOptions,
    ) -> Result<ReplayTxOutcome, ExExCoreError> {
        let stack_id = self.ensure_stack_id_and_anchor();
        let pin_number = self.pin.canonical_block_number;
        let pin_hash = self.pin.canonical_block_hash;
        let pin_chain = self.pin.chain;
        let reorg_epoch = self.pin.reorg_epoch;
        let preconf_gen = self.preconf_gen;
        let pending_gen = self.pending_gen;
        let preconf_fp = self.preconf.as_ref().map(DeltaFingerprint::of);
        let mempool_fp = self.mempool.as_ref().map(DeltaFingerprint::of);

        let is_commit = matches!(opts.commit_mode, ReplayCommitMode::Commit);
        let next_pending_gen = if is_commit {
            next_overlay_rev()
        } else {
            pending_gen
        };

        let (mut outcome, used_warm) =
            WARM_PENDING_SESSION.with(|cell| -> Result<(ReplayTxOutcome, bool), SimError> {
                let (Ok(mut guard), Some(anchor)) =
                    (cell.try_borrow_mut(), self.warm_canonical_anchor.as_ref())
                else {
                    let mut fallback = self.replay_session(chain_sim);
                    return fallback
                        .execute_raw_eip2718_tx(raw_eip2718, sender_override, opts)
                        .map(|out| (out, false));
                };
                let anchor_ptr = Arc::as_ptr(anchor);
                let can_reuse = guard.as_ref().is_some_and(|w| {
                    w.stack_id == stack_id
                        && w.chain == pin_chain
                        && core::ptr::eq(w.anchor.as_ptr(), anchor_ptr)
                });
                let warm = if can_reuse && let Some(warm) = guard.as_mut() {
                    let canonical_changed = warm.needs_canonical_reset
                        || warm.canonical_block_number != pin_number
                        || warm.canonical_block_hash != pin_hash
                        || warm.reorg_epoch != reorg_epoch;
                    let same_env = warm.session.chain_sim().same_execution_env(&chain_sim);
                    let need_resync = if canonical_changed {
                        if same_env {
                            warm.session.reset_candidate_overlay();
                            warm.session.invalidate_cached_reads();
                        } else {
                            warm.session.reset_for_chain_sim(chain_sim);
                        }
                        true
                    } else if same_env {
                        warm.preconf_gen != preconf_gen
                            || warm.pending_gen != pending_gen
                            || warm.preconf_fp != preconf_fp
                            || warm.mempool_fp != mempool_fp
                    } else {
                        warm.session.reset_for_chain_sim(chain_sim);
                        true
                    };
                    if need_resync {
                        if !canonical_changed && same_env {
                            warm.session.reset_candidate_overlay();
                        }
                        if let Some(ref l1) = self.preconf {
                            warm.session.apply_overlay_delta(l1);
                        }
                        if let Some(ref l2) = self.mempool {
                            warm.session.apply_overlay_delta(l2);
                        }
                        warm.canonical_block_number = pin_number;
                        warm.canonical_block_hash = pin_hash;
                        warm.reorg_epoch = reorg_epoch;
                        warm.needs_canonical_reset = false;
                        warm.preconf_gen = preconf_gen;
                        warm.pending_gen = pending_gen;
                        warm.preconf_fp = preconf_fp;
                        warm.mempool_fp = mempool_fp;
                    }
                    warm
                } else {
                    let weak_reader = WeakCanonicalStateReader {
                        inner: Arc::downgrade(anchor),
                        chain: pin_chain,
                    };
                    let mut session =
                        Evm2ReplaySession::new_owned(chain_sim, Arc::new(weak_reader));
                    if let Some(ref l1) = self.preconf {
                        session.apply_overlay_delta(l1);
                    }
                    if let Some(ref l2) = self.mempool {
                        session.apply_overlay_delta(l2);
                    }
                    guard.insert(WarmPendingSession {
                        stack_id,
                        anchor: Arc::downgrade(anchor),
                        chain: pin_chain,
                        canonical_block_number: pin_number,
                        canonical_block_hash: pin_hash,
                        reorg_epoch,
                        needs_canonical_reset: false,
                        preconf_gen,
                        pending_gen,
                        preconf_fp,
                        mempool_fp,
                        session,
                    })
                };
                // Poison pending revision across execution so an early error forces a full resync.
                warm.needs_canonical_reset = true;
                warm.pending_gen = 0;
                warm.mempool_fp = None;
                let out =
                    warm.session
                        .execute_raw_eip2718_tx(raw_eip2718, sender_override, opts)?;
                warm.needs_canonical_reset = false;
                warm.pending_gen = next_pending_gen;
                if !is_commit {
                    warm.mempool_fp = mempool_fp;
                }
                Ok((out, true))
            })?;

        if is_commit {
            let tx_delta = core::mem::take(&mut outcome.state_delta);
            self.mempool
                .get_or_insert_with(CoWStateDelta::new)
                .merge_owned(tx_delta);
            self.pending_tx_hashes.push(tx_hash);
            self.pending_gen = next_pending_gen;
            if used_warm {
                let updated_fp = self.mempool.as_ref().map(DeltaFingerprint::of);
                WARM_PENDING_SESSION.with(|cell| {
                    if let Ok(mut guard) = cell.try_borrow_mut()
                        && let Some(warm) = guard.as_mut()
                        && warm.stack_id == stack_id
                        && warm.pending_gen == next_pending_gen
                    {
                        warm.mempool_fp = updated_fp;
                    }
                });
            }
        }
        Ok(outcome)
    }

    /// Merges an already-computed pending mempool [`CoWStateDelta`] directly into Layer 2 and
    /// tracks `tx_hash` for eviction on block seal or reorg.
    pub fn apply_pending_delta(&mut self, tx_hash: B256, delta: CoWStateDelta) {
        if let Some(existing) = self.mempool.as_mut() {
            existing.merge_owned(delta);
        } else {
            self.mempool = Some(delta);
        }
        self.pending_gen = next_overlay_rev();
        self.pending_tx_hashes.push(tx_hash);
    }

    /// Clears Layer 1 preconfirmation overlay state and resets `pin.preconf_index` to `None`.
    pub fn clear_preconf(&mut self) {
        self.preconf = None;
        self.active_preconf_payload_id = None;
        self.pin.preconf_index = None;
        self.preconf_gen = next_overlay_rev();
        self.pending_gen = next_overlay_rev();
    }

    /// Evicts Layer 2 speculative pending mempool overlay state and clears tracked pending hashes.
    pub fn evict_pending_mempool(&mut self) {
        self.mempool = None;
        self.pending_tx_hashes.clear();
        self.pending_gen = next_overlay_rev();
    }

    /// Atomically handles a canonical chain reorg or revert (`SPEC-14 §2.4`):
    /// 1. Validates `reverted_to.chain == self.pin.chain`.
    /// 2. Flushes cached reads on old and new canonical backends (`TMPO19-24`).
    /// 3. Discards Layer 1 preconfirmation and Layer 2 pending mempool overlays completely.
    /// 4. Increments `reorg_epoch` monotonically and resets [`Self::pin`] to `reverted_to`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExCoreError::OverlayPinContinuityMismatch`] (`E9003`) if `reverted_to.chain`
    /// differs from the active stack's chain.
    pub fn handle_reorg(
        &mut self,
        reverted_to: BlockRef,
        effective_base_fee_wei: u128,
        prevrandao: B256,
        new_canonical: CanonicalStateReader,
    ) -> Result<OverlayPin, ExExCoreError> {
        if reverted_to.chain != self.pin.chain {
            return Err(ExExCoreError::OverlayPinContinuityMismatch {
                chain: self.pin.chain,
                expected_block: self.pin.canonical_block_number,
                observed_block: reverted_to.number,
                expected_parent: self.pin.canonical_block_hash,
                observed_parent: reverted_to.parent_hash,
            });
        }

        // TMPO19-24: flush cached reads on both prior and replacement canonical readers.
        self.canonical.clear_cache();
        new_canonical.clear_cache();

        let next_epoch = self.pin.reorg_epoch.saturating_add(1);
        self.canonical = new_canonical;
        self.preconf = None;
        self.active_preconf_payload_id = None;
        self.mempool = None;
        self.pending_tx_hashes.clear();
        self.preconf_gen = next_overlay_rev();
        self.pending_gen = next_overlay_rev();
        self.pin =
            OverlayPin::from_block_ref(reverted_to, effective_base_fee_wei, prevrandao, next_epoch);
        self.sync_warm_canonical_anchor();
        Ok(self.pin)
    }
}

impl SimStateRead for StateOverlayStack {
    fn basic_account(&self, address: Address) -> Result<Option<SimAccountInfo>, SimError> {
        self.layered_view().basic_account(address)
    }

    fn code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        self.layered_view().code_by_hash(code_hash)
    }

    fn storage_at(&self, address: Address, slot: U256) -> Result<U256, SimError> {
        self.layered_view().storage_at(address, slot)
    }

    fn block_hash(&self, number: u64) -> Result<B256, SimError> {
        self.layered_view().block_hash(number)
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use alloy_consensus::transaction::TxEip1559;
    use alloy_consensus::{EthereumTxEnvelope, Signed, TxEip4844};
    use alloy_eips::eip2718::Encodable2718;
    use alloy_primitives::{Signature, TxKind, keccak256};
    use hpm_sim::{
        BaseL1FeeConfig, DEFAULT_SIM_MEMORY_LIMIT_BYTES, OfflineWitnessSnapshot,
        SimulationBlockMode, WitnessMissPolicy,
    };

    use super::*;

    fn sample_block(chain: Chain, number: u64, hash_byte: u8, parent_byte: u8) -> BlockRef {
        BlockRef {
            chain,
            number,
            hash: B256::repeat_byte(hash_byte),
            parent_hash: B256::repeat_byte(parent_byte),
            state_root: B256::repeat_byte(hash_byte.wrapping_add(0x40)),
            timestamp: 1_793_901_700u64.saturating_add(number),
        }
    }

    fn sample_frame(
        chain: Chain,
        number: u64,
        hash_byte: u8,
        parent_byte: u8,
    ) -> CanonicalBlockFrame {
        CanonicalBlockFrame {
            header: sample_block(chain, number, hash_byte, parent_byte),
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: B256::repeat_byte(0xAA),
            timestamp_ms: Some(1_793_901_700_000u64.saturating_add(number.saturating_mul(1_000))),
            transactions: Vec::new(),
        }
    }

    fn dummy_signed_eip1559_tx(chain_id: u64, nonce: u64, to: Address, value: U256) -> Bytes {
        let tx = TxEip1559 {
            chain_id,
            nonce,
            gas_limit: 50_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: TxKind::Call(to),
            value,
            access_list: alloy_eips::eip2930::AccessList::default(),
            input: Bytes::new(),
        };
        let sig = Signature::new(U256::from(1u64), U256::from(2u64), false);
        let env: EthereumTxEnvelope<TxEip4844> =
            EthereumTxEnvelope::Eip1559(Signed::new_unchecked(tx, sig, B256::repeat_byte(0x55)));
        Bytes::from(env.encoded_2718())
    }

    #[test]
    fn three_layer_cow_precedence_and_tmpo19_deletion_shadowing() {
        let addr_a = Address::repeat_byte(0x11);
        let addr_deleted = Address::repeat_byte(0x22);
        let slot_0 = U256::ZERO;
        let slot_1 = U256::from(1u64);

        let mut base = OfflineWitnessSnapshot::new();
        base.insert_eoa(addr_a, U256::from(100u64), 1);
        base.insert_storage(addr_a, slot_0, U256::from(10u64));
        base.insert_storage(addr_a, slot_1, U256::from(20u64));
        base.insert_eoa(addr_deleted, U256::from(500u64), 9);
        base.insert_storage(addr_deleted, slot_0, U256::from(777u64));

        let pin = OverlayPin::from_block_ref(
            sample_block(Chain::EthereumMainnet, 10, 0x0A, 0x09),
            1_000_000_000,
            B256::ZERO,
            0,
        );
        let mut stack = StateOverlayStack::new(
            pin,
            CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
                base,
                WitnessMissPolicy::FailClosed,
            )),
        );

        // Layer 1 overrides slot_0 and deletes addr_deleted.
        let mut l1 = CoWStateDelta::new();
        l1.insert_account(addr_a, SimAccountInfo::from_balance(U256::from(200u64)));
        l1.insert_storage(addr_a, slot_0, U256::from(110u64));
        l1.delete_account(addr_deleted);
        stack.preconf = Some(l1);

        // Layer 2 overrides balance and slot_0 further on top of Layer 1.
        let mut l2 = CoWStateDelta::new();
        l2.insert_account(addr_a, SimAccountInfo::from_balance(U256::from(300u64)));
        l2.insert_storage(addr_a, slot_0, U256::from(220u64));
        stack.apply_pending_delta(B256::repeat_byte(0x01), l2);

        // Precedence: L2 -> L1 -> L0.
        assert_eq!(
            stack.basic_account(addr_a).unwrap().unwrap().balance,
            U256::from(300u64)
        );
        assert_eq!(
            stack.storage_at(addr_a, slot_0).unwrap(),
            U256::from(220u64)
        );
        assert_eq!(stack.storage_at(addr_a, slot_1).unwrap(), U256::from(20u64));

        // TMPO19-13/19: deletion in L1 shadows L0 to None and wipes storage to 0.
        assert_eq!(stack.basic_account(addr_deleted).unwrap(), None);
        assert_eq!(stack.storage_at(addr_deleted, slot_0).unwrap(), U256::ZERO);

        // Evicting L2 reveals L1.
        stack.evict_pending_mempool();
        assert_eq!(stack.pending_tx_hashes().len(), 0);
        assert_eq!(
            stack.basic_account(addr_a).unwrap().unwrap().balance,
            U256::from(200u64)
        );
        assert_eq!(
            stack.storage_at(addr_a, slot_0).unwrap(),
            U256::from(110u64)
        );

        // Clearing L1 reveals L0.
        stack.clear_preconf();
        assert_eq!(
            stack.basic_account(addr_a).unwrap().unwrap().balance,
            U256::from(100u64)
        );
        assert_eq!(stack.storage_at(addr_a, slot_0).unwrap(), U256::from(10u64));
        assert_eq!(
            stack.basic_account(addr_deleted).unwrap().unwrap().balance,
            U256::from(500u64)
        );
    }

    #[test]
    fn mdbx_snapshot_handle_round_trip_enforces_tmpo19_13_24_29() {
        let addr_contract = Address::repeat_byte(0x44);
        let addr_missing = Address::repeat_byte(0x55);
        let raw_code =
            Bytes::from_static(&[0x60, 0x2A, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3]);
        let code_hash = keccak256(&raw_code);
        let expected_slot = U256::from(99u64);
        let expected_bhash = B256::repeat_byte(0x77);

        let (handle, rx) = MdbxSnapshotHandle::channel_pair(
            Chain::Base,
            1_000,
            B256::repeat_byte(0xAA),
            DEFAULT_STATE_CHANNEL_CAPACITY,
        );

        let worker = thread::spawn(move || {
            let mut serve_count = 0usize;
            while let Ok(req) = rx.recv() {
                serve_count = serve_count.saturating_add(1);
                match req {
                    StateReadRequest::BasicAccount { address, reply } => {
                        if address == addr_contract {
                            let code = SimBytecode::from_stored(Bytes::clone(&raw_code));
                            let _ = reply.send(Ok(Some(SimAccountInfo::new(
                                U256::from(42u64),
                                7,
                                code_hash,
                                Some(code),
                            ))));
                        } else {
                            let _ = reply.send(Ok(None));
                        }
                    }
                    StateReadRequest::CodeByHash {
                        code_hash: req_hash,
                        reply,
                    } => {
                        if req_hash == code_hash {
                            let _ =
                                reply.send(Ok(SimBytecode::from_stored(Bytes::clone(&raw_code))));
                        } else {
                            let _ = reply.send(Err(SimError::MissingWitness {
                                key: format!("code_hash:{req_hash}"),
                            }));
                        }
                    }
                    StateReadRequest::StorageAt { reply, .. } => {
                        let _ = reply.send(Ok(expected_slot));
                    }
                    StateReadRequest::BlockHash { reply, .. } => {
                        let _ = reply.send(Ok(expected_bhash));
                    }
                }
            }
            serve_count
        });

        let reader = CanonicalStateReader::MdbxLocal(handle.share());

        // TMPO19-29: basic_account returns code == None even if worker attached inline bytecode.
        let acct = reader
            .basic_account(addr_contract)
            .unwrap()
            .expect("present");
        assert_eq!(acct.balance, U256::from(42u64));
        assert_eq!(acct.nonce, 7);
        assert!(acct.code.is_none());

        // Code is already warm in cache (or fetched via code_by_hash).
        let loaded_code = reader.code_by_hash(code_hash).unwrap();
        assert_eq!(loaded_code.len(), 10);
        assert!(reader.code_by_hash(KECCAK256_EMPTY).unwrap().is_empty());

        // TMPO19-13/19: missing account returns Ok(None), never Ok(Some(empty)).
        assert_eq!(reader.basic_account(addr_missing).unwrap(), None);
        assert_eq!(
            reader.storage_at(addr_contract, U256::ZERO).unwrap(),
            expected_slot
        );
        assert_eq!(reader.block_hash(999).unwrap(), expected_bhash);

        // Cached second reads do not hit the worker channel.
        assert_eq!(
            reader.storage_at(addr_contract, U256::ZERO).unwrap(),
            expected_slot
        );
        // TMPO19-24: clear_cache forces a fresh read on next lookup.
        reader.clear_cache();
        assert_eq!(
            reader.storage_at(addr_contract, U256::ZERO).unwrap(),
            expected_slot
        );

        drop(reader);
        drop(handle);
        let served = worker.join().expect("worker exited cleanly");
        assert_eq!(served, 5);
    }

    fn make_op_test_stack_and_sim() -> (StateOverlayStack, ChainSimulator, B256) {
        let block_10 = sample_frame(Chain::Optimism, 10, 0x10, 0x09);
        let pin_10 = OverlayPin::from_block_frame(&block_10, 0);
        let base_db = OfflineWitnessDb::new(
            OfflineWitnessSnapshot::new(),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        );
        let stack = StateOverlayStack::new(pin_10, CanonicalStateReader::InMemoryFixture(base_db));
        let sim = ChainSimulator::for_header(
            block_10.to_snapshot_header(),
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: 11,
                next_timestamp: block_10.header.timestamp.saturating_add(2),
                next_base_fee: Some(1_000_000_000),
            },
            Address::repeat_byte(0xCC),
            BaseL1FeeConfig::zero(block_10.header.timestamp),
        )
        .expect("construct OP simulator");
        (stack, sim, pin_10.canonical_block_hash)
    }

    #[test]
    fn op_subblock_contiguous_and_parent_mismatch_w9152() {
        let (mut stack, sim, parent_hash) = make_op_test_stack_and_sim();
        let payload_a = B256::repeat_byte(0xA1);

        // Wrong parent hash -> W9152 without creating Layer 1.
        let bad_parent = stack
            .apply_preconf_subblock(
                &sim,
                PreconfSubblock {
                    parent_block_hash: B256::repeat_byte(0xFF),
                    payload_id: payload_a,
                    preconf_index: 0,
                    timestamp_ms: 1_793_901_710_200,
                    txs_raw_rlp: &[],
                },
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("apply bad parent");
        assert!(matches!(
            bad_parent,
            PreconfApplyOutcome::Discontinuity {
                code: DiagCode::W9152,
                ..
            }
        ));
        assert!(stack.preconf.is_none());

        // Contiguous index 0 then index 1 succeed.
        for (idx, ts) in [(0u32, 1_793_901_710_200u64), (1, 1_793_901_710_400)] {
            let applied = stack
                .apply_preconf_subblock(
                    &sim,
                    PreconfSubblock {
                        parent_block_hash: parent_hash,
                        payload_id: payload_a,
                        preconf_index: idx,
                        timestamp_ms: ts,
                        txs_raw_rlp: &[],
                    },
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .expect("apply contiguous subblock");
            assert_eq!(
                applied,
                PreconfApplyOutcome::Applied {
                    preconf_index: idx,
                    payload_id: payload_a,
                    tx_count: 0,
                }
            );
            assert_eq!(stack.pin().preconf_index, Some(idx));
        }
    }

    #[test]
    fn op_subblock_gap_payload_switch_and_bounds_w9152() {
        let (mut stack, sim, parent_hash) = make_op_test_stack_and_sim();
        let (payload_a, payload_b) = (B256::repeat_byte(0xA1), B256::repeat_byte(0xB2));
        let seed_zero = |st: &mut StateOverlayStack| {
            let _ = st
                .apply_preconf_subblock(
                    &sim,
                    PreconfSubblock {
                        parent_block_hash: parent_hash,
                        payload_id: payload_a,
                        preconf_index: 0,
                        timestamp_ms: 1_793_901_710_200,
                        txs_raw_rlp: &[],
                    },
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .expect("seed index 0");
        };

        // Gap (index 2 skipping 1) invalidates Layer 1 cleanly with W9152.
        seed_zero(&mut stack);
        let gap = stack
            .apply_preconf_subblock(
                &sim,
                PreconfSubblock {
                    parent_block_hash: parent_hash,
                    payload_id: payload_a,
                    preconf_index: 2,
                    timestamp_ms: 1_793_901_710_600,
                    txs_raw_rlp: &[],
                },
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("apply gap");
        assert!(matches!(
            gap,
            PreconfApplyOutcome::Discontinuity {
                code: DiagCode::W9152,
                ..
            }
        ));
        assert!(stack.preconf.is_none());
        assert_eq!(stack.pin().preconf_index, None);

        // Payload ID switch mid-block -> W9152.
        seed_zero(&mut stack);
        let switch = stack
            .apply_preconf_subblock(
                &sim,
                PreconfSubblock {
                    parent_block_hash: parent_hash,
                    payload_id: payload_b,
                    preconf_index: 1,
                    timestamp_ms: 1_793_901_710_400,
                    txs_raw_rlp: &[],
                },
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("apply switch");
        assert!(matches!(
            switch,
            PreconfApplyOutcome::Discontinuity {
                code: DiagCode::W9152,
                ..
            }
        ));

        // Out-of-range index >= 10 -> W9152.
        let oor = stack
            .apply_preconf_subblock(
                &sim,
                PreconfSubblock {
                    parent_block_hash: parent_hash,
                    payload_id: payload_a,
                    preconf_index: MAX_PRECONF_SUBBLOCK_COUNT,
                    timestamp_ms: 1_793_901_712_000,
                    txs_raw_rlp: &[],
                },
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("apply oor");
        assert!(matches!(
            oor,
            PreconfApplyOutcome::Discontinuity {
                code: DiagCode::W9152,
                ..
            }
        ));
    }

    #[test]
    fn nitro_prefetch_reads_verified_state_without_queueing() {
        let addr = Address::repeat_byte(1);
        let absent = Address::repeat_byte(2);
        let bad = Address::repeat_byte(3);
        let code = SimBytecode::from_stored(Bytes::from_static(&[0x60, 0x00, 0xf3]));
        let hash = code.code_hash();
        let account = SimAccountInfo::new(U256::ONE, 2, hash, Some(code.share()));
        let forged = SimAccountInfo::new(U256::ONE, 2, B256::repeat_byte(9), Some(code));
        let (handle, rx, cache) = NitroStateHandle::channel_pair_with_cache(
            Chain::ArbitrumOne,
            42,
            B256::repeat_byte(0xab),
            4,
            HashMap::from([(addr, Some(account)), (absent, None), (bad, Some(forged))]),
            HashMap::from([((addr, U256::ONE), U256::ZERO)]),
        );
        // A queued read gets an immediate transport error, never a hanging test.
        drop(rx);
        let info = handle.basic_account(addr).expect("read").expect("contract");
        assert!(info.code.is_none());
        assert_eq!(info.code_hash, hash);
        assert_eq!(
            handle
                .code_by_hash(hash)
                .expect("verified code")
                .original_byte_slice(),
            &[0x60, 0x00, 0xf3]
        );
        assert_eq!(handle.basic_account(absent).expect("absent"), None);
        assert_eq!(
            handle.storage_at(addr, U256::ONE).expect("cached zero"),
            U256::ZERO
        );
        for _ in 0..2 {
            assert!(matches!(
                handle.basic_account(bad),
                Err(SimError::VerificationFailed {
                    code: DiagCode::E3031,
                    ..
                })
            ));
        }
        assert!(matches!(
            handle.storage_at(addr, U256::ZERO),
            Err(SimError::RpcUnavailable { .. })
        ));
        handle.clear_cache();
        let writer = cache.storage.try_write().expect("write lock");
        assert!(matches!(
            handle.storage_at(addr, U256::ONE),
            Err(SimError::RpcUnavailable { .. })
        ));
        drop(writer);
        assert_eq!(
            handle.storage_at(addr, U256::ONE).expect("loaded again"),
            U256::ZERO
        );
        drop(cache);
        assert!(matches!(
            handle.basic_account(addr),
            Err(SimError::RpcUnavailable { .. })
        ));
    }

    #[test]
    fn nitro_handle_disconnect_fails_closed_with_rpc_unavailable() {
        let (handle, rx) = NitroStateHandle::channel_pair(
            Chain::ArbitrumOne,
            400_000_000,
            B256::repeat_byte(0xAB),
            4,
        );
        assert_eq!(handle.chain(), Chain::ArbitrumOne);
        assert_eq!(handle.pinned_block_number(), 400_000_000);
        assert_eq!(handle.pinned_block_hash(), B256::repeat_byte(0xAB));
        drop(rx);

        let reader = CanonicalStateReader::NitroLocalIpc(handle);
        let err = reader
            .basic_account(Address::repeat_byte(0x01))
            .unwrap_err();
        assert!(matches!(
            err,
            SimError::RpcUnavailable {
                chain: Chain::ArbitrumOne,
                ..
            }
        ));
        assert!(err.is_fatal());
    }

    #[test]
    fn canonical_commit_continuity_e9003_and_reorg_flush() {
        let chain = Chain::Optimism;
        let block_10 = sample_frame(chain, 10, 0x10, 0x09);
        let pin_10 = OverlayPin::from_block_frame(&block_10, 0);
        let empty_reader = || {
            CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
                OfflineWitnessSnapshot::new(),
                WitnessMissPolicy::AllowEmptyAccountLookup,
            ))
        };
        let mut stack = StateOverlayStack::new(pin_10, empty_reader());

        // Commit canonical block 11 advances pin and clears L1/L2.
        let block_11 = sample_frame(chain, 11, 0x11, 0x10);
        let new_pin = stack
            .commit_canonical_block(&block_11, empty_reader())
            .expect("commit block 11");
        assert_eq!(new_pin.canonical_block_number, 11);
        assert_eq!(new_pin.reorg_epoch, 0);

        // Continuity mismatch fails closed with E9003.
        let bad_block_13 = sample_frame(chain, 13, 0x13, 0x12);
        let cont_err = stack
            .commit_canonical_block(&bad_block_13, empty_reader())
            .unwrap_err();
        assert_eq!(cont_err.diag_code(), DiagCode::E9003);

        // Reorg increments reorg_epoch and flushes L1/L2 cleanly.
        stack.apply_pending_delta(B256::repeat_byte(0xEE), CoWStateDelta::new());
        assert_eq!(stack.pending_tx_hashes().len(), 1);
        let reorg_pin = stack
            .handle_reorg(
                sample_block(chain, 9, 0x09, 0x08),
                1_000_000_000,
                B256::repeat_byte(0xDD),
                empty_reader(),
            )
            .expect("handle reorg");
        assert_eq!(reorg_pin.canonical_block_number, 9);
        assert_eq!(reorg_pin.reorg_epoch, 1);
        assert!(stack.preconf.is_none());
        assert!(stack.mempool.is_none());
        assert_eq!(stack.pending_tx_hashes().len(), 0);
    }

    #[test]
    fn replay_session_and_apply_pending_tx_execute_over_layered_overlay() {
        let sender = Address::repeat_byte(0xA1);
        let recipient = Address::repeat_byte(0xB2);
        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_eoa(recipient, U256::ZERO, 0);

        let frame = sample_frame(Chain::EthereumMainnet, 100, 0x10, 0x09);
        let pin = OverlayPin::from_block_frame(&frame, 0);
        let mut stack = StateOverlayStack::new(
            pin,
            CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
                snap,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            )),
        );

        let sim = ChainSimulator::for_header(
            frame.to_snapshot_header(),
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: frame.header.number.saturating_add(1),
                next_timestamp: frame.header.timestamp.saturating_add(12),
                next_base_fee: Some(1_000_000_000),
            },
            Address::repeat_byte(0xCC),
            BaseL1FeeConfig::zero(frame.header.timestamp),
        )
        .expect("construct mainnet simulator");

        let raw_tx = dummy_signed_eip1559_tx(1, 0, recipient, U256::from(1_000u64));
        let tx_hash = keccak256(&raw_tx);

        // Counterfactual Discard mode leaves Layer 2 untouched.
        let discard_out = stack
            .apply_pending_tx(
                sim.clone(),
                tx_hash,
                raw_tx.as_ref(),
                Some(sender),
                ReplayOptions::counterfactual(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
            )
            .expect("counterfactual replay");
        assert!(discard_out.is_success());
        assert!(stack.mempool.is_none());
        assert_eq!(
            stack
                .basic_account(recipient)
                .expect("read recipient")
                .expect("recipient present")
                .balance,
            U256::ZERO
        );

        // Commit mode records the transfer in Layer 2 without mutating Layer 0.
        let commit_out = stack
            .apply_pending_tx(
                sim,
                tx_hash,
                raw_tx.as_ref(),
                Some(sender),
                ReplayOptions::candidate_screening(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
            )
            .expect("commit replay");
        assert!(commit_out.is_success());
        assert_eq!(stack.pending_tx_hashes(), &[tx_hash]);
        assert_eq!(
            stack
                .basic_account(recipient)
                .expect("read recipient post-commit")
                .expect("recipient present")
                .balance,
            U256::from(1_000u64)
        );
        assert_eq!(
            stack
                .canonical
                .basic_account(recipient)
                .expect("read canonical recipient")
                .expect("canonical recipient present")
                .balance,
            U256::ZERO
        );
    }

    #[test]
    fn mdbx_snapshot_handle_coalesces_concurrent_cold_reads_into_single_worker_request() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        use std::sync::{Arc, Barrier};
        use std::thread;
        use std::time::Duration;

        let (handle, rx) = MdbxSnapshotHandle::channel_pair(
            Chain::EthereumMainnet,
            21_000_000,
            B256::repeat_byte(0xAA),
            16,
        );
        let worker_calls = Arc::new(AtomicUsize::new(0));
        let worker_calls_bg = Arc::clone(&worker_calls);
        let target_addr = Address::repeat_byte(0x42);
        let target_slot = U256::from(8u64);
        let expected_val = U256::from(0xDEAD_BEEF_u64);

        let worker = thread::spawn(move || {
            while let Ok(req) = rx.recv() {
                worker_calls_bg.fetch_add(1, AtomicOrdering::SeqCst);
                thread::sleep(Duration::from_millis(25));
                match req {
                    StateReadRequest::StorageAt { reply, .. } => {
                        let _ = reply.send(Ok(expected_val));
                    }
                    StateReadRequest::BasicAccount { reply, .. } => {
                        let _ = reply.send(Ok(None));
                    }
                    StateReadRequest::CodeByHash { reply, .. } => {
                        let _ = reply.send(Ok(SimBytecode::empty()));
                    }
                    StateReadRequest::BlockHash { reply, .. } => {
                        let _ = reply.send(Ok(B256::ZERO));
                    }
                }
            }
        });

        let barrier = Arc::new(Barrier::new(4));
        let mut threads = Vec::with_capacity(4);
        for _ in 0..4 {
            let h = handle.share();
            let b = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                b.wait();
                h.storage_at(target_addr, target_slot)
                    .expect("coalesced storage read")
            }));
        }
        for t in threads {
            assert_eq!(t.join().expect("reader thread"), expected_val);
        }
        drop(handle);
        worker.join().expect("worker join");

        assert_eq!(
            worker_calls.load(AtomicOrdering::SeqCst),
            1,
            "4 concurrent cold reads on the same key must coalesce into exactly 1 worker request"
        );
    }

    #[test]
    fn shared_code_cache_bounded_lru_evicts_oldest_and_rejects_forged_bytecode() {
        use alloy_primitives::keccak256;

        let cache = SharedCodeCache::new(2);
        assert_eq!(cache.capacity(), 2);
        assert!(cache.is_empty());

        let b1 = Bytes::from_static(&[0x60, 0x01, 0x00]);
        let h1 = keccak256(&b1);
        let b2 = Bytes::from_static(&[0x60, 0x02, 0x00]);
        let h2 = keccak256(&b2);
        let b3 = Bytes::from_static(&[0x60, 0x03, 0x00]);
        let h3 = keccak256(&b3);

        // Forged digest MUST fail closed with E3031 and never enter the cache.
        let forged_err = cache
            .insert_verified(h2, SimBytecode::from_stored(Bytes::clone(&b1)))
            .expect_err("forged digest must be rejected");
        assert!(matches!(
            forged_err,
            SimError::VerificationFailed {
                code: DiagCode::E3031,
                ..
            }
        ));
        assert!(cache.is_empty());

        cache
            .insert_verified(h1, SimBytecode::from_stored(Bytes::clone(&b1)))
            .expect("insert h1");
        cache
            .insert_verified(h2, SimBytecode::from_stored(Bytes::clone(&b2)))
            .expect("insert h2");
        assert_eq!(cache.len(), 2);

        // Touch h1 to promote it to MRU so h2 becomes LRU.
        assert_eq!(
            cache.get(&h1).expect("hit h1").original_byte_slice(),
            b1.as_ref()
        );

        // Inserting h3 evicts LRU (h2), keeping h1 and h3.
        cache
            .insert_verified(h3, SimBytecode::from_stored(Bytes::clone(&b3)))
            .expect("insert h3");
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&h2).is_none(), "LRU entry h2 must be evicted");
        assert_eq!(
            cache.get(&h1).expect("h1 retained").original_byte_slice(),
            b1.as_ref()
        );
        assert_eq!(
            cache.get(&h3).expect("h3 retained").original_byte_slice(),
            b3.as_ref()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end persistent MDBX handle test covering cold miss, E3031 forged rejection, head advance, and warm cross-block hit"
    )]
    fn persistent_mdbx_handle_reuses_code_cache_across_heads_and_fails_closed_on_stale_reads() {
        use alloy_primitives::keccak256;
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        let code_bytes = Bytes::from_static(&[0x60, 0x2a, 0x60, 0x00, 0x52, 0x00]);
        let code_hash = keccak256(&code_bytes);
        let forged_hash = B256::repeat_byte(0xcc);
        let addr = Address::repeat_byte(0x33);
        let slot = U256::from(1u64);

        let (tx, rx) = mpsc::sync_channel::<PersistentBridgeMessage>(16);
        let head_pin = PersistentHeadPin::new(1, B256::repeat_byte(0x11));
        let code_cache = SharedCodeCache::new(64);
        let code_worker_hits = Arc::new(AtomicUsize::new(0));
        let code_worker_hits_bg = Arc::clone(&code_worker_hits);
        let code_bytes_bg = Bytes::clone(&code_bytes);

        let worker = thread::spawn(move || {
            while let Ok(msg) = rx.recv() {
                match msg {
                    PersistentBridgeMessage::SwitchHead { ack } => {
                        let _ = ack.send(());
                    }
                    PersistentBridgeMessage::Read { request, .. } => match request {
                        StateReadRequest::CodeByHash {
                            code_hash: req_hash,
                            reply,
                        } => {
                            code_worker_hits_bg.fetch_add(1, AtomicOrdering::SeqCst);
                            // Deliberately return code_bytes even for forged_hash to prove caller
                            // verifies keccak256 and rejects forged responses fail-closed.
                            let _ = req_hash;
                            let _ = reply
                                .send(Ok(SimBytecode::from_stored(Bytes::clone(&code_bytes_bg))));
                        }
                        StateReadRequest::StorageAt { reply, .. } => {
                            let _ = reply.send(Ok(U256::from(77u64)));
                        }
                        StateReadRequest::BasicAccount { reply, .. } => {
                            let _ = reply.send(Ok(Some(SimAccountInfo::new(
                                U256::from(5u64),
                                1,
                                code_hash,
                                None,
                            ))));
                        }
                        StateReadRequest::BlockHash { reply, .. } => {
                            let _ = reply.send(Ok(B256::repeat_byte(0x10)));
                        }
                    },
                }
            }
        });

        let handle_blk1 = MdbxSnapshotHandle::from_persistent(
            Chain::Base,
            100,
            B256::repeat_byte(0x11),
            1,
            head_pin.share(),
            tx.clone(),
            code_cache.share(),
        );

        // Cold code fetch hits worker once and caches verified bytecode.
        let fetched1 = handle_blk1.code_by_hash(code_hash).expect("cold fetch");
        assert_eq!(fetched1.original_byte_slice(), code_bytes.as_ref());
        assert_eq!(code_worker_hits.load(AtomicOrdering::SeqCst), 1);

        // Forged worker response MUST fail closed with E3031 and NOT poison SharedCodeCache.
        let forged_res = handle_blk1.code_by_hash(forged_hash);
        assert!(matches!(
            forged_res,
            Err(SimError::VerificationFailed {
                code: DiagCode::E3031,
                ..
            })
        ));
        assert!(code_cache.get(&forged_hash).is_none());
        assert_eq!(code_worker_hits.load(AtomicOrdering::SeqCst), 2);

        // Populate mutable caches at block 100.
        assert_eq!(
            handle_blk1.storage_at(addr, slot).expect("storage blk1"),
            U256::from(77u64)
        );
        assert!(
            handle_blk1
                .basic_account(addr)
                .expect("account blk1")
                .is_some()
        );
        assert_eq!(
            handle_blk1.block_hash(99).expect("block_hash blk1"),
            B256::repeat_byte(0x10)
        );

        // Advance head generation (simulating head switch / reorg to block 101).
        let gen2 = head_pin.advance(B256::repeat_byte(0x22));
        assert_eq!(gen2, 2);

        // Stale block-100 handle MUST fail closed with ReorgDetected on every mutable read!
        assert!(matches!(
            handle_blk1.basic_account(addr),
            Err(SimError::ReorgDetected { expected, observed })
                if expected == B256::repeat_byte(0x11) && observed == B256::repeat_byte(0x22)
        ));
        assert!(matches!(
            handle_blk1.storage_at(addr, slot),
            Err(SimError::ReorgDetected { .. })
        ));
        assert!(matches!(
            handle_blk1.block_hash(99),
            Err(SimError::ReorgDetected { .. })
        ));

        // Fresh block-101 handle sharing code_cache gets caller-side hit with ZERO worker traffic!
        let handle_blk2 = MdbxSnapshotHandle::from_persistent(
            Chain::Base,
            101,
            B256::repeat_byte(0x22),
            gen2,
            head_pin.share(),
            tx,
            code_cache.share(),
        );
        handle_blk2.clear_cache();
        let fetched2 = handle_blk2
            .code_by_hash(code_hash)
            .expect("warm cross-block hit");
        assert_eq!(fetched2.original_byte_slice(), code_bytes.as_ref());
        assert_eq!(
            code_worker_hits.load(AtomicOrdering::SeqCst),
            2,
            "cross-block code_by_hash hit must bypass worker channel completely"
        );

        drop(handle_blk1);
        drop(handle_blk2);
        worker.join().expect("worker join");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end regression test covering warm preconf Flashblocks, payload switch isolation, warm pending Commit/Discard, and L2 eviction rollback"
    )]
    fn warm_preconf_and_pending_sessions_preserve_tmpo19_isolation_and_rollback() {
        let sender = Address::repeat_byte(0xA1);
        let recipient = Address::repeat_byte(0xB2);
        let recipient_2 = Address::repeat_byte(0xB3);
        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_eoa(recipient, U256::ZERO, 0);
        snap.insert_eoa(recipient_2, U256::ZERO, 0);

        let frame = sample_frame(Chain::EthereumMainnet, 100, 0x10, 0x09);
        let pin = OverlayPin::from_block_frame(&frame, 0);
        let base_db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let mut stack =
            StateOverlayStack::new(pin, CanonicalStateReader::InMemoryFixture(base_db.share()));

        let sim = ChainSimulator::for_header(
            frame.to_snapshot_header(),
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: frame.header.number.saturating_add(1),
                next_timestamp: frame.header.timestamp.saturating_add(12),
                next_base_fee: Some(1_000_000_000),
            },
            Address::repeat_byte(0xCC),
            BaseL1FeeConfig::zero(frame.header.timestamp),
        )
        .expect("construct mainnet simulator");

        // 1. Contiguous preconf Flashblocks 0 + 1 with pre-recovered senders reuse warm session.
        let tx0 = dummy_signed_eip1559_tx(1, 0, recipient, U256::from(500u64));
        let tx1 = dummy_signed_eip1559_tx(1, 1, recipient, U256::from(700u64));
        let payload_a = B256::repeat_byte(0xA1);
        let payload_b = B256::repeat_byte(0xB2);

        let res0 = stack
            .apply_preconf_subblock_with_senders(
                &sim,
                PreconfSubblock {
                    parent_block_hash: pin.canonical_block_hash,
                    payload_id: payload_a,
                    preconf_index: 0,
                    timestamp_ms: 1_793_901_800_200,
                    txs_raw_rlp: &[Bytes::clone(&tx0)],
                },
                Some(&[sender]),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("preconf 0");
        assert!(matches!(
            res0,
            PreconfApplyOutcome::Applied {
                preconf_index: 0,
                ..
            }
        ));

        let res1 = stack
            .apply_preconf_subblock_with_senders(
                &sim,
                PreconfSubblock {
                    parent_block_hash: pin.canonical_block_hash,
                    payload_id: payload_a,
                    preconf_index: 1,
                    timestamp_ms: 1_793_901_800_400,
                    txs_raw_rlp: &[Bytes::clone(&tx1)],
                },
                Some(&[sender]),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("preconf 1");
        assert!(matches!(
            res1,
            PreconfApplyOutcome::Applied {
                preconf_index: 1,
                ..
            }
        ));
        assert_eq!(
            stack.basic_account(recipient).unwrap().unwrap().balance,
            U256::from(1_200u64)
        );

        // 2. Starting a new payload at preconf_index 0 on the same block must NOT leak payload A!
        let tx0_b = dummy_signed_eip1559_tx(1, 0, recipient_2, U256::from(300u64));
        let res_b = stack
            .apply_preconf_subblock_with_senders(
                &sim,
                PreconfSubblock {
                    parent_block_hash: pin.canonical_block_hash,
                    payload_id: payload_b,
                    preconf_index: 0,
                    timestamp_ms: 1_793_901_800_200,
                    txs_raw_rlp: &[Bytes::clone(&tx0_b)],
                },
                Some(&[sender]),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("payload B preconf 0");
        assert!(matches!(
            res_b,
            PreconfApplyOutcome::Applied {
                preconf_index: 0,
                ..
            }
        ));
        assert_eq!(
            stack.basic_account(recipient).unwrap().unwrap().balance,
            U256::ZERO,
            "new payload at index 0 must not leak old payload A state from warm session"
        );
        assert_eq!(
            stack.basic_account(recipient_2).unwrap().unwrap().balance,
            U256::from(300u64)
        );

        // 3. Sequential pending txs (Commit, Commit, evict, Discard) keep warm pending session
        // coherent with L1 + L2 and roll back cleanly on eviction.
        let p_tx1 = dummy_signed_eip1559_tx(1, 1, recipient, U256::from(400u64));
        let p_tx2 = dummy_signed_eip1559_tx(1, 2, recipient, U256::from(600u64));
        let commit_opts = ReplayOptions::candidate_screening(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
        let discard_opts = ReplayOptions::counterfactual(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

        let out1 = stack
            .apply_pending_tx(
                sim.share(),
                keccak256(&p_tx1),
                p_tx1.as_ref(),
                Some(sender),
                commit_opts,
            )
            .expect("commit p_tx1");
        assert!(out1.is_success());
        let out2 = stack
            .apply_pending_tx(
                sim.share(),
                keccak256(&p_tx2),
                p_tx2.as_ref(),
                Some(sender),
                commit_opts,
            )
            .expect("commit p_tx2");
        assert!(out2.is_success());
        assert_eq!(
            stack.basic_account(recipient).unwrap().unwrap().balance,
            U256::from(1_000u64)
        );

        // Evicting L2 must restore sender nonce to 1 (from L1 payload B) and recipient balance to 0.
        stack.evict_pending_mempool();
        let out_after_evict = stack
            .apply_pending_tx(
                sim.share(),
                keccak256(&p_tx1),
                p_tx1.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("p_tx1 with nonce 1 must succeed again after L2 eviction");
        assert!(out_after_evict.is_success());
        assert_eq!(
            stack.basic_account(recipient).unwrap().unwrap().balance,
            U256::ZERO,
            "Discard replay must not mutate Layer 2"
        );
    }

    #[test]
    fn state_overlay_stack_is_send_and_sync() {
        const fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<StateOverlayStack>();
    }

    fn make_mainnet_transfer_fixture(
        block_number: u64,
        hash_byte: u8,
        parent_byte: u8,
        sender: Address,
        recipient: Address,
    ) -> (StateOverlayStack, ChainSimulator, OverlayPin) {
        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_eoa(recipient, U256::ZERO, 0);
        let frame = sample_frame(Chain::EthereumMainnet, block_number, hash_byte, parent_byte);
        let pin = OverlayPin::from_block_frame(&frame, 0);
        let base_db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let stack = StateOverlayStack::new(pin, CanonicalStateReader::InMemoryFixture(base_db));
        let sim = ChainSimulator::for_header(
            frame.to_snapshot_header(),
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: frame.header.number.saturating_add(1),
                next_timestamp: frame.header.timestamp.saturating_add(12),
                next_base_fee: Some(1_000_000_000),
            },
            Address::repeat_byte(0xCC),
            BaseL1FeeConfig::zero(frame.header.timestamp),
        )
        .expect("construct mainnet simulator");
        (stack, sim, pin)
    }

    #[test]
    fn cross_thread_preconf_subblocks_resync_consecutive_native_transfers() {
        let sender = Address::repeat_byte(0xC1);
        let recipient = Address::repeat_byte(0xC2);
        let (mut stack, sim, pin) =
            make_mainnet_transfer_fixture(200, 0x20, 0x19, sender, recipient);

        let payload_id = B256::repeat_byte(0xE1);
        let tx0 = dummy_signed_eip1559_tx(1, 0, recipient, U256::from(100u64));
        let tx1 = dummy_signed_eip1559_tx(1, 1, recipient, U256::from(250u64));
        let tx2 = dummy_signed_eip1559_tx(1, 2, recipient, U256::from(400u64));
        let tx3 = dummy_signed_eip1559_tx(1, 3, recipient, U256::from(50u64));

        // Thread A applies subblock 0 (nonce 0, +100 wei).
        let out0 = stack
            .apply_preconf_subblock_with_senders(
                &sim,
                PreconfSubblock {
                    parent_block_hash: pin.canonical_block_hash,
                    payload_id,
                    preconf_index: 0,
                    timestamp_ms: 1_793_901_900_200,
                    txs_raw_rlp: &[tx0],
                },
                Some(&[sender]),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("thread A subblock 0");
        assert!(matches!(
            out0,
            PreconfApplyOutcome::Applied {
                preconf_index: 0,
                ..
            }
        ));
        let fp_after_0 = DeltaFingerprint::of(stack.preconf.as_ref().expect("preconf 0"));

        // Thread B applies subblock 1 (nonce 1, +250 wei) on identical accounts.
        let sim_b = sim.share();
        let mut stack = thread::spawn(move || {
            let out1 = stack
                .apply_preconf_subblock_with_senders(
                    &sim_b,
                    PreconfSubblock {
                        parent_block_hash: pin.canonical_block_hash,
                        payload_id,
                        preconf_index: 1,
                        timestamp_ms: 1_793_901_900_400,
                        txs_raw_rlp: &[tx1],
                    },
                    Some(&[sender]),
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .expect("thread B subblock 1");
            assert!(matches!(
                out1,
                PreconfApplyOutcome::Applied {
                    preconf_index: 1,
                    ..
                }
            ));
            stack
        })
        .join()
        .expect("thread B joined");

        assert_eq!(
            DeltaFingerprint::of(stack.preconf.as_ref().expect("preconf 1")),
            fp_after_0,
            "consecutive native transfers on identical accounts keep DeltaFingerprint unchanged"
        );

        // Thread A resumes subblocks 2 & 3: must resync via advanced preconf_gen.
        for (idx, tx, ts) in [
            (2u32, tx2, 1_793_901_900_600u64),
            (3u32, tx3, 1_793_901_900_800u64),
        ] {
            let out = stack
                .apply_preconf_subblock_with_senders(
                    &sim,
                    PreconfSubblock {
                        parent_block_hash: pin.canonical_block_hash,
                        payload_id,
                        preconf_index: idx,
                        timestamp_ms: ts,
                        txs_raw_rlp: &[tx],
                    },
                    Some(&[sender]),
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .expect("thread A resumed subblock");
            assert!(
                matches!(out, PreconfApplyOutcome::Applied { preconf_index, .. } if preconf_index == idx)
            );
        }
        assert_eq!(
            stack.basic_account(recipient).unwrap().unwrap().balance,
            U256::from(800u64)
        );
        assert_eq!(stack.basic_account(sender).unwrap().unwrap().nonce, 4);
    }

    #[test]
    fn cross_thread_pending_txs_resync_consecutive_native_transfers() {
        let sender = Address::repeat_byte(0xD1);
        let recipient = Address::repeat_byte(0xD2);
        let (mut stack, sim, _) = make_mainnet_transfer_fixture(210, 0x21, 0x20, sender, recipient);

        let commit_opts = ReplayOptions::candidate_screening(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
        let discard_opts = ReplayOptions::counterfactual(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
        let tx0 = dummy_signed_eip1559_tx(1, 0, recipient, U256::from(1_000u64));
        let tx1 = dummy_signed_eip1559_tx(1, 1, recipient, U256::from(2_000u64));
        let tx2 = dummy_signed_eip1559_tx(1, 2, recipient, U256::from(3_000u64));
        let tx3 = dummy_signed_eip1559_tx(1, 3, recipient, U256::from(4_000u64));

        // Thread A commits tx 0 (nonce 0, +1,000 wei).
        let out0 = stack
            .apply_pending_tx(
                sim.share(),
                keccak256(&tx0),
                tx0.as_ref(),
                Some(sender),
                commit_opts,
            )
            .expect("thread A commit tx0");
        assert!(out0.is_success());
        let fp_after_0 = DeltaFingerprint::of(stack.mempool.as_ref().expect("mempool 0"));

        // Thread B commits tx 1 (nonce 1, +2,000 wei) on identical accounts.
        let sim_b = sim.share();
        let mut stack = thread::spawn(move || {
            let out1 = stack
                .apply_pending_tx(
                    sim_b,
                    keccak256(&tx1),
                    tx1.as_ref(),
                    Some(sender),
                    commit_opts,
                )
                .expect("thread B commit tx1");
            assert!(out1.is_success());
            stack
        })
        .join()
        .expect("thread B joined");

        assert_eq!(
            DeltaFingerprint::of(stack.mempool.as_ref().expect("mempool 1")),
            fp_after_0,
            "consecutive pending native transfers keep DeltaFingerprint unchanged"
        );

        // Back on Thread A: Discard + Commit at nonce 2 resync via advanced pending_gen,
        // followed by warm same-thread Commit at nonce 3.
        let out2_discard = stack
            .apply_pending_tx(
                sim.share(),
                keccak256(&tx2),
                tx2.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("thread A discard tx2 after B");
        assert!(out2_discard.is_success());
        assert_eq!(
            stack.basic_account(recipient).unwrap().unwrap().balance,
            U256::from(3_000u64)
        );
        let out2 = stack
            .apply_pending_tx(
                sim.share(),
                keccak256(&tx2),
                tx2.as_ref(),
                Some(sender),
                commit_opts,
            )
            .expect("thread A commit tx2 after B");
        assert!(out2.is_success());
        let out3 = stack
            .apply_pending_tx(
                sim,
                keccak256(&tx3),
                tx3.as_ref(),
                Some(sender),
                commit_opts,
            )
            .expect("thread A warm commit tx3");
        assert!(out3.is_success());
        assert_eq!(
            stack.basic_account(recipient).unwrap().unwrap().balance,
            U256::from(10_000u64)
        );
        assert_eq!(stack.basic_account(sender).unwrap().unwrap().nonce, 4);
    }

    /// Minimal 28-byte EVM contract:
    /// - 32-byte calldata `[slot]`: returns `SLOAD(slot)` as 32 bytes.
    /// - 64-byte calldata `[slot, val]`: executes `SSTORE(slot, val)` and stops.
    fn storage_rw_contract_bytecode() -> &'static [u8] {
        &[
            0x36, // CALLDATASIZE
            0x60, 0x20, // PUSH1 32
            0x14, // EQ
            0x60, 0x0f, // PUSH1 15 (JUMPDEST)
            0x57, // JUMPI
            0x60, 0x20, // PUSH1 32
            0x35, // CALLDATALOAD (val)
            0x60, 0x00, // PUSH1 0
            0x35, // CALLDATALOAD (slot)
            0x55, // SSTORE
            0x00, // STOP
            0x5b, // JUMPDEST (offset 15)
            0x60, 0x00, // PUSH1 0
            0x35, // CALLDATALOAD (slot)
            0x54, // SLOAD
            0x60, 0x00, // PUSH1 0
            0x52, // MSTORE
            0x60, 0x20, // PUSH1 32
            0x60, 0x00, // PUSH1 0
            0xf3, // RETURN
        ]
    }

    fn dummy_signed_call_tx(
        chain_id: u64,
        nonce: u64,
        to: Address,
        value: U256,
        input: Vec<u8>,
    ) -> Bytes {
        let tx = TxEip1559 {
            chain_id,
            nonce,
            gas_limit: 200_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: TxKind::Call(to),
            value,
            access_list: alloy_eips::eip2930::AccessList::default(),
            input: Bytes::from(input),
        };
        let sig = Signature::new(U256::from(1u64), U256::from(2u64), false);
        let env: EthereumTxEnvelope<TxEip4844> =
            EthereumTxEnvelope::Eip1559(Signed::new_unchecked(tx, sig, B256::repeat_byte(0x66)));
        Bytes::from(env.encoded_2718())
    }

    fn encode_sstore_call(slot: U256, val: U256) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&slot.to_be_bytes::<32>());
        out.extend_from_slice(&val.to_be_bytes::<32>());
        out
    }

    fn encode_sload_call(slot: U256) -> Vec<u8> {
        slot.to_be_bytes::<32>().to_vec()
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "proves WARM_PENDING_SESSION resyncs on Layer-1 preconf payload swap and subblock advance even when DeltaFingerprint is identical"
    )]
    fn warm_pending_session_resyncs_when_layer1_preconf_mutates_with_identical_fingerprint() {
        let sender = Address::repeat_byte(0xE1);
        let contract = Address::repeat_byte(0xE2);
        let slot_0 = U256::ZERO;

        let mut snap = OfflineWitnessSnapshot::new();
        snap.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_contract(contract, storage_rw_contract_bytecode(), U256::ZERO, 1);
        snap.insert_storage(contract, slot_0, U256::from(11u64));

        let frame = sample_frame(Chain::EthereumMainnet, 300, 0x30, 0x2F);
        let pin = OverlayPin::from_block_frame(&frame, 0);
        let base_db = OfflineWitnessDb::new(snap, WitnessMissPolicy::AllowEmptyAccountLookup);
        let mut stack = StateOverlayStack::new(pin, CanonicalStateReader::InMemoryFixture(base_db));
        let sim = ChainSimulator::for_header(
            frame.to_snapshot_header(),
            SimulationBlockMode::HypotheticalChildBlock {
                next_block_number: frame.header.number.saturating_add(1),
                next_timestamp: frame.header.timestamp.saturating_add(12),
                next_base_fee: Some(1_000_000_000),
            },
            Address::repeat_byte(0xCC),
            BaseL1FeeConfig::zero(frame.header.timestamp),
        )
        .expect("construct mainnet sim");

        let discard_opts = ReplayOptions::counterfactual(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

        // 1. Apply payload A preconf index 0: writes slot_0 = 0xAAAA.
        let tx_write_a = dummy_signed_call_tx(
            1,
            0,
            contract,
            U256::ZERO,
            encode_sstore_call(slot_0, U256::from(0xAAAAu64)),
        );
        let res_a = stack
            .apply_preconf_subblock_with_senders(
                &sim,
                PreconfSubblock {
                    parent_block_hash: pin.canonical_block_hash,
                    payload_id: B256::repeat_byte(0xA1),
                    preconf_index: 0,
                    timestamp_ms: 1_793_902_000_200,
                    txs_raw_rlp: &[tx_write_a],
                },
                Some(&[sender]),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("payload A preconf 0");
        assert!(matches!(res_a, PreconfApplyOutcome::Applied { .. }));
        let fp_a = DeltaFingerprint::of(stack.preconf.as_ref().expect("preconf A"));

        // Warm `WARM_PENDING_SESSION` on this thread with a pending SLOAD of slot_0 -> 0xAAAA.
        let tx_read_1 = dummy_signed_call_tx(1, 1, contract, U256::ZERO, encode_sload_call(slot_0));
        let read_a = stack
            .apply_pending_tx(
                sim.share(),
                keccak256(&tx_read_1),
                tx_read_1.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("pending read on payload A");
        assert!(read_a.is_success());
        assert_eq!(
            U256::from_be_slice(read_a.output.as_ref()),
            U256::from(0xAAAAu64)
        );

        // 2. Replace Layer-1 preconf with payload B at index 0 writing slot_0 = 0xBBBB.
        //    Both payloads touch identical maps so `DeltaFingerprint` is identical!
        let tx_write_b = dummy_signed_call_tx(
            1,
            0,
            contract,
            U256::ZERO,
            encode_sstore_call(slot_0, U256::from(0xBBBBu64)),
        );
        let res_b = stack
            .apply_preconf_subblock_with_senders(
                &sim,
                PreconfSubblock {
                    parent_block_hash: pin.canonical_block_hash,
                    payload_id: B256::repeat_byte(0xB2),
                    preconf_index: 0,
                    timestamp_ms: 1_793_902_000_200,
                    txs_raw_rlp: &[tx_write_b],
                },
                Some(&[sender]),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("payload B preconf 0");
        assert!(matches!(res_b, PreconfApplyOutcome::Applied { .. }));
        assert_eq!(
            DeltaFingerprint::of(stack.preconf.as_ref().expect("preconf B")),
            fp_a,
            "payload B has an identical DeltaFingerprint to payload A"
        );

        // Pending tx on the SAME thread must resync and observe 0xBBBB (never stale 0xAAAA!).
        let read_b = stack
            .apply_pending_tx(
                sim.share(),
                keccak256(&tx_read_1),
                tx_read_1.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("pending read on payload B");
        assert!(read_b.is_success());
        assert_eq!(
            U256::from_be_slice(read_b.output.as_ref()),
            U256::from(0xBBBBu64),
            "WARM_PENDING_SESSION must resync on L1 payload swap even with identical DeltaFingerprint"
        );

        // 3. Advance payload B to preconf index 1 mutating the same slot_0 = 0xCCCC.
        let tx_write_c = dummy_signed_call_tx(
            1,
            1,
            contract,
            U256::ZERO,
            encode_sstore_call(slot_0, U256::from(0xCCCCu64)),
        );
        let res_c = stack
            .apply_preconf_subblock_with_senders(
                &sim,
                PreconfSubblock {
                    parent_block_hash: pin.canonical_block_hash,
                    payload_id: B256::repeat_byte(0xB2),
                    preconf_index: 1,
                    timestamp_ms: 1_793_902_000_400,
                    txs_raw_rlp: &[tx_write_c],
                },
                Some(&[sender]),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("payload B preconf 1");
        assert!(matches!(res_c, PreconfApplyOutcome::Applied { .. }));

        let tx_read_2 = dummy_signed_call_tx(1, 2, contract, U256::ZERO, encode_sload_call(slot_0));
        let read_c = stack
            .apply_pending_tx(
                sim,
                keccak256(&tx_read_2),
                tx_read_2.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("pending read after subblock 1");
        assert!(read_c.is_success());
        assert_eq!(
            U256::from_be_slice(read_c.output.as_ref()),
            U256::from(0xCCCCu64),
            "WARM_PENDING_SESSION must resync when L1 preconf advances to subblock 1"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies zero state leakage across commit_block (N -> N+1) and same-height handle_reorg (Fork A -> Fork B) for warm preconf and pending sessions"
    )]
    fn cross_block_commit_and_same_height_reorg_isolate_warm_storage_balances_and_overlays() {
        let sender = Address::repeat_byte(0xF1);
        let recipient = Address::repeat_byte(0xF2);
        let contract = Address::repeat_byte(0xF3);
        let slot_0 = U256::ZERO;
        let slot_1 = U256::from(1u64);

        let build_reader = |slot0_val: u64, recipient_bal: u64| {
            let mut snap = OfflineWitnessSnapshot::new();
            snap.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
            snap.insert_eoa(recipient, U256::from(recipient_bal), 0);
            snap.insert_contract(contract, storage_rw_contract_bytecode(), U256::ZERO, 1);
            snap.insert_storage(contract, slot_0, U256::from(slot0_val));
            snap.insert_storage(contract, slot_1, U256::ZERO);
            CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
                snap,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            ))
        };
        let build_sim = |frame: &CanonicalBlockFrame| {
            ChainSimulator::for_header(
                frame.to_snapshot_header(),
                SimulationBlockMode::HypotheticalChildBlock {
                    next_block_number: frame.header.number.saturating_add(1),
                    next_timestamp: frame.header.timestamp.saturating_add(12),
                    next_base_fee: Some(1_000_000_000),
                },
                Address::repeat_byte(0xCC),
                BaseL1FeeConfig::zero(frame.header.timestamp),
            )
            .expect("construct sim")
        };

        let commit_opts = ReplayOptions::candidate_screening(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES);
        let discard_opts = ReplayOptions::counterfactual(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

        // 1. Block N (height 400, hash 0x40): mutate storage slot_0=777, slot_1=888, balance=+500
        //    across BOTH L1 preconf and L2 pending warm sessions!
        let frame_n = sample_frame(Chain::EthereumMainnet, 400, 0x40, 0x3F);
        let pin_n = OverlayPin::from_block_frame(&frame_n, 0);
        let mut stack = StateOverlayStack::new(pin_n, build_reader(111, 50));
        let sim_n = build_sim(&frame_n);

        let l1_tx = dummy_signed_call_tx(
            1,
            0,
            contract,
            U256::ZERO,
            encode_sstore_call(slot_0, U256::from(777u64)),
        );
        stack
            .apply_preconf_subblock_with_senders(
                &sim_n,
                PreconfSubblock {
                    parent_block_hash: pin_n.canonical_block_hash,
                    payload_id: B256::repeat_byte(0x01),
                    preconf_index: 0,
                    timestamp_ms: 1_793_902_100_200,
                    txs_raw_rlp: &[l1_tx],
                },
                Some(&[sender]),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("block N preconf 0");

        let l2_store = dummy_signed_call_tx(
            1,
            1,
            contract,
            U256::ZERO,
            encode_sstore_call(slot_1, U256::from(888u64)),
        );
        assert!(
            stack
                .apply_pending_tx(
                    sim_n.share(),
                    keccak256(&l2_store),
                    l2_store.as_ref(),
                    Some(sender),
                    commit_opts,
                )
                .expect("block N pending slot_1 write")
                .is_success()
        );
        let l2_pay = dummy_signed_eip1559_tx(1, 2, recipient, U256::from(500u64));
        assert!(
            stack
                .apply_pending_tx(
                    sim_n,
                    keccak256(&l2_pay),
                    l2_pay.as_ref(),
                    Some(sender),
                    commit_opts,
                )
                .expect("block N pending transfer")
                .is_success()
        );
        assert_eq!(
            stack.storage_at(contract, slot_0).unwrap(),
            U256::from(777u64)
        );
        assert_eq!(
            stack.storage_at(contract, slot_1).unwrap(),
            U256::from(888u64)
        );
        assert_eq!(
            stack.basic_account(recipient).unwrap().unwrap().balance,
            U256::from(550u64)
        );

        // 2. Advance to Block N+1 (height 401, hash 0x41) with fresh canonical state
        //    (slot_0=999, slot_1=0, recipient_bal=10): ZERO state from Block N may leak!
        let frame_n1 = sample_frame(Chain::EthereumMainnet, 401, 0x41, 0x40);
        stack
            .commit_canonical_block(&frame_n1, build_reader(999, 10))
            .expect("commit block N+1");
        let sim_n1 = build_sim(&frame_n1);

        let read_s0 = dummy_signed_call_tx(1, 0, contract, U256::ZERO, encode_sload_call(slot_0));
        let read_s1 = dummy_signed_call_tx(1, 0, contract, U256::ZERO, encode_sload_call(slot_1));
        let out_n1_s0 = stack
            .apply_pending_tx(
                sim_n1.share(),
                keccak256(&read_s0),
                read_s0.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("block N+1 read slot_0");
        let out_n1_s1 = stack
            .apply_pending_tx(
                sim_n1.share(),
                keccak256(&read_s1),
                read_s1.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("block N+1 read slot_1");
        assert_eq!(
            U256::from_be_slice(out_n1_s0.output.as_ref()),
            U256::from(999u64),
            "block N+1 must observe canonical slot_0=999, never leaked block N overlay 777"
        );
        assert_eq!(
            U256::from_be_slice(out_n1_s1.output.as_ref()),
            U256::ZERO,
            "block N+1 must observe canonical slot_1=0, never leaked block N pending write 888"
        );
        assert_eq!(
            stack.basic_account(recipient).unwrap().unwrap().balance,
            U256::from(10u64)
        );

        // Warm Block N+1 (Fork A) with mutated L1 + L2 state before reorging at the SAME height.
        let fork_a_l1 = dummy_signed_call_tx(
            1,
            0,
            contract,
            U256::ZERO,
            encode_sstore_call(slot_0, U256::from(5_555u64)),
        );
        stack
            .apply_preconf_subblock_with_senders(
                &sim_n1,
                PreconfSubblock {
                    parent_block_hash: frame_n1.header.hash,
                    payload_id: B256::repeat_byte(0x02),
                    preconf_index: 0,
                    timestamp_ms: 1_793_902_112_200,
                    txs_raw_rlp: &[fork_a_l1],
                },
                Some(&[sender]),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("fork A preconf 0");
        let fork_a_l2 = dummy_signed_call_tx(
            1,
            1,
            contract,
            U256::ZERO,
            encode_sstore_call(slot_1, U256::from(6_666u64)),
        );
        assert!(
            stack
                .apply_pending_tx(
                    sim_n1,
                    keccak256(&fork_a_l2),
                    fork_a_l2.as_ref(),
                    Some(sender),
                    commit_opts,
                )
                .expect("fork A pending write")
                .is_success()
        );

        // 3. Same-height reorg Fork A (height 401, hash 0x41) -> Fork B (height 401, hash 0x4F)
        //    with canonical state (slot_0=222, slot_1=0, recipient_bal=25).
        let frame_fork_b = sample_frame(Chain::EthereumMainnet, 401, 0x4F, 0x40);
        let new_pin = stack
            .handle_reorg(
                frame_fork_b.header,
                frame_fork_b.base_fee_per_gas,
                frame_fork_b.prevrandao,
                build_reader(222, 25),
            )
            .expect("reorg to fork B");
        assert_eq!(new_pin.reorg_epoch, 1);
        assert_eq!(new_pin.canonical_block_number, 401);
        assert_eq!(new_pin.canonical_block_hash, frame_fork_b.header.hash);

        let sim_fork_b = build_sim(&frame_fork_b);

        // Verify warm preconf session on Fork B reads clean Fork B state (never Fork A 5555/6666).
        let fork_b_l1_tx = dummy_signed_eip1559_tx(1, 0, recipient, U256::from(100u64));
        let fork_b_l1_res = stack
            .apply_preconf_subblock_with_senders(
                &sim_fork_b,
                PreconfSubblock {
                    parent_block_hash: frame_fork_b.header.hash,
                    payload_id: B256::repeat_byte(0x03),
                    preconf_index: 0,
                    timestamp_ms: 1_793_902_112_200,
                    txs_raw_rlp: &[fork_b_l1_tx],
                },
                Some(&[sender]),
                DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            )
            .expect("fork B preconf 0");
        assert!(matches!(fork_b_l1_res, PreconfApplyOutcome::Applied { .. }));

        // Verify warm pending session on Fork B reads exact Fork B storage & balance (0% stale).
        let read_b_s0 = dummy_signed_call_tx(1, 1, contract, U256::ZERO, encode_sload_call(slot_0));
        let read_b_s1 = dummy_signed_call_tx(1, 1, contract, U256::ZERO, encode_sload_call(slot_1));
        let out_b_s0 = stack
            .apply_pending_tx(
                sim_fork_b.share(),
                keccak256(&read_b_s0),
                read_b_s0.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("fork B read slot_0");
        let out_b_s1 = stack
            .apply_pending_tx(
                sim_fork_b,
                keccak256(&read_b_s1),
                read_b_s1.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("fork B read slot_1");
        assert_eq!(
            U256::from_be_slice(out_b_s0.output.as_ref()),
            U256::from(222u64),
            "fork B must observe canonical slot_0=222, never leaked fork A state 5555"
        );
        assert_eq!(
            U256::from_be_slice(out_b_s1.output.as_ref()),
            U256::ZERO,
            "fork B must observe canonical slot_1=0, never leaked fork A pending write 6666"
        );
        assert_eq!(
            stack.basic_account(recipient).unwrap().unwrap().balance,
            U256::from(125u64),
            "fork B recipient balance must equal canonical 25 + fork B L1 transfer 100"
        );
    }

    #[test]
    fn shared_code_cache_sharded_clock_bounds_and_multithreaded_parity() {
        use std::sync::Barrier;

        // 1. Capacity=1 edge case (minimum clamped from 0) must evict cleanly even when referenced.
        let tiny = SharedCodeCache::new(0);
        assert_eq!(tiny.capacity(), 1);
        let c1 = Bytes::from_static(&[0x60, 0x11, 0x00]);
        let h1 = keccak256(&c1);
        let c2 = Bytes::from_static(&[0x60, 0x22, 0x00]);
        let h2 = keccak256(&c2);
        tiny.insert_verified(h1, SimBytecode::from_stored(Bytes::clone(&c1)))
            .expect("insert c1");
        assert_eq!(tiny.len(), 1);
        assert!(tiny.get(&h1).is_some(), "touch sets referenced bit");
        // Duplicate insert must not inflate len.
        tiny.insert_verified(h1, SimBytecode::from_stored(Bytes::clone(&c1)))
            .expect("re-insert c1");
        assert_eq!(tiny.len(), 1);
        // Inserting c2 into cap=1 cache must sweep referenced bit and evict c1.
        tiny.insert_verified(h2, SimBytecode::from_stored(Bytes::clone(&c2)))
            .expect("insert c2");
        assert_eq!(tiny.len(), 1);
        assert!(tiny.get(&h1).is_none(), "c1 evicted in cap=1 cache");
        assert_eq!(
            tiny.get(&h2).expect("c2 retained").original_byte_slice(),
            c2.as_ref()
        );

        // 2. Sharded capacities (256 -> 16 shards, 1024 -> 32 shards, default 4096 -> 32 shards)
        //    must honor exact upper capacity bound under heavy eviction and 8-thread concurrent hits.
        for cap in [256usize, 1_024, DEFAULT_IMMUTABLE_CODE_CACHE_CAPACITY] {
            let cache = SharedCodeCache::new(cap);
            assert_eq!(cache.capacity(), cap);
            let total_entries = cap.min(512).saturating_add(128);
            let mut entries = Vec::with_capacity(total_entries);
            for i in 0..total_entries {
                let mut raw = [0u8; 16];
                raw[0] = 0x60;
                let idx_bytes = u64::try_from(i).unwrap_or(0).to_le_bytes();
                raw[1..9].copy_from_slice(&idx_bytes);
                let bytes = Bytes::copy_from_slice(&raw);
                let hash = keccak256(&bytes);
                cache
                    .insert_verified(hash, SimBytecode::from_stored(Bytes::clone(&bytes)))
                    .expect("insert verified bytecode");
                entries.push((hash, bytes));
            }
            assert!(
                cache.len() <= cache.capacity(),
                "sharded cache length {} must never exceed capacity {}",
                cache.len(),
                cache.capacity()
            );

            // Exercise 8 concurrent reader threads verifying byte-exact parity on every hit.
            let entries = Arc::new(entries);
            let barrier = Arc::new(Barrier::new(8));
            let mut handles = Vec::with_capacity(8);
            for tid in 0..8usize {
                let c = cache.share();
                let e = Arc::clone(&entries);
                let b = Arc::clone(&barrier);
                handles.push(thread::spawn(move || {
                    b.wait();
                    let mut hits = 0usize;
                    for step in 0..512usize {
                        let idx = step
                            .wrapping_mul(31)
                            .wrapping_add(tid.wrapping_mul(17))
                            .checked_rem(e.len())
                            .unwrap_or(0);
                        let (hash, expected) = e.get(idx).expect("entry in bounds");
                        if let Some(code) = c.get(hash) {
                            assert_eq!(
                                code.original_byte_slice(),
                                expected.as_ref(),
                                "bytecode payload mismatch under concurrent sharded reads"
                            );
                            hits = hits.saturating_add(1);
                        }
                    }
                    hits
                }));
            }
            let total_hits: usize = handles
                .into_iter()
                .map(|h| h.join().expect("reader thread"))
                .sum();
            assert!(total_hits > 0, "concurrent readers must observe cache hits");
        }
    }

    #[test]
    fn sharded_pinned_read_cache_concurrent_reads_and_full_clear_invalidation() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        let (handle, rx) = MdbxSnapshotHandle::channel_pair(
            Chain::Base,
            500,
            B256::repeat_byte(0x55),
            DEFAULT_STATE_CHANNEL_CAPACITY,
        );
        let worker_calls = Arc::new(AtomicUsize::new(0));
        let worker_calls_bg = Arc::clone(&worker_calls);
        let worker = thread::spawn(move || {
            while let Ok(req) = rx.recv() {
                let call_no = worker_calls_bg.fetch_add(1, AtomicOrdering::SeqCst);
                match req {
                    StateReadRequest::StorageAt {
                        address,
                        slot,
                        reply,
                    } => {
                        let val = U256::from(u64::from(address.0.0[19]))
                            .wrapping_add(slot)
                            .wrapping_add(U256::from(call_no));
                        let _ = reply.send(Ok(val));
                    }
                    StateReadRequest::BasicAccount { address, reply } => {
                        let nonce = u64::from(address.0.0[19]);
                        let _ = reply.send(Ok(Some(SimAccountInfo::new(
                            U256::from(nonce.saturating_mul(100)),
                            nonce,
                            KECCAK256_EMPTY,
                            None,
                        ))));
                    }
                    StateReadRequest::CodeByHash { reply, .. } => {
                        let _ = reply.send(Ok(SimBytecode::empty()));
                    }
                    StateReadRequest::BlockHash { number, reply } => {
                        let mut b = [0u8; 32];
                        b[..8].copy_from_slice(&number.to_le_bytes());
                        let _ = reply.send(Ok(B256::from(b)));
                    }
                }
            }
        });

        let mut expected_slots = Vec::with_capacity(128);
        for i in 0u8..64u8 {
            let mut raw = [0u8; 20];
            raw[0] = i.wrapping_mul(37);
            raw[19] = i;
            let addr = Address::from(raw);
            let acct = handle.basic_account(addr).expect("acct").expect("present");
            assert_eq!(acct.nonce, u64::from(i));
            for s in 0u64..2u64 {
                let slot = U256::from(u64::from(i).wrapping_mul(17).wrapping_add(s));
                let val = handle.storage_at(addr, slot).expect("populate storage");
                expected_slots.push((addr, slot, val));
            }
        }
        let populated_calls = worker_calls.load(AtomicOrdering::SeqCst);
        assert_eq!(populated_calls, 192);

        let expected_slots = Arc::new(expected_slots);
        let barrier = Arc::new(Barrier::new(8));
        let mut threads = Vec::with_capacity(8);
        for tid in 0..8usize {
            let h = handle.share();
            let slots = Arc::clone(&expected_slots);
            let b = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                b.wait();
                for step in 0..512usize {
                    let idx = step
                        .wrapping_add(tid.wrapping_mul(13))
                        .checked_rem(slots.len())
                        .unwrap_or(0);
                    let &(addr, slot, expected_val) = slots.get(idx).expect("slot in bounds");
                    assert_eq!(h.storage_at(addr, slot).expect("warm slot"), expected_val);
                    let acct = h.basic_account(addr).expect("warm acct").expect("cached");
                    assert_eq!(acct.nonce, u64::from(addr.0.0[19]));
                }
            }));
        }
        for t in threads {
            t.join().expect("reader thread");
        }
        assert_eq!(worker_calls.load(AtomicOrdering::SeqCst), populated_calls);

        // TMPO19-24: clear_cache MUST flush EVERY account and storage shard completely.
        handle.clear_cache();
        for &(addr, slot, old_val) in expected_slots.iter().take(64) {
            let refreshed = handle.storage_at(addr, slot).expect("post-clear storage");
            assert_ne!(refreshed, old_val, "post-clear read must miss all shards");
        }
        assert_eq!(
            worker_calls.load(AtomicOrdering::SeqCst),
            populated_calls.saturating_add(64)
        );
        drop(handle);
        worker.join().expect("worker join");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies cross-block commit and reorg reuse TLS warm sessions with zero extra code_by_hash reads and immediate prior-handle release"
    )]
    fn cross_block_and_reorg_reuse_warm_sessions_and_drop_prior_handle() {
        let sender = Address::repeat_byte(0x91);
        let contract = Address::repeat_byte(0x92);
        let slot_0 = U256::ZERO;
        let bytecode = Bytes::from_static(storage_rw_contract_bytecode());
        let code_hash = keccak256(&bytecode);

        let spawn_block_worker = |block_num: u64, hash_byte: u8, slot_val: U256| {
            let (handle, rx) = MdbxSnapshotHandle::channel_pair(
                Chain::EthereumMainnet,
                block_num,
                B256::repeat_byte(hash_byte),
                DEFAULT_STATE_CHANNEL_CAPACITY,
            );
            let code_clone = Bytes::clone(&bytecode);
            let worker = thread::spawn(move || {
                while let Ok(req) = rx.recv() {
                    match req {
                        StateReadRequest::BasicAccount { address, reply } => {
                            let resp = if address == sender {
                                Some(SimAccountInfo::new(
                                    U256::from(10_000_000_000_000_000_000u128),
                                    0,
                                    KECCAK256_EMPTY,
                                    None,
                                ))
                            } else if address == contract {
                                Some(SimAccountInfo::new(U256::ZERO, 1, code_hash, None))
                            } else {
                                None
                            };
                            let _ = reply.send(Ok(resp));
                        }
                        StateReadRequest::CodeByHash {
                            code_hash: req_hash,
                            reply,
                        } => {
                            if req_hash == code_hash {
                                let _ = reply
                                    .send(Ok(SimBytecode::from_stored(Bytes::clone(&code_clone))));
                            } else {
                                let _ = reply.send(Ok(SimBytecode::empty()));
                            }
                        }
                        StateReadRequest::StorageAt {
                            address,
                            slot,
                            reply,
                        } => {
                            let val = if address == contract && slot == slot_0 {
                                slot_val
                            } else {
                                U256::ZERO
                            };
                            let _ = reply.send(Ok(val));
                        }
                        StateReadRequest::BlockHash { number, reply } => {
                            let mut bytes = [0u8; 32];
                            bytes[..8].copy_from_slice(&number.to_le_bytes());
                            let _ = reply.send(Ok(B256::from(bytes)));
                        }
                    }
                }
            });
            (handle, worker)
        };

        let (handle_1, worker_1) = spawn_block_worker(500, 0x50, U256::from(101u64));
        let frame_1 = sample_frame(Chain::EthereumMainnet, 500, 0x50, 0x4F);
        let pin_1 = OverlayPin::from_block_frame(&frame_1, 0);
        let mut stack = StateOverlayStack::new(pin_1, CanonicalStateReader::MdbxLocal(handle_1));
        let mk_sim = |f: &CanonicalBlockFrame| {
            ChainSimulator::for_header(
                f.to_snapshot_header(),
                SimulationBlockMode::HypotheticalChildBlock {
                    next_block_number: f.header.number.saturating_add(1),
                    next_timestamp: f.header.timestamp.saturating_add(12),
                    next_base_fee: Some(1_000_000_000),
                },
                Address::repeat_byte(0xCC),
                BaseL1FeeConfig::zero(f.header.timestamp),
            )
            .expect("construct sim")
        };

        let sim_1 = mk_sim(&frame_1);
        let tx_sload_0 =
            dummy_signed_call_tx(1, 0, contract, U256::ZERO, encode_sload_call(slot_0));
        let tx_sload_1 =
            dummy_signed_call_tx(1, 1, contract, U256::ZERO, encode_sload_call(slot_0));
        let discard_opts = ReplayOptions::counterfactual(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

        // Warm both TLS preconf and pending sessions on block 500.
        assert!(matches!(
            stack
                .apply_preconf_subblock_with_senders(
                    &sim_1,
                    PreconfSubblock {
                        parent_block_hash: pin_1.canonical_block_hash,
                        payload_id: B256::repeat_byte(0xA1),
                        preconf_index: 0,
                        timestamp_ms: 1_793_902_200_200,
                        txs_raw_rlp: core::slice::from_ref(&tx_sload_0),
                    },
                    Some(&[sender]),
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .expect("preconf block 500"),
            PreconfApplyOutcome::Applied { .. }
        ));
        let pending_1 = stack
            .apply_pending_tx(
                sim_1.share(),
                keccak256(&tx_sload_1),
                tx_sload_1.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("pending block 500");
        assert_eq!(
            U256::from_be_slice(pending_1.output.as_ref()),
            U256::from(101u64)
        );

        let preconf_code_reads_1 = WARM_PRECONF_SESSION.with(|cell| {
            cell.borrow()
                .as_ref()
                .expect("warm preconf")
                .session
                .db_stats()
                .code_reads
        });
        let pending_code_reads_1 = WARM_PENDING_SESSION.with(|cell| {
            cell.borrow()
                .as_ref()
                .expect("warm pending")
                .session
                .db_stats()
                .code_reads
        });
        assert_eq!(preconf_code_reads_1, 1);
        assert_eq!(pending_code_reads_1, 1);

        // Advance to block 501: worker_1 MUST terminate immediately (anchor updated in place!).
        let (handle_2, worker_2) = spawn_block_worker(501, 0x51, U256::from(202u64));
        let frame_2 = sample_frame(Chain::EthereumMainnet, 501, 0x51, 0x50);
        let pin_2 = stack
            .commit_canonical_block(&frame_2, CanonicalStateReader::MdbxLocal(handle_2))
            .expect("commit block 501");
        worker_1
            .join()
            .expect("prior MDBX worker must exit immediately upon commit_canonical_block");

        let sim_2 = mk_sim(&frame_2);
        assert!(matches!(
            stack
                .apply_preconf_subblock_with_senders(
                    &sim_2,
                    PreconfSubblock {
                        parent_block_hash: pin_2.canonical_block_hash,
                        payload_id: B256::repeat_byte(0xA2),
                        preconf_index: 0,
                        timestamp_ms: 1_793_902_212_200,
                        txs_raw_rlp: core::slice::from_ref(&tx_sload_0),
                    },
                    Some(&[sender]),
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .expect("preconf block 501"),
            PreconfApplyOutcome::Applied { .. }
        ));
        let pending_2 = stack
            .apply_pending_tx(
                sim_2.share(),
                keccak256(&tx_sload_1),
                tx_sload_1.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("pending block 501");
        assert_eq!(
            U256::from_be_slice(pending_2.output.as_ref()),
            U256::from(202u64)
        );

        // Both warm sessions MUST have been reused with ZERO additional code_by_hash reads.
        let preconf_code_reads_2 = WARM_PRECONF_SESSION.with(|cell| {
            cell.borrow()
                .as_ref()
                .expect("warm preconf")
                .session
                .db_stats()
                .code_reads
        });
        let pending_code_reads_2 = WARM_PENDING_SESSION.with(|cell| {
            cell.borrow()
                .as_ref()
                .expect("warm pending")
                .session
                .db_stats()
                .code_reads
        });
        assert_eq!(preconf_code_reads_2, preconf_code_reads_1);
        assert_eq!(pending_code_reads_2, pending_code_reads_1);

        // Reorg to Fork B at block 501 with identical header fields (`TMPO19-24`).
        let (handle_3, worker_3) = spawn_block_worker(501, 0x99, U256::from(303u64));
        let mut fork_b_header = frame_2.header;
        fork_b_header.hash = B256::repeat_byte(0x99);
        let pin_3 = stack
            .handle_reorg(
                fork_b_header,
                frame_2.base_fee_per_gas,
                frame_2.prevrandao,
                CanonicalStateReader::MdbxLocal(handle_3),
            )
            .expect("reorg to fork B");
        worker_2
            .join()
            .expect("prior MDBX worker must exit immediately upon handle_reorg");

        // Intentionally reuse identical `sim_2` (same block number, timestamp, base fee,
        // prevrandao, gas limit -> `same_execution_env == true`) to test `TMPO19-24` flush!
        assert!(matches!(
            stack
                .apply_preconf_subblock_with_senders(
                    &sim_2,
                    PreconfSubblock {
                        parent_block_hash: pin_3.canonical_block_hash,
                        payload_id: B256::repeat_byte(0xA3),
                        preconf_index: 0,
                        timestamp_ms: 1_793_902_212_200,
                        txs_raw_rlp: core::slice::from_ref(&tx_sload_0),
                    },
                    Some(&[sender]),
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .expect("preconf fork B"),
            PreconfApplyOutcome::Applied { .. }
        ));
        let pending_3 = stack
            .apply_pending_tx(
                sim_2.share(),
                keccak256(&tx_sload_1),
                tx_sload_1.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("pending fork B");
        assert_eq!(
            U256::from_be_slice(pending_3.output.as_ref()),
            U256::from(303u64),
            "identical-header same-height reorg MUST flush stale L0 storage reads (TMPO19-24)"
        );

        let preconf_code_reads_3 = WARM_PRECONF_SESSION.with(|cell| {
            cell.borrow()
                .as_ref()
                .expect("warm preconf")
                .session
                .db_stats()
                .code_reads
        });
        let pending_code_reads_3 = WARM_PENDING_SESSION.with(|cell| {
            cell.borrow()
                .as_ref()
                .expect("warm pending")
                .session
                .db_stats()
                .code_reads
        });
        assert_eq!(preconf_code_reads_3, preconf_code_reads_1);
        assert_eq!(pending_code_reads_3, pending_code_reads_1);

        drop(stack);
        worker_3
            .join()
            .expect("final MDBX worker must exit cleanly on stack drop");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "proves mid-flight replay error poisoning and cross-thread block advance hitting preconf index > 0"
    )]
    fn mid_flight_error_poison_and_cross_thread_index_gt_zero_resync() {
        let sender = Address::repeat_byte(0x95);
        let contract = Address::repeat_byte(0x96);
        let slot_0 = U256::ZERO;

        let mk_reader = move |slot_val: U256| {
            let mut snap = OfflineWitnessSnapshot::new();
            snap.insert_eoa(sender, U256::from(10_000_000_000_000_000_000u128), 0);
            snap.insert_contract(contract, storage_rw_contract_bytecode(), U256::ZERO, 1);
            snap.insert_storage(contract, slot_0, slot_val);
            CanonicalStateReader::InMemoryFixture(OfflineWitnessDb::new(
                snap,
                WitnessMissPolicy::AllowEmptyAccountLookup,
            ))
        };
        let mk_sim = |f: &CanonicalBlockFrame| {
            ChainSimulator::for_header(
                f.to_snapshot_header(),
                SimulationBlockMode::HypotheticalChildBlock {
                    next_block_number: f.header.number.saturating_add(1),
                    next_timestamp: f.header.timestamp.saturating_add(12),
                    next_base_fee: Some(1_000_000_000),
                },
                Address::repeat_byte(0xCC),
                BaseL1FeeConfig::zero(f.header.timestamp),
            )
            .expect("construct sim")
        };

        let frame_1 = sample_frame(Chain::EthereumMainnet, 600, 0x60, 0x5F);
        let pin_1 = OverlayPin::from_block_frame(&frame_1, 0);
        let mut stack = StateOverlayStack::new(pin_1, mk_reader(U256::from(111u64)));
        let sim_1 = mk_sim(&frame_1);
        let tx_sload_0 =
            dummy_signed_call_tx(1, 0, contract, U256::ZERO, encode_sload_call(slot_0));
        let tx_bad = Bytes::from_static(&[0x02, 0xFF, 0x00]);
        let discard_opts = ReplayOptions::counterfactual(256, DEFAULT_SIM_MEMORY_LIMIT_BYTES);

        // Warm both sessions on block 600, then trigger mid-flight decode errors on both.
        assert!(matches!(
            stack
                .apply_preconf_subblock_with_senders(
                    &sim_1,
                    PreconfSubblock {
                        parent_block_hash: pin_1.canonical_block_hash,
                        payload_id: B256::repeat_byte(0xB1),
                        preconf_index: 0,
                        timestamp_ms: 1_793_902_300_200,
                        txs_raw_rlp: core::slice::from_ref(&tx_sload_0),
                    },
                    Some(&[sender]),
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .expect("preconf 0 block 600"),
            PreconfApplyOutcome::Applied { .. }
        ));
        assert!(
            stack
                .apply_preconf_subblock_with_senders(
                    &sim_1,
                    PreconfSubblock {
                        parent_block_hash: pin_1.canonical_block_hash,
                        payload_id: B256::repeat_byte(0xB1),
                        preconf_index: 1,
                        timestamp_ms: 1_793_902_300_400,
                        txs_raw_rlp: core::slice::from_ref(&tx_bad),
                    },
                    Some(&[sender]),
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .is_err(),
            "malformed tx at index 1 must error and poison warm preconf session"
        );
        assert!(
            stack
                .apply_pending_tx(
                    sim_1.share(),
                    keccak256(&tx_bad),
                    tx_bad.as_ref(),
                    Some(sender),
                    discard_opts,
                )
                .is_err(),
            "malformed pending tx must error and poison warm pending session"
        );

        // Move stack to another thread to advance to block 601 and apply preconf index 0.
        let frame_2 = sample_frame(Chain::EthereumMainnet, 601, 0x61, 0x60);
        let sim_2 = mk_sim(&frame_2);
        let tx_write_777 = dummy_signed_call_tx(
            1,
            0,
            contract,
            U256::ZERO,
            encode_sstore_call(slot_0, U256::from(777u64)),
        );
        let sim_2_bg = sim_2.share();
        let tx_write_bg = Bytes::clone(&tx_write_777);
        let mut stack = thread::spawn(move || {
            let pin_2 = stack
                .commit_canonical_block(&frame_2, mk_reader(U256::from(222u64)))
                .expect("commit block 601 on worker thread");
            assert!(matches!(
                stack
                    .apply_preconf_subblock_with_senders(
                        &sim_2_bg,
                        PreconfSubblock {
                            parent_block_hash: pin_2.canonical_block_hash,
                            payload_id: B256::repeat_byte(0xB2),
                            preconf_index: 0,
                            timestamp_ms: 1_793_902_312_200,
                            txs_raw_rlp: &[tx_write_bg],
                        },
                        Some(&[sender]),
                        DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                    )
                    .expect("preconf 0 block 601 on worker thread"),
                PreconfApplyOutcome::Applied { .. }
            ));
            stack
        })
        .join()
        .expect("worker thread join");

        // Back on the original thread (whose TLS warm preconf session was poisoned at block 600),
        // hit preconf index 1 directly and verify exact block 601 + index 0 state parity!
        let tx_sload_1 =
            dummy_signed_call_tx(1, 1, contract, U256::ZERO, encode_sload_call(slot_0));
        assert!(matches!(
            stack
                .apply_preconf_subblock_with_senders(
                    &sim_2,
                    PreconfSubblock {
                        parent_block_hash: stack.pin.canonical_block_hash,
                        payload_id: B256::repeat_byte(0xB2),
                        preconf_index: 1,
                        timestamp_ms: 1_793_902_312_400,
                        txs_raw_rlp: core::slice::from_ref(&tx_sload_1),
                    },
                    Some(&[sender]),
                    DEFAULT_SIM_MEMORY_LIMIT_BYTES,
                )
                .expect("preconf 1 block 601 on original thread"),
            PreconfApplyOutcome::Applied { .. }
        ));
        let tx_sload_2 =
            dummy_signed_call_tx(1, 2, contract, U256::ZERO, encode_sload_call(slot_0));
        let pending_read = stack
            .apply_pending_tx(
                sim_2.share(),
                keccak256(&tx_sload_2),
                tx_sload_2.as_ref(),
                Some(sender),
                discard_opts,
            )
            .expect("pending read after recovery");
        assert_eq!(
            U256::from_be_slice(pending_read.output.as_ref()),
            U256::from(777u64)
        );
    }

    #[test]
    fn pinned_read_cache_dirty_shard_bitmask_clears_sparse_and_block_hash_entries() {
        let cache = PinnedReadCache::default();
        // Empty clear must succeed without touching any shard.
        cache.clear();
        assert_eq!(cache.dirty.0.accounts.load(Ordering::Acquire), 0);
        assert_eq!(cache.dirty.0.storage.load(Ordering::Acquire), 0);
        assert!(!cache.dirty.0.block_hashes.load(Ordering::Acquire));

        let addr = Address::repeat_byte(0x7A);
        let slot = U256::from(42u64);
        let acct_idx = account_shard_index(addr);
        let slot_idx = storage_shard_index(addr, slot);

        for round in 0u64..3u64 {
            cache.insert_account(
                acct_idx,
                addr,
                Some(SimAccountInfo::from_balance(U256::from(round))),
            );
            cache.insert_storage(slot_idx, (addr, slot), U256::from(round.saturating_add(1)));
            cache.insert_block_hash(round, B256::repeat_byte(0x5A));
            assert_ne!(cache.dirty.0.accounts.load(Ordering::Acquire), 0);
            assert_ne!(cache.dirty.0.storage.load(Ordering::Acquire), 0);
            assert!(cache.dirty.0.block_hashes.load(Ordering::Acquire));

            cache.clear();
            assert!(
                cache
                    .account_shard_by_index(acct_idx)
                    .read()
                    .get(&addr)
                    .is_none()
            );
            assert!(
                cache
                    .storage_shard_by_index(slot_idx)
                    .read()
                    .get(&(addr, slot))
                    .is_none()
            );
            assert!(cache.block_hashes.0.read().get(&round).is_none());
            assert_eq!(cache.dirty.0.accounts.load(Ordering::Acquire), 0);
            assert_eq!(cache.dirty.0.storage.load(Ordering::Acquire), 0);
            assert!(!cache.dirty.0.block_hashes.load(Ordering::Acquire));
        }
    }
}
