//! Stage-1 microsecond transaction pre-filter (`< 50 µs` p99, zero hot-path allocations).
//!
//! Combines a lazy-allocated 64 KiB cache-resident blocked Bloom filter, compact open-addressed
//! critical-selector and address/storage-slot watchlists, unknown-wrapper Tier-A promotion, and
//! per-category incrementally cached `SentinelWatchlistSync` tracking (`SPEC-14 §2.4 & §3.2`,
//! `W9153`).

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

use alloy_primitives::{Address, B256};
use hashbrown::HashSet;
use hpm_domain::Chain;
use hpm_exex_core::{SentinelWatchlistSync, WatchlistAck};
use hpm_pool_state::{AddressBytes, B256Bytes};

use crate::error::SentinelWarning;

/// Number of 64-byte (512-bit = 8 × `u64`) cache-line blocks in the 64 KiB blocked Bloom filter.
pub const BLOOM_NUM_BLOCKS: usize = 1_024;

/// Number of `u64` words per 64-byte cache-line Bloom block.
pub const BLOOM_WORDS_PER_BLOCK: usize = 8;

/// Total `u64` words in the 64 KiB blocked Bloom filter (`8_192 × 8 B = 65,536 B`).
pub const BLOOM_TOTAL_WORDS: usize = BLOOM_NUM_BLOCKS * BLOOM_WORDS_PER_BLOCK;

/// Minimum transaction gas limit required before unknown-wrapper Tier-A ONNX promotion
/// (`SPEC-14 §3.2`).
pub const WRAPPER_PROMOTION_MIN_GAS_LIMIT: u64 = 150_000;

/// Maximum target contract age in blocks considered "fresh / unverified" for Tier-A promotion
/// (`SPEC-14 §3.2`).
pub const WRAPPER_PROMOTION_MAX_AGE_BLOCKS: u64 = 50_000;

/// Canonical critical admin, `DeFi` exploit, and approval 4-byte selectors preloaded into every
/// [`WatchlistRegistry`] (`SPEC-14 §3.2`).
pub const DEFAULT_CRITICAL_SELECTORS: [[u8; 4]; 18] = [
    [0x36, 0x59, 0xcf, 0xe6], // upgradeTo(address)
    [0x4f, 0x1e, 0xf2, 0x86], // upgradeToAndCall(address,bytes)
    [0x1f, 0x93, 0x1c, 0x1c], // diamondCut((address,uint8,bytes4[])[],address,bytes)
    [0x84, 0x56, 0xcb, 0x59], // pause()
    [0x3f, 0x4b, 0xa8, 0x3a], // unpause()
    [0x7a, 0xdb, 0xf6, 0x20], // setOracle(address)
    [0x72, 0x4e, 0x78, 0xda], // setPriceFeed(address,address)
    [0xab, 0x9c, 0x4b, 0x5d], // flashLoan(address,address[],uint256[],uint256[],address,bytes,uint16)
    [0x5c, 0xff, 0xe9, 0xde], // flashLoan(address,address,uint256,bytes) (ERC-3156)
    [0x02, 0x2c, 0x0d, 0x9f], // swap(uint256,uint256,address,bytes) (UniV2)
    [0x12, 0x8a, 0xcb, 0x08], // swap(address,bool,int256,uint160,bytes) (UniV3/CLMM)
    [0x89, 0xaf, 0xcb, 0x44], // burn(address)
    [0x2e, 0x1a, 0x7d, 0x4d], // withdraw(uint256)
    [0xba, 0x08, 0x76, 0x52], // redeem(uint256,address,address)
    [0x00, 0xa7, 0x18, 0xa9], // liquidationCall(address,address,address,uint256,bool)
    [0x09, 0x5e, 0xa7, 0xb3], // approve(address,uint256)
    [0xa2, 0x2c, 0xb4, 0x65], // setApprovalForAll(address,bool)
    [0x6a, 0x76, 0x12, 0x02], // execTransaction(...) (Safe)
];

/// Cache-line-blocked 64 KiB Bloom filter (`1_024` blocks × `512` bits) providing zero-allocation,
/// false-negative-free membership prefiltering in nanoseconds (`SPEC-14 §3.2`).
#[derive(Clone, Debug)]
pub struct BlockedBloomFilter {
    blocks: Box<[[u64; BLOOM_WORDS_PER_BLOCK]]>,
    inserted_count: usize,
}

impl Default for BlockedBloomFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockedBloomFilter {
    /// Creates an empty 64 KiB blocked Bloom filter, deferring heap allocation until first insert.
    #[must_use]
    pub fn new() -> Self {
        Self {
            blocks: Box::default(),
            inserted_count: 0,
        }
    }

    /// Clears all bits in place without reallocating.
    pub fn clear(&mut self) {
        if self.inserted_count > 0 {
            self.blocks.fill([0u64; BLOOM_WORDS_PER_BLOCK]);
            self.inserted_count = 0;
        }
    }

    /// Number of key insertions recorded since creation or last [`Self::clear`].
    #[must_use]
    pub const fn inserted_count(&self) -> usize {
        self.inserted_count
    }

    /// Inserts a 20-byte EVM [`Address`] into the blocked Bloom filter.
    #[inline]
    pub fn insert_address(&mut self, addr: Address) {
        self.insert_hash64(mix_address_64(addr));
    }

    /// Tests whether a 20-byte EVM [`Address`] may be present (zero false negatives).
    #[must_use]
    #[inline]
    pub fn might_contain_address(&self, addr: Address) -> bool {
        if self.inserted_count == 0 {
            return false;
        }
        self.probe_hash64(mix_address_64(addr))
    }

    /// Inserts a `(contract, storage_slot)` pair into the blocked Bloom filter.
    #[inline]
    pub fn insert_storage_slot(&mut self, addr: Address, slot: B256) {
        self.insert_hash64(mix_storage_slot_64(addr, slot));
    }

    /// Tests whether `(contract, storage_slot)` may be present (zero false negatives).
    #[must_use]
    #[inline]
    pub fn might_contain_storage_slot(&self, addr: Address, slot: B256) -> bool {
        if self.inserted_count == 0 {
            return false;
        }
        self.probe_hash64(mix_storage_slot_64(addr, slot))
    }

    #[inline]
    fn insert_hash64(&mut self, h: u64) {
        if self.blocks.is_empty() {
            self.blocks = vec![[0u64; BLOOM_WORDS_PER_BLOCK]; BLOOM_NUM_BLOCKS].into_boxed_slice();
        }
        let block_idx = usize::try_from(h & 1_023).unwrap_or(0);
        if let Some(block) = self.blocks.get_mut(block_idx) {
            for shift in [10u32, 19, 28, 37] {
                let bit_in_block = usize::try_from((h >> shift) & 511).unwrap_or(0);
                let word_offset = bit_in_block >> 6;
                let bit_offset = u32::try_from(bit_in_block & 63).unwrap_or(0);
                if let Some(word) = block.get_mut(word_offset) {
                    *word |= 1u64 << bit_offset;
                }
            }
        }
        self.inserted_count = self.inserted_count.saturating_add(1);
    }

    #[inline]
    fn probe_hash64(&self, h: u64) -> bool {
        let block_idx = usize::try_from(h & 1_023).unwrap_or(0);
        let Some(block) = self.blocks.get(block_idx) else {
            return false;
        };
        let w0 = block
            .get(usize::try_from((h >> 16) & 7).unwrap_or(0))
            .copied()
            .unwrap_or(0);
        if (w0 & (1u64 << ((h >> 10) & 63))) == 0 {
            return false;
        }
        let w1 = block
            .get(usize::try_from((h >> 25) & 7).unwrap_or(0))
            .copied()
            .unwrap_or(0);
        if (w1 & (1u64 << ((h >> 19) & 63))) == 0 {
            return false;
        }
        let w2 = block
            .get(usize::try_from((h >> 34) & 7).unwrap_or(0))
            .copied()
            .unwrap_or(0);
        if (w2 & (1u64 << ((h >> 28) & 63))) == 0 {
            return false;
        }
        let w3 = block
            .get(usize::try_from((h >> 43) & 7).unwrap_or(0))
            .copied()
            .unwrap_or(0);
        (w3 & (1u64 << ((h >> 37) & 63))) != 0
    }
}

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
const fn mix_address_64(addr: Address) -> u64 {
    let b = addr.0.0;
    let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], 20, 0, 0, 0]);
    splitmix64(w0 ^ w1.rotate_left(19) ^ w2.wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

#[inline]
const fn mix_storage_slot_64(addr: Address, slot: B256) -> u64 {
    let base = mix_address_64(addr);
    let s = slot.0;
    let s0 = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
    let s1 = u64::from_le_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]);
    let s2 = u64::from_le_bytes([s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23]]);
    let s3 = u64::from_le_bytes([s[24], s[25], s[26], s[27], s[28], s[29], s[30], s[31]]);
    splitmix64(base ^ s0 ^ s1.rotate_left(17) ^ s2.rotate_left(31) ^ s3.rotate_left(47))
}

/// Specific reason a transaction passed Stage-1 direct watchlist admission.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Stage-1 direct watchlist hit reason ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DirectHitReason {
    /// `tx.to` matched a watched pool, protocol, proxy, oracle, bridge, token, or custody account.
    WatchedTargetAddress,
    /// `tx.from` matched a watched custody account or privileged entity.
    WatchedSenderAddress,
    /// An EIP-2930 `access_list` address matched the watched set.
    WatchedAccessListAddress,
    /// An EIP-2930 `access_list` `(address, slot)` matched a watched storage slot.
    WatchedStorageSlot,
    /// `tx.input` matched a critical selector targeting a watched or monitored entity.
    CriticalSelectorOnWatchedTarget,
}

/// Specific reason an unmatched transaction was routed to ONNX Tier-A pre-execution triage
/// (`SPEC-14 §3.2`, `SENT-004`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Stage-1 unknown-wrapper Tier-A promotion ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WrapperEscalationReason {
    /// Contract deployment (`tx.to == None`) with `gas_limit >= 150_000`.
    ContractCreation,
    /// Unpinned fresh contract target (`target_code_len > 0 && age <= 50_000 && gas >= 150_000`).
    FreshUnverifiedWrapper,
    /// Target account carries an EIP-7702 delegation designator (`0xef0100`) with high gas.
    Eip7702DelegatedTarget,
}

/// Zero-allocation Stage-1 pre-filter verdict for a candidate transaction.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed three-way Stage-1 prefilter verdict ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrefilterDecision {
    /// Irrelevant transaction — skip Stage-2 `evm2` and ONNX completely (`>99%` of traffic).
    Skip,
    /// Direct watchlist hit — admit immediately to Stage-2 counterfactual `evm2` simulation.
    AdmitDirect {
        /// Primary direct-hit classification.
        reason: DirectHitReason,
        /// Matched watched contract/custody address, if applicable.
        matched_address: Option<Address>,
        /// Matched 4-byte critical selector, if present.
        matched_selector: Option<[u8; 4]>,
    },
    /// Unknown/fresh wrapper candidate — route to ONNX Tier A (`< 0.5 ms` budget) for Stage-2
    /// escalation decision.
    ProbeOnnxTierA {
        /// Unknown-wrapper promotion reason.
        reason: WrapperEscalationReason,
    },
}

/// Zero-copy borrowed transaction view passed into [`WatchlistRegistry::filter_tx`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateTxSummary<'a> {
    /// Transaction hash.
    pub tx_hash: B256,
    /// Transaction sender (`from`).
    pub from: Address,
    /// Destination contract (`None` for contract deployment).
    pub to: Option<Address>,
    /// Raw calldata or initcode slice.
    pub input: &'a [u8],
    /// Transaction gas limit.
    pub gas_limit: u64,
    /// EIP-2930 access-list addresses.
    pub access_list_addresses: &'a [Address],
    /// EIP-2930 access-list `(address, storage_key)` pairs.
    pub access_list_slots: &'a [(Address, B256)],
    /// Observed runtime bytecode length of `tx.to` (`0` for EOAs or deployments).
    pub target_code_len: usize,
    /// Estimated age in blocks since `tx.to` was deployed (`0` if newly deployed / unknown).
    pub target_age_blocks: u64,
    /// `true` iff `tx.to` carries an EIP-7702 delegation designator (`0xef0100`).
    pub is_eip7702_delegated: bool,
}

/// Capacity of the compact open-addressed L1-resident critical selector table (`<= 32` entries).
const FAST_SELECTOR_TABLE_LEN: usize = 64;
const FAST_SELECTOR_SHIFT: u32 = 26;
const FAST_SELECTOR_MAX_LOAD: usize = 32;
const OVERFLOW_SELECTOR_INIT_LEN: usize = 128;
const OVERFLOW_SELECTOR_INIT_SHIFT: u32 = 25;
const MAX_INCREMENTAL_SYNC_INSERTS: u8 = 16;
const MAX_INCREMENTAL_SYNC_LEN: usize = 4_096;
const RADIX_SORT_THRESHOLD: usize = 128;

/// Per-category lazily initialized sorted cache backing [`WatchlistRegistry::to_watchlist_sync`].
///
/// Supports bounded `O(log n + n)` incremental sorted inserts on single-item live updates while
/// falling back to one-shot bulk rebuilds on large mutation bursts without invalidating sibling
/// categories.
#[derive(Debug)]
struct SortedSyncCache<T> {
    cache: OnceLock<Vec<T>>,
    inc_edits: AtomicU8,
}

impl<T: Copy + Ord> SortedSyncCache<T> {
    const fn new() -> Self {
        Self {
            cache: OnceLock::new(),
            inc_edits: AtomicU8::new(0),
        }
    }

    #[inline]
    fn on_insert(&mut self, item: T) {
        if let Some(sorted) = self.cache.get_mut() {
            if sorted.len() < MAX_INCREMENTAL_SYNC_LEN
                && self.inc_edits.fetch_add(1, Ordering::Relaxed) < MAX_INCREMENTAL_SYNC_INSERTS
            {
                if let Err(pos) = sorted.binary_search(&item) {
                    sorted.insert(pos, item);
                }
            } else {
                self.cache = OnceLock::new();
                *self.inc_edits.get_mut() = 0;
            }
        }
    }

    #[inline]
    fn snapshot_with<F: FnOnce() -> Vec<T>>(&self, build: F) -> Vec<T> {
        let cached = self.cache.get_or_init(build);
        self.inc_edits.store(0, Ordering::Relaxed);
        Vec::from(cached.as_slice())
    }
}

fn default_fast_selectors() -> &'static [u32; FAST_SELECTOR_TABLE_LEN] {
    static TABLE: OnceLock<[u32; FAST_SELECTOR_TABLE_LEN]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u32; FAST_SELECTOR_TABLE_LEN];
        for sel in DEFAULT_CRITICAL_SELECTORS {
            let val = u32::from_be_bytes(sel);
            let _ = insert_selector_slot(&mut table, FAST_SELECTOR_SHIFT, val);
        }
        table
    })
}

/// Stage-1 microsecond fast-filter and bi-directional `ExEx` #2 watchlist registry
/// (`SPEC-14 §2.4 & §3.2`).
#[derive(Debug)]
pub struct WatchlistRegistry {
    chain: Chain,
    revision: u64,
    acked_revision: u64,
    address_bloom: BlockedBloomFilter,
    slot_bloom: BlockedBloomFilter,
    all_watched_addresses: HashSet<Address>,
    watched_pools: HashSet<Address>,
    watched_singleton_pool_ids: HashSet<B256>,
    watched_protocols_and_proxies: HashSet<Address>,
    watched_oracles: HashSet<Address>,
    watched_bridges: HashSet<Address>,
    watched_tokens: HashSet<Address>,
    watched_custody_accounts: HashSet<Address>,
    watched_storage_slots: HashSet<(Address, B256)>,
    manifest_pinned_targets: HashSet<Address>,
    fast_selectors: [u32; FAST_SELECTOR_TABLE_LEN],
    fast_selector_count: usize,
    fast_selector_has_zero: bool,
    overflow_selectors: Box<[u32]>,
    overflow_selector_shift: u32,
    overflow_selector_count: usize,
    pools_sync_cache: SortedSyncCache<AddressBytes>,
    singleton_pool_ids_sync_cache: SortedSyncCache<B256Bytes>,
    protocols_sync_cache: SortedSyncCache<AddressBytes>,
    oracles_sync_cache: SortedSyncCache<AddressBytes>,
    bridges_sync_cache: SortedSyncCache<AddressBytes>,
    custody_sync_cache: SortedSyncCache<AddressBytes>,
}

impl WatchlistRegistry {
    /// Creates a new [`WatchlistRegistry`] for `chain` preloaded with
    /// [`DEFAULT_CRITICAL_SELECTORS`].
    #[must_use]
    pub fn new(chain: Chain) -> Self {
        Self {
            chain,
            revision: 0,
            acked_revision: 0,
            address_bloom: BlockedBloomFilter::new(),
            slot_bloom: BlockedBloomFilter::new(),
            all_watched_addresses: HashSet::new(),
            watched_pools: HashSet::new(),
            watched_singleton_pool_ids: HashSet::new(),
            watched_protocols_and_proxies: HashSet::new(),
            watched_oracles: HashSet::new(),
            watched_bridges: HashSet::new(),
            watched_tokens: HashSet::new(),
            watched_custody_accounts: HashSet::new(),
            watched_storage_slots: HashSet::new(),
            manifest_pinned_targets: HashSet::new(),
            fast_selectors: *default_fast_selectors(),
            fast_selector_count: DEFAULT_CRITICAL_SELECTORS.len(),
            fast_selector_has_zero: false,
            overflow_selectors: Box::default(),
            overflow_selector_shift: 0,
            overflow_selector_count: 0,
            pools_sync_cache: SortedSyncCache::new(),
            singleton_pool_ids_sync_cache: SortedSyncCache::new(),
            protocols_sync_cache: SortedSyncCache::new(),
            oracles_sync_cache: SortedSyncCache::new(),
            bridges_sync_cache: SortedSyncCache::new(),
            custody_sync_cache: SortedSyncCache::new(),
        }
    }

    /// Returns the chain bound to this watchlist.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// Returns the current monotonic watchlist revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the highest watchlist revision acknowledged by `ExEx` #2 (`hpm-exex-indexer`).
    #[must_use]
    pub const fn acked_revision(&self) -> u64 {
        self.acked_revision
    }

    /// Returns `true` iff `ExEx` #2 has acknowledged the latest active watchlist revision.
    #[must_use]
    pub const fn is_synced(&self) -> bool {
        self.acked_revision >= self.revision
    }

    /// Returns a [`SentinelWarning::WatchlistUnsynced`] (`W9153`) warning when `ExEx` #2 lags
    /// behind the active watchlist revision.
    #[must_use]
    pub const fn check_sync_warning(&self) -> Option<SentinelWarning> {
        if self.acked_revision < self.revision {
            Some(SentinelWarning::WatchlistUnsynced {
                chain: self.chain,
                active_revision: self.revision,
                acked_revision: self.acked_revision,
            })
        } else {
            None
        }
    }

    /// Registers an AMM pool address and increments [`Self::revision`].
    pub fn watch_pool(&mut self, pool: Address) {
        if self.watched_pools.insert(pool) {
            self.insert_watched_address(pool);
            self.pools_sync_cache.on_insert(AddressBytes::from(pool));
            self.bump_revision();
        }
    }

    /// Registers a singleton pool identifier (Uniswap v4 / Balancer / `PancakeSwap` Infinity) and
    /// increments [`Self::revision`].
    pub fn watch_singleton_pool_id(&mut self, pool_id: B256) {
        if self.watched_singleton_pool_ids.insert(pool_id) {
            self.singleton_pool_ids_sync_cache
                .on_insert(B256Bytes::from(pool_id));
            self.bump_revision();
        }
    }

    /// Registers a protocol, vault, lending market, or proxy/beacon/diamond address.
    pub fn watch_protocol_or_proxy(&mut self, addr: Address) {
        if self.watched_protocols_and_proxies.insert(addr) {
            self.insert_watched_address(addr);
            self.protocols_sync_cache
                .on_insert(AddressBytes::from(addr));
            self.bump_revision();
        }
    }

    /// Registers a price oracle contract address.
    pub fn watch_oracle(&mut self, oracle: Address) {
        if self.watched_oracles.insert(oracle) {
            self.insert_watched_address(oracle);
            self.oracles_sync_cache
                .on_insert(AddressBytes::from(oracle));
            self.bump_revision();
        }
    }

    /// Registers a bridge portal, spoke, router, or ISM contract address.
    pub fn watch_bridge(&mut self, bridge: Address) {
        if self.watched_bridges.insert(bridge) {
            self.insert_watched_address(bridge);
            self.bridges_sync_cache
                .on_insert(AddressBytes::from(bridge));
            self.bump_revision();
        }
    }

    /// Registers an underlying or receipt ERC-20 token contract address.
    pub fn watch_token(&mut self, token: Address) {
        if self.watched_tokens.insert(token) {
            self.insert_watched_address(token);
            self.bump_revision();
        }
    }

    /// Registers a holder custody account (Safe, Makina Caliber, or EOA).
    pub fn watch_custody_account(&mut self, account: Address) {
        if self.watched_custody_accounts.insert(account) {
            self.insert_watched_address(account);
            self.custody_sync_cache
                .on_insert(AddressBytes::from(account));
            self.bump_revision();
        }
    }

    /// Registers a specific `(contract, storage_slot)` pair (e.g., EIP-1967 implementation slot).
    pub fn watch_storage_slot(&mut self, contract: Address, slot: B256) {
        if self.watched_storage_slots.insert((contract, slot)) {
            self.slot_bloom.insert_storage_slot(contract, slot);
            self.bump_revision();
        }
    }

    /// Registers a manifest-pinned target address so benign verified contracts are not promoted
    /// as unknown wrappers when they do not touch watched assets.
    pub fn register_manifest_pinned_target(&mut self, addr: Address) {
        self.manifest_pinned_targets.insert(addr);
    }

    /// Registers an additional 4-byte critical selector in the compact open-addressed lookup table
    /// (spilling seamlessly from the 64-slot L1 inline array into a dynamically sized flat table
    /// above 32 distinct non-zero selectors).
    pub fn register_critical_selector(&mut self, selector: [u8; 4]) {
        let val = u32::from_be_bytes(selector);
        if val == 0 {
            self.fast_selector_has_zero = true;
            return;
        }
        if self.overflow_selectors.is_empty() {
            if self.fast_selector_count < FAST_SELECTOR_MAX_LOAD {
                if insert_selector_slot(&mut self.fast_selectors, FAST_SELECTOR_SHIFT, val) {
                    self.fast_selector_count = self.fast_selector_count.saturating_add(1);
                }
                return;
            }
            if probe_selector_slot(&self.fast_selectors, FAST_SELECTOR_SHIFT, val) {
                return;
            }
            self.spill_fast_selectors_to_overflow();
        }
        if self.overflow_selector_count.saturating_mul(2) >= self.overflow_selectors.len() {
            if probe_selector_slot(&self.overflow_selectors, self.overflow_selector_shift, val) {
                return;
            }
            self.grow_overflow_selectors();
        }
        if insert_selector_slot(
            &mut self.overflow_selectors,
            self.overflow_selector_shift,
            val,
        ) {
            self.overflow_selector_count = self.overflow_selector_count.saturating_add(1);
        }
    }

    #[cold]
    fn spill_fast_selectors_to_overflow(&mut self) {
        let mut table = vec![0u32; OVERFLOW_SELECTOR_INIT_LEN].into_boxed_slice();
        for &existing in &self.fast_selectors {
            if existing != 0 {
                let _ = insert_selector_slot(&mut table, OVERFLOW_SELECTOR_INIT_SHIFT, existing);
            }
        }
        self.overflow_selectors = table;
        self.overflow_selector_shift = OVERFLOW_SELECTOR_INIT_SHIFT;
        self.overflow_selector_count = self.fast_selector_count;
    }

    #[cold]
    fn grow_overflow_selectors(&mut self) {
        let Some(next_len) = self.overflow_selectors.len().checked_mul(2) else {
            return;
        };
        let Some(next_shift) = self.overflow_selector_shift.checked_sub(1) else {
            return;
        };
        let mut next = vec![0u32; next_len].into_boxed_slice();
        for &existing in &self.overflow_selectors {
            if existing != 0 {
                let _ = insert_selector_slot(&mut next, next_shift, existing);
            }
        }
        self.overflow_selectors = next;
        self.overflow_selector_shift = next_shift;
    }

    /// Returns `true` iff `addr` is in the exact watched-address set.
    #[must_use]
    #[inline]
    pub fn is_watched_address(&self, addr: Address) -> bool {
        self.address_bloom.might_contain_address(addr) && self.all_watched_addresses.contains(&addr)
    }

    /// Returns `true` iff `addr` is registered as manifest-pinned.
    #[must_use]
    #[inline]
    pub fn is_manifest_pinned(&self, addr: Address) -> bool {
        !self.manifest_pinned_targets.is_empty() && self.manifest_pinned_targets.contains(&addr)
    }

    /// Returns `true` iff `selector` is in the critical selector table.
    #[must_use]
    #[inline]
    pub fn is_critical_selector(&self, selector: [u8; 4]) -> bool {
        let val = u32::from_be_bytes(selector);
        if val == 0 {
            return self.fast_selector_has_zero;
        }
        if self.overflow_selectors.is_empty() {
            probe_selector_slot(&self.fast_selectors, FAST_SELECTOR_SHIFT, val)
        } else {
            probe_selector_slot(&self.overflow_selectors, self.overflow_selector_shift, val)
        }
    }

    /// Returns a reference to the exact set of all watched protocol, proxy, pool, oracle, bridge,
    /// token, and custody addresses.
    #[must_use]
    pub const fn all_watched_addresses(&self) -> &HashSet<Address> {
        &self.all_watched_addresses
    }

    #[inline]
    pub(crate) fn has_watched_addresses(&self) -> bool {
        !self.all_watched_addresses.is_empty()
    }

    #[inline]
    pub(crate) const fn has_watched_storage_slots(&self) -> bool {
        self.slot_bloom.inserted_count() > 0
    }

    #[inline]
    pub(crate) fn is_watched_storage_slot(&self, addr: Address, slot: B256) -> bool {
        self.slot_bloom.might_contain_storage_slot(addr, slot)
            && self.watched_storage_slots.contains(&(addr, slot))
    }

    #[inline]
    pub(crate) fn matched_critical_selector(&self, input: &[u8]) -> Option<[u8; 4]> {
        extract_selector(input).filter(|&sel| self.is_critical_selector(sel))
    }

    /// Executes the `< 50 µs` zero-allocation Stage-1 pre-filter (`SPEC-14 §3.2`).
    ///
    /// Defers critical-selector checks until AFTER a watchlist address/slot match so `>99%`
    /// fast-skip traffic performs zero selector probes.
    #[must_use]
    pub fn filter_tx(&self, tx: &CandidateTxSummary<'_>) -> PrefilterDecision {
        // 1. Direct hit on tx.to (fast Bloom gate -> exact HashSet check).
        if let Some(to) = tx.to
            && self.is_watched_address(to)
        {
            let selector_hit = self.matched_critical_selector(tx.input);
            let reason = if selector_hit.is_some() {
                DirectHitReason::CriticalSelectorOnWatchedTarget
            } else {
                DirectHitReason::WatchedTargetAddress
            };
            return PrefilterDecision::AdmitDirect {
                reason,
                matched_address: Some(to),
                matched_selector: selector_hit,
            };
        }

        // 2. Direct hit on tx.from (e.g., holder custody account or watched admin).
        if self.is_watched_address(tx.from) {
            return PrefilterDecision::AdmitDirect {
                reason: DirectHitReason::WatchedSenderAddress,
                matched_address: Some(tx.from),
                matched_selector: self.matched_critical_selector(tx.input),
            };
        }

        // 3. Direct hit on EIP-2930 access-list addresses.
        if !self.all_watched_addresses.is_empty() {
            for &addr in tx.access_list_addresses {
                if self.is_watched_address(addr) {
                    return PrefilterDecision::AdmitDirect {
                        reason: DirectHitReason::WatchedAccessListAddress,
                        matched_address: Some(addr),
                        matched_selector: self.matched_critical_selector(tx.input),
                    };
                }
            }
        }

        // 4. Direct hit on EIP-2930 access-list (address, slot) pairs.
        if self.slot_bloom.inserted_count() > 0 {
            for &(addr, slot) in tx.access_list_slots {
                if self.slot_bloom.might_contain_storage_slot(addr, slot)
                    && self.watched_storage_slots.contains(&(addr, slot))
                {
                    return PrefilterDecision::AdmitDirect {
                        reason: DirectHitReason::WatchedStorageSlot,
                        matched_address: Some(addr),
                        matched_selector: self.matched_critical_selector(tx.input),
                    };
                }
            }
        }

        // 5. Unknown-Wrapper Bypass Defense (`SPEC-14 §3.2`, `SENT-004`).
        // Evaluate cheap integer register checks before the manifest-pin HashSet probe so >98%
        // of high-gas skip traffic (EOAs and mature contracts) avoids hashing `to`.
        if tx.gas_limit >= WRAPPER_PROMOTION_MIN_GAS_LIMIT {
            match tx.to {
                None => {
                    return PrefilterDecision::ProbeOnnxTierA {
                        reason: WrapperEscalationReason::ContractCreation,
                    };
                }
                Some(to) => {
                    if tx.is_eip7702_delegated {
                        return PrefilterDecision::ProbeOnnxTierA {
                            reason: WrapperEscalationReason::Eip7702DelegatedTarget,
                        };
                    }
                    if tx.target_code_len > 0
                        && tx.target_age_blocks <= WRAPPER_PROMOTION_MAX_AGE_BLOCKS
                        && !self.is_manifest_pinned(to)
                    {
                        return PrefilterDecision::ProbeOnnxTierA {
                            reason: WrapperEscalationReason::FreshUnverifiedWrapper,
                        };
                    }
                }
            }
        }

        PrefilterDecision::Skip
    }

    /// Builds a deterministic [`SentinelWatchlistSync`] IPC payload to send to `ExEx` #2
    /// (`hpm-exex-indexer`) so watched pools enforce `TickHydrationMode::Full` and Channel-3
    /// tracing (`SPEC-14 §2.4`).
    #[must_use]
    pub fn to_watchlist_sync(&self) -> SentinelWatchlistSync {
        SentinelWatchlistSync {
            chain_id: self.chain.chain_id().0,
            watchlist_revision: self.revision,
            watched_pools: self
                .pools_sync_cache
                .snapshot_with(|| build_sorted_addresses(&self.watched_pools)),
            watched_singleton_pool_ids: self
                .singleton_pool_ids_sync_cache
                .snapshot_with(|| build_sorted_b256(&self.watched_singleton_pool_ids)),
            watched_protocols_and_proxies: self
                .protocols_sync_cache
                .snapshot_with(|| build_sorted_addresses(&self.watched_protocols_and_proxies)),
            watched_oracles: self
                .oracles_sync_cache
                .snapshot_with(|| build_sorted_addresses(&self.watched_oracles)),
            watched_bridges: self
                .bridges_sync_cache
                .snapshot_with(|| build_sorted_addresses(&self.watched_bridges)),
            watched_custody_accounts: self
                .custody_sync_cache
                .snapshot_with(|| build_sorted_addresses(&self.watched_custody_accounts)),
        }
    }

    /// Applies a `WatchlistAck` received on high-priority `lane_id = 0` from `ExEx` #2.
    ///
    /// Returns `true` if the acknowledgment matched this chain and advanced `acked_revision`.
    pub const fn on_watchlist_ack(&mut self, ack: WatchlistAck) -> bool {
        if ack.chain_id != self.chain.chain_id().0 {
            return false;
        }
        if ack.revision > self.acked_revision {
            self.acked_revision = ack.revision;
            true
        } else {
            false
        }
    }

    fn insert_watched_address(&mut self, addr: Address) {
        self.all_watched_addresses.insert(addr);
        self.address_bloom.insert_address(addr);
    }

    const fn bump_revision(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }
}

fn build_sorted_addresses(set: &HashSet<Address>) -> Vec<AddressBytes> {
    let n = set.len();
    if n == 0 {
        return Vec::new();
    }
    if n < RADIX_SORT_THRESHOLD {
        let mut out = Vec::with_capacity(n);
        for &a in set {
            out.push(AddressBytes::from(a));
        }
        out.sort_unstable();
        return out;
    }
    let mut counts = [0usize; 256];
    for a in set {
        let b0 = usize::from(a.0.0.first().copied().unwrap_or(0));
        if let Some(c) = counts.get_mut(b0) {
            *c = c.saturating_add(1);
        }
    }
    let mut starts = [0usize; 256];
    let mut acc = 0usize;
    for (start, &count) in starts.iter_mut().zip(counts.iter()) {
        *start = acc;
        acc = acc.saturating_add(count);
    }
    let mut cursors = starts;
    let mut out = vec![AddressBytes::from(Address::ZERO); n];
    for &a in set {
        let b0 = usize::from(a.0.0.first().copied().unwrap_or(0));
        if let Some(pos_slot) = cursors.get_mut(b0) {
            let pos = *pos_slot;
            *pos_slot = pos.saturating_add(1);
            if let Some(dst) = out.get_mut(pos) {
                *dst = AddressBytes::from(a);
            }
        }
    }
    for (&start, &count) in starts.iter().zip(counts.iter()) {
        if count > 1 {
            let end = start.saturating_add(count);
            if let Some(bucket) = out.get_mut(start..end) {
                bucket.sort_unstable();
            }
        }
    }
    out
}

fn build_sorted_b256(set: &HashSet<B256>) -> Vec<B256Bytes> {
    let n = set.len();
    if n == 0 {
        return Vec::new();
    }
    if n < RADIX_SORT_THRESHOLD {
        let mut out = Vec::with_capacity(n);
        for &id in set {
            out.push(B256Bytes::from(id));
        }
        out.sort_unstable();
        return out;
    }
    let mut counts = [0usize; 256];
    for id in set {
        let b0 = usize::from(id.0.first().copied().unwrap_or(0));
        if let Some(c) = counts.get_mut(b0) {
            *c = c.saturating_add(1);
        }
    }
    let mut starts = [0usize; 256];
    let mut acc = 0usize;
    for (start, &count) in starts.iter_mut().zip(counts.iter()) {
        *start = acc;
        acc = acc.saturating_add(count);
    }
    let mut cursors = starts;
    let mut out = vec![B256Bytes::from(B256::ZERO); n];
    for &id in set {
        let b0 = usize::from(id.0.first().copied().unwrap_or(0));
        if let Some(pos_slot) = cursors.get_mut(b0) {
            let pos = *pos_slot;
            *pos_slot = pos.saturating_add(1);
            if let Some(dst) = out.get_mut(pos) {
                *dst = B256Bytes::from(id);
            }
        }
    }
    for (&start, &count) in starts.iter().zip(counts.iter()) {
        if count > 1 {
            let end = start.saturating_add(count);
            if let Some(bucket) = out.get_mut(start..end) {
                bucket.sort_unstable();
            }
        }
    }
    out
}

#[inline]
fn selector_slot_index(val: u32, shift: u32, mask: usize) -> usize {
    let mixed = val.wrapping_mul(0x9E37_79B1);
    usize::try_from(mixed >> shift).unwrap_or(0) & mask
}

#[inline]
fn insert_selector_slot(table: &mut [u32], shift: u32, val: u32) -> bool {
    let len = table.len();
    let mask = len.saturating_sub(1);
    let mut idx = selector_slot_index(val, shift, mask);
    for _ in 0..len {
        let Some(slot) = table.get_mut(idx) else {
            return false;
        };
        if *slot == 0 {
            *slot = val;
            return true;
        }
        if *slot == val {
            return false;
        }
        idx = idx.wrapping_add(1) & mask;
    }
    false
}

#[inline]
fn probe_selector_slot(table: &[u32], shift: u32, val: u32) -> bool {
    let len = table.len();
    let mask = len.saturating_sub(1);
    let mut idx = selector_slot_index(val, shift, mask);
    for _ in 0..len {
        let Some(&slot) = table.get(idx) else {
            return false;
        };
        if slot == val {
            return true;
        }
        if slot == 0 {
            return false;
        }
        idx = idx.wrapping_add(1) & mask;
    }
    false
}

/// Extracts the leading 4-byte EVM function selector from `input`, if `input.len() >= 4`.
#[must_use]
#[inline]
pub fn extract_selector(input: &[u8]) -> Option<[u8; 4]> {
    let head = input.get(..4)?;
    <[u8; 4]>::try_from(head).ok()
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use alloy_primitives::address;
    use hpm_domain::DiagCode;

    use super::*;

    #[test]
    fn prefilter_zero_false_negatives_and_wrapper_promotion() {
        let mut reg = WatchlistRegistry::new(Chain::Base);
        let watched_pool = address!("1111111111111111111111111111111111111111");
        let watched_proxy = address!("2222222222222222222222222222222222222222");
        let pinned_router = address!("3333333333333333333333333333333333333333");
        let eip1967_impl_slot = B256::repeat_byte(0x36);

        reg.watch_pool(watched_pool);
        reg.watch_protocol_or_proxy(watched_proxy);
        reg.watch_storage_slot(watched_proxy, eip1967_impl_slot);
        reg.register_manifest_pinned_target(pinned_router);

        let warn = reg.check_sync_warning().expect("unsynced before ack");
        assert_eq!(warn.diag_code(), DiagCode::W9153);
        let sync_msg = reg.to_watchlist_sync();
        assert_eq!(sync_msg.watchlist_revision, reg.revision());
        assert!(reg.on_watchlist_ack(WatchlistAck {
            chain_id: Chain::Base.chain_id().0,
            revision: sync_msg.watchlist_revision,
        }));
        assert!(reg.check_sync_warning().is_none());

        let swap_sel = DEFAULT_CRITICAL_SELECTORS[10];
        let direct = reg.filter_tx(&CandidateTxSummary {
            tx_hash: B256::repeat_byte(0x01),
            from: Address::repeat_byte(0xAA),
            to: Some(watched_pool),
            input: &swap_sel,
            gas_limit: 250_000,
            access_list_addresses: &[],
            access_list_slots: &[],
            target_code_len: 5_000,
            target_age_blocks: 100_000,
            is_eip7702_delegated: false,
        });
        assert_eq!(
            direct,
            PrefilterDecision::AdmitDirect {
                reason: DirectHitReason::CriticalSelectorOnWatchedTarget,
                matched_address: Some(watched_pool),
                matched_selector: Some(swap_sel),
            }
        );

        let slot_hit = reg.filter_tx(&CandidateTxSummary {
            tx_hash: B256::repeat_byte(0x02),
            from: Address::repeat_byte(0xAA),
            to: Some(pinned_router),
            input: &[],
            gas_limit: 200_000,
            access_list_addresses: &[],
            access_list_slots: &[(watched_proxy, eip1967_impl_slot)],
            target_code_len: 5_000,
            target_age_blocks: 100_000,
            is_eip7702_delegated: false,
        });
        assert!(matches!(
            slot_hit,
            PrefilterDecision::AdmitDirect {
                reason: DirectHitReason::WatchedStorageSlot,
                ..
            }
        ));

        let wrapper_probe = reg.filter_tx(&CandidateTxSummary {
            tx_hash: B256::repeat_byte(0x03),
            from: Address::repeat_byte(0xBB),
            to: Some(Address::repeat_byte(0xEE)),
            input: &[],
            gas_limit: 400_000,
            access_list_addresses: &[],
            access_list_slots: &[],
            target_code_len: 800,
            target_age_blocks: 12,
            is_eip7702_delegated: false,
        });
        assert_eq!(
            wrapper_probe,
            PrefilterDecision::ProbeOnnxTierA {
                reason: WrapperEscalationReason::FreshUnverifiedWrapper,
            }
        );
    }

    #[test]
    fn prefilter_skips_irrelevant_traffic_under_50us() {
        let mut reg = WatchlistRegistry::new(Chain::Base);
        reg.watch_pool(address!("1111111111111111111111111111111111111111"));

        let mut skipped = 0usize;
        let start = Instant::now();
        for i in 0u32..10_000 {
            let mut raw_from = [0u8; 20];
            if let Some(dst) = raw_from.get_mut(16..20) {
                dst.copy_from_slice(&i.to_be_bytes());
            }
            let mut raw_to = [0u8; 20];
            raw_to[0] = 0x77;
            if let Some(dst) = raw_to.get_mut(16..20) {
                dst.copy_from_slice(&i.to_be_bytes());
            }
            let decision = reg.filter_tx(&CandidateTxSummary {
                tx_hash: B256::ZERO,
                from: Address::from(raw_from),
                to: Some(Address::from(raw_to)),
                input: &[0xa9, 0x05, 0x9c, 0xbb],
                gas_limit: 65_000,
                access_list_addresses: &[],
                access_list_slots: &[],
                target_code_len: 0,
                target_age_blocks: 200_000,
                is_eip7702_delegated: false,
            });
            if decision == PrefilterDecision::Skip {
                skipped = skipped.saturating_add(1);
            }
        }
        let elapsed_us = start.elapsed().as_micros();
        assert_eq!(skipped, 10_000, "100% of irrelevant EOA txs must skip");
        assert!(
            elapsed_us < 500_000,
            "10k prefilter iterations took {elapsed_us} µs (> 50 µs/tx budget)"
        );
    }

    #[test]
    fn watchlist_sync_cache_invalidates_on_all_six_exported_mutators_and_tracks_revision() {
        let mut reg = WatchlistRegistry::new(Chain::Base);
        let addr_hi = address!("2222222222222222222222222222222222222222");
        let addr_lo = address!("1111111111111111111111111111111111111111");
        let token_c = address!("3333333333333333333333333333333333333333");
        let proto_a = address!("4444444444444444444444444444444444444444");
        let oracle_a = address!("5555555555555555555555555555555555555555");
        let bridge_a = address!("6666666666666666666666666666666666666666");
        let custody_a = address!("7777777777777777777777777777777777777777");
        let slot_a = B256::repeat_byte(0xaa);
        let pool_id_hi = B256::repeat_byte(0xbb);
        let pool_id_lo = B256::repeat_byte(0x11);

        // Cold empty sync primes cache.
        let empty = reg.to_watchlist_sync();
        assert_eq!(empty.watchlist_revision, 0);
        assert_eq!(empty.watched_pools.len(), 0);

        // 1. watch_pool invalidates cache & maintains ascending sort.
        reg.watch_pool(addr_hi);
        let s1 = reg.to_watchlist_sync();
        assert_eq!(s1.watched_pools, vec![AddressBytes::from(addr_hi)]);
        assert_eq!(s1.watchlist_revision, 1);

        // Duplicate insert is a no-op (revision unchanged, cache stays valid).
        reg.watch_pool(addr_hi);
        assert_eq!(reg.to_watchlist_sync(), s1);

        // Non-exported mutators bump revision without stale cached vectors.
        reg.watch_token(token_c);
        reg.watch_storage_slot(token_c, slot_a);
        let after_non_exported = reg.to_watchlist_sync();
        assert_eq!(after_non_exported.watched_pools, s1.watched_pools);
        assert_eq!(after_non_exported.watchlist_revision, 3);

        reg.watch_pool(addr_lo);
        let s2 = reg.to_watchlist_sync();
        assert_eq!(
            s2.watched_pools,
            vec![AddressBytes::from(addr_lo), AddressBytes::from(addr_hi)]
        );
        assert_eq!(s2.watchlist_revision, 4);

        // 2..6. Every remaining exported mutator invalidates cache & sorts deterministically.
        reg.watch_singleton_pool_id(pool_id_hi);
        let _ = reg.to_watchlist_sync();
        reg.watch_singleton_pool_id(pool_id_lo);
        assert_eq!(
            reg.to_watchlist_sync().watched_singleton_pool_ids,
            vec![B256Bytes::from(pool_id_lo), B256Bytes::from(pool_id_hi)]
        );

        reg.watch_protocol_or_proxy(proto_a);
        assert_eq!(
            reg.to_watchlist_sync().watched_protocols_and_proxies,
            vec![AddressBytes::from(proto_a)]
        );

        reg.watch_oracle(oracle_a);
        assert_eq!(
            reg.to_watchlist_sync().watched_oracles,
            vec![AddressBytes::from(oracle_a)]
        );

        reg.watch_bridge(bridge_a);
        assert_eq!(
            reg.to_watchlist_sync().watched_bridges,
            vec![AddressBytes::from(bridge_a)]
        );

        reg.watch_custody_account(custody_a);
        let final_sync = reg.to_watchlist_sync();
        assert_eq!(
            final_sync.watched_custody_accounts,
            vec![AddressBytes::from(custody_a)]
        );
        assert_eq!(final_sync.watchlist_revision, 10);
    }

    #[test]
    fn filter_tx_fast_order_and_empty_guards_preserve_all_five_stages() {
        let mut reg = WatchlistRegistry::new(Chain::Base);
        let pinned = address!("8888888888888888888888888888888888888888");
        let unpinned = address!("9999999999999999999999999999999999999999");
        let al_addr = address!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let al_slot = B256::repeat_byte(0x55);
        reg.register_manifest_pinned_target(pinned);

        // Empty watched sets skip access-list scans cleanly.
        let al_addrs = [al_addr];
        let al_slots = [(al_addr, al_slot)];
        let base_tx = CandidateTxSummary {
            tx_hash: B256::ZERO,
            from: address!("1010101010101010101010101010101010101010"),
            to: Some(unpinned),
            input: &[0xde, 0xad, 0xbe, 0xef],
            gas_limit: WRAPPER_PROMOTION_MIN_GAS_LIMIT,
            access_list_addresses: &al_addrs,
            access_list_slots: &al_slots,
            target_code_len: 0,
            target_age_blocks: 1,
            is_eip7702_delegated: false,
        };
        assert_eq!(reg.filter_tx(&base_tx), PrefilterDecision::Skip);

        // Mature unpinned contract skips; fresh unpinned contract promotes; fresh pinned skips.
        let mut mature = base_tx;
        mature.target_code_len = 512;
        mature.target_age_blocks = WRAPPER_PROMOTION_MAX_AGE_BLOCKS.saturating_add(1);
        assert_eq!(reg.filter_tx(&mature), PrefilterDecision::Skip);

        let mut fresh_unpinned = mature;
        fresh_unpinned.target_age_blocks = WRAPPER_PROMOTION_MAX_AGE_BLOCKS;
        assert_eq!(
            reg.filter_tx(&fresh_unpinned),
            PrefilterDecision::ProbeOnnxTierA {
                reason: WrapperEscalationReason::FreshUnverifiedWrapper,
            }
        );

        let mut fresh_pinned = fresh_unpinned;
        fresh_pinned.to = Some(pinned);
        assert_eq!(reg.filter_tx(&fresh_pinned), PrefilterDecision::Skip);

        // Populating storage slot & address re-enables stages 3 and 4 immediately.
        reg.watch_storage_slot(al_addr, al_slot);
        assert_eq!(
            reg.filter_tx(&base_tx),
            PrefilterDecision::AdmitDirect {
                reason: DirectHitReason::WatchedStorageSlot,
                matched_address: Some(al_addr),
                matched_selector: None,
            }
        );
        reg.watch_pool(al_addr);
        assert_eq!(
            reg.filter_tx(&base_tx),
            PrefilterDecision::AdmitDirect {
                reason: DirectHitReason::WatchedAccessListAddress,
                matched_address: Some(al_addr),
                matched_selector: None,
            }
        );
    }

    #[test]
    fn watchlist_registry_remains_send_and_sync_with_lazy_bloom_and_selector_table() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<BlockedBloomFilter>();
        assert_send_sync::<WatchlistRegistry>();

        // Clear on never-inserted lazy Bloom filter is a safe no-op; subsequent insert works.
        let mut bloom = BlockedBloomFilter::new();
        bloom.clear();
        assert_eq!(bloom.inserted_count(), 0);
        let sample = address!("1234567890abcdef1234567890abcdef12345678");
        assert!(!bloom.might_contain_address(sample));
        bloom.insert_address(sample);
        assert!(bloom.might_contain_address(sample));
        bloom.clear();
        assert_eq!(bloom.inserted_count(), 0);
        assert!(!bloom.might_contain_address(sample));
    }

    #[test]
    fn dynamic_critical_selector_table_matches_hashset_across_boundary_zero_and_growth() {
        let mut reg = WatchlistRegistry::new(Chain::Base);
        let mut expected: HashSet<[u8; 4]> = DEFAULT_CRITICAL_SELECTORS.into_iter().collect();

        // Zero selector handled cleanly before and after overflow.
        assert!(!reg.is_critical_selector([0, 0, 0, 0]));
        reg.register_critical_selector([0, 0, 0, 0]);
        expected.insert([0, 0, 0, 0]);
        assert!(reg.is_critical_selector([0, 0, 0, 0]));

        // Fill right up to FAST_SELECTOR_MAX_LOAD (32), test duplicate at boundary, then grow to 1024+.
        for i in 1u32..=1_100 {
            let sel = i.wrapping_mul(0x9E37_79B1).to_be_bytes();
            reg.register_critical_selector(sel);
            // Duplicate insert must be idempotent even at exact resize thresholds.
            reg.register_critical_selector(sel);
            expected.insert(sel);
        }

        for &sel in &expected {
            assert!(
                reg.is_critical_selector(sel),
                "missing registered selector {sel:02x?}"
            );
        }
        for probe_idx in 2_000u32..3_000 {
            let sel = probe_idx.wrapping_mul(0x85EB_CA6B).to_be_bytes();
            assert_eq!(
                reg.is_critical_selector(sel),
                expected.contains(&sel),
                "selector mismatch for {sel:02x?}"
            );
        }
    }

    #[test]
    fn incremental_and_radix_sorted_sync_caches_match_reference_sort_across_bursts() {
        let mut reg = WatchlistRegistry::new(Chain::Base);
        let mut ref_pools: HashSet<Address> = HashSet::new();
        let mut ref_singletons: HashSet<B256> = HashSet::new();

        // Prime cache on empty registry, then do > MAX_INCREMENTAL_SYNC_INSERTS burst (260 items)
        // so both incremental path and radix-256 bulk rebuild path execute and stay exact.
        let _ = reg.to_watchlist_sync();
        for i in 0u64..260 {
            let h = splitmix64(i.wrapping_add(1));
            let mut ab = [0u8; 20];
            if let Some(s) = ab.get_mut(0..8) {
                s.copy_from_slice(&h.to_le_bytes());
            }
            if let Some(s) = ab.get_mut(8..16) {
                s.copy_from_slice(&splitmix64(h ^ 0x55AA).to_le_bytes());
            }
            let addr = Address::from(ab);
            reg.watch_pool(addr);
            ref_pools.insert(addr);

            let mut sb = [0u8; 32];
            if let Some(s) = sb.get_mut(0..8) {
                s.copy_from_slice(&splitmix64(i.wrapping_add(999)).to_le_bytes());
            }
            let pid = B256::from(sb);
            reg.watch_singleton_pool_id(pid);
            ref_singletons.insert(pid);
        }

        let sync_bulk = reg.to_watchlist_sync();
        let mut expected_pools: Vec<AddressBytes> =
            ref_pools.iter().map(|&a| AddressBytes::from(a)).collect();
        expected_pools.sort_unstable();
        let mut expected_singletons: Vec<B256Bytes> = ref_singletons
            .iter()
            .map(|&id| B256Bytes::from(id))
            .collect();
        expected_singletons.sort_unstable();
        assert_eq!(sync_bulk.watched_pools, expected_pools);
        assert_eq!(sync_bulk.watched_singleton_pool_ids, expected_singletons);

        // Interleaved single-item incremental updates after bulk sync.
        for step in 0u64..24 {
            let mut ab = [0u8; 20];
            if let Some(s) = ab.get_mut(0..8) {
                s.copy_from_slice(&splitmix64(step.wrapping_add(77_777)).to_le_bytes());
            }
            let addr = Address::from(ab);
            reg.watch_pool(addr);
            ref_pools.insert(addr);

            let sync_inc = reg.to_watchlist_sync();
            let mut exp: Vec<AddressBytes> =
                ref_pools.iter().map(|&a| AddressBytes::from(a)).collect();
            exp.sort_unstable();
            assert_eq!(sync_inc.watched_pools, exp);
            assert_eq!(sync_inc.watched_singleton_pool_ids, expected_singletons);
        }
    }
}
