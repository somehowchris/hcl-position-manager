//! Stage-1 microsecond transaction pre-filter (`< 50 µs` p99, zero hot-path allocations).
//!
//! Combines a 64 KiB cache-resident blocked Bloom filter, exact `RoaringBitmap` selector and
//! address/storage-slot watchlists, unknown-wrapper Tier-A promotion, and `SentinelWatchlistSync`
//! tracking (`SPEC-14 §2.4 & §3.2`, `W9153`).

use alloy_primitives::{Address, B256};
use hashbrown::HashSet;
use hpm_domain::Chain;
use hpm_exex_core::{SentinelWatchlistSync, WatchlistAck};
use hpm_pool_state::{AddressBytes, B256Bytes};
use roaring::RoaringBitmap;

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
    words: Box<[u64]>,
    inserted_count: usize,
}

impl Default for BlockedBloomFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockedBloomFilter {
    /// Allocates an empty 64 KiB blocked Bloom filter on the heap (zero stack pressure).
    #[must_use]
    pub fn new() -> Self {
        Self {
            words: vec![0u64; BLOOM_TOTAL_WORDS].into_boxed_slice(),
            inserted_count: 0,
        }
    }

    /// Clears all bits in place without reallocating.
    pub fn clear(&mut self) {
        self.words.fill(0);
        self.inserted_count = 0;
    }

    /// Number of key insertions recorded since creation or last [`Self::clear`].
    #[must_use]
    pub const fn inserted_count(&self) -> usize {
        self.inserted_count
    }

    /// Inserts a 20-byte EVM [`Address`] into the blocked Bloom filter.
    #[inline]
    pub fn insert_address(&mut self, addr: Address) {
        let (h1, h2) = mix_bytes_128(addr.as_slice());
        self.insert_hashes(h1, h2);
    }

    /// Tests whether a 20-byte EVM [`Address`] may be present (zero false negatives).
    #[must_use]
    #[inline]
    pub fn might_contain_address(&self, addr: Address) -> bool {
        if self.inserted_count == 0 {
            return false;
        }
        let (h1, h2) = mix_bytes_128(addr.as_slice());
        self.probe_hashes(h1, h2)
    }

    /// Inserts a `(contract, storage_slot)` pair into the blocked Bloom filter.
    #[inline]
    pub fn insert_storage_slot(&mut self, addr: Address, slot: B256) {
        let mut buf = [0u8; 52];
        if let Some(a_dst) = buf.get_mut(..20) {
            a_dst.copy_from_slice(addr.as_slice());
        }
        if let Some(s_dst) = buf.get_mut(20..52) {
            s_dst.copy_from_slice(slot.as_slice());
        }
        let (h1, h2) = mix_bytes_128(&buf);
        self.insert_hashes(h1, h2);
    }

    /// Tests whether `(contract, storage_slot)` may be present (zero false negatives).
    #[must_use]
    #[inline]
    pub fn might_contain_storage_slot(&self, addr: Address, slot: B256) -> bool {
        if self.inserted_count == 0 {
            return false;
        }
        let mut buf = [0u8; 52];
        if let Some(a_dst) = buf.get_mut(..20) {
            a_dst.copy_from_slice(addr.as_slice());
        }
        if let Some(s_dst) = buf.get_mut(20..52) {
            s_dst.copy_from_slice(slot.as_slice());
        }
        let (h1, h2) = mix_bytes_128(&buf);
        self.probe_hashes(h1, h2)
    }

    #[inline]
    fn insert_hashes(&mut self, h1: u64, h2: u64) {
        let block_idx = usize::try_from(h1 & 1_023).unwrap_or(0);
        let base_word = block_idx.saturating_mul(BLOOM_WORDS_PER_BLOCK);
        let end_word = base_word.saturating_add(BLOOM_WORDS_PER_BLOCK);
        if let Some(block) = self.words.get_mut(base_word..end_word) {
            for shift in [0u32, 9, 18, 27] {
                let bit_in_block = usize::try_from((h2 >> shift) & 511).unwrap_or(0);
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
    fn probe_hashes(&self, h1: u64, h2: u64) -> bool {
        let block_idx = usize::try_from(h1 & 1_023).unwrap_or(0);
        let base_word = block_idx.saturating_mul(BLOOM_WORDS_PER_BLOCK);
        let end_word = base_word.saturating_add(BLOOM_WORDS_PER_BLOCK);
        let Some(block) = self.words.get(base_word..end_word) else {
            return false;
        };
        for shift in [0u32, 9, 18, 27] {
            let bit_in_block = usize::try_from((h2 >> shift) & 511).unwrap_or(0);
            let word_offset = bit_in_block >> 6;
            let bit_offset = u32::try_from(bit_in_block & 63).unwrap_or(0);
            let Some(&word) = block.get(word_offset) else {
                return false;
            };
            if (word & (1u64 << bit_offset)) == 0 {
                return false;
            }
        }
        true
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
fn mix_bytes_128(bytes: &[u8]) -> (u64, u64) {
    let mut h1: u64 = 0xCBF2_9CE4_8422_2325;
    let mut h2: u64 = 0x8422_2325_CBF2_9CE4;
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        h1 ^= word;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01B3);
        h2 = h2.wrapping_add(word);
        h2 = h2.rotate_left(13).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    if !remainder.is_empty() {
        let mut tail = [0u8; 8];
        if let Some(dst) = tail.get_mut(..remainder.len()) {
            dst.copy_from_slice(remainder);
        }
        let word = u64::from_le_bytes(tail);
        h1 ^= word ^ u64::try_from(bytes.len()).unwrap_or(0);
        h1 = h1.wrapping_mul(0x0000_0100_0000_01B3);
        h2 = h2.wrapping_add(word);
        h2 = h2.rotate_left(7).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    (splitmix64(h1), splitmix64(h2))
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
const FAST_SELECTOR_MAX_LOAD: usize = 32;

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
    critical_selectors: RoaringBitmap,
    fast_selectors: [u32; FAST_SELECTOR_TABLE_LEN],
    fast_selector_count: usize,
    fast_selector_has_zero: bool,
    fast_selector_overflow: bool,
}

impl WatchlistRegistry {
    /// Creates a new [`WatchlistRegistry`] for `chain` preloaded with
    /// [`DEFAULT_CRITICAL_SELECTORS`].
    #[must_use]
    pub fn new(chain: Chain) -> Self {
        let mut reg = Self {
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
            critical_selectors: RoaringBitmap::new(),
            fast_selectors: [0u32; FAST_SELECTOR_TABLE_LEN],
            fast_selector_count: 0,
            fast_selector_has_zero: false,
            fast_selector_overflow: false,
        };
        for sel in DEFAULT_CRITICAL_SELECTORS {
            reg.register_critical_selector(sel);
        }
        reg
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
            self.bump_revision();
        }
    }

    /// Registers a singleton pool identifier (Uniswap v4 / Balancer / `PancakeSwap` Infinity) and
    /// increments [`Self::revision`].
    pub fn watch_singleton_pool_id(&mut self, pool_id: B256) {
        if self.watched_singleton_pool_ids.insert(pool_id) {
            self.bump_revision();
        }
    }

    /// Registers a protocol, vault, lending market, or proxy/beacon/diamond address.
    pub fn watch_protocol_or_proxy(&mut self, addr: Address) {
        if self.watched_protocols_and_proxies.insert(addr) {
            self.insert_watched_address(addr);
            self.bump_revision();
        }
    }

    /// Registers a price oracle contract address.
    pub fn watch_oracle(&mut self, oracle: Address) {
        if self.watched_oracles.insert(oracle) {
            self.insert_watched_address(oracle);
            self.bump_revision();
        }
    }

    /// Registers a bridge portal, spoke, router, or ISM contract address.
    pub fn watch_bridge(&mut self, bridge: Address) {
        if self.watched_bridges.insert(bridge) {
            self.insert_watched_address(bridge);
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

    /// Registers an additional 4-byte critical selector in the `RoaringBitmap` and compact
    /// L1-resident open-addressed lookup table.
    pub fn register_critical_selector(&mut self, selector: [u8; 4]) {
        let val = u32::from_be_bytes(selector);
        if !self.critical_selectors.insert(val) {
            return;
        }
        if self.fast_selector_overflow {
            return;
        }
        if val == 0 {
            self.fast_selector_has_zero = true;
            return;
        }
        if self.fast_selector_count >= FAST_SELECTOR_MAX_LOAD {
            self.fast_selector_overflow = true;
            return;
        }
        let mask = FAST_SELECTOR_TABLE_LEN.saturating_sub(1);
        let mut idx = fast_selector_hash(val) & mask;
        for _ in 0..FAST_SELECTOR_TABLE_LEN {
            let Some(slot) = self.fast_selectors.get_mut(idx) else {
                self.fast_selector_overflow = true;
                return;
            };
            if *slot == 0 {
                *slot = val;
                self.fast_selector_count = self.fast_selector_count.saturating_add(1);
                return;
            }
            if *slot == val {
                return;
            }
            idx = idx.wrapping_add(1) & mask;
        }
        self.fast_selector_overflow = true;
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
        self.manifest_pinned_targets.contains(&addr)
    }

    /// Returns `true` iff `selector` is in the critical selector table / `RoaringBitmap`.
    #[must_use]
    #[inline]
    pub fn is_critical_selector(&self, selector: [u8; 4]) -> bool {
        let val = u32::from_be_bytes(selector);
        if self.fast_selector_overflow {
            return self.critical_selectors.contains(val);
        }
        if val == 0 {
            return self.fast_selector_has_zero;
        }
        let mask = FAST_SELECTOR_TABLE_LEN.saturating_sub(1);
        let mut idx = fast_selector_hash(val) & mask;
        for _ in 0..FAST_SELECTOR_TABLE_LEN {
            let Some(&slot) = self.fast_selectors.get(idx) else {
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

    /// Returns a reference to the exact set of all watched protocol, proxy, pool, oracle, bridge,
    /// token, and custody addresses.
    #[must_use]
    pub const fn all_watched_addresses(&self) -> &HashSet<Address> {
        &self.all_watched_addresses
    }

    #[inline]
    fn matched_critical_selector(&self, input: &[u8]) -> Option<[u8; 4]> {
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
        for &addr in tx.access_list_addresses {
            if self.is_watched_address(addr) {
                return PrefilterDecision::AdmitDirect {
                    reason: DirectHitReason::WatchedAccessListAddress,
                    matched_address: Some(addr),
                    matched_selector: self.matched_critical_selector(tx.input),
                };
            }
        }

        // 4. Direct hit on EIP-2930 access-list (address, slot) pairs.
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

        // 5. Unknown-Wrapper Bypass Defense (`SPEC-14 §3.2`, `SENT-004`).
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
                    if !self.is_manifest_pinned(to)
                        && tx.target_code_len > 0
                        && tx.target_age_blocks <= WRAPPER_PROMOTION_MAX_AGE_BLOCKS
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
        let mut watched_pools: Vec<AddressBytes> = self
            .watched_pools
            .iter()
            .map(|&a| AddressBytes::from(a))
            .collect();
        watched_pools.sort_unstable();

        let mut watched_singleton_pool_ids: Vec<B256Bytes> = self
            .watched_singleton_pool_ids
            .iter()
            .map(|&id| B256Bytes::from(id))
            .collect();
        watched_singleton_pool_ids.sort_unstable();

        let mut watched_protocols_and_proxies: Vec<AddressBytes> = self
            .watched_protocols_and_proxies
            .iter()
            .map(|&a| AddressBytes::from(a))
            .collect();
        watched_protocols_and_proxies.sort_unstable();

        let mut watched_oracles: Vec<AddressBytes> = self
            .watched_oracles
            .iter()
            .map(|&a| AddressBytes::from(a))
            .collect();
        watched_oracles.sort_unstable();

        let mut watched_bridges: Vec<AddressBytes> = self
            .watched_bridges
            .iter()
            .map(|&a| AddressBytes::from(a))
            .collect();
        watched_bridges.sort_unstable();

        let mut watched_custody_accounts: Vec<AddressBytes> = self
            .watched_custody_accounts
            .iter()
            .map(|&a| AddressBytes::from(a))
            .collect();
        watched_custody_accounts.sort_unstable();

        SentinelWatchlistSync {
            chain_id: self.chain.chain_id().0,
            watchlist_revision: self.revision,
            watched_pools,
            watched_singleton_pool_ids,
            watched_protocols_and_proxies,
            watched_oracles,
            watched_bridges,
            watched_custody_accounts,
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

#[inline]
fn fast_selector_hash(val: u32) -> usize {
    let mixed = val.wrapping_mul(0x9E37_79B1);
    usize::try_from(mixed >> 26).unwrap_or(0)
}

/// Extracts the leading 4-byte EVM function selector from `input`, if `input.len() >= 4`.
#[must_use]
#[inline]
pub fn extract_selector(input: &[u8]) -> Option<[u8; 4]> {
    let head = input.get(..4)?;
    Some([
        head.first().copied().unwrap_or(0),
        head.get(1).copied().unwrap_or(0),
        head.get(2).copied().unwrap_or(0),
        head.get(3).copied().unwrap_or(0),
    ])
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
}
