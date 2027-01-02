//! Canonical identifiers, string interning, strict EIP-55 `AssetId`, and Top-50 `ProtocolId`.

use core::cell::RefCell;
use core::fmt;

use alloy_primitives::{Address, B256};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};

use crate::chain::Chain;
use crate::error::DomainError;

/// Compact 4-byte handle into a [`StringPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sym(pub u32);

/// Sentinel value marking an unoccupied slot in [`StringPool::slots`].
///
/// Valid symbols are strictly `< u32::MAX`, so `(hash_tag << 32) | u64::from(sym)` can never
/// equal `u64::MAX`.
const STRING_POOL_EMPTY_SLOT: u64 = u64::MAX;

/// Initial power-of-2 capacity of [`StringPool::slots`] on first insertion.
const STRING_POOL_INITIAL_SLOTS: usize = 16;

/// Single-buffer string interner with deterministic O(1) lookup, flat open-addressed linear
/// probing, and zero duplicate `String` allocations.
#[derive(Clone, Debug, Default)]
pub struct StringPool {
    buf: String,
    spans: Vec<(u32, u32)>,
    slots: Vec<u64>,
}

impl PartialEq for StringPool {
    fn eq(&self, other: &Self) -> bool {
        self.buf == other.buf && self.spans == other.spans
    }
}

impl Eq for StringPool {}

impl StringPool {
    /// Creates an empty [`StringPool`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of unique interned strings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.spans.len()
    }

    /// Returns `true` if no strings have been interned yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Interns `s` and returns its compact [`Sym`] handle.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::CapacityExceeded`] if the buffer length or symbol count exceeds
    /// capacity (`u32::MAX - 1` symbols or `u32::MAX` bytes).
    pub fn intern(&mut self, s: &str) -> Result<Sym, DomainError> {
        let bytes = s.as_bytes();
        let len = u32::try_from(bytes.len()).map_err(|_| DomainError::CapacityExceeded)?;
        let hash = pool_hash_64(bytes);
        let hash_tag = hash & 0xffff_ffff_0000_0000;

        let empty_pos = match self.find_in_slots(hash, hash_tag, bytes, len) {
            Ok(existing) => return Ok(existing),
            Err(pos) => pos,
        };

        let start = u32::try_from(self.buf.len()).map_err(|_| DomainError::CapacityExceeded)?;
        let idx = u32::try_from(self.spans.len()).map_err(|_| DomainError::CapacityExceeded)?;
        if idx == u32::MAX {
            return Err(DomainError::CapacityExceeded);
        }
        let _end_check = start
            .checked_add(len)
            .ok_or(DomainError::CapacityExceeded)?;

        let resized = self.ensure_slot_capacity()?;

        self.buf.push_str(s);
        self.spans.push((start, len));
        let sym = Sym(idx);
        let packed = pack_pool_entry(hash_tag, idx);
        if !resized
            && let Some(pos) = empty_pos
            && let Some(cell) = self.slots.get_mut(pos)
        {
            *cell = packed;
        } else {
            self.insert_packed(hash, packed);
        }
        Ok(sym)
    }

    /// Resolves a [`Sym`] handle back to its borrowed `&str` slice without allocation.
    #[must_use]
    pub fn resolve(&self, sym: Sym) -> Option<&str> {
        let sym_idx = usize::try_from(sym.0).ok()?;
        let &(start, len) = self.spans.get(sym_idx)?;
        let start_us = usize::try_from(start).ok()?;
        let len_us = usize::try_from(len).ok()?;
        let end_us = start_us.checked_add(len_us)?;
        self.buf.get(start_us..end_us)
    }

    #[inline]
    fn find_in_slots(
        &self,
        hash: u64,
        hash_tag: u64,
        bytes: &[u8],
        target_len: u32,
    ) -> Result<Sym, Option<usize>> {
        let cap = self.slots.len();
        if cap == 0 {
            return Err(None);
        }
        let mask = cap.wrapping_sub(1);
        let mut pos = slot_start_index(hash, mask);
        let buf_bytes = self.buf.as_bytes();
        for _ in 0..cap {
            let entry = self
                .slots
                .get(pos)
                .copied()
                .unwrap_or(STRING_POOL_EMPTY_SLOT);
            if entry == STRING_POOL_EMPTY_SLOT {
                return Err(Some(pos));
            }
            if (entry & 0xffff_ffff_0000_0000) == hash_tag {
                let sym_u32 = u32::try_from(entry & 0xffff_ffff).unwrap_or(u32::MAX);
                if let Ok(sym_idx) = usize::try_from(sym_u32)
                    && let Some(&(start, len)) = self.spans.get(sym_idx)
                    && len == target_len
                    && let Ok(start_us) = usize::try_from(start)
                    && let Ok(len_us) = usize::try_from(len)
                    && let Some(end_us) = start_us.checked_add(len_us)
                    && buf_bytes.get(start_us..end_us) == Some(bytes)
                {
                    return Ok(Sym(sym_u32));
                }
            }
            pos = pos.wrapping_add(1) & mask;
        }
        Err(None)
    }

    /// Ensures the open-addressed slot table stays at `<= 70%` load.
    ///
    /// Because [`slot_start_index`] indexes directly from the top 32 bits stored inside every
    /// occupied slot entry, table growth re-inserts entries straight from `self.slots` with zero
    /// `buf`/`spans` reads and zero rehashing.
    fn ensure_slot_capacity(&mut self) -> Result<bool, DomainError> {
        let cap = self.slots.len();
        let next_len = self
            .spans
            .len()
            .checked_add(1)
            .ok_or(DomainError::CapacityExceeded)?;
        let load_lhs = next_len
            .checked_mul(10)
            .ok_or(DomainError::CapacityExceeded)?;
        let load_rhs = cap.checked_mul(7).ok_or(DomainError::CapacityExceeded)?;
        if cap != 0 && load_lhs <= load_rhs {
            return Ok(false);
        }

        let new_cap = if cap == 0 {
            STRING_POOL_INITIAL_SLOTS
        } else {
            cap.checked_mul(2).ok_or(DomainError::CapacityExceeded)?
        };
        let new_mask = new_cap.wrapping_sub(1);
        let mut new_slots = vec![STRING_POOL_EMPTY_SLOT; new_cap];

        for &entry in &self.slots {
            if entry != STRING_POOL_EMPTY_SLOT {
                insert_into_table(&mut new_slots, new_mask, entry, entry);
            }
        }

        self.slots = new_slots;
        Ok(true)
    }

    #[inline]
    fn insert_packed(&mut self, hash: u64, packed: u64) {
        let mask = self.slots.len().wrapping_sub(1);
        insert_into_table(&mut self.slots, mask, hash, packed);
    }
}

#[inline]
fn pack_pool_entry(hash_tag: u64, sym: u32) -> u64 {
    hash_tag | u64::from(sym)
}

#[inline]
fn slot_start_index(hash: u64, mask: usize) -> usize {
    let mask_u64 = u64::try_from(mask).unwrap_or(0);
    usize::try_from((hash >> 32) & mask_u64).unwrap_or(0)
}

#[inline]
fn insert_into_table(slots: &mut [u64], mask: usize, hash: u64, packed: u64) {
    let cap = slots.len();
    let mut pos = slot_start_index(hash, mask);
    for _ in 0..cap {
        if let Some(cell) = slots.get_mut(pos)
            && *cell == STRING_POOL_EMPTY_SLOT
        {
            *cell = packed;
            return;
        }
        pos = pos.wrapping_add(1) & mask;
    }
}

/// Deterministic 8-byte SWAR 64-bit hash with avalanche mixing for [`StringPool`].
///
/// The top 32 bits supply both the open-addressed starting bucket and the stored slot tag so
/// power-of-2 growth re-indexes directly from `slots` without re-reading or rehashing `buf`.
#[inline]
fn pool_hash_64(bytes: &[u8]) -> u64 {
    const SEED: u64 = 0x9e37_79b9_7f4a_7c15;
    const K1: u64 = 0x517c_c1b7_2722_0a95;
    const K2: u64 = 0xff51_afd7_ed55_8ccd;

    let mut h = SEED ^ u64::try_from(bytes.len()).unwrap_or(0).wrapping_mul(K1);
    let (chunks, tail) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        h = (h.rotate_left(5) ^ u64::from_le_bytes(chunk)).wrapping_mul(K1);
    }
    if !tail.is_empty() {
        let mut t = 0u64;
        for (idx, &b) in tail.iter().enumerate() {
            t |= u64::from(b) << (idx.wrapping_mul(8));
        }
        h = (h.rotate_left(5) ^ t).wrapping_mul(K1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(K2);
    h ^ (h >> 33)
}

/// Content-addressed identifier for a pinned offchain state snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SnapshotId(pub B256);

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Identifier for an atomic onchain execution batch (`Availability::InTx`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BatchId(pub u32);

/// Identifier for a post-receipt / async cross-chain settlement boundary (`Availability::AfterReceipt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BoundaryId(pub u32);

/// Canonical compile-time program identity (distinct from [`ExecutionId`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProgramId(pub B256);

impl fmt::Display for ProgramId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Canonical lowered executable artifact & approval digest (distinct from [`ProgramId`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExecutionId(pub B256);

impl fmt::Display for ExecutionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Content-addressed execution plan identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlanId(pub B256);

impl fmt::Display for PlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Dense 4-byte node handle into an `ExecutionDag` flat arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GraphIdx(pub u32);

/// Validated non-empty logical position identifier.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PositionId(String);

impl PositionId {
    /// Creates a validated [`PositionId`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidIdentifier`] if `value` is empty or contains whitespace.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        if s.is_empty() || s.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(DomainError::InvalidIdentifier {
                kind: "position_id",
                value: s,
            });
        }
        Ok(Self(s))
    }

    /// Borrows the underlying identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for PositionId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

impl fmt::Display for PositionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated non-empty contract registry identifier (e.g. `"weth_eth"`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ContractId(String);

impl ContractId {
    /// Creates a validated [`ContractId`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidIdentifier`] if `value` is empty or contains whitespace.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        if s.is_empty() || s.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(DomainError::InvalidIdentifier {
                kind: "contract_id",
                value: s,
            });
        }
        Ok(Self(s))
    }

    /// Borrows the underlying contract ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ContractId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

impl fmt::Display for ContractId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated non-empty ABI identifier (e.g. `"erc20"` or `"abis/weth/WETH9.json"`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct AbiId(String);

impl AbiId {
    /// Creates a validated [`AbiId`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidIdentifier`] if `value` is empty or contains `..`.
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let s = value.into();
        if s.is_empty() || s.contains("..") {
            return Err(DomainError::InvalidIdentifier {
                kind: "abi_id",
                value: s,
            });
        }
        Ok(Self(s))
    }

    /// Borrows the underlying ABI ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for AbiId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

impl fmt::Display for AbiId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

const EIP55_CACHE_SETS: usize = 1_024;
const EIP55_CACHE_SET_MASK: usize = EIP55_CACHE_SETS - 1;
const EIP55_CACHE_WAYS: usize = 8;
const EIP55_CACHE_WAY_MASK: u8 = 7;
const EIP55_ENTRY_CAP: usize = 4_096;
const EIP55_ENTRY_MASK: usize = EIP55_ENTRY_CAP - 1;
const EIP55_INLINE_CAP: usize = 16;
const EIP55_TIER1_SETS: usize = 16;
const EIP55_TIER1_CAP: usize = 64;

#[derive(Clone, Copy)]
struct Eip55Entry {
    addr: Address,
    ascii: [u8; 42],
}

impl Eip55Entry {
    const EMPTY: Self = Self {
        addr: Address::ZERO,
        ascii: [0u8; 42],
    };
}

#[derive(Clone, Copy)]
struct Eip55IndexSet {
    tags: [u8; EIP55_CACHE_WAYS],
    slots: [u16; EIP55_CACHE_WAYS],
    cursor: u8,
}

impl Eip55IndexSet {
    const EMPTY: Self = Self {
        tags: [0u8; EIP55_CACHE_WAYS],
        slots: [0u16; EIP55_CACHE_WAYS],
        cursor: 0,
    };

    #[inline]
    fn insert(&mut self, tag: u8, slot: u16) {
        for (way_tag, way_slot) in self.tags.iter_mut().zip(self.slots.iter_mut()) {
            if *way_tag == 0 || *way_slot == slot {
                *way_tag = tag;
                *way_slot = slot;
                return;
            }
        }
        let victim = usize::from(self.cursor & EIP55_CACHE_WAY_MASK);
        if let (Some(way_tag), Some(way_slot)) =
            (self.tags.get_mut(victim), self.slots.get_mut(victim))
        {
            *way_tag = tag;
            *way_slot = slot;
        }
        self.cursor = self.cursor.wrapping_add(1) & EIP55_CACHE_WAY_MASK;
    }
}

/// Progressive bidirectional EIP-55 cache shared across formatting (`Address -> [u8; 42]`) and
/// strict parsing (`[u8; 42] -> Address`).
///
/// - **Tier 0 (inline, `<= 16` unique addresses):** Zero heap allocations and zero `mmap` syscalls,
///   avoiding the 311 KiB cold-thread allocation spike on single-strategy CLI/worker threads.
/// - **Tiers 1–4 (heap, `64 -> 256 -> 1,024 -> 4,096` entries / `16 -> 64 -> 256 -> 1,024` 8-way
///   sets):** Grows progressively on demand up to the bounded 4,096-entry (1,024×8-way) ring
///   steady state while cross-populating both directions.
struct Eip55BiCache {
    inline_entries: [Eip55Entry; EIP55_INLINE_CAP],
    inline_fmt_tags: [u8; EIP55_INLINE_CAP],
    inline_parse_tags: [u8; EIP55_INLINE_CAP],
    inline_len: u8,
    entries: Vec<Eip55Entry>,
    fmt_sets: Vec<Eip55IndexSet>,
    parse_sets: Vec<Eip55IndexSet>,
    set_mask: usize,
    entry_cap: usize,
    ring_cursor: usize,
}

impl Eip55BiCache {
    const fn new_inline() -> Self {
        Self {
            inline_entries: [Eip55Entry::EMPTY; EIP55_INLINE_CAP],
            inline_fmt_tags: [0u8; EIP55_INLINE_CAP],
            inline_parse_tags: [0u8; EIP55_INLINE_CAP],
            inline_len: 0,
            entries: Vec::new(),
            fmt_sets: Vec::new(),
            parse_sets: Vec::new(),
            set_mask: 0,
            entry_cap: 0,
            ring_cursor: 0,
        }
    }

    #[inline]
    fn lookup_fmt(&self, addr: Address, set_idx: usize, tag: u8) -> Option<[u8; 42]> {
        if self.set_mask == 0 {
            let len = usize::from(self.inline_len);
            let tags = self.inline_fmt_tags.get(..len)?;
            let entries = self.inline_entries.get(..len)?;
            for (&t, entry) in tags.iter().zip(entries.iter()) {
                if t == tag && entry.addr == addr {
                    return Some(entry.ascii);
                }
            }
            return None;
        }
        let set = self.fmt_sets.get(set_idx & self.set_mask)?;
        for (&way_tag, &slot) in set.tags.iter().zip(set.slots.iter()) {
            if way_tag == tag
                && let Some(entry) = self.entries.get(usize::from(slot))
                && entry.addr == addr
            {
                return Some(entry.ascii);
            }
        }
        None
    }

    #[inline]
    fn lookup_parse(&self, raw: &[u8; 42], set_idx: usize, tag: u8) -> Option<Address> {
        if self.set_mask == 0 {
            let len = usize::from(self.inline_len);
            let tags = self.inline_parse_tags.get(..len)?;
            let entries = self.inline_entries.get(..len)?;
            for (&t, entry) in tags.iter().zip(entries.iter()) {
                if t == tag && entry.ascii == *raw {
                    return Some(entry.addr);
                }
            }
            return None;
        }
        let set = self.parse_sets.get(set_idx & self.set_mask)?;
        for (&way_tag, &slot) in set.tags.iter().zip(set.slots.iter()) {
            if way_tag == tag
                && let Some(entry) = self.entries.get(usize::from(slot))
                && entry.ascii == *raw
            {
                return Some(entry.addr);
            }
        }
        None
    }

    #[inline]
    fn find_existing_slot(&self, addr: Address, fmt_set: usize, fmt_tag: u8) -> Option<u16> {
        let set = self.fmt_sets.get(fmt_set & self.set_mask)?;
        for (&way_tag, &slot) in set.tags.iter().zip(set.slots.iter()) {
            if way_tag == fmt_tag
                && let Some(entry) = self.entries.get(usize::from(slot))
                && entry.addr == addr
            {
                return Some(slot);
            }
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn promote_to_heap(&mut self) {
        let mut entries = Vec::with_capacity(EIP55_TIER1_CAP);
        let mut fmt_sets = vec![Eip55IndexSet::EMPTY; EIP55_TIER1_SETS];
        let mut parse_sets = vec![Eip55IndexSet::EMPTY; EIP55_TIER1_SETS];
        let mask = EIP55_TIER1_SETS.wrapping_sub(1);
        let len = usize::from(self.inline_len);
        if let Some(slice) = self.inline_entries.get(..len) {
            for (idx, &entry) in slice.iter().enumerate() {
                let slot_u16 = u16::try_from(idx).unwrap_or(0);
                let (fs, ft) = eip55_addr_hash(entry.addr);
                let (ps, pt) = eip55_ascii_hash(&entry.ascii);
                if let Some(set) = fmt_sets.get_mut(fs & mask) {
                    set.insert(ft, slot_u16);
                }
                if let Some(set) = parse_sets.get_mut(ps & mask) {
                    set.insert(pt, slot_u16);
                }
                entries.push(entry);
            }
        }
        self.entries = entries;
        self.fmt_sets = fmt_sets;
        self.parse_sets = parse_sets;
        self.set_mask = mask;
        self.entry_cap = EIP55_TIER1_CAP;
        self.ring_cursor = 0;
    }

    #[cold]
    #[inline(never)]
    fn grow_heap(&mut self) {
        let next_sets = self.fmt_sets.len().saturating_mul(4).min(EIP55_CACHE_SETS);
        let next_cap = self.entry_cap.saturating_mul(4).min(EIP55_ENTRY_CAP);
        let next_mask = next_sets.wrapping_sub(1);
        self.entries
            .reserve_exact(next_cap.saturating_sub(self.entries.len()));
        let mut fmt_sets = vec![Eip55IndexSet::EMPTY; next_sets];
        let mut parse_sets = vec![Eip55IndexSet::EMPTY; next_sets];
        for (idx, entry) in self.entries.iter().enumerate() {
            let slot_u16 = u16::try_from(idx).unwrap_or(0);
            let (fs, ft) = eip55_addr_hash(entry.addr);
            let (ps, pt) = eip55_ascii_hash(&entry.ascii);
            if let Some(set) = fmt_sets.get_mut(fs & next_mask) {
                set.insert(ft, slot_u16);
            }
            if let Some(set) = parse_sets.get_mut(ps & next_mask) {
                set.insert(pt, slot_u16);
            }
        }
        self.fmt_sets = fmt_sets;
        self.parse_sets = parse_sets;
        self.set_mask = next_mask;
        self.entry_cap = next_cap;
    }

    #[inline]
    fn insert_pair_with_hashes(
        &mut self,
        addr: Address,
        ascii: [u8; 42],
        fmt_set: usize,
        fmt_tag: u8,
        parse_set: usize,
        parse_tag: u8,
    ) {
        if self.set_mask == 0 {
            let len = usize::from(self.inline_len);
            if let Some(entries) = self.inline_entries.get(..len)
                && entries.iter().any(|e| e.addr == addr)
            {
                return;
            }
            if len < EIP55_INLINE_CAP {
                if let (Some(e), Some(ft), Some(pt)) = (
                    self.inline_entries.get_mut(len),
                    self.inline_fmt_tags.get_mut(len),
                    self.inline_parse_tags.get_mut(len),
                ) {
                    *e = Eip55Entry { addr, ascii };
                    *ft = fmt_tag;
                    *pt = parse_tag;
                    self.inline_len = self.inline_len.saturating_add(1);
                }
                return;
            }
            self.promote_to_heap();
        }

        let slot_u16 = if let Some(existing) = self.find_existing_slot(addr, fmt_set, fmt_tag) {
            existing
        } else {
            if self.entries.len() == self.entry_cap && self.entry_cap < EIP55_ENTRY_CAP {
                self.grow_heap();
            }
            if self.entries.len() < self.entry_cap {
                let slot_idx = self.entries.len();
                self.entries.push(Eip55Entry { addr, ascii });
                u16::try_from(slot_idx).unwrap_or(0)
            } else {
                let slot_idx = self.ring_cursor;
                self.ring_cursor = slot_idx.wrapping_add(1) & EIP55_ENTRY_MASK;
                if let Some(cell) = self.entries.get_mut(slot_idx) {
                    *cell = Eip55Entry { addr, ascii };
                }
                u16::try_from(slot_idx).unwrap_or(0)
            }
        };
        if let Some(set) = self.fmt_sets.get_mut(fmt_set & self.set_mask) {
            set.insert(fmt_tag, slot_u16);
        }
        if let Some(set) = self.parse_sets.get_mut(parse_set & self.set_mask) {
            set.insert(parse_tag, slot_u16);
        }
    }
}

thread_local! {
    static EIP55_BI_CACHE: RefCell<Eip55BiCache> = const { RefCell::new(Eip55BiCache::new_inline()) };
}

#[inline]
fn eip55_addr_hash(addr: Address) -> (usize, u8) {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
    ] = addr.0.0;
    let lo = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let mid = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let hi = u64::from(u32::from_le_bytes([b16, b17, b18, b19]));
    let mut h = lo ^ mid.rotate_left(21) ^ hi.rotate_left(42);
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    let set_idx =
        usize::try_from(h & u64::try_from(EIP55_CACHE_SET_MASK).unwrap_or(0)).unwrap_or(0);
    let tag = u8::try_from((h >> 16) & 0xff).unwrap_or(0) | 1;
    (set_idx, tag)
}

#[inline]
fn eip55_ascii_hash(raw: &[u8; 42]) -> (usize, u8) {
    const K: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut h: u64 = 0;
    let (chunks, _) = raw.get(2..42).unwrap_or(&[]).as_chunks::<8>();
    for &bytes in chunks {
        h = (h ^ u64::from_le_bytes(bytes)).wrapping_mul(K);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    let set_idx =
        usize::try_from(h & u64::try_from(EIP55_CACHE_SET_MASK).unwrap_or(0)).unwrap_or(0);
    let tag = u8::try_from((h >> 16) & 0xff).unwrap_or(0) | 1;
    (set_idx, tag)
}

#[expect(
    clippy::indexing_slicing,
    reason = "const-evaluated 256-entry ASCII lookup table indexed strictly by byte values <= 255"
)]
const fn build_hex_nibble_lut() -> [u8; 256] {
    let mut lut = [0xffu8; 256];
    let mut idx: usize = 48; // b'0'
    let mut val: u8 = 0;
    while val < 10 {
        lut[idx] = val;
        idx = idx.wrapping_add(1);
        val = val.wrapping_add(1);
    }
    let mut lo_idx: usize = 97; // b'a'
    let mut hi_idx: usize = 65; // b'A'
    let mut hex_val: u8 = 10;
    while hex_val < 16 {
        lut[lo_idx] = hex_val;
        lut[hi_idx] = hex_val;
        lo_idx = lo_idx.wrapping_add(1);
        hi_idx = hi_idx.wrapping_add(1);
        hex_val = hex_val.wrapping_add(1);
    }
    lut
}

const HEX_NIBBLE_LUT: [u8; 256] = build_hex_nibble_lut();

/// Zero-allocation stack EIP-55 strict checksum parser for a validated `0x`-prefixed 42-byte slice.
///
/// Decodes all 20 bytes and lowercase hex in a single pass, hashes the 40 lowercase ASCII hex
/// characters with `keccak256` on the stack, and verifies every alphabetical character's exact
/// EIP-55 bit without allocating a temporary `String`.
#[inline]
fn parse_eip55_strict_bytes(raw_bytes: &[u8; 42]) -> Option<Address> {
    let mut addr = [0u8; 20];
    let mut lower_hex = [0u8; 40];
    let hex_slice = raw_bytes.get(2..42)?;
    let (pairs, _) = hex_slice.as_chunks::<2>();
    let (lower_pairs, _) = lower_hex.as_chunks_mut::<2>();
    for ((&[hi_ch, lo_ch], dst_byte), [dst_hi, dst_lo]) in pairs
        .iter()
        .zip(addr.iter_mut())
        .zip(lower_pairs.iter_mut())
    {
        let hi_nib = *HEX_NIBBLE_LUT.get(usize::from(hi_ch))?;
        let lo_nib = *HEX_NIBBLE_LUT.get(usize::from(lo_ch))?;
        if (hi_nib | lo_nib) >= 16 {
            return None;
        }
        *dst_byte = (hi_nib << 4) | lo_nib;
        *dst_hi = hi_ch | ((hi_ch & 0x40) >> 1);
        *dst_lo = lo_ch | ((lo_ch & 0x40) >> 1);
    }

    let hash = alloy_primitives::keccak256(lower_hex);
    let (lower_pairs_ro, _) = lower_hex.as_chunks::<2>();
    let mut mismatch = 0u8;
    for (((&[hi_ch, lo_ch], &hb), &b), &[lhi, llo]) in pairs
        .iter()
        .zip(hash.0.iter())
        .zip(addr.iter())
        .zip(lower_pairs_ro.iter())
    {
        let exp_hi = if (b >> 4) >= 10 && (hb & 0x80) != 0 {
            lhi ^ 0x20
        } else {
            lhi
        };
        let exp_lo = if (b & 0x0f) >= 10 && (hb & 0x08) != 0 {
            llo ^ 0x20
        } else {
            llo
        };
        mismatch |= (hi_ch ^ exp_hi) | (lo_ch ^ exp_lo);
    }

    if mismatch == 0 {
        Some(Address::new(addr))
    } else {
        None
    }
}

/// Strictly parses an EIP-55 checksummed EVM address (`0x` + 40 hex chars).
///
/// Rejects missing `0x`, wrong lengths, non-hex digits, and invalid EIP-55 casing (e.g., all-lower
/// or all-upper addresses whose checksum differs). Validated addresses are memoized in a bounded
/// progressive (inline 16 -> 64 -> 256 -> 1,024 -> 4,096-entry, 1,024×8-way) thread-local cache
/// keyed on the exact 42-byte ASCII input and cross-populated with EIP-55 formatting; errors are
/// never cached.
///
/// # Errors
///
/// Returns [`DomainError::InvalidAddress`] if `raw` is not a strictly valid EIP-55 address.
pub fn parse_eip55_address(raw: &str) -> Result<Address, DomainError> {
    let Ok(raw_bytes) = <[u8; 42]>::try_from(raw.as_bytes()) else {
        return Err(DomainError::InvalidAddress(raw.to_owned()));
    };
    if !matches!(raw_bytes, [b'0', b'x', ..]) {
        return Err(DomainError::InvalidAddress(raw.to_owned()));
    }
    let (set_idx, tag) = eip55_ascii_hash(&raw_bytes);

    if let Ok(Some(cached)) = EIP55_BI_CACHE.try_with(|cache| {
        cache
            .try_borrow()
            .ok()
            .and_then(|c| c.lookup_parse(&raw_bytes, set_idx, tag))
    }) {
        return Ok(cached);
    }

    let Some(addr) = parse_eip55_strict_bytes(&raw_bytes) else {
        return Err(DomainError::InvalidAddress(raw.to_owned()));
    };
    let (fmt_set, fmt_tag) = eip55_addr_hash(addr);
    let _ = EIP55_BI_CACHE.try_with(|cache| {
        if let Ok(mut c) = cache.try_borrow_mut() {
            c.insert_pair_with_hashes(addr, raw_bytes, fmt_set, fmt_tag, set_idx, tag);
        }
    });
    Ok(addr)
}

/// Distinguishes native chain gas currency from ERC-20 / receipt token contracts.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed EVM asset kind ontology separating native ETH from contract tokens"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssetKind {
    /// Native chain currency (e.g., ETH on Ethereum Mainnet or Base — distinct from WETH!).
    Native,
    /// Token contract identified by its 20-byte EVM address.
    Erc20(Address),
}

/// Canonical typed asset identifier: `<decimal_chain_id>:native` or
/// `<decimal_chain_id>:<EIP-55 checksummed 0xAddress>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetId {
    /// Chain on which this asset exists.
    pub chain: Chain,
    /// Native gas currency or token contract address.
    pub kind: AssetKind,
}

impl AssetId {
    /// Constructs a native-currency [`AssetId`] for `chain`.
    #[must_use]
    pub const fn native(chain: Chain) -> Self {
        Self {
            chain,
            kind: AssetKind::Native,
        }
    }

    /// Constructs a contract-token [`AssetId`] for `(chain, address)`.
    #[must_use]
    pub const fn erc20(chain: Chain, address: Address) -> Self {
        Self {
            chain,
            kind: AssetKind::Erc20(address),
        }
    }

    /// Strictly parses `<decimal_chain_id>:native` or `<decimal_chain_id>:<EIP-55 address>`.
    ///
    /// Rejects chain names, leading zeroes on chain IDs, missing `0x`, and invalid EIP-55
    /// checksums.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidAssetId`], [`DomainError::UnsupportedChainId`], or
    /// [`DomainError::InvalidAddress`].
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let Some((chain_part, rest)) = raw.split_once(':') else {
            return Err(DomainError::InvalidAssetId(raw.to_owned()));
        };
        let chain = match chain_part {
            "1" => Chain::EthereumMainnet,
            "10" => Chain::Optimism,
            "8453" => Chain::Base,
            "42161" => Chain::ArbitrumOne,
            _ => parse_chain_slow(raw, chain_part)?,
        };

        if rest == "native" {
            return Ok(Self::native(chain));
        }
        let addr = parse_eip55_address(rest)?;
        Ok(Self::erc20(chain, addr))
    }
}

#[cold]
#[inline(never)]
fn parse_chain_slow(raw: &str, chain_part: &str) -> Result<Chain, DomainError> {
    if chain_part.is_empty()
        || (chain_part.len() > 1 && chain_part.starts_with('0'))
        || !chain_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DomainError::InvalidAssetId(raw.to_owned()));
    }
    let chain_num = chain_part
        .parse::<u64>()
        .map_err(|_| DomainError::InvalidAssetId(raw.to_owned()))?;
    Chain::from_chain_id(chain_num)
}

/// Formats `addr` as EIP-55 checksummed ASCII (`0x` + 40 hex chars) using the shared 4,096-entry
/// (1,024×8-way) thread-local cache with zero heap allocation on hits.
#[inline]
fn format_address_eip55_cached(addr: Address) -> [u8; 42] {
    let (set_idx, tag) = eip55_addr_hash(addr);
    if let Ok(Some(cached)) = EIP55_BI_CACHE.try_with(|cache| {
        cache
            .try_borrow()
            .ok()
            .and_then(|c| c.lookup_fmt(addr, set_idx, tag))
    }) {
        return cached;
    }

    let mut buf = [0u8; 42];
    let _ = addr.to_checksum_raw(&mut buf, None);
    let (parse_set, parse_tag) = eip55_ascii_hash(&buf);
    let _ = EIP55_BI_CACHE.try_with(|cache| {
        if let Ok(mut c) = cache.try_borrow_mut() {
            c.insert_pair_with_hashes(addr, buf, set_idx, tag, parse_set, parse_tag);
        }
    });
    buf
}

#[inline]
const fn chain_id_ascii(chain: Chain) -> &'static [u8] {
    match chain {
        Chain::EthereumMainnet => b"1",
        Chain::Optimism => b"10",
        Chain::Base => b"8453",
        Chain::ArbitrumOne => b"42161",
    }
}

/// Formats `asset` into a stack `[u8; 64]` buffer (`<decimal_chain_id>:native` or
/// `<decimal_chain_id>:<EIP-55 0xAddress>`), returning `(buf, len)` with `len <= 63`.
#[inline]
pub(crate) fn format_asset_id_bytes(asset: AssetId) -> ([u8; 64], usize) {
    let mut buf = [0u8; 64];
    let chain_bytes = chain_id_ascii(asset.chain);
    let mut pos = chain_bytes.len();
    if let Some(dst) = buf.get_mut(..pos) {
        dst.copy_from_slice(chain_bytes);
    }
    if let Some(slot) = buf.get_mut(pos) {
        *slot = b':';
        pos = pos.wrapping_add(1);
    }
    match asset.kind {
        AssetKind::Native => {
            let native = b"native";
            let end = pos.wrapping_add(native.len());
            if let Some(dst) = buf.get_mut(pos..end) {
                dst.copy_from_slice(native);
                pos = end;
            }
        }
        AssetKind::Erc20(addr) => {
            let formatted = format_address_eip55_cached(addr);
            let end = pos.wrapping_add(formatted.len());
            if let Some(dst) = buf.get_mut(pos..end) {
                dst.copy_from_slice(&formatted);
                pos = end;
            }
        }
    }
    (buf, pos)
}

impl fmt::Display for AssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (buf, len) = format_asset_id_bytes(*self);
        let slice = buf.get(..len).ok_or(fmt::Error)?;
        let text = core::str::from_utf8(slice).map_err(|_| fmt::Error)?;
        f.write_str(text)
    }
}

impl Serialize for AssetId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (buf, len) = format_asset_id_bytes(*self);
        let slice = buf
            .get(..len)
            .ok_or_else(|| ser::Error::custom("AssetId formatted length exceeded buffer"))?;
        let text = core::str::from_utf8(slice)
            .map_err(|_| ser::Error::custom("AssetId formatted bytes were not valid UTF-8"))?;
        serializer.serialize_str(text)
    }
}

impl<'de> Deserialize<'de> for AssetId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AssetIdVisitor;

        impl de::Visitor<'_> for AssetIdVisitor {
            type Value = AssetId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a canonical AssetId string (`<chain_id>:native` or `<chain_id>:<EIP-55 address>`)",
                )
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                AssetId::parse(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(AssetIdVisitor)
    }
}

/// Receipt standard distinguishing fungible ERC-20 shares from non-fungible CLMM ERC-721 NFTs
/// (enforcing `E3023` so raw Slipstream NFTs can never enter ERC-20 Pendle SY slots).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed onchain receipt standard ontology for static composability checks"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptStandard {
    /// Native gas currency.
    Native,
    /// Fungible ERC-20 token or LP share.
    Erc20Fungible,
    /// Fungible ERC-4626 tokenized vault share.
    Erc4626Share,
    /// Non-fungible ERC-721 concentrated liquidity NFT (`UniV3` / Slipstream).
    Erc721Nft,
    /// Singleton ERC-6909 claim balance (Uniswap v4).
    Erc6909,
    /// Rebasing ERC-20 token (e.g., Aave aToken / Lido stETH).
    RebasingToken,
    /// Non-transferable lending liability debt unit.
    DebtToken,
    /// In-flight cross-chain bridge settlement intent.
    BridgeIntent,
}

/// Closed protocol identifier covering the Top-50 `DeFi` catalog (`SPEC-05`), all 29 verified
/// AMM/DEX protocols, and infrastructure primitives in `contracts/manifest.toml`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed protocol registry ontology for static enum dispatch"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolId {
    /// Wrapped Ether (WETH9 / OP Stack predeploy).
    Weth = 0,
    /// Aerodrome v2 volatile/stable AMM + gauges (Base).
    AerodromeV2 = 1,
    /// Aerodrome Slipstream concentrated liquidity v1/v2 (Base).
    AerodromeSlipstream = 2,
    /// Velodrome v2 AMM + gauges (Optimism).
    VelodromeV2 = 3,
    /// Velodrome Slipstream concentrated liquidity (Optimism).
    VelodromeSlipstream = 4,
    /// Aave v2 lending pool (Mainnet).
    AaveV2 = 5,
    /// Aave v3 lending pools.
    AaveV3 = 6,
    /// Aave v4 Liquidity Hub + Spoke architecture.
    AaveV4 = 7,
    /// Moonwell core Comptroller + mTokens (Base).
    MoonwellCore = 8,
    /// Moonwell curated `MetaMorpho` vaults (Base).
    MoonwellMetaMorpho = 9,
    /// Beefy Vault v7 auto-compounders.
    BeefyV7 = 10,
    /// Beefy Cowcentrated CLM ERC-20 wrappers.
    BeefyClm = 11,
    /// Pendle v3/v4 yield tokenization (Router Diamond, Market, SY, PT, YT).
    PendleV4 = 12,
    /// Spectra v2 yield tokenization.
    SpectraV2 = 13,
    /// Makina Machine / Caliber / Depositor / Redeemer / `SecurityModule`.
    Makina = 14,
    /// Uniswap v2.
    UniswapV2 = 15,
    /// Uniswap v3.
    UniswapV3 = 16,
    /// Uniswap v4 singleton `PoolManager` + hooks.
    UniswapV4 = 17,
    /// Morpho Blue isolated lending.
    MorphoBlue = 18,
    /// `MetaMorpho` ERC-4626 lending vaults.
    MetaMorpho = 19,
    /// Curve StableSwap-NG.
    CurveStableSwapNg = 20,
    /// Curve `CryptoSwap` (v2 / TwoCrypto-NG / TriCrypto-NG).
    CurveCryptoSwap = 21,
    /// Balancer v2 weighted/stable vaults.
    BalancerV2 = 22,
    /// Balancer v3 singleton vault.
    BalancerV3 = 23,
    /// Lido stETH / wstETH liquid staking.
    Lido = 24,
    /// Spark (`SparkLend` / sUSDS / sDAI).
    Spark = 25,
    /// Compound v3 Comet.
    CompoundV3 = 26,
    /// Fluid (Instadapp lending & DEX umbrella).
    Fluid = 27,
    /// Euler v2 (EVK + EVC).
    EulerV2 = 28,
    /// Sky / Maker (USDS / sUSDS).
    Sky = 29,
    /// Ethena (`USDe` / sUSDe).
    Ethena = 30,
    /// Ether.fi (eETH / weETH).
    EtherFi = 31,
    /// Rocket Pool (rETH).
    RocketPool = 32,
    /// Coinbase Wrapped (cbETH / cbBTC).
    CoinbaseWrapped = 33,
    /// Usual (USD0 / USD0++).
    Usual = 34,
    /// Lombard (LBTC).
    Lombard = 35,
    /// Convex Finance.
    Convex = 36,
    /// Aura Finance.
    Aura = 37,
    /// Yearn v3 vaults.
    YearnV3 = 38,
    /// Frax (sfrxETH / Fraxlend / sFRAX).
    Frax = 39,
    /// Silo Finance isolated lending.
    Silo = 40,
    /// Gearbox v3 credit accounts.
    Gearbox = 41,
    /// Maverick v2 AMM.
    MaverickV2 = 42,
    /// `PancakeSwap` v3.
    PancakeSwapV3 = 43,
    /// `SushiSwap` umbrella (legacy v2/v3 tag).
    SushiSwap = 44,
    /// Seamless Protocol (Base).
    Seamless = 45,
    /// Extra Finance.
    ExtraFinance = 46,
    /// Curve `LlamaLend` (crvUSD).
    CurveLlamaLend = 47,
    /// Gyroscope 2-CLP / 3-CLP / E-CLP.
    Gyroscope = 48,
    /// Across v3 intent bridge.
    AcrossV3 = 49,
    /// Circle CCTP v2 burn/mint USDC bridge.
    CctpV2 = 50,
    /// Stargate v2 OFT bridge.
    StargateV2 = 51,
    /// Chainlink CCIP messaging/token bridge.
    ChainlinkCcip = 52,
    /// Everclear clearing bridge.
    Everclear = 53,
    /// Relay solver bridge.
    Relay = 54,
    /// Hyperlane messaging bridge.
    Hyperlane = 55,
    /// OP `SuperchainERC20` bridge.
    SuperchainErc20 = 56,
    /// Native OP Stack L1/L2 `StandardBridge`.
    OpStackNativeBridge = 57,
    /// Canonical Multicall3 execution batcher.
    Multicall3 = 58,
    /// Canonical Permit2 allowance router.
    Permit2 = 59,
    /// Aero.xyz unified `MetaDEX` (`MetaRouter` + V2 + CL + dynamic fee hook).
    AeroMetaDex = 60,
    /// Curve v1 plain / lending / meta `StableSwap` pools (`A_PRECISION = 1` or `100`).
    CurveStableV1 = 61,
    /// `CoW` AMM function-maximizing 0-fee weighted pools.
    CowAmm = 62,
    /// `SushiSwap` v2 constant-product AMM.
    SushiSwapV2 = 63,
    /// `SushiSwap` v3 concentrated liquidity AMM.
    SushiSwapV3 = 64,
    /// Sushi Trident constant-product / stable AMM.
    SushiTrident = 65,
    /// `PancakeSwap` v2 constant-product AMM.
    PancakeSwapV2 = 66,
    /// `PancakeSwap` `StableSwap` AMM.
    PancakeSwapStable = 67,
    /// `PancakeSwap` Infinity singleton CL / Bin AMM.
    PancakeSwapInfinity = 68,
    /// Maverick v1 discrete-bin AMM.
    MaverickV1 = 69,
    /// Fluid DEX smart-collateral / smart-debt shifted constant-product AMM.
    FluidDex = 70,
    /// Trader Joe / LFJ Liquidity Book v2.0–v2.2 discrete-bin AMM.
    TraderJoeLb = 71,
    /// `KyberSwap` Classic DMM amplified constant-product AMM.
    KyberSwapClassic = 72,
    /// `KyberSwap` Elastic concentrated liquidity AMM.
    KyberSwapElastic = 73,
    /// Ambient / `CrocSwap` singleton DEX.
    Ambient = 74,
    /// Camelot v2 asymmetric-fee constant-product AMM.
    CamelotV2 = 75,
    /// Camelot v3 Algebra dynamic-fee CLMM.
    CamelotV3 = 76,
    /// Ramses v1 / v2 Solidly volatile & stable AMM.
    RamsesV1 = 77,
    /// Ramses v2 / v3 concentrated liquidity AMM.
    RamsesCl = 78,
    /// `AlienBase` v2 constant-product AMM (Base).
    AlienBaseV2 = 79,
    /// `AlienBase` v3 concentrated liquidity AMM (Base).
    AlienBaseV3 = 80,
    /// `BaseSwap` v2 constant-product AMM (Base).
    BaseSwapV2 = 81,
    /// `BaseSwap` v3 concentrated liquidity AMM (Base).
    BaseSwapV3 = 82,
    /// `SwapBased` v2 constant-product / Solidly AMM (Base).
    SwapBasedV2 = 83,
    /// `SwapBased` v3 Algebra CLMM (Base).
    SwapBasedV3 = 84,
    /// DODO v1/v2 DVM/DPP/DSP proactive market maker.
    Dodo = 85,
    /// Fraxswap TWAMM constant-product AMM.
    Fraxswap = 86,
    /// Bancor v3 virtual-reserve AMM.
    BancorV3 = 87,
    /// Bancor Carbon `DeFi` asymmetric range AMM.
    CarbonDefi = 88,
    /// `WOOFi` sPMM v2.1 oracle-guided proactive market maker.
    WooFi = 89,
    /// Ekubo singleton Q128.128 concentrated liquidity AMM.
    Ekubo = 90,
    /// `SmarDex` fictitious-reserve constant-product AMM.
    SmarDex = 91,
    /// Equalizer Solidly v2 AMM.
    Equalizer = 92,
}

impl ProtocolId {
    /// Total number of closed [`ProtocolId`] variants (`<= 128` for [`ProtocolIdMask`]).
    pub const COUNT: usize = 93;

    /// All [`ProtocolId`] variants in dense discriminant order (`0..COUNT`).
    pub const ALL: [Self; Self::COUNT] = [
        Self::Weth,
        Self::AerodromeV2,
        Self::AerodromeSlipstream,
        Self::VelodromeV2,
        Self::VelodromeSlipstream,
        Self::AaveV2,
        Self::AaveV3,
        Self::AaveV4,
        Self::MoonwellCore,
        Self::MoonwellMetaMorpho,
        Self::BeefyV7,
        Self::BeefyClm,
        Self::PendleV4,
        Self::SpectraV2,
        Self::Makina,
        Self::UniswapV2,
        Self::UniswapV3,
        Self::UniswapV4,
        Self::MorphoBlue,
        Self::MetaMorpho,
        Self::CurveStableSwapNg,
        Self::CurveCryptoSwap,
        Self::BalancerV2,
        Self::BalancerV3,
        Self::Lido,
        Self::Spark,
        Self::CompoundV3,
        Self::Fluid,
        Self::EulerV2,
        Self::Sky,
        Self::Ethena,
        Self::EtherFi,
        Self::RocketPool,
        Self::CoinbaseWrapped,
        Self::Usual,
        Self::Lombard,
        Self::Convex,
        Self::Aura,
        Self::YearnV3,
        Self::Frax,
        Self::Silo,
        Self::Gearbox,
        Self::MaverickV2,
        Self::PancakeSwapV3,
        Self::SushiSwap,
        Self::Seamless,
        Self::ExtraFinance,
        Self::CurveLlamaLend,
        Self::Gyroscope,
        Self::AcrossV3,
        Self::CctpV2,
        Self::StargateV2,
        Self::ChainlinkCcip,
        Self::Everclear,
        Self::Relay,
        Self::Hyperlane,
        Self::SuperchainErc20,
        Self::OpStackNativeBridge,
        Self::Multicall3,
        Self::Permit2,
        Self::AeroMetaDex,
        Self::CurveStableV1,
        Self::CowAmm,
        Self::SushiSwapV2,
        Self::SushiSwapV3,
        Self::SushiTrident,
        Self::PancakeSwapV2,
        Self::PancakeSwapStable,
        Self::PancakeSwapInfinity,
        Self::MaverickV1,
        Self::FluidDex,
        Self::TraderJoeLb,
        Self::KyberSwapClassic,
        Self::KyberSwapElastic,
        Self::Ambient,
        Self::CamelotV2,
        Self::CamelotV3,
        Self::RamsesV1,
        Self::RamsesCl,
        Self::AlienBaseV2,
        Self::AlienBaseV3,
        Self::BaseSwapV2,
        Self::BaseSwapV3,
        Self::SwapBasedV2,
        Self::SwapBasedV3,
        Self::Dodo,
        Self::Fraxswap,
        Self::BancorV3,
        Self::CarbonDefi,
        Self::WooFi,
        Self::Ekubo,
        Self::SmarDex,
        Self::Equalizer,
    ];

    /// Compact `u8` discriminant matching `#[repr(u8)]` without `as` casts.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Weth => 0,
            Self::AerodromeV2 => 1,
            Self::AerodromeSlipstream => 2,
            Self::VelodromeV2 => 3,
            Self::VelodromeSlipstream => 4,
            Self::AaveV2 => 5,
            Self::AaveV3 => 6,
            Self::AaveV4 => 7,
            Self::MoonwellCore => 8,
            Self::MoonwellMetaMorpho => 9,
            Self::BeefyV7 => 10,
            Self::BeefyClm => 11,
            Self::PendleV4 => 12,
            Self::SpectraV2 => 13,
            Self::Makina => 14,
            Self::UniswapV2 => 15,
            Self::UniswapV3 => 16,
            Self::UniswapV4 => 17,
            Self::MorphoBlue => 18,
            Self::MetaMorpho => 19,
            Self::CurveStableSwapNg => 20,
            Self::CurveCryptoSwap => 21,
            Self::BalancerV2 => 22,
            Self::BalancerV3 => 23,
            Self::Lido => 24,
            Self::Spark => 25,
            Self::CompoundV3 => 26,
            Self::Fluid => 27,
            Self::EulerV2 => 28,
            Self::Sky => 29,
            Self::Ethena => 30,
            Self::EtherFi => 31,
            Self::RocketPool => 32,
            Self::CoinbaseWrapped => 33,
            Self::Usual => 34,
            Self::Lombard => 35,
            Self::Convex => 36,
            Self::Aura => 37,
            Self::YearnV3 => 38,
            Self::Frax => 39,
            Self::Silo => 40,
            Self::Gearbox => 41,
            Self::MaverickV2 => 42,
            Self::PancakeSwapV3 => 43,
            Self::SushiSwap => 44,
            Self::Seamless => 45,
            Self::ExtraFinance => 46,
            Self::CurveLlamaLend => 47,
            Self::Gyroscope => 48,
            Self::AcrossV3 => 49,
            Self::CctpV2 => 50,
            Self::StargateV2 => 51,
            Self::ChainlinkCcip => 52,
            Self::Everclear => 53,
            Self::Relay => 54,
            Self::Hyperlane => 55,
            Self::SuperchainErc20 => 56,
            Self::OpStackNativeBridge => 57,
            Self::Multicall3 => 58,
            Self::Permit2 => 59,
            Self::AeroMetaDex => 60,
            Self::CurveStableV1 => 61,
            Self::CowAmm => 62,
            Self::SushiSwapV2 => 63,
            Self::SushiSwapV3 => 64,
            Self::SushiTrident => 65,
            Self::PancakeSwapV2 => 66,
            Self::PancakeSwapStable => 67,
            Self::PancakeSwapInfinity => 68,
            Self::MaverickV1 => 69,
            Self::FluidDex => 70,
            Self::TraderJoeLb => 71,
            Self::KyberSwapClassic => 72,
            Self::KyberSwapElastic => 73,
            Self::Ambient => 74,
            Self::CamelotV2 => 75,
            Self::CamelotV3 => 76,
            Self::RamsesV1 => 77,
            Self::RamsesCl => 78,
            Self::AlienBaseV2 => 79,
            Self::AlienBaseV3 => 80,
            Self::BaseSwapV2 => 81,
            Self::BaseSwapV3 => 82,
            Self::SwapBasedV2 => 83,
            Self::SwapBasedV3 => 84,
            Self::Dodo => 85,
            Self::Fraxswap => 86,
            Self::BancorV3 => 87,
            Self::CarbonDefi => 88,
            Self::WooFi => 89,
            Self::Ekubo => 90,
            Self::SmarDex => 91,
            Self::Equalizer => 92,
        }
    }

    /// Decodes a compact `u8` discriminant produced by [`Self::as_u8`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Weth),
            1 => Some(Self::AerodromeV2),
            2 => Some(Self::AerodromeSlipstream),
            3 => Some(Self::VelodromeV2),
            4 => Some(Self::VelodromeSlipstream),
            5 => Some(Self::AaveV2),
            6 => Some(Self::AaveV3),
            7 => Some(Self::AaveV4),
            8 => Some(Self::MoonwellCore),
            9 => Some(Self::MoonwellMetaMorpho),
            10 => Some(Self::BeefyV7),
            11 => Some(Self::BeefyClm),
            12 => Some(Self::PendleV4),
            13 => Some(Self::SpectraV2),
            14 => Some(Self::Makina),
            15 => Some(Self::UniswapV2),
            16 => Some(Self::UniswapV3),
            17 => Some(Self::UniswapV4),
            18 => Some(Self::MorphoBlue),
            19 => Some(Self::MetaMorpho),
            20 => Some(Self::CurveStableSwapNg),
            21 => Some(Self::CurveCryptoSwap),
            22 => Some(Self::BalancerV2),
            23 => Some(Self::BalancerV3),
            24 => Some(Self::Lido),
            25 => Some(Self::Spark),
            26 => Some(Self::CompoundV3),
            27 => Some(Self::Fluid),
            28 => Some(Self::EulerV2),
            29 => Some(Self::Sky),
            30 => Some(Self::Ethena),
            31 => Some(Self::EtherFi),
            32 => Some(Self::RocketPool),
            33 => Some(Self::CoinbaseWrapped),
            34 => Some(Self::Usual),
            35 => Some(Self::Lombard),
            36 => Some(Self::Convex),
            37 => Some(Self::Aura),
            38 => Some(Self::YearnV3),
            39 => Some(Self::Frax),
            40 => Some(Self::Silo),
            41 => Some(Self::Gearbox),
            42 => Some(Self::MaverickV2),
            43 => Some(Self::PancakeSwapV3),
            44 => Some(Self::SushiSwap),
            45 => Some(Self::Seamless),
            46 => Some(Self::ExtraFinance),
            47 => Some(Self::CurveLlamaLend),
            48 => Some(Self::Gyroscope),
            49 => Some(Self::AcrossV3),
            50 => Some(Self::CctpV2),
            51 => Some(Self::StargateV2),
            52 => Some(Self::ChainlinkCcip),
            53 => Some(Self::Everclear),
            54 => Some(Self::Relay),
            55 => Some(Self::Hyperlane),
            56 => Some(Self::SuperchainErc20),
            57 => Some(Self::OpStackNativeBridge),
            58 => Some(Self::Multicall3),
            59 => Some(Self::Permit2),
            60 => Some(Self::AeroMetaDex),
            61 => Some(Self::CurveStableV1),
            62 => Some(Self::CowAmm),
            63 => Some(Self::SushiSwapV2),
            64 => Some(Self::SushiSwapV3),
            65 => Some(Self::SushiTrident),
            66 => Some(Self::PancakeSwapV2),
            67 => Some(Self::PancakeSwapStable),
            68 => Some(Self::PancakeSwapInfinity),
            69 => Some(Self::MaverickV1),
            70 => Some(Self::FluidDex),
            71 => Some(Self::TraderJoeLb),
            72 => Some(Self::KyberSwapClassic),
            73 => Some(Self::KyberSwapElastic),
            74 => Some(Self::Ambient),
            75 => Some(Self::CamelotV2),
            76 => Some(Self::CamelotV3),
            77 => Some(Self::RamsesV1),
            78 => Some(Self::RamsesCl),
            79 => Some(Self::AlienBaseV2),
            80 => Some(Self::AlienBaseV3),
            81 => Some(Self::BaseSwapV2),
            82 => Some(Self::BaseSwapV3),
            83 => Some(Self::SwapBasedV2),
            84 => Some(Self::SwapBasedV3),
            85 => Some(Self::Dodo),
            86 => Some(Self::Fraxswap),
            87 => Some(Self::BancorV3),
            88 => Some(Self::CarbonDefi),
            89 => Some(Self::WooFi),
            90 => Some(Self::Ekubo),
            91 => Some(Self::SmarDex),
            92 => Some(Self::Equalizer),
            _ => None,
        }
    }

    /// Alias for [`Self::tag`]: canonical snake-case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.tag()
    }

    /// Stable wire and canonical-hash tag independent of Rust enum declaration order.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Weth => "weth",
            Self::AerodromeV2 => "aerodrome_v2",
            Self::AerodromeSlipstream => "aerodrome_slipstream",
            Self::VelodromeV2 => "velodrome_v2",
            Self::VelodromeSlipstream => "velodrome_slipstream",
            Self::AaveV2 => "aave_v2",
            Self::AaveV3 => "aave_v3",
            Self::AaveV4 => "aave_v4",
            Self::MoonwellCore => "moonwell_core",
            Self::MoonwellMetaMorpho => "moonwell_metamorpho",
            Self::BeefyV7 => "beefy_v7",
            Self::BeefyClm => "beefy_clm",
            Self::PendleV4 => "pendle_v4",
            Self::SpectraV2 => "spectra_v2",
            Self::Makina => "makina",
            Self::UniswapV2 => "uniswap_v2",
            Self::UniswapV3 => "uniswap_v3",
            Self::UniswapV4 => "uniswap_v4",
            Self::MorphoBlue => "morpho_blue",
            Self::MetaMorpho => "metamorpho",
            Self::CurveStableSwapNg => "curve_stableswap_ng",
            Self::CurveCryptoSwap => "curve_cryptoswap",
            Self::BalancerV2 => "balancer_v2",
            Self::BalancerV3 => "balancer_v3",
            Self::Lido => "lido",
            Self::Spark => "spark",
            Self::CompoundV3 => "compound_v3",
            Self::Fluid => "fluid",
            Self::EulerV2 => "euler_v2",
            Self::Sky => "sky",
            Self::Ethena => "ethena",
            Self::EtherFi => "etherfi",
            Self::RocketPool => "rocket_pool",
            Self::CoinbaseWrapped => "coinbase_wrapped",
            Self::Usual => "usual",
            Self::Lombard => "lombard",
            Self::Convex => "convex",
            Self::Aura => "aura",
            Self::YearnV3 => "yearn_v3",
            Self::Frax => "frax",
            Self::Silo => "silo",
            Self::Gearbox => "gearbox",
            Self::MaverickV2 => "maverick_v2",
            Self::PancakeSwapV3 => "pancakeswap_v3",
            Self::SushiSwap => "sushiswap",
            Self::Seamless => "seamless",
            Self::ExtraFinance => "extra_finance",
            Self::CurveLlamaLend => "curve_llamalend",
            Self::Gyroscope => "gyroscope",
            Self::AcrossV3 => "across_v3",
            Self::CctpV2 => "cctp_v2",
            Self::StargateV2 => "stargate_v2",
            Self::ChainlinkCcip => "chainlink_ccip",
            Self::Everclear => "everclear",
            Self::Relay => "relay",
            Self::Hyperlane => "hyperlane",
            Self::SuperchainErc20 => "superchain_erc20",
            Self::OpStackNativeBridge => "op_stack_native_bridge",
            Self::Multicall3 => "multicall3",
            Self::Permit2 => "permit2",
            Self::AeroMetaDex => "aero_metadex",
            Self::CurveStableV1 => "curve_stable_v1",
            Self::CowAmm => "cow_amm",
            Self::SushiSwapV2 => "sushiswap_v2",
            Self::SushiSwapV3 => "sushiswap_v3",
            Self::SushiTrident => "sushi_trident",
            Self::PancakeSwapV2 => "pancakeswap_v2",
            Self::PancakeSwapStable => "pancakeswap_stable",
            Self::PancakeSwapInfinity => "pancakeswap_infinity",
            Self::MaverickV1 => "maverick_v1",
            Self::FluidDex => "fluid_dex",
            Self::TraderJoeLb => "trader_joe_lb",
            Self::KyberSwapClassic => "kyberswap_classic",
            Self::KyberSwapElastic => "kyberswap_elastic",
            Self::Ambient => "ambient",
            Self::CamelotV2 => "camelot_v2",
            Self::CamelotV3 => "camelot_v3",
            Self::RamsesV1 => "ramses_v1",
            Self::RamsesCl => "ramses_cl",
            Self::AlienBaseV2 => "alienbase_v2",
            Self::AlienBaseV3 => "alienbase_v3",
            Self::BaseSwapV2 => "baseswap_v2",
            Self::BaseSwapV3 => "baseswap_v3",
            Self::SwapBasedV2 => "swapbased_v2",
            Self::SwapBasedV3 => "swapbased_v3",
            Self::Dodo => "dodo",
            Self::Fraxswap => "fraxswap",
            Self::BancorV3 => "bancor_v3",
            Self::CarbonDefi => "carbon_defi",
            Self::WooFi => "woofi",
            Self::Ekubo => "ekubo",
            Self::SmarDex => "smardex",
            Self::Equalizer => "equalizer",
        }
    }

    /// Parses a canonical [`ProtocolId`] tag string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::UnknownProtocol`] if `tag` is unrecognized.
    #[inline]
    pub fn from_tag(tag: &str) -> Result<Self, DomainError> {
        let bytes = tag.as_bytes();
        let len = bytes.len();
        if let (Some((head4, _)), Some((_, tail4))) = (
            bytes.split_first_chunk::<4>(),
            bytes.split_last_chunk::<4>(),
        ) && len <= PROTOCOL_TAG_MAX_LEN
        {
            let h4 = u32::from_le_bytes(*head4);
            let t4 = u32::from_le_bytes(*tail4);
            let slot_idx = protocol_tag_hash_slot_u32(h4, t4, len);
            if let Some(&disc) = PROTOCOL_TAG_LUT.get(usize::from(slot_idx))
                && let Some(rec) = PROTOCOL_TAG_RECORDS.get(usize::from(disc))
                && rec.matches(bytes, h4, t4)
            {
                return Ok(rec.proto);
            }
        } else if bytes == b"sky" {
            return Ok(Self::Sky);
        }
        Err(unknown_protocol_error(tag))
    }
}

const PROTOCOL_TAG_HASH_SIZE: usize = 512;
const PROTOCOL_TAG_HASH_MULT: u32 = 0x2fca_eeb9;
const PROTOCOL_TAG_HASH_SHIFT: u32 = 23;
const PROTOCOL_TAG_EMPTY_SLOT: u8 = u8::MAX;
const PROTOCOL_TAG_MAX_LEN: usize = 22;

#[derive(Clone, Copy)]
#[repr(align(32))]
struct ProtocolTagRecord {
    /// For `len >= 8`: bytes `0..8`; for `len in 4..=7`: `head4` (lo) and `tail4` (hi).
    w0: u64,
    /// For `len >= 8`: bytes `len-8..len`; unused (`0`) for `len < 8`.
    w1: u64,
    /// For `len >= 8`: bytes `((len - 8) >> 1)..+8` (covers every byte of `8..=24` branchlessly).
    w2: u64,
    len: u8,
    proto: ProtocolId,
}

impl ProtocolTagRecord {
    const EMPTY: Self = Self {
        w0: 0,
        w1: 0,
        w2: 0,
        len: 0,
        proto: ProtocolId::Weth,
    };

    const fn from_proto(proto: ProtocolId) -> Self {
        let bytes = proto.tag().as_bytes();
        let len = bytes.len();
        let [len_u8, ..] = len.to_le_bytes();
        if let (Some((hi, _)), Some((_, lo))) = (
            bytes.split_first_chunk::<8>(),
            bytes.split_last_chunk::<8>(),
        ) {
            let w0 = u64::from_ne_bytes(*hi);
            let w1 = u64::from_ne_bytes(*lo);
            let mid_off = len.saturating_sub(8) >> 1;
            let w2 = if let Some((_, tail)) = bytes.split_at_checked(mid_off)
                && let Some((mid, _)) = tail.split_first_chunk::<8>()
            {
                u64::from_ne_bytes(*mid)
            } else {
                0
            };
            return Self {
                w0,
                w1,
                w2,
                len: len_u8,
                proto,
            };
        }
        if let (Some((hi, _)), Some((_, lo))) = (
            bytes.split_first_chunk::<4>(),
            bytes.split_last_chunk::<4>(),
        ) {
            let w0 = u64::from_le_bytes([hi[0], hi[1], hi[2], hi[3], lo[0], lo[1], lo[2], lo[3]]);
            return Self {
                w0,
                w1: 0,
                w2: 0,
                len: len_u8,
                proto,
            };
        }
        Self {
            w0: 0,
            w1: 0,
            w2: 0,
            len: len_u8,
            proto,
        }
    }

    #[inline]
    fn matches(&self, bytes: &[u8], head4: u32, tail4: u32) -> bool {
        let len = bytes.len();
        if len != usize::from(self.len) {
            return false;
        }
        if let (Some((hi, _)), Some((_, lo))) = (
            bytes.split_first_chunk::<8>(),
            bytes.split_last_chunk::<8>(),
        ) {
            let mid_off = len.saturating_sub(8) >> 1;
            let Some((_, tail)) = bytes.split_at_checked(mid_off) else {
                return false;
            };
            let Some((mid, _)) = tail.split_first_chunk::<8>() else {
                return false;
            };
            return ((u64::from_ne_bytes(*hi) ^ self.w0)
                | (u64::from_ne_bytes(*lo) ^ self.w1)
                | (u64::from_ne_bytes(*mid) ^ self.w2))
                == 0;
        }
        let packed = u64::from(head4) | (u64::from(tail4) << 32);
        packed == self.w0
    }
}

#[inline]
const fn protocol_tag_hash_slot_u32(head4: u32, tail4: u32, len: usize) -> u16 {
    let [len_u8, ..] = len.to_le_bytes();
    let len_top = u32::from_le_bytes([0, 0, 0, len_u8]);
    let mixed = head4 ^ tail4.rotate_left(1) ^ len_top;
    let hashed = mixed.wrapping_mul(PROTOCOL_TAG_HASH_MULT) >> PROTOCOL_TAG_HASH_SHIFT;
    let [lo0, lo1, ..] = hashed.to_le_bytes();
    u16::from_le_bytes([lo0, lo1])
}

const fn const_u16_to_usize(v: u16) -> usize {
    let mut out: usize = 0;
    let mut bit: u32 = 0;
    while bit < 16 {
        if (v & (1u16 << bit)) != 0 {
            out |= 1usize << bit;
        }
        bit = bit.saturating_add(1);
    }
    out
}

const fn build_protocol_tag_records() -> [ProtocolTagRecord; ProtocolId::COUNT] {
    let mut out = [ProtocolTagRecord::EMPTY; ProtocolId::COUNT];
    let mut i: usize = 0;
    while i < ProtocolId::COUNT {
        if let Some((_, rest)) = ProtocolId::ALL.split_at_checked(i)
            && let [proto, ..] = rest
            && let Some((_, dst_rest)) = out.split_at_mut_checked(i)
            && let [dst, ..] = dst_rest
        {
            *dst = ProtocolTagRecord::from_proto(*proto);
        }
        i = i.saturating_add(1);
    }
    out
}

const fn build_protocol_tag_lut_checked() -> ([u8; PROTOCOL_TAG_HASH_SIZE], bool) {
    let mut table = [PROTOCOL_TAG_EMPTY_SLOT; PROTOCOL_TAG_HASH_SIZE];
    let mut all_valid = true;
    let mut i: usize = 0;
    while i < ProtocolId::COUNT {
        let Some((_, rest)) = ProtocolId::ALL.split_at_checked(i) else {
            all_valid = false;
            break;
        };
        let [proto, ..] = rest else {
            all_valid = false;
            break;
        };
        let bytes = proto.tag().as_bytes();
        if bytes.len() > PROTOCOL_TAG_MAX_LEN {
            all_valid = false;
        } else if let (Some((head4, _)), Some((_, tail4))) = (
            bytes.split_first_chunk::<4>(),
            bytes.split_last_chunk::<4>(),
        ) {
            let slot_u16 = protocol_tag_hash_slot_u32(
                u32::from_le_bytes(*head4),
                u32::from_le_bytes(*tail4),
                bytes.len(),
            );
            if let Some((_, tail)) = table.split_at_mut_checked(const_u16_to_usize(slot_u16))
                && let [slot, ..] = tail
            {
                if *slot != PROTOCOL_TAG_EMPTY_SLOT {
                    all_valid = false;
                }
                *slot = proto.as_u8();
            } else {
                all_valid = false;
            }
        } else if !matches!(bytes, b"sky") {
            all_valid = false;
        }
        i = i.saturating_add(1);
    }
    (table, all_valid)
}

const PROTOCOL_TAG_RECORDS: [ProtocolTagRecord; ProtocolId::COUNT] = build_protocol_tag_records();
const PROTOCOL_TAG_LUT_BUILD: ([u8; PROTOCOL_TAG_HASH_SIZE], bool) =
    build_protocol_tag_lut_checked();
const PROTOCOL_TAG_LUT: [u8; PROTOCOL_TAG_HASH_SIZE] = PROTOCOL_TAG_LUT_BUILD.0;
const _: [(); 1] = [(); if PROTOCOL_TAG_LUT_BUILD.1 { 1 } else { 0 }];

#[cold]
#[inline(never)]
fn unknown_protocol_error(tag: &str) -> DomainError {
    DomainError::UnknownProtocol(tag.to_owned())
}

impl core::str::FromStr for ProtocolId {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_tag(s)
    }
}

impl fmt::Display for ProtocolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

impl Serialize for ProtocolId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.tag())
    }
}

impl<'de> Deserialize<'de> for ProtocolId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ProtocolIdVisitor;

        impl de::Visitor<'_> for ProtocolIdVisitor {
            type Value = ProtocolId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a canonical ProtocolId tag string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                ProtocolId::from_tag(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(ProtocolIdVisitor)
    }
}

/// Protocol release / curve generation discriminator orthogonal to [`ProtocolId`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed protocol release/generation ontology for static venue dispatch"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolVersion {
    /// Protocol v1 release.
    V1 = 0,
    /// Protocol v2 release.
    V2 = 1,
    /// Protocol v2.1 release (e.g., Liquidity Book v2.1, `WOOFi` sPMM v2.1).
    V2_1 = 2,
    /// Protocol v2.2 release (e.g., Liquidity Book v2.2).
    V2_2 = 3,
    /// Protocol v3 release.
    V3 = 4,
    /// Protocol v4 release.
    V4 = 5,
    /// Next-generation curve release (Curve StableSwap-NG / TwoCrypto-NG / TriCrypto-NG).
    Ng = 6,
    /// Solidly Slipstream CLMM v1.
    Slipstream = 7,
    /// Solidly Slipstream CLMM v2.
    SlipstreamV2 = 8,
    /// Aero.xyz unified `MetaDEX` release.
    MetaDex = 9,
    /// `PancakeSwap` Infinity singleton release.
    Infinity = 10,
    /// Sushi Trident release.
    Trident = 11,
    /// Algebra v1.9 / Integral dynamic-fee CLMM release.
    Algebra = 12,
    /// Synthetic proactive market maker (`WOOFi` sPMM).
    Spmm = 13,
    /// Classic DMM / constant-product release (`KyberSwap` Classic).
    Classic = 14,
    /// Elastic CLMM release (`KyberSwap` Elastic).
    Elastic = 15,
    /// Time-weighted average market maker (`Fraxswap` TWAMM).
    Twamm = 16,
    /// ERC-4626 buffered / boosted vault release (Balancer v3 boosted pools).
    Boosted = 17,
}

impl ProtocolVersion {
    /// Total number of [`ProtocolVersion`] variants.
    pub const COUNT: usize = 18;

    /// All [`ProtocolVersion`] variants in dense discriminant order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::V1,
        Self::V2,
        Self::V2_1,
        Self::V2_2,
        Self::V3,
        Self::V4,
        Self::Ng,
        Self::Slipstream,
        Self::SlipstreamV2,
        Self::MetaDex,
        Self::Infinity,
        Self::Trident,
        Self::Algebra,
        Self::Spmm,
        Self::Classic,
        Self::Elastic,
        Self::Twamm,
        Self::Boosted,
    ];

    /// Compact `u8` discriminant matching `#[repr(u8)]`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::V1 => 0,
            Self::V2 => 1,
            Self::V2_1 => 2,
            Self::V2_2 => 3,
            Self::V3 => 4,
            Self::V4 => 5,
            Self::Ng => 6,
            Self::Slipstream => 7,
            Self::SlipstreamV2 => 8,
            Self::MetaDex => 9,
            Self::Infinity => 10,
            Self::Trident => 11,
            Self::Algebra => 12,
            Self::Spmm => 13,
            Self::Classic => 14,
            Self::Elastic => 15,
            Self::Twamm => 16,
            Self::Boosted => 17,
        }
    }

    /// Decodes a compact `u8` discriminant produced by [`Self::as_u8`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::V1),
            1 => Some(Self::V2),
            2 => Some(Self::V2_1),
            3 => Some(Self::V2_2),
            4 => Some(Self::V3),
            5 => Some(Self::V4),
            6 => Some(Self::Ng),
            7 => Some(Self::Slipstream),
            8 => Some(Self::SlipstreamV2),
            9 => Some(Self::MetaDex),
            10 => Some(Self::Infinity),
            11 => Some(Self::Trident),
            12 => Some(Self::Algebra),
            13 => Some(Self::Spmm),
            14 => Some(Self::Classic),
            15 => Some(Self::Elastic),
            16 => Some(Self::Twamm),
            17 => Some(Self::Boosted),
            _ => None,
        }
    }

    /// Canonical snake-case wire string matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
            Self::V2_1 => "v2_1",
            Self::V2_2 => "v2_2",
            Self::V3 => "v3",
            Self::V4 => "v4",
            Self::Ng => "ng",
            Self::Slipstream => "slipstream",
            Self::SlipstreamV2 => "slipstream_v2",
            Self::MetaDex => "meta_dex",
            Self::Infinity => "infinity",
            Self::Trident => "trident",
            Self::Algebra => "algebra",
            Self::Spmm => "spmm",
            Self::Classic => "classic",
            Self::Elastic => "elastic",
            Self::Twamm => "twamm",
            Self::Boosted => "boosted",
        }
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Concrete on-chain swap calldata wire ABI family mapping `PoolVenueMeta` deterministically to
/// execution lowering encoders without brand-guessing.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed on-chain swap calldata wire ABI taxonomy"
)]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapWireAbi {
    /// Uniswap v2 `Router02` (`swapExactTokensForTokens`).
    UniV2 = 0,
    /// Solidly / Aerodrome / Velodrome v2 router (`Route[]`).
    SolidlyV2 = 1,
    /// Uniswap v3 `SwapRouter02` (`exactInputSingle` without `deadline`).
    UniV3Router02 = 2,
    /// Uniswap v3 `SwapRouter` v1 (`exactInputSingle` with `deadline`).
    UniV3RouterV1 = 3,
    /// Solidly Slipstream CLMM router (`tickSpacing` field).
    SlipstreamCl = 4,
    /// Aero.xyz `MetaRouter` command-byte execution.
    AeroMetaRouter = 5,
    /// Algebra v1.9 / Integral `SwapRouter` (`exactInputSingle` without fee tier).
    AlgebraV3 = 6,
    /// Uniswap v4 singleton `PoolManager` / `UniversalRouter`.
    UniV4Singleton = 7,
    /// `PancakeSwap` Infinity singleton `CLPoolManager`.
    PancakeInfinity = 8,
    /// Curve v1 `exchange(int128 i, int128 j, uint256 dx, uint256 min_dy)`.
    CurveV1Int128 = 9,
    /// Curve `CryptoSwap` v2 `exchange(uint256 i, uint256 j, uint256 dx, uint256 min_dy)`.
    CurveV2Uint256 = 10,
    /// Curve StableSwap-NG `exchange(int128,int128,uint256,uint256,address)`.
    CurveNgReceiver = 11,
    /// Curve `MetaPool` / Lending `exchange_underlying(int128 i, int128 j, ...)`.
    CurveUnderlying = 12,
    /// Balancer v2 `Vault.swap(SingleSwap, FundManagement, limit, deadline)`.
    BalancerV2Vault = 13,
    /// Balancer v3 `Router.swapSingleTokenExactIn(...)` (Permit2).
    BalancerV3Router = 14,
    /// Trader Joe / LFJ `LBRouter` v2.1 / v2.2.
    LiquidityBook = 15,
    /// Maverick v2 `Router` / pool direct swap.
    MaverickV2 = 16,
    /// Instadapp Fluid DEX `swapIn(...)`.
    FluidDex = 17,
    /// Ambient / `CrocSwap` singleton `CrocSwapDex.swap(...)`.
    AmbientCroc = 18,
    /// Ekubo singleton `Core` flash-accounting swap.
    EkuboCore = 19,
    /// DODO v1/v2 `DODOV2Proxy` external swap.
    DodoProxy = 20,
    /// `WOOFi` `WooRouterV2.swap(...)`.
    WooFiRouter = 21,
    /// Direct shifted-CP router (`SmarDex`, `KyberSwap` DMM, Bancor v3, Carbon `DeFi`).
    ShiftedDirect = 22,
    /// Pendle v4 `PendleRouterV4` Diamond swap.
    PendleV4 = 23,
    /// ERC-4626 vault `deposit` / `redeem` / LST linear wrap.
    Erc4626Vault = 24,
    /// Convex `Booster` / `CrvDepositor` wrapper edge.
    ConvexBooster = 25,
    /// `CoW` AMM direct pool swap (`BCoWPool`).
    CowAmmPool = 26,
    /// `PancakeSwap` Infinity singleton `BinPoolManager`.
    PancakeInfinityBin = 27,
    /// Curve TwoCrypto-NG / TriCrypto-NG `exchange(uint256,uint256,uint256,uint256,address)`.
    CurveCryptoReceiver = 28,
}

impl SwapWireAbi {
    /// Total number of [`SwapWireAbi`] variants.
    pub const COUNT: usize = 29;

    /// All [`SwapWireAbi`] variants in dense discriminant order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::UniV2,
        Self::SolidlyV2,
        Self::UniV3Router02,
        Self::UniV3RouterV1,
        Self::SlipstreamCl,
        Self::AeroMetaRouter,
        Self::AlgebraV3,
        Self::UniV4Singleton,
        Self::PancakeInfinity,
        Self::CurveV1Int128,
        Self::CurveV2Uint256,
        Self::CurveNgReceiver,
        Self::CurveUnderlying,
        Self::BalancerV2Vault,
        Self::BalancerV3Router,
        Self::LiquidityBook,
        Self::MaverickV2,
        Self::FluidDex,
        Self::AmbientCroc,
        Self::EkuboCore,
        Self::DodoProxy,
        Self::WooFiRouter,
        Self::ShiftedDirect,
        Self::PendleV4,
        Self::Erc4626Vault,
        Self::ConvexBooster,
        Self::CowAmmPool,
        Self::PancakeInfinityBin,
        Self::CurveCryptoReceiver,
    ];

    /// Compact `u8` discriminant matching `#[repr(u8)]`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::UniV2 => 0,
            Self::SolidlyV2 => 1,
            Self::UniV3Router02 => 2,
            Self::UniV3RouterV1 => 3,
            Self::SlipstreamCl => 4,
            Self::AeroMetaRouter => 5,
            Self::AlgebraV3 => 6,
            Self::UniV4Singleton => 7,
            Self::PancakeInfinity => 8,
            Self::CurveV1Int128 => 9,
            Self::CurveV2Uint256 => 10,
            Self::CurveNgReceiver => 11,
            Self::CurveUnderlying => 12,
            Self::BalancerV2Vault => 13,
            Self::BalancerV3Router => 14,
            Self::LiquidityBook => 15,
            Self::MaverickV2 => 16,
            Self::FluidDex => 17,
            Self::AmbientCroc => 18,
            Self::EkuboCore => 19,
            Self::DodoProxy => 20,
            Self::WooFiRouter => 21,
            Self::ShiftedDirect => 22,
            Self::PendleV4 => 23,
            Self::Erc4626Vault => 24,
            Self::ConvexBooster => 25,
            Self::CowAmmPool => 26,
            Self::PancakeInfinityBin => 27,
            Self::CurveCryptoReceiver => 28,
        }
    }

    /// Decodes a compact `u8` discriminant produced by [`Self::as_u8`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::UniV2),
            1 => Some(Self::SolidlyV2),
            2 => Some(Self::UniV3Router02),
            3 => Some(Self::UniV3RouterV1),
            4 => Some(Self::SlipstreamCl),
            5 => Some(Self::AeroMetaRouter),
            6 => Some(Self::AlgebraV3),
            7 => Some(Self::UniV4Singleton),
            8 => Some(Self::PancakeInfinity),
            9 => Some(Self::CurveV1Int128),
            10 => Some(Self::CurveV2Uint256),
            11 => Some(Self::CurveNgReceiver),
            12 => Some(Self::CurveUnderlying),
            13 => Some(Self::BalancerV2Vault),
            14 => Some(Self::BalancerV3Router),
            15 => Some(Self::LiquidityBook),
            16 => Some(Self::MaverickV2),
            17 => Some(Self::FluidDex),
            18 => Some(Self::AmbientCroc),
            19 => Some(Self::EkuboCore),
            20 => Some(Self::DodoProxy),
            21 => Some(Self::WooFiRouter),
            22 => Some(Self::ShiftedDirect),
            23 => Some(Self::PendleV4),
            24 => Some(Self::Erc4626Vault),
            25 => Some(Self::ConvexBooster),
            26 => Some(Self::CowAmmPool),
            27 => Some(Self::PancakeInfinityBin),
            28 => Some(Self::CurveCryptoReceiver),
            _ => None,
        }
    }

    /// Canonical snake-case wire string matching serde serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UniV2 => "uni_v2",
            Self::SolidlyV2 => "solidly_v2",
            Self::UniV3Router02 => "uni_v3_router02",
            Self::UniV3RouterV1 => "uni_v3_router_v1",
            Self::SlipstreamCl => "slipstream_cl",
            Self::AeroMetaRouter => "aero_meta_router",
            Self::AlgebraV3 => "algebra_v3",
            Self::UniV4Singleton => "uni_v4_singleton",
            Self::PancakeInfinity => "pancake_infinity",
            Self::CurveV1Int128 => "curve_v1_int128",
            Self::CurveV2Uint256 => "curve_v2_uint256",
            Self::CurveNgReceiver => "curve_ng_receiver",
            Self::CurveUnderlying => "curve_underlying",
            Self::BalancerV2Vault => "balancer_v2_vault",
            Self::BalancerV3Router => "balancer_v3_router",
            Self::LiquidityBook => "liquidity_book",
            Self::MaverickV2 => "maverick_v2",
            Self::FluidDex => "fluid_dex",
            Self::AmbientCroc => "ambient_croc",
            Self::EkuboCore => "ekubo_core",
            Self::DodoProxy => "dodo_proxy",
            Self::WooFiRouter => "woo_fi_router",
            Self::ShiftedDirect => "shifted_direct",
            Self::PendleV4 => "pendle_v4",
            Self::Erc4626Vault => "erc4626_vault",
            Self::ConvexBooster => "convex_booster",
            Self::CowAmmPool => "cow_amm_pool",
            Self::PancakeInfinityBin => "pancake_infinity_bin",
            Self::CurveCryptoReceiver => "curve_crypto_receiver",
        }
    }
}

impl fmt::Display for SwapWireAbi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Compact 128-bit `Copy` bitset over [`ProtocolId`] for O(1) protocol-level filtering.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct ProtocolIdMask(pub u128);

impl ProtocolIdMask {
    /// Empty bitset matching no protocols.
    pub const NONE: Self = Self(0);

    /// Wraps a raw 128-bit mask.
    #[must_use]
    pub const fn new(bits: u128) -> Self {
        Self(bits)
    }

    /// Raw 128-bit mask value.
    #[must_use]
    pub const fn bits(self) -> u128 {
        self.0
    }

    /// Single-protocol bitset for `protocol`.
    #[must_use]
    pub const fn from_protocol(protocol: ProtocolId) -> Self {
        let shift = u32::from_be_bytes([0, 0, 0, protocol.as_u8()]);
        match 1u128.checked_shl(shift) {
            Some(bit) => Self(bit),
            None => Self::NONE,
        }
    }

    /// Returns `true` iff `protocol`'s bit is set in this mask.
    #[must_use]
    pub const fn contains(self, protocol: ProtocolId) -> bool {
        let bit = Self::from_protocol(protocol).0;
        bit != 0 && (self.0 & bit) == bit
    }

    /// Bitwise union of `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Convenience helper returning `self.union(Self::from_protocol(protocol))`.
    #[must_use]
    pub const fn with(self, protocol: ProtocolId) -> Self {
        self.union(Self::from_protocol(protocol))
    }

    /// Bitwise intersection of `self` and `other`.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns `true` iff no bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Protocol and contract archetype taxonomy covering `SPEC-05` and every entry in
/// `contracts/manifest.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProtocolArchetype {
    /// WETH9 / wrapped native token.
    WrappedNative,
    /// ERC-4626 tokenized vault.
    Erc4626Vault,
    /// Auto-compounding vault (Beefy v7).
    AutoCompounderVault,
    /// Dual-asset Cowcentrated CLM vault (Beefy CLM).
    CowcentratedClmVault,
    /// Cowcentrated CLM strategy beacon.
    CowcentratedClmStrategy,
    /// Constant-product AMM router/factory (Uniswap v2).
    ConstantProductAmm,
    /// Constant-product AMM pair instance.
    ConstantProductAmmPool,
    /// Solidly volatile/stable AMM router/factory (Aerodrome/Velodrome v2).
    SolidlyAmm,
    /// Solidly AMM pool instance.
    SolidlyAmmPool,
    /// Solidly factory registry.
    SolidlyFactoryRegistry,
    /// Uniswap v3 style CLMM manager/factory/router.
    ClmmV3,
    /// Uniswap v3 style CLMM pool instance.
    ClmmV3Pool,
    /// Solidly Slipstream CLMM manager/factory/router.
    ClmmSolidly,
    /// Solidly Slipstream CLMM pool instance.
    ClmmSolidlyPool,
    /// Uniswap v4 singleton `PoolManager` / hooks.
    SingletonHookAmm,
    /// Curve StableSwap-NG factory/router.
    StableSwapNg,
    /// Curve StableSwap-NG pool instance.
    StableSwapNgPool,
    /// Curve `CryptoSwap` AMM.
    CryptoSwapAmm,
    /// Balancer v2/v3 singleton vault AMM.
    SingletonVaultAmm,
    /// Universal Router multi-venue swap executor.
    UniversalRouter,
    /// Aave v2/v3 lending pool.
    LendingPool,
    /// Aave v4 Liquidity Hub.
    LendingLiquidityHub,
    /// Aave v4 Spoke.
    LendingSpoke,
    /// Lending addresses provider / registry.
    LendingRegistry,
    /// Lending data provider.
    LendingDataProvider,
    /// Compound v2 / Moonwell Comptroller.
    CompoundV2Lending,
    /// Compound v2 / Moonwell mToken market.
    CompoundV2MToken,
    /// Compound v3 Comet.
    CompoundV3Comet,
    /// Morpho Blue singleton lending.
    SingletonLending,
    /// Euler v2 / Silo / Gearbox vault lending.
    VaultLending,
    /// Yield tokenization router (Pendle / Spectra).
    YieldTokenizationRouter,
    /// Yield tokenization factory/registry.
    YieldTokenizationFactory,
    /// Yield tokenization AMM market.
    YieldTokenizationMarket,
    /// Standardized Yield (SY) wrapper.
    StandardizedYield,
    /// Principal Token (PT).
    PrincipalToken,
    /// Yield Token (YT).
    YieldToken,
    /// Liquid staking / restaking token (Lido wstETH, rETH, weETH).
    LiquidStaking,
    /// Makina Machine vault.
    MakinaMachineVault,
    /// Makina Caliber (`MakinaVM`) engine.
    MakinaCaliberVM,
    /// Makina Depositor / Redeemer periphery.
    MakinaPeriphery,
    /// Makina `HubPeripheryRegistry`.
    MakinaRegistry,
    /// Makina `SecurityModule`.
    MakinaSecurityModule,
    /// ve(3,3) gauge voter.
    Ve33GaugeVoter,
    /// ve(3,3) staking gauge.
    Ve33Gauge,
    /// Incentive reward distributor.
    IncentiveDistributor,
    /// Onchain price / TWAP oracle.
    PriceOracle,
    /// Canonical Multicall3 batcher.
    ExecutionBatcher,
    /// Canonical Permit2 allowance router.
    AllowanceRouter,
    /// Intent-based cross-chain bridge (Across v3).
    IntentBridge,
    /// Burn/mint stablecoin bridge (CCTP v2).
    BurnMintBridge,
    /// OFT liquidity bridge (Stargate v2).
    OftLiquidityBridge,
    /// General cross-chain messaging bridge (Chainlink CCIP).
    MessagingBridge,
    /// Clearing settlement bridge (Everclear).
    ClearingBridge,
    /// Solver-based cross-chain bridge (Relay).
    SolverBridge,
    /// Native rollup standard bridge (OP Stack / Superchain).
    NativeRollupBridge,
    /// `HpmPostConditionGuard`, the first-party inclusion-time post-condition guard (design §11.5).
    PostConditionGuard,
    /// `HpmPostConditionGuardV2`, the additive CREATE2 successor adding stateless inclusion-time
    /// preconditions alongside all v1 post-condition and snapshot checks (`SPEC-14 §3.5`, `ADR-030`).
    PostConditionGuardV2,
    /// Deterministic `CREATE2` deployment proxy (`0x4e59…956C`), the guard's factory.
    DeterministicDeployer,
    /// Vote-escrow staking: the ERC-721 collection whose tokens lock a governance token for
    /// voting power, and the token it locks.
    VoteEscrowStake,
    /// Command-byte batch router (one call runs an encoded command list), with the libraries it
    /// links and runs by `DELEGATECALL` and its route quoter: all part of a batch's code identity.
    CommandRouter,
    /// Smart-contract account code: the Safe singleton its proxies delegate to, and the modules a
    /// Safe runs (fallback handler, simulation accessor).
    SmartAccount,
    /// Factory that deploys smart-account proxies (Safe `SafeProxyFactory`).
    SmartAccountFactory,
    /// Batch library a smart account `DELEGATECALL`s to run a list of plain `CALL`s, refusing a
    /// nested `DELEGATECALL` (Safe `MultiSendCallOnly`).
    MultiSendCallOnly,
    /// Code an EIP-7702 delegated account may designate. Only a pinned delegate makes such an
    /// account acceptable (DD-37); no delegate is pinned yet.
    Eip7702Delegate,
    /// A Base predeploy or native precompile, pinned at a block: its code changes only with a
    /// network upgrade, so every Base observation compares it (design §5.9).
    BasePredeploy,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{ProtocolArchetype, ProtocolId, ProtocolIdMask, ProtocolVersion, SwapWireAbi};

    /// The manifest spells an archetype by its variant name (`archetype = "SmartAccount"`), and
    /// the registry parses it through serde: every pin kind of design §5.11 round-trips.
    #[test]
    fn pin_archetypes_round_trip_by_their_manifest_names() {
        let named = [
            (ProtocolArchetype::PostConditionGuard, "PostConditionGuard"),
            (
                ProtocolArchetype::PostConditionGuardV2,
                "PostConditionGuardV2",
            ),
            (
                ProtocolArchetype::DeterministicDeployer,
                "DeterministicDeployer",
            ),
            (ProtocolArchetype::VoteEscrowStake, "VoteEscrowStake"),
            (ProtocolArchetype::CommandRouter, "CommandRouter"),
            (ProtocolArchetype::SmartAccount, "SmartAccount"),
            (
                ProtocolArchetype::SmartAccountFactory,
                "SmartAccountFactory",
            ),
            (ProtocolArchetype::MultiSendCallOnly, "MultiSendCallOnly"),
            (ProtocolArchetype::Eip7702Delegate, "Eip7702Delegate"),
            (ProtocolArchetype::BasePredeploy, "BasePredeploy"),
        ];
        for (archetype, name) in named {
            let json = serde_json::to_string(&archetype).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            let parsed: ProtocolArchetype = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, archetype);
        }
    }

    /// An archetype the taxonomy does not name is refused, so a typo in the manifest cannot load.
    #[test]
    fn an_unknown_archetype_name_is_refused() {
        assert!(serde_json::from_str::<ProtocolArchetype>("\"SafeSingleton\"").is_err());
        assert!(serde_json::from_str::<ProtocolArchetype>("\"smart_account\"").is_err());
    }

    #[test]
    fn protocol_id_all_variants_round_trip_u8_str_serde_and_mask() {
        let mut tags = BTreeSet::new();
        let mut union_all = ProtocolIdMask::NONE;
        assert!(union_all.is_empty());

        for (idx, proto) in ProtocolId::ALL.into_iter().enumerate() {
            let expected_u8 = u8::try_from(idx).unwrap();
            assert_eq!(proto.as_u8(), expected_u8, "dense u8 for {proto:?}");
            assert_eq!(ProtocolId::from_u8(expected_u8), Some(proto));
            assert_eq!(proto.as_str(), proto.tag());
            assert!(tags.insert(proto.tag()), "duplicate tag {}", proto.tag());
            assert_eq!(ProtocolId::from_tag(proto.tag()), Ok(proto));
            assert_eq!(proto.to_string().parse::<ProtocolId>(), Ok(proto));

            let json = serde_json::to_string(&proto).unwrap();
            assert_eq!(json, format!("\"{}\"", proto.tag()));
            let decoded: ProtocolId = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, proto);

            let single = ProtocolIdMask::from_protocol(proto);
            assert!(!single.is_empty());
            assert!(single.contains(proto));
            assert!(!union_all.contains(proto));
            union_all = union_all.union(single);
            assert!(union_all.contains(proto));
        }
        assert_eq!(tags.len(), ProtocolId::COUNT);
        assert_eq!(
            ProtocolId::from_u8(u8::try_from(ProtocolId::COUNT).unwrap()),
            None
        );
        assert_eq!(ProtocolId::from_u8(u8::MAX), None);
        assert!(ProtocolId::from_tag("unknown_amm_xyz").is_err());

        // Intersection and `with` work cleanly across high-index variants (>= 64).
        let pair = ProtocolIdMask::NONE
            .with(ProtocolId::UniswapV2)
            .with(ProtocolId::SmarDex)
            .with(ProtocolId::Equalizer);
        assert!(pair.contains(ProtocolId::UniswapV2));
        assert!(pair.contains(ProtocolId::SmarDex));
        assert!(pair.contains(ProtocolId::Equalizer));
        assert!(!pair.contains(ProtocolId::Ekubo));
        assert_eq!(
            pair.intersection(ProtocolIdMask::from_protocol(ProtocolId::SmarDex)),
            ProtocolIdMask::from_protocol(ProtocolId::SmarDex)
        );
    }

    #[test]
    fn protocol_version_and_swap_wire_abi_round_trip() {
        let mut versions = BTreeSet::new();
        for (idx, ver) in ProtocolVersion::ALL.into_iter().enumerate() {
            let expected = u8::try_from(idx).unwrap();
            assert_eq!(ver.as_u8(), expected);
            assert_eq!(ProtocolVersion::from_u8(expected), Some(ver));
            assert!(versions.insert(ver.as_str()));
            let json = serde_json::to_string(&ver).unwrap();
            assert_eq!(
                json,
                format!("\"{}\"", ver.as_str()),
                "ProtocolVersion::{ver:?} as_str must match serde"
            );
            let parsed: ProtocolVersion = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, ver);
        }
        assert_eq!(
            ProtocolVersion::from_u8(u8::try_from(ProtocolVersion::COUNT).unwrap()),
            None
        );

        let mut abis = BTreeSet::new();
        for (idx, abi) in SwapWireAbi::ALL.into_iter().enumerate() {
            let expected = u8::try_from(idx).unwrap();
            assert_eq!(abi.as_u8(), expected);
            assert_eq!(SwapWireAbi::from_u8(expected), Some(abi));
            assert!(abis.insert(abi.as_str()));
            let json = serde_json::to_string(&abi).unwrap();
            assert_eq!(
                json,
                format!("\"{}\"", abi.as_str()),
                "SwapWireAbi::{abi:?} as_str must match serde"
            );
            let parsed: SwapWireAbi = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, abi);
        }
        assert_eq!(
            SwapWireAbi::from_u8(u8::try_from(SwapWireAbi::COUNT).unwrap()),
            None
        );
    }

    #[test]
    fn asset_id_cached_eip55_display_serialize_and_zero_copy_deserialize() {
        use alloy_primitives::Address;

        use super::AssetId;
        use crate::Chain;

        let addr_a =
            Address::parse_checksummed("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", None).unwrap();
        let addr_b =
            Address::parse_checksummed("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", None).unwrap();
        // Construct an address colliding in the 64-slot direct-mapped cache with addr_a
        // (same b0 ^ b10 ^ b19 mod 64, different byte 1).
        let mut raw_collide = addr_a.0.0;
        raw_collide[1] ^= 0x55;
        let addr_collide = Address::from(raw_collide);

        let samples = [
            AssetId::native(Chain::EthereumMainnet),
            AssetId::native(Chain::Base),
            AssetId::erc20(Chain::Base, addr_a),
            AssetId::erc20(Chain::Base, addr_a), // cache hit
            AssetId::erc20(Chain::EthereumMainnet, addr_b),
            AssetId::erc20(Chain::Optimism, addr_collide), // evicts addr_a slot
            AssetId::erc20(Chain::Base, addr_a),           // re-populates addr_a slot cleanly
        ];

        for asset in samples {
            let expected = match asset.kind {
                super::AssetKind::Native => format!("{}:native", asset.chain.chain_id().0),
                super::AssetKind::Erc20(a) => {
                    format!("{}:{}", asset.chain.chain_id().0, a.to_checksum(None))
                }
            };
            assert_eq!(
                asset.to_string(),
                expected,
                "Display for AssetId must match EIP-55 reference"
            );
            let json = serde_json::to_string(&asset).unwrap();
            assert_eq!(
                json,
                format!("\"{expected}\""),
                "Serialize for AssetId must match EIP-55 JSON string"
            );
            // Borrowed &str deserialization path
            let parsed_str: AssetId = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed_str, asset, "from_str round-trip must match");
            // Owned String deserialization path via serde_json::Value
            let val: serde_json::Value = serde_json::from_str(&json).unwrap();
            let parsed_val: AssetId = serde_json::from_value(val).unwrap();
            assert_eq!(parsed_val, asset, "from_value round-trip must match");
        }

        // Invalid checksum casing must still fail closed on deserialization.
        let bad_lower = "\"8453:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913\"";
        assert!(
            serde_json::from_str::<AssetId>(bad_lower).is_err(),
            "non-checksummed lowercase address must be rejected"
        );
    }

    #[test]
    fn string_pool_growth_collisions_partial_eq_and_clone_isolation() {
        use super::{STRING_POOL_EMPTY_SLOT, StringPool, Sym, pool_hash_64, slot_start_index};

        let mut pool = StringPool::new();
        assert!(pool.is_empty(), "new pool must start empty");
        assert_eq!(pool.resolve(Sym(0)), None);
        assert_eq!(pool.resolve(Sym(u32::MAX)), None);

        // Empty string & duplicate interning preserve stable handles.
        let empty_sym = pool.intern("").unwrap();
        assert_eq!(empty_sym, Sym(0));
        assert_eq!(pool.resolve(empty_sym), Some(""));
        assert_eq!(pool.intern("").unwrap(), empty_sym);
        assert_eq!(pool.len(), 1);

        // Force multiple bucket collisions modulo 16 (initial table capacity) including
        // wrap-around across slot 15 -> 0 before any rehash.
        let mut bucket15_keys: Vec<String> = Vec::new();
        let mut probe: u32 = 0;
        while bucket15_keys.len() < 5 {
            let candidate = format!("collide_{probe}");
            if slot_start_index(pool_hash_64(candidate.as_bytes()), 15) == 15 {
                bucket15_keys.push(candidate);
            }
            probe = probe.saturating_add(1);
        }
        let mut collide_syms = Vec::new();
        for key in &bucket15_keys {
            collide_syms.push(pool.intern(key).unwrap());
        }
        for (key, &sym) in bucket15_keys.iter().zip(collide_syms.iter()) {
            assert_eq!(pool.intern(key).unwrap(), sym);
            assert_eq!(pool.resolve(sym), Some(key.as_str()));
        }

        // Grow and rehash across 2,500+ unique symbols through multiple power-of-2 doublings.
        let mut expected_syms: Vec<(String, Sym)> = Vec::with_capacity(2_500);
        for i in 0_u32..2_500 {
            let s = format!("protocol.base.pool_{i:04}.action_{}", i.rem_euclid(19));
            let sym = pool.intern(&s).unwrap();
            expected_syms.push((s, sym));
        }
        assert!(
            pool.slots.len().is_power_of_two() && pool.slots.len() >= 4_096,
            "slot table must stay a power of two at <=70% load"
        );
        for (s, sym) in &expected_syms {
            assert_eq!(pool.resolve(*sym), Some(s.as_str()));
            assert_eq!(pool.intern(s).unwrap(), *sym);
        }
        // Re-interning duplicates must not increase length.
        assert_eq!(pool.len(), 2_506);

        // PartialEq depends strictly on (buf, spans), independent of internal slot-table capacity.
        let mut smaller_cap = StringPool::new();
        let mut larger_cap = StringPool::new();
        for i in 0_u32..10 {
            let s = format!("eq_sym_{i}");
            assert_eq!(
                smaller_cap.intern(&s).unwrap(),
                larger_cap.intern(&s).unwrap()
            );
        }
        larger_cap.slots = vec![STRING_POOL_EMPTY_SLOT; 64];
        assert_ne!(smaller_cap.slots.len(), larger_cap.slots.len());
        assert_eq!(
            smaller_cap, larger_cap,
            "StringPool PartialEq must ignore internal hash-table capacity"
        );

        // Clone bit-exact parity and mutation isolation.
        let mut cloned = pool.clone();
        assert_eq!(cloned, pool);
        let new_in_clone = cloned.intern("post_clone_only_symbol").unwrap();
        assert_eq!(cloned.resolve(new_in_clone), Some("post_clone_only_symbol"));
        assert_eq!(
            pool.resolve(new_in_clone),
            None,
            "mutating cloned StringPool must not affect original"
        );
        assert_ne!(cloned, pool);
        // Existing symbols remain intact in both pools.
        for (s, sym) in expected_syms.iter().take(32) {
            assert_eq!(pool.resolve(*sym), Some(s.as_str()));
            assert_eq!(cloned.resolve(*sym), Some(s.as_str()));
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises 4,096-entry ring wraparound, 9-way collisions in both indices, and invalid checksum rejection"
    )]
    fn asset_id_parse_eip55_cache_eviction_and_fail_closed_invalid_checksums() {
        use alloy_primitives::Address;

        use super::{
            AssetId, AssetKind, EIP55_ENTRY_CAP, eip55_addr_hash, eip55_ascii_hash,
            format_address_eip55_cached, parse_eip55_address,
        };
        use crate::Chain;

        // 1. Cache hit, miss, cross-population, and full ring wrap-around eviction across
        //    > EIP55_ENTRY_CAP (4,500 > 4,096) distinct addresses.
        let sample_count = EIP55_ENTRY_CAP.saturating_add(404);
        let mut valid_samples: Vec<(Address, String, String)> = Vec::with_capacity(sample_count);
        for i in 0..sample_count {
            let mut raw = [0_u8; 20];
            let hi = u8::try_from((i >> 8) & 0xff).unwrap_or(0);
            let lo = u8::try_from(i & 0xff).unwrap_or(0);
            raw[0] = lo.wrapping_mul(37).wrapping_add(11);
            raw[5] = hi.wrapping_mul(53).wrapping_add(3);
            raw[10] = lo.wrapping_mul(73).wrapping_add(5);
            raw[18] = hi;
            raw[19] = lo;
            let addr = Address::from(raw);
            let checksum = addr.to_checksum(None);
            let asset_str = format!("8453:{checksum}");
            valid_samples.push((addr, checksum, asset_str));
        }

        // Pass 1 (populates + wraps ring beyond 4,096) and Pass 2 (re-population + hits +
        // bidirectional format/parse parity).
        for _pass in 0_u8..2 {
            for (addr, checksum, asset_str) in &valid_samples {
                assert_eq!(parse_eip55_address(checksum).unwrap(), *addr);
                assert_eq!(
                    format_address_eip55_cached(*addr).as_slice(),
                    checksum.as_bytes()
                );
                assert_eq!(
                    AssetId::parse(asset_str).unwrap(),
                    AssetId::erc20(Chain::Base, *addr)
                );
                assert_eq!(AssetId::erc20(Chain::Base, *addr).to_string(), *asset_str);
            }
        }

        // 2. Explicit same-bucket >=9-way collision in BOTH parse_sets and fmt_sets (1,024x8-way)
        //    must evict cleanly and never alias.
        let (addr_a, checksum_a, _) = valid_samples.first().expect("non-empty sample list");
        let (parse_bucket_a, _) =
            eip55_ascii_hash(<&[u8; 42]>::try_from(checksum_a.as_bytes()).unwrap());
        let (fmt_bucket_a, _) = eip55_addr_hash(*addr_a);
        let mut same_parse_bucket = Vec::new();
        let mut same_fmt_bucket = Vec::new();
        for i in 1_u32..50_000 {
            let mut raw = [0_u8; 20];
            let b = i.to_le_bytes();
            raw[0] = b[0];
            raw[1] = b[1];
            raw[2] = b[2];
            raw[19] = b[0].wrapping_mul(97);
            let addr = Address::from(raw);
            if addr == *addr_a {
                continue;
            }
            if same_fmt_bucket.len() < 9 && eip55_addr_hash(addr).0 == fmt_bucket_a {
                same_fmt_bucket.push((addr, addr.to_checksum(None)));
            }
            if same_parse_bucket.len() < 9 {
                let cs = addr.to_checksum(None);
                if eip55_ascii_hash(<&[u8; 42]>::try_from(cs.as_bytes()).unwrap()).0
                    == parse_bucket_a
                {
                    same_parse_bucket.push((addr, cs));
                }
            }
            if same_fmt_bucket.len() >= 9 && same_parse_bucket.len() >= 9 {
                break;
            }
        }
        assert!(
            same_parse_bucket.len() >= 9,
            "found 9 parse bucket collisions"
        );
        assert!(same_fmt_bucket.len() >= 9, "found 9 fmt bucket collisions");
        assert_eq!(parse_eip55_address(checksum_a).unwrap(), *addr_a);
        for (other_addr, other_cs) in &same_parse_bucket {
            assert_eq!(parse_eip55_address(other_cs).unwrap(), *other_addr);
        }
        assert_eq!(parse_eip55_address(checksum_a).unwrap(), *addr_a);
        assert_eq!(
            format_address_eip55_cached(*addr_a).as_slice(),
            checksum_a.as_bytes()
        );
        for (other_addr, other_cs) in &same_fmt_bucket {
            assert_eq!(
                format_address_eip55_cached(*other_addr).as_slice(),
                other_cs.as_bytes()
            );
        }
        assert_eq!(
            format_address_eip55_cached(*addr_a).as_slice(),
            checksum_a.as_bytes()
        );

        // 3. Invalid checksum variants (lowercase, uppercase, single-char case flip on an
        //    already-cached valid address) MUST be rejected and NEVER cached.
        let target_cs = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
        let target_addr = Address::parse_checksummed(target_cs, None).unwrap();
        assert_eq!(parse_eip55_address(target_cs).unwrap(), target_addr);

        let all_lower = target_cs.to_ascii_lowercase();
        let hex_body = target_cs.strip_prefix("0x").expect("0x prefix");
        let all_upper = format!("0x{}", hex_body.to_ascii_uppercase());
        let mut flipped = target_cs.as_bytes().to_vec();
        let alpha_pos = flipped
            .iter()
            .enumerate()
            .skip(2)
            .find(|&(_, b)| b.is_ascii_alphabetic())
            .map(|(idx, _)| idx)
            .expect("target address contains alphabetic hex char");
        if let Some(byte) = flipped.get_mut(alpha_pos) {
            *byte ^= 0x20;
        }
        let single_flip = String::from_utf8(flipped).unwrap();

        let invalid_cases = [
            all_lower.as_str(),
            all_upper.as_str(),
            single_flip.as_str(),
            "",
            "0x",
            "833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "0X833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA0291",
            "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA029130",
            "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA0291g",
        ];

        for bad in invalid_cases {
            assert!(Address::parse_checksummed(bad, None).is_err(), "ref {bad}");
            assert!(parse_eip55_address(bad).is_err(), "1st reject {bad}");
            assert!(parse_eip55_address(bad).is_err(), "2nd reject {bad}");
            let bad_asset = format!("8453:{bad}");
            assert!(AssetId::parse(&bad_asset).is_err(), "asset {bad_asset}");
        }

        // Valid cached entry must remain unaffected after failed invalid attempts.
        let parsed = AssetId::parse(&format!("8453:{target_cs}")).unwrap();
        assert_eq!(parsed.kind, AssetKind::Erc20(target_addr));
    }

    #[test]
    fn eip55_bi_cache_reentrancy_error_variants_and_protocol_id_visitor_parity() {
        use alloy_primitives::Address;

        use super::{
            AssetId, AssetKind, EIP55_BI_CACHE, format_address_eip55_cached, parse_eip55_address,
        };
        use crate::{Chain, DomainError};

        // 1. Re-entrancy: holding a mutable RefCell borrow on EIP55_BI_CACHE must fall back cleanly
        //    without panicking in both parse and format directions.
        let sample_cs = "0x4200000000000000000000000000000000000006";
        let sample_addr = Address::parse_checksummed(sample_cs, None).unwrap();
        EIP55_BI_CACHE.with(|cell| {
            let _guard = cell.borrow_mut();
            assert_eq!(parse_eip55_address(sample_cs).unwrap(), sample_addr);
            assert_eq!(
                format_address_eip55_cached(sample_addr).as_slice(),
                sample_cs.as_bytes()
            );
            assert!(parse_eip55_address("0x000000000000000000000000000000000000000g").is_err());
        });

        // 2. Exact AssetId::parse error-variant parity + non-ASCII 42-byte rejection.
        for bad_asset in [
            "",
            "8453",
            ":native",
            "01:native",
            "08453:native",
            "base:native",
            "999999999999999999999999999999:native",
        ] {
            assert!(
                matches!(
                    AssetId::parse(bad_asset),
                    Err(DomainError::InvalidAssetId(_))
                ),
                "expected InvalidAssetId for {bad_asset:?}"
            );
        }
        for unsupported in ["0:native", "137:native", "999999:native"] {
            assert!(
                matches!(
                    AssetId::parse(unsupported),
                    Err(DomainError::UnsupportedChainId(_))
                ),
                "expected UnsupportedChainId for {unsupported:?}"
            );
        }
        // 42-byte non-ASCII UTF-8 string starting with "0x" ("0x" + 20x "é" = 2 + 40 bytes).
        let utf8_42 = format!("0x{}", "é".repeat(20));
        assert_eq!(utf8_42.len(), 42);
        assert!(matches!(
            parse_eip55_address(&utf8_42),
            Err(DomainError::InvalidAddress(_))
        ));

        // 3. All 4 Chain variants native + ERC-20 round-trip via format & parse.
        for chain in Chain::ALL {
            let native = AssetId::native(chain);
            let native_s = native.to_string();
            assert_eq!(AssetId::parse(&native_s).unwrap(), native);
            let erc20 = AssetId::erc20(chain, sample_addr);
            let erc20_s = erc20.to_string();
            assert_eq!(AssetId::parse(&erc20_s).unwrap(), erc20);
            assert_eq!(
                AssetId::parse(&erc20_s).unwrap().kind,
                AssetKind::Erc20(sample_addr)
            );
        }

        // 4. ProtocolId zero-alloc serde visitor: every variant + JSON escape + invalid error.
        for &proto in &ProtocolId::ALL {
            let json = serde_json::to_string(&proto).unwrap();
            let parsed: ProtocolId = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, proto);
        }
        assert!(serde_json::from_str::<ProtocolId>(r#""weth\u0020""#).is_err());
        let from_owned_value: ProtocolId =
            serde_json::from_value(serde_json::Value::String("weth".to_owned())).unwrap();
        assert_eq!(from_owned_value, ProtocolId::Weth);
        assert!(serde_json::from_str::<ProtocolId>(r#""not\u002da\u002dprotocol""#).is_err());
        assert!(serde_json::from_str::<ProtocolId>(r#""not_a_real_protocol""#).is_err());
    }

    #[test]
    fn protocol_id_from_tag_perfect_hash_parity_and_adversarial_near_misses() {
        // 1. Exhaustive parity across every ProtocolId variant (len 3..=22).
        let mut digest_hasher = blake3::Hasher::new();
        for &proto in &ProtocolId::ALL {
            let tag = proto.tag();
            assert_eq!(ProtocolId::from_tag(tag), Ok(proto), "from_tag({tag:?})");
            assert_eq!(tag.parse::<ProtocolId>(), Ok(proto), "from_str({tag:?})");
            digest_hasher.update(&[proto.as_u8()]);
            digest_hasher.update(tag.as_bytes());

            // 2. Flip EVERY individual byte position of every canonical tag (including middle bytes
            //    of 17..=22-byte tags that share identical head4, tail4, and length with the valid tag!)
            let orig = tag.as_bytes();
            for pos in 0..orig.len() {
                let mut mutated = orig.to_vec();
                if let Some(slot) = mutated.get_mut(pos) {
                    *slot = if *slot == b'z' { b'q' } else { b'z' };
                }
                let bad = core::str::from_utf8(&mutated).unwrap();
                if !ProtocolId::ALL.iter().any(|p| p.tag() == bad) {
                    assert_eq!(
                        ProtocolId::from_tag(bad),
                        Err(crate::DomainError::UnknownProtocol(bad.to_owned())),
                        "single-byte mutation at pos {pos} of {tag:?} -> {bad:?} must reject"
                    );
                }
            }
        }
        assert_ne!(*digest_hasher.finalize().as_bytes(), [0u8; 32]);

        // 3. Boundary lengths, case sensitivity, whitespace, and multi-byte UTF-8 rejection.
        for rejected in [
            "",
            "s",
            "sk",
            "skx",
            "SKY",
            "sky ",
            " sky",
            "WETH",
            "weth ",
            "op_stack_native_bridge_",
            "op_stack_native_bridg",
            "pancakeswap_infinity_extra",
            "ééé",
            "éééééééé",
        ] {
            assert_eq!(
                ProtocolId::from_tag(rejected),
                Err(crate::DomainError::UnknownProtocol(rejected.to_owned())),
                "must reject {rejected:?}"
            );
        }
    }

    #[test]
    fn eip55_progressive_tiers_and_stack_parser_parity() {
        use alloy_primitives::Address;

        use super::{
            EIP55_BI_CACHE, EIP55_ENTRY_CAP, EIP55_INLINE_CAP, EIP55_TIER1_CAP,
            format_address_eip55_cached, parse_eip55_address,
        };

        // Run on a dedicated fresh thread so TLS starts cleanly in Tier 0 (inline, 0 heap bytes).
        let handle = std::thread::spawn(|| {
            let make_addr = |i: usize| -> (Address, String) {
                let mut raw = [0u8; 20];
                let hi = u8::try_from((i >> 8) & 0xff).unwrap_or(0);
                let lo = u8::try_from(i & 0xff).unwrap_or(0);
                raw[0] = lo.wrapping_mul(41).wrapping_add(7);
                raw[7] = hi.wrapping_mul(29).wrapping_add(13);
                raw[14] = lo.wrapping_mul(83).wrapping_add(1);
                raw[18] = hi;
                raw[19] = lo;
                let addr = Address::from(raw);
                let cs = addr.to_checksum(None);
                (addr, cs)
            };

            // Tier 0: 1..=16 entries stay strictly inline with 0 heap allocations.
            let mut pairs = Vec::with_capacity(EIP55_ENTRY_CAP.saturating_add(128));
            for i in 0..EIP55_INLINE_CAP {
                let (addr, cs) = make_addr(i);
                assert_eq!(parse_eip55_address(&cs).unwrap(), addr);
                assert_eq!(format_address_eip55_cached(addr).as_slice(), cs.as_bytes());
                pairs.push((addr, cs));
            }
            EIP55_BI_CACHE.with(|cell| {
                let c = cell.borrow();
                assert_eq!(c.set_mask, 0, "Tier 0 must stay inline up to 16 entries");
                assert_eq!(
                    c.entries.capacity(),
                    0,
                    "Tier 0 must allocate 0 heap entries"
                );
                assert_eq!(usize::from(c.inline_len), EIP55_INLINE_CAP);
            });

            // Promote to Tier 1 (64) -> Tier 2 (256) -> Tier 3 (1024) -> Tier 4 (4096) + wrap.
            for i in EIP55_INLINE_CAP..EIP55_ENTRY_CAP.saturating_add(128) {
                let (addr, cs) = make_addr(i);
                assert_eq!(parse_eip55_address(&cs).unwrap(), addr);
                assert_eq!(format_address_eip55_cached(addr).as_slice(), cs.as_bytes());
                pairs.push((addr, cs));
                if i == EIP55_INLINE_CAP {
                    EIP55_BI_CACHE.with(|cell| {
                        let c = cell.borrow();
                        assert_eq!(c.entry_cap, EIP55_TIER1_CAP);
                        assert_eq!(c.fmt_sets.len(), 16);
                    });
                } else if i == EIP55_TIER1_CAP {
                    EIP55_BI_CACHE.with(|cell| {
                        let c = cell.borrow();
                        assert_eq!(c.entry_cap, 256);
                        assert_eq!(c.fmt_sets.len(), 64);
                    });
                }
            }
            EIP55_BI_CACHE.with(|cell| {
                let c = cell.borrow();
                assert_eq!(c.entry_cap, EIP55_ENTRY_CAP);
                assert_eq!(c.entries.len(), EIP55_ENTRY_CAP);
                assert_eq!(c.fmt_sets.len(), 1_024);
            });

            // Exhaustive parity vs alloy_primitives::Address::parse_checksummed on valid + mutated inputs.
            for (addr, cs) in pairs.iter().take(64) {
                assert_eq!(parse_eip55_address(cs).unwrap(), *addr);
                let mut bad_bytes = cs.as_bytes().to_vec();
                for pos in 2..42 {
                    let Some(&orig) = bad_bytes.get(pos) else {
                        continue;
                    };
                    if orig.is_ascii_alphabetic() {
                        if let Some(slot) = bad_bytes.get_mut(pos) {
                            *slot = orig ^ 0x20;
                        }
                        let flipped = core::str::from_utf8(&bad_bytes).unwrap();
                        assert_eq!(
                            parse_eip55_address(flipped).is_ok(),
                            Address::parse_checksummed(flipped, None).is_ok(),
                            "single-bit case flip parity mismatch at pos {pos} for {flipped}"
                        );
                        if let Some(slot) = bad_bytes.get_mut(pos) {
                            *slot = orig;
                        }
                    }
                }
            }
            for invalid in [
                "",
                "0x",
                "0X833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA0291g",
                "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
                "0x833589FCD6EDB6E08F4C7C32D4F71B54BDA02913",
            ] {
                assert!(
                    parse_eip55_address(invalid).is_err(),
                    "invalid EIP-55 input must fail closed: {invalid}"
                );
            }
        });
        handle.join().unwrap();
    }
}
