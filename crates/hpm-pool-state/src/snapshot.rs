//! Immutable [`PoolSnapshot`] combining dense tokens, CSR hypergraph, orthogonal
//! [`PoolVenueMeta`], all 14 `SoA` tables, Roaring bitmaps for O(1) subgraph pruning, and safe
//! `rkyv` zero-copy persistence.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::Address;
use hashbrown::{HashMap, HashSet};
use hpm_domain::{BlockRef, Chain};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::with::Inline;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use roaring::RoaringBitmap;

mod legacy;

use crate::csr::PoolGraphCsr;
use crate::ids::{
    ArchivedPoolKindTag, B256Bytes, PoolFlags, PoolId, PoolKindTag, PoolStateError, PoolVenueMeta,
    RangeU32, TokenId, TokenMeta,
};
use crate::soa::{
    AeroV2SoA, ArchivedClmmSoA, ArchivedGyroFlavor, ArchivedTickWordCoverage, BalancerSoA,
    CURVE_FEE_DENOMINATOR, ClmmFlavor, ClmmSoA, CurveCryptoSoA, CurveNgSoA, DiscreteBinSoA,
    Erc4626EdgeSoA, FeeCaps, GyroFlavor, GyroSoA, NO_LINKED_POOL, PPM_DENOMINATOR, PendleLogitSoA,
    ProactivePmmSoA, ShiftedCpSoA, TickWordCoverage, UniV2SoA, UniV4SoA, WAD_FEE_DENOMINATOR,
};

// Coordinate final generation renames with cleanup in this process, including
// callers using a different path to the same directory. Never hold the registry
// mutex over I/O or retain a directory's lock after its last user drops it.
#[cfg(unix)]
pub(crate) fn generation_gate(directory: &fs::Metadata) -> std::sync::Arc<parking_lot::RwLock<()>> {
    use parking_lot::{Mutex, RwLock};
    use std::os::unix::fs::MetadataExt;
    use std::sync::{Arc, LazyLock, Weak};

    type Gates = HashMap<(u64, u64), Weak<RwLock<()>>>;
    static GATES: LazyLock<Mutex<Gates>> = LazyLock::new(Mutex::default);
    let mut gates = GATES.lock();
    let key = (directory.dev(), directory.ino());
    if let Some(gate) = gates.get(&key).and_then(Weak::upgrade) {
        return gate;
    }
    gates.retain(|_, gate| gate.strong_count() != 0);
    let gate = Arc::new(RwLock::new(()));
    gates.insert(key, Arc::downgrade(&gate));
    gate
}

#[cfg(target_os = "linux")]
fn is_rollback_generation(name: &str) -> bool {
    let Some((chain, generation)) = name
        .strip_prefix("snapshot-chain-")
        .and_then(|tail| tail.strip_suffix(".rkyv"))
        .and_then(|stem| stem.split_once("-gen-"))
    else {
        return false;
    };
    let canonical = |part: &str| !part.starts_with(['+', '0']) && part.parse::<u64>().is_ok();
    canonical(chain) && canonical(generation)
}

// For kernels or mounts without RENAME_NOREPLACE, a sibling hard link
// also creates the public name only when absent. A temporary second link
// makes that inode ineligible for cleanup until the private name is gone.
#[cfg(target_os = "linux")]
fn link_generation(temp: &Path, path: &Path) -> std::io::Result<()> {
    use rustix::io::Errno;
    use std::io::{Error, ErrorKind};

    match fs::hard_link(temp, path) {
        Ok(()) => return fs::remove_file(temp),
        Err(err)
            if matches!(
                Errno::from_io_error(&err),
                Some(Errno::OPNOTSUPP | Errno::NOSYS | Errno::PERM)
            ) => {}
        Err(err) => return Err(err),
    }
    // On filesystems without either primitive, serialize cooperating
    // creators. A dangling symlink still occupies the destination name.
    let parent = temp.parent().ok_or(ErrorKind::InvalidInput)?;
    let directory = fs::File::open(parent)?;
    directory.try_lock()?;
    match path.symlink_metadata() {
        Ok(_) => Err(Error::from(ErrorKind::AlreadyExists)),
        Err(err) if err.kind() == ErrorKind::NotFound => fs::rename(temp, path),
        Err(err) => Err(err),
    }
}

// Linux publishers and cleanup coordinate on the old generation. Never
// replace a file that appeared after a negative lookup, or one that changed
// while we were acquiring its lock.
#[cfg(target_os = "linux")]
fn rename_generation(temp: &Path, path: &Path) -> std::io::Result<()> {
    use rustix::fs::{CWD, Mode, OFlags, RenameFlags, openat, renameat_with};
    use rustix::io::Errno;
    use std::fs::{File, TryLockError};
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::MetadataExt;
    use std::time::Duration;

    // A publisher can hold a journal transaction. Bound retries on a busy
    // destination, including advisory locks held by non-participating tools.
    for _ in 0..100 {
        match renameat_with(CWD, temp, CWD, path, RenameFlags::NOREPLACE) {
            Ok(()) => return Ok(()),
            Err(Errno::EXIST) => {}
            Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {
                match link_generation(temp, path) {
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    result => return result,
                }
            }
            Err(err) => return Err(err.into()),
        }
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let old = match openat(CWD, path, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => continue,
            Err(err) => return Err(err.into()),
        };
        match old.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            Err(TryLockError::Error(err)) => return Err(err),
        }
        let locked = old.metadata()?;
        if !locked.is_file() {
            return Err(Error::from(ErrorKind::InvalidInput));
        }
        let current = match path.symlink_metadata() {
            Ok(current) => current,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if (current.dev(), current.ino()) == (locked.dev(), locked.ino()) {
            return fs::rename(temp, path);
        }
    }
    Err(Error::from(ErrorKind::WouldBlock))
}

/// Only a rollback tracked by the journal needs its writer handle after publication.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SnapshotHandle {
    CloseBeforeRename,
    KeepUntilSynced,
}

/// Compact `rkyv`-archived block header metadata pinning a [`PoolSnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PoolSnapshotHeader {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block height.
    pub block_number: u64,
    /// Canonical block hash.
    pub block_hash: B256Bytes,
    /// Parent block hash for reorg validation.
    pub parent_hash: B256Bytes,
    /// Block state root.
    pub state_root: B256Bytes,
    /// Block Unix timestamp in seconds.
    pub timestamp: u64,
}

impl PoolSnapshotHeader {
    /// Converts a domain [`BlockRef`] into a zero-copy [`PoolSnapshotHeader`].
    #[must_use]
    pub fn from_block_ref(block: BlockRef) -> Self {
        Self {
            chain_id: block.chain.chain_id().0,
            block_number: block.number,
            block_hash: B256Bytes::from(block.hash),
            parent_hash: B256Bytes::from(block.parent_hash),
            state_root: B256Bytes::from(block.state_root),
            timestamp: block.timestamp,
        }
    }

    /// Converts back to a validated domain [`BlockRef`].
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Domain`] if `chain_id` is unsupported.
    pub fn to_block_ref(self) -> Result<BlockRef, PoolStateError> {
        let chain = Chain::from_chain_id(self.chain_id)?;
        Ok(BlockRef {
            chain,
            number: self.block_number,
            hash: self.block_hash.to_b256(),
            parent_hash: self.parent_hash.to_b256(),
            state_root: self.state_root.to_b256(),
            timestamp: self.timestamp,
        })
    }
}

/// Subgraph filter bitflags passed to [`PoolBitmaps::eligible_pools`] (zero bool params).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubgraphFilterFlags(u8);

impl SubgraphFilterFlags {
    /// Require pool to be active (`active_pools`).
    pub const REQUIRE_ACTIVE: u8 = 1 << 0;
    /// Exclude denied `UniV4` hooks (`hook_safe_pools`).
    pub const REQUIRE_HOOK_SAFE: u8 = 1 << 1;
    /// Restrict to pools above minimum liquidity tier (`liquid_tier_pools`).
    pub const REQUIRE_LIQUID_TIER: u8 = 1 << 2;
    /// Restrict to pools touching hub tokens (`touching_hubs`).
    pub const REQUIRE_HUB_INCIDENT: u8 = 1 << 3;
    /// Default production routing filter: active + hook-safe + liquid tier.
    pub const DEFAULT_ROUTING: Self =
        Self(Self::REQUIRE_ACTIVE | Self::REQUIRE_HOOK_SAFE | Self::REQUIRE_LIQUID_TIER);

    /// Creates a filter bitset from raw bits.
    #[must_use]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns these filters with the selected requirements removed.
    #[must_use]
    pub const fn without(self, mask: u8) -> Self {
        Self(self.0 & !mask)
    }

    /// Returns `true` iff every bit in `mask` is enabled.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }
}

/// Precomputed [`RoaringBitmap`] indices enabling `< 5 µs` SIMD subgraph pruning (`SPEC-06 §3.4`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolBitmaps {
    /// Verified, non-paused pools with non-zero liquidity.
    pub active_pools: RoaringBitmap,
    /// Per-protocol pool sets indexed by [`PoolKindTag::index`].
    pub by_protocol: [RoaringBitmap; PoolKindTag::COUNT],
    /// Excludes `HookPolicy::Denied` `UniV4` pools.
    pub hook_safe_pools: RoaringBitmap,
    /// Pools exceeding minimum base-currency TVL threshold.
    pub liquid_tier_pools: RoaringBitmap,
    /// Pools touching chain hub tokens (`WETH`, `USDC`, `wstETH`, `cbBTC`, etc.).
    pub touching_hubs: RoaringBitmap,
}

/// Bitmask covering every [`PoolKindTag`] variant (`0..PoolKindTag::COUNT`).
const ALL_PROTOCOLS_MASK: u16 = (1u16 << PoolKindTag::COUNT) - 1;

impl PoolBitmaps {
    /// Rebuilds base `active_pools`, `by_protocol`, and `hook_safe_pools` directly from a
    /// [`PoolGraphCsr`]'s locators using packed LSB0 bitplanes (`RoaringBitmap::from_lsb0_bytes`),
    /// eliminating per-pool binary searches and incremental `ArrayContainer` reallocations.
    ///
    /// Because `csr.pool_locator` is dense and indexed strictly monotonically by `PoolId(idx)`
    /// (`0..count`), every bitplane index is unique and in-order across both `hi16 == 0`
    /// (stack-resident up to `65_536` pools) and `hi16 > 0` (heap-promoted beyond `65_536`),
    /// falling back to direct `.insert(pid)` if `count > MAX_BITPLANE_POOLS`.
    #[must_use]
    pub fn from_csr(csr: &PoolGraphCsr) -> Self {
        const MAX_BITPLANE_POOLS: usize = 1usize << 30;
        const STACK_BYTES: usize = 8_192;

        let count = csr.pool_locator.len();
        if count == 0 {
            return Self::default();
        }
        if count > MAX_BITPLANE_POOLS {
            let mut out = Self::default();
            for (idx, locator) in csr.pool_locator.iter().enumerate() {
                let Ok(pid) = u32::try_from(idx) else {
                    break;
                };
                if let Some(proto_bm) = out.by_protocol.get_mut(locator.protocol_tag.index()) {
                    proto_bm.insert(pid);
                }
                if locator.flags.contains(PoolFlags::ACTIVE)
                    && locator.flags.contains(PoolFlags::VERIFIED_CODEHASH)
                    && !locator.flags.contains(PoolFlags::PAUSED)
                {
                    out.active_pools.insert(pid);
                }
                if locator.flags.contains(PoolFlags::HOOK_SAFE) {
                    out.hook_safe_pools.insert(pid);
                }
            }
            return out;
        }

        let byte_len = count.saturating_add(7) >> 3;
        let mut active_stack = [0u8; STACK_BYTES];
        let mut hook_stack = [0u8; STACK_BYTES];
        let mut active_heap = Vec::new();
        let mut hook_heap = Vec::new();
        let active_bits: &mut [u8] = if byte_len <= STACK_BYTES {
            active_stack.get_mut(..byte_len).unwrap_or(&mut [])
        } else {
            active_heap.resize(byte_len, 0u8);
            active_heap.as_mut_slice()
        };
        let hook_bits: &mut [u8] = if byte_len <= STACK_BYTES {
            hook_stack.get_mut(..byte_len).unwrap_or(&mut [])
        } else {
            hook_heap.resize(byte_len, 0u8);
            hook_heap.as_mut_slice()
        };
        let mut proto_bits: [Option<Vec<u8>>; PoolKindTag::COUNT] = core::array::from_fn(|_| None);

        for (idx, locator) in csr.pool_locator.iter().enumerate() {
            let byte_idx = idx >> 3;
            let bit_mask = 1u8 << (idx & 7);
            let tag_idx = locator.protocol_tag.index();
            if let Some(slot) = proto_bits.get_mut(tag_idx) {
                let buf = slot.get_or_insert_with(|| vec![0u8; byte_len]);
                if let Some(b) = buf.get_mut(byte_idx) {
                    *b |= bit_mask;
                }
            }
            if locator.flags.contains(PoolFlags::ACTIVE)
                && locator.flags.contains(PoolFlags::VERIFIED_CODEHASH)
                && !locator.flags.contains(PoolFlags::PAUSED)
                && let Some(b) = active_bits.get_mut(byte_idx)
            {
                *b |= bit_mask;
            }
            if locator.flags.contains(PoolFlags::HOOK_SAFE)
                && let Some(b) = hook_bits.get_mut(byte_idx)
            {
                *b |= bit_mask;
            }
        }

        let mut out = Self {
            active_pools: RoaringBitmap::from_lsb0_bytes(0, active_bits),
            hook_safe_pools: RoaringBitmap::from_lsb0_bytes(0, hook_bits),
            ..Self::default()
        };
        for (dst, src) in out.by_protocol.iter_mut().zip(proto_bits.iter()) {
            if let Some(buf) = src {
                *dst = RoaringBitmap::from_lsb0_bytes(0, buf.as_slice());
            }
        }
        out
    }

    /// Computes the eligible pool bitmap via SIMD bitwise intersections in O(1) blocks.
    ///
    /// `allowed_protocol_mask` uses [`PoolKindTag::mask_bit`] (`u16::MAX` allows all protocols).
    /// Always anchors membership in the allowed [`Self::by_protocol`] partitions before applying
    /// active filter intersections, so pools missing from `by_protocol` in a directly-constructed
    /// snapshot can never leak past protocol exclusions.
    #[must_use]
    pub fn eligible_pools(
        &self,
        allowed_protocol_mask: u16,
        filter: SubgraphFilterFlags,
    ) -> RoaringBitmap {
        let effective_mask = allowed_protocol_mask & ALL_PROTOCOLS_MASK;
        if effective_mask == 0 {
            return RoaringBitmap::new();
        }

        let mut filters = [&self.active_pools; 4];
        let Some(filter_count) = self.collect_active_filters(filter, &mut filters) else {
            // At least one required filter bitmap is empty -> intersection is guaranteed empty.
            return RoaringBitmap::new();
        };
        let active_filters = filters.get_mut(..filter_count).unwrap_or(&mut []);
        if active_filters.len() > 1 {
            active_filters.sort_unstable_by_key(|bm| bm.len());
        }

        self.eligible_pools_by_union(effective_mask, active_filters)
    }

    fn collect_active_filters<'a>(
        &'a self,
        filter: SubgraphFilterFlags,
        out: &mut [&'a RoaringBitmap; 4],
    ) -> Option<usize> {
        let mut count: usize = 0;
        for (flag, bm) in [
            (SubgraphFilterFlags::REQUIRE_ACTIVE, &self.active_pools),
            (
                SubgraphFilterFlags::REQUIRE_HOOK_SAFE,
                &self.hook_safe_pools,
            ),
            (
                SubgraphFilterFlags::REQUIRE_LIQUID_TIER,
                &self.liquid_tier_pools,
            ),
            (
                SubgraphFilterFlags::REQUIRE_HUB_INCIDENT,
                &self.touching_hubs,
            ),
        ] {
            if filter.contains(flag) {
                if bm.is_empty() {
                    return None;
                }
                if let Some(slot) = out.get_mut(count) {
                    *slot = bm;
                    count = count.saturating_add(1);
                }
            }
        }
        Some(count)
    }

    fn eligible_pools_by_union(
        &self,
        effective_mask: u16,
        active_filters: &[&RoaringBitmap],
    ) -> RoaringBitmap {
        let mut protos = [&self.active_pools; PoolKindTag::COUNT];
        let mut proto_count: usize = 0;
        let mut total_proto_len: u64 = 0;
        for tag in PoolKindTag::ALL {
            if (effective_mask & tag.mask_bit()) != 0
                && let Some(bm) = self.by_protocol.get(tag.index())
                && !bm.is_empty()
            {
                if let Some(slot) = protos.get_mut(proto_count) {
                    *slot = bm;
                    proto_count = proto_count.saturating_add(1);
                }
                total_proto_len = total_proto_len.saturating_add(bm.len());
            }
        }
        let allowed = protos.get_mut(..proto_count).unwrap_or(&mut []);

        match allowed {
            [] => RoaringBitmap::new(),
            [only] => Self::intersect_single_protocol(only, active_filters),
            _ => Self::intersect_multi_protocol(allowed, total_proto_len, active_filters),
        }
    }

    fn union_bitmaps(bitmaps: &[&RoaringBitmap]) -> RoaringBitmap {
        let (Some(&first), Some(&second)) = (bitmaps.first(), bitmaps.get(1)) else {
            let mut res = RoaringBitmap::new();
            if let Some(&only) = bitmaps.first() {
                res |= only;
            }
            return res;
        };
        let mut acc = first | second;
        for &bm in bitmaps.get(2..).unwrap_or(&[]) {
            acc |= bm;
        }
        acc
    }

    fn intersect_single_protocol(
        only: &RoaringBitmap,
        active_filters: &[&RoaringBitmap],
    ) -> RoaringBitmap {
        if active_filters.is_empty() {
            let mut res = RoaringBitmap::new();
            res |= only;
            return res;
        }
        let mut terms = [only; 5];
        let mut count: usize = 1;
        for &bm in active_filters {
            if let Some(slot) = terms.get_mut(count) {
                *slot = bm;
                count = count.saturating_add(1);
            }
        }
        let slice = terms.get_mut(..count).unwrap_or(&mut []);
        slice.sort_unstable_by_key(|bm| bm.len());
        let (Some(&first), Some(&second)) = (slice.first(), slice.get(1)) else {
            return RoaringBitmap::new();
        };
        let mut res = first & second;
        for &bm in slice.get(2..).unwrap_or(&[]) {
            if res.is_empty() {
                return res;
            }
            res &= bm;
        }
        res
    }

    fn intersect_multi_protocol(
        allowed: &mut [&RoaringBitmap],
        total_proto_len: u64,
        active_filters: &[&RoaringBitmap],
    ) -> RoaringBitmap {
        let Some(&f0) = active_filters.first() else {
            return Self::union_bitmaps(allowed);
        };
        let rest_filters = active_filters.get(1..).unwrap_or(&[]);
        let f0_len = f0.len();

        // When the allowed protocol subset is smaller than the smallest filter, or when only two
        // protocols are queried with a dense filter, union-first avoids extra filter allocations.
        if total_proto_len < f0_len
            || (allowed.len() == 2
                && !rest_filters.is_empty()
                && f0_len.saturating_mul(2) > total_proto_len)
        {
            let mut acc = Self::union_bitmaps(allowed);
            for &bm in active_filters {
                if acc.is_empty() {
                    return acc;
                }
                acc &= bm;
            }
            return acc;
        }

        // Filter-first: collapse active filters before touching protocol partitions so empty or
        // selective intersections avoid materializing a full multi-protocol union bitmap.
        let filter_owned = if rest_filters.is_empty() {
            None
        } else {
            let Some(&f1) = rest_filters.first() else {
                return RoaringBitmap::new();
            };
            let mut f_acc = f0 & f1;
            for &bm in rest_filters.get(1..).unwrap_or(&[]) {
                if f_acc.is_empty() {
                    return f_acc;
                }
                f_acc &= bm;
            }
            if f_acc.is_empty() {
                return f_acc;
            }
            Some(f_acc)
        };

        let f_ref = filter_owned.as_ref().unwrap_or(f0);
        let filtered_len = f_ref.len();

        // Selective filter regime: distribute `F ∩ P_i` across protocols sorted largest-first.
        // Because `out ⊆ F`, `out.len() == filtered_len` proves every pool in `F` has been matched
        // and preserves strict A-02 union semantics even on malformed bitmaps.
        if filtered_len.saturating_mul(4) <= total_proto_len {
            allowed.sort_unstable_by_key(|bm| core::cmp::Reverse(bm.len()));
            let Some(&first_proto) = allowed.first() else {
                return RoaringBitmap::new();
            };
            let mut out = f_ref & first_proto;
            for &proto in allowed.get(1..).unwrap_or(&[]) {
                if out.len() == filtered_len {
                    break;
                }
                let hit = f_ref & proto;
                if !hit.is_empty() {
                    out |= hit;
                }
            }
            return out;
        }

        let mut acc = Self::union_bitmaps(allowed);
        acc &= f_ref;
        acc
    }
}

#[cfg(test)]
mod pool_bitmaps_from_csr_tests {
    use super::*;
    use crate::ids::PoolLocator;
    use alloy_primitives::{B256, keccak256};

    fn reference_from_csr(csr: &PoolGraphCsr) -> PoolBitmaps {
        let mut out = PoolBitmaps::default();
        for (idx, locator) in csr.pool_locator.iter().enumerate() {
            let Ok(pid) = u32::try_from(idx) else {
                break;
            };
            if let Some(proto_bm) = out.by_protocol.get_mut(locator.protocol_tag.index()) {
                proto_bm.insert(pid);
            }
            if locator.flags.contains(PoolFlags::ACTIVE)
                && locator.flags.contains(PoolFlags::VERIFIED_CODEHASH)
                && !locator.flags.contains(PoolFlags::PAUSED)
            {
                out.active_pools.insert(pid);
            }
            if locator.flags.contains(PoolFlags::HOOK_SAFE) {
                out.hook_safe_pools.insert(pid);
            }
        }
        out
    }

    fn roaring_keccak(bm: &RoaringBitmap) -> B256 {
        let mut bytes = Vec::with_capacity(bm.serialized_size());
        bm.serialize_into(&mut bytes)
            .expect("roaring serialize_into must succeed");
        keccak256(&bytes)
    }

    fn assert_bitmaps_exact_keccak_parity(actual: &PoolBitmaps, expected: &PoolBitmaps) {
        assert_eq!(actual.active_pools, expected.active_pools);
        assert_eq!(
            roaring_keccak(&actual.active_pools),
            roaring_keccak(&expected.active_pools)
        );
        assert_eq!(actual.hook_safe_pools, expected.hook_safe_pools);
        assert_eq!(
            roaring_keccak(&actual.hook_safe_pools),
            roaring_keccak(&expected.hook_safe_pools)
        );
        for (a_proto, e_proto) in actual.by_protocol.iter().zip(expected.by_protocol.iter()) {
            assert_eq!(a_proto, e_proto);
            assert_eq!(roaring_keccak(a_proto), roaring_keccak(e_proto));
        }
    }

    fn build_csr_with_pattern(count: usize, sparse_stride: Option<usize>) -> PoolGraphCsr {
        let mut pool_locator = Vec::with_capacity(count);
        for idx in 0..count {
            let tag = PoolKindTag::ALL
                .get(idx % PoolKindTag::COUNT)
                .copied()
                .unwrap_or(PoolKindTag::UniV2);
            let flags = sparse_stride.map_or_else(
                || {
                    let mut bits = 0u8;
                    if idx % 3 != 0 {
                        bits |= PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH;
                    }
                    if idx % 11 == 0 {
                        bits |= PoolFlags::PAUSED;
                    }
                    if idx % 5 == 0 {
                        bits |= PoolFlags::HOOK_SAFE;
                    }
                    PoolFlags::new(bits)
                },
                |stride| {
                    if idx % stride == 0 || idx == 65_535 || idx == 65_536 {
                        PoolFlags::new(
                            PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
                        )
                    } else {
                        PoolFlags::new(PoolFlags::PAUSED)
                    }
                },
            );
            pool_locator.push(PoolLocator {
                protocol_tag: tag,
                flags,
                row_index: u32::try_from(idx).expect("idx fits u32"),
            });
        }
        PoolGraphCsr {
            num_pools: u32::try_from(count).expect("count fits u32"),
            pool_locator,
            ..PoolGraphCsr::default()
        }
    }

    #[test]
    fn from_csr_bitplane_keccak_parity_across_scales_and_hi16_boundaries() {
        for count in [0usize, 1, 7, 8, 9, 2_000, 50_000, 65_536, 65_537, 70_000] {
            let csr = build_csr_with_pattern(count, None);
            let actual = PoolBitmaps::from_csr(&csr);
            let expected = reference_from_csr(&csr);
            assert_bitmaps_exact_keccak_parity(&actual, &expected);
        }
    }

    #[test]
    fn from_csr_bitplane_sparse_non_contiguous_across_hi16_boundary() {
        // Sparse active & hook-safe entries straddling container boundary 65_535 / 65_536.
        let csr = build_csr_with_pattern(70_123, Some(1_009));
        let actual = PoolBitmaps::from_csr(&csr);
        let expected = reference_from_csr(&csr);
        assert_bitmaps_exact_keccak_parity(&actual, &expected);
        assert!(actual.active_pools.contains(65_535));
        assert!(actual.active_pools.contains(65_536));
        assert!(actual.hook_safe_pools.contains(65_536));
    }

    fn reference_eligible_pools(
        bitmaps: &PoolBitmaps,
        allowed_protocol_mask: u16,
        filter: SubgraphFilterFlags,
    ) -> RoaringBitmap {
        let mut out = RoaringBitmap::new();
        for tag in PoolKindTag::ALL {
            if (allowed_protocol_mask & tag.mask_bit()) != 0
                && let Some(bm) = bitmaps.by_protocol.get(tag.index())
            {
                out |= bm;
            }
        }
        if filter.contains(SubgraphFilterFlags::REQUIRE_ACTIVE) {
            out &= &bitmaps.active_pools;
        }
        if filter.contains(SubgraphFilterFlags::REQUIRE_HOOK_SAFE) {
            out &= &bitmaps.hook_safe_pools;
        }
        if filter.contains(SubgraphFilterFlags::REQUIRE_LIQUID_TIER) {
            out &= &bitmaps.liquid_tier_pools;
        }
        if filter.contains(SubgraphFilterFlags::REQUIRE_HUB_INCIDENT) {
            out &= &bitmaps.touching_hubs;
        }
        out
    }

    #[test]
    fn eligible_pools_filter_first_matches_reference_across_regimes_and_a02_malformed() {
        // Build a multi-container snapshot (straddling 65_535/65_536 and 131_071/131_072)
        // exercising skewed protocols, selective filters, empty filter intersections,
        // single-protocol, niche-protocol, dense, overlapping-protocol, and A-02 orphan pools.
        let mut bm = PoolBitmaps::default();
        let n_pools = 132_000u32;
        bm.active_pools.insert_range(0..n_pools);
        bm.hook_safe_pools.insert_range(0..n_pools);
        for pid in 0..n_pools {
            let tag_idx = match pid % 100 {
                0..=39 => 1,
                40..=64 => 0,
                65..=79 => 4,
                80..=87 => 2,
                _ => usize::try_from(pid).unwrap_or(0) % PoolKindTag::COUNT,
            };
            if let Some(proto) = bm.by_protocol.get_mut(tag_idx) {
                proto.insert(pid);
            }
            if pid % 100 == 0 || pid == 65_535 || pid == 65_536 || pid == 131_071 || pid == 131_072
            {
                bm.liquid_tier_pools.insert(pid);
            }
            if pid % 250 == 0 || pid == 65_536 {
                bm.touching_hubs.insert(pid);
            }
        }
        // Inject A-02 malformed orphan pools: present in ALL filters, absent from ALL by_protocol.
        for orphan in [n_pools, n_pools + 1, 200_000] {
            bm.active_pools.insert(orphan);
            bm.hook_safe_pools.insert(orphan);
            bm.liquid_tier_pools.insert(orphan);
            bm.touching_hubs.insert(orphan);
        }
        // Inject a niche protocol with tiny cardinality (< smallest filter) and an overlapping pid.
        if let Some(niche) = bm.by_protocol.get_mut(PoolKindTag::ShiftedCp.index()) {
            niche.clear();
            niche.insert(0);
            niche.insert(65_536);
            niche.insert(131_072);
        }

        let masks = [
            0u16,
            PoolKindTag::UniV2.mask_bit(),
            PoolKindTag::ShiftedCp.mask_bit(),
            PoolKindTag::UniV2.mask_bit() | PoolKindTag::UniV3.mask_bit(),
            PoolKindTag::ShiftedCp.mask_bit() | PoolKindTag::Balancer.mask_bit(),
            PoolKindTag::UniV2.mask_bit()
                | PoolKindTag::UniV3.mask_bit()
                | PoolKindTag::AeroCl.mask_bit(),
            ALL_PROTOCOLS_MASK ^ PoolKindTag::UniV3.mask_bit(),
            ALL_PROTOCOLS_MASK,
            u16::MAX,
        ];

        for mask in masks {
            for flag_bits in 0u8..16 {
                let flags = SubgraphFilterFlags::new(flag_bits);
                let actual = bm.eligible_pools(mask, flags);
                let expected = reference_eligible_pools(&bm, mask, flags);
                assert_eq!(
                    actual, expected,
                    "eligible_pools mismatch for mask={mask:#06x} flags={flag_bits:#04x}"
                );
                assert_eq!(roaring_keccak(&actual), roaring_keccak(&expected));
                for orphan in [n_pools, n_pools + 1, 200_000] {
                    assert!(
                        !actual.contains(orphan),
                        "A-02 orphan pool {orphan} leaked for mask={mask:#06x} flags={flag_bits:#04x}"
                    );
                }
            }
        }

        // Disjoint large filters (empty intersection) must short-circuit with exact parity.
        let mut disjoint = bm;
        disjoint.liquid_tier_pools.clear();
        disjoint.touching_hubs.clear();
        for pid in (0..60_000u32).step_by(2) {
            disjoint.liquid_tier_pools.insert(pid);
            disjoint.touching_hubs.insert(pid + 1);
        }
        let all_four = SubgraphFilterFlags::new(0x0F);
        let empty = disjoint.eligible_pools(u16::MAX, all_four);
        assert!(empty.is_empty());
        assert_eq!(
            empty,
            reference_eligible_pools(&disjoint, u16::MAX, all_four)
        );
    }
}

/// Zero-copy `rkyv` disk/memory layout for [`PoolSnapshot`] (stores Roaring bitmaps in their
/// canonical portable binary format alongside archived CSR, venue metadata, & all 14 `SoA` arrays).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PoolSnapshotArchive {
    /// Schema format version (`6`).
    pub format_version: u32,
    /// Pinned snapshot block header.
    pub header: PoolSnapshotHeader,
    /// Flat token metadata table indexed by `TokenId`.
    pub tokens: Vec<TokenMeta>,
    /// Compressed Sparse Row token-pool incidence graph.
    pub csr: PoolGraphCsr,
    /// Orthogonal per-pool venue metadata (empty or 1:1 with `csr.pool_locator`).
    pub venue_meta: Vec<PoolVenueMeta>,
    /// Uniswap v2 / `SushiSwap` v2 / `PancakeSwap` v2 / Camelot v2 / Fraxswap `SoA` table.
    pub uni_v2: UniV2SoA,
    /// Aerodrome / Velodrome / Aero.xyz / Ramses v2 `SoA` table.
    pub aero_v2: AeroV2SoA,
    /// Uniswap v3 / `PancakeSwap` v3 / Algebra / Ambient / Ekubo CLMM `SoA` table.
    pub uni_v3: ClmmSoA,
    /// Aerodrome / Velodrome / Aero.xyz Slipstream CLMM `SoA` table.
    pub aero_cl: ClmmSoA,
    /// Uniswap v4 / `PancakeSwap` Infinity CL singleton `SoA` table.
    pub uni_v4: UniV4SoA,
    /// Curve v1 / StableSwap-NG / `MetaPool` `SoA` table.
    pub curve_ng: CurveNgSoA,
    /// Balancer v2 / v3 / `StableSurge` / `ReClamm` / `CoW` AMM `SoA` table.
    pub balancer: BalancerSoA,
    /// Pendle v3/v4 logit AMM `SoA` table.
    pub pendle: PendleLogitSoA,
    /// ERC-4626 / LST / Balancer buffer / Convex conversion edge `SoA` table.
    pub erc4626: Erc4626EdgeSoA,
    /// Curve `CryptoSwap` v2 / TwoCrypto-NG / TriCrypto-NG `SoA` table.
    pub curve_crypto: CurveCryptoSoA,
    /// Gyroscope 2-CLP / 3-CLP / E-CLP `SoA` table.
    pub gyro: GyroSoA,
    /// Discrete constant-sum bin AMM `SoA` table (Liquidity Book, Maverick, Infinity Bin).
    pub discrete_bin: DiscreteBinSoA,
    /// Proactive / oracle-guided market maker `SoA` table (DODO, `WOOFi` sPMM).
    pub proactive_pmm: ProactivePmmSoA,
    /// Shifted / virtual-reserve constant-product `SoA` table (Fluid DEX, DMM, `SmarDex`, Bancor, Carbon).
    pub shifted_cp: ShiftedCpSoA,
    /// Serialized `active_pools` Roaring bitmap bytes.
    pub active_pools_bytes: Vec<u8>,
    /// Serialized per-protocol Roaring bitmap bytes.
    pub by_protocol_bytes: [Vec<u8>; PoolKindTag::COUNT],
    /// Serialized `hook_safe_pools` Roaring bitmap bytes.
    pub hook_safe_pools_bytes: Vec<u8>,
    /// Serialized `liquid_tier_pools` Roaring bitmap bytes.
    pub liquid_tier_pools_bytes: Vec<u8>,
    /// Serialized `touching_hubs` Roaring bitmap bytes.
    pub touching_hubs_bytes: Vec<u8>,
}

/// Zero-clone borrowing serializer view into [`PoolSnapshot`] whose archived wire layout is
/// statically identical to [`ArchivedPoolSnapshotArchive`] (`#[rkyv(as = ArchivedPoolSnapshotArchive)]`).
#[derive(Debug, Archive, RkyvSerialize)]
#[rkyv(
    as = ArchivedPoolSnapshotArchive,
    serialize_bounds(__S: rkyv::ser::Writer + rkyv::ser::Allocator, __S::Error: rkyv::rancor::Source)
)]
pub struct PoolSnapshotArchiveRef<'a> {
    /// Schema format version (`6`).
    pub format_version: u32,
    /// Pinned snapshot block header.
    pub header: PoolSnapshotHeader,
    /// Borrowed flat token metadata table.
    #[rkyv(with = Inline, omit_bounds)]
    pub tokens: &'a Vec<TokenMeta>,
    /// Borrowed CSR hypergraph.
    #[rkyv(with = Inline, omit_bounds)]
    pub csr: &'a PoolGraphCsr,
    /// Borrowed orthogonal venue metadata table.
    #[rkyv(with = Inline, omit_bounds)]
    pub venue_meta: &'a Vec<PoolVenueMeta>,
    /// Borrowed `UniV2` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub uni_v2: &'a UniV2SoA,
    /// Borrowed `AeroV2` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub aero_v2: &'a AeroV2SoA,
    /// Borrowed `UniV3` CLMM `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub uni_v3: &'a ClmmSoA,
    /// Borrowed `AeroCL` CLMM `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub aero_cl: &'a ClmmSoA,
    /// Borrowed `UniV4` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub uni_v4: &'a UniV4SoA,
    /// Borrowed `CurveNg` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub curve_ng: &'a CurveNgSoA,
    /// Borrowed `Balancer` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub balancer: &'a BalancerSoA,
    /// Borrowed `Pendle` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub pendle: &'a PendleLogitSoA,
    /// Borrowed `Erc4626` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub erc4626: &'a Erc4626EdgeSoA,
    /// Borrowed `CurveCrypto` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub curve_crypto: &'a CurveCryptoSoA,
    /// Borrowed `Gyro` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub gyro: &'a GyroSoA,
    /// Borrowed `DiscreteBin` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub discrete_bin: &'a DiscreteBinSoA,
    /// Borrowed `ProactivePmm` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub proactive_pmm: &'a ProactivePmmSoA,
    /// Borrowed `ShiftedCp` `SoA` table.
    #[rkyv(with = Inline, omit_bounds)]
    pub shifted_cp: &'a ShiftedCpSoA,
    /// Serialized `active_pools` Roaring bitmap bytes.
    pub active_pools_bytes: Vec<u8>,
    /// Serialized per-protocol Roaring bitmap bytes.
    pub by_protocol_bytes: [Vec<u8>; PoolKindTag::COUNT],
    /// Serialized `hook_safe_pools` Roaring bitmap bytes.
    pub hook_safe_pools_bytes: Vec<u8>,
    /// Serialized `liquid_tier_pools` Roaring bitmap bytes.
    pub liquid_tier_pools_bytes: Vec<u8>,
    /// Serialized `touching_hubs` Roaring bitmap bytes.
    pub touching_hubs_bytes: Vec<u8>,
}

/// Unique process-local runtime identity tag for a [`PoolSnapshot`] instance.
///
/// Freshly allocated on construction, archive load, and [`Clone`] so external caches can
/// distinguish snapshot instances in O(1) without pointer-reuse (ABA) collisions or extra
/// clone calls.
#[derive(Debug, PartialEq, Eq, Hash)]
struct SnapshotInstanceId(u64);

impl SnapshotInstanceId {
    fn next() -> Self {
        static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            Self(NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed))
        } else {
            Self(id)
        }
    }
}

impl Clone for SnapshotInstanceId {
    fn clone(&self) -> Self {
        Self::next()
    }
}

/// Complete immutable in-memory pool snapshot consumed by `hpm-routing` (zero RPC dependency).
#[derive(Clone, Debug)]
pub struct PoolSnapshot {
    /// Pinned snapshot block header.
    pub header: PoolSnapshotHeader,
    /// Flat token metadata indexed by `TokenId`.
    pub tokens: Vec<TokenMeta>,
    /// Fast `Address -> TokenId` index built once on load.
    token_index: HashMap<Address, TokenId>,
    /// Process-local unique identity tag (fresh on construction, archive load, and clone).
    instance_id: SnapshotInstanceId,
    /// Monotonic revision bumped on every in-place mutation to `venue_meta` or venue provenance.
    venue_meta_revision: u64,
    /// Monotonic revision bumped on every in-place mutation to pool reserves, liquidity, ticks,
    /// bins, eligibility bitmaps, or venue metadata.
    state_revision: u64,
    /// CSR bipartite token-pool hypergraph.
    pub csr: PoolGraphCsr,
    /// Orthogonal per-pool venue metadata (empty in legacy synthetic fixtures, or 1:1 with
    /// `csr.pool_locator`).
    pub venue_meta: Vec<PoolVenueMeta>,
    /// Uniswap v2 `SoA` table.
    pub uni_v2: UniV2SoA,
    /// Aerodrome / Velodrome v2 `SoA` table.
    pub aero_v2: AeroV2SoA,
    /// Uniswap v3 `SoA` table.
    pub uni_v3: ClmmSoA,
    /// Aerodrome / Velodrome Slipstream `SoA` table.
    pub aero_cl: ClmmSoA,
    /// Uniswap v4 `SoA` table.
    pub uni_v4: UniV4SoA,
    /// Curve NG `SoA` table.
    pub curve_ng: CurveNgSoA,
    /// Balancer `SoA` table.
    pub balancer: BalancerSoA,
    /// Pendle logit `SoA` table.
    pub pendle: PendleLogitSoA,
    /// ERC-4626 / LST `SoA` table.
    pub erc4626: Erc4626EdgeSoA,
    /// Curve `CryptoSwap` `SoA` table.
    pub curve_crypto: CurveCryptoSoA,
    /// Gyroscope 2-CLP / 3-CLP / E-CLP `SoA` table.
    pub gyro: GyroSoA,
    /// Discrete-bin AMM `SoA` table.
    pub discrete_bin: DiscreteBinSoA,
    /// Proactive PMM `SoA` table.
    pub proactive_pmm: ProactivePmmSoA,
    /// Shifted constant-product `SoA` table.
    pub shifted_cp: ShiftedCpSoA,
    /// Precomputed Roaring bitmap indices.
    pub bitmaps: PoolBitmaps,
}

impl PoolSnapshot {
    /// Snapshot archive format version. Version 7 adds Curve and Liquidity Book timestamps,
    /// Carbon orders, and Fluid dual curves.
    pub const FORMAT_VERSION: u32 = 8;

    /// Builds a [`PoolSnapshot`] and constructs its `Address -> TokenId` lookup table.
    #[must_use]
    pub fn new(
        header: PoolSnapshotHeader,
        tokens: Vec<TokenMeta>,
        csr: PoolGraphCsr,
        bitmaps: PoolBitmaps,
    ) -> Self {
        let token_index = build_token_index(&tokens);
        Self {
            header,
            tokens,
            token_index,
            instance_id: SnapshotInstanceId::next(),
            venue_meta_revision: 0,
            state_revision: 0,
            csr,
            venue_meta: Vec::new(),
            uni_v2: UniV2SoA::default(),
            aero_v2: AeroV2SoA::default(),
            uni_v3: ClmmSoA::default(),
            aero_cl: ClmmSoA::default(),
            uni_v4: UniV4SoA::default(),
            curve_ng: CurveNgSoA::default(),
            balancer: BalancerSoA::default(),
            pendle: PendleLogitSoA::default(),
            erc4626: Erc4626EdgeSoA::default(),
            curve_crypto: CurveCryptoSoA::default(),
            gyro: GyroSoA::default(),
            discrete_bin: DiscreteBinSoA::default(),
            proactive_pmm: ProactivePmmSoA::default(),
            shifted_cp: ShiftedCpSoA::default(),
            bitmaps,
        }
    }

    /// Returns this snapshot instance's unique non-zero runtime identifier.
    ///
    /// Every constructed, deserialized, or cloned [`PoolSnapshot`] receives a distinct
    /// identifier, preventing pointer-reuse (ABA) collisions in external caches.
    #[must_use]
    pub const fn instance_id(&self) -> u64 {
        self.instance_id.0
    }

    /// Monotonic revision incremented on every in-place mutation to `venue_meta` or venue
    /// executability metadata.
    #[must_use]
    pub const fn venue_meta_revision(&self) -> u64 {
        self.venue_meta_revision
    }

    /// Monotonic revision incremented on every in-place mutation to pool reserves, liquidity,
    /// tick/bin pages, eligibility bitmaps, or venue metadata.
    #[must_use]
    pub const fn state_revision(&self) -> u64 {
        self.state_revision
    }

    /// Marks `venue_meta` (and derived routing state) as mutated in place so external
    /// O(1)-validated caches invalidate immediately.
    ///
    /// Invoked automatically by [`Self::set_venue_meta`], [`Self::push_venue_meta`], and
    /// [`Self::set_pool_venue_meta`]. Callers mutating `pub` venue or locator fields directly
    /// must invoke this method before reusing cached routing indices.
    pub const fn bump_venue_meta_revision(&mut self) {
        self.venue_meta_revision = self.venue_meta_revision.wrapping_add(1);
        self.state_revision = self.state_revision.wrapping_add(1);
    }

    /// Marks pool `SoA` state or eligibility bitmaps as mutated in place so external
    /// O(1)-validated caches invalidate immediately.
    ///
    /// Invoked automatically by stateful swap application, lazy page hydration, and venue
    /// metadata mutators. Callers mutating `pub` `SoA` or bitmap fields directly must invoke
    /// this method before reusing cached routing indices.
    pub const fn bump_state_revision(&mut self) {
        self.state_revision = self.state_revision.wrapping_add(1);
    }

    /// Resolves the orthogonal [`PoolVenueMeta`] for `pid` in O(1), or `None` if `venue_meta` is
    /// unpopulated or `pid` is out of bounds.
    #[must_use]
    pub fn venue_meta(&self, pid: PoolId) -> Option<PoolVenueMeta> {
        let idx = usize::try_from(pid.0).ok()?;
        self.venue_meta.get(idx).copied()
    }

    /// Returns whether a pool needs a pinned tick or bin page before exact route replay.
    #[must_use]
    pub fn needs_route_pages(&self, pid: PoolId) -> bool {
        let Some(loc) = self.csr.locator(pid) else {
            return false;
        };
        let Ok(row) = usize::try_from(loc.row_index) else {
            return false;
        };
        let clmm = match loc.protocol_tag {
            PoolKindTag::UniV3 => &self.uni_v3,
            PoolKindTag::AeroCl => &self.aero_cl,
            PoolKindTag::UniV4 => &self.uni_v4.clmm,
            PoolKindTag::DiscreteBin => {
                return self
                    .discrete_bin
                    .bin_page_range
                    .get(row)
                    .is_some_and(|range| range.len == 0);
            }
            _ => return false,
        };
        match clmm.flavor_at(row) {
            Some(ClmmFlavor::AmbientL) => false,
            Some(ClmmFlavor::EkuboQ128) => {
                loc.flags.contains(PoolFlags::VERIFIED_CODEHASH)
                    && !loc.flags.contains(PoolFlags::PAUSED)
                    && clmm.ekubo_fee_q64_at(row).is_some()
                    && clmm
                        .tick_spacing
                        .get(row)
                        .is_some_and(|&spacing| spacing > 0)
                    && clmm
                        .ekubo_extension
                        .get(row)
                        .is_some_and(|ext| ext.to_address().is_zero())
                    && clmm
                        .liquidity
                        .get(row)
                        .is_some_and(|&liquidity| liquidity > 0)
                    && clmm
                        .hydrated_word_bounds
                        .get(row)
                        .is_none_or(|coverage| coverage.bounds().is_none())
            }
            _ => clmm
                .hydrated_word_bounds
                .get(row)
                .is_none_or(|coverage| coverage.bounds().is_none()),
        }
    }

    /// Replaces the orthogonal [`PoolVenueMeta`] column, requiring it to be either empty or 1:1
    /// with `csr.pool_locator`.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::InvalidGraph`] if `meta` has a partial length mismatch.
    pub fn set_venue_meta(&mut self, meta: Vec<PoolVenueMeta>) -> Result<(), PoolStateError> {
        if !meta.is_empty() && meta.len() != self.csr.pool_locator.len() {
            return Err(PoolStateError::InvalidGraph(
                "venue_meta length must be empty or equal csr.pool_locator length",
            ));
        }
        self.venue_meta = meta;
        self.bump_venue_meta_revision();
        Ok(())
    }

    /// Builder-style helper attaching a validated [`PoolVenueMeta`] column (empty or 1:1 with
    /// `csr.pool_locator`).
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::InvalidGraph`] if `meta` has a partial length mismatch.
    pub fn with_venue_meta(mut self, meta: Vec<PoolVenueMeta>) -> Result<Self, PoolStateError> {
        self.set_venue_meta(meta)?;
        Ok(self)
    }

    /// Appends one [`PoolVenueMeta`] row during incremental snapshot construction.
    pub fn push_venue_meta(&mut self, meta: PoolVenueMeta) {
        self.venue_meta.push(meta);
        self.bump_venue_meta_revision();
    }

    /// Updates the [`PoolVenueMeta`] entry for `pid` in place.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::InvalidReference`] if `venue_meta` does not contain slot `pid`.
    pub fn set_pool_venue_meta(
        &mut self,
        pid: PoolId,
        meta: PoolVenueMeta,
    ) -> Result<(), PoolStateError> {
        let idx = usize::try_from(pid.0).map_err(|_| PoolStateError::CapacityExceeded)?;
        let len = self.venue_meta.len();
        let slot = self.venue_meta.get_mut(idx).ok_or_else(|| {
            PoolStateError::InvalidReference(format!(
                "venue_meta slot PoolId({}) out of bounds (len {len})",
                pid.0
            ))
        })?;
        *slot = meta;
        self.bump_venue_meta_revision();
        Ok(())
    }

    /// Resolves an EVM token `Address` to its dense [`TokenId`] in O(1).
    #[must_use]
    pub fn token_id(&self, address: Address) -> Option<TokenId> {
        self.token_index.get(&address).copied()
    }

    /// Resolves a dense [`TokenId`] to its [`TokenMeta`] without panicking.
    #[must_use]
    pub fn token_meta(&self, id: TokenId) -> Option<&TokenMeta> {
        let idx = usize::try_from(id.0).ok()?;
        self.tokens.get(idx)
    }

    /// Looks up all pools touching `token` in O(1) via CSR.
    #[must_use]
    pub fn pools_for_token(&self, token: TokenId) -> Option<&[PoolId]> {
        self.csr.pools_for_token(token)
    }

    /// Builds a zero-clone borrowing [`PoolSnapshotArchiveRef`] suitable for `rkyv::to_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::BitmapIo`] if encoding any Roaring bitmap fails.
    pub fn to_archive_ref(&self) -> Result<PoolSnapshotArchiveRef<'_>, PoolStateError> {
        let by_protocol_bytes = [
            encode_bitmap(&self.bitmaps.by_protocol[0])?,
            encode_bitmap(&self.bitmaps.by_protocol[1])?,
            encode_bitmap(&self.bitmaps.by_protocol[2])?,
            encode_bitmap(&self.bitmaps.by_protocol[3])?,
            encode_bitmap(&self.bitmaps.by_protocol[4])?,
            encode_bitmap(&self.bitmaps.by_protocol[5])?,
            encode_bitmap(&self.bitmaps.by_protocol[6])?,
            encode_bitmap(&self.bitmaps.by_protocol[7])?,
            encode_bitmap(&self.bitmaps.by_protocol[8])?,
            encode_bitmap(&self.bitmaps.by_protocol[9])?,
            encode_bitmap(&self.bitmaps.by_protocol[10])?,
            encode_bitmap(&self.bitmaps.by_protocol[11])?,
            encode_bitmap(&self.bitmaps.by_protocol[12])?,
            encode_bitmap(&self.bitmaps.by_protocol[13])?,
        ];
        Ok(PoolSnapshotArchiveRef {
            format_version: Self::FORMAT_VERSION,
            header: self.header,
            tokens: &self.tokens,
            csr: &self.csr,
            venue_meta: &self.venue_meta,
            uni_v2: &self.uni_v2,
            aero_v2: &self.aero_v2,
            uni_v3: &self.uni_v3,
            aero_cl: &self.aero_cl,
            uni_v4: &self.uni_v4,
            curve_ng: &self.curve_ng,
            balancer: &self.balancer,
            pendle: &self.pendle,
            erc4626: &self.erc4626,
            curve_crypto: &self.curve_crypto,
            gyro: &self.gyro,
            discrete_bin: &self.discrete_bin,
            proactive_pmm: &self.proactive_pmm,
            shifted_cp: &self.shifted_cp,
            active_pools_bytes: encode_bitmap(&self.bitmaps.active_pools)?,
            by_protocol_bytes,
            hook_safe_pools_bytes: encode_bitmap(&self.bitmaps.hook_safe_pools)?,
            liquid_tier_pools_bytes: encode_bitmap(&self.bitmaps.liquid_tier_pools)?,
            touching_hubs_bytes: encode_bitmap(&self.bitmaps.touching_hubs)?,
        })
    }

    /// Serializes this snapshot into an aligned `rkyv` zero-copy byte buffer with ZERO `SoA` clones.
    ///
    /// Pre-sizes the output [`AlignedVec`] from the exact archived column layout to eliminate
    /// geometric doubling reallocations during serialization.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::BitmapIo`] or [`PoolStateError::Archive`] if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec, PoolStateError> {
        let archive_ref = self.to_archive_ref()?;
        let capacity = estimate_archive_ref_bytes(&archive_ref).min(AlignedVec::<16>::MAX_CAPACITY);
        rkyv::api::high::to_bytes_in::<_, RkyvError>(
            &archive_ref,
            AlignedVec::with_capacity(capacity),
        )
        .map_err(|e| PoolStateError::Archive(e.to_string()))
    }

    /// Safely validates `rkyv` layout and all routing invariants before borrowing zero-copy state.
    ///
    /// For versions 4 through 7, use [`Self::from_rkyv_bytes`] to migrate to the current layout.
    ///
    /// Checks format version, chain ID, token counts, CSR offset monotonicity/bounds/incidences,
    /// `venue_meta` discriminants & length, all 14 `SoA` table column lengths & slice ranges,
    /// CSR locator <-> `SoA` row bijection, and Roaring bitmap bounds with zero copies and zero
    /// `unsafe`.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Archive`], [`PoolStateError::BitmapIo`], or
    /// [`PoolStateError::Domain`] if `bytes` are corrupted, misaligned, or violate any routing
    /// invariant.
    pub fn access_archived(bytes: &[u8]) -> Result<&ArchivedPoolSnapshotArchive, PoolStateError> {
        let archived = rkyv::access::<ArchivedPoolSnapshotArchive, RkyvError>(bytes)
            .map_err(|e| PoolStateError::Archive(e.to_string()))?;
        validate_archived_snapshot(archived)?;
        Ok(archived)
    }

    /// Borrows a zero-copy [`ArchivedPoolSnapshotArchive`] after `rkyv` `bytecheck` and O(1)
    /// header/table checks, skipping the full semantic CSR incidence, `SoA` range, and Roaring
    /// container scans performed by [`Self::access_archived`].
    ///
    /// Note on complexity: `rkyv::access` performs a linear `O(N)` `bytecheck` traversal over the
    /// archived vectors to guarantee memory safety with zero `unsafe`. Only the subsequent semantic
    /// checks—16-byte buffer alignment, `format_version`, valid [`Chain`] ID, top-level
    /// header/table length consistency (`tokens`, `pool_locator`, `token_offsets`, `pool_offsets`,
    /// incidence array parity, `venue_meta`, total `SoA` row count), and O(1) `by_protocol`
    /// bitmap emptiness parity—run in `O(1)` time.
    ///
    /// # Security & Preconditions
    ///
    /// Callers MUST invoke this **only** on snapshots that were already strictly validated at
    /// write time (via [`Self::validate_invariants`] or [`Self::access_archived`]) and whose
    /// bytes are protected by an integrity check (e.g., BLAKE3 or CRC32C) or trusted local IPC
    /// ring. For untrusted or unverified bytes, always call [`Self::access_archived`].
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Archive`], [`PoolStateError::BitmapIo`],
    /// [`PoolStateError::CapacityExceeded`], or [`PoolStateError::Domain`] if `bytes` are
    /// misaligned, fail `rkyv` `bytecheck`, have an unsupported format version or chain ID, or
    /// fail the O(1) header/table length or protocol-bitmap emptiness checks.
    pub fn access_archived_prevalidated(
        bytes: &[u8],
    ) -> Result<&ArchivedPoolSnapshotArchive, PoolStateError> {
        if bytes.as_ptr().align_offset(16) != 0 {
            return Err(PoolStateError::Archive(
                "archived snapshot buffer is not 16-byte aligned".to_owned(),
            ));
        }
        let archived = rkyv::access::<ArchivedPoolSnapshotArchive, RkyvError>(bytes)
            .map_err(|e| PoolStateError::Archive(e.to_string()))?;
        let fmt_ver = archived.format_version.to_native();
        if fmt_ver != Self::FORMAT_VERSION {
            return Err(PoolStateError::Archive(format!(
                "unsupported archived snapshot format_version {fmt_ver}"
            )));
        }
        let _chain = Chain::from_chain_id(archived.header.chain_id.to_native())?;
        let num_tokens = usize::try_from(archived.csr.num_tokens.to_native())
            .map_err(|_| PoolStateError::CapacityExceeded)?;
        let num_pools = usize::try_from(archived.csr.num_pools.to_native())
            .map_err(|_| PoolStateError::CapacityExceeded)?;
        if archived.tokens.len() != num_tokens {
            return Err(PoolStateError::Archive(format!(
                "archived tokens length {} != csr.num_tokens {num_tokens}",
                archived.tokens.len()
            )));
        }
        if archived.csr.pool_locator.len() != num_pools {
            return Err(PoolStateError::Archive(format!(
                "archived pool_locator length {} != csr.num_pools {num_pools}",
                archived.csr.pool_locator.len()
            )));
        }
        let expected_tok_offsets = num_tokens
            .checked_add(1)
            .ok_or(PoolStateError::CapacityExceeded)?;
        if archived.csr.token_offsets.len() != expected_tok_offsets {
            return Err(PoolStateError::Archive(format!(
                "archived csr.token_offsets length {} != expected {expected_tok_offsets}",
                archived.csr.token_offsets.len()
            )));
        }
        let expected_pool_offsets = num_pools
            .checked_add(1)
            .ok_or(PoolStateError::CapacityExceeded)?;
        if archived.csr.pool_offsets.len() != expected_pool_offsets {
            return Err(PoolStateError::Archive(format!(
                "archived csr.pool_offsets length {} != expected {expected_pool_offsets}",
                archived.csr.pool_offsets.len()
            )));
        }
        if archived.csr.token_pool_indices.len() != archived.csr.pool_token_indices.len() {
            return Err(PoolStateError::Archive(
                "archived CSR incidence count mismatch".to_owned(),
            ));
        }
        check_optional_col_len(archived.venue_meta.len(), num_pools, "archived venue_meta")?;
        let mut total_soa_rows: usize = 0;
        for tag in PoolKindTag::ALL {
            let soa_len = archived_soa_pool_ids(archived, tag).len();
            if let Some(raw_bm) = archived.by_protocol_bytes.get(tag.index()) {
                let bm_empty = roaring_bytes_is_empty(raw_bm.as_slice())?;
                if (soa_len == 0) != bm_empty {
                    return Err(PoolStateError::Archive(format!(
                        "archived by_protocol[{tag:?}] emptiness mismatch for SoA row count {soa_len}"
                    )));
                }
            }
            total_soa_rows = total_soa_rows
                .checked_add(soa_len)
                .ok_or(PoolStateError::CapacityExceeded)?;
        }
        if total_soa_rows != num_pools {
            return Err(PoolStateError::Archive(format!(
                "archived total SoA rows {total_soa_rows} != csr.num_pools {num_pools}"
            )));
        }
        Ok(archived)
    }

    /// Validates all structural routing invariants of this in-memory [`PoolSnapshot`].
    ///
    /// Enforces:
    /// - Valid chain ID, token count parity, and unique token addresses;
    /// - CSR offset monotonicity, bounds, and token/pool incidence parity;
    /// - Orthogonal `venue_meta` length (empty or 1:1 with `csr.pool_locator`);
    /// - Equal column lengths and valid slice bounds across all 14 `SoA` tables;
    /// - Exact bijection between CSR `pool_locator` rows and `SoA` `pool_ids`;
    /// - Roaring bitmap bounds (`< num_pools`) and per-protocol tag agreement.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Archive`] or [`PoolStateError::Domain`] if any invariant fails.
    pub fn validate_invariants(&self) -> Result<(), PoolStateError> {
        self.validate_invariants_inner(TokenUniqueness::Verify)
    }

    fn validate_invariants_inner(
        &self,
        token_uniqueness: TokenUniqueness,
    ) -> Result<(), PoolStateError> {
        let _chain = Chain::from_chain_id(self.header.chain_id)?;
        validate_tokens_and_csr(&self.tokens, &self.csr, token_uniqueness)?;
        let num_pools =
            usize::try_from(self.csr.num_pools).map_err(|_| PoolStateError::CapacityExceeded)?;
        if !self.venue_meta.is_empty() && self.venue_meta.len() != num_pools {
            return Err(PoolStateError::Archive(format!(
                "venue_meta length {} != csr.num_pools {num_pools}",
                self.venue_meta.len()
            )));
        }
        validate_owned_soa_tables(self)?;
        validate_owned_locators_and_bitmaps(self)?;
        Ok(())
    }

    /// Performs O(`touched_pool_ids.len()`) incremental invariant validation after a reserve-only
    /// block mutation on a snapshot that has already passed [`Self::validate_invariants`].
    ///
    /// Verifies:
    /// - Valid [`Chain`] ID in the snapshot header;
    /// - O(1) top-level locator, `venue_meta`, total `SoA` row count, and bitmap max-ID bounds;
    /// - For each touched [`PoolId`]: locator bounds, exact bijection with its `SoA` table's
    ///   `pool_ids[row]`, and exact [`PoolBitmaps::by_protocol`] partition membership.
    ///
    /// Structural mutations (adding tokens/pools, rewriting CSR, or changing table shapes) MUST
    /// continue to run full [`Self::validate_invariants`].
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Domain`], [`PoolStateError::CapacityExceeded`], or
    /// [`PoolStateError::Archive`] if any checked invariant fails.
    pub fn validate_incremental_reserve_mutation(
        &self,
        touched_pool_ids: &[PoolId],
    ) -> Result<(), PoolStateError> {
        let _chain = Chain::from_chain_id(self.header.chain_id)?;
        let num_pools =
            usize::try_from(self.csr.num_pools).map_err(|_| PoolStateError::CapacityExceeded)?;
        if self.csr.pool_locator.len() != num_pools {
            return Err(PoolStateError::Archive(format!(
                "pool_locator length {} != csr.num_pools {num_pools}",
                self.csr.pool_locator.len()
            )));
        }
        if !self.venue_meta.is_empty() && self.venue_meta.len() != num_pools {
            return Err(PoolStateError::Archive(format!(
                "venue_meta length {} != csr.num_pools {num_pools}",
                self.venue_meta.len()
            )));
        }
        let mut total_soa_rows: usize = 0;
        for tag in PoolKindTag::ALL {
            total_soa_rows = total_soa_rows
                .checked_add(self.soa_pool_ids(tag).len())
                .ok_or(PoolStateError::CapacityExceeded)?;
        }
        if total_soa_rows != num_pools {
            return Err(PoolStateError::Archive(format!(
                "total SoA rows {total_soa_rows} != csr.num_pools {num_pools}"
            )));
        }
        validate_bitmap_bounds(
            &self.bitmaps.active_pools,
            self.csr.num_pools,
            "active_pools",
        )?;
        validate_bitmap_bounds(
            &self.bitmaps.hook_safe_pools,
            self.csr.num_pools,
            "hook_safe_pools",
        )?;
        validate_bitmap_bounds(
            &self.bitmaps.liquid_tier_pools,
            self.csr.num_pools,
            "liquid_tier_pools",
        )?;
        validate_bitmap_bounds(
            &self.bitmaps.touching_hubs,
            self.csr.num_pools,
            "touching_hubs",
        )?;
        self.validate_by_protocol_bounds_and_cardinalities()?;

        for &pid in touched_pool_ids {
            let idx = usize::try_from(pid.0).map_err(|_| PoolStateError::CapacityExceeded)?;
            let Some(loc) = self.csr.pool_locator.get(idx) else {
                return Err(PoolStateError::Archive(format!(
                    "touched PoolId({}) out of bounds for csr.num_pools {}",
                    pid.0, self.csr.num_pools
                )));
            };
            let row =
                usize::try_from(loc.row_index).map_err(|_| PoolStateError::CapacityExceeded)?;
            let ids = self.soa_pool_ids(loc.protocol_tag);
            let Some(&stored_pid) = ids.get(row) else {
                return Err(PoolStateError::Archive(format!(
                    "pool_locator[{}] row_index {row} out of bounds for {:?} (len {})",
                    pid.0,
                    loc.protocol_tag,
                    ids.len()
                )));
            };
            if stored_pid != pid {
                return Err(PoolStateError::Archive(format!(
                    "pool_locator[{}] points to {:?}[{row}] with PoolId({}) != PoolId({})",
                    pid.0, loc.protocol_tag, stored_pid.0, pid.0
                )));
            }
            for tag in PoolKindTag::ALL {
                if let Some(bm) = self.bitmaps.by_protocol.get(tag.index()) {
                    let in_bm = bm.contains(pid.0);
                    if tag == loc.protocol_tag {
                        if !in_bm {
                            return Err(PoolStateError::Archive(format!(
                                "by_protocol[{tag:?}] missing touched PoolId({})",
                                pid.0
                            )));
                        }
                    } else if in_bm {
                        return Err(PoolStateError::Archive(format!(
                            "by_protocol[{tag:?}] contains PoolId({}) whose locator has {:?}",
                            pid.0, loc.protocol_tag
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_by_protocol_bounds_and_cardinalities(&self) -> Result<(), PoolStateError> {
        for tag in PoolKindTag::ALL {
            if let Some(bm) = self.bitmaps.by_protocol.get(tag.index()) {
                validate_bitmap_bounds(bm, self.csr.num_pools, "by_protocol")?;
                let expected = u64::try_from(self.soa_pool_ids(tag).len())
                    .map_err(|_| PoolStateError::CapacityExceeded)?;
                if bm.len() != expected {
                    return Err(PoolStateError::Archive(format!(
                        "by_protocol[{tag:?}] cardinality {} != SoA row count {expected}",
                        bm.len()
                    )));
                }
            }
        }
        Ok(())
    }

    fn soa_pool_ids(&self, tag: PoolKindTag) -> &[PoolId] {
        match tag {
            PoolKindTag::UniV2 => &self.uni_v2.pool_ids,
            PoolKindTag::AeroV2 => &self.aero_v2.pool_ids,
            PoolKindTag::UniV3 => &self.uni_v3.pool_ids,
            PoolKindTag::AeroCl => &self.aero_cl.pool_ids,
            PoolKindTag::UniV4 => &self.uni_v4.clmm.pool_ids,
            PoolKindTag::CurveNg => &self.curve_ng.pool_ids,
            PoolKindTag::Balancer => &self.balancer.pool_ids,
            PoolKindTag::Pendle => &self.pendle.pool_ids,
            PoolKindTag::Erc4626 => &self.erc4626.pool_ids,
            PoolKindTag::CurveCrypto => &self.curve_crypto.pool_ids,
            PoolKindTag::GyroElliptic => &self.gyro.pool_ids,
            PoolKindTag::DiscreteBin => &self.discrete_bin.pool_ids,
            PoolKindTag::ProactivePmm => &self.proactive_pmm.pool_ids,
            PoolKindTag::ShiftedCp => &self.shifted_cp.pool_ids,
        }
    }

    /// Validates and hydrates an owned [`PoolSnapshot`] from current or version 4 through 7 `rkyv` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Archive`] or [`PoolStateError::BitmapIo`] on validation failure.
    pub fn from_rkyv_bytes(bytes: &[u8]) -> Result<Self, PoolStateError> {
        if bytes.as_ptr().align_offset(16) == 0 {
            return Self::from_aligned_rkyv_bytes(bytes);
        }
        let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        Self::from_aligned_rkyv_bytes(aligned.as_slice())
    }

    fn from_aligned_rkyv_bytes(bytes: &[u8]) -> Result<Self, PoolStateError> {
        match rkyv::access::<ArchivedPoolSnapshotArchive, RkyvError>(bytes) {
            Ok(archived) if archived.format_version.to_native() == Self::FORMAT_VERSION => {
                Self::from_archived_v8(archived)
            }
            previous => {
                let archive = legacy::decode(bytes).map_err(|legacy_error| {
                    previous.map_or(legacy_error, |archived| {
                        PoolStateError::Archive(format!(
                            "unsupported archived snapshot format_version {}",
                            archived.format_version.to_native()
                        ))
                    })
                })?;
                let mut snapshot = Self::from_archive(archive)?;
                legacy::clear_incomplete_eligibility(&mut snapshot);
                Ok(snapshot)
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "deserializes all 14 SoA partitions and 18 Roaring bitmaps directly from archived v8 bytes"
    )]
    fn from_archived_v8(archived: &ArchivedPoolSnapshotArchive) -> Result<Self, PoolStateError> {
        let header: PoolSnapshotHeader =
            rkyv::api::low::deserialize::<PoolSnapshotHeader, RkyvError>(&archived.header)
                .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let _chain = Chain::from_chain_id(header.chain_id)?;
        let num_tokens = usize::try_from(archived.csr.num_tokens.to_native())
            .map_err(|_| PoolStateError::CapacityExceeded)?;
        if archived.tokens.len() != num_tokens {
            return Err(PoolStateError::Archive(format!(
                "tokens length {} != csr.num_tokens {num_tokens}",
                archived.tokens.len()
            )));
        }

        // Decode all 18 Roaring bitmaps directly from archived byte slices without allocating
        // temporary `Vec<u8>` copies, and deserialize non-bitmap SoA fields using `api::low`
        // (`&mut ()` deserializer: zero shared-pointer `Pool` setup).
        let bitmaps = PoolBitmaps {
            active_pools: decode_bitmap(archived.active_pools_bytes.as_slice())?,
            by_protocol: [
                decode_bitmap(archived.by_protocol_bytes[0].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[1].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[2].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[3].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[4].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[5].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[6].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[7].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[8].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[9].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[10].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[11].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[12].as_slice())?,
                decode_bitmap(archived.by_protocol_bytes[13].as_slice())?,
            ],
            hook_safe_pools: decode_bitmap(archived.hook_safe_pools_bytes.as_slice())?,
            liquid_tier_pools: decode_bitmap(archived.liquid_tier_pools_bytes.as_slice())?,
            touching_hubs: decode_bitmap(archived.touching_hubs_bytes.as_slice())?,
        };

        let tokens: Vec<TokenMeta> =
            rkyv::api::low::deserialize::<Vec<TokenMeta>, RkyvError>(&archived.tokens)
                .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let token_index = build_token_index_unique(&tokens)?;
        let csr = rkyv::api::low::deserialize::<PoolGraphCsr, RkyvError>(&archived.csr)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let venue_meta =
            rkyv::api::low::deserialize::<Vec<PoolVenueMeta>, RkyvError>(&archived.venue_meta)
                .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let uni_v2 = rkyv::api::low::deserialize::<UniV2SoA, RkyvError>(&archived.uni_v2)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let aero_v2 = rkyv::api::low::deserialize::<AeroV2SoA, RkyvError>(&archived.aero_v2)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let uni_v3 = rkyv::api::low::deserialize::<ClmmSoA, RkyvError>(&archived.uni_v3)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let aero_cl = rkyv::api::low::deserialize::<ClmmSoA, RkyvError>(&archived.aero_cl)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let uni_v4 = rkyv::api::low::deserialize::<UniV4SoA, RkyvError>(&archived.uni_v4)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let curve_ng = rkyv::api::low::deserialize::<CurveNgSoA, RkyvError>(&archived.curve_ng)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let balancer = rkyv::api::low::deserialize::<BalancerSoA, RkyvError>(&archived.balancer)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let pendle = rkyv::api::low::deserialize::<PendleLogitSoA, RkyvError>(&archived.pendle)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let erc4626 = rkyv::api::low::deserialize::<Erc4626EdgeSoA, RkyvError>(&archived.erc4626)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let curve_crypto =
            rkyv::api::low::deserialize::<CurveCryptoSoA, RkyvError>(&archived.curve_crypto)
                .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let gyro = rkyv::api::low::deserialize::<GyroSoA, RkyvError>(&archived.gyro)
            .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let discrete_bin =
            rkyv::api::low::deserialize::<DiscreteBinSoA, RkyvError>(&archived.discrete_bin)
                .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let proactive_pmm =
            rkyv::api::low::deserialize::<ProactivePmmSoA, RkyvError>(&archived.proactive_pmm)
                .map_err(|error| PoolStateError::Archive(error.to_string()))?;
        let shifted_cp =
            rkyv::api::low::deserialize::<ShiftedCpSoA, RkyvError>(&archived.shifted_cp)
                .map_err(|error| PoolStateError::Archive(error.to_string()))?;

        let snapshot = Self {
            header,
            tokens,
            token_index,
            instance_id: SnapshotInstanceId::next(),
            venue_meta_revision: 0,
            state_revision: 0,
            csr,
            venue_meta,
            uni_v2,
            aero_v2,
            uni_v3,
            aero_cl,
            uni_v4,
            curve_ng,
            balancer,
            pendle,
            erc4626,
            curve_crypto,
            gyro,
            discrete_bin,
            proactive_pmm,
            shifted_cp,
            bitmaps,
        };
        snapshot.validate_invariants_inner(TokenUniqueness::AlreadyVerified)?;
        Ok(snapshot)
    }

    /// Persists pre-encoded `rkyv` snapshot bytes crash-atomically to `path` via sibling temporary
    /// file, `fsync` (`sync_all`), atomic `rename`, and parent-directory `sync_all`.
    ///
    /// Callers publishing the same snapshot to multiple destinations (e.g., versioned and `latest`)
    /// can serialize once with [`Self::to_rkyv_bytes`] and write the shared byte slice repeatedly.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Io`] on filesystem write, sync, or rename error.
    pub fn write_preencoded_rkyv_file(bytes: &[u8], path: &Path) -> Result<(), PoolStateError> {
        Self::publish_rkyv_bytes(bytes, path, SnapshotHandle::CloseBeforeRename).map(drop)
    }

    /// A tracked rollback needs the writer's own handle after rename and directory sync.
    /// Looking up the destination again could register a replacement as ours.
    pub(crate) fn publish_rkyv_bytes(
        bytes: &[u8],
        path: &Path,
        handle: SnapshotHandle,
    ) -> Result<Option<fs::File>, PoolStateError> {
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("snapshot.rkyv");
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path: PathBuf =
            parent.join(format!(".{base_name}.tmp.{}.{seq}", std::process::id()));

        // Only own the temporary name between successful creation and rename.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
        let published = matches!(handle, SnapshotHandle::KeepUntilSynced).then_some(file);
        let rename = write_result.and_then(|()| {
            #[cfg(unix)]
            if base_name.starts_with("snapshot-chain-") {
                let gate = generation_gate(&fs::metadata(parent)?);
                let _publish = gate.read();
                #[cfg(target_os = "linux")]
                if is_rollback_generation(base_name) {
                    return rename_generation(&tmp_path, path);
                }
                return fs::rename(&tmp_path, path);
            }
            fs::rename(&tmp_path, path)
        });
        if let Err(err) = rename {
            drop(published);
            let _ = fs::remove_file(&tmp_path);
            return Err(PoolStateError::Io(err));
        }
        fs::File::open(parent)?.sync_all()?;
        Ok(published)
    }

    /// Persists an `rkyv` snapshot crash-atomically to `path` via sibling temporary file,
    /// `fsync` (`sync_all`), atomic `rename`, and parent-directory `sync_all`.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError`] on serialization or filesystem write/sync/rename error.
    pub fn write_rkyv_file(&self, path: &Path) -> Result<(), PoolStateError> {
        let bytes = self.to_rkyv_bytes()?;
        Self::write_preencoded_rkyv_file(bytes.as_slice(), path)
    }

    /// Reads an `rkyv` snapshot file directly into a 16-byte-aligned buffer suitable for zero-copy
    /// [`Self::access_archived`] or [`Self::access_archived_prevalidated`], without an
    /// intermediate `Vec<u8>` copy.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Io`] on read failure.
    pub fn read_aligned_file(path: &Path) -> Result<AlignedVec, PoolStateError> {
        let mut file = fs::File::open(path)?;
        let hint_len = file
            .metadata()
            .ok()
            .and_then(|meta| usize::try_from(meta.len()).ok())
            .filter(|&len| len <= AlignedVec::<16>::MAX_CAPACITY)
            .unwrap_or(0);
        let mut aligned = AlignedVec::with_capacity(hint_len);
        aligned.extend_from_reader(&mut file)?;
        Ok(aligned)
    }

    fn from_archive(a: PoolSnapshotArchive) -> Result<Self, PoolStateError> {
        if a.format_version != Self::FORMAT_VERSION {
            return Err(PoolStateError::Archive(format!(
                "unsupported snapshot format_version {}",
                a.format_version
            )));
        }
        let _chain = Chain::from_chain_id(a.header.chain_id)?;
        let num_tokens =
            usize::try_from(a.csr.num_tokens).map_err(|_| PoolStateError::CapacityExceeded)?;
        if a.tokens.len() != num_tokens {
            return Err(PoolStateError::Archive(format!(
                "tokens length {} != csr.num_tokens {num_tokens}",
                a.tokens.len()
            )));
        }
        let token_index = build_token_index_unique(&a.tokens)?;
        let bitmaps = PoolBitmaps {
            active_pools: decode_bitmap(&a.active_pools_bytes)?,
            by_protocol: [
                decode_bitmap(&a.by_protocol_bytes[0])?,
                decode_bitmap(&a.by_protocol_bytes[1])?,
                decode_bitmap(&a.by_protocol_bytes[2])?,
                decode_bitmap(&a.by_protocol_bytes[3])?,
                decode_bitmap(&a.by_protocol_bytes[4])?,
                decode_bitmap(&a.by_protocol_bytes[5])?,
                decode_bitmap(&a.by_protocol_bytes[6])?,
                decode_bitmap(&a.by_protocol_bytes[7])?,
                decode_bitmap(&a.by_protocol_bytes[8])?,
                decode_bitmap(&a.by_protocol_bytes[9])?,
                decode_bitmap(&a.by_protocol_bytes[10])?,
                decode_bitmap(&a.by_protocol_bytes[11])?,
                decode_bitmap(&a.by_protocol_bytes[12])?,
                decode_bitmap(&a.by_protocol_bytes[13])?,
            ],
            hook_safe_pools: decode_bitmap(&a.hook_safe_pools_bytes)?,
            liquid_tier_pools: decode_bitmap(&a.liquid_tier_pools_bytes)?,
            touching_hubs: decode_bitmap(&a.touching_hubs_bytes)?,
        };
        let snapshot = Self {
            header: a.header,
            tokens: a.tokens,
            token_index,
            instance_id: SnapshotInstanceId::next(),
            venue_meta_revision: 0,
            state_revision: 0,
            csr: a.csr,
            venue_meta: a.venue_meta,
            uni_v2: a.uni_v2,
            aero_v2: a.aero_v2,
            uni_v3: a.uni_v3,
            aero_cl: a.aero_cl,
            uni_v4: a.uni_v4,
            curve_ng: a.curve_ng,
            balancer: a.balancer,
            pendle: a.pendle,
            erc4626: a.erc4626,
            curve_crypto: a.curve_crypto,
            gyro: a.gyro,
            discrete_bin: a.discrete_bin,
            proactive_pmm: a.proactive_pmm,
            shifted_cp: a.shifted_cp,
            bitmaps,
        };
        snapshot.validate_invariants_inner(TokenUniqueness::AlreadyVerified)?;
        Ok(snapshot)
    }
}

/// Controls whether CSR validation checks token-address uniqueness or relies on a prior
/// [`build_token_index_unique`] pass (zero `bool` parameters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenUniqueness {
    Verify,
    AlreadyVerified,
}

/// Stack-allocated degree counter capacity before falling back to heap `Vec<u32>`.
const INLINE_TOKEN_DEGREE_CAP: usize = 2_048;

/// Stack-allocated open-addressing index table for zero-heap duplicate token checks (`<= 2048`
/// tokens -> 4096 `u16` slots = 8 KiB, <= 50% load factor).
const INLINE_ADDR_MAX_ITEMS: usize = 2_048;
const INLINE_ADDR_TABLE_SLOTS: usize = 4_096;

fn check_offset_array(
    offsets: &[u32],
    expected_count: usize,
    indices_len: usize,
    name: &str,
) -> Result<(), PoolStateError> {
    let expected_len = expected_count
        .checked_add(1)
        .ok_or(PoolStateError::CapacityExceeded)?;
    if offsets.len() != expected_len {
        return Err(PoolStateError::Archive(format!(
            "{name} length {} != expected {expected_len}",
            offsets.len()
        )));
    }
    if offsets.first().copied() != Some(0) {
        return Err(PoolStateError::Archive(format!(
            "{name} must start at offset 0"
        )));
    }
    let mut prev: u32 = 0;
    for &cur in offsets {
        if cur < prev {
            return Err(PoolStateError::Archive(format!(
                "{name} is not monotonic: {prev} > {cur}"
            )));
        }
        prev = cur;
    }
    let last_us = usize::try_from(prev).map_err(|_| PoolStateError::CapacityExceeded)?;
    if last_us != indices_len {
        return Err(PoolStateError::Archive(format!(
            "{name} terminal offset {last_us} != indices length {indices_len}"
        )));
    }
    Ok(())
}

fn check_archived_offset_array(
    offsets: &[rkyv::Archived<u32>],
    expected_count: usize,
    indices_len: usize,
    name: &str,
) -> Result<(), PoolStateError> {
    let expected_len = expected_count
        .checked_add(1)
        .ok_or(PoolStateError::CapacityExceeded)?;
    if offsets.len() != expected_len {
        return Err(PoolStateError::Archive(format!(
            "{name} length {} != expected {expected_len}",
            offsets.len()
        )));
    }
    if offsets.first().map(|v| v.to_native()) != Some(0) {
        return Err(PoolStateError::Archive(format!(
            "{name} must start at offset 0"
        )));
    }
    let mut prev: u32 = 0;
    for v in offsets {
        let cur = v.to_native();
        if cur < prev {
            return Err(PoolStateError::Archive(format!(
                "{name} is not monotonic: {prev} > {cur}"
            )));
        }
        prev = cur;
    }
    let last_us = usize::try_from(prev).map_err(|_| PoolStateError::CapacityExceeded)?;
    if last_us != indices_len {
        return Err(PoolStateError::Archive(format!(
            "{name} terminal offset {last_us} != indices length {indices_len}"
        )));
    }
    Ok(())
}

fn hash_address_20(addr: [u8; 20]) -> usize {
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
    ] = addr;
    let lo = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let mid = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let hi = u64::from(u32::from_le_bytes([b16, b17, b18, b19]));
    let mut mixed = lo ^ mid.rotate_left(21) ^ hi.rotate_left(42);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^= mixed >> 31;
    usize::try_from(mixed & 0x0FFF).unwrap_or(0)
}

fn check_unique_addresses_inline<T>(
    items: &[T],
    addr_of: impl Fn(&T) -> [u8; 20],
    err_msg: impl Fn([u8; 20]) -> String,
) -> Result<(), PoolStateError> {
    let mut slots = [0u16; INLINE_ADDR_TABLE_SLOTS];
    let mask = INLINE_ADDR_TABLE_SLOTS - 1;
    for (idx, item) in items.iter().enumerate() {
        let cur = addr_of(item);
        let tag =
            u16::try_from(idx.saturating_add(1)).map_err(|_| PoolStateError::CapacityExceeded)?;
        let mut slot_idx = hash_address_20(cur) & mask;
        for _ in 0..INLINE_ADDR_TABLE_SLOTS {
            let Some(entry) = slots.get_mut(slot_idx) else {
                break;
            };
            if *entry == 0 {
                *entry = tag;
                break;
            }
            let existing_idx = usize::from(entry.saturating_sub(1));
            if items.get(existing_idx).is_some_and(|e| addr_of(e) == cur) {
                return Err(PoolStateError::Archive(err_msg(cur)));
            }
            slot_idx = (slot_idx.wrapping_add(1)) & mask;
        }
    }
    Ok(())
}

fn check_unique_addresses<T>(
    items: &[T],
    addr_of: impl Fn(&T) -> [u8; 20],
    err_msg: impl Fn([u8; 20]) -> String,
) -> Result<(), PoolStateError> {
    if items.len() <= 1 {
        return Ok(());
    }
    let mut prev = items.first().map(&addr_of);
    let mut sorted_prefix_end: Option<usize> = None;
    for (idx, item) in items.iter().enumerate().skip(1) {
        let cur = addr_of(item);
        if let Some(p) = prev {
            match p.cmp(&cur) {
                core::cmp::Ordering::Less => {}
                core::cmp::Ordering::Equal => {
                    return Err(PoolStateError::Archive(err_msg(cur)));
                }
                core::cmp::Ordering::Greater => {
                    sorted_prefix_end = Some(idx);
                    break;
                }
            }
        }
        prev = Some(cur);
    }
    let Some(split_idx) = sorted_prefix_end else {
        return Ok(());
    };
    if items.len() <= INLINE_ADDR_MAX_ITEMS {
        return check_unique_addresses_inline(items, addr_of, err_msg);
    }
    let mut seen: HashSet<[u8; 20]> = HashSet::with_capacity(items.len());
    if let Some(prefix) = items.get(..split_idx) {
        for item in prefix {
            let _ = seen.insert(addr_of(item));
        }
    }
    if let Some(rest) = items.get(split_idx..) {
        for item in rest {
            let cur = addr_of(item);
            if !seen.insert(cur) {
                return Err(PoolStateError::Archive(err_msg(cur)));
            }
        }
    }
    Ok(())
}

fn validate_range(
    range: RangeU32,
    backing_len: usize,
    label: &str,
) -> Result<(usize, usize), PoolStateError> {
    let start = usize::try_from(range.start).map_err(|_| PoolStateError::CapacityExceeded)?;
    let len = usize::try_from(range.len).map_err(|_| PoolStateError::CapacityExceeded)?;
    let end = start
        .checked_add(len)
        .ok_or(PoolStateError::CapacityExceeded)?;
    if end > backing_len {
        return Err(PoolStateError::Archive(format!(
            "{label} range [{start}..{end}) out of bounds for len {backing_len}"
        )));
    }
    Ok((start, end))
}

fn validate_tokens_and_csr(
    tokens: &[TokenMeta],
    csr: &PoolGraphCsr,
    token_uniqueness: TokenUniqueness,
) -> Result<(), PoolStateError> {
    let num_tokens =
        usize::try_from(csr.num_tokens).map_err(|_| PoolStateError::CapacityExceeded)?;
    let num_pools = usize::try_from(csr.num_pools).map_err(|_| PoolStateError::CapacityExceeded)?;
    if tokens.len() != num_tokens {
        return Err(PoolStateError::Archive(format!(
            "tokens length {} != csr.num_tokens {num_tokens}",
            tokens.len()
        )));
    }
    if token_uniqueness == TokenUniqueness::Verify {
        check_unique_addresses(
            tokens,
            |meta| meta.address.0,
            |dup| format!("duplicate token address {}", Address::new(dup)),
        )?;
    }
    if csr.pool_locator.len() != num_pools {
        return Err(PoolStateError::Archive(format!(
            "pool_locator length {} != csr.num_pools {num_pools}",
            csr.pool_locator.len()
        )));
    }
    check_offset_array(
        &csr.token_offsets,
        num_tokens,
        csr.token_pool_indices.len(),
        "csr.token_offsets",
    )?;
    check_offset_array(
        &csr.pool_offsets,
        num_pools,
        csr.pool_token_indices.len(),
        "csr.pool_offsets",
    )?;
    if csr.token_pool_indices.len() != csr.pool_token_indices.len() {
        return Err(PoolStateError::Archive(format!(
            "CSR incidence mismatch: token_pool_indices {} != pool_token_indices {}",
            csr.token_pool_indices.len(),
            csr.pool_token_indices.len()
        )));
    }

    let mut inline_degrees = [0u32; INLINE_TOKEN_DEGREE_CAP];
    let mut heap_degrees: Vec<u32> = Vec::new();
    let token_degrees: &mut [u32] = inline_degrees.get_mut(..num_tokens).unwrap_or_else(|| {
        heap_degrees.resize(num_tokens, 0);
        heap_degrees.as_mut_slice()
    });
    for &tok in &csr.pool_token_indices {
        let idx = usize::try_from(tok.0).map_err(|_| PoolStateError::CapacityExceeded)?;
        let deg = token_degrees.get_mut(idx).ok_or_else(|| {
            PoolStateError::Archive(format!(
                "csr.pool_token_indices contains out-of-bounds TokenId({}) >= {num_tokens}",
                tok.0
            ))
        })?;
        *deg = deg.checked_add(1).ok_or(PoolStateError::CapacityExceeded)?;
    }
    if !csr.token_pool_indices.is_empty() {
        let mut max_pid: u32 = 0;
        for &pid in &csr.token_pool_indices {
            max_pid = max_pid.max(pid.0);
        }
        if max_pid >= csr.num_pools {
            return Err(PoolStateError::Archive(format!(
                "csr.token_pool_indices contains out-of-bounds PoolId({max_pid}) >= {}",
                csr.num_pools
            )));
        }
    }
    for (t_idx, &expected_deg) in token_degrees.iter().enumerate() {
        let start = csr.token_offsets.get(t_idx).copied().unwrap_or(0);
        let end = csr
            .token_offsets
            .get(t_idx.saturating_add(1))
            .copied()
            .unwrap_or(0);
        if end.saturating_sub(start) != expected_deg {
            return Err(PoolStateError::Archive(format!(
                "CSR degree mismatch for TokenId({t_idx}): token_offsets span {} != pool incidences {expected_deg}",
                end.saturating_sub(start)
            )));
        }
    }
    Ok(())
}

fn check_optional_col_len(len: usize, expected: usize, label: &str) -> Result<(), PoolStateError> {
    if len != 0 && len != expected {
        return Err(PoolStateError::Archive(format!(
            "{label} column length {len} must be 0 or {expected}"
        )));
    }
    Ok(())
}

fn check_optional_table_col_len(
    len: usize,
    expected: usize,
    table: &str,
    field: &str,
) -> Result<(), PoolStateError> {
    if len != 0 && len != expected {
        return Err(PoolStateError::Archive(format!(
            "{table}.{field} column length {len} must be 0 or {expected}"
        )));
    }
    Ok(())
}

fn check_archived_optional_table_col_len(
    len: usize,
    expected: usize,
    table: &str,
    field: &str,
) -> Result<(), PoolStateError> {
    if len != 0 && len != expected {
        return Err(PoolStateError::Archive(format!(
            "archived {table}.{field} column length {len} must be 0 or {expected}"
        )));
    }
    Ok(())
}

fn validate_protocol_fees(
    len_01: usize,
    len_10: usize,
    rows: usize,
    name: &str,
    fees: impl Iterator<Item = u32>,
) -> Result<(), PoolStateError> {
    check_optional_table_col_len(len_01, rows, name, "protocol_fee_01_ppm")?;
    check_optional_table_col_len(len_10, rows, name, "protocol_fee_10_ppm")?;
    for fee in fees {
        if fee >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "{name} protocol fee {fee} >= {PPM_DENOMINATOR}"
            )));
        }
    }
    Ok(())
}

fn validate_clmm_soa(clmm: &ClmmSoA, kind: PoolKindTag, name: &str) -> Result<(), PoolStateError> {
    let n = clmm.pool_ids.len();
    if clmm.addresses.len() != n
        || clmm.sqrt_price_x96.len() != n
        || clmm.tick.len() != n
        || clmm.liquidity.len() != n
        || clmm.fee_ppm.len() != n
        || clmm.tick_spacing.len() != n
        || clmm.tick_page_range.len() != n
        || clmm.hydrated_word_bounds.len() != n
    {
        return Err(PoolStateError::Archive(format!(
            "{name} SoA column length mismatch"
        )));
    }

    for (field, len) in [
        ("pool_key_id", clmm.pool_key_id.len()),
        ("ambient_pool_idx", clmm.ambient_pool_idx.len()),
        ("ambient_query", clmm.ambient_query.len()),
        ("ekubo_fee_q64", clmm.ekubo_fee_q64.len()),
        ("ekubo_extension", clmm.ekubo_extension.len()),
        ("pancake_infinity_key", clmm.pancake_infinity_key.len()),
        ("protocol_take", clmm.protocol_take.len()),
        ("flavor", clmm.flavor.len()),
        ("fee_otz_ppm", clmm.fee_otz_ppm.len()),
        ("ambient_liq", clmm.ambient_liq.len()),
        ("tick_spacing_ext", clmm.tick_spacing_ext.len()),
    ] {
        check_optional_table_col_len(len, n, name, field)?;
    }
    validate_protocol_fees(
        clmm.protocol_fee_01_ppm.len(),
        clmm.protocol_fee_10_ppm.len(),
        n,
        name,
        clmm.protocol_fee_01_ppm
            .iter()
            .chain(clmm.protocol_fee_10_ppm.iter())
            .copied(),
    )?;
    for &fee in &clmm.fee_otz_ppm {
        if fee >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "{name} fee_otz_ppm {fee} >= {PPM_DENOMINATOR}"
            )));
        }
    }
    clmm.fee_caps().check(kind)?;
    for &cov in &clmm.hydrated_word_bounds {
        if let TickWordCoverage::InclusiveWords(min_word, max_word) = cov
            && min_word > max_word
        {
            return Err(PoolStateError::Archive(format!(
                "{name} hydrated_word_bounds invalid: min_word {min_word} > max_word {max_word}"
            )));
        }
    }
    if clmm.ticks.tick_idx.len() != clmm.ticks.liquidity_net.len()
        || clmm.ticks.tick_idx.len() != clmm.ticks.liquidity_gross.len()
    {
        return Err(PoolStateError::Archive(format!(
            "{name} TickPageStore length mismatch"
        )));
    }
    for &gross in &clmm.ticks.liquidity_gross {
        if gross == 0 {
            return Err(PoolStateError::Archive(format!(
                "{name} TickPageStore contains uninitialized tick with liquidity_gross == 0"
            )));
        }
    }
    for &range in &clmm.tick_page_range {
        let (start, end) = validate_range(range, clmm.ticks.tick_idx.len(), name)?;
        if let Some(slice) = clmm.ticks.tick_idx.get(start..end) {
            for pair in slice.windows(2) {
                if let (Some(&a), Some(&b)) = (pair.first(), pair.get(1))
                    && a >= b
                {
                    return Err(PoolStateError::Archive(format!(
                        "{name} tick page is not strictly ascending: {a} >= {b}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_owned_soa_tables(snap: &PoolSnapshot) -> Result<(), PoolStateError> {
    let v2 = &snap.uni_v2;
    let v2_len = v2.pool_ids.len();
    if v2.addresses.len() != v2_len
        || v2.reserve0.len() != v2_len
        || v2.reserve1.len() != v2_len
        || v2.fee_bps.len() != v2_len
        || v2.gas_overhead.len() != v2_len
    {
        return Err(PoolStateError::Archive(
            "uni_v2 SoA column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(v2.fee_ppm_01.len(), v2_len, "uni_v2.fee_ppm_01")?;
    check_optional_col_len(v2.fee_ppm_10.len(), v2_len, "uni_v2.fee_ppm_10")?;
    check_optional_col_len(v2.flavor.len(), v2_len, "uni_v2.flavor")?;
    check_optional_col_len(
        v2.twamm_virtual_offset0.len(),
        v2_len,
        "uni_v2.twamm_virtual_offset0",
    )?;
    check_optional_col_len(
        v2.twamm_virtual_offset1.len(),
        v2_len,
        "uni_v2.twamm_virtual_offset1",
    )?;
    for &fee in v2.fee_ppm_01.iter().chain(v2.fee_ppm_10.iter()) {
        if fee >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "uni_v2 fee_ppm {fee} >= {PPM_DENOMINATOR}"
            )));
        }
    }

    let av2 = &snap.aero_v2;
    let av2_len = av2.pool_ids.len();
    if av2.addresses.len() != av2_len
        || av2.curve_kind.len() != av2_len
        || av2.reserve0.len() != av2_len
        || av2.reserve1.len() != av2_len
        || av2.dec0_scale.len() != av2_len
        || av2.dec1_scale.len() != av2_len
        || av2.fee_ppm.len() != av2_len
    {
        return Err(PoolStateError::Archive(
            "aero_v2 SoA column length mismatch".to_owned(),
        ));
    }
    av2.fee_caps().check(PoolKindTag::AeroV2)?;

    validate_clmm_soa(&snap.uni_v3, PoolKindTag::UniV3, "uni_v3")?;
    validate_clmm_soa(&snap.aero_cl, PoolKindTag::AeroCl, "aero_cl")?;
    validate_clmm_soa(&snap.uni_v4.clmm, PoolKindTag::UniV4, "uni_v4.clmm")?;
    let v4_len = snap.uni_v4.clmm.pool_ids.len();
    if snap.uni_v4.pool_keys.len() != v4_len || snap.uni_v4.hook_policy.len() != v4_len {
        return Err(PoolStateError::Archive(
            "uni_v4 SoA column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(
        snap.uni_v4.singleton_variant.len(),
        v4_len,
        "uni_v4.singleton_variant",
    )?;
    check_optional_col_len(
        snap.uni_v4.dynamic_lp_fee_ppm.len(),
        v4_len,
        "uni_v4.dynamic_lp_fee_ppm",
    )?;
    check_optional_col_len(snap.uni_v4.fee_cap_ppm.len(), v4_len, "uni_v4.fee_cap_ppm")?;
    for &fee in &snap.uni_v4.dynamic_lp_fee_ppm {
        if fee >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "uni_v4 dynamic_lp_fee_ppm {fee} >= {PPM_DENOMINATOR}"
            )));
        }
    }
    validate_protocol_fees(
        snap.uni_v4.protocol_fee_01_ppm.len(),
        snap.uni_v4.protocol_fee_10_ppm.len(),
        v4_len,
        "uni_v4",
        snap.uni_v4
            .protocol_fee_01_ppm
            .iter()
            .chain(snap.uni_v4.protocol_fee_10_ppm.iter())
            .copied(),
    )?;
    if snap.uni_v4.dynamic_lp_fee_ppm.is_empty() {
        for &cap in &snap.uni_v4.fee_cap_ppm {
            if cap >= PPM_DENOMINATOR {
                return Err(PoolStateError::Archive(format!(
                    "uni_v4 fee_cap_ppm {cap} >= {PPM_DENOMINATOR}"
                )));
            }
        }
    } else {
        FeeCaps::new(&snap.uni_v4.dynamic_lp_fee_ppm, &snap.uni_v4.fee_cap_ppm)
            .check(PoolKindTag::UniV4)?;
    }

    validate_owned_multi_coin_and_vault_tables(snap)?;
    validate_owned_extended_curve_tables(snap)
}

#[expect(
    clippy::too_many_lines,
    reason = "validates owned CurveNg, Balancer, Pendle, and ERC-4626 SoA columns and optional extensions"
)]
fn validate_owned_multi_coin_and_vault_tables(snap: &PoolSnapshot) -> Result<(), PoolStateError> {
    let curve = &snap.curve_ng;
    let curve_len = curve.pool_ids.len();
    if curve.addresses.len() != curve_len
        || curve.coin_range.len() != curve_len
        || curve.initial_a.len() != curve_len
        || curve.future_a.len() != curve_len
        || curve.initial_a_time.len() != curve_len
        || curve.future_a_time.len() != curve_len
        || curve.fee.len() != curve_len
        || curve.offpeg_fee_multiplier.len() != curve_len
        || curve.admin_fee.len() != curve_len
        || curve.balances.len() != curve.stored_rates.len()
    {
        return Err(PoolStateError::Archive(
            "curve_ng SoA column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(curve.flavor.len(), curve_len, "curve_ng.flavor")?;
    check_optional_col_len(
        curve.lp_total_supply.len(),
        curve_len,
        "curve_ng.lp_total_supply",
    )?;
    check_optional_col_len(curve.a_precision.len(), curve_len, "curve_ng.a_precision")?;
    check_optional_col_len(curve.base_pool_id.len(), curve_len, "curve_ng.base_pool_id")?;
    check_optional_col_len(
        curve.base_virtual_price.len(),
        curve_len,
        "curve_ng.base_virtual_price",
    )?;
    for &prec in &curve.a_precision {
        if prec == 0 {
            return Err(PoolStateError::Archive(
                "curve_ng a_precision must be > 0".to_owned(),
            ));
        }
    }
    for &base_id in &curve.base_pool_id {
        if base_id != NO_LINKED_POOL && base_id >= snap.csr.num_pools {
            return Err(PoolStateError::Archive(format!(
                "curve_ng base_pool_id {base_id} >= num_pools {}",
                snap.csr.num_pools
            )));
        }
    }
    for &range in &curve.coin_range {
        let _ = validate_range(range, curve.balances.len(), "curve_ng.coin_range")?;
    }

    let balancer = &snap.balancer;
    let bal_len = balancer.pool_ids.len();
    if balancer.addresses.len() != bal_len
        || balancer.token_range.len() != bal_len
        || balancer.swap_fee_wad.len() != bal_len
        || balancer.amplification.len() != bal_len
        || balancer.balances.len() != balancer.scaling_factors.len()
    {
        return Err(PoolStateError::Archive(
            "balancer SoA column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(
        balancer.weights_wad.len(),
        balancer.balances.len(),
        "balancer.weights_wad",
    )?;
    if balancer.weights_wad.is_empty()
        && (0..bal_len).any(|row| {
            matches!(
                balancer.flavor_at(row),
                Some(crate::soa::BalancerFlavor::Weighted | crate::soa::BalancerFlavor::CowBPool)
            )
        })
    {
        return Err(PoolStateError::Archive(
            "Balancer weighted row missing weights".to_owned(),
        ));
    }
    check_optional_col_len(balancer.flavor.len(), bal_len, "balancer.flavor")?;
    check_optional_col_len(
        balancer.vault_version.len(),
        bal_len,
        "balancer.vault_version",
    )?;
    check_optional_col_len(balancer.v2_pool_id.len(), bal_len, "balancer.v2_pool_id")?;
    check_optional_col_len(
        balancer.amp_precision.len(),
        bal_len,
        "balancer.amp_precision",
    )?;
    check_optional_col_len(
        balancer.max_surge_fee_wad.len(),
        bal_len,
        "balancer.max_surge_fee_wad",
    )?;
    check_optional_col_len(
        balancer.surge_threshold_wad.len(),
        bal_len,
        "balancer.surge_threshold_wad",
    )?;
    check_optional_col_len(
        balancer.virtual_balance_0.len(),
        bal_len,
        "balancer.virtual_balance_0",
    )?;
    check_optional_col_len(
        balancer.virtual_balance_1.len(),
        bal_len,
        "balancer.virtual_balance_1",
    )?;
    for &ver in &balancer.vault_version {
        if ver != 2 && ver != 3 {
            return Err(PoolStateError::Archive(format!(
                "balancer vault_version {ver} must be 2 or 3"
            )));
        }
    }
    for &prec in &balancer.amp_precision {
        if prec == 0 {
            return Err(PoolStateError::Archive(
                "balancer amp_precision must be > 0".to_owned(),
            ));
        }
    }
    for &fee in &balancer.max_surge_fee_wad {
        if fee >= WAD_FEE_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "balancer max_surge_fee_wad {fee} >= {WAD_FEE_DENOMINATOR}"
            )));
        }
    }
    for &thr in &balancer.surge_threshold_wad {
        if thr > WAD_FEE_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "balancer surge_threshold_wad {thr} > {WAD_FEE_DENOMINATOR}"
            )));
        }
    }
    for &range in &balancer.token_range {
        let _ = validate_range(range, balancer.balances.len(), "balancer.token_range")?;
    }

    let pendle = &snap.pendle;
    let pendle_len = pendle.pool_ids.len();
    if pendle.addresses.len() != pendle_len
        || pendle.total_pt.len() != pendle_len
        || pendle.total_sy.len() != pendle_len
        || pendle.total_lp.len() != pendle_len
        || pendle.expiry.len() != pendle_len
        || pendle.scalar_root.len() != pendle_len
        || pendle.initial_anchor.len() != pendle_len
        || pendle.ln_fee_rate_root.len() != pendle_len
        || pendle.reserve_fee_percent.len() != pendle_len
        || pendle.last_ln_implied_rate.len() != pendle_len
        || pendle.py_index_stored.len() != pendle_len
        || pendle.py_index_last_updated.len() != pendle_len
    {
        return Err(PoolStateError::Archive(
            "pendle SoA column length mismatch".to_owned(),
        ));
    }
    for &pct in &pendle.reserve_fee_percent {
        if pct > 100 {
            return Err(PoolStateError::Archive(format!(
                "pendle reserve_fee_percent {pct} exceeds 100"
            )));
        }
    }

    let erc4626 = &snap.erc4626;
    let erc_len = erc4626.pool_ids.len();
    if erc4626.vault_addresses.len() != erc_len
        || erc4626.asset_token.len() != erc_len
        || erc4626.share_token.len() != erc_len
        || erc4626.total_assets.len() != erc_len
        || erc4626.total_supply.len() != erc_len
        || erc4626.max_deposit.len() != erc_len
        || erc4626.max_redeem.len() != erc_len
        || erc4626.entry_fee_bps.len() != erc_len
        || erc4626.exit_fee_bps.len() != erc_len
        || erc4626.pause_state.len() != erc_len
    {
        return Err(PoolStateError::Archive(
            "erc4626 SoA column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(erc4626.mode.len(), erc_len, "erc4626.mode")?;
    check_optional_col_len(
        erc4626.linked_pool_id.len(),
        erc_len,
        "erc4626.linked_pool_id",
    )?;
    check_optional_col_len(erc4626.booster_pid.len(), erc_len, "erc4626.booster_pid")?;
    for &linked in &erc4626.linked_pool_id {
        if linked != NO_LINKED_POOL && linked >= snap.csr.num_pools {
            return Err(PoolStateError::Archive(format!(
                "erc4626 linked_pool_id {linked} >= num_pools {}",
                snap.csr.num_pools
            )));
        }
    }
    for &tok in erc4626.asset_token.iter().chain(erc4626.share_token.iter()) {
        if tok.0 >= snap.csr.num_tokens {
            return Err(PoolStateError::Archive(format!(
                "erc4626 token reference TokenId({}) >= num_tokens {}",
                tok.0, snap.csr.num_tokens
            )));
        }
    }
    Ok(())
}

fn validate_owned_extended_curve_tables(snap: &PoolSnapshot) -> Result<(), PoolStateError> {
    validate_owned_curve_crypto(&snap.curve_crypto)?;
    validate_owned_gyro(&snap.gyro)?;
    validate_owned_discrete_bin(&snap.discrete_bin)?;
    validate_owned_proactive_pmm(&snap.proactive_pmm)?;
    validate_owned_shifted_cp(&snap.shifted_cp)
}

fn validate_owned_curve_crypto(cc: &CurveCryptoSoA) -> Result<(), PoolStateError> {
    let n = cc.pool_ids.len();
    if cc.addresses.len() != n
        || cc.token_count.len() != n
        || cc.coin_range.len() != n
        || cc.a.len() != n
        || cc.gamma.len() != n
        || cc.d.len() != n
        || cc.mid_fee.len() != n
        || cc.out_fee.len() != n
        || cc.fee_gamma.len() != n
        || cc.admin_fee.len() != n
        || cc.balances.len() != cc.price_scale.len()
        || cc.balances.len() != cc.precisions.len()
    {
        return Err(PoolStateError::Archive(
            "curve_crypto SoA column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(
        cc.future_a_gamma_time.len(),
        n,
        "curve_crypto.future_a_gamma_time",
    )?;
    for (row, (&cnt, &range)) in cc.token_count.iter().zip(cc.coin_range.iter()).enumerate() {
        if cnt != 2 && cnt != 3 {
            return Err(PoolStateError::Archive(format!(
                "curve_crypto row {row} token_count {cnt} must be 2 or 3"
            )));
        }
        if range.len != u32::from(cnt) {
            return Err(PoolStateError::Archive(format!(
                "curve_crypto row {row} coin_range len {} != token_count {cnt}",
                range.len
            )));
        }
        let _ = validate_range(range, cc.balances.len(), "curve_crypto.coin_range")?;
    }
    for &fee in cc.mid_fee.iter().chain(cc.out_fee.iter()) {
        if fee >= CURVE_FEE_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "curve_crypto fee {fee} >= {CURVE_FEE_DENOMINATOR}"
            )));
        }
    }
    Ok(())
}

fn validate_owned_gyro(gyro: &GyroSoA) -> Result<(), PoolStateError> {
    let n = gyro.pool_ids.len();
    if gyro.addresses.len() != n
        || gyro.flavor.len() != n
        || gyro.token_range.len() != n
        || gyro.swap_fee_wad.len() != n
        || gyro.vault_version.len() != n
        || gyro.v2_pool_id.len() != n
        || gyro.c.len() != n
        || gyro.s.len() != n
        || gyro.alpha.len() != n
        || gyro.beta.len() != n
        || gyro.lambda.len() != n
        || gyro.tau_alpha_x.len() != n
        || gyro.tau_alpha_y.len() != n
        || gyro.tau_beta_x.len() != n
        || gyro.tau_beta_y.len() != n
        || gyro.u.len() != n
        || gyro.v.len() != n
        || gyro.w.len() != n
        || gyro.z.len() != n
        || gyro.d_sq.len() != n
        || gyro.balances.len() != gyro.scaling_factors.len()
    {
        return Err(PoolStateError::Archive(
            "gyro SoA column length mismatch".to_owned(),
        ));
    }
    for (row, (&flavor, &range)) in gyro.flavor.iter().zip(gyro.token_range.iter()).enumerate() {
        let expected = flavor.expected_token_count();
        if range.len != expected {
            return Err(PoolStateError::Archive(format!(
                "gyro row {row} ({flavor:?}) token_range len {} != expected {expected}",
                range.len
            )));
        }
        let _ = validate_range(range, gyro.balances.len(), "gyro.token_range")?;
    }
    for &ver in &gyro.vault_version {
        if ver != 2 && ver != 3 {
            return Err(PoolStateError::Archive(format!(
                "gyro vault_version {ver} must be 2 or 3"
            )));
        }
    }
    for &fee in &gyro.swap_fee_wad {
        if fee >= WAD_FEE_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "gyro swap_fee_wad {fee} >= {WAD_FEE_DENOMINATOR}"
            )));
        }
    }
    Ok(())
}

fn validate_owned_discrete_bin(db: &DiscreteBinSoA) -> Result<(), PoolStateError> {
    let n = db.pool_ids.len();
    if db.addresses.len() != n
        || db.pool_key_id.len() != n
        || db.flavor.len() != n
        || db.active_id.len() != n
        || db.bin_step.len() != n
        || db.base_factor.len() != n
        || db.var_fee_ctl.len() != n
        || db.vol_accum.len() != n
        || db.fee_a_in_ppm.len() != n
        || db.fee_b_in_ppm.len() != n
        || db.bin_page_range.len() != n
    {
        return Err(PoolStateError::Archive(
            "discrete_bin SoA column length mismatch".to_owned(),
        ));
    }

    check_optional_col_len(db.filter_period.len(), n, "discrete_bin.filter_period")?;
    check_optional_col_len(db.decay_period.len(), n, "discrete_bin.decay_period")?;
    check_optional_col_len(
        db.reduction_factor.len(),
        n,
        "discrete_bin.reduction_factor",
    )?;
    check_optional_col_len(
        db.time_of_last_update.len(),
        n,
        "discrete_bin.time_of_last_update",
    )?;
    check_optional_col_len(db.id_reference.len(), n, "discrete_bin.id_reference")?;
    check_optional_col_len(
        db.pancake_infinity_key.len(),
        n,
        "discrete_bin.pancake_infinity_key",
    )?;
    check_optional_col_len(
        db.volatility_reference.len(),
        n,
        "discrete_bin.volatility_reference",
    )?;
    check_optional_col_len(
        db.max_volatility_accumulator.len(),
        n,
        "discrete_bin.max_volatility_accumulator",
    )?;
    validate_protocol_fees(
        db.protocol_fee_01_ppm.len(),
        db.protocol_fee_10_ppm.len(),
        n,
        "discrete_bin",
        db.protocol_fee_01_ppm
            .iter()
            .chain(db.protocol_fee_10_ppm.iter())
            .copied(),
    )?;
    check_optional_col_len(
        db.protocol_share_bps.len(),
        n,
        "discrete_bin.protocol_share_bps",
    )?;
    if db
        .protocol_share_bps
        .iter()
        .copied()
        .any(|share| share > 10_000)
    {
        return Err(PoolStateError::Archive(
            "invalid discrete-bin protocol share".to_owned(),
        ));
    }
    if db.bins.bin_id.len() != db.bins.reserve_x.len()
        || db.bins.bin_id.len() != db.bins.reserve_y.len()
    {
        return Err(PoolStateError::Archive(
            "discrete_bin BinPageStore length mismatch".to_owned(),
        ));
    }
    for &fee in db.fee_a_in_ppm.iter().chain(db.fee_b_in_ppm.iter()) {
        if fee >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "discrete_bin fee {fee} >= {PPM_DENOMINATOR}"
            )));
        }
    }
    for &range in &db.bin_page_range {
        let (start, end) = validate_range(range, db.bins.bin_id.len(), "discrete_bin.bins")?;
        if let Some(slice) = db.bins.bin_id.get(start..end) {
            for pair in slice.windows(2) {
                if let (Some(&a), Some(&b)) = (pair.first(), pair.get(1))
                    && a >= b
                {
                    return Err(PoolStateError::Archive(format!(
                        "discrete_bin page bin_id is not strictly ascending: {a} >= {b}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_owned_proactive_pmm(pmm: &ProactivePmmSoA) -> Result<(), PoolStateError> {
    let n = pmm.pool_ids.len();
    if pmm.addresses.len() != n
        || pmm.flavor.len() != n
        || pmm.reserve0.len() != n
        || pmm.reserve1.len() != n
        || pmm.guide_price_e18.len() != n
        || pmm.k_e18.len() != n
        || pmm.b0.len() != n
        || pmm.q0.len() != n
        || pmm.r_state.len() != n
        || pmm.lp_fee_e18.len() != n
        || pmm.mt_fee_e18.len() != n
        || pmm.spread_e18.len() != n
        || pmm.coeff_e18.len() != n
        || pmm.max_gamma_e18.len() != n
    {
        return Err(PoolStateError::Archive(
            "proactive_pmm SoA column length mismatch".to_owned(),
        ));
    }

    check_optional_col_len(
        pmm.oracle_decimals.len(),
        n,
        "proactive_pmm.oracle_decimals",
    )?;
    check_optional_col_len(pmm.fee_rate_e5.len(), n, "proactive_pmm.fee_rate_e5")?;
    check_optional_col_len(
        pmm.max_notional_swap.len(),
        n,
        "proactive_pmm.max_notional_swap",
    )?;
    check_optional_col_len(
        pmm.woofi_second_base.len(),
        n,
        "proactive_pmm.woofi_second_base",
    )?;
    for &r in &pmm.r_state {
        if r > 2 {
            return Err(PoolStateError::Archive(format!(
                "proactive_pmm r_state {r} must be <= 2"
            )));
        }
    }
    for (&lp, &mt) in pmm.lp_fee_e18.iter().zip(pmm.mt_fee_e18.iter()) {
        if lp.saturating_add(mt) >= WAD_FEE_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "proactive_pmm combined fee ({lp} + {mt}) >= {WAD_FEE_DENOMINATOR}"
            )));
        }
    }
    Ok(())
}

fn validate_owned_shifted_cp(scp: &ShiftedCpSoA) -> Result<(), PoolStateError> {
    let n = scp.pool_ids.len();
    if scp.addresses.len() != n
        || scp.flavor.len() != n
        || scp.real_r0.len() != n
        || scp.real_r1.len() != n
        || scp.virtual_r0.len() != n
        || scp.virtual_r1.len() != n
        || scp.fee_ppm_01.len() != n
        || scp.fee_ppm_10.len() != n
    {
        return Err(PoolStateError::Archive(
            "shifted_cp SoA column length mismatch".to_owned(),
        ));
    }

    check_optional_col_len(scp.carbon_orders.len(), n, "shifted_cp.carbon_orders")?;
    check_optional_col_len(
        scp.smardex_fictitious.len(),
        n,
        "shifted_cp.smardex_fictitious",
    )?;
    check_optional_col_len(scp.fluid_curves.len(), n, "shifted_cp.fluid_curves")?;
    check_optional_col_len(scp.strategy_id.len(), n, "shifted_cp.strategy_id")?;
    check_optional_col_len(
        scp.carbon_strategy_id.len(),
        n,
        "shifted_cp.carbon_strategy_id",
    )?;
    check_optional_col_len(scp.max_out_0.len(), n, "shifted_cp.max_out_0")?;
    check_optional_col_len(scp.max_out_1.len(), n, "shifted_cp.max_out_1")?;
    for &fee in scp.fee_ppm_01.iter().chain(scp.fee_ppm_10.iter()) {
        if fee >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "shifted_cp fee {fee} >= {PPM_DENOMINATOR}"
            )));
        }
    }
    Ok(())
}

fn validate_bitmap_bounds(
    bm: &RoaringBitmap,
    num_pools: u32,
    name: &str,
) -> Result<(), PoolStateError> {
    if let Some(max_id) = bm.max()
        && max_id >= num_pools
    {
        return Err(PoolStateError::Archive(format!(
            "bitmap '{name}' contains out-of-bounds PoolId({max_id}) >= num_pools {num_pools}"
        )));
    }
    Ok(())
}

fn validate_owned_locators_and_bitmaps(snap: &PoolSnapshot) -> Result<(), PoolStateError> {
    let tables: [&[PoolId]; PoolKindTag::COUNT] = core::array::from_fn(|i| {
        PoolKindTag::ALL
            .get(i)
            .map_or(&[][..], |&tag| snap.soa_pool_ids(tag))
    });
    let mut total_soa_rows: usize = 0;
    for ids in tables {
        total_soa_rows = total_soa_rows
            .checked_add(ids.len())
            .ok_or(PoolStateError::CapacityExceeded)?;
    }
    let num_pools_us =
        usize::try_from(snap.csr.num_pools).map_err(|_| PoolStateError::CapacityExceeded)?;
    if total_soa_rows != num_pools_us {
        return Err(PoolStateError::Archive(format!(
            "total SoA rows {total_soa_rows} != csr.num_pools {num_pools_us}"
        )));
    }

    for (pool_idx, loc) in snap.csr.pool_locator.iter().enumerate() {
        let expected_pid =
            PoolId(u32::try_from(pool_idx).map_err(|_| PoolStateError::CapacityExceeded)?);
        let row = usize::try_from(loc.row_index).map_err(|_| PoolStateError::CapacityExceeded)?;
        let ids = tables.get(loc.protocol_tag.index()).copied().unwrap_or(&[]);
        let Some(&stored_pid) = ids.get(row) else {
            return Err(PoolStateError::Archive(format!(
                "pool_locator[{pool_idx}] row_index {row} out of bounds for {:?} (len {})",
                loc.protocol_tag,
                ids.len()
            )));
        };
        if stored_pid != expected_pid {
            return Err(PoolStateError::Archive(format!(
                "pool_locator[{pool_idx}] points to {:?}[{row}] with PoolId({}) != PoolId({pool_idx})",
                loc.protocol_tag, stored_pid.0
            )));
        }
    }

    validate_bitmap_bounds(
        &snap.bitmaps.active_pools,
        snap.csr.num_pools,
        "active_pools",
    )?;
    validate_bitmap_bounds(
        &snap.bitmaps.hook_safe_pools,
        snap.csr.num_pools,
        "hook_safe_pools",
    )?;
    validate_bitmap_bounds(
        &snap.bitmaps.liquid_tier_pools,
        snap.csr.num_pools,
        "liquid_tier_pools",
    )?;
    validate_bitmap_bounds(
        &snap.bitmaps.touching_hubs,
        snap.csr.num_pools,
        "touching_hubs",
    )?;
    for tag in PoolKindTag::ALL {
        if let Some(bm) = snap.bitmaps.by_protocol.get(tag.index()) {
            validate_bitmap_bounds(bm, snap.csr.num_pools, "by_protocol")?;
            let expected = u64::try_from(tables.get(tag.index()).map_or(0, |ids| ids.len()))
                .map_err(|_| PoolStateError::CapacityExceeded)?;
            if bm.len() != expected {
                return Err(PoolStateError::Archive(format!(
                    "by_protocol[{tag:?}] cardinality {} != SoA row count {expected}",
                    bm.len()
                )));
            }
            // Fast path: if this single protocol owns all `num_pools` rows, Loop 1 already
            // proved every locator targets this table (all other tables are empty), and
            // `validate_bitmap_bounds` + `bm.len() == num_pools` prove `bm == 0..num_pools`.
            if expected == 0 || expected == u64::from(snap.csr.num_pools) {
                continue;
            }
            for pid in bm {
                let idx = usize::try_from(pid).map_err(|_| PoolStateError::CapacityExceeded)?;
                let Some(loc) = snap.csr.pool_locator.get(idx) else {
                    return Err(PoolStateError::Archive(format!(
                        "by_protocol[{tag:?}] contains invalid PoolId({pid})"
                    )));
                };
                if loc.protocol_tag != tag {
                    return Err(PoolStateError::Archive(format!(
                        "by_protocol[{tag:?}] contains PoolId({pid}) whose locator has {:?}",
                        loc.protocol_tag
                    )));
                }
            }
        }
    }
    validate_curve_base_pool_acyclic(snap.curve_ng.base_pool_id.len(), |row| {
        let base_id = snap.curve_ng.base_pool_id.get(row).copied()?;
        if base_id == NO_LINKED_POOL {
            return None;
        }
        let idx = usize::try_from(base_id).ok()?;
        let loc = snap.csr.pool_locator.get(idx)?;
        if loc.protocol_tag != PoolKindTag::CurveNg {
            return None;
        }
        usize::try_from(loc.row_index).ok()
    })?;
    Ok(())
}

const CURVE_ACYCLIC_UNVISITED: u8 = 0;
const CURVE_ACYCLIC_VISITING: u8 = 1;
const CURVE_ACYCLIC_VERIFIED: u8 = 2;
const CURVE_ACYCLIC_STACK_LIMIT: usize = 256;

fn validate_curve_base_pool_acyclic(
    row_count: usize,
    next_row: impl Fn(usize) -> Option<usize>,
) -> Result<(), PoolStateError> {
    if row_count == 0 {
        return Ok(());
    }
    let mut stack_buf = [CURVE_ACYCLIC_UNVISITED; CURVE_ACYCLIC_STACK_LIMIT];
    let mut heap_buf = Vec::new();
    let states: &mut [u8] = stack_buf.get_mut(..row_count).map_or_else(
        || {
            heap_buf.resize(row_count, CURVE_ACYCLIC_UNVISITED);
            heap_buf.as_mut_slice()
        },
        |slice| slice,
    );

    for start_row in 0..row_count {
        if states
            .get(start_row)
            .copied()
            .unwrap_or(CURVE_ACYCLIC_VERIFIED)
            != CURVE_ACYCLIC_UNVISITED
        {
            continue;
        }
        let Some(first) = next_row(start_row) else {
            if let Some(slot) = states.get_mut(start_row) {
                *slot = CURVE_ACYCLIC_VERIFIED;
            }
            continue;
        };
        if first == start_row {
            return Err(PoolStateError::Archive(format!(
                "curve_ng row {start_row} base_pool_id references itself"
            )));
        }
        if let Some(slot) = states.get_mut(start_row) {
            *slot = CURVE_ACYCLIC_VISITING;
        }
        let mut cur = first;
        while let Some(&cur_state) = states.get(cur) {
            match cur_state {
                CURVE_ACYCLIC_VERIFIED => break,
                CURVE_ACYCLIC_VISITING => {
                    return Err(PoolStateError::Archive(format!(
                        "curve_ng base_pool_id cycle detected starting at row {start_row}"
                    )));
                }
                _ => {
                    if let Some(slot) = states.get_mut(cur) {
                        *slot = CURVE_ACYCLIC_VISITING;
                    }
                    let Some(next) = next_row(cur) else {
                        break;
                    };
                    cur = next;
                }
            }
        }
        let mut mark = start_row;
        while let Some(slot) = states.get_mut(mark) {
            if *slot != CURVE_ACYCLIC_VISITING {
                break;
            }
            *slot = CURVE_ACYCLIC_VERIFIED;
            let Some(next) = next_row(mark) else {
                break;
            };
            mark = next;
        }
    }
    Ok(())
}

const fn archived_tag_to_native(tag: &ArchivedPoolKindTag) -> PoolKindTag {
    match tag {
        ArchivedPoolKindTag::UniV2 => PoolKindTag::UniV2,
        ArchivedPoolKindTag::AeroV2 => PoolKindTag::AeroV2,
        ArchivedPoolKindTag::UniV3 => PoolKindTag::UniV3,
        ArchivedPoolKindTag::AeroCl => PoolKindTag::AeroCl,
        ArchivedPoolKindTag::UniV4 => PoolKindTag::UniV4,
        ArchivedPoolKindTag::CurveNg => PoolKindTag::CurveNg,
        ArchivedPoolKindTag::Balancer => PoolKindTag::Balancer,
        ArchivedPoolKindTag::Pendle => PoolKindTag::Pendle,
        ArchivedPoolKindTag::Erc4626 => PoolKindTag::Erc4626,
        ArchivedPoolKindTag::CurveCrypto => PoolKindTag::CurveCrypto,
        ArchivedPoolKindTag::GyroElliptic => PoolKindTag::GyroElliptic,
        ArchivedPoolKindTag::DiscreteBin => PoolKindTag::DiscreteBin,
        ArchivedPoolKindTag::ProactivePmm => PoolKindTag::ProactivePmm,
        ArchivedPoolKindTag::ShiftedCp => PoolKindTag::ShiftedCp,
    }
}

const fn archived_gyro_flavor_to_native(flavor: &ArchivedGyroFlavor) -> GyroFlavor {
    match flavor {
        ArchivedGyroFlavor::Gyro2 => GyroFlavor::Gyro2,
        ArchivedGyroFlavor::Gyro3 => GyroFlavor::Gyro3,
        ArchivedGyroFlavor::GyroE => GyroFlavor::GyroE,
    }
}

fn validate_archived_venue_meta(
    archive: &ArchivedPoolSnapshotArchive,
) -> Result<(), PoolStateError> {
    let num_pools = usize::try_from(archive.csr.num_pools.to_native())
        .map_err(|_| PoolStateError::CapacityExceeded)?;
    check_optional_col_len(archive.venue_meta.len(), num_pools, "archived venue_meta")?;
    for (idx, meta) in archive.venue_meta.iter().enumerate() {
        if meta.protocol_id().is_none() {
            return Err(PoolStateError::Archive(format!(
                "archived venue_meta[{idx}] has invalid ProtocolId discriminant {}",
                meta.protocol_id
            )));
        }
        if meta.version().is_none() {
            return Err(PoolStateError::Archive(format!(
                "archived venue_meta[{idx}] has invalid ProtocolVersion discriminant {}",
                meta.version
            )));
        }
        if meta.wire_abi().is_none() {
            return Err(PoolStateError::Archive(format!(
                "archived venue_meta[{idx}] has invalid SwapWireAbi discriminant {}",
                meta.wire_abi
            )));
        }
    }
    Ok(())
}

fn validate_archived_clmm(
    clmm: &ArchivedClmmSoA,
    kind: PoolKindTag,
    name: &str,
) -> Result<(), PoolStateError> {
    let n = clmm.pool_ids.len();
    if clmm.addresses.len() != n
        || clmm.sqrt_price_x96.len() != n
        || clmm.tick.len() != n
        || clmm.liquidity.len() != n
        || clmm.fee_ppm.len() != n
        || clmm.tick_spacing.len() != n
        || clmm.tick_page_range.len() != n
        || clmm.hydrated_word_bounds.len() != n
    {
        return Err(PoolStateError::Archive(format!(
            "archived {name} SoA column length mismatch"
        )));
    }

    for (field, len) in [
        ("pool_key_id", clmm.pool_key_id.len()),
        ("ambient_pool_idx", clmm.ambient_pool_idx.len()),
        ("ambient_query", clmm.ambient_query.len()),
        ("ekubo_fee_q64", clmm.ekubo_fee_q64.len()),
        ("ekubo_extension", clmm.ekubo_extension.len()),
        ("pancake_infinity_key", clmm.pancake_infinity_key.len()),
        ("protocol_take", clmm.protocol_take.len()),
        ("flavor", clmm.flavor.len()),
        ("fee_otz_ppm", clmm.fee_otz_ppm.len()),
        ("ambient_liq", clmm.ambient_liq.len()),
        ("tick_spacing_ext", clmm.tick_spacing_ext.len()),
    ] {
        check_archived_optional_table_col_len(len, n, name, field)?;
    }
    validate_protocol_fees(
        clmm.protocol_fee_01_ppm.len(),
        clmm.protocol_fee_10_ppm.len(),
        n,
        name,
        clmm.protocol_fee_01_ppm
            .iter()
            .chain(clmm.protocol_fee_10_ppm.iter())
            .map(|fee| fee.to_native()),
    )?;
    for fee in clmm.fee_otz_ppm.iter() {
        if fee.to_native() >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "archived {name} fee_otz_ppm {} >= {PPM_DENOMINATOR}",
                fee.to_native()
            )));
        }
    }
    FeeCaps::check_columns(
        kind,
        clmm.fee_ppm.iter().map(|v| v.to_native()),
        clmm.fee_cap_ppm.iter().map(|v| v.to_native()),
    )?;
    for cov in clmm.hydrated_word_bounds.iter() {
        if let ArchivedTickWordCoverage::InclusiveWords(min_word, max_word) = cov
            && min_word.to_native() > max_word.to_native()
        {
            return Err(PoolStateError::Archive(format!(
                "archived {name} hydrated_word_bounds invalid: {} > {}",
                min_word.to_native(),
                max_word.to_native()
            )));
        }
    }
    if clmm.ticks.tick_idx.len() != clmm.ticks.liquidity_net.len()
        || clmm.ticks.tick_idx.len() != clmm.ticks.liquidity_gross.len()
    {
        return Err(PoolStateError::Archive(format!(
            "archived {name} TickPageStore length mismatch"
        )));
    }
    for gross in clmm.ticks.liquidity_gross.iter() {
        if gross.to_native() == 0 {
            return Err(PoolStateError::Archive(format!(
                "archived {name} TickPageStore contains uninitialized tick with liquidity_gross == 0"
            )));
        }
    }
    for range in clmm.tick_page_range.iter() {
        let (start, end) = validate_range(
            RangeU32 {
                start: range.start.to_native(),
                len: range.len.to_native(),
            },
            clmm.ticks.tick_idx.len(),
            name,
        )?;
        if let Some(slice) = clmm.ticks.tick_idx.get(start..end) {
            for pair in slice.windows(2) {
                if let (Some(a), Some(b)) = (pair.first(), pair.get(1))
                    && a.to_native() >= b.to_native()
                {
                    return Err(PoolStateError::Archive(format!(
                        "archived {name} tick page not strictly ascending"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_archived_csr(a: &ArchivedPoolSnapshotArchive) -> Result<(), PoolStateError> {
    let num_tokens_u32 = a.csr.num_tokens.to_native();
    let num_pools_u32 = a.csr.num_pools.to_native();
    let num_tokens =
        usize::try_from(num_tokens_u32).map_err(|_| PoolStateError::CapacityExceeded)?;
    let num_pools = usize::try_from(num_pools_u32).map_err(|_| PoolStateError::CapacityExceeded)?;

    if a.tokens.len() != num_tokens {
        return Err(PoolStateError::Archive(format!(
            "archived tokens length {} != csr.num_tokens {num_tokens}",
            a.tokens.len()
        )));
    }
    check_unique_addresses(
        a.tokens.as_slice(),
        |meta| meta.address.0,
        |_| "archived snapshot contains duplicate token address".to_owned(),
    )?;
    if a.csr.pool_locator.len() != num_pools {
        return Err(PoolStateError::Archive(format!(
            "archived pool_locator length {} != csr.num_pools {num_pools}",
            a.csr.pool_locator.len()
        )));
    }

    check_archived_offset_array(
        a.csr.token_offsets.as_slice(),
        num_tokens,
        a.csr.token_pool_indices.len(),
        "archived csr.token_offsets",
    )?;
    check_archived_offset_array(
        a.csr.pool_offsets.as_slice(),
        num_pools,
        a.csr.pool_token_indices.len(),
        "archived csr.pool_offsets",
    )?;
    if a.csr.token_pool_indices.len() != a.csr.pool_token_indices.len() {
        return Err(PoolStateError::Archive(
            "archived CSR incidence count mismatch".to_owned(),
        ));
    }

    let mut inline_degrees = [0u32; INLINE_TOKEN_DEGREE_CAP];
    let mut heap_degrees: Vec<u32> = Vec::new();
    let token_degrees: &mut [u32] = inline_degrees.get_mut(..num_tokens).unwrap_or_else(|| {
        heap_degrees.resize(num_tokens, 0);
        heap_degrees.as_mut_slice()
    });
    for tok in a.csr.pool_token_indices.iter() {
        let idx =
            usize::try_from(tok.0.to_native()).map_err(|_| PoolStateError::CapacityExceeded)?;
        let deg = token_degrees.get_mut(idx).ok_or_else(|| {
            PoolStateError::Archive(format!(
                "archived csr.pool_token_indices TokenId({}) >= {num_tokens}",
                tok.0.to_native()
            ))
        })?;
        *deg = deg.checked_add(1).ok_or(PoolStateError::CapacityExceeded)?;
    }
    if !a.csr.token_pool_indices.is_empty() {
        let mut max_pid: u32 = 0;
        for pid in a.csr.token_pool_indices.iter() {
            max_pid = max_pid.max(pid.0.to_native());
        }
        if max_pid >= num_pools_u32 {
            return Err(PoolStateError::Archive(format!(
                "archived csr.token_pool_indices PoolId({max_pid}) >= {num_pools_u32}"
            )));
        }
    }
    let tok_offsets = a.csr.token_offsets.as_slice();
    for (t_idx, &expected_deg) in token_degrees.iter().enumerate() {
        let start = tok_offsets.get(t_idx).map_or(0, |v| v.to_native());
        let end = tok_offsets
            .get(t_idx.saturating_add(1))
            .map_or(0, |v| v.to_native());
        if end.saturating_sub(start) != expected_deg {
            return Err(PoolStateError::Archive(format!(
                "archived CSR degree mismatch for TokenId({t_idx})"
            )));
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "validates archived UniV2, AeroV2, UniV3, AeroCl, and UniV4 SoA columns and optional extensions"
)]
fn validate_archived_soa_tables(
    archive: &ArchivedPoolSnapshotArchive,
) -> Result<(), PoolStateError> {
    let v2 = &archive.uni_v2;
    let v2_len = v2.pool_ids.len();
    if v2.addresses.len() != v2_len
        || v2.reserve0.len() != v2_len
        || v2.reserve1.len() != v2_len
        || v2.fee_bps.len() != v2_len
        || v2.gas_overhead.len() != v2_len
    {
        return Err(PoolStateError::Archive(
            "archived uni_v2 column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(v2.fee_ppm_01.len(), v2_len, "archived uni_v2.fee_ppm_01")?;
    check_optional_col_len(v2.fee_ppm_10.len(), v2_len, "archived uni_v2.fee_ppm_10")?;
    check_optional_col_len(v2.flavor.len(), v2_len, "archived uni_v2.flavor")?;
    check_optional_col_len(
        v2.twamm_virtual_offset0.len(),
        v2_len,
        "archived uni_v2.twamm_virtual_offset0",
    )?;
    check_optional_col_len(
        v2.twamm_virtual_offset1.len(),
        v2_len,
        "archived uni_v2.twamm_virtual_offset1",
    )?;
    for fee in v2.fee_ppm_01.iter().chain(v2.fee_ppm_10.iter()) {
        if fee.to_native() >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "archived uni_v2 fee_ppm {} >= {PPM_DENOMINATOR}",
                fee.to_native()
            )));
        }
    }

    let av2_len = archive.aero_v2.pool_ids.len();
    if archive.aero_v2.addresses.len() != av2_len
        || archive.aero_v2.curve_kind.len() != av2_len
        || archive.aero_v2.reserve0.len() != av2_len
        || archive.aero_v2.reserve1.len() != av2_len
        || archive.aero_v2.dec0_scale.len() != av2_len
        || archive.aero_v2.dec1_scale.len() != av2_len
        || archive.aero_v2.fee_ppm.len() != av2_len
    {
        return Err(PoolStateError::Archive(
            "archived aero_v2 column length mismatch".to_owned(),
        ));
    }
    FeeCaps::check_columns(
        PoolKindTag::AeroV2,
        archive.aero_v2.fee_ppm.iter().map(|v| v.to_native()),
        archive.aero_v2.fee_cap_ppm.iter().map(|v| v.to_native()),
    )?;

    validate_archived_clmm(&archive.uni_v3, PoolKindTag::UniV3, "uni_v3")?;
    validate_archived_clmm(&archive.aero_cl, PoolKindTag::AeroCl, "aero_cl")?;
    validate_archived_clmm(&archive.uni_v4.clmm, PoolKindTag::UniV4, "uni_v4.clmm")?;
    let v4_len = archive.uni_v4.clmm.pool_ids.len();
    if archive.uni_v4.pool_keys.len() != v4_len || archive.uni_v4.hook_policy.len() != v4_len {
        return Err(PoolStateError::Archive(
            "archived uni_v4 column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(
        archive.uni_v4.singleton_variant.len(),
        v4_len,
        "archived uni_v4.singleton_variant",
    )?;
    check_optional_col_len(
        archive.uni_v4.dynamic_lp_fee_ppm.len(),
        v4_len,
        "archived uni_v4.dynamic_lp_fee_ppm",
    )?;
    check_optional_col_len(
        archive.uni_v4.fee_cap_ppm.len(),
        v4_len,
        "archived uni_v4.fee_cap_ppm",
    )?;
    for fee in archive.uni_v4.dynamic_lp_fee_ppm.iter() {
        if fee.to_native() >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "archived uni_v4 dynamic_lp_fee_ppm {} >= {PPM_DENOMINATOR}",
                fee.to_native()
            )));
        }
    }
    validate_protocol_fees(
        archive.uni_v4.protocol_fee_01_ppm.len(),
        archive.uni_v4.protocol_fee_10_ppm.len(),
        v4_len,
        "uni_v4",
        archive
            .uni_v4
            .protocol_fee_01_ppm
            .iter()
            .chain(archive.uni_v4.protocol_fee_10_ppm.iter())
            .map(|fee| fee.to_native()),
    )?;
    if archive.uni_v4.dynamic_lp_fee_ppm.is_empty() {
        for cap in archive.uni_v4.fee_cap_ppm.iter() {
            if cap.to_native() >= PPM_DENOMINATOR {
                return Err(PoolStateError::Archive(format!(
                    "archived uni_v4 fee_cap_ppm {} >= {PPM_DENOMINATOR}",
                    cap.to_native()
                )));
            }
        }
    } else {
        FeeCaps::check_columns(
            PoolKindTag::UniV4,
            archive
                .uni_v4
                .dynamic_lp_fee_ppm
                .iter()
                .map(|v| v.to_native()),
            archive.uni_v4.fee_cap_ppm.iter().map(|v| v.to_native()),
        )?;
    }

    validate_archived_multi_coin_and_vault_tables(archive)?;
    validate_archived_extended_curve_tables(archive)
}

#[expect(
    clippy::too_many_lines,
    reason = "validates archived CurveNg, Balancer, Pendle, and ERC-4626 SoA column lengths, ranges, and value bounds"
)]
fn validate_archived_multi_coin_and_vault_tables(
    archive: &ArchivedPoolSnapshotArchive,
) -> Result<(), PoolStateError> {
    let num_pools = archive.csr.num_pools.to_native();
    let curve = &archive.curve_ng;
    let curve_len = curve.pool_ids.len();
    if curve.addresses.len() != curve_len
        || curve.coin_range.len() != curve_len
        || curve.initial_a.len() != curve_len
        || curve.future_a.len() != curve_len
        || curve.initial_a_time.len() != curve_len
        || curve.future_a_time.len() != curve_len
        || curve.fee.len() != curve_len
        || curve.offpeg_fee_multiplier.len() != curve_len
        || curve.admin_fee.len() != curve_len
        || curve.balances.len() != curve.stored_rates.len()
    {
        return Err(PoolStateError::Archive(
            "archived curve_ng column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(curve.flavor.len(), curve_len, "archived curve_ng.flavor")?;
    check_optional_col_len(
        curve.lp_total_supply.len(),
        curve_len,
        "archived curve_ng.lp_total_supply",
    )?;
    check_optional_col_len(
        curve.a_precision.len(),
        curve_len,
        "archived curve_ng.a_precision",
    )?;
    check_optional_col_len(
        curve.base_pool_id.len(),
        curve_len,
        "archived curve_ng.base_pool_id",
    )?;
    check_optional_col_len(
        curve.base_virtual_price.len(),
        curve_len,
        "archived curve_ng.base_virtual_price",
    )?;
    for prec in curve.a_precision.iter() {
        if prec.to_native() == 0 {
            return Err(PoolStateError::Archive(
                "archived curve_ng a_precision must be > 0".to_owned(),
            ));
        }
    }
    for base_id in curve.base_pool_id.iter() {
        let id = base_id.to_native();
        if id != NO_LINKED_POOL && id >= num_pools {
            return Err(PoolStateError::Archive(format!(
                "archived curve_ng base_pool_id {id} >= num_pools {num_pools}"
            )));
        }
    }
    for range in curve.coin_range.iter() {
        let _ = validate_range(
            RangeU32 {
                start: range.start.to_native(),
                len: range.len.to_native(),
            },
            curve.balances.len(),
            "archived curve_ng.coin_range",
        )?;
    }

    let balancer = &archive.balancer;
    let bal_len = balancer.pool_ids.len();
    if balancer.addresses.len() != bal_len
        || balancer.token_range.len() != bal_len
        || balancer.swap_fee_wad.len() != bal_len
        || balancer.amplification.len() != bal_len
        || balancer.balances.len() != balancer.scaling_factors.len()
    {
        return Err(PoolStateError::Archive(
            "archived balancer column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(
        balancer.weights_wad.len(),
        balancer.balances.len(),
        "archived balancer.weights_wad",
    )?;
    if balancer.weights_wad.is_empty()
        && (balancer.flavor.iter().any(|f| {
            matches!(
                f,
                crate::soa::ArchivedBalancerFlavor::Weighted
                    | crate::soa::ArchivedBalancerFlavor::CowBPool
            )
        }) || (balancer.flavor.is_empty()
            && balancer
                .amplification
                .iter()
                .any(|amp| amp.to_native() == 0)))
    {
        return Err(PoolStateError::Archive(
            "archived Balancer weighted row missing weights".to_owned(),
        ));
    }
    check_optional_col_len(balancer.flavor.len(), bal_len, "archived balancer.flavor")?;
    check_optional_col_len(
        balancer.vault_version.len(),
        bal_len,
        "archived balancer.vault_version",
    )?;
    check_optional_col_len(
        balancer.v2_pool_id.len(),
        bal_len,
        "archived balancer.v2_pool_id",
    )?;
    check_optional_col_len(
        balancer.amp_precision.len(),
        bal_len,
        "archived balancer.amp_precision",
    )?;
    check_optional_col_len(
        balancer.max_surge_fee_wad.len(),
        bal_len,
        "archived balancer.max_surge_fee_wad",
    )?;
    check_optional_col_len(
        balancer.surge_threshold_wad.len(),
        bal_len,
        "archived balancer.surge_threshold_wad",
    )?;
    check_optional_col_len(
        balancer.virtual_balance_0.len(),
        bal_len,
        "archived balancer.virtual_balance_0",
    )?;
    check_optional_col_len(
        balancer.virtual_balance_1.len(),
        bal_len,
        "archived balancer.virtual_balance_1",
    )?;
    for &ver in balancer.vault_version.iter() {
        if ver != 2 && ver != 3 {
            return Err(PoolStateError::Archive(format!(
                "archived balancer vault_version {ver} must be 2 or 3"
            )));
        }
    }
    for prec in balancer.amp_precision.iter() {
        if prec.to_native() == 0 {
            return Err(PoolStateError::Archive(
                "archived balancer amp_precision must be > 0".to_owned(),
            ));
        }
    }
    for fee in balancer.max_surge_fee_wad.iter() {
        if fee.to_native() >= WAD_FEE_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "archived balancer max_surge_fee_wad {} >= {WAD_FEE_DENOMINATOR}",
                fee.to_native()
            )));
        }
    }
    for thr in balancer.surge_threshold_wad.iter() {
        if thr.to_native() > WAD_FEE_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "archived balancer surge_threshold_wad {} > {WAD_FEE_DENOMINATOR}",
                thr.to_native()
            )));
        }
    }
    for range in balancer.token_range.iter() {
        let _ = validate_range(
            RangeU32 {
                start: range.start.to_native(),
                len: range.len.to_native(),
            },
            balancer.balances.len(),
            "archived balancer.token_range",
        )?;
    }

    let pendle = &archive.pendle;
    let pendle_len = pendle.pool_ids.len();
    if pendle.addresses.len() != pendle_len
        || pendle.total_pt.len() != pendle_len
        || pendle.total_sy.len() != pendle_len
        || pendle.total_lp.len() != pendle_len
        || pendle.expiry.len() != pendle_len
        || pendle.scalar_root.len() != pendle_len
        || pendle.initial_anchor.len() != pendle_len
        || pendle.ln_fee_rate_root.len() != pendle_len
        || pendle.reserve_fee_percent.len() != pendle_len
        || pendle.last_ln_implied_rate.len() != pendle_len
        || pendle.py_index_stored.len() != pendle_len
        || pendle.py_index_last_updated.len() != pendle_len
    {
        return Err(PoolStateError::Archive(
            "archived pendle column length mismatch".to_owned(),
        ));
    }
    for &pct in pendle.reserve_fee_percent.iter() {
        if pct > 100 {
            return Err(PoolStateError::Archive(format!(
                "archived pendle reserve_fee_percent {pct} exceeds 100"
            )));
        }
    }

    let erc4626 = &archive.erc4626;
    let erc_len = erc4626.pool_ids.len();
    if erc4626.vault_addresses.len() != erc_len
        || erc4626.asset_token.len() != erc_len
        || erc4626.share_token.len() != erc_len
        || erc4626.total_assets.len() != erc_len
        || erc4626.total_supply.len() != erc_len
        || erc4626.max_deposit.len() != erc_len
        || erc4626.max_redeem.len() != erc_len
        || erc4626.entry_fee_bps.len() != erc_len
        || erc4626.exit_fee_bps.len() != erc_len
        || erc4626.pause_state.len() != erc_len
    {
        return Err(PoolStateError::Archive(
            "archived erc4626 column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(erc4626.mode.len(), erc_len, "archived erc4626.mode")?;
    check_optional_col_len(
        erc4626.linked_pool_id.len(),
        erc_len,
        "archived erc4626.linked_pool_id",
    )?;
    check_optional_col_len(
        erc4626.booster_pid.len(),
        erc_len,
        "archived erc4626.booster_pid",
    )?;
    for linked in erc4626.linked_pool_id.iter() {
        let id = linked.to_native();
        if id != NO_LINKED_POOL && id >= num_pools {
            return Err(PoolStateError::Archive(format!(
                "archived erc4626 linked_pool_id {id} >= num_pools {num_pools}"
            )));
        }
    }
    let num_tokens = archive.csr.num_tokens.to_native();
    for tok in erc4626.asset_token.iter().chain(erc4626.share_token.iter()) {
        if tok.0.to_native() >= num_tokens {
            return Err(PoolStateError::Archive(
                "archived erc4626 token reference out of bounds".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_archived_extended_curve_tables(
    archive: &ArchivedPoolSnapshotArchive,
) -> Result<(), PoolStateError> {
    validate_archived_curve_crypto(&archive.curve_crypto)?;
    validate_archived_gyro(&archive.gyro)?;
    validate_archived_discrete_bin(&archive.discrete_bin)?;
    validate_archived_proactive_pmm(&archive.proactive_pmm)?;
    validate_archived_shifted_cp(&archive.shifted_cp)
}

fn validate_archived_curve_crypto(
    cc: &crate::soa::ArchivedCurveCryptoSoA,
) -> Result<(), PoolStateError> {
    let n = cc.pool_ids.len();
    if cc.addresses.len() != n
        || cc.token_count.len() != n
        || cc.coin_range.len() != n
        || cc.a.len() != n
        || cc.gamma.len() != n
        || cc.d.len() != n
        || cc.mid_fee.len() != n
        || cc.out_fee.len() != n
        || cc.fee_gamma.len() != n
        || cc.admin_fee.len() != n
        || cc.balances.len() != cc.price_scale.len()
        || cc.balances.len() != cc.precisions.len()
    {
        return Err(PoolStateError::Archive(
            "archived curve_crypto column length mismatch".to_owned(),
        ));
    }
    check_optional_col_len(
        cc.future_a_gamma_time.len(),
        n,
        "archived curve_crypto.future_a_gamma_time",
    )?;
    for (row, (&cnt, range)) in cc.token_count.iter().zip(cc.coin_range.iter()).enumerate() {
        if cnt != 2 && cnt != 3 {
            return Err(PoolStateError::Archive(format!(
                "archived curve_crypto row {row} token_count {cnt} must be 2 or 3"
            )));
        }
        let native_range = RangeU32 {
            start: range.start.to_native(),
            len: range.len.to_native(),
        };
        if native_range.len != u32::from(cnt) {
            return Err(PoolStateError::Archive(format!(
                "archived curve_crypto row {row} coin_range len {} != token_count {cnt}",
                native_range.len
            )));
        }
        let _ = validate_range(
            native_range,
            cc.balances.len(),
            "archived curve_crypto.coin_range",
        )?;
    }
    for fee in cc.mid_fee.iter().chain(cc.out_fee.iter()) {
        if fee.to_native() >= CURVE_FEE_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "archived curve_crypto fee {} >= {CURVE_FEE_DENOMINATOR}",
                fee.to_native()
            )));
        }
    }
    Ok(())
}

fn validate_archived_gyro(gyro: &crate::soa::ArchivedGyroSoA) -> Result<(), PoolStateError> {
    let n = gyro.pool_ids.len();
    if gyro.addresses.len() != n
        || gyro.flavor.len() != n
        || gyro.token_range.len() != n
        || gyro.swap_fee_wad.len() != n
        || gyro.vault_version.len() != n
        || gyro.v2_pool_id.len() != n
        || gyro.c.len() != n
        || gyro.s.len() != n
        || gyro.alpha.len() != n
        || gyro.beta.len() != n
        || gyro.lambda.len() != n
        || gyro.tau_alpha_x.len() != n
        || gyro.tau_alpha_y.len() != n
        || gyro.tau_beta_x.len() != n
        || gyro.tau_beta_y.len() != n
        || gyro.u.len() != n
        || gyro.v.len() != n
        || gyro.w.len() != n
        || gyro.z.len() != n
        || gyro.d_sq.len() != n
        || gyro.balances.len() != gyro.scaling_factors.len()
    {
        return Err(PoolStateError::Archive(
            "archived gyro column length mismatch".to_owned(),
        ));
    }
    for (row, (flavor, range)) in gyro.flavor.iter().zip(gyro.token_range.iter()).enumerate() {
        let native_flavor = archived_gyro_flavor_to_native(flavor);
        let native_range = RangeU32 {
            start: range.start.to_native(),
            len: range.len.to_native(),
        };
        let expected = native_flavor.expected_token_count();
        if native_range.len != expected {
            return Err(PoolStateError::Archive(format!(
                "archived gyro row {row} ({native_flavor:?}) token_range len {} != expected {expected}",
                native_range.len
            )));
        }
        let _ = validate_range(
            native_range,
            gyro.balances.len(),
            "archived gyro.token_range",
        )?;
    }
    for &ver in gyro.vault_version.iter() {
        if ver != 2 && ver != 3 {
            return Err(PoolStateError::Archive(format!(
                "archived gyro vault_version {ver} must be 2 or 3"
            )));
        }
    }
    for fee in gyro.swap_fee_wad.iter() {
        if fee.to_native() >= WAD_FEE_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "archived gyro swap_fee_wad {} >= {WAD_FEE_DENOMINATOR}",
                fee.to_native()
            )));
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "validates archived bin headers, fees and sparse bin pages"
)]
fn validate_archived_discrete_bin(
    db: &crate::soa::ArchivedDiscreteBinSoA,
) -> Result<(), PoolStateError> {
    let n = db.pool_ids.len();
    if db.addresses.len() != n
        || db.pool_key_id.len() != n
        || db.flavor.len() != n
        || db.active_id.len() != n
        || db.bin_step.len() != n
        || db.base_factor.len() != n
        || db.var_fee_ctl.len() != n
        || db.vol_accum.len() != n
        || db.fee_a_in_ppm.len() != n
        || db.fee_b_in_ppm.len() != n
        || db.bin_page_range.len() != n
    {
        return Err(PoolStateError::Archive(
            "archived discrete_bin column length mismatch".to_owned(),
        ));
    }

    check_optional_col_len(
        db.filter_period.len(),
        n,
        "archived discrete_bin.filter_period",
    )?;
    check_optional_col_len(
        db.decay_period.len(),
        n,
        "archived discrete_bin.decay_period",
    )?;
    check_optional_col_len(
        db.reduction_factor.len(),
        n,
        "archived discrete_bin.reduction_factor",
    )?;
    check_optional_col_len(
        db.time_of_last_update.len(),
        n,
        "archived discrete_bin.time_of_last_update",
    )?;
    check_optional_col_len(
        db.id_reference.len(),
        n,
        "archived discrete_bin.id_reference",
    )?;
    check_optional_col_len(
        db.pancake_infinity_key.len(),
        n,
        "archived discrete_bin.pancake_infinity_key",
    )?;
    check_optional_col_len(
        db.volatility_reference.len(),
        n,
        "archived discrete_bin.volatility_reference",
    )?;
    check_optional_col_len(
        db.max_volatility_accumulator.len(),
        n,
        "archived discrete_bin.max_volatility_accumulator",
    )?;
    validate_protocol_fees(
        db.protocol_fee_01_ppm.len(),
        db.protocol_fee_10_ppm.len(),
        n,
        "discrete_bin",
        db.protocol_fee_01_ppm
            .iter()
            .chain(db.protocol_fee_10_ppm.iter())
            .map(|fee| fee.to_native()),
    )?;
    check_optional_col_len(
        db.protocol_share_bps.len(),
        n,
        "discrete_bin.protocol_share_bps",
    )?;
    if db
        .protocol_share_bps
        .iter()
        .map(|fee| fee.to_native())
        .any(|share| share > 10_000)
    {
        return Err(PoolStateError::Archive(
            "invalid discrete-bin protocol share".to_owned(),
        ));
    }
    if db.bins.bin_id.len() != db.bins.reserve_x.len()
        || db.bins.bin_id.len() != db.bins.reserve_y.len()
    {
        return Err(PoolStateError::Archive(
            "archived discrete_bin BinPageStore length mismatch".to_owned(),
        ));
    }
    for fee in db.fee_a_in_ppm.iter().chain(db.fee_b_in_ppm.iter()) {
        if fee.to_native() >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "archived discrete_bin fee {} >= {PPM_DENOMINATOR}",
                fee.to_native()
            )));
        }
    }
    for range in db.bin_page_range.iter() {
        let (start, end) = validate_range(
            RangeU32 {
                start: range.start.to_native(),
                len: range.len.to_native(),
            },
            db.bins.bin_id.len(),
            "archived discrete_bin.bins",
        )?;
        if let Some(slice) = db.bins.bin_id.get(start..end) {
            for pair in slice.windows(2) {
                if let (Some(a), Some(b)) = (pair.first(), pair.get(1))
                    && a.to_native() >= b.to_native()
                {
                    return Err(PoolStateError::Archive(
                        "archived discrete_bin page bin_id not strictly ascending".to_owned(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_archived_proactive_pmm(
    pmm: &crate::soa::ArchivedProactivePmmSoA,
) -> Result<(), PoolStateError> {
    let n = pmm.pool_ids.len();
    if pmm.addresses.len() != n
        || pmm.flavor.len() != n
        || pmm.reserve0.len() != n
        || pmm.reserve1.len() != n
        || pmm.guide_price_e18.len() != n
        || pmm.k_e18.len() != n
        || pmm.b0.len() != n
        || pmm.q0.len() != n
        || pmm.r_state.len() != n
        || pmm.lp_fee_e18.len() != n
        || pmm.mt_fee_e18.len() != n
        || pmm.spread_e18.len() != n
        || pmm.coeff_e18.len() != n
        || pmm.max_gamma_e18.len() != n
    {
        return Err(PoolStateError::Archive(
            "archived proactive_pmm column length mismatch".to_owned(),
        ));
    }

    check_optional_col_len(
        pmm.oracle_decimals.len(),
        n,
        "archived proactive_pmm.oracle_decimals",
    )?;
    check_optional_col_len(
        pmm.fee_rate_e5.len(),
        n,
        "archived proactive_pmm.fee_rate_e5",
    )?;
    check_optional_col_len(
        pmm.max_notional_swap.len(),
        n,
        "archived proactive_pmm.max_notional_swap",
    )?;
    check_optional_col_len(
        pmm.woofi_second_base.len(),
        n,
        "archived proactive_pmm.woofi_second_base",
    )?;
    for &r in pmm.r_state.iter() {
        if r > 2 {
            return Err(PoolStateError::Archive(format!(
                "archived proactive_pmm r_state {r} must be <= 2"
            )));
        }
    }
    for (lp, mt) in pmm.lp_fee_e18.iter().zip(pmm.mt_fee_e18.iter()) {
        if lp.to_native().saturating_add(mt.to_native()) >= WAD_FEE_DENOMINATOR {
            return Err(PoolStateError::Archive(
                "archived proactive_pmm combined fee >= WAD_FEE_DENOMINATOR".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_archived_shifted_cp(
    scp: &crate::soa::ArchivedShiftedCpSoA,
) -> Result<(), PoolStateError> {
    let n = scp.pool_ids.len();
    if scp.addresses.len() != n
        || scp.flavor.len() != n
        || scp.real_r0.len() != n
        || scp.real_r1.len() != n
        || scp.virtual_r0.len() != n
        || scp.virtual_r1.len() != n
        || scp.fee_ppm_01.len() != n
        || scp.fee_ppm_10.len() != n
    {
        return Err(PoolStateError::Archive(
            "archived shifted_cp column length mismatch".to_owned(),
        ));
    }

    check_optional_col_len(
        scp.carbon_orders.len(),
        n,
        "archived shifted_cp.carbon_orders",
    )?;
    check_optional_col_len(
        scp.smardex_fictitious.len(),
        n,
        "archived shifted_cp.smardex_fictitious",
    )?;
    check_optional_col_len(
        scp.fluid_curves.len(),
        n,
        "archived shifted_cp.fluid_curves",
    )?;
    check_optional_col_len(scp.strategy_id.len(), n, "archived shifted_cp.strategy_id")?;
    check_optional_col_len(
        scp.carbon_strategy_id.len(),
        n,
        "archived shifted_cp.carbon_strategy_id",
    )?;
    check_optional_col_len(scp.max_out_0.len(), n, "archived shifted_cp.max_out_0")?;
    check_optional_col_len(scp.max_out_1.len(), n, "archived shifted_cp.max_out_1")?;
    for fee in scp.fee_ppm_01.iter().chain(scp.fee_ppm_10.iter()) {
        if fee.to_native() >= PPM_DENOMINATOR {
            return Err(PoolStateError::Archive(format!(
                "archived shifted_cp fee {} >= {PPM_DENOMINATOR}",
                fee.to_native()
            )));
        }
    }
    Ok(())
}

fn validate_archived_snapshot(archive: &ArchivedPoolSnapshotArchive) -> Result<(), PoolStateError> {
    let fmt_ver = archive.format_version.to_native();
    if fmt_ver != PoolSnapshot::FORMAT_VERSION {
        return Err(PoolStateError::Archive(format!(
            "unsupported archived snapshot format_version {fmt_ver}"
        )));
    }
    let _chain = Chain::from_chain_id(archive.header.chain_id.to_native())?;
    validate_archived_csr(archive)?;
    validate_archived_venue_meta(archive)?;
    validate_archived_soa_tables(archive)?;
    validate_archived_locators_and_bitmaps(archive)
}

const ROARING_COOKIE_NO_RUN: u32 = 12_346;
const ROARING_COOKIE_RUN: u32 = 12_347;
const ROARING_NO_OFFSET_THRESHOLD: usize = 4;
const ROARING_MAX_CONTAINERS: usize = 65_536;
const ROARING_ARRAY_LIMIT: u32 = 4_096;
const ROARING_BITMAP_BYTES: usize = 8_192;

fn archived_soa_pool_ids(
    archive: &ArchivedPoolSnapshotArchive,
    tag: PoolKindTag,
) -> &[crate::ids::ArchivedPoolId] {
    match tag {
        PoolKindTag::UniV2 => archive.uni_v2.pool_ids.as_slice(),
        PoolKindTag::AeroV2 => archive.aero_v2.pool_ids.as_slice(),
        PoolKindTag::UniV3 => archive.uni_v3.pool_ids.as_slice(),
        PoolKindTag::AeroCl => archive.aero_cl.pool_ids.as_slice(),
        PoolKindTag::UniV4 => archive.uni_v4.clmm.pool_ids.as_slice(),
        PoolKindTag::CurveNg => archive.curve_ng.pool_ids.as_slice(),
        PoolKindTag::Balancer => archive.balancer.pool_ids.as_slice(),
        PoolKindTag::Pendle => archive.pendle.pool_ids.as_slice(),
        PoolKindTag::Erc4626 => archive.erc4626.pool_ids.as_slice(),
        PoolKindTag::CurveCrypto => archive.curve_crypto.pool_ids.as_slice(),
        PoolKindTag::GyroElliptic => archive.gyro.pool_ids.as_slice(),
        PoolKindTag::DiscreteBin => archive.discrete_bin.pool_ids.as_slice(),
        PoolKindTag::ProactivePmm => archive.proactive_pmm.pool_ids.as_slice(),
        PoolKindTag::ShiftedCp => archive.shifted_cp.pool_ids.as_slice(),
    }
}

#[cold]
fn bitmap_io_err(msg: &str) -> PoolStateError {
    PoolStateError::BitmapIo(msg.to_owned())
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, PoolStateError> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| bitmap_io_err("roaring u16 offset overflow"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| bitmap_io_err("truncated roaring u16"))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| bitmap_io_err("truncated roaring u16"))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, PoolStateError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| bitmap_io_err("roaring u32 offset overflow"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| bitmap_io_err("truncated roaring u32"))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| bitmap_io_err("truncated roaring u32"))?;
    Ok(u32::from_le_bytes(arr))
}

struct RoaringHeader<'a> {
    run_bitmap: Option<&'a [u8]>,
    descriptions: &'a [u8],
    offsets: Option<&'a [u8]>,
    data_start: usize,
}

#[derive(Clone, Copy)]
struct RoaringContainerCtx<'a> {
    key: u16,
    cardinality: u32,
    num_pools: u32,
    name: &'a str,
    expected_tag: Option<(PoolKindTag, &'a [crate::ids::ArchivedPoolLocator])>,
}

fn parse_roaring_header(bytes: &[u8]) -> Result<RoaringHeader<'_>, PoolStateError> {
    let cookie = read_u32_le(bytes, 0)?;
    let mut pos: usize = 4;
    let (container_count, has_offsets, has_run_containers) = if cookie == ROARING_COOKIE_NO_RUN {
        let count_u32 = read_u32_le(bytes, pos)?;
        pos = 8;
        let count = usize::try_from(count_u32).map_err(|_| PoolStateError::CapacityExceeded)?;
        (count, true, false)
    } else if (cookie & 0xFFFF) == ROARING_COOKIE_RUN {
        let count_u32 = (cookie >> 16).saturating_add(1);
        let count = usize::try_from(count_u32).map_err(|_| PoolStateError::CapacityExceeded)?;
        (count, count >= ROARING_NO_OFFSET_THRESHOLD, true)
    } else {
        return Err(bitmap_io_err("unknown roaring cookie value"));
    };

    if container_count > ROARING_MAX_CONTAINERS {
        return Err(bitmap_io_err("roaring container count exceeds 65536"));
    }

    let run_bitmap = if has_run_containers {
        let run_bm_len = container_count.div_ceil(8);
        let end = pos
            .checked_add(run_bm_len)
            .ok_or_else(|| bitmap_io_err("roaring header overflow"))?;
        let bm = bytes
            .get(pos..end)
            .ok_or_else(|| bitmap_io_err("truncated roaring run-container bitmap"))?;
        pos = end;
        Some(bm)
    } else {
        None
    };

    let desc_len = container_count
        .checked_mul(4)
        .ok_or(PoolStateError::CapacityExceeded)?;
    let desc_end = pos
        .checked_add(desc_len)
        .ok_or_else(|| bitmap_io_err("roaring header overflow"))?;
    let descriptions = bytes
        .get(pos..desc_end)
        .ok_or_else(|| bitmap_io_err("truncated roaring container descriptions"))?;
    pos = desc_end;

    let offsets = if has_offsets {
        let off_end = pos
            .checked_add(desc_len)
            .ok_or_else(|| bitmap_io_err("roaring header overflow"))?;
        let off = bytes
            .get(pos..off_end)
            .ok_or_else(|| bitmap_io_err("truncated roaring container offsets"))?;
        pos = off_end;
        Some(off)
    } else {
        None
    };

    // Validate strictly ascending container keys upfront so malformed headers fail with BitmapIo
    // before inspecting container bounds.
    let (desc_chunks, _) = descriptions.as_chunks::<4>();
    let mut last_key: Option<u16> = None;
    for &[k0, k1, _, _] in desc_chunks {
        let key = u16::from_le_bytes([k0, k1]);
        if let Some(prev) = last_key
            && key <= prev
        {
            return Err(bitmap_io_err("roaring container keys are not sorted"));
        }
        last_key = Some(key);
    }

    Ok(RoaringHeader {
        run_bitmap,
        descriptions,
        offsets,
        data_start: pos,
    })
}

fn check_archived_locator_tag(
    locators: &[crate::ids::ArchivedPoolLocator],
    pid: u32,
    expected_tag: PoolKindTag,
) -> Result<(), PoolStateError> {
    let idx = usize::try_from(pid).map_err(|_| PoolStateError::CapacityExceeded)?;
    let Some(loc) = locators.get(idx) else {
        return Err(PoolStateError::Archive(format!(
            "archived by_protocol[{expected_tag:?}] contains invalid PoolId({pid})"
        )));
    };
    if archived_tag_to_native(&loc.protocol_tag) != expected_tag {
        return Err(PoolStateError::Archive(format!(
            "archived by_protocol[{expected_tag:?}] contains PoolId({pid}) with wrong protocol"
        )));
    }
    Ok(())
}

fn validate_roaring_run_container(
    bytes: &[u8],
    pos: &mut usize,
    ctx: RoaringContainerCtx<'_>,
) -> Result<(), PoolStateError> {
    let runs = read_u16_le(bytes, *pos)?;
    *pos = pos.checked_add(2).ok_or(PoolStateError::CapacityExceeded)?;
    if runs == 0 {
        return Err(bitmap_io_err("roaring run container with zero runs"));
    }
    let run_bytes_len = usize::from(runs)
        .checked_mul(4)
        .ok_or(PoolStateError::CapacityExceeded)?;
    let end_pos = pos
        .checked_add(run_bytes_len)
        .ok_or_else(|| bitmap_io_err("roaring run container overflow"))?;
    let run_bytes = bytes
        .get(*pos..end_pos)
        .ok_or_else(|| bitmap_io_err("truncated roaring run container"))?;
    *pos = end_pos;

    let (chunks, _) = run_bytes.as_chunks::<4>();
    let mut last_end: Option<u16> = None;
    let mut card_sum: u32 = 0;
    for &[s0, s1, l0, l1] in chunks {
        let start = u16::from_le_bytes([s0, s1]);
        let len_minus_1 = u16::from_le_bytes([l0, l1]);
        let Some(end) = start.checked_add(len_minus_1) else {
            return Err(bitmap_io_err("roaring run interval overflows u16"));
        };
        if let Some(prev_end) = last_end
            && start <= prev_end.saturating_add(1)
        {
            return Err(bitmap_io_err(
                "roaring run intervals overlap or are adjacent",
            ));
        }
        last_end = Some(end);
        card_sum = card_sum.saturating_add(u32::from(len_minus_1).saturating_add(1));
    }
    if card_sum != ctx.cardinality {
        return Err(bitmap_io_err("roaring run container cardinality mismatch"));
    }
    let Some(max_low) = last_end else {
        return Err(bitmap_io_err("roaring run container has no runs"));
    };
    let high_bits = u32::from(ctx.key) << 16;
    let max_id = high_bits | u32::from(max_low);
    if max_id >= ctx.num_pools {
        return Err(PoolStateError::Archive(format!(
            "bitmap '{}' contains out-of-bounds PoolId({max_id}) >= num_pools {}",
            ctx.name, ctx.num_pools
        )));
    }
    if let Some((tag, locators)) = ctx.expected_tag {
        for &[s0, s1, l0, l1] in chunks {
            let start = u16::from_le_bytes([s0, s1]);
            let len_minus_1 = u16::from_le_bytes([l0, l1]);
            let lo_pid = high_bits | u32::from(start);
            let hi_pid = high_bits | u32::from(start.saturating_add(len_minus_1));
            let start_idx =
                usize::try_from(lo_pid).map_err(|_| PoolStateError::CapacityExceeded)?;
            let end_excl = usize::try_from(hi_pid)
                .ok()
                .and_then(|v| v.checked_add(1))
                .ok_or(PoolStateError::CapacityExceeded)?;
            let Some(slice) = locators.get(start_idx..end_excl) else {
                return Err(PoolStateError::Archive(format!(
                    "archived by_protocol[{tag:?}] contains invalid PoolId({hi_pid})"
                )));
            };
            for (offset, loc) in slice.iter().enumerate() {
                if archived_tag_to_native(&loc.protocol_tag) != tag {
                    let bad_pid = lo_pid.saturating_add(u32::try_from(offset).unwrap_or(0));
                    return Err(PoolStateError::Archive(format!(
                        "archived by_protocol[{tag:?}] contains PoolId({bad_pid}) with wrong protocol"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_roaring_array_container(
    bytes: &[u8],
    pos: &mut usize,
    ctx: RoaringContainerCtx<'_>,
) -> Result<(), PoolStateError> {
    let byte_len = usize::try_from(ctx.cardinality)
        .map_err(|_| PoolStateError::CapacityExceeded)?
        .checked_mul(2)
        .ok_or(PoolStateError::CapacityExceeded)?;
    let end_pos = pos
        .checked_add(byte_len)
        .ok_or_else(|| bitmap_io_err("roaring array container overflow"))?;
    let arr_bytes = bytes
        .get(*pos..end_pos)
        .ok_or_else(|| bitmap_io_err("truncated roaring array container"))?;
    *pos = end_pos;

    let (chunks, _) = arr_bytes.as_chunks::<2>();
    let mut prev: Option<u16> = None;
    for &[b0, b1] in chunks {
        let val = u16::from_le_bytes([b0, b1]);
        if let Some(p) = prev
            && val <= p
        {
            return Err(bitmap_io_err(
                "roaring array container values are not strictly ascending",
            ));
        }
        prev = Some(val);
    }
    let Some(max_low) = prev else {
        return Err(bitmap_io_err("roaring array container is empty"));
    };
    let high_bits = u32::from(ctx.key) << 16;
    let max_id = high_bits | u32::from(max_low);
    if max_id >= ctx.num_pools {
        return Err(PoolStateError::Archive(format!(
            "bitmap '{}' contains out-of-bounds PoolId({max_id}) >= num_pools {}",
            ctx.name, ctx.num_pools
        )));
    }
    if let Some((tag, locators)) = ctx.expected_tag {
        for &[b0, b1] in chunks {
            let pid = high_bits | u32::from(u16::from_le_bytes([b0, b1]));
            check_archived_locator_tag(locators, pid, tag)?;
        }
    }
    Ok(())
}

fn validate_roaring_bitmap_container(
    bytes: &[u8],
    pos: &mut usize,
    ctx: RoaringContainerCtx<'_>,
) -> Result<(), PoolStateError> {
    let end_pos = pos
        .checked_add(ROARING_BITMAP_BYTES)
        .ok_or_else(|| bitmap_io_err("roaring bitmap container overflow"))?;
    let bm_bytes = bytes
        .get(*pos..end_pos)
        .ok_or_else(|| bitmap_io_err("truncated roaring bitmap container"))?;
    *pos = end_pos;

    let (chunks, _) = bm_bytes.as_chunks::<8>();
    let mut actual_card: u32 = 0;
    for chunk in chunks {
        actual_card = actual_card.wrapping_add(u64::from_le_bytes(*chunk).count_ones());
    }
    if actual_card != ctx.cardinality {
        return Err(bitmap_io_err(
            "roaring bitmap container cardinality mismatch",
        ));
    }
    let Some((last_word_idx, last_word)) =
        chunks.iter().enumerate().rev().find_map(|(idx, chunk)| {
            let word = u64::from_le_bytes(*chunk);
            (word != 0).then_some((idx, word))
        })
    else {
        return Err(bitmap_io_err("roaring bitmap container has zero set bits"));
    };
    let last_word_idx_u32 =
        u32::try_from(last_word_idx).map_err(|_| PoolStateError::CapacityExceeded)?;
    let max_bit = 63u32.saturating_sub(last_word.leading_zeros());
    let max_low = last_word_idx_u32.saturating_mul(64).saturating_add(max_bit);
    let high_bits = u32::from(ctx.key) << 16;
    let max_id = high_bits | max_low;
    if max_id >= ctx.num_pools {
        return Err(PoolStateError::Archive(format!(
            "bitmap '{}' contains out-of-bounds PoolId({max_id}) >= num_pools {}",
            ctx.name, ctx.num_pools
        )));
    }
    if let Some((tag, locators)) = ctx.expected_tag {
        for (word_idx, chunk) in chunks.iter().enumerate() {
            let mut word = u64::from_le_bytes(*chunk);
            if word == 0 {
                continue;
            }
            let base = high_bits
                | u32::try_from(word_idx)
                    .map_err(|_| PoolStateError::CapacityExceeded)?
                    .saturating_mul(64);
            if word == u64::MAX {
                let start_idx =
                    usize::try_from(base).map_err(|_| PoolStateError::CapacityExceeded)?;
                let end_idx = start_idx
                    .checked_add(64)
                    .ok_or(PoolStateError::CapacityExceeded)?;
                let Some(slice) = locators.get(start_idx..end_idx) else {
                    return Err(PoolStateError::Archive(format!(
                        "archived by_protocol[{tag:?}] contains invalid PoolId({})",
                        base.saturating_add(63)
                    )));
                };
                for (offset, loc) in slice.iter().enumerate() {
                    if archived_tag_to_native(&loc.protocol_tag) != tag {
                        let bad_pid = base.saturating_add(u32::try_from(offset).unwrap_or(0));
                        return Err(PoolStateError::Archive(format!(
                            "archived by_protocol[{tag:?}] contains PoolId({bad_pid}) with wrong protocol"
                        )));
                    }
                }
                continue;
            }
            while word != 0 {
                let bit = word.trailing_zeros();
                check_archived_locator_tag(locators, base | bit, tag)?;
                word &= word.wrapping_sub(1);
            }
        }
    }
    Ok(())
}

fn roaring_bytes_is_empty(bytes: &[u8]) -> Result<bool, PoolStateError> {
    let cookie = read_u32_le(bytes, 0)?;
    if cookie == ROARING_COOKIE_NO_RUN {
        let count = read_u32_le(bytes, 4)?;
        Ok(count == 0)
    } else if (cookie & 0xFFFF) == ROARING_COOKIE_RUN {
        Ok(false)
    } else {
        Err(bitmap_io_err("unknown roaring cookie value"))
    }
}

/// Validates a serialized Roaring portable binary stream completely in-place with zero heap
/// allocations and zero `unsafe`, checking format integrity, `< num_pools` bounds, and optional
/// per-protocol locator tag agreement. Returns the verified total element cardinality.
fn validate_roaring_bytes_in_place(
    bytes: &[u8],
    num_pools: u32,
    name: &str,
    expected_tag: Option<(PoolKindTag, &[crate::ids::ArchivedPoolLocator])>,
) -> Result<u64, PoolStateError> {
    let header = parse_roaring_header(bytes)?;
    let mut pos = header.data_start;
    let mut total_cardinality: u64 = 0;

    let (desc_chunks, _) = header.descriptions.as_chunks::<4>();
    for (idx, &[k0, k1, c0, c1]) in desc_chunks.iter().enumerate() {
        let key = u16::from_le_bytes([k0, k1]);

        if let Some(offsets) = header.offsets {
            let off_pos = idx.checked_mul(4).ok_or(PoolStateError::CapacityExceeded)?;
            let expected_off = read_u32_le(offsets, off_pos)?;
            let actual_off = u32::try_from(pos).map_err(|_| PoolStateError::CapacityExceeded)?;
            if expected_off != actual_off {
                return Err(bitmap_io_err("roaring container offset mismatch"));
            }
        }

        let cardinality = u32::from(u16::from_le_bytes([c0, c1])).saturating_add(1);
        total_cardinality = total_cardinality
            .checked_add(u64::from(cardinality))
            .ok_or(PoolStateError::CapacityExceeded)?;
        let is_run = header.run_bitmap.is_some_and(|bm| {
            bm.get(idx / 8)
                .is_some_and(|&byte| (byte & (1u8 << (idx % 8))) != 0)
        });
        let ctx = RoaringContainerCtx {
            key,
            cardinality,
            num_pools,
            name,
            expected_tag,
        };
        if is_run {
            validate_roaring_run_container(bytes, &mut pos, ctx)?;
        } else if cardinality <= ROARING_ARRAY_LIMIT {
            validate_roaring_array_container(bytes, &mut pos, ctx)?;
        } else {
            validate_roaring_bitmap_container(bytes, &mut pos, ctx)?;
        }
    }

    if pos != bytes.len() {
        return Err(bitmap_io_err(
            "roaring bitmap contains unexpected trailing bytes",
        ));
    }
    Ok(total_cardinality)
}

fn validate_archived_locators_and_bitmaps(
    archive: &ArchivedPoolSnapshotArchive,
) -> Result<(), PoolStateError> {
    let tables: [&[crate::ids::ArchivedPoolId]; PoolKindTag::COUNT] = core::array::from_fn(|i| {
        PoolKindTag::ALL
            .get(i)
            .map_or(&[][..], |&tag| archived_soa_pool_ids(archive, tag))
    });
    let num_pools_u32 = archive.csr.num_pools.to_native();
    let num_pools_us =
        usize::try_from(num_pools_u32).map_err(|_| PoolStateError::CapacityExceeded)?;
    let mut total_soa_rows: usize = 0;
    for ids in tables {
        total_soa_rows = total_soa_rows
            .checked_add(ids.len())
            .ok_or(PoolStateError::CapacityExceeded)?;
    }
    if total_soa_rows != num_pools_us {
        return Err(PoolStateError::Archive(format!(
            "archived total SoA rows {total_soa_rows} != csr.num_pools {num_pools_us}"
        )));
    }

    for (pool_idx, loc) in archive.csr.pool_locator.iter().enumerate() {
        let expected_pid = u32::try_from(pool_idx).map_err(|_| PoolStateError::CapacityExceeded)?;
        let tag = archived_tag_to_native(&loc.protocol_tag);
        let row = usize::try_from(loc.row_index.to_native())
            .map_err(|_| PoolStateError::CapacityExceeded)?;
        let ids = tables.get(tag.index()).copied().unwrap_or(&[]);
        let Some(stored_pid) = ids.get(row) else {
            return Err(PoolStateError::Archive(format!(
                "archived pool_locator[{pool_idx}] row_index {row} out of bounds for {tag:?}"
            )));
        };
        if stored_pid.0.to_native() != expected_pid {
            return Err(PoolStateError::Archive(format!(
                "archived pool_locator[{pool_idx}] points to {tag:?}[{row}] with PoolId({}) != PoolId({expected_pid})",
                stored_pid.0.to_native()
            )));
        }
    }

    let _ = validate_roaring_bytes_in_place(
        archive.active_pools_bytes.as_slice(),
        num_pools_u32,
        "archived active_pools",
        None,
    )?;
    let _ = validate_roaring_bytes_in_place(
        archive.hook_safe_pools_bytes.as_slice(),
        num_pools_u32,
        "archived hook_safe_pools",
        None,
    )?;
    let _ = validate_roaring_bytes_in_place(
        archive.liquid_tier_pools_bytes.as_slice(),
        num_pools_u32,
        "archived liquid_tier_pools",
        None,
    )?;
    let _ = validate_roaring_bytes_in_place(
        archive.touching_hubs_bytes.as_slice(),
        num_pools_u32,
        "archived touching_hubs",
        None,
    )?;

    let locators = archive.csr.pool_locator.as_slice();
    for tag in PoolKindTag::ALL {
        if let Some(raw_bm) = archive.by_protocol_bytes.get(tag.index()) {
            let expected = u64::try_from(tables.get(tag.index()).map_or(0, |ids| ids.len()))
                .map_err(|_| PoolStateError::CapacityExceeded)?;
            // Fast path: when a single protocol owns all `num_pools_u32` rows (every other table
            // is empty), the locator bijection loop above already proved every locator carries
            // `protocol_tag == tag`, so in-place Roaring validation only needs structural format
            // and `< num_pools` bounds checks.
            let tag_check = if expected == u64::from(num_pools_u32) {
                None
            } else {
                Some((tag, locators))
            };
            let card = validate_roaring_bytes_in_place(
                raw_bm.as_slice(),
                num_pools_u32,
                "archived by_protocol",
                tag_check,
            )?;
            if card != expected {
                return Err(PoolStateError::Archive(format!(
                    "archived by_protocol[{tag:?}] cardinality {card} != SoA row count {expected}"
                )));
            }
        }
    }
    validate_curve_base_pool_acyclic(archive.curve_ng.base_pool_id.len(), |row| {
        let base_id = archive.curve_ng.base_pool_id.get(row)?.to_native();
        if base_id == NO_LINKED_POOL {
            return None;
        }
        let idx = usize::try_from(base_id).ok()?;
        let loc = locators.get(idx)?;
        if archived_tag_to_native(&loc.protocol_tag) != PoolKindTag::CurveNg {
            return None;
        }
        usize::try_from(loc.row_index.to_native()).ok()
    })?;
    Ok(())
}

fn build_token_index(tokens: &[TokenMeta]) -> HashMap<Address, TokenId> {
    let mut map = HashMap::with_capacity(tokens.len());
    for (idx, meta) in tokens.iter().enumerate() {
        if let Ok(id) = u32::try_from(idx) {
            map.insert(meta.address.to_address(), TokenId(id));
        }
    }
    map
}

fn build_token_index_unique(
    tokens: &[TokenMeta],
) -> Result<HashMap<Address, TokenId>, PoolStateError> {
    let mut map = HashMap::with_capacity(tokens.len());
    for (idx, meta) in tokens.iter().enumerate() {
        let id = u32::try_from(idx).map_err(|_| PoolStateError::CapacityExceeded)?;
        let addr = meta.address.to_address();
        if map.insert(addr, TokenId(id)).is_some() {
            return Err(PoolStateError::Archive(format!(
                "duplicate token address {addr}"
            )));
        }
    }
    Ok(map)
}

fn encode_bitmap(bm: &RoaringBitmap) -> Result<Vec<u8>, PoolStateError> {
    let mut buf = Vec::with_capacity(bm.serialized_size());
    bm.serialize_into(&mut buf)
        .map_err(|e| PoolStateError::BitmapIo(e.to_string()))?;
    Ok(buf)
}

fn decode_bitmap(bytes: &[u8]) -> Result<RoaringBitmap, PoolStateError> {
    RoaringBitmap::deserialize_from(bytes).map_err(|e| PoolStateError::BitmapIo(e.to_string()))
}

const fn archived_slice_bytes<T: Archive>(slice: &[T]) -> usize {
    if slice.is_empty() {
        0
    } else {
        slice
            .len()
            .saturating_mul(size_of::<rkyv::Archived<T>>())
            .saturating_add(align_of::<rkyv::Archived<T>>())
    }
}

fn estimate_clmm_archive_bytes(clmm: &ClmmSoA) -> usize {
    archived_slice_bytes(&clmm.pool_ids)
        .saturating_add(archived_slice_bytes(&clmm.addresses))
        .saturating_add(archived_slice_bytes(&clmm.sqrt_price_x96))
        .saturating_add(archived_slice_bytes(&clmm.tick))
        .saturating_add(archived_slice_bytes(&clmm.liquidity))
        .saturating_add(archived_slice_bytes(&clmm.fee_ppm))
        .saturating_add(archived_slice_bytes(&clmm.fee_cap_ppm))
        .saturating_add(archived_slice_bytes(&clmm.tick_spacing))
        .saturating_add(archived_slice_bytes(&clmm.tick_page_range))
        .saturating_add(archived_slice_bytes(&clmm.hydrated_word_bounds))
        .saturating_add(archived_slice_bytes(&clmm.ticks.tick_idx))
        .saturating_add(archived_slice_bytes(&clmm.ticks.liquidity_net))
        .saturating_add(archived_slice_bytes(&clmm.ticks.liquidity_gross))
        .saturating_add(archived_slice_bytes(&clmm.flavor))
        .saturating_add(archived_slice_bytes(&clmm.fee_otz_ppm))
        .saturating_add(archived_slice_bytes(&clmm.ambient_liq))
        .saturating_add(archived_slice_bytes(&clmm.tick_spacing_ext))
        .saturating_add(archived_slice_bytes(&clmm.pool_key_id))
        .saturating_add(archived_slice_bytes(&clmm.ambient_pool_idx))
        .saturating_add(archived_slice_bytes(&clmm.ambient_query))
        .saturating_add(archived_slice_bytes(&clmm.ekubo_fee_q64))
        .saturating_add(archived_slice_bytes(&clmm.ekubo_extension))
        .saturating_add(archived_slice_bytes(&clmm.pancake_infinity_key))
        .saturating_add(archived_slice_bytes(&clmm.protocol_fee_01_ppm))
        .saturating_add(archived_slice_bytes(&clmm.protocol_fee_10_ppm))
        .saturating_add(archived_slice_bytes(&clmm.protocol_take))
}

#[expect(
    clippy::too_many_lines,
    reason = "sums exact archived column byte sizes across all 14 SoA tables, CSR, and bitmaps"
)]
fn estimate_archive_ref_bytes(archive_ref: &PoolSnapshotArchiveRef<'_>) -> usize {
    let mut total = size_of::<ArchivedPoolSnapshotArchive>()
        .saturating_add(align_of::<ArchivedPoolSnapshotArchive>());

    total = total
        .saturating_add(archived_slice_bytes(archive_ref.tokens))
        .saturating_add(archived_slice_bytes(&archive_ref.csr.token_offsets))
        .saturating_add(archived_slice_bytes(&archive_ref.csr.token_pool_indices))
        .saturating_add(archived_slice_bytes(&archive_ref.csr.pool_offsets))
        .saturating_add(archived_slice_bytes(&archive_ref.csr.pool_token_indices))
        .saturating_add(archived_slice_bytes(&archive_ref.csr.pool_locator))
        .saturating_add(archived_slice_bytes(archive_ref.venue_meta));

    let v2 = archive_ref.uni_v2;
    total = total
        .saturating_add(archived_slice_bytes(&v2.pool_ids))
        .saturating_add(archived_slice_bytes(&v2.addresses))
        .saturating_add(archived_slice_bytes(&v2.reserve0))
        .saturating_add(archived_slice_bytes(&v2.reserve1))
        .saturating_add(archived_slice_bytes(&v2.fee_bps))
        .saturating_add(archived_slice_bytes(&v2.gas_overhead))
        .saturating_add(archived_slice_bytes(&v2.fee_ppm_01))
        .saturating_add(archived_slice_bytes(&v2.fee_ppm_10))
        .saturating_add(archived_slice_bytes(&v2.flavor))
        .saturating_add(archived_slice_bytes(&v2.twamm_virtual_offset0))
        .saturating_add(archived_slice_bytes(&v2.twamm_virtual_offset1));

    let aero = archive_ref.aero_v2;
    total = total
        .saturating_add(archived_slice_bytes(&aero.pool_ids))
        .saturating_add(archived_slice_bytes(&aero.addresses))
        .saturating_add(archived_slice_bytes(&aero.curve_kind))
        .saturating_add(archived_slice_bytes(&aero.reserve0))
        .saturating_add(archived_slice_bytes(&aero.reserve1))
        .saturating_add(archived_slice_bytes(&aero.dec0_scale))
        .saturating_add(archived_slice_bytes(&aero.dec1_scale))
        .saturating_add(archived_slice_bytes(&aero.fee_ppm))
        .saturating_add(archived_slice_bytes(&aero.fee_cap_ppm));

    total = total
        .saturating_add(estimate_clmm_archive_bytes(archive_ref.uni_v3))
        .saturating_add(estimate_clmm_archive_bytes(archive_ref.aero_cl));

    let v4 = archive_ref.uni_v4;
    total = total
        .saturating_add(archived_slice_bytes(&v4.pool_keys))
        .saturating_add(archived_slice_bytes(&v4.hook_policy))
        .saturating_add(estimate_clmm_archive_bytes(&v4.clmm))
        .saturating_add(archived_slice_bytes(&v4.singleton_variant))
        .saturating_add(archived_slice_bytes(&v4.dynamic_lp_fee_ppm))
        .saturating_add(archived_slice_bytes(&v4.fee_cap_ppm))
        .saturating_add(archived_slice_bytes(&v4.protocol_fee_01_ppm))
        .saturating_add(archived_slice_bytes(&v4.protocol_fee_10_ppm));

    let curve = archive_ref.curve_ng;
    total = total
        .saturating_add(archived_slice_bytes(&curve.pool_ids))
        .saturating_add(archived_slice_bytes(&curve.addresses))
        .saturating_add(archived_slice_bytes(&curve.coin_range))
        .saturating_add(archived_slice_bytes(&curve.balances))
        .saturating_add(archived_slice_bytes(&curve.stored_rates))
        .saturating_add(archived_slice_bytes(&curve.initial_a))
        .saturating_add(archived_slice_bytes(&curve.future_a))
        .saturating_add(archived_slice_bytes(&curve.initial_a_time))
        .saturating_add(archived_slice_bytes(&curve.future_a_time))
        .saturating_add(archived_slice_bytes(&curve.fee))
        .saturating_add(archived_slice_bytes(&curve.offpeg_fee_multiplier))
        .saturating_add(archived_slice_bytes(&curve.admin_fee))
        .saturating_add(archived_slice_bytes(&curve.flavor))
        .saturating_add(archived_slice_bytes(&curve.a_precision))
        .saturating_add(archived_slice_bytes(&curve.base_pool_id))
        .saturating_add(archived_slice_bytes(&curve.base_virtual_price))
        .saturating_add(archived_slice_bytes(&curve.lp_total_supply));

    let bal = archive_ref.balancer;
    total = total
        .saturating_add(archived_slice_bytes(&bal.pool_ids))
        .saturating_add(archived_slice_bytes(&bal.addresses))
        .saturating_add(archived_slice_bytes(&bal.token_range))
        .saturating_add(archived_slice_bytes(&bal.balances))
        .saturating_add(archived_slice_bytes(&bal.weights_wad))
        .saturating_add(archived_slice_bytes(&bal.scaling_factors))
        .saturating_add(archived_slice_bytes(&bal.swap_fee_wad))
        .saturating_add(archived_slice_bytes(&bal.amplification))
        .saturating_add(archived_slice_bytes(&bal.flavor))
        .saturating_add(archived_slice_bytes(&bal.vault_version))
        .saturating_add(archived_slice_bytes(&bal.v2_pool_id))
        .saturating_add(archived_slice_bytes(&bal.amp_precision))
        .saturating_add(archived_slice_bytes(&bal.max_surge_fee_wad))
        .saturating_add(archived_slice_bytes(&bal.surge_threshold_wad))
        .saturating_add(archived_slice_bytes(&bal.virtual_balance_0))
        .saturating_add(archived_slice_bytes(&bal.virtual_balance_1));

    let pendle = archive_ref.pendle;
    total = total
        .saturating_add(archived_slice_bytes(&pendle.pool_ids))
        .saturating_add(archived_slice_bytes(&pendle.addresses))
        .saturating_add(archived_slice_bytes(&pendle.total_pt))
        .saturating_add(archived_slice_bytes(&pendle.total_sy))
        .saturating_add(archived_slice_bytes(&pendle.total_lp))
        .saturating_add(archived_slice_bytes(&pendle.expiry))
        .saturating_add(archived_slice_bytes(&pendle.scalar_root))
        .saturating_add(archived_slice_bytes(&pendle.initial_anchor))
        .saturating_add(archived_slice_bytes(&pendle.ln_fee_rate_root))
        .saturating_add(archived_slice_bytes(&pendle.reserve_fee_percent))
        .saturating_add(archived_slice_bytes(&pendle.last_ln_implied_rate))
        .saturating_add(archived_slice_bytes(&pendle.py_index_stored))
        .saturating_add(archived_slice_bytes(&pendle.py_index_last_updated));

    let vault = archive_ref.erc4626;
    total = total
        .saturating_add(archived_slice_bytes(&vault.pool_ids))
        .saturating_add(archived_slice_bytes(&vault.vault_addresses))
        .saturating_add(archived_slice_bytes(&vault.asset_token))
        .saturating_add(archived_slice_bytes(&vault.share_token))
        .saturating_add(archived_slice_bytes(&vault.total_assets))
        .saturating_add(archived_slice_bytes(&vault.total_supply))
        .saturating_add(archived_slice_bytes(&vault.max_deposit))
        .saturating_add(archived_slice_bytes(&vault.max_redeem))
        .saturating_add(archived_slice_bytes(&vault.entry_fee_bps))
        .saturating_add(archived_slice_bytes(&vault.exit_fee_bps))
        .saturating_add(archived_slice_bytes(&vault.pause_state))
        .saturating_add(archived_slice_bytes(&vault.mode))
        .saturating_add(archived_slice_bytes(&vault.linked_pool_id))
        .saturating_add(archived_slice_bytes(&vault.booster_pid));

    let cc = archive_ref.curve_crypto;
    total = total
        .saturating_add(archived_slice_bytes(&cc.pool_ids))
        .saturating_add(archived_slice_bytes(&cc.addresses))
        .saturating_add(archived_slice_bytes(&cc.token_count))
        .saturating_add(archived_slice_bytes(&cc.coin_range))
        .saturating_add(archived_slice_bytes(&cc.balances))
        .saturating_add(archived_slice_bytes(&cc.price_scale))
        .saturating_add(archived_slice_bytes(&cc.precisions))
        .saturating_add(archived_slice_bytes(&cc.a))
        .saturating_add(archived_slice_bytes(&cc.gamma))
        .saturating_add(archived_slice_bytes(&cc.d))
        .saturating_add(archived_slice_bytes(&cc.mid_fee))
        .saturating_add(archived_slice_bytes(&cc.out_fee))
        .saturating_add(archived_slice_bytes(&cc.fee_gamma))
        .saturating_add(archived_slice_bytes(&cc.admin_fee))
        .saturating_add(archived_slice_bytes(&cc.future_a_gamma_time));

    let gyro = archive_ref.gyro;
    total = total
        .saturating_add(archived_slice_bytes(&gyro.pool_ids))
        .saturating_add(archived_slice_bytes(&gyro.addresses))
        .saturating_add(archived_slice_bytes(&gyro.flavor))
        .saturating_add(archived_slice_bytes(&gyro.token_range))
        .saturating_add(archived_slice_bytes(&gyro.balances))
        .saturating_add(archived_slice_bytes(&gyro.scaling_factors))
        .saturating_add(archived_slice_bytes(&gyro.swap_fee_wad))
        .saturating_add(archived_slice_bytes(&gyro.vault_version))
        .saturating_add(archived_slice_bytes(&gyro.v2_pool_id))
        .saturating_add(archived_slice_bytes(&gyro.c))
        .saturating_add(archived_slice_bytes(&gyro.s))
        .saturating_add(archived_slice_bytes(&gyro.alpha))
        .saturating_add(archived_slice_bytes(&gyro.beta))
        .saturating_add(archived_slice_bytes(&gyro.lambda))
        .saturating_add(archived_slice_bytes(&gyro.tau_alpha_x))
        .saturating_add(archived_slice_bytes(&gyro.tau_alpha_y))
        .saturating_add(archived_slice_bytes(&gyro.tau_beta_x))
        .saturating_add(archived_slice_bytes(&gyro.tau_beta_y))
        .saturating_add(archived_slice_bytes(&gyro.u))
        .saturating_add(archived_slice_bytes(&gyro.v))
        .saturating_add(archived_slice_bytes(&gyro.w))
        .saturating_add(archived_slice_bytes(&gyro.z))
        .saturating_add(archived_slice_bytes(&gyro.d_sq));

    let db = archive_ref.discrete_bin;
    total = total
        .saturating_add(archived_slice_bytes(&db.pool_ids))
        .saturating_add(archived_slice_bytes(&db.addresses))
        .saturating_add(archived_slice_bytes(&db.pool_key_id))
        .saturating_add(archived_slice_bytes(&db.flavor))
        .saturating_add(archived_slice_bytes(&db.active_id))
        .saturating_add(archived_slice_bytes(&db.bin_step))
        .saturating_add(archived_slice_bytes(&db.base_factor))
        .saturating_add(archived_slice_bytes(&db.var_fee_ctl))
        .saturating_add(archived_slice_bytes(&db.vol_accum))
        .saturating_add(archived_slice_bytes(&db.fee_a_in_ppm))
        .saturating_add(archived_slice_bytes(&db.fee_b_in_ppm))
        .saturating_add(archived_slice_bytes(&db.bin_page_range))
        .saturating_add(archived_slice_bytes(&db.bins.bin_id))
        .saturating_add(archived_slice_bytes(&db.bins.reserve_x))
        .saturating_add(archived_slice_bytes(&db.bins.reserve_y))
        .saturating_add(archived_slice_bytes(&db.id_reference))
        .saturating_add(archived_slice_bytes(&db.volatility_reference))
        .saturating_add(archived_slice_bytes(&db.max_volatility_accumulator))
        .saturating_add(archived_slice_bytes(&db.pancake_infinity_key))
        .saturating_add(archived_slice_bytes(&db.filter_period))
        .saturating_add(archived_slice_bytes(&db.decay_period))
        .saturating_add(archived_slice_bytes(&db.reduction_factor))
        .saturating_add(archived_slice_bytes(&db.time_of_last_update))
        .saturating_add(archived_slice_bytes(&db.protocol_fee_01_ppm))
        .saturating_add(archived_slice_bytes(&db.protocol_fee_10_ppm))
        .saturating_add(archived_slice_bytes(&db.protocol_share_bps));

    let pmm = archive_ref.proactive_pmm;
    total = total
        .saturating_add(archived_slice_bytes(&pmm.pool_ids))
        .saturating_add(archived_slice_bytes(&pmm.addresses))
        .saturating_add(archived_slice_bytes(&pmm.flavor))
        .saturating_add(archived_slice_bytes(&pmm.reserve0))
        .saturating_add(archived_slice_bytes(&pmm.reserve1))
        .saturating_add(archived_slice_bytes(&pmm.guide_price_e18))
        .saturating_add(archived_slice_bytes(&pmm.k_e18))
        .saturating_add(archived_slice_bytes(&pmm.b0))
        .saturating_add(archived_slice_bytes(&pmm.q0))
        .saturating_add(archived_slice_bytes(&pmm.r_state))
        .saturating_add(archived_slice_bytes(&pmm.lp_fee_e18))
        .saturating_add(archived_slice_bytes(&pmm.mt_fee_e18))
        .saturating_add(archived_slice_bytes(&pmm.spread_e18))
        .saturating_add(archived_slice_bytes(&pmm.coeff_e18))
        .saturating_add(archived_slice_bytes(&pmm.max_gamma_e18))
        .saturating_add(archived_slice_bytes(&pmm.oracle_decimals))
        .saturating_add(archived_slice_bytes(&pmm.fee_rate_e5))
        .saturating_add(archived_slice_bytes(&pmm.max_notional_swap))
        .saturating_add(archived_slice_bytes(&pmm.woofi_second_base));

    let sc = archive_ref.shifted_cp;
    total = total
        .saturating_add(archived_slice_bytes(&sc.pool_ids))
        .saturating_add(archived_slice_bytes(&sc.addresses))
        .saturating_add(archived_slice_bytes(&sc.flavor))
        .saturating_add(archived_slice_bytes(&sc.real_r0))
        .saturating_add(archived_slice_bytes(&sc.real_r1))
        .saturating_add(archived_slice_bytes(&sc.virtual_r0))
        .saturating_add(archived_slice_bytes(&sc.virtual_r1))
        .saturating_add(archived_slice_bytes(&sc.fee_ppm_01))
        .saturating_add(archived_slice_bytes(&sc.fee_ppm_10))
        .saturating_add(archived_slice_bytes(&sc.strategy_id))
        .saturating_add(archived_slice_bytes(&sc.carbon_strategy_id))
        .saturating_add(archived_slice_bytes(&sc.max_out_0))
        .saturating_add(archived_slice_bytes(&sc.max_out_1))
        .saturating_add(archived_slice_bytes(&sc.carbon_orders))
        .saturating_add(archived_slice_bytes(&sc.fluid_curves))
        .saturating_add(archived_slice_bytes(&sc.smardex_fictitious));

    total = total
        .saturating_add(archived_slice_bytes(&archive_ref.active_pools_bytes))
        .saturating_add(archived_slice_bytes(&archive_ref.hook_safe_pools_bytes))
        .saturating_add(archived_slice_bytes(&archive_ref.liquid_tier_pools_bytes))
        .saturating_add(archived_slice_bytes(&archive_ref.touching_hubs_bytes));
    for bm in &archive_ref.by_protocol_bytes {
        total = total.saturating_add(archived_slice_bytes(bm));
    }
    total
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, U256};

    use super::*;
    use crate::ids::{AddressBytes, CustodyKind, PoolLocator, TokenFlags, U256Bytes};

    #[cfg(target_os = "linux")]
    #[test]
    fn generation_link_fallback_preserves_occupied_names() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("stage");
        let target = root.path().join("snapshot-chain-8453-gen-1.rkyv");
        fs::write(&private, b"first").unwrap();
        let original = private.metadata().unwrap().ino();
        link_generation(&private, &target).unwrap();
        assert!(!private.exists());
        assert_eq!(target.metadata().unwrap().ino(), original);
        assert_eq!(target.metadata().unwrap().nlink(), 1);
        fs::write(&private, b"second").unwrap();
        let occupied = || {
            let err = link_generation(&private, &target).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
            assert_eq!(fs::read(&private).unwrap(), b"second");
        };
        occupied();
        assert_eq!(fs::read(&target).unwrap(), b"first");
        fs::remove_file(&target).unwrap();
        symlink("absent", &target).unwrap();
        occupied();
        assert_eq!(fs::read_link(&target).unwrap(), Path::new("absent"));
    }

    fn test_header() -> PoolSnapshotHeader {
        PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 25_000_000,
            hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0x99),
            state_root: B256::repeat_byte(0x88),
            timestamp: 1_795_000_000,
        })
    }

    fn build_curve_snapshot(n: u32, links: Vec<u32>) -> PoolSnapshot {
        let tokens: Vec<TokenMeta> = (0u32..2u32)
            .map(|i| {
                let mut b = [0u8; 20];
                b[19] = u8::try_from(i + 1).unwrap();
                TokenMeta {
                    address: AddressBytes::from(Address::new(b)),
                    decimals: 18,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 1_000_000_000_000_000_000,
                }
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pair = [TokenId(0), TokenId(1)];
        let slices: Vec<&[TokenId]> = vec![pair.as_slice(); usize::try_from(n).unwrap()];
        let locators: Vec<PoolLocator> = (0..n)
            .map(|i| PoolLocator {
                protocol_tag: PoolKindTag::CurveNg,
                flags,
                row_index: i,
            })
            .collect();
        let csr = PoolGraphCsr::build(2, &slices, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(test_header(), tokens, csr, bitmaps);
        for idx in 0..n {
            let mut ab = [0u8; 20];
            ab[0] = 0x22;
            ab[16..20].copy_from_slice(&idx.to_le_bytes());
            snap.curve_ng.pool_ids.push(PoolId(idx));
            snap.curve_ng
                .addresses
                .push(AddressBytes::from(Address::new(ab)));
            snap.curve_ng.coin_range.push(RangeU32 {
                start: idx * 2,
                len: 2,
            });
            snap.curve_ng.initial_a.push(100);
            snap.curve_ng.future_a.push(100);
            snap.curve_ng.initial_a_time.push(0);
            snap.curve_ng.future_a_time.push(0);
            snap.curve_ng.fee.push(4_000_000);
            snap.curve_ng.offpeg_fee_multiplier.push(0);
            snap.curve_ng.admin_fee.push(0);
            snap.curve_ng
                .balances
                .push(U256Bytes::from(U256::from(1_000u64)));
            snap.curve_ng
                .balances
                .push(U256Bytes::from(U256::from(1_000u64)));
            snap.curve_ng
                .stored_rates
                .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u64)));
            snap.curve_ng
                .stored_rates
                .push(U256Bytes::from(U256::from(1_000_000_000_000_000_000u64)));
        }
        snap.curve_ng.base_pool_id = links;
        snap
    }

    #[test]
    fn curve_acyclic_covers_self_loop_2_cycle_lasso_disconnected_oob_and_stack_heap_boundaries() {
        // Empty graph.
        validate_curve_base_pool_acyclic(0, |_| None).unwrap();

        // Self-loop at row 0.
        let err = validate_curve_base_pool_acyclic(1, |_| Some(0)).unwrap_err();
        assert!(err.to_string().contains("references itself"), "{err}");

        // 2-cycle: 0 -> 1 -> 0.
        let links = [Some(1), Some(0)];
        let err =
            validate_curve_base_pool_acyclic(links.len(), |r| links.get(r).copied().flatten())
                .unwrap_err();
        assert!(err.to_string().contains("cycle detected"), "{err}");

        // Lasso cycle: 0 -> 1 -> 2 -> 3 -> 1.
        let lasso = [Some(1), Some(2), Some(3), Some(1)];
        let err =
            validate_curve_base_pool_acyclic(lasso.len(), |r| lasso.get(r).copied().flatten())
                .unwrap_err();
        assert!(err.to_string().contains("cycle detected"), "{err}");

        // Tail leading into a self-loop: 0 -> 1 -> 1.
        let tail_self = [Some(1), Some(1)];
        let err = validate_curve_base_pool_acyclic(tail_self.len(), |r| {
            tail_self.get(r).copied().flatten()
        })
        .unwrap_err();
        assert!(err.to_string().contains("cycle detected"), "{err}");

        // Disconnected multi-component acyclic DAG with shared suffix + out-of-range sink.
        let multi = [
            Some(1),
            Some(2),
            None,
            Some(1),    // merges into verified component
            Some(5),    // separate component
            Some(9999), // out-of-range sink terminates cleanly
        ];
        validate_curve_base_pool_acyclic(multi.len(), |r| multi.get(r).copied().flatten()).unwrap();

        // Exact stack boundary (256 rows) acyclic & cyclic.
        validate_curve_base_pool_acyclic(CURVE_ACYCLIC_STACK_LIMIT, |r| {
            (r + 1 < CURVE_ACYCLIC_STACK_LIMIT).then_some(r + 1)
        })
        .unwrap();
        let err = validate_curve_base_pool_acyclic(CURVE_ACYCLIC_STACK_LIMIT, |r| {
            Some(if r + 1 < CURVE_ACYCLIC_STACK_LIMIT {
                r + 1
            } else {
                128
            })
        })
        .unwrap_err();
        assert!(err.to_string().contains("cycle detected"), "{err}");

        // Heap fallback boundary (257 rows) & 5,000-row chain acyclic + deep lasso cycle.
        for n in [CURVE_ACYCLIC_STACK_LIMIT + 1, 5_000] {
            validate_curve_base_pool_acyclic(n, |r| (r + 1 < n).then_some(r + 1)).unwrap();
            let err = validate_curve_base_pool_acyclic(n, |r| {
                Some(if r + 1 < n { r + 1 } else { n / 2 })
            })
            .unwrap_err();
            assert!(err.to_string().contains("cycle detected"), "{err}");
        }
    }

    #[test]
    fn curve_acyclic_live_and_archived_validators_match_across_heap_threshold() {
        let n = 300u32;
        let acyclic_links: Vec<u32> = (0..n)
            .map(|i| if i + 1 < n { i + 1 } else { NO_LINKED_POOL })
            .collect();
        let mut snap = build_curve_snapshot(n, acyclic_links);
        snap.validate_invariants().unwrap();
        let ok_bytes = snap.to_rkyv_bytes().unwrap();
        let archived = PoolSnapshot::access_archived(&ok_bytes).unwrap();
        assert_eq!(archived.csr.num_pools.to_native(), n);

        // Mutate tail to form a lasso cycle (299 -> 150) and verify both paths reject.
        if let Some(last) = snap.curve_ng.base_pool_id.last_mut() {
            *last = 150;
        }
        assert!(matches!(
            snap.validate_invariants(),
            Err(PoolStateError::Archive(_))
        ));
        let bad_bytes = snap.to_rkyv_bytes().unwrap();
        assert!(matches!(
            PoolSnapshot::access_archived(&bad_bytes),
            Err(PoolStateError::Archive(_))
        ));
    }

    #[test]
    fn to_rkyv_bytes_matches_reference_rkyv_and_presizes_tightly() {
        // 1. Empty snapshot.
        let empty_csr = PoolGraphCsr::build(0, &[], Vec::new()).unwrap();
        let empty_snap =
            PoolSnapshot::new(test_header(), Vec::new(), empty_csr, PoolBitmaps::default());
        let empty_ref = empty_snap.to_archive_ref().unwrap();
        let empty_expected = rkyv::to_bytes::<RkyvError>(&empty_ref).unwrap();
        let empty_actual = empty_snap.to_rkyv_bytes().unwrap();
        assert_eq!(empty_actual.as_slice(), empty_expected.as_slice());
        assert!(estimate_archive_ref_bytes(&empty_ref) >= empty_actual.len());

        // 2. Normal & multi-hundred CurveNg snapshot.
        for n in [8u32, 320u32] {
            let links: Vec<u32> = (0..n)
                .map(|i| if i + 1 < n { i + 1 } else { NO_LINKED_POOL })
                .collect();
            let snap = build_curve_snapshot(n, links);
            let archive_ref = snap.to_archive_ref().unwrap();
            let expected = rkyv::to_bytes::<RkyvError>(&archive_ref).unwrap();
            let actual = snap.to_rkyv_bytes().unwrap();
            assert_eq!(actual.as_slice(), expected.as_slice());
            let est = estimate_archive_ref_bytes(&archive_ref);
            assert!(
                est >= actual.len(),
                "estimate {est} < serialized len {} for n={n}",
                actual.len()
            );
            assert!(
                est - actual.len() <= 2_048,
                "estimate {est} over-allocated by {} bytes for len {} (n={n})",
                est - actual.len(),
                actual.len()
            );
        }
    }
}
