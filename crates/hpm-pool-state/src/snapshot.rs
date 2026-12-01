//! Immutable [`PoolSnapshot`] combining dense tokens, CSR hypergraph, all 9 `SoA` tables,
//! Roaring bitmaps for O(1) subgraph pruning, and safe `rkyv` zero-copy persistence.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::Address;
use hashbrown::HashMap;
use hpm_domain::{BlockRef, Chain};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use roaring::RoaringBitmap;

use crate::csr::PoolGraphCsr;
use crate::ids::{
    ArchivedPoolKindTag, B256Bytes, PoolFlags, PoolId, PoolKindTag, PoolStateError, RangeU32,
    TokenId, TokenMeta,
};
use crate::soa::{
    AeroV2SoA, ArchivedClmmSoA, ArchivedTickWordCoverage, BalancerSoA, ClmmSoA, CurveNgSoA,
    Erc4626EdgeSoA, FeeCaps, PendleLogitSoA, TickWordCoverage, UniV2SoA, UniV4SoA,
};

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

impl PoolBitmaps {
    /// Rebuilds base `active_pools`, `by_protocol`, and `hook_safe_pools` directly from a
    /// [`PoolGraphCsr`]'s locators.
    #[must_use]
    pub fn from_csr(csr: &PoolGraphCsr) -> Self {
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
        out
    }

    /// Computes the eligible pool bitmap via SIMD bitwise intersections in O(1) blocks.
    ///
    /// `allowed_protocol_mask` uses [`PoolKindTag::mask_bit`] (`u16::MAX` allows all protocols).
    #[must_use]
    pub fn eligible_pools(
        &self,
        allowed_protocol_mask: u16,
        filter: SubgraphFilterFlags,
    ) -> RoaringBitmap {
        let mut acc = RoaringBitmap::new();
        for tag in PoolKindTag::ALL {
            if (allowed_protocol_mask & tag.mask_bit()) != 0
                && let Some(bm) = self.by_protocol.get(tag.index())
            {
                acc |= bm;
            }
        }
        if filter.contains(SubgraphFilterFlags::REQUIRE_ACTIVE) {
            acc &= &self.active_pools;
        }
        if filter.contains(SubgraphFilterFlags::REQUIRE_HOOK_SAFE) {
            acc &= &self.hook_safe_pools;
        }
        if filter.contains(SubgraphFilterFlags::REQUIRE_LIQUID_TIER) {
            acc &= &self.liquid_tier_pools;
        }
        if filter.contains(SubgraphFilterFlags::REQUIRE_HUB_INCIDENT) {
            acc &= &self.touching_hubs;
        }
        acc
    }
}

/// Zero-copy `rkyv` disk/memory layout for [`PoolSnapshot`] (stores Roaring bitmaps in their
/// canonical portable binary format alongside archived CSR & `SoA` arrays).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PoolSnapshotArchive {
    /// Schema format version (`1`).
    pub format_version: u32,
    /// Pinned snapshot block header.
    pub header: PoolSnapshotHeader,
    /// Flat token metadata table indexed by `TokenId`.
    pub tokens: Vec<TokenMeta>,
    /// Compressed Sparse Row token-pool incidence graph.
    pub csr: PoolGraphCsr,
    /// Uniswap v2 / Sushi v2 `SoA` table.
    pub uni_v2: UniV2SoA,
    /// Aerodrome / Velodrome v2 `SoA` table.
    pub aero_v2: AeroV2SoA,
    /// Uniswap v3 CLMM `SoA` table.
    pub uni_v3: ClmmSoA,
    /// Aerodrome / Velodrome Slipstream CLMM `SoA` table.
    pub aero_cl: ClmmSoA,
    /// Uniswap v4 singleton `SoA` table.
    pub uni_v4: UniV4SoA,
    /// Curve StableSwap-NG / `CryptoSwap` `SoA` table.
    pub curve_ng: CurveNgSoA,
    /// Balancer v2 / v3 `SoA` table.
    pub balancer: BalancerSoA,
    /// Pendle v3/v4 logit AMM `SoA` table.
    pub pendle: PendleLogitSoA,
    /// ERC-4626 / LST conversion edge `SoA` table.
    pub erc4626: Erc4626EdgeSoA,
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

/// Complete immutable in-memory pool snapshot consumed by `hpm-routing` (zero RPC dependency).
#[derive(Clone, Debug)]
pub struct PoolSnapshot {
    /// Pinned snapshot block header.
    pub header: PoolSnapshotHeader,
    /// Flat token metadata indexed by `TokenId`.
    pub tokens: Vec<TokenMeta>,
    /// Fast `Address -> TokenId` index built once on load.
    token_index: HashMap<Address, TokenId>,
    /// CSR bipartite token-pool hypergraph.
    pub csr: PoolGraphCsr,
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
    /// Precomputed Roaring bitmap indices.
    pub bitmaps: PoolBitmaps,
}

impl PoolSnapshot {
    /// Snapshot archive binary format version (bumped to 3 when `fee_cap_ppm` columns were added
    /// to `AeroV2SoA` and `ClmmSoA`, task 36.2).
    pub const FORMAT_VERSION: u32 = 3;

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
            csr,
            uni_v2: UniV2SoA::default(),
            aero_v2: AeroV2SoA::default(),
            uni_v3: ClmmSoA::default(),
            aero_cl: ClmmSoA::default(),
            uni_v4: UniV4SoA::default(),
            curve_ng: CurveNgSoA::default(),
            balancer: BalancerSoA::default(),
            pendle: PendleLogitSoA::default(),
            erc4626: Erc4626EdgeSoA::default(),
            bitmaps,
        }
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

    /// Serializes this snapshot into an aligned `rkyv` zero-copy byte buffer.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::BitmapIo`] or [`PoolStateError::Archive`] if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec, PoolStateError> {
        let archive = self.to_archive()?;
        rkyv::to_bytes::<RkyvError>(&archive).map_err(|e| PoolStateError::Archive(e.to_string()))
    }

    /// Safely validates `rkyv` layout and all routing invariants before borrowing zero-copy state.
    ///
    /// Checks format version, chain ID, token counts, CSR offset monotonicity/bounds/incidences,
    /// all 9 `SoA` table column lengths & slice ranges, CSR locator <-> `SoA` row bijection, and
    /// Roaring bitmap bounds with zero copies and zero `unsafe`.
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

    /// Validates all structural routing invariants of this in-memory [`PoolSnapshot`].
    ///
    /// Enforces:
    /// - Valid chain ID, token count parity, and unique token addresses;
    /// - CSR offset monotonicity, bounds, and token/pool incidence parity;
    /// - Equal column lengths and valid slice bounds across all 9 `SoA` tables;
    /// - Exact bijection between CSR `pool_locator` rows and `SoA` `pool_ids`;
    /// - Roaring bitmap bounds (`< num_pools`) and per-protocol tag agreement.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Archive`] or [`PoolStateError::Domain`] if any invariant fails.
    pub fn validate_invariants(&self) -> Result<(), PoolStateError> {
        let _chain = Chain::from_chain_id(self.header.chain_id)?;
        validate_tokens_and_csr(&self.tokens, &self.csr)?;
        validate_owned_soa_tables(self)?;
        validate_owned_locators_and_bitmaps(self)?;
        Ok(())
    }

    /// Validates and hydrates an owned [`PoolSnapshot`] from `rkyv` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Archive`] or [`PoolStateError::BitmapIo`] on validation failure.
    pub fn from_rkyv_bytes(bytes: &[u8]) -> Result<Self, PoolStateError> {
        let archive: PoolSnapshotArchive = if bytes.as_ptr().align_offset(16) == 0 {
            let archived = Self::access_archived(bytes)?;
            rkyv::deserialize::<PoolSnapshotArchive, RkyvError>(archived)
                .map_err(|e| PoolStateError::Archive(e.to_string()))?
        } else {
            let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
            aligned.extend_from_slice(bytes);
            let archived = Self::access_archived(aligned.as_slice())?;
            rkyv::deserialize::<PoolSnapshotArchive, RkyvError>(archived)
                .map_err(|e| PoolStateError::Archive(e.to_string()))?
        };
        Self::from_archive(archive)
    }

    /// Persists an `rkyv` snapshot crash-atomically to `path` via sibling temporary file,
    /// `fsync` (`sync_all`), atomic `rename`, and parent-directory `sync_all`.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError`] on serialization or filesystem write/sync/rename error.
    pub fn write_rkyv_file(&self, path: &Path) -> Result<(), PoolStateError> {
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let bytes = self.to_rkyv_bytes()?;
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

        let write_result = (|| -> Result<(), std::io::Error> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(bytes.as_slice())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, path)?;
            let parent_dir = fs::File::open(parent)?;
            parent_dir.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(PoolStateError::Io(err));
        }
        Ok(())
    }

    /// Reads an `rkyv` snapshot file into an aligned buffer suitable for zero-copy
    /// [`Self::access_archived`].
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Io`] on read failure.
    pub fn read_aligned_file(path: &Path) -> Result<AlignedVec, PoolStateError> {
        let raw = fs::read(path)?;
        let mut aligned = AlignedVec::with_capacity(raw.len());
        aligned.extend_from_slice(&raw);
        Ok(aligned)
    }

    fn to_archive(&self) -> Result<PoolSnapshotArchive, PoolStateError> {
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
        ];
        Ok(PoolSnapshotArchive {
            format_version: Self::FORMAT_VERSION,
            header: self.header,
            tokens: self.tokens.clone(),
            csr: self.csr.clone(),
            uni_v2: self.uni_v2.clone(),
            aero_v2: self.aero_v2.clone(),
            uni_v3: self.uni_v3.clone(),
            aero_cl: self.aero_cl.clone(),
            uni_v4: self.uni_v4.clone(),
            curve_ng: self.curve_ng.clone(),
            balancer: self.balancer.clone(),
            pendle: self.pendle.clone(),
            erc4626: self.erc4626.clone(),
            active_pools_bytes: encode_bitmap(&self.bitmaps.active_pools)?,
            by_protocol_bytes,
            hook_safe_pools_bytes: encode_bitmap(&self.bitmaps.hook_safe_pools)?,
            liquid_tier_pools_bytes: encode_bitmap(&self.bitmaps.liquid_tier_pools)?,
            touching_hubs_bytes: encode_bitmap(&self.bitmaps.touching_hubs)?,
        })
    }

    fn from_archive(a: PoolSnapshotArchive) -> Result<Self, PoolStateError> {
        if a.format_version != Self::FORMAT_VERSION {
            return Err(PoolStateError::Archive(format!(
                "unsupported snapshot format_version {}",
                a.format_version
            )));
        }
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
            ],
            hook_safe_pools: decode_bitmap(&a.hook_safe_pools_bytes)?,
            liquid_tier_pools: decode_bitmap(&a.liquid_tier_pools_bytes)?,
            touching_hubs: decode_bitmap(&a.touching_hubs_bytes)?,
        };
        let token_index = build_token_index(&a.tokens);
        let snapshot = Self {
            header: a.header,
            tokens: a.tokens,
            token_index,
            csr: a.csr,
            uni_v2: a.uni_v2,
            aero_v2: a.aero_v2,
            uni_v3: a.uni_v3,
            aero_cl: a.aero_cl,
            uni_v4: a.uni_v4,
            curve_ng: a.curve_ng,
            balancer: a.balancer,
            pendle: a.pendle,
            erc4626: a.erc4626,
            bitmaps,
        };
        snapshot.validate_invariants()?;
        Ok(snapshot)
    }
}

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
    for pair in offsets.windows(2) {
        if let (Some(&a), Some(&b)) = (pair.first(), pair.get(1))
            && a > b
        {
            return Err(PoolStateError::Archive(format!(
                "{name} is not monotonic: {a} > {b}"
            )));
        }
    }
    let last_us = offsets
        .last()
        .copied()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| PoolStateError::Archive(format!("{name} missing final offset")))?;
    if last_us != indices_len {
        return Err(PoolStateError::Archive(format!(
            "{name} terminal offset {last_us} != indices length {indices_len}"
        )));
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

fn validate_tokens_and_csr(tokens: &[TokenMeta], csr: &PoolGraphCsr) -> Result<(), PoolStateError> {
    let num_tokens =
        usize::try_from(csr.num_tokens).map_err(|_| PoolStateError::CapacityExceeded)?;
    let num_pools = usize::try_from(csr.num_pools).map_err(|_| PoolStateError::CapacityExceeded)?;
    if tokens.len() != num_tokens {
        return Err(PoolStateError::Archive(format!(
            "tokens length {} != csr.num_tokens {num_tokens}",
            tokens.len()
        )));
    }
    let mut seen_addrs: HashMap<Address, ()> = HashMap::with_capacity(tokens.len());
    for meta in tokens {
        if seen_addrs.insert(meta.address.to_address(), ()).is_some() {
            return Err(PoolStateError::Archive(format!(
                "duplicate token address {}",
                meta.address.to_address()
            )));
        }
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

    let mut token_degrees = vec![0u32; num_tokens];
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
    for &pid in &csr.token_pool_indices {
        if pid.0 >= csr.num_pools {
            return Err(PoolStateError::Archive(format!(
                "csr.token_pool_indices contains out-of-bounds PoolId({}) >= {}",
                pid.0, csr.num_pools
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
    if snap.uni_v4.pool_keys.len() != snap.uni_v4.clmm.pool_ids.len()
        || snap.uni_v4.hook_policy.len() != snap.uni_v4.clmm.pool_ids.len()
    {
        return Err(PoolStateError::Archive(
            "uni_v4 SoA column length mismatch".to_owned(),
        ));
    }

    validate_owned_multi_coin_and_vault_tables(snap)
}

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
    for &range in &curve.coin_range {
        let _ = validate_range(range, curve.balances.len(), "curve_ng.coin_range")?;
    }

    let balancer = &snap.balancer;
    let bal_len = balancer.pool_ids.len();
    if balancer.addresses.len() != bal_len
        || balancer.token_range.len() != bal_len
        || balancer.swap_fee_wad.len() != bal_len
        || balancer.amplification.len() != bal_len
        || balancer.balances.len() != balancer.weights_wad.len()
        || balancer.balances.len() != balancer.scaling_factors.len()
    {
        return Err(PoolStateError::Archive(
            "balancer SoA column length mismatch".to_owned(),
        ));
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
    let table_pool_ids = |tag: PoolKindTag| -> &[PoolId] {
        match tag {
            PoolKindTag::UniV2 => &snap.uni_v2.pool_ids,
            PoolKindTag::AeroV2 => &snap.aero_v2.pool_ids,
            PoolKindTag::UniV3 => &snap.uni_v3.pool_ids,
            PoolKindTag::AeroCl => &snap.aero_cl.pool_ids,
            PoolKindTag::UniV4 => &snap.uni_v4.clmm.pool_ids,
            PoolKindTag::CurveNg => &snap.curve_ng.pool_ids,
            PoolKindTag::Balancer => &snap.balancer.pool_ids,
            PoolKindTag::Pendle => &snap.pendle.pool_ids,
            PoolKindTag::Erc4626 => &snap.erc4626.pool_ids,
        }
    };

    let mut total_soa_rows: usize = 0;
    for tag in PoolKindTag::ALL {
        total_soa_rows = total_soa_rows
            .checked_add(table_pool_ids(tag).len())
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
        let ids = table_pool_ids(loc.protocol_tag);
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
    }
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
    let mut seen_addrs: HashMap<Address, ()> = HashMap::with_capacity(a.tokens.len());
    for meta in a.tokens.iter() {
        if seen_addrs
            .insert(Address::new(meta.address.0), ())
            .is_some()
        {
            return Err(PoolStateError::Archive(
                "archived snapshot contains duplicate token address".to_owned(),
            ));
        }
    }
    if a.csr.pool_locator.len() != num_pools {
        return Err(PoolStateError::Archive(format!(
            "archived pool_locator length {} != csr.num_pools {num_pools}",
            a.csr.pool_locator.len()
        )));
    }

    let tok_offsets: Vec<u32> = a.csr.token_offsets.iter().map(|v| v.to_native()).collect();
    let pool_offsets: Vec<u32> = a.csr.pool_offsets.iter().map(|v| v.to_native()).collect();
    check_offset_array(
        &tok_offsets,
        num_tokens,
        a.csr.token_pool_indices.len(),
        "archived csr.token_offsets",
    )?;
    check_offset_array(
        &pool_offsets,
        num_pools,
        a.csr.pool_token_indices.len(),
        "archived csr.pool_offsets",
    )?;
    if a.csr.token_pool_indices.len() != a.csr.pool_token_indices.len() {
        return Err(PoolStateError::Archive(
            "archived CSR incidence count mismatch".to_owned(),
        ));
    }

    let mut token_degrees = vec![0u32; num_tokens];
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
    for pid in a.csr.token_pool_indices.iter() {
        if pid.0.to_native() >= num_pools_u32 {
            return Err(PoolStateError::Archive(format!(
                "archived csr.token_pool_indices PoolId({}) >= {num_pools_u32}",
                pid.0.to_native()
            )));
        }
    }
    for (t_idx, &expected_deg) in token_degrees.iter().enumerate() {
        let start = tok_offsets.get(t_idx).copied().unwrap_or(0);
        let end = tok_offsets
            .get(t_idx.saturating_add(1))
            .copied()
            .unwrap_or(0);
        if end.saturating_sub(start) != expected_deg {
            return Err(PoolStateError::Archive(format!(
                "archived CSR degree mismatch for TokenId({t_idx})"
            )));
        }
    }
    Ok(())
}

fn validate_archived_soa_tables(
    archive: &ArchivedPoolSnapshotArchive,
) -> Result<(), PoolStateError> {
    let v2_len = archive.uni_v2.pool_ids.len();
    if archive.uni_v2.addresses.len() != v2_len
        || archive.uni_v2.reserve0.len() != v2_len
        || archive.uni_v2.reserve1.len() != v2_len
        || archive.uni_v2.fee_bps.len() != v2_len
        || archive.uni_v2.gas_overhead.len() != v2_len
    {
        return Err(PoolStateError::Archive(
            "archived uni_v2 column length mismatch".to_owned(),
        ));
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
    if archive.uni_v4.pool_keys.len() != archive.uni_v4.clmm.pool_ids.len()
        || archive.uni_v4.hook_policy.len() != archive.uni_v4.clmm.pool_ids.len()
    {
        return Err(PoolStateError::Archive(
            "archived uni_v4 column length mismatch".to_owned(),
        ));
    }

    validate_archived_multi_coin_and_vault_tables(archive)
}

#[expect(
    clippy::too_many_lines,
    reason = "validates archived CurveNg, Balancer, Pendle, and ERC-4626 SoA column lengths, ranges, and value bounds"
)]
fn validate_archived_multi_coin_and_vault_tables(
    archive: &ArchivedPoolSnapshotArchive,
) -> Result<(), PoolStateError> {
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
        || balancer.balances.len() != balancer.weights_wad.len()
        || balancer.balances.len() != balancer.scaling_factors.len()
    {
        return Err(PoolStateError::Archive(
            "archived balancer column length mismatch".to_owned(),
        ));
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

fn validate_archived_snapshot(archive: &ArchivedPoolSnapshotArchive) -> Result<(), PoolStateError> {
    let fmt_ver = archive.format_version.to_native();
    if fmt_ver != PoolSnapshot::FORMAT_VERSION {
        return Err(PoolStateError::Archive(format!(
            "unsupported archived snapshot format_version {fmt_ver}"
        )));
    }
    let _chain = Chain::from_chain_id(archive.header.chain_id.to_native())?;
    validate_archived_csr(archive)?;
    validate_archived_soa_tables(archive)?;
    validate_archived_locators_and_bitmaps(archive)
}

fn validate_archived_locators_and_bitmaps(
    archive: &ArchivedPoolSnapshotArchive,
) -> Result<(), PoolStateError> {
    let table_pool_ids = |tag: PoolKindTag| -> &[crate::ids::ArchivedPoolId] {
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
        }
    };

    let num_pools_u32 = archive.csr.num_pools.to_native();
    let num_pools_us =
        usize::try_from(num_pools_u32).map_err(|_| PoolStateError::CapacityExceeded)?;
    let mut total_soa_rows: usize = 0;
    for tag in PoolKindTag::ALL {
        total_soa_rows = total_soa_rows
            .checked_add(table_pool_ids(tag).len())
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
        let ids = table_pool_ids(tag);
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

    let active = decode_bitmap(archive.active_pools_bytes.as_slice())?;
    let hook_safe = decode_bitmap(archive.hook_safe_pools_bytes.as_slice())?;
    let liquid = decode_bitmap(archive.liquid_tier_pools_bytes.as_slice())?;
    let hubs = decode_bitmap(archive.touching_hubs_bytes.as_slice())?;
    validate_bitmap_bounds(&active, num_pools_u32, "archived active_pools")?;
    validate_bitmap_bounds(&hook_safe, num_pools_u32, "archived hook_safe_pools")?;
    validate_bitmap_bounds(&liquid, num_pools_u32, "archived liquid_tier_pools")?;
    validate_bitmap_bounds(&hubs, num_pools_u32, "archived touching_hubs")?;

    for tag in PoolKindTag::ALL {
        if let Some(raw_bm) = archive.by_protocol_bytes.get(tag.index()) {
            let bm = decode_bitmap(raw_bm.as_slice())?;
            validate_bitmap_bounds(&bm, num_pools_u32, "archived by_protocol")?;
            for pid in &bm {
                let idx = usize::try_from(pid).map_err(|_| PoolStateError::CapacityExceeded)?;
                let Some(loc) = archive.csr.pool_locator.get(idx) else {
                    return Err(PoolStateError::Archive(format!(
                        "archived by_protocol[{tag:?}] contains invalid PoolId({pid})"
                    )));
                };
                if archived_tag_to_native(&loc.protocol_tag) != tag {
                    return Err(PoolStateError::Archive(format!(
                        "archived by_protocol[{tag:?}] contains PoolId({pid}) with wrong protocol"
                    )));
                }
            }
        }
    }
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

fn encode_bitmap(bm: &RoaringBitmap) -> Result<Vec<u8>, PoolStateError> {
    let mut buf = Vec::with_capacity(bm.serialized_size());
    bm.serialize_into(&mut buf)
        .map_err(|e| PoolStateError::BitmapIo(e.to_string()))?;
    Ok(buf)
}

fn decode_bitmap(bytes: &[u8]) -> Result<RoaringBitmap, PoolStateError> {
    RoaringBitmap::deserialize_from(bytes).map_err(|e| PoolStateError::BitmapIo(e.to_string()))
}
