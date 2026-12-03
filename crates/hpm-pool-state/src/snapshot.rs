//! Immutable [`PoolSnapshot`] combining dense tokens, CSR hypergraph, orthogonal
//! [`PoolVenueMeta`], all 14 `SoA` tables, Roaring bitmaps for O(1) subgraph pruning, and safe
//! `rkyv` zero-copy persistence.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::Address;
use hashbrown::HashMap;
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
    /// # Errors
    ///
    /// Returns [`PoolStateError::BitmapIo`] or [`PoolStateError::Archive`] if serialization fails.
    pub fn to_rkyv_bytes(&self) -> Result<AlignedVec, PoolStateError> {
        let archive_ref = self.to_archive_ref()?;
        rkyv::to_bytes::<RkyvError>(&archive_ref)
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
        let _chain = Chain::from_chain_id(self.header.chain_id)?;
        validate_tokens_and_csr(&self.tokens, &self.csr)?;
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
        let (archive, migrated) =
            match rkyv::access::<ArchivedPoolSnapshotArchive, RkyvError>(bytes) {
                Ok(archived) if archived.format_version.to_native() == Self::FORMAT_VERSION => {
                    validate_archived_snapshot(archived)?;
                    let archive = rkyv::deserialize::<PoolSnapshotArchive, RkyvError>(archived)
                        .map_err(|error| PoolStateError::Archive(error.to_string()))?;
                    (archive, false)
                }
                previous => (
                    legacy::decode(bytes).map_err(|legacy_error| {
                        previous.map_or(legacy_error, |archived| {
                            PoolStateError::Archive(format!(
                                "unsupported archived snapshot format_version {}",
                                archived.format_version.to_native()
                            ))
                        })
                    })?,
                    true,
                ),
            };
        let mut snapshot = Self::from_archive(archive)?;
        if migrated {
            legacy::clear_incomplete_eligibility(&mut snapshot);
        }
        Ok(snapshot)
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
        let token_index = build_token_index(&a.tokens);
        let snapshot = Self {
            header: a.header,
            tokens: a.tokens,
            token_index,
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

fn check_optional_col_len(len: usize, expected: usize, label: &str) -> Result<(), PoolStateError> {
    if len != 0 && len != expected {
        return Err(PoolStateError::Archive(format!(
            "{label} column length {len} must be 0 or {expected}"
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
    check_optional_col_len(len_01, rows, &format!("{name}.protocol_fee_01_ppm"))?;
    check_optional_col_len(len_10, rows, &format!("{name}.protocol_fee_10_ppm"))?;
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
        check_optional_col_len(len, n, &format!("{name}.{field}"))?;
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
            PoolKindTag::CurveCrypto => &snap.curve_crypto.pool_ids,
            PoolKindTag::GyroElliptic => &snap.gyro.pool_ids,
            PoolKindTag::DiscreteBin => &snap.discrete_bin.pool_ids,
            PoolKindTag::ProactivePmm => &snap.proactive_pmm.pool_ids,
            PoolKindTag::ShiftedCp => &snap.shifted_cp.pool_ids,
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
        check_optional_col_len(len, n, &format!("archived {name}.{field}"))?;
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
            PoolKindTag::CurveCrypto => archive.curve_crypto.pool_ids.as_slice(),
            PoolKindTag::GyroElliptic => archive.gyro.pool_ids.as_slice(),
            PoolKindTag::DiscreteBin => archive.discrete_bin.pool_ids.as_slice(),
            PoolKindTag::ProactivePmm => archive.proactive_pmm.pool_ids.as_slice(),
            PoolKindTag::ShiftedCp => archive.shifted_cp.pool_ids.as_slice(),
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
