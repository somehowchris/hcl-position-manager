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
use crate::ids::{B256Bytes, PoolFlags, PoolId, PoolKindTag, PoolStateError, TokenId, TokenMeta};
use crate::soa::{
    AeroV2SoA, BalancerSoA, ClmmSoA, CurveNgSoA, Erc4626EdgeSoA, PendleLogitSoA, UniV2SoA, UniV4SoA,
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
    /// Snapshot archive binary format version.
    pub const FORMAT_VERSION: u32 = 1;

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

    /// Safely validates and borrows an [`ArchivedPoolSnapshotArchive`] directly from `bytes`
    /// with ZERO copies and ZERO `unsafe` code (`rkyv::access` + `bytecheck`)!
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Archive`] if `bytes` are corrupted, misaligned, or invalid.
    pub fn access_archived(bytes: &[u8]) -> Result<&ArchivedPoolSnapshotArchive, PoolStateError> {
        rkyv::access::<ArchivedPoolSnapshotArchive, RkyvError>(bytes)
            .map_err(|e| PoolStateError::Archive(e.to_string()))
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
    /// `fsync` (`sync_all`), and atomic `rename`.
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
        Ok(Self {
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
        })
    }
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
