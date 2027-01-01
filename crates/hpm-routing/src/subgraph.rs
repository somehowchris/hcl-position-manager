//! Stage 1 — Roaring Bitmap + CSR Subgraph Pruning inside a reusable `bumpalo::Bump` scratchpad
//! (`SPEC-06 §3.4 & §5.1`, `< 5 µs` bitmap pruning).
//!
//! Uses decimal- and price-hint-normalized pool depth scoring across all 14 [`PoolKindTag`]
//! partitions, unions direct-pool gas-adjusted net-rate pre-screening with normalized depth,
//! retains `Top-3` parallel `(mid -> dst)` hub edges for 2nd-hop multi-pool splits, and honors
//! both [`ProtocolMask`] and [`ProtocolIdMask`] exclusions plus [`PathFamilies`] constraints.

use std::sync::Arc;

use alloy_primitives::{U256, U512};
use bumpalo::Bump;
use bumpalo::collections::Vec as BumpVec;
use hashbrown::HashMap;
use hpm_domain::{Chain, ProtocolId, ProtocolIdMask, ProtocolVersion, SwapWireAbi};
use hpm_pool_state::{
    AddressBytes, B256Bytes, ClmmFlavor, ClmmSoA, NO_LINKED_POOL, PoolFlags, PoolId, PoolKindTag,
    PoolSnapshot, SubgraphFilterFlags, TokenId, UniV2Flavor,
};
use roaring::RoaringBitmap;
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::gas::{GasContext, ResolvedGasPricer, estimate_screen_fee};
use crate::num::{pow10_u128, pow10_u256};
use crate::replay::{PreparedHopQuoteCache, SnapshotView};
use crate::types::{PathFamilies, ProtocolMask, default_protocol_id};

/// Maximum candidate pools retained for Stage-2 convex optimization (`SPEC-06 §5.1`).
pub const MAX_CANDIDATE_POOLS: usize = 64;

/// Maximum simple candidate paths retained for Stage-2/3 split optimization (`SPEC-06 §5.1`).
pub const MAX_CANDIDATE_PATHS: usize = 48;

/// Maximum direct parallel 1-hop pools retained between `(src, dst)` before multi-hop expansion.
const MAX_DIRECT_POOLS: usize = 24;

/// Maximum direct 1-hop pools selected by normalized depth before unioning with net-rate picks.
const MAX_DIRECT_DEPTH_POOLS: usize = 16;

/// Maximum direct 1-hop pools selected by gas-adjusted net rate before unioning with depth picks.
const MAX_DIRECT_RATE_POOLS: usize = 12;

/// Maximum best pools explored per intermediate frontier token to bound high-degree hub scans.
const MAX_HUB_OUT_EDGES: usize = 16;

/// Parallel `(mid -> dst)` pools retained per intermediate token so 2nd-hop multi-pool splits
/// survive Stage-1 pruning into Stage-2/3.
const TOP_DST_POOLS_PER_MID: usize = 3;

/// Legacy fallback calldata bytes per leg when `venue_meta` is absent.
const FALLBACK_LEG_CALLDATA_BYTES: u64 = 160;

/// Token degree above which a token is classified as a high-degree liquidity hub.
const HIGH_DEGREE_HUB_THRESHOLD: usize = 64;

/// Maximum degree of `dst` for eager backward table population; higher-degree destinations
/// resolve `(mid -> dst)` edges lazily on demand via the pair index.
const SMALL_DST_DEGREE_LIMIT: usize = 256;

/// Maximum eligible non-hub edges scanned on a high-degree hub during a `dst`-constrained hop
/// once at least one valid candidate path to `dst` has already been found.
const MAX_HUB_NON_HUB_SCAN: usize = 256;

/// Maximum token arity expanded directly into the canonical `(token_a, token_b)` pair index.
const PAIR_INDEX_MAX_TOKENS: usize = 8;

/// Sentinel stored in [`SortedAdjEdge::other_token`] for pools whose token list is not a simple
/// 2-token pair (e.g. 3+ coin Curve or Balancer pools).
const MULTI_TOKEN_SENTINEL: TokenId = TokenId(u32::MAX);

/// Log2-compressed depth bonus (`+0.25` in `bit_len << 52` units ≈ `+19%` effective depth)
/// awarded to true hub-to-hub edges so equal-depth hub bridges strictly outrank dead-end tails
/// without allowing dust hub pools to outrank deep pools.
const HUB_LOG2_BONUS: u64 = 1u64 << 50;

#[inline]
const fn apply_hub_log2_bonus(base_score: u64) -> u64 {
    if base_score >= (1u64 << 52) {
        base_score.saturating_add(HUB_LOG2_BONUS)
    } else {
        base_score
    }
}

/// Stride per Stage-1 pass for the generation-stamped backward table (`disconnected`,
/// `connected_unrated`, `connected_rated`, `unresolved_neighbor`).
const DST_GEN_STRIDE: u32 = 4;

/// Optional trade-size and gas context for Stage-1 direct-pool gas-adjusted net-rate pre-screening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectScreenContext {
    /// Trade input quantity in smallest units of `src`.
    pub amount_in: U256,
    /// Pinned fee model and execution backend.
    pub gas: GasContext,
}

/// Reusable arena scratchpad eliminating per-solve global heap thrash (`SPEC-06 §3.5`, `ADR-024`).
///
/// Also caches per-snapshot Stage-1 acceleration indices (`executable_venue_pools` `RoaringBitmap`,
/// per-[`ProtocolId`] bitmaps, precomputed normalized depth scores, depth-sorted CSR adjacency
/// partitioned by hub-to-hub edges, and canonical `(token_a, token_b)` pair lookups) with exact
/// O(1) invalidation keyed on [`PoolSnapshot::instance_id`], [`PoolSnapshot::venue_meta_revision`],
/// [`PoolSnapshot::state_revision`], and structural header/buffer metadata (zero lossy sampling).
#[derive(Debug)]
pub struct RoutingScratchpad {
    arena: Bump,
    /// Per-token generation stamps for O(1)-reset sparse backward reachability tables.
    dst_gen: Vec<u32>,
    dst_gen_cur: u32,
    best_to_dst: Vec<[(PoolId, u64); TOP_DST_POOLS_PER_MID]>,
    /// Per-token 1-based slot index into `overflow_mids` (`0` = no overflow yet in current gen).
    dst_overflow_slot: Vec<u32>,
    /// Cached per-snapshot venue executability & per-`ProtocolId` Roaring bitmaps.
    venue_index: Option<VenueRoutingIndex>,
    /// CSR IDs of pools with tick or bin pages. Never caches coverage or eligibility.
    page_pools: Option<(VenueIndexFingerprint, RoaringBitmap)>,
    /// Whether any pool exceeds the pair index arity, for direct-only sources.
    wide_pools: Option<(DepthIndexFingerprint, bool)>,
    /// Cached per-snapshot depth-sorted CSR & pair index.
    graph_index: Option<Arc<GraphRoutingIndex>>,
    /// Optional shared base graph index with sparse post-swap live depth overrides (used by
    /// multi-trade portfolio search over `PoolStateUndoLog`-mutated working snapshots).
    shared_overlay: Option<SharedGraphOverlay>,
}

#[derive(Debug)]
struct SharedGraphOverlay {
    depth_fp: DepthIndexFingerprint,
    graph: Arc<GraphRoutingIndex>,
    mutated_pools: SmallVec<[(PoolId, u64); 16]>,
}

impl Default for RoutingScratchpad {
    fn default() -> Self {
        Self::new()
    }
}

impl RoutingScratchpad {
    /// Creates a new reusable scratchpad pre-sized for a 64-pool / 48-path subgraph solve.
    #[must_use]
    pub fn new() -> Self {
        Self {
            arena: Bump::with_capacity(128 * 1024),
            dst_gen: Vec::new(),
            dst_gen_cur: 0,
            best_to_dst: Vec::new(),
            dst_overflow_slot: Vec::new(),
            venue_index: None,
            page_pools: None,
            wide_pools: None,
            graph_index: None,
            shared_overlay: None,
        }
    }

    /// Creates a scratchpad with an explicit initial byte capacity.
    #[must_use]
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            arena: Bump::with_capacity(bytes),
            dst_gen: Vec::new(),
            dst_gen_cur: 0,
            best_to_dst: Vec::new(),
            dst_overflow_slot: Vec::new(),
            venue_index: None,
            page_pools: None,
            wide_pools: None,
            graph_index: None,
            shared_overlay: None,
        }
    }

    /// Resets the internal bump allocator in O(1) without releasing backing pages.
    pub fn reset(&mut self) {
        self.arena.reset();
    }

    /// Borrows the underlying `bumpalo::Bump` arena.
    #[must_use]
    pub const fn bump(&self) -> &Bump {
        &self.arena
    }

    /// Prebuilds both the cached venue executability bitmap index and the depth-sorted CSR graph
    /// index for `snapshot` so subsequent solves pay zero cold-build latency.
    pub fn prebuild_index(&mut self, snapshot: &PoolSnapshot) {
        let _ = self.ensure_venue_index(snapshot);
        let _ = self.ensure_graph_index(snapshot);
    }

    /// Drops the cached venue, page-pool and graph indices.
    ///
    /// Normally unnecessary because cached indices are keyed by [`PoolSnapshot::instance_id`],
    /// [`PoolSnapshot::venue_meta_revision`], and [`PoolSnapshot::state_revision`]; exposed as an
    /// explicit escape hatch if a caller mutates `pub` fields on [`PoolSnapshot`] directly without
    /// invoking [`PoolSnapshot::bump_state_revision`] or
    /// [`PoolSnapshot::bump_venue_meta_revision`].
    pub fn invalidate_cache(&mut self) {
        self.venue_index = None;
        self.page_pools = None;
        self.wide_pools = None;
        self.graph_index = None;
        self.shared_overlay = None;
    }

    /// Filter only the hydration probe. The full graph can use a V2 pool
    /// to reach a missing page. Borrow the original set for the fallback scan.
    pub(crate) fn route_page_candidates<'a>(
        &mut self,
        snapshot: &PoolSnapshot,
        eligible: &'a RoaringBitmap,
    ) -> std::borrow::Cow<'a, RoaringBitmap> {
        let locators = &snapshot.csr.pool_locator;
        let count = usize::try_from(eligible.len()).unwrap_or(usize::MAX);
        // Avoid a full locator pass for selective requests or page-heavy snapshots.
        // Table sizes only choose the algorithm, never which IDs are checked.
        let page_rows = snapshot
            .uni_v3
            .pool_ids
            .len()
            .saturating_add(snapshot.aero_cl.pool_ids.len())
            .saturating_add(snapshot.uni_v4.clmm.pool_ids.len())
            .saturating_add(snapshot.discrete_bin.pool_ids.len());
        if count < locators.len() / 4 || page_rows >= count.div_ceil(2) {
            return std::borrow::Cow::Borrowed(eligible);
        }

        let fp = VenueIndexFingerprint::compute(snapshot);
        if self.page_pools.as_ref().is_some_and(|(key, _)| *key != fp) {
            self.page_pools = None;
        }
        let (_, ids) = self.page_pools.get_or_insert_with(|| {
            // Match the authority used by PoolSnapshot::needs_route_pages even
            // when a manually constructed by_protocol bitmap disagrees with it.
            let ids = locators
                .iter()
                .enumerate()
                .filter_map(|(idx, loc)| match loc.protocol_tag {
                    PoolKindTag::UniV3
                    | PoolKindTag::AeroCl
                    | PoolKindTag::UniV4
                    | PoolKindTag::DiscreteBin => u32::try_from(idx).ok(),
                    _ => None,
                })
                .collect();
            (fp, ids)
        });
        std::borrow::Cow::Owned(&*ids & eligible)
    }

    /// Intersects `eligible` with the cached precomputed `executable_venue_pools` `RoaringBitmap`
    /// for `snapshot` in O(bitmap) time (~2 µs warm).
    pub fn retain_executable_venues(
        &mut self,
        snapshot: &PoolSnapshot,
        eligible: &mut RoaringBitmap,
    ) {
        if eligible.is_empty() {
            return;
        }
        let venue = self.ensure_venue_index(snapshot);
        venue.retain_executable_venues(eligible);
    }

    /// Intersects `PoolSnapshot` Roaring bitmaps and filters out `exclude_protocol_ids` in
    /// O(bitmap) time using cached per-[`ProtocolId`] `RoaringBitmap` indices.
    #[must_use]
    pub fn filter_eligible_pools_for_request(
        &mut self,
        snapshot: &PoolSnapshot,
        exclude_protocols: ProtocolMask,
        exclude_protocol_ids: ProtocolIdMask,
        filter_flags: SubgraphFilterFlags,
        allowed_pools: Option<&RoaringBitmap>,
    ) -> RoaringBitmap {
        let mut eligible = snapshot
            .bitmaps
            .eligible_pools(exclude_protocols.allowed_complement(), filter_flags);
        if let Some(allowed) = allowed_pools {
            eligible &= allowed;
        }
        if !exclude_protocol_ids.is_empty() && !eligible.is_empty() {
            let venue = self.ensure_venue_index(snapshot);
            venue.exclude_protocol_ids(snapshot, exclude_protocol_ids, &mut eligible);
        }
        eligible
    }

    fn ensure_venue_index(&mut self, snapshot: &PoolSnapshot) -> &VenueRoutingIndex {
        let fp = VenueIndexFingerprint::compute(snapshot);
        let needs_rebuild = self
            .venue_index
            .as_ref()
            .is_none_or(|cached| cached.fp != fp);
        if needs_rebuild {
            self.venue_index = Some(VenueRoutingIndex::build_with_fp(snapshot, fp));
        }
        // Guaranteed `Some` immediately after the rebuild branch above.
        self.venue_index
            .get_or_insert_with(|| VenueRoutingIndex::build_with_fp(snapshot, fp))
    }

    /// The indexed walk expands no intermediate tokens when every source pool
    /// is a simple pair with the destination. Keep the direct depth shortlist
    /// untruncated so that its tie ordering is independent of CSR input order.
    fn direct_only_scans(
        &mut self,
        snapshot: &PoolSnapshot,
        eligible: &RoaringBitmap,
        query: PathQuery,
    ) -> Option<u32> {
        let PathQuery {
            src, dst, max_hops, ..
        } = query;
        let source = snapshot.pools_for_token(src)?;
        let destination = snapshot.pools_for_token(dst)?;
        if !(1..=4).contains(&max_hops)
            || source.is_empty()
            || source.len() > MAX_DIRECT_DEPTH_POOLS
            || source.len() > destination.len()
            // High-degree destinations also benefit from indexed gas pricing.
            || destination.len() > HIGH_DEGREE_HUB_THRESHOLD.min(SMALL_DST_DEGREE_LIMIT)
            || !source.is_sorted_by(|a, b| a < b)
            || !source.iter().all(|&pid| {
                snapshot.csr.tokens_for_pool(pid).is_some_and(|tokens| {
                    tokens == [src, dst] || tokens == [dst, src]
                })
            })
        {
            return None;
        }
        if max_hops == 1 {
            return Some(0);
        }

        // Preserve the indexed walk's eager destination scan. With wide pools it
        // resolves this row lazily, and there are no intermediate tokens to resolve.
        if self.has_wide_pools(snapshot)? {
            return Some(0);
        }
        let scanned = destination
            .iter()
            .filter(|&&pid| eligible.contains(pid.0) && normalized_pool_score(snapshot, pid) > 0)
            .count();
        u32::try_from(scanned).ok()
    }

    fn has_wide_pools(&mut self, snapshot: &PoolSnapshot) -> Option<bool> {
        let fp = DepthIndexFingerprint::compute(snapshot);
        if self.wide_pools.is_some_and(|(key, _)| key != fp) {
            self.wide_pools = None;
        }
        let limit = u32::try_from(PAIR_INDEX_MAX_TOKENS).ok()?;
        let (_, wide) = self.wide_pools.get_or_insert_with(|| {
            let wide = snapshot
                .csr
                .pool_offsets
                .windows(2)
                .any(|pair| matches!(pair, [start, end] if end.saturating_sub(*start) > limit));
            (fp, wide)
        });
        Some(*wide)
    }

    pub(crate) fn ensure_graph_index(&mut self, snapshot: &PoolSnapshot) -> Arc<GraphRoutingIndex> {
        let fp = DepthIndexFingerprint::compute(snapshot);
        let needs_rebuild = self
            .graph_index
            .as_ref()
            .is_none_or(|cached| cached.fp != fp);
        if needs_rebuild {
            self.graph_index = Some(Arc::new(GraphRoutingIndex::build_with_fp(snapshot, fp)));
        }
        let cached = self
            .graph_index
            .get_or_insert_with(|| Arc::new(GraphRoutingIndex::build_with_fp(snapshot, fp)));
        Arc::clone(cached)
    }

    /// Install the complete set of live score overrides for the next prefix evaluation,
    /// including any linked pools. Extraction can then skip rediscovering them from the view.
    pub(crate) fn set_shared_graph_overlay(
        &mut self,
        working_snapshot: &PoolSnapshot,
        graph: Arc<GraphRoutingIndex>,
        mutated_pools: &[(PoolId, u64)],
    ) {
        let depth_fp = DepthIndexFingerprint::compute(working_snapshot);
        let mut copied: SmallVec<[(PoolId, u64); 16]> =
            SmallVec::with_capacity(mutated_pools.len());
        copied.extend_from_slice(mutated_pools);
        self.shared_overlay = Some(SharedGraphOverlay {
            depth_fp,
            graph,
            mutated_pools: copied,
        });
    }

    pub(crate) fn clear_shared_graph_overlay(&mut self) {
        self.shared_overlay = None;
    }

    /// Advances the sparse backward-table generation in O(1), growing backing storage only when
    /// encountering a larger snapshot token universe.
    fn next_dst_gen(&mut self, num_tokens: usize) -> u32 {
        let next = self.dst_gen_cur.checked_add(DST_GEN_STRIDE);
        if let Some(val) = next
            && val <= u32::MAX.saturating_sub(DST_GEN_STRIDE)
        {
            self.dst_gen_cur = val;
        } else {
            self.dst_gen.fill(0);
            self.dst_gen_cur = DST_GEN_STRIDE;
        }
        if self.dst_gen.len() < num_tokens {
            let empty_top3 = [(PoolId(u32::MAX), 0u64); TOP_DST_POOLS_PER_MID];
            self.dst_gen.resize(num_tokens, 0);
            self.best_to_dst.resize(num_tokens, empty_top3);
            self.dst_overflow_slot.resize(num_tokens, 0);
        }
        self.dst_gen_cur
    }
}

/// Directed hop along a candidate simple route path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathHop {
    /// Dense pool handle.
    pub pool_id: PoolId,
    /// Input token entering this pool.
    pub token_in: TokenId,
    /// Output token leaving this pool.
    pub token_out: TokenId,
}

/// Cycle-free simple path from `src` to `dst` of length `1..=max_hops`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidatePath {
    /// Ordered hops (`1..=4`).
    pub hops: SmallVec<[PathHop; 4]>,
    /// Heuristic normalized liquidity/depth ranking score used strictly for Stage-1 pruning.
    pub heuristic_score: u64,
}

/// Pruned candidate subgraph produced by Stage 1 (`|pools| <= 64`, `|paths| <= 48`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateSubgraph {
    /// Source token.
    pub src: TokenId,
    /// Destination token.
    pub dst: TokenId,
    /// Distinct candidate pools retained (`<= 64`), sorted by `PoolId`.
    pub pools: SmallVec<[PoolId; MAX_CANDIDATE_POOLS]>,
    /// Distinct candidate simple paths (`<= 48`).
    pub paths: SmallVec<[CandidatePath; MAX_CANDIDATE_PATHS]>,
    /// Number of eligible pools scanned during pruning (for telemetry).
    pub pools_scanned: u32,
}

/// Intersects `PoolSnapshot` Roaring bitmaps (`active_pools`, `hook_safe_pools`,
/// `liquid_tier_pools`, `by_protocol`) via SIMD bitwise AND (`< 5 µs` on 10k+ pools).
///
/// When the caller restricts routing to an allowlist (venue eligibility), the result is also
/// intersected with `allowed_pools`.
#[must_use]
pub fn filter_eligible_pools(
    snapshot: &PoolSnapshot,
    exclude_protocols: ProtocolMask,
    filter_flags: SubgraphFilterFlags,
    allowed_pools: Option<&RoaringBitmap>,
) -> RoaringBitmap {
    filter_eligible_pools_for_request(
        snapshot,
        exclude_protocols,
        ProtocolIdMask::NONE,
        filter_flags,
        allowed_pools,
    )
}

fn filter_eligible_by_iter(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    exclude_protocol_ids: ProtocolIdMask,
) -> RoaringBitmap {
    RoaringBitmap::from_sorted_iter(eligible.iter().filter(|&pid_u32| {
        let pid = PoolId(pid_u32);
        let protocol_id = snapshot.venue_meta(pid).map_or_else(
            || {
                snapshot
                    .csr
                    .locator(pid)
                    .map_or(ProtocolId::UniswapV2, |loc| {
                        default_protocol_id(loc.protocol_tag)
                    })
            },
            |meta| meta.protocol_id,
        );
        !exclude_protocol_ids.contains(protocol_id)
    }))
    .unwrap_or_default()
}

fn oob_excluded_iter(
    eligible: &RoaringBitmap,
    total_indexed: usize,
    exclude_protocol_ids: ProtocolIdMask,
) -> impl Iterator<Item = u32> + '_ {
    let start_opt = exclude_protocol_ids
        .contains(ProtocolId::UniswapV2)
        .then(|| u32::try_from(total_indexed).ok())
        .flatten()
        .filter(|&start_u32| eligible.max().is_some_and(|m| m >= start_u32));
    start_opt
        .into_iter()
        .flat_map(move |start_u32| eligible.range(start_u32..))
}

/// Intersects `PoolSnapshot` Roaring bitmaps and additionally filters out any pool whose
/// [`ProtocolId`] (from `snapshot.venue_meta(pid)` or [`default_protocol_id`] fallback) is set in
/// `exclude_protocol_ids`.
#[must_use]
pub fn filter_eligible_pools_for_request(
    snapshot: &PoolSnapshot,
    exclude_protocols: ProtocolMask,
    exclude_protocol_ids: ProtocolIdMask,
    filter_flags: SubgraphFilterFlags,
    allowed_pools: Option<&RoaringBitmap>,
) -> RoaringBitmap {
    let mut eligible = snapshot
        .bitmaps
        .eligible_pools(exclude_protocols.allowed_complement(), filter_flags);
    if let Some(allowed) = allowed_pools {
        eligible &= allowed;
    }
    if exclude_protocol_ids.is_empty() || eligible.is_empty() {
        return eligible;
    }

    let exclude_oob_default = exclude_protocol_ids.contains(ProtocolId::UniswapV2);
    let mut excluded_tag_mask = 0u16;
    for tag in PoolKindTag::ALL {
        if exclude_protocol_ids.contains(default_protocol_id(tag)) {
            excluded_tag_mask |= tag.mask_bit();
        }
    }

    if snapshot.venue_meta.is_empty() {
        if excluded_tag_mask == 0 && !exclude_oob_default {
            return eligible;
        }
        let elig_len = usize::try_from(eligible.len()).unwrap_or(usize::MAX);
        let loc_len = snapshot.csr.pool_locator.len();
        if elig_len.saturating_mul(2) < loc_len {
            return filter_eligible_by_iter(snapshot, &eligible, exclude_protocol_ids);
        }
        let excluded_bm = RoaringBitmap::from_sorted_iter(
            snapshot
                .csr
                .pool_locator
                .iter()
                .enumerate()
                .filter_map(|(idx, loc)| {
                    ((excluded_tag_mask & loc.protocol_tag.mask_bit()) != 0)
                        .then(|| u32::try_from(idx).ok())
                        .flatten()
                })
                .chain(oob_excluded_iter(&eligible, loc_len, exclude_protocol_ids)),
        )
        .unwrap_or_default();
        if !excluded_bm.is_empty() {
            core::ops::SubAssign::sub_assign(&mut eligible, &excluded_bm);
        }
        return eligible;
    }

    let elig_len = usize::try_from(eligible.len()).unwrap_or(usize::MAX);
    let meta_len = snapshot.venue_meta.len();
    let loc_len = snapshot.csr.pool_locator.len();
    let total_indexed = meta_len.max(loc_len);
    if elig_len.saturating_mul(2) < total_indexed {
        return filter_eligible_by_iter(snapshot, &eligible, exclude_protocol_ids);
    }

    let meta_iter = snapshot
        .venue_meta
        .iter()
        .enumerate()
        .filter_map(|(idx, meta)| {
            exclude_protocol_ids
                .contains(meta.protocol_id)
                .then(|| u32::try_from(idx).ok())
                .flatten()
        });
    let tail_iter = snapshot
        .csr
        .pool_locator
        .get(meta_len..loc_len)
        .unwrap_or_default()
        .iter()
        .enumerate()
        .filter_map(move |(offset, loc)| {
            (excluded_tag_mask != 0 && (excluded_tag_mask & loc.protocol_tag.mask_bit()) != 0)
                .then(|| u32::try_from(meta_len.saturating_add(offset)).ok())
                .flatten()
        });
    let excluded_bm = RoaringBitmap::from_sorted_iter(meta_iter.chain(tail_iter).chain(
        oob_excluded_iter(&eligible, total_indexed, exclude_protocol_ids),
    ))
    .unwrap_or_default();
    if !excluded_bm.is_empty() {
        core::ops::SubAssign::sub_assign(&mut eligible, &excluded_bm);
    }
    eligible
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct VenueExecKey {
    protocol_id: ProtocolId,
    pool_kind: PoolKindTag,
    wire_abi: SwapWireAbi,
    version: ProtocolVersion,
    venue_anchor: AddressBytes,
}

fn is_venue_executable(chain: Chain, key: VenueExecKey) -> bool {
    use hpm_protocols::amm_registry::{
        AMM_VENUES, factory_registry_for_protocol_wire_indexed, is_executable_descriptor,
        venue_by_factory_indexed,
    };
    let anchor = key.venue_anchor.to_address();
    if anchor.is_zero() {
        return false;
    }
    let matches_meta = |venue: &hpm_protocols::amm_registry::AmmVenueDescriptor| {
        venue.protocol_id == key.protocol_id
            && venue.version == key.version
            && venue.wire_abi == key.wire_abi
            && venue.pool_kind == key.pool_kind
            && is_executable_descriptor(venue)
    };
    let exact = match venue_by_factory_indexed(chain, anchor) {
        None => false,
        Some(venue) if matches_meta(venue) => true,
        Some(_) => AMM_VENUES.iter().any(|venue| {
            venue.chain == chain && venue.factory_or_vault == anchor && matches_meta(venue)
        }),
    };
    exact
        || factory_registry_for_protocol_wire_indexed(chain, key.protocol_id, key.wire_abi)
            .is_some()
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
const fn fnv_mix(h: u64, v: u64) -> u64 {
    (h ^ v).wrapping_mul(FNV_PRIME)
}

#[inline]
fn fnv_mix_slice_meta<T>(mut h: u64, slice: &[T]) -> u64 {
    h = fnv_mix(h, u64::try_from(slice.len()).unwrap_or(0));
    fnv_mix(h, u64::try_from(slice.as_ptr().addr()).unwrap_or(0))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VenueIndexFingerprint {
    instance_id: u64,
    venue_meta_revision: u64,
    chain_id: u64,
    block_number: u64,
    block_hash: B256Bytes,
    num_tokens: u32,
    num_pools: u32,
    locator_ptr: usize,
    locator_len: usize,
    venue_meta_ptr: usize,
    venue_meta_len: usize,
}

impl VenueIndexFingerprint {
    #[inline]
    fn compute(snapshot: &PoolSnapshot) -> Self {
        let locators = &snapshot.csr.pool_locator;
        let metas = &snapshot.venue_meta;
        Self {
            instance_id: snapshot.instance_id(),
            venue_meta_revision: snapshot.venue_meta_revision(),
            chain_id: snapshot.header.chain_id,
            block_number: snapshot.header.block_number,
            block_hash: snapshot.header.block_hash,
            num_tokens: snapshot.csr.num_tokens,
            num_pools: snapshot.csr.num_pools,
            locator_ptr: locators.as_ptr().addr(),
            locator_len: locators.len(),
            venue_meta_ptr: metas.as_ptr().addr(),
            venue_meta_len: metas.len(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DepthIndexFingerprint {
    venue_fp: VenueIndexFingerprint,
    state_revision: u64,
    timestamp: u64,
    tokens_ptr: usize,
    tokens_len: usize,
    token_pool_ptr: usize,
    token_pool_len: usize,
    pool_token_ptr: usize,
    pool_token_len: usize,
    active_len: u64,
    hook_safe_len: u64,
    liquid_tier_len: u64,
    touching_hubs_len: u64,
    soa_structural_hash: u64,
}

impl DepthIndexFingerprint {
    #[inline]
    fn compute(snapshot: &PoolSnapshot) -> Self {
        let venue_fp = VenueIndexFingerprint::compute(snapshot);
        let mut h = FNV_OFFSET;

        let mix_clmm = |mut acc: u64, clmm: &ClmmSoA| -> u64 {
            acc = fnv_mix_slice_meta(acc, &clmm.liquidity);
            acc = fnv_mix_slice_meta(acc, &clmm.sqrt_price_x96);
            acc = fnv_mix_slice_meta(acc, &clmm.ticks.tick_idx);
            fnv_mix_slice_meta(acc, &clmm.hydrated_word_bounds)
        };

        h = fnv_mix_slice_meta(h, &snapshot.uni_v2.reserve0);
        h = fnv_mix_slice_meta(h, &snapshot.uni_v2.reserve1);
        h = fnv_mix_slice_meta(h, &snapshot.aero_v2.reserve0);
        h = fnv_mix_slice_meta(h, &snapshot.aero_v2.reserve1);
        h = mix_clmm(h, &snapshot.uni_v3);
        h = mix_clmm(h, &snapshot.aero_cl);
        h = mix_clmm(h, &snapshot.uni_v4.clmm);
        h = fnv_mix_slice_meta(h, &snapshot.uni_v4.hook_policy);
        h = fnv_mix_slice_meta(h, &snapshot.curve_ng.balances);
        h = fnv_mix_slice_meta(h, &snapshot.balancer.balances);
        h = fnv_mix_slice_meta(h, &snapshot.pendle.total_pt);
        h = fnv_mix_slice_meta(h, &snapshot.erc4626.total_assets);
        h = fnv_mix_slice_meta(h, &snapshot.erc4626.max_deposit);
        h = fnv_mix_slice_meta(h, &snapshot.curve_crypto.balances);
        h = fnv_mix_slice_meta(h, &snapshot.gyro.balances);
        h = fnv_mix_slice_meta(h, &snapshot.discrete_bin.bins.reserve_x);
        h = fnv_mix_slice_meta(h, &snapshot.discrete_bin.bins.reserve_y);
        h = fnv_mix_slice_meta(h, &snapshot.proactive_pmm.reserve0);
        h = fnv_mix_slice_meta(h, &snapshot.proactive_pmm.reserve1);
        h = fnv_mix_slice_meta(h, &snapshot.shifted_cp.real_r0);
        h = fnv_mix_slice_meta(h, &snapshot.shifted_cp.real_r1);
        for bm in &snapshot.bitmaps.by_protocol {
            h = fnv_mix(h, bm.len());
        }

        Self {
            venue_fp,
            state_revision: snapshot.state_revision(),
            timestamp: snapshot.header.timestamp,
            tokens_ptr: snapshot.tokens.as_ptr().addr(),
            tokens_len: snapshot.tokens.len(),
            token_pool_ptr: snapshot.csr.token_pool_indices.as_ptr().addr(),
            token_pool_len: snapshot.csr.token_pool_indices.len(),
            pool_token_ptr: snapshot.csr.pool_token_indices.as_ptr().addr(),
            pool_token_len: snapshot.csr.pool_token_indices.len(),
            active_len: snapshot.bitmaps.active_pools.len(),
            hook_safe_len: snapshot.bitmaps.hook_safe_pools.len(),
            liquid_tier_len: snapshot.bitmaps.liquid_tier_pools.len(),
            touching_hubs_len: snapshot.bitmaps.touching_hubs.len(),
            soa_structural_hash: h,
        }
    }
}

#[derive(Debug)]
struct VenueRoutingIndex {
    fp: VenueIndexFingerprint,
    executable_venue_pools: RoaringBitmap,
    by_protocol_id: SmallVec<[(ProtocolId, RoaringBitmap); 32]>,
    indexed_pools: usize,
}

impl VenueRoutingIndex {
    fn build(snapshot: &PoolSnapshot) -> Self {
        let fp = VenueIndexFingerprint::compute(snapshot);
        Self::build_with_fp(snapshot, fp)
    }

    fn build_with_fp(snapshot: &PoolSnapshot, fp: VenueIndexFingerprint) -> Self {
        let num_pools = snapshot.csr.pool_locator.len();
        let chain_opt = Chain::from_chain_id(snapshot.header.chain_id).ok();
        let has_venue_meta = !snapshot.venue_meta.is_empty();

        let mut exec_pids: Vec<u32> = if chain_opt.is_some() && has_venue_meta {
            Vec::with_capacity(num_pools.min(snapshot.venue_meta.len()))
        } else {
            Vec::new()
        };
        let mut exec_cache: HashMap<VenueExecKey, bool> = HashMap::with_capacity(64);
        let mut last_exec: Option<(VenueExecKey, bool)> = None;

        let mut proto_slots = [u8::MAX; 256];
        let mut proto_buckets: SmallVec<[(ProtocolId, Vec<u32>); 32]> = SmallVec::new();

        for (idx, &loc) in snapshot.csr.pool_locator.iter().enumerate() {
            let Ok(pid_u32) = u32::try_from(idx) else {
                break;
            };
            let meta_opt = snapshot.venue_meta.get(idx).copied();
            let proto_id =
                meta_opt.map_or_else(|| default_protocol_id(loc.protocol_tag), |m| m.protocol_id);
            let disc = usize::from(proto_id.as_u8());
            if let Some(slot_byte) = proto_slots.get_mut(disc) {
                if *slot_byte == u8::MAX {
                    if let Ok(new_slot) = u8::try_from(proto_buckets.len()) {
                        *slot_byte = new_slot;
                        proto_buckets.push((proto_id, vec![pid_u32]));
                    }
                } else if let Some((_, bucket)) = proto_buckets.get_mut(usize::from(*slot_byte)) {
                    bucket.push(pid_u32);
                }
            }

            if let (Some(chain), Some(meta)) = (chain_opt, meta_opt)
                && has_venue_meta
                && loc.flags.contains(PoolFlags::VERIFIED_CODEHASH)
                && !meta.venue_anchor.to_address().is_zero()
            {
                let key = VenueExecKey {
                    venue_anchor: meta.venue_anchor,
                    protocol_id: meta.protocol_id,
                    version: meta.version,
                    wire_abi: meta.wire_abi,
                    pool_kind: loc.protocol_tag,
                };
                let is_exec = if let Some((lk, le)) = last_exec
                    && lk == key
                {
                    le
                } else {
                    let res = *exec_cache
                        .entry(key)
                        .or_insert_with(|| is_venue_executable(chain, key));
                    last_exec = Some((key, res));
                    res
                };
                if is_exec {
                    exec_pids.push(pid_u32);
                }
            }
        }

        let executable_venue_pools = RoaringBitmap::from_sorted_iter(exec_pids).unwrap_or_default();
        let mut by_protocol_id: SmallVec<[(ProtocolId, RoaringBitmap); 32]> =
            SmallVec::with_capacity(proto_buckets.len());
        for (proto_id, pids) in proto_buckets {
            let bm = RoaringBitmap::from_sorted_iter(pids).unwrap_or_default();
            by_protocol_id.push((proto_id, bm));
        }

        Self {
            fp,
            executable_venue_pools,
            by_protocol_id,
            indexed_pools: num_pools,
        }
    }

    #[inline]
    fn retain_executable_venues(&self, eligible: &mut RoaringBitmap) {
        *eligible &= &self.executable_venue_pools;
    }

    fn exclude_protocol_ids(
        &self,
        snapshot: &PoolSnapshot,
        exclude_protocol_ids: ProtocolIdMask,
        eligible: &mut RoaringBitmap,
    ) {
        if exclude_protocol_ids.is_empty() || eligible.is_empty() {
            return;
        }
        let max_in_bounds = eligible
            .max()
            .is_none_or(|m| usize::try_from(m).is_ok_and(|u| u < self.indexed_pools));
        if max_in_bounds {
            for (proto_id, bm) in &self.by_protocol_id {
                if exclude_protocol_ids.contains(*proto_id) {
                    core::ops::SubAssign::sub_assign(eligible, bm);
                }
            }
            return;
        }
        // Defensive fallback if an externally constructed bitmap contains out-of-range bits.
        *eligible = RoaringBitmap::from_sorted_iter(eligible.iter().filter(|&pid_u32| {
            let pid = PoolId(pid_u32);
            let protocol_id = snapshot.venue_meta(pid).map_or_else(
                || {
                    snapshot
                        .csr
                        .locator(pid)
                        .map_or(ProtocolId::UniswapV2, |loc| {
                            default_protocol_id(loc.protocol_tag)
                        })
                },
                |meta| meta.protocol_id,
            );
            !exclude_protocol_ids.contains(protocol_id)
        }))
        .unwrap_or_default();
    }
}

#[derive(Clone, Copy, Debug)]
struct SortedAdjEdge {
    hub_score: u64,
    base_score: u64,
    pool_id: PoolId,
    /// Counterparty token for 2-token pools, or [`MULTI_TOKEN_SENTINEL`] for multi-token pools.
    other_token: TokenId,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PairPoolEntry {
    pub(crate) base_score: u64,
    pub(crate) pool_id: PoolId,
}

#[inline]
fn canonical_pair_key(a: TokenId, b: TokenId) -> u64 {
    let (lo, hi) = if a.0 <= b.0 { (a.0, b.0) } else { (b.0, a.0) };
    (u64::from(lo) << 32) | u64::from(hi)
}

#[derive(Debug)]
pub(crate) struct GraphRoutingIndex {
    fp: DepthIndexFingerprint,
    base_scores: Vec<u64>,
    is_hub_token: Vec<u8>,
    /// Per-token bitmask of [`PoolKindTag::mask_bit`] values present in `snapshot.bitmaps.by_protocol`
    /// for pools touching that token, letting [`PathFamilies::Single`] skip non-touching pool kinds
    /// in `O(1)` without Roaring intersections or hub-adjacency rescans.
    token_by_protocol_mask: Vec<u16>,
    sorted_offsets: Vec<u32>,
    /// Per-token split offset inside `sorted_edges`: for high-degree hub tokens,
    /// `sorted_offsets[t]..hub_split[t]` holds hub-to-hub edges and
    /// `hub_split[t]..sorted_offsets[t + 1]` holds non-hub edges, each sorted descending by score.
    hub_split: Vec<u32>,
    sorted_edges: Vec<SortedAdjEdge>,
    pair_slot_map: HashMap<u64, u32>,
    pair_ranges: Vec<(u32, u32)>,
    pair_pools: Vec<PairPoolEntry>,
    wide_multi_token_pools: Vec<PoolId>,
    has_cold_bins: bool,
}

impl GraphRoutingIndex {
    fn build(snapshot: &PoolSnapshot) -> Self {
        let fp = DepthIndexFingerprint::compute(snapshot);
        Self::build_with_fp(snapshot, fp)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "two-pass flat depth-sorted CSR and canonical pair index construction"
    )]
    fn build_with_fp(snapshot: &PoolSnapshot, fp: DepthIndexFingerprint) -> Self {
        let num_pools = snapshot.csr.pool_locator.len();
        let num_tokens = usize::try_from(snapshot.csr.num_tokens).unwrap_or(0);

        // 1. Precompute normalized_pool_score once for every pool and detect cold DiscreteBin pools.
        let mut base_scores: Vec<u64> = Vec::with_capacity(num_pools);
        let mut has_cold_bins = false;
        for (idx, &loc) in snapshot.csr.pool_locator.iter().enumerate() {
            let Ok(pid_u32) = u32::try_from(idx) else {
                break;
            };
            let pid = PoolId(pid_u32);
            let score = normalized_pool_score(snapshot, pid);
            if score == 0
                && loc.protocol_tag == PoolKindTag::DiscreteBin
                && snapshot.needs_route_pages(pid)
            {
                has_cold_bins = true;
            }
            base_scores.push(score);
        }

        // 2. Flatten touching_hubs bitmap into a dense bitset for O(1) word checks during CSR build.
        let hub_words = num_pools.div_ceil(64);
        let mut touching_hub_bits = vec![0u64; hub_words];
        for pid_u32 in &snapshot.bitmaps.touching_hubs {
            if let Ok(idx) = usize::try_from(pid_u32)
                && idx < num_pools
                && let Some(word) = touching_hub_bits.get_mut(idx >> 6)
            {
                *word |= 1u64 << (idx & 63);
            }
        }
        let is_touching_hub = |pid_idx: usize| -> bool {
            touching_hub_bits
                .get(pid_idx >> 6)
                .is_some_and(|&w| (w & (1u64 << (pid_idx & 63))) != 0)
        };

        // 3. Classify high-degree hub tokens (> 64 incident pools).
        let mut is_hub_token = vec![0u8; num_tokens];
        for (t_idx, slot) in is_hub_token.iter_mut().enumerate() {
            if let Ok(t_u32) = u32::try_from(t_idx)
                && snapshot
                    .pools_for_token(TokenId(t_u32))
                    .is_some_and(|s| s.len() > HIGH_DEGREE_HUB_THRESHOLD)
            {
                *slot = 1;
            }
        }

        // 4. Build depth-sorted CSR adjacency partitioned into [hub-to-hub | non-hub] per hub token.
        let mut sorted_offsets = Vec::with_capacity(num_tokens.saturating_add(1));
        let mut hub_split = Vec::with_capacity(num_tokens);
        let mut sorted_edges = Vec::with_capacity(snapshot.csr.token_pool_indices.len());
        let mut hub_tmp: Vec<SortedAdjEdge> = Vec::new();
        let mut non_hub_tmp: Vec<SortedAdjEdge> = Vec::new();
        let cmp_edge = |a: &SortedAdjEdge, b: &SortedAdjEdge| {
            b.hub_score
                .cmp(&a.hub_score)
                .then_with(|| b.base_score.cmp(&a.base_score))
                .then_with(|| a.pool_id.0.cmp(&b.pool_id.0))
        };

        sorted_offsets.push(0);
        for t_idx in 0..num_tokens {
            let start = u32::try_from(sorted_edges.len()).unwrap_or(u32::MAX);
            let Ok(tok_u32) = u32::try_from(t_idx) else {
                hub_split.push(start);
                sorted_offsets.push(start);
                continue;
            };
            let from_tok = TokenId(tok_u32);
            let from_is_hub = is_hub_token.get(t_idx).copied().unwrap_or(0) != 0;
            hub_tmp.clear();
            non_hub_tmp.clear();

            if let Some(incident) = snapshot.pools_for_token(from_tok) {
                for &pid in incident {
                    let Ok(p_idx) = usize::try_from(pid.0) else {
                        continue;
                    };
                    let base_score = base_scores.get(p_idx).copied().unwrap_or(0);
                    if base_score == 0 {
                        continue;
                    }
                    let Some(tokens) = snapshot.csr.tokens_for_pool(pid) else {
                        continue;
                    };
                    let other_token = if let [t0, t1] = tokens {
                        if *t0 == from_tok && *t1 != from_tok {
                            *t1
                        } else if *t1 == from_tok && *t0 != from_tok {
                            *t0
                        } else {
                            MULTI_TOKEN_SENTINEL
                        }
                    } else {
                        MULTI_TOKEN_SENTINEL
                    };
                    if from_is_hub {
                        let target_is_hub = if other_token == MULTI_TOKEN_SENTINEL {
                            tokens.iter().any(|&t| {
                                t != from_tok
                                    && usize::try_from(t.0)
                                        .ok()
                                        .and_then(|idx| is_hub_token.get(idx).copied())
                                        .unwrap_or(0)
                                        != 0
                            })
                        } else {
                            usize::try_from(other_token.0)
                                .ok()
                                .and_then(|idx| is_hub_token.get(idx).copied())
                                .unwrap_or(0)
                                != 0
                        };
                        if target_is_hub {
                            let hub_score = apply_hub_log2_bonus(base_score);
                            hub_tmp.push(SortedAdjEdge {
                                hub_score,
                                base_score,
                                pool_id: pid,
                                other_token,
                            });
                        } else {
                            non_hub_tmp.push(SortedAdjEdge {
                                hub_score: base_score,
                                base_score,
                                pool_id: pid,
                                other_token,
                            });
                        }
                    } else {
                        let hub_score = if is_touching_hub(p_idx) {
                            apply_hub_log2_bonus(base_score)
                        } else {
                            base_score
                        };
                        non_hub_tmp.push(SortedAdjEdge {
                            hub_score,
                            base_score,
                            pool_id: pid,
                            other_token,
                        });
                    }
                }
            }

            if hub_tmp.len() > 1 {
                hub_tmp.sort_unstable_by(cmp_edge);
            }
            if non_hub_tmp.len() > 1 {
                non_hub_tmp.sort_unstable_by(cmp_edge);
            }
            sorted_edges.extend_from_slice(&hub_tmp);
            let split = u32::try_from(sorted_edges.len()).unwrap_or(u32::MAX);
            hub_split.push(split);
            sorted_edges.extend_from_slice(&non_hub_tmp);
            let end = u32::try_from(sorted_edges.len()).unwrap_or(u32::MAX);
            sorted_offsets.push(end);
        }

        // 3b. Flatten `by_protocol` memberships into a dense per-pool bitmask so Step 5
        // accumulates `token_by_protocol_mask` in the same CSR pass with zero extra `tokens_for_pool` lookups.
        let mut pool_by_protocol_mask = vec![0u16; num_pools];
        for kind in PoolKindTag::ALL {
            let bit = kind.mask_bit();
            if let Some(bm) = snapshot.bitmaps.by_protocol.get(kind.index()) {
                for pid_u32 in bm {
                    if let Ok(p_idx) = usize::try_from(pid_u32)
                        && let Some(slot) = pool_by_protocol_mask.get_mut(p_idx)
                    {
                        *slot |= bit;
                    }
                }
            }
        }
        let mut token_by_protocol_mask = vec![0u16; num_tokens];

        // 5. Build canonical (token_a, token_b) -> depth-sorted pool list index in two linear passes.
        let mut pair_slot_map: HashMap<u64, u32> = HashMap::with_capacity(num_pools.min(16_384));
        let mut pair_counts: Vec<u32> = Vec::with_capacity(num_pools.min(16_384));
        let mut flat_records: Vec<(u32, PairPoolEntry)> = Vec::with_capacity(num_pools);
        let mut wide_multi_token_pools: Vec<PoolId> = Vec::new();

        for p_idx in 0..num_pools {
            let Ok(pid_u32) = u32::try_from(p_idx) else {
                break;
            };
            let pid = PoolId(pid_u32);
            let Some(tokens) = snapshot.csr.tokens_for_pool(pid) else {
                continue;
            };
            let kind_bits = pool_by_protocol_mask.get(p_idx).copied().unwrap_or(0);
            if kind_bits != 0 {
                for &tok in tokens {
                    if let Ok(t_idx) = usize::try_from(tok.0)
                        && let Some(slot) = token_by_protocol_mask.get_mut(t_idx)
                    {
                        *slot |= kind_bits;
                    }
                }
            }
            let base_score = base_scores.get(p_idx).copied().unwrap_or(0);
            let entry = PairPoolEntry {
                base_score,
                pool_id: pid,
            };
            if let [t0, t1] = tokens {
                if *t0 != *t1 {
                    let key = canonical_pair_key(*t0, *t1);
                    let slot = if let Some(existing) = pair_slot_map.get(&key).copied() {
                        existing
                    } else {
                        let Ok(new_slot) = u32::try_from(pair_counts.len()) else {
                            continue;
                        };
                        pair_slot_map.insert(key, new_slot);
                        pair_counts.push(0);
                        new_slot
                    };
                    if let Some(cnt) =
                        pair_counts.get_mut(usize::try_from(slot).unwrap_or(usize::MAX))
                    {
                        *cnt = cnt.saturating_add(1);
                    }
                    flat_records.push((slot, entry));
                }
            } else if tokens.len() <= PAIR_INDEX_MAX_TOKENS {
                let mut seen_keys: SmallVec<[u64; 28]> = SmallVec::new();
                for (i, &ti) in tokens.iter().enumerate() {
                    for &tj in tokens.get(i.saturating_add(1)..).unwrap_or_default() {
                        if ti == tj {
                            continue;
                        }
                        let key = canonical_pair_key(ti, tj);
                        if seen_keys.contains(&key) {
                            continue;
                        }
                        seen_keys.push(key);
                        let slot = if let Some(existing) = pair_slot_map.get(&key).copied() {
                            existing
                        } else {
                            let Ok(new_slot) = u32::try_from(pair_counts.len()) else {
                                continue;
                            };
                            pair_slot_map.insert(key, new_slot);
                            pair_counts.push(0);
                            new_slot
                        };
                        if let Some(cnt) =
                            pair_counts.get_mut(usize::try_from(slot).unwrap_or(usize::MAX))
                        {
                            *cnt = cnt.saturating_add(1);
                        }
                        flat_records.push((slot, entry));
                    }
                }
            } else {
                wide_multi_token_pools.push(pid);
            }
        }

        let mut pair_cursors: Vec<u32> = Vec::with_capacity(pair_counts.len());
        let mut pair_ranges: Vec<(u32, u32)> = Vec::with_capacity(pair_counts.len());
        let mut running: u32 = 0;
        for &cnt in &pair_counts {
            pair_cursors.push(running);
            pair_ranges.push((running, cnt));
            running = running.saturating_add(cnt);
        }

        let total_pair_entries = usize::try_from(running).unwrap_or(0);
        let mut pair_pools = vec![
            PairPoolEntry {
                base_score: 0,
                pool_id: PoolId(u32::MAX),
            };
            total_pair_entries
        ];
        for (slot, entry) in flat_records {
            if let Ok(slot_idx) = usize::try_from(slot)
                && let Some(cursor) = pair_cursors.get_mut(slot_idx)
                && let Ok(pos) = usize::try_from(*cursor)
                && let Some(dest) = pair_pools.get_mut(pos)
            {
                *dest = entry;
                *cursor = cursor.saturating_add(1);
            }
        }
        for &(start, len) in &pair_ranges {
            if len > 1
                && let (Ok(s), Ok(l)) = (usize::try_from(start), usize::try_from(len))
                && let Some(end) = s.checked_add(l)
                && let Some(slice) = pair_pools.get_mut(s..end)
            {
                slice.sort_unstable_by(|a, b| {
                    b.base_score
                        .cmp(&a.base_score)
                        .then_with(|| a.pool_id.0.cmp(&b.pool_id.0))
                });
            }
        }

        Self {
            fp,
            base_scores,
            is_hub_token,
            token_by_protocol_mask,
            sorted_offsets,
            hub_split,
            sorted_edges,
            pair_slot_map,
            pair_ranges,
            pair_pools,
            wide_multi_token_pools,
            has_cold_bins,
        }
    }

    #[inline]
    fn base_score_of(&self, pid: PoolId) -> u64 {
        usize::try_from(pid.0)
            .ok()
            .and_then(|idx| self.base_scores.get(idx).copied())
            .unwrap_or(0)
    }

    #[inline]
    fn is_hub_token(&self, tok: TokenId) -> bool {
        usize::try_from(tok.0)
            .ok()
            .and_then(|idx| self.is_hub_token.get(idx).copied())
            .unwrap_or(0)
            != 0
    }

    /// Find the one positive-depth indexed edge that can connect this hub
    /// to a destination neighbor. Reject ambiguous and unindexed topology.
    fn sole_bridge_edge(
        &self,
        snapshot: &PoolSnapshot,
        src: TokenId,
        hub: TokenId,
        dst: TokenId,
    ) -> Option<&SortedAdjEdge> {
        let exits = snapshot.pools_for_token(dst)?;
        if !self.wide_multi_token_pools.is_empty() || exits.len() > HIGH_DEGREE_HUB_THRESHOLD {
            return None;
        }
        let mut bridge = None;
        for &pid in exits {
            for &token in snapshot.csr.tokens_for_pool(pid)? {
                if token == src || token == hub || token == dst {
                    continue;
                }
                match self.pair_pools_for(hub, token) {
                    [] => {}
                    [entry] if bridge.is_none() => bridge = Some((token, entry)),
                    _ => return None,
                }
            }
        }
        let (token, entry) = bridge?;
        let (hubs, others) = self.hub_and_non_hub_edges_for(hub);
        // Both scores sort in descending base depth within each partition,
        // with ties broken by ascending pool ID. Verify the actual CSR edge.
        let edges = if self.is_hub_token(token) {
            hubs
        } else {
            others
        };
        let pos = edges
            .binary_search_by(|edge| {
                entry
                    .base_score
                    .cmp(&edge.base_score)
                    .then_with(|| edge.pool_id.cmp(&entry.pool_id))
            })
            .ok()?;
        edges.get(pos).filter(|edge| edge.other_token == token)
    }

    #[inline]
    fn token_by_protocol_mask(&self, tok: TokenId) -> u16 {
        usize::try_from(tok.0)
            .ok()
            .and_then(|idx| self.token_by_protocol_mask.get(idx).copied())
            .unwrap_or(0)
    }

    #[inline]
    fn sorted_edges_for(&self, tok: TokenId) -> &[SortedAdjEdge] {
        let Some(idx) = usize::try_from(tok.0).ok() else {
            return &[];
        };
        let Some(next) = idx.checked_add(1) else {
            return &[];
        };
        let (Some(&s), Some(&e)) = (self.sorted_offsets.get(idx), self.sorted_offsets.get(next))
        else {
            return &[];
        };
        let (Ok(start), Ok(end)) = (usize::try_from(s), usize::try_from(e)) else {
            return &[];
        };
        self.sorted_edges.get(start..end).unwrap_or_default()
    }

    #[inline]
    fn hub_and_non_hub_edges_for(&self, tok: TokenId) -> (&[SortedAdjEdge], &[SortedAdjEdge]) {
        let Some(idx) = usize::try_from(tok.0).ok() else {
            return (&[], &[]);
        };
        let Some(next) = idx.checked_add(1) else {
            return (&[], &[]);
        };
        let (Some(&s), Some(&sp), Some(&e)) = (
            self.sorted_offsets.get(idx),
            self.hub_split.get(idx),
            self.sorted_offsets.get(next),
        ) else {
            return (&[], &[]);
        };
        let (Ok(start), Ok(split), Ok(end)) =
            (usize::try_from(s), usize::try_from(sp), usize::try_from(e))
        else {
            return (&[], &[]);
        };
        (
            self.sorted_edges.get(start..split).unwrap_or_default(),
            self.sorted_edges.get(split..end).unwrap_or_default(),
        )
    }

    #[inline]
    fn pair_pools_for(&self, a: TokenId, b: TokenId) -> &[PairPoolEntry] {
        let key = canonical_pair_key(a, b);
        let Some(&slot) = self.pair_slot_map.get(&key) else {
            return &[];
        };
        let Ok(slot_idx) = usize::try_from(slot) else {
            return &[];
        };
        let Some(&(s, l)) = self.pair_ranges.get(slot_idx) else {
            return &[];
        };
        let (Ok(start), Ok(len)) = (usize::try_from(s), usize::try_from(l)) else {
            return &[];
        };
        let Some(end) = start.checked_add(len) else {
            return &[];
        };
        self.pair_pools.get(start..end).unwrap_or_default()
    }

    /// A prefix can change depths but cannot add edges. Check the destination's
    /// raw incidence list, including zero-depth pools that could gain liquidity.
    /// Wide pools can connect tokens outside the pair index, so allow for them.
    fn excludes_hub_continuation(
        &self,
        snapshot: &PoolSnapshot,
        src: TokenId,
        hub: TokenId,
        dst: TokenId,
        hub_degree: usize,
    ) -> bool {
        let Some(pools) = snapshot.pools_for_token(dst) else {
            return false;
        };
        pools.len() <= HIGH_DEGREE_HUB_THRESHOLD
            && pools.len().saturating_mul(8) < hub_degree
            && pools.iter().all(|&pid| {
                snapshot.csr.tokens_for_pool(pid).is_some_and(|tokens| {
                    tokens.iter().all(|&tok| {
                        tok == src
                            || tok == dst
                            || tok == hub
                            || (self.wide_multi_token_pools.is_empty()
                                && self.pair_pools_for(hub, tok).is_empty())
                    })
                })
            })
    }

    #[inline]
    pub(crate) fn matches_snapshot_for_gas(&self, snapshot: &PoolSnapshot) -> bool {
        self.base_scores.len() == snapshot.csr.pool_locator.len()
            && self.fp == DepthIndexFingerprint::compute(snapshot)
    }

    #[inline]
    pub(crate) fn pair_pools_for_gas(
        &self,
        a: TokenId,
        b: TokenId,
    ) -> (&[PairPoolEntry], &[PoolId]) {
        (
            self.pair_pools_for(a, b),
            self.wide_multi_token_pools.as_slice(),
        )
    }
}

/// Precomputed per-snapshot Stage-1 acceleration index combining:
/// - `executable_venue_pools`: O(bitmap) [`RoaringBitmap`] of verified executable pools,
/// - per-[`ProtocolId`] [`RoaringBitmap`] indices for O(bitmap) `exclude_protocol_ids` filtering,
/// - depth-sorted CSR adjacency partitioned by hub-to-hub edges, and
/// - O(1) canonical `(token_a, token_b)` pair lookup sorted descending by normalized pool depth.
#[derive(Debug)]
pub struct RoutingIndex {
    venue: VenueRoutingIndex,
    graph: Arc<GraphRoutingIndex>,
}

impl RoutingIndex {
    /// Builds a reusable [`RoutingIndex`] once for an immutable [`PoolSnapshot`].
    #[must_use]
    pub fn build(snapshot: &PoolSnapshot) -> Self {
        Self {
            venue: VenueRoutingIndex::build(snapshot),
            graph: Arc::new(GraphRoutingIndex::build(snapshot)),
        }
    }

    /// Borrows the precomputed [`RoaringBitmap`] of pools with verified code and executable
    /// catalog provenance.
    #[must_use]
    pub const fn executable_venue_pools(&self) -> &RoaringBitmap {
        &self.venue.executable_venue_pools
    }

    /// Intersects `eligible` in place with [`Self::executable_venue_pools`] in O(bitmap) time.
    pub fn retain_executable_venues(&self, eligible: &mut RoaringBitmap) {
        self.venue.retain_executable_venues(eligible);
    }

    /// Intersects `PoolSnapshot` Roaring bitmaps and filters out `exclude_protocol_ids` using
    /// the precomputed per-[`ProtocolId`] bitmaps.
    #[must_use]
    pub fn filter_eligible_pools(
        &self,
        snapshot: &PoolSnapshot,
        exclude_protocols: ProtocolMask,
        exclude_protocol_ids: ProtocolIdMask,
        filter_flags: SubgraphFilterFlags,
        allowed_pools: Option<&RoaringBitmap>,
    ) -> RoaringBitmap {
        let mut eligible = snapshot
            .bitmaps
            .eligible_pools(exclude_protocols.allowed_complement(), filter_flags);
        if let Some(allowed) = allowed_pools {
            eligible &= allowed;
        }
        if !exclude_protocol_ids.is_empty() && !eligible.is_empty() {
            self.venue
                .exclude_protocol_ids(snapshot, exclude_protocol_ids, &mut eligible);
        }
        eligible
    }

    /// Extracts a bounded candidate subgraph using this prebuilt [`RoutingIndex`].
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError::InvalidRequest`] if `max_hops == 0 || max_hops > 4` or `src == dst`.
    #[expect(
        clippy::too_many_arguments,
        reason = "indexed Stage-1 subgraph extractor mirroring extract_candidate_subgraph_for_trade"
    )]
    pub fn extract_candidate_subgraph_for_trade(
        &self,
        snapshot: &PoolSnapshot,
        eligible: &RoaringBitmap,
        src: TokenId,
        dst: TokenId,
        max_hops: u8,
        families: PathFamilies,
        screen: Option<DirectScreenContext>,
        scratch: &mut RoutingScratchpad,
    ) -> Result<CandidateSubgraph, RoutingError> {
        let mut owned_pricer = screen.map(|_| ResolvedGasPricer::new(snapshot));
        extract_candidate_subgraph_with_graph(
            SnapshotView::base(snapshot),
            Some(self.graph.as_ref()),
            &[],
            eligible,
            families,
            PathQuery {
                src,
                dst,
                max_hops,
                screen,
                depth: DepthMode::Hydrated,
            },
            scratch,
            owned_pricer.as_mut(),
            None,
            None,
        )
    }
}

/// Keeps only pools with verified code and executable catalog provenance.
///
/// For repeated queries against the same immutable [`PoolSnapshot`], prefer
/// [`RoutingIndex::retain_executable_venues`] or [`RoutingScratchpad::retain_executable_venues`]
/// which intersect a precomputed [`RoaringBitmap`] in O(bitmap) time (~2 µs).
pub fn retain_executable_venues(snapshot: &PoolSnapshot, eligible: &mut RoaringBitmap) {
    let Ok(chain) = Chain::from_chain_id(snapshot.header.chain_id) else {
        eligible.clear();
        return;
    };
    if snapshot.venue_meta.is_empty() || eligible.is_empty() {
        eligible.clear();
        return;
    }
    let mut inline_cache: SmallVec<[(VenueExecKey, bool); 16]> = SmallVec::new();
    let mut spill_cache: Option<HashMap<VenueExecKey, bool>> = None;
    let rejected = RoaringBitmap::from_sorted_iter(eligible.iter().filter(|&raw| {
        let pool = PoolId(raw);
        let Some(loc) = snapshot.csr.locator(pool) else {
            return true;
        };
        let Some(meta) = snapshot.venue_meta(pool) else {
            return true;
        };
        if !loc.flags.contains(PoolFlags::VERIFIED_CODEHASH)
            || meta.venue_anchor.to_address().is_zero()
        {
            return true;
        }
        let key = VenueExecKey {
            protocol_id: meta.protocol_id,
            pool_kind: loc.protocol_tag,
            wire_abi: meta.wire_abi,
            version: meta.version,
            venue_anchor: meta.venue_anchor,
        };
        if let Some(map) = spill_cache.as_mut() {
            let is_exec = *map
                .entry(key)
                .or_insert_with(|| is_venue_executable(chain, key));
            return !is_exec;
        }
        if let Some(&(_, exec)) = inline_cache.iter().find(|&&(k, _)| k == key) {
            return !exec;
        }
        let exec = is_venue_executable(chain, key);
        if inline_cache.len() < 16 {
            inline_cache.push((key, exec));
        } else {
            let mut map: HashMap<VenueExecKey, bool> = HashMap::with_capacity(64);
            for &(k, v) in &inline_cache {
                map.insert(k, v);
            }
            map.insert(key, exec);
            spill_cache = Some(map);
        }
        !exec
    }))
    .unwrap_or_default();
    if !rejected.is_empty() {
        core::ops::SubAssign::sub_assign(eligible, &rejected);
    }
}

/// Extracts a bounded candidate subgraph (`|P_cand| <= 64`, `|E_paths| <= 48`) for `(src -> dst)`.
///
/// Uses Roaring bitmap filtering, decimal/USD-normalized depth scoring, direct-pool net-rate
/// pre-screening, and arena-allocated CSR bounded-`K`-hop bidirectional reachability with `Top-3`
/// parallel `(mid -> dst)` hub edges. Under [`PathFamilies::Single`] the enumeration runs once per
/// pool kind over that kind's eligible pools, so every path is single-kind and a deep pool of
/// another kind can neither hide a single-kind path nor crowd it out of the bounded path set.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if `max_hops == 0 || max_hops > 4` or `src == dst`.
pub fn extract_candidate_subgraph(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    src: TokenId,
    dst: TokenId,
    max_hops: u8,
    families: PathFamilies,
    scratch: &mut RoutingScratchpad,
) -> Result<CandidateSubgraph, RoutingError> {
    extract_candidate_subgraph_for_trade(
        snapshot, eligible, src, dst, max_hops, families, None, scratch,
    )
}

/// Extracts a bounded candidate subgraph (`|P_cand| <= 64`, `|E_paths| <= 48`) with optional
/// trade-size and gas context for Stage-1 direct-pool gas-adjusted net-rate pre-screening.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if `max_hops == 0 || max_hops > 4` or `src == dst`.
#[expect(
    clippy::too_many_arguments,
    reason = "Stage-1 subgraph extractor taking borrowed snapshot, bitmap, pair, screening context, and arena"
)]
pub fn extract_candidate_subgraph_for_trade(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    src: TokenId,
    dst: TokenId,
    max_hops: u8,
    families: PathFamilies,
    screen: Option<DirectScreenContext>,
    scratch: &mut RoutingScratchpad,
) -> Result<CandidateSubgraph, RoutingError> {
    extract_candidate_subgraph_inner(
        snapshot,
        eligible,
        families,
        PathQuery {
            src,
            dst,
            max_hops,
            screen,
            depth: DepthMode::Hydrated,
        },
        scratch,
    )
}

pub(crate) fn extract_hydration_subgraph(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    src: TokenId,
    dst: TokenId,
    max_hops: u8,
    families: PathFamilies,
    scratch: &mut RoutingScratchpad,
) -> Result<CandidateSubgraph, RoutingError> {
    extract_candidate_subgraph_inner(
        snapshot,
        eligible,
        families,
        PathQuery {
            src,
            dst,
            max_hops,
            screen: None,
            depth: DepthMode::AllowColdBins,
        },
        scratch,
    )
}

fn extract_candidate_subgraph_inner(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    families: PathFamilies,
    query: PathQuery,
    scratch: &mut RoutingScratchpad,
) -> Result<CandidateSubgraph, RoutingError> {
    let mut owned_pricer = query.screen.map(|_| ResolvedGasPricer::new(snapshot));
    extract_candidate_subgraph_with_pricer(
        SnapshotView::base(snapshot),
        eligible,
        families,
        query,
        scratch,
        owned_pricer.as_mut(),
        None,
        None,
    )
}

#[derive(Clone, Copy)]
pub(crate) struct TradeSubgraphRequest {
    pub(crate) src: TokenId,
    pub(crate) dst: TokenId,
    pub(crate) max_hops: u8,
    pub(crate) families: PathFamilies,
    pub(crate) screen: Option<DirectScreenContext>,
}

#[derive(Debug)]
struct DirtyDstMidCache {
    t_idx: usize,
    tok: TokenId,
    clean_top3_depth: [(PoolId, u64); TOP_DST_POOLS_PER_MID],
    clean_top3_rate: [(PoolId, u64, u64); TOP_DST_POOLS_PER_MID],
    clean_positive_count: u32,
    had_base_positive: bool,
    dirty_pools: SmallVec<[PoolId; 8]>,
}

type DirtyMidEntry = (usize, TokenId, SmallVec<[PoolId; 8]>);
type CleanDstEntry = (usize, TokenId, [(PoolId, u64); TOP_DST_POOLS_PER_MID]);

#[derive(Debug)]
enum CachedOutgoing {
    Clean {
        edges: Vec<(TokenId, PoolId, u64)>,
        pools_scanned: u32,
    },
    IndexedDirty,
}

#[derive(Debug)]
struct CachedHop2Entry {
    mid1: TokenId,
    edges: Vec<(TokenId, PoolId, u64)>,
    pools_scanned: u32,
}

/// Reverse index from Curve base-pool [`PoolId`] to every dependent Curve metapool [`PoolId`].
///
/// Zero heap allocations when the snapshot has no linked Curve metapools (`base_pool_id` empty or
/// all [`NO_LINKED_POOL`]). Used by portfolio beam search and [`Stage1PrefixCache`] so mutating a
/// Curve base pool also invalidates every metapool whose underlying swaps read that base pool's
/// balances and LP supply through [`hpm_protocols::math::PoolOverlay`].
#[derive(Debug, Default)]
pub(crate) struct CurveBasePoolIndex {
    base_to_metapools: HashMap<PoolId, SmallVec<[PoolId; 4]>>,
}

impl CurveBasePoolIndex {
    /// Builds the reverse `base_pool -> dependent metapools` index once per portfolio solve.
    #[must_use]
    pub(crate) fn build(snapshot: &PoolSnapshot) -> Self {
        let mut base_to_metapools: HashMap<PoolId, SmallVec<[PoolId; 4]>> = HashMap::new();
        for (row, &raw_base) in snapshot.curve_ng.base_pool_id.iter().enumerate() {
            if raw_base == NO_LINKED_POOL {
                continue;
            }
            let Some(&meta_pid) = snapshot.curve_ng.pool_ids.get(row) else {
                continue;
            };
            let base_pid = PoolId(raw_base);
            if meta_pid == base_pid {
                continue;
            }
            let dependents = base_to_metapools.entry(base_pid).or_default();
            if !dependents.contains(&meta_pid) {
                dependents.push(meta_pid);
            }
        }
        Self { base_to_metapools }
    }

    #[inline]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.base_to_metapools.is_empty()
    }

    /// Expands `mutated` in-place to its full Curve metapool / base-pool dependency closure:
    /// - Forward edge: mutating a metapool also mutates its linked `base_pool_id`.
    /// - Reverse edge: mutating a base pool invalidates every linked metapool (and any sibling
    ///   metapools sharing the same base pool).
    ///
    /// Uses an explicit visited-checked BFS cursor so cyclic `base_pool_id` links terminate in
    /// bounded steps with zero recursion.
    pub(crate) fn expand_mutated(
        &self,
        snapshot: &PoolSnapshot,
        mutated: &mut SmallVec<[PoolId; 64]>,
    ) {
        if mutated.is_empty() || self.is_empty() {
            return;
        }
        let mut cursor = 0usize;
        while let Some(&pid) = mutated.get(cursor) {
            cursor = cursor.saturating_add(1);
            if let Some(loc) = snapshot.csr.locator(pid)
                && loc.protocol_tag == PoolKindTag::CurveNg
                && let Ok(row) = usize::try_from(loc.row_index)
                && let Some(base_pid) = snapshot
                    .curve_ng
                    .base_pool_id_at(row)
                    .filter(|&bp| bp != pid)
                && !mutated.contains(&base_pid)
            {
                mutated.push(base_pid);
            }
            if let Some(dependents) = self.base_to_metapools.get(&pid) {
                for &meta_pid in dependents {
                    if !mutated.contains(&meta_pid) {
                        mutated.push(meta_pid);
                    }
                }
            }
        }
    }
}

/// Immutable per-trade Stage-1 topology & score cache shared read-only (`Sync`) across all
/// portfolio beam prefixes at the same trade level.
///
/// Precomputes all invariant direct pools, backward `(mid -> dst)` Top-3 tables, outgoing `src`
/// incidence scores/rates, and clean `mid1 -> mid2` 3-hop expansions on the unmutated base
/// snapshot so each beam prefix only re-evaluates the tiny `mutated_union` touched by earlier
/// trades with 100% bit-exact parity against full Stage-1 extraction.
#[derive(Debug)]
pub(crate) struct Stage1PrefixCache {
    src: TokenId,
    dst: TokenId,
    max_hops: u8,
    graph_index: Arc<GraphRoutingIndex>,
    #[cfg(test)]
    mutated_union: SmallVec<[PoolId; 64]>,
    direct_pools_scanned: u32,
    direct_clean_depth: SmallVec<[(PoolId, u64); MAX_DIRECT_DEPTH_POOLS]>,
    direct_clean_rate: SmallVec<[(PoolId, u64, u64); MAX_DIRECT_RATE_POOLS]>,
    direct_dirty_pools: SmallVec<[PoolId; 16]>,
    dst_is_small: bool,
    dst_pools_scanned: u32,
    clean_dst_entries: Vec<CleanDstEntry>,
    dirty_dst_mids: Vec<DirtyDstMidCache>,
    src_outgoing: CachedOutgoing,
    clean_hop2: Vec<CachedHop2Entry>,
}

impl Stage1PrefixCache {
    fn matches_query(&self, query: &PathQuery) -> bool {
        self.src == query.src
            && self.dst == query.dst
            && self.max_hops == query.max_hops
            && matches!(query.depth, DepthMode::Hydrated)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "builds immutable per-trade Stage-1 prefix cache atop GraphRoutingIndex across direct, backward-dst, src-out, and hop-2 scans"
    )]
    pub(crate) fn build(
        snapshot: &PoolSnapshot,
        eligible: &RoaringBitmap,
        req: TradeSubgraphRequest,
        mutated_union: &[PoolId],
        curve_base_index: Option<&CurveBasePoolIndex>,
        mut pricer: Option<&mut ResolvedGasPricer<'_>>,
        scratch: &mut RoutingScratchpad,
    ) -> Option<Self> {
        if req.families != PathFamilies::Mixed
            || req.max_hops == 0
            || req.max_hops > 4
            || req.src == req.dst
        {
            return None;
        }
        let num_tokens = usize::try_from(snapshot.csr.num_tokens).unwrap_or(0);
        if usize::try_from(req.src.0).unwrap_or(usize::MAX) >= num_tokens
            || usize::try_from(req.dst.0).unwrap_or(usize::MAX) >= num_tokens
        {
            return None;
        }

        // Defensively close `mutated_union` over Curve base-pool -> metapool dependencies so
        // callers passing only base-pool mutations never cache stale metapool underlying quotes.
        let mut expanded_storage: SmallVec<[PoolId; 64]> = SmallVec::new();
        let mutated_union: &[PoolId] = if let Some(idx) = curve_base_index {
            if !mutated_union.is_empty() && !idx.is_empty() {
                expanded_storage.extend_from_slice(mutated_union);
                idx.expand_mutated(snapshot, &mut expanded_storage);
                expanded_storage.as_slice()
            } else {
                mutated_union
            }
        } else if !mutated_union.is_empty()
            && snapshot
                .curve_ng
                .base_pool_id
                .iter()
                .any(|&id| id != NO_LINKED_POOL)
        {
            let local_idx = CurveBasePoolIndex::build(snapshot);
            if local_idx.is_empty() {
                mutated_union
            } else {
                expanded_storage.extend_from_slice(mutated_union);
                local_idx.expand_mutated(snapshot, &mut expanded_storage);
                expanded_storage.as_slice()
            }
        } else {
            mutated_union
        };

        let graph_index = scratch.ensure_graph_index(snapshot);
        let gas_index = pricer
            .as_ref()
            .is_some_and(|p| graph_index.matches_snapshot_for_gas(p.snapshot()))
            .then_some(graph_index.as_ref());
        scratch.reset();
        let view = SnapshotView::base(snapshot);
        let depth = DepthMode::Hydrated;
        let screen = req.screen;
        let mut hop_cache = PreparedHopQuoteCache::new_with_view(view);
        let gen_base = if req.max_hops >= 2 {
            scratch.next_dst_gen(num_tokens)
        } else {
            0
        };
        let gen_disc = gen_base;
        let gen_conn_unrated = gen_base.saturating_add(1);
        let gen_conn_rated = gen_base.saturating_add(2);
        let RoutingScratchpad {
            arena,
            dst_gen,
            best_to_dst,
            ..
        } = scratch;

        // 1. Direct 1-hop pools via O(1) pre-sorted pair_pools_for(src, dst) + wide multi-token.
        let mut direct_pools_scanned = 0u32;
        let mut direct_by_depth: BumpVec<'_, (PoolId, u64)> =
            BumpVec::with_capacity_in(MAX_DIRECT_DEPTH_POOLS, arena);
        let mut direct_by_rate: BumpVec<'_, (PoolId, u64, u64)> =
            BumpVec::with_capacity_in(MAX_DIRECT_RATE_POOLS, arena);
        let mut direct_dirty_pools: SmallVec<[PoolId; 16]> = SmallVec::new();

        for entry in graph_index.pair_pools_for(req.src, req.dst) {
            if !eligible.contains(entry.pool_id.0) {
                continue;
            }
            direct_pools_scanned = direct_pools_scanned.saturating_add(1);
            if mutated_union.contains(&entry.pool_id) {
                direct_dirty_pools.push(entry.pool_id);
                continue;
            }
            let depth_score = entry.base_score;
            if depth_score > 0 {
                insert_top_k_bump(
                    &mut direct_by_depth,
                    (entry.pool_id, depth_score),
                    MAX_DIRECT_DEPTH_POOLS,
                );
            }
            let net_rate_score = direct_pool_net_rate_score(
                view,
                entry.pool_id,
                req.src,
                req.dst,
                screen,
                pricer.as_deref_mut(),
                gas_index,
                Some(&mut hop_cache),
            );
            if net_rate_score > 0 {
                insert_top_k_rate_bump(
                    &mut direct_by_rate,
                    (entry.pool_id, net_rate_score, depth_score),
                    MAX_DIRECT_RATE_POOLS,
                );
            }
        }
        if !graph_index.wide_multi_token_pools.is_empty() {
            for &pid in &graph_index.wide_multi_token_pools {
                if !eligible.contains(pid.0) {
                    continue;
                }
                if let Some(tokens) = snapshot.csr.tokens_for_pool(pid)
                    && tokens.contains(&req.src)
                    && tokens.contains(&req.dst)
                {
                    direct_pools_scanned = direct_pools_scanned.saturating_add(1);
                    if mutated_union.contains(&pid) {
                        direct_dirty_pools.push(pid);
                        continue;
                    }
                    let depth_score = graph_index.base_score_of(pid);
                    if depth_score > 0 {
                        insert_top_k_bump(
                            &mut direct_by_depth,
                            (pid, depth_score),
                            MAX_DIRECT_DEPTH_POOLS,
                        );
                    }
                    let net_rate_score = direct_pool_net_rate_score(
                        view,
                        pid,
                        req.src,
                        req.dst,
                        screen,
                        pricer.as_deref_mut(),
                        gas_index,
                        Some(&mut hop_cache),
                    );
                    if net_rate_score > 0 {
                        insert_top_k_rate_bump(
                            &mut direct_by_rate,
                            (pid, net_rate_score, depth_score),
                            MAX_DIRECT_RATE_POOLS,
                        );
                    }
                }
            }
        }
        let direct_clean_depth: SmallVec<[(PoolId, u64); MAX_DIRECT_DEPTH_POOLS]> =
            SmallVec::from_slice(&direct_by_depth);
        let direct_clean_rate: SmallVec<[(PoolId, u64, u64); MAX_DIRECT_RATE_POOLS]> =
            SmallVec::from_slice(&direct_by_rate);

        // 2. Backward 1-hop scan from dst (matching enumerate_paths_indexed's dst_is_small).
        let dst_edges = graph_index.sorted_edges_for(req.dst);
        let dst_is_small = dst_edges.len() <= SMALL_DST_DEGREE_LIMIT
            && graph_index.wide_multi_token_pools.is_empty();
        let mut dst_pools_scanned = 0u32;
        let mut clean_dst_entries: Vec<CleanDstEntry> = Vec::new();
        let mut dirty_dst_mids: Vec<DirtyDstMidCache> = Vec::new();
        let mut src_out_for_hop2: SmallVec<[TokenId; 32]> = SmallVec::new();
        let mut src_outgoing = CachedOutgoing::Clean {
            edges: Vec::new(),
            pools_scanned: 0,
        };
        let mut clean_hop2: Vec<CachedHop2Entry> = Vec::new();

        if req.max_hops >= 2 {
            let empty_top3 = [(PoolId(u32::MAX), 0u64); TOP_DST_POOLS_PER_MID];
            let mut build_dst_neighbors: BumpVec<'_, TokenId> =
                BumpVec::with_capacity_in(if dst_is_small { dst_edges.len() } else { 0 }, arena);

            if dst_is_small {
                let mut visited_mids: BumpVec<'_, (usize, TokenId, u32, bool)> =
                    BumpVec::new_in(arena);
                let mut dirty_mid_list: SmallVec<[DirtyMidEntry; 8]> = SmallVec::new();

                for edge in dst_edges {
                    if !eligible.contains(edge.pool_id.0) {
                        continue;
                    }
                    dst_pools_scanned = dst_pools_scanned.saturating_add(1);
                    let is_dirty = mutated_union.contains(&edge.pool_id);
                    let mut handle_tok = |tok: TokenId| {
                        if tok == req.dst || tok == req.src {
                            return;
                        }
                        let Ok(t_idx) = usize::try_from(tok.0) else {
                            return;
                        };
                        if is_dirty {
                            if let Some((_, _, list)) =
                                dirty_mid_list.iter_mut().find(|(idx, _, _)| *idx == t_idx)
                            {
                                if !list.contains(&edge.pool_id) {
                                    list.push(edge.pool_id);
                                }
                            } else {
                                let mut list = SmallVec::new();
                                list.push(edge.pool_id);
                                dirty_mid_list.push((t_idx, tok, list));
                            }
                            return;
                        }
                        if edge.base_score == 0 {
                            return;
                        }
                        let Some(g) = dst_gen.get_mut(t_idx) else {
                            return;
                        };
                        if *g != gen_conn_rated && *g != gen_conn_unrated {
                            *g = gen_conn_rated;
                            if let Some(top3) = best_to_dst.get_mut(t_idx) {
                                *top3 = empty_top3;
                            }
                            visited_mids.push((t_idx, tok, 0, false));
                        }
                        let overflowed = best_to_dst.get_mut(t_idx).is_some_and(|top3| {
                            insert_top3(top3, edge.pool_id, edge.base_score).is_some()
                        });
                        if let Some((_, _, cnt, has_ov)) = visited_mids
                            .iter_mut()
                            .rev()
                            .find(|(idx, _, _, _)| *idx == t_idx)
                        {
                            *cnt = cnt.saturating_add(1);
                            if overflowed {
                                *has_ov = true;
                            }
                        }
                    };
                    if edge.other_token != MULTI_TOKEN_SENTINEL {
                        handle_tok(edge.other_token);
                    } else if let Some(tokens) = snapshot.csr.tokens_for_pool(edge.pool_id) {
                        for &tok in tokens {
                            handle_tok(tok);
                        }
                    }
                }

                clean_dst_entries.reserve(visited_mids.len());
                for &(t_idx, tok, _clean_pos_count, has_ov) in &visited_mids {
                    if dirty_mid_list.iter().any(|(d_idx, _, _)| *d_idx == t_idx) {
                        continue;
                    }
                    let Some(depth_slots) = best_to_dst.get_mut(t_idx) else {
                        continue;
                    };
                    if screen.is_some() && has_ov {
                        promote_mid_to_dst_rate(
                            view,
                            &graph_index,
                            &[],
                            eligible,
                            tok,
                            req.dst,
                            screen,
                            depth_slots,
                            pricer.as_deref_mut(),
                            gas_index,
                            Some(&mut hop_cache),
                        );
                    }
                    if let Some(g) = dst_gen.get_mut(t_idx) {
                        *g = gen_conn_rated;
                    }
                    build_dst_neighbors.push(tok);
                    clean_dst_entries.push((t_idx, tok, *depth_slots));
                }

                dirty_dst_mids.reserve(dirty_mid_list.len());
                for (t_idx, tok, dirty_pools) in dirty_mid_list {
                    let (clean_top3_depth, clean_positive_count) =
                        if dst_gen.get(t_idx).copied() == Some(gen_conn_rated) {
                            let top3 = best_to_dst.get(t_idx).copied().unwrap_or(empty_top3);
                            let cnt = visited_mids
                                .iter()
                                .find(|&&(idx, _, _, _)| idx == t_idx)
                                .map_or(0, |&(_, _, c, _)| c);
                            (top3, cnt)
                        } else {
                            (empty_top3, 0)
                        };
                    let had_base_positive = clean_positive_count > 0
                        || dirty_pools.iter().any(|&dpid| depth.score(view, dpid) > 0);
                    if had_base_positive {
                        if let Some(g) = dst_gen.get_mut(t_idx) {
                            *g = gen_conn_rated;
                        }
                        build_dst_neighbors.push(tok);
                    } else if let Some(g) = dst_gen.get_mut(t_idx) {
                        *g = gen_disc;
                    }
                    let mut clean_top3_rate =
                        [(PoolId(u32::MAX), 0u64, 0u64); TOP_DST_POOLS_PER_MID];
                    if screen.is_some()
                        && usize::try_from(clean_positive_count)
                            .unwrap_or(usize::MAX)
                            .saturating_add(dirty_pools.len())
                            > TOP_DST_POOLS_PER_MID
                    {
                        for entry in graph_index.pair_pools_for(tok, req.dst) {
                            if entry.base_score == 0 {
                                break;
                            }
                            if !eligible.contains(entry.pool_id.0)
                                || dirty_pools.contains(&entry.pool_id)
                            {
                                continue;
                            }
                            let rate = neighbor_net_rate(
                                view,
                                entry.pool_id,
                                tok,
                                req.dst,
                                screen,
                                pricer.as_deref_mut(),
                                gas_index,
                                Some(&mut hop_cache),
                            );
                            if rate > 0 {
                                insert_top3_with_depth(
                                    &mut clean_top3_rate,
                                    entry.pool_id,
                                    rate,
                                    entry.base_score,
                                );
                            }
                        }
                    }
                    dirty_dst_mids.push(DirtyDstMidCache {
                        t_idx,
                        tok,
                        clean_top3_depth,
                        clean_top3_rate,
                        clean_positive_count,
                        had_base_positive,
                        dirty_pools,
                    });
                }
            }

            // 3. Forward 1-hop scan from src using GraphRoutingIndex.
            let src_has_dirty = graph_index
                .sorted_edges_for(req.src)
                .iter()
                .any(|e| eligible.contains(e.pool_id.0) && mutated_union.contains(&e.pool_id))
                || graph_index.wide_multi_token_pools.iter().any(|pid| {
                    eligible.contains(pid.0)
                        && mutated_union.contains(pid)
                        && snapshot
                            .csr
                            .tokens_for_pool(*pid)
                            .is_some_and(|toks| toks.contains(&req.src))
                });
            if src_has_dirty {
                if req.max_hops >= 3 {
                    let mut base_out: BumpVec<'_, (TokenId, PoolId, u64)> =
                        BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES.saturating_mul(2), arena);
                    let mut ignored_scanned = 0u32;
                    collect_best_outgoing_neighbors_indexed(
                        view,
                        &graph_index,
                        &[],
                        eligible,
                        req.src,
                        req.dst,
                        TOP_DST_POOLS_PER_MID,
                        &mut ignored_scanned,
                        &mut base_out,
                        arena,
                        screen,
                        pricer.as_deref_mut(),
                        gas_index,
                        Some(&mut hop_cache),
                        None,
                    );
                    for &(mid1, _, _) in &base_out {
                        if !src_out_for_hop2.contains(&mid1) {
                            src_out_for_hop2.push(mid1);
                        }
                    }
                }
                src_outgoing = CachedOutgoing::IndexedDirty;
            } else {
                let mut src_out: BumpVec<'_, (TokenId, PoolId, u64)> =
                    BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES.saturating_mul(2), arena);
                let mut scanned = 0u32;
                collect_best_outgoing_neighbors_indexed(
                    view,
                    &graph_index,
                    &[],
                    eligible,
                    req.src,
                    req.dst,
                    TOP_DST_POOLS_PER_MID,
                    &mut scanned,
                    &mut src_out,
                    arena,
                    screen,
                    pricer.as_deref_mut(),
                    gas_index,
                    Some(&mut hop_cache),
                    None,
                );
                for &(mid1, _, _) in &src_out {
                    if !src_out_for_hop2.contains(&mid1) {
                        src_out_for_hop2.push(mid1);
                    }
                }
                src_outgoing = CachedOutgoing::Clean {
                    edges: src_out.to_vec(),
                    pools_scanned: scanned,
                };
            }

            // 4. Clean 3-hop `mid1 -> mid2` expansions for unmutated `mid1` hubs.
            if req.max_hops >= 3 && (req.max_hops >= 4 || dst_is_small) {
                let hop_screen = screen.map(|ctx| DirectScreenContext {
                    amount_in: U256::ZERO,
                    ..ctx
                });
                let mut build_dst_table = LazyDstTable {
                    src: req.src,
                    dst: req.dst,
                    gen_disc,
                    gen_conn_unrated,
                    gen_conn_rated,
                    is_complete: dst_is_small,
                    dst_gen,
                    best_to_dst,
                    neighbors: build_dst_neighbors,
                    gas_index,
                };
                for &mid1 in &src_out_for_hop2 {
                    let mid_has_dirty = graph_index.sorted_edges_for(mid1).iter().any(|e| {
                        eligible.contains(e.pool_id.0) && mutated_union.contains(&e.pool_id)
                    });
                    if mid_has_dirty {
                        continue;
                    }
                    let mut h2_out: BumpVec<'_, (TokenId, PoolId, u64)> =
                        BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES, arena);
                    let mut h2_scanned = 0u32;
                    let dst_filter = (req.max_hops == 3).then_some(&mut build_dst_table);
                    collect_best_outgoing_neighbors_indexed(
                        view,
                        &graph_index,
                        &[],
                        eligible,
                        mid1,
                        req.src,
                        1,
                        &mut h2_scanned,
                        &mut h2_out,
                        arena,
                        hop_screen,
                        pricer.as_deref_mut(),
                        gas_index,
                        Some(&mut hop_cache),
                        dst_filter,
                    );
                    clean_hop2.push(CachedHop2Entry {
                        mid1,
                        edges: h2_out.to_vec(),
                        pools_scanned: h2_scanned,
                    });
                }
            }
        }

        Some(Self {
            src: req.src,
            dst: req.dst,
            max_hops: req.max_hops,
            graph_index,
            #[cfg(test)]
            mutated_union: SmallVec::from_slice(mutated_union),
            direct_pools_scanned,
            direct_clean_depth,
            direct_clean_rate,
            direct_dirty_pools,
            dst_is_small,
            dst_pools_scanned,
            clean_dst_entries,
            dirty_dst_mids,
            src_outgoing,
            clean_hop2,
        })
    }
}

#[cfg(test)]
pub(crate) fn extract_candidate_subgraph_for_trade_with_pricer<'s>(
    view: SnapshotView<'s>,
    eligible: &RoaringBitmap,
    req: TradeSubgraphRequest,
    scratch: &mut RoutingScratchpad,
    pricer: Option<&mut ResolvedGasPricer<'_>>,
    hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
) -> Result<CandidateSubgraph, RoutingError> {
    extract_candidate_subgraph_for_trade_with_cache(
        view, eligible, req, scratch, pricer, hop_cache, None,
    )
}

pub(crate) fn extract_candidate_subgraph_for_trade_with_cache<'s>(
    view: SnapshotView<'s>,
    eligible: &RoaringBitmap,
    req: TradeSubgraphRequest,
    scratch: &mut RoutingScratchpad,
    pricer: Option<&mut ResolvedGasPricer<'_>>,
    hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
    prefix_cache: Option<&Stage1PrefixCache>,
) -> Result<CandidateSubgraph, RoutingError> {
    extract_candidate_subgraph_with_pricer(
        view,
        eligible,
        req.families,
        PathQuery {
            src: req.src,
            dst: req.dst,
            max_hops: req.max_hops,
            screen: req.screen,
            depth: DepthMode::Hydrated,
        },
        scratch,
        pricer,
        hop_cache,
        prefix_cache,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Stage-1 candidate subgraph extraction with optional per-trade pricer, hop cache, and beam prefix cache"
)]
fn extract_candidate_subgraph_with_pricer<'s>(
    view: SnapshotView<'s>,
    eligible: &RoaringBitmap,
    families: PathFamilies,
    query: PathQuery,
    scratch: &mut RoutingScratchpad,
    pricer: Option<&mut ResolvedGasPricer<'_>>,
    hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
    prefix_cache: Option<&Stage1PrefixCache>,
) -> Result<CandidateSubgraph, RoutingError> {
    let snapshot = view.snapshot();
    if scratch.graph_index.is_none()
        && scratch.shared_overlay.is_none()
        && view.overlay().is_none()
        && prefix_cache.is_none()
        && matches!(families, PathFamilies::Mixed)
        && matches!(query.depth, DepthMode::Hydrated)
        && let Some(backward) = scratch.direct_only_scans(snapshot, eligible, query)
    {
        let mut result = extract_candidate_subgraph_with_graph(
            view,
            None,
            &[],
            eligible,
            families,
            PathQuery {
                max_hops: 1,
                ..query
            },
            scratch,
            pricer,
            hop_cache,
            None,
        )?;
        result.pools_scanned = result.pools_scanned.saturating_add(backward);
        return Ok(result);
    }
    if matches!(families, PathFamilies::Mixed)
        && prefix_cache.is_some_and(|cache| cache.matches_query(&query))
    {
        return extract_candidate_subgraph_with_graph(
            view,
            None,
            &[],
            eligible,
            families,
            query,
            scratch,
            pricer,
            hop_cache,
            prefix_cache,
        );
    }
    if scratch.graph_index.is_none()
        && scratch.shared_overlay.is_none()
        && view.overlay().is_none()
        && prefix_cache.is_none()
        && matches!(families, PathFamilies::Mixed)
        && let Some(subgraph) = shared_intermediate_paths(snapshot, eligible, query)
            .or_else(|| intersect_endpoint_markets(snapshot, eligible, query, scratch))
    {
        scratch.reset();
        return Ok(subgraph);
    }
    let mut mutated_pools: SmallVec<[(PoolId, u64); 16]> = SmallVec::new();
    let graph = if let Some(ov) = scratch.shared_overlay.as_ref()
        && ov.depth_fp == DepthIndexFingerprint::compute(snapshot)
    {
        mutated_pools.extend_from_slice(&ov.mutated_pools);
        Arc::clone(&ov.graph)
    } else {
        if let Some(overlay) = view.overlay() {
            overlay.for_each_touched_pool(|pid| {
                if !mutated_pools.iter().any(|&(existing, _)| existing == pid) {
                    mutated_pools.push((pid, normalized_pool_score_in_view(view, pid)));
                }
            });
        }
        scratch.ensure_graph_index(snapshot)
    };
    extract_candidate_subgraph_with_graph(
        view,
        Some(graph.as_ref()),
        &mutated_pools,
        eligible,
        families,
        query,
        scratch,
        pricer,
        hop_cache,
        prefix_cache,
    )
}

/// If both endpoints only pair with the same intermediate token, reaching the
/// destination in three hops would require a self-edge. With at most three
/// pools on each side every live edge survives the depth shortlist, so rate
/// screening cannot add a path. Both eager and lazy destination scans count
/// those same live edges. Four-hop queries retain the full scan for telemetry.
fn shared_intermediate_paths(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    query: PathQuery,
) -> Option<CandidateSubgraph> {
    let PathQuery {
        src, dst, max_hops, ..
    } = query;
    if !matches!(max_hops, 2 | 3) || !matches!(query.depth, DepthMode::Hydrated) {
        return None;
    }
    validate_path_endpoints(snapshot, src, dst).ok()?;
    let source = snapshot.pools_for_token(src)?;
    let destination = snapshot.pools_for_token(dst)?;
    if source.len() > TOP_DST_POOLS_PER_MID || destination.len() > TOP_DST_POOLS_PER_MID {
        return None;
    }
    let [a, b] = *snapshot.csr.tokens_for_pool(*source.first()?)? else {
        return None;
    };
    let mid = if a == src { b } else { a };
    if mid == src || mid == dst || mid.0 >= snapshot.csr.num_tokens {
        return None;
    }
    let live_edges = |row: &[PoolId], endpoint| {
        let mut edges = SmallVec::<[(PoolId, u64); TOP_DST_POOLS_PER_MID]>::new();
        if !row.is_sorted_by(|a, b| a < b) {
            return None;
        }
        for &pid in row {
            let tokens = snapshot.csr.tokens_for_pool(pid)?;
            if tokens != [endpoint, mid] && tokens != [mid, endpoint] {
                return None;
            }
            if eligible.contains(pid.0) {
                let score = normalized_pool_score(snapshot, pid);
                if score > 0 {
                    edges.push((pid, score));
                }
            }
        }
        (!edges.is_empty()).then_some(edges)
    };
    let first = live_edges(source, src)?;
    let last = live_edges(destination, dst)?;
    let scanned = u32::try_from(first.len().checked_add(last.len())?).ok()?;
    let mut paths = SmallVec::new();
    for (pid, score) in first {
        // The source is below the hub threshold. Only the forward score
        // receives the touching-hubs bonus, as in the sorted adjacency.
        let forward = if snapshot.bitmaps.touching_hubs.contains(pid.0) {
            apply_hub_log2_bonus(score)
        } else {
            score
        };
        for &(exit, backward) in &last {
            paths.push(CandidatePath {
                hops: smallvec::smallvec![
                    PathHop {
                        pool_id: pid,
                        token_in: src,
                        token_out: mid
                    },
                    PathHop {
                        pool_id: exit,
                        token_in: mid,
                        token_out: dst
                    },
                ],
                heuristic_score: forward.min(backward),
            });
        }
    }
    Some(finish_subgraph(src, dst, paths, scanned))
}

/// Up to six distinct partners on each side give at most 36 path combinations.
/// With one live pool per pair, the depth shortlists retain every edge and the
/// rate shortlists cannot add any. Preserve the indexed eager scan counts.
fn intersect_endpoint_markets(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    query: PathQuery,
    scratch: &mut RoutingScratchpad,
) -> Option<CandidateSubgraph> {
    let PathQuery {
        src, dst, max_hops, ..
    } = query;
    if max_hops != 3 || !matches!(query.depth, DepthMode::Hydrated) {
        return None;
    }
    validate_path_endpoints(snapshot, src, dst).ok()?;
    let markets = |endpoint| {
        let row = snapshot.pools_for_token(endpoint)?;
        let mut edges = SmallVec::<[(TokenId, PoolId, u64); 6]>::new();
        if row.len() > edges.inline_size() {
            return None;
        }
        for &pid in row {
            if !eligible.contains(pid.0) {
                continue;
            }
            let [a, b] = *snapshot.csr.tokens_for_pool(pid)? else {
                return None;
            };
            let other = if a == endpoint {
                b
            } else if b == endpoint {
                a
            } else {
                return None;
            };
            let depth = normalized_pool_score(snapshot, pid);
            // A drained direct market could still qualify by net rate.
            if other == endpoint
                || other.0 >= snapshot.csr.num_tokens
                || depth == 0
                || edges.iter().any(|e| e.0 == other)
            {
                return None;
            }
            edges.push((other, pid, depth));
        }
        Some(edges)
    };
    let first = markets(src)?;
    let last = markets(dst)?;
    if first.iter().filter(|e| e.0 != dst).count() < 2
        || last.iter().all(|e| e.0 == src)
        || scratch.has_wide_pools(snapshot)?
    {
        return None;
    }
    // A direct market counts once in the direct scan and again in the
    // backward scan. Each other endpoint market counts once.
    let mut scanned = u32::try_from(first.len().checked_add(last.len())?).ok()?;
    let mut paths = SmallVec::new();
    for (a, pid, depth) in first {
        let entry = PathHop {
            pool_id: pid,
            token_in: src,
            token_out: a,
        };
        if a == dst {
            paths.push(CandidatePath {
                hops: smallvec::smallvec![entry],
                heuristic_score: depth,
            });
            continue;
        }
        let score = if snapshot.bitmaps.touching_hubs.contains(pid.0) {
            apply_hub_log2_bonus(depth)
        } else {
            depth
        };
        for &(b, exit, tail) in &last {
            if b == src {
                continue;
            }
            let mut hops: SmallVec<[PathHop; 4]> = smallvec::smallvec![entry];
            let mut heuristic_score = score.min(tail);
            if a != b {
                let MarketBridge::Unique(bridge, middle) = market_bridge(snapshot, eligible, a, b)?
                else {
                    continue;
                };
                hops.push(PathHop {
                    pool_id: bridge,
                    token_in: a,
                    token_out: b,
                });
                heuristic_score = heuristic_score.min(middle);
                scanned = scanned.checked_add(1)?;
            }
            hops.push(PathHop {
                pool_id: exit,
                token_in: b,
                token_out: dst,
            });
            paths.push(CandidatePath {
                hops,
                heuristic_score,
            });
        }
    }
    Some(finish_subgraph(src, dst, paths, scanned))
}

enum MarketBridge {
    Absent,
    Unique(PoolId, u64),
}

/// Return `None` when the intersection needs the full indexed scan.
fn market_bridge(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    from: TokenId,
    to: TokenId,
) -> Option<MarketBridge> {
    let left = snapshot.pools_for_token(from)?;
    let right = snapshot.pools_for_token(to)?;
    let row = if left.len() < right.len() {
        left
    } else {
        right
    };
    if row.len() > MAX_HUB_NON_HUB_SCAN {
        return None;
    }
    let mut found = MarketBridge::Absent;
    for &pid in row {
        let tokens = snapshot.csr.tokens_for_pool(pid)?;
        if !tokens.contains(&from) || !tokens.contains(&to) || !eligible.contains(pid.0) {
            continue;
        }
        if tokens.len() != 2 || matches!(found, MarketBridge::Unique(..)) {
            return None;
        }
        let score = normalized_pool_score(snapshot, pid);
        if score == 0 {
            continue;
        }
        let boost = if left.len() > HIGH_DEGREE_HUB_THRESHOLD {
            // A large hub may stop looking at non-hub edges after its cap.
            // Hub-to-hub edges are always considered before that pass.
            if left.len() > MAX_HUB_NON_HUB_SCAN && right.len() <= HIGH_DEGREE_HUB_THRESHOLD {
                return None;
            }
            right.len() > HIGH_DEGREE_HUB_THRESHOLD
        } else {
            snapshot.bitmaps.touching_hubs.contains(pid.0)
        };
        found = MarketBridge::Unique(
            pid,
            if boost {
                apply_hub_log2_bonus(score)
            } else {
                score
            },
        );
    }
    Some(found)
}

pub(crate) fn validate_path_endpoints(
    snapshot: &PoolSnapshot,
    src: TokenId,
    dst: TokenId,
) -> Result<(), RoutingError> {
    if src == dst {
        return Err(RoutingError::InvalidRequest(
            "source and destination tokens must differ",
        ));
    }
    if src.0 >= snapshot.csr.num_tokens || dst.0 >= snapshot.csr.num_tokens {
        return Err(RoutingError::InvalidRequest("token_id out of CSR bounds"));
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "Stage-1 subgraph dispatcher taking optional prebuilt GraphRoutingIndex and sparse mutated scores"
)]
fn extract_candidate_subgraph_with_graph<'s>(
    view: SnapshotView<'s>,
    graph_index: Option<&GraphRoutingIndex>,
    mutated_pools: &[(PoolId, u64)],
    eligible: &RoaringBitmap,
    families: PathFamilies,
    query: PathQuery,
    scratch: &mut RoutingScratchpad,
    mut pricer: Option<&mut ResolvedGasPricer<'_>>,
    mut hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
    prefix_cache: Option<&Stage1PrefixCache>,
) -> Result<CandidateSubgraph, RoutingError> {
    let snapshot = view.snapshot();
    let PathQuery {
        src, dst, max_hops, ..
    } = query;
    if max_hops == 0 || max_hops > 4 {
        return Err(RoutingError::InvalidRequest(
            "max_hops must be within 1..=4",
        ));
    }
    validate_path_endpoints(snapshot, src, dst)?;
    scratch.reset();

    let use_index = graph_index
        .filter(|idx| !(matches!(query.depth, DepthMode::AllowColdBins) && idx.has_cold_bins));

    let mut pools_scanned: u32 = 0;
    let mut paths: SmallVec<[CandidatePath; MAX_CANDIDATE_PATHS]> = SmallVec::new();
    match families {
        PathFamilies::Mixed => {
            if let Some(cache) = prefix_cache.filter(|cache| cache.matches_query(&query)) {
                enumerate_paths_with_prefix_cache(
                    view,
                    eligible,
                    query,
                    cache,
                    scratch,
                    pricer.as_deref_mut(),
                    hop_cache.as_deref_mut(),
                    &mut paths,
                    &mut pools_scanned,
                );
            } else if let Some(index) = use_index {
                enumerate_paths_indexed(
                    view,
                    index,
                    mutated_pools,
                    eligible,
                    query,
                    scratch,
                    pricer.as_deref_mut(),
                    hop_cache.as_deref_mut(),
                    &mut paths,
                    &mut pools_scanned,
                );
            } else {
                enumerate_paths(
                    view,
                    eligible,
                    query,
                    scratch,
                    pricer.as_deref_mut(),
                    hop_cache.as_deref_mut(),
                    &mut paths,
                    &mut pools_scanned,
                );
            }
        }
        PathFamilies::Single => {
            // One enumeration per pool kind over that kind's eligible pools: every path found is
            // single-kind by construction, and each kind keeps its own best pools per hop token.
            // A single-kind path from `src` to `dst` requires both endpoints to touch at least one
            // pool in `by_protocol[kind]`; skip all non-shared kinds in O(1) when indexed.
            let shared_kind_mask = use_index.map_or(u16::MAX, |index| {
                index.token_by_protocol_mask(src) & index.token_by_protocol_mask(dst)
            });
            for kind in PoolKindTag::ALL {
                if (shared_kind_mask & kind.mask_bit()) == 0 {
                    continue;
                }
                let Some(kind_pools) = snapshot.bitmaps.by_protocol.get(kind.index()) else {
                    continue;
                };
                let kind_eligible = eligible & kind_pools;
                if !kind_eligible.is_empty() {
                    if let Some(index) = use_index {
                        enumerate_paths_indexed(
                            view,
                            index,
                            mutated_pools,
                            &kind_eligible,
                            query,
                            scratch,
                            pricer.as_deref_mut(),
                            hop_cache.as_deref_mut(),
                            &mut paths,
                            &mut pools_scanned,
                        );
                    } else {
                        enumerate_paths(
                            view,
                            &kind_eligible,
                            query,
                            scratch,
                            pricer.as_deref_mut(),
                            hop_cache.as_deref_mut(),
                            &mut paths,
                            &mut pools_scanned,
                        );
                    }
                }
            }
        }
    }

    Ok(finish_subgraph(src, dst, paths, pools_scanned))
}

fn finish_subgraph(
    src: TokenId,
    dst: TokenId,
    mut paths: SmallVec<[CandidatePath; MAX_CANDIDATE_PATHS]>,
    pools_scanned: u32,
) -> CandidateSubgraph {
    // Sort paths deterministically: higher heuristic score first, shorter hops second, canonical pool IDs third.
    paths.sort_by(|a, b| {
        b.heuristic_score
            .cmp(&a.heuristic_score)
            .then_with(|| a.hops.len().cmp(&b.hops.len()))
            .then_with(|| {
                let iter_a = a.hops.iter().map(|h| (h.pool_id.0, h.token_out.0));
                let iter_b = b.hops.iter().map(|h| (h.pool_id.0, h.token_out.0));
                iter_a.cmp(iter_b)
            })
    });
    paths.truncate(MAX_CANDIDATE_PATHS);

    // Collect distinct candidate pools (bounded strictly to MAX_CANDIDATE_POOLS = 64), trimming
    // any trailing paths whose pools would exceed the 64-pool budget.
    let mut pools: SmallVec<[PoolId; MAX_CANDIDATE_POOLS]> = SmallVec::new();
    let mut kept_paths: SmallVec<[CandidatePath; MAX_CANDIDATE_PATHS]> = SmallVec::new();
    for path in paths {
        let mut new_pools: SmallVec<[PoolId; 4]> = SmallVec::new();
        for hop in &path.hops {
            if !pools.contains(&hop.pool_id) && !new_pools.contains(&hop.pool_id) {
                new_pools.push(hop.pool_id);
            }
        }
        if pools.len().saturating_add(new_pools.len()) <= MAX_CANDIDATE_POOLS {
            for pid in new_pools {
                pools.push(pid);
            }
            kept_paths.push(path);
        }
    }
    pools.sort_unstable();

    CandidateSubgraph {
        src,
        dst,
        pools,
        paths: kept_paths,
        pools_scanned,
    }
}

/// Source, destination, hop bound, and optional direct-screen context of one Stage-1 pass.
#[derive(Clone, Copy)]
struct PathQuery {
    src: TokenId,
    dst: TokenId,
    max_hops: u8,
    screen: Option<DirectScreenContext>,
    depth: DepthMode,
}

#[derive(Clone, Copy)]
enum DepthMode {
    Hydrated,
    AllowColdBins,
}

impl DepthMode {
    fn score(self, view: SnapshotView<'_>, pid: PoolId) -> u64 {
        let score = normalized_pool_score_in_view(view, pid);
        let snapshot = view.snapshot();
        if score == 0
            && matches!(self, Self::AllowColdBins)
            && snapshot
                .csr
                .locator(pid)
                .is_some_and(|loc| loc.protocol_tag == PoolKindTag::DiscreteBin)
            && snapshot.needs_route_pages(pid)
        {
            // A header-only bin has unknown depth until its first RPC page read.
            1
        } else {
            score
        }
    }
}

#[inline]
fn min_multi_hop_cutoff(paths: &[CandidatePath]) -> Option<u64> {
    if paths.len() < MAX_CANDIDATE_PATHS {
        return None;
    }
    paths
        .iter()
        .filter(|p| p.hops.len() > 1)
        .map(|p| p.heuristic_score)
        .min()
}

#[inline]
fn live_base_score(index: &GraphRoutingIndex, mutated_pools: &[(PoolId, u64)], pid: PoolId) -> u64 {
    if !mutated_pools.is_empty()
        && let Some(&(_, score)) = mutated_pools.iter().find(|&&(mp, _)| mp == pid)
    {
        return score;
    }
    index.base_score_of(pid)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DstRateMode {
    DepthOnly,
    PromoteRate,
}

struct LazyDstTable<'a, 'b, 'g> {
    src: TokenId,
    dst: TokenId,
    gen_disc: u32,
    gen_conn_unrated: u32,
    gen_conn_rated: u32,
    is_complete: bool,
    dst_gen: &'b mut [u32],
    best_to_dst: &'b mut [[(PoolId, u64); TOP_DST_POOLS_PER_MID]],
    neighbors: BumpVec<'a, TokenId>,
    gas_index: Option<&'g GraphRoutingIndex>,
}

impl LazyDstTable<'_, '_, '_> {
    /// For a long hub scan, mark possible predecessors of dst from raw CSR,
    /// including zero-depth and wide pools. Never overwrite a resolved state.
    /// The fourth stamp still takes the normal lazy path in `resolve`.
    fn mark_neighbors(&mut self, snapshot: &PoolSnapshot, scan_len: usize) -> bool {
        if self.is_complete {
            return true;
        }
        let Some(pools) = snapshot.pools_for_token(self.dst) else {
            return false;
        };
        if pools.len().saturating_mul(8) >= scan_len {
            return false;
        }
        for &pid in pools {
            let Some(tokens) = snapshot.csr.tokens_for_pool(pid) else {
                return false;
            };
            for &token in tokens {
                if let Ok(idx) = usize::try_from(token.0)
                    && let Some(stamp) = self.dst_gen.get_mut(idx)
                    && *stamp < self.gen_disc
                {
                    *stamp = self.gen_disc.saturating_add(3);
                }
            }
        }
        true
    }

    /// Only call after marking. The multi-token sentinel is out of bounds,
    /// so those pools still go through the full per-token walk.
    fn excludes(&self, token: TokenId) -> bool {
        usize::try_from(token.0)
            .ok()
            .and_then(|idx| self.dst_gen.get(idx))
            .is_some_and(|&stamp| stamp <= self.gen_disc)
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "lazy (mid -> dst) Top-3 + fee-adjusted rate promotion over pair index"
    )]
    fn resolve<'s>(
        &mut self,
        view: SnapshotView<'s>,
        index: &GraphRoutingIndex,
        mutated_pools: &[(PoolId, u64)],
        eligible: &RoaringBitmap,
        tok: TokenId,
        screen: Option<DirectScreenContext>,
        rate_mode: DstRateMode,
        pools_scanned: &mut u32,
        pricer: Option<&mut ResolvedGasPricer<'_>>,
        hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
    ) -> bool {
        let snapshot = view.snapshot();
        if tok == self.dst || tok == self.src {
            return false;
        }
        let Ok(t_idx) = usize::try_from(tok.0) else {
            return false;
        };
        let Some(&stamp) = self.dst_gen.get(t_idx) else {
            return false;
        };
        if stamp == self.gen_disc {
            return false;
        }
        if stamp == self.gen_conn_rated {
            return true;
        }
        if stamp == self.gen_conn_unrated {
            if rate_mode == DstRateMode::DepthOnly {
                return true;
            }
            if let Some(depth_slots) = self.best_to_dst.get_mut(t_idx) {
                promote_mid_to_dst_rate(
                    view,
                    index,
                    mutated_pools,
                    eligible,
                    tok,
                    self.dst,
                    screen,
                    depth_slots,
                    pricer,
                    self.gas_index,
                    hop_cache,
                );
            }
            if let Some(slot) = self.dst_gen.get_mut(t_idx) {
                *slot = self.gen_conn_rated;
            }
            return true;
        }
        if self.is_complete {
            return false;
        }

        // Unvisited in lazy mode: scan pre-sorted pair_pools_for(tok, dst).
        let empty_top3 = [(PoolId(u32::MAX), 0u64); TOP_DST_POOLS_PER_MID];
        let mut top3 = empty_top3;
        let mut has_overflow = false;
        let pair_entries = index.pair_pools_for(tok, self.dst);
        for entry in pair_entries {
            if entry.base_score == 0 && mutated_pools.is_empty() {
                break;
            }
            if !eligible.contains(entry.pool_id.0) {
                continue;
            }
            *pools_scanned = pools_scanned.saturating_add(1);
            let score = if mutated_pools.is_empty() {
                entry.base_score
            } else {
                live_base_score(index, mutated_pools, entry.pool_id)
            };
            if score == 0 {
                continue;
            }
            if insert_top3(&mut top3, entry.pool_id, score).is_some() {
                has_overflow = true;
                if mutated_pools.is_empty() && index.wide_multi_token_pools.is_empty() {
                    break;
                }
            }
        }
        if !index.wide_multi_token_pools.is_empty() {
            for &pid in &index.wide_multi_token_pools {
                if !eligible.contains(pid.0) {
                    continue;
                }
                if let Some(tokens) = snapshot.csr.tokens_for_pool(pid)
                    && tokens.contains(&tok)
                    && tokens.contains(&self.dst)
                {
                    *pools_scanned = pools_scanned.saturating_add(1);
                    let score = live_base_score(index, mutated_pools, pid);
                    if score > 0 && insert_top3(&mut top3, pid, score).is_some() {
                        has_overflow = true;
                    }
                }
            }
        }

        if top3.first().is_none_or(|&(_, s)| s == 0) {
            if let Some(slot) = self.dst_gen.get_mut(t_idx) {
                *slot = self.gen_disc;
            }
            return false;
        }

        if let Some(slots) = self.best_to_dst.get_mut(t_idx) {
            *slots = top3;
            if has_overflow && screen.is_some() {
                if rate_mode == DstRateMode::PromoteRate {
                    promote_mid_to_dst_rate(
                        view,
                        index,
                        mutated_pools,
                        eligible,
                        tok,
                        self.dst,
                        screen,
                        slots,
                        pricer,
                        self.gas_index,
                        hop_cache,
                    );
                    if let Some(g) = self.dst_gen.get_mut(t_idx) {
                        *g = self.gen_conn_rated;
                    }
                } else if let Some(g) = self.dst_gen.get_mut(t_idx) {
                    *g = self.gen_conn_unrated;
                }
            } else if let Some(g) = self.dst_gen.get_mut(t_idx) {
                *g = self.gen_conn_rated;
            }
        }
        true
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "lazy per-mid rate promotion over pair_pools_for(tok, dst) when > 3 parallel pools exist"
)]
fn promote_mid_to_dst_rate<'s>(
    view: SnapshotView<'s>,
    index: &GraphRoutingIndex,
    mutated_pools: &[(PoolId, u64)],
    eligible: &RoaringBitmap,
    tok: TokenId,
    dst: TokenId,
    screen: Option<DirectScreenContext>,
    depth_slots: &mut [(PoolId, u64); TOP_DST_POOLS_PER_MID],
    mut pricer: Option<&mut ResolvedGasPricer<'_>>,
    gas_index: Option<&GraphRoutingIndex>,
    mut hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
) {
    if screen.is_none() {
        return;
    }
    let snapshot = view.snapshot();
    let mut rate_slots = [(PoolId(u32::MAX), 0u64); TOP_DST_POOLS_PER_MID];
    for &(dpid, dscore) in depth_slots.iter() {
        if dscore == 0 {
            continue;
        }
        let rate = neighbor_net_rate(
            view,
            dpid,
            tok,
            dst,
            screen,
            pricer.as_deref_mut(),
            gas_index,
            hop_cache.as_deref_mut(),
        );
        if rate > 0 {
            let _ = insert_top3(&mut rate_slots, dpid, rate);
        }
    }

    let mut best_extra: Option<(PoolId, u64, u64)> = None;
    let mut inspect_extra = |ep_id: PoolId, ep_depth: u64| {
        if ep_depth == 0 || depth_slots.iter().any(|&(existing, _)| existing == ep_id) {
            return;
        }
        let rate = neighbor_net_rate(
            view,
            ep_id,
            tok,
            dst,
            screen,
            pricer.as_deref_mut(),
            gas_index,
            hop_cache.as_deref_mut(),
        );
        if rate > 0 {
            let _ = insert_top3(&mut rate_slots, ep_id, rate);
            if best_extra.is_none_or(|(bp, br, _)| rate > br || (rate == br && ep_id.0 < bp.0)) {
                best_extra = Some((ep_id, rate, ep_depth));
            }
        }
    };

    for entry in index.pair_pools_for(tok, dst) {
        if entry.base_score == 0 && mutated_pools.is_empty() {
            break;
        }
        if !eligible.contains(entry.pool_id.0) {
            continue;
        }
        let ep_depth = if mutated_pools.is_empty() {
            entry.base_score
        } else {
            live_base_score(index, mutated_pools, entry.pool_id)
        };
        inspect_extra(entry.pool_id, ep_depth);
    }
    if !index.wide_multi_token_pools.is_empty() {
        for &pid in &index.wide_multi_token_pools {
            if !eligible.contains(pid.0) {
                continue;
            }
            if let Some(tokens) = snapshot.csr.tokens_for_pool(pid)
                && tokens.contains(&tok)
                && tokens.contains(&dst)
            {
                let ep_depth = live_base_score(index, mutated_pools, pid);
                inspect_extra(pid, ep_depth);
            }
        }
    }

    if let Some(&(pid, rate)) = rate_slots.iter().find(|&&(pid, score)| {
        score > 0 && !depth_slots.iter().any(|&(existing, _)| existing == pid)
    }) && let Some(last) = depth_slots.last_mut()
    {
        let extra_depth = best_extra.filter(|&(bp, _, _)| bp == pid).map_or_else(
            || live_base_score(index, mutated_pools, pid),
            |(_, _, ds)| ds,
        );
        *last = (pid, extra_depth.max(u64::from(rate > 0)));
    }
}

/// Indexed Stage-1 path enumeration using precomputed depth scores, hub-partitioned depth-sorted
/// CSR adjacency, O(1) canonical `(src, dst)` / `(mid, dst)` pair lookups, and lazy on-demand
/// backward reachability & rate promotion.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "single-pass arena-scoped indexed K-hop traversal keeping BumpVec lifetimes local"
)]
fn enumerate_paths_indexed<'s>(
    view: SnapshotView<'s>,
    index: &GraphRoutingIndex,
    mutated_pools: &[(PoolId, u64)],
    eligible: &RoaringBitmap,
    query: PathQuery,
    scratch: &mut RoutingScratchpad,
    mut pricer: Option<&mut ResolvedGasPricer<'_>>,
    mut hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
    paths: &mut SmallVec<[CandidatePath; MAX_CANDIDATE_PATHS]>,
    pools_scanned: &mut u32,
) {
    let snapshot = view.snapshot();
    let gas_index = pricer
        .as_ref()
        .is_some_and(|p| index.matches_snapshot_for_gas(p.snapshot()))
        .then_some(index);
    let PathQuery {
        src,
        dst,
        max_hops,
        screen,
        ..
    } = query;
    let num_tokens = usize::try_from(snapshot.csr.num_tokens).unwrap_or(0);
    let gen_base = if max_hops >= 2 {
        scratch.next_dst_gen(num_tokens)
    } else {
        0
    };
    let RoutingScratchpad {
        arena,
        dst_gen,
        best_to_dst,
        ..
    } = scratch;

    // 1. Direct 1-hop pools via O(1) pre-sorted pair_pools_for(src, dst).
    let mut direct_by_depth: BumpVec<'_, (PoolId, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_DEPTH_POOLS, arena);
    let mut direct_by_rate: BumpVec<'_, (PoolId, u64, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_RATE_POOLS, arena);

    let direct_entries = index.pair_pools_for(src, dst);
    let sorted_direct_fast = mutated_pools.is_empty() && index.wide_multi_token_pools.is_empty();
    for entry in direct_entries {
        if !eligible.contains(entry.pool_id.0) {
            continue;
        }
        *pools_scanned = pools_scanned.saturating_add(1);
        let depth_score = if mutated_pools.is_empty() {
            entry.base_score
        } else {
            live_base_score(index, mutated_pools, entry.pool_id)
        };
        if depth_score > 0 {
            if sorted_direct_fast {
                if direct_by_depth.len() < MAX_DIRECT_DEPTH_POOLS {
                    direct_by_depth.push((entry.pool_id, depth_score));
                }
            } else {
                insert_top_k_bump(
                    &mut direct_by_depth,
                    (entry.pool_id, depth_score),
                    MAX_DIRECT_DEPTH_POOLS,
                );
            }
        }
        let net_rate_score = direct_pool_net_rate_score(
            view,
            entry.pool_id,
            src,
            dst,
            screen,
            pricer.as_deref_mut(),
            gas_index,
            hop_cache.as_deref_mut(),
        );
        if net_rate_score > 0 {
            insert_top_k_rate_bump(
                &mut direct_by_rate,
                (entry.pool_id, net_rate_score, depth_score),
                MAX_DIRECT_RATE_POOLS,
            );
        }
    }
    if !index.wide_multi_token_pools.is_empty() {
        for &pid in &index.wide_multi_token_pools {
            if !eligible.contains(pid.0) {
                continue;
            }
            if let Some(tokens) = snapshot.csr.tokens_for_pool(pid)
                && tokens.contains(&src)
                && tokens.contains(&dst)
            {
                *pools_scanned = pools_scanned.saturating_add(1);
                let depth_score = live_base_score(index, mutated_pools, pid);
                if depth_score > 0 {
                    insert_top_k_bump(
                        &mut direct_by_depth,
                        (pid, depth_score),
                        MAX_DIRECT_DEPTH_POOLS,
                    );
                }
                let net_rate_score = direct_pool_net_rate_score(
                    view,
                    pid,
                    src,
                    dst,
                    screen,
                    pricer.as_deref_mut(),
                    gas_index,
                    hop_cache.as_deref_mut(),
                );
                if net_rate_score > 0 {
                    insert_top_k_rate_bump(
                        &mut direct_by_rate,
                        (pid, net_rate_score, depth_score),
                        MAX_DIRECT_RATE_POOLS,
                    );
                }
            }
        }
    }

    if !sorted_direct_fast {
        direct_by_depth.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    }
    direct_by_rate.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut direct_edges: BumpVec<'_, (PoolId, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_POOLS, arena);
    for &(pid, depth_score) in &direct_by_depth {
        if direct_edges.len() >= MAX_DIRECT_POOLS {
            break;
        }
        direct_edges.push((pid, depth_score));
    }
    for &(pid, _rate_score, depth_score) in &direct_by_rate {
        if direct_edges.len() >= MAX_DIRECT_POOLS {
            break;
        }
        if !direct_edges.iter().any(|&(existing, _)| existing == pid) {
            direct_edges.push((pid, depth_score.max(1)));
        }
    }

    for &(pid, score) in &direct_edges {
        let mut hops = SmallVec::new();
        hops.push(PathHop {
            pool_id: pid,
            token_in: src,
            token_out: dst,
        });
        push_bounded_path(
            paths,
            CandidatePath {
                hops,
                heuristic_score: score,
            },
        );
    }

    if max_hops < 2 {
        return;
    }

    // 2. Adaptive backward reachability to dst:
    //    - Low-degree dst (<= 256 edges): eager scan builds exact `dst_neighbors` list for O(|dst_neighbors|)
    //      direct pair intersection on hub hop2/hop3 scans, with lazy per-mid rate promotion.
    //    - High-degree dst (> 256 edges): zero full-dst scan; resolve (mid -> dst) lazily on demand!
    let gen_disc = gen_base;
    let gen_conn_unrated = gen_base.saturating_add(1);
    let gen_conn_rated = gen_base.saturating_add(2);
    let empty_top3 = [(PoolId(u32::MAX), 0u64); TOP_DST_POOLS_PER_MID];
    let dst_edges = index.sorted_edges_for(dst);
    let dst_is_small = dst_edges.len() <= SMALL_DST_DEGREE_LIMIT
        && index.wide_multi_token_pools.is_empty()
        && mutated_pools.is_empty();
    let mut dst_neighbors: BumpVec<'_, TokenId> =
        BumpVec::with_capacity_in(if dst_is_small { dst_edges.len() } else { 0 }, arena);

    if dst_is_small {
        for edge in dst_edges {
            if !eligible.contains(edge.pool_id.0) {
                continue;
            }
            *pools_scanned = pools_scanned.saturating_add(1);
            let mut record_dst_neighbor = |tok: TokenId| {
                if tok == dst || tok == src {
                    return;
                }
                let Ok(t_idx) = usize::try_from(tok.0) else {
                    return;
                };
                let Some(g) = dst_gen.get_mut(t_idx) else {
                    return;
                };
                if *g != gen_conn_unrated && *g != gen_conn_rated {
                    *g = gen_conn_rated;
                    if let Some(slots) = best_to_dst.get_mut(t_idx) {
                        *slots = empty_top3;
                    }
                    dst_neighbors.push(tok);
                }
                if let Some(slots) = best_to_dst.get_mut(t_idx)
                    && insert_top3(slots, edge.pool_id, edge.base_score).is_some()
                    && screen.is_some()
                {
                    *g = gen_conn_unrated;
                }
            };
            if edge.other_token != MULTI_TOKEN_SENTINEL {
                record_dst_neighbor(edge.other_token);
            } else if let Some(tokens) = snapshot.csr.tokens_for_pool(edge.pool_id) {
                for &tok in tokens {
                    record_dst_neighbor(tok);
                }
            }
        }
    }

    let mut dst_table = LazyDstTable {
        src,
        dst,
        gen_disc,
        gen_conn_unrated,
        gen_conn_rated,
        is_complete: dst_is_small,
        dst_gen,
        best_to_dst,
        neighbors: dst_neighbors,
        gas_index,
    };

    // 3. Forward 1-hop scan from src via hub-partitioned depth-sorted CSR.
    let mut src_out: BumpVec<'_, (TokenId, PoolId, u64)> =
        BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES.saturating_mul(2), arena);
    collect_best_outgoing_neighbors_indexed(
        view,
        index,
        mutated_pools,
        eligible,
        src,
        dst,
        TOP_DST_POOLS_PER_MID,
        pools_scanned,
        &mut src_out,
        arena,
        screen,
        pricer.as_deref_mut(),
        gas_index,
        hop_cache.as_deref_mut(),
        None,
    );

    // 4. 2-hop paths: src -> mid1 -> dst (exact branch-and-bound: skip any edge whose score1
    //    cannot exceed the weakest multi-hop path once `paths` is full).
    for &(mid1, pid1, score1) in &src_out {
        if min_multi_hop_cutoff(paths).is_some_and(|cutoff| score1 <= cutoff) {
            continue;
        }
        if !dst_table.resolve(
            view,
            index,
            mutated_pools,
            eligible,
            mid1,
            screen,
            DstRateMode::PromoteRate,
            pools_scanned,
            pricer.as_deref_mut(),
            hop_cache.as_deref_mut(),
        ) {
            continue;
        }
        let Ok(m1_idx) = usize::try_from(mid1.0) else {
            continue;
        };
        if let Some(top3) = dst_table.best_to_dst.get(m1_idx) {
            for &(pid2, score2) in top3 {
                if score2 == 0 || pid1 == pid2 {
                    continue;
                }
                let mut hops = SmallVec::new();
                hops.push(PathHop {
                    pool_id: pid1,
                    token_in: src,
                    token_out: mid1,
                });
                hops.push(PathHop {
                    pool_id: pid2,
                    token_in: mid1,
                    token_out: dst,
                });
                push_bounded_path(
                    paths,
                    CandidatePath {
                        hops,
                        heuristic_score: score1.min(score2),
                    },
                );
            }
        }
    }

    // 5. 3-hop (and optional 4-hop) paths with memoized hop2/hop3 scans and exact branch-and-bound.
    if max_hops >= 3 {
        let hop_screen = screen.map(|ctx| DirectScreenContext {
            amount_in: U256::ZERO,
            ..ctx
        });
        let mut hop2_cache_keys: BumpVec<'_, (TokenId, usize, usize)> =
            BumpVec::with_capacity_in(src_out.len(), arena);
        let mut hop2_pool: BumpVec<'_, (TokenId, PoolId, u64)> =
            BumpVec::with_capacity_in(src_out.len().saturating_mul(8), arena);
        let mut hop3_cache_keys: BumpVec<'_, (TokenId, usize, usize)> = BumpVec::new_in(arena);
        let mut hop3_pool: BumpVec<'_, (TokenId, PoolId, u64)> = BumpVec::new_in(arena);

        for &(mid1, pid1, score1) in &src_out {
            if min_multi_hop_cutoff(paths).is_some_and(|cutoff| score1 <= cutoff) {
                continue;
            }
            let (h2_start, h2_end) = if let Some(&(_, s, e)) =
                hop2_cache_keys.iter().find(|&&(tok, _, _)| tok == mid1)
            {
                (s, e)
            } else {
                let s = hop2_pool.len();
                let dst_filter = (max_hops == 3).then_some(&mut dst_table);
                collect_best_outgoing_neighbors_indexed(
                    view,
                    index,
                    mutated_pools,
                    eligible,
                    mid1,
                    src,
                    1,
                    pools_scanned,
                    &mut hop2_pool,
                    arena,
                    hop_screen,
                    pricer.as_deref_mut(),
                    gas_index,
                    hop_cache.as_deref_mut(),
                    dst_filter,
                );
                let e = hop2_pool.len();
                hop2_cache_keys.push((mid1, s, e));
                (s, e)
            };

            let mut h2_idx = h2_start;
            while h2_idx < h2_end {
                let Some(&(mid2, pid2, score2)) = hop2_pool.get(h2_idx) else {
                    break;
                };
                h2_idx = h2_idx.saturating_add(1);
                if mid2 == src || mid2 == dst || mid2 == mid1 || pid2 == pid1 {
                    continue;
                }
                let prefix_score = score1.min(score2);
                if min_multi_hop_cutoff(paths).is_some_and(|cutoff| prefix_score <= cutoff) {
                    continue;
                }
                if dst_table.resolve(
                    view,
                    index,
                    mutated_pools,
                    eligible,
                    mid2,
                    screen,
                    DstRateMode::PromoteRate,
                    pools_scanned,
                    pricer.as_deref_mut(),
                    hop_cache.as_deref_mut(),
                ) && let Ok(m2_idx) = usize::try_from(mid2.0)
                    && let Some(top3) = dst_table.best_to_dst.get(m2_idx)
                {
                    for &(pid3, score3) in top3 {
                        if score3 == 0 || pid3 == pid1 || pid3 == pid2 {
                            continue;
                        }
                        let mut hops = SmallVec::new();
                        hops.push(PathHop {
                            pool_id: pid1,
                            token_in: src,
                            token_out: mid1,
                        });
                        hops.push(PathHop {
                            pool_id: pid2,
                            token_in: mid1,
                            token_out: mid2,
                        });
                        hops.push(PathHop {
                            pool_id: pid3,
                            token_in: mid2,
                            token_out: dst,
                        });
                        push_bounded_path(
                            paths,
                            CandidatePath {
                                hops,
                                heuristic_score: prefix_score.min(score3),
                            },
                        );
                    }
                }

                // 4-hop expansion ONLY when max_hops == 4 and we still have sparse connectivity.
                if max_hops >= 4 && paths.len() < MAX_CANDIDATE_PATHS {
                    let (h3_start, h3_end) = if let Some(&(_, s, e)) =
                        hop3_cache_keys.iter().find(|&&(tok, _, _)| tok == mid2)
                    {
                        (s, e)
                    } else {
                        let s = hop3_pool.len();
                        collect_best_outgoing_neighbors_indexed(
                            view,
                            index,
                            mutated_pools,
                            eligible,
                            mid2,
                            src,
                            1,
                            pools_scanned,
                            &mut hop3_pool,
                            arena,
                            hop_screen,
                            pricer.as_deref_mut(),
                            gas_index,
                            hop_cache.as_deref_mut(),
                            Some(&mut dst_table),
                        );
                        let e = hop3_pool.len();
                        hop3_cache_keys.push((mid2, s, e));
                        (s, e)
                    };
                    let mut emitted = 0usize;
                    for &(mid3, pid3, score3) in hop3_pool.get(h3_start..h3_end).unwrap_or_default()
                    {
                        if mid3 == mid1 {
                            continue;
                        }
                        if emitted >= 6 {
                            break;
                        }
                        emitted = emitted.saturating_add(1);
                        if mid3 == src
                            || mid3 == dst
                            || mid3 == mid2
                            || pid3 == pid1
                            || pid3 == pid2
                        {
                            continue;
                        }
                        if dst_table.resolve(
                            view,
                            index,
                            mutated_pools,
                            eligible,
                            mid3,
                            screen,
                            DstRateMode::PromoteRate,
                            pools_scanned,
                            pricer.as_deref_mut(),
                            hop_cache.as_deref_mut(),
                        ) && let Ok(m3_idx) = usize::try_from(mid3.0)
                            && let Some(top3) = dst_table.best_to_dst.get(m3_idx)
                        {
                            for &(pid4, score4) in top3 {
                                if score4 == 0 || pid4 == pid1 || pid4 == pid2 || pid4 == pid3 {
                                    continue;
                                }
                                let mut hops = SmallVec::new();
                                hops.push(PathHop {
                                    pool_id: pid1,
                                    token_in: src,
                                    token_out: mid1,
                                });
                                hops.push(PathHop {
                                    pool_id: pid2,
                                    token_in: mid1,
                                    token_out: mid2,
                                });
                                hops.push(PathHop {
                                    pool_id: pid3,
                                    token_in: mid2,
                                    token_out: mid3,
                                });
                                hops.push(PathHop {
                                    pool_id: pid4,
                                    token_in: mid3,
                                    token_out: dst,
                                });
                                push_bounded_path(
                                    paths,
                                    CandidatePath {
                                        hops,
                                        heuristic_score: score1.min(score2).min(score3).min(score4),
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Depth-sorted, hub-partitioned outgoing neighbor selection with exact monotonic early exit
/// and `O(|dst_neighbors|)` direct pair intersection when `dst` is low-degree.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "indexed hub-partitioned CSR frontier scan keeping BumpVec lifetimes local"
)]
fn collect_best_outgoing_neighbors_indexed<'a, 's>(
    view: SnapshotView<'s>,
    index: &GraphRoutingIndex,
    mutated_pools: &[(PoolId, u64)],
    eligible: &RoaringBitmap,
    from: TokenId,
    avoid_token: TokenId,
    max_per_neighbor: usize,
    pools_scanned: &mut u32,
    out: &mut BumpVec<'a, (TokenId, PoolId, u64)>,
    arena: &'a Bump,
    screen: Option<DirectScreenContext>,
    mut pricer: Option<&mut ResolvedGasPricer<'_>>,
    gas_index: Option<&GraphRoutingIndex>,
    mut hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
    mut dst_filter: Option<&mut LazyDstTable<'_, '_, '_>>,
) {
    const HUB_RATE_SHORTLIST_CAP: usize = 48;

    let all_edges = index.sorted_edges_for(from);
    if all_edges.is_empty() && mutated_pools.is_empty() {
        return;
    }

    let per_tok_cap = max_per_neighbor.max(1);
    let total_cap = MAX_HUB_OUT_EDGES.saturating_mul(per_tok_cap).min(32);
    let snapshot = view.snapshot();
    let prefer_hubs = snapshot
        .pools_for_token(from)
        .is_some_and(|s| s.len() > HIGH_DEGREE_HUB_THRESHOLD);
    // Lazy destination lookup normally probes each hub neighbor. If no token
    // can connect this hub to the destination, all of those probes would fail
    // without counting a scanned pool, emitting an edge or triggering a quote.
    if prefer_hubs
        && let Some(dt) = dst_filter.as_deref()
        && !dt.is_complete
        && index.excludes_hub_continuation(snapshot, dt.src, from, dt.dst, all_edges.len())
    {
        return;
    }
    let shortlist_per_tok = per_tok_cap.saturating_mul(2);

    let mut candidates: BumpVec<'a, (TokenId, PoolId, u64)> =
        BumpVec::with_capacity_in(total_cap.saturating_mul(2), arena);
    let mut min_cand_score = 0u64;

    let mut rated: BumpVec<'a, (TokenId, PoolId, u64, u64)> =
        BumpVec::with_capacity_in(if screen.is_some() { total_cap } else { 0 }, arena);
    let mut rate_shortlist: BumpVec<'a, (TokenId, PoolId, u64, u64)> = BumpVec::with_capacity_in(
        if prefer_hubs && screen.is_some() {
            HUB_RATE_SHORTLIST_CAP
        } else {
            0
        },
        arena,
    );
    let mut min_shortlist_score = 0u64;

    // Fast Path 1: when `dst` is low-degree and has far fewer neighbors than `from`'s degree,
    // look up `pair_pools_for(from, tok)` directly for each `tok` in `dst_neighbors` in O(|dst_neighbors|).
    let use_small_dst_pair_scan = dst_filter.as_ref().is_some_and(|dt| {
        dt.is_complete
            && index.wide_multi_token_pools.is_empty()
            && mutated_pools.is_empty()
            && dt.neighbors.len().saturating_mul(8) < all_edges.len()
    });

    if use_small_dst_pair_scan && let Some(dt) = dst_filter.as_deref() {
        let from_is_hub = index.is_hub_token(from);
        let max_per_pair_needed = if prefer_hubs {
            if screen.is_some() {
                shortlist_per_tok
            } else {
                per_tok_cap
            }
        } else if screen.is_some() {
            usize::MAX
        } else {
            per_tok_cap
        };

        for &tok in &dt.neighbors {
            if tok == from || tok == avoid_token {
                continue;
            }
            let tok_is_hub = index.is_hub_token(tok);
            let pair_entries = index.pair_pools_for(from, tok);
            let mut seen_for_tok = 0usize;
            for entry in pair_entries {
                if entry.base_score == 0 {
                    break;
                }
                if !eligible.contains(entry.pool_id.0) {
                    continue;
                }
                *pools_scanned = pools_scanned.saturating_add(1);
                let score = if from_is_hub {
                    if tok_is_hub {
                        apply_hub_log2_bonus(entry.base_score)
                    } else {
                        entry.base_score
                    }
                } else if snapshot.bitmaps.touching_hubs.contains(entry.pool_id.0) {
                    apply_hub_log2_bonus(entry.base_score)
                } else {
                    entry.base_score
                };
                let cand_can_enter = candidates.len() < total_cap || score > min_cand_score;
                let shortlist_can_enter = prefer_hubs
                    && screen.is_some()
                    && (rate_shortlist.len() < HUB_RATE_SHORTLIST_CAP
                        || score > min_shortlist_score);

                if cand_can_enter {
                    insert_neighbor(
                        &mut candidates,
                        (tok, entry.pool_id, score),
                        per_tok_cap,
                        total_cap,
                    );
                    if candidates.len() >= total_cap {
                        min_cand_score = candidates.iter().map(|e| e.2).min().unwrap_or(0);
                    }
                }
                if screen.is_some() {
                    if prefer_hubs {
                        if shortlist_can_enter {
                            insert_neighbor_with_depth(
                                &mut rate_shortlist,
                                (tok, entry.pool_id, score, entry.base_score),
                                shortlist_per_tok,
                                HUB_RATE_SHORTLIST_CAP,
                            );
                            if rate_shortlist.len() >= HUB_RATE_SHORTLIST_CAP {
                                min_shortlist_score =
                                    rate_shortlist.iter().map(|e| e.2).min().unwrap_or(0);
                            }
                        }
                    } else {
                        let rate = neighbor_net_rate(
                            view,
                            entry.pool_id,
                            from,
                            tok,
                            screen,
                            pricer.as_deref_mut(),
                            gas_index,
                            hop_cache.as_deref_mut(),
                        );
                        if rate != 0 {
                            insert_neighbor_with_depth(
                                &mut rated,
                                (tok, entry.pool_id, rate, entry.base_score),
                                per_tok_cap,
                                total_cap,
                            );
                        }
                    }
                }
                seen_for_tok = seen_for_tok.saturating_add(1);
                if seen_for_tok >= max_per_pair_needed {
                    break;
                }
            }
        }
    } else {
        // Fast Path 2: hub-partitioned depth-sorted CSR scan ([hub-to-hub | non-hub]) with exact
        // monotonic early exit once `candidates` and `rate_shortlist` are full above the current score.
        // Until the first candidate, the non-hub scan cap is inactive. If
        // exactly one edge can reach a destination neighbor, every other
        // lookup fails without counting a pool or quoting one. Keep that
        // edge in the normal scoring loop and still check all live overrides.
        let (hub_edges, non_hub_edges) = if prefer_hubs
            && let Some(dt) = dst_filter.as_deref()
            && !dt.is_complete
            && let Some(edge) = index.sole_bridge_edge(snapshot, dt.src, from, dt.dst)
        {
            (core::slice::from_ref(edge), &[][..])
        } else {
            index.hub_and_non_hub_edges_for(from)
        };
        let allow_depth_early_exit = prefer_hubs || screen.is_none();
        let has_dst_filter = dst_filter.is_some();

        for (is_non_hub_pass, slice) in [(false, hub_edges), (true, non_hub_edges)] {
            let mut eligible_non_hub_seen = 0usize;
            let mut marked = false;
            for edge in slice {
                // The scan cap only takes effect after the first candidate.
                // Beyond it we can skip impossible two-token edges without
                // affecting the eligible count, live scores or scan telemetry.
                if eligible_non_hub_seen >= MAX_HUB_NON_HUB_SCAN {
                    if !candidates.is_empty() {
                        break;
                    }
                    if marked
                        && dst_filter
                            .as_deref()
                            .is_some_and(|dt| dt.excludes(edge.other_token))
                    {
                        continue;
                    }
                }
                if allow_depth_early_exit {
                    let cand_done =
                        candidates.len() >= total_cap && edge.hub_score <= min_cand_score;
                    let shortlist_done = screen.is_none()
                        || (prefer_hubs
                            && rate_shortlist.len() >= HUB_RATE_SHORTLIST_CAP
                            && edge.hub_score <= min_shortlist_score);
                    if cand_done && shortlist_done {
                        break;
                    }
                }

                if edge.other_token == avoid_token {
                    continue;
                }
                if !eligible.contains(edge.pool_id.0) {
                    continue;
                }

                if is_non_hub_pass && prefer_hubs && has_dst_filter {
                    eligible_non_hub_seen = eligible_non_hub_seen.saturating_add(1);
                    if eligible_non_hub_seen == MAX_HUB_NON_HUB_SCAN && candidates.is_empty() {
                        marked = dst_filter
                            .as_deref_mut()
                            .is_some_and(|dt| dt.mark_neighbors(snapshot, slice.len()));
                    }
                }

                let (base_score, score) = if mutated_pools.is_empty() {
                    (edge.base_score, edge.hub_score)
                } else {
                    let live = live_base_score(index, mutated_pools, edge.pool_id);
                    if live == 0 {
                        continue;
                    }
                    let boosted = if edge.hub_score > edge.base_score {
                        apply_hub_log2_bonus(live)
                    } else {
                        live
                    };
                    (live, boosted)
                };

                let cand_can_enter = candidates.len() < total_cap || score > min_cand_score;
                let shortlist_can_enter = prefer_hubs
                    && screen.is_some()
                    && (rate_shortlist.len() < HUB_RATE_SHORTLIST_CAP
                        || score > min_shortlist_score);
                if !cand_can_enter && (screen.is_none() || (prefer_hubs && !shortlist_can_enter)) {
                    continue;
                }

                if edge.other_token != MULTI_TOKEN_SENTINEL {
                    let tok = edge.other_token;
                    if tok == from || tok == avoid_token {
                        continue;
                    }
                    if let Some(dt) = dst_filter.as_deref_mut()
                        && !dt.resolve(
                            view,
                            index,
                            mutated_pools,
                            eligible,
                            tok,
                            screen,
                            DstRateMode::DepthOnly,
                            pools_scanned,
                            pricer.as_deref_mut(),
                            hop_cache.as_deref_mut(),
                        )
                    {
                        continue;
                    }
                    *pools_scanned = pools_scanned.saturating_add(1);
                    if cand_can_enter {
                        insert_neighbor(
                            &mut candidates,
                            (tok, edge.pool_id, score),
                            per_tok_cap,
                            total_cap,
                        );
                        if candidates.len() >= total_cap {
                            min_cand_score = candidates.iter().map(|e| e.2).min().unwrap_or(0);
                        }
                    }
                    if screen.is_some() {
                        if prefer_hubs {
                            if shortlist_can_enter {
                                insert_neighbor_with_depth(
                                    &mut rate_shortlist,
                                    (tok, edge.pool_id, score, base_score),
                                    shortlist_per_tok,
                                    HUB_RATE_SHORTLIST_CAP,
                                );
                                if rate_shortlist.len() >= HUB_RATE_SHORTLIST_CAP {
                                    min_shortlist_score =
                                        rate_shortlist.iter().map(|e| e.2).min().unwrap_or(0);
                                }
                            }
                        } else {
                            let rate = neighbor_net_rate(
                                view,
                                edge.pool_id,
                                from,
                                tok,
                                screen,
                                pricer.as_deref_mut(),
                                gas_index,
                                hop_cache.as_deref_mut(),
                            );
                            if rate != 0 {
                                insert_neighbor_with_depth(
                                    &mut rated,
                                    (tok, edge.pool_id, rate, base_score),
                                    per_tok_cap,
                                    total_cap,
                                );
                            }
                        }
                    }
                } else if let Some(tokens) = snapshot.csr.tokens_for_pool(edge.pool_id) {
                    let mut counted = false;
                    for &tok in tokens {
                        if tok == from || tok == avoid_token {
                            continue;
                        }
                        if let Some(dt) = dst_filter.as_deref_mut()
                            && !dt.resolve(
                                view,
                                index,
                                mutated_pools,
                                eligible,
                                tok,
                                screen,
                                DstRateMode::DepthOnly,
                                pools_scanned,
                                pricer.as_deref_mut(),
                                hop_cache.as_deref_mut(),
                            )
                        {
                            continue;
                        }
                        if !counted {
                            *pools_scanned = pools_scanned.saturating_add(1);
                            counted = true;
                        }
                        if cand_can_enter {
                            insert_neighbor(
                                &mut candidates,
                                (tok, edge.pool_id, score),
                                per_tok_cap,
                                total_cap,
                            );
                            if candidates.len() >= total_cap {
                                min_cand_score = candidates.iter().map(|e| e.2).min().unwrap_or(0);
                            }
                        }
                        if screen.is_some() {
                            if prefer_hubs {
                                if shortlist_can_enter {
                                    insert_neighbor_with_depth(
                                        &mut rate_shortlist,
                                        (tok, edge.pool_id, score, base_score),
                                        shortlist_per_tok,
                                        HUB_RATE_SHORTLIST_CAP,
                                    );
                                    if rate_shortlist.len() >= HUB_RATE_SHORTLIST_CAP {
                                        min_shortlist_score =
                                            rate_shortlist.iter().map(|e| e.2).min().unwrap_or(0);
                                    }
                                }
                            } else {
                                let rate = neighbor_net_rate(
                                    view,
                                    edge.pool_id,
                                    from,
                                    tok,
                                    screen,
                                    pricer.as_deref_mut(),
                                    gas_index,
                                    hop_cache.as_deref_mut(),
                                );
                                if rate != 0 {
                                    insert_neighbor_with_depth(
                                        &mut rated,
                                        (tok, edge.pool_id, rate, base_score),
                                        per_tok_cap,
                                        total_cap,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // Check any overlay-mutated pool whose score increased above its indexed base score.
        if !mutated_pools.is_empty() {
            let from_is_hub = index.is_hub_token(from);
            for &(mpid, mscore) in mutated_pools {
                if mscore == 0 || mscore <= index.base_score_of(mpid) || !eligible.contains(mpid.0)
                {
                    continue;
                }
                let Some(tokens) = snapshot.csr.tokens_for_pool(mpid) else {
                    continue;
                };
                if !tokens.contains(&from) {
                    continue;
                }
                for &tok in tokens {
                    if tok == from || tok == avoid_token {
                        continue;
                    }
                    if let Some(dt) = dst_filter.as_deref_mut()
                        && !dt.resolve(
                            view,
                            index,
                            mutated_pools,
                            eligible,
                            tok,
                            screen,
                            DstRateMode::DepthOnly,
                            pools_scanned,
                            pricer.as_deref_mut(),
                            hop_cache.as_deref_mut(),
                        )
                    {
                        continue;
                    }
                    let score = if from_is_hub {
                        if index.is_hub_token(tok) {
                            apply_hub_log2_bonus(mscore)
                        } else {
                            mscore
                        }
                    } else if snapshot.bitmaps.touching_hubs.contains(mpid.0) {
                        apply_hub_log2_bonus(mscore)
                    } else {
                        mscore
                    };
                    insert_neighbor(&mut candidates, (tok, mpid, score), per_tok_cap, total_cap);
                    if screen.is_some() {
                        if prefer_hubs {
                            insert_neighbor_with_depth(
                                &mut rate_shortlist,
                                (tok, mpid, score, mscore),
                                shortlist_per_tok,
                                HUB_RATE_SHORTLIST_CAP,
                            );
                        } else {
                            let rate = neighbor_net_rate(
                                view,
                                mpid,
                                from,
                                tok,
                                screen,
                                pricer.as_deref_mut(),
                                gas_index,
                                hop_cache.as_deref_mut(),
                            );
                            if rate != 0 {
                                insert_neighbor_with_depth(
                                    &mut rated,
                                    (tok, mpid, rate, mscore),
                                    per_tok_cap,
                                    total_cap,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    if prefer_hubs && screen.is_some() {
        for &(tok, pid, _, base_score) in &rate_shortlist {
            let rate = neighbor_net_rate(
                view,
                pid,
                from,
                tok,
                screen,
                pricer.as_deref_mut(),
                gas_index,
                hop_cache.as_deref_mut(),
            );
            if rate != 0 {
                insert_neighbor_with_depth(
                    &mut rated,
                    (tok, pid, rate, base_score),
                    per_tok_cap,
                    total_cap,
                );
            }
        }
    }

    candidates.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    let out_start = out.len();
    out.extend_from_slice(&candidates);
    rated.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    for &(token, pool, _, base_score) in &rated {
        if !out
            .get(out_start..)
            .unwrap_or_default()
            .iter()
            .any(|&(t, p, _)| t == token && p == pool)
        {
            out.push((token, pool, base_score.max(1)));
        }
    }
}

/// Replays Stage-1 path enumeration from an immutable per-trade [`Stage1PrefixCache`] built atop
/// [`GraphRoutingIndex`], updating ONLY the pools in `cache.mutated_union` against `view` with
/// exact parity to [`enumerate_paths_indexed`].
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "single-pass cached Stage-1 enumeration mirroring enumerate_paths_indexed bit-for-bit"
)]
fn enumerate_paths_with_prefix_cache<'s>(
    view: SnapshotView<'s>,
    eligible: &RoaringBitmap,
    query: PathQuery,
    cache: &Stage1PrefixCache,
    scratch: &mut RoutingScratchpad,
    mut pricer: Option<&mut ResolvedGasPricer<'_>>,
    mut hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
    paths: &mut SmallVec<[CandidatePath; MAX_CANDIDATE_PATHS]>,
    pools_scanned: &mut u32,
) {
    let snapshot = view.snapshot();
    let index = cache.graph_index.as_ref();
    let gas_index = pricer
        .as_ref()
        .is_some_and(|p| index.matches_snapshot_for_gas(p.snapshot()))
        .then_some(index);
    let PathQuery {
        src,
        dst,
        max_hops,
        screen,
        depth,
    } = query;
    let num_tokens = usize::try_from(snapshot.csr.num_tokens).unwrap_or(0);
    let gen_base = if max_hops >= 2 {
        scratch.next_dst_gen(num_tokens)
    } else {
        0
    };
    let gen_disc = gen_base;
    let gen_conn_unrated = gen_base.saturating_add(1);
    let gen_conn_rated = gen_base.saturating_add(2);
    let RoutingScratchpad {
        arena,
        dst_gen,
        best_to_dst,
        ..
    } = scratch;

    // 1. Direct 1-hop pools: merge cached clean top-K with the tiny dirty subset.
    *pools_scanned = pools_scanned.saturating_add(cache.direct_pools_scanned);
    let mut direct_by_depth: BumpVec<'_, (PoolId, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_DEPTH_POOLS, arena);
    direct_by_depth.extend_from_slice(&cache.direct_clean_depth);
    let mut direct_by_rate: BumpVec<'_, (PoolId, u64, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_RATE_POOLS, arena);
    direct_by_rate.extend_from_slice(&cache.direct_clean_rate);

    for &pid in &cache.direct_dirty_pools {
        let depth_score = depth.score(view, pid);
        if depth_score > 0 {
            insert_top_k_bump(
                &mut direct_by_depth,
                (pid, depth_score),
                MAX_DIRECT_DEPTH_POOLS,
            );
        }
        let net_rate_score = direct_pool_net_rate_score(
            view,
            pid,
            src,
            dst,
            screen,
            pricer.as_deref_mut(),
            gas_index,
            hop_cache.as_deref_mut(),
        );
        if net_rate_score > 0 {
            insert_top_k_rate_bump(
                &mut direct_by_rate,
                (pid, net_rate_score, depth_score),
                MAX_DIRECT_RATE_POOLS,
            );
        }
    }

    direct_by_depth.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    direct_by_rate.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut direct_edges: BumpVec<'_, (PoolId, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_POOLS, arena);
    for &(pid, depth_score) in &direct_by_depth {
        if direct_edges.len() >= MAX_DIRECT_POOLS {
            break;
        }
        direct_edges.push((pid, depth_score));
    }
    for &(pid, _rate_score, depth_score) in &direct_by_rate {
        if direct_edges.len() >= MAX_DIRECT_POOLS {
            break;
        }
        if !direct_edges.iter().any(|&(existing, _)| existing == pid) {
            direct_edges.push((pid, depth_score.max(1)));
        }
    }

    for &(pid, score) in &direct_edges {
        let mut hops = SmallVec::new();
        hops.push(PathHop {
            pool_id: pid,
            token_in: src,
            token_out: dst,
        });
        push_bounded_path(
            paths,
            CandidatePath {
                hops,
                heuristic_score: score,
            },
        );
    }

    if max_hops < 2 {
        return;
    }

    // Collect live scores only for pools actually overridden in this prefix's overlay.
    let mut live_mutated: SmallVec<[(PoolId, u64); 16]> = SmallVec::new();
    if let Some(overlay) = view.overlay() {
        overlay.for_each_touched_pool(|pid| {
            if !live_mutated.iter().any(|&(existing, _)| existing == pid) {
                live_mutated.push((pid, normalized_pool_score_in_view(view, pid)));
            }
        });
    }

    // 2. Restore clean backward (mid -> dst) Top-3 entries and update ONLY dirty mids.
    let mut dst_reachability_changed = false;
    let mut dst_neighbors: BumpVec<'_, TokenId> = BumpVec::with_capacity_in(
        if cache.dst_is_small {
            cache
                .clean_dst_entries
                .len()
                .saturating_add(cache.dirty_dst_mids.len())
        } else {
            0
        },
        arena,
    );
    if cache.dst_is_small {
        *pools_scanned = pools_scanned.saturating_add(cache.dst_pools_scanned);
        for &(t_idx, tok, top3) in &cache.clean_dst_entries {
            if let Some(gen_slot) = dst_gen.get_mut(t_idx) {
                *gen_slot = gen_conn_rated;
            }
            if let Some(slot) = best_to_dst.get_mut(t_idx) {
                *slot = top3;
            }
            dst_neighbors.push(tok);
        }

        let empty_top3 = [(PoolId(u32::MAX), 0u64); TOP_DST_POOLS_PER_MID];
        for dm in &cache.dirty_dst_mids {
            let mut slots = dm.clean_top3_depth;
            let mut pos_count = dm.clean_positive_count;
            let mut dirty_pos: SmallVec<[(PoolId, u64); 8]> = SmallVec::new();
            for &dpid in &dm.dirty_pools {
                let dscore = depth.score(view, dpid);
                if dscore > 0 {
                    pos_count = pos_count.saturating_add(1);
                    let _ = insert_top3(&mut slots, dpid, dscore);
                    dirty_pos.push((dpid, dscore));
                }
            }
            let now_positive = pos_count > 0;
            if now_positive != dm.had_base_positive {
                dst_reachability_changed = true;
            }
            if !now_positive {
                if let Some(gen_slot) = dst_gen.get_mut(dm.t_idx) {
                    *gen_slot = gen_disc;
                }
                continue;
            }
            if screen.is_some() && pos_count > u32::try_from(TOP_DST_POOLS_PER_MID).unwrap_or(3) {
                let mut rate_slots = empty_top3;
                for &(cpid, crate_val, _) in &dm.clean_top3_rate {
                    if crate_val > 0 {
                        let _ = insert_top3(&mut rate_slots, cpid, crate_val);
                    }
                }
                for &(dpid, _) in &dirty_pos {
                    let rate = neighbor_net_rate(
                        view,
                        dpid,
                        dm.tok,
                        dst,
                        screen,
                        pricer.as_deref_mut(),
                        gas_index,
                        hop_cache.as_deref_mut(),
                    );
                    if rate > 0 {
                        let _ = insert_top3(&mut rate_slots, dpid, rate);
                    }
                }
                if let Some(&(pid, rate)) = rate_slots.iter().find(|&&(pid, score)| {
                    score > 0 && !slots.iter().any(|&(existing, _)| existing == pid)
                }) && let Some(last) = slots.last_mut()
                {
                    let extra_depth = dirty_pos
                        .iter()
                        .find(|&&(dp, _)| dp == pid)
                        .map(|&(_, ds)| ds)
                        .or_else(|| {
                            dm.clean_top3_rate
                                .iter()
                                .find(|&&(cp, _, _)| cp == pid)
                                .map(|&(_, _, ds)| ds)
                        })
                        .unwrap_or_else(|| depth.score(view, pid));
                    *last = (pid, extra_depth.max(u64::from(rate > 0)));
                }
            }
            if let Some(gen_slot) = dst_gen.get_mut(dm.t_idx) {
                *gen_slot = gen_conn_rated;
            }
            if let Some(slot) = best_to_dst.get_mut(dm.t_idx) {
                *slot = slots;
            }
            dst_neighbors.push(dm.tok);
        }
    }

    let mut dst_table = LazyDstTable {
        src,
        dst,
        gen_disc,
        gen_conn_unrated,
        gen_conn_rated,
        is_complete: cache.dst_is_small,
        dst_gen,
        best_to_dst,
        neighbors: dst_neighbors,
        gas_index,
    };

    // 3. Forward 1-hop scan from src (O(1) copy when clean; indexed scan with live overlay otherwise).
    let mut src_out: BumpVec<'_, (TokenId, PoolId, u64)> =
        BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES.saturating_mul(2), arena);
    match &cache.src_outgoing {
        CachedOutgoing::Clean {
            edges,
            pools_scanned: scanned,
        } => {
            *pools_scanned = pools_scanned.saturating_add(*scanned);
            src_out.extend_from_slice(edges);
        }
        CachedOutgoing::IndexedDirty => {
            collect_best_outgoing_neighbors_indexed(
                view,
                index,
                &live_mutated,
                eligible,
                src,
                dst,
                TOP_DST_POOLS_PER_MID,
                pools_scanned,
                &mut src_out,
                arena,
                screen,
                pricer.as_deref_mut(),
                gas_index,
                hop_cache.as_deref_mut(),
                None,
            );
        }
    }

    // 4. 2-hop paths: src -> mid1 -> dst (exact branch-and-bound matching enumerate_paths_indexed).
    for &(mid1, pid1, score1) in &src_out {
        if min_multi_hop_cutoff(paths).is_some_and(|cutoff| score1 <= cutoff) {
            continue;
        }
        if !dst_table.resolve(
            view,
            index,
            &live_mutated,
            eligible,
            mid1,
            screen,
            DstRateMode::PromoteRate,
            pools_scanned,
            pricer.as_deref_mut(),
            hop_cache.as_deref_mut(),
        ) {
            continue;
        }
        let Ok(m1_idx) = usize::try_from(mid1.0) else {
            continue;
        };
        if let Some(top3) = dst_table.best_to_dst.get(m1_idx) {
            for &(pid2, score2) in top3 {
                if score2 == 0 || pid1 == pid2 {
                    continue;
                }
                let mut hops = SmallVec::new();
                hops.push(PathHop {
                    pool_id: pid1,
                    token_in: src,
                    token_out: mid1,
                });
                hops.push(PathHop {
                    pool_id: pid2,
                    token_in: mid1,
                    token_out: dst,
                });
                push_bounded_path(
                    paths,
                    CandidatePath {
                        hops,
                        heuristic_score: score1.min(score2),
                    },
                );
            }
        }
    }

    // 5. 3-hop (and optional 4-hop) paths reusing clean hop-2 hub expansions when valid.
    if max_hops >= 3 {
        let hop_screen = screen.map(|ctx| DirectScreenContext {
            amount_in: U256::ZERO,
            ..ctx
        });
        let mut hop2_cache_keys: BumpVec<'_, (TokenId, usize, usize)> =
            BumpVec::with_capacity_in(src_out.len(), arena);
        let mut hop2_pool: BumpVec<'_, (TokenId, PoolId, u64)> =
            BumpVec::with_capacity_in(src_out.len().saturating_mul(8), arena);
        let mut hop3_cache_keys: BumpVec<'_, (TokenId, usize, usize)> = BumpVec::new_in(arena);
        let mut hop3_pool: BumpVec<'_, (TokenId, PoolId, u64)> = BumpVec::new_in(arena);

        let can_use_clean_hop2 = max_hops >= 4 || (cache.dst_is_small && !dst_reachability_changed);
        for &(mid1, pid1, score1) in &src_out {
            if min_multi_hop_cutoff(paths).is_some_and(|cutoff| score1 <= cutoff) {
                continue;
            }
            let (h2_start, h2_end) = if let Some(&(_, s, e)) =
                hop2_cache_keys.iter().find(|&&(tok, _, _)| tok == mid1)
            {
                (s, e)
            } else {
                let s = hop2_pool.len();
                if can_use_clean_hop2
                    && let Some(entry) = cache.clean_hop2.iter().find(|e| e.mid1 == mid1)
                {
                    hop2_pool.extend_from_slice(&entry.edges);
                    *pools_scanned = pools_scanned.saturating_add(entry.pools_scanned);
                } else {
                    let dst_filter = (max_hops == 3).then_some(&mut dst_table);
                    collect_best_outgoing_neighbors_indexed(
                        view,
                        index,
                        &live_mutated,
                        eligible,
                        mid1,
                        src,
                        1,
                        pools_scanned,
                        &mut hop2_pool,
                        arena,
                        hop_screen,
                        pricer.as_deref_mut(),
                        gas_index,
                        hop_cache.as_deref_mut(),
                        dst_filter,
                    );
                }
                let e = hop2_pool.len();
                hop2_cache_keys.push((mid1, s, e));
                (s, e)
            };

            let mut h2_idx = h2_start;
            while h2_idx < h2_end {
                let Some(&(mid2, pid2, score2)) = hop2_pool.get(h2_idx) else {
                    break;
                };
                h2_idx = h2_idx.saturating_add(1);
                if mid2 == src || mid2 == dst || mid2 == mid1 || pid2 == pid1 {
                    continue;
                }
                let prefix_score = score1.min(score2);
                if min_multi_hop_cutoff(paths).is_some_and(|cutoff| prefix_score <= cutoff) {
                    continue;
                }
                if dst_table.resolve(
                    view,
                    index,
                    &live_mutated,
                    eligible,
                    mid2,
                    screen,
                    DstRateMode::PromoteRate,
                    pools_scanned,
                    pricer.as_deref_mut(),
                    hop_cache.as_deref_mut(),
                ) && let Ok(m2_idx) = usize::try_from(mid2.0)
                    && let Some(top3) = dst_table.best_to_dst.get(m2_idx)
                {
                    for &(pid3, score3) in top3 {
                        if score3 == 0 || pid3 == pid1 || pid3 == pid2 {
                            continue;
                        }
                        let mut hops = SmallVec::new();
                        hops.push(PathHop {
                            pool_id: pid1,
                            token_in: src,
                            token_out: mid1,
                        });
                        hops.push(PathHop {
                            pool_id: pid2,
                            token_in: mid1,
                            token_out: mid2,
                        });
                        hops.push(PathHop {
                            pool_id: pid3,
                            token_in: mid2,
                            token_out: dst,
                        });
                        push_bounded_path(
                            paths,
                            CandidatePath {
                                hops,
                                heuristic_score: prefix_score.min(score3),
                            },
                        );
                    }
                }

                if max_hops >= 4 && paths.len() < MAX_CANDIDATE_PATHS {
                    let (h3_start, h3_end) = if let Some(&(_, s, e)) =
                        hop3_cache_keys.iter().find(|&&(tok, _, _)| tok == mid2)
                    {
                        (s, e)
                    } else {
                        let s = hop3_pool.len();
                        collect_best_outgoing_neighbors_indexed(
                            view,
                            index,
                            &live_mutated,
                            eligible,
                            mid2,
                            src,
                            1,
                            pools_scanned,
                            &mut hop3_pool,
                            arena,
                            hop_screen,
                            pricer.as_deref_mut(),
                            gas_index,
                            hop_cache.as_deref_mut(),
                            Some(&mut dst_table),
                        );
                        let e = hop3_pool.len();
                        hop3_cache_keys.push((mid2, s, e));
                        (s, e)
                    };
                    let mut emitted = 0usize;
                    for &(mid3, pid3, score3) in hop3_pool.get(h3_start..h3_end).unwrap_or_default()
                    {
                        if mid3 == mid1 {
                            continue;
                        }
                        if emitted >= 6 {
                            break;
                        }
                        emitted = emitted.saturating_add(1);
                        if mid3 == src
                            || mid3 == dst
                            || mid3 == mid2
                            || pid3 == pid1
                            || pid3 == pid2
                        {
                            continue;
                        }
                        if dst_table.resolve(
                            view,
                            index,
                            &live_mutated,
                            eligible,
                            mid3,
                            screen,
                            DstRateMode::PromoteRate,
                            pools_scanned,
                            pricer.as_deref_mut(),
                            hop_cache.as_deref_mut(),
                        ) && let Ok(m3_idx) = usize::try_from(mid3.0)
                            && let Some(top3) = dst_table.best_to_dst.get(m3_idx)
                        {
                            for &(pid4, score4) in top3 {
                                if score4 == 0 || pid4 == pid1 || pid4 == pid2 || pid4 == pid3 {
                                    continue;
                                }
                                let mut hops = SmallVec::new();
                                hops.push(PathHop {
                                    pool_id: pid1,
                                    token_in: src,
                                    token_out: mid1,
                                });
                                hops.push(PathHop {
                                    pool_id: pid2,
                                    token_in: mid1,
                                    token_out: mid2,
                                });
                                hops.push(PathHop {
                                    pool_id: pid3,
                                    token_in: mid2,
                                    token_out: mid3,
                                });
                                hops.push(PathHop {
                                    pool_id: pid4,
                                    token_in: mid3,
                                    token_out: dst,
                                });
                                push_bounded_path(
                                    paths,
                                    CandidatePath {
                                        hops,
                                        heuristic_score: score1.min(score2).min(score3).min(score4),
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Enumerates direct and bounded multi-hop `src -> dst` paths over `eligible` into the bounded
/// `paths` set, unioning Top-16 depth + Top-12 gas-adjusted net-rate direct pools (up to 24) and
/// keeping `Top-3` parallel pools per `(mid -> dst)` hop token (`SPEC-06 §5.1`).
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "single-pass arena-scoped bounded K-hop CSR traversal keeps all BumpVec lifetimes local"
)]
fn enumerate_paths<'s>(
    view: SnapshotView<'s>,
    eligible: &RoaringBitmap,
    query: PathQuery,
    scratch: &mut RoutingScratchpad,
    mut pricer: Option<&mut ResolvedGasPricer<'_>>,
    mut hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
    paths: &mut SmallVec<[CandidatePath; MAX_CANDIDATE_PATHS]>,
    pools_scanned: &mut u32,
) {
    let snapshot = view.snapshot();
    let PathQuery {
        src,
        dst,
        max_hops,
        screen,
        depth,
    } = query;
    let num_tokens = usize::try_from(snapshot.csr.num_tokens).unwrap_or(0);
    let dst_gen_cur = if max_hops >= 2 {
        scratch.next_dst_gen(num_tokens)
    } else {
        0
    };
    let RoutingScratchpad {
        arena,
        dst_gen,
        best_to_dst,
        dst_overflow_slot,
        ..
    } = scratch;

    // 1. Direct 1-hop pools between src and dst:
    //    Union Top-16 by normalized depth + Top-12 by gas-adjusted net rate (cap MAX_DIRECT_POOLS = 24).
    let mut direct_by_depth: BumpVec<'_, (PoolId, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_DEPTH_POOLS, arena);
    let mut direct_by_rate: BumpVec<'_, (PoolId, u64, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_RATE_POOLS, arena);

    let (scan_pools, other_tok) =
        match (snapshot.pools_for_token(src), snapshot.pools_for_token(dst)) {
            (Some(sp), Some(dp)) if dp.len() < sp.len() => (Some(dp), src),
            (sp, _) => (sp, dst),
        };
    if let Some(incident_direct) = scan_pools {
        for &pid in incident_direct {
            if !eligible.contains(pid.0) {
                continue;
            }
            *pools_scanned = pools_scanned.saturating_add(1);
            if let Some(tokens) = snapshot.csr.tokens_for_pool(pid)
                && tokens.contains(&other_tok)
            {
                let depth_score = depth.score(view, pid);
                if depth_score > 0 {
                    insert_top_k_bump(
                        &mut direct_by_depth,
                        (pid, depth_score),
                        MAX_DIRECT_DEPTH_POOLS,
                    );
                }
                let net_rate_score = direct_pool_net_rate_score(
                    view,
                    pid,
                    src,
                    dst,
                    screen,
                    pricer.as_deref_mut(),
                    None,
                    hop_cache.as_deref_mut(),
                );
                if net_rate_score > 0 {
                    insert_top_k_rate_bump(
                        &mut direct_by_rate,
                        (pid, net_rate_score, depth_score),
                        MAX_DIRECT_RATE_POOLS,
                    );
                }
            }
        }
    }

    direct_by_depth.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    direct_by_rate.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut direct_edges: BumpVec<'_, (PoolId, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_POOLS, arena);
    for &(pid, depth_score) in &direct_by_depth {
        if direct_edges.len() >= MAX_DIRECT_POOLS {
            break;
        }
        direct_edges.push((pid, depth_score));
    }
    for &(pid, _rate_score, depth_score) in &direct_by_rate {
        if direct_edges.len() >= MAX_DIRECT_POOLS {
            break;
        }
        if !direct_edges.iter().any(|&(existing, _)| existing == pid) {
            direct_edges.push((pid, depth_score.max(1)));
        }
    }

    for &(pid, score) in &direct_edges {
        let mut hops = SmallVec::new();
        hops.push(PathHop {
            pool_id: pid,
            token_in: src,
            token_out: dst,
        });
        push_bounded_path(
            paths,
            CandidatePath {
                hops,
                heuristic_score: score,
            },
        );
    }

    // 2. Bounded multi-hop reachability (2..=max_hops) with sparse generation-stamped backward table
    //    and Top-3 parallel pools per `(mid -> dst)` edge.
    if max_hops >= 2 {
        let empty_top3 = [(PoolId(u32::MAX), 0u64); TOP_DST_POOLS_PER_MID];
        // Per-mid arena singly-linked lists of overflow pools: O(N) total grouping across all mids.
        // `(t_idx, tok, head_node_idx)` and `(pid, depth_score, next_node_idx)`.
        let mut overflow_mids: BumpVec<'_, (usize, TokenId, usize)> = BumpVec::new_in(arena);
        let mut overflow_nodes: BumpVec<'_, (PoolId, u64, usize)> = BumpVec::new_in(arena);

        // Backward 1-hop scan from dst: record Top-3 direct pools (mid -> dst) for every neighbor mid.
        // Only tokens with > 3 pools to dst can ever have a rate-screened pool outside Top-3 depth!
        if let Some(dst_pools) = snapshot.pools_for_token(dst) {
            for &pid in dst_pools {
                if !eligible.contains(pid.0) {
                    continue;
                }
                *pools_scanned = pools_scanned.saturating_add(1);
                let score = depth.score(view, pid);
                if score == 0 {
                    continue;
                }
                let Some(tokens) = snapshot.csr.tokens_for_pool(pid) else {
                    continue;
                };
                for &tok in tokens {
                    if tok == dst || tok == src {
                        continue;
                    }
                    let Ok(t_idx) = usize::try_from(tok.0) else {
                        continue;
                    };
                    let Some(gen_slot) = dst_gen.get_mut(t_idx) else {
                        continue;
                    };
                    if *gen_slot != dst_gen_cur {
                        *gen_slot = dst_gen_cur;
                        if let Some(top3) = best_to_dst.get_mut(t_idx) {
                            *top3 = empty_top3;
                        }
                        if let Some(ov_slot) = dst_overflow_slot.get_mut(t_idx) {
                            *ov_slot = 0;
                        }
                    }
                    if let Some(top3) = best_to_dst.get_mut(t_idx)
                        && let Some((evicted_pid, evicted_score)) = insert_top3(top3, pid, score)
                        && screen.is_some()
                        && let Some(ov_slot) = dst_overflow_slot.get_mut(t_idx)
                    {
                        let mid_slot = if *ov_slot == 0 {
                            let slot = overflow_mids.len();
                            u32::try_from(slot)
                                .ok()
                                .and_then(|s| s.checked_add(1))
                                .map(|encoded| {
                                    overflow_mids.push((t_idx, tok, usize::MAX));
                                    *ov_slot = encoded;
                                    slot
                                })
                        } else {
                            usize::try_from(ov_slot.saturating_sub(1)).ok()
                        };
                        if let Some(slot) = mid_slot
                            && let Some((_, _, head)) = overflow_mids.get_mut(slot)
                        {
                            let node_idx = overflow_nodes.len();
                            overflow_nodes.push((evicted_pid, evicted_score, *head));
                            *head = node_idx;
                        }
                    }
                }
            }
        }

        // For any mid with > 3 parallel pools to dst, evaluate fee-adjusted rate across ALL
        // parallel pools in O(degree) (grouped per mid, zero depth-shortlist truncation) and
        // reserve one slot for the best fee-adjusted leader when it differs from Top-3 depth.
        if screen.is_some() && !overflow_mids.is_empty() {
            for &(t_idx, tok, head) in &overflow_mids {
                let Some(depth_slots) = best_to_dst.get_mut(t_idx) else {
                    continue;
                };
                let mut rate_slots = empty_top3;
                for &(dpid, dscore) in depth_slots.iter() {
                    if dscore == 0 {
                        continue;
                    }
                    let rate = neighbor_net_rate(
                        view,
                        dpid,
                        tok,
                        dst,
                        screen,
                        pricer.as_deref_mut(),
                        None,
                        hop_cache.as_deref_mut(),
                    );
                    if rate > 0 {
                        let _ = insert_top3(&mut rate_slots, dpid, rate);
                    }
                }
                let mut best_extra: Option<(PoolId, u64, u64)> = None;
                let mut cur = head;
                while let Some(&(ep_id, ep_depth, next)) = overflow_nodes.get(cur) {
                    cur = next;
                    if depth_slots.iter().any(|&(existing, _)| existing == ep_id) {
                        continue;
                    }
                    let rate = neighbor_net_rate(
                        view,
                        ep_id,
                        tok,
                        dst,
                        screen,
                        pricer.as_deref_mut(),
                        None,
                        hop_cache.as_deref_mut(),
                    );
                    if rate > 0 {
                        let _ = insert_top3(&mut rate_slots, ep_id, rate);
                        if best_extra
                            .is_none_or(|(bp, br, _)| rate > br || (rate == br && ep_id.0 < bp.0))
                        {
                            best_extra = Some((ep_id, rate, ep_depth));
                        }
                    }
                }
                if let Some(&(pid, rate)) = rate_slots.iter().find(|&&(pid, score)| {
                    score > 0 && !depth_slots.iter().any(|&(existing, _)| existing == pid)
                }) && let Some(last) = depth_slots.last_mut()
                {
                    let extra_depth = best_extra
                        .filter(|&(bp, _, _)| bp == pid)
                        .map_or_else(|| depth.score(view, pid), |(_, _, ds)| ds);
                    *last = (pid, extra_depth.max(u64::from(rate > 0)));
                }
            }
        }

        // Forward 1-hop scan from src: record top outgoing edges (src -> mid1), retaining up to
        // Top-3 parallel pools per intermediate token so shared singletons (UniV4/Balancer/Ekubo)
        // and 1st-hop splits survive into Stage-2/3!
        let mut src_out: BumpVec<'_, (TokenId, PoolId, u64)> =
            BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES.saturating_mul(2), arena);
        collect_best_outgoing_neighbors(
            view,
            eligible,
            src,
            dst,
            TOP_DST_POOLS_PER_MID,
            pools_scanned,
            &mut src_out,
            arena,
            depth,
            screen,
            pricer.as_deref_mut(),
            hop_cache.as_deref_mut(),
            None,
        );

        // 2-hop paths: src -> mid1 -> dst (across Top-3 parallel pools on mid1 -> dst!).
        for &(mid1, pid1, score1) in &src_out {
            let Ok(m1_idx) = usize::try_from(mid1.0) else {
                continue;
            };
            if dst_gen.get(m1_idx).copied() != Some(dst_gen_cur) {
                continue;
            }
            if let Some(top3) = best_to_dst.get(m1_idx) {
                for &(pid2, score2) in top3 {
                    if score2 == 0 || pid1 == pid2 {
                        continue;
                    }
                    let mut hops = SmallVec::new();
                    hops.push(PathHop {
                        pool_id: pid1,
                        token_in: src,
                        token_out: mid1,
                    });
                    hops.push(PathHop {
                        pool_id: pid2,
                        token_in: mid1,
                        token_out: dst,
                    });
                    push_bounded_path(
                        paths,
                        CandidatePath {
                            hops,
                            heuristic_score: score1.min(score2),
                        },
                    );
                }
            }
        }

        // 3-hop (and optional 4-hop) paths through high-liquidity hub intermediates.
        // Deduplicate mid1 and memoize hop2/hop3 scans so parallel src -> mid1 edges never
        // rescan a 2,000-pool hub multiple times!
        if max_hops >= 3 {
            let hop_screen = screen.map(|ctx| DirectScreenContext {
                amount_in: U256::ZERO,
                ..ctx
            });
            let mut hop2_cache_keys: BumpVec<'_, (TokenId, usize, usize)> =
                BumpVec::with_capacity_in(src_out.len(), arena);
            let mut hop2_pool: BumpVec<'_, (TokenId, PoolId, u64)> =
                BumpVec::with_capacity_in(src_out.len().saturating_mul(8), arena);
            let mut hop3_cache_keys: BumpVec<'_, (TokenId, usize, usize)> = BumpVec::new_in(arena);
            let mut hop3_pool: BumpVec<'_, (TokenId, PoolId, u64)> = BumpVec::new_in(arena);

            let hop2_dst_filter = (max_hops == 3).then_some((dst_gen.as_slice(), dst_gen_cur));
            for &(mid1, pid1, score1) in &src_out {
                let (h2_start, h2_end) = if let Some(&(_, s, e)) =
                    hop2_cache_keys.iter().find(|&&(tok, _, _)| tok == mid1)
                {
                    (s, e)
                } else {
                    let s = hop2_pool.len();
                    collect_best_outgoing_neighbors(
                        view,
                        eligible,
                        mid1,
                        src,
                        1,
                        pools_scanned,
                        &mut hop2_pool,
                        arena,
                        depth,
                        hop_screen,
                        pricer.as_deref_mut(),
                        hop_cache.as_deref_mut(),
                        hop2_dst_filter,
                    );
                    let e = hop2_pool.len();
                    hop2_cache_keys.push((mid1, s, e));
                    (s, e)
                };

                let mut h2_idx = h2_start;
                while h2_idx < h2_end {
                    let Some(&(mid2, pid2, score2)) = hop2_pool.get(h2_idx) else {
                        break;
                    };
                    h2_idx = h2_idx.saturating_add(1);
                    if mid2 == src || mid2 == dst || mid2 == mid1 || pid2 == pid1 {
                        continue;
                    }
                    let Ok(m2_idx) = usize::try_from(mid2.0) else {
                        continue;
                    };
                    if dst_gen.get(m2_idx).copied() == Some(dst_gen_cur)
                        && let Some(top3) = best_to_dst.get(m2_idx)
                    {
                        for &(pid3, score3) in top3 {
                            if score3 == 0 || pid3 == pid1 || pid3 == pid2 {
                                continue;
                            }
                            let mut hops = SmallVec::new();
                            hops.push(PathHop {
                                pool_id: pid1,
                                token_in: src,
                                token_out: mid1,
                            });
                            hops.push(PathHop {
                                pool_id: pid2,
                                token_in: mid1,
                                token_out: mid2,
                            });
                            hops.push(PathHop {
                                pool_id: pid3,
                                token_in: mid2,
                                token_out: dst,
                            });
                            push_bounded_path(
                                paths,
                                CandidatePath {
                                    hops,
                                    heuristic_score: score1.min(score2).min(score3),
                                },
                            );
                        }
                    }

                    // 4-hop expansion ONLY when max_hops == 4 and we still have sparse connectivity.
                    if max_hops >= 4 && paths.len() < MAX_CANDIDATE_PATHS {
                        let (h3_start, h3_end) = if let Some(&(_, s, e)) =
                            hop3_cache_keys.iter().find(|&&(tok, _, _)| tok == mid2)
                        {
                            (s, e)
                        } else {
                            let s = hop3_pool.len();
                            collect_best_outgoing_neighbors(
                                view,
                                eligible,
                                mid2,
                                src,
                                1,
                                pools_scanned,
                                &mut hop3_pool,
                                arena,
                                depth,
                                hop_screen,
                                pricer.as_deref_mut(),
                                hop_cache.as_deref_mut(),
                                Some((dst_gen.as_slice(), dst_gen_cur)),
                            );
                            let e = hop3_pool.len();
                            hop3_cache_keys.push((mid2, s, e));
                            (s, e)
                        };
                        let mut emitted = 0usize;
                        for &(mid3, pid3, score3) in
                            hop3_pool.get(h3_start..h3_end).unwrap_or_default()
                        {
                            if mid3 == mid1 {
                                continue;
                            }
                            if emitted >= 6 {
                                break;
                            }
                            emitted = emitted.saturating_add(1);
                            if mid3 == src
                                || mid3 == dst
                                || mid3 == mid2
                                || pid3 == pid1
                                || pid3 == pid2
                            {
                                continue;
                            }
                            let Ok(m3_idx) = usize::try_from(mid3.0) else {
                                continue;
                            };
                            if dst_gen.get(m3_idx).copied() == Some(dst_gen_cur)
                                && let Some(top3) = best_to_dst.get(m3_idx)
                            {
                                for &(pid4, score4) in top3 {
                                    if score4 == 0 || pid4 == pid1 || pid4 == pid2 || pid4 == pid3 {
                                        continue;
                                    }
                                    let mut hops = SmallVec::new();
                                    hops.push(PathHop {
                                        pool_id: pid1,
                                        token_in: src,
                                        token_out: mid1,
                                    });
                                    hops.push(PathHop {
                                        pool_id: pid2,
                                        token_in: mid1,
                                        token_out: mid2,
                                    });
                                    hops.push(PathHop {
                                        pool_id: pid3,
                                        token_in: mid2,
                                        token_out: mid3,
                                    });
                                    hops.push(PathHop {
                                        pool_id: pid4,
                                        token_in: mid3,
                                        token_out: dst,
                                    });
                                    push_bounded_path(
                                        paths,
                                        CandidatePath {
                                            hops,
                                            heuristic_score: score1
                                                .min(score2)
                                                .min(score3)
                                                .min(score4),
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Inserts `(pid, score)` into a fixed-size descending `Top-3` stack buffer (`score` desc, `pid` asc).
/// Returns the displaced `(PoolId, score)` (or `(pid, score)` itself) whenever a positive-score
/// pool is left outside the Top-3 slots.
fn insert_top3(
    slots: &mut [(PoolId, u64); TOP_DST_POOLS_PER_MID],
    pid: PoolId,
    score: u64,
) -> Option<(PoolId, u64)> {
    if score == 0 {
        return None;
    }
    // Update in place if this pool is already tracked.
    for slot in slots.iter_mut() {
        if slot.0 == pid {
            if score > slot.1 {
                slot.1 = score;
            }
            sort_top3(slots);
            return None;
        }
    }
    let last = slots.last_mut()?;
    if score > last.1 || (score == last.1 && pid.0 < last.0.0) {
        let displaced = (last.1 > 0).then_some(*last);
        *last = (pid, score);
        sort_top3(slots);
        displaced
    } else {
        Some((pid, score))
    }
}

fn sort_top3(slots: &mut [(PoolId, u64); TOP_DST_POOLS_PER_MID]) {
    let better =
        |a: (PoolId, u64), b: (PoolId, u64)| -> bool { a.1 > b.1 || (a.1 == b.1 && a.0.0 < b.0.0) };
    if better(slots[1], slots[0]) {
        slots.swap(0, 1);
    }
    if better(slots[2], slots[1]) {
        slots.swap(1, 2);
    }
    if better(slots[1], slots[0]) {
        slots.swap(0, 1);
    }
}

fn insert_top3_with_depth(
    slots: &mut [(PoolId, u64, u64); TOP_DST_POOLS_PER_MID],
    pid: PoolId,
    score: u64,
    depth: u64,
) {
    if score == 0 {
        return;
    }
    for slot in slots.iter_mut() {
        if slot.0 == pid {
            if score > slot.1 {
                slot.1 = score;
                slot.2 = depth;
            }
            sort_top3_with_depth(slots);
            return;
        }
    }
    let Some(last) = slots.last_mut() else {
        return;
    };
    if score > last.1 || (score == last.1 && pid.0 < last.0.0) {
        *last = (pid, score, depth);
        sort_top3_with_depth(slots);
    }
}

fn sort_top3_with_depth(slots: &mut [(PoolId, u64, u64); TOP_DST_POOLS_PER_MID]) {
    let better = |a: (PoolId, u64, u64), b: (PoolId, u64, u64)| -> bool {
        a.1 > b.1 || (a.1 == b.1 && a.0.0 < b.0.0)
    };
    if better(slots[1], slots[0]) {
        slots.swap(0, 1);
    }
    if better(slots[2], slots[1]) {
        slots.swap(1, 2);
    }
    if better(slots[1], slots[0]) {
        slots.swap(0, 1);
    }
}

/// Scans incident eligible pools of `from` in CSR and retains up to `max_per_neighbor` parallel
/// pools per distinct neighbor token `(next_token, pool_id, score)` inside `arena`.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "arena-scoped CSR frontier scan taking borrowed snapshot, bitmap, limits, pricer, and BumpVec"
)]
fn collect_best_outgoing_neighbors<'a, 's>(
    view: SnapshotView<'s>,
    eligible: &RoaringBitmap,
    from: TokenId,
    avoid_token: TokenId,
    max_per_neighbor: usize,
    pools_scanned: &mut u32,
    out: &mut BumpVec<'a, (TokenId, PoolId, u64)>,
    arena: &'a Bump,
    depth: DepthMode,
    screen: Option<DirectScreenContext>,
    mut pricer: Option<&mut ResolvedGasPricer<'_>>,
    mut hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
    required_dst_gen: Option<(&[u32], u32)>,
) {
    const HUB_RATE_SHORTLIST_CAP: usize = 48;

    let snapshot = view.snapshot();
    let Some(incident) = snapshot.pools_for_token(from) else {
        return;
    };

    let per_tok_cap = max_per_neighbor.max(1);
    let total_cap = MAX_HUB_OUT_EDGES.saturating_mul(per_tok_cap).min(32);

    // High-degree hub fast path: when touching > 64 pools, prioritize hub-incident pools and
    // pre-filter rate screening to the top-48 deepest edges instead of quoting 2,000+ tail pools.
    let prefer_hubs = incident.len() > 64;
    let mut candidates: BumpVec<'a, (TokenId, PoolId, u64)> =
        BumpVec::with_capacity_in(total_cap.saturating_mul(2), arena);
    let mut min_cand_score = 0u64;

    let mut rated: BumpVec<'a, (TokenId, PoolId, u64, u64)> =
        BumpVec::with_capacity_in(if screen.is_some() { total_cap } else { 0 }, arena);
    let mut rate_shortlist: BumpVec<'a, (TokenId, PoolId, u64, u64)> = BumpVec::with_capacity_in(
        if prefer_hubs && screen.is_some() {
            HUB_RATE_SHORTLIST_CAP
        } else {
            0
        },
        arena,
    );
    let mut min_shortlist_score = 0u64;
    let shortlist_per_tok = per_tok_cap.saturating_mul(2);

    for &pid in incident {
        if !eligible.contains(pid.0) {
            continue;
        }
        let is_hub = snapshot.bitmaps.touching_hubs.contains(pid.0);
        if prefer_hubs && !is_hub && candidates.len() >= total_cap {
            continue;
        }
        let Some(tokens) = snapshot.csr.tokens_for_pool(pid) else {
            continue;
        };
        if let Some((dgen, cur_gen)) = required_dst_gen
            && !tokens.iter().any(|&tok| {
                tok != from
                    && tok != avoid_token
                    && usize::try_from(tok.0)
                        .ok()
                        .and_then(|idx| dgen.get(idx).copied())
                        == Some(cur_gen)
            })
        {
            continue;
        }
        *pools_scanned = pools_scanned.saturating_add(1);
        let base_score = depth.score(view, pid);
        if base_score == 0 {
            continue;
        }
        let hub_bonus = if is_hub { base_score / 4 } else { 0 };
        let score = base_score.saturating_add(hub_bonus);

        let cand_can_enter = candidates.len() < total_cap || score > min_cand_score;
        let shortlist_can_enter = prefer_hubs
            && screen.is_some()
            && (rate_shortlist.len() < HUB_RATE_SHORTLIST_CAP || score > min_shortlist_score);
        if !cand_can_enter && (screen.is_none() || (prefer_hubs && !shortlist_can_enter)) {
            continue;
        }

        for &tok in tokens {
            if tok == from || tok == avoid_token {
                continue;
            }
            if let Some((dgen, cur_gen)) = required_dst_gen
                && usize::try_from(tok.0)
                    .ok()
                    .and_then(|idx| dgen.get(idx).copied())
                    != Some(cur_gen)
            {
                continue;
            }
            if cand_can_enter {
                insert_neighbor(&mut candidates, (tok, pid, score), per_tok_cap, total_cap);
                if candidates.len() >= total_cap {
                    min_cand_score = candidates.iter().map(|e| e.2).min().unwrap_or(0);
                }
            }
            if screen.is_some() {
                if prefer_hubs {
                    if shortlist_can_enter {
                        insert_neighbor_with_depth(
                            &mut rate_shortlist,
                            (tok, pid, score, base_score),
                            shortlist_per_tok,
                            HUB_RATE_SHORTLIST_CAP,
                        );
                        if rate_shortlist.len() >= HUB_RATE_SHORTLIST_CAP {
                            min_shortlist_score =
                                rate_shortlist.iter().map(|e| e.2).min().unwrap_or(0);
                        }
                    }
                } else {
                    let rate = neighbor_net_rate(
                        view,
                        pid,
                        from,
                        tok,
                        screen,
                        pricer.as_deref_mut(),
                        None,
                        hop_cache.as_deref_mut(),
                    );
                    if rate != 0 {
                        insert_neighbor_with_depth(
                            &mut rated,
                            (tok, pid, rate, base_score),
                            per_tok_cap,
                            total_cap,
                        );
                    }
                }
            }
        }
    }

    if prefer_hubs && screen.is_some() {
        for &(tok, pid, _, base_score) in &rate_shortlist {
            let rate = neighbor_net_rate(
                view,
                pid,
                from,
                tok,
                screen,
                pricer.as_deref_mut(),
                None,
                hop_cache.as_deref_mut(),
            );
            if rate != 0 {
                insert_neighbor_with_depth(
                    &mut rated,
                    (tok, pid, rate, base_score),
                    per_tok_cap,
                    total_cap,
                );
            }
        }
    }

    candidates.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    let out_start = out.len();
    out.extend_from_slice(&candidates);
    rated.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    for &(token, pool, _, base_score) in &rated {
        if !out
            .get(out_start..)
            .unwrap_or_default()
            .iter()
            .any(|&(t, p, _)| t == token && p == pool)
        {
            out.push((token, pool, base_score.max(1)));
        }
    }
}

fn insert_neighbor_with_depth(
    candidates: &mut BumpVec<'_, (TokenId, PoolId, u64, u64)>,
    (tok, pid, score, base_depth): (TokenId, PoolId, u64, u64),
    per_tok_cap: usize,
    total_cap: usize,
) {
    if let Some(existing) = candidates
        .iter_mut()
        .find(|entry| entry.0 == tok && entry.1 == pid)
    {
        if score > existing.2 {
            existing.2 = score;
            existing.3 = base_depth;
        }
        return;
    }

    let mut same_tok_count = 0usize;
    let mut weakest_same: Option<(usize, u64)> = None;
    for (idx, entry) in candidates.iter().enumerate() {
        if entry.0 == tok {
            same_tok_count = same_tok_count.saturating_add(1);
            if weakest_same.is_none_or(|(_, s)| entry.2 < s) {
                weakest_same = Some((idx, entry.2));
            }
        }
    }

    if same_tok_count >= per_tok_cap {
        if let Some((min_idx, min_score)) = weakest_same
            && score > min_score
            && let Some(slot) = candidates.get_mut(min_idx)
        {
            *slot = (tok, pid, score, base_depth);
        }
    } else if candidates.len() < total_cap {
        candidates.push((tok, pid, score, base_depth));
    } else if let Some((min_idx, min_entry)) = candidates
        .iter()
        .enumerate()
        .min_by_key(|(_, entry)| entry.2)
        && score > min_entry.2
        && let Some(slot) = candidates.get_mut(min_idx)
    {
        *slot = (tok, pid, score, base_depth);
    }
}

fn insert_neighbor(
    candidates: &mut BumpVec<'_, (TokenId, PoolId, u64)>,
    (tok, pid, score): (TokenId, PoolId, u64),
    per_tok_cap: usize,
    total_cap: usize,
) {
    if let Some(existing) = candidates
        .iter_mut()
        .find(|entry| entry.0 == tok && entry.1 == pid)
    {
        if score > existing.2 {
            existing.2 = score;
        }
        return;
    }

    let mut same_tok_count = 0usize;
    let mut weakest_same: Option<(usize, u64)> = None;
    for (idx, entry) in candidates.iter().enumerate() {
        if entry.0 == tok {
            same_tok_count = same_tok_count.saturating_add(1);
            if weakest_same.is_none_or(|(_, s)| entry.2 < s) {
                weakest_same = Some((idx, entry.2));
            }
        }
    }

    if same_tok_count >= per_tok_cap {
        if let Some((min_idx, min_score)) = weakest_same
            && score > min_score
            && let Some(slot) = candidates.get_mut(min_idx)
        {
            *slot = (tok, pid, score);
        }
    } else if candidates.len() < total_cap {
        candidates.push((tok, pid, score));
    } else if let Some((min_idx, min_entry)) = candidates
        .iter()
        .enumerate()
        .min_by_key(|(_, entry)| entry.2)
        && score > min_entry.2
        && let Some(slot) = candidates.get_mut(min_idx)
    {
        *slot = (tok, pid, score);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Stage-1 neighbor net-rate helper threading optional gas index and hop quote cache"
)]
fn neighbor_net_rate<'s>(
    view: SnapshotView<'s>,
    pool: PoolId,
    from: TokenId,
    to: TokenId,
    screen: Option<DirectScreenContext>,
    pricer: Option<&mut ResolvedGasPricer<'_>>,
    gas_index: Option<&GraphRoutingIndex>,
    hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
) -> u64 {
    let Some(mut screen) = screen else {
        return 0;
    };
    if screen.amount_in.is_zero() {
        let decimals = view
            .snapshot()
            .token_meta(from)
            .map_or(18, |meta| meta.decimals.min(36));
        screen.amount_in = pow10_u256(decimals).unwrap_or_else(|| U256::from(1_000_000_u64));
    }
    direct_pool_net_rate_score(
        view,
        pool,
        from,
        to,
        Some(screen),
        pricer,
        gas_index,
        hop_cache,
    )
}

fn insert_top_k_bump(buf: &mut BumpVec<'_, (PoolId, u64)>, item: (PoolId, u64), k: usize) {
    if buf.len() < k {
        buf.push(item);
        return;
    }
    if let Some((min_idx, min_item)) = buf.iter().enumerate().min_by_key(|(_, entry)| entry.1)
        && (item.1 > min_item.1 || (item.1 == min_item.1 && item.0.0 < min_item.0.0))
        && let Some(slot) = buf.get_mut(min_idx)
    {
        *slot = item;
    }
}

fn insert_top_k_rate_bump(
    buf: &mut BumpVec<'_, (PoolId, u64, u64)>,
    item: (PoolId, u64, u64),
    k: usize,
) {
    if buf.len() < k {
        buf.push(item);
        return;
    }
    if let Some((min_idx, min_item)) = buf
        .iter()
        .enumerate()
        .min_by_key(|(_, entry)| (entry.1, entry.2, core::cmp::Reverse(entry.0.0)))
        && (item.1, item.2, core::cmp::Reverse(item.0.0))
            > (min_item.1, min_item.2, core::cmp::Reverse(min_item.0.0))
        && let Some(slot) = buf.get_mut(min_idx)
    {
        *slot = item;
    }
}

fn push_bounded_path(
    paths: &mut SmallVec<[CandidatePath; MAX_CANDIDATE_PATHS]>,
    candidate: CandidatePath,
) {
    // Deduplicate identical pool+token sequences.
    if paths.iter().any(|existing| existing.hops == candidate.hops) {
        return;
    }
    if paths.len() < MAX_CANDIDATE_PATHS {
        paths.push(candidate);
        return;
    }
    // Prefer evicting the weakest multi-hop path before ever touching a direct 1-hop pool.
    let evict_target = if candidate.hops.len() > 1 {
        paths
            .iter()
            .enumerate()
            .filter(|(_, p)| p.hops.len() > 1)
            .min_by_key(|(_, p)| p.heuristic_score)
    } else {
        paths
            .iter()
            .enumerate()
            .min_by_key(|(_, p)| p.heuristic_score)
    };
    if let Some((min_idx, min_path)) = evict_target
        && candidate.heuristic_score > min_path.heuristic_score
        && let Some(slot) = paths.get_mut(min_idx)
    {
        *slot = candidate;
    }
}

#[inline]
fn u256_to_u128_fast(v: U256) -> Option<u128> {
    let [l0, l1, l2, l3] = *v.as_limbs();
    if (l2 | l3) == 0 {
        Some(u128::from(l0) | (u128::from(l1) << 64))
    } else {
        None
    }
}

/// Fast exact `u128` quote path for unoverridden standard/asymmetric-fee `UniV2` pools during
/// Stage-1 screening. Returns `Some((amount_out, estimated_gas, l1_calldata_bytes))` iff the
/// exact fast path produces a positive output bit-identical to `quote_pool_swap_for_execution`,
/// or `None` to fall back seamlessly to full protocol quoting on any other pool kind, overlay,
/// TWAMM flavor, overflow, or edge condition.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ScreenGasNeed {
    Needed,
    Skip,
}

#[inline]
fn try_fast_univ2_screen_quote(
    view: SnapshotView<'_>,
    pid: PoolId,
    src: TokenId,
    dst: TokenId,
    probe: U256,
    gas_need: ScreenGasNeed,
) -> Option<(U256, u64, u64)> {
    if view.overlay().is_some() || src == dst || probe.is_zero() {
        return None;
    }
    let snapshot = view.snapshot();
    let loc = snapshot.csr.locator(pid)?;
    if loc.protocol_tag != PoolKindTag::UniV2 || loc.flags.contains(PoolFlags::PAUSED) {
        return None;
    }
    let [t0, t1] = *snapshot.csr.tokens_for_pool(pid)? else {
        return None;
    };
    let zero_for_one = if t0 == src && t1 == dst {
        true
    } else if t1 == src && t0 == dst {
        false
    } else {
        return None;
    };
    let row = usize::try_from(loc.row_index).ok()?;
    let flavor = snapshot
        .uni_v2
        .flavor_at(row)
        .unwrap_or(UniV2Flavor::Standard);
    if !matches!(flavor, UniV2Flavor::Standard | UniV2Flavor::AsymmetricFee) {
        return None;
    }
    let r0 = *snapshot.uni_v2.reserve0.get(row)?;
    let r1 = *snapshot.uni_v2.reserve1.get(row)?;
    if r0 == 0 || r1 == 0 {
        return None;
    }
    let fee_ppm_01 = snapshot.uni_v2.fee_ppm_01_at(row)?;
    let fee_ppm_10 = snapshot.uni_v2.fee_ppm_10_at(row)?;
    let (res_in, res_out, fee_ppm) = if zero_for_one {
        (r0, r1, fee_ppm_01)
    } else {
        (r1, r0, fee_ppm_10)
    };
    if fee_ppm >= 1_000_000 {
        return None;
    }
    let amt_in_u128 = u256_to_u128_fast(probe)?;
    // `eval_pool_swap` rejects `new_reserve_in > u128::MAX` with overflow; match that check.
    let _new_res_in = res_in.checked_add(amt_in_u128)?;
    let (num_lhs, denom) = if fee_ppm == 0 {
        (amt_in_u128, res_in.checked_add(amt_in_u128)?)
    } else {
        let (fee_num, fee_den) = match fee_ppm {
            3_000 => (997u128, 1_000u128),
            2_500 => (399u128, 400u128),
            2_000 => (499u128, 500u128),
            500 => (1_999u128, 2_000u128),
            _ => (
                u128::from(1_000_000u32.saturating_sub(fee_ppm)),
                1_000_000u128,
            ),
        };
        let amt_with_fee = amt_in_u128.checked_mul(fee_num)?;
        let res_in_scaled = res_in.checked_mul(fee_den)?;
        let denom = res_in_scaled.checked_add(amt_with_fee)?;
        (amt_with_fee, denom)
    };
    let amount_out_u128 = if let Some(prod) = num_lhs.checked_mul(res_out) {
        prod.checked_div(denom)?
    } else {
        hpm_kernel::mul_div_floor_u128(num_lhs, res_out, denom).ok()?
    };
    if amount_out_u128 == 0 || amount_out_u128 >= res_out {
        return None;
    }
    if gas_need == ScreenGasNeed::Skip {
        return Some((U256::from(amount_out_u128), 0, 0));
    }
    let fallback_gas = || {
        let row_gas = u64::from(snapshot.uni_v2.gas_overhead.get(row).copied().unwrap_or(0));
        if row_gas > 0 {
            row_gas
        } else {
            hpm_protocols::math::univ2::UNIV2_SWAP_GAS
        }
    };
    let (estimated_gas, calldata_bytes) = snapshot.venue_meta(pid).map_or_else(
        || (fallback_gas(), FALLBACK_LEG_CALLDATA_BYTES),
        |meta| {
            let gas = if meta.base_gas_units > 0 {
                u64::from(meta.base_gas_units)
            } else {
                fallback_gas()
            };
            let bytes = u64::from(
                hpm_protocols::amm_registry::gas_profile_for_wire_abi(meta.wire_abi)
                    .l1_calldata_bytes,
            );
            (gas, bytes)
        },
    );
    Some((U256::from(amount_out_u128), estimated_gas, calldata_bytes))
}

#[inline]
fn compress_net_rate_e18(net_out: U256, used_probe: U256) -> u64 {
    const SCALE_E18_U128: u128 = 1_000_000_000_000_000_000;
    if let Some(net_u128) = u256_to_u128_fast(net_out) {
        if let Some(probe_u128) = u256_to_u128_fast(used_probe) {
            // Zero-division exact fast paths for standard 1-unit multi-hop screening probes
            // (`1e18`, `1e6`, `1e8`).
            if probe_u128 == SCALE_E18_U128 {
                return compress_u128_depth(net_u128.max(1));
            }
            if probe_u128 == 1_000_000
                && let Some(scaled) = net_u128.checked_mul(1_000_000_000_000)
            {
                return compress_u128_depth(scaled.max(1));
            }
            if probe_u128 == 100_000_000
                && let Some(scaled) = net_u128.checked_mul(10_000_000_000)
            {
                return compress_u128_depth(scaled.max(1));
            }
            if let Some(scaled) = net_u128.checked_mul(SCALE_E18_U128)
                && let Some(rate_u128) = scaled.checked_div(probe_u128)
            {
                return compress_u128_depth(rate_u128.max(1));
            }
            if let Ok(rate_u128) =
                hpm_kernel::mul_div_floor_u128(net_u128, SCALE_E18_U128, probe_u128)
            {
                return compress_u128_depth(rate_u128.max(1));
            }
        }
        // `net_u128 * 1e18 < 2^128 * 2^60 = 2^188 < 2^256`: exact in `U256` with zero overflow.
        let scaled_u256 = U256::from(net_u128).wrapping_mul(U256::from(SCALE_E18_U128));
        if let Some(rate_u256) = scaled_u256.checked_div(used_probe) {
            return compress_u256_depth(rate_u256.max(U256::from(1u64)));
        }
        return 0;
    }

    let scale_e18 = U512::from(SCALE_E18_U128);
    let Some(rate_e18) = U512::from(net_out)
        .saturating_mul(scale_e18)
        .checked_div(U512::from(used_probe))
    else {
        return 0;
    };
    compress_u512_depth(rate_e18.max(U512::from(1u64)))
}

/// Computes a direct-pool gas-adjusted net execution rate score (read-only `quote_pool_swap` at
/// probe size minus estimated leg execution + L1 DA gas cost in `dst` units).
#[expect(
    clippy::too_many_arguments,
    reason = "Stage-1 direct-pool net-rate scorer threading optional gas pricer, graph index, and hop cache"
)]
fn direct_pool_net_rate_score<'s>(
    view: SnapshotView<'s>,
    pid: PoolId,
    src: TokenId,
    dst: TokenId,
    screen: Option<DirectScreenContext>,
    pricer: Option<&mut ResolvedGasPricer<'_>>,
    gas_index: Option<&GraphRoutingIndex>,
    mut hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
) -> u64 {
    let snapshot = view.snapshot();
    // Evaluate the primary probe first so the 99%+ fast path skips 256-bit `/10` and `/1000`
    // fallback probe divisions completely.
    let (primary_probe, has_screen_amt) = match screen {
        Some(ctx) if !ctx.amount_in.is_zero() => (ctx.amount_in, true),
        _ => {
            let src_dec = snapshot
                .token_meta(src)
                .map_or(18u8, |m| m.decimals)
                .min(36);
            let small = if src_dec >= 3
                && let Some(p) = pow10_u128(src_dec.saturating_sub(3))
            {
                U256::from(p)
            } else {
                U256::from(1u64)
            };
            (small, false)
        }
    };

    let gas_need = match screen {
        Some(ctx) if ctx.gas.pricing_mode != crate::gas::GasPricingMode::ExplicitZero => {
            ScreenGasNeed::Needed
        }
        _ => ScreenGasNeed::Skip,
    };
    let mut try_probe = |probe: U256| -> Option<(U256, U256, u64, Option<u64>)> {
        if probe.is_zero() {
            return None;
        }
        if let Some((out, gas, bytes)) =
            try_fast_univ2_screen_quote(view, pid, src, dst, probe, gas_need)
        {
            return Some((probe, out, gas, Some(bytes)));
        }
        let res = hop_cache.as_deref_mut().map_or_else(
            || view.quote_swap_for_execution(pid, src, dst, probe),
            |cache| cache.quote_swap(pid, src, dst, probe),
        );
        res.ok()
            .filter(|q| !q.amount_out.is_zero())
            .map(|q| (probe, q.amount_out, q.estimated_gas, None))
    };

    let quoted = try_probe(primary_probe).or_else(|| {
        if has_screen_amt {
            let p1 = primary_probe
                .checked_div(U256::from(10u64))
                .unwrap_or(U256::ZERO)
                .max(U256::from(1u64));
            try_probe(p1).or_else(|| {
                let p2 = primary_probe
                    .checked_div(U256::from(1_000u64))
                    .unwrap_or(U256::ZERO)
                    .max(U256::from(1u64));
                try_probe(p2)
            })
        } else {
            try_probe(U256::from(1u64))
        }
    });

    let Some((used_probe, amount_out, estimated_gas, cached_bytes)) = quoted else {
        return 0;
    };

    let gas_dst = if let Some(ctx) = screen {
        let bytes = cached_bytes.unwrap_or_else(|| {
            snapshot
                .venue_meta(pid)
                .map_or(FALLBACK_LEG_CALLDATA_BYTES, |meta| {
                    u64::from(
                        hpm_protocols::amm_registry::gas_profile_for_wire_abi(meta.wire_abi)
                            .l1_calldata_bytes,
                    )
                })
        });
        let fee_res =
            match pricer {
                Some(p) if p.snapshot().header.timestamp == snapshot.header.timestamp => {
                    p.screen_fee_in_token_ceil(ctx.gas, estimated_gas, bytes, dst, gas_index)
                }
                Some(p) => estimate_screen_fee(snapshot, ctx.gas, estimated_gas, bytes).and_then(
                    |fee_wei| p.convert_wei_to_token_units_ceil_with_index(fee_wei, dst, gas_index),
                ),
                None => estimate_screen_fee(snapshot, ctx.gas, estimated_gas, bytes).and_then(
                    |fee_wei| {
                        crate::gas::convert_wei_fee_to_token_units_ceil(snapshot, fee_wei, dst)
                    },
                ),
            };
        let Ok(fee) = fee_res else {
            return 0;
        };
        fee
    } else {
        U256::ZERO
    };
    let net_out = amount_out.saturating_sub(gas_dst);
    if net_out.is_zero() {
        return 0;
    }
    compress_net_rate_e18(net_out, used_probe)
}

/// Decimal- and price-hint-normalized O(1) pool depth score across all 14 [`PoolKindTag`]
/// partitions (`SPEC-06 §5.1`, zero heap allocations).
///
/// Uses `TokenMeta::{decimals, base_price_hint_e18}` in full `U512` precision so deep 6-decimal
/// USDC or 8-decimal WBTC pools strictly outrank 18-decimal dust pools, falling back gracefully
/// to decimal-normalized log-mantissa compression when `base_price_hint_e18 == 0`.
#[must_use]
pub fn normalized_pool_score(snapshot: &PoolSnapshot, pid: PoolId) -> u64 {
    normalized_pool_score_in_view(SnapshotView::base(snapshot), pid)
}

#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive 14-family PoolKindTag normalized depth dispatch table"
)]
pub(crate) fn normalized_pool_score_in_view(view: SnapshotView<'_>, pid: PoolId) -> u64 {
    let snapshot = view.snapshot();
    let Some(loc) = snapshot.csr.locator(pid) else {
        return 0;
    };
    let Ok(row) = usize::try_from(loc.row_index) else {
        return 0;
    };
    let Some(pool_tokens) = snapshot.csr.tokens_for_pool(pid) else {
        return 0;
    };

    match loc.protocol_tag {
        PoolKindTag::UniV2 => {
            let (r0, r1) = view.uni_v2_reserves(pid, row).unwrap_or((0, 0));
            if r0 == 0 || r1 == 0 {
                return 0;
            }
            normalized_u128_pair_score(snapshot, pool_tokens, r0, r1)
        }
        PoolKindTag::AeroV2 => {
            let (r0, r1) = view
                .aero_v2_reserves(pid, row)
                .unwrap_or((U256::ZERO, U256::ZERO));
            if r0.is_zero() || r1.is_zero() {
                return 0;
            }
            normalized_pair_score(
                snapshot,
                pool_tokens,
                r0,
                r1,
                PairLiquidityMode::RequireBothSides,
            )
        }
        PoolKindTag::UniV3 => clmm_normalized_depth_score(
            view,
            pid,
            PoolKindTag::UniV3,
            &snapshot.uni_v3,
            row,
            pool_tokens,
        ),
        PoolKindTag::AeroCl => clmm_normalized_depth_score(
            view,
            pid,
            PoolKindTag::AeroCl,
            &snapshot.aero_cl,
            row,
            pool_tokens,
        ),
        PoolKindTag::UniV4 => {
            let policy = snapshot.uni_v4.hook_policy.get(row).copied();
            if matches!(policy, Some(hpm_pool_state::HookPolicy::Denied) | None) {
                return 0;
            }
            clmm_normalized_depth_score(
                view,
                pid,
                PoolKindTag::UniV4,
                &snapshot.uni_v4.clmm,
                row,
                pool_tokens,
            )
        }
        PoolKindTag::CurveNg
        | PoolKindTag::Balancer
        | PoolKindTag::CurveCrypto
        | PoolKindTag::GyroElliptic => {
            normalized_multi_coin_score(view, pid, loc.protocol_tag, row, pool_tokens)
        }
        PoolKindTag::Pendle => {
            let expiry = snapshot.pendle.expiry.get(row).copied().unwrap_or(0);
            if snapshot.header.timestamp >= expiry {
                return 0;
            }
            let (pt, sy) = view.pendle_reserves(pid, row).unwrap_or((0, 0));
            if pt <= 0 || sy <= 0 {
                return 0;
            }
            normalized_pair_score(
                snapshot,
                pool_tokens,
                U256::from(pt.unsigned_abs()),
                U256::from(sy.unsigned_abs()),
                PairLiquidityMode::RequireBothSides,
            )
        }
        PoolKindTag::Erc4626 => {
            let pause = snapshot.erc4626.pause_state.get(row).copied();
            if matches!(
                pause,
                Some(hpm_pool_state::VaultPauseState::FullyPaused) | None
            ) {
                return 0;
            }
            let asset_tid = snapshot.erc4626.asset_token.get(row).copied();
            let (assets, _, max_dep, _) = view.erc4626_amounts(pid, row).unwrap_or((
                U256::ZERO,
                U256::ZERO,
                U256::ZERO,
                U256::ZERO,
            ));
            if !assets.is_zero() {
                return asset_tid.map_or_else(
                    || compress_u256_depth(assets),
                    |tid| normalized_single_token_score(snapshot, tid, assets),
                );
            }
            // Empty / newly launched ERC-4626 vaults with active deposits (`max_deposit > 0`)
            // remain routable on the deposit edge and MUST NOT be pruned as dead pools!
            if pause != Some(hpm_pool_state::VaultPauseState::DepositsPaused) && !max_dep.is_zero()
            {
                return asset_tid.map_or_else(
                    || compress_u256_depth(max_dep),
                    |tid| normalized_single_token_score(snapshot, tid, max_dep),
                );
            }
            0
        }
        PoolKindTag::DiscreteBin => {
            let Some((sum_x, sum_y)) = view.discrete_bin_reserve_sums(pid, row) else {
                return 0;
            };
            if sum_x == 0 && sum_y == 0 {
                return 0;
            }
            normalized_pair_score(
                snapshot,
                pool_tokens,
                U256::from(sum_x),
                U256::from(sum_y),
                PairLiquidityMode::AllowOneSided,
            )
        }
        PoolKindTag::ProactivePmm => {
            let (r0, r1, _) = view
                .pmm_reserves(pid, row)
                .unwrap_or((U256::ZERO, U256::ZERO, None));
            if r0.is_zero() && r1.is_zero() {
                return 0;
            }
            normalized_pair_score(
                snapshot,
                pool_tokens,
                r0,
                r1,
                PairLiquidityMode::AllowOneSided,
            )
        }
        PoolKindTag::ShiftedCp => {
            let ([r0, r1], _) = view
                .shifted_cp_reserves_and_limits(pid, row)
                .unwrap_or(([U256::ZERO, U256::ZERO], [U256::ZERO, U256::ZERO]));
            if r0.is_zero() && r1.is_zero() {
                return 0;
            }
            normalized_pair_score(
                snapshot,
                pool_tokens,
                r0,
                r1,
                PairLiquidityMode::AllowOneSided,
            )
        }
    }
}

/// Backward-compatible alias for [`normalized_pool_score`].
#[must_use]
pub fn fast_pool_depth_score(snapshot: &PoolSnapshot, pid: PoolId) -> u64 {
    normalized_pool_score(snapshot, pid)
}

#[derive(Clone, Copy)]
enum TokenNormValue {
    Zero,
    Priced(U512),
    Unpriced(U512),
}

/// Computes normalized token balance value in `U512` precision (using a single `U256::widening_mul`
/// fast path whenever `decimals <= 36` and `hint > 0`, 100% bit-identical to `amount * 10^(36-d) * hint`).
#[inline]
fn token_normalized_value_u512(
    snapshot: &PoolSnapshot,
    tid: TokenId,
    amount: U256,
) -> TokenNormValue {
    if amount.is_zero() {
        return TokenNormValue::Zero;
    }
    let meta = snapshot.token_meta(tid);
    let decimals = meta.map_or(18u8, |m| m.decimals);
    let hint = meta.map_or(0u128, |m| m.base_price_hint_e18);

    // Fast path: `10^(36 - d) <= 10^36 < 2^120` and `hint < 2^128`, so `pow * hint < 2^248 < 2^256`
    // and `amount * (pow * hint) < 2^504 < 2^512`: exact in a single 4x4 widening multiply!
    if decimals <= 36 {
        let pow = pow10_u256(36u8.saturating_sub(decimals)).unwrap_or_else(|| U256::from(1u64));
        if hint > 0 {
            let factor = pow.saturating_mul(U256::from(hint));
            let priced: U512 = amount.widening_mul(factor);
            return TokenNormValue::Priced(priced.max(U512::from(1u64)));
        }
        let unit_e36: U512 = amount.widening_mul(pow);
        return TokenNormValue::Unpriced(unit_e36.max(U512::from(1u64)));
    }

    let base = U512::from(amount);
    let pow = pow10_u256(decimals.saturating_sub(36)).unwrap_or_else(|| U256::from(1u64));
    let unit_e36 = base
        .checked_div(U512::from(pow))
        .unwrap_or(U512::ZERO)
        .max(U512::from(1u64));
    if hint > 0 {
        let priced = unit_e36
            .saturating_mul(U512::from(hint))
            .max(U512::from(1u64));
        TokenNormValue::Priced(priced)
    } else {
        TokenNormValue::Unpriced(unit_e36)
    }
}

fn normalized_single_token_score(snapshot: &PoolSnapshot, tid: TokenId, amount: U256) -> u64 {
    match token_normalized_value_u512(snapshot, tid, amount) {
        TokenNormValue::Zero => 0,
        TokenNormValue::Priced(v) | TokenNormValue::Unpriced(v) => compress_u512_depth(v),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PairLiquidityMode {
    RequireBothSides,
    AllowOneSided,
}

fn normalized_pair_score(
    snapshot: &PoolSnapshot,
    pool_tokens: &[TokenId],
    r0: U256,
    r1: U256,
    mode: PairLiquidityMode,
) -> u64 {
    let require_both = mode == PairLiquidityMode::RequireBothSides;
    if require_both && (r0.is_zero() || r1.is_zero()) {
        return 0;
    }
    let (Some(&t0), Some(&t1)) = (pool_tokens.first(), pool_tokens.get(1)) else {
        return compress_u256_depth(if require_both { r0.min(r1) } else { r0.max(r1) });
    };
    let v0 = token_normalized_value_u512(snapshot, t0, r0);
    let v1 = token_normalized_value_u512(snapshot, t1, r1);
    let chosen = match (v0, v1) {
        (TokenNormValue::Priced(a), TokenNormValue::Priced(b))
        | (TokenNormValue::Unpriced(a), TokenNormValue::Unpriced(b)) => a.min(b),
        (TokenNormValue::Priced(a), _)
        | (_, TokenNormValue::Priced(a))
        | (TokenNormValue::Unpriced(a), TokenNormValue::Zero)
        | (TokenNormValue::Zero, TokenNormValue::Unpriced(a)) => a,
        (TokenNormValue::Zero, TokenNormValue::Zero) => U512::ZERO,
    };
    compress_u512_depth(chosen)
}

fn normalized_multi_coin_score(
    view: SnapshotView<'_>,
    pid: PoolId,
    kind: PoolKindTag,
    row: usize,
    pool_tokens: &[TokenId],
) -> u64 {
    let snapshot = view.snapshot();
    if !view.has_override(pid) {
        let (range, balances) = match kind {
            PoolKindTag::CurveNg => {
                let Some(&r) = snapshot.curve_ng.coin_range.get(row) else {
                    return 0;
                };
                (r, snapshot.curve_ng.balances.as_slice())
            }
            PoolKindTag::Balancer => {
                let Some(&r) = snapshot.balancer.token_range.get(row) else {
                    return 0;
                };
                (r, snapshot.balancer.balances.as_slice())
            }
            PoolKindTag::CurveCrypto => {
                let Some(&r) = snapshot.curve_crypto.coin_range.get(row) else {
                    return 0;
                };
                (r, snapshot.curve_crypto.balances.as_slice())
            }
            PoolKindTag::GyroElliptic => {
                let Some(&r) = snapshot.gyro.token_range.get(row) else {
                    return 0;
                };
                (r, snapshot.gyro.balances.as_slice())
            }
            _ => return 0,
        };
        return normalized_slice_score(snapshot, pool_tokens, balances, range);
    }
    let Some(bals) = view.multi_coin_balances(pid, kind, row) else {
        return 0;
    };
    if bals.is_empty() {
        return 0;
    }
    let mut min_priced: Option<U512> = None;
    let mut min_unit: Option<U512> = None;
    for (idx, &bal) in bals.iter().enumerate() {
        if bal.is_zero() {
            return 0;
        }
        let Some(&tid) = pool_tokens.get(idx) else {
            return 0;
        };
        match token_normalized_value_u512(snapshot, tid, bal) {
            TokenNormValue::Zero => return 0,
            TokenNormValue::Priced(pv) => {
                min_priced = Some(min_priced.map_or(pv, |cur| cur.min(pv)));
            }
            TokenNormValue::Unpriced(uv) => {
                min_unit = Some(min_unit.map_or(uv, |cur| cur.min(uv)));
            }
        }
    }
    compress_u512_depth(min_priced.or(min_unit).unwrap_or(U512::ZERO))
}

fn normalized_slice_score(
    snapshot: &PoolSnapshot,
    pool_tokens: &[TokenId],
    balances: &[hpm_pool_state::U256Bytes],
    range: hpm_pool_state::RangeU32,
) -> u64 {
    let Ok(start) = usize::try_from(range.start) else {
        return 0;
    };
    let Ok(len) = usize::try_from(range.len) else {
        return 0;
    };
    let Some(end) = start.checked_add(len) else {
        return 0;
    };
    let Some(slice) = balances.get(start..end) else {
        return 0;
    };
    if slice.is_empty() {
        return 0;
    }

    let mut min_priced: Option<U512> = None;
    let mut min_unit: Option<U512> = None;
    for (idx, bal_bytes) in slice.iter().enumerate() {
        let bal = bal_bytes.to_u256();
        if bal.is_zero() {
            return 0;
        }
        let Some(&tid) = pool_tokens.get(idx) else {
            return 0;
        };
        match token_normalized_value_u512(snapshot, tid, bal) {
            TokenNormValue::Zero => return 0,
            TokenNormValue::Priced(pv) => {
                min_priced = Some(min_priced.map_or(pv, |cur| cur.min(pv)));
            }
            TokenNormValue::Unpriced(uv) => {
                min_unit = Some(min_unit.map_or(uv, |cur| cur.min(uv)));
            }
        }
    }
    compress_u512_depth(min_priced.or(min_unit).unwrap_or(U512::ZERO))
}

/// Computes decimal- and USD-normalized CLMM depth score from active virtual reserves,
/// preserving active tick-gap pools (`liquidity == 0`) with nonzero adjacent initialized ticks!
fn clmm_normalized_depth_score(
    view: SnapshotView<'_>,
    pid: PoolId,
    kind: PoolKindTag,
    clmm: &ClmmSoA,
    row: usize,
    pool_tokens: &[TokenId],
) -> u64 {
    let snapshot = view.snapshot();
    let (sqrt_p, _, active_liq) = view
        .clmm_state(pid, kind, row)
        .unwrap_or((U256::ZERO, 0, 0));
    let flavor = clmm.flavor_at(row).unwrap_or(ClmmFlavor::UniV3Q96);
    let ambient_liq = if flavor == ClmmFlavor::AmbientL {
        clmm.ambient_liq_at(row)
    } else {
        0
    };
    let eff_liq = active_liq.saturating_add(ambient_liq);
    let liq = if eff_liq > 0 {
        eff_liq
    } else {
        let Some(&range) = clmm.tick_page_range.get(row) else {
            return 0;
        };
        let Ok(start) = usize::try_from(range.start) else {
            return 0;
        };
        let Ok(len) = usize::try_from(range.len) else {
            return 0;
        };
        let Some(end) = start.checked_add(len) else {
            return 0;
        };
        let Some(liq_net_slice) = clmm.ticks.liquidity_net.get(start..end) else {
            return 0;
        };
        let mut max_adj: u128 = 0;
        for &dn in liq_net_slice {
            let mag = dn.unsigned_abs();
            if mag > max_adj {
                max_adj = mag;
            }
        }
        max_adj
    };
    if liq == 0 {
        return 0;
    }

    if sqrt_p.is_zero() {
        return compress_u128_depth(liq);
    }

    // Virtual reserves in native token0 / token1 units:
    //   x_virt = L * Q / sqrtP,  y_virt = L * sqrtP / Q
    // where Q = 2^128 for EkuboQ128 and Q = 2^96 for UniV3Q96 / AlgebraDynFee / AmbientL.
    let q_shift: usize = if flavor == ClmmFlavor::EkuboQ128 {
        128
    } else {
        96
    };
    let liq_512 = U512::from(liq);
    let sqrt_p_512 = U512::from(sqrt_p);
    let x_virt_512 = liq_512
        .wrapping_shl(q_shift)
        .checked_div(sqrt_p_512)
        .unwrap_or(U512::ZERO);
    let y_virt_512 = liq_512.saturating_mul(sqrt_p_512).wrapping_shr(q_shift);

    let x_virt = saturate_u512_to_u256(x_virt_512).max(U256::from(1u64));
    let y_virt = saturate_u512_to_u256(y_virt_512).max(U256::from(1u64));
    normalized_pair_score(
        snapshot,
        pool_tokens,
        x_virt,
        y_virt,
        PairLiquidityMode::AllowOneSided,
    )
}

const fn saturate_u512_to_u256(v: U512) -> U256 {
    let limbs = v.as_limbs();
    if limbs[4] != 0 || limbs[5] != 0 || limbs[6] != 0 || limbs[7] != 0 {
        U256::MAX
    } else {
        U256::from_limbs([limbs[0], limbs[1], limbs[2], limbs[3]])
    }
}

/// Monotone log-mantissa compression (`u128 -> u64`) preserving ordering for pruning scores.
#[inline]
fn compress_u128_depth(v: u128) -> u64 {
    if v == 0 {
        return 0;
    }
    let lz = v.leading_zeros();
    let bit_len = 128u32.saturating_sub(lz);
    let shifted = if bit_len > 52 {
        v >> bit_len.saturating_sub(52)
    } else {
        v << 52u32.saturating_sub(bit_len)
    };
    let mantissa = u64::try_from(shifted & 0x000F_FFFF_FFFF_FFFF).unwrap_or(0);
    (u64::from(bit_len) << 52) | mantissa
}

#[inline]
fn mul_u128_wide(a: u128, b: u128) -> [u64; 4] {
    const MASK64: u128 = 0xFFFF_FFFF_FFFF_FFFF;
    let a0 = a & MASK64;
    let a1 = a >> 64;
    let b0 = b & MASK64;
    let b1 = b >> 64;

    let p00 = a0.wrapping_mul(b0);
    let p01 = a0.wrapping_mul(b1);
    let p10 = a1.wrapping_mul(b0);
    let p11 = a1.wrapping_mul(b1);

    let mid = (p00 >> 64)
        .wrapping_add(p01 & MASK64)
        .wrapping_add(p10 & MASK64);
    let hi = (mid >> 64)
        .wrapping_add(p01 >> 64)
        .wrapping_add(p10 >> 64)
        .wrapping_add(p11);

    [
        u64::try_from(p00 & MASK64).unwrap_or(0),
        u64::try_from(mid & MASK64).unwrap_or(0),
        u64::try_from(hi & MASK64).unwrap_or(0),
        u64::try_from(hi >> 64).unwrap_or(0),
    ]
}

#[inline]
fn mul_u128_by_u256_limbs(a: u128, b: [u64; 4]) -> [u64; 6] {
    const MASK64: u128 = 0xFFFF_FFFF_FFFF_FFFF;
    let a0 = a & MASK64;
    let a1 = a >> 64;

    let mut out = [0u64; 6];
    let mut carry = 0u128;
    for (i, &bi) in b.iter().enumerate() {
        let prod = a0.wrapping_mul(u128::from(bi)).wrapping_add(carry);
        if let Some(slot) = out.get_mut(i) {
            *slot = u64::try_from(prod & MASK64).unwrap_or(0);
        }
        carry = prod >> 64;
    }
    out[4] = u64::try_from(carry & MASK64).unwrap_or(0);

    if a1 != 0 {
        let mut carry1 = 0u128;
        for (i, &bi) in b.iter().enumerate() {
            let idx = i.saturating_add(1);
            let existing = out.get(idx).copied().unwrap_or(0);
            let prod = a1
                .wrapping_mul(u128::from(bi))
                .wrapping_add(u128::from(existing))
                .wrapping_add(carry1);
            if let Some(slot) = out.get_mut(idx) {
                *slot = u64::try_from(prod & MASK64).unwrap_or(0);
            }
            carry1 = prod >> 64;
        }
        out[5] = u64::try_from(carry1 & MASK64).unwrap_or(0);
    }
    out
}

#[inline]
fn cmp_limbs6(a: &[u64; 6], b: &[u64; 6]) -> core::cmp::Ordering {
    for idx in (0..6).rev() {
        let la = a.get(idx).copied().unwrap_or(0);
        let lb = b.get(idx).copied().unwrap_or(0);
        if la != lb {
            return la.cmp(&lb);
        }
    }
    core::cmp::Ordering::Equal
}

#[inline]
fn normalized_u128_pair_score(
    snapshot: &PoolSnapshot,
    pool_tokens: &[TokenId],
    r0: u128,
    r1: u128,
) -> u64 {
    let (Some(&t0), Some(&t1)) = (pool_tokens.first(), pool_tokens.get(1)) else {
        return compress_u128_depth(r0.min(r1));
    };
    let m0 = snapshot.token_meta(t0);
    let m1 = snapshot.token_meta(t1);
    let d0 = m0.map_or(18u8, |m| m.decimals);
    let d1 = m1.map_or(18u8, |m| m.decimals);
    if d0 > 36 || d1 > 36 {
        return normalized_pair_score(
            snapshot,
            pool_tokens,
            U256::from(r0),
            U256::from(r1),
            PairLiquidityMode::RequireBothSides,
        );
    }
    let h0 = m0.map_or(0u128, |m| m.base_price_hint_e18);
    let h1 = m1.map_or(0u128, |m| m.base_price_hint_e18);
    let p0 = pow10_u128(36u8.saturating_sub(d0)).unwrap_or(1);
    let p1 = pow10_u128(36u8.saturating_sub(d1)).unwrap_or(1);

    let chosen = match (h0 > 0, h1 > 0) {
        (true, true) => {
            let v0 = mul_u128_by_u256_limbs(r0, mul_u128_wide(p0, h0));
            let v1 = mul_u128_by_u256_limbs(r1, mul_u128_wide(p1, h1));
            if cmp_limbs6(&v0, &v1) == core::cmp::Ordering::Less {
                v0
            } else {
                v1
            }
        }
        (true, false) => mul_u128_by_u256_limbs(r0, mul_u128_wide(p0, h0)),
        (false, true) => mul_u128_by_u256_limbs(r1, mul_u128_wide(p1, h1)),
        (false, false) => {
            let v0 = mul_u128_wide(r0, p0);
            let v1 = mul_u128_wide(r1, p1);
            let a = [v0[0], v0[1], v0[2], v0[3], 0, 0];
            let b = [v1[0], v1[1], v1[2], v1[3], 0, 0];
            if cmp_limbs6(&a, &b) == core::cmp::Ordering::Less {
                a
            } else {
                b
            }
        }
    };
    compress_limbs_depth(&chosen)
}

#[inline]
fn compress_limbs_depth(limbs: &[u64]) -> u64 {
    let mut top_idx = limbs.len();
    while top_idx > 0 {
        top_idx = top_idx.saturating_sub(1);
        let hi = limbs.get(top_idx).copied().unwrap_or(0);
        if hi != 0 {
            let hi_bits = 64u32.saturating_sub(hi.leading_zeros());
            let bit_len = u64::try_from(top_idx)
                .unwrap_or(0)
                .saturating_mul(64)
                .saturating_add(u64::from(hi_bits));
            let top_word = if bit_len <= 52 {
                hi.wrapping_shl(52u32.saturating_sub(hi_bits)) & 0x000F_FFFF_FFFF_FFFF
            } else if hi_bits >= 52 {
                hi.wrapping_shr(hi_bits.saturating_sub(52)) & 0x000F_FFFF_FFFF_FFFF
            } else {
                let need_lo = 52u32.saturating_sub(hi_bits);
                let lo = limbs.get(top_idx.saturating_sub(1)).copied().unwrap_or(0);
                (hi.wrapping_shl(need_lo) | lo.wrapping_shr(64u32.saturating_sub(need_lo)))
                    & 0x000F_FFFF_FFFF_FFFF
            };
            return (bit_len << 52) | top_word;
        }
    }
    0
}

#[inline]
fn compress_u256_depth(v: U256) -> u64 {
    compress_limbs_depth(v.as_limbs())
}

/// Monotone log-mantissa compression (`U512 -> u64`) preserving strict ordering across 0..=512 bits.
#[inline]
fn compress_u512_depth(v: U512) -> u64 {
    compress_limbs_depth(v.as_limbs())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256};
    use hpm_domain::{BlockRef, Chain};
    use hpm_pool_state::{
        AddressBytes, CustodyKind, PoolBitmaps, PoolGraphCsr, PoolLocator, PoolSnapshotHeader,
        TokenFlags, TokenMeta,
    };

    use super::*;

    fn naive_compress_u512(v: U512) -> u64 {
        if v.is_zero() {
            return 0;
        }
        let bit_len = u64::try_from(v.bit_len()).unwrap_or(512);
        let top_word = if bit_len > 52 {
            let shift = usize::try_from(bit_len.saturating_sub(52)).unwrap_or(0);
            v.wrapping_shr(shift).as_limbs()[0] & 0x000F_FFFF_FFFF_FFFF
        } else {
            let shift = u32::try_from(52u64.saturating_sub(bit_len)).unwrap_or(0);
            v.as_limbs()[0].wrapping_shl(shift) & 0x000F_FFFF_FFFF_FFFF
        };
        (bit_len << 52) | top_word
    }

    #[test]
    fn lazy_hub_scan_keeps_the_first_live_exit_past_the_limit() {
        let (src, hub, dst, mid, other) =
            (TokenId(0), TokenId(1), TokenId(2), TokenId(3), TokenId(4));
        let tokens = (0..320)
            .map(|i| TokenMeta {
                address: AddressBytes::from(test_synth_addr(i + 1)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let mut pairs = vec![[src, hub], [mid, dst], [other, dst]];
        pairs.extend((5..320).map(|i| [hub, TokenId(i)]));
        pairs.extend([[hub, mid], [hub, other]]);
        let slices: Vec<_> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let locators = (0..320)
            .map(|row_index| PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index,
            })
            .collect();
        let csr = PoolGraphCsr::build(320, &slices, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x44),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        for i in 0..320 {
            snap.uni_v2.pool_ids.push(PoolId(i));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(500 + i)));
            snap.uni_v2.reserve0.push(1_000_000_000_000_000_000);
            snap.uni_v2.reserve1.push(1_000_000_000_000_000_000);
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(95_000);
        }
        snap.validate_invariants().unwrap();
        let graph = GraphRoutingIndex::build(&snap);
        // The first 315 eligible edges are dead ends. Both exits are
        // deeper in the row than the 256-edge cap, which takes effect
        // only after finding a live candidate.
        let first = PoolId(318);
        let second = PoolId(319);
        let mut eligible: RoaringBitmap = (0..320).collect();
        let extract = |score, allowed: &RoaringBitmap| {
            let mut scratch = RoutingScratchpad::new();
            let result = extract_candidate_subgraph_with_graph(
                SnapshotView::base(&snap),
                Some(&graph),
                &[(first, score)],
                allowed,
                PathFamilies::Mixed,
                PathQuery {
                    src,
                    dst,
                    max_hops: 3,
                    screen: None,
                    depth: DepthMode::Hydrated,
                },
                &mut scratch,
                None,
                None,
                None,
            )
            .unwrap();
            if allowed.len() == 320 {
                // A late dead end was excluded without a lazy pair lookup.
                assert_eq!(scratch.dst_gen.get(310), Some(&0));
            }
            result
        };
        let depth = graph.base_score_of(first);
        let sub = extract(depth, &eligible);
        assert_eq!(sub.pools_scanned, 3);
        assert_eq!(sub.pools.as_slice(), &[PoolId(0), PoolId(1), first]);
        assert_eq!(
            extract(0, &eligible).pools.as_slice(),
            &[PoolId(0), PoolId(2), second]
        );
        eligible.remove_range(3..80);
        assert_eq!(extract(depth, &eligible).paths.len(), 2);
    }

    #[test]
    fn compress_limbs_depth_matches_naive_u512_shift_bit_for_bit() {
        let samples = [
            U512::ZERO,
            U512::from(1u64),
            U512::from((1u64 << 51) - 1),
            U512::from(1u64 << 51),
            U512::from(1u64 << 52),
            U512::from(1u64 << 53),
            U512::from(u64::MAX),
            U512::from(1u128 << 64),
            U512::from((1u128 << 65) + 0x1234_5678_9ABC_DEF0),
            U512::from((1u128 << 115) + 0xDEAD_BEEF_CAFE_BABE),
            U512::from((1u128 << 116) + 0xDEAD_BEEF_CAFE_BABE),
            U512::from(u128::MAX),
            U512::from(U256::MAX),
            U512::from_limbs([
                0x1111_2222_3333_4444,
                0x5555_6666_7777_8888,
                0x9999_AAAA_BBBB_CCCC,
                0xDDDD_EEEE_FFFF_0001,
                0x0000_0000_0000_0007,
                0,
                0,
                0,
            ]),
            U512::MAX,
        ];
        for v in samples {
            assert_eq!(compress_u512_depth(v), naive_compress_u512(v), "v={v}");
        }
    }

    #[test]
    fn normalized_u128_pair_score_matches_u512_reference_bit_for_bit() {
        let block = BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(1),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1,
        };
        let cases: [(u8, u128, u8, u128); 6] = [
            (
                18,
                3_000_000_000_000_000_000_000,
                6,
                1_000_000_000_000_000_000,
            ),
            (
                8,
                65_000_000_000_000_000_000_000,
                18,
                1_000_000_000_000_000_000,
            ),
            (0, 1_000_000_000_000_000_000, 36, 2_000_000_000_000_000_000),
            (18, 0, 6, 1_000_000_000_000_000_000),
            (18, 0, 6, 0),
            (38, 1_000_000_000_000_000_000, 18, 1_000_000_000_000_000_000),
        ];
        for (d0, h0, d1, h1) in cases {
            let tokens = vec![
                TokenMeta {
                    address: AddressBytes::from(Address::repeat_byte(1)),
                    decimals: d0,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: h0,
                },
                TokenMeta {
                    address: AddressBytes::from(Address::repeat_byte(2)),
                    decimals: d1,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: h1,
                },
            ];
            let pair = [TokenId(0), TokenId(1)];
            let csr = PoolGraphCsr::build(
                2,
                &[&pair],
                vec![PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags: PoolFlags::default(),
                    row_index: 0,
                }],
            )
            .expect("csr");
            let bitmaps = PoolBitmaps::from_csr(&csr);
            let snap = PoolSnapshot::new(
                PoolSnapshotHeader::from_block_ref(block),
                tokens,
                csr,
                bitmaps,
            );
            for (r0, r1) in [
                (1u128, 1u128),
                (500_000_000_000_000_000_000u128, 1_500_000_000_000u128),
                (u128::MAX, u128::MAX / 3),
                (1_234_567_890_123_456_789_012_345_678u128, 9_876_543_210u128),
            ] {
                let fast = normalized_u128_pair_score(&snap, &pair, r0, r1);
                let ref_score = normalized_pair_score(
                    &snap,
                    &pair,
                    U256::from(r0),
                    U256::from(r1),
                    PairLiquidityMode::RequireBothSides,
                );
                assert_eq!(fast, ref_score, "d=({d0},{d1}) h=({h0},{h1}) r=({r0},{r1})");
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained 20-parallel-pool fixture testing rank-20 rate promotion"
    )]
    fn twenty_parallel_mid_to_dst_pools_preserves_rank20_best_rate_candidate() {
        // Regression test (A-07): 20 parallel `mid -> dst` pools where pool #20 has the lowest
        // depth (rank 20, outside top-3+16 depth shortlist) but the best fee-adjusted rate for a
        // small trade. Pool #20 must still be rate-checked and reach Stage 2!
        let make_addr = |i: u32| {
            let mut raw = [0u8; 20];
            if let Some(tail) = raw.get_mut(16..20) {
                tail.copy_from_slice(&i.to_be_bytes());
            }
            AddressBytes::from(Address::new(raw))
        };
        let tokens: Vec<TokenMeta> = (0u32..3u32)
            .map(|i| TokenMeta {
                address: make_addr(i + 1),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let src_mid = [TokenId(0), TokenId(1)];
        let mid_dst = [TokenId(1), TokenId(2)];

        let mut pool_tokens: Vec<&[TokenId]> = Vec::with_capacity(21);
        let mut locators: Vec<PoolLocator> = Vec::with_capacity(21);
        pool_tokens.push(src_mid.as_slice());
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: 0,
        });
        for row in 1u32..=20u32 {
            pool_tokens.push(mid_dst.as_slice());
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: row,
            });
        }
        let csr = PoolGraphCsr::build(3, &pool_tokens, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        for pid in 0u32..21u32 {
            bitmaps.liquid_tier_pools.insert(pid);
        }
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x21),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

        // Pool 0: src -> mid
        snap.uni_v2.pool_ids.push(PoolId(0));
        snap.uni_v2.addresses.push(make_addr(100));
        snap.uni_v2.reserve0.push(1_000_000_000_000_000_000_000);
        snap.uni_v2.reserve1.push(1_000_000_000_000_000_000_000);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(110_000);

        // Pools 1..=19: deep pools with 100 bps fee and 1:1 price.
        for i in 1u32..=19u32 {
            let depth =
                1_000_000_000_000_000_000_000u128 - u128::from(i) * 10_000_000_000_000_000_000;
            snap.uni_v2.pool_ids.push(PoolId(i));
            snap.uni_v2.addresses.push(make_addr(100 + i));
            snap.uni_v2.reserve0.push(depth);
            snap.uni_v2.reserve1.push(depth);
            snap.uni_v2.fee_bps.push(100);
            snap.uni_v2.gas_overhead.push(110_000);
        }
        // Pool 20: lowest depth (rank 20!) but 0 fee and 2x superior output price.
        snap.uni_v2.pool_ids.push(PoolId(20));
        snap.uni_v2.addresses.push(make_addr(120));
        snap.uni_v2.reserve0.push(1_000_000_000_000_000_000);
        snap.uni_v2.reserve1.push(2_000_000_000_000_000_000);
        snap.uni_v2.fee_bps.push(0);
        snap.uni_v2.gas_overhead.push(110_000);

        let eligible = filter_eligible_pools(
            &snap,
            ProtocolMask::NONE,
            SubgraphFilterFlags::DEFAULT_ROUTING,
            None,
        );
        let mut scratch = RoutingScratchpad::new();
        let gas = GasContext::new(
            0,
            None,
            hpm_domain::AssetId::erc20(Chain::Base, make_addr(3).to_address()),
            TokenId(2),
        );
        let sub = extract_candidate_subgraph_for_trade(
            &snap,
            &eligible,
            TokenId(0),
            TokenId(2),
            2,
            PathFamilies::Mixed,
            Some(DirectScreenContext {
                amount_in: U256::from(10_000_000_000_000u64),
                gas,
            }),
            &mut scratch,
        )
        .unwrap();

        assert!(
            sub.pools.contains(&PoolId(20)),
            "rank-20 low-depth high-rate pool PoolId(20) must reach Stage-2 candidate subgraph"
        );
        assert!(
            sub.paths.iter().any(|p| {
                p.hops.len() == 2
                    && p.hops.first().map(|h| h.pool_id) == Some(PoolId(0))
                    && p.hops.get(1).map(|h| h.pool_id) == Some(PoolId(20))
            }),
            "2-hop path src -> mid -> dst through PoolId(20) must be present"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained 256-mid x 5-pool overflow grouping fixture"
    )]
    fn overflow_pool_grouping_scales_across_many_intermediate_tokens() {
        // Regression test (A-06): 256 distinct intermediate tokens, each with 5 parallel pools to
        // `dst` (1,280 total `mid -> dst` pools -> 512 overflow entries across 256 overflow mids).
        // Verifies O(N) per-mid grouping promotes the best-rate overflow pool for the reachable mid.
        const NUM_MIDS: u32 = 256;
        const POOLS_PER_MID: u32 = 5;
        let num_tokens = 2 + NUM_MIDS; // 0 = src, 1 = dst, 2..2+NUM_MIDS = mids
        let make_addr = |i: u32| {
            let mut raw = [0u8; 20];
            if let Some(tail) = raw.get_mut(16..20) {
                tail.copy_from_slice(&i.to_be_bytes());
            }
            AddressBytes::from(Address::new(raw))
        };
        let tokens: Vec<TokenMeta> = (0..num_tokens)
            .map(|i| TokenMeta {
                address: make_addr(i + 1),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);

        let target_mid = TokenId(2 + NUM_MIDS - 1);
        let mut pairs: Vec<[TokenId; 2]> = Vec::new();
        let mut locators: Vec<PoolLocator> = Vec::new();
        let mut reserves: Vec<(u128, u128, u16)> = Vec::new();

        // Pool 0: src (0) -> target_mid
        pairs.push([TokenId(0), target_mid]);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: 0,
        });
        reserves.push((
            1_000_000_000_000_000_000_000,
            1_000_000_000_000_000_000_000,
            30,
        ));

        let mut target_best_pid = PoolId(0);
        for m in 0..NUM_MIDS {
            let mid_tok = TokenId(2 + m);
            for k in 0..POOLS_PER_MID {
                let row = u32::try_from(pairs.len()).unwrap();
                pairs.push([mid_tok, TokenId(1)]);
                locators.push(PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: row,
                });
                if k + 1 == POOLS_PER_MID {
                    // 5th pool: shallowest depth, 0 bps fee, 3x price.
                    if mid_tok == target_mid {
                        target_best_pid = PoolId(row);
                    }
                    reserves.push((1_000_000_000_000_000_000, 3_000_000_000_000_000_000, 0));
                } else {
                    let depth = 500_000_000_000_000_000_000u128
                        - u128::from(k) * 50_000_000_000_000_000_000;
                    reserves.push((depth, depth, 100));
                }
            }
        }
        let pair_slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let csr = PoolGraphCsr::build(num_tokens, &pair_slices, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        for pid in 0..u32::try_from(pairs.len()).unwrap() {
            bitmaps.liquid_tier_pools.insert(pid);
        }
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x22),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        for (idx, (r0, r1, fee)) in reserves.into_iter().enumerate() {
            let pid_u32 = u32::try_from(idx).unwrap();
            snap.uni_v2.pool_ids.push(PoolId(pid_u32));
            snap.uni_v2.addresses.push(make_addr(10_000 + pid_u32));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(fee);
            snap.uni_v2.gas_overhead.push(110_000);
        }

        let eligible = filter_eligible_pools(
            &snap,
            ProtocolMask::NONE,
            SubgraphFilterFlags::DEFAULT_ROUTING,
            None,
        );
        let mut scratch = RoutingScratchpad::new();
        let gas = GasContext::new(
            0,
            None,
            hpm_domain::AssetId::erc20(Chain::Base, make_addr(2).to_address()),
            TokenId(1),
        );
        let sub = extract_candidate_subgraph_for_trade(
            &snap,
            &eligible,
            TokenId(0),
            TokenId(1),
            2,
            PathFamilies::Mixed,
            Some(DirectScreenContext {
                amount_in: U256::from(10_000_000_000_000u64),
                gas,
            }),
            &mut scratch,
        )
        .unwrap();

        assert!(
            sub.pools.contains(&target_best_pid),
            "grouped overflow scan must promote high-rate overflow pool {target_best_pid:?} for last mid"
        );
    }

    #[test]
    fn direct_only_source_matches_prebuilt_graph_and_preserves_scan_counts() {
        let src = TokenId(0);
        let dst = TokenId(1);
        let mid = TokenId(2);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x41),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut scratch = RoutingScratchpad::new();
        let mut reference = RoutingScratchpad::new();
        for (direct, dry_tail) in [(true, true), (true, false), (false, false)] {
            let tokens = (1..=3)
                .map(|i| TokenMeta {
                    address: AddressBytes::from(test_synth_addr(i)),
                    decimals: 18,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 1_000_000_000_000_000_000,
                })
                .collect();
            let flags = PoolFlags::new(
                PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
            );
            let locators = (0..3)
                .map(|row_index| PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    row_index,
                    flags,
                })
                .collect();
            let other = if direct { dst } else { mid };
            let csr = PoolGraphCsr::build(3, &[&[src, dst], &[other, src], &[dst, mid]], locators)
                .unwrap();
            let bitmaps = PoolBitmaps::from_csr(&csr);
            let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
            for i in 0..3 {
                snap.uni_v2.pool_ids.push(PoolId(i));
                snap.uni_v2
                    .addresses
                    .push(AddressBytes::from(test_synth_addr(10 + i)));
                snap.uni_v2
                    .reserve0
                    .push(if i == 2 && dry_tail { 0 } else { 1_000_000 });
                snap.uni_v2.reserve1.push(1_000_000);
                snap.uni_v2.fee_bps.push(30);
                snap.uni_v2.gas_overhead.push(95_000);
            }
            snap.validate_invariants().unwrap();
            reference.prebuild_index(&snap);
            for hops in 1..=4 {
                for eligible in [
                    RoaringBitmap::from_iter([0, 1, 2]),
                    RoaringBitmap::from_iter([1, 2]),
                ] {
                    let extract = |pad: &mut RoutingScratchpad| {
                        extract_candidate_subgraph(
                            &snap,
                            &eligible,
                            src,
                            dst,
                            hops,
                            PathFamilies::Mixed,
                            pad,
                        )
                        .unwrap()
                    };
                    let actual = extract(&mut scratch);
                    assert_eq!(actual, extract(&mut reference));
                    assert_eq!(scratch.graph_index.is_none(), direct);
                    if !direct && hops > 1 {
                        assert!(actual.paths.iter().any(|path| path.hops.len() == 2));
                    }
                }
            }
        }
        scratch.invalidate_cache();
        assert!(scratch.wide_pools.is_none());
    }

    fn test_synth_addr(id: u32) -> Address {
        let mut raw = [0u8; 20];
        if let Some(first) = raw.first_mut() {
            *first = 0xAB;
        }
        if let Some(tail) = raw.get_mut(16..20) {
            tail.copy_from_slice(&id.to_be_bytes());
        }
        Address::new(raw)
    }

    #[test]
    fn lazy_hub_scan_keeps_zero_depth_continuations_that_gain_liquidity() {
        let (src, hub, dst, mid, other) =
            (TokenId(0), TokenId(1), TokenId(2), TokenId(3), TokenId(4));
        let tokens = (0..80)
            .map(|i| TokenMeta {
                address: AddressBytes::from(test_synth_addr(i + 1)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let mut pairs = vec![[src, hub], [hub, dst], [hub, mid], [mid, dst], [hub, other]];
        pairs.extend((5..80).map(|i| [hub, TokenId(i)]));
        let slices: Vec<_> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let locators = (0..80)
            .map(|row_index| PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index,
            })
            .collect();
        let csr = PoolGraphCsr::build(80, &slices, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x44),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        for i in 0..80 {
            snap.uni_v2.pool_ids.push(PoolId(i));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(200 + i)));
            snap.uni_v2
                .reserve0
                .push(if i == 3 { 0 } else { 1_000_000_000_000_000_000 });
            snap.uni_v2.reserve1.push(1_000_000_000_000_000_000);
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(95_000);
        }
        snap.validate_invariants().unwrap();
        let graph = GraphRoutingIndex::build(&snap);
        let degree = graph.sorted_edges_for(hub).len();
        assert!(graph.excludes_hub_continuation(&snap, src, hub, other, degree));
        assert!(!graph.excludes_hub_continuation(&snap, src, hub, dst, degree));
        assert_eq!(graph.base_score_of(PoolId(3)), 0);
        let eligible = (0..80).collect();
        let mut scratch = RoutingScratchpad::new();
        // Supply a live score for the initially empty pool. The previous eager
        // destination index omitted it, but lazy overlay lookup must find it.
        let mut extract = |target, max_hops| {
            extract_candidate_subgraph_with_graph(
                SnapshotView::base(&snap),
                Some(&graph),
                &[(PoolId(3), graph.base_score_of(PoolId(2)))],
                &eligible,
                PathFamilies::Mixed,
                PathQuery {
                    src,
                    dst: target,
                    max_hops,
                    screen: None,
                    depth: DepthMode::Hydrated,
                },
                &mut scratch,
                None,
                None,
                None,
            )
            .unwrap()
        };
        assert_eq!(extract(other, 3), extract(other, 2));
        let paths = extract(dst, 3).paths;
        assert!(
            paths
                .iter()
                .any(|path| path.hops.iter().map(|hop| hop.pool_id).eq([
                    PoolId(0),
                    PoolId(2),
                    PoolId(3)
                ]))
        );
    }

    fn test_base_venues(limit: usize) -> Vec<(PoolKindTag, hpm_pool_state::PoolVenueMeta)> {
        use hpm_protocols::amm_registry::{
            AMM_VENUES, gas_profile_for_wire_abi, is_executable_descriptor,
        };
        let mut out = Vec::new();
        for v in AMM_VENUES {
            if v.chain == Chain::Base && is_executable_descriptor(v) {
                let gp = gas_profile_for_wire_abi(v.wire_abi);
                out.push((
                    v.pool_kind,
                    hpm_pool_state::PoolVenueMeta {
                        protocol_id: v.protocol_id,
                        version: v.version,
                        wire_abi: v.wire_abi,
                        venue_anchor: AddressBytes::from(v.factory_or_vault),
                        base_gas_units: gp.base_gas_units,
                        per_step_gas_units: gp.per_step_gas_units,
                        singleton_group: v.singleton_group,
                    },
                ));
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    fn test_first_univ2_venue() -> hpm_pool_state::PoolVenueMeta {
        use hpm_protocols::amm_registry::{
            AMM_VENUES, gas_profile_for_wire_abi, is_executable_descriptor,
        };
        for v in AMM_VENUES {
            if v.chain == Chain::Base
                && v.pool_kind == PoolKindTag::UniV2
                && is_executable_descriptor(v)
            {
                let gp = gas_profile_for_wire_abi(v.wire_abi);
                return hpm_pool_state::PoolVenueMeta {
                    protocol_id: v.protocol_id,
                    version: v.version,
                    wire_abi: v.wire_abi,
                    venue_anchor: AddressBytes::from(v.factory_or_vault),
                    base_gas_units: gp.base_gas_units,
                    per_step_gas_units: gp.per_step_gas_units,
                    singleton_group: v.singleton_group,
                };
            }
        }
        test_base_venues(32)
            .into_iter()
            .find(|&(kind, _)| kind == PoolKindTag::UniV2)
            .expect("Base UniV2 executable venue must exist in AMM_VENUES")
            .1
    }

    #[test]
    fn lazy_hub_scan_finds_a_unique_bridge_beyond_the_non_hub_limit() {
        let (src, hub, dst, mid, other) =
            (TokenId(0), TokenId(1), TokenId(2), TokenId(3), TokenId(4));
        let tokens = (0..320)
            .map(|i| TokenMeta {
                address: AddressBytes::from(test_synth_addr(i + 1)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let mut pairs = vec![[src, hub], [mid, dst], [mid, other], [TokenId(6), other]];
        pairs.extend((5..320).map(|i| [hub, TokenId(i)]));
        pairs.push([hub, mid]);
        let slices: Vec<_> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let locators = (0..320)
            .map(|row_index| PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index,
            })
            .collect();
        let csr = PoolGraphCsr::build(320, &slices, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x44),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        for i in 0..320 {
            snap.uni_v2.pool_ids.push(PoolId(i));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(500 + i)));
            snap.uni_v2.reserve0.push(1_000_000_000_000_000_000);
            snap.uni_v2.reserve1.push(1_000_000_000_000_000_000);
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(95_000);
        }
        snap.validate_invariants().unwrap();
        let graph = GraphRoutingIndex::build(&snap);
        let bridge = PoolId(319);
        assert_eq!(
            graph
                .sole_bridge_edge(&snap, src, hub, dst)
                .map(|e| e.pool_id),
            Some(bridge)
        );
        assert!(graph.sole_bridge_edge(&snap, src, hub, other).is_none());
        let eligible = (0..320).collect();
        let extract = |score| {
            extract_candidate_subgraph_with_graph(
                SnapshotView::base(&snap),
                Some(&graph),
                &[(bridge, score)],
                &eligible,
                PathFamilies::Mixed,
                PathQuery {
                    src,
                    dst,
                    max_hops: 3,
                    screen: None,
                    depth: DepthMode::Hydrated,
                },
                &mut RoutingScratchpad::new(),
                None,
                None,
                None,
            )
            .unwrap()
        };
        let sub = extract(graph.base_score_of(bridge));
        assert_eq!(sub.pools_scanned, 3);
        assert_eq!(sub.pools.as_slice(), &[PoolId(0), PoolId(1), bridge]);
        assert!(extract(0).paths.is_empty());
    }

    /// Reference unindexed brute-force executable-venue filter matching pre-optimization semantics.
    fn brute_force_retain_executable_venues(snapshot: &PoolSnapshot, eligible: &mut RoaringBitmap) {
        use hpm_protocols::amm_registry::{
            AMM_VENUES, factory_registry_for_protocol_wire_indexed, is_executable_descriptor,
            venue_by_factory_indexed,
        };
        let Ok(chain) = Chain::from_chain_id(snapshot.header.chain_id) else {
            eligible.clear();
            return;
        };
        if snapshot.venue_meta.is_empty() {
            eligible.clear();
            return;
        }
        let rejected: RoaringBitmap = eligible
            .iter()
            .filter(|&raw| {
                let pool = PoolId(raw);
                let Some(loc) = snapshot.csr.locator(pool) else {
                    return true;
                };
                let Some(meta) = snapshot.venue_meta(pool) else {
                    return true;
                };
                let anchor = meta.venue_anchor.to_address();
                if anchor.is_zero() || !loc.flags.contains(PoolFlags::VERIFIED_CODEHASH) {
                    return true;
                }
                let pool_tag = loc.protocol_tag;
                let matches_meta = |venue: &hpm_protocols::amm_registry::AmmVenueDescriptor| {
                    venue.protocol_id == meta.protocol_id
                        && venue.version == meta.version
                        && venue.wire_abi == meta.wire_abi
                        && venue.pool_kind == pool_tag
                        && is_executable_descriptor(venue)
                };
                let exact = match venue_by_factory_indexed(chain, anchor) {
                    None => false,
                    Some(venue) if matches_meta(venue) => true,
                    Some(_) => AMM_VENUES.iter().any(|venue| {
                        venue.chain == chain
                            && venue.factory_or_vault == anchor
                            && matches_meta(venue)
                    }),
                };
                !(exact
                    || factory_registry_for_protocol_wire_indexed(
                        chain,
                        meta.protocol_id,
                        meta.wire_abi,
                    )
                    .is_some())
            })
            .collect();
        core::ops::SubAssign::sub_assign(eligible, &rejected);
    }

    fn extract_unindexed_for_test(
        snapshot: &PoolSnapshot,
        eligible: &RoaringBitmap,
        src: TokenId,
        dst: TokenId,
        max_hops: u8,
        families: PathFamilies,
        screen: Option<DirectScreenContext>,
    ) -> CandidateSubgraph {
        let mut scratch = RoutingScratchpad::new();
        let mut pricer = screen.map(|_| ResolvedGasPricer::new(snapshot));
        extract_candidate_subgraph_with_graph(
            SnapshotView::base(snapshot),
            None,
            &[],
            eligible,
            families,
            PathQuery {
                src,
                dst,
                max_hops,
                screen,
                depth: DepthMode::Hydrated,
            },
            &mut scratch,
            pricer.as_mut(),
            None,
            None,
        )
        .unwrap()
    }

    fn best_subgraph_net_out(
        snapshot: &PoolSnapshot,
        subgraph: &CandidateSubgraph,
        amount_in: U256,
        gas_ctx: GasContext,
    ) -> U256 {
        if subgraph.paths.is_empty() {
            return U256::ZERO;
        }
        let clock = crate::types::SolveClock::default();
        let gate = crate::gas::BudgetGate::new(crate::types::SolveBudget::DETERMINISTIC, &clock);
        let path_refs: SmallVec<[&CandidatePath; MAX_CANDIDATE_PATHS]> =
            subgraph.paths.iter().collect();
        let mut seeds: SmallVec<[crate::convex::ContinuousSplitCandidate; 2]> = SmallVec::new();
        if subgraph.paths.len() >= 2
            && let Ok(fast) =
                crate::convex::solve_fast_convex_split(snapshot, &path_refs, amount_in)
        {
            seeds.push(fast);
        }
        let Ok(out) = crate::gas::select_active_sets_with_fixed_gas(
            snapshot,
            Chain::Base,
            subgraph,
            &seeds,
            amount_in,
            4,
            50,
            3,
            gas_ctx,
            &gate,
        ) else {
            return U256::ZERO;
        };
        out.ranked_candidates
            .first()
            .map_or(U256::ZERO, |c| c.net_output_after_gas)
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies 8-venue, 32-venue, mixed non-exec, custom filter, and mutation parity"
    )]
    fn executable_venue_bitmap_matches_bruteforce_across_8_32_venues_and_custom_filters() {
        for num_venues in [8usize, 32usize] {
            let venues = test_base_venues(num_venues);
            assert_eq!(
                venues.len(),
                num_venues,
                "expected {num_venues} Base venues"
            );
            let num_pools = 640u32;
            let tokens = vec![
                TokenMeta {
                    address: AddressBytes::from(test_synth_addr(1)),
                    decimals: 18,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 3_000_000_000_000_000_000_000,
                },
                TokenMeta {
                    address: AddressBytes::from(test_synth_addr(2)),
                    decimals: 6,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 1_000_000_000_000_000_000,
                },
            ];
            let pair = [TokenId(0), TokenId(1)];
            let pair_slices: Vec<&[TokenId]> =
                vec![pair.as_slice(); usize::try_from(num_pools).unwrap()];
            let mut locators = Vec::with_capacity(usize::try_from(num_pools).unwrap());
            let mut venue_metas = Vec::with_capacity(usize::try_from(num_pools).unwrap());

            for p in 0..num_pools {
                let idx = usize::try_from(p)
                    .unwrap()
                    .checked_rem(venues.len())
                    .unwrap_or(0);
                let &(kind, mut meta) = venues.get(idx).unwrap();
                let mut flags = PoolFlags::new(
                    PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
                );
                let mut loc_kind = kind;
                // Inject diverse non-executable cases: unverified codehash, zero anchor, unknown
                // factory, and pool_kind mismatch.
                match p.checked_rem(11).unwrap_or(0) {
                    1 => {
                        flags = PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::HOOK_SAFE);
                    }
                    2 => {
                        meta.venue_anchor = AddressBytes::from(Address::ZERO);
                    }
                    3 => {
                        meta.venue_anchor =
                            AddressBytes::from(test_synth_addr(999_000u32.saturating_add(p)));
                        meta.protocol_id = ProtocolId::RamsesV1;
                    }
                    4 => {
                        loc_kind = if kind == PoolKindTag::Pendle {
                            PoolKindTag::UniV2
                        } else {
                            PoolKindTag::Pendle
                        };
                    }
                    _ => {}
                }
                locators.push(PoolLocator {
                    protocol_tag: loc_kind,
                    flags,
                    row_index: p,
                });
                venue_metas.push(meta);
            }

            let csr = PoolGraphCsr::build(2, &pair_slices, locators).unwrap();
            let mut bitmaps = PoolBitmaps::from_csr(&csr);
            bitmaps.liquid_tier_pools.insert_range(0..num_pools);
            let block = BlockRef {
                chain: Chain::Base,
                number: 100,
                hash: B256::repeat_byte(u8::try_from(num_venues).unwrap()),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1_795_000_000,
            };
            let mut snap = PoolSnapshot::new(
                PoolSnapshotHeader::from_block_ref(block),
                tokens,
                csr,
                bitmaps,
            );
            snap.set_venue_meta(venue_metas).unwrap();

            let index = RoutingIndex::build(&snap);
            let mut scratch = RoutingScratchpad::new();

            // Custom allowlist covering every even pool + custom protocol_id exclusion masks.
            let mut allow_even = RoaringBitmap::new();
            for p in (0..num_pools).step_by(2) {
                allow_even.insert(p);
            }
            let first_proto = venues.first().unwrap().1.protocol_id;
            let last_proto = venues.last().unwrap().1.protocol_id;
            let exclude_two = ProtocolIdMask::from_protocol(first_proto).with(last_proto);

            let filter_cases = [
                (
                    ProtocolMask::NONE,
                    ProtocolIdMask::NONE,
                    SubgraphFilterFlags::DEFAULT_ROUTING,
                    None,
                ),
                (
                    ProtocolMask::from_bits(PoolKindTag::UniV2.mask_bit()),
                    ProtocolIdMask::NONE,
                    SubgraphFilterFlags::DEFAULT_ROUTING,
                    None,
                ),
                (
                    ProtocolMask::NONE,
                    exclude_two,
                    SubgraphFilterFlags::DEFAULT_ROUTING,
                    None,
                ),
                (
                    ProtocolMask::NONE,
                    exclude_two,
                    SubgraphFilterFlags::new(SubgraphFilterFlags::REQUIRE_LIQUID_TIER),
                    Some(&allow_even),
                ),
            ];

            for (excl_proto, excl_ids, flags, allow) in filter_cases {
                let mut expected =
                    filter_eligible_pools_for_request(&snap, excl_proto, excl_ids, flags, allow);
                let mut via_standalone = expected.clone();
                let mut via_index =
                    index.filter_eligible_pools(&snap, excl_proto, excl_ids, flags, allow);
                let mut via_scratch = scratch
                    .filter_eligible_pools_for_request(&snap, excl_proto, excl_ids, flags, allow);

                assert_eq!(
                    via_index, expected,
                    "indexed exclude_protocol_ids mismatch for {num_venues} venues"
                );
                assert_eq!(
                    via_scratch, expected,
                    "scratch exclude_protocol_ids mismatch for {num_venues} venues"
                );

                brute_force_retain_executable_venues(&snap, &mut expected);
                retain_executable_venues(&snap, &mut via_standalone);
                index.retain_executable_venues(&mut via_index);
                scratch.retain_executable_venues(&snap, &mut via_scratch);

                assert_eq!(
                    via_standalone, expected,
                    "standalone retain_executable_venues mismatch ({num_venues} venues)"
                );
                assert_eq!(
                    via_index, expected,
                    "RoutingIndex retain_executable_venues mismatch ({num_venues} venues)"
                );
                assert_eq!(
                    via_scratch, expected,
                    "RoutingScratchpad retain_executable_venues mismatch ({num_venues} venues)"
                );
                // The hydration probe must also respect the final intersection
                // of executable venues, flags, allowlist and both exclusions.
                let candidates = scratch.route_page_candidates(&snap, &via_scratch);
                let missing = |&id: &u32| snap.needs_route_pages(PoolId(id));
                assert!(
                    candidates
                        .iter()
                        .filter(missing)
                        .eq(expected.iter().filter(missing))
                );
            }

            // In-place mutation of venue_meta on pool 0 must invalidate scratch's cached bitmap!
            let mut mutated_snap = snap;
            let mut broken = *mutated_snap.venue_meta.first().unwrap();
            broken.venue_anchor = AddressBytes::from(Address::ZERO);
            mutated_snap.set_pool_venue_meta(PoolId(0), broken).unwrap();
            let mut expected_mut = filter_eligible_pools(
                &mutated_snap,
                ProtocolMask::NONE,
                SubgraphFilterFlags::DEFAULT_ROUTING,
                None,
            );
            let mut actual_mut = expected_mut.clone();
            brute_force_retain_executable_venues(&mutated_snap, &mut expected_mut);
            scratch.retain_executable_venues(&mutated_snap, &mut actual_mut);
            assert_eq!(
                actual_mut, expected_mut,
                "in-place venue_meta mutation must invalidate cached executable_venue_pools"
            );
            assert!(!actual_mut.contains(0), "mutated pool 0 must be excluded");
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "10k and 50k dust-flooded hub differential benchmark and hidden executable route test"
    )]
    fn dust_flooded_10k_and_50k_hubs_preserve_optimal_route_and_never_miss_executable_route() {
        let v_univ2 = test_first_univ2_venue();
        let non_exec_meta = hpm_pool_state::PoolVenueMeta {
            venue_anchor: AddressBytes::from(Address::ZERO),
            ..v_univ2
        };

        for num_pools in [10_000u32, 50_000u32] {
            let num_tokens = 1_024u32;
            let tokens: Vec<TokenMeta> = (0..num_tokens)
                .map(|i| {
                    let (decimals, price_hint, custody, addr) = match i {
                        0 => (
                            18u8,
                            3_000_000_000_000_000_000_000u128,
                            CustodyKind::FungibleErc20,
                            test_synth_addr(1),
                        ),
                        1 | 2 => (
                            6u8,
                            1_000_000_000_000_000_000u128,
                            CustodyKind::FungibleErc20,
                            test_synth_addr(i.saturating_add(1)),
                        ),
                        3 => (
                            8u8,
                            90_000_000_000_000_000_000_000u128,
                            CustodyKind::FungibleErc20,
                            test_synth_addr(4),
                        ),
                        4 => (
                            18u8,
                            3_000_000_000_000_000_000_000u128,
                            CustodyKind::Native,
                            Address::ZERO,
                        ),
                        _ => (
                            18u8,
                            1_000_000_000_000_000_000u128,
                            CustodyKind::FungibleErc20,
                            test_synth_addr(i.saturating_add(1)),
                        ),
                    };
                    TokenMeta {
                        address: AddressBytes::from(addr),
                        decimals,
                        flags: TokenFlags::NONE,
                        custody_kind: custody,
                        base_price_hint_e18: price_hint,
                    }
                })
                .collect();

            let flags = PoolFlags::new(
                PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
            );
            let mut pairs: Vec<[TokenId; 2]> =
                Vec::with_capacity(usize::try_from(num_pools).unwrap());
            let mut locators: Vec<PoolLocator> =
                Vec::with_capacity(usize::try_from(num_pools).unwrap());
            let mut venue_metas: Vec<hpm_pool_state::PoolVenueMeta> =
                Vec::with_capacity(usize::try_from(num_pools).unwrap());

            let deep_start = num_pools.saturating_sub(3);
            for p in 0..deep_start {
                let hub = TokenId(p.checked_rem(4).unwrap_or(0));
                let tail = TokenId(
                    p.checked_rem(num_tokens.saturating_sub(5))
                        .unwrap_or(0)
                        .saturating_add(5),
                );
                pairs.push([hub, tail]);
                locators.push(PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: p,
                });
                // Make only the last 3 deep pools executable on 10k to also test hidden-route discovery!
                if num_pools == 10_000 {
                    venue_metas.push(non_exec_meta);
                } else {
                    venue_metas.push(v_univ2);
                }
            }
            // Place the 3 deep optimal pools at the VERY END of the 10k/50k CSR!
            // 1) WETH(0) -> USDT(2), 2) USDT(2) -> USDC(1), 3) WETH(0) -> USDC(1)
            for (offset, pair) in [
                [TokenId(0), TokenId(2)],
                [TokenId(2), TokenId(1)],
                [TokenId(0), TokenId(1)],
            ]
            .into_iter()
            .enumerate()
            {
                let row = deep_start.saturating_add(u32::try_from(offset).unwrap());
                pairs.push(pair);
                locators.push(PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: row,
                });
                venue_metas.push(v_univ2);
            }

            let pair_slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
            let csr = PoolGraphCsr::build(num_tokens, &pair_slices, locators).unwrap();
            let mut bitmaps = PoolBitmaps::from_csr(&csr);
            bitmaps.liquid_tier_pools.insert_range(0..num_pools);
            // Flood touching_hubs across ALL 10k/50k pools (the exact bug condition!).
            bitmaps.touching_hubs.insert_range(0..num_pools);

            let block = BlockRef {
                chain: Chain::Base,
                number: 200,
                hash: B256::repeat_byte(0x55),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1_795_000_000,
            };
            let mut snap = PoolSnapshot::new(
                PoolSnapshotHeader::from_block_ref(block),
                tokens,
                csr,
                bitmaps,
            );
            snap.set_venue_meta(venue_metas).unwrap();

            let weth_1e18 = 1_000_000_000_000_000_000u128;
            let usdc_1e6 = 1_000_000u128;
            for p in 0..deep_start {
                snap.uni_v2.pool_ids.push(PoolId(p));
                snap.uni_v2
                    .addresses
                    .push(AddressBytes::from(test_synth_addr(
                        100_000u32.saturating_add(p),
                    )));
                let dust = 10u128.saturating_add(u128::from(p.checked_rem(50).unwrap_or(0)));
                let [h, _] = *pairs.get(usize::try_from(p).unwrap()).unwrap();
                let r0 = match h.0 {
                    0 => dust.saturating_mul(weth_1e18.checked_div(3_000).unwrap_or(1)),
                    1 | 2 => dust.saturating_mul(usdc_1e6),
                    _ => dust.saturating_mul(1_000),
                };
                snap.uni_v2.reserve0.push(r0.max(1));
                snap.uni_v2.reserve1.push(dust.saturating_mul(weth_1e18));
                snap.uni_v2.fee_bps.push(30);
                snap.uni_v2.gas_overhead.push(95_000);
            }
            // Deep WETH/USDT (800 WETH / 2.4M USDT, 10 bps)
            snap.uni_v2.pool_ids.push(PoolId(deep_start));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(500_000)));
            snap.uni_v2.reserve0.push(800u128.saturating_mul(weth_1e18));
            snap.uni_v2
                .reserve1
                .push(2_400_000u128.saturating_mul(usdc_1e6));
            snap.uni_v2.fee_bps.push(10);
            snap.uni_v2.gas_overhead.push(95_000);

            // Deep USDT/USDC (5M / 5M, 5 bps)
            snap.uni_v2
                .pool_ids
                .push(PoolId(deep_start.saturating_add(1)));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(500_001)));
            snap.uni_v2
                .reserve0
                .push(5_000_000u128.saturating_mul(usdc_1e6));
            snap.uni_v2
                .reserve1
                .push(5_000_000u128.saturating_mul(usdc_1e6));
            snap.uni_v2.fee_bps.push(5);
            snap.uni_v2.gas_overhead.push(95_000);

            // Deep WETH/USDC (500 WETH / 1.5M USDC, 30 bps)
            snap.uni_v2
                .pool_ids
                .push(PoolId(deep_start.saturating_add(2)));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(500_002)));
            snap.uni_v2.reserve0.push(500u128.saturating_mul(weth_1e18));
            snap.uni_v2
                .reserve1
                .push(1_500_000u128.saturating_mul(usdc_1e6));
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(95_000);

            let weth_asset = hpm_domain::AssetId::erc20(Chain::Base, test_synth_addr(1));
            let usdc_asset = hpm_domain::AssetId::erc20(Chain::Base, test_synth_addr(2));
            let trade_in = U256::from(50u128.saturating_mul(weth_1e18));
            let gas_ctx = GasContext::new(50_000_000, None, usdc_asset, TokenId(1));
            let screen = DirectScreenContext {
                amount_in: trade_in,
                gas: gas_ctx,
            };

            let mut scratch = RoutingScratchpad::new();
            for req_exec in [false, true] {
                let mut elig = scratch.filter_eligible_pools_for_request(
                    &snap,
                    ProtocolMask::NONE,
                    ProtocolIdMask::NONE,
                    SubgraphFilterFlags::DEFAULT_ROUTING,
                    None,
                );
                if req_exec {
                    scratch.retain_executable_venues(&snap, &mut elig);
                }

                let indexed_sub = extract_candidate_subgraph_for_trade(
                    &snap,
                    &elig,
                    TokenId(0),
                    TokenId(1),
                    3,
                    PathFamilies::Mixed,
                    Some(screen),
                    &mut scratch,
                )
                .unwrap();

                assert!(
                    indexed_sub.pools.contains(&PoolId(deep_start)),
                    "deep hub pool must be discovered on {num_pools} dust-flooded snapshot (req_exec={req_exec})"
                );
                assert!(
                    indexed_sub
                        .pools
                        .contains(&PoolId(deep_start.saturating_add(2))),
                    "deep direct pool must be discovered on {num_pools} dust-flooded snapshot (req_exec={req_exec})"
                );
                assert!(
                    indexed_sub.pools_scanned < 2_000,
                    "indexed scan must stay O(K) on {num_pools}-pool hub, scanned={}",
                    indexed_sub.pools_scanned
                );

                let unindexed_sub = extract_unindexed_for_test(
                    &snap,
                    &elig,
                    TokenId(0),
                    TokenId(1),
                    3,
                    PathFamilies::Mixed,
                    Some(screen),
                );
                let indexed_net = best_subgraph_net_out(&snap, &indexed_sub, trade_in, gas_ctx);
                let unindexed_net = best_subgraph_net_out(&snap, &unindexed_sub, trade_in, gas_ctx);
                assert!(
                    indexed_net >= unindexed_net,
                    "indexed route regressed on {num_pools} dust-flooded hub (req_exec={req_exec}): {indexed_net} < {unindexed_net}"
                );

                // Also verify end-to-end ConvexRouter::route succeeds and beats or matches unindexed.
                let mut req = crate::types::RouteRequest::single_swap(
                    block,
                    crate::types::TokenDemand::simple(weth_asset, usdc_asset, trade_in, U256::ZERO),
                    usdc_asset,
                    50_000_000,
                );
                req.budget = crate::types::SolveBudget::DETERMINISTIC;
                let mut router = crate::ConvexRouter::new();
                router.set_require_executable_venue(req_exec);
                let plan_res = router.route(&snap, &req).unwrap();
                assert!(
                    plan_res.best.net_output_after_gas >= unindexed_net,
                    "e2e route regressed on {num_pools} pools (req_exec={req_exec})"
                );
            }
        }
    }

    #[test]
    fn prefer_hubs_hub_to_hub_priority_beats_equal_depth_tail_flood() {
        // WETH (0) and USDT (2) and USDC (1) are high-degree hubs (> 64 pools each).
        // NO direct WETH-USDC pool exists!
        // WETH has 199 equal-depth dead-end tail pools BEFORE the single WETH-USDT hub-to-hub pool.
        // Without hub-to-hub partitioning, those 199 equal-depth tail pools crowd out WETH-USDT!
        let num_tokens = 250u32;
        let tokens: Vec<TokenMeta> = (0..num_tokens)
            .map(|i| TokenMeta {
                address: AddressBytes::from(test_synth_addr(i.saturating_add(1))),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let mut pairs: Vec<[TokenId; 2]> = Vec::new();
        let mut locators: Vec<PoolLocator> = Vec::new();
        let mut push_pair = |a: TokenId, b: TokenId| {
            let row = u32::try_from(pairs.len()).unwrap();
            pairs.push([a, b]);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: row,
            });
            PoolId(row)
        };

        // 199 dead-end tail pools on WETH(0), 70 on USDC(1), 70 on USDT(2) so all 3 are hubs (>64).
        for t in 3u32..202u32 {
            let _ = push_pair(TokenId(0), TokenId(t));
        }
        for t in 175u32..245u32 {
            let _ = push_pair(TokenId(1), TokenId(t));
        }
        for t in 175u32..245u32 {
            let _ = push_pair(TokenId(2), TokenId(t));
        }
        // Hub-to-hub bridge placed AFTER all 199 WETH dead-end pools!
        let weth_usdt = push_pair(TokenId(0), TokenId(2));
        let usdt_usdc = push_pair(TokenId(2), TokenId(1));

        let num_pools = u32::try_from(pairs.len()).unwrap();
        let pair_slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let csr = PoolGraphCsr::build(num_tokens, &pair_slices, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..num_pools);
        bitmaps.touching_hubs.insert_range(0..num_pools);

        let block = BlockRef {
            chain: Chain::Base,
            number: 300,
            hash: B256::repeat_byte(0x66),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        };
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );
        let wad = 1_000_000_000_000_000_000u128;
        for p in 0..num_pools {
            snap.uni_v2.pool_ids.push(PoolId(p));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(
                    20_000u32.saturating_add(p),
                )));
            let is_bridge = PoolId(p) == weth_usdt || PoolId(p) == usdt_usdc;
            let res = 100_000u128.saturating_mul(wad);
            snap.uni_v2.reserve0.push(res);
            snap.uni_v2.reserve1.push(res);
            snap.uni_v2.fee_bps.push(if is_bridge { 5 } else { 30 });
            snap.uni_v2.gas_overhead.push(95_000);
        }

        let eligible = filter_eligible_pools(
            &snap,
            ProtocolMask::NONE,
            SubgraphFilterFlags::DEFAULT_ROUTING,
            None,
        );
        let mut scratch = RoutingScratchpad::new();
        let sub = extract_candidate_subgraph(
            &snap,
            &eligible,
            TokenId(0),
            TokenId(1),
            2,
            PathFamilies::Mixed,
            &mut scratch,
        )
        .unwrap();

        assert!(
            sub.pools.contains(&weth_usdt) && sub.pools.contains(&usdt_usdc),
            "hub-to-hub bridge WETH->USDT->USDC must beat 199 equal-depth dead-end tail pools: {:?}",
            sub.pools
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "500 parallel direct pools parity + rank-500 rate promotion + split optimality test"
    )]
    fn five_hundred_parallel_direct_pools_preserves_depth_splits_and_best_rate_candidate() {
        let v_univ2 = test_first_univ2_venue();
        let num_tokens = 128u32;
        let num_pools = 1_500u32;
        let tokens: Vec<TokenMeta> = (0..num_tokens)
            .map(|i| {
                let is_native = i == 2;
                TokenMeta {
                    address: AddressBytes::from(if is_native {
                        Address::ZERO
                    } else {
                        test_synth_addr(i.saturating_add(1))
                    }),
                    decimals: 18,
                    flags: TokenFlags::NONE,
                    custody_kind: if is_native {
                        CustodyKind::Native
                    } else {
                        CustodyKind::FungibleErc20
                    },
                    base_price_hint_e18: if is_native {
                        3_000_000_000_000_000_000_000
                    } else {
                        1_000_000_000_000_000_000
                    },
                }
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let mut pairs: Vec<[TokenId; 2]> = Vec::with_capacity(usize::try_from(num_pools).unwrap());
        let mut locators: Vec<PoolLocator> =
            Vec::with_capacity(usize::try_from(num_pools).unwrap());
        let mut venue_metas: Vec<hpm_pool_state::PoolVenueMeta> =
            Vec::with_capacity(usize::try_from(num_pools).unwrap());

        for p in 0..num_pools {
            let pair = if p < 500 {
                [TokenId(0), TokenId(1)]
            } else {
                let hub = TokenId(p.checked_rem(3).unwrap_or(0));
                let tail = TokenId(
                    p.checked_rem(num_tokens.saturating_sub(3))
                        .unwrap_or(0)
                        .saturating_add(3),
                );
                [hub, tail]
            };
            pairs.push(pair);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: p,
            });
            venue_metas.push(v_univ2);
        }

        let pair_slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let csr = PoolGraphCsr::build(num_tokens, &pair_slices, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..num_pools);
        bitmaps.touching_hubs.insert_range(0..num_pools);

        let block = BlockRef {
            chain: Chain::Base,
            number: 400,
            hash: B256::repeat_byte(0x77),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        };
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );
        snap.set_venue_meta(venue_metas).unwrap();

        let wad = 1_000_000_000_000_000_000u128;
        for p in 0..num_pools {
            snap.uni_v2.pool_ids.push(PoolId(p));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(
                    30_000u32.saturating_add(p),
                )));
            if p == 499 {
                // Rank-500 shallow direct pool with 0 bps fee and 1.5x superior small-trade rate!
                snap.uni_v2.reserve0.push(100u128.saturating_mul(wad));
                snap.uni_v2.reserve1.push(150u128.saturating_mul(wad));
                snap.uni_v2.fee_bps.push(0);
            } else if p < 500 {
                let depth = 500_000u128
                    .saturating_sub(u128::from(p).saturating_mul(500))
                    .saturating_mul(wad);
                snap.uni_v2.reserve0.push(depth);
                snap.uni_v2.reserve1.push(depth);
                snap.uni_v2.fee_bps.push(
                    u16::try_from(15u32.saturating_add(p.checked_rem(30).unwrap_or(0))).unwrap(),
                );
            } else {
                let depth = 10_000u128.saturating_mul(wad);
                snap.uni_v2.reserve0.push(depth);
                snap.uni_v2.reserve1.push(depth);
                snap.uni_v2.fee_bps.push(30);
            }
            snap.uni_v2.gas_overhead.push(95_000);
        }

        let usdc_asset = hpm_domain::AssetId::erc20(Chain::Base, test_synth_addr(2));
        let gas_ctx = GasContext::new(10_000_000, None, usdc_asset, TokenId(1));

        let mut scratch = RoutingScratchpad::new();
        let mut elig = scratch.filter_eligible_pools_for_request(
            &snap,
            ProtocolMask::NONE,
            ProtocolIdMask::NONE,
            SubgraphFilterFlags::DEFAULT_ROUTING,
            None,
        );
        scratch.retain_executable_venues(&snap, &mut elig);

        // 1. Small trade: rank-500 0-fee pool PoolId(499) must still be promoted by rate screen!
        let small_in = U256::from(1u128.saturating_mul(wad));
        let small_screen = DirectScreenContext {
            amount_in: small_in,
            gas: gas_ctx,
        };
        let sub_small = extract_candidate_subgraph_for_trade(
            &snap,
            &elig,
            TokenId(0),
            TokenId(1),
            3,
            PathFamilies::Mixed,
            Some(small_screen),
            &mut scratch,
        )
        .unwrap();
        assert!(
            sub_small.pools.contains(&PoolId(499)),
            "rank-500 0-fee high-rate direct pool must survive 500-parallel-pool Stage-1 pruning"
        );

        // 2. Large split trade: indexed output must be >= unindexed BEFORE!
        let large_in = U256::from(100_000u128.saturating_mul(wad));
        let large_screen = DirectScreenContext {
            amount_in: large_in,
            gas: gas_ctx,
        };
        let indexed_large = extract_candidate_subgraph_for_trade(
            &snap,
            &elig,
            TokenId(0),
            TokenId(1),
            3,
            PathFamilies::Mixed,
            Some(large_screen),
            &mut scratch,
        )
        .unwrap();
        let unindexed_large = extract_unindexed_for_test(
            &snap,
            &elig,
            TokenId(0),
            TokenId(1),
            3,
            PathFamilies::Mixed,
            Some(large_screen),
        );
        let idx_net = best_subgraph_net_out(&snap, &indexed_large, large_in, gas_ctx);
        let unidx_net = best_subgraph_net_out(&snap, &unindexed_large, large_in, gas_ctx);
        assert!(
            idx_net >= unidx_net,
            "500 parallel direct pools indexed output regressed: {idx_net} < {unidx_net}"
        );
    }

    fn shared_intermediate_snapshot() -> PoolSnapshot {
        let (src, mid, dst) = (TokenId(0), TokenId(1), TokenId(2));
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pairs = [
            [src, mid],
            [mid, src],
            [src, mid],
            [mid, dst],
            [dst, mid],
            [mid, dst],
        ];
        let locators = (0..6)
            .map(|row_index| PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                row_index,
                flags,
            })
            .collect();
        let rows = pairs.each_ref().map(<[TokenId; 2]>::as_slice);
        let csr = PoolGraphCsr::build(3, &rows, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.touching_hubs.insert(0);
        let block = BlockRef {
            chain: Chain::Base,
            number: 500,
            hash: B256::repeat_byte(0x88),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        };
        let tokens = (1..=3)
            .map(|i| TokenMeta {
                address: AddressBytes::from(test_synth_addr(i)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let mut snapshot = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );
        for id in 0u32..6 {
            let amount = match id {
                2 => 0,
                0 | 1 => 100_000_000_000_000_000_000,
                _ => 200_000_000_000_000_000_000,
            };
            snapshot.uni_v2.pool_ids.push(PoolId(id));
            snapshot
                .uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(id.saturating_add(10))));
            snapshot.uni_v2.reserve0.push(amount);
            snapshot.uni_v2.reserve1.push(amount);
            snapshot.uni_v2.fee_bps.push(30);
            snapshot.uni_v2.gas_overhead.push(95_000);
        }
        snapshot
    }

    #[test]
    fn competing_intermediaries_match_the_indexed_walk() {
        let (src, dst, a, b) = (TokenId(0), TokenId(2), TokenId(1), TokenId(3));
        let mut snap = shared_intermediate_snapshot();
        snap.tokens.push(TokenMeta {
            address: AddressBytes::from(test_synth_addr(4)),
            ..*snap.tokens.first().unwrap()
        });
        // Competing direct, two-hop and three-hop paths. A second bridge
        // requires rate screening, unless excluded by the request.
        let pairs = [[src, dst], [a, src], [src, b], [a, dst], [b, a], [a, b]];
        let rows = pairs.each_ref().map(<[TokenId; 2]>::as_slice);
        snap.csr = PoolGraphCsr::build(4, &rows, snap.csr.pool_locator.clone()).unwrap();
        snap.bitmaps = PoolBitmaps::from_csr(&snap.csr);
        snap.bitmaps.touching_hubs.insert(2);
        snap.bitmaps.touching_hubs.insert(4);
        *snap.uni_v2.reserve0.get_mut(2).unwrap() = 100_000_000_000_000_000_000;
        *snap.uni_v2.reserve1.get_mut(2).unwrap() = 100_000_000_000_000_000_000;
        snap.validate_invariants().unwrap();
        let mut indexed = RoutingScratchpad::new();
        indexed.prebuild_index(&snap);
        let screen = DirectScreenContext {
            amount_in: U256::from(1_000_000_000_000_000_000u64),
            gas: GasContext::new(
                0,
                None,
                hpm_domain::AssetId::erc20(Chain::Base, test_synth_addr(3)),
                dst,
            ),
        };
        for end in [4, 5, 6] {
            let eligible = RoaringBitmap::from_iter(0..end);
            for context in [None, Some(screen)] {
                let extract = |scratch: &mut RoutingScratchpad| {
                    extract_candidate_subgraph_for_trade(
                        &snap,
                        &eligible,
                        src,
                        dst,
                        3,
                        PathFamilies::Mixed,
                        context,
                        scratch,
                    )
                    .unwrap()
                };
                let mut cold = RoutingScratchpad::new();
                let actual = extract(&mut cold);
                assert_eq!(actual, extract(&mut indexed));
                assert_eq!(cold.graph_index.is_some(), end == 6);
                if end == 5 {
                    assert_eq!(actual.paths.len(), 3);
                    assert_eq!(actual.pools_scanned, 6);
                }
            }
        }
    }

    #[test]
    fn shared_intermediate_preserves_parallel_paths_scores_and_scans() {
        let snapshot = shared_intermediate_snapshot();
        let (src, dst) = (TokenId(0), TokenId(2));
        let mut indexed = RoutingScratchpad::new();
        indexed.prebuild_index(&snapshot);
        let mut cold = RoutingScratchpad::new();
        let mut eligible = RoaringBitmap::new();
        eligible.insert_range(0..6);
        let screen = DirectScreenContext {
            amount_in: U256::from(1_000_000_000_000_000_000u64),
            gas: GasContext::new(
                0,
                None,
                hpm_domain::AssetId::erc20(Chain::Base, test_synth_addr(3)),
                dst,
            ),
        };
        // Pool 2 is drained. Also mask one of the exits for the screened trade.
        for (hops, context, paths, scanned) in [(2, None, 6, 5), (3, Some(screen), 4, 4)] {
            let extract = |scratch: &mut RoutingScratchpad| {
                extract_candidate_subgraph_for_trade(
                    &snapshot,
                    &eligible,
                    src,
                    dst,
                    hops,
                    PathFamilies::Mixed,
                    context,
                    scratch,
                )
                .unwrap()
            };
            let actual = extract(&mut cold);
            assert!(cold.graph_index.is_none());
            assert_eq!(actual, extract(&mut indexed));
            assert_eq!(actual.paths.len(), paths);
            assert_eq!(actual.pools_scanned, scanned);
            eligible.remove(3);
        }
    }

    #[test]
    fn shared_intermediate_respects_overrides_and_indexed_fallbacks() {
        let snapshot = shared_intermediate_snapshot();
        let (src, dst) = (TokenId(0), TokenId(2));
        let eligible = RoaringBitmap::from_iter(0..6);
        let extract = |hops, families, scratch: &mut RoutingScratchpad| {
            extract_candidate_subgraph(&snapshot, &eligible, src, dst, hops, families, scratch)
                .unwrap()
        };
        let mut indexed = RoutingScratchpad::new();
        let graph = indexed.ensure_graph_index(&snapshot);
        let mut worker = RoutingScratchpad::new();
        // A portfolio worker can have a shared graph and no local index.
        worker.set_shared_graph_overlay(&snapshot, graph, &[(PoolId(0), 0)]);
        let live = extract(3, PathFamilies::Mixed, &mut worker);
        assert_eq!(live.paths.len(), 3);
        assert!(!live.pools.contains(&PoolId(0)));

        for (hops, families) in [
            (1, PathFamilies::Mixed),
            (4, PathFamilies::Mixed),
            (2, PathFamilies::Single),
        ] {
            let mut cold = RoutingScratchpad::new();
            assert_eq!(
                extract(hops, families, &mut cold),
                extract(hops, families, &mut indexed)
            );
            assert!(cold.graph_index.is_some());
        }
        let mut cold = RoutingScratchpad::new();
        let _ = extract_hydration_subgraph(
            &snapshot,
            &eligible,
            src,
            dst,
            3,
            PathFamilies::Mixed,
            &mut cold,
        )
        .unwrap();
        assert!(cold.graph_index.is_some());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained shared overlay drain and boost regression fixture"
    )]
    fn shared_graph_overlay_reflects_live_post_swap_mutated_pool_scores() {
        let tokens: Vec<TokenMeta> = (0u32..3u32)
            .map(|i| TokenMeta {
                address: AddressBytes::from(test_synth_addr(i.saturating_add(1))),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let p0 = [TokenId(0), TokenId(1)];
        let p1 = [TokenId(0), TokenId(1)];
        let csr = PoolGraphCsr::build(
            3,
            &[p0.as_slice(), p1.as_slice()],
            vec![
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 1,
                },
            ],
        )
        .unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..2);
        let block = BlockRef {
            chain: Chain::Base,
            number: 500,
            hash: B256::repeat_byte(0x88),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        };
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );
        let wad = 1_000_000_000_000_000_000u128;
        // Pool 0 starts deep (1000), Pool 1 starts shallow (10).
        for (idx, res) in [(0u32, 1_000u128), (1u32, 10u128)] {
            snap.uni_v2.pool_ids.push(PoolId(idx));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(
                    40_000u32.saturating_add(idx),
                )));
            snap.uni_v2.reserve0.push(res.saturating_mul(wad));
            snap.uni_v2.reserve1.push(res.saturating_mul(wad));
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(95_000);
        }

        let mut scratch = RoutingScratchpad::new();
        let base_graph = scratch.ensure_graph_index(&snap);
        let mut working = snap.clone();
        // Simulate a prior trade draining Pool 0 to zero and enriching Pool 1!
        for slot in [
            working.uni_v2.reserve0.first_mut(),
            working.uni_v2.reserve1.first_mut(),
        ]
        .into_iter()
        .flatten()
        {
            *slot = 0;
        }
        for slot in [
            working.uni_v2.reserve0.get_mut(1),
            working.uni_v2.reserve1.get_mut(1),
        ]
        .into_iter()
        .flatten()
        {
            *slot = 50_000u128.saturating_mul(wad);
        }
        let mutated = [
            (PoolId(0), normalized_pool_score(&working, PoolId(0))),
            (PoolId(1), normalized_pool_score(&working, PoolId(1))),
        ];
        scratch.set_shared_graph_overlay(&working, base_graph, &mutated);

        let eligible = filter_eligible_pools(
            &working,
            ProtocolMask::NONE,
            SubgraphFilterFlags::DEFAULT_ROUTING,
            None,
        );
        let sub = extract_candidate_subgraph(
            &working,
            &eligible,
            TokenId(0),
            TokenId(1),
            1,
            PathFamilies::Mixed,
            &mut scratch,
        )
        .unwrap();
        scratch.clear_shared_graph_overlay();

        assert_eq!(
            sub.pools.as_slice(),
            &[PoolId(1)],
            "drained PoolId(0) must be excluded and boosted PoolId(1) selected under shared overlay"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "deterministic seeded randomized differential suite comparing indexed vs unindexed Stage-1"
    )]
    fn randomized_differential_indexed_vs_unindexed_zero_route_regression() {
        let v_univ2 = test_first_univ2_venue();
        let wad = 1_000_000_000_000_000_000u128;
        let mut seed = 0x5EED_1044_CAFE_BABEu64;
        let mut next_u64 = || -> u64 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            seed
        };

        for trial in 0u32..32u32 {
            let num_tokens = 96u32;
            let num_pools = 360u32;
            let tokens: Vec<TokenMeta> = (0..num_tokens)
                .map(|i| {
                    let is_native = i == num_tokens.saturating_sub(1);
                    TokenMeta {
                        address: AddressBytes::from(if is_native {
                            Address::ZERO
                        } else {
                            test_synth_addr(i.saturating_add(1))
                        }),
                        decimals: 18,
                        flags: TokenFlags::NONE,
                        custody_kind: if is_native {
                            CustodyKind::Native
                        } else {
                            CustodyKind::FungibleErc20
                        },
                        base_price_hint_e18: if is_native {
                            3_000_000_000_000_000_000_000
                        } else {
                            1_000_000_000_000_000_000
                        },
                    }
                })
                .collect();
            let flags = PoolFlags::new(
                PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
            );
            let mut pairs: Vec<[TokenId; 2]> =
                Vec::with_capacity(usize::try_from(num_pools).unwrap());
            let mut locators: Vec<PoolLocator> =
                Vec::with_capacity(usize::try_from(num_pools).unwrap());
            let mut venue_metas: Vec<hpm_pool_state::PoolVenueMeta> =
                Vec::with_capacity(usize::try_from(num_pools).unwrap());
            let mut reserves: Vec<(u128, u128, u16)> =
                Vec::with_capacity(usize::try_from(num_pools).unwrap());

            for p in 0..num_pools {
                let r = next_u64();
                let t0 = u32::try_from(r.checked_rem(4).unwrap_or(0)).unwrap();
                let t1 = if p < 24 {
                    // Hub-to-hub edges among tokens 0..4
                    t0.saturating_add(1)
                        .saturating_add(
                            u32::try_from((r >> 8).checked_rem(3).unwrap_or(0)).unwrap(),
                        )
                        .checked_rem(4)
                        .unwrap_or(1)
                } else {
                    // Hub-to-tail edges (keep last token as native gas oracle)
                    u32::try_from(
                        (r >> 16)
                            .checked_rem(u64::from(num_tokens.saturating_sub(5)))
                            .unwrap_or(0),
                    )
                    .unwrap()
                    .saturating_add(4)
                };
                pairs.push([TokenId(t0), TokenId(t1)]);
                locators.push(PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: p,
                });
                // 85% executable, 15% non-executable
                if (r >> 32).checked_rem(20).unwrap_or(0) < 3 {
                    venue_metas.push(hpm_pool_state::PoolVenueMeta {
                        venue_anchor: AddressBytes::from(Address::ZERO),
                        ..v_univ2
                    });
                } else {
                    venue_metas.push(v_univ2);
                }
                let scale = match (r >> 40).checked_rem(5).unwrap_or(0) {
                    0 => 50u128,
                    1 => 500u128,
                    2 => 5_000u128,
                    3 => 50_000u128,
                    _ => 250_000u128,
                };
                // Distinct depth per pool at equilibrium price with varied fees (5..100 bps)
                // so depth ranking is strict rather than an arbitrary ID tie-break over
                // artificial 3-hop arbitrage skew.
                let fine =
                    1_000u128.saturating_add(u128::from((r >> 48).checked_rem(500).unwrap_or(0)));
                let depth = scale
                    .saturating_mul(fine)
                    .checked_div(1_000)
                    .unwrap_or(scale)
                    .saturating_mul(wad);
                let fee =
                    u16::try_from(5u64.saturating_add((r >> 56).checked_rem(95).unwrap_or(0)))
                        .unwrap();
                reserves.push((depth, depth, fee));
            }

            let pair_slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
            let csr = PoolGraphCsr::build(num_tokens, &pair_slices, locators).unwrap();
            let mut bitmaps = PoolBitmaps::from_csr(&csr);
            bitmaps.liquid_tier_pools.insert_range(0..num_pools);
            bitmaps.touching_hubs.insert_range(0..num_pools);
            let block = BlockRef {
                chain: Chain::Base,
                number: 600u64.saturating_add(u64::from(trial)),
                hash: B256::repeat_byte(u8::try_from(trial.saturating_add(1)).unwrap()),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1_795_000_000,
            };
            let mut snap = PoolSnapshot::new(
                PoolSnapshotHeader::from_block_ref(block),
                tokens,
                csr,
                bitmaps,
            );
            snap.set_venue_meta(venue_metas).unwrap();
            for (idx, (r0, r1, fee)) in reserves.into_iter().enumerate() {
                let p = u32::try_from(idx).unwrap();
                snap.uni_v2.pool_ids.push(PoolId(p));
                snap.uni_v2
                    .addresses
                    .push(AddressBytes::from(test_synth_addr(
                        50_000u32.saturating_add(p),
                    )));
                snap.uni_v2.reserve0.push(r0);
                snap.uni_v2.reserve1.push(r1);
                snap.uni_v2.fee_bps.push(fee);
                snap.uni_v2.gas_overhead.push(95_000);
            }

            let (src, dst) = if trial.checked_rem(2).unwrap_or(0) == 0 {
                (TokenId(0), TokenId(1))
            } else {
                (TokenId(4), TokenId(5))
            };
            let dst_asset =
                hpm_domain::AssetId::erc20(Chain::Base, test_synth_addr(dst.0.saturating_add(1)));
            let trade_in = U256::from(200u128.saturating_mul(wad));
            let gas_ctx = GasContext::new(50_000_000, None, dst_asset, dst);
            let screen = DirectScreenContext {
                amount_in: trade_in,
                gas: gas_ctx,
            };

            let mut scratch = RoutingScratchpad::new();
            for req_exec in [false, true] {
                let mut elig = scratch.filter_eligible_pools_for_request(
                    &snap,
                    ProtocolMask::NONE,
                    ProtocolIdMask::NONE,
                    SubgraphFilterFlags::DEFAULT_ROUTING,
                    None,
                );
                if req_exec {
                    scratch.retain_executable_venues(&snap, &mut elig);
                }
                for max_hops in [1u8, 2u8, 3u8] {
                    for families in [PathFamilies::Mixed, PathFamilies::Single] {
                        let indexed = extract_candidate_subgraph_for_trade(
                            &snap,
                            &elig,
                            src,
                            dst,
                            max_hops,
                            families,
                            Some(screen),
                            &mut scratch,
                        )
                        .unwrap();
                        let unindexed = extract_unindexed_for_test(
                            &snap,
                            &elig,
                            src,
                            dst,
                            max_hops,
                            families,
                            Some(screen),
                        );
                        let idx_net = best_subgraph_net_out(&snap, &indexed, trade_in, gas_ctx);
                        let unidx_net = best_subgraph_net_out(&snap, &unindexed, trade_in, gas_ctx);
                        assert!(
                            idx_net >= unidx_net,
                            "trial={trial} req_exec={req_exec} max_hops={max_hops} families={families:?}: indexed={idx_net} < unindexed={unidx_net}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies exact O(1) cache invalidation on unsampled pool mutations across 640- and 5,000-pool fixtures"
    )]
    fn unsampled_pool_mutations_invalidate_venue_and_graph_caches_bit_for_bit() {
        let v_univ2 = test_first_univ2_venue();
        let alt_proto = if v_univ2.protocol_id == ProtocolId::BalancerV2 {
            ProtocolId::RamsesV1
        } else {
            ProtocolId::BalancerV2
        };
        let wad = 1_000_000_000_000_000_000u128;

        let cases: [(u32, [u32; 3]); 2] = [(640, [1, 317, 638]), (5_000, [1, 2_503, 4_998])];

        for (num_pools, target_pids) in cases {
            let tokens = vec![
                TokenMeta {
                    address: AddressBytes::from(test_synth_addr(1)),
                    decimals: 18,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 3_000_000_000_000_000_000_000,
                },
                TokenMeta {
                    address: AddressBytes::from(test_synth_addr(2)),
                    decimals: 18,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 3_000_000_000_000_000_000_000,
                },
            ];
            let flags = PoolFlags::new(
                PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
            );
            let pair = [TokenId(0), TokenId(1)];
            let num_pools_us = usize::try_from(num_pools).unwrap();
            let pair_slices: Vec<&[TokenId]> = vec![pair.as_slice(); num_pools_us];
            let locators: Vec<PoolLocator> = (0..num_pools)
                .map(|p| PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: p,
                })
                .collect();
            let csr = PoolGraphCsr::build(2, &pair_slices, locators).unwrap();
            let mut bitmaps = PoolBitmaps::from_csr(&csr);
            bitmaps.liquid_tier_pools.insert_range(0..num_pools);
            let block = BlockRef {
                chain: Chain::Base,
                number: 555,
                hash: B256::repeat_byte(0x55),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1_795_000_000,
            };
            let mut snap = PoolSnapshot::new(
                PoolSnapshotHeader::from_block_ref(block),
                tokens,
                csr,
                bitmaps,
            );
            snap.set_venue_meta(vec![v_univ2; num_pools_us]).unwrap();

            for p in 0..num_pools {
                snap.uni_v2.pool_ids.push(PoolId(p));
                snap.uni_v2
                    .addresses
                    .push(AddressBytes::from(test_synth_addr(
                        10_000u32.saturating_add(p),
                    )));
                // Give the three unsampled target pools strictly deeper reserves than the rest so
                // their presence and ranking in Stage-1 subgraph output is immediately observable.
                let is_target = target_pids.contains(&p);
                let reserve = if is_target {
                    100_000u128.saturating_mul(wad)
                } else {
                    10u128.saturating_mul(wad)
                };
                snap.uni_v2.reserve0.push(reserve);
                snap.uni_v2.reserve1.push(reserve);
                snap.uni_v2.fee_bps.push(30);
                snap.uni_v2.gas_overhead.push(95_000);
            }

            // Warm both venue_index and graph_index on the scratchpad.
            let mut scratch = RoutingScratchpad::new();
            let mut warmed_elig = scratch.filter_eligible_pools_for_request(
                &snap,
                ProtocolMask::NONE,
                ProtocolIdMask::NONE,
                SubgraphFilterFlags::DEFAULT_ROUTING,
                None,
            );
            scratch.retain_executable_venues(&snap, &mut warmed_elig);
            assert_eq!(
                warmed_elig.len(),
                u64::from(num_pools),
                "all {num_pools} pools in fixture must initially be executable and eligible"
            );
            let _ = extract_candidate_subgraph(
                &snap,
                &warmed_elig,
                TokenId(0),
                TokenId(1),
                1,
                PathFamilies::Mixed,
                &mut scratch,
            )
            .unwrap();

            // 1. Codex P1 scenario: zero venue_anchor AND change protocol_id on unsampled pools
            //    (pool 1, middle pool, last-minus-one pool) via set_pool_venue_meta.
            for &pid in &target_pids {
                // 1a. Zero venue_anchor -> retain_executable_venues must exclude `pid` immediately.
                let mut zero_anchor = v_univ2;
                zero_anchor.venue_anchor = AddressBytes::from(Address::ZERO);
                snap.set_pool_venue_meta(PoolId(pid), zero_anchor).unwrap();

                let mut expected_exec = filter_eligible_pools(
                    &snap,
                    ProtocolMask::NONE,
                    SubgraphFilterFlags::DEFAULT_ROUTING,
                    None,
                );
                let mut actual_exec = expected_exec.clone();
                brute_force_retain_executable_venues(&snap, &mut expected_exec);
                scratch.retain_executable_venues(&snap, &mut actual_exec);
                assert_eq!(
                    actual_exec, expected_exec,
                    "num_pools={num_pools} pid={pid}: zeroed venue_anchor must invalidate executable_venue_pools"
                );
                assert!(
                    !actual_exec.contains(pid),
                    "num_pools={num_pools} pid={pid}: zeroed venue_anchor pool must be excluded"
                );

                // 1b. Change protocol_id -> exclude_protocol_ids must exclude `pid` under new id.
                let mut changed_proto = v_univ2;
                changed_proto.protocol_id = alt_proto;
                snap.set_pool_venue_meta(PoolId(pid), changed_proto)
                    .unwrap();

                let exclude_alt = ProtocolIdMask::from_protocol(alt_proto);
                let expected_proto = filter_eligible_pools_for_request(
                    &snap,
                    ProtocolMask::NONE,
                    exclude_alt,
                    SubgraphFilterFlags::DEFAULT_ROUTING,
                    None,
                );
                let actual_proto = scratch.filter_eligible_pools_for_request(
                    &snap,
                    ProtocolMask::NONE,
                    exclude_alt,
                    SubgraphFilterFlags::DEFAULT_ROUTING,
                    None,
                );
                assert_eq!(
                    actual_proto, expected_proto,
                    "num_pools={num_pools} pid={pid}: protocol_id change must invalidate by_protocol_id bitmap"
                );
                assert!(
                    !actual_proto.contains(pid),
                    "num_pools={num_pools} pid={pid}: pool moved to excluded protocol_id must be filtered out"
                );

                // 1c. Restore original venue_meta (A -> B -> A must also invalidate, never collide).
                snap.set_pool_venue_meta(PoolId(pid), v_univ2).unwrap();
                let mut expected_restored = filter_eligible_pools(
                    &snap,
                    ProtocolMask::NONE,
                    SubgraphFilterFlags::DEFAULT_ROUTING,
                    None,
                );
                let mut actual_restored = expected_restored.clone();
                brute_force_retain_executable_venues(&snap, &mut expected_restored);
                scratch.retain_executable_venues(&snap, &mut actual_restored);
                assert_eq!(
                    actual_restored, expected_restored,
                    "num_pools={num_pools} pid={pid}: restored venue_meta must invalidate stale exclusion"
                );
                assert!(
                    actual_restored.contains(pid),
                    "num_pools={num_pools} pid={pid}: restored pool must be executable again"
                );
            }

            // 2. Reserve/state mutations on unsampled pools (via apply_pool_swap AND direct SoA
            //    mutation + bump_state_revision) must invalidate graph_index immediately!
            let elig = scratch.filter_eligible_pools_for_request(
                &snap,
                ProtocolMask::NONE,
                ProtocolIdMask::NONE,
                SubgraphFilterFlags::DEFAULT_ROUTING,
                None,
            );
            for &pid in &target_pids {
                let graph_before = scratch.ensure_graph_index(&snap);
                let venue_rev_before = snap.venue_meta_revision();

                // 2a. Mutate reserves in place through apply_pool_swap (no Vec realloc, same header).
                let huge_in = U256::from(10_000_000_000u128.saturating_mul(wad));
                let _ = hpm_protocols::math::apply_pool_swap(
                    &mut snap,
                    PoolId(pid),
                    TokenId(0),
                    TokenId(1),
                    huge_in,
                )
                .unwrap();

                assert_eq!(
                    snap.venue_meta_revision(),
                    venue_rev_before,
                    "apply_pool_swap must not bump venue_meta_revision"
                );
                let graph_after = scratch.ensure_graph_index(&snap);
                assert!(
                    !Arc::ptr_eq(&graph_before, &graph_after),
                    "num_pools={num_pools} pid={pid}: apply_pool_swap must invalidate cached graph_index"
                );
                assert_eq!(
                    graph_after.base_score_of(PoolId(pid)),
                    normalized_pool_score(&snap, PoolId(pid)),
                    "num_pools={num_pools} pid={pid}: rebuilt graph_index score must match live reserves"
                );

                // Verify Stage-1 subgraph output matches a brand-new cold scratchpad bit-for-bit.
                let actual_sub = extract_candidate_subgraph(
                    &snap,
                    &elig,
                    TokenId(0),
                    TokenId(1),
                    1,
                    PathFamilies::Mixed,
                    &mut scratch,
                )
                .unwrap();
                let mut cold_scratch = RoutingScratchpad::new();
                let expected_sub = extract_candidate_subgraph(
                    &snap,
                    &elig,
                    TokenId(0),
                    TokenId(1),
                    1,
                    PathFamilies::Mixed,
                    &mut cold_scratch,
                )
                .unwrap();
                assert_eq!(
                    actual_sub, expected_sub,
                    "num_pools={num_pools} pid={pid}: warm scratchpad after apply_pool_swap must match cold scratchpad"
                );

                // 2b. Zero out reserves directly + bump_state_revision -> pool must vanish from subgraph.
                let row = usize::try_from(pid).unwrap();
                if let Some(r0) = snap.uni_v2.reserve0.get_mut(row) {
                    *r0 = 0;
                }
                if let Some(r1) = snap.uni_v2.reserve1.get_mut(row) {
                    *r1 = 0;
                }
                snap.bump_state_revision();

                let drained_sub = extract_candidate_subgraph(
                    &snap,
                    &elig,
                    TokenId(0),
                    TokenId(1),
                    1,
                    PathFamilies::Mixed,
                    &mut scratch,
                )
                .unwrap();
                let mut cold_drained = RoutingScratchpad::new();
                let expected_drained = extract_candidate_subgraph(
                    &snap,
                    &elig,
                    TokenId(0),
                    TokenId(1),
                    1,
                    PathFamilies::Mixed,
                    &mut cold_drained,
                )
                .unwrap();
                assert_eq!(
                    drained_sub, expected_drained,
                    "num_pools={num_pools} pid={pid}: drained unsampled pool must invalidate graph_index"
                );
                assert!(
                    !drained_sub.pools.contains(&PoolId(pid)),
                    "num_pools={num_pools} pid={pid}: zero-reserve pool must be excluded from candidate pools"
                );
            }

            // 3. Cloned snapshot gets a distinct instance_id so identical headers/lengths never collide.
            let mut cloned = snap.clone();
            assert_ne!(
                cloned.instance_id(),
                snap.instance_id(),
                "cloned snapshot must receive a distinct instance_id"
            );
            let mut zero_anchor = v_univ2;
            zero_anchor.venue_anchor = AddressBytes::from(Address::ZERO);
            if let Some(slot) = cloned.venue_meta.get_mut(1) {
                *slot = zero_anchor;
            }
            let mut expected_clone = filter_eligible_pools(
                &cloned,
                ProtocolMask::NONE,
                SubgraphFilterFlags::DEFAULT_ROUTING,
                None,
            );
            let mut actual_clone = expected_clone.clone();
            brute_force_retain_executable_venues(&cloned, &mut expected_clone);
            scratch.retain_executable_venues(&cloned, &mut actual_clone);
            assert_eq!(
                actual_clone, expected_clone,
                "num_pools={num_pools}: cloned snapshot with distinct instance_id must not reuse parent cache"
            );
            assert!(
                !actual_clone.contains(1),
                "num_pools={num_pools}: direct mutation on fresh clone before warming must be observed"
            );

            // 4. Explicit invalidate_cache() escape hatch drops cached indices on demand.
            let mut direct_mut = snap.clone();
            let mut warmup = filter_eligible_pools(
                &direct_mut,
                ProtocolMask::NONE,
                SubgraphFilterFlags::DEFAULT_ROUTING,
                None,
            );
            scratch.retain_executable_venues(&direct_mut, &mut warmup);
            if let Some(slot) = direct_mut.venue_meta.get_mut(1) {
                *slot = zero_anchor;
            }
            scratch.invalidate_cache();
            let mut expected_inv = filter_eligible_pools(
                &direct_mut,
                ProtocolMask::NONE,
                SubgraphFilterFlags::DEFAULT_ROUTING,
                None,
            );
            let mut actual_inv = expected_inv.clone();
            brute_force_retain_executable_venues(&direct_mut, &mut expected_inv);
            scratch.retain_executable_venues(&direct_mut, &mut actual_inv);
            assert_eq!(
                actual_inv, expected_inv,
                "num_pools={num_pools}: invalidate_cache must drop stale venue_index immediately"
            );
            assert!(
                !actual_inv.contains(1),
                "num_pools={num_pools}: invalidate_cache must observe direct pool 1 mutation"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test for Stage1PrefixCache across clean/dirty direct, overflow mids, hub degree > 64, drained pool, and 3-hop paths"
    )]
    fn stage1_prefix_cache_matches_full_extraction_bit_for_bit() {
        let num_tokens = 96u32;
        let make_addr = |i: u32| -> AddressBytes {
            let mut raw = [0u8; 20];
            raw[0] = 0x51;
            raw[16..20].copy_from_slice(&i.to_be_bytes());
            AddressBytes::from(Address::new(raw))
        };
        let tokens: Vec<TokenMeta> = (0..num_tokens)
            .map(|i| TokenMeta {
                address: make_addr(i + 1),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);

        let mut pairs: Vec<[TokenId; 2]> = Vec::new();
        let mut locators: Vec<PoolLocator> = Vec::new();
        let mut reserves: Vec<(u128, u128, u16)> = Vec::new();

        let mut push_pool = |a: TokenId, b: TokenId, r0: u128, r1: u128, fee: u16| -> PoolId {
            let row = u32::try_from(pairs.len()).unwrap();
            pairs.push([a, b]);
            locators.push(PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: row,
            });
            reserves.push((r0, r1, fee));
            PoolId(row)
        };

        let wad = 1_000_000_000_000_000_000u128;
        // Direct pools: 2 clean + 2 dirty
        let direct_dirty_0 = push_pool(TokenId(0), TokenId(1), 500 * wad, 510 * wad, 30);
        let direct_dirty_1 = push_pool(TokenId(0), TokenId(1), 400 * wad, 390 * wad, 25);
        let _direct_clean = push_pool(TokenId(0), TokenId(1), 450 * wad, 455 * wad, 30);

        // Overflow mid (TokenId(2)) with 5 parallel pools to dst (1 dirty + 4 clean)
        let _src_to_m2 = push_pool(TokenId(0), TokenId(2), 600 * wad, 600 * wad, 30);
        let m2_dirty = push_pool(TokenId(2), TokenId(1), 500 * wad, 520 * wad, 30);
        for k in 0..4u128 {
            let _ = push_pool(
                TokenId(2),
                TokenId(1),
                (480 - k * 20) * wad,
                (490 - k * 15) * wad,
                30,
            );
        }

        // 3-hop chain: 0 -> 3 -> 4 -> 1 (with dirty hop2 pool)
        let _h1 = push_pool(TokenId(0), TokenId(3), 700 * wad, 700 * wad, 20);
        let h2_dirty = push_pool(TokenId(3), TokenId(4), 650 * wad, 680 * wad, 20);
        let _h3 = push_pool(TokenId(4), TokenId(1), 650 * wad, 660 * wad, 20);

        // High-degree src hub (> 70 incident pools) so hub cap + dirty promotion is exercised
        let mut hub_dirty = PoolId(0);
        for m in 5..78u32 {
            let pid = push_pool(
                TokenId(0),
                TokenId(m),
                (100 + u128::from(m)) * wad,
                (100 + u128::from(m)) * wad,
                30,
            );
            if m == 70 {
                hub_dirty = pid;
            }
            let _ = push_pool(
                TokenId(m),
                TokenId(1),
                (100 + u128::from(m)) * wad,
                (101 + u128::from(m)) * wad,
                30,
            );
        }

        let pair_slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let csr = PoolGraphCsr::build(num_tokens, &pair_slices, locators).unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps
            .liquid_tier_pools
            .insert_range(0..u32::try_from(pairs.len()).unwrap());
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x44),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        for (idx, (r0, r1, fee)) in reserves.into_iter().enumerate() {
            let pid_u32 = u32::try_from(idx).unwrap();
            snap.uni_v2.pool_ids.push(PoolId(pid_u32));
            snap.uni_v2.addresses.push(make_addr(10_000 + pid_u32));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(fee);
            snap.uni_v2.gas_overhead.push(95_000);
        }

        let eligible = filter_eligible_pools(
            &snap,
            ProtocolMask::NONE,
            SubgraphFilterFlags::DEFAULT_ROUTING,
            None,
        );
        let mutated_union = [
            direct_dirty_0,
            direct_dirty_1,
            m2_dirty,
            h2_dirty,
            hub_dirty,
        ];

        // Mutate those exact pools in both a PoolOverlay and a cloned PoolSnapshot!
        let mut overlay = hpm_protocols::math::PoolOverlay::for_execution(&snap);
        let mut mutated_snap = snap.clone();
        for &(pid, tin, tout, amt) in &[
            (
                direct_dirty_0,
                TokenId(0),
                TokenId(1),
                U256::from(150 * wad),
            ),
            (direct_dirty_1, TokenId(1), TokenId(0), U256::from(80 * wad)),
            (m2_dirty, TokenId(2), TokenId(1), U256::from(200 * wad)),
            (h2_dirty, TokenId(3), TokenId(4), U256::from(100 * wad)),
            (hub_dirty, TokenId(0), TokenId(70), U256::from(90 * wad)),
        ] {
            let q_ov = overlay.apply_swap(pid, tin, tout, amt).unwrap();
            let q_snap =
                hpm_protocols::math::apply_pool_swap(&mut mutated_snap, pid, tin, tout, amt)
                    .unwrap();
            assert_eq!(q_ov, q_snap);
        }

        let gas = GasContext::new(
            50_000_000,
            None,
            hpm_domain::AssetId::erc20(Chain::Base, make_addr(2).to_address()),
            TokenId(1),
        );
        for screen in [
            None,
            Some(DirectScreenContext {
                amount_in: U256::from(25 * wad),
                gas,
            }),
        ] {
            for max_hops in [2u8, 3u8] {
                let req = TradeSubgraphRequest {
                    src: TokenId(0),
                    dst: TokenId(1),
                    max_hops,
                    families: PathFamilies::Mixed,
                    screen,
                };
                let mut scratch_build = RoutingScratchpad::new();
                let mut pricer_build = ResolvedGasPricer::new(&snap);
                let cache = Stage1PrefixCache::build(
                    &snap,
                    &eligible,
                    req,
                    &mutated_union,
                    None,
                    Some(&mut pricer_build),
                    &mut scratch_build,
                )
                .expect("prefix cache must build");

                let mut scratch_cached = RoutingScratchpad::new();
                let mut pricer_cached = ResolvedGasPricer::new(&snap);
                let mut hop_cached =
                    PreparedHopQuoteCache::new_with_view(SnapshotView::with_overlay(&overlay));
                let sub_cached = extract_candidate_subgraph_for_trade_with_cache(
                    SnapshotView::with_overlay(&overlay),
                    &eligible,
                    req,
                    &mut scratch_cached,
                    Some(&mut pricer_cached),
                    Some(&mut hop_cached),
                    Some(&cache),
                )
                .unwrap();

                let mut scratch_ref = RoutingScratchpad::new();
                let mut pricer_ref = ResolvedGasPricer::new(&snap);
                let mut hop_ref = PreparedHopQuoteCache::new(&mutated_snap);
                let sub_ref = extract_candidate_subgraph_for_trade_with_pricer(
                    SnapshotView::base(&mutated_snap),
                    &eligible,
                    req,
                    &mut scratch_ref,
                    Some(&mut pricer_ref),
                    Some(&mut hop_ref),
                )
                .unwrap();

                assert_eq!(
                    sub_cached.pools,
                    sub_ref.pools,
                    "Stage1PrefixCache pools mismatch (max_hops={max_hops}, screen={})",
                    screen.is_some()
                );
                assert_eq!(
                    sub_cached.paths,
                    sub_ref.paths,
                    "Stage1PrefixCache paths mismatch (max_hops={max_hops}, screen={})",
                    screen.is_some()
                );
                // `Stage1PrefixCache` reuses the base `GraphRoutingIndex` without rebuilding it
                // per prefix, so a mutated pool whose depth dropped below the early-exit cutoff
                // can be inspected once before early-exit (bounded by `mutated_union.len()`).
                assert!(
                    sub_cached.pools_scanned.abs_diff(sub_ref.pools_scanned)
                        <= u32::try_from(mutated_union.len()).unwrap(),
                    "Stage1PrefixCache pools_scanned diverged by > mutated_union.len() (cached={}, ref={}, max_hops={max_hops}, screen={})",
                    sub_cached.pools_scanned,
                    sub_ref.pools_scanned,
                    screen.is_some()
                );
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifying Stage1PrefixCache invalidates linked Curve metapools when only their base pool mutates"
    )]
    fn stage1_prefix_cache_invalidates_linked_curve_metapool_when_base_pool_mutates() {
        use hpm_pool_state::{CurveStableFlavor, RangeU32, U256Bytes};

        let make_addr = |i: u32| -> AddressBytes {
            let mut raw = [0u8; 20];
            raw[0] = 0x62;
            raw[16..20].copy_from_slice(&i.to_be_bytes());
            AddressBytes::from(Address::new(raw))
        };
        let wad = 1_000_000_000_000_000_000u128;
        let wad_u256 = U256::from(wad);
        // Tokens: 0 = FRAX, 1 = USDC, 2 = USDT, 3 = DAI (mid)
        let tokens: Vec<TokenMeta> = (0..4u32)
            .map(|i| TokenMeta {
                address: make_addr(i + 1),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: wad,
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);

        // Pool 0: Curve base pool (USDC=1, USDT=2)
        // Pool 1: Curve metapool linked to base pool 0 (FRAX=0, USDC=1, USDT=2)
        // Pool 2: Competing direct UniV2 (FRAX=0, USDT=2)
        // Pool 3: Feeder UniV2 (DAI=3, FRAX=0) so metapool also appears in (mid -> dst) scan
        let csr = PoolGraphCsr::build(
            4,
            &[
                &[TokenId(1), TokenId(2)],
                &[TokenId(0), TokenId(1), TokenId(2)],
                &[TokenId(0), TokenId(2)],
                &[TokenId(3), TokenId(0)],
            ],
            vec![
                PoolLocator {
                    protocol_tag: PoolKindTag::CurveNg,
                    flags,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::CurveNg,
                    flags,
                    row_index: 1,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: 1,
                },
            ],
        )
        .unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools.insert_range(0..4);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x71),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_000_000,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

        let depth = U256::from(1_000_000u64) * wad_u256;
        // Row 0: Curve base pool (PoolId(0))
        snap.curve_ng.pool_ids.push(PoolId(0));
        snap.curve_ng.addresses.push(make_addr(10_000));
        snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
        snap.curve_ng.balances.push(U256Bytes::from(depth));
        snap.curve_ng.balances.push(U256Bytes::from(depth));
        snap.curve_ng.stored_rates.push(U256Bytes::from(wad_u256));
        snap.curve_ng.stored_rates.push(U256Bytes::from(wad_u256));
        snap.curve_ng.initial_a.push(10_000);
        snap.curve_ng.future_a.push(10_000);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(4_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(0);
        snap.curve_ng.admin_fee.push(0);
        snap.curve_ng.flavor.push(CurveStableFlavor::StableNg);
        snap.curve_ng.a_precision.push(100);
        snap.curve_ng
            .base_virtual_price
            .push(U256Bytes::from(U256::ZERO));
        snap.curve_ng.base_pool_id.push(NO_LINKED_POOL);
        snap.curve_ng
            .lp_total_supply
            .push(U256Bytes::from(depth + depth));

        // Row 1: Curve metapool (PoolId(1)) linked to PoolId(0)
        snap.curve_ng.pool_ids.push(PoolId(1));
        snap.curve_ng.addresses.push(make_addr(10_001));
        snap.curve_ng.coin_range.push(RangeU32 { start: 2, len: 2 });
        snap.curve_ng.balances.push(U256Bytes::from(depth));
        snap.curve_ng.balances.push(U256Bytes::from(depth));
        snap.curve_ng.stored_rates.push(U256Bytes::from(wad_u256));
        snap.curve_ng.stored_rates.push(U256Bytes::from(wad_u256));
        snap.curve_ng.initial_a.push(10_000);
        snap.curve_ng.future_a.push(10_000);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(4_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(0);
        snap.curve_ng.admin_fee.push(0);
        snap.curve_ng.flavor.push(CurveStableFlavor::MetaPool);
        snap.curve_ng.a_precision.push(100);
        snap.curve_ng
            .base_virtual_price
            .push(U256Bytes::from(wad_u256));
        snap.curve_ng.base_pool_id.push(0);
        snap.curve_ng
            .lp_total_supply
            .push(U256Bytes::from(U256::ZERO));

        // Pool 2 (direct UniV2 FRAX->USDT) & Pool 3 (feeder DAI->FRAX)
        for &(pid, r0, r1) in &[
            (PoolId(2), 1_000_000 * wad, 995_000 * wad),
            (PoolId(3), 1_000_000 * wad, 1_000_000 * wad),
        ] {
            snap.uni_v2.pool_ids.push(pid);
            snap.uni_v2.addresses.push(make_addr(10_000 + pid.0));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(95_000);
        }

        // Mutate ONLY the base pool (PoolId(0)) via a large USDC->USDT swap; never touch PoolId(1)!
        let swap_dx = U256::from(850_000u64) * wad_u256;
        let mut overlay = hpm_protocols::math::PoolOverlay::for_execution(&snap);
        let mut mutated_snap = snap.clone();
        let q_ov = overlay
            .apply_swap(PoolId(0), TokenId(1), TokenId(2), swap_dx)
            .unwrap();
        let q_snap = hpm_protocols::math::apply_pool_swap(
            &mut mutated_snap,
            PoolId(0),
            TokenId(1),
            TokenId(2),
            swap_dx,
        )
        .unwrap();
        assert_eq!(q_ov, q_snap);
        assert!(!overlay.has_override(PoolId(1)));

        // Confirm metapool underlying quote (FRAX -> USDT) actually shifted due to base-pool mutation!
        let probe_dx = U256::from(50_000u64) * wad_u256;
        let meta_before = hpm_protocols::math::quote_pool_swap_for_execution(
            &snap,
            PoolId(1),
            TokenId(0),
            TokenId(2),
            probe_dx,
        )
        .unwrap();
        let meta_after = hpm_protocols::math::quote_pool_swap_for_execution(
            &mutated_snap,
            PoolId(1),
            TokenId(0),
            TokenId(2),
            probe_dx,
        )
        .unwrap();
        assert_ne!(
            meta_before.amount_out, meta_after.amount_out,
            "mutating base pool must change linked metapool underlying quote"
        );

        let eligible = filter_eligible_pools(
            &snap,
            ProtocolMask::NONE,
            SubgraphFilterFlags::DEFAULT_ROUTING,
            None,
        );
        let gas = GasContext::new(
            0,
            None,
            hpm_domain::AssetId::erc20(Chain::Base, make_addr(3).to_address()),
            TokenId(2),
        );
        let screen = DirectScreenContext {
            amount_in: probe_dx,
            gas,
        };
        let base_idx = CurveBasePoolIndex::build(&snap);
        assert!(!base_idx.is_empty());

        // Test BOTH direct (FRAX->USDT) and multi-hop (DAI->USDT through FRAX->metapool->USDT)
        // passing ONLY `[PoolId(0)]` as mutated_union: Stage1PrefixCache must mark PoolId(1) dirty!
        for (src, dst) in [(TokenId(0), TokenId(2)), (TokenId(3), TokenId(2))] {
            let req = TradeSubgraphRequest {
                src,
                dst,
                max_hops: 2,
                families: PathFamilies::Mixed,
                screen: Some(screen),
            };
            let mut scratch_b = RoutingScratchpad::new();
            let mut pricer_b = ResolvedGasPricer::new(&snap);
            let cache = Stage1PrefixCache::build(
                &snap,
                &eligible,
                req,
                &[PoolId(0)],
                Some(&base_idx),
                Some(&mut pricer_b),
                &mut scratch_b,
            )
            .expect("prefix cache");
            assert!(
                cache.mutated_union.contains(&PoolId(1)),
                "linked Curve metapool PoolId(1) must be marked dirty when base PoolId(0) mutates"
            );

            let mut scratch_c = RoutingScratchpad::new();
            let mut pricer_c = ResolvedGasPricer::new(&snap);
            let mut hop_c =
                PreparedHopQuoteCache::new_with_view(SnapshotView::with_overlay(&overlay));
            let sub_cached = extract_candidate_subgraph_for_trade_with_cache(
                SnapshotView::with_overlay(&overlay),
                &eligible,
                req,
                &mut scratch_c,
                Some(&mut pricer_c),
                Some(&mut hop_c),
                Some(&cache),
            )
            .unwrap();

            let mut scratch_r = RoutingScratchpad::new();
            let mut pricer_r = ResolvedGasPricer::new(&snap);
            let mut hop_r = PreparedHopQuoteCache::new(&mutated_snap);
            let sub_ref = extract_candidate_subgraph_for_trade_with_pricer(
                SnapshotView::base(&mutated_snap),
                &eligible,
                req,
                &mut scratch_r,
                Some(&mut pricer_r),
                Some(&mut hop_r),
            )
            .unwrap();

            assert_eq!(sub_cached.pools, sub_ref.pools);
            assert_eq!(sub_cached.paths, sub_ref.paths);
            assert_eq!(sub_cached.pools_scanned, sub_ref.pools_scanned);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive randomized UniV2 fast-path vs reference direct_pool_net_rate_score parity test"
    )]
    fn direct_pool_net_rate_score_fast_univ2_matches_reference_bit_for_bit() {
        use alloy_primitives::address;
        use hpm_domain::AssetId;
        use hpm_pool_state::UniV2Flavor;

        type V2RateSpec = (
            u128,
            u128,
            u16,
            u32,
            u32,
            UniV2Flavor,
            i128,
            i128,
            u32,
            bool,
        );

        fn reference_direct_pool_net_rate_score(
            view: SnapshotView<'_>,
            pid: PoolId,
            src: TokenId,
            dst: TokenId,
            screen: Option<DirectScreenContext>,
        ) -> u64 {
            let snapshot = view.snapshot();
            let probes: [U256; 3] = match screen {
                Some(ctx) if !ctx.amount_in.is_zero() => [
                    ctx.amount_in,
                    ctx.amount_in
                        .checked_div(U256::from(10u64))
                        .unwrap_or(U256::ZERO)
                        .max(U256::from(1u64)),
                    ctx.amount_in
                        .checked_div(U256::from(1_000u64))
                        .unwrap_or(U256::ZERO)
                        .max(U256::from(1u64)),
                ],
                _ => {
                    let src_dec = snapshot
                        .token_meta(src)
                        .map_or(18u8, |m| m.decimals)
                        .min(36);
                    let unit = pow10_u256(src_dec).unwrap_or_else(|| U256::from(1_000_000u64));
                    let small = unit
                        .checked_div(U256::from(1_000u64))
                        .unwrap_or(U256::ZERO)
                        .max(U256::from(1u64));
                    [small, U256::from(1u64), U256::ZERO]
                }
            };
            let mut quoted = None;
            for probe in probes {
                if probe.is_zero() {
                    continue;
                }
                if let Ok(q) = view.quote_swap_for_execution(pid, src, dst, probe)
                    && !q.amount_out.is_zero()
                {
                    quoted = Some((probe, q));
                    break;
                }
            }
            let Some((used_probe, quote)) = quoted else {
                return 0;
            };
            let gas_dst = if let Some(ctx) = screen {
                let bytes = snapshot
                    .venue_meta(pid)
                    .map_or(FALLBACK_LEG_CALLDATA_BYTES, |meta| {
                        u64::from(
                            hpm_protocols::amm_registry::gas_profile_for_wire_abi(meta.wire_abi)
                                .l1_calldata_bytes,
                        )
                    });
                let Ok(fee_wei) =
                    estimate_screen_fee(snapshot, ctx.gas, quote.estimated_gas, bytes)
                else {
                    return 0;
                };
                let Ok(fee) =
                    crate::gas::convert_wei_fee_to_token_units_ceil(snapshot, fee_wei, dst)
                else {
                    return 0;
                };
                fee
            } else {
                U256::ZERO
            };
            let net_out = quote.amount_out.saturating_sub(gas_dst);
            if net_out.is_zero() {
                return 0;
            }
            let scale_e18 = U512::from(1_000_000_000_000_000_000u128);
            let Some(rate_e18) = U512::from(net_out)
                .saturating_mul(scale_e18)
                .checked_div(U512::from(used_probe))
            else {
                return 0;
            };
            compress_u512_depth(rate_e18.max(U512::from(1u64)))
        }

        let eth = 1_000_000_000_000_000_000u128;
        let weth_addr = address!("4200000000000000000000000000000000000006");
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(weth_addr),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 3_000 * eth,
            },
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x02)),
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: eth,
            },
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x03)),
                decimals: 8,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 90_000 * eth,
            },
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x04)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 10 * eth,
            },
            TokenMeta {
                address: AddressBytes::from(Address::ZERO),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::Native,
                base_price_hint_e18: 3_000 * eth,
            },
        ];

        let mut pairs: Vec<[TokenId; 2]> = Vec::new();
        let mut locators: Vec<PoolLocator> = Vec::new();
        let mut specs: Vec<V2RateSpec> = Vec::new();
        let fee_cases = [
            (0u16, 0u32, 0u32, UniV2Flavor::Standard, 0i128, 0i128),
            (5, 500, 500, UniV2Flavor::Standard, 0, 0),
            (20, 2_000, 2_000, UniV2Flavor::Standard, 0, 0),
            (25, 2_500, 2_500, UniV2Flavor::Standard, 0, 0),
            (30, 3_000, 3_000, UniV2Flavor::Standard, 0, 0),
            (33, 3_333, 3_333, UniV2Flavor::Standard, 0, 0),
            (30, 1_200, 4_800, UniV2Flavor::AsymmetricFee, 0, 0),
            (30, 3_000, 3_000, UniV2Flavor::FraxswapTwamm, 5_000, -5_000),
        ];
        let token_pairs = [
            (TokenId(0), TokenId(1)),
            (TokenId(0), TokenId(2)),
            (TokenId(0), TokenId(3)),
            (TokenId(1), TokenId(3)),
        ];
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            rng
        };

        for (pi, &(a, b)) in token_pairs.iter().enumerate() {
            for (fi, &(bps, p01, p10, flv, tw0, tw1)) in fee_cases.iter().enumerate() {
                let row = u32::try_from(specs.len()).expect("fits u32");
                let paused = fi == 7 && pi == 3;
                let flags = if paused {
                    PoolFlags::new(PoolFlags::PAUSED)
                } else {
                    PoolFlags::new(
                        PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE,
                    )
                };
                pairs.push([a, b]);
                locators.push(PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags,
                    row_index: row,
                });
                let dec_a = tokens
                    .get(usize::try_from(a.0).expect("u"))
                    .expect("tok a")
                    .decimals;
                let dec_b = tokens
                    .get(usize::try_from(b.0).expect("u"))
                    .expect("tok b")
                    .decimals;
                let scale0 = pow10_u128(dec_a).expect("pow10");
                let scale1 = pow10_u128(dec_b).expect("pow10");
                let (r0, r1) = if fi == 5 && pi == 0 {
                    // Extreme reserve near u128::MAX to exercise checked_add overflow fallback.
                    (
                        u128::MAX.saturating_sub(10),
                        1_000_000u128.saturating_mul(scale1),
                    )
                } else {
                    let m0 = u128::from((next_u64() % 5_000).saturating_add(10));
                    let m1 = u128::from((next_u64() % 500_000).saturating_add(100));
                    (m0.saturating_mul(scale0), m1.saturating_mul(scale1))
                };
                let gas_ov = if fi % 2 == 0 { 95_000 } else { 0 };
                let with_meta = fi % 3 == 0;
                specs.push((r0, r1, bps, p01, p10, flv, tw0, tw1, gas_ov, with_meta));
            }
        }

        let slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let csr = PoolGraphCsr::build(5, &slices, locators).expect("csr");
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps
            .liquid_tier_pools
            .insert_range(0..u32::try_from(specs.len()).expect("u32"));
        let block = BlockRef {
            chain: Chain::Base,
            number: 63_600_001,
            hash: B256::repeat_byte(0x77),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 1_795_200_100,
        };
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );
        for (idx, &(r0, r1, bps, p01, p10, flv, tw0, tw1, gas_ov, with_meta)) in
            specs.iter().enumerate()
        {
            let pid = u32::try_from(idx).expect("u32");
            let mut raw = [0u8; 20];
            raw[0] = 0xAB;
            if let Some(tail) = raw.get_mut(16..) {
                tail.copy_from_slice(&pid.to_be_bytes());
            }
            snap.uni_v2.pool_ids.push(PoolId(pid));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(Address::from(raw)));
            snap.uni_v2.reserve0.push(r0);
            snap.uni_v2.reserve1.push(r1);
            snap.uni_v2.fee_bps.push(bps);
            snap.uni_v2.fee_ppm_01.push(p01);
            snap.uni_v2.fee_ppm_10.push(p10);
            snap.uni_v2.flavor.push(flv);
            snap.uni_v2.twamm_virtual_offset0.push(tw0);
            snap.uni_v2.twamm_virtual_offset1.push(tw1);
            snap.uni_v2.gas_overhead.push(gas_ov);
            let mut venue = test_first_univ2_venue();
            venue.base_gas_units = if with_meta { 112_000 } else { 0 };
            snap.venue_meta.push(venue);
        }

        let mut scratch = RoutingScratchpad::new();
        let graph_index = scratch.ensure_graph_index(&snap);
        let mut pricer = ResolvedGasPricer::new(&snap);
        let usdc_asset = AssetId::erc20(Chain::Base, Address::repeat_byte(0x02));
        let priced_gas = GasContext::new(50_000_000, Some(2_000_000_000), usdc_asset, TokenId(1));
        let mut zero_gas = priced_gas;
        zero_gas.pricing_mode = crate::gas::GasPricingMode::ExplicitZero;

        let probe_amounts = [
            U256::ZERO,
            U256::from(1_000_000u64),
            U256::from(100_000_000u64),
            U256::from(eth),
            U256::from(150 * eth),
            U256::from(u128::MAX),
        ];

        for (idx, &[a, b]) in pairs.iter().enumerate() {
            let pid = PoolId(u32::try_from(idx).expect("u32"));
            for (src, dst) in [(a, b), (b, a)] {
                for &amt in &probe_amounts {
                    for screen in [
                        None,
                        Some(DirectScreenContext {
                            amount_in: amt,
                            gas: priced_gas,
                        }),
                        Some(DirectScreenContext {
                            amount_in: amt,
                            gas: zero_gas,
                        }),
                    ] {
                        let fast = direct_pool_net_rate_score(
                            SnapshotView::base(&snap),
                            pid,
                            src,
                            dst,
                            screen,
                            Some(&mut pricer),
                            Some(graph_index.as_ref()),
                            None,
                        );
                        let reference = reference_direct_pool_net_rate_score(
                            SnapshotView::base(&snap),
                            pid,
                            src,
                            dst,
                            screen,
                        );
                        assert_eq!(
                            fast, reference,
                            "mismatch pid={pid:?} {src:?}->{dst:?} amt={amt} screen={screen:?}"
                        );
                    }
                }
            }
        }
    }

    fn build_sparse_multi_kind_test_snapshot() -> PoolSnapshot {
        let num_tokens = 8u32;
        let tokens: Vec<TokenMeta> = (0..num_tokens)
            .map(|t| TokenMeta {
                address: AddressBytes::from(test_synth_addr(t.saturating_add(1))),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000u128,
            })
            .collect();
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pairs: Vec<[TokenId; 2]> = vec![
            [TokenId(0), TokenId(1)],
            [TokenId(0), TokenId(2)],
            [TokenId(2), TokenId(1)],
            [TokenId(0), TokenId(3)],
            [TokenId(3), TokenId(1)],
            [TokenId(4), TokenId(5)],
            [TokenId(5), TokenId(6)],
            [TokenId(6), TokenId(7)],
        ];
        let locators: Vec<PoolLocator> = (0..pairs.len())
            .map(|i| {
                let row = u32::try_from(i).expect("u32");
                let tag = match i {
                    0..=2 => PoolKindTag::UniV2,
                    3..=4 => PoolKindTag::AeroV2,
                    5 => PoolKindTag::UniV3,
                    6 => PoolKindTag::Balancer,
                    _ => PoolKindTag::Pendle,
                };
                PoolLocator {
                    protocol_tag: tag,
                    flags,
                    row_index: if tag == PoolKindTag::AeroV2 {
                        row.saturating_sub(3)
                    } else if tag == PoolKindTag::UniV2 {
                        row
                    } else {
                        0
                    },
                }
            })
            .collect();
        let slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let csr = PoolGraphCsr::build(num_tokens, &slices, locators).expect("csr");
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps
            .liquid_tier_pools
            .insert_range(0..u32::try_from(pairs.len()).expect("u32"));
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: Chain::Base.chain_id().0,
                block_number: 1_000,
                block_hash: B256::repeat_byte(0x42).into(),
                parent_hash: B256::ZERO.into(),
                state_root: B256::ZERO.into(),
                timestamp: 1_750_000_000,
            },
            tokens,
            csr,
            bitmaps,
        );
        for i in 0..3u32 {
            snap.uni_v2.pool_ids.push(PoolId(i));
            snap.uni_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(
                    100u32.saturating_add(i),
                )));
            snap.uni_v2.reserve0.push(10_000_000_000_000_000_000u128);
            snap.uni_v2.reserve1.push(10_000_000_000_000_000_000u128);
            snap.uni_v2.fee_bps.push(30);
        }
        let r10 = hpm_pool_state::U256Bytes::from(U256::from(10_000_000_000_000_000_000u128));
        let scale18 = hpm_pool_state::U256Bytes::from(U256::from(1_000_000_000_000_000_000u128));
        for i in 3..5u32 {
            snap.aero_v2.pool_ids.push(PoolId(i));
            snap.aero_v2
                .addresses
                .push(AddressBytes::from(test_synth_addr(
                    100u32.saturating_add(i),
                )));
            snap.aero_v2
                .curve_kind
                .push(hpm_pool_state::SolidlyCurveKind::Volatile);
            snap.aero_v2.reserve0.push(r10);
            snap.aero_v2.reserve1.push(r10);
            snap.aero_v2.fee_ppm.push(3_000);
            snap.aero_v2.dec0_scale.push(scale18);
            snap.aero_v2.dec1_scale.push(scale18);
        }
        snap
    }

    #[test]
    fn filter_eligible_pools_for_request_matches_iter_across_venue_meta_shapes_and_oob() {
        let mut snap = build_sparse_multi_kind_test_snapshot();
        let all_masks = [
            ProtocolIdMask::NONE,
            ProtocolIdMask::NONE.with(ProtocolId::SushiSwapV2),
            ProtocolIdMask::NONE.with(ProtocolId::UniswapV2),
            ProtocolIdMask::NONE
                .with(ProtocolId::UniswapV2)
                .with(ProtocolId::AerodromeV2),
            ProtocolIdMask::NONE
                .with(ProtocolId::UniswapV3)
                .with(ProtocolId::BalancerV2),
        ];
        let small_allow: RoaringBitmap = [0u32, 1u32].into_iter().collect();
        let oob_pid = u32::try_from(snap.csr.pool_locator.len().saturating_add(5)).expect("u32");
        let check_all = |s: &PoolSnapshot, label: &str| {
            for &excl_ids in &all_masks {
                for allow in [None, Some(&small_allow)] {
                    let base_elig = {
                        let mut e = s.bitmaps.eligible_pools(
                            ProtocolMask::NONE.allowed_complement(),
                            SubgraphFilterFlags::DEFAULT_ROUTING,
                        );
                        if let Some(a) = allow {
                            e &= a;
                        }
                        e
                    };
                    let expected = if excl_ids.is_empty() {
                        base_elig
                    } else {
                        filter_eligible_by_iter(s, &base_elig, excl_ids)
                    };
                    let actual = filter_eligible_pools_for_request(
                        s,
                        ProtocolMask::NONE,
                        excl_ids,
                        SubgraphFilterFlags::DEFAULT_ROUTING,
                        allow,
                    );
                    assert_eq!(actual, expected, "{label}: excl={excl_ids:?}");
                }
            }
        };

        snap.venue_meta.clear();
        check_all(&snap, "empty_meta");

        let n = snap.csr.pool_locator.len();
        let mut base_meta = test_first_univ2_venue();
        for i in 0..(n / 2) {
            base_meta.protocol_id = if i % 2 == 0 {
                ProtocolId::SushiSwapV2
            } else {
                ProtocolId::UniswapV2
            };
            snap.venue_meta.push(base_meta);
        }
        check_all(&snap, "partial_meta");

        while snap.venue_meta.len() < n {
            base_meta.protocol_id = ProtocolId::AerodromeV2;
            snap.venue_meta.push(base_meta);
        }
        snap.bitmaps.active_pools.insert(oob_pid);
        snap.bitmaps.hook_safe_pools.insert(oob_pid);
        snap.bitmaps.liquid_tier_pools.insert(oob_pid);
        if let Some(bm) = snap.bitmaps.by_protocol.get_mut(PoolKindTag::UniV2.index()) {
            bm.insert(oob_pid);
        }
        check_all(&snap, "full_meta_with_oob");
    }

    #[test]
    fn single_family_indexed_matches_unindexed_across_sparse_14_kind_snapshot() {
        let mut snap = build_sparse_multi_kind_test_snapshot();
        let extra_pid = u32::try_from(snap.csr.pool_locator.len()).expect("u32");
        snap.bitmaps.active_pools.insert(extra_pid);
        snap.bitmaps.hook_safe_pools.insert(extra_pid);
        snap.bitmaps.liquid_tier_pools.insert(extra_pid);
        if let Some(bm) = snap
            .bitmaps
            .by_protocol
            .get_mut(PoolKindTag::Pendle.index())
        {
            bm.insert(extra_pid);
        }

        let elig = filter_eligible_pools(
            &snap,
            ProtocolMask::NONE,
            SubgraphFilterFlags::DEFAULT_ROUTING,
            None,
        );
        let mut scratch_indexed = RoutingScratchpad::new();
        let mut scratch_plain = RoutingScratchpad::new();

        for (src, dst) in [
            (TokenId(0), TokenId(1)),
            (TokenId(1), TokenId(0)),
            (TokenId(0), TokenId(2)),
        ] {
            let indexed = extract_candidate_subgraph(
                &snap,
                &elig,
                src,
                dst,
                3,
                PathFamilies::Single,
                &mut scratch_indexed,
            )
            .expect("indexed single");
            let unindexed = extract_candidate_subgraph_with_graph(
                SnapshotView::base(&snap),
                None,
                &[],
                &elig,
                PathFamilies::Single,
                PathQuery {
                    src,
                    dst,
                    max_hops: 3,
                    screen: None,
                    depth: DepthMode::Hydrated,
                },
                &mut scratch_plain,
                None,
                None,
                None,
            )
            .expect("unindexed single");
            assert_eq!(
                indexed.pools, unindexed.pools,
                "pools mismatch {src:?}->{dst:?}"
            );
            assert_eq!(
                indexed.paths, unindexed.paths,
                "paths mismatch {src:?}->{dst:?}"
            );
        }
    }
}
