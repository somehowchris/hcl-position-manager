//! Stage 1 — Roaring Bitmap + CSR Subgraph Pruning inside a reusable `bumpalo::Bump` scratchpad
//! (`SPEC-06 §3.4 & §5.1`, `< 5 µs` bitmap pruning).
//!
//! Uses decimal- and price-hint-normalized pool depth scoring across all 14 [`PoolKindTag`]
//! partitions, unions direct-pool gas-adjusted net-rate pre-screening with normalized depth,
//! retains `Top-3` parallel `(mid -> dst)` hub edges for 2nd-hop multi-pool splits, and honors
//! both [`ProtocolMask`] and [`ProtocolIdMask`] exclusions plus [`PathFamilies`] constraints.

use alloy_primitives::{U256, U512};
use bumpalo::Bump;
use bumpalo::collections::Vec as BumpVec;
use hashbrown::HashMap;
use hpm_domain::{Chain, ProtocolId, ProtocolIdMask, ProtocolVersion, SwapWireAbi};
use hpm_pool_state::{
    AddressBytes, ClmmFlavor, ClmmSoA, NO_LINKED_POOL, PoolFlags, PoolId, PoolKindTag,
    PoolSnapshot, SubgraphFilterFlags, TokenId,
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

/// Optional trade-size and gas context for Stage-1 direct-pool gas-adjusted net-rate pre-screening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectScreenContext {
    /// Trade input quantity in smallest units of `src`.
    pub amount_in: U256,
    /// Pinned fee model and execution backend.
    pub gas: GasContext,
}

/// Reusable arena scratchpad eliminating per-solve global heap thrash (`SPEC-06 §3.5`, `ADR-024`).
#[derive(Debug)]
pub struct RoutingScratchpad {
    arena: Bump,
    /// Per-token generation stamps for O(1)-reset sparse backward reachability tables.
    dst_gen: Vec<u32>,
    dst_gen_cur: u32,
    best_to_dst: Vec<[(PoolId, u64); TOP_DST_POOLS_PER_MID]>,
    /// Per-token 1-based slot index into `overflow_mids` (`0` = no overflow yet in current gen).
    dst_overflow_slot: Vec<u32>,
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

    /// Advances the sparse backward-table generation in O(1), growing backing storage only when
    /// encountering a larger snapshot token universe.
    fn next_dst_gen(&mut self, num_tokens: usize) -> u32 {
        let next = self.dst_gen_cur.wrapping_add(1);
        if next == 0 {
            self.dst_gen.fill(0);
            self.dst_gen_cur = 1;
        } else {
            self.dst_gen_cur = next;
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
    if !exclude_protocol_ids.is_empty() {
        eligible = RoaringBitmap::from_sorted_iter(eligible.iter().filter(|&pid_u32| {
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
    eligible
}

#[derive(Clone, Copy)]
struct VenueExecMemo {
    venue_anchor: AddressBytes,
    protocol_id: ProtocolId,
    version: ProtocolVersion,
    wire_abi: SwapWireAbi,
    pool_kind: PoolKindTag,
    executable: bool,
}

/// Keeps only pools with verified code and executable catalog provenance.
pub fn retain_executable_venues(snapshot: &PoolSnapshot, eligible: &mut RoaringBitmap) {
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
    let mut cache: SmallVec<[VenueExecMemo; 16]> = SmallVec::new();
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
            if let Some(entry) = cache.iter().find(|entry| {
                entry.venue_anchor == meta.venue_anchor
                    && entry.protocol_id == meta.protocol_id
                    && entry.version == meta.version
                    && entry.wire_abi == meta.wire_abi
                    && entry.pool_kind == pool_tag
            }) {
                return !entry.executable;
            }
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
                    venue.chain == chain && venue.factory_or_vault == anchor && matches_meta(venue)
                }),
            };
            let is_exec = exact
                || factory_registry_for_protocol_wire_indexed(
                    chain,
                    meta.protocol_id,
                    meta.wire_abi,
                )
                .is_some();
            if cache.len() < 16 {
                cache.push(VenueExecMemo {
                    venue_anchor: meta.venue_anchor,
                    protocol_id: meta.protocol_id,
                    version: meta.version,
                    wire_abi: meta.wire_abi,
                    pool_kind: pool_tag,
                    executable: is_exec,
                });
            }
            !is_exec
        })
        .collect();
    core::ops::SubAssign::sub_assign(eligible, &rejected);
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolCleanliness {
    Clean,
    Dirty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HubFilterMode {
    AllIncident,
    PreferHubs,
}

#[derive(Clone, Copy, Debug)]
struct CachedIncidentPool {
    pid: PoolId,
    is_hub: bool,
    base_depth: u64,
    cleanliness: PoolCleanliness,
}

#[derive(Debug)]
enum CachedOutgoing {
    Clean {
        edges: Vec<(TokenId, PoolId, u64)>,
        pools_scanned: u32,
    },
    WithDirty {
        hub_filter: HubFilterMode,
        incident: Vec<CachedIncidentPool>,
        clean_rates: Vec<(TokenId, PoolId, u64)>,
    },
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
    mutated_union: SmallVec<[PoolId; 64]>,
    direct_pools_scanned: u32,
    direct_clean_depth: SmallVec<[(PoolId, u64); MAX_DIRECT_DEPTH_POOLS]>,
    direct_clean_rate: SmallVec<[(PoolId, u64, u64); MAX_DIRECT_RATE_POOLS]>,
    direct_dirty_pools: SmallVec<[PoolId; 16]>,
    dst_pools_scanned: u32,
    clean_dst_entries: Vec<(usize, [(PoolId, u64); TOP_DST_POOLS_PER_MID])>,
    dirty_dst_mids: Vec<DirtyDstMidCache>,
    src_outgoing: CachedOutgoing,
    clean_hop2: Vec<CachedHop2Entry>,
}

impl Stage1PrefixCache {
    #[expect(
        clippy::too_many_lines,
        reason = "builds immutable per-trade Stage-1 prefix cache across direct, backward-dst, src-out, and hop-2 scans"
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

        scratch.reset();
        let view = SnapshotView::base(snapshot);
        let depth = DepthMode::Hydrated;
        let screen = req.screen;
        let mut hop_cache = PreparedHopQuoteCache::new_with_view(view);
        let dst_gen_cur = if req.max_hops >= 2 {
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

        // 1. Direct 1-hop pools between src and dst.
        let mut direct_pools_scanned = 0u32;
        let mut direct_by_depth: BumpVec<'_, (PoolId, u64)> =
            BumpVec::with_capacity_in(MAX_DIRECT_DEPTH_POOLS, arena);
        let mut direct_by_rate: BumpVec<'_, (PoolId, u64, u64)> =
            BumpVec::with_capacity_in(MAX_DIRECT_RATE_POOLS, arena);
        let mut direct_dirty_pools: SmallVec<[PoolId; 16]> = SmallVec::new();

        let (scan_pools, other_tok) = match (
            snapshot.pools_for_token(req.src),
            snapshot.pools_for_token(req.dst),
        ) {
            (Some(sp), Some(dp)) if dp.len() < sp.len() => (Some(dp), req.src),
            (sp, _) => (sp, req.dst),
        };
        if let Some(incident_direct) = scan_pools {
            for &pid in incident_direct {
                if !eligible.contains(pid.0) {
                    continue;
                }
                direct_pools_scanned = direct_pools_scanned.saturating_add(1);
                if let Some(tokens) = snapshot.csr.tokens_for_pool(pid)
                    && tokens.contains(&other_tok)
                {
                    if mutated_union.contains(&pid) {
                        direct_dirty_pools.push(pid);
                        continue;
                    }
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
                        req.src,
                        req.dst,
                        screen,
                        pricer.as_deref_mut(),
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

        // 2. Backward 1-hop scan from dst.
        let mut dst_pools_scanned = 0u32;
        let mut clean_dst_entries: Vec<(usize, [(PoolId, u64); TOP_DST_POOLS_PER_MID])> =
            Vec::new();
        let mut dirty_dst_mids: Vec<DirtyDstMidCache> = Vec::new();
        let mut src_out_for_hop2: SmallVec<[TokenId; 32]> = SmallVec::new();
        let mut src_outgoing = CachedOutgoing::Clean {
            edges: Vec::new(),
            pools_scanned: 0,
        };
        let mut clean_hop2: Vec<CachedHop2Entry> = Vec::new();

        if req.max_hops >= 2 {
            let empty_top3 = [(PoolId(u32::MAX), 0u64); TOP_DST_POOLS_PER_MID];
            let mut visited_mids: BumpVec<'_, (usize, TokenId, u32)> = BumpVec::new_in(arena);
            let mut overflow_mids: BumpVec<'_, (usize, TokenId, usize)> = BumpVec::new_in(arena);
            let mut overflow_nodes: BumpVec<'_, (PoolId, u64, usize)> = BumpVec::new_in(arena);
            let mut dirty_mid_list: SmallVec<[DirtyMidEntry; 8]> = SmallVec::new();

            if let Some(dst_pools) = snapshot.pools_for_token(req.dst) {
                for &pid in dst_pools {
                    if !eligible.contains(pid.0) {
                        continue;
                    }
                    dst_pools_scanned = dst_pools_scanned.saturating_add(1);
                    let Some(tokens) = snapshot.csr.tokens_for_pool(pid) else {
                        continue;
                    };
                    if mutated_union.contains(&pid) {
                        for &tok in tokens {
                            if tok == req.dst || tok == req.src {
                                continue;
                            }
                            let Ok(t_idx) = usize::try_from(tok.0) else {
                                continue;
                            };
                            if let Some((_, _, list)) =
                                dirty_mid_list.iter_mut().find(|(idx, _, _)| *idx == t_idx)
                            {
                                if !list.contains(&pid) {
                                    list.push(pid);
                                }
                            } else {
                                let mut list = SmallVec::new();
                                list.push(pid);
                                dirty_mid_list.push((t_idx, tok, list));
                            }
                        }
                        continue;
                    }
                    let score = depth.score(view, pid);
                    if score == 0 {
                        continue;
                    }
                    for &tok in tokens {
                        if tok == req.dst || tok == req.src {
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
                            visited_mids.push((t_idx, tok, 0));
                        }
                        if let Some((_, _, cnt)) = visited_mids
                            .iter_mut()
                            .rev()
                            .find(|(idx, _, _)| *idx == t_idx)
                        {
                            *cnt = cnt.saturating_add(1);
                        }
                        if let Some(top3) = best_to_dst.get_mut(t_idx)
                            && let Some((evicted_pid, evicted_score)) =
                                insert_top3(top3, pid, score)
                            && screen.is_some()
                            && let Some(ov_slot) = dst_overflow_slot.get_mut(t_idx)
                        {
                            let mid_slot = if *ov_slot == 0 {
                                let slot = overflow_mids.len();
                                u32::try_from(slot).ok().and_then(|s| s.checked_add(1)).map(
                                    |encoded| {
                                        overflow_mids.push((t_idx, tok, usize::MAX));
                                        *ov_slot = encoded;
                                        slot
                                    },
                                )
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

            // Finalize clean mids (zero mutated pools to dst).
            clean_dst_entries.reserve(visited_mids.len());
            for &(t_idx, tok, clean_pos_count) in &visited_mids {
                if dirty_mid_list.iter().any(|(d_idx, _, _)| *d_idx == t_idx) {
                    continue;
                }
                let Some(depth_slots) = best_to_dst.get_mut(t_idx) else {
                    continue;
                };
                if screen.is_some()
                    && clean_pos_count > u32::try_from(TOP_DST_POOLS_PER_MID).unwrap_or(3)
                    && let Some(&ov_encoded) = dst_overflow_slot.get(t_idx)
                    && ov_encoded > 0
                    && let Ok(ov_idx) = usize::try_from(ov_encoded.saturating_sub(1))
                    && let Some(&(_, _, head)) = overflow_mids.get(ov_idx)
                {
                    let mut rate_slots = empty_top3;
                    for &(dpid, dscore) in depth_slots.iter() {
                        if dscore == 0 {
                            continue;
                        }
                        let rate = neighbor_net_rate(
                            view,
                            dpid,
                            tok,
                            req.dst,
                            screen,
                            pricer.as_deref_mut(),
                            Some(&mut hop_cache),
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
                            req.dst,
                            screen,
                            pricer.as_deref_mut(),
                            Some(&mut hop_cache),
                        );
                        if rate > 0 {
                            let _ = insert_top3(&mut rate_slots, ep_id, rate);
                            if best_extra.is_none_or(|(bp, br, _)| {
                                rate > br || (rate == br && ep_id.0 < bp.0)
                            }) {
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
                clean_dst_entries.push((t_idx, *depth_slots));
            }

            // Finalize dirty mids (1+ pools in mutated_union touch (mid, dst)).
            dirty_dst_mids.reserve(dirty_mid_list.len());
            for (t_idx, tok, dirty_pools) in dirty_mid_list {
                let (clean_top3_depth, clean_positive_count) =
                    if dst_gen.get(t_idx).copied() == Some(dst_gen_cur) {
                        let top3 = best_to_dst.get(t_idx).copied().unwrap_or(empty_top3);
                        let cnt = visited_mids
                            .iter()
                            .find(|&&(idx, _, _)| idx == t_idx)
                            .map_or(0, |&(_, _, c)| c);
                        (top3, cnt)
                    } else {
                        (empty_top3, 0)
                    };
                let had_base_positive = clean_positive_count > 0
                    || dirty_pools.iter().any(|&dpid| depth.score(view, dpid) > 0);
                // Ensure `dst_gen[t_idx]` reflects base reachability for `clean_hop2` below.
                if had_base_positive && let Some(gen_slot) = dst_gen.get_mut(t_idx) {
                    *gen_slot = dst_gen_cur;
                }
                let mut clean_top3_rate = [(PoolId(u32::MAX), 0u64, 0u64); TOP_DST_POOLS_PER_MID];
                if screen.is_some()
                    && usize::try_from(clean_positive_count)
                        .unwrap_or(usize::MAX)
                        .saturating_add(dirty_pools.len())
                        > TOP_DST_POOLS_PER_MID
                {
                    for &(dpid, dscore) in &clean_top3_depth {
                        if dscore == 0 {
                            continue;
                        }
                        let rate = neighbor_net_rate(
                            view,
                            dpid,
                            tok,
                            req.dst,
                            screen,
                            pricer.as_deref_mut(),
                            Some(&mut hop_cache),
                        );
                        if rate > 0 {
                            insert_top3_with_depth(&mut clean_top3_rate, dpid, rate, dscore);
                        }
                    }
                    if let Some(&ov_encoded) = dst_overflow_slot.get(t_idx)
                        && ov_encoded > 0
                        && let Ok(ov_idx) = usize::try_from(ov_encoded.saturating_sub(1))
                        && let Some(&(_, _, head)) = overflow_mids.get(ov_idx)
                    {
                        let mut cur = head;
                        while let Some(&(ep_id, ep_depth, next)) = overflow_nodes.get(cur) {
                            cur = next;
                            if clean_top3_depth
                                .iter()
                                .any(|&(existing, _)| existing == ep_id)
                            {
                                continue;
                            }
                            let rate = neighbor_net_rate(
                                view,
                                ep_id,
                                tok,
                                req.dst,
                                screen,
                                pricer.as_deref_mut(),
                                Some(&mut hop_cache),
                            );
                            if rate > 0 {
                                insert_top3_with_depth(&mut clean_top3_rate, ep_id, rate, ep_depth);
                            }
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

            // 3. Forward 1-hop scan from src.
            if let Some(src_incident) = snapshot.pools_for_token(req.src) {
                let src_has_dirty = src_incident
                    .iter()
                    .any(|pid| eligible.contains(pid.0) && mutated_union.contains(pid));
                if src_has_dirty {
                    let hub_filter = if src_incident.len() > 64 {
                        HubFilterMode::PreferHubs
                    } else {
                        HubFilterMode::AllIncident
                    };
                    let mut incident: Vec<CachedIncidentPool> =
                        Vec::with_capacity(src_incident.len());
                    for &pid in src_incident {
                        if !eligible.contains(pid.0) || snapshot.csr.tokens_for_pool(pid).is_none()
                        {
                            continue;
                        }
                        let is_hub = snapshot.bitmaps.touching_hubs.contains(pid.0);
                        let cleanliness = if mutated_union.contains(&pid) {
                            PoolCleanliness::Dirty
                        } else {
                            PoolCleanliness::Clean
                        };
                        let base_depth = match cleanliness {
                            PoolCleanliness::Dirty => 0,
                            PoolCleanliness::Clean => depth.score(view, pid),
                        };
                        incident.push(CachedIncidentPool {
                            pid,
                            is_hub,
                            base_depth,
                            cleanliness,
                        });
                    }
                    let mut clean_rates: Vec<(TokenId, PoolId, u64)> = Vec::new();
                    let mut base_out: BumpVec<'_, (TokenId, PoolId, u64)> =
                        BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES.saturating_mul(2), arena);
                    let mut ignored_scanned = 0u32;
                    collect_outgoing_from_dirty_cache(
                        view,
                        req.src,
                        req.dst,
                        TOP_DST_POOLS_PER_MID,
                        hub_filter,
                        &incident,
                        mutated_union,
                        &[],
                        Some(&mut clean_rates),
                        &mut ignored_scanned,
                        &mut base_out,
                        arena,
                        depth,
                        screen,
                        pricer.as_deref_mut(),
                        Some(&mut hop_cache),
                    );
                    for &(mid1, _, _) in &base_out {
                        if !src_out_for_hop2.contains(&mid1) {
                            src_out_for_hop2.push(mid1);
                        }
                    }
                    src_outgoing = CachedOutgoing::WithDirty {
                        hub_filter,
                        incident,
                        clean_rates,
                    };
                } else {
                    let mut src_out: BumpVec<'_, (TokenId, PoolId, u64)> =
                        BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES.saturating_mul(2), arena);
                    let mut scanned = 0u32;
                    collect_best_outgoing_neighbors(
                        view,
                        eligible,
                        req.src,
                        req.dst,
                        TOP_DST_POOLS_PER_MID,
                        &mut scanned,
                        &mut src_out,
                        arena,
                        depth,
                        screen,
                        pricer.as_deref_mut(),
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
            }

            // 4. Clean 3-hop `mid1 -> mid2` expansions for unmutated `mid1` hubs.
            if req.max_hops >= 3 {
                let hop_screen = screen.map(|ctx| DirectScreenContext {
                    amount_in: U256::ZERO,
                    ..ctx
                });
                let hop2_dst_filter =
                    (req.max_hops == 3).then_some((dst_gen.as_slice(), dst_gen_cur));
                for &mid1 in &src_out_for_hop2 {
                    let Some(mid_incident) = snapshot.pools_for_token(mid1) else {
                        continue;
                    };
                    if mid_incident
                        .iter()
                        .any(|pid| eligible.contains(pid.0) && mutated_union.contains(pid))
                    {
                        continue;
                    }
                    let mut h2_out: BumpVec<'_, (TokenId, PoolId, u64)> =
                        BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES, arena);
                    let mut h2_scanned = 0u32;
                    collect_best_outgoing_neighbors(
                        view,
                        eligible,
                        mid1,
                        req.src,
                        1,
                        &mut h2_scanned,
                        &mut h2_out,
                        arena,
                        depth,
                        hop_screen,
                        pricer.as_deref_mut(),
                        Some(&mut hop_cache),
                        hop2_dst_filter,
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
            mutated_union: SmallVec::from_slice(mutated_union),
            direct_pools_scanned,
            direct_clean_depth,
            direct_clean_rate,
            direct_dirty_pools,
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
    clippy::too_many_lines,
    reason = "Stage-1 candidate subgraph extraction with optional per-trade pricer, hop cache, and beam prefix cache"
)]
fn extract_candidate_subgraph_with_pricer<'s>(
    view: SnapshotView<'s>,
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
    if src == dst {
        return Err(RoutingError::InvalidRequest(
            "source and destination tokens must differ",
        ));
    }

    scratch.reset();
    let num_tokens = usize::try_from(snapshot.csr.num_tokens).unwrap_or(0);
    if usize::try_from(src.0).unwrap_or(usize::MAX) >= num_tokens
        || usize::try_from(dst.0).unwrap_or(usize::MAX) >= num_tokens
    {
        return Err(RoutingError::InvalidRequest("token_id out of CSR bounds"));
    }

    let mut pools_scanned: u32 = 0;
    let mut paths: SmallVec<[CandidatePath; MAX_CANDIDATE_PATHS]> = SmallVec::new();
    match families {
        PathFamilies::Mixed => {
            if let Some(cache) = prefix_cache
                && cache.src == src
                && cache.dst == dst
                && cache.max_hops == max_hops
                && matches!(query.depth, DepthMode::Hydrated)
            {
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
            for kind in PoolKindTag::ALL {
                let Some(kind_pools) = snapshot.bitmaps.by_protocol.get(kind.index()) else {
                    continue;
                };
                let kind_eligible = eligible & kind_pools;
                if !kind_eligible.is_empty() {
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

    Ok(CandidateSubgraph {
        src,
        dst,
        pools,
        paths: kept_paths,
        pools_scanned,
    })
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

/// Replays Stage-1 path enumeration from an immutable per-trade [`Stage1PrefixCache`], updating
/// ONLY the pools in `cache.mutated_union` against `view` with 100% bit-exact parity.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "single-pass cached Stage-1 enumeration mirroring enumerate_paths bit-for-bit"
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

    // 2. Restore clean backward (mid -> dst) Top-3 entries and update ONLY dirty mids.
    *pools_scanned = pools_scanned.saturating_add(cache.dst_pools_scanned);
    for &(t_idx, top3) in &cache.clean_dst_entries {
        if let Some(gen_slot) = dst_gen.get_mut(t_idx) {
            *gen_slot = dst_gen_cur;
        }
        if let Some(slot) = best_to_dst.get_mut(t_idx) {
            *slot = top3;
        }
    }

    let mut dst_reachability_changed = false;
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
            *gen_slot = dst_gen_cur;
        }
        if let Some(slot) = best_to_dst.get_mut(dm.t_idx) {
            *slot = slots;
        }
    }

    // 3. Forward 1-hop scan from src (O(1) copy when clean; cached dirty replay otherwise).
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
        CachedOutgoing::WithDirty {
            hub_filter,
            incident,
            clean_rates,
        } => {
            collect_outgoing_from_dirty_cache(
                view,
                src,
                dst,
                TOP_DST_POOLS_PER_MID,
                *hub_filter,
                incident,
                &cache.mutated_union,
                clean_rates,
                None,
                pools_scanned,
                &mut src_out,
                arena,
                depth,
                screen,
                pricer.as_deref_mut(),
                hop_cache.as_deref_mut(),
            );
        }
    }

    // 2-hop paths: src -> mid1 -> dst.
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

    // 3-hop (and optional 4-hop) paths reusing clean hop-2 hub expansions when valid.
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
        let can_use_clean_hop2 = max_hops >= 4 || !dst_reachability_changed;
        for &(mid1, pid1, score1) in &src_out {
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

#[expect(
    clippy::too_many_arguments,
    reason = "helper looking up cached clean neighbor net rates before falling back to quoting"
)]
fn lookup_or_quote_neighbor_rate<'s>(
    view: SnapshotView<'s>,
    pid: PoolId,
    from: TokenId,
    tok: TokenId,
    cleanliness: PoolCleanliness,
    clean_rates: &[(TokenId, PoolId, u64)],
    record_clean_rates: Option<&mut Vec<(TokenId, PoolId, u64)>>,
    screen: Option<DirectScreenContext>,
    pricer: Option<&mut ResolvedGasPricer<'_>>,
    hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
) -> u64 {
    if cleanliness == PoolCleanliness::Clean
        && let Some(&(_, _, cached)) = clean_rates.iter().find(|&&(t, p, _)| t == tok && p == pid)
    {
        return cached;
    }
    let rate = neighbor_net_rate(view, pid, from, tok, screen, pricer, hop_cache);
    if cleanliness == PoolCleanliness::Clean
        && let Some(record) = record_clean_rates
    {
        record.push((tok, pid, rate));
    }
    rate
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "replays cached clean/dirty outgoing frontier scan with bit-exact parity to collect_best_outgoing_neighbors"
)]
fn collect_outgoing_from_dirty_cache<'a, 's>(
    view: SnapshotView<'s>,
    from: TokenId,
    avoid_token: TokenId,
    max_per_neighbor: usize,
    hub_filter: HubFilterMode,
    incident: &[CachedIncidentPool],
    mutated_union: &[PoolId],
    clean_rates: &[(TokenId, PoolId, u64)],
    mut record_clean_rates: Option<&mut Vec<(TokenId, PoolId, u64)>>,
    pools_scanned: &mut u32,
    out: &mut BumpVec<'a, (TokenId, PoolId, u64)>,
    arena: &'a Bump,
    depth: DepthMode,
    screen: Option<DirectScreenContext>,
    mut pricer: Option<&mut ResolvedGasPricer<'_>>,
    mut hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
) {
    const HUB_RATE_SHORTLIST_CAP: usize = 48;

    let prefer_hubs = hub_filter == HubFilterMode::PreferHubs;
    let snapshot = view.snapshot();
    let per_tok_cap = max_per_neighbor.max(1);
    let total_cap = MAX_HUB_OUT_EDGES.saturating_mul(per_tok_cap).min(32);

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

    for &entry in incident {
        if prefer_hubs && !entry.is_hub && candidates.len() >= total_cap {
            continue;
        }
        let Some(tokens) = snapshot.csr.tokens_for_pool(entry.pid) else {
            continue;
        };
        *pools_scanned = pools_scanned.saturating_add(1);
        let base_score = match entry.cleanliness {
            PoolCleanliness::Dirty => depth.score(view, entry.pid),
            PoolCleanliness::Clean => entry.base_depth,
        };
        if base_score == 0 {
            continue;
        }
        let hub_bonus = if entry.is_hub { base_score / 4 } else { 0 };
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
            if cand_can_enter {
                insert_neighbor(
                    &mut candidates,
                    (tok, entry.pid, score),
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
                            (tok, entry.pid, score, base_score),
                            shortlist_per_tok,
                            HUB_RATE_SHORTLIST_CAP,
                        );
                        if rate_shortlist.len() >= HUB_RATE_SHORTLIST_CAP {
                            min_shortlist_score =
                                rate_shortlist.iter().map(|e| e.2).min().unwrap_or(0);
                        }
                    }
                } else {
                    let rate = lookup_or_quote_neighbor_rate(
                        view,
                        entry.pid,
                        from,
                        tok,
                        entry.cleanliness,
                        clean_rates,
                        record_clean_rates.as_deref_mut(),
                        screen,
                        pricer.as_deref_mut(),
                        hop_cache.as_deref_mut(),
                    );
                    if rate != 0 {
                        insert_neighbor_with_depth(
                            &mut rated,
                            (tok, entry.pid, rate, base_score),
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
            let cleanliness = if mutated_union.contains(&pid) {
                PoolCleanliness::Dirty
            } else {
                PoolCleanliness::Clean
            };
            let rate = lookup_or_quote_neighbor_rate(
                view,
                pid,
                from,
                tok,
                cleanliness,
                clean_rates,
                record_clean_rates.as_deref_mut(),
                screen,
                pricer.as_deref_mut(),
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

fn neighbor_net_rate<'s>(
    view: SnapshotView<'s>,
    pool: PoolId,
    from: TokenId,
    to: TokenId,
    screen: Option<DirectScreenContext>,
    pricer: Option<&mut ResolvedGasPricer<'_>>,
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
    direct_pool_net_rate_score(view, pool, from, to, Some(screen), pricer, hop_cache)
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

/// Computes a direct-pool gas-adjusted net execution rate score (read-only `quote_pool_swap` at
/// probe size minus estimated leg execution + L1 DA gas cost in `dst` units).
fn direct_pool_net_rate_score<'s>(
    view: SnapshotView<'s>,
    pid: PoolId,
    src: TokenId,
    dst: TokenId,
    screen: Option<DirectScreenContext>,
    pricer: Option<&mut ResolvedGasPricer<'_>>,
    mut hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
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
        let res = hop_cache.as_deref_mut().map_or_else(
            || view.quote_swap_for_execution(pid, src, dst, probe),
            |cache| cache.quote_swap(pid, src, dst, probe),
        );
        if let Ok(q) = res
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
        let Ok(fee_wei) = estimate_screen_fee(snapshot, ctx.gas, quote.estimated_gas, bytes) else {
            return 0;
        };
        let fee_res = pricer.map_or_else(
            || crate::gas::convert_wei_fee_to_token_units_ceil(snapshot, fee_wei, dst),
            |p| p.convert_wei_to_token_units_ceil(fee_wei, dst),
        );
        let Ok(fee) = fee_res else {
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
                assert_eq!(
                    sub_cached.pools_scanned,
                    sub_ref.pools_scanned,
                    "Stage1PrefixCache pools_scanned mismatch (max_hops={max_hops}, screen={})",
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
}
