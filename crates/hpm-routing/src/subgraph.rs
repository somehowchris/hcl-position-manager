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
use hpm_domain::{Chain, ProtocolId, ProtocolIdMask};
use hpm_pool_state::{
    ClmmFlavor, ClmmSoA, PoolFlags, PoolId, PoolKindTag, PoolSnapshot, SubgraphFilterFlags, TokenId,
};
use roaring::RoaringBitmap;
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::gas::{GasContext, convert_wei_fee_to_token_units_ceil, estimate_screen_fee};
use crate::num::pow10_u256;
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
        }
    }

    /// Creates a scratchpad with an explicit initial byte capacity.
    #[must_use]
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            arena: Bump::with_capacity(bytes),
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
        let mut filtered = RoaringBitmap::new();
        for pid_u32 in &eligible {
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
            if !exclude_protocol_ids.contains(protocol_id) {
                filtered.insert(pid_u32);
            }
        }
        eligible = filtered;
    }
    eligible
}

/// Keeps only pools with verified code and executable catalog provenance.
pub fn retain_executable_venues(snapshot: &PoolSnapshot, eligible: &mut RoaringBitmap) {
    use hpm_protocols::amm_registry::{
        AMM_VENUES, factory_registry_for_protocol_wire, is_executable_descriptor,
    };
    let Ok(chain) = Chain::from_chain_id(snapshot.header.chain_id) else {
        eligible.clear();
        return;
    };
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
            let exact = AMM_VENUES.iter().any(|venue| {
                venue.chain == chain
                    && venue.protocol_id == meta.protocol_id
                    && venue.version == meta.version
                    && venue.wire_abi == meta.wire_abi
                    && venue.pool_kind == loc.protocol_tag
                    && venue.factory_or_vault == anchor
                    && is_executable_descriptor(venue)
            });
            !exact
                && factory_registry_for_protocol_wire(chain, meta.protocol_id, meta.wire_abi)
                    .is_none()
        })
        .collect();
    for pool in rejected {
        eligible.remove(pool);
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
    let arena = scratch.bump();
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
            enumerate_paths(
                snapshot,
                eligible,
                query,
                arena,
                &mut paths,
                &mut pools_scanned,
            );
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
                        snapshot,
                        &kind_eligible,
                        query,
                        arena,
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
    fn score(self, snapshot: &PoolSnapshot, pid: PoolId) -> u64 {
        let score = normalized_pool_score(snapshot, pid);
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

/// Enumerates direct and bounded multi-hop `src -> dst` paths over `eligible` into the bounded
/// `paths` set, unioning Top-16 depth + Top-12 gas-adjusted net-rate direct pools (up to 24) and
/// keeping `Top-3` parallel pools per `(mid -> dst)` hop token (`SPEC-06 §5.1`).
#[expect(
    clippy::too_many_lines,
    reason = "single-pass arena-scoped bounded K-hop CSR traversal keeps all BumpVec lifetimes local"
)]
fn enumerate_paths(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    query: PathQuery,
    arena: &Bump,
    paths: &mut SmallVec<[CandidatePath; MAX_CANDIDATE_PATHS]>,
    pools_scanned: &mut u32,
) {
    let PathQuery {
        src,
        dst,
        max_hops,
        screen,
        depth,
    } = query;
    let num_tokens = usize::try_from(snapshot.csr.num_tokens).unwrap_or(0);

    // 1. Direct 1-hop pools between src and dst:
    //    Union Top-16 by normalized depth + Top-12 by gas-adjusted net rate (cap MAX_DIRECT_POOLS = 24).
    let mut direct_by_depth: BumpVec<'_, (PoolId, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_DEPTH_POOLS, arena);
    let mut direct_by_rate: BumpVec<'_, (PoolId, u64, u64)> =
        BumpVec::with_capacity_in(MAX_DIRECT_RATE_POOLS, arena);

    if let Some(src_pools) = snapshot.pools_for_token(src) {
        for &pid in src_pools {
            if !eligible.contains(pid.0) {
                continue;
            }
            *pools_scanned = pools_scanned.saturating_add(1);
            if let Some(tokens) = snapshot.csr.tokens_for_pool(pid)
                && tokens.contains(&dst)
            {
                let depth_score = depth.score(snapshot, pid);
                if depth_score > 0 {
                    insert_top_k_bump(
                        &mut direct_by_depth,
                        (pid, depth_score),
                        MAX_DIRECT_DEPTH_POOLS,
                    );
                }
                let net_rate_score = direct_pool_net_rate_score(snapshot, pid, src, dst, screen);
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

    // 2. Bounded multi-hop reachability (2..=max_hops) with bidirectional hub-pruned BFS in arena
    //    and Top-3 parallel pools per `(mid -> dst)` edge.
    if max_hops >= 2 {
        let empty_top3 = [(PoolId(u32::MAX), 0u64); TOP_DST_POOLS_PER_MID];
        let mut best_to_dst: BumpVec<'_, [(PoolId, u64); TOP_DST_POOLS_PER_MID]> =
            BumpVec::from_iter_in(core::iter::repeat_n(empty_top3, num_tokens), arena);

        let mut rate_to_dst =
            BumpVec::from_iter_in(core::iter::repeat_n(empty_top3, num_tokens), arena);

        // Backward 1-hop scan from dst: record Top-3 direct pools (mid -> dst) for every neighbor mid.
        if let Some(dst_pools) = snapshot.pools_for_token(dst) {
            for &pid in dst_pools {
                if !eligible.contains(pid.0) {
                    continue;
                }
                *pools_scanned = pools_scanned.saturating_add(1);
                let score = depth.score(snapshot, pid);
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
                    if let Some(top3) = best_to_dst.get_mut(t_idx) {
                        insert_top3(top3, pid, score);
                    }
                    if let Some(top_rate) = rate_to_dst.get_mut(t_idx) {
                        let rate = neighbor_net_rate(snapshot, pid, tok, dst, screen);
                        if rate > 0 {
                            insert_top3(top_rate, pid, rate);
                        }
                    }
                }
            }
        }

        for (depth_slots, rate_slots) in best_to_dst.iter_mut().zip(&rate_to_dst) {
            // Reserve one edge for the fee-adjusted shortlist when it differs from the depth leaders.
            if let Some(&(pid, rate)) = rate_slots.iter().find(|&&(pid, score)| {
                score > 0 && !depth_slots.iter().any(|&(existing, _)| existing == pid)
            }) && let Some(last) = depth_slots.last_mut()
            {
                *last = (pid, depth.score(snapshot, pid).max(u64::from(rate > 0)));
            }
        }

        // Forward 1-hop scan from src: record top outgoing edges (src -> mid1), retaining up to
        // Top-3 parallel pools per intermediate token so shared singletons (UniV4/Balancer/Ekubo)
        // and 1st-hop splits survive into Stage-2/3!
        let mut src_out: BumpVec<'_, (TokenId, PoolId, u64)> =
            BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES.saturating_mul(2), arena);
        collect_best_outgoing_neighbors(
            snapshot,
            eligible,
            src,
            dst,
            TOP_DST_POOLS_PER_MID,
            pools_scanned,
            &mut src_out,
            arena,
            depth,
            screen,
        );

        // 2-hop paths: src -> mid1 -> dst (across Top-3 parallel pools on mid1 -> dst!).
        for &(mid1, pid1, score1) in &src_out {
            let Ok(m1_idx) = usize::try_from(mid1.0) else {
                continue;
            };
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
        if max_hops >= 3 {
            let mut hop2_edges: BumpVec<'_, (TokenId, PoolId, u64)> =
                BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES, arena);

            for &(mid1, pid1, score1) in &src_out {
                hop2_edges.clear();
                collect_best_outgoing_neighbors(
                    snapshot,
                    eligible,
                    mid1,
                    src,
                    1,
                    pools_scanned,
                    &mut hop2_edges,
                    arena,
                    depth,
                    screen.map(|ctx| DirectScreenContext {
                        amount_in: U256::ZERO,
                        ..ctx
                    }),
                );

                for &(mid2, pid2, score2) in &hop2_edges {
                    if mid2 == src || mid2 == dst || mid2 == mid1 || pid2 == pid1 {
                        continue;
                    }
                    let Ok(m2_idx) = usize::try_from(mid2.0) else {
                        continue;
                    };
                    if let Some(top3) = best_to_dst.get(m2_idx) {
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
                        let mut hop3_edges: BumpVec<'_, (TokenId, PoolId, u64)> =
                            BumpVec::with_capacity_in(8, arena);
                        collect_best_outgoing_neighbors(
                            snapshot,
                            eligible,
                            mid2,
                            mid1,
                            1,
                            pools_scanned,
                            &mut hop3_edges,
                            arena,
                            depth,
                            screen.map(|ctx| DirectScreenContext {
                                amount_in: U256::ZERO,
                                ..ctx
                            }),
                        );
                        for &(mid3, pid3, score3) in hop3_edges.iter().take(6) {
                            if mid3 == src
                                || mid3 == dst
                                || mid3 == mid1
                                || mid3 == mid2
                                || pid3 == pid1
                                || pid3 == pid2
                            {
                                continue;
                            }
                            let Ok(m3_idx) = usize::try_from(mid3.0) else {
                                continue;
                            };
                            if let Some(top3) = best_to_dst.get(m3_idx) {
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
fn insert_top3(slots: &mut [(PoolId, u64); TOP_DST_POOLS_PER_MID], pid: PoolId, score: u64) {
    if score == 0 {
        return;
    }
    // Update in place if this pool is already tracked.
    for slot in slots.iter_mut() {
        if slot.0 == pid {
            if score > slot.1 {
                slot.1 = score;
            }
            sort_top3(slots);
            return;
        }
    }
    let Some(last) = slots.last_mut() else {
        return;
    };
    if score > last.1 || (score == last.1 && pid.0 < last.0.0) {
        *last = (pid, score);
        sort_top3(slots);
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

/// Scans incident eligible pools of `from` in CSR and retains up to `max_per_neighbor` parallel
/// pools per distinct neighbor token `(next_token, pool_id, score)` inside `arena`.
#[expect(
    clippy::too_many_arguments,
    reason = "arena-scoped CSR frontier scan taking borrowed snapshot, bitmap, limits, and BumpVec"
)]
fn collect_best_outgoing_neighbors<'a>(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    from: TokenId,
    avoid_token: TokenId,
    max_per_neighbor: usize,
    pools_scanned: &mut u32,
    out: &mut BumpVec<'a, (TokenId, PoolId, u64)>,
    arena: &'a Bump,
    depth: DepthMode,
    screen: Option<DirectScreenContext>,
) {
    let Some(incident) = snapshot.pools_for_token(from) else {
        return;
    };

    let per_tok_cap = max_per_neighbor.max(1);
    let total_cap = MAX_HUB_OUT_EDGES.saturating_mul(per_tok_cap).min(32);

    // High-degree hub fast path: when touching > 64 pools, prioritize hub-incident pools first.
    let prefer_hubs = incident.len() > 64;
    let mut candidates: BumpVec<'a, (TokenId, PoolId, u64)> =
        BumpVec::with_capacity_in(total_cap.saturating_mul(2), arena);

    let mut rated = BumpVec::with_capacity_in(total_cap, arena);
    for &pid in incident {
        if !eligible.contains(pid.0) {
            continue;
        }
        if prefer_hubs
            && !snapshot.bitmaps.touching_hubs.contains(pid.0)
            && candidates.len() >= total_cap
        {
            continue;
        }
        *pools_scanned = pools_scanned.saturating_add(1);
        let base_score = depth.score(snapshot, pid);
        if base_score == 0 {
            continue;
        }
        let hub_bonus = if snapshot.bitmaps.touching_hubs.contains(pid.0) {
            base_score / 4
        } else {
            0
        };
        let score = base_score.saturating_add(hub_bonus);

        let Some(tokens) = snapshot.csr.tokens_for_pool(pid) else {
            continue;
        };
        for &tok in tokens {
            if tok == from || tok == avoid_token {
                continue;
            }
            insert_neighbor(&mut candidates, (tok, pid, score), per_tok_cap, total_cap);
            let rate = neighbor_net_rate(snapshot, pid, from, tok, screen);
            if rate != 0 {
                insert_neighbor(&mut rated, (tok, pid, rate), per_tok_cap, total_cap);
            }
        }
    }

    candidates.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    out.extend_from_slice(&candidates);
    rated.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    for &(token, pool, _) in &rated {
        if !out.iter().any(|&(t, p, _)| t == token && p == pool) {
            out.push((token, pool, depth.score(snapshot, pool).max(1)));
        }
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

fn neighbor_net_rate(
    snapshot: &PoolSnapshot,
    pool: PoolId,
    from: TokenId,
    to: TokenId,
    screen: Option<DirectScreenContext>,
) -> u64 {
    let Some(mut screen) = screen else {
        return 0;
    };
    if screen.amount_in.is_zero() {
        let decimals = snapshot
            .token_meta(from)
            .map_or(18, |meta| meta.decimals.min(36));
        screen.amount_in = pow10_u256(decimals).unwrap_or_else(|| U256::from(1_000_000_u64));
    }
    direct_pool_net_rate_score(snapshot, pool, from, to, Some(screen))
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
fn direct_pool_net_rate_score(
    snapshot: &PoolSnapshot,
    pid: PoolId,
    src: TokenId,
    dst: TokenId,
    screen: Option<DirectScreenContext>,
) -> u64 {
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
        if let Ok(q) =
            hpm_protocols::math::quote_pool_swap_for_execution(snapshot, pid, src, dst, probe)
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
        let Ok(fee) = estimate_screen_fee(snapshot, ctx.gas, quote.estimated_gas, bytes)
            .and_then(|fee| convert_wei_fee_to_token_units_ceil(snapshot, fee, dst))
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

/// Decimal- and price-hint-normalized O(1) pool depth score across all 14 [`PoolKindTag`]
/// partitions (`SPEC-06 §5.1`, zero heap allocations).
///
/// Uses `TokenMeta::{decimals, base_price_hint_e18}` in full `U512` precision so deep 6-decimal
/// USDC or 8-decimal WBTC pools strictly outrank 18-decimal dust pools, falling back gracefully
/// to decimal-normalized log-mantissa compression when `base_price_hint_e18 == 0`.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive 14-family PoolKindTag normalized depth dispatch table"
)]
pub fn normalized_pool_score(snapshot: &PoolSnapshot, pid: PoolId) -> u64 {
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
            let r0 = snapshot.uni_v2.reserve0.get(row).copied().unwrap_or(0);
            let r1 = snapshot.uni_v2.reserve1.get(row).copied().unwrap_or(0);
            if r0 == 0 || r1 == 0 {
                return 0;
            }
            normalized_pair_score(
                snapshot,
                pool_tokens,
                U256::from(r0),
                U256::from(r1),
                PairLiquidityMode::RequireBothSides,
            )
        }
        PoolKindTag::AeroV2 => {
            let r0 = snapshot
                .aero_v2
                .reserve0
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            let r1 = snapshot
                .aero_v2
                .reserve1
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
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
        PoolKindTag::UniV3 => {
            clmm_normalized_depth_score(snapshot, &snapshot.uni_v3, row, pool_tokens)
        }
        PoolKindTag::AeroCl => {
            clmm_normalized_depth_score(snapshot, &snapshot.aero_cl, row, pool_tokens)
        }
        PoolKindTag::UniV4 => {
            let policy = snapshot.uni_v4.hook_policy.get(row).copied();
            if matches!(policy, Some(hpm_pool_state::HookPolicy::Denied) | None) {
                return 0;
            }
            clmm_normalized_depth_score(snapshot, &snapshot.uni_v4.clmm, row, pool_tokens)
        }
        PoolKindTag::CurveNg => {
            let Some(&range) = snapshot.curve_ng.coin_range.get(row) else {
                return 0;
            };
            normalized_slice_score(snapshot, pool_tokens, &snapshot.curve_ng.balances, range)
        }
        PoolKindTag::Balancer => {
            let Some(&range) = snapshot.balancer.token_range.get(row) else {
                return 0;
            };
            normalized_slice_score(snapshot, pool_tokens, &snapshot.balancer.balances, range)
        }
        PoolKindTag::Pendle => {
            let expiry = snapshot.pendle.expiry.get(row).copied().unwrap_or(0);
            if snapshot.header.timestamp >= expiry {
                return 0;
            }
            let pt = snapshot.pendle.total_pt.get(row).copied().unwrap_or(0);
            let sy = snapshot.pendle.total_sy.get(row).copied().unwrap_or(0);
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
            let assets = snapshot
                .erc4626
                .total_assets
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            if !assets.is_zero() {
                return asset_tid.map_or_else(
                    || compress_u256_depth(assets),
                    |tid| normalized_single_token_score(snapshot, tid, assets),
                );
            }
            // Empty / newly launched ERC-4626 vaults with active deposits (`max_deposit > 0`)
            // remain routable on the deposit edge and MUST NOT be pruned as dead pools!
            if pause != Some(hpm_pool_state::VaultPauseState::DepositsPaused) {
                let max_dep = snapshot
                    .erc4626
                    .max_deposit
                    .get(row)
                    .map_or(U256::ZERO, |v| v.to_u256());
                if !max_dep.is_zero() {
                    return asset_tid.map_or_else(
                        || compress_u256_depth(max_dep),
                        |tid| normalized_single_token_score(snapshot, tid, max_dep),
                    );
                }
            }
            0
        }
        PoolKindTag::CurveCrypto => {
            let Some(&range) = snapshot.curve_crypto.coin_range.get(row) else {
                return 0;
            };
            normalized_slice_score(
                snapshot,
                pool_tokens,
                &snapshot.curve_crypto.balances,
                range,
            )
        }
        PoolKindTag::GyroElliptic => {
            let Some(&range) = snapshot.gyro.token_range.get(row) else {
                return 0;
            };
            normalized_slice_score(snapshot, pool_tokens, &snapshot.gyro.balances, range)
        }
        PoolKindTag::DiscreteBin => {
            let Some(&range) = snapshot.discrete_bin.bin_page_range.get(row) else {
                return 0;
            };
            let Some((_, bins_x, bins_y)) = snapshot.discrete_bin.bins.page(range) else {
                return 0;
            };
            let sum_x: u128 = bins_x.iter().copied().fold(0u128, u128::saturating_add);
            let sum_y: u128 = bins_y.iter().copied().fold(0u128, u128::saturating_add);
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
            let r0 = snapshot
                .proactive_pmm
                .reserve0
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            let r1 = snapshot
                .proactive_pmm
                .reserve1
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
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
            let r0 = snapshot
                .shifted_cp
                .real_r0
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            let r1 = snapshot
                .shifted_cp
                .real_r1
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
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

/// Computes `(priced_value_e36_opt, unit_value_e36)` for a positive token balance in `U512`
/// precision without ever truncating tiny positive synthetic balances to zero.
fn token_normalized_value_u512(
    snapshot: &PoolSnapshot,
    tid: TokenId,
    amount: U256,
) -> (Option<U512>, U512) {
    if amount.is_zero() {
        return (None, U512::ZERO);
    }
    let meta = snapshot.token_meta(tid);
    let decimals = meta.map_or(18u8, |m| m.decimals);
    let hint = meta.map_or(0u128, |m| m.base_price_hint_e18);

    // Scale to 10^(36 - decimals) in U512 so 0..=36 decimals never truncate to 0!
    let base = U512::from(amount);
    let unit_e36 = if decimals <= 36 {
        let pow = pow10_u256(36u8.saturating_sub(decimals)).unwrap_or_else(|| U256::from(1u64));
        base.saturating_mul(U512::from(pow))
    } else {
        let pow = pow10_u256(decimals.saturating_sub(36)).unwrap_or_else(|| U256::from(1u64));
        base.checked_div(U512::from(pow))
            .unwrap_or(U512::ZERO)
            .max(U512::from(1u64))
    };

    if hint > 0 {
        let priced = unit_e36
            .saturating_mul(U512::from(hint))
            .max(U512::from(1u64));
        (Some(priced), unit_e36.max(U512::from(1u64)))
    } else {
        (None, unit_e36.max(U512::from(1u64)))
    }
}

fn normalized_single_token_score(snapshot: &PoolSnapshot, tid: TokenId, amount: U256) -> u64 {
    let (priced, unit) = token_normalized_value_u512(snapshot, tid, amount);
    compress_u512_depth(priced.unwrap_or(unit))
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
    let (p0, u0) = token_normalized_value_u512(snapshot, t0, r0);
    let (p1, u1) = token_normalized_value_u512(snapshot, t1, r1);
    let chosen = match (p0, p1) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => {
            if !u0.is_zero() && !u1.is_zero() {
                u0.min(u1)
            } else {
                u0.max(u1)
            }
        }
    };
    compress_u512_depth(chosen)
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
        let (p, u) = token_normalized_value_u512(snapshot, tid, bal);
        if let Some(pv) = p {
            min_priced = Some(min_priced.map_or(pv, |cur| cur.min(pv)));
        }
        min_unit = Some(min_unit.map_or(u, |cur| cur.min(u)));
    }
    compress_u512_depth(min_priced.or(min_unit).unwrap_or(U512::ZERO))
}

/// Computes decimal- and USD-normalized CLMM depth score from active virtual reserves,
/// preserving active tick-gap pools (`liquidity == 0`) with nonzero adjacent initialized ticks!
fn clmm_normalized_depth_score(
    snapshot: &PoolSnapshot,
    clmm: &ClmmSoA,
    row: usize,
    pool_tokens: &[TokenId],
) -> u64 {
    let active_liq = clmm.liquidity.get(row).copied().unwrap_or(0);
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

    let sqrt_p = clmm
        .sqrt_price_x96
        .get(row)
        .map_or(U256::ZERO, |v| v.to_u256());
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
fn compress_u256_depth(v: U256) -> u64 {
    if v.is_zero() {
        return 0;
    }
    let bit_len = u64::try_from(v.bit_len()).unwrap_or(256);
    let top_word = if bit_len > 52 {
        let shift = usize::try_from(bit_len.saturating_sub(52)).unwrap_or(0);
        v.wrapping_shr(shift).as_limbs()[0] & 0x000F_FFFF_FFFF_FFFF
    } else {
        let shift = u32::try_from(52u64.saturating_sub(bit_len)).unwrap_or(0);
        v.as_limbs()[0].wrapping_shl(shift) & 0x000F_FFFF_FFFF_FFFF
    };
    (bit_len << 52) | top_word
}

/// Monotone log-mantissa compression (`U512 -> u64`) preserving strict ordering across 0..=512 bits.
#[inline]
fn compress_u512_depth(v: U512) -> u64 {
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
