//! Stage 1 — Roaring Bitmap + CSR Subgraph Pruning inside a reusable `bumpalo::Bump` scratchpad
//! (`SPEC-06 §3.4 & §5.1`, `< 5 µs` bitmap pruning).
//!
//! Eligibility may be narrowed further by a caller allowlist of pools, and candidate paths may be
//! held to one pool kind per path ([`PathFamilies`], design §5.5).

use bumpalo::Bump;
use bumpalo::collections::Vec as BumpVec;
use hpm_pool_state::{PoolId, PoolKindTag, PoolSnapshot, SubgraphFilterFlags, TokenId};
use roaring::RoaringBitmap;
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::types::ProtocolMask;

/// Maximum candidate pools retained for Stage-2 convex optimization (`SPEC-06 §5.1`).
pub const MAX_CANDIDATE_POOLS: usize = 32;

/// Maximum simple candidate paths retained for Stage-2/3 split optimization (`SPEC-06 §5.1`).
pub const MAX_CANDIDATE_PATHS: usize = 24;

/// Maximum direct parallel 1-hop pools retained between `(src, dst)` before multi-hop expansion.
const MAX_DIRECT_POOLS: usize = 12;

/// Maximum best pools explored per intermediate frontier token to bound high-degree hub scans.
const MAX_HUB_OUT_EDGES: usize = 16;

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
    /// Creates a new reusable scratchpad pre-sized for a 32-pool / 24-path subgraph solve.
    #[must_use]
    pub fn new() -> Self {
        Self {
            arena: Bump::with_capacity(64 * 1024),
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

/// Pool kinds one candidate path may chain (design §5.5).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed path-shape policy: any pool kinds, or one pool kind per path"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathFamilies {
    /// Any pool kind may follow any other along a path.
    Mixed,
    /// Every hop of a path uses the pool kind of its first hop (command-batch venues, where
    /// chaining two kinds is unproven). Kinds are compared as opaque tags, never named.
    Single,
}

impl PathFamilies {
    /// Whether a path made of `hops` is admissible on `snapshot` under this policy. A hop whose
    /// pool has no CSR locator is never admissible under [`Self::Single`].
    #[must_use]
    pub fn admits(self, snapshot: &PoolSnapshot, hops: &[PathHop]) -> bool {
        match self {
            Self::Mixed => true,
            Self::Single => hops_share_one_pool_kind(snapshot, hops),
        }
    }
}

fn hops_share_one_pool_kind(snapshot: &PoolSnapshot, hops: &[PathHop]) -> bool {
    let mut kinds = hops.iter().map(|hop| {
        snapshot
            .csr
            .locator(hop.pool_id)
            .map(|locator| locator.protocol_tag)
    });
    let Some(Some(first)) = kinds.next() else {
        return false;
    };
    kinds.all(|kind| kind == Some(first))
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
    /// Heuristic liquidity/depth ranking score used strictly for Stage-1 pruning.
    pub heuristic_score: u64,
}

/// Pruned candidate subgraph produced by Stage 1 (`|pools| <= 32`, `|paths| <= 24`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateSubgraph {
    /// Source token.
    pub src: TokenId,
    /// Destination token.
    pub dst: TokenId,
    /// Distinct candidate pools retained (`<= 32`), sorted by `PoolId`.
    pub pools: SmallVec<[PoolId; MAX_CANDIDATE_POOLS]>,
    /// Distinct candidate simple paths (`<= 24`).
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
    let mut eligible = snapshot
        .bitmaps
        .eligible_pools(exclude_protocols.allowed_complement(), filter_flags);
    if let Some(allowed) = allowed_pools {
        eligible &= allowed;
    }
    eligible
}

/// Extracts a bounded candidate subgraph (`|P_cand| <= 32`, `|E_paths| <= 24`) for `(src -> dst)`.
///
/// Uses Roaring bitmap filtering and arena-allocated CSR bounded-`K`-hop bidirectional
/// reachability through hub tokens. Under [`PathFamilies::Single`] the enumeration runs once per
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

    let query = PathQuery { src, dst, max_hops };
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
            // single-kind by construction, and each kind keeps its own best pool per hop token.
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

    // Collect distinct candidate pools (bounded strictly to MAX_CANDIDATE_POOLS = 32), trimming
    // any trailing paths whose pools would exceed the 32-pool budget.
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

/// Source, destination and hop bound of one Stage-1 path enumeration.
#[derive(Clone, Copy)]
struct PathQuery {
    src: TokenId,
    dst: TokenId,
    max_hops: u8,
}

/// Enumerates direct and bounded multi-hop `src -> dst` paths over `eligible` into the bounded
/// `paths` set, keeping the best pool per hop token (`SPEC-06 §5.1`).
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
    let PathQuery { src, dst, max_hops } = query;
    let num_tokens = usize::try_from(snapshot.csr.num_tokens).unwrap_or(0);

    // 1. Direct 1-hop pools between src and dst (keep top MAX_DIRECT_POOLS by fast depth score).
    let mut direct_edges: BumpVec<'_, (PoolId, u64)> = BumpVec::with_capacity_in(16, arena);
    if let Some(src_pools) = snapshot.pools_for_token(src) {
        for &pid in src_pools {
            if !eligible.contains(pid.0) {
                continue;
            }
            *pools_scanned = pools_scanned.saturating_add(1);
            if let Some(tokens) = snapshot.csr.tokens_for_pool(pid)
                && tokens.contains(&dst)
            {
                let score = fast_pool_depth_score(snapshot, pid);
                if score > 0 {
                    insert_top_k_bump(&mut direct_edges, (pid, score), MAX_DIRECT_POOLS);
                }
            }
        }
    }

    for &(pid, score) in &direct_edges {
        let mut hops = SmallVec::new();
        hops.push(PathHop {
            pool_id: pid,
            token_in: src,
            token_out: dst,
        });
        paths.push(CandidatePath {
            hops,
            heuristic_score: score,
        });
    }

    // 2. Bounded multi-hop reachability (2..=max_hops) with bidirectional hub-pruned BFS in arena.
    if max_hops >= 2 {
        let mut best_to_dst: BumpVec<'_, (PoolId, u64)> = BumpVec::from_iter_in(
            core::iter::repeat_n((PoolId(u32::MAX), 0u64), num_tokens),
            arena,
        );
        let mut dst_neighbors: BumpVec<'_, TokenId> = BumpVec::with_capacity_in(32, arena);

        // Backward 1-hop scan from dst: record best direct pool (mid -> dst) for every neighbor mid.
        if let Some(dst_pools) = snapshot.pools_for_token(dst) {
            for &pid in dst_pools {
                if !eligible.contains(pid.0) {
                    continue;
                }
                *pools_scanned = pools_scanned.saturating_add(1);
                let score = fast_pool_depth_score(snapshot, pid);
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
                    if let Some(slot) = best_to_dst.get_mut(t_idx) {
                        if slot.1 == 0 {
                            dst_neighbors.push(tok);
                        }
                        if score > slot.1 {
                            *slot = (pid, score);
                        }
                    }
                }
            }
        }

        // Forward 1-hop scan from src: record top outgoing edges (src -> mid1).
        let mut src_out: BumpVec<'_, (TokenId, PoolId, u64)> =
            BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES, arena);
        collect_best_outgoing_neighbors(
            snapshot,
            eligible,
            src,
            dst,
            pools_scanned,
            &mut src_out,
            arena,
        );

        // 2-hop paths: src -> mid1 -> dst.
        for &(mid1, pid1, score1) in &src_out {
            let Ok(m1_idx) = usize::try_from(mid1.0) else {
                continue;
            };
            if let Some(&(pid2, score2)) = best_to_dst.get(m1_idx)
                && score2 > 0
                && pid1 != pid2
            {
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
                    pools_scanned,
                    &mut hop2_edges,
                    arena,
                );

                for &(mid2, pid2, score2) in &hop2_edges {
                    if mid2 == src || mid2 == dst || mid2 == mid1 || pid2 == pid1 {
                        continue;
                    }
                    let Ok(m2_idx) = usize::try_from(mid2.0) else {
                        continue;
                    };
                    if let Some(&(pid3, score3)) = best_to_dst.get(m2_idx)
                        && score3 > 0
                        && pid3 != pid1
                        && pid3 != pid2
                    {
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

                    // 4-hop expansion ONLY when max_hops == 4 and we still have sparse connectivity.
                    if max_hops >= 4 && paths.len() < MAX_CANDIDATE_PATHS {
                        let mut hop3_edges: BumpVec<'_, (TokenId, PoolId, u64)> =
                            BumpVec::with_capacity_in(8, arena);
                        collect_best_outgoing_neighbors(
                            snapshot,
                            eligible,
                            mid2,
                            mid1,
                            pools_scanned,
                            &mut hop3_edges,
                            arena,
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
                            if let Some(&(pid4, score4)) = best_to_dst.get(m3_idx)
                                && score4 > 0
                                && pid4 != pid1
                                && pid4 != pid2
                                && pid4 != pid3
                            {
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

/// Scans incident eligible pools of `from` in CSR and retains up to [`MAX_HUB_OUT_EDGES`]
/// distinct neighbor tokens `(next_token, best_pool_id, best_score)` inside `arena`.
fn collect_best_outgoing_neighbors<'a>(
    snapshot: &PoolSnapshot,
    eligible: &RoaringBitmap,
    from: TokenId,
    avoid_token: TokenId,
    pools_scanned: &mut u32,
    out: &mut BumpVec<'a, (TokenId, PoolId, u64)>,
    arena: &'a Bump,
) {
    let Some(incident) = snapshot.pools_for_token(from) else {
        return;
    };

    // High-degree hub fast path: when touching > 64 pools, prioritize hub-incident pools first.
    let prefer_hubs = incident.len() > 64;
    let mut candidates: BumpVec<'a, (TokenId, PoolId, u64)> =
        BumpVec::with_capacity_in(MAX_HUB_OUT_EDGES.saturating_mul(2), arena);

    for &pid in incident {
        if !eligible.contains(pid.0) {
            continue;
        }
        if prefer_hubs
            && !snapshot.bitmaps.touching_hubs.contains(pid.0)
            && candidates.len() >= MAX_HUB_OUT_EDGES
        {
            continue;
        }
        *pools_scanned = pools_scanned.saturating_add(1);
        let base_score = fast_pool_depth_score(snapshot, pid);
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
            if let Some(existing) = candidates.iter_mut().find(|entry| entry.0 == tok) {
                if score > existing.2 {
                    *existing = (tok, pid, score);
                }
            } else if candidates.len() < MAX_HUB_OUT_EDGES {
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
    }

    candidates.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    out.extend_from_slice(&candidates);
}

fn insert_top_k_bump(buf: &mut BumpVec<'_, (PoolId, u64)>, item: (PoolId, u64), k: usize) {
    if buf.len() < k {
        buf.push(item);
        return;
    }
    if let Some((min_idx, min_item)) = buf.iter().enumerate().min_by_key(|(_, entry)| entry.1)
        && item.1 > min_item.1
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
    if let Some((min_idx, min_path)) = paths
        .iter()
        .enumerate()
        .min_by_key(|(_, p)| p.heuristic_score)
        && candidate.heuristic_score > min_path.heuristic_score
        && let Some(slot) = paths.get_mut(min_idx)
    {
        *slot = candidate;
    }
}

/// O(1) cache-local liquidity depth score for Stage-1 subgraph pruning (zero allocations).
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive 9-family PoolKindTag SoA dispatch table"
)]
pub fn fast_pool_depth_score(snapshot: &PoolSnapshot, pid: PoolId) -> u64 {
    let Some(loc) = snapshot.csr.locator(pid) else {
        return 0;
    };
    let Ok(row) = usize::try_from(loc.row_index) else {
        return 0;
    };
    match loc.protocol_tag {
        PoolKindTag::UniV2 => {
            let r0 = snapshot.uni_v2.reserve0.get(row).copied().unwrap_or(0);
            let r1 = snapshot.uni_v2.reserve1.get(row).copied().unwrap_or(0);
            if r0 == 0 || r1 == 0 {
                return 0;
            }
            compress_u128_depth(r0.min(r1))
        }
        PoolKindTag::AeroV2 => {
            let r0 = snapshot
                .aero_v2
                .reserve0
                .get(row)
                .map_or(alloy_primitives::U256::ZERO, |v| v.to_u256());
            let r1 = snapshot
                .aero_v2
                .reserve1
                .get(row)
                .map_or(alloy_primitives::U256::ZERO, |v| v.to_u256());
            if r0.is_zero() || r1.is_zero() {
                return 0;
            }
            compress_u256_depth(r0.min(r1))
        }
        PoolKindTag::UniV3 => {
            let liq = snapshot.uni_v3.liquidity.get(row).copied().unwrap_or(0);
            compress_u128_depth(liq)
        }
        PoolKindTag::AeroCl => {
            let liq = snapshot.aero_cl.liquidity.get(row).copied().unwrap_or(0);
            compress_u128_depth(liq)
        }
        PoolKindTag::UniV4 => {
            let policy = snapshot.uni_v4.hook_policy.get(row).copied();
            if matches!(policy, Some(hpm_pool_state::HookPolicy::Denied) | None) {
                return 0;
            }
            let liq = snapshot
                .uni_v4
                .clmm
                .liquidity
                .get(row)
                .copied()
                .unwrap_or(0);
            compress_u128_depth(liq)
        }
        PoolKindTag::CurveNg => {
            let Some(&range) = snapshot.curve_ng.coin_range.get(row) else {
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
            let Some(slice) = snapshot.curve_ng.balances.get(start..end) else {
                return 0;
            };
            let mut min_bal = alloy_primitives::U256::MAX;
            for b in slice {
                min_bal = min_bal.min(b.to_u256());
            }
            if min_bal == alloy_primitives::U256::MAX || min_bal.is_zero() {
                return 0;
            }
            compress_u256_depth(min_bal)
        }
        PoolKindTag::Balancer => {
            let Some(&range) = snapshot.balancer.token_range.get(row) else {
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
            let Some(slice) = snapshot.balancer.balances.get(start..end) else {
                return 0;
            };
            let mut min_bal = alloy_primitives::U256::MAX;
            for b in slice {
                min_bal = min_bal.min(b.to_u256());
            }
            if min_bal == alloy_primitives::U256::MAX || min_bal.is_zero() {
                return 0;
            }
            compress_u256_depth(min_bal)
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
            compress_u128_depth(pt.unsigned_abs().min(sy.unsigned_abs()))
        }
        PoolKindTag::Erc4626 => {
            let pause = snapshot.erc4626.pause_state.get(row).copied();
            if matches!(
                pause,
                Some(hpm_pool_state::VaultPauseState::FullyPaused) | None
            ) {
                return 0;
            }
            let assets = snapshot
                .erc4626
                .total_assets
                .get(row)
                .map_or(alloy_primitives::U256::ZERO, |v| v.to_u256());
            if assets.is_zero() {
                return 0;
            }
            compress_u256_depth(assets)
        }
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
fn compress_u256_depth(v: alloy_primitives::U256) -> u64 {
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
