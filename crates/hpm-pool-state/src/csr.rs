//! Cache-line-packed Compressed Sparse Row (CSR) bipartite token-pool incidence hypergraph.

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

use crate::ids::{PoolId, PoolLocator, PoolStateError, TokenId};

/// Stack buffer capacity for sorting appended `(TokenId, PoolId)` incidences without heap scratch
/// allocations (covers `<= 16` two-token pools inline).
const INLINE_APPEND_EDGE_CAP: usize = 32;

/// Immutable flat CSR token-pool hypergraph (`SPEC-06 §3.2`).
///
/// Zero `Vec<Vec<_>>` pointer chasing:
/// - Pools incident to token `t` live contiguously at
///   `token_pool_indices[token_offsets[t]..token_offsets[t + 1]]`.
/// - Tokens belonging to pool `p` live contiguously at
///   `pool_token_indices[pool_offsets[p]..pool_offsets[p + 1]]`.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct PoolGraphCsr {
    /// Total distinct dense tokens.
    pub num_tokens: u32,
    /// Total distinct dense pools.
    pub num_pools: u32,
    /// Length = `num_tokens + 1`.
    pub token_offsets: Vec<u32>,
    /// Flat adjacency list of pools touching each token.
    pub token_pool_indices: Vec<PoolId>,
    /// Length = `num_pools + 1`.
    pub pool_offsets: Vec<u32>,
    /// Flat adjacency list of tokens participating in each pool.
    pub pool_token_indices: Vec<TokenId>,
    /// Flat lookup from `PoolId` -> `(ProtocolTag, PoolFlags, row_index)`.
    pub pool_locator: Vec<PoolLocator>,
}

impl PoolGraphCsr {
    /// Constructs a validated CSR hypergraph in two linear passes with zero intermediate
    /// per-token heap vectors.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::InvalidGraph`] if `pool_tokens.len() != locators.len()` or any
    /// token ID is `>= num_tokens`, or [`PoolStateError::CapacityExceeded`] on `u32` overflow.
    pub fn build(
        num_tokens: u32,
        pool_tokens: &[&[TokenId]],
        locators: Vec<PoolLocator>,
    ) -> Result<Self, PoolStateError> {
        if pool_tokens.len() != locators.len() {
            return Err(PoolStateError::InvalidGraph(
                "pool_tokens length must equal locators length",
            ));
        }
        let num_pools =
            u32::try_from(pool_tokens.len()).map_err(|_| PoolStateError::CapacityExceeded)?;
        let num_tokens_us =
            usize::try_from(num_tokens).map_err(|_| PoolStateError::CapacityExceeded)?;

        // Pass 1: count token degrees and build pool CSR arrays directly.
        let mut token_degrees = vec![0u32; num_tokens_us];
        let mut pool_offsets = Vec::with_capacity(pool_tokens.len().saturating_add(1));
        let mut total_incidences: usize = 0;
        for tokens in pool_tokens {
            total_incidences = total_incidences
                .checked_add(tokens.len())
                .ok_or(PoolStateError::CapacityExceeded)?;
        }
        let mut pool_token_indices = Vec::with_capacity(total_incidences);
        pool_offsets.push(0);

        for tokens in pool_tokens {
            for &tok in *tokens {
                let t_idx = usize::try_from(tok.0).map_err(|_| PoolStateError::CapacityExceeded)?;
                let deg = token_degrees
                    .get_mut(t_idx)
                    .ok_or(PoolStateError::InvalidGraph("token_id >= num_tokens"))?;
                *deg = deg.checked_add(1).ok_or(PoolStateError::CapacityExceeded)?;
                pool_token_indices.push(tok);
            }
            let off = u32::try_from(pool_token_indices.len())
                .map_err(|_| PoolStateError::CapacityExceeded)?;
            pool_offsets.push(off);
        }

        // Prefix sum for token_offsets.
        let mut token_offsets = Vec::with_capacity(num_tokens_us.saturating_add(1));
        let mut running: u32 = 0;
        token_offsets.push(0);
        for &deg in &token_degrees {
            running = running
                .checked_add(deg)
                .ok_or(PoolStateError::CapacityExceeded)?;
            token_offsets.push(running);
        }

        // Pass 2: scatter PoolIds into flat token_pool_indices using cursor offsets.
        let total_u32_us =
            usize::try_from(running).map_err(|_| PoolStateError::CapacityExceeded)?;
        let mut token_pool_indices = vec![PoolId(0); total_u32_us];
        let mut cursors = token_offsets
            .get(0..num_tokens_us)
            .ok_or(PoolStateError::InvalidGraph("invalid token_offsets"))?
            .to_vec();

        for (pool_idx, tokens) in pool_tokens.iter().enumerate() {
            let pid =
                PoolId(u32::try_from(pool_idx).map_err(|_| PoolStateError::CapacityExceeded)?);
            for &tok in *tokens {
                let t_idx = usize::try_from(tok.0).map_err(|_| PoolStateError::CapacityExceeded)?;
                let cur = cursors
                    .get_mut(t_idx)
                    .ok_or(PoolStateError::InvalidGraph("token cursor out of bounds"))?;
                let pos = usize::try_from(*cur).map_err(|_| PoolStateError::CapacityExceeded)?;
                let slot = token_pool_indices
                    .get_mut(pos)
                    .ok_or(PoolStateError::InvalidGraph("CSR scatter out of bounds"))?;
                *slot = pid;
                *cur = cur.checked_add(1).ok_or(PoolStateError::CapacityExceeded)?;
            }
        }

        Ok(Self {
            num_tokens,
            num_pools,
            token_offsets,
            token_pool_indices,
            pool_offsets,
            pool_token_indices,
            pool_locator: locators,
        })
    }

    /// Appends `new_pool_tokens` and matching `new_locators` to this CSR hypergraph in-place
    /// without re-scanning existing pools, producing bit-for-bit identical arrays to
    /// [`Self::build`] over the concatenated pool list.
    ///
    /// Existing per-token adjacency ranges are shifted in contiguous slices via `copy_within`
    /// from back to front so untouched prefix tokens remain stationary.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::InvalidGraph`] if `new_pool_tokens.len() != new_locators.len()`,
    /// `new_num_tokens < self.num_tokens`, existing CSR arrays have inconsistent lengths or
    /// non-monotonic token offsets, or any new token ID is `>= new_num_tokens`, or
    /// [`PoolStateError::CapacityExceeded`] on `u32` overflow.
    #[expect(
        clippy::too_many_lines,
        reason = "atomic pre-validated in-place CSR append preserving bit-exact build() layout"
    )]
    pub fn append_pools(
        &mut self,
        new_num_tokens: u32,
        new_pool_tokens: &[&[TokenId]],
        new_locators: &[PoolLocator],
    ) -> Result<(), PoolStateError> {
        if new_pool_tokens.len() != new_locators.len() {
            return Err(PoolStateError::InvalidGraph(
                "pool_tokens length must equal locators length",
            ));
        }
        if new_num_tokens < self.num_tokens {
            return Err(PoolStateError::InvalidGraph(
                "new_num_tokens must be >= existing num_tokens",
            ));
        }

        let old_num_tokens_us =
            usize::try_from(self.num_tokens).map_err(|_| PoolStateError::CapacityExceeded)?;
        let old_num_pools_us =
            usize::try_from(self.num_pools).map_err(|_| PoolStateError::CapacityExceeded)?;
        let new_num_tokens_us =
            usize::try_from(new_num_tokens).map_err(|_| PoolStateError::CapacityExceeded)?;
        let added_pools_u32 =
            u32::try_from(new_pool_tokens.len()).map_err(|_| PoolStateError::CapacityExceeded)?;
        let next_num_pools = self
            .num_pools
            .checked_add(added_pools_u32)
            .ok_or(PoolStateError::CapacityExceeded)?;
        let old_token_offsets_len = old_num_tokens_us
            .checked_add(1)
            .ok_or(PoolStateError::CapacityExceeded)?;
        let old_pool_offsets_len = old_num_pools_us
            .checked_add(1)
            .ok_or(PoolStateError::CapacityExceeded)?;
        let next_token_offsets_len = new_num_tokens_us
            .checked_add(1)
            .ok_or(PoolStateError::CapacityExceeded)?;

        if self.token_offsets.len() != old_token_offsets_len
            || self.pool_offsets.len() != old_pool_offsets_len
            || self.pool_locator.len() != old_num_pools_us
            || self.token_pool_indices.len() != self.pool_token_indices.len()
        {
            return Err(PoolStateError::InvalidGraph(
                "existing CSR arrays have inconsistent lengths",
            ));
        }

        let old_incidences = self.token_pool_indices.len();
        let old_incidences_u32 =
            u32::try_from(old_incidences).map_err(|_| PoolStateError::CapacityExceeded)?;
        if self.token_offsets.last().copied() != Some(old_incidences_u32)
            || self.pool_offsets.last().copied() != Some(old_incidences_u32)
        {
            return Err(PoolStateError::InvalidGraph(
                "existing CSR offset tail does not match incidence length",
            ));
        }

        let mut added_incidences: usize = 0;
        for &tokens in new_pool_tokens {
            added_incidences = added_incidences
                .checked_add(tokens.len())
                .ok_or(PoolStateError::CapacityExceeded)?;
        }
        let total_incidences = old_incidences
            .checked_add(added_incidences)
            .ok_or(PoolStateError::CapacityExceeded)?;
        let _total_incidences_u32 =
            u32::try_from(total_incidences).map_err(|_| PoolStateError::CapacityExceeded)?;

        let mut inline_edges = [(TokenId(0), PoolId(0)); INLINE_APPEND_EDGE_CAP];
        let mut heap_edges: Vec<(TokenId, PoolId)> = Vec::new();
        let edges: &mut [(TokenId, PoolId)] = if added_incidences <= INLINE_APPEND_EDGE_CAP {
            inline_edges
                .get_mut(..added_incidences)
                .ok_or(PoolStateError::CapacityExceeded)?
        } else {
            heap_edges.resize(added_incidences, (TokenId(0), PoolId(0)));
            heap_edges.as_mut_slice()
        };

        let mut write_idx: usize = 0;
        for (offset, &tokens) in new_pool_tokens.iter().enumerate() {
            let offset_u32 = u32::try_from(offset).map_err(|_| PoolStateError::CapacityExceeded)?;
            let pid = PoolId(
                self.num_pools
                    .checked_add(offset_u32)
                    .ok_or(PoolStateError::CapacityExceeded)?,
            );
            for &tok in tokens {
                if tok.0 >= new_num_tokens {
                    return Err(PoolStateError::InvalidGraph("token_id >= num_tokens"));
                }
                let slot = edges
                    .get_mut(write_idx)
                    .ok_or(PoolStateError::CapacityExceeded)?;
                *slot = (tok, pid);
                write_idx = write_idx.saturating_add(1);
            }
        }

        edges.sort_unstable_by_key(|&(tok, pid)| (tok.0, pid.0));

        // Pre-validate monotonic existing token_offsets at all touched boundaries before mutating.
        {
            let mut prev_src_end = old_incidences;
            let mut cursor = edges.len();
            while cursor > 0 {
                let Some(&(tok, _)) = edges.get(cursor.saturating_sub(1)) else {
                    break;
                };
                let mut run_start = cursor.saturating_sub(1);
                while run_start > 0 {
                    if let Some(&(prev_tok, _)) = edges.get(run_start.saturating_sub(1))
                        && prev_tok == tok
                    {
                        run_start = run_start.saturating_sub(1);
                    } else {
                        break;
                    }
                }
                let tok_us =
                    usize::try_from(tok.0).map_err(|_| PoolStateError::CapacityExceeded)?;
                let tok_old_end = if tok_us < old_num_tokens_us {
                    let end_u32 = self
                        .token_offsets
                        .get(tok_us.saturating_add(1))
                        .copied()
                        .ok_or(PoolStateError::InvalidGraph("invalid token_offsets"))?;
                    usize::try_from(end_u32).map_err(|_| PoolStateError::CapacityExceeded)?
                } else {
                    old_incidences
                };
                if tok_old_end > prev_src_end {
                    return Err(PoolStateError::InvalidGraph(
                        "non-monotonic existing token_offsets",
                    ));
                }
                prev_src_end = tok_old_end;
                cursor = run_start;
            }
        }

        // All preconditions validated — perform atomic in-place CSR append.
        self.pool_offsets.reserve(new_pool_tokens.len());
        self.pool_token_indices.reserve(added_incidences);
        for &tokens in new_pool_tokens {
            self.pool_token_indices.extend_from_slice(tokens);
            let off = u32::try_from(self.pool_token_indices.len())
                .map_err(|_| PoolStateError::CapacityExceeded)?;
            self.pool_offsets.push(off);
        }
        self.pool_locator.extend_from_slice(new_locators);

        if !edges.is_empty() {
            self.token_pool_indices.resize(total_incidences, PoolId(0));
            let mut prev_src_end = old_incidences;
            let mut remaining_shift = added_incidences;
            let mut cursor = edges.len();
            while cursor > 0 {
                let run_end = cursor;
                let Some(&(tok, _)) = edges.get(run_end.saturating_sub(1)) else {
                    break;
                };
                let mut run_start = run_end.saturating_sub(1);
                while run_start > 0 {
                    if let Some(&(prev_tok, _)) = edges.get(run_start.saturating_sub(1))
                        && prev_tok == tok
                    {
                        run_start = run_start.saturating_sub(1);
                    } else {
                        break;
                    }
                }
                let run_len = run_end.saturating_sub(run_start);
                let tok_us = usize::try_from(tok.0).unwrap_or(old_num_tokens_us);
                let tok_old_end = if tok_us < old_num_tokens_us {
                    self.token_offsets
                        .get(tok_us.saturating_add(1))
                        .and_then(|&v| usize::try_from(v).ok())
                        .unwrap_or(old_incidences)
                } else {
                    old_incidences
                };

                if tok_old_end < prev_src_end {
                    self.token_pool_indices.copy_within(
                        tok_old_end..prev_src_end,
                        tok_old_end.saturating_add(remaining_shift),
                    );
                }
                remaining_shift = remaining_shift.saturating_sub(run_len);
                let write_start = tok_old_end.saturating_add(remaining_shift);
                if let (Some(src), Some(dst)) = (
                    edges.get(run_start..run_end),
                    self.token_pool_indices
                        .get_mut(write_start..write_start.saturating_add(run_len)),
                ) {
                    for (&(_, pid), slot) in src.iter().zip(dst.iter_mut()) {
                        *slot = pid;
                    }
                }
                prev_src_end = tok_old_end;
                cursor = run_start;
            }
        }

        self.token_offsets
            .resize(next_token_offsets_len, old_incidences_u32);
        let mut cum_shift: u32 = 0;
        let mut pos: usize = 0;
        while pos < edges.len() {
            let Some(&(tok, _)) = edges.get(pos) else {
                break;
            };
            let mut run_end = pos.saturating_add(1);
            while let Some(&(next_tok, _)) = edges.get(run_end) {
                if next_tok == tok {
                    run_end = run_end.saturating_add(1);
                } else {
                    break;
                }
            }
            let run_len = u32::try_from(run_end.saturating_sub(pos))
                .map_err(|_| PoolStateError::CapacityExceeded)?;
            cum_shift = cum_shift
                .checked_add(run_len)
                .ok_or(PoolStateError::CapacityExceeded)?;

            let range_start = usize::try_from(tok.0)
                .map_err(|_| PoolStateError::CapacityExceeded)?
                .saturating_add(1);
            let range_end = if let Some(&(next_tok, _)) = edges.get(run_end) {
                usize::try_from(next_tok.0)
                    .map_err(|_| PoolStateError::CapacityExceeded)?
                    .saturating_add(1)
            } else {
                self.token_offsets.len()
            };
            if let Some(slice) = self.token_offsets.get_mut(range_start..range_end) {
                for off in slice {
                    *off = off.saturating_add(cum_shift);
                }
            }
            pos = run_end;
        }

        self.num_tokens = new_num_tokens;
        self.num_pools = next_num_pools;
        Ok(())
    }

    /// Returns the contiguous slice of [`PoolId`]s touching `token` in O(1) without allocation.
    #[must_use]
    pub fn pools_for_token(&self, token: TokenId) -> Option<&[PoolId]> {
        let idx = usize::try_from(token.0).ok()?;
        let next_idx = idx.checked_add(1)?;
        let start = usize::try_from(*self.token_offsets.get(idx)?).ok()?;
        let end = usize::try_from(*self.token_offsets.get(next_idx)?).ok()?;
        self.token_pool_indices.get(start..end)
    }

    /// Returns the contiguous slice of [`TokenId`]s participating in `pool` in O(1).
    #[must_use]
    pub fn tokens_for_pool(&self, pool: PoolId) -> Option<&[TokenId]> {
        let idx = usize::try_from(pool.0).ok()?;
        let next_idx = idx.checked_add(1)?;
        let start = usize::try_from(*self.pool_offsets.get(idx)?).ok()?;
        let end = usize::try_from(*self.pool_offsets.get(next_idx)?).ok()?;
        self.pool_token_indices.get(start..end)
    }

    /// Looks up the [`PoolLocator`] for `pool` in O(1).
    #[must_use]
    pub fn locator(&self, pool: PoolId) -> Option<PoolLocator> {
        let idx = usize::try_from(pool.0).ok()?;
        self.pool_locator.get(idx).copied()
    }
}

impl ArchivedPoolGraphCsr {
    /// Zero-copy O(1) slice lookup of archived pools touching `token` directly inside an `rkyv`
    /// buffer!
    #[must_use]
    pub fn pools_for_token(&self, token: TokenId) -> Option<&[crate::ids::ArchivedPoolId]> {
        let idx = usize::try_from(token.0).ok()?;
        let next_idx = idx.checked_add(1)?;
        let start = usize::try_from(self.token_offsets.get(idx)?.to_native()).ok()?;
        let end = usize::try_from(self.token_offsets.get(next_idx)?.to_native()).ok()?;
        self.token_pool_indices.get(start..end)
    }

    /// Zero-copy O(1) slice lookup of archived tokens participating in `pool`.
    #[must_use]
    pub fn tokens_for_pool(&self, pool: PoolId) -> Option<&[crate::ids::ArchivedTokenId]> {
        let idx = usize::try_from(pool.0).ok()?;
        let next_idx = idx.checked_add(1)?;
        let start = usize::try_from(self.pool_offsets.get(idx)?.to_native()).ok()?;
        let end = usize::try_from(self.pool_offsets.get(next_idx)?.to_native()).ok()?;
        self.pool_token_indices.get(start..end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{PoolFlags, PoolKindTag};

    fn loc(tag: PoolKindTag, row_index: u32) -> PoolLocator {
        PoolLocator {
            protocol_tag: tag,
            flags: PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH),
            row_index,
        }
    }

    #[test]
    fn append_pools_matches_build_bit_for_bit_across_inline_heap_and_empty_cases() {
        // 1. Start from empty CSR and append initial pools with new tokens.
        let mut csr = PoolGraphCsr::build(0, &[], Vec::new()).expect("empty csr");
        let p0 = [TokenId(0), TokenId(2)];
        let p1 = [TokenId(1), TokenId(2)];
        let p2 = [TokenId(2), TokenId(4)];
        let init_locs = [
            loc(PoolKindTag::UniV2, 0),
            loc(PoolKindTag::UniV2, 1),
            loc(PoolKindTag::UniV2, 2),
        ];
        csr.append_pools(5, &[&p0, &p1, &p2], &init_locs)
            .expect("append initial");
        let ref_init = PoolGraphCsr::build(5, &[&p0, &p1, &p2], init_locs.to_vec()).expect("build");
        assert_eq!(csr, ref_init);

        // 2. Append small batch (<= 16 pools, inline edge path) touching token 0, interior, and brand-new token 6.
        let p3 = [TokenId(1), TokenId(5)];
        let p4 = [TokenId(0), TokenId(6)];
        let p5 = [TokenId(1), TokenId(3), TokenId(6)];
        let small_locs = [
            loc(PoolKindTag::UniV3, 0),
            loc(PoolKindTag::AeroV2, 0),
            loc(PoolKindTag::CurveNg, 0),
        ];
        csr.append_pools(7, &[&p3, &p4, &p5], &small_locs)
            .expect("append small");

        let mut all_pools: Vec<Vec<TokenId>> = vec![
            p0.to_vec(),
            p1.to_vec(),
            p2.to_vec(),
            p3.to_vec(),
            p4.to_vec(),
            p5.to_vec(),
        ];
        let mut all_locs = init_locs.to_vec();
        all_locs.extend_from_slice(&small_locs);
        let slices_small: Vec<&[TokenId]> = all_pools.iter().map(Vec::as_slice).collect();
        let ref_small = PoolGraphCsr::build(7, &slices_small, all_locs.clone()).expect("build");
        assert_eq!(csr, ref_small);

        // 3. Append large batch (> 16 pools -> > 32 edges, heap edge path) with mixed 2- and 3-token pools.
        let mut big_pools: Vec<Vec<TokenId>> = Vec::new();
        let mut big_locs: Vec<PoolLocator> = Vec::new();
        for i in 0u32..24 {
            let t0 = TokenId(i % 7);
            let t1 = TokenId(7u32.saturating_add(i % 5));
            if i % 4 == 0 {
                big_pools.push(vec![t0, t1, TokenId(12)]);
            } else {
                big_pools.push(vec![t0, t1]);
            }
            big_locs.push(loc(PoolKindTag::AeroCl, i));
        }
        let big_slices: Vec<&[TokenId]> = big_pools.iter().map(Vec::as_slice).collect();
        csr.append_pools(13, &big_slices, &big_locs)
            .expect("append large");
        all_pools.extend(big_pools);
        all_locs.extend_from_slice(&big_locs);
        let slices_big: Vec<&[TokenId]> = all_pools.iter().map(Vec::as_slice).collect();
        let ref_big = PoolGraphCsr::build(13, &slices_big, all_locs.clone()).expect("build");
        assert_eq!(csr, ref_big);

        // 4. Grow num_tokens with 0 new pools, then append an empty-token pool.
        csr.append_pools(16, &[], &[]).expect("grow tokens only");
        let ref_grown = PoolGraphCsr::build(16, &slices_big, all_locs.clone()).expect("build");
        assert_eq!(csr, ref_grown);

        let empty_loc = loc(PoolKindTag::UniV2, 99);
        csr.append_pools(16, &[&[]], &[empty_loc])
            .expect("append empty-token pool");
        all_pools.push(Vec::new());
        all_locs.push(empty_loc);
        let slices_final: Vec<&[TokenId]> = all_pools.iter().map(Vec::as_slice).collect();
        let ref_final = PoolGraphCsr::build(16, &slices_final, all_locs).expect("build");
        assert_eq!(csr, ref_final);
    }

    #[test]
    fn append_pools_errors_leave_csr_unchanged() {
        let p0 = [TokenId(0), TokenId(1)];
        let loc0 = loc(PoolKindTag::UniV2, 0);
        let mut csr = PoolGraphCsr::build(2, &[&p0], vec![loc0]).expect("base csr");
        let snapshot = csr.clone();

        // Mismatched lengths
        assert!(csr.append_pools(2, &[&p0], &[]).is_err());
        assert_eq!(csr, snapshot);

        // Shrinking num_tokens
        assert!(csr.append_pools(1, &[], &[]).is_err());
        assert_eq!(csr, snapshot);

        // Out-of-bounds token ID
        let bad = [TokenId(0), TokenId(2)];
        assert!(csr.append_pools(2, &[&bad], &[loc0]).is_err());
        assert_eq!(csr, snapshot);
    }
}
