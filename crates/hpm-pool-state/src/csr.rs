//! Cache-line-packed Compressed Sparse Row (CSR) bipartite token-pool incidence hypergraph.

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

use crate::ids::{PoolId, PoolLocator, PoolStateError, TokenId};

/// Stack buffer capacity for sorting appended `(TokenId, PoolId)` incidences without heap scratch
/// allocations (covers `<= 16` two-token pools inline).
const INLINE_APPEND_EDGE_CAP: usize = 32;

/// Validates every token ID in `tokens` against `deg_slice.len()` and increments per-token
/// incidence counts using wrapping arithmetic (proven overflow-free once total incidences fit
/// in `u32`).
#[inline]
fn count_pool_tokens(tokens: &[TokenId], deg_slice: &mut [u32]) -> Result<(), PoolStateError> {
    if let &[t0, t1] = tokens {
        let i0 = usize::try_from(t0.0).map_err(|_| PoolStateError::CapacityExceeded)?;
        let i1 = usize::try_from(t1.0).map_err(|_| PoolStateError::CapacityExceeded)?;
        let d0 = deg_slice
            .get_mut(i0)
            .ok_or(PoolStateError::InvalidGraph("token_id >= num_tokens"))?;
        *d0 = d0.wrapping_add(1);
        let d1 = deg_slice
            .get_mut(i1)
            .ok_or(PoolStateError::InvalidGraph("token_id >= num_tokens"))?;
        *d1 = d1.wrapping_add(1);
    } else {
        for &tok in tokens {
            let t_idx = usize::try_from(tok.0).map_err(|_| PoolStateError::CapacityExceeded)?;
            let deg = deg_slice
                .get_mut(t_idx)
                .ok_or(PoolStateError::InvalidGraph("token_id >= num_tokens"))?;
            *deg = deg.wrapping_add(1);
        }
    }
    Ok(())
}

/// Scatters a single validated `(tok, pid)` incidence into `tpi` at `cursors[tok]` and advances
/// the cursor in place.
#[inline]
fn scatter_token_pool(tok: TokenId, pid: PoolId, cursors: &mut [u32], tpi: &mut [PoolId]) {
    if let Ok(t_idx) = usize::try_from(tok.0)
        && let Some(cur) = cursors.get_mut(t_idx)
    {
        if let Ok(pos) = usize::try_from(*cur)
            && let Some(dst) = tpi.get_mut(pos)
        {
            *dst = pid;
        }
        *cur = cur.wrapping_add(1);
    }
}

/// Scatters all token incidences for `pid` into `tpi` with a fast path for 2-token pools.
#[inline]
fn scatter_pool_tokens(tokens: &[TokenId], pid: PoolId, cursors: &mut [u32], tpi: &mut [PoolId]) {
    if let &[t0, t1] = tokens {
        scatter_token_pool(t0, pid, cursors, tpi);
        scatter_token_pool(t1, pid, cursors, tpi);
    } else {
        for &tok in tokens {
            scatter_token_pool(tok, pid, cursors, tpi);
        }
    }
}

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

        let mut total_incidences: usize = 0;
        for &tokens in pool_tokens {
            total_incidences = total_incidences
                .checked_add(tokens.len())
                .ok_or(PoolStateError::CapacityExceeded)?;
        }
        let total_incidences_u32 =
            u32::try_from(total_incidences).map_err(|_| PoolStateError::CapacityExceeded)?;

        // Pass 1: count token degrees and build pool CSR arrays directly.
        // Per-token `u32` degrees cannot overflow once `total_incidences <= u32::MAX`.
        let mut cursors = vec![0_u32; num_tokens_us];
        let deg_slice = cursors.as_mut_slice();
        let mut pool_offsets = Vec::with_capacity(pool_tokens.len().saturating_add(1));
        let mut pool_token_indices = Vec::with_capacity(total_incidences);
        pool_offsets.push(0);
        let mut pool_tok_off: u32 = 0;

        for &tokens in pool_tokens {
            count_pool_tokens(tokens, deg_slice)?;
            if let &[t0, t1] = tokens {
                pool_token_indices.push(t0);
                pool_token_indices.push(t1);
                pool_tok_off = pool_tok_off.wrapping_add(2);
            } else {
                pool_token_indices.extend_from_slice(tokens);
                let len_u32 = u32::try_from(tokens.len()).unwrap_or(0);
                pool_tok_off = pool_tok_off.wrapping_add(len_u32);
            }
            pool_offsets.push(pool_tok_off);
        }

        // Prefix sum for `token_offsets`, reusing `cursors` in place (zero second cursor Vec).
        let mut token_offsets = Vec::with_capacity(num_tokens_us.saturating_add(1));
        let mut running: u32 = 0;
        token_offsets.push(0);
        for slot in &mut cursors {
            let deg = *slot;
            *slot = running;
            running = running.wrapping_add(deg);
            token_offsets.push(running);
        }
        debug_assert_eq!(
            running, total_incidences_u32,
            "CSR token_offsets tail must match total_incidences"
        );

        // Pass 2: scatter `PoolId`s into flat `token_pool_indices` using in-place `cursors`.
        let mut token_pool_indices = vec![PoolId(0); total_incidences];
        let tpi = token_pool_indices.as_mut_slice();
        let cur_slice = cursors.as_mut_slice();
        let mut pid_u32: u32 = 0;
        for &tokens in pool_tokens {
            let pid = PoolId(pid_u32);
            pid_u32 = pid_u32.wrapping_add(1);
            scatter_pool_tokens(tokens, pid, cur_slice, tpi);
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

        // For large dense batch appends, skip the standalone pre-count scan and run the O(E + T)
        // counting-scatter path directly (computes exact `added_incidences` in Pass 1).
        if new_pool_tokens.len() > INLINE_APPEND_EDGE_CAP / 2
            && new_pool_tokens.len().saturating_mul(8) >= new_num_tokens_us
        {
            return self.append_pools_counting(
                new_num_tokens,
                new_num_tokens_us,
                next_num_pools,
                old_incidences,
                old_incidences_u32,
                new_pool_tokens,
                new_locators,
            );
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

    /// Linear-time `O(E + T)` batch append path: counts added incidences per token into a single
    /// `u32` cursor array, shifts existing `token_pool_indices` directly to their final positions
    /// back-to-front leaving exact gaps, and scatters ascending [`PoolId`]s directly into place
    /// with zero intermediate `(TokenId, PoolId)` edge or bucket buffers.
    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper receives pre-validated CSR dimensions from append_pools"
    )]
    fn append_pools_counting(
        &mut self,
        new_num_tokens: u32,
        new_num_tokens_us: usize,
        next_num_pools: u32,
        old_incidences: usize,
        old_incidences_u32: u32,
        new_pool_tokens: &[&[TokenId]],
        new_locators: &[PoolLocator],
    ) -> Result<(), PoolStateError> {
        let old_num_tokens_us =
            usize::try_from(self.num_tokens).map_err(|_| PoolStateError::CapacityExceeded)?;

        // Pre-validate monotonic existing `token_offsets` before any mutation.
        for pair in self.token_offsets.windows(2) {
            if let [a, b] = pair
                && a > b
            {
                return Err(PoolStateError::InvalidGraph(
                    "non-monotonic existing token_offsets",
                ));
            }
        }

        // Pass 1: count `added_incidences`, validate every new token ID, and tally per-token
        // added degrees. Overflow of per-token `u32` degrees is impossible once `total_incidences`
        // fits in `u32` (checked immediately after this loop before any mutation).
        let mut added_deg = vec![0_u32; new_num_tokens_us];
        let deg_slice = added_deg.as_mut_slice();
        let mut added_incidences: usize = 0;
        for &tokens in new_pool_tokens {
            added_incidences = added_incidences
                .checked_add(tokens.len())
                .ok_or(PoolStateError::CapacityExceeded)?;
            count_pool_tokens(tokens, deg_slice)?;
        }

        let total_incidences = old_incidences
            .checked_add(added_incidences)
            .ok_or(PoolStateError::CapacityExceeded)?;
        let _total_incidences_u32 =
            u32::try_from(total_incidences).map_err(|_| PoolStateError::CapacityExceeded)?;

        // All preconditions validated — perform atomic in-place CSR update.
        self.pool_locator.extend_from_slice(new_locators);
        self.token_offsets
            .resize(new_num_tokens_us.saturating_add(1), old_incidences_u32);
        self.token_pool_indices.resize(total_incidences, PoolId(0));

        if added_incidences > 0 {
            self.shift_existing_and_prepare_cursors(
                old_num_tokens_us,
                new_num_tokens_us,
                old_incidences,
                old_incidences_u32,
                added_incidences,
                &mut added_deg,
            );
        }

        // Pass 2 (fused): populate `pool_token_indices`, `pool_offsets`, and scatter ascending
        // `PoolId`s directly into `token_pool_indices` in a single pass over `new_pool_tokens`.
        // Every index and `u32` bound was validated in Pass 1 so this phase is infallible.
        self.pool_offsets.reserve(new_pool_tokens.len());
        self.pool_token_indices.reserve(added_incidences);
        let cursors = added_deg.as_mut_slice();
        let tpi = self.token_pool_indices.as_mut_slice();
        let mut pid_u32 = self.num_pools;
        let mut pool_tok_off = old_incidences_u32;
        for &tokens in new_pool_tokens {
            let pid = PoolId(pid_u32);
            pid_u32 = pid_u32.wrapping_add(1);
            if let &[t0, t1] = tokens {
                self.pool_token_indices.push(t0);
                self.pool_token_indices.push(t1);
                pool_tok_off = pool_tok_off.wrapping_add(2);
            } else {
                self.pool_token_indices.extend_from_slice(tokens);
                let len_u32 = u32::try_from(tokens.len()).unwrap_or(0);
                pool_tok_off = pool_tok_off.wrapping_add(len_u32);
            }
            self.pool_offsets.push(pool_tok_off);
            scatter_pool_tokens(tokens, pid, cursors, tpi);
        }

        self.num_tokens = new_num_tokens;
        self.num_pools = next_num_pools;
        Ok(())
    }

    /// Transforms `added_deg` in place into per-token write cursors (`new_start + old_len`) while
    /// shifting existing `token_pool_indices` back-to-front into their final slots and updating
    /// `self.token_offsets`.
    fn shift_existing_and_prepare_cursors(
        &mut self,
        old_num_tokens_us: usize,
        new_num_tokens_us: usize,
        old_incidences: usize,
        old_incidences_u32: u32,
        added_incidences: usize,
        added_deg: &mut [u32],
    ) {
        if old_incidences == 0 {
            let mut running: u32 = 0;
            for tok in 0..new_num_tokens_us {
                let deg = added_deg.get(tok).copied().unwrap_or(0);
                if let Some(slot) = added_deg.get_mut(tok) {
                    *slot = running;
                }
                running = running.wrapping_add(deg);
                if let Some(off) = self.token_offsets.get_mut(tok.saturating_add(1)) {
                    *off = running;
                }
            }
            return;
        }

        let mut remaining_shift = u32::try_from(added_incidences).unwrap_or(u32::MAX);
        let mut prev_src_end = old_incidences;
        for tok in (0..new_num_tokens_us).rev() {
            if remaining_shift == 0 {
                break;
            }
            let deg = added_deg.get(tok).copied().unwrap_or(0);
            let old_end_u32 = self
                .token_offsets
                .get(tok.saturating_add(1))
                .copied()
                .unwrap_or(old_incidences_u32);
            let new_end_u32 = old_end_u32.wrapping_add(remaining_shift);
            if let Some(off) = self.token_offsets.get_mut(tok.saturating_add(1)) {
                *off = new_end_u32;
            }
            if deg == 0 {
                continue;
            }
            let old_end = usize::try_from(old_end_u32).unwrap_or(old_incidences);
            let shift_us = usize::try_from(remaining_shift).unwrap_or(0);
            if tok < old_num_tokens_us && old_end < prev_src_end {
                self.token_pool_indices
                    .copy_within(old_end..prev_src_end, old_end.wrapping_add(shift_us));
            }
            if let Some(slot) = added_deg.get_mut(tok) {
                *slot = new_end_u32.wrapping_sub(deg);
            }
            remaining_shift = remaining_shift.wrapping_sub(deg);
            if tok < old_num_tokens_us {
                prev_src_end = old_end;
            }
        }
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

    #[test]
    fn append_pools_counting_matches_build_bit_for_bit_across_edge_cases() {
        // 1. Non-empty base CSR -> large dense batch touching interior + new tokens while leaving
        //    prefix tokens 0..2 untouched, mixing 0/1/2/3-token pools and duplicate tokens.
        let mut all_pools: Vec<Vec<TokenId>> = Vec::new();
        let mut all_locs: Vec<PoolLocator> = Vec::new();
        for i in 0_u32..32 {
            all_pools.push(vec![TokenId(i % 12), TokenId((i + 5) % 12)]);
            all_locs.push(loc(PoolKindTag::UniV2, i));
        }
        let base_slices: Vec<&[TokenId]> = all_pools.iter().map(Vec::as_slice).collect();
        let mut csr = PoolGraphCsr::build(12, &base_slices, all_locs.clone()).expect("base csr");

        let mut batch_pools: Vec<Vec<TokenId>> = Vec::new();
        let mut batch_locs: Vec<PoolLocator> = Vec::new();
        for i in 0_u32..128 {
            let entry = match i % 5 {
                0 => Vec::new(),
                1 => vec![TokenId(2 + (i % 10))],
                2 => vec![TokenId(2 + (i % 10)), TokenId(12 + (i % 12))],
                3 => {
                    let dup = TokenId(3 + (i % 9));
                    vec![dup, dup]
                }
                _ => vec![TokenId(2 + (i % 10)), TokenId(12 + (i % 12)), TokenId(23)],
            };
            batch_pools.push(entry);
            batch_locs.push(loc(PoolKindTag::UniV3, i));
        }
        let batch_slices: Vec<&[TokenId]> = batch_pools.iter().map(Vec::as_slice).collect();
        csr.append_pools(24, &batch_slices, &batch_locs)
            .expect("dense counting append");
        all_pools.extend(batch_pools);
        all_locs.extend_from_slice(&batch_locs);
        let ref_slices: Vec<&[TokenId]> = all_pools.iter().map(Vec::as_slice).collect();
        let expected = PoolGraphCsr::build(24, &ref_slices, all_locs.clone()).expect("ref build");
        assert_eq!(csr, expected);

        // 2. Large dense batch touching ONLY newly added tokens (0 shift on all old tokens).
        let mut new_only_pools: Vec<Vec<TokenId>> = Vec::new();
        let mut new_only_locs: Vec<PoolLocator> = Vec::new();
        for i in 0_u32..48 {
            new_only_pools.push(vec![TokenId(24 + (i % 6)), TokenId(24 + ((i + 3) % 6))]);
            new_only_locs.push(loc(PoolKindTag::AeroCl, i));
        }
        let new_only_slices: Vec<&[TokenId]> = new_only_pools.iter().map(Vec::as_slice).collect();
        csr.append_pools(30, &new_only_slices, &new_only_locs)
            .expect("new-tokens-only append");
        all_pools.extend(new_only_pools);
        all_locs.extend_from_slice(&new_only_locs);
        let ref_slices2: Vec<&[TokenId]> = all_pools.iter().map(Vec::as_slice).collect();
        let expected2 = PoolGraphCsr::build(30, &ref_slices2, all_locs.clone()).expect("ref2");
        assert_eq!(csr, expected2);

        // 3. Large batch of 0-token pools through the counting path (added_incidences == 0).
        let empty_pools: Vec<&[TokenId]> = vec![&[]; 40];
        let empty_locs: Vec<PoolLocator> =
            (0_u32..40).map(|i| loc(PoolKindTag::CurveNg, i)).collect();
        csr.append_pools(34, &empty_pools, &empty_locs)
            .expect("empty-batch counting append");
        all_pools.extend(std::iter::repeat_n(Vec::new(), 40));
        all_locs.extend_from_slice(&empty_locs);
        let ref_slices3: Vec<&[TokenId]> = all_pools.iter().map(Vec::as_slice).collect();
        let expected3 = PoolGraphCsr::build(34, &ref_slices3, all_locs).expect("ref3");
        assert_eq!(csr, expected3);

        // 4. Empty CSR -> large dense batch (hits `old_incidences == 0` fast path).
        let mut empty_csr = PoolGraphCsr::build(0, &[], Vec::new()).expect("empty csr");
        let init_pools: Vec<[TokenId; 2]> = (0_u32..64)
            .map(|i| [TokenId(i % 10), TokenId((i + 3) % 10)])
            .collect();
        let init_slices: Vec<&[TokenId]> =
            init_pools.iter().map(<[TokenId; 2]>::as_slice).collect();
        let init_locs: Vec<PoolLocator> = (0_u32..64).map(|i| loc(PoolKindTag::UniV2, i)).collect();
        empty_csr
            .append_pools(10, &init_slices, &init_locs)
            .expect("empty -> dense append");
        let expected_empty = PoolGraphCsr::build(10, &init_slices, init_locs).expect("ref empty");
        assert_eq!(empty_csr, expected_empty);

        // 5. Sparse large batch (many tokens, 20 pools -> falls back to heap sort path).
        let sparse_pools: Vec<[TokenId; 2]> = (0_u32..20)
            .map(|i| [TokenId(i * 10), TokenId(i * 10 + 1)])
            .collect();
        let sparse_slices: Vec<&[TokenId]> =
            sparse_pools.iter().map(<[TokenId; 2]>::as_slice).collect();
        let sparse_locs: Vec<PoolLocator> =
            (0_u32..20).map(|i| loc(PoolKindTag::AeroV2, i)).collect();
        let mut sparse_csr = PoolGraphCsr::build(10, &[], Vec::new()).expect("sparse base");
        sparse_csr
            .append_pools(500, &sparse_slices, &sparse_locs)
            .expect("sparse heap append");
        let expected_sparse =
            PoolGraphCsr::build(500, &sparse_slices, sparse_locs).expect("ref sparse");
        assert_eq!(sparse_csr, expected_sparse);
    }

    #[test]
    fn append_pools_counting_errors_leave_csr_unchanged() {
        let base_pools: Vec<[TokenId; 2]> = (0_u32..16)
            .map(|i| [TokenId(i % 6), TokenId((i + 1) % 6)])
            .collect();
        let base_slices: Vec<&[TokenId]> =
            base_pools.iter().map(<[TokenId; 2]>::as_slice).collect();
        let base_locs: Vec<PoolLocator> = (0_u32..16).map(|i| loc(PoolKindTag::UniV2, i)).collect();
        let mut csr = PoolGraphCsr::build(6, &base_slices, base_locs).expect("base csr");
        let snapshot = csr.clone();

        // Late out-of-bounds token inside a large dense batch (> 16 pools).
        let mut bad_pools: Vec<[TokenId; 2]> = (0_u32..40)
            .map(|i| [TokenId(i % 6), TokenId((i + 2) % 6)])
            .collect();
        if let Some(last) = bad_pools.last_mut() {
            last[1] = TokenId(6);
        }
        let bad_slices: Vec<&[TokenId]> = bad_pools.iter().map(<[TokenId; 2]>::as_slice).collect();
        let bad_locs: Vec<PoolLocator> = (0_u32..40).map(|i| loc(PoolKindTag::UniV3, i)).collect();
        assert!(matches!(
            csr.append_pools(6, &bad_slices, &bad_locs),
            Err(PoolStateError::InvalidGraph(_))
        ));
        assert_eq!(csr, snapshot);

        // Non-monotonic existing token_offsets rejected atomically before mutation.
        let mut corrupt = snapshot;
        let next_off = corrupt.token_offsets.get(3).copied().unwrap_or(0);
        if let Some(slot) = corrupt.token_offsets.get_mut(2) {
            *slot = next_off.saturating_add(1);
        }
        let corrupt_snap = corrupt.clone();
        let good_pools: Vec<[TokenId; 2]> = (0_u32..40)
            .map(|i| [TokenId(i % 6), TokenId((i + 1) % 6)])
            .collect();
        let good_slices: Vec<&[TokenId]> =
            good_pools.iter().map(<[TokenId; 2]>::as_slice).collect();
        assert!(matches!(
            corrupt.append_pools(6, &good_slices, &bad_locs),
            Err(PoolStateError::InvalidGraph(_))
        ));
        assert_eq!(corrupt, corrupt_snap);
    }
}
