//! Cache-line-packed Compressed Sparse Row (CSR) bipartite token-pool incidence hypergraph.

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

use crate::ids::{PoolId, PoolLocator, PoolStateError, TokenId};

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
