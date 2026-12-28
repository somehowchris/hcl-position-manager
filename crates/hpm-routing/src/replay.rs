//! Stage 4 — Exact `U256` Sequential Replay & Integer Remainder Repair (`SPEC-06 §5.4`).
//!
//! Delegates 100% of exact swap execution and sparse mutable-pool state updates directly to
//! [`hpm_protocols::math::PoolOverlay`] (zero duplicated protocol swap math!). Every split route
//! and hop executes sequentially against a sparse overlay cloned ONLY per touched [`PoolId`],
//! updating reserves, `sqrtPriceX96`, ticks, liquidity, Curve/Balancer balances, Pendle reserves,
//! and ERC-4626 caps after EVERY hop so a shared pool is NEVER quoted twice from stale reserves!
//!
//! Split inputs are allocated by highest averages ([`quantize_split_amounts_u256`]), so no leg's
//! input falls when the total rises. A [`SplitShape`] replays one split route at any input size;
//! the exact-output search probes it through a total-only replay that shares the allocation and
//! every hop with the full one, and [`enforce_reference_floors`] holds every contributor's
//! enforced floor to its reference-price floor (design §5.5).

use alloy_primitives::{Address, U256, U512};
use hashbrown::HashMap;
use hpm_domain::{AssetId, AssetKind, Chain};
use hpm_pool_state::{PoolId, PoolKindTag, PoolSnapshot, TokenId};
use hpm_protocols::ProtocolError;
use hpm_protocols::math::{
    PoolOverlay, PreparedPoolQuote, SwapQuote, quote_pool_swap_for_execution,
};
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::num::u256_mul_div_floor;
use crate::subgraph::{CandidatePath, PathHop};
use crate::types::{PositionAllocation, SwapLeg, resolved_protocol_id};

/// Default per-crossed-tick gas overhead (`hpm_protocols::math::clmm::CLMM_PER_TICK_GAS`).
pub const PER_TICK_GAS_UNITS: u64 = hpm_protocols::math::clmm::CLMM_PER_TICK_GAS;

/// Lightweight mutable pool-state overlay backed directly by [`hpm_protocols::math::PoolOverlay`].
///
/// Guarantees shared pools mutate in place across split legs (zero shared-pool double-quoting).
#[derive(Debug)]
pub struct PoolStateOverlay<'a> {
    inner: PoolOverlay<'a>,
}

/// Output of executing a single hop against [`PoolStateOverlay`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayedHop {
    /// Pool contract address.
    pub pool_address: Address,
    /// Protocol partition tag.
    pub protocol_tag: PoolKindTag,
    /// Exact integer output amount.
    pub amount_out: U256,
    /// Crossed CLMM ticks (`0` for non-CLMM).
    pub crossed_ticks: u16,
    /// Discontinuous per-hop gas units (fixed pool gas + per-tick gas).
    pub hop_gas: u64,
}

/// Output of executing a single multi-hop path against [`PoolStateOverlay`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayedPath {
    /// Exact integer terminal output amount from the final hop.
    pub amount_out: U256,
    /// Post-slippage enforceable terminal leg minimum (`leg.min_amount_out`) from the final hop.
    pub min_amount_out: U256,
    /// Sum of discontinuous per-hop gas units across all hops in the path.
    pub gas_units: u64,
    /// Total initialized CLMM ticks crossed across all hops in the path.
    pub crossed_ticks: u32,
}

/// A split route independent of its size: candidate paths and their integer split weights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitShape {
    /// Candidate paths carrying flow, in split order.
    pub paths: SmallVec<[CandidatePath; 8]>,
    /// Integer split weight of each path (positive sum). 128 bits wide, so that a split can be
    /// weighted by exact capacities in the planning range (design §5.5).
    pub weights: SmallVec<[u128; 8]>,
}

#[derive(Clone, Copy)]
enum HopInput {
    Quoted,
    Guaranteed,
}

impl SplitShape {
    /// Exact-input replay of this shape for `amount_in` on a fresh overlay of `snapshot`.
    ///
    /// # Errors
    ///
    /// Propagates [`replay_weighted_split`] errors.
    pub fn replay(
        &self,
        snapshot: &PoolSnapshot,
        chain: Chain,
        amount_in: U256,
        max_slippage_bps: u16,
    ) -> Result<SplitReplayOutcome, RoutingError> {
        let paths: SmallVec<[&CandidatePath; 8]> = self.paths.iter().collect();
        replay_weighted_split(
            snapshot,
            chain,
            &paths,
            &self.weights,
            amount_in,
            max_slippage_bps,
        )
    }
}

const SMALL_PREPARED_CACHE_LIMIT: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PreparedHopKey {
    pool_id: PoolId,
    token_in: TokenId,
    token_out: TokenId,
}

/// Lightweight borrowed view of a [`PoolSnapshot`] optionally shadowed by an immutable
/// [`PoolOverlay`].
///
/// Zero-cost (`overlay: None` fast path) for unmutated base snapshots, and zero-clone for
/// portfolio beam prefixes where only a handful of pools were touched by earlier trades.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SnapshotView<'a> {
    snapshot: &'a PoolSnapshot,
    overlay: Option<&'a PoolOverlay<'a>>,
}

impl<'a> SnapshotView<'a> {
    #[inline]
    #[must_use]
    pub(crate) const fn base(snapshot: &'a PoolSnapshot) -> Self {
        Self {
            snapshot,
            overlay: None,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn with_overlay(overlay: &'a PoolOverlay<'a>) -> Self {
        Self {
            snapshot: overlay.snapshot(),
            overlay: (!overlay.is_empty()).then_some(overlay),
        }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn snapshot(self) -> &'a PoolSnapshot {
        self.snapshot
    }

    #[inline]
    #[must_use]
    pub(crate) const fn overlay(self) -> Option<&'a PoolOverlay<'a>> {
        self.overlay
    }

    #[inline]
    #[must_use]
    pub(crate) fn has_override(self, pool_id: PoolId) -> bool {
        self.overlay.is_some_and(|ov| ov.has_override(pool_id))
    }

    #[inline]
    pub(crate) fn quote_swap_for_execution(
        self,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        amount_in: U256,
    ) -> Result<SwapQuote, ProtocolError> {
        self.overlay.map_or_else(
            || {
                quote_pool_swap_for_execution(
                    self.snapshot,
                    pool_id,
                    token_in,
                    token_out,
                    amount_in,
                )
            },
            |ov| ov.quote_swap_for_execution(pool_id, token_in, token_out, amount_in),
        )
    }

    #[inline]
    pub(crate) fn prepare_for_execution(
        self,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
    ) -> Result<PreparedPoolQuote<'a>, ProtocolError> {
        self.overlay.map_or_else(
            || {
                PreparedPoolQuote::prepare_for_execution(
                    self.snapshot,
                    pool_id,
                    token_in,
                    token_out,
                )
            },
            |ov| ov.prepare_for_execution(pool_id, token_in, token_out),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn uni_v2_reserves(self, pool_id: PoolId, row: usize) -> Option<(u128, u128)> {
        self.overlay.map_or_else(
            || {
                Some((
                    *self.snapshot.uni_v2.reserve0.get(row)?,
                    *self.snapshot.uni_v2.reserve1.get(row)?,
                ))
            },
            |ov| ov.uni_v2_reserves(pool_id, row),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn uni_v2_twamm_offsets(self, pool_id: PoolId, row: usize) -> (i128, i128) {
        self.overlay.map_or_else(
            || self.snapshot.uni_v2.twamm_offsets_at(row),
            |ov| ov.uni_v2_twamm_offsets(pool_id, row),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn aero_v2_reserves(self, pool_id: PoolId, row: usize) -> Option<(U256, U256)> {
        self.overlay.map_or_else(
            || {
                Some((
                    self.snapshot.aero_v2.reserve0.get(row)?.to_u256(),
                    self.snapshot.aero_v2.reserve1.get(row)?.to_u256(),
                ))
            },
            |ov| ov.aero_v2_reserves(pool_id, row),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn clmm_state(
        self,
        pool_id: PoolId,
        kind: PoolKindTag,
        row: usize,
    ) -> Option<(U256, i32, u128)> {
        self.overlay.map_or_else(
            || {
                let clmm = match kind {
                    PoolKindTag::UniV3 => &self.snapshot.uni_v3,
                    PoolKindTag::AeroCl => &self.snapshot.aero_cl,
                    PoolKindTag::UniV4 => &self.snapshot.uni_v4.clmm,
                    _ => return None,
                };
                Some((
                    clmm.sqrt_price_x96.get(row)?.to_u256(),
                    *clmm.tick.get(row)?,
                    *clmm.liquidity.get(row)?,
                ))
            },
            |ov| ov.clmm_state(pool_id, kind, row),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn multi_coin_balance(
        self,
        pool_id: PoolId,
        kind: PoolKindTag,
        row: usize,
        coin_idx: usize,
    ) -> Option<U256> {
        self.overlay.map_or_else(
            || {
                let (range, balances) = match kind {
                    PoolKindTag::CurveNg => (
                        *self.snapshot.curve_ng.coin_range.get(row)?,
                        self.snapshot.curve_ng.balances.as_slice(),
                    ),
                    PoolKindTag::Balancer => (
                        *self.snapshot.balancer.token_range.get(row)?,
                        self.snapshot.balancer.balances.as_slice(),
                    ),
                    PoolKindTag::CurveCrypto => (
                        *self.snapshot.curve_crypto.coin_range.get(row)?,
                        self.snapshot.curve_crypto.balances.as_slice(),
                    ),
                    PoolKindTag::GyroElliptic => (
                        *self.snapshot.gyro.token_range.get(row)?,
                        self.snapshot.gyro.balances.as_slice(),
                    ),
                    _ => return None,
                };
                if coin_idx >= usize::try_from(range.len).ok()? {
                    return None;
                }
                let idx = usize::try_from(range.start).ok()?.checked_add(coin_idx)?;
                balances.get(idx).map(|b| b.to_u256())
            },
            |ov| ov.multi_coin_balance(pool_id, kind, row, coin_idx),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn multi_coin_balances(
        self,
        pool_id: PoolId,
        kind: PoolKindTag,
        row: usize,
    ) -> Option<SmallVec<[U256; 8]>> {
        self.overlay.map_or_else(
            || {
                let (range, balances) = match kind {
                    PoolKindTag::CurveNg => (
                        *self.snapshot.curve_ng.coin_range.get(row)?,
                        self.snapshot.curve_ng.balances.as_slice(),
                    ),
                    PoolKindTag::Balancer => (
                        *self.snapshot.balancer.token_range.get(row)?,
                        self.snapshot.balancer.balances.as_slice(),
                    ),
                    PoolKindTag::CurveCrypto => (
                        *self.snapshot.curve_crypto.coin_range.get(row)?,
                        self.snapshot.curve_crypto.balances.as_slice(),
                    ),
                    PoolKindTag::GyroElliptic => (
                        *self.snapshot.gyro.token_range.get(row)?,
                        self.snapshot.gyro.balances.as_slice(),
                    ),
                    _ => return None,
                };
                let start = usize::try_from(range.start).ok()?;
                let len = usize::try_from(range.len).ok()?;
                let end = start.checked_add(len)?;
                Some(
                    balances
                        .get(start..end)?
                        .iter()
                        .map(|b| b.to_u256())
                        .collect(),
                )
            },
            |ov| ov.multi_coin_balances(pool_id, kind, row),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn pendle_reserves(self, pool_id: PoolId, row: usize) -> Option<(i128, i128)> {
        self.overlay.map_or_else(
            || {
                Some((
                    *self.snapshot.pendle.total_pt.get(row)?,
                    *self.snapshot.pendle.total_sy.get(row)?,
                ))
            },
            |ov| ov.pendle_reserves(pool_id, row),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn erc4626_amounts(
        self,
        pool_id: PoolId,
        row: usize,
    ) -> Option<(U256, U256, U256, U256)> {
        self.overlay.map_or_else(
            || {
                Some((
                    self.snapshot.erc4626.total_assets.get(row)?.to_u256(),
                    self.snapshot.erc4626.total_supply.get(row)?.to_u256(),
                    self.snapshot.erc4626.max_deposit.get(row)?.to_u256(),
                    self.snapshot.erc4626.max_redeem.get(row)?.to_u256(),
                ))
            },
            |ov| ov.erc4626_amounts(pool_id, row),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn discrete_bin_reserve_sums(
        self,
        pool_id: PoolId,
        row: usize,
    ) -> Option<(u128, u128)> {
        self.overlay.map_or_else(
            || {
                let range = *self.snapshot.discrete_bin.bin_page_range.get(row)?;
                let (_, bins_x, bins_y) = self.snapshot.discrete_bin.bins.page(range)?;
                let sum_x = bins_x.iter().copied().fold(0u128, u128::saturating_add);
                let sum_y = bins_y.iter().copied().fold(0u128, u128::saturating_add);
                Some((sum_x, sum_y))
            },
            |ov| ov.discrete_bin_reserve_sums(pool_id, row),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn pmm_reserves(
        self,
        pool_id: PoolId,
        row: usize,
    ) -> Option<(U256, U256, Option<U256>)> {
        self.overlay.map_or_else(
            || {
                let table = &self.snapshot.proactive_pmm;
                Some((
                    table.reserve0.get(row)?.to_u256(),
                    table.reserve1.get(row)?.to_u256(),
                    table
                        .woofi_second_base
                        .get(row)
                        .and_then(|opt| opt.as_ref().map(|b| b.reserve.to_u256())),
                ))
            },
            |ov| ov.pmm_reserves(pool_id, row),
        )
    }

    #[inline]
    #[must_use]
    pub(crate) fn shifted_cp_reserves_and_limits(
        self,
        pool_id: PoolId,
        row: usize,
    ) -> Option<([U256; 2], [U256; 2])> {
        self.overlay.map_or_else(
            || {
                let table = &self.snapshot.shifted_cp;
                Some((
                    [
                        table.real_r0.get(row)?.to_u256(),
                        table.real_r1.get(row)?.to_u256(),
                    ],
                    table.output_limits_at(row)?,
                ))
            },
            |ov| ov.shifted_cp_reserves_and_limits(pool_id, row),
        )
    }
}

/// Per-trade read-only prepared-quote cache bound to [`SnapshotView`].
///
/// Zero-allocation on construction: only pools that amortize expensive invariant or tick-ratio
/// setup (`CurveNg`, `CurveCrypto`, `BalancerStable`/`StableSurge`, `Pendle`, `GyroElliptic`,
/// hydrated-tick CLMM/`UniV4`/Ekubo) enter the cache; O(1) pool kinds (`UniV2`, `AeroV2`,
/// `BalancerWeighted`, etc.) bypass directly to execution quoting. Small working sets (`<= 24`
/// hops) use a packed linear scan over 12-byte keys with zero hashing overhead and spill lazily
/// into `HashMap`.
#[derive(Debug)]
pub(crate) struct PreparedHopQuoteCache<'a> {
    view: SnapshotView<'a>,
    keys: Vec<PreparedHopKey>,
    values: Vec<PreparedPoolQuote<'a>>,
    overflow: Option<HashMap<PreparedHopKey, PreparedPoolQuote<'a>>>,
}

impl<'a> PreparedHopQuoteCache<'a> {
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) const fn new(snapshot: &'a PoolSnapshot) -> Self {
        Self::new_with_view(SnapshotView::base(snapshot))
    }

    #[inline]
    #[must_use]
    pub(crate) const fn new_with_view(view: SnapshotView<'a>) -> Self {
        Self {
            view,
            keys: Vec::new(),
            values: Vec::new(),
            overflow: None,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn snapshot(&self) -> &'a PoolSnapshot {
        self.view.snapshot()
    }

    #[inline]
    pub(crate) fn quote_swap(
        &mut self,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        amount_in: U256,
    ) -> Result<SwapQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        if !hpm_protocols::math::benefits_from_prepared_quote(self.view.snapshot(), pool_id) {
            return self
                .view
                .quote_swap_for_execution(pool_id, token_in, token_out, amount_in);
        }
        let key = PreparedHopKey {
            pool_id,
            token_in,
            token_out,
        };
        if let Some(pos) = self.keys.iter().position(|&existing| existing == key)
            && let Some(prepared) = self.values.get_mut(pos)
        {
            return prepared.quote(amount_in);
        }
        if let Some(overflow) = self.overflow.as_mut()
            && let Some(prepared) = overflow.get_mut(&key)
        {
            return prepared.quote(amount_in);
        }
        let mut prepared = self
            .view
            .prepare_for_execution(pool_id, token_in, token_out)?;
        let quote = prepared.quote(amount_in);
        if self.keys.len() < SMALL_PREPARED_CACHE_LIMIT {
            self.keys.push(key);
            self.values.push(prepared);
        } else {
            self.overflow
                .get_or_insert_with(|| HashMap::with_capacity(32))
                .insert(key, prepared);
        }
        quote
    }

    #[inline]
    pub(crate) fn quote_hop(
        &mut self,
        hop: PathHop,
        amount_in: U256,
    ) -> Result<ReplayedHop, RoutingError> {
        let quote = self
            .quote_swap(hop.pool_id, hop.token_in, hop.token_out, amount_in)
            .map_err(|err| RoutingError::from_protocol_error(hop.pool_id, err))?;
        let pool_address = pool_address_in_snapshot(self.view.snapshot(), hop.pool_id)?;
        Ok(ReplayedHop {
            pool_address,
            protocol_tag: quote.pool_kind,
            amount_out: quote.amount_out,
            crossed_ticks: quote.crossed_ticks,
            hop_gas: quote.estimated_gas,
        })
    }
}

#[derive(Debug)]
enum HopCacheRef<'s, 'c> {
    Owned(PreparedHopQuoteCache<'s>),
    Borrowed(&'c mut PreparedHopQuoteCache<'s>),
}

impl<'s> HopCacheRef<'s, '_> {
    #[inline]
    const fn as_mut(&mut self) -> &mut PreparedHopQuoteCache<'s> {
        match self {
            Self::Owned(cache) => cache,
            Self::Borrowed(cache) => cache,
        }
    }
}

#[derive(Debug)]
enum ProbeBackend<'s, 'c> {
    ReadOnly(HopCacheRef<'s, 'c>),
    Stateful(Box<PoolStateOverlay<'s>>),
}

/// Total-only exact-input replay of one [`SplitShape`], the probe of the exact-output search
/// (design §5.5).
///
/// It allocates the input exactly as [`replay_weighted_split`] does and applies the same pool
/// swaps in the same leg and hop order, but retains only the total output and terminal floor.
/// When every active hop in the shape uses a distinct pool with no Curve metapool overlap, probes
/// run directly through [`PreparedHopQuoteCache`] without allocating or resetting a
/// `PoolStateOverlay`; otherwise it reuses a single overlay from probe to probe.
#[derive(Debug)]
pub(crate) struct ShapeProbe<'s, 'p, 'c> {
    backend: ProbeBackend<'s, 'c>,
    shape: &'p SplitShape,
    tie_first: usize,
    amounts: SmallVec<[U256; 8]>,
    hop_slippage_bps: u16,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ProbeOutput {
    pub(crate) amount: U256,
    pub(crate) floor: U256,
}

impl<'s, 'p, 'c> ShapeProbe<'s, 'p, 'c> {
    /// A probe of `shape` on `snapshot` with a local prepared-quote cache.
    #[cfg(test)]
    pub(crate) fn new(snapshot: &'s PoolSnapshot, shape: &'p SplitShape) -> Self {
        Self::new_in_view(SnapshotView::base(snapshot), shape)
    }

    /// A probe of `shape` on `view` with a local prepared-quote cache.
    pub(crate) fn new_in_view(view: SnapshotView<'s>, shape: &'p SplitShape) -> Self {
        let backend = if shape_supports_readonly_probe(view.snapshot(), shape) {
            ProbeBackend::ReadOnly(HopCacheRef::Owned(PreparedHopQuoteCache::new_with_view(
                view,
            )))
        } else {
            ProbeBackend::Stateful(Box::new(PoolStateOverlay::from_view(view)))
        };
        Self {
            backend,
            shape,
            tie_first: tie_first_index(&shape.paths),
            amounts: SmallVec::new(),
            hop_slippage_bps: 0,
        }
    }

    /// A probe of `shape` on `view` reusing a shared per-trade [`PreparedHopQuoteCache`].
    pub(crate) fn new_with_cache(
        view: SnapshotView<'s>,
        shape: &'p SplitShape,
        cache: &'c mut PreparedHopQuoteCache<'s>,
    ) -> Self {
        let backend = if shape_supports_readonly_probe(view.snapshot(), shape) {
            ProbeBackend::ReadOnly(HopCacheRef::Borrowed(cache))
        } else {
            ProbeBackend::Stateful(Box::new(PoolStateOverlay::from_view(view)))
        };
        Self {
            backend,
            shape,
            tie_first: tie_first_index(&shape.paths),
            amounts: SmallVec::new(),
            hop_slippage_bps: 0,
        }
    }

    pub(crate) const fn with_hop_slippage(mut self, slippage_bps: u16) -> Self {
        self.hop_slippage_bps = slippage_bps;
        self
    }

    /// Total output of an exact-input replay of `amount_in`; `Ok(0)` if any leg is dead.
    ///
    /// # Errors
    ///
    /// The first hop error, as [`PoolStateOverlay::execute_hop`] reports it.
    #[cfg(test)]
    pub(crate) fn total_out(&mut self, amount_in: U256) -> Result<U256, RoutingError> {
        self.quote(amount_in, 0).map(|output| output.amount)
    }

    /// Sum of terminal outputs and individual terminal floors, without constructing legs.
    pub(crate) fn quote(
        &mut self,
        amount_in: U256,
        slippage_bps: u16,
    ) -> Result<ProbeOutput, RoutingError> {
        if let ProbeBackend::Stateful(overlay) = &mut self.backend {
            overlay.reset();
        }
        allocate_monotone_into(
            amount_in,
            &self.shape.weights,
            self.tie_first,
            &mut self.amounts,
        )?;
        let mut total = ProbeOutput::default();
        for ((path, &weight), &leg_in) in self
            .shape
            .paths
            .iter()
            .zip(&self.shape.weights)
            .zip(&self.amounts)
        {
            if weight == 0 {
                continue;
            }
            if path.hops.is_empty() {
                return Err(RoutingError::InvalidRequest("empty path or zero amount_in"));
            }
            let mut amount = leg_in;
            for (idx, &hop) in path.hops.iter().enumerate() {
                if amount.is_zero() {
                    return Ok(ProbeOutput::default());
                }
                let out = match &mut self.backend {
                    ProbeBackend::ReadOnly(cache) => {
                        cache
                            .as_mut()
                            .quote_swap(hop.pool_id, hop.token_in, hop.token_out, amount)
                            .map_err(|err| RoutingError::from_protocol_error(hop.pool_id, err))?
                            .amount_out
                    }
                    ProbeBackend::Stateful(overlay) => overlay.execute_hop(hop, amount)?.amount_out,
                };
                amount = if idx.saturating_add(1) < path.hops.len() {
                    apply_slippage_floor(out, self.hop_slippage_bps)?
                } else {
                    out
                };
            }
            if amount.is_zero() {
                return Ok(ProbeOutput::default());
            }
            total.amount = total
                .amount
                .checked_add(amount)
                .ok_or(RoutingError::MathOverflow)?;
            let floor = if slippage_bps == 0 {
                amount
            } else {
                apply_slippage_floor(amount, slippage_bps)?
            };
            total.floor = total
                .floor
                .checked_add(floor)
                .ok_or(RoutingError::MathOverflow)?;
        }
        Ok(total)
    }
}

fn shape_supports_readonly_probe(snapshot: &PoolSnapshot, shape: &SplitShape) -> bool {
    let mut seen: SmallVec<[PoolId; 16]> = SmallVec::new();
    let mut total_hops = 0usize;
    let mut has_curve_metapool = false;
    for (path, &weight) in shape.paths.iter().zip(&shape.weights) {
        if weight == 0 {
            continue;
        }
        for &hop in &path.hops {
            if pool_address_in_snapshot(snapshot, hop.pool_id).is_err() {
                return false;
            }
            total_hops = total_hops.saturating_add(1);
            if seen.contains(&hop.pool_id) {
                return false;
            }
            seen.push(hop.pool_id);
            if !has_curve_metapool
                && snapshot.csr.locator(hop.pool_id).is_some_and(|loc| {
                    loc.protocol_tag == PoolKindTag::CurveNg
                        && usize::try_from(loc.row_index)
                            .ok()
                            .and_then(|row| snapshot.curve_ng.base_pool_id_at(row))
                            .is_some()
                })
            {
                has_curve_metapool = true;
            }
        }
    }
    total_hops <= 1 || !has_curve_metapool
}

/// Complete Stage-4 exact `U256` replay outcome for a split set of candidate paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitReplayOutcome {
    /// Ordered concrete swap legs in exact sequential execution order.
    pub legs: Vec<SwapLeg>,
    /// Total exact `U256` input consumed across all splits (guaranteed `== total_amount_in`).
    pub total_amount_in: U256,
    /// Total exact `U256` output produced after sequential mutable-pool state transitions.
    pub total_amount_out: U256,
    /// Sum of enforceable post-slippage terminal leg minimums (`leg.min_amount_out`) across all splits.
    pub total_min_amount_out: U256,
    /// Sum of discontinuous pool + crossed-tick gas units across all executed legs (excluding tx base).
    pub total_legs_gas: u64,
    /// Total initialized CLMM ticks crossed across all legs.
    pub total_crossed_ticks: u32,
}

impl<'a> PoolStateOverlay<'a> {
    /// Creates an empty mutable overlay backed by immutable `snapshot`.
    #[must_use]
    pub fn new(snapshot: &'a PoolSnapshot) -> Self {
        Self {
            inner: PoolOverlay::for_execution(snapshot),
        }
    }

    /// Creates an execution-policy overlay backed by `view` (chaining atop any prefix overlay
    /// without cloning).
    #[must_use]
    pub(crate) fn from_view(view: SnapshotView<'a>) -> Self {
        let inner = view.overlay().map_or_else(
            || PoolOverlay::for_execution(view.snapshot()),
            PoolOverlay::from_parent_for_execution,
        );
        Self { inner }
    }

    /// Creates a child overlay layered atop immutable `parent` with zero cloning.
    #[must_use]
    pub(crate) fn from_parent(parent: &'a Self) -> Self {
        Self {
            inner: PoolOverlay::from_parent(&parent.inner),
        }
    }

    /// Clears all mutated pool entries so this overlay can be reused without re-allocating.
    pub fn reset(&mut self) {
        self.inner.reset();
    }

    /// Quotes a single directed hop against this overlay WITHOUT capturing/mutating post-state
    /// (skips post-tick recovery and overlay state writes for final-touch coupled hops).
    ///
    /// # Errors
    ///
    /// Propagates the same [`RoutingError`] variants as [`Self::execute_hop`].
    pub(crate) fn quote_hop(
        &self,
        hop: PathHop,
        amount_in: U256,
    ) -> Result<ReplayedHop, RoutingError> {
        let quote = self
            .inner
            .quote_swap_for_execution(hop.pool_id, hop.token_in, hop.token_out, amount_in)
            .map_err(|err| RoutingError::from_protocol_error(hop.pool_id, err))?;
        let pool_address = pool_address_in_snapshot(self.inner.snapshot(), hop.pool_id)?;

        Ok(ReplayedHop {
            pool_address,
            protocol_tag: quote.pool_kind,
            amount_out: quote.amount_out,
            crossed_ticks: quote.crossed_ticks,
            hop_gas: quote.estimated_gas,
        })
    }

    /// Executes a single directed hop `(pool_id, token_in -> token_out, amount_in)` in exact `U256`,
    /// mutating the overlay's pool state so all subsequent legs see the post-swap reserves/ticks!
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError`] if the pool lacks liquidity, hits its hydrated tick-window boundary,
    /// fails Curve convergence, is expired (Pendle), is paused/capped (ERC-4626), or has a denied hook.
    pub fn execute_hop(
        &mut self,
        hop: PathHop,
        amount_in: U256,
    ) -> Result<ReplayedHop, RoutingError> {
        let quote = self
            .inner
            .apply_swap(hop.pool_id, hop.token_in, hop.token_out, amount_in)
            .map_err(|err| RoutingError::from_protocol_error(hop.pool_id, err))?;
        let pool_address = pool_address_in_snapshot(self.inner.snapshot(), hop.pool_id)?;

        Ok(ReplayedHop {
            pool_address,
            protocol_tag: quote.pool_kind,
            amount_out: quote.amount_out,
            crossed_ticks: quote.crossed_ticks,
            hop_gas: quote.estimated_gas,
        })
    }

    /// Executes an entire multi-hop path sequentially against this overlay, mutating every
    /// touched pool along the way and returning the final output amount and cumulative legs.
    ///
    /// # Errors
    ///
    /// Propagates any hop execution error (tick exhaustion, Curve non-convergence, etc.).
    pub fn execute_path(
        &mut self,
        chain: Chain,
        path: &CandidatePath,
        amount_in: U256,
        max_slippage_bps: u16,
        split_index: u8,
        out_legs: &mut Vec<SwapLeg>,
    ) -> Result<ReplayedPath, RoutingError> {
        self.execute_path_sized(
            chain,
            path,
            amount_in,
            max_slippage_bps,
            split_index,
            out_legs,
            HopInput::Quoted,
        )
    }

    #[expect(clippy::too_many_arguments, reason = "concrete path replay inputs")]
    fn execute_path_sized(
        &mut self,
        chain: Chain,
        path: &CandidatePath,
        amount_in: U256,
        max_slippage_bps: u16,
        split_index: u8,
        out_legs: &mut Vec<SwapLeg>,
        hop_input: HopInput,
    ) -> Result<ReplayedPath, RoutingError> {
        let mut backend = ReplayHopExecutor::Overlay(self);
        execute_path_sized_with(
            &mut backend,
            chain,
            path,
            amount_in,
            max_slippage_bps,
            split_index,
            out_legs,
            hop_input,
        )
    }
}

enum ReplayHopExecutor<'a, 's> {
    ReadOnly(SnapshotView<'s>),
    ReadOnlyCached(&'a mut PreparedHopQuoteCache<'s>),
    Overlay(&'a mut PoolStateOverlay<'s>),
}

impl<'s> ReplayHopExecutor<'_, 's> {
    #[inline]
    const fn snapshot(&self) -> &'s PoolSnapshot {
        match self {
            Self::ReadOnly(view) => view.snapshot(),
            Self::ReadOnlyCached(c) => c.snapshot(),
            Self::Overlay(o) => o.inner.snapshot(),
        }
    }

    #[inline]
    fn execute_hop(&mut self, hop: PathHop, amount_in: U256) -> Result<ReplayedHop, RoutingError> {
        match self {
            Self::ReadOnly(view) => {
                let quote = view
                    .quote_swap_for_execution(hop.pool_id, hop.token_in, hop.token_out, amount_in)
                    .map_err(|err| RoutingError::from_protocol_error(hop.pool_id, err))?;
                let pool_address = pool_address_in_snapshot(view.snapshot(), hop.pool_id)?;
                Ok(ReplayedHop {
                    pool_address,
                    protocol_tag: quote.pool_kind,
                    amount_out: quote.amount_out,
                    crossed_ticks: quote.crossed_ticks,
                    hop_gas: quote.estimated_gas,
                })
            }
            Self::ReadOnlyCached(cache) => cache.quote_hop(hop, amount_in),
            Self::Overlay(overlay) => overlay.execute_hop(hop, amount_in),
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "concrete path replay inputs")]
fn execute_path_sized_with(
    executor: &mut ReplayHopExecutor<'_, '_>,
    chain: Chain,
    path: &CandidatePath,
    amount_in: U256,
    max_slippage_bps: u16,
    split_index: u8,
    out_legs: &mut Vec<SwapLeg>,
    hop_input: HopInput,
) -> Result<ReplayedPath, RoutingError> {
    if path.hops.is_empty() || amount_in.is_zero() {
        return Err(RoutingError::InvalidRequest("empty path or zero amount_in"));
    }
    let mut current_amt = amount_in;
    let mut terminal_min_out = U256::ZERO;
    let mut gas_sum: u64 = 0;
    let mut ticks_sum: u32 = 0;

    for (index, &hop) in path.hops.iter().enumerate() {
        if current_amt.is_zero() {
            return Err(RoutingError::InsufficientLiquidity {
                pool_id: hop.pool_id,
            });
        }
        let replayed = executor.execute_hop(hop, current_amt)?;
        let min_out = apply_slippage_floor(replayed.amount_out, max_slippage_bps)?;
        let snapshot = executor.snapshot();
        let tok_in_asset = token_id_to_asset(snapshot, chain, hop.token_in)?;
        let tok_out_asset = token_id_to_asset(snapshot, chain, hop.token_out)?;

        out_legs.push(SwapLeg {
            pool_id: hop.pool_id,
            pool_address: replayed.pool_address,
            protocol_tag: replayed.protocol_tag,
            protocol_id: resolved_protocol_id(snapshot, hop.pool_id, replayed.protocol_tag),
            token_in: tok_in_asset,
            token_out: tok_out_asset,
            amount_in: current_amt,
            expected_amount_out: replayed.amount_out,
            min_amount_out: min_out,
            estimated_gas: replayed.hop_gas,
            crossed_ticks: replayed.crossed_ticks,
            split_index,
        });
        current_amt = if matches!(hop_input, HopInput::Guaranteed)
            && index.saturating_add(1) < path.hops.len()
        {
            min_out
        } else {
            replayed.amount_out
        };
        terminal_min_out = min_out;
        gas_sum = gas_sum.saturating_add(replayed.hop_gas);
        ticks_sum = ticks_sum.saturating_add(u32::from(replayed.crossed_ticks));
    }

    Ok(ReplayedPath {
        amount_out: current_amt,
        min_amount_out: terminal_min_out,
        gas_units: gas_sum,
        crossed_ticks: ticks_sum,
    })
}

fn split_supports_readonly_replay(
    snapshot: &PoolSnapshot,
    paths: &[&CandidatePath],
    split_amounts: &[U256],
) -> bool {
    let mut seen: SmallVec<[PoolId; 16]> = SmallVec::new();
    let mut total_hops = 0usize;
    let mut has_curve_metapool = false;
    for (&path, &amt) in paths.iter().zip(split_amounts.iter()) {
        if amt.is_zero() {
            continue;
        }
        for &hop in &path.hops {
            total_hops = total_hops.saturating_add(1);
            if seen.contains(&hop.pool_id) {
                return false;
            }
            seen.push(hop.pool_id);
            if !has_curve_metapool
                && snapshot.csr.locator(hop.pool_id).is_some_and(|loc| {
                    loc.protocol_tag == PoolKindTag::CurveNg
                        && usize::try_from(loc.row_index)
                            .ok()
                            .and_then(|row| snapshot.curve_ng.base_pool_id_at(row))
                            .is_some()
                })
            {
                has_curve_metapool = true;
            }
        }
    }
    total_hops <= 1 || !has_curve_metapool
}

/// Quantizes non-negative integer split weights (`u64` or `u128`) into exact `U256` per-split
/// input amounts.
///
/// The amounts sum EXACTLY to `total_amount_in` (`SPEC-06 §5.4` conservation invariant). Each
/// positive weight first gets the floor of its share; the fewer than `K` units left over go by
/// highest averages (D'Hondt): one at a time to the leg with the largest `weight / (amount + 1)`,
/// ties to `best_marginal_idx` and then to the lower index. The amounts are therefore the top
/// `total_amount_in` seats of one fixed order, so no leg's amount falls when the total rises
/// (house monotonicity, which the exact-output search relies on), a zero weight gets nothing,
/// and each amount stays within `K − 1` units above its floor share. Scaling every weight by the
/// same factor leaves the amounts unchanged.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if weights are empty or sum to zero, or
/// [`RoutingError::MathOverflow`] on arithmetic overflow.
pub fn quantize_split_amounts_u256<W: Copy + Into<u128>>(
    total_amount_in: U256,
    weights: &[W],
    best_marginal_idx: usize,
) -> Result<SmallVec<[U256; 8]>, RoutingError> {
    let mut amounts = SmallVec::with_capacity(weights.len());
    allocate_monotone_into(total_amount_in, weights, best_marginal_idx, &mut amounts)?;
    Ok(amounts)
}

/// [`quantize_split_amounts_u256`] into a reused buffer: highest-averages allocation of
/// `total` over `weights`, ties to `tie_first` and then to the lower index.
pub(crate) fn allocate_monotone_into<W: Copy + Into<u128>>(
    total: U256,
    weights: &[W],
    tie_first: usize,
    amounts: &mut SmallVec<[U256; 8]>,
) -> Result<(), RoutingError> {
    amounts.clear();
    if weights.is_empty() || total.is_zero() {
        return Err(RoutingError::InvalidRequest(
            "cannot quantize empty split weights or zero input",
        ));
    }
    let mut weight_sum = U256::ZERO;
    for &w in weights {
        weight_sum = weight_sum
            .checked_add(U256::from(w.into()))
            .ok_or(RoutingError::MathOverflow)?;
    }
    if weight_sum.is_zero() {
        return Err(RoutingError::InvalidRequest(
            "split weights must have positive sum",
        ));
    }

    // Floor quotas: exactly the seats whose average is at least `weight_sum / total`. Each is at
    // most `total` (a weight is at most the sum), so the 512-bit product never overflows.
    let mut allocated = U256::ZERO;
    for &w in weights {
        let w: u128 = w.into();
        let quota = if w == 0 {
            U256::ZERO
        } else {
            u256_mul_div_floor(total, U256::from(w), weight_sum)?
        };
        allocated = allocated
            .checked_add(quota)
            .ok_or(RoutingError::MathOverflow)?;
        amounts.push(quota);
    }

    // Fewer than K units remain; each goes to the best next seat.
    let mut remainder = total
        .checked_sub(allocated)
        .ok_or(RoutingError::MathOverflow)?;
    for _ in 0..weights.len() {
        if remainder.is_zero() {
            break;
        }
        let winner = best_next_seat(weights, amounts, tie_first)?;
        let slot = amounts.get_mut(winner).ok_or(UNSEATED)?;
        *slot = slot.checked_add(U256::from(1u64)).ok_or(UNSEATED)?;
        remainder = remainder.checked_sub(U256::from(1u64)).ok_or(UNSEATED)?;
    }
    if remainder.is_zero() {
        Ok(())
    } else {
        Err(UNSEATED)
    }
}

/// The highest-averages allocation left a unit unseated or seated it outside the legs: it seats
/// fewer than `K` units after the floor quotas, so this cannot happen.
const UNSEATED: RoutingError =
    RoutingError::InvariantViolated("split allocation left part of its input unseated");

/// Index of the positive weight whose next seat has the highest average `w / (seats + 1)`:
/// cross-multiplied in 512 bits, ties to `tie_first` and then to the lower index.
fn best_next_seat<W: Copy + Into<u128>>(
    weights: &[W],
    seats: &[U256],
    tie_first: usize,
) -> Result<usize, RoutingError> {
    let next_divisor = |seats: U256| widen(seats).checked_add(U512::from(1u64));
    let mut best: Option<(usize, U512, U512)> = None;
    for (idx, (&w, &held)) in weights.iter().zip(seats).enumerate() {
        let w: u128 = w.into();
        if w == 0 {
            continue;
        }
        let weight = U512::from(w);
        let divisor = next_divisor(held).ok_or(RoutingError::MathOverflow)?;
        let wins = match best {
            None => true,
            Some((best_idx, best_weight, best_divisor)) => {
                // w / divisor > best_weight / best_divisor, without division.
                let mine = weight
                    .checked_mul(best_divisor)
                    .ok_or(RoutingError::MathOverflow)?;
                let theirs = best_weight
                    .checked_mul(divisor)
                    .ok_or(RoutingError::MathOverflow)?;
                mine > theirs
                    || (mine == theirs && tie_rank(idx, tie_first) < tie_rank(best_idx, tie_first))
            }
        };
        if wins {
            best = Some((idx, weight, divisor));
        }
    }
    best.map(|(idx, ..)| idx)
        .ok_or(RoutingError::InvalidRequest(
            "split weights must have positive sum",
        ))
}

/// Tie order of the highest-averages allocation: `tie_first`, then ascending index.
const fn tie_rank(idx: usize, tie_first: usize) -> (bool, usize) {
    (idx != tie_first, idx)
}

/// `value` widened to 512 bits.
pub(crate) const fn widen(value: U256) -> U512 {
    let [l0, l1, l2, l3] = *value.as_limbs();
    U512::from_limbs([l0, l1, l2, l3, 0, 0, 0, 0])
}

/// The leg that wins allocation ties: the path with the best Stage-1 heuristic score (the last
/// one on equal scores).
pub(crate) fn tie_first_index<P: core::borrow::Borrow<CandidatePath>>(paths: &[P]) -> usize {
    paths
        .iter()
        .enumerate()
        .max_by_key(|(_, p)| p.borrow().heuristic_score)
        .map_or(0, |(i, _)| i)
}

/// Replays a complete split route `(paths, split_amounts)` sequentially against a fresh mutable
/// [`PoolStateOverlay`], guaranteeing ZERO shared-pool double-quoting (`FC-05`).
///
/// # Errors
///
/// Returns [`RoutingError`] if any split leg fails exact `U256` replay or conservation fails.
pub fn replay_split_sequential(
    snapshot: &PoolSnapshot,
    chain: Chain,
    paths: &[&CandidatePath],
    split_amounts: &[U256],
    max_slippage_bps: u16,
) -> Result<SplitReplayOutcome, RoutingError> {
    replay_split_sized(
        SnapshotView::base(snapshot),
        chain,
        paths,
        split_amounts,
        max_slippage_bps,
        HopInput::Quoted,
        None,
    )
}

fn replay_split_sized<'s>(
    view: SnapshotView<'s>,
    chain: Chain,
    paths: &[&CandidatePath],
    split_amounts: &[U256],
    max_slippage_bps: u16,
    hop_input: HopInput,
    hop_cache: Option<&mut PreparedHopQuoteCache<'s>>,
) -> Result<SplitReplayOutcome, RoutingError> {
    if paths.is_empty() || paths.len() != split_amounts.len() {
        return Err(RoutingError::InvalidRequest(
            "paths and split_amounts length mismatch",
        ));
    }

    let mut stateful_overlay =
        (!split_supports_readonly_replay(view.snapshot(), paths, split_amounts))
            .then(|| PoolStateOverlay::from_view(view));
    let mut executor = match (stateful_overlay.as_mut(), hop_cache) {
        (Some(overlay), _) => ReplayHopExecutor::Overlay(overlay),
        (None, Some(cache)) => ReplayHopExecutor::ReadOnlyCached(cache),
        (None, None) => ReplayHopExecutor::ReadOnly(view),
    };
    let mut legs: Vec<SwapLeg> = Vec::with_capacity(paths.len().saturating_mul(2));
    let mut total_in = U256::ZERO;
    let mut total_out = U256::ZERO;
    let mut total_min_out = U256::ZERO;
    let mut total_legs_gas: u64 = 0;
    let mut total_crossed_ticks: u32 = 0;

    let mut active_split_idx: u8 = 0;
    for (path, &amt_in) in paths.iter().zip(split_amounts.iter()) {
        if amt_in.is_zero() {
            continue;
        }
        let replayed = execute_path_sized_with(
            &mut executor,
            chain,
            path,
            amt_in,
            max_slippage_bps,
            active_split_idx,
            &mut legs,
            hop_input,
        )?;
        total_in = total_in
            .checked_add(amt_in)
            .ok_or(RoutingError::MathOverflow)?;
        total_out = total_out
            .checked_add(replayed.amount_out)
            .ok_or(RoutingError::MathOverflow)?;
        total_min_out = total_min_out
            .checked_add(replayed.min_amount_out)
            .ok_or(RoutingError::MathOverflow)?;
        total_legs_gas = total_legs_gas.saturating_add(replayed.gas_units);
        total_crossed_ticks = total_crossed_ticks.saturating_add(replayed.crossed_ticks);
        active_split_idx = active_split_idx.saturating_add(1);
    }

    if legs.is_empty() || total_out.is_zero() {
        return Err(RoutingError::Infeasible(
            "split replay produced zero executable output".to_owned(),
        ));
    }

    Ok(SplitReplayOutcome {
        legs,
        total_amount_in: total_in,
        total_amount_out: total_out,
        total_min_amount_out: total_min_out,
        total_legs_gas,
        total_crossed_ticks,
    })
}

/// Quantizes `amount_in` over `weights` (ties to the path with the best heuristic score) and
/// replays the split sequentially, as Stage 3 evaluates every candidate active set.
///
/// # Errors
///
/// Returns [`RoutingError`] if quantization or sequential replay fails.
pub fn replay_weighted_split<W: Copy + Into<u128>>(
    snapshot: &PoolSnapshot,
    chain: Chain,
    paths: &[&CandidatePath],
    weights: &[W],
    amount_in: U256,
    max_slippage_bps: u16,
) -> Result<SplitReplayOutcome, RoutingError> {
    let split_amounts = quantize_split_amounts_u256(amount_in, weights, tie_first_index(paths))?;
    replay_split_sequential(snapshot, chain, paths, &split_amounts, max_slippage_bps)
}

pub(crate) fn replay_weighted_split_at_guaranteed_inputs_with_cache<'s, W: Copy + Into<u128>>(
    view: SnapshotView<'s>,
    chain: Chain,
    paths: &[&CandidatePath],
    weights: &[W],
    amount_in: U256,
    max_slippage_bps: u16,
    hop_cache: &mut PreparedHopQuoteCache<'s>,
) -> Result<SplitReplayOutcome, RoutingError> {
    let amounts = quantize_split_amounts_u256(amount_in, weights, tie_first_index(paths))?;
    replay_split_sized(
        view,
        chain,
        paths,
        &amounts,
        max_slippage_bps,
        HopInput::Guaranteed,
        Some(hop_cache),
    )
}

/// Replays concrete leg arguments using the minimum enforceable intermediate amount.
///
/// VM lowering also uses these amounts to prove funding. When a venue can pipe an exact
/// runtime result, the VM substitutes it for this static input and enforces the same floors.
///
/// # Errors
///
/// Returns an error when quantization or the sequential replay fails.
pub fn replay_weighted_split_at_guaranteed_inputs<W: Copy + Into<u128>>(
    snapshot: &PoolSnapshot,
    chain: Chain,
    paths: &[&CandidatePath],
    weights: &[W],
    amount_in: U256,
    max_slippage_bps: u16,
) -> Result<SplitReplayOutcome, RoutingError> {
    let amounts = quantize_split_amounts_u256(amount_in, weights, tie_first_index(paths))?;
    replay_split_at_guaranteed_inputs(
        SnapshotView::base(snapshot),
        chain,
        paths,
        &amounts,
        max_slippage_bps,
    )
}

pub(crate) fn replay_split_at_guaranteed_inputs(
    view: SnapshotView<'_>,
    chain: Chain,
    paths: &[&CandidatePath],
    amounts: &[U256],
    max_slippage_bps: u16,
) -> Result<SplitReplayOutcome, RoutingError> {
    replay_split_sized(
        view,
        chain,
        paths,
        amounts,
        max_slippage_bps,
        HopInput::Guaranteed,
        None,
    )
}

/// Holds every contributor's enforced floor share to its reference-price floor (design §5.5).
///
/// A leg's floor is `floor(replay_out · (10000 − max_slippage_bps) / 10000)`, replayed at the
/// pool's fee in the pinned snapshot (the fee-cap replay arrives with PR-36, task 36.2). Each
/// contributor's share of it must reach the allocation's `min_amount_out`: the demand's
/// `reference_value · (10000 − max_price_deviation_bps) / 10000` scaled to the input that
/// contributor spent ([`crate::allocate_trade_proceeds`]), so an exact-output trade that
/// overpays its input misses it as surely as a spend bucket that is underpaid.
///
/// # Errors
///
/// Returns [`RoutingError::PriceDeviation`] for the first contributor whose share falls short.
pub fn enforce_reference_floors(allocations: &[PositionAllocation]) -> Result<(), RoutingError> {
    allocations
        .iter()
        .find(|alloc| alloc.enforceable_min_amount_out < alloc.min_amount_out)
        .map_or(Ok(()), |alloc| {
            Err(RoutingError::PriceDeviation {
                demand_index: alloc.demand_index,
                enforceable_out: alloc.enforceable_min_amount_out,
                reference_floor: alloc.min_amount_out,
            })
        })
}

/// Read-only exact single-hop quote that checks the venue's execution split.
///
/// # Errors
///
/// Propagates any exact swap error.
pub fn quote_single_hop_readonly(
    snapshot: &PoolSnapshot,
    hop: PathHop,
    amount_in: U256,
) -> Result<ReplayedHop, RoutingError> {
    let quote = quote_pool_swap_for_execution(
        snapshot,
        hop.pool_id,
        hop.token_in,
        hop.token_out,
        amount_in,
    )
    .map_err(|err| RoutingError::from_protocol_error(hop.pool_id, err))?;
    let pool_address = pool_address_in_snapshot(snapshot, hop.pool_id)?;
    Ok(ReplayedHop {
        pool_address,
        protocol_tag: quote.pool_kind,
        amount_out: quote.amount_out,
        crossed_ticks: quote.crossed_ticks,
        hop_gas: quote.estimated_gas,
    })
}

/// Applies slippage tolerance `max_slippage_bps` with conservative floor rounding.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if `max_slippage_bps > 10_000`.
pub fn apply_slippage_floor(amount: U256, max_slippage_bps: u16) -> Result<U256, RoutingError> {
    if max_slippage_bps > 10_000 {
        return Err(RoutingError::InvalidRequest(
            "max_slippage_bps cannot exceed 10_000",
        ));
    }
    let keep_bps = 10_000u32.saturating_sub(u32::from(max_slippage_bps));
    u256_mul_div_floor(amount, U256::from(keep_bps), U256::from(10_000u32))
}

pub(crate) fn pool_address_in_snapshot(
    snapshot: &PoolSnapshot,
    pool_id: PoolId,
) -> Result<Address, RoutingError> {
    let loc = snapshot
        .csr
        .locator(pool_id)
        .ok_or(RoutingError::InvalidSnapshot("pool_id missing CSR locator"))?;
    let row = usize::try_from(loc.row_index).map_err(|_| RoutingError::MathOverflow)?;
    let bytes = match loc.protocol_tag {
        PoolKindTag::UniV2 => snapshot.uni_v2.addresses.get(row),
        PoolKindTag::AeroV2 => snapshot.aero_v2.addresses.get(row),
        PoolKindTag::UniV3 => snapshot.uni_v3.addresses.get(row),
        PoolKindTag::AeroCl => snapshot.aero_cl.addresses.get(row),
        PoolKindTag::UniV4 => snapshot.uni_v4.clmm.addresses.get(row),
        PoolKindTag::CurveNg => snapshot.curve_ng.addresses.get(row),
        PoolKindTag::Balancer => snapshot.balancer.addresses.get(row),
        PoolKindTag::Pendle => snapshot.pendle.addresses.get(row),
        PoolKindTag::Erc4626 => snapshot.erc4626.vault_addresses.get(row),
        PoolKindTag::CurveCrypto => snapshot.curve_crypto.addresses.get(row),
        PoolKindTag::GyroElliptic => snapshot.gyro.addresses.get(row),
        PoolKindTag::DiscreteBin => snapshot.discrete_bin.addresses.get(row),
        PoolKindTag::ProactivePmm => snapshot.proactive_pmm.addresses.get(row),
        PoolKindTag::ShiftedCp => snapshot.shifted_cp.addresses.get(row),
    }
    .ok_or(RoutingError::InvalidSnapshot(
        "pool address row out of bounds",
    ))?;
    Ok(bytes.to_address())
}

fn token_id_to_asset(
    snapshot: &PoolSnapshot,
    chain: Chain,
    token_id: TokenId,
) -> Result<AssetId, RoutingError> {
    let meta = snapshot
        .token_meta(token_id)
        .ok_or(RoutingError::InvalidSnapshot("token_id missing TokenMeta"))?;
    let addr = meta.address.to_address();
    let kind = if addr == Address::ZERO {
        AssetKind::Native
    } else {
        AssetKind::Erc20(addr)
    };
    Ok(AssetId { chain, kind })
}

#[cfg(test)]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "test oracles use plain integer operators on bounded values"
)]
mod tests {
    use alloy_primitives::B256;
    use hpm_domain::BlockRef;
    use hpm_pool_state::{
        AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolLocator,
        PoolSnapshotHeader, TokenFlags, TokenMeta,
    };
    use proptest::collection::vec as prop_vec;
    use proptest::prelude::{ProptestConfig, proptest};

    use super::*;

    #[test]
    fn executable_replay_spends_the_guaranteed_intermediate() {
        let snapshot =
            cp_snapshot(&[(0, 2, 10_000, 10_000), (2, 1, 10_000, 10_000)]).expect("snapshot");
        let path = CandidatePath {
            hops: smallvec::smallvec![
                PathHop {
                    pool_id: PoolId(0),
                    token_in: TokenId(0),
                    token_out: TokenId(2)
                },
                PathHop {
                    pool_id: PoolId(1),
                    token_in: TokenId(2),
                    token_out: TokenId(1)
                },
            ],
            heuristic_score: 1,
        };
        let replay = replay_weighted_split_at_guaranteed_inputs(
            &snapshot,
            Chain::Base,
            &[&path],
            &[1_u64],
            U256::from(1_000),
            200,
        )
        .expect("replay");
        let first = replay.legs.first().expect("first hop");
        let second = replay.legs.get(1).expect("second hop");
        assert_eq!(second.amount_in, first.min_amount_out, "input ledger");
        assert!(
            second.amount_in < first.expected_amount_out,
            "quote has upside"
        );
        assert_eq!(
            replay.total_min_amount_out, second.min_amount_out,
            "terminal floor"
        );
    }

    /// A 30 bp constant-product pool: `(token_a, token_b, reserve_a, reserve_b)`.
    type Pool = (u32, u32, u128, u128);

    /// Tokens 0 (input), 1 (output) and 2 (a hop token), joined by `pools` in pool-id order.
    fn cp_snapshot(pools: &[Pool]) -> Option<PoolSnapshot> {
        let block = BlockRef {
            chain: Chain::Base,
            number: 1,
            hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x0F),
            timestamp: 1_795_000_000,
        };
        let token = |tag: u8| TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(tag)),
            decimals: 18,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 1,
        };
        let tokens = vec![token(0xA0), token(0xA1), token(0xA2)];
        let pairs: Vec<[TokenId; 2]> = pools
            .iter()
            .map(|&(a, b, ..)| [TokenId(a), TokenId(b)])
            .collect();
        let pair_refs: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let flags = PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH);
        let locators = (0u32..)
            .zip(pools)
            .map(|(row_index, _)| PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index,
            })
            .collect();
        let csr = PoolGraphCsr::build(3, &pair_refs, locators).ok()?;
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader::from_block_ref(block),
            tokens,
            csr,
            bitmaps,
        );
        for (pid, &(_, _, reserve_a, reserve_b)) in (0u32..).zip(pools) {
            let v2 = &mut snap.uni_v2;
            v2.pool_ids.push(PoolId(pid));
            v2.addresses
                .push(AddressBytes::from(Address::repeat_byte(0x40)));
            v2.reserve0.push(reserve_a);
            v2.reserve1.push(reserve_b);
            v2.fee_bps.push(30);
            v2.gas_overhead.push(95_000);
        }
        Some(snap)
    }

    /// A path through `pools` (pool ids), from token 0 to token 1 through token 2 when it has
    /// two hops.
    fn path(pools: &[u32], heuristic_score: u64) -> CandidatePath {
        let tokens: &[u32] = if pools.len() == 2 {
            &[0, 2, 1]
        } else {
            &[0, 1]
        };
        CandidatePath {
            hops: pools
                .iter()
                .zip(tokens.windows(2))
                .map(|(&pool, pair)| PathHop {
                    pool_id: PoolId(pool),
                    token_in: TokenId(pair.first().copied().unwrap_or(0)),
                    token_out: TokenId(pair.get(1).copied().unwrap_or(1)),
                })
                .collect(),
            heuristic_score,
        }
    }

    /// Pool-disjoint legs: `(hops, reserve_in, reserve_out, weight)` per leg, a direct pool or
    /// two pools through token 2, each with the given reserves.
    fn disjoint_shape(legs: &[(bool, u128, u128, u64)]) -> Option<(PoolSnapshot, SplitShape)> {
        let mut pools: Vec<Pool> = Vec::new();
        let mut paths = SmallVec::new();
        let mut weights = SmallVec::new();
        for (score, &(two_hops, reserve_in, reserve_out, weight)) in (0u64..).zip(legs) {
            let first = u32::try_from(pools.len()).ok()?;
            if two_hops {
                pools.push((0, 2, reserve_in, reserve_out));
                pools.push((2, 1, reserve_in, reserve_out));
                paths.push(path(&[first, first + 1], score));
            } else {
                pools.push((0, 1, reserve_in, reserve_out));
                paths.push(path(&[first], score));
            }
            weights.push(u128::from(weight));
        }
        Some((cp_snapshot(&pools)?, SplitShape { paths, weights }))
    }

    /// Whether some leg with weight delivers nothing at `amount_in`, by independent read-only
    /// quotes on the snapshot (the legs share no pool).
    fn has_dead_leg(snap: &PoolSnapshot, shape: &SplitShape, amount_in: U256) -> bool {
        let amounts = quantized(amount_in, &shape.weights, tie_first_index(&shape.paths));
        shape
            .paths
            .iter()
            .zip(&shape.weights)
            .zip(amounts)
            .filter(|&((_, &weight), _)| weight > 0)
            .any(|((path, _), leg_in)| {
                let mut amount = leg_in;
                for &hop in &path.hops {
                    if amount.is_zero() {
                        return true;
                    }
                    amount = quote_single_hop_readonly(snap, hop, amount)
                        .map_or(U256::ZERO, |quoted| quoted.amount_out);
                }
                amount.is_zero()
            })
    }

    /// Probe outputs at `1..=max` and whether each replay agrees with the full replay.
    fn probe_series(snap: &PoolSnapshot, shape: &SplitShape, max: u64) -> Vec<U256> {
        let mut probe = ShapeProbe::new(snap, shape);
        (1..=max)
            .map(|x| {
                probe
                    .total_out(U256::from(x))
                    .expect("pool-disjoint CP legs replay")
            })
            .collect()
    }

    #[test]
    fn shape_probe_is_monotone_and_dead_only_below_a_threshold_on_disjoint_splits() {
        let shapes = [
            vec![(false, 1_000, 3_000, 7), (true, 500, 900, 3)],
            vec![
                (false, 2_000, 2_000, 1),
                (false, 100, 400, 1),
                (true, 50, 5_000, 2),
            ],
        ];
        for legs in shapes {
            let (snap, shape) = disjoint_shape(&legs).expect("shape");
            let outputs = probe_series(&snap, &shape, 5_000);
            assert!(
                outputs.windows(2).all(|w| w.first() <= w.get(1)),
                "nondecreasing: {legs:?}"
            );
            let first_live = outputs.iter().position(|out| !out.is_zero());
            assert!(
                first_live.is_some_and(|i| outputs.iter().skip(i).all(|out| !out.is_zero())),
                "the dead region is a prefix: {legs:?}"
            );
        }
    }

    #[test]
    fn shape_probe_reads_a_dust_leg_as_short_until_it_first_delivers() {
        // Weights 4999 : 1. The dust leg gets its first unit near 5,000 and runs through two
        // pools; until it delivers, the shape is short however much the main leg buys, so
        // its inputs that cover a target stay upward-closed.
        let legs = [(false, 1_000_000, 1_000_000, 4_999), (true, 10, 10_000, 1)];
        let (snap, shape) = disjoint_shape(&legs).expect("shape");
        let outputs = probe_series(&snap, &shape, 6_000);
        let first_live = outputs
            .iter()
            .position(|out| !out.is_zero())
            .expect("the dust leg delivers below 6,000");
        assert!(
            first_live >= 4_997,
            "short until the dust leg's first unit: {first_live}"
        );
        let live = outputs.get(first_live..).unwrap_or_default();
        assert!(
            live.windows(2).all(|w| w.first() <= w.get(1)) && live.iter().all(|o| !o.is_zero()),
            "nondecreasing and live from there on"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn prop_shape_probe_equals_the_full_replay_wherever_no_leg_is_dead(
            legs in prop_vec((proptest::bool::ANY, 10u128..1_000_000, 10u128..1_000_000, 0u64..=100), 1..=4),
            amount_in in 1u64..100_000,
        ) {
            if legs.iter().all(|&(.., weight)| weight == 0) {
                return Ok(());
            }
            let (snap, shape) = disjoint_shape(&legs).expect("shape");
            let x = U256::from(amount_in);
            let probed = ShapeProbe::new(&snap, &shape).total_out(x).expect("CP legs replay");
            let dead = has_dead_leg(&snap, &shape, x);
            assert_eq!(probed.is_zero(), dead, "zero exactly when a leg is dead: {legs:?} at {x}");
            if !dead {
                let replayed = shape.replay(&snap, Chain::Base, x, 0).expect("replays");
                assert_eq!(probed, replayed.total_amount_out, "{legs:?} at {x}");
                assert_eq!(replayed.total_amount_in, x, "conservation");
            }
        }
    }

    /// Highest-averages seats handed out one unit at a time: the next unit goes to the
    /// positive weight with the largest `w / (seats + 1)`, ties to `tie_first` and then to the
    /// lower index.
    struct SeatByUnit {
        weights: Vec<u64>,
        tie_first: usize,
        seats: Vec<u64>,
    }

    impl SeatByUnit {
        fn new(weights: &[u64], tie_first: usize) -> Self {
            Self {
                weights: weights.to_vec(),
                tie_first,
                seats: vec![0; weights.len()],
            }
        }

        fn rank(&self, i: usize) -> (bool, usize) {
            (i != self.tie_first, i)
        }

        fn seat_one(&mut self) {
            let mut best: Option<usize> = None;
            for (i, &w) in self.weights.iter().enumerate() {
                if w == 0 {
                    continue;
                }
                let better = best.is_none_or(|b| {
                    let (wb, sb) = (self.weights.get(b).copied(), self.seats.get(b).copied());
                    let (wb, sb) = (u128::from(wb.unwrap_or(0)), u128::from(sb.unwrap_or(0)));
                    let si = u128::from(self.seats.get(i).copied().unwrap_or(0));
                    let (mine, theirs) = (u128::from(w) * (sb + 1), wb * (si + 1));
                    mine > theirs || (mine == theirs && self.rank(i) < self.rank(b))
                });
                if better {
                    best = Some(i);
                }
            }
            if let Some(seat) = best.and_then(|b| self.seats.get_mut(b)) {
                *seat += 1;
            }
        }

        fn amounts(&self) -> Vec<U256> {
            self.seats.iter().map(|&s| U256::from(s)).collect()
        }
    }

    fn quantized<W: Copy + Into<u128>>(x: U256, weights: &[W], tie_first: usize) -> Vec<U256> {
        quantize_split_amounts_u256(x, weights, tie_first)
            .expect("positive weights and input")
            .to_vec()
    }

    #[test]
    fn split_allocation_p2_1_never_shrinks_a_leg_when_the_input_grows() {
        // GPT review P2-1: equal weights, remainder to leg 0. Flooring and handing the whole
        // remainder to one leg gave [2, 0, 0] at 2 and [1, 1, 1] at 3.
        let weights = [1u64, 1, 1];
        let at_two = quantized(U256::from(2u64), &weights, 0);
        let at_three = quantized(U256::from(3u64), &weights, 0);
        assert!(
            at_two.iter().zip(&at_three).all(|(a, b)| a <= b),
            "{at_two:?} -> {at_three:?}"
        );
        assert_eq!(
            at_two,
            [U256::from(1u64), U256::from(1u64), U256::ZERO],
            "tie to the first leg, then the lower index"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 96, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn prop_split_allocation_equals_seat_by_seat_highest_averages(
            weights in prop_vec(0u64..=50, 1..=6),
            tie_seed in 0usize..6,
        ) {
            prop_assume_positive(&weights)?;
            let tie_first = tie_seed % weights.len();
            let mut reference = SeatByUnit::new(&weights, tie_first);
            for x in 1..=2_000u64 {
                reference.seat_one();
                let got = quantized(U256::from(x), &weights, tie_first);
                assert_eq!(got, reference.amounts(), "x={x} weights={weights:?} tie={tie_first}");
            }
        }

        #[test]
        fn prop_split_allocation_is_house_monotone_and_within_quota(
            x in 1u128..u128::MAX,
            step in 1u64..u64::MAX,
            weights in prop_vec(proptest::sample::select(vec![0u64, 1, 2, 7, 1_000_000_000, u64::MAX - 1, u64::MAX]), 1..=8),
            tie_seed in 0usize..8,
        ) {
            prop_assume_positive(&weights)?;
            let tie_first = tie_seed % weights.len();
            let x = U256::from(x);
            let base = quantized(x, &weights, tie_first);
            assert_eq!(base.iter().fold(U256::ZERO, |acc, &a| acc + a), x, "conservation");
            let sum: u128 = weights.iter().map(|&w| u128::from(w)).sum();
            let positive = weights.iter().filter(|&&w| w > 0).count();
            for (&w, &a) in weights.iter().zip(&base) {
                let quota = x * U256::from(w) / U256::from(sum);
                assert!(quota <= a, "lower quota: {quota} <= {a}");
                assert!(a <= quota + U256::from(positive - 1), "upper bound: {a} <= {quota} + K - 1");
                assert!(w > 0 || a.is_zero(), "a zero weight gets nothing");
            }
            for grown in [x + U256::from(1u64), x + U256::from(step)] {
                let more = quantized(grown, &weights, tie_first);
                assert!(
                    base.iter().zip(&more).all(|(a, b)| a <= b),
                    "{base:?} -> {more:?} at {grown}"
                );
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn prop_split_allocation_on_u128_weights_is_house_monotone_exact_and_scale_free(
            x in 1u128..u128::MAX,
            step in 1u64..u64::MAX,
            weights in prop_vec(
                proptest::sample::select(vec![
                    0u128, 1, 7, 40_000, u128::from(u64::MAX), 1 << 64, 1 << 80,
                    1_000_000_000_000_000_000_000_000, u128::MAX - 1, u128::MAX,
                ]),
                1..=6,
            ),
            tie_seed in 0usize..6,
            scale in 1u128..=1_000,
        ) {
            // Capacity weights span the whole planning range, dust next to 2¹²⁸ − 1 included:
            // conservation, the quota bounds and house monotonicity hold with a 256-bit weight
            // sum, and weights scaled by a common factor allocate the same amounts.
            prop_assume_positive(&weights)?;
            let tie_first = tie_seed % weights.len();
            let x = U256::from(x);
            let base = quantized(x, &weights, tie_first);
            assert_eq!(base.iter().fold(U256::ZERO, |acc, &a| acc + a), x, "conservation");
            let sum = weights.iter().fold(U256::ZERO, |acc, &w| acc + U256::from(w));
            let positive = weights.iter().filter(|&&w| w > 0).count();
            for (&w, &a) in weights.iter().zip(&base) {
                let quota = U512::from(x) * U512::from(w) / U512::from(sum);
                let a = U512::from(a);
                assert!(quota <= a && a <= quota + U512::from(positive - 1), "quota {quota}: {a}");
            }
            let grown = x.saturating_add(U256::from(step)).min(U256::from(u128::MAX));
            let more = quantized(grown, &weights, tie_first);
            assert!(base.iter().zip(&more).all(|(a, b)| a <= b), "{base:?} -> {more:?}");
            if let Some(scaled) = weights.iter().map(|&w| w.checked_mul(scale)).collect::<Option<Vec<u128>>>() {
                assert_eq!(quantized(x, &scaled, tie_first), base, "scale-free: x{scale}");
            }
        }
    }

    /// Skips weight vectors without a positive weight.
    fn prop_assume_positive<W: Copy + Into<u128>>(
        weights: &[W],
    ) -> Result<(), proptest::test_runner::TestCaseError> {
        if weights.iter().any(|&w| w.into() > 0) {
            Ok(())
        } else {
            Err(proptest::test_runner::TestCaseError::reject(
                "no positive weight",
            ))
        }
    }
}
