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
use hpm_kernel::{Rounding, checked_mul_div_u128};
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

/// Minimum positive-leg count at which remainder seating switches from a flat scan to an
/// in-place binary max-heap (`O(K + R log K)` instead of `O(K * R)`).
const HEAP_SEAT_THRESHOLD: usize = 10;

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

    let mut sum_u128: u128 = 0;
    let mut sum_overflowed = false;
    let mut weight_sum = U256::ZERO;
    let mut max_weight: u128 = 0;
    let mut positive_count: usize = 0;
    let mut only_positive_idx: usize = 0;

    for (idx, &raw_w) in weights.iter().enumerate() {
        let w: u128 = raw_w.into();
        if w == 0 {
            continue;
        }
        positive_count = positive_count.saturating_add(1);
        only_positive_idx = idx;
        if w > max_weight {
            max_weight = w;
        }
        if sum_overflowed {
            weight_sum = weight_sum
                .checked_add(U256::from(w))
                .ok_or(RoutingError::MathOverflow)?;
        } else if let Some(next) = sum_u128.checked_add(w) {
            sum_u128 = next;
        } else {
            sum_overflowed = true;
            weight_sum = U256::from(sum_u128)
                .checked_add(U256::from(w))
                .ok_or(RoutingError::MathOverflow)?;
        }
    }
    if positive_count == 0 {
        return Err(RoutingError::InvalidRequest(
            "split weights must have positive sum",
        ));
    }

    // Single positive leg takes 100% of `total` with zero divisions or seating loops.
    if positive_count == 1 {
        amounts.resize(weights.len(), U256::ZERO);
        if let Some(slot) = amounts.get_mut(only_positive_idx) {
            *slot = total;
        }
        return Ok(());
    }

    let [t0, t1, t2, t3] = *total.as_limbs();
    if !sum_overflowed
        && t1 == 0
        && t2 == 0
        && t3 == 0
        && t0 < u64::MAX
        && let Ok(max_w64) = u64::try_from(max_weight)
    {
        return allocate_monotone_u64(
            t0,
            weights,
            sum_u128,
            max_w64,
            positive_count,
            tie_first,
            amounts,
        );
    }

    let sum_u128_opt = (!sum_overflowed).then_some(sum_u128);
    if !sum_overflowed {
        weight_sum = U256::from(sum_u128);
    }

    if t2 == 0 && t3 == 0 {
        let total_u128 = (u128::from(t1) << 64) | u128::from(t0);
        if total_u128 < u128::MAX {
            return allocate_monotone_u128(
                total,
                total_u128,
                weights,
                weight_sum,
                sum_u128_opt,
                positive_count,
                tie_first,
                amounts,
            );
        }
    }

    allocate_monotone_u256(
        total,
        weights,
        weight_sum,
        positive_count,
        tie_first,
        amounts,
    )
}

/// Exact fast path for `total < u64::MAX` and all `weights <= u64::MAX` (`held + 1 <= u64::MAX`,
/// cross-products fit in `u128` without overflow).
fn allocate_monotone_u64<W: Copy + Into<u128>>(
    total: u64,
    weights: &[W],
    sum_u128: u128,
    max_w64: u64,
    positive_count: usize,
    tie_first: usize,
    amounts: &mut SmallVec<[U256; 8]>,
) -> Result<(), RoutingError> {
    let mut held: SmallVec<[u64; 32]> = SmallVec::with_capacity(weights.len());
    let mut allocated: u64 = 0;

    if let Some(sum64) = u64::try_from(sum_u128)
        .ok()
        .filter(|_| total.checked_mul(max_w64).is_some())
    {
        for &raw_w in weights {
            let w = u64::try_from(raw_w.into()).map_err(|_| RoutingError::MathOverflow)?;
            let quota = if w == 0 {
                0
            } else {
                total.wrapping_mul(w).checked_div(sum64).ok_or(UNSEATED)?
            };
            allocated = allocated
                .checked_add(quota)
                .ok_or(RoutingError::MathOverflow)?;
            held.push(quota);
        }
    } else {
        let total_wide = u128::from(total);
        for &raw_w in weights {
            let w: u128 = raw_w.into();
            let quota = if w == 0 {
                0
            } else {
                let q = total_wide
                    .wrapping_mul(w)
                    .checked_div(sum_u128)
                    .ok_or(UNSEATED)?;
                u64::try_from(q).map_err(|_| RoutingError::MathOverflow)?
            };
            allocated = allocated
                .checked_add(quota)
                .ok_or(RoutingError::MathOverflow)?;
            held.push(quota);
        }
    }

    let remainder = total
        .checked_sub(allocated)
        .ok_or(RoutingError::MathOverflow)?;
    let rem_usize = usize::try_from(remainder).map_err(|_| UNSEATED)?;
    if rem_usize >= weights.len() {
        return Err(UNSEATED);
    }

    if rem_usize > 0 {
        seat_remainder_by_order(
            weights,
            &mut held,
            rem_usize,
            positive_count,
            tie_first,
            |h| h.checked_add(1).ok_or(UNSEATED),
            |wa, ha, wb, hb| {
                let lhs = wa.wrapping_mul(u128::from(hb.wrapping_add(1)));
                let rhs = wb.wrapping_mul(u128::from(ha.wrapping_add(1)));
                lhs.cmp(&rhs)
            },
        )?;
    }

    amounts.reserve(held.len());
    for h in held {
        amounts.push(U256::from(h));
    }
    Ok(())
}

/// Exact fast path for `total < u128::MAX` (`held + 1 <= u128::MAX`, cross-products fit in
/// 256-bit `(u128, u128)` via `mul_u128_wide` without `U512`).
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper carries pre-scanned totals to avoid a second pass over weights"
)]
fn allocate_monotone_u128<W: Copy + Into<u128>>(
    total: U256,
    total_u128: u128,
    weights: &[W],
    weight_sum: U256,
    sum_u128: Option<u128>,
    positive_count: usize,
    tie_first: usize,
    amounts: &mut SmallVec<[U256; 8]>,
) -> Result<(), RoutingError> {
    let mut held: SmallVec<[u128; 32]> = SmallVec::with_capacity(weights.len());
    let mut allocated: u128 = 0;

    if let Some(sum) = sum_u128 {
        for &raw_w in weights {
            let w: u128 = raw_w.into();
            let quota = if w == 0 {
                0
            } else {
                checked_mul_div_u128(total_u128, w, sum, Rounding::Down)?
            };
            allocated = allocated
                .checked_add(quota)
                .ok_or(RoutingError::MathOverflow)?;
            held.push(quota);
        }
    } else {
        for &raw_w in weights {
            let w: u128 = raw_w.into();
            let quota = if w == 0 {
                0
            } else {
                let q = u256_mul_div_floor(total, U256::from(w), weight_sum)?;
                u128::try_from(q).map_err(|_| RoutingError::MathOverflow)?
            };
            allocated = allocated
                .checked_add(quota)
                .ok_or(RoutingError::MathOverflow)?;
            held.push(quota);
        }
    }

    let remainder = total_u128
        .checked_sub(allocated)
        .ok_or(RoutingError::MathOverflow)?;
    let rem_usize = usize::try_from(remainder).map_err(|_| UNSEATED)?;
    if rem_usize >= weights.len() {
        return Err(UNSEATED);
    }

    if rem_usize > 0 {
        seat_remainder_by_order(
            weights,
            &mut held,
            rem_usize,
            positive_count,
            tie_first,
            |h| h.checked_add(1).ok_or(UNSEATED),
            |wa, ha, wb, hb| {
                let lhs = mul_u128_wide(wa, hb.wrapping_add(1));
                let rhs = mul_u128_wide(wb, ha.wrapping_add(1));
                lhs.cmp(&rhs)
            },
        )?;
    }

    amounts.reserve(held.len());
    for h in held {
        amounts.push(U256::from(h));
    }
    Ok(())
}

/// Full-width 256-bit path for `total >= u128::MAX` using exact 2x4 -> 6-limb 384-bit products
/// (`w: u128` times `held + 1 <= U256::MAX`) with zero `U512::checked_mul`.
fn allocate_monotone_u256<W: Copy + Into<u128>>(
    total: U256,
    weights: &[W],
    weight_sum: U256,
    positive_count: usize,
    tie_first: usize,
    amounts: &mut SmallVec<[U256; 8]>,
) -> Result<(), RoutingError> {
    let mut allocated = U256::ZERO;
    for &raw_w in weights {
        let w: u128 = raw_w.into();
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

    let remainder = total
        .checked_sub(allocated)
        .ok_or(RoutingError::MathOverflow)?;
    let rem_usize = usize::try_from(remainder).map_err(|_| UNSEATED)?;
    if rem_usize >= weights.len() {
        return Err(UNSEATED);
    }

    if rem_usize > 0 {
        // Since `remainder > 0`, every `held <= allocated < total <= U256::MAX`, so `held + 1`
        // strictly fits in `U256` without overflow.
        seat_remainder_by_order(
            weights,
            amounts,
            rem_usize,
            positive_count,
            tie_first,
            |h| h.checked_add(U256::from(1u64)).ok_or(UNSEATED),
            |wa, ha, wb, hb| {
                let da = ha.wrapping_add(U256::from(1u64));
                let db = hb.wrapping_add(U256::from(1u64));
                cmp_u384(mul_u128_u256_exact(wa, db), mul_u128_u256_exact(wb, da))
            },
        )?;
    }

    Ok(())
}

/// Seats `remainder` units (`1 <= remainder < weights.len()`) by highest averages using the exact
/// caller-supplied ratio comparator `cmp_ratio(wa, ha, wb, hb) == cmp(wa/(ha+1), wb/(hb+1))`.
/// Uses a zero-allocation flat scan for small split counts and an in-place binary max-heap
/// (`O(K + R log K)`) when `positive_count > HEAP_SEAT_THRESHOLD && remainder > 1`.
#[inline]
fn seat_remainder_by_order<W, T, Inc, Cmp>(
    weights: &[W],
    held: &mut [T],
    remainder: usize,
    positive_count: usize,
    tie_first: usize,
    mut inc: Inc,
    mut cmp_ratio: Cmp,
) -> Result<(), RoutingError>
where
    W: Copy + Into<u128>,
    T: Copy,
    Inc: FnMut(T) -> Result<T, RoutingError>,
    Cmp: FnMut(u128, T, u128, T) -> core::cmp::Ordering,
{
    let beats =
        |idx_a: usize, wa: u128, ha: T, idx_b: usize, wb: u128, hb: T, cmp: &mut Cmp| -> bool {
            match cmp(wa, ha, wb, hb) {
                core::cmp::Ordering::Greater => true,
                core::cmp::Ordering::Less => false,
                core::cmp::Ordering::Equal => {
                    tie_rank(idx_a, tie_first) < tie_rank(idx_b, tie_first)
                }
            }
        };

    if positive_count <= HEAP_SEAT_THRESHOLD || remainder <= 1 {
        for _ in 0..remainder {
            let mut best: Option<(usize, u128, T)> = None;
            for (idx, (&raw_w, &h)) in weights.iter().zip(held.iter()).enumerate() {
                let w: u128 = raw_w.into();
                if w == 0 {
                    continue;
                }
                let wins = match best {
                    None => true,
                    Some((best_idx, best_w, best_h)) => {
                        beats(idx, w, h, best_idx, best_w, best_h, &mut cmp_ratio)
                    }
                };
                if wins {
                    best = Some((idx, w, h));
                }
            }
            let (winner, _, cur) = best.ok_or(UNSEATED)?;
            let slot = held.get_mut(winner).ok_or(UNSEATED)?;
            *slot = inc(cur)?;
        }
        return Ok(());
    }

    // Build an in-place binary max-heap of `(idx, weight)` over all positive legs (Floyd O(K)).
    let mut heap: SmallVec<[(usize, u128); 32]> = SmallVec::with_capacity(positive_count);
    for (idx, &raw_w) in weights.iter().enumerate() {
        let w: u128 = raw_w.into();
        if w > 0 {
            heap.push((idx, w));
        }
    }
    let heap_len = heap.len();
    let sift_down = |heap: &mut [(usize, u128)], held: &[T], mut pos: usize, cmp: &mut Cmp| {
        let len = heap.len();
        loop {
            let left = pos.saturating_mul(2).saturating_add(1);
            if left >= len {
                break;
            }
            let right = left.saturating_add(1);
            let mut best = pos;
            if let (Some(&(b_idx, b_w)), Some(&(l_idx, l_w))) = (heap.get(best), heap.get(left))
                && let (Some(&b_h), Some(&l_h)) = (held.get(b_idx), held.get(l_idx))
                && beats(l_idx, l_w, l_h, b_idx, b_w, b_h, cmp)
            {
                best = left;
            }
            if right < len
                && let (Some(&(b_idx, b_w)), Some(&(r_idx, r_w))) =
                    (heap.get(best), heap.get(right))
                && let (Some(&b_h), Some(&r_h)) = (held.get(b_idx), held.get(r_idx))
                && beats(r_idx, r_w, r_h, b_idx, b_w, b_h, cmp)
            {
                best = right;
            }
            if best == pos {
                break;
            }
            heap.swap(pos, best);
            pos = best;
        }
    };

    for start in (0..heap_len / 2).rev() {
        sift_down(&mut heap, held, start, &mut cmp_ratio);
    }

    for step in 0..remainder {
        let &(winner, _) = heap.first().ok_or(UNSEATED)?;
        let slot = held.get_mut(winner).ok_or(UNSEATED)?;
        *slot = inc(*slot)?;
        if step.saturating_add(1) < remainder {
            sift_down(&mut heap, held, 0, &mut cmp_ratio);
        }
    }

    Ok(())
}

/// Exact 256-bit product `(hi, lo)` of two `u128` operands (`<= (2^128 - 1)^2 < 2^256`).
#[inline]
const fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let mask = 0xFFFF_FFFF_FFFF_FFFF_u128;
    let a_lo = a & mask;
    let a_hi = a >> 64;
    let b_lo = b & mask;
    let b_hi = b >> 64;

    let lo_lo = a_lo.wrapping_mul(b_lo);
    let hi_lo = a_hi.wrapping_mul(b_lo);
    let lo_hi = a_lo.wrapping_mul(b_hi);
    let hi_hi = a_hi.wrapping_mul(b_hi);

    let cross = (lo_lo >> 64)
        .wrapping_add(hi_lo & mask)
        .wrapping_add(lo_hi & mask);
    let lo = (lo_lo & mask) | (cross << 64);
    let hi = hi_hi
        .wrapping_add(hi_lo >> 64)
        .wrapping_add(lo_hi >> 64)
        .wrapping_add(cross >> 64);
    (hi, lo)
}

/// Exact 384-bit product `w * d` for `w: u128` and `d: U256` (`<= (2^128 - 1) * (2^256 - 1) < 2^384`).
#[inline]
fn mul_u128_u256_exact(w: u128, d: U256) -> [u64; 6] {
    let mask = u128::from(u64::MAX);
    let w0 = u64::try_from(w & mask).unwrap_or(0);
    let w1 = u64::try_from(w >> 64).unwrap_or(0);
    let [d0, d1, d2, d3] = *d.as_limbs();

    let p0 = u128::from(w0).wrapping_mul(u128::from(d0));
    let r0 = u64::try_from(p0 & mask).unwrap_or(0);
    let p1 = u128::from(w0)
        .wrapping_mul(u128::from(d1))
        .wrapping_add(p0 >> 64);
    let r1 = u64::try_from(p1 & mask).unwrap_or(0);
    let p2 = u128::from(w0)
        .wrapping_mul(u128::from(d2))
        .wrapping_add(p1 >> 64);
    let r2 = u64::try_from(p2 & mask).unwrap_or(0);
    let p3 = u128::from(w0)
        .wrapping_mul(u128::from(d3))
        .wrapping_add(p2 >> 64);
    let r3 = u64::try_from(p3 & mask).unwrap_or(0);
    let r4 = u64::try_from(p3 >> 64).unwrap_or(0);
    if w1 == 0 {
        return [r0, r1, r2, r3, r4, 0];
    }

    let q1 = u128::from(w1)
        .wrapping_mul(u128::from(d0))
        .wrapping_add(u128::from(r1));
    let o1 = u64::try_from(q1 & mask).unwrap_or(0);
    let q2 = u128::from(w1)
        .wrapping_mul(u128::from(d1))
        .wrapping_add(u128::from(r2))
        .wrapping_add(q1 >> 64);
    let o2 = u64::try_from(q2 & mask).unwrap_or(0);
    let q3 = u128::from(w1)
        .wrapping_mul(u128::from(d2))
        .wrapping_add(u128::from(r3))
        .wrapping_add(q2 >> 64);
    let o3 = u64::try_from(q3 & mask).unwrap_or(0);
    let q4 = u128::from(w1)
        .wrapping_mul(u128::from(d3))
        .wrapping_add(u128::from(r4))
        .wrapping_add(q3 >> 64);
    let o4 = u64::try_from(q4 & mask).unwrap_or(0);
    let o5 = u64::try_from(q4 >> 64).unwrap_or(0);
    [r0, o1, o2, o3, o4, o5]
}

/// Lexicographical comparison of little-endian 384-bit limb arrays `[u64; 6]`.
#[inline]
fn cmp_u384(a: [u64; 6], b: [u64; 6]) -> core::cmp::Ordering {
    let [a0, a1, a2, a3, a4, a5] = a;
    let [b0, b1, b2, b3, b4, b5] = b;
    (a5, a4, a3, a2, a1, a0).cmp(&(b5, b4, b3, b2, b1, b0))
}

/// The highest-averages allocation left a unit unseated or seated it outside the legs: it seats
/// fewer than `K` units after the floor quotas, so this cannot happen.
const UNSEATED: RoutingError =
    RoutingError::InvariantViolated("split allocation left part of its input unseated");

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
    use core::num::NonZeroUsize;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use hpm_domain::BlockRef;
    use hpm_pool_state::{
        AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolLocator,
        PoolSnapshotHeader, TokenFlags, TokenMeta,
    };
    use proptest::collection::vec as prop_vec;
    use proptest::prelude::{ProptestConfig, Strategy, proptest};
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    use super::*;

    const MAX_REPLAY_TEST_WORKERS: usize = 12;

    fn replay_test_workers(work_items: usize) -> usize {
        std::thread::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(MAX_REPLAY_TEST_WORKERS)
            .min(work_items.max(1))
    }

    fn run_proptest_lpt_parallel<S, W, F>(total_cases: u32, strategy: S, weight_of: W, check: F)
    where
        S: Strategy,
        S::Value: Sync + core::fmt::Debug,
        W: Fn(&S::Value) -> usize,
        F: Fn(&S::Value) -> Result<(), String> + Sync,
    {
        let mut runner = TestRunner::new(ProptestConfig {
            cases: total_cases,
            failure_persistence: None,
            ..ProptestConfig::default()
        });
        let case_count = usize::try_from(total_cases).unwrap_or(0);
        let mut trees: Vec<S::Tree> = Vec::with_capacity(case_count);
        let mut values: Vec<S::Value> = Vec::with_capacity(case_count);
        for _ in 0..case_count {
            let tree = strategy
                .new_tree(&mut runner)
                .expect("proptest strategy rejected input");
            values.push(tree.current());
            trees.push(tree);
        }

        let mut order: Vec<usize> = (0..values.len()).collect();
        order.sort_by(|&a, &b| {
            let wa = values.get(a).map_or(0, &weight_of);
            let wb = values.get(b).map_or(0, &weight_of);
            wb.cmp(&wa).then_with(|| a.cmp(&b))
        });

        let workers = replay_test_workers(order.len());
        let next_pos = AtomicUsize::new(0);
        let order_ref = order.as_slice();
        let values_ref = values.as_slice();
        let check_ref = &check;
        let run_worker = || -> Vec<(usize, String)> {
            let mut local_failures = Vec::new();
            loop {
                let pos = next_pos.fetch_add(1, Ordering::Relaxed);
                let Some(&case_idx) = order_ref.get(pos) else {
                    break;
                };
                let Some(val) = values_ref.get(case_idx) else {
                    continue;
                };
                if let Err(err) = check_ref(val) {
                    local_failures.push((case_idx, err));
                }
            }
            local_failures
        };

        let failures: Vec<(usize, String)> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers.saturating_sub(1));
            for _ in 1..workers {
                if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                }
            }
            let mut merged = run_worker();
            for handle in handles {
                match handle.join() {
                    Ok(batch) => merged.extend(batch),
                    Err(_) => merged.push((usize::MAX, "proptest worker panicked".to_owned())),
                }
            }
            merged
        });

        if let Some((case_idx, mut err)) = failures.into_iter().min_by_key(|(idx, _)| *idx) {
            if let Some(tree) = trees.get_mut(case_idx) {
                let mut best = tree.current();
                let max_shrink_iters = runner.config().max_shrink_iters();
                let mut shrink_iters = 0u32;
                if tree.simplify() {
                    while shrink_iters < max_shrink_iters {
                        shrink_iters = shrink_iters.saturating_add(1);
                        let candidate = tree.current();
                        match check(&candidate) {
                            Err(shrunk_err) => {
                                best = candidate;
                                err = shrunk_err;
                                if !tree.simplify() {
                                    break;
                                }
                            }
                            Ok(()) => {
                                if !tree.complicate() {
                                    break;
                                }
                            }
                        }
                    }
                }
                assert!(
                    err.is_empty(),
                    "proptest case #{case_idx} failed on {best:?}: {err}"
                );
            }
            assert!(err.is_empty(), "proptest case #{case_idx} failed: {err}");
        }
    }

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

    /// Probe outputs at `1..=max` in parallel across bounded work-stealing chunks.
    fn probe_series(snap: &PoolSnapshot, shape: &SplitShape, max: u64) -> Vec<U256> {
        let total = usize::try_from(max).unwrap_or(0);
        let workers = replay_test_workers(total / 256);
        let mut out = Vec::with_capacity(total);
        if workers <= 1 || total < 512 {
            let mut probe = ShapeProbe::new(snap, shape);
            for x in 1..=max {
                out.push(
                    probe
                        .total_out(U256::from(x))
                        .expect("pool-disjoint CP legs replay"),
                );
            }
            return out;
        }
        let chunk_size = max.div_ceil(u64::try_from(workers).unwrap_or(1));
        let mut ranges = Vec::with_capacity(workers);
        let mut start = 1u64;
        while start <= max {
            let end = start.saturating_add(chunk_size - 1).min(max);
            ranges.push((start, end));
            start = end.saturating_add(1);
        }
        let next_range = AtomicUsize::new(0);
        let ranges_ref = ranges.as_slice();
        let run_worker = || -> Vec<(u64, Vec<U256>)> {
            let mut probe = ShapeProbe::new(snap, shape);
            let mut local = Vec::new();
            loop {
                let idx = next_range.fetch_add(1, Ordering::Relaxed);
                let Some(&(s, e)) = ranges_ref.get(idx) else {
                    break;
                };
                let mut part = Vec::with_capacity(usize::try_from(e - s + 1).unwrap_or(0));
                for x in s..=e {
                    part.push(
                        probe
                            .total_out(U256::from(x))
                            .expect("pool-disjoint CP legs replay"),
                    );
                }
                local.push((s, part));
            }
            local
        };
        let mut chunks: Vec<(u64, Vec<U256>)> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers.saturating_sub(1));
            for _ in 1..workers {
                if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                }
            }
            let mut merged = run_worker();
            for handle in handles {
                merged.extend(handle.join().expect("probe_series worker panicked"));
            }
            merged
        });
        chunks.sort_by_key(|(s, _)| *s);
        for (_, part) in chunks {
            out.extend(part);
        }
        out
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
            let mut prev = U256::ZERO;
            let mut seen_live = false;
            for &cur in &outputs {
                assert!(prev <= cur, "nondecreasing: {legs:?}");
                prev = cur;
                if cur.is_zero() {
                    assert!(!seen_live, "the dead region is a prefix: {legs:?}");
                } else {
                    seen_live = true;
                }
            }
            assert!(seen_live, "the dead region is a prefix: {legs:?}");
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
        weights: Vec<u128>,
        tie_first: usize,
        seats: Vec<u64>,
    }

    impl SeatByUnit {
        fn new(weights: &[u64], tie_first: usize) -> Self {
            Self {
                weights: weights.iter().map(|&w| u128::from(w)).collect(),
                tie_first,
                seats: vec![0; weights.len()],
            }
        }

        fn seat_one(&mut self) {
            let mut best_idx = usize::MAX;
            let mut best_w = 0u128;
            let mut best_div = 1u128;
            let mut best_not_tie = true;
            for (i, (&w, &s)) in self.weights.iter().zip(&self.seats).enumerate() {
                if w == 0 {
                    continue;
                }
                let div = u128::from(s) + 1;
                let not_tie = i != self.tie_first;
                let mine = w * best_div;
                let theirs = best_w * div;
                let tie_wins =
                    (!not_tie && best_not_tie) || (not_tie == best_not_tie && i < best_idx);
                if best_idx == usize::MAX || mine > theirs || (mine == theirs && tie_wins) {
                    best_idx = i;
                    best_w = w;
                    best_div = div;
                    best_not_tie = not_tie;
                }
            }
            if let Some(seat) = self.seats.get_mut(best_idx) {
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

    #[test]
    fn prop_split_allocation_equals_seat_by_seat_highest_averages() {
        let strategy = (
            prop_vec(0u64..=50, 1..=6)
                .prop_filter("no positive weight", |w| w.iter().any(|&v| v > 0)),
            0usize..6,
        );
        run_proptest_lpt_parallel(
            96,
            strategy,
            |(weights, _)| weights.len(),
            |(weights, tie_seed)| {
                let tie_first = *tie_seed % weights.len();
                let mut reference = SeatByUnit::new(weights, tie_first);
                for x in 1..=2_000u64 {
                    reference.seat_one();
                    let got = quantize_split_amounts_u256(U256::from(x), weights, tie_first)
                        .expect("positive weights and input");
                    let matches = got.len() == reference.seats.len()
                        && got.iter().zip(&reference.seats).all(|(a, &s)| {
                            let [l0, l1, l2, l3] = *a.as_limbs();
                            l0 == s && (l1 | l2 | l3) == 0
                        });
                    if !matches {
                        let expected = reference.amounts();
                        return Err(format!(
                            "x={x} weights={weights:?} tie={tie_first}: got={got:?} expected={expected:?}"
                        ));
                    }
                }
                Ok(())
            },
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 96, failure_persistence: None, ..ProptestConfig::default() })]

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

    /// Independent `U512` D'Hondt reference oracle for differential verification across all
    /// bit-width tiers (`u64`, `u128`, `U256`) and split counts (`K = 1..=48`).
    fn dhondt_reference_u512(
        total: U256,
        weights: &[u128],
        tie_first: usize,
    ) -> Result<Vec<U256>, RoutingError> {
        if weights.is_empty() || total.is_zero() {
            return Err(RoutingError::InvalidRequest("empty or zero"));
        }
        let mut weight_sum = U256::ZERO;
        for &w in weights {
            weight_sum = weight_sum
                .checked_add(U256::from(w))
                .ok_or(RoutingError::MathOverflow)?;
        }
        if weight_sum.is_zero() {
            return Err(RoutingError::InvalidRequest("zero sum"));
        }
        let mut amounts = Vec::with_capacity(weights.len());
        let mut allocated = U256::ZERO;
        for &w in weights {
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
        let mut remainder = total
            .checked_sub(allocated)
            .ok_or(RoutingError::MathOverflow)?;
        while !remainder.is_zero() {
            let mut best: Option<(usize, U512, U512)> = None;
            for (idx, (&w, &held)) in weights.iter().zip(&amounts).enumerate() {
                if w == 0 {
                    continue;
                }
                let weight = U512::from(w);
                let divisor = widen(held)
                    .checked_add(U512::from(1u64))
                    .ok_or(RoutingError::MathOverflow)?;
                let wins = match best {
                    None => true,
                    Some((best_idx, best_weight, best_divisor)) => {
                        let mine = weight
                            .checked_mul(best_divisor)
                            .ok_or(RoutingError::MathOverflow)?;
                        let theirs = best_weight
                            .checked_mul(divisor)
                            .ok_or(RoutingError::MathOverflow)?;
                        mine > theirs
                            || (mine == theirs
                                && tie_rank(idx, tie_first) < tie_rank(best_idx, tie_first))
                    }
                };
                if wins {
                    best = Some((idx, weight, divisor));
                }
            }
            let (winner, ..) = best.ok_or(UNSEATED)?;
            if let Some(slot) = amounts.get_mut(winner) {
                *slot = slot.checked_add(U256::from(1u64)).ok_or(UNSEATED)?;
            }
            remainder = remainder.checked_sub(U256::from(1u64)).ok_or(UNSEATED)?;
        }
        Ok(amounts)
    }

    fn verify_boundary_matrix_parallel(
        boundary_weight_sets: &[Vec<u128>],
        boundary_totals: &[U256],
    ) {
        let mut jobs: Vec<(usize, usize)> =
            Vec::with_capacity(boundary_weight_sets.len() * boundary_totals.len());
        for w_idx in (0..boundary_weight_sets.len()).rev() {
            for t_idx in 0..boundary_totals.len() {
                jobs.push((w_idx, t_idx));
            }
        }
        let next_job = AtomicUsize::new(0);
        let jobs_ref = jobs.as_slice();
        let workers = replay_test_workers(jobs.len());
        let run_worker = || -> Result<(), String> {
            loop {
                let idx = next_job.fetch_add(1, Ordering::Relaxed);
                let Some(&(w_idx, t_idx)) = jobs_ref.get(idx) else {
                    break;
                };
                let (Some(weights), Some(&total)) =
                    (boundary_weight_sets.get(w_idx), boundary_totals.get(t_idx))
                else {
                    continue;
                };
                for tie_first in [
                    0usize,
                    1,
                    weights.len() / 2,
                    weights.len() - 1,
                    weights.len() + 5,
                ] {
                    let actual =
                        quantize_split_amounts_u256(total, weights, tie_first).expect("actual");
                    let expected =
                        dhondt_reference_u512(total, weights, tie_first).expect("reference");
                    if actual.as_slice() != expected.as_slice() {
                        return Err(format!(
                            "mismatch for total={total}, k={}, tie_first={tie_first}: actual={actual:?} expected={expected:?}",
                            weights.len()
                        ));
                    }
                }
            }
            Ok(())
        };
        let first_err: Option<String> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers.saturating_sub(1));
            for _ in 1..workers {
                if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                }
            }
            let mut err = run_worker().err();
            for handle in handles {
                match handle.join() {
                    Ok(Err(e)) if err.is_none() => err = Some(e),
                    Err(_) if err.is_none() => {
                        err = Some("boundary parity worker panicked".to_owned());
                    }
                    Ok(Ok(()) | Err(_)) | Err(_) => {}
                }
            }
            err
        });
        assert!(first_err.is_none(), "{first_err:?}");
    }

    #[test]
    fn split_allocation_tiered_fast_paths_and_heap_match_u512_reference_across_boundaries() {
        // Error shapes
        let empty_weights: &[u64] = &[];
        assert!(quantize_split_amounts_u256(U256::ZERO, &[1u64, 2], 0).is_err());
        assert!(quantize_split_amounts_u256(U256::from(10u64), empty_weights, 0).is_err());
        assert!(quantize_split_amounts_u256(U256::from(10u64), &[0u128, 0, 0], 0).is_err());

        let boundary_totals = [
            U256::from(1u64),
            U256::from(2u64),
            U256::from(7u64),
            U256::from(u64::MAX - 1),
            U256::from(u64::MAX),
            U256::from(u64::MAX) + U256::from(1u64),
            U256::from(u128::MAX - 1),
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::from(1u64),
            U256::MAX - U256::from(1u64),
            U256::MAX,
        ];
        let boundary_weight_sets: [Vec<u128>; 9] = [
            // Single positive weight with zeros around it
            vec![0, 42, 0],
            // Equal weights forcing exact ties across every remainder seat
            vec![1, 1, 1, 1, 1],
            // Sum overflows u64 while each weight fits u64
            vec![u128::from(u64::MAX), u128::from(u64::MAX), 1],
            // Weight just above u64::MAX
            vec![u128::from(u64::MAX) + 1, 1, 0, u128::from(u64::MAX)],
            // Sum overflows u128 (`weight_sum > u128::MAX`)
            vec![u128::MAX, u128::MAX, u128::MAX - 1, 1],
            // Exact heap boundary K = 10 (flat scan)
            vec![10, 9, 8, 7, 6, 5, 4, 3, 2, 1],
            // Exact heap boundary K = 11 (binary max-heap)
            vec![11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1],
            // Large K = 24 with ties, zeros, and skewed weights (same leg wins multiple seats)
            vec![
                500, 0, 100, 100, 100, 50, 50, 25, 25, 25, 10, 10, 0, 7, 7, 3, 3, 2, 1, 1, 1, 1, 1,
                1,
            ],
            // Large K = 40 exceeding inline SmallVec<[_; 32]> heap capacity with u128::MAX weights
            (0u128..40)
                .map(|i| {
                    if i % 7 == 0 {
                        0
                    } else if i % 5 == 0 {
                        u128::MAX - i
                    } else {
                        (i + 1) * 1_000_000_000_000_000_007
                    }
                })
                .collect(),
        ];

        verify_boundary_matrix_parallel(&boundary_weight_sets, &boundary_totals);
    }
}
