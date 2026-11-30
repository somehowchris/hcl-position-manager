//! Stage 4 — Exact `U256` Sequential Replay & Integer Remainder Repair (`SPEC-06 §5.4`).
//!
//! Delegates 100% of exact swap execution and sparse mutable-pool state updates directly to
//! [`hpm_protocols::math::PoolOverlay`] (zero duplicated protocol swap math!). Every split route
//! and hop executes sequentially against a sparse overlay cloned ONLY per touched [`PoolId`],
//! updating reserves, `sqrtPriceX96`, ticks, liquidity, Curve/Balancer balances, Pendle reserves,
//! and ERC-4626 caps after EVERY hop so a shared pool is NEVER quoted twice from stale reserves!
//!
//! A [`SplitShape`] replays one split route at any input size (exact-output bisection), and
//! [`enforce_reference_floors`] holds every contributor's enforced floor to its reference-price
//! floor (design §5.5).

use alloy_primitives::{Address, U256};
use hpm_domain::{AssetId, AssetKind, Chain};
use hpm_pool_state::{PoolId, PoolKindTag, PoolSnapshot, TokenId};
use hpm_protocols::math::{PoolOverlay, quote_pool_swap};
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::num::u256_mul_div_floor;
use crate::subgraph::{CandidatePath, PathHop};
use crate::types::{PositionAllocation, SwapLeg, default_protocol_id};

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
    /// Integer split weight of each path (positive sum).
    pub weights: SmallVec<[u64; 8]>,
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
            inner: PoolOverlay::new(snapshot),
        }
    }

    /// Clears all mutated pool entries so this overlay can be reused without re-allocating.
    pub fn reset(&mut self) {
        self.inner.reset();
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
        if path.hops.is_empty() || amount_in.is_zero() {
            return Err(RoutingError::InvalidRequest("empty path or zero amount_in"));
        }
        let mut current_amt = amount_in;
        let mut terminal_min_out = U256::ZERO;
        let mut gas_sum: u64 = 0;
        let mut ticks_sum: u32 = 0;

        for &hop in &path.hops {
            let replayed = self.execute_hop(hop, current_amt)?;
            let min_out = apply_slippage_floor(replayed.amount_out, max_slippage_bps)?;
            let snapshot = self.inner.snapshot();
            let tok_in_asset = token_id_to_asset(snapshot, chain, hop.token_in)?;
            let tok_out_asset = token_id_to_asset(snapshot, chain, hop.token_out)?;

            out_legs.push(SwapLeg {
                pool_id: hop.pool_id,
                pool_address: replayed.pool_address,
                protocol_tag: replayed.protocol_tag,
                protocol_id: default_protocol_id(replayed.protocol_tag),
                token_in: tok_in_asset,
                token_out: tok_out_asset,
                amount_in: current_amt,
                expected_amount_out: replayed.amount_out,
                min_amount_out: min_out,
                estimated_gas: replayed.hop_gas,
                crossed_ticks: replayed.crossed_ticks,
                split_index,
            });
            current_amt = replayed.amount_out;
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
}

/// Quantizes non-negative integer split weights into exact `U256` per-split input amounts.
///
/// The quantized amounts sum EXACTLY to `total_amount_in`, assigning any `1..K` wei remainder
/// deterministically to `best_marginal_idx` (`SPEC-06 §5.4` conservation invariant).
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if weights are empty or sum to zero, or
/// [`RoutingError::MathOverflow`] on arithmetic overflow.
pub fn quantize_split_amounts_u256(
    total_amount_in: U256,
    weights: &[u64],
    best_marginal_idx: usize,
) -> Result<SmallVec<[U256; 8]>, RoutingError> {
    if weights.is_empty() || total_amount_in.is_zero() {
        return Err(RoutingError::InvalidRequest(
            "cannot quantize empty split weights or zero input",
        ));
    }
    let mut weight_sum = 0u128;
    for &w in weights {
        weight_sum = weight_sum
            .checked_add(u128::from(w))
            .ok_or(RoutingError::MathOverflow)?;
    }
    if weight_sum == 0 {
        return Err(RoutingError::InvalidRequest(
            "split weights must have positive sum",
        ));
    }

    let sum_u256 = U256::from(weight_sum);
    let mut amounts: SmallVec<[U256; 8]> = SmallVec::with_capacity(weights.len());
    let mut allocated = U256::ZERO;
    for &w in weights {
        let share = if w == 0 {
            U256::ZERO
        } else {
            u256_mul_div_floor(total_amount_in, U256::from(w), sum_u256)?
        };
        allocated = allocated
            .checked_add(share)
            .ok_or(RoutingError::MathOverflow)?;
        amounts.push(share);
    }

    let remainder = total_amount_in
        .checked_sub(allocated)
        .ok_or(RoutingError::MathOverflow)?;
    if !remainder.is_zero() {
        let target_idx = if weights.get(best_marginal_idx).copied().unwrap_or(0) > 0 {
            best_marginal_idx
        } else {
            weights.iter().position(|&w| w > 0).unwrap_or(0)
        };
        if let Some(slot) = amounts.get_mut(target_idx) {
            *slot = slot
                .checked_add(remainder)
                .ok_or(RoutingError::MathOverflow)?;
        }
    }

    Ok(amounts)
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
    if paths.is_empty() || paths.len() != split_amounts.len() {
        return Err(RoutingError::InvalidRequest(
            "paths and split_amounts length mismatch",
        ));
    }

    let mut overlay = PoolStateOverlay::new(snapshot);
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
        let replayed = overlay.execute_path(
            chain,
            path,
            amt_in,
            max_slippage_bps,
            active_split_idx,
            &mut legs,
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

/// Quantizes `amount_in` over `weights` (remainder to the path with the best heuristic score) and
/// replays the split sequentially, as Stage 3 evaluates every candidate active set.
///
/// # Errors
///
/// Returns [`RoutingError`] if quantization or sequential replay fails.
pub fn replay_weighted_split(
    snapshot: &PoolSnapshot,
    chain: Chain,
    paths: &[&CandidatePath],
    weights: &[u64],
    amount_in: U256,
    max_slippage_bps: u16,
) -> Result<SplitReplayOutcome, RoutingError> {
    let best_marginal_idx = paths
        .iter()
        .enumerate()
        .max_by_key(|(_, p)| p.heuristic_score)
        .map_or(0, |(i, _)| i);
    let split_amounts = quantize_split_amounts_u256(amount_in, weights, best_marginal_idx)?;
    replay_split_sequential(snapshot, chain, paths, &split_amounts, max_slippage_bps)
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

/// Read-only exact single-hop quote delegating directly to `hpm_protocols::math::quote_pool_swap`.
///
/// # Errors
///
/// Propagates any exact swap error.
pub fn quote_single_hop_readonly(
    snapshot: &PoolSnapshot,
    hop: PathHop,
    amount_in: U256,
) -> Result<ReplayedHop, RoutingError> {
    let quote = quote_pool_swap(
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

fn pool_address_in_snapshot(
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
