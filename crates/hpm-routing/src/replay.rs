//! Stage 4 — Exact `U256` Sequential Replay & Integer Remainder Repair (`SPEC-06 §5.4`).
//!
//! Delegates 100% of exact swap execution and sparse mutable-pool state updates directly to
//! [`hpm_protocols::math::PoolOverlay`] (zero duplicated protocol swap math!). Every split route
//! and hop executes sequentially against a sparse overlay cloned ONLY per touched [`PoolId`],
//! updating reserves, `sqrtPriceX96`, ticks, liquidity, Curve/Balancer balances, Pendle reserves,
//! and ERC-4626 caps after EVERY hop so a shared pool is NEVER quoted twice from stale reserves!
//!
//! Split inputs are allocated by highest averages ([`quantize_split_amounts_u256`]), so no leg's
//! input falls when the total rises. A [`SplitShape`] replays one split route at any input size
//! (exact-output bisection), and [`enforce_reference_floors`] holds every contributor's enforced
//! floor to its reference-price floor (design §5.5).

use alloy_primitives::{Address, U256, U512};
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
/// The amounts sum EXACTLY to `total_amount_in` (`SPEC-06 §5.4` conservation invariant). Each
/// positive weight first gets the floor of its share; the fewer than `K` units left over go by
/// highest averages (D'Hondt): one at a time to the leg with the largest `weight / (amount + 1)`,
/// ties to `best_marginal_idx` and then to the lower index. The amounts are therefore the top
/// `total_amount_in` seats of one fixed order, so no leg's amount falls when the total rises
/// (house monotonicity, which the exact-output search relies on), a zero weight gets nothing,
/// and each amount stays within `K − 1` units above its floor share.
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
    let mut amounts = SmallVec::with_capacity(weights.len());
    allocate_monotone_into(total_amount_in, weights, best_marginal_idx, &mut amounts)?;
    Ok(amounts)
}

/// [`quantize_split_amounts_u256`] into a reused buffer: highest-averages allocation of
/// `total` over `weights`, ties to `tie_first` and then to the lower index.
pub(crate) fn allocate_monotone_into(
    total: U256,
    weights: &[u64],
    tie_first: usize,
    amounts: &mut SmallVec<[U256; 8]>,
) -> Result<(), RoutingError> {
    amounts.clear();
    if weights.is_empty() || total.is_zero() {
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

    // Floor quotas: exactly the seats whose average is at least `weight_sum / total`.
    let sum_u256 = U256::from(weight_sum);
    let mut allocated = U256::ZERO;
    for &w in weights {
        let quota = if w == 0 {
            U256::ZERO
        } else {
            u256_mul_div_floor(total, U256::from(w), sum_u256)?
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
        let slot = amounts.get_mut(winner).ok_or(RoutingError::MathOverflow)?;
        *slot = slot
            .checked_add(U256::from(1u64))
            .ok_or(RoutingError::MathOverflow)?;
        remainder = remainder
            .checked_sub(U256::from(1u64))
            .ok_or(RoutingError::MathOverflow)?;
    }
    if remainder.is_zero() {
        Ok(())
    } else {
        Err(RoutingError::MathOverflow)
    }
}

/// Index of the positive weight whose next seat has the highest average `w / (seats + 1)`:
/// cross-multiplied in 512 bits, ties to `tie_first` and then to the lower index.
fn best_next_seat(
    weights: &[u64],
    seats: &[U256],
    tie_first: usize,
) -> Result<usize, RoutingError> {
    let next_divisor = |seats: U256| widen(seats).checked_add(U512::from(1u64));
    let mut best: Option<(usize, U512, U512)> = None;
    for (idx, (&w, &held)) in weights.iter().zip(seats).enumerate() {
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
const fn widen(value: U256) -> U512 {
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

/// Quantizes `amount_in` over `weights` (ties to the path with the best heuristic score) and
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
    let split_amounts = quantize_split_amounts_u256(amount_in, weights, tie_first_index(paths))?;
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

#[cfg(test)]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "test oracles use plain integer operators on bounded values"
)]
mod tests {
    use proptest::collection::vec as prop_vec;
    use proptest::prelude::{ProptestConfig, proptest};

    use super::*;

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

    fn quantized(x: U256, weights: &[u64], tie_first: usize) -> Vec<U256> {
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

    /// Skips weight vectors without a positive weight.
    fn prop_assume_positive(weights: &[u64]) -> Result<(), proptest::test_runner::TestCaseError> {
        if weights.iter().any(|&w| w > 0) {
            Ok(())
        } else {
            Err(proptest::test_runner::TestCaseError::reject(
                "no positive weight",
            ))
        }
    }
}
