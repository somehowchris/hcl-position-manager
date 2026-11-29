//! Exact, zero-allocation `U256` swap quote & stateful reserve-update engine on [`PoolSnapshot`].
//!
//! Covers all 9 `hpm-pool-state` pool families (`UniV2`, `AeroV2` Volatile + Stable, `UniV3`,
//! `AeroCl`, `UniV4`, `CurveNg`, `Balancer` Weighted + Stable, `Pendle`, `Erc4626`) and exposes:
//! 1. [`quote_pool_swap`]: zero-alloc read-only exact `U256` quote on `&PoolSnapshot`.
//! 2. [`apply_pool_swap`]: zero-alloc stateful quote + in-place reserve update on `&mut PoolSnapshot`.
//! 3. [`PoolOverlay`]: sparse stack-backed (`SmallVec`) mutable overlay over `&PoolSnapshot` for
//!    Stage-4 sequential multi-hop/split replay WITHOUT cloning 10k-pool snapshots!

pub mod balancer;
pub mod clmm;
pub mod curve_ng;
pub mod erc4626;
pub mod fixed;
pub mod pendle;
pub mod solidly;
pub mod univ2;
pub mod univ4;

use alloy_primitives::U256;
use hpm_kernel::KernelMathError;
use hpm_pool_state::{
    ClmmSoA, HookPolicy, PoolFlags, PoolId, PoolKindTag, PoolSnapshot, TokenId, U256Bytes,
    VaultPauseState,
};
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::balancer::{BALANCER_SWAP_GAS, BalancerPoolView, quote_balancer_pool_slice};
use crate::math::clmm::{ClmmPoolView, ClmmPostState, SwapDirection, quote_clmm_exact_in};
use crate::math::curve_ng::{
    CURVE_NG_SWAP_GAS, CurveNgPoolView, MAX_STACK_COINS, quote_curve_ng_exchange,
};
use crate::math::erc4626::{
    ERC4626_EDGE_GAS, Erc4626EdgeState, VaultDirection, quote_erc4626_edge,
};
use crate::math::pendle::{
    PENDLE_SWAP_GAS, PendleMarketState, PendleSwapDirection, quote_pendle_exact_in_with_reserve_fee,
};
use crate::math::solidly::{
    SOLIDLY_STABLE_SWAP_GAS, SOLIDLY_VOLATILE_SWAP_GAS, quote_solidly_exact_in,
};
use crate::math::univ2::{UNIV2_SWAP_GAS, quote_exact_in_bps};
use crate::math::univ4::quote_univ4_exact_in;

/// Unified exact `U256` swap quote returned across all 9 `hpm-pool-state` pool families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapQuote {
    /// Dense pool identifier quoted.
    pub pool_id: PoolId,
    /// Owning protocol family tag.
    pub pool_kind: PoolKindTag,
    /// Exact input amount consumed in `token_in` smallest units.
    pub amount_in: U256,
    /// Exact output amount produced in `token_out` smallest units (strictly rounded down).
    pub amount_out: U256,
    /// Protocol/LP swap fee paid.
    pub fee_paid: U256,
    /// Initialized ticks crossed (`0` for non-CLMM pools).
    pub crossed_ticks: u16,
    /// Estimated execution gas units for this swap leg.
    pub estimated_gas: u64,
}

/// Compact mutable single-pool state held inside [`PoolOverlay`] so Stage-4 sequential replay
/// mutates ONLY touched pools without cloning an entire [`PoolSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum OverlayPoolState {
    UniV2 { reserve0: u128, reserve1: u128 },
    AeroV2 { reserve0: U256, reserve1: U256 },
    Clmm { post: ClmmPostState },
    MultiCoinBalances(SmallVec<[U256; MAX_STACK_COINS]>),
    Pendle(PendleMarketState, u8),
    Erc4626(Erc4626EdgeState),
}

/// Lightweight sparse mutable overlay over an immutable [`PoolSnapshot`] for Stage-4 exact `U256`
/// sequential replay (`SPEC-06 §5.4` — zero shared-pool double-quoting, zero snapshot cloning!).
///
/// Stack-stores up to 16 touched pools inline via [`SmallVec`] and supports zero-allocation
/// [`Self::reset`] between candidate route replays.
#[derive(Clone, Debug)]
pub struct PoolOverlay<'a> {
    base: &'a PoolSnapshot,
    entries: SmallVec<[(PoolId, OverlayPoolState); 16]>,
}

impl<'a> PoolOverlay<'a> {
    /// Creates an empty mutable overlay backed by `base`.
    #[must_use]
    pub fn new(base: &'a PoolSnapshot) -> Self {
        Self {
            base,
            entries: SmallVec::new(),
        }
    }

    /// Clears all mutated pool entries so the overlay can be reused for the next candidate route.
    pub fn reset(&mut self) {
        self.entries.clear();
    }

    /// Number of distinct pools modified in this overlay so far.
    #[must_use]
    pub fn touched_pool_count(&self) -> usize {
        self.entries.len()
    }

    /// Borrows the underlying immutable [`PoolSnapshot`].
    #[must_use]
    pub const fn snapshot(&self) -> &'a PoolSnapshot {
        self.base
    }

    /// Quotes a swap against the current overlay state WITHOUT committing the state transition.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if the pool is paused, lacks liquidity, exhausts hydrated ticks,
    /// or fails hook/maturity guards.
    pub fn quote_swap(
        &self,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        amount_in: U256,
    ) -> Result<SwapQuote, ProtocolError> {
        let existing = self.find_entry(pool_id).map(|(_, st)| st);
        let (quote, _) =
            eval_pool_swap(self.base, existing, pool_id, token_in, token_out, amount_in)?;
        Ok(quote)
    }

    /// Executes an exact `U256` swap against the overlay and commits the updated reserves /
    /// `sqrtPriceX96` / `liquidity` / vault caps so subsequent legs sharing `pool_id` see the
    /// exact post-trade pool state (eliminating Failure Case #5 shared-pool double-quoting!).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] without mutating the overlay if the swap fails any guard.
    pub fn apply_swap(
        &mut self,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        amount_in: U256,
    ) -> Result<SwapQuote, ProtocolError> {
        let existing_pos = self.entries.iter().position(|(id, _)| *id == pool_id);
        let existing_ref = existing_pos
            .and_then(|idx| self.entries.get(idx))
            .map(|(_, st)| st);
        let (quote, next_state) = eval_pool_swap(
            self.base,
            existing_ref,
            pool_id,
            token_in,
            token_out,
            amount_in,
        )?;
        if let Some(idx) = existing_pos {
            if let Some(slot) = self.entries.get_mut(idx) {
                slot.1 = next_state;
            }
        } else {
            self.entries.push((pool_id, next_state));
        }
        Ok(quote)
    }

    fn find_entry(&self, pool_id: PoolId) -> Option<&(PoolId, OverlayPoolState)> {
        self.entries.iter().find(|(id, _)| *id == pool_id)
    }
}

/// Quotes an exact `U256` swap on `pool_id` directly against an immutable [`PoolSnapshot`]
/// without mutating state (zero heap allocation for standard `<= 8`-coin pools).
///
/// # Errors
///
/// Returns [`ProtocolError`] on invalid pool/token pairing, zero input, paused pool, insufficient
/// liquidity, hydrated tick-window exhaustion, denied/simulation-bounded v4 hook, expired Pendle
/// market, or Curve non-convergence.
pub fn quote_pool_swap(
    snapshot: &PoolSnapshot,
    pool_id: PoolId,
    token_in: TokenId,
    token_out: TokenId,
    amount_in: U256,
) -> Result<SwapQuote, ProtocolError> {
    let (quote, _) = eval_pool_swap(snapshot, None, pool_id, token_in, token_out, amount_in)?;
    Ok(quote)
}

/// Quotes AND mutates `snapshot` in place for `pool_id` so subsequent swaps against `snapshot`
/// observe the updated reserves / `sqrtPriceX96` / `liquidity` / vault capacity caps.
///
/// # Errors
///
/// Returns [`ProtocolError`] without mutating `snapshot` if the swap fails any validation or
/// math invariant.
pub fn apply_pool_swap(
    snapshot: &mut PoolSnapshot,
    pool_id: PoolId,
    token_in: TokenId,
    token_out: TokenId,
    amount_in: U256,
) -> Result<SwapQuote, ProtocolError> {
    let (quote, next_state) =
        eval_pool_swap(snapshot, None, pool_id, token_in, token_out, amount_in)?;
    let locator = snapshot
        .csr
        .locator(pool_id)
        .ok_or(ProtocolError::InvalidParameters(
            "unknown PoolId in snapshot",
        ))?;
    let row = usize::try_from(locator.row_index)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    commit_state_to_snapshot(snapshot, locator.protocol_tag, row, next_state)?;
    Ok(quote)
}

#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive dispatch across all 9 hpm-pool-state SoA pool families"
)]
fn eval_pool_swap(
    snapshot: &PoolSnapshot,
    override_state: Option<&OverlayPoolState>,
    pool_id: PoolId,
    token_in: TokenId,
    token_out: TokenId,
    amount_in: U256,
) -> Result<(SwapQuote, OverlayPoolState), ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if token_in == token_out {
        return Err(ProtocolError::InvalidParameters(
            "token_in and token_out must be distinct",
        ));
    }

    let locator = snapshot
        .csr
        .locator(pool_id)
        .ok_or(ProtocolError::InvalidParameters(
            "unknown PoolId in snapshot",
        ))?;
    if locator.flags.contains(PoolFlags::PAUSED) {
        return Err(ProtocolError::PoolPaused {
            pool_id: Some(pool_id),
        });
    }
    let tokens = snapshot
        .csr
        .tokens_for_pool(pool_id)
        .ok_or(ProtocolError::InvalidParameters(
            "missing CSR tokens for PoolId",
        ))?;
    let idx_in = tokens
        .iter()
        .position(|&t| t == token_in)
        .ok_or(ProtocolError::InvalidParameters("token_in not in pool"))?;
    let idx_out = tokens
        .iter()
        .position(|&t| t == token_out)
        .ok_or(ProtocolError::InvalidParameters("token_out not in pool"))?;
    let row = usize::try_from(locator.row_index)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;

    match locator.protocol_tag {
        PoolKindTag::UniV2 => {
            let direction = pair_direction(idx_in, idx_out)?;
            let (r0, r1) =
                match override_state {
                    Some(OverlayPoolState::UniV2 { reserve0, reserve1 }) => (*reserve0, *reserve1),
                    _ => {
                        (
                            snapshot.uni_v2.reserve0.get(row).copied().ok_or(
                                ProtocolError::InvalidParameters("UniV2 row out of bounds"),
                            )?,
                            snapshot.uni_v2.reserve1.get(row).copied().ok_or(
                                ProtocolError::InvalidParameters("UniV2 row out of bounds"),
                            )?,
                        )
                    }
                };
            let fee_bps = snapshot
                .uni_v2
                .fee_bps
                .get(row)
                .copied()
                .ok_or(ProtocolError::InvalidParameters("UniV2 fee_bps missing"))?;
            let gas = u64::from(snapshot.uni_v2.gas_overhead.get(row).copied().unwrap_or(0));
            let (res_in, res_out) = match direction {
                SwapDirection::ZeroForOne => (U256::from(r0), U256::from(r1)),
                SwapDirection::OneForZero => (U256::from(r1), U256::from(r0)),
            };
            let q = quote_exact_in_bps(res_in, res_out, amount_in, fee_bps)?;
            let new_in_u128 = u128::try_from(q.new_reserve_in)
                .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
            let new_out_u128 = u128::try_from(q.new_reserve_out)
                .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
            let (new_r0, new_r1) = match direction {
                SwapDirection::ZeroForOne => (new_in_u128, new_out_u128),
                SwapDirection::OneForZero => (new_out_u128, new_in_u128),
            };
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::UniV2,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: if gas > 0 { gas } else { UNIV2_SWAP_GAS },
                },
                OverlayPoolState::UniV2 {
                    reserve0: new_r0,
                    reserve1: new_r1,
                },
            ))
        }
        PoolKindTag::AeroV2 => {
            let direction = pair_direction(idx_in, idx_out)?;
            let curve_kind = snapshot
                .aero_v2
                .curve_kind
                .get(row)
                .copied()
                .ok_or(ProtocolError::InvalidParameters("AeroV2 row out of bounds"))?;
            let (r0, r1) = match override_state {
                Some(OverlayPoolState::AeroV2 { reserve0, reserve1 }) => (*reserve0, *reserve1),
                _ => (
                    snapshot
                        .aero_v2
                        .reserve0
                        .get(row)
                        .ok_or(ProtocolError::InvalidParameters("AeroV2 reserve0 missing"))?
                        .to_u256(),
                    snapshot
                        .aero_v2
                        .reserve1
                        .get(row)
                        .ok_or(ProtocolError::InvalidParameters("AeroV2 reserve1 missing"))?
                        .to_u256(),
                ),
            };
            let dec0 = snapshot
                .aero_v2
                .dec0_scale
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("AeroV2 dec0 missing"))?
                .to_u256();
            let dec1 = snapshot
                .aero_v2
                .dec1_scale
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("AeroV2 dec1 missing"))?
                .to_u256();
            let fee_ppm = snapshot
                .aero_v2
                .fee_ppm
                .get(row)
                .copied()
                .ok_or(ProtocolError::InvalidParameters("AeroV2 fee_ppm missing"))?;
            let (res_in, res_out, dec_in, dec_out) = match direction {
                SwapDirection::ZeroForOne => (r0, r1, dec0, dec1),
                SwapDirection::OneForZero => (r1, r0, dec1, dec0),
            };
            let q = quote_solidly_exact_in(
                curve_kind, res_in, res_out, dec_in, dec_out, amount_in, fee_ppm,
            )?;
            let (new_r0, new_r1) = match direction {
                SwapDirection::ZeroForOne => (q.new_reserve_in, q.new_reserve_out),
                SwapDirection::OneForZero => (q.new_reserve_out, q.new_reserve_in),
            };
            let gas = match curve_kind {
                hpm_pool_state::SolidlyCurveKind::Volatile => SOLIDLY_VOLATILE_SWAP_GAS,
                hpm_pool_state::SolidlyCurveKind::Stable => SOLIDLY_STABLE_SWAP_GAS,
            };
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::AeroV2,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: gas,
                },
                OverlayPoolState::AeroV2 {
                    reserve0: new_r0,
                    reserve1: new_r1,
                },
            ))
        }
        PoolKindTag::UniV3 => eval_clmm_table(
            &snapshot.uni_v3,
            PoolKindTag::UniV3,
            pool_id,
            row,
            pair_direction(idx_in, idx_out)?,
            amount_in,
            override_state,
            None,
        ),
        PoolKindTag::AeroCl => eval_clmm_table(
            &snapshot.aero_cl,
            PoolKindTag::AeroCl,
            pool_id,
            row,
            pair_direction(idx_in, idx_out)?,
            amount_in,
            override_state,
            None,
        ),
        PoolKindTag::UniV4 => {
            let key = snapshot
                .uni_v4
                .pool_keys
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("UniV4 pool_key missing"))?;
            let policy = snapshot.uni_v4.hook_policy.get(row).copied().ok_or(
                ProtocolError::InvalidParameters("UniV4 hook_policy missing"),
            )?;
            eval_clmm_table(
                &snapshot.uni_v4.clmm,
                PoolKindTag::UniV4,
                pool_id,
                row,
                pair_direction(idx_in, idx_out)?,
                amount_in,
                override_state,
                Some((key, policy)),
            )
        }
        PoolKindTag::CurveNg => {
            let range = snapshot.curve_ng.coin_range.get(row).copied().ok_or(
                ProtocolError::InvalidParameters("CurveNg coin_range missing"),
            )?;
            let (start, end) = range_bounds(range)?;
            let mut balances: SmallVec<[U256; MAX_STACK_COINS]> =
                if let Some(OverlayPoolState::MultiCoinBalances(b)) = override_state {
                    let mut copy = SmallVec::with_capacity(b.len());
                    copy.extend_from_slice(b);
                    copy
                } else {
                    let slice = snapshot.curve_ng.balances.get(start..end).ok_or(
                        ProtocolError::InvalidParameters("CurveNg balances out of bounds"),
                    )?;
                    slice.iter().map(|b| b.to_u256()).collect()
                };
            let rates_slice = snapshot.curve_ng.stored_rates.get(start..end).ok_or(
                ProtocolError::InvalidParameters("CurveNg rates out of bounds"),
            )?;
            let rates: SmallVec<[U256; MAX_STACK_COINS]> =
                rates_slice.iter().map(|r| r.to_u256()).collect();
            let view = CurveNgPoolView {
                balances: &balances,
                stored_rates: &rates,
                initial_a: *snapshot.curve_ng.initial_a.get(row).ok_or(
                    ProtocolError::InvalidParameters("CurveNg initial_a missing"),
                )?,
                future_a: *snapshot
                    .curve_ng
                    .future_a
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters("CurveNg future_a missing"))?,
                initial_a_time: *snapshot.curve_ng.initial_a_time.get(row).ok_or(
                    ProtocolError::InvalidParameters("CurveNg initial_a_time missing"),
                )?,
                future_a_time: *snapshot.curve_ng.future_a_time.get(row).ok_or(
                    ProtocolError::InvalidParameters("CurveNg future_a_time missing"),
                )?,
                fee: *snapshot
                    .curve_ng
                    .fee
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters("CurveNg fee missing"))?,
                offpeg_fee_multiplier: *snapshot
                    .curve_ng
                    .offpeg_fee_multiplier
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters("CurveNg offpeg missing"))?,
                admin_fee: *snapshot.curve_ng.admin_fee.get(row).ok_or(
                    ProtocolError::InvalidParameters("CurveNg admin_fee missing"),
                )?,
                now_timestamp: snapshot.header.timestamp,
            };
            let q = quote_curve_ng_exchange(&view, idx_in, idx_out, amount_in)?;
            if let Some(slot) = balances.get_mut(idx_in) {
                *slot = q.new_balance_in;
            }
            if let Some(slot) = balances.get_mut(idx_out) {
                *slot = q.new_balance_out;
            }
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::CurveNg,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: CURVE_NG_SWAP_GAS,
                },
                OverlayPoolState::MultiCoinBalances(balances),
            ))
        }
        PoolKindTag::Balancer => {
            let range = snapshot.balancer.token_range.get(row).copied().ok_or(
                ProtocolError::InvalidParameters("Balancer token_range missing"),
            )?;
            let (start, end) = range_bounds(range)?;
            let mut balances: SmallVec<[U256; MAX_STACK_COINS]> =
                if let Some(OverlayPoolState::MultiCoinBalances(b)) = override_state {
                    let mut copy = SmallVec::with_capacity(b.len());
                    copy.extend_from_slice(b);
                    copy
                } else {
                    let slice = snapshot.balancer.balances.get(start..end).ok_or(
                        ProtocolError::InvalidParameters("Balancer balances out of bounds"),
                    )?;
                    slice.iter().map(|b| b.to_u256()).collect()
                };
            let weights: SmallVec<[U256; MAX_STACK_COINS]> = snapshot
                .balancer
                .weights_wad
                .get(start..end)
                .ok_or(ProtocolError::InvalidParameters(
                    "Balancer weights out of bounds",
                ))?
                .iter()
                .map(|w| w.to_u256())
                .collect();
            let scales: SmallVec<[U256; MAX_STACK_COINS]> = snapshot
                .balancer
                .scaling_factors
                .get(start..end)
                .ok_or(ProtocolError::InvalidParameters(
                    "Balancer scales out of bounds",
                ))?
                .iter()
                .map(|s| s.to_u256())
                .collect();
            let swap_fee_wad = *snapshot.balancer.swap_fee_wad.get(row).ok_or(
                ProtocolError::InvalidParameters("Balancer swap_fee_wad missing"),
            )?;
            let amplification = *snapshot.balancer.amplification.get(row).ok_or(
                ProtocolError::InvalidParameters("Balancer amplification missing"),
            )?;
            let bal_view = BalancerPoolView {
                balances: &balances,
                weights_wad: &weights,
                scaling_factors: &scales,
                swap_fee_wad,
                amplification,
            };
            let q = quote_balancer_pool_slice(&bal_view, idx_in, idx_out, amount_in)?;
            if let Some(slot) = balances.get_mut(idx_in) {
                *slot = q.new_balance_in;
            }
            if let Some(slot) = balances.get_mut(idx_out) {
                *slot = q.new_balance_out;
            }
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::Balancer,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: BALANCER_SWAP_GAS,
                },
                OverlayPoolState::MultiCoinBalances(balances),
            ))
        }
        PoolKindTag::Pendle => {
            // Convention: CSR pool tokens for Pendle are `[PT, SY]` (idx 0 = PT, idx 1 = SY).
            let direction = match pair_direction(idx_in, idx_out)? {
                SwapDirection::ZeroForOne => PendleSwapDirection::PtForSy,
                SwapDirection::OneForZero => PendleSwapDirection::SyForPt,
            };
            let (state, reserve_fee_percent) =
                if let Some(OverlayPoolState::Pendle(s, rfp)) = override_state {
                    (*s, *rfp)
                } else {
                    let reserve_fee_percent = *snapshot.pendle.reserve_fee_percent.get(row).ok_or(
                        ProtocolError::InvalidParameters("Pendle reserve_fee_percent missing"),
                    )?;
                    let s =
                        PendleMarketState {
                            total_pt: *snapshot.pendle.total_pt.get(row).ok_or(
                                ProtocolError::InvalidParameters("Pendle row out of bounds"),
                            )?,
                            total_sy: *snapshot.pendle.total_sy.get(row).ok_or(
                                ProtocolError::InvalidParameters("Pendle total_sy missing"),
                            )?,
                            total_lp: *snapshot.pendle.total_lp.get(row).ok_or(
                                ProtocolError::InvalidParameters("Pendle total_lp missing"),
                            )?,
                            expiry: *snapshot
                                .pendle
                                .expiry
                                .get(row)
                                .ok_or(ProtocolError::InvalidParameters("Pendle expiry missing"))?,
                            scalar_root: *snapshot.pendle.scalar_root.get(row).ok_or(
                                ProtocolError::InvalidParameters("Pendle scalar_root missing"),
                            )?,
                            initial_anchor: *snapshot.pendle.initial_anchor.get(row).ok_or(
                                ProtocolError::InvalidParameters("Pendle initial_anchor missing"),
                            )?,
                            ln_fee_rate_root: *snapshot.pendle.ln_fee_rate_root.get(row).ok_or(
                                ProtocolError::InvalidParameters("Pendle ln_fee_rate_root missing"),
                            )?,
                            last_ln_implied_rate: *snapshot
                                .pendle
                                .last_ln_implied_rate
                                .get(row)
                                .ok_or(ProtocolError::InvalidParameters(
                                    "Pendle last_ln_implied_rate missing",
                                ))?,
                            py_index_stored: snapshot
                                .pendle
                                .py_index_stored
                                .get(row)
                                .ok_or(ProtocolError::InvalidParameters(
                                    "Pendle py_index_stored missing",
                                ))?
                                .to_u256(),
                        };
                    (s, reserve_fee_percent)
                };
            let q = quote_pendle_exact_in_with_reserve_fee(
                &state,
                direction,
                amount_in,
                snapshot.header.timestamp,
                reserve_fee_percent,
            )?;
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::Pendle,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_sy,
                    crossed_ticks: 0,
                    estimated_gas: PENDLE_SWAP_GAS,
                },
                OverlayPoolState::Pendle(q.post_state, reserve_fee_percent),
            ))
        }
        PoolKindTag::Erc4626 => {
            let asset_tok =
                *snapshot
                    .erc4626
                    .asset_token
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters(
                        "ERC4626 row out of bounds",
                    ))?;
            let share_tok =
                *snapshot
                    .erc4626
                    .share_token
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters(
                        "ERC4626 share_token missing",
                    ))?;
            let direction = if token_in == asset_tok && token_out == share_tok {
                VaultDirection::Deposit
            } else if token_in == share_tok && token_out == asset_tok {
                VaultDirection::Redeem
            } else {
                return Err(ProtocolError::InvalidParameters(
                    "ERC4626 token pair does not match (asset_token, share_token)",
                ));
            };
            let state = match override_state {
                Some(OverlayPoolState::Erc4626(s)) => *s,
                _ => Erc4626EdgeState {
                    total_assets: snapshot
                        .erc4626
                        .total_assets
                        .get(row)
                        .ok_or(ProtocolError::InvalidParameters(
                            "ERC4626 total_assets missing",
                        ))?
                        .to_u256(),
                    total_supply: snapshot
                        .erc4626
                        .total_supply
                        .get(row)
                        .ok_or(ProtocolError::InvalidParameters(
                            "ERC4626 total_supply missing",
                        ))?
                        .to_u256(),
                    max_deposit: snapshot
                        .erc4626
                        .max_deposit
                        .get(row)
                        .ok_or(ProtocolError::InvalidParameters(
                            "ERC4626 max_deposit missing",
                        ))?
                        .to_u256(),
                    max_redeem: snapshot
                        .erc4626
                        .max_redeem
                        .get(row)
                        .ok_or(ProtocolError::InvalidParameters(
                            "ERC4626 max_redeem missing",
                        ))?
                        .to_u256(),
                    entry_fee_bps: *snapshot.erc4626.entry_fee_bps.get(row).ok_or(
                        ProtocolError::InvalidParameters("ERC4626 entry_fee_bps missing"),
                    )?,
                    exit_fee_bps: *snapshot.erc4626.exit_fee_bps.get(row).ok_or(
                        ProtocolError::InvalidParameters("ERC4626 exit_fee_bps missing"),
                    )?,
                    pause_state: *snapshot
                        .erc4626
                        .pause_state
                        .get(row)
                        .unwrap_or(&VaultPauseState::Active),
                },
            };
            let q = quote_erc4626_edge(&state, direction, amount_in)?;
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::Erc4626,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: ERC4626_EDGE_GAS,
                },
                OverlayPoolState::Erc4626(q.post_state),
            ))
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal CLMM/UniV4 SoA dispatcher avoiding code duplication across UniV3, AeroCl, and UniV4"
)]
fn eval_clmm_table(
    clmm: &ClmmSoA,
    kind: PoolKindTag,
    pool_id: PoolId,
    row: usize,
    direction: SwapDirection,
    amount_in: U256,
    override_state: Option<&OverlayPoolState>,
    v4_guard: Option<(&hpm_pool_state::UniV4PoolKey, HookPolicy)>,
) -> Result<(SwapQuote, OverlayPoolState), ProtocolError> {
    let (sqrt_price_x96, tick, liquidity) = match override_state {
        Some(OverlayPoolState::Clmm { post }) => (post.sqrt_price_x96, post.tick, post.liquidity),
        _ => (
            clmm.sqrt_price_x96
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("CLMM row out of bounds"))?
                .to_u256(),
            *clmm
                .tick
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("CLMM tick missing"))?,
            *clmm
                .liquidity
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("CLMM liquidity missing"))?,
        ),
    };
    let fee_ppm = *clmm
        .fee_ppm
        .get(row)
        .ok_or(ProtocolError::InvalidParameters("CLMM fee_ppm missing"))?;
    let tick_spacing = *clmm
        .tick_spacing
        .get(row)
        .ok_or(ProtocolError::InvalidParameters(
            "CLMM tick_spacing missing",
        ))?;
    let range = *clmm
        .tick_page_range
        .get(row)
        .ok_or(ProtocolError::InvalidParameters(
            "CLMM tick_page_range missing",
        ))?;
    let (ticks, liquidity_net) = clmm
        .ticks
        .page(range)
        .ok_or(ProtocolError::InvalidParameters(
            "CLMM tick page range out of bounds",
        ))?;
    let view = ClmmPoolView {
        sqrt_price_x96,
        tick,
        liquidity,
        fee_ppm,
        tick_spacing,
        ticks,
        liquidity_net,
    };
    let q = match v4_guard {
        Some((key, policy)) => quote_univ4_exact_in(key, policy, &view, direction, amount_in)?,
        None => quote_clmm_exact_in(&view, direction, amount_in)?,
    };
    Ok((
        SwapQuote {
            pool_id,
            pool_kind: kind,
            amount_in: q.amount_in,
            amount_out: q.amount_out,
            fee_paid: q.fee_paid,
            crossed_ticks: q.crossed_ticks,
            estimated_gas: q.estimated_gas,
        },
        OverlayPoolState::Clmm { post: q.post_state },
    ))
}

fn commit_state_to_snapshot(
    snapshot: &mut PoolSnapshot,
    kind: PoolKindTag,
    row: usize,
    state: OverlayPoolState,
) -> Result<(), ProtocolError> {
    match (kind, state) {
        (PoolKindTag::UniV2, OverlayPoolState::UniV2 { reserve0, reserve1 }) => {
            if let Some(s) = snapshot.uni_v2.reserve0.get_mut(row) {
                *s = reserve0;
            }
            if let Some(s) = snapshot.uni_v2.reserve1.get_mut(row) {
                *s = reserve1;
            }
        }
        (PoolKindTag::AeroV2, OverlayPoolState::AeroV2 { reserve0, reserve1 }) => {
            if let Some(s) = snapshot.aero_v2.reserve0.get_mut(row) {
                *s = U256Bytes::from(reserve0);
            }
            if let Some(s) = snapshot.aero_v2.reserve1.get_mut(row) {
                *s = U256Bytes::from(reserve1);
            }
        }
        (PoolKindTag::UniV3, OverlayPoolState::Clmm { post }) => {
            commit_clmm_row(&mut snapshot.uni_v3, row, post);
        }
        (PoolKindTag::AeroCl, OverlayPoolState::Clmm { post }) => {
            commit_clmm_row(&mut snapshot.aero_cl, row, post);
        }
        (PoolKindTag::UniV4, OverlayPoolState::Clmm { post }) => {
            commit_clmm_row(&mut snapshot.uni_v4.clmm, row, post);
        }
        (PoolKindTag::CurveNg, OverlayPoolState::MultiCoinBalances(bals)) => {
            if let Some(&range) = snapshot.curve_ng.coin_range.get(row) {
                let (start, end) = range_bounds(range)?;
                if let Some(slice) = snapshot.curve_ng.balances.get_mut(start..end) {
                    for (dst, src) in slice.iter_mut().zip(bals.iter()) {
                        *dst = U256Bytes::from(*src);
                    }
                }
            }
        }
        (PoolKindTag::Balancer, OverlayPoolState::MultiCoinBalances(bals)) => {
            if let Some(&range) = snapshot.balancer.token_range.get(row) {
                let (start, end) = range_bounds(range)?;
                if let Some(slice) = snapshot.balancer.balances.get_mut(start..end) {
                    for (dst, src) in slice.iter_mut().zip(bals.iter()) {
                        *dst = U256Bytes::from(*src);
                    }
                }
            }
        }
        (PoolKindTag::Pendle, OverlayPoolState::Pendle(p, _)) => {
            if let Some(s) = snapshot.pendle.total_pt.get_mut(row) {
                *s = p.total_pt;
            }
            if let Some(s) = snapshot.pendle.total_sy.get_mut(row) {
                *s = p.total_sy;
            }
            if let Some(s) = snapshot.pendle.last_ln_implied_rate.get_mut(row) {
                *s = p.last_ln_implied_rate;
            }
        }
        (PoolKindTag::Erc4626, OverlayPoolState::Erc4626(e)) => {
            if let Some(s) = snapshot.erc4626.total_assets.get_mut(row) {
                *s = U256Bytes::from(e.total_assets);
            }
            if let Some(s) = snapshot.erc4626.total_supply.get_mut(row) {
                *s = U256Bytes::from(e.total_supply);
            }
            if let Some(s) = snapshot.erc4626.max_deposit.get_mut(row) {
                *s = U256Bytes::from(e.max_deposit);
            }
            if let Some(s) = snapshot.erc4626.max_redeem.get_mut(row) {
                *s = U256Bytes::from(e.max_redeem);
            }
        }
        _ => {
            return Err(ProtocolError::InvalidParameters(
                "mismatched overlay state variant for PoolKindTag",
            ));
        }
    }
    Ok(())
}

fn commit_clmm_row(clmm: &mut ClmmSoA, row: usize, post: ClmmPostState) {
    if let Some(s) = clmm.sqrt_price_x96.get_mut(row) {
        *s = U256Bytes::from(post.sqrt_price_x96);
    }
    if let Some(s) = clmm.tick.get_mut(row) {
        *s = post.tick;
    }
    if let Some(s) = clmm.liquidity.get_mut(row) {
        *s = post.liquidity;
    }
}

const fn pair_direction(idx_in: usize, idx_out: usize) -> Result<SwapDirection, ProtocolError> {
    match (idx_in, idx_out) {
        (0, 1) => Ok(SwapDirection::ZeroForOne),
        (1, 0) => Ok(SwapDirection::OneForZero),
        _ => Err(ProtocolError::InvalidParameters(
            "2-token pool expects token indices (0, 1) or (1, 0)",
        )),
    }
}

fn range_bounds(range: hpm_pool_state::RangeU32) -> Result<(usize, usize), ProtocolError> {
    let start =
        usize::try_from(range.start).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let len =
        usize::try_from(range.len).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let end = start
        .checked_add(len)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    Ok((start, end))
}
