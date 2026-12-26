//! Exact `U256`/`U512` discrete constant-sum bin-stepping AMM kernel over `BinPageStore`:
//! - Trader Joe / LFJ Liquidity Book v2.1 & v2.2 (`P_i = (1 + bin_step / 10_000)^(id - 2^23)`
//!   in Q128.128 via exact binary exponentiation, base + variable volatility fee)
//! - Maverick v1 / v2 (signed tick bins `P_i = 1.0001^tick`, directional `fee_a_in` / `fee_b_in`)
//! - `PancakeSwap` Infinity Bin singleton (`BinPoolManager`, LB-style bins).
//!
//! Zero floats, zero snapshot cloning, strict rounding against the trader, and fail-closed
//! hydrated bin-window boundary enforcement.

use alloy_primitives::{U256, U512};
use hpm_kernel::{KernelMathError, Rounding};
use hpm_pool_state::BinFlavor;
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::clmm::{SwapDirection, composite_swap_fee_ppm, get_sqrt_ratio_at_tick};
use crate::math::fixed::{
    Q128_U512, WAD, WAD_U512, isqrt_u256, mul_div_down, mul_div_u512, mul_shr_u256, mul_shr_u512,
    mul_wad_down, mul_wad_up, u256_to_u512, u512_to_u256,
};

/// Trader Joe / LFJ Liquidity Book center bin ID (`2^23 = 8_388_608`, where `P = 1.0`).
pub const LB_ID_OFFSET: i32 = 1 << 23;
/// Maximum Liquidity Book bin ID (`2^24 - 1`).
pub const LB_MAX_ID: i32 = (1 << 24) - 1;
/// Liquidity Book maximum total fee rate (`10% = 1e17` WAD).
pub const LB_MAX_FEE_WAD: u64 = 100_000_000_000_000_000;
/// Base execution gas for a discrete-bin swap.
pub const DISCRETE_BIN_BASE_GAS: u64 = 135_000;
/// Incremental gas per crossed discrete bin.
pub const DISCRETE_BIN_PER_STEP_GAS: u64 = 24_000;
/// Inline stack capacity for touched bin updates in [`DiscreteBinOverlayState`].
pub const MAX_INLINE_TOUCHED_BINS: usize = 6;

/// Liquidity Book fee references after the swap-start reference update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiquidityBookVolatility {
    /// Reference bin ID.
    pub id_reference: i32,
    /// Reference accumulator before distance is added.
    pub volatility_reference: u32,
    /// Maximum accumulator, including zero.
    pub max_volatility_accumulator: u32,
}

impl LiquidityBookVolatility {
    /// Computes the accumulator for the given priced bin.
    #[must_use]
    pub const fn at_bin(self, bin_id: i32) -> u32 {
        let value = self
            .volatility_reference
            .saturating_add(bin_id.abs_diff(self.id_reference).saturating_mul(10_000));
        if value < self.max_volatility_accumulator {
            value
        } else {
            self.max_volatility_accumulator
        }
    }
}

/// Pinned Liquidity Book parameters used to update the fee references at swap time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiquidityBookTiming {
    /// Minimum interval between reference updates, in seconds.
    pub filter_period: u16,
    /// Interval after which the volatility reference resets, in seconds.
    pub decay_period: u16,
    /// Volatility carried into the next update, in basis points.
    pub reduction_factor: u16,
    /// Timestamp of the previous update.
    pub time_of_last_update: u64,
}

impl LiquidityBookTiming {
    fn update_references(
        self,
        mut reference: LiquidityBookVolatility,
        active_id: i32,
        vol_accum: u32,
        timestamp: u64,
    ) -> Result<LiquidityBookVolatility, ProtocolError> {
        let elapsed = timestamp.checked_sub(self.time_of_last_update).ok_or(
            ProtocolError::InvalidParameters("Liquidity Book timestamp precedes last update"),
        )?;
        if elapsed >= u64::from(self.filter_period) {
            reference.id_reference = active_id;
            reference.volatility_reference = if elapsed < u64::from(self.decay_period) {
                u32::try_from(u64::from(vol_accum) * u64::from(self.reduction_factor) / 10_000)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
            } else {
                0
            };
        }
        Ok(reference)
    }
}

/// Borrowed discrete-bin pool parameters matching `hpm_pool_state::DiscreteBinSoA`.
#[derive(Clone, Copy, Debug)]
pub struct DiscreteBinPoolView<'a> {
    /// Discrete-bin flavor (`LiquidityBook`, `MaverickV1V2`, or `PancakeInfinityBin`).
    pub flavor: BinFlavor,
    /// Current active bin ID (`0..2^24` for LB/Infinity Bin, signed tick for Maverick).
    pub active_id: i32,
    /// Bin step in bps (`1..=10_000` for LB/Infinity Bin) or tick spacing for Maverick.
    pub bin_step: u16,
    /// LB static base fee factor (`baseFactor`).
    pub base_factor: u16,
    /// LB variable fee control (`variableFeeControl`).
    pub var_fee_ctl: u32,
    /// LB current volatility accumulator (`volatilityAccumulator`).
    pub vol_accum: u32,
    /// Exact Liquidity Book fee references. Legacy state anchors to the initial active bin.
    pub lb_volatility: Option<LiquidityBookVolatility>,
    /// Directional `X -> Y` (`A -> B`) fee in ppm (`1_000_000 = 100%`).
    pub fee_a_in_ppm: u32,
    /// Directional `Y -> X` (`B -> A`) fee in ppm (`1_000_000 = 100%`).
    pub fee_b_in_ppm: u32,
    /// Strictly ascending hydrated bin IDs.
    pub bin_ids: &'a [i32],
    /// Token X (token0) reserves aligned 1:1 with `bin_ids`.
    pub reserve_x: &'a [u128],
    /// Token Y (token1) reserves aligned 1:1 with `bin_ids`.
    pub reserve_y: &'a [u128],
}

/// Compact mutable overlay state for a single discrete-bin pool across sequential multi-leg replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscreteBinOverlayState {
    /// Updated active bin ID.
    pub active_id: i32,
    /// Updated Liquidity Book volatility accumulator.
    pub vol_accum: u32,
    /// Fee references after applying Liquidity Book's swap-time update.
    pub lb_volatility: Option<LiquidityBookVolatility>,
    /// Timestamp of the executed Liquidity Book reference update.
    pub time_of_last_update: Option<u64>,
    /// Modified bin reserves `(bin_id, reserve_x, reserve_y)` overlaid onto the base snapshot.
    pub modified_bins: SmallVec<[(i32, u128, u128); MAX_INLINE_TOUCHED_BINS]>,
}

/// Exact output and updated bin state of a discrete-bin swap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscreteBinQuote {
    /// Exact input amount consumed.
    pub amount_in: U256,
    /// Exact output amount produced (strictly rounded down).
    pub amount_out: U256,
    /// Total swap fee paid in input-token units.
    pub fee_paid: U256,
    /// Number of discrete bin boundaries crossed.
    pub crossed_bins: u16,
    /// Estimated execution gas units.
    pub estimated_gas: u64,
    /// Updated active ID, volatility accumulator, and mutated bin reserves.
    pub post_state: DiscreteBinOverlayState,
}

/// Exact `(a * b) >> 128` for `a, b: u128` using four 64x64->128-bit multiplies (zero `as` casts).
#[inline]
const fn mul_u128_shr128(a: u128, b: u128) -> u128 {
    const LO_MASK: u128 = 0xffff_ffff_ffff_ffff_u128;
    let a_lo = a & LO_MASK;
    let a_hi = a >> 64;
    let b_lo = b & LO_MASK;
    let b_hi = b >> 64;

    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;

    let mid = (ll >> 64) + (lh & LO_MASK) + (hl & LO_MASK);
    hh + (lh >> 64) + (hl >> 64) + (mid >> 64)
}

/// Computes `U256::MAX / (2^128 + floor(bin_step * 2^128 / 10_000))`, which always fits in `u128`.
fn lb_reciprocal_base_x128(bin_step: u16) -> Result<u128, ProtocolError> {
    if bin_step == 0 || bin_step > 10_000 {
        return Err(ProtocolError::InvalidParameters(
            "Liquidity Book bin_step must be in 1..=10_000",
        ));
    }
    let q128 = U256::ONE << 128usize;
    let base = q128 + ((U256::from(bin_step) << 128usize) / U256::from(10_000u64));
    let inv = U256::MAX / base;
    u128::try_from(inv).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

/// Stack-allocated power-of-two cache for multi-bin Liquidity Book / Infinity Bin swaps.
///
/// Precomputes `base` and `U256::MAX / base` once per swap and caches repeated squarings
/// `p[k] = p[0]^(2^k)` (truncated `>> 128`) lazily across bins for 100% bit-exact parity with
/// [`lb_price_from_id_x128`].
struct LbPriceCache {
    powers: [u128; 20],
    computed_len: usize,
}

impl LbPriceCache {
    fn new(bin_step: u16) -> Result<Self, ProtocolError> {
        let p0 = lb_reciprocal_base_x128(bin_step)?;
        let mut powers = [0u128; 20];
        if let Some(slot) = powers.get_mut(0) {
            *slot = p0;
        }
        Ok(Self {
            powers,
            computed_len: 1,
        })
    }

    fn price_x128(&mut self, bin_id: i32) -> Result<U256, ProtocolError> {
        if !(0..=LB_MAX_ID).contains(&bin_id) {
            return Err(ProtocolError::InvalidParameters(
                "Liquidity Book bin_id out of [0, 2^24 - 1]",
            ));
        }
        let exponent = bin_id - LB_ID_OFFSET;
        if exponent == 0 {
            return Ok(U256::ONE << 128usize);
        }
        let mut remaining = exponent.unsigned_abs();
        if remaining >= 0x10_0000 {
            return Err(ProtocolError::Math(KernelMathError::Underflow));
        }

        let needed_len = usize::try_from(32u32.saturating_sub(remaining.leading_zeros()))
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        while self.computed_len < needed_len {
            let prev = self
                .powers
                .get(self.computed_len.saturating_sub(1))
                .copied()
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let sq = mul_u128_shr128(prev, prev);
            if let Some(slot) = self.powers.get_mut(self.computed_len) {
                *slot = sq;
            }
            self.computed_len = self.computed_len.saturating_add(1);
        }

        let mut bit = 0usize;
        let mut acc: Option<u128> = None;
        while remaining > 0 {
            if (remaining & 1) != 0 {
                let factor = self
                    .powers
                    .get(bit)
                    .copied()
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                acc = Some(acc.map_or(factor, |prev| mul_u128_shr128(prev, factor)));
            }
            remaining >>= 1;
            bit = bit.saturating_add(1);
        }

        let result = acc.unwrap_or(0);
        if result == 0 {
            return Err(ProtocolError::Math(KernelMathError::Underflow));
        }
        let result_u256 = U256::from(result);
        Ok(if exponent > 0 {
            U256::MAX / result_u256
        } else {
            result_u256
        })
    }
}

/// Computes exact Q128.128 bin price `P_i = (1 + bin_step / 10_000)^(bin_id - 2^23)` for
/// Liquidity Book / `PancakeSwap` Infinity Bin using pure integer binary exponentiation.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] on invalid `bin_step`/`bin_id` or
/// [`ProtocolError::Math`] if the resulting price overflows `U256`.
pub fn lb_price_from_id_x128(bin_id: i32, bin_step: u16) -> Result<U256, ProtocolError> {
    if bin_step == 0 || bin_step > 10_000 {
        return Err(ProtocolError::InvalidParameters(
            "Liquidity Book bin_step must be in 1..=10_000",
        ));
    }
    if !(0..=LB_MAX_ID).contains(&bin_id) {
        return Err(ProtocolError::InvalidParameters(
            "Liquidity Book bin_id out of [0, 2^24 - 1]",
        ));
    }

    let exponent = bin_id - LB_ID_OFFSET;
    if exponent == 0 {
        return Ok(U256::ONE << 128usize);
    }

    let mut remaining = exponent.unsigned_abs();
    if remaining >= 0x10_0000 {
        return Err(ProtocolError::Math(KernelMathError::Underflow));
    }
    // The on-chain pow squares the reciprocal so each intermediate product fits in u128 (< 2^128).
    let mut squared = lb_reciprocal_base_x128(bin_step)?;
    let mut acc: Option<u128> = None;
    while remaining > 0 {
        if (remaining & 1) != 0 {
            acc = Some(acc.map_or(squared, |prev| mul_u128_shr128(prev, squared)));
        }
        remaining >>= 1;
        if remaining > 0 {
            squared = mul_u128_shr128(squared, squared);
        }
    }
    let result = acc.unwrap_or(0);
    if result == 0 {
        return Err(ProtocolError::Math(KernelMathError::Underflow));
    }
    let result_u256 = U256::from(result);
    Ok(if exponent > 0 {
        U256::MAX / result_u256
    } else {
        result_u256
    })
}

/// Computes exact Q128.128 bin price for any [`BinFlavor`]:
/// - `LiquidityBook` / `PancakeInfinityBin`: [`lb_price_from_id_x128`]
/// - `MaverickV1V2`: exact `1.0001^tick` derived from CLMM Q64.96 `sqrtPriceX96^2 >> 64`.
///
/// # Errors
///
/// Propagates tick/bin range or overflow errors.
pub fn bin_price_x128(
    flavor: BinFlavor,
    bin_id: i32,
    bin_step: u16,
) -> Result<U256, ProtocolError> {
    match flavor {
        BinFlavor::LiquidityBook | BinFlavor::PancakeInfinityBin => {
            lb_price_from_id_x128(bin_id, bin_step)
        }
        BinFlavor::MaverickV1V2 => {
            let sqrt_x96 = get_sqrt_ratio_at_tick(bin_id)?;
            let s512 = u256_to_u512(sqrt_x96);
            let sq = s512
                .checked_mul(s512)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            // (sqrt(P) * 2^96)^2 = P * 2^192 -> >> 64 yields P * 2^128 (Q128.128).
            let p_x128 = u512_to_u256(sq >> 64)?;
            if p_x128.is_zero() {
                return Err(ProtocolError::Math(KernelMathError::Underflow));
            }
            Ok(p_x128)
        }
    }
}

/// Computes the Liquidity Book total fee rate in `1e18` WAD for `(base_factor, bin_step, var_fee_ctl, vol_accum)`
/// matching LFJ `FeeHelper.getTotalFee` (`<= LB_MAX_FEE_WAD`).
#[must_use]
pub fn lb_total_fee_wad(
    base_factor: u16,
    bin_step: u16,
    var_fee_ctl: u32,
    vol_accum: u32,
    fallback_fee_ppm: u32,
) -> U256 {
    let max_fee = u128::from(LB_MAX_FEE_WAD);
    let base_fee = u128::from(base_factor)
        .saturating_mul(u128::from(bin_step))
        .saturating_mul(10_000_000_000u128);
    let prod = u128::from(vol_accum).saturating_mul(u128::from(bin_step));
    let var_fee = if var_fee_ctl > 0 && prod > 0 {
        // Any u128 overflow implies ceil(prod^2 * var_fee_ctl / 100) > 3.4e36 >> LB_MAX_FEE_WAD.
        prod.checked_mul(prod)
            .and_then(|sq| sq.checked_mul(u128::from(var_fee_ctl)))
            .and_then(|raw| raw.checked_add(99))
            .map_or(max_fee, |num| num / 100)
    } else {
        0u128
    };
    let lb_sum = base_fee.saturating_add(var_fee);
    let fallback_wad = u128::from(fallback_fee_ppm).saturating_mul(1_000_000_000_000u128);
    let eff = lb_sum.max(fallback_wad).min(max_fee);
    U256::from(eff)
}

/// Quotes an exact-input swap stepping across hydrated constant-sum discrete bins.
///
/// Optionally accepts an existing [`DiscreteBinOverlayState`] from a prior swap on the same pool
/// so sequential replay sees exact mutated bin reserves without cloning `BinPageStore`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], [`ProtocolError::TickWindowExhausted`], or
/// [`ProtocolError::Math`].
pub fn quote_discrete_bin_exact_in(
    view: &DiscreteBinPoolView<'_>,
    overlay: Option<&DiscreteBinOverlayState>,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<DiscreteBinQuote, ProtocolError> {
    quote_discrete_bin_exact_in_at_time(
        view,
        overlay,
        direction,
        amount_in,
        LiquidityBookTiming::default(),
        0,
    )
}

/// Quotes a discrete-bin swap at the pinned block timestamp.
///
/// # Errors
///
/// Returns the same validation, liquidity and arithmetic errors as
/// [`quote_discrete_bin_exact_in`].
pub fn quote_discrete_bin_exact_in_at_time(
    view: &DiscreteBinPoolView<'_>,
    overlay: Option<&DiscreteBinOverlayState>,
    direction: SwapDirection,
    amount_in: U256,
    timing: LiquidityBookTiming,
    timestamp: u64,
) -> Result<DiscreteBinQuote, ProtocolError> {
    quote_discrete_bin_with_fees(
        view,
        overlay,
        direction,
        amount_in,
        timing,
        timestamp,
        BinProtocolFees::default(),
    )
}

/// Controls whether discrete-bin quoting materializes post-swap `modified_bins` overlay state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiscreteBinPostState {
    /// Materialize full `post_state.modified_bins` for overlay commit / sequential replay.
    Capture,
    /// Skip cloning and pushing `modified_bins` when the caller discards `post_state` (read-only quotes).
    Discard,
}

/// Directional Infinity fee and share of fees removed from the pool's input credits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinProtocolFees {
    /// Directional Infinity protocol fee in ppm.
    pub protocol_fee_ppm: u32,
    /// Protocol fraction of swap fees in basis points (Liquidity Book and Maverick).
    pub protocol_share_bps: u16,
    /// Raw token decimals for a Maverick v2 page containing D18 tick reserves.
    pub maverick_v2_decimals: Option<[u8; 2]>,
}

impl BinProtocolFees {
    fn reserve_credit(
        self,
        flavor: BinFlavor,
        gross_in: U256,
        fee_paid: U256,
        fee_wad: U256,
    ) -> Result<u128, ProtocolError> {
        let protocol_fee = if flavor == BinFlavor::PancakeInfinityBin {
            if self.protocol_fee_ppm == 0 {
                U256::ZERO
            } else {
                let protocol_wad =
                    U256::from(self.protocol_fee_ppm) * U256::from(1_000_000_000_000u64);
                mul_div_down(fee_paid, protocol_wad, fee_wad)?
            }
        } else if self.protocol_share_bps == 0 {
            U256::ZERO
        } else {
            mul_div_down(
                fee_paid,
                U256::from(self.protocol_share_bps),
                U256::from(10_000u16),
            )?
        };
        let credit = gross_in
            .checked_sub(protocol_fee)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        u128::try_from(credit).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
    }
}

#[derive(Clone, Copy)]
enum BinCurve {
    ConstantSum(U512),
    Maverick {
        effective_in: U512,
        effective_out: U512,
    },
}

impl BinCurve {
    fn maverick(
        tick_spacing: u16,
        direction: SwapDirection,
        walk_direction: SwapDirection,
        (tick, a, b): (i32, u128, u128),
        prev_tick_sqrt: &mut Option<(i32, U256)>,
    ) -> Result<Self, ProtocolError> {
        let spacing = i32::from(tick_spacing);
        let lower_index = tick
            .checked_mul(spacing)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let upper_index = lower_index
            .checked_add(spacing)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let tick_sqrt = |index: i32, cached: Option<(i32, U256)>| -> Result<U256, ProtocolError> {
            if let Some((cached_index, cached_sqrt)) = cached
                && cached_index == index
            {
                return Ok(cached_sqrt);
            }
            mul_shr_u256(get_sqrt_ratio_at_tick(index)?, WAD, 96, Rounding::Down)
        };
        let cached = *prev_tick_sqrt;
        let lower = tick_sqrt(lower_index, cached)?;
        let upper = tick_sqrt(upper_index, cached)?;
        *prev_tick_sqrt = Some(match walk_direction {
            SwapDirection::OneForZero => (upper_index, upper),
            SwapDirection::ZeroForOne => (lower_index, lower),
        });
        let a = U256::from(a);
        let b = U256::from(b);
        let liquidity = maverick_tick_liquidity(a, b, lower, upper)?;
        let effective_a = u256_to_u512(a) + u256_to_u512(mul_wad_down(liquidity, lower)?);
        let effective_b = u256_to_u512(b) + u256_to_u512(mul_div_down(liquidity, WAD, upper)?);
        let (effective_in, effective_out) = match direction {
            SwapDirection::ZeroForOne => (effective_a, effective_b),
            SwapDirection::OneForZero => (effective_b, effective_a),
        };
        Ok(Self::Maverick {
            effective_in,
            effective_out,
        })
    }

    fn capacity(self, available: U512, direction: SwapDirection) -> Result<U512, ProtocolError> {
        match (self, direction) {
            (Self::ConstantSum(price), SwapDirection::ZeroForOne) => {
                mul_div_u512(available, Q128_U512, price, Rounding::Up)
            }
            (Self::ConstantSum(price), SwapDirection::OneForZero) => {
                mul_shr_u512(available, price, 128, Rounding::Up)
            }
            (
                Self::Maverick {
                    effective_in,
                    effective_out,
                },
                _,
            ) => mul_div_u512(
                available,
                effective_in,
                effective_out - available,
                Rounding::Up,
            ),
        }
    }

    fn output(self, net_in: U512, direction: SwapDirection) -> Result<U512, ProtocolError> {
        match (self, direction) {
            (Self::ConstantSum(price), SwapDirection::ZeroForOne) => {
                mul_shr_u512(net_in, price, 128, Rounding::Down)
            }
            (Self::ConstantSum(price), SwapDirection::OneForZero) => {
                mul_div_u512(net_in, Q128_U512, price, Rounding::Down)
            }
            (
                Self::Maverick {
                    effective_in,
                    effective_out,
                },
                _,
            ) => mul_div_u512(net_in, effective_out, effective_in + net_in, Rounding::Down),
        }
    }
}

fn maverick_tick_liquidity(
    a: U256,
    b: U256,
    lower: U256,
    upper: U256,
) -> Result<U256, ProtocolError> {
    let width = upper - lower;
    let bump: usize = if a.bit_len() <= 78 && b.bit_len() <= 78 {
        57
    } else {
        0
    };
    let a = a << bump;
    let b = b << bump;
    if b.is_zero() {
        return Ok(mul_div_down(a, WAD, width)? >> bump);
    }
    if a.is_zero() {
        return Ok(mul_div_down(mul_wad_down(b, lower)?, upper, width)? >> bump);
    }
    let half_b = (mul_div_down(a, WAD, upper)? + mul_wad_down(b, lower)?) >> 1;
    let discriminant = mul_wad_down(half_b, half_b)?
        .checked_add(mul_div_down(mul_wad_down(a, b)?, width, upper)?)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let root = isqrt_u256(discriminant) * U256::from(1_000_000_000u32);
    Ok(mul_div_down(half_b + root, upper, width)? >> bump)
}

fn maverick_scales(
    decimals: Option<[u8; 2]>,
    direction: SwapDirection,
) -> Result<(U256, U256), ProtocolError> {
    let Some([a, b]) = decimals else {
        return Ok((U256::ONE, U256::ONE));
    };
    let scale = |decimals| {
        let shift = 18u8
            .checked_sub(decimals)
            .ok_or(ProtocolError::InvalidParameters(
                "Maverick token decimals exceed native D18 precision",
            ))?;
        Ok::<_, ProtocolError>(U256::from(10u8).pow(U256::from(shift)))
    };
    match direction {
        SwapDirection::ZeroForOne => Ok((scale(a)?, scale(b)?)),
        SwapDirection::OneForZero => Ok((scale(b)?, scale(a)?)),
    }
}

/// Quotes a timed swap with the pinned protocol fee configuration.
///
/// # Errors
///
/// Returns validation, liquidity, or arithmetic errors from the bin walk.
pub fn quote_discrete_bin_with_fees(
    view: &DiscreteBinPoolView<'_>,
    overlay: Option<&DiscreteBinOverlayState>,
    direction: SwapDirection,
    amount_in: U256,
    timing: LiquidityBookTiming,
    timestamp: u64,
    fees: BinProtocolFees,
) -> Result<DiscreteBinQuote, ProtocolError> {
    quote_discrete_bin_with_fees_mode(
        view,
        overlay,
        direction,
        amount_in,
        timing,
        timestamp,
        fees,
        DiscreteBinPostState::Capture,
    )
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "bin stepping state machine for Liquidity Book, Maverick and Infinity"
)]
pub(crate) fn quote_discrete_bin_with_fees_mode(
    view: &DiscreteBinPoolView<'_>,
    overlay: Option<&DiscreteBinOverlayState>,
    direction: SwapDirection,
    amount_in: U256,
    mut timing: LiquidityBookTiming,
    timestamp: u64,
    fees: BinProtocolFees,
    post_state_mode: DiscreteBinPostState,
) -> Result<DiscreteBinQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if view.bin_ids.len() != view.reserve_x.len() || view.bin_ids.len() != view.reserve_y.len() {
        return Err(ProtocolError::InvalidParameters(
            "DiscreteBin page slice lengths disagree",
        ));
    }
    if view.bin_ids.is_empty() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "discrete-bin pool has no hydrated bins",
        });
    }
    if view.fee_a_in_ppm >= 1_000_000 || view.fee_b_in_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "DiscreteBin directional fee_ppm must be < 1_000_000",
        ));
    }

    if fees.protocol_share_bps > 10_000 {
        return Err(ProtocolError::InvalidParameters(
            "bin protocol share exceeds 10_000 bps",
        ));
    }

    let mut active_id = overlay.map_or(view.active_id, |o| o.active_id);
    let mut vol_accum = overlay.map_or(view.vol_accum, |o| o.vol_accum);
    let reference = overlay
        .and_then(|state| state.lb_volatility)
        .or(view.lb_volatility);
    let mut lb_volatility = reference.unwrap_or(LiquidityBookVolatility {
        id_reference: active_id,
        volatility_reference: vol_accum,
        max_volatility_accumulator: u32::MAX,
    });
    let track_time = view.flavor == BinFlavor::LiquidityBook && timestamp != 0;
    if let Some(previous) = overlay.and_then(|state| state.time_of_last_update) {
        timing.time_of_last_update = previous;
    }
    if track_time {
        lb_volatility = timing.update_references(lb_volatility, active_id, vol_accum, timestamp)?;
    }
    let capture_post_state = matches!(post_state_mode, DiscreteBinPostState::Capture);
    let mut modified_bins: SmallVec<[(i32, u128, u128); MAX_INLINE_TOUCHED_BINS]> = SmallVec::new();
    if capture_post_state && let Some(ov) = overlay {
        modified_bins.extend_from_slice(&ov.modified_bins);
    }
    let initial_overlay_len = modified_bins.len();
    let discard_overlay_bins: &[(i32, u128, u128)] = if capture_post_state {
        &[]
    } else {
        overlay.map_or(&[], |ov| ov.modified_bins.as_slice())
    };

    let native_maverick =
        view.flavor == BinFlavor::MaverickV1V2 && fees.maverick_v2_decimals.is_some();
    let (input_scale, output_scale) = maverick_scales(
        fees.maverick_v2_decimals.filter(|_| native_maverick),
        direction,
    )?;
    // Maverick's token A is the numerator of its price, so A-in moves to higher tick indices.
    let walk_direction = if native_maverick {
        match direction {
            SwapDirection::ZeroForOne => SwapDirection::OneForZero,
            SwapDirection::OneForZero => SwapDirection::ZeroForOne,
        }
    } else {
        direction
    };
    // Locate starting bin index in `view.bin_ids` relative to `active_id`.
    let mut cur_idx: Option<usize> = match walk_direction {
        SwapDirection::ZeroForOne => {
            // Selling X for Y: walk active_id and lower bins (descending).
            let pos = view.bin_ids.partition_point(|&id| id <= active_id);
            pos.checked_sub(1)
        }
        SwapDirection::OneForZero => {
            // Selling Y for X: walk active_id and higher bins (ascending).
            let pos = view.bin_ids.partition_point(|&id| id < active_id);
            if pos < view.bin_ids.len() {
                Some(pos)
            } else {
                None
            }
        }
    };

    let directional_lp_ppm = match direction {
        SwapDirection::ZeroForOne => view.fee_a_in_ppm,
        SwapDirection::OneForZero => view.fee_b_in_ppm,
    };
    let lb_fallback_ppm = if view.lb_volatility.is_some() {
        0
    } else {
        directional_lp_ppm
    };
    // Hoist loop-invariant fee calculation outside the bin-stepping loop.
    let static_fee_wad: Option<U256> = match view.flavor {
        BinFlavor::LiquidityBook if view.var_fee_ctl == 0 => Some(lb_total_fee_wad(
            view.base_factor,
            view.bin_step,
            0,
            0,
            lb_fallback_ppm,
        )),
        BinFlavor::LiquidityBook => None,
        BinFlavor::MaverickV1V2 => {
            Some(U256::from(directional_lp_ppm) * U256::from(1_000_000_000_000u64))
        }
        BinFlavor::PancakeInfinityBin => {
            let ppm = composite_swap_fee_ppm(fees.protocol_fee_ppm, directional_lp_ppm)?;
            Some(U256::from(ppm) * U256::from(1_000_000_000_000u64))
        }
    };
    if let Some(fee_wad) = static_fee_wad
        && fee_wad >= WAD
    {
        return Err(ProtocolError::InvalidParameters(
            "DiscreteBin effective fee must be < 1e18",
        ));
    }
    let mut lb_price_cache: Option<LbPriceCache> = None;
    let mut maverick_tick_sqrt_cache: Option<(i32, U256)> = None;
    let mut prev_bin_id: Option<i32> = None;

    let mut amount_remaining = amount_in
        .checked_mul(input_scale)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let mut total_out = U256::ZERO;
    let mut total_fee = U256::ZERO;
    let mut crossed_bins: u16 = 0;

    while !amount_remaining.is_zero() {
        let Some(idx) = cur_idx else {
            let boundary = match walk_direction {
                SwapDirection::ZeroForOne => view.bin_ids.first().copied().unwrap_or(active_id),
                SwapDirection::OneForZero => view.bin_ids.last().copied().unwrap_or(active_id),
            };
            return Err(ProtocolError::TickWindowExhausted {
                current_tick: active_id,
                boundary_tick: boundary,
            });
        };

        let bin_id = view
            .bin_ids
            .get(idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("bin index out of bounds"))?;
        if let Some(prev_id) = prev_bin_id {
            let strictly_monotone = match walk_direction {
                SwapDirection::ZeroForOne => bin_id < prev_id,
                SwapDirection::OneForZero => bin_id > prev_id,
            };
            if !strictly_monotone {
                return Err(ProtocolError::InvalidParameters(
                    "DiscreteBin bin_ids must be strictly ascending",
                ));
            }
        }
        prev_bin_id = Some(bin_id);
        if bin_id != active_id {
            let steps = if native_maverick {
                u16::try_from(active_id.abs_diff(bin_id))
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
            } else {
                1
            };
            crossed_bins = crossed_bins
                .checked_add(steps)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            active_id = bin_id;
        }

        let base_res_x = view
            .reserve_x
            .get(idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("bin reserve_x missing"))?;
        let base_res_y = view
            .reserve_y
            .get(idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("bin reserve_y missing"))?;

        // Since `cur_idx` walks `bin_ids` strictly monotonically, a bin touched during this swap
        // is never revisited; only the incoming overlay prefix can contain a prior entry.
        let overlay_prefix = if capture_post_state {
            modified_bins.get(..initial_overlay_len).unwrap_or(&[])
        } else {
            discard_overlay_bins
        };
        let overlay_pos = if overlay_prefix.is_empty() {
            None
        } else {
            overlay_prefix.iter().position(|&(id, _, _)| id == bin_id)
        };
        let (rx, ry) = overlay_pos
            .and_then(|pos| overlay_prefix.get(pos))
            .map_or((base_res_x, base_res_y), |&(_, mx, my)| (mx, my));

        let avail_out_u128 = match direction {
            SwapDirection::ZeroForOne => ry,
            SwapDirection::OneForZero => rx,
        };

        if avail_out_u128 == 0 {
            cur_idx = advance_bin_idx(idx, view.bin_ids.len(), walk_direction);
            continue;
        }

        if view.flavor == BinFlavor::LiquidityBook {
            vol_accum = lb_volatility.at_bin(bin_id);
        }
        let fee_wad = if let Some(fee) = static_fee_wad {
            fee
        } else {
            let fee = lb_total_fee_wad(
                view.base_factor,
                view.bin_step,
                view.var_fee_ctl,
                vol_accum,
                lb_fallback_ppm,
            );
            if fee >= WAD {
                return Err(ProtocolError::InvalidParameters(
                    "DiscreteBin effective fee must be < 1e18",
                ));
            }
            fee
        };

        let curve = if native_maverick {
            BinCurve::maverick(
                view.bin_step,
                direction,
                walk_direction,
                (bin_id, rx, ry),
                &mut maverick_tick_sqrt_cache,
            )?
        } else if matches!(
            view.flavor,
            BinFlavor::LiquidityBook | BinFlavor::PancakeInfinityBin
        ) {
            let price = if let Some(cache) = lb_price_cache.as_mut() {
                cache.price_x128(bin_id)?
            } else {
                let mut cache = LbPriceCache::new(view.bin_step)?;
                let p = cache.price_x128(bin_id)?;
                lb_price_cache = Some(cache);
                p
            };
            BinCurve::ConstantSum(u256_to_u512(price))
        } else {
            BinCurve::ConstantSum(u256_to_u512(bin_price_x128(
                view.flavor,
                bin_id,
                view.bin_step,
            )?))
        };
        let max_in_net_512 = curve.capacity(U512::from(avail_out_u128), direction)?;
        let fee_complement = WAD_U512.saturating_sub(u256_to_u512(fee_wad));
        let max_in_gross_512 =
            mul_div_u512(max_in_net_512, WAD_U512, fee_complement, Rounding::Up)?;
        let max_in_gross = u512_to_u256(max_in_gross_512)?;

        if amount_remaining >= max_in_gross {
            // Completely consume this bin's output reserve and advance to next bin.
            let max_in_net = u512_to_u256(max_in_net_512)?;
            let bin_fee = max_in_gross.saturating_sub(max_in_net);
            let add_in_u128 = fees.reserve_credit(view.flavor, max_in_gross, bin_fee, fee_wad)?;
            let (post_x, post_y) = match direction {
                SwapDirection::ZeroForOne => (
                    rx.checked_add(add_in_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                    0u128,
                ),
                SwapDirection::OneForZero => (
                    0u128,
                    ry.checked_add(add_in_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                ),
            };
            if capture_post_state {
                if let Some(slot) = overlay_pos.and_then(|pos| modified_bins.get_mut(pos)) {
                    slot.1 = post_x;
                    slot.2 = post_y;
                } else {
                    modified_bins.push((bin_id, post_x, post_y));
                }
            }

            amount_remaining = amount_remaining.saturating_sub(max_in_gross);
            total_out = total_out
                .checked_add(U256::from(avail_out_u128))
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            total_fee = total_fee
                .checked_add(bin_fee)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

            if !amount_remaining.is_zero() {
                cur_idx = advance_bin_idx(idx, view.bin_ids.len(), walk_direction);
            }
        } else {
            // Partial fill inside this bin; terminates the swap loop.
            let bin_fee = mul_wad_up(amount_remaining, fee_wad)?;
            let net_in = amount_remaining
                .checked_sub(bin_fee)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            let net_in_512 = u256_to_u512(net_in);

            let out_512 = curve.output(net_in_512, direction)?;
            let out_u256 = u512_to_u256(out_512)?.min(U256::from(avail_out_u128));
            let add_in_u128 =
                fees.reserve_credit(view.flavor, amount_remaining, bin_fee, fee_wad)?;
            let out_u128 = u128::try_from(out_u256)
                .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;

            let (post_x, post_y) = match direction {
                SwapDirection::ZeroForOne => (
                    rx.checked_add(add_in_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                    ry.checked_sub(out_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?,
                ),
                SwapDirection::OneForZero => (
                    rx.checked_sub(out_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?,
                    ry.checked_add(add_in_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                ),
            };
            if capture_post_state {
                if let Some(slot) = overlay_pos.and_then(|pos| modified_bins.get_mut(pos)) {
                    slot.1 = post_x;
                    slot.2 = post_y;
                } else {
                    modified_bins.push((bin_id, post_x, post_y));
                }
            }

            total_out = total_out
                .checked_add(out_u256)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            total_fee = total_fee
                .checked_add(bin_fee)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            amount_remaining = U256::ZERO;
        }
    }

    if view.flavor == BinFlavor::LiquidityBook && total_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Liquidity Book swap produced zero output",
        });
    }

    let estimated_gas = DISCRETE_BIN_BASE_GAS
        .saturating_add(u64::from(crossed_bins).saturating_mul(DISCRETE_BIN_PER_STEP_GAS));

    Ok(DiscreteBinQuote {
        amount_in,
        amount_out: total_out / output_scale,
        fee_paid: total_fee.div_ceil(input_scale),
        crossed_bins,
        estimated_gas,
        post_state: DiscreteBinOverlayState {
            active_id,
            vol_accum,
            lb_volatility: (reference.is_some() || track_time).then_some(lb_volatility),
            time_of_last_update: track_time.then_some(timestamp),
            modified_bins,
        },
    })
}

const fn advance_bin_idx(idx: usize, len: usize, direction: SwapDirection) -> Option<usize> {
    match direction {
        SwapDirection::ZeroForOne => idx.checked_sub(1),
        SwapDirection::OneForZero => {
            let next = idx.saturating_add(1);
            if next < len { Some(next) } else { None }
        }
    }
}

#[cfg(test)]
mod fee_tests {
    use super::*;

    #[test]
    fn liquidity_book_protocol_share_reduces_reserve_credit_for_both_fills() {
        let ids = [LB_ID_OFFSET - 1, LB_ID_OFFSET];
        let view = DiscreteBinPoolView {
            flavor: BinFlavor::LiquidityBook,
            active_id: LB_ID_OFFSET,
            bin_step: 1,
            base_factor: 0,
            var_fee_ctl: 0,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 10_000,
            fee_b_in_ppm: 10_000,
            bin_ids: &ids,
            reserve_x: &[0, 0],
            reserve_y: &[20_000, 10_000],
        };
        let input = U256::from(20_000u32);
        let quote = |share| {
            quote_discrete_bin_with_fees(
                &view,
                None,
                SwapDirection::ZeroForOne,
                input,
                LiquidityBookTiming::default(),
                0,
                BinProtocolFees {
                    protocol_share_bps: share,
                    ..BinProtocolFees::default()
                },
            )
            .unwrap()
        };
        let gross = quote(0);
        let split = quote(2_000);
        assert_eq!(gross.amount_out, split.amount_out);
        assert_eq!(gross.fee_paid, split.fee_paid);
        assert_eq!(split.crossed_bins, 1);
        assert_eq!(gross.post_state.modified_bins.len(), 2);
        let credits: Vec<_> = split
            .post_state
            .modified_bins
            .iter()
            .map(|&(id, reserve, _)| (id, reserve))
            .collect();
        assert!(credits.contains(&(LB_ID_OFFSET, 10_082)));
        assert!(credits.contains(&(LB_ID_OFFSET - 1, 9_879)));
    }

    #[test]
    fn maverick_v2_prices_within_the_tick_and_counts_empty_ticks() {
        let view = DiscreteBinPoolView {
            flavor: BinFlavor::MaverickV1V2,
            active_id: 0,
            bin_step: 100,
            base_factor: 0,
            var_fee_ctl: 0,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 0,
            fee_b_in_ppm: 0,
            bin_ids: &[0, 1, 2],
            reserve_x: &[0, 0, 0],
            reserve_y: &[0, 0, 1_000_000_000_000_000_000],
        };
        let q = quote_discrete_bin_with_fees(
            &view,
            None,
            SwapDirection::ZeroForOne,
            U256::from(100_000_000_000_000_000u64),
            LiquidityBookTiming::default(),
            0,
            BinProtocolFees {
                maverick_v2_decimals: Some([18, 18]),
                ..BinProtocolFees::default()
            },
        )
        .unwrap();
        assert_eq!(q.crossed_bins, 2);
        assert_eq!(q.post_state.active_id, 2);
        assert!(q.amount_out < q.amount_in);
        assert!(q.amount_out > U256::from(97_000_000_000_000_000u64));
    }

    fn ref_lb_price_from_id_x128(bin_id: i32, bin_step: u16) -> U256 {
        let exponent = bin_id - LB_ID_OFFSET;
        let q128 = U256::ONE << 128usize;
        if exponent == 0 {
            return q128;
        }
        let mut remaining = exponent.unsigned_abs();
        let base = q128 + ((U256::from(bin_step) << 128usize) / U256::from(10_000u64));
        let mut squared = U256::MAX / base;
        let mut result = q128;
        while remaining > 0 {
            if remaining & 1 != 0 {
                result = (result * squared) >> 128usize;
            }
            squared = (squared * squared) >> 128usize;
            remaining >>= 1;
        }
        if exponent > 0 {
            U256::MAX / result
        } else {
            result
        }
    }

    fn ref_lb_total_fee_wad_u512(
        base_factor: u16,
        bin_step: u16,
        var_fee_ctl: u32,
        vol_accum: u32,
        fallback_fee_ppm: u32,
    ) -> U256 {
        let base_fee = u128::from(base_factor)
            .saturating_mul(u128::from(bin_step))
            .saturating_mul(10_000_000_000u128);
        let prod = u128::from(vol_accum).saturating_mul(u128::from(bin_step));
        let var_fee = if var_fee_ctl > 0 && prod > 0 {
            let prod_sq = U512::from(prod).saturating_mul(U512::from(prod));
            let raw = prod_sq.saturating_mul(U512::from(var_fee_ctl));
            let q = crate::math::fixed::div_ceil_u512(raw, U512::from(100u64))
                .unwrap_or_else(|_| U512::from(LB_MAX_FEE_WAD));
            u512_to_u256(q).unwrap_or_else(|_| U256::from(LB_MAX_FEE_WAD))
        } else {
            U256::ZERO
        };
        let lb_sum = U256::from(base_fee).saturating_add(var_fee);
        let fallback_wad =
            U256::from(u128::from(fallback_fee_ppm).saturating_mul(1_000_000_000_000));
        lb_sum.max(fallback_wad).min(U256::from(LB_MAX_FEE_WAD))
    }

    #[test]
    fn lb_price_cache_and_u128_fee_match_reference_bit_for_bit() {
        for bin_step in [1u16, 10, 15, 25, 100, 1_000, 10_000] {
            let mut cache = LbPriceCache::new(bin_step).unwrap();
            for offset in [-100i32, -37, -15, -2, -1, 0, 1, 2, 15, 37, 100] {
                let id = LB_ID_OFFSET + offset;
                let expected = ref_lb_price_from_id_x128(id, bin_step);
                assert_eq!(
                    lb_price_from_id_x128(id, bin_step).unwrap(),
                    expected,
                    "lb_price_from_id_x128 mismatch for step={bin_step} offset={offset}"
                );
                assert_eq!(
                    cache.price_x128(id).unwrap(),
                    expected,
                    "LbPriceCache mismatch for step={bin_step} offset={offset}"
                );
            }
        }
        // Extreme u128 overflow case in lb_total_fee_wad must saturate to LB_MAX_FEE_WAD identically.
        assert_eq!(
            lb_total_fee_wad(5_000, 100, u32::MAX, u32::MAX, 0),
            ref_lb_total_fee_wad_u512(5_000, 100, u32::MAX, u32::MAX, 0)
        );
    }

    /// Uncached reference implementation (full linear scan on `modified_bins` + uncached Maverick
    /// tick square-root boundary math) proving 0-wei bit-exact parity.
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained uncached reference implementation mirroring bin-stepping math"
    )]
    fn ref_quote_discrete_bin_uncached(
        view: &DiscreteBinPoolView<'_>,
        overlay: Option<&DiscreteBinOverlayState>,
        direction: SwapDirection,
        amount_in: U256,
        fees: BinProtocolFees,
    ) -> Result<DiscreteBinQuote, ProtocolError> {
        let mut active_id = overlay.map_or(view.active_id, |o| o.active_id);
        let mut vol_accum = overlay.map_or(view.vol_accum, |o| o.vol_accum);
        let reference = overlay
            .and_then(|state| state.lb_volatility)
            .or(view.lb_volatility);
        let lb_volatility = reference.unwrap_or(LiquidityBookVolatility {
            id_reference: active_id,
            volatility_reference: vol_accum,
            max_volatility_accumulator: u32::MAX,
        });
        let mut modified_bins: SmallVec<[(i32, u128, u128); MAX_INLINE_TOUCHED_BINS]> =
            SmallVec::new();
        if let Some(ov) = overlay {
            modified_bins.extend_from_slice(&ov.modified_bins);
        }
        let native_maverick =
            view.flavor == BinFlavor::MaverickV1V2 && fees.maverick_v2_decimals.is_some();
        let (input_scale, output_scale) = maverick_scales(
            fees.maverick_v2_decimals.filter(|_| native_maverick),
            direction,
        )?;
        let walk_direction = if native_maverick {
            match direction {
                SwapDirection::ZeroForOne => SwapDirection::OneForZero,
                SwapDirection::OneForZero => SwapDirection::ZeroForOne,
            }
        } else {
            direction
        };
        let mut cur_idx: Option<usize> = match walk_direction {
            SwapDirection::ZeroForOne => view
                .bin_ids
                .partition_point(|&id| id <= active_id)
                .checked_sub(1),
            SwapDirection::OneForZero => {
                let pos = view.bin_ids.partition_point(|&id| id < active_id);
                (pos < view.bin_ids.len()).then_some(pos)
            }
        };
        let directional_lp_ppm = match direction {
            SwapDirection::ZeroForOne => view.fee_a_in_ppm,
            SwapDirection::OneForZero => view.fee_b_in_ppm,
        };
        let lb_fallback_ppm = if view.lb_volatility.is_some() {
            0
        } else {
            directional_lp_ppm
        };
        let mut amount_remaining = amount_in
            .checked_mul(input_scale)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let mut total_out = U256::ZERO;
        let mut total_fee = U256::ZERO;
        let mut crossed_bins: u16 = 0;

        while !amount_remaining.is_zero() {
            let idx = cur_idx.ok_or(ProtocolError::TickWindowExhausted {
                current_tick: active_id,
                boundary_tick: active_id,
            })?;
            let bin_id = view
                .bin_ids
                .get(idx)
                .copied()
                .ok_or(ProtocolError::InvalidParameters("bin index out of bounds"))?;
            if bin_id != active_id {
                let steps = if native_maverick {
                    u16::try_from(active_id.abs_diff(bin_id))
                        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
                } else {
                    1
                };
                crossed_bins += steps;
                active_id = bin_id;
            }
            let base_x = view
                .reserve_x
                .get(idx)
                .copied()
                .ok_or(ProtocolError::InvalidParameters("reserve_x out of bounds"))?;
            let base_y = view
                .reserve_y
                .get(idx)
                .copied()
                .ok_or(ProtocolError::InvalidParameters("reserve_y out of bounds"))?;
            let (rx, ry) = modified_bins
                .iter()
                .find(|&&(id, _, _)| id == bin_id)
                .map_or((base_x, base_y), |&(_, x, y)| (x, y));
            let avail_out_u128 = match direction {
                SwapDirection::ZeroForOne => ry,
                SwapDirection::OneForZero => rx,
            };
            if avail_out_u128 == 0 {
                cur_idx = advance_bin_idx(idx, view.bin_ids.len(), walk_direction);
                continue;
            }
            if view.flavor == BinFlavor::LiquidityBook {
                vol_accum = lb_volatility.at_bin(bin_id);
            }
            let fee_wad = match view.flavor {
                BinFlavor::LiquidityBook => lb_total_fee_wad(
                    view.base_factor,
                    view.bin_step,
                    view.var_fee_ctl,
                    vol_accum,
                    lb_fallback_ppm,
                ),
                BinFlavor::MaverickV1V2 => {
                    U256::from(directional_lp_ppm) * U256::from(1_000_000_000_000u64)
                }
                BinFlavor::PancakeInfinityBin => {
                    let ppm = composite_swap_fee_ppm(fees.protocol_fee_ppm, directional_lp_ppm)?;
                    U256::from(ppm) * U256::from(1_000_000_000_000u64)
                }
            };
            let curve = if native_maverick {
                let mut no_cache = None;
                BinCurve::maverick(
                    view.bin_step,
                    direction,
                    walk_direction,
                    (bin_id, rx, ry),
                    &mut no_cache,
                )?
            } else {
                BinCurve::ConstantSum(u256_to_u512(bin_price_x128(
                    view.flavor,
                    bin_id,
                    view.bin_step,
                )?))
            };
            let max_in_net_512 = curve.capacity(U512::from(avail_out_u128), direction)?;
            let fee_complement = WAD_U512.saturating_sub(u256_to_u512(fee_wad));
            let max_in_gross_512 =
                mul_div_u512(max_in_net_512, WAD_U512, fee_complement, Rounding::Up)?;
            let max_in_gross = u512_to_u256(max_in_gross_512)?;
            let upsert = |bins: &mut SmallVec<[(i32, u128, u128); MAX_INLINE_TOUCHED_BINS]>,
                          id: i32,
                          px: u128,
                          py: u128| {
                if let Some(slot) = bins.iter_mut().find(|(k, _, _)| *k == id) {
                    slot.1 = px;
                    slot.2 = py;
                } else {
                    bins.push((id, px, py));
                }
            };
            if amount_remaining >= max_in_gross {
                let max_in_net = u512_to_u256(max_in_net_512)?;
                let bin_fee = max_in_gross.saturating_sub(max_in_net);
                let add_in = fees.reserve_credit(view.flavor, max_in_gross, bin_fee, fee_wad)?;
                let (px, py) = match direction {
                    SwapDirection::ZeroForOne => (rx + add_in, 0),
                    SwapDirection::OneForZero => (0, ry + add_in),
                };
                upsert(&mut modified_bins, bin_id, px, py);
                amount_remaining -= max_in_gross;
                total_out += U256::from(avail_out_u128);
                total_fee += bin_fee;
                if !amount_remaining.is_zero() {
                    cur_idx = advance_bin_idx(idx, view.bin_ids.len(), walk_direction);
                }
            } else {
                let bin_fee = mul_wad_up(amount_remaining, fee_wad)?;
                let net_in = amount_remaining - bin_fee;
                let out_u256 = u512_to_u256(curve.output(u256_to_u512(net_in), direction)?)?
                    .min(U256::from(avail_out_u128));
                let add_in =
                    fees.reserve_credit(view.flavor, amount_remaining, bin_fee, fee_wad)?;
                let out_u128 = u128::try_from(out_u256)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
                let (px, py) = match direction {
                    SwapDirection::ZeroForOne => (rx + add_in, ry - out_u128),
                    SwapDirection::OneForZero => (rx - out_u128, ry + add_in),
                };
                upsert(&mut modified_bins, bin_id, px, py);
                total_out += out_u256;
                total_fee += bin_fee;
                amount_remaining = U256::ZERO;
            }
        }
        Ok(DiscreteBinQuote {
            amount_in,
            amount_out: total_out / output_scale,
            fee_paid: total_fee.div_ceil(input_scale),
            crossed_bins,
            estimated_gas: DISCRETE_BIN_BASE_GAS
                + u64::from(crossed_bins) * DISCRETE_BIN_PER_STEP_GAS,
            post_state: DiscreteBinOverlayState {
                active_id,
                vol_accum,
                lb_volatility: reference.map(|_| lb_volatility),
                time_of_last_update: None,
                modified_bins,
            },
        })
    }

    fn assert_capture_and_discard_match_ref(
        label: &str,
        view: &DiscreteBinPoolView<'_>,
        overlay: Option<&DiscreteBinOverlayState>,
        direction: SwapDirection,
        amount_in: U256,
        fees: BinProtocolFees,
    ) -> DiscreteBinQuote {
        let cap = quote_discrete_bin_with_fees(
            view,
            overlay,
            direction,
            amount_in,
            LiquidityBookTiming::default(),
            0,
            fees,
        )
        .unwrap();
        let expected =
            ref_quote_discrete_bin_uncached(view, overlay, direction, amount_in, fees).unwrap();
        assert_eq!(cap, expected, "{label}: Capture must match reference");
        let dis = quote_discrete_bin_with_fees_mode(
            view,
            overlay,
            direction,
            amount_in,
            LiquidityBookTiming::default(),
            0,
            fees,
            DiscreteBinPostState::Discard,
        )
        .unwrap();
        assert_eq!(
            dis.amount_out, cap.amount_out,
            "{label}: Discard amount_out"
        );
        assert_eq!(dis.fee_paid, cap.fee_paid, "{label}: Discard fee_paid");
        assert_eq!(
            dis.crossed_bins, cap.crossed_bins,
            "{label}: Discard crossed_bins"
        );
        assert_eq!(
            dis.post_state.active_id, cap.post_state.active_id,
            "{label}: Discard active_id"
        );
        assert!(
            dis.post_state.modified_bins.is_empty(),
            "{label}: Discard must not populate modified_bins"
        );
        cap
    }

    #[test]
    fn discrete_bin_prefix_scan_and_discard_match_reference_fresh_and_multi_swap() {
        let ids: Vec<i32> = (0..120usize)
            .map(|i| LB_ID_OFFSET - 60 + i32::try_from(i).unwrap())
            .collect();
        let rx: Vec<u128> = ids
            .iter()
            .map(|&id| {
                if id >= LB_ID_OFFSET {
                    10u128.pow(18)
                } else {
                    0
                }
            })
            .collect();
        let ry: Vec<u128> = ids
            .iter()
            .map(|&id| {
                if id <= LB_ID_OFFSET {
                    10u128.pow(18)
                } else {
                    0
                }
            })
            .collect();
        let view = DiscreteBinPoolView {
            flavor: BinFlavor::LiquidityBook,
            active_id: LB_ID_OFFSET,
            bin_step: 1,
            base_factor: 2_000,
            var_fee_ctl: 10_000,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 0,
            fee_b_in_ppm: 0,
            bin_ids: &ids,
            reserve_x: &rx,
            reserve_y: &ry,
        };
        let fees = BinProtocolFees::default();

        // Leg 1 (fresh) -> Leg 2 (reverse over all modified + new base bins) -> Leg 3 (re-cross).
        let q1 = assert_capture_and_discard_match_ref(
            "lb leg 1",
            &view,
            None,
            SwapDirection::ZeroForOne,
            U256::from(25_500_000_000_000_000_000u128),
            fees,
        );
        let q2 = assert_capture_and_discard_match_ref(
            "lb leg 2",
            &view,
            Some(&q1.post_state),
            SwapDirection::OneForZero,
            U256::from(45_700_000_000_000_000_000u128),
            fees,
        );
        let _q3 = assert_capture_and_discard_match_ref(
            "lb leg 3",
            &view,
            Some(&q2.post_state),
            SwapDirection::ZeroForOne,
            U256::from(30_100_000_000_000_000_000u128),
            fees,
        );

        // Duplicate bin IDs must fail closed rather than double-spending a bin.
        let dup_view = DiscreteBinPoolView {
            bin_ids: &[LB_ID_OFFSET - 1, LB_ID_OFFSET, LB_ID_OFFSET],
            reserve_x: &[0, 0, 0],
            reserve_y: &[1_000_000, 1_000_000, 1_000_000],
            ..view
        };
        assert!(
            quote_discrete_bin_with_fees(
                &dup_view,
                None,
                SwapDirection::ZeroForOne,
                U256::from(2_500_000u64),
                LiquidityBookTiming::default(),
                0,
                fees,
            )
            .is_err(),
            "duplicate bin_ids must fail closed"
        );
    }

    #[test]
    fn maverick_shared_boundary_tick_cache_matches_uncached_across_directions_gaps_and_overlays() {
        for &(bin_step, decimals) in &[(1u16, [18u8, 18]), (10, [18, 18]), (60, [6, 18])] {
            let ids: Vec<i32> = (-25..=25).collect();
            let rx: Vec<u128> = ids
                .iter()
                .map(|&t| {
                    if t <= 0 && t % 7 != 0 {
                        500_000_000_000_000_000
                    } else {
                        0
                    }
                })
                .collect();
            let ry: Vec<u128> = ids
                .iter()
                .map(|&t| {
                    if t >= 0 && t % 6 != 0 {
                        500_000_000_000_000_000
                    } else {
                        0
                    }
                })
                .collect();
            let view = DiscreteBinPoolView {
                flavor: BinFlavor::MaverickV1V2,
                active_id: 0,
                bin_step,
                base_factor: 0,
                var_fee_ctl: 0,
                vol_accum: 0,
                lb_volatility: None,
                fee_a_in_ppm: 1_500,
                fee_b_in_ppm: 2_000,
                bin_ids: &ids,
                reserve_x: &rx,
                reserve_y: &ry,
            };
            let fees = BinProtocolFees {
                protocol_share_bps: 500,
                maverick_v2_decimals: Some(decimals),
                ..BinProtocolFees::default()
            };
            let scale_a = U256::from(10u8).pow(U256::from(decimals[0]));
            let scale_b = U256::from(10u8).pow(U256::from(decimals[1]));

            let q_zfo = assert_capture_and_discard_match_ref(
                "maverick zfo",
                &view,
                None,
                SwapDirection::ZeroForOne,
                U256::from(6u64) * scale_a,
                fees,
            );
            assert!(
                q_zfo.crossed_bins >= 10,
                "must cross multiple contiguous + gapped ticks"
            );

            let q_ofz = assert_capture_and_discard_match_ref(
                "maverick ofz overlay",
                &view,
                Some(&q_zfo.post_state),
                SwapDirection::OneForZero,
                U256::from(10u64) * scale_b,
                fees,
            );
            assert!(
                q_ofz.crossed_bins >= 15,
                "must cross overlay + negative base ticks"
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

        #[test]
        fn mul_u128_shr128_matches_u256_shift(a in 0u128..u128::MAX, b in 0u128..u128::MAX) {
            let expected = u128::try_from((U256::from(a) * U256::from(b)) >> 128usize).unwrap();
            proptest::prop_assert_eq!(mul_u128_shr128(a, b), expected);
        }

        #[test]
        fn lb_total_fee_wad_u128_matches_u512_reference(
            base_factor in 0u16..=u16::MAX,
            bin_step in 1u16..=10_000u16,
            var_fee_ctl in 0u32..=u32::MAX,
            vol_accum in 0u32..=u32::MAX,
            fallback_fee_ppm in 0u32..=1_000_000u32,
        ) {
            proptest::prop_assert_eq!(
                lb_total_fee_wad(base_factor, bin_step, var_fee_ctl, vol_accum, fallback_fee_ppm),
                ref_lb_total_fee_wad_u512(
                    base_factor,
                    bin_step,
                    var_fee_ctl,
                    vol_accum,
                    fallback_fee_ppm
                )
            );
        }
    }
}
