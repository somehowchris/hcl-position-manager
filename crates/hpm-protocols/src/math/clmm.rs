//! Exact Q64.96 concentrated-liquidity (CLMM) tick-walk swap math for Uniswap v3, Aerodrome
//! Slipstream, Velodrome Slipstream, and hookless/allowlisted Uniswap v4 pools.
//!
//! Enforces:
//! - Exact `TickMath` (`get_sqrt_ratio_at_tick` / `get_tick_at_sqrt_ratio`) with zero floats
//! - Exact `SwapMath` directional rounding (`amount_in` UP, `amount_out` DOWN)
//! - Signed `liquidity_net` updates across initialized tick boundaries
//! - Strict hydrated tick-window capacity guard (`ProtocolError::TickWindowExhausted`) so
//!   unhydrated liquidity is NEVER extrapolated!

use alloy_primitives::U256;
use hpm_kernel::{KernelMathError, Rounding};

use crate::error::ProtocolError;
use crate::math::fixed::{PPM_DENOM, Q96, mul_div, mul_div_down, mul_div_up};

/// Minimum valid CLMM tick (`-887_272`).
pub const MIN_TICK: i32 = -887_272;
/// Maximum valid CLMM tick (`887_272`).
pub const MAX_TICK: i32 = 887_272;
/// Minimum valid `sqrtPriceX96` (`get_sqrt_ratio_at_tick(MIN_TICK)`).
pub const MIN_SQRT_RATIO: U256 = U256::from_limbs([4_295_128_739u64, 0, 0, 0]);
/// Maximum valid `sqrtPriceX96` (`get_sqrt_ratio_at_tick(MAX_TICK)` = `1461446703485210103287273052203988822378723970342`).
pub const MAX_SQRT_RATIO: U256 = U256::from_limbs([
    0x5d95_1d52_6398_8d26_u64,
    0xefd1_fc6a_5064_8849_u64,
    0x0000_0000_fffd_8963_u64,
    0,
]);

/// Base gas overhead for a CLMM single-tick swap.
pub const CLMM_BASE_SWAP_GAS: u64 = 115_000;
/// Incremental gas per crossed initialized tick.
pub const CLMM_PER_TICK_GAS: u64 = 32_000;

/// Explicit swap direction across a 2-token pool (zero `bool` function parameters!).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-direction swap orientation enum avoiding boolean parameters"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SwapDirection {
    /// Selling `token0` for `token1` (CLMM price decreases: `sqrtPriceX96` moves down).
    ZeroForOne,
    /// Selling `token1` for `token0` (CLMM price increases: `sqrtPriceX96` moves up).
    OneForZero,
}

/// Borrowed CLMM pool state input for zero-allocation tick-walk quoting.
#[derive(Clone, Copy, Debug)]
pub struct ClmmPoolView<'a> {
    /// Current `sqrtPriceX96` (`uint160` in `U256`).
    pub sqrt_price_x96: U256,
    /// Current active tick index.
    pub tick: i32,
    /// Current active in-range liquidity `L`.
    pub liquidity: u128,
    /// Swap fee in parts per million (`500`, `3_000`, `10_000`, etc.).
    pub fee_ppm: u32,
    /// Pool tick spacing.
    pub tick_spacing: i32,
    /// Sorted ascending hydrated initialized ticks.
    pub ticks: &'a [i32],
    /// Signed `liquidity_net` aligned 1:1 with `ticks`.
    pub liquidity_net: &'a [i128],
}

/// Mutable post-swap CLMM header state produced by [`quote_clmm_exact_in`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClmmPostState {
    /// Updated `sqrtPriceX96`.
    pub sqrt_price_x96: U256,
    /// Updated active tick.
    pub tick: i32,
    /// Updated active in-range liquidity.
    pub liquidity: u128,
}

/// Output of an exact-input CLMM tick-walk swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClmmSwapQuote {
    /// Exact input amount consumed.
    pub amount_in: U256,
    /// Exact output amount produced (strictly rounded down).
    pub amount_out: U256,
    /// Total swap fee paid in input-token units.
    pub fee_paid: U256,
    /// Number of initialized tick boundaries crossed.
    pub crossed_ticks: u16,
    /// Estimated execution gas (`CLMM_BASE_SWAP_GAS + crossed_ticks * CLMM_PER_TICK_GAS`).
    pub estimated_gas: u64,
    /// Updated pool state after executing this swap.
    pub post_state: ClmmPostState,
}

/// Exact Uniswap v3 / Slipstream `TickMath.getSqrtRatioAtTick(tick)`.
///
/// Computes `floor(sqrt(1.0001^tick) * 2^96)` using exact 128-bit binary exponentiation constants
/// with zero `as` casts and zero floating point.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `tick < MIN_TICK || tick > MAX_TICK`.
pub fn get_sqrt_ratio_at_tick(tick: i32) -> Result<U256, ProtocolError> {
    const FACTORS: [(u32, u128); 19] = [
        (0x2, 0xfff9_7272_373d_4132_59a4_6990_580e_213a),
        (0x4, 0xfff2_e50f_5f65_6932_ef12_357c_f3c7_fdcc),
        (0x8, 0xffe5_caca_7e10_e4e6_1c36_24ea_a094_1cd0),
        (0x10, 0xffcb_9843_d60f_6159_c9db_5883_5c92_6644),
        (0x20, 0xff97_3b41_fa98_c081_472e_6896_dfb2_54c0),
        (0x40, 0xff2e_a164_66c9_6a38_43ec_78b3_26b5_2861),
        (0x80, 0xfe5d_ee04_6a99_a2a8_11c4_61f1_969c_3053),
        (0x100, 0xfcbe_86c7_900a_88ae_dcff_c83b_479a_a3a4),
        (0x200, 0xf987_a725_3ac4_1317_6f2b_074c_f781_5e54),
        (0x400, 0xf339_2b08_22b7_0005_940c_7a39_8e4b_70f3),
        (0x800, 0xe715_9475_a2c2_9b74_43b2_9c7f_a6e8_89d9),
        (0x1000, 0xd097_f3bd_fd20_22b8_845a_d8f7_92aa_5825),
        (0x2000, 0xa9f7_4646_2d87_0fdf_8a65_dc1f_90e0_61e5),
        (0x4000, 0x70d8_69a1_56d2_a1b8_90bb_3df6_2baf_32f7),
        (0x8000, 0x31be_135f_97d0_8fd9_8123_1505_542f_cfa6),
        (0x1_0000, 0x09aa_508b_5b7a_84e1_c677_de54_f3e9_9bc9),
        (0x2_0000, 0x005d_6af8_dedb_8119_6699_c329_225e_e604),
        (0x4_0000, 0x0000_2216_e584_f5fa_1ea9_2604_1bed_fe98),
        (0x8_0000, 0x0000_0000_048a_1703_91f7_dc42_444e_8fa2),
    ];

    if !(MIN_TICK..=MAX_TICK).contains(&tick) {
        return Err(ProtocolError::InvalidParameters(
            "CLMM tick outside [MIN_TICK, MAX_TICK]",
        ));
    }
    let abs_tick = tick.unsigned_abs();

    let mut ratio: U256 = if (abs_tick & 0x1) != 0 {
        U256::from(0xfffc_b933_bd6f_ad37_aa2d_162d_1a59_4001_u128)
    } else {
        U256::from(1u64) << 128
    };

    for (bit, factor) in FACTORS {
        if (abs_tick & bit) != 0 {
            ratio = (ratio.wrapping_mul(U256::from(factor))) >> 128;
        }
    }

    if tick > 0 {
        ratio = U256::MAX
            .checked_div(ratio)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
    }

    // Convert Q128.128 -> Q64.96 rounding UP if any of the low 32 bits are non-zero.
    let low_mask = U256::from(u32::MAX);
    let has_rem = !(ratio & low_mask).is_zero();
    let shifted: U256 = ratio >> 32usize;
    if has_rem {
        shifted
            .checked_add(U256::from(1u64))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    } else {
        Ok(shifted)
    }
}

/// Exact inverse of [`get_sqrt_ratio_at_tick`]: returns the unique `tick` in `[MIN_TICK, MAX_TICK]`
/// satisfying `get_sqrt_ratio_at_tick(tick) <= sqrt_price_x96 < get_sqrt_ratio_at_tick(tick + 1)`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `sqrt_price_x96` is outside
/// `[MIN_SQRT_RATIO, MAX_SQRT_RATIO]`.
pub fn get_tick_at_sqrt_ratio(sqrt_price_x96: U256) -> Result<i32, ProtocolError> {
    if sqrt_price_x96 < MIN_SQRT_RATIO || sqrt_price_x96 > MAX_SQRT_RATIO {
        return Err(ProtocolError::InvalidParameters(
            "sqrtPriceX96 outside [MIN_SQRT_RATIO, MAX_SQRT_RATIO]",
        ));
    }
    if sqrt_price_x96 == MAX_SQRT_RATIO {
        return Ok(MAX_TICK);
    }

    let mut lo: i32 = MIN_TICK;
    let mut hi: i32 = MAX_TICK;
    while lo < hi {
        // Upper midpoint avoiding overflow: lo + (hi - lo + 1) / 2.
        let diff = hi.saturating_sub(lo);
        let mid = lo.saturating_add(diff.saturating_add(1) / 2);
        let mid_ratio = get_sqrt_ratio_at_tick(mid)?;
        if mid_ratio <= sqrt_price_x96 {
            lo = mid;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    Ok(lo)
}

/// Exact Uniswap v3 `SqrtPriceMath.getAmount0Delta(sqrtA, sqrtB, liquidity, rounding)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
pub fn get_amount0_delta(
    sqrt_ratio_a: U256,
    sqrt_ratio_b: U256,
    liquidity: u128,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    let (low, high) = if sqrt_ratio_a <= sqrt_ratio_b {
        (sqrt_ratio_a, sqrt_ratio_b)
    } else {
        (sqrt_ratio_b, sqrt_ratio_a)
    };
    if low.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    if liquidity == 0 || low == high {
        return Ok(U256::ZERO);
    }
    let numerator1 = U256::from(liquidity) << 96;
    let numerator2 = high
        .checked_sub(low)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let step1 = mul_div(numerator1, numerator2, high, rounding)?;
    match rounding {
        Rounding::Down => step1
            .checked_div(low)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero)),
        Rounding::Up => div_ceil(step1, low),
    }
}

/// Exact Uniswap v3 `SqrtPriceMath.getAmount1Delta(sqrtA, sqrtB, liquidity, rounding)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
pub fn get_amount1_delta(
    sqrt_ratio_a: U256,
    sqrt_ratio_b: U256,
    liquidity: u128,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    let (low, high) = if sqrt_ratio_a <= sqrt_ratio_b {
        (sqrt_ratio_a, sqrt_ratio_b)
    } else {
        (sqrt_ratio_b, sqrt_ratio_a)
    };
    if liquidity == 0 || low == high {
        return Ok(U256::ZERO);
    }
    let diff = high
        .checked_sub(low)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    mul_div(U256::from(liquidity), diff, Q96, rounding)
}

/// Computes next `sqrtPriceX96` when adding `amount_in` of `token0` (`ZeroForOne`), rounding UP
/// (conservative price drop so trader receives fewer `token1`).
fn get_next_sqrt_price_from_amount0_rounding_up(
    sqrt_px96: U256,
    liquidity: u128,
    amount_in: U256,
) -> Result<U256, ProtocolError> {
    if amount_in.is_zero() {
        return Ok(sqrt_px96);
    }
    let numerator1: U256 = U256::from(liquidity) << 96usize;
    if let Some(product) = amount_in.checked_mul(sqrt_px96)
        && let Some(denominator) = numerator1.checked_add(product)
        && denominator >= numerator1
    {
        return mul_div_up(numerator1, sqrt_px96, denominator);
    }
    let div_term = numerator1
        .checked_div(sqrt_px96)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
    let denom = div_term
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    div_ceil(numerator1, denom)
}

/// Computes next `sqrtPriceX96` when adding `amount_in` of `token1` (`OneForZero`), rounding DOWN
/// (conservative price rise so trader receives fewer `token0`).
fn get_next_sqrt_price_from_amount1_rounding_down(
    sqrt_px96: U256,
    liquidity: u128,
    amount_in: U256,
) -> Result<U256, ProtocolError> {
    if amount_in.is_zero() {
        return Ok(sqrt_px96);
    }
    let quotient = mul_div_down(amount_in, Q96, U256::from(liquidity))?;
    sqrt_px96
        .checked_add(quotient)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
}

struct StepOutcome {
    sqrt_next: U256,
    amount_in: U256,
    amount_out: U256,
    fee_amount: U256,
}

/// Exact single-segment `SwapMath.computeSwapStep` for exact-input swaps.
fn compute_swap_step_exact_in(
    sqrt_current: U256,
    sqrt_target: U256,
    liquidity: u128,
    amount_remaining: U256,
    fee_ppm: u32,
    direction: SwapDirection,
) -> Result<StepOutcome, ProtocolError> {
    let fee_complement = U256::from(1_000_000u32.saturating_sub(fee_ppm));
    let amount_remaining_less_fee = mul_div_down(amount_remaining, fee_complement, PPM_DENOM)?;

    let max_amount_in = match direction {
        SwapDirection::ZeroForOne => {
            get_amount0_delta(sqrt_target, sqrt_current, liquidity, Rounding::Up)?
        }
        SwapDirection::OneForZero => {
            get_amount1_delta(sqrt_current, sqrt_target, liquidity, Rounding::Up)?
        }
    };

    let (sqrt_next, reached_target) = if amount_remaining_less_fee >= max_amount_in {
        (sqrt_target, true)
    } else {
        let next = match direction {
            SwapDirection::ZeroForOne => get_next_sqrt_price_from_amount0_rounding_up(
                sqrt_current,
                liquidity,
                amount_remaining_less_fee,
            )?,
            SwapDirection::OneForZero => get_next_sqrt_price_from_amount1_rounding_down(
                sqrt_current,
                liquidity,
                amount_remaining_less_fee,
            )?,
        };
        // Clamp defensively against overshooting target due to 1-wei rounding.
        let clamped = match direction {
            SwapDirection::ZeroForOne => next.max(sqrt_target).min(sqrt_current),
            SwapDirection::OneForZero => next.min(sqrt_target).max(sqrt_current),
        };
        (clamped, clamped == sqrt_target)
    };

    let (amount_in, amount_out) = match direction {
        SwapDirection::ZeroForOne => {
            let amt_in = if reached_target {
                max_amount_in
            } else {
                get_amount0_delta(sqrt_next, sqrt_current, liquidity, Rounding::Up)?
            };
            let amt_out = get_amount1_delta(sqrt_next, sqrt_current, liquidity, Rounding::Down)?;
            (amt_in, amt_out)
        }
        SwapDirection::OneForZero => {
            let amt_in = if reached_target {
                max_amount_in
            } else {
                get_amount1_delta(sqrt_current, sqrt_next, liquidity, Rounding::Up)?
            };
            let amt_out = get_amount0_delta(sqrt_current, sqrt_next, liquidity, Rounding::Down)?;
            (amt_in, amt_out)
        }
    };

    let fee_amount = if reached_target {
        mul_div_up(amount_in, U256::from(fee_ppm), fee_complement)?
    } else {
        amount_remaining.saturating_sub(amount_in)
    };

    Ok(StepOutcome {
        sqrt_next,
        amount_in,
        amount_out,
        fee_amount,
    })
}

/// Computes the next Uniswap v3 tick-bitmap word boundary tick from `current_tick`.
///
/// Matches `TickBitmap.nextInitializedTickWithinOneWord` and `UniswapV3Pool.sol:588-605` clamping
/// to `[MIN_TICK, MAX_TICK]`.
#[must_use]
pub fn next_word_boundary_tick(
    current_tick: i32,
    tick_spacing: i32,
    direction: SwapDirection,
) -> i32 {
    if tick_spacing <= 0 {
        return current_tick.clamp(MIN_TICK, MAX_TICK);
    }
    let compressed = current_tick.div_euclid(tick_spacing);
    let boundary_compressed: i64 = match direction {
        SwapDirection::ZeroForOne => {
            // Same 256-bit bitmap word: lower edge is `(compressed >> 8) * 256`.
            let word_pos = i64::from(compressed >> 8);
            word_pos.saturating_mul(256)
        }
        SwapDirection::OneForZero => {
            // Search starts at `compressed + 1`: upper edge of its word is `((c + 1) >> 8) * 256 + 255`.
            let next_comp = i64::from(compressed).saturating_add(1);
            let word_pos = next_comp >> 8;
            word_pos.saturating_mul(256).saturating_add(255)
        }
    };
    let raw_tick = boundary_compressed.saturating_mul(i64::from(tick_spacing));
    let clamped = raw_tick.clamp(i64::from(MIN_TICK), i64::from(MAX_TICK));
    i32::try_from(clamped).unwrap_or(if raw_tick < 0 { MIN_TICK } else { MAX_TICK })
}

/// Quotes an exact-input swap across a CLMM pool's hydrated initialized-tick window.
///
/// Strictly enforces:
/// - On-chain `UniswapV3Pool.sol:588-619` tick-bitmap word-boundary stepping (rounding input,
///   output, and fee separately at intermediate empty word boundaries while mutating `liquidity`
///   and `crossed_ticks` ONLY on initialized ticks).
/// - The hydrated tick-window capacity guard: if `amount_in` would push the price beyond the
///   lowest (for `ZeroForOne`) or highest (for `OneForZero`) hydrated tick in `pool.ticks`,
///   returns [`ProtocolError::TickWindowExhausted`] instead of extrapolating unhydrated liquidity.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::TickWindowExhausted`], [`ProtocolError::InsufficientLiquidity`], or
/// [`ProtocolError::Math`].
#[expect(
    clippy::too_many_lines,
    reason = "single-loop UniswapV3Pool.sol word-boundary + initialized-tick swap state machine"
)]
pub fn quote_clmm_exact_in(
    pool: &ClmmPoolView<'_>,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ClmmSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if pool.fee_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "CLMM fee_ppm must be < 1_000_000",
        ));
    }
    if pool.tick_spacing <= 0 {
        return Err(ProtocolError::InvalidParameters(
            "CLMM tick_spacing must be > 0",
        ));
    }
    if pool.ticks.len() != pool.liquidity_net.len() {
        return Err(ProtocolError::InvalidParameters(
            "CLMM tick page slice lengths disagree",
        ));
    }
    if pool.sqrt_price_x96 < MIN_SQRT_RATIO || pool.sqrt_price_x96 > MAX_SQRT_RATIO {
        return Err(ProtocolError::InvalidParameters(
            "CLMM sqrtPriceX96 out of range",
        ));
    }
    if pool.ticks.is_empty() {
        return Err(ProtocolError::TickWindowExhausted {
            current_tick: pool.tick,
            boundary_tick: pool.tick,
        });
    }

    let mut sqrt_price = pool.sqrt_price_x96;
    let mut current_tick = pool.tick;
    let mut liquidity = pool.liquidity;
    let mut amount_remaining = amount_in;
    let mut total_out = U256::ZERO;
    let mut total_fee = U256::ZERO;
    let mut crossed_ticks: u16 = 0;

    // Locate starting hydrated initialized-tick index in the direction of movement.
    let mut next_idx: Option<usize> = match direction {
        SwapDirection::ZeroForOne => {
            // Largest index with ticks[idx] <= current_tick.
            let pos = pool.ticks.partition_point(|&t| t <= current_tick);
            pos.checked_sub(1)
        }
        SwapDirection::OneForZero => {
            // Smallest index with ticks[idx] > current_tick.
            let pos = pool.ticks.partition_point(|&t| t <= current_tick);
            if pos < pool.ticks.len() {
                Some(pos)
            } else {
                None
            }
        }
    };

    while !amount_remaining.is_zero() {
        let Some(idx) = next_idx else {
            let boundary = match direction {
                SwapDirection::ZeroForOne => pool.ticks.first().copied().unwrap_or(current_tick),
                SwapDirection::OneForZero => pool.ticks.last().copied().unwrap_or(current_tick),
            };
            return Err(ProtocolError::TickWindowExhausted {
                current_tick,
                boundary_tick: boundary,
            });
        };

        let next_init_tick = pool
            .ticks
            .get(idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("tick index out of bounds"))?;
        if !(MIN_TICK..=MAX_TICK).contains(&next_init_tick) {
            return Err(ProtocolError::InvalidParameters(
                "CLMM initialized tick out of [MIN_TICK, MAX_TICK]",
            ));
        }

        // Match `UniswapV3Pool.sol:588-619`: step to the intermediate tick-bitmap word boundary
        // when the next initialized tick lies in a farther word, rounding input/output/fee at
        // each word boundary while mutating liquidity ONLY when `initialized == true`.
        let word_boundary = next_word_boundary_tick(current_tick, pool.tick_spacing, direction);
        let (target_tick, initialized) = match direction {
            SwapDirection::ZeroForOne => {
                if next_init_tick >= word_boundary {
                    (next_init_tick, true)
                } else {
                    (word_boundary, false)
                }
            }
            SwapDirection::OneForZero => {
                if next_init_tick <= word_boundary {
                    (next_init_tick, true)
                } else {
                    (word_boundary, false)
                }
            }
        };

        let sqrt_target = get_sqrt_ratio_at_tick(target_tick)?;

        let sqrt_start = sqrt_price;
        if liquidity > 0 {
            let step = compute_swap_step_exact_in(
                sqrt_price,
                sqrt_target,
                liquidity,
                amount_remaining,
                pool.fee_ppm,
                direction,
            )?;
            let consumed = step
                .amount_in
                .checked_add(step.fee_amount)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            amount_remaining = amount_remaining.saturating_sub(consumed);
            total_out = total_out
                .checked_add(step.amount_out)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            total_fee = total_fee
                .checked_add(step.fee_amount)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            sqrt_price = step.sqrt_next;
        } else {
            // Zero-liquidity gap between ticks: jump to target tick / word boundary.
            sqrt_price = sqrt_target;
        }

        if sqrt_price == sqrt_target {
            // Per UniswapV3Pool.sol, whenever sqrtPriceX96 == sqrtPriceNextX96:
            // cross ONLY if `initialized == true` (updating liquidity, crossed_ticks, next_idx),
            // and ALWAYS advance `current_tick` (`target_tick - 1` on ZeroForOne, `target_tick` on
            // OneForZero) even if `amount_remaining == 0`.
            if initialized {
                let liq_net = pool.liquidity_net.get(idx).copied().ok_or(
                    ProtocolError::InvalidParameters("liquidity_net index out of bounds"),
                )?;
                let signed_delta = match direction {
                    SwapDirection::ZeroForOne => liq_net
                        .checked_neg()
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                    SwapDirection::OneForZero => liq_net,
                };
                liquidity = apply_liquidity_delta(liquidity, signed_delta)?;
                crossed_ticks = crossed_ticks
                    .checked_add(1)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                next_idx = match direction {
                    SwapDirection::ZeroForOne => idx.checked_sub(1),
                    SwapDirection::OneForZero => {
                        let next = idx.saturating_add(1);
                        if next < pool.ticks.len() {
                            Some(next)
                        } else {
                            None
                        }
                    }
                };
            }
            current_tick = match direction {
                SwapDirection::ZeroForOne => target_tick.saturating_sub(1),
                SwapDirection::OneForZero => target_tick,
            };
            if amount_remaining.is_zero() {
                break;
            }
        } else {
            if sqrt_price != sqrt_start {
                current_tick = get_tick_at_sqrt_ratio(sqrt_price)?;
            }
            break;
        }
    }

    let estimated_gas = CLMM_BASE_SWAP_GAS
        .saturating_add(u64::from(crossed_ticks).saturating_mul(CLMM_PER_TICK_GAS));

    Ok(ClmmSwapQuote {
        amount_in,
        amount_out: total_out,
        fee_paid: total_fee,
        crossed_ticks,
        estimated_gas,
        post_state: ClmmPostState {
            sqrt_price_x96: sqrt_price,
            tick: current_tick,
            liquidity,
        },
    })
}

/// Computes the exact maximum input amount executable within `pool`'s hydrated initialized-tick
/// window without crossing beyond the boundary ticks (`SPEC-06 §5.2` Stage-2 capacity bound).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] or [`ProtocolError::Math`] on invalid state.
pub fn max_hydrated_input_clmm(
    pool: &ClmmPoolView<'_>,
    direction: SwapDirection,
) -> Result<U256, ProtocolError> {
    if pool.ticks.is_empty() || pool.fee_ppm >= 1_000_000 {
        return Ok(U256::ZERO);
    }
    let fee_complement = U256::from(1_000_000u32.saturating_sub(pool.fee_ppm));
    let mut sqrt_price = pool.sqrt_price_x96;
    let mut liquidity = pool.liquidity;
    let mut total_max_in = U256::ZERO;

    let mut next_idx: Option<usize> = match direction {
        SwapDirection::ZeroForOne => {
            let pos = pool.ticks.partition_point(|&t| t <= pool.tick);
            pos.checked_sub(1)
        }
        SwapDirection::OneForZero => {
            let pos = pool.ticks.partition_point(|&t| t <= pool.tick);
            if pos < pool.ticks.len() {
                Some(pos)
            } else {
                None
            }
        }
    };

    while let Some(idx) = next_idx {
        let target_tick = pool
            .ticks
            .get(idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("tick index out of bounds"))?;
        let liq_net =
            pool.liquidity_net
                .get(idx)
                .copied()
                .ok_or(ProtocolError::InvalidParameters(
                    "liquidity_net index out of bounds",
                ))?;
        let sqrt_target = get_sqrt_ratio_at_tick(target_tick)?;
        if liquidity > 0 {
            let net_in = match direction {
                SwapDirection::ZeroForOne => {
                    get_amount0_delta(sqrt_target, sqrt_price, liquidity, Rounding::Up)?
                }
                SwapDirection::OneForZero => {
                    get_amount1_delta(sqrt_price, sqrt_target, liquidity, Rounding::Up)?
                }
            };
            let gross_in = mul_div_down(net_in, PPM_DENOM, fee_complement)?;
            total_max_in = total_max_in.saturating_add(gross_in);
        }
        sqrt_price = sqrt_target;

        // Only advance across this tick if another hydrated tick exists beyond it.
        next_idx = match direction {
            SwapDirection::ZeroForOne => idx.checked_sub(1),
            SwapDirection::OneForZero => {
                let next = idx.saturating_add(1);
                if next < pool.ticks.len() {
                    Some(next)
                } else {
                    None
                }
            }
        };
        if next_idx.is_some() {
            let signed_delta = match direction {
                SwapDirection::ZeroForOne => liq_net
                    .checked_neg()
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                SwapDirection::OneForZero => liq_net,
            };
            liquidity = apply_liquidity_delta(liquidity, signed_delta)?;
        }
    }

    Ok(total_max_in)
}

fn apply_liquidity_delta(liquidity: u128, delta: i128) -> Result<u128, ProtocolError> {
    if delta >= 0 {
        let add =
            u128::try_from(delta).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        liquidity
            .checked_add(add)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    } else {
        let sub = delta.unsigned_abs();
        liquidity
            .checked_sub(sub)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))
    }
}

fn div_ceil(a: U256, b: U256) -> Result<U256, ProtocolError> {
    if b.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    let q = a
        .checked_div(b)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
    let r = a
        .checked_rem(b)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
    if r.is_zero() {
        Ok(q)
    } else {
        q.checked_add(U256::from(1u64))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U256;
    use hpm_pool_state::ClmmSoA;
    use proptest::prelude::{
        Just, ProptestConfig, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{ClmmPoolView, SwapDirection, get_sqrt_ratio_at_tick, quote_clmm_exact_in};

    const LIQUIDITY: u128 = 1_000_000_000_000_000_000;
    const TICKS: [i32; 4] = [-200, -100, 100, 200];
    const LIQUIDITY_NET: [i128; 4] = [
        500_000_000_000_000_000,
        500_000_000_000_000_000,
        -500_000_000_000_000_000,
        -500_000_000_000_000_000,
    ];

    fn view(fee_ppm: u32) -> ClmmPoolView<'static> {
        ClmmPoolView {
            sqrt_price_x96: get_sqrt_ratio_at_tick(0).unwrap(),
            tick: 0,
            liquidity: LIQUIDITY,
            fee_ppm,
            tick_spacing: 10,
            ticks: &TICKS,
            liquidity_net: &LIQUIDITY_NET,
        }
    }

    /// Input that walks the pool from tick 0 past its last initialized tick at zero fee is about
    /// `7.53e15` either way (`5.01e15` to the first tick, `2.52e15` more to the second), so every
    /// input below this bound fills, and an input above `5.02e15` crosses a tick at a low fee.
    const FILLABLE_INPUT: u128 = 7_500_000_000_000_000;

    /// The cap a capped row's replay fee resolves to quotes below the row's pinned fee. This is
    /// the fee arithmetic only; which fee the router's replay reads is `math::mod`'s.
    #[test]
    fn a_capped_fee_quotes_below_the_pinned_fee() {
        let table = ClmmSoA {
            fee_ppm: vec![500],
            fee_cap_ppm: vec![10_000],
            ..ClmmSoA::default()
        };
        let amount_in = U256::from(10u64).pow(U256::from(15u64));
        let replay_fee = table.replay_fee_ppm(0).unwrap();
        assert_eq!(replay_fee, 10_000);
        let capped =
            quote_clmm_exact_in(&view(replay_fee), SwapDirection::ZeroForOne, amount_in).unwrap();
        let pinned = quote_clmm_exact_in(&view(500), SwapDirection::ZeroForOne, amount_in).unwrap();
        assert!(
            capped.amount_out < pinned.amount_out,
            "the cap's floor sits below the pinned fee's: {} vs {}",
            capped.amount_out,
            pinned.amount_out
        );
        assert!(capped.fee_paid > pinned.fee_paid);
    }

    #[test]
    fn a_higher_fee_never_outputs_more_across_a_tick() {
        let amount_in = U256::from(6_000_000_000_000_000_u128);
        for side in [SwapDirection::ZeroForOne, SwapDirection::OneForZero] {
            let lo = quote_clmm_exact_in(&view(500), side, amount_in).unwrap();
            let hi = quote_clmm_exact_in(&view(10_000), side, amount_in).unwrap();
            assert!(
                lo.crossed_ticks >= 1 && hi.crossed_ticks >= 1,
                "{side:?}: both quotes walk the tick list ({} and {} crossings)",
                lo.crossed_ticks,
                hi.crossed_ticks
            );
            assert!(hi.amount_out < lo.amount_out, "{side:?}");
            let largest = U256::from(FILLABLE_INPUT - 1);
            assert!(
                quote_clmm_exact_in(&view(0), side, largest).is_ok_and(|q| q.crossed_ticks >= 1),
                "{side:?}: the proptest's largest input fills at zero fee"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Floors replayed at a pool's fee cap hold under any lower fee: a CLMM exact-input swap
        /// never yields more output at a higher fee, inside one tick or across the tick list.
        #[test]
        fn clmm_output_never_rises_with_the_fee(
            fee_a in 0u32..1_000_000,
            fee_b in 0u32..1_000_000,
            amount_in in 1u128..FILLABLE_INPUT,
            side in prop_oneof![Just(SwapDirection::ZeroForOne), Just(SwapDirection::OneForZero)],
        ) {
            let (fee_lo, fee_hi) = (fee_a.min(fee_b), fee_a.max(fee_b));
            let amount_in = U256::from(amount_in);
            match (
                quote_clmm_exact_in(&view(fee_lo), side, amount_in),
                quote_clmm_exact_in(&view(fee_hi), side, amount_in),
            ) {
                (Ok(lo), Ok(hi)) => {
                    prop_assert!(hi.amount_out <= lo.amount_out, "fee {fee_hi} out {} > fee {fee_lo} out {}", hi.amount_out, lo.amount_out);
                    prop_assert_eq!(hi.amount_in, lo.amount_in);
                }
                (lo, hi) => prop_assert!(false, "every fillable input quotes at both fees: {lo:?} vs {hi:?}"),
            }
        }
    }
}
