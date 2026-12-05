//! Exact `U256`/`U512` proactive / oracle-guided market maker (PMM) swap math:
//! - DODO v2 DVM / DPP / DSP (`R` state machine `ONE` / `ABOVE_ONE` / `BELOW_ONE`, guide price `i`,
//!   slippage curvature `k`, equilibrium targets `B0`/`Q0`, `lp_fee` + `mt_fee`)
//! - `WOOFi` v2 sPMM (`oracle_price`, `spread`, `coeff`, strict `max_gamma` cap).
//!
//! Uses integer arithmetic and follows each protocol's rounding rules.

use alloy_primitives::{U256, U512};
use hpm_kernel::{KernelMathError, Rounding};
use hpm_pool_state::PmmFlavor;

use crate::error::ProtocolError;
use crate::math::clmm::SwapDirection;
use crate::math::fixed::{
    I512, WAD, WAD_U512, div_ceil_u512, div_wad_down, isqrt_u512_ceil, mul_div_u512, mul_wad_down,
    mul_wad_up, u256_to_u512, u512_to_u256,
};

/// Estimated gas for a DODO v2 proxy / pool swap leg.
pub const DODO_PMM_SWAP_GAS: u64 = 145_000;
/// Estimated gas for a `WOOFi` v2 sPMM swap leg.
pub const WOOFI_SPMM_SWAP_GAS: u64 = 120_000;

/// DODO PMM inventory equilibrium state `R == ONE` (`B == B0`, `Q == Q0`).
pub const DODO_R_ONE: u8 = 0;
/// DODO PMM inventory state `R == ABOVE_ONE` (`B < B0`, `Q > Q0`).
pub const DODO_R_ABOVE_ONE: u8 = 1;
/// DODO PMM inventory state `R == BELOW_ONE` (`B > B0`, `Q < Q0`).
pub const DODO_R_BELOW_ONE: u8 = 2;

/// Borrowed proactive PMM pool state matching `hpm_pool_state::ProactivePmmSoA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProactivePmmView {
    /// PMM protocol flavor (`Dodo` vs. `WooFiSpmm`).
    pub flavor: PmmFlavor,
    /// Current base / token0 reserve (`B`).
    pub reserve0: U256,
    /// Current quote / token1 reserve (`Q`).
    pub reserve1: U256,
    /// DODO guide price in WAD or raw Wooracle price scaled by `woofi.oracle_decimals`.
    pub guide_price_e18: U256,
    /// DODO slippage curvature `k` (`0..=1e18`).
    pub k_e18: U256,
    /// DODO target base reserve `B0`.
    pub b0: U256,
    /// DODO target quote reserve `Q0`.
    pub q0: U256,
    /// DODO inventory state `R` (`0 = ONE`, `1 = ABOVE_ONE`, `2 = BELOW_ONE`).
    pub r_state: u8,
    /// LP swap fee rate (`1e18` WAD).
    pub lp_fee_e18: u64,
    /// Maintainer / protocol fee rate (`1e18` WAD).
    pub mt_fee_e18: u64,
    /// `WOOFi` sPMM oracle spread `s` (`1e18` WAD).
    pub spread_e18: u64,
    /// `WOOFi` sPMM price impact slope `c` (`1e18` WAD).
    pub coeff_e18: u64,
    /// `WOOFi` sPMM maximum allowed price impact `maxGamma` (`1e18` WAD).
    pub max_gamma_e18: u64,
    /// Wooracle quote units and exact token fee metadata.
    pub woofi: Option<WooFiTerms>,
}

/// Exact output and post-swap state of a proactive PMM swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProactivePmmQuote {
    /// Exact input amount consumed.
    pub amount_in: U256,
    /// Exact net output amount received (strictly rounded down).
    pub amount_out: U256,
    /// Total swap fee paid, denominated in quote token units for `WOOFi`.
    pub fee_paid: U256,
    /// Updated base / token0 reserve.
    pub new_reserve0: U256,
    /// Updated quote / token1 reserve.
    pub new_reserve1: U256,
    /// Updated DODO `R` state (`0`, `1`, or `2`; unchanged for `WOOFi`).
    pub new_r_state: u8,
    /// Posted oracle price (unchanged DODO guide price for DODO).
    pub new_guide_price: U256,
    /// Estimated execution gas units.
    pub estimated_gas: u64,
}

/// Quotes an exact-input swap across either DODO v2 DVM/DSP or `WOOFi` v2 sPMM.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
pub fn quote_pmm_exact_in(
    view: &ProactivePmmView,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ProactivePmmQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if view.guide_price_e18.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "PMM guide/oracle price must be non-zero",
        ));
    }

    match view.flavor {
        PmmFlavor::Dodo => quote_dodo_exact_in(view, direction, amount_in),
        PmmFlavor::WooFiSpmm => quote_woofi_exact_in(view, direction, amount_in),
    }
}

/// Exact DODO v2 DVM/DSP `PMMPricing` swap quote (`sellBase` / `sellQuote`).
#[expect(
    clippy::too_many_lines,
    reason = "complete 3-state (ONE / ABOVE_ONE / BELOW_ONE) DODO v2 PMM state machine"
)]
fn quote_dodo_exact_in(
    view: &ProactivePmmView,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ProactivePmmQuote, ProtocolError> {
    if view.k_e18 > WAD {
        return Err(ProtocolError::InvalidParameters(
            "DODO PMM curvature k must be <= 1e18",
        ));
    }
    let total_fee_rate = view
        .lp_fee_e18
        .checked_add(view.mt_fee_e18)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if U256::from(total_fee_rate) >= WAD {
        return Err(ProtocolError::InvalidParameters(
            "DODO PMM lp_fee + mt_fee must be < 1e18",
        ));
    }
    if view.r_state > DODO_R_BELOW_ONE {
        return Err(ProtocolError::InvalidParameters(
            "DODO PMM r_state must be 0 (ONE), 1 (ABOVE_ONE), or 2 (BELOW_ONE)",
        ));
    }

    let b = view.reserve0;
    let q = view.reserve1;
    let b0 = view.b0;
    let q0 = view.q0;
    let i_price = view.guide_price_e18;
    let k = view.k_e18;

    let (gross_out, new_r_state, reserve_out) = match direction {
        SwapDirection::ZeroForOne => {
            // Selling base (token0) -> receiving quote (token1).
            if q.is_zero() {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "DODO PMM has zero quote reserve",
                });
            }
            match view.r_state {
                DODO_R_ONE => {
                    let out = dodo_r_one_sell_base(q0, q, amount_in, i_price, k)?;
                    (out, DODO_R_BELOW_ONE, q)
                }
                DODO_R_ABOVE_ONE => {
                    let back_to_one_pay_base = b0.saturating_sub(b);
                    let back_to_one_recv_quote = q.saturating_sub(q0);
                    match amount_in.cmp(&back_to_one_pay_base) {
                        core::cmp::Ordering::Less => {
                            let b_next = b
                                .checked_add(amount_in)
                                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                            let out = dodo_general_integrate(b0, b_next, b, i_price, k)?;
                            (out.min(back_to_one_recv_quote), DODO_R_ABOVE_ONE, q)
                        }
                        core::cmp::Ordering::Equal => (back_to_one_recv_quote, DODO_R_ONE, q),
                        core::cmp::Ordering::Greater => {
                            let rem = amount_in
                                .checked_sub(back_to_one_pay_base)
                                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
                            let extra = dodo_r_one_sell_base(q0, q0, rem, i_price, k)?;
                            let total = back_to_one_recv_quote
                                .checked_add(extra)
                                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                            (total, DODO_R_BELOW_ONE, q)
                        }
                    }
                }
                _ => {
                    // BELOW_ONE: Q < Q0, B > B0.
                    let out = dodo_r_one_sell_base(q0, q, amount_in, i_price, k)?;
                    (out, DODO_R_BELOW_ONE, q)
                }
            }
        }
        SwapDirection::OneForZero => {
            // Selling quote (token1) -> receiving base (token0).
            if b.is_zero() {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "DODO PMM has zero base reserve",
                });
            }
            match view.r_state {
                DODO_R_ONE => {
                    let out = dodo_r_one_sell_quote(b0, b, amount_in, i_price, k)?;
                    (out, DODO_R_ABOVE_ONE, b)
                }
                DODO_R_BELOW_ONE => {
                    let back_to_one_pay_quote = q0.saturating_sub(q);
                    let back_to_one_recv_base = b.saturating_sub(b0);
                    match amount_in.cmp(&back_to_one_pay_quote) {
                        core::cmp::Ordering::Less => {
                            let q_next = q
                                .checked_add(amount_in)
                                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                            let out = dodo_general_integrate_inv_price(q0, q_next, q, i_price, k)?;
                            (out.min(back_to_one_recv_base), DODO_R_BELOW_ONE, b)
                        }
                        core::cmp::Ordering::Equal => (back_to_one_recv_base, DODO_R_ONE, b),
                        core::cmp::Ordering::Greater => {
                            let rem = amount_in
                                .checked_sub(back_to_one_pay_quote)
                                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
                            let extra = dodo_r_one_sell_quote(b0, b0, rem, i_price, k)?;
                            let total = back_to_one_recv_base
                                .checked_add(extra)
                                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                            (total, DODO_R_ABOVE_ONE, b)
                        }
                    }
                }
                _ => {
                    // ABOVE_ONE: B < B0, Q > Q0.
                    let out = dodo_r_one_sell_quote(b0, b, amount_in, i_price, k)?;
                    (out, DODO_R_ABOVE_ONE, b)
                }
            }
        }
    };

    let lp_fee = mul_wad_up(gross_out, U256::from(view.lp_fee_e18))?;
    let mt_fee = mul_wad_up(gross_out, U256::from(view.mt_fee_e18))?;
    let total_fee = lp_fee
        .checked_add(mt_fee)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let amount_out = gross_out.saturating_sub(total_fee);

    let total_deducted = amount_out
        .checked_add(mt_fee)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if total_deducted >= reserve_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM swap cannot drain entire output reserve",
        });
    }

    let (new_reserve0, new_reserve1) = match direction {
        SwapDirection::ZeroForOne => (
            b.checked_add(amount_in)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
            q.checked_sub(total_deducted)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?,
        ),
        SwapDirection::OneForZero => (
            b.checked_sub(total_deducted)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?,
            q.checked_add(amount_in)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        ),
    };

    Ok(ProactivePmmQuote {
        amount_in,
        amount_out,
        fee_paid: total_fee,
        new_reserve0,
        new_reserve1,
        new_r_state,
        new_guide_price: view.guide_price_e18,
        estimated_gas: DODO_PMM_SWAP_GAS,
    })
}

/// DODO `_GeneralIntegrate(V0, V1, V2, i, k)` for `V1 >= V2 > 0`:
/// `floor(i * (V1 - V2) * (1 - k + k * V0^2 / (V1 * V2)))`.
fn dodo_general_integrate(
    v0: U256,
    v1: U256,
    v2: U256,
    i_price: U256,
    k: U256,
) -> Result<U256, ProtocolError> {
    if v1 <= v2 {
        return Ok(U256::ZERO);
    }
    if v2.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM reserve V2 == 0 in _GeneralIntegrate",
        });
    }
    let delta_v = u256_to_u512(v1.saturating_sub(v2));
    let v0_512 = u256_to_u512(v0);
    let v1_512 = u256_to_u512(v1);
    let v2_512 = u256_to_u512(v2);
    let k_512 = u256_to_u512(k);
    let i_512 = u256_to_u512(i_price);

    // factor_wad = (WAD - k) + floor(k * V0^2 / (V1 * V2))
    let one_minus_k = WAD_U512.saturating_sub(k_512);
    let ratio_wad = if k.is_zero() {
        U512::ZERO
    } else {
        let v0_sq = v0_512
            .checked_mul(v0_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let v1_v2 = v1_512
            .checked_mul(v2_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        mul_div_u512(k_512, v0_sq, v1_v2, Rounding::Down)?
    };
    let factor_wad = one_minus_k
        .checked_add(ratio_wad)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let base_term = mul_div_u512(delta_v, factor_wad, WAD_U512, Rounding::Down)?;
    let out = mul_div_u512(base_term, i_512, WAD_U512, Rounding::Down)?;
    u512_to_u256(out)
}

/// Dual of [`dodo_general_integrate`] dividing by `i_price` (for `sellQuote` moving back to ONE).
fn dodo_general_integrate_inv_price(
    v0: U256,
    v1: U256,
    v2: U256,
    i_price: U256,
    k: U256,
) -> Result<U256, ProtocolError> {
    if v1 <= v2 {
        return Ok(U256::ZERO);
    }
    if v2.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM reserve V2 == 0 in inverse _GeneralIntegrate",
        });
    }
    let delta_v = u256_to_u512(v1.saturating_sub(v2));
    let v0_512 = u256_to_u512(v0);
    let v1_512 = u256_to_u512(v1);
    let v2_512 = u256_to_u512(v2);
    let k_512 = u256_to_u512(k);
    let i_512 = u256_to_u512(i_price);

    let one_minus_k = WAD_U512.saturating_sub(k_512);
    let ratio_wad = if k.is_zero() {
        U512::ZERO
    } else {
        let v0_sq = v0_512
            .checked_mul(v0_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let v1_v2 = v1_512
            .checked_mul(v2_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        mul_div_u512(k_512, v0_sq, v1_v2, Rounding::Down)?
    };
    let factor_wad = one_minus_k
        .checked_add(ratio_wad)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let base_term = mul_div_u512(delta_v, factor_wad, WAD_U512, Rounding::Down)?;
    let out = mul_div_u512(base_term, WAD_U512, i_512, Rounding::Down)?;
    u512_to_u256(out)
}

/// DODO `_ROneSellBaseToken` / `_RBelowSellBaseToken` solving for quote output `Q - Q2`.
fn dodo_r_one_sell_base(
    q0: U256,
    q1: U256,
    pay_base: U256,
    i_price: U256,
    k: U256,
) -> Result<U256, ProtocolError> {
    // u = floor(pay_base * i / WAD) in quote units (rounds down conservatively).
    let u = mul_wad_down(pay_base, i_price)?;
    dodo_solve_trade_for_output(q0, q1, u, k)
}

/// DODO `_ROneSellQuoteToken` / `_RAboveSellQuoteToken` solving for base output `B - B2`.
fn dodo_r_one_sell_quote(
    b0: U256,
    b1: U256,
    pay_quote: U256,
    i_price: U256,
    k: U256,
) -> Result<U256, ProtocolError> {
    // u = floor(pay_quote * WAD / i) in base units (rounds down conservatively).
    let u = div_wad_down(pay_quote, i_price)?;
    dodo_solve_trade_for_output(b0, b1, u, k)
}

/// Solves `(V1 - V2) * (1 - k + k * V0^2 / (V1 * V2)) = u` for `V2` (rounded UP) and returns
/// `V1 - V2` (rounded DOWN).
#[expect(
    clippy::too_many_lines,
    reason = "exact DODO PMM quadratic root solver handling k=0, k=1, and 0<k<1 in U512/I512"
)]
fn dodo_solve_trade_for_output(
    v0: U256,
    v1: U256,
    u: U256,
    k: U256,
) -> Result<U256, ProtocolError> {
    if u.is_zero() {
        return Ok(U256::ZERO);
    }
    if v1.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM reserve V1 == 0",
        });
    }
    // Special case k == 0: flat linear price V2 = V1 - u.
    if k.is_zero() {
        if u >= v1 {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "DODO k=0 flat PMM swap exceeds output reserve",
            });
        }
        return Ok(u);
    }

    let v0_512 = u256_to_u512(v0);
    let v1_512 = u256_to_u512(v1);
    let u_512 = u256_to_u512(u);
    let k_512 = u256_to_u512(k);

    if v0_512.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM target reserve V0 == 0",
        });
    }

    // Special case k == WAD: pure constant product V2 = ceil(V0^2 * V1 / (V0^2 + u * V1)).
    if k == WAD {
        let v0_sq = v0_512
            .checked_mul(v0_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let u_v1 = u_512
            .checked_mul(v1_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let denom = v0_sq
            .checked_add(u_v1)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let v2_512 = mul_div_u512(v0_sq, v1_512, denom, Rounding::Up)?;
        let v2 = u512_to_u256(v2_512)?;
        return Ok(v1.saturating_sub(v2));
    }

    // General case 0 < k < WAD:
    // Normalize by WAD to keep quadratic coefficients compact in U512:
    //   a = (WAD - k) * V1
    //   b = u * WAD + k * V0^2 / V1 - (WAD - k) * V1   (scaled by 1, dividing entire equation by V1!)
    //   c = k * V0^2
    // Wait: multiplying original equation by V2 * WAD directly gives:
    //   (WAD - k) * V2^2 + (u * WAD + k * V0^2 / V1 - (WAD - k) * V1) * V2 - k * V0^2 = 0
    // Let's verify: divide by WAD * V2:
    //   (1 - k) * V2 + u + k * V0^2 / V1 - (1 - k) * V1 - k * V0^2 / V2 = 0
    //   => u = (1 - k)*(V1 - V2) + k * V0^2 * (1/V2 - 1/V1) = (V1 - V2)*(1 - k + k*V0^2/(V1*V2)).
    // EXACT! And keeping a, b, c O(WAD * V1) prevents U512 overflow even for 1e27 balances!
    let one_minus_k = WAD_U512.saturating_sub(k_512);
    let a = one_minus_k; // > 0, <= WAD
    let k_v0_sq_div_v1 = mul_div_u512(
        k_512,
        v0_512
            .checked_mul(v0_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        v1_512,
        Rounding::Up,
    )?;
    // b = u * WAD + k_v0_sq_div_v1 - (WAD - k) * V1 (signed I512)
    let b_pos = u_512
        .checked_mul(WAD_U512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_add(k_v0_sq_div_v1)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let b_neg = one_minus_k
        .checked_mul(v1_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // Check b_pos and b_neg fit into positive I512
    let b_i = I512::try_from(b_pos)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
        .checked_sub(
            I512::try_from(b_neg).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
        )
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // c_term = k * V0^2 (<= WAD * V0^2)
    // Discriminant = b^2 + 4 * a * c = b^2 + 4 * (WAD - k) * k * V0^2
    let b_abs = b_i.unsigned_abs();
    let b_sq = b_abs
        .checked_mul(b_abs)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let four_a_k = U512::from(4u64)
        .checked_mul(a)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_mul(k_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let v0_sq = v0_512
        .checked_mul(v0_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let four_ac = four_a_k
        .checked_mul(v0_sq)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let disc = b_sq
        .checked_add(four_ac)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // Round sqrt UP so V2 rounds UP -> output (V1 - V2) rounds DOWN conservatively!
    let sqrt_disc = isqrt_u512_ceil(disc);
    let numer = if b_i.is_negative() {
        sqrt_disc
            .checked_add(b_abs)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
    } else {
        sqrt_disc.saturating_sub(b_abs)
    };
    let two_a = U512::from(2u64)
        .checked_mul(a)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let v2_512 = div_ceil_u512(numer, two_a)?;
    let v2 = u512_to_u256(v2_512)?;

    if v2 == U256::ZERO {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM swap would drain reserve to zero",
        });
    }
    Ok(v1.saturating_sub(v2))
}

/// Exact `WOOFi` v2 sPMM swap quote enforcing `max_gamma` cap and reserve liquidity bounds.
/// Decimal and fee metadata for a `WooPPV2` base token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WooFiTerms {
    /// ERC-20 base token decimals.
    pub base_decimals: u8,
    /// ERC-20 quote token decimals.
    pub quote_decimals: u8,
    /// Decimals of the raw Wooracle price.
    pub oracle_decimals: u8,
    /// `WooPPV2` fee in units of 1/100,000, if hydrated.
    pub fee_rate_e5: Option<u16>,
    /// Raw quote notional cap, if hydrated.
    pub max_notional_swap: Option<U256>,
}

#[derive(Clone, Copy)]
struct WooFiBase {
    reserve: U256,
    price: U256,
    base_unit: U512,
    quote_unit: U512,
    price_unit: U512,
    fee_wad: U256,
    spread: u64,
    coeff: U512,
    max_gamma: U512,
    max_notional_swap: Option<U256>,
}

impl WooFiBase {
    fn from_view(view: &ProactivePmmView) -> Result<Self, ProtocolError> {
        let terms = view.woofi.unwrap_or(WooFiTerms {
            base_decimals: 18,
            quote_decimals: 18,
            oracle_decimals: 18,
            fee_rate_e5: None,
            max_notional_swap: None,
        });
        let fee_wad = terms.fee_rate_e5.map_or_else(
            || U256::from(view.lp_fee_e18) + U256::from(view.mt_fee_e18),
            |rate| U256::from(rate) * U256::from(10_000_000_000_000u64),
        );
        if view.guide_price_e18.is_zero() || fee_wad >= WAD {
            return Err(ProtocolError::InvalidParameters(
                "invalid WooPPV2 price or fee",
            ));
        }
        Ok(Self {
            reserve: view.reserve0,
            price: view.guide_price_e18,
            base_unit: woofi_decimal_unit(terms.base_decimals)?,
            quote_unit: woofi_decimal_unit(terms.quote_decimals)?,
            price_unit: woofi_decimal_unit(terms.oracle_decimals)?,
            fee_wad,
            spread: view.spread_e18,
            coeff: U512::from(view.coeff_e18),
            max_gamma: U512::from(view.max_gamma_e18),
            max_notional_swap: terms.max_notional_swap,
        })
    }

    fn sell_base(self, amount: U256) -> Result<(U256, U256), ProtocolError> {
        let overflow = ProtocolError::Math(KernelMathError::Overflow);
        let price = u256_to_u512(self.price);
        let priced_base = u256_to_u512(amount).checked_mul(price).ok_or(overflow)?;
        let notional = mul_div_u512(priced_base, self.quote_unit, self.base_unit, Rounding::Down)?
            / self.price_unit;
        self.verify_notional(notional)?;
        let gamma = mul_div_u512(priced_base, self.coeff, self.price_unit, Rounding::Down)?
            / self.base_unit;
        let (price_factor, swap_factor) = self.factors(gamma)?;
        let scaled_quote = mul_div_u512(
            priced_base,
            self.quote_unit,
            self.price_unit,
            Rounding::Down,
        )?;
        let out =
            mul_div_u512(scaled_quote, swap_factor, WAD_U512, Rounding::Down)? / self.base_unit;
        let post_price = mul_div_u512(price, price_factor, WAD_U512, Rounding::Down)?;
        Ok((u512_to_u256(out)?, u512_to_u256(post_price)?))
    }

    fn sell_quote(self, amount: U256) -> Result<(U256, U256), ProtocolError> {
        let input = u256_to_u512(amount);
        self.verify_notional(input)?;
        let gamma = mul_div_u512(input, self.coeff, self.quote_unit, Rounding::Down)?;
        let (price_factor, swap_factor) = self.factors(gamma)?;
        let price = u256_to_u512(self.price);
        let scaled_base = mul_div_u512(
            input
                .checked_mul(self.base_unit)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
            self.price_unit,
            price,
            Rounding::Down,
        )?;
        let out =
            mul_div_u512(scaled_base, swap_factor, WAD_U512, Rounding::Down)? / self.quote_unit;
        let post_price = mul_div_u512(price, WAD_U512, price_factor, Rounding::Down)?;
        Ok((u512_to_u256(out)?, u512_to_u256(post_price)?))
    }

    fn factors(self, gamma: U512) -> Result<(U512, U512), ProtocolError> {
        if gamma > self.max_gamma {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "WooPPV2 gamma exceeds maxGamma",
            });
        }
        let price_factor = WAD_U512.saturating_sub(gamma);
        let swap_factor = price_factor.checked_sub(U512::from(self.spread));
        match swap_factor {
            Some(factor) if !price_factor.is_zero() => Ok((price_factor, factor)),
            _ => Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "WooPPV2 spread + gamma exceeds available price impact",
            }),
        }
    }

    fn verify_notional(self, notional: U512) -> Result<(), ProtocolError> {
        if self
            .max_notional_swap
            .is_some_and(|max| notional > u256_to_u512(max))
        {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "WooPPV2 notional exceeds maxNotionalSwap",
            });
        }
        Ok(())
    }
}

fn woofi_decimal_unit(decimals: u8) -> Result<U512, ProtocolError> {
    // WooPPV2 stores all three powers of ten as uint64.
    10u64
        .checked_pow(u32::from(decimals))
        .map(U512::from)
        .ok_or(ProtocolError::InvalidParameters(
            "WooPPV2 decimal scale exceeds uint64",
        ))
}

fn woofi_reserve_sub(reserve: U256, debit: U256) -> Result<U256, ProtocolError> {
    reserve
        .checked_sub(debit)
        .ok_or(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "WooPPV2 output or fees exceed recorded reserves",
        })
}

fn woofi_reserve_add(reserve: U256, credit: U256) -> Result<U256, ProtocolError> {
    reserve
        .checked_add(credit)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
}

fn quote_woofi_exact_in(
    view: &ProactivePmmView,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ProactivePmmQuote, ProtocolError> {
    let base = WooFiBase::from_view(view)?;
    let (amount_out, fee_paid, new_reserve0, new_reserve1, new_guide_price) = match direction {
        SwapDirection::ZeroForOne => {
            let (gross_quote, price) = base.sell_base(amount_in)?;
            let fee = mul_wad_down(gross_quote, base.fee_wad)?;
            (
                gross_quote - fee,
                fee,
                woofi_reserve_add(base.reserve, amount_in)?,
                woofi_reserve_sub(view.reserve1, gross_quote)?,
                price,
            )
        }
        SwapDirection::OneForZero => {
            let fee = mul_wad_down(amount_in, base.fee_wad)?;
            let net_quote = amount_in - fee;
            let (out, price) = base.sell_quote(net_quote)?;
            (
                out,
                fee,
                woofi_reserve_sub(base.reserve, out)?,
                woofi_reserve_add(view.reserve1, net_quote)?,
                price,
            )
        }
    };

    Ok(ProactivePmmQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_reserve0,
        new_reserve1,
        new_r_state: view.r_state,
        new_guide_price,
        estimated_gas: WOOFI_SPMM_SWAP_GAS,
    })
}

/// Base-to-base `WooPPV2` output and post-swap state in the direction quoted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WooFiBaseToBaseQuote {
    /// Exact output in destination base atomic units.
    pub amount_out: U256,
    /// Fee charged in quote atomic units.
    pub fee_paid: U256,
    /// Updated source base reserve.
    pub reserve_in: U256,
    /// Updated destination base reserve.
    pub reserve_out: U256,
    /// Updated shared quote reserve.
    pub quote_reserve: U256,
    /// Posted source base oracle price.
    pub price_in: U256,
    /// Posted destination base oracle price.
    pub price_out: U256,
}

/// Quotes `WooPPV2`'s base-to-base path with the shared quote reserve held in both views.
///
/// # Errors
///
/// Returns an error for invalid `WooPPV2` state, zero input, or exceeded liquidity and oracle limits.
pub fn quote_woofi_base_to_base(
    source: &ProactivePmmView,
    destination: &ProactivePmmView,
    amount_in: U256,
) -> Result<WooFiBaseToBaseQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let mut base_in = WooFiBase::from_view(source)?;
    let mut base_out = WooFiBase::from_view(destination)?;
    if source.flavor != PmmFlavor::WooFiSpmm
        || destination.flavor != PmmFlavor::WooFiSpmm
        || source.reserve1 != destination.reserve1
        || base_in.quote_unit != base_out.quote_unit
    {
        return Err(ProtocolError::InvalidParameters(
            "WooPPV2 base pair must share a quote reserve",
        ));
    }
    let spread = base_in.spread.max(base_out.spread) / 2;
    base_in.spread = spread;
    base_out.spread = spread;
    let (gross_quote, price_in) = base_in.sell_base(amount_in)?;
    let fee_paid = mul_wad_down(gross_quote, base_in.fee_wad.max(base_out.fee_wad))?;
    let (amount_out, price_out) = base_out.sell_quote(gross_quote - fee_paid)?;
    Ok(WooFiBaseToBaseQuote {
        amount_out,
        fee_paid,
        reserve_in: woofi_reserve_add(base_in.reserve, amount_in)?,
        reserve_out: woofi_reserve_sub(base_out.reserve, amount_out)?,
        quote_reserve: woofi_reserve_sub(source.reserve1, fee_paid)?,
        price_in,
        price_out,
    })
}
