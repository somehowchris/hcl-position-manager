//! Exact `U256`/`U512` proactive / oracle-guided market maker (PMM) swap math:
//! - DODO v2 DVM / DPP / DSP (`R` state machine `ONE` / `ABOVE_ONE` / `BELOW_ONE`, guide price `i`,
//!   slippage curvature `k`, equilibrium targets `B0`/`Q0`, `lp_fee` + `mt_fee`)
//! - `WOOFi` v2 sPMM (`oracle_price`, `spread`, `coeff`, strict `max_gamma` cap).
//!
//! Uses integer arithmetic and follows each protocol's rounding rules.

use alloy_primitives::{U256, U512};
use hpm_kernel::{KernelMathError, Rounding, mul_div_floor_u128};
use hpm_pool_state::PmmFlavor;

use crate::error::ProtocolError;
use crate::math::clmm::SwapDirection;
use crate::math::fixed::{
    I512, WAD, WAD_U512, div_5pow18_u128, div_ceil_u512, div_wad_down, isqrt_u512_ceil,
    mul_div_down, mul_div_u512, mul_div_up, mul_wad_down, mul_wad_up, u128_to_u256,
    u256_to_u128_opt, u256_to_u512, u512_to_u256, wide_mul_u128,
};

const WAD_U64: u64 = 1_000_000_000_000_000_000;

#[derive(Clone, Copy)]
struct Recip64 {
    shift: u32,
    d_norm: u64,
    v: u64,
}

/// Compile-time verified Möller-Granlund 2-by-1 reciprocals for `10^0..=10^18`.
const POW10_RECIP: [Recip64; 19] = [
    Recip64 {
        shift: 63,
        d_norm: 0x8000_0000_0000_0000,
        v: 0xffff_ffff_ffff_ffff,
    },
    Recip64 {
        shift: 60,
        d_norm: 0xa000_0000_0000_0000,
        v: 0x9999_9999_9999_9999,
    },
    Recip64 {
        shift: 57,
        d_norm: 0xc800_0000_0000_0000,
        v: 0x47ae_147a_e147_ae14,
    },
    Recip64 {
        shift: 54,
        d_norm: 0xfa00_0000_0000_0000,
        v: 0x0624_dd2f_1a9f_be76,
    },
    Recip64 {
        shift: 50,
        d_norm: 0x9c40_0000_0000_0000,
        v: 0xa36e_2eb1_c432_ca57,
    },
    Recip64 {
        shift: 47,
        d_norm: 0xc350_0000_0000_0000,
        v: 0x4f8b_588e_368f_0846,
    },
    Recip64 {
        shift: 44,
        d_norm: 0xf424_0000_0000_0000,
        v: 0x0c6f_7a0b_5ed8_d36b,
    },
    Recip64 {
        shift: 40,
        d_norm: 0x9896_8000_0000_0000,
        v: 0xad7f_29ab_caf4_8578,
    },
    Recip64 {
        shift: 37,
        d_norm: 0xbebc_2000_0000_0000,
        v: 0x5798_ee23_08c3_9df9,
    },
    Recip64 {
        shift: 34,
        d_norm: 0xee6b_2800_0000_0000,
        v: 0x12e0_be82_6d69_4b2e,
    },
    Recip64 {
        shift: 30,
        d_norm: 0x9502_f900_0000_0000,
        v: 0xb7cd_fd9d_7bdb_ab7d,
    },
    Recip64 {
        shift: 27,
        d_norm: 0xba43_b740_0000_0000,
        v: 0x5fd7_fe17_9649_55fd,
    },
    Recip64 {
        shift: 24,
        d_norm: 0xe8d4_a510_0000_0000,
        v: 0x1979_9812_dea1_1197,
    },
    Recip64 {
        shift: 20,
        d_norm: 0x9184_e72a_0000_0000,
        v: 0xc25c_2684_9768_1c26,
    },
    Recip64 {
        shift: 17,
        d_norm: 0xb5e6_20f4_8000_0000,
        v: 0x6849_b86a_12b9_b01e,
    },
    Recip64 {
        shift: 14,
        d_norm: 0xe35f_a931_a000_0000,
        v: 0x203a_f9ee_7561_59b2,
    },
    Recip64 {
        shift: 10,
        d_norm: 0x8e1b_c9bf_0400_0000,
        v: 0xcd2b_297d_889b_c2b6,
    },
    Recip64 {
        shift: 7,
        d_norm: 0xb1a2_bc2e_c500_0000,
        v: 0x70ef_5464_6d49_6892,
    },
    Recip64 {
        shift: 4,
        d_norm: 0xde0b_6b3a_7640_0000,
        v: 0x2725_dd1d_243a_ba0e,
    },
];

#[inline]
fn join_u128(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

#[inline]
const fn split_u128(value: u128) -> (u64, u64) {
    let bytes = value.to_le_bytes();
    let lo = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    (lo, hi)
}

#[inline]
fn udiv_2by1_norm(u1: u64, u0: u64, d: u64, v: u64) -> (u64, u64) {
    let (p_lo, p_hi) = split_u128(u128::from(u1).wrapping_mul(u128::from(v)));
    let (q0, carry) = p_lo.overflowing_add(u0);
    let mut q1 = p_hi
        .wrapping_add(u1)
        .wrapping_add(u64::from(carry))
        .wrapping_add(1);
    let mut rem = u0.wrapping_sub(q1.wrapping_mul(d));
    if rem > q0 {
        q1 = q1.wrapping_sub(1);
        rem = rem.wrapping_add(d);
    }
    if rem >= d {
        q1 = q1.wrapping_add(1);
        rem = rem.wrapping_sub(d);
    }
    (q1, rem)
}

#[inline]
const fn shl_limbs_4([l0, l1, l2, l3]: [u64; 4], shift: u32) -> [u64; 5] {
    if shift == 0 {
        return [l0, l1, l2, l3, 0];
    }
    let inv = 64u32.wrapping_sub(shift);
    [
        l0.wrapping_shl(shift),
        l1.wrapping_shl(shift) | l0.wrapping_shr(inv),
        l2.wrapping_shl(shift) | l1.wrapping_shr(inv),
        l3.wrapping_shl(shift) | l2.wrapping_shr(inv),
        l3.wrapping_shr(inv),
    ]
}

impl Recip64 {
    #[inline]
    fn div_u256(self, n: U256) -> U256 {
        let [l0, l1, l2, l3] = *n.as_limbs();
        if (l2 | l3) == 0 {
            let [u0, u1, u2, _, _] = shl_limbs_4([l0, l1, 0, 0], self.shift);
            let (q1, r1) = if u2 == 0 && u1 < self.d_norm {
                (0, u1)
            } else {
                udiv_2by1_norm(u2, u1, self.d_norm, self.v)
            };
            let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
            return U256::from_limbs([q0, q1, 0, 0]);
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4([l0, l1, l2, l3], self.shift);
        let (q3, r3) = if u4 == 0 && u3 < self.d_norm {
            (0, u3)
        } else {
            udiv_2by1_norm(u4, u3, self.d_norm, self.v)
        };
        let (q2, r2) = if r3 == 0 && u2 < self.d_norm {
            (0, u2)
        } else {
            udiv_2by1_norm(r3, u2, self.d_norm, self.v)
        };
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
        let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        U256::from_limbs([q0, q1, q2, q3])
    }
}

/// Exact integer `ceil(sqrt(n))` over `U512`, delegating to [`crate::math::fixed::isqrt_u512_ceil`]
/// (which uses `isqrt_u256` and a single normalized `u384 / u128` Newton step instead of `U512::div`).
#[inline]
fn isqrt_u512_ceil_fast(n: U512) -> U512 {
    isqrt_u512_ceil(n)
}

/// Exact `div_rem` of a 256-bit integer by a non-zero `u64`, skipping zero upper limbs.
#[inline]
fn div_rem_u256_by_u64(n: U256, d: u64) -> (U256, u64) {
    let [l0, l1, l2, l3] = *n.as_limbs();
    let d128 = u128::from(d);
    if (l2 | l3) == 0 {
        if l1 == 0 {
            let q = l0.checked_div(d).unwrap_or(0);
            return (U256::from(q), l0.wrapping_sub(q.wrapping_mul(d)));
        }
        let n128 = join_u128(l0, l1);
        let q = n128.checked_div(d128).unwrap_or(0);
        let r = n128.wrapping_sub(q.wrapping_mul(d128));
        return (U256::from(q), split_u128(r).0);
    }
    let (q3, r3) = if l3 == 0 {
        (0, 0)
    } else {
        let q = l3.checked_div(d).unwrap_or(0);
        (q, l3.wrapping_sub(q.wrapping_mul(d)))
    };
    let (q2, r2) = if r3 == 0 {
        let q = l2.checked_div(d).unwrap_or(0);
        (q, l2.wrapping_sub(q.wrapping_mul(d)))
    } else {
        let u2 = join_u128(l2, r3);
        let q = split_u128(u2.checked_div(d128).unwrap_or(0)).0;
        let r = split_u128(u2.wrapping_sub(u128::from(q).wrapping_mul(d128))).0;
        (q, r)
    };
    let u1 = join_u128(l1, r2);
    let q1 = split_u128(u1.checked_div(d128).unwrap_or(0)).0;
    let r1 = split_u128(u1.wrapping_sub(u128::from(q1).wrapping_mul(d128))).0;
    let u0 = join_u128(l0, r1);
    let q0 = split_u128(u0.checked_div(d128).unwrap_or(0)).0;
    let r0 = split_u128(u0.wrapping_sub(u128::from(q0).wrapping_mul(d128))).0;
    (U256::from_limbs([q0, q1, q2, q3]), r0)
}

#[inline]
fn div_u256_by_u64(n: U256, d: u64) -> U256 {
    if d == 1 {
        return n;
    }
    div_rem_u256_by_u64(n, d).0
}

#[inline]
fn div_u256_by_pow10(n: U256, decimals: u8, unit: u64) -> U256 {
    if decimals == 0 {
        return n;
    }
    if let Some(&recip) = POW10_RECIP.get(usize::from(decimals)) {
        return recip.div_u256(n);
    }
    div_u256_by_u64(n, unit)
}

#[inline]
fn mul_div_u256_by_pow10(
    lhs: U256,
    rhs: u64,
    den_decimals: u8,
    den_unit: u64,
) -> Result<U256, ProtocolError> {
    if rhs == den_unit {
        return Ok(lhs);
    }
    if let Some(prod) = lhs.checked_mul(U256::from(rhs)) {
        return Ok(div_u256_by_pow10(prod, den_decimals, den_unit));
    }
    mul_div_down(lhs, U256::from(rhs), U256::from(den_unit))
}

#[inline]
fn mul_div_u256_by_u64(lhs: U256, rhs: u64, den: u64) -> Result<U256, ProtocolError> {
    if rhs == den {
        return Ok(lhs);
    }
    let [l0, l1, l2, l3] = *lhs.as_limbs();
    if (l2 | l3) == 0
        && let Some(prod) = join_u128(l0, l1).checked_mul(u128::from(rhs))
    {
        return Ok(U256::from(prod.checked_div(u128::from(den)).unwrap_or(0)));
    }
    if let Some(prod) = lhs.checked_mul(U256::from(rhs)) {
        return Ok(div_u256_by_u64(prod, den));
    }
    mul_div_down(lhs, U256::from(rhs), U256::from(den))
}

#[inline]
fn div_ceil_u512_by_u64(n: U512, d: u64) -> Result<U512, ProtocolError> {
    if d == 0 {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *n.as_limbs();
    if (l4 | l5 | l6 | l7) == 0 {
        let (q, r) = div_rem_u256_by_u64(U256::from_limbs([l0, l1, l2, l3]), d);
        let q_ceil = if r == 0 {
            u256_to_u512(q)
        } else {
            u256_to_u512(q)
                .checked_add(U512::ONE)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        };
        return Ok(q_ceil);
    }
    div_ceil_u512(n, U512::from(d))
}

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

#[inline]
const fn u256_is_zero_fast(val: U256) -> bool {
    let [l0, l1, l2, l3] = *val.as_limbs();
    (l0 | l1 | l2 | l3) == 0
}

#[inline]
const fn u256_le_wad_u64(val: U256) -> Option<u64> {
    let [l0, l1, l2, l3] = *val.as_limbs();
    if (l1 | l2 | l3) == 0 && l0 <= WAD_U64 {
        Some(l0)
    } else {
        None
    }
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
    if u256_is_zero_fast(amount_in) {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if u256_is_zero_fast(view.guide_price_e18) {
        return Err(ProtocolError::InvalidParameters(
            "PMM guide/oracle price must be non-zero",
        ));
    }

    match view.flavor {
        PmmFlavor::Dodo => quote_dodo_exact_in(view, direction, amount_in),
        PmmFlavor::WooFiSpmm => quote_woofi_exact_in(view, direction, amount_in),
    }
}

/// Pure `u128` fast path for DODO v2 DVM/DSP swap quoting when all reserves, targets, guide price,
/// and input fit in `u128` (zero `U256` `bcmp` or out-of-line `ruint` calls).
/// Returns `None` on any `u128` overflow so [`quote_dodo_exact_in`] falls back to full `U256`/`U512`.
#[inline]
#[expect(
    clippy::too_many_lines,
    reason = "complete 3-state (ONE / ABOVE_ONE / BELOW_ONE) u128 DODO fast path"
)]
fn quote_dodo_exact_in_u128(
    view: &ProactivePmmView,
    direction: SwapDirection,
    amount_in_u256: U256,
    k_u64: u64,
) -> Option<Result<ProactivePmmQuote, ProtocolError>> {
    let b = u256_to_u128_opt(view.reserve0)?;
    let q = u256_to_u128_opt(view.reserve1)?;
    let b0 = u256_to_u128_opt(view.b0)?;
    let q0 = u256_to_u128_opt(view.q0)?;
    let i_price = u256_to_u128_opt(view.guide_price_e18)?;
    let amount_in = u256_to_u128_opt(amount_in_u256)?;

    let (gross_out, new_r_state, reserve_out) = match direction {
        SwapDirection::ZeroForOne => {
            if q == 0 {
                return Some(Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "DODO PMM has zero quote reserve",
                }));
            }
            if view.r_state == DODO_R_ABOVE_ONE {
                let back_pay = b0.saturating_sub(b);
                let back_recv = q.saturating_sub(q0);
                match amount_in.cmp(&back_pay) {
                    core::cmp::Ordering::Less => {
                        let b_next = b.checked_add(amount_in)?;
                        let out = match dodo_general_integrate(
                            view.b0,
                            u128_to_u256(b_next),
                            view.reserve0,
                            view.guide_price_e18,
                            view.k_e18,
                        ) {
                            Ok(val) => u256_to_u128_opt(val)?,
                            Err(err) => return Some(Err(err)),
                        };
                        (out.min(back_recv), DODO_R_ABOVE_ONE, q)
                    }
                    core::cmp::Ordering::Equal => (back_recv, DODO_R_ONE, q),
                    core::cmp::Ordering::Greater => {
                        let rem = amount_in - back_pay;
                        let extra = match dodo_r_one_sell_base_u128(q0, q0, rem, i_price, k_u64)? {
                            Ok(val) => val,
                            Err(err) => return Some(Err(err)),
                        };
                        (back_recv.checked_add(extra)?, DODO_R_BELOW_ONE, q)
                    }
                }
            } else {
                // DODO_R_ONE or DODO_R_BELOW_ONE
                let out = match dodo_r_one_sell_base_u128(q0, q, amount_in, i_price, k_u64)? {
                    Ok(val) => val,
                    Err(err) => return Some(Err(err)),
                };
                (out, DODO_R_BELOW_ONE, q)
            }
        }
        SwapDirection::OneForZero => {
            if b == 0 {
                return Some(Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "DODO PMM has zero base reserve",
                }));
            }
            if view.r_state == DODO_R_BELOW_ONE {
                let back_pay = q0.saturating_sub(q);
                let back_recv = b.saturating_sub(b0);
                match amount_in.cmp(&back_pay) {
                    core::cmp::Ordering::Less => {
                        let q_next = q.checked_add(amount_in)?;
                        let out = match dodo_general_integrate_inv_price(
                            view.q0,
                            u128_to_u256(q_next),
                            view.reserve1,
                            view.guide_price_e18,
                            view.k_e18,
                        ) {
                            Ok(val) => u256_to_u128_opt(val)?,
                            Err(err) => return Some(Err(err)),
                        };
                        (out.min(back_recv), DODO_R_BELOW_ONE, b)
                    }
                    core::cmp::Ordering::Equal => (back_recv, DODO_R_ONE, b),
                    core::cmp::Ordering::Greater => {
                        let rem = amount_in - back_pay;
                        let extra = match dodo_r_one_sell_quote_u128(b0, b0, rem, i_price, k_u64)? {
                            Ok(val) => val,
                            Err(err) => return Some(Err(err)),
                        };
                        (back_recv.checked_add(extra)?, DODO_R_ABOVE_ONE, b)
                    }
                }
            } else {
                // DODO_R_ONE or DODO_R_ABOVE_ONE
                let out = match dodo_r_one_sell_quote_u128(b0, b, amount_in, i_price, k_u64)? {
                    Ok(val) => val,
                    Err(err) => return Some(Err(err)),
                };
                (out, DODO_R_ABOVE_ONE, b)
            }
        }
    };

    let lp_fee = dodo_mul_wad_up_u128_u64(gross_out, view.lp_fee_e18)?;
    let mt_fee = dodo_mul_wad_up_u128_u64(gross_out, view.mt_fee_e18)?;
    let total_fee = lp_fee.checked_add(mt_fee)?;
    let amount_out = gross_out.saturating_sub(total_fee);
    let total_deducted = amount_out.checked_add(mt_fee)?;
    if total_deducted >= reserve_out {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM swap cannot drain entire output reserve",
        }));
    }

    let (new_reserve0, new_reserve1) = match direction {
        SwapDirection::ZeroForOne => (b.checked_add(amount_in)?, q.checked_sub(total_deducted)?),
        SwapDirection::OneForZero => (b.checked_sub(total_deducted)?, q.checked_add(amount_in)?),
    };

    Some(Ok(ProactivePmmQuote {
        amount_in: amount_in_u256,
        amount_out: u128_to_u256(amount_out),
        fee_paid: u128_to_u256(total_fee),
        new_reserve0: u128_to_u256(new_reserve0),
        new_reserve1: u128_to_u256(new_reserve1),
        new_r_state,
        new_guide_price: view.guide_price_e18,
        estimated_gas: DODO_PMM_SWAP_GAS,
    }))
}

/// Exact DODO v2 DVM/DSP `PMMPricing` swap quote (`sellBase` / `sellQuote`).
fn quote_dodo_exact_in(
    view: &ProactivePmmView,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ProactivePmmQuote, ProtocolError> {
    let Some(k_u64) = u256_le_wad_u64(view.k_e18) else {
        return Err(ProtocolError::InvalidParameters(
            "DODO PMM curvature k must be <= 1e18",
        ));
    };
    let total_fee_rate = view
        .lp_fee_e18
        .checked_add(view.mt_fee_e18)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if total_fee_rate >= WAD_U64 {
        return Err(ProtocolError::InvalidParameters(
            "DODO PMM lp_fee + mt_fee must be < 1e18",
        ));
    }
    if view.r_state > DODO_R_BELOW_ONE {
        return Err(ProtocolError::InvalidParameters(
            "DODO PMM r_state must be 0 (ONE), 1 (ABOVE_ONE), or 2 (BELOW_ONE)",
        ));
    }

    if let Some(res) = quote_dodo_exact_in_u128(view, direction, amount_in, k_u64) {
        return res;
    }

    quote_dodo_exact_in_wide(view, direction, amount_in)
}

#[cold]
#[inline(never)]
#[expect(
    clippy::too_many_lines,
    reason = "complete 3-state (ONE / ABOVE_ONE / BELOW_ONE) DODO v2 PMM fallback for >u128 reserves"
)]
fn quote_dodo_exact_in_wide(
    view: &ProactivePmmView,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ProactivePmmQuote, ProtocolError> {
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

    let lp_fee = dodo_mul_wad_up_u64(gross_out, view.lp_fee_e18)?;
    let mt_fee = dodo_mul_wad_up_u64(gross_out, view.mt_fee_e18)?;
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

const DODO_WAD_U128: u128 = 1_000_000_000_000_000_000;
const DODO_FIVE_POW_18_U128: u128 = 3_814_697_265_625;

#[inline]
const fn dodo_mul_wad_down_u128(lhs: u128, rhs: u128) -> Option<u128> {
    if rhs == DODO_WAD_U128 {
        return Some(lhs);
    }
    let (hi, lo) = wide_mul_u128(lhs, rhs);
    if (hi >> 18) == 0 {
        let lo_n = (lo >> 18) | (hi << 110);
        return Some(div_5pow18_u128(lo_n));
    }
    None
}

#[inline]
fn dodo_mul_wad_up_u128_u64(amount: u128, rate_wad: u64) -> Option<u128> {
    if rate_wad == 0 || amount == 0 {
        return Some(0);
    }
    let (hi, lo) = wide_mul_u128(amount, u128::from(rate_wad));
    if (hi >> 18) == 0 {
        let lo_n = (lo >> 18) | (hi << 110);
        let q = div_5pow18_u128(lo_n);
        let exact =
            (lo & ((1u128 << 18) - 1)) == 0 && q.wrapping_mul(DODO_FIVE_POW_18_U128) == lo_n;
        return Some(if exact { q } else { q.wrapping_add(1) });
    }
    None
}

#[inline]
fn dodo_mul_wad_down_fast(a: U256, b: U256) -> Result<U256, ProtocolError> {
    if let (Some(a128), Some(b128)) = (u256_to_u128_opt(a), u256_to_u128_opt(b))
        && let Some(q) = dodo_mul_wad_down_u128(a128, b128)
    {
        return Ok(u128_to_u256(q));
    }
    mul_wad_down(a, b)
}

#[inline]
fn dodo_mul_wad_up_u64(amount: U256, rate_wad: u64) -> Result<U256, ProtocolError> {
    if rate_wad == 0 || u256_is_zero_fast(amount) {
        return Ok(U256::ZERO);
    }
    if let Some(a128) = u256_to_u128_opt(amount)
        && let Some(q) = dodo_mul_wad_up_u128_u64(a128, rate_wad)
    {
        return Ok(u128_to_u256(q));
    }
    mul_wad_up(amount, U256::from(rate_wad))
}

#[inline]
const fn dodo_split_u128_u64(v: u128) -> (u64, u64) {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = v.to_le_bytes();
    (
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
    )
}

#[inline]
fn dodo_u128_from_limbs(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

/// Exact widening product of two 128-bit unsigned integers represented as `U256`.
/// Never overflows because `(2^128 - 1)^2 < 2^256`.
#[inline]
fn dodo_mul_u128_limbs_to_u256(a0: u64, a1: u64, b0: u64, b1: u64) -> U256 {
    let (p00_lo, p00_hi) = dodo_split_u128_u64(u128::from(a0) * u128::from(b0));
    let (p01_lo, p01_hi) = dodo_split_u128_u64(u128::from(a0) * u128::from(b1));
    let (p10_lo, p10_hi) = dodo_split_u128_u64(u128::from(a1) * u128::from(b0));
    let (p11_lo, p11_hi) = dodo_split_u128_u64(u128::from(a1) * u128::from(b1));

    let mid1 = u128::from(p00_hi) + u128::from(p01_lo) + u128::from(p10_lo);
    let (l1, c1) = dodo_split_u128_u64(mid1);
    let mid2 = u128::from(c1) + u128::from(p01_hi) + u128::from(p10_hi) + u128::from(p11_lo);
    let (l2, c2) = dodo_split_u128_u64(mid2);
    let l3 = p11_hi.wrapping_add(c2);
    U256::from_limbs([p00_lo, l1, l2, l3])
}

/// Shared 2-tier zero-float exact fast path for DODO `_GeneralIntegrate` `base_term`:
/// `floor((V1 - V2) * ((WAD - k) + floor(k * V0^2 / (V1 * V2))) / WAD)` for `V1 > V2 > 0`.
///
/// - **Tier 1 (`u128` hardware path):** `v0, v1, v2 <= u64::MAX` (`bit_len <= 64`).
/// - **Tier 2 (`U256` 4-limb path):** `v0, v1, v2 <= u128::MAX` (`bit_len <= 128`).
/// - Returns `None` whenever any reserve exceeds `u128::MAX` or any intermediate exceeds
///   `U256::MAX`, falling back cleanly to [`dodo_general_integrate_base_term_u512`].
#[inline]
fn dodo_general_integrate_base_term_fast(v0: U256, v1: U256, v2: U256, k: U256) -> Option<U256> {
    let delta_v = v1.saturating_sub(v2);
    if k.is_zero() {
        return Some(delta_v);
    }

    let [v0_0, v0_1, v0_2, v0_3] = *v0.as_limbs();
    let [v1_0, v1_1, v1_2, v1_3] = *v1.as_limbs();
    let [v2_0, v2_1, v2_2, v2_3] = *v2.as_limbs();
    if (v0_2 | v0_3 | v1_2 | v1_3 | v2_2 | v2_3) != 0 {
        return None;
    }

    let (v0_sq, prod_v1_v2) = if (v0_1 | v1_1 | v2_1) == 0 {
        let v0_sq_128 = u128::from(v0_0) * u128::from(v0_0);
        let prod_v1_v2_128 = u128::from(v1_0) * u128::from(v2_0);
        let [k0, k1, k2, k3] = *k.as_limbs();
        if (k2 | k3) == 0 {
            let k_128 = dodo_u128_from_limbs(k0, k1);
            if let Some(k_v0_sq) = k_128.checked_mul(v0_sq_128) {
                let ratio_wad = k_v0_sq / prod_v1_v2_128;
                let one_minus_k = DODO_WAD_U128.saturating_sub(k_128);
                if let Some(factor_wad) = one_minus_k.checked_add(ratio_wad)
                    && let Some(num) = u128::from(v1_0.saturating_sub(v2_0)).checked_mul(factor_wad)
                {
                    return Some(U256::from(num / DODO_WAD_U128));
                }
            }
        }
        (U256::from(v0_sq_128), U256::from(prod_v1_v2_128))
    } else {
        (
            dodo_mul_u128_limbs_to_u256(v0_0, v0_1, v0_0, v0_1),
            dodo_mul_u128_limbs_to_u256(v1_0, v1_1, v2_0, v2_1),
        )
    };

    let ratio_wad = mul_div_down(k, v0_sq, prod_v1_v2).ok()?;
    let one_minus_k = WAD.saturating_sub(k);
    let factor_wad = one_minus_k.checked_add(ratio_wad)?;
    mul_wad_down(delta_v, factor_wad).ok()
}

/// Cold pure-`U512` fallback for DODO `_GeneralIntegrate` `base_term` when any reserve exceeds
/// `u128::MAX` or any intermediate exceeds `U256::MAX`.
#[cold]
#[inline(never)]
fn dodo_general_integrate_base_term_u512(
    v0: U256,
    v1: U256,
    v2: U256,
    k: U256,
) -> Result<U512, ProtocolError> {
    let delta_v = u256_to_u512(v1.saturating_sub(v2));
    let v0_512 = u256_to_u512(v0);
    let v1_512 = u256_to_u512(v1);
    let v2_512 = u256_to_u512(v2);
    let k_512 = u256_to_u512(k);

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
    mul_div_u512(delta_v, factor_wad, WAD_U512, Rounding::Down)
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
    if let Some(base_term) = dodo_general_integrate_base_term_fast(v0, v1, v2, k) {
        let [b0, b1, b2, b3] = *base_term.as_limbs();
        let [i0, i1, i2, i3] = *i_price.as_limbs();
        if (b2 | b3 | i2 | i3) == 0
            && let Some(prod) =
                dodo_u128_from_limbs(b0, b1).checked_mul(dodo_u128_from_limbs(i0, i1))
        {
            return Ok(U256::from(prod / DODO_WAD_U128));
        }
        return mul_wad_down(base_term, i_price);
    }
    let base_term = dodo_general_integrate_base_term_u512(v0, v1, v2, k)?;
    let out = mul_div_u512(base_term, u256_to_u512(i_price), WAD_U512, Rounding::Down)?;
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
    if let Some(base_term) = dodo_general_integrate_base_term_fast(v0, v1, v2, k) {
        let [b0, b1, b2, b3] = *base_term.as_limbs();
        let [i0, i1, i2, i3] = *i_price.as_limbs();
        if (b2 | b3 | i2 | i3) == 0 {
            let i_128 = dodo_u128_from_limbs(i0, i1);
            if i_128 == 0 {
                return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
            }
            if let Some(num) = dodo_u128_from_limbs(b0, b1).checked_mul(DODO_WAD_U128) {
                return Ok(U256::from(num / i_128));
            }
        }
        return div_wad_down(base_term, i_price);
    }
    let base_term = dodo_general_integrate_base_term_u512(v0, v1, v2, k)?;
    let out = mul_div_u512(base_term, WAD_U512, u256_to_u512(i_price), Rounding::Down)?;
    u512_to_u256(out)
}

#[cfg(test)]
mod dodo_general_integrate_parity_tests {
    use alloy_primitives::{U256, U512};
    use hpm_kernel::{KernelMathError, Rounding};
    use proptest::prelude::{Just, Strategy, prop_assert_eq, prop_oneof, proptest};

    use super::{dodo_general_integrate, dodo_general_integrate_inv_price};
    use crate::error::ProtocolError;
    use crate::math::fixed::{WAD, WAD_U512, mul_div_u512, u256_to_u512, u512_to_u256};

    /// Pure `U512` reference implementation of `_GeneralIntegrate` for 0-wei differential parity.
    fn ref_dodo_general_integrate_u512(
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

    /// Pure `U512` reference implementation of inverse `_GeneralIntegrate` for 0-wei differential parity.
    fn ref_dodo_general_integrate_inv_price_u512(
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

    fn outcome_key(res: &Result<U256, ProtocolError>) -> String {
        match res {
            Ok(v) => format!("Ok({v})"),
            Err(e) => format!("Err({e})"),
        }
    }

    fn assert_both_exact(v0: U256, v1: U256, v2: U256, i_price: U256, k: U256) {
        let got_fwd = dodo_general_integrate(v0, v1, v2, i_price, k);
        let ref_fwd = ref_dodo_general_integrate_u512(v0, v1, v2, i_price, k);
        assert_eq!(
            outcome_key(&got_fwd),
            outcome_key(&ref_fwd),
            "forward mismatch for v0={v0}, v1={v1}, v2={v2}, i={i_price}, k={k}"
        );

        let got_inv = dodo_general_integrate_inv_price(v0, v1, v2, i_price, k);
        let ref_inv = ref_dodo_general_integrate_inv_price_u512(v0, v1, v2, i_price, k);
        assert_eq!(
            outcome_key(&got_inv),
            outcome_key(&ref_inv),
            "inverse mismatch for v0={v0}, v1={v1}, v2={v2}, i={i_price}, k={k}"
        );
    }

    #[test]
    fn dodo_general_integrate_exact_zero_wei_boundary_matrix() {
        let u64_max = U256::from(u64::MAX);
        let u64_plus_1 = u64_max.saturating_add(U256::ONE);
        let u128_max = U256::from(u128::MAX);
        let u128_plus_1 = u128_max.saturating_add(U256::ONE);
        let huge_u256 = U256::from_limbs([
            0xffff_ffff_ffff_ffff,
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x0000_ffff_ffff_ffff,
        ]);

        let reserves = [
            U256::ZERO,
            U256::ONE,
            U256::from(2u64),
            U256::from(1_000_000u64),                  // 1 USDC (6 dec)
            U256::from(1_000_000_000_000u64),          // 1M USDC (6 dec)
            U256::from(100_000_000u64),                // 1 WBTC (8 dec)
            WAD,                                       // 1 ETH (18 dec)
            U256::from(50_000u64).saturating_mul(WAD), // 50k ETH (18 dec)
            u64_max,
            u64_plus_1,
            u128_max,
            u128_plus_1,
            huge_u256,
            U256::MAX,
        ];
        let k_vals = [
            U256::ZERO,
            U256::ONE,
            U256::from(100_000_000_000_000_000u64), // 0.1 WAD
            U256::from(500_000_000_000_000_000u64), // 0.5 WAD
            WAD.saturating_sub(U256::ONE),
            WAD,
            WAD.saturating_add(U256::ONE),
        ];
        let prices = [
            U256::ZERO,
            U256::ONE,
            U256::from(1_000_000u64),                 // 6-dec price scale
            U256::from(100_000_000u64),               // 8-dec price scale
            WAD,                                      // 1:1 WAD
            U256::from(3_250u64).saturating_mul(WAD), // ETH/USD
            u64_plus_1,
            u128_plus_1,
            U256::MAX,
        ];

        // Focused exhaustive equality/degenerate/scale cases: v1==v2, v0==v1, v0==v2, v2==0, overflow-to-fit.
        for &r in &reserves {
            for &k in &k_vals {
                for &p in &prices {
                    // v1 == v2
                    assert_both_exact(r, r, r, p, k);
                    // v0 == v1 (v1 > v2)
                    if r > U256::ONE {
                        assert_both_exact(r, r, r.saturating_sub(U256::ONE), p, k);
                        assert_both_exact(r, r, r / U256::from(2u64), p, k);
                    }
                    // v0 == v2 (v1 > v2)
                    if r < U256::MAX && r > U256::ZERO {
                        assert_both_exact(r, r.saturating_add(U256::ONE), r, p, k);
                    }
                    // v2 == 0 with v1 > 0
                    if r > U256::ZERO {
                        assert_both_exact(r, r, U256::ZERO, p, k);
                    }
                }
            }
        }

        // Cross-tier boundary combinations (Tier 1 <-> Tier 2 <-> U512 fallback, including
        // `base_term > U256::MAX` where scaling by tiny/huge `i_price` brings output back into U256).
        let boundary_triples = [
            (u64_max, u64_max, U256::ONE),
            (u64_plus_1, u64_plus_1, u64_max),
            (u64_max, u64_plus_1, U256::from(2u64)),
            (u128_max, u128_max, U256::ONE),
            (u128_max, U256::from(2u64), U256::ONE),
            (u128_max, U256::from(1_000u64), U256::ONE),
            (u128_plus_1, u128_plus_1, u128_max),
            (u128_plus_1, U256::from(1_000_000u64), U256::from(100u64)),
            (huge_u256, huge_u256, U256::from(1_000_000u64)),
            (U256::MAX, U256::MAX, U256::ONE),
            (
                U256::from(5_000_000_000_000u64),
                U256::from(5_200_000_000_000u64),
                U256::from(4_800_000_000_000u64),
            ),
            (
                U256::from(25_000u64).saturating_mul(WAD),
                U256::from(30_000u64).saturating_mul(WAD),
                U256::from(20_000u64).saturating_mul(WAD),
            ),
        ];
        for &(v0, v1, v2) in &boundary_triples {
            for &k in &k_vals {
                for &p in &prices {
                    assert_both_exact(v0, v1, v2, p, k);
                }
            }
        }
    }

    fn stratified_u256() -> impl Strategy<Value = U256> {
        prop_oneof![
            Just(U256::ZERO),
            Just(U256::ONE),
            Just(U256::from(u64::MAX)),
            Just(U256::from(u64::MAX).saturating_add(U256::ONE)),
            Just(U256::from(u128::MAX)),
            Just(U256::from(u128::MAX).saturating_add(U256::ONE)),
            Just(U256::MAX),
            // Tier 1 (6-dec, 8-dec, arbitrary u64)
            (0u64..=u64::MAX).prop_map(U256::from),
            // Tier 2 (18-dec, arbitrary u128)
            (0u128..=u128::MAX).prop_map(U256::from),
            // Tier 3 (full 256-bit)
            ([
                0u64..=u64::MAX,
                0u64..=u64::MAX,
                0u64..=u64::MAX,
                0u64..=u64::MAX
            ])
            .prop_map(U256::from_limbs),
        ]
    }

    fn stratified_k() -> impl Strategy<Value = U256> {
        prop_oneof![
            Just(U256::ZERO),
            Just(U256::ONE),
            Just(WAD.saturating_sub(U256::ONE)),
            Just(WAD),
            (0u64..=1_000_000_000_000_000_000u64).prop_map(U256::from),
        ]
    }

    proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(1024))]

        #[test]
        fn dodo_general_integrate_proptest_zero_wei_parity_all_tiers(
            v0 in stratified_u256(),
            v1 in stratified_u256(),
            v2 in stratified_u256(),
            i_price in stratified_u256(),
            k in stratified_k(),
        ) {
            let got_fwd = dodo_general_integrate(v0, v1, v2, i_price, k);
            let ref_fwd = ref_dodo_general_integrate_u512(v0, v1, v2, i_price, k);
            prop_assert_eq!(outcome_key(&got_fwd), outcome_key(&ref_fwd));

            let got_inv = dodo_general_integrate_inv_price(v0, v1, v2, i_price, k);
            let ref_inv = ref_dodo_general_integrate_inv_price_u512(v0, v1, v2, i_price, k);
            prop_assert_eq!(outcome_key(&got_inv), outcome_key(&ref_inv));
        }
    }
}

/// Pure `u128` fast path for `_ROneSellBaseToken` / `_RBelowSellBaseToken`.
#[inline]
fn dodo_r_one_sell_base_u128(
    q0: u128,
    q1: u128,
    pay_base: u128,
    i_price: u128,
    k_u64: u64,
) -> Option<Result<u128, ProtocolError>> {
    let u_val = dodo_mul_wad_down_u128(pay_base, i_price)?;
    dodo_solve_trade_for_output_u128(q0, q1, u_val, k_u64)
}

/// Pure `u128` fast path for `_ROneSellQuoteToken` / `_RAboveSellQuoteToken`.
#[inline]
fn dodo_r_one_sell_quote_u128(
    b0: u128,
    b1: u128,
    pay_quote: u128,
    i_price: u128,
    k_u64: u64,
) -> Option<Result<u128, ProtocolError>> {
    if i_price == 0 {
        return Some(Err(ProtocolError::Math(KernelMathError::DivisionByZero)));
    }
    let u_val = if i_price == DODO_WAD_U128 {
        pay_quote
    } else if let Some(prod) = pay_quote.checked_mul(DODO_WAD_U128) {
        prod / i_price
    } else {
        mul_div_floor_u128(pay_quote, DODO_WAD_U128, i_price).ok()?
    };
    dodo_solve_trade_for_output_u128(b0, b1, u_val, k_u64)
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
    let u = dodo_mul_wad_down_fast(pay_base, i_price)?;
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
    let u = if let (Some(p128), Some(i128)) =
        (u256_to_u128_opt(pay_quote), u256_to_u128_opt(i_price))
    {
        if i128 == 0 {
            return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
        }
        if i128 == DODO_WAD_U128 {
            pay_quote
        } else if let Some(prod) = p128.checked_mul(DODO_WAD_U128) {
            u128_to_u256(prod / i128)
        } else if let Ok(q) = mul_div_floor_u128(p128, DODO_WAD_U128, i128) {
            u128_to_u256(q)
        } else {
            div_wad_down(pay_quote, i_price)?
        }
    } else {
        div_wad_down(pay_quote, i_price)?
    };
    dodo_solve_trade_for_output(b0, b1, u, k)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuadSign {
    NonNegative,
    Negative,
}

#[inline]
const fn limbs_is_zero([l0, l1, l2, l3]: [u64; 4]) -> bool {
    (l0 | l1 | l2 | l3) == 0
}

#[inline]
const fn limbs_to_u128_opt([l0, l1, l2, l3]: [u64; 4]) -> Option<u128> {
    if (l2 | l3) == 0 {
        let [a0, a1, a2, a3, a4, a5, a6, a7] = l0.to_le_bytes();
        let [b0, b1, b2, b3, b4, b5, b6, b7] = l1.to_le_bytes();
        Some(u128::from_le_bytes([
            a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7,
        ]))
    } else {
        None
    }
}

#[inline]
const fn limbs_from_u128(val: u128) -> [u64; 4] {
    let (l0, l1) = dodo_split_u128_u64(val);
    [l0, l1, 0, 0]
}

#[inline]
const fn limbs_add_checked(lhs: [u64; 4], rhs: [u64; 4]) -> Option<[u64; 4]> {
    let (s0, c0) = lhs[0].overflowing_add(rhs[0]);
    let (s1a, c1a) = lhs[1].overflowing_add(rhs[1]);
    let (s1, c1b) = s1a.overflowing_add(if c0 { 1 } else { 0 });
    let (s2a, c2a) = lhs[2].overflowing_add(rhs[2]);
    let (s2, c2b) = s2a.overflowing_add(if c1a || c1b { 1 } else { 0 });
    let (s3a, c3a) = lhs[3].overflowing_add(rhs[3]);
    let (s3, c3b) = s3a.overflowing_add(if c2a || c2b { 1 } else { 0 });
    if c3a || c3b {
        None
    } else {
        Some([s0, s1, s2, s3])
    }
}

#[inline]
const fn limbs_sub_checked(lhs: [u64; 4], rhs: [u64; 4]) -> Option<[u64; 4]> {
    let (d0, b0) = lhs[0].overflowing_sub(rhs[0]);
    let (d1a, b1a) = lhs[1].overflowing_sub(rhs[1]);
    let (d1, b1b) = d1a.overflowing_sub(if b0 { 1 } else { 0 });
    let (d2a, b2a) = lhs[2].overflowing_sub(rhs[2]);
    let (d2, b2b) = d2a.overflowing_sub(if b1a || b1b { 1 } else { 0 });
    let (d3a, b3a) = lhs[3].overflowing_sub(rhs[3]);
    let (d3, b3b) = d3a.overflowing_sub(if b2a || b2b { 1 } else { 0 });
    if b3a || b3b {
        None
    } else {
        Some([d0, d1, d2, d3])
    }
}

#[inline]
const fn limbs_lt(lhs: [u64; 4], rhs: [u64; 4]) -> bool {
    if lhs[3] != rhs[3] {
        return lhs[3] < rhs[3];
    }
    if lhs[2] != rhs[2] {
        return lhs[2] < rhs[2];
    }
    if lhs[1] != rhs[1] {
        return lhs[1] < rhs[1];
    }
    lhs[0] < rhs[0]
}

#[inline]
const fn limbs_le(lhs: [u64; 4], rhs: [u64; 4]) -> bool {
    !limbs_lt(rhs, lhs)
}

#[inline]
const fn limbs_signed_diff(lhs: [u64; 4], rhs: [u64; 4]) -> (QuadSign, [u64; 4]) {
    if let Some(diff) = limbs_sub_checked(lhs, rhs) {
        (QuadSign::NonNegative, diff)
    } else if let Some(diff) = limbs_sub_checked(rhs, lhs) {
        (QuadSign::Negative, diff)
    } else {
        (QuadSign::NonNegative, [0; 4])
    }
}

#[inline]
fn limbs_bit_len([l0, l1, l2, l3]: [u64; 4]) -> usize {
    if l3 != 0 {
        256usize.saturating_sub(usize::try_from(l3.leading_zeros()).unwrap_or(0))
    } else if l2 != 0 {
        192usize.saturating_sub(usize::try_from(l2.leading_zeros()).unwrap_or(0))
    } else if l1 != 0 {
        128usize.saturating_sub(usize::try_from(l1.leading_zeros()).unwrap_or(0))
    } else {
        64usize.saturating_sub(usize::try_from(l0.leading_zeros()).unwrap_or(0))
    }
}

#[inline]
fn limbs_shr_low_u64(limbs: [u64; 4], shift: usize) -> u64 {
    let word = shift >> 6;
    if word >= 4 {
        return 0;
    }
    let bit = u32::try_from(shift & 63).unwrap_or(0);
    let lo = limbs.get(word).copied().unwrap_or(0);
    if bit == 0 {
        return lo;
    }
    let hi = limbs.get(word + 1).copied().unwrap_or(0);
    (lo >> bit) | (hi << (64 - bit))
}

#[inline]
fn limbs_shr_u128_opt(limbs: [u64; 4], shift: usize) -> Option<u128> {
    if limbs_bit_len(limbs).saturating_sub(shift) > 128 {
        return None;
    }
    let lo = limbs_shr_low_u64(limbs, shift);
    let hi = limbs_shr_low_u64(limbs, shift.saturating_add(64));
    Some(dodo_u128_from_limbs(lo, hi))
}

/// Exact `val * scalar` for 4-limb `[u64; 4]` and `u64` (1–2 `mulq`s when upper limbs are 0).
#[inline]
fn limbs_mul_u64_checked([x0, x1, x2, x3]: [u64; 4], scalar: u64) -> Option<[u64; 4]> {
    let s128 = u128::from(scalar);
    if (x2 | x3) == 0 {
        let p0 = u128::from(x0).wrapping_mul(s128);
        let (r0, c0) = dodo_split_u128_u64(p0);
        if x1 == 0 {
            return Some([r0, c0, 0, 0]);
        }
        let p1 = u128::from(x1)
            .wrapping_mul(s128)
            .wrapping_add(u128::from(c0));
        let (r1, c1) = dodo_split_u128_u64(p1);
        return Some([r0, r1, c1, 0]);
    }
    let p0 = u128::from(x0).wrapping_mul(s128);
    let (r0, c0) = dodo_split_u128_u64(p0);
    let p1 = u128::from(x1)
        .wrapping_mul(s128)
        .wrapping_add(u128::from(c0));
    let (r1, c1) = dodo_split_u128_u64(p1);
    let p2 = u128::from(x2)
        .wrapping_mul(s128)
        .wrapping_add(u128::from(c1));
    let (r2, c2) = dodo_split_u128_u64(p2);
    let p3 = u128::from(x3)
        .wrapping_mul(s128)
        .wrapping_add(u128::from(c2));
    let (r3, c3) = dodo_split_u128_u64(p3);
    if c3 != 0 {
        return None;
    }
    Some([r0, r1, r2, r3])
}

/// Exact `val * scalar` for `u128` and `u64` into `[u64; 4]` (never overflows).
#[inline]
fn mul_u128_u64_limbs(val: u128, scalar: u64) -> [u64; 4] {
    let (lo, hi) = dodo_split_u128_u64(val);
    let s128 = u128::from(scalar);
    let p0 = u128::from(lo).wrapping_mul(s128);
    if hi == 0 {
        return limbs_from_u128(p0);
    }
    let (r0, c0) = dodo_split_u128_u64(p0);
    let p1 = u128::from(hi)
        .wrapping_mul(s128)
        .wrapping_add(u128::from(c0));
    let (r1, c1) = dodo_split_u128_u64(p1);
    [r0, r1, c1, 0]
}

/// Exact `val^2` for `u128` into `[u64; 4]` (1 `mulq` when `val <= u64::MAX`, never overflows).
#[inline]
fn square_u128_limbs(val: u128) -> [u64; 4] {
    let (lo, hi) = dodo_split_u128_u64(val);
    if hi == 0 {
        return limbs_from_u128(u128::from(lo).wrapping_mul(u128::from(lo)));
    }
    let (p_hi, p_lo) = wide_mul_u128(val, val);
    let (l0, l1) = dodo_split_u128_u64(p_lo);
    let (l2, l3) = dodo_split_u128_u64(p_hi);
    [l0, l1, l2, l3]
}

/// Exact `lhs * rhs` for `[u64; 4]` and `u128`, avoiding 4x4 multiplication when upper limbs are 0.
#[inline]
fn limbs_mul_u128_checked(lhs: [u64; 4], rhs: u128) -> Option<[u64; 4]> {
    let (r_lo, r_hi) = dodo_split_u128_u64(rhs);
    if r_hi == 0 {
        return limbs_mul_u64_checked(lhs, r_lo);
    }
    if let Some(lhs128) = limbs_to_u128_opt(lhs) {
        let (p_hi, p_lo) = wide_mul_u128(lhs128, rhs);
        let (l0, l1) = dodo_split_u128_u64(p_lo);
        let (l2, l3) = dodo_split_u128_u64(p_hi);
        return Some([l0, l1, l2, l3]);
    }
    let lo_part = limbs_mul_u64_checked(lhs, r_lo)?;
    if lhs[3] != 0 {
        return None;
    }
    let hi_unshifted = limbs_mul_u64_checked([lhs[0], lhs[1], lhs[2], 0], r_hi)?;
    if hi_unshifted[3] != 0 {
        return None;
    }
    limbs_add_checked(
        lo_part,
        [0, hi_unshifted[0], hi_unshifted[1], hi_unshifted[2]],
    )
}

#[derive(Clone, Copy)]
struct DodoQuadU256 {
    coeff_a: u64,
    coeff_a_limbs: [u64; 4],
    two_a: u64,
    two_a_limbs: [u64; 4],
    b_sign: QuadSign,
    b_abs: [u64; 4],
    coeff_c: [u64; 4],
}

impl DodoQuadU256 {
    /// Evaluates `f(val) = a * val^2 + b * val - c` for `val: u128` in pure inline `[u64; 4]`.
    #[inline]
    fn eval_u128(&self, val: u128) -> Option<(QuadSign, [u64; 4])> {
        let val_sq = square_u128_limbs(val);
        let term_a = limbs_mul_u64_checked(val_sq, self.coeff_a)?;
        let term_b = limbs_mul_u128_checked(self.b_abs, val)?;
        match self.b_sign {
            QuadSign::Negative => {
                let neg = limbs_add_checked(term_b, self.coeff_c)?;
                Some(limbs_signed_diff(term_a, neg))
            }
            QuadSign::NonNegative => {
                let pos = limbs_add_checked(term_a, term_b)?;
                Some(limbs_signed_diff(pos, self.coeff_c))
            }
        }
    }

    /// Computes a ~60-bit accurate `u128` seed for the unique positive root of
    /// `a * val^2 + b * val - c = 0` using one `u128::isqrt` and the cancellation-free
    /// conjugate formula `2*c / (sqrt(b^2 + 4*a*c) + b)` when `b >= 0`.
    #[inline]
    fn seed_u128(&self, upper: u128) -> Option<u128> {
        let leading_bits =
            64usize.saturating_sub(usize::try_from(self.coeff_a.leading_zeros()).unwrap_or(0));
        let b_bits = limbs_bit_len(self.b_abs);
        let c_bits = limbs_bit_len(self.coeff_c);
        let prod_bits = leading_bits.saturating_add(c_bits).saturating_add(2);
        let half_bits = b_bits.max(prod_bits.div_ceil(2));
        let shift = half_bits.saturating_sub(62);

        let b_scaled = limbs_shr_low_u64(self.b_abs, shift);
        let b_sq = u128::from(b_scaled).wrapping_mul(u128::from(b_scaled));

        let four_a = 4u64.wrapping_mul(self.coeff_a);
        let c_shift = c_bits.saturating_sub(64);
        let c_top = limbs_shr_low_u64(self.coeff_c, c_shift);
        let prod_ac = u128::from(four_a).wrapping_mul(u128::from(c_top));
        let two_shift = shift.saturating_mul(2);
        let four_ac_scaled = if two_shift >= c_shift {
            let diff = two_shift.saturating_sub(c_shift);
            if diff >= 128 { 0 } else { prod_ac >> diff }
        } else {
            let diff = c_shift.saturating_sub(two_shift);
            if diff >= 128 {
                return None;
            }
            prod_ac << diff
        };

        let disc_scaled = b_sq.wrapping_add(four_ac_scaled);
        let sqrt_scaled = disc_scaled.isqrt();
        let sum_scaled = sqrt_scaled.wrapping_add(u128::from(b_scaled));
        if sum_scaled == 0 {
            return None;
        }

        let raw = match self.b_sign {
            QuadSign::Negative => {
                let denom = u128::from(self.two_a);
                if shift == 0 {
                    sum_scaled / denom
                } else if shift <= 63 {
                    (sum_scaled << shift) / denom
                } else {
                    let rem_shift = shift - 63;
                    let q_hi = (sum_scaled << 63) / denom;
                    if rem_shift >= 128 {
                        upper
                    } else {
                        q_hi.checked_shl(u32::try_from(rem_shift).ok()?)
                            .unwrap_or(upper)
                    }
                }
            }
            QuadSign::NonNegative => {
                let two_c_bits = c_bits.saturating_add(1);
                if two_c_bits <= shift {
                    1
                } else if two_c_bits - shift <= 127 {
                    let num128 = if shift == 0 {
                        limbs_to_u128_opt(self.coeff_c)?.checked_shl(1)?
                    } else {
                        limbs_shr_u128_opt(self.coeff_c, shift - 1)?
                    };
                    num128 / sum_scaled
                } else {
                    let extra = (two_c_bits - shift) - 126;
                    let num128 = limbs_shr_u128_opt(self.coeff_c, shift + extra - 1)?;
                    let q_hi = num128 / sum_scaled;
                    if extra >= 128 {
                        upper
                    } else {
                        q_hi.checked_shl(u32::try_from(extra).ok()?)
                            .unwrap_or(upper)
                    }
                }
            }
        };

        Some(raw.clamp(1, upper))
    }

    /// Certifies and returns the exact integer `v2 = min { v >= 1 : f(v) >= 0 }` using the
    /// already-evaluated `(f_sign, f_abs)` and `two_a_v = 2*a*root` with zero extra `eval` calls
    /// on the common `+-1` case.
    #[inline]
    fn certify_from_eval(
        &self,
        mut root: u128,
        upper: u128,
        f_sign: QuadSign,
        mut f_abs: [u64; 4],
        two_a_v: [u64; 4],
    ) -> Option<u128> {
        if f_sign == QuadSign::Negative {
            let two_v_plus_1_a = limbs_add_checked(two_a_v, self.coeff_a_limbs)?;
            let step_up_opt = match self.b_sign {
                QuadSign::NonNegative => limbs_add_checked(two_v_plus_1_a, self.b_abs),
                QuadSign::Negative => limbs_sub_checked(two_v_plus_1_a, self.b_abs),
            };
            if let Some(mut step_up) = step_up_opt {
                for _ in 0..8 {
                    if root >= upper {
                        return None;
                    }
                    root = root.checked_add(1)?;
                    if !limbs_lt(step_up, f_abs) {
                        return Some(root);
                    }
                    f_abs = limbs_sub_checked(f_abs, step_up)?;
                    step_up = limbs_add_checked(step_up, self.two_a_limbs)?;
                }
                return None;
            }
            for _ in 0..8 {
                if root >= upper {
                    return None;
                }
                root = root.checked_add(1)?;
                let (next_sign, _) = self.eval_u128(root)?;
                if next_sign == QuadSign::NonNegative {
                    return Some(root);
                }
            }
            return None;
        }

        let two_v_minus_1_a = limbs_sub_checked(two_a_v, self.coeff_a_limbs)?;
        let mut step = match self.b_sign {
            QuadSign::Negative => limbs_sub_checked(two_v_minus_1_a, self.b_abs)?,
            QuadSign::NonNegative => limbs_add_checked(two_v_minus_1_a, self.b_abs)?,
        };
        for _ in 0..8 {
            if root <= 1 || limbs_lt(f_abs, step) {
                return Some(root);
            }
            root -= 1;
            f_abs = limbs_sub_checked(f_abs, step)?;
            if root <= 1 {
                return Some(root);
            }
            if limbs_le(step, self.two_a_limbs) {
                let (prev_sign, _) = self.eval_u128(root - 1)?;
                return (prev_sign == QuadSign::Negative).then_some(root);
            }
            step = limbs_sub_checked(step, self.two_a_limbs)?;
        }
        None
    }

    /// Runs 0–2 shifted integer Newton steps from `seed_u128` and certifies exact `v2`.
    #[inline]
    fn solve_u128(&self, upper: u128) -> Option<u128> {
        let mut root = self.seed_u128(upper)?;
        let (mut f_sign, mut f_abs) = self.eval_u128(root)?;
        if limbs_is_zero(f_abs) {
            return Some(root);
        }
        let mut two_a_v = mul_u128_u64_limbs(root, self.two_a);

        for _ in 0..3 {
            let deriv = match self.b_sign {
                QuadSign::Negative => {
                    if limbs_le(two_a_v, self.b_abs) {
                        let (vq, _) = div_rem_u256_by_u64(U256::from_limbs(self.b_abs), self.two_a);
                        let vq128 = u256_to_u128_opt(vq)?;
                        root = vq128.saturating_add(2).min(upper);
                        let (next_sign, next_abs) = self.eval_u128(root)?;
                        f_sign = next_sign;
                        f_abs = next_abs;
                        if limbs_is_zero(f_abs) {
                            return Some(root);
                        }
                        two_a_v = mul_u128_u64_limbs(root, self.two_a);
                        continue;
                    }
                    limbs_sub_checked(two_a_v, self.b_abs)?
                }
                QuadSign::NonNegative => limbs_add_checked(two_a_v, self.b_abs)?,
            };
            if limbs_le(f_abs, deriv) {
                break;
            }
            let d_shift = limbs_bit_len(deriv).saturating_sub(63);
            let d64 = limbs_shr_low_u64(deriv, d_shift);
            if d64 == 0 {
                return None;
            }
            let delta = limbs_shr_u128_opt(f_abs, d_shift).map_or_else(
                || u256_to_u128_opt(U256::from_limbs(f_abs) / U256::from_limbs(deriv)),
                |f128| Some(f128 / u128::from(d64)),
            )?;
            if delta == 0 {
                break;
            }
            root = match f_sign {
                QuadSign::Negative => root.saturating_add(delta).min(upper),
                QuadSign::NonNegative => root.saturating_sub(delta).max(1),
            };
            let (next_sign, next_abs) = self.eval_u128(root)?;
            f_sign = next_sign;
            f_abs = next_abs;
            if limbs_is_zero(f_abs) {
                return Some(root);
            }
            two_a_v = mul_u128_u64_limbs(root, self.two_a);
        }

        self.certify_from_eval(root, upper, f_sign, f_abs, two_a_v)
    }
}

/// Zero-`U512`, zero-float, zero-`bcmp` exact quadratic root solver when `0 < k < WAD`,
/// `v0, v1, u <= u128::MAX`, and `a*v^2`, `b*v`, `c = k*v0^2` fit in 256 bits.
#[inline]
fn dodo_solve_quadratic_u128(
    v0: u128,
    v1: u128,
    u_val: u128,
    k_u64: u64,
    one_minus_k_u64: u64,
) -> Option<u128> {
    let coeff_a = one_minus_k_u64;
    let two_a = 2u64.wrapping_mul(coeff_a);

    let v0_sq = square_u128_limbs(v0);
    let coeff_c = limbs_mul_u64_checked(v0_sq, k_u64)?;
    let k_v0_sq_div_v1 = if v0 == v1 {
        mul_u128_u64_limbs(v0, k_u64)
    } else if let Some(c128) = limbs_to_u128_opt(coeff_c) {
        let q = c128 / v1;
        let rem = c128.wrapping_sub(q.wrapping_mul(v1));
        limbs_from_u128(if rem == 0 { q } else { q.checked_add(1)? })
    } else {
        let (quot, rem) = U256::from_limbs(coeff_c).div_rem(u128_to_u256(v1));
        if u256_is_zero_fast(rem) {
            *quot.as_limbs()
        } else {
            limbs_add_checked(*quot.as_limbs(), [1, 0, 0, 0])?
        }
    };

    let b_pos = limbs_add_checked(mul_u128_u64_limbs(u_val, WAD_U64), k_v0_sq_div_v1)?;
    let b_neg = mul_u128_u64_limbs(v1, coeff_a);
    let (b_sign, b_abs) = limbs_signed_diff(b_pos, b_neg);

    let quad = DodoQuadU256 {
        coeff_a,
        coeff_a_limbs: [coeff_a, 0, 0, 0],
        two_a,
        two_a_limbs: [two_a, 0, 0, 0],
        b_sign,
        b_abs,
        coeff_c,
    };

    let exact_v2 = quad.solve_u128(v1)?;
    Some(v1.saturating_sub(exact_v2))
}

/// Pure `u128` fast path for [`dodo_solve_trade_for_output`] (zero `bcmp` / `ruint` overhead).
#[inline]
fn dodo_solve_trade_for_output_u128(
    v0: u128,
    v1: u128,
    u_val: u128,
    k_u64: u64,
) -> Option<Result<u128, ProtocolError>> {
    if u_val == 0 {
        return Some(Ok(0));
    }
    if v1 == 0 {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM reserve V1 == 0",
        }));
    }
    if k_u64 == 0 {
        if u_val >= v1 {
            return Some(Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "DODO k=0 flat PMM swap exceeds output reserve",
            }));
        }
        return Some(Ok(u_val));
    }
    if v0 == 0 {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM target reserve V0 == 0",
        }));
    }

    if k_u64 == WAD_U64 {
        if v0 == v1
            && let Some(denom) = v0.checked_add(u_val)
        {
            if v0 <= u128::from(u64::MAX) {
                let prod = v0.wrapping_mul(v0);
                let q = prod / denom;
                let rem = prod.wrapping_sub(q.wrapping_mul(denom));
                let v2 = if rem == 0 { q } else { q.wrapping_add(1) };
                return Some(Ok(v0.saturating_sub(v2)));
            }
            if let Ok(q) = mul_div_floor_u128(v0, v0, denom) {
                let v2 = if wide_mul_u128(q, denom) < wide_mul_u128(v0, v0) {
                    q.wrapping_add(1)
                } else {
                    q
                };
                return Some(Ok(v0.saturating_sub(v2)));
            }
        }
        return None;
    }

    let one_minus_k_u64 = WAD_U64.saturating_sub(k_u64);
    dodo_solve_quadratic_u128(v0, v1, u_val, k_u64, one_minus_k_u64).map(Ok)
}

/// Solves `(V1 - V2) * (1 - k + k * V0^2 / (V1 * V2)) = u` for `V2` (rounded UP) and returns
/// `V1 - V2` (rounded DOWN).
fn dodo_solve_trade_for_output(
    v0: U256,
    v1: U256,
    u: U256,
    k: U256,
) -> Result<U256, ProtocolError> {
    if let (Some(v0_128), Some(v1_128), Some(u_128), Some(k_u64)) = (
        u256_to_u128_opt(v0),
        u256_to_u128_opt(v1),
        u256_to_u128_opt(u),
        u256_le_wad_u64(k),
    ) && let Some(res) = dodo_solve_trade_for_output_u128(v0_128, v1_128, u_128, k_u64)
    {
        return res.map(u128_to_u256);
    }

    if u256_is_zero_fast(u) {
        return Ok(U256::ZERO);
    }
    if u256_is_zero_fast(v1) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM reserve V1 == 0",
        });
    }
    // Special case k == 0: flat linear price V2 = V1 - u.
    if u256_is_zero_fast(k) {
        if u >= v1 {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "DODO k=0 flat PMM swap exceeds output reserve",
            });
        }
        return Ok(u);
    }
    if u256_is_zero_fast(v0) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "DODO PMM target reserve V0 == 0",
        });
    }

    // Special case k == WAD: pure constant product V2 = ceil(V0^2 * V1 / (V0^2 + u * V1)).
    if k == WAD {
        if let Some(v0_sq) = v0.checked_mul(v0)
            && let Some(u_v1) = u.checked_mul(v1)
            && let Some(denom) = v0_sq.checked_add(u_v1)
            && let Ok(v2) = mul_div_up(v0_sq, v1, denom)
        {
            return Ok(v1.saturating_sub(v2));
        }
        return dodo_solve_k_wad_u512(v0, v1, u);
    }

    let one_minus_k_u64 = WAD_U64.saturating_sub(k.as_limbs()[0]);
    dodo_solve_quadratic_u512(v0, v1, u, k, one_minus_k_u64)
}

#[cold]
#[inline(never)]
fn dodo_solve_k_wad_u512(v0: U256, v1: U256, u: U256) -> Result<U256, ProtocolError> {
    let v0_512 = u256_to_u512(v0);
    let v1_512 = u256_to_u512(v1);
    let u_512 = u256_to_u512(u);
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
    Ok(v1.saturating_sub(v2))
}

#[cold]
#[inline(never)]
fn dodo_solve_quadratic_u512(
    v0: U256,
    v1: U256,
    u: U256,
    k: U256,
    one_minus_k_u64: u64,
) -> Result<U256, ProtocolError> {
    let v0_512 = u256_to_u512(v0);
    let v1_512 = u256_to_u512(v1);
    let u_512 = u256_to_u512(u);
    let k_512 = u256_to_u512(k);
    let one_minus_k = U512::from(one_minus_k_u64);
    let v0_sq_opt = v0.checked_mul(v0);
    let k_v0_sq_div_v1 = if let Some(v0_sq_256) = v0_sq_opt
        && let Ok(res_256) = mul_div_up(k, v0_sq_256, v1)
    {
        u256_to_u512(res_256)
    } else {
        mul_div_u512(
            k_512,
            v0_512
                .checked_mul(v0_512)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
            v1_512,
            Rounding::Up,
        )?
    };
    let b_pos = u_512
        .checked_mul(WAD_U512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_add(k_v0_sq_div_v1)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let b_neg = one_minus_k
        .checked_mul(v1_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let b_i = I512::try_from(b_pos)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
        .checked_sub(
            I512::try_from(b_neg).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
        )
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let b_abs = b_i.unsigned_abs();
    let b_sq = b_abs
        .checked_mul(b_abs)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let four_a_k = U512::from(
        4u128
            .wrapping_mul(u128::from(one_minus_k_u64))
            .wrapping_mul(u128::from(k.as_limbs()[0])),
    );
    let v0_sq = if let Some(v0_sq_256) = v0_sq_opt {
        u256_to_u512(v0_sq_256)
    } else {
        v0_512
            .checked_mul(v0_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
    };
    let four_ac = four_a_k
        .checked_mul(v0_sq)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let disc = b_sq
        .checked_add(four_ac)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let sqrt_disc = isqrt_u512_ceil_fast(disc);
    let numer = if b_i.is_negative() {
        sqrt_disc
            .checked_add(b_abs)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
    } else {
        sqrt_disc.saturating_sub(b_abs)
    };
    let two_a_u64 = 2u64.wrapping_mul(one_minus_k_u64);
    let v2_512 = div_ceil_u512_by_u64(numer, two_a_u64)?;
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
    base_unit: u64,
    quote_unit: u64,
    price_unit: u64,
    base_decimals: u8,
    quote_decimals: u8,
    oracle_decimals: u8,
    fee_wad: u64,
    spread: u64,
    coeff: u64,
    max_gamma: u64,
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
        let fee_wad_u128 = terms.fee_rate_e5.map_or_else(
            || u128::from(view.lp_fee_e18).wrapping_add(u128::from(view.mt_fee_e18)),
            |rate| u128::from(rate).wrapping_mul(10_000_000_000_000u128),
        );
        if view.guide_price_e18.is_zero() || fee_wad_u128 >= u128::from(WAD_U64) {
            return Err(ProtocolError::InvalidParameters(
                "invalid WooPPV2 price or fee",
            ));
        }
        let fee_wad = split_u128(fee_wad_u128).0;
        Ok(Self {
            reserve: view.reserve0,
            price: view.guide_price_e18,
            base_unit: woofi_decimal_unit(terms.base_decimals)?,
            quote_unit: woofi_decimal_unit(terms.quote_decimals)?,
            price_unit: woofi_decimal_unit(terms.oracle_decimals)?,
            base_decimals: terms.base_decimals,
            quote_decimals: terms.quote_decimals,
            oracle_decimals: terms.oracle_decimals,
            fee_wad,
            spread: view.spread_e18,
            coeff: view.coeff_e18,
            max_gamma: view.max_gamma_e18,
            max_notional_swap: terms.max_notional_swap,
        })
    }

    fn try_sell_base_u256(self, amount: U256) -> Option<Result<(U256, U256), ProtocolError>> {
        let priced_base = amount.checked_mul(self.price)?;
        let notional_num = mul_div_u256_by_pow10(
            priced_base,
            self.quote_unit,
            self.base_decimals,
            self.base_unit,
        )
        .ok()?;
        let notional = div_u256_by_pow10(notional_num, self.oracle_decimals, self.price_unit);
        if let Err(err) = self.verify_notional_u256(notional) {
            return Some(Err(err));
        }
        let gamma_num = mul_div_u256_by_pow10(
            priced_base,
            self.coeff,
            self.oracle_decimals,
            self.price_unit,
        )
        .ok()?;
        let gamma_u256 = div_u256_by_pow10(gamma_num, self.base_decimals, self.base_unit);
        let (price_factor, swap_factor) = match self.factors_u64(gamma_u256) {
            Ok(factors) => factors,
            Err(err) => return Some(Err(err)),
        };
        let scaled_quote = mul_div_u256_by_pow10(
            priced_base,
            self.quote_unit,
            self.oracle_decimals,
            self.price_unit,
        )
        .ok()?;
        let out_num = mul_div_u256_by_pow10(scaled_quote, swap_factor, 18, WAD_U64).ok()?;
        let out = div_u256_by_pow10(out_num, self.base_decimals, self.base_unit);
        let post_price = mul_div_u256_by_pow10(self.price, price_factor, 18, WAD_U64).ok()?;
        Some(Ok((out, post_price)))
    }

    fn sell_base(self, amount: U256) -> Result<(U256, U256), ProtocolError> {
        if let Some(res) = self.try_sell_base_u256(amount) {
            return res;
        }
        let overflow = ProtocolError::Math(KernelMathError::Overflow);
        let price = u256_to_u512(self.price);
        let base_unit = U512::from(self.base_unit);
        let quote_unit = U512::from(self.quote_unit);
        let price_unit = U512::from(self.price_unit);
        let priced_base = u256_to_u512(amount).checked_mul(price).ok_or(overflow)?;
        let notional =
            mul_div_u512(priced_base, quote_unit, base_unit, Rounding::Down)? / price_unit;
        self.verify_notional(notional)?;
        let gamma = mul_div_u512(
            priced_base,
            U512::from(self.coeff),
            price_unit,
            Rounding::Down,
        )? / base_unit;
        let (price_factor, swap_factor) = self.factors(gamma)?;
        let scaled_quote = mul_div_u512(priced_base, quote_unit, price_unit, Rounding::Down)?;
        let out = mul_div_u512(scaled_quote, swap_factor, WAD_U512, Rounding::Down)? / base_unit;
        let post_price = mul_div_u512(price, price_factor, WAD_U512, Rounding::Down)?;
        Ok((u512_to_u256(out)?, u512_to_u256(post_price)?))
    }

    fn sell_quote(self, amount: U256) -> Result<(U256, U256), ProtocolError> {
        self.verify_notional_u256(amount)?;
        if let Ok(gamma_u256) =
            mul_div_u256_by_pow10(amount, self.coeff, self.quote_decimals, self.quote_unit)
        {
            let (price_factor, swap_factor) = self.factors_u64(gamma_u256)?;
            if let Some(input_base) = amount.checked_mul(U256::from(self.base_unit))
                && let Ok(scaled_base) =
                    mul_div_down(input_base, U256::from(self.price_unit), self.price)
                && let Ok(out_num) = mul_div_u256_by_pow10(scaled_base, swap_factor, 18, WAD_U64)
                && let Ok(post_price) = mul_div_u256_by_u64(self.price, WAD_U64, price_factor)
            {
                let out = div_u256_by_pow10(out_num, self.quote_decimals, self.quote_unit);
                return Ok((out, post_price));
            }
        }
        let input = u256_to_u512(amount);
        let gamma = mul_div_u512(
            input,
            U512::from(self.coeff),
            U512::from(self.quote_unit),
            Rounding::Down,
        )?;
        let (price_factor, swap_factor) = self.factors(gamma)?;
        let price = u256_to_u512(self.price);
        let scaled_base = mul_div_u512(
            input
                .checked_mul(U512::from(self.base_unit))
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
            U512::from(self.price_unit),
            price,
            Rounding::Down,
        )?;
        let out = mul_div_u512(scaled_base, swap_factor, WAD_U512, Rounding::Down)?
            / U512::from(self.quote_unit);
        let post_price = mul_div_u512(price, WAD_U512, price_factor, Rounding::Down)?;
        Ok((u512_to_u256(out)?, u512_to_u256(post_price)?))
    }

    fn factors_u64(self, gamma: U256) -> Result<(u64, u64), ProtocolError> {
        if gamma > U256::from(self.max_gamma) {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "WooPPV2 gamma exceeds maxGamma",
            });
        }
        let gamma_u64 = gamma.as_limbs()[0];
        let price_factor = WAD_U64.saturating_sub(gamma_u64);
        let swap_factor = price_factor.checked_sub(self.spread);
        match swap_factor {
            Some(factor) if price_factor != 0 => Ok((price_factor, factor)),
            _ => Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "WooPPV2 spread + gamma exceeds available price impact",
            }),
        }
    }

    fn factors(self, gamma: U512) -> Result<(U512, U512), ProtocolError> {
        if gamma > U512::from(self.max_gamma) {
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

    fn verify_notional_u256(self, notional: U256) -> Result<(), ProtocolError> {
        if self.max_notional_swap.is_some_and(|max| notional > max) {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "WooPPV2 notional exceeds maxNotionalSwap",
            });
        }
        Ok(())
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

fn woofi_decimal_unit(decimals: u8) -> Result<u64, ProtocolError> {
    // WooPPV2 stores all three powers of ten as uint64.
    10u64
        .checked_pow(u32::from(decimals))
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
            let fee = mul_div_u256_by_pow10(gross_quote, base.fee_wad, 18, WAD_U64)?;
            (
                gross_quote - fee,
                fee,
                woofi_reserve_add(base.reserve, amount_in)?,
                woofi_reserve_sub(view.reserve1, gross_quote)?,
                price,
            )
        }
        SwapDirection::OneForZero => {
            let fee = mul_div_u256_by_pow10(amount_in, base.fee_wad, 18, WAD_U64)?;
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
    let fee_paid = mul_div_u256_by_pow10(
        gross_quote,
        base_in.fee_wad.max(base_out.fee_wad),
        18,
        WAD_U64,
    )?;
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

#[cfg(test)]
mod pmm_fast_parity_tests {
    use alloy_primitives::{U256, U512};
    use hpm_kernel::Rounding;
    use hpm_pool_state::PmmFlavor;
    use proptest::prelude::Strategy as _;

    use super::{
        ProactivePmmView, WAD_U512, WooFiTerms, dodo_solve_trade_for_output, isqrt_u512_ceil_fast,
        quote_pmm_exact_in, quote_woofi_base_to_base,
    };
    use crate::math::clmm::SwapDirection;
    use crate::math::fixed::{WAD, isqrt_u512_ceil, mul_div_u512, u256_to_u512, u512_to_u256};

    fn ref_woofi_sell_base(view: &ProactivePmmView, amount: U256) -> (U256, U256, U256) {
        let terms = view.woofi.unwrap();
        let base_u = U512::from(10u64.pow(u32::from(terms.base_decimals)));
        let quote_u = U512::from(10u64.pow(u32::from(terms.quote_decimals)));
        let price_u = U512::from(10u64.pow(u32::from(terms.oracle_decimals)));
        let price = u256_to_u512(view.guide_price_e18);
        let priced = u256_to_u512(amount) * price;
        let gamma = mul_div_u512(priced, U512::from(view.coeff_e18), price_u, Rounding::Down)
            .unwrap()
            / base_u;
        let pf = WAD_U512 - gamma;
        let sf = pf - U512::from(view.spread_e18);
        let scaled = mul_div_u512(priced, quote_u, price_u, Rounding::Down).unwrap();
        let gross =
            u512_to_u256(mul_div_u512(scaled, sf, WAD_U512, Rounding::Down).unwrap() / base_u)
                .unwrap();
        let post_p =
            u512_to_u256(mul_div_u512(price, pf, WAD_U512, Rounding::Down).unwrap()).unwrap();
        let fee_wad = U256::from(terms.fee_rate_e5.unwrap()) * U256::from(10_000_000_000_000u64);
        let fee = crate::math::fixed::mul_wad_down(gross, fee_wad).unwrap();
        (gross - fee, fee, post_p)
    }

    fn ref_woofi_sell_quote(view: &ProactivePmmView, amount: U256) -> (U256, U256, U256) {
        let terms = view.woofi.unwrap();
        let base_u = U512::from(10u64.pow(u32::from(terms.base_decimals)));
        let quote_u = U512::from(10u64.pow(u32::from(terms.quote_decimals)));
        let price_u = U512::from(10u64.pow(u32::from(terms.oracle_decimals)));
        let fee_wad = U256::from(terms.fee_rate_e5.unwrap()) * U256::from(10_000_000_000_000u64);
        let fee = crate::math::fixed::mul_wad_down(amount, fee_wad).unwrap();
        let net = u256_to_u512(amount - fee);
        let gamma = mul_div_u512(net, U512::from(view.coeff_e18), quote_u, Rounding::Down).unwrap();
        let pf = WAD_U512 - gamma;
        let sf = pf - U512::from(view.spread_e18);
        let price = u256_to_u512(view.guide_price_e18);
        let scaled = mul_div_u512(net * base_u, price_u, price, Rounding::Down).unwrap();
        let out =
            u512_to_u256(mul_div_u512(scaled, sf, WAD_U512, Rounding::Down).unwrap() / quote_u)
                .unwrap();
        let post_p =
            u512_to_u256(mul_div_u512(price, WAD_U512, pf, Rounding::Down).unwrap()).unwrap();
        (out, fee, post_p)
    }

    #[test]
    fn isqrt_u512_ceil_fast_matches_reference_at_boundaries() {
        let mut samples = vec![
            U512::ZERO,
            U512::ONE,
            U512::from(2u64),
            U512::from(3u64),
            U512::from(4u64),
            U512::from(u64::MAX),
            U512::from(u128::MAX),
            u256_to_u512(U256::MAX),
            U512::MAX,
        ];
        for shift in [31usize, 63, 64, 127, 128, 199, 255] {
            let k = (U512::ONE << shift) + U512::from(13u64);
            let sq = k * k;
            samples.push(sq - U512::ONE);
            samples.push(sq);
            samples.push(sq + U512::ONE);
        }
        for n in samples {
            let fast = isqrt_u512_ceil_fast(n);
            if n == U512::MAX {
                assert_eq!(fast, U512::ONE << 256usize);
            } else {
                assert_eq!(fast, isqrt_u512_ceil(n), "mismatch at n={n}");
            }
        }
    }

    #[test]
    fn woofi_fast_and_u512_fallback_match_reference_across_all_decimals() {
        for dec in 0u8..=18 {
            let unit = U256::from(10u64.pow(u32::from(dec)));
            let quote_dec = (dec + 6) % 19;
            let oracle_dec = (dec + 8) % 19;
            let quote_unit = U256::from(10u64.pow(u32::from(quote_dec)));
            let price_unit = U256::from(10u64.pow(u32::from(oracle_dec)));
            let view = ProactivePmmView {
                flavor: PmmFlavor::WooFiSpmm,
                reserve0: U256::from(1_000_000u64) * unit,
                reserve1: U256::from(1_000_000_000u64) * quote_unit,
                guide_price_e18: U256::from(2u64) * price_unit,
                k_e18: U256::ZERO,
                b0: U256::ZERO,
                q0: U256::ZERO,
                r_state: 0,
                lp_fee_e18: 0,
                mt_fee_e18: 0,
                spread_e18: 100_000_000_000_000,
                coeff_e18: 10_000_000_000,
                max_gamma_e18: 100_000_000_000_000_000,
                woofi: Some(WooFiTerms {
                    base_decimals: dec,
                    quote_decimals: quote_dec,
                    oracle_decimals: oracle_dec,
                    fee_rate_e5: Some(25),
                    max_notional_swap: None,
                }),
            };
            let dx_base = U256::from(17u64) * unit;
            let q0 = quote_pmm_exact_in(&view, SwapDirection::ZeroForOne, dx_base).unwrap();
            let (e_out, e_fee, e_p) = ref_woofi_sell_base(&view, dx_base);
            assert_eq!(
                (q0.amount_out, q0.fee_paid, q0.new_guide_price),
                (e_out, e_fee, e_p),
                "sell_base mismatch dec={dec}"
            );

            let dx_quote = U256::from(35u64) * quote_unit;
            let q1 = quote_pmm_exact_in(&view, SwapDirection::OneForZero, dx_quote).unwrap();
            let (e_out, e_fee, e_p) = ref_woofi_sell_quote(&view, dx_quote);
            assert_eq!(
                (q1.amount_out, q1.fee_paid, q1.new_guide_price),
                (e_out, e_fee, e_p),
                "sell_quote mismatch dec={dec}"
            );
        }
    }

    #[test]
    fn woofi_u512_overflow_fallback_and_base_to_base_match_reference() {
        // Force U256 -> U512 overflow fallback in both sell_base (amount * price > U256::MAX)
        // and sell_quote (amount * base_unit > U256::MAX).
        let huge_price = U256::ONE << 140usize;
        let huge_amount = U256::ONE << 130usize;
        let huge_view = ProactivePmmView {
            flavor: PmmFlavor::WooFiSpmm,
            reserve0: U256::MAX >> 2usize,
            reserve1: U256::MAX >> 2usize,
            guide_price_e18: huge_price,
            k_e18: U256::ZERO,
            b0: U256::ZERO,
            q0: U256::ZERO,
            r_state: 0,
            lp_fee_e18: 0,
            mt_fee_e18: 0,
            spread_e18: 100_000_000_000_000,
            coeff_e18: 0,
            max_gamma_e18: 100_000_000_000_000_000,
            woofi: Some(WooFiTerms {
                base_decimals: 18,
                quote_decimals: 6,
                oracle_decimals: 18,
                fee_rate_e5: Some(25),
                max_notional_swap: None,
            }),
        };
        let qb = quote_pmm_exact_in(&huge_view, SwapDirection::ZeroForOne, huge_amount).unwrap();
        let (base_out, base_fee, base_price) = ref_woofi_sell_base(&huge_view, huge_amount);
        assert_eq!(
            (qb.amount_out, qb.fee_paid, qb.new_guide_price),
            (base_out, base_fee, base_price)
        );

        let huge_quote_in = U256::ONE << 200usize;
        let qq = quote_pmm_exact_in(&huge_view, SwapDirection::OneForZero, huge_quote_in).unwrap();
        let (quote_out, quote_fee, quote_price) = ref_woofi_sell_quote(&huge_view, huge_quote_in);
        assert_eq!(
            (qq.amount_out, qq.fee_paid, qq.new_guide_price),
            (quote_out, quote_fee, quote_price)
        );

        // Base-to-base path check.
        let b2b_view = ProactivePmmView {
            flavor: PmmFlavor::WooFiSpmm,
            reserve0: U256::from(5_000u64) * WAD,
            reserve1: U256::from(20_000_000u64) * U256::from(1_000_000u64),
            guide_price_e18: U256::from(300_000_000_000u64),
            k_e18: U256::ZERO,
            b0: U256::ZERO,
            q0: U256::ZERO,
            r_state: 0,
            lp_fee_e18: 0,
            mt_fee_e18: 0,
            spread_e18: 100_000_000_000_000,
            coeff_e18: 100_000_000_000,
            max_gamma_e18: 100_000_000_000_000_000,
            woofi: Some(WooFiTerms {
                base_decimals: 18,
                quote_decimals: 6,
                oracle_decimals: 8,
                fee_rate_e5: Some(25),
                max_notional_swap: None,
            }),
        };
        let b2b = quote_woofi_base_to_base(&b2b_view, &b2b_view, U256::from(10u64) * WAD).unwrap();
        assert!(b2b.amount_out > U256::ZERO && b2b.amount_out < U256::from(10u64) * WAD);
    }

    #[test]
    fn dodo_fast_solver_handles_both_u256_and_u512_v0_sq_paths() {
        // Normal (v0^2 fits in U256) and huge (v0 = 10^40 -> v0^2 > U256::MAX -> U512 fallback).
        let huge_v = U256::ONE << 130usize;
        for (v0, v1, u, k) in [
            (
                U256::from(1_000_000u64) * WAD,
                U256::from(1_000_000u64) * WAD,
                U256::from(50_000u64) * WAD,
                U256::from(500_000_000_000_000_000u64),
            ),
            (
                huge_v,
                huge_v,
                huge_v / U256::from(20u64),
                U256::from(250_000_000_000_000_000u64),
            ),
        ] {
            let out = dodo_solve_trade_for_output(v0, v1, u, k).unwrap();
            assert!(out > U256::ZERO && out < v1);
        }
    }

    /// Pure `U512`/`I512` reference implementation of [`dodo_solve_trade_for_output`] for 0-wei parity.
    fn ref_dodo_solve_trade_for_output_u512(
        v0: U256,
        v1: U256,
        u: U256,
        k: U256,
    ) -> Result<U256, crate::error::ProtocolError> {
        use crate::error::ProtocolError;
        use crate::math::fixed::{I512, div_ceil_u512};
        use hpm_kernel::KernelMathError;

        if u.is_zero() {
            return Ok(U256::ZERO);
        }
        if v1.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "DODO PMM reserve V1 == 0",
            });
        }
        if k.is_zero() {
            if u >= v1 {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "DODO k=0 flat PMM swap exceeds output reserve",
                });
            }
            return Ok(u);
        }
        if v0.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "DODO PMM target reserve V0 == 0",
            });
        }

        let v0_512 = u256_to_u512(v0);
        let v1_512 = u256_to_u512(v1);
        let u_512 = u256_to_u512(u);
        let k_512 = u256_to_u512(k);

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

        let one_minus_k = WAD_U512.saturating_sub(k_512);
        let v0_sq = v0_512
            .checked_mul(v0_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let k_v0_sq_div_v1 = mul_div_u512(k_512, v0_sq, v1_512, Rounding::Up)?;
        let b_pos = u_512
            .checked_mul(WAD_U512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_add(k_v0_sq_div_v1)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let b_neg = one_minus_k
            .checked_mul(v1_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let b_i = I512::try_from(b_pos)
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
            .checked_sub(
                I512::try_from(b_neg)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
            )
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        let b_abs = b_i.unsigned_abs();
        let b_sq = b_abs
            .checked_mul(b_abs)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let four_ac = U512::from(4u64)
            .checked_mul(one_minus_k)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_mul(k_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_mul(v0_sq)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let disc = b_sq
            .checked_add(four_ac)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        let sqrt_disc = isqrt_u512_ceil(disc);
        let numer = if b_i.is_negative() {
            sqrt_disc
                .checked_add(b_abs)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        } else {
            sqrt_disc.saturating_sub(b_abs)
        };
        let two_a = U512::from(2u64)
            .checked_mul(one_minus_k)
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

    fn outcome_str(res: &Result<U256, crate::error::ProtocolError>) -> String {
        match res {
            Ok(v) => format!("Ok({v})"),
            Err(e) => format!("Err({e})"),
        }
    }

    #[test]
    fn dodo_solve_trade_exact_zero_wei_boundary_matrix() {
        let reserves = [
            U256::ZERO,
            U256::ONE,
            U256::from(1_000_000u64),                      // 1 USDC
            U256::from(1_000_000_000_000u64),              // 1M USDC (Tier 1 U256 disc)
            U256::from(100_000_000u64),                    // 1 WBTC
            WAD,                                           // 1 ETH
            U256::from(30_000_000u64).saturating_mul(WAD), // 30M WAD (Tier 2 U512 disc)
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            U256::from(u128::MAX).saturating_add(U256::ONE), // Tier 3 U512 fallback
            U256::ONE << 175usize,
            U256::MAX,
        ];
        let k_vals = [
            U256::ZERO,
            U256::ONE,
            U256::from(100_000_000_000_000_000u64),
            U256::from(500_000_000_000_000_000u64),
            WAD.saturating_sub(U256::ONE),
            WAD,
        ];
        let u_vals = [
            U256::ZERO,
            U256::ONE,
            U256::from(1_000_000u64),
            U256::from(500_000_000_000u64),
            U256::from(10_000u64).saturating_mul(WAD),
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            U256::ONE << 180usize,
            U256::MAX,
        ];
        for &v0 in &reserves {
            for &v1 in &[
                v0,
                v0.saturating_sub(U256::from(7u64)),
                v0 / U256::from(2u64),
            ] {
                for &u in &u_vals {
                    for &k in &k_vals {
                        let got = dodo_solve_trade_for_output(v0, v1, u, k);
                        let expected = ref_dodo_solve_trade_for_output_u512(v0, v1, u, k);
                        assert_eq!(
                            outcome_str(&got),
                            outcome_str(&expected),
                            "mismatch v0={v0} v1={v1} u={u} k={k}"
                        );
                    }
                }
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(1024))]

        #[test]
        fn dodo_solve_trade_proptest_zero_wei_parity(
            v0 in proptest::prop_oneof![
                (1u64..=10_000_000_000_000u64).prop_map(U256::from),
                (1u128..=1_000_000_000_000_000_000_000_000_000u128).prop_map(U256::from),
                (0u128..=u128::MAX).prop_map(U256::from),
                ([0u64..=u64::MAX, 0u64..=u64::MAX, 0u64..=1024u64, 0u64..=0u64]).prop_map(U256::from_limbs),
            ],
            v1_same in proptest::bool::ANY,
            v1_alt in proptest::prop_oneof![
                (1u64..=10_000_000_000_000u64).prop_map(U256::from),
                (1u128..=1_000_000_000_000_000_000_000_000_000u128).prop_map(U256::from),
                (0u128..=u128::MAX).prop_map(U256::from),
            ],
            u in proptest::prop_oneof![
                (0u64..=10_000_000_000_000u64).prop_map(U256::from),
                (0u128..=1_000_000_000_000_000_000_000_000_000u128).prop_map(U256::from),
                (0u128..=u128::MAX).prop_map(U256::from),
            ],
            k in proptest::prop_oneof![
                proptest::strategy::Just(U256::ZERO),
                proptest::strategy::Just(U256::ONE),
                proptest::strategy::Just(WAD.saturating_sub(U256::ONE)),
                proptest::strategy::Just(WAD),
                (1u64..1_000_000_000_000_000_000u64).prop_map(U256::from),
            ],
        ) {
            let v1 = if v1_same { v0 } else { v1_alt };
            let got = dodo_solve_trade_for_output(v0, v1, u, k);
            let expected = ref_dodo_solve_trade_for_output_u512(v0, v1, u, k);
            proptest::prop_assert_eq!(outcome_str(&got), outcome_str(&expected));
        }
    }
}
