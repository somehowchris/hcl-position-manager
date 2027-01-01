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
use hpm_pool_state::{ClmmFlavor, TickWordCoverage};

use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::fixed::{
    Q96, Q128, div_ceil_u256, mul_div, mul_div_down, mul_div_up, mul_shr_u256,
};

/// Minimum valid tick in Ekubo EVM V2 Core.
pub const MIN_EKUBO_TICK: i32 = -88_722_835;
/// Maximum valid tick in Ekubo EVM V2 Core.
pub const MAX_EKUBO_TICK: i32 = 88_722_835;
/// Largest tick spacing in Ekubo EVM V2 Core. Zero identifies a full-range pool.
pub const MAX_EKUBO_TICK_SPACING: i32 = 698_605;
/// Offset of the zero compressed tick in Ekubo EVM V2 Core's bitmap.
pub const EKUBO_BITMAP_OFFSET: i32 = 89_421_695;
/// Minimum expanded sqrt ratio in Ekubo EVM V2 Core.
pub const MIN_EKUBO_SQRT_RATIO: U256 = U256::from_limbs([
    0x0001_96a0_5dfe_b89c,
    0x0000_0000_0000_0001,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
]);
/// Maximum expanded sqrt ratio in Ekubo EVM V2 Core.
pub const MAX_EKUBO_SQRT_RATIO: U256 = U256::from_limbs([
    0x0000_0000_0000_0000,
    0x6906_a28c_0000_0000,
    0xfffe_6962_27de_541a,
    0x0000_0000_0000_0000,
]);
/// Base execution gas for an Ekubo Core Q128.128 swap.
pub const EKUBO_BASE_SWAP_GAS: u64 = 90_000;
/// Base execution gas for an Ambient / `CrocSwap` swap.
pub const AMBIENT_BASE_SWAP_GAS: u64 = 105_000;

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
    /// Portion of the fee allocated to the protocol, in input-token units.
    pub protocol_fee_paid: U256,
    /// Number of initialized tick boundaries crossed.
    pub crossed_ticks: u16,
    /// Estimated execution gas (`CLMM_BASE_SWAP_GAS + crossed_ticks * CLMM_PER_TICK_GAS`).
    pub estimated_gas: u64,
    /// Updated pool state after executing this swap.
    pub post_state: ClmmPostState,
}

#[inline]
const fn split_u128_u64(v: u128) -> (u64, u64) {
    let b = v.to_le_bytes();
    let lo = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let hi = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    (lo, hi)
}

#[inline]
const fn mul_u128_shr128(a: u128, b: u128) -> u128 {
    const LO_MASK: u128 = 0xFFFF_FFFF_FFFF_FFFF;
    let a_lo = a & LO_MASK;
    let a_hi = a >> 64;
    let b_lo = b & LO_MASK;
    let b_hi = b >> 64;
    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;
    let mid = (p0 >> 64) + (p1 & LO_MASK) + (p2 & LO_MASK);
    p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64)
}

/// Compile-time exact `round(2^63 / (1 + (2*idx + 1) / 512))` for Q62 `log2` range reduction.
const fn compute_log2_recip(idx: u128) -> u64 {
    let d = 513 + (idx << 1);
    let (lo, _) = split_u128_u64(((1u128 << 72) + (d >> 1)) / d);
    lo
}

/// Compile-time exact `round(2^62 * log2(1 + (2*idx + 1) / 512))` via convergent `atanh` series.
const fn compute_log2_val(idx: u128) -> u64 {
    // Exact `round(2^127 / ln(2))`.
    const INV_LN2_Q127: u128 = 0xb8aa_3b29_5c17_f0bb_be87_fed0_691d_3e89;
    let num = 1 + (idx << 1);
    let den = 1025 + (idx << 1);
    let num2 = num * num;
    let den2 = den * den;
    let mut p = (num << 97) / den;
    let mut acc = p;
    let mut k = 3u128;
    while p >= k {
        p = (p * num2) / den2;
        acc += p / k;
        k += 2;
    }
    let log2_q127 = mul_u128_shr128(acc << 32, INV_LN2_Q127);
    let (lo, _) = split_u128_u64((log2_q127 + (1u128 << 64)) >> 65);
    lo
}

/// Normalized positive-tick radix entry `(mant, exp)` representing `mant * 2^(exp - 127) ≈ 2^128 / r`
/// with `2^127 <= mant < 2^128` (and `(1 << 127, 0)` representing `1.0` when `mask == 0`).
#[derive(Clone, Copy, Debug)]
struct PosRadix {
    mant: u128,
    exp: u8,
}

/// Exact compile-time normalized reciprocal `floor(2^(255 - lz) / r)` for Q128 negative factor `r`.
const fn inv_q128_norm(r: u128) -> PosRadix {
    if r == 0 {
        return PosRadix {
            mant: 1u128 << 127usize,
            exp: 0,
        };
    }
    let lz = r.leading_zeros();
    let d = r << lz;
    if d == (1u128 << 127usize) {
        let [exp, ..] = (lz + 1).to_le_bytes();
        return PosRadix {
            mant: 1u128 << 127usize,
            exp,
        };
    }
    // `2^127 < d < 2^128` => `2^127 < floor(2^255 / d) < 2^128`; initial quotient bit 127 is 1
    // with exact remainder `2^128 - d = d.wrapping_neg() < 2^127`.
    let mut q = 1u128 << 127usize;
    let mut rem = d.wrapping_neg();
    let mut bit = 127u32;
    while bit > 0 {
        bit -= 1;
        let carry = rem >> 127usize;
        rem <<= 1usize;
        if carry != 0 || rem >= d {
            rem = rem.wrapping_sub(d);
            q |= 1u128 << bit;
        }
    }
    let [exp, ..] = lz.to_le_bytes();
    PosRadix { mant: q, exp }
}

/// Compile-time normalized positive-tick radix mantissa for factor groups whose `exp == 0`
/// unconditionally (`1.0 <= factor < 2.0`), halving LUT cache footprint (`16 B` vs `32 B`).
const fn compute_pos_radix_mant(factors: [u128; 8], mask: u8) -> u128 {
    inv_q128_norm(compute_radix_ratio(factors, mask)).mant
}

/// Compile-time normalized positive-tick radix entry over up to 8 Q128 bit factors.
const fn compute_pos_radix(factors: [u128; 8], mask: u8) -> PosRadix {
    inv_q128_norm(compute_radix_ratio(factors, mask))
}

/// Normalized product of two [`PosRadix`] entries preserving full 128-bit mantissa precision.
#[inline]
fn mul_pos_radix(a: PosRadix, b: PosRadix) -> PosRadix {
    let (lo, hi) = mul_u128_wide(a.mant, b.mant);
    if hi >= (1u128 << 127usize) {
        PosRadix {
            mant: hi,
            exp: a.exp.wrapping_add(b.exp).wrapping_add(1),
        }
    } else {
        PosRadix {
            mant: (hi << 1usize) | (lo >> 127usize),
            exp: a.exp.wrapping_add(b.exp),
        }
    }
}

/// Compile-time exact radix accumulation over up to 8 Q128 bit factors.
const fn compute_radix_ratio(factors: [u128; 8], mask: u8) -> u128 {
    let [f0, f1, f2, f3, f4, f5, f6, f7] = factors;
    let mut r = if (mask & 0x01) != 0 { f0 } else { 0 };
    if (mask & 0x02) != 0 {
        r = if r == 0 { f1 } else { mul_u128_shr128(r, f1) };
    }
    if (mask & 0x04) != 0 {
        r = if r == 0 { f2 } else { mul_u128_shr128(r, f2) };
    }
    if (mask & 0x08) != 0 {
        r = if r == 0 { f3 } else { mul_u128_shr128(r, f3) };
    }
    if (mask & 0x10) != 0 {
        r = if r == 0 { f4 } else { mul_u128_shr128(r, f4) };
    }
    if (mask & 0x20) != 0 {
        r = if r == 0 { f5 } else { mul_u128_shr128(r, f5) };
    }
    if (mask & 0x40) != 0 {
        r = if r == 0 { f6 } else { mul_u128_shr128(r, f6) };
    }
    if (mask & 0x80) != 0 {
        r = if r == 0 { f7 } else { mul_u128_shr128(r, f7) };
    }
    r
}

macro_rules! build_lut {
    (@rows1 $cb:ident; $($hi:expr),* $(,)?) => {
        [
            $(
                $cb($hi | 0), $cb($hi | 1), $cb($hi | 2), $cb($hi | 3),
                $cb($hi | 4), $cb($hi | 5), $cb($hi | 6), $cb($hi | 7),
                $cb($hi | 8), $cb($hi | 9), $cb($hi | 10), $cb($hi | 11),
                $cb($hi | 12), $cb($hi | 13), $cb($hi | 14), $cb($hi | 15),
            )*
        ]
    };
    (@rows2 $cb:ident, $arg:expr; $($hi:expr),* $(,)?) => {
        [
            $(
                $cb($arg, $hi | 0), $cb($arg, $hi | 1), $cb($arg, $hi | 2), $cb($arg, $hi | 3),
                $cb($arg, $hi | 4), $cb($arg, $hi | 5), $cb($arg, $hi | 6), $cb($arg, $hi | 7),
                $cb($arg, $hi | 8), $cb($arg, $hi | 9), $cb($arg, $hi | 10), $cb($arg, $hi | 11),
                $cb($arg, $hi | 12), $cb($arg, $hi | 13), $cb($arg, $hi | 14), $cb($arg, $hi | 15),
            )*
        ]
    };
    (256, $cb:ident) => {
        build_lut!(
            @rows1 $cb;
            0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
            0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0
        )
    };
    (256, $cb:ident, $arg:expr) => {
        build_lut!(
            @rows2 $cb, $arg;
            0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
            0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0
        )
    };
    (128, $cb:ident, $arg:expr) => {
        build_lut!(@rows2 $cb, $arg; 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70)
    };
    (64, $cb:ident, $arg:expr) => {
        build_lut!(@rows2 $cb, $arg; 0x00, 0x10, 0x20, 0x30)
    };
    (32, $cb:ident, $arg:expr) => {
        build_lut!(@rows2 $cb, $arg; 0x00, 0x10)
    };
}

static LOG2_RECIP_LUT: [u64; 256] = build_lut!(256, compute_log2_recip);
static LOG2_VAL_LUT: [u64; 256] = build_lut!(256, compute_log2_val);

const UNIV3_FACTORS: [u128; 20] = [
    0xfffc_b933_bd6f_ad37_aa2d_162d_1a59_4001,
    0xfff9_7272_373d_4132_59a4_6990_580e_213a,
    0xfff2_e50f_5f65_6932_ef12_357c_f3c7_fdcc,
    0xffe5_caca_7e10_e4e6_1c36_24ea_a094_1cd0,
    0xffcb_9843_d60f_6159_c9db_5883_5c92_6644,
    0xff97_3b41_fa98_c081_472e_6896_dfb2_54c0,
    0xff2e_a164_66c9_6a38_43ec_78b3_26b5_2861,
    0xfe5d_ee04_6a99_a2a8_11c4_61f1_969c_3053,
    0xfcbe_86c7_900a_88ae_dcff_c83b_479a_a3a4,
    0xf987_a725_3ac4_1317_6f2b_074c_f781_5e54,
    0xf339_2b08_22b7_0005_940c_7a39_8e4b_70f3,
    0xe715_9475_a2c2_9b74_43b2_9c7f_a6e8_89d9,
    0xd097_f3bd_fd20_22b8_845a_d8f7_92aa_5825,
    0xa9f7_4646_2d87_0fdf_8a65_dc1f_90e0_61e5,
    0x70d8_69a1_56d2_a1b8_90bb_3df6_2baf_32f7,
    0x31be_135f_97d0_8fd9_8123_1505_542f_cfa6,
    0x09aa_508b_5b7a_84e1_c677_de54_f3e9_9bc9,
    0x005d_6af8_dedb_8119_6699_c329_225e_e604,
    0x0000_2216_e584_f5fa_1ea9_2604_1bed_fe98,
    0x0000_0000_048a_1703_91f7_dc42_444e_8fa2,
];

const fn univ3_group(group: u8) -> [u128; 8] {
    let [
        f0,
        f1,
        f2,
        f3,
        f4,
        f5,
        f6,
        f7,
        f8,
        f9,
        f10,
        f11,
        f12,
        f13,
        f14,
        f15,
        f16,
        f17,
        f18,
        f19,
    ] = UNIV3_FACTORS;
    match group {
        0 => [f0, f1, f2, f3, f4, f5, f6, f7],
        1 => [f8, f9, f10, f11, f12, f13, 0, 0],
        _ => [f14, f15, f16, f17, f18, f19, 0, 0],
    }
}

static UNIV3_LOW8_RATIOS: [u128; 256] = build_lut!(256, compute_radix_ratio, univ3_group(0));
static UNIV3_MID6_RATIOS: [u128; 64] = build_lut!(64, compute_radix_ratio, univ3_group(1));
static UNIV3_HI6_RATIOS: [u128; 64] = build_lut!(64, compute_radix_ratio, univ3_group(2));

static UNIV3_POS_LOW8: [u128; 256] = build_lut!(256, compute_pos_radix_mant, univ3_group(0));
static UNIV3_POS_MID6: [PosRadix; 64] = build_lut!(64, compute_pos_radix, univ3_group(1));
static UNIV3_POS_HI6: [PosRadix; 64] = build_lut!(64, compute_pos_radix, univ3_group(2));

const EKUBO_FACTORS: [u128; 27] = [
    0xffff_f79c_8499_329c_7cbb_2510_d893_283b,
    0xffff_ef39_0978_c398_134b_4ff3_764f_e410,
    0xffff_de72_140b_00a3_54bd_3dc8_28e9_76c9,
    0xffff_bce4_2c7b_e6c9_98ad_6318_193c_0b18,
    0xffff_79c8_6a8f_6150_a32d_9778_ecee_f97c,
    0xfffe_f391_1b7c_ff24_ba1b_3dbb_5f8f_5974,
    0xfffd_e723_5072_5cc4_ea8f_eece_3b5f_13c8,
    0xfffb_ce4b_06c1_96e9_247a_c876_95d5_3c60,
    0xfff7_9ca7_a4d1_bf1e_e855_6cea_23cd_baa5,
    0xffef_3995_a5b6_a626_7530_f207_142a_5764,
    0xffde_7444_b281_4550_8125_d100_77ba_83b8,
    0xffbc_ecee_b791_747f_10df_216f_2e53_ec57,
    0xff79_eb70_6b9a_64c6_431d_76e6_3531_e929,
    0xfef4_1d1a_5f2a_e3a2_0676_bec6_f7f9_459a,
    0xfde9_5287_d26d_81be_a159_c370_7312_2c73,
    0xfbd7_01c7_cbc4_c8a6_bb81_efd2_32d1_e4e7,
    0xf7bf_5211_c72f_5185_f372_aeb1_d48f_937e,
    0xefc2_bf59_df33_ecc2_8125_cf78_ec4f_167f,
    0xe08d_3570_6200_7962_73f0_b3a9_81d9_0cfd,
    0xc4f7_6b68_9474_82dc_198a_48a5_4348_c4ed,
    0x978b_cb98_9431_7807_e5fa_4498_eee7_c0fa,
    0x59b6_3684_b86e_9f48_6ec5_4727_371b_a6ca,
    0x1f70_3399_d88f_6aa8_3a28_b22d_4a1f_56e3,
    0x03dc_5dac_7376_e20f_c867_9758_d1bc_dcfc,
    0x000e_e7e3_2d61_fdb0_a5e6_22b8_20f6_81d0,
    0x0000_00de_2ee4_bc38_1afa_7089_aa84_bb66,
    0x0000_0000_0000_c0d5_5d4d_7152_c25f_b139,
];

const fn ekubo_group(group: u8) -> [u128; 8] {
    let [
        f0,
        f1,
        f2,
        f3,
        f4,
        f5,
        f6,
        f7,
        f8,
        f9,
        f10,
        f11,
        f12,
        f13,
        f14,
        f15,
        f16,
        f17,
        f18,
        f19,
        f20,
        f21,
        f22,
        f23,
        f24,
        f25,
        f26,
    ] = EKUBO_FACTORS;
    match group {
        0 => [f0, f1, f2, f3, f4, f5, f6, f7],
        1 => [f8, f9, f10, f11, f12, f13, f14, 0],
        2 => [f15, f16, f17, f18, f19, f20, f21, 0],
        _ => [f22, f23, f24, f25, f26, 0, 0, 0],
    }
}

static EKUBO_LOW8_RATIOS: [u128; 256] = build_lut!(256, compute_radix_ratio, ekubo_group(0));
static EKUBO_MID7_RATIOS: [u128; 128] = build_lut!(128, compute_radix_ratio, ekubo_group(1));
static EKUBO_HI7_RATIOS: [u128; 128] = build_lut!(128, compute_radix_ratio, ekubo_group(2));
static EKUBO_TOP5_RATIOS: [u128; 32] = build_lut!(32, compute_radix_ratio, ekubo_group(3));

static EKUBO_POS_LOW8: [u128; 256] = build_lut!(256, compute_pos_radix_mant, ekubo_group(0));
static EKUBO_POS_MID7: [u128; 128] = build_lut!(128, compute_pos_radix_mant, ekubo_group(1));
static EKUBO_POS_HI7: [PosRadix; 128] = build_lut!(128, compute_pos_radix, ekubo_group(2));
static EKUBO_POS_TOP5: [PosRadix; 32] = build_lut!(32, compute_pos_radix, ekubo_group(3));

#[inline]
fn low_byte_usize(v: u64) -> usize {
    let [b0, ..] = v.to_le_bytes();
    usize::from(b0)
}

#[inline]
fn u32_byte_usize(v: u32) -> usize {
    let [b0, ..] = v.to_le_bytes();
    usize::from(b0)
}

/// Exact bit-by-bit canonical `UniV3` negative-tick Q128 ratio (prefix LUT bits `0..8` + bit scan).
#[inline]
fn exact_univ3_neg_ratio(abs_tick: u32) -> u128 {
    let mut ratio_u128 = UNIV3_LOW8_RATIOS
        .get(u32_byte_usize(abs_tick))
        .copied()
        .unwrap_or(0);
    let mut rem = abs_tick >> 8usize;
    if ratio_u128 == 0 && rem != 0 {
        let bit = u32_byte_usize(rem.trailing_zeros());
        ratio_u128 = UNIV3_FACTORS.get(8 + bit).copied().unwrap_or(0);
        rem &= rem - 1;
    }
    while rem != 0 {
        let bit = u32_byte_usize(rem.trailing_zeros());
        if let Some(&factor) = UNIV3_FACTORS.get(8 + bit) {
            ratio_u128 = mul_u128_shr128(ratio_u128, factor);
        }
        rem &= rem - 1;
    }
    ratio_u128
}

/// Exact bit-by-bit canonical Ekubo negative-tick Q128 ratio (prefix LUT bits `0..8` + bit scan).
#[inline]
fn exact_ekubo_neg_ratio(abs_tick: u32) -> u128 {
    let mut ratio_u128 = EKUBO_LOW8_RATIOS
        .get(u32_byte_usize(abs_tick))
        .copied()
        .unwrap_or(0);
    let mut rem = abs_tick >> 8usize;
    if ratio_u128 == 0 && rem != 0 {
        let bit = u32_byte_usize(rem.trailing_zeros());
        ratio_u128 = EKUBO_FACTORS.get(8 + bit).copied().unwrap_or(0);
        rem &= rem - 1;
    }
    while rem != 0 {
        let bit = u32_byte_usize(rem.trailing_zeros());
        if let Some(&factor) = EKUBO_FACTORS.get(8 + bit) {
            ratio_u128 = mul_u128_shr128(ratio_u128, factor);
        }
        rem &= rem - 1;
    }
    ratio_u128
}

/// Exact `(msb_index, top64)` where `2^63 <= top64 < 2^64` for any non-zero `x: U256`.
#[inline]
const fn extract_top64_and_msb(x: U256) -> (u32, u64) {
    let [l0, l1, l2, l3] = *x.as_limbs();
    if l3 != 0 {
        let lz = l3.leading_zeros();
        let top = if lz == 0 {
            l3
        } else {
            (l3 << lz) | (l2 >> (64 - lz))
        };
        (255 - lz, top)
    } else if l2 != 0 {
        let lz = l2.leading_zeros();
        let top = if lz == 0 {
            l2
        } else {
            (l2 << lz) | (l1 >> (64 - lz))
        };
        (191 - lz, top)
    } else if l1 != 0 {
        let lz = l1.leading_zeros();
        let top = if lz == 0 {
            l1
        } else {
            (l1 << lz) | (l0 >> (64 - lz))
        };
        (127 - lz, top)
    } else {
        let lz = l0.leading_zeros();
        (63 - lz, l0 << lz)
    }
}

/// Pure-integer Q62 `log2(x / 2^base_shift)` accurate to `< 2^-37` across all `x > 0`
/// using an 8-bit midpoint LUT and pure 64-bit-operand degree-3 polynomial (zero floats,
/// zero `i128 * i128` multiplies, mathematically proven overflow-free).
#[inline]
fn log2_q62_u256(x: U256, base_shift: i128) -> i128 {
    // Exact 80-digit rounded `(1 / (k * ln 2))` coefficients fitting strictly in `i64`.
    const C1_Q62: i64 = 6_653_256_548_922_161_246;
    const C2_Q62: i64 = -3_326_628_274_461_080_623;
    const C3_Q31: i64 = 1_032_721_336;

    let (msb, top64) = extract_top64_and_msb(x);
    let idx = low_byte_usize((top64 >> 55) & 0xFF);
    let recip = LOG2_RECIP_LUT.get(idx).copied().unwrap_or(0);
    let base_log2 = LOG2_VAL_LUT.get(idx).copied().unwrap_or(0);

    // `top64` in `[2^63, 2^64)`, `recip = round(2^63 / c_i)` => `prod = (top64 * recip) >> 63`
    // lies within `±(2^54 + 2)` of `2^63`, so `u_q62` fits strictly in `i64` (`|u_q62| < 2^54`).
    let prod = (u128::from(top64) * u128::from(recip)) >> 63usize;
    let (prod_lo, _) = split_u128_u64(prod);
    let u_q63 = i64::from_ne_bytes(prod_lo.wrapping_sub(1u64 << 63usize).to_ne_bytes());
    let u_q62 = u_q63 >> 1usize;
    let u_q31 = u_q62 >> 31usize;
    // `|u_q31| < 2^23` => `sq_q62 < 2^46` and `|cube_q62| < 2^38` (pure `i64 * i64`, zero overflow).
    let sq_q62 = u_q31 * u_q31;
    let cube_q62 = (sq_q62 >> 31usize) * u_q31;
    let t1 = (i128::from(u_q62) * i128::from(C1_Q62)) >> 62usize;
    let t2 = (i128::from(sq_q62) * i128::from(C2_Q62)) >> 62usize;
    let t3 = i128::from(((cube_q62 >> 8usize) * C3_Q31) >> 23usize);
    let frac_q62 = i128::from(base_log2) + t1 + t2 + t3;
    ((i128::from(msb) - base_shift) << 62usize) + frac_q62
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
    // Exhaustively verified across all 887,272 UniV3 ticks: for the 8+6+6 radix product `r_app`,
    // `r_exact - r_app` lies strictly in `[-1, +3]` (analytical ceiling `±12`).
    const RADIX_NEG_ERR: u128 = 1;
    const RADIX_POS_ERR: u128 = 3;

    if !(MIN_TICK..=MAX_TICK).contains(&tick) {
        return Err(ProtocolError::InvalidParameters(
            "CLMM tick outside [MIN_TICK, MAX_TICK]",
        ));
    }
    if tick == 0 {
        return Ok(Q96);
    }
    let abs_tick = tick.unsigned_abs();
    let lo = u32_byte_usize(abs_tick);
    let mid = u32_byte_usize((abs_tick >> 8usize) & 0x3F);
    let hi = u32_byte_usize(abs_tick >> 14usize);

    if tick < 0 {
        let mut r_app = UNIV3_LOW8_RATIOS.get(lo).copied().unwrap_or(0);
        if mid != 0 {
            let f = UNIV3_MID6_RATIOS.get(mid).copied().unwrap_or(0);
            r_app = if r_app == 0 {
                f
            } else {
                mul_u128_shr128(r_app, f)
            };
        }
        if hi != 0 {
            let f = UNIV3_HI6_RATIOS.get(hi).copied().unwrap_or(0);
            r_app = if r_app == 0 {
                f
            } else {
                mul_u128_shr128(r_app, f)
            };
        }
        let low32 = r_app & u128::from(u32::MAX);
        // `r_exact in [r_app - 1, r_app + 3]`: if `low32 > 1 && low32 < 2^32 - 3`, both `r_app`
        // and `r_exact` lie strictly inside `(k * 2^32, (k + 1) * 2^32)`, so
        // `ceil(r_exact / 2^32) == (r_app >> 32) + 1` unconditionally.
        if low32 > RADIX_NEG_ERR && low32 < u128::from(u32::MAX) - RADIX_POS_ERR {
            return Ok(U256::from((r_app >> 32usize) + 1));
        }
        let ratio_u128 = exact_univ3_neg_ratio(abs_tick);
        let shifted = ratio_u128 >> 32usize;
        let round_up = u128::from((ratio_u128 & u128::from(u32::MAX)) != 0);
        return Ok(U256::from(shifted + round_up));
    }

    // Positive tick: division-free normalized 8+6+6 positive radix LUT certifies 100% of ticks
    // in `1..=100_000` and >99% of ticks in `1..=175_000` (and up to `exp <= 20`, tick ~288k)
    // in 0-2 wide multiplies with zero `U256` divisions.
    if abs_tick <= 288_000
        && let Some(lo_mant) = UNIV3_POS_LOW8.get(lo).copied()
    {
        let mut cur = PosRadix {
            mant: lo_mant,
            exp: 0,
        };
        if mid != 0
            && let Some(f) = UNIV3_POS_MID6.get(mid).copied()
        {
            cur = mul_pos_radix(cur, f);
        }
        if hi != 0
            && let Some(f) = UNIV3_POS_HI6.get(hi).copied()
        {
            cur = mul_pos_radix(cur, f);
        }
        if cur.exp <= 20 {
            let exp_u32 = u32::from(cur.exp);
            let rsh = 31u32.wrapping_sub(exp_u32);
            let mask = (1u128 << rsh) - 1;
            let low = cur.mant & mask;
            // Analytical bound on `|exact_q128 >> (exp + 1) - cur.mant|` across all UniV3 ticks:
            // `r_exact` truncation (<= 3 ULPs) scales by `<= 2^(exp + 1)` on inversion, plus <= 16
            // ULPs from 2 normalized products; `margin` holds >3.5x safety factor.
            let margin = (4u128 << (exp_u32 + 1)) + 16;
            if low > margin && low.saturating_add(margin) < mask {
                return Ok(U256::from((cur.mant >> rsh) + 1));
            }
        }
    }

    let ratio_u128 = exact_univ3_neg_ratio(abs_tick);
    let ratio = U256::MAX
        .checked_div(U256::from(ratio_u128))
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;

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

/// Controls whether CLMM / Ekubo quoting recovers the exact post-swap active tick on exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ComputePostTick {
    /// Recover exact `post_state.tick` via `get_tick_at_sqrt_ratio` / `get_ekubo_tick_at_sqrt_ratio`.
    Compute,
    /// Skip post-swap tick recovery when the caller discards `post_state` (read-only quotes).
    Skip,
}

/// Exact inverse of [`get_sqrt_ratio_at_tick`]: returns the unique `tick` in `[MIN_TICK, MAX_TICK]`
/// satisfying `get_sqrt_ratio_at_tick(tick) <= sqrt_price_x96 < get_sqrt_ratio_at_tick(tick + 1)`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `sqrt_price_x96` is outside
/// `[MIN_SQRT_RATIO, MAX_SQRT_RATIO]`.
pub fn get_tick_at_sqrt_ratio(sqrt_price_x96: U256) -> Result<i32, ProtocolError> {
    // Exact 80-digit rounded `2^40 / log2(sqrt(1.0001))`.
    const RECIP_LOG2_SQRT_1P0001_Q40: i128 = 15_243_229_806_399_573;
    // Worst-case error of `log2_q62_u256` + `get_sqrt_ratio_at_tick` quantization is `< 5e-6`
    // ticks across all 1,774,545 ticks; `2^-10 = 9.77e-4` ticks gives >200x certified safety
    // margin while keeping `tick_low == tick_high` on >99.8% of interior prices.
    const MARGIN_Q80: i128 = 1i128 << 70usize;

    if sqrt_price_x96 < MIN_SQRT_RATIO || sqrt_price_x96 > MAX_SQRT_RATIO {
        return Err(ProtocolError::InvalidParameters(
            "sqrtPriceX96 outside [MIN_SQRT_RATIO, MAX_SQRT_RATIO]",
        ));
    }
    if sqrt_price_x96 == MAX_SQRT_RATIO {
        return Ok(MAX_TICK);
    }

    // `|log2_q40| <= 64 * 2^40 = 2^46`, `RECIP < 2^54` => product `< 2^100 << 2^127`.
    let log2_q40 = log2_q62_u256(sqrt_price_x96, 96) >> 22usize;
    let ticks_q80 = log2_q40 * RECIP_LOG2_SQRT_1P0001_Q40;
    let tick_low = i32::try_from((ticks_q80 - MARGIN_Q80) >> 80usize)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
        .clamp(MIN_TICK, MAX_TICK);
    let tick_high = i32::try_from((ticks_q80 + MARGIN_Q80) >> 80usize)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
        .clamp(MIN_TICK, MAX_TICK);

    if tick_low == tick_high {
        Ok(tick_low)
    } else if get_sqrt_ratio_at_tick(tick_high)? <= sqrt_price_x96 {
        Ok(tick_high)
    } else {
        Ok(tick_low)
    }
}

#[inline]
fn u256_low_u128(v: U256) -> Option<u128> {
    let l = v.as_limbs();
    if l[2] == 0 && l[3] == 0 {
        Some(u128::from(l[0]) | (u128::from(l[1]) << 64))
    } else {
        None
    }
}

/// Exact widening `u128 * u128 -> (lo_u128, hi_u128)`.
#[inline]
fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let (a0, a1) = split_u128_u64(a);
    let (b0, b1) = split_u128_u64(b);
    let p00 = u128::from(a0) * u128::from(b0);
    let p01 = u128::from(a0) * u128::from(b1);
    let p10 = u128::from(a1) * u128::from(b0);
    let p11 = u128::from(a1) * u128::from(b1);
    let (lo0, carry0) = split_u128_u64(p00);
    let (mid_lo, c_cross) = p01.overflowing_add(p10);
    let (mid_sum, c_sum) = mid_lo.overflowing_add(u128::from(carry0));
    let (lo1, carry2) = split_u128_u64(mid_sum);
    let carry_hi = (u128::from(c_cross) + u128::from(c_sum)) << 64;
    let lo = u128::from(lo0) | (u128::from(lo1) << 64);
    let hi = p11 + u128::from(carry2) + carry_hi;
    (lo, hi)
}

/// Exact `a / b` with directed rounding, fast-pathing 128-bit operands.
#[inline]
fn div_u256_fast(a: U256, b: U256, rounding: Rounding) -> Result<U256, ProtocolError> {
    if b.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    if let (Some(a128), Some(b128)) = (u256_low_u128(a), u256_low_u128(b)) {
        let q = a128 / b128;
        let out = match rounding {
            Rounding::Down => q,
            Rounding::Up => {
                if a128 - q * b128 == 0 {
                    q
                } else {
                    q + 1
                }
            }
        };
        return Ok(U256::from(out));
    }
    match rounding {
        Rounding::Down => a
            .checked_div(b)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero)),
        Rounding::Up => div_ceil(a, b),
    }
}

/// Exact `mul_div` specialized for `u32` fee numerator/denominator (e.g., `1_000_000` ppm).
#[inline]
fn mul_div_u32_fast(
    a: U256,
    num: u32,
    den: u32,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    if den == 0 {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    if let Some(a128) = u256_low_u128(a)
        && let Some(prod) = a128.checked_mul(u128::from(num))
    {
        let d128 = u128::from(den);
        let q = prod / d128;
        let out = match rounding {
            Rounding::Down => q,
            Rounding::Up => {
                if prod - q * d128 == 0 {
                    q
                } else {
                    q + 1
                }
            }
        };
        return Ok(U256::from(out));
    }
    mul_div(a, U256::from(num), U256::from(den), rounding)
}

/// Exact `ceil(a * b / 2^64)` where `a < 2^128` and `b: u64`.
#[inline]
fn mul_u128_u64_shr64_up(a: u128, b: u64) -> u128 {
    let (a0, a1) = split_u128_u64(a);
    let b128 = u128::from(b);
    let lo = u128::from(a0) * b128;
    let (rem, carry) = split_u128_u64(lo);
    let hi = u128::from(a1) * b128 + u128::from(carry);
    if rem == 0 { hi } else { hi + 1 }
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
    div_u256_fast(step1, low, rounding)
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
    if let Some(diff128) = u256_low_u128(diff) {
        let (lo, hi) = mul_u128_wide(liquidity, diff128);
        // `(hi * 2^128 + lo) >> 96 = (hi << 32) | (lo >> 96)`.
        let q = (U256::from(hi) << 32usize) | U256::from(lo >> 96usize);
        let rem_mask = (1u128 << 96usize) - 1;
        return match rounding {
            Rounding::Down => Ok(q),
            Rounding::Up => {
                if (lo & rem_mask) == 0 {
                    Ok(q)
                } else {
                    q.checked_add(U256::ONE)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
                }
            }
        };
    }
    mul_shr_u256(U256::from(liquidity), diff, 96, rounding)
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
    let div_term = div_u256_fast(numerator1, sqrt_px96, Rounding::Down)?;
    let denom = div_term
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    div_u256_fast(numerator1, denom, Rounding::Up)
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
    let quotient = if let Some(amt128) = u256_low_u128(amount_in)
        && amt128 < (1u128 << 32usize)
    {
        U256::from((amt128 << 96usize) / liquidity)
    } else {
        mul_div_down(amount_in, Q96, U256::from(liquidity))?
    };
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

/// Exact single-segment `SwapMath.computeSwapStep` for exact-input swaps given precomputed
/// `max_amount_in` (exact input required to move from `sqrt_current` to `sqrt_target`, excluding
/// fee).
fn compute_swap_step_exact_in_with_max(
    sqrt_current: U256,
    sqrt_target: U256,
    liquidity: u128,
    max_amount_in: U256,
    amount_remaining: U256,
    fee_ppm: u32,
    direction: SwapDirection,
) -> Result<StepOutcome, ProtocolError> {
    let fee_complement_u32 = 1_000_000u32.saturating_sub(fee_ppm);
    let amount_remaining_less_fee = mul_div_u32_fast(
        amount_remaining,
        fee_complement_u32,
        1_000_000u32,
        Rounding::Down,
    )?;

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
        mul_div_u32_fast(amount_in, fee_ppm, fee_complement_u32, Rounding::Up)?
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

/// Exact single-segment `SwapMath.computeSwapStep` for exact-input swaps.
fn compute_swap_step_exact_in(
    sqrt_current: U256,
    sqrt_target: U256,
    liquidity: u128,
    amount_remaining: U256,
    fee_ppm: u32,
    direction: SwapDirection,
) -> Result<StepOutcome, ProtocolError> {
    let max_amount_in = match direction {
        SwapDirection::ZeroForOne => {
            get_amount0_delta(sqrt_target, sqrt_current, liquidity, Rounding::Up)?
        }
        SwapDirection::OneForZero => {
            get_amount1_delta(sqrt_current, sqrt_target, liquidity, Rounding::Up)?
        }
    };
    compute_swap_step_exact_in_with_max(
        sqrt_current,
        sqrt_target,
        liquidity,
        max_amount_in,
        amount_remaining,
        fee_ppm,
        direction,
    )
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
pub fn quote_clmm_exact_in(
    pool: &ClmmPoolView<'_>,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ClmmSwapQuote, ProtocolError> {
    quote_clmm_with_fee_split(
        pool,
        direction,
        amount_in,
        ClmmFeeSplit::None,
        ComputePostTick::Compute,
    )
}

/// Combines a protocol fee charged first and an LP fee on the remaining input.
///
/// # Errors
///
/// Returns an invalid-parameters error when either fee is at least 100%.
pub fn composite_swap_fee_ppm(protocol_ppm: u32, lp_ppm: u32) -> Result<u32, ProtocolError> {
    if protocol_ppm >= 1_000_000 || lp_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "protocol and LP fees must be < 1_000_000 ppm",
        ));
    }
    let overlap = u64::from(protocol_ppm) * u64::from(lp_ppm) / 1_000_000;
    let overlap =
        u32::try_from(overlap).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    Ok(protocol_ppm + lp_ppm - overlap)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ClmmFeeSplit {
    None,
    Singleton { protocol_ppm: u32, swap_ppm: u32 },
    Ambient(u8),
}

#[derive(Clone, Copy, Debug)]
enum ClmmFrontierError {
    TickWindowExhausted {
        current_tick: i32,
        boundary_tick: i32,
    },
    InvalidParameters(&'static str),
    Math(KernelMathError),
}

impl ClmmFrontierError {
    const fn into_protocol_error(self) -> ProtocolError {
        match self {
            Self::TickWindowExhausted {
                current_tick,
                boundary_tick,
            } => ProtocolError::TickWindowExhausted {
                current_tick,
                boundary_tick,
            },
            Self::InvalidParameters(msg) => ProtocolError::InvalidParameters(msg),
            Self::Math(err) => ProtocolError::Math(err),
        }
    }

    const fn from_protocol_error(err: &ProtocolError) -> Self {
        match *err {
            ProtocolError::TickWindowExhausted {
                current_tick,
                boundary_tick,
            } => Self::TickWindowExhausted {
                current_tick,
                boundary_tick,
            },
            ProtocolError::InvalidParameters(msg) => Self::InvalidParameters(msg),
            ProtocolError::Math(m) => Self::Math(m),
            _ => Self::InvalidParameters("unexpected CLMM frontier error"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ClmmFrontierStop {
    Open,
    Exhausted(ClmmFrontierError),
    DeferredCrossError,
}

#[derive(Clone, Copy, Debug)]
struct ClmmFullCross {
    cum_in_after: U256,
    cum_out_after: U256,
    cum_fee_after: U256,
    cum_proto_fee_after: U256,
    post_tick: i32,
    post_liquidity: u128,
    post_crossed_ticks: u16,
}

#[derive(Clone, Copy, Debug)]
enum ClmmStepTarget {
    Initialized(usize),
    WordBoundary(usize),
}

#[derive(Clone, Copy, Debug)]
struct ClmmPrefixStep {
    sqrt_start: U256,
    sqrt_target: U256,
    max_amount_in: U256,
    liquidity: u128,
    pre_tick: i32,
    target_tick: i32,
    pre_crossed_ticks: u16,
    target: ClmmStepTarget,
    full_cross: Option<ClmmFullCross>,
}

#[derive(Clone, Copy, Debug)]
struct ClmmFrontier {
    sqrt_price: U256,
    tick: i32,
    liquidity: u128,
    next_idx: Option<usize>,
    crossed_ticks: u16,
    cum_in: U256,
    cum_out: U256,
    cum_fee: U256,
    cum_proto_fee: U256,
    stop: ClmmFrontierStop,
}

/// Prepared immutable Q64.96 CLMM quote context caching a lazily extended monotonic prefix-sum
/// table across crossed tick / word-boundary segments so multi-probe split sweeps run in
/// `O(K + Q log K)` with bit-exact 0-wei parity against [`quote_clmm_with_fee_split`].
#[derive(Debug)]
pub(crate) struct PreparedClmmQ96<'a> {
    pool: ClmmPoolView<'a>,
    direction: SwapDirection,
    fee_split: ClmmFeeSplit,
    ambient_liq: u128,
    gas_base_override: Option<u64>,
    steps: SmallVec<[ClmmPrefixStep; 8]>,
    frontier: ClmmFrontier,
}

impl<'a> PreparedClmmQ96<'a> {
    pub(crate) fn prepare(
        pool: ClmmPoolView<'a>,
        direction: SwapDirection,
        fee_split: ClmmFeeSplit,
        ambient_liq: u128,
        gas_base_override: Option<u64>,
    ) -> Result<Self, ProtocolError> {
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
        let pos = pool.ticks.partition_point(|&t| t <= pool.tick);
        let initial_next_idx = match direction {
            SwapDirection::ZeroForOne => pos.checked_sub(1),
            SwapDirection::OneForZero => (pos < pool.ticks.len()).then_some(pos),
        };
        let frontier = ClmmFrontier {
            sqrt_price: pool.sqrt_price_x96,
            tick: pool.tick,
            liquidity: pool.liquidity,
            next_idx: initial_next_idx,
            crossed_ticks: 0,
            cum_in: U256::ZERO,
            cum_out: U256::ZERO,
            cum_fee: U256::ZERO,
            cum_proto_fee: U256::ZERO,
            stop: ClmmFrontierStop::Open,
        };
        Ok(Self {
            pool,
            direction,
            fee_split,
            ambient_liq,
            gas_base_override,
            steps: SmallVec::new(),
            frontier,
        })
    }

    fn resolve_next_target(&self, idx: usize) -> Result<(i32, ClmmStepTarget), ProtocolError> {
        let next_init_tick = self
            .pool
            .ticks
            .get(idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("tick index out of bounds"))?;
        if !(MIN_TICK..=MAX_TICK).contains(&next_init_tick) {
            return Err(ProtocolError::InvalidParameters(
                "CLMM initialized tick out of [MIN_TICK, MAX_TICK]",
            ));
        }
        if self.frontier.liquidity == 0
            && match self.direction {
                SwapDirection::ZeroForOne => next_init_tick <= self.frontier.tick,
                SwapDirection::OneForZero => next_init_tick > self.frontier.tick,
            }
        {
            return Ok((next_init_tick, ClmmStepTarget::Initialized(idx)));
        }
        let word_boundary =
            next_word_boundary_tick(self.frontier.tick, self.pool.tick_spacing, self.direction);
        Ok(match self.direction {
            SwapDirection::ZeroForOne => {
                if next_init_tick >= word_boundary {
                    (next_init_tick, ClmmStepTarget::Initialized(idx))
                } else {
                    (word_boundary, ClmmStepTarget::WordBoundary(idx))
                }
            }
            SwapDirection::OneForZero => {
                if next_init_tick <= word_boundary {
                    (next_init_tick, ClmmStepTarget::Initialized(idx))
                } else {
                    (word_boundary, ClmmStepTarget::WordBoundary(idx))
                }
            }
        })
    }

    fn compute_crossing_state(
        &self,
        liquidity: u128,
        crossed_ticks: u16,
        target_tick: i32,
        target: ClmmStepTarget,
    ) -> Result<(u128, u16, i32, Option<usize>), ProtocolError> {
        let (post_liq, post_crossed, next_idx) = match target {
            ClmmStepTarget::Initialized(idx) => {
                let liq_net = self.pool.liquidity_net.get(idx).copied().ok_or(
                    ProtocolError::InvalidParameters("liquidity_net index out of bounds"),
                )?;
                let signed_delta = match self.direction {
                    SwapDirection::ZeroForOne => liq_net
                        .checked_neg()
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                    SwapDirection::OneForZero => liq_net,
                };
                let post_liq = apply_liquidity_delta(liquidity, signed_delta)?;
                let post_crossed = crossed_ticks
                    .checked_add(1)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                let next_idx = match self.direction {
                    SwapDirection::ZeroForOne => idx.checked_sub(1),
                    SwapDirection::OneForZero => {
                        let next = idx.saturating_add(1);
                        (next < self.pool.ticks.len()).then_some(next)
                    }
                };
                (post_liq, post_crossed, next_idx)
            }
            ClmmStepTarget::WordBoundary(idx) => (liquidity, crossed_ticks, Some(idx)),
        };
        let post_tick = match self.direction {
            SwapDirection::ZeroForOne => target_tick.saturating_sub(1),
            SwapDirection::OneForZero => target_tick,
        };
        Ok((post_liq, post_crossed, post_tick, next_idx))
    }

    fn compute_full_cross(
        &self,
        sqrt_start: U256,
        sqrt_target: U256,
        max_amount_in: U256,
        target_tick: i32,
        target: ClmmStepTarget,
    ) -> Result<(ClmmFullCross, Option<usize>), ProtocolError> {
        let fee_complement = 1_000_000u32.saturating_sub(self.pool.fee_ppm);
        let full_fee = mul_div_u32_fast(
            max_amount_in,
            self.pool.fee_ppm,
            fee_complement,
            Rounding::Up,
        )?;
        let full_consumed = max_amount_in
            .checked_add(full_fee)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let full_out = match self.direction {
            SwapDirection::ZeroForOne => get_amount1_delta(
                sqrt_target,
                sqrt_start,
                self.frontier.liquidity,
                Rounding::Down,
            )?,
            SwapDirection::OneForZero => get_amount0_delta(
                sqrt_start,
                sqrt_target,
                self.frontier.liquidity,
                Rounding::Down,
            )?,
        };
        let full_step = StepOutcome {
            sqrt_next: sqrt_target,
            amount_in: max_amount_in,
            amount_out: full_out,
            fee_amount: full_fee,
        };
        let cum_in_after = self
            .frontier
            .cum_in
            .checked_add(full_consumed)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let cum_out_after = self
            .frontier
            .cum_out
            .checked_add(full_out)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let cum_fee_after = self
            .frontier
            .cum_fee
            .checked_add(full_fee)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let cum_proto_fee_after = self
            .frontier
            .cum_proto_fee
            .checked_add(self.fee_split.protocol_fee(&full_step)?)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let (post_liquidity, post_crossed_ticks, post_tick, next_idx) = self
            .compute_crossing_state(
                self.frontier.liquidity,
                self.frontier.crossed_ticks,
                target_tick,
                target,
            )?;
        Ok((
            ClmmFullCross {
                cum_in_after,
                cum_out_after,
                cum_fee_after,
                cum_proto_fee_after,
                post_tick,
                post_liquidity,
                post_crossed_ticks,
            },
            next_idx,
        ))
    }

    fn record_positive_step(
        &mut self,
        target_tick: i32,
        target: ClmmStepTarget,
        sqrt_target: U256,
        max_amount_in: U256,
    ) -> bool {
        let pre = self.frontier;
        let full_cross = self.compute_full_cross(
            pre.sqrt_price,
            sqrt_target,
            max_amount_in,
            target_tick,
            target,
        );
        let (cross_opt, next_idx_opt) = match full_cross {
            Ok((cross, next_idx)) => (Some(cross), Some(next_idx)),
            Err(_) => (None, None),
        };
        if self.steps.len() == 8 {
            // Spill directly to a 32-step buffer so multi-tick routing sweeps (9..=40 ticks)
            // avoid repeated 8 -> 16 -> 32 reallocations.
            self.steps.reserve(32);
        }
        self.steps.push(ClmmPrefixStep {
            sqrt_start: pre.sqrt_price,
            sqrt_target,
            max_amount_in,
            liquidity: pre.liquidity,
            pre_tick: pre.tick,
            target_tick,
            pre_crossed_ticks: pre.crossed_ticks,
            target,
            full_cross: cross_opt,
        });
        if let (Some(cross), Some(next_idx)) = (cross_opt, next_idx_opt) {
            self.frontier.sqrt_price = sqrt_target;
            self.frontier.tick = cross.post_tick;
            self.frontier.liquidity = cross.post_liquidity;
            self.frontier.crossed_ticks = cross.post_crossed_ticks;
            self.frontier.next_idx = next_idx;
            self.frontier.cum_in = cross.cum_in_after;
            self.frontier.cum_out = cross.cum_out_after;
            self.frontier.cum_fee = cross.cum_fee_after;
            self.frontier.cum_proto_fee = cross.cum_proto_fee_after;
            true
        } else {
            self.frontier.stop = ClmmFrontierStop::DeferredCrossError;
            false
        }
    }

    fn advance_one_step(&mut self) -> bool {
        loop {
            let Some(idx) = self.frontier.next_idx else {
                let boundary = match self.direction {
                    SwapDirection::ZeroForOne => self
                        .pool
                        .ticks
                        .first()
                        .copied()
                        .unwrap_or(self.frontier.tick),
                    SwapDirection::OneForZero => self
                        .pool
                        .ticks
                        .last()
                        .copied()
                        .unwrap_or(self.frontier.tick),
                };
                self.frontier.stop =
                    ClmmFrontierStop::Exhausted(ClmmFrontierError::TickWindowExhausted {
                        current_tick: self.frontier.tick,
                        boundary_tick: boundary,
                    });
                return false;
            };

            let (target_tick, target) = match self.resolve_next_target(idx) {
                Ok(pair) => pair,
                Err(err) => {
                    self.frontier.stop =
                        ClmmFrontierStop::Exhausted(ClmmFrontierError::from_protocol_error(&err));
                    return false;
                }
            };
            let sqrt_target = match get_sqrt_ratio_at_tick(target_tick) {
                Ok(r) => r,
                Err(err) => {
                    self.frontier.stop =
                        ClmmFrontierStop::Exhausted(ClmmFrontierError::from_protocol_error(&err));
                    return false;
                }
            };

            if self.frontier.liquidity == 0 {
                // Fold zero-liquidity gaps directly into the frontier cursor before constructing
                // the next positive-liquidity segment.
                match self.compute_crossing_state(
                    0,
                    self.frontier.crossed_ticks,
                    target_tick,
                    target,
                ) {
                    Ok((post_liq, post_crossed, post_tick, next_idx)) => {
                        self.frontier.sqrt_price = sqrt_target;
                        self.frontier.liquidity = post_liq;
                        self.frontier.crossed_ticks = post_crossed;
                        self.frontier.tick = post_tick;
                        self.frontier.next_idx = next_idx;
                        continue;
                    }
                    Err(err) => {
                        self.frontier.stop = ClmmFrontierStop::Exhausted(
                            ClmmFrontierError::from_protocol_error(&err),
                        );
                        return false;
                    }
                }
            }

            let max_amount_in = match self.direction {
                SwapDirection::ZeroForOne => get_amount0_delta(
                    sqrt_target,
                    self.frontier.sqrt_price,
                    self.frontier.liquidity,
                    Rounding::Up,
                ),
                SwapDirection::OneForZero => get_amount1_delta(
                    self.frontier.sqrt_price,
                    sqrt_target,
                    self.frontier.liquidity,
                    Rounding::Up,
                ),
            };
            let max_amount_in = match max_amount_in {
                Ok(m) => m,
                Err(err) => {
                    self.frontier.stop =
                        ClmmFrontierStop::Exhausted(ClmmFrontierError::from_protocol_error(&err));
                    return false;
                }
            };
            return self.record_positive_step(target_tick, target, sqrt_target, max_amount_in);
        }
    }

    fn finalize_quote(
        &self,
        amount_in: U256,
        amount_out: U256,
        fee_paid: U256,
        protocol_fee_paid: U256,
        crossed_ticks: u16,
        post_state: ClmmPostState,
    ) -> ClmmSwapQuote {
        let liquidity = if self.ambient_liq > 0 {
            post_state.liquidity.saturating_sub(self.ambient_liq)
        } else {
            post_state.liquidity
        };
        let base_gas = self.gas_base_override.unwrap_or(CLMM_BASE_SWAP_GAS);
        let estimated_gas =
            base_gas.saturating_add(u64::from(crossed_ticks).saturating_mul(CLMM_PER_TICK_GAS));
        ClmmSwapQuote {
            amount_in,
            amount_out,
            fee_paid,
            protocol_fee_paid,
            crossed_ticks,
            estimated_gas,
            post_state: ClmmPostState {
                sqrt_price_x96: post_state.sqrt_price_x96,
                tick: post_state.tick,
                liquidity,
            },
        }
    }

    fn quote_from_full_cross(
        &self,
        amount_in: U256,
        sqrt_target: U256,
        cross: ClmmFullCross,
    ) -> ClmmSwapQuote {
        self.finalize_quote(
            amount_in,
            cross.cum_out_after,
            cross.cum_fee_after,
            cross.cum_proto_fee_after,
            cross.post_crossed_ticks,
            ClmmPostState {
                sqrt_price_x96: sqrt_target,
                tick: cross.post_tick,
                liquidity: cross.post_liquidity,
            },
        )
    }

    #[inline]
    fn quote_on_step(
        &self,
        step_pos: usize,
        step: &ClmmPrefixStep,
        amount_in: U256,
        post_tick: ComputePostTick,
    ) -> Result<ClmmSwapQuote, ProtocolError> {
        // Exact full-fill (`O(log K)` zero-math fast path): unconditional integer bijection
        // `floor(rem * (1e6 - f) / 1e6) >= M <=> rem >= M + ceil(M * f / (1e6 - f))`.
        if let Some(cross) = step.full_cross
            && amount_in == cross.cum_in_after
        {
            return Ok(self.quote_from_full_cross(amount_in, step.sqrt_target, cross));
        }

        let (cum_in_before, cum_out_before, cum_fee_before, cum_proto_fee_before) = step_pos
            .checked_sub(1)
            .and_then(|prev_idx| self.steps.get(prev_idx))
            .and_then(|prev| prev.full_cross)
            .map_or((U256::ZERO, U256::ZERO, U256::ZERO, U256::ZERO), |prev| {
                (
                    prev.cum_in_after,
                    prev.cum_out_after,
                    prev.cum_fee_after,
                    prev.cum_proto_fee_after,
                )
            });

        let rem = amount_in.saturating_sub(cum_in_before);
        let out = compute_swap_step_exact_in_with_max(
            step.sqrt_start,
            step.sqrt_target,
            step.liquidity,
            step.max_amount_in,
            rem,
            self.pool.fee_ppm,
            self.direction,
        )?;

        if out.sqrt_next == step.sqrt_target
            && let Some(cross) = step.full_cross
        {
            // 1-wei clamp corner case: `consumed >= rem`, so `amount_remaining` drops to 0 and
            // the swap halts immediately after crossing this segment.
            return Ok(self.quote_from_full_cross(amount_in, step.sqrt_target, cross));
        }

        let _consumed = out
            .amount_in
            .checked_add(out.fee_amount)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let total_out = cum_out_before
            .checked_add(out.amount_out)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let total_fee = cum_fee_before
            .checked_add(out.fee_amount)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let total_proto = cum_proto_fee_before
            .checked_add(self.fee_split.protocol_fee(&out)?)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        if out.sqrt_next == step.sqrt_target {
            let (post_liq, post_crossed, post_tick_val, _) = self.compute_crossing_state(
                step.liquidity,
                step.pre_crossed_ticks,
                step.target_tick,
                step.target,
            )?;
            return Ok(self.finalize_quote(
                amount_in,
                total_out,
                total_fee,
                total_proto,
                post_crossed,
                ClmmPostState {
                    sqrt_price_x96: step.sqrt_target,
                    tick: post_tick_val,
                    liquidity: post_liq,
                },
            ));
        }

        let final_tick =
            if matches!(post_tick, ComputePostTick::Compute) && out.sqrt_next != step.sqrt_start {
                get_tick_at_sqrt_ratio(out.sqrt_next)?
            } else {
                step.pre_tick
            };
        Ok(self.finalize_quote(
            amount_in,
            total_out,
            total_fee,
            total_proto,
            step.pre_crossed_ticks,
            ClmmPostState {
                sqrt_price_x96: out.sqrt_next,
                tick: final_tick,
                liquidity: step.liquidity,
            },
        ))
    }

    pub(crate) fn quote(
        &mut self,
        amount_in: U256,
        post_tick: ComputePostTick,
    ) -> Result<ClmmSwapQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }

        while matches!(self.frontier.stop, ClmmFrontierStop::Open)
            && (self.steps.is_empty() || self.frontier.cum_in < amount_in)
        {
            if !self.advance_one_step() {
                break;
            }
        }

        let step_pos = self
            .steps
            .partition_point(|s| s.full_cross.is_some_and(|c| c.cum_in_after < amount_in));

        if let Some(step) = self.steps.get(step_pos) {
            self.quote_on_step(step_pos, step, amount_in, post_tick)
        } else if let ClmmFrontierStop::Exhausted(err) = self.frontier.stop {
            Err(err.into_protocol_error())
        } else {
            Err(ProtocolError::TickWindowExhausted {
                current_tick: self.frontier.tick,
                boundary_tick: self.frontier.tick,
            })
        }
    }
}

/// Exact largest representable Ekubo 94-bit rounded sqrt ratio strictly `< p`
/// (assuming `p` is itself a valid representable Ekubo sqrt ratio `> MIN_EKUBO_SQRT_RATIO`).
#[inline]
fn prev_ekubo_sqrt_ratio(p: U256) -> U256 {
    if p <= (U256::ONE << 96usize) {
        p - (U256::ONE << 2usize)
    } else if p <= (U256::ONE << 128usize) {
        p - (U256::ONE << 34usize)
    } else if p <= (U256::ONE << 160usize) {
        p - (U256::ONE << 66usize)
    } else {
        p - (U256::ONE << 98usize)
    }
}

/// Exact smallest representable Ekubo 94-bit rounded sqrt ratio strictly `> p`
/// (assuming `p` is itself a valid representable Ekubo sqrt ratio `< MAX_EKUBO_SQRT_RATIO`).
#[inline]
fn next_ekubo_sqrt_ratio(p: U256) -> U256 {
    if p < (U256::ONE << 96usize) {
        p + (U256::ONE << 2usize)
    } else if p < (U256::ONE << 128usize) {
        p + (U256::ONE << 34usize)
    } else if p < (U256::ONE << 160usize) {
        p + (U256::ONE << 66usize)
    } else {
        p + (U256::ONE << 98usize)
    }
}

/// Resolves `(next_initialized, next_tick, target_tick)` for one Ekubo step, jumping empty
/// zero-liquidity bitmap words in O(1).
fn ekubo_next_step_target(
    pool: &ClmmPoolView<'_>,
    window_boundary: i32,
    direction: SwapDirection,
    current_tick: i32,
    liquidity: u128,
    next_idx: Option<usize>,
) -> (Option<i32>, i32, i32) {
    let direct_zero_liq_init = if liquidity == 0 && pool.tick_spacing != 0 {
        next_idx
            .and_then(|idx| pool.ticks.get(idx).copied())
            .filter(|&tick| match direction {
                SwapDirection::ZeroForOne => tick <= current_tick && tick >= window_boundary,
                SwapDirection::OneForZero => tick > current_tick && tick <= window_boundary,
            })
    } else {
        None
    };
    let (next_initialized, next_tick) = direct_zero_liq_init.map_or_else(
        || {
            let bitmap_boundary = ekubo_bitmap_boundary(current_tick, pool.tick_spacing, direction);
            let next_init = next_idx
                .and_then(|idx| pool.ticks.get(idx).copied())
                .filter(|&tick| match direction {
                    SwapDirection::ZeroForOne => tick >= bitmap_boundary,
                    SwapDirection::OneForZero => tick <= bitmap_boundary,
                })
                .filter(|_| pool.tick_spacing != 0);
            if liquidity == 0 && pool.tick_spacing != 0 && next_init.is_none() {
                let spacing = pool.tick_spacing;
                let win_word =
                    (window_boundary.div_euclid(spacing) + EKUBO_BITMAP_OFFSET).div_euclid(256);
                let pre_boundary = match direction {
                    SwapDirection::ZeroForOne if bitmap_boundary > window_boundary => {
                        let edge = ((win_word + 1) * 256 - EKUBO_BITMAP_OFFSET)
                            .saturating_mul(spacing)
                            .clamp(MIN_EKUBO_TICK, MAX_EKUBO_TICK);
                        (edge < bitmap_boundary && edge > window_boundary).then_some(edge)
                    }
                    SwapDirection::OneForZero if bitmap_boundary < window_boundary => {
                        let edge = ((win_word - 1) * 256 + 255 - EKUBO_BITMAP_OFFSET)
                            .saturating_mul(spacing)
                            .clamp(MIN_EKUBO_TICK, MAX_EKUBO_TICK);
                        (edge > bitmap_boundary && edge < window_boundary).then_some(edge)
                    }
                    _ => None,
                };
                (None, pre_boundary.unwrap_or(bitmap_boundary))
            } else {
                (next_init, next_init.unwrap_or(bitmap_boundary))
            }
        },
        |init_tick| (Some(init_tick), init_tick),
    );
    let target_tick = match direction {
        SwapDirection::ZeroForOne => next_tick.max(window_boundary),
        SwapDirection::OneForZero => next_tick.min(window_boundary),
    };
    (next_initialized, next_tick, target_tick)
}

/// Exact `ceil(net * fee_q64 / (2^64 - fee_q64))` matching [`quote_ekubo_with_coverage_inner`].
#[inline]
fn ekubo_fee_on_net_up(net: U256, fee_q64: u64) -> Result<U256, ProtocolError> {
    if fee_q64 == 0 {
        return Ok(U256::ZERO);
    }
    if let Some(in128) = u256_low_u128(net)
        && let Some(prod) = in128.checked_mul(u128::from(fee_q64))
    {
        let comp = (1u128 << 64usize) - u128::from(fee_q64);
        let q = prod / comp;
        return Ok(U256::from(if prod - q * comp == 0 { q } else { q + 1 }));
    }
    let fee_rate = U256::from(fee_q64);
    let fee_complement = (U256::ONE << 64usize) - fee_rate;
    mul_div_up(net, fee_rate, fee_complement)
}

#[derive(Clone, Copy, Debug)]
struct EkuboFullCross {
    cum_in_after: U256,
    cum_out_after: U256,
    cum_fee_after: U256,
    post_tick: i32,
    post_liquidity: u128,
    post_crossed_ticks: u16,
}

#[derive(Clone, Copy, Debug)]
struct EkuboPrefixStep {
    sqrt_start: U256,
    sqrt_target: U256,
    liquidity: u128,
    pre_tick: i32,
    target_tick: i32,
    next_tick: i32,
    cross_idx: Option<usize>,
    pre_crossed_ticks: u16,
    enter_next: U256,
    full_cross: Option<EkuboFullCross>,
}

#[derive(Clone, Copy, Debug)]
struct EkuboFrontier {
    sqrt_price: U256,
    tick: i32,
    liquidity: u128,
    next_idx: Option<usize>,
    crossed_ticks: u16,
    cum_in: U256,
    cum_out: U256,
    cum_fee: U256,
    enter_next: U256,
    stop: ClmmFrontierStop,
}

/// Prepared immutable Ekubo Q128.128 quote context with a lazy monotonic prefix-sum cache
/// reducing repeated multi-probe Ekubo sweeps over `K` crossed ticks from `O(Q * K)` to
/// `O(K + Q log K)` with bit-exact 0-wei parity against [`quote_ekubo_with_coverage`].
#[derive(Debug)]
pub(crate) struct PreparedEkuboQ128<'a> {
    pool: ClmmPoolView<'a>,
    fee_q64: u64,
    direction: SwapDirection,
    window_boundary: i32,
    steps: SmallVec<[EkuboPrefixStep; 4]>,
    frontier: EkuboFrontier,
}

impl<'a> PreparedEkuboQ128<'a> {
    pub(crate) fn prepare(
        pool: ClmmPoolView<'a>,
        coverage: Option<TickWordCoverage>,
        fee_q64: u64,
        direction: SwapDirection,
    ) -> Result<Self, ProtocolError> {
        if pool.ticks.len() != pool.liquidity_net.len() {
            return Err(ProtocolError::InvalidParameters(
                "Ekubo tick page slice lengths disagree",
            ));
        }
        if pool.sqrt_price_x96 < MIN_EKUBO_SQRT_RATIO || pool.sqrt_price_x96 > MAX_EKUBO_SQRT_RATIO
        {
            return Err(ProtocolError::InvalidParameters(
                "Ekubo sqrtRatioX128 out of range",
            ));
        }
        if !(0..=MAX_EKUBO_TICK_SPACING).contains(&pool.tick_spacing)
            || !(MIN_EKUBO_TICK - 1..=MAX_EKUBO_TICK).contains(&pool.tick)
        {
            return Err(ProtocolError::InvalidParameters(
                "invalid Ekubo tick or spacing",
            ));
        }
        let window_boundary = ekubo_window_boundary(
            &pool,
            coverage.and_then(TickWordCoverage::bounds),
            direction,
        )?;
        let pos = pool.ticks.partition_point(|&t| t <= pool.tick);
        let initial_next_idx = match direction {
            SwapDirection::ZeroForOne => pos.checked_sub(1),
            SwapDirection::OneForZero => Some(pos),
        };
        let frontier = EkuboFrontier {
            sqrt_price: pool.sqrt_price_x96,
            tick: pool.tick,
            liquidity: pool.liquidity,
            next_idx: initial_next_idx,
            crossed_ticks: 0,
            cum_in: U256::ZERO,
            cum_out: U256::ZERO,
            cum_fee: U256::ZERO,
            enter_next: U256::ZERO,
            stop: ClmmFrontierStop::Open,
        };
        Ok(Self {
            pool,
            fee_q64,
            direction,
            window_boundary,
            steps: SmallVec::new(),
            frontier,
        })
    }

    fn next_step_target(&self) -> (Option<i32>, i32, i32) {
        ekubo_next_step_target(
            &self.pool,
            self.window_boundary,
            self.direction,
            self.frontier.tick,
            self.frontier.liquidity,
            self.frontier.next_idx,
        )
    }

    fn apply_ekubo_tick_cross(
        &self,
        liquidity: u128,
        crossed_ticks: u16,
        cross_idx: Option<usize>,
        fallback_next_idx: Option<usize>,
        target_tick: i32,
    ) -> Result<(u128, u16, i32, Option<usize>), ProtocolError> {
        let (post_liq, post_crossed, post_next_idx) = if let Some(idx) = cross_idx {
            let delta = self.pool.liquidity_net.get(idx).copied().ok_or(
                ProtocolError::InvalidParameters("Ekubo liquidity_net index out of bounds"),
            )?;
            let next_liq = match self.direction {
                SwapDirection::ZeroForOne if delta == i128::MIN => liquidity
                    .checked_add(delta.unsigned_abs())
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                SwapDirection::ZeroForOne => apply_liquidity_delta(liquidity, -delta)?,
                SwapDirection::OneForZero => apply_liquidity_delta(liquidity, delta)?,
            };
            let next_crossed = crossed_ticks
                .checked_add(1)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let next_idx = match self.direction {
                SwapDirection::ZeroForOne => idx.checked_sub(1),
                SwapDirection::OneForZero => idx.checked_add(1),
            };
            (next_liq, next_crossed, next_idx)
        } else {
            (liquidity, crossed_ticks, fallback_next_idx)
        };
        let post_tick = match self.direction {
            SwapDirection::ZeroForOne => target_tick - 1,
            SwapDirection::OneForZero => target_tick,
        };
        Ok((post_liq, post_crossed, post_tick, post_next_idx))
    }

    fn compute_strict_hit_threshold(
        &self,
        sqrt_start: U256,
        sqrt_target: U256,
        liquidity: u128,
    ) -> Result<Option<U256>, ProtocolError> {
        let max_in = U256::from(i128::MAX.unsigned_abs());
        let net_min = match self.direction {
            SwapDirection::ZeroForOne => {
                if sqrt_target <= MIN_EKUBO_SQRT_RATIO {
                    return Ok(None);
                }
                let prev_q = prev_ekubo_sqrt_ratio(sqrt_target);
                let liq_x128 = U256::from(liquidity) << 128usize;
                let base = div_u256_fast(liq_x128, sqrt_start, Rounding::Down)?;
                let denom_min = div_u256_fast(liq_x128, prev_q, Rounding::Up)?;
                let Some(diff) = denom_min.checked_sub(base) else {
                    return Ok(None);
                };
                diff
            }
            SwapDirection::OneForZero => {
                if sqrt_target >= MAX_EKUBO_SQRT_RATIO {
                    return Ok(None);
                }
                let next_q = next_ekubo_sqrt_ratio(sqrt_target);
                let delta_min = next_q.saturating_sub(sqrt_start);
                mul_shr_u256(delta_min, U256::from(liquidity), 128, Rounding::Up)?
            }
        };
        if net_min > max_in {
            return Ok(None);
        }
        let fee = ekubo_fee_on_net_up(net_min, self.fee_q64)?;
        Ok(net_min.checked_add(fee))
    }

    fn compute_full_cross(
        &self,
        sqrt_target: U256,
        target_tick: i32,
        cross_idx: Option<usize>,
    ) -> Result<(EkuboFullCross, Option<usize>, U256), ProtocolError> {
        let pre = self.frontier;
        let step_in = match self.direction {
            SwapDirection::ZeroForOne => {
                ekubo_amount0_delta(sqrt_target, pre.sqrt_price, pre.liquidity, Rounding::Up)?
            }
            SwapDirection::OneForZero => {
                ekubo_amount1_delta(pre.sqrt_price, sqrt_target, pre.liquidity, Rounding::Up)?
            }
        };
        let step_out = match self.direction {
            SwapDirection::ZeroForOne => {
                ekubo_amount1_delta(sqrt_target, pre.sqrt_price, pre.liquidity, Rounding::Down)?
            }
            SwapDirection::OneForZero => {
                ekubo_amount0_delta(pre.sqrt_price, sqrt_target, pre.liquidity, Rounding::Down)?
            }
        };
        let step_fee = ekubo_fee_on_net_up(step_in, self.fee_q64)?;
        let consumed = step_in
            .checked_add(step_fee)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let cum_in_after = pre
            .cum_in
            .checked_add(consumed)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let cum_out_after = pre
            .cum_out
            .checked_add(step_out)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let cum_fee_after = pre
            .cum_fee
            .checked_add(step_fee)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let (post_liq, post_crossed, post_tick, next_idx) = self.apply_ekubo_tick_cross(
            pre.liquidity,
            pre.crossed_ticks,
            cross_idx,
            pre.next_idx,
            target_tick,
        )?;
        let Some(rem_strict) =
            self.compute_strict_hit_threshold(pre.sqrt_price, sqrt_target, pre.liquidity)?
        else {
            return Err(ProtocolError::Math(KernelMathError::Overflow));
        };
        if rem_strict < consumed {
            return Err(ProtocolError::Math(KernelMathError::Underflow));
        }
        let strict_thresh = pre
            .cum_in
            .checked_add(rem_strict)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let pos_rem_thresh = cum_in_after
            .checked_add(U256::ONE)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let enter_next = pre.enter_next.max(strict_thresh).max(pos_rem_thresh);
        Ok((
            EkuboFullCross {
                cum_in_after,
                cum_out_after,
                cum_fee_after,
                post_tick,
                post_liquidity: post_liq,
                post_crossed_ticks: post_crossed,
            },
            next_idx,
            enter_next,
        ))
    }

    fn record_positive_step(
        &mut self,
        sqrt_target: U256,
        target_tick: i32,
        next_tick: i32,
        cross_idx: Option<usize>,
    ) -> bool {
        let pre = self.frontier;
        let (cross_opt, next_idx_opt, enter_next) =
            match self.compute_full_cross(sqrt_target, target_tick, cross_idx) {
                Ok((cross, next_idx, enter_next)) => (Some(cross), Some(next_idx), enter_next),
                Err(_) => (None, None, U256::MAX),
            };
        if self.steps.len() == 4 {
            self.steps.reserve_exact(20);
        }
        self.steps.push(EkuboPrefixStep {
            sqrt_start: pre.sqrt_price,
            sqrt_target,
            liquidity: pre.liquidity,
            pre_tick: pre.tick,
            target_tick,
            next_tick,
            cross_idx,
            pre_crossed_ticks: pre.crossed_ticks,
            enter_next,
            full_cross: cross_opt,
        });
        if target_tick != next_tick {
            self.frontier.stop =
                ClmmFrontierStop::Exhausted(ClmmFrontierError::TickWindowExhausted {
                    current_tick: pre.tick,
                    boundary_tick: self.window_boundary,
                });
            return false;
        }
        if let (Some(cross), Some(next_idx)) = (cross_opt, next_idx_opt) {
            self.frontier.sqrt_price = sqrt_target;
            self.frontier.tick = cross.post_tick;
            self.frontier.liquidity = cross.post_liquidity;
            self.frontier.crossed_ticks = cross.post_crossed_ticks;
            self.frontier.next_idx = next_idx;
            self.frontier.cum_in = cross.cum_in_after;
            self.frontier.cum_out = cross.cum_out_after;
            self.frontier.cum_fee = cross.cum_fee_after;
            self.frontier.enter_next = enter_next;
            true
        } else {
            self.frontier.stop = ClmmFrontierStop::DeferredCrossError;
            false
        }
    }

    fn advance_one_step(&mut self) -> bool {
        let price_limit = match self.direction {
            SwapDirection::ZeroForOne => MIN_EKUBO_SQRT_RATIO,
            SwapDirection::OneForZero => MAX_EKUBO_SQRT_RATIO,
        };
        loop {
            if self.frontier.sqrt_price == price_limit {
                self.frontier.stop =
                    ClmmFrontierStop::Exhausted(ClmmFrontierError::TickWindowExhausted {
                        current_tick: self.frontier.tick,
                        boundary_tick: self.window_boundary,
                    });
                return false;
            }
            let (next_initialized, next_tick, target_tick) = self.next_step_target();
            let sqrt_target = match get_ekubo_sqrt_ratio_at_tick(target_tick) {
                Ok(r) => r,
                Err(err) => {
                    self.frontier.stop =
                        ClmmFrontierStop::Exhausted(ClmmFrontierError::from_protocol_error(&err));
                    return false;
                }
            };
            if match self.direction {
                SwapDirection::ZeroForOne => sqrt_target > self.frontier.sqrt_price,
                SwapDirection::OneForZero => sqrt_target < self.frontier.sqrt_price,
            } {
                self.frontier.stop =
                    ClmmFrontierStop::Exhausted(ClmmFrontierError::TickWindowExhausted {
                        current_tick: self.frontier.tick,
                        boundary_tick: self.window_boundary,
                    });
                return false;
            }
            let cross_idx = next_initialized.and(self.frontier.next_idx);
            if self.frontier.sqrt_price == sqrt_target || self.frontier.liquidity == 0 {
                if target_tick != next_tick {
                    self.frontier.stop =
                        ClmmFrontierStop::Exhausted(ClmmFrontierError::TickWindowExhausted {
                            current_tick: self.frontier.tick,
                            boundary_tick: self.window_boundary,
                        });
                    return false;
                }
                match self.apply_ekubo_tick_cross(
                    self.frontier.liquidity,
                    self.frontier.crossed_ticks,
                    cross_idx,
                    self.frontier.next_idx,
                    target_tick,
                ) {
                    Ok((post_liq, post_crossed, post_tick, next_idx)) => {
                        self.frontier.sqrt_price = sqrt_target;
                        self.frontier.liquidity = post_liq;
                        self.frontier.crossed_ticks = post_crossed;
                        self.frontier.tick = post_tick;
                        self.frontier.next_idx = next_idx;
                        continue;
                    }
                    Err(err) => {
                        self.frontier.stop = ClmmFrontierStop::Exhausted(
                            ClmmFrontierError::from_protocol_error(&err),
                        );
                        return false;
                    }
                }
            }
            return self.record_positive_step(sqrt_target, target_tick, next_tick, cross_idx);
        }
    }

    fn finalize_quote(
        amount_in: U256,
        total_out: U256,
        total_fee: U256,
        crossed_ticks: u16,
        post_state: ClmmPostState,
    ) -> Result<ClmmSwapQuote, ProtocolError> {
        if total_out > U256::from(i128::MAX.unsigned_abs()) {
            return Err(ProtocolError::Math(KernelMathError::Overflow));
        }
        let estimated_gas = EKUBO_BASE_SWAP_GAS
            .saturating_add(u64::from(crossed_ticks).saturating_mul(CLMM_PER_TICK_GAS));
        Ok(ClmmSwapQuote {
            amount_in,
            amount_out: total_out,
            fee_paid: total_fee,
            protocol_fee_paid: U256::ZERO,
            crossed_ticks,
            estimated_gas,
            post_state,
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single-segment Ekubo step evaluator mirroring quote_ekubo_with_coverage_inner"
    )]
    #[inline]
    fn quote_on_step(
        &self,
        step_pos: usize,
        step: &EkuboPrefixStep,
        amount_in: U256,
        post_tick: ComputePostTick,
    ) -> Result<ClmmSwapQuote, ProtocolError> {
        let (cum_in_before, cum_out_before, cum_fee_before) = step_pos
            .checked_sub(1)
            .and_then(|prev_idx| self.steps.get(prev_idx))
            .and_then(|prev| prev.full_cross)
            .map_or((U256::ZERO, U256::ZERO, U256::ZERO), |prev| {
                (prev.cum_in_after, prev.cum_out_after, prev.cum_fee_after)
            });

        let rem = amount_in.saturating_sub(cum_in_before);
        let fee = if let Some(rem128) = u256_low_u128(rem) {
            U256::from(mul_u128_u64_shr64_up(rem128, self.fee_q64))
        } else {
            mul_shr_u256(rem, U256::from(self.fee_q64), 64, Rounding::Up)?
        };
        let net = rem - fee;
        let candidate = match self.direction {
            SwapDirection::ZeroForOne => {
                ekubo_next_sqrt_from_amount0_up(step.sqrt_start, step.liquidity, net)?
            }
            SwapDirection::OneForZero => {
                ekubo_next_sqrt_from_amount1_down(step.sqrt_start, step.liquidity, net)?
            }
        };
        let hit_limit = match self.direction {
            SwapDirection::ZeroForOne => candidate < step.sqrt_target,
            SwapDirection::OneForZero => candidate > step.sqrt_target,
        };
        if hit_limit && let Some(cross) = step.full_cross {
            if step.target_tick != step.next_tick {
                let tick_out = if matches!(post_tick, ComputePostTick::Compute) {
                    get_ekubo_tick_at_sqrt_ratio_bounded(
                        step.sqrt_target,
                        step.target_tick,
                        step.target_tick,
                    )?
                } else {
                    step.pre_tick
                };
                return Self::finalize_quote(
                    amount_in,
                    cross.cum_out_after,
                    cross.cum_fee_after,
                    step.pre_crossed_ticks,
                    ClmmPostState {
                        sqrt_price_x96: step.sqrt_target,
                        tick: tick_out,
                        liquidity: step.liquidity,
                    },
                );
            }
            return Self::finalize_quote(
                amount_in,
                cross.cum_out_after,
                cross.cum_fee_after,
                cross.post_crossed_ticks,
                ClmmPostState {
                    sqrt_price_x96: step.sqrt_target,
                    tick: cross.post_tick,
                    liquidity: cross.post_liquidity,
                },
            );
        }

        let sqrt_next = if hit_limit {
            step.sqrt_target
        } else {
            candidate
        };
        let step_out = match self.direction {
            SwapDirection::ZeroForOne => {
                ekubo_amount1_delta(sqrt_next, step.sqrt_start, step.liquidity, Rounding::Down)?
            }
            SwapDirection::OneForZero => {
                ekubo_amount0_delta(step.sqrt_start, sqrt_next, step.liquidity, Rounding::Down)?
            }
        };
        let (consumed, step_fee) = if hit_limit {
            let step_in = match self.direction {
                SwapDirection::ZeroForOne => {
                    ekubo_amount0_delta(sqrt_next, step.sqrt_start, step.liquidity, Rounding::Up)?
                }
                SwapDirection::OneForZero => {
                    ekubo_amount1_delta(step.sqrt_start, sqrt_next, step.liquidity, Rounding::Up)?
                }
            };
            let step_fee = ekubo_fee_on_net_up(step_in, self.fee_q64)?;
            let consumed = step_in
                .checked_add(step_fee)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            (consumed, step_fee)
        } else if sqrt_next == step.sqrt_start {
            (rem, rem)
        } else {
            (rem, fee)
        };
        let rem_after = rem
            .checked_sub(consumed)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        let total_out = cum_out_before
            .checked_add(step_out)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let total_fee = cum_fee_before
            .checked_add(step_fee)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        if sqrt_next != step.sqrt_target {
            let final_tick = if matches!(post_tick, ComputePostTick::Compute)
                && sqrt_next != step.sqrt_start
            {
                get_ekubo_tick_at_sqrt_ratio_bounded(sqrt_next, step.pre_tick, step.target_tick)?
            } else {
                step.pre_tick
            };
            return Self::finalize_quote(
                amount_in,
                total_out,
                total_fee,
                step.pre_crossed_ticks,
                ClmmPostState {
                    sqrt_price_x96: sqrt_next,
                    tick: final_tick,
                    liquidity: step.liquidity,
                },
            );
        }
        if step.target_tick != step.next_tick {
            if !rem_after.is_zero() {
                return Err(ProtocolError::TickWindowExhausted {
                    current_tick: step.pre_tick,
                    boundary_tick: self.window_boundary,
                });
            }
            let final_tick = if matches!(post_tick, ComputePostTick::Compute) {
                get_ekubo_tick_at_sqrt_ratio_bounded(sqrt_next, step.target_tick, step.target_tick)?
            } else {
                step.pre_tick
            };
            return Self::finalize_quote(
                amount_in,
                total_out,
                total_fee,
                step.pre_crossed_ticks,
                ClmmPostState {
                    sqrt_price_x96: sqrt_next,
                    tick: final_tick,
                    liquidity: step.liquidity,
                },
            );
        }
        let (post_liq, post_crossed, post_tick_val, _) = self.apply_ekubo_tick_cross(
            step.liquidity,
            step.pre_crossed_ticks,
            step.cross_idx,
            None,
            step.target_tick,
        )?;
        Self::finalize_quote(
            amount_in,
            total_out,
            total_fee,
            post_crossed,
            ClmmPostState {
                sqrt_price_x96: sqrt_next,
                tick: post_tick_val,
                liquidity: post_liq,
            },
        )
    }

    pub(crate) fn quote(
        &mut self,
        amount_in: U256,
        post_tick: ComputePostTick,
    ) -> Result<ClmmSwapQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        if amount_in > U256::from(i128::MAX.unsigned_abs()) {
            return Err(ProtocolError::Math(KernelMathError::Overflow));
        }

        while matches!(self.frontier.stop, ClmmFrontierStop::Open)
            && (self.steps.is_empty() || self.frontier.enter_next <= amount_in)
        {
            if !self.advance_one_step() {
                break;
            }
        }

        let step_pos = self.steps.partition_point(|s| s.enter_next <= amount_in);
        if let Some(step) = self.steps.get(step_pos) {
            self.quote_on_step(step_pos, step, amount_in, post_tick)
        } else if let ClmmFrontierStop::Exhausted(err) = self.frontier.stop {
            Err(err.into_protocol_error())
        } else {
            Err(ProtocolError::TickWindowExhausted {
                current_tick: self.frontier.tick,
                boundary_tick: self.window_boundary,
            })
        }
    }
}

impl ClmmFeeSplit {
    fn protocol_fee(self, step: &StepOutcome) -> Result<U256, ProtocolError> {
        match self {
            Self::None => Ok(U256::ZERO),
            Self::Ambient(take) => {
                mul_shr_u256(step.fee_amount, U256::from(take), 8, Rounding::Down)
            }
            Self::Singleton {
                protocol_ppm,
                swap_ppm,
            } if protocol_ppm == swap_ppm => Ok(step.fee_amount),
            Self::Singleton { protocol_ppm, .. } => mul_div_down(
                step.amount_in
                    .checked_add(step.fee_amount)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                U256::from(protocol_ppm),
                U256::from(1_000_000u32),
            ),
        }
    }
}

pub(super) fn quote_clmm_with_fee_split(
    pool: &ClmmPoolView<'_>,
    direction: SwapDirection,
    amount_in: U256,
    fee_split: ClmmFeeSplit,
    post_tick: ComputePostTick,
) -> Result<ClmmSwapQuote, ProtocolError> {
    quote_clmm_with_fee_split_inner(pool, direction, amount_in, fee_split, post_tick)
}

#[expect(
    clippy::too_many_lines,
    reason = "single-loop UniswapV3Pool.sol word-boundary + initialized-tick swap state machine"
)]
fn quote_clmm_with_fee_split_inner(
    pool: &ClmmPoolView<'_>,
    direction: SwapDirection,
    amount_in: U256,
    fee_split: ClmmFeeSplit,
    post_tick: ComputePostTick,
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
    let mut protocol_fee_paid = U256::ZERO;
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
        // When `liquidity == 0`, intermediate empty word boundaries consume zero input, produce
        // zero output/fee, and leave liquidity unchanged, so we can jump straight to
        // `next_init_tick` (avoiding O(gap / (256 * tick_spacing)) empty word steps and cache spill).
        let (target_tick, initialized) = if liquidity == 0
            && match direction {
                SwapDirection::ZeroForOne => next_init_tick <= current_tick,
                SwapDirection::OneForZero => next_init_tick > current_tick,
            } {
            (next_init_tick, true)
        } else {
            let word_boundary = next_word_boundary_tick(current_tick, pool.tick_spacing, direction);
            match direction {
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
            protocol_fee_paid = protocol_fee_paid
                .checked_add(fee_split.protocol_fee(&step)?)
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
            if matches!(post_tick, ComputePostTick::Compute) && sqrt_price != sqrt_start {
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
        protocol_fee_paid,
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
    let fee_complement_u32 = 1_000_000u32.saturating_sub(pool.fee_ppm);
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
            let gross_in =
                mul_div_u32_fast(net_in, 1_000_000u32, fee_complement_u32, Rounding::Down)?;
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

#[inline]
fn div_ceil(a: U256, b: U256) -> Result<U256, ProtocolError> {
    div_ceil_u256(a, b)
}

/// Returns V2 Core's compact tick sqrt ratio expanded to Q128.128.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `tick` lies outside
/// `[MIN_EKUBO_TICK, MAX_EKUBO_TICK]`.
pub fn get_ekubo_sqrt_ratio_at_tick(tick: i32) -> Result<U256, ProtocolError> {
    // Unconditional analytical upper bound on `|r_app - r_exact|` from 8+7+7+5 split (19 remaining
    // bits => at most 19 truncations; empirical range is `[-3, +3]`).
    const EKUBO_ULP_BOUND: u128 = 19;
    const LOW34_MASK: u128 = (1u128 << 34usize) - 1;

    if !(MIN_EKUBO_TICK..=MAX_EKUBO_TICK).contains(&tick) {
        return Err(ProtocolError::InvalidParameters(
            "Ekubo tick outside [MIN_EKUBO_TICK, MAX_EKUBO_TICK]",
        ));
    }
    let abs_tick = tick.unsigned_abs();
    if abs_tick == 0 {
        return Ok(Q128);
    }

    let b0 = u32_byte_usize(abs_tick);
    let b1 = u32_byte_usize((abs_tick >> 8usize) & 0x7F);
    let b2 = u32_byte_usize((abs_tick >> 15usize) & 0x7F);
    let b3 = u32_byte_usize(abs_tick >> 22usize);

    if tick > 0 {
        // Division-free normalized 8+7+7+5 positive radix LUT: `round_ekubo_sqrt_ratio` keeps
        // only 94 significand bits (leaving >= 34 guard bits), certifying 100% of ticks in
        // `1..=10_000_000` and >97% across `1..=44_000_000` with zero `U256` divisions.
        if let Some(lo_mant) = EKUBO_POS_LOW8.get(b0).copied() {
            let mut cur = PosRadix {
                mant: lo_mant,
                exp: 0,
            };
            if b1 != 0
                && let Some(m1) = EKUBO_POS_MID7.get(b1).copied()
            {
                cur = mul_pos_radix(cur, PosRadix { mant: m1, exp: 0 });
            }
            if b2 != 0
                && let Some(f) = EKUBO_POS_HI7.get(b2).copied()
            {
                cur = mul_pos_radix(cur, f);
            }
            if b3 != 0
                && let Some(f) = EKUBO_POS_TOP5.get(b3).copied()
            {
                cur = mul_pos_radix(cur, f);
            }
            let exp_u32 = u32::from(cur.exp);
            if exp_u32 <= 50 {
                let (rsh, tier_shift) = if exp_u32 <= 31 {
                    (65u32.wrapping_sub(exp_u32), 66usize)
                } else {
                    (97u32.wrapping_sub(exp_u32), 98usize)
                };
                let mask = (1u128 << rsh) - 1;
                let low = cur.mant & mask;
                // Verified across all Ekubo tiers: empirical max `|diff| / 2^(exp + 1) <= 1.1`,
                // so `(3 << (exp + 1)) + 32` keeps >2.7x analytical safety margin.
                let margin = (3u128 << (exp_u32 + 1)) + 32;
                if low >= margin
                    && low.saturating_add(margin) <= mask
                    && cur.mant <= u128::MAX.saturating_sub(margin)
                {
                    return Ok(U256::from(cur.mant >> rsh) << tier_shift);
                }
            }
        }
    } else if abs_tick <= 44_360_000 {
        let mut r_app = EKUBO_LOW8_RATIOS.get(b0).copied().unwrap_or(0);
        if b1 != 0 {
            let f = EKUBO_MID7_RATIOS.get(b1).copied().unwrap_or(0);
            r_app = if r_app == 0 {
                f
            } else {
                mul_u128_shr128(r_app, f)
            };
        }
        if b2 != 0 {
            let f = EKUBO_HI7_RATIOS.get(b2).copied().unwrap_or(0);
            r_app = if r_app == 0 {
                f
            } else {
                mul_u128_shr128(r_app, f)
            };
        }
        if b3 != 0 {
            let f = EKUBO_TOP5_RATIOS.get(b3).copied().unwrap_or(0);
            r_app = if r_app == 0 {
                f
            } else {
                mul_u128_shr128(r_app, f)
            };
        }
        if r_app >= (1u128 << 96usize) + EKUBO_ULP_BOUND {
            let low34 = r_app & LOW34_MASK;
            if (EKUBO_ULP_BOUND..=LOW34_MASK - EKUBO_ULP_BOUND).contains(&low34) {
                return Ok(U256::from((r_app >> 34usize) << 34usize));
            }
        }
    }

    let ratio_u128 = exact_ekubo_neg_ratio(abs_tick);
    let mut ratio = U256::from(ratio_u128);
    if tick > 0 {
        ratio = U256::MAX
            .checked_div(ratio)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
    }
    Ok(round_ekubo_sqrt_ratio(ratio, Rounding::Down))
}

// Each compact price tier stores 94 significand bits and discards a different number of bits.
fn round_ekubo_sqrt_ratio(ratio: U256, rounding: Rounding) -> U256 {
    for shift in [2usize, 34, 66, 98] {
        let addend = match rounding {
            Rounding::Down => U256::ZERO,
            Rounding::Up => (U256::ONE << shift) - U256::ONE,
        };
        if ratio < (U256::ONE << (94 + shift)) - addend {
            return ((ratio + addend) >> shift) << shift;
        }
    }
    // A candidate above the compact container always exceeds the swap's price limit.
    U256::MAX
}

/// Exact inverse of [`get_ekubo_sqrt_ratio_at_tick`] over `[MIN_EKUBO_TICK, MAX_EKUBO_TICK]`
/// using pure-integer Q62 LUT + degree-3 minimax `log2` estimation with certified tight bracket.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `sqrt_x128` is out of range.
pub fn get_ekubo_tick_at_sqrt_ratio(sqrt_x128: U256) -> Result<i32, ProtocolError> {
    // Exact 80-digit rounded `2^42 / log2(sqrt(1.000001))`.
    const RECIP_LOG2_SQRT_1P000001_Q42: i128 = 6_096_990_126_779_514_664;
    // Worst-case error of `log2_q62_u256` across `[-88_722_835, 88_722_835]` is `< 7.2e-6` ticks;
    // `2^-10 = 9.77e-4` ticks gives >135x certified safety margin while keeping
    // `tick_low == tick_high` (0 `get_ekubo_sqrt_ratio_at_tick` calls) on >99.8% of inputs.
    const MARGIN_Q84: i128 = 1i128 << 74usize;

    if sqrt_x128 < MIN_EKUBO_SQRT_RATIO || sqrt_x128 > MAX_EKUBO_SQRT_RATIO {
        return Err(ProtocolError::InvalidParameters(
            "Ekubo sqrtRatioX128 outside [MIN_EKUBO_SQRT_RATIO, MAX_EKUBO_SQRT_RATIO]",
        ));
    }
    if sqrt_x128 == MAX_EKUBO_SQRT_RATIO {
        return Ok(MAX_EKUBO_TICK);
    }

    // `|log2_q42| <= 64 * 2^42 = 2^48`, `RECIP < 2^63` => product `< 2^111 << 2^127`.
    let log2_q42 = log2_q62_u256(sqrt_x128, 128) >> 20usize;
    let ticks_q84 = log2_q42 * RECIP_LOG2_SQRT_1P000001_Q42;
    let tick_low = i32::try_from((ticks_q84 - MARGIN_Q84) >> 84usize)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
        .clamp(MIN_EKUBO_TICK, MAX_EKUBO_TICK);
    let tick_high = i32::try_from((ticks_q84 + MARGIN_Q84) >> 84usize)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
        .clamp(MIN_EKUBO_TICK, MAX_EKUBO_TICK);

    if tick_low == tick_high {
        Ok(tick_low)
    } else if get_ekubo_sqrt_ratio_at_tick(tick_high)? <= sqrt_x128 {
        Ok(tick_high)
    } else {
        Ok(tick_low)
    }
}

fn get_ekubo_tick_at_sqrt_ratio_bounded(
    sqrt_x128: U256,
    _lo_hint: i32,
    _hi_hint: i32,
) -> Result<i32, ProtocolError> {
    get_ekubo_tick_at_sqrt_ratio(sqrt_x128)
}

fn ekubo_amount0_delta(
    sqrt_a: U256,
    sqrt_b: U256,
    liquidity: u128,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    let (low, high) = if sqrt_a <= sqrt_b {
        (sqrt_a, sqrt_b)
    } else {
        (sqrt_b, sqrt_a)
    };
    if low.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    if liquidity == 0 || low == high {
        return Ok(U256::ZERO);
    }
    // `liq_x128 = liquidity << 128` fits in `U256`, and `diff = high - low < high` implies
    // `step1 = liq_x128 * diff / high <= liq_x128 < 2^256` unconditionally for both roundings.
    let liq_x128 = U256::from(liquidity) << 128usize;
    let diff = high.saturating_sub(low);
    let step1 = mul_div(liq_x128, diff, high, rounding)?;
    div_u256_fast(step1, low, rounding)
}

fn ekubo_amount1_delta(
    sqrt_a: U256,
    sqrt_b: U256,
    liquidity: u128,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    let (low, high) = if sqrt_a <= sqrt_b {
        (sqrt_a, sqrt_b)
    } else {
        (sqrt_b, sqrt_a)
    };
    if liquidity == 0 || low == high {
        return Ok(U256::ZERO);
    }
    let diff = high.saturating_sub(low);
    if let Some(diff128) = u256_low_u128(diff) {
        let (lo, hi) = mul_u128_wide(liquidity, diff128);
        return match rounding {
            Rounding::Down => Ok(U256::from(hi)),
            Rounding::Up => {
                if lo == 0 {
                    Ok(U256::from(hi))
                } else {
                    U256::from(hi)
                        .checked_add(U256::ONE)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
                }
            }
        };
    }
    mul_shr_u256(U256::from(liquidity), diff, 128, rounding)
}

fn ekubo_next_sqrt_from_amount0_up(
    sqrt_x128: U256,
    liquidity: u128,
    amount_in: U256,
) -> Result<U256, ProtocolError> {
    if amount_in.is_zero() {
        return Ok(sqrt_x128);
    }
    let liq_x128 = U256::from(liquidity) << 128usize;
    // Core floors liquidity / sqrt price before adding the input, then rounds the ratio up.
    let denom = div_u256_fast(liq_x128, sqrt_x128, Rounding::Down)?
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    Ok(round_ekubo_sqrt_ratio(
        div_u256_fast(liq_x128, denom, Rounding::Up)?,
        Rounding::Up,
    ))
}

fn ekubo_next_sqrt_from_amount1_down(
    sqrt_x128: U256,
    liquidity: u128,
    amount_in: U256,
) -> Result<U256, ProtocolError> {
    if amount_in.is_zero() {
        return Ok(sqrt_x128);
    }
    // `amount_in <= i128::MAX < 2^127`, so `amount_in * 2^128` fits exactly in `U256` with zero
    // multiplication, and `q >= 2^256` would overflow `sqrt_x128 + q` in `U256` anyway.
    let q = if let Some(amt128) = u256_low_u128(amount_in) {
        div_u256_fast(
            U256::from(amt128) << 128usize,
            U256::from(liquidity),
            Rounding::Down,
        )?
    } else {
        mul_div_down(amount_in, Q128, U256::from(liquidity))?
    };
    let next = sqrt_x128
        .checked_add(q)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    Ok(round_ekubo_sqrt_ratio(next, Rounding::Down))
}

/// Quotes an exact-input Ekubo V2 swap with the native Q0.64 fee from the pool key.
/// Without bitmap coverage metadata, the first and last supplied ticks bound the quote.
///
/// # Errors
///
/// Returns a validation, arithmetic, or tick-window error.
pub fn quote_ekubo_exact_in(
    pool: &ClmmPoolView<'_>,
    fee_q64: u64,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ClmmSwapQuote, ProtocolError> {
    quote_ekubo_with_coverage(
        pool,
        None,
        fee_q64,
        direction,
        amount_in,
        ComputePostTick::Compute,
    )
}

pub(super) fn quote_ekubo_with_coverage(
    pool: &ClmmPoolView<'_>,
    coverage: Option<TickWordCoverage>,
    fee_q64: u64,
    direction: SwapDirection,
    amount_in: U256,
    post_tick: ComputePostTick,
) -> Result<ClmmSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if pool.ticks.len() != pool.liquidity_net.len() {
        return Err(ProtocolError::InvalidParameters(
            "Ekubo tick page slice lengths disagree",
        ));
    }
    if pool.sqrt_price_x96 < MIN_EKUBO_SQRT_RATIO || pool.sqrt_price_x96 > MAX_EKUBO_SQRT_RATIO {
        return Err(ProtocolError::InvalidParameters(
            "Ekubo sqrtRatioX128 out of range",
        ));
    }
    if amount_in > U256::from(i128::MAX.unsigned_abs()) {
        return Err(ProtocolError::Math(KernelMathError::Overflow));
    }
    if !(0..=MAX_EKUBO_TICK_SPACING).contains(&pool.tick_spacing)
        || !(MIN_EKUBO_TICK - 1..=MAX_EKUBO_TICK).contains(&pool.tick)
    {
        return Err(ProtocolError::InvalidParameters(
            "invalid Ekubo tick or spacing",
        ));
    }
    let window_boundary =
        ekubo_window_boundary(pool, coverage.and_then(TickWordCoverage::bounds), direction)?;
    quote_ekubo_with_coverage_inner(
        pool,
        window_boundary,
        fee_q64,
        direction,
        amount_in,
        post_tick,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "complete Ekubo V2 tick walk with bitmap and hydrated window guards"
)]
fn quote_ekubo_with_coverage_inner(
    pool: &ClmmPoolView<'_>,
    window_boundary: i32,
    fee_q64: u64,
    direction: SwapDirection,
    amount_in: U256,
    post_tick: ComputePostTick,
) -> Result<ClmmSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if amount_in > U256::from(i128::MAX.unsigned_abs()) {
        return Err(ProtocolError::Math(KernelMathError::Overflow));
    }

    let fee_rate = U256::from(fee_q64);
    let mut sqrt_price = pool.sqrt_price_x96;
    let mut current_tick = pool.tick;
    let mut liquidity = pool.liquidity;
    let mut amount_remaining = amount_in;
    let mut total_out = U256::ZERO;
    let mut total_fee = U256::ZERO;
    let mut crossed_ticks: u16 = 0;

    let pos = pool.ticks.partition_point(|&t| t <= current_tick);
    let mut next_idx = match direction {
        SwapDirection::ZeroForOne => pos.checked_sub(1),
        SwapDirection::OneForZero => Some(pos),
    };
    let price_limit = match direction {
        SwapDirection::ZeroForOne => MIN_EKUBO_SQRT_RATIO,
        SwapDirection::OneForZero => MAX_EKUBO_SQRT_RATIO,
    };

    while !amount_remaining.is_zero() {
        if sqrt_price == price_limit {
            return Err(ProtocolError::TickWindowExhausted {
                current_tick,
                boundary_tick: window_boundary,
            });
        }
        let (next_initialized, next_tick, target_tick) = ekubo_next_step_target(
            pool,
            window_boundary,
            direction,
            current_tick,
            liquidity,
            next_idx,
        );
        let sqrt_target = get_ekubo_sqrt_ratio_at_tick(target_tick)?;
        if match direction {
            SwapDirection::ZeroForOne => sqrt_target > sqrt_price,
            SwapDirection::OneForZero => sqrt_target < sqrt_price,
        } {
            return Err(ProtocolError::TickWindowExhausted {
                current_tick,
                boundary_tick: window_boundary,
            });
        }
        let sqrt_start = sqrt_price;

        if sqrt_price != sqrt_target && liquidity > 0 {
            let fee = if let Some(rem128) = u256_low_u128(amount_remaining) {
                U256::from(mul_u128_u64_shr64_up(rem128, fee_q64))
            } else {
                mul_shr_u256(amount_remaining, fee_rate, 64, Rounding::Up)?
            };
            let net = amount_remaining - fee;
            let candidate = match direction {
                SwapDirection::ZeroForOne => {
                    ekubo_next_sqrt_from_amount0_up(sqrt_price, liquidity, net)?
                }
                SwapDirection::OneForZero => {
                    ekubo_next_sqrt_from_amount1_down(sqrt_price, liquidity, net)?
                }
            };
            let hit_limit = match direction {
                SwapDirection::ZeroForOne => candidate < sqrt_target,
                SwapDirection::OneForZero => candidate > sqrt_target,
            };
            let sqrt_next = if hit_limit { sqrt_target } else { candidate };
            let step_out = match direction {
                SwapDirection::ZeroForOne => {
                    ekubo_amount1_delta(sqrt_next, sqrt_price, liquidity, Rounding::Down)?
                }
                SwapDirection::OneForZero => {
                    ekubo_amount0_delta(sqrt_price, sqrt_next, liquidity, Rounding::Down)?
                }
            };
            let (consumed, step_fee) = if hit_limit {
                let step_in = match direction {
                    SwapDirection::ZeroForOne => {
                        ekubo_amount0_delta(sqrt_next, sqrt_price, liquidity, Rounding::Up)?
                    }
                    SwapDirection::OneForZero => {
                        ekubo_amount1_delta(sqrt_price, sqrt_next, liquidity, Rounding::Up)?
                    }
                };
                let step_fee = ekubo_fee_on_net_up(step_in, fee_q64)?;
                let consumed = step_in
                    .checked_add(step_fee)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                (consumed, step_fee)
            } else if sqrt_next == sqrt_price {
                (amount_remaining, amount_remaining)
            } else {
                (amount_remaining, fee)
            };
            amount_remaining = amount_remaining
                .checked_sub(consumed)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            total_out = total_out
                .checked_add(step_out)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            total_fee = total_fee
                .checked_add(step_fee)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            sqrt_price = sqrt_next;
        } else {
            sqrt_price = sqrt_target;
        }

        if sqrt_price != sqrt_target {
            if matches!(post_tick, ComputePostTick::Compute) && sqrt_price != sqrt_start {
                current_tick =
                    get_ekubo_tick_at_sqrt_ratio_bounded(sqrt_price, current_tick, target_tick)?;
            }
            break;
        }
        if target_tick != next_tick {
            if !amount_remaining.is_zero() {
                return Err(ProtocolError::TickWindowExhausted {
                    current_tick,
                    boundary_tick: window_boundary,
                });
            }
            if matches!(post_tick, ComputePostTick::Compute) {
                current_tick =
                    get_ekubo_tick_at_sqrt_ratio_bounded(sqrt_price, target_tick, target_tick)?;
            }
            break;
        }
        if next_initialized.is_some()
            && let Some(idx) = next_idx
        {
            let delta =
                pool.liquidity_net
                    .get(idx)
                    .copied()
                    .ok_or(ProtocolError::InvalidParameters(
                        "Ekubo liquidity_net index out of bounds",
                    ))?;
            liquidity = match direction {
                SwapDirection::ZeroForOne if delta == i128::MIN => liquidity
                    .checked_add(delta.unsigned_abs())
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                SwapDirection::ZeroForOne => apply_liquidity_delta(liquidity, -delta)?,
                SwapDirection::OneForZero => apply_liquidity_delta(liquidity, delta)?,
            };
            crossed_ticks = crossed_ticks
                .checked_add(1)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            next_idx = match direction {
                SwapDirection::ZeroForOne => idx.checked_sub(1),
                SwapDirection::OneForZero => idx.checked_add(1),
            };
        }
        current_tick = match direction {
            SwapDirection::ZeroForOne => target_tick - 1,
            SwapDirection::OneForZero => target_tick,
        };
    }
    // The V2 router negates the output delta as int128 for its minimum-output check.
    if total_out > U256::from(i128::MAX.unsigned_abs()) {
        return Err(ProtocolError::Math(KernelMathError::Overflow));
    }

    let estimated_gas = EKUBO_BASE_SWAP_GAS
        .saturating_add(u64::from(crossed_ticks).saturating_mul(CLMM_PER_TICK_GAS));

    Ok(ClmmSwapQuote {
        amount_in,
        amount_out: total_out,
        fee_paid: total_fee,
        protocol_fee_paid: U256::ZERO,
        crossed_ticks,
        estimated_gas,
        post_state: ClmmPostState {
            sqrt_price_x96: sqrt_price,
            tick: current_tick,
            liquidity,
        },
    })
}

fn ekubo_window_boundary(
    pool: &ClmmPoolView<'_>,
    covered_words: Option<(i32, i32)>,
    direction: SwapDirection,
) -> Result<i32, ProtocolError> {
    let (lower, upper) = if pool.tick_spacing == 0 {
        (MIN_EKUBO_TICK, MAX_EKUBO_TICK)
    } else if let Some((first, last)) = covered_words {
        (
            first.saturating_mul(256).saturating_mul(pool.tick_spacing),
            last.saturating_mul(256)
                .saturating_add(255)
                .saturating_mul(pool.tick_spacing),
        )
    } else if let (Some(&first), Some(&last)) = (pool.ticks.first(), pool.ticks.last()) {
        (first, last)
    } else {
        return Err(ProtocolError::TickWindowExhausted {
            current_tick: pool.tick,
            boundary_tick: pool.tick,
        });
    };
    Ok(match direction {
        SwapDirection::ZeroForOne => lower.max(MIN_EKUBO_TICK),
        SwapDirection::OneForZero => upper.min(MAX_EKUBO_TICK),
    })
}

fn ekubo_bitmap_boundary(tick: i32, spacing: i32, direction: SwapDirection) -> i32 {
    if spacing == 0 {
        return match direction {
            SwapDirection::ZeroForOne => MIN_EKUBO_TICK,
            SwapDirection::OneForZero => MAX_EKUBO_TICK,
        };
    }
    let offset_tick = tick.div_euclid(spacing) + EKUBO_BITMAP_OFFSET;
    let edge = match direction {
        SwapDirection::ZeroForOne => offset_tick.div_euclid(256) * 256,
        SwapDirection::OneForZero => (offset_tick + 1).div_euclid(256) * 256 + 255,
    };
    ((edge - EKUBO_BITMAP_OFFSET) * spacing).clamp(MIN_EKUBO_TICK, MAX_EKUBO_TICK)
}

#[derive(Clone, Copy)]
pub(super) struct ClmmFlavorExtras {
    pub(super) fee_otz_ppm: u32,
    pub(super) ambient_liq: u128,
    pub(super) protocol_take: u8,
}

/// Quotes an exact-input CLMM swap parameterized by [`ClmmFlavor`]:
/// - [`ClmmFlavor::UniV3Q96`]: standard Q64.96 tick walk
/// - [`ClmmFlavor::AlgebraDynFee`]: directional dynamic fee (`pool.fee_ppm` for `ZeroForOne`,
///   `fee_otz_ppm` for `OneForZero`)
/// - [`ClmmFlavor::AmbientL`]: combines concentrated `liquidity` with full-range `ambient_liq`
///   (supports pure ambient full-range swaps even when `pool.ticks` is empty, and preserves
///   `post_state.liquidity` as concentrated-only so overlay replay never double-adds `ambient_liq`)
///
/// Use [`quote_ekubo_exact_in`] with the native Q0.64 fee for [`ClmmFlavor::EkuboQ128`].
///
/// # Errors
///
/// Propagates underlying CLMM / Ekubo validation, liquidity, or tick-window errors.
pub fn quote_clmm_with_flavor(
    pool: &ClmmPoolView<'_>,
    flavor: ClmmFlavor,
    fee_otz_ppm: u32,
    ambient_liq: u128,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ClmmSwapQuote, ProtocolError> {
    quote_clmm_with_flavor_and_protocol_take(
        pool,
        flavor,
        ClmmFlavorExtras {
            fee_otz_ppm,
            ambient_liq,
            protocol_take: 0,
        },
        direction,
        amount_in,
        ComputePostTick::Compute,
    )
}

fn quote_ambient_full_range(
    pool: &ClmmPoolView<'_>,
    total_liq: u128,
    protocol_take: u8,
    direction: SwapDirection,
    amount_in: U256,
    post_tick: ComputePostTick,
) -> Result<ClmmSwapQuote, ProtocolError> {
    if total_liq == 0 {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Ambient pool has zero total liquidity",
        });
    }
    if pool.sqrt_price_x96 < MIN_SQRT_RATIO || pool.sqrt_price_x96 > MAX_SQRT_RATIO {
        return Err(ProtocolError::InvalidParameters(
            "Ambient sqrtPriceX96 out of range",
        ));
    }
    let sqrt_bound = match direction {
        SwapDirection::ZeroForOne => MIN_SQRT_RATIO,
        SwapDirection::OneForZero => MAX_SQRT_RATIO,
    };
    let step = compute_swap_step_exact_in(
        pool.sqrt_price_x96,
        sqrt_bound,
        total_liq,
        amount_in,
        pool.fee_ppm,
        direction,
    )?;
    let consumed = step
        .amount_in
        .checked_add(step.fee_amount)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if consumed < amount_in && step.sqrt_next == sqrt_bound {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Ambient full-range swap reached price boundary",
        });
    }
    let new_tick =
        if matches!(post_tick, ComputePostTick::Skip) || step.sqrt_next == pool.sqrt_price_x96 {
            pool.tick
        } else {
            get_tick_at_sqrt_ratio(step.sqrt_next)?
        };
    Ok(ClmmSwapQuote {
        amount_in,
        amount_out: step.amount_out,
        fee_paid: step.fee_amount,
        protocol_fee_paid: ClmmFeeSplit::Ambient(protocol_take).protocol_fee(&step)?,
        crossed_ticks: 0,
        estimated_gas: AMBIENT_BASE_SWAP_GAS,
        post_state: ClmmPostState {
            sqrt_price_x96: step.sqrt_next,
            tick: new_tick,
            liquidity: pool.liquidity,
        },
    })
}

pub(super) fn quote_clmm_with_flavor_and_protocol_take(
    pool: &ClmmPoolView<'_>,
    flavor: ClmmFlavor,
    extras: ClmmFlavorExtras,
    direction: SwapDirection,
    amount_in: U256,
    post_tick: ComputePostTick,
) -> Result<ClmmSwapQuote, ProtocolError> {
    match flavor {
        ClmmFlavor::UniV3Q96 => {
            quote_clmm_with_fee_split(pool, direction, amount_in, ClmmFeeSplit::None, post_tick)
        }
        ClmmFlavor::AlgebraDynFee => {
            let dir_fee = match direction {
                SwapDirection::ZeroForOne => pool.fee_ppm,
                SwapDirection::OneForZero => extras.fee_otz_ppm,
            };
            let view = ClmmPoolView {
                fee_ppm: dir_fee,
                ..*pool
            };
            quote_clmm_with_fee_split(&view, direction, amount_in, ClmmFeeSplit::None, post_tick)
        }
        ClmmFlavor::AmbientL => {
            if amount_in.is_zero() {
                return Err(ProtocolError::ZeroInputAmount);
            }
            if pool.fee_ppm >= 1_000_000 {
                return Err(ProtocolError::InvalidParameters(
                    "Ambient fee_ppm must be < 1_000_000",
                ));
            }
            let total_liq = pool
                .liquidity
                .checked_add(extras.ambient_liq)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            if pool.ticks.is_empty() {
                return quote_ambient_full_range(
                    pool,
                    total_liq,
                    extras.protocol_take,
                    direction,
                    amount_in,
                    post_tick,
                );
            }

            let view = ClmmPoolView {
                liquidity: total_liq,
                ..*pool
            };
            let mut quote = quote_clmm_with_fee_split(
                &view,
                direction,
                amount_in,
                ClmmFeeSplit::Ambient(extras.protocol_take),
                post_tick,
            )?;
            // Strip baseline `ambient_liq` back out so `post_state.liquidity` stores concentrated
            // liquidity only (prevents double-counting on subsequent overlay swaps).
            quote.post_state.liquidity = quote
                .post_state
                .liquidity
                .saturating_sub(extras.ambient_liq);
            quote.estimated_gas = AMBIENT_BASE_SWAP_GAS
                .saturating_add(u64::from(quote.crossed_ticks).saturating_mul(CLMM_PER_TICK_GAS));
            Ok(quote)
        }
        ClmmFlavor::EkuboQ128 => Err(ProtocolError::InvalidParameters(
            "Ekubo quoting requires a native Q0.64 fee",
        )),
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{U256, U512};
    use hpm_kernel::Rounding;
    use hpm_pool_state::{ClmmSoA, TickWordCoverage};
    use proptest::prelude::{
        Just, ProptestConfig, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use crate::error::ProtocolError;
    use crate::math::fixed::{
        Q128_U512, div_ceil_u512, mul_div_u512, mul_shr_u256, u256_to_u512, u512_to_u256,
    };

    use super::{
        ClmmFeeSplit, ClmmPoolView, ComputePostTick, MAX_EKUBO_SQRT_RATIO, MAX_EKUBO_TICK,
        MAX_SQRT_RATIO, MAX_TICK, MIN_EKUBO_SQRT_RATIO, MIN_EKUBO_TICK, MIN_SQRT_RATIO, MIN_TICK,
        PreparedClmmQ96, PreparedEkuboQ128, SwapDirection, ekubo_amount0_delta,
        ekubo_amount1_delta, ekubo_bitmap_boundary, ekubo_next_sqrt_from_amount0_up,
        ekubo_next_sqrt_from_amount1_down, get_ekubo_sqrt_ratio_at_tick,
        get_ekubo_tick_at_sqrt_ratio, get_ekubo_tick_at_sqrt_ratio_bounded, get_sqrt_ratio_at_tick,
        get_tick_at_sqrt_ratio, max_hydrated_input_clmm, quote_clmm_exact_in,
        quote_clmm_with_fee_split, quote_ekubo_exact_in, quote_ekubo_with_coverage,
        round_ekubo_sqrt_ratio,
    };

    fn run_parallel_slice<T: Sync, F: Fn(&T) + Sync>(items: &[T], check: F) {
        use core::sync::atomic::{AtomicUsize, Ordering};
        const MAX_WORKERS: usize = 16;
        const BATCH: usize = 64;
        let workers = std::thread::available_parallelism()
            .map_or(1, core::num::NonZeroUsize::get)
            .min(MAX_WORKERS)
            .min(items.len().div_ceil(BATCH).max(1));
        if workers <= 1 || items.len() < BATCH {
            for item in items {
                check(item);
            }
            return;
        }
        let next = AtomicUsize::new(0);
        let check_ref = &check;
        let next_ref = &next;
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                match std::thread::Builder::new().spawn_scoped(scope, move || {
                    loop {
                        let start = next_ref.fetch_add(BATCH, Ordering::Relaxed);
                        if start >= items.len() {
                            break;
                        }
                        let end = start.saturating_add(BATCH).min(items.len());
                        if let Some(slice) = items.get(start..end) {
                            for item in slice {
                                check_ref(item);
                            }
                        }
                    }
                }) {
                    Ok(handle) => handles.push(handle),
                    Err(_) => break,
                }
            }
            // Main thread also steals batches so zero work is lost if fewer workers spawn.
            loop {
                let start = next_ref.fetch_add(BATCH, Ordering::Relaxed);
                if start >= items.len() {
                    break;
                }
                let end = start.saturating_add(BATCH).min(items.len());
                if let Some(slice) = items.get(start..end) {
                    for item in slice {
                        check_ref(item);
                    }
                }
            }
            for handle in handles {
                handle.join().expect("parallel clmm test worker panicked");
            }
        });
    }

    /// Precomputed upper levels of the exact binary-search decision tree over `[min_tick, max_tick]`.
    /// Node `1` is the root; left child (`ratio > target`) is `2*node`, right child (`ratio <= target`)
    /// is `2*node + 1`. Evaluating those upper levels from the array produces the exact same `mid`
    /// comparisons and final tick as calling `eval_tick(mid)` at every step.
    struct BinarySearchTreeCache {
        nodes: Vec<U256>,
    }

    impl BinarySearchTreeCache {
        fn build(min_tick: i32, max_tick: i32, depth: u32, eval_tick: fn(i32) -> U256) -> Self {
            let size = 1usize << depth;
            let mut mids = vec![0i32; size];
            let mut queue = Vec::with_capacity(size);
            queue.push((1usize, min_tick, max_tick));
            let mut head = 0usize;
            while let Some(&(idx, lo, hi)) = queue.get(head) {
                head = head.saturating_add(1);
                if idx >= size || lo >= hi {
                    continue;
                }
                let diff = hi.saturating_sub(lo);
                let mid = lo.saturating_add(diff.saturating_add(1) / 2);
                if let Some(slot) = mids.get_mut(idx) {
                    *slot = mid;
                }
                let left = idx.saturating_mul(2);
                let right = left.saturating_add(1);
                if left < size {
                    queue.push((left, lo, mid.saturating_sub(1)));
                }
                if right < size {
                    queue.push((right, mid, hi));
                }
            }
            let mut nodes = vec![U256::ZERO; size];
            for idx in 1..size {
                if let (Some(&mid), Some(dst)) = (mids.get(idx), nodes.get_mut(idx)) {
                    *dst = eval_tick(mid);
                }
            }
            Self { nodes }
        }

        fn search(
            &self,
            min_tick: i32,
            max_tick: i32,
            max_ratio: U256,
            target: U256,
            eval_tick: fn(i32) -> U256,
        ) -> i32 {
            if target == max_ratio {
                return max_tick;
            }
            let mut lo = min_tick;
            let mut hi = max_tick;
            let mut idx = 1usize;
            while lo < hi {
                let diff = hi.saturating_sub(lo);
                let mid = lo.saturating_add(diff.saturating_add(1) / 2);
                let mid_ratio = if let Some(&cached) = self.nodes.get(idx) {
                    cached
                } else {
                    eval_tick(mid)
                };
                if mid_ratio <= target {
                    lo = mid;
                    if idx < self.nodes.len() {
                        idx = idx.saturating_mul(2).saturating_add(1);
                    }
                } else {
                    hi = mid.saturating_sub(1);
                    if idx < self.nodes.len() {
                        idx = idx.saturating_mul(2);
                    }
                }
            }
            lo
        }
    }

    fn ekubo_search_tree() -> &'static BinarySearchTreeCache {
        static TREE: std::sync::OnceLock<BinarySearchTreeCache> = std::sync::OnceLock::new();
        TREE.get_or_init(|| {
            BinarySearchTreeCache::build(MIN_EKUBO_TICK, MAX_EKUBO_TICK, 11, |t| {
                get_ekubo_sqrt_ratio_at_tick(t).unwrap()
            })
        })
    }

    fn univ3_search_tree() -> &'static BinarySearchTreeCache {
        static TREE: std::sync::OnceLock<BinarySearchTreeCache> = std::sync::OnceLock::new();
        TREE.get_or_init(|| {
            BinarySearchTreeCache::build(MIN_TICK, MAX_TICK, 10, |t| {
                get_sqrt_ratio_at_tick(t).unwrap()
            })
        })
    }

    fn ref_get_ekubo_tick_at_sqrt_ratio(sqrt_x128: U256) -> i32 {
        ekubo_search_tree().search(
            MIN_EKUBO_TICK,
            MAX_EKUBO_TICK,
            MAX_EKUBO_SQRT_RATIO,
            sqrt_x128,
            |t| get_ekubo_sqrt_ratio_at_tick(t).unwrap(),
        )
    }

    #[test]
    fn get_ekubo_tick_at_sqrt_ratio_matches_binary_search_across_full_range() {
        let one = U256::from(1u64);
        let mut ticks: Vec<i32> = Vec::new();
        // Extreme lower & upper boundaries, dense band around 0, and 94-bit compact tier edges.
        for t in MIN_EKUBO_TICK..=(MIN_EKUBO_TICK + 256) {
            ticks.push(t);
        }
        for t in (-44_361_441 - 128)..=(-44_361_441 + 128) {
            ticks.push(t);
        }
        for t in -1_024..=1_024 {
            ticks.push(t);
        }
        for t in (44_361_441 - 128)..=(44_361_441 + 128) {
            ticks.push(t);
        }
        for t in (MAX_EKUBO_TICK - 256)..=MAX_EKUBO_TICK {
            ticks.push(t);
        }
        // Strided full-range sweep across [-88_722_835, +88_722_835].
        let mut t = MIN_EKUBO_TICK;
        while t <= MAX_EKUBO_TICK {
            ticks.push(t);
            t = t.saturating_add(71_993);
        }

        let _ = ekubo_search_tree();
        run_parallel_slice(&ticks, |&tick| {
            let ratio = get_ekubo_sqrt_ratio_at_tick(tick).unwrap();
            assert_eq!(
                get_ekubo_tick_at_sqrt_ratio(ratio).unwrap(),
                tick,
                "exact Ekubo ratio mismatch at tick {tick}"
            );
            assert_eq!(
                get_ekubo_tick_at_sqrt_ratio_bounded(
                    ratio,
                    tick.saturating_sub(64),
                    tick.saturating_add(64)
                )
                .unwrap(),
                tick,
                "bounded Ekubo ratio mismatch at tick {tick}"
            );
            if tick > MIN_EKUBO_TICK {
                let prev_ratio = ratio - one;
                let expected_prev = ref_get_ekubo_tick_at_sqrt_ratio(prev_ratio);
                assert_eq!(
                    expected_prev,
                    tick - 1,
                    "strict monotonicity at tick {tick}"
                );
                assert_eq!(
                    get_ekubo_tick_at_sqrt_ratio(prev_ratio).unwrap(),
                    expected_prev,
                    "ratio - 1 mismatch at tick {tick}"
                );
            }
            if tick < MAX_EKUBO_TICK {
                let plus_one = ratio + one;
                assert_eq!(
                    get_ekubo_tick_at_sqrt_ratio(plus_one).unwrap(),
                    ref_get_ekubo_tick_at_sqrt_ratio(plus_one),
                    "ratio + 1 mismatch at tick {tick}"
                );
                let next_ratio = get_ekubo_sqrt_ratio_at_tick(tick + 1).unwrap();
                assert!(
                    next_ratio > ratio,
                    "Ekubo ratio must strictly increase at {tick}"
                );
                let mid_ratio = ratio + ((next_ratio - ratio) >> 1usize);
                assert_eq!(
                    get_ekubo_tick_at_sqrt_ratio(mid_ratio).unwrap(),
                    ref_get_ekubo_tick_at_sqrt_ratio(mid_ratio),
                    "mid ratio mismatch at tick {tick}"
                );
            }
        });
    }

    #[test]
    fn get_ekubo_tick_at_sqrt_ratio_bounded_and_out_of_range_checks() {
        let one = U256::from(1u64);
        // Bounded sub-ranges (tight, reversed, and intentionally disjoint hints).
        for tick in [
            MIN_EKUBO_TICK,
            -88_000_000,
            -44_361_441,
            -1,
            0,
            1_234,
            44_361_441,
            88_000_000,
            MAX_EKUBO_TICK,
        ] {
            let ratio = get_ekubo_sqrt_ratio_at_tick(tick).unwrap();
            for (lo, hi) in [
                (tick, tick),
                (tick.saturating_add(10), tick.saturating_sub(10)),
                (0, 100),
                (MIN_EKUBO_TICK, 0),
                (0, MAX_EKUBO_TICK),
            ] {
                assert_eq!(
                    get_ekubo_tick_at_sqrt_ratio_bounded(ratio, lo, hi).unwrap(),
                    tick,
                    "bounded ({lo}, {hi}) mismatch at tick {tick}"
                );
            }
        }

        // Out-of-range inputs must fail closed.
        for bad in [
            U256::ZERO,
            MIN_EKUBO_SQRT_RATIO - one,
            MAX_EKUBO_SQRT_RATIO + one,
            U256::MAX,
        ] {
            assert!(
                get_ekubo_tick_at_sqrt_ratio(bad).is_err(),
                "out-of-range Ekubo sqrt_x128 {bad} must fail"
            );
            assert!(
                get_ekubo_tick_at_sqrt_ratio_bounded(bad, MIN_EKUBO_TICK, MAX_EKUBO_TICK).is_err(),
                "out-of-range bounded Ekubo sqrt_x128 {bad} must fail"
            );
        }
    }

    fn ref_get_tick_at_sqrt_ratio(sqrt_price_x96: U256) -> i32 {
        univ3_search_tree().search(MIN_TICK, MAX_TICK, MAX_SQRT_RATIO, sqrt_price_x96, |t| {
            get_sqrt_ratio_at_tick(t).unwrap()
        })
    }

    #[test]
    fn get_tick_at_sqrt_ratio_matches_binary_search_across_full_tick_range() {
        let one = U256::from(1u64);
        // Check dense band around 0, extreme boundaries, and a strided full-range sweep.
        let mut ticks: Vec<i32> = Vec::new();
        for t in MIN_TICK..=(MIN_TICK + 64) {
            ticks.push(t);
        }
        for t in -512..=512 {
            ticks.push(t);
        }
        for t in (MAX_TICK - 64)..=MAX_TICK {
            ticks.push(t);
        }
        let mut t = MIN_TICK;
        while t <= MAX_TICK {
            ticks.push(t);
            t = t.saturating_add(751);
        }
        let _ = univ3_search_tree();
        run_parallel_slice(&ticks, |&tick| {
            let ratio = get_sqrt_ratio_at_tick(tick).unwrap();
            assert_eq!(
                get_tick_at_sqrt_ratio(ratio).unwrap(),
                tick,
                "exact ratio mismatch at tick {tick}"
            );
            if tick > MIN_TICK {
                let prev_ratio = ratio - one;
                assert_eq!(
                    get_tick_at_sqrt_ratio(prev_ratio).unwrap(),
                    tick - 1,
                    "ratio - 1 mismatch at tick {tick}"
                );
            }
            if tick < MAX_TICK {
                let next_ratio = get_sqrt_ratio_at_tick(tick + 1).unwrap();
                let mid_ratio = ratio + ((next_ratio - ratio) >> 1usize);
                assert_eq!(
                    get_tick_at_sqrt_ratio(mid_ratio).unwrap(),
                    ref_get_tick_at_sqrt_ratio(mid_ratio),
                    "mid ratio mismatch at tick {tick}"
                );
            }
        });
        assert!(
            get_tick_at_sqrt_ratio(MIN_SQRT_RATIO - one).is_err(),
            "below MIN_SQRT_RATIO must fail"
        );
        assert!(
            get_tick_at_sqrt_ratio(MAX_SQRT_RATIO + one).is_err(),
            "above MAX_SQRT_RATIO must fail"
        );
    }

    #[test]
    fn compute_post_tick_skip_preserves_quote_fields_and_ekubo_bounded_handles_bad_hints() {
        let input = U256::from(2_000_000_000_000_000u64);
        for side in [SwapDirection::ZeroForOne, SwapDirection::OneForZero] {
            let full = quote_clmm_with_fee_split(
                &view(3_000),
                side,
                input,
                ClmmFeeSplit::None,
                ComputePostTick::Compute,
            )
            .unwrap();
            let skipped = quote_clmm_with_fee_split(
                &view(3_000),
                side,
                input,
                ClmmFeeSplit::None,
                ComputePostTick::Skip,
            )
            .unwrap();
            assert_eq!(full.amount_in, skipped.amount_in);
            assert_eq!(full.amount_out, skipped.amount_out);
            assert_eq!(full.fee_paid, skipped.fee_paid);
            assert_eq!(full.protocol_fee_paid, skipped.protocol_fee_paid);
            assert_eq!(full.crossed_ticks, skipped.crossed_ticks);
            assert_eq!(full.estimated_gas, skipped.estimated_gas);
        }

        // Ekubo bounded lookup must match unbounded even when hint is intentionally wrong.
        for tick in [
            MIN_EKUBO_TICK,
            -1_000_000,
            -1,
            0,
            1,
            1_000_000,
            MAX_EKUBO_TICK,
        ] {
            let ratio = get_ekubo_sqrt_ratio_at_tick(tick).unwrap();
            let expected = get_ekubo_tick_at_sqrt_ratio(ratio).unwrap();
            assert_eq!(
                get_ekubo_tick_at_sqrt_ratio_bounded(
                    ratio,
                    tick.saturating_sub(10),
                    tick.saturating_add(10)
                )
                .unwrap(),
                expected
            );
            assert_eq!(
                get_ekubo_tick_at_sqrt_ratio_bounded(ratio, 0, 100).unwrap(),
                expected
            );
        }

        let ekubo_ticks = [-1_000, 0, 1_000];
        let ekubo_liq_net = [500_000_000_000_000_000i128, 0, -500_000_000_000_000_000];
        let ekubo_view = ClmmPoolView {
            sqrt_price_x96: get_ekubo_sqrt_ratio_at_tick(0).unwrap(),
            tick: 0,
            liquidity: LIQUIDITY,
            fee_ppm: 0,
            tick_spacing: 10,
            ticks: &ekubo_ticks,
            liquidity_net: &ekubo_liq_net,
        };
        let fee_q64 = (1u64 << 63) / 500;
        let e_full = quote_ekubo_with_coverage(
            &ekubo_view,
            None,
            fee_q64,
            SwapDirection::ZeroForOne,
            U256::from(100_000_000_000u64),
            ComputePostTick::Compute,
        )
        .unwrap();
        let e_skip = quote_ekubo_with_coverage(
            &ekubo_view,
            None,
            fee_q64,
            SwapDirection::ZeroForOne,
            U256::from(100_000_000_000u64),
            ComputePostTick::Skip,
        )
        .unwrap();
        assert_eq!(e_full.amount_out, e_skip.amount_out);
        assert_eq!(e_full.fee_paid, e_skip.fee_paid);
        assert_eq!(e_full.crossed_ticks, e_skip.crossed_ticks);
    }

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

    #[test]
    fn live_clmm_fee_is_independent_of_slippage_bound() {
        let table = ClmmSoA {
            fee_ppm: vec![500],
            fee_cap_ppm: vec![10_000],
            ..ClmmSoA::default()
        };
        let input = U256::from(10u64).pow(U256::from(15u64));
        let live = table.replay_fee_ppm(0).unwrap();
        let bound = table.fee_caps().replay_fee_ppm(0).unwrap();
        assert_eq!((live, bound), (500, 10_000));
        let quote =
            |fee| quote_clmm_exact_in(&view(fee), SwapDirection::ZeroForOne, input).unwrap();
        assert!(quote(live).amount_out > quote(bound).amount_out);
    }

    #[test]
    fn singleton_lp_and_protocol_fee_compose_before_quoting() {
        let swap_ppm = super::composite_swap_fee_ppm(3_000, 1_000).unwrap();
        assert_eq!(swap_ppm, 3_997);
        let input = U256::from(1_000_000u32);
        let q = quote_clmm_with_fee_split(
            &view(swap_ppm),
            SwapDirection::ZeroForOne,
            input,
            ClmmFeeSplit::Singleton {
                protocol_ppm: 3_000,
                swap_ppm,
            },
            ComputePostTick::Compute,
        )
        .unwrap();
        assert_eq!(q.fee_paid, U256::from(3_997u32));
        assert_eq!(q.protocol_fee_paid, U256::from(3_000u32));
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

    #[test]
    fn clmm_zero_liq_gap_800k_direct_and_prepared_avoid_cache_spill() {
        let ticks_up = [-800_000, 0, 100];
        let liq_up = [
            0i128,
            10_000_000_000_000_000_000i128,
            -10_000_000_000_000_000_000i128,
        ];
        let pool_up = ClmmPoolView {
            sqrt_price_x96: get_sqrt_ratio_at_tick(-800_000).unwrap(),
            tick: -800_000,
            liquidity: 0,
            fee_ppm: 100,
            tick_spacing: 1,
            ticks: &ticks_up,
            liquidity_net: &liq_up,
        };
        let amt = U256::from(1_000_000_000u64);
        let direct_up = quote_clmm_exact_in(&pool_up, SwapDirection::OneForZero, amt).unwrap();
        let mut prep_up = PreparedClmmQ96::prepare(
            pool_up,
            SwapDirection::OneForZero,
            ClmmFeeSplit::None,
            0,
            None,
        )
        .unwrap();
        let cached_up = prep_up.quote(amt, ComputePostTick::Compute).unwrap();
        assert_eq!(direct_up, cached_up);
        assert_eq!(direct_up.crossed_ticks, 1);
        assert!(direct_up.amount_out > U256::ZERO);
        assert!(
            prep_up.steps.len() <= 2,
            "zero-liq jump must keep prefix step table compact instead of spilling 3,125+ empty words (got {})",
            prep_up.steps.len()
        );
        // Repeated probe hits cache with identical result.
        assert_eq!(
            prep_up.quote(amt, ComputePostTick::Compute).unwrap(),
            direct_up
        );

        let ticks_dn = [-100, 0, 800_000];
        let liq_dn = [
            10_000_000_000_000_000_000i128,
            -10_000_000_000_000_000_000i128,
            0i128,
        ];
        let pool_dn = ClmmPoolView {
            sqrt_price_x96: get_sqrt_ratio_at_tick(800_000).unwrap(),
            tick: 800_000,
            liquidity: 0,
            fee_ppm: 100,
            tick_spacing: 1,
            ticks: &ticks_dn,
            liquidity_net: &liq_dn,
        };
        let direct_dn = quote_clmm_exact_in(&pool_dn, SwapDirection::ZeroForOne, amt).unwrap();
        let mut prep_dn = PreparedClmmQ96::prepare(
            pool_dn,
            SwapDirection::ZeroForOne,
            ClmmFeeSplit::None,
            0,
            None,
        )
        .unwrap();
        let cached_dn = prep_dn.quote(amt, ComputePostTick::Compute).unwrap();
        assert_eq!(direct_dn, cached_dn);
        assert_eq!(direct_dn.crossed_ticks, 2);
        assert!(direct_dn.amount_out > U256::ZERO);
        assert!(
            prep_dn.steps.len() <= 3,
            "zero-liq jump must keep ZeroForOne prefix step table compact (got {})",
            prep_dn.steps.len()
        );
    }

    #[test]
    fn ekubo_zero_liq_gap_2m_direct_and_prepared_avoid_cache_spill() {
        let fee_q64: u64 = 1u64 << 54;
        let amt = U256::from(1_000_000_000u64);

        // OneForZero 2,000,000-tick zero-liq gap with tick_spacing = 1.
        let ticks_up = [-2_000_000, 0, 1_000];
        let liq_up = [
            0i128,
            10_000_000_000_000_000_000i128,
            -10_000_000_000_000_000_000i128,
        ];
        let pool_up = ClmmPoolView {
            sqrt_price_x96: get_ekubo_sqrt_ratio_at_tick(-2_000_000).unwrap(),
            tick: -2_000_000,
            liquidity: 0,
            fee_ppm: 0,
            tick_spacing: 1,
            ticks: &ticks_up,
            liquidity_net: &liq_up,
        };
        let direct_up =
            quote_ekubo_exact_in(&pool_up, fee_q64, SwapDirection::OneForZero, amt).unwrap();
        let mut prep_up =
            PreparedEkuboQ128::prepare(pool_up, None, fee_q64, SwapDirection::OneForZero).unwrap();
        let cached_up = prep_up.quote(amt, ComputePostTick::Compute).unwrap();
        assert_eq!(direct_up, cached_up);
        assert_eq!(direct_up.crossed_ticks, 1);
        assert!(direct_up.amount_out > U256::ZERO);
        assert!(
            prep_up.steps.len() <= 2,
            "Ekubo zero-liq jump must avoid spilling 7,812+ empty bitmap words (got {})",
            prep_up.steps.len()
        );

        // ZeroForOne 2,000,000-tick zero-liq gap with tick_spacing = 1.
        let ticks_dn = [-1_000, 0, 2_000_000];
        let liq_dn = [
            10_000_000_000_000_000_000i128,
            -10_000_000_000_000_000_000i128,
            0i128,
        ];
        let pool_dn = ClmmPoolView {
            sqrt_price_x96: get_ekubo_sqrt_ratio_at_tick(2_000_000).unwrap(),
            tick: 2_000_000,
            liquidity: 0,
            fee_ppm: 0,
            tick_spacing: 1,
            ticks: &ticks_dn,
            liquidity_net: &liq_dn,
        };
        let direct_dn =
            quote_ekubo_exact_in(&pool_dn, fee_q64, SwapDirection::ZeroForOne, amt).unwrap();
        let mut prep_dn =
            PreparedEkuboQ128::prepare(pool_dn, None, fee_q64, SwapDirection::ZeroForOne).unwrap();
        let cached_dn = prep_dn.quote(amt, ComputePostTick::Compute).unwrap();
        assert_eq!(direct_dn, cached_dn);
        assert_eq!(direct_dn.crossed_ticks, 2);
        assert!(direct_dn.amount_out > U256::ZERO);
        assert!(
            prep_dn.steps.len() <= 3,
            "Ekubo ZeroForOne zero-liq jump must stay inline (got {})",
            prep_dn.steps.len()
        );
    }

    #[test]
    fn ekubo_zero_liq_window_exhaustion_preserves_exact_tick_and_boundary() {
        let fee_q64: u64 = 1u64 << 54;
        let amt = U256::from(1_000_000_000u64);
        let ref_exhaustion_tick =
            |start_tick: i32, spacing: i32, boundary: i32, dir: SwapDirection| -> i32 {
                let mut cur = start_tick;
                loop {
                    let wb = ekubo_bitmap_boundary(cur, spacing, dir);
                    let target = match dir {
                        SwapDirection::ZeroForOne => wb.max(boundary),
                        SwapDirection::OneForZero => wb.min(boundary),
                    };
                    if target != wb {
                        return cur;
                    }
                    cur = match dir {
                        SwapDirection::ZeroForOne => target - 1,
                        SwapDirection::OneForZero => target,
                    };
                }
            };

        for (dir, start_tick, ticks) in [
            (SwapDirection::OneForZero, -50_000, [-50_000, 50_123]),
            (SwapDirection::ZeroForOne, 50_000, [-50_123, 50_000]),
        ] {
            let empty_liq = [0i128, 0i128];
            let pool_ex = ClmmPoolView {
                sqrt_price_x96: get_ekubo_sqrt_ratio_at_tick(start_tick).unwrap(),
                tick: start_tick,
                liquidity: 0,
                fee_ppm: 0,
                tick_spacing: 1,
                ticks: &ticks,
                liquidity_net: &empty_liq,
            };
            let cov = TickWordCoverage::inclusive(-100, 100);
            let expected_boundary = match dir {
                SwapDirection::ZeroForOne => (-100 * 256).max(MIN_EKUBO_TICK),
                SwapDirection::OneForZero => (100 * 256 + 255).min(MAX_EKUBO_TICK),
            };
            let expected_cur = ref_exhaustion_tick(start_tick, 1, expected_boundary, dir);
            let err = quote_ekubo_with_coverage(
                &pool_ex,
                Some(cov),
                fee_q64,
                dir,
                amt,
                ComputePostTick::Compute,
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ProtocolError::TickWindowExhausted {
                        current_tick,
                        boundary_tick,
                    } if current_tick == expected_cur && boundary_tick == expected_boundary
                ),
                "dir={dir:?}: expected TickWindowExhausted({expected_cur}, {expected_boundary}), got {err:?}"
            );
        }
    }

    #[test]
    fn ekubo_sqrt_ratio_set_bit_u128_matches_reference() {
        const REF_FACTORS: [u128; 27] = [
            0xffff_f79c_8499_329c_7cbb_2510_d893_283b,
            0xffff_ef39_0978_c398_134b_4ff3_764f_e410,
            0xffff_de72_140b_00a3_54bd_3dc8_28e9_76c9,
            0xffff_bce4_2c7b_e6c9_98ad_6318_193c_0b18,
            0xffff_79c8_6a8f_6150_a32d_9778_ecee_f97c,
            0xfffe_f391_1b7c_ff24_ba1b_3dbb_5f8f_5974,
            0xfffd_e723_5072_5cc4_ea8f_eece_3b5f_13c8,
            0xfffb_ce4b_06c1_96e9_247a_c876_95d5_3c60,
            0xfff7_9ca7_a4d1_bf1e_e855_6cea_23cd_baa5,
            0xffef_3995_a5b6_a626_7530_f207_142a_5764,
            0xffde_7444_b281_4550_8125_d100_77ba_83b8,
            0xffbc_ecee_b791_747f_10df_216f_2e53_ec57,
            0xff79_eb70_6b9a_64c6_431d_76e6_3531_e929,
            0xfef4_1d1a_5f2a_e3a2_0676_bec6_f7f9_459a,
            0xfde9_5287_d26d_81be_a159_c370_7312_2c73,
            0xfbd7_01c7_cbc4_c8a6_bb81_efd2_32d1_e4e7,
            0xf7bf_5211_c72f_5185_f372_aeb1_d48f_937e,
            0xefc2_bf59_df33_ecc2_8125_cf78_ec4f_167f,
            0xe08d_3570_6200_7962_73f0_b3a9_81d9_0cfd,
            0xc4f7_6b68_9474_82dc_198a_48a5_4348_c4ed,
            0x978b_cb98_9431_7807_e5fa_4498_eee7_c0fa,
            0x59b6_3684_b86e_9f48_6ec5_4727_371b_a6ca,
            0x1f70_3399_d88f_6aa8_3a28_b22d_4a1f_56e3,
            0x03dc_5dac_7376_e20f_c867_9758_d1bc_dcfc,
            0x000e_e7e3_2d61_fdb0_a5e6_22b8_20f6_81d0,
            0x0000_00de_2ee4_bc38_1afa_7089_aa84_bb66,
            0x0000_0000_0000_c0d5_5d4d_7152_c25f_b139,
        ];
        let ref_sqrt = |tick: i32| -> U256 {
            let abs_tick = tick.unsigned_abs();
            let mut ratio: U256 = U256::from(1u64) << 128;
            for (bit, factor) in REF_FACTORS.into_iter().enumerate() {
                if (abs_tick & (1 << bit)) != 0 {
                    ratio = (ratio.wrapping_mul(U256::from(factor))) >> 128;
                }
            }
            if tick > 0 {
                ratio = U256::MAX.checked_div(ratio).unwrap();
            }
            round_ekubo_sqrt_ratio(ratio, Rounding::Down)
        };

        let mut sample_ticks = vec![MIN_EKUBO_TICK, -1, 0, 1, MAX_EKUBO_TICK];
        for bit in 0u32..27 {
            let step = i32::try_from(1u32 << bit).unwrap();
            if step <= MAX_EKUBO_TICK {
                sample_ticks.push(step);
                sample_ticks.push(-step);
            }
        }
        for k in -200..=200 {
            sample_ticks.push(k * 432_101);
        }
        for tick in sample_ticks {
            let clamped = tick.clamp(MIN_EKUBO_TICK, MAX_EKUBO_TICK);
            assert_eq!(
                get_ekubo_sqrt_ratio_at_tick(clamped).unwrap(),
                ref_sqrt(clamped),
                "Ekubo sqrt ratio mismatch at tick {clamped}"
            );
        }
    }

    #[test]
    fn ekubo_zero_u512_step_math_matches_u512_reference_both_roundings() {
        let tick_pairs = [
            (-50_000, -49_000),
            (-1_000, 1_000),
            (0, 10_000),
            (10_000, 250_000),
            (MIN_EKUBO_TICK, MIN_EKUBO_TICK + 1000),
            (MAX_EKUBO_TICK - 1000, MAX_EKUBO_TICK),
        ];
        let liquidities = [
            1u128,
            1_000_000_000u128,
            20_000_000_000_000_000_000u128,
            u128::MAX / 4,
        ];
        for (ta, tb) in tick_pairs {
            let sa = get_ekubo_sqrt_ratio_at_tick(ta).unwrap();
            let sb = get_ekubo_sqrt_ratio_at_tick(tb).unwrap();
            for liq in liquidities {
                for rounding in [Rounding::Down, Rounding::Up] {
                    let liq_x128 = U512::from(liq) << 128usize;
                    let diff_512 = u256_to_u512(sb.saturating_sub(sa));
                    let step1 = mul_div_u512(liq_x128, diff_512, u256_to_u512(sb), rounding);
                    let ref_a0 = step1.and_then(|s| {
                        let out = match rounding {
                            Rounding::Down => s.checked_div(u256_to_u512(sa)).unwrap(),
                            Rounding::Up => div_ceil_u512(s, u256_to_u512(sa))?,
                        };
                        u512_to_u256(out)
                    });
                    assert_eq!(
                        ekubo_amount0_delta(sa, sb, liq, rounding).ok(),
                        ref_a0.ok(),
                        "ekubo_amount0_delta mismatch at ticks ({ta}, {tb}), liq={liq}, {rounding:?}"
                    );
                    let ref_a1 =
                        mul_shr_u256(U256::from(liq), sb.saturating_sub(sa), 128, rounding);
                    assert_eq!(
                        ekubo_amount1_delta(sa, sb, liq, rounding).ok(),
                        ref_a1.ok(),
                        "ekubo_amount1_delta mismatch at ticks ({ta}, {tb}), liq={liq}, {rounding:?}"
                    );
                }

                for amt in [U256::from(1u64), U256::from(10_000_000_000_000_000u128)] {
                    let ref_q1 = mul_div_u512(
                        u256_to_u512(amt),
                        Q128_U512,
                        U512::from(liq),
                        Rounding::Down,
                    )
                    .and_then(|q| u512_to_u256(u256_to_u512(sa) + q))
                    .map(|next| round_ekubo_sqrt_ratio(next, Rounding::Down));
                    assert_eq!(
                        ekubo_next_sqrt_from_amount1_down(sa, liq, amt).ok(),
                        ref_q1.ok(),
                        "ekubo_next_sqrt_from_amount1_down mismatch"
                    );
                    let liq256 = U256::from(liq) << 128usize;
                    let ref_next0 = (liq256 / sb)
                        .checked_add(amt)
                        .and_then(|d| crate::math::fixed::div_ceil_u256(liq256, d).ok())
                        .map(|r| round_ekubo_sqrt_ratio(r, Rounding::Up));
                    assert_eq!(
                        ekubo_next_sqrt_from_amount0_up(sb, liq, amt).ok(),
                        ref_next0,
                        "ekubo_next_sqrt_from_amount0_up mismatch"
                    );
                }
            }
        }
    }

    #[test]
    fn clmm_multi_tick_active_swap_and_max_hydrated_input_parity() {
        let ticks: Vec<i32> = (-200..=200).step_by(10).collect();
        let mut liq_net = vec![0i128; ticks.len()];
        for (i, slot) in liq_net.iter_mut().enumerate() {
            *slot = if i < ticks.len() / 2 {
                1_000_000_000_000_000_000
            } else {
                -1_000_000_000_000_000_000
            };
        }
        let pool = ClmmPoolView {
            sqrt_price_x96: get_sqrt_ratio_at_tick(0).unwrap(),
            tick: 0,
            liquidity: 20_000_000_000_000_000_000u128,
            fee_ppm: 500,
            tick_spacing: 10,
            ticks: &ticks,
            liquidity_net: &liq_net,
        };
        for dir in [SwapDirection::ZeroForOne, SwapDirection::OneForZero] {
            let max_in = max_hydrated_input_clmm(&pool, dir).unwrap();
            assert!(max_in > U256::ZERO);
            let amt = max_in * U256::from(3u64) / U256::from(4u64);
            let direct = quote_clmm_exact_in(&pool, dir, amt).unwrap();
            let mut prepared =
                PreparedClmmQ96::prepare(pool, dir, ClmmFeeSplit::None, 0, None).unwrap();
            let cached = prepared.quote(amt, ComputePostTick::Compute).unwrap();
            assert_eq!(direct, cached);
            assert!(direct.crossed_ticks >= 5);
            assert!(direct.amount_out > U256::ZERO);
            assert!(direct.fee_paid > U256::ZERO);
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

        /// Ekubo Q62 bit-log2 tick recovery matches exact binary search to 0 ticks across
        /// arbitrary ticks and interior ratios over `[MIN_EKUBO_TICK, MAX_EKUBO_TICK]`.
        #[test]
        fn ekubo_tick_recovery_matches_binary_search_proptest(
            tick in MIN_EKUBO_TICK..MAX_EKUBO_TICK,
            frac_num in 0u64..1_024u64,
        ) {
            let r0 = get_ekubo_sqrt_ratio_at_tick(tick).unwrap();
            let r1 = get_ekubo_sqrt_ratio_at_tick(tick + 1).unwrap();
            let probe = r0 + (((r1 - r0) * U256::from(frac_num)) >> 10usize);
            let got = get_ekubo_tick_at_sqrt_ratio(probe).unwrap();
            let expected = ref_get_ekubo_tick_at_sqrt_ratio(probe);
            prop_assert_eq!(got, expected);
            prop_assert_eq!(got, tick);
        }
    }

    #[test]
    fn clmm_fast_u128_tick_math_matches_u256_reference_and_inverts_boundaries() {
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

        let ref_sqrt_ratio = |tick: i32| -> U256 {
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
                ratio = U256::MAX / ratio;
            }
            let has_rem = !(ratio & U256::from(u32::MAX)).is_zero();
            let shifted = ratio >> 32usize;
            if has_rem {
                shifted + U256::ONE
            } else {
                shifted
            }
        };

        let check_tick = |tick: i32| {
            let fast = get_sqrt_ratio_at_tick(tick).expect("valid tick");
            let expected = ref_sqrt_ratio(tick);
            assert_eq!(fast, expected, "get_sqrt_ratio_at_tick mismatch at {tick}");
            assert_eq!(
                get_tick_at_sqrt_ratio(fast).expect("exact tick"),
                tick,
                "get_tick_at_sqrt_ratio(r({tick})) mismatch"
            );
            if tick > MIN_TICK {
                let below = fast - U256::ONE;
                assert_eq!(
                    get_tick_at_sqrt_ratio(below).expect("below tick"),
                    tick - 1,
                    "get_tick_at_sqrt_ratio(r({tick})-1) mismatch"
                );
            }
        };

        // Exact extremes, single-bit ticks, and dense neighborhoods around MIN_TICK, 0, MAX_TICK.
        let mut ticks = Vec::with_capacity(12_000);
        for t in MIN_TICK..=(MIN_TICK + 256) {
            ticks.push(t);
        }
        for t in -512..=512 {
            ticks.push(t);
        }
        for t in (MAX_TICK - 256)..=MAX_TICK {
            ticks.push(t);
        }
        for bit in 0u32..20 {
            let v = 1i32 << bit;
            if v <= MAX_TICK {
                ticks.push(v);
                ticks.push(-v);
            }
        }
        // Deterministic stride covering the full tick domain.
        let mut t = MIN_TICK;
        while t <= MAX_TICK {
            ticks.push(t);
            t = t.saturating_add(173);
        }
        run_parallel_slice(&ticks, |&tick| check_tick(tick));
    }

    #[test]
    fn univ3_tick_math_radix_guard_and_inverse_exact_full_domain_parity() {
        let ref_sqrt_ratio = |tick: i32| -> U256 {
            if tick == 0 {
                return super::Q96;
            }
            let ratio_u128 = super::exact_univ3_neg_ratio(tick.unsigned_abs());
            let ratio = if tick > 0 {
                U256::MAX / U256::from(ratio_u128)
            } else {
                U256::from(ratio_u128)
            };
            let has_rem = !(ratio & U256::from(u32::MAX)).is_zero();
            let shifted = ratio >> 32usize;
            if has_rem {
                shifted + U256::ONE
            } else {
                shifted
            }
        };

        // Check every tick near MIN_TICK, -175_000, 0, +175_000 (self-cert threshold),
        // MAX_TICK, and dense stride across the full domain.
        let bands = [
            MIN_TICK..=(MIN_TICK + 1_024),
            -444_000..=-443_000,
            -175_500..=-174_500,
            -2_048..=2_048,
            174_500..=175_500,
            443_000..=444_000,
            (MAX_TICK - 1_024)..=MAX_TICK,
        ];
        let check_one = |tick: i32| {
            let expected = ref_sqrt_ratio(tick);
            let got = get_sqrt_ratio_at_tick(tick).expect("valid tick");
            assert_eq!(got, expected, "UniV3 sqrt ratio mismatch at tick {tick}");
            assert_eq!(
                get_tick_at_sqrt_ratio(got).expect("exact boundary"),
                tick,
                "UniV3 inverse mismatch at r({tick})"
            );
            if tick > MIN_TICK {
                assert_eq!(
                    get_tick_at_sqrt_ratio(got - U256::ONE).expect("below boundary"),
                    tick - 1,
                    "UniV3 inverse mismatch at r({tick}) - 1"
                );
            }
            if tick < MAX_TICK {
                let next_r = ref_sqrt_ratio(tick + 1);
                let mid = got + ((next_r - got) >> 1usize);
                assert_eq!(
                    get_tick_at_sqrt_ratio(mid).expect("interior midpoint"),
                    tick,
                    "UniV3 inverse mismatch at interior midpoint of tick {tick}"
                );
            }
        };
        let mut ticks = Vec::with_capacity(58_000);
        for band in bands {
            ticks.extend(band);
        }
        // Full-domain dense stride across all 1,774,545 ticks (100% of low8 & mid6 combinations).
        let mut t = MIN_TICK;
        while t <= MAX_TICK {
            ticks.push(t);
            t = t.saturating_add(37);
        }
        run_parallel_slice(&ticks, |&tick| check_one(tick));
    }

    #[test]
    fn ekubo_tick_math_radix_guard_and_inverse_boundary_parity() {
        let ref_ekubo_sqrt = |tick: i32| -> U256 {
            if tick == 0 {
                return super::Q128;
            }
            let ratio_u128 = super::exact_ekubo_neg_ratio(tick.unsigned_abs());
            let ratio = if tick > 0 {
                U256::MAX / U256::from(ratio_u128)
            } else {
                U256::from(ratio_u128)
            };
            round_ekubo_sqrt_ratio(ratio, Rounding::Down)
        };

        let bands = [
            MIN_EKUBO_TICK..=(MIN_EKUBO_TICK + 256),
            -44_361_600..=-44_361_200,
            -44_360_100..=-44_359_900,
            -512..=512,
            38_999_900..=39_000_100,
            44_361_200..=44_361_600,
            (MAX_EKUBO_TICK - 256)..=MAX_EKUBO_TICK,
        ];
        let check_one = |tick: i32| {
            let expected = ref_ekubo_sqrt(tick);
            let got = get_ekubo_sqrt_ratio_at_tick(tick).expect("valid Ekubo tick");
            assert_eq!(got, expected, "Ekubo sqrt ratio mismatch at tick {tick}");
            assert_eq!(
                get_ekubo_tick_at_sqrt_ratio(got).expect("exact Ekubo boundary"),
                tick,
                "Ekubo inverse mismatch at r({tick})"
            );
            if tick > MIN_EKUBO_TICK {
                assert_eq!(
                    get_ekubo_tick_at_sqrt_ratio(got - U256::ONE).expect("below Ekubo boundary"),
                    tick - 1,
                    "Ekubo inverse mismatch at r({tick}) - 1"
                );
            }
            if tick < MAX_EKUBO_TICK {
                let next_r = ref_ekubo_sqrt(tick + 1);
                let mid = got + ((next_r - got) >> 1usize);
                assert_eq!(
                    get_ekubo_tick_at_sqrt_ratio(mid).expect("Ekubo interior"),
                    tick,
                    "Ekubo inverse mismatch at interior midpoint of tick {tick}"
                );
            }
        };
        let mut ticks = Vec::with_capacity(11_000);
        for band in bands {
            ticks.extend(band);
        }
        // Pseudorandom + shift-boundary sweep across full [-88_722_835, 88_722_835].
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..8_000u32 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let bound = u64::from(MAX_EKUBO_TICK.unsigned_abs()) + 1;
            let raw = u32::try_from((state >> 32) % bound).unwrap_or(0);
            let tick = i32::try_from(raw).unwrap_or(0);
            ticks.push(if (state & 1) == 0 { tick } else { -tick });
        }
        run_parallel_slice(&ticks, |&tick| check_one(tick));
    }

    #[test]
    fn log2_compile_time_luts_match_exact_endpoints_and_monotonicity() {
        assert_eq!(
            super::LOG2_RECIP_LUT.first().copied(),
            Some(9_205_392_754_131_862_015_u64)
        );
        assert_eq!(
            super::LOG2_RECIP_LUT.last().copied(),
            Some(4_616_194_020_400_435_204_u64)
        );
        assert_eq!(
            super::LOG2_VAL_LUT.first().copied(),
            Some(12_981_968_116_705_994_u64)
        );
        assert_eq!(
            super::LOG2_VAL_LUT.last().copied(),
            Some(4_605_185_522_991_928_890_u64)
        );
        for pair in super::LOG2_RECIP_LUT.windows(2) {
            if let [prev, next] = *pair {
                assert!(next < prev);
            }
        }
        for pair in super::LOG2_VAL_LUT.windows(2) {
            if let [prev, next] = *pair {
                assert!(next > prev);
            }
        }
    }

    fn assert_clmm_result_parity(
        expected: Result<super::ClmmSwapQuote, ProtocolError>,
        actual: Result<super::ClmmSwapQuote, ProtocolError>,
        dir: SwapDirection,
        amt: U256,
    ) {
        match (expected, actual) {
            (Ok(exp), Ok(act)) => {
                assert_eq!(act, exp, "0-wei parity mismatch for dir={dir:?} amt={amt}");
            }
            (
                Err(ProtocolError::TickWindowExhausted {
                    current_tick: ec,
                    boundary_tick: eb,
                }),
                Err(ProtocolError::TickWindowExhausted {
                    current_tick: ac,
                    boundary_tick: ab,
                }),
            ) => {
                assert_eq!(
                    (ac, ab),
                    (ec, eb),
                    "TickWindowExhausted mismatch for dir={dir:?} amt={amt}"
                );
            }
            (exp, act) => {
                assert_eq!(
                    format!("{act:?}"),
                    format!("{exp:?}"),
                    "error parity mismatch for dir={dir:?} amt={amt}"
                );
            }
        }
    }

    #[test]
    fn prepared_clmm_q96_prefix_cache_exact_parity_across_boundaries_gaps_and_orders() {
        let ticks: Vec<i32> = vec![
            -20_000, -15_000, -10_000, -4_800, -2_400, -1_200, -600, -180, -60, 0, 60, 180, 600,
            1_200, 2_400, 4_800, 10_000, 15_000, 20_000,
        ];
        // Includes empty word boundaries and a zero-liquidity hole on both sides.
        let liq_net: Vec<i128> = vec![
            5_000_000_000_000_000_000,
            2_000_000_000_000_000_000,
            3_000_000_000_000_000_000,
            1_000_000_000_000_000_000,
            1_500_000_000_000_000_000,
            -12_500_000_000_000_000_000,
            12_500_000_000_000_000_000,
            2_000_000_000_000_000_000,
            1_000_000_000_000_000_000,
            500_000_000_000_000_000,
            -500_000_000_000_000_000,
            -1_000_000_000_000_000_000,
            -14_500_000_000_000_000_000,
            14_500_000_000_000_000_000,
            -1_500_000_000_000_000_000,
            -1_000_000_000_000_000_000,
            -3_000_000_000_000_000_000,
            -2_000_000_000_000_000_000,
            -7_000_000_000_000_000_000,
        ];
        let start_tick = 12;
        let pool = ClmmPoolView {
            sqrt_price_x96: get_sqrt_ratio_at_tick(start_tick).expect("start sqrt"),
            tick: start_tick,
            liquidity: 16_000_000_000_000_000_000,
            fee_ppm: 3_000,
            tick_spacing: 60,
            ticks: &ticks,
            liquidity_net: &liq_net,
        };

        let fee_splits = [
            ClmmFeeSplit::None,
            ClmmFeeSplit::Ambient(32),
            ClmmFeeSplit::Singleton {
                protocol_ppm: 500,
                swap_ppm: 3_000,
            },
        ];

        for dir in [SwapDirection::ZeroForOne, SwapDirection::OneForZero] {
            for split in fee_splits {
                let mut prep =
                    PreparedClmmQ96::prepare(pool, dir, split, 0, None).expect("prepare clmm q96");
                let mut probe_amounts: Vec<U256> = vec![
                    U256::from(1u64),
                    U256::from(1_000_000_000_000_000_000u128),
                    U256::from(500_000_000_000_000_000u128),
                    U256::from(50_000_000_000_000_000_000u128),
                    U256::from(10_000_000_000_000_000u128),
                    U256::from(200_000_000_000_000_000_000u128),
                ];
                let _ = prep.quote(
                    U256::from(200_000_000_000_000_000_000u128),
                    ComputePostTick::Compute,
                );
                for s in &prep.steps {
                    if let Some(c) = s.full_cross {
                        if c.cum_in_after > U256::ONE {
                            probe_amounts.push(c.cum_in_after - U256::ONE);
                        }
                        if !c.cum_in_after.is_zero() {
                            probe_amounts.push(c.cum_in_after);
                        }
                        probe_amounts.push(c.cum_in_after.saturating_add(U256::ONE));
                    }
                }
                probe_amounts.push(U256::from(10u128).pow(U256::from(32u64)));

                for post_tick in [ComputePostTick::Compute, ComputePostTick::Skip] {
                    for &amt in &probe_amounts {
                        let expected = quote_clmm_with_fee_split(&pool, dir, amt, split, post_tick);
                        let actual = prep.quote(amt, post_tick);
                        assert_clmm_result_parity(expected, actual, dir, amt);
                    }
                }
            }
        }
    }

    #[test]
    fn positive_tick_radix_luts_match_exact_div_across_univ3_and_ekubo() {
        let low32_mask = U256::from(u32::MAX);
        for tick in 1..=MAX_TICK {
            let ratio_u128 = super::exact_univ3_neg_ratio(tick.unsigned_abs());
            let q = U256::MAX / U256::from(ratio_u128);
            let expected = (q >> 32usize) + U256::from(u64::from(!(q & low32_mask).is_zero()));
            let actual = get_sqrt_ratio_at_tick(tick).expect("valid UniV3 tick");
            assert_eq!(actual, expected, "UniV3 positive tick mismatch at {tick}");
        }

        let mut ekubo_ticks: Vec<i32> = (1..=5_000).collect();
        let mut t = 5_001i32;
        while t <= MAX_EKUBO_TICK {
            ekubo_ticks.push(t);
            t = t.saturating_add(1_997);
        }
        for edge in [
            44_361_400,
            44_361_415,
            44_361_416,
            44_361_417,
            44_361_418,
            44_361_419,
            44_361_420,
            60_000_000,
            70_000_000,
            MAX_EKUBO_TICK - 1,
            MAX_EKUBO_TICK,
        ] {
            ekubo_ticks.push(edge);
        }
        for tick in ekubo_ticks {
            let ratio_u128 = super::exact_ekubo_neg_ratio(tick.unsigned_abs());
            let expected =
                round_ekubo_sqrt_ratio(U256::MAX / U256::from(ratio_u128), Rounding::Down);
            let actual = get_ekubo_sqrt_ratio_at_tick(tick).expect("valid Ekubo tick");
            assert_eq!(actual, expected, "Ekubo positive tick mismatch at {tick}");
        }
    }

    #[test]
    fn prepared_ekubo_q128_prefix_cache_exact_parity_across_boundaries_gaps_and_orders() {
        let ticks: Vec<i32> = vec![
            -2_000_000, -1_200_000, -600_000, -240_000, -120_000, -60_000, -12_000, -6_000, 0,
            6_000, 12_000, 60_000, 120_000, 240_000, 600_000, 1_200_000, 2_000_000,
        ];
        let liq_net: Vec<i128> = vec![
            4_000_000_000_000_000_000,
            2_000_000_000_000_000_000,
            3_000_000_000_000_000_000,
            -9_000_000_000_000_000_000,
            9_000_000_000_000_000_000,
            2_000_000_000_000_000_000,
            1_000_000_000_000_000_000,
            500_000_000_000_000_000,
            -500_000_000_000_000_000,
            -1_000_000_000_000_000_000,
            -11_000_000_000_000_000_000,
            11_000_000_000_000_000_000,
            -1_000_000_000_000_000_000,
            -2_000_000_000_000_000_000,
            -3_000_000_000_000_000_000,
            -2_000_000_000_000_000_000,
            -4_000_000_000_000_000_000,
        ];
        let start_tick = 1_234;
        let pool = ClmmPoolView {
            sqrt_price_x96: get_ekubo_sqrt_ratio_at_tick(start_tick).expect("start ekubo sqrt"),
            tick: start_tick,
            liquidity: 12_500_000_000_000_000_000,
            fee_ppm: 0,
            tick_spacing: 1_000,
            ticks: &ticks,
            liquidity_net: &liq_net,
        };

        let fees: [u64; 3] = [0, 9_223_372_036_854_775, 55_395_627_848_977_627];
        let coverages: [Option<TickWordCoverage>; 2] =
            [None, Some(TickWordCoverage::InclusiveWords(-4, 4))];

        for dir in [SwapDirection::ZeroForOne, SwapDirection::OneForZero] {
            for fee_q64 in fees {
                for cov in coverages {
                    let mut prep =
                        PreparedEkuboQ128::prepare(pool, cov, fee_q64, dir).expect("prepare ekubo");
                    let mut probes: Vec<U256> = vec![
                        U256::from(1u64),
                        U256::from(10_000_000_000_000_000u128),
                        U256::from(2_000_000_000_000_000_000u128),
                        U256::from(500_000_000_000_000_000u128),
                        U256::from(20_000_000_000_000_000_000u128),
                    ];
                    let _ = prep.quote(
                        U256::from(20_000_000_000_000_000_000u128),
                        ComputePostTick::Compute,
                    );
                    for s in &prep.steps {
                        if let Some(c) = s.full_cross {
                            if c.cum_in_after > U256::ONE {
                                probes.push(c.cum_in_after - U256::ONE);
                            }
                            if !c.cum_in_after.is_zero() {
                                probes.push(c.cum_in_after);
                            }
                            probes.push(c.cum_in_after.saturating_add(U256::ONE));
                        }
                        if s.enter_next < U256::from(i128::MAX.unsigned_abs()) {
                            if s.enter_next > U256::ONE {
                                probes.push(s.enter_next - U256::ONE);
                            }
                            probes.push(s.enter_next);
                            probes.push(s.enter_next.saturating_add(U256::ONE));
                        }
                    }
                    probes.push(U256::from(i128::MAX.unsigned_abs()));

                    for post_tick in [ComputePostTick::Compute, ComputePostTick::Skip] {
                        for &amt in &probes {
                            let expected = super::quote_ekubo_with_coverage_inner(
                                &pool,
                                prep.window_boundary,
                                fee_q64,
                                dir,
                                amt,
                                post_tick,
                            );
                            let actual = prep.quote(amt, post_tick);
                            assert_clmm_result_parity(expected, actual, dir, amt);
                        }
                    }
                }
            }
        }
    }
}
