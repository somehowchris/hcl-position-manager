//! 100% Generalized Historical Time-Series Accounting, Cashflow-Adjusted TWR & MWR/XIRR,
//! Max Drawdown, and Deterministic RFC 4180 CSV + Canonical JSON Export (`SPEC-04 §4.3–4.4`).
//!
//! Strictly obeys:
//! - ZERO hardcoded addresses or wallet-specific branching (`ACCT-003`).
//! - ZERO IEEE-754 floating-point math (`#![deny(clippy::arithmetic_side_effects)]`): both TWR
//!   (`SCALE = 10^18`) and MWR / XIRR (`i128` fixed-point `ln`/`exp` bisection in `[-99.99%, +10,000%]`,
//!   `< 1 bps` accuracy) execute purely in checked deterministic integer arithmetic!

use core::fmt::Write as _;
use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, BlockRef, Chain, CostBasisMethod, HistoricalAnalyticsExport, HistoricalCheckpointRow,
    HistoricalPerformanceSummary, PositionId, SCHEMA_VERSION, ValuationCompleteness,
};
use hpm_kernel::{BPS_DENOMINATOR, KernelMathError, Rounding};
use smallvec::SmallVec;

use crate::dual_valuation::compute_gap_bps_u256;
use crate::error::AccountingError;
use crate::signed_math::{SignedU256, checked_mul_div_u256_val, format_u256_raw};

/// Fixed-point scaling factor for Time-Weighted Return compounding (`10^18`).
const TWR_SCALE: u128 = 1_000_000_000_000_000_000;

/// Fixed-point scaling factor for deterministic 27-digit MWR / XIRR `ln`/`exp` root isolation (`10^27`).
const FP_SCALE: u128 = 1_000_000_000_000_000_000_000_000_000;

/// Signed `FP_SCALE` (`10^27`).
const FP_SCALE_I128: i128 = 1_000_000_000_000_000_000_000_000_000;

/// `ln(2) * 10^27` = `693_147_180_559_945_309_417_232_121` (27 decimal digits).
const LN2_SCALED: i128 = 693_147_180_559_945_309_417_232_121;

/// Seconds per 365-day annualized XIRR horizon (`365 * 86_400`), exposed as a compile-time
/// constant for fast reciprocal division in [`fast_scale_dt`].
const SECS_PER_YEAR_I128: i128 = 31_536_000;
const SECS_PER_YEAR_U64: u64 = 31_536_000;

/// `FP_SCALE_I128 * -65` saturation threshold below which `fp_exp` returns `0`.
const MIN_EXP_ARG: i128 = -65_000_000_000_000_000_000_000_000_000;

/// Maximum Rolle derivative recursion depth for Dirichlet multi-root isolation.
const MAX_ROLLE_DEPTH: usize = 16;

/// One sign change needs no derivative. Each successful derivative removes
/// exactly one change (see [`differentiate_dirichlet_into`]). Above this limit
/// isolation must reach the depth cap or overflow earlier, both `NumericOverflow`.
const MAX_ROLLE_SIGN_CHANGES: usize = MAX_ROLLE_DEPTH.saturating_add(1);

/// `Q96` binary fixed-point unit (`2^96`), giving ~28.9 decimal digits of internal precision in
/// [`fp_exp`] with zero integer divisions.
const Q96_ONE: u128 = 1u128.wrapping_shl(96);
const Q96_HALF: u128 = 1u128.wrapping_shl(95);
const HALF_U128: u128 = 1u128.wrapping_shl(127);

/// `round(2^128 * 64 / (ln(2) * 10^27))` for division-free `LN2 / 64` range reduction.
const INV_LN2_DIV64_Q128: u128 = 31_419_115_728_563;

/// `round(2^192 / 10^27)` for division-free conversion from `10^27` fixed point to `Q96`.
const DEC_TO_Q96_MUL: u128 = 6_277_101_735_386_680_763_835_789_423_208;

/// `round(2^96 / 10!)` — leading coefficient of the degree-10 Horner polynomial for `exp(r)` on
/// `|r| <= ln(2) / 128 < 0.00542` (truncation error `< 6e-30 < 0.5 * 2^-96`).
const INV_FACT_Q96_10: u128 = 21_833_157_659_354_149_469_120;

/// `round(2^96 / n!)` for `n = 9, 8, ..., 1` in Horner evaluation order.
const INV_FACT_Q96_DESC: [u128; 9] = [
    218_331_576_593_541_494_691_204,
    1_964_984_189_341_873_452_220_832,
    15_719_873_514_734_987_617_766_657,
    110_039_114_603_144_913_324_366_598,
    660_234_687_618_869_479_946_199_586,
    3_301_173_438_094_347_399_730_997_931,
    13_204_693_752_377_389_598_923_991_723,
    39_614_081_257_132_168_796_771_975_168,
    79_228_162_514_264_337_593_543_950_336,
];

/// Exact `round(2^(idx / 64) * 2^96)` lookup table for `idx in 0..64` (512 bytes, L1-resident).
const EXP2_FRAC_Q96: [u128; 64] = [
    79_228_162_514_264_337_593_543_950_336,
    80_090_900_639_232_773_493_759_855_183,
    80_963_033_366_431_698_391_403_892_407,
    81_844_662_996_372_142_024_345_935_252,
    82_735_892_943_544_661_968_409_507_608,
    83_636_827_748_549_785_371_737_477_003,
    84_547_573_090_360_542_539_136_741_081,
    85_468_235_798_718_530_752_341_427_122,
    86_398_923_866_664_962_375_130_072_335,
    87_339_746_463_208_167_125_787_044_141,
    88_290_813_946_129_034_405_369_358_489,
    89_252_237_874_925_897_750_504_548_689,
    90_224_131_023_900_379_835_901_260_225,
    91_206_607_395_385_732_986_320_398_365,
    92_199_782_233_119_226_872_370_427_298,
    93_203_772_035_760_151_961_116_423_888,
    94_218_694_570_555_024_373_110_687_280,
    95_244_668_887_151_595_064_066_641_302,
    96_281_815_331_563_283_704_032_800_581,
    97_330_255_560_285_675_271_627_119_073,
    98_390_112_554_566_735_217_733_811_732,
    99_461_510_634_832_417_084_136_984_382,
    100_544_575_475_269_354_689_983_154_655,
    101_639_434_118_566_349_424_866_060_550,
    102_746_214_990_816_381_813_873_376_964,
    103_865_047_916_580_895_349_310_974_378,
    104_996_064_134_118_119_618_234_829_272,
    106_139_396_310_777_218_996_606_355_301,
    107_295_178_558_560_072_632_100_802_962,
    108_463_546_449_852_511_100_622_086_202,
    109_644_637_033_326_854_998_717_394_899,
    110_838_588_850_017_620_827_672_816_057,
    112_045_541_949_572_279_837_463_876_455,
    113_265_637_906_678_976_032_315_063_836,
    114_499_019_837_673_130_296_798_555_889,
    115_745_832_417_324_878_584_609_387_429,
    117_006_221_895_809_313_323_853_430_637,
    118_280_336_115_861_518_635_363_967_320,
    119_568_324_530_118_411_636_737_505_971,
    120_870_338_218_649_424_016_992_438_978,
    122_186_529_906_678_080_217_575_432_595,
    123_517_053_982_496_550_947_468_369_011,
    124_862_066_515_575_283_396_009_783_892,
    126_221_725_274_869_832_389_394_233_631,
    127_596_189_747_327_039_868_334_966_559,
    128_985_621_156_592_733_447_782_971_595,
    130_390_182_481_923_138_457_631_792_304,
    131_810_038_477_302_221_758_775_148_031,
    133_245_355_690_767_209_784_526_313_331,
    134_696_302_483_944_547_676_087_811_033,
    136_163_049_051_798_591_065_341_565_621,
    137_645_767_442_595_347_011_608_724_916,
    139_144_631_578_083_605_824_131_901_961,
    140_659_817_273_895_831_001_819_501_071,
    142_191_502_260_171_200_299_253_178_005,
    143_739_866_202_403_216_986_119_020_961,
    145_305_090_722_514_336_709_137_328_999,
    146_887_359_420_160_081_994_324_794_221,
    148_486_857_894_265_143_346_149_997_037,
    150_103_773_764_793_993_111_995_946_298,
    151_738_296_694_758_565_788_513_868_022,
    153_390_618_412_465_586_254_167_255_342,
    155_060_932_734_006_155_522_786_162_216,
    156_749_435_585_990_232_029_576_197_298,
];

/// Inline-first root buffer covering up to 4 roots per Rolle level without heap allocation.
type RootBuf = SmallVec<[i128; 4]>;

/// Inline-first partition buffer covering up to 8 Rolle partition points without heap allocation.
type PartitionBuf = SmallVec<[i128; 8]>;

/// `sqrt(2) * 10^27` for symmetric natural-log range reduction `m in [sqrt(1/2), sqrt(2)]`.
#[cfg(test)]
const SQRT2_SCALED: u128 = 1_414_213_562_373_095_048_801_688_724;

/// `sqrt(1/2) * 10^27` for symmetric natural-log range reduction `m in [sqrt(1/2), sqrt(2)]`.
#[cfg(test)]
const INV_SQRT2_SCALED: u128 = 707_106_781_186_547_524_400_844_362;

/// Lower MWR bisection bound: `-99.99%` = `-9_999` bps.
const MWR_MIN_BPS: i64 = -9_999;
/// Upper MWR bisection bound: `+10,000%` = `+1_000_000` bps.
const MWR_MAX_BPS: i64 = 1_000_000;

/// Precomputed exact fixed-point `ln(1 + MWR_MIN_BPS / 10_000) * 10^27` (`ln(0.0001) * 10^27`),
/// verified against `fp_ln` by unit test `precomputed_mwr_u_bounds_match_fp_ln`.
const MWR_U_MIN: i128 = -9_210_340_371_976_182_736_071_965_801;
/// Precomputed exact fixed-point `ln(1 + MWR_MAX_BPS / 10_000) * 10^27` (`ln(101) * 10^27`),
/// verified against `fp_ln` by unit test `precomputed_mwr_u_bounds_match_fp_ln`.
const MWR_U_MAX: i128 = 4_615_120_516_841_259_450_884_198_277;

/// Canonical RFC 4180 CSV header matching `SPEC-04 §4.4` 1:1.
pub const HISTORICAL_CSV_HEADER: &str = "timestamp_utc,chain_id,block_number,block_hash,position_id,protocol,layer_depth,base_currency,onchain_mark_base,swap_realizable_base,spread_bps,external_cashflow_base,principal_base,native_yield_base,swap_fees_base,incentives_base,protocol_fees_base,gas_fees_base,realized_pnl_base,unrealized_pnl_base,twr_bps,mwr_bps,completeness";

/// Per-layer attribution snapshot attached to a historical checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalPositionCheckpoint {
    /// Logical position identifier.
    pub position_id: PositionId,
    /// Protocol tag string.
    pub protocol: String,
    /// Zero-based layer depth.
    pub layer_depth: u8,
    /// Onchain mark value in smallest base units (`None` if unpriced).
    pub onchain_mark_base: Option<U256>,
    /// Realizable unwind value in smallest base units (`None` if locked/no route).
    pub swap_realizable_base: Option<U256>,
    /// External cashflow at this checkpoint (`+` deposit, `-` withdrawal, `0` none).
    pub external_cashflow_base: SignedU256,
    /// Principal cost basis.
    pub principal_base: SignedU256,
    /// Native protocol yield.
    pub native_yield_base: SignedU256,
    /// Swap fees earned.
    pub swap_fees_base: SignedU256,
    /// Incentive emissions earned.
    pub incentives_base: SignedU256,
    /// Protocol fees paid.
    pub protocol_fees_base: SignedU256,
    /// EVM + L2 L1-DA gas fees paid.
    pub gas_fees_base: SignedU256,
    /// Realized `PnL`.
    pub realized_pnl_base: SignedU256,
    /// Unrealized `PnL`.
    pub unrealized_pnl_base: SignedU256,
    /// Valuation completeness status.
    pub completeness: ValuationCompleteness,
}

/// Single portfolio-level historical checkpoint at a pinned [`BlockRef`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalCheckpointInput {
    /// Pinned EVM block reference (chain, number, hash, timestamp).
    pub block_ref: BlockRef,
    /// Portfolio onchain mark NAV (`None` if unpriced).
    pub onchain_mark_base: Option<U256>,
    /// Portfolio realizable unwind NAV (`None` if locked/no route).
    pub swap_realizable_base: Option<U256>,
    /// External capital inflow (`+`) or outflow (`-`) occurring at this checkpoint.
    pub external_cashflow_base: SignedU256,
    /// Portfolio principal cost basis.
    pub principal_base: SignedU256,
    /// Cumulative or period native yield.
    pub native_yield_base: SignedU256,
    /// Cumulative or period swap fees.
    pub swap_fees_base: SignedU256,
    /// Cumulative or period incentive emissions.
    pub incentives_base: SignedU256,
    /// Cumulative or period protocol fees paid.
    pub protocol_fees_base: SignedU256,
    /// Cumulative or period gas fees paid.
    pub gas_fees_base: SignedU256,
    /// Cumulative realized `PnL`.
    pub realized_pnl_base: SignedU256,
    /// Current unrealized `PnL`.
    pub unrealized_pnl_base: SignedU256,
    /// Completeness status for this checkpoint.
    pub completeness: ValuationCompleteness,
    /// Optional per-position layer rows observed at this checkpoint.
    pub position_layers: Vec<HistoricalPositionCheckpoint>,
}

/// Selects whether MWR is computed as cumulative return over the observed window `[t_0, t_M]` or
/// annualized XIRR over a 365-day year (`31_536_000` seconds).
#[expect(clippy::exhaustive_enums, reason = "closed MWR horizon basis ontology")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MwrHorizon {
    /// Cumulative money-weighted return over the exact window `[t_0, t_M]`.
    CumulativeWindow,
    /// Annualized XIRR normalized to a 365-day year (`31_536_000` seconds).
    Annualized365Days,
}

/// Cash-flow point `(timestamp_unix_secs, investor_cashflow_base)` for MWR/XIRR calculation.
///
/// Sign convention follows standard financial NPV / XIRR:
/// - Capital invested into the portfolio (initial NAV + deposits) is **negative** (`< 0`).
/// - Capital withdrawn from the portfolio and terminal `NAV_M` are **positive** (`> 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimedCashFlow {
    /// Event Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Investor perspective cashflow (`-` investment, `+` return/withdrawal/ending NAV).
    pub amount_base: i128,
}

/// Full-precision 256-bit cash-flow point `(timestamp_unix_secs, investor_cashflow_base)` for
/// MWR/XIRR calculation without dropping flows exceeding `i128::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WideTimedCashFlow {
    /// Event Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Investor perspective cashflow (`-` investment, `+` return/withdrawal/ending NAV).
    pub amount_base: SignedU256,
}

/// Explicit outcome of deterministic fixed-point Money-Weighted Return (MWR / XIRR) root-finding.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed MWR solver outcome ontology distinguishing unique, ambiguous, missing, and overflow cases"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MwrOutcome {
    /// Unique root found inside `[-9_999 bps, +1_000_000 bps]`.
    Solved(i64),
    /// Multiple distinct roots exist inside `[-9_999 bps, +1_000_000 bps]` (non-monotonic cashflow
    /// series such as `[-100, +230, -132]`); IRR is financially ambiguous.
    AmbiguousMultipleRoots {
        /// Distinct root estimates in basis points sorted ascending.
        roots_bps: Vec<i64>,
    },
    /// No root exists inside `[-9_999 bps, +1_000_000 bps]`.
    NoRootInRange,
    /// Fewer than 2 non-zero cashflows, zero duration, or all cashflows share the same sign.
    InsufficientData,
    /// Fixed-point NPV evaluation overflowed `i128` bounds at a probe point.
    NumericOverflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TwrState {
    Uninitialized,
    Active,
    Incomplete,
}

struct SeriesAcc {
    twr_wealth: U256,
    peak_wealth: U256,
    max_drawdown_bps: u32,
    twr_state: TwrState,
    prev_nav: Option<U256>,
    net_external_cf: SignedU256,
    investor_flows: Vec<WideTimedCashFlow>,
    rows: Vec<HistoricalCheckpointRow>,
}

impl SeriesAcc {
    fn new(checkpoint_capacity: usize, row_capacity: usize) -> Self {
        let initial = U256::from(TWR_SCALE);
        Self {
            twr_wealth: initial,
            peak_wealth: initial,
            max_drawdown_bps: 0,
            twr_state: TwrState::Uninitialized,
            prev_nav: None,
            net_external_cf: SignedU256::ZERO,
            investor_flows: Vec::with_capacity(checkpoint_capacity.saturating_add(1)),
            rows: Vec::with_capacity(row_capacity),
        }
    }

    fn process_checkpoint(
        &mut self,
        idx: usize,
        cp: &HistoricalCheckpointInput,
    ) -> Result<(), AccountingError> {
        let nav_opt = cp.onchain_mark_base.or(cp.swap_realizable_base);
        let cf = cp.external_cashflow_base;

        if idx == 0 {
            if let Some(start_nav) = nav_opt {
                if !start_nav.is_zero() {
                    self.investor_flows.push(WideTimedCashFlow {
                        timestamp_unix_secs: cp.block_ref.timestamp,
                        amount_base: SignedU256::negative(start_nav),
                    });
                }
            } else if !cf.is_zero() {
                self.twr_state = TwrState::Incomplete;
            }
            self.prev_nav = nav_opt;
        } else {
            self.net_external_cf = self.net_external_cf.checked_add(cf)?;
            if !cf.is_zero() {
                self.investor_flows.push(WideTimedCashFlow {
                    timestamp_unix_secs: cp.block_ref.timestamp,
                    amount_base: cf.negate(),
                });
            }
            self.update_twr_and_drawdown(nav_opt, cf)?;
            if nav_opt.is_some() {
                self.prev_nav = nav_opt;
            }
        }

        let row_twr_bps = match self.twr_state {
            TwrState::Active => Some(wealth_index_to_return_bps(self.twr_wealth)?),
            TwrState::Uninitialized | TwrState::Incomplete => None,
        };

        // Prefix MWR is NOT recomputed O(N^2) on every row; the window MWR is attached to the
        // terminal portfolio row and callers needing a full prefix curve call
        // `compute_prefix_mwr_series` on demand.
        self.rows.push(build_portfolio_row(cp, row_twr_bps, None)?);
        for layer in &cp.position_layers {
            self.rows.push(build_layer_row(cp, layer)?);
        }
        Ok(())
    }

    fn update_twr_and_drawdown(
        &mut self,
        nav_opt: Option<U256>,
        cf: SignedU256,
    ) -> Result<(), AccountingError> {
        if self.twr_state == TwrState::Incomplete {
            return Ok(());
        }
        let Some(c_nav) = nav_opt else {
            // An external cash flow occurring across an unpriced checkpoint breaks TWR linking;
            // NEVER bridge over the missing valuation as if the deposit were investment return!
            if !cf.is_zero() {
                self.twr_state = TwrState::Incomplete;
            }
            return Ok(());
        };
        if let Some(p_nav) = self.prev_nav {
            // End-of-period cashflow convention aligned with MWR (`cp.block_ref.timestamp`):
            // `c_nav` is the post-cashflow ending NAV, so the pre-cashflow ending value earned on
            // `p_nav` is `end_pre_cf = c_nav - cf`. Full exits (`c_nav == 0`, `cf = -V_end`) yield
            // `end_pre_cf = +V_end` and accurately compound `V_end / p_nav` into TWR & drawdown.
            let end_pre_cf = SignedU256::positive(c_nav).checked_sub(cf)?;
            if end_pre_cf.is_negative() {
                self.twr_state = TwrState::Incomplete;
                return Ok(());
            }
            if p_nav.is_zero() {
                if !end_pre_cf.is_zero() {
                    self.twr_state = TwrState::Incomplete;
                }
                return Ok(());
            }
            self.twr_wealth = checked_mul_div_u256_val(
                self.twr_wealth,
                end_pre_cf.magnitude(),
                p_nav,
                Rounding::Down,
            )?;
            self.twr_state = TwrState::Active;
            if self.twr_wealth > self.peak_wealth {
                self.peak_wealth = self.twr_wealth;
            } else if self.peak_wealth > U256::ZERO {
                let dd = compute_gap_bps_u256(self.peak_wealth, self.twr_wealth)?;
                if dd > self.max_drawdown_bps {
                    self.max_drawdown_bps = dd;
                }
            }
        }
        Ok(())
    }
}

fn build_portfolio_row(
    cp: &HistoricalCheckpointInput,
    row_twr_bps: Option<i64>,
    row_money_weighted_bps: Option<i64>,
) -> Result<HistoricalCheckpointRow, AccountingError> {
    let spread_bps = match (cp.onchain_mark_base, cp.swap_realizable_base) {
        (Some(mark), Some(real)) => Some(compute_gap_bps_u256(mark, real)?),
        _ => None,
    };
    Ok(HistoricalCheckpointRow {
        timestamp_unix_secs: cp.block_ref.timestamp,
        chain: cp.block_ref.chain,
        block_number: cp.block_ref.number,
        block_hash: cp.block_ref.hash,
        position_id: None,
        protocol: None,
        layer_depth: None,
        onchain_mark_base_raw: cp.onchain_mark_base.map(format_u256_raw),
        swap_realizable_base_raw: cp.swap_realizable_base.map(format_u256_raw),
        inefficiency_gap_bps: spread_bps,
        external_cashflow_base_raw: cp.external_cashflow_base.to_raw_signed_string(),
        principal_base_raw: cp.principal_base.to_raw_signed_string(),
        native_yield_base_raw: cp.native_yield_base.to_raw_signed_string(),
        swap_fees_base_raw: cp.swap_fees_base.to_raw_signed_string(),
        incentives_base_raw: cp.incentives_base.to_raw_signed_string(),
        protocol_fees_base_raw: cp.protocol_fees_base.to_raw_signed_string(),
        gas_fees_base_raw: cp.gas_fees_base.to_raw_signed_string(),
        realized_pnl_base_raw: cp.realized_pnl_base.to_raw_signed_string(),
        unrealized_pnl_base_raw: cp.unrealized_pnl_base.to_raw_signed_string(),
        cumulative_twr_bps: row_twr_bps,
        cumulative_mwr_bps: row_money_weighted_bps,
        completeness: cp.completeness,
    })
}

fn build_layer_row(
    cp: &HistoricalCheckpointInput,
    layer: &HistoricalPositionCheckpoint,
) -> Result<HistoricalCheckpointRow, AccountingError> {
    let layer_spread = match (layer.onchain_mark_base, layer.swap_realizable_base) {
        (Some(mark), Some(real)) => Some(compute_gap_bps_u256(mark, real)?),
        _ => None,
    };
    Ok(HistoricalCheckpointRow {
        timestamp_unix_secs: cp.block_ref.timestamp,
        chain: cp.block_ref.chain,
        block_number: cp.block_ref.number,
        block_hash: cp.block_ref.hash,
        position_id: Some(layer.position_id.clone()),
        protocol: Some(layer.protocol.clone()),
        layer_depth: Some(layer.layer_depth),
        onchain_mark_base_raw: layer.onchain_mark_base.map(format_u256_raw),
        swap_realizable_base_raw: layer.swap_realizable_base.map(format_u256_raw),
        inefficiency_gap_bps: layer_spread,
        external_cashflow_base_raw: layer.external_cashflow_base.to_raw_signed_string(),
        principal_base_raw: layer.principal_base.to_raw_signed_string(),
        native_yield_base_raw: layer.native_yield_base.to_raw_signed_string(),
        swap_fees_base_raw: layer.swap_fees_base.to_raw_signed_string(),
        incentives_base_raw: layer.incentives_base.to_raw_signed_string(),
        protocol_fees_base_raw: layer.protocol_fees_base.to_raw_signed_string(),
        gas_fees_base_raw: layer.gas_fees_base.to_raw_signed_string(),
        realized_pnl_base_raw: layer.realized_pnl_base.to_raw_signed_string(),
        unrealized_pnl_base_raw: layer.unrealized_pnl_base.to_raw_signed_string(),
        cumulative_twr_bps: None,
        cumulative_mwr_bps: None,
        completeness: layer.completeness,
    })
}

fn sort_historical_rows(rows: &mut [HistoricalCheckpointRow]) {
    const fn key(row: &HistoricalCheckpointRow) -> (Chain, &Option<PositionId>, Option<u8>) {
        (row.chain, &row.position_id, row.layer_depth)
    }

    // Checkpoints were validated in timestamp order. Keep equal-time checkpoints
    // together to preserve the ordering of chains and terminal portfolio rows.
    let mut order = Vec::new();
    let half = rows.len() / 2;
    for group in rows.chunk_by_mut(|a, b| a.timestamp_unix_secs == b.timestamp_unix_secs) {
        // Retain the direct stable sort for a single dominant timestamp.
        if group.len() > half {
            group.sort_by(|a, b| key(a).cmp(&key(b)));
            continue;
        }
        if group.is_sorted_by(|a, b| key(a) <= key(b)) {
            continue;
        }

        // Reuse a small index buffer across timestamps. The original index
        // breaks ties exactly as a stable sort would.
        order.clear();
        order.extend(0..group.len());
        order.sort_unstable_by_key(|&i| (group.get(i).map(key), i));

        // Walk each permutation cycle, marking visited destinations as fixed.
        // Every source and destination comes from 0..group.len().
        for start in 0..order.len() {
            let mut dest = start;
            while let Some(slot) = order.get_mut(dest) {
                let source = core::mem::replace(slot, dest);
                if source == start {
                    break;
                }
                group.swap(dest, source);
                dest = source;
            }
        }
    }
}

/// Builds a complete, canonically sorted [`HistoricalAnalyticsExport`] for ANY arbitrary EVM
/// address from a chronological slice of [`HistoricalCheckpointInput`] observations.
///
/// # Errors
///
/// Returns [`AccountingError::EmptySeries`], [`AccountingError::NonMonotonicTimestamp`], or
/// [`AccountingError::Math`].
pub fn build_historical_analytics_export(
    address: Address,
    base_currency: AssetId,
    cost_basis_method: CostBasisMethod,
    checkpoints: &[HistoricalCheckpointInput],
) -> Result<HistoricalAnalyticsExport, AccountingError> {
    if checkpoints.is_empty() {
        return Err(AccountingError::EmptySeries);
    }

    let mut prev_ts: Option<u64> = None;
    for cp in checkpoints {
        if let Some(prev) = prev_ts
            && cp.block_ref.timestamp < prev
        {
            return Err(AccountingError::NonMonotonicTimestamp {
                previous: prev,
                current: cp.block_ref.timestamp,
            });
        }
        prev_ts = Some(cp.block_ref.timestamp);
    }

    let first = checkpoints.first().ok_or(AccountingError::EmptySeries)?;
    let last = checkpoints.last().ok_or(AccountingError::EmptySeries)?;
    let from_unix_secs = first.block_ref.timestamp;
    let to_unix_secs = last.block_ref.timestamp;

    let total_rows = checkpoints.iter().fold(checkpoints.len(), |total, cp| {
        total.saturating_add(cp.position_layers.len())
    });
    let mut acc = SeriesAcc::new(checkpoints.len(), total_rows);
    for (idx, cp) in checkpoints.iter().enumerate() {
        acc.process_checkpoint(idx, cp)?;
    }

    // Deterministic canonical sort (SPEC-04 §4.4).
    sort_historical_rows(&mut acc.rows);

    let first_nav_opt = first.onchain_mark_base.or(first.swap_realizable_base);
    let last_nav_opt = last.onchain_mark_base.or(last.swap_realizable_base);
    // Preserve missing opening/closing endpoint NAVs as `None` instead of substituting `0` and
    // fabricating fake gain/loss P&L (`SPEC-04 §4.4` / Codex P2 #2).
    let total_pnl_opt = match (first_nav_opt, last_nav_opt) {
        (Some(start_nav), Some(end_nav)) => {
            Some(SignedU256::from_diff(end_nav, start_nav).checked_sub(acc.net_external_cf)?)
        }
        _ => None,
    };

    let window_twr_bps = match acc.twr_state {
        TwrState::Active => Some(wealth_index_to_return_bps(acc.twr_wealth)?),
        TwrState::Uninitialized | TwrState::Incomplete => None,
    };

    let window_money_weighted_bps = if checkpoints.len() > 1
        && first_nav_opt.is_some()
        && let Some(terminal_nav) = last_nav_opt
    {
        acc.investor_flows.push(WideTimedCashFlow {
            timestamp_unix_secs: to_unix_secs,
            amount_base: SignedU256::positive(terminal_nav),
        });
        match compute_mwr_outcome_wide(&acc.investor_flows, MwrHorizon::CumulativeWindow) {
            MwrOutcome::Solved(bps) => Some(bps),
            MwrOutcome::AmbiguousMultipleRoots { .. }
            | MwrOutcome::NoRootInRange
            | MwrOutcome::InsufficientData
            | MwrOutcome::NumericOverflow => None,
        }
    } else {
        None
    };

    // Attach window MWR to the terminal portfolio row without O(N^2) prefix recomputation.
    if let Some(mwr_bps) = window_money_weighted_bps
        && let Some(terminal_row) = acc
            .rows
            .iter_mut()
            .rev()
            .find(|r| r.position_id.is_none() && r.timestamp_unix_secs == to_unix_secs)
    {
        terminal_row.cumulative_mwr_bps = Some(mwr_bps);
    }

    let summary = HistoricalPerformanceSummary {
        start_nav_base_raw: first_nav_opt.map(format_u256_raw),
        end_nav_base_raw: last_nav_opt.map(format_u256_raw),
        net_external_cashflow_base_raw: acc.net_external_cf.to_raw_signed_string(),
        total_pnl_base_raw: total_pnl_opt.map(SignedU256::to_raw_signed_string),
        cumulative_twr_bps: window_twr_bps,
        cumulative_mwr_bps: window_money_weighted_bps,
        max_drawdown_bps: acc.max_drawdown_bps,
    };

    Ok(HistoricalAnalyticsExport {
        schema_version: SCHEMA_VERSION.to_owned(),
        address,
        base_currency,
        cost_basis_method,
        from_unix_secs,
        to_unix_secs,
        summary,
        series: acc.rows,
    })
}

/// Computes the on-demand prefix MWR curve across a chronological slice of
/// [`HistoricalCheckpointInput`]s (one [`MwrOutcome`] per checkpoint).
///
/// Maintains the sorted net cash-flow map incrementally across checkpoints, reuses normalized and
/// derivative scratch buffers, and warm-starts root brackets from the preceding checkpoint's
/// solution with 100% fail-closed fallback to full Rolle isolation.
#[must_use]
pub fn compute_prefix_mwr_series(
    checkpoints: &[HistoricalCheckpointInput],
    horizon: MwrHorizon,
) -> Vec<MwrOutcome> {
    let mut outcomes = Vec::with_capacity(checkpoints.len());
    let mut by_ts: BTreeMap<u64, SignedU256> = BTreeMap::new();
    let mut has_start_nav = false;
    let mut permanent_overflow = false;

    if cash_only_curve(checkpoints).is_some() {
        outcomes.push(MwrOutcome::InsufficientData);
        outcomes.resize(checkpoints.len(), MwrOutcome::Solved(0));
        return outcomes;
    }

    let mut terms_buf: Vec<DirichletTerm> = Vec::with_capacity(32);
    let mut warm = RolleWarmState::new(horizon);

    for (idx, cp) in checkpoints.iter().enumerate() {
        let nav_opt = cp.onchain_mark_base.or(cp.swap_realizable_base);
        if idx == 0 {
            if let Some(start_nav) = nav_opt {
                has_start_nav = true;
                if !start_nav.is_zero() {
                    let _ = by_ts.insert(cp.block_ref.timestamp, SignedU256::negative(start_nav));
                }
            }
            outcomes.push(MwrOutcome::InsufficientData);
            continue;
        }
        if !cp.external_cashflow_base.is_zero() && !permanent_overflow {
            let flow = cp.external_cashflow_base.negate();
            if let Some(existing) = by_ts.get_mut(&cp.block_ref.timestamp) {
                match existing.checked_add(flow) {
                    Ok(sum) => {
                        if sum.is_zero() {
                            let _ = by_ts.remove(&cp.block_ref.timestamp);
                        } else {
                            *existing = sum;
                        }
                    }
                    Err(_) => {
                        permanent_overflow = true;
                    }
                }
            } else {
                let _ = by_ts.insert(cp.block_ref.timestamp, flow);
            }
        }
        if !has_start_nav {
            outcomes.push(MwrOutcome::InsufficientData);
            continue;
        }
        let Some(cur_nav) = nav_opt else {
            outcomes.push(MwrOutcome::InsufficientData);
            continue;
        };
        if permanent_overflow {
            outcomes.push(MwrOutcome::NumericOverflow);
            continue;
        }
        let outcome = solve_incremental_prefix_checkpoint(
            &by_ts,
            cp.block_ref.timestamp,
            cur_nav,
            horizon,
            &mut terms_buf,
            &mut warm,
        );
        outcomes.push(outcome);
    }
    outcomes
}

/// With deposits followed only by withdrawals, an exact cash balance at
/// liquidation gives a single sign change and an exact MWR root at zero.
/// A positive opening and a positive balance after each movement ensure
/// the first and final net terms have opposite signs.
/// Limit the check to unshifted coefficients and one year. Both horizons
/// then separate opposite signs by at least `1 / 31_536_000` of a period.
/// Even at the search endpoints, the smallest discount is 0.0001, so the
/// residual there stays well above the solver's relative `10^-20` tolerance.
struct CashBalance {
    value: U256,
    withdrawing: bool,
}

impl CashBalance {
    // Keep every term unshifted by normalize_dirichlet_terms_into.
    const UNSHIFTED_BITS: usize = 120;

    fn new(opening: U256) -> Option<Self> {
        (!opening.is_zero() && opening.bit_len() <= Self::UNSHIFTED_BITS).then_some(Self {
            value: opening,
            withdrawing: false,
        })
    }

    fn apply(&mut self, flow: SignedU256) -> Option<()> {
        if flow.is_negative() {
            self.withdrawing = true;
            self.value = self.value.checked_sub(flow.magnitude())?;
            (!self.value.is_zero()).then_some(())
        } else if flow.is_zero() {
            Some(())
        } else if self.withdrawing {
            None
        } else {
            self.value = self.value.checked_add(flow.magnitude())?;
            (self.value.bit_len() <= Self::UNSHIFTED_BITS).then_some(())
        }
    }
}

fn cash_only_curve(checkpoints: &[HistoricalCheckpointInput]) -> Option<()> {
    let (first, rest) = checkpoints.split_first()?;
    let mut balance = CashBalance::new(first.onchain_mark_base.or(first.swap_realizable_base)?)?;
    let mut timestamp = first.block_ref.timestamp;
    let limit = timestamp.saturating_add(SECS_PER_YEAR_U64);
    for cp in rest {
        if cp.block_ref.timestamp <= timestamp || cp.block_ref.timestamp > limit {
            return None;
        }
        timestamp = cp.block_ref.timestamp;
        balance.apply(cp.external_cashflow_base)?;
        if cp.onchain_mark_base.or(cp.swap_realizable_base)? != balance.value {
            return None;
        }
    }
    Some(())
}

/// Check the same invariant for a single window. Only the closing NAV may
/// coincide with a transfer. Netting them then yields the previous balance.
fn cash_only_window(flows: &[WideTimedCashFlow]) -> Option<()> {
    let [first, rest @ .., last] = flows else {
        return None;
    };
    let mut timestamp = first.timestamp_unix_secs;
    if rest.is_empty()
        || !first.amount_base.is_negative()
        || last.amount_base.is_negative()
        || last.timestamp_unix_secs > timestamp.saturating_add(SECS_PER_YEAR_U64)
    {
        return None;
    }
    let mut balance = CashBalance::new(first.amount_base.magnitude())?;
    for flow in rest {
        if flow.timestamp_unix_secs <= timestamp {
            return None;
        }
        timestamp = flow.timestamp_unix_secs;
        balance.apply(flow.amount_base.negate())?;
    }
    (timestamp <= last.timestamp_unix_secs && last.amount_base.magnitude() == balance.value)
        .then_some(())
}

/// Builds sorted Dirichlet terms for `by_ts` plus a temporary terminal `+cur_nav` at `cur_ts`
/// into `terms_buf` (zero `BTreeMap` allocation) and solves with warm-started Rolle isolation.
fn solve_incremental_prefix_checkpoint(
    by_ts: &BTreeMap<u64, SignedU256>,
    cur_ts: u64,
    cur_nav: U256,
    horizon: MwrHorizon,
    terms_buf: &mut Vec<DirichletTerm>,
    warm: &mut RolleWarmState,
) -> MwrOutcome {
    let (t_min, t_max) = match fill_dirichlet_terms_with_terminal(by_ts, cur_ts, cur_nav, terms_buf)
    {
        Ok(span) => span,
        Err(outcome) => return outcome,
    };
    if terms_buf.len() < 2 || t_max <= t_min {
        return MwrOutcome::InsufficientData;
    }

    let t_span = i128::from(t_max.saturating_sub(t_min));
    let period_secs = match horizon {
        MwrHorizon::CumulativeWindow => t_span,
        MwrHorizon::Annualized365Days => SECS_PER_YEAR_I128,
    };
    let ctx = DirichletCtx {
        t_span,
        period_secs,
    };
    let (u_min, u_max) = compute_mwr_u_bounds();

    let roots_u = match isolate_dirichlet_roots_warm(terms_buf, ctx, u_min, u_max, 0, warm) {
        Ok(r) => r,
        Err(outcome) => return outcome,
    };
    warm.prev_t_span = t_span;

    roots_u_to_mwr_outcome(&roots_u)
}

/// Populates `terms_buf` with `(dt, coeff)` in strictly ascending timestamp order for `by_ts`
/// merged with temporary terminal flow `(cur_ts, +cur_nav)` without mutating `by_ts`.
fn fill_dirichlet_terms_with_terminal(
    by_ts: &BTreeMap<u64, SignedU256>,
    cur_ts: u64,
    cur_nav: U256,
    terms_buf: &mut Vec<DirichletTerm>,
) -> Result<(u64, u64), MwrOutcome> {
    terms_buf.clear();
    let cur_amt = SignedU256::positive(cur_nav);
    let mut t_min: Option<u64> = None;
    let mut t_max: u64 = 0;
    let mut changes = 0usize;
    let mut push_entry = |ts: u64, coeff: SignedU256| {
        if coeff.is_zero() {
            return Ok(());
        }
        let first = *t_min.get_or_insert(ts);
        t_max = ts;
        push_net_flow(terms_buf, &mut changes, ts.saturating_sub(first), coeff)
    };

    if cur_amt.is_zero() {
        for (&ts, &coeff) in by_ts {
            push_entry(ts, coeff)?;
        }
    } else {
        let mut inserted = false;
        for (&ts, &coeff) in by_ts {
            if inserted {
                push_entry(ts, coeff)?;
            } else {
                match ts.cmp(&cur_ts) {
                    core::cmp::Ordering::Less => {
                        push_entry(ts, coeff)?;
                    }
                    core::cmp::Ordering::Equal => {
                        let merged = coeff
                            .checked_add(cur_amt)
                            .map_err(|_| MwrOutcome::NumericOverflow)?;
                        push_entry(ts, merged)?;
                        inserted = true;
                    }
                    core::cmp::Ordering::Greater => {
                        push_entry(cur_ts, cur_amt)?;
                        push_entry(ts, coeff)?;
                        inserted = true;
                    }
                }
            }
        }
        if !inserted {
            push_entry(cur_ts, cur_amt)?;
        }
    }

    if changes == 0 {
        return Err(MwrOutcome::InsufficientData);
    }
    let first = t_min.ok_or(MwrOutcome::InsufficientData)?;
    Ok((first, t_max))
}

fn roots_u_to_mwr_outcome(roots_u: &[i128]) -> MwrOutcome {
    match roots_u {
        [] => MwrOutcome::NoRootInRange,
        &[only] => u_scaled_to_bps(only).map_or(MwrOutcome::NumericOverflow, MwrOutcome::Solved),
        many => {
            let mut roots_bps = Vec::with_capacity(many.len());
            for &u_val in many {
                let Some(r_bps) = u_scaled_to_bps(u_val) else {
                    return MwrOutcome::NumericOverflow;
                };
                roots_bps.push(r_bps);
            }
            MwrOutcome::AmbiguousMultipleRoots { roots_bps }
        }
    }
}

/// Computes cashflow-adjusted Money-Weighted Return (MWR / XIRR) in basis points, returning
/// `Some(bps)` ONLY when a unique root exists inside `[-9_999 bps, +1_000_000 bps]`.
///
/// For explicit distinction between ambiguous multi-root series, no-root series, insufficient data,
/// and numeric overflow, call [`compute_mwr_outcome`] or [`compute_mwr_outcome_wide`].
#[must_use]
pub fn compute_mwr_bps(flows: &[TimedCashFlow], horizon: MwrHorizon) -> Option<i64> {
    match compute_mwr_outcome(flows, horizon) {
        MwrOutcome::Solved(bps) => Some(bps),
        MwrOutcome::AmbiguousMultipleRoots { .. }
        | MwrOutcome::NoRootInRange
        | MwrOutcome::InsufficientData
        | MwrOutcome::NumericOverflow => None,
    }
}

/// Computes the full [`MwrOutcome`] for `i128` cash flows by delegating to the wide 256-bit
/// multi-root-aware fixed-point solver [`compute_mwr_outcome_wide`].
#[must_use]
pub fn compute_mwr_outcome(flows: &[TimedCashFlow], horizon: MwrHorizon) -> MwrOutcome {
    let wide: Vec<WideTimedCashFlow> = flows
        .iter()
        .map(|f| WideTimedCashFlow {
            timestamp_unix_secs: f.timestamp_unix_secs,
            amount_base: SignedU256::from_i128(f.amount_base),
        })
        .collect();
    compute_mwr_outcome_wide(&wide, horizon)
}

/// Computes cashflow-adjusted Money-Weighted Return (MWR / XIRR) over full 256-bit signed cash
/// flows using pure deterministic checked `i128` fixed-point math (`SCALE = 10^12`, zero floats).
///
/// Uses Descartes' generalized rule of signs for Dirichlet exponential polynomials
/// `f(u) = sum_j c_j * exp(-tau_j * u)` (`u = ln(1 + r)`) combined with Rolle's theorem recursive
/// critical-point isolation (`f'(u)` strictly reduces sign-change count `V -> V - 1` at each
/// level!). Guarantees isolation of EVERY root in `[-9_999 bps, +1_000_000 bps]` — including
/// closely spaced roots inside a single percentage point (e.g. `30 & 70 bps`, `10.1% & 10.2%`) —
/// returning [`MwrOutcome::AmbiguousMultipleRoots`] whenever 2+ distinct roots exist, and
/// [`MwrOutcome::NumericOverflow`] if shared normalization would round any non-zero flow to zero.
#[must_use]
pub fn compute_mwr_outcome_wide(flows: &[WideTimedCashFlow], horizon: MwrHorizon) -> MwrOutcome {
    if flows.len() < 2 {
        return MwrOutcome::InsufficientData;
    }

    if cash_only_window(flows).is_some() {
        return MwrOutcome::Solved(0);
    }

    // Strip ALL zero cash flows (and zero-net same-timestamp flows) BEFORE computing time span,
    // horizon, Descartes sign changes, and Dirichlet exponents (`M18`).
    let (t_min, t_max, terms) = match merge_and_sort_dirichlet_terms(flows) {
        Ok(parsed) => parsed,
        Err(outcome) => return outcome,
    };
    if terms.len() < 2 || t_max <= t_min {
        return MwrOutcome::InsufficientData;
    }

    let t_span = i128::from(t_max.saturating_sub(t_min));
    let period_secs: i128 = match horizon {
        MwrHorizon::CumulativeWindow => t_span,
        MwrHorizon::Annualized365Days => SECS_PER_YEAR_I128,
    };

    let (u_min, u_max) = compute_mwr_u_bounds();

    let roots_u = match isolate_dirichlet_roots(&terms, t_span, period_secs, u_min, u_max, 0) {
        Ok(r) => r,
        Err(outcome) => return outcome,
    };

    roots_u_to_mwr_outcome(&roots_u)
}

/// Exact single term `coeff * exp(-(dt / period) * u)` in a strictly ascending-time Dirichlet
/// exponential polynomial.
#[derive(Clone, Copy, Debug)]
struct DirichletTerm {
    dt: i128,
    coeff: SignedU256,
}

/// Append a nonzero net flow in strictly increasing timestamp order.
/// Later terms cannot undo a sign change. Beyond the limit we already have
/// both signs and positive duration. The only remaining merge that could
/// fail (adding the temporary terminal NAV) also returns `NumericOverflow`.
/// A depth failure returns before recording warm roots. Only skip this
/// solve, since a later checkpoint can change an existing net flow.
fn push_net_flow(
    terms: &mut Vec<DirichletTerm>,
    changes: &mut usize,
    dt: u64,
    coeff: SignedU256,
) -> Result<(), MwrOutcome> {
    if terms.last().is_some_and(|t| t.coeff.sign() != coeff.sign()) {
        *changes = changes.saturating_add(1);
        if *changes > MAX_ROLLE_SIGN_CHANGES {
            return Err(MwrOutcome::NumericOverflow);
        }
    }
    terms.push(DirichletTerm {
        dt: i128::from(dt),
        coeff,
    });
    Ok(())
}

fn merge_and_sort_dirichlet_terms(
    flows: &[WideTimedCashFlow],
) -> Result<(u64, u64, Vec<DirichletTerm>), MwrOutcome> {
    // Historical exports arrive in timestamp order. Finish each group
    // before counting its sign, keeping the original checked addition order.
    let mut terms = Vec::new();
    let mut changes = 0;
    let mut first = None;
    let mut last = 0;
    let mut rest = flows;
    while let Some((head, tail)) = rest.split_first() {
        rest = tail;
        let mut net = head.amount_base;
        if net.is_zero() {
            continue;
        }
        let ts = head.timestamp_unix_secs;
        if first.is_some() && ts <= last {
            drop(terms);
            return merge_unordered_dirichlet_terms(flows);
        }
        while let Some((next, tail)) = rest.split_first()
            && next.timestamp_unix_secs == ts
        {
            net = if net.sign() != next.amount_base.sign()
                && net.magnitude() == next.amount_base.magnitude()
            {
                SignedU256::ZERO
            } else {
                net.checked_add(next.amount_base)
                    .map_err(|_| MwrOutcome::NumericOverflow)?
            };
            rest = tail;
        }
        if net.is_zero() {
            continue;
        }
        last = ts;
        let start = *first.get_or_insert(ts);
        if let Err(err) = push_net_flow(&mut terms, &mut changes, ts.saturating_sub(start), net) {
            // Only a later entry at or before this timestamp can undo a
            // sign change in the prefix. A later sum overflow is the same error.
            if rest.iter().any(|f| f.timestamp_unix_secs <= ts) {
                drop(terms);
                return merge_unordered_dirichlet_terms(flows);
            }
            return Err(err);
        }
    }
    if changes == 0 {
        return Err(MwrOutcome::InsufficientData);
    }
    Ok((first.ok_or(MwrOutcome::InsufficientData)?, last, terms))
}

fn merge_unordered_dirichlet_terms(
    flows: &[WideTimedCashFlow],
) -> Result<(u64, u64, Vec<DirichletTerm>), MwrOutcome> {
    let mut by_ts: BTreeMap<u64, SignedU256> = BTreeMap::new();
    for f in flows {
        if f.amount_base.is_zero() {
            continue;
        }
        if let Some(existing) = by_ts.get_mut(&f.timestamp_unix_secs) {
            *existing = existing
                .checked_add(f.amount_base)
                .map_err(|_| MwrOutcome::NumericOverflow)?;
        } else {
            by_ts.insert(f.timestamp_unix_secs, f.amount_base);
        }
    }
    by_ts.retain(|_, coeff| !coeff.is_zero());
    let Some((&t_min, _)) = by_ts.first_key_value() else {
        return Err(MwrOutcome::InsufficientData);
    };
    let Some((&t_max, _)) = by_ts.last_key_value() else {
        return Err(MwrOutcome::InsufficientData);
    };
    let mut terms = Vec::with_capacity(by_ts.len());
    let mut changes = 0;
    for (ts, coeff) in by_ts {
        push_net_flow(&mut terms, &mut changes, ts.saturating_sub(t_min), coeff)?;
    }
    if changes == 0 {
        return Err(MwrOutcome::InsufficientData);
    }
    Ok((t_min, t_max, terms))
}

fn count_sign_changes(terms: &[DirichletTerm]) -> usize {
    let mut changes: usize = 0;
    let mut prev_neg: Option<bool> = None;
    for term in terms {
        if term.coeff.is_zero() {
            continue;
        }
        let neg = term.coeff.is_negative();
        if let Some(p) = prev_neg
            && p != neg
        {
            changes = changes.saturating_add(1);
        }
        prev_neg = Some(neg);
    }
    changes
}

fn normalize_dirichlet_terms_into(
    terms: &[DirichletTerm],
    out: &mut Vec<(i128, SignedU256)>,
) -> Result<(), MwrOutcome> {
    out.clear();
    let max_bit_len = terms
        .iter()
        .map(|t| t.coeff.magnitude().bit_len())
        .max()
        .unwrap_or(0);
    if max_bit_len == 0 {
        return Err(MwrOutcome::InsufficientData);
    }
    // Scale ALL non-zero terms uniformly into `<= 120` bits so multiplying by `FP_SCALE = 10^27`
    // (~90 bits) stays `<= 210` bits inside `SignedU256`, leaving > 45 bits of accumulation
    // headroom. If shared right-shifting would round ANY non-zero flow to zero, fail closed with
    // `NumericOverflow` rather than silently dropping the cash flow!
    let shift = max_bit_len.saturating_sub(120);

    out.reserve(terms.len());
    for t in terms {
        let orig_mag = t.coeff.magnitude();
        let shifted_mag = if shift >= 256 {
            U256::ZERO
        } else {
            orig_mag.wrapping_shr(shift)
        };
        if !orig_mag.is_zero() && shifted_mag.is_zero() {
            return Err(MwrOutcome::NumericOverflow);
        }
        let signed = if t.coeff.is_negative() {
            SignedU256::negative(shifted_mag)
        } else {
            SignedU256::positive(shifted_mag)
        };
        out.push((t.dt, signed));
    }
    Ok(())
}

fn normalize_dirichlet_terms(
    terms: &[DirichletTerm],
) -> Result<Vec<(i128, SignedU256)>, MwrOutcome> {
    let mut norm = Vec::with_capacity(terms.len());
    normalize_dirichlet_terms_into(terms, &mut norm)?;
    Ok(norm)
}

fn checked_mul_signed_u256(a: SignedU256, b: SignedU256) -> Option<SignedU256> {
    let mag = a.magnitude().checked_mul(b.magnitude())?;
    if mag.is_zero() {
        Some(SignedU256::ZERO)
    } else if a.is_negative() ^ b.is_negative() {
        Some(SignedU256::negative(mag))
    } else {
        Some(SignedU256::positive(mag))
    }
}

/// Computes `gcd(a, b)` with a pure `u64` fast path when both inputs fit in 64 bits.
fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    if let (Ok(mut a64), Ok(mut b64)) = (u64::try_from(a), u64::try_from(b)) {
        while b64 != 0 {
            let rem = a64.checked_rem(b64).unwrap_or(0);
            a64 = b64;
            b64 = rem;
        }
        return u128::from(a64);
    }
    while b != 0 {
        let rem = a.checked_rem(b).unwrap_or(0);
        a = b;
        b = rem;
    }
    a
}

/// Applies Laguerre's sign-reducing derivative to `f(u) = sum c_j * exp(-tau_j * u)`:
/// multiplying by `exp(tau_p * u)` where `p` is the last index of the first sign-constant block
/// and differentiating gives `D(u) = sum_{j != p} (c_j * (dt_p - dt_j) / g) * exp(-tau_j * u)`
/// (with `g = gcd(|dt_p - dt_j|)`) whose roots are identical to `(exp(tau_p * u) * f(u))'` and
/// whose sign-change count is exactly `V(f) - 1` when `V(f) > 0`. Distinct timestamps
/// and exact division by the positive GCD keep every non-pivot multiplier nonzero.
/// Earlier signs stay fixed and all later signs flip, so only the first boundary vanishes,
/// even if the pivot was the entire first block. A product that does not fit fails with
/// `NumericOverflow` instead of silently dropping a term.
fn differentiate_dirichlet_into(
    terms: &[DirichletTerm],
    deriv: &mut Vec<DirichletTerm>,
) -> Result<(), MwrOutcome> {
    deriv.clear();
    let first_neg = terms
        .first()
        .ok_or(MwrOutcome::InsufficientData)?
        .coeff
        .is_negative();
    let mut pivot: usize = 0;
    while let Some(next) = terms.get(pivot.saturating_add(1)) {
        if next.coeff.is_negative() == first_neg {
            pivot = pivot.saturating_add(1);
        } else {
            break;
        }
    }
    let pivot_dt = terms.get(pivot).ok_or(MwrOutcome::InsufficientData)?.dt;
    let mut dt_gcd: u128 = 0;
    for (idx, term) in terms.iter().enumerate() {
        if idx == pivot {
            continue;
        }
        let delta_abs = pivot_dt
            .checked_sub(term.dt)
            .ok_or(MwrOutcome::NumericOverflow)?
            .unsigned_abs();
        dt_gcd = gcd_u128(dt_gcd, delta_abs);
    }
    let divisor = i128::try_from(dt_gcd.max(1)).map_err(|_| MwrOutcome::NumericOverflow)?;

    deriv.reserve(terms.len().saturating_sub(1));
    for (idx, term) in terms.iter().enumerate() {
        if idx == pivot {
            continue;
        }
        let delta_dt = pivot_dt
            .checked_sub(term.dt)
            .ok_or(MwrOutcome::NumericOverflow)?
            .checked_div(divisor)
            .ok_or(MwrOutcome::NumericOverflow)?;
        let scaled = checked_mul_signed_u256(term.coeff, SignedU256::from_i128(delta_dt))
            .ok_or(MwrOutcome::NumericOverflow)?;
        if !scaled.is_zero() {
            deriv.push(DirichletTerm {
                dt: term.dt,
                coeff: scaled,
            });
        }
    }
    Ok(())
}

fn differentiate_dirichlet(terms: &[DirichletTerm]) -> Result<Vec<DirichletTerm>, MwrOutcome> {
    let mut deriv = Vec::with_capacity(terms.len().saturating_sub(1));
    differentiate_dirichlet_into(terms, &mut deriv)?;
    Ok(deriv)
}

const fn compute_mwr_u_bounds() -> (i128, i128) {
    (MWR_U_MIN, MWR_U_MAX)
}

#[cfg(test)]
fn compute_mwr_u_bounds_via_fp_ln() -> Option<(i128, i128)> {
    let unit_bps_scale = FP_SCALE.checked_div(u128::from(BPS_DENOMINATOR))?; // 10^23
    let min_bps_sum = i128::from(BPS_DENOMINATOR).checked_add(i128::from(MWR_MIN_BPS))?;
    let max_bps_sum = i128::from(BPS_DENOMINATOR).checked_add(i128::from(MWR_MAX_BPS))?;
    let min_x = u128::try_from(min_bps_sum)
        .ok()?
        .checked_mul(unit_bps_scale)?;
    let max_x = u128::try_from(max_bps_sum)
        .ok()?
        .checked_mul(unit_bps_scale)?;
    Some((fp_ln(min_x)?, fp_ln(max_x)?))
}

fn u_scaled_to_bps(u_scaled: i128) -> Option<i64> {
    // `10^23 = 2^23 * 5^11 * 5^12` where `5^11 = 48_828_125` and `5^12 = 244_140_625` both fit in
    // `u32`, keeping `diff / 10^23` in pure 64-bit hardware math with zero `__udivti3`.
    const UNIT: u128 = 100_000_000_000_000_000_000_000; // 10^23 = FP_SCALE / 10_000
    const HALF: u128 = 50_000_000_000_000_000_000_000;
    const FIVE_POW_11: u32 = 48_828_125;
    const FIVE_POW_12: u32 = 244_140_625;

    let exp_u = fp_exp(u_scaled)?;
    let (diff, neg) = if exp_u >= FP_SCALE {
        (exp_u.checked_sub(FP_SCALE)?, false)
    } else {
        (FP_SCALE.checked_sub(exp_u)?, true)
    };
    let shifted = diff.checked_add(HALF)?.wrapping_shr(23);
    let (q1, _) = div_rem_u128_by_u32(shifted, FIVE_POW_11)?;
    let (q, _) = div_rem_u128_by_u32(q1, FIVE_POW_12)?;
    let _ = UNIT;
    let q_i128 = i128::try_from(q).ok()?;
    let rounded = if neg { q_i128.checked_neg()? } else { q_i128 };
    let bps = i64::try_from(rounded).ok()?;
    Some(bps.clamp(MWR_MIN_BPS, MWR_MAX_BPS))
}

fn push_distinct_u_root(roots: &mut RootBuf, candidate: i128) {
    // Deduplicate only sub-10^-11 duplicates in `u` (`~10^-5 bps` even at `r = 1_000_000 bps`),
    // cleanly preserving distinct roots separated by even `0.1 bps` at the upper bound (`M18`).
    const U_DEDUP_TOL: i128 = 10_000_000_000_000_000;
    if roots
        .last()
        .is_none_or(|&prev| candidate.saturating_sub(prev) > U_DEDUP_TOL)
    {
        roots.push(candidate);
    }
}

/// Checks whether a Dirichlet evaluation `(val, abs_sum)` is zero within a `10^-20` relative
/// residual bound (`|f(u)| / sum |c_j * factor_j| <= 10^-20`), catching exact and even-multiplicity
/// tangent roots at critical points and endpoints while staying `>= 10^8x` tighter than close
/// distinct roots (e.g., `999_980` vs `999_986 bps` has turning-point residual `~2.2 * 10^-12`).
fn is_approx_zero(val: SignedU256, abs_sum: U256) -> bool {
    const ROOT_TOL_INV: u128 = 100_000_000_000_000_000_000; // 10^20
    if val.is_zero() {
        return true;
    }
    val.magnitude()
        .checked_mul(U256::from(ROOT_TOL_INV))
        .is_some_and(|lhs| lhs <= abs_sum)
}

/// Shared time-span and horizon denominator for Dirichlet evaluations.
#[derive(Clone, Copy, Debug)]
struct DirichletCtx {
    t_span: i128,
    period_secs: i128,
}

/// Persistent warm-start hints and reusable scratch buffers carried across checkpoints inside
/// [`compute_prefix_mwr_series`] (zero per-checkpoint allocations across Rolle levels).
struct RolleWarmState {
    prev_t_span: i128,
    horizon: MwrHorizon,
    roots_by_depth: [Vec<i128>; MAX_ROLLE_DEPTH],
    norm_by_depth: [Vec<(i128, SignedU256)>; MAX_ROLLE_DEPTH],
    deriv_by_depth: [Vec<DirichletTerm>; MAX_ROLLE_DEPTH],
}

impl RolleWarmState {
    fn new(horizon: MwrHorizon) -> Self {
        Self {
            prev_t_span: 0,
            horizon,
            roots_by_depth: core::array::from_fn(|_| Vec::new()),
            norm_by_depth: core::array::from_fn(|_| Vec::new()),
            deriv_by_depth: core::array::from_fn(|_| Vec::new()),
        }
    }

    /// Returns a warm-start candidate strictly inside `(lo, hi)` from the previous checkpoint's
    /// roots at `depth`, linearly scaling cumulative-window roots by `t_span / prev_t_span`.
    fn hint_for_bracket(&self, depth: usize, lo: i128, hi: i128, t_span: i128) -> Option<i128> {
        let prev_roots = self.roots_by_depth.get(depth)?;
        for &u_prev in prev_roots {
            let cand = match self.horizon {
                MwrHorizon::CumulativeWindow if self.prev_t_span > 0 => {
                    fp_mul_div(u_prev, t_span, self.prev_t_span).unwrap_or(u_prev)
                }
                MwrHorizon::CumulativeWindow | MwrHorizon::Annualized365Days => u_prev,
            };
            if cand > lo && cand < hi {
                return Some(cand);
            }
        }
        None
    }

    fn record_roots(&mut self, depth: usize, roots: &[i128]) {
        if let Some(slot) = self.roots_by_depth.get_mut(depth) {
            slot.clear();
            slot.extend_from_slice(roots);
        }
    }
}

/// Target precision for bracketing a simple root of a monotonic Dirichlet segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RootPrecision {
    /// Rolle derivative critical point (`depth > 0`): `U_BISECT_TOL` / `is_approx_zero` suffice.
    ToleranceOnly,
    /// Top-level MWR root (`depth == 0`): certify that a sign-changing bracket around the root
    /// maps both endpoints to the exact same integer basis-point bucket (or refine to `hi - lo <= 1`
    /// when sitting on a half-basis-point tie) before accepting any root.
    CertifyBps,
}

/// Computes `(step_mag, go_neg)` from `(val, deriv)` for Newton direction probing.
#[inline]
fn newton_dir_hint(val: SignedU256, deriv: Option<SignedU256>) -> Option<(i128, bool)> {
    let d = deriv?;
    Some((
        fast_newton_step_mag(val.magnitude(), d.magnitude())?,
        val.is_negative() == d.is_negative(),
    ))
}

/// Certifies that a near-zero candidate `u_cand` (with non-zero residual `val` and optional
/// derivative `deriv`) lies inside a sign-changing sub-bracket contained in a single integer
/// basis-point bucket of [`u_scaled_to_bps`]. Returns `Some(u_cand)` iff mathematically certified.
fn certify_bps_candidate(
    norm: &[(i128, SignedU256)],
    ctx: DirichletCtx,
    bounds: (i128, i128),
    u_cand: i128,
    val: SignedU256,
    step_hint: Option<(i128, bool)>,
) -> Option<i128> {
    const MIN_CERT_EPS: i128 = 1_000_000_000_000; // 10^-15 in u (~10^-11 bps)
    const ZERO_PLATEAU_GUARD: i128 = 256;
    let (lo_bound, hi_bound) = bounds;
    let bps = u_scaled_to_bps(u_cand)?;
    if val.is_zero() {
        let u_lo = u_cand.saturating_sub(ZERO_PLATEAU_GUARD).max(lo_bound);
        let u_hi = u_cand.saturating_add(ZERO_PLATEAU_GUARD).min(hi_bound);
        return (u_scaled_to_bps(u_lo) == Some(bps) && u_scaled_to_bps(u_hi) == Some(bps))
            .then_some(u_cand);
    }
    let (step_mag, go_neg) = step_hint?;
    let pad = step_mag.saturating_mul(4).max(MIN_CERT_EPS);
    let u_other = if go_neg {
        u_cand.saturating_sub(pad).max(lo_bound)
    } else {
        u_cand.saturating_add(pad).min(hi_bound)
    };
    if u_other == u_cand {
        return None;
    }
    if u_scaled_to_bps(u_other) != Some(bps) {
        return None;
    }
    let (val_other, _) = evaluate_dirichlet_u(norm, ctx.t_span, ctx.period_secs, u_other)?;
    if val_other.is_zero() || val_other.is_negative() != val.is_negative() {
        Some(u_cand)
    } else {
        None
    }
}

/// Bounds and precision target for a monotonic Dirichlet root search.
#[derive(Clone, Copy, Debug)]
struct SearchSpec {
    lo: i128,
    hi: i128,
    precision: RootPrecision,
}

/// Returns `Some(u_cand)` if `cand = (u_cand, val)` (already satisfying `is_approx_zero`) can be
/// accepted under `spec`, either directly (`ToleranceOnly`), via an already-bracketing
/// opposite-sign partner in the same bps bucket, or via a single tight [`certify_bps_candidate`]
/// probe.
fn accept_approx_zero(
    norm: &[(i128, SignedU256)],
    ctx: DirichletCtx,
    spec: SearchSpec,
    cand: (i128, SignedU256),
    prev: Option<(i128, SignedU256)>,
    deriv: Option<SignedU256>,
) -> Option<i128> {
    let (u_cand, val) = cand;
    if spec.precision == RootPrecision::ToleranceOnly {
        return Some(u_cand);
    }
    if let Some((prev_u, prev_val)) = prev
        && !prev_val.is_zero()
        && !val.is_zero()
        && prev_val.is_negative() != val.is_negative()
        && u_scaled_to_bps(prev_u) == u_scaled_to_bps(u_cand)
    {
        return Some(u_cand);
    }
    certify_bps_candidate(
        norm,
        ctx,
        (spec.lo, spec.hi),
        u_cand,
        val,
        newton_dir_hint(val, deriv),
    )
}

/// Orders two sign-changing endpoints into `(lo_ep, hi_ep)` and runs [`bisect_dirichlet_u_hinted`].
#[inline]
fn bisect_unordered_pair(
    norm: &[(i128, SignedU256)],
    ctx: DirichletCtx,
    a: (i128, SignedU256),
    b: (i128, SignedU256),
    hint: Option<i128>,
    precision: RootPrecision,
) -> Option<i128> {
    let (lo_ep, hi_ep) = if a.0 < b.0 { (a, b) } else { (b, a) };
    let clamped_hint = hint.filter(|&c| c > lo_ep.0 && c < hi_ep.0);
    bisect_dirichlet_u_hinted(norm, ctx, lo_ep, hi_ep, clamped_hint, precision)
}

/// Canonical midpoint of the contiguous discrete `f(u) == 0` plateau containing `u_zero` inside
/// `[lo, hi]`, ensuring 100% path-independent integer rounding even if a quantization plateau
/// straddles a half-basis-point cut.
fn canonical_zero_plateau_mid(
    norm: &[(i128, SignedU256)],
    ctx: DirichletCtx,
    lo: i128,
    hi: i128,
    u_zero: i128,
) -> Option<i128> {
    let mut left_lo = lo;
    let mut left_hi = u_zero;
    let mut steps: u32 = 0;
    while left_hi.saturating_sub(left_lo) > 1 && steps < 128 {
        let mid = left_lo.checked_add(left_hi.checked_sub(left_lo)?.checked_div(2)?)?;
        if mid == left_lo || mid == left_hi {
            break;
        }
        let (v, _) = evaluate_dirichlet_u(norm, ctx.t_span, ctx.period_secs, mid)?;
        if v.is_zero() {
            left_hi = mid;
        } else {
            left_lo = mid;
        }
        steps = steps.saturating_add(1);
    }
    let mut right_lo = u_zero;
    let mut right_hi = hi;
    steps = 0;
    while right_hi.saturating_sub(right_lo) > 1 && steps < 128 {
        let mid = right_lo.checked_add(right_hi.checked_sub(right_lo)?.checked_div(2)?)?;
        if mid == right_lo || mid == right_hi {
            break;
        }
        let (v, _) = evaluate_dirichlet_u(norm, ctx.t_span, ctx.period_secs, mid)?;
        if v.is_zero() {
            right_lo = mid;
        } else {
            right_hi = mid;
        }
        steps = steps.saturating_add(1);
    }
    left_hi.checked_add(right_lo.checked_sub(left_hi)?.checked_div(2)?)
}

/// Resolves an exact discrete zero `u` inside `[lo, hi]` under `precision`, snapping to the
/// canonical zero-plateau midpoint only when `u` lies within 256 ULPs of a half-bps cut.
fn resolve_exact_zero(
    norm: &[(i128, SignedU256)],
    ctx: DirichletCtx,
    lo: i128,
    hi: i128,
    u: i128,
    precision: RootPrecision,
) -> Option<i128> {
    if precision == RootPrecision::ToleranceOnly {
        return Some(u);
    }
    let bps = u_scaled_to_bps(u);
    if u_scaled_to_bps(u.saturating_sub(256).max(lo)) == bps
        && u_scaled_to_bps(u.saturating_add(256).min(hi)) == bps
    {
        return Some(u);
    }
    canonical_zero_plateau_mid(norm, ctx, lo, hi, u)
}

/// Refines a sign-changing bracket `(lo_ep, hi_ep)` whose endpoints straddle a half-basis-point
/// rounding boundary without any `is_approx_zero` shortcut until either both endpoints map to the
/// same integer `bps`, an exact `0` residual is hit, or `hi - lo <= 1`.
fn refine_bps_boundary(
    norm: &[(i128, SignedU256)],
    ctx: DirichletCtx,
    lo_ep: (i128, SignedU256),
    hi_ep: (i128, SignedU256),
) -> Option<i128> {
    let (mut lo, mut f_lo) = lo_ep;
    let (mut hi, mut f_hi) = hi_ep;
    let lo_neg = f_lo.is_negative();
    let mut refine_iter: u32 = 0;
    while hi.saturating_sub(lo) > 1
        && u_scaled_to_bps(lo) != u_scaled_to_bps(hi)
        && refine_iter < 128
    {
        let width = hi.checked_sub(lo)?;
        let mid = lo.checked_add(width.checked_div(2)?)?;
        if mid == lo || mid == hi {
            break;
        }
        let (val, _) = evaluate_dirichlet_u(norm, ctx.t_span, ctx.period_secs, mid)?;
        if val.is_zero() {
            return canonical_zero_plateau_mid(norm, ctx, lo, hi, mid);
        }
        if val.is_negative() == lo_neg {
            lo = mid;
            f_lo = val;
        } else {
            hi = mid;
            f_hi = val;
        }
        refine_iter = refine_iter.saturating_add(1);
    }
    if f_lo.magnitude() <= f_hi.magnitude() {
        Some(lo)
    } else {
        Some(hi)
    }
}

/// Second-step + overshoot-probe continuation of [`try_warm_single_root`] once `u_hint` and
/// `u_step1` remain on the same side of the root.
fn finish_warm_single_root(
    norm: &[(i128, SignedU256)],
    ctx: DirichletCtx,
    spec: SearchSpec,
    step1: (i128, SignedU256, SignedU256),
) -> Option<i128> {
    const MIN_WARM_PAD: i128 = 1_000_000_000_000;
    let (u_step1, val1, d1) = step1;
    let step2_mag = fast_newton_step_mag(val1.magnitude(), d1.magnitude())?;
    let go_neg2 = val1.is_negative() == d1.is_negative();
    let u_step2 = if go_neg2 {
        u_step1.checked_sub(step2_mag)?
    } else {
        u_step1.checked_add(step2_mag)?
    };
    if u_step2 < spec.lo || u_step2 > spec.hi {
        return None;
    }
    let (val2, abs2) = evaluate_dirichlet_u(norm, ctx.t_span, ctx.period_secs, u_step2)?;
    if is_approx_zero(val2, abs2)
        && let Some(certified) = accept_approx_zero(
            norm,
            ctx,
            spec,
            (u_step2, val2),
            Some((u_step1, val1)),
            None,
        )
    {
        return Some(certified);
    }
    if !val1.is_zero() && !val2.is_zero() && val1.is_negative() != val2.is_negative() {
        return bisect_unordered_pair(
            norm,
            ctx,
            (u_step1, val1),
            (u_step2, val2),
            None,
            spec.precision,
        );
    }

    let pad = step2_mag.checked_div(4).unwrap_or(0).max(MIN_WARM_PAD);
    let u_probe = if go_neg2 {
        u_step2.saturating_sub(pad).max(spec.lo)
    } else {
        u_step2.saturating_add(pad).min(spec.hi)
    };
    if u_probe == u_step2 {
        return None;
    }
    let (val3, abs3) = evaluate_dirichlet_u(norm, ctx.t_span, ctx.period_secs, u_probe)?;
    if is_approx_zero(val3, abs3)
        && let Some(certified) = accept_approx_zero(
            norm,
            ctx,
            spec,
            (u_probe, val3),
            Some((u_step2, val2)),
            None,
        )
    {
        return Some(certified);
    }
    if val2.is_zero() || val3.is_zero() || val2.is_negative() == val3.is_negative() {
        return None;
    }
    if spec.precision == RootPrecision::CertifyBps
        && is_approx_zero(val2, abs2)
        && u_scaled_to_bps(u_step2) == u_scaled_to_bps(u_probe)
    {
        return Some(u_step2);
    }
    bisect_unordered_pair(
        norm,
        ctx,
        (u_step2, val2),
        (u_probe, val3),
        None,
        spec.precision,
    )
}

/// Attempts to solve the unique root of a monotonic (`partitions.len() == 2`) Dirichlet polynomial
/// directly near `u_hint` in 1–3 evaluations using safeguarded pure-integer Newton steps,
/// returning `None` (100% fail-closed fallback to full `[u_min, u_max]` isolation) whenever local
/// convergence, bracketing, or integer basis-point certification (at `depth == 0`) does not hold.
fn try_warm_single_root(
    norm: &[(i128, SignedU256)],
    ctx: DirichletCtx,
    u_min: i128,
    u_max: i128,
    u_hint: i128,
    precision: RootPrecision,
) -> Option<i128> {
    // `|MWR_U_MIN| < 10^28` and `i128::MAX > 1.7e38`, so `t_span <= 10^10 * period_secs`
    // guarantees `fp_mul_div(t_span, u_min|u_max, period_secs)` cannot overflow `i128`.
    const SAFE_SPAN_RATIO: i128 = 10_000_000_000;

    if norm.len() > 1_000_000
        || ctx.period_secs <= 0
        || ctx
            .period_secs
            .checked_mul(SAFE_SPAN_RATIO)
            .is_none_or(|lim| ctx.t_span > lim)
    {
        return None;
    }

    let spec = SearchSpec {
        lo: u_min,
        hi: u_max,
        precision,
    };
    let (val0, deriv0, abs0) =
        evaluate_dirichlet_u_and_deriv(norm, ctx.t_span, ctx.period_secs, u_hint)?;
    if is_approx_zero(val0, abs0)
        && let Some(certified) = accept_approx_zero(norm, ctx, spec, (u_hint, val0), None, deriv0)
    {
        return Some(certified);
    }
    let u_step1 = newton_step_in_bounds(u_hint, val0, deriv0?, u_min, u_max)?;
    if u_step1 == u_hint {
        return None;
    }

    let (val1, deriv1, abs1) =
        evaluate_dirichlet_u_and_deriv(norm, ctx.t_span, ctx.period_secs, u_step1)?;
    if is_approx_zero(val1, abs1)
        && let Some(certified) = accept_approx_zero(
            norm,
            ctx,
            spec,
            (u_step1, val1),
            Some((u_hint, val0)),
            deriv1,
        )
    {
        return Some(certified);
    }
    if !val0.is_zero() && !val1.is_zero() && val0.is_negative() != val1.is_negative() {
        let next_hint =
            deriv1.and_then(|d1| newton_step_in_bounds(u_step1, val1, d1, u_min, u_max));
        return bisect_unordered_pair(
            norm,
            ctx,
            (u_hint, val0),
            (u_step1, val1),
            next_hint,
            precision,
        );
    }

    finish_warm_single_root(norm, ctx, spec, (u_step1, val1, deriv1?))
}

/// Computes `u - f(u) / f'(u)` clamped to `[u_min, u_max]` (returning `None` if outside).
#[inline]
fn newton_step_in_bounds(
    u: i128,
    val: SignedU256,
    deriv: SignedU256,
    u_min: i128,
    u_max: i128,
) -> Option<i128> {
    let step_mag = fast_newton_step_mag(val.magnitude(), deriv.magnitude())?;
    let cand = if val.is_negative() == deriv.is_negative() {
        u.checked_sub(step_mag)?
    } else {
        u.checked_add(step_mag)?
    };
    (cand >= u_min && cand <= u_max).then_some(cand)
}

fn solve_partitions_warm(
    norm: &[(i128, SignedU256)],
    ctx: DirichletCtx,
    partitions: &[i128],
    depth: usize,
    warm: &RolleWarmState,
) -> Result<Option<RootBuf>, MwrOutcome> {
    const TANGENT_BOUNDARY_GUARD: i128 = 1_000_000_000_000;
    let precision = if depth == 0 {
        RootPrecision::CertifyBps
    } else {
        RootPrecision::ToleranceOnly
    };
    let u_min = partitions.first().copied().unwrap_or(MWR_U_MIN);
    let u_max = partitions.last().copied().unwrap_or(MWR_U_MAX);
    let mut roots = RootBuf::new();
    let mut prev_pt: Option<(i128, SignedU256)> = None;
    for &pt in partitions {
        let (val, abs_sum) = evaluate_dirichlet_u(norm, ctx.t_span, ctx.period_secs, pt)
            .ok_or(MwrOutcome::NumericOverflow)?;
        if is_approx_zero(val, abs_sum) {
            // If an interior warm-started critical point at depth 0 is a tangent root near a
            // half-basis-point boundary, fail closed to the exact cold Rolle isolation.
            if depth == 0
                && pt > u_min
                && pt < u_max
                && u_scaled_to_bps(pt.saturating_sub(TANGENT_BOUNDARY_GUARD))
                    != u_scaled_to_bps(pt.saturating_add(TANGENT_BOUNDARY_GUARD))
            {
                return Ok(None);
            }
            push_distinct_u_root(&mut roots, pt);
            prev_pt = Some((pt, SignedU256::ZERO));
        } else {
            if let Some((prev_u, prev_val)) = prev_pt
                && !prev_val.is_zero()
                && prev_val.is_negative() != val.is_negative()
            {
                let hint = warm.hint_for_bracket(depth, prev_u, pt, ctx.t_span);
                let root_u = bisect_dirichlet_u_hinted(
                    norm,
                    ctx,
                    (prev_u, prev_val),
                    (pt, val),
                    hint,
                    precision,
                )
                .ok_or(MwrOutcome::NumericOverflow)?;
                push_distinct_u_root(&mut roots, root_u);
            }
            prev_pt = Some((pt, val));
        }
    }
    Ok(Some(roots))
}

fn isolate_dirichlet_roots_warm(
    terms: &[DirichletTerm],
    ctx: DirichletCtx,
    u_min: i128,
    u_max: i128,
    depth: usize,
    warm: &mut RolleWarmState,
) -> Result<RootBuf, MwrOutcome> {
    let sign_changes = count_sign_changes(terms);
    if sign_changes == 0 {
        warm.record_roots(depth, &[]);
        return Ok(RootBuf::new());
    }

    let mut partitions = PartitionBuf::new();
    partitions.push(u_min);
    if sign_changes >= 2 {
        if depth >= MAX_ROLLE_DEPTH {
            return Err(MwrOutcome::NumericOverflow);
        }
        let mut deriv = warm
            .deriv_by_depth
            .get_mut(depth)
            .map_or_default(core::mem::take);
        let deriv_res = differentiate_dirichlet_into(terms, &mut deriv);
        if let Err(err) = deriv_res {
            if let Some(slot) = warm.deriv_by_depth.get_mut(depth) {
                *slot = deriv;
            }
            return Err(err);
        }
        let cp_res =
            isolate_dirichlet_roots_warm(&deriv, ctx, u_min, u_max, depth.saturating_add(1), warm);
        if let Some(slot) = warm.deriv_by_depth.get_mut(depth) {
            *slot = deriv;
        }
        for cp in cp_res? {
            if cp > u_min && cp < u_max && partitions.last().copied() != Some(cp) {
                partitions.push(cp);
            }
        }
    }
    if partitions.last().copied() != Some(u_max) {
        partitions.push(u_max);
    }

    let mut norm = warm
        .norm_by_depth
        .get_mut(depth)
        .map_or_default(core::mem::take);
    let norm_res = normalize_dirichlet_terms_into(terms, &mut norm);
    if let Err(err) = norm_res {
        if let Some(slot) = warm.norm_by_depth.get_mut(depth) {
            *slot = norm;
        }
        return Err(err);
    }

    let precision = if depth == 0 {
        RootPrecision::CertifyBps
    } else {
        RootPrecision::ToleranceOnly
    };
    // Whenever Rolle's theorem leaves no critical point strictly inside `(u_min, u_max)`
    // (`partitions.len() == 2`, which holds unconditionally for `sign_changes == 1` and also for
    // monotonic higher-order series), `f` has at most ONE root on `[u_min, u_max]`, so the tight
    // warm-started solver is 100% sound with fail-closed fallback to `[u_min, u_max]`.
    let roots_res = if partitions.len() == 2
        && let Some(u_hint) = warm.hint_for_bracket(depth, u_min, u_max, ctx.t_span)
        && let Some(root_u) = try_warm_single_root(&norm, ctx, u_min, u_max, u_hint, precision)
    {
        let mut single = RootBuf::new();
        single.push(root_u);
        Ok(single)
    } else {
        solve_partitions_warm(&norm, ctx, &partitions, depth, warm)?.map_or_else(
            || isolate_dirichlet_roots(terms, ctx.t_span, ctx.period_secs, u_min, u_max, depth),
            Ok,
        )
    };

    if let Some(slot) = warm.norm_by_depth.get_mut(depth) {
        *slot = norm;
    }
    let roots = roots_res?;
    warm.record_roots(depth, &roots);
    Ok(roots)
}

/// For small transfers against a large reserve, certify there are no interior
/// critical points. Returns the two unsigned flow totals for an exact zero check.
fn dominant_window_totals(
    terms: &[DirichletTerm],
    span: i128,
    changes: usize,
) -> Option<(u128, u128)> {
    let [start, interior @ .., end] = terms else {
        return None;
    };
    if start.dt != 0
        || end.dt != span
        || start.coeff.sign() == end.coeff.sign()
        || span > SECS_PER_YEAR_I128
        || changes > MAX_ROLLE_SIGN_CHANGES
    {
        return None;
    }
    let span = span.unsigned_abs();
    let opening = u128::try_from(start.coeff.magnitude()).ok()?;
    let closing = u128::try_from(end.coeff.magnitude()).ok()?;
    let mut smallest = opening.min(closing);
    let mut grid = span;
    let mut same = 0u128;
    let mut opposite = 0u128;
    let mut pivot = 0;
    for term in interior {
        let value = u128::try_from(term.coeff.magnitude()).ok()?;
        smallest = smallest.min(value);
        grid = gcd_u128(grid, term.dt.unsigned_abs());
        if term.coeff.sign() == start.coeff.sign() {
            same = same.checked_add(value)?;
            if opposite == 0 {
                pivot = term.dt.unsigned_abs();
            }
        } else {
            opposite = opposite.checked_add(value)?;
        }
    }
    // The first Rolle derivative multiplies terms by pivot - dt and
    // divides by a shared GCD. Its endpoint terms have the same sign.
    // For u >= 0 the opening term is undiscounted, for u < 0 the closing
    // one is. Either exceeds twice the entire opposing sum, even without
    // discounts. The relative residual therefore exceeds 1/3 everywhere.
    let clearance = pivot.min(span.checked_sub(pivot)?);
    let middle = same.checked_add(opposite)?;
    if middle.checked_mul(span)?.checked_mul(2)? >= opening.min(closing).checked_mul(clearance)? {
        return None;
    }
    // Do not hide arithmetic failures deeper in the original solver. Each
    // derivative removes one sign change, multiplying surviving coefficients
    // by integers in 1..=steps (the GCD can only grow). Require the original
    // and first derivative unshifted and all deeper terms to survive scaling.
    let steps = span.checked_div(grid)?;
    let largest = opening.max(closing);
    let levels = u32::try_from(changes.checked_sub(1)?).ok()?;
    let bound = largest.checked_mul(steps.checked_pow(levels)?)?;
    let shift = bound.checked_ilog2()?.saturating_add(1).saturating_sub(120);
    if largest.checked_mul(steps)? >= 1u128.wrapping_shl(120) || smallest.checked_shr(shift)? == 0 {
        return None;
    }
    Some((opening.checked_add(same)?, closing.checked_add(opposite)?))
}

fn isolate_dirichlet_roots(
    terms: &[DirichletTerm],
    t_span: i128,
    period_secs: i128,
    u_min: i128,
    u_max: i128,
    depth: usize,
) -> Result<RootBuf, MwrOutcome> {
    let sign_changes = count_sign_changes(terms);
    if sign_changes == 0 {
        return Ok(RootBuf::new());
    }
    let mut needs_derivative = sign_changes >= 2;
    if needs_derivative
        && depth == 0
        && t_span == period_secs
        && let Some((inflows, outflows)) = dominant_window_totals(terms, t_span, sign_changes)
    {
        // Interior flows total less than a quarter of either endpoint.
        // With equal totals the search endpoints (discount 1/101 or
        // 1/10_000) have opposite signs and bisection tests zero first.
        if inflows == outflows {
            return Ok(smallvec::smallvec![0]);
        }
        needs_derivative = false;
    }
    let norm = normalize_dirichlet_terms(terms)?;

    let mut partitions = PartitionBuf::new();
    partitions.push(u_min);
    if needs_derivative {
        if depth >= MAX_ROLLE_DEPTH {
            return Err(MwrOutcome::NumericOverflow);
        }
        let deriv = differentiate_dirichlet(terms)?;
        let critical_points = isolate_dirichlet_roots(
            &deriv,
            t_span,
            period_secs,
            u_min,
            u_max,
            depth.saturating_add(1),
        )?;
        for cp in critical_points {
            if cp > u_min && cp < u_max && partitions.last().copied() != Some(cp) {
                partitions.push(cp);
            }
        }
    }
    if partitions.last().copied() != Some(u_max) {
        partitions.push(u_max);
    }

    // By Rolle's theorem, `f(u)` is strictly monotonic on every interval `[partitions[i], partitions[i+1]]`.
    // Inspect EVERY endpoint and derivative critical point for exact / even-multiplicity tangent
    // roots (`|f(c)| / abs_sum <= 10^-20`) in addition to strict sign-change intervals (`M18`).
    let ctx = DirichletCtx {
        t_span,
        period_secs,
    };
    let precision = if depth == 0 {
        RootPrecision::CertifyBps
    } else {
        RootPrecision::ToleranceOnly
    };
    let mut roots = RootBuf::new();
    let mut prev_pt: Option<(i128, SignedU256)> = None;
    for pt in partitions {
        let (val, abs_sum) = evaluate_dirichlet_u(&norm, t_span, period_secs, pt)
            .ok_or(MwrOutcome::NumericOverflow)?;
        if is_approx_zero(val, abs_sum) {
            push_distinct_u_root(&mut roots, pt);
            prev_pt = Some((pt, SignedU256::ZERO));
        } else {
            if let Some((prev_u, prev_val)) = prev_pt
                && !prev_val.is_zero()
                && prev_val.is_negative() != val.is_negative()
            {
                let root_u = bisect_dirichlet_u_hinted(
                    &norm,
                    ctx,
                    (prev_u, prev_val),
                    (pt, val),
                    None,
                    precision,
                )
                .ok_or(MwrOutcome::NumericOverflow)?;
                push_distinct_u_root(&mut roots, root_u);
            }
            prev_pt = Some((pt, val));
        }
    }

    Ok(roots)
}

#[cfg(test)]
fn bisect_dirichlet_u(
    norm: &[(i128, SignedU256)],
    t_span: i128,
    period_secs: i128,
    lo_endpoint: (i128, SignedU256),
    hi_endpoint: (i128, SignedU256),
) -> Option<i128> {
    bisect_dirichlet_u_hinted(
        norm,
        DirichletCtx {
            t_span,
            period_secs,
        },
        lo_endpoint,
        hi_endpoint,
        None,
        RootPrecision::CertifyBps,
    )
}

fn bisect_dirichlet_u_hinted(
    norm: &[(i128, SignedU256)],
    ctx: DirichletCtx,
    lo_endpoint: (i128, SignedU256),
    hi_endpoint: (i128, SignedU256),
    initial_hint: Option<i128>,
    precision: RootPrecision,
) -> Option<i128> {
    // Stop once bracket width <= 10^12 (`10^-15` in `u`, i.e., `10^-9 bps` even at `r = 100`),
    // then refine further via `refine_bps_boundary` iff `CertifyBps` sees endpoints straddling a
    // half-basis-point rounding boundary.
    const U_BISECT_TOL: i128 = 1_000_000_000_000;
    let (mut lo, mut f_lo) = lo_endpoint;
    let (mut hi, mut f_hi) = hi_endpoint;
    let lo_neg = f_lo.is_negative();

    // Split across `u = 0` first so the entire bracket uses a single smooth objective (`NPV` for
    // `u >= 0` or `FV` for `u < 0`) during safeguarded Newton-Raphson steps.
    if lo < 0 && hi > 0 {
        let (val_zero, abs_zero) = evaluate_dirichlet_u(norm, ctx.t_span, ctx.period_secs, 0)?;
        if val_zero.is_zero()
            || (precision == RootPrecision::ToleranceOnly && is_approx_zero(val_zero, abs_zero))
        {
            return Some(0);
        }
        if val_zero.is_negative() == lo_neg {
            lo = 0;
            f_lo = val_zero;
        } else {
            hi = 0;
            f_hi = val_zero;
        }
    }

    let mut next_probe = match initial_hint {
        Some(h) if h > lo && h < hi => h,
        _ => lo.checked_add(hi.checked_sub(lo)?.checked_div(2)?)?,
    };
    let mut prev_probe_mag: Option<U256> = None;
    let mut stalled_steps: u8 = 0;
    let mut iter: u32 = 0;
    while hi.saturating_sub(lo) > U_BISECT_TOL && iter < 180 {
        let prev_width = hi.checked_sub(lo)?;
        let u = if next_probe > lo && next_probe < hi {
            next_probe
        } else {
            lo.checked_add(prev_width.checked_div(2)?)?
        };
        let (val, deriv, abs_sum) =
            evaluate_dirichlet_u_and_deriv(norm, ctx.t_span, ctx.period_secs, u)?;
        if val.is_zero() {
            return resolve_exact_zero(norm, ctx, lo, hi, u, precision);
        }
        let approx_zero = is_approx_zero(val, abs_sum);
        if approx_zero && precision == RootPrecision::ToleranceOnly {
            return Some(u);
        }
        if val.is_negative() == lo_neg {
            lo = u;
            f_lo = val;
        } else {
            hi = u;
            f_hi = val;
        }
        if approx_zero && precision == RootPrecision::CertifyBps {
            if u_scaled_to_bps(lo) == u_scaled_to_bps(hi) {
                return Some(u);
            }
            if let Some(certified) =
                certify_bps_candidate(norm, ctx, (lo, hi), u, val, newton_dir_hint(val, deriv))
            {
                return Some(certified);
            }
        }
        let new_width = hi.checked_sub(lo)?;
        if new_width <= U_BISECT_TOL {
            break;
        }

        let residual_shrinking = iter < 24
            && prev_probe_mag.is_some_and(|prev_mag| {
                val.magnitude()
                    .checked_mul(U256::from(4u64))
                    .is_some_and(|scaled| scaled <= prev_mag)
            });
        prev_probe_mag = Some(val.magnitude());
        if new_width.checked_mul(4) > prev_width.checked_mul(3) && !residual_shrinking {
            stalled_steps = stalled_steps.saturating_add(1);
        } else {
            stalled_steps = 0;
        }

        let mid = lo.checked_add(new_width.checked_div(2)?)?;
        next_probe = if stalled_steps >= 2 {
            stalled_steps = 0;
            mid
        } else if let Some(d) = deriv
            && let Some(cand) = safeguarded_newton_step(u, val, d, lo, hi)
        {
            cand
        } else {
            mid
        };
        iter = iter.saturating_add(1);
    }

    if precision == RootPrecision::CertifyBps
        && hi.saturating_sub(lo) > 1
        && u_scaled_to_bps(lo) != u_scaled_to_bps(hi)
    {
        return refine_bps_boundary(norm, ctx, (lo, f_lo), (hi, f_hi));
    }

    if f_lo.magnitude() <= f_hi.magnitude() {
        Some(lo)
    } else {
        Some(hi)
    }
}

/// Fast pure-integer Newton step magnitude `~val_mag * FP_SCALE / deriv_mag` accurate to `>= 30`
/// significant bits (~9.3 decimal digits per Newton iteration), using ONE 64-bit hardware `divq`
/// instead of a 512/256-bit `checked_mul_div_u256` division. Falls back to exact
/// `checked_mul_div_u256_val` when `deriv_mag < 2^31`.
#[inline]
fn fast_newton_step_mag(val_mag: U256, deriv_mag: U256) -> Option<i128> {
    if deriv_mag.is_zero() {
        return None;
    }
    if val_mag.is_zero() {
        return Some(0);
    }
    let d_bits = deriv_mag.bit_len();
    if d_bits < 31 {
        let exact =
            checked_mul_div_u256_val(val_mag, U256::from(FP_SCALE), deriv_mag, Rounding::Down)
                .ok()?;
        return i128::try_from(exact).ok();
    }
    let s_d = d_bits.saturating_sub(31);
    let d_top = u64::try_from(deriv_mag.wrapping_shr(s_d)).ok()?;
    let v_bits = val_mag.bit_len();
    let s_v = v_bits.saturating_sub(63);
    let v_top = u64::try_from(val_mag.wrapping_shr(s_v)).ok()?;
    // `v_top < 2^63` and `d_top >= 2^30`, so `q = v_top / d_top < 2^33` and
    // `q * FP_SCALE < 2^123 < u128::MAX` (never overflows `u128`).
    let q = v_top.checked_div(d_top)?;
    let raw = u128::from(q).checked_mul(FP_SCALE)?;
    let scaled = if s_v >= s_d {
        let sh = u32::try_from(s_v.saturating_sub(s_d)).ok()?;
        raw.checked_shl(sh)?
    } else {
        let sh = u32::try_from(s_d.saturating_sub(s_v)).ok()?;
        if sh >= 128 { 0 } else { raw.wrapping_shr(sh) }
    };
    i128::try_from(scaled).ok()
}

/// Computes a strictly bracketed fixed-point Newton candidate `u - f(u) / f'(u)` inside `(lo, hi)`.
fn safeguarded_newton_step(
    u: i128,
    val: SignedU256,
    deriv: SignedU256,
    lo: i128,
    hi: i128,
) -> Option<i128> {
    let step_mag = fast_newton_step_mag(val.magnitude(), deriv.magnitude())?;
    // `-f(u) / f'(u)` is negative when `f` and `f'` share the same sign.
    let cand = if val.is_negative() == deriv.is_negative() {
        u.checked_sub(step_mag)?
    } else {
        u.checked_add(step_mag)?
    };
    (cand > lo && cand < hi).then_some(cand)
}

/// Exact `v / d` and `v % d` for `u128` divided by a non-zero `u32` using pure 64-bit hardware
/// arithmetic (zero `__udivti3` calls, constant-reciprocal multiply for `SECS_PER_YEAR_U64`).
#[inline]
fn div_rem_u128_by_u32(v: u128, d: u32) -> Option<(u128, u128)> {
    if d == 0 {
        return None;
    }
    let d64 = u64::from(d);
    let (hi, lo) = split_u128(v);
    let w3 = hi.wrapping_shr(32);
    let w2 = hi & u64::from(u32::MAX);
    let w1 = lo.wrapping_shr(32);
    let w0 = lo & u64::from(u32::MAX);
    let step = |x: u64| -> Option<(u64, u64)> {
        let q = if d64 == SECS_PER_YEAR_U64 {
            x.checked_div(SECS_PER_YEAR_U64)?
        } else {
            x.checked_div(d64)?
        };
        let r = x.wrapping_sub(q.wrapping_mul(d64));
        Some((q, r))
    };
    let (q3, r3) = step(w3)?;
    let (q2, r2) = step(r3.wrapping_shl(32) | w2)?;
    let (q1, r1) = step(r2.wrapping_shl(32) | w1)?;
    let (q0, r0) = step(r1.wrapping_shl(32) | w0)?;
    let q_hi = q3.wrapping_shl(32) | q2;
    let q_lo = q1.wrapping_shl(32) | q0;
    Some((
        u128::from(q_hi).wrapping_shl(64) | u128::from(q_lo),
        u128::from(r0),
    ))
}

/// Fast exact `U256 / period` specializing `period <= u32::MAX` (all horizons up to 136 years) to
/// 8 pure 64-bit divisions with zero `U256::div_rem_by_ref` or `__udivti3` calls.
#[inline]
fn div_u256_by_u128_period(a: U256, period: u128) -> Option<U256> {
    if period == 0 {
        return None;
    }
    if let Ok(d32) = u32::try_from(period) {
        let d64 = u64::from(d32);
        let [a0, a1, a2, a3] = *a.as_limbs();
        let mut rem: u64 = 0;
        let mut out = [0u64; 4];
        for (dst, limb) in out.iter_mut().rev().zip([a3, a2, a1, a0]) {
            let hi_in = rem.wrapping_shl(32) | limb.wrapping_shr(32);
            let q_hi = if d64 == SECS_PER_YEAR_U64 {
                hi_in.checked_div(SECS_PER_YEAR_U64)?
            } else {
                hi_in.checked_div(d64)?
            };
            rem = hi_in.wrapping_sub(q_hi.wrapping_mul(d64));
            let lo_in = rem.wrapping_shl(32) | (limb & u64::from(u32::MAX));
            let q_lo = if d64 == SECS_PER_YEAR_U64 {
                lo_in.checked_div(SECS_PER_YEAR_U64)?
            } else {
                lo_in.checked_div(d64)?
            };
            rem = lo_in.wrapping_sub(q_lo.wrapping_mul(d64));
            *dst = q_hi.wrapping_shl(32) | q_lo;
        }
        return Some(U256::from_limbs(out));
    }
    a.checked_div(U256::from(period))
}

/// Pre-split `|u_scaled| = q_u * period + r_u` computed ONCE per Dirichlet evaluation so every
/// per-term `floor(dt * |u_scaled| / period)` runs in `u64` arithmetic instead of `u128` division.
#[derive(Clone, Copy)]
struct SplitRate {
    q_u: u128,
    r_u: u128,
    period: u128,
}

impl SplitRate {
    #[inline]
    fn new(u_scaled: i128, period_secs: i128) -> Option<Self> {
        let u_abs = u_scaled.unsigned_abs();
        let period = period_secs.unsigned_abs();
        let (q_u, r_u) = if let Ok(p32) = u32::try_from(period) {
            div_rem_u128_by_u32(u_abs, p32)?
        } else {
            (u_abs.checked_div(period)?, u_abs.checked_rem(period)?)
        };
        Some(Self { q_u, r_u, period })
    }

    /// Exact `floor(dt_abs * |u_scaled| / period)` with `u64` fast path (`SECS_PER_YEAR_U64`
    /// constant reciprocal multiply on `Annualized365Days`).
    #[inline]
    fn scale_dt_mag(self, dt_abs: u128) -> Option<i128> {
        let base = dt_abs.checked_mul(self.q_u)?;
        let extra = if let Some(prod) = dt_abs.checked_mul(self.r_u) {
            if let (Ok(prod64), Ok(p64)) = (u64::try_from(prod), u64::try_from(self.period)) {
                if p64 == SECS_PER_YEAR_U64 {
                    u128::from(prod64.checked_div(SECS_PER_YEAR_U64)?)
                } else {
                    u128::from(prod64.checked_div(p64)?)
                }
            } else {
                prod.checked_div(self.period)?
            }
        } else {
            hpm_kernel::checked_mul_div_u128(dt_abs, self.r_u, self.period, Rounding::Down).ok()?
        };
        i128::try_from(base.checked_add(extra)?).ok()
    }
}

/// Accumulates `term_mag * dt_abs` into either `deriv_pos` or `deriv_neg`, degrading `deriv_ok`
/// cleanly to `false` on 256-bit overflow without aborting the objective value evaluation.
#[inline]
fn accumulate_deriv_term(
    term_mag: U256,
    dt_abs: u128,
    add_to_pos: &mut U256,
    add_to_neg: &mut U256,
    target_sign: hpm_domain::Sign,
    deriv_ok: &mut bool,
) {
    if !*deriv_ok || dt_abs == 0 {
        return;
    }
    let Some(dm) = checked_mul_u256_by_u128_dt(term_mag, dt_abs) else {
        *deriv_ok = false;
        return;
    };
    let bucket = match target_sign {
        hpm_domain::Sign::Positive => add_to_pos,
        hpm_domain::Sign::Negative => add_to_neg,
    };
    if let Some(next) = bucket.checked_add(dm) {
        *bucket = next;
    } else {
        *deriv_ok = false;
    }
}

/// Evaluates `(f(u), Option<f'(u)>, abs_l1_sum)` in one single pass reusing the exact `fp_exp`
/// factors of [`evaluate_dirichlet_u`]:
/// - For `u >= 0`: `f(u) = sum_j c_j * exp(-(dt_j/P)*u)`, `f'(u) = -(1/P) * sum_j c_j * dt_j * exp(...)`
/// - For `u < 0`: `FV(u) = sum_j c_j * exp(((t_span-dt_j)/P)*u)`, `FV'(u) = (1/P) * sum_j c_j * (t_span-dt_j) * exp(...)`
///
/// Factors the common denominator `period_secs` out of the inner loop so each Newton iteration
/// performs ONE division by `period_secs` instead of `N` 512/256-bit `checked_mul_div_u256_val`
/// divisions. If any derivative term overflows `U256` while `f(u)` stays in range, degrades
/// `f'(u)` cleanly to `None` so callers fall back to bisection midpoint with exact domain parity.
fn evaluate_dirichlet_u_and_deriv(
    norm: &[(i128, SignedU256)],
    t_span: i128,
    period_secs: i128,
    u_scaled: i128,
) -> Option<(SignedU256, Option<SignedU256>, U256)> {
    if period_secs <= 0 {
        return None;
    }
    let period_u128 = period_secs.unsigned_abs();
    let rate = SplitRate::new(u_scaled, period_secs)?;
    let mut pos_sum = U256::ZERO;
    let mut neg_sum = U256::ZERO;
    let mut deriv_pos = U256::ZERO;
    let mut deriv_neg = U256::ZERO;
    let mut deriv_ok = true;

    if u_scaled >= 0 {
        for &(dt, amt) in norm {
            if amt.is_zero() {
                continue;
            }
            let factor = if u_scaled == 0 || dt == 0 {
                FP_SCALE
            } else {
                let exp_arg = rate.scale_dt_mag(dt.unsigned_abs())?.checked_neg()?;
                if exp_arg <= MIN_EXP_ARG {
                    // `norm` is sorted strictly ascending by `dt`, so all remaining terms also
                    // saturate `fp_exp` to 0.
                    break;
                }
                fp_exp(exp_arg)?
            };
            let term_mag = checked_mul_u256_by_u128(amt.magnitude(), factor)?;
            if amt.is_negative() {
                neg_sum = neg_sum.checked_add(term_mag)?;
            } else {
                pos_sum = pos_sum.checked_add(term_mag)?;
            }
            let deriv_sign = if amt.is_negative() {
                hpm_domain::Sign::Positive
            } else {
                hpm_domain::Sign::Negative
            };
            accumulate_deriv_term(
                term_mag,
                dt.unsigned_abs(),
                &mut deriv_pos,
                &mut deriv_neg,
                deriv_sign,
                &mut deriv_ok,
            );
        }
    } else {
        for &(dt, amt) in norm {
            if amt.is_zero() {
                continue;
            }
            let rem = t_span.checked_sub(dt)?;
            let factor = if rem == 0 {
                FP_SCALE
            } else {
                let exp_arg = rate.scale_dt_mag(rem.unsigned_abs())?.checked_neg()?;
                if exp_arg <= MIN_EXP_ARG {
                    continue;
                }
                fp_exp(exp_arg)?
            };
            let term_mag = checked_mul_u256_by_u128(amt.magnitude(), factor)?;
            if amt.is_negative() {
                neg_sum = neg_sum.checked_add(term_mag)?;
            } else {
                pos_sum = pos_sum.checked_add(term_mag)?;
            }
            accumulate_deriv_term(
                term_mag,
                rem.unsigned_abs(),
                &mut deriv_pos,
                &mut deriv_neg,
                amt.sign(),
                &mut deriv_ok,
            );
        }
    }

    let abs_sum = pos_sum.checked_add(neg_sum)?;
    let total = SignedU256::from_diff(pos_sum, neg_sum);
    let deriv_total = if deriv_ok {
        let deriv_num = SignedU256::from_diff(deriv_pos, deriv_neg);
        let q = div_u256_by_u128_period(deriv_num.magnitude(), period_u128)?;
        Some(if q.is_zero() {
            SignedU256::ZERO
        } else if deriv_num.is_negative() {
            SignedU256::negative(q)
        } else {
            SignedU256::positive(q)
        })
    } else {
        None
    };
    Some((total, deriv_total, abs_sum))
}

/// Evaluates a strictly sign-preserving 27-digit fixed-point Dirichlet objective directly in
/// `u = ln(1 + r)` (`FP_SCALE = 10^27`), returning `(signed_sum, abs_l1_sum)` in exact 256-bit
/// arithmetic:
/// - For `u >= 0`: `NPV(u) = sum_j CF_j * exp(-(dt_j / period) * u)`
/// - For `u < 0`: `FV(u) = exp((t_span / period) * u) * NPV(u) = sum_j CF_j * exp(((t_span - dt_j) / period) * u)`
///
/// In BOTH regimes every exponential argument is strictly `<= 0` so every factor lies in `[0, 1]`,
/// eliminating positive-exponent overflow completely even across multi-decade horizons!
fn evaluate_dirichlet_u(
    norm: &[(i128, SignedU256)],
    t_span: i128,
    period_secs: i128,
    u_scaled: i128,
) -> Option<(SignedU256, U256)> {
    if period_secs <= 0 {
        return None;
    }
    let mut pos_sum = U256::ZERO;
    let mut neg_sum = U256::ZERO;
    match u_scaled.cmp(&0) {
        core::cmp::Ordering::Equal => {
            for &(_, amt) in norm {
                if amt.is_zero() {
                    continue;
                }
                let term_mag = checked_mul_u256_by_u128(amt.magnitude(), FP_SCALE)?;
                if amt.is_negative() {
                    neg_sum = neg_sum.checked_add(term_mag)?;
                } else {
                    pos_sum = pos_sum.checked_add(term_mag)?;
                }
            }
        }
        core::cmp::Ordering::Greater => {
            let rate = SplitRate::new(u_scaled, period_secs)?;
            for &(dt, amt) in norm {
                if amt.is_zero() {
                    continue;
                }
                let factor = if dt == 0 {
                    FP_SCALE
                } else {
                    let exp_arg = rate.scale_dt_mag(dt.unsigned_abs())?.checked_neg()?;
                    if exp_arg <= MIN_EXP_ARG {
                        break;
                    }
                    fp_exp(exp_arg)?
                };
                let term_mag = checked_mul_u256_by_u128(amt.magnitude(), factor)?;
                if amt.is_negative() {
                    neg_sum = neg_sum.checked_add(term_mag)?;
                } else {
                    pos_sum = pos_sum.checked_add(term_mag)?;
                }
            }
        }
        core::cmp::Ordering::Less => {
            let rate = SplitRate::new(u_scaled, period_secs)?;
            for &(dt, amt) in norm {
                if amt.is_zero() {
                    continue;
                }
                let rem = t_span.checked_sub(dt)?;
                let factor = if rem == 0 {
                    FP_SCALE
                } else {
                    let exp_arg = rate.scale_dt_mag(rem.unsigned_abs())?.checked_neg()?;
                    if exp_arg <= MIN_EXP_ARG {
                        continue;
                    }
                    fp_exp(exp_arg)?
                };
                let term_mag = checked_mul_u256_by_u128(amt.magnitude(), factor)?;
                if amt.is_negative() {
                    neg_sum = neg_sum.checked_add(term_mag)?;
                } else {
                    pos_sum = pos_sum.checked_add(term_mag)?;
                }
            }
        }
    }
    let abs_sum = pos_sum.checked_add(neg_sum)?;
    Some((SignedU256::from_diff(pos_sum, neg_sum), abs_sum))
}

/// Deterministic checked 27-digit fixed-point natural logarithm `ln(x / FP_SCALE) * FP_SCALE` for
/// `x > 0` (zero floats, single-step power-of-two reduction, symmetric `[sqrt(1/2), sqrt(2)]` range).
#[cfg(test)]
fn fp_ln(x: u128) -> Option<i128> {
    if x == 0 {
        return None;
    }
    let mut k: i128 = 0;
    let m: u128 = if x >= SQRT2_SCALED {
        let mut shift: u32 = 0;
        let mut probe = x;
        while probe >= SQRT2_SCALED {
            probe = probe.checked_shr(1)?;
            shift = shift.checked_add(1)?;
        }
        k = i128::from(shift);
        let half = 1u128.checked_shl(shift.saturating_sub(1))?;
        x.checked_add(half)?.checked_shr(shift)?
    } else if x < INV_SQRT2_SCALED {
        let mut shift: u32 = 0;
        let mut probe = x;
        while probe < INV_SQRT2_SCALED {
            probe = probe.checked_shl(1)?;
            shift = shift.checked_add(1)?;
        }
        k = i128::from(shift).checked_neg()?;
        probe
    } else {
        x
    };

    // Now m in [sqrt(1/2), sqrt(2)], so |t| = |(m - 1) / (m + 1)| <= 0.17158.
    let t_neg = m < FP_SCALE;
    let num = m.abs_diff(FP_SCALE);
    let den = m.checked_add(FP_SCALE)?;
    let t_mag = hpm_kernel::checked_mul_div_u128(num, FP_SCALE, den, Rounding::Down).ok()?;
    let t2 = hpm_kernel::checked_mul_div_u128(t_mag, t_mag, FP_SCALE, Rounding::Down).ok()?;

    // Series: ln(m) = +-2 * (t + t^3/3 + t^5/5 + ... + t^35/35) — full 27-digit accuracy.
    let mut sum = t_mag;
    let mut term = t_mag;
    let mut n: u128 = 3;
    while n <= 35 {
        term = hpm_kernel::checked_mul_div_u128(term, t2, FP_SCALE, Rounding::Down).ok()?;
        let slice = term.checked_div(n)?;
        if slice == 0 {
            break;
        }
        sum = sum.checked_add(slice)?;
        n = n.checked_add(2)?;
    }
    let ln_m_mag = i128::try_from(sum.checked_mul(2)?).ok()?;
    let ln_m = if t_neg {
        ln_m_mag.checked_neg()?
    } else {
        ln_m_mag
    };
    let k_ln2 = k.checked_mul(LN2_SCALED)?;
    k_ln2.checked_add(ln_m)
}

/// Splits a `u128` into `(hi_u64, lo_u64)` without `as` casts.
#[inline]
fn split_u128(v: u128) -> (u64, u64) {
    let hi = u64::try_from(v.wrapping_shr(64)).unwrap_or(0);
    let lo = u64::try_from(v & u128::from(u64::MAX)).unwrap_or(0);
    (hi, lo)
}

/// Exact widening product `a * b -> (hi, lo)` over `u128` with zero `as` casts.
#[inline]
fn mul_u128_wide_exact(a: u128, b: u128) -> (u128, u128) {
    let (a_hi, a_lo) = split_u128(a);
    let (b_hi, b_lo) = split_u128(b);
    let low_prod = u128::from(a_lo).wrapping_mul(u128::from(b_lo));
    let cross_a = u128::from(a_lo).wrapping_mul(u128::from(b_hi));
    let cross_b = u128::from(a_hi).wrapping_mul(u128::from(b_lo));
    let high_prod = u128::from(a_hi).wrapping_mul(u128::from(b_hi));

    let (low_hi, low_lo) = split_u128(low_prod);
    let (first_cross_hi, first_cross_lo) = split_u128(cross_a);
    let (second_cross_hi, second_cross_lo) = split_u128(cross_b);

    let mid = u128::from(low_hi)
        .wrapping_add(u128::from(first_cross_lo))
        .wrapping_add(u128::from(second_cross_lo));
    let (mid_carry, mid_lo) = split_u128(mid);

    let lo = u128::from(low_lo) | u128::from(mid_lo).wrapping_shl(64);
    let hi = high_prod
        .wrapping_add(u128::from(first_cross_hi))
        .wrapping_add(u128::from(second_cross_hi))
        .wrapping_add(u128::from(mid_carry));
    (hi, lo)
}

/// Division-free `Q96` fixed-point multiplication `floor(a * b / 2^96)`.
#[inline]
fn mul_q96(a: u128, b: u128) -> u128 {
    let (hi, lo) = mul_u128_wide_exact(a, b);
    hi.wrapping_shl(32) | lo.wrapping_shr(96)
}

/// Fast exact `U256 * u128 -> Option<U256>` with a 2-limb fast path for normalized `<= 128`-bit
/// magnitudes.
#[inline]
fn checked_mul_u256_by_u128(a: U256, b: u128) -> Option<U256> {
    let [a0, a1, a2, a3] = *a.as_limbs();
    if (a2 | a3) == 0 {
        let a128 = u128::from(a0) | u128::from(a1).wrapping_shl(64);
        let (hi, lo) = mul_u128_wide_exact(a128, b);
        let (lo_hi, lo_lo) = split_u128(lo);
        let (hi_hi, hi_lo) = split_u128(hi);
        Some(U256::from_limbs([lo_lo, lo_hi, hi_lo, hi_hi]))
    } else {
        a.checked_mul(U256::from(b))
    }
}

/// Fast exact `U256 * u128` specialized for `u64` timestamp deltas (`4` widening `u64` multiplies).
#[inline]
fn checked_mul_u256_by_u128_dt(a: U256, dt: u128) -> Option<U256> {
    if let Ok(b) = u64::try_from(dt) {
        let [a0, a1, a2, a3] = *a.as_limbs();
        let b128 = u128::from(b);
        let p0 = u128::from(a0).wrapping_mul(b128);
        let (c0, r0) = split_u128(p0);
        let p1 = u128::from(a1)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(c0));
        let (c1, r1) = split_u128(p1);
        let p2 = u128::from(a2)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(c1));
        let (c2, r2) = split_u128(p2);
        let p3 = u128::from(a3)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(c2));
        let (c3, r3) = split_u128(p3);
        if c3 != 0 {
            return None;
        }
        Some(U256::from_limbs([r0, r1, r2, r3]))
    } else {
        a.checked_mul(U256::from(dt))
    }
}

/// Deterministic checked 27-digit fixed-point exponential `exp(y / FP_SCALE) * FP_SCALE` using
/// division-free `Q96` binary fixed-point arithmetic + 64-entry `2^(idx / 64)` L1 table +
/// degree-10 Horner polynomial (`<= 1 ULP` error for all `y <= 0`, zero floats, zero integer
/// divisions).
///
/// Saturates cleanly to `0` for strongly negative exponents (`y <= -65 * FP_SCALE`).
fn fp_exp(y: i128) -> Option<u128> {
    let min_y = FP_SCALE_I128.checked_mul(-65)?;
    if y <= min_y {
        return Some(0);
    }
    let max_y = FP_SCALE_I128.checked_mul(20)?;
    let clamped_y = y.min(max_y);

    // Nearest-integer range reduction modulo `LN2 / 64` with zero integer divisions:
    // `m = round(clamped_y * 64 / LN2_SCALED)`, `clamped_y = (m / 64) * LN2 + r`,
    // `|r| <= LN2 / 128 (~0.005415)`.
    let cy_abs = clamped_y.unsigned_abs();
    let (mut m_abs, m_lo) = mul_u128_wide_exact(cy_abs, INV_LN2_DIV64_Q128);
    if m_lo >= HALF_U128 {
        m_abs = m_abs.wrapping_add(1);
    }
    let m_i128 = i128::try_from(m_abs).ok()?;
    let m = if clamped_y < 0 {
        m_i128.checked_neg()?
    } else {
        m_i128
    };
    let prod = m.checked_mul(LN2_SCALED)?;
    let step = if prod >= 0 {
        prod.checked_add(32)?.wrapping_shr(6)
    } else {
        prod.checked_neg()?
            .checked_add(32)?
            .wrapping_shr(6)
            .checked_neg()?
    };
    let r = clamped_y.checked_sub(step)?;

    let k = m.div_euclid(64);
    let idx = usize::try_from(m.rem_euclid(64)).ok()?;
    let &table_val = EXP2_FRAC_Q96.get(idx)?;

    // Convert `|r|` from `10^27` to `Q96` (`2^96`) via single widening multiply + shift.
    let r_neg = r < 0;
    let r_q96 = mul_q96(r.unsigned_abs(), DEC_TO_Q96_MUL);

    // Degree-10 Horner evaluation of `exp(±r)` in `Q96`: every alternating intermediate stays
    // strictly positive because `|r| <= 0.00542 < 1`.
    let mut acc = INV_FACT_Q96_10;
    if r_neg {
        for &inv_fact in &INV_FACT_Q96_DESC {
            acc = inv_fact.wrapping_sub(mul_q96(acc, r_q96));
        }
        acc = Q96_ONE.wrapping_sub(mul_q96(acc, r_q96));
    } else {
        for &inv_fact in &INV_FACT_Q96_DESC {
            acc = inv_fact.wrapping_add(mul_q96(acc, r_q96));
        }
        acc = Q96_ONE.wrapping_add(mul_q96(acc, r_q96));
    }

    // Recombine `2^(idx/64) * exp(r)` in `Q96`, convert back to `10^27` with half-up rounding,
    // and scale by `2^k`.
    let exp_q96 = mul_q96(table_val, acc);
    let (mut s_hi, s_lo) = mul_u128_wide_exact(exp_q96, FP_SCALE);
    let (rounded_lo, carry) = s_lo.overflowing_add(Q96_HALF);
    if carry {
        s_hi = s_hi.wrapping_add(1);
    }
    let sum_u128 = s_hi.wrapping_shl(32) | rounded_lo.wrapping_shr(96);

    if k >= 0 {
        let shift = u32::try_from(k).ok()?;
        sum_u128.checked_shl(shift)
    } else {
        let neg_k = u32::try_from(k.checked_neg()?).ok()?;
        if neg_k >= 128 {
            Some(0)
        } else {
            let half = 1u128.checked_shl(neg_k.saturating_sub(1))?;
            sum_u128.checked_add(half)?.checked_shr(neg_k)
        }
    }
}

/// Exact signed fixed-point `(a * b) / d` using a fast `u128` path and exact 256-bit fallback via
/// `hpm_kernel::checked_mul_div_u128` so intermediate products NEVER overflow `i128`.
#[inline]
fn fp_mul_div(a: i128, b: i128, d: i128) -> Option<i128> {
    if d == 0 {
        return None;
    }
    let negative = (a < 0) ^ (b < 0) ^ (d < 0);
    let a_abs = a.unsigned_abs();
    let b_abs = b.unsigned_abs();
    let d_abs = d.unsigned_abs();
    let unsigned_quot = if let Some(prod) = a_abs.checked_mul(b_abs) {
        if let (Ok(prod64), Ok(d64)) = (u64::try_from(prod), u64::try_from(d_abs)) {
            u128::from(prod64.checked_div(d64)?)
        } else {
            prod.checked_div(d_abs)?
        }
    } else {
        hpm_kernel::checked_mul_div_u128(a_abs, b_abs, d_abs, Rounding::Down).ok()?
    };
    let signed_quot = i128::try_from(unsigned_quot).ok()?;
    if negative {
        signed_quot.checked_neg()
    } else {
        Some(signed_quot)
    }
}

fn wealth_index_to_return_bps(wealth: U256) -> Result<i64, AccountingError> {
    let scale = U256::from(TWR_SCALE);
    let bps_scale = U256::from(BPS_DENOMINATOR);
    if wealth >= scale {
        let gain = wealth
            .checked_sub(scale)
            .ok_or(KernelMathError::Underflow)?;
        let bps = checked_mul_div_u256_val(gain, bps_scale, scale, Rounding::Down)?;
        i64::try_from(bps).map_err(|_| AccountingError::Math(KernelMathError::Overflow))
    } else {
        let loss = scale
            .checked_sub(wealth)
            .ok_or(KernelMathError::Underflow)?;
        let bps = checked_mul_div_u256_val(loss, bps_scale, scale, Rounding::Up)?;
        let bps_i64 =
            i64::try_from(bps).map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
        bps_i64
            .checked_neg()
            .ok_or(AccountingError::Math(KernelMathError::Overflow))
    }
}

/// Renders a [`HistoricalAnalyticsExport`] into deterministic RFC 4180 CSV (`CRLF` line endings,
/// exact column schema from `SPEC-04 §4.4`, RFC 4180 quoting) with zero per-row heap allocations.
#[must_use]
pub fn export_historical_csv(export: &HistoricalAnalyticsExport) -> String {
    let mut out = String::with_capacity(
        HISTORICAL_CSV_HEADER
            .len()
            .saturating_add(2)
            .saturating_add(export.series.len().saturating_mul(300)),
    );
    out.push_str(HISTORICAL_CSV_HEADER);
    out.push_str("\r\n");

    let mut base_currency_str = String::with_capacity(64);
    let _ = write!(&mut base_currency_str, "{}", export.base_currency);

    for row in &export.series {
        // 1. timestamp_utc (ISO-8601 UTC — guaranteed RFC 4180 safe)
        write_unix_secs_utc(&mut out, row.timestamp_unix_secs);
        // 2. chain_id
        out.push(',');
        write_u64_into(&mut out, row.chain.chain_id().0);
        // 3. block_number
        out.push(',');
        write_u64_into(&mut out, row.block_number);
        // 4. block_hash (`0x` + 64 lowercase hex digits — guaranteed RFC 4180 safe)
        out.push(',');
        write_b256_lower_hex(&mut out, row.block_hash);
        // 5. position_id
        out.push(',');
        if let Some(ref pid) = row.position_id {
            write_rfc4180_field(&mut out, pid.as_str());
        }
        // 6. protocol
        out.push(',');
        if let Some(ref proto) = row.protocol {
            write_rfc4180_field(&mut out, proto.as_str());
        }
        // 7. layer_depth
        out.push(',');
        if let Some(depth) = row.layer_depth {
            write_u64_into(&mut out, u64::from(depth));
        }
        // 8. base_currency (`<chain_id>:native` or `<chain_id>:<EIP-55>` — guaranteed RFC 4180 safe)
        out.push(',');
        out.push_str(&base_currency_str);
        // 9. onchain_mark_base
        out.push(',');
        if let Some(ref mark) = row.onchain_mark_base_raw {
            write_rfc4180_field(&mut out, mark.as_str());
        }
        // 10. swap_realizable_base
        out.push(',');
        if let Some(ref real) = row.swap_realizable_base_raw {
            write_rfc4180_field(&mut out, real.as_str());
        }
        // 11. spread_bps
        out.push(',');
        if let Some(bps) = row.inefficiency_gap_bps {
            write_u64_into(&mut out, u64::from(bps));
        }
        // 12–20. raw signed numeric attribution / PnL columns
        out.push(',');
        write_rfc4180_field(&mut out, row.external_cashflow_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.principal_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.native_yield_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.swap_fees_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.incentives_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.protocol_fees_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.gas_fees_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.realized_pnl_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.unrealized_pnl_base_raw.as_str());
        // 21. twr_bps
        out.push(',');
        if let Some(twr) = row.cumulative_twr_bps {
            write_i64_into(&mut out, twr);
        }
        // 22. mwr_bps
        out.push(',');
        if let Some(mwr) = row.cumulative_mwr_bps {
            write_i64_into(&mut out, mwr);
        }
        // 23. completeness (closed ASCII slug — guaranteed RFC 4180 safe)
        out.push(',');
        out.push_str(completeness_slug(row.completeness));
        out.push_str("\r\n");
    }

    out
}

/// Renders a [`HistoricalAnalyticsExport`] into canonical deterministic pretty-printed JSON.
///
/// Matches `serde_json::to_string_pretty` byte-for-byte via single-buffer direct streaming with
/// zero per-row heap allocations.
///
/// # Errors
///
/// Returns [`AccountingError::Serialization`] if header metadata serialization fails.
pub fn export_historical_json(
    export: &HistoricalAnalyticsExport,
) -> Result<String, AccountingError> {
    const HEADER_CAPACITY: usize = 512;
    const ROW_CAPACITY_ESTIMATE: usize = 928;

    let cap =
        HEADER_CAPACITY.saturating_add(export.series.len().saturating_mul(ROW_CAPACITY_ESTIMATE));
    let mut out = String::with_capacity(cap);

    out.push_str("{\n  \"schema_version\": ");
    write_json_str(&mut out, &export.schema_version);
    out.push_str(",\n  \"address\": \"");
    let mut addr_buf = alloy_primitives::hex::Buffer::<20, true>::new();
    out.push_str(addr_buf.format(&export.address.0));
    out.push_str("\",\n  \"base_currency\": \"");
    let _ = write!(&mut out, "{}", export.base_currency);
    out.push_str("\",\n  \"cost_basis_method\": \"");
    out.push_str(cost_basis_slug(export.cost_basis_method));
    out.push_str("\",\n  \"from_unix_secs\": ");
    write_u64_into(&mut out, export.from_unix_secs);
    out.push_str(",\n  \"to_unix_secs\": ");
    write_u64_into(&mut out, export.to_unix_secs);

    let s = &export.summary;
    out.push_str(",\n  \"summary\": {\n    \"start_nav_base_raw\": ");
    write_json_opt_str(&mut out, s.start_nav_base_raw.as_deref());
    out.push_str(",\n    \"end_nav_base_raw\": ");
    write_json_opt_str(&mut out, s.end_nav_base_raw.as_deref());
    out.push_str(",\n    \"net_external_cashflow_base_raw\": ");
    write_json_str(&mut out, &s.net_external_cashflow_base_raw);
    out.push_str(",\n    \"total_pnl_base_raw\": ");
    write_json_opt_str(&mut out, s.total_pnl_base_raw.as_deref());
    out.push_str(",\n    \"cumulative_twr_bps\": ");
    write_json_opt_i64(&mut out, s.cumulative_twr_bps);
    out.push_str(",\n    \"cumulative_mwr_bps\": ");
    write_json_opt_i64(&mut out, s.cumulative_mwr_bps);
    out.push_str(",\n    \"max_drawdown_bps\": ");
    write_u64_into(&mut out, u64::from(s.max_drawdown_bps));
    out.push_str("\n  },\n  \"series\": ");

    if export.series.is_empty() {
        out.push_str("[]\n}");
        return Ok(out);
    }

    out.push_str("[\n");
    for (idx, row) in export.series.iter().enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        }
        write_historical_row_json(&mut out, row);
    }
    out.push_str("\n  ]\n}");
    Ok(out)
}

#[inline]
fn write_historical_row_json(out: &mut String, row: &HistoricalCheckpointRow) {
    out.push_str("    {\n      \"timestamp_unix_secs\": ");
    write_u64_into(out, row.timestamp_unix_secs);
    out.push_str(",\n      \"chain\": \"");
    out.push_str(chain_json_slug(row.chain));
    out.push_str("\",\n      \"block_number\": ");
    write_u64_into(out, row.block_number);
    out.push_str(",\n      \"block_hash\": \"");
    write_b256_lower_hex(out, row.block_hash);
    out.push_str("\",\n      \"position_id\": ");
    write_json_opt_str(out, row.position_id.as_ref().map(PositionId::as_str));
    out.push_str(",\n      \"protocol\": ");
    write_json_opt_str(out, row.protocol.as_deref());
    out.push_str(",\n      \"layer_depth\": ");
    write_json_opt_u64(out, row.layer_depth.map(u64::from));
    out.push_str(",\n      \"onchain_mark_base_raw\": ");
    write_json_opt_str(out, row.onchain_mark_base_raw.as_deref());
    out.push_str(",\n      \"swap_realizable_base_raw\": ");
    write_json_opt_str(out, row.swap_realizable_base_raw.as_deref());
    out.push_str(",\n      \"inefficiency_gap_bps\": ");
    write_json_opt_u64(out, row.inefficiency_gap_bps.map(u64::from));
    out.push_str(",\n      \"external_cashflow_base_raw\": ");
    write_json_str(out, &row.external_cashflow_base_raw);
    out.push_str(",\n      \"principal_base_raw\": ");
    write_json_str(out, &row.principal_base_raw);
    out.push_str(",\n      \"native_yield_base_raw\": ");
    write_json_str(out, &row.native_yield_base_raw);
    out.push_str(",\n      \"swap_fees_base_raw\": ");
    write_json_str(out, &row.swap_fees_base_raw);
    out.push_str(",\n      \"incentives_base_raw\": ");
    write_json_str(out, &row.incentives_base_raw);
    out.push_str(",\n      \"protocol_fees_base_raw\": ");
    write_json_str(out, &row.protocol_fees_base_raw);
    out.push_str(",\n      \"gas_fees_base_raw\": ");
    write_json_str(out, &row.gas_fees_base_raw);
    out.push_str(",\n      \"realized_pnl_base_raw\": ");
    write_json_str(out, &row.realized_pnl_base_raw);
    out.push_str(",\n      \"unrealized_pnl_base_raw\": ");
    write_json_str(out, &row.unrealized_pnl_base_raw);
    out.push_str(",\n      \"cumulative_twr_bps\": ");
    write_json_opt_i64(out, row.cumulative_twr_bps);
    out.push_str(",\n      \"cumulative_mwr_bps\": ");
    write_json_opt_i64(out, row.cumulative_mwr_bps);
    out.push_str(",\n      \"completeness\": \"");
    out.push_str(completeness_slug(row.completeness));
    out.push_str("\"\n    }");
}

#[inline]
fn write_json_str(out: &mut String, s: &str) {
    const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";
    out.push('"');
    let bytes = s.as_bytes();
    let needs_escape = bytes.iter().any(|&b| b < 0x20 || b == b'"' || b == b'\\');
    if !needs_escape {
        out.push_str(s);
        out.push('"');
        return;
    }
    let mut chunk_start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        let esc = match b {
            0x08 => Some("\\b"),
            0x09 => Some("\\t"),
            0x0A => Some("\\n"),
            0x0C => Some("\\f"),
            0x0D => Some("\\r"),
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x00..=0x1F => None,
            _ => continue,
        };
        if idx > chunk_start
            && let Some(clean) = s.get(chunk_start..idx)
        {
            out.push_str(clean);
        }
        if let Some(seq) = esc {
            out.push_str(seq);
        } else {
            let hi = HEX_LOWER
                .get(usize::from(b.wrapping_shr(4) & 0x0f))
                .copied()
                .unwrap_or(b'0');
            let lo = HEX_LOWER
                .get(usize::from(b & 0x0f))
                .copied()
                .unwrap_or(b'0');
            let seq = [b'\\', b'u', b'0', b'0', hi, lo];
            if let Ok(text) = core::str::from_utf8(&seq) {
                out.push_str(text);
            }
        }
        chunk_start = idx.saturating_add(1);
    }
    if chunk_start < s.len()
        && let Some(tail) = s.get(chunk_start..)
    {
        out.push_str(tail);
    }
    out.push('"');
}

#[inline]
fn write_json_opt_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => write_json_str(out, s),
        None => out.push_str("null"),
    }
}

#[inline]
fn write_json_opt_u64(out: &mut String, val: Option<u64>) {
    match val {
        Some(v) => write_u64_into(out, v),
        None => out.push_str("null"),
    }
}

#[inline]
fn write_json_opt_i64(out: &mut String, val: Option<i64>) {
    match val {
        Some(v) => write_i64_into(out, v),
        None => out.push_str("null"),
    }
}

const fn chain_json_slug(c: Chain) -> &'static str {
    match c {
        Chain::EthereumMainnet => "mainnet",
        Chain::Base => "base",
        Chain::Optimism => "optimism",
        Chain::ArbitrumOne => "arbitrum",
    }
}

const fn cost_basis_slug(m: CostBasisMethod) -> &'static str {
    match m {
        CostBasisMethod::Fifo => "fifo",
        CostBasisMethod::WeightedAverage => "weighted_average",
        CostBasisMethod::SpecificId => "specific_id",
    }
}

const CSV_DEC_LUT: [u8; 200] = *b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
fn write_u64_into(out: &mut String, mut val: u64) {
    let mut buf = [0u8; 20];
    let mut pos: usize = 20;
    while val >= 100 {
        let rem = usize::try_from(val.checked_rem(100).unwrap_or(0)).unwrap_or(0);
        val = val.checked_div(100).unwrap_or(0);
        let lut_idx = rem.saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            CSV_DEC_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    }
    if val >= 10 {
        let lut_idx = usize::try_from(val).unwrap_or(0).saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            CSV_DEC_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    } else {
        let d = u8::try_from(val).unwrap_or(0);
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(d);
        }
    }
    if let Some(bytes) = buf.get(pos..)
        && let Ok(s) = core::str::from_utf8(bytes)
    {
        out.push_str(s);
    }
}

#[inline]
fn write_i64_into(out: &mut String, val: i64) {
    if val < 0 {
        out.push('-');
    }
    write_u64_into(out, val.unsigned_abs());
}

#[inline]
fn write_b256_lower_hex(out: &mut String, hash: B256) {
    let mut hex_buf = alloy_primitives::hex::Buffer::<32, true>::new();
    out.push_str(hex_buf.format(&hash.0));
}

#[inline]
fn write_rfc4180_field(out: &mut String, field: &str) {
    let needs_quotes = field
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b',' | b'"' | b'\n' | b'\r'));
    if !needs_quotes {
        out.push_str(field);
        return;
    }
    out.push('"');
    for ch in field.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

const fn completeness_slug(c: ValuationCompleteness) -> &'static str {
    match c {
        ValuationCompleteness::Complete => "complete",
        ValuationCompleteness::Partial => "partial",
        ValuationCompleteness::Unavailable => "unavailable",
    }
}

/// Appends ISO-8601 UTC `YYYY-MM-DDTHH:MM:SSZ` for `unix_secs` directly into `out` without
/// intermediate allocations using Howard Hinnant's exact checked civil-from-days integer algorithm.
fn write_unix_secs_utc(out: &mut String, unix_secs: u64) {
    const SECS_PER_DAY: u64 = 86_400;
    let days = i64::try_from(unix_secs.checked_div(SECS_PER_DAY).unwrap_or(0)).unwrap_or(0);
    let secs_of_day = unix_secs.checked_rem(SECS_PER_DAY).unwrap_or(0);
    let hour = secs_of_day.checked_div(3_600).unwrap_or(0);
    let rem_hour = secs_of_day.checked_rem(3_600).unwrap_or(0);
    let minute = rem_hour.checked_div(60).unwrap_or(0);
    let second = rem_hour.checked_rem(60).unwrap_or(0);

    // Howard Hinnant's civil_from_days:
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = doe
        .saturating_sub(doe.checked_div(1_460).unwrap_or(0))
        .saturating_add(doe.checked_div(36_524).unwrap_or(0))
        .saturating_sub(doe.checked_div(146_096).unwrap_or(0))
        .checked_div(365)
        .unwrap_or(0); // [0, 399]
    let mut y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe.checked_div(4).unwrap_or(0))
            .saturating_sub(yoe.checked_div(100).unwrap_or(0)),
    );
    let mp = doy
        .saturating_mul(5)
        .saturating_add(2)
        .checked_div(153)
        .unwrap_or(0);
    let d = doy
        .saturating_sub(
            mp.saturating_mul(153)
                .saturating_add(2)
                .checked_div(5)
                .unwrap_or(0),
        )
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    if m <= 2 {
        y = y.saturating_add(1);
    }

    if let (Ok(y_u16), Ok(m_u8), Ok(d_u8), Ok(h_u8), Ok(min_u8), Ok(sec_u8)) = (
        u16::try_from(y),
        u8::try_from(m),
        u8::try_from(d),
        u8::try_from(hour),
        u8::try_from(minute),
        u8::try_from(second),
    ) && y_u16 <= 9_999
    {
        let tens = |v: u8| b'0'.saturating_add(v.checked_div(10).unwrap_or(0));
        let ones = |v: u8| b'0'.saturating_add(v.checked_rem(10).unwrap_or(0));
        let y_hi = u8::try_from(y_u16.checked_div(100).unwrap_or(0)).unwrap_or(0);
        let y_lo = u8::try_from(y_u16.checked_rem(100).unwrap_or(0)).unwrap_or(0);
        let buf: [u8; 20] = [
            tens(y_hi),
            ones(y_hi),
            tens(y_lo),
            ones(y_lo),
            b'-',
            tens(m_u8),
            ones(m_u8),
            b'-',
            tens(d_u8),
            ones(d_u8),
            b'T',
            tens(h_u8),
            ones(h_u8),
            b':',
            tens(min_u8),
            ones(min_u8),
            b':',
            tens(sec_u8),
            ones(sec_u8),
            b'Z',
        ];
        if let Ok(s) = core::str::from_utf8(&buf) {
            out.push_str(s);
            return;
        }
    }

    let _ = write!(
        out,
        "{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    );
}

/// Converts Unix seconds since `1970-01-01T00:00:00Z` into ISO-8601 UTC `YYYY-MM-DDTHH:MM:SSZ`
/// using Howard Hinnant's exact checked civil-from-days integer algorithm.
#[must_use]
pub fn format_unix_secs_utc(unix_secs: u64) -> String {
    let mut buf = String::with_capacity(20);
    write_unix_secs_utc(&mut buf, unix_secs);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_net_flows_match_map_across_cancellations_and_late_revisions() {
        let flow = |timestamp_unix_secs, amount_base| WideTimedCashFlow {
            timestamp_unix_secs,
            amount_base: SignedU256::from_i128(amount_base),
        };
        let check = |flows: &[WideTimedCashFlow]| {
            let unpack = |(start, end, terms): (u64, u64, Vec<DirichletTerm>)| {
                let raw: Vec<_> = terms.into_iter().map(|t| (t.dt, t.coeff)).collect();
                (start, end, raw)
            };
            assert_eq!(
                merge_and_sort_dirichlet_terms(flows).map(unpack),
                merge_unordered_dirichlet_terms(flows).map(unpack),
                "net flows for {flows:?}"
            );
        };
        check(&[]);
        check(&[flow(0, 0)]);
        check(&[flow(0, 2), flow(1, -2), flow(1, 2), flow(2, -4)]);
        check(&[
            flow(0, 2),
            flow(0, -2),
            flow(1, -17),
            flow(2, 9),
            flow(0, 8),
        ]);
        check(&[flow(2, 1), flow(1, 0), flow(2, -1), flow(3, 4)]);
        check(&[flow(0, -1), flow(u64::MAX, 2), flow(u64::MAX, -2)]);
        let max = WideTimedCashFlow {
            timestamp_unix_secs: 1,
            amount_base: SignedU256::positive(U256::MAX),
        };
        check(&[max, flow(1, 1), flow(1, -1), flow(2, -100)]);
        check(&[max, flow(1, -1), flow(1, 1), flow(2, -100)]);
        for n in 16..=22 {
            let mut flows: Vec<_> = (0..n)
                .map(|ts| flow(ts, if ts % 2 == 0 { -1 } else { 1 }))
                .collect();
            check(&flows);
            for ts in (0..n).rev() {
                flows.push(flow(ts, if ts % 2 == 0 { 1 } else { -1 }));
                check(&flows);
            }
        }
    }

    #[test]
    fn mixed_window_preserves_gains_losses_and_derivative_overflow() {
        let window = |reserve: i128, change: i128| {
            [-reserve, -10, 10, -10, reserve + 10 + change]
                .into_iter()
                .zip(0u64..)
                .map(|(amount, day)| WideTimedCashFlow {
                    timestamp_unix_secs: day * 86_400,
                    amount_base: SignedU256::from_i128(amount),
                })
                .collect::<Vec<_>>()
        };
        for (gain, bps) in [(0, 0), (10_000, 100), (-10_000, -100)] {
            let flows = window(1_000_000, gain);
            let (_, end, terms) = merge_and_sort_dirichlet_terms(&flows).expect("ordered flows");
            assert!(dominant_window_totals(&terms, i128::from(end), 3).is_some());
            assert_eq!(
                compute_mwr_outcome_wide(&flows, MwrHorizon::CumulativeWindow),
                MwrOutcome::Solved(bps)
            );
        }

        // Net cash is exactly zero and every original term fits 120 bits.
        // The derivative scales the closing coefficient by 3. Its common
        // right shift would erase a one-unit term, so the solve must fail.
        let reserve = 1i128 << 119;
        let flows = [-reserve, -1, 1, -1, reserve + 1]
            .into_iter()
            .zip(0u64..)
            .map(|(amount, timestamp_unix_secs)| WideTimedCashFlow {
                timestamp_unix_secs,
                amount_base: SignedU256::from_i128(amount),
            })
            .collect::<Vec<_>>();
        assert_eq!(
            compute_mwr_outcome_wide(&flows, MwrHorizon::CumulativeWindow),
            MwrOutcome::NumericOverflow
        );
    }

    #[test]
    fn rolle_derivative_removes_exactly_one_sign_change() {
        // All initial run lengths, either first sign, and uneven gaps with a common factor.
        for mask in 0u8..=u8::MAX {
            let terms: Vec<_> = (0..u8::BITS)
                .map(|i| DirichletTerm {
                    dt: 60 * i128::from(i).pow(2),
                    coeff: SignedU256::from_i128(if mask & (1 << i) == 0 { -3 } else { 5 }),
                })
                .collect();
            let changes = count_sign_changes(&terms);
            if changes > 0 {
                let deriv = differentiate_dirichlet(&terms).expect("small exact products");
                assert_eq!(deriv.len() + 1, terms.len());
                assert_eq!(count_sign_changes(&deriv) + 1, changes, "mask {mask:08b}");
            }
        }
    }

    #[test]
    fn precomputed_mwr_u_bounds_match_fp_ln() {
        let computed = compute_mwr_u_bounds_via_fp_ln().expect("fp_ln bounds");
        assert_eq!(
            compute_mwr_u_bounds(),
            computed,
            "precomputed MWR_U_MIN / MWR_U_MAX must match fp_ln bit-for-bit"
        );
    }

    #[test]
    fn streaming_b256_hex_matches_display() {
        let samples = [
            B256::ZERO,
            B256::repeat_byte(0xAA),
            B256::repeat_byte(0x0f),
            B256::from_slice(&[
                0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76,
                0x54, 0x32, 0x10, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
                0xbb, 0xcc, 0xdd, 0xee,
            ]),
        ];
        for sample in samples {
            let mut streamed = String::new();
            write_b256_lower_hex(&mut streamed, sample);
            assert_eq!(
                streamed,
                sample.to_string(),
                "streaming B256 hex must match Display"
            );
        }
    }

    #[test]
    fn streaming_integers_match_display() {
        for v in [0u64, 1, 9, 10, 99, 100, 8453, 42_161, u64::MAX] {
            let mut s = String::new();
            write_u64_into(&mut s, v);
            assert_eq!(s, v.to_string(), "write_u64_into parity");
        }
        for v in [i64::MIN, -10_000, -1, 0, 1, 10_000, i64::MAX] {
            let mut s = String::new();
            write_i64_into(&mut s, v);
            assert_eq!(s, v.to_string(), "write_i64_into parity");
        }
    }

    #[test]
    fn fp_exp_halving_squaring_matches_domain_identities() {
        // exp(0) == 1.0, exp(ln(2)) == 2.0, exp(-ln(2)) == 0.5, exp(u) * exp(-u) == 1.0
        assert_eq!(fp_exp(0), Some(FP_SCALE));
        let e_ln2 = fp_exp(LN2_SCALED).expect("exp(ln2)");
        assert!(e_ln2.abs_diff(FP_SCALE.saturating_mul(2)) <= 100);
        let e_neg_ln2 = fp_exp(-LN2_SCALED).expect("exp(-ln2)");
        assert!(e_neg_ln2.abs_diff(FP_SCALE / 2) <= 100);
        for &u in &[
            MWR_U_MIN,
            -5_000_000_000_000_000_000_000_000_000i128,
            -346_573_590_279_972_654_708_616_060i128,
            -123_456_789_012_345_678_901_234_567i128,
            123_456_789_012_345_678_901_234_567i128,
            346_573_590_279_972_654_708_616_060i128,
            MWR_U_MAX,
        ] {
            let pos = fp_exp(u).expect("exp(u)");
            let neg = fp_exp(-u).expect("exp(-u)");
            let prod =
                hpm_kernel::checked_mul_div_u128(pos, neg, FP_SCALE, Rounding::Down).expect("mul");
            assert!(
                prod.abs_diff(FP_SCALE) <= 10_000_000,
                "exp(u)*exp(-u) drifted for u={u}: prod={prod}"
            );
        }
    }

    #[test]
    fn bisect_dirichlet_u_converges_within_tolerance_under_quantization_floor() {
        // 2-term 10-year Annualized365Days cashflow whose root lies strictly between two adjacent
        // quantized `fp_exp(10*u)` ULPs (`192_875` and `192_876`, around `u* ~= -5.0` where
        // `tau * |u*| ~= 50 > 16.8`). `FV(u)` jumps from `+1e27` to `-1e27` (`|val|/abs_sum ~= 1e-6
        // >> 1e-20`), so `is_approx_zero` never fires and the solver MUST shrink the full
        // `[MWR_U_MIN, 0]` bracket (`~9.21e27`) all the way to `<= U_TOL` (`1e12`).
        const U_TOL: i128 = 1_000_000_000_000;
        let period_secs: i128 = 31_536_000;
        let t_span: i128 = period_secs.saturating_mul(10);
        let norm = [
            (
                0i128,
                SignedU256::negative(U256::from(FP_SCALE).saturating_mul(U256::from(2u64))),
            ),
            (t_span, SignedU256::positive(U256::from(385_751u64))),
        ];
        let (f_lo, _) = evaluate_dirichlet_u(&norm, t_span, period_secs, MWR_U_MIN).expect("f_lo");
        let (f_hi, _) = evaluate_dirichlet_u(&norm, t_span, period_secs, 0).expect("f_hi");
        assert_ne!(f_lo.is_negative(), f_hi.is_negative(), "must bracket root");

        // Pure reference bisection over `[MWR_U_MIN, 0]` until bracket <= U_TOL.
        let mut ref_lo = MWR_U_MIN;
        let mut ref_hi = 0i128;
        let lo_neg = f_lo.is_negative();
        while ref_hi.saturating_sub(ref_lo) > U_TOL {
            let half = ref_hi
                .checked_sub(ref_lo)
                .and_then(|d| d.checked_div(2))
                .expect("half");
            let mid = ref_lo.checked_add(half).expect("mid");
            let (val, abs_sum) =
                evaluate_dirichlet_u(&norm, t_span, period_secs, mid).expect("mid");
            if is_approx_zero(val, abs_sum) {
                ref_lo = mid;
                ref_hi = mid;
                break;
            }
            if val.is_negative() == lo_neg {
                ref_lo = mid;
            } else {
                ref_hi = mid;
            }
        }
        let u_ref = ref_lo
            .checked_add(
                ref_hi
                    .checked_sub(ref_lo)
                    .and_then(|d| d.checked_div(2))
                    .expect("half"),
            )
            .expect("u_ref");
        let u_got = bisect_dirichlet_u(&norm, t_span, period_secs, (MWR_U_MIN, f_lo), (0, f_hi))
            .expect("bisect_dirichlet_u converged");
        let diff = u_got.abs_diff(u_ref);
        assert!(
            diff <= u128::try_from(U_TOL).expect("tol").saturating_mul(2),
            "bisect_dirichlet_u exited prematurely under quantization floor: got={u_got}, ref={u_ref}, diff={diff}"
        );
    }

    #[test]
    fn evaluate_dirichlet_u_and_deriv_degrades_gracefully_on_derivative_overflow() {
        // Multi-term 10-year Annualized365Days cashflow whose term magnitudes stay below
        // `U256::MAX / 4` (so `evaluate_dirichlet_u` succeeds) while `term_mag * (t_span / P)`
        // overflows `U256` in the derivative accumulator. Must degrade `deriv` to `None` and
        // converge via bisection midpoint rather than failing with `NumericOverflow`.
        let period_secs: i128 = 31_536_000;
        let t_span: i128 = period_secs.saturating_mul(10);
        let big_amt = U256::MAX
            .checked_div(U256::from(FP_SCALE))
            .expect("div")
            .checked_div(U256::from(4u64))
            .expect("div");
        let half_amt = big_amt.checked_div(U256::from(2u64)).expect("half");
        let norm = [
            (0i128, SignedU256::negative(half_amt)),
            (t_span, SignedU256::positive(big_amt)),
        ];
        // At `u = 10^25` (> 0): `dt = t_span` has `coeff_dt / period = 10`, and `exp(-0.1) ~= 0.905`,
        // so `term_mag ~= 0.226 * U256::MAX` (valid) while `deriv_mag ~= 2.26 * U256::MAX` (overflows U256).
        let probe_u: i128 = 10_000_000_000_000_000_000_000_000;
        let (val_ref, abs_ref) =
            evaluate_dirichlet_u(&norm, t_span, period_secs, probe_u).expect("value succeeds");
        let (val, deriv, abs_sum) =
            evaluate_dirichlet_u_and_deriv(&norm, t_span, period_secs, probe_u)
                .expect("must not overflow when derivative overflows");
        assert_eq!(val, val_ref, "value must match evaluate_dirichlet_u");
        assert_eq!(abs_sum, abs_ref, "abs_sum must match evaluate_dirichlet_u");
        assert!(
            deriv.is_none(),
            "overflowing derivative must degrade cleanly to None"
        );

        // Bracket `[0, MWR_U_MAX]` must converge via midpoint fallback without NumericOverflow.
        let (f_lo, _) = evaluate_dirichlet_u(&norm, t_span, period_secs, 0).expect("f_lo");
        let (f_hi, _) = evaluate_dirichlet_u(&norm, t_span, period_secs, MWR_U_MAX).expect("f_hi");
        assert_ne!(f_lo.is_negative(), f_hi.is_negative(), "must bracket root");
        let root = bisect_dirichlet_u(&norm, t_span, period_secs, (0, f_lo), (MWR_U_MAX, f_hi))
            .expect("bisect_dirichlet_u must succeed via bisection fallback");
        // Exact root of `-0.5 + 1.0 * exp(-10 * u) = 0` is `u = ln(2) / 10`.
        let expected_u = LN2_SCALED.checked_div(10).expect("div");
        assert!(
            root.abs_diff(expected_u) <= 5_000_000_000_000,
            "root={root} should match ln(2)/10={expected_u}"
        );
    }

    #[test]
    fn fast_integer_divisors_and_split_rate_match_exact_reference() {
        let test_divisors = [
            1u32,
            2,
            3,
            7,
            86_400,
            31_536_000,
            48_828_125,
            244_140_625,
            u32::MAX,
        ];
        let test_u128s = [
            0u128,
            1,
            31_535_999,
            31_536_000,
            31_536_001,
            FP_SCALE,
            u128::from(u64::MAX),
            u128::MAX.wrapping_shr(1),
            u128::MAX,
        ];
        for &d in &test_divisors {
            for &v in &test_u128s {
                let expected = (
                    v.checked_div(u128::from(d)).expect("div"),
                    v.checked_rem(u128::from(d)).expect("rem"),
                );
                assert_eq!(
                    div_rem_u128_by_u32(v, d),
                    Some(expected),
                    "div_rem_u128_by_u32 mismatch for v={v}, d={d}"
                );
            }
            for mag in [
                U256::ZERO,
                U256::from(1u64),
                U256::from(FP_SCALE),
                U256::from_limbs([
                    0xdead_beef_cafe_babe,
                    0x1234_5678_9abc_def0,
                    0xfedc_ba98_7654_3210,
                    0x00ff_ffff_ffff_ffff,
                ]),
                U256::MAX,
            ] {
                let expected = mag.checked_div(U256::from(d));
                assert_eq!(
                    div_u256_by_u128_period(mag, u128::from(d)),
                    expected,
                    "div_u256_by_u128_period mismatch for d={d}"
                );
            }
        }

        // Verify `SplitRate::scale_dt_mag` equals `fp_mul_div` bit-for-bit.
        for &period in &[86_400i128, 31_536_000, 259_200_000, 10_000_000_000] {
            for &u in &[
                MWR_U_MIN,
                -1_234_567_890_123_456_789_012_345_678,
                -1,
                0,
                1,
                987_654_321_098_765_432_109_876_543,
                MWR_U_MAX,
            ] {
                let rate = SplitRate::new(u, period).expect("rate");
                for &dt in &[0u128, 1, 86_400, 31_536_000, 259_200_000, 3_153_600_000] {
                    let got = rate.scale_dt_mag(dt);
                    let expected = fp_mul_div(i128::try_from(dt).expect("dt"), u.abs(), period);
                    assert_eq!(
                        got, expected,
                        "SplitRate mismatch for dt={dt}, u={u}, period={period}"
                    );
                }
            }
        }
    }

    #[test]
    fn q96_fp_exp_is_monotonic_and_matches_exact_identities() {
        assert_eq!(fp_exp(0), Some(FP_SCALE), "exp(0) == 1");
        assert_eq!(
            fp_exp(LN2_SCALED),
            Some(FP_SCALE.saturating_mul(2)),
            "exp(ln(2)) == 2"
        );
        assert_eq!(
            fp_exp(-LN2_SCALED),
            Some(FP_SCALE.checked_div(2).expect("half")),
            "exp(-ln(2)) == 0.5"
        );
        assert_eq!(fp_exp(MIN_EXP_ARG), Some(0), "exp(-65) saturates to 0");

        let mut prev = 0u128;
        let step = FP_SCALE_I128.checked_div(10).expect("step");
        let mut y = MIN_EXP_ARG;
        while y <= FP_SCALE_I128.saturating_mul(10) {
            let cur = fp_exp(y).expect("fp_exp");
            assert!(
                cur >= prev,
                "fp_exp must be monotonically non-decreasing: y={y}, cur={cur} < prev={prev}"
            );
            prev = cur;
            y = y.saturating_add(step);
        }
    }

    fn sample_historical_rows() -> Vec<HistoricalCheckpointRow> {
        vec![
            HistoricalCheckpointRow {
                timestamp_unix_secs: 1_700_000_000,
                chain: Chain::EthereumMainnet,
                block_number: 20_000_000,
                block_hash: B256::ZERO,
                position_id: None,
                protocol: None,
                layer_depth: None,
                onchain_mark_base_raw: Some("1000000".to_owned()),
                swap_realizable_base_raw: None,
                inefficiency_gap_bps: None,
                external_cashflow_base_raw: "0".to_owned(),
                principal_base_raw: "1000000".to_owned(),
                native_yield_base_raw: "0".to_owned(),
                swap_fees_base_raw: "0".to_owned(),
                incentives_base_raw: "0".to_owned(),
                protocol_fees_base_raw: "-1".to_owned(),
                gas_fees_base_raw: "-25000".to_owned(),
                realized_pnl_base_raw: "0".to_owned(),
                unrealized_pnl_base_raw: "-25001".to_owned(),
                cumulative_twr_bps: None,
                cumulative_mwr_bps: None,
                completeness: ValuationCompleteness::Unavailable,
            },
            HistoricalCheckpointRow {
                timestamp_unix_secs: 1_700_086_400,
                chain: Chain::Base,
                block_number: 20_007_200,
                block_hash: B256::repeat_byte(0x0f),
                position_id: Some(PositionId::new("vault\"a\\b").expect("pos id")),
                protocol: Some("aave\nv3\t\"esc\"\\\u{0001}/α".to_owned()),
                layer_depth: Some(0),
                onchain_mark_base_raw: Some("1050000".to_owned()),
                swap_realizable_base_raw: Some("1049000".to_owned()),
                inefficiency_gap_bps: Some(9),
                external_cashflow_base_raw: "50000".to_owned(),
                principal_base_raw: "1050000".to_owned(),
                native_yield_base_raw: "12345".to_owned(),
                swap_fees_base_raw: "678".to_owned(),
                incentives_base_raw: "90".to_owned(),
                protocol_fees_base_raw: "-12".to_owned(),
                gas_fees_base_raw: "-34".to_owned(),
                realized_pnl_base_raw: "56".to_owned(),
                unrealized_pnl_base_raw: "789".to_owned(),
                cumulative_twr_bps: Some(-9_999),
                cumulative_mwr_bps: Some(1_000_000),
                completeness: ValuationCompleteness::Partial,
            },
            HistoricalCheckpointRow {
                timestamp_unix_secs: 1_700_172_800,
                chain: Chain::Optimism,
                block_number: 20_014_400,
                block_hash: B256::repeat_byte(0xfe),
                position_id: Some(PositionId::new("lp_uni_v3").expect("pos id")),
                protocol: Some("uniswap_v3".to_owned()),
                layer_depth: Some(u8::MAX),
                onchain_mark_base_raw: None,
                swap_realizable_base_raw: Some("99999999999999999999999999".to_owned()),
                inefficiency_gap_bps: Some(0),
                external_cashflow_base_raw: "-100".to_owned(),
                principal_base_raw: "0".to_owned(),
                native_yield_base_raw: "0".to_owned(),
                swap_fees_base_raw: "0".to_owned(),
                incentives_base_raw: "0".to_owned(),
                protocol_fees_base_raw: "0".to_owned(),
                gas_fees_base_raw: "0".to_owned(),
                realized_pnl_base_raw: "0".to_owned(),
                unrealized_pnl_base_raw: "0".to_owned(),
                cumulative_twr_bps: Some(0),
                cumulative_mwr_bps: Some(0),
                completeness: ValuationCompleteness::Complete,
            },
            HistoricalCheckpointRow {
                timestamp_unix_secs: 1_731_536_000,
                chain: Chain::ArbitrumOne,
                block_number: u64::MAX,
                block_hash: B256::repeat_byte(0xa5),
                position_id: None,
                protocol: None,
                layer_depth: None,
                onchain_mark_base_raw: Some("1250000000000".to_owned()),
                swap_realizable_base_raw: Some("1249000000000".to_owned()),
                inefficiency_gap_bps: Some(8),
                external_cashflow_base_raw: "0".to_owned(),
                principal_base_raw: "1000000000000".to_owned(),
                native_yield_base_raw: "250000000000".to_owned(),
                swap_fees_base_raw: "0".to_owned(),
                incentives_base_raw: "0".to_owned(),
                protocol_fees_base_raw: "0".to_owned(),
                gas_fees_base_raw: "0".to_owned(),
                realized_pnl_base_raw: "0".to_owned(),
                unrealized_pnl_base_raw: "250000000000".to_owned(),
                cumulative_twr_bps: Some(2_500),
                cumulative_mwr_bps: Some(2_480),
                completeness: ValuationCompleteness::Complete,
            },
        ]
    }

    #[test]
    fn streaming_export_historical_json_matches_serde_json_pretty_byte_for_byte() {
        let empty_export = HistoricalAnalyticsExport {
            schema_version:
                "1.0.0-\"quoted\"\\path/\u{0000}\u{0007}\u{0008}\t\n\u{000c}\r\u{001f}-€🚀"
                    .to_owned(),
            address: Address::repeat_byte(0xAB),
            base_currency: AssetId::native(Chain::Base),
            cost_basis_method: CostBasisMethod::SpecificId,
            from_unix_secs: 0,
            to_unix_secs: u64::MAX,
            summary: HistoricalPerformanceSummary {
                start_nav_base_raw: None,
                end_nav_base_raw: None,
                net_external_cashflow_base_raw: "0".to_owned(),
                total_pnl_base_raw: None,
                cumulative_twr_bps: None,
                cumulative_mwr_bps: None,
                max_drawdown_bps: 0,
            },
            series: Vec::new(),
        };
        assert_eq!(
            export_historical_json(&empty_export).expect("streaming pretty"),
            serde_json::to_string_pretty(&empty_export).expect("serde pretty"),
            "empty-series JSON parity failed"
        );

        let rows = sample_historical_rows();
        for method in [
            CostBasisMethod::Fifo,
            CostBasisMethod::WeightedAverage,
            CostBasisMethod::SpecificId,
        ] {
            let export = HistoricalAnalyticsExport {
                schema_version: SCHEMA_VERSION.to_owned(),
                address: Address::from_slice(&[
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76,
                    0x54, 0x32, 0x10, 0xaa, 0xbb, 0xcc, 0xdd,
                ]),
                base_currency: AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0x42)),
                cost_basis_method: method,
                from_unix_secs: 1_700_000_000,
                to_unix_secs: 1_731_536_000,
                summary: HistoricalPerformanceSummary {
                    start_nav_base_raw: Some("1000000000000".to_owned()),
                    end_nav_base_raw: Some("1250000000000".to_owned()),
                    net_external_cashflow_base_raw: "-50000000000".to_owned(),
                    total_pnl_base_raw: Some("300000000000".to_owned()),
                    cumulative_twr_bps: Some(i64::MIN),
                    cumulative_mwr_bps: Some(i64::MAX),
                    max_drawdown_bps: u32::MAX,
                },
                series: rows.clone(),
            };
            assert_eq!(
                export_historical_json(&export).expect("streaming pretty"),
                serde_json::to_string_pretty(&export).expect("serde pretty"),
                "JSON parity failed for {method:?}"
            );
        }
    }
}
