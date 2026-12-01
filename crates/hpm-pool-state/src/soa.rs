//! Protocol-partitioned Structure-of-Arrays (`SoA`) pool state buffers.
//!
//! Covers all 9 supported pool families (`UniV2`, `AeroV2`, `UniV3`, `AeroCL`, `UniV4`,
//! `CurveNg`, `Balancer`, `Pendle`, `ERC4626`) plus sparse initialized-tick pages (`SPEC-06 §3.3`).

#![expect(
    clippy::exhaustive_enums,
    reason = "closed pool-state curve/pause ontologies and rkyv Archive-generated mirror enums"
)]

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

use crate::ids::{
    AddressBytes, HookPolicy, PoolId, PoolKindTag, PoolStateError, RangeU32, TokenId, U256Bytes,
};

/// Constant-product AMM (`x*y=k`) `SoA` table (Uniswap v2, `SushiSwap` v2, `PancakeSwap` v2).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct UniV2SoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pair contract addresses.
    pub addresses: Vec<AddressBytes>,
    /// Token0 reserves.
    pub reserve0: Vec<u128>,
    /// Token1 reserves.
    pub reserve1: Vec<u128>,
    /// Swap fee in basis points (e.g. `30` = 0.30%).
    pub fee_bps: Vec<u16>,
    /// Estimated swap gas overhead.
    pub gas_overhead: Vec<u32>,
}

impl UniV2SoA {
    /// Returns the static swap fee in ppm (`fee_bps * 100`) for `row`, if present.
    #[must_use]
    pub fn fee_ppm_at(&self, row: usize) -> Option<u32> {
        self.fee_bps.get(row).copied().map(bps_to_ppm)
    }
}

/// Distinguishes Solidly volatile (`x*y=k`) vs. stable (`x^3*y + y^3*x = k`) pools.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SolidlyCurveKind {
    /// Volatile constant-product invariant.
    Volatile,
    /// Stable `x^3*y + y^3*x >= k` invariant.
    Stable,
}

/// Aerodrome / Velodrome v2 AMM `SoA` table (volatile + stable).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct AeroV2SoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pool contract addresses.
    pub addresses: Vec<AddressBytes>,
    /// Curve kind (`Volatile` vs. `Stable`).
    pub curve_kind: Vec<SolidlyCurveKind>,
    /// Raw token0 reserves.
    pub reserve0: Vec<U256Bytes>,
    /// Raw token1 reserves.
    pub reserve1: Vec<U256Bytes>,
    /// `10^decimals0` normalization scale.
    pub dec0_scale: Vec<U256Bytes>,
    /// `10^decimals1` normalization scale.
    pub dec1_scale: Vec<U256Bytes>,
    /// Fee in parts per million (`1_000_000 = 100%`).
    ///
    /// A Solidly v2 pool has no fee getter (its factory prices each swap), so hydration never
    /// reads this fee: under fail-closed hydration it is the pool's supplied fee cap, unchecked
    /// against any read, and under seed fallback it is the seed's fee.
    pub fee_ppm: Vec<u32>,
    /// Fee cap per row (see [`FeeCaps`]); empty when the table records no caps.
    #[serde(default)]
    pub fee_cap_ppm: Vec<u32>,
}

impl AeroV2SoA {
    /// Fee in ppm that a local replay of `row` charges: [`FeeCaps::replay_fee_ppm`].
    #[must_use]
    pub fn replay_fee_ppm(&self, row: usize) -> Option<u32> {
        self.fee_caps().replay_fee_ppm(row)
    }

    /// Borrows the fee and fee-cap columns.
    #[must_use]
    pub fn fee_caps(&self) -> FeeCaps<'_> {
        FeeCaps::new(&self.fee_ppm, &self.fee_cap_ppm)
    }
}

/// Authoritative hydrated tick-bitmap word bounds verified for one CLMM pool (`R2-M4`).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TickWordCoverage {
    /// Pool ticks were not authoritatively hydrated (e.g. `HeaderOnly` or `tick_window_words == 0`).
    #[default]
    None,
    /// Every tick-bitmap word `w` with `min_word <= w <= max_word` was authoritatively fetched
    /// (`(min_word, max_word)` inclusive).
    InclusiveWords(i32, i32),
}

impl TickWordCoverage {
    /// Constructs an inclusive hydrated tick-bitmap word window `[min_word, max_word]`.
    #[must_use]
    pub const fn inclusive(min_word: i32, max_word: i32) -> Self {
        Self::InclusiveWords(min_word, max_word)
    }

    /// Returns `Some((min_word, max_word))` when ticks were authoritatively hydrated.
    #[must_use]
    pub const fn bounds(self) -> Option<(i32, i32)> {
        match self {
            Self::None => None,
            Self::InclusiveWords(min_word, max_word) => Some((min_word, max_word)),
        }
    }

    /// Returns `true` iff `word_pos` lies inside the authoritatively hydrated bitmap word range.
    #[must_use]
    pub const fn contains_word(self, word_pos: i32) -> bool {
        match self {
            Self::None => false,
            Self::InclusiveWords(min_word, max_word) => {
                word_pos >= min_word && word_pos <= max_word
            }
        }
    }
}

/// Sparse initialized-tick storage shared by all CLMM pools (`UniV3`, `AeroCL`, `UniV4`).
///
/// Each pool's hydrated active tick window is stored as a contiguous sorted slice addressed by
/// `RangeU32` — zero pointer-chasing and strict hydrated-capacity enforcement!
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct TickPageStore {
    /// Sorted initialized tick indices across all pools.
    pub tick_idx: Vec<i32>,
    /// Corresponding signed net liquidity delta when crossing left-to-right.
    pub liquidity_net: Vec<i128>,
    /// Corresponding unsigned gross liquidity referencing each initialized tick (`> 0`).
    pub liquidity_gross: Vec<u128>,
}

impl TickPageStore {
    /// Appends a sorted slice of `(tick, liquidity_net)` entries (inferring minimal valid
    /// `liquidity_gross = liquidity_net.unsigned_abs().max(1)`) and returns its [`RangeU32`].
    ///
    /// # Errors
    ///
    /// Returns `None` if capacity exceeds `u32::MAX`.
    pub fn push_page(&mut self, entries: &[(i32, i128)]) -> Option<RangeU32> {
        let start = u32::try_from(self.tick_idx.len()).ok()?;
        let len = u32::try_from(entries.len()).ok()?;
        let _end = start.checked_add(len)?;
        self.tick_idx.reserve(entries.len());
        self.liquidity_net.reserve(entries.len());
        self.liquidity_gross.reserve(entries.len());
        for &(tick, liq_net) in entries {
            self.tick_idx.push(tick);
            self.liquidity_net.push(liq_net);
            self.liquidity_gross.push(liq_net.unsigned_abs().max(1));
        }
        Some(RangeU32 { start, len })
    }

    /// Appends a sorted slice of `(tick, liquidity_net, liquidity_gross)` entries with exact
    /// on-chain gross liquidity and returns its [`RangeU32`].
    ///
    /// # Errors
    ///
    /// Returns `None` if capacity exceeds `u32::MAX`.
    pub fn push_page_with_gross(&mut self, entries: &[(i32, i128, u128)]) -> Option<RangeU32> {
        let start = u32::try_from(self.tick_idx.len()).ok()?;
        let len = u32::try_from(entries.len()).ok()?;
        let _end = start.checked_add(len)?;
        self.tick_idx.reserve(entries.len());
        self.liquidity_net.reserve(entries.len());
        self.liquidity_gross.reserve(entries.len());
        for &(tick, liq_net, liq_gross) in entries {
            self.tick_idx.push(tick);
            self.liquidity_net.push(liq_net);
            self.liquidity_gross.push(liq_gross);
        }
        Some(RangeU32 { start, len })
    }

    /// Borrows the sorted `(tick_idx, liquidity_net)` parallel slices for `range`.
    #[must_use]
    pub fn page(&self, range: RangeU32) -> Option<(&[i32], &[i128])> {
        let start = usize::try_from(range.start).ok()?;
        let len = usize::try_from(range.len).ok()?;
        let end = start.checked_add(len)?;
        Some((
            self.tick_idx.get(start..end)?,
            self.liquidity_net.get(start..end)?,
        ))
    }

    /// Borrows the sorted `(tick_idx, liquidity_net, liquidity_gross)` parallel slices for `range`.
    #[must_use]
    pub fn page_with_gross(&self, range: RangeU32) -> Option<(&[i32], &[i128], &[u128])> {
        let start = usize::try_from(range.start).ok()?;
        let len = usize::try_from(range.len).ok()?;
        let end = start.checked_add(len)?;
        Some((
            self.tick_idx.get(start..end)?,
            self.liquidity_net.get(start..end)?,
            self.liquidity_gross.get(start..end)?,
        ))
    }
}

/// Concentrated-liquidity `SoA` table (used for both `UniV3` and `AeroCL` Slipstream).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct ClmmSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pool contract addresses (or `PoolManager` for `UniV4`).
    pub addresses: Vec<AddressBytes>,
    /// Current `sqrtPriceX96` (`uint160` encoded in 32 bytes).
    pub sqrt_price_x96: Vec<U256Bytes>,
    /// Current active tick index.
    pub tick: Vec<i32>,
    /// Current in-range active liquidity `L`.
    pub liquidity: Vec<u128>,
    /// Pool swap fee in parts per million.
    pub fee_ppm: Vec<u32>,
    /// Fee cap per row (see [`FeeCaps`]); empty when the table records no caps.
    #[serde(default)]
    pub fee_cap_ppm: Vec<u32>,
    /// Pool tick spacing.
    pub tick_spacing: Vec<i32>,
    /// Slice range into [`Self::ticks`] covering the hydrated initialized-tick window.
    pub tick_page_range: Vec<RangeU32>,
    /// Authoritative hydrated tick-bitmap word coverage per pool (`R2-M4`).
    pub hydrated_word_bounds: Vec<TickWordCoverage>,
    /// Shared contiguous initialized-tick pages.
    pub ticks: TickPageStore,
}

impl ClmmSoA {
    /// Fee in ppm that a local replay of `row` charges: [`FeeCaps::replay_fee_ppm`].
    #[must_use]
    pub fn replay_fee_ppm(&self, row: usize) -> Option<u32> {
        self.fee_caps().replay_fee_ppm(row)
    }

    /// Borrows the fee and fee-cap columns.
    #[must_use]
    pub fn fee_caps(&self) -> FeeCaps<'_> {
        FeeCaps::new(&self.fee_ppm, &self.fee_cap_ppm)
    }
}

/// `1_000_000` ppm, a fee of 100 %. Every fee cap is below it.
pub const PPM_DENOMINATOR: u32 = 1_000_000;

/// Curve fee denominator (`1e10 = 100%`).
pub const CURVE_FEE_DENOMINATOR: u64 = 10_000_000_000;

/// Balancer / Pendle WAD fee denominator (`1e18 = 100%`).
pub const WAD_FEE_DENOMINATOR: u64 = 1_000_000_000_000_000_000;

/// Converts basis points (`10_000 = 100%`) into exact parts per million (`1_000_000 = 100%`).
#[must_use]
pub fn bps_to_ppm(bps: u16) -> u32 {
    u32::from(bps).saturating_mul(100)
}

/// Converts a Curve StableSwap-NG `1e10`-scaled `(fee, offpeg_fee_multiplier)` pair into a
/// conservative ceiling-rounded worst-case fee in ppm (`1_000_000 = 100%`).
///
/// Returns `None` if `fee >= CURVE_FEE_DENOMINATOR` or intermediate arithmetic overflows.
#[must_use]
pub fn curve_fee_to_ppm_ceil(fee_e10: u64, offpeg_fee_multiplier_e10: u64) -> Option<u32> {
    if fee_e10 >= CURVE_FEE_DENOMINATOR {
        return None;
    }
    let effective_e10: u128 = if offpeg_fee_multiplier_e10 > CURVE_FEE_DENOMINATOR {
        let prod = u128::from(fee_e10).checked_mul(u128::from(offpeg_fee_multiplier_e10))?;
        prod.div_ceil(u128::from(CURVE_FEE_DENOMINATOR))
    } else {
        u128::from(fee_e10)
    };
    let ppm_u128 = effective_e10.div_ceil(10_000);
    u32::try_from(ppm_u128).ok()
}

/// Converts a `1e18` WAD swap fee (Balancer / Pendle) into a ceiling-rounded fee in ppm.
///
/// Returns `None` if `fee_wad >= WAD_FEE_DENOMINATOR`.
#[must_use]
pub fn wad_fee_to_ppm_ceil(fee_wad: u64) -> Option<u32> {
    if fee_wad >= WAD_FEE_DENOMINATOR {
        return None;
    }
    u32::try_from(fee_wad.div_ceil(1_000_000_000_000)).ok()
}

/// Why a fee cap cannot stand beside its row's fee ([`FeeCaps::check_cap`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeCapViolation {
    /// The cap is [`PPM_DENOMINATOR`] (100 %) or more.
    OutOfRange,
    /// The cap is below the fee the pool charges at the snapshot's block.
    BelowFee,
}

impl FeeCapViolation {
    /// This violation as the error for `row` of a `kind` table.
    const fn at(
        self,
        kind: PoolKindTag,
        row: usize,
        fee_ppm: u32,
        fee_cap_ppm: u32,
    ) -> PoolStateError {
        match self {
            Self::OutOfRange => PoolStateError::FeeCapOutOfRange {
                kind,
                row,
                fee_cap_ppm,
            },
            Self::BelowFee => PoolStateError::FeeCapBelowFee {
                kind,
                row,
                fee_cap_ppm,
                fee_ppm,
            },
        }
    }
}

/// The fee and fee-cap columns of a table whose pools may charge a dynamic fee (the Solidly v2
/// and CLMM tables).
///
/// A row's fee cap is the highest fee in ppm its pool can charge, read by the caller through the
/// provider venue's `fee_cap_ppm` template at the snapshot's block and stored by hydration beside
/// the pool's fee at that block (the fee a CLMM pool reports; for a Solidly v2 pool, which has no
/// fee getter, fail-closed hydration stores the cap as the fee too, see [`AeroV2SoA::fee_ppm`]). A
/// local replay charges the cap, so a swap floor derived from the replay holds under any fee the
/// pool may charge at execution.
///
/// A table records a cap for every row or for none. Every hydrated table records one for every
/// row (a pool without a supplied cap is capped at its pinned fee unless hydration fails closed);
/// a table built by hand records none, and its replay charges the pinned fee. Every cap obeys
/// [`Self::check_cap`], the one rule hydration and snapshot validation share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeCaps<'a> {
    fee_ppm: &'a [u32],
    fee_cap_ppm: &'a [u32],
}

impl<'a> FeeCaps<'a> {
    /// Pairs a table's fee column with its fee-cap column.
    #[must_use]
    pub const fn new(fee_ppm: &'a [u32], fee_cap_ppm: &'a [u32]) -> Self {
        Self {
            fee_ppm,
            fee_cap_ppm,
        }
    }

    /// The rule for one row: a cap is below 100 % and not below the row's fee. Returns the cap.
    ///
    /// # Errors
    ///
    /// [`FeeCapViolation::OutOfRange`] for a cap of [`PPM_DENOMINATOR`] or more, else
    /// [`FeeCapViolation::BelowFee`] for a cap below `fee_ppm`.
    pub const fn check_cap(fee_ppm: u32, fee_cap_ppm: u32) -> Result<u32, FeeCapViolation> {
        if fee_cap_ppm >= PPM_DENOMINATOR {
            Err(FeeCapViolation::OutOfRange)
        } else if fee_cap_ppm < fee_ppm {
            Err(FeeCapViolation::BelowFee)
        } else {
            Ok(fee_cap_ppm)
        }
    }

    /// Fee in ppm that a local replay of `row` charges: the larger of the row's pinned fee and its
    /// cap, or the pinned fee when the table records no caps. `None` when `row` has no fee, or the
    /// table records caps but none for `row`.
    #[must_use]
    pub fn replay_fee_ppm(self, row: usize) -> Option<u32> {
        let fee_ppm = self.fee_ppm.get(row).copied()?;
        if self.fee_cap_ppm.is_empty() {
            return Some(fee_ppm);
        }
        self.fee_cap_ppm
            .get(row)
            .map(|&fee_cap_ppm| fee_cap_ppm.max(fee_ppm))
    }

    /// Checks that the `kind` table records a cap for every row or for none, and that every cap
    /// obeys [`Self::check_cap`].
    ///
    /// # Errors
    ///
    /// As [`Self::check_columns`].
    pub fn check(self, kind: PoolKindTag) -> Result<(), PoolStateError> {
        Self::check_columns(
            kind,
            self.fee_ppm.iter().copied(),
            self.fee_cap_ppm.iter().copied(),
        )
    }

    /// [`Self::check`] over a `kind` table's fee and fee-cap columns given as their rows, so an
    /// archived table is checked by the same rule without copying its columns.
    ///
    /// # Errors
    ///
    /// [`PoolStateError::FeeCapColumnLength`] for a partial cap column, else
    /// [`PoolStateError::FeeCapOutOfRange`] or [`PoolStateError::FeeCapBelowFee`] for the first
    /// row whose cap breaks [`Self::check_cap`].
    pub fn check_columns(
        kind: PoolKindTag,
        fee_ppm: impl ExactSizeIterator<Item = u32>,
        fee_cap_ppm: impl ExactSizeIterator<Item = u32>,
    ) -> Result<(), PoolStateError> {
        if fee_cap_ppm.len() == 0 {
            return Ok(());
        }
        if fee_cap_ppm.len() != fee_ppm.len() {
            return Err(PoolStateError::FeeCapColumnLength {
                kind,
                caps: fee_cap_ppm.len(),
                pools: fee_ppm.len(),
            });
        }
        for (row, (fee_ppm, fee_cap_ppm)) in fee_ppm.zip(fee_cap_ppm).enumerate() {
            Self::check_cap(fee_ppm, fee_cap_ppm)
                .map_err(|violation| violation.at(kind, row, fee_ppm, fee_cap_ppm))?;
        }
        Ok(())
    }
}

/// Full Uniswap v4 singleton `PoolKey` (`SPEC-05 §4.10`).
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct UniV4PoolKey {
    /// Currency 0 (`Address::ZERO` represents native ETH).
    pub currency0: AddressBytes,
    /// Currency 1.
    pub currency1: AddressBytes,
    /// Fee tier or dynamic-fee flag (`uint24`).
    pub fee: u32,
    /// Tick spacing (`int24`).
    pub tick_spacing: i32,
    /// Hook contract address (`Address::ZERO` if hookless).
    pub hooks: AddressBytes,
}

/// Uniswap v4 singleton `SoA` table pairing full `PoolKey` + [`HookPolicy`] with CLMM tick pages.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct UniV4SoA {
    /// Full v4 `PoolKey` per row.
    pub pool_keys: Vec<UniV4PoolKey>,
    /// Mandatory hook safety policy per pool.
    pub hook_policy: Vec<HookPolicy>,
    /// Underlying CLMM state and sparse initialized ticks.
    pub clmm: ClmmSoA,
}

/// Curve StableSwap-NG / `CryptoSwap` `SoA` table with flattened multi-coin slices.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct CurveNgSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Curve pool addresses.
    pub addresses: Vec<AddressBytes>,
    /// Slice range per pool into flattened `balances` and `stored_rates`.
    pub coin_range: Vec<RangeU32>,
    /// Flattened coin balances across all pools.
    pub balances: Vec<U256Bytes>,
    /// Flattened rate multipliers (`1e18` precision).
    pub stored_rates: Vec<U256Bytes>,
    /// Initial amplification parameter `A`.
    pub initial_a: Vec<u64>,
    /// Future ramped amplification parameter `A`.
    pub future_a: Vec<u64>,
    /// Initial ramp timestamp.
    pub initial_a_time: Vec<u64>,
    /// Future ramp timestamp.
    pub future_a_time: Vec<u64>,
    /// Base swap fee (`1e10` scale).
    pub fee: Vec<u64>,
    /// Dynamic off-peg fee multiplier (`1e10` scale).
    pub offpeg_fee_multiplier: Vec<u64>,
    /// Admin fee fraction (`1e10` scale).
    pub admin_fee: Vec<u64>,
}

impl CurveNgSoA {
    /// Conservative worst-case fee in ppm for `row` incorporating `offpeg_fee_multiplier`.
    #[must_use]
    pub fn effective_fee_ppm_at(&self, row: usize) -> Option<u32> {
        let fee = self.fee.get(row).copied()?;
        let offpeg = self.offpeg_fee_multiplier.get(row).copied()?;
        curve_fee_to_ppm_ceil(fee, offpeg)
    }
}

/// Balancer v2 / v3 weighted & stable pool `SoA` table with flattened token arrays.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct BalancerSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pool contract addresses.
    pub addresses: Vec<AddressBytes>,
    /// Slice range per pool into flattened `balances`, `weights_wad`, and `scaling_factors`.
    pub token_range: Vec<RangeU32>,
    /// Flattened token balances.
    pub balances: Vec<U256Bytes>,
    /// Flattened normalized weights (`1e18` WAD sum = `1e18`).
    pub weights_wad: Vec<U256Bytes>,
    /// Flattened token scaling factors (`1e18` WAD).
    pub scaling_factors: Vec<U256Bytes>,
    /// Swap fee (`1e18` WAD).
    pub swap_fee_wad: Vec<u64>,
    /// Optional stable-pool amplification (`0` for weighted pools).
    pub amplification: Vec<u64>,
}

impl BalancerSoA {
    /// Returns the ceiling-rounded swap fee in ppm for `row`.
    #[must_use]
    pub fn fee_ppm_at(&self, row: usize) -> Option<u32> {
        self.swap_fee_wad
            .get(row)
            .copied()
            .and_then(wad_fee_to_ppm_ceil)
    }
}

/// Pendle v3/v4 logit AMM market `SoA` table (`SPEC-06 §3.3`).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct PendleLogitSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Pendle market addresses.
    pub addresses: Vec<AddressBytes>,
    /// Total Principal Token reserves in market.
    pub total_pt: Vec<i128>,
    /// Total Standardized Yield reserves in market.
    pub total_sy: Vec<i128>,
    /// Total LP supply.
    pub total_lp: Vec<i128>,
    /// Market maturity Unix timestamp in seconds.
    pub expiry: Vec<u64>,
    /// Logit `scalarRoot` parameter.
    pub scalar_root: Vec<i128>,
    /// Logit `initialAnchor` parameter.
    pub initial_anchor: Vec<i128>,
    /// Logit `lnFeeRateRoot` parameter.
    pub ln_fee_rate_root: Vec<u64>,
    /// Pinned treasury fee percentage (`0..=100`, from `MarketState.reserveFeePercent`).
    pub reserve_fee_percent: Vec<u8>,
    /// Last observed log implied rate.
    pub last_ln_implied_rate: Vec<u64>,
    /// Stored SY/PY exchange index (`1e18`).
    pub py_index_stored: Vec<U256Bytes>,
    /// Last PY index update timestamp.
    pub py_index_last_updated: Vec<u64>,
}

impl PendleLogitSoA {
    /// Returns `true` iff market `row` has reached or passed maturity at `block_timestamp`.
    #[must_use]
    pub fn is_expired_at(&self, row: usize, block_timestamp: u64) -> bool {
        self.expiry
            .get(row)
            .is_none_or(|&exp| exp <= block_timestamp)
    }

    /// Returns the ceiling-rounded fee rate root in ppm for `row`.
    #[must_use]
    pub fn fee_ppm_at(&self, row: usize) -> Option<u32> {
        self.ln_fee_rate_root
            .get(row)
            .copied()
            .and_then(wad_fee_to_ppm_ceil)
    }
}

/// Explicit vault pause state avoiding bool fields in `SoA` tables.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VaultPauseState {
    /// Deposits and redemptions active.
    Active,
    /// Deposits paused; redemptions active.
    DepositsPaused,
    /// Redemptions paused or queued (`ValuationOutcome::Locked`).
    RedemptionsPaused,
    /// Both deposits and redemptions paused.
    FullyPaused,
}

/// Directed ERC-4626 / LST conversion edge `SoA` table (`asset <-> share`).
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct Erc4626EdgeSoA {
    /// Global [`PoolId`] for each row.
    pub pool_ids: Vec<PoolId>,
    /// Vault or LST contract addresses.
    pub vault_addresses: Vec<AddressBytes>,
    /// Underlying asset [`TokenId`].
    pub asset_token: Vec<TokenId>,
    /// Receipt share [`TokenId`].
    pub share_token: Vec<TokenId>,
    /// Total underlying assets (`totalAssets()`).
    pub total_assets: Vec<U256Bytes>,
    /// Total share supply (`totalSupply()`).
    pub total_supply: Vec<U256Bytes>,
    /// Instantaneous deposit cap (`maxDeposit()`).
    pub max_deposit: Vec<U256Bytes>,
    /// Instantaneous redeem cap (`maxRedeem()`).
    pub max_redeem: Vec<U256Bytes>,
    /// Entry fee in bps.
    pub entry_fee_bps: Vec<u16>,
    /// Exit / withdrawal fee in bps.
    pub exit_fee_bps: Vec<u16>,
    /// Operational pause state.
    pub pause_state: Vec<VaultPauseState>,
}

impl Erc4626EdgeSoA {
    /// Returns the larger of entry and exit fee in ppm for `row`.
    #[must_use]
    pub fn max_fee_ppm_at(&self, row: usize) -> Option<u32> {
        let entry = self.entry_fee_bps.get(row).copied()?;
        let exit = self.exit_fee_bps.get(row).copied()?;
        Some(bps_to_ppm(entry.max(exit)))
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256, U256};
    use hpm_domain::{BlockRef, Chain};

    use super::{
        AeroV2SoA, ClmmSoA, FeeCapViolation, FeeCaps, PPM_DENOMINATOR, SolidlyCurveKind,
        TickWordCoverage,
    };
    use crate::csr::PoolGraphCsr;
    use crate::ids::{
        AddressBytes, CustodyKind, PoolFlags, PoolId, PoolKindTag, PoolLocator, PoolStateError,
        TokenFlags, TokenId, TokenMeta, U256Bytes,
    };
    use crate::snapshot::{PoolBitmaps, PoolSnapshot, PoolSnapshotHeader};

    #[test]
    fn replay_charges_the_cap_when_the_table_records_caps() {
        let caps = FeeCaps::new(&[500, 100], &[3_000, 100]);
        assert_eq!(
            caps.replay_fee_ppm(0),
            Some(3_000),
            "capped row replays at its cap"
        );
        assert_eq!(
            caps.replay_fee_ppm(1),
            Some(100),
            "a static-fee row is capped at its fee"
        );
        assert_eq!(caps.replay_fee_ppm(2), None, "row out of range");
    }

    #[test]
    fn replay_charges_the_pinned_fee_when_the_table_records_no_caps() {
        let caps = FeeCaps::new(&[500, 10_000], &[]);
        assert_eq!(caps.replay_fee_ppm(0), Some(500));
        assert_eq!(caps.replay_fee_ppm(1), Some(10_000));
        assert_eq!(caps.replay_fee_ppm(2), None);
    }

    #[test]
    fn replay_never_charges_less_than_the_pinned_fee() {
        let caps = FeeCaps::new(&[3_000], &[500]);
        assert_eq!(
            caps.replay_fee_ppm(0),
            Some(3_000),
            "a cap below the pinned fee (refused by check) never lowers the replay fee"
        );
    }

    #[test]
    fn a_row_without_its_cap_has_no_replay_fee() {
        let caps = FeeCaps::new(&[500, 500], &[3_000]);
        assert_eq!(caps.replay_fee_ppm(0), Some(3_000));
        assert_eq!(
            caps.replay_fee_ppm(1),
            None,
            "never falls back to the pinned fee"
        );
    }

    #[test]
    fn check_accepts_a_cap_for_every_row_or_for_none() {
        FeeCaps::new(&[500, 3_000], &[500, 10_000])
            .check(PoolKindTag::AeroCl)
            .unwrap();
        FeeCaps::new(&[500, 3_000], &[])
            .check(PoolKindTag::AeroCl)
            .unwrap();
        FeeCaps::new(&[], &[]).check(PoolKindTag::AeroCl).unwrap();
        FeeCaps::new(&[0], &[PPM_DENOMINATOR - 1])
            .check(PoolKindTag::UniV3)
            .unwrap();
    }

    #[test]
    fn check_refuses_a_partial_cap_column() {
        let err = FeeCaps::new(&[500, 3_000], &[3_000])
            .check(PoolKindTag::UniV3)
            .unwrap_err();
        assert!(
            matches!(
                err,
                PoolStateError::FeeCapColumnLength {
                    kind: PoolKindTag::UniV3,
                    caps: 1,
                    pools: 2
                }
            ),
            "{err}"
        );
        assert_eq!(err.to_string(), "uni_v3 records 1 fee caps for 2 pools");
        let err = FeeCaps::new(&[500], &[3_000, 3_000])
            .check(PoolKindTag::UniV3)
            .unwrap_err();
        assert!(
            matches!(
                err,
                PoolStateError::FeeCapColumnLength {
                    caps: 2,
                    pools: 1,
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn check_refuses_a_cap_below_the_pinned_fee() {
        let err = FeeCaps::new(&[500, 3_000], &[500, 2_999])
            .check(PoolKindTag::AeroV2)
            .unwrap_err();
        assert!(
            matches!(
                err,
                PoolStateError::FeeCapBelowFee {
                    kind: PoolKindTag::AeroV2,
                    row: 1,
                    fee_cap_ppm: 2_999,
                    fee_ppm: 3_000
                }
            ),
            "{err}"
        );
        assert_eq!(
            err.to_string(),
            "aero_v2 row 1: fee cap 2999 ppm is below the pinned fee 3000 ppm"
        );
    }

    #[test]
    fn check_refuses_a_cap_of_100_percent_or_more() {
        for fee_cap_ppm in [PPM_DENOMINATOR, u32::MAX] {
            let err = FeeCaps::new(&[500, 500], &[500, fee_cap_ppm])
                .check(PoolKindTag::UniV4)
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    PoolStateError::FeeCapOutOfRange {
                        kind: PoolKindTag::UniV4,
                        row: 1,
                        fee_cap_ppm: cap
                    } if cap == fee_cap_ppm
                ),
                "{err}"
            );
        }
        assert_eq!(
            FeeCaps::new(&[0], &[PPM_DENOMINATOR])
                .check(PoolKindTag::AeroCl)
                .unwrap_err()
                .to_string(),
            "aero_cl row 0: fee cap 1000000 ppm is not below 1000000 ppm"
        );
    }

    #[test]
    fn the_row_rule_checks_the_range_before_the_fee() {
        assert_eq!(FeeCaps::check_cap(500, 500), Ok(500));
        assert_eq!(FeeCaps::check_cap(0, 0), Ok(0));
        assert_eq!(
            FeeCaps::check_cap(0, PPM_DENOMINATOR - 1),
            Ok(PPM_DENOMINATOR - 1)
        );
        assert_eq!(FeeCaps::check_cap(500, 499), Err(FeeCapViolation::BelowFee));
        assert_eq!(
            FeeCaps::check_cap(500, PPM_DENOMINATOR),
            Err(FeeCapViolation::OutOfRange)
        );
        assert_eq!(
            FeeCaps::check_cap(u32::MAX, PPM_DENOMINATOR),
            Err(FeeCapViolation::OutOfRange),
            "a cap of 100 % is out of range whatever the fee"
        );
    }

    #[test]
    fn table_accessors_read_their_own_columns() {
        let clmm = ClmmSoA {
            fee_ppm: vec![500],
            fee_cap_ppm: vec![2_500],
            ..ClmmSoA::default()
        };
        assert_eq!(clmm.replay_fee_ppm(0), Some(2_500));
        assert_eq!(clmm.fee_caps(), FeeCaps::new(&[500], &[2_500]));
        let solidly = AeroV2SoA {
            fee_ppm: vec![3_000],
            ..AeroV2SoA::default()
        };
        assert_eq!(solidly.replay_fee_ppm(0), Some(3_000));
        assert_eq!(solidly.fee_caps(), FeeCaps::new(&[3_000], &[]));
    }

    /// Two tokens, one CLMM pool and one Solidly pool, each with a fee cap above its fee.
    fn capped_snapshot() -> PoolSnapshot {
        let token = |byte: u8, decimals: u8| TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(byte)),
            decimals,
            flags: TokenFlags::NONE,
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        };
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let locator = |protocol_tag| PoolLocator {
            protocol_tag,
            flags,
            row_index: 0,
        };
        let csr = PoolGraphCsr::build(
            2,
            &[&[TokenId(0), TokenId(1)], &[TokenId(0), TokenId(1)]],
            vec![locator(PoolKindTag::AeroCl), locator(PoolKindTag::AeroV2)],
        )
        .unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 64_184_800,
            hash: B256::repeat_byte(0x10),
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x20),
            timestamp: 1_795_000_000,
        });
        let mut snap =
            PoolSnapshot::new(header, vec![token(0x11, 18), token(0x22, 6)], csr, bitmaps);

        let page = snap
            .aero_cl
            .ticks
            .push_page(&[(-100, 50_000), (100, -50_000)])
            .unwrap();
        snap.aero_cl.pool_ids.push(PoolId(0));
        snap.aero_cl
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x33)));
        snap.aero_cl
            .sqrt_price_x96
            .push(U256Bytes::from(U256::from(1u128 << 96)));
        snap.aero_cl.tick.push(0);
        snap.aero_cl.liquidity.push(1_000_000);
        snap.aero_cl.fee_ppm.push(500);
        snap.aero_cl.fee_cap_ppm.push(4_000);
        snap.aero_cl.tick_spacing.push(100);
        snap.aero_cl.tick_page_range.push(page);
        snap.aero_cl
            .hydrated_word_bounds
            .push(TickWordCoverage::inclusive(-1, 0));

        snap.aero_v2.pool_ids.push(PoolId(1));
        snap.aero_v2
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x44)));
        snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
        snap.aero_v2
            .reserve0
            .push(U256Bytes::from(U256::from(1_000_000u64)));
        snap.aero_v2
            .reserve1
            .push(U256Bytes::from(U256::from(2_000_000u64)));
        snap.aero_v2
            .dec0_scale
            .push(U256Bytes::from(U256::from(10u128.pow(18))));
        snap.aero_v2
            .dec1_scale
            .push(U256Bytes::from(U256::from(10u128.pow(6))));
        snap.aero_v2.fee_ppm.push(3_000);
        snap.aero_v2.fee_cap_ppm.push(10_000);
        snap.validate_invariants().unwrap();
        snap
    }

    #[test]
    fn archive_round_trip_keeps_fee_caps() {
        let snap = capped_snapshot();
        let bytes = snap.to_rkyv_bytes().unwrap();

        let archived = PoolSnapshot::access_archived(&bytes).unwrap();
        let archived_caps = |caps: &[rkyv::rend::u32_le]| -> Vec<u32> {
            caps.iter().map(|cap| cap.to_native()).collect()
        };
        assert_eq!(archived_caps(&archived.aero_cl.fee_cap_ppm), vec![4_000]);
        assert_eq!(archived_caps(&archived.aero_v2.fee_cap_ppm), vec![10_000]);
        assert!(archived.uni_v3.fee_cap_ppm.is_empty());

        let restored = PoolSnapshot::from_rkyv_bytes(&bytes).unwrap();
        assert_eq!(
            restored.aero_cl, snap.aero_cl,
            "CLMM table survives the archive"
        );
        assert_eq!(
            restored.aero_v2, snap.aero_v2,
            "Solidly table survives the archive"
        );
        assert_eq!(restored.aero_cl.replay_fee_ppm(0), Some(4_000));
        assert_eq!(restored.aero_v2.replay_fee_ppm(0), Some(10_000));
        assert_eq!(restored.uni_v3.replay_fee_ppm(0), None);
    }
}
