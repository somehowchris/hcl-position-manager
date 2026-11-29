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

use crate::ids::{AddressBytes, HookPolicy, PoolId, RangeU32, TokenId, U256Bytes};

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
    pub fee_ppm: Vec<u32>,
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
    /// Pool tick spacing.
    pub tick_spacing: Vec<i32>,
    /// Slice range into [`Self::ticks`] covering the hydrated initialized-tick window.
    pub tick_page_range: Vec<RangeU32>,
    /// Authoritative hydrated tick-bitmap word coverage per pool (`R2-M4`).
    pub hydrated_word_bounds: Vec<TickWordCoverage>,
    /// Shared contiguous initialized-tick pages.
    pub ticks: TickPageStore,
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
