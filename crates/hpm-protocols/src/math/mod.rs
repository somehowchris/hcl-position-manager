//! Exact, zero-allocation `U256`/`U512` swap quote & stateful reserve-update engine on
//! [`PoolSnapshot`].
//!
//! Covers all 14 `hpm-pool-state` pool families (`UniV2`, `AeroV2` Volatile + Stable, `UniV3`
//! Q96/Algebra/Ambient/Ekubo, `AeroCl`, `UniV4` / `PancakeSwap` Infinity CL, `CurveNg`
//! v1/NG/Meta/Lending, `Balancer` Weighted/Stable/`StableSurge`/`ReClamm`/`CoW` AMM, `Pendle`,
//! `Erc4626` / LST / Convex, `CurveCrypto` TwoCrypto-NG/TriCrypto-NG, `GyroElliptic` 2/3/E-CLP,
//! `DiscreteBin` LB/Maverick/Infinity Bin, `ProactivePmm` DODO/`WOOFi`, and `ShiftedCp`
//! Fluid/DMM/`SmarDex`/Bancor/Carbon) and exposes:
//! 1. [`quote_pool_swap`]: zero-alloc read-only exact `U256`/`U512` quote on `&PoolSnapshot`.
//! 2. [`apply_pool_swap`]: zero-alloc stateful quote + in-place reserve update on `&mut PoolSnapshot`.
//! 3. [`PoolOverlay`]: sparse stack-backed (`SmallVec`) mutable overlay over `&PoolSnapshot` for
//!    Stage-4 sequential multi-hop/split replay WITHOUT cloning 10k-pool snapshots!
//! 4. [`quote_pool_spot_rate_e18`] & [`estimate_pool_gas`]: Stage-1/Stage-3 routing helpers.

pub mod balancer;
pub mod clmm;
pub mod curve_crypto;
pub mod curve_ng;
pub mod discrete_bin;
pub mod erc4626;
pub mod fixed;
pub mod gyro;
pub mod pendle;
pub mod pmm;
pub mod shifted_cp;
pub mod solidly;
pub mod univ2;
pub mod univ4;

use alloy_primitives::U256;
use hpm_kernel::{KernelMathError, Rounding, mul_div_floor_u128};
use hpm_pool_state::{
    BalancerFlavor, CarbonOrder, ClmmFlavor, ClmmSoA, CurveStableFlavor, DiscreteBinSoA,
    FluidDualCurve, HookPolicy, PmmFlavor, PoolFlags, PoolId, PoolKindTag, PoolSnapshot,
    ShiftedFlavor, SingletonVariant, SolidlyCurveKind, TokenId, U256Bytes, UniV2Flavor,
    VaultPauseState, WooFiSecondBase, WrapperMode,
};
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::balancer::{
    BALANCER_SWAP_GAS, BalancerExtendedView, PreparedBalancerStable, WeightedSwapParams,
    quote_balancer_with_flavor, quote_cow_bpool_exact_in, quote_weighted_exact_in,
};
use crate::math::clmm::{
    AMBIENT_BASE_SWAP_GAS, ClmmFeeSplit, ClmmFlavorExtras, ClmmPoolView, ClmmPostState,
    ComputePostTick, PreparedClmmQ96, PreparedEkuboQ128, SwapDirection,
    quote_clmm_with_flavor_and_protocol_take,
};
use crate::math::curve_crypto::{
    CURVE_CRYPTO_SWAP_GAS, CurveCryptoPoolView, MAX_CRYPTO_COINS, PreparedCurveCrypto,
    quote_curve_crypto_exchange_at_time,
};
use crate::math::curve_ng::{
    CURVE_NG_SWAP_GAS, CurveBasePoolView, CurveNgPoolView, MAX_STACK_COINS, PreparedCurveSwap,
    quote_curve_metapool_underlying, quote_curve_with_flavor,
};
use crate::math::discrete_bin::{
    DiscreteBinOverlayState, DiscreteBinPoolView, DiscreteBinPostState, LiquidityBookTiming,
    PreparedDiscreteBin, quote_discrete_bin_with_fees_mode,
};
use crate::math::erc4626::{
    ERC4626_EDGE_GAS, Erc4626EdgeState, PreparedErc4626, VaultDirection, quote_erc4626_with_mode,
};
use crate::math::fixed::{
    WAD, div_5pow18_u128, mul_div_down, u128_to_u256, u256_to_u128_opt, wide_mul_u128,
};
use crate::math::gyro::{
    GYRO_SWAP_GAS, GyroEParams, GyroPoolView, PreparedGyro, quote_gyro_exact_in,
};
use crate::math::pendle::{
    PENDLE_SWAP_GAS, PendleMarketState, PendleSwapDirection, PreparedPendle,
    quote_pendle_exact_in_with_reserve_fee,
};
use crate::math::pmm::{
    ProactivePmmQuote, ProactivePmmView, WOOFI_SPMM_SWAP_GAS, WooFiTerms, quote_pmm_exact_in,
    quote_woofi_base_to_base,
};
use crate::math::shifted_cp::{
    FluidSplitPolicy, PreparedFluidT1, PreparedShiftedPool, ShiftedCpPoolView, ShiftedCpQuote,
    gas_for_shifted_flavor, quote_carbon_exact_in, quote_fluid_t1_with_policy,
    quote_shifted_cp_exact_in, quote_smardex_exact_in,
};
use crate::math::solidly::{
    SOLIDLY_STABLE_SWAP_GAS, SOLIDLY_VOLATILE_SWAP_GAS, quote_solidly_exact_in,
};
use crate::math::univ2::{UNIV2_SWAP_GAS, quote_univ2_with_flavor};
use crate::math::univ4::{prepare_univ4_with_fees, quote_univ4_with_fees_and_post_tick};

/// Unified exact `U256` swap quote returned across all 14 `hpm-pool-state` pool families.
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
    /// Initialized ticks or discrete bins crossed (`0` for continuous-curve pools).
    pub crossed_ticks: u16,
    /// Estimated execution gas units for this swap leg.
    pub estimated_gas: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CurveBaseBalancesState {
    balances: SmallVec<[U256; MAX_STACK_COINS]>,
    supply: U256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SmarDexReplayState {
    real: [U256; 2],
    fictitious: [U256; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FluidReplayState {
    curves: FluidDualCurve,
    caps: [U256; 2],
}

/// Compact mutable single-pool state held inside [`PoolOverlay`] so Stage-4 sequential replay
/// mutates ONLY touched pools without cloning an entire [`PoolSnapshot`].
///
/// High-frequency pool families (`UniV2`, `AeroV2`, `Clmm`, `ShiftedCp`) remain 100% inline
/// zero-allocation while rare oversized variants are boxed so `size_of::<OverlayPoolState>() <= 72`
/// and `PoolOverlay` stays compact (~1.3 KB on stack instead of ~5.5 KB).
#[derive(Clone, Debug, PartialEq, Eq)]
enum OverlayPoolState {
    UniV2 {
        reserve0_ne: [u8; 16],
        reserve1_ne: [u8; 16],
    },
    AeroV2 {
        reserve0: U256,
        reserve1: U256,
    },
    Clmm {
        sqrt_price_x96: U256,
        liquidity_ne: [u8; 16],
        tick: i32,
    },
    CurveBaseBalances(Box<CurveBaseBalancesState>),
    MultiCoinBalances(Box<SmallVec<[U256; MAX_STACK_COINS]>>),
    Pendle(Box<(PendleMarketState, u8)>),
    Erc4626(Box<Erc4626EdgeState>),
    DiscreteBin(Box<DiscreteBinOverlayState>),
    ProactivePmm(Box<PmmReplayState>),
    ShiftedCp {
        real_r0: U256,
        real_r1: U256,
    },
    SmarDex(Box<SmarDexReplayState>),
    Carbon(Box<[CarbonOrder; 2]>),
    Fluid(Box<FluidReplayState>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PostStateMode {
    Capture,
    Discard,
}

impl PostStateMode {
    const fn compute_post_tick(self) -> ComputePostTick {
        match self {
            Self::Capture => ComputePostTick::Compute,
            Self::Discard => ComputePostTick::Skip,
        }
    }

    const fn discrete_bin_post_state(self) -> DiscreteBinPostState {
        match self {
            Self::Capture => DiscreteBinPostState::Capture,
            Self::Discard => DiscreteBinPostState::Discard,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct SwapEvalOptions {
    fluid_policy: FluidSplitPolicy,
    post_state: PostStateMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PmmReplayState {
    reserve0: U256,
    reserve1: U256,
    r_state: u8,
    guide_price: U256,
    second_base: Option<(U256, U256)>,
}

/// Lightweight sparse mutable overlay over an immutable [`PoolSnapshot`] for Stage-4 exact `U256`
/// sequential replay (`SPEC-06 §5.4` — zero shared-pool double-quoting, zero snapshot cloning!).
///
/// Stack-stores up to 16 touched pools inline via [`SmallVec`], supports optional read-only parent
/// chaining ([`Self::from_parent`] / [`Self::from_parent_for_execution`]) so child overlays extend
/// a committed prefix without cloning, and supports zero-allocation [`Self::reset`] between
/// candidate route replays.
#[derive(Clone, Debug)]
pub struct PoolOverlay<'a> {
    base: &'a PoolSnapshot,
    parent: Option<&'a Self>,
    entries: SmallVec<[(PoolId, OverlayPoolState); 16]>,
    fluid_policy: FluidSplitPolicy,
}

impl<'a> PoolOverlay<'a> {
    /// Creates an empty mutable overlay backed by `base`.
    #[must_use]
    pub fn new(base: &'a PoolSnapshot) -> Self {
        Self {
            base,
            parent: None,
            entries: SmallVec::new(),
            fluid_policy: FluidSplitPolicy::Constrained,
        }
    }

    /// Creates an overlay that checks Fluid caps against the split used on-chain.
    #[must_use]
    pub fn for_execution(base: &'a PoolSnapshot) -> Self {
        Self {
            fluid_policy: FluidSplitPolicy::OnChain,
            ..Self::new(base)
        }
    }

    /// Creates an empty child overlay layered atop immutable `parent` with zero cloning.
    ///
    /// Reads fall through to `parent` (recursively) and then `parent.snapshot()`. Writes mutate
    /// only this child overlay; [`Self::reset`] clears only this child's entries while preserving
    /// its link to `parent`.
    #[must_use]
    pub fn from_parent(parent: &'a Self) -> Self {
        Self {
            base: parent.base,
            parent: Some(parent),
            entries: SmallVec::new(),
            fluid_policy: parent.fluid_policy,
        }
    }

    /// Creates an execution-policy (`FluidSplitPolicy::OnChain`) child overlay layered atop
    /// immutable `parent` with zero cloning.
    #[must_use]
    pub fn from_parent_for_execution(parent: &'a Self) -> Self {
        Self {
            base: parent.base,
            parent: Some(parent),
            entries: SmallVec::new(),
            fluid_policy: FluidSplitPolicy::OnChain,
        }
    }

    /// Clears all mutated pool entries in this overlay (preserving any parent link) so it can be
    /// reused for the next candidate route without re-allocating.
    pub fn reset(&mut self) {
        self.entries.clear();
    }

    /// Returns `true` iff neither this overlay nor any ancestor has mutated pools.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.parent.is_none_or(Self::is_empty)
    }

    /// Returns `true` iff `pool_id` has an active override in this overlay or any ancestor.
    #[must_use]
    pub fn has_override(&self, pool_id: PoolId) -> bool {
        self.find_entry_state(pool_id).is_some()
    }

    /// Number of distinct pools modified directly in this overlay layer so far.
    #[must_use]
    pub fn touched_pool_count(&self) -> usize {
        self.entries.len()
    }

    /// Borrows the underlying immutable [`PoolSnapshot`].
    #[must_use]
    pub const fn snapshot(&self) -> &'a PoolSnapshot {
        self.base
    }

    /// Invokes `f` for every `PoolId` overridden in this overlay or any ancestor.
    pub fn for_each_touched_pool(&self, mut f: impl FnMut(PoolId)) {
        for &(pid, _) in &self.entries {
            f(pid);
        }
        let mut cur = self.parent;
        while let Some(parent) = cur {
            for &(pid, _) in &parent.entries {
                f(pid);
            }
            cur = parent.parent;
        }
    }

    fn quote_swap_with_policy(
        &self,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        amount_in: U256,
        fluid_policy: FluidSplitPolicy,
    ) -> Result<SwapQuote, ProtocolError> {
        if !self.base.curve_ng.pool_ids.is_empty()
            && let Some(transition) = eval_curve_underlying(
                self.base,
                Some(self),
                pool_id,
                [token_in, token_out],
                amount_in,
                PostStateMode::Discard,
            )?
        {
            return Ok(transition.quote);
        }
        let existing = self.find_entry_state(pool_id);
        let (quote, _) = eval_pool_swap(
            self.base,
            existing,
            pool_id,
            token_in,
            token_out,
            amount_in,
            SwapEvalOptions {
                fluid_policy,
                post_state: PostStateMode::Discard,
            },
        )?;
        Ok(quote)
    }

    /// Quotes a swap against the current overlay state WITHOUT committing the state transition.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if the pool is paused, lacks liquidity, exhausts hydrated
    /// ticks/bins, or fails hook/maturity/wrapper guards.
    pub fn quote_swap(
        &self,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        amount_in: U256,
    ) -> Result<SwapQuote, ProtocolError> {
        self.quote_swap_with_policy(pool_id, token_in, token_out, amount_in, self.fluid_policy)
    }

    /// Quotes a swap against the current overlay state with on-chain Fluid split policy
    /// WITHOUT committing the state transition (matching [`quote_pool_swap_for_execution`]).
    ///
    /// # Errors
    ///
    /// Returns the same validation, arithmetic, and liquidity errors as [`Self::quote_swap`].
    pub fn quote_swap_for_execution(
        &self,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        amount_in: U256,
    ) -> Result<SwapQuote, ProtocolError> {
        self.quote_swap_with_policy(
            pool_id,
            token_in,
            token_out,
            amount_in,
            FluidSplitPolicy::OnChain,
        )
    }

    /// Prepares a read-only [`PreparedPoolQuote`] over this overlay's current state using
    /// on-chain Fluid split policy, matching [`PreparedPoolQuote::prepare_for_execution`] on an
    /// equivalently mutated snapshot.
    ///
    /// # Errors
    ///
    /// Returns the same preparation errors as [`PreparedPoolQuote::prepare_for_execution`].
    pub fn prepare_for_execution(
        &self,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
    ) -> Result<PreparedPoolQuote<'_>, ProtocolError> {
        PreparedPoolQuote::prepare_with_overlay(
            self.base,
            Some(self),
            pool_id,
            token_in,
            token_out,
            FluidSplitPolicy::OnChain,
        )
    }

    /// Executes an exact `U256` swap against the overlay and commits the updated reserves /
    /// `sqrtPriceX96` / `liquidity` / bin reserves / vault caps so subsequent legs sharing
    /// `pool_id` see the exact post-trade pool state (eliminating shared-pool double-quoting!).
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
        if !self.base.curve_ng.pool_ids.is_empty()
            && let Some(transition) = eval_curve_underlying(
                self.base,
                Some(self),
                pool_id,
                [token_in, token_out],
                amount_in,
                PostStateMode::Capture,
            )?
        {
            let meta_state = transition
                .meta_state
                .ok_or(ProtocolError::InvalidParameters(
                    "missing Curve metapool post-swap state",
                ))?;
            let base_state = transition
                .base_state
                .ok_or(ProtocolError::InvalidParameters(
                    "missing Curve base pool post-swap state",
                ))?;
            self.set_entry(pool_id, meta_state);
            self.set_entry(transition.base_pool, base_state);
            return Ok(transition.quote);
        }
        let existing_pos = self.entries.iter().position(|(id, _)| *id == pool_id);
        let existing_ref = match existing_pos {
            Some(idx) => self.entries.get(idx).map(|(_, st)| st),
            None => self.find_parent_entry_state(pool_id),
        };
        let (quote, next_state) = eval_pool_swap(
            self.base,
            existing_ref,
            pool_id,
            token_in,
            token_out,
            amount_in,
            SwapEvalOptions {
                fluid_policy: self.fluid_policy,
                post_state: PostStateMode::Capture,
            },
        )?;
        let next_state = next_state.ok_or(ProtocolError::InvalidParameters(
            "missing post-swap overlay state",
        ))?;
        if let Some(idx) = existing_pos {
            if let Some(slot) = self.entries.get_mut(idx) {
                slot.1 = next_state;
            }
        } else {
            self.entries.push((pool_id, next_state));
        }
        Ok(quote)
    }

    /// Effective `(reserve0, reserve1)` for a `UniV2` row.
    #[must_use]
    pub fn uni_v2_reserves(&self, pool_id: PoolId, row: usize) -> Option<(u128, u128)> {
        if let Some(OverlayPoolState::UniV2 {
            reserve0_ne,
            reserve1_ne,
        }) = self.find_entry_state(pool_id)
        {
            return Some((
                u128::from_ne_bytes(*reserve0_ne),
                u128::from_ne_bytes(*reserve1_ne),
            ));
        }
        Some((
            *self.base.uni_v2.reserve0.get(row)?,
            *self.base.uni_v2.reserve1.get(row)?,
        ))
    }

    /// Effective `(offset0, offset1)` TWAMM virtual offsets for a `UniV2` row (`(0, 0)` once the
    /// pool has been mutated in this overlay, matching `apply_pool_swap`).
    #[must_use]
    pub fn uni_v2_twamm_offsets(&self, pool_id: PoolId, row: usize) -> (i128, i128) {
        if self.has_override(pool_id) {
            (0, 0)
        } else {
            self.base.uni_v2.twamm_offsets_at(row)
        }
    }

    /// Effective `(reserve0, reserve1)` for an `AeroV2` row.
    #[must_use]
    pub fn aero_v2_reserves(&self, pool_id: PoolId, row: usize) -> Option<(U256, U256)> {
        if let Some(OverlayPoolState::AeroV2 { reserve0, reserve1 }) =
            self.find_entry_state(pool_id)
        {
            return Some((*reserve0, *reserve1));
        }
        Some((
            self.base.aero_v2.reserve0.get(row)?.to_u256(),
            self.base.aero_v2.reserve1.get(row)?.to_u256(),
        ))
    }

    /// Effective `(sqrt_price_x96, tick, liquidity)` for a `UniV3`, `AeroCl`, or `UniV4` row.
    #[must_use]
    pub fn clmm_state(
        &self,
        pool_id: PoolId,
        kind: PoolKindTag,
        row: usize,
    ) -> Option<(U256, i32, u128)> {
        if let Some(OverlayPoolState::Clmm {
            sqrt_price_x96,
            liquidity_ne,
            tick,
        }) = self.find_entry_state(pool_id)
        {
            return Some((*sqrt_price_x96, *tick, u128::from_ne_bytes(*liquidity_ne)));
        }
        let clmm = match kind {
            PoolKindTag::UniV3 => &self.base.uni_v3,
            PoolKindTag::AeroCl => &self.base.aero_cl,
            PoolKindTag::UniV4 => &self.base.uni_v4.clmm,
            _ => return None,
        };
        Some((
            clmm.sqrt_price_x96.get(row)?.to_u256(),
            *clmm.tick.get(row)?,
            *clmm.liquidity.get(row)?,
        ))
    }

    /// Effective coin balance at `coin_idx` for `CurveNg`, `Balancer`, `CurveCrypto`, or
    /// `GyroElliptic`.
    #[must_use]
    pub fn multi_coin_balance(
        &self,
        pool_id: PoolId,
        kind: PoolKindTag,
        row: usize,
        coin_idx: usize,
    ) -> Option<U256> {
        match self.find_entry_state(pool_id) {
            Some(OverlayPoolState::MultiCoinBalances(bals)) => bals.get(coin_idx).copied(),
            Some(OverlayPoolState::CurveBaseBalances(st)) => st.balances.get(coin_idx).copied(),
            _ => {
                let (range, balances) = match kind {
                    PoolKindTag::CurveNg => (
                        *self.base.curve_ng.coin_range.get(row)?,
                        self.base.curve_ng.balances.as_slice(),
                    ),
                    PoolKindTag::Balancer => (
                        *self.base.balancer.token_range.get(row)?,
                        self.base.balancer.balances.as_slice(),
                    ),
                    PoolKindTag::CurveCrypto => (
                        *self.base.curve_crypto.coin_range.get(row)?,
                        self.base.curve_crypto.balances.as_slice(),
                    ),
                    PoolKindTag::GyroElliptic => (
                        *self.base.gyro.token_range.get(row)?,
                        self.base.gyro.balances.as_slice(),
                    ),
                    _ => return None,
                };
                if coin_idx >= usize::try_from(range.len).ok()? {
                    return None;
                }
                let idx = usize::try_from(range.start).ok()?.checked_add(coin_idx)?;
                balances.get(idx).map(|b| b.to_u256())
            }
        }
    }

    /// Effective coin balances for `CurveNg`, `Balancer`, `CurveCrypto`, or `GyroElliptic`
    /// (inline stack storage for up to 8 coins).
    #[must_use]
    pub fn multi_coin_balances(
        &self,
        pool_id: PoolId,
        kind: PoolKindTag,
        row: usize,
    ) -> Option<SmallVec<[U256; MAX_STACK_COINS]>> {
        match self.find_entry_state(pool_id) {
            Some(OverlayPoolState::MultiCoinBalances(bals)) => {
                Some(SmallVec::from_slice(bals.as_slice()))
            }
            Some(OverlayPoolState::CurveBaseBalances(st)) => {
                Some(SmallVec::from_slice(st.balances.as_slice()))
            }
            _ => {
                let (range, balances) = match kind {
                    PoolKindTag::CurveNg => (
                        *self.base.curve_ng.coin_range.get(row)?,
                        self.base.curve_ng.balances.as_slice(),
                    ),
                    PoolKindTag::Balancer => (
                        *self.base.balancer.token_range.get(row)?,
                        self.base.balancer.balances.as_slice(),
                    ),
                    PoolKindTag::CurveCrypto => (
                        *self.base.curve_crypto.coin_range.get(row)?,
                        self.base.curve_crypto.balances.as_slice(),
                    ),
                    PoolKindTag::GyroElliptic => (
                        *self.base.gyro.token_range.get(row)?,
                        self.base.gyro.balances.as_slice(),
                    ),
                    _ => return None,
                };
                let (start, end) = range_bounds(range).ok()?;
                Some(
                    balances
                        .get(start..end)?
                        .iter()
                        .map(|b| b.to_u256())
                        .collect(),
                )
            }
        }
    }

    /// Effective `(total_pt, total_sy)` for a `Pendle` row.
    #[must_use]
    pub fn pendle_reserves(&self, pool_id: PoolId, row: usize) -> Option<(i128, i128)> {
        if let Some(OverlayPoolState::Pendle(boxed)) = self.find_entry_state(pool_id) {
            return Some((boxed.0.total_pt, boxed.0.total_sy));
        }
        Some((
            *self.base.pendle.total_pt.get(row)?,
            *self.base.pendle.total_sy.get(row)?,
        ))
    }

    /// Effective `(total_assets, total_supply, max_deposit, max_redeem)` for an `Erc4626` row.
    #[must_use]
    pub fn erc4626_amounts(&self, pool_id: PoolId, row: usize) -> Option<(U256, U256, U256, U256)> {
        if let Some(OverlayPoolState::Erc4626(st)) = self.find_entry_state(pool_id) {
            return Some((
                st.total_assets,
                st.total_supply,
                st.max_deposit,
                st.max_redeem,
            ));
        }
        Some((
            self.base.erc4626.total_assets.get(row)?.to_u256(),
            self.base.erc4626.total_supply.get(row)?.to_u256(),
            self.base.erc4626.max_deposit.get(row)?.to_u256(),
            self.base.erc4626.max_redeem.get(row)?.to_u256(),
        ))
    }

    /// Effective `(sum_reserve_x, sum_reserve_y)` across hydrated bins of a `DiscreteBin` row.
    #[must_use]
    pub fn discrete_bin_reserve_sums(&self, pool_id: PoolId, row: usize) -> Option<(u128, u128)> {
        let range = *self.base.discrete_bin.bin_page_range.get(row)?;
        let (bin_ids, bins_x, bins_y) = self.base.discrete_bin.bins.page(range)?;
        let modified = match self.find_entry_state(pool_id) {
            Some(OverlayPoolState::DiscreteBin(st)) if !st.modified_bins.is_empty() => {
                Some(st.modified_bins.as_slice())
            }
            _ => None,
        };
        let mut sum_x = 0u128;
        let mut sum_y = 0u128;
        let Some(mods) = modified else {
            for &bx in bins_x {
                sum_x = sum_x.saturating_add(bx);
            }
            for &by in bins_y {
                sum_y = sum_y.saturating_add(by);
            }
            return Some((sum_x, sum_y));
        };
        if bin_ids.is_sorted_by(|a, b| a < b) {
            if mods.is_sorted_by(|a, b| a.0 < b.0) {
                return Some(merge_discrete_bin_sums_asc(bin_ids, bins_x, bins_y, mods));
            }
            if mods.is_sorted_by(|a, b| a.0 > b.0) {
                return Some(merge_discrete_bin_sums_desc(bin_ids, bins_x, bins_y, mods));
            }
            return Some(merge_discrete_bin_sums_unsorted(
                bin_ids, bins_x, bins_y, mods,
            ));
        }
        for ((&bid, &bx), &by) in bin_ids.iter().zip(bins_x.iter()).zip(bins_y.iter()) {
            let (rx, ry) = mods
                .iter()
                .find(|&&(mbid, _, _)| mbid == bid)
                .map_or((bx, by), |&(_, mx, my)| (mx, my));
            sum_x = sum_x.saturating_add(rx);
            sum_y = sum_y.saturating_add(ry);
        }
        Some((sum_x, sum_y))
    }

    /// Effective `(reserve0, reserve1, second_base_reserve)` for a `ProactivePmm` row.
    #[must_use]
    pub fn pmm_reserves(&self, pool_id: PoolId, row: usize) -> Option<(U256, U256, Option<U256>)> {
        if let Some(OverlayPoolState::ProactivePmm(st)) = self.find_entry_state(pool_id) {
            return Some((st.reserve0, st.reserve1, st.second_base.map(|(r, _)| r)));
        }
        let table = &self.base.proactive_pmm;
        Some((
            table.reserve0.get(row)?.to_u256(),
            table.reserve1.get(row)?.to_u256(),
            table
                .woofi_second_base
                .get(row)
                .and_then(|opt| opt.as_ref().map(|b| b.reserve.to_u256())),
        ))
    }

    /// Effective `([real_r0, real_r1], [max_out_0, max_out_1])` for a `ShiftedCp` row, matching
    /// `apply_pool_swap` across standard `ShiftedCp`, `SmarDex`, `Carbon`, and `Fluid`.
    #[must_use]
    pub fn shifted_cp_reserves_and_limits(
        &self,
        pool_id: PoolId,
        row: usize,
    ) -> Option<([U256; 2], [U256; 2])> {
        let table = &self.base.shifted_cp;
        let base_real = || -> Option<[U256; 2]> {
            Some([
                table.real_r0.get(row)?.to_u256(),
                table.real_r1.get(row)?.to_u256(),
            ])
        };
        let base_limits = || table.output_limits_at(row);
        match self.find_entry_state(pool_id) {
            Some(OverlayPoolState::ShiftedCp { real_r0, real_r1 }) => {
                Some(([*real_r0, *real_r1], base_limits()?))
            }
            Some(OverlayPoolState::SmarDex(st)) => Some((st.real, base_limits()?)),
            Some(OverlayPoolState::Carbon(orders)) => {
                let [first, second] = **orders;
                Some(([U256::from(first.y), U256::from(second.y)], base_limits()?))
            }
            Some(OverlayPoolState::Fluid(st)) => Some((base_real()?, st.caps)),
            _ => Some((base_real()?, base_limits()?)),
        }
    }

    fn set_entry(&mut self, pool_id: PoolId, state: OverlayPoolState) {
        if let Some((_, slot)) = self.entries.iter_mut().find(|(id, _)| *id == pool_id) {
            *slot = state;
        } else {
            self.entries.push((pool_id, state));
        }
    }

    fn find_parent_entry_state(&self, pool_id: PoolId) -> Option<&OverlayPoolState> {
        let mut cur = self.parent;
        while let Some(parent) = cur {
            if let Some((_, state)) = parent.entries.iter().find(|(id, _)| *id == pool_id) {
                return Some(state);
            }
            cur = parent.parent;
        }
        None
    }

    fn find_entry_state(&self, pool_id: PoolId) -> Option<&OverlayPoolState> {
        if let Some((_, state)) = self.entries.iter().find(|(id, _)| *id == pool_id) {
            return Some(state);
        }
        self.find_parent_entry_state(pool_id)
    }
}

/// Quotes an exact `U256` swap on `pool_id` directly against an immutable [`PoolSnapshot`]
/// without mutating state (zero heap allocation for standard `<= 8`-coin pools).
///
/// # Errors
///
/// Returns [`ProtocolError`] on invalid pool/token pairing, zero input, paused pool, insufficient
/// liquidity, hydrated tick/bin-window exhaustion, denied/simulation-bounded v4 hook, expired
/// Pendle market, one-way wrapper reverse redeem, or Curve non-convergence.
pub fn quote_pool_swap(
    snapshot: &PoolSnapshot,
    pool_id: PoolId,
    token_in: TokenId,
    token_out: TokenId,
    amount_in: U256,
) -> Result<SwapQuote, ProtocolError> {
    if let Some(transition) = eval_curve_underlying(
        snapshot,
        None,
        pool_id,
        [token_in, token_out],
        amount_in,
        PostStateMode::Discard,
    )? {
        return Ok(transition.quote);
    }
    let (quote, _) = eval_pool_swap(
        snapshot,
        None,
        pool_id,
        token_in,
        token_out,
        amount_in,
        SwapEvalOptions {
            fluid_policy: FluidSplitPolicy::Constrained,
            post_state: PostStateMode::Discard,
        },
    )?;
    Ok(quote)
}

/// Quotes a snapshot swap for routing, checking Fluid caps against its on-chain split.
///
/// # Errors
///
/// Returns the same validation, arithmetic and liquidity errors as [`quote_pool_swap`].
pub fn quote_pool_swap_for_execution(
    snapshot: &PoolSnapshot,
    pool_id: PoolId,
    token_in: TokenId,
    token_out: TokenId,
    amount_in: U256,
) -> Result<SwapQuote, ProtocolError> {
    if let Some(transition) = eval_curve_underlying(
        snapshot,
        None,
        pool_id,
        [token_in, token_out],
        amount_in,
        PostStateMode::Discard,
    )? {
        return Ok(transition.quote);
    }
    let (quote, _) = eval_pool_swap(
        snapshot,
        None,
        pool_id,
        token_in,
        token_out,
        amount_in,
        SwapEvalOptions {
            fluid_policy: FluidSplitPolicy::OnChain,
            post_state: PostStateMode::Discard,
        },
    )?;
    Ok(quote)
}

/// Quotes AND mutates `snapshot` in place for `pool_id` so subsequent swaps against `snapshot`
/// observe the updated reserves / `sqrtPriceX96` / `liquidity` / bin reserves / vault caps.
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
    if let Some(transition) = eval_curve_underlying(
        snapshot,
        None,
        pool_id,
        [token_in, token_out],
        amount_in,
        PostStateMode::Capture,
    )? {
        let meta_state = transition
            .meta_state
            .ok_or(ProtocolError::InvalidParameters(
                "missing Curve metapool post-swap state",
            ))?;
        let base_state = transition
            .base_state
            .ok_or(ProtocolError::InvalidParameters(
                "missing Curve base pool post-swap state",
            ))?;
        let meta_row = curve_row(snapshot, pool_id)?;
        let base_row = curve_row(snapshot, transition.base_pool)?;
        commit_state_to_snapshot(snapshot, PoolKindTag::CurveNg, meta_row, meta_state)?;
        commit_state_to_snapshot(snapshot, PoolKindTag::CurveNg, base_row, base_state)?;
        return Ok(transition.quote);
    }
    let (quote, next_state) = eval_pool_swap(
        snapshot,
        None,
        pool_id,
        token_in,
        token_out,
        amount_in,
        SwapEvalOptions {
            fluid_policy: FluidSplitPolicy::Constrained,
            post_state: PostStateMode::Capture,
        },
    )?;
    let next_state = next_state.ok_or(ProtocolError::InvalidParameters(
        "missing post-swap overlay state",
    ))?;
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

/// Returns `true` iff `pool_id` benefits from caching a [`PreparedPoolQuote`].
///
/// Matches Curve Stable/Crypto, Balancer Stable/Surge/ReClamm, Pendle logit AMM, Gyroscope
/// 2/3/E-CLP, ERC-4626 vaults/wrappers, `AeroV2` volatile pools, `WooFi` sPMM pools, non-Carbon
/// and fixed-price (`a == 0`) Carbon `ShiftedCp` pools (Fluid DEX T1, `KyberDmm`, `BancorV3`,
/// `SmarDex`), hydrated-bin `DiscreteBin` pools, and hydrated-tick CLMM / `UniV4` / Ekubo pools
/// that amortize non-trivial invariant, reciprocal, dual-root, logit, elliptic, bin-prefix, or
/// tick-ratio setup across repeated read-only quotes. Pools with O(1) direct math (`UniV2`,
/// `AeroV2` stable, `BalancerWeighted`, `CowBPool`, `Dodo` PMM, range `CarbonAsym`, and
/// empty-tick/empty-bin pools) return `false` so callers invoke [`quote_pool_swap_for_execution`]
/// directly.
#[inline]
#[must_use]
pub fn benefits_from_prepared_quote(snapshot: &PoolSnapshot, pool_id: PoolId) -> bool {
    let Some(loc) = snapshot.csr.locator(pool_id) else {
        return false;
    };
    let Ok(row) = usize::try_from(loc.row_index) else {
        return false;
    };
    match loc.protocol_tag {
        PoolKindTag::CurveNg
        | PoolKindTag::CurveCrypto
        | PoolKindTag::Pendle
        | PoolKindTag::GyroElliptic
        | PoolKindTag::Erc4626 => true,
        PoolKindTag::ShiftedCp => snapshot.shifted_cp.flavor.get(row).is_some_and(|&flavor| {
            flavor != ShiftedFlavor::CarbonAsym
                || snapshot
                    .shifted_cp
                    .carbon_orders
                    .get(row)
                    .and_then(|orders| orders.as_ref())
                    .is_some_and(|orders| orders[0].a == 0 || orders[1].a == 0)
        }),
        PoolKindTag::Balancer => {
            snapshot
                .balancer
                .amplification
                .get(row)
                .is_some_and(|&amp| amp > 0)
                || snapshot.balancer.flavor_at(row) == Some(BalancerFlavor::ReClamm)
        }
        PoolKindTag::AeroV2 => {
            snapshot.aero_v2.curve_kind.get(row) == Some(&SolidlyCurveKind::Volatile)
        }
        PoolKindTag::ProactivePmm => {
            snapshot.proactive_pmm.flavor.get(row) == Some(&PmmFlavor::WooFiSpmm)
        }
        PoolKindTag::UniV3 => snapshot
            .uni_v3
            .tick_page_range
            .get(row)
            .is_some_and(|range| range.len > 0),
        PoolKindTag::AeroCl => snapshot
            .aero_cl
            .tick_page_range
            .get(row)
            .is_some_and(|range| range.len > 0),
        PoolKindTag::UniV4 => snapshot
            .uni_v4
            .clmm
            .tick_page_range
            .get(row)
            .is_some_and(|range| range.len > 0),
        PoolKindTag::DiscreteBin => snapshot
            .discrete_bin
            .bin_page_range
            .get(row)
            .is_some_and(|range| range.len > 0),
        PoolKindTag::UniV2 => false,
    }
}

/// Prepared immutable read-only pool quote context bound to `&'a PoolSnapshot`.
///
/// Caches invariant setup (`D`, scaled balances, ramped `A`, `StableSurge` initial imbalance,
/// unpacked `UniV2`/`Balancer` parameters) and lazily caches directional CLMM / `UniV4` / Ekubo
/// tick-ratio lookups across repeated read-only probes for the same
/// `(pool_id, token_in, token_out)`.
///
/// Because this type borrows `&'a PoolSnapshot`, the Rust borrow checker statically forbids
/// reusing a prepared handle across any `&mut PoolSnapshot` mutation.
#[derive(Debug)]
pub struct PreparedPoolQuote<'a> {
    inner: PreparedPoolQuoteInner<'a>,
}

#[derive(Debug)]
struct PreparedUniV2State {
    pool_id: PoolId,
    r0: U256,
    r1: U256,
    direction: SwapDirection,
    fee_ppm_01: u32,
    fee_ppm_10: u32,
    flavor: UniV2Flavor,
    twamm_off0: i128,
    twamm_off1: i128,
    estimated_gas: u64,
}

const WAD_U64: u64 = 1_000_000_000_000_000_000;
const FIVE_POW_18_U128: u128 = 3_814_697_265_625;

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// Granlund-Montgomery branchless `u128` divider for `d = 2^pre_shift * d_odd` (`d_odd < 2^127`).
#[derive(Clone, Copy, Debug)]
struct MagicDiv128 {
    mul: u128,
    pre_shift: u8,
    post_shift: u8,
}

impl MagicDiv128 {
    fn from_parts(pre_shift: u32, d_odd: u128) -> Option<Self> {
        if pre_shift >= 128 || d_odd == 0 || (d_odd & 1) == 0 || d_odd >= (1u128 << 127) {
            return None;
        }
        let pre = u8::try_from(pre_shift).ok()?;
        if d_odd == 1 {
            return Some(Self {
                mul: 0,
                pre_shift: pre,
                post_shift: 0,
            });
        }
        let l = 128u32.wrapping_sub(d_odd.leading_zeros());
        let num = U256::ONE << usize::try_from(128u32.wrapping_add(l)).ok()?;
        let mul =
            u256_to_u128_opt((num / U256::from(d_odd)) + U256::ONE - (U256::ONE << 128usize))?;
        Some(Self {
            mul,
            pre_shift: pre,
            post_shift: u8::try_from(l.wrapping_sub(1)).ok()?,
        })
    }

    fn new(d: u128) -> Option<Self> {
        (d != 0).then(|| Self::from_parts(d.trailing_zeros(), d >> d.trailing_zeros()))?
    }

    fn pow10(exp: u32) -> Option<Self> {
        Self::from_parts(exp, 5u128.checked_pow(exp)?)
    }

    #[expect(
        clippy::inline_always,
        reason = "hot branchless reciprocal multiply-shift"
    )]
    #[inline(always)]
    fn div_shifted(self, s: u128) -> u128 {
        if self.mul == 0 {
            return s;
        }
        let t = wide_mul_u128(s, self.mul).0;
        t.wrapping_add(s.wrapping_sub(t) >> 1) >> u32::from(self.post_shift)
    }

    #[expect(
        clippy::inline_always,
        reason = "hot branchless reciprocal multiply-shift"
    )]
    #[inline(always)]
    fn div_u128(self, n: u128) -> u128 {
        self.div_shifted(n >> u32::from(self.pre_shift))
    }

    #[expect(
        clippy::inline_always,
        reason = "hot branchless reciprocal multiply-shift"
    )]
    #[inline(always)]
    fn div_u256_checked(self, hi: u128, lo: u128) -> Option<u128> {
        let sh = u32::from(self.pre_shift);
        let (s_hi, s_lo) = if sh == 0 {
            (hi, lo)
        } else {
            (hi >> sh, (lo >> sh) | (hi << 128u32.wrapping_sub(sh)))
        };
        (s_hi == 0).then(|| self.div_shifted(s_lo))
    }
}

#[derive(Clone, Copy, Debug)]
enum Pow10Scale {
    Mul(u64),
    Div(MagicDiv128),
}

impl Pow10Scale {
    fn from_diff(num_exp: u32, den_exp: u32) -> Option<Self> {
        if num_exp >= den_exp {
            Some(Self::Mul(10u64.checked_pow(num_exp.wrapping_sub(den_exp))?))
        } else {
            Some(Self::Div(MagicDiv128::pow10(
                den_exp.wrapping_sub(num_exp),
            )?))
        }
    }

    #[inline]
    fn apply_u128(self, v: u128) -> Option<u128> {
        match self {
            Self::Mul(1) => Some(v),
            Self::Mul(m) => v.checked_mul(u128::from(m)),
            Self::Div(div) => Some(div.div_u128(v)),
        }
    }
}

#[expect(clippy::inline_always, reason = "hot WAD fee multiply-shift helper")]
#[inline(always)]
fn mul_wad_direct(a: u128, b: u64, rounding: Rounding) -> Option<u128> {
    let (hi, lo) = wide_mul_u128(a, u128::from(b));
    if (hi >> 18) != 0 {
        return None;
    }
    let shifted = (lo >> 18) | (hi << 110);
    let q = div_5pow18_u128(shifted);
    if rounding == Rounding::Down
        || ((lo & ((1u128 << 18) - 1)) == 0 && q.wrapping_mul(FIVE_POW_18_U128) == shifted)
    {
        Some(q)
    } else {
        q.checked_add(1)
    }
}

#[inline]
fn fast_mul_div_floor_u128(a: u128, b: u128, d: u128) -> Option<u128> {
    a.checked_mul(b)
        .map_or_else(|| mul_div_floor_u128(a, b, d).ok(), |p| p.checked_div(d))
}

const fn liq_err(detail: &'static str) -> ProtocolError {
    ProtocolError::InsufficientLiquidity {
        pool_id: None,
        detail,
    }
}

#[derive(Debug)]
enum PreparedWooFiMode {
    SellBase {
        price: u128,
        max_pb: u128,
        gamma_div: MagicDiv128,
        quote_scale: Pow10Scale,
        out_div: MagicDiv128,
    },
    SellQuote {
        max_notional: u128,
        scale_num: u128,
        price_den: u128,
        gamma_div: MagicDiv128,
        price_div: MagicDiv128,
        out_div: MagicDiv128,
    },
}

#[derive(Debug)]
struct PreparedWooFi {
    reserve_out: u128,
    fee_wad: u64,
    spread: u64,
    coeff: u64,
    max_gamma: u64,
    mode: PreparedWooFiMode,
}

impl PreparedWooFi {
    fn try_prepare(view: &ProactivePmmView, direction: SwapDirection) -> Option<Self> {
        let terms = view.woofi?;
        let fee_wad_u128 = terms.fee_rate_e5.map_or_else(
            || u128::from(view.lp_fee_e18).wrapping_add(u128::from(view.mt_fee_e18)),
            |rate| u128::from(rate).wrapping_mul(10_000_000_000_000u128),
        );
        if view.guide_price_e18.is_zero() || fee_wad_u128 >= WAD_U128 {
            return None;
        }
        let fee_wad = u64::try_from(fee_wad_u128).ok()?;
        let (bd, qd, od) = (
            u32::from(terms.base_decimals),
            u32::from(terms.quote_decimals),
            u32::from(terms.oracle_decimals),
        );
        let _ = (
            10u64.checked_pow(bd)?,
            10u64.checked_pow(qd)?,
            10u64.checked_pow(od)?,
        );
        let (r0, r1, price) = (
            u256_to_u128_opt(view.reserve0)?,
            u256_to_u128_opt(view.reserve1)?,
            u256_to_u128_opt(view.guide_price_e18)?,
        );
        let exp_bo = bd.checked_add(od)?;
        let (reserve_out, mode) = match direction {
            SwapDirection::ZeroForOne => {
                let max_pb = match terms.max_notional_swap {
                    None => u128::MAX,
                    Some(max_u256) if qd < exp_bo => {
                        let d = 10u128.checked_pow(exp_bo.wrapping_sub(qd))?;
                        u256_to_u128_opt(max_u256)
                            .and_then(|m| m.checked_add(1)?.checked_mul(d))
                            .map_or(u128::MAX, |p| p.wrapping_sub(1))
                    }
                    Some(max_u256) => {
                        let m = 10u128.checked_pow(qd.wrapping_sub(exp_bo))?;
                        u256_to_u128_opt(max_u256 / U256::from(m)).unwrap_or(u128::MAX)
                    }
                };
                (
                    r1,
                    PreparedWooFiMode::SellBase {
                        price,
                        max_pb,
                        gamma_div: MagicDiv128::pow10(exp_bo)?,
                        quote_scale: Pow10Scale::from_diff(qd, od)?,
                        out_div: MagicDiv128::pow10(18u32.checked_add(bd)?)?,
                    },
                )
            }
            SwapDirection::OneForZero => {
                let full_scale = 10u128.checked_pow(exp_bo)?;
                let g = gcd_u128(full_scale, price);
                let (scale_num, price_den) = (full_scale / g, price / g);
                (
                    r0,
                    PreparedWooFiMode::SellQuote {
                        max_notional: terms
                            .max_notional_swap
                            .map_or(u128::MAX, |m| u256_to_u128_opt(m).unwrap_or(u128::MAX)),
                        scale_num,
                        price_den,
                        gamma_div: MagicDiv128::pow10(qd)?,
                        price_div: MagicDiv128::new(price_den)?,
                        out_div: MagicDiv128::pow10(18u32.checked_add(qd)?)?,
                    },
                )
            }
        };
        Some(Self {
            reserve_out,
            fee_wad,
            spread: view.spread_e18,
            coeff: view.coeff_e18,
            max_gamma: view.max_gamma_e18,
            mode,
        })
    }

    #[inline]
    fn swap_factor(
        &self,
        gamma_in: u128,
        gamma_div: MagicDiv128,
    ) -> Option<Result<u64, ProtocolError>> {
        let (g_hi, g_lo) = wide_mul_u128(gamma_in, u128::from(self.coeff));
        let gamma = gamma_div.div_u256_checked(g_hi, g_lo)?;
        if gamma > u128::from(self.max_gamma) {
            return Some(Err(liq_err("WooPPV2 gamma exceeds maxGamma")));
        }
        let price_factor = WAD_U64.saturating_sub(u64::try_from(gamma).ok()?);
        Some(match price_factor.checked_sub(self.spread) {
            Some(sf) if price_factor != 0 => Ok(sf),
            _ => Err(liq_err(
                "WooPPV2 spread + gamma exceeds available price impact",
            )),
        })
    }

    #[inline]
    fn finish_out(
        &self,
        scaled: u128,
        sf: u64,
        out_div: MagicDiv128,
    ) -> Option<Result<u128, ProtocolError>> {
        let (o_hi, o_lo) = wide_mul_u128(scaled, u128::from(sf));
        let out = out_div.div_u256_checked(o_hi, o_lo)?;
        Some(if out > self.reserve_out {
            Err(liq_err("WooPPV2 output or fees exceed recorded reserves"))
        } else {
            Ok(out)
        })
    }

    #[inline]
    fn fee_down(&self, base: u128) -> Option<u128> {
        if self.fee_wad == 0 {
            Some(0)
        } else {
            mul_wad_direct(base, self.fee_wad, Rounding::Down)
        }
    }

    #[inline]
    fn try_quote(&self, amount_in: U256) -> Option<Result<(U256, U256), ProtocolError>> {
        if amount_in.is_zero() {
            return Some(Err(ProtocolError::ZeroInputAmount));
        }
        let amt = u256_to_u128_opt(amount_in)?;
        match self.mode {
            PreparedWooFiMode::SellBase {
                price,
                max_pb,
                gamma_div,
                quote_scale,
                out_div,
            } => {
                let pb = amt.checked_mul(price)?;
                if pb > max_pb {
                    return Some(Err(liq_err("WooPPV2 notional exceeds maxNotionalSwap")));
                }
                let sf = match self.swap_factor(pb, gamma_div)? {
                    Ok(sf) => sf,
                    Err(e) => return Some(Err(e)),
                };
                let gross = match self.finish_out(quote_scale.apply_u128(pb)?, sf, out_div)? {
                    Ok(g) => g,
                    Err(e) => return Some(Err(e)),
                };
                let fee = self.fee_down(gross)?;
                Some(Ok((
                    u128_to_u256(gross.wrapping_sub(fee)),
                    u128_to_u256(fee),
                )))
            }
            PreparedWooFiMode::SellQuote {
                max_notional,
                scale_num,
                price_den,
                gamma_div,
                price_div,
                out_div,
            } => {
                let fee = self.fee_down(amt)?;
                let net = amt.wrapping_sub(fee);
                if net > max_notional {
                    return Some(Err(liq_err("WooPPV2 notional exceeds maxNotionalSwap")));
                }
                let sf = match self.swap_factor(net, gamma_div)? {
                    Ok(sf) => sf,
                    Err(e) => return Some(Err(e)),
                };
                let scaled_base = if let Some(prod) = net.checked_mul(scale_num) {
                    price_div.div_u128(prod)
                } else {
                    let (hi, lo) = wide_mul_u128(net, scale_num);
                    match price_div.div_u256_checked(hi, lo) {
                        Some(q) => q,
                        None => mul_div_floor_u128(net, scale_num, price_den).ok()?,
                    }
                };
                let out = match self.finish_out(scaled_base, sf, out_div)? {
                    Ok(o) => o,
                    Err(e) => return Some(Err(e)),
                };
                Some(Ok((u128_to_u256(out), u128_to_u256(fee))))
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ConstProdFee {
    AeroPpm(u32),
    ReClammWad(u64),
}

#[derive(Debug)]
struct PreparedConstProd {
    eff_in: u128,
    eff_out: u128,
    real_out: u128,
    fee: ConstProdFee,
}

impl PreparedConstProd {
    fn try_aero_volatile(r_in: U256, r_out: U256, fee_ppm: u32) -> Option<Self> {
        let (eff_in, eff_out) = (u256_to_u128_opt(r_in)?, u256_to_u128_opt(r_out)?);
        (eff_in > 0 && eff_out > 0 && fee_ppm < 1_000_000).then_some(Self {
            eff_in,
            eff_out,
            real_out: eff_out,
            fee: ConstProdFee::AeroPpm(fee_ppm),
        })
    }

    fn try_reclamm(ri: U256, ro: U256, vi: U256, vo: U256, fee_wad: u64) -> Option<Self> {
        let (eff_in, real_out) = (
            u256_to_u128_opt(ri)?.checked_add(u256_to_u128_opt(vi)?)?,
            u256_to_u128_opt(ro)?,
        );
        let eff_out = real_out.checked_add(u256_to_u128_opt(vo)?)?;
        (fee_wad < WAD_U64 && real_out > 0 && eff_in > 0 && eff_out > 0).then_some(Self {
            eff_in,
            eff_out,
            real_out,
            fee: ConstProdFee::ReClammWad(fee_wad),
        })
    }

    #[inline]
    fn try_quote(&self, amount_in: U256) -> Option<Result<(U256, U256), ProtocolError>> {
        if amount_in.is_zero() {
            return Some(Err(ProtocolError::ZeroInputAmount));
        }
        let amt = u256_to_u128_opt(amount_in)?;
        let (fee, detail) = match self.fee {
            ConstProdFee::AeroPpm(ppm) => (
                if ppm == 0 {
                    0
                } else {
                    amt.checked_mul(u128::from(ppm))? / 1_000_000u128
                },
                "Solidly volatile swap cannot drain entire reserve",
            ),
            ConstProdFee::ReClammWad(wad) => (
                if wad == 0 {
                    0
                } else {
                    mul_wad_direct(amt, wad, Rounding::Up)?
                },
                "ReClamm output exceeds real withdrawable reserve",
            ),
        };
        let dx_net = amt.wrapping_sub(fee);
        if dx_net == 0 {
            return Some(Ok((U256::ZERO, u128_to_u256(fee))));
        }
        let out = fast_mul_div_floor_u128(dx_net, self.eff_out, self.eff_in.checked_add(dx_net)?)?;
        if out >= self.real_out {
            return Some(Err(liq_err(detail)));
        }
        Some(Ok((u128_to_u256(out), u128_to_u256(fee))))
    }
}

#[derive(Debug)]
struct PreparedCarbon {
    target_y: u128,
    source_y: u128,
    b_sq_lo: u128,
    b_sq_hi: u64,
    fee_factor_ppm: u64,
}

impl PreparedCarbon {
    fn try_prepare(
        orders: [CarbonOrder; 2],
        strategy_id: U256,
        fee_ppm: u32,
        direction: SwapDirection,
    ) -> Option<Self> {
        let [o0, o1] = orders;
        let (source, target) = match direction {
            SwapDirection::ZeroForOne => (o0, o1),
            SwapDirection::OneForZero => (o1, o0),
        };
        if strategy_id.is_zero()
            || fee_ppm >= 1_000_000
            || target.y == 0
            || target.y > target.z
            || target.a != 0
            || target.b == 0
            || target.b >= (1u128 << 96)
        {
            return None;
        }
        let (b_sq_hi, b_sq_lo) = wide_mul_u128(target.b, target.b);
        Some(Self {
            target_y: target.y,
            source_y: source.y,
            b_sq_lo,
            b_sq_hi: u64::try_from(b_sq_hi).ok()?,
            fee_factor_ppm: u64::from(1_000_000u32.wrapping_sub(fee_ppm)),
        })
    }

    #[inline]
    fn try_quote(&self, amount_in: U256) -> Option<Result<(U256, U256), ProtocolError>> {
        if amount_in.is_zero() {
            return Some(Err(ProtocolError::ZeroInputAmount));
        }
        let dx = u256_to_u128_opt(amount_in)?;
        let (lo_hi, lo_lo) = wide_mul_u128(dx, self.b_sq_lo);
        let (hi_hi, hi_lo) = wide_mul_u128(dx, u128::from(self.b_sq_hi));
        let (mid, carry) = lo_hi.overflowing_add(hi_lo);
        let top = hi_hi.wrapping_add(u128::from(carry));
        let gross = (lo_lo >> 96) | (mid << 32);
        if top != 0 || (mid >> 96) != 0 || gross > self.target_y {
            return Some(Err(liq_err(
                "Carbon output exceeds the target order's inventory",
            )));
        }
        let _ = self.source_y.checked_add(dx)?;
        let amount_out = if self.fee_factor_ppm == 1_000_000 {
            gross
        } else if let Some(p) = gross.checked_mul(u128::from(self.fee_factor_ppm)) {
            p / 1_000_000u128
        } else {
            let (p_hi, p_lo) = wide_mul_u128(gross, u128::from(self.fee_factor_ppm));
            if (p_hi >> 6) != 0 {
                return None;
            }
            ((p_lo >> 6) | (p_hi << 122)) / 15_625u128
        };
        Some(Ok((
            u128_to_u256(amount_out),
            u128_to_u256(gross.wrapping_sub(amount_out)),
        )))
    }
}

#[derive(Debug)]
enum PreparedDirectKernel {
    Erc4626(Box<PreparedErc4626>),
    FluidT1(Box<PreparedFluidT1>),
    ShiftedPool(Box<PreparedShiftedPool>),
    WooFi(Box<PreparedWooFi>),
    ConstProd(PreparedConstProd),
    Carbon(PreparedCarbon),
}

#[derive(Debug)]
enum PreparedPoolQuoteInner<'a> {
    UniV2(Box<PreparedUniV2State>),
    CurveNg {
        pool_id: PoolId,
        prepared: Box<PreparedCurveSwap>,
        estimated_gas: u64,
    },
    DirectFast {
        snapshot: &'a PoolSnapshot,
        overlay: Option<&'a PoolOverlay<'a>>,
        pool_id: PoolId,
        pool_kind: PoolKindTag,
        token_in: TokenId,
        token_out: TokenId,
        fluid_policy: FluidSplitPolicy,
        kernel: PreparedDirectKernel,
        estimated_gas: u64,
    },
    BalancerStable {
        pool_id: PoolId,
        prepared: Box<PreparedBalancerStable>,
        estimated_gas: u64,
    },
    BalancerWeighted {
        pool_id: PoolId,
        params: Box<WeightedSwapParams>,
        is_cow: bool,
        estimated_gas: u64,
    },
    CurveCrypto {
        pool_id: PoolId,
        prepared: Box<PreparedCurveCrypto>,
        estimated_gas: u64,
    },
    Pendle {
        pool_id: PoolId,
        prepared: Box<PreparedPendle>,
        estimated_gas: u64,
    },
    Gyro {
        pool_id: PoolId,
        prepared: Box<PreparedGyro>,
        estimated_gas: u64,
    },
    ClmmQ96 {
        snapshot: &'a PoolSnapshot,
        pool_id: PoolId,
        pool_kind: PoolKindTag,
        prepared: Box<PreparedClmmQ96<'a>>,
    },
    EkuboQ128 {
        snapshot: &'a PoolSnapshot,
        pool_id: PoolId,
        pool_kind: PoolKindTag,
        prepared: Box<PreparedEkuboQ128<'a>>,
    },
    DiscreteBin {
        snapshot: &'a PoolSnapshot,
        pool_id: PoolId,
        prepared: Box<PreparedDiscreteBin<'a>>,
    },
    Fallback {
        snapshot: &'a PoolSnapshot,
        overlay: Option<&'a PoolOverlay<'a>>,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        fluid_policy: FluidSplitPolicy,
    },
}

impl<'a> PreparedPoolQuote<'a> {
    /// Prepares a read-only pool quote handle matching [`quote_pool_swap`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if the pool is unknown, paused, lacks the token pair, or fails
    /// static family preparation (e.g. denied/simulation-bounded v4 hook or invalid parameters).
    pub fn prepare(
        snapshot: &'a PoolSnapshot,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
    ) -> Result<Self, ProtocolError> {
        Self::prepare_with_overlay(
            snapshot,
            None,
            pool_id,
            token_in,
            token_out,
            FluidSplitPolicy::Constrained,
        )
    }

    /// Prepares a read-only pool quote handle matching [`quote_pool_swap_for_execution`].
    ///
    /// # Errors
    ///
    /// Returns the same preparation errors as [`Self::prepare`].
    pub fn prepare_for_execution(
        snapshot: &'a PoolSnapshot,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
    ) -> Result<Self, ProtocolError> {
        Self::prepare_with_overlay(
            snapshot,
            None,
            pool_id,
            token_in,
            token_out,
            FluidSplitPolicy::OnChain,
        )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "closed dispatch preparing reusable read-only quote contexts across pool families"
    )]
    fn prepare_with_overlay(
        snapshot: &'a PoolSnapshot,
        overlay: Option<&'a PoolOverlay<'a>>,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        fluid_policy: FluidSplitPolicy,
    ) -> Result<Self, ProtocolError> {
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
        let row = usize::try_from(locator.row_index)
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let tokens =
            snapshot
                .csr
                .tokens_for_pool(pool_id)
                .ok_or(ProtocolError::InvalidParameters(
                    "missing CSR tokens for PoolId",
                ))?;

        // Never cache coupled Curve metapool-underlying transitions across meta + base pools.
        if locator.protocol_tag == PoolKindTag::CurveNg
            && snapshot.curve_ng.flavor_at(row) == Some(CurveStableFlavor::MetaPool)
            && !(snapshot
                .venue_meta(pool_id)
                .is_none_or(|m| m.wire_abi != hpm_domain::SwapWireAbi::CurveUnderlying)
                && tokens.len() == 2
                && tokens.contains(&token_in)
                && tokens.contains(&token_out))
        {
            return Ok(Self {
                inner: PreparedPoolQuoteInner::Fallback {
                    snapshot,
                    overlay,
                    pool_id,
                    token_in,
                    token_out,
                    fluid_policy,
                },
            });
        }

        let idx_in = tokens
            .iter()
            .position(|&t| t == token_in)
            .ok_or(ProtocolError::InvalidParameters("token_in not in pool"))?;
        let idx_out = tokens
            .iter()
            .position(|&t| t == token_out)
            .ok_or(ProtocolError::InvalidParameters("token_out not in pool"))?;
        let override_state = overlay.and_then(|ov| ov.find_entry_state(pool_id));
        let direct_or_fallback = |kernel: Option<PreparedDirectKernel>, fallback_gas: u64| {
            kernel.map_or_else(
                || PreparedPoolQuoteInner::Fallback {
                    snapshot,
                    overlay,
                    pool_id,
                    token_in,
                    token_out,
                    fluid_policy,
                },
                |kernel| PreparedPoolQuoteInner::DirectFast {
                    snapshot,
                    overlay,
                    pool_id,
                    pool_kind: locator.protocol_tag,
                    token_in,
                    token_out,
                    fluid_policy,
                    kernel,
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, fallback_gas),
                },
            )
        };

        let inner = match locator.protocol_tag {
            PoolKindTag::UniV2 => {
                let direction = pair_direction(idx_in, idx_out)?;
                let (r0, r1, is_overlay) =
                    match override_state {
                        Some(OverlayPoolState::UniV2 {
                            reserve0_ne,
                            reserve1_ne,
                        }) => (
                            u128::from_ne_bytes(*reserve0_ne),
                            u128::from_ne_bytes(*reserve1_ne),
                            true,
                        ),
                        _ => (
                            snapshot.uni_v2.reserve0.get(row).copied().ok_or(
                                ProtocolError::InvalidParameters("UniV2 row out of bounds"),
                            )?,
                            snapshot.uni_v2.reserve1.get(row).copied().ok_or(
                                ProtocolError::InvalidParameters("UniV2 row out of bounds"),
                            )?,
                            false,
                        ),
                    };
                let fee_ppm_01 = snapshot
                    .uni_v2
                    .fee_ppm_01_at(row)
                    .ok_or(ProtocolError::InvalidParameters("UniV2 fee missing"))?;
                let fee_ppm_10 = snapshot
                    .uni_v2
                    .fee_ppm_10_at(row)
                    .ok_or(ProtocolError::InvalidParameters("UniV2 fee_10 missing"))?;
                let flavor = snapshot
                    .uni_v2
                    .flavor_at(row)
                    .unwrap_or(UniV2Flavor::Standard);
                let (twamm_off0, twamm_off1) = if is_overlay {
                    (0i128, 0i128)
                } else {
                    snapshot.uni_v2.twamm_offsets_at(row)
                };
                let row_gas =
                    u64::from(snapshot.uni_v2.gas_overhead.get(row).copied().unwrap_or(0));
                let fallback_gas = if row_gas > 0 { row_gas } else { UNIV2_SWAP_GAS };
                PreparedPoolQuoteInner::UniV2(Box::new(PreparedUniV2State {
                    pool_id,
                    r0: U256::from(r0),
                    r1: U256::from(r1),
                    direction,
                    fee_ppm_01,
                    fee_ppm_10,
                    flavor,
                    twamm_off0,
                    twamm_off1,
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, fallback_gas),
                }))
            }
            PoolKindTag::UniV3 => prepare_clmm_quote_inner(
                snapshot,
                overlay,
                override_state,
                &snapshot.uni_v3,
                PoolKindTag::UniV3,
                pool_id,
                row,
                pair_direction(idx_in, idx_out)?,
                (token_in, token_out, fluid_policy),
                None,
            )?,
            PoolKindTag::AeroCl => prepare_clmm_quote_inner(
                snapshot,
                overlay,
                override_state,
                &snapshot.aero_cl,
                PoolKindTag::AeroCl,
                pool_id,
                row,
                pair_direction(idx_in, idx_out)?,
                (token_in, token_out, fluid_policy),
                None,
            )?,
            PoolKindTag::UniV4 => {
                let key = snapshot
                    .uni_v4
                    .pool_keys
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters("UniV4 pool_key missing"))?;
                let policy = snapshot.uni_v4.hook_policy.get(row).copied().ok_or(
                    ProtocolError::InvalidParameters("UniV4 hook_policy missing"),
                )?;
                let variant = snapshot
                    .uni_v4
                    .singleton_variant_at(row)
                    .unwrap_or(SingletonVariant::UniV4);
                let effective_fee = snapshot
                    .uni_v4
                    .live_lp_fee_ppm_at(row)
                    .ok_or(ProtocolError::InvalidParameters("UniV4 fee_ppm missing"))?;
                let direction = pair_direction(idx_in, idx_out)?;
                let protocol_fee = directional_fee_at(
                    direction,
                    row,
                    &snapshot.uni_v4.protocol_fee_01_ppm,
                    &snapshot.uni_v4.protocol_fee_10_ppm,
                );
                prepare_clmm_quote_inner(
                    snapshot,
                    overlay,
                    override_state,
                    &snapshot.uni_v4.clmm,
                    PoolKindTag::UniV4,
                    pool_id,
                    row,
                    direction,
                    (token_in, token_out, fluid_policy),
                    Some((key, policy, variant, effective_fee, protocol_fee)),
                )?
            }
            PoolKindTag::CurveNg => {
                let (balances, rates) = curve_columns(&snapshot.curve_ng, row, override_state)?;
                let flavor = snapshot
                    .curve_ng
                    .flavor_at(row)
                    .unwrap_or(CurveStableFlavor::StableNg);
                let a_precision = snapshot.curve_ng.a_precision_at(row).unwrap_or(100);
                let base_vp = snapshot
                    .curve_ng
                    .base_virtual_price_at(row)
                    .map(U256Bytes::to_u256);
                let view = curve_view(snapshot, row, &balances, &rates)?;
                let prepared = PreparedCurveSwap::prepare(
                    &view,
                    flavor,
                    a_precision,
                    base_vp,
                    (idx_in, idx_out),
                    Rounding::Up,
                )?;
                PreparedPoolQuoteInner::CurveNg {
                    pool_id,
                    prepared: Box::new(prepared),
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, CURVE_NG_SWAP_GAS),
                }
            }
            PoolKindTag::Balancer => {
                let range = snapshot.balancer.token_range.get(row).copied().ok_or(
                    ProtocolError::InvalidParameters("Balancer token_range missing"),
                )?;
                let (start, end) = range_bounds(range)?;
                let balances: SmallVec<[U256; MAX_STACK_COINS]> =
                    if let Some(OverlayPoolState::MultiCoinBalances(b)) = override_state {
                        SmallVec::from_slice(b.as_slice())
                    } else {
                        snapshot
                            .balancer
                            .balances
                            .get(start..end)
                            .ok_or(ProtocolError::InvalidParameters(
                                "Balancer balances out of bounds",
                            ))?
                            .iter()
                            .map(|b| b.to_u256())
                            .collect()
                    };
                if balances.len() != tokens.len() {
                    return Err(ProtocolError::InvalidParameters(
                        "Balancer balances must match swap tokens",
                    ));
                }
                let weights: SmallVec<[U256; MAX_STACK_COINS]> = snapshot
                    .balancer
                    .weights_wad
                    .get(start..end)
                    .unwrap_or_default()
                    .iter()
                    .map(|weight| weight.to_u256())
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
                let flavor = snapshot
                    .balancer
                    .flavor_at(row)
                    .ok_or(ProtocolError::InvalidParameters("Balancer flavor missing"))?;
                let estimated_gas = estimate_pool_gas(snapshot, pool_id, 0, BALANCER_SWAP_GAS);
                match flavor {
                    BalancerFlavor::Weighted | BalancerFlavor::CowBPool => {
                        let balance_in = balances.get(idx_in).copied().ok_or(
                            ProtocolError::InvalidParameters("Balancer idx_in out of bounds"),
                        )?;
                        let balance_out = balances.get(idx_out).copied().ok_or(
                            ProtocolError::InvalidParameters("Balancer idx_out out of bounds"),
                        )?;
                        let weight_in = weights.get(idx_in).copied().ok_or(
                            ProtocolError::InvalidParameters("Balancer weight_in out of bounds"),
                        )?;
                        let weight_out = weights.get(idx_out).copied().ok_or(
                            ProtocolError::InvalidParameters("Balancer weight_out out of bounds"),
                        )?;
                        let scale_in =
                            scales
                                .get(idx_in)
                                .copied()
                                .ok_or(ProtocolError::InvalidParameters(
                                    "Balancer scale_in out of bounds",
                                ))?;
                        let scale_out = scales.get(idx_out).copied().ok_or(
                            ProtocolError::InvalidParameters("Balancer scale_out out of bounds"),
                        )?;
                        PreparedPoolQuoteInner::BalancerWeighted {
                            pool_id,
                            params: Box::new(WeightedSwapParams {
                                balance_in,
                                weight_in,
                                scale_in,
                                balance_out,
                                weight_out,
                                scale_out,
                                swap_fee_wad,
                            }),
                            is_cow: flavor == BalancerFlavor::CowBPool,
                            estimated_gas,
                        }
                    }
                    BalancerFlavor::Stable | BalancerFlavor::StableSurge => {
                        let amp_precision = snapshot.balancer.amp_precision_at(row).unwrap_or(1);
                        let max_surge_fee_wad = snapshot
                            .balancer
                            .max_surge_fee_wad
                            .get(row)
                            .copied()
                            .unwrap_or(0);
                        let surge_threshold_wad = snapshot
                            .balancer
                            .surge_threshold_wad
                            .get(row)
                            .copied()
                            .unwrap_or(0);
                        let ext_view = BalancerExtendedView {
                            flavor,
                            balances: &balances,
                            weights_wad: &weights,
                            scaling_factors: &scales,
                            swap_fee_wad,
                            amplification,
                            amp_precision,
                            max_surge_fee_wad,
                            surge_threshold_wad,
                            virtual_balance_0: U256::ZERO,
                            virtual_balance_1: U256::ZERO,
                        };
                        let prepared = PreparedBalancerStable::prepare(&ext_view, idx_in, idx_out)?;
                        PreparedPoolQuoteInner::BalancerStable {
                            pool_id,
                            prepared: Box::new(prepared),
                            estimated_gas,
                        }
                    }
                    BalancerFlavor::ReClamm => {
                        let kernel = (balances.len() == 2 && idx_in < 2 && idx_out < 2)
                            .then(|| {
                                let (b0, b1) = (*balances.first()?, *balances.get(1)?);
                                let v0 = snapshot
                                    .balancer
                                    .virtual_balance_0
                                    .get(row)
                                    .map_or(U256::ZERO, |v| v.to_u256());
                                let v1 = snapshot
                                    .balancer
                                    .virtual_balance_1
                                    .get(row)
                                    .map_or(U256::ZERO, |v| v.to_u256());
                                let (ri, ro, vi, vo) = if idx_in == 0 {
                                    (b0, b1, v0, v1)
                                } else {
                                    (b1, b0, v1, v0)
                                };
                                PreparedConstProd::try_reclamm(ri, ro, vi, vo, swap_fee_wad)
                                    .map(PreparedDirectKernel::ConstProd)
                            })
                            .flatten();
                        direct_or_fallback(kernel, BALANCER_SWAP_GAS)
                    }
                }
            }
            PoolKindTag::CurveCrypto => {
                let range = snapshot.curve_crypto.coin_range.get(row).copied().ok_or(
                    ProtocolError::InvalidParameters("CurveCrypto coin_range missing"),
                )?;
                let (start, end) = range_bounds(range)?;
                let balances: SmallVec<[U256; MAX_STACK_COINS]> =
                    if let Some(OverlayPoolState::MultiCoinBalances(b)) = override_state {
                        SmallVec::from_slice(b.as_slice())
                    } else {
                        snapshot
                            .curve_crypto
                            .balances
                            .get(start..end)
                            .ok_or(ProtocolError::InvalidParameters(
                                "CurveCrypto balances out of bounds",
                            ))?
                            .iter()
                            .map(|b| b.to_u256())
                            .collect()
                    };
                let price_scale: SmallVec<[U256; MAX_CRYPTO_COINS]> = snapshot
                    .curve_crypto
                    .price_scale
                    .get(start..end)
                    .ok_or(ProtocolError::InvalidParameters(
                        "CurveCrypto price_scale out of bounds",
                    ))?
                    .iter()
                    .map(|p| p.to_u256())
                    .collect();
                let precisions: SmallVec<[U256; MAX_CRYPTO_COINS]> = snapshot
                    .curve_crypto
                    .precisions
                    .get(start..end)
                    .ok_or(ProtocolError::InvalidParameters(
                        "CurveCrypto precisions out of bounds",
                    ))?
                    .iter()
                    .map(|p| p.to_u256())
                    .collect();
                let view = CurveCryptoPoolView {
                    balances: &balances,
                    price_scale: &price_scale,
                    precisions: &precisions,
                    a: snapshot
                        .curve_crypto
                        .a
                        .get(row)
                        .ok_or(ProtocolError::InvalidParameters("CurveCrypto A missing"))?
                        .to_u256(),
                    gamma: snapshot
                        .curve_crypto
                        .gamma
                        .get(row)
                        .ok_or(ProtocolError::InvalidParameters(
                            "CurveCrypto gamma missing",
                        ))?
                        .to_u256(),
                    d: if override_state.is_some() {
                        U256::ZERO
                    } else {
                        snapshot
                            .curve_crypto
                            .d
                            .get(row)
                            .ok_or(ProtocolError::InvalidParameters("CurveCrypto D missing"))?
                            .to_u256()
                    },
                    mid_fee: *snapshot.curve_crypto.mid_fee.get(row).ok_or(
                        ProtocolError::InvalidParameters("CurveCrypto mid_fee missing"),
                    )?,
                    out_fee: *snapshot.curve_crypto.out_fee.get(row).ok_or(
                        ProtocolError::InvalidParameters("CurveCrypto out_fee missing"),
                    )?,
                    fee_gamma: snapshot
                        .curve_crypto
                        .fee_gamma
                        .get(row)
                        .ok_or(ProtocolError::InvalidParameters(
                            "CurveCrypto fee_gamma missing",
                        ))?
                        .to_u256(),
                    admin_fee: *snapshot.curve_crypto.admin_fee.get(row).ok_or(
                        ProtocolError::InvalidParameters("CurveCrypto admin_fee missing"),
                    )?,
                };
                let prepared = PreparedCurveCrypto::prepare(
                    &view,
                    idx_in,
                    idx_out,
                    snapshot.header.timestamp,
                    snapshot.curve_crypto.future_a_gamma_time_at(row),
                )?;
                PreparedPoolQuoteInner::CurveCrypto {
                    pool_id,
                    prepared: Box::new(prepared),
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, CURVE_CRYPTO_SWAP_GAS),
                }
            }
            PoolKindTag::Pendle => {
                let direction = match pair_direction(idx_in, idx_out)? {
                    SwapDirection::ZeroForOne => PendleSwapDirection::PtForSy,
                    SwapDirection::OneForZero => PendleSwapDirection::SyForPt,
                };
                let (state, reserve_fee_percent) = pendle_row_state(snapshot, row, override_state)?;
                let prepared = PreparedPendle::prepare(
                    &state,
                    direction,
                    snapshot.header.timestamp,
                    reserve_fee_percent,
                )?;
                PreparedPoolQuoteInner::Pendle {
                    pool_id,
                    prepared: Box::new(prepared),
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, PENDLE_SWAP_GAS),
                }
            }
            PoolKindTag::GyroElliptic => {
                let (balances, scales, flavor, swap_fee_wad, params) =
                    gyro_row_columns(snapshot, row, override_state)?;
                let view = GyroPoolView {
                    flavor,
                    balances: &balances,
                    scaling_factors: &scales,
                    swap_fee_wad,
                    params,
                };
                let prepared = PreparedGyro::prepare(&view, idx_in, idx_out)?;
                PreparedPoolQuoteInner::Gyro {
                    pool_id,
                    prepared: Box::new(prepared),
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, GYRO_SWAP_GAS),
                }
            }
            PoolKindTag::DiscreteBin => {
                let prepared = prepare_discrete_bin_quote(
                    snapshot,
                    override_state,
                    pool_id,
                    row,
                    tokens,
                    pair_direction(idx_in, idx_out)?,
                )?;
                PreparedPoolQuoteInner::DiscreteBin {
                    snapshot,
                    pool_id,
                    prepared: Box::new(prepared),
                }
            }
            PoolKindTag::Erc4626 => {
                let (state, mode, direction) =
                    extract_erc4626_row(snapshot, row, token_in, token_out, override_state)?;
                let kernel = PreparedErc4626::try_prepare(state, mode, direction)
                    .map(|p| PreparedDirectKernel::Erc4626(Box::new(p)));
                direct_or_fallback(kernel, ERC4626_EDGE_GAS)
            }
            PoolKindTag::ShiftedCp => {
                let direction = pair_direction(idx_in, idx_out)?;
                let (extracted, fallback_gas) =
                    extract_shifted_cp_row(snapshot, row, tokens, direction, override_state)?;
                let kernel = match extracted {
                    ShiftedCpRow::Fluid {
                        curves,
                        token_decimals,
                        fee_ppm,
                    } => PreparedFluidT1::try_prepare(
                        &curves,
                        token_decimals,
                        fee_ppm,
                        direction,
                        fluid_policy,
                    )
                    .map(|p| PreparedDirectKernel::FluidT1(Box::new(p))),
                    ShiftedCpRow::Pool { view, fictitious } => {
                        PreparedShiftedPool::try_prepare(&view, fictitious, direction)
                            .map(|p| PreparedDirectKernel::ShiftedPool(Box::new(p)))
                    }
                    ShiftedCpRow::Carbon {
                        orders,
                        strategy_id,
                        fee_ppm,
                    } => PreparedCarbon::try_prepare(orders, strategy_id, fee_ppm, direction)
                        .map(PreparedDirectKernel::Carbon),
                };
                direct_or_fallback(kernel, fallback_gas)
            }
            PoolKindTag::AeroV2 => {
                let kernel = (snapshot.aero_v2.curve_kind.get(row)
                    == Some(&SolidlyCurveKind::Volatile))
                .then(|| {
                    let direction = pair_direction(idx_in, idx_out).ok()?;
                    let (r0, r1) = match override_state {
                        Some(OverlayPoolState::AeroV2 { reserve0, reserve1 }) => {
                            (*reserve0, *reserve1)
                        }
                        _ => (
                            snapshot.aero_v2.reserve0.get(row)?.to_u256(),
                            snapshot.aero_v2.reserve1.get(row)?.to_u256(),
                        ),
                    };
                    let fee_ppm = snapshot.aero_v2.replay_fee_ppm(row)?;
                    let (r_in, r_out) = match direction {
                        SwapDirection::ZeroForOne => (r0, r1),
                        SwapDirection::OneForZero => (r1, r0),
                    };
                    PreparedConstProd::try_aero_volatile(r_in, r_out, fee_ppm)
                        .map(PreparedDirectKernel::ConstProd)
                })
                .flatten();
                direct_or_fallback(kernel, SOLIDLY_VOLATILE_SWAP_GAS)
            }
            PoolKindTag::ProactivePmm => {
                let kernel = try_prepare_woofi_kernel(
                    snapshot,
                    row,
                    tokens,
                    (idx_in, idx_out),
                    override_state,
                )
                .map(|wf| PreparedDirectKernel::WooFi(Box::new(wf)));
                direct_or_fallback(kernel, WOOFI_SPMM_SWAP_GAS)
            }
        };

        Ok(Self { inner })
    }

    /// Evaluates an exact `U256` read-only quote for `amount_in`, reusing cached invariant and
    /// directional tick-ratio state with bit-exact parity against [`quote_pool_swap`].
    ///
    /// # Errors
    ///
    /// Returns the exact same [`ProtocolError`] variants as [`quote_pool_swap`].
    #[expect(
        clippy::too_many_lines,
        reason = "closed dispatch over prepared read-only pool quote variants"
    )]
    pub fn quote(&mut self, amount_in: U256) -> Result<SwapQuote, ProtocolError> {
        match &mut self.inner {
            PreparedPoolQuoteInner::UniV2(state) => {
                if amount_in.is_zero() {
                    return Err(ProtocolError::ZeroInputAmount);
                }
                let q = quote_univ2_with_flavor(
                    state.r0,
                    state.r1,
                    state.direction,
                    amount_in,
                    state.fee_ppm_01,
                    state.fee_ppm_10,
                    state.flavor,
                    state.twamm_off0,
                    state.twamm_off1,
                )?;
                let _ = u128::try_from(q.new_reserve_in)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
                let _ = u128::try_from(q.new_reserve_out)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
                Ok(SwapQuote {
                    pool_id: state.pool_id,
                    pool_kind: PoolKindTag::UniV2,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: state.estimated_gas,
                })
            }
            PreparedPoolQuoteInner::CurveNg {
                pool_id,
                prepared,
                estimated_gas,
            } => {
                let q = prepared.quote(amount_in)?;
                Ok(SwapQuote {
                    pool_id: *pool_id,
                    pool_kind: PoolKindTag::CurveNg,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: *estimated_gas,
                })
            }
            PreparedPoolQuoteInner::DirectFast {
                snapshot,
                overlay,
                pool_id,
                pool_kind,
                token_in,
                token_out,
                fluid_policy,
                kernel,
                estimated_gas,
            } => {
                let fast_res = match kernel {
                    PreparedDirectKernel::Erc4626(p) => p.try_quote(amount_in),
                    PreparedDirectKernel::FluidT1(p) => p.try_quote(amount_in),
                    PreparedDirectKernel::ShiftedPool(p) => p.try_quote(amount_in),
                    PreparedDirectKernel::WooFi(p) => p.try_quote(amount_in),
                    PreparedDirectKernel::ConstProd(p) => p.try_quote(amount_in),
                    PreparedDirectKernel::Carbon(p) => p.try_quote(amount_in),
                };
                if let Some(res) = fast_res {
                    let (amount_out, fee_paid) = res?;
                    return Ok(SwapQuote {
                        pool_id: *pool_id,
                        pool_kind: *pool_kind,
                        amount_in,
                        amount_out,
                        fee_paid,
                        crossed_ticks: 0,
                        estimated_gas: *estimated_gas,
                    });
                }
                quote_fallback(
                    snapshot,
                    *overlay,
                    *pool_id,
                    *token_in,
                    *token_out,
                    amount_in,
                    *fluid_policy,
                )
            }
            PreparedPoolQuoteInner::BalancerStable {
                pool_id,
                prepared,
                estimated_gas,
            } => {
                let q = prepared.quote(amount_in)?;
                Ok(SwapQuote {
                    pool_id: *pool_id,
                    pool_kind: PoolKindTag::Balancer,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: *estimated_gas,
                })
            }
            PreparedPoolQuoteInner::BalancerWeighted {
                pool_id,
                params,
                is_cow,
                estimated_gas,
            } => {
                if amount_in.is_zero() {
                    return Err(ProtocolError::ZeroInputAmount);
                }
                let q = if *is_cow {
                    quote_cow_bpool_exact_in(**params, amount_in)?
                } else {
                    quote_weighted_exact_in(**params, amount_in)?
                };
                Ok(SwapQuote {
                    pool_id: *pool_id,
                    pool_kind: PoolKindTag::Balancer,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: *estimated_gas,
                })
            }
            PreparedPoolQuoteInner::CurveCrypto {
                pool_id,
                prepared,
                estimated_gas,
            } => {
                let q = prepared.quote(amount_in)?;
                Ok(SwapQuote {
                    pool_id: *pool_id,
                    pool_kind: PoolKindTag::CurveCrypto,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: *estimated_gas,
                })
            }
            PreparedPoolQuoteInner::Pendle {
                pool_id,
                prepared,
                estimated_gas,
            } => {
                let q = prepared.quote(amount_in)?;
                Ok(SwapQuote {
                    pool_id: *pool_id,
                    pool_kind: PoolKindTag::Pendle,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_sy,
                    crossed_ticks: 0,
                    estimated_gas: *estimated_gas,
                })
            }
            PreparedPoolQuoteInner::Gyro {
                pool_id,
                prepared,
                estimated_gas,
            } => {
                let q = prepared.quote(amount_in)?;
                Ok(SwapQuote {
                    pool_id: *pool_id,
                    pool_kind: PoolKindTag::GyroElliptic,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: *estimated_gas,
                })
            }
            PreparedPoolQuoteInner::ClmmQ96 {
                snapshot,
                pool_id,
                pool_kind,
                prepared,
            } => {
                let q = prepared.quote(amount_in, ComputePostTick::Skip)?;
                Ok(SwapQuote {
                    pool_id: *pool_id,
                    pool_kind: *pool_kind,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: q.crossed_ticks,
                    estimated_gas: estimate_pool_gas(
                        snapshot,
                        *pool_id,
                        q.crossed_ticks,
                        q.estimated_gas,
                    ),
                })
            }
            PreparedPoolQuoteInner::EkuboQ128 {
                snapshot,
                pool_id,
                pool_kind,
                prepared,
            } => {
                let q = prepared.quote(amount_in, ComputePostTick::Skip)?;
                Ok(SwapQuote {
                    pool_id: *pool_id,
                    pool_kind: *pool_kind,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: q.crossed_ticks,
                    estimated_gas: estimate_pool_gas(
                        snapshot,
                        *pool_id,
                        q.crossed_ticks,
                        q.estimated_gas,
                    ),
                })
            }
            PreparedPoolQuoteInner::DiscreteBin {
                snapshot,
                pool_id,
                prepared,
            } => {
                let q = prepared.quote(amount_in)?;
                Ok(SwapQuote {
                    pool_id: *pool_id,
                    pool_kind: PoolKindTag::DiscreteBin,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: q.crossed_bins,
                    estimated_gas: estimate_pool_gas(
                        snapshot,
                        *pool_id,
                        q.crossed_bins,
                        q.estimated_gas,
                    ),
                })
            }
            PreparedPoolQuoteInner::Fallback {
                snapshot,
                overlay,
                pool_id,
                token_in,
                token_out,
                fluid_policy,
            } => quote_fallback(
                snapshot,
                *overlay,
                *pool_id,
                *token_in,
                *token_out,
                amount_in,
                *fluid_policy,
            ),
        }
    }
}

fn quote_fallback(
    snapshot: &PoolSnapshot,
    overlay: Option<&PoolOverlay<'_>>,
    pool_id: PoolId,
    token_in: TokenId,
    token_out: TokenId,
    amount_in: U256,
    fluid_policy: FluidSplitPolicy,
) -> Result<SwapQuote, ProtocolError> {
    overlay.map_or_else(
        || match fluid_policy {
            FluidSplitPolicy::Constrained => {
                quote_pool_swap(snapshot, pool_id, token_in, token_out, amount_in)
            }
            FluidSplitPolicy::OnChain => {
                quote_pool_swap_for_execution(snapshot, pool_id, token_in, token_out, amount_in)
            }
        },
        |ov| ov.quote_swap_with_policy(pool_id, token_in, token_out, amount_in, fluid_policy),
    )
}

fn merge_discrete_bin_sums_asc(
    bin_ids: &[i32],
    bins_x: &[u128],
    bins_y: &[u128],
    mods: &[(i32, u128, u128)],
) -> (u128, u128) {
    let mut sum_x = 0u128;
    let mut sum_y = 0u128;
    let mut m_idx = 0usize;
    for ((&bid, &bx), &by) in bin_ids.iter().zip(bins_x.iter()).zip(bins_y.iter()) {
        while let Some(&(mbid, _, _)) = mods.get(m_idx) {
            if mbid < bid {
                m_idx = m_idx.saturating_add(1);
            } else {
                break;
            }
        }
        let (rx, ry) = match mods.get(m_idx) {
            Some(&(mbid, mx, my)) if mbid == bid => {
                m_idx = m_idx.saturating_add(1);
                (mx, my)
            }
            _ => (bx, by),
        };
        sum_x = sum_x.saturating_add(rx);
        sum_y = sum_y.saturating_add(ry);
    }
    (sum_x, sum_y)
}

fn merge_discrete_bin_sums_desc(
    bin_ids: &[i32],
    bins_x: &[u128],
    bins_y: &[u128],
    mods: &[(i32, u128, u128)],
) -> (u128, u128) {
    let mut sum_x = 0u128;
    let mut sum_y = 0u128;
    let mut rem = mods.len();
    for ((&bid, &bx), &by) in bin_ids.iter().zip(bins_x.iter()).zip(bins_y.iter()) {
        while let Some(prev) = rem.checked_sub(1) {
            let Some(&(mbid, _, _)) = mods.get(prev) else {
                break;
            };
            if mbid < bid {
                rem = prev;
            } else {
                break;
            }
        }
        let (rx, ry) = match rem.checked_sub(1).and_then(|idx| mods.get(idx)) {
            Some(&(mbid, mx, my)) if mbid == bid => {
                rem = rem.saturating_sub(1);
                (mx, my)
            }
            _ => (bx, by),
        };
        sum_x = sum_x.saturating_add(rx);
        sum_y = sum_y.saturating_add(ry);
    }
    (sum_x, sum_y)
}

fn merge_discrete_bin_sums_unsorted(
    bin_ids: &[i32],
    bins_x: &[u128],
    bins_y: &[u128],
    mods: &[(i32, u128, u128)],
) -> (u128, u128) {
    let mut order: SmallVec<[(i32, usize); 32]> = SmallVec::with_capacity(mods.len());
    for (idx, &(mbid, _, _)) in mods.iter().enumerate() {
        order.push((mbid, idx));
    }
    order.sort_unstable();
    order.dedup_by(|a, b| a.0 == b.0);
    let mut sorted: SmallVec<[(i32, u128, u128); 32]> = SmallVec::with_capacity(order.len());
    for (_, orig_idx) in order {
        if let Some(&entry) = mods.get(orig_idx) {
            sorted.push(entry);
        }
    }
    merge_discrete_bin_sums_asc(bin_ids, bins_x, bins_y, &sorted)
}

struct DiscreteBinRowInputs<'a> {
    view: DiscreteBinPoolView<'a>,
    overlay: Option<&'a DiscreteBinOverlayState>,
    timing: LiquidityBookTiming,
    timestamp: u64,
    fees: discrete_bin::BinProtocolFees,
}

fn extract_discrete_bin_view(
    table: &DiscreteBinSoA,
    row: usize,
) -> Result<DiscreteBinPoolView<'_>, ProtocolError> {
    let range = *table
        .bin_page_range
        .get(row)
        .ok_or(ProtocolError::InvalidParameters(
            "DiscreteBin bin_page_range missing",
        ))?;
    let (bin_ids, reserve_x, reserve_y) =
        table
            .bins
            .page(range)
            .ok_or(ProtocolError::InvalidParameters(
                "DiscreteBin bin page out of bounds",
            ))?;
    let id_reference = table.id_reference.get(row).copied();
    let volatility_reference = table.volatility_reference.get(row).copied();
    let max_volatility_accumulator = table.max_volatility_accumulator.get(row).copied();
    Ok(DiscreteBinPoolView {
        flavor: *table
            .flavor
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "DiscreteBin flavor missing",
            ))?,
        active_id: *table
            .active_id
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "DiscreteBin active_id missing",
            ))?,
        bin_step: *table
            .bin_step
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "DiscreteBin bin_step missing",
            ))?,
        base_factor: *table
            .base_factor
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "DiscreteBin base_factor missing",
            ))?,
        var_fee_ctl: *table
            .var_fee_ctl
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "DiscreteBin var_fee_ctl missing",
            ))?,
        vol_accum: *table
            .vol_accum
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "DiscreteBin vol_accum missing",
            ))?,
        fee_a_in_ppm: *table
            .fee_a_in_ppm
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "DiscreteBin fee_a_in_ppm missing",
            ))?,
        fee_b_in_ppm: *table
            .fee_b_in_ppm
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "DiscreteBin fee_b_in_ppm missing",
            ))?,
        lb_volatility: (id_reference.is_some()
            || volatility_reference.is_some()
            || max_volatility_accumulator.is_some())
        .then(|| discrete_bin::LiquidityBookVolatility {
            id_reference: id_reference
                .unwrap_or_else(|| table.active_id.get(row).copied().unwrap_or_default()),
            volatility_reference: volatility_reference
                .unwrap_or_else(|| table.vol_accum.get(row).copied().unwrap_or_default()),
            max_volatility_accumulator: max_volatility_accumulator.unwrap_or(u32::MAX),
        }),
        bin_ids,
        reserve_x,
        reserve_y,
    })
}

fn extract_discrete_bin_inputs<'a>(
    snapshot: &'a PoolSnapshot,
    override_state: Option<&'a OverlayPoolState>,
    pool_id: PoolId,
    row: usize,
    tokens: &[TokenId],
    direction: SwapDirection,
) -> Result<DiscreteBinRowInputs<'a>, ProtocolError> {
    let table = &snapshot.discrete_bin;
    let view = extract_discrete_bin_view(table, row)?;
    let overlay = match override_state {
        Some(OverlayPoolState::DiscreteBin(st)) => Some(st.as_ref()),
        _ => None,
    };
    let timing = LiquidityBookTiming {
        filter_period: table.filter_period.get(row).copied().unwrap_or_default(),
        decay_period: table.decay_period.get(row).copied().unwrap_or_default(),
        reduction_factor: table.reduction_factor.get(row).copied().unwrap_or_default(),
        time_of_last_update: table
            .time_of_last_update
            .get(row)
            .copied()
            .unwrap_or_default(),
    };
    let maverick_v2_decimals = if snapshot
        .venue_meta(pool_id)
        .is_some_and(|meta| meta.protocol_id == hpm_domain::ProtocolId::MaverickV2)
    {
        let [a, b] = tokens else {
            return Err(ProtocolError::InvalidParameters(
                "Maverick requires exactly two tokens",
            ));
        };
        let decimals =
            |token| {
                snapshot.token_meta(token).map(|t| t.decimals).ok_or(
                    ProtocolError::InvalidParameters("Maverick token decimals missing"),
                )
            };
        Some([decimals(*a)?, decimals(*b)?])
    } else {
        None
    };
    Ok(DiscreteBinRowInputs {
        view,
        overlay,
        timing,
        timestamp: if table.time_of_last_update.get(row).is_some() {
            snapshot.header.timestamp
        } else {
            0
        },
        fees: discrete_bin::BinProtocolFees {
            maverick_v2_decimals,
            protocol_fee_ppm: directional_fee_at(
                direction,
                row,
                &table.protocol_fee_01_ppm,
                &table.protocol_fee_10_ppm,
            )
            .unwrap_or_default(),
            protocol_share_bps: table
                .protocol_share_bps
                .get(row)
                .copied()
                .unwrap_or_default(),
        },
    })
}

#[expect(
    clippy::inline_always,
    reason = "eliminates 144-byte Erc4626EdgeState sret copy on direct quote_pool_swap hot path"
)]
#[inline(always)]
fn extract_erc4626_row(
    snapshot: &PoolSnapshot,
    row: usize,
    token_in: TokenId,
    token_out: TokenId,
    override_state: Option<&OverlayPoolState>,
) -> Result<(Erc4626EdgeState, WrapperMode, VaultDirection), ProtocolError> {
    let table = &snapshot.erc4626;
    let asset_tok = *table
        .asset_token
        .get(row)
        .ok_or(ProtocolError::InvalidParameters(
            "ERC4626 row out of bounds",
        ))?;
    let share_tok = *table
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
    let mode = table.mode_at(row).unwrap_or(WrapperMode::Standard4626);
    let state =
        match override_state {
            Some(OverlayPoolState::Erc4626(s)) => **s,
            _ => Erc4626EdgeState {
                total_assets: table
                    .total_assets
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters(
                        "ERC4626 total_assets missing",
                    ))?
                    .to_u256(),
                total_supply: table
                    .total_supply
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters(
                        "ERC4626 total_supply missing",
                    ))?
                    .to_u256(),
                max_deposit: table
                    .max_deposit
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters(
                        "ERC4626 max_deposit missing",
                    ))?
                    .to_u256(),
                max_redeem: table
                    .max_redeem
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters(
                        "ERC4626 max_redeem missing",
                    ))?
                    .to_u256(),
                entry_fee_bps: *table.entry_fee_bps.get(row).ok_or(
                    ProtocolError::InvalidParameters("ERC4626 entry_fee_bps missing"),
                )?,
                exit_fee_bps: *table.exit_fee_bps.get(row).ok_or(
                    ProtocolError::InvalidParameters("ERC4626 exit_fee_bps missing"),
                )?,
                pause_state: *table
                    .pause_state
                    .get(row)
                    .unwrap_or(&VaultPauseState::Active),
            },
        };
    Ok((state, mode, direction))
}

enum ShiftedCpRow {
    Carbon {
        orders: [CarbonOrder; 2],
        strategy_id: U256,
        fee_ppm: u32,
    },
    Fluid {
        curves: FluidDualCurve,
        token_decimals: [u8; 2],
        fee_ppm: u32,
    },
    Pool {
        view: ShiftedCpPoolView,
        fictitious: Option<[U256; 2]>,
    },
}

#[inline(always)]
fn extract_shifted_cp_row(
    snapshot: &PoolSnapshot,
    row: usize,
    pair: &[TokenId],
    direction: SwapDirection,
    override_state: Option<&OverlayPoolState>,
) -> Result<(ShiftedCpRow, u64), ProtocolError> {
    use ProtocolError::InvalidParameters as Inv;
    let table = &snapshot.shifted_cp;
    let flavor = table
        .flavor
        .get(row)
        .copied()
        .ok_or(Inv("ShiftedCp flavor missing"))?;
    let fee_ppm = match direction {
        SwapDirection::ZeroForOne => table.fee_ppm_01.get(row),
        SwapDirection::OneForZero => table.fee_ppm_10.get(row),
    }
    .copied()
    .ok_or(Inv("ShiftedCp directional fee missing"))?;
    let extracted = match flavor {
        ShiftedFlavor::CarbonAsym => {
            let orders = match override_state {
                Some(OverlayPoolState::Carbon(orders)) => Some(**orders),
                _ => table.carbon_orders_at(row),
            }
            .ok_or(Inv("Carbon strategy orders missing"))?;
            ShiftedCpRow::Carbon {
                orders,
                strategy_id: table.strategy_id_at(row),
                fee_ppm,
            }
        }
        ShiftedFlavor::FluidDex => {
            let curves = match override_state {
                Some(OverlayPoolState::Fluid(st)) => Some(st.curves),
                _ => table.fluid_curves_at(row),
            }
            .ok_or(Inv("Fluid native curves missing"))?;
            let [token0, token1] = pair else {
                return Err(Inv("Fluid requires two tokens"));
            };
            let dec = |t| {
                snapshot
                    .token_meta(t)
                    .map(|m| m.decimals)
                    .ok_or(Inv("Fluid token decimals missing"))
            };
            ShiftedCpRow::Fluid {
                curves,
                token_decimals: [dec(*token0)?, dec(*token1)?],
                fee_ppm,
            }
        }
        _ => {
            let res = |col: &[U256Bytes]| {
                col.get(row)
                    .map(|w| w.to_u256())
                    .ok_or(Inv("ShiftedCp reserve missing"))
            };
            let (real_r0, real_r1) = match override_state {
                Some(OverlayPoolState::ShiftedCp { real_r0, real_r1 }) => (*real_r0, *real_r1),
                Some(OverlayPoolState::SmarDex(st)) => st.real.into(),
                _ => (res(&table.real_r0)?, res(&table.real_r1)?),
            };
            let [max_out_0, max_out_1] = table
                .output_limits_at(row)
                .ok_or(Inv("ShiftedCp output limits incomplete"))?;
            let view = ShiftedCpPoolView {
                flavor,
                real_r0,
                real_r1,
                virtual_r0: res(&table.virtual_r0)?,
                virtual_r1: res(&table.virtual_r1)?,
                fee_ppm_01: fee_ppm,
                fee_ppm_10: fee_ppm,
                strategy_id: table.strategy_id_at(row),
                max_out_0,
                max_out_1,
            };
            let fictitious = if flavor == ShiftedFlavor::SmardexFictitious {
                let f = match override_state {
                    Some(OverlayPoolState::SmarDex(st)) => Some(st.fictitious),
                    _ => table
                        .smardex_fictitious
                        .get(row)
                        .copied()
                        .flatten()
                        .map(|r| r.map(U256Bytes::to_u256)),
                }
                .ok_or(Inv("SmarDex native fictitious reserves missing"))?;
                Some(f)
            } else {
                None
            };
            ShiftedCpRow::Pool { view, fictitious }
        }
    };
    Ok((extracted, gas_for_shifted_flavor(flavor)))
}

fn prepare_discrete_bin_quote<'a>(
    snapshot: &'a PoolSnapshot,
    override_state: Option<&'a OverlayPoolState>,
    pool_id: PoolId,
    row: usize,
    tokens: &[TokenId],
    direction: SwapDirection,
) -> Result<PreparedDiscreteBin<'a>, ProtocolError> {
    let inputs =
        extract_discrete_bin_inputs(snapshot, override_state, pool_id, row, tokens, direction)?;
    PreparedDiscreteBin::prepare(
        &inputs.view,
        inputs.overlay,
        direction,
        inputs.timing,
        inputs.timestamp,
        inputs.fees,
    )
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "shared CLMM/UniV4/Ekubo preparation matching eval_clmm_table dispatch"
)]
fn prepare_clmm_quote_inner<'a>(
    snapshot: &'a PoolSnapshot,
    overlay: Option<&'a PoolOverlay<'a>>,
    override_state: Option<&OverlayPoolState>,
    clmm: &'a ClmmSoA,
    kind: PoolKindTag,
    pool_id: PoolId,
    row: usize,
    direction: SwapDirection,
    (token_in, token_out, fluid_policy): (TokenId, TokenId, FluidSplitPolicy),
    v4_guard: Option<(
        &hpm_pool_state::UniV4PoolKey,
        HookPolicy,
        SingletonVariant,
        u32,
        Option<u32>,
    )>,
) -> Result<PreparedPoolQuoteInner<'a>, ProtocolError> {
    let (sqrt_price_x96, tick, liquidity) = match override_state {
        Some(OverlayPoolState::Clmm {
            sqrt_price_x96,
            liquidity_ne,
            tick,
        }) => (*sqrt_price_x96, *tick, u128::from_ne_bytes(*liquidity_ne)),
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
    let flavor = clmm.flavor_at(row).unwrap_or(ClmmFlavor::UniV3Q96);
    let fee_ppm = if flavor == ClmmFlavor::EkuboQ128 && v4_guard.is_none() {
        0
    } else {
        clmm.replay_fee_ppm(row)
            .ok_or(ProtocolError::InvalidParameters("CLMM fee_ppm missing"))?
    };
    let fee_otz_ppm = clmm.replay_fee_otz_ppm(row).unwrap_or(fee_ppm);
    let ambient_liq = clmm.ambient_liq_at(row);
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
    let protocol_fee = directional_fee_at(
        direction,
        row,
        &clmm.protocol_fee_01_ppm,
        &clmm.protocol_fee_10_ppm,
    )
    .unwrap_or_default();

    match v4_guard {
        Some((key, policy, variant, effective_fee, singleton_fee)) => {
            let prepared = prepare_univ4_with_fees(
                key,
                policy,
                variant,
                (effective_fee, singleton_fee.unwrap_or(protocol_fee)),
                view,
                direction,
            )?;
            Ok(PreparedPoolQuoteInner::ClmmQ96 {
                snapshot,
                pool_id,
                pool_kind: kind,
                prepared: Box::new(prepared),
            })
        }
        None if flavor == ClmmFlavor::EkuboQ128 => {
            let fee = clmm
                .ekubo_fee_q64_at(row)
                .ok_or(ProtocolError::InsufficientLiquidity {
                    pool_id: Some(pool_id),
                    detail: "Ekubo native fee is missing",
                })?;
            let prepared = PreparedEkuboQ128::prepare(
                view,
                clmm.hydrated_word_bounds.get(row).copied(),
                fee,
                direction,
            )?;
            Ok(PreparedPoolQuoteInner::EkuboQ128 {
                snapshot,
                pool_id,
                pool_kind: kind,
                prepared: Box::new(prepared),
            })
        }
        None if protocol_fee != 0
            && matches!(flavor, ClmmFlavor::UniV3Q96 | ClmmFlavor::AlgebraDynFee) =>
        {
            let lp_fee =
                if flavor == ClmmFlavor::AlgebraDynFee && direction == SwapDirection::OneForZero {
                    fee_otz_ppm
                } else {
                    fee_ppm
                };
            let swap_ppm = clmm::composite_swap_fee_ppm(protocol_fee, lp_fee)?;
            let view = ClmmPoolView {
                fee_ppm: swap_ppm,
                ..view
            };
            let prepared = PreparedClmmQ96::prepare(
                view,
                direction,
                ClmmFeeSplit::Singleton {
                    protocol_ppm: protocol_fee,
                    swap_ppm,
                },
                0,
                None,
            )?;
            Ok(PreparedPoolQuoteInner::ClmmQ96 {
                snapshot,
                pool_id,
                pool_kind: kind,
                prepared: Box::new(prepared),
            })
        }
        None => match flavor {
            ClmmFlavor::UniV3Q96 => {
                let prepared =
                    PreparedClmmQ96::prepare(view, direction, ClmmFeeSplit::None, 0, None)?;
                Ok(PreparedPoolQuoteInner::ClmmQ96 {
                    snapshot,
                    pool_id,
                    pool_kind: kind,
                    prepared: Box::new(prepared),
                })
            }
            ClmmFlavor::AlgebraDynFee => {
                let dir_fee = match direction {
                    SwapDirection::ZeroForOne => view.fee_ppm,
                    SwapDirection::OneForZero => fee_otz_ppm,
                };
                let view = ClmmPoolView {
                    fee_ppm: dir_fee,
                    ..view
                };
                let prepared =
                    PreparedClmmQ96::prepare(view, direction, ClmmFeeSplit::None, 0, None)?;
                Ok(PreparedPoolQuoteInner::ClmmQ96 {
                    snapshot,
                    pool_id,
                    pool_kind: kind,
                    prepared: Box::new(prepared),
                })
            }
            ClmmFlavor::AmbientL => {
                if view.fee_ppm >= 1_000_000 {
                    return Err(ProtocolError::InvalidParameters(
                        "Ambient fee_ppm must be < 1_000_000",
                    ));
                }
                if view.ticks.is_empty() {
                    return Ok(PreparedPoolQuoteInner::Fallback {
                        snapshot,
                        overlay,
                        pool_id,
                        token_in,
                        token_out,
                        fluid_policy,
                    });
                }
                let total_liq = view
                    .liquidity
                    .checked_add(ambient_liq)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                let view = ClmmPoolView {
                    liquidity: total_liq,
                    ..view
                };
                let protocol_take = clmm.protocol_take.get(row).copied().unwrap_or_default();
                let prepared = PreparedClmmQ96::prepare(
                    view,
                    direction,
                    ClmmFeeSplit::Ambient(protocol_take),
                    ambient_liq,
                    Some(AMBIENT_BASE_SWAP_GAS),
                )?;
                Ok(PreparedPoolQuoteInner::ClmmQ96 {
                    snapshot,
                    pool_id,
                    pool_kind: kind,
                    prepared: Box::new(prepared),
                })
            }
            ClmmFlavor::EkuboQ128 => Err(ProtocolError::InvalidParameters(
                "Ekubo quoting requires a native Q0.64 fee",
            )),
        },
    }
}

/// Estimates execution gas units for one leg on `pool_id` crossing `steps_crossed` ticks or bins.
///
/// Prefers `snapshot.venue_meta(pool_id)` (`base_gas_units + steps_crossed * per_step_gas_units`)
/// when populated, falling back to `fallback_gas`.
#[must_use]
pub fn estimate_pool_gas(
    snapshot: &PoolSnapshot,
    pool_id: PoolId,
    steps_crossed: u16,
    fallback_gas: u64,
) -> u64 {
    if let Some(meta) = snapshot.venue_meta(pool_id)
        && meta.base_gas_units > 0
    {
        return u64::from(meta.base_gas_units).saturating_add(
            u64::from(steps_crossed).saturating_mul(u64::from(meta.per_step_gas_units)),
        );
    }
    fallback_gas
}

/// Compile-time `10^0..=10^36` lookup table (`10^36 < 2^120 < u128::MAX`) eliminating
/// repeated `U256::pow` loops in [`quote_pool_spot_rate_e18`].
const POW10_U128: [u128; 37] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
    100_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000_000,
];

const TEN_POW_36_U128: u128 = 1_000_000_000_000_000_000_000_000_000_000_000_000;
const WAD_U128: u128 = 1_000_000_000_000_000_000;

#[inline]
fn pow10_u128(exp: u8) -> u128 {
    POW10_U128
        .get(usize::from(exp))
        .copied()
        .unwrap_or(TEN_POW_36_U128)
}

/// Computes an exact decimal-normalized marginal spot rate in `1e18` WAD (`token_out` per `1.0` `token_in`).
///
/// Used for Stage-1 direct-pool pre-screening by probing `pool_id` with a small canonical input
/// (`probe_amount_in`, falling back to `10^decimals_in / 1000` clamped `>= 1`), net of fees.
///
/// # Errors
///
/// Propagates [`ProtocolError`] if `pool_id` cannot quote `probe_amount_in` (paused, empty, etc.).
pub fn quote_pool_spot_rate_e18(
    snapshot: &PoolSnapshot,
    pool_id: PoolId,
    token_in: TokenId,
    token_out: TokenId,
    probe_amount_in: Option<U256>,
) -> Result<U256, ProtocolError> {
    let in_dec = snapshot
        .token_meta(token_in)
        .map_or(18u8, |m| m.decimals)
        .min(36);
    let out_dec = snapshot
        .token_meta(token_out)
        .map_or(18u8, |m| m.decimals)
        .min(36);

    let dx = match probe_amount_in {
        Some(amt) if !amt.is_zero() => amt,
        _ => U256::from((pow10_u128(in_dec) / 1_000).max(1)),
    };

    let quote = quote_pool_swap(snapshot, pool_id, token_in, token_out, dx)?;
    if quote.amount_out.is_zero() {
        return Ok(U256::ZERO);
    }
    // rate_e18 = floor(floor(amount_out * 10^in_dec / 10^out_dec) * 1e18 / dx)
    // Preserve exact two-step floor semantics while eliminating 3x `U256::pow` and 1x `mul_div_down`.
    let step1 = match in_dec.cmp(&out_dec) {
        std::cmp::Ordering::Equal => quote.amount_out,
        std::cmp::Ordering::Greater => {
            let scale = pow10_u128(in_dec.saturating_sub(out_dec));
            if let Some(out_u128) = univ2::u256_to_u128(quote.amount_out)
                && let Some(scaled) = out_u128.checked_mul(scale)
            {
                U256::from(scaled)
            } else {
                quote
                    .amount_out
                    .checked_mul(U256::from(scale))
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            }
        }
        std::cmp::Ordering::Less => {
            let scale = pow10_u128(out_dec.saturating_sub(in_dec));
            if let Some(out_u128) = univ2::u256_to_u128(quote.amount_out) {
                let scaled = out_u128 / scale;
                if scaled == 0 {
                    return Ok(U256::ZERO);
                }
                U256::from(scaled)
            } else {
                let scaled = quote.amount_out / U256::from(scale);
                if scaled.is_zero() {
                    return Ok(U256::ZERO);
                }
                scaled
            }
        }
    };

    if let (Some(step1_u128), Some(dx_u128)) = (univ2::u256_to_u128(step1), univ2::u256_to_u128(dx))
        && let Some(prod) = step1_u128.checked_mul(WAD_U128)
    {
        return Ok(U256::from(prod / dx_u128));
    }
    mul_div_down(step1, WAD, dx)
}

#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive dispatch across all 14 hpm-pool-state SoA pool families"
)]
fn eval_pool_swap(
    snapshot: &PoolSnapshot,
    override_state: Option<&OverlayPoolState>,
    pool_id: PoolId,
    token_in: TokenId,
    token_out: TokenId,
    amount_in: U256,
    options: SwapEvalOptions,
) -> Result<(SwapQuote, Option<OverlayPoolState>), ProtocolError> {
    let capture_state = matches!(options.post_state, PostStateMode::Capture);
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
            let (r0, r1, is_overlay) =
                match override_state {
                    Some(OverlayPoolState::UniV2 {
                        reserve0_ne,
                        reserve1_ne,
                    }) => (
                        u128::from_ne_bytes(*reserve0_ne),
                        u128::from_ne_bytes(*reserve1_ne),
                        true,
                    ),
                    _ => {
                        (
                            snapshot.uni_v2.reserve0.get(row).copied().ok_or(
                                ProtocolError::InvalidParameters("UniV2 row out of bounds"),
                            )?,
                            snapshot.uni_v2.reserve1.get(row).copied().ok_or(
                                ProtocolError::InvalidParameters("UniV2 row out of bounds"),
                            )?,
                            false,
                        )
                    }
                };
            let fee_ppm_01 = snapshot
                .uni_v2
                .fee_ppm_01_at(row)
                .ok_or(ProtocolError::InvalidParameters("UniV2 fee missing"))?;
            let fee_ppm_10 = snapshot
                .uni_v2
                .fee_ppm_10_at(row)
                .ok_or(ProtocolError::InvalidParameters("UniV2 fee_10 missing"))?;
            let flavor = snapshot
                .uni_v2
                .flavor_at(row)
                .unwrap_or(UniV2Flavor::Standard);
            // Apply TWAMM virtual-order pre-step once on base reserves (not repeatedly on overlay).
            let (twamm_off0, twamm_off1) = if is_overlay {
                (0i128, 0i128)
            } else {
                snapshot.uni_v2.twamm_offsets_at(row)
            };
            let row_gas = u64::from(snapshot.uni_v2.gas_overhead.get(row).copied().unwrap_or(0));
            let fallback_gas = if row_gas > 0 { row_gas } else { UNIV2_SWAP_GAS };

            let q = quote_univ2_with_flavor(
                U256::from(r0),
                U256::from(r1),
                direction,
                amount_in,
                fee_ppm_01,
                fee_ppm_10,
                flavor,
                twamm_off0,
                twamm_off1,
            )?;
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
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, fallback_gas),
                },
                capture_state.then_some(OverlayPoolState::UniV2 {
                    reserve0_ne: new_r0.to_ne_bytes(),
                    reserve1_ne: new_r1.to_ne_bytes(),
                }),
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
                .replay_fee_ppm(row)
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
            let fallback_gas = match curve_kind {
                SolidlyCurveKind::Volatile => SOLIDLY_VOLATILE_SWAP_GAS,
                SolidlyCurveKind::Stable => SOLIDLY_STABLE_SWAP_GAS,
            };
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::AeroV2,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, fallback_gas),
                },
                capture_state.then_some(OverlayPoolState::AeroV2 {
                    reserve0: new_r0,
                    reserve1: new_r1,
                }),
            ))
        }
        PoolKindTag::UniV3 => eval_clmm_table(
            snapshot,
            &snapshot.uni_v3,
            PoolKindTag::UniV3,
            pool_id,
            row,
            pair_direction(idx_in, idx_out)?,
            amount_in,
            override_state,
            None,
            options.post_state,
        ),
        PoolKindTag::AeroCl => eval_clmm_table(
            snapshot,
            &snapshot.aero_cl,
            PoolKindTag::AeroCl,
            pool_id,
            row,
            pair_direction(idx_in, idx_out)?,
            amount_in,
            override_state,
            None,
            options.post_state,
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
            let variant = snapshot
                .uni_v4
                .singleton_variant_at(row)
                .unwrap_or(SingletonVariant::UniV4);
            let effective_fee = snapshot
                .uni_v4
                .live_lp_fee_ppm_at(row)
                .ok_or(ProtocolError::InvalidParameters("UniV4 fee_ppm missing"))?;
            let direction = pair_direction(idx_in, idx_out)?;
            let protocol_fee = directional_fee_at(
                direction,
                row,
                &snapshot.uni_v4.protocol_fee_01_ppm,
                &snapshot.uni_v4.protocol_fee_10_ppm,
            );
            eval_clmm_table(
                snapshot,
                &snapshot.uni_v4.clmm,
                PoolKindTag::UniV4,
                pool_id,
                row,
                direction,
                amount_in,
                override_state,
                Some((key, policy, variant, effective_fee, protocol_fee)),
                options.post_state,
            )
        }
        PoolKindTag::CurveNg => {
            let (mut balances, rates) = curve_columns(&snapshot.curve_ng, row, override_state)?;
            let flavor = snapshot
                .curve_ng
                .flavor_at(row)
                .unwrap_or(CurveStableFlavor::StableNg);
            let a_precision = snapshot.curve_ng.a_precision_at(row).unwrap_or(100);
            let base_vp = snapshot
                .curve_ng
                .base_virtual_price_at(row)
                .map(U256Bytes::to_u256);

            let view = curve_view(snapshot, row, &balances, &rates)?;
            let q = quote_curve_with_flavor(
                &view,
                flavor,
                a_precision,
                base_vp,
                idx_in,
                idx_out,
                amount_in,
            )?;
            let next_state = if capture_state {
                if let Some(slot) = balances.get_mut(idx_in) {
                    *slot = q.new_balance_in;
                }
                if let Some(slot) = balances.get_mut(idx_out) {
                    *slot = q.new_balance_out;
                }
                Some(curve_balance_state(
                    balances,
                    curve_supply(snapshot, row, override_state),
                ))
            } else {
                None
            };
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::CurveNg,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, CURVE_NG_SWAP_GAS),
                },
                next_state,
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
            if balances.len() != tokens.len() {
                return Err(ProtocolError::InvalidParameters(
                    "Balancer balances must match swap tokens",
                ));
            }
            let weights: SmallVec<[U256; MAX_STACK_COINS]> = snapshot
                .balancer
                .weights_wad
                .get(start..end)
                .unwrap_or_default()
                .iter()
                .map(|weight| weight.to_u256())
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
            let flavor = snapshot
                .balancer
                .flavor_at(row)
                .ok_or(ProtocolError::InvalidParameters("Balancer flavor missing"))?;
            let amp_precision = snapshot.balancer.amp_precision_at(row).unwrap_or(1);
            let max_surge_fee_wad = snapshot
                .balancer
                .max_surge_fee_wad
                .get(row)
                .copied()
                .unwrap_or(0);
            let surge_threshold_wad = snapshot
                .balancer
                .surge_threshold_wad
                .get(row)
                .copied()
                .unwrap_or(0);
            let virtual_balance_0 = snapshot
                .balancer
                .virtual_balance_0
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());
            let virtual_balance_1 = snapshot
                .balancer
                .virtual_balance_1
                .get(row)
                .map_or(U256::ZERO, |v| v.to_u256());

            let ext_view = BalancerExtendedView {
                flavor,
                balances: &balances,
                weights_wad: &weights,
                scaling_factors: &scales,
                swap_fee_wad,
                amplification,
                amp_precision,
                max_surge_fee_wad,
                surge_threshold_wad,
                virtual_balance_0,
                virtual_balance_1,
            };
            let q = quote_balancer_with_flavor(&ext_view, idx_in, idx_out, amount_in)?;
            let next_state = if capture_state {
                if let Some(slot) = balances.get_mut(idx_in) {
                    *slot = q.new_balance_in;
                }
                if let Some(slot) = balances.get_mut(idx_out) {
                    *slot = q.new_balance_out;
                }
                Some(OverlayPoolState::MultiCoinBalances(Box::new(balances)))
            } else {
                None
            };
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::Balancer,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, BALANCER_SWAP_GAS),
                },
                next_state,
            ))
        }
        PoolKindTag::Pendle => {
            // Convention: CSR pool tokens for Pendle are `[PT, SY]` (idx 0 = PT, idx 1 = SY).
            let direction = match pair_direction(idx_in, idx_out)? {
                SwapDirection::ZeroForOne => PendleSwapDirection::PtForSy,
                SwapDirection::OneForZero => PendleSwapDirection::SyForPt,
            };
            let (state, reserve_fee_percent) = pendle_row_state(snapshot, row, override_state)?;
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
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, PENDLE_SWAP_GAS),
                },
                capture_state.then(|| {
                    OverlayPoolState::Pendle(Box::new((q.post_state, reserve_fee_percent)))
                }),
            ))
        }
        PoolKindTag::Erc4626 => {
            let (state, mode, direction) =
                extract_erc4626_row(snapshot, row, token_in, token_out, override_state)?;
            let q = quote_erc4626_with_mode(&state, mode, direction, amount_in)?;
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::Erc4626,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, ERC4626_EDGE_GAS),
                },
                capture_state.then(|| OverlayPoolState::Erc4626(Box::new(q.post_state))),
            ))
        }
        PoolKindTag::CurveCrypto => {
            let range = snapshot.curve_crypto.coin_range.get(row).copied().ok_or(
                ProtocolError::InvalidParameters("CurveCrypto coin_range missing"),
            )?;
            let (start, end) = range_bounds(range)?;
            let mut balances: SmallVec<[U256; MAX_STACK_COINS]> =
                if let Some(OverlayPoolState::MultiCoinBalances(b)) = override_state {
                    let mut copy = SmallVec::with_capacity(b.len());
                    copy.extend_from_slice(b);
                    copy
                } else {
                    let slice = snapshot.curve_crypto.balances.get(start..end).ok_or(
                        ProtocolError::InvalidParameters("CurveCrypto balances out of bounds"),
                    )?;
                    slice.iter().map(|b| b.to_u256()).collect()
                };
            let price_scale: SmallVec<[U256; MAX_CRYPTO_COINS]> = snapshot
                .curve_crypto
                .price_scale
                .get(start..end)
                .ok_or(ProtocolError::InvalidParameters(
                    "CurveCrypto price_scale out of bounds",
                ))?
                .iter()
                .map(|p| p.to_u256())
                .collect();
            let precisions: SmallVec<[U256; MAX_CRYPTO_COINS]> = snapshot
                .curve_crypto
                .precisions
                .get(start..end)
                .ok_or(ProtocolError::InvalidParameters(
                    "CurveCrypto precisions out of bounds",
                ))?
                .iter()
                .map(|p| p.to_u256())
                .collect();
            let view = CurveCryptoPoolView {
                balances: &balances,
                price_scale: &price_scale,
                precisions: &precisions,
                a: snapshot
                    .curve_crypto
                    .a
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters("CurveCrypto A missing"))?
                    .to_u256(),
                gamma: snapshot
                    .curve_crypto
                    .gamma
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters(
                        "CurveCrypto gamma missing",
                    ))?
                    .to_u256(),
                // Replayed balances no longer match the invariant pinned at hydration.
                d: if override_state.is_some() {
                    U256::ZERO
                } else {
                    snapshot
                        .curve_crypto
                        .d
                        .get(row)
                        .ok_or(ProtocolError::InvalidParameters("CurveCrypto D missing"))?
                        .to_u256()
                },
                mid_fee: *snapshot.curve_crypto.mid_fee.get(row).ok_or(
                    ProtocolError::InvalidParameters("CurveCrypto mid_fee missing"),
                )?,
                out_fee: *snapshot.curve_crypto.out_fee.get(row).ok_or(
                    ProtocolError::InvalidParameters("CurveCrypto out_fee missing"),
                )?,
                fee_gamma: snapshot
                    .curve_crypto
                    .fee_gamma
                    .get(row)
                    .ok_or(ProtocolError::InvalidParameters(
                        "CurveCrypto fee_gamma missing",
                    ))?
                    .to_u256(),
                admin_fee: *snapshot.curve_crypto.admin_fee.get(row).ok_or(
                    ProtocolError::InvalidParameters("CurveCrypto admin_fee missing"),
                )?,
            };
            let q = quote_curve_crypto_exchange_at_time(
                &view,
                idx_in,
                idx_out,
                amount_in,
                snapshot.header.timestamp,
                snapshot.curve_crypto.future_a_gamma_time_at(row),
            )?;
            let next_state = if capture_state {
                if let Some(slot) = balances.get_mut(idx_in) {
                    *slot = q.new_balance_in;
                }
                if let Some(slot) = balances.get_mut(idx_out) {
                    *slot = q.new_balance_out;
                }
                Some(OverlayPoolState::MultiCoinBalances(Box::new(balances)))
            } else {
                None
            };
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::CurveCrypto,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, CURVE_CRYPTO_SWAP_GAS),
                },
                next_state,
            ))
        }
        PoolKindTag::GyroElliptic => {
            let (mut balances, scales, flavor, swap_fee_wad, params) =
                gyro_row_columns(snapshot, row, override_state)?;
            let view = GyroPoolView {
                flavor,
                balances: &balances,
                scaling_factors: &scales,
                swap_fee_wad,
                params,
            };
            let q = quote_gyro_exact_in(&view, idx_in, idx_out, amount_in)?;
            let next_state = if capture_state {
                if let Some(slot) = balances.get_mut(idx_in) {
                    *slot = q.new_balance_in;
                }
                if let Some(slot) = balances.get_mut(idx_out) {
                    *slot = q.new_balance_out;
                }
                Some(OverlayPoolState::MultiCoinBalances(Box::new(balances)))
            } else {
                None
            };
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::GyroElliptic,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, GYRO_SWAP_GAS),
                },
                next_state,
            ))
        }
        PoolKindTag::DiscreteBin => {
            let direction = pair_direction(idx_in, idx_out)?;
            let inputs = extract_discrete_bin_inputs(
                snapshot,
                override_state,
                pool_id,
                row,
                tokens,
                direction,
            )?;
            let q = quote_discrete_bin_with_fees_mode(
                &inputs.view,
                inputs.overlay,
                direction,
                amount_in,
                inputs.timing,
                inputs.timestamp,
                inputs.fees,
                options.post_state.discrete_bin_post_state(),
            )?;
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::DiscreteBin,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: q.crossed_bins,
                    estimated_gas: estimate_pool_gas(
                        snapshot,
                        pool_id,
                        q.crossed_bins,
                        q.estimated_gas,
                    ),
                },
                capture_state.then(|| OverlayPoolState::DiscreteBin(Box::new(q.post_state))),
            ))
        }
        PoolKindTag::ProactivePmm => {
            let post = match override_state {
                Some(OverlayPoolState::ProactivePmm(state)) => Some(**state),
                _ => None,
            };
            let (q, state) = eval_pmm(snapshot, row, tokens, (idx_in, idx_out), amount_in, post)?;
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::ProactivePmm,
                    amount_in: q.amount_in,
                    amount_out: q.amount_out,
                    fee_paid: q.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, q.estimated_gas),
                },
                capture_state.then(|| OverlayPoolState::ProactivePmm(Box::new(state))),
            ))
        }
        PoolKindTag::ShiftedCp => {
            let direction = pair_direction(idx_in, idx_out)?;
            let (quote, next) = eval_shifted_cp(
                snapshot,
                row,
                tokens,
                direction,
                amount_in,
                override_state,
                options,
            )?;
            Ok((
                SwapQuote {
                    pool_id,
                    pool_kind: PoolKindTag::ShiftedCp,
                    amount_in: quote.amount_in,
                    amount_out: quote.amount_out,
                    fee_paid: quote.fee_paid,
                    crossed_ticks: 0,
                    estimated_gas: estimate_pool_gas(snapshot, pool_id, 0, quote.estimated_gas),
                },
                next,
            ))
        }
    }
}

type CurveCoins = SmallVec<[U256; MAX_STACK_COINS]>;

fn pendle_row_state(
    snapshot: &PoolSnapshot,
    row: usize,
    override_state: Option<&OverlayPoolState>,
) -> Result<(PendleMarketState, u8), ProtocolError> {
    if let Some(OverlayPoolState::Pendle(boxed)) = override_state {
        return Ok(**boxed);
    }
    let reserve_fee_percent =
        *snapshot
            .pendle
            .reserve_fee_percent
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "Pendle reserve_fee_percent missing",
            ))?;
    let state = PendleMarketState {
        total_pt: *snapshot
            .pendle
            .total_pt
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("Pendle row out of bounds"))?,
        total_sy: *snapshot
            .pendle
            .total_sy
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("Pendle total_sy missing"))?,
        total_lp: *snapshot
            .pendle
            .total_lp
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("Pendle total_lp missing"))?,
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
        last_ln_implied_rate: *snapshot.pendle.last_ln_implied_rate.get(row).ok_or(
            ProtocolError::InvalidParameters("Pendle last_ln_implied_rate missing"),
        )?,
        py_index_stored: snapshot
            .pendle
            .py_index_stored
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "Pendle py_index_stored missing",
            ))?
            .to_u256(),
    };
    Ok((state, reserve_fee_percent))
}

#[expect(
    clippy::too_many_lines,
    reason = "unpacks flavor-gated Gyro2/Gyro3/GyroE SoA parameter columns"
)]
fn gyro_row_columns(
    snapshot: &PoolSnapshot,
    row: usize,
    override_state: Option<&OverlayPoolState>,
) -> Result<
    (
        CurveCoins,
        CurveCoins,
        hpm_pool_state::GyroFlavor,
        u64,
        GyroEParams,
    ),
    ProtocolError,
> {
    let range = snapshot
        .gyro
        .token_range
        .get(row)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("Gyro token_range missing"))?;
    let (start, end) = range_bounds(range)?;
    let balances: CurveCoins = if let Some(OverlayPoolState::MultiCoinBalances(b)) = override_state
    {
        let mut copy = SmallVec::with_capacity(b.len());
        copy.extend_from_slice(b);
        copy
    } else {
        let slice =
            snapshot
                .gyro
                .balances
                .get(start..end)
                .ok_or(ProtocolError::InvalidParameters(
                    "Gyro balances out of bounds",
                ))?;
        slice.iter().map(|b| b.to_u256()).collect()
    };
    let scales: CurveCoins = snapshot
        .gyro
        .scaling_factors
        .get(start..end)
        .ok_or(ProtocolError::InvalidParameters(
            "Gyro scaling_factors out of bounds",
        ))?
        .iter()
        .map(|s| s.to_u256())
        .collect();
    let flavor = *snapshot
        .gyro
        .flavor
        .get(row)
        .ok_or(ProtocolError::InvalidParameters("Gyro flavor missing"))?;
    let swap_fee_wad =
        *snapshot
            .gyro
            .swap_fee_wad
            .get(row)
            .ok_or(ProtocolError::InvalidParameters(
                "Gyro swap_fee_wad missing",
            ))?;
    // Dispatch on `flavor` before unpacking the 12 GyroE-only derived columns.
    let params = match flavor {
        hpm_pool_state::GyroFlavor::Gyro2 => GyroEParams {
            alpha: snapshot
                .gyro
                .alpha
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro alpha missing"))?
                .to_i256(),
            beta: snapshot
                .gyro
                .beta
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro beta missing"))?
                .to_i256(),
            ..GyroEParams::zeroed()
        },
        hpm_pool_state::GyroFlavor::Gyro3 => GyroEParams {
            alpha: snapshot
                .gyro
                .alpha
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro alpha missing"))?
                .to_i256(),
            ..GyroEParams::zeroed()
        },
        hpm_pool_state::GyroFlavor::GyroE => GyroEParams {
            c: snapshot
                .gyro
                .c
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro c missing"))?
                .to_i256(),
            s: snapshot
                .gyro
                .s
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro s missing"))?
                .to_i256(),
            alpha: snapshot
                .gyro
                .alpha
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro alpha missing"))?
                .to_i256(),
            beta: snapshot
                .gyro
                .beta
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro beta missing"))?
                .to_i256(),
            lambda: snapshot
                .gyro
                .lambda
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro lambda missing"))?
                .to_i256(),
            tau_alpha_x: snapshot
                .gyro
                .tau_alpha_x
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro tau_alpha_x missing"))?
                .to_i256(),
            tau_alpha_y: snapshot
                .gyro
                .tau_alpha_y
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro tau_alpha_y missing"))?
                .to_i256(),
            tau_beta_x: snapshot
                .gyro
                .tau_beta_x
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro tau_beta_x missing"))?
                .to_i256(),
            tau_beta_y: snapshot
                .gyro
                .tau_beta_y
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro tau_beta_y missing"))?
                .to_i256(),
            u: snapshot
                .gyro
                .u
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro u missing"))?
                .to_i256(),
            v: snapshot
                .gyro
                .v
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro v missing"))?
                .to_i256(),
            w: snapshot
                .gyro
                .w
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro w missing"))?
                .to_i256(),
            z: snapshot
                .gyro
                .z
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro z missing"))?
                .to_i256(),
            d_sq: snapshot
                .gyro
                .d_sq
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("Gyro d_sq missing"))?
                .to_i256(),
        },
    };
    Ok((balances, scales, flavor, swap_fee_wad, params))
}

fn curve_columns(
    table: &hpm_pool_state::CurveNgSoA,
    row: usize,
    state: Option<&OverlayPoolState>,
) -> Result<(CurveCoins, CurveCoins), ProtocolError> {
    let range = table
        .coin_range
        .get(row)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "CurveNg coin range missing",
        ))?;
    let (start, end) = range_bounds(range)?;
    let balances = match state {
        Some(OverlayPoolState::MultiCoinBalances(balances)) => CurveCoins::from_slice(balances),
        Some(OverlayPoolState::CurveBaseBalances(st)) => CurveCoins::from_slice(&st.balances),
        _ => table
            .balances
            .get(start..end)
            .ok_or(ProtocolError::InvalidParameters(
                "CurveNg balances out of bounds",
            ))?
            .iter()
            .map(|balance| balance.to_u256())
            .collect(),
    };
    let rates = table
        .stored_rates
        .get(start..end)
        .ok_or(ProtocolError::InvalidParameters(
            "CurveNg rates out of bounds",
        ))?
        .iter()
        .map(|rate| rate.to_u256())
        .collect();
    Ok((balances, rates))
}

fn curve_view<'a>(
    snapshot: &PoolSnapshot,
    row: usize,
    balances: &'a [U256],
    rates: &'a [U256],
) -> Result<CurveNgPoolView<'a>, ProtocolError> {
    let table = &snapshot.curve_ng;
    let field = |column: &[u64]| {
        column
            .get(row)
            .copied()
            .ok_or(ProtocolError::InvalidParameters(
                "CurveNg parameter missing",
            ))
    };
    Ok(CurveNgPoolView {
        balances,
        stored_rates: rates,
        initial_a: field(&table.initial_a)?,
        future_a: field(&table.future_a)?,
        initial_a_time: field(&table.initial_a_time)?,
        future_a_time: field(&table.future_a_time)?,
        fee: field(&table.fee)?,
        offpeg_fee_multiplier: field(&table.offpeg_fee_multiplier)?,
        admin_fee: field(&table.admin_fee)?,
        now_timestamp: snapshot.header.timestamp,
    })
}

fn curve_row(snapshot: &PoolSnapshot, pool: PoolId) -> Result<usize, ProtocolError> {
    let locator = snapshot
        .csr
        .locator(pool)
        .filter(|loc| loc.protocol_tag == PoolKindTag::CurveNg)
        .ok_or(ProtocolError::InvalidParameters(
            "linked Curve base pool is missing",
        ))?;
    if locator.flags.contains(PoolFlags::PAUSED) {
        return Err(ProtocolError::PoolPaused {
            pool_id: Some(pool),
        });
    }
    usize::try_from(locator.row_index).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

fn curve_balance_state(balances: CurveCoins, supply: Option<U256>) -> OverlayPoolState {
    match supply {
        Some(supply) => OverlayPoolState::CurveBaseBalances(Box::new(CurveBaseBalancesState {
            balances,
            supply,
        })),
        None => OverlayPoolState::MultiCoinBalances(Box::new(balances)),
    }
}

fn curve_supply(
    snapshot: &PoolSnapshot,
    row: usize,
    state: Option<&OverlayPoolState>,
) -> Option<U256> {
    if let Some(OverlayPoolState::CurveBaseBalances(st)) = state {
        return Some(st.supply);
    }
    snapshot
        .curve_ng
        .lp_total_supply
        .get(row)
        .map(|word| word.to_u256())
}

struct CurveUnderlyingTransition {
    quote: SwapQuote,
    meta_state: Option<OverlayPoolState>,
    base_pool: PoolId,
    base_state: Option<OverlayPoolState>,
}

#[expect(
    clippy::too_many_lines,
    reason = "resolves a linked metapool and evaluates both reserve transitions"
)]
fn eval_curve_underlying(
    snapshot: &PoolSnapshot,
    overlay: Option<&PoolOverlay<'_>>,
    meta_pool: PoolId,
    tokens: [TokenId; 2],
    amount_in: U256,
    post_state: PostStateMode,
) -> Result<Option<CurveUnderlyingTransition>, ProtocolError> {
    if snapshot.curve_ng.flavor.is_empty() {
        return Ok(None);
    }
    let Some(locator) = snapshot
        .csr
        .locator(meta_pool)
        .filter(|loc| loc.protocol_tag == PoolKindTag::CurveNg)
    else {
        return Ok(None);
    };
    let meta_row = usize::try_from(locator.row_index)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let table = &snapshot.curve_ng;
    if table.flavor_at(meta_row) != Some(CurveStableFlavor::MetaPool) {
        return Ok(None);
    }
    let Some(meta_tokens) = snapshot.csr.tokens_for_pool(meta_pool) else {
        return Err(ProtocolError::InvalidParameters(
            "Curve metapool tokens missing",
        ));
    };
    if snapshot
        .venue_meta(meta_pool)
        .is_none_or(|m| m.wire_abi != hpm_domain::SwapWireAbi::CurveUnderlying)
        && meta_tokens.len() == 2
        && tokens.iter().all(|token| meta_tokens.contains(token))
    {
        return Ok(None);
    }
    let _ = curve_row(snapshot, meta_pool)?;
    let base_pool = table
        .base_pool_id_at(meta_row)
        .filter(|&pool| pool != meta_pool)
        .ok_or(ProtocolError::InvalidParameters(
            "Curve metapool base pool ID missing",
        ))?;
    let base_row = curve_row(snapshot, base_pool)?;
    let base_tokens =
        snapshot
            .csr
            .tokens_for_pool(base_pool)
            .ok_or(ProtocolError::InvalidParameters(
                "Curve base pool tokens missing",
            ))?;
    let underlying_index = |token| {
        if Some(&token) == meta_tokens.first() {
            Ok(0)
        } else {
            base_tokens
                .iter()
                .position(|&t| t == token)
                .map(|i| i + 1)
                .ok_or(ProtocolError::InvalidParameters(
                    "token absent from Curve underlying pool",
                ))
        }
    };
    let state_for = |pool| overlay.and_then(|ov| ov.find_entry_state(pool));
    let (meta_balances, meta_rates) = curve_columns(table, meta_row, state_for(meta_pool))?;
    let (base_balances, base_rates) = curve_columns(table, base_row, state_for(base_pool))?;
    let base_supply = curve_supply(snapshot, base_row, state_for(base_pool));
    let meta_view = curve_view(snapshot, meta_row, &meta_balances, &meta_rates)?;
    let base = CurveBasePoolView {
        pool: curve_view(snapshot, base_row, &base_balances, &base_rates)?,
        flavor: table.flavor_at(base_row).unwrap_or_default(),
        a_precision: table.a_precision_at(base_row).unwrap_or(100),
        lp_total_supply: base_supply.unwrap_or_default(),
    };
    let vp = table
        .base_virtual_price_at(meta_row)
        .map(U256Bytes::to_u256)
        .ok_or(ProtocolError::InvalidParameters(
            "Curve base virtual price missing",
        ))?;
    let [token_in, token_out] = tokens;
    let i = underlying_index(token_in)?;
    let j = underlying_index(token_out)?;
    let quote = quote_curve_metapool_underlying(
        &meta_view,
        table.a_precision_at(meta_row).unwrap_or(100),
        vp,
        base,
        i,
        j,
        amount_in,
    )?;
    let capture_state = matches!(post_state, PostStateMode::Capture);
    Ok(Some(CurveUnderlyingTransition {
        quote: SwapQuote {
            pool_id: meta_pool,
            pool_kind: PoolKindTag::CurveNg,
            amount_in,
            amount_out: quote.amount_out,
            fee_paid: if j == 0 {
                quote.meta_fee_paid
            } else {
                quote.base_fee_paid
            },
            crossed_ticks: 0,
            estimated_gas: estimate_pool_gas(snapshot, meta_pool, 0, 230_000),
        },
        meta_state: capture_state.then(|| {
            OverlayPoolState::MultiCoinBalances(Box::new(CurveCoins::from_slice(
                &quote.meta_balances,
            )))
        }),
        base_pool,
        base_state: capture_state.then(|| {
            curve_balance_state(
                quote.base_balances,
                base_supply.map(|_| quote.base_lp_total_supply),
            )
        }),
    }))
}

fn eval_shifted_cp(
    snapshot: &PoolSnapshot,
    row: usize,
    pair: &[TokenId],
    direction: SwapDirection,
    amount_in: U256,
    override_state: Option<&OverlayPoolState>,
    options: SwapEvalOptions,
) -> Result<(ShiftedCpQuote, Option<OverlayPoolState>), ProtocolError> {
    let capture_state = matches!(options.post_state, PostStateMode::Capture);
    let (extracted, _) = extract_shifted_cp_row(snapshot, row, pair, direction, override_state)?;
    match extracted {
        ShiftedCpRow::Carbon {
            orders,
            strategy_id,
            fee_ppm,
        } => {
            let (quote, orders) =
                quote_carbon_exact_in(orders, strategy_id, fee_ppm, direction, amount_in)?;
            Ok((
                quote,
                capture_state.then(|| OverlayPoolState::Carbon(Box::new(orders))),
            ))
        }
        ShiftedCpRow::Fluid {
            curves,
            token_decimals,
            fee_ppm,
        } => {
            let (quote, curves) = quote_fluid_t1_with_policy(
                curves,
                token_decimals,
                fee_ppm,
                direction,
                amount_in,
                options.fluid_policy,
            )?;
            Ok((
                quote,
                capture_state.then(|| {
                    OverlayPoolState::Fluid(Box::new(FluidReplayState {
                        curves,
                        caps: [quote.new_real_r0, quote.new_real_r1],
                    }))
                }),
            ))
        }
        ShiftedCpRow::Pool { view, fictitious } => {
            if let Some(fict) = fictitious {
                let (quote, fictitious) =
                    quote_smardex_exact_in(&view, fict, direction, amount_in)?;
                let real = [quote.new_real_r0, quote.new_real_r1];
                return Ok((
                    quote,
                    capture_state.then(|| {
                        OverlayPoolState::SmarDex(Box::new(SmarDexReplayState { real, fictitious }))
                    }),
                ));
            }
            let q = quote_shifted_cp_exact_in(&view, direction, amount_in)?;
            Ok((
                q,
                capture_state.then_some(OverlayPoolState::ShiftedCp {
                    real_r0: q.new_real_r0,
                    real_r1: q.new_real_r1,
                }),
            ))
        }
    }
}

type PmmRowLoaded = (ProactivePmmView, Option<WooFiSecondBase>, PmmReplayState);

fn load_pmm_row(
    snapshot: &PoolSnapshot,
    row: usize,
    tokens: &[TokenId],
    post: Option<PmmReplayState>,
) -> Result<PmmRowLoaded, ProtocolError> {
    let table = &snapshot.proactive_pmm;
    let flavor = table
        .flavor
        .get(row)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("PMM flavor missing"))?;
    let second = table.woofi_second_base.get(row).copied().flatten();
    let state = if let Some(post) = post {
        post
    } else {
        PmmReplayState {
            reserve0: table
                .reserve0
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("PMM reserve0 missing"))?
                .to_u256(),
            reserve1: table
                .reserve1
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("PMM reserve1 missing"))?
                .to_u256(),
            r_state: *table
                .r_state
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("PMM r_state missing"))?,
            guide_price: table
                .guide_price_e18
                .get(row)
                .ok_or(ProtocolError::InvalidParameters("PMM guide_price missing"))?
                .to_u256(),
            second_base: second.map(|s| (s.reserve.to_u256(), s.oracle_price.to_u256())),
        }
    };
    let dec = |idx: usize| {
        tokens
            .get(idx)
            .and_then(|&tid| snapshot.token_meta(tid))
            .map(|token| token.decimals)
            .ok_or(ProtocolError::InvalidParameters(
                "PMM token decimals missing",
            ))
    };
    let woofi = if flavor == PmmFlavor::WooFiSpmm {
        Some(WooFiTerms {
            base_decimals: dec(0)?,
            quote_decimals: dec(1)?,
            oracle_decimals: table.oracle_decimals.get(row).copied().unwrap_or(18),
            fee_rate_e5: table.fee_rate_e5.get(row).copied(),
            max_notional_swap: table.max_notional_swap.get(row).map(|v| v.to_u256()),
        })
    } else {
        None
    };
    Ok((
        load_pmm_view(table, row, state, flavor, woofi)?,
        second,
        state,
    ))
}

fn build_woofi_second_view(
    snapshot: &PoolSnapshot,
    tokens: &[TokenId],
    view: &ProactivePmmView,
    second: Option<WooFiSecondBase>,
    state: PmmReplayState,
) -> Result<ProactivePmmView, ProtocolError> {
    let ((sb, (reserve, price)), terms) =
        second
            .zip(state.second_base)
            .zip(view.woofi)
            .ok_or(ProtocolError::InvalidParameters(
                "WooPPV2 second base metadata missing",
            ))?;
    let base_decimals = tokens
        .get(2)
        .and_then(|&tid| snapshot.token_meta(tid))
        .map(|token| token.decimals)
        .ok_or(ProtocolError::InvalidParameters(
            "PMM token decimals missing",
        ))?;
    Ok(ProactivePmmView {
        reserve0: reserve,
        guide_price_e18: price,
        spread_e18: sb.spread_e18,
        coeff_e18: sb.coeff_e18,
        max_gamma_e18: sb.max_gamma_e18,
        woofi: Some(WooFiTerms {
            base_decimals,
            oracle_decimals: sb.oracle_decimals,
            fee_rate_e5: Some(sb.fee_rate_e5),
            max_notional_swap: Some(sb.max_notional_swap.to_u256()),
            ..terms
        }),
        ..*view
    })
}

fn try_prepare_woofi_kernel(
    snapshot: &PoolSnapshot,
    row: usize,
    tokens: &[TokenId],
    (idx_in, idx_out): (usize, usize),
    override_state: Option<&OverlayPoolState>,
) -> Option<PreparedWooFi> {
    if snapshot.proactive_pmm.flavor.get(row).copied()? != PmmFlavor::WooFiSpmm {
        return None;
    }
    let post = match override_state {
        Some(OverlayPoolState::ProactivePmm(st)) => Some(**st),
        _ => None,
    };
    let (view, second, state) = load_pmm_row(snapshot, row, tokens, post).ok()?;
    match (idx_in, idx_out) {
        (0, 1) => PreparedWooFi::try_prepare(&view, SwapDirection::ZeroForOne),
        (1, 0) => PreparedWooFi::try_prepare(&view, SwapDirection::OneForZero),
        (2, 1) => PreparedWooFi::try_prepare(
            &build_woofi_second_view(snapshot, tokens, &view, second, state).ok()?,
            SwapDirection::ZeroForOne,
        ),
        (1, 2) => PreparedWooFi::try_prepare(
            &build_woofi_second_view(snapshot, tokens, &view, second, state).ok()?,
            SwapDirection::OneForZero,
        ),
        _ => None,
    }
}

fn eval_pmm(
    snapshot: &PoolSnapshot,
    row: usize,
    tokens: &[TokenId],
    (idx_in, idx_out): (usize, usize),
    amount_in: U256,
    post: Option<PmmReplayState>,
) -> Result<(ProactivePmmQuote, PmmReplayState), ProtocolError> {
    let (view, second, state) = load_pmm_row(snapshot, row, tokens, post)?;
    let q = if idx_in < 2 && idx_out < 2 {
        quote_pmm_exact_in(&view, pair_direction(idx_in, idx_out)?, amount_in)?
    } else {
        let second_view = build_woofi_second_view(snapshot, tokens, &view, second, state)?;
        return eval_woofi_second_base(&view, &second_view, (idx_in, idx_out), amount_in);
    };
    Ok((
        q,
        PmmReplayState {
            reserve0: q.new_reserve0,
            reserve1: q.new_reserve1,
            r_state: q.new_r_state,
            guide_price: q.new_guide_price,
            ..state
        },
    ))
}

fn load_pmm_view(
    table: &hpm_pool_state::ProactivePmmSoA,
    row: usize,
    state: PmmReplayState,
    flavor: PmmFlavor,
    woofi: Option<WooFiTerms>,
) -> Result<ProactivePmmView, ProtocolError> {
    Ok(ProactivePmmView {
        flavor,
        reserve0: state.reserve0,
        reserve1: state.reserve1,
        guide_price_e18: state.guide_price,
        k_e18: table
            .k_e18
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("PMM k_e18 missing"))?
            .to_u256(),
        b0: table
            .b0
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("PMM b0 missing"))?
            .to_u256(),
        q0: table
            .q0
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("PMM q0 missing"))?
            .to_u256(),
        r_state: state.r_state,
        lp_fee_e18: *table
            .lp_fee_e18
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("PMM lp_fee missing"))?,
        mt_fee_e18: *table
            .mt_fee_e18
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("PMM mt_fee missing"))?,
        spread_e18: *table
            .spread_e18
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("PMM spread missing"))?,
        coeff_e18: *table
            .coeff_e18
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("PMM coeff missing"))?,
        max_gamma_e18: *table
            .max_gamma_e18
            .get(row)
            .ok_or(ProtocolError::InvalidParameters("PMM max_gamma missing"))?,
        woofi,
    })
}

fn eval_woofi_second_base(
    primary: &ProactivePmmView,
    second: &ProactivePmmView,
    (idx_in, idx_out): (usize, usize),
    amount_in: U256,
) -> Result<(ProactivePmmQuote, PmmReplayState), ProtocolError> {
    let (q, other_base) = match (idx_in, idx_out) {
        (2, 1) | (1, 2) => {
            let direction = if idx_in == 2 {
                SwapDirection::ZeroForOne
            } else {
                SwapDirection::OneForZero
            };
            let second_quote = quote_pmm_exact_in(second, direction, amount_in)?;
            let post_second = (second_quote.new_reserve0, second_quote.new_guide_price);
            (
                ProactivePmmQuote {
                    new_reserve0: primary.reserve0,
                    new_guide_price: primary.guide_price_e18,
                    ..second_quote
                },
                post_second,
            )
        }
        (0, 2) | (2, 0) => {
            let forward = idx_in == 0;
            let (source, destination) = if forward {
                (primary, second)
            } else {
                (second, primary)
            };
            let trade = quote_woofi_base_to_base(source, destination, amount_in)?;
            let from = (trade.reserve_in, trade.price_in);
            let to = (trade.reserve_out, trade.price_out);
            let ((reserve0, guide_price), other_base) =
                if forward { (from, to) } else { (to, from) };
            (
                ProactivePmmQuote {
                    amount_in,
                    amount_out: trade.amount_out,
                    fee_paid: trade.fee_paid,
                    new_reserve0: reserve0,
                    new_reserve1: trade.quote_reserve,
                    new_r_state: primary.r_state,
                    new_guide_price: guide_price,
                    estimated_gas: WOOFI_SPMM_SWAP_GAS,
                },
                other_base,
            )
        }
        _ => {
            return Err(ProtocolError::InvalidParameters(
                "invalid WooPPV2 token pair",
            ));
        }
    };
    Ok((
        q,
        PmmReplayState {
            reserve0: q.new_reserve0,
            reserve1: q.new_reserve1,
            r_state: q.new_r_state,
            guide_price: q.new_guide_price,
            second_base: Some(other_base),
        },
    ))
}

fn directional_fee_at(
    direction: SwapDirection,
    row: usize,
    fee_01: &[u32],
    fee_10: &[u32],
) -> Option<u32> {
    match direction {
        SwapDirection::ZeroForOne => fee_01,
        SwapDirection::OneForZero => fee_10,
    }
    .get(row)
    .copied()
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "internal CLMM/UniV4 SoA dispatcher avoiding code duplication across UniV3, AeroCl, and UniV4"
)]
fn eval_clmm_table(
    snapshot: &PoolSnapshot,
    clmm: &ClmmSoA,
    kind: PoolKindTag,
    pool_id: PoolId,
    row: usize,
    direction: SwapDirection,
    amount_in: U256,
    override_state: Option<&OverlayPoolState>,
    v4_guard: Option<(
        &hpm_pool_state::UniV4PoolKey,
        HookPolicy,
        SingletonVariant,
        u32,
        Option<u32>,
    )>,
    post_state: PostStateMode,
) -> Result<(SwapQuote, Option<OverlayPoolState>), ProtocolError> {
    let post_tick = post_state.compute_post_tick();
    let (sqrt_price_x96, tick, liquidity) = match override_state {
        Some(OverlayPoolState::Clmm {
            sqrt_price_x96,
            liquidity_ne,
            tick,
        }) => (*sqrt_price_x96, *tick, u128::from_ne_bytes(*liquidity_ne)),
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
    let flavor = clmm.flavor_at(row).unwrap_or(ClmmFlavor::UniV3Q96);
    let fee_ppm = if flavor == ClmmFlavor::EkuboQ128 && v4_guard.is_none() {
        0
    } else {
        clmm.replay_fee_ppm(row)
            .ok_or(ProtocolError::InvalidParameters("CLMM fee_ppm missing"))?
    };
    let fee_otz_ppm = clmm.replay_fee_otz_ppm(row).unwrap_or(fee_ppm);
    let ambient_liq = clmm.ambient_liq_at(row);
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
    let protocol_fee = directional_fee_at(
        direction,
        row,
        &clmm.protocol_fee_01_ppm,
        &clmm.protocol_fee_10_ppm,
    )
    .unwrap_or_default();
    let q = match v4_guard {
        Some((key, policy, variant, effective_fee, singleton_fee)) => {
            quote_univ4_with_fees_and_post_tick(
                key,
                policy,
                variant,
                (effective_fee, singleton_fee.unwrap_or(protocol_fee)),
                &view,
                (direction, amount_in, post_tick),
            )?
        }
        None if flavor == ClmmFlavor::EkuboQ128 => {
            let fee = clmm
                .ekubo_fee_q64_at(row)
                .ok_or(ProtocolError::InsufficientLiquidity {
                    pool_id: Some(pool_id),
                    detail: "Ekubo native fee is missing",
                })?;
            clmm::quote_ekubo_with_coverage(
                &view,
                clmm.hydrated_word_bounds.get(row).copied(),
                fee,
                direction,
                amount_in,
                post_tick,
            )?
        }
        None if protocol_fee != 0
            && matches!(flavor, ClmmFlavor::UniV3Q96 | ClmmFlavor::AlgebraDynFee) =>
        {
            let lp_fee =
                if flavor == ClmmFlavor::AlgebraDynFee && direction == SwapDirection::OneForZero {
                    fee_otz_ppm
                } else {
                    fee_ppm
                };
            let swap_ppm = clmm::composite_swap_fee_ppm(protocol_fee, lp_fee)?;
            let view = ClmmPoolView {
                fee_ppm: swap_ppm,
                ..view
            };
            clmm::quote_clmm_with_fee_split(
                &view,
                direction,
                amount_in,
                ClmmFeeSplit::Singleton {
                    protocol_ppm: protocol_fee,
                    swap_ppm,
                },
                post_tick,
            )?
        }
        None => quote_clmm_with_flavor_and_protocol_take(
            &view,
            flavor,
            ClmmFlavorExtras {
                fee_otz_ppm,
                ambient_liq,
                protocol_take: clmm.protocol_take.get(row).copied().unwrap_or_default(),
            },
            direction,
            amount_in,
            post_tick,
        )?,
    };
    Ok((
        SwapQuote {
            pool_id,
            pool_kind: kind,
            amount_in: q.amount_in,
            amount_out: q.amount_out,
            fee_paid: q.fee_paid,
            crossed_ticks: q.crossed_ticks,
            estimated_gas: estimate_pool_gas(snapshot, pool_id, q.crossed_ticks, q.estimated_gas),
        },
        matches!(post_state, PostStateMode::Capture).then_some(OverlayPoolState::Clmm {
            sqrt_price_x96: q.post_state.sqrt_price_x96,
            liquidity_ne: q.post_state.liquidity.to_ne_bytes(),
            tick: q.post_state.tick,
        }),
    ))
}

#[expect(
    clippy::too_many_lines,
    reason = "closed exhaustive state commit across all 14 PoolKindTag SoA partitions"
)]
fn commit_state_to_snapshot(
    snapshot: &mut PoolSnapshot,
    kind: PoolKindTag,
    row: usize,
    state: OverlayPoolState,
) -> Result<(), ProtocolError> {
    match (kind, state) {
        (
            PoolKindTag::UniV2,
            OverlayPoolState::UniV2 {
                reserve0_ne,
                reserve1_ne,
            },
        ) => {
            if let Some(s) = snapshot.uni_v2.reserve0.get_mut(row) {
                *s = u128::from_ne_bytes(reserve0_ne);
            }
            if let Some(s) = snapshot.uni_v2.reserve1.get_mut(row) {
                *s = u128::from_ne_bytes(reserve1_ne);
            }
            // Clear applied TWAMM virtual offsets on in-place mutation so they are not re-applied.
            if let Some(s) = snapshot.uni_v2.twamm_virtual_offset0.get_mut(row) {
                *s = 0;
            }
            if let Some(s) = snapshot.uni_v2.twamm_virtual_offset1.get_mut(row) {
                *s = 0;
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
        (
            PoolKindTag::UniV3,
            OverlayPoolState::Clmm {
                sqrt_price_x96,
                liquidity_ne,
                tick,
            },
        ) => {
            commit_clmm_row(
                &mut snapshot.uni_v3,
                row,
                ClmmPostState {
                    sqrt_price_x96,
                    tick,
                    liquidity: u128::from_ne_bytes(liquidity_ne),
                },
            );
        }
        (
            PoolKindTag::AeroCl,
            OverlayPoolState::Clmm {
                sqrt_price_x96,
                liquidity_ne,
                tick,
            },
        ) => {
            commit_clmm_row(
                &mut snapshot.aero_cl,
                row,
                ClmmPostState {
                    sqrt_price_x96,
                    tick,
                    liquidity: u128::from_ne_bytes(liquidity_ne),
                },
            );
        }
        (
            PoolKindTag::UniV4,
            OverlayPoolState::Clmm {
                sqrt_price_x96,
                liquidity_ne,
                tick,
            },
        ) => {
            commit_clmm_row(
                &mut snapshot.uni_v4.clmm,
                row,
                ClmmPostState {
                    sqrt_price_x96,
                    tick,
                    liquidity: u128::from_ne_bytes(liquidity_ne),
                },
            );
        }
        (PoolKindTag::CurveNg, OverlayPoolState::CurveBaseBalances(st)) => {
            commit_curve_balances(&mut snapshot.curve_ng, row, &st.balances)?;
            if let Some(slot) = snapshot.curve_ng.lp_total_supply.get_mut(row) {
                *slot = st.supply.into();
            }
        }
        (PoolKindTag::CurveNg, OverlayPoolState::MultiCoinBalances(balances)) => {
            commit_curve_balances(&mut snapshot.curve_ng, row, &balances)?;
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
        (PoolKindTag::Pendle, OverlayPoolState::Pendle(boxed)) => {
            let (p, _) = *boxed;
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
        (PoolKindTag::CurveCrypto, OverlayPoolState::MultiCoinBalances(bals)) => {
            if let Some(d) = snapshot.curve_crypto.d.get_mut(row) {
                *d = U256Bytes::default();
            }
            if let Some(&range) = snapshot.curve_crypto.coin_range.get(row) {
                let (start, end) = range_bounds(range)?;
                if let Some(slice) = snapshot.curve_crypto.balances.get_mut(start..end) {
                    for (dst, src) in slice.iter_mut().zip(bals.iter()) {
                        *dst = U256Bytes::from(*src);
                    }
                }
            }
        }
        (PoolKindTag::GyroElliptic, OverlayPoolState::MultiCoinBalances(bals)) => {
            if let Some(&range) = snapshot.gyro.token_range.get(row) {
                let (start, end) = range_bounds(range)?;
                if let Some(slice) = snapshot.gyro.balances.get_mut(start..end) {
                    for (dst, src) in slice.iter_mut().zip(bals.iter()) {
                        *dst = U256Bytes::from(*src);
                    }
                }
            }
        }
        (PoolKindTag::DiscreteBin, OverlayPoolState::DiscreteBin(st)) => {
            commit_liquidity_book_references(&mut snapshot.discrete_bin, row, &st);
            if let Some(s) = snapshot.discrete_bin.active_id.get_mut(row) {
                *s = st.active_id;
            }
            if let Some(s) = snapshot.discrete_bin.vol_accum.get_mut(row) {
                *s = st.vol_accum;
            }
            if let Some(&range) = snapshot.discrete_bin.bin_page_range.get(row) {
                let (start, end) = range_bounds(range)?;
                if let Some(ids) = snapshot.discrete_bin.bins.bin_id.get(start..end) {
                    for &(bid, rx, ry) in &st.modified_bins {
                        if let Ok(rel) = ids.binary_search(&bid)
                            && let Some(abs) = start.checked_add(rel)
                        {
                            if let Some(slot) = snapshot.discrete_bin.bins.reserve_x.get_mut(abs) {
                                *slot = rx;
                            }
                            if let Some(slot) = snapshot.discrete_bin.bins.reserve_y.get_mut(abs) {
                                *slot = ry;
                            }
                        }
                    }
                }
            }
        }
        (PoolKindTag::ProactivePmm, OverlayPoolState::ProactivePmm(state)) => {
            let table = &mut snapshot.proactive_pmm;
            if let Some(s) = table.reserve0.get_mut(row) {
                *s = U256Bytes::from(state.reserve0);
            }
            if let Some(s) = table.reserve1.get_mut(row) {
                *s = U256Bytes::from(state.reserve1);
            }
            if let Some(s) = table.r_state.get_mut(row) {
                *s = state.r_state;
            }
            if let Some(s) = table.guide_price_e18.get_mut(row) {
                *s = U256Bytes::from(state.guide_price);
            }
            if let Some((reserve, price)) = state.second_base
                && let Some(Some(base)) = table.woofi_second_base.get_mut(row)
            {
                base.reserve = U256Bytes::from(reserve);
                base.oracle_price = U256Bytes::from(price);
            }
        }
        (PoolKindTag::ShiftedCp, OverlayPoolState::ShiftedCp { real_r0, real_r1 }) => {
            if let Some(s) = snapshot.shifted_cp.real_r0.get_mut(row) {
                *s = U256Bytes::from(real_r0);
            }
            if let Some(s) = snapshot.shifted_cp.real_r1.get_mut(row) {
                *s = U256Bytes::from(real_r1);
            }
        }
        (PoolKindTag::ShiftedCp, OverlayPoolState::SmarDex(st)) => {
            let [r0, r1] = st.real;
            let table = &mut snapshot.shifted_cp;
            if let Some(slot) = table.real_r0.get_mut(row) {
                *slot = r0.into();
            }
            if let Some(slot) = table.real_r1.get_mut(row) {
                *slot = r1.into();
            }
            if let Some(slot) = table.smardex_fictitious.get_mut(row) {
                *slot = Some(st.fictitious.map(U256Bytes::from));
            }
        }
        (PoolKindTag::ShiftedCp, OverlayPoolState::Carbon(boxed)) => {
            let orders = *boxed;
            let table = &mut snapshot.shifted_cp;
            let [first, second] = orders;
            if let Some(slot) = table.carbon_orders.get_mut(row) {
                *slot = Some(orders);
            }
            if let Some(slot) = table.real_r0.get_mut(row) {
                *slot = U256::from(first.y).into();
            }
            if let Some(slot) = table.real_r1.get_mut(row) {
                *slot = U256::from(second.y).into();
            }
        }
        (PoolKindTag::ShiftedCp, OverlayPoolState::Fluid(st)) => {
            let [cap0, cap1] = st.caps;
            let table = &mut snapshot.shifted_cp;
            if let Some(slot) = table.fluid_curves.get_mut(row) {
                *slot = Some(st.curves);
            }
            if let Some(slot) = table.max_out_0.get_mut(row) {
                *slot = cap0.into();
            }
            if let Some(slot) = table.max_out_1.get_mut(row) {
                *slot = cap1.into();
            }
        }
        _ => {
            return Err(ProtocolError::InvalidParameters(
                "mismatched overlay state variant for PoolKindTag",
            ));
        }
    }
    snapshot.bump_state_revision();
    Ok(())
}

fn commit_curve_balances(
    table: &mut hpm_pool_state::CurveNgSoA,
    row: usize,
    balances: &[U256],
) -> Result<(), ProtocolError> {
    if let Some(&range) = table.coin_range.get(row) {
        let (start, end) = range_bounds(range)?;
        if let Some(slice) = table.balances.get_mut(start..end) {
            for (dst, &src) in slice.iter_mut().zip(balances) {
                *dst = src.into();
            }
        }
    }
    Ok(())
}

fn commit_liquidity_book_references(
    table: &mut DiscreteBinSoA,
    row: usize,
    state: &DiscreteBinOverlayState,
) {
    if let Some(reference) = state.lb_volatility {
        // Materialize absent columns only when an older row first records its references.
        if table.id_reference.is_empty() {
            table.id_reference.extend_from_slice(&table.active_id);
        }
        if table.volatility_reference.is_empty() {
            table
                .volatility_reference
                .extend_from_slice(&table.vol_accum);
        }
        if let Some(slot) = table.id_reference.get_mut(row) {
            *slot = reference.id_reference;
        }
        if let Some(slot) = table.volatility_reference.get_mut(row) {
            *slot = reference.volatility_reference;
        }
    }
    if let Some(timestamp) = state.time_of_last_update {
        if table.time_of_last_update.is_empty() {
            table.time_of_last_update.resize(table.pool_ids.len(), 0);
        }
        if let Some(slot) = table.time_of_last_update.get_mut(row) {
            *slot = timestamp;
        }
    }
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

#[cfg(test)]
mod overlay_size_tests {
    use core::mem::size_of;

    use super::{OverlayPoolState, PoolOverlay};

    #[test]
    fn overlay_pool_state_and_pool_overlay_are_compact() {
        assert!(
            size_of::<OverlayPoolState>() <= 80,
            "OverlayPoolState must stay <= 80 bytes, got {}",
            size_of::<OverlayPoolState>()
        );
        assert!(
            size_of::<OverlayPoolState>() <= 72,
            "OverlayPoolState target is <= 72 bytes, got {}",
            size_of::<OverlayPoolState>()
        );
        assert!(
            size_of::<PoolOverlay<'_>>() <= 1_400,
            "PoolOverlay must stay compact (~1.3 KB), got {}",
            size_of::<PoolOverlay<'_>>()
        );
    }
}

#[cfg(test)]
mod spot_rate_parity_tests {
    use alloy_primitives::{Address, B256, U256};
    use hpm_pool_state::{
        AddressBytes, B256Bytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
        PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, TokenFlags, TokenId, TokenMeta,
        U256Bytes, UniV2Flavor, VaultPauseState, WrapperMode,
    };

    use super::{
        POW10_U128, WAD, mul_div_down, pow10_u128, quote_pool_spot_rate_e18, quote_pool_swap,
    };
    use crate::error::ProtocolError;

    fn quote_pool_spot_rate_e18_reference(
        snapshot: &PoolSnapshot,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        probe_amount_in: Option<U256>,
    ) -> Result<U256, ProtocolError> {
        let in_dec = snapshot
            .token_meta(token_in)
            .map_or(18u8, |m| m.decimals)
            .min(36);
        let out_dec = snapshot
            .token_meta(token_out)
            .map_or(18u8, |m| m.decimals)
            .min(36);

        let dx = match probe_amount_in {
            Some(amt) if !amt.is_zero() => amt,
            _ => {
                let unit_in = U256::from(10u64).pow(U256::from(in_dec));
                (unit_in / U256::from(1_000u64)).max(U256::from(1u64))
            }
        };

        let quote = quote_pool_swap(snapshot, pool_id, token_in, token_out, dx)?;
        if quote.amount_out.is_zero() {
            return Ok(U256::ZERO);
        }
        let scale_in = U256::from(10u64).pow(U256::from(in_dec));
        let scale_out = U256::from(10u64).pow(U256::from(out_dec));
        let step1 = mul_div_down(quote.amount_out, scale_in, scale_out)?;
        mul_div_down(step1, WAD, dx)
    }

    fn build_univ2_and_vault_snapshot(
        dec0: u8,
        dec1: u8,
        r0: u128,
        r1: u128,
        vault_assets: U256,
        vault_supply: U256,
    ) -> PoolSnapshot {
        let active =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x10)),
                decimals: dec0,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x11)),
                decimals: dec1,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: active,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Erc4626,
                flags: active,
                row_index: 0,
            },
        ];
        let pool_tokens: [&[TokenId]; 2] = [&[TokenId(0), TokenId(1)], &[TokenId(0), TokenId(1)]];
        let csr_res = PoolGraphCsr::build(2, &pool_tokens, locators);
        assert!(csr_res.is_ok(), "CSR build for spot-rate test must succeed");
        let csr = csr_res.unwrap_or_else(|_| PoolGraphCsr::default());
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: 8453,
                block_number: 25_000_000,
                block_hash: B256Bytes::from(B256::repeat_byte(0x11)),
                parent_hash: B256Bytes::from(B256::repeat_byte(0x12)),
                state_root: B256Bytes::from(B256::repeat_byte(0x13)),
                timestamp: 1_760_000_000,
            },
            tokens,
            csr,
            bitmaps,
        );

        snap.uni_v2.pool_ids.push(PoolId(0));
        snap.uni_v2
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x20)));
        snap.uni_v2.reserve0.push(r0);
        snap.uni_v2.reserve1.push(r1);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(105_000);
        snap.uni_v2.fee_ppm_01.push(3_000);
        snap.uni_v2.fee_ppm_10.push(3_000);
        snap.uni_v2.flavor.push(UniV2Flavor::Standard);
        snap.uni_v2.twamm_virtual_offset0.push(0);
        snap.uni_v2.twamm_virtual_offset1.push(0);

        snap.erc4626.pool_ids.push(PoolId(1));
        snap.erc4626
            .vault_addresses
            .push(AddressBytes::from(Address::repeat_byte(0x21)));
        snap.erc4626.asset_token.push(TokenId(0));
        snap.erc4626.share_token.push(TokenId(1));
        snap.erc4626
            .total_assets
            .push(U256Bytes::from(vault_assets));
        snap.erc4626
            .total_supply
            .push(U256Bytes::from(vault_supply));
        snap.erc4626.max_deposit.push(U256Bytes::from(U256::MAX));
        snap.erc4626.max_redeem.push(U256Bytes::from(U256::MAX));
        snap.erc4626.entry_fee_bps.push(0);
        snap.erc4626.exit_fee_bps.push(0);
        snap.erc4626.pause_state.push(VaultPauseState::Active);
        snap.erc4626.mode.push(WrapperMode::Standard4626);
        snap
    }

    #[test]
    fn pow10_u128_table_matches_u256_pow_exact() {
        for exp in 0u8..=36 {
            let expected = U256::from(10u64).pow(U256::from(exp));
            assert_eq!(
                U256::from(pow10_u128(exp)),
                expected,
                "POW10_U128[{exp}] must equal 10^{exp}"
            );
        }
        assert_eq!(POW10_U128.len(), 37, "POW10_U128 covers 0..=36 inclusive");
        assert_eq!(
            pow10_u128(40),
            pow10_u128(36),
            "exponents above 36 saturate to 10^36"
        );
    }

    #[test]
    fn spot_rate_fast_path_matches_reference_across_decimals_and_scales() {
        let decimals = [0u8, 2, 3, 6, 8, 18, 24, 36, 38, 42];
        let u112_max = (1u128 << 112) - 1;
        let huge_u256_assets = U256::from(u128::MAX) * U256::from(1_000u64);
        let huge_u256_supply = U256::from(u128::MAX) * U256::from(500u64);

        let configs = [
            // Normal reserves
            (
                100_000_000_000_000_000_000_000u128,
                250_000_000_000_000_000_000_000u128,
                U256::from(2_000_000_000_000_000_000_000u128),
                U256::from(1_000_000_000_000_000_000_000u128),
            ),
            // Tiny reserves (tests `step1 == 0` & `amount_out == 0` boundaries)
            (
                5_000u128,
                7_500u128,
                U256::from(1_000u64),
                U256::from(2_000u64),
            ),
            // Huge u112::MAX UniV2 reserves + U256 (> u128::MAX) ERC-4626 vault fallback
            (u112_max, u112_max / 3, huge_u256_assets, huge_u256_supply),
        ];

        for &(r0, r1, va, vs) in &configs {
            for &d0 in &decimals {
                for &d1 in &decimals {
                    let snap = build_univ2_and_vault_snapshot(d0, d1, r0, r1, va, vs);
                    for pool_id in [PoolId(0), PoolId(1)] {
                        for (t_in, t_out) in [(TokenId(0), TokenId(1)), (TokenId(1), TokenId(0))] {
                            for probe in [
                                None,
                                Some(U256::from(1u64)),
                                Some(U256::from(1_000_000u64)),
                                Some(U256::from(u128::MAX) + U256::from(1u64)),
                            ] {
                                let actual =
                                    quote_pool_spot_rate_e18(&snap, pool_id, t_in, t_out, probe)
                                        .map_err(|e| format!("{e:?}"));
                                let expected = quote_pool_spot_rate_e18_reference(
                                    &snap, pool_id, t_in, t_out, probe,
                                )
                                .map_err(|e| format!("{e:?}"));
                                assert_eq!(
                                    actual, expected,
                                    "spot_rate parity mismatch for d0={d0}, d1={d1}, pool={pool_id:?}, in={t_in:?}, out={t_out:?}, probe={probe:?}, r0={r0}, r1={r1}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod prepared_quote_parity_tests {
    use alloy_primitives::{Address, B256, U256};
    use hpm_pool_state::{
        AddressBytes, B256Bytes, BalancerFlavor, ClmmFlavor, CurveStableFlavor, CustodyKind,
        HookPolicy, NO_LINKED_POOL, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag,
        PoolLocator, PoolSnapshot, PoolSnapshotHeader, RangeU32, SingletonVariant,
        TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes, UniV4PoolKey,
    };

    use super::{
        PreparedPoolQuote, apply_pool_swap, quote_pool_swap, quote_pool_swap_for_execution,
    };
    use crate::error::ProtocolError;
    use crate::math::clmm::{get_ekubo_sqrt_ratio_at_tick, get_sqrt_ratio_at_tick};
    use crate::math::fixed::WAD;

    fn test_tokens(count: u8) -> Vec<TokenMeta> {
        (0..count)
            .map(|i| TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x10 + i)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect()
    }

    fn base_snapshot(
        pool_tokens: &[&[TokenId]],
        locators: Vec<PoolLocator>,
        timestamp: u64,
    ) -> PoolSnapshot {
        let csr = PoolGraphCsr::build(4, pool_tokens, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: 1,
                block_number: 22_000_000,
                block_hash: B256Bytes::from(B256::repeat_byte(0x11)),
                parent_hash: B256Bytes::from(B256::repeat_byte(0x12)),
                state_root: B256Bytes::from(B256::repeat_byte(0x13)),
                timestamp,
            },
            test_tokens(4),
            csr,
            bitmaps,
        )
    }

    fn active_flags() -> PoolFlags {
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE)
    }

    fn assert_parity_across_amounts(
        snap: &PoolSnapshot,
        pool_id: PoolId,
        token_in: TokenId,
        token_out: TokenId,
        amounts: &[U256],
    ) {
        let mut prepared = PreparedPoolQuote::prepare(snap, pool_id, token_in, token_out).unwrap();
        let mut prepared_exec =
            PreparedPoolQuote::prepare_for_execution(snap, pool_id, token_in, token_out).unwrap();
        for &amt in amounts {
            let direct = quote_pool_swap(snap, pool_id, token_in, token_out, amt);
            let cached = prepared.quote(amt);
            assert_eq!(
                cached.map_err(|e| format!("{e:?}")),
                direct.map_err(|e| format!("{e:?}")),
                "mismatch for {pool_id:?} amt={amt}"
            );

            let direct_exec =
                quote_pool_swap_for_execution(snap, pool_id, token_in, token_out, amt);
            let cached_exec = prepared_exec.quote(amt);
            assert_eq!(
                cached_exec.map_err(|e| format!("{e:?}")),
                direct_exec.map_err(|e| format!("{e:?}")),
                "exec mismatch for {pool_id:?} amt={amt}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "fixture setup across CurveNg, Balancer, CurveCrypto, and UniV2 parity probes"
    )]
    fn prepared_curve_balancer_and_crypto_match_direct_quotes_bit_for_bit() {
        let t0 = TokenId(0);
        let t1 = TokenId(1);
        let t2 = TokenId(2);
        let active = active_flags();
        let mut snap = base_snapshot(
            &[
                &[t0, t1],     // 0: CurveNg StableNg
                &[t0, t1],     // 1: CurveNg V1Plain
                &[t0, t1, t2], // 2: Balancer StableSurge
                &[t0, t1],     // 3: Balancer Weighted
                &[t0, t1],     // 4: Balancer CowBPool
                &[t0, t1],     // 5: CurveCrypto (ramping D recompute)
                &[t0, t1],     // 6: CurveCrypto (cached D)
                &[t0, t1],     // 7: UniV2
            ],
            vec![
                PoolLocator {
                    protocol_tag: PoolKindTag::CurveNg,
                    flags: active,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::CurveNg,
                    flags: active,
                    row_index: 1,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::Balancer,
                    flags: active,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::Balancer,
                    flags: active,
                    row_index: 1,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::Balancer,
                    flags: active,
                    row_index: 2,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::CurveCrypto,
                    flags: active,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::CurveCrypto,
                    flags: active,
                    row_index: 1,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV2,
                    flags: active,
                    row_index: 0,
                },
            ],
            1_750_000_000,
        );

        let million = U256::from(1_000_000u64) * WAD;
        // CurveNg row 0: StableNg with offpeg multiplier + active ramp
        snap.curve_ng.pool_ids.push(PoolId(0));
        snap.curve_ng
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x20)));
        snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
        snap.curve_ng.balances.push(U256Bytes::from(million));
        snap.curve_ng
            .balances
            .push(U256Bytes::from(million + U256::from(150_000u64) * WAD));
        snap.curve_ng.stored_rates.push(U256Bytes::from(WAD));
        snap.curve_ng.stored_rates.push(U256Bytes::from(WAD));
        snap.curve_ng.initial_a.push(20_000);
        snap.curve_ng.future_a.push(40_000);
        snap.curve_ng.initial_a_time.push(1_749_990_000);
        snap.curve_ng.future_a_time.push(1_750_010_000);
        snap.curve_ng.fee.push(4_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(20_000_000_000);
        snap.curve_ng.admin_fee.push(5_000_000_000);
        snap.curve_ng.flavor.push(CurveStableFlavor::StableNg);
        snap.curve_ng.a_precision.push(100);
        snap.curve_ng
            .base_virtual_price
            .push(U256Bytes::from(U256::ZERO));
        snap.curve_ng.base_pool_id.push(NO_LINKED_POOL);
        snap.curve_ng
            .lp_total_supply
            .push(U256Bytes::from(U256::ZERO));

        // CurveNg row 1: V1Plain
        snap.curve_ng.pool_ids.push(PoolId(1));
        snap.curve_ng
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x21)));
        snap.curve_ng.coin_range.push(RangeU32 { start: 2, len: 2 });
        snap.curve_ng.balances.push(U256Bytes::from(million));
        snap.curve_ng.balances.push(U256Bytes::from(million));
        snap.curve_ng.stored_rates.push(U256Bytes::from(WAD));
        snap.curve_ng.stored_rates.push(U256Bytes::from(WAD));
        snap.curve_ng.initial_a.push(200);
        snap.curve_ng.future_a.push(200);
        snap.curve_ng.initial_a_time.push(0);
        snap.curve_ng.future_a_time.push(0);
        snap.curve_ng.fee.push(4_000_000);
        snap.curve_ng.offpeg_fee_multiplier.push(0);
        snap.curve_ng.admin_fee.push(5_000_000_000);
        snap.curve_ng.flavor.push(CurveStableFlavor::V1Plain);
        snap.curve_ng.a_precision.push(1);
        snap.curve_ng
            .base_virtual_price
            .push(U256Bytes::from(U256::ZERO));
        snap.curve_ng.base_pool_id.push(NO_LINKED_POOL);
        snap.curve_ng
            .lp_total_supply
            .push(U256Bytes::from(U256::ZERO));

        // Balancer row 0: StableSurge (3 coins)
        snap.balancer.pool_ids.push(PoolId(2));
        snap.balancer
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x22)));
        snap.balancer
            .token_range
            .push(RangeU32 { start: 0, len: 3 });
        snap.balancer.balances.push(U256Bytes::from(million));
        snap.balancer
            .balances
            .push(U256Bytes::from(U256::from(800_000u64) * WAD));
        snap.balancer
            .balances
            .push(U256Bytes::from(U256::from(1_200_000u64) * WAD));
        for _ in 0..3 {
            snap.balancer.weights_wad.push(U256Bytes::from(U256::ZERO));
            snap.balancer.scaling_factors.push(U256Bytes::from(WAD));
        }
        snap.balancer.swap_fee_wad.push(1_000_000_000_000_000);
        snap.balancer.amplification.push(200_000);
        snap.balancer.flavor.push(BalancerFlavor::StableSurge);
        snap.balancer.amp_precision.push(1_000);
        snap.balancer.max_surge_fee_wad.push(50_000_000_000_000_000);
        snap.balancer
            .surge_threshold_wad
            .push(100_000_000_000_000_000);
        snap.balancer
            .virtual_balance_0
            .push(U256Bytes::from(U256::ZERO));
        snap.balancer
            .virtual_balance_1
            .push(U256Bytes::from(U256::ZERO));

        // Balancer row 1: Weighted
        snap.balancer.pool_ids.push(PoolId(3));
        snap.balancer
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x23)));
        snap.balancer
            .token_range
            .push(RangeU32 { start: 3, len: 2 });
        snap.balancer.balances.push(U256Bytes::from(million));
        snap.balancer.balances.push(U256Bytes::from(million));
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(800_000_000_000_000_000u64)));
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(200_000_000_000_000_000u64)));
        snap.balancer.scaling_factors.push(U256Bytes::from(WAD));
        snap.balancer.scaling_factors.push(U256Bytes::from(WAD));
        snap.balancer.swap_fee_wad.push(3_000_000_000_000_000);
        snap.balancer.amplification.push(0);
        snap.balancer.flavor.push(BalancerFlavor::Weighted);
        snap.balancer.amp_precision.push(1);
        snap.balancer.max_surge_fee_wad.push(0);
        snap.balancer.surge_threshold_wad.push(0);
        snap.balancer
            .virtual_balance_0
            .push(U256Bytes::from(U256::ZERO));
        snap.balancer
            .virtual_balance_1
            .push(U256Bytes::from(U256::ZERO));

        // Balancer row 2: CowBPool
        snap.balancer.pool_ids.push(PoolId(4));
        snap.balancer
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x24)));
        snap.balancer
            .token_range
            .push(RangeU32 { start: 5, len: 2 });
        snap.balancer.balances.push(U256Bytes::from(million));
        snap.balancer.balances.push(U256Bytes::from(million));
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(500_000_000_000_000_000u64)));
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(500_000_000_000_000_000u64)));
        snap.balancer.scaling_factors.push(U256Bytes::from(WAD));
        snap.balancer.scaling_factors.push(U256Bytes::from(WAD));
        snap.balancer.swap_fee_wad.push(2_000_000_000_000_000);
        snap.balancer.amplification.push(0);
        snap.balancer.flavor.push(BalancerFlavor::CowBPool);
        snap.balancer.amp_precision.push(1);
        snap.balancer.max_surge_fee_wad.push(0);
        snap.balancer.surge_threshold_wad.push(0);
        snap.balancer
            .virtual_balance_0
            .push(U256Bytes::from(U256::ZERO));
        snap.balancer
            .virtual_balance_1
            .push(U256Bytes::from(U256::ZERO));

        // CurveCrypto rows 0 (ramping: future_a_gamma_time > now) and 1 (static D=0 recomputed)
        for (idx, future_t) in [(0u32, 1_750_100_000u64), (1u32, 0u64)] {
            snap.curve_crypto.pool_ids.push(PoolId(5 + idx));
            snap.curve_crypto
                .addresses
                .push(AddressBytes::from(Address::repeat_byte(
                    0x25 + u8::try_from(idx).unwrap(),
                )));
            snap.curve_crypto.coin_range.push(RangeU32 {
                start: idx * 2,
                len: 2,
            });
            snap.curve_crypto
                .balances
                .push(U256Bytes::from(U256::from(500_000u64) * WAD));
            snap.curve_crypto
                .balances
                .push(U256Bytes::from(U256::from(250u64) * WAD));
            snap.curve_crypto.price_scale.push(U256Bytes::from(WAD));
            snap.curve_crypto
                .price_scale
                .push(U256Bytes::from(U256::from(2_000u64) * WAD));
            snap.curve_crypto
                .precisions
                .push(U256Bytes::from(U256::ONE));
            snap.curve_crypto
                .precisions
                .push(U256Bytes::from(U256::ONE));
            snap.curve_crypto
                .a
                .push(U256Bytes::from(U256::from(400_000u64)));
            snap.curve_crypto
                .gamma
                .push(U256Bytes::from(U256::from(145_000_000_000_000u64)));
            snap.curve_crypto.d.push(U256Bytes::from(U256::ZERO));
            snap.curve_crypto.mid_fee.push(26_000_000);
            snap.curve_crypto.out_fee.push(45_000_000);
            snap.curve_crypto
                .fee_gamma
                .push(U256Bytes::from(U256::from(230_000_000_000_000u64)));
            snap.curve_crypto.admin_fee.push(5_000_000_000);
            snap.curve_crypto.future_a_gamma_time.push(future_t);
        }

        // UniV2 row 0
        snap.uni_v2.pool_ids.push(PoolId(7));
        snap.uni_v2
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x27)));
        snap.uni_v2.reserve0.push(1_000_000_000_000_000_000_000);
        snap.uni_v2.reserve1.push(2_000_000_000_000_000_000_000);
        snap.uni_v2.fee_bps.push(30);

        let probe_amounts = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(100u64) * WAD,
            U256::from(10_000u64) * WAD,
            U256::from(250_000u64) * WAD,
            U256::from(600_000u64) * WAD,
        ];
        for pid in 0u32..=7 {
            assert_parity_across_amounts(&snap, PoolId(pid), t0, t1, &probe_amounts);
            assert_parity_across_amounts(&snap, PoolId(pid), t1, t0, &probe_amounts);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "fixture setup across CLMM Q96, AlgebraDynFee, AmbientL, EkuboQ128, and UniV4 hooks"
    )]
    fn prepared_clmm_univ4_and_ekubo_match_direct_across_words_gaps_and_boundaries() {
        let t0 = TokenId(0);
        let t1 = TokenId(1);
        let active = active_flags();
        let mut snap = base_snapshot(
            &[
                &[t0, t1], // 0: UniV3 Q96 with negative ticks, zero-liq gap, empty word boundaries
                &[t0, t1], // 1: UniV3 AlgebraDynFee + directional protocol fee
                &[t0, t1], // 2: UniV3 AmbientL with ticks
                &[t0, t1], // 3: UniV3 AmbientL pure full-range (empty ticks -> Fallback)
                &[t0, t1], // 4: UniV3 EkuboQ128 with hydrated word bounds
                &[t0, t1], // 5: UniV4 PancakeInfinityCl hookless + protocol fee
                &[t0, t1], // 6: UniV4 Denied hook
                &[t0, t1], // 7: UniV4 SimulationBounded hook
            ],
            vec![
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV3,
                    flags: active,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV3,
                    flags: active,
                    row_index: 1,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV3,
                    flags: active,
                    row_index: 2,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV3,
                    flags: active,
                    row_index: 3,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV3,
                    flags: active,
                    row_index: 4,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV4,
                    flags: active,
                    row_index: 0,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV4,
                    flags: active,
                    row_index: 1,
                },
                PoolLocator {
                    protocol_tag: PoolKindTag::UniV4,
                    flags: active,
                    row_index: 2,
                },
            ],
            1_750_000_000,
        );

        let liq: i128 = 500_000_000_000_000_000;
        // Row 0: UniV3 Q96 crossing negative ticks, zero-liq gap [-20000, -10000], and empty words (spacing 10 -> 2560 ticks/word).
        let r0_range = snap
            .uni_v3
            .ticks
            .push_page(&[
                (-40_000i32, liq),
                (-20_000, -liq),
                (-10_000, liq),
                (-100, 0),
                (100, -liq),
                (10_000, liq),
                (40_000, -liq),
            ])
            .unwrap();
        snap.uni_v3.pool_ids.push(PoolId(0));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x30)));
        snap.uni_v3
            .sqrt_price_x96
            .push(U256Bytes::from(get_sqrt_ratio_at_tick(-50).unwrap()));
        snap.uni_v3.tick.push(-50);
        snap.uni_v3.liquidity.push(liq.unsigned_abs());
        snap.uni_v3.fee_ppm.push(3_000);
        snap.uni_v3.tick_spacing.push(10);
        snap.uni_v3.tick_page_range.push(r0_range);
        snap.uni_v3.flavor.push(ClmmFlavor::UniV3Q96);
        snap.uni_v3.fee_otz_ppm.push(3_000);
        snap.uni_v3.ambient_liq.push(0);
        snap.uni_v3.ekubo_fee_q64.push(None);
        snap.uni_v3.protocol_take.push(0);
        snap.uni_v3.protocol_fee_01_ppm.push(0);
        snap.uni_v3.protocol_fee_10_ppm.push(0);
        snap.uni_v3
            .hydrated_word_bounds
            .push(TickWordCoverage::None);

        // Row 1: AlgebraDynFee with asymmetric directional fees & protocol fees.
        let r1_range = snap
            .uni_v3
            .ticks
            .push_page(&[(-600, liq), (-60, liq), (60, -liq), (600, -liq)])
            .unwrap();
        snap.uni_v3.pool_ids.push(PoolId(1));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x31)));
        snap.uni_v3
            .sqrt_price_x96
            .push(U256Bytes::from(get_sqrt_ratio_at_tick(0).unwrap()));
        snap.uni_v3.tick.push(0);
        snap.uni_v3.liquidity.push(liq.unsigned_abs() * 2);
        snap.uni_v3.fee_ppm.push(2_500);
        snap.uni_v3.tick_spacing.push(60);
        snap.uni_v3.tick_page_range.push(r1_range);
        snap.uni_v3.flavor.push(ClmmFlavor::AlgebraDynFee);
        snap.uni_v3.fee_otz_ppm.push(4_500);
        snap.uni_v3.ambient_liq.push(0);
        snap.uni_v3.ekubo_fee_q64.push(None);
        snap.uni_v3.protocol_take.push(0);
        snap.uni_v3.protocol_fee_01_ppm.push(300);
        snap.uni_v3.protocol_fee_10_ppm.push(500);
        snap.uni_v3
            .hydrated_word_bounds
            .push(TickWordCoverage::None);

        // Row 2: AmbientL with ticks
        let r2_range = snap
            .uni_v3
            .ticks
            .push_page(&[(-300, liq), (300, -liq)])
            .unwrap();
        snap.uni_v3.pool_ids.push(PoolId(2));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x32)));
        snap.uni_v3
            .sqrt_price_x96
            .push(U256Bytes::from(get_sqrt_ratio_at_tick(0).unwrap()));
        snap.uni_v3.tick.push(0);
        snap.uni_v3.liquidity.push(liq.unsigned_abs());
        snap.uni_v3.fee_ppm.push(3_000);
        snap.uni_v3.tick_spacing.push(60);
        snap.uni_v3.tick_page_range.push(r2_range);
        snap.uni_v3.flavor.push(ClmmFlavor::AmbientL);
        snap.uni_v3.fee_otz_ppm.push(3_000);
        snap.uni_v3.ambient_liq.push(liq.unsigned_abs());
        snap.uni_v3.ekubo_fee_q64.push(None);
        snap.uni_v3.protocol_take.push(16);
        snap.uni_v3.protocol_fee_01_ppm.push(0);
        snap.uni_v3.protocol_fee_10_ppm.push(0);
        snap.uni_v3
            .hydrated_word_bounds
            .push(TickWordCoverage::None);

        // Row 3: AmbientL pure full-range (empty ticks)
        let r3_range = snap.uni_v3.ticks.push_page(&[]).unwrap();
        snap.uni_v3.pool_ids.push(PoolId(3));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x33)));
        snap.uni_v3
            .sqrt_price_x96
            .push(U256Bytes::from(get_sqrt_ratio_at_tick(0).unwrap()));
        snap.uni_v3.tick.push(0);
        snap.uni_v3.liquidity.push(0);
        snap.uni_v3.fee_ppm.push(3_000);
        snap.uni_v3.tick_spacing.push(60);
        snap.uni_v3.tick_page_range.push(r3_range);
        snap.uni_v3.flavor.push(ClmmFlavor::AmbientL);
        snap.uni_v3.fee_otz_ppm.push(3_000);
        snap.uni_v3.ambient_liq.push(liq.unsigned_abs());
        snap.uni_v3.ekubo_fee_q64.push(None);
        snap.uni_v3.protocol_take.push(16);
        snap.uni_v3.protocol_fee_01_ppm.push(0);
        snap.uni_v3.protocol_fee_10_ppm.push(0);
        snap.uni_v3
            .hydrated_word_bounds
            .push(TickWordCoverage::None);

        // Row 4: EkuboQ128 with negative/positive ticks & word coverage
        let r4_range = snap
            .uni_v3
            .ticks
            .push_page(&[
                (-50_000i32, liq),
                (-5_000, liq),
                (5_000, -liq),
                (50_000, -liq),
            ])
            .unwrap();
        snap.uni_v3.pool_ids.push(PoolId(4));
        snap.uni_v3
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x34)));
        snap.uni_v3
            .sqrt_price_x96
            .push(U256Bytes::from(get_ekubo_sqrt_ratio_at_tick(0).unwrap()));
        snap.uni_v3.tick.push(0);
        snap.uni_v3.liquidity.push(liq.unsigned_abs() * 2);
        snap.uni_v3.fee_ppm.push(0);
        snap.uni_v3.tick_spacing.push(100);
        snap.uni_v3.tick_page_range.push(r4_range);
        snap.uni_v3.flavor.push(ClmmFlavor::EkuboQ128);
        snap.uni_v3.fee_otz_ppm.push(0);
        snap.uni_v3.ambient_liq.push(0);
        snap.uni_v3.ekubo_fee_q64.push(Some(1u64 << 54));
        snap.uni_v3.protocol_take.push(0);
        snap.uni_v3.protocol_fee_01_ppm.push(0);
        snap.uni_v3.protocol_fee_10_ppm.push(0);
        snap.uni_v3
            .hydrated_word_bounds
            .push(TickWordCoverage::None);

        // UniV4 rows 0 (PancakeInfinityCl Hookless), 1 (Denied), 2 (SimulationBounded)
        for (idx, (policy, variant, hooks_byte)) in [
            (
                HookPolicy::Hookless,
                SingletonVariant::PancakeInfinityCl,
                0x00u8,
            ),
            (HookPolicy::Denied, SingletonVariant::UniV4, 0xFFu8),
            (
                HookPolicy::SimulationBounded,
                SingletonVariant::UniV4,
                0x80u8,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let range = snap
                .uni_v4
                .clmm
                .ticks
                .push_page(&[(-1200, liq), (-60, liq), (60, -liq), (1200, -liq)])
                .unwrap();
            let pid = PoolId(5 + u32::try_from(idx).unwrap());
            snap.uni_v4.clmm.pool_ids.push(pid);
            snap.uni_v4
                .clmm
                .addresses
                .push(AddressBytes::from(Address::repeat_byte(
                    0x40 + u8::try_from(idx).unwrap(),
                )));
            snap.uni_v4
                .clmm
                .sqrt_price_x96
                .push(U256Bytes::from(get_sqrt_ratio_at_tick(0).unwrap()));
            snap.uni_v4.clmm.tick.push(0);
            snap.uni_v4.clmm.liquidity.push(liq.unsigned_abs() * 2);
            snap.uni_v4.clmm.fee_ppm.push(3_000);
            snap.uni_v4.clmm.tick_spacing.push(60);
            snap.uni_v4.clmm.tick_page_range.push(range);
            snap.uni_v4.pool_keys.push(UniV4PoolKey {
                currency0: AddressBytes::from(Address::repeat_byte(0x10)),
                currency1: AddressBytes::from(Address::repeat_byte(0x11)),
                fee: 3_000,
                tick_spacing: 60,
                hooks: AddressBytes::from(Address::repeat_byte(hooks_byte)),
            });
            snap.uni_v4.hook_policy.push(policy);
            snap.uni_v4.singleton_variant.push(variant);
            snap.uni_v4.protocol_fee_01_ppm.push(250);
            snap.uni_v4.protocol_fee_10_ppm.push(150);
        }

        // Exact-boundary, +-1 wei, multi-word crossing, and tick-window exhaustion probes.
        let amounts = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(2u64),
            U256::from(10_000_000_000_000u64),
            U256::from(10_000_000_000_001u64),
            U256::from(5_000_000_000_000_000u64),
            U256::from(50_000_000_000_000_000u64),
            U256::from(500_000_000_000_000_000u64),
            U256::from(5_000_000_000_000_000_000u128),
            U256::from(500_000_000_000_000_000_000u128),
        ];
        for pid in 0u32..=5 {
            assert_parity_across_amounts(&snap, PoolId(pid), t0, t1, &amounts);
            assert_parity_across_amounts(&snap, PoolId(pid), t1, t0, &amounts);
        }

        // Denied and SimulationBounded hooks fail closed identically during prepare.
        assert!(matches!(
            PreparedPoolQuote::prepare(&snap, PoolId(6), t0, t1),
            Err(ProtocolError::HookDenied { .. })
        ));
        assert!(matches!(
            PreparedPoolQuote::prepare(&snap, PoolId(7), t0, t1),
            Err(ProtocolError::HookRequiresSimulation { .. })
        ));

        // Verify post-mutation safety: after apply_pool_swap mutates snap, a fresh PreparedPoolQuote
        // matches quote_pool_swap on the updated snapshot.
        let mut mutated = snap.clone();
        let _ = apply_pool_swap(
            &mut mutated,
            PoolId(0),
            t0,
            t1,
            U256::from(5_000_000_000_000_000u64),
        )
        .unwrap();
        assert_parity_across_amounts(&mutated, PoolId(0), t0, t1, &amounts);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test across Pendle, GyroE, and parent-chained PoolOverlay mutations"
    )]
    fn pendle_gyroe_prepared_and_overlay_parent_chain_match_mutated_snapshot() {
        use alloy_primitives::I256;
        use hpm_pool_state::{
            AddressBytes, B256Bytes, GyroFlavor, I256Bytes, PoolBitmaps, PoolFlags, PoolGraphCsr,
            PoolLocator, PoolSnapshotHeader, RangeU32, TokenFlags, TokenMeta, U256Bytes,
        };

        use super::{PoolOverlay, benefits_from_prepared_quote, gyro, pendle};

        let now = 1_750_000_000u64;
        let t0 = TokenId(0);
        let t1 = TokenId(1);
        let tokens = vec![
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x11)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
            TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x22)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            },
        ];
        let flags =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pairs = [[t0, t1], [t0, t1], [t0, t1]];
        let pair_slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::Pendle,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::GyroElliptic,
                flags,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags,
                row_index: 0,
            },
        ];
        let csr = PoolGraphCsr::build(2, &pair_slices, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: 1,
                block_number: 22_000_000,
                block_hash: B256Bytes::from(B256::repeat_byte(0x77)),
                parent_hash: B256Bytes::from(B256::repeat_byte(0x76)),
                state_root: B256Bytes::from(B256::repeat_byte(0x75)),
                timestamp: now,
            },
            tokens,
            csr,
            bitmaps,
        );

        let pendle_depth = 1_000_000i128 * 1_000_000_000_000_000_000;
        let gyro_depth = U256::from(1_000_000u64) * WAD;
        snap.pendle.pool_ids.push(PoolId(0));
        snap.pendle
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0xA0)));
        snap.pendle.total_pt.push(pendle_depth);
        snap.pendle.total_sy.push(pendle_depth);
        snap.pendle.total_lp.push(pendle_depth);
        snap.pendle.expiry.push(now + pendle::IMPLIED_RATE_TIME / 2);
        snap.pendle.scalar_root.push(50_000_000_000_000_000_000);
        snap.pendle.initial_anchor.push(1_050_000_000_000_000_000);
        snap.pendle.ln_fee_rate_root.push(10_000_000_000_000_000);
        snap.pendle
            .last_ln_implied_rate
            .push(80_000_000_000_000_000);
        snap.pendle.py_index_stored.push(U256Bytes::from(WAD));
        snap.pendle.reserve_fee_percent.push(80);

        let eclp = gyro::derive_eclp_params(
            I256::try_from(707_106_781_186_547_524i128).unwrap(),
            I256::try_from(707_106_781_186_547_524i128).unwrap(),
            I256::try_from(950_000_000_000_000_000i128).unwrap(),
            I256::try_from(1_050_000_000_000_000_000i128).unwrap(),
            I256::try_from(2_000_000_000_000_000_000i128).unwrap(),
        )
        .unwrap();
        snap.gyro.pool_ids.push(PoolId(1));
        snap.gyro
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0xA1)));
        snap.gyro.flavor.push(GyroFlavor::GyroE);
        snap.gyro.token_range.push(RangeU32 { start: 0, len: 2 });
        snap.gyro.balances.push(U256Bytes::from(gyro_depth));
        snap.gyro.balances.push(U256Bytes::from(gyro_depth));
        snap.gyro.scaling_factors.push(U256Bytes::from(WAD));
        snap.gyro.scaling_factors.push(U256Bytes::from(WAD));
        snap.gyro.swap_fee_wad.push(1_000_000_000_000_000);
        snap.gyro.c.push(I256Bytes::from(eclp.c));
        snap.gyro.s.push(I256Bytes::from(eclp.s));
        snap.gyro.alpha.push(I256Bytes::from(eclp.alpha));
        snap.gyro.beta.push(I256Bytes::from(eclp.beta));
        snap.gyro.lambda.push(I256Bytes::from(eclp.lambda));
        snap.gyro
            .tau_alpha_x
            .push(I256Bytes::from(eclp.tau_alpha_x));
        snap.gyro
            .tau_alpha_y
            .push(I256Bytes::from(eclp.tau_alpha_y));
        snap.gyro.tau_beta_x.push(I256Bytes::from(eclp.tau_beta_x));
        snap.gyro.tau_beta_y.push(I256Bytes::from(eclp.tau_beta_y));
        snap.gyro.u.push(I256Bytes::from(eclp.u));
        snap.gyro.v.push(I256Bytes::from(eclp.v));
        snap.gyro.w.push(I256Bytes::from(eclp.w));
        snap.gyro.z.push(I256Bytes::from(eclp.z));
        snap.gyro.d_sq.push(I256Bytes::from(eclp.d_sq));

        snap.uni_v2.pool_ids.push(PoolId(2));
        snap.uni_v2
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0xA2)));
        snap.uni_v2
            .reserve0
            .push(1_000_000u128 * 1_000_000_000_000_000_000);
        snap.uni_v2
            .reserve1
            .push(1_000_000u128 * 1_000_000_000_000_000_000);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);

        assert!(benefits_from_prepared_quote(&snap, PoolId(0)));
        assert!(benefits_from_prepared_quote(&snap, PoolId(1)));
        assert!(!benefits_from_prepared_quote(&snap, PoolId(2)));

        let probe_amts = [
            U256::ZERO,
            U256::ONE,
            U256::from(100u64) * WAD,
            U256::from(25_000u64) * WAD,
            U256::from(250_000u64) * WAD,
            U256::from(5_000_000u64) * WAD,
        ];
        for pid in [PoolId(0), PoolId(1), PoolId(2)] {
            assert_parity_across_amounts(&snap, pid, t0, t1, &probe_amts);
            assert_parity_across_amounts(&snap, pid, t1, t0, &probe_amts);
        }

        // Parent-chained PoolOverlay mutations match cloned snapshot + apply_pool_swap bit-for-bit.
        let mut parent_ov = PoolOverlay::for_execution(&snap);
        let mut ref_snap = snap.clone();
        let step1 = U256::from(40_000u64) * WAD;
        let step2 = U256::from(15_000u64) * WAD;

        for pid in [PoolId(0), PoolId(1), PoolId(2)] {
            let q_ov = parent_ov.apply_swap(pid, t0, t1, step1).unwrap();
            let q_ref = apply_pool_swap(&mut ref_snap, pid, t0, t1, step1).unwrap();
            assert_eq!(q_ov, q_ref);
        }

        let mut child_ov = PoolOverlay::from_parent_for_execution(&parent_ov);
        let mut ref_child = ref_snap.clone();
        for pid in [PoolId(0), PoolId(1), PoolId(2)] {
            let q_ov = child_ov.apply_swap(pid, t1, t0, step2).unwrap();
            let q_ref = apply_pool_swap(&mut ref_child, pid, t1, t0, step2).unwrap();
            assert_eq!(q_ov, q_ref);
        }

        // Prepared quotes & read-only accessors on child overlay match ref_child bit-for-bit.
        assert_eq!(
            child_ov.pendle_reserves(PoolId(0), 0),
            ref_child
                .pendle
                .total_pt
                .first()
                .copied()
                .zip(ref_child.pendle.total_sy.first().copied())
        );
        assert_eq!(
            child_ov.multi_coin_balances(PoolId(1), PoolKindTag::GyroElliptic, 0),
            Some(
                ref_child
                    .gyro
                    .balances
                    .iter()
                    .map(|b| b.to_u256())
                    .collect()
            )
        );
        assert_eq!(
            child_ov.uni_v2_reserves(PoolId(2), 0),
            ref_child
                .uni_v2
                .reserve0
                .first()
                .copied()
                .zip(ref_child.uni_v2.reserve1.first().copied())
        );

        for pid in [PoolId(0), PoolId(1), PoolId(2)] {
            for (tin, tout) in [(t0, t1), (t1, t0)] {
                let mut prep_ov = child_ov.prepare_for_execution(pid, tin, tout).unwrap();
                let mut prep_ref =
                    PreparedPoolQuote::prepare_for_execution(&ref_child, pid, tin, tout).unwrap();
                for &amt in &probe_amts {
                    let a = prep_ov.quote(amt);
                    let b = prep_ref.quote(amt);
                    assert_eq!(
                        (
                            a.as_ref().ok(),
                            a.as_ref().err().map(core::mem::discriminant)
                        ),
                        (
                            b.as_ref().ok(),
                            b.as_ref().err().map(core::mem::discriminant)
                        ),
                    );
                    let c = child_ov.quote_swap_for_execution(pid, tin, tout, amt);
                    let d = quote_pool_swap_for_execution(&ref_child, pid, tin, tout, amt);
                    assert_eq!(
                        (
                            c.as_ref().ok(),
                            c.as_ref().err().map(core::mem::discriminant)
                        ),
                        (
                            d.as_ref().ok(),
                            d.as_ref().err().map(core::mem::discriminant)
                        ),
                    );
                }
            }
        }
    }

    fn build_discrete_bin_test_snapshot() -> (PoolSnapshot, PoolId, TokenId, TokenId) {
        use super::discrete_bin;
        use hpm_domain::{BlockRef, Chain};
        use hpm_pool_state::{B256Bytes, BinFlavor};

        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::EthereumMainnet,
            number: 22_000_000,
            hash: B256::repeat_byte(0x44),
            timestamp: 1_750_000_120,
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
        });
        let (t0, t1) = (TokenId(0), TokenId(1));
        let tokens = [0x11u8, 0x22u8]
            .into_iter()
            .map(|b| TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(b)),
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 0,
            })
            .collect();
        let csr = PoolGraphCsr::build(
            2,
            &[&[t0, t1]],
            vec![PoolLocator {
                protocol_tag: PoolKindTag::DiscreteBin,
                row_index: 0,
                flags: PoolFlags::new(0),
            }],
        )
        .unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
        let pid = PoolId(0);
        let active_id = discrete_bin::LB_ID_OFFSET;
        snap.discrete_bin.pool_ids.push(pid);
        snap.discrete_bin
            .addresses
            .push(AddressBytes::from(Address::repeat_byte(0x33)));
        snap.discrete_bin
            .pool_key_id
            .push(B256Bytes::from(B256::ZERO));
        snap.discrete_bin.flavor.push(BinFlavor::LiquidityBook);
        snap.discrete_bin.active_id.push(active_id);
        snap.discrete_bin.bin_step.push(20);
        snap.discrete_bin.base_factor.push(5_000);
        snap.discrete_bin.var_fee_ctl.push(40_000);
        snap.discrete_bin.vol_accum.push(0);
        snap.discrete_bin.fee_a_in_ppm.push(0);
        snap.discrete_bin.fee_b_in_ppm.push(0);
        snap.discrete_bin
            .bin_page_range
            .push(RangeU32 { start: 0, len: 41 });
        for d in -20i32..=20i32 {
            snap.discrete_bin.bins.bin_id.push(active_id + d);
            snap.discrete_bin.bins.reserve_x.push(if d >= 0 {
                25_000_000_000_000_000_000
            } else {
                0
            });
            snap.discrete_bin.bins.reserve_y.push(if d <= 0 {
                25_000_000_000_000_000_000
            } else {
                0
            });
        }
        (snap, pid, t0, t1)
    }

    #[test]
    fn discrete_bin_prepared_and_overlay_reserve_sums_exact_parity() {
        use super::{PoolOverlay, benefits_from_prepared_quote};

        let (snap, pid, t0, t1) = build_discrete_bin_test_snapshot();
        assert!(benefits_from_prepared_quote(&snap, pid));

        let probes = [
            U256::ZERO,
            U256::from(10u64) * WAD,
            U256::from(250u64) * WAD,
            U256::from(100u64) * WAD,
            U256::from(5_000u64) * WAD,
        ];
        assert_parity_across_amounts(&snap, pid, t0, t1, &probes);
        assert_parity_across_amounts(&snap, pid, t1, t0, &probes);

        let mut ov_desc = PoolOverlay::for_execution(&snap);
        ov_desc
            .apply_swap(pid, t0, t1, U256::from(180u64) * WAD)
            .unwrap();
        let mut ref_desc = snap.clone();
        apply_pool_swap(&mut ref_desc, pid, t0, t1, U256::from(180u64) * WAD).unwrap();
        assert_eq!(
            ov_desc.discrete_bin_reserve_sums(pid, 0),
            PoolOverlay::for_execution(&ref_desc).discrete_bin_reserve_sums(pid, 0),
        );

        let mut ov_asc = PoolOverlay::for_execution(&snap);
        ov_asc
            .apply_swap(pid, t1, t0, U256::from(180u64) * WAD)
            .unwrap();
        let mut ref_asc = snap.clone();
        apply_pool_swap(&mut ref_asc, pid, t1, t0, U256::from(180u64) * WAD).unwrap();
        assert_eq!(
            ov_asc.discrete_bin_reserve_sums(pid, 0),
            PoolOverlay::for_execution(&ref_asc).discrete_bin_reserve_sums(pid, 0),
        );

        ov_desc
            .apply_swap(pid, t1, t0, U256::from(90u64) * WAD)
            .unwrap();
        apply_pool_swap(&mut ref_desc, pid, t1, t0, U256::from(90u64) * WAD).unwrap();
        assert_eq!(
            ov_desc.discrete_bin_reserve_sums(pid, 0),
            PoolOverlay::for_execution(&ref_desc).discrete_bin_reserve_sums(pid, 0),
        );
    }

    #[test]
    fn discrete_bin_merge_helpers_exact_with_dups_and_saturation() {
        use super::{
            merge_discrete_bin_sums_asc, merge_discrete_bin_sums_desc,
            merge_discrete_bin_sums_unsorted,
        };
        let bids = [10i32, 20, 30, 40];
        let bx = [u128::MAX - 5, 10, 20, 30];
        let by = [1u128, 2, 3, 4];
        let mods_unsorted = [(30, 100u128, 200u128), (10, 5, 9), (30, 999, 999)];
        let ref_naive = |mods: &[(i32, u128, u128)]| -> (u128, u128) {
            let (mut sx, mut sy) = (0u128, 0u128);
            for ((&bid, &x), &y) in bids.iter().zip(bx.iter()).zip(by.iter()) {
                let (rx, ry) = mods
                    .iter()
                    .find(|&&(mbid, _, _)| mbid == bid)
                    .map_or((x, y), |&(_, mx, my)| (mx, my));
                sx = sx.saturating_add(rx);
                sy = sy.saturating_add(ry);
            }
            (sx, sy)
        };
        assert_eq!(
            merge_discrete_bin_sums_unsorted(&bids, &bx, &by, &mods_unsorted),
            ref_naive(&mods_unsorted),
        );
        let mods_asc = [(10, 5u128, 9u128), (30, 100, 200)];
        assert_eq!(
            merge_discrete_bin_sums_asc(&bids, &bx, &by, &mods_asc),
            ref_naive(&mods_asc),
        );
        let mods_desc = [(30, 100u128, 200u128), (10, 5, 9)];
        assert_eq!(
            merge_discrete_bin_sums_desc(&bids, &bx, &by, &mods_desc),
            ref_naive(&mods_desc),
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive parity test across all ShiftedCp flavors, caps, decimals, and overlays"
    )]
    #[test]
    fn shifted_cp_and_fluid_prepared_exact_parity_all_modes_and_edges() {
        use super::{FluidSplitPolicy, PoolOverlay, benefits_from_prepared_quote};
        use hpm_pool_state::{CarbonOrder, FluidDualCurve, ShiftedFlavor};

        let t0 = TokenId(0); // 18 dec
        let t1 = TokenId(1); // 6 dec
        let t2 = TokenId(2); // 12 dec
        let active =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let tokens = [18u8, 6, 12]
            .into_iter()
            .enumerate()
            .map(|(i, decimals)| TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x40 + u8::try_from(i).unwrap())),
                decimals,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        // 0: Fluid dual-curve (18/6), 1: Fluid col-only (12/12), 2: Fluid debt-only + cap=0 / cap>=res,
        // 3: Fluid wide >u128, 4: Fluid invalid fee_ppm, 5: KyberDmm (max_out), 6: BancorV3,
        // 7: SmarDex, 8: CarbonAsym (Fallback).
        let pairs: &[&[TokenId]] = &[
            &[t0, t1],
            &[t2, t1],
            &[t0, t1],
            &[t0, t1],
            &[t0, t1],
            &[t0, t1],
            &[t0, t1],
            &[t0, t1],
            &[t0, t1],
        ];
        let locators = (0u32..9)
            .map(|row_index| PoolLocator {
                protocol_tag: PoolKindTag::ShiftedCp,
                flags: active,
                row_index,
            })
            .collect();
        let csr = PoolGraphCsr::build(3, pairs, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: 1,
                block_number: 22_000_000,
                block_hash: B256Bytes::from(B256::repeat_byte(0x21)),
                parent_hash: B256Bytes::from(B256::repeat_byte(0x22)),
                state_root: B256Bytes::from(B256::repeat_byte(0x23)),
                timestamp: 1_750_000_000,
            },
            tokens,
            csr,
            bitmaps,
        );

        let e12 = 1_000_000_000_000u128;
        let push_shifted = |snap: &mut PoolSnapshot,
                            pid: u32,
                            flavor: ShiftedFlavor,
                            real: [U256; 2],
                            virt: [U256; 2],
                            fee01: u32,
                            fee10: u32,
                            max_out: [U256; 2],
                            fluid: Option<FluidDualCurve>,
                            carbon: Option<[CarbonOrder; 2]>,
                            fict: Option<[U256; 2]>| {
            snap.shifted_cp.pool_ids.push(PoolId(pid));
            snap.shifted_cp
                .addresses
                .push(AddressBytes::from(Address::repeat_byte(
                    0x50 + u8::try_from(pid).unwrap(),
                )));
            snap.shifted_cp.flavor.push(flavor);
            snap.shifted_cp.real_r0.push(U256Bytes::from(real[0]));
            snap.shifted_cp.real_r1.push(U256Bytes::from(real[1]));
            snap.shifted_cp.virtual_r0.push(U256Bytes::from(virt[0]));
            snap.shifted_cp.virtual_r1.push(U256Bytes::from(virt[1]));
            snap.shifted_cp.fee_ppm_01.push(fee01);
            snap.shifted_cp.fee_ppm_10.push(fee10);
            snap.shifted_cp
                .strategy_id
                .push(u64::from(carbon.is_some()));
            snap.shifted_cp.max_out_0.push(U256Bytes::from(max_out[0]));
            snap.shifted_cp.max_out_1.push(U256Bytes::from(max_out[1]));
            snap.shifted_cp.fluid_curves.push(fluid);
            snap.shifted_cp.carbon_orders.push(carbon);
            snap.shifted_cp
                .smardex_fictitious
                .push(fict.map(|[a, b]| [U256Bytes::from(a), U256Bytes::from(b)]));
        };

        let fluid_dual = FluidDualCurve {
            col_r0: U256Bytes::from(U256::from(5_000u128 * e12)),
            col_r1: U256Bytes::from(U256::from(15_000_000u128 * e12)),
            debt_r0: U256Bytes::from(U256::from(4_000u128 * e12)),
            debt_r1: U256Bytes::from(U256::from(12_000_000u128 * e12)),
            col_max_out_0: U256Bytes::from(U256::from(2_000u128 * e12)),
            col_max_out_1: U256Bytes::from(U256::from(300_000u128 * e12)),
            debt_max_out_0: U256Bytes::from(U256::from(1_500u128 * e12)),
            debt_max_out_1: U256Bytes::from(U256::from(6_000_000u128 * e12)),
            revenue_cut_percent: 10,
            flags: FluidDualCurve::COLLATERAL_ENABLED | FluidDualCurve::DEBT_ENABLED,
        };
        push_shifted(
            &mut snap,
            0,
            ShiftedFlavor::FluidDex,
            [U256::from(3_500u64) * WAD, U256::from(6_300_000_000_000u64)],
            [U256::ZERO; 2],
            500,
            1_000,
            [U256::ZERO; 2],
            Some(fluid_dual),
            None,
            None,
        );
        let mut fluid_col_only = fluid_dual;
        fluid_col_only.flags = FluidDualCurve::COLLATERAL_ENABLED;
        fluid_col_only.col_max_out_1 = U256Bytes::from(U256::from(15_000_000u128 * e12 - 1));
        push_shifted(
            &mut snap,
            1,
            ShiftedFlavor::FluidDex,
            [
                U256::from(5_000u128 * e12),
                U256::from(15_000_000_000_000u64),
            ],
            [U256::ZERO; 2],
            0,
            500,
            [U256::ZERO; 2],
            Some(fluid_col_only),
            None,
            None,
        );
        let mut fluid_edge_caps = fluid_dual;
        fluid_edge_caps.col_max_out_1 = U256Bytes::from(U256::ZERO);
        fluid_edge_caps.debt_max_out_1 = U256Bytes::from(U256::from(99_000_000u128 * e12));
        push_shifted(
            &mut snap,
            2,
            ShiftedFlavor::FluidDex,
            [U256::from(3_500u64) * WAD, U256::from(6_300_000_000_000u64)],
            [U256::ZERO; 2],
            500,
            500,
            [U256::ZERO; 2],
            Some(fluid_edge_caps),
            None,
            None,
        );
        let mut fluid_wide = fluid_dual;
        fluid_wide.col_r0 = U256Bytes::from(U256::from(u128::MAX) + U256::from(1_000u64));
        push_shifted(
            &mut snap,
            3,
            ShiftedFlavor::FluidDex,
            [U256::from(3_500u64) * WAD, U256::from(6_300_000_000_000u64)],
            [U256::ZERO; 2],
            500,
            500,
            [U256::ZERO; 2],
            Some(fluid_wide),
            None,
            None,
        );
        push_shifted(
            &mut snap,
            4,
            ShiftedFlavor::FluidDex,
            [U256::from(3_500u64) * WAD, U256::from(6_300_000_000_000u64)],
            [U256::ZERO; 2],
            1_000_000,
            500,
            [U256::ZERO; 2],
            Some(fluid_dual),
            None,
            None,
        );
        push_shifted(
            &mut snap,
            5,
            ShiftedFlavor::KyberDmm,
            [U256::from(1_000u64) * WAD, U256::from(3_000_000_000_000u64)],
            [
                U256::from(4_000u64) * WAD,
                U256::from(12_000_000_000_000u64),
            ],
            3_000,
            2_500,
            [U256::from(500u64) * WAD, U256::from(500_000_000_000u64)],
            None,
            None,
            None,
        );
        push_shifted(
            &mut snap,
            6,
            ShiftedFlavor::BancorV3,
            [U256::from(2_000u64) * WAD, U256::from(6_000_000_000_000u64)],
            [U256::from(500u64) * WAD, U256::from(1_500_000_000_000u64)],
            1_000,
            1_000,
            [U256::ZERO; 2],
            None,
            None,
            None,
        );
        push_shifted(
            &mut snap,
            7,
            ShiftedFlavor::SmardexFictitious,
            [U256::from(1_000u64) * WAD, U256::from(3_000_000_000_000u64)],
            [U256::ZERO; 2],
            700,
            700,
            [U256::ZERO; 2],
            None,
            None,
            Some([U256::from(1_200u64) * WAD, U256::from(3_600_000_000_000u64)]),
        );
        let ord = CarbonOrder {
            y: 2_000u128 * 1_000_000_000_000_000_000u128,
            z: 3_000u128 * 1_000_000_000_000_000_000u128,
            a: 1u128 << 30,
            b: 1u128 << 34,
        };
        push_shifted(
            &mut snap,
            8,
            ShiftedFlavor::CarbonAsym,
            [U256::from(ord.y), U256::from(ord.y)],
            [U256::ZERO; 2],
            2_000,
            2_000,
            [U256::ZERO; 2],
            None,
            Some([ord, ord]),
            None,
        );

        for pid in 0..8u32 {
            assert!(benefits_from_prepared_quote(&snap, PoolId(pid)));
        }
        assert!(!benefits_from_prepared_quote(&snap, PoolId(8)));

        let probes_18 = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(99u64),
            U256::from(10_000_000u64),
            WAD / U256::from(2u64),
            U256::from(50u64) * WAD,
            U256::from(250u64) * WAD,
            U256::from(4_000u64) * WAD,
            U256::from(u128::MAX) + U256::from(7u64),
        ];
        let probes_6 = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(1_000_000u64),
            U256::from(500_000_000_000u64),
            U256::from(10_000_000_000_000u64),
            U256::from(u128::MAX) + U256::from(1u64),
        ];
        for pid in [0u32, 2, 3, 4, 5, 6, 7, 8] {
            assert_parity_across_amounts(&snap, PoolId(pid), t0, t1, &probes_18);
            assert_parity_across_amounts(&snap, PoolId(pid), t1, t0, &probes_6);
        }
        assert_parity_across_amounts(&snap, PoolId(1), t2, t1, &probes_6);
        assert_parity_across_amounts(&snap, PoolId(1), t1, t2, &probes_6);

        // Verify PoolOverlay parity for FluidDex + SmarDex + KyberDmm after live state mutation.
        let mut ov = PoolOverlay::for_execution(&snap);
        for pid in [PoolId(0), PoolId(5), PoolId(7)] {
            ov.apply_swap(pid, t0, t1, U256::from(10u64) * WAD).unwrap();
            let mut prep = PreparedPoolQuote::prepare_with_overlay(
                &snap,
                Some(&ov),
                pid,
                t0,
                t1,
                FluidSplitPolicy::OnChain,
            )
            .unwrap();
            for &amt in &probes_18 {
                assert_eq!(
                    prep.quote(amt).map_err(|e| format!("{e:?}")),
                    ov.quote_swap(pid, t0, t1, amt)
                        .map_err(|e| format!("{e:?}")),
                );
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive parity test across all ERC-4626 modes, fees, pauses, and overlays"
    )]
    #[test]
    fn erc4626_prepared_exact_parity_all_modes_fees_pauses_and_overlay() {
        use super::{PoolOverlay, benefits_from_prepared_quote};
        use hpm_pool_state::{VaultPauseState, WrapperMode};

        let asset = TokenId(0);
        let share = TokenId(1);
        let active =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let tokens = [18u8, 18]
            .into_iter()
            .enumerate()
            .map(|(i, decimals)| TokenMeta {
                address: AddressBytes::from(Address::repeat_byte(0x70 + u8::try_from(i).unwrap())),
                decimals,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
            })
            .collect();
        let pairs: &[&[TokenId]] = &[
            &[asset, share],
            &[asset, share],
            &[asset, share],
            &[asset, share],
            &[asset, share],
            &[asset, share],
            &[asset, share],
        ];
        let locators = (0u32..7)
            .map(|row_index| PoolLocator {
                protocol_tag: PoolKindTag::Erc4626,
                flags: active,
                row_index,
            })
            .collect();
        let csr = PoolGraphCsr::build(2, pairs, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let mut snap = PoolSnapshot::new(
            PoolSnapshotHeader {
                chain_id: 1,
                block_number: 22_000_000,
                block_hash: B256Bytes::from(B256::repeat_byte(0x31)),
                parent_hash: B256Bytes::from(B256::repeat_byte(0x32)),
                state_root: B256Bytes::from(B256::repeat_byte(0x33)),
                timestamp: 1_750_000_000,
            },
            tokens,
            csr,
            bitmaps,
        );

        let configs = [
            // 0: u128 Standard4626 with fees + caps
            (
                U256::from(123_456_789u64) * WAD,
                U256::from(115_123_456u64) * WAD,
                U256::from(500u64) * WAD,
                U256::from(400u64) * WAD,
                5u16,
                10u16,
                VaultPauseState::Active,
                WrapperMode::Standard4626,
            ),
            // 1: u64 reserves, 0 fee
            (
                U256::from(450_123_456_789_012u64),
                U256::from(412_987_654_321_098u64),
                U256::MAX,
                U256::MAX,
                0,
                0,
                VaultPauseState::Active,
                WrapperMode::Standard4626,
            ),
            // 2: 1:1 Identity ratio + LinearRate
            (
                U256::from(50_000u64) * WAD,
                U256::from(50_000u64) * WAD,
                U256::MAX,
                U256::MAX,
                15,
                25,
                VaultPauseState::Active,
                WrapperMode::LinearRate,
            ),
            // 3: OneWayMintOnly (Redeem must fail identically)
            (
                U256::from(9_000_000u64) * WAD,
                U256::from(8_500_000u64) * WAD,
                U256::MAX,
                U256::MAX,
                0,
                0,
                VaultPauseState::Active,
                WrapperMode::OneWayMintOnly,
            ),
            // 4: DepositsPaused (Deposit fails, Redeem succeeds)
            (
                U256::from(1_000u64) * WAD,
                U256::from(900u64) * WAD,
                U256::MAX,
                U256::MAX,
                10,
                10,
                VaultPauseState::DepositsPaused,
                WrapperMode::ConvexCurveBooster,
            ),
            // 5: >u128 wide reserves
            (
                U256::from(u128::MAX) + U256::from(5_000u64),
                U256::from(u128::MAX) + U256::from(1_000u64),
                U256::MAX,
                U256::MAX,
                5,
                5,
                VaultPauseState::Active,
                WrapperMode::Standard4626,
            ),
            // 6: invalid 10_000 bps fee
            (
                U256::from(1_000u64) * WAD,
                U256::from(1_000u64) * WAD,
                U256::MAX,
                U256::MAX,
                10_000,
                10_000,
                VaultPauseState::Active,
                WrapperMode::Standard4626,
            ),
        ];

        for (i, &(ta, ts, md, mr, ef, xf, pause, mode)) in configs.iter().enumerate() {
            let pid = u32::try_from(i).unwrap();
            snap.erc4626.pool_ids.push(PoolId(pid));
            snap.erc4626
                .vault_addresses
                .push(AddressBytes::from(Address::repeat_byte(
                    0x80 + u8::try_from(i).unwrap(),
                )));
            snap.erc4626.asset_token.push(asset);
            snap.erc4626.share_token.push(share);
            snap.erc4626.total_assets.push(U256Bytes::from(ta));
            snap.erc4626.total_supply.push(U256Bytes::from(ts));
            snap.erc4626.max_deposit.push(U256Bytes::from(md));
            snap.erc4626.max_redeem.push(U256Bytes::from(mr));
            snap.erc4626.entry_fee_bps.push(ef);
            snap.erc4626.exit_fee_bps.push(xf);
            snap.erc4626.pause_state.push(pause);
            snap.erc4626.mode.push(mode);
            assert!(benefits_from_prepared_quote(&snap, PoolId(pid)));
        }

        let probes = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(9_999u64),
            U256::from(10_000u64),
            WAD,
            U256::from(250u64) * WAD,
            U256::from(600u64) * WAD,
            U256::from(1_000_000u64) * WAD,
            U256::from(u128::MAX) + U256::from(3u64),
        ];
        for i in 0..configs.len() {
            let pid = PoolId(u32::try_from(i).unwrap());
            assert_parity_across_amounts(&snap, pid, asset, share, &probes);
            assert_parity_across_amounts(&snap, pid, share, asset, &probes);
        }

        // Verify PoolOverlay parity after a live deposit updates vault reserves & caps.
        let mut ov = PoolOverlay::for_execution(&snap);
        ov.apply_swap(PoolId(0), asset, share, U256::from(100u64) * WAD)
            .unwrap();
        let mut prep_dep = PreparedPoolQuote::prepare_with_overlay(
            &snap,
            Some(&ov),
            PoolId(0),
            asset,
            share,
            super::FluidSplitPolicy::OnChain,
        )
        .unwrap();
        let mut prep_red = PreparedPoolQuote::prepare_with_overlay(
            &snap,
            Some(&ov),
            PoolId(0),
            share,
            asset,
            super::FluidSplitPolicy::OnChain,
        )
        .unwrap();
        for &amt in &probes {
            assert_eq!(
                prep_dep.quote(amt).map_err(|e| format!("{e:?}")),
                ov.quote_swap(PoolId(0), asset, share, amt)
                    .map_err(|e| format!("{e:?}")),
            );
            assert_eq!(
                prep_red.quote(amt).map_err(|e| format!("{e:?}")),
                ov.quote_swap(PoolId(0), share, asset, amt)
                    .map_err(|e| format!("{e:?}")),
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive parity test across WooFi, ReClamm, AeroV2 Volatile, and Carbon fixed-price"
    )]
    #[test]
    fn woofi_reclamm_aerov2_carbon_prepared_exact_parity_and_overlay() {
        use hpm_domain::{BlockRef, Chain};
        use hpm_pool_state::{
            BalancerFlavor, CarbonOrder, PmmFlavor, RangeU32, ShiftedFlavor, SolidlyCurveKind,
            WooFiSecondBase,
        };

        use super::{FluidSplitPolicy, PoolOverlay, benefits_from_prepared_quote};

        // Token decimals: 0=18 (WETH), 1=6 (USDC), 2=8 (WBTC), 3=18 (DAI), 4=6 (USDT)
        let decs = [18u8, 6u8, 8u8, 18u8, 6u8];
        let tokens: Vec<TokenMeta> = decs
            .iter()
            .enumerate()
            .map(|(i, &decimals)| {
                let mut b = [0u8; 20];
                b[19] = u8::try_from(i + 1).unwrap();
                TokenMeta {
                    address: AddressBytes::from(Address::new(b)),
                    decimals,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: 1_000_000_000_000_000_000,
                }
            })
            .collect();
        let active =
            PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
        let pair01 = [TokenId(0), TokenId(1)];
        let pair43 = [TokenId(4), TokenId(3)]; // 6 -> 18 (tests qd > bd + od branch!)
        let pair03 = [TokenId(0), TokenId(3)]; // 18 -> 18 (tests qd == od identity!)
        let triple012 = [TokenId(0), TokenId(1), TokenId(2)];
        let pairs: Vec<&[TokenId]> = vec![
            &triple012, // 0: WooFi (18/6/8 + second base WBTC 8/6/8, max_notional finite)
            &pair43,    // 1: WooFi (6/18/8: qd=18 > bd+od=14, odd prime price, zero fee)
            &pair03,    // 2: WooFi (18/18/18: identity scale, pow2 price, max_notional=MAX)
            &pair01,    // 3: Dodo PMM (must NOT claim benefits_from_prepared_quote)
            &pair01,    // 4: Balancer ReClamm (non-zero fee)
            &pair01,    // 5: Balancer ReClamm (zero fee)
            &pair01,    // 6: AeroV2 Volatile (non-zero fee)
            &pair01,    // 7: AeroV2 Volatile (zero fee)
            &pair01,    // 8: AeroV2 Stable (must NOT claim benefits_from_prepared_quote)
            &pair01,    // 9: CarbonAsym fixed-price (a == 0, non-zero fee, huge b so b_sq_hi != 0)
            &pair01,    // 10: CarbonAsym fixed-price (a == 0, zero fee, source.y near u128::MAX)
        ];
        let locators = vec![
            PoolLocator {
                protocol_tag: PoolKindTag::ProactivePmm,
                flags: active,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::ProactivePmm,
                flags: active,
                row_index: 1,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::ProactivePmm,
                flags: active,
                row_index: 2,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::ProactivePmm,
                flags: active,
                row_index: 3,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags: active,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags: active,
                row_index: 1,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::AeroV2,
                flags: active,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::AeroV2,
                flags: active,
                row_index: 1,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::AeroV2,
                flags: active,
                row_index: 2,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::ShiftedCp,
                flags: active,
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::ShiftedCp,
                flags: active,
                row_index: 1,
            },
        ];
        let csr = PoolGraphCsr::build(5, &pairs, locators).unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 30_000_001,
            hash: B256::repeat_byte(0xAB),
            parent_hash: B256::repeat_byte(0x9A),
            state_root: B256::repeat_byte(0x89),
            timestamp: 1_750_000_010,
        });
        let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

        // Push 4 ProactivePmm rows (3 WooFi + 1 Dodo)
        let pmm_rows = [
            (
                PoolId(0),
                PmmFlavor::WooFiSpmm,
                U256::from(10_000u64) * WAD,
                U256::from(30_000_000_000_000u64),
                U256::from(300_000_000_000u64), // gcd > 1
                8u8,
                25u16,
                U256::from(5_000_000_000_000u64),
                Some(WooFiSecondBase {
                    reserve: U256Bytes::from(U256::from(50_000_000_000u64)),
                    oracle_price: U256Bytes::from(U256::from(9_500_000_000_000u64)),
                    oracle_decimals: 8,
                    spread_e18: 120_000_000_000_000,
                    coeff_e18: 8_000_000_000,
                    max_gamma_e18: 100_000_000_000_000_000,
                    fee_rate_e5: 25,
                    max_notional_swap: U256Bytes::from(U256::from(5_000_000_000_000u64)),
                }),
            ),
            (
                PoolId(1),
                PmmFlavor::WooFiSpmm,
                U256::from(10_000_000_000_000u64),
                U256::from(10_000_000u64) * WAD,
                U256::from(100_000_007u64), // odd prime -> gcd == 1
                8u8,
                0u16,
                U256::from(5_000_000u64) * WAD,
                None,
            ),
            (
                PoolId(2),
                PmmFlavor::WooFiSpmm,
                U256::from(10_000u64) * WAD,
                U256::from(10_000u64) * WAD,
                U256::from(1u128 << 60), // power of 2 -> d_odd == 1
                18u8,
                10u16,
                U256::MAX,
                None,
            ),
            (
                PoolId(3),
                PmmFlavor::Dodo,
                U256::from(10_000u64) * WAD,
                U256::from(10_000u64) * WAD,
                WAD,
                18u8,
                0u16,
                U256::ZERO,
                None,
            ),
        ];
        for (pid, flavor, r0, r1, price, od, fee_e5, max_not, second) in pmm_rows {
            snap.proactive_pmm.pool_ids.push(pid);
            snap.proactive_pmm.addresses.push(AddressBytes::default());
            snap.proactive_pmm.flavor.push(flavor);
            snap.proactive_pmm.reserve0.push(U256Bytes::from(r0));
            snap.proactive_pmm.reserve1.push(U256Bytes::from(r1));
            snap.proactive_pmm
                .guide_price_e18
                .push(U256Bytes::from(price));
            snap.proactive_pmm
                .k_e18
                .push(U256Bytes::from(WAD / U256::from(2u64)));
            snap.proactive_pmm.b0.push(U256Bytes::from(r0));
            snap.proactive_pmm.q0.push(U256Bytes::from(r1));
            snap.proactive_pmm.r_state.push(0);
            snap.proactive_pmm.lp_fee_e18.push(0);
            snap.proactive_pmm.mt_fee_e18.push(0);
            snap.proactive_pmm.spread_e18.push(100_000_000_000_000);
            snap.proactive_pmm.coeff_e18.push(10_000_000_000);
            snap.proactive_pmm
                .max_gamma_e18
                .push(100_000_000_000_000_000);
            snap.proactive_pmm.oracle_decimals.push(od);
            snap.proactive_pmm.fee_rate_e5.push(fee_e5);
            snap.proactive_pmm
                .max_notional_swap
                .push(U256Bytes::from(max_not));
            snap.proactive_pmm.woofi_second_base.push(second);
        }

        // Push 2 Balancer ReClamm rows (non-zero fee & zero fee)
        for (idx, (pid, fee_wad)) in [(PoolId(4), 3_000_000_000_000_000u64), (PoolId(5), 0u64)]
            .into_iter()
            .enumerate()
        {
            let start = u32::try_from(idx * 2).unwrap();
            snap.balancer.pool_ids.push(pid);
            snap.balancer.addresses.push(AddressBytes::default());
            snap.balancer.token_range.push(RangeU32 { start, len: 2 });
            snap.balancer
                .balances
                .push(U256Bytes::from(U256::from(1_000_000u64) * WAD));
            snap.balancer
                .balances
                .push(U256Bytes::from(U256::from(2_000_000u64) * WAD));
            snap.balancer.weights_wad.push(U256Bytes::default());
            snap.balancer.weights_wad.push(U256Bytes::default());
            snap.balancer.scaling_factors.push(U256Bytes::from(WAD));
            snap.balancer.scaling_factors.push(U256Bytes::from(WAD));
            snap.balancer.swap_fee_wad.push(fee_wad);
            snap.balancer.amplification.push(0);
            snap.balancer.amp_precision.push(1);
            snap.balancer.flavor.push(BalancerFlavor::ReClamm);
            snap.balancer.max_surge_fee_wad.push(0);
            snap.balancer.surge_threshold_wad.push(0);
            snap.balancer
                .virtual_balance_0
                .push(U256Bytes::from(U256::from(500_000u64) * WAD));
            snap.balancer
                .virtual_balance_1
                .push(U256Bytes::from(U256::from(750_000u64) * WAD));
        }

        // Push 3 AeroV2 rows (Volatile fee, Volatile zero-fee, Stable)
        for (pid, kind, fee_ppm) in [
            (PoolId(6), SolidlyCurveKind::Volatile, 3_000u32),
            (PoolId(7), SolidlyCurveKind::Volatile, 0u32),
            (PoolId(8), SolidlyCurveKind::Stable, 400u32),
        ] {
            snap.aero_v2.pool_ids.push(pid);
            snap.aero_v2.addresses.push(AddressBytes::default());
            snap.aero_v2.curve_kind.push(kind);
            snap.aero_v2
                .reserve0
                .push(U256Bytes::from(U256::from(5_000_000u64) * WAD));
            snap.aero_v2
                .reserve1
                .push(U256Bytes::from(U256::from(5_000_000_000_000u64)));
            snap.aero_v2.dec0_scale.push(U256Bytes::from(WAD));
            snap.aero_v2
                .dec1_scale
                .push(U256Bytes::from(U256::from(1_000_000u64)));
            snap.aero_v2.fee_ppm.push(fee_ppm);
        }

        // Push 2 CarbonAsym fixed-price rows (a == 0)
        let ord_hi = CarbonOrder {
            y: 10_000_000_000_000_000_000_000_000,
            z: 10_000_000_000_000_000_000_000_000,
            a: 0,
            b: (1u128 << 72) + 12_345, // b^2 > 2^128 -> b_sq_hi != 0
        };
        let ord_edge_src = CarbonOrder {
            y: u128::MAX - 1_000,
            z: u128::MAX,
            a: 0,
            b: 1u128 << 48,
        };
        let ord_edge_dst = CarbonOrder {
            y: 5_000_000_000_000_000_000_000,
            z: 5_000_000_000_000_000_000_000,
            a: 0,
            b: 1u128 << 48,
        };
        for (pid, sid, fee, orders) in [
            (PoolId(9), 11u64, 2_000u32, [ord_hi, ord_hi]),
            (PoolId(10), 12u64, 0u32, [ord_edge_src, ord_edge_dst]),
        ] {
            let [o0, o1] = orders;
            snap.shifted_cp.pool_ids.push(pid);
            snap.shifted_cp.addresses.push(AddressBytes::default());
            snap.shifted_cp.flavor.push(ShiftedFlavor::CarbonAsym);
            snap.shifted_cp
                .real_r0
                .push(U256Bytes::from(U256::from(o0.y)));
            snap.shifted_cp
                .real_r1
                .push(U256Bytes::from(U256::from(o1.y)));
            snap.shifted_cp.virtual_r0.push(U256Bytes::default());
            snap.shifted_cp.virtual_r1.push(U256Bytes::default());
            snap.shifted_cp.fee_ppm_01.push(fee);
            snap.shifted_cp.fee_ppm_10.push(fee);
            snap.shifted_cp.strategy_id.push(sid);
            snap.shifted_cp.carbon_orders.push(Some(orders));
        }

        // Verify benefits_from_prepared_quote classification
        for pid in [0u32, 1, 2, 4, 5, 6, 7, 9, 10] {
            assert!(
                benefits_from_prepared_quote(&snap, PoolId(pid)),
                "pid={pid}"
            );
        }
        assert!(!benefits_from_prepared_quote(&snap, PoolId(3)));
        assert!(!benefits_from_prepared_quote(&snap, PoolId(8)));

        let probes = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(999u64),
            U256::from(2_000u64),
            U256::from(1_000_000u64),
            U256::from(500_000_000u64),
            WAD,
            U256::from(100u64) * WAD,
            U256::from(10_000u64) * WAD,
            U256::from(5_000_000_000_000u64),
            U256::from(5_000_000_000_001u64), // max_notional boundary + 1
            U256::from(100_000_000u64) * WAD, // drain / gamma / notional breach
            U256::from(u128::MAX) + U256::from(7u64), // U256/U512 fallback boundary
        ];

        for (pid, ta, tb) in [
            (PoolId(0), TokenId(0), TokenId(1)),
            (PoolId(0), TokenId(2), TokenId(1)),
            (PoolId(1), TokenId(4), TokenId(3)),
            (PoolId(2), TokenId(0), TokenId(3)),
            (PoolId(4), TokenId(0), TokenId(1)),
            (PoolId(5), TokenId(0), TokenId(1)),
            (PoolId(6), TokenId(0), TokenId(1)),
            (PoolId(7), TokenId(0), TokenId(1)),
            (PoolId(9), TokenId(0), TokenId(1)),
            (PoolId(10), TokenId(0), TokenId(1)),
        ] {
            assert_parity_across_amounts(&snap, pid, ta, tb, &probes);
            assert_parity_across_amounts(&snap, pid, tb, ta, &probes);
        }

        // Verify PoolOverlay parity after live mutations across WooFi, ReClamm, AeroV2, Carbon
        let mut ov = PoolOverlay::for_execution(&snap);
        ov.apply_swap(PoolId(0), TokenId(0), TokenId(1), U256::from(5u64) * WAD)
            .unwrap();
        ov.apply_swap(PoolId(4), TokenId(0), TokenId(1), U256::from(50u64) * WAD)
            .unwrap();
        ov.apply_swap(PoolId(6), TokenId(0), TokenId(1), U256::from(50u64) * WAD)
            .unwrap();
        ov.apply_swap(PoolId(9), TokenId(0), TokenId(1), U256::from(500u64))
            .unwrap();
        for (pid, ta, tb) in [
            (PoolId(0), TokenId(0), TokenId(1)),
            (PoolId(0), TokenId(1), TokenId(0)),
            (PoolId(0), TokenId(2), TokenId(1)),
            (PoolId(4), TokenId(0), TokenId(1)),
            (PoolId(6), TokenId(0), TokenId(1)),
            (PoolId(9), TokenId(0), TokenId(1)),
        ] {
            let mut prep = PreparedPoolQuote::prepare_with_overlay(
                &snap,
                Some(&ov),
                pid,
                ta,
                tb,
                FluidSplitPolicy::OnChain,
            )
            .unwrap();
            for &amt in &probes {
                assert_eq!(
                    prep.quote(amt).map_err(|e| format!("{e:?}")),
                    ov.quote_swap(pid, ta, tb, amt)
                        .map_err(|e| format!("{e:?}")),
                    "overlay parity mismatch pid={pid:?} {ta:?}->{tb:?} amt={amt}"
                );
            }
        }
    }
}
