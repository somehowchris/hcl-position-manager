//! Zero-float fixed-point protection cost optimizer & multi-chain inclusion planner
//! (`SPEC-14 §3.3 & §3.6`, `ADR-029` D1, `ADR-030`).
//!
//! Delegates all `(I1)` strict economic margin, `(I2)` hard exit-cost ceiling with bounded
//! catastrophic override, `(I3)` joint optimal bribe ceiling, and conservative rounding
//! conversions directly to the Creusot/Z3-verified `hpm_kernel::protection_math` kernel.
//!
//! Supports all 4 HPM chains with ZERO custom bribe contracts (`ADR-029` D1):
//! - **Ethereum Mainnet:** PBS bundle (`AtomicBackrun`, `ConditionalFrontrun`, `PrivateStandalone`)
//!   + EIP-1559 priority tip.
//! - **Base:** Post-Denim 200 ms canonical block `N+1` PGA priority tip + Denim/Fjord L1 DA +
//!   Jovian/Isthmus operator fee.
//! - **Optimism:** 200 ms Flashblocks subblock `k+1` PGA priority tip + Fjord L1 DA + operator fee.
//! - **Arbitrum One:** 125 ms PGA priority tip + Nitro Brotli posting fee (with automatic FCFS
//!   zero-tip fallback whenever `collects_tips == false`).

use alloy_primitives::U256;
use hpm_domain::Chain;
use hpm_exex_core::BundleConditioningMode;
use hpm_kernel::{
    BPS_DENOMINATOR, CatastrophicOverride, ConfirmationTier, ProtectionCostInputs,
    ProtectionDecision, Rounding, SelectedBidTier, SuppressReason, base_units_to_wei_floor,
    checked_mul_div_u256, evaluate_protection_trigger, reentry_buffer_ceil, wei_to_base_units_ceil,
};
use hpm_rpc::RollupDaModel;
use hpm_sim::{BaseL1BlockInfo, BaseUpgradeId};

use crate::error::SentinelError;
use crate::policy::ProtectPolicySpec;

/// OP Stack Isthmus activation timestamp on Mainnet/Base/OP (`2025-05-09T16:00:01Z`).
const OP_ISTHMUS_TIMESTAMP: u64 = 1_746_806_401;

/// OP Stack Jovian activation timestamp on Mainnet/Base/OP (`2025-12-02T16:00:01Z`).
const OP_JOVIAN_TIMESTAMP: u64 = 1_764_691_201;

/// Chain-specific execution, L1 DA, and operator fee environment driving exact wei fee sizing.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed four-chain HPM inclusion & fee ontology (Ethereum, Base, Optimism, Arbitrum)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainFeeEnvironment {
    /// Ethereum Mainnet (`chain_id = 1`, EIP-1559 + PBS bundle priority tip).
    EthereumMainnet {
        /// Effective block EIP-1559 base fee per gas in wei.
        base_fee_wei: u128,
    },
    /// Base Mainnet post-Denim 200 ms canonical block (`chain_id = 8453`).
    BasePostDenim {
        /// L2 base fee per gas in wei.
        l2_base_fee_wei: u128,
        /// Pinned `hpm-rpc` OP Stack DA & operator fee oracle model.
        da_model: RollupDaModel,
        /// Optional exact `L1Block` predeploy snapshot from `hpm-sim` (preferred when present).
        l1_block_info: Option<BaseL1BlockInfo>,
        /// Active Base upgrade (default [`BaseUpgradeId::Denim`]).
        upgrade: BaseUpgradeId,
        /// Effective block Unix timestamp in seconds (selects Isthmus vs Jovian operator formula
        /// when `l1_block_info` is absent).
        block_timestamp: u64,
    },
    /// Optimism Mainnet 200 ms Flashblocks (`chain_id = 10`).
    OptimismFlashblocks {
        /// L2 base fee per gas in wei.
        l2_base_fee_wei: u128,
        /// Pinned `hpm-rpc` OP Stack DA & operator fee oracle model.
        da_model: RollupDaModel,
        /// Optional exact `L1Block` predeploy snapshot from `hpm-sim`.
        l1_block_info: Option<BaseL1BlockInfo>,
        /// Active OP Stack upgrade (e.g., [`BaseUpgradeId::Jovian`] or [`BaseUpgradeId::Azul`]).
        upgrade: BaseUpgradeId,
        /// Effective block Unix timestamp in seconds.
        block_timestamp: u64,
    },
    /// Arbitrum One 125 ms Nitro (`chain_id = 42161`).
    ArbitrumNitro {
        /// L2 base fee per gas in wei (`ArbGasInfo.perArbGasTotal`).
        l2_base_fee_wei: u128,
        /// Pinned `hpm-rpc` Nitro DA model (carries `collects_tips` and Brotli level).
        da_model: RollupDaModel,
    },
}

impl ChainFeeEnvironment {
    /// Returns the [`Chain`] corresponding to this fee environment.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        match self {
            Self::EthereumMainnet { .. } => Chain::EthereumMainnet,
            Self::BasePostDenim { .. } => Chain::Base,
            Self::OptimismFlashblocks { .. } => Chain::Optimism,
            Self::ArbitrumNitro { .. } => Chain::ArbitrumOne,
        }
    }

    /// Returns the effective L1/L2 execution base fee per gas in wei.
    #[must_use]
    pub const fn base_fee_wei(&self) -> u128 {
        match self {
            Self::EthereumMainnet { base_fee_wei } => *base_fee_wei,
            Self::BasePostDenim {
                l2_base_fee_wei, ..
            }
            | Self::OptimismFlashblocks {
                l2_base_fee_wei, ..
            }
            | Self::ArbitrumNitro {
                l2_base_fee_wei, ..
            } => *l2_base_fee_wei,
        }
    }

    /// Returns `false` when Arbitrum Nitro currently disables priority tips (`collects_tips == false`).
    #[must_use]
    pub const fn supports_priority_tips(&self) -> bool {
        match self {
            Self::ArbitrumNitro {
                da_model:
                    RollupDaModel::ArbitrumNitro {
                        collects_tips: false,
                        ..
                    },
                ..
            } => false,
            Self::EthereumMainnet { .. }
            | Self::BasePostDenim { .. }
            | Self::OptimismFlashblocks { .. }
            | Self::ArbitrumNitro { .. } => true,
        }
    }
}

/// Selected multi-chain inclusion submission rail (`SPEC-14 §3.6`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed five-rail multi-chain inclusion ontology covering all 4 HPM networks"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InclusionRail {
    /// Ethereum Mainnet PBS bundle + EIP-1559 priority tip (zero custom bribe contract).
    EthereumPbsBundle {
        /// Exact Layer-1 bundle conditioning mode.
        mode: BundleConditioningMode,
    },
    /// Base post-Denim 200 ms canonical block `N+1` priority-gas-auction lane.
    BaseDenim200msPga,
    /// Optimism 200 ms Flashblocks subblock `k+1` priority-gas-auction lane.
    OptimismFlashblocks200msPga,
    /// Arbitrum One 125 ms priority-gas-auction round (`collects_tips == true`).
    Arbitrum125msPga,
    /// Arbitrum One zero-tip first-come-first-served fallback (`collects_tips == false`).
    ArbitrumFcfsFallback,
}

/// Exact rational exchange quote converting native wei (`10^18` wei = 1 ETH) into `base_currency`
/// smallest integer units.
///
/// For example, `$3,000` USDC(6) per ETH is represented losslessly as
/// `native_price_base_num = 3_000_000_000`, `native_price_base_den = 1_000_000_000_000_000_000`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NativePriceQuote {
    /// Numerator in `base_currency` smallest integer units per `native_price_base_den` wei.
    pub native_price_base_num: U256,
    /// Non-zero denominator in wei (typically `10^18`).
    pub native_price_base_den: U256,
}

impl NativePriceQuote {
    /// Builds a quote priced per `1 ETH` (`10^18` wei).
    #[must_use]
    pub const fn per_eth(base_units_per_eth: U256) -> Self {
        Self {
            native_price_base_num: base_units_per_eth,
            native_price_base_den: U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]),
        }
    }
}

/// Candidate competitive priority-fee bid tier evaluated by [`optimize_protection_exit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BidTierSpec {
    /// Human-readable tier label (e.g., `"p50"`, `"p75"`, `"p90"`, `"fcfs"`).
    pub label: &'static str,
    /// Proposed EIP-1559 `maxPriorityFeePerGas` in wei.
    pub priority_fee_per_gas_wei: u128,
    /// Calibrated probability of next-block/subblock inclusion in basis points (`0..=10_000`).
    pub p_incl_bps: u16,
}

/// Exact itemized transaction fees in native wei.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainFeeBreakdownWei {
    /// Execution base-fee charge (`gas_limit * base_fee_wei`).
    pub exec_gas_wei: U256,
    /// Rollup L1 data-availability / Nitro posting fee (`0` on Ethereum Mainnet).
    pub l1_da_wei: U256,
    /// OP Stack Isthmus/Jovian operator fee (`0` outside OP Stack).
    pub operator_fee_wei: U256,
    /// EIP-1559 priority-fee / builder tip (`gas_limit * priority_fee_per_gas_wei`).
    pub priority_tip_wei: U256,
    /// Sum of all four fee components in wei.
    pub total_wei: U256,
}

/// Computes exact chain-specific transaction fees in wei and selects the [`InclusionRail`].
///
/// Automatically enforces Arbitrum FCFS fallback (`priority_tip_wei = 0`,
/// [`InclusionRail::ArbitrumFcfsFallback`]) whenever `collects_tips == false`.
#[must_use]
pub fn estimate_chain_fees_wei(
    env: &ChainFeeEnvironment,
    gas_limit: u64,
    tx_rlp: &[u8],
    priority_fee_per_gas_wei: u128,
    l1_bundle_mode: Option<BundleConditioningMode>,
) -> (ChainFeeBreakdownWei, InclusionRail) {
    let gas_u256 = U256::from(gas_limit);
    let exec_gas_wei = gas_u256.saturating_mul(U256::from(env.base_fee_wei()));

    match env {
        ChainFeeEnvironment::EthereumMainnet { .. } => {
            let priority_tip_wei = gas_u256.saturating_mul(U256::from(priority_fee_per_gas_wei));
            let mode = l1_bundle_mode.unwrap_or(BundleConditioningMode::L1AtomicBackrun);
            (
                build_fee_breakdown(exec_gas_wei, U256::ZERO, U256::ZERO, priority_tip_wei),
                InclusionRail::EthereumPbsBundle { mode },
            )
        }
        ChainFeeEnvironment::BasePostDenim {
            da_model,
            l1_block_info,
            upgrade,
            block_timestamp,
            ..
        } => {
            let (l1_da_wei, operator_fee_wei) = compute_op_stack_l1_and_operator_wei(
                da_model,
                l1_block_info.as_ref(),
                *upgrade,
                *block_timestamp,
                tx_rlp,
                gas_limit,
            );
            let priority_tip_wei = gas_u256.saturating_mul(U256::from(priority_fee_per_gas_wei));
            (
                build_fee_breakdown(exec_gas_wei, l1_da_wei, operator_fee_wei, priority_tip_wei),
                InclusionRail::BaseDenim200msPga,
            )
        }
        ChainFeeEnvironment::OptimismFlashblocks {
            da_model,
            l1_block_info,
            upgrade,
            block_timestamp,
            ..
        } => {
            let (l1_da_wei, operator_fee_wei) = compute_op_stack_l1_and_operator_wei(
                da_model,
                l1_block_info.as_ref(),
                *upgrade,
                *block_timestamp,
                tx_rlp,
                gas_limit,
            );
            let priority_tip_wei = gas_u256.saturating_mul(U256::from(priority_fee_per_gas_wei));
            (
                build_fee_breakdown(exec_gas_wei, l1_da_wei, operator_fee_wei, priority_tip_wei),
                InclusionRail::OptimismFlashblocks200msPga,
            )
        }
        ChainFeeEnvironment::ArbitrumNitro { da_model, .. } => {
            let l1_da_wei = U256::from(da_model.estimate_l1_da_fee_wei(tx_rlp));
            let (priority_tip_wei, rail) = if env.supports_priority_tips() {
                (
                    gas_u256.saturating_mul(U256::from(priority_fee_per_gas_wei)),
                    InclusionRail::Arbitrum125msPga,
                )
            } else {
                (U256::ZERO, InclusionRail::ArbitrumFcfsFallback)
            };
            (
                build_fee_breakdown(exec_gas_wei, l1_da_wei, U256::ZERO, priority_tip_wei),
                rail,
            )
        }
    }
}

const fn build_fee_breakdown(
    exec_gas_wei: U256,
    l1_da_wei: U256,
    operator_fee_wei: U256,
    priority_tip_wei: U256,
) -> ChainFeeBreakdownWei {
    let total_wei = exec_gas_wei
        .saturating_add(l1_da_wei)
        .saturating_add(operator_fee_wei)
        .saturating_add(priority_tip_wei);
    ChainFeeBreakdownWei {
        exec_gas_wei,
        l1_da_wei,
        operator_fee_wei,
        priority_tip_wei,
        total_wei,
    }
}

fn compute_op_stack_l1_and_operator_wei(
    da_model: &RollupDaModel,
    l1_block_info: Option<&BaseL1BlockInfo>,
    upgrade: BaseUpgradeId,
    block_timestamp: u64,
    tx_rlp: &[u8],
    gas_limit: u64,
) -> (U256, U256) {
    if let Some(info) = l1_block_info {
        let l1_da = info.calculate_tx_l1_cost(tx_rlp, upgrade);
        let op_fee = info.operator_fee_charge(tx_rlp, gas_limit, upgrade);
        return (l1_da, op_fee);
    }

    let l1_da = U256::from(da_model.estimate_l1_da_fee_wei(tx_rlp));
    let op_fee =
        compute_op_stack_operator_wei(da_model, None, upgrade, block_timestamp, tx_rlp, gas_limit);
    (l1_da, op_fee)
}

fn compute_op_stack_operator_wei(
    da_model: &RollupDaModel,
    l1_block_info: Option<&BaseL1BlockInfo>,
    upgrade: BaseUpgradeId,
    block_timestamp: u64,
    tx_rlp: &[u8],
    gas_limit: u64,
) -> U256 {
    if let Some(info) = l1_block_info {
        return info.operator_fee_charge(tx_rlp, gas_limit, upgrade);
    }
    match *da_model {
        RollupDaModel::OpStack {
            operator_fee_scalar,
            operator_fee_constant,
            ..
        } => {
            if block_timestamp >= OP_JOVIAN_TIMESTAMP
                || upgrade.is_enabled_in(BaseUpgradeId::Jovian)
            {
                U256::from(gas_limit)
                    .saturating_mul(U256::from(operator_fee_scalar))
                    .saturating_mul(U256::from(100u64))
                    .saturating_add(U256::from(operator_fee_constant))
            } else if block_timestamp >= OP_ISTHMUS_TIMESTAMP
                || upgrade.is_enabled_in(BaseUpgradeId::Isthmus)
            {
                U256::from(gas_limit)
                    .saturating_mul(U256::from(operator_fee_scalar))
                    .checked_div(U256::from(1_000_000u64))
                    .unwrap_or(U256::ZERO)
                    .saturating_add(U256::from(operator_fee_constant))
            } else {
                U256::ZERO
            }
        }
        RollupDaModel::None | RollupDaModel::ArbitrumNitro { .. } => U256::ZERO,
    }
}

/// Complete inputs to [`optimize_protection_exit`].
#[derive(Clone, Debug)]
pub struct ExitOptimizationInput<'a> {
    /// Active validated `policy "protect"` specification.
    pub policy: &'a ProtectPolicySpec,
    /// Confirmation confidence tier (`Tier0`, `Tier1`, or `Tier2`).
    pub confirmation_tier: ConfirmationTier,
    /// Chain-specific execution, L1 DA, and operator fee environment.
    pub fee_env: &'a ChainFeeEnvironment,
    /// Exact rational ETH/native-gas-token price quote in `base_currency` units.
    pub native_price: NativePriceQuote,
    /// Pre-threat realizable position value (`V_pre`) in `base_currency` units.
    pub v_pre_base: U256,
    /// Counterfactual unprotected post-threat value (`V_post,unprotected`) in `base_currency` units.
    pub v_post_unprotected_base: U256,
    /// Exact `evm2`-simulated exit slippage / unwind impact cost (`C_slippage`) in `base_currency`.
    pub c_slippage_base: U256,
    /// Conservative forgone yield over `forgone_yield_horizon_secs` in `base_currency`.
    pub forgone_yield_base: U256,
    /// Exit transaction gas limit (`>= 21_000`).
    pub exit_gas_limit: u64,
    /// Estimated future re-entry transaction gas limit.
    pub reentry_gas_limit: u64,
    /// Raw or representative signed/unsigned exit transaction RLP bytes for L1 DA sizing.
    pub exit_tx_rlp: &'a [u8],
    /// Calibrated threat materialization probability in basis points (`0..=10_000`).
    pub p_material_bps: u16,
    /// Optional Ethereum L1 bundle conditioning mode selected by Layer-1 anti-bait.
    pub l1_bundle_mode: Option<BundleConditioningMode>,
    /// Candidate priority-fee bid tiers (evaluated in order for minimum total cost).
    pub bid_tiers: &'a [BidTierSpec],
}

/// Optimal feasible exit inclusion plan authorized by `(I1)`, `(I2)`, and `(I3)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InclusionPlan {
    /// Selected chain-specific submission rail.
    pub rail: InclusionRail,
    /// Index of the selected tier in `input.bid_tiers`.
    pub selected_tier_index: usize,
    /// Label of the selected tier.
    pub selected_tier_label: &'static str,
    /// Recommended EIP-1559 `maxPriorityFeePerGas` in wei (`0` on Arbitrum FCFS fallback).
    pub recommended_priority_fee_per_gas_wei: u128,
    /// Hard priority-fee ceiling per gas in wei derived conservatively (`Rounding::Down`) from `(I3)` `C_bribe_max`.
    pub max_priority_fee_per_gas_wei: u128,
    /// Exact itemized transaction fees in native wei for the selected tier.
    pub fees_wei: ChainFeeBreakdownWei,
    /// Avoidable loss `sat_sub(V_pre, V_post,unprotected)` in `base_currency` units.
    pub delta_loss_base: U256,
    /// Total all-in exit cost (`C_total`) in `base_currency` units.
    pub c_total_base: U256,
    /// Selected tier priority-fee cost (`C_bribe`) in `base_currency` units.
    pub c_bribe_base: U256,
    /// Joint `(I1)/(I2)/(I3)` bribe ceiling (`C_bribe_max`) in `base_currency` units.
    pub c_bribe_max_base: U256,
    /// Threat materialization probability in basis points.
    pub p_material_bps: u16,
    /// Selected inclusion probability in basis points.
    pub p_incl_bps: u16,
    /// Applied confirmation-tier safety multiplier in basis points.
    pub m_tier_bps: u32,
    /// `true` iff bounded catastrophic override of `(I2)` was invoked.
    pub used_catastrophic_override: bool,
}

/// Deterministic decision returned by [`optimize_protection_exit`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-outcome protection exit optimizer decision (Fire vs SuppressAlertOnly)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitOptimizationOutcome {
    /// All of `(I1)`, `(I2)`, and `(I3)` succeeded; dispatch exit with [`InclusionPlan`].
    Fire(Box<InclusionPlan>),
    /// No candidate bid tier satisfied `(I1)/(I2)/(I3)`; suppress automated exit cleanly.
    SuppressAlertOnly {
        /// Avoidable loss in `base_currency` units.
        delta_loss_base: U256,
        /// Minimum total exit cost observed across evaluated candidate tiers.
        min_candidate_cost_base: U256,
        /// Primary kernel suppression reason.
        reason: SuppressReason,
    },
}

/// Exact `1 ETH = 10^18 wei` denominator (`NativePriceQuote::per_eth`).
const WEI_PER_ETH_U128: u128 = 1_000_000_000_000_000_000;
const BPS_DENOM_U64: u64 = 10_000;
const BPS_DENOM_U128: u128 = 10_000;
/// Maximum `v_pre` where `v_pre * 10^8` fits in `u128`, keeping `(I1)`/`(I2)` cross products in
/// single-instruction `u128` arithmetic without wide 256-bit helpers.
const MAX_FAST_V_PRE_U128: u128 = u128::MAX / 100_000_000;

#[inline]
fn div_10_000_u128<const ROUND_UP: bool>(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let add = if ROUND_UP { 9_999 } else { 0 };
    if let Ok(n64) = u64::try_from(n)
        && let Some(s) = n64.checked_add(add)
    {
        return u128::from(s.checked_div(BPS_DENOM_U64).unwrap_or(0));
    }
    // Caller guarantees `n <= MAX_FAST_V_PRE_U128 * 10_000 << u128::MAX`.
    n.wrapping_add(u128::from(add))
        .checked_div(BPS_DENOM_U128)
        .unwrap_or(0)
}

/// Exact binary Stein GCD over non-zero `u128` values (zero divisions, zero overflow).
#[inline]
const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    if a == 0 {
        return b;
    }
    if b == 0 || a == b {
        return a;
    }
    let shift = (a | b).trailing_zeros();
    a >>= a.trailing_zeros();
    loop {
        b >>= b.trailing_zeros();
        if a > b {
            std::mem::swap(&mut a, &mut b);
        }
        b = b.wrapping_sub(a);
        if b == 0 {
            return a << shift;
        }
    }
}

#[inline]
fn ceil_div_den_u128(n: u128, den: u128) -> u128 {
    if n == 0 || den <= 1 {
        return n;
    }
    if den == WEI_PER_ETH_U128 {
        if let Some(s) = n.checked_add(WEI_PER_ETH_U128.wrapping_sub(1)) {
            return s.checked_div(WEI_PER_ETH_U128).unwrap_or(0);
        }
        let q = n.checked_div(WEI_PER_ETH_U128).unwrap_or(0);
        return q.wrapping_add(u128::from(
            n.wrapping_sub(q.wrapping_mul(WEI_PER_ETH_U128)) != 0,
        ));
    }
    let q = n.checked_div(den).unwrap_or(0);
    q.wrapping_add(u128::from(n.wrapping_sub(q.wrapping_mul(den)) != 0))
}

#[inline]
fn ceil_mul_u128_fast(wei: u128, price_num: u128, price_den: u128) -> Option<u128> {
    if wei == 0 {
        return Some(0);
    }
    if price_den == 1 {
        return wei.checked_mul(price_num);
    }
    Some(ceil_div_den_u128(wei.checked_mul(price_num)?, price_den))
}

/// Exact `floor(a * b / d)` saturated to `u128::MAX` (for `d > 0`), with single-instruction
/// `u128` fast path before widening to `U256`.
#[inline]
fn floor_mul_div_u128_sat(a: u128, b: u128, d: u128) -> u128 {
    if a == 0 || b == 0 {
        return 0;
    }
    if let Some(prod) = a.checked_mul(b) {
        return prod.checked_div(d).unwrap_or(u128::MAX);
    }
    floor_mul_div_u256_sat_u128(U256::from(a), U256::from(b), U256::from(d))
}

/// Exact `floor(a * b / d)` saturated to `u128::MAX` (for `d > 0`).
#[inline]
fn floor_mul_div_u256_sat_u128(a: U256, b: U256, d: U256) -> u128 {
    if a.is_zero() || b.is_zero() {
        return 0;
    }
    if let Some(prod) = a.checked_mul(b) {
        let q = prod.checked_div(d).unwrap_or(U256::ZERO);
        return u128::try_from(q).unwrap_or(u128::MAX);
    }
    checked_mul_div_u256(
        a.into_limbs(),
        b.into_limbs(),
        d.into_limbs(),
        Rounding::Down,
    )
    .map_or(u128::MAX, |limbs| {
        u128::try_from(U256::from_limbs(limbs)).unwrap_or(u128::MAX)
    })
}

#[inline]
fn reduce_price_ratio_u128(num: u128, den: u128) -> (u128, u128) {
    const POW5_9: u128 = 1_953_125;
    if den == WEI_PER_ETH_U128 {
        if num.checked_rem(WEI_PER_ETH_U128) == Some(0) {
            return (num.checked_div(WEI_PER_ETH_U128).unwrap_or(num), 1);
        }
        // `10^18 = 2^18 * 5^18`: extract exact common powers of 2 and 5 without a full GCD loop.
        let twos = num.trailing_zeros().min(18);
        let mut n = num >> twos;
        let mut d = WEI_PER_ETH_U128 >> twos;
        let mut rem_fives = 18_u32;
        if n.checked_rem(POW5_9) == Some(0) {
            n = n.checked_div(POW5_9).unwrap_or(n);
            d = d.checked_div(POW5_9).unwrap_or(d);
            rem_fives = rem_fives.saturating_sub(9);
        }
        while rem_fives > 0 && n.checked_rem(5) == Some(0) {
            n = n.checked_div(5).unwrap_or(n);
            d = d.checked_div(5).unwrap_or(d);
            rem_fives = rem_fives.saturating_sub(1);
        }
        return (n, d);
    }
    let g = gcd_u128(num, den);
    if g <= 1 {
        (num, den)
    } else {
        (
            num.checked_div(g).unwrap_or(num),
            den.checked_div(g).unwrap_or(den),
        )
    }
}

#[cold]
#[inline(never)]
fn first_invalid_p_incl_error(tiers: &[BidTierSpec]) -> SentinelError {
    for tier in tiers {
        if u32::from(tier.p_incl_bps) > BPS_DENOMINATOR {
            return SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "bid tier p_incl_bps {} exceeds {BPS_DENOMINATOR}",
                tier.p_incl_bps
            ));
        }
    }
    SentinelError::ProtectPolicyInvalidThresholdBps(format!(
        "bid tier p_incl_bps exceeds {BPS_DENOMINATOR}"
    ))
}

#[inline]
fn should_scan_reverse(tiers: &[BidTierSpec]) -> bool {
    tiers
        .first()
        .zip(tiers.last())
        .is_some_and(|(first, last)| last.priority_fee_per_gas_wei < first.priority_fee_per_gas_wei)
}

#[inline]
fn scan_fcfs_max_p(tiers: &[BidTierSpec]) -> Result<(u16, usize), SentinelError> {
    let mut best_p = 0_u16;
    let mut best_idx = 0_usize;
    let mut seen = false;
    for (idx, tier) in tiers.iter().enumerate() {
        let p = tier.p_incl_bps;
        if u32::from(p) > BPS_DENOMINATOR {
            return Err(first_invalid_p_incl_error(tiers));
        }
        if !seen || p > best_p {
            best_p = p;
            best_idx = idx;
            seen = true;
        }
    }
    Ok((best_p, best_idx))
}

#[inline]
fn scan_min_max_tip_only(tiers: &[BidTierSpec]) -> Result<(u128, u128, usize), SentinelError> {
    let mut max_tip = 0_u128;
    let mut min_all_tip = u128::MAX;
    let mut min_all_idx = 0_usize;
    for (idx, tier) in tiers.iter().enumerate() {
        if u32::from(tier.p_incl_bps) > BPS_DENOMINATOR {
            return Err(first_invalid_p_incl_error(tiers));
        }
        let tip = tier.priority_fee_per_gas_wei;
        if tip > max_tip {
            max_tip = tip;
        }
        if tip < min_all_tip {
            min_all_tip = tip;
            min_all_idx = idx;
        }
    }
    Ok((max_tip, min_all_tip, min_all_idx))
}

#[inline]
fn resolve_suppress_first_idx(
    tiers: &[BidTierSpec],
    min_all_tip: u128,
    min_all_idx: usize,
    bucket_max_tip: u128,
) -> usize {
    if min_all_idx == 0 || bucket_max_tip <= min_all_tip {
        return min_all_idx;
    }
    tiers
        .get(..min_all_idx)
        .and_then(|prefix| {
            prefix
                .iter()
                .position(|t| t.priority_fee_per_gas_wei <= bucket_max_tip)
        })
        .unwrap_or(min_all_idx)
}

#[inline]
fn resolve_fire_tie_bucket(
    tiers: &[BidTierSpec],
    min_fire_tip: u128,
    bucket_max_tip: u128,
    mut best_p: u16,
    mut best_idx: usize,
) -> (u128, u16, usize) {
    let mut best_tip = min_fire_tip;
    if bucket_max_tip > min_fire_tip {
        for (idx, tier) in tiers.iter().enumerate() {
            let tip = tier.priority_fee_per_gas_wei;
            if tip > min_fire_tip
                && tip <= bucket_max_tip
                && (tier.p_incl_bps > best_p || (tier.p_incl_bps == best_p && idx < best_idx))
            {
                best_tip = tip;
                best_p = tier.p_incl_bps;
                best_idx = idx;
            }
        }
    }
    (best_tip, best_p, best_idx)
}

/// Computes exact fixed-point fees and selects the minimum-cost bid tier satisfying `(I1)`,
/// `(I2)`, and `(I3)` via `hpm_kernel::protection_math` (`SPEC-14 §3.3 & §3.6`).
///
/// # Errors
///
/// Returns [`SentinelError::ProtectPolicyInvalidThresholdBps`] (`E9101`) if `exit_gas_limit == 0`,
/// `bid_tiers` is empty, `native_price_base_den == 0`, or kernel arithmetic detects invalid bounds.
pub fn optimize_protection_exit(
    input: &ExitOptimizationInput<'_>,
) -> Result<ExitOptimizationOutcome, SentinelError> {
    validate_optimization_input(input)?;

    let (base_fees_wei, rail) = estimate_chain_fees_wei(
        input.fee_env,
        input.exit_gas_limit,
        input.exit_tx_rlp,
        0,
        input.l1_bundle_mode,
    );
    let reentry_total_wei = compute_reentry_total_wei(input, &base_fees_wei);

    let reduced_u128 = if let (Ok(price_num), Ok(price_den)) = (
        u128::try_from(input.native_price.native_price_base_num),
        u128::try_from(input.native_price.native_price_base_den),
    ) {
        let (p_red, d_red) = reduce_price_ratio_u128(price_num, price_den);
        if let Some(outcome) =
            run_tiers_frontier_u128(input, rail, &base_fees_wei, reentry_total_wei, p_red, d_red)
        {
            return outcome;
        }
        Some((U256::from(p_red), U256::from(d_red)))
    } else {
        None
    };

    let base_inputs = build_base_cost_inputs_from_fees(input, &base_fees_wei, reentry_total_wei)?;
    let (p_red_u256, d_red_u256) = reduced_u128.unwrap_or((
        input.native_price.native_price_base_num,
        input.native_price.native_price_base_den,
    ));
    if let Some(outcome) = run_tiers_frontier_u256(
        input,
        &base_inputs,
        rail,
        base_fees_wei,
        p_red_u256,
        d_red_u256,
    ) {
        return outcome;
    }
    evaluate_bid_tiers_streaming(input, &base_inputs, rail, base_fees_wei)
}

fn compute_reentry_total_wei(
    input: &ExitOptimizationInput<'_>,
    base_fees_wei: &ChainFeeBreakdownWei,
) -> U256 {
    // Reuse already-computed L1 DA cost for the representative tx_rlp when estimating re-entry gas,
    // avoiding a second RLP / Brotli DA pass.
    if input.reentry_gas_limit == input.exit_gas_limit {
        return base_fees_wei.total_wei;
    }
    let reentry_exec_wei = U256::from(input.reentry_gas_limit)
        .saturating_mul(U256::from(input.fee_env.base_fee_wei()));
    let reentry_op_fee_wei = match input.fee_env {
        ChainFeeEnvironment::BasePostDenim {
            da_model,
            l1_block_info,
            upgrade,
            block_timestamp,
            ..
        }
        | ChainFeeEnvironment::OptimismFlashblocks {
            da_model,
            l1_block_info,
            upgrade,
            block_timestamp,
            ..
        } => compute_op_stack_operator_wei(
            da_model,
            l1_block_info.as_ref(),
            *upgrade,
            *block_timestamp,
            input.exit_tx_rlp,
            input.reentry_gas_limit,
        ),
        ChainFeeEnvironment::EthereumMainnet { .. } | ChainFeeEnvironment::ArbitrumNitro { .. } => {
            U256::ZERO
        }
    };
    reentry_exec_wei
        .saturating_add(base_fees_wei.l1_da_wei)
        .saturating_add(reentry_op_fee_wei)
}

#[derive(Clone, Copy)]
struct FastCtxU128 {
    d_red: u128,
    delta_loss: u128,
    c_fixed: u128,
    policy_ceiling: u128,
    p_material: u128,
    m_tier_bps: u32,
    m_scaled: u128,
    c_max_i2_std: u128,
    c_max_i2: u128,
    cat_active: bool,
    tips_supported: bool,
}

#[derive(Clone, Copy)]
struct BestFireU128 {
    tier_index: usize,
    c_total_base: u128,
    c_bribe_base: u128,
    used_catastrophic_override: bool,
    p_incl_bps: u16,
    recommended_tip_per_gas: u128,
    priority_tip_wei: u128,
}

fn build_fast_ctx_u128(
    input: &ExitOptimizationInput<'_>,
    base_fees_wei: &ChainFeeBreakdownWei,
    reentry_total_wei: U256,
    p_red: u128,
    d_red: u128,
) -> Option<FastCtxU128> {
    let econ = &input.policy.economics;
    let (allow_cat, cat_bps) = match econ.catastrophic_override {
        CatastrophicOverride::Disabled => (false, 0),
        CatastrophicOverride::Enabled { min_loss_bps } => (true, min_loss_bps),
    };
    let m_tier_bps = econ.safety_mult_bps(input.confirmation_tier);
    if u32::from(econ.reentry_slippage_bps) > BPS_DENOMINATOR
        || u32::from(input.p_material_bps) > BPS_DENOMINATOR
        || u32::from(econ.max_exit_cost_bps) > BPS_DENOMINATOR
        || u32::from(cat_bps) > BPS_DENOMINATOR
        || m_tier_bps < BPS_DENOMINATOR
    {
        return None;
    }

    let v_pre = u128::try_from(input.v_pre_base).ok()?;
    if v_pre > MAX_FAST_V_PRE_U128 {
        return None;
    }
    let v_post = u128::try_from(input.v_post_unprotected_base).ok()?;
    let delta_loss = v_pre.saturating_sub(v_post);
    let tips_supported = input.fee_env.supports_priority_tips();
    let m_scaled = u128::from(m_tier_bps).wrapping_mul(BPS_DENOM_U128);
    // Cheap early-exit before fee divisions when coprime 18-dec ratios require U256 frontier.
    if tips_supported {
        let g = u128::from(input.exit_gas_limit).checked_mul(p_red)?;
        let _ = g.checked_mul(m_scaled)?;
        let max_i1 = delta_loss
            .checked_mul(u128::from(input.p_material_bps))?
            .checked_mul(BPS_DENOM_U128)?;
        let _ = max_i1.checked_mul(d_red)?;
    }

    let c_slippage = u128::try_from(input.c_slippage_base).ok()?;
    let forgone_yield = u128::try_from(input.forgone_yield_base).ok()?;
    let policy_ceiling = u128::try_from(econ.policy_fee_ceiling_base).unwrap_or(u128::MAX);
    let c_exec = ceil_mul_u128_fast(
        u128::try_from(base_fees_wei.exec_gas_wei).ok()?,
        p_red,
        d_red,
    )?;
    let c_l1_da = ceil_mul_u128_fast(u128::try_from(base_fees_wei.l1_da_wei).ok()?, p_red, d_red)?;
    let c_op = ceil_mul_u128_fast(
        u128::try_from(base_fees_wei.operator_fee_wei).ok()?,
        p_red,
        d_red,
    )?;
    let reentry_gas = ceil_mul_u128_fast(u128::try_from(reentry_total_wei).ok()?, p_red, d_red)?;
    let reentry_slip =
        div_10_000_u128::<true>(v_pre.wrapping_mul(u128::from(econ.reentry_slippage_bps)));
    let c_fixed = c_slippage
        .checked_add(c_exec)?
        .checked_add(c_l1_da)?
        .checked_add(c_op)?
        .checked_add(
            reentry_slip
                .checked_add(reentry_gas)?
                .checked_add(forgone_yield)?,
        )?;

    let allowed_cost = v_pre.wrapping_mul(u128::from(econ.max_exit_cost_bps));
    let c_max_i2_std = div_10_000_u128::<false>(allowed_cost);
    let cat_active = allow_cat
        && v_pre.wrapping_mul(u128::from(cat_bps)) <= delta_loss.wrapping_mul(BPS_DENOM_U128);
    let c_max_i2 = if cat_active {
        c_max_i2_std.max(delta_loss.saturating_sub(1))
    } else {
        c_max_i2_std
    };
    Some(FastCtxU128 {
        d_red,
        delta_loss,
        c_fixed,
        policy_ceiling,
        p_material: u128::from(input.p_material_bps),
        m_tier_bps,
        m_scaled,
        c_max_i2_std,
        c_max_i2,
        cat_active,
        tips_supported,
    })
}

fn compute_bribe_max_u128(ctx: &FastCtxU128, best: BestFireU128) -> u128 {
    if best.c_bribe_base == ctx.policy_ceiling {
        return ctx.policy_ceiling;
    }
    let num = ctx
        .delta_loss
        .wrapping_mul(ctx.p_material.wrapping_mul(u128::from(best.p_incl_bps)));
    let (q_i1, has_rem) =
        if let (Ok(n64), Ok(d64)) = (u64::try_from(num), u64::try_from(ctx.m_scaled)) {
            let q = n64.checked_div(d64).unwrap_or(0);
            (u128::from(q), n64.wrapping_sub(q.wrapping_mul(d64)) != 0)
        } else {
            let q = num.checked_div(ctx.m_scaled).unwrap_or(0);
            (q, num.wrapping_sub(q.wrapping_mul(ctx.m_scaled)) != 0)
        };
    let c_max_i1 = if has_rem {
        q_i1
    } else {
        q_i1.saturating_sub(1)
    };
    let c_max_i2 = if ctx.cat_active {
        ctx.delta_loss.saturating_sub(1)
    } else {
        ctx.c_max_i2_std
    };
    ctx.policy_ceiling
        .min(c_max_i1.min(c_max_i2).saturating_sub(ctx.c_fixed))
}

fn materialize_fire_u128(
    input: &ExitOptimizationInput<'_>,
    rail: InclusionRail,
    base_fees_wei: &ChainFeeBreakdownWei,
    ctx: &FastCtxU128,
    best: BestFireU128,
) -> Result<ExitOptimizationOutcome, SentinelError> {
    let state = BestFireState {
        selected: SelectedBidTier {
            tier_index: best.tier_index,
            c_total_base: U256::from(best.c_total_base).into_limbs(),
            c_bribe_base: U256::from(best.c_bribe_base).into_limbs(),
            c_bribe_max_base: U256::from(compute_bribe_max_u128(ctx, best)).into_limbs(),
            used_catastrophic_override: best.used_catastrophic_override,
        },
        p_incl_bps: best.p_incl_bps,
        recommended_tip_per_gas: best.recommended_tip_per_gas,
        priority_tip_wei: U256::from(best.priority_tip_wei),
        bribe_times_den: None,
    };
    materialize_selected_plan(input, rail, *base_fees_wei, state, ctx.m_tier_bps)
        .map(|plan| ExitOptimizationOutcome::Fire(Box::new(plan)))
}

#[inline]
fn classify_suppress_u128(
    ctx: &FastCtxU128,
    c_bribe: u128,
    p_incl_bps: u16,
) -> Option<SuppressReason> {
    if ctx.delta_loss == 0 {
        return Some(SuppressReason::ZeroAvoidableLoss);
    }
    let c_total = ctx.c_fixed.checked_add(c_bribe)?;
    let p_prod = ctx.p_material.wrapping_mul(u128::from(p_incl_bps));
    let passes_i1 = c_total
        .checked_mul(ctx.m_scaled)
        .is_some_and(|rhs| ctx.delta_loss.wrapping_mul(p_prod) > rhs);
    if !passes_i1 {
        return Some(SuppressReason::EconomicMarginBelowHurdle);
    }
    if c_total > ctx.c_max_i2 {
        return Some(SuppressReason::CostExceedsHardCeiling);
    }
    Some(SuppressReason::BribeExceedsOptimalCeiling)
}

fn verify_max_tip_overflow_free(
    input: &ExitOptimizationInput<'_>,
    max_tip: u128,
    c_fixed_u256: U256,
) -> bool {
    if max_tip == 0 {
        return true;
    }
    let tip_wei = U256::from(input.exit_gas_limit).saturating_mul(U256::from(max_tip));
    if let Some(prod) = tip_wei.checked_mul(input.native_price.native_price_base_num)
        && c_fixed_u256.checked_add(prod).is_some()
    {
        return true;
    }
    let Ok(max_bribe_limbs) = wei_to_base_or_zero(
        tip_wei,
        input.native_price.native_price_base_num.into_limbs(),
        input.native_price.native_price_base_den.into_limbs(),
    ) else {
        return false;
    };
    c_fixed_u256
        .checked_add(U256::from_limbs(max_bribe_limbs))
        .is_some()
}

fn resolve_fcfs_u128(
    input: &ExitOptimizationInput<'_>,
    rail: InclusionRail,
    base_fees_wei: &ChainFeeBreakdownWei,
    ctx: &FastCtxU128,
) -> Option<Result<ExitOptimizationOutcome, SentinelError>> {
    let (best_p, best_idx) = match scan_fcfs_max_p(input.bid_tiers) {
        Ok(v) => v,
        Err(err) => return Some(Err(err)),
    };
    let p_prod = ctx.p_material.wrapping_mul(u128::from(best_p));
    let passes_i1 = ctx.delta_loss > 0
        && ctx
            .c_fixed
            .checked_mul(ctx.m_scaled)
            .is_some_and(|rhs| ctx.delta_loss.wrapping_mul(p_prod) > rhs);
    if passes_i1 && ctx.c_fixed <= ctx.c_max_i2 {
        let best = BestFireU128 {
            tier_index: best_idx,
            c_total_base: ctx.c_fixed,
            c_bribe_base: 0,
            used_catastrophic_override: ctx.c_fixed > ctx.c_max_i2_std,
            p_incl_bps: best_p,
            recommended_tip_per_gas: 0,
            priority_tip_wei: 0,
        };
        return Some(materialize_fire_u128(input, rail, base_fees_wei, ctx, best));
    }
    let first_p = input.bid_tiers.first()?.p_incl_bps;
    let reason = classify_suppress_u128(ctx, 0, first_p)?;
    Some(Ok(ExitOptimizationOutcome::SuppressAlertOnly {
        delta_loss_base: U256::from(ctx.delta_loss),
        min_candidate_cost_base: U256::from(ctx.c_fixed),
        reason,
    }))
}

#[inline(never)]
#[expect(
    clippy::too_many_arguments,
    reason = "out-of-line zero-division (I1) check keeps the hot tier-scan loop in scalar registers"
)]
fn passes_i1_zero_div_u128(
    tip: u128,
    p: u16,
    i1_base: u128,
    c_fixed_m: u128,
    m_scaled: u128,
    g: u128,
    gm: u128,
    d_red: u128,
) -> bool {
    if tip == 0 {
        return true;
    }
    let rem = i1_base
        .wrapping_mul(u128::from(p))
        .wrapping_sub(c_fixed_m)
        .wrapping_sub(1);
    let lhs = tip.wrapping_mul(gm);
    if lhs > rem.wrapping_mul(d_red) {
        return false;
    }
    let m_minus_1 = m_scaled.wrapping_sub(1);
    if rem >= m_minus_1 && lhs <= rem.wrapping_sub(m_minus_1).wrapping_mul(d_red) {
        return true;
    }
    let k = rem.checked_div(m_scaled).unwrap_or(0);
    tip.wrapping_mul(g) <= k.wrapping_mul(d_red)
}

#[inline]
fn resolve_suppress_u128(
    input: &ExitOptimizationInput<'_>,
    ctx: &FastCtxU128,
    g: u128,
    min_all_tip: u128,
    min_all_idx: usize,
) -> Option<Result<ExitOptimizationOutcome, SentinelError>> {
    let min_bribe = ceil_mul_u128_fast(min_all_tip, g, ctx.d_red)?;
    let min_total = ctx.c_fixed.checked_add(min_bribe)?;
    let bucket_max_tip = if min_all_idx == 0 || ctx.d_red == 1 {
        min_all_tip
    } else {
        floor_mul_div_u128_sat(min_bribe, ctx.d_red, g)
    };
    let first_idx =
        resolve_suppress_first_idx(input.bid_tiers, min_all_tip, min_all_idx, bucket_max_tip);
    let p_first = input.bid_tiers.get(first_idx)?.p_incl_bps;
    let reason = classify_suppress_u128(ctx, min_bribe, p_first)?;
    Some(Ok(ExitOptimizationOutcome::SuppressAlertOnly {
        delta_loss_base: U256::from(ctx.delta_loss),
        min_candidate_cost_base: U256::from(min_total),
        reason,
    }))
}

struct FrontierScanResult {
    max_tip: u128,
    min_all_tip: u128,
    min_all_idx: usize,
    best_fire: Option<(u128, u16, usize)>,
}

/// Shared scalar-register tip-frontier scanner parameterized over a cold zero-division `(I1)`
/// predicate so the hot per-tier loop spills zero wide registers onto the stack.
#[inline]
fn scan_tip_frontier<F: Fn(u128, u16) -> bool>(
    tiers: &[BidTierSpec],
    max_tip_global: u128,
    min_p_incl: u16,
    passes_i1: F,
) -> Result<FrontierScanResult, SentinelError> {
    let mut max_tip = 0_u128;
    let mut min_all_tip = u128::MAX;
    let mut min_all_idx = 0_usize;
    let mut best_fire: Option<(u128, u16, usize)> = None;
    let mut tip_cap = max_tip_global;
    let mut has_fire = false;

    macro_rules! step_tier {
        ($idx:expr, $tier:expr) => {{
            let p = $tier.p_incl_bps;
            if u32::from(p) > BPS_DENOMINATOR {
                return Err(first_invalid_p_incl_error(tiers));
            }
            let tip = $tier.priority_fee_per_gas_wei;
            if tip > max_tip {
                max_tip = tip;
            }
            if !has_fire && (tip < min_all_tip || (tip == min_all_tip && $idx < min_all_idx)) {
                min_all_tip = tip;
                min_all_idx = $idx;
            }
            if tip <= tip_cap && p >= min_p_incl {
                let dominated_equal = matches!(
                    best_fire,
                    Some((bt, bp, bidx)) if tip == bt && (p < bp || (p == bp && $idx >= bidx))
                );
                if !dominated_equal && passes_i1(tip, p) {
                    best_fire = Some((tip, p, $idx));
                    tip_cap = tip;
                    has_fire = true;
                }
            }
        }};
    }

    if should_scan_reverse(tiers) {
        for (idx, tier) in tiers.iter().enumerate().rev() {
            step_tier!(idx, tier);
        }
    } else {
        for (idx, tier) in tiers.iter().enumerate() {
            step_tier!(idx, tier);
        }
    }

    Ok(FrontierScanResult {
        max_tip,
        min_all_tip,
        min_all_idx,
        best_fire,
    })
}

#[inline(never)]
fn run_tiers_frontier_u128(
    input: &ExitOptimizationInput<'_>,
    rail: InclusionRail,
    base_fees_wei: &ChainFeeBreakdownWei,
    reentry_total_wei: U256,
    p_red: u128,
    d_red: u128,
) -> Option<Result<ExitOptimizationOutcome, SentinelError>> {
    let ctx = build_fast_ctx_u128(input, base_fees_wei, reentry_total_wei, p_red, d_red)?;
    if !ctx.tips_supported {
        return resolve_fcfs_u128(input, rail, base_fees_wei, &ctx);
    }

    let exit_gas_u128 = u128::from(input.exit_gas_limit);
    let g = exit_gas_u128.checked_mul(p_red)?;
    let gm = g.checked_mul(ctx.m_scaled)?;
    let i1_base = ctx.delta_loss.checked_mul(ctx.p_material)?;
    let max_i1_lhs = i1_base.checked_mul(BPS_DENOM_U128)?;
    let c_fixed_m = ctx.c_fixed.checked_mul(ctx.m_scaled)?;

    if i1_base == 0 || max_i1_lhs <= c_fixed_m || ctx.c_fixed > ctx.c_max_i2 {
        let (max_tip, min_all_tip, min_all_idx) = match scan_min_max_tip_only(input.bid_tiers) {
            Ok(v) => v,
            Err(err) => return Some(Err(err)),
        };
        if max_tip.checked_mul(g).is_none()
            && !verify_max_tip_overflow_free(input, max_tip, U256::from(ctx.c_fixed))
        {
            return None;
        }
        return resolve_suppress_u128(input, &ctx, g, min_all_tip, min_all_idx);
    }

    let min_p_incl = u16::try_from(c_fixed_m.checked_div(i1_base)?.saturating_add(1)).ok()?;
    let max_total_i1 = max_i1_lhs.wrapping_sub(1).checked_div(ctx.m_scaled)?;
    let max_bribe_global = ctx
        .policy_ceiling
        .min(ctx.c_max_i2.saturating_sub(ctx.c_fixed))
        .min(max_total_i1.saturating_sub(ctx.c_fixed));
    let max_tip_global = floor_mul_div_u128_sat(max_bribe_global, d_red, g);
    let _ = max_tip_global.checked_mul(gm)?;

    let scan = match scan_tip_frontier(input.bid_tiers, max_tip_global, min_p_incl, |tip, p| {
        passes_i1_zero_div_u128(tip, p, i1_base, c_fixed_m, ctx.m_scaled, g, gm, d_red)
    }) {
        Ok(s) => s,
        Err(err) => return Some(Err(err)),
    };

    if scan.max_tip.checked_mul(g).is_none()
        && !verify_max_tip_overflow_free(input, scan.max_tip, U256::from(ctx.c_fixed))
    {
        return None;
    }

    let Some((min_fire_tip, best_p, best_idx)) = scan.best_fire else {
        return resolve_suppress_u128(input, &ctx, g, scan.min_all_tip, scan.min_all_idx);
    };

    let c_bribe_base = ceil_div_den_u128(min_fire_tip.wrapping_mul(g), d_red);
    let bucket_max_tip = if d_red == 1 {
        min_fire_tip
    } else {
        floor_mul_div_u128_sat(c_bribe_base, d_red, g)
    };
    let (best_tip, best_p, best_idx) = resolve_fire_tie_bucket(
        input.bid_tiers,
        min_fire_tip,
        bucket_max_tip,
        best_p,
        best_idx,
    );

    let c_total_base = ctx.c_fixed.checked_add(c_bribe_base)?;
    let priority_tip_wei = exit_gas_u128.checked_mul(best_tip)?;
    let best = BestFireU128 {
        tier_index: best_idx,
        c_total_base,
        c_bribe_base,
        used_catastrophic_override: c_total_base > ctx.c_max_i2_std,
        p_incl_bps: best_p,
        recommended_tip_per_gas: best_tip,
        priority_tip_wei,
    };
    Some(materialize_fire_u128(
        input,
        rail,
        base_fees_wei,
        &ctx,
        best,
    ))
}

#[inline(never)]
#[expect(
    clippy::too_many_arguments,
    reason = "out-of-line U256 zero-division (I1) check avoids spilling U256 operands inside the hot scan loop"
)]
fn passes_i1_zero_div_u256(
    tip: u128,
    p: u16,
    i1_base: U256,
    c_fixed_m: U256,
    m_scaled: U256,
    g: U256,
    gm: U256,
    d_red: U256,
) -> bool {
    if tip == 0 {
        return true;
    }
    let rem = i1_base
        .wrapping_mul(U256::from(p))
        .wrapping_sub(c_fixed_m)
        .wrapping_sub(U256::from(1u64));
    let lhs = U256::from(tip).wrapping_mul(gm);
    if lhs > rem.wrapping_mul(d_red) {
        return false;
    }
    let m_minus_1 = m_scaled.wrapping_sub(U256::from(1u64));
    if rem >= m_minus_1 && lhs <= rem.wrapping_sub(m_minus_1).wrapping_mul(d_red) {
        return true;
    }
    let k = rem.checked_div(m_scaled).unwrap_or(U256::ZERO);
    U256::from(tip).wrapping_mul(g) <= k.wrapping_mul(d_red)
}

fn evaluate_single_tier_kernel(
    input: &ExitOptimizationInput<'_>,
    base_inputs: &ProtectionCostInputs,
    rail: InclusionRail,
    base_fees_wei: ChainFeeBreakdownWei,
    tier_index: usize,
    eff_tip: u128,
    p_incl_bps: u16,
) -> Result<ExitOptimizationOutcome, SentinelError> {
    let priority_tip_wei = U256::from(input.exit_gas_limit).saturating_mul(U256::from(eff_tip));
    let c_bribe_base = wei_to_base_or_zero(
        priority_tip_wei,
        input.native_price.native_price_base_num.into_limbs(),
        input.native_price.native_price_base_den.into_limbs(),
    )?;
    let mut eval_inputs = *base_inputs;
    eval_inputs.c_bribe_base = c_bribe_base;
    eval_inputs.p_incl_bps = p_incl_bps;
    match evaluate_protection_trigger(&eval_inputs)? {
        ProtectionDecision::Fire {
            c_total_base,
            c_bribe_max_base,
            used_catastrophic_override,
            ..
        } => {
            let best = BestFireState {
                selected: SelectedBidTier {
                    tier_index,
                    c_total_base,
                    c_bribe_base,
                    c_bribe_max_base,
                    used_catastrophic_override,
                },
                p_incl_bps,
                recommended_tip_per_gas: eff_tip,
                priority_tip_wei,
                bribe_times_den: None,
            };
            materialize_selected_plan(input, rail, base_fees_wei, best, base_inputs.m_tier_bps)
                .map(|plan| ExitOptimizationOutcome::Fire(Box::new(plan)))
        }
        ProtectionDecision::SuppressAlertOnly {
            delta_loss_base,
            c_total_base,
            reason,
        } => Ok(ExitOptimizationOutcome::SuppressAlertOnly {
            delta_loss_base: U256::from_limbs(delta_loss_base),
            min_candidate_cost_base: U256::from_limbs(c_total_base),
            reason,
        }),
    }
}

#[inline]
fn bucket_max_tip_u256(
    input: &ExitOptimizationInput<'_>,
    min_tip: u128,
    g: U256,
    d_red: U256,
) -> Option<u128> {
    if g >= d_red {
        return Some(min_tip);
    }
    let min_tip_wei = U256::from(input.exit_gas_limit).saturating_mul(U256::from(min_tip));
    let min_bribe = U256::from_limbs(
        wei_to_base_or_zero(
            min_tip_wei,
            input.native_price.native_price_base_num.into_limbs(),
            input.native_price.native_price_base_den.into_limbs(),
        )
        .ok()?,
    );
    Some(floor_mul_div_u256_sat_u128(min_bribe, d_red, g))
}

#[inline]
fn resolve_fcfs_u256(
    input: &ExitOptimizationInput<'_>,
    base_inputs: &ProtectionCostInputs,
    rail: InclusionRail,
    base_fees_wei: ChainFeeBreakdownWei,
) -> Option<Result<ExitOptimizationOutcome, SentinelError>> {
    let (best_p, best_idx) = match scan_fcfs_max_p(input.bid_tiers) {
        Ok(v) => v,
        Err(err) => return Some(Err(err)),
    };
    let outcome =
        evaluate_single_tier_kernel(input, base_inputs, rail, base_fees_wei, best_idx, 0, best_p);
    if matches!(
        outcome,
        Ok(ExitOptimizationOutcome::SuppressAlertOnly { .. })
    ) && best_idx != 0
    {
        let first_p = input.bid_tiers.first()?.p_incl_bps;
        return Some(evaluate_single_tier_kernel(
            input,
            base_inputs,
            rail,
            base_fees_wei,
            0,
            0,
            first_p,
        ));
    }
    Some(outcome)
}

#[inline]
fn compute_c_max_i2_u256(
    base_inputs: &ProtectionCostInputs,
    v_pre: U256,
    delta_loss: U256,
) -> Option<U256> {
    let c_max_i2_std =
        if let Some(prod) = v_pre.checked_mul(U256::from(base_inputs.max_exit_cost_bps)) {
            if let Ok(p128) = u128::try_from(prod) {
                U256::from(div_10_000_u128::<false>(p128))
            } else {
                prod.checked_div(U256::from(BPS_DENOMINATOR))?
            }
        } else {
            U256::from_limbs(
                checked_mul_div_u256(
                    base_inputs.v_pre_base,
                    U256::from(base_inputs.max_exit_cost_bps).into_limbs(),
                    U256::from(BPS_DENOMINATOR).into_limbs(),
                    Rounding::Down,
                )
                .ok()?,
            )
        };
    let cat_active = base_inputs.allow_catastrophic_override
        && v_pre.checked_mul(U256::from(base_inputs.catastrophic_loss_bps))?
            <= delta_loss.checked_mul(U256::from(BPS_DENOMINATOR))?;
    Some(if cat_active {
        c_max_i2_std.max(delta_loss.saturating_sub(U256::from(1u64)))
    } else {
        c_max_i2_std
    })
}

#[inline]
fn resolve_suppress_u256(
    input: &ExitOptimizationInput<'_>,
    base_inputs: &ProtectionCostInputs,
    rail: InclusionRail,
    base_fees_wei: ChainFeeBreakdownWei,
    min_all: (u128, usize),
    ratio: (U256, U256),
) -> Option<Result<ExitOptimizationOutcome, SentinelError>> {
    let (min_all_tip, min_all_idx) = min_all;
    let (g, d_red) = ratio;
    let bucket_max_tip = if min_all_idx == 0 {
        min_all_tip
    } else {
        bucket_max_tip_u256(input, min_all_tip, g, d_red)?
    };
    let first_idx =
        resolve_suppress_first_idx(input.bid_tiers, min_all_tip, min_all_idx, bucket_max_tip);
    let tier = input.bid_tiers.get(first_idx)?;
    Some(evaluate_single_tier_kernel(
        input,
        base_inputs,
        rail,
        base_fees_wei,
        first_idx,
        tier.priority_fee_per_gas_wei,
        tier.p_incl_bps,
    ))
}

#[inline(never)]
fn run_tiers_frontier_u256(
    input: &ExitOptimizationInput<'_>,
    base_inputs: &ProtectionCostInputs,
    rail: InclusionRail,
    base_fees_wei: ChainFeeBreakdownWei,
    p_red: U256,
    d_red: U256,
) -> Option<Result<ExitOptimizationOutcome, SentinelError>> {
    if u32::from(base_inputs.p_material_bps) > BPS_DENOMINATOR
        || u32::from(base_inputs.max_exit_cost_bps) > BPS_DENOMINATOR
        || u32::from(base_inputs.catastrophic_loss_bps) > BPS_DENOMINATOR
        || base_inputs.m_tier_bps < BPS_DENOMINATOR
    {
        return None;
    }

    let c_fixed = U256::from_limbs(base_inputs.c_slippage_base)
        .checked_add(U256::from_limbs(base_inputs.c_exec_gas_base))?
        .checked_add(U256::from_limbs(base_inputs.c_l1_da_base))?
        .checked_add(U256::from_limbs(base_inputs.c_operator_base))?
        .checked_add(U256::from_limbs(base_inputs.c_reentry_buf_base))?;

    if !input.fee_env.supports_priority_tips() {
        return resolve_fcfs_u256(input, base_inputs, rail, base_fees_wei);
    }

    let v_pre = U256::from_limbs(base_inputs.v_pre_base);
    let v_post = U256::from_limbs(base_inputs.v_post_unprotected_base);
    let delta_loss = v_pre.saturating_sub(v_post);
    let policy_ceiling = U256::from_limbs(base_inputs.policy_fee_ceiling_base);
    let m_scaled = U256::from(u128::from(base_inputs.m_tier_bps).wrapping_mul(BPS_DENOM_U128));
    let c_max_i2 = compute_c_max_i2_u256(base_inputs, v_pre, delta_loss)?;

    let g = U256::from(input.exit_gas_limit).checked_mul(p_red)?;
    let gm = g.checked_mul(m_scaled)?;
    let i1_base = delta_loss.checked_mul(U256::from(base_inputs.p_material_bps))?;
    let max_i1_lhs = i1_base.checked_mul(U256::from(BPS_DENOMINATOR))?;
    let c_fixed_m = c_fixed.checked_mul(m_scaled)?;

    if i1_base.is_zero() || max_i1_lhs <= c_fixed_m || c_fixed > c_max_i2 {
        let (max_tip, min_all_tip, min_all_idx) = match scan_min_max_tip_only(input.bid_tiers) {
            Ok(v) => v,
            Err(err) => return Some(Err(err)),
        };
        if !verify_max_tip_overflow_free(input, max_tip, c_fixed) {
            return None;
        }
        return resolve_suppress_u256(
            input,
            base_inputs,
            rail,
            base_fees_wei,
            (min_all_tip, min_all_idx),
            (g, d_red),
        );
    }

    let min_p_incl = u16::try_from(
        c_fixed_m
            .checked_div(i1_base)?
            .saturating_add(U256::from(1u64)),
    )
    .ok()?;
    let max_total_i1 = max_i1_lhs
        .wrapping_sub(U256::from(1u64))
        .checked_div(m_scaled)?;
    let max_bribe_global = policy_ceiling
        .min(c_max_i2.saturating_sub(c_fixed))
        .min(max_total_i1.saturating_sub(c_fixed));
    let max_tip_global = floor_mul_div_u256_sat_u128(max_bribe_global, d_red, g);

    let _ = max_i1_lhs.checked_mul(d_red)?;
    let _ = U256::from(max_tip_global).checked_mul(gm)?;

    let scan = match scan_tip_frontier(input.bid_tiers, max_tip_global, min_p_incl, |tip, p| {
        passes_i1_zero_div_u256(tip, p, i1_base, c_fixed_m, m_scaled, g, gm, d_red)
    }) {
        Ok(s) => s,
        Err(err) => return Some(Err(err)),
    };

    if !verify_max_tip_overflow_free(input, scan.max_tip, c_fixed) {
        return None;
    }

    let Some((min_fire_tip, best_p, best_idx)) = scan.best_fire else {
        return resolve_suppress_u256(
            input,
            base_inputs,
            rail,
            base_fees_wei,
            (scan.min_all_tip, scan.min_all_idx),
            (g, d_red),
        );
    };

    let bucket_max_tip = bucket_max_tip_u256(input, min_fire_tip, g, d_red)?;
    let (best_tip, best_p, best_idx) = resolve_fire_tie_bucket(
        input.bid_tiers,
        min_fire_tip,
        bucket_max_tip,
        best_p,
        best_idx,
    );

    Some(evaluate_single_tier_kernel(
        input,
        base_inputs,
        rail,
        base_fees_wei,
        best_idx,
        best_tip,
        best_p,
    ))
}

fn validate_optimization_input(input: &ExitOptimizationInput<'_>) -> Result<(), SentinelError> {
    if input.exit_gas_limit == 0 {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(
            "exit_gas_limit must be > 0".to_owned(),
        ));
    }
    if input.bid_tiers.is_empty() {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(
            "at least one candidate bid tier is required".to_owned(),
        ));
    }
    if input.native_price.native_price_base_num.is_zero() {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(
            "native_price_base_num must be non-zero".to_owned(),
        ));
    }
    if input.native_price.native_price_base_den.is_zero() {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(
            "native_price_base_den must be non-zero".to_owned(),
        ));
    }
    Ok(())
}

#[inline]
fn wei_to_base_or_zero(
    wei: U256,
    price_num: [u64; 4],
    price_den: [u64; 4],
) -> Result<[u64; 4], SentinelError> {
    if wei.is_zero() {
        return Ok([0_u64; 4]);
    }
    Ok(wei_to_base_units_ceil(
        wei.into_limbs(),
        price_num,
        price_den,
    )?)
}

fn build_base_cost_inputs_from_fees(
    input: &ExitOptimizationInput<'_>,
    base_fees_wei: &ChainFeeBreakdownWei,
    reentry_total_wei: U256,
) -> Result<ProtectionCostInputs, SentinelError> {
    let price_num = input.native_price.native_price_base_num.into_limbs();
    let price_den = input.native_price.native_price_base_den.into_limbs();

    let c_exec_gas_base = wei_to_base_or_zero(base_fees_wei.exec_gas_wei, price_num, price_den)?;
    let c_l1_da_base = wei_to_base_or_zero(base_fees_wei.l1_da_wei, price_num, price_den)?;
    let c_operator_base =
        wei_to_base_or_zero(base_fees_wei.operator_fee_wei, price_num, price_den)?;
    let reentry_gas_base = wei_to_base_or_zero(reentry_total_wei, price_num, price_den)?;
    let c_reentry_buf_base = reentry_buffer_ceil(
        input.v_pre_base.into_limbs(),
        input.policy.economics.reentry_slippage_bps,
        reentry_gas_base,
        input.forgone_yield_base.into_limbs(),
    )?;

    let (allow_catastrophic_override, catastrophic_loss_bps) =
        match input.policy.economics.catastrophic_override {
            CatastrophicOverride::Disabled => (false, 0),
            CatastrophicOverride::Enabled { min_loss_bps } => (true, min_loss_bps),
        };
    let m_tier_bps = input
        .policy
        .economics
        .safety_mult_bps(input.confirmation_tier);

    Ok(ProtectionCostInputs {
        v_pre_base: input.v_pre_base.into_limbs(),
        v_post_unprotected_base: input.v_post_unprotected_base.into_limbs(),
        c_slippage_base: input.c_slippage_base.into_limbs(),
        c_exec_gas_base,
        c_l1_da_base,
        c_operator_base,
        c_bribe_base: [0; 4],
        c_reentry_buf_base,
        p_material_bps: input.p_material_bps,
        p_incl_bps: 0,
        m_tier_bps,
        max_exit_cost_bps: input.policy.economics.max_exit_cost_bps,
        allow_catastrophic_override,
        catastrophic_loss_bps,
        policy_fee_ceiling_base: input.policy.economics.policy_fee_ceiling_base.into_limbs(),
    })
}

#[derive(Clone, Copy)]
struct BestFireState {
    selected: SelectedBidTier,
    p_incl_bps: u16,
    recommended_tip_per_gas: u128,
    priority_tip_wei: U256,
    bribe_times_den: Option<U256>,
}

fn materialize_selected_plan(
    input: &ExitOptimizationInput<'_>,
    rail: InclusionRail,
    base_fees_wei: ChainFeeBreakdownWei,
    best: BestFireState,
    m_tier_bps: u32,
) -> Result<InclusionPlan, SentinelError> {
    let selected = best.selected;
    let Some(&tier_spec) = input.bid_tiers.get(selected.tier_index) else {
        return Err(SentinelError::ProtectPolicyInvalidThresholdBps(
            "selected bid tier index out of bounds".to_owned(),
        ));
    };
    let recommended_tip = best.recommended_tip_per_gas;
    let fees_wei = ChainFeeBreakdownWei {
        exec_gas_wei: base_fees_wei.exec_gas_wei,
        l1_da_wei: base_fees_wei.l1_da_wei,
        operator_fee_wei: base_fees_wei.operator_fee_wei,
        priority_tip_wei: best.priority_tip_wei,
        total_wei: base_fees_wei
            .total_wei
            .saturating_add(best.priority_tip_wei),
    };

    let max_priority_fee_per_gas_wei = if !input.fee_env.supports_priority_tips() {
        0
    } else if input.native_price.native_price_base_num.is_zero() {
        recommended_tip
    } else if let (Ok(bribe_max_u128), Ok(price_num_u128), Ok(price_den_u128)) = (
        u128::try_from(U256::from_limbs(selected.c_bribe_max_base)),
        u128::try_from(input.native_price.native_price_base_num),
        u128::try_from(input.native_price.native_price_base_den),
    ) && let (Some(prod), Some(combined_den)) = (
        bribe_max_u128.checked_mul(price_den_u128),
        price_num_u128.checked_mul(u128::from(input.exit_gas_limit)),
    ) {
        // Exact integer identity: `floor(floor(A / B) / C) == floor(A / (B * C))` for B, C > 0.
        prod.checked_div(combined_den).unwrap_or(0)
    } else {
        let max_bribe_wei_limbs = base_units_to_wei_floor(
            selected.c_bribe_max_base,
            input.native_price.native_price_base_num.into_limbs(),
            input.native_price.native_price_base_den.into_limbs(),
        )?;
        let max_bribe_wei = U256::from_limbs(max_bribe_wei_limbs);
        let per_gas_u256 = max_bribe_wei
            .checked_div(U256::from(input.exit_gas_limit))
            .unwrap_or(U256::ZERO);
        u128::try_from(per_gas_u256).unwrap_or(u128::MAX)
    };

    Ok(InclusionPlan {
        rail,
        selected_tier_index: selected.tier_index,
        selected_tier_label: tier_spec.label,
        recommended_priority_fee_per_gas_wei: recommended_tip,
        max_priority_fee_per_gas_wei,
        fees_wei,
        delta_loss_base: input
            .v_pre_base
            .saturating_sub(input.v_post_unprotected_base),
        c_total_base: U256::from_limbs(selected.c_total_base),
        c_bribe_base: U256::from_limbs(selected.c_bribe_base),
        c_bribe_max_base: U256::from_limbs(selected.c_bribe_max_base),
        p_material_bps: input.p_material_bps,
        p_incl_bps: tier_spec.p_incl_bps,
        m_tier_bps,
        used_catastrophic_override: selected.used_catastrophic_override,
    })
}

#[inline]
fn is_dominated_before_div(
    best_fire: Option<BestFireState>,
    priority_tip_wei: U256,
    p_incl_bps: u16,
    price_num: U256,
    price_den: U256,
) -> bool {
    let Some(prev) = best_fire else {
        return false;
    };
    let (Some(lhs), Some(rhs)) = (
        priority_tip_wei.checked_mul(price_num),
        prev.bribe_times_den,
    ) else {
        return false;
    };
    if lhs > rhs {
        return true;
    }
    if p_incl_bps <= prev.p_incl_bps {
        let prev_bribe = U256::from_limbs(prev.selected.c_bribe_base);
        return prev_bribe.is_zero() || lhs > rhs.saturating_sub(price_den);
    }
    false
}

#[inline]
fn is_dominated_after_div(
    best_fire: Option<BestFireState>,
    cand_bribe: U256,
    p_incl_bps: u16,
) -> bool {
    best_fire.is_some_and(|prev| {
        let prev_bribe = U256::from_limbs(prev.selected.c_bribe_base);
        cand_bribe > prev_bribe || (cand_bribe == prev_bribe && p_incl_bps <= prev.p_incl_bps)
    })
}

fn suppress_outcome_or_default(
    input: &ExitOptimizationInput<'_>,
    best_suppress: Option<(U256, U256, SuppressReason)>,
) -> ExitOptimizationOutcome {
    let (delta_loss_base, min_candidate_cost_base, reason) = best_suppress.unwrap_or_else(|| {
        (
            input
                .v_pre_base
                .saturating_sub(input.v_post_unprotected_base),
            U256::ZERO,
            SuppressReason::EconomicMarginBelowHurdle,
        )
    });
    ExitOptimizationOutcome::SuppressAlertOnly {
        delta_loss_base,
        min_candidate_cost_base,
        reason,
    }
}

fn evaluate_bid_tiers_streaming(
    input: &ExitOptimizationInput<'_>,
    base_inputs: &ProtectionCostInputs,
    rail: InclusionRail,
    base_fees_wei: ChainFeeBreakdownWei,
) -> Result<ExitOptimizationOutcome, SentinelError> {
    let price_num_u256 = input.native_price.native_price_base_num;
    let price_den_u256 = input.native_price.native_price_base_den;
    let price_num = price_num_u256.into_limbs();
    let price_den = price_den_u256.into_limbs();
    let tips_supported = input.fee_env.supports_priority_tips();
    let exit_gas_u256 = U256::from(input.exit_gas_limit);

    let mut best_fire: Option<BestFireState> = None;
    let mut best_suppress: Option<(U256, U256, SuppressReason)> = None;

    for (tier_index, tier) in input.bid_tiers.iter().enumerate() {
        if u32::from(tier.p_incl_bps) > BPS_DENOMINATOR {
            return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                "bid tier p_incl_bps {} exceeds {BPS_DENOMINATOR}",
                tier.p_incl_bps
            )));
        }

        let effective_tip_per_gas = if tips_supported {
            tier.priority_fee_per_gas_wei
        } else {
            0
        };
        let priority_tip_wei = exit_gas_u256.saturating_mul(U256::from(effective_tip_per_gas));

        // Exact iff zero-division dominance pruning (only when both products fit in U256,
        // preserving exact overflow error behavior when `tip_wei * price_num` exceeds U256::MAX).
        if is_dominated_before_div(
            best_fire,
            priority_tip_wei,
            tier.p_incl_bps,
            price_num_u256,
            price_den_u256,
        ) {
            continue;
        }

        let c_bribe_base = wei_to_base_or_zero(priority_tip_wei, price_num, price_den)?;
        let cand_bribe = U256::from_limbs(c_bribe_base);
        if is_dominated_after_div(best_fire, cand_bribe, tier.p_incl_bps) {
            continue;
        }

        let mut eval_inputs = *base_inputs;
        eval_inputs.c_bribe_base = c_bribe_base;
        eval_inputs.p_incl_bps = tier.p_incl_bps;

        match evaluate_protection_trigger(&eval_inputs)? {
            ProtectionDecision::Fire {
                c_total_base,
                c_bribe_max_base,
                used_catastrophic_override,
                ..
            } => {
                let c_new = U256::from_limbs(c_total_base);
                let replace = best_fire.is_none_or(|prev| {
                    let c_prev = U256::from_limbs(prev.selected.c_total_base);
                    c_new < c_prev || (c_new == c_prev && tier.p_incl_bps > prev.p_incl_bps)
                });
                if replace {
                    best_fire = Some(BestFireState {
                        selected: SelectedBidTier {
                            tier_index,
                            c_total_base,
                            c_bribe_base,
                            c_bribe_max_base,
                            used_catastrophic_override,
                        },
                        p_incl_bps: tier.p_incl_bps,
                        recommended_tip_per_gas: effective_tip_per_gas,
                        priority_tip_wei,
                        bribe_times_den: cand_bribe.checked_mul(price_den_u256),
                    });
                }
            }
            ProtectionDecision::SuppressAlertOnly {
                delta_loss_base,
                c_total_base,
                reason,
            } => {
                if best_fire.is_none() {
                    let cost = U256::from_limbs(c_total_base);
                    if best_suppress.is_none_or(|(_, prev_cost, _)| cost < prev_cost) {
                        best_suppress = Some((U256::from_limbs(delta_loss_base), cost, reason));
                    }
                }
            }
        }
    }

    if let Some(best) = best_fire {
        let plan =
            materialize_selected_plan(input, rail, base_fees_wei, best, base_inputs.m_tier_bps)?;
        return Ok(ExitOptimizationOutcome::Fire(Box::new(plan)));
    }
    Ok(suppress_outcome_or_default(input, best_suppress))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ProtectPolicySpec, parse_protect_policies_hcl};

    fn base_policy() -> ProtectPolicySpec {
        let hcl = r#"
policy "protect" "test_shield" {
  version = "1.0.0"
  risk_mandate = risk_mandate.guard
  scope {
    positions = [position.lp_main]
    base_currency = asset.usdc
    exit_sink_asset = asset.usdc
    exit_recipient = "holder"
  }
  triggers {
    pool_reserve_drain {
      max_reserve_drain_bps = bps(1500)
    }
  }
  economics {
    max_exit_cost_bps = bps(200)
    reentry_slippage_bps = bps(35)
    forgone_yield_horizon_secs = 86400
    tier0_safety_mult_bps = 30000
    tier1_safety_mult_bps = 15000
    tier2_safety_mult_bps = 11500
    allow_catastrophic_override = true
    catastrophic_loss_bps = bps(2500)
  }
}
"#;
        parse_protect_policies_hcl(hcl)
            .expect("valid policy")
            .into_iter()
            .next()
            .expect("one policy")
    }

    #[test]
    fn base_post_denim_200ms_pga_fires_and_selects_optimal_tier() {
        // Mirrors SPEC-14 §3.3 Worked Example 1: $500k position, $18k avoidable loss, Base 200ms.
        let policy = base_policy();
        let env = ChainFeeEnvironment::BasePostDenim {
            l2_base_fee_wei: 10_000_000, // 0.01 gwei
            da_model: RollupDaModel::OpStack {
                l1_base_fee_wei: 15_000_000_000,
                blob_base_fee_wei: 1_000_000_000,
                base_fee_scalar: 1_368,
                blob_fee_scalar: 810_949,
                is_fjord: true,
                operator_fee_scalar: 200,
                operator_fee_constant: 500_000,
            },
            l1_block_info: None,
            upgrade: BaseUpgradeId::Denim,
            block_timestamp: 1_793_901_700,
        };
        let tiers = [
            BidTierSpec {
                label: "p50",
                priority_fee_per_gas_wei: 50_000_000,
                p_incl_bps: 8_500,
            },
            BidTierSpec {
                label: "p90",
                priority_fee_per_gas_wei: 2_000_000_000,
                p_incl_bps: 9_800,
            },
        ];
        // $3,000 USDC(6) per 1 ETH
        let quote = NativePriceQuote::per_eth(U256::from(3_000_000_000u64));
        let tx_rlp = [0xab_u8; 420];
        let input = ExitOptimizationInput {
            policy: &policy,
            confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
            fee_env: &env,
            native_price: quote,
            v_pre_base: U256::from(500_000_000_000u64), // $500,000 USDC(6)
            v_post_unprotected_base: U256::from(482_000_000_000u64), // $18,000 loss
            c_slippage_base: U256::from(2_100_000_000u64), // $2,100
            forgone_yield_base: U256::from(150_000_000u64), // $150
            exit_gas_limit: 450_000,
            reentry_gas_limit: 350_000,
            exit_tx_rlp: &tx_rlp,
            p_material_bps: 10_000,
            l1_bundle_mode: None,
            bid_tiers: &tiers,
        };

        let decision = optimize_protection_exit(&input).expect("optimizer must succeed");
        let plan = match decision {
            ExitOptimizationOutcome::Fire(plan) => Some(plan),
            ExitOptimizationOutcome::SuppressAlertOnly { .. } => None,
        }
        .expect("expected Fire on Base $18k avoidable loss");
        assert_eq!(plan.rail, InclusionRail::BaseDenim200msPga);
        assert_eq!(plan.selected_tier_label, "p50");
        assert!(plan.fees_wei.l1_da_wei > U256::ZERO);
        assert!(plan.fees_wei.operator_fee_wei > U256::ZERO);
        assert!(plan.c_bribe_max_base >= plan.c_bribe_base);
        assert!(plan.max_priority_fee_per_gas_wei >= plan.recommended_priority_fee_per_gas_wei);
        assert!(!plan.used_catastrophic_override);
    }

    #[test]
    fn mainnet_tier0_low_confidence_bait_suppressed_by_3x_hurdle() {
        // Mirrors SPEC-14 §3.3 Worked Example 2: Tier-0 unconfirmed 3.00x safety multiplier suppresses!
        let policy = base_policy();
        let env = ChainFeeEnvironment::EthereumMainnet {
            base_fee_wei: 30_000_000_000, // 30 gwei
        };
        let tiers = [BidTierSpec {
            label: "pbs_p75",
            priority_fee_per_gas_wei: 5_000_000_000,
            p_incl_bps: 8_500,
        }];
        let quote = NativePriceQuote::per_eth(U256::from(3_000_000_000u64));
        let input = ExitOptimizationInput {
            policy: &policy,
            confirmation_tier: ConfirmationTier::Tier0UnconfirmedMempool,
            fee_env: &env,
            native_price: quote,
            v_pre_base: U256::from(200_000_000_000u64), // $200,000
            v_post_unprotected_base: U256::from(195_500_000_000u64), // $4,500 avoidable loss
            c_slippage_base: U256::from(900_000_000u64), // $900
            forgone_yield_base: U256::from(80_000_000u64), // $80
            exit_gas_limit: 400_000,
            reentry_gas_limit: 300_000,
            exit_tx_rlp: &[0u8; 256],
            p_material_bps: 5_500, // unconfirmed Tier-0 probability
            l1_bundle_mode: Some(BundleConditioningMode::L1AtomicBackrun),
            bid_tiers: &tiers,
        };

        let decision = optimize_protection_exit(&input).expect("optimizer must succeed");
        assert!(matches!(
            decision,
            ExitOptimizationOutcome::SuppressAlertOnly {
                reason: SuppressReason::EconomicMarginBelowHurdle,
                ..
            }
        ));
    }

    #[test]
    fn arbitrum_falls_back_to_fcfs_zero_tip_when_collects_tips_is_false() {
        let policy = base_policy();
        let env = ChainFeeEnvironment::ArbitrumNitro {
            l2_base_fee_wei: 100_000_000, // 0.1 gwei
            da_model: RollupDaModel::ArbitrumNitro {
                l1_base_fee_estimate_wei: 10_000_000_000,
                per_l1_calldata_byte_wei: 160_000_000_000,
                l2_base_fee_wei: 100_000_000,
                brotli_level: 0,
                collects_tips: false,
            },
        };
        let tiers = [BidTierSpec {
            label: "p90",
            priority_fee_per_gas_wei: 5_000_000_000, // ignored when collects_tips == false
            p_incl_bps: 9_600,
        }];
        let quote = NativePriceQuote::per_eth(U256::from(3_000_000_000u64));
        let input = ExitOptimizationInput {
            policy: &policy,
            confirmation_tier: ConfirmationTier::Tier1SequencerPreconf,
            fee_env: &env,
            native_price: quote,
            v_pre_base: U256::from(300_000_000_000u64), // $300k
            v_post_unprotected_base: U256::from(270_000_000_000u64), // $30k avoidable loss
            c_slippage_base: U256::from(1_500_000_000u64),
            forgone_yield_base: U256::from(50_000_000u64),
            exit_gas_limit: 500_000,
            reentry_gas_limit: 400_000,
            exit_tx_rlp: &[0x55u8; 320],
            p_material_bps: 9_500,
            l1_bundle_mode: None,
            bid_tiers: &tiers,
        };

        let decision = optimize_protection_exit(&input).expect("optimizer must succeed");
        let plan = match decision {
            ExitOptimizationOutcome::Fire(plan) => Some(plan),
            ExitOptimizationOutcome::SuppressAlertOnly { .. } => None,
        }
        .expect("expected Fire on Arbitrum FCFS");
        assert_eq!(plan.rail, InclusionRail::ArbitrumFcfsFallback);
        assert_eq!(plan.recommended_priority_fee_per_gas_wei, 0);
        assert_eq!(plan.max_priority_fee_per_gas_wei, 0);
        assert_eq!(plan.fees_wei.priority_tip_wei, U256::ZERO);
    }

    #[test]
    fn catastrophic_override_authorizes_exit_above_standard_i2_ceiling() {
        let policy = base_policy();
        let env = ChainFeeEnvironment::OptimismFlashblocks {
            l2_base_fee_wei: 10_000_000,
            da_model: RollupDaModel::OpStack {
                l1_base_fee_wei: 10_000_000_000,
                blob_base_fee_wei: 1_000_000_000,
                base_fee_scalar: 1_368,
                blob_fee_scalar: 810_949,
                is_fjord: true,
                operator_fee_scalar: 100,
                operator_fee_constant: 100_000,
            },
            l1_block_info: None,
            upgrade: BaseUpgradeId::Jovian,
            block_timestamp: 1_770_000_000,
        };
        let tiers = [BidTierSpec {
            label: "flashblock_p95",
            priority_fee_per_gas_wei: 100_000_000,
            p_incl_bps: 9_700,
        }];
        let quote = NativePriceQuote::per_eth(U256::from(3_000_000_000u64));
        // $100k position facing $40k catastrophic exploit (40% >= 25% override threshold),
        // with $3,000 slippage (3% > 2% standard max_exit_cost_bps, but << $40k loss).
        let input = ExitOptimizationInput {
            policy: &policy,
            confirmation_tier: ConfirmationTier::Tier1SequencerPreconf,
            fee_env: &env,
            native_price: quote,
            v_pre_base: U256::from(100_000_000_000u64),
            v_post_unprotected_base: U256::from(60_000_000_000u64),
            c_slippage_base: U256::from(3_000_000_000u64),
            forgone_yield_base: U256::from(10_000_000u64),
            exit_gas_limit: 400_000,
            reentry_gas_limit: 300_000,
            exit_tx_rlp: &[0x11u8; 300],
            p_material_bps: 9_800,
            l1_bundle_mode: None,
            bid_tiers: &tiers,
        };

        let decision = optimize_protection_exit(&input).expect("optimizer must succeed");
        let plan = match decision {
            ExitOptimizationOutcome::Fire(plan) => Some(plan),
            ExitOptimizationOutcome::SuppressAlertOnly { .. } => None,
        }
        .expect("expected catastrophic override Fire");
        assert_eq!(plan.rail, InclusionRail::OptimismFlashblocks200msPga);
        assert!(plan.used_catastrophic_override);
    }

    #[test]
    fn zero_native_price_numerator_is_rejected_with_e9101() {
        let policy = base_policy();
        let tiers = [BidTierSpec {
            label: "flashblock_p95",
            priority_fee_per_gas_wei: 100_000_000,
            p_incl_bps: 9_700,
        }];
        let env = ChainFeeEnvironment::BasePostDenim {
            l2_base_fee_wei: 50_000_000,
            da_model: RollupDaModel::OpStack {
                l1_base_fee_wei: 10_000_000_000,
                blob_base_fee_wei: 1_000_000_000,
                base_fee_scalar: 1_368,
                blob_fee_scalar: 810_949,
                is_fjord: true,
                operator_fee_scalar: 100,
                operator_fee_constant: 100_000,
            },
            l1_block_info: None,
            upgrade: BaseUpgradeId::Denim,
            block_timestamp: 1_800_000_000,
        };
        let zero_quote = NativePriceQuote {
            native_price_base_num: U256::ZERO,
            native_price_base_den: U256::from(1_000_000_000_000_000_000u128),
        };
        let input = ExitOptimizationInput {
            policy: &policy,
            confirmation_tier: ConfirmationTier::Tier1SequencerPreconf,
            fee_env: &env,
            native_price: zero_quote,
            v_pre_base: U256::from(100_000_000_000u64),
            v_post_unprotected_base: U256::from(60_000_000_000u64),
            c_slippage_base: U256::from(1_000_000_000u64),
            forgone_yield_base: U256::from(10_000_000u64),
            exit_gas_limit: 400_000,
            reentry_gas_limit: 300_000,
            exit_tx_rlp: &[0x11u8; 300],
            p_material_bps: 9_800,
            l1_bundle_mode: None,
            bid_tiers: &tiers,
        };

        let err = optimize_protection_exit(&input)
            .expect_err("zero native_price_base_num must fail closed");
        assert_eq!(err.diag_code(), hpm_domain::DiagCode::E9101);
    }

    fn build_base_cost_inputs_for_test(
        input: &ExitOptimizationInput<'_>,
    ) -> Result<(ProtectionCostInputs, InclusionRail, ChainFeeBreakdownWei), SentinelError> {
        let (base_fees_wei, rail) = estimate_chain_fees_wei(
            input.fee_env,
            input.exit_gas_limit,
            input.exit_tx_rlp,
            0,
            input.l1_bundle_mode,
        );
        let reentry_total_wei = compute_reentry_total_wei(input, &base_fees_wei);
        let base_inputs =
            build_base_cost_inputs_from_fees(input, &base_fees_wei, reentry_total_wei)?;
        Ok((base_inputs, rail, base_fees_wei))
    }

    /// Naive reference optimizer evaluating every bid tier without dominance pruning.
    fn optimize_protection_exit_reference(
        input: &ExitOptimizationInput<'_>,
    ) -> Result<ExitOptimizationOutcome, SentinelError> {
        validate_optimization_input(input)?;
        let (base_inputs, rail, base_fees_wei) = build_base_cost_inputs_for_test(input)?;
        let price_num = input.native_price.native_price_base_num.into_limbs();
        let price_den = input.native_price.native_price_base_den.into_limbs();
        let tips_supported = input.fee_env.supports_priority_tips();
        let exit_gas_u256 = U256::from(input.exit_gas_limit);

        let mut best_fire: Option<(SelectedBidTier, u16, u128, U256)> = None;
        let mut best_suppress: Option<(U256, U256, SuppressReason)> = None;

        // Materialize all tier bribes up front (matching pre-streaming validation order).
        let mut tier_rows = Vec::with_capacity(input.bid_tiers.len());
        for tier in input.bid_tiers {
            let eff_tip = if tips_supported {
                tier.priority_fee_per_gas_wei
            } else {
                0
            };
            let priority_tip_wei = exit_gas_u256.saturating_mul(U256::from(eff_tip));
            let c_bribe_base =
                wei_to_base_units_ceil(priority_tip_wei.into_limbs(), price_num, price_den)?;
            tier_rows.push((tier, eff_tip, priority_tip_wei, c_bribe_base));
        }

        for (tier_index, (tier, eff_tip, priority_tip_wei, c_bribe_base)) in
            tier_rows.into_iter().enumerate()
        {
            if u32::from(tier.p_incl_bps) > BPS_DENOMINATOR {
                return Err(SentinelError::ProtectPolicyInvalidThresholdBps(format!(
                    "bid tier p_incl_bps {} exceeds {BPS_DENOMINATOR}",
                    tier.p_incl_bps
                )));
            }
            let mut eval_inputs = base_inputs;
            eval_inputs.c_bribe_base = c_bribe_base;
            eval_inputs.p_incl_bps = tier.p_incl_bps;
            match evaluate_protection_trigger(&eval_inputs)? {
                ProtectionDecision::Fire {
                    c_total_base,
                    c_bribe_max_base,
                    used_catastrophic_override,
                    ..
                } => {
                    let sel = SelectedBidTier {
                        tier_index,
                        c_total_base,
                        c_bribe_base,
                        c_bribe_max_base,
                        used_catastrophic_override,
                    };
                    let c_new = U256::from_limbs(c_total_base);
                    let replace = best_fire.is_none_or(|(prev, prev_p, _, _)| {
                        let c_prev = U256::from_limbs(prev.c_total_base);
                        c_new < c_prev || (c_new == c_prev && tier.p_incl_bps > prev_p)
                    });
                    if replace {
                        best_fire = Some((sel, tier.p_incl_bps, eff_tip, priority_tip_wei));
                    }
                }
                ProtectionDecision::SuppressAlertOnly {
                    delta_loss_base,
                    c_total_base,
                    reason,
                } => {
                    if best_fire.is_none() {
                        let cost = U256::from_limbs(c_total_base);
                        if best_suppress.is_none_or(|(_, prev_cost, _)| cost < prev_cost) {
                            best_suppress = Some((U256::from_limbs(delta_loss_base), cost, reason));
                        }
                    }
                }
            }
        }

        if let Some((selected, p_incl_bps, recommended_tip_per_gas, priority_tip_wei)) = best_fire {
            let plan = materialize_selected_plan(
                input,
                rail,
                base_fees_wei,
                BestFireState {
                    selected,
                    p_incl_bps,
                    recommended_tip_per_gas,
                    priority_tip_wei,
                    bribe_times_den: None,
                },
                base_inputs.m_tier_bps,
            )?;
            return Ok(ExitOptimizationOutcome::Fire(Box::new(plan)));
        }

        let (delta_loss_base, min_candidate_cost_base, reason) =
            best_suppress.unwrap_or_else(|| {
                (
                    input
                        .v_pre_base
                        .saturating_sub(input.v_post_unprotected_base),
                    U256::ZERO,
                    SuppressReason::EconomicMarginBelowHurdle,
                )
            });
        Ok(ExitOptimizationOutcome::SuppressAlertOnly {
            delta_loss_base,
            min_candidate_cost_base,
            reason,
        })
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test across tied, dominated, stress, and extreme U256 cases"
    )]
    fn streaming_optimizer_matches_reference_on_tied_dominated_stress_and_extreme_u256_cases() {
        let policy = base_policy();
        let env = ChainFeeEnvironment::EthereumMainnet {
            base_fee_wei: 15_000_000_000,
        };
        let quote = NativePriceQuote::per_eth(U256::from(3_000_000_000u64));

        // 1. Ties (different tips rounding to identical ceiling c_bribe_base, zero tips, dominated
        //    higher tips, and improving lower tips after a winning tier).
        let tied_and_dominated = [
            BidTierSpec {
                label: "t0_high",
                priority_fee_per_gas_wei: 5_000_000_000,
                p_incl_bps: 9_900,
            },
            BidTierSpec {
                label: "t1_ceil_tie_a",
                priority_fee_per_gas_wei: 1_000_000_001,
                p_incl_bps: 9_100,
            },
            BidTierSpec {
                label: "t2_ceil_tie_higher_p",
                priority_fee_per_gas_wei: 1_000_000_002,
                p_incl_bps: 9_400,
            },
            BidTierSpec {
                label: "t3_dominated_same_p",
                priority_fee_per_gas_wei: 1_000_000_002,
                p_incl_bps: 9_400,
            },
            BidTierSpec {
                label: "t4_zero_low_p",
                priority_fee_per_gas_wei: 0,
                p_incl_bps: 8_000,
            },
            BidTierSpec {
                label: "t5_zero_high_p",
                priority_fee_per_gas_wei: 0,
                p_incl_bps: 9_200,
            },
            BidTierSpec {
                label: "t6_zero_worse_p",
                priority_fee_per_gas_wei: 0,
                p_incl_bps: 8_500,
            },
            BidTierSpec {
                label: "t7_huge_dominated",
                priority_fee_per_gas_wei: 90_000_000_000,
                p_incl_bps: 9_999,
            },
        ];

        let base_input = ExitOptimizationInput {
            policy: &policy,
            confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
            fee_env: &env,
            native_price: quote,
            v_pre_base: U256::from(500_000_000_000u64),
            v_post_unprotected_base: U256::from(470_000_000_000u64),
            c_slippage_base: U256::from(1_000_000_000u64),
            forgone_yield_base: U256::from(50_000_000u64),
            exit_gas_limit: 400_000,
            reentry_gas_limit: 400_000,
            exit_tx_rlp: &[0x42u8; 256],
            p_material_bps: 10_000,
            l1_bundle_mode: Some(BundleConditioningMode::L1AtomicBackrun),
            bid_tiers: &tied_and_dominated,
        };
        assert_eq!(
            optimize_protection_exit(&base_input).expect("streaming"),
            optimize_protection_exit_reference(&base_input).expect("reference")
        );

        // 2. 64-tier stress set (previously spilled 3 SmallVecs to heap).
        let stress_tiers: Vec<BidTierSpec> = (0_u128..64)
            .map(|i| BidTierSpec {
                label: "stress",
                priority_fee_per_gas_wei: 100_000_000_u128.saturating_mul(i.saturating_add(1)),
                p_incl_bps: u16::try_from(7_000_u128.saturating_add(i.saturating_mul(45)))
                    .unwrap_or(9_999),
            })
            .collect();
        let stress_input = ExitOptimizationInput {
            bid_tiers: &stress_tiers,
            ..base_input
        };
        assert_eq!(
            optimize_protection_exit(&stress_input).expect("streaming 64"),
            optimize_protection_exit_reference(&stress_input).expect("reference 64")
        );

        // 3. Extreme U256 price where `tip_wei * price_num` overflows U256 (512-bit div path!)
        //    both when the ceiling quotient fits in U256 and when it overflows U256.
        let extreme_quote = NativePriceQuote {
            native_price_base_num: U256::from(1_u8) << 200_usize,
            native_price_base_den: U256::from(1_u8) << 190_usize,
        };
        let extreme_tiers = [
            BidTierSpec {
                label: "ext0",
                priority_fee_per_gas_wei: 1_000_000,
                p_incl_bps: 9_000,
            },
            BidTierSpec {
                label: "ext1_overflow_mul_fits_div",
                priority_fee_per_gas_wei: u128::MAX / 1_000_000,
                p_incl_bps: 9_500,
            },
        ];
        let extreme_input = ExitOptimizationInput {
            native_price: extreme_quote,
            v_pre_base: U256::from(1_u8) << 120_usize,
            v_post_unprotected_base: U256::from(1_u8) << 119_usize,
            c_slippage_base: U256::ZERO,
            forgone_yield_base: U256::ZERO,
            bid_tiers: &extreme_tiers,
            ..base_input
        };
        assert_eq!(
            optimize_protection_exit(&extreme_input).expect("streaming extreme"),
            optimize_protection_exit_reference(&extreme_input).expect("reference extreme")
        );

        // 4. Overflowing quotient after a winning tier must still error identically.
        let overflow_quote = NativePriceQuote {
            native_price_base_num: U256::MAX,
            native_price_base_den: U256::from(1_u8),
        };
        let overflow_tiers = [
            BidTierSpec {
                label: "zero_ok",
                priority_fee_per_gas_wei: 0,
                p_incl_bps: 9_500,
            },
            BidTierSpec {
                label: "overflow_err",
                priority_fee_per_gas_wei: 10,
                p_incl_bps: 9_600,
            },
        ];
        let overflow_input = ExitOptimizationInput {
            fee_env: &ChainFeeEnvironment::EthereumMainnet { base_fee_wei: 0 },
            native_price: overflow_quote,
            bid_tiers: &overflow_tiers,
            ..base_input
        };
        assert!(optimize_protection_exit(&overflow_input).is_err());
        assert!(optimize_protection_exit_reference(&overflow_input).is_err());

        // 5. Invalid `p_incl_bps > 10_000` on a later dominated tier must STILL fail closed!
        let bad_p_tiers = [
            BidTierSpec {
                label: "good_first",
                priority_fee_per_gas_wei: 0,
                p_incl_bps: 9_500,
            },
            BidTierSpec {
                label: "bad_p_dominated",
                priority_fee_per_gas_wei: 10_000_000_000,
                p_incl_bps: 10_001,
            },
        ];
        let bad_p_input = ExitOptimizationInput {
            bid_tiers: &bad_p_tiers,
            ..base_input
        };
        assert_eq!(
            optimize_protection_exit(&bad_p_input)
                .expect_err("invalid p_incl_bps must fail closed")
                .diag_code(),
            hpm_domain::DiagCode::E9101
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity coverage across u128 fast path, non-1e18 quotes, ties, and boundaries"
    )]
    fn u128_fast_path_matches_reference_across_descending_suppress_custom_den_and_boundaries() {
        let policy = base_policy();
        let eth_env = ChainFeeEnvironment::EthereumMainnet {
            base_fee_wei: 30_000_000_000,
        };
        let quote_1e18 = NativePriceQuote::per_eth(U256::from(3_000_000_000u64));
        let desc_tiers = [
            BidTierSpec {
                label: "t7",
                priority_fee_per_gas_wei: 20_000_000_000,
                p_incl_bps: 9_950,
            },
            BidTierSpec {
                label: "t6",
                priority_fee_per_gas_wei: 14_000_000_000,
                p_incl_bps: 9_850,
            },
            BidTierSpec {
                label: "t5",
                priority_fee_per_gas_wei: 10_000_000_000,
                p_incl_bps: 9_700,
            },
            BidTierSpec {
                label: "t4",
                priority_fee_per_gas_wei: 7_000_000_000,
                p_incl_bps: 9_500,
            },
            BidTierSpec {
                label: "t3",
                priority_fee_per_gas_wei: 4_500_000_000,
                p_incl_bps: 9_200,
            },
            BidTierSpec {
                label: "t2",
                priority_fee_per_gas_wei: 2_500_000_000,
                p_incl_bps: 8_900,
            },
            BidTierSpec {
                label: "t1",
                priority_fee_per_gas_wei: 1_200_000_000,
                p_incl_bps: 8_500,
            },
            BidTierSpec {
                label: "t0",
                priority_fee_per_gas_wei: 500_000_000,
                p_incl_bps: 8_000,
            },
        ];

        // 1. Descending 8-tier fire & descending 8-tier uniform suppress.
        let fire_desc = ExitOptimizationInput {
            policy: &policy,
            confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
            fee_env: &eth_env,
            native_price: quote_1e18,
            v_pre_base: U256::from(500_000_000_000u64),
            v_post_unprotected_base: U256::from(482_000_000_000u64),
            c_slippage_base: U256::from(2_100_000_000u64),
            forgone_yield_base: U256::from(150_000_000u64),
            exit_gas_limit: 450_000,
            reentry_gas_limit: 350_000,
            exit_tx_rlp: &[0xab_u8; 420],
            p_material_bps: 10_000,
            l1_bundle_mode: Some(BundleConditioningMode::L1AtomicBackrun),
            bid_tiers: &desc_tiers,
        };
        assert_eq!(
            optimize_protection_exit(&fire_desc).expect("fast desc fire"),
            optimize_protection_exit_reference(&fire_desc).expect("ref desc fire")
        );

        let suppress_desc = ExitOptimizationInput {
            confirmation_tier: ConfirmationTier::Tier0UnconfirmedMempool,
            v_pre_base: U256::from(200_000_000_000u64),
            v_post_unprotected_base: U256::from(195_500_000_000u64),
            c_slippage_base: U256::from(900_000_000u64),
            forgone_yield_base: U256::from(80_000_000u64),
            p_material_bps: 5_500,
            ..fire_desc
        };
        assert_eq!(
            optimize_protection_exit(&suppress_desc).expect("fast desc suppress"),
            optimize_protection_exit_reference(&suppress_desc).expect("ref desc suppress")
        );

        // 2. Zero avoidable loss uniform-suppress path.
        let zero_loss = ExitOptimizationInput {
            v_post_unprotected_base: fire_desc.v_pre_base,
            ..fire_desc
        };
        assert_eq!(
            optimize_protection_exit(&zero_loss).expect("fast zero loss"),
            optimize_protection_exit_reference(&zero_loss).expect("ref zero loss")
        );

        // 3. Adversarial rounding-tie suppress where earlier index has higher tip but identical
        //    ceiling `c_bribe_base` and different `SuppressReason` (`I1` vs `I2`).
        let mut strict_policy = base_policy();
        strict_policy.economics.catastrophic_override = CatastrophicOverride::Disabled;
        let tie_suppress_tiers = [
            BidTierSpec {
                label: "earlier_low_p_fails_i1",
                priority_fee_per_gas_wei: 1_000_002,
                p_incl_bps: 100,
            },
            BidTierSpec {
                label: "later_min_tip_passes_i1_fails_i2",
                priority_fee_per_gas_wei: 1_000_001,
                p_incl_bps: 10_000,
            },
        ];
        let tie_suppress = ExitOptimizationInput {
            policy: &strict_policy,
            v_pre_base: U256::from(100_000_000_000u64),
            v_post_unprotected_base: U256::from(60_000_000_000u64),
            c_slippage_base: U256::from(3_000_000_000u64),
            forgone_yield_base: U256::ZERO,
            bid_tiers: &tie_suppress_tiers,
            ..fire_desc
        };
        assert_eq!(
            optimize_protection_exit(&tie_suppress).expect("fast tie suppress"),
            optimize_protection_exit_reference(&tie_suppress).expect("ref tie suppress")
        );

        // 4. Custom non-10^18 native price denominator (`IS_WEI_PER_ETH = false`).
        let custom_den = ExitOptimizationInput {
            native_price: NativePriceQuote {
                native_price_base_num: U256::from(2_500_000_000u64),
                native_price_base_den: U256::from(777_777_777_777_777_777u64),
            },
            ..fire_desc
        };
        assert_eq!(
            optimize_protection_exit(&custom_den).expect("fast custom den"),
            optimize_protection_exit_reference(&custom_den).expect("ref custom den")
        );

        // 5. Bounded `policy_fee_ceiling_base` (both binding exact match and exceeded).
        let mut capped_policy = base_policy();
        capped_policy.economics.policy_fee_ceiling_base = U256::from(500_000u64);
        let capped = ExitOptimizationInput {
            policy: &capped_policy,
            ..fire_desc
        };
        assert_eq!(
            optimize_protection_exit(&capped).expect("fast capped"),
            optimize_protection_exit_reference(&capped).expect("ref capped")
        );

        // 6. `MAX_FAST_V_PRE_U128` boundary and `+ 1` U256 fallback transition.
        for v_pre in [
            U256::from(MAX_FAST_V_PRE_U128),
            U256::from(MAX_FAST_V_PRE_U128).saturating_add(U256::from(1u8)),
        ] {
            let boundary = ExitOptimizationInput {
                v_pre_base: v_pre,
                v_post_unprotected_base: v_pre >> 1_usize,
                c_slippage_base: U256::ZERO,
                forgone_yield_base: U256::ZERO,
                ..fire_desc
            };
            assert_eq!(
                optimize_protection_exit(&boundary).expect("fast boundary"),
                optimize_protection_exit_reference(&boundary).expect("ref boundary")
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity across 18-decimal round/coprime currencies, orderings, ties, FCFS, and reverse first-error order"
    )]
    fn frontier_optimizer_matches_reference_across_18dec_round_coprime_shuffled_fcfs_and_errors() {
        let policy = base_policy();
        let eth_env = ChainFeeEnvironment::EthereumMainnet {
            base_fee_wei: 25_000_000_000,
        };
        let arb_fcfs = ChainFeeEnvironment::ArbitrumNitro {
            l2_base_fee_wei: 100_000_000,
            da_model: RollupDaModel::ArbitrumNitro {
                l1_base_fee_estimate_wei: 10_000_000_000,
                per_l1_calldata_byte_wei: 160_000_000_000,
                l2_base_fee_wei: 100_000_000,
                brotli_level: 0,
                collects_tips: false,
            },
        };
        let e18 = U256::from(WEI_PER_ETH_U128);
        let round_dai = NativePriceQuote::per_eth(U256::from(3_000_u64) * e18);
        let coprime_dai = NativePriceQuote::per_eth(
            U256::from(3_123_u64) * e18 + U256::from(456_789_123_456_789_123_u64),
        );
        let small_price = NativePriceQuote::per_eth(U256::from(7_u64));

        // 1. Exact ratio reduction invariants.
        for &(num, den) in &[
            (3_000_u128 * WEI_PER_ETH_U128, WEI_PER_ETH_U128),
            (3_000_000_000_u128, WEI_PER_ETH_U128),
            (3_123_456_789_123_456_789_123_u128, WEI_PER_ETH_U128),
            (2_500_000_000_u128, 777_777_777_777_777_777_u128),
            (1_u128, 1_u128),
        ] {
            let (pr, dr) = reduce_price_ratio_u128(num, den);
            assert_eq!(gcd_u128(pr, dr), 1);
            assert_eq!(
                U256::from(num) * U256::from(dr),
                U256::from(den) * U256::from(pr)
            );
        }

        // 2. 256-tier ascending, descending, and deterministic pseudo-shuffled orders on 18-dec
        //    round DAI (u128 frontier), coprime DAI (U256 frontier), and tiny rounding-tie price.
        let asc_256: Vec<BidTierSpec> = (0_usize..256)
            .map(|i| BidTierSpec {
                label: "tier",
                priority_fee_per_gas_wei: (1_u128 + u128::try_from(i).unwrap_or(0) * 500 / 256)
                    * 1_000_000_000,
                p_incl_bps: u16::try_from((500 + (i * 9_400) / 256).min(9_950)).unwrap_or(9_950),
            })
            .collect();
        let mut desc_256 = asc_256.clone();
        desc_256.reverse();
        let mut shuf_256 = asc_256.clone();
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        for i in (1..shuf_256.len()).rev() {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let j = usize::try_from(seed % u64::try_from(i + 1).unwrap_or(1)).unwrap_or(0);
            shuf_256.swap(i, j);
        }

        for price in [round_dai, coprime_dai] {
            for tiers in [&asc_256, &desc_256, &shuf_256] {
                for v_post_mult in [920_000_u64, 998_000_u64, 1_000_000_u64] {
                    let inp = ExitOptimizationInput {
                        policy: &policy,
                        confirmation_tier: ConfirmationTier::Tier1SequencerPreconf,
                        fee_env: &eth_env,
                        native_price: price,
                        v_pre_base: U256::from(1_000_000_u64) * e18,
                        v_post_unprotected_base: U256::from(v_post_mult) * e18,
                        c_slippage_base: U256::from(1_000_u64) * e18,
                        forgone_yield_base: U256::from(500_u64) * e18,
                        exit_gas_limit: 500_000,
                        reentry_gas_limit: 500_000,
                        exit_tx_rlp: &[0xab_u8; 256],
                        p_material_bps: 7_500,
                        l1_bundle_mode: Some(BundleConditioningMode::L1AtomicBackrun),
                        bid_tiers: tiers,
                    };
                    assert_eq!(
                        optimize_protection_exit(&inp).expect("frontier 18dec"),
                        optimize_protection_exit_reference(&inp).expect("ref 18dec")
                    );
                }
            }
        }

        // 3. Arbitrum FCFS (zero-tip) fire and suppress parity on both u128 and U256 frontiers.
        for price in [round_dai, coprime_dai] {
            for v_post_mult in [900_000_u64, 999_000_u64] {
                let fcfs_inp = ExitOptimizationInput {
                    policy: &policy,
                    confirmation_tier: ConfirmationTier::Tier1SequencerPreconf,
                    fee_env: &arb_fcfs,
                    native_price: price,
                    v_pre_base: U256::from(1_000_000_u64) * e18,
                    v_post_unprotected_base: U256::from(v_post_mult) * e18,
                    c_slippage_base: U256::from(1_000_u64) * e18,
                    forgone_yield_base: U256::from(500_u64) * e18,
                    exit_gas_limit: 500_000,
                    reentry_gas_limit: 500_000,
                    exit_tx_rlp: &[0xcd_u8; 128],
                    p_material_bps: 9_000,
                    l1_bundle_mode: None,
                    bid_tiers: &desc_256,
                };
                assert_eq!(
                    optimize_protection_exit(&fcfs_inp).expect("frontier fcfs"),
                    optimize_protection_exit_reference(&fcfs_inp).expect("ref fcfs")
                );
            }
        }

        // 4. Wide rounding-tie bucket (`g < d_red`) on descending U256 frontier (v_pre > MAX_FAST_V_PRE_U128).
        let huge_v_pre = U256::from(MAX_FAST_V_PRE_U128).saturating_add(U256::from(1_000_000_u64));
        let tie_bucket_tiers = [
            BidTierSpec {
                label: "hi_tip_hi_p",
                priority_fee_per_gas_wei: 90_000_000_000,
                p_incl_bps: 9_900,
            },
            BidTierSpec {
                label: "tie_b",
                priority_fee_per_gas_wei: 5_000_000,
                p_incl_bps: 9_400,
            },
            BidTierSpec {
                label: "tie_a",
                priority_fee_per_gas_wei: 1_000_000,
                p_incl_bps: 9_100,
            },
        ];
        let u256_tie_inp = ExitOptimizationInput {
            policy: &policy,
            confirmation_tier: ConfirmationTier::Tier2CanonicalBlock,
            fee_env: &eth_env,
            native_price: small_price,
            v_pre_base: huge_v_pre,
            v_post_unprotected_base: huge_v_pre >> 1_usize,
            c_slippage_base: U256::ZERO,
            forgone_yield_base: U256::ZERO,
            exit_gas_limit: 400_000,
            reentry_gas_limit: 400_000,
            exit_tx_rlp: &[0x11_u8; 64],
            p_material_bps: 10_000,
            l1_bundle_mode: None,
            bid_tiers: &tie_bucket_tiers,
        };
        assert_eq!(
            optimize_protection_exit(&u256_tie_inp).expect("u256 tie bucket"),
            optimize_protection_exit_reference(&u256_tie_inp).expect("ref u256 tie bucket")
        );

        // 5. Reverse-scan first-error parity: two invalid `p_incl_bps` values on a descending slice
        //    must report the earliest (index 1) invalid value, not the later (index 2) one.
        let mut two_bad = [
            BidTierSpec {
                label: "ok_hi",
                priority_fee_per_gas_wei: 10_000_000_000,
                p_incl_bps: 9_000,
            },
            BidTierSpec {
                label: "first_bad",
                priority_fee_per_gas_wei: 5_000_000_000,
                p_incl_bps: 10_111,
            },
            BidTierSpec {
                label: "second_bad",
                priority_fee_per_gas_wei: 1_000_000_000,
                p_incl_bps: 10_222,
            },
        ];
        for price in [round_dai, coprime_dai] {
            let bad_inp = ExitOptimizationInput {
                policy: &policy,
                confirmation_tier: ConfirmationTier::Tier1SequencerPreconf,
                fee_env: &eth_env,
                native_price: price,
                v_pre_base: U256::from(1_000_000_u64) * e18,
                v_post_unprotected_base: U256::from(920_000_u64) * e18,
                c_slippage_base: U256::from(1_000_u64) * e18,
                forgone_yield_base: U256::from(500_u64) * e18,
                exit_gas_limit: 500_000,
                reentry_gas_limit: 500_000,
                exit_tx_rlp: &[0xab_u8; 64],
                p_material_bps: 7_500,
                l1_bundle_mode: None,
                bid_tiers: &two_bad,
            };
            let got_err = optimize_protection_exit(&bad_inp)
                .expect_err("invalid p_incl must fail")
                .to_string();
            let ref_err = optimize_protection_exit_reference(&bad_inp)
                .expect_err("ref invalid p_incl must fail")
                .to_string();
            assert_eq!(got_err, ref_err);
            assert!(got_err.contains("10111"));
        }
        two_bad[1].p_incl_bps = 9_500;
        let _ = two_bad;
    }
}
